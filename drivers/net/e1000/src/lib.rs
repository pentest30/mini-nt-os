//! La carte réseau Intel 82540EM (02 §8, `drivers/net` ; M9,
//! `docs/compat/m9-reseau.md`) : celle que QEMU (`-device e1000`) et VirtualBox
//! (`82540EM`) émulent tous les deux.
//!
//! D'après le manuel public d'Intel (*PCI/PCI-X Family of Gigabit Ethernet
//! Controllers Software Developer's Manual*, 317453), descripteurs *legacy*.
//! Le pilote trouve la carte sur le PCI ([`Adapter::probe`]), la met en route
//! ([`card::Card::bring_up`] : remise à zéro, adresse MAC, un anneau de
//! réception et un d'émission), puis échange des trames Ethernet entières,
//! sans leur somme de contrôle ([`card::Card::send`], [`card::Card::receive`]).
//!
//! Pas encore : les interruptions (tout se scrute, IMC les masque), les sommes
//! de contrôle calculées par la carte, les groupes multicast. Seules des
//! cartes émulées ont été essayées (QEMU, VirtualBox) : une vraie 82540EM peut refuser une remise
//! à zéro écrite par ses registres en mémoire (un erratum d'Intel).

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(test)]
extern crate std;

pub mod card;

use hal::pci::{self, Function};

/// Intel, 82540EM.
const VENDOR: u16 = 0x8086;
const DEVICE: u16 = 0x100E;

/// Le nom du modèle.
pub const MODEL: &str = "Intel 82540EM";

/// Une carte 82540EM sur le PCI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adapter {
    pub function: Function,
}

impl Adapter {
    /// La première 82540EM du PCI.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, au démarrage (`hal::pci`).
    pub fn probe() -> Option<Self> {
        pci::find(VENDOR, DEVICE).map(|function| Self { function })
    }

    /// L'adresse physique de ses registres ([`card::REGISTER_BYTES`] octets,
    /// la barre 0).
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, au démarrage (`hal::pci`).
    pub fn registers(&self) -> Option<u64> {
        pci::memory_bar(self.function, 0)
    }

    /// Lui permet de répondre à ses registres et de lire et écrire la mémoire.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, au démarrage (`hal::pci`).
    pub fn enable(&self) {
        pci::enable_bus_master(self.function);
    }
}
