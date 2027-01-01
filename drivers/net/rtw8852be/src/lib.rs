// SPDX-License-Identifier: BSD-3-Clause
//! La carte Wi-Fi Realtek RTL8852BE (M9, `docs/compat/m9-wifi.md`, ADR-038) :
//! celle du PC du mainteneur, qu'aucune machine virtuelle n'émule.
//!
//! Porté en Rust de `rtw89`, le pilote de Linux v6.12 (commit
//! `adc218676eef25575469234709c2d87185ca223a`,
//! `drivers/net/wireless/realtek/rtw89`), sous sa licence BSD-3-Clause
//! (`LICENSE`). Les registres gardent leurs noms (`regs`), pour qu'on les
//! retrouve dans l'original.
//!
//! Le pilote sait allumer la carte, lui envoyer son firmware, lire ce que
//! l'usine y a gravé, et l'éteindre ([`examine`]). Pas encore : la radio, la
//! recherche de réseaux, WPA2, les trames.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(test)]
extern crate std;

mod efuse;
pub mod firmware;
mod io;
mod load;
mod pcie;
mod power;
mod regs;
#[cfg(test)]
mod tests;

use hal::pci::{self, Function};

pub use efuse::Efuse;
pub use io::{Failure, Mmio, Registers, REGISTER_BYTES};
pub use pcie::{Memory, COMMANDS_BYTES, RECEIVE_BYTES, RINGS_BYTES};

use io::{extract, Access};
use regs::*;

/// Realtek, RTL8852BE ; la même sous un second numéro.
const VENDOR: u16 = 0x10EC;
const DEVICES: [u16; 2] = [0xB852, 0xB85B];
/// Ses registres en mémoire sont à la barre 2.
const REGISTERS: u8 = 2;

/// Le nom du modèle.
pub const MODEL: &str = "Realtek RTL8852BE";

/// Une RTL8852BE sur le PCI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adapter {
    pub function: Function,
}

impl Adapter {
    /// La première du PCI.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, au démarrage (`hal::pci`).
    pub fn probe() -> Option<Self> {
        DEVICES.iter().find_map(|&device| pci::find(VENDOR, device)).map(|function| Self { function })
    }

    /// L'adresse physique de ses registres ([`REGISTER_BYTES`] octets).
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, au démarrage (`hal::pci`).
    pub fn registers(&self) -> Option<u64> {
        pci::memory_bar(self.function, REGISTERS)
    }

    /// Lui permet de répondre à ses registres, de lire et écrire la mémoire.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, au démarrage (`hal::pci`).
    pub fn enable(&self) {
        pci::enable_bus_master(self.function);
    }
}

/// Ce que la carte dit d'elle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Findings {
    /// La révision de la puce : 0 pour A, 1 pour B…
    pub revision: u8,
    pub efuse: Efuse,
}

/// La révision de la puce, qui choisit l'image du firmware.
///
/// # IRQL
/// Tous.
pub fn revision(io: &impl Registers) -> u8 {
    extract(B_AX_CHIP_VER_MASK, io.read32(R_AX_SYS_CFG1)) as u8
}

/// Allume la carte, y fait démarrer `image`, lit son efuse, puis l'éteint,
/// qu'une étape ait échoué ou non.
///
/// # IRQL
/// PASSIVE_LEVEL. Occupe le processeur le temps des attentes de la carte (une
/// fraction de seconde ; des secondes si elle ne répond pas).
pub fn examine(io: &impl Registers, memory: &Memory, image: &firmware::Image) -> Result<Findings, Failure> {
    pcie::silence(io);
    let found = power::on(io).and_then(|()| {
        let revision = revision(io);
        load::load(io, memory, image)?;
        Ok(Findings { revision, efuse: efuse::read(io, revision)? })
    });
    // La carte ne touche plus à `memory` : arrêtée, puis éteinte.
    let stopped = pcie::stop(io);
    io.clear32(R_AX_PLATFORM_ENABLE, B_AX_WCPU_EN);
    if let Ok(found) = &found {
        power::prepare(io, found.efuse.rfe_type);
    }
    let off = power::off(io);
    let found = found?;
    stopped.and(off)?;
    Ok(found)
}
