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
//! l'usine y a gravé, mettre sa radio en réception, écouter un canal de la
//! bande 2,4 GHz ([`Listener`]), et l'éteindre ([`examine`]). Pas encore :
//! émettre, et donc rejoindre un réseau.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(test)]
extern crate std;

mod efuse;
pub mod firmware;
mod io;
mod load;
mod mac;
mod pcie;
mod phy;
mod power;
mod radio;
mod receive;
mod regs;
#[cfg(test)]
mod replay;
mod tables;
#[cfg(test)]
mod tests;

use hal::pci::{self, Function};

pub use efuse::{Efuse, Offsets};
pub use io::{Failure, Mmio, Registers, REGISTER_BYTES};
pub use pcie::{Memory, COMMANDS_BYTES, RECEIVE_BYTES, RINGS_BYTES};
pub use radio::CHANNELS;
pub use receive::{Receiver, FRAME_BYTES};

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

/// La carte allumée, sa radio en réception.
pub struct Listener<'a, R> {
    io: &'a R,
    radio: radio::Radio,
    receiver: Receiver<'a>,
}

impl<R: Registers> Listener<'_, R> {
    /// Accorde la radio sur `channel` ([`CHANNELS`]), et oublie ce qui reste du
    /// canal d'avant.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Occupe le processeur quelques millisecondes.
    pub fn tune(&mut self, channel: u8) -> Result<(), Failure> {
        if !CHANNELS.contains(&channel) {
            return Err(Failure { step: "no such channel", register: 0, value: u32::from(channel) });
        }
        self.radio.tune(self.io, channel);
        self.receiver.poll(self.io, &mut |_, _| {});
        self.receiver.release(&mut |_, _| {}, None);
        mac::check_firmware(self.io)
    }

    /// Écoute pendant `microseconds`, et donne à `hear` les trames entendues,
    /// sans leur somme de contrôle, avec leur force en dBm quand la carte l'a
    /// dite.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Occupe le processeur pendant tout ce temps.
    pub fn listen(&mut self, microseconds: u32, mut hear: impl FnMut(&[u8], Option<i8>)) {
        for _ in 0..microseconds / POLL {
            self.receiver.poll(self.io, &mut hear);
            self.io.pause(POLL);
        }
        self.receiver.release(&mut hear, None);
    }

    /// Combien de paquets la carte a donnés depuis le début.
    ///
    /// # IRQL
    /// Tous.
    pub fn packets(&self) -> u32 {
        self.receiver.heard()
    }
}

/// Le temps entre deux lectures de l'anneau de réception, en microsecondes.
const POLL: u32 = 200;

/// Ce que [`examine`] rend : ce que la carte dit d'elle, et ce que `work` a
/// fait de sa radio, ou ce qui l'a empêchée de marcher.
pub type Examined<T> = (Findings, Result<T, Failure>);

/// Allume la carte, y fait démarrer `image`, lit son efuse, met sa radio en
/// réception, la confie à `work`, puis l'éteint, qu'une étape ait échoué ou
/// non.
///
/// # IRQL
/// PASSIVE_LEVEL. Occupe le processeur le temps des attentes de la carte (une
/// fraction de seconde ; des secondes si elle ne répond pas).
pub fn examine<R: Registers, T>(
    io: &R,
    memory: &Memory,
    image: &firmware::Image,
    work: impl FnOnce(&Findings, &mut Listener<R>) -> Result<T, Failure>,
) -> Result<Examined<T>, Failure> {
    pcie::silence(io);
    let found = power::on(io).and_then(|()| {
        let revision = revision(io);
        load::load(io, memory, image)?;
        Ok(Findings { revision, efuse: efuse::read(io, revision)? })
    });
    let found = found.map(|found| {
        let worked = start_radio(io, &found).and_then(|radio| {
            phy::check_radio(io)?;
            let mut listener = Listener { io, radio, receiver: Receiver::new(memory) };
            work(&found, &mut listener)
        });
        (found, worked)
    });
    // La carte ne touche plus à `memory` : arrêtée, puis éteinte.
    let stopped = pcie::stop(io);
    io.clear32(R_AX_PLATFORM_ENABLE, B_AX_WCPU_EN);
    if let Ok((found, _)) = &found {
        power::prepare(io, found.efuse.rfe_type);
    }
    let off = power::off(io);
    let found = found?;
    stopped.and(off)?;
    Ok(found)
}

/// Met la radio en réception, le firmware en marche (`rtw89_core_start`).
fn start_radio(io: &impl Registers, found: &Findings) -> Result<radio::Radio, Failure> {
    let chip = phy::Chip { rfe_type: found.efuse.rfe_type, revision: found.revision };
    mac::radio_on(io)?;
    mac::start(io)?;
    mac::stay_silent(io);
    pcie::open(io)?;
    mac::radio_off(io)?;
    mac::radio_on(io)?;
    radio::load(io, chip)?;
    mac::share_antenna(io)?;
    radio::share_antenna(io, chip);
    mac::take_antenna(io)?;
    let radio = radio::Radio::start(io, chip, &found.efuse)?;
    mac::report_signal(io, true);
    Ok(radio)
}
