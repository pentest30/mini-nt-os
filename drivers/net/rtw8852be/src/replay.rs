// SPDX-License-Identifier: BSD-3-Clause
//! Le pilote contre le journal de celui de Linux : `rtw89`, compilé sur un PC,
//! a mis en service une carte en mémoire et l'a accordée ; on rejoue au pilote
//! ce qu'elle répondait, et chaque écriture doit être la même, dans le même
//! ordre.
//!
//! Le journal ne garde pas ce que ce pilote ne fait pas : la puissance
//! d'émission, la coexistence avec le Bluetooth, les commandes au firmware. Une
//! section par étape (`# start`, `# channel 7`) ; `R4 registre valeur` et
//! `W4 registre valeur` en hexadécimal, le chiffre donnant les octets ;
//! `= écritures empreinte` pour une table ; rien pour une lecture qui
//! n'apprend rien.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::format;
use std::string::String;
use std::vec::Vec;

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    /// Octets, registre, valeur.
    Read(u32, u32, u32),
    Write(u32, u32, u32),
    /// Une table : combien d'écritures, leur empreinte.
    Table(u32, u64),
}

/// L'empreinte d'une table, écriture après écriture (FNV-1a par mots).
fn digest(seed: u64, words: [u32; 3]) -> u64 {
    words.into_iter().fold(seed, |digest, word| (digest ^ u64::from(word)).wrapping_mul(0x100_0000_01B3))
}

const SEED: u64 = 0xCBF2_9CE4_8422_2325;

#[derive(Default)]
struct Replay {
    events: Vec<Event>,
    next: Cell<usize>,
    /// Ce que les registres disaient, aux événements passés.
    known: RefCell<BTreeMap<u32, u8>>,
    /// La table en cours : ses écritures, leur empreinte.
    table: Cell<(u32, u64)>,
}

impl Replay {
    fn learn(&self, bytes: u32, register: u32, value: u32) {
        for at in 0..bytes {
            self.known.borrow_mut().insert(register + at, (value >> (8 * at)) as u8);
        }
    }

    /// Les lectures du journal d'ici à l'écriture qui suit.
    fn reads(&self) -> impl Iterator<Item = (usize, (u32, u32, u32))> + '_ {
        self.events.iter().enumerate().skip(self.next.get()).map_while(|(at, event)| match *event {
            Event::Read(bytes, register, value) => Some((at, (bytes, register, value))),
            _ => None,
        })
    }

    fn pass(&self, count: usize) {
        for (at, (bytes, register, value)) in self.reads().take(count).collect::<Vec<_>>() {
            self.learn(bytes, register, value);
            self.next.set(at + 1);
        }
    }

    /// La réponse du journal ; une lecture qui n'y est pas rend ce qu'on sait.
    fn read(&self, bytes: u32, register: u32) -> u32 {
        if let Some(at) = self.reads().position(|(_, read)| (read.0, read.1) == (bytes, register)) {
            self.pass(at + 1);
        }
        let known = self.known.borrow();
        (0..bytes).map(|at| u32::from(known.get(&(register + at)).copied().unwrap_or(0)) << (8 * at)).sum()
    }

    fn write(&self, bytes: u32, register: u32, value: u32) {
        // L'écoute seule est un choix de Mino.
        if register == R_AX_CTN_TXEN {
            return;
        }
        self.pass(usize::MAX);
        let at = self.next.get();
        self.learn(bytes, register, value);
        if let Some(&Event::Table(writes, expected)) = self.events.get(at) {
            let (done, seed) = self.table.get();
            let seed = digest(if done == 0 { SEED } else { seed }, [bytes, register, value]);
            self.table.set((done + 1, seed));
            if done + 1 == writes {
                assert_eq!(seed, expected, "{}, event {at}: another table", self.place());
                self.table.set((0, SEED));
                self.next.set(at + 1);
            }
            return;
        }
        let (did, wanted) = (Event::Write(bytes, register, value), self.events.get(at));
        assert!(wanted == Some(&did), "{}, event {at}: {did:x?}; rtw89: {wanted:x?}", self.place());
        self.next.set(at + 1);
    }

    /// Où chercher : combien d'écritures ont précédé.
    fn place(&self) -> String {
        let before = &self.events[..self.next.get()];
        format!("after {} writes", before.iter().filter(|event| matches!(event, Event::Write(..))).count())
    }

    fn finish(&self) {
        self.pass(usize::MAX);
        assert_eq!(self.events.get(self.next.get()), None, "{}: not done", self.place());
    }
}

impl Registers for Replay {
    // Comme `Mmio` : ceux de l'accès au canal, par 32 bits.
    fn read8(&self, register: u32) -> u8 {
        match io::is_cmac(register) {
            true => (self.read(4, register & !3) >> (8 * (register & 3))) as u8,
            false => self.read(1, register) as u8,
        }
    }
    fn read16(&self, register: u32) -> u16 {
        match io::is_cmac(register) {
            true => (self.read(4, register & !3) >> (8 * (register & 2))) as u16,
            false => self.read(2, register) as u16,
        }
    }
    fn read32(&self, register: u32) -> u32 {
        self.read(4, register)
    }
    fn write8(&self, register: u32, value: u8) {
        self.write(1, register, value.into());
    }
    fn write16(&self, register: u32, value: u16) {
        self.write(2, register, value.into());
    }
    fn write32(&self, register: u32, value: u32) {
        self.write(4, register, value);
    }
    fn pause(&self, _: u32) {}
}

/// Les sections d'un journal : leur nom, leurs événements.
fn sections(text: &str) -> Vec<(&str, Replay)> {
    let mut sections: Vec<(&str, Replay)> = Vec::new();
    for line in text.lines() {
        if let Some(name) = line.strip_prefix("# ") {
            sections.push((name, Replay::default()));
            continue;
        }
        let mut words = line.split(' ');
        let kind = words.next().unwrap();
        let mut number = || u64::from_str_radix(words.next().unwrap(), 16).unwrap();
        let (first, second) = (number(), number());
        let bytes = kind[1..].parse().unwrap_or(0);
        sections.last_mut().unwrap().1.events.push(match kind.as_bytes()[0] {
            b'R' => Event::Read(bytes, first as u32, second as u32),
            b'W' => Event::Write(bytes, first as u32, second as u32),
            _ => Event::Table(u32::try_from(first).unwrap(), second),
        });
    }
    sections
}

/// Refait les étapes d'un journal, sur la carte qui l'a donné.
fn replay(text: &str, found: &Findings) {
    let mut radio = None;
    for (name, io) in sections(text) {
        if name == "start" {
            radio = Some(start_radio(&io, found).unwrap());
        } else if let Some(channel) = name.strip_prefix("channel ") {
            radio.as_ref().unwrap().tune(&io, channel.parse().unwrap());
        }
        io.finish();
    }
}

fn card(rfe_type: u8, revision: u8) -> Findings {
    let efuse = Efuse { address: [0; 6], rfe_type, crystal: 0xFF, country: [0; 2], offsets: None, compensation: None };
    Findings { revision, efuse }
}

/// Une carte dont l'usine a tout mesuré.
fn measured(rfe_type: u8, revision: u8) -> Findings {
    let mut found = card(rfe_type, revision);
    found.efuse.crystal = 0x45;
    found.efuse.offsets = Some([Offsets { ofdm: 3, cck: -4 }, Offsets { ofdm: -2, cck: 5 }]);
    found.efuse.compensation = Some([3, -3]);
    found
}

#[test]
fn every_write_is_that_of_linux() {
    replay(include_str!("replay/rfe5.txt"), &measured(5, 1));
    replay(include_str!("replay/rfe2.txt"), &card(2, 1));
}

/// Un autre journal, resté hors du dépôt (`MINO_RTW89_LOG`), d'une carte d'un
/// type et d'une révision (`MINO_RTW89_CARD`, « 1 2 »).
#[test]
fn every_write_of_a_local_log_is_that_of_linux() {
    let (Ok(path), Ok(which)) = (std::env::var("MINO_RTW89_LOG"), std::env::var("MINO_RTW89_CARD")) else { return };
    let which: Vec<u8> = which.split(' ').map(|word| word.parse().unwrap()).collect();
    replay(&std::fs::read_to_string(path).unwrap(), &card(which[0], which[1]));
}
