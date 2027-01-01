// SPDX-License-Identifier: BSD-3-Clause
//! La bande de base, le bus qui mène aux deux voies radio, et les tables de
//! réglages (`phy.c`).

use crate::io::{extract, prepare, Access, Failure, Result};
use crate::regs::*;

/// Où la barre 2 tient les registres de la bande de base (`cr_base`).
pub const BASEBAND: u32 = 0x1_0000;
/// Ceux d'une voie radio qui s'atteignent sans le bus (`rf_base_addr`).
const DIRECT: [u32; 2] = [0xE000, 0xF000];
/// L'adresse d'un registre radio qui s'atteint ainsi (`RTW89_RF_ADDR_ADSEL_MASK`).
const DIRECT_ADDRESS: u32 = 1 << 16;

/// Les deux voies radio.
pub const PATHS: [u32; 2] = [0, 1];

/// Un réglage d'une petite table de `rtw8852b_rfk_table.c`.
#[derive(Clone, Copy)]
pub enum Step {
    /// Registre de la bande de base, champ, valeur.
    Field(u32, u32, u32),
    /// Microsecondes.
    Pause(u32),
}

/// La bande de base et la radio, à travers les registres de la carte.
pub trait Phy: Access {
    fn bb_read(&self, register: u32, mask: u32) -> u32 {
        extract(mask, self.read32(BASEBAND + register))
    }

    fn bb_write(&self, register: u32, value: u32) {
        self.write32(BASEBAND + register, value);
    }

    fn bb_field(&self, register: u32, mask: u32, field: u32) {
        self.field32(BASEBAND + register, mask, field);
    }

    fn bb_set(&self, register: u32, bits: u32) {
        self.set32(BASEBAND + register, bits);
    }

    fn bb_clear(&self, register: u32, bits: u32) {
        self.clear32(BASEBAND + register, bits);
    }

    /// Attend un champ non nul de la bande de base.
    fn bb_wait(&self, step: &'static str, register: u32, mask: u32, (every, for_us): (u32, u32)) -> Result {
        self.wait(step, BASEBAND + register, (every, for_us), || self.bb_read(register, mask), |v| v != 0)?;
        Ok(())
    }

    fn run(&self, steps: &[Step]) {
        for step in steps {
            match *step {
                Step::Field(register, mask, field) => self.bb_field(register, mask, field),
                Step::Pause(microseconds) => self.pause(microseconds),
            }
        }
    }

    /// Le champ `mask` du registre `register` de la voie `path` ; `None` si le
    /// bus ne répond pas.
    fn radio_read(&self, path: u32, register: u32, mask: u32) -> Option<u32> {
        if register & DIRECT_ADDRESS != 0 {
            return Some(self.bb_read(direct(path, register), mask & RFREG_MASK));
        }
        self.radio_ready()?;
        let address = prepare(B_SWSI_READ_ADDR_PATH_V1, path) | prepare(B_SWSI_READ_ADDR_ADDR_V1, register & 0xFF);
        self.bb_field(R_SWSI_READ_ADDR_V1, B_SWSI_READ_ADDR_V1, address);
        self.pause(2);
        self.bb_wait("radio bus: read", R_SWSI_V1, B_SWSI_R_DATA_DONE_V1, (1, 30)).ok()?;
        Some(self.bb_read(R_SWSI_V1, mask & RFREG_MASK))
    }

    /// Écrit le champ `mask`. Comme rtw89, une écriture que le bus n'a pas
    /// prise se perd ; [`check_radio`] dit s'il marche.
    fn radio_write(&self, path: u32, register: u32, mask: u32, field: u32) {
        let mask = mask & RFREG_MASK;
        if register & DIRECT_ADDRESS != 0 {
            self.bb_field(direct(path, register), mask, field);
            self.pause(1);
            return;
        }
        if self.radio_ready().is_none() {
            return;
        }
        let whole = mask == RFREG_MASK;
        if !whole {
            self.bb_field(R_SWSI_BIT_MASK_V1, RFREG_MASK, mask);
        }
        let command = prepare(B_SWSI_DATA_BIT_MASK_EN_V1, u32::from(!whole))
            | prepare(B_SWSI_DATA_PATH_V1, path)
            | prepare(B_SWSI_DATA_ADDR_V1, register & 0xFF)
            | prepare(B_SWSI_DATA_VAL_V1, prepare(mask, field));
        self.bb_field(R_SWSI_DATA_V1, u32::MAX, command);
    }

    fn radio_ready(&self) -> Option<()> {
        let busy = || self.bb_read(R_SWSI_V1, B_SWSI_W_BUSY_V1) != 0 || self.bb_read(R_SWSI_V1, B_SWSI_R_BUSY_V1) != 0;
        self.wait("radio bus: busy", BASEBAND + R_SWSI_V1, (1, 30), || u32::from(busy()), |v| v == 0).ok().map(|_| ())
    }
}

impl<A: Access> Phy for A {}

fn direct(path: u32, register: u32) -> u32 {
    DIRECT[path as usize] + (register & 0xFF) * 4
}

/// Les deux voies répondent.
pub fn check_radio(io: &impl Phy) -> Result {
    for path in PATHS {
        // 0xFFFFF : une voie éteinte.
        match io.radio_read(path, RR_MOD, RFREG_MASK) {
            Some(value) if value != RFREG_MASK => {}
            value => {
                let value = value.unwrap_or(u32::MAX);
                return Err(Failure {
                    step: ["radio A is silent", "radio B is silent"][path as usize],
                    register: RR_MOD,
                    value,
                });
            }
        }
    }
    Ok(())
}

/// Ce dont dépend une table : le type de la partie radio, la révision.
#[derive(Clone, Copy)]
pub struct Chip {
    pub rfe_type: u8,
    pub revision: u8,
}

/// Le type ou la révision que n'importe quelle carte accepte.
const ANY: u32 = 0xFF;

/// Les conditions d'une table (`PHY_COND_*`, `PHY_HEADLINE_VALID`) : les quatre
/// bits hauts d'un mot qui n'est pas un registre.
const IF: u32 = 8;
const ELSE_IF: u32 = 9;
const ELSE: u32 = 0xA;
const END: u32 = 0xB;
const CHECK: u32 = 4;
const HEADLINE: u32 = 0xF;

/// Rend les couples de `table` qui valent pour `chip` (`rtw89_phy_init_reg`).
/// `None` : aucune de ses variantes n'est pour cette carte.
pub fn select(table: &[(u32, u32)], chip: Chip) -> Option<impl Iterator<Item = (u32, u32)> + '_> {
    let size = table.iter().take_while(|(word, _)| word >> 28 == HEADLINE).count();
    let (headlines, body) = table.split_at(size);
    // Une table sans variantes se lit comme la première.
    let wanted = if size == 0 { target(table.first()?.0) } else { variant(headlines, chip)? };
    let (mut branch, mut matched, mut found) = (0, true, false);
    Some(body.iter().copied().filter(move |&(word, _)| {
        match word >> 28 {
            IF | ELSE_IF => branch = target(word),
            ELSE => matched = !found,
            END => (matched, found) = (true, false),
            CHECK => {
                matched = !found && branch == wanted;
                found |= matched;
            }
            _ => return matched,
        }
        false
    }))
}

/// La variante de `chip` (`rtw89_phy_sel_headline`) : ce type et cette
/// révision, ou ce type pour toute révision, ou la dernière révision de ce
/// type, ou la dernière pour tout type.
fn variant(headlines: &[(u32, u32)], chip: Chip) -> Option<u32> {
    let (rfe, revision) = (u32::from(chip.rfe_type), u32::from(chip.revision));
    let targets = || headlines.iter().map(|&(word, _)| target(word));
    let exact = |wanted| targets().find(|&target| target == wanted);
    let latest = |rfe| targets().filter(|target| target >> 16 == rfe).max_by_key(|target| target & 0xFF);
    exact(rfe << 16 | revision).or_else(|| exact(rfe << 16 | ANY)).or_else(|| latest(rfe)).or_else(|| latest(ANY))
}

/// Le type (bits 23 à 16) et la révision (bits 7 à 0) d'un mot.
fn target(word: u32) -> u32 {
    word & 0x0FFF_FFFF
}

/// Ce qu'une adresse de table vaut d'attente, en microsecondes.
fn delay(address: u32) -> Option<u32> {
    Some(match address {
        0xFE => 50_000,
        0xFD => 5000,
        0xFC => 1000,
        0xFB => 50,
        0xFA => 5,
        0xF9 => 1,
        _ => return None,
    })
}

/// Une valeur de table à ne pas écrire (`BYPASS_CR_DATA`).
const SKIP: u32 = 0xBABE_CAFE;

const UNKNOWN: &str = "no radio settings for this RFE type";

/// Écrit une table de la bande de base.
pub fn load_baseband(io: &impl Phy, table: &[(u32, u32)], chip: Chip) -> Result {
    for (register, value) in select(table, chip).ok_or(unknown(chip))? {
        if let Some(microseconds) = delay(register) {
            io.pause(microseconds);
        } else if value != SKIP {
            io.bb_write(register, value);
        }
    }
    Ok(())
}

/// Écrit la table de la voie `path`.
pub fn load_radio(io: &impl Phy, path: u32, table: &[(u32, u32)], chip: Chip) -> Result {
    for (register, value) in select(table, chip).ok_or(unknown(chip))? {
        io.radio_write(path, register, RFREG_MASK, value);
    }
    Ok(())
}

pub fn unknown(chip: Chip) -> Failure {
    Failure { step: UNKNOWN, register: 0, value: u32::from(chip.rfe_type) << 16 | u32::from(chip.revision) }
}

#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use super::*;

    /// Une table à quatre variantes : type 1 révisions 0 et 1, type 2 toute
    /// révision, et tout type révision 3.
    const TABLE: [(u32, u32); 14] = [
        (0xF001_0000, 0),
        (0xF001_0001, 0),
        (0xF002_00FF, 0),
        (0xF0FF_0003, 0),
        (0x10, 1),
        (0x8001_0000, 0),
        (0x4000_0000, 0),
        (0x20, 10),
        (0x9001_0001, 0),
        (0x4000_0000, 0),
        (0x20, 11),
        (0xA000_0000, 0),
        (0x20, 99),
        (0xB000_0000, 0),
    ];

    fn chosen(rfe_type: u8, revision: u8) -> Vec<(u32, u32)> {
        select(&TABLE, Chip { rfe_type, revision }).unwrap().collect()
    }

    #[test]
    fn a_card_gets_its_own_variant() {
        assert_eq!(chosen(1, 0), [(0x10, 1), (0x20, 10)]);
        assert_eq!(chosen(1, 1), [(0x10, 1), (0x20, 11)]);
        // Une révision inconnue de ce type : la dernière connue.
        assert_eq!(chosen(1, 2), [(0x10, 1), (0x20, 11)]);
        // Le type 2 existe, mais cette table n'a rien de particulier pour lui.
        assert_eq!(chosen(2, 1), [(0x10, 1), (0x20, 99)]);
        assert_eq!(chosen(9, 1), [(0x10, 1), (0x20, 99)]);
    }

    #[test]
    fn a_type_without_settings_is_refused() {
        assert!(select(&TABLE[..3], Chip { rfe_type: 9, revision: 1 }).is_none());
    }
}
