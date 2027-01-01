// SPDX-License-Identifier: BSD-3-Clause
//! Ce que l'usine a écrit dans la carte : son adresse, son type d'antenne, son
//! pays (`efuse.c`).

use crate::io::{prepare, Access, Failure, Result};
use crate::regs::*;

/// L'efuse tel qu'il est gravé, et une fois ses blocs remis en place.
const PHYSICAL_BYTES: usize = 1216;
const LOGICAL_BYTES: usize = 2048;
/// Le contrôle de sécurité, devant les blocs.
const SECURITY_BYTES: usize = 4;

/// Où sont les champs (`struct rtw8852bx_efuse`).
const CRYSTAL: usize = 0x2B9;
const RFE_TYPE: usize = 0x2CA;
const COUNTRY: usize = 0x2CB;
/// Les écarts de réception des bandes : 2,4 GHz (OFDM, CCK), puis trois de
/// 5 GHz.
const OFFSETS: [usize; 5] = [0x2D4, 0x2D6, 0x2D8, 0x2DA, 0x2DC];
const ADDRESS: usize = 0x400;
/// Ce que l'usine a mesuré de la puce elle-même, hors des blocs (`phycap`) :
/// la compensation des gains, par voie ; d'abord celle de la bande 2,4 GHz.
const COMPENSATION: [[usize; 4]; 2] = [[0x5BB, 0x5BA, 0x5B9, 0x5B8], [0x590, 0x58F, 0x58E, 0x58D]];

/// La révision A de la puce se lit en rafale.
const REVISION_A: u8 = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Efuse {
    pub address: [u8; 6],
    pub rfe_type: u8,
    pub crystal: u8,
    pub country: [u8; 2],
    /// De combien la force mesurée par chaque voie s'écarte de la vraie, en
    /// 2,4 GHz ; `None` : rien de gravé.
    pub offsets: Option<[Offsets; 2]>,
    /// La correction du gain de chaque voie.
    pub compensation: Option<[i8; 2]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offsets {
    pub ofdm: i8,
    pub cck: i8,
}

/// Lit l'efuse d'une carte allumée, de révision `revision`.
pub fn read(io: &impl Access, revision: u8) -> Result<Efuse> {
    let mut physical = [0; PHYSICAL_BYTES];
    let mut compensation = [[0; 4]; 2];
    open(io, revision);
    let factory = compensation.iter_mut().flatten().zip(COMPENSATION.iter().flatten().copied());
    let read = physical.iter_mut().zip(0..).chain(factory).try_for_each(|(byte, address)| {
        *byte = read_byte(io, address)?;
        Ok(())
    });
    close(io, revision);
    read?;
    let logical = unfold(&physical).ok_or(Failure { step: "efuse: a block outside the map", register: 0, value: 0 })?;
    let efuse = Efuse {
        address: core::array::from_fn(|i| logical[ADDRESS + i]),
        rfe_type: logical[RFE_TYPE],
        crystal: logical[CRYSTAL],
        country: [logical[COUNTRY], logical[COUNTRY + 1]],
        offsets: offsets(OFFSETS.map(|at| logical[at])),
        compensation: compensation
            .iter()
            .flatten()
            .any(|&byte| byte != 0xFF)
            .then(|| compensation.map(|path| low(path[0]))),
    };
    // Rien de gravé, ou une adresse de groupe : ce n'est pas celle d'une carte.
    if efuse.address == [0; 6] || efuse.address[0] & 1 != 0 {
        let value = u32::from_be_bytes(core::array::from_fn(|i| efuse.address[i]));
        return Err(Failure { step: "efuse: no station address", register: ADDRESS as u32, value });
    }
    Ok(efuse)
}

fn read_byte(io: &impl Access, address: usize) -> Result<u8> {
    io.write32(R_AX_EFUSE_CTRL, prepare(B_AX_EF_ADDR_MASK, address as u32) & !B_AX_EF_RDY);
    io.wait32("efuse", R_AX_EFUSE_CTRL, (1, 100_000), |v| v & B_AX_EF_RDY != 0).map(|value| value as u8)
}

/// Un octet tient deux écarts signés de quatre bits : la voie A en haut, la B
/// en bas (`_decode_efuse_gain`).
fn high(byte: u8) -> i8 {
    byte as i8 >> 4
}

fn low(byte: u8) -> i8 {
    (byte << 4) as i8 >> 4
}

fn offsets(bytes: [u8; 5]) -> Option<[Offsets; 2]> {
    let [ofdm, cck, ..] = bytes;
    bytes
        .iter()
        .any(|&byte| byte != 0xFF)
        .then(|| [Offsets { ofdm: high(ofdm), cck: high(cck) }, Offsets { ofdm: low(ofdm), cck: low(cck) }])
}

fn open(io: &impl Access, revision: u8) {
    io.set8(R_AX_PMC_DBG_CTRL2, B_AX_SYSON_DIS_PMCR_AX_WRMSK);
    io.set16(R_AX_SYS_ISO_CTRL, B_AX_PWC_EV2EF_B14);
    io.pause(1000);
    io.set16(R_AX_SYS_ISO_CTRL, B_AX_PWC_EV2EF_B15);
    io.clear16(R_AX_SYS_ISO_CTRL, B_AX_ISO_EB2CORE);
    if revision == REVISION_A {
        io.set32(R_AX_EFUSE_CTRL_1_V1, B_AX_EF_BURST);
    }
}

fn close(io: &impl Access, revision: u8) {
    if revision == REVISION_A {
        io.clear32(R_AX_EFUSE_CTRL_1_V1, B_AX_EF_BURST);
    }
    io.set16(R_AX_SYS_ISO_CTRL, B_AX_ISO_EB2CORE);
    io.clear16(R_AX_SYS_ISO_CTRL, B_AX_PWC_EV2EF_B15);
    io.pause(1000);
    io.clear16(R_AX_SYS_ISO_CTRL, B_AX_PWC_EV2EF_B14);
    io.clear8(R_AX_PMC_DBG_CTRL2, B_AX_SYSON_DIS_PMCR_AX_WRMSK);
}

/// Remet en place les blocs de l'efuse : un en-tête de deux octets (le numéro
/// du bloc, quels mots suivent), puis les mots présents.
fn unfold(physical: &[u8; PHYSICAL_BYTES]) -> Option<[u8; LOGICAL_BYTES]> {
    let end = PHYSICAL_BYTES - SECURITY_BYTES;
    let mut logical = [0xFF; LOGICAL_BYTES];
    let mut from = SECURITY_BYTES;
    while from < end {
        let (first, second) = (physical[from], physical[from + 1]);
        if first == 0xFF || second == 0xFF {
            break;
        }
        let block = usize::from(first & 0x0F) << 4 | usize::from(second >> 4);
        from += 2;
        // Un bit à zéro : le mot est là.
        for word in (0..4).filter(|word| second & 1 << word == 0) {
            if from + 2 > end {
                return None;
            }
            let to = block * 8 + word * 2;
            logical.get_mut(to..to + 2)?.copy_from_slice(&physical[from..from + 2]);
            from += 2;
        }
    }
    Some(logical)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Un efuse qui grave `bytes` en `at`, par blocs de huit octets entiers.
    pub(crate) fn engraved(pieces: &[(usize, [u8; 8])]) -> [u8; PHYSICAL_BYTES] {
        let mut physical = [0xFF; PHYSICAL_BYTES];
        let mut to = SECURITY_BYTES;
        for (at, bytes) in pieces {
            let block = at / 8;
            physical[to] = (block >> 4) as u8;
            physical[to + 1] = (block << 4) as u8;
            physical[to + 2..to + 10].copy_from_slice(bytes);
            to += 10;
        }
        physical
    }

    #[test]
    fn blocks_go_back_to_their_place() {
        let physical = engraved(&[(0x400, [1, 2, 3, 4, 5, 6, 7, 8]), (0x2C8, [9; 8])]);
        let logical = unfold(&physical).unwrap();
        assert_eq!(logical[0x400..0x408], [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(logical[RFE_TYPE], 9);
        assert_eq!(logical[0], 0xFF);
    }

    #[test]
    fn only_the_words_present_are_read() {
        let mut physical = [0xFF; PHYSICAL_BYTES];
        // Le bloc 1, ses mots 0 et 2 ; puis le bloc 2, son mot 3.
        physical[4..16].copy_from_slice(&[0, 0x1A, 0xA0, 0xA1, 0xA2, 0xA3, 0, 0x27, 0xB0, 0xB1, 0xFF, 0xFF]);
        let logical = unfold(&physical).unwrap();
        assert_eq!(logical[8..16], [0xA0, 0xA1, 0xFF, 0xFF, 0xA2, 0xA3, 0xFF, 0xFF]);
        assert_eq!(logical[22..24], [0xB0, 0xB1]);
    }

    #[test]
    fn an_offset_has_four_bits_and_a_sign() {
        let [a, b] = offsets([0x7F, 0x80, 0xFF, 0xFF, 0xFF]).unwrap();
        assert_eq!((a.ofdm, a.cck, b.ofdm, b.cck), (7, -8, -1, 0));
        // Rien de gravé pour cette bande, mais pour une autre.
        assert_eq!(offsets([0xFF, 0xFF, 0x11, 0xFF, 0xFF]).unwrap()[0], Offsets { ofdm: -1, cck: -1 });
        assert_eq!(offsets([0xFF; 5]), None);
    }

    #[test]
    fn a_block_cut_by_the_end_is_refused() {
        let mut physical = [0; PHYSICAL_BYTES];
        // Des blocs vides jusqu'à la fin, puis un entier qui n'y tient pas.
        for pair in physical[SECURITY_BYTES..].chunks_exact_mut(2) {
            pair.copy_from_slice(&[0, 0x0F]);
        }
        physical[PHYSICAL_BYTES - SECURITY_BYTES - 2..][..2].copy_from_slice(&[0, 0]);
        assert!(unfold(&physical).is_none());
    }
}
