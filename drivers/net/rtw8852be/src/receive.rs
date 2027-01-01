// SPDX-License-Identifier: BSD-3-Clause
//! Ce que la carte reçoit : les tampons de son anneau, les trames qui y sont,
//! et la force à laquelle elle les a entendues (`pci.c`, `core.c`, `txrx.h`).

use crate::io::{extract, Access};
use crate::pcie::{self, Memory};
use crate::regs::*;

/// La plus longue trame gardée ; une plus longue n'est pas une annonce de
/// réseau.
pub const FRAME_BYTES: usize = 2400;
/// Ce que la carte met devant chaque tampon.
const BUFFER_HEADER: usize = 4;
/// Le descripteur d'un paquet, court ou long.
const SHORT: usize = 16;
const LONG: usize = 32;
/// La somme de contrôle, derrière chaque trame.
const CHECKSUM: usize = 4;

/// Les genres de paquets qu'on lit (`RTW89_CORE_RX_TYPE_*`).
const FRAME: u32 = 0;
const STATUS: u32 = 1;

/// Un tampon de l'anneau, lu.
#[derive(Debug, PartialEq, Eq)]
enum Packet {
    /// Une trame entière : où elle est, et son numéro (0 à 7).
    Frame { from: usize, bytes: usize, number: u32 },
    /// Le compte rendu d'une réception.
    Status { from: usize, bytes: usize, number: u32, mac: bool },
    /// Rien pour nous, ou rien de juste.
    Other,
}

/// Lit le début d'un tampon.
fn packet(word: impl Fn(usize) -> u32, size: usize) -> Packet {
    let header = word(0);
    let whole = RTW89_PCI_RXBD_FS | RTW89_PCI_RXBD_LS;
    if header & whole != whole {
        return Packet::Other;
    }
    let written = extract(RTW89_PCI_RXBD_WRITE_SIZE, header) as usize;
    let [first, second, last] = [0, 4, 12].map(|at| word(BUFFER_HEADER + at));
    let bytes = extract(AX_RXD_RPKT_LEN_MASK, first) as usize;
    let descriptor = if first & AX_RXD_LONG_RXD != 0 { LONG } else { SHORT };
    let skipped = extract(AX_RXD_SHIFT_MASK, first) * 2 + extract(AX_RXD_DRV_INFO_SIZE_MASK, first) * 8;
    let from = BUFFER_HEADER + descriptor + skipped as usize;
    if from + bytes > written || written > size {
        return Packet::Other;
    }
    let number = extract(AX_RXD_PPDU_CNT_MASK, second);
    match extract(AX_RXD_RPKT_TYPE_MASK, first) {
        FRAME if bytes > CHECKSUM && last & (AX_RXD_CRC32_ERR | AX_RXD_ICV_ERR) == 0 => {
            Packet::Frame { from, bytes: bytes - CHECKSUM, number }
        }
        STATUS => Packet::Status { from, bytes, number, mac: first & AX_RXD_MAC_INFO_VLD != 0 },
        _ => Packet::Other,
    }
}

/// La force d'une réception, en dBm : la meilleure des deux antennes. `word`
/// lit le compte rendu, de `bytes` octets ; `mac` : la MAC a mis le sien
/// devant (`rtw89_core_rx_process_mac_ppdu`).
fn strength(word: impl Fn(usize) -> u32, bytes: usize, mac: bool) -> Option<i8> {
    const STATUS_HEADER: usize = 8;
    let mut from = 0;
    if mac && bytes >= 8 {
        let (first, second) = (word(0), word(4));
        let users = extract(RTW89_RXINFO_W0_USR_NUM, first) as usize;
        from = 8 + users.next_multiple_of(2) * 4 + extract(RTW89_RXINFO_W1_PLCP_LEN, second) as usize * 8;
        if first & RTW89_RXINFO_W0_RX_CNT_VLD != 0 {
            from += RTW89_PPDU_MAC_RX_CNT_SIZE as usize;
        }
    }
    if from + STATUS_HEADER > bytes {
        return None;
    }
    let (first, second) = (word(from), word(from + 4));
    let told = extract(RTW89_PHY_STS_HDR_W0_LEN, first) as usize * 8;
    if first & RTW89_PHY_STS_HDR_W0_VALID == 0 || told != bytes - from {
        return None;
    }
    let raw = extract(RTW89_PHY_STS_HDR_W1_RSSI_A, second).max(extract(RTW89_PHY_STS_HDR_W1_RSSI_B, second));
    // Des demi-décibels au-dessus de -110 dBm (`RTW89_RSSI_RAW_TO_DBM`).
    Some((raw >> 1) as i8 - 110)
}

/// L'anneau de réception, et la dernière trame, en attente de sa force : la
/// carte la dit dans le paquet suivant.
pub struct Receiver<'a> {
    memory: &'a Memory,
    next: usize,
    frame: [u8; FRAME_BYTES],
    waiting: Option<(usize, u32)>,
    heard: u32,
}

impl<'a> Receiver<'a> {
    pub(crate) fn new(memory: &'a Memory) -> Self {
        Self { memory, next: 0, frame: [0; FRAME_BYTES], waiting: None, heard: 0 }
    }

    /// Combien de paquets la carte a donnés, lus ou non.
    pub fn heard(&self) -> u32 {
        self.heard
    }

    /// Donne à `hear` les trames reçues, sans leur somme de contrôle, avec
    /// leur force en dBm quand la carte l'a dite, et rend les tampons.
    pub(crate) fn poll(&mut self, io: &impl Access, hear: &mut impl FnMut(&[u8], Option<i8>)) {
        // Une carte absente dit des uns partout : pas plus d'un tour.
        for _ in 0..pcie::RECEIVE_ENTRIES {
            let filled = extract(TXBD_HW_IDX_MASK, io.read32(R_AX_RXQ_RXBD_IDX)) as usize;
            if filled == self.next || filled >= pcie::RECEIVE_ENTRIES {
                return;
            }
            // Le tampon se lit après l'index qui l'annonce.
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            self.take(hear);
            self.next = (self.next + 1) % pcie::RECEIVE_ENTRIES;
            io.write16(R_AX_RXQ_RXBD_IDX, self.next as u16);
        }
    }

    /// Lit le tampon `next`.
    fn take(&mut self, hear: &mut impl FnMut(&[u8], Option<i8>)) {
        self.heard = self.heard.wrapping_add(1);
        let buffer = pcie::receive_buffer(self.memory, self.next);
        match packet(|at| buffer.read32(at), RTW89_PCI_RX_BUF_SIZE as usize) {
            Packet::Frame { from, bytes, number } => {
                self.release(hear, None);
                if bytes <= FRAME_BYTES {
                    buffer.copy_out(from, &mut self.frame[..bytes]);
                    self.waiting = Some((bytes, number));
                }
            }
            Packet::Status { from, bytes, number, mac }
                if self.waiting.is_some_and(|(_, waiting)| waiting == number) =>
            {
                let word = |at| {
                    let mut word = [0; 4];
                    buffer.copy_out(from + at, &mut word);
                    u32::from_le_bytes(word)
                };
                self.release(hear, strength(word, bytes, mac));
            }
            _ => {}
        }
    }

    /// Donne la trame en attente.
    pub(crate) fn release(&mut self, hear: &mut impl FnMut(&[u8], Option<i8>), signal: Option<i8>) {
        if let Some((bytes, _)) = self.waiting.take() {
            hear(&self.frame[..bytes], signal);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::vec::Vec;

    use super::*;
    use crate::io::prepare;

    /// Le tampon d'un paquet de genre `kind`, tel que la carte l'écrit.
    pub(crate) fn buffer(kind: u32, number: u32, long: bool, first: u32, last: u32, body: &[u8]) -> Vec<u8> {
        // Deux octets de décalage, huit d'information du pilote.
        let descriptor = if long { LONG } else { SHORT };
        let mut bytes = std::vec![0; BUFFER_HEADER + descriptor + 2 + 8];
        let mut put = |at: usize, value: u32| bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        put(
            BUFFER_HEADER,
            prepare(AX_RXD_RPKT_LEN_MASK, body.len() as u32)
                | prepare(AX_RXD_SHIFT_MASK, 1)
                | prepare(AX_RXD_RPKT_TYPE_MASK, kind)
                | prepare(AX_RXD_DRV_INFO_SIZE_MASK, 1)
                | prepare(AX_RXD_LONG_RXD, u32::from(long))
                | first,
        );
        put(BUFFER_HEADER + 4, prepare(AX_RXD_PPDU_CNT_MASK, number));
        put(BUFFER_HEADER + 12, last);
        bytes.extend_from_slice(body);
        let header = RTW89_PCI_RXBD_FS | RTW89_PCI_RXBD_LS | bytes.len() as u32;
        bytes[..4].copy_from_slice(&header.to_le_bytes());
        bytes
    }

    /// Le compte rendu d'une réception entendue à `raw` par chaque antenne,
    /// derrière celui de la MAC.
    pub(crate) fn status(raw: [u8; 2], users: u32, counts: bool) -> Vec<u8> {
        let mut body = Vec::new();
        let first = users | if counts { RTW89_RXINFO_W0_RX_CNT_VLD } else { 0 };
        body.extend_from_slice(&first.to_le_bytes());
        body.extend_from_slice(&prepare(RTW89_RXINFO_W1_PLCP_LEN, 2).to_le_bytes());
        body.resize(8 + users.next_multiple_of(2) as usize * 4 + if counts { 96 } else { 0 } + 16, 0);
        let length = prepare(RTW89_PHY_STS_HDR_W0_LEN, 3) | RTW89_PHY_STS_HDR_W0_VALID;
        body.extend_from_slice(&length.to_le_bytes());
        body.extend_from_slice(&[raw[0], raw[1], 0, 0]);
        body.resize(body.len() + 16, 0);
        body
    }

    fn word(bytes: &[u8]) -> impl Fn(usize) -> u32 + '_ {
        |at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    #[test]
    fn a_frame_is_found_behind_its_descriptor() {
        for long in [false, true] {
            let bytes = buffer(FRAME, 5, long, 0, 0, &[7; 30]);
            let from = bytes.len() - 30;
            assert_eq!(packet(word(&bytes), 11_494), Packet::Frame { from, bytes: 26, number: 5 });
        }
    }

    #[test]
    fn a_damaged_or_cut_packet_is_left() {
        for last in [AX_RXD_CRC32_ERR, AX_RXD_ICV_ERR] {
            assert_eq!(packet(word(&buffer(FRAME, 0, false, 0, last, &[0; 30])), 11_494), Packet::Other);
        }
        // Le descripteur annonce plus que le tampon n'a reçu.
        let mut bytes = buffer(FRAME, 0, false, 0, 0, &[0; 30]);
        let short = word(&bytes)(0) - 1;
        bytes[..4].copy_from_slice(&short.to_le_bytes());
        assert_eq!(packet(word(&bytes), 11_494), Packet::Other);
        // Un morceau d'une trame plus longue que son tampon.
        let mut bytes = buffer(FRAME, 0, false, 0, 0, &[0; 30]);
        bytes[1] &= !0x40;
        assert_eq!(packet(word(&bytes), 11_494), Packet::Other);
        assert_eq!(packet(|_| u32::MAX, 11_494), Packet::Other);
    }

    #[test]
    fn the_strength_is_that_of_the_best_antenna() {
        for (users, counts) in [(0, false), (1, false), (2, true), (3, true)] {
            let body = status([60, 100], users, counts);
            assert_eq!(strength(word(&body), body.len(), true), Some(-60));
            assert_eq!(strength(word(&body), body.len() - 8, true), None, "a length that does not match");
        }
        let body = status([60, 100], 0, false);
        let alone = &body[24..];
        assert_eq!(strength(word(alone), alone.len(), false), Some(-60));
        assert_eq!(strength(word(&[0; 8]), 8, false), None);
        assert_eq!(strength(word(&[0; 8]), 4, false), None);
    }
}
