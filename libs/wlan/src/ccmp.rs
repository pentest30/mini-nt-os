//! CCMP : chaque trame de données chiffrée par AES, avec un numéro qui ne sert
//! qu'une fois (IEEE 802.11 §12.5.3).

use alloc::vec::Vec;

use crate::crypto::{open, seal, Aes, AES_BYTES, MIC_BYTES, NONCE_BYTES};
use crate::frame::{Frame, HEADER_BYTES, PROTECTED};

/// Le numéro et l'index de la clé, entre l'en-tête et les données.
const PREFIX_BYTES: usize = 8;
/// Le bit qui dit que le numéro a six octets.
const EXTENDED: u8 = 0x20;
/// Les priorités, et une file pour les trames qui n'en ont pas.
const QUEUES: usize = 17;
/// Le dernier numéro : après lui, la clé ne sert plus.
const LAST_NUMBER: u64 = (1 << 48) - 1;

/// Une clé d'émission. Une seule valeur vit par clé installée : la copier
/// ferait servir deux fois un numéro.
pub struct Sender {
    aes: Aes,
    number: u64,
}

impl Sender {
    pub fn new(key: &[u8; AES_BYTES]) -> Self {
        Self { aes: Aes::new(key), number: 0 }
    }

    /// Ajoute `body` chiffré à `frame`, un en-tête de 24 octets ; faux si la
    /// clé est usée.
    #[must_use]
    pub fn seal(&mut self, frame: &mut Vec<u8>, body: &[u8]) -> bool {
        if self.number == LAST_NUMBER {
            return false;
        }
        self.number += 1;
        frame[1] |= PROTECTED;
        let associated = associated(frame, None);
        let nonce = nonce(&frame[10..16], 0, self.number);
        let [low, second, rest @ ..] = self.number.to_le_bytes();
        frame.extend_from_slice(&[low, second, 0, EXTENDED, rest[0], rest[1], rest[2], rest[3]]);
        let at = frame.len();
        frame.extend_from_slice(body);
        let code = seal(&self.aes, &nonce, &associated, &mut frame[at..]);
        frame.extend_from_slice(&code);
        true
    }
}

/// Une clé de réception et, par priorité, le dernier numéro reçu.
pub struct Receiver {
    key: [u8; AES_BYTES],
    aes: Aes,
    numbers: [u64; QUEUES],
}

impl Receiver {
    /// `number` : ce qui a déjà été émis avec cette clé.
    pub fn new(key: &[u8; AES_BYTES], number: u64) -> Self {
        Self { key: *key, aes: Aes::new(key), numbers: [number; QUEUES] }
    }

    pub fn has(&self, key: &[u8; AES_BYTES]) -> bool {
        self.key == *key
    }

    /// Les données de `frame` ; `None` si elle n'est pas de cette clé, a été
    /// changée, ou a déjà été reçue.
    pub fn open(&mut self, frame: &Frame) -> Option<Vec<u8>> {
        let (prefix, sealed) = frame.body.split_first_chunk::<PREFIX_BYTES>()?;
        if prefix[3] & EXTENDED == 0 {
            return None;
        }
        let number = u64::from_le_bytes([prefix[0], prefix[1], prefix[4], prefix[5], prefix[6], prefix[7], 0, 0]);
        let last = &mut self.numbers[frame.priority.map_or(QUEUES - 1, usize::from)];
        if number <= *last {
            return None;
        }
        let (data, code) = sealed.split_at_checked(sealed.len().checked_sub(MIC_BYTES)?)?;
        let mut data = data.to_vec();
        let nonce = nonce(&frame.from, frame.priority.unwrap_or(0), number);
        if !open(&self.aes, &nonce, &associated(frame.header, frame.priority), &mut data, code) {
            return None;
        }
        *last = number;
        Some(data)
    }
}

/// L'index de la clé d'une trame chiffrée.
pub fn key_index(body: &[u8]) -> Option<u8> {
    body.get(3).map(|byte| byte >> 6)
}

fn nonce(from: &[u8], priority: u8, number: u64) -> [u8; NONCE_BYTES] {
    let mut nonce = [priority; NONCE_BYTES];
    nonce[1..7].copy_from_slice(from);
    nonce[7..].copy_from_slice(&number.to_be_bytes()[2..]);
    nonce
}

/// Ce que le code protège de l'en-tête : sans ce qui change d'un essai à
/// l'autre.
fn associated(header: &[u8], priority: Option<u8>) -> Vec<u8> {
    let mut bytes = header[..HEADER_BYTES].to_vec();
    bytes[0] &= 0x8F;
    bytes[1] &= if priority.is_some() { 0x47 } else { 0xC7 };
    bytes.copy_within(4.., 2);
    bytes[20] &= 0x0F;
    bytes[21] = 0;
    bytes.truncate(22);
    bytes.extend(priority.iter().flat_map(|&priority| [priority, 0]));
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        text.split_whitespace().map(|byte| u8::from_str_radix(byte, 16).unwrap()).collect()
    }

    const KEY: &str = "c9 7c 1f 67 ce 37 11 85 51 4a 8a 19 f2 bd d5 2f";
    /// IEEE 802.11, annexe J.6.4 (RFC 3610 n'en a pas l'en-tête).
    const HEADER: &str = "08 48 c3 2c 0f d2 e1 28 a5 7c 50 30 f1 84 44 08 ab ae a5 b8 fc ba 80 33";
    const PREFIX: &str = "0c e7 00 20 76 97 03 b5";
    const PLAIN: &str = "f8 ba 1a 55 d0 2f 85 ae 96 7b b6 2f b6 cd a8 eb 7e 78 a0 50";
    const SEALED: &str = "f3 d0 a2 fe 9a 3d bf 23 42 a6 43 e4 32 46 e8 0c 3c 04 d0 19 78 45 ce 0b 16 f9 76 23";

    #[test]
    fn the_frame_of_the_standard() {
        let key = hex(KEY).try_into().unwrap();
        // Cette trame n'a ni sens « du réseau » ni sens « vers lui ».
        let number = 0xB503_9776_E70C;
        let mut sender = Sender { aes: Aes::new(&key), number: number - 1 };
        let mut frame = hex(HEADER);
        assert!(sender.seal(&mut frame, &hex(PLAIN)));
        assert_eq!(frame, [hex(HEADER), hex(PREFIX), hex(SEALED)].concat());

        let parsed = Frame {
            kind: 8,
            flags: 0x48,
            to: frame[4..10].try_into().unwrap(),
            from: frame[10..16].try_into().unwrap(),
            third: frame[16..22].try_into().unwrap(),
            sequence: 0,
            priority: None,
            header: &frame[..24],
            body: &frame[24..],
        };
        let mut receiver = Receiver::new(&key, 0);
        assert_eq!(receiver.open(&parsed), Some(hex(PLAIN)));
        assert_eq!(receiver.open(&parsed), None, "played again");
        for length in 0..parsed.body.len() {
            assert_eq!(Receiver::new(&key, 0).open(&Frame { body: &parsed.body[..length], ..parsed }), None);
        }
    }

    #[test]
    fn a_worn_key_sends_nothing() {
        let mut sender = Sender { aes: Aes::new(&[0; 16]), number: LAST_NUMBER };
        assert!(!sender.seal(&mut std::vec![0; 24], b"data"));
    }
}
