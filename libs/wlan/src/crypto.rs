//! Ce que WPA2 demande de cryptographie : SHA-1, HMAC, la dérivation des clés,
//! AES-128, l'enveloppe de clés et CCM. Écrit ici d'après les normes publiques
//! (FIPS 180-4, FIPS 197, RFC 2104, 2898, 3394 et 3610) : l'ADR-016 n'admet pas
//! de crate de chiffrement, et celles de Rust se servent du SSE, que le noyau
//! ne touche pas.
//!
//! AES lit une table : le temps d'un bloc peut dépendre de la clé, pour qui
//! mesure le cache du même processeur. Un voisin du réseau ne le voit pas.

/// Un condensé de SHA-1.
pub const DIGEST_BYTES: usize = 20;
const BLOCK_BYTES: usize = 64;

/// SHA-1, au fil des octets.
#[derive(Clone)]
pub struct Sha1 {
    state: [u32; 5],
    block: [u8; BLOCK_BYTES],
    length: u64,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self {
            state: [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0],
            block: [0; BLOCK_BYTES],
            length: 0,
        }
    }
}

impl Sha1 {
    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let at = (self.length % BLOCK_BYTES as u64) as usize;
            let (now, rest) = data.split_at(data.len().min(BLOCK_BYTES - at));
            self.block[at..at + now.len()].copy_from_slice(now);
            self.length += now.len() as u64;
            if at + now.len() == BLOCK_BYTES {
                self.compress();
            }
            data = rest;
        }
    }

    pub fn finish(mut self) -> [u8; DIGEST_BYTES] {
        let bits = self.length * 8;
        self.update(&[0x80]);
        while self.length % BLOCK_BYTES as u64 != 56 {
            self.update(&[0]);
        }
        self.update(&bits.to_be_bytes());
        let mut digest = [0; DIGEST_BYTES];
        for (bytes, word) in digest.chunks_exact_mut(4).zip(self.state) {
            bytes.copy_from_slice(&word.to_be_bytes());
        }
        digest
    }

    fn compress(&mut self) {
        let mut words = [0u32; 80];
        for (word, bytes) in words.iter_mut().zip(self.block.chunks_exact(4)) {
            *word = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        }
        for i in 16..80 {
            words[i] = (words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (i, word) in words.iter().enumerate() {
            let (mix, constant) = match i {
                0..20 => (b & c | !b & d, 0x5A82_7999),
                20..40 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..60 => (b & c | b & d | c & d, 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let next = a.rotate_left(5).wrapping_add(mix).wrapping_add(e).wrapping_add(constant).wrapping_add(*word);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, next);
        }
        for (state, value) in self.state.iter_mut().zip([a, b, c, d, e]) {
            *state = state.wrapping_add(value);
        }
    }
}

/// HMAC-SHA-1 : sa clé est absorbée une fois, pour PBKDF2 qui la reprend des
/// milliers de fois.
#[derive(Clone)]
pub struct Hmac {
    inner: Sha1,
    outer: Sha1,
}

impl Hmac {
    pub fn new(key: &[u8]) -> Self {
        let mut block = [0; BLOCK_BYTES];
        if key.len() > BLOCK_BYTES {
            let mut hash = Sha1::default();
            hash.update(key);
            block[..DIGEST_BYTES].copy_from_slice(&hash.finish());
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let (mut inner, mut outer) = (Sha1::default(), Sha1::default());
        inner.update(&block.map(|byte| byte ^ 0x36));
        outer.update(&block.map(|byte| byte ^ 0x5C));
        Self { inner, outer }
    }

    /// Le code de `pieces`, mises bout à bout.
    pub fn code(&self, pieces: &[&[u8]]) -> [u8; DIGEST_BYTES] {
        let (mut inner, mut outer) = (self.inner.clone(), self.outer.clone());
        for piece in pieces {
            inner.update(piece);
        }
        outer.update(&inner.finish());
        outer.finish()
    }
}

/// PBKDF2-HMAC-SHA1 : remplit `key` à partir de `password`.
pub fn pbkdf2(password: &[u8], salt: &[u8], rounds: u32, key: &mut [u8]) {
    let hmac = Hmac::new(password);
    for (index, part) in (1u32..).zip(key.chunks_mut(DIGEST_BYTES)) {
        let mut last = hmac.code(&[salt, &index.to_be_bytes()]);
        let mut sum = last;
        for _ in 1..rounds {
            last = hmac.code(&[&last]);
            for (sum, byte) in sum.iter_mut().zip(last) {
                *sum ^= byte;
            }
        }
        part.copy_from_slice(&sum[..part.len()]);
    }
}

/// La fonction pseudo-aléatoire de 802.11 (`PRF-n`, IEEE 802.11 §12.7.1.2).
pub fn prf(key: &[u8], label: &[u8], data: &[u8], out: &mut [u8]) {
    let hmac = Hmac::new(key);
    for (index, part) in (0u8..).zip(out.chunks_mut(DIGEST_BYTES)) {
        part.copy_from_slice(&hmac.code(&[label, &[0], data, &[index]])[..part.len()]);
    }
}

/// Deux codes sont-ils égaux, sans que le temps dise où ils diffèrent.
#[must_use]
pub fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && core::hint::black_box(a.iter().zip(b).fold(0, |all, (a, b)| all | (a ^ b))) == 0
}

pub const AES_BYTES: usize = 16;
type Block = [u8; AES_BYTES];
const ROUNDS: usize = 10;

const fn double(byte: u8) -> u8 {
    byte << 1 ^ if byte & 0x80 != 0 { 0x1B } else { 0 }
}

/// La table de substitution et son inverse, calculées à la compilation : les
/// puissances du générateur 3 et celles de son inverse se suivent.
const TABLES: ([u8; 256], [u8; 256]) = {
    let (mut forward, mut backward) = ([0; 256], [0; 256]);
    let (mut value, mut inverse) = (1u8, 1u8);
    loop {
        value ^= double(value);
        // Diviser par 3.
        inverse ^= inverse << 1;
        inverse ^= inverse << 2;
        inverse ^= inverse << 4;
        if inverse & 0x80 != 0 {
            inverse ^= 0x09;
        }
        let substitute = 0x63
            ^ inverse
            ^ inverse.rotate_left(1)
            ^ inverse.rotate_left(2)
            ^ inverse.rotate_left(3)
            ^ inverse.rotate_left(4);
        forward[value as usize] = substitute;
        backward[substitute as usize] = value;
        if value == 1 {
            break;
        }
    }
    forward[0] = 0x63;
    backward[0x63] = 0;
    (forward, backward)
};
static SUBSTITUTE: [u8; 256] = TABLES.0;
static RESTORE: [u8; 256] = TABLES.1;

/// AES avec une clé de 128 bits.
#[derive(Clone)]
pub struct Aes([Block; ROUNDS + 1]);

impl Aes {
    pub fn new(key: &Block) -> Self {
        let mut keys = [*key; ROUNDS + 1];
        let mut constant = 1;
        for round in 1..=ROUNDS {
            let old = keys[round - 1];
            let mut word = [13, 14, 15, 12].map(|i| SUBSTITUTE[usize::from(old[i])]);
            word[0] ^= constant;
            constant = double(constant);
            for i in 0..AES_BYTES {
                word[i % 4] ^= old[i];
                keys[round][i] = word[i % 4];
            }
        }
        Self(keys)
    }

    pub fn encrypt(&self, block: &mut Block) {
        add(block, &self.0[0]);
        for (round, key) in self.0.iter().enumerate().skip(1) {
            // Substituer et décaler les lignes : l'octet i vient de i + 5 × ligne.
            let old = *block;
            for (i, byte) in block.iter_mut().enumerate() {
                *byte = SUBSTITUTE[usize::from(old[(i + 4 * (i % 4)) % AES_BYTES])];
            }
            if round < ROUNDS {
                for column in block.chunks_exact_mut(4) {
                    mix(column);
                }
            }
            add(block, key);
        }
    }

    pub fn decrypt(&self, block: &mut Block) {
        for (round, key) in self.0.iter().enumerate().skip(1).rev() {
            add(block, key);
            if round < ROUNDS {
                for column in block.chunks_exact_mut(4) {
                    // L'inverse du mélange est son cube.
                    mix(column);
                    mix(column);
                    mix(column);
                }
            }
            let old = *block;
            for (i, byte) in old.iter().enumerate() {
                block[(i + 4 * (i % 4)) % AES_BYTES] = RESTORE[usize::from(*byte)];
            }
        }
        add(block, &self.0[0]);
    }
}

fn add(block: &mut Block, key: &Block) {
    for (byte, key) in block.iter_mut().zip(key) {
        *byte ^= key;
    }
}

fn mix(column: &mut [u8]) {
    let all = column[0] ^ column[1] ^ column[2] ^ column[3];
    let first = column[0];
    for i in 0..4 {
        let next = if i == 3 { first } else { column[i + 1] };
        column[i] ^= all ^ double(column[i] ^ next);
    }
}

/// Ouvre une enveloppe de clés (RFC 3394) sur place ; les clés sont
/// `wrapped[8..]`. Faux si l'enveloppe n'est pas de cette clé, ou est abîmée.
#[must_use]
pub fn unwrap_keys(key: &Block, wrapped: &mut [u8]) -> bool {
    let parts = wrapped.len() / 8;
    if !wrapped.len().is_multiple_of(8) || parts < 3 {
        return false;
    }
    let aes = Aes::new(key);
    let (check, keys) = wrapped.split_at_mut(8);
    for step in (1..=6 * (parts - 1)).rev() {
        let at = (step - 1) % (parts - 1) * 8;
        let mut block = [0; AES_BYTES];
        block[..8].copy_from_slice(check);
        block[8..].copy_from_slice(&keys[at..at + 8]);
        for (byte, count) in block[..8].iter_mut().zip((step as u64).to_be_bytes()) {
            *byte ^= count;
        }
        aes.decrypt(&mut block);
        check.copy_from_slice(&block[..8]);
        keys[at..at + 8].copy_from_slice(&block[8..]);
    }
    same(check, &[0xA6; 8])
}

/// Le code d'authenticité de CCMP.
pub const MIC_BYTES: usize = 8;
/// Le nonce de CCMP : la longueur d'un message tient en deux octets.
pub const NONCE_BYTES: usize = 13;

/// Chiffre `data` sur place ; rend le code qui le protège avec `header`.
pub fn seal(aes: &Aes, nonce: &[u8; NONCE_BYTES], header: &[u8], data: &mut [u8]) -> [u8; MIC_BYTES] {
    let code = authenticate(aes, nonce, header, data);
    count(aes, nonce, data);
    mask(aes, nonce, code)
}

/// Déchiffre `data` sur place ; faux si `code` n'est pas le sien : `data` n'a
/// alors aucun sens.
#[must_use]
pub fn open(aes: &Aes, nonce: &[u8; NONCE_BYTES], header: &[u8], data: &mut [u8], code: &[u8]) -> bool {
    count(aes, nonce, data);
    same(&mask(aes, nonce, authenticate(aes, nonce, header, data)), code)
}

/// CBC-MAC (RFC 3610) : un premier bloc avec le nonce et la longueur,
/// l'en-tête, puis les données, chacun complété par des zéros.
fn authenticate(aes: &Aes, nonce: &[u8; NONCE_BYTES], header: &[u8], data: &[u8]) -> Block {
    let mut state = [0; AES_BYTES];
    state[0] = 0x40 | ((MIC_BYTES as u8 - 2) / 2) << 3 | 1;
    state[1..14].copy_from_slice(nonce);
    state[14..].copy_from_slice(&(data.len() as u16).to_be_bytes());
    aes.encrypt(&mut state);
    let length = (header.len() as u16).to_be_bytes();
    let mut at = 0;
    for byte in length.iter().chain(header) {
        if at == AES_BYTES {
            aes.encrypt(&mut state);
            at = 0;
        }
        state[at] ^= byte;
        at += 1;
    }
    aes.encrypt(&mut state);
    for block in data.chunks(AES_BYTES) {
        for (state, byte) in state.iter_mut().zip(block) {
            *state ^= byte;
        }
        aes.encrypt(&mut state);
    }
    state
}

fn key_stream(aes: &Aes, nonce: &[u8; NONCE_BYTES], index: u16) -> Block {
    let mut block = [0; AES_BYTES];
    block[0] = 1;
    block[1..14].copy_from_slice(nonce);
    block[14..].copy_from_slice(&index.to_be_bytes());
    aes.encrypt(&mut block);
    block
}

fn count(aes: &Aes, nonce: &[u8; NONCE_BYTES], data: &mut [u8]) {
    for (index, part) in (1..).zip(data.chunks_mut(AES_BYTES)) {
        for (byte, key) in part.iter_mut().zip(key_stream(aes, nonce, index)) {
            *byte ^= key;
        }
    }
}

fn mask(aes: &Aes, nonce: &[u8; NONCE_BYTES], code: Block) -> [u8; MIC_BYTES] {
    let stream = key_stream(aes, nonce, 0);
    core::array::from_fn(|i| code[i] ^ stream[i])
}

#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits.chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()).collect()
    }

    fn block(text: &str) -> Block {
        hex(text).try_into().unwrap()
    }

    /// Les exemples de FIPS 180.
    #[test]
    fn sha1_of_the_standard() {
        for (text, digest) in [
            (&b"abc"[..], "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (b"", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "84983e441c3bd26ebaae4aa1f95129e5e54670f1"),
        ] {
            let mut whole = Sha1::default();
            whole.update(text);
            assert_eq!(whole.finish()[..], hex(digest));
            let mut pieces = Sha1::default();
            text.chunks(5).for_each(|piece| pieces.update(piece));
            assert_eq!(pieces.finish()[..], hex(digest));
        }
    }

    /// RFC 2202, cas 1, 2 et 6 (une clé plus longue qu'un bloc).
    #[test]
    fn hmac_of_the_rfc() {
        assert_eq!(Hmac::new(&[0x0B; 20]).code(&[b"Hi There"])[..], hex("b617318655057264e28bc0b6fb378c8ef146be00"));
        assert_eq!(
            Hmac::new(b"Jefe").code(&[b"what do ya want ", b"for nothing?"])[..],
            hex("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79")
        );
        assert_eq!(
            Hmac::new(&[0xAA; 80]).code(&[b"Test Using Larger Than Block-Size Key - Hash Key First"])[..],
            hex("aa4ae5e15272d00e95705637ce8a3b55ed402112")
        );
    }

    /// IEEE 802.11, annexe J.4 : la clé d'un réseau d'après sa phrase.
    #[test]
    fn the_key_of_a_passphrase() {
        for (phrase, network, key) in [
            (&b"password"[..], &b"IEEE"[..], "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"),
            (b"ThisIsAPassword", b"ThisIsASSID", "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af"),
        ] {
            let mut got = [0; 32];
            pbkdf2(phrase, network, 4096, &mut got);
            assert_eq!(got[..], hex(key));
        }
    }

    /// IEEE 802.11, annexe J.3 : la fonction pseudo-aléatoire.
    #[test]
    fn the_pseudo_random_function() {
        let mut got = [0; 24];
        prf(&[0x0B; 20], b"prefix", b"Hi There", &mut got);
        assert_eq!(got[..], hex("bcd4c650b30b9684951829e0d75f9d54b862175ed9f00606"));
    }

    /// FIPS 197, annexes B et C.1.
    #[test]
    fn aes_of_the_standard() {
        for (key, plain, cipher) in [
            (
                "2b7e151628aed2a6abf7158809cf4f3c",
                "3243f6a8885a308d313198a2e0370734",
                "3925841d02dc09fbdc118597196a0b32",
            ),
            (
                "000102030405060708090a0b0c0d0e0f",
                "00112233445566778899aabbccddeeff",
                "69c4e0d86a7b0430d8cdb78070b4c55a",
            ),
        ] {
            let aes = Aes::new(&block(key));
            let mut data = block(plain);
            aes.encrypt(&mut data);
            assert_eq!(data, block(cipher));
            aes.decrypt(&mut data);
            assert_eq!(data, block(plain));
        }
    }

    /// RFC 3394, 4.1.
    #[test]
    fn an_envelope_of_keys() {
        let key = block("000102030405060708090a0b0c0d0e0f");
        let wrapped = hex("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5");
        let mut open = wrapped.clone();
        assert!(unwrap_keys(&key, &mut open));
        assert_eq!(open[8..], hex("00112233445566778899aabbccddeeff"));
        let mut damaged = wrapped;
        damaged[20] ^= 1;
        assert!(!unwrap_keys(&key, &mut damaged));
        assert!(!unwrap_keys(&key, &mut [0; 16]));
        assert!(!unwrap_keys(&key, &mut [0; 25]));
    }

    /// RFC 3610, vecteurs 1 et 2.
    #[test]
    fn ccm_of_the_rfc() {
        let aes = Aes::new(&block("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"));
        for (nonce, last, sealed) in [
            ("00000003020100a0a1a2a3a4a5", 0x1E, "588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0"),
            ("00000004030201a0a1a2a3a4a5", 0x1F, "72c91a36e135f8cf291ca894085c87e3cc15c439c9e43a3ba091d56e10400916"),
        ] {
            let nonce = hex(nonce).try_into().unwrap();
            let all: Vec<u8> = (0..=last).collect();
            let (header, plain) = all.split_at(8);
            let sealed = hex(sealed);
            let mut data = plain.to_vec();
            let code = seal(&aes, &nonce, header, &mut data);
            assert_eq!([&data[..], &code].concat(), sealed);
            assert!(open(&aes, &nonce, header, &mut data, &code));
            assert_eq!(data, plain);
            let mut data = sealed[..plain.len()].to_vec();
            assert!(!open(&aes, &nonce, &header[1..], &mut data, &code), "another header");
        }
    }
}
