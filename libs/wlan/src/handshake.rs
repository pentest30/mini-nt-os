//! L'échange en quatre messages (IEEE 802.11 §12.7.6) : le point d'accès et la
//! station se prouvent qu'ils ont la même phrase sans la dire, en tirent les
//! clés de leurs trames, et la station reçoit la clé du groupe. Plus tard, le
//! point d'accès change celle-ci en deux messages.

use alloc::vec::Vec;

use crate::crypto::{pbkdf2, prf, same, unwrap_keys, Hmac, AES_BYTES};
use crate::frame::{elements, Address, SECURITY};
use crate::security::OURS;

/// La clé du réseau, tirée de sa phrase.
pub type NetworkKey = [u8; 32];

/// La clé d'un réseau d'après ce que la personne a tapé : 8 à 63 caractères,
/// ou les 64 chiffres de la clé elle-même. `None` si ce n'est ni l'un ni
/// l'autre. Seize mille SHA-1 : des millisecondes.
pub fn network_key(name: &[u8], phrase: &[u8]) -> Option<NetworkKey> {
    let mut key = [0; 32];
    match phrase.len() {
        8..=63 => pbkdf2(phrase, name, 4096, &mut key),
        64 => {
            for (byte, pair) in key.iter_mut().zip(phrase.as_chunks::<2>().0) {
                let digit = |c: u8| char::from(c).to_digit(16);
                *byte = (digit(pair[0])? << 4 | digit(pair[1])?) as u8;
            }
        }
        _ => return None,
    }
    Some(key)
}

/// Où sont les champs d'un message.
const KIND: usize = 1;
const LENGTH: usize = 2;
const DESCRIPTOR: usize = 4;
const INFORMATION: usize = 5;
const KEY_LENGTH: usize = 7;
const COUNTER: usize = 9;
const NONCE: usize = 17;
const NUMBER: usize = 65;
const CODE: usize = 81;
const DATA_LENGTH: usize = 97;
const DATA: usize = 99;
const CODE_BYTES: usize = 16;

/// Ce que dit le champ d'information.
const VERSION: u16 = 0x0007;
/// HMAC-SHA1 et AES, ce que veulent CCMP et une phrase.
const VERSION_AES: u16 = 2;
const PAIRWISE: u16 = 1 << 3;
const INSTALL: u16 = 1 << 6;
const ACKNOWLEDGE: u16 = 1 << 7;
const SIGNED: u16 = 1 << 8;
const SECURE: u16 = 1 << 9;
const ERROR: u16 = 1 << 10;
const REQUEST: u16 = 1 << 11;
const ENCRYPTED: u16 = 1 << 12;

type Nonce = [u8; 32];

/// Les clés d'un échange : signer les messages, ouvrir leurs données, chiffrer
/// les trames.
#[derive(Clone, PartialEq, Eq)]
struct Keys([u8; 48]);

impl Keys {
    /// Les deux adresses et les deux nombres dans leur ordre : chaque côté
    /// trouve les mêmes clés.
    fn derive(network: &NetworkKey, [a, b]: [Address; 2], [x, y]: [Nonce; 2]) -> Self {
        let data = [&a.min(b)[..], &a.max(b), &x.min(y), &x.max(y)].concat();
        let mut keys = Self([0; 48]);
        prf(network, b"Pairwise key expansion", &data, &mut keys.0);
        keys
    }

    fn part(&self, index: usize) -> [u8; AES_BYTES] {
        core::array::from_fn(|i| self.0[index * AES_BYTES + i])
    }

    fn signature(&self, message: &[u8]) -> [u8; CODE_BYTES] {
        let code = Hmac::new(&self.part(0)).code(&[&message[..CODE], &[0; CODE_BYTES], &message[CODE + CODE_BYTES..]]);
        core::array::from_fn(|i| code[i])
    }
}

/// La clé du groupe.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GroupKey {
    pub index: u8,
    pub key: [u8; AES_BYTES],
    /// Le numéro de la dernière trame émise avec elle.
    pub number: u64,
}

/// Ce qu'un message demande à la station.
#[derive(Default)]
pub struct Answer {
    /// Ce qu'elle répond, avant d'installer quoi que ce soit.
    pub reply: Vec<u8>,
    /// Une nouvelle clé pour ses propres trames.
    pub own: Option<[u8; AES_BYTES]>,
    pub group: Option<GroupKey>,
}

/// La station, pendant une association.
pub struct Handshake {
    network: NetworkKey,
    station: Address,
    access_point: Address,
    /// L'élément de sécurité de la balise : le troisième message le répète, et
    /// le signe.
    announced: Vec<u8>,
    ours: Nonce,
    theirs: Nonce,
    /// Les clés du dernier premier message, que rien ne prouve encore.
    candidate: Option<Keys>,
    /// Les clés prouvées : celles des trames.
    keys: Option<Keys>,
    /// Le compteur du dernier message prouvé.
    counter: Option<u64>,
}

impl Handshake {
    /// `nonce` est tiré au hasard, et ne sert qu'à cette association.
    pub fn new(network: NetworkKey, station: Address, access_point: Address, announced: &[u8], nonce: Nonce) -> Self {
        Self {
            network,
            station,
            access_point,
            announced: announced.to_vec(),
            ours: nonce,
            theirs: [0; 32],
            candidate: None,
            keys: None,
            counter: None,
        }
    }

    /// Le point d'accès a prouvé qu'il a la phrase.
    pub fn is_done(&self) -> bool {
        self.keys.is_some()
    }

    /// La station a répondu, et attend cette preuve.
    pub fn waits_for_proof(&self) -> bool {
        self.keys.is_none() && self.candidate.is_some()
    }

    /// Un message du point d'accès ; `None` s'il n'est pas valable : on
    /// l'oublie.
    pub fn hear(&mut self, message: &[u8]) -> Option<Answer> {
        let length = usize::from(u16::from_be_bytes(message.get(LENGTH..LENGTH + 2)?.try_into().ok()?));
        // Une trame courte peut être complétée : la longueur fait foi.
        let message = message.get(..length + DESCRIPTOR)?;
        let data_length = message.get(DATA_LENGTH..DATA)?;
        let data = message.get(DATA..)?.get(..u16::from_be_bytes([data_length[0], data_length[1]]).into())?;
        let information = u16::from_be_bytes([message[INFORMATION], message[INFORMATION + 1]]);
        if message[KIND] != 3
            || message[DESCRIPTOR] != 2
            || information & VERSION != VERSION_AES
            || information & ACKNOWLEDGE == 0
            || information & (ERROR | REQUEST) != 0
        {
            return None;
        }
        let counter = u64::from_be_bytes(message[COUNTER..NONCE].try_into().ok()?);
        if self.counter.is_some_and(|last| counter <= last) {
            return None;
        }
        if information & SIGNED == 0 {
            // Seul le premier n'est pas signé : il n'installe et ne cache rien.
            let first = information & (PAIRWISE | INSTALL | ENCRYPTED) == PAIRWISE;
            return first.then(|| self.first(message));
        }
        if information & SECURE == 0 || information & ENCRYPTED == 0 {
            return None;
        }
        let number = {
            let bytes = &message[NUMBER..NUMBER + 6];
            u64::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], 0, 0])
        };
        if information & PAIRWISE != 0 {
            if information & INSTALL == 0 {
                return None;
            }
            self.third(message, counter, data, number)
        } else {
            let keys = self.keys.as_ref()?;
            let data = opened(keys, message, data)?;
            let group = group_key(&data, number)?;
            self.counter = Some(counter);
            let reply = self.reply(self.keys.as_ref()?, message, SECURE, None);
            Some(Answer { reply, own: None, group: Some(group) })
        }
    }

    /// Le premier message : le nombre du point d'accès, sans signature.
    fn first(&mut self, message: &[u8]) -> Answer {
        self.theirs.copy_from_slice(&message[NONCE..NONCE + 32]);
        let keys = Keys::derive(&self.network, [self.station, self.access_point], [self.ours, self.theirs]);
        let reply = self.reply(&keys, message, PAIRWISE, Some(&self.ours));
        self.candidate = Some(keys);
        Answer { reply, ..Answer::default() }
    }

    /// Le troisième : il prouve la phrase, répète la sécurité annoncée et donne
    /// la clé du groupe.
    fn third(&mut self, message: &[u8], counter: u64, data: &[u8], number: u64) -> Option<Answer> {
        if message[NONCE..NONCE + 32] != self.theirs {
            return None;
        }
        let keys = self.candidate.clone()?;
        let data = opened(&keys, message, data)?;
        // Une balise forgée pour affaiblir la sécurité se voit ici.
        if elements(&data).find(|(id, _)| *id == SECURITY)?.1 != self.announced {
            return None;
        }
        let group = group_key(&data, number)?;
        self.counter = Some(counter);
        let reply = self.reply(&keys, message, PAIRWISE | SECURE, None);
        // Le même message renvoyé, parce que la réponse s'est perdue : la clé
        // reste, avec ses numéros. La réinstaller les ferait resservir.
        let own = (self.keys.as_ref() != Some(&keys)).then(|| keys.part(2));
        self.keys = Some(keys);
        Some(Answer { reply, own, group: Some(group) })
    }

    /// La réponse à `message`, signée ; avec `nonce`, c'est la deuxième : elle
    /// dit aussi la sécurité que la station a demandée.
    fn reply(&self, keys: &Keys, message: &[u8], information: u16, nonce: Option<&Nonce>) -> Vec<u8> {
        let mut reply = alloc::vec![0; DATA];
        reply[0] = message[0];
        reply[KIND] = 3;
        reply[DESCRIPTOR] = 2;
        reply[INFORMATION..KEY_LENGTH].copy_from_slice(&(VERSION_AES | SIGNED | information).to_be_bytes());
        reply[COUNTER..NONCE].copy_from_slice(&message[COUNTER..NONCE]);
        if let Some(nonce) = nonce {
            reply[NONCE..NONCE + 32].copy_from_slice(nonce);
            crate::frame::push(&mut reply, SECURITY, &OURS);
        }
        let data = (reply.len() - DATA) as u16;
        reply[DATA_LENGTH..DATA].copy_from_slice(&data.to_be_bytes());
        let length = (reply.len() - DESCRIPTOR) as u16;
        reply[LENGTH..DESCRIPTOR].copy_from_slice(&length.to_be_bytes());
        let code = keys.signature(&reply);
        reply[CODE..CODE + CODE_BYTES].copy_from_slice(&code);
        reply
    }
}

/// Les données d'un message signé par `keys` ; `None` sinon.
fn opened(keys: &Keys, message: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    if !same(&keys.signature(message), &message[CODE..CODE + CODE_BYTES]) {
        return None;
    }
    let mut data = data.to_vec();
    unwrap_keys(&keys.part(1), &mut data).then(|| data.split_off(8))
}

/// La clé du groupe, dans les données d'un message.
fn group_key(data: &[u8], number: u64) -> Option<GroupKey> {
    let found = elements(data).filter(|(id, _)| *id == 0xDD).find_map(|(_, bytes)| {
        let (index, key) = bytes.strip_prefix(&[0x00, 0x0F, 0xAC, 1])?.split_first_chunk::<2>()?;
        Some((index[0] & 3, key.try_into().ok()?))
    });
    // L'index 0 est celui de la clé de la station.
    found.filter(|(index, _)| *index != 0).map(|(index, key)| GroupKey { index, key, number })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::crypto::Aes;

    /// L'inverse d'`unwrap_keys` (RFC 3394, 2.2.1), que seul un point d'accès
    /// fait.
    fn wrap_keys(key: &[u8; 16], keys: &[u8]) -> Vec<u8> {
        let aes = Aes::new(key);
        let mut out = [&[0xA6; 8][..], keys].concat();
        let parts = keys.len() / 8;
        for step in 1..=6 * parts {
            let at = 8 + (step - 1) % parts * 8;
            let mut block = [0; 16];
            block[..8].copy_from_slice(&out[..8]);
            block[8..].copy_from_slice(&out[at..at + 8]);
            aes.encrypt(&mut block);
            block[7] ^= step as u8;
            out[..8].copy_from_slice(&block[..8]);
            out[at..at + 8].copy_from_slice(&block[8..]);
        }
        out
    }

    /// Le côté du point d'accès.
    pub(crate) struct Authenticator {
        pub network: NetworkKey,
        pub station: Address,
        pub access_point: Address,
        pub announced: Vec<u8>,
        pub nonce: Nonce,
        pub counter: u64,
        pub group: GroupKey,
        keys: Option<Keys>,
    }

    impl Authenticator {
        pub fn new(network: NetworkKey, station: Address, access_point: Address) -> Self {
            Self {
                network,
                station,
                access_point,
                announced: OURS.to_vec(),
                nonce: [0xA5; 32],
                counter: 0,
                group: GroupKey { index: 1, key: [0x77; 16], number: 40 },
                keys: None,
            }
        }

        fn message(&mut self, information: u16, data: &[u8]) -> Vec<u8> {
            self.counter += 1;
            let mut message = std::vec![0; DATA];
            message[0] = 2;
            message[KIND] = 3;
            message[DESCRIPTOR] = 2;
            message[INFORMATION..KEY_LENGTH].copy_from_slice(&(information | VERSION_AES | ACKNOWLEDGE).to_be_bytes());
            message[COUNTER..NONCE].copy_from_slice(&self.counter.to_be_bytes());
            message[NONCE..NONCE + 32].copy_from_slice(&self.nonce);
            message[NUMBER..NUMBER + 8].copy_from_slice(&self.group.number.to_le_bytes());
            message.extend_from_slice(data);
            message[DATA_LENGTH..DATA].copy_from_slice(&(data.len() as u16).to_be_bytes());
            let length = (message.len() - DESCRIPTOR) as u16;
            message[LENGTH..DESCRIPTOR].copy_from_slice(&length.to_be_bytes());
            if information & SIGNED != 0 {
                let code = self.keys.as_ref().unwrap().signature(&message);
                message[CODE..CODE + CODE_BYTES].copy_from_slice(&code);
            }
            message
        }

        pub fn first(&mut self) -> Vec<u8> {
            self.message(PAIRWISE, &[])
        }

        /// Le deuxième message : la station a-t-elle la phrase ?
        pub fn second(&mut self, message: &[u8]) -> bool {
            let theirs: Nonce = message[NONCE..NONCE + 32].try_into().unwrap();
            let keys = Keys::derive(&self.network, [self.station, self.access_point], [self.nonce, theirs]);
            let proved = keys.signature(message) == message[CODE..CODE + CODE_BYTES];
            self.keys = Some(keys);
            proved && message[DATA..] == [&[48, 20][..], &OURS].concat()
        }

        fn sealed(&self, security: bool) -> Vec<u8> {
            let mut data = Vec::new();
            if security {
                crate::frame::push(&mut data, SECURITY, &self.announced);
            }
            let group = [&[0x00, 0x0F, 0xAC, 1, self.group.index, 0][..], &self.group.key].concat();
            crate::frame::push(&mut data, 0xDD, &group);
            if !data.len().is_multiple_of(8) {
                data.push(0xDD);
                data.resize(data.len().next_multiple_of(8), 0);
            }
            wrap_keys(&self.keys.as_ref().unwrap().part(1), &data)
        }

        pub fn third(&mut self) -> Vec<u8> {
            let data = self.sealed(true);
            self.message(PAIRWISE | INSTALL | SIGNED | SECURE | ENCRYPTED, &data)
        }

        pub fn new_group(&mut self, group: GroupKey) -> Vec<u8> {
            self.group = group;
            let data = self.sealed(false);
            self.message(SIGNED | SECURE | ENCRYPTED, &data)
        }

        /// Une réponse sans données, signée, au dernier message.
        pub fn confirmed(&self, message: &[u8]) -> bool {
            self.keys.as_ref().unwrap().signature(message) == message[CODE..CODE + CODE_BYTES]
                && message[COUNTER..NONCE] == self.counter.to_be_bytes()
        }

        pub fn traffic_key(&self) -> [u8; 16] {
            self.keys.as_ref().unwrap().part(2)
        }
    }

    const STATION: Address = [2, 0, 0, 0, 0, 1];
    const ACCESS_POINT: Address = [0x12, 0, 0, 0, 0, 2];

    fn pair() -> (Handshake, Authenticator) {
        let key = network_key(b"home", b"correct horse").unwrap();
        (Handshake::new(key, STATION, ACCESS_POINT, &OURS, [0x3C; 32]), Authenticator::new(key, STATION, ACCESS_POINT))
    }

    /// IEEE 802.11, annexe J.7.1 : les clés de CCMP.
    #[test]
    fn the_keys_of_the_standard() {
        let network = network_key(b"ThisIsASSID", b"ThisIsAPassword").unwrap();
        let bytes = |ranges: &[core::ops::RangeInclusive<u8>]| -> Nonce {
            ranges.iter().cloned().flatten().collect::<Vec<u8>>().try_into().unwrap()
        };
        let station = bytes(&[0xC0..=0xC9, 0xD0..=0xDF, 0xE0..=0xE5]);
        let access_point = bytes(&[0xE0..=0xE9, 0xF0..=0xFF, 0..=5]);
        let addresses = [[0xA0, 0xA1, 0xA1, 0xA3, 0xA4, 0xA5], [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5]];
        let keys = Keys::derive(&network, addresses, [station, access_point]);
        assert_eq!(u128::from_be_bytes(keys.part(0)), 0x379f9852_d0199236_b94e407c_e4c00ec8);
        assert_eq!(u128::from_be_bytes(keys.part(1)), 0x47c9edc0_1c2c6e5b_4910cadd_fb3e51a7);
        assert_eq!(u128::from_be_bytes(keys.part(2)), 0xb2360c79_e9710fdd_58bea93d_eaf06599);
    }

    #[test]
    fn both_sides_end_with_the_same_keys() {
        let (mut station, mut ap) = pair();
        let second = station.hear(&ap.first()).unwrap();
        assert!(second.own.is_none() && station.waits_for_proof());
        assert!(ap.second(&second.reply));
        let fourth = station.hear(&ap.third()).unwrap();
        assert!(ap.confirmed(&fourth.reply) && station.is_done());
        assert!(fourth.own == Some(ap.traffic_key()) && fourth.group == Some(ap.group));
    }

    #[test]
    fn a_third_message_sent_again_does_not_install_the_key_again() {
        let (mut station, mut ap) = pair();
        let first = ap.first();
        assert!(ap.second(&station.hear(&first).unwrap().reply));
        let third = ap.third();
        assert!(station.hear(&third).unwrap().own.is_some());
        assert!(station.hear(&third).is_none(), "the same counter");
        let again = station.hear(&ap.third()).unwrap();
        assert!(again.own.is_none() && ap.confirmed(&again.reply));
    }

    #[test]
    fn another_passphrase_proves_nothing() {
        let (mut station, mut ap) = pair();
        ap.network = network_key(b"home", b"wrong horse").unwrap();
        let first = ap.first();
        assert!(!ap.second(&station.hear(&first).unwrap().reply));
        assert!(station.hear(&ap.third()).is_none());
        assert!(!station.is_done() && station.waits_for_proof());
    }

    #[test]
    fn a_weakened_beacon_is_seen() {
        let (mut station, mut ap) = pair();
        let first = ap.first();
        assert!(ap.second(&station.hear(&first).unwrap().reply));
        ap.announced[18] = 0x80;
        assert!(station.hear(&ap.third()).is_none());
    }

    #[test]
    fn the_key_of_the_group_changes() {
        let (mut station, mut ap) = pair();
        let early = GroupKey { index: 2, key: [0x99; 16], number: 3 };
        let first = ap.first();
        assert!(ap.second(&station.hear(&first).unwrap().reply));
        assert!(station.hear(&ap.new_group(early)).is_none(), "before the keys are proved");
        assert!(station.hear(&ap.third()).is_some());
        let message = ap.new_group(early);
        let answer = station.hear(&message).unwrap();
        assert!(answer.own.is_none() && answer.group == Some(early) && ap.confirmed(&answer.reply));
        assert!(station.hear(&message).is_none(), "played again");
    }

    /// Rien de ce qu'on change ou coupe dans un message signé ne passe.
    #[test]
    fn a_changed_message_is_refused() {
        let (mut station, mut ap) = pair();
        let first = ap.first();
        assert!(ap.second(&station.hear(&first).unwrap().reply));
        let third = ap.third();
        for at in 0..third.len() {
            let mut changed = third.clone();
            changed[at] ^= 1;
            assert!(station.hear(&changed).is_none(), "byte {at}");
            assert!(station.hear(&third[..at]).is_none());
        }
        assert!(station.hear(&third).is_some());
    }

    #[test]
    fn what_a_person_may_type() {
        let digits = [b'a'; 64];
        assert_eq!(network_key(b"home", &digits), Some([0xAA; 32]));
        assert_eq!(network_key(b"home", &[b'g'; 64]), None);
        assert!(network_key(b"home", b"short").is_none());
        assert!(network_key(b"home", &[b'a'; 65]).is_none());
    }
}
