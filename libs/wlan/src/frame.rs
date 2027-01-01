//! Les trames de 802.11, sans leur somme de contrôle : ce que la radio a reçu
//! se lit ici sans confiance, ce que la station émet s'y écrit.

use alloc::vec::Vec;

/// L'adresse d'une station.
pub type Address = [u8; 6];
pub const BROADCAST: Address = [0xFF; 6];

/// L'en-tête des trames à trois adresses.
pub const HEADER_BYTES: usize = 24;

/// Le premier octet d'une trame : son type et son sous-type.
pub const ASSOCIATION_REQUEST: u8 = 0x00;
pub const ASSOCIATION_RESPONSE: u8 = 0x10;
pub const PROBE_RESPONSE: u8 = 0x50;
pub const BEACON: u8 = 0x80;
pub const DISASSOCIATION: u8 = 0xA0;
pub const AUTHENTICATION: u8 = 0xB0;
pub const DEAUTHENTICATION: u8 = 0xC0;
pub const DATA: u8 = 0x08;
const TYPE: u8 = 0x0C;
/// Les sous-types de données qui portent une priorité, ou pas de données.
const QOS: u8 = 0x80;
const EMPTY: u8 = 0x40;

/// Le second octet.
pub const TO_SYSTEM: u8 = 0x01;
pub const FROM_SYSTEM: u8 = 0x02;
const MORE_FRAGMENTS: u8 = 0x04;
pub const RETRY: u8 = 0x08;
pub const PROTECTED: u8 = 0x40;
const ORDER: u8 = 0x80;

/// Les éléments d'une trame de gestion.
pub const NAME: u8 = 0;
pub const RATES: u8 = 1;
const CHANNEL: u8 = 3;
pub const SECURITY: u8 = 48;
pub const MORE_RATES: u8 = 50;
const HT_OPERATION: u8 = 61;

/// Les capacités.
pub const INFRASTRUCTURE: u16 = 0x0001;
pub const PRIVACY: u16 = 0x0010;
pub const SHORT_PREAMBLE: u16 = 0x0020;
pub const SHORT_SLOT: u16 = 0x0400;

/// La station parle-t-elle à un groupe ?
pub fn is_group(address: &Address) -> bool {
    address[0] & 1 != 0
}

/// Une trame reçue, son en-tête lu.
#[derive(Clone, Copy, Debug)]
pub struct Frame<'a> {
    pub kind: u8,
    pub flags: u8,
    /// À qui, de qui, et la troisième adresse (le réseau, ou l'autre bout).
    pub to: Address,
    pub from: Address,
    pub third: Address,
    /// Le numéro de séquence et celui du fragment.
    pub sequence: u16,
    /// La priorité d'une trame de données, si elle en porte une.
    pub priority: Option<u8>,
    pub header: &'a [u8],
    pub body: &'a [u8],
}

fn address(bytes: &[u8]) -> Option<Address> {
    bytes.get(..6)?.try_into().ok()
}

impl<'a> Frame<'a> {
    /// Une trame de gestion ou de données d'un point d'accès ; `None` pour le
    /// reste : contrôle, pont sans fil, fragments, données agrégées (que
    /// personne n'envoie à une station qui ne les annonce pas).
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let (&kind, &flags) = (bytes.first()?, bytes.get(1)?);
        let data = kind & TYPE == DATA;
        if kind & 0x03 != 0 || (kind & TYPE != 0 && !data) || bytes.len() < HEADER_BYTES {
            return None;
        }
        let direction = flags & (TO_SYSTEM | FROM_SYSTEM);
        let sequence = u16::from_le_bytes([bytes[22], bytes[23]]);
        if direction != if data { FROM_SYSTEM } else { 0 } || flags & MORE_FRAGMENTS != 0 || sequence & 0x0F != 0 {
            return None;
        }
        let mut length = HEADER_BYTES;
        let mut priority = None;
        if data && kind & QOS != 0 {
            let control = *bytes.get(length)?;
            if control & 0x80 != 0 {
                return None;
            }
            priority = Some(control & 0x0F);
            length += 2;
        }
        // Le champ de contrôle du haut débit.
        if flags & ORDER != 0 && (!data || priority.is_some()) {
            length += 4;
        }
        Some(Self {
            kind,
            flags,
            to: address(&bytes[4..])?,
            from: address(&bytes[10..])?,
            third: address(&bytes[16..])?,
            sequence,
            priority,
            header: bytes.get(..length)?,
            body: &bytes[length..],
        })
    }

    pub fn is_data(&self) -> bool {
        self.kind & TYPE == DATA && self.kind & EMPTY == 0
    }
}

/// L'en-tête d'une trame que la station émet.
pub fn header(kind: u8, flags: u8, [to, from, third]: [&Address; 3], sequence: u16) -> Vec<u8> {
    let mut frame = Vec::with_capacity(256);
    frame.extend_from_slice(&[kind, flags, 0, 0]);
    for address in [to, from, third] {
        frame.extend_from_slice(address);
    }
    frame.extend_from_slice(&(sequence << 4).to_le_bytes());
    frame
}

/// Ajoute un élément à une trame de gestion.
pub fn push(frame: &mut Vec<u8>, id: u8, bytes: &[u8]) {
    frame.extend_from_slice(&[id, bytes.len() as u8]);
    frame.extend_from_slice(bytes);
}

/// Les éléments d'une trame de gestion ; un élément coupé finit la liste.
pub fn elements(mut bytes: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    core::iter::from_fn(move || {
        let (&[id, length], rest) = bytes.split_first_chunk()?;
        let (element, rest) = rest.split_at_checked(length.into())?;
        bytes = rest;
        Some((id, element))
    })
}

/// Ce qu'un point d'accès dit de lui.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Beacon<'a> {
    pub name: &'a [u8],
    /// Son canal, s'il le dit.
    pub channel: Option<u8>,
    pub capabilities: u16,
    /// Les débits, en demi-mégabits ; le bit 7 : toute station doit l'avoir.
    pub rates: Vec<u8>,
    /// L'élément de sécurité, tel quel.
    pub security: Option<&'a [u8]>,
}

impl<'a> Beacon<'a> {
    /// Le corps d'une balise, ou d'une réponse à une recherche.
    pub fn parse(body: &'a [u8]) -> Option<Self> {
        let capabilities = u16::from_le_bytes(body.get(10..12)?.try_into().ok()?);
        let mut beacon = Self { name: &[], channel: None, capabilities, rates: Vec::new(), security: None };
        for (id, bytes) in elements(&body[12..]) {
            match id {
                NAME if bytes.len() <= 32 => beacon.name = bytes,
                RATES | MORE_RATES => beacon.rates.extend_from_slice(bytes),
                CHANNEL | HT_OPERATION => beacon.channel = bytes.first().copied().or(beacon.channel),
                SECURITY => beacon.security = Some(bytes),
                _ => {}
            }
        }
        Some(beacon)
    }

    /// Un point d'accès peut cacher son nom : vide, ou des zéros.
    pub fn is_hidden(&self) -> bool {
        self.name.iter().all(|&byte| byte == 0)
    }
}

/// Le type d'un message des clés.
pub const EAPOL: u16 = 0x888E;
/// Ce qui précède le type devant des données (RFC 1042).
const SNAP: [u8; 6] = [0xAA, 0xAA, 0x03, 0, 0, 0];

/// Le type et les données d'un corps de trame ; `None` pour une autre
/// encapsulation.
pub fn payload(body: &[u8]) -> Option<(u16, &[u8])> {
    let (kind, data) = body.strip_prefix(&SNAP)?.split_first_chunk()?;
    Some((u16::from_be_bytes(*kind), data))
}

/// Le corps d'une trame qui porte `data`, de type `kind`.
pub fn encapsulate(kind: u16, data: &[u8]) -> Vec<u8> {
    [&SNAP[..], &kind.to_be_bytes(), data].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    const US: Address = [2, 0, 0, 0, 0, 1];
    const AP: Address = [2, 0, 0, 0, 0, 2];

    #[test]
    fn a_header_reads_back() {
        let mut bytes = header(DATA, FROM_SYSTEM, [&US, &AP, &BROADCAST], 0x123);
        bytes.extend_from_slice(b"data");
        let frame = Frame::parse(&bytes).unwrap();
        assert_eq!((frame.to, frame.from, frame.third, frame.sequence), (US, AP, BROADCAST, 0x1230));
        assert_eq!((frame.body, frame.priority, frame.is_data()), (&b"data"[..], None, true));
    }

    #[test]
    fn a_priority_lengthens_the_header() {
        let mut bytes = header(DATA | QOS, FROM_SYSTEM | ORDER, [&US, &AP, &AP], 0);
        bytes.extend_from_slice(&[5, 0, 1, 2, 3, 4, 9]);
        let frame = Frame::parse(&bytes).unwrap();
        assert_eq!((frame.priority, frame.body), (Some(5), &[9][..]));
        bytes[HEADER_BYTES] = 0x85;
        assert!(Frame::parse(&bytes).is_none(), "an aggregate");
    }

    #[test]
    fn what_is_not_for_a_station_is_refused() {
        for (kind, flags, sequence) in [
            (0xD4, 0, 0),
            (DATA, 0, 0),
            (DATA, TO_SYSTEM | FROM_SYSTEM, 0),
            (DATA, FROM_SYSTEM | MORE_FRAGMENTS, 0),
            (BEACON | 1, 0, 0),
        ] {
            assert!(Frame::parse(&header(kind, flags, [&US, &AP, &AP], sequence)).is_none());
        }
        let mut last_fragment = header(DATA, FROM_SYSTEM, [&US, &AP, &AP], 1);
        last_fragment[22] |= 1;
        assert!(Frame::parse(&last_fragment).is_none());
        for length in 0..HEADER_BYTES {
            assert!(Frame::parse(&[0; HEADER_BYTES][..length]).is_none());
        }
    }

    #[test]
    fn a_beacon_cut_anywhere_is_read_without_a_fault() {
        let mut body = std::vec![0; 12];
        body[10] = 0x11;
        push(&mut body, NAME, b"home");
        push(&mut body, RATES, &[0x82, 0x84]);
        push(&mut body, CHANNEL, &[7]);
        push(&mut body, MORE_RATES, &[0x6C]);
        let beacon = Beacon::parse(&body).unwrap();
        assert_eq!((beacon.name, beacon.channel, &beacon.rates[..]), (&b"home"[..], Some(7), &[0x82, 0x84, 0x6C][..]));
        for length in 0..body.len() {
            assert_eq!(Beacon::parse(&body[..length]).is_some(), length >= 12);
        }
    }
}
