//! La sécurité qu'un réseau annonce (l'élément RSN, IEEE 802.11 §9.4.2.24) et
//! celle que Mino demande : WPA2 avec une phrase, AES partout.

/// Une suite de la norme : 00-0F-AC et son numéro.
const fn suite(number: u8) -> [u8; 4] {
    [0x00, 0x0F, 0xAC, number]
}
const CCMP: [u8; 4] = suite(4);
const PASSPHRASE: [u8; 4] = suite(2);

/// Le réseau exige que les trames de gestion soient protégées, ce que Mino ne
/// fait pas.
const PROTECTION_REQUIRED: u16 = 1 << 6;

/// L'élément que la station envoie : CCMP pour tous, CCMP pour elle, une phrase.
pub const OURS: [u8; 20] = [1, 0, 0, 0x0F, 0xAC, 4, 1, 0, 0, 0x0F, 0xAC, 4, 1, 0, 0, 0x0F, 0xAC, 2, 0, 0];

/// Comment on entre dans un réseau.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Security {
    Open,
    /// WPA2 avec une phrase, et AES : `OURS` lui convient.
    Wpa2,
    /// Autre chose : WEP, TKIP, WPA3 seul, un compte d'entreprise.
    Unsupported,
}

/// Ce que demande un réseau dont la balise dit `private` et cet élément.
pub fn of(private: bool, element: Option<&[u8]>) -> Security {
    match element {
        None if private => Security::Unsupported,
        None => Security::Open,
        Some(element) if accepts_ours(element) == Some(true) => Security::Wpa2,
        Some(_) => Security::Unsupported,
    }
}

fn accepts_ours(element: &[u8]) -> Option<bool> {
    let (version, rest) = element.split_first_chunk::<2>()?;
    let (group, rest) = rest.split_first_chunk::<4>()?;
    let (pairwise, rest) = suites(rest)?;
    let (management, rest) = suites(rest)?;
    // L'élément peut finir avant les capacités, pas au milieu.
    let capabilities = if rest.is_empty() { 0 } else { u16::from_le_bytes(*rest.first_chunk()?) };
    Some(
        *version == [1, 0]
            && *group == CCMP
            && pairwise.contains(&CCMP)
            && management.contains(&PASSPHRASE)
            && capabilities & PROTECTION_REQUIRED == 0,
    )
}

fn suites(bytes: &[u8]) -> Option<(&[[u8; 4]], &[u8])> {
    let (count, rest) = bytes.split_first_chunk()?;
    let (list, rest) = rest.split_at_checked(usize::from(u16::from_le_bytes(*count)) * 4)?;
    Some((list.as_chunks().0, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks_are_told_apart() {
        assert_eq!(of(false, None), Security::Open);
        assert_eq!(of(true, None), Security::Unsupported, "WEP, or WPA alone");
        assert_eq!(of(true, Some(&OURS)), Security::Wpa2);
        // WPA2 et WPA3 ensemble, la protection possible mais pas exigée.
        let mixed = [1, 0, 0, 0xF, 0xAC, 4, 1, 0, 0, 0xF, 0xAC, 4, 2, 0, 0, 0xF, 0xAC, 8, 0, 0xF, 0xAC, 2, 0x80, 0];
        assert_eq!(of(true, Some(&mixed)), Security::Wpa2);
        let mut required = mixed;
        required[22] = 0xC0;
        assert_eq!(of(true, Some(&required)), Security::Unsupported);
        for (at, value) in [(5, 2), (11, 2), (17, 1), (0, 2)] {
            let mut other = OURS;
            other[at] = value;
            assert_eq!(of(true, Some(&other)), Security::Unsupported);
        }
        for length in 0..18 {
            assert_eq!(of(true, Some(&OURS[..length])), Security::Unsupported);
        }
        // Sans capacités, rien n'est exigé ; coupées, on ne sait pas.
        assert_eq!(of(true, Some(&OURS[..18])), Security::Wpa2);
        assert_eq!(of(true, Some(&OURS[..19])), Security::Unsupported);
        assert_eq!(of(true, Some(&required[..23])), Security::Unsupported);
    }
}
