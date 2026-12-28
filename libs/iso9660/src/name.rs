//! Les noms d'un répertoire (7.5, 7.6 ; Joliet, annexe C.3).

use alloc::vec::Vec;

/// Le nom UTF-16 de l'identifiant `id`, celui d'un répertoire ou d'un
/// fichier : sans numéro de version (`;1`), ni le point qui finit un nom de
/// fichier sans extension. `None` pour un nom qu'on ne rend pas : l'octet seul
/// 0 ou 1 (le répertoire lui-même, son parent, sur tout volume : 7.6.2,
/// C.3.6), vide, `.` ou `..`, ou qui tient un séparateur de chemin ou un
/// caractère nul.
///
/// Sur le volume primaire, un octet donne le caractère de même valeur (la
/// norme n'y admet que `A` à `Z`, `0` à `9` et `_`, mais des disques y ont
/// des minuscules, des tirets, des lettres accentuées).
pub fn decode(id: &[u8], joliet: bool, directory: bool) -> Option<Vec<u16>> {
    if matches!(id, [0 | 1]) {
        return None;
    }
    let mut name: Vec<u16> = if joliet {
        // Big-endian (C.3.4); an odd length holds no whole last character.
        id.chunks_exact(2).map(|unit| u16::from_be_bytes([unit[0], unit[1]])).collect()
    } else {
        id.iter().map(|&byte| u16::from(byte)).collect()
    };
    if !directory {
        if let Some(version) = name.iter().position(|&unit| unit == u16::from(b';')) {
            name.truncate(version);
        }
        if name.last() == Some(&u16::from(b'.')) {
            name.pop();
        }
    }
    let dots = name.iter().all(|&unit| unit == u16::from(b'.')) && name.len() <= 2;
    let separator = |&unit: &u16| unit == 0 || unit == u16::from(b'\\') || unit == u16::from(b'/');
    (!dots && !name.iter().any(separator)).then_some(name)
}

/// L'étiquette UTF-16 `id` d'un volume, sans les blancs (ou les zéros) qui la
/// complètent.
pub fn label(id: &[u8], joliet: bool) -> Vec<u16> {
    let mut label: Vec<u16> = if joliet {
        id.chunks_exact(2).map(|unit| u16::from_be_bytes([unit[0], unit[1]])).collect()
    } else {
        id.iter().map(|&byte| u16::from(byte)).collect()
    };
    if let Some(end) = label.iter().position(|&unit| unit == 0) {
        label.truncate(end);
    }
    while label.last() == Some(&u16::from(b' ')) {
        label.pop();
    }
    label
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    fn primary(id: &str, directory: bool) -> Option<String> {
        decode(id.as_bytes(), false, directory).map(|name| String::from_utf16(&name).unwrap())
    }

    fn joliet(id: &str, directory: bool) -> Option<String> {
        let id: Vec<u8> = id.encode_utf16().flat_map(u16::to_be_bytes).collect();
        decode(&id, true, directory).map(|name| String::from_utf16(&name).unwrap())
    }

    #[test]
    fn a_file_loses_its_version_and_its_last_dot() {
        assert_eq!(primary("SETUP.EXE;1", false).as_deref(), Some("SETUP.EXE"));
        assert_eq!(primary("README.;1", false).as_deref(), Some("README"));
        assert_eq!(primary("README", false).as_deref(), Some("README"));
        assert_eq!(joliet("Un nom assez long.txt;1", false).as_deref(), Some("Un nom assez long.txt"));
        assert_eq!(joliet("Été.txt", false).as_deref(), Some("Été.txt"));
        // A directory has neither.
        assert_eq!(primary("DATA.DIR", true).as_deref(), Some("DATA.DIR"));
    }

    #[test]
    fn a_name_that_would_leave_its_directory_is_not_given() {
        for name in ["", ".", "..", "..;1", "a\\b", "..\\..\\WINDOWS\\x.dll", "a/b", "a\0b", ";1"] {
            assert_eq!(primary(name, false), None, "{name:?}");
            assert_eq!(joliet(name, false), None, "{name:?}");
        }
        assert_eq!(primary("..", true), None);
        // The records of a directory and of its parent (one byte, even on a
        // Joliet volume) are no names either.
        for id in [[0u8], [1u8]] {
            assert_eq!(decode(&id, true, true), None);
            assert_eq!(decode(&id, false, true), None);
        }
    }

    #[test]
    fn a_label_loses_its_padding() {
        let units = |text: &str| text.encode_utf16().collect::<Vec<u16>>();
        assert_eq!(label(b"MINO CD                         ", false), units("MINO CD"));
        assert_eq!(label(&[0, b'M', 0, b'i', 0, b' ', 0, 0], true), units("Mi"));
        assert_eq!(label(&[0; 32], false), []);
    }
}
