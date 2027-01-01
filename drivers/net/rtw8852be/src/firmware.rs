// SPDX-License-Identifier: BSD-3-Clause
//! Le fichier du firmware (`rtw8852b_fw-1.bin` de linux-firmware) : plusieurs
//! images, une par révision de la puce et par usage (`rtw89_mfw_recognize`,
//! `rtw89_fw_hdr_parser_v0`).

/// Le fichier en tient plusieurs.
const SIGNATURE: u8 = 0xFF;
const FILE_HEADER_BYTES: usize = 16;
const ENTRY_BYTES: usize = 16;
/// Les usages : celui d'une carte ordinaire, dans ses deux variantes. La
/// seconde, plus petite, passe d'abord, comme dans rtw89.
const NORMAL: u8 = 1;
const NORMAL_CE: u8 = 5;

const HEADER_BYTES: usize = 32;
const SECTION_BYTES: usize = 16;
const MOST_SECTIONS: usize = 10;
/// Une section de signatures, et la taille de chacune.
const SECURITY_SECTION: u32 = 9;
const SIGNATURE_BYTES: usize = 512;
const CHECKSUM_BYTES: usize = 8;
/// Ce qu'une commande porte d'une section.
pub const PART_BYTES: usize = 2020;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadFirmware {
    /// Le fichier s'arrête avant ce qu'il annonce.
    Cut,
    /// Aucune image pour cette révision de la puce.
    NoImage,
    /// Un format d'image d'une autre puce.
    Format,
    /// Ses sections n'ont pas la taille de l'image.
    Size,
}

/// Une image, prête à être envoyée.
#[derive(Clone, Copy, Debug)]
pub struct Image<'a> {
    bytes: &'a [u8],
    sections: usize,
    header: usize,
    pub version: [u8; 4],
}

fn word(bytes: &[u8], at: usize) -> Result<u32, BadFirmware> {
    let word = bytes.get(at..at + 4).ok_or(BadFirmware::Cut)?;
    Ok(u32::from_le_bytes(word.try_into().expect("four bytes")))
}

/// L'image de `file` pour la révision `revision` : la sienne, sinon celle de la
/// révision d'avant la plus proche.
pub fn choose(file: &[u8], revision: u8) -> Result<Image<'_>, BadFirmware> {
    if file.first() != Some(&SIGNATURE) {
        return Image::parse(file);
    }
    let count = usize::from(*file.get(1).ok_or(BadFirmware::Cut)?);
    let entries = file.get(FILE_HEADER_BYTES..FILE_HEADER_BYTES + count * ENTRY_BYTES).ok_or(BadFirmware::Cut)?;
    let best = |usage: u8| {
        entries
            .chunks_exact(ENTRY_BYTES)
            // L'octet 2 : une image d'usine.
            .filter(|entry| entry[1] == usage && entry[2] == 0 && entry[0] <= revision)
            .max_by_key(|entry| entry[0])
    };
    let entry = best(NORMAL_CE).or_else(|| best(NORMAL)).ok_or(BadFirmware::NoImage)?;
    let (at, size) = (word(entry, 4)? as usize, word(entry, 8)? as usize);
    Image::parse(at.checked_add(size).and_then(|end| file.get(at..end)).ok_or(BadFirmware::Cut)?)
}

impl<'a> Image<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, BadFirmware> {
        let version = word(bytes, 4)?.to_le_bytes();
        let lengths = word(bytes, 12)?;
        if lengths >> 24 != 0 {
            return Err(BadFirmware::Format);
        }
        let sections = (word(bytes, 24)? >> 8 & 0xFF) as usize;
        if sections == 0 || sections > MOST_SECTIONS {
            return Err(BadFirmware::Format);
        }
        let base = HEADER_BYTES + sections * SECTION_BYTES;
        // L'en-tête peut avoir une suite, que la carte ne reçoit pas.
        let header = if word(bytes, 28)? & 1 << 16 != 0 {
            let header = (lengths >> 16 & 0xFF) as usize;
            if header < base || word(bytes, base)? as usize != header - base {
                return Err(BadFirmware::Size);
            }
            header
        } else {
            base
        };
        let image = Self { bytes, sections, header, version };
        let mut end = header;
        for index in 0..sections {
            let (size, signatures) = image.section(index)?;
            end += size + signatures * SIGNATURE_BYTES;
        }
        (end == bytes.len()).then_some(image).ok_or(BadFirmware::Size)
    }

    /// La taille de la section `index`, et ses signatures à part.
    fn section(&self, index: usize) -> Result<(usize, usize), BadFirmware> {
        let at = HEADER_BYTES + index * SECTION_BYTES;
        let kind = word(self.bytes, at + 4)?;
        let checksum = if kind & 1 << 28 != 0 { CHECKSUM_BYTES } else { 0 };
        let signatures = if kind >> 24 & 0xF == SECURITY_SECTION { word(self.bytes, at + 8)? as usize } else { 0 };
        if signatures > self.bytes.len() / SIGNATURE_BYTES {
            return Err(BadFirmware::Size);
        }
        Ok(((kind & 0xFF_FFFF) as usize + checksum, signatures))
    }

    /// L'en-tête que la carte reçoit, qui dit la taille des parts.
    pub fn header(&self) -> ([u8; HEADER_BYTES + MOST_SECTIONS * SECTION_BYTES], usize) {
        let bytes = HEADER_BYTES + self.sections * SECTION_BYTES;
        let mut header = [0; HEADER_BYTES + MOST_SECTIONS * SECTION_BYTES];
        header[..bytes].copy_from_slice(&self.bytes[..bytes]);
        header[28..30].copy_from_slice(&(PART_BYTES as u16).to_le_bytes());
        (header, bytes)
    }

    /// Ce que la carte reçoit ensuite : chaque section, part après part.
    pub fn parts(&self) -> impl Iterator<Item = &'a [u8]> + '_ {
        let mut at = self.header;
        (0..self.sections).flat_map(move |index| {
            let size = self.section(index).map_or(0, |(size, _)| size);
            let section = &self.bytes[at..at + size];
            at += size;
            section.chunks(PART_BYTES)
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::vec::Vec;

    use super::*;

    /// Une image de sections de ces tailles, chacune remplie de son numéro.
    pub(crate) fn image(sizes: &[usize]) -> Vec<u8> {
        let base = HEADER_BYTES + sizes.len() * SECTION_BYTES;
        let mut bytes = std::vec![0; base];
        bytes[4..8].copy_from_slice(&[0, 29, 29, 15]);
        // Une suite d'en-tête de 8 octets, qui commence par sa taille.
        bytes[14] = (base + 8) as u8;
        bytes[25] = sizes.len() as u8;
        bytes[30] = 1;
        for (index, size) in sizes.iter().enumerate() {
            let at = HEADER_BYTES + index * SECTION_BYTES + 4;
            bytes[at..at + 4].copy_from_slice(&(*size as u32).to_le_bytes());
        }
        bytes.extend([8, 0, 0, 0, 0xEE, 0xEE, 0xEE, 0xEE]);
        for (index, size) in sizes.iter().enumerate() {
            bytes.extend(std::iter::repeat_n(index as u8 + 1, *size));
        }
        bytes
    }

    /// Un fichier de ces images : révision, usage, usine, octets.
    pub(crate) fn file(images: &[(u8, u8, u8, Vec<u8>)]) -> Vec<u8> {
        let mut bytes = std::vec![0; FILE_HEADER_BYTES + images.len() * ENTRY_BYTES];
        bytes[0] = SIGNATURE;
        bytes[1] = images.len() as u8;
        for (index, (revision, usage, factory, image)) in images.iter().enumerate() {
            let (at, start) = (FILE_HEADER_BYTES + index * ENTRY_BYTES, bytes.len() as u32);
            bytes[at..at + 3].copy_from_slice(&[*revision, *usage, *factory]);
            bytes[at + 4..at + 8].copy_from_slice(&start.to_le_bytes());
            bytes[at + 8..at + 12].copy_from_slice(&(image.len() as u32).to_le_bytes());
            bytes.extend(image);
        }
        bytes
    }

    #[test]
    fn the_image_is_the_one_of_the_revision() {
        let of = |size| image(&[size]);
        let file =
            file(&[(1, NORMAL_CE, 0, of(1)), (2, NORMAL_CE, 0, of(2)), (1, 3, 0, of(3)), (2, NORMAL_CE, 1, of(4))]);
        let size = |revision| choose(&file, revision).map(|image| image.parts().map(<[u8]>::len).sum::<usize>());
        assert_eq!(size(0), Err(BadFirmware::NoImage));
        assert_eq!(size(1), Ok(1));
        assert_eq!(size(2), Ok(2));
        // Une révision plus récente prend la plus proche.
        assert_eq!(size(5), Ok(2));
    }

    #[test]
    fn the_header_continuation_is_not_sent() {
        let bytes = image(&[PART_BYTES + 5, 7]);
        let image = choose(&bytes, 1).unwrap();
        assert_eq!(image.version, [0, 29, 29, 15]);
        let (header, size) = image.header();
        assert_eq!(size, HEADER_BYTES + 2 * SECTION_BYTES);
        assert_eq!(u16::from_le_bytes([header[28], header[29]]), PART_BYTES as u16);
        let parts: Vec<_> = image.parts().map(|part| (part[0], part.len())).collect();
        assert_eq!(parts, [(1, PART_BYTES), (1, 5), (2, 7)]);
    }

    #[test]
    fn a_damaged_file_is_refused() {
        let whole = file(&[(1, NORMAL, 0, image(&[100, 50]))]);
        assert!(choose(&whole, 1).is_ok());
        for cut in 0..whole.len() {
            assert!(choose(&whole[..cut], 1).is_err(), "cut at {cut}");
        }
        let mut longer = image(&[100]);
        longer.push(0);
        assert_eq!(choose(&longer, 1).err(), Some(BadFirmware::Size));
    }
}
