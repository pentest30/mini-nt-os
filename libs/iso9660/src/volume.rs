//! Les descripteurs de volume (6.7.1, 8.1 à 8.5), et la lecture des fichiers.

use alloc::vec::Vec;

use crate::{both16, directory, name, Entry, Error, ReadSectors, Section, SECTOR};

/// Le secteur du premier descripteur (6.7.1).
const FIRST_DESCRIPTOR: u32 = 16;
/// Le plus de descripteurs lus : la norme n'en borne pas le nombre, un disque
/// en a deux à quatre.
const MAX_DESCRIPTORS: u32 = 64;

// The volume descriptor types (8.1.1).
const PRIMARY: u8 = 1;
const SUPPLEMENTARY: u8 = 2;
const TERMINATOR: u8 = 255;

/// Les suites d'échappement d'un volume Joliet, de niveau 1, 2 ou 3 (C.3.1).
const JOLIET: [&[u8]; 3] = [b"%/@", b"%/C", b"%/E"];

/// L'enregistrement de la racine dans un descripteur (8.4.18, BP 157).
const ROOT: usize = 156;

/// Un disque ISO 9660, une fois ses descripteurs lus.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disc {
    /// Ses secteurs, tels que le lecteur les compte.
    sectors: u32,
    /// Les octets d'un bloc logique (6.2.2) : 512, 1 024 ou 2 048.
    block: u32,
    joliet: bool,
    root: Entry,
    label: Vec<u16>,
    serial: u32,
}

impl Disc {
    /// Le disque de `sectors` secteurs que lit `reader`.
    pub fn open<R: ReadSectors>(reader: &R, sectors: u32) -> Result<Self, Error<R::Error>> {
        let mut found: Option<Self> = None;
        let mut descriptor = alloc::vec![0; SECTOR];
        for sector in FIRST_DESCRIPTOR..sectors.min(FIRST_DESCRIPTOR + MAX_DESCRIPTORS) {
            reader.read_sectors(sector, &mut descriptor).map_err(Error::Read)?;
            if &descriptor[1..6] != b"CD001" {
                break; // no terminator: the descriptors read are kept
            }
            let joliet = match descriptor[0] {
                PRIMARY if found.is_none() => false,
                SUPPLEMENTARY if JOLIET.contains(&&descriptor[88..91]) => true,
                TERMINATOR => break,
                _ => continue,
            };
            // Without a valid root, a Joliet tree leaves the primary one.
            match Self::from_descriptor(&descriptor, sector, sectors, joliet) {
                Some(disc) => found = Some(disc),
                None if joliet => {}
                None => return Err(Error::Corrupt("the primary volume descriptor")),
            }
            if joliet {
                break;
            }
        }
        found.ok_or(Error::NotIso)
    }

    fn from_descriptor(descriptor: &[u8], sector: u32, sectors: u32, joliet: bool) -> Option<Self> {
        let block = u32::from(both16(&descriptor[128..]));
        if !matches!(block, 512 | 1024 | 2048) {
            return None;
        }
        let root =
            directory::root(&descriptor[ROOT..ROOT + 34], u64::from(sector) * SECTOR as u64 + ROOT as u64, block)?;
        let label = name::label(&descriptor[40..72], joliet);
        let disc = Self { sectors, block, joliet, root, label, serial: serial(descriptor) };
        disc.holds(disc.root.sections()[0]).then_some(disc)
    }

    /// Sa racine.
    pub fn root(&self) -> &Entry {
        &self.root
    }

    /// Ses noms sont ceux de Joliet, longs et en UCS-2.
    pub fn is_joliet(&self) -> bool {
        self.joliet
    }

    /// Son étiquette, en UTF-16 (« Volume Identifier », 8.4.6).
    pub fn label(&self) -> &[u16] {
        &self.label
    }

    /// Son numéro de série, que la norme ne connaît pas : voir [`serial`].
    pub fn serial(&self) -> u32 {
        self.serial
    }

    /// Ses secteurs.
    pub fn sectors(&self) -> u32 {
        self.sectors
    }

    pub(crate) fn block_size(&self) -> u32 {
        self.block
    }

    /// `section` tient sur le disque. Une section vide y est partout : des
    /// graveurs donnent à un fichier vide une place quelconque.
    pub(crate) fn holds(&self, section: Section) -> bool {
        section.length == 0 || section.start + u64::from(section.length) <= u64::from(self.sectors) * SECTOR as u64
    }

    /// Lit les octets de `file` depuis `offset` ; rend le nombre d'octets lus,
    /// 0 à la fin du fichier.
    pub fn read_file<R: ReadSectors>(
        &self,
        reader: &R,
        file: &Entry,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, Error<R::Error>> {
        if file.interleaved {
            return Err(Error::Unsupported("an interleaved file"));
        }
        let (mut done, mut start) = (0, 0u64);
        for section in &file.sections {
            let end = start + u64::from(section.length);
            let at = offset + done as u64;
            if done < out.len() && at < end {
                let take = usize::try_from(end - at).unwrap_or(usize::MAX).min(out.len() - done);
                self.read_at(reader, section.start + (at - start), &mut out[done..done + take])?;
                done += take;
            }
            start = end;
        }
        Ok(done)
    }

    /// Lit `out.len()` octets du disque depuis `position` : les secteurs
    /// entiers d'une traite, ceux des bouts par un tampon.
    pub(crate) fn read_at<R: ReadSectors>(
        &self,
        reader: &R,
        position: u64,
        out: &mut [u8],
    ) -> Result<(), Error<R::Error>> {
        const BYTES: u64 = SECTOR as u64;
        let end = position.checked_add(out.len() as u64).filter(|&end| end <= u64::from(self.sectors) * BYTES);
        if end.is_none() {
            return Err(Error::Corrupt("a read beyond the end of the disc"));
        }
        let mut done = 0;
        while done < out.len() {
            let at = position + done as u64;
            // Below `sectors`, a u32.
            let sector = (at / BYTES) as u32;
            let within = (at % BYTES) as usize;
            let left = out.len() - done;
            if within == 0 && left >= SECTOR {
                let whole = left - left % SECTOR;
                reader.read_sectors(sector, &mut out[done..done + whole]).map_err(Error::Read)?;
                done += whole;
            } else {
                let mut bounce = alloc::vec![0; SECTOR];
                reader.read_sectors(sector, &mut bounce).map_err(Error::Read)?;
                let take = (SECTOR - within).min(left);
                out[done..done + take].copy_from_slice(&bounce[within..within + take]);
                done += take;
            }
        }
        Ok(())
    }
}

/// Le numéro de série que les systèmes NT donnent au volume du descripteur
/// `descriptor` : quatre sommes d'octets modulo 256, une par rang modulo 4, la
/// première dans l'octet de poids fort. C'est ce que Wine 1.6 constate et
/// calcule (`dlls/kernel32/volume.c`, VOLUME_GetSuperblockSerial, LGPL) ;
/// des programmes reconnaissent leur disque à ce numéro.
fn serial(descriptor: &[u8]) -> u32 {
    let mut sums = [0u8; 4];
    for group in descriptor.chunks_exact(4) {
        for (sum, byte) in sums.iter_mut().zip(group) {
            *sum = sum.wrapping_add(*byte);
        }
    }
    u32::from_be_bytes(sums)
}
