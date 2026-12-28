//! What a disk says of itself (ACS, IDENTIFY DEVICE).

use alloc::string::String;

use hal::disk::{Failure, SECTOR_BYTES};

#[derive(Debug, PartialEq, Eq)]
pub struct Identity {
    pub sectors: u64,
    pub model: String,
    /// It knows FLUSH CACHE EXT, not only FLUSH CACHE.
    pub flushes_ext: bool,
}

/// Whether a word that says which of its bits hold something has `bit`.
fn has(word: u16, bit: u32) -> bool {
    word >> 14 == 1 && word >> bit & 1 == 1
}

impl Identity {
    /// # Errors
    /// A disk that Mino does not know how to use.
    pub fn read(data: &[u8; 512]) -> Result<Self, Failure> {
        let word = |at: usize| u16::from_le_bytes([data[2 * at], data[2 * at + 1]]);
        if word(0) >> 15 != 0 {
            return Err("it is not an ATA disk".into());
        }
        // DMA, LBA, then the commands of 48 bits.
        if word(49) & 0x300 != 0x300 || !has(word(83), 10) {
            return Err("it has no 48-bit DMA commands".into());
        }
        let long = has(word(106), 12);
        let sector_bytes = if long { (u64::from(word(118)) << 16 | u64::from(word(117))) * 2 } else { 512 };
        if sector_bytes != SECTOR_BYTES as u64 {
            return Err(Failure { what: "its sectors are not of 512 bytes", status: sector_bytes as u32 });
        }
        let sectors = (100..104).rev().fold(0, |sectors, at| sectors << 16 | u64::from(word(at)));
        if sectors == 0 || sectors > 1 << 48 {
            return Err("it has no sectors".into());
        }
        // The first character of each word is in its high byte.
        let model = (27..47).flat_map(|at| word(at).to_be_bytes()).map(char::from);
        let model: String = model.map(|c| if c.is_ascii_graphic() { c } else { ' ' }).collect();
        Ok(Self { sectors, model: model.trim().into(), flushes_ext: has(word(83), 13) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::identity;

    #[test]
    fn a_disk_says_its_sectors_and_its_name() {
        let read = Identity::read(&identity(0x1_2345_6789)).unwrap();
        assert_eq!(read, Identity { sectors: 0x1_2345_6789, model: "MINO TEST DISK".into(), flushes_ext: true });
    }

    #[test]
    fn a_disk_that_mino_cannot_use_is_refused() {
        let with = |at: usize, value: u16| {
            let mut data = identity(1000);
            data[2 * at..][..2].copy_from_slice(&value.to_le_bytes());
            Identity::read(&data).map(|_| ()).map_err(|failure| failure.what)
        };
        assert_eq!(with(0, 0x8580), Err("it is not an ATA disk"));
        assert_eq!(with(49, 0x0200), Err("it has no 48-bit DMA commands"));
        assert_eq!(with(83, 0x4000), Err("it has no 48-bit DMA commands"));
        assert_eq!(with(83, 0xFFFF), Err("it has no 48-bit DMA commands"), "a word that says nothing");
        assert_eq!(with(100, 0), Err("it has no sectors"));
        // Longer logical sectors: 2048 words, in the words 117 and 118.
        let mut data = identity(1000);
        data[212..214].copy_from_slice(&0x5000u16.to_le_bytes());
        data[234..236].copy_from_slice(&2048u16.to_le_bytes());
        let refused = Failure { what: "its sectors are not of 512 bytes", status: 4096 };
        assert_eq!(Identity::read(&data), Err(refused));
    }

    /// 512-byte sectors that the disk keeps by eight: the most common disk.
    #[test]
    fn long_physical_sectors_are_the_disks_own_affair() {
        let mut data = identity(1000);
        data[212..214].copy_from_slice(&0x6003u16.to_le_bytes());
        assert!(Identity::read(&data).is_ok());
    }
}
