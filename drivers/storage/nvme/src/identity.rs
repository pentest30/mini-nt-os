//! What a controller and a namespace say of themselves (NVMe 5.15).

use alloc::string::String;

use hal::disk::{Failure, SECTOR_BYTES};

/// How long a shutdown may take, in milliseconds: what the controller says (RTD3E),
/// between these bounds.
const SHUTDOWN_MS: (u64, u64) = (5_000, 30_000);

/// The bytes of an answer to Identify.
pub const BYTES: usize = 4096;

/// A controller.
#[derive(Debug, PartialEq, Eq)]
pub struct Identity {
    pub model: String,
    /// The most bytes of a command, when it has a limit.
    pub most_bytes: Option<usize>,
    /// The highest number of a namespace.
    pub namespaces: u32,
    pub shutdown_ms: u64,
}

fn word32(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

impl Identity {
    /// `data`: the [`BYTES`] of the answer.
    pub fn read(data: &[u8]) -> Self {
        let model = data[24..64].iter().map(|&c| if c.is_ascii_graphic() { char::from(c) } else { ' ' });
        let model: String = model.collect();
        // In pages of 4 KiB, a power of two; 0: no limit.
        let most_bytes = match data[77] {
            0 => None,
            power => 1usize.checked_shl(12 + u32::from(power)),
        };
        // In microseconds; 0: not said.
        let shutdown_ms = u64::from(word32(data, 88) / 1000).clamp(SHUTDOWN_MS.0, SHUTDOWN_MS.1);
        Self { model: model.trim().into(), most_bytes, namespaces: word32(data, 516), shutdown_ms }
    }
}

/// The sectors of a namespace; `Ok(None)`: the controller has none of this number.
///
/// # Errors
/// A namespace that Mino does not know how to read.
pub fn sectors(data: &[u8]) -> Result<Option<u64>, Failure> {
    let sectors = u64::from(word32(data, 0)) | u64::from(word32(data, 4)) << 32;
    if sectors == 0 {
        return Ok(None);
    }
    // The format in use: its number is in two parts, for more than 16 of them.
    let format = usize::from(data[26] & 0xF | (data[26] >> 5 & 0b11) << 4);
    let format = word32(data, 128 + 4 * format);
    let (metadata, power) = (format & 0xFFFF, format >> 16 & 0xFF);
    if power != SECTOR_BYTES.trailing_zeros() {
        return Err(Failure { what: "its sectors are not of 512 bytes: 2 to the power", status: power });
    }
    if metadata != 0 {
        return Err(Failure { what: "its sectors have metadata", status: metadata });
    }
    Ok(Some(sectors))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{controller, namespace};

    #[test]
    fn a_controller_says_its_name_and_its_limits() {
        let read = Identity::read(&controller(5));
        let model = "MINO TEST DISK".into();
        let expected = Identity { model, most_bytes: Some(128 * 1024), namespaces: 2, shutdown_ms: 5_000 };
        assert_eq!(read, expected);
        for (microseconds, milliseconds) in [(1_000_000u32, 5_000), (8_000_000, 8_000), (u32::MAX, 30_000)] {
            let mut data = controller(0);
            data[88..92].copy_from_slice(&microseconds.to_le_bytes());
            assert_eq!(Identity::read(&data).shutdown_ms, milliseconds);
        }
        assert_eq!(Identity::read(&controller(0)).most_bytes, None);
        assert_eq!(Identity::read(&controller(255)).most_bytes, None, "a limit that says nothing");
    }

    #[test]
    fn a_namespace_says_its_sectors() {
        assert_eq!(sectors(&namespace(0x1_2345_6789, 9, 0)), Ok(Some(0x1_2345_6789)));
        assert_eq!(sectors(&[0; BYTES]), Ok(None), "no namespace");
        assert!(sectors(&namespace(1000, 12, 0)).is_err(), "sectors of 4096 bytes");
        assert!(sectors(&namespace(1000, 9, 8)).is_err(), "metadata");
        // The format in use, not the first.
        let mut data = namespace(1000, 12, 0);
        data[26] = 0x2 | 1 << 5;
        data[128 + 4 * 18 + 2] = 9;
        assert_eq!(sectors(&data), Ok(Some(1000)));
    }
}
