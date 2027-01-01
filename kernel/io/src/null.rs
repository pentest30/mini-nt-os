//! Le périphérique nul, `\Device\Null` : ce qu'on y écrit disparaît, et il n'y
//! a rien à y lire.
//!
//! Un pilote ([`Driver`]) dont chaque nom ouvre un fichier : la suite du nom et
//! la disposition ne comptent pas. Ses réponses sont celles de Windows 11,
//! relevées par un programme de test ; `drivers/base/null/null.c` de ReactOS
//! 0.4.16 sert de spécification. Le lien `\??\NUL` vient de `smss`
//! (`DOS Devices` de la ruche SYSTEM), comme `\??\PIPE`.

use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::file::{
    FileFsDeviceInformation, FileStandardInformation, FILE_DEVICE_NULL, FILE_DEVICE_SECURE_OPEN,
    FILE_STANDARD_INFORMATION,
};
use abi::ntstatus::{NtStatus, STATUS_END_OF_FILE, STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_INFO_CLASS};

use crate::device_file::{Control, DeviceControl, Driver, UserMemory};
use crate::request::{Io, Request};

/// Le nom du périphérique.
pub const DEVICE_NAME: &str = "\\Device\\Null";

/// Le pilote du périphérique nul.
pub struct Null;

impl Driver for Null {
    fn create(&self, _remaining: &str) -> Result<Arc<dyn DeviceControl>, NtStatus> {
        Ok(Arc::new(NullFile))
    }
}

/// Un fichier ouvert du périphérique nul : il ne retient rien.
struct NullFile;

impl DeviceControl for NullFile {
    fn control(&self, _control: &Control, _request: &Arc<Request>) -> Result<Io, NtStatus> {
        Err(STATUS_INVALID_DEVICE_REQUEST)
    }

    /// Les attributs étendus ne comptent pas plus que le nom.
    fn set_extended_attributes(&self, _list: &[u8]) -> Result<(), NtStatus> {
        Ok(())
    }

    /// 0, pas `FILE_OPENED` : CreateFileW (OPEN_ALWAYS) y lirait que le
    /// fichier existait (`ERROR_ALREADY_EXISTS`).
    fn opened_information(&self) -> u32 {
        0
    }

    fn read(&self, _length: usize) -> Result<Vec<u8>, NtStatus> {
        Err(STATUS_END_OF_FILE)
    }

    /// Tout est écrit ; la mémoire de l'appelant n'est même pas lue.
    fn write(&self, _user: &dyn UserMemory, _address: u32, length: usize) -> Result<usize, NtStatus> {
        Ok(length)
    }

    fn lock_control(&self) -> Result<(), NtStatus> {
        Ok(())
    }

    fn query_information(&self, class: u32) -> Result<Vec<u8>, NtStatus> {
        match class {
            FILE_STANDARD_INFORMATION => {
                Ok(FileStandardInformation { number_of_links: 1, ..Default::default() }.to_bytes().into())
            }
            _ => Err(STATUS_INVALID_INFO_CLASS),
        }
    }

    fn device_information(&self) -> Option<FileFsDeviceInformation> {
        Some(FileFsDeviceInformation { device_type: FILE_DEVICE_NULL, characteristics: FILE_DEVICE_SECURE_OPEN })
    }
}

#[cfg(test)]
mod tests {
    use abi::file::{FILE_BASIC_INFORMATION, FILE_NAME_INFORMATION};

    use super::*;
    use crate::device_file::NoUserMemory;

    #[test]
    fn what_is_written_goes_nowhere_and_nothing_is_read() {
        for name in ["", "\\", "\\anything"] {
            let file = Null.create(name).unwrap();
            // No byte is read from the caller, whatever the length.
            assert_eq!(file.write(&NoUserMemory, 0x10, 5), Ok(5), "{name:?}");
            assert_eq!(file.write(&NoUserMemory, 0, 0), Ok(0));
            assert_eq!(file.write(&NoUserMemory, 0x1_0000, 0x7000_0000), Ok(0x7000_0000));
            assert_eq!(file.read(16), Err(STATUS_END_OF_FILE));
            assert_eq!(file.read(0), Err(STATUS_END_OF_FILE), "even for no byte");
            assert_eq!((file.opened_information(), file.lock_control()), (0, Ok(())));
        }
    }

    #[test]
    fn it_describes_itself_as_the_null_device() {
        let file = Null.create("").unwrap();
        let standard = file.query_information(FILE_STANDARD_INFORMATION).unwrap();
        let mut expected = [0u8; 24];
        expected[16] = 1; // NumberOfLinks
        assert_eq!(standard, expected);
        for class in [FILE_BASIC_INFORMATION, FILE_NAME_INFORMATION] {
            assert_eq!(file.query_information(class), Err(STATUS_INVALID_INFO_CLASS));
        }
        let device = file.device_information().unwrap();
        assert_eq!((device.device_type, device.characteristics), (0x15, 0x100));
    }
}
