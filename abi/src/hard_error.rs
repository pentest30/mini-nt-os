//! Hard errors (NtRaiseHardError): the errors that a program, or `ntdll` for
//! it, asks the system to show. The kernel sends each one to `csrss` as an
//! LPC message, HARDERROR_MSG, and `winsrv` answers it with the button of its
//! message box. ReactOS's headers (`ndk/extypes.h`, `ndk/lpctypes.h`) serve as
//! the specification; offsets are checked at compile time, and are those that
//! the pinned `winsrv.dll` reads.

use core::mem::{offset_of, size_of};

use crate::lpc::PortMessage32;

/// HARDERROR_OVERRIDE_ERRORMODE, in the status: the error is shown whatever
/// the hard-error mode of the process.
pub const HARDERROR_OVERRIDE_ERRORMODE: u32 = 0x1000_0000;
/// The parameters of an error, at most (MAXIMUM_HARDERROR_PARAMETERS).
pub const MAXIMUM_HARDERROR_PARAMETERS: usize = 5;
/// RTL_SEM_FAILCRITICALERRORS, in `TEB.HardErrorMode`
/// ([`crate::teb32::Teb32::hard_errors_are_disabled`]): the thread wants no
/// error shown (RtlSetThreadErrorMode).
pub const RTL_SEM_FAILCRITICALERRORS: u32 = 0x0010;

/// HARDERROR_RESPONSE_OPTION: the answers an error accepts, which are the
/// buttons of its box.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseOption {
    AbortRetryIgnore = 0,
    Ok = 1,
    OkCancel = 2,
    RetryCancel = 3,
    YesNo = 4,
    YesNoCancel = 5,
    /// The system stops: `smss` and `csrss` cannot go on.
    ShutdownSystem = 6,
    OkNoWait = 7,
    CancelTryContinue = 8,
}

/// HARDERROR_RESPONSE: nobody was asked.
pub const RESPONSE_RETURN_TO_CALLER: u32 = 0;
/// Nobody could answer, or the caller may not ask.
pub const RESPONSE_NOT_HANDLED: u32 = 1;
pub const RESPONSE_NO: u32 = 5;
pub const RESPONSE_OK: u32 = 6;
/// The last one, ResponseContinue.
pub const RESPONSE_CONTINUE: u32 = 10;

/// HARDERROR_MSG after its header: what the message `LPC_ERROR_EVENT` holds.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HardErrorData32 {
    /// Without `HARDERROR_OVERRIDE_ERRORMODE`.
    pub status: u32,
    pub padding: u32,
    /// The system time of the error.
    pub error_time: u64,
    /// A [`ResponseOption`].
    pub valid_response_options: u32,
    /// The answer, written by the server: `RESPONSE_*`.
    pub response: u32,
    pub number_of_parameters: u32,
    /// Bit N: the parameter N is the address of a UNICODE_STRING.
    pub unicode_string_parameter_mask: u32,
    /// Values, or addresses in the process of the error: `winsrv` reads the
    /// strings there itself.
    pub parameters: [u32; MAXIMUM_HARDERROR_PARAMETERS],
    pub padding2: u32,
}

const _: () = {
    const HEADER: usize = size_of::<PortMessage32>();
    assert!(HEADER + size_of::<HardErrorData32>() == 0x50);
    assert!(HEADER + offset_of!(HardErrorData32, status) == 0x18);
    assert!(HEADER + offset_of!(HardErrorData32, error_time) == 0x20);
    assert!(HEADER + offset_of!(HardErrorData32, valid_response_options) == 0x28);
    assert!(HEADER + offset_of!(HardErrorData32, response) == 0x2C);
    assert!(HEADER + offset_of!(HardErrorData32, number_of_parameters) == 0x30);
    assert!(HEADER + offset_of!(HardErrorData32, unicode_string_parameter_mask) == 0x34);
    assert!(HEADER + offset_of!(HardErrorData32, parameters) == 0x38);
};

impl ResponseOption {
    /// The option of value `value`, or `None` past the last one.
    pub const fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::AbortRetryIgnore,
            1 => Self::Ok,
            2 => Self::OkCancel,
            3 => Self::RetryCancel,
            4 => Self::YesNo,
            5 => Self::YesNoCancel,
            6 => Self::ShutdownSystem,
            7 => Self::OkNoWait,
            8 => Self::CancelTryContinue,
            _ => return None,
        })
    }
}

impl HardErrorData32 {
    /// Its bytes, as they go in the message.
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: integers back to back, the padding named (offsets and size
        // checked above): every byte is initialised.
        unsafe { core::slice::from_raw_parts((self as *const Self).cast::<u8>(), size_of::<Self>()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_option_is_one_of_nine() {
        for value in 0..9 {
            assert_eq!(ResponseOption::from_u32(value).map(|option| option as u32), Some(value));
        }
        assert_eq!(ResponseOption::from_u32(9), None);
        assert_eq!(ResponseOption::from_u32(u32::MAX), None);
    }

    #[test]
    fn the_bytes_of_a_message_are_where_winsrv_reads_them() {
        let data = HardErrorData32 {
            status: 0xC000_0144,
            error_time: 0x0102_0304_0506_0708,
            valid_response_options: 2,
            response: 1,
            number_of_parameters: 4,
            parameters: [0x11, 0x22, 0x33, 0x44, 0],
            ..HardErrorData32::default()
        };
        let bytes = data.as_bytes();
        assert_eq!(bytes.len(), 0x38);
        assert_eq!(bytes[..4], [0x44, 0x01, 0x00, 0xC0]);
        assert_eq!(bytes[8..16], [8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!((bytes[0x10], bytes[0x14], bytes[0x18], bytes[0x1C]), (2, 1, 4, 0));
        assert_eq!((bytes[0x20], bytes[0x24], bytes[0x28], bytes[0x2C], bytes[0x30]), (0x11, 0x22, 0x33, 0x44, 0));
    }
}
