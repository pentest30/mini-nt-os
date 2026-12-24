//! The controls of `\Device\Svga0` as an i386 process sees them (ADR-033):
//! what draws in user mode asks the kernel for what the SVGA II card offers,
//! for contexts, buffers and surfaces of its own, for the execution of its
//! commands and for the end of them.
//!
//! The interface is Mino's own: no program of the pinned ReactOS knows it. It
//! asks what a `vmwgfx` driver is asked (`vmwgfx_drm.h`), so that the `svga`
//! driver of Mesa can be carried onto it, but takes neither its numbers nor
//! its structures. Everything here is little-endian; layouts are checked at
//! compile time.
//!
//! An object is known by a handle that means something in its file only; 0 is
//! none. The numbers of the card never leave the kernel.

use core::mem::{offset_of, size_of};

/// The name of the device in the kernel's namespace.
pub const DEVICE_NAME: &str = r"\Device\Svga0";

/// The version of this interface ([`SvgaParameter::Version`]).
pub const VERSION: u64 = 1;

/// FILE_DEVICE_VIDEO.
pub const FILE_DEVICE_VIDEO: u32 = 0x0000_0023;

/// CTL_CODE(FILE_DEVICE_VIDEO, 0x800 + function, METHOD_BUFFERED,
/// FILE_READ_ACCESS | FILE_WRITE_ACCESS): a function of a vendor's.
const fn svga_control(function: u32) -> u32 {
    (FILE_DEVICE_VIDEO << 16) | (3 << 14) | ((0x800 + function) << 2)
}

/// A number the device has: in, an [`SvgaParameter`] (u32); out, a u64.
pub const IOCTL_SVGA_GET_PARAMETER: u32 = svga_control(0);
/// The 3D capabilities of the card (`SVGA3D_DEVCAP_*`), by index: out, as many
/// u32 as the buffer holds. A capability that the kernel does not let through
/// is 0.
pub const IOCTL_SVGA_GET_CAPABILITIES: u32 = svga_control(1);
/// Out, [`SvgaObject`].
pub const IOCTL_SVGA_CREATE_CONTEXT: u32 = svga_control(2);
/// In, [`SvgaObject`].
pub const IOCTL_SVGA_DESTROY_CONTEXT: u32 = svga_control(3);
/// In, [`SvgaBufferRequest`]; out, [`SvgaBuffer`]. `STATUS_NO_MEMORY` over
/// [`SvgaParameter::MemoryBytes`], where what is destroyed counts until the
/// card is done with it: the fence of an execution without commands, asked
/// after the destruction, tells when.
pub const IOCTL_SVGA_CREATE_BUFFER: u32 = svga_control(4);
/// In, [`SvgaObject`].
pub const IOCTL_SVGA_DESTROY_BUFFER: u32 = svga_control(5);
/// In, [`SvgaSurfaceRequest`]; out, [`SvgaSurface`].
pub const IOCTL_SVGA_CREATE_SURFACE: u32 = svga_control(6);
/// In, [`SvgaObject`].
pub const IOCTL_SVGA_DESTROY_SURFACE: u32 = svga_control(7);
/// In, [`SvgaExecution`]; out, [`SvgaFences`].
pub const IOCTL_SVGA_EXECUTE: u32 = svga_control(8);
/// In, [`SvgaWait`]; out, [`SvgaFences`].
pub const IOCTL_SVGA_WAIT_FENCE: u32 = svga_control(9);
/// Out, [`SvgaFences`].
pub const IOCTL_SVGA_QUERY_FENCE: u32 = svga_control(10);

/// What [`IOCTL_SVGA_GET_PARAMETER`] can be asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SvgaParameter {
    /// [`VERSION`].
    Version = 0,
    /// The capabilities of the card (`SVGA_CAP_*`).
    Capabilities = 1,
    /// The shader model the kernel lets through: major * 10 + minor.
    ShaderModel = 2,
    /// The largest buffer, in bytes.
    BufferBytes = 3,
    /// What all the buffers of the device may take, in bytes.
    MemoryBytes = 4,
    /// The longest commands of an execution, in bytes.
    CommandBytes = 5,
}

impl SvgaParameter {
    pub const fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::Version,
            1 => Self::Capabilities,
            2 => Self::ShaderModel,
            3 => Self::BufferBytes,
            4 => Self::MemoryBytes,
            5 => Self::CommandBytes,
            _ => return None,
        })
    }
}

/// Declares a structure of little-endian words, its reading from the start of
/// the caller's bytes and its bytes.
macro_rules! wire {
    ($(#[$meta:meta])* $name:ident, $bytes:literal { $($(#[$field_meta:meta])* $field:ident: $kind:ty = $offset:literal,)* }) => {
        $(#[$meta])*
        #[repr(C)]
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct $name {
            $($(#[$field_meta])* pub $field: $kind,)*
        }

        const _: () = {
            assert!(size_of::<$name>() == $bytes);
            $(assert!(offset_of!($name, $field) == $offset);)*
            // No padding: the fields fill the structure.
            assert!(0 $(+ size_of::<$kind>())* == $bytes);
        };

        impl $name {
            pub const SIZE: usize = $bytes;

            /// `None` if `bytes` is shorter than the structure.
            pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
                let bytes = bytes.get(..Self::SIZE)?;
                Some(Self {
                    $($field: <$kind>::from_le_bytes(
                        bytes[$offset..$offset + size_of::<$kind>()].try_into().ok()?,
                    ),)*
                })
            }

            pub fn to_bytes(&self) -> [u8; $bytes] {
                let mut bytes = [0; $bytes];
                $(bytes[$offset..$offset + size_of::<$kind>()].copy_from_slice(&self.$field.to_le_bytes());)*
                bytes
            }
        }
    };
}

wire! {
    /// An object of the file.
    SvgaObject, 4 {
        handle: u32 = 0,
    }
}

wire! {
    /// A buffer to create, zeroed.
    SvgaBufferRequest, 4 {
        /// Not 0; the buffer takes whole pages, but the card knows this size.
        bytes: u32 = 0,
    }
}

wire! {
    /// A buffer: memory that both the process and the card reach.
    SvgaBuffer, 8 {
        handle: u32 = 0,
        /// The handle, in the process, of the section that is its memory. The
        /// process maps it (NtMapViewOfSection) and closes it when it likes.
        section: u32 = 4,
    }
}

wire! {
    /// A surface to create, without content (`SVGA3dCmdDefineGBSurface_v2`).
    SvgaSurfaceRequest, 28 {
        /// SVGA3D_SURFACE_*.
        flags: u32 = 0,
        /// SVGA3dSurfaceFormat.
        format: u32 = 4,
        /// In pixels; of a buffer (SVGA3D_BUFFER), its bytes, 1 and 1.
        width: u32 = 8,
        height: u32 = 12,
        depth: u32 = 16,
        levels: u32 = 20,
        /// The faces of a cube count as layers.
        layers: u32 = 24,
    }
}

wire! {
    SvgaSurface, 8 {
        handle: u32 = 0,
        /// The smallest buffer that can be bound to it.
        bytes: u32 = 4,
    }
}

wire! {
    /// Commands to execute.
    SvgaExecution, 16 {
        /// Their address in the process.
        commands: u32 = 0,
        /// Their size: a multiple of 4.
        bytes: u32 = 4,
        /// The context of the commands `SVGA_3D_CMD_DX_*`, or 0.
        context: u32 = 8,
        /// 0.
        flags: u32 = 12,
    }
}

wire! {
    /// A fence to wait for.
    SvgaWait, 16 {
        fence: u64 = 0,
        /// The longest wait, in microseconds; 0 only looks.
        timeout_us: u32 = 8,
        /// 0.
        flags: u32 = 12,
    }
}

wire! {
    /// Where the card is. Fences are numbers that grow; one is passed once the
    /// card has gone through the commands it was given for, and all those
    /// before.
    SvgaFences, 16 {
        /// The last fence given to the file; that of an execution, for its
        /// answer.
        given: u64 = 0,
        /// The last fence passed.
        passed: u64 = 8,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_codes_are_those_of_ctl_code() {
        // FILE_DEVICE_VIDEO, FILE_READ_DATA | FILE_WRITE_DATA, 0x800.
        assert_eq!(IOCTL_SVGA_GET_PARAMETER, 0x0023_E000);
        assert_eq!(IOCTL_SVGA_QUERY_FENCE, 0x0023_E028);
    }

    #[test]
    fn a_structure_goes_through_its_bytes() {
        let wait = SvgaWait { fence: 0x1_0000_0002, timeout_us: 3, flags: 4 };
        let bytes = wait.to_bytes();
        assert_eq!(bytes, [2, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0]);
        assert_eq!(SvgaWait::from_bytes(&bytes), Some(wait));
        assert_eq!(SvgaWait::from_bytes(&bytes[..15]), None);
    }

    #[test]
    fn a_parameter_has_its_number() {
        for number in 0..=5 {
            assert_eq!(SvgaParameter::from_u32(number).map(|parameter| parameter as u32), Some(number));
        }
        assert_eq!(SvgaParameter::from_u32(6), None);
    }
}
