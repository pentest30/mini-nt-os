//! Bug check codes: the first value of the fatal error screen
//! (`KeBugCheckEx`), with the meaning that XP gives them and their documented
//! parameters.

/// A bug check code.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct BugCheckCode(pub u32);

impl BugCheckCode {
    /// A reference to pageable or invalid memory at DISPATCH_LEVEL or above.
    /// P1: the address; P2: the IRQL; P3: bit 0 set for a write, bit 3 for
    /// an instruction fetch; P4: the instruction that referenced it.
    pub const IRQL_NOT_LESS_OR_EQUAL: Self = Self(0x0A);
    /// A kernel-mode exception that nothing handled. P1: the exception code
    /// (NTSTATUS); P2: where it happened; P3, P4: its first two parameters.
    ///
    /// A violated invariant (`panic!`, 06 §5) ends here with P1 =
    /// `STATUS_BREAKPOINT`, as a failed assertion does on XP when no kernel
    /// debugger is attached.
    pub const KMODE_EXCEPTION_NOT_HANDLED: Self = Self(0x1E);
    /// A hard error that ends the system (NtRaiseHardError with
    /// OptionShutdownSystem): `smss` or `csrss` cannot go on. P1: the status;
    /// P2 to P4: its first parameters.
    pub const FATAL_UNHANDLED_HARD_ERROR: Self = Self(0x4C);
    /// A kernel-mode reference to an invalid address. P1: the address; P2: 0
    /// for a read, 1 for a write; P3: the instruction that referenced it.
    pub const PAGE_FAULT_IN_NONPAGED_AREA: Self = Self(0x50);
    /// A CPU trap that the kernel cannot handle (double fault, stack overflow
    /// into a guard page…). P1: the trap number.
    pub const UNEXPECTED_KERNEL_MODE_TRAP: Self = Self(0x7F);
    /// A critical process or thread (`ProcessBreakOnTermination`,
    /// `ThreadBreakOnTermination`: smss, csrss…) ended. P1: the object type
    /// (3 for a process, 6 for a thread); P2: the object; P3: the image name
    /// of its process; P4: the message.
    pub const CRITICAL_OBJECT_TERMINATION: Self = Self(0xF4);
    /// The clock of a processor stopped for too long: it masks its interrupts. P1:
    /// how many ticks another processor saw meanwhile; P4: the processor.
    pub const CLOCK_WATCHDOG_TIMEOUT: Self = Self(0x101);
    /// A processor stayed too long at DISPATCH_LEVEL or above. P1: 1; P2: how many
    /// ticks; P3: the IRQL that the clock interrupted.
    pub const DPC_WATCHDOG_VIOLATION: Self = Self(0x133);
    /// win32k cannot start: `csrss` asked for another version of USER
    /// (NtUserInitialize). P3: the version asked for; P4: USER's.
    pub const WIN32K_INIT_OR_RIT_FAILURE: Self = Self(0xFF);

    /// The symbolic name of a known code, or `None`.
    pub const fn name(self) -> Option<&'static str> {
        match self {
            Self::IRQL_NOT_LESS_OR_EQUAL => Some("IRQL_NOT_LESS_OR_EQUAL"),
            Self::KMODE_EXCEPTION_NOT_HANDLED => Some("KMODE_EXCEPTION_NOT_HANDLED"),
            Self::FATAL_UNHANDLED_HARD_ERROR => Some("FATAL_UNHANDLED_HARD_ERROR"),
            Self::PAGE_FAULT_IN_NONPAGED_AREA => Some("PAGE_FAULT_IN_NONPAGED_AREA"),
            Self::UNEXPECTED_KERNEL_MODE_TRAP => Some("UNEXPECTED_KERNEL_MODE_TRAP"),
            Self::CRITICAL_OBJECT_TERMINATION => Some("CRITICAL_OBJECT_TERMINATION"),
            Self::WIN32K_INIT_OR_RIT_FAILURE => Some("WIN32K_INIT_OR_RIT_FAILURE"),
            Self::CLOCK_WATCHDOG_TIMEOUT => Some("CLOCK_WATCHDOG_TIMEOUT"),
            Self::DPC_WATCHDOG_VIOLATION => Some("DPC_WATCHDOG_VIOLATION"),
            _ => None,
        }
    }
}

impl core::fmt::Debug for BugCheckCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => write!(f, "{name} ({:#x})", self.0),
            None => write!(f, "BugCheckCode({:#x})", self.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_codes_have_their_name() {
        assert_eq!(BugCheckCode(0x0A).name(), Some("IRQL_NOT_LESS_OR_EQUAL"));
        assert_eq!(BugCheckCode(0x7F).name(), Some("UNEXPECTED_KERNEL_MODE_TRAP"));
        assert_eq!(BugCheckCode(0x1E).name(), Some("KMODE_EXCEPTION_NOT_HANDLED"));
        assert_eq!(BugCheckCode(0x50).name(), Some("PAGE_FAULT_IN_NONPAGED_AREA"));
        assert_eq!(BugCheckCode(0x4C).name(), Some("FATAL_UNHANDLED_HARD_ERROR"));
        assert_eq!(BugCheckCode(0x1234).name(), None);
    }
}
