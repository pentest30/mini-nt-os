//! Windows: QEMU keeps the timer resolution it asks for.
//!
//! QEMU asks for the finest timer resolution at its start (timeBeginPeriod),
//! and its emulated clocks rely on it: under TCG, the local APIC timer is a
//! QEMU timer, which the main loop waits for. Windows 11 may ignore that
//! request (power throttling, `PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION`)
//! for a process the user does not see, as QEMU started with `-display none`:
//! its waits then end on the system's default period of 15.6 ms, and the APIC
//! timer, then programmed for 10 ms (for each timer due since ADR-028),
//! interrupted the guest every 15.6 ms. Measured on a laptop on battery (2026-12-07,
//! docs/compat/m8-direct3d.md): a wait of 10 ms lasted 17.7 ms with
//! timeBeginPeriod(1), 10.7 ms once the process was opted out; the guest got
//! 64 clock interrupts a second instead of 100.
//!
//! So each QEMU is opted out of that throttling just after it starts, as a
//! process may do for another (SetProcessInformation). Windows 10, which
//! does not throttle timer resolutions, does not know the flag: it should
//! refuse it as an invalid parameter (not seen), and the same call without
//! the flag then tells it from a malformed one.

use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::process::Child;

/// ProcessPowerThrottling (PROCESS_INFORMATION_CLASS).
const PROCESS_POWER_THROTTLING: i32 = 4;
/// PROCESS_POWER_THROTTLING_CURRENT_VERSION.
const CURRENT_VERSION: u32 = 1;
/// PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION.
const IGNORE_TIMER_RESOLUTION: u32 = 0x4;
/// The error of a flag that this version of Windows does not know.
const ERROR_INVALID_PARAMETER: i32 = 87;

/// PROCESS_POWER_THROTTLING_STATE: the policies of `control_mask` are those
/// the process decides; `state_mask` turns each on (1) or off (0).
#[repr(C)]
struct PowerThrottlingState {
    version: u32,
    control_mask: u32,
    state_mask: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn SetProcessInformation(process: *mut c_void, class: i32, information: *const c_void, size: u32) -> i32;
}

/// Lets `child` keep the timer resolution it asks for, whether the user sees
/// it or not.
pub fn keep(child: &Child) -> Result<(), String> {
    match set_policies(child, IGNORE_TIMER_RESOLUTION) {
        Ok(()) => Ok(()),
        // The flag unknown, not the call malformed: nothing to do.
        Err(error) if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER) && set_policies(child, 0).is_ok() => Ok(()),
        Err(error) => Err(format!("SetProcessInformation: {error}")),
    }
}

/// Turns off for `child` the throttling policies of `control_mask`, and
/// leaves the others to the system.
fn set_policies(child: &Child, control_mask: u32) -> std::io::Result<()> {
    let state = PowerThrottlingState { version: CURRENT_VERSION, control_mask, state_mask: 0 };
    // SAFETY: `child` holds its process handle (all access) open during the
    // call; `state` is a live PROCESS_POWER_THROTTLING_STATE of the size given.
    let set = unsafe {
        SetProcessInformation(
            child.as_raw_handle(),
            PROCESS_POWER_THROTTLING,
            (&raw const state).cast(),
            size_of::<PowerThrottlingState>() as u32,
        )
    };
    if set == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::keep;
    use std::process::{Command, Stdio};

    /// The call is well formed (class, version, size of the state): Windows
    /// accepts it for a child that waits, or (Windows 10) refuses only the
    /// flag.
    #[test]
    fn a_child_keeps_its_timer_resolution() {
        let mut child = Command::new("cmd").stdin(Stdio::piped()).stdout(Stdio::null()).spawn().expect("cmd");
        let kept = keep(&child);
        child.kill().expect("kill cmd");
        child.wait().expect("wait for cmd");
        assert_eq!(kept, Ok(()));
    }
}
