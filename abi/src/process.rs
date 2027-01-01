//! Process values shared with user mode.
//!
//! - The pseudo-handles of the current process and thread.
//! - `MEM_EXECUTE_OPTION_*`: a process's execute options (DEP, ADR-020), as
//!   `NtQueryInformationProcess` and `NtSetInformationProcess` exchange them
//!   (`ProcessExecuteFlags`, M3).
//! - The classes of those two services this kernel knows, and what they
//!   exchange (PROCESS_BASIC_INFORMATION) ; NtCreateProcessEx's flags ;
//!   INITIAL_TEB, the stack NtCreateThread is given (M5) ; the classes of
//!   NtQueryInformationThread (THREAD_BASIC_INFORMATION, KERNEL_USER_TIMES).
//!   ReactOS's NDK
//!   headers (`pstypes.h`) serve as the specification of the formats;
//!   offsets are checked at compile time.

use core::mem::{offset_of, size_of};

/// `NtCurrentProcess()`: the calling process, without a handle.
pub const NT_CURRENT_PROCESS: u32 = 0xFFFF_FFFF;
/// `NtCurrentThread()`: the calling thread, without a handle.
pub const NT_CURRENT_THREAD: u32 = 0xFFFF_FFFE;

/// DEP is on: pages without an execute protection do not execute.
pub const MEM_EXECUTE_OPTION_DISABLE: u32 = 0x01;
/// DEP is off: every readable page executes.
pub const MEM_EXECUTE_OPTION_ENABLE: u32 = 0x02;
/// Under DEP, the ATL thunks of old programs are not emulated.
pub const MEM_EXECUTE_OPTION_DISABLE_THUNK_EMULATION: u32 = 0x04;
/// The options can no longer change.
pub const MEM_EXECUTE_OPTION_PERMANENT: u32 = 0x08;
/// The flags this kernel accepts.
pub const MEM_EXECUTE_OPTION_VALID_FLAGS: u32 = 0x0F;

/// QUOTA_LIMITS_EX on i386: sizes in bytes, all ones for no limit.
/// QUOTA_LIMITS is its beginning, up to `time_limit`
/// ([`QUOTA_LIMITS_SIZE`]).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotaLimits32 {
    pub paged_pool_limit: u32,
    pub non_paged_pool_limit: u32,
    pub minimum_working_set_size: u32,
    pub maximum_working_set_size: u32,
    pub pagefile_limit: u32,
    pub padding: u32,
    /// The CPU time the process may take, in 100 ns units.
    pub time_limit: u64,
    pub working_set_limit: u32,
    pub reserved: [u32; 3],
    /// `QUOTA_LIMITS_HARDWS_*`.
    pub flags: u32,
    pub cpu_rate_limit: u32,
}

/// The size of QUOTA_LIMITS.
pub const QUOTA_LIMITS_SIZE: usize = 0x20;
/// QUOTA_LIMITS_HARDWS_MIN_DISABLE, QUOTA_LIMITS_HARDWS_MAX_DISABLE: the
/// process may go below its minimum working set, and above its maximum.
pub const QUOTA_LIMITS_HARDWS_MIN_DISABLE: u32 = 0x02;
pub const QUOTA_LIMITS_HARDWS_MAX_DISABLE: u32 = 0x08;

const _: () = {
    assert!(size_of::<QuotaLimits32>() == 0x38);
    assert!(offset_of!(QuotaLimits32, minimum_working_set_size) == 0x08);
    assert!(offset_of!(QuotaLimits32, pagefile_limit) == 0x10);
    assert!(offset_of!(QuotaLimits32, time_limit) == 0x18);
    assert!(offset_of!(QuotaLimits32, working_set_limit) == QUOTA_LIMITS_SIZE);
    assert!(offset_of!(QuotaLimits32, flags) == 0x30);
};

impl QuotaLimits32 {
    /// Its bytes, as they go to the caller.
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: integer fields and explicit padding (offsets checked above):
        // every byte is initialized.
        unsafe { core::slice::from_raw_parts((self as *const Self).cast(), size_of::<Self>()) }
    }
}

/// VM_COUNTERS_EX on i386, sizes in bytes; VM_COUNTERS is all of it but its
/// last field ([`VM_COUNTERS_SIZE`]).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmCounters32 {
    pub peak_virtual_size: u32,
    pub virtual_size: u32,
    pub page_fault_count: u32,
    pub peak_working_set_size: u32,
    pub working_set_size: u32,
    pub quota_peak_paged_pool_usage: u32,
    pub quota_paged_pool_usage: u32,
    pub quota_peak_non_paged_pool_usage: u32,
    pub quota_non_paged_pool_usage: u32,
    /// What the process has committed (CommitCharge), not what is in a file.
    pub pagefile_usage: u32,
    pub peak_pagefile_usage: u32,
    /// VM_COUNTERS_EX only: `pagefile_usage` again.
    pub private_usage: u32,
}

/// The size of VM_COUNTERS, without `private_usage`.
pub const VM_COUNTERS_SIZE: usize = 0x2C;

const _: () = {
    assert!(size_of::<VmCounters32>() == 0x30);
    assert!(offset_of!(VmCounters32, page_fault_count) == 0x08);
    assert!(offset_of!(VmCounters32, working_set_size) == 0x10);
    assert!(offset_of!(VmCounters32, pagefile_usage) == 0x24);
    assert!(offset_of!(VmCounters32, private_usage) == VM_COUNTERS_SIZE);
};

impl VmCounters32 {
    /// Its bytes, as they go to the caller.
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: integer fields without padding (size checked above): every
        // byte is initialized.
        unsafe { core::slice::from_raw_parts((self as *const Self).cast(), size_of::<Self>()) }
    }
}

/// ProcessBasicInformation (NtQueryInformationProcess).
pub const PROCESS_BASIC_INFORMATION: u32 = 0;
/// ProcessQuotaLimits: the process's limits ([`QuotaLimits32`]).
pub const PROCESS_QUOTA_LIMITS: u32 = 1;
/// ProcessVmCounters: the process's memory ([`VmCounters32`]).
pub const PROCESS_VM_COUNTERS: u32 = 3;
/// ProcessBasePriority: a KPRIORITY, the base priority of the process's
/// threads (NtSetInformationProcess).
pub const PROCESS_BASE_PRIORITY: u32 = 5;
/// ProcessDebugPort: a 32-bit HANDLE, zero without a user debugger,
/// otherwise -1 (not the debugger's port handle).
pub const PROCESS_DEBUG_PORT: u32 = 7;
/// ProcessExceptionPort: a HANDLE, the LPC port that the process's unhandled
/// exceptions go to (that of csrss), set once (NtSetInformationProcess).
pub const PROCESS_EXCEPTION_PORT: u32 = 8;
/// ProcessAccessToken: a PROCESS_ACCESS_TOKEN (the handle of a primary
/// token, then that of a thread, unused), the process's new primary token
/// (NtSetInformationProcess, CreateProcessAsUser).
pub const PROCESS_ACCESS_TOKEN: u32 = 9;
/// ProcessDefaultHardErrorMode: a ULONG, `SEM_*` flags of the process.
pub const PROCESS_DEFAULT_HARD_ERROR_MODE: u32 = 12;
/// ProcessSessionInformation: the process's session.
pub const PROCESS_SESSION_INFORMATION: u32 = 24;
/// ProcessAffinityMask (NtSetInformationProcess): a KAFFINITY, the
/// processors of the process's threads, those that run and those to come.
pub const PROCESS_AFFINITY_MASK: u32 = 21;
/// ThreadAffinityMask (NtSetInformationThread): a KAFFINITY, the processors
/// the thread may run on, among its process's.
pub const THREAD_AFFINITY_MASK: u32 = 4;
/// ThreadIdealProcessor (NtSetInformationThread): a ULONG, the processor the
/// thread prefers; the status returned is the previous one, and
/// [`MAXIMUM_PROCESSORS`] only asks for it.
pub const THREAD_IDEAL_PROCESSOR: u32 = 13;
/// MAXIMUM_PROCESSORS of i386: the bits of a KAFFINITY.
pub const MAXIMUM_PROCESSORS: u32 = 32;
/// ProcessBreakOnTermination: a ULONG, non-zero for a critical process,
/// whose end stops the system.
pub const PROCESS_BREAK_ON_TERMINATION: u32 = 29;
/// ThreadImpersonationToken (NtSetInformationThread): the HANDLE of an
/// impersonation token for the thread to impersonate, or NULL to revert to
/// itself.
pub const THREAD_IMPERSONATION_TOKEN: u32 = 5;
/// ThreadBasePriority (NtSetInformationThread): a LONG, the thread's base
/// priority relative to its process's, from THREAD_BASE_PRIORITY_MIN (-2) to
/// THREAD_BASE_PRIORITY_MAX (2), or the saturation of SetThreadPriority's
/// THREAD_PRIORITY_TIME_CRITICAL and THREAD_PRIORITY_IDLE
/// ([`THREAD_BASE_PRIORITY_SATURATION`]).
pub const THREAD_BASE_PRIORITY: u32 = 3;
/// THREAD_BASE_PRIORITY_MAX, THREAD_BASE_PRIORITY_MIN.
pub const THREAD_BASE_PRIORITY_MAX: i32 = 2;
pub const THREAD_BASE_PRIORITY_MIN: i32 = -2;
/// `(HIGH_PRIORITY + 1) / 2`: the increment of a saturated base priority
/// (THREAD_BASE_PRIORITY_LOWRT + 1, the opposite for THREAD_BASE_PRIORITY_IDLE
/// - 1), the highest or the lowest of the process's class.
pub const THREAD_BASE_PRIORITY_SATURATION: i32 = 16;
/// ThreadBreakOnTermination (NtSetInformationThread): a ULONG, non-zero for
/// a critical thread.
pub const THREAD_BREAK_ON_TERMINATION: u32 = 18;
/// SEM_FAILCRITICALERRORS: the hard-error mode of System, which every process
/// inherits from its creator.
pub const SEM_FAILCRITICALERRORS: u32 = 0x0001;
/// ProcessLUIDDeviceMapsEnabled: a ULONG, non-zero when each logon session
/// has its own DOS devices.
pub const PROCESS_LUID_DEVICE_MAPS_ENABLED: u32 = 28;
/// ProcessDeviceMap: the DOS drives the process sees
/// (PROCESS_DEVICEMAP_INFORMATION's Query: DriveMap, DriveType[32]).
pub const PROCESS_DEVICE_MAP: u32 = 23;
/// The size of PROCESS_DEVICEMAP_INFORMATION's Query, and of
/// PROCESS_DEVICEMAP_INFORMATION_EX (with its Flags).
pub const PROCESS_DEVICEMAP_QUERY_SIZE: u32 = 36;
pub const PROCESS_DEVICEMAP_EX_SIZE: u32 = 40;

/// DOSDEVICE_DRIVE_*: a drive's type in a device map (GetDriveType's
/// DRIVE_* from 2 on).
pub mod dosdevice_drive {
    pub const UNKNOWN: u8 = 0;
    pub const CALCULATE: u8 = 1;
    pub const REMOVABLE: u8 = 2;
    pub const FIXED: u8 = 3;
    pub const REMOTE: u8 = 4;
    pub const CDROM: u8 = 5;
    pub const RAMDISK: u8 = 6;
}
/// ProcessCookie: a ULONG, the process's random cookie (pointer encoding),
/// for the calling process only.
pub const PROCESS_COOKIE: u32 = 36;

/// NtCreateProcessEx: the new process inherits the inheritable handles of
/// its parent (NtCreateProcess's InheritObjectTable).
pub const PROCESS_CREATE_FLAGS_INHERIT_HANDLES: u32 = 0x04;
/// The flags NtCreateProcessEx knows: breakaway from a job, no debug
/// inheritance, inherited handles, an address space given by the caller.
pub const PROCESS_CREATE_FLAGS_LEGAL_MASK: u32 = 0x0F;

/// PROCESS_BASIC_INFORMATION.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcessBasicInformation32 {
    /// `STATUS_PENDING` while it lives.
    pub exit_status: u32,
    pub peb_base_address: u32,
    pub affinity_mask: u32,
    /// KPRIORITY.
    pub base_priority: i32,
    pub unique_process_id: u32,
    pub inherited_from_unique_process_id: u32,
}

const _: () = {
    assert!(size_of::<ProcessBasicInformation32>() == 0x18);
    assert!(offset_of!(ProcessBasicInformation32, peb_base_address) == 0x04);
    assert!(offset_of!(ProcessBasicInformation32, base_priority) == 0x0C);
    assert!(offset_of!(ProcessBasicInformation32, unique_process_id) == 0x10);
    assert!(offset_of!(ProcessBasicInformation32, inherited_from_unique_process_id) == 0x14);
};

impl ProcessBasicInformation32 {
    /// Its bytes, as they go to the caller.
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: six 32-bit fields, no padding (size checked above): every
        // byte is initialised.
        unsafe { core::slice::from_raw_parts((self as *const Self).cast::<u8>(), size_of::<Self>()) }
    }
}

/// ThreadBasicInformation (NtQueryInformationThread).
pub const THREAD_BASIC_INFORMATION: u32 = 0;
/// ThreadTimes (NtQueryInformationThread): KERNEL_USER_TIMES.
pub const THREAD_TIMES: u32 = 1;
/// ThreadAmILastThread (NtQueryInformationThread): a ULONG, 1 if the
/// thread's process has no other live thread (kernel32's ExitThread asks
/// before ending a thread, to end the process instead).
pub const THREAD_AM_I_LAST_THREAD: u32 = 12;
/// ThreadIsTerminated (NtQueryInformationThread): a ULONG, 1 once the
/// thread's end is asked for or under way.
pub const THREAD_IS_TERMINATED: u32 = 20;

/// THREAD_BASIC_INFORMATION.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ThreadBasicInformation32 {
    /// `STATUS_PENDING` while it lives.
    pub exit_status: u32,
    pub teb_base_address: u32,
    pub client_id: crate::teb32::ClientId32,
    pub affinity_mask: u32,
    /// KPRIORITY: its current priority.
    pub priority: i32,
    /// Its base priority, relative to its process's (KeQueryBasePriorityThread).
    pub base_priority: i32,
}

const _: () = {
    assert!(size_of::<ThreadBasicInformation32>() == 0x1C);
    assert!(offset_of!(ThreadBasicInformation32, teb_base_address) == 0x04);
    assert!(offset_of!(ThreadBasicInformation32, client_id) == 0x08);
    assert!(offset_of!(ThreadBasicInformation32, affinity_mask) == 0x10);
    assert!(offset_of!(ThreadBasicInformation32, priority) == 0x14);
    assert!(offset_of!(ThreadBasicInformation32, base_priority) == 0x18);
};

impl ThreadBasicInformation32 {
    /// Its bytes, as they go to the caller.
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: seven 32-bit fields, no padding (size checked above): every
        // byte is initialised.
        unsafe { core::slice::from_raw_parts((self as *const Self).cast::<u8>(), size_of::<Self>()) }
    }
}

/// KERNEL_USER_TIMES, in 100 ns units: times of day (FILETIME) for the
/// creation and the end, durations for the time spent in kernel and in user
/// mode.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KernelUserTimes {
    pub create_time: u64,
    /// 0 while it lives.
    pub exit_time: u64,
    pub kernel_time: u64,
    pub user_time: u64,
}

const _: () = {
    assert!(size_of::<KernelUserTimes>() == 0x20);
    assert!(offset_of!(KernelUserTimes, exit_time) == 0x08);
    assert!(offset_of!(KernelUserTimes, kernel_time) == 0x10);
    assert!(offset_of!(KernelUserTimes, user_time) == 0x18);
};

impl KernelUserTimes {
    /// Its bytes, as they go to the caller.
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: four 64-bit fields, no padding (size checked above): every
        // byte is initialised.
        unsafe { core::slice::from_raw_parts((self as *const Self).cast::<u8>(), size_of::<Self>()) }
    }
}

/// INITIAL_TEB: the user stack a new thread is given (RtlCreateUserThread).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InitialTeb32 {
    /// The stack of a fixed-size thread (OS/2); null otherwise.
    pub old_stack_base: u32,
    pub old_stack_limit: u32,
    /// Its top.
    pub stack_base: u32,
    /// The bottom of its committed part.
    pub stack_limit: u32,
    /// The start of its reservation.
    pub stack_allocation_base: u32,
}

const _: () = {
    assert!(size_of::<InitialTeb32>() == 0x14);
    assert!(offset_of!(InitialTeb32, stack_base) == 0x08);
    assert!(offset_of!(InitialTeb32, stack_allocation_base) == 0x10);
};
