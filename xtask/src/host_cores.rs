//! `--host-cores`: QEMU held on one class of the host's cores.
//!
//! A host with cores of two kinds (Intel's performance and efficiency cores)
//! gives a QEMU without affinity the time of either, as the host's scheduler
//! sees fit: the frame rates of the M8 measurements (docs/compat/m8-smp.md,
//! step 7) went from 2.5 to 5.4 frames a second for Quake, depending on the
//! cores QEMU got. Held on one class, a measurement can be repeated.
//!
//! The class of each core is its efficiency class, as the host reports it
//! (Windows: GetLogicalProcessorInformationEx, `EfficiencyClass`; a higher
//! class is a faster core): `performance` is the highest class, `efficiency`
//! the lowest. A host whose cores are all of one class has nothing to choose
//! from: the option is refused there. The affinity is set on QEMU's process
//! just after it starts, then read back; a run whose QEMU could not be held
//! does not go on. Windows only for now (the processors of the first
//! processor group).

use crate::Result;

/// A class of the host's cores.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreClass {
    /// The cores of the highest efficiency class: the fastest.
    Performance,
    /// The cores of the lowest efficiency class.
    Efficiency,
}

impl CoreClass {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "performance" => Ok(CoreClass::Performance),
            "efficiency" => Ok(CoreClass::Efficiency),
            other => Err(format!("--host-cores `{other}`: performance or efficiency")),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            CoreClass::Performance => "performance",
            CoreClass::Efficiency => "efficiency",
        }
    }
}

/// The logical processors of `class`, as an affinity mask, from the host's
/// cores: the efficiency class of each and the mask of its logical
/// processors.
#[cfg_attr(all(not(windows), not(test)), expect(dead_code, reason = "only the Windows implementation holds QEMU"))]
pub fn class_mask(cores: &[(u8, u64)], class: CoreClass) -> Result<u64> {
    let classes = cores.iter().map(|&(efficiency, _)| efficiency);
    let (Some(lowest), Some(highest)) = (classes.clone().min(), classes.max()) else {
        return Err("--host-cores: the host reports no processor cores".into());
    };
    if lowest == highest {
        return Err(format!(
            "--host-cores: the host's cores are all of one class ({lowest}), there is no {} class to choose",
            class.name()
        ));
    }
    let wanted = match class {
        CoreClass::Performance => highest,
        CoreClass::Efficiency => lowest,
    };
    Ok(cores.iter().filter(|&&(efficiency, _)| efficiency == wanted).fold(0, |mask, &(_, core)| mask | core))
}

/// The logical processors of `mask`, as ranges: `0-3`, `0, 2, 4-11`.
#[cfg_attr(all(not(windows), not(test)), expect(dead_code, reason = "only the Windows implementation holds QEMU"))]
pub fn ranges(mask: u64) -> String {
    let mut parts = Vec::new();
    let mut bit = 0;
    while bit < 64 {
        if mask & (1 << bit) == 0 {
            bit += 1;
            continue;
        }
        let start = bit;
        while bit < 64 && mask & (1 << bit) != 0 {
            bit += 1;
        }
        let end = bit - 1;
        parts.push(if start == end { start.to_string() } else { format!("{start}-{end}") });
    }
    parts.join(", ")
}

/// Holds `child` on the host's cores of `class`; what it is held on, for the
/// run's output.
#[cfg(windows)]
pub fn hold(child: &std::process::Child, class: CoreClass) -> Result<String> {
    windows::hold(child, class)
}

/// Only Windows hosts can hold QEMU for now.
#[cfg(not(windows))]
pub fn hold(_child: &std::process::Child, _class: CoreClass) -> Result<String> {
    Err("--host-cores is only implemented on Windows hosts".into())
}

#[cfg(windows)]
mod windows {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    use super::{class_mask, ranges, CoreClass};
    use crate::Result;

    type Handle = *mut c_void;

    /// RelationProcessorCore (LOGICAL_PROCESSOR_RELATIONSHIP).
    const RELATION_PROCESSOR_CORE: u32 = 0;
    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;

    // SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, then its PROCESSOR_RELATIONSHIP
    // from offset 8 (64 bits): Relationship (u32), Size (u32); Flags (u8),
    // EfficiencyClass (u8), Reserved ([u8; 20]), GroupCount (u16), then the
    // GROUP_AFFINITY array, aligned on 8: Mask (usize), Group (u16), three
    // reserved u16.
    const SIZE: usize = 4;
    const EFFICIENCY_CLASS: usize = 8 + 1;
    const GROUP_COUNT: usize = 8 + 22;
    const GROUP_MASK: usize = 8 + 24;
    const GROUP_AFFINITY_SIZE: usize = 16;
    /// Group, in a GROUP_AFFINITY.
    const GROUP: usize = 8;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLogicalProcessorInformationEx(relationship: u32, buffer: *mut c_void, length: *mut u32) -> i32;
        fn SetProcessAffinityMask(process: Handle, mask: usize) -> i32;
        fn GetProcessAffinityMask(process: Handle, process_mask: *mut usize, system_mask: *mut usize) -> i32;
    }

    pub fn hold(child: &Child, class: CoreClass) -> Result<String> {
        let mask = class_mask(&cores()?, class)?;
        let handle = child.as_raw_handle();
        // SAFETY: `child` holds its process handle open during the call, with
        // every access right (this process created it).
        if unsafe { SetProcessAffinityMask(handle, mask as usize) } == 0 {
            return Err(format!("SetProcessAffinityMask({mask:#x}): {}", std::io::Error::last_os_error()));
        }
        let (mut held, mut system) = (0usize, 0usize);
        // SAFETY: as above; both masks are live locals.
        if unsafe { GetProcessAffinityMask(handle, &mut held, &mut system) } == 0 {
            return Err(format!("GetProcessAffinityMask: {}", std::io::Error::last_os_error()));
        }
        if held as u64 != mask {
            return Err(format!("QEMU's affinity reads {held:#x} instead of {mask:#x}"));
        }
        Ok(format!("logical processors {} (mask {mask:#x})", ranges(mask)))
    }

    /// The host's cores in the first processor group: the efficiency class
    /// of each, and the mask of its logical processors.
    pub fn cores() -> Result<Vec<(u8, u64)>> {
        let mut length = 0u32;
        // SAFETY: no buffer: the call gives the length it needs.
        let sized =
            unsafe { GetLogicalProcessorInformationEx(RELATION_PROCESSOR_CORE, std::ptr::null_mut(), &mut length) };
        let error = std::io::Error::last_os_error();
        if sized != 0 || error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER) {
            return Err(format!("GetLogicalProcessorInformationEx: {error}"));
        }
        // In u64, for the alignment of the structures written there.
        let mut buffer = vec![0u64; (length as usize).div_ceil(8)];
        // SAFETY: `buffer` holds at least `length` bytes, aligned on 8.
        let filled = unsafe {
            GetLogicalProcessorInformationEx(RELATION_PROCESSOR_CORE, buffer.as_mut_ptr().cast(), &mut length)
        };
        if filled == 0 {
            return Err(format!("GetLogicalProcessorInformationEx: {}", std::io::Error::last_os_error()));
        }
        let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_le_bytes()).take(length as usize).collect();
        parse(&bytes)
    }

    /// The cores of a RelationProcessorCore buffer, in the first group.
    pub fn parse(bytes: &[u8]) -> Result<Vec<(u8, u64)>> {
        let field = |at: usize, len: usize| bytes.get(at..at + len);
        let mut cores = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            let malformed = || format!("GetLogicalProcessorInformationEx: a malformed entry at {at}");
            let size =
                field(at + SIZE, 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).ok_or_else(malformed)?;
            let efficiency = *bytes.get(at + EFFICIENCY_CLASS).ok_or_else(malformed)?;
            let groups = field(at + GROUP_COUNT, 2).map(|b| u16::from_le_bytes([b[0], b[1]])).ok_or_else(malformed)?;
            if size == 0 {
                return Err(malformed());
            }
            for index in 0..usize::from(groups) {
                let affinity = at + GROUP_MASK + index * GROUP_AFFINITY_SIZE;
                let mask = field(affinity, 8)
                    .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
                    .ok_or_else(malformed)?;
                let group =
                    field(affinity + GROUP, 2).map(|b| u16::from_le_bytes([b[0], b[1]])).ok_or_else(malformed)?;
                if group == 0 {
                    cores.push((efficiency, mask));
                }
            }
            at += size as usize;
        }
        Ok(cores)
    }

    #[cfg(test)]
    mod tests {
        use super::{cores, parse};

        #[link(name = "kernel32")]
        extern "system" {
            fn GetActiveProcessorCount(group: u16) -> u32;
        }

        /// One entry of a RelationProcessorCore buffer, of one group.
        fn entry(efficiency: u8, mask: u64, group: u16) -> Vec<u8> {
            let mut bytes = vec![0u8; 48];
            bytes[4..8].copy_from_slice(&48u32.to_le_bytes());
            bytes[9] = efficiency;
            bytes[30..32].copy_from_slice(&1u16.to_le_bytes());
            bytes[32..40].copy_from_slice(&mask.to_le_bytes());
            bytes[40..42].copy_from_slice(&group.to_le_bytes());
            bytes
        }

        #[test]
        fn a_buffer_gives_each_core_of_the_first_group() {
            let bytes = [entry(1, 0x3, 0), entry(0, 0x10, 0), entry(0, 0x1, 1)].concat();
            assert_eq!(parse(&bytes).unwrap(), vec![(1, 0x3), (0, 0x10)]);
        }

        #[test]
        fn a_truncated_buffer_is_refused() {
            assert!(parse(&entry(1, 0x3, 0)[..20]).is_err());
        }

        #[test]
        fn this_host_reports_each_of_its_logical_processors_once() {
            let cores = cores().unwrap();
            let all = cores.iter().fold(0u64, |mask, &(_, core)| {
                assert_eq!(mask & core, 0, "a logical processor in two cores: {cores:x?}");
                mask | core
            });
            // The logical processors of the first group, which `cores` reads,
            // whatever the affinity this process inherited.
            // SAFETY: no pointer; group 0 always exists.
            let processors = unsafe { GetActiveProcessorCount(0) };
            assert_eq!(all.count_ones(), processors, "{cores:x?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{class_mask, ranges, CoreClass};

    /// The cores of a Core i7-1355U: 2 performance cores with two logical
    /// processors each, then 8 efficiency cores.
    fn hybrid() -> Vec<(u8, u64)> {
        let mut cores = vec![(1, 0x3), (1, 0xC)];
        cores.extend((4..12).map(|bit| (0, 1 << bit)));
        cores
    }

    #[test]
    fn the_classes_are_the_highest_and_the_lowest() {
        assert_eq!(class_mask(&hybrid(), CoreClass::Performance).unwrap(), 0x00F);
        assert_eq!(class_mask(&hybrid(), CoreClass::Efficiency).unwrap(), 0xFF0);
    }

    #[test]
    fn a_host_of_one_class_has_none_to_choose() {
        let uniform = [(0, 0x3), (0, 0xC)];
        assert!(class_mask(&uniform, CoreClass::Performance).is_err());
        assert!(class_mask(&[], CoreClass::Efficiency).is_err());
    }

    #[test]
    fn the_option_names_a_class() {
        assert_eq!(CoreClass::parse("performance").unwrap(), CoreClass::Performance);
        assert_eq!(CoreClass::parse("efficiency").unwrap(), CoreClass::Efficiency);
        assert!(CoreClass::parse("fast").is_err());
        assert!(CoreClass::parse("").is_err());
    }

    #[test]
    fn a_mask_reads_as_ranges() {
        assert_eq!(ranges(0x00F), "0-3");
        assert_eq!(ranges(0xFF0), "4-11");
        assert_eq!(ranges(0b10101), "0, 2, 4");
        assert_eq!(ranges(1 << 63), "63");
        assert_eq!(ranges(0), "");
    }
}
