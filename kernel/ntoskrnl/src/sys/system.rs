//! Les services d'information du système (Ex).

use abi::ntstatus::{
    NtStatus, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_PARAMETER, STATUS_PRIVILEGE_NOT_HELD, STATUS_SUCCESS,
};
use abi::security::{SE_LOAD_DRIVER_PRIVILEGE, SE_SHUTDOWN_PRIVILEGE};
use abi::system_information::{
    SystemBasicInformation32, SystemHandleTableEntry32, SystemPoolTag32, SystemProcessInformation32,
    SystemProcessorInformation32, SystemThreadInformation32, MAXIMUM_USER_MODE_ADDRESS, MINIMUM_USER_MODE_ADDRESS,
    PERFORMANCE_AVAILABLE_PAGES, PERFORMANCE_COMMITTED_PAGES, PERFORMANCE_COMMIT_LIMIT, PERFORMANCE_PAGE_READ_COUNT,
    PERFORMANCE_PAGE_READ_IO_COUNT, PERFORMANCE_PEAK_COMMITMENT, PROCESSOR_ARCHITECTURE_INTEL,
    SYSTEM_BASIC_INFORMATION, SYSTEM_EXTEND_SERVICE_TABLE_INFORMATION, SYSTEM_FILECACHE_INFORMATION,
    SYSTEM_FIRMWARE_TABLE_INFORMATION, SYSTEM_FLAGS_INFORMATION, SYSTEM_HANDLE_INFORMATION, SYSTEM_NUMA_PROCESSOR_MAP,
    SYSTEM_PERFORMANCE_INFORMATION, SYSTEM_POOL_TAG_INFORMATION, SYSTEM_PROCESSOR_INFORMATION,
    SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION, SYSTEM_PROCESS_INFORMATION, SYSTEM_PROCESS_INFORMATION_NAME_AT,
    SYSTEM_RANGE_START, SYSTEM_RANGE_START_INFORMATION, SYSTEM_SESSION_CREATE, SYSTEM_SESSION_DETACH,
    SYSTEM_THREAD_INFORMATION_SIZE, SYSTEM_TIME_OF_DAY_INFORMATION,
};
use core::sync::atomic::{AtomicBool, Ordering};
use ke::usermem::UserPtr;
use mm::virtual_alloc::{ALLOC_GRANULARITY, PAGE_SIZE};

/// Les classes demandées sans être implémentées.
static UNSUPPORTED: super::ClassReport = super::ClassReport::new("NtQuerySystemInformation");
/// La liste des processus a-t-elle déjà été lue ? Un seul marqueur par
/// démarrage ([`process_information`]).
static PROCESS_LIST_READ: AtomicBool = AtomicBool::new(false);
/// Les classes de NtSetSystemInformation demandées sans être implémentées.
static UNSUPPORTED_SET: super::ClassReport = super::ClassReport::new("NtSetSystemInformation");

/// Le seul module qu'un appelant du mode utilisateur peut faire charger.
const WIN32K: &str = "\\SystemRoot\\System32\\win32k.sys";
/// La taille d'un UNICODE_STRING i386.
const UNICODE_STRING_SIZE: u32 = 8;

/// NtGlobalFlag : aucun drapeau `FLG_*` (XP les lit dans
/// `Session Manager\GlobalFlag` au démarrage ; pas encore), comme le
/// `NtGlobalFlag` du PEB de chaque processus.
const NT_GLOBAL_FLAG: u32 = 0;

/// `SHUTDOWN_ACTION::ShutdownNoReboot`: the machine stops, powered on.
const SHUTDOWN_NO_REBOOT: u32 = 0;
/// `SHUTDOWN_ACTION::ShutdownReboot`.
const SHUTDOWN_REBOOT: u32 = 1;
/// `SHUTDOWN_ACTION::ShutdownPowerOff`.
const SHUTDOWN_POWER_OFF: u32 = 2;

/// NtShutdownSystem(Action), as ReactOS's NtShutdownSystem and
/// NtSetSystemPowerState (as a specification): an action out of
/// `SHUTDOWN_ACTION` is `STATUS_INVALID_PARAMETER`; a caller without
/// SeShutdownPrivilege enabled, `STATUS_PRIVILEGE_NOT_HELD` (winlogon,
/// minoinit and the installer enable it first). Then everything waiting is
/// written back (`crate::lazy_writer::flush_everything`: the hives, then the
/// volumes), the disks stop (`crate::storage::shut_down`), the last lines of the
/// journal reach the USB stick (`crate::usb::finish_journal`), and the machine
/// resets (ShutdownReboot), or stops: ShutdownNoReboot leaves it on, its
/// screen saying that it can be turned off (`hal::power::turn_off_by_hand`);
/// ShutdownPowerOff powers the machine off when `hal` can, and does the same
/// otherwise. Before the flush, the hives that a session changed without
/// NtFlushKey, and the FAT of `C:`, were lost at the reset.
pub(super) fn nt_shutdown_system(arguments: &[u32]) -> NtStatus {
    let action = arguments[0];
    if !matches!(action, SHUTDOWN_NO_REBOOT | SHUTDOWN_REBOOT | SHUTDOWN_POWER_OFF) {
        return STATUS_INVALID_PARAMETER;
    }
    if !super::security::privilege_enabled(SE_SHUTDOWN_PRIVILEGE) {
        return STATUS_PRIVILEGE_NOT_HELD;
    }
    let name = match action {
        SHUTDOWN_REBOOT => "reboot",
        SHUTDOWN_POWER_OFF => "power off",
        _ => "shutdown",
    };
    log::info!("[power] NtShutdownSystem: {name} requested");
    match crate::lazy_writer::flush_everything() {
        Ok(()) => log::info!("[power] the hives and the volumes written back"),
        // ReactOS shuts down past a failed flush too.
        Err(status) => log::error!("[power] not everything written back: {status}"),
    }
    crate::storage::shut_down();
    crate::usb::finish_journal();
    match action {
        SHUTDOWN_REBOOT => hal::power::reset(),
        SHUTDOWN_POWER_OFF => hal::power::power_off(),
        _ => hal::power::turn_off_by_hand(format_args!("Mino has stopped, as it was asked to.")),
    }
}

/// NtQuerySystemInformation(SystemInformationClass, SystemInformation,
/// SystemInformationLength, ReturnLength) : l'information de la classe,
/// d'une taille exacte ([`super::return_information`]) pour les classes à
/// structure fixe, à partir de la taille demandée pour les listes.
///
/// | Classe | Contenu |
/// |---|---|
/// | `SystemBasicInformation` (0) | page, pages physiques, plage du mode utilisateur, processeurs |
/// | `SystemProcessorInformation` (1) | architecture, niveau, révision et fonctions du processeur |
/// | `SystemPerformanceInformation` (2) | les pages libres (`AvailablePages`), les pages que des fautes ont lues des fichiers et leurs lectures (`PageReadCount`, `PageReadIoCount`) ; les autres compteurs nuls tant que rien ne les compte |
/// | `SystemProcessInformation` (5) | la liste des processus et de leurs threads ([`process_information`]) |
/// | `SystemProcessorPerformanceInformation` (8) | les temps par processeur, tous nuls |
/// | `SystemTimeOfDayInformation` (3) | l'heure du démarrage, l'heure, le fuseau (nul) ; les premiers octets que demande l'appelant, 48 au plus |
/// | `SystemHandleInformation` (16) | les handles ouverts de chaque processus ([`handle_information`]) |
/// | `SystemPoolTagInformation` (22) | chaque étiquette des pools, ses blocs alloués et rendus et ses octets ([`pool_tag_information`]) |
/// | `SystemFileCacheInformation` (21) | les caches de fichiers, nuls |
/// | `SystemFlagsInformation` (9) | les drapeaux globaux (`NtGlobalFlag`), aucun |
/// | `SystemRangeStartInformation` (50) | le début de la moitié système, `0x80000000` |
/// | `SystemNumaProcessorMap` (55) | un seul nœud (le plus haut : 0) et ses processeurs ([`numa_processor_map`]) |
///
/// Les autres classes rendent `STATUS_INVALID_INFO_CLASS` (ce que NT rend),
/// journalisé à leur premier appel ; `SystemFirmwareTableInformation` (76),
/// que ReactOS connaît sans l'implémenter, `STATUS_NOT_IMPLEMENTED`, comme
/// lui (l'apitest SystemFirmware de kernel32 l'accepte).
pub(super) fn nt_query_system_information(arguments: &[u32]) -> NtStatus {
    let (class, buffer, length, return_length) = (arguments[0], arguments[1], arguments[2], arguments[3]);
    match class {
        SYSTEM_BASIC_INFORMATION => {
            super::return_information(basic_information().as_bytes(), buffer, length, return_length)
        }
        SYSTEM_PROCESSOR_INFORMATION => {
            super::return_information(processor_information().as_bytes(), buffer, length, return_length)
        }
        SYSTEM_PERFORMANCE_INFORMATION | SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION | SYSTEM_FILECACHE_INFORMATION => {
            // Les compteurs, nuls tant que rien ne les compte : les
            // structures que taskmgr relit avant chaque rafraîchissement.
            // La taille demandée, plafonnée à une page.
            let mut counters = alloc::vec![0u8; (length as usize).min(PAGE_SIZE as usize)];
            if class == SYSTEM_PERFORMANCE_INFORMATION {
                let commit = mm::commit::stats();
                for (at, value) in [
                    (PERFORMANCE_AVAILABLE_PAGES, mm::pfn::stats().free as u32),
                    (PERFORMANCE_COMMITTED_PAGES, commit.committed as u32),
                    (PERFORMANCE_COMMIT_LIMIT, commit.limit as u32),
                    (PERFORMANCE_PEAK_COMMITMENT, commit.peak as u32),
                    (PERFORMANCE_PAGE_READ_COUNT, mm::section::file_pages_read() as u32),
                    (PERFORMANCE_PAGE_READ_IO_COUNT, mm::section::file_reads() as u32),
                ] {
                    if let Some(field) = counters.get_mut(at..at + 4) {
                        field.copy_from_slice(&value.to_le_bytes());
                    }
                }
            }
            super::return_information_flexible(&counters, buffer, length, return_length)
        }
        SYSTEM_PROCESS_INFORMATION => {
            // La première lecture de la liste par un processus : le moment
            // où un gestionnaire de tâches vit et rafraîchit — le marqueur
            // du scénario taskmgr, une fois par démarrage.
            if !PROCESS_LIST_READ.swap(true, Ordering::AcqRel) {
                let pid = super::current_process().pid();
                log::info!("[apps] the process list was read by PID {pid}");
            }
            process_information(buffer, length, return_length)
        }
        SYSTEM_TIME_OF_DAY_INFORMATION => time_of_day(buffer, length, return_length),
        SYSTEM_RANGE_START_INFORMATION => {
            super::return_information(&SYSTEM_RANGE_START.to_le_bytes(), buffer, length, return_length)
        }
        SYSTEM_FLAGS_INFORMATION => {
            super::return_information(&NT_GLOBAL_FLAG.to_le_bytes(), buffer, length, return_length)
        }
        SYSTEM_NUMA_PROCESSOR_MAP => numa_processor_map(buffer, length, return_length),
        SYSTEM_HANDLE_INFORMATION => handle_information(buffer, length, return_length),
        SYSTEM_POOL_TAG_INFORMATION => pool_tag_information(buffer, length, return_length),
        // A class ReactOS knows without implementing it: kernel32 turns
        // STATUS_NOT_IMPLEMENTED into ERROR_INVALID_FUNCTION, which its
        // SystemFirmware apitest accepts, and not the ERROR_INVALID_PARAMETER
        // of STATUS_INVALID_INFO_CLASS.
        SYSTEM_FIRMWARE_TABLE_INFORMATION => UNSUPPORTED.report(class),
        _ => UNSUPPORTED.report_invalid_class(class),
    }
}

/// SystemHandleInformation (ExSnapShotHandleTables) : le nombre de handles
/// ouverts, puis chacun, processus après processus : son PID, sa valeur, le
/// numéro du type de son objet (`ob::ObjectType::index`), l'adresse de
/// celui-ci (ses 32 bits bas), ses attributs et ses droits. Une liste : un
/// tampon trop petit rend `STATUS_INFO_LENGTH_MISMATCH` et la taille
/// nécessaire.
fn handle_information(buffer: u32, length: u32, return_length: u32) -> NtStatus {
    let mut bytes = alloc::vec![0; 4];
    let mut count = 0u32;
    for process in ps::eprocess::processes() {
        for open in process.handle_table.snapshot() {
            let entry = SystemHandleTableEntry32 {
                unique_process_id: process.pid() as u16,
                creator_back_trace_index: 0,
                object_type_index: open.type_index as u8,
                handle_attributes: u8::from(open.attributes.protect_from_close)
                    | u8::from(open.attributes.inherit) << 1,
                handle_value: open.handle.0 as u16,
                object: open.object as u32,
                granted_access: open.access.0,
            };
            bytes.extend_from_slice(entry.as_bytes());
            count += 1;
        }
    }
    bytes[..4].copy_from_slice(&count.to_le_bytes());
    super::return_information_flexible(&bytes, buffer, length, return_length)
}

/// SystemPoolTagInformation (ExGetPoolTagInfo) : le nombre d'étiquettes,
/// puis pour chacune (`mm::pool::merged_tags`) les blocs alloués et rendus
/// sous elle depuis le démarrage et les octets qu'elle tient, dans le pool
/// paginé et le non paginé (les allocations de Rust sous « Rust », les
/// étiquettes au-delà de la table sous « Ovfl »). Une liste : un tampon trop
/// petit rend `STATUS_INFO_LENGTH_MISMATCH` et la taille nécessaire.
fn pool_tag_information(buffer: u32, length: u32, return_length: u32) -> NtStatus {
    let non_paged = mm::pool::NONPAGED_POOL.tag_records();
    let paged = mm::pool::PAGED_POOL.tag_records();
    let merged = mm::pool::merged_tags(&non_paged, &paged);
    let mut bytes = alloc::vec::Vec::with_capacity(4 + merged.len() * core::mem::size_of::<SystemPoolTag32>());
    bytes.extend_from_slice(&(merged.len() as u32).to_le_bytes());
    for (paged, non_paged) in &merged {
        let entry = SystemPoolTag32 {
            tag: paged.tag,
            paged_allocs: paged.allocs as u32,
            paged_frees: paged.frees as u32,
            paged_used: paged.live.bytes as u32,
            non_paged_allocs: non_paged.allocs as u32,
            non_paged_frees: non_paged.frees as u32,
            non_paged_used: non_paged.live.bytes as u32,
        };
        bytes.extend_from_slice(entry.as_bytes());
    }
    super::return_information_flexible(&bytes, buffer, length, return_length)
}

/// NtSetSystemInformation(SystemInformationClass, SystemInformation,
/// SystemInformationLength) : ce que `smss` demande pour sa session, chaque
/// classe sous `SeLoadDriverPrivilege` (`STATUS_PRIVILEGE_NOT_HELD`) :
///
/// | Classe | Effet |
/// |---|---|
/// | `SystemExtendServiceTableInformation` (38) | « charge » win32k, qui fait partie du noyau : sa table de services est déjà là, rien n'est chargé ; tout autre module est refusé, comme ReactOS (`STATUS_PRIVILEGE_NOT_HELD`) |
/// | `SystemSessionCreate` (47) | une session neuve où l'appelant entre (`ps::create_session`), son identifiant rendu dans le tampon |
/// | `SystemSessionDetach` (48) | l'appelant quitte sa session (`ps::detach_session`) |
///
/// Une taille autre que celle de la classe (un ULONG, un UNICODE_STRING)
/// rend `STATUS_INFO_LENGTH_MISMATCH`. Les autres classes rendent
/// `STATUS_NOT_IMPLEMENTED`, journalisé à leur premier appel.
pub(super) fn nt_set_system_information(arguments: &[u32]) -> NtStatus {
    let (class, buffer, length) = (arguments[0], arguments[1], arguments[2]);
    let set = || {
        let size = match class {
            SYSTEM_EXTEND_SERVICE_TABLE_INFORMATION => UNICODE_STRING_SIZE,
            SYSTEM_SESSION_CREATE | SYSTEM_SESSION_DETACH => 4,
            _ => return Err(UNSUPPORTED_SET.report(class)),
        };
        if length != size {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        if !super::security::privilege_enabled(SE_LOAD_DRIVER_PRIVILEGE) {
            return Err(STATUS_PRIVILEGE_NOT_HELD);
        }
        let process = super::current_process();
        match class {
            SYSTEM_EXTEND_SERVICE_TABLE_INFORMATION => {
                let name = super::object::capture_unicode_string(buffer)?;
                if !name.iter().copied().eq(WIN32K.encode_utf16()) {
                    return Err(STATUS_PRIVILEGE_NOT_HELD);
                }
            }
            SYSTEM_SESSION_CREATE => {
                let out = UserPtr::<u32>::new(buffer);
                ke::usermem::probe_for_write(u64::from(buffer), 4, 4)?;
                let id = ps::create_session(&process)?;
                out.write(&id)?;
            }
            _ => ps::detach_session(&process)?,
        }
        Ok(STATUS_SUCCESS)
    };
    set().unwrap_or_else(|status| status)
}

/// SystemTimeOfDayInformation : les `length` premiers octets de
/// SYSTEM_TIMEOFDAY_INFORMATION (48 au plus, `STATUS_INFO_LENGTH_MISMATCH`
/// au-delà), et leur nombre en `return_length` s'il n'est pas nul : l'heure
/// du démarrage et l'heure du RTC (`hal::rtc`), un fuseau horaire de biais
/// nul (UTC) en attendant le registre.
fn time_of_day(buffer: u32, length: u32, return_length: u32) -> NtStatus {
    use abi::system_information::SystemTimeOfDayInformation32;

    let information = SystemTimeOfDayInformation32 {
        boot_time: hal::rtc::boot_time() as i64,
        current_time: hal::rtc::system_time() as i64,
        ..Default::default()
    };
    let bytes = information.as_bytes();
    let give = || {
        let length = length as usize;
        if length > bytes.len() {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        ke::usermem::probe_for_write(u64::from(buffer), length, 4)?;
        ke::usermem::copy_to_user(u64::from(buffer), &bytes[..length])?;
        if return_length != 0 {
            UserPtr::<u32>::new(return_length).write(&(length as u32))?;
        }
        Ok(STATUS_SUCCESS)
    };
    give().unwrap_or_else(|status| status)
}

/// SYSTEM_PROCESSOR_INFORMATION : x86, la famille et le modèle comme XP SP2
/// les donne (`hal::cpuid::level_and_revision`), et ses fonctions
/// (KeFeatureBits, `hal::cpuid::feature_bits`) : SYSENTER sur Intel
/// (ADR-004), NX selon EFER.
pub(crate) fn processor_information() -> SystemProcessorInformation32 {
    use x86_64::registers::model_specific::{Efer, EferFlags};

    let (signature, leaf1_edx, extended_edx) = hal::cpuid::signature_and_features();
    let intel = hal::cpuid::is_intel();
    let (level, revision) = hal::cpuid::level_and_revision(signature, intel);
    let nx_enabled = Efer::read().contains(EferFlags::NO_EXECUTE_ENABLE);
    SystemProcessorInformation32 {
        processor_architecture: PROCESSOR_ARCHITECTURE_INTEL,
        processor_level: level,
        processor_revision: revision,
        reserved: 0,
        processor_feature_bits: hal::cpuid::feature_bits(leaf1_edx, extended_edx, intel, nx_enabled),
    }
}

/// SYSTEM_BASIC_INFORMATION : un processeur, les pages de la base PFN, la
/// plage du mode utilisateur d'XP.
/// SystemNumaProcessorMap (55), as ReactOS's `ex/sysinfo.c`: one node, the
/// highest number 0, its processors those of SystemBasicInformation; the
/// masks that fit after `HighestNodeNumber` (`abi::system_information::
/// numa_processor_map`). kernel32's GetNumaHighestNodeNumber failed
/// without it, and the C++ runtime of Notepad++ 7.9.2 threw in its
/// WM_CREATE.
fn numa_processor_map(buffer: u32, length: u32, return_length: u32) -> NtStatus {
    let Some((masks, returned)) = abi::system_information::numa_processor_map(length, NUMA_NODES) else {
        return STATUS_INFO_LENGTH_MISMATCH;
    };
    let written = (|| {
        ke::usermem::probe_for_write(u64::from(buffer), length as usize, 4)?;
        if return_length != 0 {
            ke::usermem::probe_for_write(u64::from(return_length), 4, 4)?;
        }
        UserPtr::<u32>::new(buffer).write(&0)?;
        let mask = u64::from(basic_information().active_processors_affinity_mask);
        for node in 0..masks {
            let at = buffer + abi::system_information::NUMA_PROCESSOR_MASKS_AT + node * 8;
            ke::usermem::copy_to_user(u64::from(at), &mask.to_le_bytes())?;
        }
        if return_length != 0 {
            UserPtr::<u32>::new(return_length).write(&returned)?;
        }
        Ok::<(), NtStatus>(())
    })();
    match written {
        Ok(()) => STATUS_SUCCESS,
        Err(status) => status,
    }
}

/// The NUMA nodes of the system: one.
const NUMA_NODES: u32 = 1;

fn basic_information() -> SystemBasicInformation32 {
    let pages = mm::pfn::stats();
    let mut info = SystemBasicInformation32::default();
    info.timer_resolution = hal::timer::MAXIMUM_INCREMENT;
    info.page_size = PAGE_SIZE as u32;
    info.number_of_physical_pages = pages.physical as u32;
    // Page 0 stays reserved.
    info.lowest_physical_page_number = 1;
    info.highest_physical_page_number = pages.tracked.saturating_sub(1) as u32;
    info.allocation_granularity = ALLOC_GRANULARITY as u32;
    info.minimum_user_mode_address = MINIMUM_USER_MODE_ADDRESS;
    info.maximum_user_mode_address = MAXIMUM_USER_MODE_ADDRESS;
    info.active_processors_affinity_mask = hal::pcr::active_mask();
    info.number_of_processors = hal::pcr::active_count().max(1) as u8;
    info
}

/// `SystemProcessInformation` : la liste des processus vivants et de leurs
/// threads, au format SYSTEM_PROCESS_INFORMATION de ReactOS (i386, paquet
/// 4) : une entête de 0xB8 octets, les threads de 0x40 chacun, puis le nom
/// d'image UTF-16 — chaque entrée alignée sur 8, chaînée par
/// `NextEntryOffset`, le nom pointé à l'intérieur du tampon même. Les temps
/// et les compteurs de mémoire restent à zéro tant que Ps ne les compte
/// pas.
fn process_information(buffer: u32, length: u32, return_length: u32) -> NtStatus {
    let snapshots = ps::eprocess::snapshots();
    let mut data = alloc::vec::Vec::new();
    for (index, snapshot) in snapshots.iter().enumerate() {
        let entry_at = data.len() as u32;
        let name_at = entry_at
            + SYSTEM_PROCESS_INFORMATION_NAME_AT
            + SYSTEM_THREAD_INFORMATION_SIZE * snapshot.threads.len() as u32;
        let name: alloc::vec::Vec<u8> = snapshot.name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let total = (name_at - entry_at + name.len() as u32).next_multiple_of(8);
        let next = if index + 1 == snapshots.len() { 0 } else { total };
        let header = SystemProcessInformation32 {
            next_entry_offset: next,
            number_of_threads: snapshot.threads.len() as u32,
            image_name_length: name.len() as u16,
            image_name_maximum_length: if name.is_empty() { 0 } else { name.len() as u16 + 2 },
            image_name_buffer: if name.is_empty() { 0 } else { buffer + name_at },
            base_priority: snapshot.base_priority,
            unique_process_id: snapshot.pid,
            inherited_from_unique_process_id: snapshot.parent_pid,
            session_id: snapshot.session_id,
            page_directory_base: snapshot.directory_table_base as u32,
            ..Default::default()
        };
        data.extend_from_slice(header.as_bytes());
        for thread in &snapshot.threads {
            let thread_information = SystemThreadInformation32 {
                client_id_process: snapshot.pid,
                client_id_thread: thread.tid,
                start_address: thread.start_address,
                priority: thread.priority,
                base_priority: snapshot.base_priority,
                thread_state: 5, // Waiting : vivant, pas le thread courant.
                ..Default::default()
            };
            data.extend_from_slice(thread_information.as_bytes());
        }
        data.extend_from_slice(&name);
        data.resize(entry_at as usize + total as usize, 0);
    }
    super::return_information_flexible(&data, buffer, length, return_length)
}
