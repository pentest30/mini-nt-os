//! Io — gestionnaire d'E/S (02 §5.6).
//!
//! - [`volume`] : un système de fichiers monté (FAT32, ADR-017), en lecture.
//! - [`device`] : le type `Device` ; un périphérique qui porte un volume
//!   résout la suite d'un nom en fichier (IopParseDevice).
//! - [`file`] : le type `File`, les fichiers ouverts, et ce que NtCreateFile
//!   vérifie une fois le fichier trouvé.
//!
//! - [`disk`] : un disque ATA (`hal::ata`), comme périphérique de blocs.
//! - [`hard_disk`] : un disque AHCI ou NVMe, et la règle qui protège les
//!   fichiers de son propriétaire (ADR-036).
//! - [`npfs`] : le système de fichiers des tubes nommés
//!   (`\Device\NamedPipe`, [`mount_named_pipes`]).
//! - [`null`] : le périphérique nul (`\Device\Null`, [`mount_null`]).
//! - [`pci_device`] : les noms PnP d'une carte PCI, pour le registre.
//! - [`request`] : les demandes d'E/S en attente et leur fin (ce que
//!   garde un IRP en attente).
//! - [`completion`] : les ports de complétion (le type `IoCompletion`).
//! - [`lazy_writer`] : les volumes montés, que l'écrivain paresseux du noyau
//!   vide chaque seconde et l'arrêt une dernière fois.
//!
//! Au démarrage, [`mount_boot_volumes`] monte le disque RAM
//! (`\Device\Ramdisk0`) et le disque système ATA, s'il y en a un
//! (`\Device\HarddiskVolume1`, le maître du canal secondaire), sinon la
//! partition de Mino d'un disque AHCI ou NVMe : `\??\C:` et `\SystemRoot`
//! mènent à ce disque, ou sans lui au disque RAM. Chacun s'inscrit dans
//! [`lazy_writer::MOUNTED`].
//!
//! Pas encore : IRP et piles de périphériques, pilotes de disque, E/S
//! asynchrones des volumes (seuls les tubes et les fichiers d'un pilote en
//! ont) et leur association à un port de complétion.
//!
//! Le reste de ce module (`open_fat_file`, `open_game_file`, le volume
//! « demo », [`DeviceObject`], [`Irp`]) sert l'ancienne architecture : ne pas
//! l'étendre (audit §5).

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::arch::asm;
use core::mem::ManuallyDrop;
use hal::sync::KSpinLock;

pub mod completion;
pub mod device;
pub mod device_file;
pub mod directory;
pub mod disk;
pub mod driver;
pub mod fat;
mod fat_volume;
pub mod file;
pub mod file_lock;
pub mod hard_disk;
pub mod install;
pub mod irp;
mod iso_volume;
pub mod lazy_writer;
pub mod name;
pub mod npfs;
mod ntfs_volume;
pub mod null;
pub mod optical;
pub mod partition;
pub mod pci_device;
pub mod request;
pub mod section_cache;
pub mod sector_cache;
pub mod volume;

pub use completion::{
    CompletionContext, IoCompletion, Packet, IO_COMPLETION_ALL_ACCESS, IO_COMPLETION_MODIFY_STATE,
    IO_COMPLETION_QUERY_STATE, IO_COMPLETION_TYPE,
};
pub use device::{Device, DEVICE_TYPE};
pub use device_file::DeviceFile;
pub use driver::{DeviceObject, DriverObject};
pub use fat::{nt_time, BlockDevice, DirEntry, DirEntryInfo, Fat32Bpb, FatError, FatFile, FatVolume};
pub use file::{
    check_disposition, check_open, creates, delete_on_close_allowed, split_last, split_to_create, File, FileObject,
    FILE_TYPE,
};
pub use irp::{Irp, IrpMajor};
pub use npfs::{Npfs, PipeFile};
pub use volume::{Listed, Node, Space, Volume, VolumeLabel};

/// Le disque RAM de démarrage, comme volume.
pub const RAMDISK_VOLUME: &str = "\\Device\\Ramdisk0";
/// Le volume du disque système.
pub const DISK_VOLUME: &str = "\\Device\\HarddiskVolume1";
/// Le disque système ATA : le maître du canal secondaire (sous QEMU, le
/// canal primaire tient l'ESP). Un GPT installé peut aussi être sur le primaire.
pub const SYSTEM_DISK: hal::ata::AtaDrive = hal::ata::AtaDrive::new(hal::ata::SECONDARY, false);

/// Ce que [`mount_boot_volumes`] a monté.
#[derive(Default)]
pub struct BootVolumes {
    /// La taille du disque RAM, s'il y en a un.
    pub ramdisk: Option<u64>,
    /// Les secteurs du disque système, s'il y en a un, ou pourquoi son volume a
    /// été refusé.
    pub disk: Option<Result<u64, abi::ntstatus::NtStatus>>,
    /// Ce disque, s'il n'est pas ATA (AHCI, NVMe).
    pub drive: Option<&'static dyn hal::disk::Drive>,
    /// The system volume was found on the primary boot disk.
    pub disk_primary: bool,
    /// The volume of the disk is read-only NTFS data, exposed as D:.
    pub ntfs_data: bool,
    /// Le volume que désignent `\??\C:` et `\SystemRoot`.
    pub system: Option<&'static str>,
}

/// Monte le disque RAM de démarrage ([`RAMDISK_VOLUME`]) et le disque système
/// ATA ([`DISK_VOLUME`]), s'ils sont là, puis fait mener `\GLOBAL??\C:` et
/// `\SystemRoot` (son répertoire `WINDOWS`) au disque ATA, ou sans lui au
/// disque RAM ; tout est permanent. Un volume NTFS reconnu devient D: en lecture
/// seule et ne remplace pas le système FAT. Une table GPT valide expose sa
/// première partition Basic Data ; sans GPT, FAT32 et NTFS bruts sont reconnus.
///
/// Sans disque ATA, le volume vient de `drives`, les disques AHCI et NVMe, dans
/// leur ordre : la première partition de Mino, sinon le premier volume NTFS, en
/// lecture seule ([`hard_disk::find`]).
///
/// # IRQL
/// PASSIVE_LEVEL, une fois, après [`init`] et `ob::init`.
pub fn mount_boot_volumes(drives: &[&'static dyn hal::disk::Drive]) -> Result<BootVolumes, abi::ntstatus::NtStatus> {
    let namespace = ob::namespace();
    let permanent = abi::object::OBJ_PERMANENT;
    let mut volumes = BootVolumes::default();
    if let Some(disk) = ramdisk_device() {
        let size = disk.total_size as u64;
        let device = Device::with_volume(Volume::mount(alloc::boxed::Box::new(disk))?);
        lazy_writer::MOUNTED.register(device.volume().expect("a volume"));
        let device: ob::ObjectRef = device;
        namespace.insert(&device, RAMDISK_VOLUME, None, permanent)?;
        volumes.ramdisk = Some(size);
        volumes.system = Some(RAMDISK_VOLUME);
    }
    // Installed images boot on primary master; the older test layout uses
    // secondary master. Prefer the explicitly attached system disk.
    if let Some((disk, primary)) = disk::AtaDisk::probe(SYSTEM_DISK).map(|disk| (disk, false)).or_else(|| {
        disk::AtaDisk::probe(hal::ata::AtaDrive::new(hal::ata::PRIMARY, false))
            .filter(|disk| partition::has_gpt(disk).unwrap_or(false))
            .map(|disk| (disk, true))
    }) {
        volumes.disk_primary = primary;
        let sectors = disk.sectors();
        let volume = partition::system_volume(disk, sectors).map_err(refused).and_then(|disk| {
            let capacity = disk.sectors();
            Volume::mount_partition(alloc::boxed::Box::new(disk), capacity)
        });
        volumes.mount_disk(volume, sectors)?;
    } else if let Some((drive, found)) = choose(drives) {
        volumes.drive = Some(drive);
        let capacity = found.partition.sectors();
        let volume = Volume::mount_partition(alloc::boxed::Box::new(found.partition), capacity);
        volumes.mount_disk(volume, drive.sectors())?;
    }
    if let Some(system) = volumes.system {
        let windows = alloc::format!("{system}\\WINDOWS");
        for (name, target) in [("\\GLOBAL??\\C:", system), ("\\SystemRoot", windows.as_str())] {
            let link: ob::ObjectRef = ob::SymbolicLink::create(target);
            namespace.insert(&link, name, None, permanent)?;
        }
    }
    install::record_system_disk(
        volumes
            .disk
            .as_ref()
            .and_then(|disk| disk.as_ref().ok())
            .filter(|_| volumes.drive.is_none())
            .map(|_| volumes.disk_primary),
    );
    Ok(volumes)
}

impl BootVolumes {
    /// `volume`, celui d'un disque de `sectors` secteurs, devient
    /// [`DISK_VOLUME`] : le système, ou D: s'il est en NTFS.
    fn mount_disk(
        &mut self,
        volume: Result<Volume, abi::ntstatus::NtStatus>,
        sectors: u64,
    ) -> Result<(), abi::ntstatus::NtStatus> {
        let volume = match volume {
            Ok(volume) => volume,
            Err(status) => {
                self.disk = Some(Err(status));
                return Ok(());
            }
        };
        let namespace = ob::namespace();
        let permanent = abi::object::OBJ_PERMANENT;
        self.ntfs_data = volume.is_read_only();
        let device = Device::with_volume(volume);
        lazy_writer::MOUNTED.register(device.volume().expect("a volume"));
        let device: ob::ObjectRef = device;
        namespace.insert(&device, DISK_VOLUME, None, permanent)?;
        self.disk = Some(Ok(sectors));
        if self.ntfs_data {
            let link: ob::ObjectRef = ob::SymbolicLink::create(DISK_VOLUME);
            namespace.insert(&link, "\\GLOBAL??\\D:", None, permanent)?;
        } else {
            self.system = Some(DISK_VOLUME);
        }
        Ok(())
    }
}

fn refused(error: FatError) -> abi::ntstatus::NtStatus {
    match error {
        FatError::Io => abi::ntstatus::STATUS_IO_DEVICE_ERROR,
        FatError::Corrupt => abi::ntstatus::STATUS_DISK_CORRUPT_ERROR,
        _ => abi::ntstatus::STATUS_UNRECOGNIZED_VOLUME,
    }
}

/// Le volume que `drives` donnent au démarrage : celui de Mino d'abord, sur
/// quelque disque qu'il soit.
fn choose(drives: &[&'static dyn hal::disk::Drive]) -> Option<(&'static dyn hal::disk::Drive, hard_disk::Found)> {
    let mut data = None;
    for &drive in drives {
        match hard_disk::find(drive) {
            Ok(Some(found)) if found.mino => return Some((drive, found)),
            Ok(Some(found)) if data.is_none() => data = Some((drive, found)),
            Ok(_) => {}
            Err(error) => log::warn!("[boot] Io: {drive}: left alone: {error:?}"),
        }
    }
    data
}

/// Crée le périphérique des tubes nommés, `\Device\NamedPipe` (NPFS),
/// permanent. Le lien `\??\PIPE` vient de `smss` (`DOS Devices` de la ruche
/// SYSTEM), comme sous XP.
///
/// # IRQL
/// PASSIVE_LEVEL, une fois, après `ob::init`.
pub fn mount_named_pipes() -> Result<(), abi::ntstatus::NtStatus> {
    let device: ob::ObjectRef = Device::with_named_pipes(Npfs::new());
    ob::namespace().insert(&device, npfs::DEVICE_NAME, None, abi::object::OBJ_PERMANENT).map(drop)
}

/// Crée le périphérique nul, `\Device\Null` ([`null`]), permanent. Le lien
/// `\??\NUL` vient de `smss`, comme celui des tubes.
///
/// # IRQL
/// PASSIVE_LEVEL, une fois, après `ob::init`.
pub fn mount_null() -> Result<(), abi::ntstatus::NtStatus> {
    let device: ob::ObjectRef = Device::with_driver(alloc::sync::Arc::new(null::Null));
    ob::namespace().insert(&device, null::DEVICE_NAME, None, abi::object::OBJ_PERMANENT).map(drop)
}

struct RamBlockDevice {
    sector_size: u32,
    data_addr: usize,
    data_len: usize,
}

struct PhysRamBlockDevice {
    sector_size: u32,
    phys_base: u64,
    total_size: usize,
    hhdm_offset: u64,
}

impl BlockDevice for RamBlockDevice {
    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn read_sector(&self, lba: u64, out: &mut [u8]) -> Result<(), FatError> {
        let s = self.sector_size as usize;
        if out.len() != s {
            return Err(FatError::Io);
        }
        let off = lba as usize * s;
        let end = off + s;
        if end > self.data_len {
            return Err(FatError::Io);
        }
        // SAFETY: data_addr..data_addr+data_len is valid for reads; out is valid for writes.
        unsafe {
            core::ptr::copy_nonoverlapping((self.data_addr as *const u8).add(off), out.as_mut_ptr(), s);
        }
        Ok(())
    }
}

impl BlockDevice for PhysRamBlockDevice {
    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn write_sector(&self, lba: u64, data: &[u8]) -> Result<(), FatError> {
        let s = self.sector_size as usize;
        let off = lba as usize * s;
        if data.len() != s || off + s > self.total_size {
            return Err(FatError::Io);
        }
        // SAFETY: the HHDM maps all physical RAM writable; phys_base..+total_size
        // is the ramdisk, which only the volume's lock-holder writes.
        unsafe {
            core::ptr::copy_nonoverlapping(
                data.as_ptr(),
                (self.hhdm_offset + self.phys_base + off as u64) as *mut u8,
                s,
            );
        }
        Ok(())
    }

    fn read_sector(&self, lba: u64, out: &mut [u8]) -> Result<(), FatError> {
        let s = self.sector_size as usize;
        if out.len() != s {
            return Err(FatError::Io);
        }
        let off = lba as usize * s;
        let end = off + s;
        if end > self.total_size {
            return Err(FatError::Io);
        }
        // SAFETY: HHDM maps all physical RAM; phys_base..+total_size is the ramdisk.
        unsafe {
            core::ptr::copy_nonoverlapping(
                (self.hhdm_offset + self.phys_base + off as u64) as *const u8,
                out.as_mut_ptr(),
                s,
            );
        }
        Ok(())
    }

    /// The run in one copy.
    fn read_sectors(&self, lba: u64, out: &mut [u8]) -> Result<(), FatError> {
        let s = self.sector_size as usize;
        let off = (lba as usize).checked_mul(s).ok_or(FatError::Io)?;
        if s == 0
            || out.is_empty()
            || !out.len().is_multiple_of(s)
            || off.checked_add(out.len()).is_none_or(|end| end > self.total_size)
        {
            return Err(FatError::Io);
        }
        // SAFETY: HHDM maps all physical RAM; off..off + out.len() lies inside
        // the ramdisk (checked above); out is valid for writes.
        unsafe {
            core::ptr::copy_nonoverlapping(
                (self.hhdm_offset + self.phys_base + off as u64) as *const u8,
                out.as_mut_ptr(),
                out.len(),
            );
        }
        Ok(())
    }
}

/// Bulk-read a file directly from the physical ramdisk, bypassing sector-by-sector I/O.
/// Walks the FAT chain once using direct memory reads, detects contiguous cluster runs,
/// and copies each run with a single memcpy.  O(clusters) with zero heap allocations
/// for the chain walk.
pub fn read_fat_file_bulk(file: &mut FatFile, out: &mut [u8]) -> Result<usize, FatError> {
    prep_rep_ops();
    let (phys, size, hhdm) = *RAMDISK_SOURCE.lock();
    if phys == 0 || size < 512 {
        // Fall back to normal read
        return read_fat_file(file, out);
    }
    let base_ptr = (hhdm + phys) as *const u8;
    let total_size = size as usize;

    // Parse BPB from sector 0
    if total_size < 48 {
        return Err(FatError::InvalidBpb);
    }
    // SAFETY: base_ptr..+total_size is mapped via HHDM.
    let bps = unsafe { u16::from_le_bytes([*base_ptr.add(11), *base_ptr.add(12)]) } as usize;
    let spc = unsafe { *base_ptr.add(13) } as usize;
    let rsvd = unsafe { u16::from_le_bytes([*base_ptr.add(14), *base_ptr.add(15)]) } as usize;
    let fats = unsafe { *base_ptr.add(16) } as usize;
    let spf =
        unsafe { u32::from_le_bytes([*base_ptr.add(36), *base_ptr.add(37), *base_ptr.add(38), *base_ptr.add(39)]) }
            as usize;
    if bps == 0 || spc == 0 || rsvd == 0 || fats == 0 {
        return Err(FatError::InvalidBpb);
    }
    let bpc = bps * spc; // bytes per cluster
    let fat_start = rsvd * bps; // FAT byte offset in ramdisk
    let data_start = (rsvd + fats * spf) * bps; // data area byte offset

    let remaining = (file.file_size.saturating_sub(file.position)) as usize;
    let target = remaining.min(out.len());
    if target == 0 {
        return Ok(0);
    }

    // Walk to the starting cluster (skip past file.position)
    let mut cluster = file.first_cluster;
    let mut skip_clusters = file.position as usize / bpc;
    while skip_clusters > 0 {
        cluster = fat_next(base_ptr, fat_start, cluster)?;
        skip_clusters -= 1;
    }
    let mut cluster_offset = file.position as usize % bpc;
    let mut written = 0usize;

    while written < target {
        // Detect contiguous run starting at `cluster`
        let run_start = cluster;
        let mut run_len = 1u32;
        loop {
            let next = fat_next(base_ptr, fat_start, run_start + run_len - 1);
            match next {
                Ok(n) if n == run_start + run_len => {
                    run_len += 1;
                }
                _ => break,
            }
        }

        // Copy from the contiguous run
        let run_data_off = data_start + (run_start as usize - 2) * bpc;
        let run_bytes = run_len as usize * bpc;
        let src_start = run_data_off + cluster_offset;
        let can_take = (run_bytes - cluster_offset).min(target - written);

        if src_start + can_take > total_size {
            return Err(FatError::Io);
        }

        // SAFETY: src is within ramdisk HHDM mapping; out is caller-provided.
        unsafe {
            core::ptr::copy_nonoverlapping(base_ptr.add(src_start), out.as_mut_ptr().add(written), can_take);
        }
        written += can_take;
        cluster_offset = 0;

        if written < target {
            // Advance past this run
            cluster = fat_next(base_ptr, fat_start, run_start + run_len - 1)?;
        }
    }

    file.position = file.position.saturating_add(written as u32);
    Ok(written)
}

/// Read a FAT32 chain entry directly from ramdisk memory. Zero allocations.
fn fat_next(base_ptr: *const u8, fat_byte_offset: usize, cluster: u32) -> Result<u32, FatError> {
    let off = fat_byte_offset + cluster as usize * 4;
    // SAFETY: FAT table is within the ramdisk mapping.
    let raw = unsafe {
        u32::from_le_bytes([*base_ptr.add(off), *base_ptr.add(off + 1), *base_ptr.add(off + 2), *base_ptr.add(off + 3)])
    } & 0x0FFF_FFFF;
    if !(2..0x0FFF_FFF8).contains(&raw) {
        Err(FatError::NotFound) // EOF or invalid
    } else {
        Ok(raw)
    }
}

// ── ATA disk block device (channel 1, game data) ────────────────────────────

struct AtaBlockDevice;

impl BlockDevice for AtaBlockDevice {
    fn sector_size(&self) -> u32 {
        512
    }

    fn read_sector(&self, lba: u64, out: &mut [u8]) -> Result<(), FatError> {
        if out.len() != 512 {
            return Err(FatError::Io);
        }
        hal::ata::read_sector(lba as u32, out).map_err(|_| FatError::Io)
    }
}

static ATA_PRESENT: KSpinLock<Option<bool>> = KSpinLock::new(None);

fn ata_device() -> Option<AtaBlockDevice> {
    let mut guard = ATA_PRESENT.lock();
    let present = *guard.get_or_insert_with(|| {
        let p = hal::ata::probe();
        if p {
            log::info!("Io: ATA channel 1 disk detected");
        }
        p
    });
    if present {
        Some(AtaBlockDevice)
    } else {
        None
    }
}

/// Open a file on the game data disk (ATA channel 1, FAT32).
pub fn open_game_file(path: &str) -> Result<FatFile, FatError> {
    prep_rep_ops();
    let dev = ata_device().ok_or(FatError::Io)?;
    FatVolume::mount_and_open(dev, path)
}

/// Read from a game data file.
pub fn read_game_file(file: &mut FatFile, out: &mut [u8]) -> Result<usize, FatError> {
    prep_rep_ops();
    let dev = ata_device().ok_or(FatError::Io)?;
    FatVolume::mount_and_read(dev, file, out)
}

/// List a directory on the game data disk.
pub fn list_game_dir(path: &str) -> Result<Vec<DirEntryInfo>, FatError> {
    prep_rep_ops();
    let dev = ata_device().ok_or(FatError::Io)?;
    FatVolume::mount(dev)?.list_dir(path)
}

fn leak_vec(data: Vec<u8>) -> (usize, usize) {
    let mut data = ManuallyDrop::new(data);
    (data.as_mut_ptr() as usize, data.len())
}

static DEMO_SOURCE: KSpinLock<Option<(u32, usize, usize)>> = KSpinLock::new(None);
static RAMDISK_SOURCE: KSpinLock<(u64, u64, u64)> = KSpinLock::new((0, 0, 0));

fn prep_rep_ops() {
    unsafe {
        asm!("cld", options(nostack));
    }
}

pub fn open_fat_file(path: &str) -> Result<FatFile, FatError> {
    prep_rep_ops();
    if let Some(dev) = ramdisk_device() {
        return FatVolume::mount_and_open(dev, path);
    }
    ensure_demo_source()?;
    let (sector_size, data_addr, data_len) = *DEMO_SOURCE.lock().as_ref().ok_or(FatError::NotFound)?;
    let dev = RamBlockDevice { sector_size, data_addr, data_len };
    FatVolume::mount_and_open(dev, path)
}

pub fn read_fat_file(file: &mut FatFile, out: &mut [u8]) -> Result<usize, FatError> {
    prep_rep_ops();
    if let Some(dev) = ramdisk_device() {
        return FatVolume::mount_and_read(dev, file, out);
    }
    ensure_demo_source()?;
    let (sector_size, data_addr, data_len) = *DEMO_SOURCE.lock().as_ref().ok_or(FatError::NotFound)?;
    let dev = RamBlockDevice { sector_size, data_addr, data_len };
    FatVolume::mount_and_read(dev, file, out)
}

pub fn list_fat_dir(path: &str) -> Result<Vec<DirEntryInfo>, FatError> {
    prep_rep_ops();
    if let Some(dev) = ramdisk_device() {
        return FatVolume::mount(dev)?.list_dir(path);
    }
    ensure_demo_source()?;
    let (sector_size, data_addr, data_len) = *DEMO_SOURCE.lock().as_ref().ok_or(FatError::NotFound)?;
    let dev = RamBlockDevice { sector_size, data_addr, data_len };
    FatVolume::mount(dev)?.list_dir(path)
}

pub fn smoke_probe_mz() -> Result<[u8; 2], FatError> {
    let mut file = open_fat_file("/CMD.EXE")?;
    let mut sig = [0u8; 2];
    let n = read_fat_file(&mut file, &mut sig)?;
    if n != 2 {
        return Err(FatError::Io);
    }
    Ok(sig)
}

pub fn init(ramdisk_phys_base: u64, ramdisk_size: u64, hhdm_offset: u64) {
    {
        let mut src = RAMDISK_SOURCE.lock();
        *src = (ramdisk_phys_base, ramdisk_size, hhdm_offset);
    }
    log::info!("Io: initialised");
}

pub(crate) fn ramdisk_device() -> Option<PhysRamBlockDevice> {
    let (phys, size, hhdm) = *RAMDISK_SOURCE.lock();
    if phys == 0 || size < 512 {
        return None;
    }
    Some(PhysRamBlockDevice { sector_size: 512, phys_base: phys, total_size: size as usize, hhdm_offset: hhdm })
}

fn ensure_demo_source() -> Result<(), FatError> {
    prep_rep_ops();
    {
        let guard = DEMO_SOURCE.lock();
        if guard.is_some() {
            return Ok(());
        }
    }
    let disk = build_demo_fat32_disk();
    let (data_addr, data_len) = leak_vec(disk);
    let mut guard = DEMO_SOURCE.lock();
    *guard = Some((512, data_addr, data_len));
    log::info!("Io: FAT32 read-only volume mounted (demo)");
    Ok(())
}

fn build_demo_fat32_disk() -> Vec<u8> {
    let sectors = 64usize;
    let mut disk = vec![0u8; sectors * 512];
    let mut boot = [0u8; 512];
    boot[11..13].copy_from_slice(&512u16.to_le_bytes());
    boot[13] = 1;
    boot[14..16].copy_from_slice(&1u16.to_le_bytes());
    boot[16] = 1;
    boot[17..19].copy_from_slice(&0u16.to_le_bytes());
    boot[19..21].copy_from_slice(&0u16.to_le_bytes());
    boot[32..36].copy_from_slice(&(sectors as u32).to_le_bytes());
    boot[36..40].copy_from_slice(&1u32.to_le_bytes());
    boot[44..48].copy_from_slice(&2u32.to_le_bytes());
    disk[0..512].copy_from_slice(&boot);

    let mut fat = [0u8; 512];
    fat[0..4].copy_from_slice(&0x0FFF_FFF8u32.to_le_bytes());
    fat[4..8].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    fat[8..12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
    fat[12..16].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
    disk[512..1024].copy_from_slice(&fat);

    let mut root = [0u8; 512];
    root[0..11].copy_from_slice(b"KERNEL  BIN");
    root[11] = 0x20;
    root[20..22].copy_from_slice(&0u16.to_le_bytes());
    root[26..28].copy_from_slice(&3u16.to_le_bytes());
    root[28..32].copy_from_slice(&4u32.to_le_bytes());
    root[32] = 0x00;
    disk[1024..1536].copy_from_slice(&root);

    let mut file = [0u8; 512];
    file[0..4].copy_from_slice(b"ABCD");
    disk[1536..2048].copy_from_slice(&file);
    disk
}

#[cfg(test)]
mod rename_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod write_tests;
