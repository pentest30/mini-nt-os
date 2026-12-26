//! Le cache des secteurs d'un volume FAT monté : les secteurs que le volume
//! a lus ou écrits restent en mémoire, et une lecture qui les retrouve ne va
//! pas au disque. vfatfs de ReactOS lit et écrit ses répertoires, sa FAT et
//! ses fichiers par le gestionnaire de cache (Cc), qui garde leurs pages.
//!
//! Le cache est à écriture immédiate : chaque écriture va au disque dans
//! l'appel même, dans l'ordre où le volume la fait. Ce que tient le disque,
//! et donc ce que trouve fsck après une coupure de courant, ne change pas.
//! Une écriture qui échoue retire le secteur du cache : le disque dit alors
//! seul ce qu'il tient.
//!
//! Une lecture dont tous les secteurs sont en mémoire est servie par elle ;
//! sinon elle va au disque, et ses secteurs n'entrent en mémoire que si elle
//! en lit [`FILL_LIMIT`] au plus (un répertoire, une entrée, un petit
//! fichier ; pas les longues lectures des gros fichiers, qui chasseraient le
//! reste). Une lecture du disque commencée avant une écriture ne remplit
//! rien : elle pourrait rendre le secteur d'avant l'écriture.
//!
//! [`CAPACITY`] octets de secteurs, tous pris au montage, avec la table qui les
//! retrouve : lire ou écrire n'alloue plus rien, ce qui se faisait sous le
//! verrou du cache. Pris à la demande, le cache finissait de se remplir à la
//! première longue écriture (une ruche réécrite), à n'importe quel moment d'une
//! session : les pools y grandissaient d'un coup de 110 à 270 Ko, comme par
//! une fuite (scénario `session-work`). Quand toutes ses places servent, un
//! secteur s'en va par l'algorithme de l'horloge (une seconde chance aux
//! secteurs lus depuis le dernier passage).
//!
//! Le disque ne doit être écrit que par ce volume tant qu'il est monté : une
//! écriture qui passerait à côté du cache le laisserait périmé. C'est le cas
//! de Mino : l'installateur n'écrit que des disques qui ne sont pas montés, et
//! les autres accès directs ne font que lire.

use alloc::boxed::Box;
use alloc::vec;

use hal::sync::KSpinLock;

use crate::fat::{BlockDevice, FatError};

/// Ce que garde un volume, en octets : 2 048 secteurs de 512 octets. La fin de
/// Dev-C++ (ses INI réécrits clé par clé, les répertoires de leurs chemins) en
/// touche quelques centaines.
pub const CAPACITY: usize = 1024 * 1024;

/// Le plus de secteurs d'une lecture du disque qui entrent en mémoire :
/// 32 Kio.
pub const FILL_LIMIT: usize = 64;

/// Un périphérique de blocs et les secteurs qu'on y a lus ou écrits.
pub struct SectorCache<D> {
    device: D,
    /// La taille d'un secteur du périphérique, en octets.
    size: usize,
    state: KSpinLock<State>,
}

struct State {
    /// La table des secteurs en mémoire : le secteur `lba` est dans la liste
    /// `lba` modulo leur nombre, dont voici la première place. Autant de
    /// listes que de places : des secteurs qui se suivent en ont chacun une.
    lists: Box<[Option<u32>]>,
    /// Les places, toutes prises à la création.
    slots: Box<[Slot]>,
    /// Combien de places tiennent un secteur.
    kept: usize,
    /// La prochaine place que l'horloge regarde : au début, les places vides
    /// l'une après l'autre.
    hand: usize,
    /// Les écritures faites : une lecture du disque ne remplit le cache que
    /// si aucune n'a eu lieu pendant elle.
    writes: u64,
}

/// Une place : un secteur, ou aucun (pas encore, ou son écriture a échoué).
struct Slot {
    lba: Option<u64>,
    /// La place suivante de sa liste, si elle tient un secteur.
    next: Option<u32>,
    /// Lu depuis le dernier passage de l'horloge.
    referenced: bool,
    bytes: Box<[u8]>,
}

impl<D: BlockDevice> SectorCache<D> {
    /// `device`, avec un cache de [`CAPACITY`] octets.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL : c'est ici que le cache prend sa mémoire.
    pub fn new(device: D) -> Self {
        let sectors = CAPACITY / (device.sector_size() as usize).max(512);
        Self::with_capacity(device, sectors)
    }

    /// `device`, avec un cache de `capacity` secteurs (des tests).
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn with_capacity(device: D, capacity: usize) -> Self {
        let size = device.sector_size() as usize;
        Self { device, size, state: KSpinLock::new(State::new(capacity.max(1), size)) }
    }

    /// Le périphérique en dessous.
    pub fn device(&self) -> &D {
        &self.device
    }

    /// Combien de secteurs sont en mémoire.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn len(&self) -> usize {
        self.state.lock().kept
    }

    /// Aucun secteur n'est en mémoire.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl State {
    /// `capacity` places vides pour des secteurs de `size` octets.
    fn new(capacity: usize, size: usize) -> Self {
        let slot = || Slot { lba: None, next: None, referenced: false, bytes: vec![0; size].into() };
        Self {
            lists: vec![None; capacity].into(),
            slots: (0..capacity).map(|_| slot()).collect(),
            kept: 0,
            hand: 0,
            writes: 0,
        }
    }

    /// La liste du secteur `lba`.
    fn list(&self, lba: u64) -> usize {
        (lba % self.lists.len() as u64) as usize
    }

    /// La place du secteur `lba`, s'il est en mémoire.
    fn find(&self, lba: u64) -> Option<usize> {
        let mut place = self.lists[self.list(lba)];
        while let Some(at) = place {
            let slot = &self.slots[at as usize];
            if slot.lba == Some(lba) {
                return Some(at as usize);
            }
            place = slot.next;
        }
        None
    }

    /// Copie dans `out` les secteurs à partir de `lba`, s'ils sont tous en
    /// mémoire.
    fn copy_out(&mut self, lba: u64, out: &mut [u8], size: usize) -> bool {
        let count = (out.len() / size) as u64;
        if (0..count).any(|i| self.find(lba + i).is_none()) {
            return false;
        }
        for (lba, sector) in (lba..).zip(out.chunks_exact_mut(size)) {
            if let Some(place) = self.find(lba) {
                let slot = &mut self.slots[place];
                sector.copy_from_slice(&slot.bytes);
                slot.referenced = true;
            }
        }
        true
    }

    /// Met `data` en mémoire comme le secteur `lba` : à sa place s'il y est,
    /// sinon à celle que l'horloge reprend.
    fn store(&mut self, lba: u64, data: &[u8]) {
        let place = self.find(lba).unwrap_or_else(|| {
            // L'horloge : un secteur lu depuis le dernier passage a une
            // seconde chance.
            while self.slots[self.hand].referenced {
                self.slots[self.hand].referenced = false;
                self.hand = (self.hand + 1) % self.slots.len();
            }
            let place = self.hand;
            self.hand = (self.hand + 1) % self.slots.len();
            if let Some(old) = self.slots[place].lba {
                self.forget(old);
            }
            let list = self.list(lba);
            self.slots[place].lba = Some(lba);
            self.slots[place].next = self.lists[list].replace(place as u32);
            self.kept += 1;
            place
        });
        self.slots[place].bytes.copy_from_slice(data);
    }

    /// Retire le secteur `lba` de la mémoire ; sa place, vide, ressert quand
    /// l'horloge y passe.
    fn forget(&mut self, lba: u64) {
        let Some(place) = self.find(lba) else { return };
        let next = self.slots[place].next.take();
        self.slots[place].lba = None;
        self.slots[place].referenced = false;
        self.kept -= 1;
        // Ce qui la précède dans sa liste mène à ce qui la suit.
        let list = self.list(lba);
        let mut link = &mut self.lists[list];
        while let Some(at) = *link {
            if at as usize == place {
                *link = next;
                return;
            }
            link = &mut self.slots[at as usize].next;
        }
    }
}

impl<D: BlockDevice> BlockDevice for SectorCache<D> {
    fn sector_size(&self) -> u32 {
        self.size as u32
    }

    fn read_sector(&self, lba: u64, out: &mut [u8]) -> Result<(), FatError> {
        self.read_sectors(lba, out)
    }

    /// De la mémoire si tous les secteurs y sont ; sinon du disque, et en
    /// mémoire s'il y en a [`FILL_LIMIT`] au plus et qu'aucune écriture n'a eu
    /// lieu pendant la lecture.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL (le disque peut attendre activement).
    fn read_sectors(&self, lba: u64, out: &mut [u8]) -> Result<(), FatError> {
        let size = self.size;
        if size == 0 || out.is_empty() || !out.len().is_multiple_of(size) {
            return Err(FatError::Io);
        }
        let writes = {
            let mut state = self.state.lock();
            if state.copy_out(lba, out, size) {
                return Ok(());
            }
            state.writes
        };
        // Le disque lu sans le verrou : une longue lecture ne retient pas les
        // autres.
        self.device.read_sectors(lba, out)?;
        if out.len() / size <= FILL_LIMIT {
            let mut state = self.state.lock();
            if state.writes == writes {
                for (i, sector) in out.chunks_exact(size).enumerate() {
                    state.store(lba + i as u64, sector);
                }
            }
        }
        Ok(())
    }

    /// Voir [`write_sectors`](Self::write_sectors).
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL (le disque peut attendre activement).
    fn write_sector(&self, lba: u64, data: &[u8]) -> Result<(), FatError> {
        self.write_sectors(lba, data)
    }

    /// Au disque tout de suite, en une demande, puis en mémoire ; une écriture
    /// qui échoue retire tous ses secteurs de la mémoire (le disque a pu en
    /// écrire une partie). Sous le verrou : deux écritures d'un secteur
    /// arrivent au disque et en mémoire dans le même ordre.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL (le disque peut attendre activement).
    fn write_sectors(&self, lba: u64, data: &[u8]) -> Result<(), FatError> {
        let size = self.size;
        if size == 0 || data.is_empty() || !data.len().is_multiple_of(size) {
            return Err(FatError::Io);
        }
        let mut state = self.state.lock();
        state.writes += 1;
        let written = self.device.write_sectors(lba, data);
        for (i, sector) in data.chunks_exact(size).enumerate() {
            match written {
                Ok(()) => state.store(lba + i as u64, sector),
                Err(_) => state.forget(lba + i as u64),
            }
        }
        written
    }

    fn flush(&self) -> Result<(), FatError> {
        self.device.flush()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    extern crate std;

    use alloc::sync::Arc;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::alloc::{GlobalAlloc, Layout};
    use core::cell::Cell;
    use core::sync::atomic::{AtomicU32, Ordering::Relaxed};
    use std::alloc::System;

    use hal::sync::KSpinLock;

    use super::{SectorCache, FILL_LIMIT};
    use crate::fat::{BlockDevice, FatError};

    /// A disk of 256 sectors in memory, which counts the sectors read from
    /// it, fails the writes of one sector, and may run a hook in the middle
    /// of a read: after it has read the sectors, before it gives them.
    struct Disk {
        bytes: KSpinLock<Vec<u8>>,
        reads: AtomicU32,
        failing: KSpinLock<Option<u64>>,
        hook: KSpinLock<Option<Hook>>,
    }

    type Hook = Arc<dyn Fn() + Send + Sync>;

    impl Disk {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                bytes: KSpinLock::new((0..256 * 512).map(|i| (i / 512) as u8).collect()),
                reads: AtomicU32::new(0),
                failing: KSpinLock::new(None),
                hook: KSpinLock::new(None),
            })
        }
        fn sector(&self, lba: u64) -> Vec<u8> {
            self.bytes.lock()[lba as usize * 512..(lba as usize + 1) * 512].to_vec()
        }
    }

    impl BlockDevice for Arc<Disk> {
        fn sector_size(&self) -> u32 {
            512
        }
        fn read_sector(&self, lba: u64, out: &mut [u8]) -> Result<(), FatError> {
            self.read_sectors(lba, out)
        }
        fn read_sectors(&self, lba: u64, out: &mut [u8]) -> Result<(), FatError> {
            self.reads.fetch_add((out.len() / 512) as u32, Relaxed);
            let at = lba as usize * 512;
            out.copy_from_slice(self.bytes.lock().get(at..at + out.len()).ok_or(FatError::Io)?);
            let hook = self.hook.lock().take();
            if let Some(hook) = hook {
                hook();
            }
            Ok(())
        }
        fn write_sector(&self, lba: u64, data: &[u8]) -> Result<(), FatError> {
            if *self.failing.lock() == Some(lba) {
                return Err(FatError::Io);
            }
            let at = lba as usize * 512;
            self.bytes.lock()[at..at + 512].copy_from_slice(data);
            Ok(())
        }
    }

    fn read(cache: &SectorCache<Arc<Disk>>, lba: u64, count: usize) -> Vec<u8> {
        let mut out = vec![0u8; count * 512];
        cache.read_sectors(lba, &mut out).unwrap();
        out
    }

    #[test]
    fn what_was_read_or_written_is_read_again_from_memory() {
        let disk = Disk::new();
        let cache = SectorCache::new(disk.clone());
        assert_eq!(read(&cache, 3, 2), [disk.sector(3), disk.sector(4)].concat());
        assert_eq!(disk.reads.swap(0, Relaxed), 2);
        assert_eq!(read(&cache, 4, 1), disk.sector(4));
        cache.write_sector(9, &[0x99; 512]).unwrap();
        assert_eq!(disk.sector(9), [0x99; 512], "written to the disk at once");
        assert_eq!(read(&cache, 9, 1), [0x99; 512]);
        assert_eq!(read(&cache, 3, 2), [disk.sector(3), disk.sector(4)].concat());
        assert_eq!(disk.reads.load(Relaxed), 0, "nothing read from the disk again");
        // A read of sectors partly in memory goes to the disk.
        assert_eq!(read(&cache, 4, 2), [disk.sector(4), disk.sector(5)].concat());
        assert_eq!(disk.reads.load(Relaxed), 2);
    }

    #[test]
    fn a_failed_write_leaves_what_the_disk_holds() {
        let disk = Disk::new();
        let cache = SectorCache::with_capacity(disk.clone(), 2);
        assert_eq!(read(&cache, 7, 1), [7; 512]);
        assert_eq!(read(&cache, 8, 1), [8; 512]);
        *disk.failing.lock() = Some(7);
        assert_eq!(cache.write_sector(7, &[0x77; 512]), Err(FatError::Io));
        assert_eq!(cache.len(), 1);
        // Its place, empty, is the one the next sector takes.
        assert_eq!(read(&cache, 9, 1), [9; 512]);
        disk.reads.store(0, Relaxed);
        assert_eq!(read(&cache, 8, 1), [8; 512]);
        assert_eq!(read(&cache, 9, 1), [9; 512]);
        assert_eq!(disk.reads.load(Relaxed), 0, "sectors 8 and 9 in memory");
        assert_eq!(read(&cache, 7, 1), [7; 512], "the disk's sector, not the one the write did not write");
        assert_eq!(disk.reads.load(Relaxed), 1, "read from the disk again");
    }

    #[test]
    fn a_run_written_replaces_its_sectors_in_memory() {
        let disk = Disk::new();
        let cache = SectorCache::new(disk.clone());
        // Sectors 21 and 22 in memory before; 20 and 23 not.
        read(&cache, 21, 2);
        let data: Vec<u8> = (0..4 * 512).map(|i| (i / 512) as u8 | 0xC0).collect();
        cache.write_sectors(20, &data).unwrap();
        assert_eq!(disk.bytes.lock()[20 * 512..24 * 512], data, "written to the disk at once");
        disk.reads.store(0, Relaxed);
        assert_eq!(read(&cache, 20, 4), data);
        assert_eq!(disk.reads.load(Relaxed), 0, "from memory");
        assert_eq!(cache.write_sectors(20, &data[..700]), Err(FatError::Io), "not whole sectors");
        assert_eq!(cache.write_sectors(20, &[]), Err(FatError::Io), "nothing");
    }

    #[test]
    fn a_run_that_fails_on_the_way_leaves_what_the_disk_holds() {
        let disk = Disk::new();
        let cache = SectorCache::new(disk.clone());
        read(&cache, 30, 3);
        // Sector 30 is written, 31 fails, 32 is not reached.
        *disk.failing.lock() = Some(31);
        assert_eq!(cache.write_sectors(30, &[0xEE; 3 * 512]), Err(FatError::Io));
        assert!(cache.is_empty(), "none of its sectors kept");
        assert_eq!(read(&cache, 30, 3), [vec![0xEE; 512], vec![31; 512], vec![32; 512]].concat());
    }

    #[test]
    fn a_read_overtaken_by_a_write_does_not_keep_the_old_sector() {
        // The read takes sector 5 from the disk; a write of sector 5 comes
        // before the read puts it in memory. The read gives the old bytes,
        // as it would without a cache, but memory must not keep them.
        let disk = Disk::new();
        let cache = Arc::new(SectorCache::new(disk.clone()));
        let writer = Arc::downgrade(&cache);
        *disk.hook.lock() = Some(Arc::new(move || {
            writer.upgrade().unwrap().write_sector(5, &[0x55; 512]).unwrap();
        }));
        assert_eq!(read(&cache, 5, 1), [5; 512], "what the disk held when it was read");
        assert_eq!(read(&cache, 5, 1), [0x55; 512], "what the write left");
    }

    #[test]
    fn long_reads_stay_on_the_disk() {
        let disk = Disk::new();
        let cache = SectorCache::new(disk.clone());
        read(&cache, 0, FILL_LIMIT + 1);
        assert!(cache.is_empty(), "{} sectors kept", cache.len());
        read(&cache, 0, FILL_LIMIT);
        assert_eq!(cache.len(), FILL_LIMIT);
        disk.reads.store(0, Relaxed);
        assert_eq!(read(&cache, 1, FILL_LIMIT - 1), disk.bytes.lock()[512..FILL_LIMIT * 512]);
        assert_eq!(disk.reads.load(Relaxed), 0);
    }

    #[test]
    fn after_many_reads_and_writes_it_gives_what_the_disk_holds() {
        // Five places and as many lists for 256 sectors: the lists get long,
        // and lose sectors at their start, in their middle and at their end.
        let disk = Disk::new();
        let cache = SectorCache::with_capacity(disk.clone(), 5);
        let mut random = 1u32;
        let mut below = |limit: u32| {
            random = random.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            u64::from((random >> 16) % limit)
        };
        for step in 0..20_000 {
            let (lba, count) = (below(16) * below(16), 1 + below(4) as usize);
            match below(8) {
                0..=2 => {
                    let data = vec![step as u8; count * 512];
                    *disk.failing.lock() = (below(4) == 0).then_some(lba + 1);
                    let failed = count > 1 && *disk.failing.lock() == Some(lba + 1);
                    assert_eq!(cache.write_sectors(lba, &data).is_err(), failed, "step {step}");
                }
                _ => {
                    let held: Vec<u8> = (lba..).take(count).flat_map(|lba| disk.sector(lba)).collect();
                    assert_eq!(read(&cache, lba, count), held, "step {step}, sector {lba}");
                }
            }
            let state = cache.state.lock();
            let kept: Vec<u64> = state.slots.iter().filter_map(|slot| slot.lba).collect();
            assert_eq!(state.kept, kept.len(), "step {step}");
            assert!(kept.iter().all(|&lba| state.find(lba).is_some()), "step {step}: a sector lost from its list");
        }
    }

    /// The allocator of the host, which counts what each thread allocates.
    struct Counting;

    std::thread_local! {
        static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
        static LARGEST: Cell<usize> = const { Cell::new(0) };
    }

    // SAFETY: every call goes to the host's allocator with the arguments it
    // came with; the count is a thread's own and allocates nothing.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            ALLOCATIONS.with(|count| count.set(count.get() + 1));
            LARGEST.with(|largest| largest.set(largest.get().max(layout.size())));
            // SAFETY: the caller's contract is the one of `System`.
            unsafe { System.alloc(layout) }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: `ptr` came from `alloc` above, so from `System`.
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    #[global_allocator]
    static COUNTING: Counting = Counting;

    /// The size of the largest block that this thread allocates in `work`.
    pub(crate) fn largest_allocation(work: impl FnOnce()) -> usize {
        LARGEST.with(|largest| largest.set(0));
        work();
        LARGEST.with(Cell::get)
    }

    #[test]
    fn it_takes_its_memory_once_when_it_is_made() {
        // Taken sector by sector, its memory looked like a leak of the pools
        // that came back at some later write (session-work): what it holds
        // must not depend on what the volume has done since its mount.
        let disk = Disk::new();
        let cache = SectorCache::with_capacity(disk.clone(), 16);
        let mut out = vec![0u8; 8 * 512];
        let before = ALLOCATIONS.with(Cell::get);
        assert_ne!(before, 0, "the allocations of this thread are counted");
        for lba in 0..240 {
            cache.read_sectors(lba, &mut out).unwrap();
            cache.write_sector(lba ^ 0x55, &out[..512]).unwrap();
        }
        *disk.failing.lock() = Some(100);
        assert_eq!(cache.write_sectors(98, &out), Err(FatError::Io));
        cache.read_sectors(98, &mut out).unwrap();
        assert_eq!(ALLOCATIONS.with(Cell::get) - before, 0, "allocations after the cache was made");
        assert_eq!(cache.len(), 16);
    }

    #[test]
    fn it_keeps_at_most_its_capacity_and_the_sectors_used_again() {
        let disk = Disk::new();
        let cache = SectorCache::with_capacity(disk.clone(), 4);
        for lba in 0..4 {
            read(&cache, lba, 1);
        }
        // Sector 0 used again: the clock passes over it once.
        read(&cache, 0, 1);
        disk.reads.store(0, Relaxed);
        for lba in 10..13 {
            assert_eq!(read(&cache, lba, 1), disk.sector(lba));
        }
        assert_eq!(cache.len(), 4);
        assert_eq!(read(&cache, 0, 1), disk.sector(0));
        assert_eq!(disk.reads.load(Relaxed), 3, "sector 0 still in memory");
        for lba in 0..256 {
            assert_eq!(read(&cache, lba, 1), disk.sector(lba), "sector {lba}");
            cache.write_sector(lba, &[lba as u8 ^ 0xFF; 512]).unwrap();
            assert_eq!(read(&cache, lba, 1), [lba as u8 ^ 0xFF; 512], "sector {lba} written");
        }
        assert_eq!(cache.len(), 4);
    }
}
