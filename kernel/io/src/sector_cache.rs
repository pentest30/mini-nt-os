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
//! [`CAPACITY`] secteurs au plus, pris à la demande ; au-delà, un secteur
//! s'en va par l'algorithme de l'horloge (une seconde chance aux secteurs lus
//! depuis le dernier passage).
//!
//! Le disque ne doit être écrit que par ce volume tant qu'il est monté : une
//! écriture qui passerait à côté du cache le laisserait périmé. C'est le cas
//! de Mino : l'installateur n'écrit que des disques qui ne sont pas montés, et
//! les autres accès directs ne font que lire.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use hal::sync::KSpinLock;

use crate::fat::{BlockDevice, FatError};

/// Le plus de secteurs que garde un volume : 1 Mio de secteurs de 512 octets.
/// La fin de Dev-C++ (ses INI réécrits clé par clé, les répertoires de
/// leurs chemins) en touche quelques centaines.
pub const CAPACITY: usize = 2048;

/// Le plus de secteurs d'une lecture du disque qui entrent en mémoire :
/// 32 Kio.
pub const FILL_LIMIT: usize = 64;

/// Un périphérique de blocs et les secteurs qu'on y a lus ou écrits.
pub struct SectorCache<D> {
    device: D,
    capacity: usize,
    state: KSpinLock<State>,
}

#[derive(Default)]
struct State {
    /// La place de chaque secteur en mémoire.
    places: BTreeMap<u64, usize>,
    /// Les places, prises une à une jusqu'à la capacité.
    slots: Vec<Slot>,
    /// La prochaine place que l'horloge regarde.
    hand: usize,
    /// Les écritures faites : une lecture du disque ne remplit le cache que
    /// si aucune n'a eu lieu pendant elle.
    writes: u64,
}

/// Une place : un secteur, ou aucun (son écriture a échoué).
struct Slot {
    lba: Option<u64>,
    /// Lu depuis le dernier passage de l'horloge.
    referenced: bool,
    bytes: Box<[u8]>,
}

impl<D: BlockDevice> SectorCache<D> {
    /// `device`, avec un cache de [`CAPACITY`] secteurs.
    pub fn new(device: D) -> Self {
        Self::with_capacity(device, CAPACITY)
    }

    /// `device`, avec un cache de `capacity` secteurs (des tests).
    pub fn with_capacity(device: D, capacity: usize) -> Self {
        Self { device, capacity: capacity.max(1), state: KSpinLock::new(State::default()) }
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
        self.state.lock().places.len()
    }

    /// Aucun secteur n'est en mémoire.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn size(&self) -> usize {
        self.device.sector_size() as usize
    }
}

impl State {
    /// Copie dans `out` les secteurs à partir de `lba`, s'ils sont tous en
    /// mémoire.
    fn copy_out(&mut self, lba: u64, out: &mut [u8], size: usize) -> bool {
        let count = out.len() / size;
        if (0..count as u64).any(|i| !self.places.contains_key(&(lba + i))) {
            return false;
        }
        for (i, sector) in out.chunks_exact_mut(size).enumerate() {
            let slot = &mut self.slots[self.places[&(lba + i as u64)]];
            sector.copy_from_slice(&slot.bytes);
            slot.referenced = true;
        }
        true
    }

    /// Met `data` en mémoire comme le secteur `lba` : à sa place s'il y est,
    /// sinon à une place neuve, ou à celle que l'horloge reprend.
    fn store(&mut self, lba: u64, data: &[u8], capacity: usize) {
        let place = match self.places.get(&lba) {
            Some(&place) => place,
            None if self.slots.len() < capacity => {
                self.slots.push(Slot { lba: None, referenced: false, bytes: data.into() });
                self.slots.len() - 1
            }
            None => {
                // L'horloge : un secteur lu depuis le dernier passage a une
                // seconde chance.
                while self.slots[self.hand].referenced {
                    self.slots[self.hand].referenced = false;
                    self.hand = (self.hand + 1) % self.slots.len();
                }
                let place = self.hand;
                self.hand = (self.hand + 1) % self.slots.len();
                if let Some(old) = self.slots[place].lba.take() {
                    self.places.remove(&old);
                }
                place
            }
        };
        let slot = &mut self.slots[place];
        if slot.bytes.len() == data.len() {
            slot.bytes.copy_from_slice(data);
        } else {
            slot.bytes = data.into();
        }
        slot.lba = Some(lba);
        self.places.insert(lba, place);
    }

    /// Retire le secteur `lba` de la mémoire ; sa place, sans secteur, est la
    /// première que l'horloge reprendra.
    fn forget(&mut self, lba: u64) {
        if let Some(place) = self.places.remove(&lba) {
            self.slots[place].lba = None;
            self.slots[place].referenced = false;
        }
    }
}

impl<D: BlockDevice> BlockDevice for SectorCache<D> {
    fn sector_size(&self) -> u32 {
        self.device.sector_size()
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
        let size = self.size();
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
                    state.store(lba + i as u64, sector, self.capacity);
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
        let size = self.size();
        if size == 0 || data.is_empty() || !data.len().is_multiple_of(size) {
            return Err(FatError::Io);
        }
        let mut state = self.state.lock();
        state.writes += 1;
        let written = self.device.write_sectors(lba, data);
        for (i, sector) in data.chunks_exact(size).enumerate() {
            match written {
                Ok(()) => state.store(lba + i as u64, sector, self.capacity),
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
mod tests {
    use alloc::sync::Arc;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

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
