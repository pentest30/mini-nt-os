//! Espaces d'adresses (02 §4.2, §5.3) : une PML4 par processus.
//!
//! La moitié haute (entrées 256 à 511) est celle du système. [`init`] la
//! complète au démarrage, une PDPT par entrée, et chaque nouvelle PML4 la
//! recopie : le noyau y est le même dans tous les espaces, et ce qu'il projette
//! ensuite (pools, piles) se place sous ces PDPT partagées, sans jamais
//! toucher une PML4. La moitié basse est propre à chaque espace : ses tables et
//! ses pages lui appartiennent, et [`AddressSpace::destroy`] les rend à la base
//! PFN.
//!
//! Le registre CR3 d'un thread (sa base de répertoire, `directory table
//! base`) est chargé par Ke à chaque commutation (`ke::sched`).
//!
//! Chaque espace tient sa VAD. [`AddressSpace::allocate`] et la suite y
//! réservent et commitent sans rien projeter : la première faute sur une page
//! commitée lui donne une page à zéro ([`AddressSpace::access_fault`],
//! `mm::fault`). Un espace vivant est enregistré par sa base de répertoire,
//! pour que la faute trouve celui du CR3 courant.
//!
//! Une vue de section ([`AddressSpace::map_view`]) est un nœud de la VAD qui
//! tient la section : ses pages projettent celles de la section, marquées
//! `PTE_SHARED`, que ni [`AddressSpace::unmap_view`] ni la destruction de
//! l'espace ne rendent ; ses copies privées (copie sur écriture), si.
//!
//! Sous le verrou de la VAD, l'espace compte aussi sa mémoire
//! ([`AddressSpace::usage`]) : `mm::commit`.
//!
//! Pas encore : hyperspace.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::mem::offset_of;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use abi::ntstatus::{
    NtStatus, STATUS_ACCESS_VIOLATION, STATUS_CONFLICTING_ADDRESSES, STATUS_GUARD_PAGE_VIOLATION,
    STATUS_IMAGE_NOT_AT_BASE, STATUS_INVALID_PAGE_PROTECTION, STATUS_INVALID_PARAMETER, STATUS_INVALID_VIEW_SIZE,
    STATUS_MAPPED_ALIGNMENT, STATUS_NOT_MAPPED_VIEW, STATUS_NO_MEMORY, STATUS_STACK_OVERFLOW, STATUS_SUCCESS,
};
use abi::teb32::{NtTib32, Teb32};
use hal::sync::KSpinLock;
use x86_64::structures::paging::{PageTable, PageTableFlags};
use x86_64::{PhysAddr, VirtAddr};

use crate::commit::SpaceUsage;
use crate::fault::{self, Access, Backing, PteState, Resolution};
use crate::paging::{MmPageTables, TlbBatch, PTE_RETAINED, PTE_SHARED};
use crate::pfn::{self, PageUsage};
use crate::section::{view_protection, Section};
use crate::vad::{PageProtect, PageState, VadKind, VadNode, VadTree, USER_VA_END};
use crate::virtual_alloc::{self, AllocType, FreeType, PageMapper, RegionInfo, ALLOC_GRANULARITY, USER_VA_START};
use crate::Pfn;

/// Première entrée de la moitié haute de la PML4.
const KERNEL_HALF: usize = 256;
/// Fin (exclue) de la moitié basse : 0x0000_8000_0000_0000.
pub const USER_HALF_END: u64 = 1 << 47;

/// La PML4 du système : celle du démarrage.
static SYSTEM_DIRECTORY: AtomicU64 = AtomicU64::new(0);
/// La moitié haute de la PML4 du système est complète.
static KERNEL_HALF_FILLED: AtomicBool = AtomicBool::new(false);
/// Les espaces vivants, par base de répertoire : la faute de page y trouve
/// celui du CR3 courant ([`AddressSpace::current`]).
static SPACES: KSpinLock<BTreeMap<u64, Arc<AddressSpace>>> = KSpinLock::new(BTreeMap::new());

const PAGE: u64 = 4096;

fn hhdm() -> u64 {
    crate::HHDM_OFFSET.load(Ordering::Acquire)
}

/// La table de pages à l'adresse physique `phys`, par le HHDM.
///
/// # Safety
/// `phys` est une table de pages vivante, que rien d'autre ne modifie pendant
/// l'emprunt.
unsafe fn table(phys: u64) -> &'static mut PageTable {
    // SAFETY: garanti par l'appelant ; le HHDM projette toute la mémoire gérée.
    unsafe { &mut *((hhdm() + phys) as *mut PageTable) }
}

/// Une page de table neuve, à zéro.
fn new_table() -> u64 {
    let pfn = pfn::allocate_page(PageUsage::PageTable).expect("out of physical memory for a page table");
    // SAFETY: une page qui vient d'être allouée, projetée par le HHDM.
    unsafe { table(pfn.to_phys()).zero() };
    pfn.to_phys()
}

/// Retient la PML4 active comme celle du système et complète sa moitié haute.
///
/// # Safety
/// Une fois, à la fin de `mm::init`, avant toute PML4 de processus ; la PML4
/// active est celle du démarrage.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub(crate) unsafe fn init() {
    let (frame, _) = x86_64::registers::control::Cr3::read();
    let directory = frame.start_address().as_u64();
    SYSTEM_DIRECTORY.store(directory, Ordering::Release);
    // SAFETY: la PML4 active, que seul ce démarrage modifie.
    let l4 = unsafe { table(directory) };
    let mut filled = 0;
    for entry in l4.iter_mut().skip(KERNEL_HALF) {
        if !entry.flags().contains(PageTableFlags::PRESENT) {
            entry.set_addr(PhysAddr::new(new_table()), PageTableFlags::PRESENT | PageTableFlags::WRITABLE);
            filled += 1;
        }
    }
    KERNEL_HALF_FILLED.store(true, Ordering::Release);
    x86_64::instructions::tlb::flush_all();
    log::info!("Mm: kernel half of the PML4 filled at boot ({filled} PDPTs), shared by every address space");
}

/// La moitié haute de la PML4 du système est complète : aucune entrée n'y
/// change plus.
pub fn kernel_half_filled() -> bool {
    KERNEL_HALF_FILLED.load(Ordering::Acquire)
}

/// La base de répertoire (CR3) de l'espace du système.
///
/// # IRQL
/// Tout niveau.
pub fn system_directory_table_base() -> u64 {
    SYSTEM_DIRECTORY.load(Ordering::Acquire)
}

/// Ce que rend NtMapViewOfSection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MappedView {
    pub base: u64,
    pub size: u64,
    /// `STATUS_SUCCESS`, ou `STATUS_IMAGE_NOT_AT_BASE` pour une image
    /// projetée ailleurs qu'à sa base.
    pub status: NtStatus,
}

/// Les options d'une vue (NtMapViewOfSection).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ViewOptions {
    /// MEM_TOP_DOWN : au plus haut, quand l'adresse est libre.
    pub top_down: bool,
    /// SEC_NO_CHANGE : la protection de la vue ne changera plus.
    pub no_change: bool,
}

/// L'espace d'adresses d'un processus : sa PML4 et sa VAD.
pub struct AddressSpace {
    pml4: Pfn,
    /// Un verrou tournant : la faute de page la consulte, sous DISPATCH_LEVEL.
    vad: KSpinLock<VadTree>,
    /// DEP coupé (ADR-020) : toute page lisible s'exécute. Changé sous le
    /// verrou de la VAD.
    execute_enabled: AtomicBool,
}

impl AddressSpace {
    /// Un espace neuf, enregistré : la moitié haute du système, une moitié
    /// basse vide ; `None` si la mémoire manque.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn new() -> Option<Arc<Self>> {
        assert!(kernel_half_filled(), "address space created before mm::init");
        let pml4 = pfn::allocate_page(PageUsage::PageTable)?;
        // SAFETY: la page vient d'être allouée ; la PML4 du système est
        // vivante, et sa moitié haute ne change plus.
        unsafe {
            let l4 = table(pml4.to_phys());
            let system = table(system_directory_table_base());
            for i in 0..512 {
                l4[i] = if i < KERNEL_HALF { Default::default() } else { system[i].clone() };
            }
        }
        let space =
            Arc::new(Self { pml4, vad: KSpinLock::new(VadTree::new()), execute_enabled: AtomicBool::new(false) });
        SPACES.lock().insert(space.directory_table_base(), space.clone());
        Some(space)
    }

    /// L'espace actif sur ce processeur (CR3) ; `None` dans celui du système.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn current() -> Option<Arc<Self>> {
        let (frame, _) = x86_64::registers::control::Cr3::read();
        SPACES.lock().get(&frame.start_address().as_u64()).cloned()
    }

    /// Sa base de répertoire : la valeur de CR3 qui l'active.
    pub fn directory_table_base(&self) -> u64 {
        self.pml4.to_phys()
    }

    /// Projette la page physique `phys` en `virt`, dans la moitié basse, avec
    /// `flags`. L'espace possède ensuite cette page : [`destroy`](Self::destroy)
    /// la rendra à la base PFN.
    ///
    /// # Safety
    /// `virt` n'est pas encore projetée dans cet espace ; `phys` est une page
    /// allouée à la base PFN (ordre 0), que rien d'autre ne possède.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub unsafe fn map_page(&self, virt: u64, phys: u64, flags: PageTableFlags) {
        assert!(virt < USER_HALF_END, "{virt:#x} is not in the user half");
        // SAFETY: cette PML4 vit autant que `self` ; le reste est garanti par
        // l'appelant.
        unsafe {
            MmPageTables::for_directory(hhdm(), self.directory_table_base()).map_page(
                VirtAddr::new(virt),
                PhysAddr::new(phys),
                flags,
            )
        };
    }

    /// DEP est coupé : toute page lisible s'exécute (ADR-020). Un espace
    /// neuf a DEP actif ; Ps le règle d'après la politique du système.
    ///
    /// # IRQL
    /// Tout niveau.
    pub fn execute_enabled(&self) -> bool {
        self.execute_enabled.load(Ordering::Acquire)
    }

    /// Coupe DEP (`true`) ou l'active : les pages déjà présentes prennent
    /// aussitôt leurs nouveaux droits. La VAD garde les protections
    /// demandées ; seuls les droits des pages changent.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn set_execute_enabled(&self, enabled: bool) {
        let vad = self.vad.lock();
        self.execute_enabled.store(enabled, Ordering::Release);
        let mut tables = self.tables();
        let mut batch = TlbBatch::new();
        for node in vad.nodes() {
            let mut at = node.start;
            for run in node.runs() {
                let end = at + run.pages * PAGE;
                if run.state == PageState::Committed {
                    for page in (at..end).step_by(PAGE as usize) {
                        set_rights(&mut tables, &mut batch, page, self.effective(run.protect));
                    }
                }
                at = end;
            }
        }
        batch.flush();
    }

    /// La protection qui donne les droits d'une page : celle de la VAD, qui
    /// s'exécute aussi si DEP est coupé.
    fn effective(&self, protect: PageProtect) -> PageProtect {
        if self.execute_enabled() {
            protect.with_execute()
        } else {
            protect
        }
    }

    /// Le `PageMapper` des opérations sur la VAD.
    fn mapper(&self) -> DemandMapper {
        DemandMapper {
            tables: self.tables(),
            execute_enabled: self.execute_enabled(),
            batch: TlbBatch::new(),
            released: 0,
        }
    }

    /// Ses tables de pages.
    fn tables(&self) -> MmPageTables {
        // SAFETY: la PML4 vit autant que `self`.
        unsafe { MmPageTables::for_directory(hhdm(), self.directory_table_base()) }
    }

    /// NtAllocateVirtualMemory dans cet espace (`virtual_alloc::allocate`),
    /// sans rien projeter.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn allocate(&self, base: u64, size: u64, alloc_type: AllocType, protect: PageProtect) -> Result<u64, NtStatus> {
        self.allocate_below(base, size, alloc_type, protect, USER_VA_END)
    }

    /// Comme [`allocate`](Self::allocate), mais une plage sans base finit à
    /// `limit` au plus (`virtual_alloc::allocate_below`).
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn allocate_below(
        &self,
        base: u64,
        size: u64,
        alloc_type: AllocType,
        protect: PageProtect,
        limit: u64,
    ) -> Result<u64, NtStatus> {
        self.change(base, |vad, mapper| {
            virtual_alloc::allocate_below(vad, Some(mapper), base, size, alloc_type, protect, limit)
        })
    }

    /// Fait `operation` sur la VAD, à l'adresse `base` (0 : là où elle rend),
    /// et compte ce qu'elle a changé à la mémoire de l'espace. L'opération ne
    /// change qu'un nœud, celui de `base` ou de l'adresse rendue.
    fn change(
        &self,
        base: u64,
        operation: impl FnOnce(&mut VadTree, &mut DemandMapper) -> Result<u64, NtStatus>,
    ) -> Result<u64, NtStatus> {
        let mut mapper = self.mapper();
        let mut vad = self.vad.lock();
        let before = if base == 0 { 0 } else { vad.private_commit_at(base) };
        let result = operation(&mut vad, &mut mapper);
        let after = vad.private_commit_at(*result.as_ref().unwrap_or(&base));
        let pages = vad.pages();
        vad.usage.set_virtual_size(pages);
        vad.usage.recommit(before, after);
        vad.usage.pages_out(mapper.released);
        result
    }

    /// Sa mémoire : taille virtuelle, commit, pages présentes, et leurs
    /// pointes (VM_COUNTERS).
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn usage(&self) -> SpaceUsage {
        self.vad.lock().usage
    }

    /// Réserve et commite la plus haute page libre sous `limit`, où qu'elle
    /// soit, sans l'alignement de 64 Kio d'une plage : la place d'un TEB
    /// (MmCreateTeb).
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn allocate_highest_page(&self, limit: u64, protect: PageProtect) -> Result<u64, NtStatus> {
        self.change(0, |vad, mapper| {
            let page = vad.find_free_gap_top_down(USER_VA_START, limit, PAGE, PAGE).ok_or(STATUS_NO_MEMORY)?;
            let commit = AllocType::MEM_RESERVE | AllocType::MEM_COMMIT;
            virtual_alloc::allocate(vad, Some(mapper), page, PAGE, commit, protect)
        })
    }

    /// NtFreeVirtualMemory dans cet espace (`virtual_alloc::free`) : les pages
    /// décommitées rendent leur page physique.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn free(&self, base: u64, size: u64, free_type: FreeType) -> Result<(u64, u64), NtStatus> {
        let mut freed = (0, 0);
        self.change(base, |vad, mapper| {
            freed = virtual_alloc::free(vad, Some(mapper), base, size, free_type)?;
            Ok(freed.0)
        })?;
        Ok(freed)
    }

    /// NtProtectVirtualMemory dans cet espace (`virtual_alloc::protect`).
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn protect(&self, base: u64, size: u64, protect: PageProtect) -> Result<PageProtect, NtStatus> {
        let mut mapper = self.mapper();
        virtual_alloc::protect(&mut self.vad.lock(), Some(&mut mapper), base, size, protect)
    }

    /// NtQueryVirtualMemory dans cet espace (`virtual_alloc::query`).
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn query(&self, addr: u64) -> Result<RegionInfo, NtStatus> {
        virtual_alloc::query(&self.vad.lock(), addr)
    }

    /// NtMapViewOfSection : projette `size` octets de `section` à partir de
    /// `offset` (`size` 0 : jusqu'au bout), en `base` (0 : là où il y a la
    /// place), avec `protect`. Rien n'est projeté avant la première faute.
    ///
    /// - Fichier de données et mémoire partagée : `offset` aligné sur 64 Kio
    ///   (`STATUS_MAPPED_ALIGNMENT`), la vue dans la section
    ///   (`STATUS_INVALID_VIEW_SIZE`), `protect` permise par la section
    ///   (`STATUS_SECTION_PROTECTION`).
    /// - Image : toute l'image, chaque page avec la protection de sa section ;
    ///   en `base` 0, à sa base préférée si la place est libre. Ailleurs, la
    ///   vue rend `STATUS_IMAGE_NOT_AT_BASE`, et c'est `ntdll` qui reloge ; une
    ///   image sans relocations ne quitte pas sa base
    ///   (`STATUS_CONFLICTING_ADDRESSES`).
    /// - `base` explicite : alignée sur 64 Kio (`STATUS_MAPPED_ALIGNMENT`),
    ///   la plage libre (`STATUS_CONFLICTING_ADDRESSES`).
    /// - Section basée (`SEC_BASED`), `base` 0 : à l'adresse de la section
    ///   (plus `offset`), la même dans chaque processus, ou nulle part
    ///   (`STATUS_CONFLICTING_ADDRESSES`) ; `MEM_TOP_DOWN` n'y change rien.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn map_view(
        &self,
        section: &Arc<Section>,
        base: u64,
        offset: u64,
        size: u64,
        protect: PageProtect,
    ) -> Result<MappedView, NtStatus> {
        self.map(section, base, offset, size, protect, ViewOptions::default())
    }

    /// Comme [`map_view`](Self::map_view), mais en `base` 0, là où il y a la
    /// place le plus haut (`MEM_TOP_DOWN`) : sous `KUSER_SHARED_DATA` et le
    /// PEB, comme les tables NLS d'XP. Une image va d'abord à sa base
    /// préférée.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn map_view_top_down(
        &self,
        section: &Arc<Section>,
        base: u64,
        offset: u64,
        size: u64,
        protect: PageProtect,
    ) -> Result<MappedView, NtStatus> {
        self.map(section, base, offset, size, protect, ViewOptions { top_down: true, ..ViewOptions::default() })
    }

    /// Comme [`map_view`](Self::map_view), avec les `options` de
    /// NtMapViewOfSection : au plus haut (`MEM_TOP_DOWN`), et une protection
    /// qui ne changera plus (`SEC_NO_CHANGE`).
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn map_view_with(
        &self,
        section: &Arc<Section>,
        base: u64,
        offset: u64,
        size: u64,
        protect: PageProtect,
        options: ViewOptions,
    ) -> Result<MappedView, NtStatus> {
        self.map(section, base, offset, size, protect, options)
    }

    fn map(
        &self,
        section: &Arc<Section>,
        base: u64,
        offset: u64,
        size: u64,
        protect: PageProtect,
        options: ViewOptions,
    ) -> Result<MappedView, NtStatus> {
        let top_down = options.top_down;
        if !protect.is_valid() {
            return Err(STATUS_INVALID_PAGE_PROTECTION);
        }
        let (size, protects, image) = match section.image() {
            Some(layout) => {
                if offset != 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if size != 0 && size.next_multiple_of(PAGE) != section.size() {
                    return Err(STATUS_INVALID_VIEW_SIZE);
                }
                (section.size(), layout.protects.clone(), Some(layout.info))
            }
            None => {
                if !offset.is_multiple_of(ALLOC_GRANULARITY) {
                    return Err(STATUS_MAPPED_ALIGNMENT);
                }
                let end = if size == 0 { section.size() } else { offset.saturating_add(size) };
                if offset >= section.size() || end > section.size() {
                    return Err(STATUS_INVALID_VIEW_SIZE);
                }
                let size = (end - offset).next_multiple_of(PAGE);
                (size, alloc::vec![(size / PAGE, view_protection(section, protect)?)], None)
            }
        };
        let mut vad = self.vad.lock();
        let fits = |vad: &VadTree, at: u64| {
            at >= USER_VA_START
                && at.checked_add(size).is_some_and(|end| end <= USER_VA_END)
                && !vad.overlaps(at, at + size)
        };
        let base = if base != 0 {
            if !base.is_multiple_of(ALLOC_GRANULARITY) {
                return Err(STATUS_MAPPED_ALIGNMENT);
            }
            if !fits(&vad, base) {
                return Err(STATUS_CONFLICTING_ADDRESSES);
            }
            base
        } else if let Some(based) = section.based_address() {
            // SEC_BASED: at the section's own address, the same in every
            // process, or nowhere.
            let at = based + offset;
            if !fits(&vad, at) {
                return Err(STATUS_CONFLICTING_ADDRESSES);
            }
            at
        } else {
            let preferred = image.map(|info| info.image_base).filter(|&at| at.is_multiple_of(ALLOC_GRANULARITY));
            match preferred.filter(|&at| fits(&vad, at)) {
                Some(at) => at,
                None if top_down => vad
                    .find_free_gap_top_down(USER_VA_START, USER_VA_END, size, ALLOC_GRANULARITY)
                    .ok_or(STATUS_NO_MEMORY)?,
                None => vad.find_free_gap(USER_VA_START, size, ALLOC_GRANULARITY).ok_or(STATUS_NO_MEMORY)?,
            }
        };
        let status = match image {
            Some(info) if base != info.image_base && info.relocs_stripped => return Err(STATUS_CONFLICTING_ADDRESSES),
            Some(info) if base != info.image_base => STATUS_IMAGE_NOT_AT_BASE,
            _ => STATUS_SUCCESS,
        };
        let protect = if image.is_some() { section.protect() } else { protects[0].1 };
        let kind = VadKind::View { section: section.clone(), offset };
        let mut node = VadNode::view(base, base + size, protect, kind, &protects);
        node.no_change = options.no_change;
        vad.insert(node).expect("a free range");
        let pages = vad.pages();
        vad.usage.set_virtual_size(pages);
        Ok(MappedView { base, size, status })
    }

    /// NtUnmapViewOfSection : retire la vue qui contient `addr`
    /// (`STATUS_NOT_MAPPED_VIEW` hors d'une vue). Ses copies privées sont
    /// rendues ; les pages de la section restent à la section.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn unmap_view(&self, addr: u64) -> Result<(), NtStatus> {
        let mut vad = self.vad.lock();
        let (start, end) = match vad.find(addr) {
            Some(node) if matches!(node.kind, VadKind::View { .. }) => (node.start, node.end),
            _ => return Err(STATUS_NOT_MAPPED_VIEW),
        };
        let mut tables = self.tables();
        let mut batch = TlbBatch::new();
        let (mut present, mut copies) = (0, 0);
        for page in (start..end).step_by(PAGE as usize) {
            if let Some(released) = release_page(&mut tables, &mut batch, page) {
                present += 1;
                copies += u64::from(released == Released::Private);
            }
        }
        // Dropping the node may drop the section, and its pages with it:
        // once no TLB holds them.
        batch.flush();
        vad.remove(start);
        let pages = vad.pages();
        vad.usage.set_virtual_size(pages);
        vad.usage.pages_out(present);
        // Only a copied page of a view was the process's own.
        vad.usage.recommit(copies, 0);
        Ok(())
    }

    /// Écrit `data` en `addr` comme le ferait le processus, sans s'attacher à
    /// lui (MmCopyVirtualMemory) : chaque page est d'abord résolue comme par
    /// une faute d'écriture (page à zéro, copie sur écriture) ; l'erreur de
    /// cette faute sinon (`STATUS_ACCESS_VIOLATION` pour une page réservée ou
    /// en lecture seule).
    ///
    /// # IRQL
    /// < DISPATCH_LEVEL.
    pub fn write_bytes(&self, addr: u64, data: &[u8]) -> Result<(), NtStatus> {
        self.copy(addr, data.len(), Access::Write, |page, done, len| {
            // SAFETY: `page` is `len` bytes of a page of this space, mapped
            // writable and held by the VAD lock while this runs.
            unsafe { core::ptr::copy_nonoverlapping(data[done..].as_ptr(), page, len) }
        })
    }

    /// Lit `buffer.len()` octets en `addr` comme le ferait le processus
    /// (MmCopyVirtualMemory) ; voir [`write_bytes`](Self::write_bytes).
    ///
    /// # IRQL
    /// < DISPATCH_LEVEL.
    pub fn read_bytes(&self, addr: u64, buffer: &mut [u8]) -> Result<(), NtStatus> {
        self.copy(addr, buffer.len(), Access::Read, |page, done, len| {
            // SAFETY: `page` is `len` readable bytes of a page of this space,
            // held by the VAD lock while this runs.
            unsafe { core::ptr::copy_nonoverlapping(page, buffer[done..].as_mut_ptr(), len) }
        })
    }

    /// Passe sur `[addr, addr + len)` page par page : `copy(page, done, len)`
    /// reçoit l'adresse, par le HHDM, des `len` octets de la page qui suivent
    /// les `done` premiers, une fois la page présente avec le droit `access`.
    ///
    /// La page est regardée, sa faute résolue et la copie faite sous une seule
    /// prise du verrou de la VAD. Le relâcher entre le regard et la faute
    /// laissait une fenêtre : la préemption différée tombe à ce relâchement
    /// (`hal::sync`), et un autre thread (une faute du processus, une autre
    /// copie) pouvait projeter la page ; la faute la trouvait alors présente,
    /// sans rien qui l'explique, et rendait `STATUS_ACCESS_VIOLATION`.
    fn copy(
        &self,
        addr: u64,
        len: usize,
        access: Access,
        mut copy: impl FnMut(*mut u8, usize, usize),
    ) -> Result<(), NtStatus> {
        let mut done = 0;
        while done < len {
            let va = addr.checked_add(done as u64).ok_or(STATUS_ACCESS_VIOLATION)?;
            let (page, offset) = (va & !(PAGE - 1), (va & (PAGE - 1)) as usize);
            let chunk = (len - done).min(PAGE as usize - offset);
            'page: loop {
                let (section, index) = {
                    let mut vad = self.vad.lock();
                    let mut tables = self.tables();
                    let mut faulted = false;
                    loop {
                        if let Some(entry) = tables.leaf_entry(VirtAddr::new(page)) {
                            let flags = entry.flags();
                            let usable = flags.contains(PageTableFlags::PRESENT)
                                && (access != Access::Write || flags.contains(PageTableFlags::WRITABLE));
                            if usable {
                                copy((hhdm() + entry.addr().as_u64() + offset as u64) as *mut u8, done, chunk);
                                break 'page;
                            }
                        }
                        // Once resolved, the page must be usable: a second fault
                        // would mean the tables disagree with the VAD.
                        if faulted {
                            return Err(STATUS_ACCESS_VIOLATION);
                        }
                        match self.resolve_fault(&mut vad, &mut tables, page, access) {
                            Outcome::Done(STATUS_SUCCESS) => faulted = true,
                            Outcome::Done(status) => return Err(status),
                            Outcome::ReadIn(section, index) => break (section, index),
                        }
                    }
                };
                // The VAD lock released: the file read, then the page again.
                section.read_in(index)?;
            }
            done += chunk;
        }
        Ok(())
    }

    /// Résout une faute de page à `addr`, dans la moitié basse, d'après la
    /// VAD (`fault::resolve`) : `STATUS_SUCCESS` si l'accès peut reprendre,
    /// sinon l'exception qu'il lève (`STATUS_NO_MEMORY` sans page libre,
    /// `STATUS_IN_PAGE_ERROR` si la page d'un fichier ne se lit pas).
    ///
    /// La page d'une section de fichier pas encore lue se lit verrou de la
    /// VAD relâché (`Section::read_in`), puis la faute reprend du début
    /// (MmNotPresentFaultSectionView de ReactOS et son
    /// STATUS_MM_RESTART_OPERATION) : la vue a pu changer pendant la lecture,
    /// et une autre faute a pu projeter la page, qui permet alors l'accès
    /// (`fault::pte_allows`) : c'est fait.
    ///
    /// # IRQL
    /// < DISPATCH_LEVEL. Peut bloquer (la lecture d'un fichier).
    pub fn access_fault(&self, addr: u64, access: Access) -> NtStatus {
        let page = addr & !(PAGE - 1);
        let mut read = false;
        loop {
            let (section, index) = {
                let mut vad = self.vad.lock();
                let mut tables = self.tables();
                // Mapped by another fault during the read.
                if read && fault::pte_allows(pte_state(&mut tables, page), access) {
                    return STATUS_SUCCESS;
                }
                match self.resolve_fault(&mut vad, &mut tables, page, access) {
                    Outcome::Done(status) => return status,
                    Outcome::ReadIn(section, index) => (section, index),
                }
            };
            // Once read, the page stays the segment's while the section
            // lives (held here): the next pass finds it.
            if let Err(status) = section.read_in(index) {
                return status;
            }
            read = true;
        }
    }

    /// [`access_fault`](Self::access_fault) sur la page `page`, sous le
    /// verrou de la VAD que tient l'appelant (`vad`), avec ses tables.
    fn resolve_fault(&self, vad: &mut VadTree, tables: &mut MmPageTables, page: u64, access: Access) -> Outcome {
        match self.resolve_fault_locked(vad, tables, page, access) {
            Ok(status) => {
                vad.usage.page_faults += 1;
                Outcome::Done(status)
            }
            Err(read_in) => read_in,
        }
    }

    /// [`resolve_fault`](Self::resolve_fault) : `Err` pour une page de
    /// section à lire d'abord.
    fn resolve_fault_locked(
        &self,
        vad: &mut VadTree,
        tables: &mut MmPageTables,
        page: u64,
        access: Access,
    ) -> Result<NtStatus, Outcome> {
        let node = vad.find(page);
        // Faults go by the rights of the page: those of the VAD's protection,
        // with execute if DEP is off.
        let state =
            node.and_then(|node| node.page_state(page)).map(|(state, protect, _)| (state, self.effective(protect)));
        let backing =
            if node.and_then(|node| node.section_page(page)).is_some() { Backing::Section } else { Backing::Private };
        match fault::resolve(state, backing, pte_state(tables, page), access) {
            Resolution::DemandZero(protect) => {
                let Some(frame) = pfn::allocate_page(PageUsage::UserPrivate) else {
                    return Ok(STATUS_NO_MEMORY);
                };
                // SAFETY: a page just allocated, reached through the HHDM.
                unsafe { core::ptr::write_bytes((hhdm() + frame.to_phys()) as *mut u8, 0, PAGE as usize) };
                let flags = MmPageTables::leaf_flags(protect.writable(), protect.executable(), true);
                // SAFETY: the page has no physical page in this space (resolve
                // said so); the frame belongs to the space from now on.
                if let Err(status) =
                    unsafe { tables.try_map_page(VirtAddr::new(page), PhysAddr::new(frame.to_phys()), flags) }
                {
                    pfn::free_page(frame);
                    return Ok(status);
                }
                fault::count_demand_zero();
                vad.usage.page_in();
                Ok(STATUS_SUCCESS)
            }
            Resolution::MapShared(protect) => {
                let (section, index) = vad.find(page).and_then(|node| node.section_page(page)).expect("a view page");
                let frame = match section.page(index) {
                    Ok(Some(frame)) => frame,
                    Ok(None) => return Err(Outcome::ReadIn(section.clone(), index)),
                    Err(status) => return Ok(status),
                };
                let (writable, executable) = fault::page_rights(protect, true);
                let flags = MmPageTables::leaf_flags(writable, executable, true) | PTE_SHARED;
                // SAFETY: the page has no physical page in this space (resolve
                // said so); the frame stays the section's.
                match unsafe { tables.try_map_page(VirtAddr::new(page), PhysAddr::new(frame.to_phys()), flags) } {
                    Ok(()) => {
                        vad.usage.page_in();
                        Ok(STATUS_SUCCESS)
                    }
                    Err(status) => Ok(status),
                }
            }
            Resolution::CopyOnWrite(protect) => {
                let node = vad.find_mut(page).expect("a committed page has its VAD");
                let (section, index) = node.section_page(page).map(|(s, i)| (s.clone(), i)).expect("a view page");
                let shared = match section.page(index) {
                    Ok(Some(frame)) => frame,
                    Ok(None) => return Err(Outcome::ReadIn(section, index)),
                    Err(status) => return Ok(status),
                };
                let Some(copy) = pfn::allocate_page(PageUsage::UserPrivate) else {
                    return Ok(STATUS_NO_MEMORY);
                };
                // SAFETY: two distinct pages reached through the HHDM: the
                // section's, read, and a page just allocated.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        (hhdm() + shared.to_phys()) as *const u8,
                        (hhdm() + copy.to_phys()) as *mut u8,
                        PAGE as usize,
                    )
                };
                let private = protect.without_copy();
                let (writable, executable) = fault::page_rights(private, false);
                let flags = MmPageTables::leaf_flags(writable, executable, true);
                let mut new = false;
                match tables.leaf_entry(VirtAddr::new(page)) {
                    Some(entry) if entry.flags().contains(PageTableFlags::PRESENT) => {
                        entry.set_addr(PhysAddr::new(copy.to_phys()), flags);
                        tables.invalidate(VirtAddr::new(page));
                    }
                    // SAFETY: the page has no physical page in this space; the
                    // copy belongs to the space from now on.
                    _ => {
                        if let Err(status) =
                            unsafe { tables.try_map_page(VirtAddr::new(page), PhysAddr::new(copy.to_phys()), flags) }
                        {
                            pfn::free_page(copy);
                            return Ok(status);
                        }
                        new = true;
                    }
                }
                // The VAD keeps the protection asked for, without the copy.
                let (_, run) = node.run_at(page).expect("a page of its VAD");
                node.protect(page, page + PAGE, run.protect.without_copy());
                if new {
                    vad.usage.page_in();
                }
                vad.usage.recommit(0, 1);
                Ok(STATUS_SUCCESS)
            }
            Resolution::Remap(protect) => {
                set_rights(tables, &mut TlbBatch::new(), page, protect);
                Ok(STATUS_SUCCESS)
            }
            Resolution::Guard => {
                let node = vad.find_mut(page).expect("a committed page has its VAD");
                let (_, run) = node.run_at(page).expect("a page of its VAD");
                node.protect(page, page + PAGE, run.protect - PageProtect::GUARD);
                Ok(STATUS_GUARD_PAGE_VIOLATION)
            }
            Resolution::Retry => {
                hal::tlb::flush_local_page(page);
                Ok(STATUS_SUCCESS)
            }
            Resolution::AccessViolation => Ok(STATUS_ACCESS_VIOLATION),
        }
    }

    /// `MiCheckForUserStackOverflow` : l'accès en `addr` violé-t-il la
    /// réserve de la pile du thread dont le TEB est en `teb` ? La pile ne
    /// grandit que par sa page de garde — une violation d'accès dedans est
    /// un dépassement (`STATUS_STACK_OVERFLOW`), jamais une extension.
    pub fn stack_overflow(&self, addr: u64, teb: u32) -> bool {
        let tib = u64::from(teb) + offset_of!(Teb32, nt_tib) as u64;
        let field = |at: u64| {
            let mut bytes = [0u8; 4];
            self.read_bytes(at, &mut bytes).map(|()| u64::from(u32::from_le_bytes(bytes)))
        };
        match (
            field(tib + offset_of!(NtTib32, stack_base) as u64),
            field(u64::from(teb) + offset_of!(Teb32, deallocation_stack) as u64),
        ) {
            (Ok(base), Ok(bottom)) => (bottom..base).contains(&addr),
            _ => false,
        }
    }

    /// `MiCheckForUserStackOverflow`, la mémoire : la faute en `addr` vient
    /// de lever la page de garde du thread dont le TEB est en `teb`. La page
    /// touchée est déjà committée sans sa garde par la résolution de la
    /// faute ; la garde descend d'une page s'il lui en reste une (la
    /// première de la réservation ne se commite jamais, et une pile pleine
    /// n'en a plus), et sa limite suit toujours la page touchée — une pile
    /// utilisable sous `StackLimit`, et `RtlUnwind` la refuse
    /// (`STATUS_BAD_STACK` chez l'installeur d'Inno Setup 5.4).
    ///
    /// # IRQL
    /// < DISPATCH_LEVEL.
    pub fn extend_user_stack(&self, addr: u64, teb: u32) -> NtStatus {
        let tib = u64::from(teb) + offset_of!(Teb32, nt_tib) as u64;
        let field = |at: u64| {
            let mut bytes = [0u8; 4];
            self.read_bytes(at, &mut bytes).map(|()| u64::from(u32::from_le_bytes(bytes)))
        };
        let (Ok(base), Ok(bottom)) = (
            field(tib + offset_of!(NtTib32, stack_base) as u64),
            field(u64::from(teb) + offset_of!(Teb32, deallocation_stack) as u64),
        ) else {
            return STATUS_GUARD_PAGE_VIOLATION;
        };
        let (guard, limit) = match fault::stack_extension(addr, bottom, base) {
            Ok(extension) => extension,
            Err(status) => return status,
        };
        if guard > bottom
            && self.allocate(guard, PAGE, AllocType::MEM_COMMIT, PageProtect::READWRITE | PageProtect::GUARD).is_err()
        {
            return STATUS_STACK_OVERFLOW;
        }
        match self.write_bytes(tib + offset_of!(NtTib32, stack_limit) as u64, &(limit as u32).to_le_bytes()) {
            Ok(()) => STATUS_SUCCESS,
            Err(status) => status,
        }
    }

    /// Retire l'espace du registre et rend à la base PFN tout ce qu'il
    /// possède : les pages de sa moitié basse, ses tables, puis sa PML4 ;
    /// enfin sa VAD lâche les sections de ses vues.
    ///
    /// # Panics
    /// S'il est actif sur un processeur, ou encore tenu ailleurs : un
    /// processeur qui n'y est plus n'en garde aucune traduction (changer CR3
    /// les a vidées).
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL. Aucun thread ne doit plus l'utiliser.
    pub fn destroy(self: Arc<Self>) {
        let (frame, _) = x86_64::registers::control::Cr3::read();
        let directory = self.directory_table_base();
        assert_ne!(frame.start_address().as_u64(), directory, "destroying the active address space");
        if let Some(number) = hal::tlb::processor_in(directory) {
            panic!("destroying address space {directory:#x}, active on processor {number}");
        }
        SPACES.lock().remove(&directory);
        let space = Arc::try_unwrap(self).unwrap_or_else(|_| panic!("address space {directory:#x} still in use"));
        crate::commit::uncharge(space.vad.lock().usage.commit);
        // SAFETY: cette PML4 et ses tables appartiennent à l'espace, que plus
        // rien n'utilise ; leurs pages ne sont libérées qu'une fois.
        unsafe { free_tables(space.directory_table_base(), 4, KERNEL_HALF) };
    }
}

/// Ce que rend une faute résolue sous le verrou de la VAD.
enum Outcome {
    /// `STATUS_SUCCESS` si l'accès peut reprendre, sinon son exception.
    Done(NtStatus),
    /// La page `index` de la section est à lire d'abord, verrou relâché.
    ReadIn(Arc<Section>, u64),
}

/// Le `PageMapper` d'un espace : un commit ne projette rien (la faute le
/// fera) ; un décommit et un changement de protection ne touchent que les
/// pages qui ont déjà une page physique.
struct DemandMapper {
    tables: MmPageTables,
    /// DEP coupé dans l'espace : les droits ajoutent l'exécution.
    execute_enabled: bool,
    /// Les entrées changées par l'opération, invalidées ensemble quand le
    /// mapper part, à la fin de l'opération (un seul shootdown pour une
    /// plage), et leurs pages physiques rendues alors.
    batch: TlbBatch,
    /// Les pages présentes que l'opération a retirées.
    released: u64,
}

impl PageMapper for DemandMapper {
    fn commit_page(&mut self, _virt: u64, _writable: bool, _executable: bool, _user: bool) -> Result<(), NtStatus> {
        Ok(())
    }

    fn decommit_page(&mut self, virt: u64) {
        self.released += u64::from(release_page(&mut self.tables, &mut self.batch, virt).is_some());
    }

    fn protect_page(&mut self, virt: u64, protect: PageProtect) {
        let protect = if self.execute_enabled { protect.with_execute() } else { protect };
        set_rights(&mut self.tables, &mut self.batch, virt, protect);
    }
}

/// À qui était une page retirée d'une table ([`release_page`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Released {
    Private,
    Section,
}

/// Retire de la table la page physique de `virt`, s'il y en a une, et la
/// rend à la base PFN, sauf celle d'une section, quand `batch` invalide sa
/// traduction ; rend à qui elle était.
fn release_page(tables: &mut MmPageTables, batch: &mut TlbBatch, virt: u64) -> Option<Released> {
    let entry = tables.leaf_entry(VirtAddr::new(virt))?;
    let flags = entry.flags();
    if !flags.intersects(PageTableFlags::PRESENT | PTE_RETAINED) {
        return None;
    }
    {
        let phys = entry.addr().as_u64();
        entry.set_unused();
        // On the processors where the space is active, before the page goes
        // back (`hal::tlb`): switching CR3 flushes its user pages, never
        // global.
        let frame = (!flags.contains(PTE_SHARED)).then_some(Pfn(phys / PAGE));
        batch.changed(tables, VirtAddr::new(virt), frame);
    }
    Some(if flags.contains(PTE_SHARED) { Released::Section } else { Released::Private })
}

/// Ce que la table tient pour la page `virt`.
fn pte_state(tables: &mut MmPageTables, virt: u64) -> PteState {
    match tables.leaf_entry(VirtAddr::new(virt)) {
        Some(entry) if entry.flags().contains(PageTableFlags::PRESENT) => PteState::Present {
            writable: entry.flags().contains(PageTableFlags::WRITABLE),
            executable: !entry.flags().contains(PageTableFlags::NO_EXECUTE),
            shared: entry.flags().contains(PTE_SHARED),
        },
        Some(entry) if entry.flags().contains(PTE_RETAINED) => PteState::Retained,
        _ => PteState::Absent,
    }
}

/// Donne `protect` à la page `virt` si elle a une page physique : présente
/// avec ses droits si la protection permet un accès, tenue non présente
/// sinon ; une page de section le reste.
fn set_rights(tables: &mut MmPageTables, batch: &mut TlbBatch, virt: u64, protect: PageProtect) {
    let Some(entry) = tables.leaf_entry(VirtAddr::new(virt)) else {
        return;
    };
    if !entry.flags().intersects(PageTableFlags::PRESENT | PTE_RETAINED) {
        return;
    }
    let shared = entry.flags() & PTE_SHARED;
    let flags = if protect.accessible() {
        let (writable, executable) = fault::page_rights(protect, !shared.is_empty());
        MmPageTables::leaf_flags(writable, executable, true)
    } else {
        PTE_RETAINED
    };
    entry.set_addr(entry.addr(), flags | shared);
    batch.changed(tables, VirtAddr::new(virt), None);
}

/// Libère les `entries` premières entrées de la table `phys` de niveau
/// `level` (4 : PML4, 1 : table des pages), récursivement, puis la table.
///
/// # Safety
/// La table et tout ce qu'elle désigne dans ces entrées appartiennent à
/// l'appelant et ne servent plus.
unsafe fn free_tables(phys: u64, level: u8, entries: usize) {
    // SAFETY: garanti par l'appelant.
    let t = unsafe { table(phys) };
    for entry in t.iter().take(entries) {
        let held = if level == 1 { PageTableFlags::PRESENT | PTE_RETAINED } else { PageTableFlags::PRESENT };
        if !entry.flags().intersects(held) {
            continue;
        }
        assert!(!entry.flags().contains(PageTableFlags::HUGE_PAGE), "huge page in a user half");
        let next = entry.addr().as_u64();
        if level == 1 {
            // A section's page stays the section's, which the VAD holds.
            if !entry.flags().contains(PTE_SHARED) {
                pfn::free_page(Pfn(next / PAGE));
            }
        } else {
            // SAFETY: une table de l'espace, désignée par cette entrée.
            unsafe { free_tables(next, level - 1, 512) };
        }
    }
    pfn::free_page(Pfn(phys / PAGE));
}
