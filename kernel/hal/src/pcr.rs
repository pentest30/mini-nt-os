//! KPCR : la zone de contrôle de chaque processeur (02 §HAL, ADR-029). En mode
//! noyau, la base de GS pointe sur celle du CPU courant ; elle porte l'état par
//! CPU de la HAL (interruptions DISPATCH et APC en attente, identifiant de
//! l'APIC local, interruptions d'horloge reçues), le KPRCB de Ke et le TEB du
//! thread courant (`NtTib.Self` du KPCR d'XP).
//! L'IRQL, lui, est CR8 (`hal::irql`).
//!
//! Un KPCR statique par processeur, [`MAX_PROCESSORS`] au plus : le numéro 0
//! est celui du démarrage (BSP), les autres ceux que `hal::smp` démarre, dans
//! l'ordre de la MADT.
//!
//! En mode utilisateur, la base de GS est celle de l'utilisateur, et
//! IA32_KERNEL_GS_BASE tient celle du KPCR : chaque entrée depuis le mode
//! utilisateur et chaque retour les échangent (SWAPGS, `trap`). Un programme
//! peut charger GS sans fausser le KPCR.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering};

/// Le plus de processeurs que Mino démarre (ADR-029) : l'affinité d'un
/// processus i386 tient sur 32 bits, comme celle d'XP en x86.
pub const MAX_PROCESSORS: usize = 32;

/// Zone de contrôle d'un processeur.
#[repr(C)]
pub struct Kpcr {
    /// Adresse de ce KPCR : `gs:[0]` ; nulle tant que son processeur n'a pas
    /// démarré.
    self_ptr: AtomicPtr<Kpcr>,
    /// Le KPRCB de Ke, enregistré à son initialisation.
    prcb: AtomicPtr<c_void>,
    /// Numéro du processeur.
    number: AtomicU32,
    /// L'interruption DISPATCH est demandée et ne s'est pas encore exécutée.
    pub(crate) dispatch_pending: AtomicBool,
    /// L'interruption APC est demandée et ne s'est pas encore exécutée.
    pub(crate) apc_pending: AtomicBool,
    /// Le TEB du thread courant ; 0 pour un thread noyau.
    teb: AtomicU32,
    /// L'identifiant de l'APIC local du processeur : la destination de ses
    /// IPI.
    apic_id: AtomicU32,
    /// Les interruptions d'horloge que ce processeur a reçues.
    clock_interrupts: AtomicU64,
    /// La base du répertoire de pages où il s'exécute (CR3), enregistrée
    /// avant d'être chargée (`tlb::load_directory`) : les TLB shootdowns
    /// d'une entrée de la moitié basse visent les processeurs de son
    /// répertoire.
    directory: AtomicU64,
    /// Ce que les autres processeurs lui demandent (`ipi`), un bit par
    /// demande.
    pub(crate) ipi_requests: AtomicU32,
    /// Le thread courant de Ke (son `Thread`), opaque pour la HAL : lu en une
    /// instruction par [`current_thread`], qu'un thread change de processeur
    /// ou non.
    current_thread: AtomicPtr<c_void>,
    /// Ce processeur traite une faute de page (`idt`) : une autre, pendant
    /// celle-ci, est une faute emboîtée.
    pub(crate) in_page_fault: AtomicBool,
    /// L'heure (`timer::precise_time`) à la dernière interruption d'horloge de
    /// ce processeur, s'il n'est pas le BSP (`timer::processor_clock`).
    pub(crate) last_interrupt_time: AtomicU64,
}

const _: () = assert!(core::mem::offset_of!(Kpcr, self_ptr) == 0, "gs:[0] is the KPCR's own address");

/// Les champs lus par GS en une instruction ([`current_thread`],
/// [`current_teb`], [`current_number`]).
#[cfg(target_os = "none")]
const CURRENT_THREAD: usize = core::mem::offset_of!(Kpcr, current_thread);
#[cfg(target_os = "none")]
const TEB: usize = core::mem::offset_of!(Kpcr, teb);
#[cfg(target_os = "none")]
const NUMBER: usize = core::mem::offset_of!(Kpcr, number);

/// Les KPCR, par numéro de processeur.
static PCRS: [Kpcr; MAX_PROCESSORS] = [const { Kpcr::new() }; MAX_PROCESSORS];

/// Les processeurs démarrés : 1 pour le BSP, puis un de plus par AP, dans
/// l'ordre de leurs numéros.
static ACTIVE: AtomicU32 = AtomicU32::new(0);

impl Kpcr {
    const fn new() -> Self {
        Self {
            self_ptr: AtomicPtr::new(ptr::null_mut()),
            prcb: AtomicPtr::new(ptr::null_mut()),
            number: AtomicU32::new(0),
            dispatch_pending: AtomicBool::new(false),
            apc_pending: AtomicBool::new(false),
            teb: AtomicU32::new(0),
            apic_id: AtomicU32::new(0),
            clock_interrupts: AtomicU64::new(0),
            directory: AtomicU64::new(0),
            ipi_requests: AtomicU32::new(0),
            current_thread: AtomicPtr::new(ptr::null_mut()),
            in_page_fault: AtomicBool::new(false),
            last_interrupt_time: AtomicU64::new(0),
        }
    }

    /// Numéro du processeur.
    pub fn number(&self) -> u32 {
        self.number.load(Ordering::Relaxed)
    }

    /// L'identifiant de l'APIC local du processeur.
    ///
    /// # IRQL
    /// Tout niveau.
    pub fn apic_id(&self) -> u32 {
        self.apic_id.load(Ordering::Relaxed)
    }

    /// Les interruptions d'horloge que ce processeur a reçues.
    ///
    /// # IRQL
    /// Tout niveau.
    pub fn clock_interrupts(&self) -> u64 {
        self.clock_interrupts.load(Ordering::Relaxed)
    }

    /// Compte une interruption d'horloge de ce processeur.
    ///
    /// # IRQL
    /// CLOCK_LEVEL (l'ISR de l'horloge).
    pub(crate) fn count_clock_interrupt(&self) {
        self.clock_interrupts.fetch_add(1, Ordering::Relaxed);
    }

    /// La base du répertoire de pages où ce processeur s'exécute.
    ///
    /// # IRQL
    /// Tout niveau.
    pub fn directory(&self) -> u64 {
        self.directory.load(Ordering::SeqCst)
    }

    /// Enregistre la base du répertoire que ce processeur va charger, avant
    /// de le charger (`tlb::load_directory`) : une barrière complète.
    ///
    /// # IRQL
    /// Tout niveau.
    pub(crate) fn set_directory(&self, directory: u64) {
        self.directory.swap(directory, Ordering::SeqCst);
    }

    /// Le KPRCB que Ke a enregistré, ou nul.
    pub fn prcb(&self) -> *mut c_void {
        self.prcb.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Enregistre le KPRCB de Ke pour ce processeur.
    ///
    /// # IRQL
    /// Tout niveau ; une fois, à l'initialisation de Ke.
    pub fn set_prcb(&self, prcb: *mut c_void) {
        self.prcb.store(prcb, core::sync::atomic::Ordering::Release);
    }

    /// Le TEB du thread courant ; 0 pour un thread noyau.
    ///
    /// # IRQL
    /// Tout niveau.
    pub fn teb(&self) -> u32 {
        self.teb.load(Ordering::Relaxed)
    }

    /// Enregistre le TEB du thread qui va s'exécuter sur ce processeur.
    ///
    /// # IRQL
    /// DISPATCH_LEVEL (la commutation).
    pub fn set_teb(&self, teb: u32) {
        self.teb.store(teb, Ordering::Relaxed);
    }

    /// Le thread de Ke qui s'exécute sur ce processeur, ou nul.
    ///
    /// # IRQL
    /// Tout niveau.
    pub fn thread(&self) -> *mut c_void {
        self.current_thread.load(Ordering::Relaxed)
    }

    /// Enregistre le thread de Ke qui va s'exécuter sur ce processeur.
    ///
    /// # IRQL
    /// DISPATCH_LEVEL (la commutation), ou l'initialisation du processeur.
    pub fn set_thread(&self, thread: *mut c_void) {
        self.current_thread.store(thread, Ordering::Relaxed);
    }
}

/// Le thread de Ke qui s'exécute sur ce processeur ([`Kpcr::set_thread`]),
/// lu en une instruction : un thread qui change de processeur ne lit jamais
/// celui d'un autre, ce que `current().thread()`, deux lectures, ne garantit
/// pas sous DISPATCH_LEVEL. Sur l'hôte (tests), celui du KPCR 0.
///
/// # IRQL
/// Tout niveau.
#[inline]
pub fn current_thread() -> *mut c_void {
    #[cfg(target_os = "none")]
    {
        let thread: *mut c_void;
        // SAFETY: en mode noyau, la base de GS est le KPCR de ce processeur ;
        // le champ est un pointeur aligné, lu d'un coup.
        unsafe {
            core::arch::asm!(
                "mov {}, gs:[{off}]", out(reg) thread, off = const CURRENT_THREAD,
                options(nostack, preserves_flags, readonly)
            );
        }
        thread
    }
    #[cfg(not(target_os = "none"))]
    {
        PCRS[0].thread()
    }
}

/// Le TEB du thread courant ([`Kpcr::teb`]), lu en une instruction, comme
/// [`current_thread`].
///
/// # IRQL
/// Tout niveau.
#[inline]
pub fn current_teb() -> u32 {
    #[cfg(target_os = "none")]
    {
        let teb: u32;
        // SAFETY: comme dans `current_thread`.
        unsafe {
            core::arch::asm!(
                "mov {:e}, gs:[{off}]", out(reg) teb, off = const TEB,
                options(nostack, preserves_flags, readonly)
            );
        }
        teb
    }
    #[cfg(not(target_os = "none"))]
    {
        PCRS[0].teb()
    }
}

/// Le numéro du processeur courant, lu en une instruction : celui où
/// s'exécutait le thread à cet instant, qui peut en changer ensuite sous
/// DISPATCH_LEVEL.
///
/// # IRQL
/// Tout niveau.
#[inline]
pub fn current_number() -> u32 {
    #[cfg(target_os = "none")]
    {
        let number: u32;
        // SAFETY: comme dans `current_thread`.
        unsafe {
            core::arch::asm!(
                "mov {:e}, gs:[{off}]", out(reg) number, off = const NUMBER,
                options(nostack, preserves_flags, readonly)
            );
        }
        number
    }
    #[cfg(not(target_os = "none"))]
    {
        0
    }
}

/// Fait pointer GS sur le KPCR du processeur de démarrage, le numéro 0.
/// IA32_KERNEL_GS_BASE tient la base de GS du mode utilisateur, nulle jusqu'au
/// premier SWAPGS.
///
/// # Safety
/// Une fois, au début de `hal::init` (après le port série, qui n'utilise pas
/// l'IRQL, pour qu'un échec s'affiche), avant le premier accès au KPCR.
///
/// # IRQL
/// HIGH_LEVEL (démarrage, interruptions masquées).
pub unsafe fn init_bsp() {
    // SAFETY: une fois, sur le BSP (contrat).
    unsafe { init_processor(0) };
    announce(0);
}

/// Fait pointer GS sur le KPCR du processeur `number`, qui s'exécute : le
/// processeur de démarrage (0), puis chaque AP que `hal::smp` démarre, dans
/// l'ordre.
///
/// # Safety
/// Une fois par numéro, sur le processeur qu'il désigne, `number` étant le
/// nombre de processeurs déjà démarrés (aucun KPCR n'est sauté ni partagé),
/// avant le premier accès de ce processeur à son KPCR.
///
/// # IRQL
/// HIGH_LEVEL (démarrage du processeur, interruptions masquées).
pub(crate) unsafe fn init_processor(number: u32) {
    let pcr = &PCRS[number as usize];
    pcr.number.store(number, Ordering::Relaxed);
    pcr.self_ptr.store(ptr::from_ref(pcr).cast_mut(), Ordering::Release);
    #[cfg(target_os = "none")]
    // SAFETY: les deux MSR existent en mode long ; le KPCR est un static, son
    // adresse canonique et valide pour toujours.
    unsafe {
        crate::msr::wrmsr(crate::msr::IA32_GS_BASE, ptr::from_ref(pcr) as u64);
        crate::msr::wrmsr(crate::msr::IA32_KERNEL_GS_BASE, 0);
    }
    if cfg!(target_os = "none") {
        assert!(ptr::eq(current(), pcr), "GS does not reach the KPCR of processor {number}");
    }
}

/// Compte le processeur `number` parmi les processeurs démarrés : il est
/// prêt ([`active_count`], [`processor`]).
///
/// # Panics
/// Si les processeurs ne s'annoncent pas dans l'ordre de leurs numéros.
///
/// # IRQL
/// Tout niveau ; à la fin du démarrage du processeur.
pub(crate) fn announce(number: u32) {
    assert_eq!(ACTIVE.fetch_add(1, Ordering::AcqRel), number, "processors start in order");
}

/// Retire le processeur `number` des processeurs démarrés, dont il est le
/// dernier (`smp::retire`).
///
/// # Panics
/// S'il n'est pas le dernier, ou s'il est celui de démarrage.
///
/// # IRQL
/// DISPATCH_LEVEL, sous le verrou des TLB shootdowns (`tlb::exclusive`).
#[cfg_attr(not(target_os = "none"), expect(dead_code, reason = "processors start, and leave, on the target only"))]
pub(crate) fn withdraw(number: u32) {
    assert_ne!(number, 0, "the boot processor stays");
    let left = ACTIVE.compare_exchange(number + 1, number, Ordering::AcqRel, Ordering::Acquire);
    assert!(left.is_ok(), "processor {number} is not the last one started");
}

/// Enregistre l'identifiant de l'APIC local du processeur courant.
///
/// # IRQL
/// Tout niveau ; au démarrage du processeur.
pub(crate) fn set_current_apic_id(apic_id: u32) {
    current().apic_id.store(apic_id, Ordering::Relaxed);
}

/// Le nombre de processeurs démarrés (KeNumberProcessors) : leurs numéros
/// vont de 0 à ce nombre exclu.
///
/// # IRQL
/// Tout niveau.
pub fn active_count() -> u32 {
    ACTIVE.load(Ordering::Acquire)
}

/// KeActiveProcessors : un bit par processeur démarré, au moins celui du
/// processeur de démarrage (les tests de l'hôte n'en démarrent aucun).
///
/// # IRQL
/// Tout niveau.
pub fn active_mask() -> u32 {
    match active_count() {
        0 | 1 => 1,
        n if n >= 32 => u32::MAX,
        n => (1 << n) - 1,
    }
}

/// Le KPCR du processeur `number`, s'il a démarré.
///
/// # IRQL
/// Tout niveau.
pub fn processor(number: u32) -> Option<&'static Kpcr> {
    (number < active_count()).then(|| &PCRS[number as usize])
}

/// Le KPCR du processeur démarré dont l'APIC local a cet identifiant : celui du
/// processeur courant là où GS n'est pas sûr (un NMI, `nmi`).
///
/// # IRQL
/// Tout niveau.
pub(crate) fn by_apic_id(apic_id: u32) -> Option<&'static Kpcr> {
    PCRS[..active_count() as usize].iter().find(|pcr| pcr.apic_id() == apic_id)
}

/// Le KPCR du processeur courant, par `gs:[0]`. Sur l'hôte (tests), celui du
/// processeur de démarrage.
///
/// # IRQL
/// Tout niveau.
#[inline]
pub fn current() -> &'static Kpcr {
    #[cfg(target_os = "none")]
    {
        let pcr: *const Kpcr;
        // SAFETY: en mode noyau, la base de GS est le KPCR de ce CPU
        // (`init_processor`), dont le premier champ est sa propre adresse.
        // Pas `pure` : un thread peut changer de CPU entre deux lectures.
        unsafe {
            core::arch::asm!("mov {}, gs:[0]", out(reg) pcr, options(nostack, preserves_flags, readonly));
            &*pcr
        }
    }
    #[cfg(not(target_os = "none"))]
    {
        &PCRS[0]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_boot_processor_kpcr_points_to_itself() {
        // SAFETY: on the host, GS is untouched; only this test starts the
        // boot processor.
        unsafe { init_bsp() };
        let pcr = current();
        assert!(ptr::eq(pcr.self_ptr.load(Ordering::Acquire), pcr));
        assert_eq!(pcr.number(), 0);
        assert!(processor(0).is_some_and(|first| ptr::eq(first, pcr)));
        assert!(processor(MAX_PROCESSORS as u32).is_none());
    }
}
