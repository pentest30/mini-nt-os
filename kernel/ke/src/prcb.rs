//! KPRCB (ADR-015) : l'état de Ke propre à chaque processeur. Le KPCR de la HAL
//! (`hal::pcr`, atteint par GS) pointe dessus.
//!
//! Il porte sa file de DPC et ce que l'horloge et les autres processeurs
//! transmettent à son interruption DISPATCH. Le thread courant est dans le
//! KPCR (`hal::pcr::current_thread`, lu en une instruction) ; les files
//! prêtes, la table des threads et la roue de timers sont communes aux
//! processeurs (ADR-029).
//!
//! Un KPRCB statique par processeur, comme les KPCR.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32};

use hal::sync::IrqLock;

use crate::dpc::DpcQueue;

/// État de Ke propre à un processeur.
pub struct KPrcb {
    /// File de DPC de ce processeur. Les ISR y insèrent : elle se prend
    /// interruptions masquées.
    pub(crate) dpc_queue: IrqLock<DpcQueue>,
    /// Ticks d'horloge pas encore imputés au quantum du thread courant.
    pub(crate) clock_ticks: AtomicU32,
    /// Une commutation est à examiner à la prochaine interruption DISPATCH (fin
    /// de quantum, ou préemption).
    pub(crate) reschedule: AtomicBool,
}

impl KPrcb {
    const fn new() -> Self {
        Self {
            dpc_queue: IrqLock::new(DpcQueue::new()),
            clock_ticks: AtomicU32::new(0),
            reschedule: AtomicBool::new(false),
        }
    }
}

/// Les KPRCB, par numéro de processeur.
static PRCBS: [KPrcb; hal::pcr::MAX_PROCESSORS] = [const { KPrcb::new() }; hal::pcr::MAX_PROCESSORS];

/// Le KPRCB du processeur de démarrage, le seul des tests sur l'hôte.
#[cfg(not(target_os = "none"))]
const BSP_PRCB: &KPrcb = &PRCBS[0];

/// Enregistre le KPRCB du processeur de démarrage dans son KPCR.
///
/// # IRQL
/// Une fois, au début de `ke::init`.
pub(crate) fn init_bsp() {
    init_processor(0);
}

/// Enregistre le KPRCB du processeur courant, de numéro `number`, dans son
/// KPCR.
///
/// # IRQL
/// Une fois par processeur, à son entrée dans Ke.
pub(crate) fn init_processor(number: u32) {
    let prcb = &PRCBS[number as usize];
    hal::pcr::current().set_prcb(ptr::from_ref(prcb).cast_mut().cast::<c_void>());
    assert!(ptr::eq(current(), prcb), "the KPCR does not reach processor {number}'s KPRCB");
}

/// Le KPRCB du processeur `number`.
///
/// # IRQL
/// Tout niveau.
pub(crate) fn of(number: usize) -> &'static KPrcb {
    &PRCBS[number]
}

/// Le KPRCB du processeur courant, ou `None` avant `ke::init` : pour l'écran
/// d'erreur fatale, qui ne doit pas échouer à son tour.
///
/// # IRQL
/// Tout niveau.
pub(crate) fn try_current() -> Option<&'static KPrcb> {
    #[cfg(target_os = "none")]
    {
        let prcb = hal::pcr::current().prcb().cast::<KPrcb>();
        // SAFETY: non nul, c'est un KPRCB statique enregistré par
        // `init_processor`.
        (!prcb.is_null()).then(|| unsafe { &*prcb })
    }
    #[cfg(not(target_os = "none"))]
    {
        Some(BSP_PRCB)
    }
}

/// Le KPRCB du processeur courant, par son KPCR. Sur l'hôte (tests), celui du
/// processeur de démarrage.
///
/// # IRQL
/// Tout niveau, après `ke::init`.
#[inline]
pub(crate) fn current() -> &'static KPrcb {
    #[cfg(target_os = "none")]
    {
        let prcb = hal::pcr::current().prcb().cast::<KPrcb>();
        assert!(!prcb.is_null(), "Ke used before ke::init");
        // SAFETY: non nul, c'est un KPRCB statique enregistré par
        // `init_processor`.
        unsafe { &*prcb }
    }
    #[cfg(not(target_os = "none"))]
    {
        BSP_PRCB
    }
}
