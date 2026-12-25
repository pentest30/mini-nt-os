//! Les vérifications de l'horloge au démarrage (ADR-028), sur le processeur de
//! démarrage seul (`smoke`), puis sur tous (`smp`) : au repos, elle
//! n'interrompt guère plus qu'aux ticks de 10 ms ; une attente d'une
//! milliseconde ne finit jamais trop tôt, ni au tick suivant.
//!
//! Un hôte chargé, ou un hyperviseur lent, livre les interruptions en retard :
//! c'est un écart que le journal signale, jamais un arrêt du système. Une
//! attente trop courte, elle, est un défaut du noyau.

use alloc::boxed::Box;
use alloc::vec::Vec;

use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, KTimer, ObjectType, ProcessorMode};
use ke::sched::KePlatform;
use ke::timer::{ke_cancel_timer, ke_initialize_timer, ke_set_timer};

/// Une milliseconde, en unités de 100 ns.
const MS: i64 = 10_000;

/// Le temps mesuré au repos, en millisecondes.
const REST_MS: i64 = 300;

/// Les attentes d'une milliseconde mesurées.
const WAITS: usize = 21;

/// La plus longue médiane acceptée, en microsecondes : une attente d'une
/// milliseconde que l'horloge ne verrait qu'à son prochain tick en durerait
/// sept mille au moins : elle commence moins de 3 ms après une interruption.
const LONGEST_MEDIAN: u64 = 5_000;

/// Le temps écoulé depuis `start` (`hal::timer::performance_counter`), en
/// microsecondes.
fn microseconds_since(start: u64) -> u64 {
    let (now, frequency) = hal::timer::performance_counter();
    now.saturating_sub(start) * 1_000 / (frequency / 1_000).max(1)
}

/// Le thread courant attend `milliseconds`.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un thread noyau.
fn wait(milliseconds: i64) {
    // SAFETY: on a scheduler thread at PASSIVE_LEVEL, no lock held.
    let status = unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, -milliseconds * MS) };
    assert_eq!(status, abi::ntstatus::STATUS_SUCCESS);
}

/// Compte les interruptions d'horloge de chaque processeur démarré pendant
/// que le thread courant attend [`REST_MS`], rien d'autre à faire : cent par
/// seconde, une par tick, et celle de cette attente. Au-delà de 250 par
/// seconde, le journal le signale : l'horloge interrompt sans rien avoir à
/// faire. À 1 000 par seconde, VirtualBox n'en livrait que 780 pendant un jeu,
/// et son horloge prenait 28 s de retard en 97 s (docs/compat/m8-timers.md).
///
/// Au plus `measures` mesures, jusqu'à la première qui convient : plus d'une
/// quand l'horloge vient de s'arrêter, et que l'hyperviseur l'accélère pour
/// rattraper son retard (`smp::retire_the_clock_processor`).
///
/// # IRQL
/// PASSIVE_LEVEL, dans un thread noyau.
pub fn at_rest(tag: &str, measures: u32) {
    let count = hal::pcr::active_count();
    if !hal::timer::one_shot() {
        log::warn!("[{tag}] clock: periodic, its interrupts at rest not counted");
        return;
    }
    let interrupts =
        || (0..count).map(|number| hal::pcr::processor(number).map_or(0, hal::pcr::Kpcr::clock_interrupts));
    for measure in 1..=measures {
        let before: Vec<u64> = interrupts().collect();
        let (start, _) = hal::timer::performance_counter();
        wait(REST_MS);
        let elapsed_ms = microseconds_since(start) / 1_000;
        let taken = interrupts().zip(&before).map(|(after, before)| after - before);
        let (least, most) = taken.fold((u64::MAX, 0), |(least, most), n| (least.min(n), most.max(n)));
        if most <= elapsed_ms / 4 {
            log::info!(
                "[{tag}] clock at rest: {least} to {most} interrupts in {elapsed_ms} ms on {count} processor(s)"
            );
            return;
        }
        if measure == measures {
            log::error!("[{tag}] clock too busy at rest: {least} to {most} interrupts in {elapsed_ms} ms");
        } else {
            log::info!("[{tag}] clock catching up: {least} to {most} interrupts in {elapsed_ms} ms");
        }
    }
}

/// Mesure [`WAITS`] attentes d'une milliseconde du thread courant : la plus
/// courte et la médiane, en microsecondes. Chacune commence de 0 à 3 ms après
/// la fin de la précédente, donc après une interruption d'horloge : aussitôt
/// après, une échéance calculée depuis cette interruption passerait pour
/// juste.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un thread noyau.
pub fn measure_short_waits() -> (u64, u64) {
    let mut lengths = [0; WAITS];
    for (i, length) in lengths.iter_mut().enumerate() {
        hal::timer::delay_microseconds(i as u64 % 4 * 1_000);
        let (start, _) = hal::timer::performance_counter();
        wait(1);
        *length = microseconds_since(start);
    }
    lengths.sort_unstable();
    (lengths[0], lengths[WAITS / 2])
}

/// Vérifie ce que [`measure_short_waits`] a mesuré sur le processeur
/// `number`.
///
/// - La plus courte : une milliseconde au moins. Une échéance calculée de la
///   dernière interruption d'horloge, jusqu'à 10 ms plus tôt, finirait
///   l'attente aussitôt. Un vingtième de moins est permis : les compteurs de
///   deux processeurs peuvent différer un peu.
/// - La médiane : l'horloge a été réarmée pour l'attente, sinon elle finirait
///   au tick suivant.
///
/// # Panics
/// Si une attente a fini trop tôt.
///
/// # IRQL
/// Tout niveau.
pub fn check_short_waits(tag: &str, number: u32, (shortest, median): (u64, u64)) {
    assert!(shortest >= 950, "a wait of 1 ms on processor {number} was over after {shortest} us");
    if median <= LONGEST_MEDIAN {
        log::info!("[{tag}] waits of 1 ms on processor {number}: {median} us (median), {shortest} us at least");
    } else {
        log::error!("[{tag}] waits of 1 ms too long on processor {number}: {median} us (median), {shortest} at least");
    }
}

/// Appelle `f` pendant qu'un timer périodique d'une milliseconde tourne.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un thread noyau.
pub fn with_periodic_timer<R>(f: impl FnOnce(*mut KTimer) -> R) -> R {
    let mut timer = Box::<KTimer>::new_uninit();
    let raw = timer.as_mut_ptr();
    // SAFETY: fresh memory, at its address until the end of this function; no
    // DPC.
    unsafe {
        ke_initialize_timer(raw, ObjectType::SynchronizationTimer);
        ke_set_timer::<KePlatform>(raw, -MS, 1, core::ptr::null());
    }
    let result = f(raw);
    // SAFETY: initialised above; once cancelled, it is out of the wheel, and
    // no thread waits on it: the box can go.
    unsafe { ke_cancel_timer::<KePlatform>(raw) };
    result
}

/// Mesure les expirations d'un timer périodique d'une milliseconde : c'est le
/// DPC d'expiration qui le réarme, une fois l'horloge déjà armée pour la
/// suite. S'il ne la réarmait pas, le timer n'expirerait qu'à chaque tick.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un thread noyau.
pub fn check_periodic_timer(tag: &str) {
    let mut gaps = [0; WAITS];
    with_periodic_timer(|timer| {
        for gap in &mut gaps {
            let (start, _) = hal::timer::performance_counter();
            // SAFETY: the timer is initialised and stays there; no lock held.
            let status =
                unsafe { ke_wait_for_single_object::<KePlatform>(timer.cast(), ProcessorMode::Kernel, false, None) };
            assert_eq!(status, abi::ntstatus::STATUS_SUCCESS);
            *gap = microseconds_since(start);
        }
    });
    gaps.sort_unstable();
    let median = gaps[WAITS / 2];
    if median <= LONGEST_MEDIAN {
        log::info!("[{tag}] periodic timer of 1 ms: every {median} us (median)");
    } else {
        log::error!("[{tag}] periodic timer of 1 ms too slow: every {median} us (median)");
    }
}
