//! Les vérifications de l'horloge au démarrage (ADR-028), sur le processeur de
//! démarrage seul (`smoke`), puis sur tous (`smp`) : au repos, elle
//! n'interrompt guère plus qu'aux ticks de 10 ms ; une attente d'une
//! milliseconde ne finit jamais trop tôt, ni au tick suivant.
//!
//! Un hôte chargé, ou un hyperviseur lent, livre les interruptions en retard :
//! c'est un écart que le journal signale, jamais un arrêt du système. Une
//! attente trop courte, elle, est un défaut du noyau.

use alloc::vec::Vec;

use ke::dispatcher::{ke_delay_execution_thread, ProcessorMode};
use ke::sched::KePlatform;

/// Une milliseconde, en unités de 100 ns.
const MS: i64 = 10_000;

/// Le temps mesuré au repos, en millisecondes.
const REST_MS: i64 = 300;

/// Les attentes d'une milliseconde mesurées.
const WAITS: usize = 21;

/// La plus longue médiane acceptée, en microsecondes : une attente d'une
/// milliseconde que l'horloge ne verrait qu'à son prochain tick en durerait
/// dix mille, puisqu'elle commence à une interruption.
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
/// # IRQL
/// PASSIVE_LEVEL, dans un thread noyau.
pub fn at_rest(tag: &str) {
    let count = hal::pcr::active_count();
    if !hal::timer::one_shot() {
        log::warn!("[{tag}] clock: periodic, its interrupts at rest not counted");
        return;
    }
    let interrupts =
        || (0..count).map(|number| hal::pcr::processor(number).map_or(0, hal::pcr::Kpcr::clock_interrupts));
    let before: Vec<u64> = interrupts().collect();
    let (start, _) = hal::timer::performance_counter();
    wait(REST_MS);
    let elapsed_ms = microseconds_since(start) / 1_000;
    let taken = interrupts().zip(&before).map(|(after, before)| after - before);
    let (least, most) = taken.fold((u64::MAX, 0), |(least, most), n| (least.min(n), most.max(n)));
    if most <= elapsed_ms / 4 {
        log::info!("[{tag}] clock at rest: {least} to {most} interrupts in {elapsed_ms} ms on {count} processor(s)");
    } else {
        log::error!("[{tag}] clock too busy at rest: {least} to {most} interrupts in {elapsed_ms} ms");
    }
}

/// Mesure [`WAITS`] attentes d'une milliseconde du thread courant : la plus
/// courte et la médiane, en microsecondes.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un thread noyau.
pub fn measure_short_waits() -> (u64, u64) {
    let mut lengths = [0; WAITS];
    for length in &mut lengths {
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
