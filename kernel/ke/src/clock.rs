//! Interruption d'horloge, côté Ke : ce que fait chaque tick une fois l'heure
//! avancée par `hal::timer` (02 §Ke, « Horloges »).

/// Crochet d'horloge (`hal::timer::set_clock_hook`), à chaque interruption (au
/// prochain tick, ou avant pour un timer, ADR-028) : DPC d'expiration si
/// l'heure atteint l'échéance d'un timer ; et, quand l'interruption finit
/// `ticks` ticks de 10 ms (`hal::timer::TICK_INTERVAL_MS`), ces ticks imputés
/// au quantum du thread courant. Comme NT, qui compte le quantum en périodes
/// de KeMaximumIncrement quelle que soit la résolution, le quantum ne
/// raccourcit pas quand des timers font interrompre l'horloge plus souvent. Un
/// tick compte aussi pour le chien de garde ([`crate::watchdog`]).
///
/// # IRQL
/// Dans l'ISR d'horloge, interruptions masquées : ni attente, ni `KSpinLock`.
pub fn ki_clock_interrupt(ticks: u32) {
    crate::timer::ki_check_timers();
    if ticks > 0 {
        crate::watchdog::boot_processor_tick();
        crate::sched::clock_tick(ticks);
    }
}
