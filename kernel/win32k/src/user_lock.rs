//! Le verrou global de USER (ADR-031), comme UserEnterExclusive et UserLeave
//! de ReactOS : un seul thread à la fois dans win32k, sur tous les
//! processeurs.
//!
//! Il est pris ([`enter`]) :
//! - par `sys::dispatch` (ntoskrnl) pour chaque service de la table de
//!   win32k, de la conversion du thread à la fin du handler ;
//! - par les rappels de fin de thread et de processus ([`crate::destroy`]) ;
//! - par le thread d'entrée brute (`ntoskrnl::input`) ;
//! - par le vidage des appels GDI en lot qui suit un rappel
//!   ([`crate::init`]).
//!
//! Il est rendu le temps d'un rappel en mode utilisateur
//! ([`crate::callback`], [`crate::hook`]) et des deux attentes de win32k
//! (la file d'un thread, `queue::wait` ; la réponse à un message envoyé,
//! `sent`) : [`leave_for`]. Un thread dont la fin est demandée le reprend en
//! sortant du rappel ou de l'attente, puis le rend avec son service : il ne
//! se termine jamais en le tenant (ADR-034).
//!
//! C'est un [`KGuardedMutex`] : son détenteur est en région gardée, aucun
//! APC noyau ne le prend ni ne le suspend. Le verrou retient son
//! propriétaire (le TID de Ke) : le prendre deux fois dans un thread, ou le
//! rendre sans le tenir, est un invariant violé (écran STOP).
//!
//! Les entrées qui ne le prennent pas ne tiennent qu'un verrou tournant à la
//! fois : les atomes globaux (NtAddAtom…), la procédure *parse* des stations,
//! le `Drop` des objets de win32k à leur dernière référence.
//!
//! Sans thread de Ke (avant `ke::init`, tests hôte), il n'y a qu'un fil
//! d'exécution : le verrou ne fait rien, comme un [`KGuardedMutex`] qui y
//! tourne sur place.

use core::marker::PhantomData;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use hal::sync::{KSpinLock, Once};
use ke::{KGuardedMutex, KGuardedMutexGuard};

/// Le verrou ; créé par [`init`], ou au premier [`enter`].
static LOCK: Once<KGuardedMutex<()>> = Once::new();

/// Le TID de Ke du détenteur, plus un ; 0 : libre.
static OWNER: AtomicUsize = AtomicUsize::new(0);

/// Quand il l'a pris (`hal::timer::interrupt_time`).
static SINCE: AtomicU64 = AtomicU64::new(0);

/// La garde du détenteur, gardée entre [`enter`] et sa sortie de portée :
/// mise et reprise par le même thread.
static HELD: KSpinLock<Option<KGuardedMutexGuard<'static, ()>>> = KSpinLock::new(None);

fn mutex() -> &'static KGuardedMutex<()> {
    LOCK.call_once(|| KGuardedMutex::new(()))
}

/// Crée le verrou.
///
/// # IRQL
/// PASSIVE_LEVEL, au démarrage.
pub fn init() {
    let _ = mutex();
}

/// Le verrou tenu par le thread courant, jusqu'à sa sortie de portée (ou
/// sans effet hors d'un thread de Ke).
#[must_use = "the USER lock is given back when this is dropped"]
pub struct UserLock {
    held: bool,
    /// Rendu par le thread qui l'a pris.
    _thread: PhantomData<*const ()>,
}

impl Drop for UserLock {
    fn drop(&mut self) {
        if let (true, Some(tid)) = (self.held, ke::sched::try_current_tid()) {
            release(tid);
        }
    }
}

/// UserEnterExclusive : prend le verrou, en attendant qu'un autre thread le
/// rende.
///
/// # Panics
/// Si le thread courant le tient déjà.
///
/// # IRQL
/// PASSIVE_LEVEL. Peut attendre.
pub fn enter() -> UserLock {
    let held = match ke::sched::try_current_tid() {
        Some(tid) => {
            acquire(tid);
            true
        }
        None => false,
    };
    UserLock { held, _thread: PhantomData }
}

/// UserLeave le temps de `f`, puis UserEnterExclusive : un rappel en mode
/// utilisateur ou une attente.
///
/// # Panics
/// Si le thread courant ne le tient pas.
///
/// # IRQL
/// PASSIVE_LEVEL, le verrou tenu. Peut attendre.
pub fn leave_for<R>(f: impl FnOnce() -> R) -> R {
    let Some(tid) = ke::sched::try_current_tid() else {
        return f();
    };
    release(tid);
    let result = f();
    acquire(tid);
    result
}

/// Le thread courant tient le verrou (toujours vrai hors d'un thread de Ke).
///
/// # IRQL
/// Tout niveau.
pub fn held() -> bool {
    ke::sched::try_current_tid().is_none_or(|tid| OWNER.load(Ordering::Acquire) == tid + 1)
}

/// Le TID de Ke du détenteur et l'heure (`hal::timer::interrupt_time`) où il a pris
/// le verrou, pour qui surveille le système sans attendre le verrou : les deux
/// peuvent ne pas aller ensemble quand il change de mains.
///
/// # IRQL
/// Tout niveau.
pub fn holder() -> Option<(usize, u64)> {
    let since = SINCE.load(Ordering::Acquire);
    Some((OWNER.load(Ordering::Acquire).checked_sub(1)?, since))
}

fn acquire(tid: usize) {
    assert_ne!(OWNER.load(Ordering::Acquire), tid + 1, "the USER lock taken twice by thread {tid}");
    let guard = mutex().lock();
    let previous = HELD.lock().replace(guard);
    assert!(previous.is_none(), "the USER lock held by two threads");
    SINCE.store(hal::timer::interrupt_time(), Ordering::Release);
    OWNER.store(tid + 1, Ordering::Release);
}

fn release(tid: usize) {
    assert_eq!(
        OWNER.load(Ordering::Acquire),
        tid + 1,
        "the USER lock given back by thread {tid}, which does not hold it"
    );
    OWNER.store(0, Ordering::Release);
    // Taken out under the spin lock, dropped at the caller's IRQL: the
    // guard sets the gate's event and leaves the guarded region.
    let guard = HELD.lock().take();
    assert!(guard.is_some(), "the USER lock held without its guard");
    drop(guard);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_a_ke_thread_the_lock_does_nothing() {
        let lock = enter();
        assert!(held());
        let inner = enter();
        assert_eq!(leave_for(|| 7), 7);
        drop(inner);
        drop(lock);
        assert_eq!(OWNER.load(Ordering::Acquire), 0);
    }
}
