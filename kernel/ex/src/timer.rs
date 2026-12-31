//! Les minuteurs qu'on attend (ExTimerObjectType, CreateWaitableTimer) : un
//! KTIMER de Ke dans un objet d'Ob.
//!
//! Un minuteur de notification reste signalé, une fois échu, jusqu'à ce qu'on
//! le règle de nouveau, et libère tous ceux qui l'attendent ; un minuteur de
//! synchronisation libère un seul thread, et l'attente satisfaite le remet à
//! zéro. Le KTIMER est à adresse fixe (la roue de Ke et ses blocs d'attente
//! s'y chaînent) et vit autant que l'objet, qui le désarme avant de le rendre.
//!
//! Il n'a pas de DPC : personne d'autre que la roue ne le touche, sous le
//! verrou dispatcher, et le désarmer suffit pour le libérer. L'APC de
//! NtSetTimer, qui appellerait une routine du thread, n'est pas encore là : il
//! demandera de garder l'objet tant que l'APC est en file, et de l'oublier à
//! la fin du thread (ExTimerRundown).

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::ptr;

use ke::dispatcher::{DispatcherHeader, KTimer, ObjectType as KObjectType};
use ke::sched::KePlatform;
use ke::timer::{ke_cancel_timer, ke_initialize_timer, ke_read_state_timer, ke_set_timer};
use ob::{create_object, AccessMask, GenericMapping, Object, ObjectType};

/// Lire l'état et le temps qui reste (NtQueryTimer).
pub const TIMER_QUERY_STATE: AccessMask = AccessMask(0x0001);
/// Régler et arrêter (NtSetTimer, NtCancelTimer).
pub const TIMER_MODIFY_STATE: AccessMask = AccessMask(0x0002);
/// TIMER_ALL_ACCESS d'XP.
pub const TIMER_ALL_ACCESS: AccessMask =
    AccessMask(AccessMask::STANDARD_RIGHTS_REQUIRED.0 | AccessMask::SYNCHRONIZE.0 | 0x0003);

/// Le type `Timer` (ExTimerObjectType), avec la correspondance générique
/// d'XP.
pub static TIMER_TYPE: ObjectType = ObjectType::new(
    "Timer",
    TIMER_ALL_ACCESS,
    GenericMapping {
        read: AccessMask(AccessMask::STANDARD_RIGHTS_READ.0 | TIMER_QUERY_STATE.0),
        write: AccessMask(AccessMask::STANDARD_RIGHTS_WRITE.0 | TIMER_MODIFY_STATE.0),
        execute: AccessMask(AccessMask::STANDARD_RIGHTS_EXECUTE.0 | AccessMask::SYNCHRONIZE.0),
        all: TIMER_ALL_ACCESS,
    },
);

/// TIMER_TYPE : les deux sortes de minuteurs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum TimerType {
    NotificationTimer = 0,
    SynchronizationTimer = 1,
}

impl TimerType {
    /// La sorte que désigne `value` (TIMER_TYPE) ; `None` pour une autre.
    pub const fn from_u32(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::NotificationTimer),
            1 => Some(Self::SynchronizationTimer),
            _ => None,
        }
    }

    const fn dispatcher_type(self) -> KObjectType {
        match self {
            Self::NotificationTimer => KObjectType::NotificationTimer,
            Self::SynchronizationTimer => KObjectType::SynchronizationTimer,
        }
    }
}

/// Le corps d'un objet minuteur.
pub struct Timer {
    timer: *mut KTimer,
}

// SAFETY: Ke ne touche au KTIMER que sous le verrou dispatcher ; le pointeur
// ne change pas.
unsafe impl Send for Timer {}
// SAFETY: voir `Send`.
unsafe impl Sync for Timer {}

impl Timer {
    /// Un objet minuteur de sorte `kind`, ni armé ni signalé.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn create(kind: TimerType) -> Arc<Object<Self>> {
        let timer = Box::into_raw(Box::<KTimer>::new_uninit()).cast::<KTimer>();
        // SAFETY: mémoire neuve, à adresse fixe ; personne ne l'attend.
        unsafe { ke_initialize_timer(timer, kind.dispatcher_type()) };
        create_object(&TIMER_TYPE, Self { timer })
    }

    /// Le règle pour `due_time` (négatif : un délai ; positif : un interrupt
    /// time, `ke::timer::interrupt_due_time`), puis toutes les `period_ms`
    /// millisecondes si ce n'est pas 0 : il n'est plus signalé, et perd ce
    /// qu'on avait réglé avant. Rend son état d'avant.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn set(&self, due_time: i64, period_ms: i32) -> bool {
        let signaled = self.cancel();
        // SAFETY: initialisé par `create` ; il garde son adresse jusqu'à
        // `drop`, qui le désarme. Sans DPC.
        unsafe { ke_set_timer::<KePlatform>(self.timer, due_time, period_ms, ptr::null()) };
        signaled
    }

    /// L'arrête (KeCancelTimer), son état signalé ou non inchangé, qu'il
    /// rend.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn cancel(&self) -> bool {
        // SAFETY: initialisé par `create`.
        unsafe { ke_cancel_timer::<KePlatform>(self.timer) };
        self.is_signaled()
    }

    /// KeReadStateTimer.
    ///
    /// # IRQL
    /// Tout niveau.
    pub fn is_signaled(&self) -> bool {
        // SAFETY: initialisé par `create`.
        unsafe { ke_read_state_timer(self.timer) }
    }

    /// Le temps qui reste avant son échéance à l'interrupt time `now`, en
    /// 100 ns ; négatif après elle.
    ///
    /// # IRQL
    /// Tout niveau.
    pub fn remaining(&self, now: u64) -> i64 {
        // SAFETY: initialisé par `create`, vivant autant que `self` ; un mot
        // lu d'un bloc, sans le verrou, comme le fait NT.
        let due_time = unsafe { ptr::addr_of!((*self.timer).due_time).read_volatile() };
        due_time.wrapping_sub(now) as i64
    }

    /// Son en-tête, à attendre tant qu'on tient l'objet.
    pub fn dispatcher_object(&self) -> *mut DispatcherHeader {
        // SAFETY: le KTIMER vit autant que `self`.
        unsafe { ptr::addr_of_mut!((*self.timer).header) }
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        // Closed while armed, it leaves the wheel first: nothing reaches it
        // any more once the dispatcher lock is free.
        self.cancel();
        // SAFETY: alloué par `create` ; l'objet meurt, qui l'attendait le
        // tenait, et la roue ne l'a plus.
        drop(unsafe { Box::from_raw(self.timer) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ce que l'hôte peut vérifier : la roue du noyau demande l'horloge de
    /// l'APIC dès qu'un minuteur y entre. Le reste est au scénario
    /// `waitable-timer`.
    #[test]
    fn a_timer_already_due_is_signaled_at_once_and_reset_by_the_next_setting() {
        let timer = Timer::create(TimerType::NotificationTimer);
        assert!(!timer.is_signaled(), "a new timer");
        assert!(!timer.cancel(), "a timer that never ran can be cancelled");
        assert!(!timer.set(0, 0), "it says how it was before");
        assert!(timer.is_signaled(), "no delay: due at once");
        assert!(timer.cancel() && timer.is_signaled(), "cancelling leaves the state");
        assert!(timer.set(0, 0), "signaled before this setting");
    }

    #[test]
    fn the_time_left_goes_below_zero_after_the_due_time() {
        let timer = Timer::create(TimerType::SynchronizationTimer);
        assert_eq!(timer.remaining(0), 0, "never set");
        timer.set(0, 0);
        let due = timer.remaining(0) as u64;
        assert_eq!((timer.remaining(due), timer.remaining(due + 30)), (0, -30));
    }

    #[test]
    fn only_two_kinds_of_timer() {
        assert_eq!(TimerType::from_u32(0), Some(TimerType::NotificationTimer));
        assert_eq!(TimerType::from_u32(1), Some(TimerType::SynchronizationTimer));
        assert_eq!(TimerType::from_u32(2), None);
    }
}
