//! Timers (02 §Ke) : la roue de timers et les objets KTIMER.
//!
//! La roue range chaque timer armé dans l'emplacement de son échéance, à la
//! milliseconde ; une échéance au-delà d'un tour de roue (512 ms) partage son
//! emplacement et attend son tour. L'ISR d'horloge ne lit, sans verrou, que la
//! première échéance de chaque emplacement ([`TimerTable::scan`]) : quand
//! l'heure en atteint une, elle insère le DPC d'expiration. Celui-ci, verrou
//! dispatcher tenu, sort de la roue les timers échus, les signale (ce qui réveille
//! les threads qui les attendent), insère leur DPC et réarme les timers
//! périodiques.
//!
//! L'horloge n'interrompt pas toutes les millisecondes (ADR-028) : la HAL
//! demande à la roue sa première échéance avant le prochain tick de 10 ms
//! ([`TimerTable::next_due`]) et arme l'horloge pour elle. Un timer inséré avec
//! une échéance plus proche la fait réarmer (`hal::timer::timer_due`), de tout
//! processeur, et le DPC d'expiration aussi, pour ceux qu'il réarme et ceux que
//! l'emplacement d'un timer échu cachait à l'ISR.
//!
//! Le temps est l'interrupt time, en 100 ns depuis le démarrage : celui de la
//! dernière interruption (`hal::timer::interrupt_time`, jusqu'à 10 ms plus tôt)
//! pour ce qui est échu, l'heure exacte (`hal::timer::precise_time`) pour
//! calculer une échéance. Les échéances suivent le format NT, mais dans ce
//! temps : négatives, relatives ; positives, un interrupt time ([`deadline`]).
//! Un programme donne, lui, une heure système : le service la convertit en
//! lisant son délai ([`interrupt_due_time`]).

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{fence, AtomicU64, Ordering};

use hal::sync::Once;

use crate::dispatcher::{ki_timer_expired, DispatcherHeader, KTimer, ListEntry, ObjectType, Platform, DISPATCHER_LOCK};
use crate::dpc::{ke_insert_queue_dpc, KDpc};

/// Durée d'un emplacement : 1 ms, la résolution des timers (ADR-028).
const SLOT_TIME: u64 = 10_000;

/// La première échéance d'un emplacement vide.
const EMPTY: u64 = u64::MAX;

/// Nombre d'emplacements de la roue : un tour dure 512 ms.
pub const TIMER_TABLE_SIZE: usize = 512;

const SLOTS: u64 = TIMER_TABLE_SIZE as u64;

/// Échéance en interrupt time d'un `due_time` au format NT. Négatif : relatif
/// à `interrupt_now`. Positif : une heure absolue, ramenée par `system_now`,
/// l'heure de la même horloge au même instant (celle de Ke est l'interrupt
/// time, [`ki_insert_timer`]). Une échéance passée vaut `interrupt_now`.
pub fn deadline(due_time: i64, interrupt_now: u64, system_now: u64) -> u64 {
    if due_time < 0 {
        interrupt_now.saturating_add(due_time.unsigned_abs())
    } else {
        interrupt_now.saturating_add((due_time as u64).saturating_sub(system_now))
    }
}

/// Le délai qu'un programme donne à un service (format NT), dans le temps de
/// Ke. Une heure système (positive, en 100 ns depuis 1601) devient l'interrupt
/// time du même instant ; `boot_time` est l'heure système à l'interrupt time 0
/// (`hal::rtc::boot_time`). Une heure d'avant le démarrage devient 1, déjà
/// passé : 0, un délai nul, céderait le processeur (Sleep(0)). Un délai relatif
/// ou nul ne change pas.
///
/// À faire une seule fois, à l'entrée du service : Ke relance une attente avec
/// l'échéance qu'il a déjà.
///
/// # IRQL
/// Tout niveau.
pub fn interrupt_due_time(due_time: i64, boot_time: u64) -> i64 {
    if due_time <= 0 {
        return due_time;
    }
    due_time.saturating_sub_unsigned(boot_time).max(1)
}

/// Roue de timers. Les listes sont protégées par le verrou dispatcher ; la
/// première échéance de chaque emplacement est lue sans verrou par l'ISR
/// d'horloge.
pub struct TimerTable {
    /// Timers armés, par emplacement. Listes circulaires : initialisées au
    /// premier usage, à leur adresse définitive.
    lists: UnsafeCell<[ListEntry; TIMER_TABLE_SIZE]>,
    lists_ready: UnsafeCell<bool>,
    /// Emplacements (en ms d'interrupt time) entièrement écoulés et déjà
    /// expirés : ceux qui précèdent celui-ci (verrou dispatcher).
    expired_before: UnsafeCell<u64>,
    /// La première échéance de la liste `i`, [`EMPTY`] si elle est vide. Écrite
    /// verrou tenu.
    earliest: [AtomicU64; TIMER_TABLE_SIZE],
    /// Emplacements entièrement écoulés et déjà examinés par [`scan`](Self::scan).
    scanned_before: AtomicU64,
}

// SAFETY: les champs `UnsafeCell` ne sont touchés que verrou dispatcher tenu
// (contrat des méthodes `unsafe`) ; les autres sont atomiques.
unsafe impl Sync for TimerTable {}

impl Default for TimerTable {
    fn default() -> Self {
        Self::new()
    }
}

impl TimerTable {
    pub const fn new() -> Self {
        Self {
            lists: UnsafeCell::new([const { ListEntry::new() }; TIMER_TABLE_SIZE]),
            lists_ready: UnsafeCell::new(false),
            expired_before: UnsafeCell::new(0),
            earliest: [const { AtomicU64::new(EMPTY) }; TIMER_TABLE_SIZE],
            scanned_before: AtomicU64::new(0),
        }
    }

    /// Arme `timer` pour `deadline` (interrupt time), son échéance dans tous les
    /// cas. `false`, sans l'insérer, si
    /// `clock` l'a déjà atteinte, y compris juste après l'insertion : une ISR
    /// d'horloge survenue entre-temps a pu examiner l'emplacement avant qu'il soit
    /// marqué.
    ///
    /// # Safety
    /// Verrou dispatcher tenu ; `timer` est initialisé, hors de la roue, et garde
    /// son adresse tant qu'il y est.
    pub unsafe fn insert(&self, timer: *mut KTimer, deadline: u64, clock: impl Fn() -> u64) -> bool {
        // Même s'il est déjà échu : NtQueryTimer dit depuis quand.
        // SAFETY: verrou tenu ; `timer` est valide, hors de la roue.
        unsafe { (*timer).due_time = deadline };
        if deadline <= clock() {
            return false;
        }
        let slot = slot_of(deadline / SLOT_TIME);
        // SAFETY: verrou tenu ; `timer` est valide et hors de toute liste.
        unsafe {
            ListEntry::insert_tail(self.list(slot), ptr::addr_of_mut!((*timer).timer_list_entry));
            (*timer).header.inserted = 1;
        }
        // Seul le détenteur du verrou écrit : ni échange, ni minimum atomique.
        if deadline < self.earliest[slot].load(Ordering::Relaxed) {
            self.earliest[slot].store(deadline, Ordering::Relaxed);
        }
        // L'ISR d'horloge, sur le processeur de démarrage, lit cette échéance :
        // elle est écrite avant la relecture de l'heure, que l'ISR avance (une
        // barrière complète : l'ISR est peut-être sur un autre processeur).
        fence(Ordering::SeqCst);
        if deadline <= clock() {
            // SAFETY: inséré juste au-dessus, verrou tenu.
            unsafe { self.remove(timer) };
            return false;
        }
        true
    }

    /// Désarme `timer` ; `true` s'il était dans la roue.
    ///
    /// # Safety
    /// Verrou dispatcher tenu ; `timer` est initialisé.
    pub unsafe fn remove(&self, timer: *mut KTimer) -> bool {
        // SAFETY: verrou tenu ; inséré, `timer` est chaîné dans la liste de son
        // échéance.
        unsafe {
            if (*timer).header.inserted == 0 {
                return false;
            }
            (*timer).header.inserted = 0;
            ListEntry::remove(ptr::addr_of_mut!((*timer).timer_list_entry));
            let slot = slot_of((*timer).due_time / SLOT_TIME);
            if (*timer).due_time <= self.earliest[slot].load(Ordering::Relaxed) {
                self.update_earliest(slot);
            }
        }
        true
    }

    /// Pour l'ISR d'horloge : `true` si un emplacement atteint par l'heure `now`
    /// depuis l'appel précédent contient un timer échu.
    ///
    /// # IRQL
    /// Tout niveau, sans verrou ; un seul appelant (l'ISR d'horloge).
    pub fn scan(&self, now: u64) -> bool {
        // Après l'heure, que l'appelant vient d'avancer : voir `insert`.
        fence(Ordering::SeqCst);
        let first = self.scanned_before.load(Ordering::Relaxed);
        self.scanned_before.store(first.max((now + 1) / SLOT_TIME), Ordering::Relaxed);
        reached(first, now).any(|t| self.earliest[slot_of(t)].load(Ordering::Relaxed) <= now)
    }

    /// La première échéance entre `after` et `before`, exclus : celle pour
    /// laquelle armer l'horloge. `after` est l'heure du dernier
    /// [`scan`](Self::scan) : les timers échus avant sont au DPC d'expiration.
    /// L'un d'eux cache les suivants de son emplacement jusqu'à ce DPC, qui
    /// redemande ensuite.
    ///
    /// L'intervalle est plus court qu'un tour de roue : seuls ses
    /// emplacements sont lus (onze pour 10 ms).
    ///
    /// # IRQL
    /// Tout niveau, sans verrou.
    pub fn next_due(&self, after: u64, before: u64) -> Option<u64> {
        debug_assert!(before.saturating_sub(after) < (SLOTS - 1) * SLOT_TIME, "more than one turn of the wheel");
        // Dans l'ordre du temps : la première trouvée est la plus proche ; une
        // échéance d'un tour suivant dépasse `before`.
        (after / SLOT_TIME..=before / SLOT_TIME)
            .map(|t| self.earliest[slot_of(t)].load(Ordering::Relaxed))
            .find(|&due| after < due && due < before)
    }

    /// Sort de la roue les timers échus à `now` (échéance `<= now`) et appelle
    /// `fire` pour chacun, dans l'ordre des emplacements. `fire` peut réarmer le
    /// timer qu'il reçoit, et seulement lui.
    ///
    /// # Safety
    /// Verrou dispatcher tenu.
    pub unsafe fn expire(&self, now: u64, mut fire: impl FnMut(*mut KTimer)) {
        // SAFETY (toute la fonction) : verrou tenu ; les listes ne contiennent que
        // des timers valides (contrat de `insert`).
        unsafe {
            let first = *self.expired_before.get();
            *self.expired_before.get() = first.max((now + 1) / SLOT_TIME);
            if !*self.lists_ready.get() {
                return;
            }
            let mut due = ListEntry::new();
            let due = ptr::addr_of_mut!(due);
            ListEntry::init(due);
            for t in reached(first, now) {
                let slot = slot_of(t);
                let head = self.list(slot);
                let mut entry = (*head).flink;
                while entry != head {
                    let next = (*entry).flink;
                    let timer = timer_of(entry);
                    if (*timer).due_time <= now {
                        (*timer).header.inserted = 0;
                        ListEntry::remove(entry);
                        ListEntry::insert_tail(due, entry);
                    }
                    entry = next;
                }
                self.update_earliest(slot);
            }
            while !ListEntry::is_empty(due) {
                let entry = (*due).flink;
                ListEntry::remove(entry);
                fire(timer_of(entry));
            }
        }
    }

    /// `true` si aucun timer n'est armé.
    pub fn is_empty(&self) -> bool {
        self.earliest.iter().all(|due| due.load(Ordering::Relaxed) == EMPTY)
    }

    /// Tête de la liste `slot`.
    ///
    /// # Safety
    /// Verrou dispatcher tenu.
    unsafe fn list(&self, slot: usize) -> *mut ListEntry {
        // SAFETY: verrou tenu ; la table garde son adresse (statique, ou fuie par
        // les tests) : les têtes initialisées ici ne bougent plus.
        unsafe {
            let lists = self.lists.get().cast::<ListEntry>();
            if !*self.lists_ready.get() {
                for i in 0..TIMER_TABLE_SIZE {
                    ListEntry::init(lists.add(i));
                }
                *self.lists_ready.get() = true;
            }
            lists.add(slot)
        }
    }

    /// Relit la première échéance de `slot` dans sa liste.
    ///
    /// # Safety
    /// Verrou dispatcher tenu.
    unsafe fn update_earliest(&self, slot: usize) {
        let mut earliest = EMPTY;
        // SAFETY: verrou tenu ; la liste ne contient que des timers valides
        // (contrat de `insert`).
        unsafe {
            let head = self.list(slot);
            let mut entry = (*head).flink;
            while entry != head {
                earliest = earliest.min((*timer_of(entry)).due_time);
                entry = (*entry).flink;
            }
        }
        self.earliest[slot].store(earliest, Ordering::Relaxed);
    }
}

/// Emplacements à examiner à l'heure `now` quand ceux d'avant `first` l'ont été :
/// jusqu'à celui qui contient `now`, au plus un tour de roue.
fn reached(first: u64, now: u64) -> core::ops::RangeInclusive<u64> {
    let last = now / SLOT_TIME;
    first.max((last + 1).saturating_sub(SLOTS))..=last
}

fn slot_of(t: u64) -> usize {
    (t % SLOTS) as usize
}

/// CONTAINING_RECORD d'un `KTimer` par son `timer_list_entry`.
///
/// # Safety
/// `entry` est le `timer_list_entry` d'un `KTimer` valide.
unsafe fn timer_of(entry: *mut ListEntry) -> *mut KTimer {
    // SAFETY: garanti par l'appelant.
    unsafe { entry.byte_sub(core::mem::offset_of!(KTimer, timer_list_entry)).cast() }
}

/// Expire les timers de `table` échus à l'heure `now` : chacun est signalé, son
/// DPC inséré, et il est réarmé, à sa première échéance après `clock()`, s'il est
/// périodique.
///
/// # Safety
/// Verrou dispatcher tenu ; `P::insert_timer` arme les timers dans `table`.
///
/// # IRQL
/// DISPATCH_LEVEL.
pub unsafe fn ki_expire_timers<P: Platform>(table: &TimerTable, now: u64, clock: impl Fn() -> u64) {
    // SAFETY: garanti par l'appelant ; `expire` ne donne que des timers valides,
    // sortis de la roue.
    unsafe {
        table.expire(now, |timer| {
            ki_fire_timer::<P>(timer, |t, period| {
                // À la première échéance de la série encore à venir : `insert`
                // refuse une échéance passée.
                let mut next = (*t).due_time + period;
                while !table.insert(t, next, &clock) {
                    next += period;
                }
            })
        })
    };
}

/// Échéance de `timer`, hors de la roue : signalement, DPC, puis, s'il est
/// périodique, `rearm(timer, période en 100 ns)`.
///
/// # Safety
/// Verrou dispatcher tenu ; `timer` est valide, hors de la roue.
unsafe fn ki_fire_timer<P: Platform>(timer: *mut KTimer, rearm: impl FnOnce(*mut KTimer, u64)) {
    // SAFETY: garanti par l'appelant.
    unsafe {
        ki_timer_expired::<P>(timer);
        if !(*timer).dpc.is_null() {
            // SAFETY: le DPC reste valide tant que le timer peut expirer (contrat
            // de `ke_set_timer`).
            ke_insert_queue_dpc((*timer).dpc, ptr::null_mut(), ptr::null_mut());
        }
        let period = (*timer).period.max(0) as u64 * SLOT_TIME;
        if period != 0 {
            rearm(timer, period);
        }
    }
}

// ── La roue du noyau ─────────────────────────────────────────────────────────

/// La roue de timers, commune aux processeurs comme celle d'XP : l'ADR-015 ne
/// demande par processeur que les files DPC et les files prêtes.
static TIMER_TABLE: TimerTable = TimerTable::new();

/// Le DPC d'expiration, pour la plateforme du noyau ([`init`]).
static EXPIRATION_DPC: Once<KDpc> = Once::new();

/// Branche l'expiration sur la plateforme `P` du noyau : l'horloge insère dès
/// lors le DPC d'expiration quand l'heure atteint l'échéance d'un timer, et
/// s'arme pour la première de la roue.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn init<P: Platform>() {
    EXPIRATION_DPC.call_once(|| KDpc::new(ki_timer_expiration_dpc::<P>, ptr::null_mut()));
    hal::timer::set_next_timer_hook(Some(|after, before| TIMER_TABLE.next_due(after, before)));
}

fn ki_timer_expiration_dpc<P: Platform>(_: *const KDpc, _: *mut c_void, _: *mut c_void, _: *mut c_void) {
    // SAFETY: à DISPATCH_LEVEL dans un DPC, le verrou n'est pas tenu ; la roue du
    // noyau est celle de `ki_insert_timer`, que la plateforme du noyau utilise.
    unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<P>();
        // L'heure de la dernière interruption, celle de l'ISR : la même pour
        // tous les processeurs, elle ne dépasse jamais celle que relit une
        // insertion (`TimerTable::insert`), même si leurs TSC diffèrent.
        let now = hal::timer::interrupt_time();
        ki_expire_timers::<P>(&TIMER_TABLE, now, hal::timer::precise_time);
        // Les timers réarmés, et ceux qu'un timer échu cachait à l'ISR.
        if let Some(due) = TIMER_TABLE.next_due(now, hal::clock::next_tick(now)) {
            hal::timer::timer_due(due);
        }
        DISPATCHER_LOCK.release::<P>(old_irql);
    }
}

/// `Platform::insert_timer` du noyau : arme `timer` dans la roue du noyau, et
/// l'horloge de nouveau si elle devait interrompre trop tard pour lui. Une
/// échéance relative part de l'heure exacte, pas de la dernière interruption :
/// jusqu'à 10 ms plus tôt, elle finirait une attente trop tôt. Une échéance
/// absolue est un interrupt time, pas une heure système.
///
/// # Safety
/// Comme `Platform::insert_timer`.
///
/// # IRQL
/// DISPATCH_LEVEL, verrou dispatcher tenu.
pub unsafe fn ki_insert_timer(timer: *mut KTimer, due_time: i64) -> bool {
    let now = hal::timer::precise_time();
    let deadline = deadline(due_time, now, now);
    // SAFETY: garanti par l'appelant.
    let inserted = unsafe { TIMER_TABLE.insert(timer, deadline, hal::timer::precise_time) };
    if inserted {
        hal::timer::timer_due(deadline);
    }
    inserted
}

/// `Platform::cancel_timer` du noyau.
///
/// # Safety
/// Comme `Platform::cancel_timer`.
///
/// # IRQL
/// DISPATCH_LEVEL, verrou dispatcher tenu.
pub unsafe fn ki_cancel_timer(timer: *mut KTimer) {
    // SAFETY: garanti par l'appelant.
    unsafe { TIMER_TABLE.remove(timer) };
}

/// Partie timers de l'interruption d'horloge (`ke::clock`).
///
/// # IRQL
/// Dans l'ISR d'horloge.
pub(crate) fn ki_check_timers() {
    if TIMER_TABLE.scan(hal::timer::interrupt_time()) {
        if let Some(dpc) = EXPIRATION_DPC.get() {
            // SAFETY: le DPC est dans un statique.
            unsafe { ke_insert_queue_dpc(dpc, ptr::null_mut(), ptr::null_mut()) };
        }
    }
}

// ── Objets KTIMER ────────────────────────────────────────────────────────────

/// KeInitializeTimerEx : timer non armé, non signalé.
///
/// # Safety
/// `timer` est valide en écriture et garde son adresse ; aucun thread ne
/// l'attend.
///
/// # IRQL
/// Tout niveau.
pub unsafe fn ke_initialize_timer(timer: *mut KTimer, kind: ObjectType) {
    debug_assert!(matches!(kind, ObjectType::NotificationTimer | ObjectType::SynchronizationTimer));
    // SAFETY: garanti par l'appelant ; chaque champ est écrit par pointeur brut.
    unsafe {
        DispatcherHeader::init(ptr::addr_of_mut!((*timer).header), kind, 0);
        ptr::addr_of_mut!((*timer).due_time).write(0);
        ListEntry::init(ptr::addr_of_mut!((*timer).timer_list_entry));
        ptr::addr_of_mut!((*timer).period).write(0);
        ptr::addr_of_mut!((*timer).dpc).write(ptr::null());
    }
}

/// KeSetTimerEx : arme `timer` pour `due_time` (comme
/// [`Platform::insert_timer`] : absolu, un interrupt time), puis toutes les
/// `period_ms` millisecondes si ce n'est pas 0. À chaque échéance, le timer est
/// signalé et `dpc` (s'il n'est pas nul) est inséré. Retourne `true` si le
/// timer était déjà armé : il est réarmé.
///
/// # Safety
/// `timer` est initialisé ; lui et `dpc` gardent leur adresse tant que le timer
/// est armé.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub unsafe fn ke_set_timer<P: Platform>(timer: *mut KTimer, due_time: i64, period_ms: i32, dpc: *const KDpc) -> bool {
    debug_assert!(period_ms >= 0, "negative timer period");
    // SAFETY: garanti par l'appelant ; verrou tenu de acquire à release.
    unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<P>();
        let was_set = (*timer).header.inserted != 0;
        P::cancel_timer(timer);
        (*timer).header.signal_state = 0;
        (*timer).header.absolute = u8::from(due_time > 0);
        (*timer).period = period_ms;
        (*timer).dpc = dpc;
        if !P::insert_timer(timer, due_time) {
            // Déjà échu : expire aussitôt ; une série périodique repart de
            // maintenant (l'insertion ne refuse une échéance relative que si
            // l'heure a avancé d'une période pendant l'insertion).
            ki_fire_timer::<P>(timer, |t, period| while !P::insert_timer(t, -(period as i64)) {});
        }
        DISPATCHER_LOCK.release::<P>(old_irql);
        was_set
    }
}

/// KeCancelTimer : `true` si le timer était armé. Son état signalé ne change
/// pas.
///
/// # Safety
/// `timer` est initialisé.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub unsafe fn ke_cancel_timer<P: Platform>(timer: *mut KTimer) -> bool {
    // SAFETY: garanti par l'appelant ; verrou tenu de acquire à release.
    unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<P>();
        let was_set = (*timer).header.inserted != 0;
        P::cancel_timer(timer);
        DISPATCHER_LOCK.release::<P>(old_irql);
        was_set
    }
}

/// KeReadStateTimer : `true` si le timer est signalé.
///
/// # Safety
/// `timer` est initialisé.
///
/// # IRQL
/// Tout niveau.
pub unsafe fn ke_read_state_timer(timer: *const KTimer) -> bool {
    // SAFETY: garanti par l'appelant ; lecture d'un entier, comme KeReadStateTimer.
    unsafe { (*timer).header.signal_state != 0 }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::cell::Cell;
    use std::boxed::Box;
    use std::vec::Vec;

    use super::*;

    const MS: u64 = SLOT_TIME;
    /// Heure de départ : 1 s, un emplacement entier.
    const T0: u64 = 1_000 * MS;

    /// Timer initialisé, jamais libéré (la roue garde des pointeurs vers lui).
    fn timer() -> *mut KTimer {
        let t = Box::into_raw(Box::<KTimer>::new_uninit()).cast::<KTimer>();
        // SAFETY: mémoire fraîche, adresse stable.
        unsafe { ke_initialize_timer(t, ObjectType::NotificationTimer) };
        t
    }

    /// Roue neuve, à adresse stable. Un test n'a qu'un thread : il tient lieu de
    /// verrou dispatcher pour les appels `unsafe` ci-dessous.
    fn table() -> &'static TimerTable {
        Box::leak(Box::new(TimerTable::new()))
    }

    fn insert(table: &TimerTable, t: *mut KTimer, deadline: u64, now: u64) -> bool {
        // SAFETY: timer du test, hors de la roue ; un seul thread.
        unsafe { table.insert(t, deadline, || now) }
    }

    fn expire(table: &TimerTable, now: u64) -> Vec<*mut KTimer> {
        let mut fired = Vec::new();
        // SAFETY: un seul thread.
        unsafe { table.expire(now, |t| fired.push(t)) };
        fired
    }

    fn armed(t: *mut KTimer) -> bool {
        // SAFETY: timer du test.
        unsafe { (*t).header.inserted != 0 }
    }

    #[test]
    fn a_timer_already_due_keeps_its_due_time_out_of_the_wheel() {
        let table = table();
        let t = timer();
        assert!(insert(table, t, T0 + 5 * MS, T0));
        // SAFETY: `t` est valide ; un seul thread.
        unsafe { table.remove(t) };
        assert!(!insert(table, t, T0 - 3 * MS, T0), "already due");
        // SAFETY: comme plus haut.
        let (due_time, inserted) = unsafe { ((*t).due_time, (*t).header.inserted) };
        assert_eq!((due_time, inserted), (T0 - 3 * MS, 0));
        assert!(table.is_empty());
    }

    #[test]
    fn deadline_converts_relative_and_absolute_due_times() {
        let system_t0 = 120_000_000_000;
        assert_eq!(deadline(-5 * MS as i64, T0, system_t0), T0 + 5 * MS);
        assert_eq!(deadline((system_t0 + 7 * MS) as i64, T0, system_t0), T0 + 7 * MS);
        assert_eq!(deadline((system_t0 - 1) as i64, T0, system_t0), T0, "absolute, already past");
        assert_eq!(deadline(i64::MIN, T0, system_t0), T0 + (1 << 63), "no overflow");
    }

    /// L'heure système au démarrage : le 2 novembre 2026, 12:34:56.
    const BOOT_TIME: u64 = 134_380_964_960_000_000;

    #[test]
    fn a_relative_delay_of_a_program_is_kept() {
        for due_time in [0, -1, -5 * MS as i64, i64::MIN] {
            assert_eq!(interrupt_due_time(due_time, BOOT_TIME), due_time);
        }
    }

    #[test]
    fn a_system_time_to_come_ends_a_wait_when_it_is_there() {
        let (table, t) = (table(), timer());
        let due_time = interrupt_due_time((BOOT_TIME + T0 + 7 * MS) as i64, BOOT_TIME);
        assert!(insert(table, t, deadline(due_time, T0, T0), T0));
        assert!(expire(table, T0 + 7 * MS - 1).is_empty(), "too early");
        assert_eq!(expire(table, T0 + 7 * MS), [t]);
        // Ke starts over a wait that an APC interrupted: the same end.
        assert_eq!(deadline(due_time, T0 + 3 * MS, T0 + 3 * MS), T0 + 7 * MS);
        assert!(interrupt_due_time(i64::MAX, BOOT_TIME) > (T0 as i64), "the end of time, no overflow");
    }

    #[test]
    fn a_system_time_already_past_ends_a_wait_at_once() {
        // Now, just before, the start of the system, long before it.
        for past in [BOOT_TIME + T0, BOOT_TIME + T0 - 1, BOOT_TIME, BOOT_TIME - 3_600 * 1_000 * MS, 1] {
            let (table, t) = (table(), timer());
            let due_time = interrupt_due_time(past as i64, BOOT_TIME);
            assert!(!insert(table, t, deadline(due_time, T0, T0), T0), "{past}: armed");
            assert!(due_time > 0, "{past}: 0 is Sleep(0), which gives the processor up, not a time");
        }
    }

    #[test]
    fn a_deadline_already_reached_is_not_armed() {
        let (table, t) = (table(), timer());
        assert!(!insert(table, t, T0, T0));
        assert!(!insert(table, t, T0 - MS, T0));
        assert!(!armed(t));
        assert!(table.is_empty());
    }

    #[test]
    fn a_timer_expires_once_its_deadline_is_reached() {
        let (table, t) = (table(), timer());
        table.scan(T0);
        expire(table, T0);
        assert!(insert(table, t, T0 + 5 * MS, T0));
        assert!(armed(t));
        assert!(!table.scan(T0 + 4 * MS), "its slot is not reached yet");
        assert!(expire(table, T0 + 4 * MS).is_empty());
        assert!(table.scan(T0 + 5 * MS));
        assert_eq!(expire(table, T0 + 5 * MS), [t]);
        assert!(!armed(t));
        assert!(table.is_empty());
    }

    #[test]
    fn a_deadline_beyond_one_turn_waits_for_its_turn() {
        let (table, t) = (table(), timer());
        expire(table, T0);
        assert!(insert(table, t, T0 + 600 * MS, T0));
        assert!(expire(table, T0 + 88 * MS).is_empty(), "same slot, one turn earlier");
        assert!(armed(t));
        assert_eq!(expire(table, T0 + 600 * MS), [t]);
    }

    #[test]
    fn expiration_catches_up_after_missed_ticks() {
        let (table, a, b, c) = (table(), timer(), timer(), timer());
        expire(table, T0);
        assert!(insert(table, c, T0 + 600 * MS, T0));
        assert!(insert(table, b, T0 + 3 * MS, T0));
        assert!(insert(table, a, T0 + MS, T0));
        assert_eq!(expire(table, T0 + 700 * MS), [a, b, c], "every slot once, in deadline order");
        assert!(table.is_empty());
    }

    #[test]
    fn a_deadline_later_in_the_current_millisecond_is_not_skipped() {
        let (table, t) = (table(), timer());
        table.scan(T0 + MS / 2);
        expire(table, T0 + MS / 2);
        assert!(insert(table, t, T0 + 3 * MS / 4, T0 + MS / 2));
        assert!(table.scan(T0 + MS), "its slot was not over at the previous scan");
        assert_eq!(expire(table, T0 + MS), [t], "nor at the previous expiration");
    }

    /// What the clock is armed for: the first deadline before the tick.
    #[test]
    fn next_due_is_the_first_deadline_of_the_interval() {
        let (table, a, b, c) = (table(), timer(), timer(), timer());
        let tick = T0 + 10 * MS;
        assert_eq!(table.next_due(T0, tick), None, "nothing armed");
        assert!(insert(table, a, T0 + 7 * MS + 3, T0));
        assert_eq!(table.next_due(T0, tick), Some(T0 + 7 * MS + 3), "to the 100 ns, not to the slot");
        assert!(insert(table, b, T0 + 2 * MS + 9, T0));
        assert!(insert(table, c, T0 + 2 * MS + 5, T0));
        assert_eq!(table.next_due(T0, tick), Some(T0 + 2 * MS + 5), "the first of its slot");
        // SAFETY: timers du test ; un seul thread.
        unsafe { table.remove(c) };
        assert_eq!(table.next_due(T0, tick), Some(T0 + 2 * MS + 9), "the next of its slot");
        assert_eq!(table.next_due(T0 + 2 * MS + 9, tick), Some(T0 + 7 * MS + 3), "after its bound");
        assert_eq!(table.next_due(T0, T0 + 2 * MS + 9), None, "before its bound");
    }

    #[test]
    fn next_due_leaves_the_next_turns_and_later_ticks_out() {
        let (table, a, b) = (table(), timer(), timer());
        assert!(insert(table, a, T0 + 515 * MS, T0));
        assert_eq!(table.next_due(T0, T0 + 10 * MS), None, "same slot as T0 + 3 ms, one turn later");
        assert!(insert(table, b, T0 + 3 * MS, T0));
        assert_eq!(table.next_due(T0, T0 + 10 * MS), Some(T0 + 3 * MS), "both in one slot");
    }

    /// A slot whose first timer is due hides the others from the ISR until
    /// the expiration DPC takes it out; the DPC then asks again.
    #[test]
    fn next_due_gives_the_timers_a_due_one_hid_once_it_has_expired() {
        let (table, a, b) = (table(), timer(), timer());
        let tick = T0 + 10 * MS;
        assert!(insert(table, a, T0 + 2 * MS + 100, T0));
        assert!(insert(table, b, T0 + 2 * MS + 900, T0));
        let now = T0 + 2 * MS + 150;
        assert!(table.scan(now));
        assert_eq!(table.next_due(now, tick), None, "hidden by the first");
        assert_eq!(expire(table, now), [a]);
        assert_eq!(table.next_due(now, tick), Some(T0 + 2 * MS + 900));
    }

    #[test]
    fn a_slot_reached_before_its_deadline_asks_for_no_expiration() {
        let (table, t) = (table(), timer());
        assert!(insert(table, t, T0 + 2 * MS + 900, T0));
        assert!(!table.scan(T0 + 2 * MS + 100), "its slot, but not its deadline");
        assert!(table.scan(T0 + 2 * MS + 900));
    }

    /// The boot processor's clock on the wheel, in virtual time: each interrupt
    /// comes `LATE` after its target, expires the timers due, and arms the
    /// next one (`hal::timer::tick`, `ki_check_timers`, the expiration DPC,
    /// `hal::timer::arm_clock`).
    struct Clock {
        table: &'static TimerTable,
        next: hal::clock::NextInterrupt,
        now: u64,
        last: u64,
        interrupts: u64,
    }

    /// The time an interrupt takes to come, 20 microseconds.
    const LATE: u64 = 200;

    impl Clock {
        fn new() -> Self {
            let clock =
                Self { table: table(), next: hal::clock::NextInterrupt::new(), now: T0, last: T0, interrupts: 0 };
            clock.arm();
            clock
        }

        fn arm(&self) {
            self.next.choose(self.last, |after, before| self.table.next_due(after, before));
        }

        /// `ki_insert_timer`, `hal::timer::timer_due`.
        fn insert(&self, t: *mut KTimer, deadline: u64) {
            assert!(insert(self.table, t, deadline, self.now));
            if self.next.is_late_for(deadline) {
                self.arm();
            }
        }

        /// The next interrupt: the timers it expires.
        fn interrupt(&mut self) -> Vec<*mut KTimer> {
            self.now = self.now.max(self.next.target() + LATE);
            self.last = self.now;
            self.interrupts += 1;
            self.next.taken(self.now);
            let due = self.table.scan(self.now);
            self.arm();
            let fired = if due { expire(self.table, self.now) } else { Vec::new() };
            if let Some(due) = self.table.next_due(self.last, hal::clock::next_tick(self.last)) {
                if self.next.is_late_for(due) {
                    self.arm();
                }
            }
            fired
        }
    }

    const SECOND: u64 = 1_000 * MS;

    #[test]
    fn at_rest_the_clock_interrupts_a_hundred_times_per_second() {
        let mut clock = Clock::new();
        // A timer due in a minute costs nothing meanwhile.
        clock.insert(timer(), T0 + 60 * SECOND);
        while clock.now < T0 + SECOND {
            assert!(clock.interrupt().is_empty());
        }
        assert_eq!(clock.interrupts, 100);
    }

    /// Threads that loop on Sleep(1), each woken `wake` after the interrupt:
    /// the waits' lengths and the interrupts of a second.
    fn sleepers(wakes: &[u64]) -> (Vec<u64>, u64) {
        let mut clock = Clock::new();
        let threads: Vec<_> = wakes.iter().map(|&wake| (timer(), wake)).collect();
        for &(t, wake) in &threads {
            clock.now += wake;
            clock.insert(t, clock.now + MS);
        }
        let mut waits = Vec::new();
        while clock.now < T0 + SECOND {
            for t in clock.interrupt() {
                // SAFETY: timer du test.
                let due = unsafe { (*t).due_time };
                assert!(clock.now >= due, "never early");
                assert!(clock.now - due <= MS + LATE, "{} x 100 ns late", clock.now - due);
                waits.push(clock.now - (due - MS));
                let wake = threads.iter().find(|&&(timer, _)| timer == t).unwrap().1;
                clock.now += wake;
                clock.insert(t, clock.now + MS);
            }
        }
        (waits, clock.interrupts)
    }

    /// Armed for the end of the timer's slot, or for the next period of a clock
    /// at 1 ms, each turn of the loop would last 2 ms.
    #[test]
    fn a_loop_of_sleep_1_lasts_little_more_than_a_millisecond_per_turn() {
        let (waits, interrupts) = sleepers(&[300]);
        let mean = waits.iter().sum::<u64>() / waits.len() as u64;
        assert!(waits.len() > 850, "{} turns in a second", waits.len());
        assert!((MS..MS + MS / 8).contains(&mean), "{mean} x 100 ns on average");
        assert!(interrupts <= 1_001, "{interrupts} interrupts");
    }

    /// Never more interrupts than a clock at 1 ms, whatever the threads.
    #[test]
    fn many_sleepers_ask_for_no_more_than_a_thousand_interrupts_per_second() {
        let (waits, interrupts) = sleepers(&[300, 1_100, 2_700, 450, 3_900, 800, 90]);
        assert!(waits.len() > 3_000, "{} waits", waits.len());
        assert!(interrupts <= 1_001, "{interrupts} interrupts");
    }

    /// A periodic timer of 1 ms (its next deadline is the last one plus the
    /// period): a thousand expirations per second, without drift.
    #[test]
    fn a_periodic_timer_of_a_millisecond_does_not_drift() {
        let mut clock = Clock::new();
        let t = timer();
        let mut due = T0 + 4 * MS / 10;
        clock.insert(t, due);
        let mut count = 0;
        while clock.now < T0 + SECOND {
            for t in clock.interrupt() {
                assert!((due..=due + MS + LATE).contains(&clock.now), "expiration {count}");
                count += 1;
                due += MS;
                clock.insert(t, due);
            }
        }
        assert!((999..=1_001).contains(&count), "{count} expirations");
        assert!(clock.interrupts <= 1_001, "{} interrupts", clock.interrupts);
    }

    #[test]
    fn remove_disarms_and_frees_the_slot() {
        let (table, t) = (table(), timer());
        assert!(insert(table, t, T0 + MS, T0));
        // SAFETY: timer du test ; un seul thread.
        unsafe {
            assert!(table.remove(t));
            assert!(!table.remove(t), "no longer armed");
        }
        assert!(!armed(t));
        assert!(table.is_empty());
        assert!(expire(table, T0 + MS).is_empty());
    }

    /// Une ISR d'horloge entre la lecture de l'heure et le marquage de
    /// l'emplacement a pu l'examiner trop tôt : le timer compte comme échu.
    #[test]
    fn a_tick_during_the_insertion_counts_as_expiry() {
        let (table, t) = (table(), timer());
        let reads = Cell::new(0);
        let clock = || {
            reads.set(reads.get() + 1);
            if reads.get() == 1 {
                T0
            } else {
                T0 + 5 * MS
            }
        };
        // SAFETY: timer du test, hors de la roue ; un seul thread.
        assert!(!unsafe { table.insert(t, T0 + 5 * MS, clock) });
        assert!(!armed(t));
        assert!(table.is_empty());
    }
}
