//! Ordonnanceur (M1, 02 §Ke) : 32 priorités, quantum, attente, préemption.
//!
//! Un thread est un [`Thread`] : la tranche dispatcher (`dispatcher::KThread`) en
//! tête, puis son contexte de commutation, sa priorité, son quantum, son état
//! FPU (ADR-009) et la base de répertoire (CR3) de son espace d'adresses, que
//! chaque commutation charge (`mm::address_space`). La table des threads
//! ([`ThreadTable`], TID → thread) est commune aux processeurs ; elle grandit
//! à la création d'un thread, hors du verrou dispatcher : le nombre de threads
//! n'a d'autre limite que la mémoire, comme dans XP. L'ordonnancement
//! ([`Scheduler`]) est commun aux processeurs (ADR-029) : les threads prêts
//! attendent dans une file par priorité ([`ReadyQueue`]), chaînée par des
//! liens que porte chaque thread, comme dans ReactOS (KxQueueReadyThread : le
//! `WaitListEntry` du thread dans `DispatcherReadyListHead`) : une file n'a
//! pas de capacité, et l'ordonnanceur n'alloue jamais. Un bitmap résume les
//! files non vides. Chaque processeur a son thread courant et son thread idle,
//! qui n'est dans aucune file : il tourne quand aucun autre n'est prêt pour
//! lui. Un thread a une affinité, les processeurs où il peut s'exécuter : un
//! processeur prend le plus prioritaire des threads prêts qu'elle lui permet.
//!
//! - Préemption : un thread qui devient prêt va à un processeur inactif de son
//!   affinité, ou préempte celui dont le thread courant est le moins
//!   prioritaire, s'il l'est moins que lui : l'interruption DISPATCH de ce
//!   processeur, demandée par une IPI (`hal::ipi`) s'il n'est pas le
//!   processeur courant, examine la commutation ; le préempté repasse en tête
//!   de sa file, avec le reste de son quantum.
//! - Quantum : deux ticks d'horloge, comptés en tiers de tick. Une attente en
//!   coûte un tiers : un thread qui attend souvent finit aussi ses quanta. Au
//!   terme d'un quantum, le thread cède la place aux threads prêts de même
//!   priorité et repasse en queue de sa file. Céder le processeur (Sleep(0))
//!   compte comme une fin de quantum : un thread qui cède sans cesse perd aussi
//!   son relèvement.
//! - Attente : le dispatcher (`Platform::swap_thread`) bascule vers le thread prêt
//!   le plus prioritaire, ou vers idle.
//! - Boosts : un thread a une priorité de base et une priorité courante. Réveillé
//!   par un signal, un thread de priorité variable (base 1 à 15) passe à sa base
//!   plus le relèvement du signal (`dispatcher::EVENT_INCREMENT`…), sans dépasser
//!   15 ni redescendre s'il était déjà plus haut ([`wait_boost`]) ; relevé, il
//!   reçoit un quantum neuf. À chaque fin de quantum, la priorité courante perd un
//!   niveau jusqu'à sa base ([`decay`]). Les threads temps réel (base 16 à 31)
//!   gardent leur priorité.
//! - Famine : un thread de priorité variable prêt depuis au moins 4 s passe à 15
//!   pour un double quantum, puis revient à sa base, ou dès qu'il attend
//!   ([`Scheduler::scan_starved`], que le balance set manager, `ke::balance`,
//!   lance chaque seconde). Un thread
//!   moins prioritaire finit ainsi par s'exécuter, et par rendre un verrou qu'un
//!   thread plus prioritaire attend.
//!
//! Table et ordonnancement sont protégés par le verrou dispatcher (ADR-005),
//! un seul pour tous les processeurs (ADR-029). Une commutation relâche ce
//! verrou juste avant de changer de pile, en restant à DISPATCH_LEVEL ; le
//! thread qu'elle quitte est marqué SwapBusy (`KContext::swap_busy`) jusqu'à
//! ce que sa pile soit quittée : un autre processeur qui le reprend, ou qui
//! rend sa pile, attend jusque-là. Le thread repris rabaisse lui-même son
//! IRQL.
//!
//! Pas encore : changement de priorité, récupération des threads terminés (leur
//! objet et leur pile restent alloués).
//!
//! [`KePlatform`] relie le dispatcher, les timers et l'IRQL à cet ordonnanceur.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use abi::fpu::FxSaveArea;
use hal::irql::Irql;

use crate::dispatcher::{ki_thread_exit, DispatcherHeader, KThread, KTimer, Platform, ThreadState, DISPATCHER_LOCK};
use crate::prcb;
use crate::thread::{context_switch_raw, KContext};

// ── Constantes ───────────────────────────────────────────────────────────────

/// Emplacements de la table des threads à sa première allocation ; elle
/// double chaque fois qu'elle est pleine ([`ThreadTable::storage`]).
const INITIAL_THREAD_SLOTS: usize = 64;

/// Niveaux de priorité : 0 (idle) à 31.
pub const PRIORITY_LEVELS: usize = 32;

/// Priorité du thread idle, qui n'appartient qu'à lui.
pub const IDLE_PRIORITY: u8 = 0;

/// Priorité normale : celle du thread de démarrage et des threads utilisateur.
pub const NORMAL_PRIORITY: u8 = 8;

/// Première priorité temps réel : en dessous, la priorité est variable et les
/// boosts la relèvent, sans jamais l'atteindre.
pub const LOW_REALTIME_PRIORITY: u8 = 16;

/// Durée d'un quantum, en ticks de 10 ms (`hal::timer::TICK_INTERVAL_MS`), pas
/// en interruptions d'horloge (jusqu'à une par milliseconde quand des timers en
/// demandent, ADR-028).
const QUANTUM_TICKS: u32 = 2;

/// Base de répertoire (CR3) de l'espace du système, celle du démarrage : celle
/// des threads noyau, et des threads utilisateur de l'ancien chargeur, qui
/// n'ont pas encore chacun leur espace.
static SYSTEM_DIRECTORY: AtomicU64 = AtomicU64::new(0);

/// Le quantum se compte en unités, trois par tick : une attente en coûte une.
const QUANTUM_UNITS_PER_TICK: i32 = 3;

/// Un quantum entier, en unités.
const QUANTUM: i32 = QUANTUM_TICKS as i32 * QUANTUM_UNITS_PER_TICK;

/// Un thread prêt depuis autant de ticks est affamé : 4 s, à un tick près.
/// Comme KiScanReadyQueues, qui compare `KeTickCount` au `WaitTime` noté à la
/// mise en file, l'horloge de l'ordonnanceur compte les frontières de tick
/// passées (`hal::timer::ticks_completed`) : un thread mis en file à la fin
/// d'un tick est daté du début de ce tick. Il est relevé une fois
/// `STARVATION_TICKS` frontières passées : après plus de `STARVATION_TICKS - 1`
/// ticks de temps d'interruption, parfois moins de 4 s.
pub const STARVATION_TICKS: u64 = 4000 / hal::timer::TICK_INTERVAL_MS;

/// Threads affamés relevés au plus par examen des files prêtes.
const STARVATION_BOOSTS: usize = 10;

// ── File prête ───────────────────────────────────────────────────────────────

/// Les liens d'un thread dans une file prête ([`ReadyQueue`]). Un thread prêt
/// n'attend pas : il est dans une file au plus (ReactOS chaîne de même ses
/// threads prêts par leur `WaitListEntry`).
struct ReadyLink {
    next: *mut Thread,
    prev: *mut Thread,
    /// Le thread est dans une file prête.
    queued: bool,
}

impl ReadyLink {
    const fn new() -> Self {
        Self { next: ptr::null_mut(), prev: ptr::null_mut(), queued: false }
    }
}

/// File FIFO de threads, chaînée par leurs liens ([`ReadyLink`]) : sans
/// capacité, elle n'alloue jamais (l'ordonnanceur s'exécute à
/// DISPATCH_LEVEL). Un thread n'est que dans une file à la fois, et une fois.
/// Elle ne tient que des pointeurs vers ses threads, qui ne pointent pas vers
/// elle : elle peut changer d'adresse.
pub struct ReadyQueue {
    head: *mut Thread,
    tail: *mut Thread,
    len: usize,
}

impl Default for ReadyQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl ReadyQueue {
    pub const fn new() -> Self {
        Self { head: ptr::null_mut(), tail: ptr::null_mut(), len: 0 }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Ajoute en queue.
    ///
    /// # Panics
    /// Si `thread` est déjà dans une file prête.
    ///
    /// # Safety
    /// `thread` est valide tant qu'il est dans la file.
    pub unsafe fn push(&mut self, thread: *mut Thread) {
        // SAFETY: `thread` est valide (contrat) ; la queue, s'il y en a une,
        // est un thread de la file, valide.
        unsafe {
            let link = Self::mark_queued(thread);
            (*link).prev = self.tail;
            (*link).next = ptr::null_mut();
            if self.tail.is_null() {
                self.head = thread;
            } else {
                (*self.tail).ready_link.next = thread;
            }
        }
        self.tail = thread;
        self.len += 1;
    }

    /// Ajoute en tête.
    ///
    /// # Panics
    /// Si `thread` est déjà dans une file prête.
    ///
    /// # Safety
    /// `thread` est valide tant qu'il est dans la file.
    pub unsafe fn push_front(&mut self, thread: *mut Thread) {
        // SAFETY: `thread` est valide (contrat) ; la tête, s'il y en a une,
        // est un thread de la file, valide.
        unsafe {
            let link = Self::mark_queued(thread);
            (*link).prev = ptr::null_mut();
            (*link).next = self.head;
            if self.head.is_null() {
                self.tail = thread;
            } else {
                (*self.head).ready_link.prev = thread;
            }
        }
        self.head = thread;
        self.len += 1;
    }

    /// Les liens de `thread`, marqué en file.
    ///
    /// # Safety
    /// `thread` est valide.
    unsafe fn mark_queued(thread: *mut Thread) -> *mut ReadyLink {
        // SAFETY: garanti par l'appelant.
        unsafe {
            let link = ptr::addr_of_mut!((*thread).ready_link);
            assert!(!(*link).queued, "a thread is queued twice in the ready queues");
            (*link).queued = true;
            link
        }
    }

    /// Les threads de la file, du premier au dernier.
    pub fn iter(&self) -> impl Iterator<Item = *mut Thread> + '_ {
        let mut next = self.head;
        core::iter::from_fn(move || {
            let thread = next;
            if thread.is_null() {
                return None;
            }
            // SAFETY: un thread de la file est valide (contrat de `push`), et
            // la file ne change pas tant que l'itérateur l'emprunte.
            next = unsafe { (*thread).ready_link.next };
            Some(thread)
        })
    }

    /// Sort le premier thread.
    pub fn pop(&mut self) -> Option<*mut Thread> {
        let thread = self.head;
        if thread.is_null() {
            return None;
        }
        // SAFETY: la tête est un thread de cette file, valide (contrat de
        // `push`).
        unsafe { self.unlink(thread) };
        Some(thread)
    }

    /// Retire `thread` où qu'il soit, sans changer l'ordre des autres ; `false`
    /// s'il n'est dans aucune file.
    ///
    /// # Safety
    /// `thread` est valide ; s'il est dans une file prête, c'est celle-ci.
    pub unsafe fn remove(&mut self, thread: *mut Thread) -> bool {
        // SAFETY: garanti par l'appelant.
        unsafe {
            if !(*thread).ready_link.queued {
                return false;
            }
            self.unlink(thread);
        }
        true
    }

    /// Détache `thread` de ses voisins dans la file.
    ///
    /// # Safety
    /// `thread` est un thread de cette file.
    unsafe fn unlink(&mut self, thread: *mut Thread) {
        // SAFETY: `thread` et ses voisins sont des threads de la file, valides.
        unsafe {
            let link = ptr::addr_of_mut!((*thread).ready_link);
            let (prev, next) = ((*link).prev, (*link).next);
            if prev.is_null() {
                self.head = next;
            } else {
                (*prev).ready_link.next = next;
            }
            if next.is_null() {
                self.tail = prev;
            } else {
                (*next).ready_link.prev = prev;
            }
            link.write(ReadyLink::new());
        }
        self.len -= 1;
    }
}

// ── Thread ───────────────────────────────────────────────────────────────────

/// Routine d'un thread noyau.
pub type ThreadRoutine = fn(context: *mut c_void);

/// Un thread : la tranche dispatcher en tête, à la même adresse que le
/// `KThread` que voit le dispatcher, puis ce que l'ordonnanceur en sait.
#[repr(C)]
pub struct Thread {
    pub tcb: KThread,
    ctx: KContext,
    tid: usize,
    /// Priorité de base : à la création, puis
    /// [`set_base_priority`](Scheduler::set_base_priority).
    base_priority: u8,
    /// Priorité courante : la base, ou plus pendant un boost. Elle choisit la
    /// file prête du thread ; elle ne change pas tant qu'il y est.
    priority: u8,
    /// Unités restantes du quantum (un tick en vaut [`QUANTUM_UNITS_PER_TICK`]).
    quantum: i32,
    /// Heure (horloge de l'ordonnanceur, en ticks) de son entrée en file prête.
    ready_since: u64,
    /// Relevé à 15 contre la famine, jusqu'à la fin de ce quantum ou sa
    /// prochaine attente.
    starvation_boost: bool,
    /// Thread utilisateur : TSS.RSP0 doit pointer sur sa pile noyau.
    user_mode: bool,
    /// Pile initiale (InitialStack) : où les entrées depuis le mode
    /// utilisateur empilent leur trame (TSS.RSP0, SYSENTER_ESP). Le haut de
    /// sa pile noyau, sauf pendant un rappel en mode utilisateur, qui la
    /// met sous ses trames (`ke::callout`).
    kernel_stack_top: u64,
    /// Le rappel en mode utilisateur le plus interne en cours
    /// (`ke::callout::Callout`, dans la pile noyau du thread), ou nul.
    callout: *mut c_void,
    /// Routine d'un thread noyau, lancée par [`ki_thread_startup`].
    start: Option<(ThreadRoutine, *mut c_void)>,
    /// État x87/SSE, sauvegardé et restauré à chaque commutation (ADR-009).
    fpu: FxSaveArea,
    /// CR3 de son espace d'adresses, chargé à chaque commutation ; celui d'un
    /// autre espace tant qu'il y est attaché ([`ke_stack_attach`]).
    directory_table_base: u64,
    /// Adresse de son TEB (thread utilisateur), base du segment FS en mode
    /// utilisateur : écrite dans le descripteur du TEB à chaque commutation.
    teb: u32,
    /// Le thread de l'exécutif qui le possède (ETHREAD de Ps), opaque pour Ke ;
    /// nul pour un thread noyau.
    owner: *const c_void,
    /// Ses liens dans la file prête où il attend son tour, s'il est prêt.
    ready_link: ReadyLink,
    /// Les processeurs où il peut s'exécuter, un bit par numéro.
    affinity: u32,
    /// Le processeur où il s'exécute, ou s'est exécuté en dernier.
    processor: u32,
    /// Ce que l'horloge a imputé à son quantum depuis sa création.
    quantum_use: QuantumUse,
}

/// Ce que l'horloge a imputé au quantum d'un thread, compté là où il est débité
/// ([`Scheduler::dispatch`]) et lu par [`quantum_account`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuantumUse {
    /// Les passages de l'interruption DISPATCH qui lui ont imputé au moins un
    /// tick. Un passage impute d'un coup tous les ticks finis depuis le
    /// précédent, par une ou plusieurs interruptions d'horloge.
    pub charges: u64,
    /// Ceux de ces passages qui ont imputé un quantum entier ou plus
    /// ([`QUANTUM_TICKS`]).
    pub whole: u64,
    /// Ceux de ces passages qui ont fini son quantum.
    pub ends: u64,
}

impl QuantumUse {
    /// Ce qui a été imputé depuis le relevé `start`.
    ///
    /// # IRQL
    /// Tout niveau.
    pub fn since(self, start: Self) -> Self {
        Self { charges: self.charges - start.charges, whole: self.whole - start.whole, ends: self.ends - start.ends }
    }
}

impl Thread {
    /// Alloue un thread et l'initialise ; [`delete_thread`] le libère une fois
    /// terminé.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL (alloue).
    fn create(
        priority: u8,
        ctx: KContext,
        user_mode: bool,
        kernel_stack_top: u64,
        start: Option<(ThreadRoutine, *mut c_void)>,
    ) -> *mut Thread {
        let t = Box::into_raw(Box::<Thread>::new_uninit()).cast::<Thread>();
        // SAFETY: mémoire fraîche, à adresse stable ; chaque champ est écrit par
        // pointeur brut, sans référence vers de la mémoire non initialisée.
        unsafe {
            KThread::init(ptr::addr_of_mut!((*t).tcb));
            ptr::addr_of_mut!((*t).ctx).write(ctx);
            ptr::addr_of_mut!((*t).tid).write(usize::MAX);
            ptr::addr_of_mut!((*t).base_priority).write(priority);
            ptr::addr_of_mut!((*t).priority).write(priority);
            ptr::addr_of_mut!((*t).quantum).write(QUANTUM);
            ptr::addr_of_mut!((*t).ready_since).write(0);
            ptr::addr_of_mut!((*t).starvation_boost).write(false);
            ptr::addr_of_mut!((*t).user_mode).write(user_mode);
            ptr::addr_of_mut!((*t).kernel_stack_top).write(kernel_stack_top);
            ptr::addr_of_mut!((*t).callout).write(ptr::null_mut());
            ptr::addr_of_mut!((*t).start).write(start);
            ptr::addr_of_mut!((*t).fpu).write(FxSaveArea::initial());
            ptr::addr_of_mut!((*t).directory_table_base).write(SYSTEM_DIRECTORY.load(Ordering::Relaxed));
            ptr::addr_of_mut!((*t).teb).write(0);
            ptr::addr_of_mut!((*t).owner).write(ptr::null());
            ptr::addr_of_mut!((*t).ready_link).write(ReadyLink::new());
            ptr::addr_of_mut!((*t).affinity).write(ALL_PROCESSORS);
            ptr::addr_of_mut!((*t).processor).write(0);
            ptr::addr_of_mut!((*t).quantum_use).write(QuantumUse::default());
        }
        t
    }
}

// ── Table des threads ────────────────────────────────────────────────────────

/// TID → thread, commune aux processeurs. Dans le noyau, sous le verrou
/// dispatcher, où elle n'alloue ni ne libère rien : elle grandit par
/// [`grow`](Self::grow), avec une mémoire prise avant
/// ([`storage`](Self::storage)), et rend l'ancienne, à libérer après.
pub struct ThreadTable {
    /// Par TID : le thread, ou nul pour un TID libre.
    threads: Vec<*mut Thread>,
}

impl Default for ThreadTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ThreadTable {
    pub const fn new() -> Self {
        Self { threads: Vec::new() }
    }

    /// Enregistre `thread` et lui donne son TID, le plus petit libre ; `None`
    /// si la table est pleine : il faut l'agrandir ([`grow`](Self::grow)).
    /// N'alloue jamais.
    ///
    /// # Safety
    /// `thread` est valide pour toute la vie de la table.
    pub unsafe fn register(&mut self, thread: *mut Thread) -> Option<usize> {
        let tid = match self.threads.iter().position(|t| t.is_null()) {
            Some(tid) => tid,
            // Dans la capacité : `push` n'alloue pas.
            None if self.threads.len() < self.threads.capacity() => {
                self.threads.push(ptr::null_mut());
                self.threads.len() - 1
            }
            None => return None,
        };
        self.threads[tid] = thread;
        // SAFETY: garanti par l'appelant.
        unsafe { (*thread).tid = tid };
        Some(tid)
    }

    /// Les TID que la table peut donner sans grandir.
    pub fn capacity(&self) -> usize {
        self.threads.capacity()
    }

    /// Une borne des TID donnés : chacun est en dessous.
    pub fn tid_bound(&self) -> usize {
        self.threads.len()
    }

    /// La mémoire d'une table plus grande que `capacity` emplacements : le
    /// double, ou [`INITIAL_THREAD_SLOTS`] la première fois ; `None` si la
    /// mémoire manque.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL (alloue).
    pub fn storage(capacity: usize) -> Option<Vec<*mut Thread>> {
        let slots = capacity.checked_mul(2)?.max(INITIAL_THREAD_SLOTS);
        let mut storage = Vec::new();
        storage.try_reserve_exact(slots).ok()?;
        Some(storage)
    }

    /// Prend `storage` ([`storage`](Self::storage)) s'il a plus de place que
    /// la table, et y copie ses emplacements. Rend ce qui ne sert plus, à
    /// libérer hors du verrou dispatcher : l'ancienne mémoire, ou `storage`
    /// s'il n'a pas plus de place (la table a grandi entre-temps). N'alloue ni
    /// ne libère rien.
    pub fn grow(&mut self, mut storage: Vec<*mut Thread>) -> Vec<*mut Thread> {
        if storage.capacity() <= self.threads.capacity() {
            return storage;
        }
        storage.clear();
        let capacity = storage.capacity();
        // Dans la capacité : `extend_from_slice` n'alloue pas.
        storage.extend_from_slice(&self.threads);
        debug_assert_eq!(storage.capacity(), capacity, "the thread table allocated under the dispatcher lock");
        core::mem::replace(&mut self.threads, storage)
    }

    /// Le thread `tid`, ou nul.
    pub fn get(&self, tid: usize) -> *mut Thread {
        self.threads.get(tid).copied().unwrap_or(ptr::null_mut())
    }

    /// Retire le thread `tid` de la table et le rend ; nul s'il n'y est pas.
    /// Son TID pourra servir à un autre thread.
    pub fn unregister(&mut self, tid: usize) -> *mut Thread {
        self.threads.get_mut(tid).map(|slot| core::mem::replace(slot, ptr::null_mut())).unwrap_or(ptr::null_mut())
    }
}

// ── Ordonnancement ───────────────────────────────────────────────────────────

/// Processeurs au plus (`hal::pcr::MAX_PROCESSORS`) : une affinité en a un bit
/// chacun.
const MAX_PROCESSORS: usize = hal::pcr::MAX_PROCESSORS;

const _: () = assert!(MAX_PROCESSORS <= 32, "an affinity is a u32");

/// L'affinité de tous les processeurs.
pub const ALL_PROCESSORS: u32 = u32::MAX;

/// L'affinité du processeur de démarrage seul.
pub const BOOT_PROCESSOR: u32 = 1;

/// Files prêtes communes aux processeurs, thread courant et thread idle de
/// chacun (ADR-029). Dans le noyau, sous le verrou dispatcher. Ne tient que
/// des threads valides (contrat de [`start`](Self::start) et de
/// [`ready`](Self::ready)).
///
/// Un thread rendu prêt désigne le processeur qui doit examiner une
/// commutation ([`take_pokes`](Self::take_pokes)) : un processeur inactif de
/// son affinité (celui où il s'est exécuté en dernier, s'il l'est), ou, à
/// défaut, celui de son affinité dont le thread courant est le moins
/// prioritaire, s'il l'est moins que lui.
pub struct Scheduler {
    ready: [ReadyQueue; PRIORITY_LEVELS],
    /// Bit `p` : la file de priorité `p` n'est pas vide.
    summary: u32,
    /// Par processeur : son thread courant, nul s'il n'ordonnance pas encore.
    current: [*mut Thread; MAX_PROCESSORS],
    /// Par processeur : son thread idle.
    idle: [*mut Thread; MAX_PROCESSORS],
    /// Bit `n` : le processeur `n` exécute son thread idle, et aucun thread
    /// prêt ne l'a encore désigné.
    idle_set: u32,
    /// Bit `n` : le processeur `n` doit examiner une commutation, à lui
    /// demander verrou tenu.
    pokes: u32,
    /// Par processeur : la priorité du plus urgent des threads prêts qui
    /// l'ont désigné depuis qu'il a examiné une commutation, 0 sans.
    /// [`target`](Self::target) la compte comme celle de son thread
    /// courant : des threads rendus prêts sous un même verrou désignent
    /// des processeurs différents.
    preempting: [u8; MAX_PROCESSORS],
    /// Ticks d'horloge vus par le processeur de démarrage
    /// ([`dispatch`](Self::dispatch)).
    clock: u64,
}

impl Default for Scheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl Scheduler {
    pub const fn new() -> Self {
        Self {
            ready: [const { ReadyQueue::new() }; PRIORITY_LEVELS],
            summary: 0,
            current: [ptr::null_mut(); MAX_PROCESSORS],
            idle: [ptr::null_mut(); MAX_PROCESSORS],
            idle_set: 0,
            pokes: 0,
            preempting: [0; MAX_PROCESSORS],
            clock: 0,
        }
    }

    /// `current` s'exécute sur le processeur `cpu` ; `idle` y tournera quand
    /// rien d'autre n'est prêt pour lui.
    ///
    /// # Safety
    /// Les deux threads sont valides pour toute la vie de l'ordonnanceur ;
    /// `cpu` < `MAX_PROCESSORS` n'ordonnance pas encore.
    pub unsafe fn start(&mut self, cpu: usize, current: *mut Thread, idle: *mut Thread) {
        self.idle[cpu] = idle;
        self.make_current(cpu, current);
    }

    /// `thread` est le thread idle du processeur `cpu`.
    pub fn is_idle(&self, cpu: usize, thread: *mut Thread) -> bool {
        self.idle[cpu] == thread
    }

    /// Les processeurs désignés pour examiner une commutation depuis l'appel
    /// précédent, un bit par numéro.
    pub fn take_pokes(&mut self) -> u32 {
        core::mem::take(&mut self.pokes)
    }

    /// `thread` devient prêt : en queue de la file de sa priorité, ou en tête
    /// s'il vient d'être préempté. `true` s'il désigne un processeur
    /// ([`take_pokes`](Self::take_pokes)) : un processeur inactif, ou un
    /// processeur dont il doit préempter le thread courant.
    ///
    /// # Safety
    /// `thread` est valide pour toute la vie de l'ordonnanceur ; il n'est ni
    /// courant ni déjà en file.
    pub unsafe fn ready(&mut self, thread: *mut Thread, front: bool) -> bool {
        // SAFETY: garanti par l'appelant.
        let (p, affinity, last) = unsafe {
            (*thread).tcb.state = ThreadState::Ready;
            (*thread).ready_since = self.clock;
            ((*thread).priority, (*thread).affinity, (*thread).processor)
        };
        let queue = &mut self.ready[usize::from(p)];
        // SAFETY: garanti par l'appelant ; un thread déjà en file arrête le
        // système (`ReadyQueue::push`).
        unsafe {
            if front {
                queue.push_front(thread);
            } else {
                queue.push(thread);
            }
        }
        self.summary |= 1 << p;
        match self.target(p, affinity, last) {
            Some(cpu) => {
                self.pokes |= 1 << cpu;
                true
            }
            None => false,
        }
    }

    /// Le processeur que désigne un thread prêt de priorité `p` et
    /// d'affinité `affinity`, qui s'est exécuté en dernier sur `last` : un
    /// processeur inactif (`last` d'abord), qui n'est plus inactif pour les
    /// suivants ; sinon celui dont le thread courant est le moins prioritaire,
    /// s'il l'est moins que `p`. Un processeur désigné compte pour les
    /// suivants avec la priorité du thread qui l'a désigné
    /// ([`preempting`](Self::preempting)), jusqu'à ce qu'il examine sa
    /// commutation.
    fn target(&mut self, p: u8, affinity: u32, last: u32) -> Option<usize> {
        let idle = self.idle_set & affinity;
        let cpu = if idle != 0 {
            let cpu = if idle & (1 << last) != 0 { last } else { idle.trailing_zeros() };
            self.idle_set &= !(1 << cpu);
            cpu as usize
        } else {
            (0..MAX_PROCESSORS)
                .filter(|&cpu| affinity & (1 << cpu) != 0 && !self.current[cpu].is_null())
                .map(|cpu| (cpu, priority(self.current[cpu]).max(self.preempting[cpu])))
                .filter(|&(_, current)| current < p)
                .min_by_key(|&(_, current)| current)
                .map(|(cpu, _)| cpu)?
        };
        self.preempting[cpu] = self.preempting[cpu].max(p);
        Some(cpu)
    }

    /// `thread` sort d'une attente, réveillé avec le relèvement `increment`, et
    /// devient prêt ([`ready`](Self::ready)). Si le relèvement élève sa priorité
    /// ([`wait_boost`]), il reçoit un quantum neuf ; sinon l'attente coûte une
    /// unité de son quantum, dont la fin fait décroître sa priorité ([`decay`]).
    /// `true` s'il désigne un processeur.
    ///
    /// # Safety
    /// Comme [`ready`](Self::ready).
    pub unsafe fn ready_unwaited(&mut self, thread: *mut Thread, increment: u8) -> bool {
        // SAFETY: garanti par l'appelant ; hors file, la priorité peut changer.
        unsafe {
            if (*thread).starvation_boost {
                // Il a attendu : le relèvement contre la famine a servi.
                end_quantum(thread);
            }
            let (base, current) = ((*thread).base_priority, (*thread).priority);
            let boosted = wait_boost(base, current, increment);
            if boosted > current {
                (*thread).priority = boosted;
                (*thread).quantum = QUANTUM;
            } else {
                (*thread).quantum -= 1;
                if (*thread).quantum <= 0 {
                    end_quantum(thread);
                }
            }
            self.ready(thread, false)
        }
    }

    /// KeSetBasePriorityThread : la priorité de base de `thread` devient
    /// `base`. Sa priorité courante la suit, avec le relèvement qu'il avait
    /// au-dessus de l'ancienne (sans dépasser 15 pour une base variable, et
    /// sans relèvement pour une base temps réel) ; un thread prêt change de
    /// file. `true` s'il faut examiner une commutation, sur le processeur
    /// désigné : le thread prêt passe devant un thread courant, ou un thread
    /// courant passe sous un thread prêt.
    ///
    /// # Safety
    /// `thread` est un thread de l'ordonnanceur ; `base` < [`PRIORITY_LEVELS`].
    pub unsafe fn set_base_priority(&mut self, thread: *mut Thread, base: u8) -> bool {
        // SAFETY: guaranteed by the caller.
        unsafe {
            let (old_base, current) = ((*thread).base_priority, (*thread).priority);
            let priority = if base >= LOW_REALTIME_PRIORITY {
                base
            } else {
                (base + current.saturating_sub(old_base)).min(LOW_REALTIME_PRIORITY - 1)
            };
            (*thread).base_priority = base;
            if priority == current {
                return false;
            }
            if (*thread).tcb.state == ThreadState::Ready {
                self.unready(thread);
                (*thread).priority = priority;
                self.ready(thread, false)
            } else {
                (*thread).priority = priority;
                let cpu = (*thread).processor as usize;
                let preempt = (*thread).tcb.state == ThreadState::Running
                    && self.current[cpu] == thread
                    && self.highest_for(cpu).is_some_and(|best| best > priority);
                if preempt {
                    self.pokes |= 1 << cpu;
                }
                preempt
            }
        }
    }

    /// L'affinité de `thread` devient `affinity`, qui contient un processeur
    /// qui ordonnance : un thread prêt désigne à nouveau un processeur ; le
    /// processeur d'un thread courant qu'elle exclut est désigné, et le thread
    /// le quitte à son prochain examen ([`dispatch`](Self::dispatch)).
    ///
    /// # Safety
    /// `thread` est un thread de l'ordonnanceur.
    pub unsafe fn set_affinity(&mut self, thread: *mut Thread, affinity: u32) {
        // SAFETY: guaranteed by the caller.
        unsafe {
            (*thread).affinity = affinity;
            match (*thread).tcb.state {
                ThreadState::Ready => {
                    self.unready(thread);
                    self.ready(thread, false);
                }
                ThreadState::Running => {
                    let cpu = (*thread).processor as usize;
                    if self.current[cpu] == thread && affinity & (1 << cpu) == 0 {
                        self.pokes |= 1 << cpu;
                    }
                }
                _ => {}
            }
        }
    }

    /// Retire de sa file un thread prêt.
    ///
    /// # Safety
    /// `thread` est valide ; s'il est en file, c'est dans une file de cet
    /// ordonnanceur.
    pub unsafe fn unready(&mut self, thread: *mut Thread) {
        // SAFETY: garanti par l'appelant ; la priorité d'un thread ne change pas
        // tant qu'il est en file : c'est celle de sa file.
        unsafe {
            let p = usize::from((*thread).priority);
            self.ready[p].remove(thread);
            if self.ready[p].is_empty() {
                self.summary &= !(1 << p);
            }
        }
    }

    /// Priorité du plus prioritaire des threads prêts que le processeur `cpu`
    /// peut prendre.
    fn highest_for(&self, cpu: usize) -> Option<u8> {
        let mut summary = self.summary;
        while summary != 0 {
            let p = 31 - summary.leading_zeros() as usize;
            if self.ready[p].iter().any(|thread| eligible(thread, cpu)) {
                return Some(p as u8);
            }
            summary &= !(1 << p);
        }
        None
    }

    /// Sort de sa file le plus prioritaire des threads prêts que le processeur
    /// `cpu` peut prendre, le premier venu de sa priorité.
    fn pop_highest(&mut self, cpu: usize) -> Option<*mut Thread> {
        let p = usize::from(self.highest_for(cpu)?);
        let thread = self.ready[p].iter().find(|&thread| eligible(thread, cpu))?;
        // SAFETY: un thread prêt de la file `p`, valide.
        unsafe { self.unready(thread) };
        Some(thread)
    }

    fn make_current(&mut self, cpu: usize, thread: *mut Thread) -> *mut Thread {
        // SAFETY: l'ordonnanceur ne tient que des threads valides.
        unsafe {
            (*thread).tcb.state = ThreadState::Running;
            (*thread).processor = cpu as u32;
        }
        self.current[cpu] = thread;
        self.preempting[cpu] = 0;
        if thread == self.idle[cpu] {
            self.idle_set |= 1 << cpu;
        } else {
            self.idle_set &= !(1 << cpu);
        }
        thread
    }

    /// Le thread courant du processeur `cpu` le cède (il attend, ou se
    /// termine) : le plus prioritaire des threads prêts pour `cpu` devient
    /// courant, ou idle.
    pub fn select_next(&mut self, cpu: usize) -> *mut Thread {
        let next = self.pop_highest(cpu).unwrap_or(self.idle[cpu]);
        self.make_current(cpu, next)
    }

    /// Le thread courant du processeur `cpu` cède le reste de son quantum
    /// (Sleep(0) : KeDelayExecutionThread d'un intervalle nul) à un thread
    /// prêt de sa priorité que `cpu` peut prendre : s'il y en a un, le courant
    /// finit son quantum ([`end_quantum`] : un quantum neuf, et sa priorité
    /// perd un niveau, ou revient à sa base après un relèvement contre la
    /// famine), passe en queue de sa file (il peut désigner un autre
    /// processeur), et le premier de la file devient courant ; sinon rien ne
    /// change (`None`).
    ///
    /// Comme NtYieldExecution de ReactOS, qui recalcule la priorité du thread
    /// qui cède (KiComputeNewPriority). Avec un quantum neuf seul, des threads
    /// relevés qui se cédaient le processeur ne finissaient aucun quantum et
    /// gardaient leur relèvement : un thread prêt de leur base attendait le
    /// relèvement contre la famine, 4 à 5 s (smp-count, 2026-12-22).
    pub fn yield_to_equal(&mut self, cpu: usize) -> Option<*mut Thread> {
        let cur = self.current[cpu];
        if cur == self.idle[cpu] {
            return None;
        }
        let p = priority(cur);
        if !self.ready[usize::from(p)].iter().any(|thread| eligible(thread, cpu)) {
            return None;
        }
        let next = self.pop_highest(cpu)?;
        // SAFETY: l'ordonnanceur ne tient que des threads valides ; le thread
        // courant n'est dans aucune file, sa priorité peut changer.
        unsafe {
            end_quantum(cur);
            self.ready(cur, false);
        }
        Some(self.make_current(cpu, next))
    }

    /// Interruption DISPATCH du processeur `cpu`, `ticks` d'horloge après la
    /// précédente : le prochain thread s'il faut commuter, le courant étant
    /// remis en file. Seul le processeur de démarrage avance l'horloge de
    /// l'ordonnanceur. Un thread courant que son affinité exclut de `cpu` le
    /// quitte.
    pub fn dispatch(&mut self, cpu: usize, ticks: u32) -> Option<*mut Thread> {
        if cpu == 0 {
            self.clock += u64::from(ticks);
        }
        // It examines its switch: what designated it is in the queues.
        self.preempting[cpu] = 0;
        let cur = self.current[cpu];
        if cur == self.idle[cpu] {
            let Some(next) = self.pop_highest(cpu) else {
                // Désigné pour un thread qu'un autre processeur a pris.
                self.idle_set |= 1 << cpu;
                return None;
            };
            return Some(self.make_current(cpu, next));
        }
        // SAFETY: l'ordonnanceur ne tient que des threads valides ; le thread
        // courant n'est dans aucune file, sa priorité peut changer.
        let expired = unsafe {
            let used = i32::try_from(ticks).unwrap_or(i32::MAX).saturating_mul(QUANTUM_UNITS_PER_TICK);
            (*cur).quantum = (*cur).quantum.saturating_sub(used);
            let expired = (*cur).quantum <= 0;
            if expired {
                end_quantum(cur);
            }
            (*cur).quantum_use.charges += u64::from(ticks > 0);
            (*cur).quantum_use.whole += u64::from(ticks >= QUANTUM_TICKS);
            (*cur).quantum_use.ends += u64::from(expired);
            expired
        };
        if !eligible(cur, cpu) {
            let next = self.pop_highest(cpu).unwrap_or(self.idle[cpu]);
            // SAFETY: le thread courant est valide, et n'est pas en file.
            unsafe { self.ready(cur, !expired) };
            return Some(self.make_current(cpu, next));
        }
        let best = self.highest_for(cpu)?;
        if best > priority(cur) || (expired && best == priority(cur)) {
            let next = self.pop_highest(cpu)?;
            // SAFETY: le thread courant est valide, et n'est pas en file.
            unsafe { self.ready(cur, !expired) };
            Some(self.make_current(cpu, next))
        } else {
            None
        }
    }

    /// Relève les threads affamés : ceux de priorité variable, sous 15, prêts
    /// depuis au moins `threshold` ticks passent à 15 pour un double quantum,
    /// au bout duquel ils reviennent à leur base. Au plus [`STARVATION_BOOSTS`]
    /// par appel, les moins prioritaires d'abord ; toutes les files sont
    /// examinées, chacune jusqu'au bout. `true` si l'un d'eux désigne un
    /// processeur.
    pub fn scan_starved(&mut self, threshold: u64) -> bool {
        let mut starved = [ptr::null_mut(); STARVATION_BOOSTS];
        let mut found = 0;
        'scan: for queue in &self.ready[1..usize::from(LOW_REALTIME_PRIORITY - 1)] {
            for thread in queue.iter() {
                // SAFETY: l'ordonnanceur ne tient que des threads valides.
                let since = unsafe { (*thread).ready_since };
                if self.clock.saturating_sub(since) >= threshold {
                    starved[found] = thread;
                    found += 1;
                    if found == STARVATION_BOOSTS {
                        break 'scan;
                    }
                }
            }
        }
        let mut preempt = false;
        for &thread in &starved[..found] {
            // SAFETY: un thread prêt de ces files, valide ; retiré de sa file
            // avant de changer de priorité.
            unsafe {
                self.unready(thread);
                (*thread).priority = LOW_REALTIME_PRIORITY - 1;
                (*thread).quantum = 2 * QUANTUM;
                (*thread).starvation_boost = true;
                preempt |= self.ready(thread, false);
            }
        }
        preempt
    }
}

/// `thread`, que tient l'ordonnanceur, peut s'exécuter sur le processeur
/// `cpu`.
fn eligible(thread: *mut Thread, cpu: usize) -> bool {
    // SAFETY: l'ordonnanceur ne tient que des threads valides.
    unsafe { (*thread).affinity & (1 << cpu) != 0 }
}

/// Fin du quantum d'un thread qui n'est dans aucune file : quantum neuf, et sa
/// priorité perd un niveau ([`decay`]), ou revient à sa base après un
/// relèvement contre la famine.
///
/// # Safety
/// `thread` est valide et n'est dans aucune file.
unsafe fn end_quantum(thread: *mut Thread) {
    // SAFETY: garanti par l'appelant.
    unsafe {
        (*thread).quantum = QUANTUM;
        let base = (*thread).base_priority;
        (*thread).priority = if (*thread).starvation_boost { base } else { decay(base, (*thread).priority) };
        (*thread).starvation_boost = false;
    }
}

/// Priorité courante d'un thread réveillé par un signal de relèvement
/// `increment` : sa base plus `increment` pour une priorité variable, bornée à
/// 15, si c'est plus que sa priorité `current` ; un thread temps réel garde la
/// sienne.
pub fn wait_boost(base: u8, current: u8, increment: u8) -> u8 {
    if base >= LOW_REALTIME_PRIORITY {
        return current;
    }
    let boosted = base.saturating_add(increment).min(LOW_REALTIME_PRIORITY - 1);
    current.max(boosted)
}

/// Priorité courante à la fin d'un quantum : un niveau de moins, jusqu'à la base.
pub fn decay(base: u8, current: u8) -> u8 {
    current.saturating_sub(1).max(base)
}

/// Priorité d'un thread que tient l'ordonnanceur (valide).
fn priority(thread: *mut Thread) -> u8 {
    // SAFETY: l'ordonnanceur ne tient que des threads valides.
    unsafe { (*thread).priority }
}

// ── Ordonnanceur du noyau ────────────────────────────────────────────────────

/// La table des threads du noyau, sous le verrou dispatcher.
struct ThreadTableCell(UnsafeCell<ThreadTable>);

// SAFETY: la table n'est touchée que verrou dispatcher tenu (voir `threads`).
unsafe impl Sync for ThreadTableCell {}

static THREADS: ThreadTableCell = ThreadTableCell(UnsafeCell::new(ThreadTable::new()));

/// La table des threads, le temps d'un appel de méthode.
///
/// # Safety
/// Verrou dispatcher tenu.
unsafe fn threads() -> *mut ThreadTable {
    THREADS.0.get()
}

/// L'ordonnancement commun aux processeurs, sous le verrou dispatcher.
struct SchedulerCell(UnsafeCell<Scheduler>);

// SAFETY: l'ordonnancement n'est touché que verrou dispatcher tenu (voir
// `sched`).
unsafe impl Sync for SchedulerCell {}

static SCHEDULER: SchedulerCell = SchedulerCell(UnsafeCell::new(Scheduler::new()));

/// L'ordonnancement. Chaque accès crée une référence qui ne vit que le temps
/// d'un appel de méthode : jamais à travers un appel au dispatcher, qui peut
/// revenir ici (`KePlatform::ready_thread`).
///
/// # Safety
/// Verrou dispatcher tenu.
unsafe fn sched() -> *mut Scheduler {
    SCHEDULER.0.get()
}

/// Le numéro du processeur courant, verrou dispatcher tenu : à
/// DISPATCH_LEVEL, le thread ne change pas de processeur.
fn this_cpu() -> usize {
    hal::pcr::current_number() as usize
}

/// Demande aux processeurs que l'ordonnanceur a désignés d'examiner une
/// commutation ([`request_reschedule_on`]).
///
/// # Safety
/// Verrou dispatcher tenu.
unsafe fn send_pokes() {
    // SAFETY: garanti par l'appelant.
    let mut pokes = unsafe { (*sched()).take_pokes() };
    while pokes != 0 {
        let cpu = pokes.trailing_zeros() as usize;
        pokes &= pokes - 1;
        request_reschedule_on(cpu);
    }
}

/// Le thread courant, lu dans le KPCR en une instruction
/// (`hal::pcr::current_thread`) : un thread qui change de processeur se lit
/// toujours lui-même. Seule une commutation le change ; lu sans verrou.
fn current_thread() -> *mut Thread {
    hal::pcr::current_thread().cast()
}

/// TID du thread courant, sans verrou ni assertion (écran d'erreur fatale) ;
/// `None` avant `ke::init` ou sans thread courant (tests hôte).
///
/// # IRQL
/// Tout niveau.
pub fn try_current_tid() -> Option<usize> {
    prcb::try_current()?;
    let thread = current_thread();
    // SAFETY: le thread courant vit tant qu'il s'exécute, donc pendant cet appel.
    (!thread.is_null()).then(|| unsafe { (*thread).tid })
}

/// Commutations effectuées depuis le démarrage (statistiques, auto-tests).
static CONTEXT_SWITCHES: AtomicU64 = AtomicU64::new(0);

/// Les fins de quantum de deux threads de même priorité qui calculent sans
/// attendre (ADR-028), d'après ce que l'horloge leur a imputé, ajouté
/// ([`quantum_account`]). Le quantum est de deux ticks :
/// - un passage qui en impute deux ou plus finit toujours un quantum, et un
///   seul ;
/// - un passage qui en impute un seul entame un quantum entier, ou finit un
///   quantum entamé, celui du premier thread compris : un sur deux au plus,
///   arrondi au-dessus ;
/// - un quantum entamé finit au passage suivant : au moins une fin tous les
///   deux passages.
///
/// Sur un hôte chargé, un passage impute plusieurs ticks : moins de fins par
/// tick, jamais par passage. Les interruptions d'horloge ne comptent pas les
/// passages : plusieurs peuvent venir avant un seul (l'auto-test du quantum de
/// `smoke`).
///
/// # IRQL
/// Tout niveau.
pub fn spinning_quantum_ends(used: QuantumUse) -> core::ops::RangeInclusive<u64> {
    const { assert!(QUANTUM_TICKS == 2) };
    let QuantumUse { charges, whole, .. } = used;
    whole.max(charges / 2)..=whole + (charges - whole).div_ceil(2)
}

/// Un relevé de l'horloge et des quanta à un même instant ([`quantum_account`]).
#[derive(Clone, Copy, Debug)]
pub struct QuantumAccount {
    /// Le temps d'interruption (`hal::timer::interrupt_time`), en unités de
    /// 100 ns.
    pub time: u64,
    /// Les ticks de 10 ms imputés depuis le démarrage, au thread idle compris.
    pub ticks: u64,
    /// Les commutations depuis le démarrage.
    pub switches: u64,
    /// Ce qui a été imputé aux threads demandés, ajouté.
    pub used: QuantumUse,
}

/// Relève l'horloge et le quantum des threads `tids`, interruptions masquées.
/// Sous DISPATCH_LEVEL, aucun tick fini n'attend alors d'être imputé : entre
/// deux relevés, les ticks imputés sont ceux du temps
/// (`hal::timer::ticks_completed`), exactement.
///
/// # IRQL
/// < DISPATCH_LEVEL, avant le démarrage des autres processeurs.
pub fn quantum_account(tids: &[usize]) -> QuantumAccount {
    // SAFETY: verrou tenu de acquire à release ; un thread enregistré est valide.
    let read = || unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        let mut used = QuantumUse::default();
        for &tid in tids {
            let t = (*threads()).get(tid);
            if !t.is_null() {
                used.charges += (*t).quantum_use.charges;
                used.whole += (*t).quantum_use.whole;
                used.ends += (*t).quantum_use.ends;
            }
        }
        let account = QuantumAccount {
            time: hal::timer::interrupt_time(),
            ticks: (*sched()).clock,
            switches: context_switches(),
            used,
        };
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
        account
    };
    x86_64::instructions::interrupts::without_interrupts(read)
}

/// Les priorités que peut montrer un thread réveillé un niveau au-dessus de
/// `waker`, la priorité du thread qui l'a réveillé, avec une base un niveau
/// au-dessous, une fois que celui-ci a repris le processeur ; les deux
/// calculent sans attendre, et `charged` interruptions d'horloge ont imputé le
/// quantum depuis le réveil (`hal::timer::tick_interrupts`).
/// - Le thread réveillé garde le processeur jusqu'à la fin de son quantum, qui
///   lui retire un niveau : il est à `waker`.
/// - Il ne tombe à sa base qu'à une seconde fin de quantum. Il doit d'abord
///   reprendre le processeur, donc l'autre thread finir le sien : trois fins,
///   et chacune demande une interruption, quel que soit le nombre de ticks
///   qu'une interruption tardive impute.
///
/// Un thread qui perdrait deux niveaux d'un coup serait à sa base après une ou
/// deux interruptions (l'auto-test des relèvements de `smoke`).
///
/// # IRQL
/// Tout niveau.
pub fn decayed_boost(waker: u8, charged: u64) -> core::ops::RangeInclusive<u8> {
    const ENDS_TO_BASE: u64 = 3;
    let lowest = if charged < ENDS_TO_BASE { waker } else { waker - 1 };
    lowest..=waker
}

/// Nombre de commutations depuis le démarrage.
///
/// # IRQL
/// Tout niveau.
pub fn context_switches() -> u64 {
    CONTEXT_SWITCHES.load(Ordering::Relaxed)
}

/// Demande l'examen d'une commutation à la prochaine interruption DISPATCH de
/// ce processeur : aussitôt sous DISPATCH_LEVEL avec les interruptions
/// actives, sinon quand l'IRQL redescend.
///
/// # IRQL
/// Tout niveau, ISR comprise ; à DISPATCH_LEVEL ou plus, ou interruptions
/// masquées, pour qu'il s'agisse du processeur où l'appelant s'exécute.
pub fn request_reschedule() {
    prcb::current().reschedule.store(true, Ordering::Release);
    hal::irql::request_dispatch();
}

/// Demande l'examen d'une commutation au processeur `cpu` : celui-ci par
/// [`request_reschedule`], un autre par une IPI (`hal::ipi`), qui le tire
/// aussi d'un `hlt`.
///
/// # IRQL
/// DISPATCH_LEVEL ou plus.
pub(crate) fn request_reschedule_on(cpu: usize) {
    prcb::of(cpu).reschedule.store(true, Ordering::Release);
    hal::ipi::request_dispatch_on(cpu as u32);
}

/// Consomme une demande d'examen (`ke::dpc::ki_dispatch_interrupt`).
pub(crate) fn take_reschedule() -> bool {
    prcb::current().reschedule.swap(false, Ordering::AcqRel)
}

/// Partie ordonnancement de l'interruption d'horloge (`ke::clock`) : `ticks`
/// ticks de 10 ms à imputer au quantum du thread courant.
///
/// # IRQL
/// Dans l'ISR d'horloge.
pub(crate) fn clock_tick(ticks: u32) {
    prcb::current().clock_ticks.fetch_add(ticks, Ordering::Relaxed);
    request_reschedule();
}

/// Commute de `old` vers `new`, qui vient de devenir courant : marque `old`
/// SwapBusy, relâche le verrou dispatcher juste avant de changer de pile, en
/// restant à DISPATCH_LEVEL, puis attend que `new` ne soit plus SwapBusy :
/// qu'un autre processeur qui le quittait ait quitté sa pile. Revient quand
/// `old` est repris, à DISPATCH_LEVEL, verrou non tenu.
///
/// # Safety
/// Verrou dispatcher tenu, à DISPATCH_LEVEL ; `old` est le thread qui
/// s'exécute ; `new` est un autre thread enregistré.
unsafe fn switch_to(old: *mut Thread, new: *mut Thread) {
    // SAFETY: garanti par l'appelant ; à DISPATCH_LEVEL, le thread reste sur
    // ce processeur jusqu'à la commutation, faite interruptions masquées.
    // Marqué SwapBusy avant que le verrou tombe, `old` n'est repris ailleurs,
    // et sa pile n'est rendue, qu'une fois quittée.
    unsafe {
        if (*new).user_mode {
            // Interrupts and system calls from user mode land on its own
            // kernel stack, so a system call can block or be preempted.
            hal::gdt::set_kernel_stack_top((*new).kernel_stack_top);
            hal::sysenter::set_entry_stack((*new).kernel_stack_top);
            hal::gdt::set_teb_base((*new).teb);
        }
        let pcr = hal::pcr::current();
        pcr.set_teb((*new).teb);
        pcr.set_thread(new.cast());
        ki_request_pending_apcs(new);
        swap_busy(old).store(1, Ordering::Relaxed);
        CONTEXT_SWITCHES.fetch_add(1, Ordering::Relaxed);
        DISPATCHER_LOCK.unlock();
        x86_64::instructions::interrupts::without_interrupts(|| {
            // Its FPU state is saved, and its stack left, once its flag is 0.
            wait_switched_out(new);
            // ADR-009 : l'état FPU suit chaque thread, sans commutation
            // paresseuse. Le noyau, compilé sans SSE, ne touche plus ces
            // registres d'ici la reprise de `new`.
            hal::fpu::save(ptr::addr_of_mut!((*old).fpu));
            hal::fpu::restore(ptr::addr_of!((*new).fpu));
            load_directory_table_base((*new).directory_table_base);
            context_switch_raw(ptr::addr_of_mut!((*old).ctx), ptr::addr_of!((*new).ctx))
        });
        // `old` est repris.
    }
}

/// Le drapeau SwapBusy de `thread` (`KContext::swap_busy`).
///
/// # Safety
/// `thread` est valide pendant l'usage de la référence.
unsafe fn swap_busy<'a>(thread: *mut Thread) -> &'a AtomicU64 {
    // SAFETY: un `u64` aligné d'un thread valide (contrat) ; hors de
    // `context_switch_raw`, qui le remet à 0 en une écriture, il n'est lu et
    // écrit que par cet atomique.
    unsafe { AtomicU64::from_ptr(ptr::addr_of_mut!((*thread).ctx.swap_busy)) }
}

/// Attend qu'aucun processeur ne quitte plus `thread` (SwapBusy à 0), en
/// servant les IPI : le processeur qui le quitte peut attendre un TLB
/// shootdown de celui-ci.
///
/// # Safety
/// `thread` est valide pendant l'attente.
unsafe fn wait_switched_out(thread: *mut Thread) {
    // SAFETY: garanti par l'appelant.
    while unsafe { swap_busy(thread) }.load(Ordering::Acquire) != 0 {
        hal::ipi::poll();
        core::hint::spin_loop();
    }
}

/// Charge `directory` dans CR3 s'il n'y est pas déjà (changer CR3 vide le TLB
/// des pages non globales), enregistré d'abord dans le KPCR : les TLB
/// shootdowns de ses pages visent ce processeur (`hal::tlb`).
fn load_directory_table_base(directory: u64) {
    // SAFETY: `directory` est la PML4 d'un espace vivant, dont la moitié
    // haute est celle du système : le code, les données et les piles du noyau
    // y restent projetés.
    unsafe { hal::tlb::load_directory(directory) };
}

/// `thread` va s'exécuter sur ce processeur, qu'il reprenne ou démarre, avec
/// des APC noyau en attente : l'interruption APC, demandée pour ce
/// processeur, les livrera quand il passera sous APC_LEVEL. Un thread
/// utilisateur qui démarre y passe avant sa première instruction du mode
/// utilisateur (`hal::ring3`).
///
/// # Safety
/// Verrou dispatcher tenu ; `thread` est valide et devient le thread courant
/// de ce processeur.
unsafe fn ki_request_pending_apcs(thread: *mut Thread) {
    // SAFETY: garanti par l'appelant.
    if unsafe { (*thread).tcb.kernel_apc_pending } {
        hal::irql::request_apc();
    }
}

/// La plateforme du dispatcher dans le noyau : cet ordonnanceur, la roue de
/// timers de `ke::timer` et l'IRQL de `hal::irql`.
pub struct KePlatform;

// SAFETY: chaque méthode respecte le contrat du trait : `ready_thread` met le
// thread en file, `swap_thread` relâche le verrou et ne revient qu'au thread
// repris, à DISPATCH_LEVEL ; les timers sont ceux de `ke::timer`, qui tient
// `header.inserted`.
unsafe impl Platform for KePlatform {
    fn current_thread() -> *mut KThread {
        // `tcb` est le premier champ d'un `Thread` `#[repr(C)]`.
        current_thread().cast()
    }

    unsafe fn ready_thread(thread: *mut KThread, increment: u8) {
        let t = thread.cast::<Thread>();
        // SAFETY: verrou tenu ; tout `KThread` du noyau est le `tcb` d'un `Thread`
        // enregistré, qui attendait : il n'est dans aucune file.
        unsafe {
            (*sched()).ready_unwaited(t, increment);
            send_pokes();
        }
    }

    unsafe fn swap_thread() {
        let old = current_thread();
        // SAFETY: verrou tenu (contrat du trait) ; le thread courant attend, il
        // n'est donc dans aucune file : le suivant est un autre thread.
        unsafe {
            let next = (*sched()).select_next(this_cpu());
            switch_to(old, next);
        }
    }

    unsafe fn yield_execution(old_irql: Irql) {
        let old = current_thread();
        // SAFETY: verrou tenu (contrat du trait) ; le thread courant s'exécute,
        // il n'est dans aucune file : le suivant, s'il y en a un, est un autre
        // thread.
        unsafe {
            match (*sched()).yield_to_equal(this_cpu()) {
                Some(next) => {
                    send_pokes();
                    switch_to(old, next);
                    hal::irql::lower(old_irql);
                }
                None => DISPATCHER_LOCK.release::<KePlatform>(old_irql),
            }
        }
    }

    unsafe fn insert_timer(timer: *mut KTimer, due_time: i64) -> bool {
        // SAFETY: contrat du trait.
        unsafe { crate::timer::ki_insert_timer(timer, due_time) }
    }

    unsafe fn cancel_timer(timer: *mut KTimer) {
        // SAFETY: contrat du trait.
        unsafe { crate::timer::ki_cancel_timer(timer) };
    }

    fn raise_irql(new: Irql) -> Irql {
        hal::irql::raise(new)
    }

    fn lower_irql(new: Irql) {
        hal::irql::lower(new)
    }

    fn request_apc_interrupt() {
        hal::irql::request_apc();
    }

    unsafe fn request_remote_apc_interrupt(thread: *mut KThread) {
        // SAFETY: contrat du trait ; `tcb` est le premier champ d'un `Thread`.
        let cpu = unsafe { (*thread.cast::<Thread>()).processor };
        hal::ipi::request_apc_on(cpu);
    }
}

/// Initialise l'ordonnanceur du processeur de démarrage : le code en cours
/// devient le thread de démarrage (TID 0, priorité normale), et le thread idle
/// (TID 1) est créé sur la pile `idle_stack_top` ; branche l'expiration des
/// timers. Le KPRCB de ce processeur est déjà enregistré (`ke::init`).
///
/// # Safety
/// `idle_stack_top` est le haut, aligné sur 16 octets, d'une pile noyau projetée
/// et réservée au thread idle pour toute la vie du système.
///
/// # IRQL
/// PASSIVE_LEVEL, interruptions masquées, une seule fois.
pub unsafe fn init(idle_stack_top: u64) {
    #[cfg(target_os = "none")]
    SYSTEM_DIRECTORY.store(x86_64::registers::control::Cr3::read_raw().0.start_address().as_u64(), Ordering::Relaxed);
    let boot = Thread::create(NORMAL_PRIORITY, KContext::default(), false, 0, None);
    let idle = Thread::create(
        IDLE_PRIORITY,
        KContext::initial(idle_stack_top, idle_thread_main as *const () as u64),
        false,
        0,
        None,
    );
    let storage = ThreadTable::storage(0).expect("thread table");
    // SAFETY: rien d'autre n'utilise encore l'ordonnanceur ; verrou tenu de
    // acquire à release.
    let unused = unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        let table = &mut *threads();
        assert!(table.get(0).is_null(), "scheduler initialised twice");
        let unused = table.grow(storage);
        table.register(boot).expect("thread table");
        table.register(idle).expect("thread table");
        (*boot).affinity = BOOT_PROCESSOR;
        (*idle).affinity = BOOT_PROCESSOR;
        (*sched()).start(0, boot, idle);
        hal::pcr::current().set_thread(boot.cast());
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
        unused
    };
    drop(unused);
    crate::timer::init::<KePlatform>();
    hal::timer::set_processor_clock_hook(Some(processor_clock));
    hal::nmi::set_describer(describe_processor);
    log::info!("Ke scheduler: initialised (boot TID=0, idle TID=1, {} priorities)", PRIORITY_LEVELS);
}

/// L'horloge d'un processeur autre que celui du démarrage
/// (`hal::timer::set_processor_clock_hook`) : `ticks` ticks de 10 ms à
/// imputer au quantum de son thread courant, une fois qu'il ordonnance.
///
/// # IRQL
/// Dans l'ISR d'horloge de ce processeur.
fn processor_clock(ticks: u32) {
    if ticks > 0 {
        crate::watchdog::other_processor_tick();
    }
    if prcb::try_current().is_some() && !current_thread().is_null() {
        clock_tick(ticks);
    }
}

/// Le processeur `number`, démarré (`ntoskrnl::smp`), entre dans
/// l'ordonnancement : son KPRCB est enregistré, et le code en cours devient
/// son thread idle, qui ne revient pas.
///
/// # Panics
/// Si la mémoire manque pour son thread idle.
///
/// # Safety
/// Une fois par processeur, sur lui, `number` étant son numéro, après
/// [`init`] ; sur une pile noyau qu'il garde pour toujours.
///
/// # IRQL
/// PASSIVE_LEVEL, interruptions masquées.
pub unsafe fn run_processor(number: u32) -> ! {
    prcb::init_processor(number);
    let idle = Thread::create(IDLE_PRIORITY, KContext::default(), false, 0, None);
    // SAFETY: un thread neuf ; le verrou, pris par `register_locked`, est
    // tenu jusqu'au release.
    unsafe {
        (*idle).affinity = 1 << number;
        hal::pcr::current().set_thread(idle.cast());
        let (_, old_irql) =
            register_locked(idle).unwrap_or_else(|| panic!("no memory for the idle thread of processor {number}"));
        (*sched()).start(number as usize, idle, idle);
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
    }
    log::info!("[smp] processor {number} schedules");
    idle_loop()
}

/// Prend le verrou dispatcher et enregistre `t` ([`ThreadTable::register`]) ;
/// si la table est pleine, la fait grandir hors du verrou, puis recommence.
/// Rend le TID, verrou tenu, avec l'IRQL d'avant, à rendre à `release` ; ou
/// `None`, verrou relâché, si la mémoire manque.
///
/// # Safety
/// `t` est un thread neuf, valide pour toujours s'il est enregistré.
///
/// # IRQL
/// PASSIVE_LEVEL (alloue).
unsafe fn register_locked(t: *mut Thread) -> Option<(usize, Irql)> {
    loop {
        // SAFETY: verrou tenu de chaque acquire au release qui le suit, ou
        // rendu tenu à l'appelant ; `t` est valide (contrat).
        let unused = unsafe {
            let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
            if let Some(tid) = (*threads()).register(t) {
                return Some((tid, old_irql));
            }
            let capacity = (*threads()).capacity();
            DISPATCHER_LOCK.release::<KePlatform>(old_irql);
            let storage = ThreadTable::storage(capacity)?;
            let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
            let unused = (*threads()).grow(storage);
            DISPATCHER_LOCK.release::<KePlatform>(old_irql);
            unused
        };
        drop(unused);
    }
}

/// Enregistre `t` et le rend prêt ; il préempte l'appelant à la libération du
/// verrou s'il est plus prioritaire. Son TID va dans `published`, s'il y en a
/// un, avant qu'il soit prêt : il peut s'exécuter, et finir, avant que
/// l'appelant reprenne. Libère `t` si la mémoire manque pour agrandir la
/// table.
///
/// # IRQL
/// PASSIVE_LEVEL.
fn start_thread(t: *mut Thread, published: Option<&AtomicUsize>, ready: bool) -> Option<usize> {
    // SAFETY: `t` est un thread neuf, valide pour toujours s'il est enregistré.
    let Some((tid, old_irql)) = (unsafe { register_locked(t) }) else {
        // SAFETY: jamais enregistré : personne d'autre ne le connaît.
        drop(unsafe { Box::from_raw(t) });
        return None;
    };
    // SAFETY: verrou tenu depuis l'enregistrement, jusqu'au release ; `t` est
    // enregistré, ni courant ni en file.
    unsafe {
        if let Some(slot) = published {
            slot.store(tid, Ordering::Release);
        }
        if ready {
            (*sched()).ready(t, false);
            send_pokes();
        }
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
    }
    Some(tid)
}

/// Crée un thread noyau qui exécute `routine(context)` à la priorité
/// `priority`, sur la pile `stack_top`, puis se termine. Son TID, ou `None` si
/// la mémoire manque. S'il est plus prioritaire que l'appelant, il s'exécute
/// avant le retour.
///
/// # Safety
/// `stack_top` est le haut, aligné sur 16 octets, d'une pile noyau projetée,
/// réservée à ce thread et gardée pour toute sa vie ; `context` reste valide
/// tant que `routine` s'en sert.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub unsafe fn create_kernel_thread(
    stack_top: u64,
    priority: u8,
    routine: ThreadRoutine,
    context: *mut c_void,
) -> Option<usize> {
    // SAFETY: forwarded; l'espace du système vit toujours.
    unsafe { create_kernel_thread_in(SYSTEM_DIRECTORY.load(Ordering::Relaxed), stack_top, priority, routine, context) }
}

/// Comme [`create_kernel_thread`], dans l'espace d'adresses de base de
/// répertoire `directory_table_base` (un thread système dans un autre
/// processus).
///
/// # Safety
/// Comme [`create_kernel_thread`] ; l'espace reste vivant tant que le thread
/// s'exécute.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub unsafe fn create_kernel_thread_in(
    directory_table_base: u64,
    stack_top: u64,
    priority: u8,
    routine: ThreadRoutine,
    context: *mut c_void,
) -> Option<usize> {
    assert!((1..PRIORITY_LEVELS as u8).contains(&priority), "priority {priority} (0 is the idle thread's)");
    let ctx = KContext::initial(stack_top, ki_thread_startup as *const () as u64);
    let t = Thread::create(priority, ctx, false, 0, Some((routine, context)));
    // SAFETY: un thread neuf, encore inconnu de l'ordonnanceur. Le code des
    // threads noyau a été écrit pour un seul processeur : ils restent sur
    // celui du démarrage (ADR-029).
    unsafe {
        (*t).directory_table_base = directory_table_base;
        (*t).affinity = BOOT_PROCESSOR;
    }
    start_thread(t, None, true)
}

/// L'espace d'adresses où se trouvait le thread courant avant
/// [`ke_stack_attach`], à rendre à [`ke_unstack_detach`].
#[must_use = "the thread stays attached until ke_unstack_detach"]
pub struct AttachedAddressSpace {
    previous: u64,
}

/// KeStackAttachProcess : le thread courant passe dans l'espace d'adresses de
/// base de répertoire `directory_table_base`, où une commutation le garde,
/// jusqu'à [`ke_unstack_detach`].
///
/// # Safety
/// L'espace reste vivant jusqu'au détachement.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub unsafe fn ke_stack_attach(directory_table_base: u64) -> AttachedAddressSpace {
    AttachedAddressSpace { previous: set_current_directory(directory_table_base) }
}

/// KeUnstackDetachProcess : le thread courant revient dans l'espace d'avant
/// [`ke_stack_attach`].
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn ke_unstack_detach(attached: AttachedAddressSpace) {
    set_current_directory(attached.previous);
}

/// Le thread courant passe dans l'espace `directory` ; rend l'ancien.
fn set_current_directory(directory: u64) -> u64 {
    // SAFETY: verrou tenu de acquire à release ; le thread courant est valide.
    unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        let t = current_thread();
        let previous = (*t).directory_table_base;
        (*t).directory_table_base = directory;
        load_directory_table_base(directory);
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
        previous
    }
}

/// Premier code d'un thread noyau, où arrive sa première commutation (verrou
/// relâché, DISPATCH_LEVEL, interruptions masquées).
extern "C" fn ki_thread_startup() -> ! {
    x86_64::instructions::interrupts::enable();
    // Ses APC en attente, demandés par la commutation, partent ici.
    hal::irql::lower(Irql::Passive);
    // SAFETY: le thread courant est valide ; `start` ne change plus après sa
    // création.
    let start = unsafe { (*current_thread()).start };
    let (routine, context) = start.expect("kernel thread without a start routine");
    routine(context);
    terminate_current_thread();
    unreachable!("a terminated thread was resumed");
}

/// Ce qu'il faut pour lancer un thread utilisateur ([`create_user_thread`]).
#[derive(Clone, Copy, Debug)]
pub struct UserThreadStart {
    /// CR3 de l'espace d'adresses de son processus.
    pub directory_table_base: u64,
    /// Haut, aligné sur 16 octets, de sa pile noyau.
    pub kernel_stack_top: u64,
    /// EIP de départ, en mode utilisateur 32 bits.
    pub entry: u32,
    /// ESP de départ.
    pub stack: u32,
    /// Son TEB : la base de FS en mode utilisateur.
    pub teb: u32,
    /// Le thread de l'exécutif qui le possède ([`current_thread_owner`]).
    pub owner: *const c_void,
    /// Où Ke écrit son TID avant qu'il soit prêt (`start_thread`), car le
    /// thread peut s'exécuter, et finir, avant que `create_user_thread`
    /// revienne ; nul si personne n'en a besoin (l'ancien chargeur).
    pub tid: *const AtomicUsize,
    /// Prêt dès sa création ; sinon, il attend [`ready_new_thread`] (Ps lui
    /// met d'abord en file ce qu'il doit faire avant le mode utilisateur, la
    /// suspension d'un thread créé suspendu).
    pub ready: bool,
}

/// Enregistre un thread utilisateur (ring 3, 32 bits), prêt à s'exécuter dans
/// l'espace d'adresses `start.directory_table_base`.
///
/// Construit sur sa pile noyau la trame de `ring3_iretq_trampoline`, où arrive
/// sa première commutation :
///
/// ```text
///   [top-56]  adresse de reprise (écrite par la commutation)
///   [top-48]  sélecteur FS (TEB), dépilé dans RAX par le trampoline
///   [top-40]  EIP 32 bits  ┐
///   [top-32]  CS | 3       │
///   [top-24]  RFLAGS       ├─ trame d'IRETQ
///   [top-16]  ESP 32 bits  │
///   [top- 8]  SS | 3       ┘
/// ```
///
/// Chaque commutation vers lui pointe le descripteur du TEB sur `start.teb`
/// (`hal::gdt::set_teb_base`). La pile vient de Mm par l'appelant ; Ke n'en
/// alloue jamais. Son TID, ou `None` si la mémoire manque.
///
/// # Safety
/// `start.kernel_stack_top` est le haut, aligné sur 16 octets, d'une pile
/// noyau projetée d'au moins 4 Kio, réservée à ce thread et gardée jusqu'à sa
/// fin ; l'espace d'adresses reste vivant tant que le thread s'exécute ;
/// `start.tid` est nul ou désigne un `AtomicUsize` valide jusqu'au retour.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub unsafe fn create_user_thread(start: &UserThreadStart) -> Option<usize> {
    let frame = (start.kernel_stack_top - 7 * 8) as *mut u64;
    // SAFETY: les 56 octets du haut de la pile, projetée, accessible en écriture
    // et réservée à ce thread (contrat).
    unsafe {
        frame.add(0).write(0);
        frame.add(1).write(u64::from(hal::gdt::user_teb_fs_selector()));
        frame.add(2).write(u64::from(start.entry));
        frame.add(3).write(u64::from(hal::gdt::user_code32_selector()) | 3);
        frame.add(4).write(hal::ring3::USER_RFLAGS);
        frame.add(5).write(u64::from(start.stack));
        frame.add(6).write(u64::from(hal::gdt::user_data32_selector()) | 3);
    }
    let ctx = KContext { rsp: frame as u64, rip: hal::ring3::ring3_iretq_trampoline_fn(), ..KContext::default() };
    let t = Thread::create(NORMAL_PRIORITY, ctx, true, start.kernel_stack_top, None);
    // SAFETY: un thread neuf, encore inconnu de l'ordonnanceur. Ceux de
    // l'ancien chargeur, sans thread de l'exécutif, restent sur le processeur
    // de démarrage : `syscall.rs` a été écrit pour un seul (ADR-029).
    unsafe {
        (*t).directory_table_base = start.directory_table_base;
        (*t).teb = start.teb;
        (*t).owner = start.owner;
        if start.owner.is_null() {
            (*t).affinity = BOOT_PROCESSOR;
        }
    }
    // SAFETY: `start.tid`, s'il n'est pas nul, vaut pour toute la création
    // (contrat).
    let tid = start_thread(t, unsafe { start.tid.as_ref() }, start.ready)?;
    log::info!(
        "Ke scheduler: spawned user-mode thread TID={} entry={:#010x} usp={:#010x} teb={:#010x}",
        tid,
        start.entry,
        start.stack,
        start.teb,
    );
    Some(tid)
}

/// Rend prêt le thread `tid`, créé sans l'être ([`UserThreadStart::ready`]).
///
/// # Panics
/// Si `tid` ne désigne pas un thread créé et pas encore prêt.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn ready_new_thread(tid: usize) {
    // SAFETY: verrou tenu de acquire à release ; un thread enregistré est valide.
    unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        let t = (*threads()).get(tid);
        assert!(!t.is_null() && (*t).tcb.state == ThreadState::Initialized, "thread {tid} is not a new thread");
        (*sched()).ready(t, false);
        send_pokes();
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
    }
}

/// Le thread de l'exécutif qui possède le thread courant
/// ([`UserThreadStart::owner`]) ; nul pour un thread noyau.
///
/// # IRQL
/// Tout niveau.
pub fn current_thread_owner() -> *const c_void {
    // SAFETY: le thread courant vit tant qu'il s'exécute ; `owner` ne change
    // plus après sa création.
    unsafe { (*current_thread()).owner }
}

/// La fin du thread courant est demandée
/// (`dispatcher::ke_request_thread_end`) et n'a pas commencé : ses attentes en
/// mode utilisateur n'attendent plus, et il se termine à son retour en mode
/// utilisateur. Une boucle qui rend la main au programme pour chaque message
/// ou chaque rappel la regarde à chaque tour. Faux sans thread de Ke qui
/// s'exécute (les tests hôte des crates qui s'en servent).
///
/// Lu sans verrou : demandée depuis un autre processeur juste après cette
/// lecture, elle envoie une IPI, que celui-ci prend au plus tard en mode
/// utilisateur, d'où il revient par la même lecture.
///
/// # IRQL
/// Tout niveau.
pub fn current_thread_end_requested() -> bool {
    if prcb::try_current().is_none() || current_thread().is_null() {
        return false;
    }
    // SAFETY: le thread courant vit tant qu'il s'exécute ; un `bool` aligné,
    // que d'autres processeurs écrivent sous le verrou dispatcher, lu par un
    // atomique.
    unsafe { AtomicBool::from_ptr(ptr::addr_of_mut!((*current_thread()).tcb.end_requested)) }.load(Ordering::Acquire)
}

/// La pile initiale du thread courant et son rappel en mode utilisateur le
/// plus interne (`ke::callout`).
///
/// # IRQL
/// Tout niveau.
pub(crate) fn current_callout_state() -> (u64, *mut c_void) {
    // SAFETY: le thread courant vit tant qu'il s'exécute ; seul lui-même
    // change ces champs, interruptions masquées.
    unsafe {
        let thread = current_thread();
        ((*thread).kernel_stack_top, (*thread).callout)
    }
}

/// Donne au thread courant, un thread utilisateur, sa pile initiale
/// `initial_stack`, qui devient celle des entrées depuis le mode
/// utilisateur (TSS.RSP0, SYSENTER_ESP), et son rappel le plus interne.
///
/// # Safety
/// Interruptions masquées ; `initial_stack` est alignée sur 16 octets, dans
/// la pile noyau du thread, sous toute trame encore utile.
pub(crate) unsafe fn set_current_callout_state(initial_stack: u64, callout: *mut c_void) {
    let thread = current_thread();
    // SAFETY: garanti par l'appelant ; le thread courant vit tant qu'il
    // s'exécute, et rien d'autre ne s'exécute, interruptions masquées.
    unsafe {
        debug_assert!((*thread).user_mode, "a callout in a kernel thread");
        (*thread).kernel_stack_top = initial_stack;
        (*thread).callout = callout;
        hal::gdt::set_kernel_stack_top(initial_stack);
        hal::sysenter::set_entry_stack(initial_stack);
    }
}

/// Supprime le thread `tid`, terminé : il quitte la table, qui pourra donner
/// son TID à un autre, et sa mémoire est rendue. Sa pile noyau revient à qui
/// l'a fournie. `false` s'il n'existe pas.
///
/// # Panics
/// S'il n'est pas terminé.
///
/// Un processeur peut encore quitter sa pile au moment où un autre le voit
/// terminé : sa mémoire n'est rendue qu'une fois SwapBusy à 0.
///
/// # Safety
/// Personne n'attend plus son objet thread ni n'en garde l'adresse
/// ([`thread_object`]).
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub unsafe fn delete_thread(tid: usize) -> bool {
    // SAFETY: verrou tenu de acquire à release ; un thread enregistré est valide.
    let t = unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        let t = (*threads()).get(tid);
        let terminated = t.is_null() || (*t).tcb.state == ThreadState::Terminated;
        // Ses liens resteraient dans une file prête, sa mémoire rendue.
        let queued = !t.is_null() && (*t).ready_link.queued;
        let t = if terminated && !queued { (*threads()).unregister(tid) } else { ptr::null_mut() };
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
        assert!(terminated, "thread {tid} deleted before its end");
        assert!(!queued, "thread {tid} deleted in a ready queue");
        t
    };
    if t.is_null() {
        return false;
    }
    // SAFETY: terminé, il n'est dans aucune file ni attente (`ki_thread_exit`),
    // et ne redeviendra jamais courant ; retiré de la table, plus rien ne le
    // désigne, une fois quitté par le processeur où il a fini.
    unsafe {
        wait_switched_out(t);
        drop(Box::from_raw(t));
    }
    true
}

/// Attend que le thread `tid`, terminé, ait quitté le processeur où il a
/// fini, sa pile comprise : sa pile noyau peut alors être rendue. Rien pour
/// un thread qui n'existe pas.
///
/// # Panics
/// S'il n'est pas terminé.
///
/// # Safety
/// Le thread `tid` n'est pas supprimé ([`delete_thread`]) pendant l'appel.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub unsafe fn wait_until_switched_out(tid: usize) {
    // SAFETY: verrou tenu de acquire à release ; un thread enregistré est
    // valide, et le reste pendant l'attente (contrat).
    unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        let t = (*threads()).get(tid);
        let terminated = t.is_null() || (*t).tcb.state == ThreadState::Terminated;
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
        assert!(terminated, "thread {tid} is not terminated");
        if !t.is_null() {
            wait_switched_out(t);
        }
    }
}

/// `true` si le thread `tid` existe et n'est pas terminé.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn is_thread_running(tid: usize) -> bool {
    // SAFETY: verrou tenu de acquire à release ; les threads enregistrés sont
    // valides.
    unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        let t = (*threads()).get(tid);
        let running = !t.is_null() && (*t).tcb.state != ThreadState::Terminated;
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
        running
    }
}

/// Priorité courante du thread `tid` (KeQueryPriorityThread), boost compris ;
/// `None` s'il n'existe pas.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn thread_priority(tid: usize) -> Option<u8> {
    // SAFETY: verrou tenu de acquire à release ; un thread enregistré est valide.
    unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        let t = (*threads()).get(tid);
        let priority = (!t.is_null()).then(|| (*t).priority);
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
        priority
    }
}

/// Priorité de base du thread `tid`, sans boost ; `None` s'il n'existe pas.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn thread_base_priority(tid: usize) -> Option<u8> {
    // SAFETY: verrou tenu de acquire à release ; un thread enregistré est valide.
    unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        let t = (*threads()).get(tid);
        let base = (!t.is_null()).then(|| (*t).base_priority);
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
        base
    }
}

/// KeSetBasePriorityThread : la priorité de base du thread `tid` devient
/// `base` ([`Scheduler::set_base_priority`]) ; une commutation est examinée
/// s'il le faut. Rien pour un thread qui n'existe pas.
///
/// # Panics
/// Pour une priorité hors des [`PRIORITY_LEVELS`] niveaux.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn set_base_priority(tid: usize, base: u8) {
    assert!(usize::from(base) < PRIORITY_LEVELS, "a priority of {base}");
    // SAFETY: lock held from acquire to release; a registered thread is valid.
    unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        let t = (*threads()).get(tid);
        if !t.is_null() {
            (*sched()).set_base_priority(t, base);
            send_pokes();
        }
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
    }
}

/// KeSetPriorityAndQuantumProcess, pour un thread : sa priorité de base
/// devient ce que `rebase` fait de l'actuelle (`None` la garde), lue et
/// changée sous le verrou du dispatcher ; une commutation est examinée s'il
/// le faut, comme [`set_base_priority`]. Rien pour un thread qui n'existe
/// pas.
///
/// # Panics
/// Si `rebase` rend une priorité hors des [`PRIORITY_LEVELS`] niveaux.
///
/// # IRQL
/// <= DISPATCH_LEVEL. `rebase` s'exécute à DISPATCH_LEVEL, sous le verrou.
pub fn rebase_priority(tid: usize, rebase: impl FnOnce(u8) -> Option<u8>) {
    // SAFETY: lock held from acquire to release; a registered thread is valid.
    unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        let t = (*threads()).get(tid);
        if !t.is_null() {
            if let Some(base) = rebase((*t).base_priority) {
                assert!(usize::from(base) < PRIORITY_LEVELS, "a priority of {base}");
                (*sched()).set_base_priority(t, base);
                send_pokes();
            }
        }
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
    }
}

/// Examine les files prêtes et relève les threads affamés
/// ([`Scheduler::scan_starved`]) ; appelé chaque seconde par le balance set
/// manager (`ke::balance`).
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn ki_scan_ready_queues() {
    // SAFETY: verrou tenu de acquire à release.
    unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        (*sched()).scan_starved(STARVATION_TICKS);
        send_pokes();
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
    }
}

/// Les processeurs qui ordonnancent (ADR-029), un bit par numéro : celui du
/// démarrage après [`init`], chaque autre après son [`run_processor`].
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn scheduling_processors() -> u32 {
    // SAFETY: verrou tenu de acquire à release.
    unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        let current = (*sched()).current;
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
        current.iter().enumerate().filter(|(_, t)| !t.is_null()).fold(0, |mask, (cpu, _)| mask | 1 << cpu)
    }
}

/// L'affinité du thread courant devient `affinity`, dont un processeur au
/// moins ordonnance ; s'il s'exécute sur un processeur qu'elle exclut, il le
/// quitte avant le retour. Rend l'ancienne.
///
/// # Panics
/// Si aucun processeur de `affinity` n'ordonnance.
///
/// # IRQL
/// < DISPATCH_LEVEL, interruptions actives.
pub fn set_current_affinity(affinity: u32) -> u32 {
    // SAFETY: le thread courant est valide ; seul lui change son affinité.
    let previous = unsafe { (*current_thread()).affinity };
    loop {
        // SAFETY: verrou tenu de acquire à release ; le thread courant est
        // valide.
        let moved = unsafe {
            let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
            let scheduling =
                (0..MAX_PROCESSORS).any(|cpu| affinity & (1 << cpu) != 0 && !(*sched()).current[cpu].is_null());
            if !scheduling {
                DISPATCHER_LOCK.release::<KePlatform>(old_irql);
                panic!("no processor schedules in the affinity {affinity:#x}");
            }
            let here = this_cpu();
            (*sched()).set_affinity(current_thread(), affinity);
            send_pokes();
            // Its DISPATCH interrupt, requested, runs at the release: the
            // thread leaves this processor there.
            DISPATCHER_LOCK.release::<KePlatform>(old_irql);
            affinity & (1 << here) != 0
        };
        if moved || affinity & (1 << hal::pcr::current_number()) != 0 {
            return previous;
        }
    }
}

/// KeSetAffinityThread : l'affinité du thread `tid` devient `affinity`. Le
/// thread courant quitte avant le retour un processeur qu'elle exclut, un
/// autre thread à son prochain examen ([`Scheduler::set_affinity`]). Rend
/// `false`, sans rien changer, si le thread n'existe pas ou si aucun
/// processeur de `affinity` n'ordonnance.
///
/// # IRQL
/// < DISPATCH_LEVEL, interruptions actives.
pub fn set_thread_affinity(tid: usize, affinity: u32) -> bool {
    // SAFETY: lock held from acquire to release; a registered thread is valid.
    let (found, current) = unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        let t = (*threads()).get(tid);
        let found = !t.is_null()
            && (0..MAX_PROCESSORS).any(|cpu| affinity & (1 << cpu) != 0 && !(*sched()).current[cpu].is_null());
        let current = found && t == current_thread();
        if found && !current {
            (*sched()).set_affinity(t, affinity);
            send_pokes();
        }
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
        (found, current)
    };
    if current {
        let _ = set_current_affinity(affinity);
    }
    found
}

/// Priorité courante du thread appelant, boost compris.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn current_priority() -> u8 {
    // SAFETY: verrou tenu de acquire à release ; le thread courant est valide.
    unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        let priority = (*current_thread()).priority;
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
        priority
    }
}

/// L'objet thread de `tid`, à attendre pour connaître sa fin ; il reste valide
/// jusqu'à [`delete_thread`].
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn thread_object(tid: usize) -> Option<*mut DispatcherHeader> {
    // SAFETY: verrou tenu de acquire à release ; un thread enregistré est valide.
    unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        let t = (*threads()).get(tid);
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
        (!t.is_null()).then(|| ptr::addr_of_mut!((*t).tcb.header))
    }
}

/// Une borne des TID donnés à cet instant : chacun est en dessous. La table
/// peut grandir ensuite ; [`record`] rend `None` pour un TID sans thread.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn tid_bound() -> usize {
    // SAFETY: verrou tenu de acquire à release.
    unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        let bound = (*threads()).tid_bound();
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
        bound
    }
}

/// Ce qu'un processeur dit de son thread courant à un NMI
/// (`hal::nmi::set_describer`) : son TID de Ke, son état, sa priorité, son
/// propriétaire, un APC noyau en attente ; et si le verrou dispatcher est tenu.
/// Sans prendre ce verrou, que le code interrompu tient peut-être : les champs
/// peuvent changer pendant la lecture.
///
/// # Safety
/// `thread` est le thread courant du processeur que le NMI interrompt : un
/// [`Thread`] enregistré, que le reaper ne libère qu'une fois quitté.
unsafe fn describe_processor(thread: *mut c_void, out: &mut dyn core::fmt::Write) {
    let thread: *mut Thread = thread.cast();
    // SAFETY: garanti par l'appelant ; `owner` reste valide tant que son
    // thread est enregistré (`report::OwnerDescriber`).
    unsafe {
        let _ = write!(out, "ke {} {:?} prio {}", (*thread).tid, (*thread).tcb.state, (*thread).priority);
        let owner = (*thread).owner;
        if let (Some(describe), false) = (crate::report::owner_describer(), owner.is_null()) {
            let _ = out.write_str(" (");
            describe(owner, out);
            let _ = out.write_str(")");
        }
        if (*thread).tcb.kernel_apc_pending {
            let _ = out.write_str(", a kernel APC waits");
        }
    }
    let _ = out.write_str(if DISPATCHER_LOCK.is_held() { "; dispatcher lock held" } else { "; dispatcher lock free" });
}

/// Combien de fois l'horloge a trouvé le thread `tid` sur un processeur : son temps de
/// processeur, en ticks de 10 ms à peu près ; `None` s'il n'existe pas.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn charged(tid: usize) -> Option<u64> {
    // SAFETY: verrou tenu de acquire à release ; un thread enregistré est valide.
    unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        let t = (*threads()).get(tid);
        let charged = (!t.is_null()).then(|| (*t).quantum_use.charges);
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
        charged
    }
}

/// Le relevé du thread `tid` ([`crate::report`]), copié sous le verrou
/// dispatcher : son état, son attente, son propriétaire, la trame de sa
/// dernière entrée depuis le mode utilisateur et sa pile noyau ; `None` s'il
/// n'existe pas.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn record(tid: usize) -> Option<crate::report::Record> {
    use crate::dispatcher::{KMutant, ObjectType};
    use crate::report::{Record, Wait, MAX_WAITS};
    let describe = crate::report::owner_describer();
    // SAFETY: verrou tenu de acquire à release. Un thread enregistré est
    // valide, comme son propriétaire (`report::OwnerDescriber`) ; tant qu'il
    // attend, ses wait blocks et les objets qu'ils désignent le sont aussi, et
    // le propriétaire d'un mutant est un thread enregistré. Sa pile et sa trame
    // ne se lisent que par les tables de pages (`trap_of`, `kernel_backtrace`).
    unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        let t = (*threads()).get(tid);
        if t.is_null() {
            DISPATCHER_LOCK.release::<KePlatform>(old_irql);
            return None;
        }
        let mut record = Record::new(tid, (*t).tcb.state);
        record.priority = (*t).priority;
        record.base_priority = (*t).base_priority;
        record.user_mode = (*t).user_mode;
        // On a processor: its saved context is stale.
        record.current = (*t).tcb.state == ThreadState::Running;
        record.wait_mode = (*t).tcb.wait_mode;
        record.alertable = (*t).tcb.alertable;
        let blocks = (*t).tcb.wait_block_list;
        if record.state == ThreadState::Waiting && !blocks.is_null() {
            record.wait_count = usize::from((*t).tcb.wait_count);
            for (index, slot) in record.waits.iter_mut().enumerate().take(record.wait_count.min(MAX_WAITS)) {
                let object = (*blocks.add(index)).object;
                if object.is_null() {
                    continue;
                }
                let kind = (*object).kind;
                let mutant_owner = if kind == ObjectType::Mutant {
                    let owner = (*object.cast::<KMutant>()).owner_thread;
                    // The KThread heads its Thread (`repr(C)`).
                    (!owner.is_null()).then(|| (*owner.cast::<Thread>()).tid)
                } else {
                    None
                };
                *slot = Some(Wait { kind, object: object as u64, signal_state: (*object).signal_state, mutant_owner });
            }
        }
        if record.user_mode {
            record.trap = trap_of((*t).kernel_stack_top);
        }
        // A terminated thread's stack is its end, the same for all.
        if !record.current && record.state != ThreadState::Terminated {
            let ctx = (*t).ctx;
            record.push_frame(ctx.rip);
            hal::bugcheck::kernel_backtrace(ctx.rbp, |ret| {
                record.push_frame(ret);
            });
        }
        let owner = (*t).owner;
        if let (Some(describe), false) = (describe, owner.is_null()) {
            record.describe_owner(|out| describe(owner, out));
        }
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
        Some(record)
    }
}

/// La trame de la dernière entrée depuis le mode utilisateur d'un thread dont
/// la pile initiale est `initial_stack` (`callout::current_trap_frame`) : le
/// CPU y empile EIP, CS, EFLAGS, ESP et SS au même endroit pour une
/// interruption que pour une trame de trap entière ; le service en cours
/// d'une entrée par `int 2Eh` ou SYSENTER est dans EAX. `None` si la trame ne
/// se lit pas ou ne vient pas du mode utilisateur. Lue par les tables de
/// pages, sans faute possible.
///
/// # IRQL
/// Tout niveau.
fn trap_of(initial_stack: u64) -> Option<crate::report::Trap> {
    use core::mem::{offset_of, size_of};
    use hal::trap::KTrapFrame;
    let frame = initial_stack.checked_sub(size_of::<KTrapFrame>() as u64)?;
    let read = |offset: usize| hal::bugcheck::read_mapped_word(frame + offset as u64);
    if read(offset_of!(KTrapFrame, cs))? & 3 != 3 {
        return None;
    }
    let vector = read(offset_of!(KTrapFrame, vector))?;
    let service = (vector == u64::from(hal::trap::LAST_GATE) || vector == hal::trap::SYSENTER)
        .then(|| read(offset_of!(KTrapFrame, rax)).map(|rax| rax as u32))
        .flatten();
    Some(crate::report::Trap {
        eip: read(offset_of!(KTrapFrame, rip))? as u32,
        esp: read(offset_of!(KTrapFrame, rsp))? as u32,
        service,
    })
}

/// Le `KThread` de `tid`, pour lui envoyer un APC ; il reste valide jusqu'à
/// [`delete_thread`].
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn kernel_thread(tid: usize) -> Option<*mut KThread> {
    // SAFETY: verrou tenu de acquire à release ; un thread enregistré est valide.
    unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        let t = (*threads()).get(tid);
        DISPATCHER_LOCK.release::<KePlatform>(old_irql);
        (!t.is_null()).then(|| ptr::addr_of_mut!((*t).tcb))
    }
}

/// Termine le thread courant : objet thread signalé, mutants abandonnés, puis
/// commutation vers le suivant. Ne revient pas, sauf avant `init`.
///
/// Appelé par `NtTerminateProcess`/`NtTerminateThread` et par le gestionnaire
/// des fautes en mode utilisateur, interruptions masquées.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn terminate_current_thread() {
    if hal::pcr::current().prcb().is_null() {
        return;
    }
    let current = current_thread();
    // SAFETY: le verrou, pris ici, est relâché par la commutation ; le thread
    // courant est valide et, terminé, n'est dans aucune file : le suivant est un
    // autre thread.
    unsafe {
        DISPATCHER_LOCK.acquire::<KePlatform>();
        let cpu = this_cpu();
        assert!(!(*sched()).is_idle(cpu, current), "the idle thread cannot end");
        ki_thread_exit::<KePlatform>(ptr::addr_of_mut!((*current).tcb));
        let next = (*sched()).select_next(cpu);
        switch_to(current, next);
    }
    unreachable!("a terminated thread was resumed");
}

/// Interruption DISPATCH (`ke::dpc::ki_dispatch_interrupt`) : impute les ticks
/// au quantum, puis commute si un thread plus prioritaire est prêt, ou à la fin
/// du quantum si un thread de même priorité l'est.
///
/// # IRQL
/// DISPATCH_LEVEL, interruptions masquées.
pub fn schedule() {
    let old = current_thread();
    let ticks = prcb::current().clock_ticks.swap(0, Ordering::Relaxed);
    // SAFETY: l'interruption DISPATCH ne s'exécute que si le code interrompu
    // était sous DISPATCH_LEVEL : il ne tient pas le verrou. Verrou tenu jusqu'à
    // la commutation, qui le relâche, ou jusqu'au release.
    unsafe {
        let old_irql = DISPATCHER_LOCK.acquire::<KePlatform>();
        let next = (*sched()).dispatch(this_cpu(), ticks);
        send_pokes();
        match next {
            Some(next) => switch_to(old, next),
            None => DISPATCHER_LOCK.release::<KePlatform>(old_irql),
        }
    }
}

/// Le thread idle du processeur de démarrage, à priorité 0, quand aucun
/// autre n'est prêt. Sa première commutation l'amène ici verrou relâché, à
/// DISPATCH_LEVEL, interruptions masquées.
extern "C" fn idle_thread_main() -> ! {
    idle_loop()
}

/// La boucle d'un thread idle : `hlt` jusqu'à la prochaine interruption,
/// dont l'épilogue commute s'il le faut (une horloge, une IPI d'un autre
/// processeur qui lui donne un thread prêt).
fn idle_loop() -> ! {
    x86_64::instructions::interrupts::enable();
    hal::irql::lower(Irql::Passive);
    loop {
        x86_64::instructions::hlt();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn thread(priority: u8) -> *mut Thread {
        Thread::create(priority, KContext::default(), false, 0, None)
    }

    /// `n` threads du test, jamais libérés.
    fn test_threads(n: usize) -> Vec<*mut Thread> {
        (0..n).map(|_| thread(1)).collect()
    }

    // ── ReadyQueue ───────────────────────────────────────────────────────────

    fn push(q: &mut ReadyQueue, t: *mut Thread) {
        // SAFETY: thread du test, jamais libéré.
        unsafe { q.push(t) }
    }

    #[test]
    fn ready_queue_push_pop_fifo_order() {
        let t = test_threads(3);
        let mut q = ReadyQueue::new();
        assert!(q.is_empty());
        for &t in &t {
            push(&mut q, t);
        }
        assert_eq!(q.len(), 3);
        assert_eq!([q.pop(), q.pop(), q.pop(), q.pop()], [Some(t[0]), Some(t[1]), Some(t[2]), None]);
    }

    #[test]
    fn a_ready_queue_holds_any_number_of_threads() {
        // The ring it replaced held 64.
        let t = test_threads(300);
        let mut q = ReadyQueue::new();
        for &t in &t {
            push(&mut q, t);
        }
        assert_eq!(q.len(), 300);
        assert!(q.iter().eq(t.iter().copied()), "in the order they came");
        for &first in &t {
            assert_eq!(q.pop(), Some(first));
        }
        assert!(q.is_empty());
        push(&mut q, t[0]);
        assert_eq!(q.pop(), Some(t[0]), "out of the queue, a thread can come back");
    }

    #[test]
    #[should_panic(expected = "queued twice")]
    fn a_thread_in_two_ready_queues_stops_the_system() {
        let t = thread(1);
        let (mut a, mut b) = (ReadyQueue::new(), ReadyQueue::new());
        push(&mut a, t);
        push(&mut b, t);
    }

    #[test]
    fn ready_queue_push_front_goes_first() {
        let t = test_threads(3);
        let mut q = ReadyQueue::new();
        push(&mut q, t[1]);
        push(&mut q, t[2]);
        // SAFETY: thread du test, dans aucune file.
        unsafe { q.push_front(t[0]) };
        assert_eq!([q.pop(), q.pop(), q.pop()], [Some(t[0]), Some(t[1]), Some(t[2])]);
        // SAFETY: as above.
        unsafe { q.push_front(t[0]) };
        push(&mut q, t[1]);
        assert_eq!([q.pop(), q.pop()], [Some(t[0]), Some(t[1])], "in an empty queue, the first and the last");
    }

    #[test]
    fn ready_queue_remove_keeps_the_order_of_the_others() {
        let t = test_threads(6);
        let mut q = ReadyQueue::new();
        for &t in &t[..5] {
            push(&mut q, t);
        }
        // SAFETY: threads du test ; le dernier n'est dans aucune file.
        unsafe {
            assert!(q.remove(t[2]), "in the middle");
            assert!(q.remove(t[0]), "the first");
            assert!(q.remove(t[4]), "the last");
            assert!(!q.remove(t[4]), "already gone");
            assert!(!q.remove(t[5]), "never queued");
        }
        assert_eq!(q.len(), 2);
        push(&mut q, t[5]);
        assert_eq!([q.pop(), q.pop(), q.pop(), q.pop()], [Some(t[1]), Some(t[3]), Some(t[5]), None]);
    }

    // ── ThreadTable ──────────────────────────────────────────────────────────

    /// Agrandit `table`, comme `register_locked`.
    fn grow(table: &mut ThreadTable) {
        let unused = table.grow(ThreadTable::storage(table.capacity()).unwrap());
        drop(unused);
    }

    #[test]
    fn an_unregistered_tid_goes_to_the_next_thread() {
        let mut table = ThreadTable::new();
        grow(&mut table);
        let threads = [thread(1), thread(1), thread(1)];
        for &t in &threads {
            // SAFETY: libérés en fin de test.
            unsafe { table.register(t) }.unwrap();
        }
        assert_eq!(table.unregister(1), threads[1]);
        assert!(table.get(1).is_null());
        assert!(table.unregister(1).is_null(), "already gone");
        assert!(table.unregister(table.capacity()).is_null(), "beyond the table");
        let next = thread(1);
        // SAFETY: libéré en fin de test.
        assert_eq!(unsafe { table.register(next) }, Some(1));
        for t in [threads[0], threads[1], threads[2], next] {
            // SAFETY: threads du test, libérés une fois.
            drop(unsafe { Box::from_raw(t) });
        }
    }

    #[test]
    fn register_gives_the_first_free_tid_and_the_table_grows_when_full() {
        let mut table = ThreadTable::new();
        let first = thread(1);
        // SAFETY: refusé, donc libre ; libéré en fin de test.
        assert_eq!(unsafe { table.register(first) }, None, "no room before the first growth");
        // Several growths: the table held 64 threads at most.
        let count = 3 * INITIAL_THREAD_SLOTS + 1;
        let threads = test_threads(count);
        for (tid, &t) in threads.iter().enumerate() {
            // SAFETY: jamais libérés.
            let registered = unsafe {
                match table.register(t) {
                    Some(tid) => tid,
                    None => {
                        grow(&mut table);
                        table.register(t).expect("room after the growth")
                    }
                }
            };
            assert_eq!(registered, tid);
            // SAFETY: thread du test.
            assert_eq!(unsafe { (*t).tid }, tid);
        }
        assert!(table.capacity() >= count);
        assert!(threads.iter().enumerate().all(|(tid, &t)| table.get(tid) == t), "kept across the growths");
        assert!(table.get(table.tid_bound()).is_null());
        // SAFETY: jamais enregistré.
        drop(unsafe { Box::from_raw(first) });
    }

    #[test]
    fn a_growth_gives_back_the_storage_to_free_outside_the_lock() {
        let mut table = ThreadTable::new();
        grow(&mut table);
        let t = thread(1);
        // SAFETY: jamais libéré.
        unsafe { table.register(t) }.unwrap();
        let capacity = table.capacity();
        let unused = table.grow(Vec::with_capacity(capacity));
        assert_eq!((unused.capacity(), table.capacity()), (capacity, capacity), "no larger: given back unused");
        let old = table.grow(ThreadTable::storage(capacity).unwrap());
        assert_eq!(old.capacity(), capacity, "the old storage");
        assert_eq!(table.capacity(), 2 * capacity);
        assert_eq!(table.get(0), t);
        assert!(ThreadTable::storage(usize::MAX / 4).is_none(), "no memory for it: no table, no panic");
    }

    // ── Scheduler ────────────────────────────────────────────────────────────

    #[test]
    fn hundreds_of_ready_threads_of_one_priority_run_in_turn() {
        let (mut s, boot) = scheduler();
        let peers: Vec<_> = (0..200).map(|_| thread(NORMAL_PRIORITY)).collect();
        for &t in &peers {
            assert!(!ready(&mut s, t, false), "a peer waits for the end of the quantum");
        }
        for &t in &peers {
            assert_eq!(s.dispatch(0, QUANTUM_TICKS), Some(t));
        }
        assert_eq!(s.dispatch(0, QUANTUM_TICKS), Some(boot), "round robin, behind its 200 peers");
    }

    /// Ordonnanceur d'un processeur : le thread de démarrage (priorité
    /// normale) courant, et idle.
    fn scheduler() -> (Box<Scheduler>, *mut Thread) {
        let mut s = Box::new(Scheduler::new());
        let boot = thread(NORMAL_PRIORITY);
        // SAFETY: threads du test, jamais libérés.
        unsafe { s.start(0, boot, thread(IDLE_PRIORITY)) };
        (s, boot)
    }

    fn ready(s: &mut Scheduler, t: *mut Thread, front: bool) -> bool {
        // SAFETY: thread du test, valide, ni courant ni en file.
        unsafe { s.ready(t, front) }
    }

    fn state(t: *mut Thread) -> ThreadState {
        // SAFETY: thread du test.
        unsafe { (*t).tcb.state }
    }

    #[test]
    fn a_higher_priority_thread_preempts_at_the_next_dispatch() {
        let (mut s, boot) = scheduler();
        let high = thread(NORMAL_PRIORITY + 1);
        assert!(ready(&mut s, high, false), "preempts the current thread");
        assert_eq!(s.dispatch(0, 0), Some(high));
        assert_eq!(s.current[0], high);
        assert_eq!(state(high), ThreadState::Running);
        assert_eq!(state(boot), ThreadState::Ready, "the preempted thread is queued");
    }

    #[test]
    fn a_new_base_priority_moves_a_ready_thread_and_keeps_its_boost() {
        let (mut s, boot) = scheduler();
        let t = thread(NORMAL_PRIORITY);
        ready(&mut s, t, false);
        // SAFETY: test threads, valid; `waiting` is in no queue.
        unsafe {
            assert!(s.set_base_priority(t, 11), "now above the boot thread");
            assert_eq!(((*t).base_priority, (*t).priority), (11, 11));
            assert_eq!(s.dispatch(0, 0), Some(t), "queued at its new priority");
            assert_eq!(state(boot), ThreadState::Ready);
            assert!(s.set_base_priority(boot, 12), "the preempted thread, raised above the current one");
            assert_eq!(s.dispatch(0, 0), Some(boot));
            // A thread that waits, boosted 2 over its base: the boost is
            // kept, under 15.
            let waiting = thread(NORMAL_PRIORITY);
            (*waiting).priority = NORMAL_PRIORITY + 2;
            assert!(!s.set_base_priority(waiting, 12), "neither ready nor current: no switch to examine");
            assert_eq!(((*waiting).base_priority, (*waiting).priority), (12, 14));
            assert!(!s.set_base_priority(waiting, 14));
            assert_eq!((*waiting).priority, 15, "a variable priority stays under 16");
            assert!(!s.set_base_priority(boot, 12), "the same: nothing changes");
        }
    }

    #[test]
    fn the_current_thread_lowered_under_a_ready_one_yields() {
        let (mut s, boot) = scheduler();
        let peer = thread(NORMAL_PRIORITY);
        ready(&mut s, peer, false);
        // SAFETY: test threads, valid.
        unsafe {
            assert!(!s.set_base_priority(boot, 9), "raised: still the best");
            assert!(s.set_base_priority(boot, 7), "lowered under the ready one");
            assert_eq!(s.dispatch(0, 0), Some(peer));
            assert!(!s.set_base_priority(peer, LOW_REALTIME_PRIORITY + 2), "the current one, raised");
            assert_eq!((*peer).priority, LOW_REALTIME_PRIORITY + 2, "real time: no boost carried");
        }
    }

    #[test]
    fn a_yield_goes_to_a_ready_peer_only() {
        let (mut s, boot) = scheduler();
        assert_eq!(s.yield_to_equal(0), None, "nobody ready: the thread goes on");
        let low = thread(NORMAL_PRIORITY - 1);
        ready(&mut s, low, false);
        assert_eq!(s.yield_to_equal(0), None, "a lower thread does not get the processor");
        let peer = thread(NORMAL_PRIORITY);
        let other = thread(NORMAL_PRIORITY);
        ready(&mut s, peer, false);
        ready(&mut s, other, false);
        // SAFETY: test threads, valid.
        unsafe { (*boot).quantum = 1 };
        assert_eq!(s.yield_to_equal(0), Some(peer), "the first of its peers");
        // SAFETY: as above.
        assert_eq!(unsafe { (*boot).quantum }, QUANTUM, "a fresh quantum for the one that yielded");
        assert_eq!(s.yield_to_equal(0), Some(other));
        assert_eq!(s.yield_to_equal(0), Some(boot), "behind its peers, then its turn");
        assert_eq!(s.select_next(0), peer, "the queue goes on in order");
    }

    /// `cpu` spins on Sleep(0) for at most `ticks` clock ticks: at each one,
    /// its thread yields ([`Scheduler::yield_to_equal`]), then the tick is
    /// charged ([`Scheduler::dispatch`]). The tick at which `target` became
    /// current, if it did.
    fn spin_on_yields(s: &mut Scheduler, cpu: usize, target: *mut Thread, ticks: u32) -> Option<u32> {
        for tick in 0..ticks {
            s.yield_to_equal(cpu);
            if s.current[cpu] == target {
                return Some(tick);
            }
            s.dispatch(cpu, 1);
            if s.current[cpu] == target {
                return Some(tick);
            }
        }
        None
    }

    #[test]
    fn boosted_peers_that_yield_to_each_other_lose_their_boost() {
        // smp-count (2026-12-22): two threads woken with a boost spin on
        // Sleep(0), each yielding to the other. A yield that gave a fresh
        // quantum and kept the priority never ended a quantum: the boost
        // stayed, and a ready thread of their base waited for the starvation
        // raise, 4 to 5 s later. NtYieldExecution of ReactOS recomputes the
        // priority of the thread that yields (KiComputeNewPriority).
        let (mut s, boot) = scheduler();
        let (a, b) = (thread(NORMAL_PRIORITY), thread(NORMAL_PRIORITY));
        // SAFETY: test threads, out of the queues.
        unsafe {
            assert!(s.ready_unwaited(a, 1), "boosted above the boot thread");
            s.ready_unwaited(b, 1);
        }
        assert_eq!(s.dispatch(0, 0), Some(a), "the boot thread preempted");
        assert_eq!((priority(a), priority(b)), (NORMAL_PRIORITY + 1, NORMAL_PRIORITY + 1));
        assert_eq!(s.yield_to_equal(0), Some(b), "a yields to its peer");
        assert_eq!(priority(a), NORMAL_PRIORITY, "the yield cost a its boost");
        let ran = spin_on_yields(&mut s, 0, boot, STARVATION_TICKS as u32);
        assert!(
            ran.is_some_and(|tick| tick <= QUANTUM_TICKS),
            "the boot thread runs once b's quantum ends, not after the starvation raise: {ran:?}"
        );
        assert_eq!(priority(b), NORMAL_PRIORITY, "b decayed at the end of its quantum");
    }

    #[test]
    fn three_boosted_peers_on_two_processors_let_a_thread_of_their_base_run() {
        // smp-count's rounds: the process on two processors, three threads
        // boosted by one spin on Sleep(0), the main thread, at its base,
        // ready on the same processors.
        let (mut s, boot) = processors(2);
        let main = with_affinity(NORMAL_PRIORITY, 0b11);
        let peers = [0; 3].map(|_| with_affinity(NORMAL_PRIORITY, 0b11));
        // SAFETY: test threads, out of the queues.
        unsafe {
            for &peer in &peers {
                s.ready_unwaited(peer, 1);
            }
        }
        s.take_pokes();
        assert_eq!(s.dispatch(1, 0), Some(peers[0]));
        assert_eq!(s.dispatch(0, 0), Some(peers[1]), "the boot thread preempted");
        // The boot thread waits: main takes its place in the queue.
        // SAFETY: test threads; the boot thread is ready, not current.
        unsafe { s.unready(boot) };
        ready(&mut s, main, false);
        s.take_pokes();
        let mut ran = None;
        for tick in 0..STARVATION_TICKS as u32 {
            for cpu in 0..2 {
                s.yield_to_equal(cpu);
                s.dispatch(cpu, 1);
            }
            if s.current.contains(&main) {
                ran = Some(tick);
                break;
            }
        }
        assert!(
            ran.is_some_and(|tick| tick <= 2 * QUANTUM_TICKS),
            "main runs within two quanta, not after the starvation raise: {ran:?}"
        );
    }

    #[test]
    fn a_starved_thread_that_yields_loses_its_raise() {
        let (mut s, boot) = scheduler();
        let low = thread(4);
        ready(&mut s, low, false);
        s.clock = STARVATION_TICKS;
        assert!(s.scan_starved(STARVATION_TICKS));
        assert_eq!(s.dispatch(0, 0), Some(low), "raised to fifteen, above the boot thread");
        let peer = thread(LOW_REALTIME_PRIORITY - 1);
        ready(&mut s, peer, false);
        assert_eq!(s.yield_to_equal(0), Some(peer));
        assert_eq!((priority(low), quantum(low)), (4, QUANTUM), "back at its base, with a fresh quantum");
        assert_eq!(priority(boot), NORMAL_PRIORITY);
    }

    #[test]
    fn an_equal_priority_thread_waits_for_the_end_of_the_quantum() {
        let (mut s, boot) = scheduler();
        let peer = thread(NORMAL_PRIORITY);
        assert!(!ready(&mut s, peer, false));
        assert_eq!(s.dispatch(0, 1), None, "one tick of the quantum left");
        assert_eq!(s.dispatch(0, 1), Some(peer));
        assert_eq!(s.dispatch(0, 2), Some(boot), "round robin");
    }

    /// Two threads of one priority that spin, the current one with
    /// `quantum` units left, each DISPATCH interrupt charging `charges[i]`
    /// ticks: what they were charged. Each quantum end switches.
    fn spin(quantum: i32, charges: &[u32]) -> QuantumUse {
        let (mut s, boot) = scheduler();
        let peer = thread(NORMAL_PRIORITY);
        ready(&mut s, peer, false);
        // SAFETY: test thread, valid.
        unsafe { (*boot).quantum = quantum };
        let switches = charges.iter().filter(|&&ticks| s.dispatch(0, ticks).is_some()).count() as u64;
        // SAFETY: test threads, valid.
        let (a, b) = unsafe { ((*boot).quantum_use, (*peer).quantum_use) };
        let used = QuantumUse { charges: a.charges + b.charges, whole: a.whole + b.whole, ends: a.ends + b.ends };
        assert_eq!((used.charges, used.ends), (charges.len() as u64, switches), "{charges:?}");
        assert_eq!(used.whole, charges.iter().filter(|&&ticks| ticks >= 2).count() as u64, "{charges:?}");
        used
    }

    /// The same with a quantum of `ticks` ticks, on paper: the quantum ends.
    fn ends_with_a_quantum_of(ticks: u32, charges: &[u32]) -> u64 {
        let (mut left, mut ends) = (ticks, 0);
        for &charged in charges {
            left = left.saturating_sub(charged);
            if left == 0 {
                (left, ends) = (ticks, ends + 1);
            }
        }
        ends
    }

    fn ticks(charges: &[u32]) -> u64 {
        charges.iter().map(|&t| u64::from(t)).sum()
    }

    /// 200 ms (20 ticks) between two threads that spin: ten switches when
    /// each tick comes on time. A loaded host that raises the clock
    /// interrupt 90 ms late, twice (or stops the processor), leaves two:
    /// one interrupt then completes nine ticks, and ends one quantum. Judged on the 200 ms, as `smoke` did, 4 to 40
    /// failed ("2 switches in 200 ms" under 16 busy processes); judged
    /// on the passes that charged the quantum, it is right. Charged at
    /// each interrupt of 1 ms, the quantum makes a hundred.
    #[test]
    fn the_quantum_ends_follow_the_passes_that_charged_it() {
        let on_time = spin(QUANTUM, &[1; 20]);
        assert_eq!(on_time.ends, 10);
        assert_eq!(spinning_quantum_ends(on_time), 10..=10);
        let stopped = [1, 9, 1, 9];
        let used = spin(QUANTUM, &stopped);
        assert_eq!((used.ends, ticks(&stopped)), (2, 20), "one quantum end per pass, at most");
        assert!(!(4..=40).contains(&used.ends), "the old judgement");
        assert!(spinning_quantum_ends(used).contains(&used.ends));
    }

    /// A run of `quantum_self_test` traced in VirtualBox on a loaded host
    /// (2026-12-30): each DISPATCH interrupt with the clock interrupts that had
    /// completed a tick since the one before, and their ticks. Eleven passes
    /// charged the 24 interrupts, and ended 8 quanta. Judged on the
    /// interrupts, as `smoke` did, at least 12 ends less 2 stopped the
    /// system; judged on the passes, the quantum is right, and one of
    /// another length is still seen.
    #[test]
    fn interrupts_charged_together_end_one_quantum() {
        const TRACED: [(u64, u32); 11] =
            [(2, 2), (1, 1), (3, 3), (1, 2), (1, 1), (3, 4), (4, 4), (1, 1), (3, 3), (2, 2), (3, 3)];
        let charges = TRACED.map(|(_, ticks)| ticks);
        let interrupts: u64 = TRACED.iter().map(|&(interrupts, _)| interrupts).sum();
        let used = spin(QUANTUM, &charges);
        assert_eq!((used.ends, interrupts, ticks(&charges)), (8, 24, 26));
        assert!(used.ends < interrupts / 2 - 2, "the old judgement");
        let expected = spinning_quantum_ends(used);
        assert_eq!(expected, 8..=10);
        for (quantum, ends) in [(1, 11), (2, 8), (3, 7), (4, 5)] {
            assert_eq!(ends_with_a_quantum_of(quantum, &charges), ends, "{quantum} ticks");
            assert_eq!(expected.contains(&ends), quantum == 2, "{quantum} ticks");
        }
    }

    /// A pass without a tick (a DPC, a wake) charges nothing; the idle thread
    /// has no quantum.
    #[test]
    fn only_the_passes_with_a_tick_charge_the_quantum() {
        let (mut s, boot) = scheduler();
        s.dispatch(0, 0);
        // SAFETY: test thread, valid.
        let used = |t: *mut Thread| unsafe { (*t).quantum_use };
        assert_eq!(used(boot), QuantumUse::default());
        s.dispatch(0, 1);
        assert_eq!(used(boot), QuantumUse { charges: 1, whole: 0, ends: 0 });
        s.dispatch(0, QUANTUM_TICKS * 3);
        assert_eq!(used(boot), QuantumUse { charges: 2, whole: 1, ends: 1 }, "an end without a peer counts");
        let idle = s.idle[0];
        assert_eq!(s.select_next(0), idle, "nothing else is ready");
        s.dispatch(0, 5);
        assert_eq!(used(idle), QuantumUse::default());
        assert_eq!(s.clock, 1 + 3 * u64::from(QUANTUM_TICKS) + 5, "its ticks count for the clock");
    }

    /// The bounds hold whatever the passes charge and whatever the
    /// current thread had left of its quantum: every sequence of up to six
    /// passes charging one to four ticks each.
    #[test]
    fn the_quantum_end_bounds_hold_for_any_charges() {
        for len in 0..=6u32 {
            for code in 0..4u32.pow(len) {
                let charges: Vec<u32> = (0..len).map(|i| code / 4u32.pow(i) % 4 + 1).collect();
                for quantum in 1..=QUANTUM {
                    let used = spin(quantum, &charges);
                    let expected = spinning_quantum_ends(used);
                    assert!(expected.contains(&used.ends), "{charges:?}, quantum {quantum}: {used:?}, {expected:?}");
                }
            }
        }
    }

    #[test]
    fn a_lower_priority_thread_waits_while_a_higher_one_runs() {
        let (mut s, boot) = scheduler();
        let low = thread(NORMAL_PRIORITY - 1);
        assert!(!ready(&mut s, low, false));
        assert_eq!(s.dispatch(0, QUANTUM_TICKS * 3), None, "quantum over, but no peer");
        assert_eq!(s.current[0], boot);
        assert_eq!(s.select_next(0), low, "it runs once the current thread waits");
    }

    #[test]
    fn a_preempted_thread_resumes_before_its_peers() {
        let (mut s, boot) = scheduler();
        let peer = thread(NORMAL_PRIORITY);
        let high = thread(NORMAL_PRIORITY + 1);
        ready(&mut s, peer, false);
        ready(&mut s, high, false);
        assert_eq!(s.dispatch(0, 0), Some(high));
        assert_eq!(s.select_next(0), boot, "back at the head of its queue, before its peer");
        assert_eq!(s.select_next(0), peer);
    }

    #[test]
    fn a_thread_preempted_at_the_end_of_its_quantum_goes_after_its_peers() {
        let (mut s, boot) = scheduler();
        let peer = thread(NORMAL_PRIORITY);
        let high = thread(NORMAL_PRIORITY + 1);
        ready(&mut s, peer, false);
        ready(&mut s, high, false);
        assert_eq!(s.dispatch(0, QUANTUM_TICKS), Some(high));
        assert_eq!(s.select_next(0), peer);
        assert_eq!(s.select_next(0), boot);
    }

    #[test]
    fn idle_runs_when_nothing_is_ready_and_is_never_queued() {
        let (mut s, boot) = scheduler();
        assert_eq!(s.select_next(0), s.idle[0], "the boot thread waits");
        assert_eq!(s.dispatch(0, 5), None, "idle keeps the processor");
        assert_eq!(s.summary, 0);
        assert!(ready(&mut s, boot, false), "any ready thread preempts idle");
        assert_eq!(s.dispatch(0, 0), Some(boot));
        assert_eq!(s.summary, 0, "idle was not queued");
        assert_eq!(state(boot), ThreadState::Running);
    }

    // ── Boosts ───────────────────────────────────────────────────────────────

    #[test]
    fn a_wait_boost_raises_from_the_base_up_to_fifteen() {
        assert_eq!(wait_boost(8, 8, 1), 9);
        assert_eq!(wait_boost(7, 7, 0), 7, "no increment, no boost");
        assert_eq!(wait_boost(12, 12, 6), 15, "variable priorities stay below real time");
        assert_eq!(wait_boost(4, 10, 2), 10, "a higher current priority is kept");
        assert_eq!(wait_boost(4, 5, 2), 6, "from the base, not from the current priority");
        assert_eq!(wait_boost(16, 16, 6), 16, "real-time threads are never boosted");
        assert_eq!(wait_boost(15, 15, 6), 15);
    }

    #[test]
    fn a_boost_decays_one_level_per_quantum_down_to_the_base() {
        assert_eq!(decay(7, 9), 8);
        assert_eq!(decay(7, 8), 7);
        assert_eq!(decay(7, 7), 7, "never below the base");
        assert_eq!(decay(0, 0), 0);
    }

    #[test]
    fn a_woken_thread_preempts_then_yields_as_its_boost_decays() {
        let (mut s, boot) = scheduler();
        let woken = thread(NORMAL_PRIORITY - 1);
        // SAFETY: thread du test, hors file.
        assert!(unsafe { s.ready_unwaited(woken, 2) }, "boosted above the boot thread");
        assert_eq!(s.dispatch(0, 0), Some(woken));
        assert_eq!(s.dispatch(0, QUANTUM_TICKS), Some(boot), "one level down: a peer of the boot thread");
        assert_eq!(priority(woken), NORMAL_PRIORITY);
        assert_eq!(s.dispatch(0, QUANTUM_TICKS), Some(woken), "round robin at the decayed priority");
        assert_eq!(s.dispatch(0, QUANTUM_TICKS), Some(boot), "back at its base, below the boot thread");
        assert_eq!(priority(woken), NORMAL_PRIORITY - 1);
        assert_eq!(priority(boot), NORMAL_PRIORITY, "an unboosted thread keeps its priority");
    }

    /// What `boost_self_test` asserts at boot holds at any instant where
    /// the waker runs again, whatever the interrupts charge and whatever the
    /// waker had left of its quantum: every sequence of up to six interrupts
    /// charging one to three ticks each, after `pending` ticks charged to the
    /// waker as it is preempted. An equality with the waker's priority, the
    /// old judgement, is wrong from the third interrupt on.
    #[test]
    fn the_decayed_boost_bounds_hold_whenever_the_waker_runs() {
        let mut at_base = 0;
        for code in 0..3u32.pow(6) {
            let charges = [0, 1, 2, 3, 4, 5].map(|i| code / 3u32.pow(i) % 3 + 1);
            for (left, pending) in (1..=QUANTUM).flat_map(|left| [0, 1, 2].map(|pending| (left, pending))) {
                let (mut s, boot) = scheduler();
                let woken = thread(NORMAL_PRIORITY - 1);
                // SAFETY: test threads; the woken one is in no queue.
                unsafe {
                    (*boot).quantum = left;
                    s.ready_unwaited(woken, 2);
                }
                assert_eq!(priority(woken), NORMAL_PRIORITY + 1);
                assert_eq!(s.dispatch(0, pending), Some(woken), "it preempts its waker");
                for (charged, ticks) in (1..).zip(charges) {
                    s.dispatch(0, ticks);
                    if s.current[0] == boot {
                        let expected = decayed_boost(NORMAL_PRIORITY, charged);
                        let seen = priority(woken);
                        assert!(expected.contains(&seen), "{charges:?}, {left} left: {seen} after {charged}");
                        at_base += u32::from(seen < NORMAL_PRIORITY);
                    }
                }
            }
        }
        assert!(at_base > 0, "the woken thread never went down to its base");
        for charged in 0..3 {
            let expected = decayed_boost(NORMAL_PRIORITY, charged);
            assert_eq!(expected, NORMAL_PRIORITY..=NORMAL_PRIORITY, "two levels lost in one quantum are seen");
        }
    }

    fn quantum(t: *mut Thread) -> i32 {
        // SAFETY: thread du test.
        unsafe { (*t).quantum }
    }

    #[test]
    fn a_wake_that_raises_the_priority_gives_a_fresh_quantum() {
        let (mut s, _) = scheduler();
        let t = thread(NORMAL_PRIORITY - 1);
        // SAFETY: thread du test, hors file.
        unsafe {
            (*t).quantum = 1;
            s.ready_unwaited(t, 2);
        }
        assert_eq!((priority(t), quantum(t)), (NORMAL_PRIORITY + 1, QUANTUM));
    }

    #[test]
    fn a_thread_that_waits_often_still_ends_its_quantum_and_decays() {
        let (mut s, _) = scheduler();
        let t = thread(NORMAL_PRIORITY);
        // SAFETY: thread du test, retiré de sa file entre deux réveils.
        let wake = |s: &mut Scheduler| unsafe {
            s.ready_unwaited(t, 1);
            s.unready(t);
        };
        wake(&mut s);
        assert_eq!((priority(t), quantum(t)), (NORMAL_PRIORITY + 1, QUANTUM), "boosted, fresh quantum");
        for left in (1..QUANTUM).rev() {
            wake(&mut s);
            assert_eq!((priority(t), quantum(t)), (NORMAL_PRIORITY + 1, left), "each wait costs one unit");
        }
        wake(&mut s);
        assert_eq!((priority(t), quantum(t)), (NORMAL_PRIORITY, QUANTUM), "quantum over: one level down");
        wake(&mut s);
        assert_eq!(priority(t), NORMAL_PRIORITY + 1, "boosted again from its base");
    }

    #[test]
    fn a_real_time_thread_keeps_its_priority_when_woken() {
        let (mut s, _) = scheduler();
        let t = thread(LOW_REALTIME_PRIORITY + 2);
        // SAFETY: thread du test, hors file.
        unsafe { s.ready_unwaited(t, 6) };
        assert_eq!(priority(t), LOW_REALTIME_PRIORITY + 2);
    }

    // ── Famine ───────────────────────────────────────────────────────────────

    #[test]
    fn a_starved_thread_runs_at_fifteen_for_a_double_quantum_then_returns_to_its_base() {
        let (mut s, boot) = scheduler();
        let low = thread(4);
        ready(&mut s, low, false);
        assert_eq!(s.dispatch(0, STARVATION_TICKS as u32 - 1), None, "the boot thread keeps the processor");
        assert!(!s.scan_starved(STARVATION_TICKS), "not starved yet");
        assert_eq!(priority(low), 4);
        assert_eq!(s.dispatch(0, 1), None);
        assert!(s.scan_starved(STARVATION_TICKS), "starved: raised above the boot thread");
        assert_eq!(priority(low), LOW_REALTIME_PRIORITY - 1);
        assert_eq!(s.dispatch(0, 0), Some(low));
        assert_eq!(s.dispatch(0, 2 * QUANTUM_TICKS - 1), None, "a double quantum");
        assert_eq!(s.dispatch(0, 1), Some(boot), "back at its base once it is over");
        assert_eq!(priority(low), 4);
    }

    /// The scheduler's clock counts tick boundaries, as KiScanReadyQueues
    /// counts `KeTickCount`: a thread readied in the last millisecond of a
    /// tick is raised by a scan right after its 400th boundary, 3 991 ms of
    /// interrupt time later, never before. The `ke-starvation` scenario
    /// asked for 4 s and failed once in CI at 3 998 ms; it now checks the
    /// boundaries passed.
    #[test]
    fn a_starved_thread_is_raised_once_its_tick_boundaries_are_passed_not_after_four_seconds() {
        const MS: u64 = 10_000;
        const TICK: u64 = hal::timer::TICK_INTERVAL_MS * MS;
        /// Clock interrupts, one per millisecond (the most that timers ask
        /// for, ADR-028), until the interrupt time `to`; the ticks they complete are charged as the
        /// clock interrupt and the DISPATCH interrupt do (`ki_clock_interrupt`,
        /// `schedule`).
        fn run_to(s: &mut Scheduler, now: &mut u64, to: u64) {
            while *now < to {
                let next = *now + hal::timer::CLOCK_RESOLUTION_MS * MS;
                let ticks = hal::timer::ticks_completed(*now, next);
                if ticks > 0 {
                    s.dispatch(0, ticks);
                }
                *now = next;
            }
        }
        let (mut s, _) = scheduler();
        let mut now = 0;
        run_to(&mut s, &mut now, 7 * TICK + 9 * MS);
        let ready_at = now;
        let low = thread(4);
        ready(&mut s, low, false);
        let boundary = (ready_at / TICK + STARVATION_TICKS) * TICK;
        run_to(&mut s, &mut now, boundary - MS);
        assert!(!s.scan_starved(STARVATION_TICKS), "a boundary short, 3 990 ms later");
        assert_eq!(priority(low), 4);
        run_to(&mut s, &mut now, boundary);
        assert!(s.scan_starved(STARVATION_TICKS), "raised above the boot thread");
        assert_eq!(priority(low), LOW_REALTIME_PRIORITY - 1);
        assert_eq!(u64::from(hal::timer::ticks_completed(ready_at, now)), STARVATION_TICKS);
        assert_eq!(now - ready_at, (STARVATION_TICKS - 1) * TICK + MS, "less than 4 s");
    }

    #[test]
    fn a_scan_raises_ten_variable_priority_threads_below_fifteen_at_most() {
        let (mut s, _) = scheduler();
        let lows: Vec<_> = (0..STARVATION_BOOSTS + 2).map(|_| thread(3)).collect();
        let others = [thread(LOW_REALTIME_PRIORITY - 1), thread(LOW_REALTIME_PRIORITY)];
        for &t in lows.iter().chain(&others) {
            ready(&mut s, t, false);
        }
        s.clock = STARVATION_TICKS;
        s.scan_starved(STARVATION_TICKS);
        let raised = |lows: &[*mut Thread]| lows.iter().filter(|&&t| priority(t) == LOW_REALTIME_PRIORITY - 1).count();
        assert_eq!(raised(&lows), STARVATION_BOOSTS);
        assert_eq!(others.map(priority), [LOW_REALTIME_PRIORITY - 1, LOW_REALTIME_PRIORITY]);
        // SAFETY: threads du test.
        assert!(others.iter().all(|&t| !unsafe { (*t).starvation_boost }), "nothing to raise at 15 and above");
        s.clock += STARVATION_TICKS;
        s.scan_starved(STARVATION_TICKS);
        assert_eq!(raised(&lows), lows.len(), "the rest at the next scan");
    }

    #[test]
    fn a_starved_thread_that_waits_loses_its_raise() {
        let (mut s, _) = scheduler();
        let low = thread(4);
        ready(&mut s, low, false);
        s.clock = STARVATION_TICKS;
        s.scan_starved(STARVATION_TICKS);
        // SAFETY: thread du test : il s'exécute, attend, puis est réveillé.
        unsafe {
            s.unready(low);
            s.ready_unwaited(low, 1);
        }
        assert_eq!((priority(low), quantum(low)), (5, QUANTUM), "its base plus the wake's increment");
    }

    #[test]
    fn a_boosted_thread_alone_still_decays() {
        let (mut s, boot) = scheduler();
        // SAFETY: thread courant du test, hors file.
        unsafe { (*boot).priority = NORMAL_PRIORITY + 2 };
        assert_eq!(s.dispatch(0, QUANTUM_TICKS), None, "nothing else is ready");
        assert_eq!(priority(boot), NORMAL_PRIORITY + 1);
    }

    #[test]
    fn unready_removes_a_thread_and_clears_its_priority() {
        let (mut s, _) = scheduler();
        let a = thread(4);
        let b = thread(4);
        ready(&mut s, a, false);
        ready(&mut s, b, false);
        // SAFETY: threads du test.
        unsafe { s.unready(a) };
        assert_eq!(s.highest_for(0), Some(4));
        // SAFETY: comme ci-dessus.
        unsafe { s.unready(b) };
        assert_eq!(s.highest_for(0), None);
        assert_eq!(s.select_next(0), s.idle[0]);
    }

    // ── Plusieurs processeurs (ADR-029) ──────────────────────────────────────

    /// Un ordonnanceur à `n` processeurs : le 0 exécute un thread de priorité
    /// normale, les autres leur thread idle.
    fn processors(n: usize) -> (Box<Scheduler>, *mut Thread) {
        let (mut s, boot) = scheduler();
        for cpu in 1..n {
            let idle = thread(IDLE_PRIORITY);
            // SAFETY: threads du test, jamais libérés.
            unsafe { s.start(cpu, idle, idle) };
        }
        assert_eq!(s.take_pokes(), 0);
        (s, boot)
    }

    fn with_affinity(priority: u8, affinity: u32) -> *mut Thread {
        let t = thread(priority);
        // SAFETY: thread du test, à lui seul.
        unsafe { (*t).affinity = affinity };
        t
    }

    #[test]
    fn a_ready_thread_goes_to_an_idle_processor_which_takes_it() {
        let (mut s, boot) = processors(3);
        let t = thread(NORMAL_PRIORITY);
        assert!(ready(&mut s, t, false));
        let poked = s.take_pokes();
        assert_eq!(poked.count_ones(), 1, "one processor designated: {poked:#b}");
        let cpu = poked.trailing_zeros() as usize;
        assert_ne!(cpu, 0, "an idle processor, not the busy one");
        assert_eq!(s.dispatch(cpu, 0), Some(t));
        assert_eq!(s.current[0], boot, "the boot processor keeps its thread");
    }

    #[test]
    fn two_ready_threads_go_to_two_idle_processors() {
        let (mut s, _) = processors(3);
        let (a, b) = (thread(NORMAL_PRIORITY), thread(NORMAL_PRIORITY));
        assert!(ready(&mut s, a, false));
        assert!(ready(&mut s, b, false));
        assert_eq!(s.take_pokes(), 0b110, "each its own processor");
        assert_eq!(s.dispatch(1, 0), Some(a));
        assert_eq!(s.dispatch(2, 0), Some(b));
    }

    #[test]
    fn a_designated_processor_that_finds_nothing_is_idle_again() {
        let (mut s, _) = processors(2);
        let t = thread(NORMAL_PRIORITY);
        ready(&mut s, t, false);
        assert_eq!(s.take_pokes(), 0b10);
        // SAFETY: le thread prêt du test.
        unsafe { s.unready(t) };
        assert_eq!(s.dispatch(1, 0), None);
        assert!(ready(&mut s, thread(NORMAL_PRIORITY), false));
        assert_eq!(s.take_pokes(), 0b10, "designated again");
    }

    #[test]
    fn a_processor_takes_only_the_threads_of_its_affinity() {
        let (mut s, _) = processors(2);
        let pinned = with_affinity(NORMAL_PRIORITY + 2, BOOT_PROCESSOR);
        let free = thread(NORMAL_PRIORITY);
        ready(&mut s, pinned, false);
        assert_eq!(s.take_pokes(), 0b01, "the boot processor's thread is less urgent");
        ready(&mut s, free, false);
        assert_eq!(s.take_pokes(), 0b10);
        assert_eq!(s.dispatch(1, 0), Some(free), "the pinned thread, more urgent, is not its own");
        assert_eq!(s.dispatch(0, 0), Some(pinned));
    }

    #[test]
    fn a_ready_thread_preempts_the_least_urgent_of_the_busy_processors() {
        let (mut s, _) = processors(3);
        let (low, mid) = (thread(4), thread(6));
        ready(&mut s, low, false);
        ready(&mut s, mid, false);
        s.take_pokes();
        assert_eq!(s.dispatch(1, 0), Some(mid), "the most urgent ready thread first");
        assert_eq!(s.dispatch(2, 0), Some(low));
        let urgent = thread(10);
        assert!(ready(&mut s, urgent, false));
        assert_eq!(s.take_pokes(), 0b100, "processor 2 runs the least urgent thread");
        assert_eq!(s.dispatch(2, 0), Some(urgent));
        assert_eq!(state(low), ThreadState::Ready);
        let peer = thread(6);
        assert!(!ready(&mut s, peer, false), "nobody runs a less urgent thread than it");
        assert_eq!(s.take_pokes(), 0);
    }

    #[test]
    fn threads_readied_together_designate_different_processors() {
        // Vortex on PR 255: under one hold of the lock, the second urgent
        // thread designated the processor the first had designated.
        let (mut s, _) = processors(3);
        let (low, mid) = (thread(4), thread(6));
        ready(&mut s, low, false);
        ready(&mut s, mid, false);
        s.take_pokes();
        assert_eq!(s.dispatch(1, 0), Some(mid));
        assert_eq!(s.dispatch(2, 0), Some(low));
        let (a, b) = (thread(15), thread(15));
        assert!(ready(&mut s, a, false));
        assert!(ready(&mut s, b, false));
        assert_eq!(s.take_pokes(), 0b110, "the two least urgent processors");
        assert_eq!(s.dispatch(2, 0), Some(a));
        assert_eq!(s.dispatch(1, 0), Some(b));
        // Idle processors designated count for the next ones too.
        let (mut s, _) = processors(3);
        let urgent = [thread(10), thread(10), thread(10)];
        for t in urgent {
            assert!(ready(&mut s, t, false));
        }
        assert_eq!(s.take_pokes(), 0b111, "two idle processors, then the busy one");
        // A processor that examined its switch is designated by its thread
        // again.
        assert_eq!(s.dispatch(0, 0), Some(urgent[0]));
        assert_eq!(s.dispatch(1, 0), Some(urgent[1]));
        assert_eq!(s.dispatch(2, 0), Some(urgent[2]));
        assert!(ready(&mut s, thread(11), false));
        assert_eq!(s.take_pokes().count_ones(), 1);
    }

    #[test]
    fn a_thread_its_affinity_excludes_leaves_its_processor() {
        let (mut s, _) = processors(2);
        let t = thread(NORMAL_PRIORITY);
        ready(&mut s, t, false);
        s.take_pokes();
        assert_eq!(s.dispatch(1, 0), Some(t));
        // SAFETY: un thread du test, courant sur le processeur 1.
        unsafe { s.set_affinity(t, BOOT_PROCESSOR) };
        assert_eq!(s.take_pokes(), 0b10, "its processor examines it");
        assert_eq!(s.dispatch(1, 0), Some(s.idle[1]), "it leaves, nothing else for processor 1");
        assert_eq!(state(t), ThreadState::Ready);
        assert_eq!(s.highest_for(1), None);
        assert_eq!(s.highest_for(0), Some(NORMAL_PRIORITY));
    }

    #[test]
    fn only_the_boot_processor_advances_the_scheduler_clock() {
        let (mut s, _) = processors(2);
        s.dispatch(1, 5);
        assert_eq!(s.clock, 0);
        s.dispatch(0, 5);
        assert_eq!(s.clock, 5);
    }

    #[test]
    fn a_running_thread_lowered_under_a_ready_one_designates_its_processor() {
        let (mut s, _) = processors(2);
        let (t, waiting) = (thread(10), thread(9));
        ready(&mut s, t, false);
        s.take_pokes();
        assert_eq!(s.dispatch(1, 0), Some(t));
        // Processor 1 only: the boot processor's thread is not less urgent.
        // SAFETY: thread du test, à lui seul.
        unsafe { (*waiting).affinity = 0b10 };
        ready(&mut s, waiting, false);
        assert_eq!(s.take_pokes(), 0);
        // SAFETY: un thread du test, courant sur le processeur 1.
        assert!(unsafe { s.set_base_priority(t, 4) });
        assert_eq!(s.take_pokes(), 0b10);
        assert_eq!(s.dispatch(1, 0), Some(waiting));
    }
}
