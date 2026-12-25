//! Les autres processeurs (ADR-029). Au bout de la phase 1, le processeur
//! de démarrage démarre ceux de la MADT (`hal::smp`), un à la fois, chacun
//! avec deux piles de `mm::kstack` (sa première pile et celle de ses doubles
//! fautes), puis vérifie que l'horloge de chacun interrompt.
//!
//! Un AP démarré attend d'abord (`sti; hlt`), son horloge comptant ses
//! interruptions (KPCR) : il ne touche qu'à ses piles, son KPCR, sa GDT, son
//! TSS et son APIC, et fait le travail qu'on lui demande ([`run_on`]) : le
//! test du TLB shootdown ([`check_shootdown`], [`check_batched_shootdown`]). Les vérifications faites,
//! chacun entre dans l'ordonnancement de Ke (`ke::sched::run_processor`) : sa
//! première pile devient celle de son thread idle, et il prend les threads
//! prêts que leur affinité lui permet (ADR-029). Un thread noyau par AP, que
//! son affinité y mène, vérifie qu'ils s'exécutent tous à la fois
//! ([`check_scheduling`]).
//!
//! Dans VirtualBox seulement, le dernier processeur est retiré avant s'il
//! arrête l'horloge de la machine quand il calcule
//! ([`retire_the_clock_processor`]).

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use alloc::sync::Arc;

use hal::smp::Start;
use mm::address_space::AddressSpace;
use mm::kstack::KernelStack;
use mm::pfn::{self, PageUsage};
use mm::{MmPageTables, Pfn};
use x86_64::structures::paging::PageTableFlags;
use x86_64::{PhysAddr, VirtAddr};

/// Les interruptions d'horloge que [`start`] attend de chaque processeur.
const CLOCK_CHECK_MINIMUM: u64 = 10;

/// Le pas de cette attente, en microsecondes.
const CLOCK_CHECK_STEP_MICROSECONDS: u64 = 10_000;

/// Le temps qu'a chaque horloge pour en compter [`CLOCK_CHECK_MINIMUM`], en
/// pas de [`CLOCK_CHECK_STEP_MICROSECONDS`] : deux secondes. Il en faut un
/// dixième, une par tick de 10 ms, mais QEMU sans accélérateur, sur un hôte
/// chargé, livre en retard celles d'un vCPU qui attend l'hôte : 4 en 100 ms,
/// sur les trois processeurs à la fois, quand deux noyaux se compilaient à
/// côté et que l'horloge interrompait toutes les millisecondes.
const CLOCK_CHECK_STEPS: u64 = 200;

/// Démarre les processeurs de la MADT des tables ACPI de `rsdp`, puis
/// vérifie leurs horloges. Sans MADT, sans pages sous 1 Mio pour le
/// trampoline, ou avec un seul processeur, ne fait rien. Un processeur qui
/// ne démarre pas arrête les démarrages (le dit le journal) : les autres
/// restent arrêtés.
///
/// # IRQL
/// PASSIVE_LEVEL, sur le processeur de démarrage, une fois.
pub fn start(rsdp: u64) {
    let Some(apics) = hal::acpi::processors(rsdp) else {
        log::info!("[smp] no MADT: one processor");
        return;
    };
    let ids = apics.ids();
    let plural = if ids.len() == 1 { "" } else { "s" };
    log::info!("[smp] {} processor{plural} in the MADT", ids.len());
    if apics.ignored > 0 {
        log::warn!("[smp] {} more processors ignored: {} at most", apics.ignored, hal::pcr::MAX_PROCESSORS);
    }
    let own = hal::pcr::current().apic_id();
    if ids.iter().all(|&id| id == own) {
        return;
    }
    let Some(trampoline) = mm::trampoline_pages() else {
        log::warn!("[smp] no memory below 1 MiB for the startup trampoline: one processor");
        return;
    };
    let x2apic = hal::timer::x2apic();
    if apics.unreachable(x2apic) > 0 {
        log::warn!(
            "[smp] {} processors with an APIC ID above {:#x}, which xAPIC mode does not reach: not started",
            apics.unreachable(x2apic),
            hal::acpi::MAX_XAPIC_ID
        );
    }
    for apic_id in apics.others(own, x2apic) {
        let number = hal::pcr::active_count();
        let Some(stack) = mm::kstack::allocate() else {
            log::error!("[smp] no kernel stacks for processor {number}: the others stay stopped");
            break;
        };
        let Some(double_fault) = mm::kstack::allocate() else {
            // SAFETY: allocated just above; nothing runs on it.
            unsafe { mm::kstack::free(stack) };
            log::error!("[smp] no kernel stacks for processor {number}: the others stay stopped");
            break;
        };
        let start = Start { number, apic_id, stack_top: stack.top, double_fault_top: double_fault.top };
        // SAFETY: the trampoline pages are Mm's, below 1 MiB, for the startup
        // alone; `number` is the count of processors started; both stacks
        // are fresh and the new processor's for good; `apic_id` is a
        // processor of the MADT other than this one, waiting for INIT.
        if !unsafe { hal::smp::start_processor(trampoline, &start, processor_main) } {
            // Its stacks stay allocated: it may still start and use them.
            log::error!("[smp] processor {number} (APIC {apic_id}) did not start: the others stay stopped");
            break;
        }
    }
    check_clocks();
    check_shootdown();
    check_batched_shootdown();
    let retired = retire_the_clock_processor();
    if hal::pcr::active_count() > 1 {
        SCHEDULING.store(true, Ordering::Release);
        check_scheduling();
        crate::clock_check::at_rest("smp", if retired { REST_MEASURES_AFTER_STOP } else { 1 });
        check_short_waits();
    }
}

/// Un silence de l'horloge du processeur de démarrage qui la dit arrêtée, en
/// millisecondes : elle interrompt au moins toutes les 10 ms.
const STOPPED_CLOCK_MS: u64 = 100;

/// Le temps qu'a le dernier processeur pour voir ce silence, en
/// millisecondes : l'horloge de VirtualBox s'arrête jusqu'à 150 ms après
/// qu'il s'est mis à calculer.
const CLOCK_STOP_ROUND_MS: u64 = 500;

/// Les essais, tous nécessaires pour retirer un processeur : un hôte chargé
/// peut arrêter une fois le processeur de démarrage 100 ms.
const CLOCK_STOP_ROUNDS: u32 = 3;

/// Les mesures de l'horloge au repos après ces essais, qui l'ont arrêtée : 300
/// ms chacune, le temps que VirtualBox rattrape son retard.
const REST_MEASURES_AFTER_STOP: u32 = 5;

/// Aucun processeur n'est à retirer.
const NO_PROCESSOR: u32 = u32::MAX;

/// Le processeur qui doit se retirer ([`processor_main`]).
static RETIRING: AtomicU32 = AtomicU32::new(NO_PROCESSOR);

/// Contourne un défaut de VirtualBox (docs/compat/vbox.md, « Contourné :
/// l'horloge virtuelle s'arrête ») : quand il passe par Hyper-V, l'horloge
/// d'une machine à plusieurs processeurs s'arrête tant que le dernier
/// calcule. Le thread de l'hôte qui exécute ce processeur fait avancer tous
/// les timers, et rien ne l'en fait sortir. Si le dernier processeur démarré
/// le montre ([`clock_stops_while_busy`]), il est retiré : arrêté, il laisse
/// ce thread aux timers.
///
/// Hors de VirtualBox, ne fait rien. Dans un VirtualBox sans ce défaut
/// (l'accélération sans Hyper-V, une version corrigée), tous les processeurs
/// restent. La feature `test-retire-processor` fait l'essai puis le retrait
/// partout, quoi que dise l'essai (scénario `retire-processor`).
///
/// Rend `true` si le processeur est retiré. Sans TSC étalonné
/// (`hal::timer::one_shot`), ne fait rien non plus : l'essai lirait l'heure
/// de l'horloge arrêtée, sans fin.
///
/// # IRQL
/// PASSIVE_LEVEL, sur le processeur de démarrage, avant que les autres
/// ordonnancent.
fn retire_the_clock_processor() -> bool {
    let forced = cfg!(feature = "test-retire-processor");
    let count = hal::pcr::active_count();
    if count < 2 || !hal::timer::one_shot() || !(forced || hal::vmmdev::find().is_some()) {
        return false;
    }
    let last = count - 1;
    let (start, frequency) = hal::timer::performance_counter();
    let stops = clock_stops_while_busy(last);
    let elapsed_ms = hal::timer::performance_counter().0.saturating_sub(start) / (frequency / 1_000).max(1);
    match stops {
        Some(true) => log::warn!(
            "[smp] the clock stops while processor {last} computes, seen in {elapsed_ms} ms: a defect of VirtualBox (docs/compat/vbox.md)"
        ),
        Some(false) => log::info!("[smp] the clock runs while processor {last} computes, seen in {elapsed_ms} ms"),
        None => log::error!("[smp] processor {last} did not say whether the clock runs while it computes"),
    }
    (stops == Some(true) || forced) && retire(last)
}

/// L'horloge du processeur de démarrage s'arrête tant que le processeur
/// `last`, inactif, calcule : [`CLOCK_STOP_ROUNDS`] essais de suite le
/// disent. `None` s'il n'a pas répondu.
///
/// # IRQL
/// PASSIVE_LEVEL, sur le processeur de démarrage.
fn clock_stops_while_busy(last: u32) -> Option<bool> {
    for _ in 0..CLOCK_STOP_ROUNDS {
        if run_on_within(last, clock_stops, 0, CLOCK_STOP_ROUND_MS + WORK_TIMEOUT_MS)? == 0 {
            return Some(false);
        }
    }
    Some(true)
}

/// Fait se retirer le processeur `last`, le dernier démarré, inactif
/// (`hal::smp::retire`) : il ne compte plus parmi les processeurs. `false`
/// s'il n'a pas répondu : il reste.
///
/// # IRQL
/// PASSIVE_LEVEL, sur le processeur de démarrage, avant que les autres
/// ordonnancent.
fn retire(last: u32) -> bool {
    let retired = || hal::pcr::active_count() == last;
    RETIRING.store(last, Ordering::Release);
    if !wait_for(retired) {
        // Withdrawn, unless the processor has just taken it.
        if RETIRING.compare_exchange(last, NO_PROCESSOR, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            log::error!("[smp] processor {last} did not retire");
            return false;
        }
        while !retired() {
            core::hint::spin_loop();
        }
    }
    log::warn!("[smp] processor {last} retired: {last} left");
    true
}

/// Sur le dernier processeur : calcule, sans rien qui rende la main à
/// l'hyperviseur, jusqu'à voir l'horloge du processeur de démarrage arrêtée
/// ([`STOPPED_CLOCK_MS`]) : 1 ; ou pendant [`CLOCK_STOP_ROUND_MS`] : 0.
fn clock_stops(_: u64) -> u64 {
    let interrupts = || hal::pcr::processor(0).map_or(0, hal::pcr::Kpcr::clock_interrupts);
    let (start, frequency) = hal::timer::performance_counter();
    let millisecond = frequency / 1_000;
    let mut silence = hal::clock::ClockSilence::new(start, interrupts(), millisecond);
    loop {
        let (now, _) = hal::timer::performance_counter();
        if silence.observe(now, interrupts()) >= STOPPED_CLOCK_MS * millisecond {
            return 1;
        }
        if now.saturating_sub(start) >= CLOCK_STOP_ROUND_MS * millisecond {
            return 0;
        }
        core::hint::spin_loop();
    }
}

/// Le temps qu'ont les AP pour ordonnancer, puis les threads de
/// [`check_scheduling`] pour finir, en unités de 100 ns : deux secondes (QEMU
/// sans accélérateur, sur un hôte chargé).
const SCHEDULING_CHECK_TIMEOUT: u64 = 20_000_000;

/// Les threads de [`check_scheduling`] arrivés sur leur processeur.
static ARRIVED: AtomicU32 = AtomicU32::new(0);

/// Ceux qui ont vu tous les autres arrivés, sans quitter leur processeur.
static TOGETHER: AtomicU32 = AtomicU32::new(0);

/// Ceux qui se sont trouvés ailleurs que sur leur processeur.
static MISPLACED: AtomicU32 = AtomicU32::new(0);

/// Attend `done` au plus [`SCHEDULING_CHECK_TIMEOUT`], par pas de 1 ms ;
/// `true` s'il est vrai.
fn wait_for(done: impl Fn() -> bool) -> bool {
    let deadline = hal::timer::interrupt_time() + SCHEDULING_CHECK_TIMEOUT;
    while !done() {
        if hal::timer::interrupt_time() > deadline {
            return false;
        }
        hal::timer::delay_microseconds(1_000);
    }
    true
}

/// Vérifie que les AP ordonnancent : chacun prend son thread idle, puis un
/// thread noyau créé sur le processeur de démarrage, que son affinité mène à
/// lui seul (`ke::sched::set_current_affinity`). Chaque thread attend sur son
/// processeur, sans le céder, que tous soient arrivés : ils s'exécutent tous à
/// la fois.
///
/// # IRQL
/// PASSIVE_LEVEL, sur le processeur de démarrage.
fn check_scheduling() {
    let count = hal::pcr::active_count();
    let all = u32::MAX >> (32 - count);
    if !wait_for(|| ke::sched::scheduling_processors() == all) {
        log::error!(
            "[smp] scheduling failed: processors {:#b} schedule, not {all:#b}",
            ke::sched::scheduling_processors()
        );
        return;
    }
    log::info!("[smp] {count} processors schedule");
    let mut threads = [None; hal::pcr::MAX_PROCESSORS];
    for number in 1..count {
        let Some(stack) = mm::kstack::allocate() else {
            log::error!("[smp] scheduling failed: no kernel stack for processor {number}'s thread");
            break;
        };
        // SAFETY: the stack is this thread's alone until it is freed below,
        // once the thread is deleted; the context is a number, not a pointer.
        let tid = unsafe {
            ke::sched::create_kernel_thread(stack.top, 9, check_scheduling_thread, number as usize as *mut c_void)
        };
        let Some(tid) = tid else {
            // SAFETY: no thread got it.
            unsafe { mm::kstack::free(stack) };
            log::error!("[smp] scheduling failed: no thread for processor {number}");
            break;
        };
        threads[number as usize] = Some((tid, stack));
    }
    let ended = wait_for(|| threads.iter().flatten().all(|&(tid, _)| !ke::sched::is_thread_running(tid)));
    if !ended {
        log::error!("[smp] scheduling failed: a thread did not end ({} arrived)", ARRIVED.load(Ordering::Acquire));
        return;
    }
    for &(tid, stack) in threads.iter().flatten() {
        // SAFETY: the thread has ended: nothing runs on its stack once its
        // processor has left it; nothing else deletes it.
        unsafe {
            ke::sched::wait_until_switched_out(tid);
            ke::sched::delete_thread(tid);
            mm::kstack::free(stack);
        }
    }
    let (together, misplaced) = (TOGETHER.load(Ordering::Acquire), MISPLACED.load(Ordering::Acquire));
    if together == count - 1 && misplaced == 0 {
        log::info!("[smp] {together} threads ran at once, each on its processor");
    } else {
        log::error!("[smp] scheduling failed: {together} of {} threads ran at once, {misplaced} misplaced", count - 1);
    }
}

/// Ce que [`short_waits_thread`] a mesuré : la plus courte attente et la
/// médiane, en microsecondes ; 0 avant.
static SHORT_WAITS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// Vérifie que l'horloge du processeur de démarrage, qui seule fait expirer
/// les timers, est réarmée pour ceux d'un autre processeur
/// (`hal::timer::timer_due`, une IPI) : un thread noyau que son affinité mène
/// au dernier y attend une milliseconde, plusieurs fois. Sans IPI, chaque
/// attente finirait au tick suivant.
///
/// # IRQL
/// PASSIVE_LEVEL, sur le processeur de démarrage.
fn check_short_waits() {
    let number = hal::pcr::active_count() - 1;
    let Some(stack) = mm::kstack::allocate() else {
        log::error!("[smp] waits of 1 ms not checked: no kernel stack for the thread");
        return;
    };
    // SAFETY: the stack is this thread's alone until it is freed below, once
    // the thread is deleted; the context is a number, not a pointer.
    let tid =
        unsafe { ke::sched::create_kernel_thread(stack.top, 9, short_waits_thread, number as usize as *mut c_void) };
    let Some(tid) = tid else {
        // SAFETY: no thread got it.
        unsafe { mm::kstack::free(stack) };
        log::error!("[smp] waits of 1 ms not checked: no thread");
        return;
    };
    if !wait_for(|| !ke::sched::is_thread_running(tid)) {
        log::error!("[smp] waits of 1 ms too long on processor {number}: not over after 2 s");
        return;
    }
    // SAFETY: the thread has ended: nothing runs on its stack once its
    // processor has left it; nothing else deletes it.
    unsafe {
        ke::sched::wait_until_switched_out(tid);
        ke::sched::delete_thread(tid);
        mm::kstack::free(stack);
    }
    let [shortest, median] = [0, 1].map(|i: usize| SHORT_WAITS[i].load(Ordering::Acquire));
    crate::clock_check::check_short_waits("smp", number, (shortest, median));
}

/// Le thread de [`check_short_waits`], pour le processeur `context`.
fn short_waits_thread(context: *mut c_void) {
    let _ = ke::sched::set_current_affinity(1 << (context as usize as u32));
    let (shortest, median) = crate::clock_check::measure_short_waits();
    SHORT_WAITS[0].store(shortest, Ordering::Release);
    SHORT_WAITS[1].store(median, Ordering::Release);
}

/// Un thread de [`check_scheduling`], pour le processeur `context`.
fn check_scheduling_thread(context: *mut c_void) {
    let number = context as usize as u32;
    let _ = ke::sched::set_current_affinity(1 << number);
    if hal::pcr::current_number() != number {
        MISPLACED.fetch_add(1, Ordering::AcqRel);
        return;
    }
    let expected = hal::pcr::active_count() - 1;
    ARRIVED.fetch_add(1, Ordering::AcqRel);
    let deadline = hal::timer::interrupt_time() + SCHEDULING_CHECK_TIMEOUT;
    // Without giving up the processor: the others arrive meanwhile only if
    // they run on theirs at the same time.
    while ARRIVED.load(Ordering::Acquire) < expected {
        if hal::timer::interrupt_time() > deadline {
            return;
        }
        core::hint::spin_loop();
    }
    if hal::pcr::current_number() == number {
        TOGETHER.fetch_add(1, Ordering::AcqRel);
    } else {
        MISPLACED.fetch_add(1, Ordering::AcqRel);
    }
}

/// Les AP entrent dans l'ordonnancement ([`processor_main`]).
static SCHEDULING: AtomicBool = AtomicBool::new(false);

/// Vérifie que l'horloge de chaque processeur démarré interrompt : chacun en
/// reçoit au moins [`CLOCK_CHECK_MINIMUM`] en [`CLOCK_CHECK_STEPS`] pas.
///
/// # IRQL
/// PASSIVE_LEVEL, interruptions permises.
fn check_clocks() {
    let count = hal::pcr::active_count();
    let interrupts = |number| hal::pcr::processor(number).map_or(0, hal::pcr::Kpcr::clock_interrupts);
    let mut before = [0u64; hal::pcr::MAX_PROCESSORS];
    for number in 0..count {
        before[number as usize] = interrupts(number);
    }
    let counted = |before: &[u64]| {
        (0..count)
            .map(|number| interrupts(number) - before[number as usize])
            .fold((u64::MAX, 0), |(least, most), n| (least.min(n), most.max(n)))
    };
    let mut steps = 0;
    let (least, most) = loop {
        hal::timer::delay_microseconds(CLOCK_CHECK_STEP_MICROSECONDS);
        steps += 1;
        let (least, most) = counted(&before);
        if least >= CLOCK_CHECK_MINIMUM || steps == CLOCK_CHECK_STEPS {
            break (least, most);
        }
    };
    let elapsed = steps * CLOCK_CHECK_STEP_MICROSECONDS / 1000;
    if least >= CLOCK_CHECK_MINIMUM {
        log::info!(
            "[smp] {count} processors running, their clocks interrupting ({least} to {most} interrupts in {elapsed} ms)"
        );
    } else {
        log::error!("[smp] {count} processors, but a clock stopped: {least} to {most} interrupts in {elapsed} ms");
    }
}

/// L'entrée du noyau sur un processeur démarré (`hal::smp::ProcessorMain`) :
/// il le dit, fait le travail qu'on lui demande, son horloge interrompant,
/// puis entre dans l'ordonnancement.
///
/// # IRQL
/// PASSIVE_LEVEL, interruptions masquées à l'entrée.
fn processor_main(number: u32) -> ! {
    log::info!("[smp] processor {number} (APIC {}) running", hal::pcr::current().apic_id());
    while !SCHEDULING.load(Ordering::Acquire) {
        // `sti; hlt`: an interrupt between them still wakes the `hlt`; the
        // clock does at every tick of 10 ms.
        x86_64::instructions::interrupts::enable_and_hlt();
        do_work(number);
        if RETIRING.compare_exchange(number, NO_PROCESSOR, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            hal::smp::retire(number);
        }
    }
    x86_64::instructions::interrupts::disable();
    // SAFETY: once, on this processor, its number; after `ke::init`; on its
    // first stack, its own for good.
    unsafe { ke::sched::run_processor(number) }
}

/// Le travail demandé à un processeur inactif ([`run_on`]) : une routine,
/// son argument, puis son résultat. `abandoned` : le processeur a pris une
/// routine, mais n'a pas répondu à temps ; la place reste à elle jusqu'à sa
/// réponse.
struct Work {
    routine: AtomicUsize,
    argument: AtomicU64,
    result: AtomicU64,
    done: AtomicBool,
    abandoned: AtomicBool,
}

static WORK: [Work; hal::pcr::MAX_PROCESSORS] = [const {
    Work {
        routine: AtomicUsize::new(0),
        argument: AtomicU64::new(0),
        result: AtomicU64::new(0),
        done: AtomicBool::new(false),
        abandoned: AtomicBool::new(false),
    }
}; hal::pcr::MAX_PROCESSORS];

/// Le temps qu'a un processeur inactif pour faire un travail ([`run_on`]),
/// en millisecondes : il le prend au réveil de son horloge.
const WORK_TIMEOUT_MS: u64 = 1_000;

/// Fait exécuter `routine(argument)` par le processeur `number`, inactif,
/// et rend son résultat ; `None` s'il ne l'a pas fait en
/// [`WORK_TIMEOUT_MS`].
///
/// # IRQL
/// PASSIVE_LEVEL, sur le processeur de démarrage.
fn run_on(number: u32, routine: fn(u64) -> u64, argument: u64) -> Option<u64> {
    run_on_within(number, routine, argument, WORK_TIMEOUT_MS)
}

/// [`run_on`], avec `timeout_ms` millisecondes. Une routine que le
/// processeur n'a pas prise à temps est retirée ; une qu'il a prise garde
/// la place jusqu'à sa réponse, et la demande suivante rend `None` d'ici là
/// : sans quoi elle prendrait cette réponse tardive pour la sienne (Vortex
/// sur la PR 250).
///
/// # IRQL
/// PASSIVE_LEVEL, sur le processeur de démarrage.
fn run_on_within(number: u32, routine: fn(u64) -> u64, argument: u64, timeout_ms: u64) -> Option<u64> {
    let work = &WORK[number as usize];
    if work.abandoned.load(Ordering::Acquire) {
        if !work.done.load(Ordering::Acquire) {
            return None;
        }
        work.abandoned.store(false, Ordering::Relaxed);
    }
    work.done.store(false, Ordering::Relaxed);
    work.argument.store(argument, Ordering::Relaxed);
    work.routine.store(routine as usize, Ordering::Release);
    for _ in 0..timeout_ms {
        if work.done.load(Ordering::Acquire) {
            return Some(work.result.load(Ordering::Relaxed));
        }
        hal::timer::delay_microseconds(1_000);
    }
    // Still there: withdrawn, the processor will not take it. Gone: the
    // processor took it, and answers later.
    if work.routine.compare_exchange(routine as usize, 0, Ordering::Relaxed, Ordering::Relaxed).is_err() {
        work.abandoned.store(true, Ordering::Release);
    }
    None
}

/// Ce que rend [`slow_routine`], la routine qui répond trop tard.
const LATE_ANSWER: u64 = 0x4C41_5445_0000_0001;
/// Ce que rend [`echo`] dans [`check_abandoned_work`].
const ECHO: u64 = 0x4543_484F_0000_0002;
/// [`slow_routine`] a commencé.
static SLOW_STARTED: AtomicBool = AtomicBool::new(false);

/// Sur le processeur de test : attend `milliseconds`, puis rend
/// [`LATE_ANSWER`].
fn slow_routine(milliseconds: u64) -> u64 {
    SLOW_STARTED.store(true, Ordering::Release);
    hal::timer::delay_microseconds(milliseconds * 1_000);
    LATE_ANSWER
}

/// Sur le processeur de test : rend `value`.
fn echo(value: u64) -> u64 {
    value
}

/// Vérifie qu'une demande abandonnée par [`run_on_within`] (prise, mais pas
/// finie à temps) garde sa place : le processeur `target` prend une routine
/// de 200 ms, abandonnée après 20 ; la demande suivante doit rendre son
/// propre résultat, pas la réponse tardive de la première.
///
/// # IRQL
/// PASSIVE_LEVEL, sur le processeur de démarrage.
fn check_abandoned_work(target: u32) {
    // Withdrawn before the processor took it: once more.
    for _ in 0..5 {
        SLOW_STARTED.store(false, Ordering::Relaxed);
        if let Some(answer) = run_on_within(target, slow_routine, 200, 20) {
            log::error!("[smp] work given up on, failed: processor {target} answered {answer:#x} in 20 ms");
            return;
        }
        if SLOW_STARTED.load(Ordering::Acquire) {
            break;
        }
    }
    if !SLOW_STARTED.load(Ordering::Acquire) {
        log::error!("[smp] work given up on, not checked: processor {target} never took it");
        return;
    }
    let mut answer = None;
    for _ in 0..2 * WORK_TIMEOUT_MS {
        answer = run_on(target, echo, ECHO);
        if answer.is_some() {
            break;
        }
        hal::timer::delay_microseconds(1_000);
    }
    match answer {
        Some(ECHO) => {
            log::info!("[smp] work given up on: the next request waits for its late answer, then gets its own")
        }
        other => log::error!("[smp] work given up on, failed: the next request got {other:x?}, expected {ECHO:#x}"),
    }
}

/// Le travail demandé au processeur `number`, s'il y en a un, fait.
fn do_work(number: u32) {
    let work = &WORK[number as usize];
    let routine = work.routine.swap(0, Ordering::Acquire);
    if routine != 0 {
        // SAFETY: `run_on` n'y range que des `fn(u64) -> u64`.
        let routine = unsafe { core::mem::transmute::<usize, fn(u64) -> u64>(routine) };
        work.result.store(routine(work.argument.load(Ordering::Relaxed)), Ordering::Relaxed);
        work.done.store(true, Ordering::Release);
    }
}

/// L'adresse de la page du test du TLB shootdown dans la moitié basse d'un
/// espace neuf.
const SHOOTDOWN_PAGE: u64 = 0x10_0000;
/// Ce que le test écrit dans la première page, puis dans la seconde.
const SHOOTDOWN_MARKS: [u64; 2] = [0x544C_4231_0000_0001, 0x544C_4232_0000_0002];

/// Vérifie le TLB shootdown (`hal::tlb`), dans les deux moitiés de l'espace
/// d'adresses. Le dernier processeur démarré lit une page, dont la
/// traduction entre dans son TLB ; le processeur de démarrage projette une
/// autre page physique à la même adresse ; le premier doit lire la nouvelle.
/// Sans shootdown, son TLB garde l'ancienne traduction.
///
/// - Moitié basse : une page d'un espace neuf, où le processeur de test
///   passe ; le shootdown ne vise que les processeurs de ce répertoire.
/// - Moitié haute : la dernière page d'une pile de `mm::kstack`, partagée par
///   tous les répertoires ; le shootdown les vise tous.
///
/// # IRQL
/// PASSIVE_LEVEL, sur le processeur de démarrage.
fn check_shootdown() {
    let count = hal::pcr::active_count();
    if count < 2 {
        return;
    }
    let target = count - 1;
    check_abandoned_work(target);
    // What the test needs, first; what was allocated goes back if anything
    // is missing (Vortex on PR 250: a stack that could not be allocated was
    // reported as a failed shootdown, and the test's pages stayed taken).
    let allocated = (
        pfn::allocate_page(PageUsage::UserPrivate),
        pfn::allocate_page(PageUsage::UserPrivate),
        AddressSpace::new(),
        mm::kstack::allocate(),
    );
    let (first, second, space, stack) = match allocated {
        (Some(first), Some(second), Some(space), Some(stack)) => (first, second, space, stack),
        (first, second, space, stack) => {
            first.into_iter().chain(second).for_each(pfn::free_page);
            if let Some(space) = space {
                space.destroy();
            }
            if let Some(stack) = stack {
                // SAFETY: allocated just above; nothing runs on it.
                unsafe { mm::kstack::free(stack) };
            }
            log::error!("[smp] TLB shootdown not checked: no memory for the test");
            return;
        }
    };
    let hhdm = hal::HHDM_OFFSET.load(Ordering::Acquire);
    for (page, mark) in [(first, SHOOTDOWN_MARKS[0]), (second, SHOOTDOWN_MARKS[1])] {
        // SAFETY: two pages just allocated, reached through the HHDM.
        unsafe { core::ptr::write_volatile((hhdm + page.to_phys()) as *mut u64, mark) };
    }
    let user = check_user_half(target, space, first, second);
    let kernel = check_kernel_half(target, stack, first, second);
    for (half, seen) in [("user", user), ("kernel", kernel)] {
        match seen {
            Some([before, after]) if [before, after] == SHOOTDOWN_MARKS => log::info!(
                "[smp] TLB shootdown, {half} half: processor {target} reads the page mapped in place of the one it read"
            ),
            _ => log::error!(
                "[smp] TLB shootdown failed, {half} half: processor {target} read {seen:x?}, expected {SHOOTDOWN_MARKS:x?}"
            ),
        }
    }
    // A processor that did not answer may still be in the test's space, or
    // read the test's stack, where one of the pages stays mapped.
    if user.is_some() && kernel.is_some() {
        pfn::free_page(first);
        pfn::free_page(second);
    }
}

/// Le bloc du pool non paginé de [`check_batched_shootdown`] : bien plus
/// que les pages libres que le pool garde (`mm::pool::GROW_PAGES`).
const BATCH_CHECK_BYTES: usize = 4 << 20;

/// Vérifie que des pages rendues ensemble ne coûtent qu'un shootdown par lot
/// (`mm::TlbBatch`) et non un par page : un bloc de 4 Mio du pool non paginé,
/// alloué puis libéré, que le pool rend presque en entier. Un shootdown
/// réveille chaque processeur qui attend (`hlt`), ce qui coûte environ 250 µs
/// sous WHPX : rendues une à une, les 469 pages d'un StretchDIBits de 800×600
/// prenaient 120 ms.
///
/// # IRQL
/// PASSIVE_LEVEL, sur le processeur de démarrage.
fn check_batched_shootdown() {
    if hal::pcr::active_count() < 2 {
        return;
    }
    let pool = mm::pool::kernel_pool(mm::pool::PoolType::NonPaged);
    let before = hal::tlb::shootdowns();
    let block: alloc::vec::Vec<u8> = alloc::vec::Vec::with_capacity(BATCH_CHECK_BYTES);
    core::hint::black_box(block.as_ptr());
    let grown = pool.capacity();
    drop(block);
    let released = grown.saturating_sub(pool.capacity()) / 4096;
    let shootdowns = hal::tlb::shootdowns() - before;
    // A batch gives back 64 frames (`mm::paging`); two more for whatever
    // else changes meanwhile.
    let limit = released.div_ceil(64) as u64 + 2;
    if released < BATCH_CHECK_BYTES / 4096 / 2 {
        log::error!("[smp] TLB shootdown not checked, batched: the pool gave back {released} pages");
    } else if shootdowns > limit {
        log::error!(
            "[smp] TLB shootdown failed, batched: {shootdowns} shootdowns for {released} pages the pool gave back, at most {limit}"
        );
    } else {
        log::info!("[smp] TLB shootdown batched: {shootdowns} shootdowns for {released} pages the pool gave back");
    }
}

/// Moitié basse de [`check_shootdown`] : ce que le processeur `target` lit
/// avant et après le changement, `None` s'il n'a pas répondu (l'espace du
/// test reste alors, sans être détruit).
fn check_user_half(target: u32, space: Arc<AddressSpace>, first: Pfn, second: Pfn) -> Option<[u64; 2]> {
    let directory = space.directory_table_base();
    let hhdm = hal::HHDM_OFFSET.load(Ordering::Acquire);
    let flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::NO_EXECUTE;
    // SAFETY: the space's PML4 lives as long as `space`, held here.
    let mut tables = unsafe { MmPageTables::for_directory(hhdm, directory) };
    let virt = VirtAddr::new(SHOOTDOWN_PAGE);
    // SAFETY: the test page of a new space, not mapped yet; `first` is the
    // test's.
    unsafe { tables.map_page(virt, PhysAddr::new(first.to_phys()), flags) };
    let before = run_on(target, attach_and_read, directory)?;
    // SAFETY: mapped just above; `second` is the test's. The test's pages
    // stay its own: neither goes back to the PFN database here.
    unsafe {
        tables.unmap_page(virt);
        tables.map_page(virt, PhysAddr::new(second.to_phys()), flags);
    }
    let after = run_on(target, read_and_detach, mm::address_space::system_directory_table_base())?;
    // SAFETY: mapped just above; the test's processor has left the space.
    unsafe { tables.unmap_page(virt) };
    space.destroy();
    Some([before, after])
}

/// Moitié haute de [`check_shootdown`] : la dernière page d'une pile neuve
/// remplacée par une page du test, puis l'autre, puis rendue.
fn check_kernel_half(target: u32, stack: KernelStack, first: Pfn, second: Pfn) -> Option<[u64; 2]> {
    let hhdm = hal::HHDM_OFFSET.load(Ordering::Acquire);
    let virt = VirtAddr::new(stack.top - 4096);
    let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;
    // SAFETY: the system's PML4 lives for good; its kernel half, filled at
    // boot, is every directory's.
    let mut tables = unsafe { MmPageTables::for_directory(hhdm, mm::address_space::system_directory_table_base()) };
    // SAFETY: the top page of a stack just allocated, which nothing uses:
    // the test's pages take its place, then its own page goes back before
    // the stack is freed.
    let own = unsafe { tables.unmap_page(virt) };
    // SAFETY: as above.
    unsafe { tables.map_page(virt, PhysAddr::new(first.to_phys()), flags) };
    let before = run_on(target, read_kernel_page, virt.as_u64());
    // SAFETY: as above. The change goes through a batch that starts one page
    // lower, a page of the stack that does not change: the test page is the
    // second of the range (`hal::tlb::Scope::Range`), which every processor
    // must invalidate, not only its first page.
    unsafe {
        let mut batch = mm::TlbBatch::new();
        batch.changed(&tables, VirtAddr::new(virt.as_u64() - 4096), None);
        tables.unmap_page_batched(virt, &mut batch, false);
        batch.flush();
        tables.map_page(virt, PhysAddr::new(second.to_phys()), flags);
    }
    let after = run_on(target, read_kernel_page, virt.as_u64());
    // A processor that did not answer may still read the page: the stack
    // stays as it is, never freed.
    let (Some(before), Some(after)) = (before, after) else {
        return None;
    };
    // SAFETY: as above; the stack's own page is back, and the stack is this
    // test's, freed once.
    unsafe {
        tables.unmap_page(virt);
        tables.map_page(virt, own.start_address(), flags);
        mm::kstack::free(stack);
    }
    Some([before, after])
}

/// Sur le processeur de test : passe dans le répertoire `directory`, puis
/// lit la page du test.
fn attach_and_read(directory: u64) -> u64 {
    // SAFETY: the test's space lives until this processor leaves it
    // (`read_and_detach`); its kernel half is the system's.
    unsafe { hal::tlb::load_directory(directory) };
    // SAFETY: the test page is mapped in the space this processor is in.
    unsafe { core::ptr::read_volatile(SHOOTDOWN_PAGE as *const u64) }
}

/// Sur le processeur de test : relit la page du test, puis revient dans le
/// répertoire du système, `system`.
fn read_and_detach(system: u64) -> u64 {
    // SAFETY: as in `attach_and_read`.
    let value = unsafe { core::ptr::read_volatile(SHOOTDOWN_PAGE as *const u64) };
    // SAFETY: the system's directory lives for good.
    unsafe { hal::tlb::load_directory(system) };
    value
}

/// Sur le processeur de test : la valeur à l'adresse noyau `address`.
fn read_kernel_page(address: u64) -> u64 {
    // SAFETY: a page of the test's stack, mapped in the kernel half.
    unsafe { core::ptr::read_volatile(address as *const u64) }
}
