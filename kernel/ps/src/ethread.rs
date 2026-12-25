//! ETHREAD : le thread de l'exécutif.
//!
//! Un thread utilisateur appartient à un processus, qu'il garde en vie. Il a
//! son CLIENT_ID, son TEB (une page de son processus, placée sous le PEB),
//! sa pile noyau (`mm::kstack`) et son thread Ke, qui démarre en mode
//! utilisateur 32 bits à l'adresse et sur la pile données
//! ([`create_thread`]). La pile utilisateur vient de l'appelant, comme le
//! fait `RtlCreateUserThread` ; [`create_user_stack`] la prépare.
//!
//! Sa fin est demandée ([`EThread::request_termination`]), puis faite à son
//! prochain retour en mode utilisateur (`crate::exit`, ADR-034) : le service
//! où il se trouve finit d'abord, ses attentes interrompues, et rend ce que
//! tient sa pile noyau. Une fois qu'il a quitté le processeur, le *reaper*
//! rend cette pile ; son thread Ke est libéré avec l'objet, à son dernier
//! pointeur.
//!
//! Sa suspension aussi ([`EThread::suspend`], KeSuspendThread) : un APC
//! noyau dont la routine normale attend, dans son contexte, l'événement que
//! la reprise signale quand le compte de suspensions retombe à 0. Un thread
//! créé suspendu reçoit cet APC avant d'être prêt : il le traite avant sa
//! première instruction du mode utilisateur (`hal::ring3`). Sa fin le
//! reprend de force.

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use core::any::Any;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::{offset_of, MaybeUninit};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use abi::context::Context32;
use abi::ntstatus::{
    NtStatus, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_CID, STATUS_INVALID_PARAMETER, STATUS_PENDING,
    STATUS_PROCESS_IS_TERMINATING, STATUS_SUSPEND_COUNT_EXCEEDED, STATUS_THREAD_IS_TERMINATING, STATUS_UNSUCCESSFUL,
};
use abi::teb32::Teb32;
use hal::sync::KSpinLock;
use ke::apc::{ke_insert_queue_apc, KApc, NormalRoutine};
use ke::context::{initial_user_context, sanitized_user_context, UserSelectors};
use ke::dispatcher::{
    ke_request_thread_end, ke_wait_for_single_object, DispatcherHeader, ObjectType as KObjectType, ProcessorMode,
};
use ke::sched::KePlatform;
use mm::kstack::KernelStack;
use mm::vad::PageProtect;
use mm::virtual_alloc::{AllocType, FreeType, ALLOC_GRANULARITY, PAGE_SIZE};
use ob::{create_object, AccessMask, GenericMapping, Object, ObjectRef, ObjectType};

use se::Token;

use crate::eprocess::{EProcess, ProcessId};
use crate::thread_io::ThreadIo;
use crate::{CidEntry, DispatcherEvent, CID_TABLE};

pub type ThreadId = u32;

pub const THREAD_TERMINATE: AccessMask = AccessMask(0x0001);
pub const THREAD_SUSPEND_RESUME: AccessMask = AccessMask(0x0002);
pub const THREAD_ALERT: AccessMask = AccessMask(0x0004);
pub const THREAD_GET_CONTEXT: AccessMask = AccessMask(0x0008);
pub const THREAD_SET_CONTEXT: AccessMask = AccessMask(0x0010);
pub const THREAD_SET_INFORMATION: AccessMask = AccessMask(0x0020);
pub const THREAD_QUERY_INFORMATION: AccessMask = AccessMask(0x0040);
pub const THREAD_SET_THREAD_TOKEN: AccessMask = AccessMask(0x0080);
pub const THREAD_IMPERSONATE: AccessMask = AccessMask(0x0100);
pub const THREAD_DIRECT_IMPERSONATION: AccessMask = AccessMask(0x0200);
/// THREAD_ALL_ACCESS d'XP.
pub const THREAD_ALL_ACCESS: AccessMask =
    AccessMask(AccessMask::STANDARD_RIGHTS_REQUIRED.0 | AccessMask::SYNCHRONIZE.0 | 0x03FF);

/// Le type `Thread`.
pub static THREAD_TYPE: ObjectType = ObjectType::new(
    "Thread",
    THREAD_ALL_ACCESS,
    GenericMapping {
        read: AccessMask(AccessMask::STANDARD_RIGHTS_READ.0 | THREAD_GET_CONTEXT.0 | THREAD_QUERY_INFORMATION.0),
        write: AccessMask(
            AccessMask::STANDARD_RIGHTS_WRITE.0
                | THREAD_TERMINATE.0
                | THREAD_SUSPEND_RESUME.0
                | THREAD_ALERT.0
                | THREAD_SET_INFORMATION.0
                | THREAD_SET_CONTEXT.0,
        ),
        execute: AccessMask(AccessMask::STANDARD_RIGHTS_EXECUTE.0 | AccessMask::SYNCHRONIZE.0),
        all: THREAD_ALL_ACCESS,
    },
);

/// Le TEB du premier thread d'un processus, sous le PEB ; les suivants
/// descendent, chacun dans la plus haute page libre.
pub const FIRST_TEB_VA: u32 = 0x7FFD_E000;

/// Pas de thread Ke (pas encore créé).
const NO_KE_THREAD: usize = usize::MAX;

/// MAXIMUM_SUSPEND_COUNT d'XP.
pub const MAXIMUM_SUSPEND_COUNT: u32 = 0x7F;

/// La suspension d'un thread.
struct Suspension {
    /// SuspendCount : les suspensions que la reprise n'a pas défaites.
    count: u32,
    /// L'APC de suspension est écrit : le thread Ke existe.
    apc_ready: bool,
}

/// INITIAL_TEB : la pile utilisateur d'un thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitialTeb {
    /// Haut de la pile (StackBase).
    pub stack_base: u32,
    /// Bas de sa partie commitée, au-dessus de la page de garde (StackLimit).
    pub stack_limit: u32,
    /// Début de la réservation (DeallocationStack).
    pub stack_allocation_base: u32,
}

/// Le corps d'un objet thread.
pub struct EThread {
    pid: ProcessId,
    tid: ThreadId,
    /// ThreadsProcess : il garde son processus en vie.
    process: Arc<Object<EProcess>>,
    /// Son thread Ke, une fois lancé.
    ke_tid: AtomicUsize,
    /// Adresse de son TEB.
    teb: u32,
    start_address: u32,
    /// Sa pile noyau, jusqu'à ce que le reaper la rende.
    pub(crate) kernel_stack: KSpinLock<Option<KernelStack>>,
    /// ExitStatus : `STATUS_PENDING` tant qu'il vit.
    exit_status: AtomicU32,
    /// CreateTime : l'heure système (FILETIME) de sa création.
    create_time: u64,
    /// ExitTime : celle de sa fin, posée avec son statut de sortie ; 0 avant.
    exit_time: AtomicU64,
    /// Le port LPC où csrss veut l'avis de sa fin
    /// (NtRegisterThreadTerminatePort), tant qu'il vit.
    terminate_port: KSpinLock<Option<ObjectRef>>,
    /// Sa fin est demandée, ou en cours.
    terminating: AtomicBool,
    /// Le statut de cette fin, écrit une fois par qui pose `terminating`,
    /// avant que Ke n'en sache rien.
    requested_status: AtomicU32,
    /// Sa suspension.
    suspension: KSpinLock<Suspension>,
    /// Signalé (synchronisation) quand le compte de suspensions retombe à 0 :
    /// l'APC de suspension l'attend.
    resume_event: DispatcherEvent,
    /// L'APC de suspension, écrit une fois, avant que le thread soit prêt.
    suspend_apc: UnsafeCell<MaybeUninit<KApc>>,
    /// BreakOnTermination : un thread critique, dont la fin arrête le système
    /// (`crate::exit`).
    critical: AtomicBool,
    /// Saturation de KTHREAD : 1 ou -1 quand sa priorité de base est la plus
    /// haute ou la plus basse de la classe de son processus
    /// (THREAD_PRIORITY_TIME_CRITICAL, THREAD_PRIORITY_IDLE), 0 sinon.
    saturation: core::sync::atomic::AtomicI8,
    /// Affinity de KTHREAD : les processeurs où il peut s'exécuter
    /// (ThreadAffinityMask), ceux de son processus au départ. Ke la suit, sauf
    /// pour un thread GUI, qui reste sur le processeur de démarrage.
    affinity: AtomicU32,
    /// IdealProcessor : le processeur qu'il préfère (ThreadIdealProcessor),
    /// une indication que l'ordonnanceur ne suit pas.
    ideal_processor: AtomicU32,
    /// Win32Thread : ce que win32k garde de lui, une fois devenu un thread
    /// GUI ; rendu avec lui.
    win32_thread: KSpinLock<Option<Arc<dyn Any + Send + Sync>>>,
    /// ImpersonationInfo, tant que ActiveImpersonationInfo : le jeton dont
    /// il emprunte l'identité.
    impersonation: KSpinLock<Option<Impersonation>>,
    /// IrpList : ses E/S qui peuvent attendre, annulées à sa fin.
    io: ThreadIo,
}

/// L'emprunt d'identité d'un thread (PS_IMPERSONATION_INFORMATION) : il agit
/// avec `token` plutôt qu'avec le jeton primaire de son processus.
#[derive(Clone)]
pub struct Impersonation {
    /// Un jeton d'emprunt d'identité, ou le jeton primaire d'un client pris
    /// tel quel (suivi dynamique).
    pub token: Arc<Object<Token>>,
    /// SECURITY_* : ce que le thread peut faire de ce jeton.
    pub level: u32,
    /// NtOpenThreadToken en donne une copie, que le thread prend à la place.
    pub copy_on_open: bool,
    /// Seuls comptent les groupes et privilèges actifs du jeton.
    pub effective_only: bool,
}

// SAFETY: `suspend_apc` n'est écrit qu'une fois, sous le verrou `suspension`,
// avant que le thread soit prêt ; Ke n'y touche ensuite que sous le verrou
// dispatcher. Le reste est immuable ou synchronisé.
unsafe impl Send for EThread {}
// SAFETY: voir `Send`.
unsafe impl Sync for EThread {}

impl EThread {
    /// Un thread de `process`, d'identifiant `tid`, pas encore lancé.
    fn new(
        process: &Arc<Object<EProcess>>,
        tid: ThreadId,
        teb: u32,
        start_address: u32,
        kernel_stack: Option<KernelStack>,
    ) -> Self {
        Self {
            pid: process.pid(),
            tid,
            process: process.clone(),
            ke_tid: AtomicUsize::new(NO_KE_THREAD),
            teb,
            start_address,
            kernel_stack: KSpinLock::new(kernel_stack),
            exit_status: AtomicU32::new(STATUS_PENDING.0),
            create_time: hal::rtc::system_time(),
            exit_time: AtomicU64::new(0),
            terminate_port: KSpinLock::new(None),
            terminating: AtomicBool::new(false),
            requested_status: AtomicU32::new(STATUS_PENDING.0),
            suspension: KSpinLock::new(Suspension { count: 0, apc_ready: false }),
            resume_event: DispatcherEvent::new(KObjectType::SynchronizationEvent),
            suspend_apc: UnsafeCell::new(MaybeUninit::uninit()),
            critical: AtomicBool::new(false),
            saturation: core::sync::atomic::AtomicI8::new(0),
            affinity: AtomicU32::new(process.affinity()),
            ideal_processor: AtomicU32::new(process.next_ideal_processor()),
            win32_thread: KSpinLock::new(None),
            impersonation: KSpinLock::new(None),
            io: ThreadIo::new(),
        }
    }

    /// CLIENT_ID.UniqueProcess.
    pub fn pid(&self) -> ProcessId {
        self.pid
    }

    /// CLIENT_ID.UniqueThread.
    pub fn tid(&self) -> ThreadId {
        self.tid
    }

    /// Son processus.
    pub fn process(&self) -> &Arc<Object<EProcess>> {
        &self.process
    }

    /// Adresse de son TEB.
    pub fn teb(&self) -> u32 {
        self.teb
    }

    /// Sa pile noyau, jusqu'à ce que le reaper la rende.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn kernel_stack(&self) -> Option<KernelStack> {
        *self.kernel_stack.lock()
    }

    /// Son emprunt d'identité, s'il en a un (PsReferenceImpersonationToken).
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn impersonation(&self) -> Option<Impersonation> {
        self.impersonation.lock().clone()
    }

    /// PsImpersonateClient, ou PsRevertThreadToSelf avec `None` : le thread
    /// emprunte désormais l'identité que dit `impersonation`, ou reprend la
    /// sienne. L'emprunt d'avant est rendu.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL (le jeton d'avant peut être rendu).
    pub fn impersonate(&self, impersonation: Option<Impersonation>) {
        let previous = core::mem::replace(&mut *self.impersonation.lock(), impersonation);
        drop(previous);
    }

    /// Adresse de départ (StartAddress).
    pub fn start_address(&self) -> u32 {
        self.start_address
    }

    /// ExitStatus : `STATUS_PENDING` tant qu'il vit.
    pub fn exit_status(&self) -> NtStatus {
        NtStatus(self.exit_status.load(Ordering::Acquire))
    }

    pub(crate) fn set_exit_status(&self, status: NtStatus) {
        let set = self.exit_status.compare_exchange(STATUS_PENDING.0, status.0, Ordering::AcqRel, Ordering::Acquire);
        if set.is_ok() {
            self.exit_time.store(hal::rtc::system_time(), Ordering::Release);
        }
    }

    /// CreateTime : l'heure système de sa création.
    ///
    /// # IRQL
    /// Tout niveau.
    pub fn create_time(&self) -> u64 {
        self.create_time
    }

    /// ExitTime : l'heure système de sa fin ; `None` tant qu'il vit.
    ///
    /// # IRQL
    /// Tout niveau.
    pub fn exit_time(&self) -> Option<u64> {
        Some(self.exit_time.load(Ordering::Acquire)).filter(|&time| time != 0)
    }

    /// Son thread Ke ; `None` avant son lancement.
    pub(crate) fn ke_tid(&self) -> Option<usize> {
        let tid = self.ke_tid.load(Ordering::Acquire);
        (tid != NO_KE_THREAD).then_some(tid)
    }

    /// L'objet du dispatcher signalé à sa fin, à attendre ; `None` avant son
    /// lancement. Il vit autant que l'objet thread.
    pub fn dispatcher_object(&self) -> Option<*mut DispatcherHeader> {
        ke::sched::thread_object(self.ke_tid()?)
    }

    /// PspTerminateThreadByPointer : demande sa fin avec `status`. Il se
    /// termine à son prochain retour en mode utilisateur
    /// (`crate::exit::end_current_thread`), avant sa première instruction s'il
    /// n'y est jamais allé : d'ici là, ses attentes en mode utilisateur
    /// finissent avec `STATUS_THREAD_IS_TERMINATING`, et le service où il se
    /// trouve rend la main. Sa suspension est levée. Le thread courant peut
    /// demander sa propre fin : l'appel revient, et la fin attend le retour
    /// de son service. `false` si sa fin était déjà demandée, ou s'il n'est
    /// pas lancé.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn request_termination(&self, status: NtStatus) -> bool {
        let Some(ke_tid) = self.ke_tid() else { return false };
        if self.terminating.swap(true, Ordering::AcqRel) {
            return false;
        }
        self.requested_status.store(status.0, Ordering::Release);
        let kthread = ke::sched::kernel_thread(ke_tid).expect("a live thread without its Ke thread");
        // SAFETY: le thread Ke vit tant que l'objet vit.
        // Relevé de 2, comme XP, pour qu'il se termine vite.
        let requested = unsafe { ke_request_thread_end::<KePlatform>(kthread, 2) };
        // A suspended thread waits in kernel mode, in its suspension's APC:
        // it must go on to end.
        self.force_resume();
        requested
    }

    /// Le statut avec lequel sa fin a été demandée.
    pub(crate) fn requested_status(&self) -> NtStatus {
        NtStatus(self.requested_status.load(Ordering::Acquire))
    }

    /// NtQueueApcThread : met en file pour le thread l'APC utilisateur qui
    /// appellera `routine(context, argument1, argument2)` dans son mode
    /// utilisateur, après sa prochaine attente alertable ou son prochain test
    /// d'alerte. Le thread qu'il réveille est relevé d'`increment`.
    /// `STATUS_UNSUCCESSFUL` s'il n'est pas lancé ou ne reçoit plus d'APC.
    ///
    /// # IRQL
    /// <= APC_LEVEL.
    pub fn queue_user_apc(
        &self,
        routine: u32,
        context: u32,
        argument1: u32,
        argument2: u32,
        increment: u8,
    ) -> Result<(), NtStatus> {
        let Some(ke_tid) = self.ke_tid() else { return Err(STATUS_UNSUCCESSFUL) };
        let kthread = ke::sched::kernel_thread(ke_tid).expect("a live thread without its Ke thread");
        let value = |v: u32| core::ptr::without_provenance_mut(v as usize);
        let apc = Box::into_raw(Box::new(KApc::new(
            kthread,
            free_user_apc,
            Some(run_down_user_apc),
            Some(NormalRoutine::User(routine)),
            ProcessorMode::User,
            value(context),
        )));
        // SAFETY: the APC is boxed, at a fixed address, until its kernel or
        // rundown routine frees it; the Ke thread lives as long as this
        // object, whose APCs are run down before it ends.
        if unsafe { ke_insert_queue_apc::<KePlatform>(apc, value(argument1), value(argument2), increment) } {
            Ok(())
        } else {
            // SAFETY: not queued, so still ours.
            drop(unsafe { Box::from_raw(apc) });
            Err(STATUS_UNSUCCESSFUL)
        }
    }

    /// PsIsThreadTerminating : sa fin est demandée, ou en cours.
    ///
    /// # IRQL
    /// Tout niveau.
    pub fn is_terminating(&self) -> bool {
        self.terminating.load(Ordering::Acquire)
    }

    /// Le thread se termine : plus de fin à demander.
    pub(crate) fn mark_terminating(&self) {
        self.terminating.store(true, Ordering::Release);
    }

    /// Écrit l'APC de suspension, une fois le thread Ke créé, avant qu'il
    /// soit prêt ; avec `suspended`, le met en file (compte 1).
    fn prepare_suspension(&self, kthread: *mut ke::dispatcher::KThread, suspended: bool) {
        let mut suspension = self.suspension.lock();
        let apc = self.suspend_apc.get().cast::<KApc>();
        // SAFETY: écrit une fois, sous le verrou, avant que quiconque puisse
        // le mettre en file (`apc_ready`) ; à l'adresse fixe du corps de
        // l'objet ; le thread Ke vit autant que l'objet.
        unsafe {
            apc.write(KApc::new(
                kthread,
                suspend_kernel_routine,
                None,
                Some(NormalRoutine::Kernel(suspend_normal_routine)),
                ProcessorMode::Kernel,
                self.resume_event.header().cast(),
            ));
        }
        suspension.apc_ready = true;
        // Its end, requested meanwhile, resumes it once and for all
        // (`force_resume`, under this lock): no suspension after that.
        if suspended && !self.is_terminating() {
            suspension.count = 1;
            // SAFETY: l'APC vient d'être écrit ; il n'est pas en file.
            let queued =
                unsafe { ke_insert_queue_apc::<KePlatform>(apc, core::ptr::null_mut(), core::ptr::null_mut(), 0) };
            debug_assert!(queued, "a new thread refused its suspension");
        }
    }

    /// KeSuspendThread (NtSuspendThread) : une suspension de plus ; le
    /// thread s'arrête à sa prochaine reprise sous APC_LEVEL, en mode
    /// utilisateur compris. Rend le compte d'avant.
    ///
    /// # Errors
    /// `STATUS_THREAD_IS_TERMINATING` si sa fin est demandée ;
    /// `STATUS_SUSPEND_COUNT_EXCEEDED` au-delà de [`MAXIMUM_SUSPEND_COUNT`] ;
    /// `STATUS_UNSUCCESSFUL` s'il n'est pas lancé.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn suspend(&self) -> Result<u32, NtStatus> {
        let mut suspension = self.suspension.lock();
        // Under the lock: its end, once requested, takes the lock to resume
        // it, and a suspension that came after would never be undone.
        if self.is_terminating() {
            return Err(STATUS_THREAD_IS_TERMINATING);
        }
        if !suspension.apc_ready {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let previous = suspension.count;
        if previous == MAXIMUM_SUSPEND_COUNT {
            return Err(STATUS_SUSPEND_COUNT_EXCEEDED);
        }
        suspension.count += 1;
        if previous == 0 {
            // SAFETY: écrit par `prepare_suspension` (`apc_ready`).
            let queued = unsafe {
                ke_insert_queue_apc::<KePlatform>(
                    self.suspend_apc.get().cast::<KApc>(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    0,
                )
            };
            // Still queued from a suspension the thread has not reached: the
            // resume that came meanwhile signaled the event, taken back here.
            if !queued {
                self.resume_event.reset();
            }
        }
        Ok(previous)
    }

    /// KeResumeThread (NtResumeThread) : une suspension de moins ; à 0, le
    /// thread repart. Rend le compte d'avant.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn resume(&self) -> u32 {
        let mut suspension = self.suspension.lock();
        let previous = suspension.count;
        if previous != 0 {
            suspension.count -= 1;
            if suspension.count == 0 {
                self.resume_event.set();
            }
        }
        previous
    }

    /// KeForceResumeThread : le compte à 0, le thread repart (sa fin).
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    fn force_resume(&self) {
        let mut suspension = self.suspension.lock();
        if suspension.count != 0 {
            suspension.count = 0;
            self.resume_event.set();
        }
    }

    /// SuspendCount.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn suspend_count(&self) -> u32 {
        self.suspension.lock().count
    }

    /// BreakOnTermination : un thread critique, dont la fin arrête le système.
    ///
    /// # IRQL
    /// Tout niveau.
    pub fn is_critical(&self) -> bool {
        self.critical.load(Ordering::Acquire)
    }

    /// NtRegisterThreadTerminatePort : le port LPC qui recevra l'avis de sa
    /// fin (`LPC_CLIENT_DIED`, `crate::exit::exit_thread`) ; le dernier
    /// enregistré remplace le précédent.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn set_terminate_port(&self, port: ObjectRef) {
        *self.terminate_port.lock() = Some(port);
    }

    /// Le port de fin enregistré, que sa fin consomme.
    pub(crate) fn take_terminate_port(&self) -> Option<ObjectRef> {
        self.terminate_port.lock().take()
    }

    /// NtSetInformationThread(`ThreadBreakOnTermination`) : le rend critique,
    /// ou ne l'est plus.
    ///
    /// # IRQL
    /// Tout niveau.
    pub fn set_critical(&self, critical: bool) {
        self.critical.store(critical, Ordering::Release);
    }

    /// IrpList : ses E/S qui peuvent attendre ([`ThreadIo::track`]), que sa
    /// fin annule (`crate::exit::exit_thread`).
    pub fn io(&self) -> &ThreadIo {
        &self.io
    }

    /// PsGetThreadWin32Thread : ce que win32k garde de lui ; `None` tant qu'il
    /// n'est pas un thread GUI.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn win32_thread(&self) -> Option<Arc<dyn Any + Send + Sync>> {
        self.win32_thread.lock().clone()
    }

    /// PsSetThreadWin32Thread : `value` devient ce que win32k garde de lui,
    /// s'il n'a rien encore ; rend ce qu'il garde, le premier venu.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn set_win32_thread(&self, value: Arc<dyn Any + Send + Sync>) -> Arc<dyn Any + Send + Sync> {
        self.win32_thread.lock().get_or_insert(value).clone()
    }

    /// KeQueryPriorityThread : sa priorité courante, boost compris, tant qu'il
    /// ne s'est pas terminé ; `None` avant que Ke ne l'ordonnance.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn priority(&self) -> Option<u8> {
        ke::sched::thread_priority(self.ke_tid()?)
    }

    /// KeSetBasePriorityThread : sa priorité de base devient celle de son
    /// processus plus `increment` ([`base_priority_of`]) ; une saturation
    /// (`increment` de ±16) est gardée pour [`base_increment`].
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn set_base_increment(&self, increment: i32) {
        let (base, saturation) = base_priority_of(self.process.base_priority(), increment);
        self.saturation.store(saturation, Ordering::Release);
        if let Some(tid) = self.ke_tid() {
            ke::sched::set_base_priority(tid, base);
        }
    }

    /// KTHREAD.Saturation : 1 ou -1 si sa priorité de base est saturée (le
    /// haut ou le bas de la classe de son processus), 0 sinon.
    ///
    /// # IRQL
    /// Tout niveau.
    pub(crate) fn saturation(&self) -> i8 {
        self.saturation.load(Ordering::Acquire)
    }

    /// Affinity : les processeurs où il peut s'exécuter, parmi ceux qui ont
    /// démarré ; ceux qu'on lui a donnés, même s'il reste sur le processeur de
    /// démarrage (un thread GUI).
    ///
    /// # IRQL
    /// Tout niveau.
    pub fn affinity(&self) -> u32 {
        self.affinity.load(Ordering::Acquire) & hal::pcr::active_mask()
    }

    /// NtSetInformationThread(`ThreadAffinityMask`, KeSetAffinityThread) : il
    /// s'exécute désormais sur les processeurs de `affinity`, non nulle et
    /// parmi ceux de son processus (`STATUS_INVALID_PARAMETER` sinon) ; le
    /// thread courant quitte avant le retour un processeur qu'elle exclut.
    /// Un thread GUI reste sur le processeur de démarrage.
    ///
    /// # IRQL
    /// < DISPATCH_LEVEL.
    pub fn set_affinity(&self, affinity: u32) -> Result<(), NtStatus> {
        // Checked against its process's and given under the same lock: a
        // process change between the two left the thread outside the new
        // mask (Vortex on PR 257).
        let _serialized = self.process.lock_affinity();
        if affinity == 0 || affinity & !self.process.affinity() != 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.apply_affinity(affinity);
        Ok(())
    }

    /// Son affinité devient `affinity`, et celle de son thread Ke s'il
    /// existe ([`ke::sched::set_thread_affinity`]).
    ///
    /// # IRQL
    /// < DISPATCH_LEVEL.
    pub(crate) fn apply_affinity(&self, affinity: u32) {
        self.affinity.store(affinity, Ordering::Release);
        if let Some(tid) = self.ke_tid() {
            let _ = ke::sched::set_thread_affinity(tid, affinity);
        }
    }

    /// NtSetInformationThread(`ThreadIdealProcessor`,
    /// KeSetIdealProcessorThread) : rend le processeur qu'il préférait ;
    /// `processor` le devient s'il a démarré (sinon rien ne change :
    /// MAXIMUM_PROCESSORS le demande seulement).
    ///
    /// # IRQL
    /// Tout niveau.
    pub fn set_ideal_processor(&self, processor: u32) -> u32 {
        if processor < hal::pcr::active_count().max(1) {
            self.ideal_processor.swap(processor, Ordering::AcqRel)
        } else {
            self.ideal_processor.load(Ordering::Acquire)
        }
    }

    /// KeQueryBasePriorityThread : sa priorité de base moins celle de son
    /// processus, ou ±16 si elle est saturée.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn base_increment(&self) -> i32 {
        let saturation = self.saturation.load(Ordering::Acquire);
        if saturation != 0 {
            return i32::from(saturation) * abi::process::THREAD_BASE_PRIORITY_SATURATION;
        }
        let process_base = self.process.base_priority();
        i32::from(self.base_priority().unwrap_or(process_base)) - i32::from(process_base)
    }

    /// Sa priorité de base, sans boost ; `None` avant que Ke ne l'ordonnance.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn base_priority(&self) -> Option<u8> {
        ke::sched::thread_base_priority(self.ke_tid()?)
    }
}

/// KeSetBasePriorityThread, sans le thread : la priorité de base d'un thread
/// d'un processus de priorité de base `process_base` à qui on donne
/// `increment`, et sa saturation. ±16 sature (1 ou -1) ; la priorité est
/// celle du processus plus l'incrément, gardée dans la classe du
/// processus : de 16 à 31 pour un processus temps réel, sinon de 1 à 15.
pub fn base_priority_of(process_base: u8, increment: i32) -> (u8, i8) {
    let saturation = if increment.abs() >= abi::process::THREAD_BASE_PRIORITY_SATURATION {
        if increment > 0 {
            1
        } else {
            -1
        }
    } else {
        0
    };
    let low_realtime = i32::from(ke::sched::LOW_REALTIME_PRIORITY);
    let high = ke::sched::PRIORITY_LEVELS as i32 - 1;
    let base = i32::from(process_base).saturating_add(increment);
    let base = if i32::from(process_base) >= low_realtime {
        base.clamp(low_realtime, high)
    } else {
        base.clamp(1, low_realtime - 1)
    };
    (base as u8, saturation)
}

/// KeSetPriorityAndQuantumProcess, pour un thread : la priorité de base
/// d'un thread de base `thread_base` et de saturation `saturation` quand
/// celle de son processus passe de `old` à `new`, ou `None` s'il la garde.
/// Elle suit le changement, gardée dans la classe du nouveau processus (de
/// 16 à 31 en temps réel, sinon de 1 à 15) ; saturée, elle va au haut ou au
/// bas de la nouvelle classe, et ne bouge pas quand la classe reste la même.
/// Ainsi un thread THREAD_PRIORITY_TIME_CRITICAL reste à 15 quand son
/// processus passe de 8 à 4, et sa priorité relative (±16,
/// [`EThread::base_increment`]) dit vrai.
pub fn rebased_priority(thread_base: u8, saturation: i8, old: u8, new: u8) -> Option<u8> {
    let low_realtime = i32::from(ke::sched::LOW_REALTIME_PRIORITY);
    let high = ke::sched::PRIORITY_LEVELS as i32 - 1;
    let (floor, ceiling, same_class) = if i32::from(new) >= low_realtime {
        (low_realtime, high, i32::from(old) >= low_realtime)
    } else {
        (1, low_realtime - 1, i32::from(old) < low_realtime)
    };
    if saturation != 0 && same_class {
        return None;
    }
    let base = if saturation > 0 {
        ceiling
    } else if saturation < 0 {
        floor
    } else {
        (i32::from(thread_base) + i32::from(new) - i32::from(old)).clamp(floor, ceiling)
    };
    Some(base as u8)
}

impl Drop for EThread {
    fn drop(&mut self) {
        CID_TABLE.lock().remove(self.tid);
        if let Some(ke_tid) = self.ke_tid() {
            // SAFETY: l'objet ne meurt qu'après que le reaper a vu son thread
            // Ke terminé et sorti du processeur ; plus personne n'attend son
            // objet thread, qui vit autant que lui.
            let deleted = unsafe { ke::sched::delete_thread(ke_tid) };
            assert!(deleted, "thread {} lost its Ke thread", self.tid);
        }
        debug_assert!(self.kernel_stack.lock().is_none(), "thread {} keeps its kernel stack", self.tid);
    }
}

/// Routine noyau de l'APC de suspension, à APC_LEVEL : la routine normale
/// attendra.
fn suspend_kernel_routine(
    _apc: *mut KApc,
    _normal_routine: &mut Option<NormalRoutine>,
    _normal_context: &mut *mut c_void,
    _argument1: &mut *mut c_void,
    _argument2: &mut *mut c_void,
) {
}

/// Routine normale de l'APC de suspension (KiSuspendThread), à
/// PASSIVE_LEVEL, dans le thread suspendu : attend l'événement de reprise,
/// `context`.
fn suspend_normal_routine(context: *mut c_void, _argument1: *mut c_void, _argument2: *mut c_void) {
    // SAFETY: l'événement de reprise du thread courant, qui vit autant que
    // l'objet thread, donc pendant toute son exécution.
    unsafe {
        ke_wait_for_single_object::<KePlatform>(context.cast::<DispatcherHeader>(), ProcessorMode::Kernel, false, None)
    };
}

/// Routine noyau d'un APC de NtQueueApcThread, à APC_LEVEL : l'APC, sorti de
/// la file, est libéré ; sa routine normale part en mode utilisateur.
fn free_user_apc(
    apc: *mut KApc,
    _normal_routine: &mut Option<NormalRoutine>,
    _normal_context: &mut *mut c_void,
    _argument1: &mut *mut c_void,
    _argument2: &mut *mut c_void,
) {
    run_down_user_apc(apc);
}

/// Un APC de NtQueueApcThread que son thread ne recevra pas : libéré.
fn run_down_user_apc(apc: *mut KApc) {
    // SAFETY: boxed by `queue_user_apc`, and out of the queue: no one else
    // holds it.
    drop(unsafe { Box::from_raw(apc) });
}

/// PsLookupThreadByThreadId : le thread `tid`, tant que son objet vit.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn lookup_thread(tid: ThreadId) -> Result<Arc<Object<EThread>>, NtStatus> {
    match CID_TABLE.lock().get(tid) {
        Some(CidEntry::Thread(thread)) => thread.upgrade().ok_or(STATUS_INVALID_CID),
        _ => Err(STATUS_INVALID_CID),
    }
}

/// Un TID pour un thread noyau du processus System qui n'a pas d'objet
/// thread (pas encore de PsCreateSystemThread), mais que Lpc doit désigner
/// par son CLIENT_ID : le serveur de commandes du moniteur de références
/// (`ntoskrnl::srm`), client de `lsass`. Réservé pour de bon ; il ne désigne
/// aucun thread qu'on puisse ouvrir ([`lookup_thread`] le refuse), mais
/// [`client_exists`] le connaît.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn reserve_system_thread_id() -> Result<ThreadId, NtStatus> {
    CID_TABLE.lock().insert(CidEntry::SystemThread).ok_or(STATUS_INSUFFICIENT_RESOURCES)
}

/// Le CLIENT_ID (`pid`, `tid`) désigne un thread qui existe : un thread
/// vivant de ce processus, ou un thread noyau réservé du processus System
/// ([`reserve_system_thread_id`]). Ce que Lpc vérifie avant de répondre.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn client_exists(pid: ProcessId, tid: ThreadId) -> bool {
    // Compared, then dropped, once the table is unlocked: this reference may
    // be the last one left, and `EThread::drop` locks the table.
    let thread = match CID_TABLE.lock().get(tid) {
        Some(CidEntry::Thread(thread)) => thread.upgrade(),
        Some(CidEntry::SystemThread) => return pid == crate::eprocess::system_process().pid(),
        _ => None,
    };
    thread.is_some_and(|thread| thread.pid() == pid)
}

/// Le thread de l'exécutif `owner` (le propriétaire d'un thread Ke), pour le
/// relevé des threads de Ke (`ke::report`) : son PID, son TID et l'image de
/// son processus.
///
/// # Safety
/// `owner` est le propriétaire d'un thread Ke encore enregistré : il vient
/// d'`Arc::as_ptr` à la création du thread, et la liste de son processus,
/// puis le reaper, en tiennent un pointeur jusqu'à ce que Ke l'oublie.
///
/// # IRQL
/// Tout niveau (des champs immuables ; sous le verrou dispatcher).
pub(crate) unsafe fn describe_owner(owner: *const c_void, out: &mut dyn core::fmt::Write) {
    // SAFETY: garanti par l'appelant.
    let thread = unsafe { &*owner.cast::<Object<EThread>>() };
    let _ = write!(out, "PID {} TID {} {}", thread.pid(), thread.tid(), thread.process().image_file_name());
}

/// Le thread de l'exécutif qui s'exécute ; `None` pour un thread noyau ou un
/// thread de l'ancien chargeur.
///
/// # IRQL
/// Tout niveau.
pub fn current_thread() -> Option<Arc<Object<EThread>>> {
    let owner = ke::sched::current_thread_owner().cast::<Object<EThread>>();
    if owner.is_null() {
        return None;
    }
    // SAFETY: `owner` vient d'`Arc::as_ptr` à la création du thread, et la
    // liste de son processus, puis le reaper, en tiennent un pointeur tant
    // qu'il s'exécute.
    unsafe {
        Arc::increment_strong_count(owner);
        Some(Arc::from_raw(owner))
    }
}

/// RtlpCreateUserStack : réserve dans `process` une pile de `reserve` octets
/// (arrondis à 64 Kio), dont les `commit` du haut (arrondis à la page) sont
/// commités, avec une page de garde juste en dessous s'il y a la place.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn create_user_stack(process: &EProcess, reserve: u64, commit: u64) -> Result<InitialTeb, NtStatus> {
    let commit = commit.max(PAGE_SIZE).next_multiple_of(PAGE_SIZE);
    let reserve = reserve.max(commit).next_multiple_of(ALLOC_GRANULARITY);
    let read_write = PageProtect::READWRITE;
    process.with_space(|space| {
        let base = space.allocate(0, reserve, AllocType::MEM_RESERVE, read_write)?;
        let top = base + reserve;
        let limit = top - commit;
        let committed = space.allocate(limit, commit, AllocType::MEM_COMMIT, read_write).and_then(|_| {
            if limit - base >= PAGE_SIZE {
                let guard = limit - PAGE_SIZE;
                space.allocate(guard, PAGE_SIZE, AllocType::MEM_COMMIT, read_write | PageProtect::GUARD)?;
            }
            Ok(())
        });
        if let Err(status) = committed {
            space.free(base, 0, FreeType::MEM_RELEASE).expect("the reservation just made");
            return Err(status);
        }
        Ok(InitialTeb { stack_base: top as u32, stack_limit: limit as u32, stack_allocation_base: base as u32 })
    })?
}

/// PspCreateThread : un thread de `process`, qui démarre en mode utilisateur
/// en `start_address`, avec ESP à `stack.stack_base`. Son TEB est la première
/// page libre sous le PEB. Avec une DLL système (`system_dll`), il passe
/// d'abord par `LdrInitializeThunk`.
///
/// # Errors
/// `STATUS_PROCESS_IS_TERMINATING` si le processus se termine ou n'a pas
/// d'espace d'adresses à lui ; `STATUS_INSUFFICIENT_RESOURCES` faute de pile
/// noyau, de TID, de TEB ou de place dans l'ordonnanceur.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn create_thread(
    process: &Arc<Object<EProcess>>,
    start_address: u32,
    stack: &InitialTeb,
) -> Result<Arc<Object<EThread>>, NtStatus> {
    let context = initial_user_context(start_address, stack.stack_base, UserSelectors::current());
    start_thread(process, &context, stack, false)
}

/// PspCreateThread pour NtCreateThread : un thread de `process` qui démarre
/// avec le contexte `context`, venu du mode utilisateur et assaini ici
/// (`ke::context::sanitized_user_context`), sur la pile `stack` ; avec
/// `suspended`, il ne s'exécute qu'après sa reprise ([`EThread::resume`]).
///
/// # Errors
/// Celles de [`create_thread`].
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn create_thread_with_context(
    process: &Arc<Object<EProcess>>,
    context: &Context32,
    stack: &InitialTeb,
    suspended: bool,
) -> Result<Arc<Object<EThread>>, NtStatus> {
    let context = sanitized_user_context(context, UserSelectors::current());
    start_thread(process, &context, stack, suspended)
}

/// Comme [`create_thread`], mais le thread entre en `start_address` comme dans
/// une fonction `stdcall` à un argument, `parameter`, ainsi que
/// RtlCreateUserThread le prépare : au haut de sa pile, une adresse de retour
/// nulle sous laquelle pointe ESP, puis `parameter`. C'est ainsi que le thread
/// initial d'un programme natif reçoit le PEB (`NtProcessStartup(PPEB)`).
///
/// # Errors
/// Celles de [`create_thread`], et celles de l'écriture dans la pile.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn create_thread_with_parameter(
    process: &Arc<Object<EProcess>>,
    start_address: u32,
    parameter: u32,
    stack: &InitialTeb,
) -> Result<Arc<Object<EThread>>, NtStatus> {
    let esp = stack.stack_base.checked_sub(8).ok_or(STATUS_INVALID_PARAMETER)?;
    let mut words = [0u8; 8];
    words[4..].copy_from_slice(&parameter.to_le_bytes());
    process.write_memory(u64::from(esp), &words)?;
    start_thread(process, &initial_user_context(start_address, esp, UserSelectors::current()), stack, false)
}

/// Crée et lance le thread, avec le contexte initial `context`, complet et
/// assaini, sur la pile `stack` ; suspendu avec `suspended`.
fn start_thread(
    process: &Arc<Object<EProcess>>,
    context: &Context32,
    stack: &InitialTeb,
    suspended: bool,
) -> Result<Arc<Object<EThread>>, NtStatus> {
    let start_address = context.eip;
    if process.peb() == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if process.threads.lock().terminating {
        return Err(STATUS_PROCESS_IS_TERMINATING);
    }
    // With a system DLL, the thread starts in LdrInitializeThunk, by way of
    // its APC dispatcher.
    let (entry, user_stack) = match crate::system_dll::current() {
        Some(dll) => (dll.user_apc_dispatcher, dll.write_context_frame(process, context)?),
        None => (start_address, context.esp),
    };
    let tid = CID_TABLE.lock().insert(CidEntry::Thread(Weak::new())).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    let teb = match create_teb(process, tid, stack) {
        Ok(teb) => teb,
        Err(status) => {
            CID_TABLE.lock().remove(tid);
            return Err(status);
        }
    };
    let Some(kernel_stack) = mm::kstack::allocate() else {
        delete_teb(process, teb);
        CID_TABLE.lock().remove(tid);
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    let thread = create_object(&THREAD_TYPE, EThread::new(process, tid, teb, start_address, Some(kernel_stack)));
    CID_TABLE.lock().set(tid, CidEntry::Thread(Arc::downgrade(&thread)));

    // Il entre dans la liste avant de démarrer : une fin du processus
    // demandée entre-temps le verra.
    let failed = {
        let mut threads = process.threads.lock();
        let failed = threads.terminating;
        if !failed {
            threads.list.push(thread.clone());
        }
        failed
    };
    if failed {
        abandon(process, &thread);
        return Err(STATUS_PROCESS_IS_TERMINATING);
    }
    let start = ke::sched::UserThreadStart {
        directory_table_base: process.directory_table_base(),
        kernel_stack_top: kernel_stack.top,
        entry,
        stack: user_stack,
        teb,
        owner: Arc::as_ptr(&thread).cast(),
        tid: &thread.ke_tid,
        ready: false,
    };
    // SAFETY: la pile noyau est à ce thread jusqu'à ce que le reaper la rende,
    // après sa fin ; l'espace d'adresses vit tant qu'un thread du processus
    // s'exécute (le dernier le rend en se terminant) ; `thread`, tenu ici, garde
    // son `ke_tid`, où Ke écrit le TID avant que le thread puisse s'exécuter.
    let Some(ke_tid) = (unsafe { ke::sched::create_user_thread(&start) }) else {
        process.threads.lock().list.retain(|t| !Arc::ptr_eq(t, &thread));
        abandon(process, &thread);
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    debug_assert_eq!(thread.ke_tid(), Some(ke_tid), "Ke did not publish the thread's TID");
    // Its suspension is ready, or queued, before it can run.
    thread.prepare_suspension(ke::sched::kernel_thread(ke_tid).expect("the Ke thread just created"), suspended);
    // The process's base priority: one changed meanwhile is read here, or
    // reaches the thread through its TID, published above.
    let base = process.base_priority();
    if base != ke::sched::NORMAL_PRIORITY {
        ke::sched::set_base_priority(ke_tid, base);
    }
    // Its process's processors, the same way, under the lock of affinity
    // changes: a change that missed the thread is read here.
    {
        let _serialized = process.lock_affinity();
        thread.apply_affinity(process.affinity());
    }
    // Une fin du processus demandée avant que le thread Ke existe n'a pas pu
    // demander la sienne.
    let terminating = process.threads.lock().terminating;
    if terminating {
        thread.request_termination(process.exit_status());
    }
    ke::sched::ready_new_thread(ke_tid);
    Ok(thread)
}

/// Défait la création d'un thread qui n'a pas démarré.
fn abandon(process: &EProcess, thread: &EThread) {
    delete_teb(process, thread.teb);
    let stack = thread.kernel_stack.lock().take().expect("an unstarted thread has its kernel stack");
    // SAFETY: le thread n'a jamais démarré : rien ne s'exécute sur sa pile.
    unsafe { mm::kstack::free(stack) };
}

/// MmCreateTeb : réserve et commite la plus haute page libre sous le PEB, où
/// qu'elle soit (la mémoire d'un programme peut tenir tout le haut de son
/// espace, `MEM_TOP_DOWN`), et y écrit le TEB du thread `tid`, avec les
/// paramètres régionaux des threads (`CurrentLocale` :
/// PsDefaultThreadLocaleId, `ex::locale::user_locale`), que lit
/// GetThreadLocale.
fn create_teb(process: &EProcess, tid: ThreadId, stack: &InitialTeb) -> Result<u32, NtStatus> {
    process.with_space(|space| {
        let limit = u64::from(FIRST_TEB_VA) + PAGE_SIZE;
        let teb = space.allocate_highest_page(limit, PageProtect::READWRITE)? as u32;
        let mut data = Teb32::new(
            teb,
            process.pid(),
            tid,
            process.peb(),
            stack.stack_base,
            stack.stack_limit,
            stack.stack_allocation_base,
        );
        data.current_locale = ex::locale::user_locale();
        if let Err(status) = space.write_bytes(u64::from(teb), data.as_bytes()) {
            space.free(u64::from(teb), 0, FreeType::MEM_RELEASE).expect("the TEB just allocated");
            return Err(status);
        }
        Ok(teb)
    })?
}

/// PspExitThread, puis MmDeleteTeb : la pile utilisateur du thread dont le
/// TEB est en `teb` est rendue s'il l'a demandé (`FreeStackOnTermination`,
/// que posent ExitThread de `kernel32` et RtlExitUserThread de `ntdll` : sa
/// réservation, de `DeallocationStack`), puis la page du TEB, si l'espace
/// d'adresses existe encore. Sans la pile rendue, chaque thread fini d'un
/// processus qui dure laissait sa réservation (1 Mio d'adresses par
/// défaut), ses pages committées et son nœud de VAD : le thread d'entrée de
/// chaque console chez `csrss`.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub(crate) fn delete_teb(process: &EProcess, teb: u32) {
    let _ = process.with_space(|space| {
        let field = |offset: usize, buffer: &mut [u8]| space.read_bytes(u64::from(teb) + offset as u64, buffer);
        let (mut free, mut bottom) = ([0u8; 1], [0u8; 4]);
        let asked = field(offset_of!(Teb32, free_stack_on_termination), &mut free).is_ok() && free[0] != 0;
        if asked && field(offset_of!(Teb32, deallocation_stack), &mut bottom).is_ok() {
            let bottom = u32::from_le_bytes(bottom);
            if bottom != 0 {
                let _ = space.free(u64::from(bottom), 0, FreeType::MEM_RELEASE);
            }
        }
        space.free(u64::from(teb), 0, FreeType::MEM_RELEASE)
    });
}

#[cfg(test)]
mod base_priority_tests {
    use super::{base_priority_of, rebased_priority};

    /// KeSetPriorityAndQuantumProcess: the threads follow their process's
    /// base priority, kept in its new class; a saturated one goes to the end
    /// of the new class, and stays where it is when the class is the same.
    #[test]
    fn a_process_priority_change_moves_its_threads() {
        // A normal process (8) raised to 13: +2 and -2 kept, clamped at 15.
        assert_eq!(rebased_priority(10, 0, 8, 13), Some(15));
        assert_eq!(rebased_priority(6, 0, 8, 13), Some(11));
        assert_eq!(rebased_priority(8, 0, 8, 6), Some(6));
        assert_eq!(rebased_priority(10, 0, 8, 6), Some(8), "THREAD_PRIORITY_HIGHEST stays +2");
        assert_eq!(rebased_priority(6, 0, 8, 4), Some(2));
        assert_eq!(rebased_priority(2, 0, 4, 1), Some(1), "never below 1");
        // Saturated, in the same class: left alone.
        assert_eq!(rebased_priority(15, 1, 8, 4), None, "THREAD_PRIORITY_TIME_CRITICAL stays at 15");
        assert_eq!(rebased_priority(1, -1, 8, 13), None, "THREAD_PRIORITY_IDLE stays at 1");
        assert_eq!(rebased_priority(31, 1, 24, 20), None);
        // Into or out of real time.
        assert_eq!(rebased_priority(10, 0, 8, 24), Some(26));
        assert_eq!(rebased_priority(15, 1, 8, 24), Some(31), "saturated: the top of real time");
        assert_eq!(rebased_priority(1, -1, 8, 24), Some(16), "saturated: the bottom of real time");
        assert_eq!(rebased_priority(26, 0, 24, 8), Some(10));
        assert_eq!(rebased_priority(31, 1, 24, 8), Some(15));
        assert_eq!(rebased_priority(16, -1, 24, 8), Some(1));
        assert_eq!(rebased_priority(16, 0, 24, 2), Some(1), "kept in the new class");
        assert_eq!(rebased_priority(15, 0, 13, 24), Some(26));
    }

    #[test]
    fn a_thread_base_priority_stays_in_its_process_class() {
        // A normal process (8): from 6 to 10, saturated at 15 and 1.
        assert_eq!(base_priority_of(8, 0), (8, 0));
        assert_eq!(base_priority_of(8, 2), (10, 0), "THREAD_PRIORITY_HIGHEST");
        assert_eq!(base_priority_of(8, -2), (6, 0), "THREAD_PRIORITY_LOWEST");
        assert_eq!(base_priority_of(8, 16), (15, 1), "THREAD_PRIORITY_TIME_CRITICAL: below real time");
        assert_eq!(base_priority_of(8, -16), (1, -1), "THREAD_PRIORITY_IDLE");
        // An idle process (4) at its lowest, a high one (13) at its highest.
        assert_eq!(base_priority_of(4, -2), (2, 0));
        assert_eq!(base_priority_of(13, 2), (15, 0), "kept below real time");
        // A real-time process (24): from 16 to 31.
        assert_eq!(base_priority_of(24, 16), (31, 1));
        assert_eq!(base_priority_of(24, -16), (16, -1));
        assert_eq!(base_priority_of(24, 6), (30, 0), "any increment in real time");
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::sync::atomic::Ordering::{Acquire, Release};
    use core::time::Duration;
    use std::sync::mpsc::channel;
    use std::time::Instant;

    use super::*;
    use crate::eprocess::{snapshots, test_process};

    /// A thread's object, as `start_thread` makes it, never started.
    fn test_thread(process: &Arc<Object<EProcess>>) -> Arc<Object<EThread>> {
        let tid = CID_TABLE.lock().insert(CidEntry::Thread(Weak::new())).expect("a TID");
        let thread = create_object(&THREAD_TYPE, EThread::new(process, tid, 0, 0, None));
        CID_TABLE.lock().set(tid, CidEntry::Thread(Arc::downgrade(&thread)));
        thread
    }

    /// Runs `look_up` again and again on one processor. Another one makes
    /// objects of the CID table with `make`, and drops each as soon as the
    /// lookup holds a reference to it, which is then the last one. A lookup
    /// that drops it with the table locked waits for itself for good: the
    /// test fails after 20 s instead of hanging.
    fn race<T: Send + Sync + 'static>(
        look_up: impl Fn() + Send + 'static,
        make: impl Fn() -> Arc<Object<T>> + Send + 'static,
    ) {
        let (done, finished) = channel();
        let over = Arc::new(AtomicBool::new(false));
        let (looking_done, looking_over) = (done.clone(), over.clone());
        std::thread::spawn(move || {
            while !looking_over.load(Acquire) {
                look_up();
            }
            let _ = looking_done.send(());
        });
        std::thread::spawn(move || {
            // A handful of deaths is enough to lock the table. Few of them fit
            // in a second when both threads share one processor.
            let started = Instant::now();
            for _ in 0..2_000 {
                let object = make();
                // Not for long: the lookup may not have a processor.
                let looked_up = (0..100).any(|_| {
                    std::thread::yield_now();
                    Arc::strong_count(&object) > 1
                });
                core::hint::black_box(looked_up);
                drop(object);
                if started.elapsed() > Duration::from_secs(1) {
                    break;
                }
            }
            over.store(true, Release);
            let _ = done.send(());
        });
        for _ in 0..2 {
            let waited = finished.recv_timeout(Duration::from_secs(20));
            assert_eq!(waited, Ok(()), "the CID table stays locked");
        }
    }

    /// NtReplyPort looks up the client it answers; the client's thread has
    /// just ended, and `csrss` closes its handle on another processor.
    #[test]
    fn a_client_that_dies_during_its_lookup_leaves_the_table_free() {
        let process = test_process();
        let pid = process.pid();
        let tid = Arc::new(AtomicU32::new(0));
        let looked_up = tid.clone();
        race(
            move || {
                client_exists(pid, looked_up.load(Acquire));
            },
            move || {
                let thread = test_thread(&process);
                assert!(client_exists(pid, thread.tid()) && !client_exists(pid + 4, thread.tid()));
                tid.store(thread.tid(), Release);
                thread
            },
        );
    }

    /// The same for the list of the processes (SystemProcessInformation).
    #[test]
    fn a_process_that_dies_while_listed_leaves_the_table_free() {
        race(
            || {
                snapshots();
            },
            || {
                let process = test_process();
                assert!(snapshots().iter().any(|snapshot| snapshot.pid == process.pid()));
                process
            },
        );
    }
}
