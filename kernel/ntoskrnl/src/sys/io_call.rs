//! La fin d'une E/S qui peut attendre, commune aux tubes (`super::pipe`)
//! et aux fichiers d'un pilote (`super::device`), comme IopCompleteRequest.
//!
//! Une E/S finit tout de suite ou attend ([`io_manager::request::Io`]). Sur
//! un fichier synchrone (`FILE_SYNCHRONOUS_IO_*`), le thread attend sa fin
//! dans l'appel, sans alerte, puis écrit lui-même les données et le bloc
//! d'état. Sur un fichier asynchrone, l'appel rend `STATUS_PENDING` ; à sa
//! fin, le thread qui la termine écrit les données et le bloc d'état dans le
//! processus du demandeur (MmCopyVirtualMemory : `EProcess::write_memory`),
//! signale son événement et l'événement du fichier (FILE_OBJECT.Event), et
//! met en file son APC de fin (`ApcRoutine(ApcContext, IoStatusBlock, 0)`).
//! Sans routine, si le fichier est associé à un port de complétion et que
//! l'appel a un ApcContext (l'`OVERLAPPED` de `kernel32` et de `msafd`), sa fin
//! met un paquet dans ce port à la place ([`Notice`]).
//! Le thread que cette fin réveille est relevé de ce que donne le pilote (le
//! PriorityBoost d'IoCompleteRequest : `IO_SOUND_INCREMENT` pour le son).
//! Une erreur rendue tout de suite n'écrit ni le bloc d'état ni
//! l'événement, et ne met pas de paquet, comme sous NT.
//!
//! Chaque demande va dans la liste de son thread (IrpList :
//! [`ps::thread_io`]), dont la fin annule celles qui attendent encore
//! (IoCancelThreadIo) : elles finissent avec `STATUS_CANCELLED`, leur bloc
//! d'état écrit et leurs événements signalés, leur paquet mis dans le port du
//! fichier, sans APC de fin (le thread ne revient plus en mode utilisateur).

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use core::mem::size_of;

use abi::file::IoStatusBlock32;
use abi::ntstatus::{NtStatus, STATUS_INVALID_PARAMETER, STATUS_PENDING, STATUS_WAIT_0};
use ex::event::{Event, EVENT_MODIFY_STATE, EVENT_TYPE};
use io_manager::request::{Completed, Io, IoEvent, Request, Requester};
use io_manager::{CompletionContext, DeviceFile, PipeFile};
use ke::dispatcher::{EVENT_INCREMENT, IO_NO_INCREMENT};
use ob::{Handle, Object};
use ps::thread_io::PendingIo;
use ps::EThread;

/// Un objet fichier dont une E/S peut attendre.
pub(super) trait IoFile: Send + Sync + 'static {
    /// Son identifiant (les demandes d'un fichier).
    fn id(&self) -> u64;
    /// FO_SYNCHRONOUS_IO.
    fn is_synchronous(&self) -> bool;
    /// FILE_OBJECT.Event.
    fn event(&self) -> &IoEvent;
    /// FILE_OBJECT.CompletionContext.
    fn completion(&self) -> &CompletionContext;
    /// NtCancelIoFile de `thread` : ses demandes sur ce fichier finissent
    /// avec `STATUS_CANCELLED`.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn cancel(&self, thread: u32);
}

impl IoFile for PipeFile {
    fn id(&self) -> u64 {
        PipeFile::id(self)
    }
    fn is_synchronous(&self) -> bool {
        PipeFile::is_synchronous(self)
    }
    fn event(&self) -> &IoEvent {
        PipeFile::event(self)
    }
    fn completion(&self) -> &CompletionContext {
        PipeFile::completion(self)
    }
    fn cancel(&self, thread: u32) {
        PipeFile::cancel(self, thread);
    }
}

impl IoFile for DeviceFile {
    fn id(&self) -> u64 {
        DeviceFile::id(self)
    }
    fn is_synchronous(&self) -> bool {
        DeviceFile::is_synchronous(self)
    }
    fn event(&self) -> &IoEvent {
        DeviceFile::event(self)
    }
    fn completion(&self) -> &CompletionContext {
        DeviceFile::completion(self)
    }
    fn cancel(&self, thread: u32) {
        self.control().cancel(thread);
    }
}

/// Le thread courant, un thread de Ps.
pub(super) fn current_thread() -> Arc<Object<EThread>> {
    ps::ethread::current_thread().expect("a system service outside a Ps thread")
}

/// Le bloc d'état en `iosb`, dans le processus courant.
pub(super) fn write_iosb(iosb: u32, status: NtStatus, information: u32) -> Result<(), NtStatus> {
    let block = IoStatusBlock32 { status: status.0, information };
    ke::usermem::copy_to_user(u64::from(iosb), &block.to_bytes())
}

/// Ce que l'ApcRoutine et l'ApcContext d'un appel demandent pour sa fin.
#[derive(Clone, Copy)]
enum Notice {
    Nothing,
    Apc {
        routine: u32,
        context: u32,
    },
    /// Un paquet dans le port du fichier, s'il en a un à la fin de l'E/S.
    Packet {
        context: u32,
    },
}

impl Notice {
    fn new((routine, context): (u32, u32)) -> Self {
        match (routine, context) {
            (0, 0) => Self::Nothing,
            (0, context) => Self::Packet { context },
            (routine, context) => Self::Apc { routine, context },
        }
    }
}

/// Ce que l'appelant d'une E/S donne pour sa fin.
pub(super) struct Call<F: IoFile> {
    pub(super) file: Arc<Object<F>>,
    /// Son événement (Event), remis à zéro au début de l'E/S.
    event: Option<Arc<Object<Event>>>,
    notice: Notice,
    iosb: u32,
    /// Où vont les données d'une fin, et combien au plus.
    buffer: u32,
    limit: usize,
}

impl<F: IoFile> Call<F> {
    /// Le début d'une E/S sur `file` : l'événement de l'appelant (`event`,
    /// avec `EVENT_MODIFY_STATE`) et celui du fichier remis à zéro, le bloc
    /// d'état sondé ; ses données iront en `buffer`, `limit` octets au plus.
    /// `STATUS_INVALID_PARAMETER` pour une APC de fin sur un fichier associé à
    /// un port de complétion.
    pub(super) fn start(
        file: Arc<Object<F>>,
        event: u32,
        apc: (u32, u32),
        iosb: u32,
        (buffer, limit): (u32, usize),
    ) -> Result<Self, NtStatus> {
        let notice = Notice::new(apc);
        if matches!(notice, Notice::Apc { .. }) && file.completion().is_associated() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let event = match event {
            0 => None,
            handle => Some(super::current_process().handle_table.reference_as::<Event>(
                Handle(handle),
                &EVENT_TYPE,
                EVENT_MODIFY_STATE,
            )?),
        };
        ke::usermem::probe_for_write(u64::from(iosb), size_of::<IoStatusBlock32>(), 4)?;
        if let Some(event) = &event {
            event.reset();
        }
        file.event().clear();
        Ok(Self { file, event, notice, iosb, buffer, limit })
    }

    /// La demande de l'appel : livrée par le thread qui la termine si le
    /// fichier est asynchrone, par l'appelant sinon. Elle va dans la liste
    /// du thread, que sa fin annule ([`ThreadRequest`]).
    pub(super) fn request(&self) -> Arc<Request> {
        let thread = current_thread();
        let delivery = (!self.file.is_synchronous()).then(|| Delivery {
            file: self.file.clone(),
            event: self.event.clone(),
            notice: self.notice,
            iosb: self.iosb,
            buffer: self.buffer,
            limit: self.limit,
        });
        let io = thread.clone();
        let request = Request::new(self.file.id(), Box::new(Caller { thread, delivery }));
        io.io().track(Box::new(ThreadRequest { request: Arc::downgrade(&request), file: Arc::downgrade(&self.file) }));
        request
    }

    /// La fin d'une E/S qui a fini tout de suite, ou qu'un fichier synchrone
    /// a attendue : données, bloc d'état, événements, puis l'APC ou le paquet
    /// (qu'une erreur ne met pas : l'appelant l'apprend) ; rend son statut.
    pub(super) fn complete(&self, completed: &Completed) -> NtStatus {
        for write in &completed.writes {
            if let Err(fault) = ke::usermem::copy_to_user(u64::from(write.address), &write.bytes) {
                return fault;
            }
        }
        let data = &completed.data[..completed.data.len().min(self.limit)];
        if !data.is_empty() {
            if let Err(fault) = ke::usermem::copy_to_user(u64::from(self.buffer), data) {
                return fault;
            }
        }
        if let Err(fault) = write_iosb(self.iosb, completed.status, completed.information) {
            return fault;
        }
        signal(&**self.file, self.event.as_ref(), EVENT_INCREMENT);
        match self.notice {
            Notice::Apc { routine, context } => {
                let _ = current_thread().queue_user_apc(routine, context, self.iosb, 0, IO_NO_INCREMENT);
            }
            Notice::Packet { context } if !completed.status.is_error() => {
                self.file.completion().queue(context, completed.status, completed.information);
            }
            _ => {}
        }
        completed.status
    }

    /// Ce que devient l'appel pour ce que rend l'opération : une erreur
    /// tout de suite, sans rien écrire ; une fin tout de suite ; ou une
    /// attente, dans l'appel pour un fichier synchrone (`STATUS_PENDING`
    /// sinon).
    pub(super) fn finish(&self, result: Result<Io, NtStatus>, request: &Request) -> NtStatus {
        match result {
            Err(status) => status,
            Ok(Io::Done(completed)) => self.complete(&completed),
            Ok(Io::Pending) if self.file.is_synchronous() => {
                if request.wait(None) != STATUS_WAIT_0 {
                    // The thread is to end (ADR-034): its request ends
                    // first, cancelled, or by who took it meanwhile.
                    self.file.cancel(current_thread().tid());
                    request.wait_cancelled();
                }
                let completed = request.take().expect("a finished request keeps its end");
                self.complete(&completed)
            }
            Ok(Io::Pending) => STATUS_PENDING,
        }
    }
}

/// Signale l'événement de l'appelant et celui du fichier ; le thread
/// réveillé est relevé d'`increment`.
fn signal(file: &dyn IoFile, event: Option<&Arc<Object<Event>>>, increment: u8) {
    let increment = increment.max(EVENT_INCREMENT);
    if let Some(event) = event {
        event.set_with(increment);
    }
    file.event().set_with(increment);
}

/// Une demande dans la liste de son thread (IRP.ThreadListEntry), annulée à
/// sa fin. Ses références sont faibles : la liste ne garde ni la demande ni
/// le fichier en vie, et un fichier fermé a déjà fini ses demandes.
struct ThreadRequest<F: IoFile> {
    request: Weak<Request>,
    file: Weak<Object<F>>,
}

impl<F: IoFile> PendingIo for ThreadRequest<F> {
    fn may_be_pending(&self) -> bool {
        // Not upgraded: dropping the last reference here would free the
        // request (and what its requester holds) under the list's lock.
        self.request.strong_count() > 0
    }

    /// IoCancelIrp : les demandes de son thread sur son fichier finissent,
    /// dans l'appel (les pilotes de Mino finissent une demande annulée sans
    /// attendre).
    fn cancel(&self) {
        let Some(request) = self.request.upgrade() else { return };
        if request.is_finished() {
            return;
        }
        if let Some(file) = self.file.upgrade() {
            file.cancel(request.requester().thread_id());
        }
    }
}

/// Ce que livre la fin d'une E/S asynchrone.
struct Delivery<F: IoFile> {
    file: Arc<Object<F>>,
    event: Option<Arc<Object<Event>>>,
    notice: Notice,
    iosb: u32,
    buffer: u32,
    limit: usize,
}

/// Le demandeur d'une E/S : son thread, et pour un fichier asynchrone ce
/// que livre sa fin.
struct Caller<F: IoFile> {
    thread: Arc<Object<EThread>>,
    delivery: Option<Delivery<F>>,
}

impl<F: IoFile> Requester for Caller<F> {
    fn thread_id(&self) -> u32 {
        self.thread.tid()
    }

    fn abandoned(&self) -> bool {
        self.thread.is_terminating()
    }

    /// IopCompleteRequest, depuis le thread qui termine la demande : écrit
    /// dans le processus du demandeur (une faute laisse la donnée non
    /// écrite, comme l'APC de fin de NT sous son `try`), signale les
    /// événements. Un espace d'adresses déjà rendu (une demande finie par le
    /// thread d'un pilote après le dernier thread du processus) n'est pas
    /// touché : `EProcess::write_memory` passe par le rundown du processus.
    /// Le thread demandeur se termine (sa fin annule ses demandes :
    /// IoCancelThreadIo) : pas d'APC de fin, qu'il ne recevrait plus. Sa fin
    /// a déjà vidé ses APC (`ke_rundown_apcs`), avant l'annulation, quand
    /// ReactOS ne les vide qu'après IoCancelThreadIo (KeFlushQueueApc) :
    /// c'est pourquoi aucune n'est mise en file ici. Un paquet, lui, va dans
    /// le port : un autre thread l'y attend.
    fn deliver(&self, completed: &Completed, increment: u8) {
        let Some(delivery) = &self.delivery else { return };
        let process = self.thread.process();
        for write in &completed.writes {
            let _ = process.write_memory(u64::from(write.address), &write.bytes);
        }
        let data = &completed.data[..completed.data.len().min(delivery.limit)];
        if !data.is_empty() {
            let _ = process.write_memory(u64::from(delivery.buffer), data);
        }
        let block = IoStatusBlock32 { status: completed.status.0, information: completed.information };
        let _ = process.write_memory(u64::from(delivery.iosb), &block.to_bytes());
        signal(&**delivery.file, delivery.event.as_ref(), increment);
        match delivery.notice {
            Notice::Apc { routine, context } if !self.abandoned() => {
                let _ = self.thread.queue_user_apc(routine, context, delivery.iosb, 0, increment);
            }
            Notice::Packet { context } => {
                delivery.file.completion().queue(context, completed.status, completed.information);
            }
            _ => {}
        }
    }
}
