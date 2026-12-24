//! Les E/S en attente d'un thread (la IrpList d'un ETHREAD), et leur
//! annulation à sa fin (IoCancelThreadIo).
//!
//! Le gestionnaire d'E/S confie au thread qui fait une demande ce qu'il faut
//! pour l'annuler ([`PendingIo`]) ; Ps n'en sait pas plus. À la fin du
//! thread (`crate::exit::exit_thread`), chaque demande qui attend encore est
//! annulée : elle finit tout de suite, `STATUS_CANCELLED`, ses événements
//! signalés, au lieu d'attendre des données qui ne viendront peut-être pas
//! (une lecture de tube) ou d'être jouée (une écriture du son). Un autre
//! thread qui attend le fichier ou l'événement de la demande se réveille.
//!
//! Écart avec NT : IoCancelThreadIo attend, par tranches de 100 ms, que les
//! pilotes finissent les IRP annulés. Les pilotes de Mino finissent une
//! demande annulée dans l'appel qui l'annule : rien à attendre.

use alloc::boxed::Box;
use alloc::vec::Vec;

use hal::sync::KSpinLock;

/// Une E/S en attente d'un thread, telle que le gestionnaire d'E/S la lui
/// confie (l'entrée ThreadListEntry d'un IRP). Elle peut être lâchée sous un
/// verrou tournant ([`ThreadIo::track`]) : elle ne tient aucun objet en vie
/// (des références faibles seulement), et la lâcher ne libère que sa mémoire.
pub trait PendingIo: Send + Sync {
    /// Elle peut attendre encore. Sans effet de bord : rien n'y est libéré,
    /// pas même un objet (appelé sous un verrou tournant).
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    fn may_be_pending(&self) -> bool;

    /// L'annule (IoCancelIrp) : si elle attend encore, elle finit avec
    /// `STATUS_CANCELLED` avant le retour.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, sans verrou.
    fn cancel(&self);
}

/// Les E/S en attente d'un thread (IrpList).
pub struct ThreadIo {
    pending: KSpinLock<Vec<Box<dyn PendingIo>>>,
}

impl Default for ThreadIo {
    fn default() -> Self {
        Self::new()
    }
}

impl ThreadIo {
    /// Une liste vide.
    pub const fn new() -> Self {
        Self { pending: KSpinLock::new(Vec::new()) }
    }

    /// IopQueueIrpToThread : `io`, une demande du thread, peut attendre.
    /// Les demandes finies depuis la précédente quittent la liste.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn track(&self, io: Box<dyn PendingIo>) {
        let mut pending = self.pending.lock();
        pending.retain(|io| io.may_be_pending());
        pending.push(io);
    }

    /// Le nombre de demandes gardées.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn len(&self) -> usize {
        self.pending.lock().len()
    }

    /// Aucune demande gardée.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// IoCancelThreadIo : annule chaque demande gardée, dans l'ordre où elles
    /// ont été faites, et vide la liste.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, sans verrou.
    pub fn cancel_all(&self) {
        let pending = core::mem::take(&mut *self.pending.lock());
        for io in &pending {
            io.cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicBool, Ordering};

    use hal::sync::KSpinLock;

    use super::{PendingIo, ThreadIo};

    type Log = Arc<KSpinLock<Vec<&'static str>>>;

    /// Une demande de test : finie ou non, et le journal des annulations.
    struct Fake {
        name: &'static str,
        finished: Arc<AtomicBool>,
        cancelled: Log,
    }

    impl PendingIo for Fake {
        fn may_be_pending(&self) -> bool {
            !self.finished.load(Ordering::Acquire)
        }
        fn cancel(&self) {
            if !self.finished.swap(true, Ordering::AcqRel) {
                self.cancelled.lock().push(self.name);
            }
        }
    }

    fn fake(name: &'static str, log: &Log) -> (Box<Fake>, Arc<AtomicBool>) {
        let finished = Arc::new(AtomicBool::new(false));
        (Box::new(Fake { name, finished: finished.clone(), cancelled: log.clone() }), finished)
    }

    #[test]
    fn the_end_of_a_thread_cancels_its_pending_io_in_order() {
        let log: Log = Arc::new(KSpinLock::new(Vec::new()));
        let io = ThreadIo::new();
        let (read, _) = fake("read", &log);
        let (write, _) = fake("write", &log);
        io.track(read);
        io.track(write);
        assert_eq!(io.len(), 2);
        io.cancel_all();
        assert_eq!(*log.lock(), ["read", "write"]);
        assert!(io.is_empty());
    }

    #[test]
    fn finished_io_leaves_the_list_and_is_not_cancelled() {
        let log: Log = Arc::new(KSpinLock::new(Vec::new()));
        let io = ThreadIo::new();
        let (first, first_done) = fake("first", &log);
        let (second, _) = fake("second", &log);
        io.track(first);
        first_done.store(true, Ordering::Release);
        io.track(second);
        assert_eq!(io.len(), 1, "the finished request left at the next one");
        io.cancel_all();
        assert_eq!(*log.lock(), ["second"]);
    }
}
