//! Le commit du système et la mémoire de chaque processus (MmTotalCommittedPages,
//! MmTotalCommitLimit, VM_COUNTERS).
//!
//! Ce que compte le commit :
//! - les pages commitées de la mémoire privée de chaque processus, touchées ou
//!   non ([`SpaceUsage`]), et ses copies des pages d'une section (copie sur
//!   écriture), à mesure qu'elles se font ;
//! - les pages commitées des sections adossées au fichier d'échange, une fois
//!   chacune, quel que soit le nombre de leurs vues ;
//! - les pages que tient le noyau : tables de pages, piles, pools, tampons, et
//!   ce que Mm n'a jamais eu (l'image du noyau, le disque RAM, le firmware),
//!   d'après la base PFN.
//!
//! Approché, faute de fichier d'échange et de limite appliquée au commit :
//! - la limite est la mémoire physique, ou le commit s'il la dépasse : Mino ne
//!   refuse pas un commit, et le commit libre ne descend pas sous 0 ;
//! - les pages qu'une image copiera à l'écriture ne comptent qu'une fois
//!   copiées (NT les compte dès la projection) ;
//! - la pointe du système se relève à chaque commit d'un processus ou d'une
//!   section et à chaque lecture, pas à chaque page que prend le noyau.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::pfn::{self, PageUsage, PfnStats};

/// Les pages commitées des processus et des sections.
static CHARGED: AtomicU64 = AtomicU64::new(0);
/// La pointe de [`CommitStats::committed`].
static PEAK: AtomicU64 = AtomicU64::new(0);

/// Le commit du système, en pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitStats {
    pub committed: u64,
    pub limit: u64,
    pub peak: u64,
}

impl CommitStats {
    /// Le commit pour `charged` pages des processus et des sections, `pages`
    /// l'état de la base PFN et `peak` la pointe d'avant.
    fn new(charged: u64, pages: &PfnStats, peak: u64) -> Self {
        let users = pages.active(PageUsage::UserPrivate) + pages.active(PageUsage::Section);
        let kernel = pages.physical.saturating_sub(pages.free + users);
        let committed = charged + kernel;
        Self { committed, limit: pages.physical.max(committed), peak: peak.max(committed) }
    }
}

/// Le commit du système.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn stats() -> CommitStats {
    let stats = CommitStats::new(CHARGED.load(Ordering::Relaxed), &pfn::stats(), PEAK.load(Ordering::Relaxed));
    PEAK.fetch_max(stats.committed, Ordering::Relaxed);
    stats
}

/// `pages` pages de plus sont commitées.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub(crate) fn charge(pages: u64) {
    if pages != 0 {
        CHARGED.fetch_add(pages, Ordering::Relaxed);
        // Before mm::init (the host tests of other crates create sections)
        // there is no memory to measure a peak against.
        if pfn::is_ready() {
            stats();
        }
    }
}

/// `pages` pages commitées ne le sont plus.
///
/// # IRQL
/// Tout niveau.
pub(crate) fn uncharge(pages: u64) {
    if pages != 0 {
        let before = CHARGED.fetch_sub(pages, Ordering::Relaxed);
        debug_assert!(before >= pages, "{pages} pages uncommitted out of {before}");
    }
}

/// La mémoire d'un processus, en pages (VM_COUNTERS), tenue sous le verrou de
/// sa VAD.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpaceUsage {
    /// Les réservations et les vues.
    pub virtual_size: u64,
    pub peak_virtual_size: u64,
    /// La mémoire privée commitée, et les copies des pages d'une section.
    pub commit: u64,
    pub peak_commit: u64,
    /// Les pages présentes, à lui ou partagées (pas `KUSER_SHARED_DATA`).
    pub working_set: u64,
    pub peak_working_set: u64,
    /// Les fautes de page résolues.
    pub page_faults: u64,
}

impl SpaceUsage {
    /// La taille virtuelle est de `pages` pages.
    pub(crate) fn set_virtual_size(&mut self, pages: u64) {
        self.virtual_size = pages;
        self.peak_virtual_size = self.peak_virtual_size.max(pages);
    }

    /// Une plage qui avait `before` pages privées commitées en a `after` : le
    /// système en est chargé d'autant.
    pub(crate) fn recommit(&mut self, before: u64, after: u64) {
        self.commit = self.commit + after - before;
        self.peak_commit = self.peak_commit.max(self.commit);
        charge(after.saturating_sub(before));
        uncharge(before.saturating_sub(after));
    }

    /// Une page de plus est présente.
    pub(crate) fn page_in(&mut self) {
        self.working_set += 1;
        self.peak_working_set = self.peak_working_set.max(self.working_set);
    }

    /// `pages` pages ne sont plus présentes.
    pub(crate) fn pages_out(&mut self, pages: u64) {
        self.working_set -= pages;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limit_is_the_physical_memory_and_never_below_the_commit() {
        let mut pages = PfnStats { tracked: 1100, physical: 1050, free: 600, active: Default::default() };
        pages.active[PageUsage::UserPrivate as usize] = 200;
        pages.active[PageUsage::Section as usize] = 100;
        pages.active[PageUsage::NonPagedPool as usize] = 60;
        pages.active[PageUsage::KernelStack as usize] = 40;
        // 300 pages of processes and sections, whatever is present of them,
        // and the 150 that the kernel holds, 50 of them out of Mm's reach.
        assert_eq!(CommitStats::new(300, &pages, 0), CommitStats { committed: 450, limit: 1050, peak: 450 });
        assert_eq!(CommitStats::new(0, &pages, 450), CommitStats { committed: 150, limit: 1050, peak: 450 });
        // Nothing refuses a commit past the memory yet: the limit follows.
        assert_eq!(CommitStats::new(5000, &pages, 450), CommitStats { committed: 5150, limit: 5150, peak: 5150 });
    }

    #[test]
    fn a_process_keeps_its_peaks() {
        let mut usage = SpaceUsage::default();
        usage.set_virtual_size(16);
        usage.recommit(0, 10);
        usage.page_in();
        usage.page_in();
        usage.set_virtual_size(4);
        usage.recommit(10, 3);
        usage.pages_out(1);
        assert_eq!((usage.virtual_size, usage.peak_virtual_size), (4, 16));
        assert_eq!((usage.commit, usage.peak_commit), (3, 10));
        assert_eq!((usage.working_set, usage.peak_working_set), (1, 2));
        usage.recommit(3, 0);
    }
}
