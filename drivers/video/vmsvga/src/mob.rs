//! Les objets mémoire de la carte (MOB) : des pages de l'invité, éparses,
//! que la carte lit et écrit d'elle-même sous un numéro. Le noyau les prend à
//! Mm ([`Host`]) et décrit leurs pages à la carte par une table à zéro, un ou
//! deux étages (`PTDEPTH64_*`), dont les pages sont au noyau seul.
//!
//! # IRQL
//! PASSIVE_LEVEL (alloue des pages).

use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::ntstatus::{NtStatus, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER};

use crate::memory::{Memory, PAGE_SIZE};
use crate::vmware::d3::*;

/// The numbers of pages in a page.
const ENTRIES: usize = PAGE_SIZE / 8;

/// The largest object that two levels of tables describe.
pub const MAX_BYTES: u64 = (ENTRIES * ENTRIES * PAGE_SIZE) as u64;

/// Pages of a section of Mm, all present: they stay the section's as long as
/// this value lives.
pub trait Pages: Send + Sync {
    /// The numbers of the pages, in order.
    fn numbers(&self) -> &[u64];

    /// A handle on the section, for the current process to map it.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn open(&self) -> Result<u32, NtStatus>;
}

/// What the driver needs of the kernel.
pub trait Host: Send + Sync {
    /// `bytes` bytes, a power of two of pages, contiguous, aligned on their
    /// size, zeroed; they go back to Mm with the last part of the block.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn block(&self, bytes: usize) -> Option<Memory>;

    /// A section of `bytes` bytes, zeroed.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn section(&self, bytes: u32) -> Result<Arc<dyn Pages>, NtStatus>;

    /// Calls `change`, during which the start of the framebuffer loses what
    /// it shows (the first [`crate::card::LOST_FRAMEBUFFER`] bytes), while
    /// nothing else draws; what it showed is back afterwards.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    fn switch(&self, change: &mut dyn FnMut());
}

/// A memory object: its pages and the tables that name them to the card.
pub struct Mob {
    /// Held for the card.
    _pages: Arc<dyn Pages>,
    _tables: Vec<Memory>,
    format: u32,
    base: u64,
    bytes: u32,
    /// What it takes, its tables included.
    footprint: u64,
}

impl Mob {
    /// `pages`, of which the card may use the first `bytes` bytes.
    pub fn new(host: &dyn Host, pages: Arc<dyn Pages>, bytes: u32) -> Result<Self, NtStatus> {
        let numbers = pages.numbers();
        if bytes == 0 || (bytes as usize).div_ceil(PAGE_SIZE) != numbers.len() || u64::from(bytes) > MAX_BYTES {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mut tables = Vec::new();
        let (format, base) = if let &[page] = numbers {
            (MOBFMT_PTDEPTH64_0, page)
        } else {
            for run in numbers.chunks(ENTRIES) {
                tables.push(table(host, run)?);
            }
            if let [only] = &tables[..] {
                (MOBFMT_PTDEPTH64_1, only.page())
            } else {
                let leaves: Vec<u64> = tables.iter().map(Memory::page).collect();
                let root = table(host, &leaves)?;
                let base = root.page();
                tables.push(root);
                (MOBFMT_PTDEPTH64_2, base)
            }
        };
        let footprint = ((numbers.len() + tables.len()) * PAGE_SIZE) as u64;
        Ok(Self { _pages: pages, _tables: tables, format, base, bytes, footprint })
    }

    /// Zeroed pages of its own, that no process sees.
    pub fn private(host: &dyn Host, bytes: u32) -> Result<Self, NtStatus> {
        Self::new(host, host.section(bytes)?, bytes)
    }

    /// How its pages are described (SVGAMobFormat).
    pub fn format(&self) -> u32 {
        self.format
    }

    /// The number of the page that describes them, in two words.
    pub fn base(&self) -> [u32; 2] {
        [self.base as u32, (self.base >> 32) as u32]
    }

    pub fn bytes(&self) -> u32 {
        self.bytes
    }

    pub fn footprint(&self) -> u64 {
        self.footprint
    }
}

/// A page of page numbers, the rest zero.
fn table(host: &dyn Host, numbers: &[u64]) -> Result<Memory, NtStatus> {
    let mut table = host.block(PAGE_SIZE).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    for (index, &number) in numbers.iter().enumerate() {
        table.write_all(index * 2, &[number as u32, (number >> 32) as u32]);
    }
    Ok(table)
}
