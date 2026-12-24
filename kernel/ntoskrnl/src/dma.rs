//! La mémoire que Mm donne aux contrôleurs qui font du DMA : des blocs
//! contigus sous 4 Gio, alignés sur leur taille, dans la projection directe,
//! donnés pour toujours ([`block`]) ou rendus par qui les tient ([`Lease`]).

use core::sync::atomic::Ordering;

use mm::pfn::{self, PageUsage};
use mm::Pfn;

pub const PAGE_SIZE: usize = 4096;

/// Un bloc de mémoire physique et l'adresse où le noyau l'atteint.
pub struct Block {
    pub physical: u64,
    pub address: *mut u8,
    pub bytes: usize,
}

/// Un bloc de 2^`order` pages sous 4 Gio, à zéro, pour toujours à qui le
/// demande et à son contrôleur. Il est aligné sur sa taille (le buddy de Mm) :
/// jusqu'à 64 Kio, il ne traverse aucune limite de 64 Kio.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn block(order: usize) -> Result<Block, &'static str> {
    let pfn = pfn::allocate_pages(order, PageUsage::Buffer).ok_or("no memory for its DMA")?;
    let physical = pfn.to_phys();
    let bytes = PAGE_SIZE << order;
    if physical + bytes as u64 > 1 << 32 {
        pfn::free_pages(pfn, order);
        return Err("its DMA memory above 4 GiB");
    }
    let address = (hal::HHDM_OFFSET.load(Ordering::Acquire) + physical) as *mut u8;
    // SAFETY: a block just allocated, under 4 GiB (the direct map), given to
    // the caller for good.
    unsafe { core::ptr::write_bytes(address, 0, bytes) };
    Ok(Block { physical, address, bytes })
}

/// Un bloc de 2^`order` pages, à zéro, rendu à Mm quand il disparaît : pour un
/// contrôleur qui sait nommer toute la mémoire physique, et que l'appelant a
/// fini de servir avant de lâcher le bloc.
pub struct Lease {
    pfn: Pfn,
    order: usize,
}

impl Lease {
    /// `None` sans mémoire contiguë.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn new(order: usize) -> Option<Self> {
        let lease = Self { pfn: pfn::allocate_pages(order, PageUsage::Buffer)?, order };
        // SAFETY: a block just allocated, reached through the direct map,
        // which covers all the memory that Mm gives.
        unsafe { core::ptr::write_bytes(lease.address(), 0, lease.bytes()) };
        Some(lease)
    }

    pub fn physical(&self) -> u64 {
        self.pfn.to_phys()
    }

    /// Où le noyau l'atteint.
    pub fn address(&self) -> *mut u8 {
        (hal::HHDM_OFFSET.load(Ordering::Acquire) + self.physical()) as *mut u8
    }

    pub fn bytes(&self) -> usize {
        PAGE_SIZE << self.order
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        pfn::free_pages(self.pfn, self.order);
    }
}
