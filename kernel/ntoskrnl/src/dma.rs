//! La mémoire que Mm donne aux contrôleurs qui font du DMA : des blocs
//! contigus sous 4 Gio, alignés sur leur taille, dans la projection directe.

use core::sync::atomic::Ordering;

use mm::pfn::{self, PageUsage};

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
