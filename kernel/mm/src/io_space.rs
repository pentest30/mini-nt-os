//! Les registres des périphériques projetés dans le noyau (MmMapIoSpace). La
//! projection directe ne va que jusqu'à 4 Gio ([`hal::HHDM_SIZE`]),
//! et le firmware place souvent les barres de 64 bits d'une carte au-dessus. Ils
//! prennent leurs adresses dans la région des vues système
//! (`mm::system_view`), et ne passent par aucun cache.

use core::sync::atomic::Ordering;

use abi::ntstatus::{NtStatus, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY};
use x86_64::structures::paging::PageTableFlags;
use x86_64::{PhysAddr, VirtAddr};

use crate::paging::MmPageTables;
use crate::system_view;

const PAGE: u64 = 4096;
/// Le plus qu'un pilote projette à la fois : une barre de registres.
const MOST: u64 = 16 << 20;
/// La première adresse qu'une entrée de table ne sait pas nommer.
const PHYSICAL_END: u64 = 1 << 52;

/// Du noyau seul, jamais exécutée, sans cache : PCD et PWT désignent l'entrée 3
/// de la PAT, « UC », que Mino laisse à sa valeur d'origine.
const FLAGS: PageTableFlags = PageTableFlags::from_bits_truncate(
    PageTableFlags::PRESENT.bits()
        | PageTableFlags::WRITABLE.bits()
        | PageTableFlags::NO_EXECUTE.bits()
        | PageTableFlags::NO_CACHE.bits()
        | PageTableFlags::WRITE_THROUGH.bits(),
);

/// Les pages qui couvrent `bytes` octets à l'adresse physique `physical` : la
/// première, leur nombre, et la place de `physical` dans la première.
fn pages(physical: u64, bytes: u64) -> Option<(u64, u64, u64)> {
    let end = physical.checked_add(bytes).filter(|&end| end <= PHYSICAL_END)?;
    if bytes == 0 || bytes > MOST {
        return None;
    }
    let first = physical & !(PAGE - 1);
    Some((first, (end - first).div_ceil(PAGE), physical - first))
}

/// Projette pour toujours `bytes` octets de registres à l'adresse physique
/// `physical` ; leur adresse dans le noyau.
///
/// # Errors
/// `STATUS_INVALID_PARAMETER` pour une taille nulle ou de plus de 16 Mio, ou une
/// adresse que le processeur n'a pas ; `STATUS_NO_MEMORY` sans adresses ou sans
/// page pour une table.
///
/// # Safety
/// Ce sont les registres d'un périphérique, que seul l'appelant touche ; pas de
/// la mémoire, que d'autres projections atteignent à travers le cache.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub unsafe fn map(physical: u64, bytes: u64) -> Result<*mut u8, NtStatus> {
    let (first, count, offset) = pages(physical, bytes).ok_or(STATUS_INVALID_PARAMETER)?;
    let base = system_view::reserve(count).ok_or(STATUS_NO_MEMORY)?;
    // SAFETY: HHDM_OFFSET is the bootloader's offset, recorded by mm::init, and
    // the active CR3 holds the kernel half, shared by every space.
    let mut tables = unsafe { MmPageTables::new(crate::HHDM_OFFSET.load(Ordering::Acquire)) };
    for page in 0..count {
        let (at, frame) = (VirtAddr::new(base + page * PAGE), PhysAddr::new(first + page * PAGE));
        // SAFETY: addresses just taken from the region, which nothing maps; the
        // caller vouches for what is there.
        if let Err(status) = unsafe { tables.try_map_page(at, frame, FLAGS) } {
            let mut batch = crate::TlbBatch::new();
            for mapped in 0..page {
                // SAFETY: mapped just above, by this call; nobody uses it yet.
                unsafe { tables.unmap_page_batched(VirtAddr::new(base + mapped * PAGE), &mut batch, false) };
            }
            batch.flush();
            system_view::release(base, count);
            return Err(status);
        }
    }
    Ok((base + offset) as *mut u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_take_the_pages_that_cover_them() {
        // QEMU's xHCI under OVMF, above 32 GiB; a table inside a page.
        assert_eq!(pages(0x8_0000_4000, 0x4000), Some((0x8_0000_4000, 4, 0)));
        assert_eq!(pages(0xFEBD_3FF0, 0x20), Some((0xFEBD_3000, 2, 0xFF0)));
        assert_eq!(pages(0xFEBD_3000, 0), None);
        assert_eq!(pages(0xFEBD_3000, MOST + 1), None);
        assert_eq!(pages(PHYSICAL_END - 4096, 4096), Some((PHYSICAL_END - 4096, 1, 0)));
        assert_eq!(pages(PHYSICAL_END - 4096, 4097), None);
        assert_eq!(pages(u64::MAX, 16), None);
    }
}
