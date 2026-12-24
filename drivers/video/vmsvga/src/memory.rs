//! La mémoire que le pilote partage avec la carte : contiguë, connue par son
//! adresse physique, lue et écrite par mots volatils. Elle est prise pour
//! toujours ([`Memory::new`]) ou jusqu'à ce que ses morceaux disparaissent
//! ([`Memory::owned`]).

use alloc::sync::Arc;
use core::any::Any;

/// The size of a page, the unit in which the card names the guest's memory.
pub const PAGE_SIZE: usize = 4096;

/// A block of memory that the card also reads and writes.
pub struct Memory {
    physical: u64,
    address: *mut u32,
    bytes: usize,
    /// What gives the block back once all its parts are gone.
    owner: Option<Arc<dyn Any + Send + Sync>>,
}

// SAFETY: the block belongs to this value (`owned`'s contract), whichever
// thread holds it.
unsafe impl Send for Memory {}

impl Memory {
    /// # Safety
    /// `address` is where the kernel reaches the `bytes` bytes (a multiple of
    /// 4) at the physical address `physical`, contiguous, aligned on 64 bytes,
    /// for the system's life; only this value and the card use them.
    pub unsafe fn new(physical: u64, address: *mut u8, bytes: usize) -> Self {
        assert!(bytes.is_multiple_of(4) && physical.is_multiple_of(64), "card memory out of alignment");
        Self { physical, address: address.cast(), bytes, owner: None }
    }

    /// A block that lasts as long as `owner`, which goes with the last part
    /// of it: whoever drops that part knows that the card is done with it.
    ///
    /// # Safety
    /// As [`Self::new`], for as long as `owner` is alive.
    pub unsafe fn owned(physical: u64, address: *mut u8, bytes: usize, owner: Arc<dyn Any + Send + Sync>) -> Self {
        // SAFETY: the caller's contract; `owner` stays with every part.
        let memory = unsafe { Self::new(physical, address, bytes) };
        Self { owner: Some(owner), ..memory }
    }

    pub fn physical(&self) -> u64 {
        self.physical
    }

    /// The number of its first page.
    pub fn page(&self) -> u64 {
        self.physical / PAGE_SIZE as u64
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn words(&self) -> usize {
        self.bytes / 4
    }

    /// The first `bytes` bytes of the block; the block keeps the rest.
    pub fn take(&mut self, bytes: usize) -> Memory {
        assert!(bytes <= self.bytes && bytes.is_multiple_of(64), "card memory split outside its block");
        let taken = Memory { physical: self.physical, address: self.address, bytes, owner: self.owner.clone() };
        self.physical += bytes as u64;
        self.address = self.address.wrapping_add(bytes / 4);
        self.bytes -= bytes;
        taken
    }

    /// The part of the block from `offset`, `bytes` long, to name it to the
    /// card: the block keeps it.
    #[cfg(any(test, feature = "self-test"))]
    pub(crate) fn window(&self, offset: usize, bytes: usize) -> Memory {
        assert!(offset + bytes <= self.bytes, "a window outside its block");
        Memory {
            physical: self.physical + offset as u64,
            address: self.address.wrapping_add(offset / 4),
            bytes,
            owner: self.owner.clone(),
        }
    }

    /// The word `index`.
    pub fn read(&self, index: usize) -> u32 {
        assert!(index < self.words(), "card memory read outside its block");
        // SAFETY: inside the block (asserted, `new`'s contract); volatile, the
        // card writes it.
        unsafe { self.address.add(index).read_volatile() }
    }

    pub fn write(&mut self, index: usize, value: u32) {
        assert!(index < self.words(), "card memory write outside its block");
        // SAFETY: as `read`.
        unsafe { self.address.add(index).write_volatile(value) }
    }

    /// Copies `words` from the word `index` on.
    pub fn write_all(&mut self, index: usize, words: &[u32]) {
        for (offset, &word) in words.iter().enumerate() {
            self.write(index + offset, word);
        }
    }

    pub fn fill(&mut self, value: u32) {
        for index in 0..self.words() {
            self.write(index, value);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    extern crate std;

    use std::boxed::Box;

    use super::*;

    /// A block of `pages` pages at a made-up physical address.
    pub(crate) fn block(pages: usize) -> Memory {
        #[repr(align(4096))]
        #[derive(Clone)]
        struct Page(#[expect(dead_code, reason = "reached by its address")] [u8; PAGE_SIZE]);
        let pages = Box::leak(std::vec![Page([0; PAGE_SIZE]); pages].into_boxed_slice());
        // SAFETY: memory leaked for good, given to this value only.
        unsafe { Memory::new(0x10_0000, pages.as_mut_ptr().cast(), core::mem::size_of_val(pages)) }
    }

    #[test]
    fn a_block_is_split_from_its_start() {
        let mut rest = block(3);
        let mut first = rest.take(PAGE_SIZE);
        first.write(PAGE_SIZE / 4 - 1, 7);
        assert_eq!((first.page(), rest.page(), rest.bytes()), (0x100, 0x101, 2 * PAGE_SIZE));
        rest.fill(9);
        assert_eq!((first.read(PAGE_SIZE / 4 - 1), rest.read(0)), (7, 9));
    }

    #[test]
    fn a_block_goes_back_with_its_last_part() {
        let owner = Arc::new(());
        let Memory { physical, address, bytes, .. } = block(2);
        // SAFETY: `block`'s memory is there for good.
        let mut rest = unsafe { Memory::owned(physical, address.cast(), bytes, owner.clone()) };
        let first = rest.take(PAGE_SIZE);
        drop(rest);
        assert_eq!(Arc::strong_count(&owner), 2, "the first part still holds the block");
        drop(first);
        assert_eq!(Arc::strong_count(&owner), 1);
    }

    #[test]
    #[should_panic(expected = "outside its block")]
    fn a_read_outside_the_block_stops() {
        block(1).read(PAGE_SIZE / 4);
    }
}
