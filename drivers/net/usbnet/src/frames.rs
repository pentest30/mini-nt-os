//! The frames that wait between the thread of the USB controller and that of the
//! network, in one direction.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

/// How long the other side may take nothing from a full queue before it is stuck,
/// in milliseconds.
const STUCK_MS: u64 = 500;

/// A queue that holds so many frames and no more. Nothing of it allocates but
/// [`Frames::new`]: its owner holds a spin lock.
pub struct Frames {
    waiting: VecDeque<Vec<u8>>,
    most: usize,
    /// When the other side last took one, or found none to take.
    moved: u64,
}

impl Frames {
    /// An empty queue of `most` frames.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL (it allocates).
    pub fn new(most: usize) -> Self {
        Self { waiting: VecDeque::with_capacity(most), most, moved: 0 }
    }

    /// Whether [`Frames::push`] is to be called at `now` (in milliseconds). A queue
    /// that the other side does not empty any more says yes, and loses the frames:
    /// the stack does not wait for a card that is stuck, for its own loop would.
    ///
    /// # IRQL
    /// Any, as every method but [`Frames::new`].
    pub fn is_open(&self, now: u64) -> bool {
        self.waiting.len() < self.most || now.saturating_sub(self.moved) >= STUCK_MS
    }

    /// Adds `frame` at the end. Without room, it comes back: its owner frees it once
    /// its lock is.
    pub fn push(&mut self, frame: Vec<u8>, now: u64) -> Result<(), Vec<u8>> {
        if self.waiting.len() == self.most {
            return Err(frame);
        }
        if self.waiting.is_empty() {
            self.moved = now;
        }
        self.waiting.push_back(frame);
        Ok(())
    }

    /// Takes the first one.
    pub fn pop(&mut self, now: u64) -> Option<Vec<u8>> {
        let frame = self.waiting.pop_front()?;
        self.moved = now;
        Some(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_go_in_their_order_and_no_more_than_there_is_room_for() {
        let mut frames = Frames::new(3);
        assert!(frames.pop(0).is_none());
        for round in 0..10u8 {
            for n in 0..3 {
                assert!(frames.is_open(0));
                assert_eq!(frames.push([round, n].into(), 0), Ok(()));
            }
            assert!(!frames.is_open(0));
            assert_eq!(frames.push([9, 9].into(), 0), Err([9, 9].into()));
            (0..3).for_each(|n| assert_eq!(frames.pop(0), Some([round, n].into())));
        }
    }

    #[test]
    fn a_queue_that_nobody_empties_loses_its_frames() {
        let mut frames = Frames::new(2);
        // Empty for a long time: that is not being stuck.
        (0..2).for_each(|n| frames.push([n].into(), 10_000).expect("room"));
        assert!(!frames.is_open(10_000) && !frames.is_open(10_499));
        assert!(frames.is_open(10_500));
        assert!(frames.push([2].into(), 10_500).is_err(), "said open, and lost");
        // The other side takes one again: it is not stuck any more.
        assert_eq!(frames.pop(10_600), Some([0].into()));
        assert_eq!(frames.push([3].into(), 10_600), Ok(()));
        assert!(!frames.is_open(10_601));
    }
}
