//! When the thread that serves the stack looks at it again.
//!
//! The thread turns so: it forgets that it was woken, calls
//! [`Stack::poll`](crate::Stack::poll), then does what [`Pace::after`] says. The
//! card's interrupt closes the card, then wakes the thread; so does a caller
//! that asked something of the stack. Forgetting comes first: what wakes the
//! thread while it works makes it turn once more.

use crate::stack::Next;

/// Busy passes in a row before the thread leaves the processor to the others: a
/// neighbour may send without end.
const BURST: u32 = 16;
/// How long it then leaves it (1 ms, in 100 ns). A card of a gigabit receives 83
/// of the longest frames meanwhile: they wait in its ring.
const PAUSE: u64 = 10_000;
/// How often the card is looked at when no interrupt comes from it (10 ms, in
/// 100 ns).
const LOOK: u64 = 100_000;

/// What the thread does before its next pass. The times are lengths, in 100 ns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Nothing.
    Again,
    /// It sleeps, whatever wakes it.
    Pause(u64),
    /// It waits to be woken, that long at most.
    Wait(Option<u64>),
}

/// The pace of the thread, from one pass to the next.
#[derive(Default)]
pub struct Pace {
    /// Busy passes since it last left the processor.
    busy: u32,
}

impl Pace {
    /// After a pass that said `next`, at `now`. `open` opens the card's
    /// interrupts and says whether they were closed; `None` when none comes from
    /// the card, or without a card's.
    pub fn after(&mut self, next: Next, now: u64, open: Option<impl Fn() -> bool>) -> Step {
        if next == Next::Now {
            self.busy += 1;
            if self.busy < BURST {
                return Step::Again;
            }
            self.busy = 0;
            return Step::Pause(PAUSE);
        }
        self.busy = 0;
        let longest = match open {
            // A frame that came while they were closed may not interrupt.
            Some(open) if open() => return Step::Again,
            Some(_) => None,
            None => Some(LOOK),
        };
        let due = match next {
            Next::At(time) => Some(time.saturating_sub(now).max(1)),
            Next::Now | Next::Idle => None,
        };
        Step::Wait(due.into_iter().chain(longest).min())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const NONE: Option<fn() -> bool> = None;

    #[test]
    fn a_stack_with_nothing_to_do_waits_to_be_woken() {
        let mut pace = Pace::default();
        assert_eq!(pace.after(Next::Idle, 5, Some(|| false)), Step::Wait(None));
        assert_eq!(pace.after(Next::At(25), 5, Some(|| false)), Step::Wait(Some(20)));
        assert_eq!(pace.after(Next::At(5), 25, Some(|| false)), Step::Wait(Some(1)), "a time already past");
    }

    #[test]
    fn a_card_that_was_closed_is_looked_at_once_more() {
        let mut pace = Pace::default();
        for next in [Next::Idle, Next::At(1_000)] {
            assert_eq!(pace.after(next, 0, Some(|| true)), Step::Again);
        }
    }

    #[test]
    fn a_card_without_interrupts_is_looked_at_by_the_clock() {
        let mut pace = Pace::default();
        assert_eq!(pace.after(Next::Idle, 0, NONE), Step::Wait(Some(LOOK)));
        assert_eq!(pace.after(Next::At(LOOK / 2), 0, NONE), Step::Wait(Some(LOOK / 2)));
        assert_eq!(pace.after(Next::At(LOOK * 2), 0, NONE), Step::Wait(Some(LOOK)));
    }

    #[test]
    fn a_flood_leaves_the_processor_to_the_others() {
        let mut pace = Pace::default();
        let closed = || -> bool { panic!("a busy card stays closed") };
        for _ in 0..3 {
            for _ in 1..BURST {
                assert_eq!(pace.after(Next::Now, 0, Some(closed)), Step::Again);
            }
            assert_eq!(pace.after(Next::Now, 0, Some(closed)), Step::Pause(PAUSE));
        }
        pace.after(Next::Now, 0, Some(closed));
        pace.after(Next::Idle, 0, NONE);
        for _ in 1..BURST {
            assert_eq!(pace.after(Next::Now, 0, Some(closed)), Step::Again, "a rest starts the count again");
        }
    }

    /// A card, its line and the thread's event, where a frame comes at the
    /// `arrival`th of the moments that the thread goes through.
    struct Model {
        arrival: u32,
        moment: Cell<u32>,
        frames: Cell<u32>,
        cause: Cell<bool>,
        open: Cell<bool>,
        woken: Cell<bool>,
    }

    impl Model {
        /// A moment goes by: the frame, if it is its time, then the interrupt.
        fn tick(&self) {
            if self.moment.get() == self.arrival {
                self.frames.set(self.frames.get() + 1);
                self.cause.set(true);
            }
            self.moment.set(self.moment.get() + 1);
            if self.cause.get() && self.open.get() {
                self.cause.set(false);
                self.open.set(false);
                self.woken.set(true);
            }
        }

        fn open(&self) -> bool {
            self.tick();
            let was_closed = !self.open.replace(true);
            // Some cards forget what came while they were closed.
            if was_closed {
                self.cause.set(false);
            }
            self.tick();
            was_closed
        }
    }

    #[test]
    fn no_frame_waits_while_the_thread_sleeps() {
        for arrival in 0..40 {
            for starts_open in [false, true] {
                let model = Model {
                    arrival,
                    moment: Cell::new(0),
                    frames: Cell::new(0),
                    cause: Cell::new(false),
                    open: Cell::new(starts_open),
                    woken: Cell::new(false),
                };
                let mut pace = Pace::default();
                for _ in 0..40 {
                    model.tick();
                    model.woken.set(false);
                    model.tick();
                    model.frames.set(0);
                    model.tick();
                    match pace.after(Next::Idle, 0, Some(|| model.open())) {
                        Step::Again => {}
                        Step::Wait(None) => {
                            model.tick();
                            let asleep = !model.woken.get();
                            assert!(!asleep || model.frames.get() == 0, "a frame of moment {arrival} waits");
                        }
                        step => panic!("{step:?}"),
                    }
                }
            }
        }
    }
}
