//! What the USB threads give to the raw input thread: the keys and the moves in
//! their order, while it is busy with the ones before.

use alloc::collections::VecDeque;

use abi::kbd::KeyboardInputData;
use abi::mou::{MouseInputData, MOUSE_MOVE_RELATIVE};

/// The most that waits: a raw input thread that late has more to worry about.
const MOST: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input {
    Key(KeyboardInputData),
    Mouse(MouseInputData),
}

#[derive(Debug, Default)]
pub struct Queue(VecDeque<Input>);

impl Queue {
    pub const fn new() -> Self {
        Self(VecDeque::new())
    }

    /// Adds `input` at the end; false if there is no room left. A move right after
    /// another makes one with it.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL (allocates from the nonpaged pool).
    pub fn push(&mut self, input: Input) -> bool {
        if let (Some(Input::Mouse(last)), Input::Mouse(next)) = (self.0.back_mut(), input) {
            if last.button_flags == 0 && next.button_flags == 0 && last.flags == next.flags {
                if next.flags == MOUSE_MOVE_RELATIVE {
                    last.last_x = last.last_x.saturating_add(next.last_x);
                    last.last_y = last.last_y.saturating_add(next.last_y);
                } else {
                    *last = next;
                }
                return true;
            }
        }
        let room = self.0.len() < MOST;
        if room {
            self.0.push_back(input);
        }
        room
    }

    /// Takes the first one.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn pop(&mut self) -> Option<Input> {
        self.0.pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::mou::{MOUSE_LEFT_BUTTON_DOWN, MOUSE_MOVE_ABSOLUTE};

    fn mouse(flags: u16, x: i32, y: i32, button_flags: u16) -> Input {
        Input::Mouse(MouseInputData { flags, last_x: x, last_y: y, button_flags, ..MouseInputData::default() })
    }

    #[test]
    fn moves_become_one_and_nothing_else_does() {
        let key = Input::Key(KeyboardInputData { make_code: 0x1E, ..KeyboardInputData::default() });
        let (relative, absolute, left) = (MOUSE_MOVE_RELATIVE, MOUSE_MOVE_ABSOLUTE, MOUSE_LEFT_BUTTON_DOWN);
        let mut queue = Queue::new();
        for input in [
            mouse(relative, 3, -1, 0),
            mouse(relative, 2, -1, 0),
            mouse(relative, 0, 0, left),
            mouse(relative, 1, 1, 0),
            key,
            mouse(relative, 1, 1, 0),
            mouse(absolute, 5, 5, 0),
            mouse(absolute, 9, 9, 0),
        ] {
            assert!(queue.push(input));
        }
        let taken: Vec<_> = core::iter::from_fn(|| queue.pop()).collect();
        let expected = [
            mouse(relative, 5, -2, 0),
            mouse(relative, 0, 0, left),
            mouse(relative, 1, 1, 0),
            key,
            mouse(relative, 1, 1, 0),
            mouse(absolute, 9, 9, 0),
        ];
        assert_eq!(taken, expected);
    }

    #[test]
    fn a_full_queue_says_so() {
        let mut queue = Queue::new();
        let key = |code| Input::Key(KeyboardInputData { make_code: code, ..KeyboardInputData::default() });
        assert!((0..MOST as u16).all(|code| queue.push(key(code))));
        assert!(!queue.push(key(0)));
        assert_eq!(queue.pop(), Some(key(0)));
        assert!(queue.push(key(1)));
    }
}
