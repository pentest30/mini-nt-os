//! A keyboard in its boot protocol (HID, appendix B.1): a report gives the keys
//! that are down, the modifiers one bit each, the others by their usage. The
//! keyboard says it when something changes, and does not repeat a key held: the
//! driver does, as a PS/2 keyboard would.

use abi::kbd::{KeyboardInputData, KEY_BREAK, KEY_E0, KEY_E1};

/// The report: the modifiers, a byte of the maker's, six usages.
pub const REPORT_BYTES: usize = 8;
const KEYS: usize = 6;
/// More keys are down than the report holds: it says nothing of which.
const ROLL_OVER: u8 = 1;
/// The first usage that is a key.
const FIRST_KEY: u8 = 4;
const PAUSE: u8 = 0x48;

/// A key held repeats after half a second, then 30 times a second: what the
/// keyboard of a new user of XP does.
const REPEAT_AFTER_MS: u64 = 500;
const REPEAT_EVERY_MS: u64 = 33;

/// The scan codes of set 1 (`hal::ps2`, `i8042`) of the modifiers, bit 0 first:
/// Ctrl, Shift, Alt, the logo key, left then right.
const MODIFIERS: [(u8, u16); 8] =
    [(0x1D, 0), (0x2A, 0), (0x38, 0), (0x5B, KEY_E0), (0x1D, KEY_E0), (0x36, 0), (0x38, KEY_E0), (0x5C, KEY_E0)];

/// The scan codes of the usages from [`FIRST_KEY`] (HID Usage Tables, page 0x07),
/// 0 for none. The high bit marks a code that comes after `E0`; no code of set 1
/// has it.
#[rustfmt::skip]
const CODES: [u8; 0x65 - 0x04 + 1] = [
    // A to Z.
    0x1E, 0x30, 0x2E, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26, 0x32,
    0x31, 0x18, 0x19, 0x10, 0x13, 0x1F, 0x14, 0x16, 0x2F, 0x11, 0x2D, 0x15, 0x2C,
    // 1 to 9, 0.
    0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
    // Enter, Escape, Backspace, Tab, space.
    0x1C, 0x01, 0x0E, 0x0F, 0x39,
    // - = [ ] \, the key beside Enter of other countries, ; ' ` , . / Caps Lock.
    0x0C, 0x0D, 0x1A, 0x1B, 0x2B, 0x2B, 0x27, 0x28, 0x29, 0x33, 0x34, 0x35, 0x3A,
    // F1 to F12.
    0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40, 0x41, 0x42, 0x43, 0x44, 0x57, 0x58,
    // Print Screen, Scroll Lock, Pause (apart), Insert, Home, Page Up, Delete, End,
    // Page Down.
    0xB7, 0x46, 0x00, 0xD2, 0xC7, 0xC9, 0xD3, 0xCF, 0xD1,
    // Right, left, down, up.
    0xCD, 0xCB, 0xD0, 0xC8,
    // Num Lock, then the keypad: / * - + Enter, 1 to 9, 0, the point.
    0x45, 0xB5, 0x37, 0x4A, 0x4E, 0x9C, 0x4F, 0x50, 0x51, 0x4B, 0x4C, 0x4D, 0x47, 0x48, 0x49, 0x52, 0x53,
    // The key beside the left Shift of other countries, the menu key.
    0x56, 0xDD,
];

/// F13 to F24 (usages 0x68 to 0x73), and the keys of the Japanese and Korean
/// keyboards.
const FAR_CODES: [(u8, u8); 18] = [
    (0x68, 0x64),
    (0x69, 0x65),
    (0x6A, 0x66),
    (0x6B, 0x67),
    (0x6C, 0x68),
    (0x6D, 0x69),
    (0x6E, 0x6A),
    (0x6F, 0x6B),
    (0x70, 0x6C),
    (0x71, 0x6D),
    (0x72, 0x6E),
    (0x73, 0x76),
    (0x85, 0x7E),
    (0x87, 0x73),
    (0x88, 0x70),
    (0x89, 0x7D),
    (0x8A, 0x79),
    (0x8B, 0x7B),
];

/// The scan code of a key, and its prefix.
fn scan_code(usage: u8) -> Option<(u8, u16)> {
    let code = match usage.checked_sub(FIRST_KEY).and_then(|index| CODES.get(usize::from(index))) {
        Some(&code) => code,
        None => FAR_CODES.iter().find(|(key, _)| *key == usage)?.1,
    };
    (code != 0).then_some((code & 0x7F, if code & 0x80 != 0 { KEY_E0 } else { 0 }))
}

/// A keyboard: the keys that are down.
#[derive(Debug, Default)]
pub struct Keyboard {
    modifiers: u8,
    keys: [u8; KEYS],
    /// The key that repeats, the last one pressed, and when it does next.
    held: Option<(u8, u64)>,
}

/// Takes the keys, in their order.
pub type Sink<'a> = &'a mut dyn FnMut(KeyboardInputData);

impl Keyboard {
    /// The report `report`, that came at `now` (in milliseconds): `sink` gets the
    /// keys released, then those pressed. A report too short is left.
    ///
    /// # IRQL
    /// Any.
    pub fn report(&mut self, report: &[u8], now: u64, sink: Sink<'_>) {
        let Some((&[modifiers, _, ref keys @ ..], _)) = report.split_first_chunk::<REPORT_BYTES>() else { return };
        self.set_modifiers(modifiers, sink);
        if !keys.contains(&ROLL_OVER) {
            self.set_keys(*keys, now, sink);
        }
    }

    /// Repeats the key held, if it is time.
    ///
    /// # IRQL
    /// Any.
    pub fn repeat(&mut self, now: u64, sink: Sink<'_>) {
        if let Some((usage, due)) = &mut self.held {
            if now >= *due {
                // From now, not from the time that is past: a thread late by a
                // second does not type thirty letters at once.
                *due = now + REPEAT_EVERY_MS;
                send(*usage, true, sink);
            }
        }
    }

    /// When [`Keyboard::repeat`] has something to do.
    ///
    /// # IRQL
    /// Any.
    pub fn next_repeat(&self) -> Option<u64> {
        self.held.map(|(_, due)| due)
    }

    /// The keyboard is unplugged: no key stays down.
    ///
    /// # IRQL
    /// Any.
    pub fn unplugged(&mut self, sink: Sink<'_>) {
        self.set_modifiers(0, sink);
        self.set_keys([0; KEYS], 0, sink);
    }

    fn set_modifiers(&mut self, modifiers: u8, sink: Sink<'_>) {
        let changed = self.modifiers ^ modifiers;
        self.modifiers = modifiers;
        for (bit, (code, prefix)) in MODIFIERS.into_iter().enumerate() {
            if changed & 1 << bit != 0 {
                sink(key(code, prefix, modifiers & 1 << bit != 0));
            }
        }
    }

    fn set_keys(&mut self, keys: [u8; KEYS], now: u64, sink: Sink<'_>) {
        let before = core::mem::replace(&mut self.keys, keys);
        for (at, &usage) in before.iter().enumerate() {
            if !keys.contains(&usage) && !before[..at].contains(&usage) {
                send(usage, false, sink);
                if self.held.is_some_and(|(held, _)| held == usage) {
                    self.held = None;
                }
            }
        }
        for (at, &usage) in keys.iter().enumerate() {
            if !before.contains(&usage) && !keys[..at].contains(&usage) && send(usage, true, sink) {
                // Pause does not repeat: a keyboard says it once.
                self.held = (usage != PAUSE).then_some((usage, now + REPEAT_AFTER_MS));
            }
        }
    }
}

/// Gives the key `usage`, pressed or released; whether Mino knows it.
fn send(usage: u8, down: bool, sink: Sink<'_>) -> bool {
    if usage == PAUSE {
        // As a PS/2 keyboard: E1 1D 45, all of it again to release.
        sink(key(0x1D, KEY_E1, down));
        sink(key(0x45, 0, down));
        return true;
    }
    match scan_code(usage) {
        Some((code, prefix)) => sink(key(code, prefix, down)),
        None => return false,
    }
    true
}

fn key(code: u8, prefix: u16, down: bool) -> KeyboardInputData {
    let flags = prefix | if down { 0 } else { KEY_BREAK };
    KeyboardInputData { make_code: u16::from(code), flags, ..KeyboardInputData::default() }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a keyboard gives for reports, one a millisecond from 1.
    fn typed(keyboard: &mut Keyboard, reports: &[[u8; 8]]) -> Vec<(u16, u16)> {
        let mut keys = Vec::new();
        for (now, report) in (1..).zip(reports) {
            keyboard.report(report, now, &mut |data| keys.push((data.make_code, data.flags)));
        }
        keys
    }

    #[test]
    fn a_key_goes_down_then_up_with_its_shift() {
        let keys = typed(&mut Keyboard::default(), &[[2, 0, 4, 0, 0, 0, 0, 0], [0, 0, 4, 0, 0, 0, 0, 0], [0; 8]]);
        assert_eq!(keys, [(0x2A, 0), (0x1E, 0), (0x2A, KEY_BREAK), (0x1E, KEY_BREAK)]);
    }

    #[test]
    fn keys_change_places_in_the_report_without_moving() {
        let mut keyboard = Keyboard::default();
        // A and B, then B and C: A goes up, C goes down, B stays.
        let keys = typed(&mut keyboard, &[[0, 0, 4, 5, 0, 0, 0, 0], [0, 0, 5, 6, 0, 0, 0, 0]]);
        assert_eq!(keys, [(0x1E, 0), (0x30, 0), (0x1E, KEY_BREAK), (0x2E, 0)]);
        // The same key twice in a report counts once.
        let keys = typed(&mut keyboard, &[[0, 0, 5, 5, 6, 6, 7, 7]]);
        assert_eq!(keys, [(0x20, 0)]);
    }

    #[test]
    fn too_many_keys_change_nothing_but_the_modifiers() {
        let mut keyboard = Keyboard::default();
        let keys =
            typed(&mut keyboard, &[[0, 0, 4, 0, 0, 0, 0, 0], [1, 0, 1, 1, 1, 1, 1, 1], [1, 0, 4, 0, 0, 0, 0, 0]]);
        assert_eq!(keys, [(0x1E, 0), (0x1D, 0)]);
        assert!(typed(&mut keyboard, &[]).is_empty());
        keyboard.report(&[0; 7], 0, &mut |_| panic!("a report too short"));
    }

    #[test]
    fn the_keys_after_a_prefix_have_it() {
        // Right Ctrl, Up, the keypad's Enter, Delete.
        let keys = typed(&mut Keyboard::default(), &[[0x10, 0, 0x52, 0x58, 0x4C, 0, 0, 0]]);
        assert_eq!(keys, [(0x1D, KEY_E0), (0x48, KEY_E0), (0x1C, KEY_E0), (0x53, KEY_E0)]);
        // Pause is two codes; a usage that is no key, none.
        let keys = typed(&mut Keyboard::default(), &[[0, 0, PAUSE, 0xF0, 3, 0, 0, 0], [0; 8]]);
        assert_eq!(keys, [(0x1D, KEY_E1), (0x45, 0), (0x1D, KEY_E1 | KEY_BREAK), (0x45, KEY_BREAK)]);
    }

    #[test]
    fn each_place_of_the_table_has_its_key() {
        for (usage, code, prefix) in [
            (0x1D, 0x2C, 0),      // Z
            (0x27, 0x0B, 0),      // 0
            (0x2C, 0x39, 0),      // space
            (0x39, 0x3A, 0),      // Caps Lock
            (0x45, 0x58, 0),      // F12
            (0x46, 0x37, KEY_E0), // Print Screen
            (0x4F, 0x4D, KEY_E0), // right
            (0x53, 0x45, 0),      // Num Lock
            (0x63, 0x53, 0),      // the keypad's point
            (0x64, 0x56, 0),
            (0x65, 0x5D, KEY_E0), // the menu key
            (0x73, 0x76, 0),      // F24
        ] {
            assert_eq!(scan_code(usage), Some((code, prefix)), "usage {usage:#x}");
        }
        assert!([0, 1, 2, 3, PAUSE, 0x66, 0xE0, 0xFF].into_iter().all(|usage| scan_code(usage).is_none()));
    }

    #[test]
    fn the_last_key_pressed_repeats_until_it_goes_up() {
        let mut keyboard = Keyboard::default();
        typed(&mut keyboard, &[[0, 0, 4, 0, 0, 0, 0, 0], [0, 0, 4, 5, 0, 0, 0, 0]]);
        assert_eq!(keyboard.next_repeat(), Some(2 + REPEAT_AFTER_MS));
        let mut keys = Vec::new();
        for now in 0..602 {
            keyboard.repeat(now, &mut |data| keys.push((now, data.make_code, data.flags)));
        }
        assert_eq!(keys, [(502, 0x30, 0), (535, 0x30, 0), (568, 0x30, 0), (601, 0x30, 0)]);
        // Late by a second: one letter.
        keys.clear();
        keyboard.repeat(1700, &mut |data| keys.push((1700, data.make_code, data.flags)));
        assert_eq!(keys.len(), 1);
        // A goes up: B still repeats. B goes up: nothing does.
        typed(&mut keyboard, &[[0, 0, 5, 0, 0, 0, 0, 0]]);
        assert!(keyboard.next_repeat().is_some());
        typed(&mut keyboard, &[[0; 8]]);
        assert_eq!(keyboard.next_repeat(), None);
        // A modifier alone does not repeat, nor does Pause.
        typed(&mut keyboard, &[[1, 0, 0, 0, 0, 0, 0, 0], [0, 0, PAUSE, 0, 0, 0, 0, 0]]);
        assert_eq!(keyboard.next_repeat(), None);
    }

    #[test]
    fn a_keyboard_unplugged_leaves_no_key_down() {
        let mut keyboard = Keyboard::default();
        typed(&mut keyboard, &[[4, 0, 0x3D, 0, 0, 0, 0, 0]]);
        let mut keys = Vec::new();
        keyboard.unplugged(&mut |data| keys.push((data.make_code, data.flags)));
        assert_eq!(keys, [(0x38, KEY_BREAK), (0x3E, KEY_BREAK)]);
        assert_eq!(keyboard.next_repeat(), None);
        keyboard.unplugged(&mut |_| panic!("nothing is down any more"));
    }
}
