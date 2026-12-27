//! A mouse, or a tablet: its reports as moves, buttons and turns of the wheel.

use abi::mou::{
    MouseInputData, MOUSE_LEFT_BUTTON_DOWN, MOUSE_LEFT_BUTTON_UP, MOUSE_MIDDLE_BUTTON_DOWN, MOUSE_MIDDLE_BUTTON_UP,
    MOUSE_MOVE_ABSOLUTE, MOUSE_MOVE_RELATIVE, MOUSE_RIGHT_BUTTON_DOWN, MOUSE_RIGHT_BUTTON_UP, MOUSE_WHEEL, WHEEL_DELTA,
};

use crate::report::{Field, Layout, BUTTONS};

/// What win32k calls the buttons, going down and up.
const EVENTS: [(u16, u16); BUTTONS] = [
    (MOUSE_LEFT_BUTTON_DOWN, MOUSE_LEFT_BUTTON_UP),
    (MOUSE_RIGHT_BUTTON_DOWN, MOUSE_RIGHT_BUTTON_UP),
    (MOUSE_MIDDLE_BUTTON_DOWN, MOUSE_MIDDLE_BUTTON_UP),
];

/// The last place on each axis, for win32k.
const LAST_PLACE: i64 = 0xFFFF;
/// The longest move of a report: a device may say it has axes of 32 bits.
const LONGEST_MOVE: i32 = i16::MAX as i32;

#[derive(Debug)]
pub struct Mouse {
    layout: Layout,
    /// The buttons that are down, a bit each.
    buttons: u32,
}

impl Mouse {
    pub fn new(layout: Layout) -> Self {
        Self { layout, buttons: 0 }
    }

    /// Whether it gives places, as a tablet, and not moves.
    ///
    /// # IRQL
    /// Any.
    pub fn is_absolute(&self) -> bool {
        !self.layout.x.relative
    }

    /// What `report` says; `None` if nothing changed, or if it is another report
    /// than the mouse's, or too short.
    ///
    /// # IRQL
    /// Any.
    pub fn report(&mut self, report: &[u8]) -> Option<MouseInputData> {
        let report = match self.layout.id {
            Some(id) => report.strip_prefix(&[id])?,
            None => report,
        };
        let (x, y) = (self.layout.x.value(report)?, self.layout.y.value(report)?);
        let mut buttons = 0;
        for (bit, field) in self.layout.buttons.iter().enumerate() {
            let down = field.as_ref().and_then(|field| field.value(report)).is_some_and(|value| value != 0);
            buttons |= u32::from(down) << bit;
        }
        let mut data = self.press(buttons);
        if self.is_absolute() {
            data.flags = MOUSE_MOVE_ABSOLUTE;
            (data.last_x, data.last_y) = (place(&self.layout.x, x), place(&self.layout.y, y));
        } else {
            data.flags = MOUSE_MOVE_RELATIVE;
            (data.last_x, data.last_y) = (x.clamp(-LONGEST_MOVE, LONGEST_MOVE), y.clamp(-LONGEST_MOVE, LONGEST_MOVE));
        }
        let turns = self.layout.wheel.as_ref().and_then(|wheel| wheel.value(report)).unwrap_or(0);
        if turns != 0 {
            // Positive away from the user, for both.
            data.button_flags |= MOUSE_WHEEL;
            let most = i32::from(i16::MAX / WHEEL_DELTA);
            data.button_data = (turns.clamp(-most, most) as i16 * WHEEL_DELTA) as u16;
        }
        let still = !self.is_absolute() && (x, y) == (0, 0);
        (!still || data.button_flags != 0).then_some(data)
    }

    /// The mouse is unplugged: no button stays down.
    ///
    /// # IRQL
    /// Any.
    pub fn unplugged(&mut self) -> Option<MouseInputData> {
        (self.buttons != 0).then(|| self.press(0))
    }

    /// The buttons are now `buttons`: what changed.
    fn press(&mut self, buttons: u32) -> MouseInputData {
        let changed = self.buttons ^ buttons;
        self.buttons = buttons;
        let mut flags = 0;
        for (bit, (down, up)) in EVENTS.into_iter().enumerate() {
            if changed & 1 << bit != 0 {
                flags |= if buttons & 1 << bit != 0 { down } else { up };
            }
        }
        MouseInputData { button_flags: flags, raw_buttons: buttons, ..MouseInputData::default() }
    }
}

/// The place `value` of an axis, from 0 to [`LAST_PLACE`].
fn place(axis: &Field, value: i32) -> i32 {
    let (minimum, maximum) = (i64::from(axis.minimum), i64::from(axis.maximum));
    let range = (maximum - minimum).max(1);
    ((i64::from(value) - minimum).clamp(0, range) * LAST_PLACE / range) as i32
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::tests::{TABLET, WHEEL_MOUSE};

    #[test]
    fn a_mouse_moves_clicks_and_turns_its_wheel() {
        let mut mouse = Mouse::new(Layout::parse(&WHEEL_MOUSE).expect("a mouse"));
        assert!(!mouse.is_absolute());
        let moved = mouse.report(&[0, 12, 0xF9, 0]).expect("a move");
        assert_eq!((moved.flags, moved.last_x, moved.last_y, moved.button_flags), (MOUSE_MOVE_RELATIVE, 12, -7, 0));
        let pressed = mouse.report(&[1, 0, 0, 0]).expect("a button");
        assert_eq!((pressed.button_flags, pressed.raw_buttons), (MOUSE_LEFT_BUTTON_DOWN, 1));
        assert_eq!(mouse.report(&[1, 0, 0, 0]), None, "nothing changed");
        let other = mouse.report(&[2, 0, 0, 0]).expect("another");
        assert_eq!(other.button_flags, MOUSE_LEFT_BUTTON_UP | MOUSE_RIGHT_BUTTON_DOWN);
        let turned = mouse.report(&[2, 0, 0, 0xFE]).expect("the wheel");
        assert_eq!((turned.button_flags, turned.button_data as i16), (MOUSE_WHEEL, -2 * WHEEL_DELTA));
        assert_eq!(mouse.unplugged().map(|data| data.button_flags), Some(MOUSE_RIGHT_BUTTON_UP));
        assert_eq!(mouse.unplugged(), None);
    }

    #[test]
    fn a_tablet_gives_places_of_the_whole_screen() {
        let mut tablet = Mouse::new(Layout::parse(&TABLET).expect("a tablet"));
        let corner = tablet.report(&[0, 0xFF, 0x7F, 0, 0, 0]).expect("a place");
        assert_eq!((corner.flags, corner.last_x, corner.last_y), (MOUSE_MOVE_ABSOLUTE, 0xFFFF, 0));
        let middle = tablet.report(&[4, 0, 0x40, 0, 0x40, 0]).expect("a place");
        assert_eq!((middle.last_x, middle.last_y, middle.button_flags), (0x8000, 0x8000, MOUSE_MIDDLE_BUTTON_DOWN));
        assert!(tablet.report(&[4, 0, 0x40]).is_none(), "a report too short");
    }

    #[test]
    fn only_the_report_of_the_mouse_moves_it() {
        let layout = Layout { id: Some(2), ..Layout::BOOT };
        let mut mouse = Mouse::new(layout);
        assert!(mouse.report(&[1, 0, 5, 5]).is_none() && mouse.report(&[]).is_none());
        assert_eq!(mouse.report(&[2, 0, 5, 0xFF]).map(|data| (data.last_x, data.last_y)), Some((5, -1)));
        // The boot protocol, whose report may have more bytes.
        assert!(Mouse::new(Layout::BOOT).report(&[0, 1, 1, 9]).is_some_and(|data| data.button_flags == 0));
    }

    #[test]
    fn a_mouse_that_lies_stays_within_bounds() {
        let axis = |offset| Field { offset, bits: 32, minimum: i32::MIN, maximum: i32::MAX, relative: true };
        let relative = Layout { x: axis(8), y: axis(40), wheel: Some(axis(72)), ..Layout::BOOT };
        let absolute = |axis: Field| Field { relative: false, ..axis };
        let tablet = Layout { x: absolute(relative.x), y: absolute(relative.y), ..relative.clone() };
        for byte in [0x00, 0x7F, 0x80, 0xFF] {
            let report = [byte; 13];
            let moved = Mouse::new(relative.clone()).report(&report);
            assert!(moved.is_none_or(|data| data.last_x.abs().max(data.last_y.abs()) <= LONGEST_MOVE));
            let placed = Mouse::new(tablet.clone()).report(&report).expect("a place");
            assert!((0..=0xFFFF).contains(&placed.last_x) && (0..=0xFFFF).contains(&placed.last_y));
        }
        // Whatever a damaged descriptor describes, its reports are read.
        for at in 0..WHEEL_MOUSE.len() {
            for value in 0..=u8::MAX {
                let mut descriptor = WHEEL_MOUSE;
                descriptor[at] = value;
                if let Some(mut mouse) = Layout::parse(&descriptor).map(Mouse::new) {
                    for byte in [0x00, 0x80, 0xFF] {
                        mouse.report(&[byte; 64]);
                    }
                }
            }
        }
    }

    #[test]
    fn a_wheel_turned_too_far_stays_a_turn() {
        let wheel = Field { offset: 24, bits: 16, minimum: -32768, maximum: 32767, relative: true };
        let mut mouse = Mouse::new(Layout { wheel: Some(wheel), ..Layout::BOOT });
        let data = mouse.report(&[0, 0, 0, 0x00, 0x80]).expect("the wheel");
        assert_eq!(data.button_data as i16, -273 * WHEEL_DELTA);
    }
}
