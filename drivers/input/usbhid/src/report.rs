//! The report descriptor of a mouse (HID 6.2.2): a list of items that describes,
//! field by field, the reports it sends. Mino looks for the first collection
//! that is a mouse, and in it for the buttons, the two axes and the wheel.
//!
//! The descriptor comes from the device, and is not trusted: whatever it holds,
//! the parser ends, and a field it finds is read only inside the report.

use alloc::vec::Vec;

/// The types of items, and their tags with the type (HID 6.2.2.4 to 6.2.2.8).
const INPUT: u8 = 0x80;
const COLLECTION: u8 = 0xA0;
const END_COLLECTION: u8 = 0xC0;
const USAGE_PAGE: u8 = 0x04;
const LOGICAL_MINIMUM: u8 = 0x14;
const LOGICAL_MAXIMUM: u8 = 0x24;
const REPORT_SIZE: u8 = 0x74;
const REPORT_ID: u8 = 0x84;
const REPORT_COUNT: u8 = 0x94;
const PUSH: u8 = 0xA4;
const POP: u8 = 0xB4;
const USAGE: u8 = 0x08;
const USAGE_MINIMUM: u8 = 0x18;
const USAGE_MAXIMUM: u8 = 0x28;
/// An item with a length of its own, which nothing uses.
const LONG_ITEM: u8 = 0xFE;

/// The bits of an input: constant (it fills the report), a value per usage, a
/// value relative to the last one.
const CONSTANT: u32 = 1 << 0;
const VARIABLE: u32 = 1 << 1;
const RELATIVE: u32 = 1 << 2;
/// The kind of a collection: all that serves one application.
const APPLICATION: u32 = 1;

/// The usages, their page in the high half (HID Usage Tables).
const POINTER: u32 = 0x0001_0001;
const MOUSE: u32 = 0x0001_0002;
const X: u32 = 0x0001_0030;
const Y: u32 = 0x0001_0031;
const WHEEL: u32 = 0x0001_0038;
const FIRST_BUTTON: u32 = 0x0009_0001;

/// How much is kept of a descriptor: the usages of an input, the states pushed,
/// the reports, and the bits of a report.
const MOST_USAGES: usize = 64;
const MOST_PUSHED: usize = 8;
const MOST_REPORTS: usize = 32;
const MOST_BITS: u32 = 8 * 1024;

/// How many buttons win32k knows: left, right, middle.
pub const BUTTONS: usize = 3;

/// A value in a report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field {
    /// Its first bit, after the report's identifier if there is one.
    pub offset: u32,
    pub bits: u32,
    pub minimum: i32,
    pub maximum: i32,
    /// It says a change, not a place.
    pub relative: bool,
}

impl Field {
    /// Its value in `report`, without the identifier; `None` if the report ends
    /// before.
    ///
    /// # IRQL
    /// Any.
    pub fn value(&self, report: &[u8]) -> Option<i32> {
        let mut value = 0u32;
        for bit in 0..self.bits.min(32) {
            let at = self.offset + bit;
            let byte = report.get(at as usize / 8)?;
            value |= u32::from(byte >> (at % 8) & 1) << bit;
        }
        let unused = 32 - self.bits.clamp(1, 32);
        Some(if self.minimum < 0 { (value << unused) as i32 >> unused } else { value as i32 })
    }
}

/// Where a mouse puts its buttons and its axes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The identifier of the report, its first byte; `None` if the interface has
    /// only one report, which has none.
    pub id: Option<u8>,
    /// How long the longest report of the interface is, whichever it is, its
    /// identifier included.
    pub longest: usize,
    pub buttons: [Option<Field>; BUTTONS],
    pub x: Field,
    pub y: Field,
    pub wheel: Option<Field>,
}

impl Layout {
    /// The report of the boot protocol (HID, appendix B.2): three buttons, then
    /// the two axes, a byte each.
    pub const BOOT: Self = {
        const fn button(offset: u32) -> Option<Field> {
            Some(Field { offset, bits: 1, minimum: 0, maximum: 1, relative: false })
        }
        const fn axis(offset: u32) -> Field {
            Field { offset, bits: 8, minimum: -127, maximum: 127, relative: true }
        }
        Self { id: None, longest: 3, buttons: [button(0), button(1), button(2)], x: axis(8), y: axis(16), wheel: None }
    };

    /// The mouse that `descriptor` describes; `None` if it describes none.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL (allocates).
    pub fn parse(descriptor: &[u8]) -> Option<Self> {
        let mut parser = Parser::default();
        for (tag, value, bytes) in Items(descriptor) {
            if parser.item(tag, value, bytes).is_none() {
                // It makes no sense from here on; a mouse found before holds.
                break;
            }
        }
        // A collection whose end is missing is one all the same.
        let mouse = parser.found.or_else(|| parser.mouse.finish())?;
        let longest = parser.reports.iter().map(|&(id, bits)| bits.div_ceil(8) as usize + usize::from(id.is_some()));
        Some(Self { longest: longest.max().unwrap_or(0), ..mouse })
    }
}

/// The items one after the other: the tag with the type, the value, and how many
/// bytes it has.
struct Items<'a>(&'a [u8]);

impl Iterator for Items<'_> {
    type Item = (u8, u32, u32);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let (&prefix, rest) = self.0.split_first()?;
            if prefix == LONG_ITEM {
                let &[length, _tag, ..] = rest else { return None };
                self.0 = rest.get(2 + usize::from(length)..)?;
                continue;
            }
            let length = [0, 1, 2, 4][usize::from(prefix & 0b11)];
            let (data, rest) = rest.split_at_checked(length)?;
            self.0 = rest;
            let value = data.iter().rev().fold(0, |value, &byte| value << 8 | u32::from(byte));
            return Some((prefix & !0b11, value, length as u32));
        }
    }
}

/// What the global items set, until they change it.
#[derive(Clone, Copy, Debug, Default)]
struct Global {
    page: u32,
    minimum: i32,
    /// As it is written, and as a signed value: which one holds depends on the
    /// minimum.
    maximum: (u32, i32),
    bits: u32,
    count: u32,
    id: Option<u8>,
}

#[derive(Debug, Default)]
struct Parser {
    global: Global,
    pushed: Vec<Global>,
    /// The usages of the next main item, by ranges, and the first of a range
    /// whose last is to come.
    usages: Vec<(u32, u32)>,
    first: Option<u32>,
    /// How deep the collections are, and where the mouse's began.
    depth: usize,
    inside: Option<usize>,
    /// The bits already described of each report.
    reports: Vec<(Option<u8>, u32)>,
    mouse: Found,
    /// The first collection that was a mouse.
    found: Option<Layout>,
}

/// The fields of the mouse, with the report of each.
#[derive(Debug, Default)]
struct Found {
    buttons: [Option<(Option<u8>, Field)>; BUTTONS],
    x: Option<(Option<u8>, Field)>,
    y: Option<(Option<u8>, Field)>,
    wheel: Option<(Option<u8>, Field)>,
}

impl Found {
    /// The mouse, if it has two axes in the same report.
    fn finish(&self) -> Option<Layout> {
        let (id, x) = self.x?;
        let same = |field: Option<(Option<u8>, Field)>| field.filter(|&(other, _)| other == id).map(|(_, field)| field);
        Some(Layout { id, longest: 0, buttons: self.buttons.map(same), x, y: same(self.y)?, wheel: same(self.wheel) })
    }
}

impl Parser {
    /// Takes an item. `None`: the descriptor makes no sense.
    fn item(&mut self, tag: u8, value: u32, bytes: u32) -> Option<()> {
        let signed = if bytes == 0 { 0 } else { (value << (32 - 8 * bytes)) as i32 >> (32 - 8 * bytes) };
        match tag {
            USAGE_PAGE => self.global.page = value << 16,
            LOGICAL_MINIMUM => self.global.minimum = signed,
            LOGICAL_MAXIMUM => self.global.maximum = (value, signed),
            REPORT_SIZE => self.global.bits = value,
            REPORT_COUNT => self.global.count = value,
            REPORT_ID => self.global.id = Some(u8::try_from(value).ok()?),
            PUSH if self.pushed.len() < MOST_PUSHED => self.pushed.push(self.global),
            PUSH => return None,
            POP => self.global = self.pushed.pop()?,
            USAGE | USAGE_MINIMUM | USAGE_MAXIMUM => {
                // A usage of four bytes brings its page.
                let usage = if bytes == 4 { value } else { self.global.page | value };
                match tag {
                    USAGE_MINIMUM => self.first = Some(usage),
                    _ if self.usages.len() == MOST_USAGES => return None,
                    USAGE => self.usages.push((usage, usage)),
                    _ => self.usages.push((self.first.take()?, usage)),
                }
            }
            INPUT => {
                self.input(value)?;
                self.forget_the_locals();
            }
            COLLECTION => {
                let usage = self.usage(0);
                if self.inside.is_none() && value == APPLICATION && matches!(usage, Some(MOUSE | POINTER)) {
                    self.inside = Some(self.depth);
                }
                self.depth += 1;
                self.forget_the_locals();
            }
            END_COLLECTION => {
                self.depth = self.depth.checked_sub(1)?;
                self.forget_the_locals();
                if self.inside == Some(self.depth) {
                    self.inside = None;
                    // If it was no mouse after all, another collection may be one.
                    let mouse = core::mem::take(&mut self.mouse);
                    self.found = self.found.take().or_else(|| mouse.finish());
                }
            }
            // Outputs and features are other reports; the rest is of no use here.
            _ if tag & 0x0C == 0 => self.forget_the_locals(),
            _ => {}
        }
        Some(())
    }

    /// The local items hold for one main item.
    fn forget_the_locals(&mut self) {
        self.usages.clear();
        self.first = None;
    }

    /// The usage of the value `index` of the next main item: the last one holds
    /// for the values that are left.
    fn usage(&self, index: u32) -> Option<u32> {
        let mut left = index;
        for &(first, last) in &self.usages {
            let count = last.checked_sub(first)?.saturating_add(1);
            if left < count {
                return Some(first + left);
            }
            left -= count;
        }
        self.usages.last().map(|&(_, last)| last)
    }

    /// An input: `count` values in the report, noted if the mouse has them.
    fn input(&mut self, flags: u32) -> Option<()> {
        let Global { minimum, maximum, bits, count, id, .. } = self.global;
        let start = match self.reports.iter().position(|&(report, _)| report == id) {
            Some(at) => at,
            None if self.reports.len() < MOST_REPORTS => {
                self.reports.push((id, 0));
                self.reports.len() - 1
            }
            None => return None,
        };
        let offset = self.reports[start].1;
        let end = bits.checked_mul(count).and_then(|all| all.checked_add(offset)).filter(|&end| end <= MOST_BITS)?;
        self.reports[start].1 = end;
        if self.inside.is_none() || flags & CONSTANT != 0 || flags & VARIABLE == 0 || !(1..=32).contains(&bits) {
            return Some(());
        }
        let maximum = if minimum < 0 { maximum.1 } else { i32::try_from(maximum.0).unwrap_or(i32::MAX) };
        for index in 0..count {
            let Some(usage) = self.usage(index) else { break };
            let place = match usage {
                X => &mut self.mouse.x,
                Y => &mut self.mouse.y,
                WHEEL => &mut self.mouse.wheel,
                _ => match usage.checked_sub(FIRST_BUTTON).and_then(|n| self.mouse.buttons.get_mut(n as usize)) {
                    Some(button) => button,
                    None => continue,
                },
            };
            let field =
                Field { offset: offset + index * bits, bits, minimum, maximum, relative: flags & RELATIVE != 0 };
            // The first one counts: a usage repeated for the values left is not
            // another axis.
            place.get_or_insert((id, field));
        }
        Some(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A mouse with a wheel, as QEMU's: five buttons, then X, Y and the wheel.
    pub(crate) const WHEEL_MOUSE: [u8; 52] = [
        0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00, // mouse, pointer
        0x05, 0x09, 0x19, 0x01, 0x29, 0x05, 0x15, 0x00, 0x25, 0x01, // buttons 1 to 5
        0x95, 0x05, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x03, 0x81, 0x01, // and 3 bits of nothing
        0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7F, // X, Y, wheel
        0x75, 0x08, 0x95, 0x03, 0x81, 0x06, 0xC0, 0xC0,
    ];

    /// A tablet: positions of 16 bits, 0 to 32 767, then the wheel.
    pub(crate) const TABLET: [u8; 69] = [
        0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00,
        0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30,
        0x09, 0x31, 0x15, 0x00, 0x26, 0xFF, 0x7F, 0x75, 0x10, 0x95, 0x02, 0x81, 0x02, 0x05, 0x01, 0x09, 0x38, 0x15,
        0x81, 0x25, 0x7F, 0x35, 0x00, 0x45, 0x00, 0x75, 0x08, 0x95, 0x01, 0x81, 0x06, 0xC0, 0xC0,
    ];

    #[test]
    fn a_mouse_with_a_wheel_is_found() {
        let layout = Layout::parse(&WHEEL_MOUSE).expect("a mouse");
        assert_eq!((layout.id, layout.longest), (None, 4));
        assert_eq!(layout.buttons.map(|button| button.map(|field| field.offset)), [Some(0), Some(1), Some(2)]);
        let axis = |offset| Field { offset, bits: 8, minimum: -127, maximum: 127, relative: true };
        assert_eq!((layout.x, layout.y, layout.wheel), (axis(8), axis(16), Some(axis(24))));
        assert_eq!(layout.wheel.and_then(|wheel| wheel.value(&[0, 0, 0, 0xFF])), Some(-1));
        assert_eq!(layout.wheel.and_then(|wheel| wheel.value(&[0, 0, 0])), None, "the report ends before");
    }

    #[test]
    fn a_tablet_gives_places() {
        let layout = Layout::parse(&TABLET).expect("a tablet");
        assert_eq!(layout.longest, 6);
        assert_eq!(layout.y, Field { offset: 24, bits: 16, minimum: 0, maximum: 0x7FFF, relative: false });
        assert_eq!(layout.y.value(&[0, 0, 0, 0xFF, 0x7F, 0]), Some(0x7FFF));
    }

    #[test]
    fn a_wireless_receiver_has_other_reports_before_the_mouse() {
        // Report 1, of a consumer control; then report 2, 12-bit axes.
        let receiver = [
            &[0x05, 0x0C, 0x09, 0x01, 0xA1, 0x01, 0x85, 0x01, 0x19, 0x00, 0x2A, 0x3C, 0x02][..],
            &[0x15, 0x00, 0x26, 0x3C, 0x02, 0x95, 0x01, 0x75, 0x10, 0x81, 0x00, 0xC0],
            &[0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x85, 0x02, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09, 0x19, 0x01],
            &[0x29, 0x10, 0x15, 0x00, 0x25, 0x01, 0x95, 0x10, 0x75, 0x01, 0x81, 0x02, 0x05, 0x01, 0x16, 0x01],
            &[0xF8, 0x26, 0xFF, 0x07, 0x75, 0x0C, 0x95, 0x02, 0x09, 0x30, 0x09, 0x31, 0x81, 0x06, 0x15, 0x81],
            &[0x25, 0x7F, 0x75, 0x08, 0x95, 0x01, 0x09, 0x38, 0x81, 0x06, 0xC0, 0xC0],
        ]
        .concat();
        let layout = Layout::parse(&receiver).expect("a mouse");
        // Two bytes of buttons, three of axes, one of wheel, and the identifier.
        assert_eq!((layout.id, layout.longest), (Some(2), 7));
        // A longer report after the mouse's, then something that makes no sense.
        let more = [&receiver[..], &[0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 3, 0x75, 8, 0x95, 20, 0x81, 2, 0xB4]];
        assert_eq!(Layout::parse(&more.concat()), Some(Layout { longest: 21, ..layout.clone() }));
        assert_eq!((layout.x.offset, layout.x.bits, layout.y.offset), (16, 12, 28));
        // X = -2, Y = 3: 0xFFE then 0x003, twelve bits each.
        let report = [0, 0, 0xFE, 0x3F, 0x00, 1];
        assert_eq!((layout.x.value(&report), layout.y.value(&report)), (Some(-2), Some(3)));
        assert_eq!(layout.wheel.and_then(|wheel| wheel.value(&report)), Some(1));
    }

    #[test]
    fn a_keyboard_is_no_mouse() {
        let keyboard = [
            0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x75, 0x01, 0x95, 0x08, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00,
            0x25, 0x01, 0x81, 0x02, 0xC0,
        ];
        assert_eq!(Layout::parse(&keyboard), None);
        assert_eq!(Layout::parse(&[]), None);
    }

    #[test]
    fn a_descriptor_that_lies_ends_without_a_panic() {
        for descriptor in [&WHEEL_MOUSE[..], &TABLET[..]] {
            for at in 0..descriptor.len() {
                let _ = Layout::parse(&descriptor[..at]);
                for value in 0..=u8::MAX {
                    let mut bytes = descriptor.to_vec();
                    bytes[at] = value;
                    if let Some(layout) = Layout::parse(&bytes) {
                        // Whatever was found reads inside the report, or not at all.
                        for length in [0, 1, 4, 64] {
                            let report = std::vec![0xFF; length];
                            let _ = (layout.x.value(&report), layout.y.value(&report));
                        }
                    }
                }
            }
        }
        // Counts and sizes that overflow; states pushed for ever; a pop of none.
        assert_eq!(Layout::parse(&[0x77, 255, 255, 255, 255, 0x97, 255, 255, 255, 255, 0x81, 2]), None);
        assert_eq!(Layout::parse(&[0xA4; 100]), None);
        assert_eq!(Layout::parse(&[0xB4]), None);
        // A range of every usage, the last before the first, a long item.
        assert_eq!(Layout::parse(&[0x1B, 0, 0, 0, 0, 0x2B, 255, 255, 255, 255, 0xA1, 1]), None);
        assert_eq!(Layout::parse(&[0x19, 9, 0x29, 1, 0xA1, 1]), None);
        assert_eq!(Layout::parse(&[LONG_ITEM, 200, 1, 2]), None);
    }
}
