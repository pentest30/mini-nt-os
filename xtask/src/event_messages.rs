//! `MINOEVT.DLL`: the texts of the kernel's events ([`abi::event_log::EVENTS`]), where the
//! Event Viewer finds them (`Services\EventLog\System\Mino`, `EventMessageFile`
//! in tools/mkhive/mino.inf). A DLL with a single resource, a message table,
//! which `lld-link` links from a resource file written here: both formats are
//! in the published PE documentation (MESSAGE_RESOURCE_DATA, RESOURCEHEADER).

use std::fs;
use std::path::Path;
use std::process::Command;

use abi::event_log::{Event, EVENTS};

use crate::Result;

/// Its name on the disk.
pub const NAME: &str = "MINOEVT.DLL";

const RT_MESSAGETABLE: u16 = 11;
/// English (United States), the language of the texts.
const LANGUAGE: u16 = 0x0409;
/// MESSAGE_RESOURCE_ENTRY.Flags: the text is in UTF-16.
const MESSAGE_RESOURCE_UNICODE: u16 = 1;

/// Makes the DLL at `image`.
pub fn build(image: &Path) -> Result<()> {
    let resource = image.with_extension("res");
    fs::write(&resource, resource_file(&message_table(EVENTS))).map_err(|e| format!("{}: {e}", resource.display()))?;
    let mut link = Command::new("lld-link");
    link.args(["/nologo", "/dll", "/noentry", "/machine:x86", "/subsystem:windows,5.01"]);
    crate::native::run(link.arg(format!("/out:{}", image.display())).arg(resource))
}

/// MESSAGE_RESOURCE_DATA: a block for each event, then their texts, each with
/// the end of line that FormatMessage expects.
fn message_table(events: &[&Event]) -> Vec<u8> {
    let mut blocks = (events.len() as u32).to_le_bytes().to_vec();
    let mut entries = Vec::new();
    for event in events {
        let at = (4 + 12 * events.len() + entries.len()) as u32;
        for field in [event.id, event.id, at] {
            blocks.extend_from_slice(&field.to_le_bytes());
        }
        let mut text: Vec<u8> = event.text.encode_utf16().chain([0x0D, 0x0A, 0]).flat_map(u16::to_le_bytes).collect();
        text.resize(text.len().next_multiple_of(4), 0);
        entries.extend_from_slice(&(text.len() as u16 + 4).to_le_bytes());
        entries.extend_from_slice(&MESSAGE_RESOURCE_UNICODE.to_le_bytes());
        entries.extend_from_slice(&text);
    }
    blocks.extend_from_slice(&entries);
    blocks
}

/// A resource file (.res): an empty resource, which says that it is a file of
/// 32 bits, then the message table, number 1.
fn resource_file(table: &[u8]) -> Vec<u8> {
    let header = |size: usize, kind: u16, name: u16, language: u16| {
        let words = [0xFFFF, kind, 0xFFFF, name, 0, 0, 0, language, 0, 0, 0, 0];
        let sizes = [size as u32, 32].map(u32::to_le_bytes).concat();
        [sizes, words.map(u16::to_le_bytes).concat()].concat()
    };
    [header(0, 0, 0, 0), header(table.len(), RT_MESSAGETABLE, 1, LANGUAGE), table.to_vec()].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_is_found_by_its_number() {
        let events = [&Event { id: 0x6000_0001, text: "One: %1." }, &Event { id: 0xE000_0002, text: "Two" }];
        let table = message_table(&events);
        let word = |at: usize| u32::from_le_bytes(table[at..at + 4].try_into().unwrap());
        assert_eq!(word(0), 2);
        for (block, event) in table[4..28].chunks(12).zip(events) {
            let field = |at: usize| u32::from_le_bytes(block[at..at + 4].try_into().unwrap());
            assert_eq!((field(0), field(4)), (event.id, event.id));
            let entry = &table[field(8) as usize..];
            let length = usize::from(u16::from_le_bytes([entry[0], entry[1]]));
            assert_eq!((entry[2], entry[3], length % 4), (1, 0, 0));
            let units: Vec<u16> = entry[4..length]
                .chunks(2)
                .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
                .take_while(|&u| u != 0)
                .collect();
            assert_eq!(String::from_utf16(&units).unwrap(), format!("{}\r\n", event.text));
        }
        let file = resource_file(&table);
        assert_eq!(file.len(), 64 + table.len());
        assert_eq!(file[..8], [0, 0, 0, 0, 32, 0, 0, 0]);
        assert_eq!(u16::from(file[42]), RT_MESSAGETABLE);
    }
}
