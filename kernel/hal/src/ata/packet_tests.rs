//! The CD driver on a modelled drive, the slave of the modelled channel
//! ([`super::model`]), whose master is the disk: the registers of ATA/ATAPI-6
//! (8.23, 9.8), checked at each step.

extern crate std;

use std::vec;
use std::vec::Vec;

use super::model::{self, blank, written, Fault, Model};
use super::*;
use crate::optical::{Meaning, OpticalDrive, Refusal, Sense, SECTOR_BYTES};

/// The reads of its status during which the drive stays busy after a command.
const BUSY_READS: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trouble {
    None,
    /// It answers that many bytes more, or less.
    Surplus(usize),
    Short(usize),
    /// It never ends a READ, until DEVICE RESET.
    Hangs,
    /// The same, until the whole channel is reset.
    Dead,
}

enum Phase {
    Idle,
    /// It takes the packet.
    Packet,
    /// It gives `data`, by pieces of `piece` bytes at most.
    Data {
        data: Vec<u8>,
        at: usize,
        piece: usize,
    },
}

pub struct PacketModel {
    pub disc: Vec<u8>,
    pub trouble: Trouble,
    /// Refused once, with this reason.
    pub refuse: Option<Sense>,
    /// The bytes of its pieces, under what the driver accepts.
    pub piece: usize,
    pub packets: Vec<[u8; 12]>,
    pub device_resets: usize,
    phase: Phase,
    busy: u32,
    stuck: bool,
    sense: Option<Sense>,
    status: u8,
    reason: u8,
    /// The byte count registers: the most of the driver, then those of a piece.
    bytes: [u8; 2],
}

impl PacketModel {
    fn new() -> Self {
        Self {
            disc: (0..100 * SECTOR_BYTES).map(|i| (i * 13 + i / 509) as u8).collect(),
            trouble: Trouble::None,
            refuse: None,
            piece: SECTOR_BYTES,
            packets: Vec::new(),
            device_resets: 0,
            phase: Phase::Idle,
            busy: 0,
            stuck: false,
            sense: None,
            status: 0x50,
            reason: 0,
            bytes: [0; 2],
        }
    }

    pub fn reset(&mut self) {
        (self.phase, self.stuck, self.busy, self.status) = (Phase::Idle, false, BUSY_READS, 0);
    }

    fn state(&mut self) -> u8 {
        if self.stuck {
            return 0x80;
        }
        if self.busy > 0 {
            self.busy -= 1;
            return 0x80;
        }
        self.status
    }

    pub fn inb(&mut self, port: u16) -> u8 {
        match port {
            0x172 => self.reason,
            0x174 | 0x175 => self.bytes[usize::from(port - 0x174)],
            0x177 | 0x376 => self.state(),
            _ => 0,
        }
    }

    pub fn outb(&mut self, port: u16, value: u8) {
        let taken = self.stuck || self.busy > 0 || self.status & 0x08 != 0;
        match port {
            0x177 if value == 0x08 => {
                self.device_resets += 1;
                if self.trouble != Trouble::Dead {
                    self.reset();
                }
            }
            _ if taken => {}
            0x171 => assert_eq!(value, 0, "PIO, not overlapped"),
            0x174 | 0x175 => self.bytes[usize::from(port - 0x174)] = value,
            0x177 => match value {
                0xA1 => {
                    let mut data = vec![0; 512];
                    data[..2].copy_from_slice(&0x8580u16.to_le_bytes());
                    self.give(data, 512);
                }
                0xA0 => (self.phase, self.status, self.reason, self.busy) = (Phase::Packet, 0x58, 1, BUSY_READS),
                _ => self.status = 0x51,
            },
            _ => {}
        }
    }

    fn give(&mut self, data: Vec<u8>, piece: usize) {
        self.busy = BUSY_READS;
        self.phase = Phase::Data { data, at: 0, piece };
        self.offer();
    }

    /// The next piece, or the end of the command.
    fn offer(&mut self) {
        let Phase::Data { data, at, piece } = &self.phase else { unreachable!("no data") };
        let left = (data.len() - at).min(*piece);
        self.bytes = (left as u16).to_le_bytes();
        (self.status, self.reason) = if left > 0 { (0x58, 2) } else { (0x50, 3) };
    }

    pub fn insw(&mut self, words: &mut [u8]) {
        assert_eq!((self.busy, self.status), (0, 0x58), "the data register read without DRQ");
        let Phase::Data { data, at, piece } = &mut self.phase else { panic!("no data offered") };
        let within = *at % *piece;
        let left = (data.len() - *at).min(*piece - within).next_multiple_of(2);
        assert!(words.len() <= left, "{} bytes read of a piece with {left} left", words.len());
        for word in words.iter_mut() {
            *word = data.get(*at).copied().unwrap_or(0);
            *at += 1;
        }
        *at = (*at).min(data.len());
        if words.len() == left {
            self.busy = BUSY_READS;
            self.offer();
        }
    }

    pub fn outsw(&mut self, words: &[u8]) {
        assert!(matches!(self.phase, Phase::Packet), "a packet that nobody asked for");
        let packet: [u8; 12] = words.try_into().expect("a packet of 12 bytes");
        self.packets.push(packet);
        let sense = self.sense.take();
        let most = usize::from(u16::from_le_bytes(self.bytes)).min(self.piece);
        assert!(most > 0 && most.is_multiple_of(2), "a byte count limit of {most}");
        if packet[0] == 0x03 {
            let sense = sense.unwrap_or(Sense { key: 0, code: 0, qualifier: 0 });
            let mut data = vec![0; usize::from(packet[4])];
            (data[0], data[2], data[12], data[13]) = (0x70, sense.key, sense.code, sense.qualifier);
            return self.give(data, most);
        }
        if let Some(sense) = self.refuse.take() {
            self.sense = Some(sense);
            (self.phase, self.status, self.reason, self.busy) = (Phase::Idle, 0x51, 3, BUSY_READS);
            return;
        }
        let mut data = match packet[0] {
            0x00 => Vec::new(),
            0x25 => {
                let last = (self.disc.len() / SECTOR_BYTES) as u32 - 1;
                [last.to_be_bytes(), 2048u32.to_be_bytes()].concat()
            }
            0x28 => {
                if matches!(self.trouble, Trouble::Hangs | Trouble::Dead) {
                    self.stuck = true;
                    return;
                }
                let sector = u32::from_be_bytes(packet[2..6].try_into().unwrap()) as usize;
                let count = usize::from(u16::from_be_bytes(packet[7..9].try_into().unwrap()));
                self.disc[sector * SECTOR_BYTES..(sector + count) * SECTOR_BYTES].to_vec()
            }
            other => panic!("the command {other:#x}, which Mino never sends"),
        };
        match self.trouble {
            Trouble::Surplus(more) => data.resize(data.len() + more, 0xEE),
            Trouble::Short(less) => data.truncate(data.len().saturating_sub(less)),
            _ => {}
        }
        self.give(data, most);
    }
}

/// Runs `test` with the disk of the channel and the CD drive beside it.
fn run(change: impl FnOnce(&mut PacketModel), test: impl FnOnce(AtaDrive, PacketDrive)) -> PacketModel {
    let mut packet = PacketModel::new();
    change(&mut packet);
    let mut model = Model::new();
    model.packet = Some(packet);
    // Slow ports: a wait of ten seconds is a hundred thousand reads.
    model.access_ns = 100_000;
    let model = model.run(|disk| {
        assert_eq!(PacketDrive::probe(disk), None, "a hard disk is no CD drive");
        disk.identify().expect("the disk");
        let drive = PacketDrive::probe(AtaDrive::new(SECONDARY, true)).expect("the CD drive");
        test(disk, drive);
        // Whatever the CD drive did, the disk of the same channel still works.
        let mut read = blank(20);
        assert_eq!(disk.read_sectors(5, &mut read), Ok(()));
        assert!(model::with(|model| model.sectors(5, 20) == &read[..]));
        assert_eq!(disk.write_sectors(30, &written(30, 2)), Ok(()));
    });
    assert_eq!(model.sectors(30, 2), written(30, 2));
    model.packet.expect("the CD drive")
}

fn sectors(model: &PacketModel, sector: usize, count: usize) -> &[u8] {
    &model.disc[sector * SECTOR_BYTES..][..count * SECTOR_BYTES]
}

#[test]
fn a_disc_is_read_by_the_pieces_that_the_drive_chooses() {
    for piece in [2, 512, 2048, 6000, 65_534] {
        let mut read = vec![0; 32 * SECTOR_BYTES];
        let model = run(
            |model| model.piece = piece,
            |_, drive| {
                assert_eq!(drive.ready(), Ok(()));
                assert_eq!(drive.sectors(), Ok(100));
                assert_eq!(drive.read(40, &mut read), Ok(()));
            },
        );
        assert_eq!(read, sectors(&model, 40, 32), "{piece}");
        assert_eq!(model.device_resets, 0);
    }
}

#[test]
fn a_refusal_comes_with_its_reason_and_does_not_last() {
    let gone = Sense { key: 2, code: 0x3A, qualifier: 1 };
    let model = run(
        |model| model.refuse = Some(gone),
        |_, drive| {
            assert_eq!(drive.read(0, &mut [0; 2048]), Err(Refusal::Sense(gone)));
            assert_eq!(gone.meaning(), Meaning::NoDisc);
            assert_eq!(drive.read(0, &mut [0; 2048]), Ok(()));
        },
    );
    let sent: Vec<u8> = model.packets.iter().map(|packet| packet[0]).collect();
    assert_eq!(sent, [0x28, 0x03, 0x28], "the reason is asked for before anything else");
}

#[test]
fn an_answer_too_long_is_cut_and_one_too_short_is_refused() {
    let mut read = vec![0; 3 * SECTOR_BYTES];
    let model = run(
        |model| model.trouble = Trouble::Surplus(5001),
        |_, drive| {
            assert_eq!(drive.read(7, &mut read), Ok(()));
            assert_eq!(drive.sectors(), Ok(100));
        },
    );
    assert_eq!(read, sectors(&model, 7, 3));
    run(
        |model| model.trouble = Trouble::Surplus(1 << 20),
        |_, drive| {
            assert!(matches!(drive.read(7, &mut [0; 2048]), Err(Refusal::Failed(_))), "an endless answer");
        },
    );
    run(
        |model| model.trouble = Trouble::Short(1),
        |_, drive| {
            assert!(matches!(drive.read(7, &mut [0; 2048]), Err(Refusal::Failed(_))));
            assert!(matches!(drive.sectors(), Err(Refusal::Failed(_))));
        },
    );
}

#[test]
fn a_drive_that_hangs_is_reset_alone_and_a_dead_one_with_its_channel() {
    let model = run(
        |model| model.trouble = Trouble::Hangs,
        |_, drive| {
            assert!(matches!(drive.read(7, &mut [0; 2048]), Err(Refusal::Failed(_))));
            assert_eq!(model::with(|model| model.resets), 0, "the disk beside it is left alone");
            assert_eq!(drive.ready(), Ok(()));
        },
    );
    assert_eq!(model.device_resets, 1);
    run(
        |model| model.trouble = Trouble::Dead,
        |_, drive| {
            assert!(matches!(drive.read(7, &mut [0; 2048]), Err(Refusal::Failed(_))));
            assert_eq!(model::with(|model| model.resets), 1);
            assert_eq!(drive.ready(), Err(Refusal::Sense(Sense::RESET)));
            assert_eq!(drive.ready(), Ok(()));
        },
    );
}

/// Le disque dur du canal échoue, et son pilote réinitialise les deux : ce que le
/// lecteur avait à dire de son disque est perdu.
#[test]
fn a_reset_for_the_disk_beside_it_makes_the_disc_doubtful() {
    let mut model = Model::failing_dma(Fault::Memory);
    model.packet = Some(PacketModel::new());
    let model = model.run(|disk| {
        disk.identify().expect("the disk");
        let drive = PacketDrive::probe(AtaDrive::new(SECONDARY, true)).expect("the CD drive");
        assert_eq!(drive.ready(), Ok(()));
        assert_eq!(disk.read_sectors(5, &mut blank(20)), Ok(()));
        assert_eq!(model::with(|model| model.resets), 1);
        let mut read = vec![0; SECTOR_BYTES];
        assert_eq!(drive.read(7, &mut read), Err(Refusal::Sense(Sense::RESET)));
        assert_eq!(Sense::RESET.meaning(), Meaning::MayHaveChanged);
        assert_eq!(read, vec![0; SECTOR_BYTES], "nothing of a disc that may be another one");
        assert_eq!(drive.read(7, &mut read), Ok(()));
        assert!(model::with(|model| sectors(model.packet.as_ref().unwrap(), 7, 1) == read));
    });
    assert_eq!(model.resets, 1);
}

/// Un PC sans contrôleur IDE a les mêmes ports, que rien ne tient ; un canal
/// peut aussi n'avoir qu'un disque dur, qui travaille.
#[test]
fn looking_for_a_drive_that_is_not_there_is_quick_and_resets_nothing() {
    for empty in [Some(0xFF), Some(0x7F), Some(0), None] {
        let mut model = Model::new();
        model.empty = empty;
        let model = model.run(|_| {
            for slave in [false, true] {
                assert_eq!(PacketDrive::probe(AtaDrive::new(SECONDARY, slave)), None, "{empty:x?}");
            }
        });
        assert_eq!(model.resets, 0, "{empty:x?}");
        assert!(model.commands.iter().all(|&(command, ..)| command == 0xA1), "{:x?}", model.commands);
        assert!(model.accesses < 100, "{empty:x?}: {} accesses", model.accesses);
    }
}
