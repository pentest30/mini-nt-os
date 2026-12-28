extern crate std;

use std::string::ToString;
use std::sync::atomic::Ordering;
use std::vec;

use super::*;
use crate::fake::{Fake, Fault, Kernel, BAR, PORT};
use crate::port::{CMD, IE, RUNNING, SSTS, TFD};
use crate::{bring_up, BOHC, FIRMWARE_BUSY, FIRMWARE_OWNS, GHC, SYSTEM_OWNS};

const PLACE: Function = Function { bus: 0, device: 0x1F, function: 2 };
const SECTORS: usize = 1000;

/// The registers are `Copy` for the driver; the test keeps the controller.
#[derive(Clone, Copy)]
struct Wires(&'static Fake);

impl Registers for Wires {
    fn read(&self, offset: usize) -> u32 {
        self.0.read(offset)
    }

    fn write(&self, offset: usize, value: u32) {
        self.0.write(offset, value);
    }
}

fn wires(fake: &Fake) -> Wires {
    Wires(std::boxed::Box::leak(std::boxed::Box::new(fake.clone())))
}

fn found(fake: &Fake) -> Result<Disk<Wires, Kernel>, Failure> {
    let mut found = bring_up(wires(fake), BAR, PLACE, fake.kernel()).unwrap();
    assert_eq!(found.len(), 1, "the port 0 is empty");
    let (number, disk) = found.pop().unwrap();
    assert_eq!(number, PORT);
    disk
}

fn disk() -> (Disk<Wires, Kernel>, Fake) {
    let fake = Fake::new(SECTORS);
    let disk = found(&fake).unwrap();
    assert_eq!(fake.commands(), [(IDENTIFY, 0, 0)]);
    (disk, fake)
}

#[test]
fn the_controller_is_taken_from_the_firmware() {
    let (disk, fake) = disk();
    assert_eq!(disk.to_string(), "AHCI 00:1f.2 port 1");
    assert_eq!((disk.model(), disk.sectors()), ("MINO TEST DISK", SECTORS as u64));
    assert_eq!(fake.get(BOHC) & (FIRMWARE_OWNS | SYSTEM_OWNS), SYSTEM_OWNS);
    assert_eq!(fake.get(GHC), 1 << 31, "AHCI, without interrupts");
    assert_eq!(fake.port(IE), 0);
    assert_eq!(fake.0.resets.load(Ordering::Relaxed), 0, "a disk that is ready is not reset");
}

#[test]
fn a_firmware_at_work_has_two_seconds() {
    let fake = Fake::new(SECTORS);
    fake.set(BOHC, FIRMWARE_OWNS | FIRMWARE_BUSY);
    found(&fake).unwrap();
    assert!((2_000..2_200).contains(&fake.clock()), "{} ms", fake.clock());
}

#[test]
fn what_is_written_is_read_back() {
    let (disk, fake) = disk();
    let mut out = vec![0; 256 * 512];
    disk.read(700, &mut out).unwrap();
    assert!(out.chunks(512).zip(700..).all(|(sector, lba)| sector.iter().all(|&byte| byte == lba as u8)));
    let data: std::vec::Vec<u8> = (0..1024).map(|i| (i * 7) as u8).collect();
    disk.write(998, &data).unwrap();
    disk.flush().unwrap();
    disk.read(998, &mut out[..1024]).unwrap();
    assert_eq!(out[..1024], data);
    let expected = [(READ_DMA_EXT, 700, 256), (WRITE_DMA_EXT, 998, 2), (FLUSH_CACHE_EXT, 0, 0), (READ_DMA_EXT, 998, 2)];
    assert_eq!(fake.commands(), expected);
}

#[test]
fn a_request_outside_the_disk_never_reaches_it() {
    let (disk, fake) = disk();
    for (lba, bytes) in [(1000, 512), (999, 1024), (u64::MAX, 512), (0, 0), (0, 100), (0, 257 * 512)] {
        assert!(disk.read(lba, &mut vec![0; bytes]).is_err());
        assert!(disk.write(lba, &vec![0; bytes]).is_err());
    }
    assert_eq!(fake.commands(), []);
}

#[test]
fn a_disk_that_refuses_takes_the_next_command() {
    let (disk, fake) = disk();
    for stays_busy in [false, true] {
        fake.fail(&[Fault::Refuses(stays_busy)]);
        let refused = disk.read(5, &mut [0; 512]).unwrap_err();
        assert_eq!((refused.what, refused.status & 0xFF7F), ("it refused", 0x4051));
        assert_eq!(fake.0.resets.load(Ordering::Relaxed), u64::from(stays_busy));
        let mut out = [0; 512];
        disk.read(5, &mut out).unwrap();
        assert_eq!(out, [5; 512]);
    }
    assert_eq!(fake.commands().len(), 4, "a refusal is not tried again");
}

#[test]
fn a_command_whose_link_failed_is_given_once_more() {
    let (disk, fake) = disk();
    for fault in [Fault::LinkFails, Fault::PassesHalf] {
        fake.fail(&[fault]);
        disk.write(5, &[9; 512]).unwrap();
        assert_eq!(fake.commands(), [(WRITE_DMA_EXT, 5, 1); 2]);
        fake.fail(&[fault, fault]);
        assert!(disk.write(5, &[9; 512]).is_err());
        assert_eq!(fake.commands().len(), 2);
    }
    disk.read(5, &mut [0; 512]).unwrap();
}

#[test]
fn a_disk_that_stops_answering_is_left_alone() {
    for (fault, what) in [(Fault::Silent, "it stopped answering"), (Fault::Unplugged, "it was unplugged")] {
        let (disk, fake) = disk();
        fake.fail(&[fault]);
        assert_eq!(disk.write(5, &[9; 512]).unwrap_err().what, what);
        assert_eq!(fake.port(CMD) & RUNNING, 0, "its commands are stopped");
        let before = fake.clock();
        assert_eq!(disk.read(5, &mut [0; 512]).unwrap_err().what, what);
        assert_eq!(disk.flush().unwrap_err().what, what);
        assert_eq!(fake.clock(), before, "without waiting again");
        assert_eq!(fake.commands().len(), 1);
    }
}

/// A port that does not stop may still do the command that it has, at any time: the
/// sectors of that command get its data, not those of a later write.
#[test]
fn a_late_command_never_takes_the_data_of_another() {
    let (disk, fake) = disk();
    fake.fail(&[Fault::Late]);
    assert_eq!(disk.write(5, &[9; 512]).unwrap_err().what, "it stopped answering");
    assert_eq!(fake.port(CMD) & RUNNING, RUNNING, "it did not stop");
    assert_eq!(disk.write(700, &[0xEE; 1024]).unwrap_err().what, "it stopped answering");
    fake.finish();
    let sectors = fake.0.sectors.lock().unwrap();
    let holds = |lba: usize, byte: u8| sectors[lba * 512..][..512].iter().all(|&at| at == byte);
    assert!(holds(5, 9), "the data of the refused write went to the sector 5");
    assert!(holds(700, 700u32 as u8), "the refused write");
}

#[test]
fn a_port_that_does_not_stop_is_reset() {
    let fake = Fake::new(SECTORS);
    *fake.0.stuck.lock().unwrap() = RUNNING;
    found(&fake).unwrap();
    assert_eq!(fake.0.resets.load(Ordering::Relaxed), 1);
}

#[test]
fn a_disk_that_spins_up_is_awaited() {
    let fake = Fake::new(SECTORS);
    fake.set_port(TFD, 0x80);
    fake.set_port(SIG, u32::MAX);
    found(&fake).unwrap();
    assert_eq!(fake.0.resets.load(Ordering::Relaxed), 1);
}

#[test]
fn what_is_not_a_disk_is_left_alone() {
    let fake = Fake::new(SECTORS);
    fake.set_port(SIG, 0xEB14_0101);
    assert_eq!(found(&fake).err(), Some("a CD drive".into()));
    fake.set_port(SIG, 0x9669_0101);
    assert_eq!(found(&fake).err(), Some(Failure { what: "not a disk", status: 0x9669_0101 }));
    assert_eq!(fake.commands(), [], "no command for it");
    let refusing = Fake::new(SECTORS);
    refusing.fail(&[Fault::Refuses(false)]);
    assert_eq!(found(&refusing).err().map(|failure| failure.what), Some("it refused"));
}

#[test]
fn a_controller_without_registers_is_refused() {
    let fake = Fake::new(SECTORS);
    fake.set(0, u32::MAX);
    assert!(bring_up(wires(&fake), BAR, PLACE, fake.kernel()).is_err());
    // Ports past the end of the registers are not looked at.
    let fake = Fake::new(SECTORS);
    assert!(bring_up(wires(&fake), 0x180, PLACE, fake.kernel()).unwrap().is_empty());
    fake.set_port(SSTS, 0);
    assert!(bring_up(wires(&fake), BAR, PLACE, fake.kernel()).unwrap().is_empty());
}
