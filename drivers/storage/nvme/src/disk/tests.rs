extern crate std;

use std::string::ToString;

use super::*;
use crate::controller::{CC, CSTS, ENABLE, READY, SHUT_DOWN};
use crate::fake::{Fake, Fault, Kernel, BAR, NAMESPACE};
use crate::queue::DO_NOT_RETRY;

const PLACE: Function = Function { bus: 1, device: 0, function: 0 };
const SECTORS: usize = 1000;

fn found(fake: &Fake) -> Result<Disk<Fake, Kernel>, Failure> {
    Disk::bring_up(fake.clone(), BAR, PLACE, fake.kernel())
}

fn disk() -> (Disk<Fake, Kernel>, Fake) {
    let fake = Fake::new(SECTORS);
    let disk = found(&fake).unwrap();
    (disk, fake)
}

#[test]
fn the_controller_is_reset_and_its_disk_found() {
    let (disk, fake) = disk();
    assert_eq!(disk.to_string(), "NVMe 01:00.0 namespace 2");
    assert_eq!((disk.model(), disk.sectors(), NAMESPACE), ("MINO TEST DISK", SECTORS as u64, 2));
    let admin = [IDENTIFY, SET_FEATURES, CREATE_ANSWERS, CREATE_COMMANDS, IDENTIFY, IDENTIFY];
    assert_eq!(*fake.0.admin.lock().unwrap(), admin);
}

/// More commands than a queue has entries: each side goes round several times.
#[test]
fn what_is_written_is_read_back() {
    let (disk, fake) = disk();
    let mut out = vec![0; 256 * 512];
    for (lba, count) in [(700, 256), (0, 1), (990, 8), (3, 9), (5, 16), (100, 17), (999, 1)] {
        let out = &mut out[..count * 512];
        disk.read(lba, out).unwrap();
        assert!(out.chunks(512).zip(lba..).all(|(sector, lba)| sector.iter().all(|&byte| byte == lba as u8)));
        let data: Vec<u8> = (0..count * 512).map(|i| (i * 7 + i / 512) as u8).collect();
        disk.write(lba, &data).unwrap();
        disk.flush().unwrap();
        disk.read(lba, out).unwrap();
        assert!(out == data, "{count} sectors at {lba}");
        let last = count as u32 - 1;
        assert_eq!(fake.commands(), [(READ, lba, last), (WRITE, lba, last), (FLUSH, 0, 0), (READ, lba, last)]);
        // As they were.
        let old: Vec<u8> = (0..count * 512).map(|i| (lba as usize + i / 512) as u8).collect();
        disk.write(lba, &old).unwrap();
        fake.commands();
    }
}

#[test]
fn a_request_longer_than_a_command_goes_in_several() {
    let fake = Fake::new(SECTORS);
    *fake.0.limit.lock().unwrap() = 3;
    let disk = found(&fake).unwrap();
    let mut out = vec![0; 150 * 512];
    disk.read(10, &mut out).unwrap();
    assert!(out.chunks(512).zip(10..).all(|(sector, lba)| sector.iter().all(|&byte| byte == lba as u8)));
    assert_eq!(fake.commands(), [(READ, 10, 63), (READ, 74, 63), (READ, 138, 21)]);
    disk.write(500, &out).unwrap();
    assert_eq!(fake.commands(), [(WRITE, 500, 63), (WRITE, 564, 63), (WRITE, 628, 21)]);
    assert!(fake.0.sectors.lock().unwrap()[500 * 512..][..out.len()] == out);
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
fn a_command_that_may_pass_is_given_once_more() {
    let (disk, fake) = disk();
    fake.fail(&[Fault::Refuses(0x04)]);
    disk.write(5, &[9; 512]).unwrap();
    assert_eq!(fake.commands(), [(WRITE, 5, 0); 2]);
    fake.fail(&[Fault::Refuses(0x04); 2]);
    assert_eq!(disk.write(5, &[9; 512]), Err(Failure { what: "it refused", status: 0x04 }));
    // An unrecovered read error, for good.
    let status = DO_NOT_RETRY | 0x281;
    fake.commands();
    fake.fail(&[Fault::Refuses(status)]);
    assert_eq!(disk.read(5, &mut [0; 512]), Err(Failure { what: "it refused", status: u32::from(status) }));
    assert_eq!(fake.commands().len(), 1);
    disk.read(5, &mut [0; 512]).unwrap();
}

#[test]
fn a_controller_that_stops_answering_is_stopped() {
    let faults = [
        (Fault::Silent, "it stopped answering"),
        (Fault::Fails, "it failed"),
        (Fault::WrongNumber, "it answered to another command"),
    ];
    for (fault, what) in faults {
        let (disk, fake) = disk();
        fake.fail(&[fault]);
        assert_eq!(disk.write(5, &[9; 512]).unwrap_err().what, what);
        assert_eq!((fake.get(CC) & ENABLE, fake.get(CSTS) & READY), (0, 0), "it no longer writes to the memory");
        let before = fake.clock();
        assert_eq!(disk.read(5, &mut [0; 512]).unwrap_err().what, what);
        assert_eq!(disk.flush().unwrap_err().what, what);
        assert_eq!(fake.clock(), before, "without waiting again");
        assert_eq!(fake.commands().len(), 1);
    }
}

/// A controller that does not stop may still do the command that it has, at any
/// time: the sectors of that command get its data, not those of a later write.
#[test]
fn a_late_command_never_takes_the_data_of_another() {
    let (disk, fake) = disk();
    fake.fail(&[Fault::Late]);
    assert_eq!(disk.write(5, &[9; 512]).unwrap_err().what, "it stopped answering");
    assert_eq!(fake.get(CSTS) & READY, READY, "it did not stop");
    assert_eq!(disk.write(700, &[0xEE; 1024]).unwrap_err().what, "it stopped answering");
    fake.finish();
    let sectors = fake.0.sectors.lock().unwrap();
    let holds = |lba: usize, byte: u8| sectors[lba * 512..][..512].iter().all(|&at| at == byte);
    assert!(holds(5, 9), "the data of the refused write went to the sector 5");
    assert!(holds(700, 700u32 as u8), "the refused write");
}

/// Its registers read as ones, for good.
#[test]
fn a_controller_pulled_out_is_not_waited_for() {
    let (disk, fake) = disk();
    fake.fail(&[Fault::Gone]);
    let before = fake.clock();
    assert_eq!(disk.write(5, &[9; 512]), Err(Failure { what: "it failed", status: u32::MAX }));
    assert_eq!(disk.shut_down().unwrap_err().what, "it failed");
    assert!(fake.clock() - before < 20);
}

#[test]
fn a_disk_is_shut_down_before_the_power_goes() {
    let (disk, fake) = disk();
    disk.shut_down().unwrap();
    assert_eq!(fake.get(CSTS) & SHUT_DOWN, SHUT_DOWN);
    assert!(disk.write(5, &[9; 512]).is_err(), "nothing after that");
    assert_eq!(fake.commands(), []);
}

#[test]
fn a_controller_that_mino_cannot_use_is_left_stopped() {
    let refused = |low: u32, high: u32| {
        let fake = Fake::new(SECTORS);
        fake.set(0, low);
        fake.set(4, high);
        found(&fake).map(|_| ()).unwrap_err().what
    };
    let (low, high) = (2 << 24 | 3, 1 << 5 | 1);
    assert_eq!(refused(u32::MAX, u32::MAX), "its registers do not answer");
    assert_eq!(refused(low, 1), "it has no commands for a disk");
    assert_eq!(refused(low, high | 1 << 16), "its pages are larger than 4 KiB");
    assert_eq!(refused(low, high | 0xF), "its doorbells are outside its registers");
    // No namespace with sectors.
    let empty = Fake::new(0);
    assert_eq!(found(&empty).err(), Some("it has no namespace".into()));
    assert_eq!(empty.get(CC) & ENABLE, 0);
}
