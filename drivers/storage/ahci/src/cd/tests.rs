extern crate std;

use std::string::ToString;
use std::sync::atomic::Ordering;
use std::vec;

use hal::optical::{Command, Meaning};

use super::*;
use crate::fake::{wires, Fake, Fault, Kernel, Wires, BAR, PORT};
use crate::port::{RUNNING, SSTS};
use crate::{bring_up, Device};

const PLACE: Function = Function { bus: 0, device: 0x1F, function: 2 };
const SECTORS: usize = 100;
const READY: Command = Command::TestUnitReady;

fn drive() -> (CdDrive<Wires, Kernel>, Fake) {
    start(Fake::cd(SECTORS))
}

fn start(fake: Fake) -> (CdDrive<Wires, Kernel>, Fake) {
    let (number, device) = bring_up(wires(&fake), BAR, PLACE, fake.kernel()).unwrap().pop().unwrap();
    assert_eq!(number, PORT);
    let Ok(Device::CdDrive(drive)) = device else { panic!("not a CD drive") };
    assert_eq!(fake.commands(), [(IDENTIFY_PACKET, 0, 0)]);
    (drive, fake)
}

fn opcodes(fake: &Fake) -> vec::Vec<u8> {
    std::mem::take(&mut fake.drive().packets).iter().map(|(packet, _)| packet[0]).collect()
}

fn meaning(refusal: Refusal) -> Meaning {
    let Refusal::Sense(sense) = refusal else { panic!("{refusal}") };
    sense.meaning()
}

fn failure(refusal: Refusal) -> &'static str {
    let Refusal::Failed(failure) = refusal else { panic!("{refusal}") };
    failure.what
}

fn is_sector(out: &[u8], sector: u8) -> bool {
    out.iter().all(|&byte| byte == sector)
}

#[test]
fn a_disc_is_read_by_dma_and_the_rest_by_pio() {
    let (drive, fake) = drive();
    assert_eq!((drive.to_string().as_str(), drive.model()), ("ATAPI, AHCI 00:1f.2 port 1", "MINO TEST CD"));
    drive.ready().unwrap();
    assert_eq!(drive.sectors(), Ok(SECTORS as u32));
    let mut out = vec![0; MOST_SECTORS * SECTOR_BYTES];
    drive.read(60, &mut out).unwrap();
    assert!(out.chunks(SECTOR_BYTES).zip(60..).all(|(sector, number)| is_sector(sector, number)));
    let expected = [
        ([0; 12], 0),
        ([0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 0),
        ([0x28, 0, 0, 0, 0, 60, 0, 0, 32, 0, 0, 0], BY_DMA),
    ];
    assert_eq!(fake.drive().packets, expected);
    assert_eq!(fake.commands(), [], "packets only, once it is known");
}

#[test]
fn a_drive_behind_a_bridge_is_told_the_way_of_the_bytes() {
    let fake = Fake::cd(SECTORS);
    fake.drive().bridged = true;
    let (drive, fake) = start(fake);
    drive.ready().unwrap();
    drive.read(5, &mut [0; SECTOR_BYTES]).unwrap();
    let features = fake.drive().packets.iter().map(|&(_, features)| features).collect::<vec::Vec<_>>();
    assert_eq!(features, [0, 0b101], "by DMA only");
}

#[test]
fn a_refusal_is_explained_at_once() {
    let (drive, fake) = drive();
    fake.drive().attention(0x28);
    assert_eq!(meaning(drive.ready().unwrap_err()), Meaning::MayHaveChanged);
    drive.ready().unwrap();
    fake.drive().disc = None;
    assert_eq!(meaning(drive.sectors().unwrap_err()), Meaning::NoDisc);
    assert_eq!(opcodes(&fake), [0, 3, 0, 0x25, 3]);
    assert_eq!(fake.0.resets.load(Ordering::Relaxed), 0);
    // One sector past the end: refused, and the next command passes.
    let (drive, _fake) = self::drive();
    let mut out = [0; SECTOR_BYTES];
    assert_eq!(meaning(drive.read(SECTORS as u32, &mut out).unwrap_err()), Meaning::Other);
    drive.read(7, &mut out).unwrap();
    assert!(is_sector(&out, 7));
}

/// The reset takes away the reason of the refusal, and what else the drive had to say.
#[test]
fn a_drive_that_had_to_be_reset_says_that_its_disc_may_have_changed() {
    let (drive, fake) = drive();
    fake.fail(&[Fault::Refuses(true)]);
    let mut out = [0; SECTOR_BYTES];
    assert_eq!(meaning(drive.read(5, &mut out).unwrap_err()), Meaning::MayHaveChanged);
    assert_eq!(fake.0.resets.load(Ordering::Relaxed), 1);
    drive.read(5, &mut out).unwrap();
    fake.fail(&[Fault::Refuses(false)]);
    assert_eq!(meaning(drive.read(5, &mut out).unwrap_err()), Meaning::Other, "the sector cannot be read");
}

#[test]
fn an_answer_that_is_not_whole_is_not_given() {
    let (drive, fake) = drive();
    let mut out = [0; 2 * SECTOR_BYTES];
    fake.fail(&[Fault::PassesHalf]);
    assert_eq!(failure(drive.read(5, &mut out).unwrap_err()), "a short answer");
    assert!(is_sector(&out, 0));
    // A short reason has what it needs, or says nothing.
    fake.drive().attention(0x28);
    fake.fail(&[Fault::Refuses(false), Fault::PassesHalf]);
    assert_eq!(failure(drive.ready().unwrap_err()), "a refusal without a reason");
}

/// What the drive had to say may have been in the answer that was lost.
#[test]
fn a_link_that_failed_makes_the_disc_doubtful() {
    let (drive, fake) = drive();
    let mut out = [0; SECTOR_BYTES];
    fake.fail(&[Fault::LinkFails]);
    assert_eq!(meaning(drive.read(5, &mut out).unwrap_err()), Meaning::MayHaveChanged);
    assert_eq!(opcodes(&fake), [0x28, 0x28], "given once more");
    drive.read(5, &mut out).unwrap();
    assert!(is_sector(&out, 5));
    fake.fail(&[Fault::LinkFails; 2]);
    assert_eq!(failure(drive.read(5, &mut out).unwrap_err()), "the transfer failed");
    assert_eq!(meaning(drive.ready().unwrap_err()), Meaning::MayHaveChanged);
    drive.ready().unwrap();
}

#[test]
fn a_request_of_the_wrong_size_never_reaches_the_drive() {
    let (drive, fake) = drive();
    for (command, bytes) in [
        (READY, 1),
        (Command::ReadCapacity, 7),
        (Command::Read { sector: 0, count: 1 }, 4096),
        (Command::Read { sector: 0, count: 33 }, 33 * SECTOR_BYTES),
    ] {
        assert_eq!(failure(drive.run(command, &mut vec![0; bytes]).unwrap_err()), "a buffer of the wrong size");
    }
    assert_eq!(opcodes(&fake), []);
}

#[test]
fn a_drive_that_was_silent_comes_back_with_the_next_command() {
    for fault in [Fault::Silent, Fault::Late] {
        let (drive, fake) = drive();
        let mut out = [0; SECTOR_BYTES];
        fake.fail(&[fault]);
        // The disc changes, and the reset makes the drive forget it.
        fake.drive().attention(0x28);
        assert_eq!(failure(drive.read(5, &mut out).unwrap_err()), "it stopped answering");
        assert_eq!(meaning(drive.read(5, &mut out).unwrap_err()), Meaning::MayHaveChanged, "{fault:?}");
        assert!(fake.0.resets.load(Ordering::Relaxed) >= 1);
        assert!(is_sector(&out, 0), "nothing of a disc that may be another one");
        drive.read(5, &mut out).unwrap();
        assert!(is_sector(&out, 5));
    }
}

/// The port could still write the answer of the lost command in the memory where the
/// next one would come.
#[test]
fn a_port_that_never_stops_gives_nothing_more() {
    let (drive, fake) = drive();
    fake.0.wedged.store(true, Ordering::Relaxed);
    fake.fail(&[Fault::Late]);
    let mut out = [0; SECTOR_BYTES];
    assert_eq!(failure(drive.read(5, &mut out).unwrap_err()), "it stopped answering");
    assert_eq!(failure(drive.read(6, &mut out).unwrap_err()), "it stopped answering");
    assert_eq!(fake.port(crate::port::CMD) & RUNNING, RUNNING);
    fake.finish();
    let (before, resets) = (fake.clock(), fake.0.resets.load(Ordering::Relaxed));
    assert_eq!(failure(drive.read(6, &mut out).unwrap_err()), "it stopped answering");
    assert_eq!((fake.clock(), fake.0.resets.load(Ordering::Relaxed)), (before, resets), "without waiting again");
    assert!(is_sector(&out, 0));
    assert_eq!(opcodes(&fake), [0x28]);
}

#[test]
fn a_drive_that_was_unplugged_is_not_waited_for() {
    let (drive, fake) = drive();
    fake.fail(&[Fault::Unplugged]);
    assert_eq!(failure(drive.ready().unwrap_err()), "it was unplugged");
    let before = fake.clock();
    assert_eq!(failure(drive.ready().unwrap_err()), "it was unplugged");
    assert_eq!(fake.clock(), before);
    // Back in its port, it is taken again.
    fake.set_port(SSTS, 0x133);
    assert_eq!(meaning(drive.ready().unwrap_err()), Meaning::MayHaveChanged);
    drive.ready().unwrap();
}

#[test]
fn a_disk_in_the_place_of_the_drive_gets_no_packet() {
    let (drive, fake) = drive();
    fake.fail(&[Fault::Unplugged]);
    drive.ready().unwrap_err();
    fake.set_port(SSTS, 0x133);
    fake.set_port(crate::port::SIG, crate::disk::DISK);
    opcodes(&fake);
    assert_eq!(failure(drive.ready().unwrap_err()), "it was unplugged");
    assert_eq!(opcodes(&fake), []);
}
