//! The commands of a disk (SPC-4, SBC-3), a closed list.

use crate::transport::{run, Data, End};
use crate::{Failure, Pipe};

/// The bytes of a sector: the only size that Mino reads.
pub const SECTOR_BYTES: usize = 512;
/// The most sectors of a command: 16 KiB.
pub const MOST_SECTORS: usize = 32;

const TEST_UNIT_READY: u8 = 0x00;
const REQUEST_SENSE: u8 = 0x03;
const INQUIRY: u8 = 0x12;
const READ_CAPACITY: u8 = 0x25;
const READ: u8 = 0x28;
const WRITE: u8 = 0x2A;
const SYNCHRONIZE_CACHE: u8 = 0x35;

const INQUIRY_BYTES: u8 = 36;
const SENSE_BYTES: u8 = 18;
/// What a device says that it is, by INQUIRY: a disk, present.
const DIRECT_ACCESS: u8 = 0;
/// « It does not know this command » (the sense key ILLEGAL REQUEST).
const ILLEGAL_REQUEST: u8 = 5;

/// How many times a stick is asked whether it is ready, 100 ms apart: the first
/// answers say what happened to it (it was plugged, reset), then it takes its time.
const READY_TRIES: u32 = 30;
const READY_MS: u64 = 100;

/// A stick's disk.
pub struct Disk {
    tag: u32,
    sectors: u64,
}

impl Disk {
    /// Puts the disk of `pipe` in service.
    ///
    /// # Errors
    /// It is not a disk, holds no medium, has sectors of another size, or does not
    /// answer.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, as every method. Waits.
    pub fn start(pipe: &mut impl Pipe) -> Result<Self, Failure> {
        let mut disk = Self { tag: 0, sectors: 0 };
        let mut inquiry = [0; INQUIRY_BYTES as usize];
        let command = [INQUIRY, 0, 0, 0, INQUIRY_BYTES, 0];
        if disk.command(pipe, &command, Data::In(&mut inquiry))? == End::Done(0) || inquiry[0] != DIRECT_ACCESS {
            return Err("it is not a disk");
        }
        let mut tries = 0;
        while disk.command(pipe, &[TEST_UNIT_READY, 0, 0, 0, 0, 0], Data::None)? == End::Failed {
            tries += 1;
            if tries == READY_TRIES {
                return Err("it is not ready");
            }
            // It forgets a reason once it has said it.
            disk.sense(pipe)?;
            pipe.pause(READY_MS);
        }
        let mut capacity = [0; 8];
        let command = [READ_CAPACITY, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        if disk.command(pipe, &command, Data::In(&mut capacity))? != End::Done(8) {
            return Err("it does not say its size");
        }
        let [last, bytes] = [0, 4].map(|at| u32::from_be_bytes([0, 1, 2, 3].map(|byte| capacity[at + byte])));
        if bytes as usize != SECTOR_BYTES {
            return Err("its sectors are not 512 bytes long");
        }
        // All ones: more than 2 TiB, which these commands do not reach.
        disk.sectors = u64::from(last) + 1;
        Ok(disk)
    }

    /// # IRQL
    /// Any.
    pub fn sectors(&self) -> u64 {
        self.sectors
    }

    /// Reads the whole sectors of `data`, [`MOST_SECTORS`] at most, from `lba`.
    ///
    /// # Errors
    /// They are not all on the disk, or it does not give them.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Waits.
    pub fn read(&mut self, pipe: &mut impl Pipe, lba: u64, data: &mut [u8]) -> Result<(), Failure> {
        let (command, length) = (self.transfer(READ, lba, data.len())?, data.len());
        match self.command(pipe, &command, Data::In(data))? {
            End::Done(came) if came == length => Ok(()),
            End::Done(_) => Err("it gives less than it was asked"),
            End::Failed => self.sense(pipe).and(Err("it cannot read")),
        }
    }

    /// Writes the whole sectors of `data`, [`MOST_SECTORS`] at most, from `lba`.
    ///
    /// # Errors
    /// They are not all on the disk, or it does not take them: each may hold its old
    /// bytes or its new ones.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Waits.
    pub fn write(&mut self, pipe: &mut impl Pipe, lba: u64, data: &[u8]) -> Result<(), Failure> {
        let command = self.transfer(WRITE, lba, data.len())?;
        match self.command(pipe, &command, Data::Out(data))? {
            End::Done(went) if went == data.len() => Ok(()),
            End::Done(_) => Err("it takes less than it was given"),
            End::Failed => self.sense(pipe).and(Err("it cannot write")),
        }
    }

    /// Makes what was written reach the medium. A stick without a cache may not know
    /// the command.
    ///
    /// # Errors
    /// The disk cannot.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Waits.
    pub fn flush(&mut self, pipe: &mut impl Pipe) -> Result<(), Failure> {
        match self.command(pipe, &[SYNCHRONIZE_CACHE, 0, 0, 0, 0, 0, 0, 0, 0, 0], Data::None)? {
            End::Done(_) => Ok(()),
            End::Failed if self.sense(pipe)? == ILLEGAL_REQUEST => Ok(()),
            End::Failed => Err("it cannot finish its writes"),
        }
    }

    /// READ(10) or WRITE(10) of `bytes` from `lba`.
    fn transfer(&self, operation: u8, lba: u64, bytes: usize) -> Result<[u8; 10], Failure> {
        let count = bytes / SECTOR_BYTES;
        let inside = lba.checked_add(count as u64).is_some_and(|end| end <= self.sectors);
        if !bytes.is_multiple_of(SECTOR_BYTES) || !(1..=MOST_SECTORS).contains(&count) || !inside {
            return Err("these are not sectors of it");
        }
        // Inside the disk, whose last sector has 32 bits.
        let [a, b, c, d] = (lba as u32).to_be_bytes();
        Ok([operation, 0, a, b, c, d, 0, 0, count as u8, 0])
    }

    /// Why the last command failed: its sense key.
    fn sense(&mut self, pipe: &mut impl Pipe) -> Result<u8, Failure> {
        let mut sense = [0; SENSE_BYTES as usize];
        self.command(pipe, &[REQUEST_SENSE, 0, 0, 0, SENSE_BYTES, 0], Data::In(&mut sense))?;
        Ok(sense[2] & 0xF)
    }

    fn command(&mut self, pipe: &mut impl Pipe, command: &[u8], data: Data<'_>) -> Result<End, Failure> {
        self.tag = self.tag.wrapping_add(1);
        run(pipe, self.tag, command, data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::Stick;

    #[test]
    fn a_stick_reads_back_what_it_was_written() {
        let mut stick = Stick::new(1000);
        stick.attentions = 2;
        let mut disk = Disk::start(&mut stick).expect("a disk");
        assert_eq!((disk.sectors(), stick.paused), (1000, 2 * READY_MS));
        let mut written = vec![0; MOST_SECTORS * SECTOR_BYTES];
        written.iter_mut().enumerate().for_each(|(at, byte)| *byte = (at * 7) as u8);
        disk.write(&mut stick, 968, &written).expect("the last sectors");
        let mut read = vec![0; written.len()];
        disk.read(&mut stick, 968, &mut read).expect("the same");
        assert!(read == written && stick.medium[967 * 512..968 * 512].iter().all(|&byte| byte == 0));
        disk.flush(&mut stick).expect("flushed");
        assert_eq!(stick.flushed, 1);
    }

    #[test]
    fn nothing_goes_past_the_end_of_the_disk() {
        let mut stick = Stick::new(1000);
        let mut disk = Disk::start(&mut stick).expect("a disk");
        let commands = stick.commands;
        for (lba, bytes) in [(1000, 512), (999, 1024), (u64::MAX, 512), (1 << 32, 512), (0, 0), (0, 511), (0, 33 * 512)]
        {
            assert!(disk.write(&mut stick, lba, &vec![1; bytes]).is_err());
            assert!(disk.read(&mut stick, lba, &mut vec![1; bytes]).is_err());
        }
        assert_eq!(stick.commands, commands, "the stick was asked nothing");
    }

    #[test]
    fn a_stick_that_fails_says_so_and_goes_on() {
        let mut stick = Stick::new(1000);
        let mut disk = Disk::start(&mut stick).expect("a disk");
        // It refuses the data of a command, then fails it: the next one works.
        stick.refuse = true;
        assert!(disk.write(&mut stick, 5, &[1; 512]).is_err());
        disk.write(&mut stick, 5, &[2; 512]).expect("the next one");
        // It is lost in the middle: it is reset, and works again.
        stick.lose = true;
        assert!(disk.read(&mut stick, 5, &mut [0; 512]).is_err());
        assert_eq!(stick.recovered, 1);
        let mut read = [0; 512];
        disk.read(&mut stick, 5, &mut read).expect("after the reset");
        assert_eq!(read, [2; 512]);
        // The status of another command.
        stick.wrong_tag = true;
        assert!(disk.flush(&mut stick).is_err());
        assert_eq!(stick.recovered, 2);
    }

    #[test]
    fn a_stick_without_a_cache_has_nothing_to_finish() {
        let mut stick = Stick::new(1000);
        stick.no_cache = true;
        let mut disk = Disk::start(&mut stick).expect("a disk");
        disk.flush(&mut stick).expect("it does not know the command");
    }

    #[test]
    fn what_is_not_a_disk_of_512_bytes_is_left() {
        let start = |change: &dyn Fn(&mut Stick)| {
            let mut stick = Stick::new(1000);
            change(&mut stick);
            Disk::start(&mut stick).err()
        };
        assert_eq!(start(&|stick| stick.kind = 5), Some("it is not a disk"));
        assert_eq!(start(&|stick| stick.sector_bytes = 4096), Some("its sectors are not 512 bytes long"));
        assert_eq!(start(&|stick| stick.attentions = u32::MAX), Some("it is not ready"));
    }
}
