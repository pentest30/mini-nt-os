//! A stick in memory, for the tests.

use crate::{Failure, Pipe, Stop};

pub struct Stick {
    pub medium: Vec<u8>,
    pub kind: u8,
    pub sector_bytes: u32,
    /// How many times it is not ready.
    pub attentions: u32,
    pub no_cache: bool,
    /// What goes wrong with the next command: it refuses the sector it is given, it is
    /// lost, it answers another one.
    pub refuse: bool,
    pub lose: bool,
    pub wrong_tag: bool,
    pub paused: u64,
    pub flushed: u32,
    pub recovered: u32,
    pub commands: u32,
    sense: u8,
    /// What it gives next: the data, then the status.
    gives: Vec<Vec<u8>>,
    /// Where the data that it expects goes.
    takes: Option<(usize, usize)>,
}

impl Stick {
    pub fn new(sectors: usize) -> Self {
        Self {
            medium: vec![0; sectors * 512],
            kind: 0,
            sector_bytes: 512,
            attentions: 0,
            no_cache: false,
            refuse: false,
            lose: false,
            wrong_tag: false,
            paused: 0,
            flushed: 0,
            recovered: 0,
            commands: 0,
            sense: 0,
            gives: Vec::new(),
            takes: None,
        }
    }

    fn command(&mut self, wrapper: &[u8]) {
        assert_eq!((wrapper.len(), &wrapper[..4]), (31, &b"USBC"[..]));
        assert!(self.gives.is_empty() && self.takes.is_none(), "the command before is finished");
        self.commands += 1;
        let length = u32::from_le_bytes(wrapper[8..12].try_into().unwrap()) as usize;
        let command = &wrapper[15..15 + usize::from(wrapper[14])];
        let mut status = [b"USBS", &wrapper[4..8], &[0; 5]].concat();
        if std::mem::take(&mut self.wrong_tag) {
            status[4] ^= 1;
        }
        let mut fails = |stick: &mut Self, sense| {
            stick.sense = sense;
            status[12] = 1;
            status[8..12].copy_from_slice(&(length as u32).to_le_bytes());
        };
        let at = || {
            let lba = u32::from_be_bytes(command[2..6].try_into().unwrap()) as usize;
            let count = usize::from(u16::from_be_bytes([command[7], command[8]]));
            assert_eq!(count * 512, length);
            (lba * 512, (lba + count) * 512)
        };
        let comes = wrapper[12] == 0x80;
        match command[0] {
            0x00 if self.attentions != 0 => {
                self.attentions -= 1;
                fails(self, 6);
            }
            0x00 => {}
            0x03 => self.gives.push([&[0x70, 0, self.sense][..], &[0; 15]].concat()),
            0x12 => self.gives.push([&[self.kind][..], &[0; 35]].concat()),
            0x25 => {
                let last = (self.medium.len() / 512 - 1) as u32;
                self.gives.push([last.to_be_bytes(), self.sector_bytes.to_be_bytes()].concat());
            }
            0x28 | 0x2A if self.refuse => fails(self, 3),
            0x28 => {
                let (start, end) = at();
                self.gives.push(self.medium[start..end].to_vec());
            }
            0x2A => self.takes = Some(at()),
            0x35 if self.no_cache => fails(self, 5),
            0x35 => self.flushed += 1,
            other => panic!("the command {other:#x} is not in the list"),
        }
        assert_eq!(comes, matches!(command[0], 0x03 | 0x12 | 0x25 | 0x28));
        self.gives.push(status);
    }
}

impl Pipe for Stick {
    fn give(&mut self, data: &[u8]) -> Result<(), Stop> {
        if let Some((start, end)) = self.takes.take() {
            self.medium[start..end].copy_from_slice(data);
            return Ok(());
        }
        if self.refuse && data.len() == 512 {
            self.refuse = false;
            return Err(Stop::Refused);
        }
        self.command(data);
        Ok(())
    }

    fn take(&mut self, data: &mut [u8]) -> Result<usize, Stop> {
        if std::mem::take(&mut self.lose) {
            return Err(Stop::Lost);
        }
        let given = self.gives.remove(0);
        data[..given.len()].copy_from_slice(&given);
        Ok(given.len())
    }

    fn recover(&mut self) -> Result<(), Failure> {
        self.recovered += 1;
        self.gives.clear();
        self.takes = None;
        Ok(())
    }

    fn pause(&mut self, milliseconds: u64) {
        self.paused += milliseconds;
    }
}
