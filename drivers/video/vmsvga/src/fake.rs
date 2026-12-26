//! Une fausse machine pour les tests : une mémoire physique dont les pages
//! sont données et rendues, et une carte qui en suit les adresses.
//!
//! La carte lit elle-même les tampons de commandes et les tables de pages, et
//! tient la liste de tout ce qu'elle connaît. Ce qui serait une faute de
//! mémoire sur la vraie (une page rendue à Mm qu'elle connaît encore, un
//! numéro défini deux fois, un objet qui n'existe pas) est noté dans
//! [`World::faults`], que les tests veulent vide.

extern crate std;

use std::boxed::Box;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::format;
use std::string::String;
use std::sync::{Arc, Mutex, MutexGuard};
use std::vec::Vec;

use abi::ntstatus::{NtStatus, STATUS_NO_MEMORY};

use crate::memory::{Memory, PAGE_SIZE};
use crate::mob::{Host, Pages};
use crate::registers::tests::FakeCard;
use crate::registers::Ports;
use crate::vmware::d3::*;
use crate::vmware::*;

type Page = [u32; PAGE_SIZE / 4];

/// An object of the card: the pages it names, its tables of pages included,
/// and its size.
#[derive(Clone, Debug, Default)]
pub struct Known {
    pub pages: Vec<u64>,
    pub bytes: u32,
}

pub struct World {
    /// The pages given and not given back.
    live: BTreeMap<u64, &'static mut Page>,
    next_page: u64,
    /// How many pages may be live.
    pub most_pages: usize,
    registers: FakeCard,
    /// The addresses of the headers that the card has not looked at.
    submitted: VecDeque<u64>,
    /// The card does everything as it is told, rather than when the test
    /// says ([`Machine::run`]).
    pub at_once: bool,
    /// The command that the card refuses.
    pub refuses: Option<u32>,
    pub tables: BTreeMap<u32, Known>,
    pub mobs: BTreeMap<u32, Known>,
    pub surfaces: BTreeSet<u32>,
    pub contexts: BTreeSet<u32>,
    /// The commands done, with their body and the context of their buffer.
    pub done: Vec<(u32, Vec<u32>, u32)>,
    pub faults: Vec<String>,
    /// How many times the framebuffer lost its start.
    pub switches: u32,
    /// The handles given on sections.
    pub opened: u32,
    pub refuses_handles: bool,
}

impl World {
    fn fault(&mut self, what: String) {
        self.faults.push(what);
    }

    fn word(&mut self, physical: u64) -> u32 {
        let (page, at) = (physical / PAGE_SIZE as u64, physical as usize % PAGE_SIZE / 4);
        match self.live.get(&page) {
            // SAFETY: a word of a page that is there for good; the driver
            // writes it too, volatile.
            Some(content) => unsafe { (&raw const content[at]).read_volatile() },
            None => {
                self.fault(format!("the card read the page {page:#x}, which Mm has"));
                0
            }
        }
    }

    fn set_word(&mut self, physical: u64, value: u32) {
        let (page, at) = (physical / PAGE_SIZE as u64, physical as usize % PAGE_SIZE / 4);
        match self.live.get_mut(&page) {
            // SAFETY: as `word`.
            Some(content) => unsafe { (&raw mut content[at]).write_volatile(value) },
            None => self.fault(format!("the card wrote the page {page:#x}, which Mm has")),
        }
    }

    /// The pages of `run` numbers in the table `page`, and it.
    fn table(&mut self, page: u64, run: usize) -> Vec<u64> {
        let at = page * PAGE_SIZE as u64;
        (0..run as u64)
            .map(|index| {
                let [low, high] = [0, 4].map(|half| self.word(at + index * 8 + half));
                u64::from(low) | u64::from(high) << 32
            })
            .collect()
    }

    fn describe(&mut self, format: u32, base: u64, bytes: u32) -> Known {
        let count = (bytes as usize).div_ceil(PAGE_SIZE);
        let mut pages = std::vec![base];
        match format {
            MOBFMT_PTDEPTH64_0 if count == 1 => {}
            MOBFMT_PTDEPTH64_1 if count <= 512 => pages.extend(self.table(base, count)),
            MOBFMT_PTDEPTH64_2 => {
                let leaves = self.table(base, count.div_ceil(512));
                for (index, &leaf) in leaves.iter().enumerate() {
                    pages.push(leaf);
                    let run = (count - index * 512).min(512);
                    pages.extend(self.table(leaf, run));
                }
            }
            _ => self.fault(format!("{bytes} bytes described by the format {format}")),
        }
        for page in &pages {
            if !self.live.contains_key(page) {
                self.fault(format!("the card is given the page {page:#x}, which Mm has"));
            }
        }
        Known { pages, bytes }
    }

    /// Does the card have a way to the page?
    fn knows(&self, page: u64) -> bool {
        let submitted = self.submitted.iter().any(|header| {
            let first = header / PAGE_SIZE as u64;
            (first..first + 16).contains(&page)
        });
        submitted || self.mobs.values().chain(self.tables.values()).any(|known| known.pages.contains(&page))
    }

    fn give_back(&mut self, first: u64, count: u64) {
        for page in first..first + count {
            if self.live.remove(&page).is_none() {
                self.fault(format!("the page {page:#x} given back twice"));
            }
            if self.knows(page) {
                self.fault(format!("the page {page:#x} given back while the card knows it"));
            }
        }
    }

    /// The words of a page that is given.
    pub fn page(&self, number: u64) -> &[u32] {
        &self.live[&number][..]
    }

    /// The number of the last page given: it only grows.
    pub fn last_page(&self) -> u64 {
        self.next_page
    }

    pub fn live_pages(&self) -> usize {
        self.live.len()
    }

    pub fn is_enabled(&self) -> bool {
        self.registers.registers[REG_ENABLE as usize] != 0
    }

    /// Does what the display driver writes to the framebuffer show? Always by
    /// the VGA; by the card once its FIFO is on, only if it watches, which it
    /// does not when it comes on for the first time (VirtualBox 7.2.22).
    pub fn shows_the_framebuffer(&self) -> bool {
        !self.is_enabled() || self.register(REG_CONFIG_DONE) == 0 || self.register(REG_TRACES) != 0
    }

    pub fn register(&self, index: u32) -> u32 {
        self.registers.registers[index as usize]
    }

    /// What the VGA puts in a register of a card that is off.
    pub fn set_register(&mut self, index: u32, value: u32) {
        self.registers.registers[index as usize] = value;
    }

    /// How many submissions the card has not looked at.
    pub fn pending(&self) -> usize {
        self.submitted.len()
    }

    /// The card goes through the buffer at `header`.
    fn go_through(&mut self, header: u64, device: bool) {
        let [length, low, high, flags, context] = [20, 24, 28, 16, 36].map(|offset| self.word(header + offset));
        let at = u64::from(low) | u64::from(high) << 32;
        let context = if flags & CB_FLAG_DX_CONTEXT != 0 { context } else { INVALID_ID };
        let mut offset = 0;
        while offset < length {
            let id = self.word(at + u64::from(offset));
            if device {
                break;
            }
            let bytes = self.word(at + u64::from(offset) + 4);
            if self.refuses == Some(id) || offset + 8 + bytes > length {
                self.set_word(header + 4, offset);
                self.set_word(header, CB_STATUS_COMMAND_ERROR);
                return;
            }
            let body: Vec<u32> = (0..bytes / 4).map(|i| self.word(at + u64::from(offset + 8 + i * 4))).collect();
            self.obey(id, &body);
            self.done.push((id, body, context));
            offset += 8 + bytes;
        }
        self.set_word(header, CB_STATUS_COMPLETED);
    }

    fn obey(&mut self, id: u32, body: &[u32]) {
        let page = |low: u32, high: u32| u64::from(low) | u64::from(high) << 32;
        let mut wrong = |wrong: bool, what: &str| {
            if wrong {
                self.faults.push(format!("command {id} {body:?}: {what}"));
            }
        };
        let room = |tables: &BTreeMap<u32, Known>, table: u32, entry: u32, number: u32| {
            number == 0 || number >= tables.get(&table).map_or(0, |known| known.bytes / entry)
        };
        let (outside, twice, nothing) = ("outside the table", "defined twice", "not there");
        match (id, body) {
            (CMD_SET_OTABLE_BASE64, &[table, 0, 0, 0, 0, INVALID_ID]) => {
                self.tables.remove(&table);
                let empty = self.mobs.is_empty() && self.surfaces.is_empty() && self.contexts.is_empty();
                wrong(!empty, "a table taken back while it has objects");
            }
            (CMD_SET_OTABLE_BASE64, &[table, low, high, bytes, 0, format]) => {
                let known = self.describe(format, page(low, high), bytes);
                if self.tables.insert(table, known).is_some() {
                    self.fault(format!("the table {table} given twice"));
                }
            }
            (CMD_DEFINE_GB_MOB64, &[mob, format, low, high, bytes]) => {
                wrong(room(&self.tables, OTABLE_MOB, OTABLE_MOB_ENTRY_BYTES, mob), outside);
                wrong(self.mobs.contains_key(&mob), twice);
                let known = self.describe(format, page(low, high), bytes);
                self.mobs.insert(mob, known);
            }
            (CMD_DESTROY_GB_MOB, [mob]) => wrong(self.mobs.remove(mob).is_none(), nothing),
            (CMD_DEFINE_GB_SURFACE_V2, &[surface, ..]) => {
                wrong(room(&self.tables, OTABLE_SURFACE, OTABLE_SURFACE_ENTRY_BYTES, surface), outside);
                wrong(!self.surfaces.insert(surface), twice);
            }
            (CMD_DESTROY_GB_SURFACE, [surface]) => wrong(!self.surfaces.remove(surface), nothing),
            (CMD_DX_DEFINE_CONTEXT, &[context]) => {
                wrong(room(&self.tables, OTABLE_DXCONTEXT, OTABLE_DXCONTEXT_ENTRY_BYTES, context), outside);
                wrong(!self.contexts.insert(context), twice);
            }
            (CMD_DX_DESTROY_CONTEXT, [context]) => wrong(!self.contexts.remove(context), nothing),
            (CMD_DX_BIND_CONTEXT | CMD_DX_SET_COTABLE, [context, mob, ..]) => {
                wrong(!self.contexts.contains(context) || !self.mobs.contains_key(mob), nothing);
            }
            (CMD_BIND_GB_SURFACE, [surface, mob]) => {
                wrong(!self.surfaces.contains(surface), nothing);
                wrong(*mob != INVALID_ID && !self.mobs.contains_key(mob), nothing);
            }
            (CMD_DX_BIND_SHADER, [_, _, mob, _]) => {
                wrong(*mob != INVALID_ID && !self.mobs.contains_key(mob), nothing);
            }
            _ => {}
        }
    }
}

/// The machine, shared by the driver's ports, its host and the test.
#[derive(Clone)]
pub struct Machine(Arc<Mutex<World>>);

impl Machine {
    pub fn new() -> Self {
        let mut registers = FakeCard::virtualbox();
        registers.registers[REG_WIDTH as usize] = 1024;
        registers.registers[REG_HEIGHT as usize] = 768;
        registers.registers[REG_BITS_PER_PIXEL as usize] = 32;
        registers.registers[REG_BYTES_PER_LINE as usize] = 1024 * 4;
        Self(Arc::new(Mutex::new(World {
            live: BTreeMap::new(),
            // Above 4 GiB: both halves of an address count.
            next_page: 0x12_3000,
            most_pages: usize::MAX,
            registers,
            submitted: VecDeque::new(),
            at_once: true,
            refuses: None,
            tables: BTreeMap::new(),
            mobs: BTreeMap::new(),
            surfaces: BTreeSet::new(),
            contexts: BTreeSet::new(),
            done: Vec::new(),
            faults: Vec::new(),
            switches: 0,
            opened: 0,
            refuses_handles: false,
        })))
    }

    pub fn world(&self) -> MutexGuard<'_, World> {
        self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The card goes through the next `count` submissions.
    pub fn run(&self, count: usize) {
        let mut world = self.world();
        for _ in 0..count {
            let Some(header) = world.submitted.front().copied() else { return };
            world.go_through(header, false);
            world.submitted.pop_front();
        }
    }

    /// `count` pages in a row, from Mm.
    fn take(&self, count: usize) -> Option<(u64, *mut u8)> {
        let mut world = self.world();
        if world.live.len() + count > world.most_pages {
            return None;
        }
        #[repr(align(4096))]
        #[derive(Clone)]
        struct Aligned(Page);
        let pages = Box::leak(std::vec![Aligned([0; PAGE_SIZE / 4]); count].into_boxed_slice());
        let address = pages.as_mut_ptr().cast();
        // Aligned on their size, and never next to the block before.
        let first = (world.next_page + 1).next_multiple_of(count.next_power_of_two() as u64);
        world.next_page = first + count as u64;
        for (page, content) in (first..).zip(pages) {
            world.live.insert(page, &mut content.0);
        }
        Some((first, address))
    }
}

/// Gives pages back when it goes.
struct Lease {
    machine: Machine,
    first: u64,
    count: u64,
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.machine.world().give_back(self.first, self.count);
    }
}

struct FakePages {
    machine: Machine,
    numbers: Vec<u64>,
    _leases: Vec<Lease>,
}

impl Pages for FakePages {
    fn numbers(&self) -> &[u64] {
        &self.numbers
    }
    fn open(&self) -> Result<u32, NtStatus> {
        let mut world = self.machine.world();
        if world.refuses_handles {
            return Err(STATUS_NO_MEMORY);
        }
        world.opened += 4;
        Ok(world.opened)
    }
}

impl Host for Machine {
    fn block(&self, bytes: usize) -> Option<Memory> {
        let count = bytes.div_ceil(PAGE_SIZE).next_power_of_two();
        let (first, address) = self.take(count)?;
        let lease = Lease { machine: self.clone(), first, count: count as u64 };
        // SAFETY: pages that are there for good, given to this block only.
        Some(unsafe { Memory::owned(first * PAGE_SIZE as u64, address, count * PAGE_SIZE, Arc::new(lease)) })
    }

    fn section(&self, bytes: u32) -> Result<Arc<dyn Pages>, NtStatus> {
        let mut pages = FakePages { machine: self.clone(), numbers: Vec::new(), _leases: Vec::new() };
        for _ in 0..(bytes as usize).div_ceil(PAGE_SIZE) {
            let (first, _) = self.take(1).ok_or(STATUS_NO_MEMORY)?;
            pages.numbers.push(first);
            pages._leases.push(Lease { machine: self.clone(), first, count: 1 });
        }
        Ok(Arc::new(pages))
    }

    fn switch(&self, change: &mut dyn FnMut()) {
        self.world().switches += 1;
        change();
    }
}

/// The ports of the machine's card.
pub struct FakePorts(pub Machine);

impl Ports for FakePorts {
    fn write_index(&mut self, index: u32) {
        self.0.world().registers.write_index(index);
    }
    fn read_value(&mut self) -> u32 {
        self.0.world().registers.read_value()
    }
    fn write_value(&mut self, value: u32) {
        let mut world = self.0.world();
        world.registers.write_value(value);
        if world.registers.index != REG_COMMAND_LOW {
            return;
        }
        if !world.is_enabled() || world.register(REG_CONFIG_DONE) == 0 {
            world.fault(String::from("a submission to a card that is off"));
            return;
        }
        let header = u64::from(world.register(REG_COMMAND_HIGH)) << 32 | u64::from(value & !0x3F);
        match value & 0x3F {
            CB_CONTEXT_DEVICE => world.go_through(header, true),
            _ if world.at_once => world.go_through(header, false),
            _ => world.submitted.push_back(header),
        }
        let pending = world.pending();
        if pending > 32 {
            world.fault(format!("{pending} submissions at once"));
        }
    }
}
