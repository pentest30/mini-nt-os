//! La carte en marche : ce qu'elle connaît, et la file des tampons de
//! commandes qui le changent.
//!
//! **Une seule file.** Les commandes d'un processus, déjà vérifiées, et
//! celles du noyau (définir, lier, détruire un objet) passent par la même
//! file, dans l'ordre ; la carte les traite dans cet ordre. Chaque tampon a
//! une *barrière*, un numéro qui croît : elle est passée quand la carte a
//! écrit le statut de son tampon et de tous ceux d'avant.
//!
//! **Les durées de vie.** Tout ce que la carte connaît est tenu ici. Un objet
//! mémoire se rend par une commande de destruction, qui suit dans la file les
//! commandes qui le nomment ; ses pages ne retournent à Mm qu'une fois passée
//! la barrière de cette destruction ([`Gone`]).
//!
//! **Les numéros.** Ceux qu'un fichier a pris lui restent jusqu'à sa
//! fermeture, même rendus : il peut les reprendre, pas un autre fichier. Une
//! vue, un shader ou une requête que la carte garderait lié à un numéro
//! rendu ne mène donc jamais à l'objet d'un autre.
//!
//! **Une carte perdue.** Si une commande du noyau échoue, l'état de la carte
//! n'est plus connu : elle n'est plus utilisée jusqu'au redémarrage, et la
//! mémoire qu'elle peut encore nommer est gardée. L'éteindre ne suffirait pas,
//! elle garde ses tables.
//!
//! # IRQL
//! PASSIVE_LEVEL, un seul appelant à la fois (le verrou du périphérique,
//! `device`).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem;

use abi::ntstatus::{NtStatus, STATUS_INSUFFICIENT_RESOURCES, STATUS_IO_DEVICE_ERROR, STATUS_NO_MEMORY};

use crate::command_buffer::CommandBuffer;
use crate::fifo::Fifo;
use crate::memory::Memory;
use crate::mob::{Host, Mob};
use crate::objects::{Buffer, Table};
use crate::registers::{Offer, Ports, Registers};
use crate::shape::Shape;
use crate::verifier::{self, Verified};
use crate::vmware::d3::*;
use crate::vmware::*;
use crate::{Clock, Error};

/// What the start of the framebuffer loses when the card is turned on or off
/// (VirtualBox keeps the VGA's memory there).
pub const LOST_FRAMEBUFFER: usize = 512 * 1024;

/// The numbers the card has room for: 0 is none of them.
const MOBS: u32 = 16384;
const SURFACES: u32 = 16384;
const CONTEXTS: u32 = 256;
/// The numbers of memory objects, and of surfaces, that one file may hold: a
/// half, or one could leave the others without a context.
pub const NUMBERS_PER_FILE: u32 = MOBS / 2;

/// The command buffers the card has at once; it takes 32.
const SLOTS: usize = 16;
/// Fewer would do; without a single one, the card is of no use.
const SLOT_BYTES: usize = verifier::MAX_BYTES + mem::size_of::<CommandBufferHeader>();
/// The longest submission of the kernel's own, in words.
const KERNEL_WORDS: usize = 2048;

/// The longest wait for what the card does at once, when it starts and stops:
/// 5 s, in 100 ns.
const TIMEOUT: u64 = 50_000_000;
/// A submission that lasts longer is worth a line in the log: 10 s.
const STALL: u64 = 100_000_000;

/// The file an object belongs to.
pub type Owner = u64;

/// The memory that the objects of all the files may take, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    /// Buffers and contexts, in the guest.
    pub memory: u64,
    /// Surfaces, on the host.
    pub surfaces: u64,
}

/// What the card no longer knows once a submission is done.
enum Gone {
    Mob {
        owner: Owner,
        id: u32,
        mob: Mob,
    },
    Surface {
        owner: Owner,
        id: u32,
        bytes: u64,
    },
    Context {
        id: u32,
    },
    /// The last thing of a closed file: its numbers are anyone's again.
    Owner(Owner),
}

/// Where a submission is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Progress {
    Waiting,
    /// In this command buffer, since then.
    Sent {
        slot: usize,
        at: u64,
    },
}

/// Commands on their way through the card.
struct Submission {
    fence: u64,
    /// The file they come from; `None` for the kernel's.
    origin: Option<Owner>,
    context: Option<u32>,
    /// None: nothing for the card, only its turn to wait for.
    words: Vec<u32>,
    gone: Vec<Gone>,
    progress: Progress,
}

/// Numbers from 1 up to a limit, taken and given back.
struct Numbers {
    next: u32,
    limit: u32,
    free: Vec<u32>,
}

impl Numbers {
    fn new(limit: u32) -> Self {
        Self { next: 1, limit, free: Vec::new() }
    }

    fn take(&mut self) -> Option<u32> {
        self.free.pop().or_else(|| {
            let number = self.next;
            (number < self.limit).then(|| self.next += 1)?;
            Some(number)
        })
    }

    #[cfg(test)]
    fn taken(&self) -> usize {
        self.next as usize - 1 - self.free.len()
    }
}

/// The numbers of one kind that a file holds, until it closes.
#[derive(Default)]
struct Held {
    count: u32,
    /// Those that name nothing at the moment.
    spare: Vec<u32>,
}

impl Held {
    fn take(&mut self, numbers: &mut Numbers) -> Option<u32> {
        self.spare.pop().or_else(|| {
            let number = (self.count < NUMBERS_PER_FILE).then(|| numbers.take())??;
            self.count += 1;
            Some(number)
        })
    }
}

/// The numbers that a file holds.
#[derive(Default)]
struct FileNumbers {
    mobs: Held,
    surfaces: Held,
}

/// What only a card that is on has.
struct Running {
    fifo: Fifo,
    slots: Vec<CommandBuffer>,
    free: Vec<usize>,
    /// The tables of objects, by type.
    tables: [(u32, Mob); 3],
    /// The card has them, or will before what is queued next.
    tables_set: bool,
}

struct KnownSurface {
    owner: Owner,
    bytes: u64,
}

struct KnownContext {
    owner: Owner,
    /// Its memory and its tables.
    mobs: Vec<u32>,
}

/// The card, off until its first file.
pub struct Card<P> {
    registers: Registers<P>,
    clock: Clock,
    host: Arc<dyn Host>,
    budget: Budget,
    fifo_registers: u32,
    extended_fifo: bool,
    /// The card has [`REG_PITCHLOCK`].
    pitch_lock: bool,
    /// The card has [`REG_TRACES`].
    traces: bool,
    /// The card's FIFO memory, while the card is off.
    fifo: Option<Memory>,
    running: Option<Running>,
    lost: bool,
    queue: VecDeque<Submission>,
    given: u64,
    passed: u64,
    /// The submission that a line of the log already says to be slow.
    stalled: u64,
    mobs: BTreeMap<u32, (Owner, Mob)>,
    surfaces: BTreeMap<u32, KnownSurface>,
    contexts: BTreeMap<u32, KnownContext>,
    mob_numbers: Numbers,
    surface_numbers: Numbers,
    context_numbers: Numbers,
    held: BTreeMap<Owner, FileNumbers>,
    used: Budget,
}

/// The words of a command: its number, its size, its body.
fn command<const WORDS: usize>(id: u32, body: [u32; WORDS]) -> impl Iterator<Item = u32> {
    [id, WORDS as u32 * 4].into_iter().chain(body)
}

/// The memory of a DX context and its tables, taken before the card's lock.
pub struct ContextMemory(Vec<Mob>);

impl ContextMemory {
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn new(host: &dyn Host) -> Result<Self, NtStatus> {
        let sizes = [DX_CONTEXT_BYTES as u32].into_iter().chain(Table::ALL.into_iter().map(Table::bytes));
        sizes.map(|bytes| Mob::private(host, bytes)).collect::<Result<_, _>>().map(Self)
    }

    fn footprint(&self) -> u64 {
        self.0.iter().map(Mob::footprint).sum()
    }
}

impl<P: Ports> Card<P> {
    /// The card that `registers` reach, off, with `fifo` the memory of its
    /// FIFO.
    pub fn new(
        registers: Registers<P>,
        offer: &Offer,
        fifo: Memory,
        clock: Clock,
        host: Arc<dyn Host>,
        budget: Budget,
    ) -> Self {
        Self {
            registers,
            clock,
            host,
            budget,
            fifo_registers: offer.fifo_registers,
            extended_fifo: offer.has(CAP_EXTENDED_FIFO),
            pitch_lock: offer.has(CAP_PITCHLOCK),
            traces: offer.has(CAP_TRACES),
            fifo: Some(fifo),
            running: None,
            lost: false,
            queue: VecDeque::new(),
            given: 0,
            passed: 0,
            stalled: 0,
            mobs: BTreeMap::new(),
            surfaces: BTreeMap::new(),
            contexts: BTreeMap::new(),
            mob_numbers: Numbers::new(MOBS),
            surface_numbers: Numbers::new(SURFACES),
            context_numbers: Numbers::new(CONTEXTS),
            held: BTreeMap::new(),
            used: Budget { memory: 0, surfaces: 0 },
        }
    }

    pub fn budget(&self) -> Budget {
        self.budget
    }

    pub fn is_on(&self) -> bool {
        self.running.is_some()
    }

    /// Its state is unknown: nothing more goes through it.
    pub fn is_lost(&self) -> bool {
        self.lost
    }

    /// Something is on its way through the card.
    pub fn is_busy(&self) -> bool {
        !self.lost && !self.queue.is_empty()
    }

    /// The last fence passed.
    pub fn passed(&self) -> u64 {
        self.passed
    }

    /// The 3D capabilities by index, those that the kernel does not let
    /// through at 0: shader models 4.1 and 5, surfaces of several samples.
    pub fn capabilities(&mut self) -> Vec<u32> {
        (0..DEVCAP_MAX)
            .map(|index| match index {
                DEVCAP_SM41 | DEVCAP_SM5 => 0,
                index if DEVCAP_MULTISAMPLE.contains(&index) => 0,
                DEVCAP_MAX_CONTEXT_IDS => CONTEXTS - 1,
                DEVCAP_MAX_SURFACE_IDS => SURFACES - 1,
                index => {
                    let value = self.registers.device_capability(index);
                    let format = DEVCAP_DXFMT.iter().any(|formats| formats.contains(&index));
                    value & if format { !DXFMT_MULTISAMPLE } else { !0 }
                }
            })
            .collect()
    }

    // ── On and off ──────────────────────────────────────────────────────────

    /// Turns the card on for its first file, or keeps it on for another. The
    /// display goes on as before: the card shows its framebuffer, where the
    /// display driver draws.
    ///
    /// # Errors
    /// `STATUS_INSUFFICIENT_RESOURCES` without the memory it takes, the card
    /// still off; `STATUS_IO_DEVICE_ERROR` if the card is lost.
    pub fn turn_on(&mut self) -> Result<(), NtStatus> {
        if self.lost {
            return Err(STATUS_IO_DEVICE_ERROR);
        }
        if self.running.is_none() {
            self.start()?;
        }
        if self.running.as_ref().is_some_and(|running| !running.tables_set) {
            self.set_tables(true);
        }
        Ok(())
    }

    fn start(&mut self) -> Result<(), NtStatus> {
        let host = self.host.clone();
        let mut slots = Vec::new();
        while let Some(memory) = (slots.len() < SLOTS).then(|| host.block(SLOT_BYTES)).flatten() {
            slots.push(CommandBuffer::new(memory));
        }
        if slots.is_empty() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let table = |kind, entries, entry_bytes| Mob::private(&*host, entries * entry_bytes).map(|mob| (kind, mob));
        let tables = [
            table(OTABLE_MOB, MOBS, OTABLE_MOB_ENTRY_BYTES)?,
            table(OTABLE_SURFACE, SURFACES, OTABLE_SURFACE_ENTRY_BYTES)?,
            table(OTABLE_DXCONTEXT, CONTEXTS, OTABLE_DXCONTEXT_ENTRY_BYTES)?,
        ];
        let Some(fifo) = self.fifo.take() else { return Err(STATUS_IO_DEVICE_ERROR) };
        // Written even if they don't change: the card has a screen once its
        // three registers are.
        let [width, height, depth, line] = [REG_WIDTH, REG_HEIGHT, REG_BITS_PER_PIXEL, REG_BYTES_PER_LINE]
            .map(|register| self.registers.read(register));
        self.show(width, height, depth, line);
        host.switch(&mut || self.registers.write(REG_ENABLE, 1));
        let fifo = match Fifo::new(fifo, self.fifo_registers, self.extended_fifo) {
            Ok(fifo) => fifo,
            Err(error) => {
                self.lose(error);
                return Err(STATUS_IO_DEVICE_ERROR);
            }
        };
        self.registers.write(REG_CONFIG_DONE, 1);
        // win32k goes on drawing in the framebuffer, and does not tell the
        // card where: the card has to watch.
        if self.traces {
            self.registers.write(REG_TRACES, 1);
        }
        let free = (0..slots.len()).rev().collect();
        let running = self.running.insert(Running { fifo, slots, free, tables, tables_set: false });
        let started = running
            .fifo
            .drain(&mut self.registers, self.clock, TIMEOUT)
            .and_then(|()| device_command(running, &mut self.registers, self.clock, 1));
        // From here on the card may have the address of a buffer: a failure
        // keeps them all.
        started.map_err(|error| {
            self.lose(error);
            STATUS_IO_DEVICE_ERROR
        })
    }

    /// One step towards turning the card off, when no file is open: it gives
    /// its tables back, then, called again once it did, it goes off and all
    /// its memory goes back to Mm.
    pub fn turn_off(&mut self) {
        if self.lost || !self.queue.is_empty() {
            return;
        }
        let Some(running) = &mut self.running else { return };
        if running.tables_set {
            self.set_tables(false);
            return;
        }
        let stopped = device_command(running, &mut self.registers, self.clock, 0);
        let drained = stopped.and_then(|()| running.fifo.drain(&mut self.registers, self.clock, TIMEOUT));
        if let Err(error) = drained {
            return self.lose(error);
        }
        self.registers.write(REG_CONFIG_DONE, 0);
        self.host.clone().switch(&mut || self.registers.write(REG_ENABLE, 0));
        self.fifo = self.running.take().map(|running| running.fifo.release());
    }

    /// The display driver changed the mode of the screen: the card shows its
    /// framebuffer in the mode of its own registers. The lines of the display
    /// driver are as wide as the mode, 4 bytes per pixel.
    pub fn set_mode(&mut self, width: u32, height: u32) {
        if self.running.is_some() {
            self.show(width, height, 32, width * 4);
        }
    }

    /// The mode in which the card shows its framebuffer, `line` bytes per
    /// line. VirtualBox locks the size of a line it finds when the card comes
    /// on, and keeps it in the next modes unless it is told another, before
    /// the width.
    fn show(&mut self, width: u32, height: u32, depth: u32, line: u32) {
        if self.pitch_lock {
            self.registers.write(REG_PITCHLOCK, line);
        }
        for (register, value) in [(REG_WIDTH, width), (REG_HEIGHT, height), (REG_BITS_PER_PIXEL, depth)] {
            self.registers.write(register, value);
        }
    }

    /// Gives the card its tables of objects, empty, or takes them back.
    fn set_tables(&mut self, set: bool) {
        let Some(running) = &mut self.running else { return };
        running.tables_set = set;
        let commands: Vec<[u32; 6]> = running
            .tables
            .iter()
            .map(|(kind, mob)| {
                let [low, high] = mob.base();
                if set {
                    [*kind, low, high, mob.bytes(), 0, mob.format()]
                } else {
                    [*kind, 0, 0, 0, 0, INVALID_ID]
                }
            })
            .collect();
        for body in commands {
            self.kernel(command(CMD_SET_OTABLE_BASE64, body), None);
        }
    }

    // ── The queue ───────────────────────────────────────────────────────────

    /// Queues commands of the kernel's, and what the card no longer knows
    /// after them.
    fn kernel(&mut self, words: impl IntoIterator<Item = u32>, gone: Option<Gone>) {
        let joins = self.queue.back().is_some_and(|last| {
            last.origin.is_none() && last.progress == Progress::Waiting && last.words.len() < KERNEL_WORDS
        });
        if !joins {
            self.push(None, None, Vec::new());
        }
        if let Some(last) = self.queue.back_mut() {
            last.words.extend(words);
            last.gone.extend(gone);
        }
    }

    fn push(&mut self, origin: Option<Owner>, context: Option<u32>, words: Vec<u32>) -> u64 {
        self.given += 1;
        let (fence, progress) = (self.given, Progress::Waiting);
        self.queue.push_back(Submission { fence, origin, context, words, gone: Vec::new(), progress });
        fence
    }

    /// Queues the commands of `owner`: their fence, and the buffers they put
    /// out of use. Of a process, only what the verifier passed comes here.
    pub fn execute(&mut self, owner: Owner, commands: Verified) -> (u64, Vec<Arc<Buffer>>) {
        let (words, context, released) = commands.into_parts();
        (self.push(Some(owner), context, words), released)
    }

    /// The fences of `owner` that are not passed, from the first.
    pub fn unpassed(&self, owner: Owner) -> impl DoubleEndedIterator<Item = u64> + '_ {
        self.queue.iter().filter(move |s| s.origin == Some(owner)).map(|s| s.fence)
    }

    /// Takes note of what the card has done and gives it what waits; the files
    /// whose commands it refused.
    pub fn pump(&mut self) -> Vec<Owner> {
        let mut refused = Vec::new();
        while let Some(done) = self.next_done() {
            let Some(submission) = self.queue.pop_front() else { break };
            match (done, submission.origin) {
                (Ok(()), _) => {}
                (Err(Error::Command { id, offset }), Some(owner)) => {
                    log::warn!("vmsvga: the card refused command {id} at offset {offset} of file {owner}");
                    refused.push(owner);
                }
                (Err(error), _) => {
                    // What it says is gone may not be: it stays.
                    self.queue.push_front(submission);
                    self.lose(error);
                    return refused;
                }
            }
            if let (Progress::Sent { slot, .. }, Some(running)) = (submission.progress, &mut self.running) {
                running.free.push(slot);
            }
            self.passed = submission.fence;
            for gone in submission.gone {
                self.give_back(gone);
            }
        }
        self.send();
        refused
    }

    /// How the first submission of the queue ended; `None` if it did not.
    fn next_done(&mut self) -> Option<Result<(), Error>> {
        if self.lost {
            return None;
        }
        let first = self.queue.front()?;
        match first.progress {
            Progress::Waiting => first.words.is_empty().then_some(Ok(())),
            Progress::Sent { slot, at } => {
                let status = self.running.as_ref()?.slots[slot].status();
                if status.is_none() && self.stalled != first.fence && (self.clock)() > at + STALL {
                    self.stalled = first.fence;
                    log::warn!("vmsvga: the card has been on fence {} for more than 10 s", first.fence);
                }
                status
            }
        }
    }

    /// Gives the card what waits, in order, as long as there is a buffer.
    fn send(&mut self) {
        if self.lost {
            return;
        }
        let Some(running) = &mut self.running else { return };
        let at = (self.clock)();
        let waiting = self.queue.iter_mut().filter(|s| s.progress == Progress::Waiting && !s.words.is_empty());
        for submission in waiting {
            let Some(slot) = running.free.pop() else { return };
            let words = mem::take(&mut submission.words);
            submission.progress = Progress::Sent { slot, at };
            let sent = running.slots[slot].submit(&mut self.registers, CB_CONTEXT_0, submission.context, &words);
            if let Err(error) = sent {
                return self.lose(error);
            }
        }
    }

    fn lose(&mut self, error: Error) {
        self.lost = true;
        log::error!("vmsvga: the card is lost until the next boot: {error}");
    }

    fn give_back(&mut self, gone: Gone) {
        match gone {
            Gone::Mob { owner, id, mob } => {
                self.used.memory -= mob.footprint();
                if let Some(held) = self.held.get_mut(&owner) {
                    held.mobs.spare.push(id);
                }
            }
            Gone::Surface { owner, id, bytes } => {
                self.used.surfaces -= bytes;
                if let Some(held) = self.held.get_mut(&owner) {
                    held.surfaces.spare.push(id);
                }
            }
            Gone::Context { id } => self.context_numbers.free.push(id),
            Gone::Owner(owner) => {
                if let Some(held) = self.held.remove(&owner) {
                    self.mob_numbers.free.extend(held.mobs.spare);
                    self.surface_numbers.free.extend(held.surfaces.spare);
                }
            }
        }
    }

    // ── The objects ─────────────────────────────────────────────────────────

    /// Is there room for `bytes` more of the guest's memory?
    ///
    /// # Errors
    /// `STATUS_NO_MEMORY`.
    pub fn room(&self, bytes: u64) -> Result<(), NtStatus> {
        let fits = self.used.memory.checked_add(bytes).is_some_and(|total| total <= self.budget.memory);
        fits.then_some(()).ok_or(STATUS_NO_MEMORY)
    }

    fn mob_number(&mut self, owner: Owner) -> Option<u32> {
        self.held.entry(owner).or_default().mobs.take(&mut self.mob_numbers)
    }

    /// Makes `mob` known to the card; its number.
    ///
    /// # Errors
    /// `STATUS_NO_MEMORY` over the budget, `STATUS_INSUFFICIENT_RESOURCES`
    /// without a number left.
    pub fn add_buffer(&mut self, owner: Owner, mob: Mob) -> Result<u32, NtStatus> {
        self.room(mob.footprint())?;
        let id = self.mob_number(owner).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        self.define_mob(owner, id, mob);
        Ok(id)
    }

    fn define_mob(&mut self, owner: Owner, id: u32, mob: Mob) {
        let [low, high] = mob.base();
        self.kernel(command(CMD_DEFINE_GB_MOB64, [id, mob.format(), low, high, mob.bytes()]), None);
        self.used.memory += mob.footprint();
        self.mobs.insert(id, (owner, mob));
    }

    /// Takes the memory object back from the card, after all that is queued.
    pub fn destroy_buffer(&mut self, id: u32) {
        // Lost, the card may still use it.
        if self.lost {
            return;
        }
        if let Some((owner, mob)) = self.mobs.remove(&id) {
            self.kernel(command(CMD_DESTROY_GB_MOB, [id]), Some(Gone::Mob { owner, id, mob }));
        }
    }

    /// A surface of `shape`, without content; its number.
    ///
    /// # Errors
    /// As [`Self::add_buffer`].
    pub fn add_surface(&mut self, owner: Owner, shape: &Shape) -> Result<u32, NtStatus> {
        let bytes = u64::from(shape.bytes());
        if self.used.surfaces + bytes > self.budget.surfaces {
            return Err(STATUS_NO_MEMORY);
        }
        let held = &mut self.held.entry(owner).or_default().surfaces;
        let id = held.take(&mut self.surface_numbers).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        let d = shape.description();
        let [width, height, depth] = d.size;
        let body = [id, d.flags, d.format, d.levels, 0, 0, width, height, depth, d.layers, 0];
        self.kernel(command(CMD_DEFINE_GB_SURFACE_V2, body), None);
        self.used.surfaces += bytes;
        self.surfaces.insert(id, KnownSurface { owner, bytes });
        Ok(id)
    }

    pub fn destroy_surface(&mut self, id: u32) {
        if self.lost {
            return;
        }
        if let Some(KnownSurface { owner, bytes }) = self.surfaces.remove(&id) {
            self.kernel(command(CMD_DESTROY_GB_SURFACE, [id]), Some(Gone::Surface { owner, id, bytes }));
        }
    }

    /// A DX context with its tables, empty; its number.
    ///
    /// # Errors
    /// As [`Self::add_buffer`].
    pub fn add_context(&mut self, owner: Owner, memory: ContextMemory) -> Result<u32, NtStatus> {
        self.room(memory.footprint())?;
        let mut ids = Vec::new();
        for _ in &memory.0 {
            ids.extend(self.mob_number(owner));
        }
        let context = if ids.len() == memory.0.len() { self.context_numbers.take() } else { None };
        let Some(context) = context else {
            // Never told to the card: the file may take them for something
            // else.
            self.held.entry(owner).or_default().mobs.spare.extend(ids);
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        for (&id, mob) in ids.iter().zip(memory.0) {
            self.define_mob(owner, id, mob);
        }
        self.kernel(command(CMD_DX_DEFINE_CONTEXT, [context]), None);
        self.kernel(command(CMD_DX_BIND_CONTEXT, [context, ids[0], 0]), None);
        for (table, &id) in Table::ALL.into_iter().zip(&ids[1..]) {
            self.kernel(command(CMD_DX_SET_COTABLE, [context, id, table as u32, 0]), None);
        }
        self.contexts.insert(context, KnownContext { owner, mobs: ids });
        Ok(context)
    }

    pub fn destroy_context(&mut self, id: u32) {
        if self.lost {
            return;
        }
        if let Some(context) = self.contexts.remove(&id) {
            self.kernel(command(CMD_DX_DESTROY_CONTEXT, [id]), Some(Gone::Context { id }));
            for mob in context.mobs {
                self.destroy_buffer(mob);
            }
        }
    }

    /// How many contexts `owner` has.
    pub fn contexts(&self, owner: Owner) -> usize {
        self.contexts.values().filter(|context| context.owner == owner).count()
    }

    /// Takes all that `owner` has back from the card. Its commands that the
    /// card does not have yet never go to it.
    pub fn close(&mut self, owner: Owner) {
        if self.lost {
            return;
        }
        for submission in &mut self.queue {
            if submission.origin == Some(owner) && submission.progress == Progress::Waiting {
                submission.words = Vec::new();
            }
        }
        let contexts: Vec<u32> = self.contexts.iter().filter(|(_, c)| c.owner == owner).map(|(&id, _)| id).collect();
        contexts.into_iter().for_each(|id| self.destroy_context(id));
        let surfaces: Vec<u32> = self.surfaces.iter().filter(|(_, s)| s.owner == owner).map(|(&id, _)| id).collect();
        surfaces.into_iter().for_each(|id| self.destroy_surface(id));
        let mobs: Vec<u32> = self.mobs.iter().filter(|(_, (of, _))| *of == owner).map(|(&id, _)| id).collect();
        mobs.into_iter().for_each(|id| self.destroy_buffer(id));
        self.kernel([], Some(Gone::Owner(owner)));
    }

    /// Leaves the card numbers for `most` contexts only.
    #[cfg(test)]
    pub fn limit_contexts(&mut self, most: u32) {
        self.context_numbers.limit = most + 1;
    }

    /// The memory objects, surfaces and contexts that have a number, and what
    /// all the objects take.
    #[cfg(test)]
    pub fn census(&self) -> ([usize; 3], Budget) {
        ([&self.mob_numbers, &self.surface_numbers, &self.context_numbers].map(Numbers::taken), self.used)
    }
}

/// Starts (1) or stops (0) the context 0 of command buffers, which the card
/// does as it is told.
fn device_command<P: Ports>(
    running: &mut Running,
    registers: &mut Registers<P>,
    clock: Clock,
    start: u32,
) -> Result<(), Error> {
    let buffer = running.free.last().and_then(|&slot| running.slots.get_mut(slot)).ok_or(Error::FifoFull)?;
    buffer.submit(registers, CB_CONTEXT_DEVICE, None, &[DC_CMD_START_STOP_CONTEXT, start, CB_CONTEXT_0])?;
    buffer.wait(clock, TIMEOUT)
}
