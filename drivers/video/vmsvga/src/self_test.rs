//! L'auto-test de la carte (feature `self-test`) : une suite d'étapes, chacune
//! avec un résultat qu'on relit, de la file de commandes au triangle, puis la
//! mesure de ce que coûtent un accès, une soumission et une relecture.
//!
//! 1. [`Bench::start`] : la carte prend la file posée par le pilote.
//! 2. [`Bench::copy_rectangle`] (2D) : la carte copie un rectangle de son
//!    framebuffer.
//! 3. [`Bench::fence`] : elle passe une barrière de la file.
//! 4. [`Bench::start_context`] : elle traite un tampon de commandes.
//! 5. [`Bench::round_trip`] : une surface prend son contenu de la mémoire du
//!    système et l'y rend, ce qui montre que ses tables d'objets, dont les
//!    commandes n'annoncent pas leurs échecs, sont les bonnes.
//! 6. [`Bench::clear`] : elle efface la surface, par un contexte DX.
//! 7. [`Bench::draw`] : elle y dessine le triangle.
//!
//! Avant chaque relecture, la mémoire de la surface reçoit un motif
//! ([`SENTINEL`]) : une relecture qui n'a pas eu lieu se voit.
//!
//! # IRQL
//! PASSIVE_LEVEL, au démarrage : les attentes tournent, et la mémoire de la
//! carte est prise pour toujours.

use core::fmt;

use crate::command_buffer::CommandBuffer;
use crate::commands::{Commands, Element};
use crate::fifo::Fifo;
use crate::memory::{Memory, PAGE_SIZE};
use crate::registers::{Offer, Ports, Registers};
use crate::triangle::{self, Drawn, Mismatch, BACKGROUND, SIZE, STRIDE, VERTICES};
use crate::vmware::d3::*;
use crate::vmware::*;
use crate::{shader, Clock, Error};

/// The longest wait for the card: 5 s, in 100 ns.
const TIMEOUT: u64 = 50_000_000;
/// What the surface's memory holds before the card writes it.
const SENTINEL: u32 = 0xA5A5_A5A5;

/// The size of the second surface, for the measures: a game's screen.
const SCREEN: (u32, u32) = (800, 600);

const COMMAND_PAGES: usize = 16;
const CONTEXT_PAGES: usize = DX_CONTEXT_BYTES / PAGE_SIZE;
const TARGET_PAGES: usize = (SIZE * SIZE * 4) as usize / PAGE_SIZE;
const SCREEN_PAGES: usize = ((SCREEN.0 * SCREEN.1 * 4) as usize).div_ceil(PAGE_SIZE);
/// The memory the bench takes: the commands, the tables of objects and the
/// DX context's, the context, the vertices and shaders, the two surfaces.
pub const PAGES: usize =
    COMMAND_PAGES + OTABLE_TYPES as usize + COTABLE_TYPES as usize + CONTEXT_PAGES + 1 + TARGET_PAGES + SCREEN_PAGES;

// The numbers of the objects: none is 0, so that a field the card reads as 0
// does not name one.
const MOB_CONTEXT: u32 = 1;
const MOB_DATA: u32 = 2;
const MOB_TARGET: u32 = 3;
const MOB_SCREEN: u32 = 4;
/// The first of the DX context's tables.
const MOB_TABLES: u32 = 5;
const TARGET: u32 = 1;
const VERTEX_SURFACE: u32 = 2;
const SCREEN_SURFACE: u32 = 3;
const DX_CONTEXT: u32 = 1;
const TARGET_VIEW: u32 = 1;
const SCREEN_VIEW: u32 = 2;
/// The layout and the states have the same number, in tables of their own.
const STATE: u32 = 1;
const VERTEX_SHADER: u32 = 1;
const PIXEL_SHADER: u32 = 2;

/// Where the shaders are in the page of data, after the vertices.
const VERTEX_SHADER_AT: usize = 1024;
const PIXEL_SHADER_AT: usize = 2048;

/// Why a step failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Card(Error),
    /// Pixels read back are not those expected.
    Pixels(Mismatch),
    /// A word that made the round trip: its index, what came back, what went.
    Word {
        index: usize,
        found: u32,
        expected: u32,
    },
    /// The mode does not suit the rectangle: its bits per pixel, its words per
    /// line.
    Mode {
        depth: u32,
        pitch: usize,
    },
    /// The triangle's check passes on an image without a triangle.
    BlindCheck,
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Card(error)
    }
}

impl From<Mismatch> for Failure {
    fn from(mismatch: Mismatch) -> Self {
        Self::Pixels(mismatch)
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Card(error) => error.fmt(f),
            Self::Pixels(mismatch) => mismatch.fmt(f),
            Self::Word { index, found, expected } => {
                write!(f, "word {index} came back {found:#010x} instead of {expected:#010x}")
            }
            Self::Mode { depth, pitch } => write!(f, "a mode of {depth} bits per pixel, {pitch} words per line"),
            Self::BlindCheck => f.write_str("the check of the triangle passes without a triangle"),
        }
    }
}

/// What something costs, in units of 100 ns, over [`ROUNDS`] times. Under a
/// host's hypervisor the average says little: one access to a port in a run
/// takes ten times another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cost {
    pub least: u64,
    pub median: u64,
    pub most: u64,
}

impl Cost {
    fn of(mut samples: [u64; ROUNDS]) -> Self {
        samples.sort_unstable();
        Self { least: samples[0], median: samples[ROUNDS / 2], most: samples[ROUNDS - 1] }
    }
}

impl fmt::Display for Cost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let us = |units: u64| (units / 10, units % 10);
        let (median, least, most) = (us(self.median), us(self.least), us(self.most));
        write!(f, "{}.{} us ({}.{} to {}.{})", median.0, median.1, least.0, least.1, most.0, most.1)
    }
}

/// The commands of a long buffer.
const MANY: usize = 1000;
/// The draws of a frame, each with its states and shaders.
const DRAWS: usize = 400;
/// How many times each cost is measured.
const ROUNDS: usize = 100;

/// The card taken by its self-test.
pub struct Bench<P> {
    registers: Registers<P>,
    offer: Offer,
    clock: Clock,
    fifo: Fifo,
    buffer: CommandBuffer,
    object_tables: Memory,
    context_tables: Memory,
    context: Memory,
    data: Memory,
    target: Memory,
    screen: Memory,
}

impl<P: Ports> Bench<P> {
    /// Turns the card on in the mode the VGA shows, with a FIFO laid out in
    /// `fifo`, the card's FIFO memory. `memory` has [`PAGES`] pages.
    ///
    /// The mode is written even if it doesn't change: the card has a screen,
    /// which the 2D commands need, once its three registers are.
    ///
    /// From there on the display is the card's, until [`Self::stop`].
    pub fn start(
        mut registers: Registers<P>,
        offer: Offer,
        fifo: Memory,
        mut memory: Memory,
        clock: Clock,
    ) -> Result<Self, Error> {
        let mode = [REG_WIDTH, REG_HEIGHT, REG_BITS_PER_PIXEL].map(|register| (register, registers.read(register)));
        for (register, value) in mode {
            registers.write(register, value);
        }
        registers.write(REG_ENABLE, 1);
        let fifo = Fifo::new(fifo, offer.fifo_registers, offer.has(CAP_EXTENDED_FIFO))?;
        registers.write(REG_CONFIG_DONE, 1);
        fifo.drain(&mut registers, clock, TIMEOUT)?;
        let mut pages = |count: usize| memory.take(count * PAGE_SIZE);
        Ok(Self {
            registers,
            offer,
            clock,
            fifo,
            buffer: CommandBuffer::new(pages(COMMAND_PAGES)),
            object_tables: pages(OTABLE_TYPES as usize),
            context_tables: pages(COTABLE_TYPES as usize),
            context: pages(CONTEXT_PAGES),
            data: pages(1),
            target: pages(TARGET_PAGES),
            screen: pages(SCREEN_PAGES),
        })
    }

    /// Gives the display back to the VGA.
    pub fn stop(mut self) -> Result<(), Error> {
        let drained = self.fifo.drain(&mut self.registers, self.clock, TIMEOUT);
        self.registers.write(REG_CONFIG_DONE, 0);
        self.registers.write(REG_ENABLE, 0);
        drained
    }

    pub fn offer(&self) -> &Offer {
        &self.offer
    }

    /// A fence through the FIFO.
    pub fn fence(&mut self) -> Result<u32, Error> {
        let fence = self.fifo.push_fence()?;
        self.fifo.ring(&mut self.registers);
        self.fifo.wait_fence(fence, self.clock, TIMEOUT)?;
        Ok(fence)
    }

    /// The card copies a rectangle of 64 by 32 pixels at the top left of its
    /// `framebuffer` to its right; the pixels are compared. With
    /// [`CAP_RECT_COPY`], in a mode of 32 bits per pixel.
    pub fn copy_rectangle(&mut self, framebuffer: &mut Memory) -> Result<(), Failure> {
        const WIDTH: usize = 64;
        const HEIGHT: usize = 32;
        let depth = self.registers.read(REG_BITS_PER_PIXEL);
        let pitch = self.registers.read(REG_BYTES_PER_LINE) as usize / 4;
        if depth != 32 || pitch < 2 * WIDTH || framebuffer.words() < HEIGHT * pitch {
            return Err(Failure::Mode { depth, pitch });
        }
        for y in 0..HEIGHT {
            for x in 0..WIDTH {
                framebuffer.write(y * pitch + x, pattern(y * WIDTH + x));
                framebuffer.write(y * pitch + WIDTH + x, SENTINEL);
            }
        }
        self.fifo.push(&[CMD_RECT_COPY, 0, 0, WIDTH as u32, 0, WIDTH as u32, HEIGHT as u32])?;
        self.fifo.drain(&mut self.registers, self.clock, TIMEOUT)?;
        for index in 0..WIDTH * HEIGHT {
            let found = framebuffer.read(index / WIDTH * pitch + WIDTH + index % WIDTH);
            if found != pattern(index) {
                return Err(Failure::Word { index, found, expected: pattern(index) });
            }
        }
        Ok(())
    }

    fn run(&mut self, context: u32, dx_context: Option<u32>, commands: &[u32]) -> Result<(), Error> {
        self.buffer.submit(&mut self.registers, context, dx_context, commands)?;
        self.buffer.wait(self.clock, TIMEOUT)
    }

    /// Runs commands of the context 0, with the DX context.
    fn draw_commands(&mut self, commands: &Commands) -> Result<(), Error> {
        self.run(CB_CONTEXT_0, Some(DX_CONTEXT), commands.words())
    }

    /// The first command buffer: it starts the context of all the others.
    pub fn start_context(&mut self) -> Result<(), Error> {
        self.run(CB_CONTEXT_DEVICE, None, &[DC_CMD_START_STOP_CONTEXT, 1, CB_CONTEXT_0])?;
        self.run(CB_CONTEXT_0, None, Commands::new().nop().words())
    }

    /// The tables of objects, then the surface: its content goes from memory
    /// to the card and back.
    pub fn round_trip(&mut self) -> Result<(), Failure> {
        let mut commands = Commands::new();
        for table in 0..OTABLE_TYPES {
            commands.set_object_table(table, &page(&self.object_tables, table));
        }
        commands
            .define_mob(MOB_TARGET, &self.target)
            .define_target(TARGET, SIZE, SIZE)
            .bind_surface(TARGET, MOB_TARGET)
            .update_surface(TARGET);
        for index in 0..self.target.words() {
            self.target.write(index, pattern(index));
        }
        self.run(CB_CONTEXT_0, None, commands.words())?;
        self.target.fill(SENTINEL);
        self.run(CB_CONTEXT_0, None, Commands::new().read_back_surface(TARGET).words())?;
        for index in 0..self.target.words() {
            let (found, expected) = (self.target.read(index), pattern(index));
            if found != expected {
                return Err(Failure::Word { index, found, expected });
            }
        }
        Ok(())
    }

    /// The DX context and its tables, a view of the surface; the card clears
    /// it.
    pub fn clear(&mut self) -> Result<(), Failure> {
        let mut commands = Commands::new();
        commands.define_mob(MOB_CONTEXT, &self.context).define_context(DX_CONTEXT, MOB_CONTEXT);
        for table in 0..COTABLE_TYPES {
            commands.define_mob(MOB_TABLES + table, &page(&self.context_tables, table)).set_context_table(
                DX_CONTEXT,
                table,
                MOB_TABLES + table,
            );
        }
        self.run(CB_CONTEXT_0, None, commands.words())?;
        let mut commands = Commands::new();
        commands
            .define_target_view(TARGET_VIEW, TARGET)
            .clear_target(TARGET_VIEW, BACKGROUND)
            .read_back_surface(TARGET);
        self.target.fill(SENTINEL);
        self.draw_commands(&commands)?;
        triangle::check_cleared(|x, y| self.pixel(x, y))?;
        // The check that follows must see that nothing is drawn yet.
        match triangle::check_drawn(|x, y| self.pixel(x, y)) {
            Err(_) => Ok(()),
            Ok(_) => Err(Failure::BlindCheck),
        }
    }

    /// The vertices, the shaders and the states; the card draws the triangle.
    pub fn draw(&mut self) -> Result<Drawn, Failure> {
        for (index, value) in VERTICES.iter().enumerate() {
            self.data.write(index, value.to_bits());
        }
        self.data.write_all(VERTEX_SHADER_AT / 4, &shader::VERTEX);
        self.data.write_all(PIXEL_SHADER_AT / 4, &shader::PIXEL);
        let bytes = |words: usize| words as u32 * 4;
        let mut commands = Commands::new();
        commands
            .define_mob(MOB_DATA, &self.data)
            .define_vertices(VERTEX_SURFACE, PAGE_SIZE as u32)
            .bind_surface(VERTEX_SURFACE, MOB_DATA)
            .update_surface(VERTEX_SURFACE);
        self.run(CB_CONTEXT_0, None, commands.words())?;
        let float4 = |offset, register| Element { offset, format: FORMAT_R32G32B32A32_FLOAT, register };
        let mut commands = Commands::new();
        commands
            .define_shader(
                DX_CONTEXT,
                VERTEX_SHADER,
                SHADERTYPE_VS,
                MOB_DATA,
                VERTEX_SHADER_AT as u32,
                bytes(shader::VERTEX.len()),
            )
            .define_shader(
                DX_CONTEXT,
                PIXEL_SHADER,
                SHADERTYPE_PS,
                MOB_DATA,
                PIXEL_SHADER_AT as u32,
                bytes(shader::PIXEL.len()),
            )
            .define_layout(STATE, &[float4(0, 0), float4(16, 1)])
            .define_opaque_blend(STATE)
            .define_no_depth(STATE)
            .define_fill(STATE);
        self.draw_commands(&commands)?;
        let mut commands = Commands::new();
        triangle_commands(&mut commands, TARGET_VIEW, (SIZE as f32, SIZE as f32)).read_back_surface(TARGET);
        self.target.fill(SENTINEL);
        self.draw_commands(&commands)?;
        Ok(triangle::check_drawn(|x, y| self.pixel(x, y))?)
    }

    /// The pixel (x, y) of the surface, as last read back.
    pub fn pixel(&self, x: u32, y: u32) -> u32 {
        self.target.read((y * SIZE + x) as usize)
    }

    /// Times `work`, [`ROUNDS`] times.
    fn time(&mut self, mut work: impl FnMut(&mut Self) -> Result<(), Error>) -> Result<Cost, Error> {
        let mut samples = [0; ROUNDS];
        for sample in &mut samples {
            let start = (self.clock)();
            work(self)?;
            *sample = (self.clock)() - start;
        }
        Ok(Cost::of(samples))
    }

    /// Times the submission of `commands`: until the ports return, until the
    /// card is done. With `whole`, each writes the four ports, as if another
    /// register had been used and the address had another high half.
    fn time_submission(&mut self, commands: &[u32], whole: bool) -> Result<(Cost, Cost), Error> {
        let (mut returned, mut done) = ([0; ROUNDS], [0; ROUNDS]);
        for (returned, done) in returned.iter_mut().zip(&mut done) {
            if whole {
                self.registers.forget();
            }
            let start = (self.clock)();
            self.buffer.submit(&mut self.registers, CB_CONTEXT_0, None, commands)?;
            *returned = (self.clock)() - start;
            self.buffer.wait(self.clock, TIMEOUT)?;
            *done = (self.clock)() - start;
        }
        Ok((Cost::of(returned), Cost::of(done)))
    }

    /// The costs that the next steps depend on, once the triangle is drawn;
    /// each goes to `report`.
    pub fn measure(&mut self, mut report: impl FnMut(&'static str, Cost)) -> Result<(), Error> {
        report("reading the clock", self.time(|_| Ok(()))?);
        self.registers.read(REG_VRAM_SIZE);
        let read = self.time(|bench| {
            bench.registers.read(REG_VRAM_SIZE);
            Ok(())
        })?;
        report("a read of a register, 1 access", read);
        report("a fence through the FIFO, 1 access", self.time(|bench| bench.fence().map(|_| ()))?);

        let mut commands = Commands::new();
        commands.nop();
        let (returned, done) = self.time_submission(commands.words(), true)?;
        report("a submission of 1 command in 4 accesses, until the ports return", returned);
        report("a submission of 1 command in 4 accesses, until its status", done);
        let (returned, done) = self.time_submission(commands.words(), false)?;
        report("a submission of 1 command in 1 access, until the port returns", returned);
        report("a submission of 1 command in 1 access, until its status", done);
        for _ in 1..MANY {
            commands.nop();
        }
        let (returned, done) = self.time_submission(commands.words(), false)?;
        report("a submission of 1000 commands in 1 access, until the port returns", returned);
        report("a submission of 1000 commands in 1 access, until its status", done);

        let mut commands = Commands::new();
        commands
            .define_mob(MOB_SCREEN, &self.screen)
            .define_target(SCREEN_SURFACE, SCREEN.0, SCREEN.1)
            .bind_surface(SCREEN_SURFACE, MOB_SCREEN)
            .define_target_view(SCREEN_VIEW, SCREEN_SURFACE);
        self.draw_commands(&commands)?;
        let size = (SCREEN.0 as f32, SCREEN.1 as f32);
        let mut commands = Commands::new();
        triangle_commands(&mut commands, SCREEN_VIEW, size);
        report("1 draw on 800x600", self.time(|bench| bench.draw_commands(&commands))?);
        commands.read_back_surface(SCREEN_SURFACE);
        report("1 draw on 800x600, its pixels read back", self.time(|bench| bench.draw_commands(&commands))?);
        let mut commands = Commands::new();
        triangle_commands(&mut commands, SCREEN_VIEW, size);
        for _ in 1..DRAWS {
            one_draw(&mut commands);
        }
        commands.read_back_surface(SCREEN_SURFACE);
        let frame = self.time(|bench| bench.draw_commands(&commands))?;
        report("400 draws with their states on 800x600, the pixels read back", frame);
        Ok(())
    }
}

/// The background, then the triangle, in `view`.
fn triangle_commands(commands: &mut Commands, view: u32, (width, height): (f32, f32)) -> &mut Commands {
    commands.clear_target(view, BACKGROUND).set_target(view, width, height);
    one_draw(commands)
}

/// The triangle, with its states and shaders.
fn one_draw(commands: &mut Commands) -> &mut Commands {
    commands
        .set_states(STATE, STATE, STATE)
        .set_shader(SHADERTYPE_VS, VERTEX_SHADER)
        .set_shader(SHADERTYPE_PS, PIXEL_SHADER)
        .set_triangles(STATE, VERTEX_SURFACE, STRIDE)
        .draw(3)
}

/// The page `index` of a block of one page per table.
fn page(tables: &Memory, index: u32) -> Memory {
    tables.window(index as usize * PAGE_SIZE, PAGE_SIZE)
}

/// Words that all differ, and none is the sentinel or 0 in the range used.
fn pattern(index: usize) -> u32 {
    (index as u32 + 1).wrapping_mul(0x9E37_79B1)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn the_pattern_never_repeats_nor_is_the_sentinel() {
        // An odd multiplier: distinct indexes give distinct words.
        let words = (SIZE * SIZE) as usize;
        assert!((0..words).all(|index| pattern(index) != SENTINEL && pattern(index) != 0));
    }

    #[test]
    fn a_cost_is_the_median_between_its_extremes() {
        let mut samples = [100; ROUNDS];
        (samples[3], samples[7]) = (5, 90_000);
        let cost = Cost::of(samples);
        assert_eq!(cost, Cost { least: 5, median: 100, most: 90_000 });
        assert_eq!(std::format!("{cost}"), "10.0 us (0.5 to 9000.0)");
    }

    #[test]
    fn the_shaders_and_the_vertices_do_not_overlap() {
        const { assert!(core::mem::size_of_val(&VERTICES) <= VERTEX_SHADER_AT) };
        const { assert!(VERTEX_SHADER_AT + core::mem::size_of_val(&shader::VERTEX) <= PIXEL_SHADER_AT) };
        const { assert!(PIXEL_SHADER_AT + core::mem::size_of_val(&shader::PIXEL) <= PAGE_SIZE) };
    }
}
