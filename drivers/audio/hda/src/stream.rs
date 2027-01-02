//! La sortie d'un contrôleur et ses voix : les écritures
//! d'IOCTL_KS_WRITE_STREAM de chaque pin ouvert (une voix), mélangées dans
//! l'anneau que le contrôleur lit par DMA, et finies quand leur dernier octet
//! est joué (`docs/compat/m8-son.md`, le troisième et le cinquième pas).
//!
//! **Le bus.** L'anneau joue en 16 bits stéréo, à la fréquence du premier pin
//! ouvert si le convertisseur la joue, à 44,1 kHz sinon ; il la garde tant
//! qu'un pin reste ouvert : le format du convertisseur ne change que DMA
//! arrêté. Le DMA tourne tant qu'une voix est à l'état RUN ; une seconde voix
//! qui passe à RUN ne le relance pas.
//!
//! **Le format d'une voix** (le rôle de `kmixer` aussi). Un pin prend toute
//! fréquence de [`LOWEST_RATE`] à [`HIGHEST_RATE`], en 8 ou 16 bits, mono (joué
//! sur les deux canaux) ou stéréo ; un autre format est refusé à sa création
//! (`STATUS_NO_MATCH`). Les données restent dans leur format jusqu'au mélange.
//! La trame `n` d'une voix sur le bus se tire de ses trames autour de
//! `n * fréquence / fréquence du bus`, par interpolation linéaire, avec une
//! trame de retard sur sa source : elle ne dépend que de `n` et des données,
//! donc jamais du découpage en écritures, et la retirer rend la somme exacte.
//! Une voix à la fréquence du bus passe telle quelle.
//!
//! **Le temps.** Le temps du bus se compte en octets lus par le DMA depuis
//! le démarrage (`played`, tiré de la position de lecture, LPIB), par trames
//! entières. Les données d'une voix vont dans l'anneau à la suite les unes
//! des autres ; après un trou (la voix qui démarre, une écriture en retard),
//! elles vont [`LEAD`] octets devant la lecture, assez pour que le DMA ne les
//! ait pas déjà dépassées (QEMU lit l'anneau chaque milliseconde, 8 Kio au
//! plus d'avance). Une voix qui a encore [`MARGIN`] octets devant la lecture
//! n'a pas de trou. Chaque voix copie jusqu'à un tour d'anneau devant la
//! lecture (743 ms à 44,1 kHz) : c'est ce qui couvre un processeur virtuel
//! arrêté par un hôte chargé. Ce que le DMA a lu est remis à zéro : l'anneau
//! joue du silence là où rien n'est écrit. Les octets de données joués d'une
//! voix (`KSAUDIO_POSITION.PlayOffset`) se tirent de la place de chaque
//! morceau copié dans le temps du bus.
//!
//! **Le mélange** (le rôle de `kmixer` sous XP). Chaque échantillon de
//! l'anneau a sa somme en 32 bits (`sum`) ; l'anneau en reçoit la valeur
//! saturée à 16 bits. La somme se défait exactement : quand une voix
//! s'arrête, est remise à zéro, annulée ou fermée, sa part qui n'est pas
//! encore jouée est retirée de la somme (ses données sont encore dans sa
//! file), et les autres voix restent aux mêmes temps, octet pour octet.
//!
//! **Les états KS**, par voix : seul RUN joue ; PAUSE, ACQUIRE et STOP
//! gardent la file et la position (la pause de waveOut, documentée ainsi) :
//! ce qui a été copié sans être joué revient en file. KSRESET_BEGIN finit
//! les écritures en file (`STATUS_CANCELLED`) et remet la position à 0,
//! comme waveOutReset ; une écriture pendant la remise à zéro finit avec
//! `STATUS_DEVICE_NOT_READY`. Aucune écriture n'échoue dans l'appel : une
//! erreur synchrone fait tourner sans fin le thread de son de `mmebuddy`.
//! Une écriture qui finit au milieu d'une trame est complétée de silence
//! (ses positions comptent ces octets) : l'écriture suivante commence sur
//! une trame, et les canaux restent à leur place.
//!
//! Une écriture finie rend `STATUS_SUCCESS` et 48 (la taille de l'en-tête),
//! sans réécrire l'en-tête : `wdmaud.drv` compte les octets joués par son
//! `DataUsed`.
//!
//! Pas encore : un filtre avant de baisser une fréquence (les aigus d'une
//! voix à 96 kHz se replient), le volume du mixer appliqué aux données.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use abi::ks::{WaveFormat, KSSTATE_RUN, KSSTATE_STOP, KSSTREAM_HEADER_SIZE, WAVE_FORMAT_PCM};
use abi::ntstatus::{
    NtStatus, STATUS_CANCELLED, STATUS_DEVICE_NOT_READY, STATUS_INSUFFICIENT_RESOURCES, STATUS_NO_MATCH, STATUS_SUCCESS,
};
use hal::sync::KSpinLock;
use io_manager::request::{Completed, Deferred, IoEvent, Request};
use ke::dispatcher::IO_SOUND_INCREMENT;

use crate::codec;

/// Les fréquences d'une voix.
pub const LOWEST_RATE: u32 = 4000;
pub const HIGHEST_RATE: u32 = 96_000;

/// La fréquence du bus quand le premier pin en a une que le convertisseur ne
/// joue pas.
const DEFAULT_RATE: u32 = 44_100;

/// L'avance d'une écriture sur la lecture après un trou : 12 Kio (70 ms à
/// 44,1 kHz en stéréo 16 bits) ; QEMU lit environ 6 Kio dès que le flux
/// démarre.
pub const LEAD: u64 = 12 * 1024;

/// Ce qu'il doit rester devant la lecture pour que la suite d'une voix s'y
/// joigne : 1 Kio (5,8 ms), le temps de copier et ce qu'un contrôleur garde
/// dans sa file. Pas plus : `dsound` n'a que 20 Kio en file, et un contrôleur
/// qui lit 16 Kio d'un coup (VirtualBox, avec des descripteurs de 32 Kio)
/// n'en laisse que 4.
const MARGIN: u64 = 1024;

/// Une trame du bus : 16 bits, stéréo.
const BUS_FRAME: u64 = 4;

/// Les trames du bus mélangées d'un coup.
const CHUNK: usize = 256;

/// Les trames d'une voix rassemblées pour [`CHUNK`] trames du bus, et leurs
/// voisines : la place gardée d'avance, le mélange se faisant sous un verrou.
const SCRATCH: usize = CHUNK * HIGHEST_RATE as usize / DEFAULT_RATE as usize + 4;

/// Une trame d'une voix, en 16 bits stéréo.
type Frame = [i16; 2];

/// L'anneau que lit le contrôleur.
pub trait Ring: Send {
    /// Sa taille, en octets (un multiple de 4).
    fn bytes(&self) -> usize;
    /// Où le DMA lit (LPIB), de 0 à [`bytes`](Self::bytes).
    fn position(&mut self) -> usize;
    /// Copie `data` en `offset` (sans dépasser la fin).
    fn write(&mut self, offset: usize, data: &[u8]);
    /// Met `count` octets à zéro en `offset` (sans dépasser la fin).
    fn zero(&mut self, offset: usize, count: usize);
    /// Lance le DMA au début de l'anneau, au format `format` ; il ne
    /// joue que du silence tant que rien n'est écrit.
    fn start(&mut self, format: &WaveFormat) -> Result<(), NtStatus>;
    /// Arrête le DMA.
    fn stop(&mut self);
}

impl<R: Ring + ?Sized> Ring for alloc::boxed::Box<R> {
    fn bytes(&self) -> usize {
        (**self).bytes()
    }
    fn position(&mut self) -> usize {
        (**self).position()
    }
    fn write(&mut self, offset: usize, data: &[u8]) {
        (**self).write(offset, data)
    }
    fn zero(&mut self, offset: usize, count: usize) {
        (**self).zero(offset, count)
    }
    fn start(&mut self, format: &WaveFormat) -> Result<(), NtStatus> {
        (**self).start(format)
    }
    fn stop(&mut self) {
        (**self).stop()
    }
}

/// Une voix : un pin ouvert, de son ouverture à sa fermeture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoiceId(u32);

/// Le format du bus à la fréquence `rate`.
fn bus_format(rate: u32) -> WaveFormat {
    WaveFormat {
        format_tag: WAVE_FORMAT_PCM,
        channels: 2,
        samples_per_sec: rate,
        avg_bytes_per_sec: rate * BUS_FRAME as u32,
        block_align: BUS_FRAME as u16,
        bits_per_sample: 16,
    }
}

/// Un échantillon de la somme, saturé à 16 bits.
fn saturate(sum: i64) -> i16 {
    sum.clamp(i64::from(i16::MIN), i64::from(i16::MAX)) as i16
}

/// Ce que la file d'une voix tient au plus, en octets et en écritures : elle
/// ne se vide pas tant que la voix est arrêtée, et ses données sont dans le
/// pool non paginé. `mmebuddy` a dix écritures de 16 Kio en cours au plus.
const LARGEST_QUEUE: u64 = 4 * 1024 * 1024;
const MOST_WRITES: usize = 1024;

/// Une écriture en file.
struct Write {
    request: Arc<Request>,
    data: Vec<u8>,
    /// Sa place dans les données de la voix (le compte des octets acceptés
    /// avant elle).
    start: u64,
}

impl Write {
    fn end(&self) -> u64 {
        self.start + self.data.len() as u64
    }
}

/// Des trames d'une voix copiées d'un seul tenant dans l'anneau : le temps
/// du bus où elles commencent, le numéro de la première (dans les trames de la
/// voix sur le bus), leur nombre.
#[derive(Clone, Copy, Debug)]
struct Segment {
    time: u64,
    first: u64,
    frames: u64,
}

/// Une voix, sous le verrou de [`Playback`].
struct Voice {
    id: VoiceId,
    format: WaveFormat,
    /// La fréquence du bus, la même tant que la voix est ouverte.
    bus_rate: u32,
    state: u32,
    /// À l'état RUN.
    running: bool,
    /// Entre KSRESET_BEGIN et KSRESET_END.
    resetting: bool,
    /// Le temps du bus où va sa prochaine trame copiée.
    filled: u64,
    segments: VecDeque<Segment>,
    writes: VecDeque<Write>,
    /// La trame de ses données juste avant la première écriture en file (du
    /// silence au début).
    before: Frame,
    /// Octets de données acceptés (WriteOffset), joués (PlayOffset).
    accepted: u64,
    data_played: u64,
    /// Ses trames sur le bus : copiées, jouées.
    copied: u64,
    played: u64,
}

impl Voice {
    fn new(id: VoiceId, format: WaveFormat, bus_rate: u32) -> Self {
        Self {
            id,
            format,
            bus_rate,
            state: KSSTATE_STOP,
            running: false,
            resetting: false,
            filled: 0,
            segments: VecDeque::new(),
            writes: VecDeque::new(),
            before: [0; 2],
            accepted: 0,
            data_played: 0,
            copied: 0,
            played: 0,
        }
    }

    /// Les octets d'une de ses trames.
    fn block(&self) -> u64 {
        u64::from(self.format.channels) * u64::from(self.format.bits_per_sample / 8)
    }

    /// Une de ses trames, de ses octets.
    fn frame(&self, bytes: &[u8]) -> Frame {
        let sample = |channel: usize| match self.format.bits_per_sample {
            8 => i16::from(bytes[channel] ^ 0x80) << 8,
            _ => i16::from_le_bytes([bytes[2 * channel], bytes[2 * channel + 1]]),
        };
        if self.format.channels == 1 {
            [sample(0); 2]
        } else {
            [sample(0), sample(1)]
        }
    }

    /// La trame de ses données que suit sa trame `n` sur le bus, et ce
    /// qu'il reste, en fractions `1 / bus_rate` de trame.
    fn source(&self, n: u64) -> (u64, u64) {
        let (rate, bus) = (u64::from(self.format.samples_per_sec), u64::from(self.bus_rate));
        (n * rate / bus, n * rate % bus)
    }

    /// Ses trames sur le bus que donnent ses données acceptées.
    fn playable(&self) -> u64 {
        let frames = self.accepted / self.block();
        (frames * u64::from(self.bus_rate)).div_ceil(u64::from(self.format.samples_per_sec))
    }

    /// Ses trames `first - 1` à `last` (celle d'avant la première est
    /// [`before`](Self::before) si elle n'est plus en file), à travers ses
    /// écritures, dans `out`.
    fn gather(&self, first: u64, last: u64, out: &mut Vec<Frame>) {
        out.clear();
        let block = self.block();
        let queued = self.writes.front().map_or(first, |write| write.start / block);
        let mut at = match first.checked_sub(1) {
            Some(previous) if previous >= queued => previous,
            _ => {
                out.push(self.before);
                first
            }
        };
        for write in &self.writes {
            let (start, end) = (write.start / block, write.end() / block);
            if at > last {
                break;
            }
            if end <= at {
                continue;
            }
            let upto = end.min(last + 1);
            let bytes = &write.data[((at - start) * block) as usize..((upto - start) * block) as usize];
            out.extend(bytes.chunks_exact(block as usize).map(|bytes| self.frame(bytes)));
            at = upto;
        }
        debug_assert_eq!(out.len() as u64, last + 2 - first, "the data of its segments is queued");
    }

    /// Ses trames sur le bus, `count` à partir de `first`, dans `out`.
    fn render(&self, first: u64, count: usize, scratch: &mut Vec<Frame>, out: &mut [Frame; CHUNK]) {
        let base = self.source(first).0;
        self.gather(base, self.source(first + count as u64 - 1).0, scratch);
        for (k, frame) in out[..count].iter_mut().enumerate() {
            let (at, rest) = self.source(first + k as u64);
            let at = (at - base) as usize;
            let (previous, next) = (scratch[at], scratch[at + 1]);
            *frame = if self.format.samples_per_sec == self.bus_rate {
                next
            } else {
                // In 1/32768: 65535 * 32767 holds in 32 bits.
                let part = ((rest << 15) / u64::from(self.bus_rate)) as i32;
                core::array::from_fn(|channel| {
                    let (from, to) = (i32::from(previous[channel]), i32::from(next[channel]));
                    (from + (((to - from) * part) >> 15)) as i16
                })
            };
        }
    }

    /// Le bus a joué jusqu'à `played` : ses données jouées se comptent, ses
    /// écritures jouées finissent.
    fn account(&mut self, played: u64, done: &mut Deferred) {
        while let Some(segment) = self.segments.front().copied() {
            if played >= segment.time + segment.frames * BUS_FRAME {
                self.played = segment.first + segment.frames;
                self.segments.pop_front();
            } else {
                if played > segment.time {
                    self.played = segment.first + (played - segment.time) / BUS_FRAME;
                }
                break;
            }
        }
        let block = self.block();
        // A rate above the bus's skips frames, past the last one at the end.
        self.data_played = (self.source(self.played).0 * block).min(self.accepted);
        while self.writes.front().is_some_and(|write| write.end() <= self.data_played) {
            let write = self.writes.pop_front().expect("checked");
            if let Some(last) = write.data.rchunks_exact(block as usize).next() {
                self.before = self.frame(last);
            }
            done.finish(write.request, Completed::status(STATUS_SUCCESS, KSSTREAM_HEADER_SIZE as u32));
        }
    }

    /// Ses écritures en file finissent avec `status` ; ses positions
    /// repartent de 0. Sa part de l'anneau est déjà retirée.
    fn flush(&mut self, status: NtStatus, played: u64, done: &mut Deferred) {
        for write in self.writes.drain(..) {
            done.finish_status(write.request, status, KSSTREAM_HEADER_SIZE as u32);
        }
        self.segments.clear();
        self.before = [0; 2];
        self.accepted = 0;
        self.data_played = 0;
        self.copied = 0;
        self.played = 0;
        self.filled = played;
    }
}

/// L'anneau, sa somme et le temps du bus.
struct Bus<R: Ring> {
    ring: R,
    /// La somme des voix, une par échantillon de 16 bits de l'anneau.
    sum: Vec<i32>,
    /// Ce que le volume laisse de la somme, à gauche puis à droite, en 1/32768.
    gains: [i32; 2],
    /// La fréquence du bus, fixée par le premier pin ouvert ; `None` sans pin.
    rate: Option<u32>,
    /// Le DMA tourne (une voix au moins à l'état RUN).
    running: bool,
    /// Le temps du bus au début de l'anneau, au dernier démarrage du DMA.
    base: u64,
    /// La dernière position lue (LPIB), sur une trame.
    last_position: usize,
    /// Le temps du bus : les octets lus par le DMA, par trames entières.
    played: u64,
}

impl<R: Ring> Bus<R> {
    fn ring_offset(&self, time: u64) -> usize {
        ((time - self.base) % self.ring.bytes() as u64) as usize
    }

    /// Met à zéro (anneau et somme) `count` octets du temps `time`, autour
    /// de l'anneau.
    fn zero(&mut self, time: u64, count: usize) {
        let size = self.ring.bytes();
        let mut offset = self.ring_offset(time);
        let mut left = count.min(size);
        while left > 0 {
            let part = left.min(size - offset);
            self.ring.zero(offset, part);
            self.sum[offset / 2..(offset + part) / 2].fill(0);
            offset = (offset + part) % size;
            left -= part;
        }
    }

    /// Ajoute à la somme (`sign` = 1) ou en retire (−1) les trames de
    /// `segment`, de `voice`, et récrit l'anneau saturé là.
    fn mix(&mut self, voice: &Voice, segment: Segment, scratch: &mut Vec<Frame>, sign: i32) {
        let size = self.ring.bytes();
        let mut rendered = [[0i16; 2]; CHUNK];
        let mut buffer = [0u8; CHUNK * BUS_FRAME as usize];
        let mut done = 0;
        while done < segment.frames {
            let offset = self.ring_offset(segment.time + done * BUS_FRAME);
            let left = usize::try_from(segment.frames - done).unwrap_or(CHUNK);
            let chunk = ((size - offset) / BUS_FRAME as usize).min(left).min(CHUNK);
            voice.render(segment.first + done, chunk, scratch, &mut rendered);
            for (k, value) in rendered[..chunk].as_flattened().iter().enumerate() {
                self.sum[offset / 2 + k] += sign * i32::from(*value);
            }
            self.write_sum(offset, &mut buffer[..chunk * BUS_FRAME as usize]);
            done += chunk as u64;
        }
    }

    /// Récrit l'anneau d'après la somme, au volume, sur la longueur de `buffer` à partir
    /// de l'octet `offset`, le début d'une trame.
    fn write_sum(&mut self, offset: usize, buffer: &mut [u8]) {
        for (k, sample) in buffer.chunks_exact_mut(2).enumerate() {
            let heard = (i64::from(self.sum[offset / 2 + k]) * i64::from(self.gains[k % 2])) >> 15;
            sample.copy_from_slice(&saturate(heard).to_le_bytes());
        }
        self.ring.write(offset, buffer);
    }

    /// Ce que le DMA a lu depuis la dernière fois, en trames entières : le
    /// temps avance, ces octets redeviennent du silence.
    fn advance(&mut self) {
        if !self.running {
            return;
        }
        let size = self.ring.bytes();
        let position = self.ring.position() % size;
        let mut consumed = (position + size - self.last_position) % size;
        consumed -= consumed % BUS_FRAME as usize;
        if consumed != 0 {
            self.zero(self.played, consumed);
            self.played += consumed as u64;
            self.last_position = (self.last_position + consumed) % size;
        }
    }

    /// Le DMA démarre au début de l'anneau, remis à zéro, au format du bus.
    fn start(&mut self) -> Result<(), NtStatus> {
        let rate = self.rate.ok_or(STATUS_DEVICE_NOT_READY)?;
        let size = self.ring.bytes();
        self.ring.zero(0, size);
        self.sum.fill(0);
        self.ring.start(&bus_format(rate))?;
        self.base = self.played;
        self.last_position = 0;
        self.running = true;
        Ok(())
    }

    /// Le DMA s'arrête (aucune voix n'a plus de part dans l'anneau).
    fn stop(&mut self) {
        if self.running {
            self.ring.stop();
            self.running = false;
        }
    }

    /// Copie dans l'anneau les trames de `voice` qui attendent, devant la
    /// lecture, sans rattraper la lecture d'un tour.
    fn fill(&mut self, voice: &mut Voice, scratch: &mut Vec<Frame>) {
        if !self.running || !voice.running {
            return;
        }
        // A cancel may leave a frame less than what is already played.
        let waiting = voice.playable().saturating_sub(voice.copied);
        if waiting == 0 {
            return;
        }
        if voice.filled < self.played + MARGIN {
            // A gap: the next frames go LEAD ahead of the reader.
            voice.filled = self.played + LEAD.next_multiple_of(BUS_FRAME);
        }
        let room = (self.played + self.ring.bytes() as u64).saturating_sub(voice.filled) / BUS_FRAME;
        let frames = waiting.min(room);
        if frames == 0 {
            return;
        }
        let segment = Segment { time: voice.filled, first: voice.copied, frames };
        self.mix(voice, segment, scratch, 1);
        match voice.segments.back_mut() {
            Some(last)
                if last.time + last.frames * BUS_FRAME == segment.time && last.first + last.frames == segment.first =>
            {
                last.frames += frames;
            }
            _ => voice.segments.push_back(segment),
        }
        voice.filled += frames * BUS_FRAME;
        voice.copied += frames;
    }

    /// La part de `voice` qui n'est pas encore jouée sort de l'anneau ; ce
    /// qu'elle avait copié revient en file.
    fn withdraw(&mut self, voice: &mut Voice, scratch: &mut Vec<Frame>) {
        for segment in core::mem::take(&mut voice.segments) {
            let skip = self.played.saturating_sub(segment.time) / BUS_FRAME;
            if skip >= segment.frames {
                continue;
            }
            let left = Segment {
                time: segment.time + skip * BUS_FRAME,
                first: segment.first + skip,
                frames: segment.frames - skip,
            };
            self.mix(voice, left, scratch, -1);
        }
        voice.copied = voice.played;
        voice.filled = self.played;
    }
}

/// Le bus et ses voix, sous le verrou de [`Playback`].
struct Engine<R: Ring> {
    bus: Bus<R>,
    voices: Vec<Voice>,
    next_id: u32,
    /// Les trames d'une voix rassemblées pour le mélange.
    scratch: Vec<Frame>,
}

impl<R: Ring> Engine<R> {
    fn voice(&mut self, id: VoiceId) -> Option<&mut Voice> {
        self.voices.iter_mut().find(|voice| voice.id == id)
    }

    /// Le temps avance ; les données jouées de chaque voix se comptent.
    fn account(&mut self, done: &mut Deferred) {
        self.bus.advance();
        let played = self.bus.played;
        for voice in &mut self.voices {
            voice.account(played, done);
        }
    }

    /// Copie ce qui attend, pour chaque voix qui joue.
    fn fill_all(&mut self) {
        let Self { bus, voices, scratch, .. } = self;
        for voice in voices {
            bus.fill(voice, scratch);
        }
    }

    /// `body` sur la voix `id` avec le bus ; `None` si la voix n'est plus.
    fn with<T>(&mut self, id: VoiceId, body: impl FnOnce(&mut Bus<R>, &mut Voice, &mut Vec<Frame>) -> T) -> Option<T> {
        let Self { bus, voices, scratch, .. } = self;
        let voice = voices.iter_mut().find(|voice| voice.id == id)?;
        Some(body(bus, voice, scratch))
    }

    /// La voix `id` quitte RUN : sa part sort de l'anneau ; le DMA s'arrête
    /// avec la dernière voix qui jouait.
    fn halt(&mut self, id: VoiceId) {
        self.with(id, |bus, voice, scratch| {
            if voice.running {
                bus.withdraw(voice, scratch);
                voice.running = false;
            }
        });
        if !self.voices.iter().any(|voice| voice.running) {
            self.bus.stop();
        }
    }
}

/// La sortie d'un contrôleur : les voix de ses pins, et le thread qui la
/// fait avancer (`ntoskrnl::sound`).
pub struct Playback<R: Ring> {
    engine: KSpinLock<Engine<R>>,
    /// Signalé tant que le DMA tourne : le thread du son attend dessus
    /// sinon.
    active: IoEvent,
}

impl<R: Ring> Playback<R> {
    pub fn new(ring: R) -> Self {
        let size = ring.bytes();
        let bus = Bus {
            ring,
            sum: vec![0; size / 2],
            gains: [1 << 15; 2],
            rate: None,
            running: false,
            base: 0,
            last_position: 0,
            played: 0,
        };
        let engine = Engine { bus, voices: Vec::new(), next_id: 0, scratch: Vec::with_capacity(SCRATCH) };
        Self { engine: KSpinLock::new(engine), active: IoEvent::new(false) }
    }

    /// Le volume change, à gauche puis à droite, en 1/32768 : le son qui attend dans
    /// l'anneau le prend aussi.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn set_gains(&self, gains: [i32; 2]) {
        let mut engine = self.engine.lock();
        let bus = &mut engine.bus;
        if bus.gains == gains {
            return;
        }
        bus.gains = gains;
        let mut buffer = [0; CHUNK * BUS_FRAME as usize];
        for offset in (0..bus.ring.bytes()).step_by(buffer.len()) {
            let bytes = buffer.len().min(bus.ring.bytes() - offset);
            bus.write_sum(offset, &mut buffer[..bytes]);
        }
    }

    /// Signalé tant que le DMA tourne.
    pub fn active(&self) -> &IoEvent {
        &self.active
    }

    /// Sous le verrou, que deux changements d'état ne se croisent pas.
    fn update_active(&self, running: bool) {
        if running {
            self.active.set();
        } else {
            self.active.clear();
        }
    }

    /// La voix d'un pin ouvert au format `format`, arrêtée ; un format hors
    /// de ceux d'une voix est refusé (`STATUS_NO_MATCH`). Le premier pin
    /// ouvert donne au bus sa fréquence, si le convertisseur la joue.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn open(&self, format: WaveFormat) -> Result<VoiceId, NtStatus> {
        let rate = format.samples_per_sec;
        if !matches!(format.bits_per_sample, 8 | 16)
            || !(1..=2).contains(&format.channels)
            || !(LOWEST_RATE..=HIGHEST_RATE).contains(&rate)
        {
            return Err(STATUS_NO_MATCH);
        }
        let mut engine = self.engine.lock();
        let played = if codec::stream_format(rate, 2).is_some() { rate } else { DEFAULT_RATE };
        let bus_rate = *engine.bus.rate.get_or_insert(played);
        let id = VoiceId(engine.next_id);
        engine.next_id = engine.next_id.wrapping_add(1);
        engine.voices.push(Voice::new(id, format, bus_rate));
        Ok(id)
    }

    /// Le pin de la voix `id` se ferme : ses écritures en file finissent
    /// (`STATUS_CANCELLED`) ; le DMA s'arrête avec la dernière voix qui
    /// jouait, et le bus perd sa fréquence avec le dernier pin.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn close(&self, id: VoiceId) {
        let mut done = Deferred::with_increment(IO_SOUND_INCREMENT);
        {
            let mut engine = self.engine.lock();
            engine.account(&mut done);
            engine.halt(id);
            let played = engine.bus.played;
            if let Some(index) = engine.voices.iter().position(|voice| voice.id == id) {
                let mut voice = engine.voices.remove(index);
                voice.flush(STATUS_CANCELLED, played, &mut done);
            }
            if engine.voices.is_empty() {
                engine.bus.rate = None;
            }
            self.update_active(engine.bus.running);
        }
        done.run();
    }

    /// KSPROPERTY_CONNECTION_STATE (GET) de la voix `id`.
    pub fn state(&self, id: VoiceId) -> u32 {
        self.engine.lock().voice(id).map_or(KSSTATE_STOP, |voice| voice.state)
    }

    /// KSPROPERTY_CONNECTION_STATE (SET) de la voix `id` : RUN la fait
    /// jouer (et lance le DMA s'il ne tourne pas), tout autre état l'arrête
    /// en gardant sa file.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn set_state(&self, id: VoiceId, state: u32) -> Result<(), NtStatus> {
        let mut done = Deferred::with_increment(IO_SOUND_INCREMENT);
        let result = {
            let mut engine = self.engine.lock();
            engine.account(&mut done);
            let run = state == KSSTATE_RUN;
            let result = match engine.voice(id).map(|voice| voice.running) {
                None => Err(STATUS_DEVICE_NOT_READY),
                Some(false) if run => {
                    let started = if engine.bus.running { Ok(()) } else { engine.bus.start() };
                    started.map(|()| {
                        engine.with(id, |bus, voice, scratch| {
                            voice.running = true;
                            voice.filled = bus.played;
                            bus.fill(voice, scratch);
                        });
                    })
                }
                Some(true) if !run => {
                    engine.halt(id);
                    Ok(())
                }
                Some(_) => Ok(()),
            };
            if result.is_ok() {
                if let Some(voice) = engine.voice(id) {
                    voice.state = state;
                }
            }
            self.update_active(engine.bus.running);
            result
        };
        done.run();
        result
    }

    /// IOCTL_KS_WRITE_STREAM de la voix `id` : `data` (copié du processus)
    /// attend son tour ; `request` finit quand il est joué (une écriture
    /// vide, quand ce qui est devant elle l'est : tout de suite s'il n'y a
    /// rien), tout de suite avec `STATUS_DEVICE_NOT_READY` pendant une remise
    /// à zéro ou si la voix est fermée.
    ///
    /// # Errors
    /// `STATUS_INSUFFICIENT_RESOURCES`, `request` jamais finie, si la file de
    /// la voix est pleine ([`LARGEST_QUEUE`], [`MOST_WRITES`]).
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn write(&self, id: VoiceId, request: Arc<Request>, mut data: Vec<u8>) -> Result<(), NtStatus> {
        let mut result = Ok(());
        let mut done = Deferred::with_increment(IO_SOUND_INCREMENT);
        {
            let mut engine = self.engine.lock();
            engine.account(&mut done);
            let engine = &mut *engine;
            match engine.voices.iter_mut().find(|voice| voice.id == id) {
                Some(voice) if !voice.resetting => {
                    // A partial frame at its end is completed with silence:
                    // the next write starts on a frame.
                    let silence = if voice.format.bits_per_sample == 8 { 0x80 } else { 0 };
                    data.resize(data.len().next_multiple_of(voice.block() as usize), silence);
                    let start = voice.accepted;
                    let queued = start - voice.writes.front().map_or(start, |write| write.start);
                    if queued + data.len() as u64 > LARGEST_QUEUE || voice.writes.len() >= MOST_WRITES {
                        result = Err(STATUS_INSUFFICIENT_RESOURCES);
                    } else {
                        voice.accepted += data.len() as u64;
                        voice.writes.push_back(Write { request, data, start });
                        engine.bus.fill(voice, &mut engine.scratch);
                        // An empty write with nothing left to play ahead of it
                        // ends now: with the DMA stopped, no pass of the sound
                        // thread would end it.
                        voice.account(engine.bus.played, &mut done);
                    }
                }
                _ => done.finish_status(request, STATUS_DEVICE_NOT_READY, KSSTREAM_HEADER_SIZE as u32),
            }
        }
        done.run();
        result
    }

    /// IOCTL_KS_RESET_STATE de la voix `id` : KSRESET_BEGIN (`true`) finit
    /// ses écritures (`STATUS_CANCELLED`), retire sa part de l'anneau et
    /// remet sa position à 0 ; KSRESET_END accepte de nouveau des écritures.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn reset(&self, id: VoiceId, begin: bool) {
        let mut done = Deferred::with_increment(IO_SOUND_INCREMENT);
        {
            let mut engine = self.engine.lock();
            if begin {
                engine.account(&mut done);
            }
            engine.with(id, |bus, voice, scratch| {
                if begin {
                    bus.withdraw(voice, scratch);
                    voice.flush(STATUS_CANCELLED, bus.played, &mut done);
                }
                voice.resetting = begin;
            });
        }
        done.run();
    }

    /// NtCancelIoFile sur le pin de la voix `id` : les écritures en file de
    /// `thread`, et elles seules, finissent avec STATUS_CANCELLED ; celles
    /// des autres threads restent, à la suite des données jouées. Ce qui
    /// était copié sans être joué sort de l'anneau et revient en file, sans
    /// les données retirées.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn cancel(&self, id: VoiceId, thread: u32) {
        let mut done = Deferred::with_increment(IO_SOUND_INCREMENT);
        {
            let mut engine = self.engine.lock();
            engine.account(&mut done);
            engine.with(id, |bus, voice, scratch| {
                if !voice.writes.iter().any(|write| write.request.requester().thread_id() == thread) {
                    return;
                }
                bus.withdraw(voice, scratch);
                // The first write may be partly played: kept, it keeps its
                // place; the writes kept after it follow on, with no hole.
                let mut next = voice.data_played;
                if next != 0 {
                    // The last frame played may go with its write.
                    let last = next / voice.block() - 1;
                    voice.gather(last + 1, last, scratch);
                    voice.before = scratch[0];
                }
                for mut write in core::mem::take(&mut voice.writes) {
                    if write.request.requester().thread_id() == thread {
                        done.finish_status(write.request, STATUS_CANCELLED, KSSTREAM_HEADER_SIZE as u32);
                        continue;
                    }
                    if write.start > next {
                        write.start = next;
                    }
                    next = write.end();
                    voice.writes.push_back(write);
                }
                voice.accepted = next;
                bus.fill(voice, scratch);
            });
        }
        done.run();
    }

    /// KSAUDIO_POSITION de la voix `id` : les octets de ses données joués,
    /// puis acceptés, depuis l'ouverture ou la dernière remise à zéro.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn position(&self, id: VoiceId) -> (u64, u64) {
        let mut done = Deferred::with_increment(IO_SOUND_INCREMENT);
        let position = {
            let mut engine = self.engine.lock();
            engine.account(&mut done);
            engine.voice(id).map_or((0, 0), |voice| (voice.data_played, voice.accepted))
        };
        done.run();
        position
    }

    /// Un passage du thread du son : le temps avance, les écritures jouées
    /// finissent, la suite de chaque voix est copiée. Rend si le DMA tourne.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, hors des verrous du pilote.
    pub fn pump(&self) -> bool {
        let mut done = Deferred::with_increment(IO_SOUND_INCREMENT);
        let running = {
            let mut engine = self.engine.lock();
            engine.account(&mut done);
            engine.fill_all();
            engine.bus.running
        };
        done.run();
        running
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::ks::{KSSTATE_ACQUIRE, KSSTATE_PAUSE};
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicU32, Ordering};
    use io_manager::request::Requester;

    /// An anneau en mémoire, que le test fait lire (`play`) : ce qu'il a
    /// lu s'accumule dans `heard`.
    struct FakeRing {
        bytes: Vec<u8>,
        position: usize,
        running: bool,
        starts: u32,
        format: Option<WaveFormat>,
        heard: Vec<u8>,
    }

    impl Ring for FakeRing {
        fn bytes(&self) -> usize {
            self.bytes.len()
        }
        fn position(&mut self) -> usize {
            self.position
        }
        fn write(&mut self, offset: usize, data: &[u8]) {
            self.bytes[offset..offset + data.len()].copy_from_slice(data);
        }
        fn zero(&mut self, offset: usize, count: usize) {
            self.bytes[offset..offset + count].fill(0);
        }
        fn start(&mut self, format: &WaveFormat) -> Result<(), NtStatus> {
            self.position = 0;
            self.running = true;
            self.starts += 1;
            self.format = Some(*format);
            Ok(())
        }
        fn stop(&mut self) {
            self.running = false;
        }
    }

    const RING: usize = 64 * 1024;

    fn format(channels: u16, rate: u32) -> WaveFormat {
        WaveFormat {
            format_tag: WAVE_FORMAT_PCM,
            channels,
            samples_per_sec: rate,
            avg_bytes_per_sec: rate * u32::from(channels) * 2,
            block_align: channels * 2,
            bits_per_sample: 16,
        }
    }

    fn stereo() -> WaveFormat {
        format(2, 44100)
    }

    fn output() -> Playback<FakeRing> {
        let ring =
            FakeRing { bytes: vec![0; RING], position: 0, running: false, starts: 0, format: None, heard: Vec::new() };
        Playback::new(ring)
    }

    /// A playback with one stereo voice open.
    fn playback() -> (Playback<FakeRing>, VoiceId) {
        let playback = output();
        let voice = playback.open(stereo()).unwrap();
        (playback, voice)
    }

    /// The DMA reads `count` bytes, as QEMU does, then the sound thread
    /// passes.
    fn play(playback: &Playback<FakeRing>, count: usize) {
        {
            let mut engine = playback.engine.lock();
            let ring = &mut engine.bus.ring;
            if ring.running {
                for _ in 0..count {
                    let byte = ring.bytes[ring.position];
                    ring.heard.push(byte);
                    ring.position = (ring.position + 1) % RING;
                }
            }
        }
        playback.pump();
    }

    fn heard(playback: &Playback<FakeRing>) -> Vec<u8> {
        playback.engine.lock().bus.ring.heard.clone()
    }

    fn starts(playback: &Playback<FakeRing>) -> u32 {
        playback.engine.lock().bus.ring.starts
    }

    fn dma_running(playback: &Playback<FakeRing>) -> bool {
        playback.engine.lock().bus.ring.running
    }

    struct Caller {
        thread: u32,
        finished: Arc<AtomicU32>,
        status: Arc<KSpinLock<Option<NtStatus>>>,
    }

    impl Requester for Caller {
        fn thread_id(&self) -> u32 {
            self.thread
        }
        fn abandoned(&self) -> bool {
            false
        }
        fn deliver(&self, completed: &Completed, increment: u8) {
            assert_eq!(increment, IO_SOUND_INCREMENT, "what a sound driver gives");
            assert_eq!(completed.information, 48);
            assert!(completed.data.is_empty(), "the header is not written back");
            self.finished.fetch_add(1, Ordering::SeqCst);
            *self.status.lock() = Some(completed.status);
        }
    }

    /// A write and what tells its end.
    struct Sent {
        finished: Arc<AtomicU32>,
        status: Arc<KSpinLock<Option<NtStatus>>>,
    }

    impl Sent {
        fn ended(&self) -> Option<NtStatus> {
            assert!(self.finished.load(Ordering::SeqCst) <= 1, "finished once");
            *self.status.lock()
        }
    }

    /// A write of `thread`.
    fn request_of(thread: u32) -> (Arc<Request>, Sent) {
        let finished = Arc::new(AtomicU32::new(0));
        let status = Arc::new(KSpinLock::new(None));
        let caller = Caller { thread, finished: finished.clone(), status: status.clone() };
        (Request::new(1, Box::new(caller)), Sent { finished, status })
    }

    /// `playback` writes `data` to `voice`, for thread 8.
    fn send(playback: &Playback<FakeRing>, voice: VoiceId, data: Vec<u8>) -> Sent {
        send_of(playback, voice, 8, data)
    }

    fn send_of(playback: &Playback<FakeRing>, voice: VoiceId, thread: u32, data: Vec<u8>) -> Sent {
        let (request, sent) = request_of(thread);
        playback.write(voice, request, data).unwrap();
        sent
    }

    fn tone(count: usize, value: u8) -> Vec<u8> {
        vec![value; count]
    }

    /// `count` stereo frames of `value` on both channels.
    fn level(count: usize, value: i16) -> Vec<u8> {
        (0..count * 2).flat_map(|_| value.to_le_bytes()).collect()
    }

    /// The bytes heard, without the silence around them.
    fn sound(playback: &Playback<FakeRing>) -> Vec<u8> {
        heard(playback).into_iter().filter(|&b| b != 0).collect()
    }

    /// The stereo frames heard.
    fn frames(playback: &Playback<FakeRing>) -> Vec<(i16, i16)> {
        heard(playback)
            .chunks_exact(4)
            .map(|f| (i16::from_le_bytes([f[0], f[1]]), i16::from_le_bytes([f[2], f[3]])))
            .collect()
    }

    #[test]
    fn a_write_plays_after_the_lead_and_finishes_once_played() {
        let (playback, voice) = playback();
        playback.set_state(voice, KSSTATE_ACQUIRE).unwrap();
        playback.set_state(voice, KSSTATE_PAUSE).unwrap();
        playback.set_state(voice, KSSTATE_RUN).unwrap();
        assert!(playback.active().is_set());
        assert_eq!(playback.engine.lock().bus.ring.format, Some(stereo()), "the bus: 16-bit stereo");
        play(&playback, 1000);
        let write = send(&playback, voice, tone(16384, 7));
        assert_eq!(playback.position(voice), (0, 16384));
        // Copied, not yet played.
        play(&playback, LEAD as usize);
        assert_eq!(write.ended(), None);
        play(&playback, 16384);
        assert_eq!(write.ended(), Some(STATUS_SUCCESS));
        assert_eq!(playback.position(voice), (16384, 16384));
        assert_eq!(sound(&playback), tone(16384, 7));
        // Silence after it: the ring does not play it again.
        play(&playback, RING);
        assert_eq!(sound(&playback).len(), 16384);
    }

    #[test]
    fn the_volume_applies_to_what_waits_in_the_ring_too() {
        let (playback, voice) = playback();
        let samples = |bytes: &[u8]| -> Vec<i16> {
            bytes.as_chunks().0.iter().map(|&sample| i16::from_le_bytes(sample)).collect()
        };
        let loud: Vec<u8> = core::iter::repeat_n(8000i16.to_le_bytes(), 8192).flatten().collect();
        playback.set_state(voice, KSSTATE_RUN).unwrap();
        send(&playback, voice, loud.clone());
        // Half to the left, a quarter to the right, once a quarter has played.
        play(&playback, LEAD as usize + 4096);
        playback.set_gains([1 << 14, 1 << 13]);
        play(&playback, 4096);
        // Back to all of it: nothing was lost.
        playback.set_gains([1 << 15; 2]);
        play(&playback, 8192);
        let heard = samples(&sound(&playback));
        let quarters: Vec<_> = heard.chunks(2048).map(|quarter| [quarter[0], quarter[1]]).collect();
        assert_eq!(quarters, [[8000; 2], [4000, 2000], [8000; 2], [8000; 2]]);
        // A voice that stops takes all of its part back, at any volume.
        send(&playback, voice, loud);
        playback.set_gains([1 << 13; 2]);
        playback.set_state(voice, KSSTATE_PAUSE).unwrap();
        assert!(playback.engine.lock().bus.sum.iter().all(|&sum| sum == 0));
    }

    #[test]
    fn writes_play_one_after_the_other_around_the_ring() {
        let (playback, voice) = playback();
        playback.set_state(voice, KSSTATE_RUN).unwrap();
        // Ten writes of 16 KiB, mmebuddy's: more than the ring holds.
        let ends: Vec<Sent> = (0..10u8).map(|k| send(&playback, voice, tone(16384, k + 1))).collect();
        for _ in 0..200 {
            play(&playback, 1764);
        }
        assert!(ends.iter().all(|sent| sent.ended() == Some(STATUS_SUCCESS)));
        let expected: Vec<u8> = (0..10u8).flat_map(|k| tone(16384, k + 1)).collect();
        assert_eq!(sound(&playback), expected, "in order, nothing lost or repeated");
    }

    #[test]
    fn a_reader_in_large_steps_hears_a_short_queue_whole() {
        // VirtualBox's controller reads 16 KiB at once, every 93 ms; dsound
        // keeps ten fragments of 2 KiB in the queue, refilled as they end.
        const STEP: usize = 16384;
        const FRAGMENT: usize = 2048;
        let (playback, voice) = playback();
        playback.set_state(voice, KSSTATE_RUN).unwrap();
        let mut queue: Vec<Sent> = Vec::new();
        let mut sent = 0u32;
        for _ in 0..40 {
            queue.retain(|write| write.ended().is_none());
            while queue.len() < 10 {
                let fragment = (0..FRAGMENT as u32).map(|i| ((sent * FRAGMENT as u32 + i) % 250 + 1) as u8).collect();
                queue.push(send(&playback, voice, fragment));
                sent += 1;
            }
            play(&playback, STEP);
        }
        let heard = heard(&playback);
        let start = heard.iter().position(|&b| b != 0).unwrap();
        assert!(start <= LEAD as usize);
        let gap = heard[start..].iter().enumerate().find(|&(i, &b)| b != (i % 250 + 1) as u8);
        assert_eq!(gap, None, "one sound, without a silence between two fragments");
    }

    #[test]
    fn a_pause_keeps_what_was_copied_and_not_played() {
        let (playback, voice) = playback();
        playback.set_state(voice, KSSTATE_RUN).unwrap();
        let pattern: Vec<u8> = (0..40000u32).map(|i| (i % 250 + 1) as u8).collect();
        let write = send(&playback, voice, pattern.clone());
        play(&playback, LEAD as usize + 10000);
        playback.set_state(voice, KSSTATE_PAUSE).unwrap();
        assert!(!playback.active().is_set());
        assert_eq!(playback.position(voice).0, 10000);
        play(&playback, 5000); // stopped: nothing is read
        assert_eq!(playback.position(voice).0, 10000);
        playback.set_state(voice, KSSTATE_RUN).unwrap();
        assert_eq!(starts(&playback), 2);
        for _ in 0..40 {
            play(&playback, 2000);
        }
        assert_eq!(write.ended(), Some(STATUS_SUCCESS));
        assert_eq!(sound(&playback), pattern, "resumed where it paused");
    }

    /// A stopped voice plays nothing: what a program writes to it waits, in the
    /// kernel's memory. Without a bound, a program filled it.
    #[test]
    fn the_queue_of_a_stopped_voice_is_bounded() {
        const MIB: usize = 1024 * 1024;
        let (playback, voice) = playback();
        let refused = |voice, data| {
            let (request, sent) = request_of(8);
            let refused = playback.write(voice, request, data) == Err(STATUS_INSUFFICIENT_RESOURCES);
            assert!(sent.ended().is_none(), "its caller finishes it");
            refused
        };
        let kept: Vec<Sent> = (0..4).map(|_| send(&playback, voice, tone(MIB, 1))).collect();
        assert!(refused(voice, tone(MIB, 1)) && refused(voice, tone(4, 1)), "past 4 MiB");
        assert_eq!(playback.position(voice), (0, 4 * MIB as u64), "what was refused is not counted");
        // Another voice has its own queue; that of a reset voice is empty.
        let other = playback.open(stereo()).unwrap();
        send(&playback, other, tone(MIB, 1));
        playback.reset(voice, true);
        playback.reset(voice, false);
        assert!(kept.iter().all(|sent| sent.ended() == Some(STATUS_CANCELLED)));
        // Writes without data take memory too.
        send(&playback, voice, tone(4, 1));
        for _ in 1..1024 {
            send(&playback, voice, Vec::new());
        }
        assert!(refused(voice, Vec::new()), "past 1 024 writes");
        // A voice that plays makes room again.
        playback.set_state(voice, KSSTATE_RUN).unwrap();
        for _ in 0..8 {
            play(&playback, RING / 4);
        }
        assert!(!refused(voice, tone(MIB, 1)));
    }

    #[test]
    fn a_reset_cancels_the_queue_and_the_position() {
        let (playback, voice) = playback();
        playback.set_state(voice, KSSTATE_RUN).unwrap();
        let first = send(&playback, voice, tone(16384, 3));
        let second = send(&playback, voice, tone(16384, 4));
        play(&playback, LEAD as usize + 100);
        playback.reset(voice, true);
        assert_eq!((first.ended(), second.ended()), (Some(STATUS_CANCELLED), Some(STATUS_CANCELLED)));
        assert_eq!(playback.position(voice), (0, 0));
        // During the reset, a write ends at once, in error.
        let late = send(&playback, voice, tone(100, 5));
        assert_eq!(late.ended(), Some(STATUS_DEVICE_NOT_READY));
        playback.reset(voice, false);
        play(&playback, RING);
        assert_eq!(sound(&playback).len(), 100, "only what was played before the reset");
    }

    #[test]
    fn a_cancel_takes_only_the_threads_writes() {
        let (playback, voice) = playback();
        playback.set_state(voice, KSSTATE_RUN).unwrap();
        let first = send_of(&playback, voice, 8, tone(16384, 3));
        let second = send_of(&playback, voice, 12, tone(16384, 4));
        let third = send_of(&playback, voice, 8, tone(16384, 5));
        // The first is partly played, the others copied ahead of the reader.
        play(&playback, LEAD as usize + 1000);
        playback.cancel(voice, 12);
        assert_eq!(second.ended(), Some(STATUS_CANCELLED));
        assert_eq!(playback.position(voice), (1000, 2 * 16384));
        // A thread with nothing in the queue cancels nothing.
        playback.cancel(voice, 16);
        assert_eq!(playback.position(voice), (1000, 2 * 16384));
        for _ in 0..40 {
            play(&playback, 2000);
        }
        assert_eq!((first.ended(), third.ended()), (Some(STATUS_SUCCESS), Some(STATUS_SUCCESS)));
        let expected: Vec<u8> = tone(16384, 3).into_iter().chain(tone(16384, 5)).collect();
        assert_eq!(sound(&playback), expected, "the other thread's writes, whole and in order");
        assert_eq!(playback.position(voice), (2 * 16384, 2 * 16384));
    }

    #[test]
    fn an_empty_write_ends_once_what_is_ahead_of_it_is_played() {
        let (playback, voice) = playback();
        // Stopped, nothing ahead: no pass of the sound thread will come.
        let empty = send(&playback, voice, Vec::new());
        assert_eq!(empty.ended(), Some(STATUS_SUCCESS));
        playback.set_state(voice, KSSTATE_RUN).unwrap();
        let write = send(&playback, voice, tone(4000, 2));
        for _ in 0..10 {
            play(&playback, 2000);
        }
        assert_eq!(write.ended(), Some(STATUS_SUCCESS));
        playback.set_state(voice, KSSTATE_PAUSE).unwrap();
        let empty = send(&playback, voice, Vec::new());
        assert_eq!(empty.ended(), Some(STATUS_SUCCESS), "all was played: at once, the DMA stopped");
        // Behind a write not yet played, it waits its turn.
        let pending = send(&playback, voice, tone(100, 3));
        let after = send(&playback, voice, Vec::new());
        assert_eq!((pending.ended(), after.ended()), (None, None));
        playback.set_state(voice, KSSTATE_RUN).unwrap();
        for _ in 0..10 {
            play(&playback, 2000);
        }
        assert_eq!((pending.ended(), after.ended()), (Some(STATUS_SUCCESS), Some(STATUS_SUCCESS)));
    }

    #[test]
    fn closing_cancels_and_stops() {
        let (playback, voice) = playback();
        playback.set_state(voice, KSSTATE_RUN).unwrap();
        let write = send(&playback, voice, tone(4000, 1));
        playback.close(voice);
        assert_eq!(write.ended(), Some(STATUS_CANCELLED));
        assert!(!dma_running(&playback));
        assert!(!playback.active().is_set());
        let after = send(&playback, voice, tone(10, 1));
        assert_eq!(after.ended(), Some(STATUS_DEVICE_NOT_READY), "a closed voice");
        assert_eq!(playback.set_state(voice, KSSTATE_RUN), Err(STATUS_DEVICE_NOT_READY));
    }

    #[test]
    fn a_late_write_after_an_underrun_keeps_its_frames_aligned() {
        let (playback, voice) = playback();
        playback.set_state(voice, KSSTATE_RUN).unwrap();
        send(&playback, voice, tone(1000, 9));
        play(&playback, 30000);
        let second = send(&playback, voice, tone(1000, 9));
        play(&playback, 30000);
        assert_eq!(second.ended(), Some(STATUS_SUCCESS));
        let heard = heard(&playback);
        let starts: Vec<usize> = (1..heard.len()).filter(|&i| heard[i] != 0 && heard[i - 1] == 0).collect();
        assert_eq!(starts.len(), 2);
        assert!(starts.iter().all(|s| s.is_multiple_of(4)), "frames on the ring's: {starts:?}");
    }

    #[test]
    fn a_partial_frame_is_completed_with_silence() {
        let (playback, voice) = playback();
        playback.set_state(voice, KSSTATE_RUN).unwrap();
        let first = send(&playback, voice, vec![1, 1, 1, 1, 2, 2]);
        let second = send(&playback, voice, level(1, 0x0303));
        assert_eq!(playback.position(voice), (0, 12), "the partial frame counts whole");
        play(&playback, LEAD as usize + 64);
        assert_eq!((first.ended(), second.ended()), (Some(STATUS_SUCCESS), Some(STATUS_SUCCESS)));
        let start = heard(&playback).iter().position(|&b| b != 0).unwrap();
        assert_eq!(heard(&playback)[start..start + 12], [1, 1, 1, 1, 2, 2, 0, 0, 3, 3, 3, 3], "channels in place");
    }

    #[test]
    fn two_voices_are_summed_and_saturate() {
        let playback = output();
        let a = playback.open(stereo()).unwrap();
        let b = playback.open(stereo()).unwrap();
        let c = playback.open(stereo()).unwrap();
        for voice in [a, b, c] {
            playback.set_state(voice, KSSTATE_RUN).unwrap();
        }
        assert_eq!(starts(&playback), 1, "a second RUN does not restart the ring");
        send(&playback, a, level(1000, 1000));
        send(&playback, b, level(1000, 2000));
        play(&playback, LEAD as usize + 4000);
        let heard = frames(&playback);
        let start = heard.iter().position(|&f| f != (0, 0)).unwrap();
        assert!(heard[start..start + 1000].iter().all(|&f| f == (3000, 3000)), "summed");
        // Past the 16-bit range: held at its bound, never wrapped.
        let (high, low) = (level(1000, 20000), level(1000, -20000));
        send(&playback, a, high.clone());
        send(&playback, b, high);
        send(&playback, c, low.clone());
        send(&playback, c, low.clone());
        send(&playback, a, low.clone());
        send(&playback, b, low);
        play(&playback, LEAD as usize + 8000);
        let heard = frames(&playback);
        let loud: Vec<(i16, i16)> = heard[start + 1000..].iter().copied().filter(|&f| f != (0, 0)).collect();
        assert_eq!(loud.len(), 2000);
        assert!(loud[..1000].iter().all(|&f| f == (20000, 20000)), "20000 + 20000 - 20000");
        assert!(loud[1000..].iter().all(|&f| f == (-32768, -32768)), "-20000 * 3, held at -32768");
    }

    #[test]
    fn saturation_is_undone_when_a_voice_leaves() {
        let playback = output();
        let a = playback.open(stereo()).unwrap();
        let b = playback.open(stereo()).unwrap();
        playback.set_state(a, KSSTATE_RUN).unwrap();
        playback.set_state(b, KSSTATE_RUN).unwrap();
        send(&playback, a, level(8000, 30000));
        send(&playback, b, level(8000, 30000));
        play(&playback, LEAD as usize + 4000);
        playback.reset(b, true);
        play(&playback, 40000);
        let loud: Vec<(i16, i16)> = frames(&playback).into_iter().filter(|&f| f != (0, 0)).collect();
        assert_eq!(loud.len(), 8000);
        assert!(loud[..1000].iter().all(|&f| f == (32767, 32767)));
        assert!(loud[1000..].iter().all(|&f| f == (30000, 30000)), "A alone, exactly");
    }

    /// Voice A plays a counted ramp while voice B, louder, joins it, then
    /// leaves by `leave`: what is heard is A whole, with B on top of it
    /// from its start until it left, and nothing of B after.
    fn b_leaves_a_whole(leave: impl FnOnce(&Playback<FakeRing>, VoiceId, VoiceId)) {
        const A_FRAMES: usize = 32768;
        const B: i16 = 10000;
        let ramp = |k: usize| (k % 1000 + 1) as i16;
        let playback = output();
        let a = playback.open(stereo()).unwrap();
        playback.set_state(a, KSSTATE_RUN).unwrap();
        let a_writes: Vec<Sent> = (0..A_FRAMES / 4096)
            .map(|w| send(&playback, a, (0..4096).flat_map(|k| level(1, ramp(w * 4096 + k))).collect()))
            .collect();
        play(&playback, LEAD as usize + 8000);
        let b = playback.open(stereo()).unwrap();
        playback.set_state(b, KSSTATE_RUN).unwrap();
        send_of(&playback, b, 12, level(4096, B));
        send_of(&playback, b, 12, level(4096, B));
        play(&playback, LEAD as usize + 8000);
        let b_played = playback.position(b).0 as usize / 4;
        assert!(b_played > 0);
        leave(&playback, a, b);
        while a_writes.iter().any(|sent| sent.ended().is_none()) {
            play(&playback, 2000);
        }
        assert!(a_writes.iter().all(|sent| sent.ended() == Some(STATUS_SUCCESS)));
        assert_eq!(playback.position(a), (A_FRAMES as u64 * 4, A_FRAMES as u64 * 4), "A's own position");
        let heard = frames(&playback);
        let start = heard.iter().position(|&f| f != (0, 0)).unwrap();
        let mut with_b = Vec::new();
        for (k, &(left, right)) in heard[start..start + A_FRAMES].iter().enumerate() {
            assert_eq!(left, right);
            let a_part = if left > B { left - B } else { left };
            if left > B {
                with_b.push(k);
            }
            assert_eq!(a_part, ramp(k), "frame {k} of A");
        }
        assert!(heard[start + A_FRAMES..].iter().all(|&f| f == (0, 0)), "nothing after A");
        assert_eq!(with_b.len(), b_played, "B as far as it played, nothing after");
        assert_eq!(with_b.last().unwrap() - with_b[0] + 1, b_played, "B in one piece");
    }

    #[test]
    fn a_voice_that_pauses_leaves_the_other_whole() {
        b_leaves_a_whole(|playback, _, b| {
            let position = playback.position(b);
            playback.set_state(b, KSSTATE_PAUSE).unwrap();
            assert!(dma_running(playback), "A still plays");
            assert_eq!(playback.position(b), position, "B keeps its position");
        });
    }

    #[test]
    fn a_voice_that_resets_leaves_the_other_whole() {
        b_leaves_a_whole(|playback, _, b| {
            playback.reset(b, true);
            assert_eq!(playback.position(b), (0, 0));
            playback.reset(b, false);
        });
    }

    #[test]
    fn a_voice_whose_writes_are_cancelled_leaves_the_other_whole() {
        b_leaves_a_whole(|playback, a, b| {
            // Thread 12 has nothing on A: A's cancel does not reach B.
            let accepted = playback.position(b).1;
            playback.cancel(a, 12);
            assert_eq!(playback.position(b).1, accepted);
            playback.cancel(b, 12);
            assert_eq!(playback.position(b).1, playback.position(b).0, "B has nothing left");
        });
    }

    #[test]
    fn a_voice_that_closes_leaves_the_other_whole() {
        b_leaves_a_whole(|playback, _, b| {
            playback.close(b);
            assert!(dma_running(playback), "A still plays");
        });
    }

    #[test]
    fn the_dma_runs_while_a_voice_does() {
        let playback = output();
        let a = playback.open(stereo()).unwrap();
        let b = playback.open(stereo()).unwrap();
        playback.set_state(a, KSSTATE_RUN).unwrap();
        playback.set_state(b, KSSTATE_RUN).unwrap();
        playback.set_state(a, KSSTATE_PAUSE).unwrap();
        assert!(dma_running(&playback) && playback.active().is_set());
        playback.set_state(b, KSSTATE_STOP).unwrap();
        assert!(!dma_running(&playback) && !playback.active().is_set());
        assert_eq!((playback.state(a), playback.state(b)), (KSSTATE_PAUSE, KSSTATE_STOP));
    }

    #[test]
    fn the_bus_takes_the_rate_of_the_first_pin() {
        let playback = output();
        let a = playback.open(stereo()).unwrap();
        let b = playback.open(format(2, 48000)).expect("another rate is converted");
        playback.close(a);
        let bus = |voice| {
            playback.set_state(voice, KSSTATE_RUN).unwrap();
            playback.engine.lock().bus.ring.format
        };
        assert_eq!(bus(b), Some(stereo()), "kept while a pin is open");
        playback.close(b);
        let c = playback.open(format(2, 48000)).unwrap();
        assert_eq!(bus(c), Some(format(2, 48000)), "the first pin's again");
        playback.close(c);
        let d = playback.open(format(1, 22050)).unwrap();
        assert_eq!(bus(d), Some(stereo()), "44.1 kHz for a rate the converter does not play");
        assert_eq!(playback.open(format(2, 3999)), Err(STATUS_NO_MATCH));
        assert_eq!(playback.open(format(2, 96001)), Err(STATUS_NO_MATCH));
        let wide = WaveFormat { bits_per_sample: 24, block_align: 6, ..stereo() };
        assert_eq!(playback.open(wide), Err(STATUS_NO_MATCH));
    }

    /// What `samples` (one channel, at `rate`) sounds like on a 44.1 kHz
    /// bus, in floating point: each frame between two source samples, one
    /// source sample late.
    fn resampled(samples: &[i16], rate: u32) -> Vec<f64> {
        let at = |k: i64| if k < 0 { 0.0 } else { f64::from(samples[k as usize]) };
        let count = (samples.len() as u64 * 44100).div_ceil(u64::from(rate));
        (0..count)
            .map(|n| {
                let whole = (n * u64::from(rate) / 44100) as i64;
                let part = (n * u64::from(rate) % 44100) as f64 / 44100.0;
                at(whole - 1) + (at(whole) - at(whole - 1)) * part
            })
            .collect()
    }

    /// A slow wave that is never 0, loud enough to see a wrong frame.
    fn wave(count: usize) -> Vec<i16> {
        (0..count).map(|k| 12000 + ((k * 37) % 200) as i16 * 20).collect()
    }

    #[test]
    fn a_voice_of_another_rate_is_resampled_across_its_writes() {
        for rate in [4000, 8000, 11025, 22050, 32000, 48000, 96000] {
            let playback = output();
            let first = playback.open(stereo()).unwrap();
            let voice = playback.open(format(1, rate)).unwrap();
            playback.set_state(voice, KSSTATE_RUN).unwrap();
            let samples = wave(rate as usize / 10);
            // Writes of sizes that fall between two frames of the bus.
            let writes: Vec<Sent> = samples
                .chunks(37)
                .map(|part| send(&playback, voice, part.iter().flat_map(|s| s.to_le_bytes()).collect()))
                .collect();
            for _ in 0..40 {
                play(&playback, 1000);
            }
            assert!(writes.iter().all(|sent| sent.ended() == Some(STATUS_SUCCESS)), "{rate} Hz: every write ends");
            let bytes = samples.len() as u64 * 2;
            assert_eq!(playback.position(voice), (bytes, bytes), "{rate} Hz: in its own bytes");
            let heard = frames(&playback);
            let expected = resampled(&samples, rate);
            // Its first frame is silence, between nothing and its first
            // sample.
            let start = heard.iter().position(|&f| f != (0, 0)).unwrap() - 1;
            for (n, &value) in expected.iter().enumerate() {
                let (left, right) = heard[start + n];
                assert_eq!(left, right);
                assert!((f64::from(left) - value).abs() < 2.0, "{rate} Hz, frame {n}: {left} for {value}");
            }
            assert!(heard[start + expected.len()..].iter().all(|&f| f == (0, 0)), "{rate} Hz: nothing after");
            playback.close(first);
        }
    }

    #[test]
    fn a_resampled_voice_that_leaves_undoes_its_part_exactly() {
        for rate in [11025, 22050, 48000, 96000] {
            for how in 0..3 {
                let playback = output();
                let a = playback.open(stereo()).unwrap();
                let b = playback.open(format(2, rate)).unwrap();
                playback.set_state(a, KSSTATE_RUN).unwrap();
                playback.set_state(b, KSSTATE_RUN).unwrap();
                send(&playback, a, level(12000, 5));
                for part in wave(rate as usize / 5).chunks(101) {
                    let data = part.iter().flat_map(|s| [s.to_le_bytes(), s.to_le_bytes()]).flatten().collect();
                    send_of(&playback, b, 12, data);
                }
                // B stops at a place that is not a frame of its own.
                play(&playback, LEAD as usize + 4 * 1237);
                let at = playback.position(b).0;
                assert!(at > 0 && at.is_multiple_of(4));
                match how {
                    0 => playback.set_state(b, KSSTATE_PAUSE).unwrap(),
                    1 => playback.reset(b, true),
                    _ => playback.close(b),
                }
                let before = frames(&playback).len();
                for _ in 0..30 {
                    play(&playback, 1000);
                }
                let after = &frames(&playback)[before..];
                assert!(after.iter().all(|&f| f == (5, 5) || f == (0, 0)), "{rate} Hz, {how}: A alone, exactly");
                assert!(after[..5000].iter().all(|&f| f == (5, 5)));
            }
        }
    }

    #[test]
    fn a_resampled_voice_goes_on_after_a_pause_and_a_cancel() {
        let playback = output();
        let a = playback.open(stereo()).unwrap();
        let b = playback.open(format(1, 22050)).unwrap();
        playback.set_state(b, KSSTATE_RUN).unwrap();
        let mono = |count: usize, value: i16| (0..count).flat_map(|_| value.to_le_bytes()).collect::<Vec<u8>>();
        send_of(&playback, b, 12, mono(2000, 1000));
        let kept = send(&playback, b, mono(2000, 3000));
        play(&playback, LEAD as usize + 4 * 501);
        playback.set_state(b, KSSTATE_PAUSE).unwrap();
        let (played, _) = playback.position(b);
        assert_eq!(played, 250 * 2, "501 frames of the bus: 250 whole samples");
        playback.cancel(b, 12);
        assert_eq!(playback.position(b), (played, played + 4000));
        let before = frames(&playback).len();
        playback.set_state(b, KSSTATE_RUN).unwrap();
        for _ in 0..40 {
            play(&playback, 1000);
        }
        assert_eq!(kept.ended(), Some(STATUS_SUCCESS));
        let loud: Vec<i16> = frames(&playback)[before..].iter().map(|f| f.0).filter(|&s| s != 0).collect();
        assert!((3999..=4001).contains(&loud.len()), "{} frames of the write kept", loud.len());
        assert!(loud[2..].iter().all(|&s| s == 3000));
        assert!(loud[..2].iter().all(|&s| (1000..=3000).contains(&s)), "from the last sample played: {:?}", &loud[..2]);
        playback.close(a);
    }

    #[test]
    fn eight_bits_are_unsigned_and_silent_at_128() {
        let playback = output();
        let eight = WaveFormat { bits_per_sample: 8, block_align: 2, avg_bytes_per_sec: 88200, ..stereo() };
        let voice = playback.open(eight).unwrap();
        playback.set_state(voice, KSSTATE_RUN).unwrap();
        // The last frame lacks its right sample: silence, not the lowest level.
        let write = send(&playback, voice, vec![255, 0, 129, 127, 192]);
        play(&playback, LEAD as usize + 4000);
        assert_eq!(write.ended(), Some(STATUS_SUCCESS));
        assert_eq!(playback.position(voice), (6, 6));
        let heard = frames(&playback);
        let start = heard.iter().position(|&f| f != (0, 0)).unwrap();
        assert_eq!(heard[start..start + 4], [(32512, -32768), (256, -256), (16384, 0), (0, 0)]);
    }

    #[test]
    fn a_mono_voice_plays_on_both_channels() {
        let playback = output();
        let mono = playback.open(format(1, 44100)).unwrap();
        let stereo = playback.open(stereo()).unwrap();
        playback.set_state(mono, KSSTATE_RUN).unwrap();
        playback.set_state(stereo, KSSTATE_RUN).unwrap();
        let samples: Vec<u8> = (1..=1000i16).flat_map(|s| s.to_le_bytes()).collect();
        let write = send(&playback, mono, samples);
        send(&playback, stereo, (0..1000).flat_map(|_| [0u8, 0, 100, 0]).collect());
        play(&playback, LEAD as usize + 4000);
        assert_eq!(write.ended(), Some(STATUS_SUCCESS));
        assert_eq!(playback.position(mono), (2000, 2000), "in its own bytes");
        let heard = frames(&playback);
        let start = heard.iter().position(|&f| f != (0, 0)).unwrap();
        let expected: Vec<(i16, i16)> = (1..=1000i16).map(|s| (s, s + 100)).collect();
        assert_eq!(heard[start..start + 1000], expected[..]);
    }
}
