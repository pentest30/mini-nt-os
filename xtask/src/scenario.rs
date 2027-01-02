//! Boot scenarios (ADR-018, 06 §6): one directory per scenario in
//! `tests/boot/`, whose `scenario.txt` names the kernel features, the CPUs to
//! boot on and the serial markers. The directory can later hold the
//! scenario's own files.
//!
//! ```text
//! # Whole-line comment.
//! features = test-stack-overflow
//! cpus     = default, intel
//! timeout  = 120
//! expect   = marker
//! expect   = marker A | marker B
//! forbid   = marker
//! forbid-line-start = prefix
//! requires = userland, native
//! disk     = system
//! boots    = 2
//! screen   = 640 400 3A6EA5
//! keys     = marker => shift-h i ret
//! ```
//!
//! - `features`: ntoskrnl features, comma-separated (default: none).
//! - `cpus`: `default`, `intel` or QEMU `-cpu` models (default: `default`).
//! - `timeout`: upper bound in seconds (default: 120); a run stops as soon
//!   as its verdict is known.
//! - `expect`: must appear in the serial log; with `|`, one of them.
//! - `forbid`: fails the run as soon as it appears anywhere.
//! - `forbid-line-start`: fails the run as soon as a line starts with it.
//! - `requires`, comma-separated; without one of them, the scenario is
//!   skipped:
//!   - `userland`: the ramdisk gets the fetched ReactOS userland (`NTDLL.DLL`
//!     and the NLS tables);
//!   - `native`: the ramdisk gets the native test programs of
//!     `tests/native/`, compiled with MinGW or clang (`xtask/src/native.rs`);
//!   - `rostests`: the ramdisk gets the ReactOS apitests (`NTAPITST.EXE`,
//!     `K32APITST.EXE` and their runners, `xtask/src/rostests.rs`), built
//!     from the tree that `cargo xtask rostests-fetch` clones;
//!   - `icd`: the Mesa ICD of Direct3D (ADR-025), `mesaicd.dll` as
//!     `cargo xtask icd-build` built and checked it, with its licence
//!     notices (`xtask/src/icd.rs`). At 50 MiB, it is too much for the ramdisk
//!     of a scenario without `memory`, 128 MiB at most: the scenario gets a system
//!     disk `C:` of its own, the ramdisk's files and the ICD's (with
//!     `requires = userland`; no other `disk`, no `app`).
//!   - `game`: the reference game of M8 (`xtask/src/game.rs`) as
//!     `cargo xtask fetch-game` checked and unpacked it, in `C:\QUAKE` of the
//!     ICD's disk (with `requires = icd`), which also gets the rest of the
//!     ReactOS tree: the engine loads DLLs by name.
//!   - `ghost-recon`: the files of Ghost Recon's CD (`xtask/src/ghost_recon.rs`)
//!     as `cargo xtask fetch-ghost-recon` checked and copied them, in
//!     `C:\GRECON` of a system disk of their own, with the whole ReactOS
//!     tree and room for the installation (with `requires = userland`; no
//!     `icd`, no `app`, no other `disk`).
//!   - `ghost-recon-gog`: Ghost Recon's GOG installer
//!     (`xtask/src/ghost_recon_gog.rs`) as `cargo xtask fetch-ghost-recon-gog`
//!     checked and copied it, in `C:\GOG` of the ICD's disk (with
//!     `requires = icd`: the game draws through wined3d), which also gets
//!     the rest of the ReactOS tree and room for the installation (no
//!     `game`).
//!   - `accelerator`: QEMU with an accelerator (`--accel`, or
//!     `QEMU_ACCEL`); under TCG, the scenario is skipped (`quake-timedemo`,
//!     whose demo would end on BELOW after 40 minutes there).
//! - `apitests-floor = N` (with `requires = rostests`, and only then): at
//!   least N apitests must pass, the count of the last measurement; the
//!   share of passing tests is also compared to the M5 threshold, and only
//!   reported.
//! - `disk = installed`: a single GPT disk holds the real ESP and system
//!   partition, replacing the external virtual FAT boot disk.
//! - `disk = system-gpt`: wraps the FAT image in a GPT Basic Data partition;
//!   the two GPT copies are checked and the partition extracted for fsck.
//! - `disk = ntfs-data`: a disposable GPT/NTFS data disk on D:, generated with
//!   mkntfs/ntfscp. Its SHA-256 must remain unchanged after the boot.
//! - `disk = foreign`: a GPT disk with a FAT32 Basic Data partition that is not
//!   named for Mino, as someone's. Its SHA-256 must remain unchanged (ADR-036).
//! - `cd = 1`: a CD drive, the slave of the secondary IDE channel, with the first
//!   of two discs that xtask makes (`xtask/src/cd.rs`); `keys` changes it.
//!   `cd = ahci`: the drive is a SATA one, on an AHCI controller, that of
//!   `disk-bus = ahci` if there is one.
//! - `disk-bus = ahci` or `nvme` (with a `disk`): that disk is plugged into an
//!   AHCI controller (SATA), or is an NVMe disk, instead of the IDE one.
//! - `disk = system`: the image of the ramdisk is also the system disk `C:`,
//!   a file attached as the master of the secondary IDE channel, which the
//!   boots share; after the last one, `fsck.vfat -n` must find it clean
//!   (skipped, with a warning, without dosfstools).
//! - `disk-free = MIB` (with `disk = system`): the system disk is an image of its
//!   own, with the files of the ramdisk and that much free room, at least: more
//!   than a ramdisk can have.
//! - `ramdisk-free = MIB`: leaves that much free room on the RAM disk, at
//!   least (4 MiB without it); the disk takes half of `memory` at most, 128 MiB
//!   without it, and no more than the loader takes (512 MiB,
//!   `abi::RAMDISK_MAX_BYTES`).
//! - `disk = target`: attaches a new, blank secondary ATA disk (288 MiB,
//!   `partition::SETUP_TARGET_BYTES`). It is never copied from the ramdisk
//!   and is not checked as a FAT volume; setup scenarios use it as a
//!   non-system installation candidate. With `disk = installed` too, the
//!   installed image is the primary boot disk and the target the secondary
//!   master.
//! - `reboot = target` (with `disk = installed`, `disk = target` and `boots`
//!   from 2): every boot after the first starts from the target disk alone,
//!   as the primary master: what the first boot installed there must boot.
//! - `boots`: how many times QEMU boots (default 1). Every boot but the last
//!   must end with QEMU (the kernel resets the machine, and `-no-reboot`
//!   makes QEMU exit); the `expect` markers are looked for in all the serial
//!   logs, the last boot's included.
//! - `smp = N`: the guest has N processors (QEMU's `-smp`, 1 to 32,
//!   ADR-029); without it, those of `cargo xtask test --smp`, else one. The
//!   key `cpus` names CPU models (`default`, `intel`), not a number.
//! - `net = e1000`: the guest has a network card, QEMU's Intel 82540EM, on a
//!   user network cut off the host and the world, its frames recorded in
//!   `net.pcap` of the run directory (M9, `net-ping`); without it, the guest
//!   has no network card.
//! - `net = usb`: the same network, whose card is the USB device `usb-net` of `usb =`
//!   or `plug:`, which speaks RNDIS as a phone that shares its Internet does: without
//!   one plugged in, the guest has no card. Its address ends with its place,
//!   `52:54:00:12:34:02` for `usb0-2` (`usb-network`).
//! - `frame = TEXT` (with `net`): the capture must have a frame that reads so
//!   (`arp who-has 10.0.2.2 tell 10.0.2.15`, `xtask/src/pcap.rs`), one line
//!   per frame, in order, others between them or not.
//! - `echo = ADDRESS:PORT` (with `net`): the guest finds there, in QEMU's
//!   network (`10.0.2.100:7`), a server of `xtask` that sends back what it gets
//!   (`crate::echo`). It serves one connection for each start of QEMU.
//! - `http = ADDRESS:PORT` (with `net`): the guest finds there an HTTP server of
//!   `xtask`, whose `/N` has N bytes (`crate::http`), for one connection at a
//!   time; several lines, several servers, each with its port. The capture then has the first 128
//!   bytes of each frame.
//! - `machine = q35`: QEMU's `q35`, an ICH9 motherboard, nearer to a PC of
//!   today than its default `pc`: its ACPI tables have a reset register, and it
//!   has no IDE controller, so a disk needs `disk-bus` (`restart-acpi`).
//! - `ps2 = off`: the guest has no 8042, so neither a PS/2 keyboard nor a PS/2
//!   mouse, as a recent PC (`no-ps2`). `keys` then reach a USB keyboard only.
//! - `usb = CONTROLLER DEVICE…`: the guest has a controller of USB ports, QEMU's
//!   `qemu-xhci` or `nec-usb-xhci`, with these devices plugged in (`usb-kbd`,
//!   `usb-mouse`, `usb-tablet`, `usb-hub`, `usb-storage`, `usb-net`; `:full` after a keyboard,
//!   a mouse or a tablet for one of full speed);
//!   one line per controller (M9, `usb-controllers`). `qemu-xhci:usb2` has no port of USB 3.
//! - `stick = journal`: what `usb-storage` holds: a stick of Mino, made for the journal
//!   of the kernel, whose files alone may change; `stick = foreign`: someone's, of which
//!   no byte may change (`crate::stick`). Without it, it holds nothing.
//! - `journal = START: MARKER => …` (with `stick = journal`): once QEMU has ended, the
//!   journal of that start, from 1, must have these markers, in this order.
//! - `vga = vmware`: the guest has the VMware SVGA II card of QEMU (`-vga
//!   vmware`, 2D only) instead of the standard VGA (`vmsvga-2d`).
//! - `power-cut = BOOT => MARKER => …` (BOOT before the last): that boot ends
//!   with a power cut instead of a reset: once the markers are in its serial
//!   log, in this order, QEMU is killed, and what the guest had not written
//!   to the disk is lost, as when the machine is switched off. The boot
//!   fails if QEMU exits before. No `keys` line is typed after it: the next
//!   boots show what the disk kept.
//! - `expect-last = MARKER => …`: the markers must appear in the serial log
//!   of the last boot itself, in this order (an `expect` marker may come
//!   from any boot).
//! - `screen = X Y RRGGBB`: once the markers are found, the screen of the
//!   last boot is dumped (`screen.ppm` in the run directory) and the pixel
//!   at column X, row Y must have this colour (`xtask/src/screen.rs`).
//! - `screen-wait = SECONDS` (with `screen`): the screen may take that long
//!   to show the pixels once the markers are found (what keys started is
//!   slow to appear): it is dumped again every second until it does.
//! - `screen-size = WIDTH HEIGHT` (with `screen`): the dumped screen must
//!   also have that size (a scenario that changes the display mode).
//! - `keys = MARKER => KEY…`: once MARKER is in the serial log of the boot,
//!   QEMU's monitor types the keys, one after the other (`sendkey`, with
//!   QEMU's key names: `a`, `shift-a`, `ret`, `spc`…), once
//!   (`xtask/src/screen.rs`). A KEY can be a quoted text, `"dir C:\"`: the
//!   keys that type its characters on a US keyboard. The `keys` lines fire
//!   in their order. `nmi` sends an NMI instead: each processor then says
//!   what it was doing (`[nmi]` lines, `hal::nmi`), and the kernel reports
//!   its threads (`[threads]` lines, `ke::report`). `plug:usbC-N=DEVICE`
//!   plugs DEVICE into the controller C (from 0) under this name, and
//!   `unplug:usbC-N` pulls out the one that has it, those of `usb` included (N
//!   from 1). `cd:1` and `cd:2` put a disc in the drive of `cd`, in the place of
//!   the one that is there; `cd:eject` takes it out. `hold:MS:KEY` keeps a key
//!   down while the next ones go on.
//! - `initial-command = PROGRAM.EXE`: this Win32 test program of
//!   `tests/native/` (or of the rostests) takes the place of `winlogon.exe` on the ramdisk, so
//!   that `smss` starts it as its initial command (with `requires =
//!   userland, native`).
//! - `session = PROGRAM.EXE` (with `requires = userland, native`, a system
//!   disk and `boots` from 2): the real `winlogon` sets the system up
//!   (minoinit, first boot), then logs Administrator on (autologon), and
//!   `userinit` starts this test program of `tests/native/` as the shell,
//!   with `/session` on its command line: it runs in the user's session,
//!   under the user's token, with `lsass` and the user's profile. The SOFTWARE
//!   hive of the disk names it (`Winlogon\Shell`).
//! - `shell = explorer` (with `requires = userland`): the boot disk also
//!   takes the shell, `explorer.exe` in `WINDOWS`, and the DLLs it imports
//!   that the other scenarios' disk does not have (`browseui`, `shdocvw`),
//!   which userinit starts after the logon.

use std::fs;
use std::net::SocketAddrV4;
use std::path::Path;
use std::time::Duration;

use crate::qemu::{Board, Card, Cpu, DiskBus, Network, UsbDevice, Vga};
use crate::Result;

/// The sound card of a scenario (`audio`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Audio {
    /// `hda`: QEMU's Intel HDA and its output codec, recorded in
    /// `sound.wav`.
    Hda,
    /// `hda-duplex`: the duplex codec, whose input captures silence.
    HdaDuplex,
}

impl Audio {
    /// The machine's card, its sound written in `run_dir`.
    pub fn card(self, run_dir: &std::path::Path) -> crate::qemu::SoundCard {
        match self {
            Audio::Hda => crate::qemu::SoundCard::Output(run_dir.join("sound.wav")),
            Audio::HdaDuplex => crate::qemu::SoundCard::Duplex,
        }
    }
}

pub struct Scenario {
    pub name: String,
    pub features: Vec<String>,
    pub cpus: Vec<Cpu>,
    pub timeout: Duration,
    pub requires_userland: bool,
    pub requires_native: bool,
    /// Les apitests de ReactOS (rostests-build) au disque de démarrage.
    pub requires_rostests: bool,
    /// The Mesa ICD (`requires = icd`) on a system disk `C:` of its own.
    pub requires_icd: bool,
    /// The reference game of M8 (`requires = game`) in `C:\QUAKE` of the
    /// ICD's disk.
    pub requires_game: bool,
    /// Ghost Recon's CD (`requires = ghost-recon`) in `C:\GRECON` of a
    /// system disk of its own.
    pub requires_ghost_recon: bool,
    /// Ghost Recon's GOG installer (`requires = ghost-recon-gog`) in
    /// `C:\GOG` of the ICD's disk.
    pub requires_ghost_recon_gog: bool,
    /// An accelerator of QEMU (`requires = accelerator`): skipped under TCG.
    pub requires_accelerator: bool,
    /// Les apitests qui doivent passer au moins (`apitests-floor`) : ceux
    /// qui passaient à la dernière mesure.
    pub apitests_floor: Option<u32>,
    /// The ramdisk image is also the system disk `C:`.
    pub system_disk: bool,
    /// Read-only NTFS data disk in a GPT partition, generated by ntfs-3g.
    pub ntfs_disk: bool,
    /// A disk with someone's FAT32 partition, which must stay as it is.
    pub foreign_disk: bool,
    /// What the disk is plugged into.
    pub disk_bus: DiskBus,
    /// Wrap the system volume in GPT rather than using raw FAT.
    pub gpt_disk: bool,
    /// One real GPT image holds the ESP and system volume.
    pub installed_disk: bool,
    /// Un disque ATA secondaire vide, distinct du système courant.
    pub target_disk: bool,
    /// The boots after the first start from the target disk alone.
    pub reboot_target: bool,
    pub boots: u32,
    /// Guest memory in MiB (`memory`); the QEMU default without it.
    pub memory_mb: Option<u32>,
    /// Free room of the system disk in MiB, at least, which is then not a copy of
    /// the RAM disk (`disk-free`).
    pub disk_free_mib: Option<u32>,
    /// Free room of the RAM disk in MiB, at least (`ramdisk-free`).
    pub ramdisk_free_mib: u32,
    /// Processors of the guest (`smp`, QEMU's `-smp`, ADR-029); without it,
    /// those of `cargo xtask test --smp`, else one.
    pub smp: Option<u32>,
    /// The guest has a sound card: `audio = hda` (QEMU's Intel HDA and its
    /// output codec), whose output QEMU writes to `sound.wav` of the run
    /// directory, or `audio = hda-duplex` (its duplex codec, an input that
    /// captures silence).
    pub audio: Option<Audio>,
    /// What plays the guest's network card (`net = e1000`, `net = usb`), its frames
    /// recorded.
    pub net: Option<Card>,
    /// Where it finds the echo server of `xtask` (`echo = 10.0.2.100:7`,
    /// `crate::echo`), which serves one connection at a time.
    pub echo: Option<SocketAddrV4>,
    /// Where it finds the HTTP servers of `xtask` (`http = 10.0.2.100:80`,
    /// `crate::http`).
    pub http: Vec<SocketAddrV4>,
    /// The frames that must have crossed it, in order (`frame = TEXT`,
    /// `crate::pcap`).
    pub frames: Vec<String>,
    /// The guest's graphics card: `vga = vmware` (QEMU's `-vga vmware`, the
    /// VMware SVGA II), or the standard VGA without it.
    pub vga: Vga,
    /// The guest's motherboard (`machine`).
    pub board: Board,
    /// The guest has an 8042, with its PS/2 keyboard and mouse (all but `ps2 =
    /// off`).
    pub ps2: bool,
    /// A CD drive, with the first disc of [`crate::cd`], and what it is plugged into.
    pub cd: Option<DiskBus>,
    /// The guest's controllers of USB ports, one per `usb` line.
    pub usb: Vec<crate::qemu::Usb>,
    /// What the stick `usb-storage` holds (`stick`, `crate::stick`).
    pub stick: Option<crate::stick::Kind>,
    /// What the journal of each start must say on it (`journal`).
    pub journal: Vec<crate::stick::Told>,
    /// The tones the guest must play, in order (`sound = HZ MS`), checked in
    /// `sound.wav` once QEMU has ended (`crate::wav`).
    pub sound: Vec<crate::wav::Tone>,
    /// The longest silence, in ms, that may split one of the `sound` tones
    /// (`sound-gap`): an underrun a loaded host causes (`crate::wav::join`).
    pub sound_gap_ms: Option<u32>,
    /// The voices the guest must play at once, mixed by the kernel
    /// (`voice = HZ MS` or `voice = HZ MIN-MAX`), found among each other in
    /// `sound.wav` (`crate::wav::voices`), the first lasting through the
    /// others.
    pub voices: Vec<crate::wav::Voice>,
    /// Pixels the screen must show once the markers are found.
    pub screen: Vec<crate::screen::Pixel>,
    /// How long the screen may take to show them once the markers are found
    /// (`screen-wait`, in seconds): captured again until it does; 0, one
    /// capture.
    pub screen_wait: Duration,
    /// The size the dumped screen must have (`screen-size`), if given.
    pub screen_size: Option<(u32, u32)>,
    /// The test program that takes the place of `winlogon.exe`.
    pub initial_command: Option<String>,
    /// The boot disk takes the shell, `explorer.exe`, and its imports.
    pub shell: bool,
    /// The test program that userinit starts as the shell, in the session
    /// of the logged-on user (`session`).
    pub session: Option<String>,
    /// Keys to type once a marker is in the serial log, in order.
    pub keys: Vec<Keys>,
    /// An application of the M7 bench (`app = ID`, `xtask/src/apps.rs`):
    /// its installer and the probe's command file go to a larger system
    /// disk `C:`, which holds the whole ReactOS tree.
    pub app: Option<String>,
    /// The bench runs the installer visible (`interactive`), without its
    /// silent switches: QEMU's mouse drives its wizard.
    pub interactive: bool,
    /// The boot that ends with a power cut, and the markers after which it
    /// is cut.
    pub power_cut: Option<(u32, Sequence)>,
    /// Markers of the last boot's own serial log, each list in its order.
    expect_last: Vec<Sequence>,
    expect: Vec<Vec<String>>,
    forbid: Vec<String>,
    forbid_line_start: Vec<String>,
}

/// Markers that must appear in a serial log in this order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sequence(Vec<String>);

impl Sequence {
    /// `MARKER => MARKER…`.
    fn parse(value: &str) -> std::result::Result<Self, String> {
        let markers: Vec<String> = value.split("=>").map(|marker| marker.trim().to_string()).collect();
        if markers.iter().any(String::is_empty) {
            return Err("expected `MARKER => MARKER…`".into());
        }
        Ok(Self(markers))
    }

    /// The markers are in `log`, each after the end of the one before.
    pub fn found_in(&self, log: &str) -> bool {
        let mut rest = log;
        for marker in &self.0 {
            match rest.find(marker.as_str()) {
                Some(at) => rest = &rest[at + marker.len()..],
                None => return false,
            }
        }
        true
    }
}

impl std::fmt::Display for Sequence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.join(" => "))
    }
}

/// Keys that QEMU's monitor types once `after` is in the serial log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keys {
    pub after: String,
    pub keys: Vec<String>,
}

impl Keys {
    /// `MARKER => KEY…`, where a KEY can also be `"TEXT"`: the keys that type
    /// each character of TEXT on a US keyboard.
    fn parse(value: &str) -> std::result::Result<Self, String> {
        let (after, keys) = value.split_once("=>").ok_or("expected `MARKER => KEY…`")?;
        let (after, keys) = (after.trim(), key_names(keys)?);
        if after.is_empty() || keys.is_empty() {
            return Err("expected `MARKER => KEY…`".into());
        }
        Ok(Self { after: after.to_string(), keys })
    }
}

/// QEMU's key names in `text`: words separated by blanks, each one a key
/// name, or `"TEXT"`, which gives the keys of its characters
/// ([`key_of_char`]).
fn key_names(text: &str) -> std::result::Result<Vec<String>, String> {
    let mut keys = Vec::new();
    let mut rest = text.trim_start();
    while !rest.is_empty() {
        if let Some(quoted) = rest.strip_prefix('"') {
            let (inner, after) = quoted.split_once('"').ok_or("a `\"` without its end")?;
            for c in inner.chars() {
                keys.push(key_of_char(c).ok_or_else(|| format!("no key types `{c}`"))?);
            }
            rest = after.trim_start();
        } else {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            let word = &rest[..end];
            let command = crate::screen::usb_command(word)
                .or_else(|| crate::screen::cd_command(word, std::path::Path::new("")))
                .or_else(|| crate::screen::hold_command(word));
            if ["plug:", "unplug:", "cd:", "hold:"].iter().any(|kind| word.starts_with(kind)) && command.is_none() {
                return Err(format!("`{word}` makes no sense"));
            }
            keys.push(word.to_string());
            rest = rest[end..].trim_start();
        }
    }
    Ok(keys)
}

/// The QEMU key name (`sendkey`) that types `c` on a US keyboard, with
/// `shift-` if it takes Shift; `None` for a character without a key (or
/// `"`, which ends a quoted text).
fn key_of_char(c: char) -> Option<String> {
    let plain = |name: &str| Some(name.to_string());
    let shifted = |name: &str| Some(format!("shift-{name}"));
    match c {
        'a'..='z' | '0'..='9' => Some(c.to_string()),
        'A'..='Z' => shifted(&c.to_ascii_lowercase().to_string()),
        ' ' => plain("spc"),
        '.' => plain("dot"),
        ',' => plain("comma"),
        '/' => plain("slash"),
        '\\' => plain("backslash"),
        ';' => plain("semicolon"),
        '\'' => plain("apostrophe"),
        '-' => plain("minus"),
        '=' => plain("equal"),
        '[' => plain("bracket_left"),
        ']' => plain("bracket_right"),
        '`' => plain("grave_accent"),
        ':' => shifted("semicolon"),
        '>' => shifted("dot"),
        '<' => shifted("comma"),
        '?' => shifted("slash"),
        '|' => shifted("backslash"),
        '_' => shifted("minus"),
        '+' => shifted("equal"),
        '{' => shifted("bracket_left"),
        '}' => shifted("bracket_right"),
        '~' => shifted("grave_accent"),
        '!' => shifted("1"),
        '@' => shifted("2"),
        '#' => shifted("3"),
        '$' => shifted("4"),
        '%' => shifted("5"),
        '^' => shifted("6"),
        '&' => shifted("7"),
        '*' => shifted("8"),
        '(' => shifted("9"),
        ')' => shifted("0"),
        _ => None,
    }
}

/// State of a boot, judged from its serial log so far.
#[derive(Debug, PartialEq)]
pub enum Verdict {
    Pass,
    Fail(String),
    /// Still missing these markers.
    Pending(Vec<String>),
}

impl Scenario {
    /// The machine's network card, its frames recorded in `run_dir`.
    pub fn network(&self, run_dir: &Path) -> Network {
        let Some(card) = self.net else { return Network::None };
        Network::Isolated { card, capture: run_dir.join(crate::pcap::FILE), echo: self.echo, http: self.http.clone() }
    }

    /// The scenario needs an accelerator of QEMU (`requires = accelerator`)
    /// and this run has none: QEMU would emulate the processor (TCG).
    pub fn missing_accelerator(&self, accelerated: bool) -> bool {
        self.requires_accelerator && !accelerated
    }

    pub fn parse(name: &str, text: &str) -> Result<Self> {
        let mut sc = Scenario {
            name: name.to_string(),
            features: Vec::new(),
            cpus: vec![Cpu::Default],
            timeout: Duration::from_secs(120),
            requires_userland: false,
            requires_native: false,
            requires_rostests: false,
            requires_icd: false,
            requires_game: false,
            requires_ghost_recon: false,
            requires_ghost_recon_gog: false,
            requires_accelerator: false,
            apitests_floor: None,
            system_disk: false,
            ntfs_disk: false,
            foreign_disk: false,
            disk_bus: DiskBus::Ide,
            gpt_disk: false,
            installed_disk: false,
            target_disk: false,
            reboot_target: false,
            boots: 1,
            memory_mb: None,
            disk_free_mib: None,
            ramdisk_free_mib: 0,
            smp: None,
            audio: None,
            net: None,
            echo: None,
            http: Vec::new(),
            frames: Vec::new(),
            vga: Vga::Standard,
            board: Board::Pc,
            ps2: true,
            cd: None,
            usb: Vec::new(),
            stick: None,
            journal: Vec::new(),
            sound: Vec::new(),
            sound_gap_ms: None,
            voices: Vec::new(),
            screen: Vec::new(),
            screen_wait: Duration::ZERO,
            screen_size: None,
            initial_command: None,
            session: None,
            shell: false,
            keys: Vec::new(),
            app: None,
            interactive: false,
            power_cut: None,
            expect_last: Vec::new(),
            expect: Vec::new(),
            forbid: Vec::new(),
            forbid_line_start: Vec::new(),
        };
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let at = || format!("{name}/{SCENARIO_FILE}:{}", n + 1);
            let (key, value) = line
                .split_once('=')
                .map(|(k, v)| (k.trim(), v.trim()))
                .ok_or_else(|| format!("{}: expected `key = value`", at()))?;
            let list = || value.split(',').map(str::trim).filter(|s| !s.is_empty());
            match key {
                "features" => sc.features = list().map(String::from).collect(),
                "cpus" => sc.cpus = list().map(Cpu::parse).collect(),
                "timeout" => {
                    let secs = value.parse().map_err(|_| format!("{}: timeout `{value}` is not a number", at()))?;
                    sc.timeout = Duration::from_secs(secs);
                }
                "expect" => {
                    let any: Vec<String> = value.split('|').map(|m| m.trim().to_string()).collect();
                    // An empty marker is in every log.
                    if any.iter().any(String::is_empty) {
                        return Err(format!("{}: `{value}` has an empty marker (`|` separates them)", at()));
                    }
                    // Each marker is looked for in the whole log: one line of it satisfies both.
                    if sc.expect.contains(&any) {
                        return Err(format!("{}: `{value}` is expected twice, which asks for one line only", at()));
                    }
                    sc.expect.push(any);
                }
                "expect-last" => sc.expect_last.push(Sequence::parse(value).map_err(|e| format!("{}: {e}", at()))?),
                "power-cut" => {
                    let (boot, after) = value
                        .split_once("=>")
                        .ok_or_else(|| format!("{}: expected `power-cut = BOOT => MARKER…`", at()))?;
                    let boot =
                        boot.trim().parse().ok().filter(|&boot| boot >= 1).ok_or_else(|| {
                            format!("{}: power-cut boot `{}` is not a number from 1", at(), boot.trim())
                        })?;
                    sc.power_cut = Some((boot, Sequence::parse(after).map_err(|e| format!("{}: {e}", at()))?));
                }
                "forbid" => sc.forbid.push(value.to_string()),
                "forbid-line-start" => sc.forbid_line_start.push(value.to_string()),
                "initial-command" => sc.initial_command = Some(value.to_string()),
                "session" => sc.session = Some(value.to_string()),
                "interactive" => match value {
                    "yes" => sc.interactive = true,
                    _ => return Err(format!("{}: unknown interactive `{value}`", at())),
                },
                "shell" => match value {
                    "explorer" => sc.shell = true,
                    _ => return Err(format!("{}: unknown shell `{value}`", at())),
                },
                "apitests-floor" => {
                    let floor =
                        value.parse().map_err(|_| format!("{}: apitests-floor `{value}` is not a number", at()))?;
                    sc.apitests_floor = Some(floor);
                }
                "screen" => sc.screen.push(crate::screen::Pixel::parse(value).map_err(|e| format!("{}: {e}", at()))?),
                "screen-size" => {
                    let size = value
                        .split_once(' ')
                        .and_then(|(width, height)| Some((width.trim().parse().ok()?, height.trim().parse().ok()?)));
                    sc.screen_size =
                        Some(size.ok_or_else(|| format!("{}: screen-size `{value}`: WIDTH HEIGHT", at()))?);
                }
                "screen-wait" => {
                    let secs = value.parse().map_err(|_| format!("{}: screen-wait `{value}` is not a number", at()))?;
                    sc.screen_wait = Duration::from_secs(secs);
                }
                "keys" => sc.keys.push(Keys::parse(value).map_err(|e| format!("{}: {e}", at()))?),
                "app" => {
                    crate::apps::find(value)
                        .ok_or_else(|| format!("{}: `{value}` is not an application of the bench", at()))?;
                    sc.app = Some(value.to_string());
                    sc.system_disk = true;
                }
                "disk" => match value {
                    "system" => sc.system_disk = true,
                    "ntfs-data" => sc.ntfs_disk = true,
                    "foreign" => sc.foreign_disk = true,
                    "target" => sc.target_disk = true,
                    "installed" => {
                        sc.system_disk = true;
                        sc.gpt_disk = true;
                        sc.installed_disk = true;
                    }
                    "system-gpt" => {
                        sc.system_disk = true;
                        sc.gpt_disk = true;
                    }
                    _ => return Err(format!("{}: unknown disk `{value}`", at())),
                },
                "disk-bus" => sc.disk_bus = DiskBus::parse(value).map_err(|e| format!("{}: {e}", at()))?,
                "reboot" => match value {
                    "target" => sc.reboot_target = true,
                    _ => return Err(format!("{}: unknown reboot `{value}`", at())),
                },
                "boots" => {
                    sc.boots = value
                        .parse()
                        .ok()
                        .filter(|&boots| boots >= 1)
                        .ok_or_else(|| format!("{}: boots `{value}` is not a number from 1", at()))?;
                }
                "memory" => {
                    let mib = value
                        .parse()
                        .ok()
                        .filter(|&mib| mib >= 64)
                        .ok_or_else(|| format!("{}: memory `{value}` is not a number of MiB from 64", at()))?;
                    sc.memory_mb = Some(mib);
                }
                "disk-free" => {
                    let mib = value.parse().ok().filter(|&mib| mib >= 1);
                    let wrong = || format!("{}: disk-free `{value}` is not a number of MiB from 1", at());
                    sc.disk_free_mib = Some(mib.ok_or_else(wrong)?);
                }
                "ramdisk-free" => {
                    let mib = value.parse().ok().filter(|&mib| mib >= 1);
                    sc.ramdisk_free_mib =
                        mib.ok_or_else(|| format!("{}: ramdisk-free `{value}` is not a number of MiB from 1", at()))?;
                }
                "audio" => match value {
                    "hda" => sc.audio = Some(Audio::Hda),
                    "hda-duplex" => sc.audio = Some(Audio::HdaDuplex),
                    _ => return Err(format!("{}: unknown audio `{value}`", at())),
                },
                "net" => match value {
                    "e1000" => sc.net = Some(Card::E1000),
                    "usb" => sc.net = Some(Card::Usb),
                    _ => return Err(format!("{}: unknown net `{value}`", at())),
                },
                "frame" => sc.frames.push(value.to_string()),
                "echo" => sc.echo = Some(crate::echo::parse(value).map_err(|e| format!("{}: {e}", at()))?),
                "http" => sc.http.push(crate::echo::parse(value).map_err(|e| format!("{}: {e}", at()))?),
                "machine" => sc.board = Board::parse(value).map_err(|e| format!("{}: {e}", at()))?,
                "ps2" => match value {
                    "off" => sc.ps2 = false,
                    _ => return Err(format!("{}: unknown ps2 `{value}`", at())),
                },
                "cd" => match value {
                    "1" => sc.cd = Some(DiskBus::Ide),
                    "ahci" => sc.cd = Some(DiskBus::Ahci),
                    _ => return Err(format!("{}: unknown cd `{value}`", at())),
                },
                "usb" => sc.usb.push(crate::qemu::Usb::parse(value).map_err(|e| format!("{}: {e}", at()))?),
                "stick" => sc.stick = Some(crate::stick::Kind::parse(value).map_err(|e| format!("{}: {e}", at()))?),
                "journal" => {
                    sc.journal.push(crate::stick::Told::parse(value).map_err(|e| format!("{}: {e}", at()))?);
                }
                "vga" => match value {
                    "vmware" => sc.vga = Vga::Vmware,
                    _ => return Err(format!("{}: unknown vga `{value}`", at())),
                },
                "sound" => sc.sound.push(crate::wav::Tone::parse(value).map_err(|e| format!("{}: {e}", at()))?),
                "voice" => sc.voices.push(crate::wav::Voice::parse(value).map_err(|e| format!("{}: {e}", at()))?),
                "sound-gap" => {
                    let gap = value
                        .parse()
                        .ok()
                        .filter(|&gap| gap >= 1)
                        .ok_or_else(|| format!("{}: sound-gap `{value}` is not a number of ms from 1", at()))?;
                    sc.sound_gap_ms = Some(gap);
                }
                "smp" => {
                    let processors = crate::qemu::parse_smp(value).map_err(|e| format!("{}: {e}", at()))?;
                    sc.smp = Some(processors);
                }
                "requires" => {
                    for requirement in list() {
                        match requirement {
                            "userland" => sc.requires_userland = true,
                            "native" => sc.requires_native = true,
                            "rostests" => sc.requires_rostests = true,
                            "icd" => {
                                sc.requires_icd = true;
                                sc.system_disk = true;
                            }
                            "game" => sc.requires_game = true,
                            "ghost-recon" => {
                                sc.requires_ghost_recon = true;
                                sc.system_disk = true;
                            }
                            "ghost-recon-gog" => sc.requires_ghost_recon_gog = true,
                            "accelerator" => sc.requires_accelerator = true,
                            _ => return Err(format!("{}: unknown requirement `{requirement}`", at())),
                        }
                    }
                }
                _ => return Err(format!("{}: unknown key `{key}`", at())),
            }
            if value.is_empty() && key != "features" {
                return Err(format!("{}: `{key}` needs a value", at()));
            }
        }
        if sc.expect.is_empty() {
            return Err(format!("{name}/{SCENARIO_FILE}: no `expect` marker"));
        }
        if sc.cpus.is_empty() {
            return Err(format!("{name}/{SCENARIO_FILE}: empty `cpus`"));
        }
        if sc.initial_command.is_some() && !(sc.requires_userland && sc.requires_native) {
            return Err(format!("{name}/{SCENARIO_FILE}: `initial-command` needs `requires = userland, native`"));
        }
        if let Some(program) = &sc.session {
            if !(sc.requires_userland && sc.requires_native) {
                return Err(format!("{name}/{SCENARIO_FILE}: `session` needs `requires = userland, native`"));
            }
            if sc.initial_command.is_some() {
                return Err(format!("{name}/{SCENARIO_FILE}: `session` keeps winlogon: no `initial-command`"));
            }
            if !sc.system_disk || sc.boots < 2 {
                return Err(format!(
                    "{name}/{SCENARIO_FILE}: `session = {program}` sets up then logs on: a system disk and `boots` from 2"
                ));
            }
        }
        if (!sc.sound.is_empty() || !sc.voices.is_empty()) && sc.audio != Some(Audio::Hda) {
            return Err(format!("{name}/{SCENARIO_FILE}: `sound` or `voice` without `audio = hda`"));
        }
        if (!sc.frames.is_empty() || sc.echo.is_some() || !sc.http.is_empty()) && sc.net.is_none() {
            return Err(format!("{name}/{SCENARIO_FILE}: `frame`, `echo` or `http` without `net`"));
        }
        if !sc.journal.is_empty() && sc.stick != Some(crate::stick::Kind::Journal) {
            return Err(format!("{name}/{SCENARIO_FILE}: `journal` goes with `stick = journal`"));
        }
        if sc.stick.is_some() && sc.usb.is_empty() {
            return Err(format!("{name}/{SCENARIO_FILE}: `stick` needs a controller (`usb`)"));
        }
        let plugged = sc.usb.iter().any(|usb| usb.devices.iter().any(UsbDevice::is_phone));
        if plugged && sc.net != Some(Card::Usb) {
            return Err(format!("{name}/{SCENARIO_FILE}: `usb-net` without `net = usb`"));
        }
        // QEMU names what it forwards after its port alone.
        let mut ports: Vec<u16> = sc.http.iter().chain(&sc.echo).map(|server| server.port()).collect();
        ports.sort_unstable();
        if ports.windows(2).any(|two| two[0] == two[1]) {
            return Err(format!("{name}/{SCENARIO_FILE}: two servers of `echo` and `http` at the same port"));
        }
        let own_disk = sc.app.is_some() || sc.requires_icd || sc.requires_ghost_recon;
        if sc.disk_free_mib.is_some() && (!sc.system_disk || sc.gpt_disk || own_disk) {
            return Err(format!("{name}/{SCENARIO_FILE}: `disk-free` goes with `disk = system`, that of the ramdisk"));
        }
        if sc.sound_gap_ms.is_some() && sc.sound.is_empty() {
            return Err(format!("{name}/{SCENARIO_FILE}: `sound-gap` without `sound` tones"));
        }
        if sc.screen_size.is_some() && sc.screen.is_empty() {
            return Err(format!("{name}/{SCENARIO_FILE}: `screen-size` without `screen` pixels"));
        }
        if !sc.screen_wait.is_zero() && sc.screen.is_empty() {
            return Err(format!("{name}/{SCENARIO_FILE}: `screen-wait` without `screen` pixels"));
        }
        if sc.shell && !sc.requires_userland {
            return Err(format!("{name}/{SCENARIO_FILE}: `shell` needs `requires = userland`"));
        }
        if sc.requires_icd && !sc.requires_userland {
            return Err(format!("{name}/{SCENARIO_FILE}: `requires = icd` needs `requires = userland`"));
        }
        if sc.requires_icd && (sc.app.is_some() || sc.gpt_disk || sc.target_disk || sc.ntfs_disk || sc.foreign_disk) {
            return Err(format!(
                "{name}/{SCENARIO_FILE}: `requires = icd` brings its own system disk: no `app`, no other `disk`"
            ));
        }
        if sc.requires_game && !sc.requires_icd {
            return Err(format!("{name}/{SCENARIO_FILE}: `requires = game` needs `requires = icd`, whose disk has it"));
        }
        if sc.requires_ghost_recon_gog && !sc.requires_icd {
            return Err(format!(
                "{name}/{SCENARIO_FILE}: `requires = ghost-recon-gog` needs `requires = icd`, whose disk has it"
            ));
        }
        if sc.requires_ghost_recon_gog && sc.requires_game {
            return Err(format!(
                "{name}/{SCENARIO_FILE}: `requires = ghost-recon-gog` and `game` would share the ICD's disk: one game"
            ));
        }
        if sc.requires_ghost_recon && !sc.requires_userland {
            return Err(format!("{name}/{SCENARIO_FILE}: `requires = ghost-recon` needs `requires = userland`"));
        }
        if sc.requires_ghost_recon
            && (sc.requires_icd
                || sc.app.is_some()
                || sc.gpt_disk
                || sc.installed_disk
                || sc.target_disk
                || sc.ntfs_disk
                || sc.foreign_disk)
        {
            return Err(format!(
                "{name}/{SCENARIO_FILE}: `requires = ghost-recon` brings its own system disk: no `icd`, no `app`, no other `disk`"
            ));
        }
        if sc.requires_rostests != sc.apitests_floor.is_some() {
            return Err(format!("{name}/{SCENARIO_FILE}: `requires = rostests` goes with `apitests-floor`"));
        }
        // An installed image is the primary boot disk: the target can be the
        // secondary master beside it, not beside a system disk there.
        if (sc.ntfs_disk || sc.foreign_disk) && (sc.system_disk || sc.target_disk || sc.ntfs_disk && sc.foreign_disk) {
            return Err(format!("{name}/{SCENARIO_FILE}: a disk that must not change goes with no other `disk`"));
        }
        // Mino installs on ATA disks only, and writes to its own partition only.
        let bus_disk = sc.installed_disk || sc.ntfs_disk || sc.foreign_disk;
        if sc.disk_bus != DiskBus::Ide && (!bus_disk || sc.target_disk) {
            return Err(format!(
                "{name}/{SCENARIO_FILE}: `disk-bus` goes with `disk = installed`, `foreign` or `ntfs-data`"
            ));
        }
        if sc.board == Board::Q35 && sc.disk_bus == DiskBus::Ide && (bus_disk || sc.system_disk || sc.target_disk) {
            return Err(format!(
                "{name}/{SCENARIO_FILE}: `machine = q35` has no IDE controller: its disk needs `disk-bus`"
            ));
        }
        if sc.board == Board::Q35 && sc.cd == Some(DiskBus::Ide) {
            return Err(format!("{name}/{SCENARIO_FILE}: `machine = q35` has no IDE controller: `cd = ahci`"));
        }
        if sc.system_disk && sc.target_disk && !sc.installed_disk {
            return Err(format!("{name}/{SCENARIO_FILE}: a disk cannot be both system and target"));
        }
        if sc.power_cut.as_ref().is_some_and(|(boot, _)| *boot >= sc.boots) {
            return Err(format!("{name}/{SCENARIO_FILE}: `power-cut` names a boot before the last one"));
        }
        if sc.reboot_target && !(sc.installed_disk && sc.target_disk && sc.boots >= 2) {
            return Err(format!(
                "{name}/{SCENARIO_FILE}: `reboot = target` needs `disk = installed`, `disk = target` and `boots` from 2"
            ));
        }
        Ok(sc)
    }

    /// A forbidden marker in `log`, during a boot that must end with QEMU.
    pub fn forbidden(&self, log: &str) -> Option<String> {
        match self.check(log) {
            Verdict::Fail(why) => Some(why),
            _ => None,
        }
    }

    /// The `keys` lines of the boot number `boot` (from 1): none after the
    /// power cut, so that what a boot then shows was kept by the disk, and not
    /// chosen again.
    pub fn keys_of_boot(&self, boot: u32) -> &[Keys] {
        match &self.power_cut {
            Some((cut, _)) if boot > *cut => &[],
            _ => &self.keys,
        }
    }

    /// The verdict of the last boot: [`check`](Self::check) on every serial
    /// log (`earlier`, then `this_boot`), and the `expect-last` markers in
    /// `this_boot` alone.
    pub fn check_last(&self, earlier: &str, this_boot: &str) -> Verdict {
        let missing_last = || {
            self.expect_last
                .iter()
                .filter(|sequence| !sequence.found_in(this_boot))
                .map(|sequence| format!("{sequence} (in the last boot)"))
        };
        match self.check(&format!("{earlier}{this_boot}")) {
            Verdict::Pass => match missing_last().collect::<Vec<_>>() {
                missing if missing.is_empty() => Verdict::Pass,
                missing => Verdict::Pending(missing),
            },
            Verdict::Pending(mut missing) => {
                missing.extend(missing_last());
                Verdict::Pending(missing)
            }
            failed => failed,
        }
    }

    pub fn check(&self, log: &str) -> Verdict {
        if let Some(m) = self.forbid.iter().find(|m| log.contains(m.as_str())) {
            return Verdict::Fail(format!("forbidden marker `{m}`"));
        }
        for prefix in &self.forbid_line_start {
            if let Some(line) = log.lines().find(|l| l.starts_with(prefix.as_str())) {
                return Verdict::Fail(format!("forbidden line `{}`", line.trim_end()));
            }
        }
        let missing: Vec<String> = self
            .expect
            .iter()
            .filter(|any| !any.iter().any(|m| log.contains(m.as_str())))
            .map(|any| any.join(" | "))
            .collect();
        if missing.is_empty() {
            Verdict::Pass
        } else {
            Verdict::Pending(missing)
        }
    }
}

/// File describing a scenario, in its directory.
const SCENARIO_FILE: &str = "scenario.txt";

/// The scenarios of `dir` (its subdirectories holding a `scenario.txt`),
/// sorted by name; only `names` if given.
pub fn load_all(dir: &Path, names: &[String]) -> Result<Vec<Scenario>> {
    let entries = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut paths: Vec<_> =
        entries.filter_map(|e| e.ok().map(|e| e.path().join(SCENARIO_FILE))).filter(|p| p.is_file()).collect();
    paths.sort();
    let mut scenarios = Vec::new();
    for path in paths {
        let name = path.parent().and_then(Path::file_name).and_then(|s| s.to_str()).unwrap_or_default().to_string();
        if !names.is_empty() && !names.contains(&name) {
            continue;
        }
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        scenarios.push(Scenario::parse(&name, &text)?);
    }
    if let Some(unknown) = names.iter().find(|n| !scenarios.iter().any(|s| &s.name == *n)) {
        return Err(format!("no scenario `{unknown}` in {}", dir.display()));
    }
    Ok(scenarios)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "
# comment
features = a, b
cpus = default, intel
timeout = 30
expect = ready
expect = hit | skipped
forbid = PANIC
forbid-line-start = [sys]
requires = userland
";

    #[test]
    fn a_scenario_that_requires_an_accelerator_is_skipped_under_tcg() {
        let sc = Scenario::parse("x", "expect = a\nrequires = accelerator").unwrap();
        assert!(sc.requires_accelerator);
        assert!(sc.missing_accelerator(false), "TCG: skipped");
        assert!(!sc.missing_accelerator(true), "--accel or QEMU_ACCEL: run");
        let any = Scenario::parse("x", "expect = a").unwrap();
        assert!(!any.missing_accelerator(false) && !any.missing_accelerator(true));
    }

    #[test]
    fn parses_every_key() {
        let sc = Scenario::parse("sample", SAMPLE).unwrap();
        assert_eq!(sc.features, ["a", "b"]);
        assert_eq!(sc.cpus.iter().map(Cpu::name).collect::<Vec<_>>(), ["default", "intel"]);
        assert_eq!(sc.timeout, Duration::from_secs(30));
        assert_eq!(sc.expect, [vec!["ready"], vec!["hit", "skipped"]]);
        for empty in ["expect = |a", "expect = a | ", "expect ="] {
            assert!(Scenario::parse("x", empty).is_err(), "`{empty}` would be in every log");
        }
        assert!(Scenario::parse("x", "expect = a\nexpect = b\nexpect = a").is_err(), "one `a` would do for both");
        assert!(Scenario::parse("x", "expect = a\nexpect = a | b").is_ok());
        assert!(sc.requires_userland);
        assert!(!Scenario::parse("x", "expect = a").unwrap().requires_userland);
        let both = Scenario::parse("x", "expect = a\nrequires = userland, native").unwrap();
        assert!(both.requires_userland && both.requires_native);
        assert!(!sc.requires_native);
        assert!((!sc.system_disk, sc.boots) == (true, 1), "one boot on the ramdisk by default");
        let twice = Scenario::parse("x", "expect = a\ndisk = system\nboots = 2").unwrap();
        let ntfs = Scenario::parse("x", "expect = a\ndisk = ntfs-data").unwrap();
        assert!(ntfs.ntfs_disk && !ntfs.system_disk && !ntfs.target_disk);
        assert!(Scenario::parse("x", "expect = a\ndisk = ntfs-data\ndisk = target").is_err());
        assert_eq!(ntfs.disk_bus, DiskBus::Ide);
        let foreign = Scenario::parse("x", "expect = a\ndisk = foreign\ndisk-bus = ahci").unwrap();
        assert!(foreign.foreign_disk && !foreign.system_disk && foreign.disk_bus == DiskBus::Ahci);
        for wrong in ["disk = foreign\ndisk = system", "disk-bus = ahci", "disk = system\ndisk-bus = ahci"] {
            assert!(Scenario::parse("x", &format!("expect = a\n{wrong}")).is_err(), "{wrong}");
        }
        assert!(Scenario::parse("x", "expect = a\ndisk = foreign\ndisk-bus = scsi").is_err());
        assert!(twice.system_disk && twice.boots == 2);
        assert_eq!(sc.memory_mb, None, "QEMU's default memory");
        assert_eq!(Scenario::parse("x", "expect = a\nmemory = 8192").unwrap().memory_mb, Some(8192));
        assert!(Scenario::parse("x", "expect = a\nmemory = 8G").is_err());
        assert!(Scenario::parse("x", "expect = a\nmemory = 16").is_err(), "too little to boot");
        assert_eq!(sc.ramdisk_free_mib, 0, "the free room that mkfat leaves");
        assert_eq!(Scenario::parse("x", "expect = a\nramdisk-free = 62").unwrap().ramdisk_free_mib, 62);
        assert!(Scenario::parse("x", "expect = a\nramdisk-free = 0").is_err());
        let roomy = Scenario::parse("x", "expect = a\ndisk = system\ndisk-free = 300").unwrap();
        assert_eq!((sc.disk_free_mib, roomy.disk_free_mib), (None, Some(300)));
        for wrong in ["disk-free = 300", "disk = system\ndisk-free = 0", "disk = system-gpt\ndisk-free = 300"] {
            assert!(Scenario::parse("x", &format!("expect = a\n{wrong}")).is_err(), "{wrong}");
        }
        assert_eq!(sc.smp, None, "the processors of --smp, else one");
        assert_eq!(Scenario::parse("x", "expect = a\nsmp = 4").unwrap().smp, Some(4));
        assert!(Scenario::parse("x", "expect = a\nsmp = 0").is_err(), "no processor");
        assert!(Scenario::parse("x", "expect = a\nsmp = 33").is_err(), "beyond the 32 of ADR-029");
        assert!(Scenario::parse("x", "expect = a\nsmp = four").is_err());
        let gpt = Scenario::parse("x", "expect = a\ndisk = system-gpt").unwrap();
        assert!(gpt.system_disk && gpt.gpt_disk);
        let installed = Scenario::parse("x", "expect = a\ndisk = installed").unwrap();
        assert!(installed.system_disk && installed.gpt_disk && installed.installed_disk);
        let target = Scenario::parse("x", "expect = a\ndisk = target").unwrap();
        assert!(target.target_disk && !target.system_disk);
        let keys = Scenario::parse("x", "expect = a\nkeys = [x] ready => shift-h i ret\nkeys = b => a").unwrap();
        let first = Keys { after: "[x] ready".into(), keys: vec!["shift-h".into(), "i".into(), "ret".into()] };
        assert_eq!(keys.keys, [first, Keys { after: "b".into(), keys: vec!["a".into()] }]);
        let screen = Scenario::parse("x", "expect = a\nscreen = 1 2 3A6EA5").unwrap();
        assert_eq!(screen.screen, [crate::screen::Pixel { x: 1, y: 2, rgb: [0x3A, 0x6E, 0xA5] }]);
        assert!(sc.screen.is_empty());
        assert_eq!(screen.screen_wait, Duration::ZERO, "one capture by default");
        let waiting = Scenario::parse("x", "expect = a\nscreen = 1 2 3A6EA5\nscreen-wait = 60").unwrap();
        assert_eq!(waiting.screen_wait, Duration::from_secs(60));
        assert!(Scenario::parse("x", "expect = a\nscreen-wait = 60").is_err(), "a wait without pixels");
        let sized = Scenario::parse("x", "expect = a\nscreen = 1 2 3A6EA5\nscreen-size = 800 600").unwrap();
        assert_eq!((sized.screen_size, screen.screen_size), (Some((800, 600)), None));
        assert!(Scenario::parse("x", "expect = a\nscreen-size = 800 600").is_err(), "a size without pixels");
        assert!(Scenario::parse("x", "expect = a\nscreen = 1 2 3A6EA5\nscreen-size = 800").is_err());
        assert!(Scenario::parse("x", "expect = a\nscreen = 1 2 3A6EA5\nscreen-wait = soon").is_err());
        let gui = Scenario::parse("x", "expect = a\nrequires = userland, native\ninitial-command = GUI1.EXE").unwrap();
        assert_eq!(gui.initial_command.as_deref(), Some("GUI1.EXE"));
        assert_eq!(sc.initial_command, None);
        assert!(Scenario::parse("x", "expect = a\ninitial-command = GUI1.EXE").is_err(), "without the userland");
        let session = "expect = a\nrequires = userland, native\ndisk = system\nboots = 2\nsession = APPBENCH.EXE";
        assert_eq!(Scenario::parse("x", session).unwrap().session.as_deref(), Some("APPBENCH.EXE"));
        assert_eq!(sc.session, None);
        let without = |line: &str| session.replace(line, "");
        assert!(Scenario::parse("x", &without("\nboots = 2")).is_err(), "one boot: no logon");
        assert!(Scenario::parse("x", &without("\ndisk = system")).is_err(), "the setup's reboot needs a disk");
        assert!(Scenario::parse("x", &without(", native")).is_err(), "a test program needs native");
        assert!(Scenario::parse("x", &format!("{session}\ninitial-command = GUI1.EXE")).is_err(), "keeps winlogon");
        assert!(Scenario::parse("x", &session.replace("disk = system", "app = notepadpp")).is_ok(), "an app's disk");
        let shell = Scenario::parse("x", "expect = a\nrequires = userland\nshell = explorer").unwrap();
        assert!(shell.shell && !sc.shell);
        assert!(Scenario::parse("x", "expect = a\nshell = explorer").is_err(), "a shell without the userland");
        let bench = Scenario::parse("x", "expect = a\nrequires = rostests\napitests-floor = 12").unwrap();
        assert!(bench.requires_rostests && bench.apitests_floor == Some(12));
        assert_eq!(sc.apitests_floor, None);
        assert!(Scenario::parse("x", "expect = a\nrequires = rostests").is_err(), "a bench without its floor");
        assert!(Scenario::parse("x", "expect = a\napitests-floor = 3").is_err(), "a floor without its bench");
        assert!(Scenario::parse("x", "expect = a\nrequires = rostests\napitests-floor = many").is_err());
        let app = Scenario::parse("x", "expect = a\napp = keepass").unwrap();
        assert!(app.app.as_deref() == Some("keepass") && app.system_disk, "an application installs on C:");
        assert_eq!(sc.app, None);
        let icd = Scenario::parse("x", "expect = a\nrequires = userland, native, icd").unwrap();
        assert!(icd.requires_icd && icd.system_disk, "the ICD does not fit the ramdisk: a C: of its own");
        assert!(!sc.requires_icd && !sc.system_disk);
        assert!(Scenario::parse("x", "expect = a\nrequires = icd").is_err(), "an ICD without opengl32");
        assert!(Scenario::parse("x", "expect = a\nrequires = userland, icd\ndisk = system").is_ok());
        for other in ["app = keepass", "disk = system-gpt", "disk = installed", "disk = target", "disk = ntfs-data"] {
            let text = format!("expect = a\nrequires = userland, icd\n{other}");
            assert!(Scenario::parse("x", &text).is_err(), "`{other}` makes another disk");
        }
        let game = Scenario::parse("x", "expect = a\nrequires = userland, native, icd, game").unwrap();
        assert!(game.requires_game && game.requires_icd && game.system_disk, "the game goes on the ICD's disk");
        assert!(!icd.requires_game);
        assert!(Scenario::parse("x", "expect = a\nrequires = userland, game").is_err(), "a game without the ICD");
        let ghost_recon = Scenario::parse("x", "expect = a\nrequires = userland, native, ghost-recon").unwrap();
        assert!(ghost_recon.requires_ghost_recon && ghost_recon.system_disk, "the CD goes on a C: of its own");
        assert!(!sc.requires_ghost_recon && !game.requires_ghost_recon);
        assert!(Scenario::parse("x", "expect = a\nrequires = ghost-recon").is_err(), "the CD without the userland");
        for other in [
            "requires = icd",
            "app = keepass",
            "disk = system-gpt",
            "disk = installed",
            "disk = target",
            "disk = ntfs-data",
        ] {
            let text = format!("expect = a\nrequires = userland, ghost-recon\n{other}");
            assert!(Scenario::parse("x", &text).is_err(), "`{other}` makes another disk");
        }
        let gog = Scenario::parse("x", "expect = a\nrequires = userland, native, icd, ghost-recon-gog").unwrap();
        assert!(
            gog.requires_ghost_recon_gog && gog.requires_icd && gog.system_disk && !gog.requires_game,
            "the GOG installer goes on the ICD's disk"
        );
        assert!(!gog.requires_ghost_recon, "not the CD");
        assert!(
            !sc.requires_ghost_recon_gog && !game.requires_ghost_recon_gog && !ghost_recon.requires_ghost_recon_gog
        );
        let without_icd = "expect = a\nrequires = userland, native, ghost-recon-gog";
        assert!(Scenario::parse("x", without_icd).is_err(), "the GOG installer without the ICD's disk");
        let with_quake = "expect = a\nrequires = userland, icd, game, ghost-recon-gog";
        assert!(Scenario::parse("x", with_quake).is_err(), "two games on the ICD's disk");
        let with_cd = "expect = a\nrequires = userland, icd, ghost-recon, ghost-recon-gog";
        assert!(Scenario::parse("x", with_cd).is_err(), "the CD has a disk of its own");
        assert!(Scenario::parse("x", "expect = a\napp = word").is_err(), "not an application of the bench");
    }

    #[test]
    fn pending_until_every_expectation_is_met() {
        let sc = Scenario::parse("sample", SAMPLE).unwrap();
        assert_eq!(sc.check("boot"), Verdict::Pending(vec!["ready".into(), "hit | skipped".into()]));
        assert_eq!(sc.check("ready"), Verdict::Pending(vec!["hit | skipped".into()]));
        assert_eq!(sc.check("ready\nskipped"), Verdict::Pass);
    }

    /// `cmd` failed in CI on 2026-12-25 with nothing wrong: it forbade `1601`
    /// anywhere in the log, and the frequency of the TSC was 2596160169 Hz.
    /// A date of 1601 in what `dir` prints still fails it, with the separator
    /// of en-US or with one outside ASCII, which DbgPrint shows as `?`.
    #[test]
    fn cmd_forbids_a_date_of_1601_not_any_number_that_holds_it() {
        let sc = Scenario::parse("cmd", include_str!("../../tests/boot/cmd/scenario.txt")).unwrap();
        let tsc = "[INFO] HAL timer: 3 PIT windows of 25 ms in 3: APIC 62499..62500 ticks/ms, TSC 2596112315..2596160169 Hz\n";
        assert_eq!(sc.forbidden(tsc), None);
        for date in ["01/01/1601  12:00 AM", "01???01???1601  12:00 AM"] {
            let line = format!("[INFO] DbgPrint 44.280: [concmd] DIR.TXT 8: {date}    <DIR>          WINDOWS\n");
            assert!(sc.forbidden(&line).is_some(), "{date}");
        }
    }

    #[test]
    fn forbidden_markers_fail_at_once() {
        let sc = Scenario::parse("sample", SAMPLE).unwrap();
        assert!(matches!(sc.check("KERNEL PANIC"), Verdict::Fail(_)));
        assert!(matches!(sc.check("ready\n[sys] NtWriteFile\nhit"), Verdict::Fail(_)));
        // Only at the start of a line.
        assert_eq!(sc.check("ready x [sys] hit"), Verdict::Pass);
    }

    /// `session-services` failed twice in CI, on 2026-12-24 and 2026-12-25, on
    /// a second stop of a service process whose services all ended at once,
    /// for want of their DLLs (docs/compat/m8-son.md). The disk starts them
    /// no more (`mkhive::services`): any order that fails is a fault.
    #[test]
    fn session_services_forbids_any_order_that_fails() {
        let text = include_str!("../../tests/boot/session-services/scenario.txt");
        let sc = Scenario::parse("session-services", text).unwrap();
        let line = |what: &str| format!("[INFO] DbgPrint 44.280: (base/system/services/database.c:1448) {what}\n");
        for failed in [
            "TransactNamedPipe(, 1) failed (Error 230)",
            "TransactNamedPipe(DcomLaunch, 80) failed (Error 1)",
            "Starting 'EventLog' failed with error 2",
        ] {
            assert!(sc.forbidden(&line(failed)).is_some(), "{failed}");
        }
        assert_eq!(sc.forbidden(&line("ScmRemoveServiceImage() called")), None);
    }

    #[test]
    fn a_boot_can_end_with_a_power_cut_and_the_last_one_show_its_own_markers() {
        let text = "expect = a\ndisk = system\nboots = 3\npower-cut = 2 => logged on => everything written\n\
                    expect-last = logged on => explorer";
        let sc = Scenario::parse("x", text).unwrap();
        let (boot, after) = sc.power_cut.clone().unwrap();
        assert_eq!((boot, after.to_string()), (2, "logged on => everything written".to_string()));
        assert!(!after.found_in("everything written\nlogged on"), "in this order");
        assert!(after.found_in("[lazy] everything written\nlogged on\n[lazy] more waits\n[lazy] everything written"));
        assert!(!after.found_in("logged on"));
        // The markers of earlier boots do not count for `expect-last`.
        let earlier = "a\nlogged on\nexplorer\n";
        assert_eq!(
            sc.check_last(earlier, "booting"),
            Verdict::Pending(vec!["logged on => explorer (in the last boot)".into()])
        );
        assert_eq!(
            sc.check_last(earlier, "explorer, then logged on"),
            Verdict::Pending(vec!["logged on => explorer (in the last boot)".into()])
        );
        assert_eq!(sc.check_last(earlier, "logged on\nexplorer"), Verdict::Pass);
        assert_eq!(
            sc.check_last("", "logged on\nexplorer"),
            Verdict::Pending(vec!["a".into()]),
            "`expect` still counts"
        );
        assert_eq!(Scenario::parse("x", "expect = a").unwrap().power_cut, None);
        // Nothing is typed after the cut.
        let typed = |line: &str| {
            let sc = Scenario::parse("x", &format!("expect = a\ndisk = system\nboots = 4\nkeys = b => c\n{line}"));
            let sc = sc.unwrap();
            [1, 2, 3, 4].map(|boot| sc.keys_of_boot(boot).len())
        };
        assert_eq!(typed("power-cut = 2 => b"), [1, 1, 0, 0]);
        assert_eq!(typed(""), [1, 1, 1, 1]);
        let cut = |line: &str| Scenario::parse("x", &format!("expect = a\ndisk = system\nboots = 3\n{line}"));
        assert!(cut("power-cut = 3 => b").is_err(), "the last boot ends with its markers");
        assert!(cut("power-cut = 0 => b").is_err());
        assert!(cut("power-cut = two => b").is_err());
        assert!(cut("power-cut = 1").is_err(), "no marker");
        assert!(cut("power-cut = 1 => b =>").is_err(), "an empty marker");
        assert!(cut("expect-last = => b").is_err());
    }

    #[test]
    fn frames_need_the_network_card() {
        let frames = "expect = a\nframe = arp who-has 10.0.2.2 tell 10.0.2.15\nframe = b\n";
        let scenario = Scenario::parse("x", &format!("{frames}net = e1000")).unwrap();
        assert_eq!(scenario.frames, ["arp who-has 10.0.2.2 tell 10.0.2.15", "b"]);
        let capture = Path::new("run").join("net.pcap");
        assert_eq!(
            scenario.network(Path::new("run")),
            Network::Isolated { card: Card::E1000, capture: capture.clone(), echo: None, http: vec![] }
        );
        assert!(Scenario::parse("x", frames).is_err(), "no `net`");
        let scenario = Scenario::parse("x", "expect = a\nnet = e1000\necho = 10.0.2.100:7").unwrap();
        let echo = Some("10.0.2.100:7".parse().unwrap());
        assert_eq!(
            scenario.network(Path::new("run")),
            Network::Isolated { card: Card::E1000, capture, echo, http: vec![] }
        );
        let phone = "expect = a\nframe = b\nusb = qemu-xhci usb-net\nnet = usb";
        assert_eq!(Scenario::parse("x", phone).unwrap().net, Some(Card::Usb));
        assert!(Scenario::parse("x", &phone.replace("net = usb", "net = e1000")).is_err(), "two cards, one network");
        let two = "expect = a\nnet = e1000\nhttp = 10.0.2.100:80\nhttp = 10.0.2.101:81";
        let scenario = Scenario::parse("x", two).unwrap();
        assert_eq!(scenario.http, ["10.0.2.100:80", "10.0.2.101:81"].map(|address| address.parse().unwrap()));
        assert!(Scenario::parse("x", &two.replace(":81", ":80")).is_err(), "twice the same port");
        assert!(Scenario::parse("x", "expect = a\nhttp = 10.0.2.100:80").is_err(), "no `net`");
        let both = "expect = a\nnet = e1000\necho = 10.0.2.100:80\nhttp = 10.0.2.101:80";
        assert!(Scenario::parse("x", both).is_err(), "of two kinds");
        assert!(Scenario::parse("x", "expect = a\necho = 10.0.2.100:7").is_err(), "no `net`");
        assert!(Scenario::parse("x", "expect = a\nnet = e1000\necho = 10.0.2.2:7").is_err());
        assert!(Scenario::parse("x", "expect = a\nnet = rtl8139").is_err());
        assert_eq!(Scenario::parse("x", "expect = a").unwrap().network(Path::new("run")), Network::None);
    }

    #[test]
    fn rejects_malformed_files() {
        assert!(Scenario::parse("x", "expect = a\nbogus = 1").is_err());
        assert!(Scenario::parse("x", "expect = a\ntimeout = soon").is_err());
        assert!(Scenario::parse("x", "expect = a\nno equals sign").is_err());
        assert!(Scenario::parse("x", "cpus = default").is_err(), "no expect");
        assert!(Scenario::parse("x", "expect =").is_err());
        assert!(Scenario::parse("x", "expect = a\nrequires = network").is_err());
        assert!(Scenario::parse("x", "expect = a\ndisk = floppy").is_err());
        assert!(Scenario::parse("x", "expect = a\nrequires = userland\nshell = progman").is_err());
        assert!(Scenario::parse("x", "expect = a\nboots = 0").is_err());
        assert!(Scenario::parse("x", "expect = a\nscreen = 1 2").is_err());
        assert!(Scenario::parse("x", "expect = a\nkeys = ready").is_err(), "no keys");
        assert!(Scenario::parse("x", "expect = a\nkeys = => a").is_err(), "no marker");
        assert!(Scenario::parse("x", "expect = a\nkeys = b => \"dir").is_err(), "an unended text");
        assert!(Scenario::parse("x", "expect = a\nkeys = b => \"é\"").is_err(), "a character without a key");
    }

    #[test]
    fn voices_need_the_sound_card() {
        let voices = "expect = a\nvoice = 440 3000\nvoice = 770 100-800\n";
        let scenario = Scenario::parse("x", &format!("{voices}audio = hda")).unwrap();
        assert_eq!(scenario.voices.len(), 2);
        assert_eq!(scenario.voices[1], crate::wav::Voice { hertz: 770.0, min_ms: 100, max_ms: 800 });
        assert!(Scenario::parse("x", voices).is_err(), "no `audio`");
        assert!(Scenario::parse("x", "expect = a\naudio = hda\nvoice = 440").is_err());
        let duplex = Scenario::parse("x", "expect = a\naudio = hda-duplex").unwrap();
        assert_eq!(duplex.audio, Some(Audio::HdaDuplex));
        assert!(Scenario::parse("x", &format!("{voices}audio = hda-duplex")).is_err(), "no sound.wav to check");
    }

    #[test]
    fn a_guest_has_a_ps2_keyboard_unless_told_otherwise() {
        let ps2 = |line: &str| Scenario::parse("x", &format!("expect = a\n{line}")).map(|sc| sc.ps2);
        assert_eq!(ps2(""), Ok(true));
        assert_eq!(ps2("ps2 = off"), Ok(false));
        assert!(ps2("ps2 = on").is_err());
    }

    #[test]
    fn a_q35_has_no_ide_disk() {
        let board = |lines: &str| Scenario::parse("x", &format!("expect = a\n{lines}")).map(|sc| sc.board);
        assert_eq!(board(""), Ok(Board::Pc));
        assert_eq!(board("machine = q35"), Ok(Board::Q35));
        assert_eq!(board("machine = q35\ndisk = installed\ndisk-bus = ahci"), Ok(Board::Q35));
        assert_eq!(board("machine = q35\ncd = ahci"), Ok(Board::Q35));
        assert!(board("machine = q35\ncd = 1").is_err());
        for disk in ["installed", "system", "foreign"] {
            assert!(board(&format!("machine = q35\ndisk = {disk}")).is_err(), "{disk} on IDE");
        }
        assert!(board("machine = pc98").is_err());
    }

    #[test]
    fn the_graphics_card_is_the_standard_vga_or_vmwares() {
        let vga = |line: &str| Scenario::parse("x", &format!("expect = a\n{line}")).map(|sc| sc.vga);
        assert_eq!(vga(""), Ok(Vga::Standard));
        assert_eq!(vga("vga = vmware"), Ok(Vga::Vmware));
        assert!(vga("vga = cirrus").is_err());
    }

    #[test]
    fn a_sound_gap_needs_tones() {
        let sound = "expect = a\naudio = hda\nsound = 440 1000\n";
        assert_eq!(Scenario::parse("x", sound).unwrap().sound_gap_ms, None);
        assert_eq!(Scenario::parse("x", &format!("{sound}sound-gap = 400")).unwrap().sound_gap_ms, Some(400));
        assert!(Scenario::parse("x", &format!("{sound}sound-gap = 0")).is_err());
        assert!(Scenario::parse("x", &format!("{sound}sound-gap = long")).is_err());
        assert!(Scenario::parse("x", "expect = a\naudio = hda\nsound-gap = 400").is_err(), "no tone");
    }

    #[test]
    fn quoted_text_gives_the_keys_of_its_characters() {
        let sc = Scenario::parse("x", "expect = a\nkeys = [x] ready => \"set A=b> C:\\X\" ret \"\" esc").unwrap();
        let typed = [
            "s",
            "e",
            "t",
            "spc",
            "shift-a",
            "equal",
            "b",
            "shift-dot",
            "spc",
            "shift-c",
            "shift-semicolon",
            "backslash",
            "shift-x",
            "ret",
            "esc",
        ];
        assert_eq!(sc.keys, [Keys { after: "[x] ready".into(), keys: typed.map(String::from).to_vec() }]);
        assert_eq!(
            key_names("\"@echo %X%|*\"").unwrap(),
            ["shift-2", "e", "c", "h", "o", "spc", "shift-5", "shift-x", "shift-5", "shift-backslash", "shift-8"]
        );
    }
}
