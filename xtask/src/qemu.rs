//! The QEMU side of `xtask`: ESP layout, firmware, emulator, and a headless
//! boot watched through its serial log.

use std::ffi::OsString;
use std::fs;
use std::net::SocketAddrV4;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::host_cores::{self, CoreClass};
use crate::scenario::{Keys, Scenario, Sequence, Verdict};
use crate::{cargo, Args, Artifacts, Result, Workspace};

pub const DEFAULT_MEMORY_MB: u32 = 256;

/// How often a watched boot rereads its serial log.
const POLL: Duration = Duration::from_millis(250);
/// How often the screen is captured again while `screen-wait` runs.
const SCREEN_RETRY: Duration = Duration::from_secs(1);
/// How many samples of the processor's state a run that times out records
/// ([`record_hang`]).
const HANG_SAMPLES: usize = 5;

/// QEMU CPU model.
#[derive(Clone)]
pub enum Cpu {
    /// QEMU's default CPU, AMD vendor: the `int 2Eh` path (ADR-004).
    Default,
    /// Intel vendor: the SYSENTER path.
    Intel,
    /// Any other QEMU `-cpu` model.
    Model(String),
}

impl Cpu {
    pub fn parse(s: &str) -> Self {
        match s {
            "default" => Cpu::Default,
            "intel" => Cpu::Intel,
            model => Cpu::Model(model.to_string()),
        }
    }

    /// Short name, for run directories and reports.
    pub fn name(&self) -> String {
        match self {
            Cpu::Default => "default".into(),
            Cpu::Intel => "intel".into(),
            Cpu::Model(m) => m.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect(),
        }
    }

    fn model(&self) -> Option<&str> {
        match self {
            Cpu::Default => None,
            Cpu::Intel => Some("qemu64,vendor=GenuineIntel"),
            Cpu::Model(m) => Some(m),
        }
    }
}

/// Firmware and emulator given on the command line or in the environment.
pub struct Options {
    ovmf: Option<PathBuf>,
    ovmf_code: Option<PathBuf>,
    ovmf_vars: Option<PathBuf>,
    qemu: Option<PathBuf>,
    /// QEMU's accelerator (`-accel`): `whpx` on Windows, `kvm` on Linux;
    /// without it, QEMU emulates the processor (TCG). The frame rate of
    /// Direct3D is measured with one (scenario `d3d9-fps`).
    accel: Option<String>,
    /// The class of the host's cores QEMU is held on (`--host-cores`), for
    /// measurements that repeat; any core without it.
    host_cores: Option<CoreClass>,
}

impl Options {
    pub fn from_args(args: &mut Args) -> Result<Self> {
        let pick = |arg: Option<String>, var: &str| {
            arg.map(PathBuf::from).or_else(|| std::env::var_os(var).map(PathBuf::from))
        };
        Ok(Self {
            ovmf: pick(args.value("--ovmf")?, "OVMF_PATH"),
            ovmf_code: pick(args.value("--ovmf-code")?, "OVMF_CODE"),
            ovmf_vars: pick(args.value("--ovmf-vars")?, "OVMF_VARS"),
            qemu: pick(args.value("--qemu")?, "QEMU"),
            accel: accelerator(args.value("--accel")?, std::env::var("QEMU_ACCEL").ok()),
            host_cores: args.value("--host-cores")?.map(|class| CoreClass::parse(&class)).transpose()?,
        })
    }

    /// An accelerator was given (`--accel` or `QEMU_ACCEL`); TCG otherwise.
    pub fn accelerated(&self) -> bool {
        self.accel.is_some()
    }

    /// Holds a QEMU just started on the host's cores of `--host-cores`, and
    /// says so; without the option, nothing. A QEMU that could not be held
    /// is ended: the run would not measure what it claims.
    pub fn hold_on_host_cores(&self, child: &mut Child) -> Result<()> {
        let Some(class) = self.host_cores else {
            return Ok(());
        };
        match host_cores::hold(child, class) {
            Ok(held) => {
                println!("xtask: QEMU held on the host's {} cores: {held}", class.name());
                Ok(())
            }
            Err(why) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(format!("QEMU not held on the host's {} cores: {why}", class.name()))
            }
        }
    }
}

/// The accelerator of `--accel`, else of `QEMU_ACCEL`; an empty value is
/// none (`QEMU_ACCEL=` keeps TCG instead of giving QEMU `-accel ""`).
fn accelerator(flag: Option<String>, var: Option<String>) -> Option<String> {
    let given = |value: Option<String>| value.filter(|value| !value.is_empty());
    given(flag).or_else(|| given(var))
}

/// UEFI firmware for QEMU.
pub enum Firmware {
    /// Combined image, loaded with `-bios`.
    Bios(PathBuf),
    /// Read-only code, and a writable copy of the variable store, as pflash.
    Pflash { code: PathBuf, vars: PathBuf },
}

/// Split images (code, variable store template), preferred when present.
const PFLASH_CANDIDATES: &[(&str, &str)] = &[
    ("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"),
    ("/usr/share/qemu/edk2-x86_64-code.fd", "/usr/share/qemu/edk2-i386-vars.fd"),
    ("/usr/share/edk2/ovmf/OVMF_CODE.fd", "/usr/share/edk2/ovmf/OVMF_VARS.fd"),
    (r"C:\Program Files\qemu\share\edk2-x86_64-code.fd", r"C:\Program Files\qemu\share\edk2-i386-vars.fd"),
];

/// Combined images.
const BIOS_CANDIDATES: &[&str] = &[
    "/usr/share/ovmf/OVMF.fd",
    "/usr/share/edk2/ovmf/OVMF.fd",
    "/usr/local/share/qemu/OVMF.fd",
    "/usr/share/qemu/OVMF.fd",
];

/// Picks the firmware: what the options name, else a split image, else a
/// combined one. A pflash variable store is copied into `run_dir` (the
/// firmware writes to it); without a template, a zeroed one is created.
pub fn find_firmware(opts: &Options, run_dir: &Path) -> Result<Firmware> {
    if let Some(bios) = &opts.ovmf {
        return existing(bios).map(|p| Firmware::Bios(p.to_path_buf()));
    }
    let pflash = match &opts.ovmf_code {
        Some(code) => Some((existing(code)?.to_path_buf(), None)),
        None => PFLASH_CANDIDATES
            .iter()
            .map(|(code, vars)| (PathBuf::from(code), Some(PathBuf::from(vars))))
            .find(|(code, _)| code.is_file()),
    };
    if let Some((code, template)) = pflash {
        let template = match &opts.ovmf_vars {
            Some(vars) => Some(existing(vars)?.to_path_buf()),
            None => template.filter(|t| t.is_file()),
        };
        let vars = run_dir.join("ovmf-vars.fd");
        match template {
            Some(t) => fs::copy(&t, &vars).map(drop).map_err(io_error(&t))?,
            None => {
                let size = fs::metadata(&code).map_err(io_error(&code))?.len();
                fs::write(&vars, vec![0u8; size as usize]).map_err(io_error(&vars))?;
            }
        }
        return Ok(Firmware::Pflash { code, vars });
    }
    BIOS_CANDIDATES.iter().map(PathBuf::from).find(|p| p.is_file()).map(Firmware::Bios).ok_or_else(|| {
        "OVMF firmware not found: install it (Debian and Ubuntu: `ovmf`; on Windows QEMU \
             ships share\\edk2-x86_64-code.fd), or pass --ovmf or --ovmf-code"
            .into()
    })
}

fn qemu_binary(opts: &Options) -> Result<PathBuf> {
    if let Some(qemu) = &opts.qemu {
        return existing(qemu).map(Path::to_path_buf);
    }
    let exe = if cfg!(windows) { "qemu-system-x86_64.exe" } else { "qemu-system-x86_64" };
    std::env::var_os("PATH")
        .iter()
        .flat_map(std::env::split_paths)
        .map(|dir| dir.join(exe))
        .chain([PathBuf::from(r"C:\Program Files\qemu\qemu-system-x86_64.exe")])
        .find(|p| p.is_file())
        .ok_or_else(|| "qemu-system-x86_64 not found: install QEMU, or pass --qemu".into())
}

/// The most processors Mino starts (ADR-029): the affinity of an i386
/// process holds 32 bits.
pub const MAX_PROCESSORS: u32 = 32;

/// A number of processors for QEMU's `-smp` (`smp =` of a scenario,
/// `--smp`): 1 to [`MAX_PROCESSORS`].
pub fn parse_smp(value: &str) -> Result<u32> {
    value
        .parse()
        .ok()
        .filter(|n| (1..=MAX_PROCESSORS).contains(n))
        .ok_or_else(|| format!("smp `{value}` is not a number of processors from 1 to {MAX_PROCESSORS}"))
}

/// The graphics card of the guest (`vga =` of a scenario).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Vga {
    /// QEMU's own, the standard VGA with the Bochs DISPI interface.
    #[default]
    Standard,
    /// `-vga vmware`: the VMware SVGA II, in 2D.
    Vmware,
}

/// What the hard disks of a scenario are plugged into (`disk-bus =`), or its CD drive
/// (`cd =`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DiskBus {
    /// The IDE controller of QEMU's PC: ATA disks.
    #[default]
    Ide,
    /// QEMU's `ich9-ahci`: SATA disks, and a SATA CD drive.
    Ahci,
    /// QEMU's `nvme`: each disk has a controller of its own.
    Nvme,
}

impl DiskBus {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "ahci" => Ok(Self::Ahci),
            "nvme" => Ok(Self::Nvme),
            _ => Err(format!("disk-bus: unknown bus `{value}`")),
        }
    }

    /// The controller of all the disks, when the PC does not have it by itself.
    fn controller(self) -> Option<&'static str> {
        match self {
            Self::Ide | Self::Nvme => None,
            Self::Ahci => Some("ich9-ahci,id=ahci"),
        }
    }

    /// QEMU's description of the hard disk `drive`, the `place`th (from 0).
    fn disk(self, drive: &str, place: usize) -> String {
        match self {
            Self::Ide => format!("ide-hd,drive={drive},bus=ide.{place}"),
            Self::Ahci => format!("ide-hd,drive={drive},bus=ahci.{place}"),
            Self::Nvme => format!("nvme,drive={drive},serial=mino{place}"),
        }
    }
}

/// The motherboard of the guest (`machine =` of a scenario).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Board {
    /// QEMU's default `pc`: an i440FX and a PIIX3, of 1996. Its ACPI tables
    /// have no reset register.
    #[default]
    Pc,
    /// `q35`: an ICH9, of 2007, nearer to a PC of today. Its ACPI tables have a
    /// reset register, and its disk controller is an AHCI, not an IDE.
    Q35,
}

impl Board {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "q35" => Ok(Self::Q35),
            _ => Err(format!("machine: unknown machine `{value}`")),
        }
    }

    /// The value of QEMU's `-machine`; none when the default does.
    fn argument(self, ps2: bool) -> Option<String> {
        let name = match self {
            Self::Pc if ps2 => return None,
            Self::Pc => "pc",
            Self::Q35 => "q35",
        };
        Some(format!("{name}{}", if ps2 { "" } else { ",i8042=off" }))
    }
}

/// A controller of USB ports and what is plugged in it (`usb =` of a scenario).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Usb {
    /// QEMU's model: one of [`Usb::CONTROLLERS`].
    pub controller: String,
    /// It has no port of USB 3: a stick then speaks USB 2.
    pub only_usb2: bool,
    /// What is plugged in, in the order of the ports.
    pub devices: Vec<UsbDevice>,
}

impl Usb {
    /// An xHCI that interrupts by MSI-X, and NEC's, by MSI.
    const CONTROLLERS: [&str; 2] = ["qemu-xhci", "nec-usb-xhci"];

    /// `CONTROLLER DEVICE…`, or `CONTROLLER:usb2 DEVICE…`.
    pub fn parse(value: &str) -> Result<Self> {
        let mut words = value.split_whitespace();
        let controller = words.next().unwrap_or_default();
        let (controller, only_usb2) = match controller.strip_suffix(":usb2") {
            Some(controller) => (controller, true),
            None => (controller, false),
        };
        if !Self::CONTROLLERS.contains(&controller) {
            return Err(format!("usb: `{controller}` is not one of {:?}", Self::CONTROLLERS));
        }
        let devices = words.map(UsbDevice::parse).collect::<Result<_>>()?;
        Ok(Self { controller: controller.to_string(), only_usb2, devices })
    }
}

/// A USB device: one of QEMU's models ([`UsbDevice::MODELS`]), `:full` after it
/// for one of full speed (12 Mbit/s) instead of high speed. QEMU has none of low
/// speed, which many real mice and keyboards are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsbDevice {
    model: String,
    full_speed: bool,
}

impl UsbDevice {
    const MODELS: [&str; 6] = ["usb-kbd", "usb-mouse", "usb-tablet", "usb-storage", "usb-hub", Self::PHONE];
    /// A network card that speaks RNDIS, as a phone that shares its Internet: it
    /// takes the network of the scenario (`net = usb`).
    const PHONE: &str = "usb-net";

    pub fn parse(word: &str) -> Result<Self> {
        let (model, full_speed) = match word.strip_suffix(":full") {
            Some(model) => (model, true),
            None => (word, false),
        };
        if !Self::MODELS.contains(&model) {
            return Err(format!("usb: `{model}` is not one of {:?}", Self::MODELS));
        }
        Ok(Self { model: model.to_string(), full_speed })
    }

    /// QEMU's description of the device, plugged into the controller of the place
    /// `id` ([`usb_place`]), whose name it takes. A stick holds what the machine says
    /// ([`Machine::stick`]); the address of a phone ends with the number of its place.
    pub fn describe(&self, id: &str) -> String {
        let (controller, place) = id.split_once('-').unwrap_or((id, "0"));
        let speed = if self.full_speed { ",usb_version=1" } else { "" };
        let more = match self.model.as_str() {
            "usb-storage" => String::from(",drive=stick"),
            Self::PHONE => format!(",netdev=net,mac=52:54:00:12:34:{place:0>2}"),
            _ => String::new(),
        };
        format!("{},id={id},bus={controller}.0{speed}{more}", self.model)
    }

    /// Whether it is a phone, which needs the network of `net = usb`.
    pub fn is_phone(&self) -> bool {
        self.model == Self::PHONE
    }
}

/// The name of what is plugged into the controller `controller` (from 0) at the
/// place `place` (from 1): `usb0-1`.
fn usb_place(controller: usize, place: usize) -> String {
    format!("usb{controller}-{place}")
}

/// A stick of 1 MiB that reads as zeroes, without a file.
const EMPTY_STICK: &str = "driver=null-co,node-name=stick,size=1048576,read-zeroes=on";

/// A virtual machine booting the ESP.
pub struct Machine {
    pub firmware: Firmware,
    pub esp: PathBuf,
    pub cpu: Cpu,
    pub memory_mb: u32,
    /// Processors of the guest (`-smp`), from 1.
    pub processors: u32,
    /// Host directory exposed as a FAT disk on the secondary IDE channel.
    pub data_dir: Option<PathBuf>,
    /// The image of the system disk `C:`: the second place of `disk_bus`, on
    /// IDE the master of the secondary channel.
    pub system_disk: Option<PathBuf>,
    /// Real boot disk; replaces the virtual FAT ESP.
    pub boot_disk: Option<PathBuf>,
    /// What these two disks are plugged into.
    pub disk_bus: DiskBus,
    /// A sound card, QEMU's Intel HDA (ICH6) and a codec; none without it.
    pub sound: Option<SoundCard>,
    pub network: Network,
    pub vga: Vga,
    pub board: Board,
    /// An 8042 with its PS/2 keyboard and mouse, as QEMU's PC has.
    pub ps2: bool,
    pub usb: Vec<Usb>,
    /// The image behind `usb-storage`; without it, a stick that holds nothing.
    pub stick: Option<PathBuf>,
    /// A CD drive, `cd` for the monitor.
    pub cd: Option<CdDrive>,
}

/// A CD drive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CdDrive {
    /// The image of the disc in it.
    pub disc: PathBuf,
    /// What it is plugged into: the slave of the secondary IDE channel, beside a
    /// system disk, or the port of the AHCI controller after those of the disks.
    pub bus: DiskBus,
}

/// The network card of the guest: QEMU's Intel 82540EM (`-device e1000`) on
/// its user network, 10.0.2.0/24, whose gateway, 10.0.2.2, QEMU plays itself.
/// QEMU gives a machine that asks for nothing a card open to the host's
/// network: each case here says what it wants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Network {
    /// No card.
    None,
    /// A card open to the host's network, as a virtual machine of a person
    /// has (`cargo xtask run`).
    Open,
    /// A card cut off the host and the world (`restrict=on`), every frame
    /// recorded in the file `capture`; `echo` and `http`: where the guest finds
    /// the echo server and the HTTP server of `xtask` (`crate::echo`,
    /// `crate::http`), if it does.
    Isolated { card: Card, capture: PathBuf, echo: Option<SocketAddrV4>, http: Vec<SocketAddrV4> },
}

/// What plays the card of a scenario.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Card {
    /// The 82540EM, on PCI.
    E1000,
    /// A `usb-net`, if one is plugged in ([`UsbDevice`]).
    Usb,
}

/// The codec of the sound card, and where its sound goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SoundCard {
    /// `hda-output`, whose sound QEMU writes to this WAV file.
    Output(PathBuf),
    /// `hda-duplex` on the `none` audio backend: its input captures silence
    /// at the stream's rate (the `wav` backend has no input), its output is
    /// dropped.
    Duplex,
}

impl Machine {
    /// The QEMU command, without the serial port and display options.
    pub fn command(&self, opts: &Options) -> Result<Command> {
        let mut cmd = Command::new(qemu_binary(opts)?);
        if let Some(model) = self.cpu.model() {
            cmd.args(["-cpu", model]);
        }
        if let Some(accel) = &opts.accel {
            cmd.args(["-accel", accel]);
        }
        if self.processors > 1 {
            cmd.args(["-smp", &self.processors.to_string()]);
        }
        match &self.firmware {
            Firmware::Bios(image) => {
                cmd.arg("-bios").arg(image);
            }
            Firmware::Pflash { code, vars } => {
                cmd.arg("-drive").arg(drive("if=pflash,format=raw,readonly=on", code, ""));
                cmd.arg("-drive").arg(drive("if=pflash,format=raw", vars, ""));
            }
        }
        // Virtual FAT disks, read-write: the firmware stores NvVars on the
        // ESP. (The vvfat stays FAT16: a FAT32 volume this small is invalid
        // and the firmware refuses it; the installer's boot-file copy skips
        // it and the image boot carries its own FAT32 ESP.)
        let disks = self.boot_disk.iter().chain(&self.system_disk).map(|_| self.disk_bus);
        let mut buses = disks.chain(self.cd.iter().map(|cd| cd.bus));
        if let Some(controller) = buses.find_map(DiskBus::controller) {
            cmd.args(["-device", controller]);
        }
        if let Some(image) = &self.boot_disk {
            cmd.arg("-drive").arg(drive("if=none,id=boot,format=raw", image, ""));
            cmd.arg("-device").arg(self.disk_bus.disk("boot", 0));
        } else {
            cmd.arg("-drive").arg(drive("format=raw", &self.esp, "fat:rw:"));
        }
        match (&self.data_dir, &self.system_disk) {
            (Some(_), Some(_)) => {
                return Err("the data directory and the system disk both want the secondary IDE master".into())
            }
            (Some(dir), None) => {
                // Secondary IDE master: ports 0x170-0x177.
                cmd.arg("-drive").arg(drive("if=none,id=data,format=raw", dir, "fat:rw:"));
                cmd.args(["-device", "ide-hd,drive=data,bus=ide.1"]);
            }
            (None, Some(image)) => {
                cmd.arg("-drive").arg(drive("if=none,id=system,format=raw", image, ""));
                cmd.arg("-device").arg(self.disk_bus.disk("system", 1));
            }
            (None, None) => {}
        }
        if let Some(cd) = &self.cd {
            cmd.arg("-drive").arg(drive("if=none,id=cd,media=cdrom,readonly=on,format=raw", &cd.disc, ""));
            let place = if cd.bus == DiskBus::Ahci { "bus=ahci.2" } else { "bus=ide.1,unit=1" };
            cmd.args(["-device", &format!("ide-cd,drive=cd,{place}")]);
        }
        match &self.sound {
            Some(SoundCard::Output(wav)) => {
                cmd.arg("-audiodev").arg(format!("wav,id=sound,path={}", wav.display().to_string().replace(',', ",,")));
                cmd.args(["-device", "intel-hda", "-device", "hda-output,audiodev=sound"]);
            }
            Some(SoundCard::Duplex) => {
                cmd.args([
                    "-audiodev",
                    "none,id=sound",
                    "-device",
                    "intel-hda",
                    "-device",
                    "hda-duplex,audiodev=sound",
                ]);
            }
            None => {}
        }
        match &self.network {
            Network::None => {
                cmd.args(["-nic", "none"]);
            }
            Network::Open => {
                cmd.args(["-nic", "user,model=e1000"]);
            }
            Network::Isolated { card, capture, echo, http } => {
                let capture = capture.display().to_string().replace(',', ",,");
                let mut network = String::from("user,id=net,restrict=on");
                if let Some(guest) = echo {
                    // QEMU calls the server once, when it starts: one
                    // connection of the guest at a time.
                    network += &format!(",guestfwd=tcp:{guest}-tcp:{}", crate::echo::start()?);
                }
                for guest in http {
                    network += &format!(",guestfwd=tcp:{guest}-tcp:{}", crate::http::start()?);
                }
                cmd.args(["-netdev", &network]);
                if *card == Card::E1000 {
                    cmd.args(["-device", &format!("e1000,netdev=net,mac={GUEST_MAC}")]);
                }
                // A download fills the capture: the headers of its frames do.
                let most = if !http.is_empty() { format!(",maxlen={HEADERS}") } else { String::new() };
                cmd.arg("-object").arg(format!("filter-dump,id=capture,netdev=net,file={capture}{most}"));
            }
        }
        if let Some(machine) = self.board.argument(self.ps2) {
            cmd.args(["-machine", &machine]);
        }
        if !self.usb.is_empty() {
            match &self.stick {
                Some(image) => {
                    let image = image.display();
                    cmd.arg("-blockdev")
                        .arg(format!("driver=raw,node-name=stick,file.driver=file,file.filename={image}"));
                }
                None => {
                    cmd.args(["-blockdev", EMPTY_STICK]);
                }
            }
        }
        for (index, usb) in self.usb.iter().enumerate() {
            let ports = if usb.only_usb2 { ",p3=0" } else { "" };
            cmd.arg("-device").arg(format!("{},id=usb{index}{ports}", usb.controller));
            for (place, device) in (1..).zip(&usb.devices) {
                cmd.arg("-device").arg(device.describe(&usb_place(index, place)));
            }
        }
        if self.vga == Vga::Vmware {
            cmd.args(["-vga", "vmware"]);
        }
        cmd.args(["-m", &format!("{}M", self.memory_mb), "-no-reboot"]);
        Ok(cmd)
    }
}

/// The address of the card of a scenario, the one QEMU gives by default.
const GUEST_MAC: &str = "52:54:00:12:34:56";

/// The bytes that a capture keeps of each frame of a download: its headers, whole.
const HEADERS: u32 = 128;

/// A `-drive` value; QEMU wants the commas of the file name doubled.
fn drive(options: &str, file: &Path, protocol: &str) -> String {
    format!("{options},file={protocol}{}", file.display().to_string().replace(',', ",,"))
}

/// The largest RAM disk of a machine with `memory_mb` MiB: half of its memory,
/// which the RAM disk keeps for as long as the system runs, and no more than
/// the loader takes. What does not have to be there at boot goes to a system
/// disk.
pub const fn ramdisk_max_bytes(memory_mb: u32) -> u64 {
    let half = memory_mb as u64 * 1024 * 1024 / 2;
    if half < abi::RAMDISK_MAX_BYTES {
        half
    } else {
        abi::RAMDISK_MAX_BYTES
    }
}

/// Refuses a RAM disk of `size` bytes that a machine with `memory_mb` MiB has
/// no room for, or that the loader would not take: it would say so on the
/// serial port only, and stop there.
fn check_ramdisk(size: u64, memory_mb: u32) -> Result<()> {
    let most = ramdisk_max_bytes(memory_mb);
    if size <= most {
        return Ok(());
    }
    Err(format!(
        "the RAM disk has {size} bytes, {most} at most with {memory_mb} MiB of memory (abi::RAMDISK_MAX_BYTES, \
         half of the memory): put files on a system disk"
    ))
}

/// Lays out a fresh ESP in `run_dir/esp`: the loader as the removable-media
/// boot file, the kernel, and the FAT ramdisk from mkfat, with `extra_files`
/// (`HOST_PATH:FAT_NAME`) added to it and `free_mib` MiB free at least; its
/// SYSTEM hive starts the services whose files it has. A machine with
/// `memory_mb` MiB boots it.
pub fn assemble_esp(
    ws: &Workspace,
    run_dir: &Path,
    artifacts: &Artifacts,
    extra_files: &[String],
    free_mib: u32,
    memory_mb: u32,
) -> Result<PathBuf> {
    if run_dir.exists() {
        fs::remove_dir_all(run_dir).map_err(io_error(run_dir))?;
    }
    let esp = run_dir.join("esp");
    let boot = esp.join("EFI").join("BOOT");
    fs::create_dir_all(&boot).map_err(io_error(&boot))?;
    copy(&artifacts.loader, &boot.join("BOOTX64.EFI"))?;
    // The loader reads \kernel.elf; \EFI\MINO\ntoskrnl.elf (02 §9.1) will
    // come with the system image.
    copy(&artifacts.kernel, &esp.join("kernel.elf"))?;

    let ramdisk = esp.join("fat.img");
    let name = ramdisk.to_str().ok_or_else(|| format!("non UTF-8 path: {}", ramdisk.display()))?;
    let files = crate::userland::start_present_services(extra_files, &run_dir.join("ramdisk-system"))?;
    // Through a file: Windows refuses a command line of more than 32,767
    // characters, which these paths reach in a deep worktree.
    let list = run_dir.join("ramdisk.lst");
    fs::write(&list, files.join("\n")).map_err(io_error(&list))?;
    let (free_mib, list) = (free_mib.to_string(), format!("@{}", list.display()));
    cargo(ws, &["run", "--quiet", "-p", "mkfat", "--", name, "--free-mib", &free_mib, &list])?;
    check_ramdisk(fs::metadata(&ramdisk).map_err(io_error(&ramdisk))?.len(), memory_mb)?;
    Ok(esp)
}

/// Adds QEMU's monitor to `command`, and where to reach it: a Unix socket of
/// the run directory where they exist, a TCP port of localhost reserved for
/// the machine on Windows. The screen checks and the keys of a scenario use
/// it, and any run that times out ([`record_hang`]).
///
/// The socket's path is given from the current directory, which QEMU
/// inherits, when the run directory is under it: the address of a Unix socket
/// holds 107 bytes, fewer than the full path of a scenario with a long name.
#[cfg(unix)]
fn monitor(command: &mut Command, run_dir: &Path) -> Result<crate::screen::Monitor> {
    let here = std::env::current_dir().unwrap_or_default();
    let run_dir = run_dir.strip_prefix(&here).unwrap_or(run_dir);
    let endpoint = crate::screen::Monitor::Unix(run_dir.join("monitor.sock"));
    command.arg("-monitor").arg(endpoint.qemu_argument());
    Ok(endpoint)
}

/// The port is reserved by binding and letting it go: QEMU takes it as its
/// server. A race another process could win, as with any port the runner
/// picks itself.
#[cfg(windows)]
fn monitor(command: &mut Command, _run_dir: &Path) -> Result<crate::screen::Monitor> {
    let address = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .map_err(|e| format!("cannot reserve a monitor port: {e}"))?;
    let endpoint = crate::screen::Monitor::Tcp(address);
    command.arg("-monitor").arg(endpoint.qemu_argument());
    Ok(endpoint)
}

/// Result of a watched boot.
pub struct Outcome {
    pub passed: bool,
    pub reason: String,
    pub elapsed: Duration,
    pub serial_log: PathBuf,
}

/// Boots headless, with the serial port in `run_dir/serial.log`, and rereads
/// the log until the scenario passes or fails, QEMU exits, or `timeout`.
/// The boots after the first use `later` when there is one (`reboot =
/// target`: the installed disk alone).
pub fn boot_and_watch(
    machine: &Machine,
    later: Option<&Machine>,
    opts: &Options,
    scenario: &Scenario,
    timeout: Duration,
    run_dir: &Path,
) -> Result<Outcome> {
    let start = Instant::now();
    let mut earlier = String::new();
    let machine_of = |boot: u32| if boot > 1 { later.unwrap_or(machine) } else { machine };
    for boot in 1..scenario.boots {
        let serial_log = run_dir.join(format!("serial-{boot}.log"));
        let end = match &scenario.power_cut {
            Some((cut, after)) if *cut == boot => End::PowerCut(after),
            _ => End::Reset,
        };
        let keys = scenario.keys_of_boot(boot);
        let machine = machine_of(boot);
        let outcome = boot_once(machine, opts, scenario, keys, timeout, run_dir, &serial_log, &earlier, end)?;
        if !outcome.passed {
            return Ok(Outcome { reason: format!("boot {boot}: {}", outcome.reason), ..outcome });
        }
        if let End::PowerCut(after) = end {
            println!("xtask: {}: boot {boot}: power cut after `{after}`", scenario.name);
        }
        earlier.push_str(&read_lossy(&serial_log));
    }
    let serial_log = run_dir.join("serial.log");
    let last = machine_of(scenario.boots);
    let keys = scenario.keys_of_boot(scenario.boots);
    let outcome = boot_once(last, opts, scenario, keys, timeout, run_dir, &serial_log, &earlier, End::Markers)?;
    // What the guest played, once QEMU has ended (its file is complete; each
    // boot writes it anew, the last boot's is kept).
    if outcome.passed && !(scenario.sound.is_empty() && scenario.voices.is_empty()) {
        let Some(SoundCard::Output(wav)) = &last.sound else {
            unreachable!("`sound` needs `audio = hda`, checked with the scenario")
        };
        match crate::wav::check_file(wav, &scenario.sound, scenario.sound_gap_ms, &scenario.voices) {
            Ok(found) => {
                for tone in found {
                    println!(
                        "xtask: {}: sound.wav: {:.1} Hz for {} ms at {} ms",
                        scenario.name, tone.hertz, tone.milliseconds, tone.start_ms
                    );
                }
            }
            Err(why) => return Ok(Outcome { passed: false, reason: why, elapsed: start.elapsed(), ..outcome }),
        }
    }
    // What crossed the network card (the last boot's capture, as the sound).
    if let (true, Network::Isolated { capture, .. }) = (outcome.passed, &last.network) {
        match crate::pcap::check_file(capture, &scenario.frames) {
            Ok(count) => println!("xtask: {}: {}: {count} frames", scenario.name, crate::pcap::FILE),
            Err(why) => return Ok(Outcome { passed: false, reason: why, elapsed: start.elapsed(), ..outcome }),
        }
    }
    Ok(Outcome { elapsed: start.elapsed(), ..outcome })
}

/// How a boot ends.
#[derive(Clone, Copy)]
enum End<'a> {
    /// The kernel resets the machine, and QEMU exits (`-no-reboot`).
    Reset,
    /// The power is cut (QEMU killed) once these markers are in this boot's
    /// serial log.
    PowerCut(&'a Sequence),
    /// The scenario's markers are found (the last boot).
    Markers,
}

/// One boot. Ending with a reset, it passes when QEMU exits without a
/// forbidden marker; with a power cut, when the markers of the cut are in
/// this boot's serial log, before QEMU exits; otherwise when the scenario's
/// markers are all in `earlier` and this boot's serial log, and those of
/// `expect-last` in this boot's.
#[expect(clippy::too_many_arguments, reason = "the parts of one boot, used once")]
fn boot_once(
    machine: &Machine,
    opts: &Options,
    scenario: &Scenario,
    keys: &[Keys],
    timeout: Duration,
    run_dir: &Path,
    serial_log: &Path,
    earlier: &str,
    end: End<'_>,
) -> Result<Outcome> {
    let qemu_log = run_dir.join("qemu.log");
    let stdout = fs::File::create(&qemu_log).map_err(io_error(&qemu_log))?;
    let stderr = stdout.try_clone().map_err(io_error(&qemu_log))?;
    let mut serial = OsString::from("file:");
    serial.push(serial_log);

    let mut command = machine.command(opts)?;
    let monitor = monitor(&mut command, run_dir)?;
    let mut child = command
        .arg("-serial")
        .arg(serial)
        .args(["-display", "none"])
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .map_err(|e| format!("cannot start QEMU: {e}"))?;
    #[cfg(windows)]
    if let Err(why) = crate::job::contain(&child) {
        eprintln!("xtask: QEMU may outlive this run: {why}");
    }
    opts.hold_on_host_cores(&mut child)?;
    #[cfg(windows)]
    if let Err(why) = crate::timer_resolution::keep(&child) {
        eprintln!("xtask: QEMU's clocks may tick every 15.6 ms: {why}");
    }

    // The state of an earlier run's hang, which this one replaces.
    let hang = run_dir.join("hang.txt");
    let _ = fs::remove_file(&hang);
    let start = Instant::now();
    // The `keys` lines already typed, in order.
    let mut typed = 0;
    // When the markers were all found, for `screen-wait`.
    let mut markers_found: Option<Instant> = None;
    let (passed, mut reason) = loop {
        std::thread::sleep(POLL);
        // Read the log after checking for exit, so that it is complete.
        let exited = child.try_wait().map_err(|e| format!("QEMU: {e}"))?;
        let this_boot = read_lossy(serial_log);
        while let Some(keys) = keys.get(typed).filter(|keys| this_boot.contains(&keys.after)) {
            if let Err(why) = crate::screen::send_keys(&monitor, &keys.keys, run_dir) {
                eprintln!("xtask: keys after `{}`: {why}", keys.after);
            }
            typed += 1;
        }
        let log = format!("{earlier}{this_boot}");
        let ended_from_outside =
            exited.and_then(|status| outside_end(cfg!(windows), status.code(), &read_lossy(&qemu_log)));
        if let End::Reset | End::PowerCut(_) = end {
            if let Some(why) = scenario.forbidden(&log) {
                break (false, why);
            }
            if let Some(why) = ended_from_outside {
                break (false, why);
            }
            match (end, exited) {
                (End::PowerCut(after), Some(status)) => {
                    break (false, format!("QEMU exited ({status}) before the power cut after `{after}`"))
                }
                // Killed below, as the power goes.
                (End::PowerCut(after), None) if after.found_in(&this_boot) => break (true, String::new()),
                (_, Some(_)) => break (true, String::new()),
                _ => {}
            }
            if start.elapsed() >= timeout {
                let what = match end {
                    End::PowerCut(after) => format!("`{after}`"),
                    _ => "the machine reset".to_string(),
                };
                let state = record_hang(&monitor, &hang);
                break (false, format!("timeout ({} s) before {what}{state}", timeout.as_secs()));
            }
            continue;
        }
        match scenario.check_last(earlier, &this_boot) {
            // The screen, once the markers are found (the last boot): captured
            // again until it shows the pixels, for `screen-wait` at most.
            Verdict::Pass if !scenario.screen.is_empty() => {
                let dump = run_dir.join("screen.ppm");
                let found = *markers_found.get_or_insert_with(Instant::now);
                let checked = crate::screen::capture(&monitor, &dump)
                    .and_then(|image| image.check_all(scenario.screen_size, &scenario.screen));
                match checked {
                    Ok(()) => break (true, String::new()),
                    Err(why) if found.elapsed() >= scenario.screen_wait || start.elapsed() >= timeout => {
                        break (false, why)
                    }
                    Err(_) => std::thread::sleep(SCREEN_RETRY),
                }
            }
            Verdict::Pass => break (true, String::new()),
            Verdict::Fail(why) => break (false, why),
            Verdict::Pending(missing) => {
                if let Some(why) = ended_from_outside {
                    break (false, format!("{why}; missing: {}", missing.join("; ")));
                }
                if let Some(status) = exited {
                    break (false, format!("QEMU exited ({status}); missing: {}", missing.join("; ")));
                }
                if start.elapsed() >= timeout {
                    let state = record_hang(&monitor, &hang);
                    break (
                        false,
                        format!("timeout ({} s); missing: {}{state}", timeout.as_secs(), missing.join("; ")),
                    );
                }
            }
        }
    };
    let elapsed = start.elapsed();
    // Already exited, or no longer needed.
    let _ = child.kill();
    let _ = child.wait();

    let qemu_output = read_lossy(&qemu_log);
    let whpx = whpx_failures(&qemu_output);
    if !passed {
        reason.push_str(&whpx);
        if !qemu_output.trim().is_empty() {
            reason.push_str("\nQEMU output:\n");
            reason.push_str(qemu_output.trim_end());
        }
    } else if !whpx.is_empty() {
        eprintln!("xtask: warning: {} passed{whpx} (in {})", scenario.name, qemu_log.display());
    }
    Ok(Outcome { passed, reason, elapsed, serial_log: serial_log.to_path_buf() })
}

/// On a timeout, what the processors were doing
/// ([`crate::screen::record_state`]), into `file`, and the kernel's reports of
/// its processors and threads in the serial log; rends what to add to the
/// reason.
fn record_hang(monitor: &crate::screen::Monitor, file: &Path) -> String {
    match crate::screen::record_state(monitor, file, HANG_SAMPLES) {
        Ok(()) => format!("; the processors' state in {}, the threads in the serial log", file.display()),
        Err(why) => format!("; the processors' state not recorded: {why}"),
    }
}

/// Why QEMU ended when another process ended it, `None` otherwise. On a
/// Windows host (`windows`), TerminateProcess with code 1 (`taskkill /F`,
/// Rust's `Child::kill`) gives QEMU no time to write anything; QEMU itself
/// writes its errors to its output before it exits with 1, and its normal ends
/// (a guest reset under `-no-reboot`, `quit`) exit with 0. Elsewhere the exit
/// status names the signal already.
fn outside_end(windows: bool, code: Option<i32>, qemu_output: &str) -> Option<String> {
    (windows && code == Some(1) && qemu_output.trim().is_empty()).then(|| {
        "QEMU ended by another process (exit code 1, nothing from QEMU): something on this host ended it, \
         such as `taskkill /IM qemu-system-x86_64.exe /F` run for another checkout; rerun the scenario"
            .to_string()
    })
}

/// What QEMU says of WHPX failing in `qemu_output`, empty if nothing: the
/// count and the first of its `WHPX: Failed …` lines. QEMU logs a failed
/// read or write of the virtual processor's registers and goes on
/// (`target/i386/whpx/whpx-all.c` of QEMU 11.1.0); an instruction it was
/// emulating may then run again, such as a `rep insw` whose data the disk
/// has already given (docs/compat/m8-smp.md, the disk read that fails under
/// WHPX).
fn whpx_failures(qemu_output: &str) -> String {
    let mut lines = qemu_output.lines().map(str::trim).filter(|line| line.contains("WHPX: Failed"));
    let Some(first) = lines.next() else { return String::new() };
    let count = 1 + lines.count();
    let plural = if count == 1 { "" } else { "s" };
    format!("; QEMU reports {count} WHPX failure{plural}, the first: `{first}`")
}

/// `fsck.vfat -n` on the disk image `image`: `None` without dosfstools,
/// otherwise `Err` with its report if it finds an error.
pub fn fsck(image: &Path) -> Option<std::result::Result<(), String>> {
    let program = ["/usr/sbin/fsck.vfat", "/sbin/fsck.vfat", "fsck.vfat"]
        .into_iter()
        .find(|p| Command::new(p).arg("--help").output().is_ok())?;
    let output = match Command::new(program).arg("-n").arg(image).output() {
        Ok(output) => output,
        Err(e) => return Some(Err(format!("cannot run {program}: {e}"))),
    };
    let report = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    Some(if output.status.success() { Ok(()) } else { Err(report) })
}

/// The file as text, invalid UTF-8 replaced; empty if it cannot be read.
pub fn read_lossy(path: &Path) -> String {
    fs::read(path).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}

fn copy(from: &Path, to: &Path) -> Result<()> {
    fs::copy(from, to).map(drop).map_err(io_error(from))
}

fn existing(path: &Path) -> Result<&Path> {
    if path.is_file() {
        Ok(path)
    } else {
        Err(format!("{}: no such file", path.display()))
    }
}

fn io_error(path: &Path) -> impl Fn(std::io::Error) -> String + '_ {
    move |e| format!("{}: {e}", path.display())
}

#[cfg(test)]
mod tests {
    use super::{
        accelerator, check_ramdisk, outside_end, parse_smp, ramdisk_max_bytes, whpx_failures, Board, Card, CdDrive,
        CoreClass, Cpu, DiskBus, Firmware, Machine, Network, Options, Usb, Vga, DEFAULT_MEMORY_MB,
    };
    use std::path::PathBuf;

    /// QEMU's arguments for a machine booting the `esp` directory, with
    /// `accel`.
    fn arguments(accel: Option<&str>) -> Vec<String> {
        arguments_with(accel, 1, Vga::Standard)
    }

    /// The same, with `processors` processors and the card `vga`.
    fn arguments_with(accel: Option<&str>, processors: u32, vga: Vga) -> Vec<String> {
        arguments_of(accel, processors, vga, Network::None)
    }

    /// The same, with this network card.
    fn arguments_of(accel: Option<&str>, processors: u32, vga: Vga, network: Network) -> Vec<String> {
        arguments_for(accel, |machine| {
            machine.processors = processors;
            machine.vga = vga;
            machine.network = network;
        })
    }

    /// The same, for a plain machine that `change` completes.
    fn arguments_for(accel: Option<&str>, change: impl FnOnce(&mut Machine)) -> Vec<String> {
        // Any existing file stands for QEMU: the command is not run.
        let qemu = std::env::current_exe().expect("the test's executable");
        let options = Options {
            ovmf: None,
            ovmf_code: None,
            ovmf_vars: None,
            qemu: Some(qemu),
            accel: accel.map(String::from),
            host_cores: None,
        };
        let mut machine = Machine {
            firmware: Firmware::Bios(PathBuf::from("ovmf.fd")),
            esp: PathBuf::from("esp"),
            cpu: Cpu::Default,
            memory_mb: 256,
            processors: 1,
            data_dir: None,
            system_disk: None,
            boot_disk: None,
            sound: None,
            network: Network::None,
            vga: Vga::Standard,
            board: Board::Pc,
            ps2: true,
            disk_bus: DiskBus::Ide,
            usb: Vec::new(),
            stick: None,
            cd: None,
        };
        change(&mut machine);
        let command = machine.command(&options).expect("a command");
        command.get_args().map(|arg| arg.to_string_lossy().into_owned()).collect()
    }

    #[test]
    fn a_ramdisk_too_large_for_its_machine_or_the_loader_is_refused_before_the_boot() {
        const MIB: u64 = 1024 * 1024;
        assert_eq!(ramdisk_max_bytes(DEFAULT_MEMORY_MB), 128 * MIB, "half of the memory");
        assert_eq!(ramdisk_max_bytes(1536), abi::RAMDISK_MAX_BYTES, "what the loader takes");
        for memory in [DEFAULT_MEMORY_MB, 1536] {
            let most = ramdisk_max_bytes(memory);
            assert_eq!(check_ramdisk(most, memory), Ok(()));
            assert!(check_ramdisk(most + 1, memory).unwrap_err().contains("RAMDISK_MAX_BYTES"));
        }
    }

    #[test]
    fn several_processors_go_to_qemu_and_one_is_its_default() {
        let four = arguments_with(None, 4, Vga::Standard);
        assert!(four.windows(2).any(|pair| pair == ["-smp", "4"]), "{four:?}");
        let one = arguments_with(None, 1, Vga::Standard);
        assert!(!one.iter().any(|arg| arg == "-smp"), "QEMU's default is one: {one:?}");
        assert_eq!(parse_smp("1"), Ok(1));
        assert_eq!(parse_smp("32"), Ok(32));
        assert!(parse_smp("0").is_err() && parse_smp("33").is_err() && parse_smp("").is_err());
    }

    #[test]
    fn the_disks_go_to_the_controller_of_their_bus() {
        let devices = |bus: DiskBus| {
            let arguments = arguments_for(None, |machine| {
                machine.disk_bus = bus;
                machine.boot_disk = Some(PathBuf::from("boot.img"));
                machine.system_disk = Some(PathBuf::from("c.img"));
            });
            assert!(arguments.iter().any(|arg| arg == "if=none,id=boot,format=raw,file=boot.img"));
            let devices = arguments.windows(2).filter(|pair| pair[0] == "-device").map(|pair| pair[1].clone());
            devices.collect::<Vec<_>>()
        };
        assert_eq!(devices(DiskBus::Ide), ["ide-hd,drive=boot,bus=ide.0", "ide-hd,drive=system,bus=ide.1"]);
        let ahci = ["ich9-ahci,id=ahci", "ide-hd,drive=boot,bus=ahci.0", "ide-hd,drive=system,bus=ahci.1"];
        assert_eq!(devices(DiskBus::Ahci), ahci);
        assert_eq!(devices(DiskBus::Nvme), ["nvme,drive=boot,serial=mino0", "nvme,drive=system,serial=mino1"]);
        let none = arguments_for(None, |machine| machine.disk_bus = DiskBus::Ahci);
        assert!(!none.iter().any(|arg| arg.contains("ahci")), "no disk, no controller: {none:?}");
    }

    #[test]
    fn a_cd_drive_shares_the_controller_of_the_disks() {
        let devices = |bus: DiskBus, disks: Option<DiskBus>| {
            let arguments = arguments_for(None, |machine| {
                machine.cd = Some(CdDrive { disc: PathBuf::from("cd1.iso"), bus });
                if let Some(bus) = disks {
                    machine.disk_bus = bus;
                    machine.boot_disk = Some(PathBuf::from("boot.img"));
                }
            });
            let devices = arguments.windows(2).filter(|pair| pair[0] == "-device").map(|pair| pair[1].clone());
            devices.collect::<Vec<_>>()
        };
        let (sata, disk) = ("ide-cd,drive=cd,bus=ahci.2", "ide-hd,drive=boot,bus=ahci.0");
        assert_eq!(devices(DiskBus::Ide, None), ["ide-cd,drive=cd,bus=ide.1,unit=1"]);
        assert_eq!(devices(DiskBus::Ahci, None), ["ich9-ahci,id=ahci", sata]);
        assert_eq!(devices(DiskBus::Ahci, Some(DiskBus::Ahci)), ["ich9-ahci,id=ahci", disk, sata]);
        let nvme = ["ich9-ahci,id=ahci", "nvme,drive=boot,serial=mino0", sata];
        assert_eq!(devices(DiskBus::Ahci, Some(DiskBus::Nvme)), nvme);
    }

    #[test]
    fn each_usb_controller_has_its_own_devices() {
        let usb =
            ["qemu-xhci usb-kbd usb-mouse:full", "nec-usb-xhci"].map(|line| Usb::parse(line).expect("a controller"));
        let arguments = arguments_for(None, |machine| machine.usb = usb.to_vec());
        let devices: Vec<&String> =
            arguments.windows(2).filter(|pair| pair[0] == "-device").map(|pair| &pair[1]).collect();
        assert_eq!(
            devices,
            [
                "qemu-xhci,id=usb0",
                "usb-kbd,id=usb0-1,bus=usb0.0",
                "usb-mouse,id=usb0-2,bus=usb0.0,usb_version=1",
                "nec-usb-xhci,id=usb1"
            ]
        );
        assert!(Usb::parse("").is_err() && Usb::parse("usb-kbd").is_err() && Usb::parse("qemu-xhci e1000").is_err());
    }

    #[test]
    fn a_machine_has_its_8042_unless_told_otherwise() {
        assert!(!arguments(None).iter().any(|argument| argument == "-machine"));
        let without = arguments_for(None, |machine| machine.ps2 = false);
        assert!(without.windows(2).any(|pair| pair == ["-machine", "pc,i8042=off"]), "{without:?}");
    }

    #[test]
    fn a_q35_goes_to_qemu_with_its_8042_or_without() {
        for (ps2, machine) in [(true, "q35"), (false, "q35,i8042=off")] {
            let arguments = arguments_for(None, |guest| (guest.board, guest.ps2) = (Board::Q35, ps2));
            assert!(arguments.windows(2).any(|pair| pair == ["-machine", machine]), "{arguments:?}");
        }
        assert!(Board::parse("pc98").is_err());
    }

    #[test]
    fn the_vmware_card_goes_to_qemu_and_the_standard_vga_is_its_default() {
        let vmware = arguments_with(None, 1, Vga::Vmware);
        assert!(vmware.windows(2).any(|pair| pair == ["-vga", "vmware"]), "{vmware:?}");
        let standard = arguments_with(None, 1, Vga::Standard);
        assert!(!standard.iter().any(|arg| arg == "-vga"), "{standard:?}");
    }

    #[test]
    fn the_network_card_of_a_scenario_is_cut_off_and_recorded() {
        let with = |network| arguments_of(None, 1, Vga::Standard, network);
        let pair = |arguments: &[String], a: &str, b: &str| arguments.windows(2).any(|pair| pair == [a, b]);
        let isolated =
            |card, capture: &str, echo, http| Network::Isolated { card, capture: capture.into(), echo, http };
        assert!(pair(&with(Network::None), "-nic", "none"), "QEMU gives a card, open to the host, by default");
        let usb = with(isolated(Card::Usb, "net.pcap", None, vec![]));
        assert!(pair(&usb, "-netdev", "user,id=net,restrict=on"), "{usb:?}");
        assert!(!usb.iter().any(|argument| argument.contains("e1000")), "{usb:?}");
        let recorded = with(isolated(Card::E1000, "a,b/net.pcap", None, vec![]));
        assert!(pair(&recorded, "-netdev", "user,id=net,restrict=on"), "{recorded:?}");
        assert!(pair(&recorded, "-device", "e1000,netdev=net,mac=52:54:00:12:34:56"), "{recorded:?}");
        let dump = "filter-dump,id=capture,netdev=net,file=a,,b/net.pcap";
        assert!(pair(&recorded, "-object", dump), "{recorded:?}");
        assert!(pair(&with(Network::Open), "-nic", "user,model=e1000"));
        let echo = Some(crate::echo::parse("10.0.2.100:7").unwrap());
        let echoed = with(isolated(Card::E1000, "net.pcap", echo, vec![]));
        let start = "user,id=net,restrict=on,guestfwd=tcp:10.0.2.100:7-tcp:127.0.0.1:";
        assert!(echoed.iter().any(|argument| argument.starts_with(start)), "{echoed:?}");
        let http = ["10.0.2.100:80", "10.0.2.101:81"].map(|address| crate::echo::parse(address).unwrap()).to_vec();
        let served = with(isolated(Card::E1000, "net.pcap", None, http));
        let start = "user,id=net,restrict=on,guestfwd=tcp:10.0.2.100:80-tcp:127.0.0.1:";
        assert!(served.iter().any(|argument| argument.starts_with(start)), "{served:?}");
        assert!(served.iter().any(|argument| argument.contains(",guestfwd=tcp:10.0.2.101:81-tcp:")), "{served:?}");
        assert!(pair(&served, "-object", "filter-dump,id=capture,netdev=net,file=net.pcap,maxlen=128"), "{served:?}");
    }

    #[test]
    fn an_accelerator_given_goes_to_qemu() {
        let with = arguments(Some("whpx"));
        assert!(with.windows(2).any(|pair| pair == ["-accel", "whpx"]), "{with:?}");
        let without = arguments(None);
        assert!(!without.iter().any(|arg| arg == "-accel"), "TCG: no -accel, {without:?}");
    }

    #[test]
    fn the_flag_names_the_accelerator_before_the_variable_and_empty_is_none() {
        let some = |value: &str| Some(String::from(value));
        assert_eq!(accelerator(some("whpx"), some("kvm")), some("whpx"));
        assert_eq!(accelerator(None, some("kvm")), some("kvm"));
        assert_eq!(accelerator(None, some("")), None, "QEMU_ACCEL= keeps TCG");
        assert_eq!(accelerator(some(""), some("kvm")), some("kvm"), "--accel '' is no flag");
        assert_eq!(accelerator(None, None), None);
    }

    #[test]
    fn the_host_cores_flag_names_a_class() {
        let parse = |args: &[&str]| {
            Options::from_args(&mut crate::Args(args.iter().map(|arg| arg.to_string()).collect()))
                .map(|options| options.host_cores)
        };
        assert_eq!(parse(&["--host-cores", "performance"]).unwrap(), Some(CoreClass::Performance));
        assert_eq!(parse(&["--host-cores", "efficiency"]).unwrap(), Some(CoreClass::Efficiency));
        assert_eq!(parse(&[]).unwrap(), None, "any core without it");
        assert!(parse(&["--host-cores", "fast"]).is_err());
    }

    #[test]
    fn a_silent_exit_with_1_on_windows_is_an_end_from_outside() {
        assert!(outside_end(true, Some(1), "").is_some());
        assert!(outside_end(true, Some(1), " \r\n").is_some(), "blanks only");
    }

    #[test]
    fn the_ends_of_qemu_itself_are_not_taken_for_one() {
        let error = "qemu-system-x86_64.exe: -drive file=C:/x.img: Could not open 'C:/x.img'";
        assert_eq!(outside_end(true, Some(1), error), None, "its own error, written before it exits with 1");
        assert_eq!(outside_end(true, Some(0), ""), None, "a guest reset under -no-reboot, or quit");
        assert_eq!(outside_end(true, None, ""), None);
        assert_eq!(outside_end(false, Some(1), ""), None, "elsewhere, the status names the signal");
    }

    #[test]
    fn whpx_failures_are_counted_and_the_first_one_quoted() {
        let usual = "qemu-system-x86_64.exe: warning: host doesn't support requested feature: \
                     CPUID[eax=80000001h].ECX.svm [bit 2]\r\nIgnoring request for interrupt vector 0\r\n";
        assert_eq!(whpx_failures(usual), "", "the two warnings of every run");
        assert_eq!(whpx_failures(""), "");
        let failed = std::format!(
            "{usual}WHPX: Failed to set virtual processor context, hr=c0350005\r\n\
             WHPX: Failed to get virtual processor context, hr=c0350005\r\n"
        );
        assert_eq!(
            whpx_failures(&failed),
            "; QEMU reports 2 WHPX failures, the first: `WHPX: Failed to set virtual processor context, hr=c0350005`"
        );
        assert_eq!(
            whpx_failures("WHPX: Failed to get virtual processor context, hr=c0350005\n"),
            "; QEMU reports 1 WHPX failure, the first: `WHPX: Failed to get virtual processor context, hr=c0350005`"
        );
    }
}
