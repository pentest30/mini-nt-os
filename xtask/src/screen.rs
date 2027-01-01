//! Screen checks of a boot scenario (`screen = X Y RRGGBB`): once its
//! markers are all in the serial log, QEMU's monitor (HMP, on a Unix socket
//! in the run directory, a TCP port of localhost on Windows) dumps the
//! screen (`screendump`, a binary PPM), and each listed pixel must have its
//! colour. The monitor also types the keys
//! of a scenario (`keys = MARKER => KEY…`, [`send_keys`]), and records what
//! the processor does in a run that times out ([`record_state`]).

use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::path::PathBuf;

use crate::qemu::UsbDevice;
use crate::Result;

/// A pixel a scenario expects on the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pixel {
    pub x: u32,
    pub y: u32,
    pub rgb: [u8; 3],
}

impl Pixel {
    /// `X Y RRGGBB`, in decimal for the position and hexadecimal for the
    /// colour.
    pub fn parse(value: &str) -> std::result::Result<Self, String> {
        let fields: Vec<&str> = value.split_whitespace().collect();
        let [x, y, colour] = fields[..] else {
            return Err(format!("expected `X Y RRGGBB`, found `{value}`"));
        };
        let x = x.parse().map_err(|_| format!("`{x}` is not a column"))?;
        let y = y.parse().map_err(|_| format!("`{y}` is not a row"))?;
        let rgb = u32::from_str_radix(colour, 16)
            .ok()
            .filter(|_| colour.len() == 6)
            .ok_or_else(|| format!("`{colour}` is not a colour RRGGBB"))?;
        let [_, r, g, b] = rgb.to_be_bytes();
        Ok(Self { x, y, rgb: [r, g, b] })
    }
}

/// A screen dump: its size and its pixels, three bytes each, row by row.
#[derive(Debug, PartialEq, Eq)]
pub struct Image {
    pub width: u32,
    pub height: u32,
    pub rgb: Vec<u8>,
}

impl Image {
    /// A binary PPM (`P6`, maximum 255), as QEMU's `screendump` writes it.
    pub fn parse_ppm(bytes: &[u8]) -> std::result::Result<Self, String> {
        // The header: four fields separated by whitespace (comments are
        // allowed), then one whitespace byte before the pixels.
        let mut fields = Vec::new();
        let mut at = 0;
        while fields.len() < 4 {
            while at < bytes.len() && (bytes[at].is_ascii_whitespace() || bytes[at] == b'#') {
                if bytes[at] == b'#' {
                    while at < bytes.len() && bytes[at] != b'\n' {
                        at += 1;
                    }
                } else {
                    at += 1;
                }
            }
            let start = at;
            while at < bytes.len() && !bytes[at].is_ascii_whitespace() {
                at += 1;
            }
            if start == at {
                return Err("a PPM header cut short".into());
            }
            fields.push(String::from_utf8_lossy(&bytes[start..at]).into_owned());
        }
        if fields[0] != "P6" || fields[3] != "255" {
            return Err(format!("not a binary PPM of 8-bit samples: {} … {}", fields[0], fields[3]));
        }
        let number = |field: &str| field.parse::<u32>().map_err(|_| format!("`{field}` is not a size"));
        let (width, height) = (number(&fields[1])?, number(&fields[2])?);
        let pixels = bytes.get(at + 1..).unwrap_or_default();
        let size = width as usize * height as usize * 3;
        if pixels.len() < size {
            return Err(format!("{} bytes of pixels for {width}x{height}", pixels.len()));
        }
        Ok(Self { width, height, rgb: pixels[..size].to_vec() })
    }

    /// The colour at (`x`, `y`), if it is on the image.
    pub fn at(&self, x: u32, y: u32) -> Option<[u8; 3]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let i = (y as usize * self.width as usize + x as usize) * 3;
        Some([self.rgb[i], self.rgb[i + 1], self.rgb[i + 2]])
    }

    /// The screen has the size `size`, if one is given, and each pixel of
    /// `expected` its colour; otherwise, what differs.
    pub fn check_all(&self, size: Option<(u32, u32)>, expected: &[Pixel]) -> std::result::Result<(), String> {
        match size {
            Some((width, height)) if (width, height) != (self.width, self.height) => {
                Err(format!("screen of {}x{}, not {width}x{height}", self.width, self.height))
            }
            _ => self.check(expected),
        }
    }

    /// Each pixel of `expected` has its colour; otherwise, what differs.
    pub fn check(&self, expected: &[Pixel]) -> std::result::Result<(), String> {
        let wrong: Vec<String> = expected
            .iter()
            .filter_map(|pixel| {
                let found = self.at(pixel.x, pixel.y);
                (found != Some(pixel.rgb)).then(|| {
                    let colour = |rgb: [u8; 3]| format!("{:02X}{:02X}{:02X}", rgb[0], rgb[1], rgb[2]);
                    let found = found.map_or_else(|| "off the screen".to_string(), colour);
                    format!("({}, {}) is {found}, not {}", pixel.x, pixel.y, colour(pixel.rgb))
                })
            })
            .collect();
        if wrong.is_empty() {
            Ok(())
        } else {
            Err(format!("screen of {}x{}: {}", self.width, self.height, wrong.join("; ")))
        }
    }
}

/// Where QEMU's monitor listens: a Unix socket in the run directory where
/// they exist (every host but Windows), a TCP port of localhost there.
#[derive(Debug)]
pub enum Monitor {
    #[cfg(unix)]
    Unix(PathBuf),
    #[cfg(windows)]
    Tcp(std::net::SocketAddr),
}

impl Monitor {
    /// The `-monitor` argument that makes QEMU listen on it.
    pub fn qemu_argument(&self) -> std::ffi::OsString {
        let mut argument = std::ffi::OsString::new();
        match self {
            #[cfg(unix)]
            Monitor::Unix(path) => {
                let _ = std::fs::remove_file(path);
                argument.push("unix:");
                argument.push(path);
                argument.push(",server=on,wait=off");
            }
            #[cfg(windows)]
            Monitor::Tcp(address) => argument.push(format!("tcp:{address},server=on,wait=off")),
        }
        argument
    }

    /// Connects to it.
    fn connect(&self) -> std::io::Result<Stream> {
        match self {
            #[cfg(unix)]
            Monitor::Unix(path) => UnixStream::connect(path).map(Stream::Unix),
            #[cfg(windows)]
            Monitor::Tcp(address) => std::net::TcpStream::connect(address).map(Stream::Tcp),
        }
    }
}

/// A connected monitor: a Unix socket or a TCP stream, read and written
/// the same way.
enum Stream {
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
    #[cfg(windows)]
    Tcp(std::net::TcpStream),
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            #[cfg(unix)]
            Stream::Unix(stream) => stream.read(buf),
            #[cfg(windows)]
            Stream::Tcp(stream) => stream.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            #[cfg(unix)]
            Stream::Unix(stream) => stream.write(buf),
            #[cfg(windows)]
            Stream::Tcp(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            #[cfg(unix)]
            Stream::Unix(stream) => stream.flush(),
            #[cfg(windows)]
            Stream::Tcp(stream) => stream.flush(),
        }
    }
}

impl Stream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        match self {
            #[cfg(unix)]
            Stream::Unix(stream) => stream.set_read_timeout(timeout),
            #[cfg(windows)]
            Stream::Tcp(stream) => stream.set_read_timeout(timeout),
        }
    }
}

/// Dumps the screen of the QEMU whose monitor listens on `monitor` into
/// `file`, and reads it back.
pub fn capture(monitor: &Monitor, file: &Path) -> Result<Image> {
    let mut stream = monitor.connect().map_err(|e| format!("QEMU monitor {monitor:?}: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(10))).map_err(|e| format!("QEMU monitor: {e}"))?;
    let _ = std::fs::remove_file(file);
    // A quoted path: a directory of the run may hold a space, which an
    // unquoted HMP argument would cut. Forward slashes, which QEMU reads
    // on Windows as well as its own backslashes.
    let dump = file.display().to_string().replace('\\', "/");
    writeln!(stream, "screendump \"{dump}\"").map_err(|e| format!("QEMU monitor: {e}"))?;
    // A prompt after the banner, then another once the command has run.
    let mut seen = Vec::new();
    let mut chunk = [0u8; 256];
    let start = Instant::now();
    while count(&seen, b"(qemu) ") < 2 && start.elapsed() < Duration::from_secs(10) {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => seen.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => break,
            Err(e) => return Err(format!("QEMU monitor: {e}")),
        }
    }
    let bytes = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    Image::parse_ppm(&bytes)
}

/// How long each key of a `sendkey` stays down (ms).
const KEY_HOLD_MS: u32 = 30;
/// The margin after the last release of a `sendkey` (ms).
const KEY_SETTLE_MS: u32 = 30;

/// How long QEMU takes to type `key` (`sendkey`, `shift-a` is two keys):
/// it presses the keys one hold apart, then releases them one hold apart,
/// from a queue of delayed events. The next `sendkey` must wait for the
/// last release: with QEMU 8.2, one that comes while releases are still
/// queued loses some of them (the step 8 of the console, `docs/compat/
/// m5-console.md`: 670 keys pressed, 568 released, a Shift left down).
fn key_duration(key: &str) -> Duration {
    let keys = key.split('-').count() as u32;
    Duration::from_millis(u64::from(2 * keys * KEY_HOLD_MS + KEY_SETTLE_MS))
}

/// How long a mouse event of the monitor takes to reach the guest (ms): the
/// next one comes after it, and two clicks stay well within a double-click.
const MOUSE_SETTLE_MS: u64 = 100;

/// The monitor command of a mouse token of `keys =`: `move:DX,DY` (a
/// relative move), `press:N` (the buttons down: 1 left, 2 right, 4
/// middle), `release` (all up), `wheel:DZ` (QEMU's `dz`: -1 turns the wheel
/// a notch toward the user, WM_MOUSEWHEEL -120); `None` for a key.
pub fn mouse_command(token: &str) -> Option<String> {
    if token == "release" {
        return Some("mouse_button 0".into());
    }
    let (kind, value) = token.split_once(':')?;
    match kind {
        "move" => {
            let (dx, dy) = value.split_once(',')?;
            Some(format!("mouse_move {} {}", dx.parse::<i32>().ok()?, dy.parse::<i32>().ok()?))
        }
        "press" => Some(format!("mouse_button {}", value.parse::<u8>().ok()?)),
        "wheel" => Some(format!("mouse_move 0 0 {}", value.parse::<i32>().ok()?)),
        _ => None,
    }
}

/// `pause:MS`: how long to wait, in milliseconds, before the next token (a
/// window the keys before it open, say).
pub fn pause_ms(token: &str) -> Option<u64> {
    token.strip_prefix("pause:")?.parse().ok()
}

/// The monitor command of a USB token of `keys =`: `plug:usbC-N=DEVICE` plugs
/// DEVICE (as in `usb =`) into the controller C under this name, `unplug:usbC-N`
/// pulls out what has it; `None` for another token.
pub fn usb_command(token: &str) -> Option<String> {
    if let Some(name) = token.strip_prefix("unplug:") {
        return Some(format!("device_del {name}"));
    }
    let (name, device) = token.strip_prefix("plug:")?.split_once('=')?;
    Some(format!("device_add {}", UsbDevice::parse(device).ok()?.describe(name)))
}

/// The monitor command of a CD token of `keys =`: `cd:N` puts the disc N of the
/// run (`crate::cd`) in the drive, in the place of the one that is there,
/// `cd:eject` takes it out; `None` for another token.
pub fn cd_command(token: &str, run_dir: &Path) -> Option<String> {
    match token.strip_prefix("cd:")? {
        "eject" => Some("eject cd".into()),
        number @ ("1" | "2") => {
            // Quoted, with forward slashes: see `capture`.
            let disc = crate::cd::path(run_dir, number.parse().ok()?);
            Some(format!("change cd \"{}\" raw", disc.display().to_string().replace('\\', "/")))
        }
        _ => None,
    }
}

/// `hold:MS:KEY`: the key stays down that long, while the next tokens go on (a
/// key among them waits: QEMU types one after the other).
pub fn hold_command(token: &str) -> Option<String> {
    let (ms, key) = token.strip_prefix("hold:")?.split_once(':')?;
    Some(format!("sendkey {key} {}", ms.parse::<u32>().ok()?))
}

/// From `info mice`: the index of the mouse that `mouse_move` and `mouse_button`
/// are to drive, and whether they do already (`*`): the PS/2 one, or without it
/// one that moves (a tablet has only places).
pub fn mouse_to_drive(info: &str) -> Option<(u32, bool)> {
    let find = |of: fn(&str) -> bool| info.lines().find(|line| line.contains('#') && of(line));
    let line = find(|line| line.contains("PS/2")).or_else(|| find(|line| !line.contains("(absolute)")))?;
    let current = line.trim_start().starts_with('*');
    let index = line.split_once('#')?.1.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()?;
    Some((index, current))
}

/// A monitor connection, which counts the prompts it has read.
struct Session {
    stream: Stream,
    seen: Vec<u8>,
    prompts: usize,
}

impl Session {
    fn open(monitor: &Monitor) -> Result<Self> {
        let stream = monitor.connect().map_err(|e| format!("QEMU monitor {monitor:?}: {e}"))?;
        stream.set_read_timeout(Some(Duration::from_secs(10))).map_err(|e| format!("QEMU monitor: {e}"))?;
        let mut session = Self { stream, seen: Vec::new(), prompts: 0 };
        // The banner and the first prompt.
        session.wait_prompt()?;
        Ok(session)
    }

    /// Reads until one more prompt than before; rends what came since the
    /// last one.
    fn wait_prompt(&mut self) -> Result<String> {
        let from = self.seen.len();
        let mut chunk = [0u8; 256];
        let start = Instant::now();
        while count(&self.seen, b"(qemu) ") <= self.prompts && start.elapsed() < Duration::from_secs(10) {
            match self.stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => self.seen.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                    break
                }
                Err(e) => return Err(format!("QEMU monitor: {e}")),
            }
        }
        self.prompts += 1;
        Ok(String::from_utf8_lossy(&self.seen[from..]).into_owned())
    }

    /// Sends `command` and rends its answer.
    fn command(&mut self, command: &str) -> Result<String> {
        writeln!(self.stream, "{command}").map_err(|e| format!("QEMU monitor: {e}"))?;
        self.stream.flush().map_err(|e| format!("QEMU monitor: {e}"))?;
        self.wait_prompt()
    }
}

/// Types `keys` on the QEMU whose monitor listens on `monitor`, one after
/// the other (`sendkey`), each answered by the monitor and released
/// ([`key_duration`]) before the next. A mouse token ([`mouse_command`])
/// drives QEMU's mouse instead ([`mouse_to_drive`]): the first one selects it
/// (`info mice`, `mouse_set`) and sends an empty move (QEMU loses the first
/// mouse event of a monitor connection). [`usb_command`] plugs and unplugs,
/// [`cd_command`] changes the disc of the run in `run_dir`. A
/// pause ([`pause_ms`]) waits. `nmi` sends an NMI
/// ([`NMI`]).
pub fn send_keys(monitor: &Monitor, keys: &[String], run_dir: &Path) -> Result<()> {
    let mut session = Session::open(monitor)?;
    let mut mouse_ready = false;
    for key in keys {
        if let Some(ms) = pause_ms(key) {
            std::thread::sleep(Duration::from_millis(ms));
            continue;
        }
        if key == NMI {
            session.command("nmi")?;
            continue;
        }
        if let Some(command) = usb_command(key).or_else(|| cd_command(key, run_dir)).or_else(|| hold_command(key)) {
            let answer = session.command(&command)?;
            if answer.contains("Error") || answer.contains("unknown command") {
                return Err(format!("`{command}`: {}", answer.trim()));
            }
            continue;
        }
        match mouse_command(key) {
            Some(command) => {
                if !mouse_ready {
                    let info = session.command("info mice")?;
                    match mouse_to_drive(&info) {
                        Some((index, false)) => {
                            session.command(&format!("mouse_set {index}"))?;
                        }
                        Some((_, true)) => {}
                        None => return Err(format!("QEMU has no mouse: {}", info.trim())),
                    }
                    session.command("mouse_move 0 0")?;
                    std::thread::sleep(Duration::from_millis(MOUSE_SETTLE_MS));
                    mouse_ready = true;
                }
                let answer = session.command(&command)?;
                if answer.contains("Error") || answer.contains("unknown command") {
                    return Err(format!("`{command}`: {}", answer.trim()));
                }
                std::thread::sleep(Duration::from_millis(MOUSE_SETTLE_MS));
            }
            None => {
                session.command(&format!("sendkey {key} {KEY_HOLD_MS}"))?;
                std::thread::sleep(key_duration(key));
            }
        }
    }
    Ok(())
}

/// The time between two samples of [`record_state`].
const STATE_INTERVAL: Duration = Duration::from_millis(100);

/// The `keys` token that sends an NMI: the kernel reports its threads
/// (`ke::report`, `[threads]` lines in the serial log), at its balance set
/// manager's next pass.
pub const NMI: &str = "nmi";

/// How long the thread report takes to reach the serial log after its NMI:
/// the balance set manager passes every second.
const NMI_REPORT_WAIT: Duration = Duration::from_secs(3);

/// What the processors of the QEMU whose monitor listens on `monitor` are
/// doing, into `file`: `samples` answers of `info registers` for each, a tenth
/// of a second apart, each with the instructions at its program counter and
/// the 32 quadwords under its stack pointer. Enough to tell an idle processor
/// (the idle thread's `hlt`) from a loop, and where the loop is: the
/// kernel's addresses symbolize from its ELF (`llvm-symbolizer`), a user
/// address is in the process of CR3. Then an NMI, and the time for the
/// kernel's reports to reach the serial log: what each processor does, at
/// once (`hal::nmi`), then who waits on what (`ke::report`).
pub fn record_state(monitor: &Monitor, file: &Path, samples: usize) -> Result<()> {
    let mut session = Session::open(monitor)?;
    let processors = processor_count(&answer(&session.command("info cpus")?));
    let mut record = String::new();
    for sample in 0..samples {
        if sample > 0 {
            std::thread::sleep(STATE_INTERVAL);
        }
        for processor in 0..processors {
            record.push_str(&format!("--- sample {sample}, processor {processor}\n"));
            session.command(&format!("cpu {processor}"))?;
            let registers = answer(&session.command("info registers")?);
            record.push_str(&registers);
            record.push_str(&answer(&session.command("x /6i $pc")?));
            // HMP has no name for the stack pointer of long mode: its value
            // (ESP when the processor runs 32-bit code).
            if let Some(rsp) = register(&registers, "RSP").or_else(|| register(&registers, "ESP")) {
                record.push_str(&answer(&session.command(&format!("x /32gx {rsp:#x}"))?));
            }
        }
    }
    std::fs::write(file, record).map_err(|e| format!("{}: {e}", file.display()))?;
    session.command("nmi")?;
    std::thread::sleep(NMI_REPORT_WAIT);
    Ok(())
}

/// The answer of a monitor command without its echo (the command as the
/// line editor redrew it, up to the first line feed) and the next prompt.
fn answer(text: &str) -> String {
    let body = text.split_once('\n').map_or("", |(_, rest)| rest);
    let body = body.strip_suffix("(qemu) ").unwrap_or(body);
    body.replace('\r', "")
}

/// The processors that the answer of `info cpus` lists, one at least.
fn processor_count(cpus: &str) -> usize {
    cpus.lines().filter(|line| line.contains("CPU #")).count().max(1)
}

/// The value of `name` (`RSP`, `RIP`…) in the answer of `info registers`.
fn register(registers: &str, name: &str) -> Option<u64> {
    let start = registers.find(&format!("{name}="))? + name.len() + 1;
    let digits: String = registers[start..].chars().take_while(char::is_ascii_hexdigit).collect();
    u64::from_str_radix(&digits, 16).ok()
}

/// How many times `needle` is in `haystack`.
fn count(haystack: &[u8], needle: &[u8]) -> usize {
    haystack.windows(needle.len()).filter(|window| *window == needle).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_state_of_a_hang_reads_the_monitor_s_answers() {
        // An answer: the echo redrawn by the line editor, the output, the
        // next prompt.
        let text = "i\x1b[K\x1b[Dinfo registers\x1b[K\r\nCPU#0\r\nRAX=0000000000001a77 RBX=0000000000002710\r\n\
                    RSI=0000000000299f40 RDI=000000000e9b4b54 RBP=000000000fe59cc0 RSP=000000000fe59c90\r\n(qemu) ";
        let registers = answer(text);
        assert!(registers.starts_with("CPU#0\nRAX="), "{registers:?}");
        assert!(!registers.contains("(qemu)"));
        assert_eq!(register(&registers, "RSP"), Some(0x0fe5_9c90));
        assert_eq!(register(&registers, "RAX"), Some(0x1a77));
        assert_eq!(register(&registers, "RIP"), None);
        // 32-bit code: the same names, E for R.
        assert_eq!(
            register(
                "EIP=00401020 EFL=00000206
ESP=00210000",
                "ESP"
            ),
            Some(0x0021_0000)
        );
    }

    #[test]
    fn a_hang_is_recorded_on_every_processor() {
        assert_eq!(
            processor_count("* CPU #0: thread_id=4211\n  CPU #1: thread_id=4212\n  CPU #2: thread_id=4213\n"),
            3
        );
        assert_eq!(processor_count("* CPU #0: thread_id=4211\n"), 1);
        assert_eq!(processor_count("unknown command: 'info cpus'\n"), 1);
    }

    #[test]
    fn mouse_tokens_become_monitor_commands() {
        assert_eq!(mouse_command("move:12,-7").as_deref(), Some("mouse_move 12 -7"));
        assert_eq!(pause_ms("pause:1500"), Some(1500));
        assert_eq!(pause_ms("pause:"), None);
        assert_eq!(pause_ms("p"), None, "a key");
        assert_eq!(mouse_command("press:1").as_deref(), Some("mouse_button 1"));
        assert_eq!(mouse_command("release").as_deref(), Some("mouse_button 0"));
        assert_eq!(mouse_command("wheel:-1").as_deref(), Some("mouse_move 0 0 -1"));
        assert_eq!(mouse_command("ret"), None, "a key");
        assert_eq!(mouse_command("move:12"), None, "two coordinates");
    }

    #[test]
    fn usb_tokens_become_monitor_commands() {
        assert_eq!(
            usb_command("plug:usb0-3=usb-mouse:full").as_deref(),
            Some("device_add usb-mouse,id=usb0-3,bus=usb0.0,usb_version=1")
        );
        assert_eq!(
            usb_command("plug:usb1-1=usb-storage").as_deref(),
            Some("device_add usb-storage,id=usb1-1,bus=usb1.0,drive=stick")
        );
        assert_eq!(
            usb_command("plug:usb0-2=usb-net").as_deref(),
            Some("device_add usb-net,id=usb0-2,bus=usb0.0,netdev=net,mac=52:54:00:12:34:02")
        );
        assert_eq!(usb_command("unplug:usb0-3").as_deref(), Some("device_del usb0-3"));
        assert_eq!(usb_command("plug:usb0-3=e1000"), None);
        assert_eq!(usb_command("p"), None, "a key");
        let cd = |token| cd_command(token, Path::new("run dir"));
        assert_eq!(cd("cd:2").as_deref(), Some("change cd \"run dir/cd2.iso\" raw"));
        assert_eq!(cd("cd:eject").as_deref(), Some("eject cd"));
        assert_eq!((cd("cd:3"), cd("c")), (None, None));
        assert_eq!(hold_command("hold:1500:shift-a").as_deref(), Some("sendkey shift-a 1500"));
        assert_eq!(hold_command("h"), None, "a key");
    }

    #[test]
    fn the_mouse_to_drive_is_found_in_info_mice() {
        let info = "  Mouse #0: QEMU HID Tablet (absolute)\r\n* Mouse #2: QEMU PS/2 Mouse\r\n";
        assert_eq!(mouse_to_drive(info), Some((2, true)));
        let not_current = "* Mouse #3: QEMU HID Tablet (absolute)\r\n  Mouse #2: QEMU PS/2 Mouse\r\n";
        assert_eq!(mouse_to_drive(not_current), Some((2, false)));
        assert_eq!(mouse_to_drive("No mouse devices connected\r\n"), None);
        // A PC without PS/2.
        let usb = "* Mouse #4: QEMU HID Tablet (absolute)\r\n  Mouse #5: QEMU HID Mouse\r\n";
        assert_eq!(mouse_to_drive(usb), Some((5, false)));
    }

    #[test]
    fn a_key_waits_for_its_releases() {
        // Pressed then released, one hold apart each, and the margin.
        assert_eq!(key_duration("a"), Duration::from_millis(2 * 30 + 30));
        assert_eq!(key_duration("shift-semicolon"), Duration::from_millis(4 * 30 + 30));
        assert_eq!(key_duration("ctrl-alt-delete"), Duration::from_millis(6 * 30 + 30));
    }

    #[test]
    fn a_pixel_is_a_position_and_a_colour() {
        assert_eq!(Pixel::parse("640 400 3A6EA5"), Ok(Pixel { x: 640, y: 400, rgb: [0x3A, 0x6E, 0xA5] }));
        assert!(Pixel::parse("640 400").is_err());
        assert!(Pixel::parse("640 x 3A6EA5").is_err());
        assert!(Pixel::parse("1 2 3A6EA").is_err(), "five digits");
        assert!(Pixel::parse("1 2 GGGGGG").is_err());
    }

    #[test]
    fn a_ppm_is_read_and_checked() {
        let mut ppm = b"P6\n# QEMU\n2 1\n255\n".to_vec();
        ppm.extend_from_slice(&[0x3A, 0x6E, 0xA5, 0, 0, 0]);
        let image = Image::parse_ppm(&ppm).unwrap();
        assert_eq!((image.width, image.height), (2, 1));
        assert_eq!((image.at(0, 0), image.at(1, 0), image.at(2, 0)), (Some([0x3A, 0x6E, 0xA5]), Some([0; 3]), None));
        let blue = Pixel { x: 0, y: 0, rgb: [0x3A, 0x6E, 0xA5] };
        assert_eq!(image.check(&[blue]), Ok(()));
        let wrong = image.check(&[Pixel { x: 1, ..blue }, Pixel { x: 5, ..blue }]).unwrap_err();
        assert!(
            wrong.contains("(1, 0) is 000000, not 3A6EA5") && wrong.contains("(5, 0) is off the screen"),
            "{wrong}"
        );
        assert_eq!(image.check_all(Some((2, 1)), &[blue]), Ok(()));
        assert_eq!(image.check_all(Some((800, 600)), &[blue]), Err("screen of 2x1, not 800x600".to_string()));
        assert!(Image::parse_ppm(b"P6\n2 1\n255\n\x01").is_err(), "too few pixels");
        assert!(Image::parse_ppm(b"P5\n2 1\n255\n\0\0").is_err(), "grey");
        assert!(Image::parse_ppm(b"P6\n2").is_err(), "cut short");
    }
}
