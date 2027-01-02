//! `cargo xtask`: Mino's build and test driver (02 §9.2). Written in Rust so
//! that it behaves the same on Linux and Windows; std only.
//!
//! ```text
//! cargo xtask build [--features F]
//! cargo xtask lint
//! cargo xtask run   [--cpu CPU] [--smp N] [--features F] [--memory MB] [--gdb] [--headless]
//!                   [--add HOST_PATH:FAT_NAME]... [--data-dir DIR]
//! cargo xtask test  [--host] [--boot] [--scenario NAME]... [--cpu CPU] [--smp N] [--timeout S] [--no-skip]
//! cargo xtask syscall-gen
//! cargo xtask fetch-userland [--archive FILE] [--force]
//! ```
//!
//! CPU is `default` (QEMU's CPU, AMD vendor: `int 2Eh`), `intel` (SYSENTER,
//! ADR-004) or any QEMU `-cpu` model; N is the number of processors
//! (QEMU's `-smp`, ADR-029), one by default. Boot scenarios live in
//! `tests/boot/<scenario>/scenario.txt`.
//!
//! The firmware and the emulator are found automatically, or given with
//! `--ovmf FILE` (combined image), `--ovmf-code FILE` and `--ovmf-vars FILE`
//! (pflash pair), `--qemu FILE`, or the `OVMF_PATH`, `OVMF_CODE`, `OVMF_VARS`
//! and `QEMU` environment variables. QEMU emulates the processor (TCG)
//! unless `--accel ACCEL` (or `QEMU_ACCEL`) names an accelerator: `whpx`,
//! `kvm`. `--host-cores performance` (or `efficiency`) holds QEMU on that
//! class of the host's cores, for measurements that repeat (Windows).

mod apps;
mod cd;
mod ci;
mod docs;
mod echo;
mod fat32;
mod game;
mod ghost_recon;
mod ghost_recon_gog;
mod host_cores;
mod http;
mod icd;
mod inflate;
mod install;
mod iso9660;
#[cfg(windows)]
mod job;
mod loader;
mod native;
mod ntfs_disk;
mod partition;
mod pcap;
mod qemu;
mod reactos_fixes;
mod rostests;
mod scenario;
mod screen;
mod sha256;
mod stick;
mod tar;
#[cfg(windows)]
mod timer_resolution;
mod userland;
mod wav;
mod wifi;
mod zip;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

use qemu::{Cpu, Machine};

type Result<T> = std::result::Result<T, String>;

/// Cargo profile of the loader and kernel builds (root Cargo.toml).
const PROFILE: &str = "kernel";
const LOADER_TARGET: &str = "x86_64-unknown-uefi";
const KERNEL_TARGET: &str = "x86_64-unknown-none";

const USAGE: &str = "\
usage: cargo xtask <command> [options]

commands:
  build   build mino-loader and ntoskrnl
          --features F        ntoskrnl features (comma-separated)
  image   create one bootable GPT image (ESP + system volume)
          --output FILE       destination; must not exist (default target/mino.img)
          --features F        ntoskrnl features (default test-smss)
          --initial-command P  program booted as winlogon.exe (default BOOT1.EXE)
                              BOOT1 offers install or live desktop; `system`
                              keeps ReactOS winlogon.exe; native programs need MinGW
          --apps              the installers of the M7 bench (fetch-apps) in
                              C:\\APPS, with ReactOS winlogon, the logon and
                              explorer (`system`), the whole ReactOS tree and
                              the free room each installation needs; one not
                              fetched is skipped
          --app ID            only this application of the bench (repeatable)
          --icd               the Mesa ICD (icd-build) and its licence notices
                              on C:, for a program that draws with OpenGL
          --stick             for a USB stick: C: is the RAM disk, and the
                              system partition holds the files where the kernel
                              writes its journal, for its last four starts
  lint    the docs a merge can damage, each boot scenario in CI or left
          out with a reason, the loader's features, rustfmt --check, the
          generated service tables up to date, then clippy -D warnings on
          the host and the bare-metal targets (06 §6)
  run     build, then boot in QEMU with the serial port on stdio
          --image FILE        boot an existing image without rebuilding
          --cpu CPU           default | intel | QEMU -cpu model
          --smp N             processors (QEMU -smp, 1 to 32; default 1)
          --features F        ntoskrnl features
          --memory MB         guest memory (default 256)
          --gdb               wait for gdb on :1234 (QEMU -s -S)
          --headless          no display window
          --add PATH:FATPATH  add a host file to the FAT ramdisk (repeatable),
                              as DIR/NAME.EXT (8.3); the fetched userland
                              goes under WINDOWS/SYSTEM32
          --data-dir DIR      expose DIR as a FAT disk on IDE secondary
  test    host tests, then the boot scenarios of tests/boot/
          --host              host tests (alone, unless --boot)
          --boot              boot scenarios (alone, unless --host)
          --scenario NAME     only this scenario (repeatable)
          --cpu CPU           only this CPU
          --smp N             processors of the scenarios without `smp =`
                              (QEMU -smp, 1 to 32; default 1)
          --timeout S         override the scenarios' timeout
          --no-skip           fail if a scenario is skipped (a tool or a file
                              it needs is missing): what CI asks
  syscall-gen
          regenerate abi/src/services.rs from the pinned ReactOS service
          lists (tools/syscall-gen, ADR-002)
  fetch-userland
          download the pinned ReactOS release (curl), check its SHA-256 and
          unpack its system tree into third_party/reactos/<version>/
          --archive FILE      use this copy of the release archive
          --force             unpack again
  fetch-wifi
          download the firmware of the Wi-Fi card RTL8852BE (docs/compat/
          m9-wifi.md) into third_party/wifi/ and check its SHA-256; `image`
          then puts it on the disk
  fetch-apps
          download the installers of the M7 bench (docs/compat/
          applications.md) into third_party/apps/, check their size and
          SHA-256; a copy already there is checked, not downloaded again
          --app ID            only this application (repeatable)
  rostests-fetch
          sparse-clone the pinned ReactOS 0.4.16 tree (apitests, SDK
          headers, PSEH) into third_party/reactos-0.4.16/ with git
  rostests-build
          compile the ntdll and kernel32 apitests with MinGW into
          target/xtask/rostests/ (NTAPITST, K32APITST and their runners)
  icd-build
          build the OpenGL ICD of Direct3D (ADR-025): Mesa llvmpipe for the
          XP loader, from pinned sources, into third_party/mesa-icd/, and
          check it; needs an i686 MinGW-w64 GCC with emulated TLS, CMake,
          Ninja, Meson, Python with Mako, bison, flex, xz (Windows host)
          --toolchain DIR     that GCC's bin directory (or MINO_ICD_TOOLCHAIN)
  fetch-game
          download the reference game of M8 (docs/compat/m8-direct3d.md):
          the Mark V engine and the LibreQuake data, check their size and
          SHA-256 and unpack what the disk needs into third_party/game/
  fetch-ghost-recon
          check the files of the maintainer's Ghost Recon CD (docs/compat/
          ghost-recon.md) against their size and SHA-256 and copy them into
          third_party/ghost-recon/, but directx8\\ and ubicom\\ (Microsoft's
          redistributables); nothing is downloaded
          --from DIR          the directory of the CD's files (or
                              MINO_GHOST_RECON_CD)
  fetch-ghost-recon-gog
          check the maintainer's GOG installer of Ghost Recon 1.4 (docs/
          compat/ghost-recon.md) against its size and SHA-256 and copy it
          into third_party/ghost-recon/gog/; nothing is downloaded
          --from FILE         the installer (or MINO_GHOST_RECON_GOG)

firmware and emulator (run, test):
  --ovmf FILE | --ovmf-code FILE [--ovmf-vars FILE] | --qemu FILE
  --accel ACCEL       QEMU's accelerator (whpx, kvm; or QEMU_ACCEL); TCG
                      without it
  --host-cores CLASS  QEMU held on the host's performance or efficiency
                      cores (their efficiency class; Windows), for
                      measurements that repeat
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match dispatch(Args(args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask: {e}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(mut args: Args) -> Result<()> {
    let ws = Workspace::locate();
    match args.command().as_deref() {
        Some("build") => {
            let features = args.value("--features")?;
            args.finish()?;
            let artifacts = build(&ws, features.as_deref())?;
            println!("mino-loader: {}", artifacts.loader.display());
            println!("ntoskrnl:    {}", artifacts.kernel.display());
            Ok(())
        }
        Some("lint") => {
            args.finish()?;
            lint(&ws)
        }
        Some("image") => install_image(&ws, args),
        Some("run") => run(&ws, args),
        Some("test") => test(&ws, args),
        Some("syscall-gen") => {
            args.finish()?;
            cargo(&ws, &["run", "--quiet", "-p", "syscall-gen"])
        }
        Some("fetch-userland") => userland::fetch(&ws, args),
        Some("fetch-apps") => apps::fetch(&ws, args),
        Some("fetch-wifi") => wifi::fetch(&ws, args),
        Some("rostests-fetch") => {
            args.finish()?;
            rostests::fetch(&ws)
        }
        Some("rostests-build") => {
            args.finish()?;
            match rostests::build(&ws)? {
                Some(_) => Ok(()),
                None => Err(format!("rostests needs {}", rostests::missing(&ws).unwrap_or_default())),
            }
        }
        Some("icd-build") => icd::build(&ws, args),
        Some("fetch-game") => game::fetch(&ws, args),
        Some("fetch-ghost-recon") => ghost_recon::fetch(&ws, args),
        Some("fetch-ghost-recon-gog") => ghost_recon_gog::fetch(&ws, args),
        Some("help") | Some("-h") | Some("--help") | None => {
            print!("{USAGE}");
            Ok(())
        }
        Some(other) => Err(format!("unknown command `{other}`\n\n{USAGE}")),
    }
}

// ── Commands ──────────────────────────────────────────────────────────────────

/// Every ntoskrnl feature, checked together by `lint`.
const ALL_KERNEL_FEATURES: &str =
    "trace-syscalls,test-stack-overflow,test-ke-events,test-fpu,test-clock-rtc,test-bugcheck,test-ke-starvation,\
     test-page-fault-irql,test-page-fault-access-violation,test-critical-process,\
     test-critical-thread,test-hard-error,test-stuck-dispatch,test-stuck-interrupts,test-vmsvga,test-net,net-qemu-address,heartbeat";

/// `cargo fmt --check`, the service tables generated from the pinned ReactOS
/// lists up to date (`syscall-gen --check`), then clippy with warnings
/// denied: the host workspace,
/// and the kernel and loader on their own targets (cfg(target_os = "none")
/// code), the kernel with and without its features. `-D warnings` goes to
/// clippy, not RUSTFLAGS, which would replace the target flags of
/// .cargo/config.toml. First, the docs that a merge can damage without a
/// conflict (`docs.rs`), the boot scenarios that CI does not run (`ci.rs`),
/// and a loader that would stop on an error of the firmware's console
/// (`loader.rs`).
fn lint(ws: &Workspace) -> Result<()> {
    docs::check(&ws.root)?;
    ci::check(&ws.root)?;
    loader::check(ws)?;
    cargo(ws, &["fmt", "--all", "--check"])?;
    cargo(ws, &["run", "--quiet", "-p", "syscall-gen", "--", "--check"])?;
    cargo(ws, &["clippy", "--workspace", "--all-targets", "--", "-D", "warnings"])?;
    let bare_metal: [&[&str]; 3] = [
        &["-p", "ntoskrnl", "--target", KERNEL_TARGET],
        &["-p", "ntoskrnl", "--target", KERNEL_TARGET, "--features", ALL_KERNEL_FEATURES],
        &["-p", "mino-loader", "--target", LOADER_TARGET],
    ];
    for target_args in bare_metal {
        let mut args = vec!["clippy", "--profile", PROFILE];
        args.extend_from_slice(target_args);
        args.extend_from_slice(&["--", "-D", "warnings"]);
        cargo(ws, &args)?;
    }
    println!("xtask: lint clean");
    Ok(())
}

/// Build a development disk image, without touching a host disk.
fn install_image(ws: &Workspace, mut args: Args) -> Result<()> {
    let output = args.value("--output")?.map(PathBuf::from).unwrap_or_else(|| ws.target.join("mino.img"));
    // A person drives an image (VirtualBox): `interactive`, or the probe ends
    // its program 10 s after the last key, an installation mid-copy.
    let features = args.value("--features")?.unwrap_or_else(|| "test-smss,interactive".into());
    let initial_command = args.value("--initial-command")?;
    // The installers of the M7 bench, which a person starts from the desktop.
    let all_apps = args.flag("--apps");
    let app_ids = args.values("--app")?;
    let icd = args.flag("--icd");
    let stick = args.flag("--stick");
    args.finish()?;
    if stick && (icd || all_apps || !app_ids.is_empty()) {
        return Err("image: with --stick, C: is the RAM disk, too small for --icd, --apps and --app".into());
    }
    let apps =
        (all_apps || !app_ids.is_empty()).then(|| apps::select(if all_apps { &[] } else { &app_ids })).transpose()?;
    let initial_command = image_initial_command(initial_command, apps.is_some())?;
    if output.exists() {
        return Err(format!("{} already exists; choose another --output", output.display()));
    }
    let files = if apps.is_some() { shell_userland_files(ws)? } else { userland_files(ws)? };
    let mut files = files.ok_or("fetch ReactOS first: cargo xtask fetch-userland")?;
    let apps = apps.map(|apps| apps::fetched(ws, &apps, "image"));
    let icd_files = icd
        .then(|| icd::disk_files(ws).ok_or("image: --icd needs the ICD of the pinned sources (cargo xtask icd-build)"))
        .transpose()?;
    let artifacts = build(ws, Some(&features))?;
    // Even with the real winlogon: it starts MINOINIT.EXE at the first boot.
    let native = native::build(ws)?
        .ok_or_else(|| format!("image: the native programs need {}", native::missing_tool().unwrap_or("a compiler")))?;
    add_image_programs(&mut files, native, &initial_command)?;
    // The DLLs that they import and that the userland's closure has not
    // (opengl32, d3d9), as for a scenario.
    let imported = userland::program_imports(ws, &files);
    files.extend(imported);
    // For a PC with this Wi-Fi card, which no virtual machine has.
    let wifi = wifi::disk_files(ws);
    if wifi.is_empty() {
        println!("xtask: image: no firmware for the Wi-Fi card (cargo xtask fetch-wifi)");
    }
    files.extend(wifi.iter().map(|(host, path)| format!("{}:{path}", host.display())));
    let run_dir = ws.target.join("xtask").join("image-source");
    let esp = qemu::assemble_esp(ws, &run_dir, &artifacts, &files, 0, qemu::DEFAULT_MEMORY_MB)?;
    // With the bench or the ICD, `C:` is a disk of its own, larger than the
    // ramdisk of a scenario (128 MiB at most), as for a scenario `app = ID`
    // or `requires = icd`.
    let on_disk = icd_disk_lines(&files, icd_files.as_deref().unwrap_or_default());
    let system = match (&apps, &icd_files) {
        (Some(apps), _) => {
            let image = run_dir.join("system.img");
            let free_mib = apps.iter().map(|(app, _)| app.free_mib).sum();
            let names: Vec<&str> = apps.iter().map(|(app, _)| app.id).collect();
            println!("xtask: image: C:\\APPS: {}", if names.is_empty() { "none".into() } else { names.join(", ") });
            apps_disk(ws, &run_dir, &image, &on_disk, &image_apps(apps), free_mib)?;
            image
        }
        (None, Some(icd_files)) => {
            let image = run_dir.join("system.img");
            icd_disk(ws, &run_dir, &image, &files, icd_files)?;
            image
        }
        // A stick runs from the RAM disk: its partition holds only the journal.
        (None, None) if stick => stick::journal_volume(&run_dir)?,
        (None, None) => esp.join("fat.img"),
    };
    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    install::create(&esp, &system, &output)?;
    println!("Mino development image: {}", output.display());
    if let Some(apps) = &apps {
        let memory = apps.iter().map(|(app, _)| app.memory_mb).max().unwrap_or(qemu::DEFAULT_MEMORY_MB);
        // A dynamic VDI leaves out the free room's zeroed sectors.
        println!(
            "xtask: image: give the machine {memory} MiB at least; VirtualBox: \
             VBoxManage convertfromraw --format VDI {} {}",
            output.display(),
            output.with_extension("vdi").display()
        );
    }
    Ok(())
}

/// The program an image boots as winlogon.exe: `requested`, BOOT1.EXE by
/// default; with the bench's installers (`apps`), ReactOS's winlogon.exe
/// (`system`), which goes to the logon and explorer, and nothing else.
fn image_initial_command(requested: Option<String>, apps: bool) -> Result<String> {
    match (requested, apps) {
        (requested, false) => Ok(requested.unwrap_or_else(|| "BOOT1.EXE".into())),
        (None, true) => Ok("system".into()),
        (Some(requested), true) if requested == "system" => Ok(requested),
        (Some(requested), true) => {
            Err(format!("--apps keeps ReactOS winlogon.exe (the logon, explorer): not --initial-command {requested}"))
        }
    }
}

/// The installers of `apps` for [`apps_disk`]: each under its published name.
fn image_apps(apps: &[(&apps::App, PathBuf)]) -> Vec<(PathBuf, String)> {
    apps.iter().map(|(app, installer)| (installer.clone(), app.file.to_string())).collect()
}

/// Builds, then boots interactively: serial on stdio, until QEMU exits.
fn run(ws: &Workspace, mut args: Args) -> Result<()> {
    let image = args.value("--image")?.map(PathBuf::from);
    let cpu = args.value("--cpu")?.map(|c| Cpu::parse(&c)).unwrap_or(Cpu::Default);
    let processors = args.value("--smp")?.map(|n| qemu::parse_smp(&n)).transpose()?.unwrap_or(1);
    let features = args.value("--features")?;
    let memory_mb = args.value("--memory")?.map(|m| parse_number(&m, "--memory")).transpose()?;
    let gdb = args.flag("--gdb");
    let headless = args.flag("--headless");
    let mut extra_files = args.values("--add")?;
    let data_dir = args.value("--data-dir")?.map(PathBuf::from);
    let options = qemu::Options::from_args(&mut args)?;
    args.finish()?;

    if let Some(image) = image {
        if features.is_some() || !extra_files.is_empty() || data_dir.is_some() {
            return Err("--image cannot be combined with --features, --add or --data-dir".into());
        }
        if !image.is_file() {
            return Err(format!("{} is not an image file", image.display()));
        }
        let run_dir = ws.target.join("xtask").join("run-image");
        std::fs::create_dir_all(&run_dir).map_err(|e| e.to_string())?;
        let machine = Machine {
            firmware: qemu::find_firmware(&options, &run_dir)?,
            esp: PathBuf::new(),
            cpu,
            memory_mb: memory_mb.unwrap_or(qemu::DEFAULT_MEMORY_MB),
            processors,
            data_dir: None,
            system_disk: None,
            boot_disk: Some(image),
            sound: None,
            network: qemu::Network::Open,
            vga: qemu::Vga::default(),
            board: qemu::Board::default(),
            ps2: true,
            disk_bus: qemu::DiskBus::default(),
            usb: Vec::new(),
            stick: None,
            cd: None,
        };
        return run_machine(&machine, &options, headless, gdb);
    }

    let artifacts = build(ws, features.as_deref())?;
    match userland_files(ws)? {
        Some(files) => {
            extra_files.extend(files);
            // The native test programs, if MinGW can build them.
            extra_files.extend(native::build(ws)?.unwrap_or_default());
        }
        None => println!("xtask: no ReactOS userland (cargo xtask fetch-userland): the kernel boots without ntdll"),
    }
    let run_dir = ws.target.join("xtask").join("run");
    let esp =
        qemu::assemble_esp(ws, &run_dir, &artifacts, &extra_files, 0, memory_mb.unwrap_or(qemu::DEFAULT_MEMORY_MB))?;
    let machine = Machine {
        firmware: qemu::find_firmware(&options, &run_dir)?,
        esp,
        cpu,
        memory_mb: memory_mb.unwrap_or(qemu::DEFAULT_MEMORY_MB),
        processors,
        data_dir,
        system_disk: None,
        boot_disk: None,
        sound: None,
        network: qemu::Network::Open,
        vga: qemu::Vga::default(),
        board: qemu::Board::default(),
        ps2: true,
        disk_bus: qemu::DiskBus::default(),
        usb: Vec::new(),
        stick: None,
        cd: None,
    };
    run_machine(&machine, &options, headless, gdb)
}

fn run_machine(machine: &Machine, options: &qemu::Options, headless: bool, gdb: bool) -> Result<()> {
    if gdb {
        println!("xtask: QEMU waits for gdb: target remote :1234");
    }
    let mut child = machine
        .command(options)?
        .args(["-serial", "stdio"])
        .args(if headless { &["-display", "none"][..] } else { &[] })
        .args(if gdb { &["-s", "-S"][..] } else { &[] })
        .spawn()
        .map_err(|e| format!("cannot start QEMU: {e}"))?;
    options.hold_on_host_cores(&mut child)?;
    #[cfg(windows)]
    if let Err(why) = timer_resolution::keep(&child) {
        eprintln!("xtask: QEMU's clocks may tick every 15.6 ms: {why}");
    }
    let status = child.wait().map_err(|e| format!("QEMU: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("QEMU exited with {status}"))
    }
}

/// Host tests, then each boot scenario on each of its CPUs.
fn test(ws: &Workspace, mut args: Args) -> Result<()> {
    // Neither flag: both parts.
    let (host, boot) = match (args.flag("--host"), args.flag("--boot")) {
        (false, false) => (true, true),
        flags => flags,
    };
    let names = args.values("--scenario")?;
    let cpu = args.value("--cpu")?.map(|c| Cpu::parse(&c));
    let smp = args.value("--smp")?.map(|n| qemu::parse_smp(&n)).transpose()?;
    let timeout = args
        .value("--timeout")?
        .map(|t| parse_number(&t, "--timeout").map(|s| Duration::from_secs(s.into())))
        .transpose()?;
    let no_skip = args.flag("--no-skip");
    let options = qemu::Options::from_args(&mut args)?;
    args.finish()?;

    if host {
        cargo(ws, &["test", "--workspace"])?;
    }
    if !boot {
        return Ok(());
    }

    let scenarios = scenario::load_all(&ws.root.join("tests").join("boot"), &names)?;
    let mut failures = Vec::new();
    let mut skipped = Vec::new();
    let mut runs = 0;
    let mut boot_scenario = |sc: &scenario::Scenario| -> Result<()> {
        if sc.missing_accelerator(options.accelerated()) {
            println!("xtask: SKIP {}: needs an accelerator (--accel whpx or kvm, or QEMU_ACCEL)", sc.name);
            skipped.push(sc.name.clone());
            return Ok(());
        }
        if sc.ntfs_disk {
            if let Some(tool) = ntfs_disk::missing_tool() {
                println!("xtask: SKIP {}: needs {tool} (ntfs-3g)", sc.name);
                skipped.push(sc.name.clone());
                return Ok(());
            }
        }
        let mut extra_files = Vec::new();
        if sc.requires_userland {
            let files = if sc.shell { shell_userland_files(ws)? } else { userland_files(ws)? };
            match files {
                Some(files) => extra_files.extend(files),
                None => {
                    println!("xtask: SKIP {}: needs the ReactOS userland (cargo xtask fetch-userland)", sc.name);
                    skipped.push(sc.name.clone());
                    return Ok(());
                }
            }
        }
        if sc.requires_native {
            match native::build(ws)? {
                Some(files) => extra_files.extend(files),
                None => {
                    let tool = native::missing_tool().unwrap_or("a compiler");
                    println!("xtask: SKIP {}: tests/native needs {tool} (MinGW, clang, lld, llvm)", sc.name);
                    skipped.push(sc.name.clone());
                    return Ok(());
                }
            }
        }
        if sc.requires_userland && sc.requires_native {
            // The DLLs the test programs import beyond the userland's own
            // closure (the Direct3D probe: d3d9, d3dwine, opengl32).
            let imported = userland::program_imports(ws, &extra_files);
            extra_files.extend(imported);
        }
        if sc.requires_rostests {
            match rostests::build(ws)? {
                Some(files) => extra_files.extend(files),
                None => {
                    let what = rostests::missing(ws).unwrap_or_default();
                    println!("xtask: SKIP {}: rostests needs {what}", sc.name);
                    skipped.push(sc.name.clone());
                    return Ok(());
                }
            }
        }
        // The Mesa ICD (ADR-025), for the scenario's own system disk.
        let icd_files = if sc.requires_icd {
            match icd::disk_files(ws) {
                Some(files) => files,
                None => {
                    println!(
                        "xtask: SKIP {}: needs the Mesa ICD of the pinned sources (cargo xtask icd-build)",
                        sc.name
                    );
                    skipped.push(sc.name.clone());
                    return Ok(());
                }
            }
        } else {
            Vec::new()
        };
        // The reference game of M8, in `C:\QUAKE` of the ICD's disk; or Ghost
        // Recon's GOG installer, in `C:\GOG`, with room to install the game.
        let (game_files, game_free_mib) = if sc.requires_game {
            match game::disk_files(ws) {
                Some(files) => (files, GAME_DISK_FREE_MIB),
                None => {
                    println!("xtask: SKIP {}: needs the reference game (cargo xtask fetch-game)", sc.name);
                    skipped.push(sc.name.clone());
                    return Ok(());
                }
            }
        } else if sc.requires_ghost_recon_gog {
            match ghost_recon_gog::disk_files(ws) {
                Some(files) => (files, ghost_recon_gog::FREE_MIB),
                None => {
                    println!(
                        "xtask: SKIP {}: needs Ghost Recon's GOG installer (cargo xtask fetch-ghost-recon-gog --from FILE)",
                        sc.name
                    );
                    skipped.push(sc.name.clone());
                    return Ok(());
                }
            }
        } else {
            (Vec::new(), 0)
        };
        // Ghost Recon's CD, in `C:\GRECON` of a disk of its own.
        let ghost_recon_files = if sc.requires_ghost_recon {
            match ghost_recon::disk_files(ws) {
                Some(files) => files,
                None => {
                    println!(
                        "xtask: SKIP {}: needs Ghost Recon's CD (cargo xtask fetch-ghost-recon --from DIR)",
                        sc.name
                    );
                    skipped.push(sc.name.clone());
                    return Ok(());
                }
            }
        } else {
            Vec::new()
        };
        if let Some(program) = &sc.initial_command {
            put_initial_command(&mut extra_files, program)?;
        }
        if let Some(program) = &sc.session {
            put_session_shell(ws, &sc.name, &mut extra_files, program)?;
        }
        // An application of the M7 bench: its installer, checked by
        // `fetch-apps`.
        let app = sc.app.as_deref().map(|id| apps::find(id).expect("checked when the scenario was read"));
        let installer = match app {
            Some(app) => match apps::installer(ws, app) {
                Some(path) => Some(path),
                None => {
                    println!("xtask: SKIP {}: needs {} (cargo xtask fetch-apps --app {})", sc.name, app.file, app.id);
                    skipped.push(sc.name.clone());
                    return Ok(());
                }
            },
            None => None,
        };
        let cpus = match &cpu {
            Some(cpu) => vec![cpu.clone()],
            None => sc.cpus.clone(),
        };
        let artifacts = build(ws, Some(&sc.features.join(",")))?;
        // The scenario's `smp` first, else `--smp`, else one processor.
        let processors = sc.smp.or(smp).unwrap_or(1);
        for cpu in cpus {
            runs += 1;
            let label = match processors {
                1 => format!("{} ({})", sc.name, cpu.name()),
                n => format!("{} ({}, {n} CPUs)", sc.name, cpu.name()),
            };
            println!("xtask: boot {label}");
            let run_dir = ws.target.join("xtask").join("boot").join(format!("{}-{}", sc.name, cpu.name()));
            let esp = qemu::assemble_esp(
                ws,
                &run_dir,
                &artifacts,
                &extra_files,
                sc.ramdisk_free_mib,
                sc.memory_mb.or(app.map(|app| app.memory_mb)).unwrap_or(qemu::DEFAULT_MEMORY_MB),
            )?;
            // A system disk starts as the ramdisk (or an installed image). A
            // setup target is a distinct blank secondary ATA disk.
            let attached_disk =
                (sc.system_disk || sc.target_disk || sc.ntfs_disk || sc.foreign_disk).then(|| run_dir.join("c.img"));
            if let Some(image) = &attached_disk {
                if sc.ntfs_disk {
                    ntfs_disk::create(&run_dir, image)?;
                } else if sc.target_disk {
                    let file = std::fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .open(image)
                        .map_err(|e| format!("{}: {e}", image.display()))?;
                    file.set_len(partition::SETUP_TARGET_BYTES).map_err(|e| format!("{}: {e}", image.display()))?;
                } else if sc.installed_disk {
                    install::create(&esp, &esp.join("fat.img"), image)?;
                } else if sc.gpt_disk || sc.foreign_disk {
                    partition::create(&esp.join("fat.img"), image)?;
                } else if let (Some(app), Some(installer)) = (app, &installer) {
                    // The installer and the probe's command file.
                    let probe = run_dir.join("probe.txt");
                    std::fs::write(&probe, apps::probe_commands_for(app, sc.interactive))
                        .map_err(|e| format!("{}: {e}", probe.display()))?;
                    let mut in_apps =
                        vec![(installer.clone(), app.file.to_string()), (probe, apps::PROBE_FILE.to_string())];
                    // The files of its route (an image to open, a script).
                    for (name, bytes) in app.route.map(|route| (route.files)()).unwrap_or_default() {
                        let path = run_dir.join(name);
                        std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
                        in_apps.push((path, name.to_string()));
                    }
                    println!("xtask: {}: {} MiB free on C: for {}", app.id, app.free_mib, app.name);
                    apps_disk(ws, &run_dir, image, &extra_files, &in_apps, app.free_mib)?;
                } else if sc.requires_game || sc.requires_ghost_recon_gog {
                    game_disk(ws, &run_dir, image, &extra_files, &icd_files, &game_files, game_free_mib)?;
                } else if sc.requires_ghost_recon {
                    ghost_recon_disk(ws, &run_dir, image, &extra_files, &ghost_recon_files)?;
                } else if sc.requires_icd {
                    icd_disk(ws, &run_dir, image, &extra_files, &icd_files)?;
                } else if let Some(free_mib) = sc.disk_free_mib {
                    mkfat_disk(ws, &run_dir.join("system-disk.lst"), image, &extra_files, free_mib)?;
                } else {
                    std::fs::copy(esp.join("fat.img"), image).map_err(|e| format!("{}: {e}", image.display()))?;
                }
            }
            // An installed image beside a target: the image is a file of its
            // own, the primary boot disk; the target stays the secondary
            // master (c.img).
            let boot_image = (sc.installed_disk && sc.target_disk).then(|| run_dir.join("boot.img"));
            if let Some(image) = &boot_image {
                install::create(&esp, &esp.join("fat.img"), image)?;
            }
            let disc = sc.cd.map(|bus| qemu::CdDrive { disc: cd::path(&run_dir, 1), bus });
            if disc.is_some() {
                cd::create(&run_dir, &extra_files)?;
            }
            let stick = sc.stick.map(|kind| stick::create(kind, &run_dir)).transpose()?;
            // The ramdisk image: the source the installer copies, which the
            // check of a setup target compares the copy with.
            let ramdisk_image = esp.join("fat.img");
            // `reboot = target`: the boots after the first start from the
            // target alone, the primary master, as a computer would once
            // installed.
            let installed_target = if sc.reboot_target {
                Some(Machine {
                    firmware: qemu::find_firmware(&options, &run_dir)?,
                    esp: esp.clone(),
                    cpu: cpu.clone(),
                    memory_mb: sc.memory_mb.unwrap_or(qemu::DEFAULT_MEMORY_MB),
                    processors,
                    data_dir: None,
                    boot_disk: attached_disk.clone(),
                    system_disk: None,
                    sound: sc.audio.map(|audio| audio.card(&run_dir)),
                    network: sc.network(&run_dir),
                    vga: sc.vga,
                    board: sc.board,
                    ps2: sc.ps2,
                    disk_bus: sc.disk_bus,
                    usb: sc.usb.clone(),
                    stick: stick.clone(),
                    cd: disc.clone(),
                })
            } else {
                None
            };
            let machine = Machine {
                firmware: qemu::find_firmware(&options, &run_dir)?,
                esp,
                cpu,
                // La clé `memory` du scénario d'abord, sinon ce que demande
                // son application du banc, sinon celle de QEMU.
                memory_mb: sc.memory_mb.or(app.map(|app| app.memory_mb)).unwrap_or(qemu::DEFAULT_MEMORY_MB),
                processors,
                data_dir: None,
                boot_disk: match &boot_image {
                    Some(image) => Some(image.clone()),
                    None if sc.installed_disk => attached_disk.clone(),
                    None => None,
                },
                system_disk: if sc.installed_disk && boot_image.is_none() { None } else { attached_disk.clone() },
                sound: sc.audio.map(|audio| audio.card(&run_dir)),
                network: sc.network(&run_dir),
                vga: sc.vga,
                board: sc.board,
                ps2: sc.ps2,
                disk_bus: sc.disk_bus,
                usb: sc.usb.clone(),
                stick: stick.clone(),
                cd: disc,
            };
            // A disk that Mino may only read, and what it holds.
            let untouched = attached_disk.as_ref().filter(|_| sc.ntfs_disk || sc.foreign_disk);
            let untouched =
                untouched.map(|image| ntfs_disk::digest(image).map(|digest| (image, digest))).transpose()?;
            let stick_before =
                stick.as_ref().map(|image| std::fs::read(image).map_err(|e| e.to_string())).transpose()?;
            let mut outcome = qemu::boot_and_watch(
                &machine,
                installed_target.as_ref(),
                &options,
                sc,
                timeout.unwrap_or(sc.timeout),
                &run_dir,
            )?;
            if let Some((image, before)) = untouched {
                if ntfs_disk::digest(image)? != before {
                    outcome.passed = false;
                    outcome.reason = "a disk that is not Mino's changed".into();
                } else {
                    println!("xtask: {label}: the SHA-256 of {} is unchanged", image.display());
                }
            }
            if let (true, Some(kind), Some(image), Some(before)) = (outcome.passed, sc.stick, &stick, stick_before) {
                match stick::check(kind, &before, image, &sc.journal) {
                    Ok(()) => println!("xtask: {label}: {} is as it must be", image.display()),
                    Err(reason) => {
                        outcome.passed = false;
                        outcome.reason = reason;
                    }
                }
            }
            if let (true, true, Some(image)) = (outcome.passed, sc.system_disk, &attached_disk) {
                let check_image = if sc.gpt_disk { Some(partition::extract(image)?) } else { None };
                match qemu::fsck(check_image.as_deref().unwrap_or(image)) {
                    None => println!(
                        "xtask: WARNING {label}: fsck.vfat not found, {} not checked (dosfstools)",
                        image.display()
                    ),
                    Some(Ok(())) => println!("xtask: {label}: fsck.vfat finds {} clean", image.display()),
                    Some(Err(report)) => {
                        outcome.passed = false;
                        outcome.reason = format!("fsck.vfat finds errors on {}:\n{report}", image.display());
                    }
                }
            }
            if let (true, true, Some(image)) = (outcome.passed, sc.target_disk, &attached_disk) {
                match partition::verify_setup_target(image, &ramdisk_image) {
                    Ok(()) => println!(
                        "xtask: {label}: both GPT copies, both FAT32 volumes and the copied tree are valid in {}",
                        image.display()
                    ),
                    Err(report) => {
                        outcome.passed = false;
                        outcome.reason = report;
                    }
                }
            }
            // Le critère du M5 : le bilan des apitests — [apitest] TOTALS:
            // tests=N failures=N skipped=N — comparé au plancher du scénario
            // et au seuil du jalon.
            if outcome.passed && sc.requires_rostests {
                let log = qemu::read_lossy(&outcome.serial_log);
                let parsed = log.lines().rev().find_map(rostests::parse_totals);
                let floor = sc.apitests_floor.unwrap_or(0);
                match parsed.map(|(tests, failures, _)| rostests::judge(tests, failures, floor)) {
                    Some(Ok(report)) => println!("xtask: {label}: {report}"),
                    Some(Err(report)) => {
                        outcome.passed = false;
                        outcome.reason = report;
                    }
                    None => {
                        outcome.passed = false;
                        outcome.reason = "apitests : le bilan [apitest] TOTALS n'est pas dans le journal".into();
                    }
                }
            }
            if outcome.passed {
                println!("xtask: PASS {label} in {:.1} s", outcome.elapsed.as_secs_f64());
            } else {
                println!("xtask: FAIL {label}: {}", outcome.reason);
                println!("--- serial log ({}) ---", outcome.serial_log.display());
                println!("{}", qemu::read_lossy(&outcome.serial_log));
                println!("--- end of serial log ---");
                failures.push(label);
            }
        }
        Ok(())
    };
    let mut broken = Vec::new();
    for sc in &scenarios {
        // An error around a run (a build, a disk image, QEMU that does not
        // start) fails its scenario; the next ones still boot.
        if let Err(why) = boot_scenario(sc) {
            println!("xtask: FAIL {}: {why}", sc.name);
            broken.push(sc.name.clone());
        }
    }
    failures.extend(broken);
    if !skipped.is_empty() {
        println!("xtask: {} scenario(s) skipped: {}", skipped.len(), skipped.join(", "));
    }
    if !failures.is_empty() {
        return Err(format!("{} failure(s), {runs} boot run(s): {}", failures.len(), failures.join(", ")));
    }
    println!("xtask: {runs} boot run(s) passed");
    if no_skip && !skipped.is_empty() {
        return Err(format!("--no-skip: {} scenario(s) skipped: {}", skipped.len(), skipped.join(", ")));
    }
    Ok(())
}

/// The path of `winlogon.exe` on the ramdisk, which `smss` starts.
const INITIAL_COMMAND: &str = "WINDOWS/SYSTEM32/WINLOGON.EXE";
/// Where an installer medium keeps the real Winlogon while SETUP1.EXE is
/// the initial command. The installer restores it on the target volume.
const INSTALLED_WINLOGON: &str = "WINDOWS/SYSTEM32/WINLOGON.ORG";

/// Among the ramdisk's `files` (`HOST:FAT_PATH`), the test program
/// `program` (built from `tests/native/`) takes the place of `winlogon.exe`.
fn put_initial_command(files: &mut Vec<String>, program: &str) -> Result<()> {
    // L'entrée `HOST:FAT_PATH` dont le chemin FAT se termine par le
    // programme : à la racine du disque pour les sondes natives
    // (`TASKL.EXE`), dans `WINDOWS/SYSTEM32` pour les applications du
    // payload (`TASKMGR.EXE`). Le dernier `:` sépare le chemin du hôte de
    // son chemin FAT, qui n'en contient pas.
    let host = files
        .iter()
        .find_map(|file| {
            let (host, fat) = file.rsplit_once(':')?;
            (fat == program || fat.ends_with(&format!("/{program}"))).then(|| host.to_string())
        })
        .ok_or_else(|| format!("initial-command: no test program {program} on the boot disk"))?
        .to_string();
    let initial_suffix = format!(":{INITIAL_COMMAND}");
    let real = files
        .iter_mut()
        .find(|file| file.ends_with(&initial_suffix))
        .ok_or_else(|| format!("initial-command: the userland has no {INITIAL_COMMAND}"))?;
    let real_host = real.strip_suffix(&initial_suffix).expect("the matching suffix").to_string();
    *real = format!("{real_host}:{INSTALLED_WINLOGON}");
    files.push(format!("{host}:{INITIAL_COMMAND}"));
    Ok(())
}

/// The SOFTWARE hive of the disk, among `files` (`HOST:FAT_PATH`, already
/// under the Mino layer), names the test program `program` as the shell
/// that userinit starts once the user is logged on (`session`), with
/// `/session` on its command line; it is written for the scenario `name`.
fn put_session_shell(ws: &Workspace, name: &str, files: &mut [String], program: &str) -> Result<()> {
    if !files.iter().any(|file| file.ends_with(&format!(":{program}"))) {
        return Err(format!("session: no test program {program} at the root of the boot disk"));
    }
    let suffix = ":WINDOWS/SYSTEM32/CONFIG/SOFTWARE";
    let entry =
        files.iter_mut().find(|file| file.ends_with(suffix)).ok_or("session: the boot disk has no SOFTWARE hive")?;
    let host = PathBuf::from(entry.strip_suffix(suffix).expect("the matching suffix"));
    let base = std::fs::read(&host).map_err(|e| format!("{}: {e}", host.display()))?;
    let layer = mkhive::parse(&session_layer(program))?;
    let layered = mkhive::layered(mkhive::Hive::Software, &base, &layer, "\\SystemRoot\\System32\\Config\\SOFTWARE")?;
    let out = ws.target.join("xtask").join("hives").join(format!("session-{name}"));
    std::fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    let path = out.join("SOFTWARE");
    std::fs::write(&path, layered).map_err(|e| format!("{}: {e}", path.display()))?;
    *entry = format!("{}{suffix}", path.display());
    Ok(())
}

/// The layer that makes `program`, at the root of `C:`, the user's shell.
fn session_layer(program: &str) -> String {
    format!(
        "[AddReg]\nHKLM,\"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\",\"Shell\",0x00000000,\"C:\\{program} /session\"\n"
    )
}

/// The programs of an image, among its `files`: the startup choice (or an
/// explicitly selected probe), `initial_command`, boots as winlogon.exe,
/// smss's initial command, with every native program; `system` keeps
/// ReactOS's winlogon.exe and only the system programs, MINOINIT.EXE among
/// them, which the layered SYSTEM hive has it start (ADR-023).
fn add_image_programs(files: &mut Vec<String>, native: Vec<String>, initial_command: &str) -> Result<()> {
    if initial_command == "system" {
        files.extend(native::system_programs(native));
        return Ok(());
    }
    files.extend(native);
    put_initial_command(files, initial_command)
}

/// The files of the fetched userland for the FAT ramdisk (`HOST:FAT_PATH`),
/// under `WINDOWS/SYSTEM32`: `NTDLL.DLL`, which the kernel installs as the
/// system DLL, the NLS tables each process maps, and the others of
/// `userland::boot_files`; `None` until `fetch-userland` ran.
fn userland_files(ws: &Workspace) -> Result<Option<Vec<String>>> {
    disk_files(userland::boot_files(ws), ws)
}

/// [`userland_files`], with the shell (`shell = explorer`).
fn shell_userland_files(ws: &Workspace) -> Result<Option<Vec<String>>> {
    let mut files = disk_files(userland::shell_boot_files(ws), ws)?;
    if let Some(files) = &mut files {
        files.push(userland::mino_style(ws)?);
    }
    Ok(files)
}

/// The system disk `C:` of applications of the M7 bench (a scenario `app =
/// ID`, or `image --apps`): the disk's files (`extra_files`, as on the
/// ramdisk), the rest of the ReactOS tree ([`userland::whole_tree`]), each
/// of `in_apps` (host file, name) in `APPS`, and `free_mib` of free room for
/// the installations. The ramdisk stays as it is: a scenario's has 128 MiB at
/// most.
fn apps_disk(
    ws: &Workspace,
    run_dir: &Path,
    image: &Path,
    extra_files: &[String],
    in_apps: &[(PathBuf, String)],
    free_mib: u32,
) -> Result<()> {
    let have: Vec<(PathBuf, String)> = extra_files
        .iter()
        .filter_map(|file| file.rsplit_once(':').map(|(host, fat)| (PathBuf::from(host), fat.to_string())))
        .collect();
    let tree = userland::whole_tree(ws, &have).ok_or("app: needs the ReactOS userland (cargo xtask fetch-userland)")?;
    let lines = apps_disk_lines(extra_files, &tree, in_apps);
    mkfat_disk(ws, &run_dir.join("app-disk.lst"), image, &lines, free_mib)
}

/// What the system writes on the system disk of a `requires = icd`
/// scenario (its hives, the logs of its programs), beside its files.
const ICD_DISK_FREE_MIB: u32 = 32;

/// The system disk `C:` of a scenario with the Mesa ICD (`requires = icd`):
/// the ramdisk's files (`extra_files`) and the ICD's (`icd_files`: the DLL
/// in `system32`, its licence notices), larger than the ramdisk can be.
fn icd_disk(
    ws: &Workspace,
    run_dir: &Path,
    image: &Path,
    extra_files: &[String],
    icd_files: &[(PathBuf, String)],
) -> Result<()> {
    let lines = icd_disk_lines(extra_files, icd_files);
    mkfat_disk(ws, &run_dir.join("icd-disk.lst"), image, &lines, ICD_DISK_FREE_MIB)
}

/// The `HOST:FAT_PATH` lines of [`icd_disk`] for `mkfat`.
fn icd_disk_lines(extra_files: &[String], icd_files: &[(PathBuf, String)]) -> Vec<String> {
    let mut lines = extra_files.to_vec();
    lines.extend(icd_files.iter().map(|(path, fat)| format!("{}:{fat}", path.display())));
    lines
}

/// What the game writes on the system disk of a `requires = game` scenario
/// (its configuration, `qconsole.log`), beside the system's own writes.
const GAME_DISK_FREE_MIB: u32 = 64;

/// The system disk `C:` of a scenario with a game on the ICD's disk: the
/// ICD's ([`icd_disk`]), the rest of the ReactOS tree
/// ([`userland::whole_tree`]: Quake's engine loads `d3dx9_NN`,
/// `d3dcompiler_NN` and `dsound` by name, out of any import closure), the
/// game's files (`game_files`) and `free_mib` of room: the reference game
/// of M8 in `QUAKE` (`requires = game`, [`game::disk_files`]), or Ghost
/// Recon's GOG installer in `GOG` and the room to install it (`requires =
/// ghost-recon-gog`, [`ghost_recon_gog::disk_files`]).
fn game_disk(
    ws: &Workspace,
    run_dir: &Path,
    image: &Path,
    extra_files: &[String],
    icd_files: &[(PathBuf, String)],
    game_files: &[(PathBuf, String)],
    free_mib: u32,
) -> Result<()> {
    let have: Vec<(PathBuf, String)> = extra_files
        .iter()
        .filter_map(|file| file.rsplit_once(':').map(|(host, fat)| (PathBuf::from(host), fat.to_string())))
        .chain(icd_files.iter().cloned())
        .collect();
    let tree =
        userland::whole_tree(ws, &have).ok_or("game: needs the ReactOS userland (cargo xtask fetch-userland)")?;
    let lines = game_disk_lines(extra_files, icd_files, &tree, game_files);
    mkfat_disk(ws, &run_dir.join("game-disk.lst"), image, &lines, free_mib)
}

/// The `HOST:FAT_PATH` lines of [`game_disk`] for `mkfat`.
fn game_disk_lines(
    extra_files: &[String],
    icd_files: &[(PathBuf, String)],
    tree: &[(PathBuf, String)],
    game_files: &[(PathBuf, String)],
) -> Vec<String> {
    let mut lines = icd_disk_lines(extra_files, icd_files);
    lines.extend(tree.iter().chain(game_files).map(|(path, fat)| format!("{}:{fat}", path.display())));
    lines
}

/// The system disk `C:` of a scenario with Ghost Recon's CD (`requires =
/// ghost-recon`): the ramdisk's files (`extra_files`), the rest of the
/// ReactOS tree ([`userland::whole_tree`], as an installed system has it),
/// the CD's files in `GRECON` (`cd_files`, from [`ghost_recon::disk_files`])
/// and room for the installation ([`ghost_recon::FREE_MIB`]).
fn ghost_recon_disk(
    ws: &Workspace,
    run_dir: &Path,
    image: &Path,
    extra_files: &[String],
    cd_files: &[(PathBuf, String)],
) -> Result<()> {
    let have: Vec<(PathBuf, String)> = extra_files
        .iter()
        .filter_map(|file| file.rsplit_once(':').map(|(host, fat)| (PathBuf::from(host), fat.to_string())))
        .collect();
    let tree = userland::whole_tree(ws, &have)
        .ok_or("ghost-recon: needs the ReactOS userland (cargo xtask fetch-userland)")?;
    let lines = ghost_recon_disk_lines(extra_files, &tree, cd_files);
    mkfat_disk(ws, &run_dir.join("ghost-recon-disk.lst"), image, &lines, ghost_recon::FREE_MIB)
}

/// The `HOST:FAT_PATH` lines of [`ghost_recon_disk`] for `mkfat`.
fn ghost_recon_disk_lines(
    extra_files: &[String],
    tree: &[(PathBuf, String)],
    cd_files: &[(PathBuf, String)],
) -> Vec<String> {
    let mut lines = extra_files.to_vec();
    lines.extend(tree.iter().chain(cd_files).map(|(path, fat)| format!("{}:{fat}", path.display())));
    lines
}

/// Writes the FAT32 `image` of `lines` (`HOST:FAT_PATH`) with `free_mib` of
/// free room, through the file `list`: a whole tree does not fit a command
/// line. Its SYSTEM hive starts the services whose files it has.
fn mkfat_disk(ws: &Workspace, list: &Path, image: &Path, lines: &[String], free_mib: u32) -> Result<()> {
    let lines = userland::start_present_services(lines, &list.with_extension("system"))?;
    std::fs::write(list, lines.join("\n")).map_err(|e| format!("{}: {e}", list.display()))?;
    let image = image.to_str().ok_or_else(|| format!("non UTF-8 path: {}", image.display()))?;
    let (free, list) = (free_mib.to_string(), format!("@{}", list.display()));
    println!("xtask: C: has {} files and {free_mib} MiB free", lines.len());
    cargo(ws, &["run", "--quiet", "-p", "mkfat", "--", image, "--free-mib", &free, &list])
}

/// The `HOST:FAT_PATH` lines of [`apps_disk`] for `mkfat`.
fn apps_disk_lines(extra_files: &[String], tree: &[(PathBuf, String)], in_apps: &[(PathBuf, String)]) -> Vec<String> {
    let mut lines = extra_files.to_vec();
    lines.extend(tree.iter().map(|(path, fat)| format!("{}:{fat}", path.display())));
    lines.extend(in_apps.iter().map(|(path, name)| format!("{}:{}/{name}", path.display(), apps::APPS_DIR)));
    lines
}

/// The paths of `files` for the ramdisk, the hives under the Mino layer and
/// the ReactOS binaries with their fixes (ADR-032).
fn disk_files(files: Option<Vec<(PathBuf, String)>>, ws: &Workspace) -> Result<Option<Vec<String>>> {
    let Some(mut files) = files else { return Ok(None) };
    userland::layer_hives(ws, &mut files)?;
    reactos_fixes::apply(ws, &mut files)?;
    Ok(Some(files.into_iter().map(|(path, name)| format!("{}:{name}", path.display())).collect()))
}

// ── Building ──────────────────────────────────────────────────────────────────

/// The two images a boot needs.
pub struct Artifacts {
    pub loader: PathBuf,
    pub kernel: PathBuf,
}

/// Builds `mino-loader` and `ntoskrnl` (with `features`, comma-separated).
fn build(ws: &Workspace, features: Option<&str>) -> Result<Artifacts> {
    cargo(ws, &["build", "-p", "mino-loader", "--target", LOADER_TARGET, "--profile", PROFILE])?;
    let mut kernel = vec!["build", "-p", "ntoskrnl", "--target", KERNEL_TARGET, "--profile", PROFILE];
    if let Some(f) = features.filter(|f| !f.is_empty()) {
        kernel.extend(["--features", f]);
    }
    cargo(ws, &kernel)?;
    Ok(Artifacts {
        loader: ws.target.join(LOADER_TARGET).join(PROFILE).join("mino-loader.efi"),
        kernel: ws.target.join(KERNEL_TARGET).join(PROFILE).join("ntoskrnl"),
    })
}

/// Runs cargo in the workspace root and fails if it fails.
pub fn cargo(ws: &Workspace, args: &[&str]) -> Result<()> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let status =
        Command::new(&cargo).args(args).current_dir(&ws.root).status().map_err(|e| format!("cannot run cargo: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("`cargo {}` failed ({status})", args.join(" ")))
    }
}

/// Repository root and Cargo target directory.
pub struct Workspace {
    pub root: PathBuf,
    pub target: PathBuf,
}

impl Workspace {
    fn locate() -> Self {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask lives one level below the workspace root")
            .to_path_buf();
        let target = std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from).unwrap_or_else(|| root.join("target"));
        Self { root, target }
    }
}

// ── Arguments ─────────────────────────────────────────────────────────────────

/// Remaining command-line arguments, consumed option by option.
pub struct Args(Vec<String>);

impl Args {
    fn command(&mut self) -> Option<String> {
        (!self.0.is_empty()).then(|| self.0.remove(0))
    }

    /// Removes `name` if present.
    pub fn flag(&mut self, name: &str) -> bool {
        let found = self.0.iter().any(|a| a == name);
        self.0.retain(|a| a != name);
        found
    }

    /// Removes `name VALUE` (or `name=VALUE`); the last occurrence wins.
    pub fn value(&mut self, name: &str) -> Result<Option<String>> {
        Ok(self.values(name)?.pop())
    }

    /// Removes every `name VALUE` (or `name=VALUE`), in order.
    pub fn values(&mut self, name: &str) -> Result<Vec<String>> {
        let mut found = Vec::new();
        let mut i = 0;
        while i < self.0.len() {
            if self.0[i] == name {
                if i + 1 >= self.0.len() {
                    return Err(format!("{name} needs a value"));
                }
                found.push(self.0.remove(i + 1));
                self.0.remove(i);
            } else if let Some(v) = self.0[i].strip_prefix(name).and_then(|r| r.strip_prefix('=')) {
                found.push(v.to_string());
                self.0.remove(i);
            } else {
                i += 1;
            }
        }
        Ok(found)
    }

    /// Fails on any argument no option consumed.
    fn finish(self) -> Result<()> {
        match self.0.first() {
            None => Ok(()),
            Some(a) => Err(format!("unexpected argument `{a}` (see `cargo xtask help`)")),
        }
    }
}

fn parse_number(s: &str, option: &str) -> Result<u32> {
    s.parse().map_err(|_| format!("{option}: `{s}` is not a number"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_program_is_the_shell_of_the_layered_software_hive() {
        let layer = mkhive::parse(&session_layer("APPBENCH.EXE")).unwrap();
        let mut hives = std::collections::BTreeMap::from([(mkhive::Hive::Software, mkhive::KeyNode::new("SOFTWARE"))]);
        mkhive::apply(&layer, &mut hives).unwrap();
        let shell =
            mkhive::value(&hives[&mkhive::Hive::Software], "Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "Shell")
                .unwrap();
        let text: Vec<u8> = "C:\\APPBENCH.EXE /session\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(shell.data, text);
    }

    #[test]
    fn a_test_program_takes_the_place_of_winlogon() {
        let mut files = vec![
            "/u/winlogon.exe:WINDOWS/SYSTEM32/WINLOGON.EXE".to_string(),
            "/n/GUI1.EXE:GUI1.EXE".to_string(),
            "/u/user32.dll:WINDOWS/SYSTEM32/USER32.DLL".to_string(),
        ];
        put_initial_command(&mut files, "GUI1.EXE").unwrap();
        assert_eq!(
            files,
            [
                "/u/winlogon.exe:WINDOWS/SYSTEM32/WINLOGON.ORG",
                "/n/GUI1.EXE:GUI1.EXE",
                "/u/user32.dll:WINDOWS/SYSTEM32/USER32.DLL",
                "/n/GUI1.EXE:WINDOWS/SYSTEM32/WINLOGON.EXE"
            ]
        );
        assert!(put_initial_command(&mut files, "NONE.EXE").is_err());
    }

    /// `C:` of a `requires = icd` scenario: what the ramdisk has (the
    /// system boots from `C:`), then the ICD and its licence notices.
    #[test]
    fn the_icd_disk_has_the_ramdisk_files_and_the_icd() {
        let files = ["/u/ntdll.dll:WINDOWS/SYSTEM32/NTDLL.DLL".to_string(), "/n/D3D1.EXE:D3D1.EXE".to_string()];
        let icd = [
            (PathBuf::from("/m/mesaicd.dll"), "WINDOWS/SYSTEM32/MESAICD.DLL".to_string()),
            (PathBuf::from("/m/MESA.TXT"), "WINDOWS/LICENCES/MESA.TXT".to_string()),
        ];
        let lines = icd_disk_lines(&files, &icd);
        let expected = [
            "/u/ntdll.dll:WINDOWS/SYSTEM32/NTDLL.DLL".to_string(),
            "/n/D3D1.EXE:D3D1.EXE".to_string(),
            format!("{}:WINDOWS/SYSTEM32/MESAICD.DLL", PathBuf::from("/m/mesaicd.dll").display()),
            format!("{}:WINDOWS/LICENCES/MESA.TXT", PathBuf::from("/m/MESA.TXT").display()),
        ];
        assert_eq!(lines, expected);
    }

    /// `C:` of a `requires = game` scenario: the ICD's disk, the rest of the
    /// ReactOS tree (the DLLs the engine loads by name), then the game.
    #[test]
    fn the_game_disk_has_the_icd_the_tree_and_the_game() {
        let files = ["/u/ntdll.dll:WINDOWS/SYSTEM32/NTDLL.DLL".to_string()];
        let icd = [(PathBuf::from("/m/mesaicd.dll"), "WINDOWS/SYSTEM32/MESAICD.DLL".to_string())];
        let tree = [(PathBuf::from("/u/d3dcompiler_43.dll"), "WINDOWS/system32/d3dcompiler_43.dll".to_string())];
        let quake = [(PathBuf::from("/g/quake/id1/pak0.pak"), "QUAKE/id1/pak0.pak".to_string())];
        let lines = game_disk_lines(&files, &icd, &tree, &quake);
        let expected = [
            "/u/ntdll.dll:WINDOWS/SYSTEM32/NTDLL.DLL".to_string(),
            format!("{}:WINDOWS/SYSTEM32/MESAICD.DLL", PathBuf::from("/m/mesaicd.dll").display()),
            format!("{}:WINDOWS/system32/d3dcompiler_43.dll", PathBuf::from("/u/d3dcompiler_43.dll").display()),
            format!("{}:QUAKE/id1/pak0.pak", PathBuf::from("/g/quake/id1/pak0.pak").display()),
        ];
        assert_eq!(lines, expected);
    }

    /// `C:` of a `requires = ghost-recon` scenario: the ramdisk's files, the
    /// rest of the ReactOS tree, then the CD in `GRECON`.
    #[test]
    fn the_ghost_recon_disk_has_the_tree_and_the_cd() {
        let files = ["/u/ntdll.dll:WINDOWS/SYSTEM32/NTDLL.DLL".to_string()];
        let tree = [(PathBuf::from("/u/ole32.dll"), "WINDOWS/system32/ole32.dll".to_string())];
        let cd = [(PathBuf::from("/g/cd/Setup.exe"), "GRECON/Setup.exe".to_string())];
        let expected = [
            "/u/ntdll.dll:WINDOWS/SYSTEM32/NTDLL.DLL".to_string(),
            format!("{}:WINDOWS/system32/ole32.dll", PathBuf::from("/u/ole32.dll").display()),
            format!("{}:GRECON/Setup.exe", PathBuf::from("/g/cd/Setup.exe").display()),
        ];
        assert_eq!(ghost_recon_disk_lines(&files, &tree, &cd), expected);
    }

    #[test]
    fn an_image_with_the_bench_keeps_the_real_winlogon() {
        assert_eq!(image_initial_command(None, false).unwrap(), "BOOT1.EXE");
        assert_eq!(image_initial_command(Some("GUI1.EXE".into()), false).unwrap(), "GUI1.EXE");
        assert_eq!(image_initial_command(None, true).unwrap(), "system");
        assert_eq!(image_initial_command(Some("system".into()), true).unwrap(), "system");
        assert!(image_initial_command(Some("BOOT1.EXE".into()), true).is_err());
    }

    /// `image --app keepass --app 7zip` with only KeePass fetched: its
    /// installer is in `C:\APPS` of the image, byte for byte, read back from
    /// the GPT disk; 7-Zip is skipped.
    #[test]
    fn an_image_with_the_bench_has_each_fetched_installer_in_apps() {
        use std::fs;
        let root = std::env::temp_dir().join(format!("mino-image-apps-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let ws = Workspace { root: root.clone(), target: root.join("target") };
        let keepass = apps::find("keepass").unwrap();
        let folder = apps::dir(&ws).join(keepass.id);
        fs::create_dir_all(&folder).unwrap();
        let installer = folder.join(keepass.file);
        let mut bytes: Vec<u8> = (0..keepass.size).map(|i| (i % 251) as u8).collect();
        bytes[..2].copy_from_slice(b"MZ");
        fs::write(&installer, &bytes).unwrap();
        apps::mark_checked(keepass, &installer).unwrap();

        let selected = apps::select(&["keepass".into(), "7zip".into()]).unwrap();
        let fetched = apps::fetched(&ws, &selected, "image");
        assert_eq!(fetched.iter().map(|(app, _)| app.id).collect::<Vec<_>>(), ["keepass"], "7-Zip is not fetched");

        // The disk's files, then mkfat's work: each `HOST:FAT_PATH` line.
        let ntdll = root.join("ntdll.dll");
        fs::write(&ntdll, b"MZ ntdll").unwrap();
        let files = [format!("{}:WINDOWS/SYSTEM32/NTDLL.DLL", ntdll.display())];
        let lines = apps_disk_lines(&files, &[], &image_apps(&fetched));
        let volume: Vec<_> = lines
            .iter()
            .map(|line| {
                let (host, fat) = line.rsplit_once(':').unwrap();
                (fatfs::path(fat).unwrap(), fs::read(host).unwrap())
            })
            .collect();
        let system = root.join("system.img");
        fs::write(&system, fatfs::build_with_free(&volume, 0).unwrap()).unwrap();

        let esp = root.join("esp");
        fs::create_dir_all(esp.join("EFI").join("BOOT")).unwrap();
        fs::write(esp.join("EFI").join("BOOT").join("BOOTX64.EFI"), b"MZ loader").unwrap();
        fs::write(esp.join("kernel.elf"), b"\x7fELF").unwrap();
        fs::write(esp.join("fat.img"), fatfs::build(&[]).unwrap()).unwrap();
        let output = root.join("mino.img");
        let plan = install::create(&esp, &system, &output).unwrap();

        let disk = partition::Disk(fs::File::open(&output).unwrap());
        let (layout, _) = gpt::read(&disk, plan.total_sectors).unwrap();
        let part = layout.partitions().iter().find(|p| p.kind == gpt::BASIC_DATA).unwrap();
        let mut file = &disk.0;
        let volume = fat32::Fat32::read(&mut file, part.first_lba, part.last_lba - part.first_lba + 1).unwrap();
        let stats = volume.walk().unwrap();
        let name = format!("APPS/{}", keepass.file.to_ascii_uppercase());
        assert_eq!(stats.contents.get(&name), Some(&(keepass.size as u32, fat32::fnv1a(&bytes))), "{name}");
        assert!(stats.contents.contains_key("WINDOWS/SYSTEM32/NTDLL.DLL"));
        assert_eq!(stats.paths.iter().filter(|path| path.starts_with("APPS/")).count(), 1, "only KeePass");
        drop(disk);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_image_takes_minoinit_with_or_without_its_winlogon() {
        let userland = || vec!["/u/winlogon.exe:WINDOWS/SYSTEM32/WINLOGON.EXE".to_string()];
        let native =
            || vec!["/n/BOOT1.EXE:BOOT1.EXE".to_string(), "/n/MINOINIT.EXE:WINDOWS/SYSTEM32/MINOINIT.EXE".to_string()];
        let mut files = userland();
        add_image_programs(&mut files, native(), "system").unwrap();
        assert_eq!(
            files,
            ["/u/winlogon.exe:WINDOWS/SYSTEM32/WINLOGON.EXE", "/n/MINOINIT.EXE:WINDOWS/SYSTEM32/MINOINIT.EXE"]
        );
        let mut files = userland();
        add_image_programs(&mut files, native(), "BOOT1.EXE").unwrap();
        assert_eq!(
            files,
            [
                "/u/winlogon.exe:WINDOWS/SYSTEM32/WINLOGON.ORG",
                "/n/BOOT1.EXE:BOOT1.EXE",
                "/n/MINOINIT.EXE:WINDOWS/SYSTEM32/MINOINIT.EXE",
                "/n/BOOT1.EXE:WINDOWS/SYSTEM32/WINLOGON.EXE"
            ]
        );
    }
}
