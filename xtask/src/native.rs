//! The test programs of `tests/native/`, C programs linked to the pinned
//! ReactOS's DLLs through import libraries made from the `.def` files there.
//! They go to the boot disk of the scenarios that `require = native`:
//! - those of the NATIVE subsystem (spike S1, M3), linked to ntdll only,
//!   which the kernel runs (`ntoskrnl::userland::run_boot_programs`);
//! - those of the WINDOWS subsystem (M6), linked to ntdll, kernel32 and
//!   user32, which a scenario puts in the place of `winlogon.exe`
//!   (`initial-command`), for `smss` to start;
//! - those of the CONSOLE subsystem (M5), linked like them, which a program
//!   of the WINDOWS subsystem starts (CreateProcessW).
//!
//! Two toolchains build them:
//! - MinGW (`i686-w64-mingw32-gcc`, its `dlltool`), the roadmap's;
//! - clang for `i686-pc-windows-msvc` with `lld-link` and `llvm-dlltool`, for
//!   the programs that use `__try`/`__except`/`__finally`, which GCC does not
//!   compile on i386; they link with `seh3.c`, the frame handler that clang's
//!   code calls, which ntdll does not export.
//!
//! Without one of the tools, nothing is built and those scenarios are
//! skipped; the CI installs them (`gcc-mingw-w64-i686`, `clang`, `lld`,
//! `llvm`).

use std::path::Path;
use std::process::Command;

use crate::{event_messages, Result, Workspace};

/// The tools both toolchains need.
const TOOLS: &[&str] = &["i686-w64-mingw32-gcc", "i686-w64-mingw32-dlltool", "clang", "lld-link", "llvm-dlltool"];

#[derive(Clone, Copy)]
enum Toolchain {
    /// MinGW, NATIVE subsystem.
    MinGw,
    /// MinGW, WINDOWS subsystem.
    MinGwWin32,
    /// MinGW, CONSOLE subsystem.
    MinGwConsole,
    /// MinGW, a DLL of the WINDOWS subsystem, without an entry point.
    MinGwDll,
    ClangMsvc,
}

/// Each program: its sources in `tests/native/`, its name on the boot disk
/// (which the kernel or a scenario looks for), and its toolchain.
const PROGRAMS: &[(&[&str], &str, Toolchain)] = &[
    (&["ntfs1.c"], "NTFS1.EXE", Toolchain::MinGw),
    (&["s1hello.c"], "S1HELLO.EXE", Toolchain::MinGw),
    (&["s1seh.c", "seh3.c"], "S1SEH.EXE", Toolchain::ClangMsvc),
    (&["s1flt.c", "seh3.c"], "S1FLT.EXE", Toolchain::ClangMsvc),
    (&["gui1.c"], "GUI1.EXE", Toolchain::MinGwWin32),
    (&["text1.c"], "TEXT1.EXE", Toolchain::MinGwWin32),
    (&["dir1.c"], "DIR1.EXE", Toolchain::MinGwWin32),
    (&["bitmap1.c"], "BITMAP1.EXE", Toolchain::MinGwWin32),
    (&["keys1.c"], "KEYS1.EXE", Toolchain::MinGwWin32),
    (&["editkey1.c"], "EDITKEY1.EXE", Toolchain::MinGwWin32),
    (&["usb1.c"], "USB1.EXE", Toolchain::MinGwWin32),
    (&["cd1.c"], "CD1.EXE", Toolchain::MinGwWin32),
    (&["typeahd1.c"], "TYPEAHD1.EXE", Toolchain::MinGwWin32),
    (&["boot1.c", "theme.c"], "BOOT1.EXE", Toolchain::MinGwWin32),
    (&["mouse1.c"], "MOUSE1.EXE", Toolchain::MinGwWin32),
    (&["cursor1.c"], "CURSOR1.EXE", Toolchain::MinGwWin32),
    (&["icon1.c"], "ICON1.EXE", Toolchain::MinGwWin32),
    (&["scroll1.c"], "SCROLL1.EXE", Toolchain::MinGwWin32),
    (&["scrollx1.c"], "SCROLLX1.EXE", Toolchain::MinGwWin32),
    (&["layered1.c"], "LAYERED1.EXE", Toolchain::MinGwWin32),
    (&["winrgn1.c"], "WINRGN1.EXE", Toolchain::MinGwWin32),
    (&["theme1.c"], "THEME1.EXE", Toolchain::MinGwWin32),
    (&["trackms1.c"], "TRACKMS1.EXE", Toolchain::MinGwWin32),
    (&["minmax1.c"], "MINMAX1.EXE", Toolchain::MinGwWin32),
    (&["sysmenu1.c"], "SYSMENU1.EXE", Toolchain::MinGwWin32),
    (&["kbdmove1.c"], "KBDMOVE1.EXE", Toolchain::MinGwWin32),
    (&["nextmenu1.c"], "NEXTMENU1.EXE", Toolchain::MinGwWin32),
    (&["odmenu1.c"], "ODMENU1.EXE", Toolchain::MinGwWin32),
    (&["closebtn1.c"], "CLOSEBTN1.EXE", Toolchain::MinGwWin32),
    (&["enable1.c"], "ENABLE1.EXE", Toolchain::MinGwWin32),
    (&["asyncact1.c"], "ASYNCACT1.EXE", Toolchain::MinGwWin32),
    (&["fgmin1.c"], "FGMIN1.EXE", Toolchain::MinGwWin32),
    (&["debugport1.c"], "DBGPORT1.EXE", Toolchain::MinGwWin32),
    (&["lock1.c"], "LOCK1.EXE", Toolchain::MinGwWin32),
    (&["setpar1.c"], "SETPAR1.EXE", Toolchain::MinGwWin32),
    (&["olepic1.c"], "OLEPIC1.EXE", Toolchain::MinGwWin32),
    (&["msidlg1.c"], "MSIDLG1.EXE", Toolchain::MinGwWin32),
    (&["nullinst1.c"], "NULLINST1.EXE", Toolchain::MinGwWin32),
    (&["savedc1.c"], "SAVEDC1.EXE", Toolchain::MinGwWin32),
    (&["msiver1.c"], "MSIVER1.EXE", Toolchain::MinGwWin32),
    (&["caret1.c"], "CARET1.EXE", Toolchain::MinGwWin32),
    (&["hook1.c"], "HOOK1.EXE", Toolchain::MinGwWin32),
    (&["section1.c"], "SECTION1.EXE", Toolchain::MinGwWin32),
    (&["menu1.c"], "MENU1.EXE", Toolchain::MinGwWin32),
    (&["listview1.c"], "LISTVIEW1.EXE", Toolchain::MinGwWin32),
    (&["rebar1.c"], "REBAR1.EXE", Toolchain::MinGwWin32),
    (&["caption1.c"], "CAPTION1.EXE", Toolchain::MinGwWin32),
    (&["timer1.c"], "TIMER1.EXE", Toolchain::MinGwWin32),
    (&["dialog1.c"], "DIALOG1.EXE", Toolchain::MinGwWin32),
    (&["sizecre1.c"], "SIZECRE1.EXE", Toolchain::MinGwWin32),
    (&["radio1.c"], "RADIO1.EXE", Toolchain::MinGwWin32),
    (&["send1.c"], "SEND1.EXE", Toolchain::MinGwWin32),
    (&["msgwait1.c"], "MSGWAIT1.EXE", Toolchain::MinGwWin32),
    (&["zorder1.c"], "ZORDER1.EXE", Toolchain::MinGwWin32),
    (&["paintdsk1.c"], "PAINTDSK1.EXE", Toolchain::MinGwWin32),
    (&["dcreset1.c"], "DCRESET1.EXE", Toolchain::MinGwWin32),
    (&["defer1.c"], "DEFER1.EXE", Toolchain::MinGwWin32),
    (&["sbctl1.c"], "SBCTL1.EXE", Toolchain::MinGwWin32),
    (&["hotkey1.c"], "HOTKEY1.EXE", Toolchain::MinGwWin32),
    (&["display1.c"], "DISPLAY1.EXE", Toolchain::MinGwWin32),
    (&["fullscr1.c"], "FULLSCR1.EXE", Toolchain::MinGwWin32),
    (&["display2.c"], "DISPLAY2.EXE", Toolchain::MinGwWin32),
    (&["destroy1.c"], "DESTROY1.EXE", Toolchain::MinGwWin32),
    (&["activate1.c"], "ACTIVATE1.EXE", Toolchain::MinGwWin32),
    (&["mouse2.c"], "MOUSE2.EXE", Toolchain::MinGwWin32),
    (&["setup1.c", "theme.c"], "SETUP1.EXE", Toolchain::MinGwWin32),
    (&["desktop1.c", "theme.c"], "DESKTOP1.EXE", Toolchain::MinGwWin32),
    (&["taskl.c"], "TASKL.EXE", Toolchain::MinGwWin32),
    (&["wait1.c"], "WAIT1.EXE", Toolchain::MinGwWin32),
    (&["console1.c"], "CONSOLE1.EXE", Toolchain::MinGwWin32),
    (&["threads1.c"], "THREADS1.EXE", Toolchain::MinGwConsole),
    (&["conshow1.c"], "CONSHOW1.EXE", Toolchain::MinGwConsole),
    (&["read1.c"], "READ1.EXE", Toolchain::MinGwConsole),
    (&["concmd1.c"], "CONCMD1.EXE", Toolchain::MinGwWin32),
    (&["notepad1.c"], "NOTEPAD1.EXE", Toolchain::MinGwWin32),
    (&["notepad2.c"], "NOTEPAD2.EXE", Toolchain::MinGwWin32),
    (&["appbench.c"], "APPBENCH.EXE", Toolchain::MinGwWin32),
    (&["d3d1.c"], "D3D1.EXE", Toolchain::MinGwWin32),
    (&["d3d2.c"], "D3D2.EXE", Toolchain::MinGwWin32),
    (&["d3d3.c"], "D3D3.EXE", Toolchain::MinGwWin32),
    (&["quake1.c"], "QUAKE1.EXE", Toolchain::MinGwWin32),
    (&["grbench.c"], "GRBENCH.EXE", Toolchain::MinGwWin32),
    (&["grgog.c"], "GRGOG.EXE", Toolchain::MinGwWin32),
    (&["auth1.c"], "AUTH1.EXE", Toolchain::MinGwWin32),
    (&["calc1.c"], "CALC1.EXE", Toolchain::MinGwWin32),
    (&["mine1.c"], "MINE1.EXE", Toolchain::MinGwWin32),
    (&["notepad3.c"], "NOTEPAD3.EXE", Toolchain::MinGwWin32),
    (&["pipe1.c"], "PIPE1.EXE", Toolchain::MinGwWin32),
    (&["sock1.c"], "SOCK1.EXE", Toolchain::MinGwWin32),
    (&["udp1.c"], "UDP1.EXE", Toolchain::MinGwWin32),
    (&["select1.c"], "SELECT1.EXE", Toolchain::MinGwWin32),
    (&["tcp1.c"], "TCP1.EXE", Toolchain::MinGwWin32),
    (&["async1.c"], "ASYNC1.EXE", Toolchain::MinGwWin32),
    (&["connex1.c"], "CONNEX1.EXE", Toolchain::MinGwWin32),
    (&["ipcfg1.c"], "IPCFG1.EXE", Toolchain::MinGwWin32),
    (&["dhcp1.c"], "DHCP1.EXE", Toolchain::MinGwWin32),
    (&["phone1.c"], "PHONE1.EXE", Toolchain::MinGwWin32),
    (&["netcon1.c"], "NETCON1.EXE", Toolchain::MinGwWin32),
    (&["hwlist1.c"], "HWLIST1.EXE", Toolchain::MinGwWin32),
    (&["netcfg1.c"], "NETCFG1.EXE", Toolchain::MinGwWin32),
    (&["dns1.c"], "DNS1.EXE", Toolchain::MinGwWin32),
    (&["http1.c"], "HTTP1.EXE", Toolchain::MinGwWin32),
    (&["clip1.c"], "CLIP1.EXE", Toolchain::MinGwWin32),
    (&["npclip1.c"], "NPCLIP1.EXE", Toolchain::MinGwWin32),
    (&["ansictl1.c"], "ANSICTL1.EXE", Toolchain::MinGwWin32),
    (&["enummon1.c"], "ENUMMON1.EXE", Toolchain::MinGwWin32),
    (&["prio1.c"], "PRIO1.EXE", Toolchain::MinGwWin32),
    (&["uilang1.c"], "UILANG1.EXE", Toolchain::MinGwWin32),
    (&["cbt1.c"], "CBT1.EXE", Toolchain::MinGwWin32),
    (&["cbtwnd1.c"], "CBTWND1.EXE", Toolchain::MinGwWin32),
    (&["findwnd1.c"], "FINDWND1.EXE", Toolchain::MinGwWin32),
    (&["setcur1.c"], "SETCUR1.EXE", Toolchain::MinGwWin32),
    (&["harderr1.c"], "HARDERR1.EXE", Toolchain::MinGwWin32),
    (&["copydat1.c"], "COPYDAT1.EXE", Toolchain::MinGwWin32),
    (&["bmp24.c"], "BMP24.EXE", Toolchain::MinGwWin32),
    (&["bigbmp1.c"], "BIGBMP1.EXE", Toolchain::MinGwWin32),
    (&["bigpoly1.c"], "BIGPOLY1.EXE", Toolchain::MinGwWin32),
    (&["poly1.c"], "POLY1.EXE", Toolchain::MinGwWin32),
    (&["shellhk1.c"], "SHELLHK1.EXE", Toolchain::MinGwWin32),
    (&["startmn1.c"], "STARTMN1.EXE", Toolchain::MinGwWin32),
    (&["showdsk1.c"], "SHOWDSK1.EXE", Toolchain::MinGwWin32),
    (&["trayico1.c"], "TRAYICO1.EXE", Toolchain::MinGwWin32),
    (&["workarea1.c"], "WORKAREA1.EXE", Toolchain::MinGwWin32),
    (&["wallppr1.c"], "WALLPPR1.EXE", Toolchain::MinGwWin32),
    (&["syscolr1.c"], "SYSCOLR1.EXE", Toolchain::MinGwWin32),
    (&["scrsave1.c"], "SCRSAVE1.EXE", Toolchain::MinGwWin32),
    (&["manythr1.c"], "MANYTHR1.EXE", Toolchain::MinGwWin32),
    (&["bmp16.c"], "BMP16.EXE", Toolchain::MinGwWin32),
    (&["priv1.c"], "PRIV1.EXE", Toolchain::MinGwWin32),
    (&["shutdn1.c"], "SHUTDN1.EXE", Toolchain::MinGwWin32),
    (&["shutdn2.c"], "SHUTDN2.EXE", Toolchain::MinGwWin32),
    (&["work1.c"], "WORK1.EXE", Toolchain::MinGwWin32),
    (&["thrstk1.c"], "THRSTK1.EXE", Toolchain::MinGwWin32),
    (&["killthr1.c"], "KILLTHR1.EXE", Toolchain::MinGwWin32),
    (&["suspend1.c"], "SUSPEND1.EXE", Toolchain::MinGwWin32),
    (&["finfo1.c"], "FINFO1.EXE", Toolchain::MinGwWin32),
    (&["timeres1.c"], "TIMERES1.EXE", Toolchain::MinGwWin32),
    (&["abstime1.c"], "ABSTIME1.EXE", Toolchain::MinGwWin32),
    (&["waittmr1.c"], "WAITTMR1.EXE", Toolchain::MinGwWin32),
    (&["progdir1.c"], "PROGDIR1.EXE", Toolchain::MinGwWin32),
    (&["batch1.c"], "BATCH1.EXE", Toolchain::MinGwWin32),
    (&["memstat1.c"], "MEMSTAT1.EXE", Toolchain::MinGwWin32),
    (&["nul1.c"], "NUL1.EXE", Toolchain::MinGwWin32),
    (&["seqfile1.c"], "SEQFILE1.EXE", Toolchain::MinGwWin32),
    (&["bigfile1.c"], "BIGFILE1.EXE", Toolchain::MinGwWin32),
    (&["smpthr1.c"], "SMPTHR1.EXE", Toolchain::MinGwWin32),
    (&["ncpu1.c"], "NCPU1.EXE", Toolchain::MinGwWin32),
    (&["smpclk1.c"], "SMPCLK1.EXE", Toolchain::MinGwWin32),
    (&["oleclip1.c"], "OLECLIP1.EXE", Toolchain::MinGwWin32),
    (&["llhook1.c"], "LLHOOK1.EXE", Toolchain::MinGwWin32),
    (&["dinput1.c"], "DINPUT1.EXE", Toolchain::MinGwWin32),
    (&["cwphook1.c"], "CWPHOOK1.EXE", Toolchain::MinGwWin32),
    (&["guismp1.c"], "GUISMP1.EXE", Toolchain::MinGwWin32),
    (&["pnp1.c"], "PNP1.EXE", Toolchain::MinGwWin32),
    (&["boxwtch1.c"], "BOXWTCH1.EXE", Toolchain::MinGwWin32),
    (&["topdown1.c"], "TOPDOWN1.EXE", Toolchain::MinGwWin32),
    (&["sound1.c"], "SOUND1.EXE", Toolchain::MinGwWin32),
    (&["wave1.c"], "WAVE1.EXE", Toolchain::MinGwWin32),
    (&["dsound1.c"], "DSOUND1.EXE", Toolchain::MinGwWin32),
    (&["sndbusy1.c"], "SNDBUSY1.EXE", Toolchain::MinGwWin32),
    (&["mix1.c"], "MIX1.EXE", Toolchain::MinGwWin32),
    (&["wavein1.c"], "WAVEIN1.EXE", Toolchain::MinGwWin32),
    (&["comsrv1.c"], "COMSRV1.EXE", Toolchain::MinGwWin32),
    (&["dxdiag1.c"], "DXDIAG1.EXE", Toolchain::MinGwWin32),
    (&["rename1.c"], "RENAME1.EXE", Toolchain::MinGwWin32),
    (&["rgndata1.c"], "RGNDATA1.EXE", Toolchain::MinGwWin32),
    (&["noname1.c"], "NONAME1.EXE", Toolchain::MinGwWin32),
    (&["svga1.c"], "SVGA1.EXE", Toolchain::MinGwWin32),
    (&["gl1.c"], "GL1.EXE", Toolchain::MinGwWin32),
    (&["minoinit.c"], "MINOINIT.EXE", Toolchain::MinGwWin32),
    (&["minotheme.c"], "MINOTHEM.DLL", Toolchain::MinGwDll),
    (&["minowifi.c"], "MINOWIFI.EXE", Toolchain::MinGwWin32),
    (&["events1.c"], "EVENTS1.EXE", Toolchain::MinGwWin32),
];

/// The programs of the system, not of a test: on the boot disk in
/// `WINDOWS/SYSTEM32`, where the hives name them. MINOINIT.EXE ends the
/// installation at the first boot (`SYSTEM\Setup\CmdLine`, ADR-023);
/// winlogon.exe loads MINOTHEM.DLL at each boot, which turns the visual styles
/// on (`Winlogon\Notify`, ADR-037). MINOWIFI.EXE, « Wireless networks », is the
/// user's to start (M9). MINOEVT.DLL has the texts of the kernel's events.
const SYSTEM_PROGRAMS: &[&str] = &["MINOINIT.EXE", "MINOTHEM.DLL", "MINOWIFI.EXE", event_messages::NAME];

/// The DLLs of the import libraries (`tests/native/NAME.def`): ntdll for
/// every program, kernel32, user32 and gdi32 for the Win32 ones; d3d9 for
/// the Direct3D probe (M8), whose import closure brings wined3d and Mesa;
/// dinput8 for the DirectInput test (M8); winmm for the clock's resolution
/// (M8); dsound for the DirectSound test (M8); opengl32 for the OpenGL
/// triangle (M8); ws2_32 for the Winsock tests, iphlpapi for the settings of
/// the network (M9); comctl32 for the list of the wireless networks (M9).
const LIBRARIES: &[&str] = &[
    "ntdll", "kernel32", "user32", "gdi32", "ole32", "oleaut32", "d3d9", "dinput8", "winmm", "dsound", "opengl32",
    "ws2_32", "iphlpapi", "comctl32",
];

/// MinGW: no C runtime, no stack protector, no unwind tables.
const GCC_FLAGS: &[&str] = &[
    "-O2",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-ffreestanding",
    "-nostdlib",
    "-fno-stack-protector",
    "-fno-asynchronous-unwind-tables",
    "-s",
];

/// NATIVE subsystem: entered at `NtProcessStartup(PPEB)` (stdcall, 4 bytes).
const GCC_NATIVE_FLAGS: &[&str] = &["-Wl,--subsystem,native", "-Wl,-e,_NtProcessStartup@4"];

/// WINDOWS subsystem of XP (5.1): entered at `GuiStartup()` (stdcall, no
/// argument), which kernel32's BaseProcessStartup calls.
const GCC_WIN32_FLAGS: &[&str] = &["-Wl,--subsystem,windows:5.1", "-Wl,-e,_GuiStartup@0"];

/// CONSOLE subsystem of XP (5.1): entered at `ConsoleStartup()`, like
/// `GuiStartup`.
const GCC_CONSOLE_FLAGS: &[&str] = &["-Wl,--subsystem,console:5.1", "-Wl,-e,_ConsoleStartup@0"];

/// A DLL of XP (5.1) without an entry point, whose stdcall functions are
/// exported undecorated.
const GCC_DLL_FLAGS: &[&str] = &["-shared", "-Wl,--subsystem,windows:5.1", "-Wl,-e,0", "-Wl,--kill-at"];

/// clang: frame-based SEH, a faulting instruction counting as an exception
/// in a `__try` block (`-fasync-exceptions`).
const CLANG_FLAGS: &[&str] = &[
    "--target=i686-pc-windows-msvc",
    "-O2",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-ffreestanding",
    "-fno-builtin",
    "-fasync-exceptions",
    "-c",
];

/// lld-link: the NATIVE subsystem of XP (5.01), no default library; no
/// SafeSEH table, which only a load configuration would make the loader use.
const LINK_FLAGS: &[&str] =
    &["/nologo", "/subsystem:native,5.01", "/entry:NtProcessStartup", "/nodefaultlib", "/safeseh:no"];

/// The first tool missing, if any: one that cannot be started (their
/// `--version` does not always exit with success: `llvm-dlltool`'s does not).
pub fn missing_tool() -> Option<&'static str> {
    TOOLS.iter().copied().find(|tool| Command::new(tool).arg("--version").output().is_err())
}

/// Builds the programs into `target/xtask/native/`; returns them for the
/// FAT ramdisk (`HOST:FAT_NAME`), or `None` if a tool is missing.
pub fn build(ws: &Workspace) -> Result<Option<Vec<String>>> {
    if missing_tool().is_some() {
        return Ok(None);
    }
    let sources = ws.root.join("tests").join("native");
    let out = ws.target.join("xtask").join("native");
    std::fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    let mut gnu_libraries = Vec::new();
    for library in LIBRARIES {
        let gnu_library = out.join(format!("lib{library}.a"));
        run(Command::new("i686-w64-mingw32-dlltool")
            .arg("--kill-at")
            .arg("-d")
            .arg(sources.join(format!("{library}.def")))
            .arg("-l")
            .arg(&gnu_library))?;
        gnu_libraries.push(gnu_library);
    }
    let msvc_library = out.join("ntdll.lib");
    run(Command::new("llvm-dlltool")
        .args(["-m", "i386", "-k", "-d"])
        .arg(sources.join("ntdll.def"))
        .arg("-l")
        .arg(&msvc_library))?;

    let mut files = Vec::new();
    for &(program_sources, name, toolchain) in PROGRAMS {
        let image = out.join(name);
        match toolchain {
            Toolchain::MinGw | Toolchain::MinGwWin32 | Toolchain::MinGwConsole | Toolchain::MinGwDll => {
                let (subsystem, libraries) = match toolchain {
                    Toolchain::MinGw => (GCC_NATIVE_FLAGS, &gnu_libraries[..1]),
                    Toolchain::MinGwConsole => (GCC_CONSOLE_FLAGS, &gnu_libraries[..]),
                    Toolchain::MinGwDll => (GCC_DLL_FLAGS, &gnu_libraries[..]),
                    _ => (GCC_WIN32_FLAGS, &gnu_libraries[..]),
                };
                let mut gcc = Command::new("i686-w64-mingw32-gcc");
                gcc.args(GCC_FLAGS).args(subsystem).arg("-o").arg(&image);
                gcc.args(program_sources.iter().map(|s| sources.join(s))).args(libraries);
                run(&mut gcc)?;
            }
            Toolchain::ClangMsvc => {
                let mut link = Command::new("lld-link");
                link.args(LINK_FLAGS).arg(format!("/out:{}", image.display()));
                for source in program_sources {
                    let object = out.join(Path::new(source).with_extension("obj"));
                    run(Command::new("clang").args(CLANG_FLAGS).arg("-o").arg(&object).arg(sources.join(source)))?;
                    link.arg(object);
                }
                run(link.arg(&msvc_library))?;
            }
        }
        let place = if SYSTEM_PROGRAMS.contains(&name) { format!("WINDOWS/SYSTEM32/{name}") } else { name.to_string() };
        files.push(format!("{}:{place}", image.display()));
    }
    let messages = out.join(event_messages::NAME);
    event_messages::build(&messages)?;
    files.push(format!("{}:WINDOWS/SYSTEM32/{}", messages.display(), event_messages::NAME));
    Ok(Some(files))
}

/// Among `files` (from [`build`]), the system programs: what a disk keeps
/// when no test program replaces winlogon.exe, which still needs them (the
/// layered SYSTEM hive names MINOINIT.EXE).
pub fn system_programs(files: Vec<String>) -> Vec<String> {
    files
        .into_iter()
        .filter(|file| SYSTEM_PROGRAMS.iter().any(|name| file.ends_with(&format!(":WINDOWS/SYSTEM32/{name}"))))
        .collect()
}

/// Runs `command`; its failure is an error.
pub fn run(command: &mut Command) -> Result<()> {
    let program = command.get_program().to_string_lossy().into_owned();
    let status = command.status().map_err(|e| format!("{program}: {e}"))?;
    if !status.success() {
        return Err(format!("{program} failed ({status})"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_setup_command_of_the_hive_layer_is_a_system_program() {
        let layer = mkhive::parse(mkhive::MINO_LAYER).unwrap();
        let data = layer
            .add
            .iter()
            .find_map(|entry| match &entry.action {
                mkhive::Action::Set { name, data, .. }
                    if entry.hive == mkhive::Hive::System && entry.path == "Setup" && name == "CmdLine" =>
                {
                    Some(data)
                }
                _ => None,
            })
            .expect("mino.inf sets SYSTEM\\Setup\\CmdLine");
        let units: Vec<u16> =
            data.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).take_while(|&u| u != 0).collect();
        let command = String::from_utf16(&units).unwrap();
        let program = command.rsplit('\\').next().unwrap().to_ascii_uppercase();
        assert!(SYSTEM_PROGRAMS.contains(&program.as_str()), "{command} is not a system program");
        assert!(PROGRAMS.iter().any(|&(_, name, _)| name == program), "{program} is not built");
    }

    #[test]
    fn the_notification_package_of_the_hive_layer_is_a_system_program() {
        let layer = mkhive::parse(mkhive::MINO_LAYER).unwrap();
        let value = |wanted: &str| {
            let entry = layer.add.iter().find_map(|entry| match &entry.action {
                mkhive::Action::Set { name, data, .. }
                    if entry.path.ends_with("Winlogon\\Notify\\minotheme") && name == wanted =>
                {
                    Some(data)
                }
                _ => None,
            });
            let data = entry.unwrap_or_else(|| panic!("mino.inf sets no {wanted}"));
            let units: Vec<u16> = data.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect();
            String::from_utf16(&units).unwrap().trim_end_matches('\0').to_string()
        };
        let library = value("DllName").to_ascii_uppercase();
        assert!(SYSTEM_PROGRAMS.contains(&library.as_str()), "{library} is not on the disk");
        let sources = PROGRAMS.iter().find(|&&(_, name, _)| name == library).unwrap().0;
        let source = std::fs::read_to_string(format!("../tests/native/{}", sources[0])).unwrap();
        assert!(source.contains(&format!("__stdcall {}(void *", value("Startup"))), "it does not export it");
    }

    #[test]
    fn only_the_system_programs_stay() {
        let files = vec![
            "/n/GUI1.EXE:GUI1.EXE".to_string(),
            "C:/n/MINOINIT.EXE:WINDOWS/SYSTEM32/MINOINIT.EXE".to_string(),
            "/n/BOOT1.EXE:BOOT1.EXE".to_string(),
        ];
        assert_eq!(system_programs(files), ["C:/n/MINOINIT.EXE:WINDOWS/SYSTEM32/MINOINIT.EXE"]);
    }
}
