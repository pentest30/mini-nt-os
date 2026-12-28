//! The applications of the M7 bench (`docs/compat/applications.md`, « La
//! liste du M7 ») : each installer is pinned by its official source, its
//! size and its SHA-256. `cargo xtask fetch-apps` downloads them into
//! `third_party/apps/<id>/` (not in Git) and checks them; a scenario with
//! `app = <id>` puts its installer on a larger system disk with the
//! command file of the bench's probe (`tests/native/appbench.c`), which runs
//! the installer silently, then the program it installed, and logs what it
//! sees. `cargo xtask image --apps` (or `--app ID`) puts the installers in
//! `C:\APPS` of an image with the real logon and `explorer`, where a person
//! starts them by hand.

use std::fs;
use std::path::{Path, PathBuf};

use crate::{Args, Result, Workspace};

/// One application of the bench.
pub struct App {
    /// Its name in scenarios (`app = keepass`) and its directory.
    pub id: &'static str,
    /// What the probe prints.
    pub name: &'static str,
    /// The installer's file, as published.
    pub file: &'static str,
    /// Where it is published (followed with curl, HTTPS only).
    pub url: &'static str,
    pub size: u64,
    pub sha256: &'static str,
    /// How the installer is started on `C:` (its path is `C:\APPS\<file>`).
    pub kind: Kind,
    /// The program it installs, which the probe starts afterwards.
    pub program: &'static str,
    /// Free room on the system disk for the installation, in MiB.
    pub free_mib: u32,
    /// How long the installation may take, in seconds.
    pub install_seconds: u32,
    /// How long the probe lets the program run after its first window before
    /// it closes it, in seconds, at most: past 5, until it shows another
    /// window (then 10 s more). GIMP queries its 150 plug-ins at its first
    /// start, each a process, behind its "GIMP Startup" window.
    pub program_seconds: u32,
    /// Guest memory, in MiB.
    pub memory_mb: u32,
    /// Its route of the M7 list (the "Parcours" column of
    /// `docs/compat/applications.md`), which the probe runs after the
    /// program, if it has one.
    pub route: Option<Route>,
}

/// A route: a command line the probe runs (its output captured in
/// `C:\APPS\ROUTE.LOG`), how long it may take, the files it needs in
/// `C:\APPS` (name, bytes), and the file it makes, which the probe
/// describes (its size, its first bytes, a short text's lines). With
/// `steps`, the probe goes through the program's windows instead, the
/// scenario's `keys` typed at the label each step prints (`start`, `close`,
/// `window TEXT => LABEL`, `no-window TEXT => LABEL`, `child TEXT =>
/// LABEL`, `clipboard => LABEL`, `size BYTES PATH => LABEL` for a file that has
/// all its bytes, `pixel X Y RRGGBB => LABEL` for what the screen shows:
/// `run_window_route` of `tests/native/appbench.c`).
#[derive(Clone, Copy)]
pub struct Route {
    pub command: &'static str,
    pub seconds: u32,
    pub files: fn() -> Vec<(&'static str, Vec<u8>)>,
    pub output: &'static str,
    pub steps: &'static [&'static str],
}

/// AbiWord's route, through its windows: a line typed in the untitled
/// document (the title gets its `*`), all of it put in bold (Ctrl+A,
/// Ctrl+B), Ctrl+S opens the Save File As dialog (a document without
/// name) — the name typed in its field, the type list jumped to its
/// `r` entry (Rich Text Format), the file made in My Documents, AbiWord's
/// default folder. Opened again on that file, its text goes to the
/// clipboard (Ctrl+A, Ctrl+C) for the probe to read. The keys are in
/// `tests/boot/app-abiword/scenario.txt`.
const ABIWORD_ROUTE_STEPS: &[&str] = &[
    "start",
    "window Untitled1 => editor up",
    "show 3 => typed",
    "window Save File As => save dialog",
    "show 3 => dialog shown",
    "file C:\\Documents and Settings\\Administrator\\My Documents\\ROUTE.RTF => rtf written",
    "close",
    "start \"C:\\Documents and Settings\\Administrator\\My Documents\\ROUTE.RTF\"",
    "window ROUTE.RTF => reopened",
    "clipboard => copied",
    "close",
];

/// WinMerge's route, through its windows: the two files given to its
/// command line, compared in an MDI child titled after them; the merge
/// (Next Difference, from the Merge menu that WinMerge draws itself, selects
/// the difference, Alt+Right copies it from the left pane to the right),
/// after which WinMerge says the files are identical, in a
/// message box of its own title; once it is closed, the save (Ctrl+S), then
/// the text copied (Ctrl+A, Ctrl+C) for the probe to read. The keys are in
/// `tests/boot/app-winmerge/scenario.txt`.
const WINMERGE_ROUTE_STEPS: &[&str] = &[
    "start C:\\APPS\\ROUTE-L.TXT C:\\APPS\\ROUTE-R.TXT",
    "child ROUTE-L.TXT - ROUTE-R.TXT => compared",
    "new-window WinMerge => identical",
    "clipboard => copied",
    "close",
];

/// Notepad++'s route, through its windows: open `ROUTE.TXT`, type a line
/// (the title gets its `*`), replace a word (Ctrl+H, Replace All), save
/// (Ctrl+S, the `*` goes), close, open it again and copy its text (Ctrl+A,
/// Ctrl+C) for the probe to read on the clipboard. The keys are in
/// `tests/boot/app-notepadpp/scenario.txt`. No word the scenario types
/// begins like another of the file, so that word completion (from the first
/// letter) proposes none. `-nosession`: the second start reads the file from
/// the disk, without the session of the first (which keeps its selection,
/// the word that Ctrl+H selected: put back after the window shows its
/// title, it undid the Ctrl+A that came before it).
const NOTEPADPP_ROUTE_STEPS: &[&str] = &[
    "start",
    "window ROUTE.TXT => editor up",
    "window * => typed",
    "window Replace => replace dialog",
    "no-window Replace => replaced",
    "no-window * => saved",
    "close",
    "start",
    "window ROUTE.TXT => reopened",
    "clipboard => copied",
    "close",
];

/// KeePass's route, through its windows: a new database (Ctrl+N, its
/// master password twice, two dialogs of the same title), an entry
/// (Ctrl+Y), saved as `ROUTE.KDB` (Ctrl+S), the program closed, then started
/// on the database, opened with its password, and the entry's user name
/// copied (Ctrl+B) for the probe to read on the clipboard. The keys are in
/// `tests/boot/app-keepass/scenario.txt`.
const KEEPASS_ROUTE_STEPS: &[&str] = &[
    "start",
    "window KeePass Password Safe => main up",
    "window Create New Password Database => new database",
    "new-window Create New Password Database => repeat password",
    "no-window Create New Password Database => database created",
    "window Add Entry => add entry",
    "no-window Add Entry => entry added",
    "window Save As => save as",
    "window ROUTE.KDB - KeePass Password Safe => saved",
    "close",
    r"start C:\APPS\ROUTE.KDB",
    "window Open Database - ROUTE.KDB => open database",
    "window ROUTE.KDB - KeePass Password Safe => database opened",
    "clipboard => copied",
    "close",
];

/// SumatraPDF's route, through its window: `ROUTE.PDF` given to its command
/// line (the title "ROUTE.PDF - SumatraPDF", the toolbar's page total
/// " / 3", a static control), the next page (`n`), zoomed in twice (`+`),
/// then Ctrl+Y: its "Zoom factor" dialog shows once the keys before it are
/// handled, and Escape closes it. Closed, SumatraPDF writes the state of
/// the document in its settings (`PageNo`, `Zoom`), which the probe reads:
/// the page box, an Edit control of another process, gives its text only to
/// WM_GETTEXT, which win32k does not carry to another process yet. The keys
/// are in `tests/boot/app-sumatrapdf/scenario.txt`.
const SUMATRAPDF_ROUTE_STEPS: &[&str] = &[
    r"start C:\APPS\ROUTE.PDF",
    "window ROUTE.PDF - SumatraPDF => opened",
    "child / 3 => three pages",
    "window Zoom factor => zoom dialog",
    "no-window Zoom factor => zoomed",
    "close",
];

/// The most steps a route has: the probe takes no more
/// (`ROUTE_STEPS` of `tests/native/appbench.c`), each under 160 characters.
pub const ROUTE_STEPS: usize = 24;

/// PeaZip's route: `ROUTE.ZIP` opened in its file manager, which lists it
/// in its title ("ROUTE.ZIP - 0 dir(s), 1 file(s), 66 B"); then extracted to
/// a folder of its name (`-ext2folder`): PeaZip hands the work to its 7-Zip
/// (`res\7z\7z.exe`) and its launcher, and ends before them, so the route
/// waits for the file. The file manager does not close on WM_CLOSE yet:
/// `close` ends it (docs/compat/applications.md).
const PEAZIP_ROUTE_STEPS: &[&str] = &[
    r"start C:\APPS\ROUTE.ZIP",
    "window ROUTE.ZIP - 0 dir(s), 1 file(s), 66 B => opened",
    "close",
    r"start -ext2folder C:\APPS\ROUTE.ZIP",
    r"file C:\APPS\ROUTE\ROUTE.TXT => extracted",
    "close",
];

/// Dev-C++'s route, through its window: `route.dev` (a console program in C,
/// `route.c`) given to its command line after `-c C:\APPS`, the directory of
/// its configuration, whose `devcpp.ini` says its first-time configuration
/// is done (no "Beta version Notice", no wizard). Ctrl+F9 compiles in its
/// "Compile Progress" dialog: `make` and gcc 3.4.2 from `C:\Dev-Cpp\bin`,
/// `make` running each command from a temporary `.bat`, which CreateProcess
/// gives to `cmd.exe`. Once `route.exe` is there, Enter presses the
/// dialog's "&Close"; Ctrl+F10 runs the program, which writes `RUN.TXT`.
/// The keys are in `tests/boot/app-devcpp/scenario.txt`.
const DEVCPP_ROUTE_STEPS: &[&str] = &[
    r"start -c C:\APPS C:\APPS\route.dev",
    "window [ Route ] => opened",
    "window Compile Progress => compiling",
    r"file C:\APPS\route.exe => compiled",
    "child &Close => compile done",
    "no-window Compile Progress => progress closed",
    r"file C:\APPS\RUN.TXT => ran",
    "close",
];

/// OpenOffice's route, through Writer's window: started with `-writer`
/// (`-nofirststartwizard`: the welcome wizard of a first start is the
/// program step's; `-norestore`), a line typed, saved by Ctrl+S in the Save
/// As dialog as `ROUTE.odt`, in My Documents (OpenOffice's default
/// folder), closed; then started on the document, its text selected and
/// copied (Ctrl+A, Ctrl+C), which the probe reads on the clipboard. The
/// windows are those of `soffice.bin`, which `soffice.exe` starts and waits
/// for: the probe looks at the program's processes. The keys are in
/// `tests/boot/app-openoffice/scenario.txt`.
///
/// The name has no path: each new folder of a typed path (`C:\`, then
/// `C:\APPS\`) makes the autocompletion of ReactOS's `browseui` reset its
/// list on the dialog's thread while its worker thread enumerates the same
/// list, without a lock, and `soffice.bin` dies of it
/// (`docs/compat/applications.md`, OpenOffice's route).
const OPENOFFICE_ROUTE_STEPS: &[&str] = &[
    "start -writer -nofirststartwizard -norestore",
    "window Untitled 1 => opened",
    "window Save As => save as",
    r"file C:\Documents and Settings\Administrator\My Documents\ROUTE.odt => saved",
    "window ROUTE => titled",
    "close",
    r#"start -nofirststartwizard -norestore "C:\Documents and Settings\Administrator\My Documents\ROUTE.odt""#,
    "window ROUTE => reopened",
    "clipboard => copied",
    "close",
];

/// Firefox's route, on the network of the scenario: a page of `xtask`'s HTTP
/// servers (`crate::http`), whose title and colours the probe waits for, then its
/// link, whose file it saves. Firefox keeps OK grey for the first quarter of a second
/// of that dialog, where Enter does nothing: the probe waits for the K of a black
/// "OK". The keys are in `tests/boot/app-firefox/scenario.txt`.
const FIREFOX_ROUTE_STEPS: &[&str] = &[
    "start http://10.0.2.100/",
    "window Mino route => page titled",
    "pixel 11 170 fefeff => text drawn",
    "pixel 500 40 d4d0c8 => menu bar drawn",
    "pixel 100 275 8020a0 => script drawn",
    "pixel 58 361 c03020 => red picture",
    "pixel 158 361 20a040 => green picture",
    "pixel 258 361 e0c020 => yellow picture",
    "window Opening MINO.BIN => file asked",
    "pixel 572 502 1a1918 => OK ready",
    "size 104857600 C:\\APPS\\MINO.BIN => downloaded",
    "close",
];

/// The preferences of Firefox's route, in a profile of its own (`C:\APPS`):
/// - nothing to ask at a first start, nothing to look for on the Internet, which
///   the scenario does not reach;
/// - one connection at a time with each server, which is all that QEMU carries to
///   `xtask` (`crate::http`); Firefox's own figure is 15.
const FIREFOX_ROUTE_PREFERENCES: &str = r#"user_pref("app.update.enabled", false);
user_pref("browser.download.dir", "C:\\APPS");
user_pref("browser.download.folderList", 2);
user_pref("browser.rights.3.shown", true);
user_pref("browser.safebrowsing.enabled", false);
user_pref("browser.safebrowsing.malware.enabled", false);
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("extensions.blocklist.enabled", false);
user_pref("network.http.max-connections-per-server", 1);
user_pref("network.http.max-persistent-connections-per-server", 1);
"#;

fn firefox_route_files() -> Vec<(&'static str, Vec<u8>)> {
    vec![("user.js", FIREFOX_ROUTE_PREFERENCES.as_bytes().to_vec())]
}

/// Dev-C++'s configuration for the route (`-c C:\APPS`): the keys it
/// writes itself once its first-time configuration is done (`First=0`, its
/// `Version`), without the tip of the day at startup; the others take
/// their defaults.
const DEVCPP_ROUTE_CONFIG: &str = "[Options]
Version=\"4.9.9.2\"
First=0
ShowTipsOnStart=0
";

/// Dev-C++'s route project: a console program in C of one file, as the
/// projects of its `Examples` are written.
const DEVCPP_ROUTE_PROJECT: &str = "[Project]
FileName=route.dev
Name=Route
UnitCount=1
Type=1
Ver=1
ObjFiles=
Includes=
Libs=
PrivateResource=
ResourceIncludes=
MakeIncludes=
Compiler=
CppCompiler=
Linker=
IsCpp=0
Icon=
ExeOutput=
ObjectOutput=
OverrideOutput=0
OverrideOutputName=route.exe
HostApplication=
Folders=
CommandLine=
IncludeVersionInfo=0
SupportXPThemes=0
CompilerSet=0
CompilerSettings=0000000000000000000000

[Unit1]
FileName=route.c
CompileCpp=0
Folder=
Compile=1
Link=1
Priority=1000
OverrideBuildCmd=0
BuildCmd=
";

/// The program the route builds and runs: it writes `RUN.TXT`.
const DEVCPP_ROUTE_SOURCE: &str = r#"#include <stdio.h>

int main(void)
{
    FILE *out = fopen("C:\\APPS\\RUN.TXT", "w");
    if (!out)
        return 1;
    fprintf(out, "Dev-C++ route: built by gcc %d.%d.%d, 6 * 7 = %d\n", __GNUC__, __GNUC_MINOR__,
            __GNUC_PATCHLEVEL__, 6 * 7);
    fclose(out);
    printf("route: RUN.TXT written\n");
    return 0;
}
"#;

fn devcpp_route_files() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("route.dev", DEVCPP_ROUTE_PROJECT.replace('\n', "\r\n").into_bytes()),
        ("route.c", DEVCPP_ROUTE_SOURCE.replace('\n', "\r\n").into_bytes()),
        ("devcpp.ini", DEVCPP_ROUTE_CONFIG.replace('\n', "\r\n").into_bytes()),
    ]
}

/// The text PeaZip's route archives.
const PEAZIP_ROUTE_TEXT: &[u8] = b"PeaZip route: an archive opened, then extracted\r\nits second line\r\n";

fn peazip_route_files() -> Vec<(&'static str, Vec<u8>)> {
    vec![("ROUTE.ZIP", crate::zip::stored(&[("ROUTE.TXT", PEAZIP_ROUTE_TEXT)]))]
}

fn notepadpp_route_files() -> Vec<(&'static str, Vec<u8>)> {
    vec![("ROUTE.TXT", b"Mino route\r\n".to_vec())]
}

/// WinMerge's route files: two texts with one differing line — what its
/// compare shows, and what the merge copies from the left to the right.
fn winmerge_route_files() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("ROUTE-L.TXT", b"Mino route\r\nthe line the merge copies\r\n".to_vec()),
        ("ROUTE-R.TXT", b"Mino route\r\nthe line that differs\r\n".to_vec()),
    ]
}

/// 7-Zip's route, by its command line (`7z.exe`) in a batch file: archive
/// `ROUTE.TXT`, test the archive, extract it elsewhere, compare (`fc /b`).
/// Each step that fails ends `cmd.exe` with its own code: `exit N`, not
/// `exit /b N`, which the `cmd` of ReactOS 0.4.16 does not pass on (a
/// batch returns the code of its last command, 0 for `exit /b`).
const SEVEN_ZIP_ROUTE_SCRIPT: &str = r#"@echo off
"C:\Program Files\7-Zip\7z.exe" a C:\APPS\ROUTE.7Z C:\APPS\ROUTE.TXT
if errorlevel 1 exit 1
"C:\Program Files\7-Zip\7z.exe" t C:\APPS\ROUTE.7Z
if errorlevel 1 exit 2
"C:\Program Files\7-Zip\7z.exe" x -y -oC:\APPS\OUT C:\APPS\ROUTE.7Z
if errorlevel 1 exit 3
fc /b C:\APPS\ROUTE.TXT C:\APPS\OUT\ROUTE.TXT
if errorlevel 1 exit 4
echo route: the extracted file is the archived one
"#;

/// A text of `lines` numbered lines (CRLF), to archive.
pub fn route_text(lines: u32) -> Vec<u8> {
    (0..lines)
        .flat_map(|i| {
            format!("line {i:05}: the quick brown fox jumps over the lazy dog, {} times\r\n", i % 97).into_bytes()
        })
        .collect()
}

fn seven_zip_route_files() -> Vec<(&'static str, Vec<u8>)> {
    vec![("ROUTE.TXT", route_text(2000)), ("ROUTE.CMD", SEVEN_ZIP_ROUTE_SCRIPT.replace('\n', "\r\n").into_bytes())]
}

/// GIMP's route, by Script-Fu in batch mode (`gimp-console`, no interface):
/// open `ROUTE.BMP`, blur it (plug-in-gauss), export `ROUTE.PNG`, open the
/// PNG again and say whether the pixel at the edge between black and white
/// is gray.
const GIMP_ROUTE_SCRIPT: &str = r#"(let* ((image (car (gimp-file-load RUN-NONINTERACTIVE "C:/APPS/ROUTE.BMP" "ROUTE.BMP")))
       (drawable (car (gimp-image-get-active-drawable image))))
  (gimp-message "route: opened ROUTE.BMP")
  (plug-in-gauss RUN-NONINTERACTIVE image drawable 10 10 0)
  (gimp-message "route: blurred")
  (file-png-save RUN-NONINTERACTIVE image drawable "C:/APPS/ROUTE.PNG" "ROUTE.PNG" 0 9 0 0 0 0 0)
  (gimp-message "route: exported ROUTE.PNG")
  (let* ((again (car (file-png-load RUN-NONINTERACTIVE "C:/APPS/ROUTE.PNG" "ROUTE.PNG")))
         (layer (car (gimp-image-get-active-drawable again)))
         (value (vector-ref (cadr (gimp-drawable-get-pixel layer 16 8)) 0)))
    (gimp-message
      (string-append "route: the pixel at the edge "
                     (if (and (> value 32) (< value 224)) "is gray" "is not gray")
                     " (" (number->string value) ")"))))
"#;

/// A 24-bit BMP of `size` × `size` pixels, its left half black and its
/// right half white.
pub fn half_black_bmp(size: u32) -> Vec<u8> {
    let row = (size * 3).next_multiple_of(4);
    let pixels = row * size;
    let mut bmp = Vec::with_capacity(54 + pixels as usize);
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&(54 + pixels).to_le_bytes());
    bmp.extend_from_slice(&[0; 4]);
    bmp.extend_from_slice(&54u32.to_le_bytes());
    bmp.extend_from_slice(&40u32.to_le_bytes());
    bmp.extend_from_slice(&size.to_le_bytes());
    bmp.extend_from_slice(&size.to_le_bytes());
    bmp.extend_from_slice(&1u16.to_le_bytes());
    bmp.extend_from_slice(&24u16.to_le_bytes());
    bmp.extend_from_slice(&[0; 4]);
    bmp.extend_from_slice(&pixels.to_le_bytes());
    bmp.extend_from_slice(&[0; 16]);
    for _ in 0..size {
        let start = bmp.len();
        for x in 0..size {
            let value = if x < size / 2 { 0 } else { 255 };
            bmp.extend_from_slice(&[value; 3]);
        }
        bmp.resize(start + row as usize, 0);
    }
    bmp
}

/// A PDF of `pages` US Letter pages, each saying "Mino route, page N" in
/// Helvetica (a standard font: nothing embedded), with its cross-reference
/// table at the offsets of its objects.
pub fn route_pdf(pages: u32) -> Vec<u8> {
    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        String::new(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_string(),
    ];
    let mut kids = Vec::new();
    for page in 1..=pages {
        let text = format!("BT /F1 36 Tf 72 700 Td (Mino route, page {page}) Tj ET");
        objects.push(format!("<< /Length {} >>\nstream\n{text}\nendstream", text.len()));
        let contents = objects.len();
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {contents} 0 R \
             /Resources << /Font << /F1 3 0 R >> >> >>"
        ));
        kids.push(format!("{} 0 R", objects.len()));
    }
    objects[1] = format!("<< /Type /Pages /Kids [{}] /Count {pages} >>", kids.join(" "));
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut offsets = Vec::new();
    for (i, object) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n{object}\nendobj\n", i + 1).as_bytes());
    }
    let xref = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes());
    for offset in offsets {
        pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!("trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n", objects.len() + 1).as_bytes(),
    );
    pdf
}

fn sumatrapdf_route_files() -> Vec<(&'static str, Vec<u8>)> {
    vec![("ROUTE.PDF", route_pdf(3))]
}

fn gimp_route_files() -> Vec<(&'static str, Vec<u8>)> {
    vec![("ROUTE.BMP", half_black_bmp(32)), ("ROUTE.SCM", GIMP_ROUTE_SCRIPT.as_bytes().to_vec())]
}

/// The installer's silent mode.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// A Windows Installer package: `msiexec /i … /qn`, with its verbose log.
    Msi,
    /// Nullsoft: `/S`.
    Nsis,
    /// Apache OpenOffice's Nullsoft, which unpacks an installation set and
    /// runs its `setup.exe`, which runs its Windows Installer package: `/S`
    /// alone gives the package `/qr`, whose wizard stays on the screen;
    /// `/GUILEVEL=qn` gives it no interface, and `/PARAM1` its verbose log
    /// (`setup.exe` hands both to `msiexec`).
    NsisSetup,
    /// Inno Setup: `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART`, with its log.
    Inno,
    /// SumatraPDF's own installer: `/s`.
    Sumatra,
    /// Firefox's: a self-extracting archive, which gives its Nullsoft
    /// `setup.exe` `-ms`, but not `/S`.
    Mozilla,
}

/// Where the installers are on the system disk.
pub const APPS_DIR: &str = "APPS";
/// The command file the probe reads (`C:\APPS\PROBE.TXT`).
pub const PROBE_FILE: &str = "PROBE.TXT";
/// The log the installer writes, when it writes one.
const INSTALL_LOG: &str = r"C:\APPS\INSTALL.LOG";

pub const APPS: [App; 11] = [
    App {
        id: "7zip",
        name: "7-Zip 9.20",
        file: "7z920.msi",
        url: "https://sourceforge.net/projects/sevenzip/files/7-Zip/9.20/7z920.msi/download",
        size: 1_122_816,
        sha256: "fe4807b4698ec89f82de7d85d32deaa4c772fc871537e31fb0fccf4473455cb8",
        kind: Kind::Msi,
        program: r"C:\Program Files\7-Zip\7zFM.exe",
        free_mib: 64,
        install_seconds: 300,
        program_seconds: 5,
        memory_mb: 256,
        route: Some(Route {
            command: r"C:\WINDOWS\system32\cmd.exe /c C:\APPS\ROUTE.CMD",
            seconds: 300,
            files: seven_zip_route_files,
            output: r"C:\APPS\ROUTE.7Z",
            steps: &[],
        }),
    },
    App {
        id: "notepadpp",
        name: "Notepad++ 7.9.2",
        file: "npp.7.9.2.Installer.exe",
        url: "https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v7.9.2/npp.7.9.2.Installer.exe",
        size: 3_853_600,
        sha256: "a797da6e8cebe364becc30d3d5d540897166e7674a0fc8e386fd9593d0838f43",
        kind: Kind::Nsis,
        program: r"C:\Program Files\Notepad++\notepad++.exe",
        free_mib: 64,
        install_seconds: 300,
        program_seconds: 5,
        memory_mb: 256,
        route: Some(Route {
            command: r#""C:\Program Files\Notepad++\notepad++.exe" -nosession C:\APPS\ROUTE.TXT"#,
            seconds: 300,
            files: notepadpp_route_files,
            output: r"C:\APPS\ROUTE.TXT",
            steps: NOTEPADPP_ROUTE_STEPS,
        }),
    },
    App {
        id: "keepass",
        name: "KeePass 1.18",
        file: "KeePass-1.18-Setup.exe",
        url: "https://sourceforge.net/projects/keepass/files/KeePass%201.x/1.18/KeePass-1.18-Setup.exe/download",
        size: 1_533_148,
        sha256: "10d63bb8185657893d5ac3cd31f12beb48a5457ac14bd8e93220f5ce21fa03f5",
        kind: Kind::Inno,
        program: r"C:\Program Files\KeePass Password Safe\KeePass.exe",
        free_mib: 64,
        install_seconds: 300,
        program_seconds: 5,
        memory_mb: 256,
        route: Some(Route {
            command: r#""C:\Program Files\KeePass Password Safe\KeePass.exe""#,
            seconds: 300,
            files: Vec::new,
            output: r"C:\APPS\ROUTE.KDB",
            steps: KEEPASS_ROUTE_STEPS,
        }),
    },
    App {
        id: "winmerge",
        name: "WinMerge 2.12.4",
        file: "WinMerge-2.12.4-Setup.exe",
        url: "https://sourceforge.net/projects/winmerge/files/stable/2.12.4/WinMerge-2.12.4-Setup.exe/download",
        size: 3_212_078,
        sha256: "155896d41247f4cb933d4b24bd67ee8fd02bf2268ca4db189dc8e56b88f263c4",
        kind: Kind::Inno,
        program: r"C:\Program Files\WinMerge\WinMergeU.exe",
        free_mib: 64,
        install_seconds: 300,
        program_seconds: 5,
        memory_mb: 256,
        route: Some(Route {
            command: r#""C:\Program Files\WinMerge\WinMergeU.exe""#,
            seconds: 120,
            files: winmerge_route_files,
            output: r"C:\APPS\ROUTE-R.TXT",
            steps: WINMERGE_ROUTE_STEPS,
        }),
    },
    App {
        id: "sumatrapdf",
        name: "SumatraPDF 2.5.2",
        file: "SumatraPDF-2.5.2-install.exe",
        url: "https://files.sumatrapdfreader.org/software/sumatrapdf/rel/2.5.2/SumatraPDF-2.5.2-install.exe",
        size: 4_262_896,
        sha256: "d1effcab0de7c5a7d706c35f80cb042c1fbc9e5f64e0d0268a741862ad93dd1a",
        kind: Kind::Sumatra,
        program: r"C:\Program Files\SumatraPDF\SumatraPDF.exe",
        free_mib: 64,
        install_seconds: 300,
        program_seconds: 5,
        memory_mb: 256,
        route: Some(Route {
            command: r#""C:\Program Files\SumatraPDF\SumatraPDF.exe""#,
            seconds: 180,
            files: sumatrapdf_route_files,
            output: r"C:\Documents and Settings\Administrator\Application Data\SumatraPDF\SumatraPDF-settings.txt",
            steps: SUMATRAPDF_ROUTE_STEPS,
        }),
    },
    App {
        id: "abiword",
        name: "AbiWord 2.4.1",
        file: "abiword-setup-2.4.1.exe",
        url: "https://sourceforge.net/projects/abiword/files/OldFiles/abiword-setup-2.4.1.exe/download",
        size: 5_277_618,
        sha256: "9b7b2ee39dbfd01a72b094aec5574e762cc295f0b974a08df6c8e015d1b91fb5",
        kind: Kind::Nsis,
        program: r"C:\Program Files\AbiSuite2\AbiWord\bin\AbiWord.exe",
        free_mib: 96,
        install_seconds: 300,
        program_seconds: 5,
        memory_mb: 256,
        route: Some(Route {
            command: r#""C:\Program Files\AbiSuite2\AbiWord\bin\AbiWord.exe""#,
            seconds: 120,
            files: Vec::new,
            output: r"C:\Documents and Settings\Administrator\My Documents\ROUTE.RTF",
            steps: ABIWORD_ROUTE_STEPS,
        }),
    },
    App {
        id: "peazip",
        name: "PeaZip 3.9.1",
        file: "peazip-plain-3.9.1.WINDOWS.exe",
        url: "https://sourceforge.net/projects/peazip/files/3.9.1/peazip-plain-3.9.1.WINDOWS.exe/download",
        size: 5_679_767,
        sha256: "ee48b114ec1cd772937a0d1578540b526b99ea87ac16d9212f1f84824727a0a8",
        kind: Kind::Inno,
        program: r"C:\Program Files\PeaZip\peazip.exe",
        free_mib: 96,
        install_seconds: 300,
        program_seconds: 5,
        memory_mb: 256,
        route: Some(Route {
            command: r#""C:\Program Files\PeaZip\peazip.exe""#,
            seconds: 300,
            files: peazip_route_files,
            output: r"C:\APPS\ROUTE\ROUTE.TXT",
            steps: PEAZIP_ROUTE_STEPS,
        }),
    },
    App {
        id: "devcpp",
        name: "Dev-C++ 4.9.9.2",
        file: "devcpp-4.9.9.2_setup.exe",
        url: "https://sourceforge.net/projects/dev-cpp/files/Binaries/Dev-C%2B%2B%204.9.9.2/devcpp-4.9.9.2_setup.exe/download",
        size: 9_326_468,
        sha256: "98ca778d39ce72d1d8dd8c362a19ff5c63d8b827cd02dfbf139d4d0fd6328c40",
        kind: Kind::Nsis,
        program: r"C:\Dev-Cpp\devcpp.exe",
        free_mib: 192,
        install_seconds: 600,
        program_seconds: 5,
        memory_mb: 256,
        route: Some(Route {
            command: r#""C:\Dev-Cpp\devcpp.exe""#,
            seconds: 300,
            files: devcpp_route_files,
            output: r"C:\APPS\RUN.TXT",
            steps: DEVCPP_ROUTE_STEPS,
        }),
    },
    App {
        id: "gimp",
        name: "GIMP 2.6.12",
        file: "gimp-2.6.12-i686-setup-2.exe",
        url: "https://download.gimp.org/pub/gimp/v2.6/windows/gimp-2.6.12-i686-setup-2.exe",
        size: 21_221_232,
        sha256: "9df479d366fb1682800c776c0cdb4d9f69345374f47e226ed004508b92856327",
        kind: Kind::Inno,
        program: r"C:\Program Files\GIMP-2.0\bin\gimp-2.6.exe",
        free_mib: 320,
        install_seconds: 900,
        program_seconds: 900,
        memory_mb: 512,
        route: Some(Route {
            command: r#""C:\Program Files\GIMP-2.0\bin\gimp-console-2.6.exe" -i -d -f -b "(load \"C:/APPS/ROUTE.SCM\")" -b "(gimp-quit 0)""#,
            seconds: 600,
            files: gimp_route_files,
            output: r"C:\APPS\ROUTE.PNG",
            steps: &[],
        }),
    },
    App {
        id: "openoffice",
        name: "Apache OpenOffice 4.1.17",
        file: "Apache_OpenOffice_4.1.17_Win_x86_install_en-US.exe",
        url: "https://downloads.apache.org/openoffice/4.1.17/binaries/en-US/Apache_OpenOffice_4.1.17_Win_x86_install_en-US.exe",
        size: 143_243_640,
        sha256: "dd56646e4cb7183c9144b9ee1c9ae1f4d24edbb5a92b04f5d9573ac00f80a992",
        kind: Kind::NsisSetup,
        program: r"C:\Program Files\OpenOffice 4\program\soffice.exe",
        free_mib: 1024,
        install_seconds: 3600,
        program_seconds: 5,
        memory_mb: 768,
        route: Some(Route {
            command: r#""C:\Program Files\OpenOffice 4\program\soffice.exe""#,
            seconds: 1800,
            files: Vec::new,
            output: r"C:\Documents and Settings\Administrator\My Documents\ROUTE.odt",
            steps: OPENOFFICE_ROUTE_STEPS,
        }),
    },
    App {
        id: "firefox",
        name: "Firefox 3.6.28",
        file: "Firefox Setup 3.6.28.exe",
        url: "https://archive.mozilla.org/pub/firefox/releases/3.6.28/win32/en-US/Firefox%20Setup%203.6.28.exe",
        size: 8_624_296,
        sha256: "f052c3ad26adba7d2855c048b8f675a1dd2b03c5b8d7de5f0c7518fc2ee2872f",
        kind: Kind::Mozilla,
        program: r"C:\Program Files\Mozilla Firefox\firefox.exe",
        free_mib: 384,
        install_seconds: 600,
        program_seconds: 60,
        memory_mb: 512,
        route: Some(Route {
            command: r#""C:\Program Files\Mozilla Firefox\firefox.exe" -no-remote -profile C:\APPS"#,
            seconds: 300,
            files: firefox_route_files,
            output: r"C:\APPS\MINO.BIN",
            steps: FIREFOX_ROUTE_STEPS,
        }),
    },
];

/// The application `id` of the bench.
pub fn find(id: &str) -> Option<&'static App> {
    APPS.iter().find(|app| app.id == id)
}

/// The applications `ids` of the bench, in its order; all of them when
/// `ids` is empty. An id the bench does not have is an error.
pub fn select(ids: &[String]) -> Result<Vec<&'static App>> {
    for id in ids {
        find(id).ok_or_else(|| format!("--app {id}: not an application of the bench ({})", ids_list()))?;
    }
    Ok(APPS.iter().filter(|app| ids.is_empty() || ids.iter().any(|id| id == app.id)).collect())
}

/// Among `apps`, those whose installer `fetch-apps` checked, with its path;
/// each other one is reported and left out (`what` says where).
pub fn fetched(ws: &Workspace, apps: &[&'static App], what: &str) -> Vec<(&'static App, PathBuf)> {
    apps.iter()
        .filter_map(|app| match installer(ws, app) {
            Some(path) => Some((*app, path)),
            None => {
                println!(
                    "xtask: {what}: {} skipped, {} is not fetched (cargo xtask fetch-apps --app {})",
                    app.id, app.file, app.id
                );
                None
            }
        })
        .collect()
}

/// Where the installers are downloaded.
pub fn dir(ws: &Workspace) -> PathBuf {
    ws.root.join("third_party").join("apps")
}

/// The stamp `fetch-apps` writes beside an installer it checked: its
/// SHA-256, which spares hashing it again at each scenario.
fn stamp(path: &Path) -> PathBuf {
    let mut name = path.file_name().expect("an installer's file").to_os_string();
    name.push(".sha256");
    path.with_file_name(name)
}

/// The installer of `app`, once `fetch-apps` checked it; `None` before.
pub fn installer(ws: &Workspace, app: &App) -> Option<PathBuf> {
    let path = dir(ws).join(app.id).join(app.file);
    let size = fs::metadata(&path).ok()?.len();
    let stamped = fs::read_to_string(stamp(&path)).ok()?;
    (size == app.size && stamped.trim() == app.sha256).then_some(path)
}

/// Stamps the installer of `app` at `path` as checked.
pub(crate) fn mark_checked(app: &App, path: &Path) -> Result<()> {
    fs::write(stamp(path), format!("{}\n", app.sha256)).map_err(|e| format!("{}: {e}", path.display()))
}

/// Checks `bytes` against `app`: its size, then its SHA-256.
pub fn check(app: &App, bytes: &[u8]) -> Result<()> {
    if bytes.len() as u64 != app.size {
        return Err(format!("{}: {} bytes, expected {}", app.file, bytes.len(), app.size));
    }
    let got = crate::userland::digest(bytes);
    if got != app.sha256 {
        return Err(format!("{}: SHA-256 {got}, expected {}", app.file, app.sha256));
    }
    Ok(())
}

/// `cargo xtask fetch-apps [--app ID]`: downloads each installer missing,
/// checks a file already there (one copied by hand counts once checked),
/// and stamps it.
pub fn fetch(ws: &Workspace, mut args: Args) -> Result<()> {
    let only = args.values("--app")?;
    args.finish()?;
    let mut failed = Vec::new();
    for app in select(&only)? {
        if installer(ws, app).is_some() {
            println!("xtask: {}: {} already checked", app.id, app.file);
            continue;
        }
        let folder = dir(ws).join(app.id);
        fs::create_dir_all(&folder).map_err(|e| format!("{}: {e}", folder.display()))?;
        let path = folder.join(app.file);
        let mut checked = fs::read(&path).ok().map(|bytes| check(app, &bytes));
        if !matches!(checked, Some(Ok(()))) {
            if let Some(Err(e)) = &checked {
                println!("xtask: {e}: downloading it again");
            }
            let _ = fs::remove_file(&path);
            checked = Some(crate::userland::download(app.url, &path).and_then(|()| {
                let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                check(app, &bytes)
            }));
        }
        match checked.expect("set above") {
            Ok(()) => {
                mark_checked(app, &path)?;
                println!("xtask: {}: {} checked (SHA-256)", app.id, app.file);
            }
            Err(e) => {
                let _ = fs::remove_file(&path);
                eprintln!("xtask: {}: {e}", app.id);
                failed.push(app.id);
            }
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("not fetched: {}", failed.join(", ")))
    }
}

fn ids_list() -> String {
    APPS.iter().map(|app| app.id).collect::<Vec<_>>().join(", ")
}

/// The command file of the probe for `app`: one `key=value` per line, which
/// `tests/native/appbench.c` reads from `C:\APPS\PROBE.TXT`. With
/// `interactive`, the installer runs visible: no silent switch, QEMU's
/// mouse drives its wizard.
pub fn probe_commands_for(app: &App, interactive: bool) -> String {
    let installer = format!(r"C:\{APPS_DIR}\{}", app.file);
    let (install, log) = match app.kind {
        Kind::Msi => (format!(r#""C:\WINDOWS\SYSTEM32\MSIEXEC.EXE" /i {installer} /qn /l*v {INSTALL_LOG}"#), true),
        Kind::Nsis => (format!(r#""{installer}" /S"#), false),
        Kind::NsisSetup => (format!(r#""{installer}" /S /GUILEVEL=qn /PARAM1="/l*v {INSTALL_LOG}""#), true),
        Kind::Inno => (format!(r#""{installer}" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG="{INSTALL_LOG}""#), true),
        Kind::Sumatra => (format!(r#""{installer}" /s"#), false),
        Kind::Mozilla => (format!(r#""{installer}" -ms"#), false),
    };
    let install = if interactive { format!(r#""{installer}""#) } else { install };
    let mut text = format!("name={}\r\ninstall={install}\r\n", app.name);
    if log {
        text.push_str(&format!("log={INSTALL_LOG}\r\n"));
    }
    // A silent NSIS that fails says nothing: the probe runs it visible.
    if app.kind == Kind::Nsis {
        text.push_str(&format!("visible=\"{installer}\"\r\n"));
    }
    text.push_str(&format!(
        "timeout={}\r\nprogram={}\r\nsettle={}\r\n",
        app.install_seconds, app.program, app.program_seconds
    ));
    if let Some(route) = app.route {
        text.push_str(&format!(
            "route={}\r\nroute-seconds={}\r\nroute-output={}\r\n",
            route.command, route.seconds, route.output
        ));
        // The table's own invariant: the probe would leave the others.
        assert!(route.steps.len() <= ROUTE_STEPS, "{}: more route steps than the probe takes", app.id);
        for step in route.steps {
            text.push_str(&format!("route-step={step}\r\n"));
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gimp_has_a_route_with_its_image_and_script() {
        let bmp = half_black_bmp(32);
        assert_eq!(&bmp[..2], b"BM");
        assert_eq!(bmp.len(), 54 + 32 * 96, "rows of 96 bytes");
        assert_eq!(u32::from_le_bytes(bmp[18..22].try_into().unwrap()), 32, "width");
        assert_eq!(u16::from_le_bytes(bmp[28..30].try_into().unwrap()), 24, "bits per pixel");
        assert_eq!(&bmp[54 + 15 * 3..54 + 16 * 3], &[0, 0, 0], "the last black pixel of a row");
        assert_eq!(&bmp[54 + 16 * 3..54 + 17 * 3], &[255, 255, 255], "the first white one");
        let gimp = APPS.iter().find(|app| app.id == "gimp").unwrap();
        let route = gimp.route.expect("GIMP's route");
        let files = (route.files)();
        assert_eq!(files.iter().map(|(name, _)| *name).collect::<Vec<_>>(), ["ROUTE.BMP", "ROUTE.SCM"]);
        let text = probe_commands_for(gimp, false);
        assert!(text.contains("route=\"C:\\Program Files\\GIMP-2.0\\bin\\gimp-console-2.6.exe\" -i -d -f -b "));
        assert!(text.contains("route-seconds=600\r\n"));
        assert!(text.contains("route-output=C:\\APPS\\ROUTE.PNG\r\n"));
        assert!(!text.contains("route-step="));
        assert!(APPS.iter().all(|app| app.route.is_some()), "each application of the list has its route");
    }

    #[test]
    fn seven_zip_has_a_route_by_its_command_line() {
        let seven = APPS.iter().find(|app| app.id == "7zip").unwrap();
        let route = seven.route.expect("7-Zip's route");
        let files = (route.files)();
        assert_eq!(files.iter().map(|(name, _)| *name).collect::<Vec<_>>(), ["ROUTE.TXT", "ROUTE.CMD"]);
        assert_eq!(files[0].1.iter().filter(|&&byte| byte == b'\n').count(), 2000);
        assert_eq!(route_text(1), b"line 00000: the quick brown fox jumps over the lazy dog, 0 times\r\n");
        let script = String::from_utf8(files[1].1.clone()).unwrap();
        assert!(script.split_inclusive('\n').all(|line| line.ends_with("\r\n")), "a batch file of CRLF lines");
        assert!(
            script.contains("\r\n\"C:\\Program Files\\7-Zip\\7z.exe\" a C:\\APPS\\ROUTE.7Z C:\\APPS\\ROUTE.TXT\r\n")
        );
        assert!(script.contains("\r\nfc /b C:\\APPS\\ROUTE.TXT C:\\APPS\\OUT\\ROUTE.TXT\r\n"));
        let text = probe_commands_for(seven, false);
        assert!(text.contains("route=C:\\WINDOWS\\system32\\cmd.exe /c C:\\APPS\\ROUTE.CMD\r\n"));
        assert!(text.contains("route-output=C:\\APPS\\ROUTE.7Z\r\n"));
    }

    #[test]
    fn notepadpp_has_a_route_through_its_windows() {
        let app = APPS.iter().find(|app| app.id == "notepadpp").unwrap();
        let route = app.route.expect("Notepad++'s route");
        assert_eq!((route.files)(), [("ROUTE.TXT", b"Mino route\r\n".to_vec())]);
        let text = probe_commands_for(app, false);
        assert!(
            text.contains("route=\"C:\\Program Files\\Notepad++\\notepad++.exe\" -nosession C:\\APPS\\ROUTE.TXT\r\n")
        );
        assert!(text.contains("route-output=C:\\APPS\\ROUTE.TXT\r\n"));
        assert_eq!(route.steps.first(), Some(&"start"));
    }

    #[test]
    fn keepass_has_a_route_through_its_windows() {
        let app = APPS.iter().find(|app| app.id == "keepass").unwrap();
        let route = app.route.expect("KeePass's route");
        assert!((route.files)().is_empty(), "KeePass makes its file");
        let text = probe_commands_for(app, false);
        assert!(text.contains("route=\"C:\\Program Files\\KeePass Password Safe\\KeePass.exe\"\r\n"));
        assert!(text.contains("route-output=C:\\APPS\\ROUTE.KDB\r\n"));
        assert!(route.steps.contains(&"new-window Create New Password Database => repeat password"));
        assert!(route.steps.contains(&r"start C:\APPS\ROUTE.KDB"), "the second start, on the database");
    }

    #[test]
    fn winmerge_compares_two_files_given_to_it() {
        let app = APPS.iter().find(|app| app.id == "winmerge").unwrap();
        let route = app.route.expect("WinMerge's route");
        let files = (route.files)();
        assert_eq!(files.iter().map(|(name, _)| *name).collect::<Vec<_>>(), ["ROUTE-L.TXT", "ROUTE-R.TXT"]);
        assert_ne!(files[0].1, files[1].1, "a difference to merge");
        let text = probe_commands_for(app, false);
        assert!(text.contains("route-output=C:\\APPS\\ROUTE-R.TXT\r\n"), "the file the merge changes");
        assert!(text.contains("route-step=start C:\\APPS\\ROUTE-L.TXT C:\\APPS\\ROUTE-R.TXT\r\n"));
        assert!(text.contains("route-step=child ROUTE-L.TXT - ROUTE-R.TXT => compared\r\n"), "its MDI child");
    }

    #[test]
    fn peazip_has_an_archive_to_extract() {
        let app = APPS.iter().find(|app| app.id == "peazip").unwrap();
        let route = app.route.expect("PeaZip's route");
        let files = (route.files)();
        assert_eq!(files.iter().map(|(name, _)| *name).collect::<Vec<_>>(), ["ROUTE.ZIP"]);
        let entries = crate::zip::entries(&files[0].1).expect("a valid archive");
        assert_eq!(entries.iter().map(|e| (e.name.as_str(), e.size)).collect::<Vec<_>>(), [("ROUTE.TXT", 66)]);
        let mut text = Vec::new();
        crate::zip::extract(&files[0].1, &entries[0], &mut text).expect("ROUTE.TXT");
        assert_eq!(text, PEAZIP_ROUTE_TEXT);
        let text = probe_commands_for(app, false);
        assert!(text.contains("route-output=C:\\APPS\\ROUTE\\ROUTE.TXT\r\n"), "where -ext2folder puts it");
        assert!(text.contains("route-step=file C:\\APPS\\ROUTE\\ROUTE.TXT => extracted\r\n"));
    }

    #[test]
    fn sumatrapdf_opens_a_pdf_of_three_pages() {
        let pdf = String::from_utf8(route_pdf(3)).expect("an ASCII PDF");
        assert!(pdf.starts_with("%PDF-1.4\n") && pdf.ends_with("%%EOF\n"));
        assert!(pdf.contains("/Type /Pages /Kids [5 0 R 7 0 R 9 0 R] /Count 3 >>"));
        for page in 1..=3 {
            assert!(pdf.contains(&format!("(Mino route, page {page}) Tj")), "page {page}");
        }
        // The cross-reference table, where startxref says, gives the offset
        // of each of the 9 objects.
        let start: usize = pdf.rsplit("startxref\n").next().unwrap().lines().next().unwrap().parse().unwrap();
        let table: Vec<&str> = pdf[start..].lines().collect();
        assert_eq!(table[..3], ["xref", "0 10", "0000000000 65535 f "]);
        for (i, entry) in table[3..12].iter().enumerate() {
            let offset: usize = entry[..10].parse().unwrap();
            assert!(pdf[offset..].starts_with(&format!("{} 0 obj\n", i + 1)), "object {}", i + 1);
        }
        assert!(table[12].starts_with("trailer"));
        // Each stream's /Length is its length.
        for page in 1..=3 {
            let text = format!("BT /F1 36 Tf 72 700 Td (Mino route, page {page}) Tj ET");
            assert!(pdf.contains(&format!("<< /Length {} >>\nstream\n{text}\nendstream", text.len())));
        }
        let app = find("sumatrapdf").unwrap();
        let route = app.route.expect("SumatraPDF's route");
        assert_eq!((route.files)().iter().map(|(name, _)| *name).collect::<Vec<_>>(), ["ROUTE.PDF"]);
        let text = probe_commands_for(app, false);
        assert!(text.contains("route=\"C:\\Program Files\\SumatraPDF\\SumatraPDF.exe\"\r\n"));
        assert!(text.contains("route-step=start C:\\APPS\\ROUTE.PDF\r\n"), "the PDF on its command line");
        assert!(text.contains("route-step=child / 3 => three pages\r\n"), "the toolbar's page total");
        // What it remembers of the document, written when it closes.
        assert!(text.contains(
            "route-output=C:\\Documents and Settings\\Administrator\\Application Data\\SumatraPDF\\\
             SumatraPDF-settings.txt\r\n"
        ));
    }

    #[test]
    fn devcpp_builds_a_project_of_one_c_file() {
        let app = find("devcpp").unwrap();
        let route = app.route.expect("Dev-C++'s route");
        let files = (route.files)();
        assert_eq!(files.iter().map(|(name, _)| *name).collect::<Vec<_>>(), ["route.dev", "route.c", "devcpp.ini"]);
        let text = |name: &str| String::from_utf8(files.iter().find(|(n, _)| *n == name).unwrap().1.clone()).unwrap();
        for (name, _) in &files {
            assert!(!text(name).replace("\r\n", "").contains('\n'), "{name} in CRLF");
        }
        // In lower case: gcc compiles a `.C` as C++.
        let project = text("route.dev");
        assert!(project.contains("\r\nUnitCount=1\r\n") && project.contains("\r\n[Unit1]\r\nFileName=route.c\r\n"));
        assert!(project.contains("\r\nIsCpp=0\r\n"), "a program in C");
        let config = text("devcpp.ini");
        assert!(config.starts_with("[Options]\r\n") && config.contains("\r\nFirst=0\r\n"), "its first start done");
        assert!(text("route.c").contains(r#"fopen("C:\\APPS\\RUN.TXT", "w")"#));
        let probe = probe_commands_for(app, false);
        assert!(probe.contains("route-step=start -c C:\\APPS C:\\APPS\\route.dev\r\n"), "configuration, project");
        assert!(probe.contains("route-step=child &Close => compile done\r\n"), "the compile's end");
        assert!(probe.contains("route-output=C:\\APPS\\RUN.TXT\r\n"));
    }

    #[test]
    fn openoffice_installs_its_package_without_an_interface_and_has_a_writer_route() {
        let app = find("openoffice").unwrap();
        let probe = probe_commands_for(app, false);
        // `/GUILEVEL` and `/PARAM1` go through `setup.exe` to `msiexec`:
        // no wizard on the screen, and the package's log for the probe.
        let install = r#"install="C:\APPS\Apache_OpenOffice_4.1.17_Win_x86_install_en-US.exe" /S /GUILEVEL=qn "#;
        assert!(probe.contains(&format!("{install}/PARAM1=\"/l*v C:\\APPS\\INSTALL.LOG\"\r\n")), "{probe}");
        assert!(probe.contains("\r\nlog=C:\\APPS\\INSTALL.LOG\r\n"));
        assert!(!probe.contains("visible="), "the log says why it fails");
        assert!(probe.contains("route=\"C:\\Program Files\\OpenOffice 4\\program\\soffice.exe\"\r\n"));
        assert!(probe.contains("route-step=start -writer -nofirststartwizard -norestore\r\n"), "Writer, no wizard");
        assert!(probe.contains("route-step=clipboard => copied\r\n"), "the text read back");
        // Saved under a bare name, in My Documents.
        assert!(probe.contains("route-output=C:\\Documents and Settings\\Administrator\\My Documents\\ROUTE.odt\r\n"));
        // The interactive image runs the installer as a person would.
        let interactive = probe_commands_for(app, true);
        assert!(interactive.contains("install=\"C:\\APPS\\Apache_OpenOffice_4.1.17_Win_x86_install_en-US.exe\"\r\n"));
    }

    #[test]
    fn the_steps_of_each_route_go_to_the_probe() {
        for app in APPS.iter().filter(|app| app.route.is_some_and(|route| !route.steps.is_empty())) {
            let route = app.route.unwrap();
            // In their order, one line each, as many as the probe takes.
            let text = probe_commands_for(app, false);
            let steps: Vec<&str> = text.lines().filter_map(|line| line.strip_prefix("route-step=")).collect();
            assert_eq!(steps, route.steps, "{}", app.id);
            assert!(steps.len() <= ROUTE_STEPS && steps.iter().all(|step| step.len() < 160), "{}", app.id);
            assert!(steps.first().is_some_and(|step| step.starts_with("start")), "{}", app.id);
            assert_eq!(steps.last(), Some(&"close"), "{}", app.id);
            // Each wait has a label, no label begins another: the
            // scenario's keys follow them.
            let starts_or_closes = |step: &&str| step.starts_with("start") || *step == "close";
            let labels: Vec<&str> =
                steps.iter().filter_map(|step| step.split_once(" => ").map(|(_, label)| label)).collect();
            assert_eq!(labels.len(), steps.iter().filter(|step| !starts_or_closes(step)).count(), "{}", app.id);
            assert!(
                labels.iter().all(|label| labels.iter().filter(|other| other.starts_with(label)).count() == 1),
                "{}",
                app.id
            );
        }
    }

    #[test]
    fn each_application_is_pinned_once() {
        for (i, app) in APPS.iter().enumerate() {
            assert_eq!(app.sha256.len(), 64, "{}", app.id);
            assert!(app.sha256.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()), "{}", app.id);
            assert!(app.url.starts_with("https://"), "{}: HTTPS only", app.id);
            assert!(app.program.starts_with(r"C:\"), "{}", app.id);
            assert!(app.size > 0 && app.free_mib > 0 && app.install_seconds > 0, "{}", app.id);
            assert!(APPS[i + 1..].iter().all(|other| other.id != app.id && other.sha256 != app.sha256), "{}", app.id);
        }
        assert_eq!(find("keepass").map(|app| app.file), Some("KeePass-1.18-Setup.exe"));
        assert!(find("KeePass").is_none(), "ids are exact");
    }

    #[test]
    fn the_applications_are_selected_by_id_in_the_order_of_the_bench() {
        let ids = |apps: Vec<&App>| apps.iter().map(|app| app.id).collect::<Vec<_>>();
        assert_eq!(select(&[]).unwrap().len(), APPS.len(), "all of them");
        let some = select(&["openoffice".into(), "7zip".into()]).unwrap();
        assert_eq!(ids(some), ["7zip", "openoffice"]);
        assert!(select(&["word".into()]).err().unwrap().contains("--app word: not an application of the bench"));
    }

    #[test]
    fn an_installer_is_checked_by_size_then_digest() {
        let app =
            App { size: 3, sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", ..APPS[0] };
        assert!(check(&app, b"abc").is_ok(), "the SHA-256 of `abc`");
        assert!(check(&app, b"abd").unwrap_err().contains("SHA-256"));
        assert!(check(&app, b"abcd").unwrap_err().contains("4 bytes, expected 3"));
    }

    #[test]
    fn the_probe_runs_each_kind_of_installer_silently() {
        let msi = probe_commands_for(find("7zip").unwrap(), false);
        assert!(msi.contains(
            r#"install="C:\WINDOWS\SYSTEM32\MSIEXEC.EXE" /i C:\APPS\7z920.msi /qn /l*v C:\APPS\INSTALL.LOG"#
        ));
        assert!(msi.contains(r"log=C:\APPS\INSTALL.LOG"));
        let nsis = probe_commands_for(find("notepadpp").unwrap(), false);
        assert!(nsis.contains(r#"install="C:\APPS\npp.7.9.2.Installer.exe" /S"#) && !nsis.contains("log="));
        assert!(nsis.contains("visible=\"C:\\APPS\\npp.7.9.2.Installer.exe\"\r\n"), "a failure shown");
        assert!(!msi.contains("visible="));
        let inno = probe_commands_for(find("keepass").unwrap(), false);
        assert!(inno.contains(r#"/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG="C:\APPS\INSTALL.LOG""#));
        assert!(inno
            .contains("timeout=300\r\nprogram=C:\\Program Files\\KeePass Password Safe\\KeePass.exe\r\nsettle=5\r\n"));
        assert!(probe_commands_for(find("sumatrapdf").unwrap(), false).contains(r#"-install.exe" /s"#));
    }

    #[test]
    fn a_stamped_installer_of_the_right_size_is_ready() {
        let root = std::env::temp_dir().join(format!("mino-apps-{}", std::process::id()));
        let ws = Workspace { root: root.clone(), target: root.join("target") };
        let app = find("keepass").unwrap();
        let folder = dir(&ws).join(app.id);
        fs::create_dir_all(&folder).unwrap();
        let path = folder.join(app.file);
        fs::write(&path, vec![0u8; app.size as usize]).unwrap();
        assert!(installer(&ws, app).is_none(), "not checked yet");
        mark_checked(app, &path).unwrap();
        assert_eq!(installer(&ws, app), Some(path.clone()));
        fs::write(&path, b"short").unwrap();
        assert!(installer(&ws, app).is_none(), "the size changed");
        fs::remove_dir_all(&root).unwrap();
    }
}
