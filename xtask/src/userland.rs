//! `cargo xtask fetch-userland` (02 §9.2, ADR-002): the userland of the
//! pinned ReactOS version.
//!
//! The release archive of ReactOS 0.4.16, `ReactOS-0.4.16-i386.zip`, comes
//! from SourceForge, which publishes its SHA-256; `curl` downloads it (std
//! has no HTTPS client), then its digest is checked. It holds one ISO 9660
//! image, whose system tree (`/reactos`, the `C:\ReactOS` of the live system,
//! its binaries and its `.inf` files) goes to `third_party/reactos/0.4.16/`.
//! Git ignores that directory: the binaries are ReactOS's, under its licences
//! (GNU GPL version 2 and others), and none of them enters the repository.

use std::fs;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use crate::iso9660::Iso;
use crate::sha256::{hex, Sha256};
use crate::{zip, Args, Result, Workspace};

pub const VERSION: &str = "0.4.16";
const ARCHIVE: &str = "ReactOS-0.4.16-i386.zip";
const URL: &str = "https://sourceforge.net/projects/reactos/files/ReactOS/0.4.16/ReactOS-0.4.16-i386.zip/download";
/// As SourceForge publishes it for the archive; the CI caches the archive
/// under it (.github/workflows/ci.yml).
const SHA256: &str = "e5851510cf5b79ef51a76b8155dd5ef7faca1155f44d0a1d41c35b77ece4ce2a";
/// The archive's one entry.
const IMAGE: &str = "ReactOS-0.4.16-i386.iso";
/// The tree taken out of the image, and where it goes.
const TREE: &str = "reactos";
/// Written last, with the archive's SHA-256: the userland is complete.
const STAMP: &str = ".fetched";

/// Where the userland goes.
pub fn dir(ws: &Workspace) -> PathBuf {
    ws.root.join("third_party").join("reactos").join(VERSION)
}

/// `ntdll.dll` of the fetched userland; `None` until `fetch-userland` ran.
pub fn ntdll(ws: &Workspace) -> Option<PathBuf> {
    system32_file(ws, "ntdll.dll")
}

/// The files of `system32` that every boot with the userland gets, with
/// their paths on the boot disk, under `WINDOWS/SYSTEM32` as on the system
/// volume (02 §9.1): ntdll, then the NLS tables (ANSI and OEM code pages,
/// Unicode case table) that each process maps, and that of code page 20127
/// (US-ASCII), which the C locale of `msvcrt` asks for (`GetCPInfo`, through
/// the file the SYSTEM hive names in `Nls\CodePage`), then `smss.exe`, which the
/// kernel starts with its `test-smss` feature (M4), the SYSTEM hive that
/// ReactOS generated, which the kernel mounts (until `tools/mkhive`,
/// ADR-012), the Win32 subsystem that `smss` starts (`csrss.exe` and its
/// server DLLs, M5), the language pack that `gdi32` loads when it starts
/// (`lpk.dll`, GdiInitializeLanguagePack), the [`KNOWN_DLLS`], the [`FONTS`]
/// of win32k in `WINDOWS/FONTS`, the [`INFS`] of `minoinit` in `WINDOWS/INF`,
/// and then every
/// DLL these programs
/// and DLLs import, directly or not ([`import_closure`]): the loader of ntdll
/// maps each import, and some of these have long names
/// (`advapi32_vista.dll`). `None` until `fetch-userland` ran.
pub fn boot_files(ws: &Workspace) -> Option<Vec<(PathBuf, String)>> {
    files_with(ws, &[])
}

/// [`boot_files`], with the shell: `explorer.exe` in `WINDOWS` and what it
/// imports (scenarios with `shell = explorer`).
pub fn shell_boot_files(ws: &Workspace) -> Option<Vec<(PathBuf, String)>> {
    files_with(ws, &SHELL_FILES)
}

/// [`boot_files`], with `windows_files` of the userland's Windows directory
/// in `WINDOWS`, and their imports.
fn files_with(ws: &Workspace, windows_files: &[&str]) -> Option<Vec<(PathBuf, String)>> {
    let mut files: Vec<String> = [
        "ntdll.dll",
        "c_1252.nls",
        "c_437.nls",
        "l_intl.nls",
        "c_20127.nls",
        // Les pages de code des apitests (SetupLocale : RtlGenerate8dot3Name,
        // les OemString/OemN — 850, 775, 932, 10000 ; IsDBCSLeadByteEx : les
        // pages DBCS 932, 936, 949, 950).
        "c_850.nls",
        "c_775.nls",
        "c_932.nls",
        "c_936.nls",
        "c_949.nls",
        "c_950.nls",
        "c_10000.nls",
        "smss.exe",
        "config/system",
        "config/software",
        "config/security",
        "config/sam",
        // The default user's hive, which minoinit.exe copies into the profile
        // of `Default User` (ADR-023).
        "config/default",
        "csrss.exe",
        "csrsrv.dll",
        "basesrv.dll",
        "winsrv.dll",
        "lpk.dll",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        // The EventLog service, the texts of its events and of the service
        // manager's, and the Event Viewer (M9).
        "eventlog.exe",
        "netevent.dll",
        "eventvwr.exe",
        // The services of `svchost -k DcomLaunch` (SOFTWARE's SvcHost key),
        // loaded by name: DcomLaunch, started at boot, and PlugPlay (the
        // user-mode PnP manager, which minoinit starts as syssetup does),
        // which setupapi calls by RPC (ADR-030).
        "svchost.exe",
        "dcomlaunch.dll",
        "umpnpmgr.dll",
        // winmm's driver (Drivers32 `wave`, from the Mino layer), loaded by
        // name: its mmixer talks to the kernel's KS filters (ADR-030).
        "wdmaud.drv",
        // winmm's wave mapper (Drivers32 `wavemapper`, in the pinned hives),
        // loaded by name: dsound opens waveOut through it (WAVE_MAPPED), and
        // it converts by ACM a format that a pin refuses. Without it, winmm
        // opens the output itself, for a format the pin takes.
        "msacm32.drv",
        // Loaded by name, out of the import closure: lsasrv's authentication
        // package (Lsa\Authentication Packages), winlogon's GINA.
        "msv1_0.dll",
        "msgina.dll",
        // The LSA client (LsaLogonUser), loaded by name by msgina and
        // winlogon for the logon (ADR-023).
        "secur32.dll",
        // What winlogon starts in the user's session once logged on
        // (Winlogon\Userinit), which then starts the shell.
        "userinit.exe",
        "kbdus.dll",
        "cmd.exe",
        "taskmgr.exe",
        "notepad.exe",
        "calc.exe",
        "winmine.exe",
        // comctl32's delay-loaded DLLs (OpenThemeData, PlaySound): GNU ld
        // leaves the PE's delay-import directory empty, so the closure
        // below cannot find them; without uxtheme, the delay-load helper
        // raises an exception in the WM_CREATE of the ListView, the
        // header, the tab control...
        "uxtheme.dll",
        "winmm.dll",
        // Loaded by name by the DirectSound test (`tests/native/dsound1.c`)
        // once PlugPlay answers: winmm, which dsound imports, loads
        // wdmaud.drv as it loads (`tests/native/plugplay.h`).
        "dsound.dll",
        // Loaded by name by kernel32 to check a DNS host name
        // (SetComputerNameExW: BaseVerifyDnsName, DnsValidateName_W).
        "dnsapi.dll",
        // Loaded by name by ws2_32 (Winsock's catalogs, `winsock_layer`):
        // msafd, the provider of sockets, which loads TCP/IP's helper
        // wshtcpip; mswsock, the provider of names, which reads the files of
        // `drivers/etc`; rasadhlp, when a name is not found (AutodialDLL).
        "msafd.dll",
        "wshtcpip.dll",
        "mswsock.dll",
        "rasadhlp.dll",
        // The DHCP client, a service of `svchost -k netsvcs` (the Mino layer),
        // loaded by name, and what shows and renews its leases.
        "dhcpcsvc.dll",
        "ipconfig.exe",
        // The DNS client, a service of `svchost -k NetworkService`.
        "dnsrslvr.dll",
        // Downloads a file by urlmon and wininet.
        "dwnl.exe",
        "drivers/etc/hosts",
        "drivers/etc/networks",
        "drivers/etc/protocol",
        "drivers/etc/services",
        // Loaded by name by advapi32 for the access lists it builds
        // (SetEntriesInAclW, GetNamedSecurityInfoW: ntmarta's AccRewrite*):
        // winlogon's logoff thread takes its security attributes from it, and
        // without them stops the logoff ("Failed to create Logoff security
        // descriptor").
        "ntmarta.dll",
        // Loaded by name by the DllRegisterServer of ReactOS's Wine DLLs
        // (`__wine_register_resources` of libwine: AtlCreateRegistrar runs
        // their registration scripts). Without it, minoinit's registrations
        // of ole32 (the proxies and stubs of OLE's interfaces), oleaut32
        // and urlmon failed with E_NOINTERFACE, and OleSetClipboard with
        // them.
        "atl100.dll",
        // Loaded by name by urlmon's DllRegisterServer (`register_inf`:
        // RegInstall of its INF), which calls RegInstall without checking
        // that advpack loaded: without it, minoinit dies at address 0.
        "advpack.dll",
        // COM servers in other processes (CLSCTX_LOCAL_SERVER): RpcSs, which
        // services.exe starts at boot (the class objects that processes
        // serve); actxprxy, which minoinit registers (the proxy and stub of
        // IServiceProvider, through which combase hands a class object to
        // RpcSs); OLE Automation's type libraries, which minoinit registers
        // (HKCR\TypeLib, where oleaut32 finds stdole32 when another type
        // library imports it). InstallShield's engine needs all of them.
        "rpcss.exe",
        "actxprxy.dll",
        "stdole2.tlb",
        "stdole32.tlb",
        // DirectX's COM servers, which minoinit registers and programs create
        // by their class: DirectDraw and DirectSound are here already (the
        // imports of dxdiagn and dsound). A game's setup asks DxDiag for the
        // version of DirectX; DxDiag lists the DirectShow filters (devenum,
        // quartz) and reads the processor's name by WMI (wbemprox).
        "devenum.dll",
        "dinput.dll",
        "dinput8.dll",
        "dxdiagn.dll",
        "quartz.dll",
        "wbem/wbemprox.dll",
        // The Display panel (M6): `rundll32 shell32.dll,Control_RunDLL
        // desk.cpl`, which `control desk.cpl` starts; shell32 loads the
        // applet by name.
        "control.exe",
        "rundll32.exe",
        "desk.cpl",
        // The names of the Appearance page's schemes and sizes, which the
        // default profile gives as strings of this DLL. Without it, the page
        // shows a scheme's old name in the place of its size (« Normal »).
        "themeui.dll",
        // The screen savers, which the panel lists by looking for *.scr in
        // system32, and winlogon starts. ReactOS's others draw by OpenGL
        // (3dtext, butterflies, cylfrac, ssstars): opengl32 and glu32 would
        // come with them.
        "blankscr.scr",
        "circles.scr",
        "logon.scr",
        "matrix.scr",
        "mazescr.scr",
        "starfield.scr",
        // The folder « Network Connections », which minoinit registers, and the
        // components of a connection with their settings (TCP/IP), which it
        // registers too.
        "netshell.dll",
        "netcfgx.dll",
        // The icons beside the clock, and netshell's list of the connections
        // whose status can be shown.
        "stobject.dll",
    ]
    .into_iter()
    .map(String::from)
    .chain(KNOWN_DLLS.iter().map(|dll| format!("{dll}.dll")))
    .collect();
    // The programs of `WINDOWS` import from system32 like the others.
    let closure_roots: Vec<String> = files.iter().cloned().chain(windows_files.iter().map(|f| f.to_string())).collect();
    let (imported, missing) = import_closure(&closure_roots, |file| {
        let path = system32_file(ws, file).or_else(|| windows_file(ws, file))?;
        let bytes = fs::read(&path).ok()?;
        let pe = pe::Pe32::parse(&bytes).ok()?;
        Some(pe.imports().map(|import| import.dll_name().to_ascii_lowercase()).collect())
    });
    for dll in &missing {
        eprintln!("xtask: {dll}, imported on the boot disk, is not in the userland's system32");
    }
    files.extend(imported);
    let system32 = files
        .into_iter()
        .map(|file| system32_file(ws, &file).map(|path| (path, format!("{SYSTEM32}/{}", file.to_ascii_uppercase()))));
    let windows = windows_files
        .iter()
        .map(|file| windows_file(ws, file).map(|path| (path, format!("{WINDOWS_DIR}/{}", file.to_ascii_uppercase()))));
    let fonts = FONTS
        .iter()
        .map(|font| fonts_file(ws, font).map(|path| (path, format!("{FONTS_DIR}/{}", font.to_ascii_uppercase()))));
    let infs = INFS.iter().map(|inf| windows_file(ws, &format!("inf/{inf}")).map(|path| (path, inf_path(inf))));
    system32.chain(windows).chain(fonts).chain(infs).collect()
}

/// The INF files of the boot disk, in `WINDOWS/INF` (`%SystemRoot%\inf`):
/// `defltwk.inf`, the security defaults of a workstation, whose `[Privilege
/// Rights]` minoinit gives to the accounts (syssetup's InstallSecurity).
const INFS: [&str; 1] = ["defltwk.inf"];

/// The path of the INF file `name` on the boot disk.
fn inf_path(name: &str) -> String {
    format!("{WINDOWS_DIR}/INF/{}", name.to_ascii_uppercase())
}

/// Every file of the fetched userland's tree, with its path on a system disk
/// under `WINDOWS`, but those of `files` (compared without case, which keep
/// their copy: the hives under the Mino layer), of `Fonts` (win32k installs
/// each font of `\SystemRoot\Fonts` at boot: the boot disk's [`FONTS`]
/// only) and of `system32/config` (the hives of [`boot_files`]): what a
/// ReactOS installation holds, for the applications of the M7 bench, which
/// import DLLs no boot program does. `None` until `fetch-userland` ran.
pub fn whole_tree(ws: &Workspace, files: &[(PathBuf, String)]) -> Option<Vec<(PathBuf, String)>> {
    let root = system32_file(ws, "ntdll.dll")?.parent()?.parent()?.to_path_buf();
    let have: std::collections::BTreeSet<String> = files.iter().map(|(_, fat)| fat.to_ascii_uppercase()).collect();
    let mut found = Vec::new();
    let mut pending = vec![root.clone()];
    while let Some(dir) = pending.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir).ok()?.filter_map(|e| e.ok()).map(|e| e.path()).collect();
        entries.sort();
        for path in entries {
            let relative = path.strip_prefix(&root).ok()?.to_string_lossy().replace('\\', "/");
            let upper = relative.to_ascii_uppercase();
            if upper == "FONTS" || upper == "SYSTEM32/CONFIG" {
                continue;
            }
            if path.is_dir() {
                pending.push(path);
            } else {
                let fat = format!("{WINDOWS_DIR}/{relative}");
                if !have.contains(&fat.to_ascii_uppercase()) {
                    found.push((path, fat));
                }
            }
        }
    }
    Some(found)
}

/// The Windows directory on the boot disk (`%SystemRoot%`).
const WINDOWS_DIR: &str = "WINDOWS";

/// The shell, in the fetched userland's Windows directory, which userinit
/// starts from `%SystemRoot%` (`Winlogon\Shell`, M6), and what the
/// Background page of its Display panel needs (`docs/compat/m6-affichage.md`):
/// - `windowscodecs.dll`, by which gdiplus reads a JPEG or a PNG; it is a
///   delayed import, which [`import_closure`] does not follow;
/// - three of ReactOS's wallpapers, in the directory that the hive names
///   (`WallPaperDir`): two in the public domain (CC0-1.0), Mizu under
///   CC-BY-SA-4.0. Their licences are in its README, which goes with them.
///   Those under a licence that forbids commercial use stay out.
///
/// What its Appearance page needs, for the visual styles:
/// - ReactOS's four styles, in the directory where the panel looks for them.
///   Each carries its licence in its version resource: GPL 2.0 for Lautus,
///   Lunar and Mizu, GPL 3.0 for Modern;
/// - version 6 of `comctl32`, whose controls a style draws (the Start button,
///   push buttons, edit controls), side by side with version 5.82: a program
///   whose manifest asks for it, as explorer's and the panel's do, finds it by
///   its manifest. Both versions go together: `comctl32` looks for the two when
///   it starts, and with one alone, a program without a manifest registers the
///   classes of 5.82 again and again until its stack overflows.
///
/// The System panel, whose Hardware page opens the Device Manager
/// (`docs/compat/m9-materiel.md`).
const SHELL_FILES: [&str; 16] = [
    "explorer.exe",
    "system32/sysdm.cpl",
    "system32/devmgmt.exe",
    "system32/windowscodecs.dll",
    "Web/Wallpaper/Grass.jpg",
    "Web/Wallpaper/Polarlicht.jpg",
    "Web/Wallpaper/Mizu.png",
    "Web/Wallpaper/README.txt",
    "Resources/Themes/Lautus/lautus.msstyles",
    "Resources/Themes/Lunar/lunar.msstyles",
    "Resources/Themes/Mizu/mizu.msstyles",
    "Resources/Themes/Modern/modern.msstyles",
    "winsxs/manifests/x86_microsoft.windows.common-controls_6595b64144ccf1df_5.82.2600.2982_none_deadbeef.manifest",
    "winsxs/x86_microsoft.windows.common-controls_6595b64144ccf1df_5.82.2600.2982_none_deadbeef/comctl32.dll",
    "winsxs/manifests/x86_microsoft.windows.common-controls_6595b64144ccf1df_6.0.2600.2982_none_deadbeef.manifest",
    "winsxs/x86_microsoft.windows.common-controls_6595b64144ccf1df_6.0.2600.2982_none_deadbeef/comctl32.dll",
];

/// The file `name` of the fetched userland's Windows directory (the parent
/// of `system32`); `None` until `fetch-userland` ran, or without it.
fn windows_file(ws: &Workspace, name: &str) -> Option<PathBuf> {
    let file = system32_file(ws, "ntdll.dll")?.parent()?.parent()?.join(name);
    file.is_file().then_some(file)
}

/// The component INF of TCP/IP, which ReactOS's setup installs (netcfgx,
/// `MS_TCPIP`); the pinned hives, of a live CD, do not have its values.
const TCPIP_INF: &str = "nettcpip.inf";

/// Its sections of registry values that Winsock reads, each with the key its
/// `HKR` lines go to: the catalogs of protocols and name spaces and TCP/IP's
/// helper DLL (`HKR` is there the network component's: [`TCPIP_COMPONENT`]); the
/// parameters of the Tcpip service, among them the directory of
/// `hosts` and `services`.
const TCPIP_SECTIONS: [(&str, Option<&str>); 3] = [
    ("TCPIP_AddReg_Global.NT", None),
    ("tcpip_AddReg_Parameters", Some(TCPIP_SERVICE)),
    ("tcpip_AddReg", Some(TCPIP_SERVICE)),
];
const TCPIP_SERVICE: &str = "SYSTEM\\CurrentControlSet\\Services\\Tcpip";
/// The component that [`TCPIP_INF`] installs, and the GUID of its instance under
/// `Control\Network`, which an installation draws at random: the properties of a
/// connection list it, and it opens the settings of TCP/IP.
const TCPIP_COMPONENT: (&str, &str) = ("MS_TCPIP", "{4D494E4F-0000-0000-0000-000000000003}");

/// The values of [`TCPIP_SECTIONS`], read from the fetched userland each
/// time: nothing of them is copied in this repository.
fn winsock_layer(ws: &Workspace) -> Result<mkhive::Layer> {
    let name = TCPIP_INF;
    let file = windows_file(ws, &format!("inf/{name}")).ok_or_else(|| format!("{name}: not in the userland"))?;
    let read = || -> Result<mkhive::Layer> {
        let text = mkhive::decode(&fs::read(&file).map_err(|e| e.to_string())?)?;
        let mut layer = mkhive::Layer::default();
        for (section, own_key) in TCPIP_SECTIONS {
            layer.add.extend(mkhive::parse_section(&text, section, own_key)?.add);
        }
        let (component, instance) = TCPIP_COMPONENT;
        layer.add.extend(mkhive::setup::component(&text, name, component, instance)?.add);
        // Without a provider, socket() fails before it asks the kernel.
        let provides = |entry: &mkhive::Entry| entry.path.contains("\\Protocol_Catalog9\\Catalog_Entries\\");
        layer.add.iter().any(provides).then_some(layer).ok_or_else(|| "no protocol in Winsock's catalog".into())
    };
    read().map_err(|e| format!("{}: {e}", file.display()))
}

/// The INF files of the device setup classes that the kernel puts devices in
/// (`io_manager::devices`): MEDIA, CDROM, Processor, DiskDrive, Display, hdc,
/// Keyboard, System, Mouse, Net, SCSIAdapter, Unknown and USB.
const CLASS_INFS: [&str; 13] = [
    "audio.inf",
    "cdrom.inf",
    "cpu.inf",
    "disk.inf",
    "display.inf",
    "hdc.inf",
    "keyboard.inf",
    "machine.inf",
    "msmouse.inf",
    "NET_NIC.inf",
    "scsi.inf",
    "unknown.inf",
    "usbport.inf",
];

/// The names and the icons of the device setup classes ([`mkhive::setup::class`]),
/// which the Device Manager shows, read from the fetched userland each time.
fn class_layer(ws: &Workspace) -> Result<mkhive::Layer> {
    let mut layer = mkhive::Layer::default();
    for name in CLASS_INFS {
        let file = windows_file(ws, &format!("inf/{name}")).ok_or_else(|| format!("{name}: not in the userland"))?;
        let text = mkhive::decode(&fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?);
        let class = text.and_then(|text| mkhive::setup::class(&text));
        layer.add.extend(class.map_err(|e| format!("{}: {e}", file.display()))?.add);
    }
    Ok(layer)
}

/// The hives of the boot disk under three layers: Winsock's values
/// ([`winsock_layer`]), the device setup classes ([`class_layer`]), then the
/// Mino layer (ADR-023, `tools/mkhive/mino.inf`), whose values win; its
/// deletions come before them, so they reach the pinned hive only. Each hive they change is read
/// from `files`, changed by `mkhive`, written to `target/xtask/hives/`, and
/// the boot disk takes that copy in place of the pinned hive.
pub fn layer_hives(ws: &Workspace, files: &mut [(PathBuf, String)]) -> Result<()> {
    let mino = mkhive::parse(mkhive::MINO_LAYER).map_err(|e| format!("tools/mkhive/mino.inf: {e}"))?;
    let mut layer = winsock_layer(ws)?;
    layer.add.extend(class_layer(ws)?.add);
    layer.delete.extend(mino.delete);
    layer.add.extend(mino.add);
    let out = ws.target.join("xtask").join("hives");
    fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    for hive in layer.hives() {
        let upper = hive.file_name().to_ascii_uppercase();
        let name = format!("{SYSTEM32}/CONFIG/{upper}");
        let entry = files
            .iter_mut()
            .find(|(_, fat)| *fat == name)
            .ok_or_else(|| format!("{name}: not on the boot disk, for the Mino layer"))?;
        let base = fs::read(&entry.0).map_err(|e| format!("{}: {e}", entry.0.display()))?;
        let header = format!("\\SystemRoot\\System32\\Config\\{upper}");
        let layered = mkhive::layered(hive, &base, &layer, &header)?;
        let path = out.join(&upper);
        fs::write(&path, layered).map_err(|e| format!("{}: {e}", path.display()))?;
        entry.0 = path;
    }
    Ok(())
}

/// Mino's own visual style, « Sillage » (`tools/mktheme`), beside ReactOS's
/// in [`SHELL_FILES`], as `HOST:FAT_PATH`: drawn and assembled again for each
/// disk, in `target/xtask/`.
pub fn mino_style(ws: &Workspace) -> Result<String> {
    let path = ws.target.join("xtask").join("sillage.msstyles");
    fs::create_dir_all(ws.target.join("xtask")).map_err(|e| format!("{}: {e}", ws.target.display()))?;
    fs::write(&path, mktheme::sillage()).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(format!("{}:{}", path.display(), mktheme::PATH))
}

/// `files` (`HOST:FAT_PATH`, every file of one disk) with a SYSTEM hive that
/// starts automatically only the services whose files that disk has
/// ([`mkhive::services`]): written to `out`, it takes the place of the
/// disk's. A disk with the whole tree of ReactOS keeps its hive, and so does
/// one without a SYSTEM hive.
pub fn start_present_services(files: &[String], out: &Path) -> Result<Vec<String>> {
    let mut files = files.to_vec();
    let suffix = format!(":{SYSTEM32}/CONFIG/SYSTEM");
    let Some(index) = files.iter().position(|file| file.ends_with(&suffix)) else { return Ok(files) };
    let host = files[index].strip_suffix(&suffix).expect("the matching suffix");
    let hive = fs::read(host).map_err(|e| format!("{host}: {e}"))?;
    let on_disk: std::collections::BTreeSet<String> =
        files.iter().filter_map(|file| file.rsplit_once(':')).map(|(_, fat)| fat.to_ascii_uppercase()).collect();
    let present = |file: &str| on_disk.contains(&format!("{WINDOWS_DIR}/{}", file.replace('\\', "/")));
    let layer = mkhive::services::without_their_file(&mkhive::tree(mkhive::Hive::System, &hive)?, present);
    if !layer.add.is_empty() {
        let hive = mkhive::layered(mkhive::Hive::System, &hive, &layer, "\\SystemRoot\\System32\\Config\\SYSTEM")?;
        fs::write(out, hive).map_err(|e| format!("{}: {e}", out.display()))?;
        files[index] = format!("{}{suffix}", out.display());
    }
    Ok(files)
}

/// The fonts directory on the boot disk (`\SystemRoot\Fonts`).
const FONTS_DIR: &str = "WINDOWS/FONTS";

/// The fonts of the boot disk, which win32k installs (ADR-013,
/// `win32k::font`): Tahoma and Tahoma Bold for the captions, Marlett for the
/// caption buttons; VGA (the default font of the console's code page 437),
/// Lucida Console (FontSubstitutes' Terminal) and Courier New (Courier) for
/// consrv.
const FONTS: [&str; 6] = ["tahoma.ttf", "tahomabd.ttf", "Marlett.ttf", "UniVGA16.ttf", "lucon.ttf", "cour.ttf"];

/// The font `name` of the fetched userland's `Fonts`; `None` until
/// `fetch-userland` ran, or without it.
fn fonts_file(ws: &Workspace, name: &str) -> Option<PathBuf> {
    let file = system32_file(ws, "ntdll.dll")?.parent()?.parent()?.join("Fonts").join(name);
    file.is_file().then_some(file)
}

/// The DLLs that the programs and DLLs among `files` (`.exe`, `.dll`, and
/// `.cpl` and `.drv`, DLLs too: a control panel, a driver of winmm) import, directly or not, and that are not among them, in the order they
/// are found; then those of them `imports_of` cannot read (missing). Names
/// compare without case; `imports_of(name)` gives the imports of a file of
/// `system32`. Delay-load imports are not followed: the loader maps them
/// only when they are called (none is in this closure).
pub fn import_closure(
    files: &[String],
    imports_of: impl Fn(&str) -> Option<Vec<String>>,
) -> (Vec<String>, Vec<String>) {
    let is_image =
        |file: &str| [".exe", ".dll", ".cpl", ".drv", ".scr"].iter().any(|extension| file.ends_with(extension));
    let mut known: std::collections::BTreeSet<String> = files.iter().map(|file| file.to_ascii_lowercase()).collect();
    let mut pending: Vec<String> = files.iter().filter(|file| is_image(file)).cloned().collect();
    let (mut added, mut missing) = (Vec::new(), Vec::new());
    let mut at = 0;
    while at < pending.len() {
        let file = pending[at].clone();
        at += 1;
        let Some(imports) = imports_of(&file) else {
            missing.push(file);
            continue;
        };
        for dll in imports {
            let dll = dll.to_ascii_lowercase();
            if known.insert(dll.clone()) {
                added.push(dll.clone());
                pending.push(dll);
            }
        }
    }
    added.retain(|dll| !missing.contains(dll));
    (added, missing)
}

/// The DLLs of the userland's system32 that the test programs among `files`
/// (`HOST:FAT_PATH`, at the root of the disk: `tests/native`) import,
/// directly or not, and that the disk does not have yet, as `HOST:FAT_PATH`
/// entries in [`SYSTEM32`]. The userland's own closure (`boot_files`) starts
/// from its programs only; a probe that imports more (the Direct3D probe of
/// M8: d3d9, then d3dwine and opengl32) brings its DLLs this way, and the
/// other scenarios' disks stay as they were.
pub fn program_imports(ws: &Workspace, files: &[String]) -> Vec<String> {
    let entries: Vec<(&str, &str)> = files.iter().filter_map(|file| file.rsplit_once(':')).collect();
    let programs: Vec<(String, PathBuf)> = entries
        .iter()
        .filter(|(_, fat)| !fat.contains('/') && fat.to_ascii_lowercase().ends_with(".exe"))
        .map(|(host, fat)| (fat.to_ascii_lowercase(), PathBuf::from(host)))
        .collect();
    let present: Vec<String> =
        entries.iter().map(|(_, fat)| fat.rsplit('/').next().unwrap_or(fat).to_ascii_lowercase()).collect();
    let read_imports = |path: &Path| -> Option<Vec<String>> {
        let bytes = fs::read(path).ok()?;
        let pe = pe::Pe32::parse(&bytes).ok()?;
        Some(pe.imports().map(|import| import.dll_name().to_ascii_lowercase()).collect())
    };
    let (added, missing) = import_closure(&present, |file| match programs.iter().find(|(name, _)| name == file) {
        Some((_, host)) => read_imports(host),
        None => system32_file(ws, file).and_then(|path| read_imports(&path)),
    });
    for dll in missing.iter().filter(|dll| !present.contains(dll)) {
        eprintln!("xtask: {dll}, imported by a test program, is not in the userland's system32");
    }
    added
        .into_iter()
        .filter_map(|dll| {
            system32_file(ws, &dll).map(|path| format!("{}:{SYSTEM32}/{}", path.display(), dll.to_ascii_uppercase()))
        })
        .collect()
}

/// The system directory on the boot disk.
const SYSTEM32: &str = "WINDOWS/SYSTEM32";

/// The `KnownDLLs` of the pinned SYSTEM hive (`Session Manager\KnownDLLs`),
/// without their `.dll`: `smss` opens each one in `DllDirectory`
/// (`%SystemRoot%\system32`) and makes a section of it in `\KnownDlls` (M4).
const KNOWN_DLLS: [&str; 21] = [
    "advapi32", "comdlg32", "gdi32", "imagehlp", "kernel32", "lz32", "msvcrt", "ole32", "oleaut32", "olecli32",
    "olesvr32", "olethk32", "rpcrt4", "setupapi", "shell32", "url", "urlmon", "user32", "version", "wininet",
    "wldap32",
];

/// The file `name` of the fetched `system32`; `None` until `fetch-userland`
/// ran, or without it.
pub(crate) fn system32_file(ws: &Workspace, name: &str) -> Option<PathBuf> {
    let dir = dir(ws);
    let complete = fs::read_to_string(dir.join(STAMP)).is_ok_and(|s| s.trim() == SHA256);
    let file = dir.join(TREE).join("system32").join(name);
    (complete && file.is_file()).then_some(file)
}

/// `fetch-userland [--archive FILE] [--force]`: downloads (or takes FILE),
/// checks and unpacks the pinned archive, unless already done.
pub fn fetch(ws: &Workspace, mut args: Args) -> Result<()> {
    let given = args.value("--archive")?.map(PathBuf::from);
    let force = args.flag("--force");
    args.finish()?;

    let dest = dir(ws);
    if !force && ntdll(ws).is_some() {
        println!("xtask: ReactOS {VERSION} userland already in {}", dest.display());
        return Ok(());
    }
    fs::create_dir_all(&dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    let _ = fs::remove_file(dest.join(STAMP));

    let archive_path = given.unwrap_or_else(|| dest.join(ARCHIVE));
    let started = Instant::now();
    let mut archive = fs::read(&archive_path).ok().filter(|a| digest(a) == SHA256);
    if archive.is_none() {
        if archive_path != dest.join(ARCHIVE) {
            return Err(format!("{}: missing, or not the pinned archive (SHA-256 {SHA256})", archive_path.display()));
        }
        download(URL, &archive_path)?;
        let downloaded = fs::read(&archive_path).map_err(|e| format!("{}: {e}", archive_path.display()))?;
        let got = digest(&downloaded);
        if got != SHA256 {
            let _ = fs::remove_file(&archive_path);
            return Err(format!("{ARCHIVE}: SHA-256 {got}, expected {SHA256}: download refused"));
        }
        archive = Some(downloaded);
    }
    let archive = archive.expect("checked above");
    println!("xtask: {ARCHIVE}: SHA-256 checked");

    let entries = zip::entries(&archive)?;
    let entry = entries.iter().find(|e| e.name == IMAGE).ok_or_else(|| format!("{ARCHIVE}: no {IMAGE}"))?;
    let image_path = dest.join(format!("{IMAGE}.part"));
    let image = fs::File::create(&image_path).map_err(|e| format!("{}: {e}", image_path.display()))?;
    let mut sink = BufWriter::new(image);
    zip::extract(&archive, entry, &mut sink)?;
    sink.flush().map_err(|e| format!("{}: {e}", image_path.display()))?;
    drop(sink);
    drop(archive);
    println!("xtask: {IMAGE}: {} bytes, CRC-32 checked", entry.size);

    let tree = dest.join(TREE);
    if tree.exists() {
        fs::remove_dir_all(&tree).map_err(|e| format!("{}: {e}", tree.display()))?;
    }
    let image = fs::File::open(&image_path).map_err(|e| format!("{}: {e}", image_path.display()))?;
    let mut iso = Iso::open(std::io::BufReader::new(image))?;
    let root = iso.lookup(TREE)?;
    let (files, bytes) = iso.extract_tree(&root, &tree)?;
    drop(iso);
    fs::remove_file(&image_path).map_err(|e| format!("{}: {e}", image_path.display()))?;

    let ntdll = tree.join("system32").join("ntdll.dll");
    if !ntdll.is_file() {
        return Err(format!("{IMAGE}: no /{TREE}/system32/ntdll.dll"));
    }
    fs::write(dest.join(STAMP), format!("{SHA256}\n")).map_err(|e| format!("{}: {e}", dest.display()))?;
    println!(
        "xtask: ReactOS {VERSION} userland in {}: {files} files, {} MiB, in {:.0} s",
        tree.display(),
        bytes >> 20,
        started.elapsed().as_secs_f64()
    );
    Ok(())
}

pub(crate) fn digest(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex(&h.finish())
}

/// Downloads `url` to `to` with curl, through a `.part` file.
pub(crate) fn download(url: &str, to: &Path) -> Result<()> {
    println!("xtask: downloading {url}");
    let part = to.with_extension("part");
    let status = Command::new("curl")
        .args(["--fail", "--location", "--retry", "3", "--proto", "=https", "--proto-redir", "=https", "--output"])
        .arg(&part)
        .arg(url)
        .status()
        .map_err(|e| format!("cannot run curl ({e}): download {url} yourself, then pass it with --archive FILE"))?;
    if !status.success() {
        let _ = fs::remove_file(&part);
        return Err(format!("curl failed ({status}) on {url}"));
    }
    fs::rename(&part, to).map_err(|e| format!("{}: {e}", to.display()))
}

#[cfg(test)]
mod closure_tests {
    use super::*;

    fn imports(file: &str) -> Option<Vec<String>> {
        let list: &[&str] = match file {
            "csrss.exe" => &["ntdll.dll", "CSRSRV.dll"],
            "csrsrv.dll" => &["ntdll.dll"],
            "winsrv.dll" => &["user32.dll", "kernel32.dll"],
            "user32.dll" => &["advapi32.dll", "gdi32.dll"],
            "advapi32.dll" => &["rpcrt4.dll"],
            "rpcrt4.dll" => &["advapi32_vista.dll", "ws2_32.dll", "advapi32.dll"],
            "ws2_32.dll" => &["gone.dll"],
            "gone.dll" => return None,
            _ => &[],
        };
        Some(list.iter().map(|dll| dll.to_string()).collect())
    }

    #[test]
    fn the_closure_follows_imports_to_the_end() {
        let files: Vec<String> =
            ["ntdll.dll", "c_1252.nls", "csrss.exe", "csrsrv.dll", "winsrv.dll", "user32.dll", "kernel32.dll"]
                .iter()
                .map(|f| f.to_string())
                .collect();
        let (added, missing) = import_closure(&files, imports);
        assert_eq!(added, ["advapi32.dll", "gdi32.dll", "rpcrt4.dll", "advapi32_vista.dll", "ws2_32.dll"]);
        assert_eq!(missing, ["gone.dll"], "imported but not in system32");
    }

    #[test]
    fn a_driver_of_winmm_is_followed() {
        // wdmaud.drv imports ksuser.dll, which no other file of the disk
        // imports: without it, winmm cannot load its driver.
        let imports = |file: &str| match file {
            "wdmaud.drv" => Some(vec!["ksuser.dll".to_string()]),
            _ => Some(Vec::new()),
        };
        let (added, missing) = import_closure(&["wdmaud.drv".to_string()], imports);
        assert_eq!(added, ["ksuser.dll"]);
        assert!(missing.is_empty());
    }

    #[test]
    fn a_screen_saver_is_followed() {
        // Only winlogon and the Display panel start one, by its name.
        let imports = |file: &str| match file {
            "mazescr.scr" => Some(vec!["comctl32.dll".to_string()]),
            _ => Some(Vec::new()),
        };
        let (added, missing) = import_closure(&["mazescr.scr".to_string()], imports);
        assert_eq!(added, ["comctl32.dll"]);
        assert!(missing.is_empty());
    }

    /// Each disk gets the services it has the files of: the same hive goes
    /// to a small disk and to one with the whole tree of ReactOS.
    #[test]
    fn a_disk_starts_only_the_services_it_has_the_files_of() {
        let dir = std::env::temp_dir().join(format!("mino-services-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mut layer = String::from("[AddReg]\n");
        for (name, dll) in [("Themes", "shsvcs.dll"), ("DHCP", "dhcpcsvc.dll")] {
            let key = format!("HKLM,\"SYSTEM\\CurrentControlSet\\Services\\{name}");
            layer += &format!("{key}\",\"Type\",0x00010001,0x20\n{key}\",\"Start\",0x00010001,2\n");
            layer += &format!("{key}\",\"ImagePath\",0x00020000,\"%SystemRoot%\\system32\\svchost.exe -k netsvcs\"\n");
            layer += &format!("{key}\\Parameters\",\"ServiceDll\",0x00020000,\"%SystemRoot%\\system32\\{dll}\"\n");
        }
        let mut hives = std::collections::BTreeMap::from([(mkhive::Hive::System, mkhive::KeyNode::new("SYSTEM"))]);
        mkhive::apply(&mkhive::parse(&layer).unwrap(), &mut hives).unwrap();
        let hive = dir.join("SYSTEM");
        fs::write(&hive, mkhive::build(&hives[&mkhive::Hive::System], "SYSTEM")).unwrap();

        let on_disk = |file: &str| format!("C:\\src\\{file}:WINDOWS/SYSTEM32/{file}");
        let mut files = vec![on_disk("SVCHOST.EXE"), format!("{}:WINDOWS/SYSTEM32/CONFIG/SYSTEM", hive.display())];
        files.push(on_disk("DHCPCSVC.DLL"));
        let out = dir.join("small");
        let small = start_present_services(&files, &out).unwrap();
        assert_eq!(small[1], format!("{}:WINDOWS/SYSTEM32/CONFIG/SYSTEM", out.display()));
        assert_eq!((&small[0], &small[2]), (&files[0], &files[2]), "the other files stay");
        let start = |tree: &mkhive::KeyNode, name: &str| {
            mkhive::value(tree, &format!("ControlSet001\\Services\\{name}"), "Start").unwrap().data[0]
        };
        let tree = mkhive::tree(mkhive::Hive::System, &fs::read(&out).unwrap()).unwrap();
        assert_eq!((start(&tree, "Themes"), start(&tree, "DHCP")), (3, 2));

        // The whole tree has the file (its names keep their case).
        files.push("C:\\src\\shsvcs.dll:WINDOWS/system32/shsvcs.dll".into());
        let whole = dir.join("whole");
        assert_eq!(start_present_services(&files, &whole).unwrap(), files);
        assert!(!whole.exists());
        // A disk without the userland has no hive.
        assert_eq!(start_present_services(&files[..1], &whole).unwrap(), files[..1]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_without_imports_adds_nothing() {
        let (added, missing) = import_closure(&["config/system".to_string()], |_| panic!("not an image"));
        assert!(added.is_empty() && missing.is_empty());
    }
}
