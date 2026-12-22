//! Ghost Recon (2001) from the maintainer's CD (`docs/compat/ghost-recon.md`),
//! the European English release of October 2001, protected by SafeDisc v2.
//! The CD is the maintainer's own: nothing of it is in Git, nothing is
//! downloaded. `cargo xtask fetch-ghost-recon --from DIR` (or
//! `MINO_GHOST_RECON_CD=DIR`) takes its files from a directory where they
//! were copied from the CD, checks each one against its pin (its size, its
//! SHA-256) and copies it into `third_party/ghost-recon/` (not in Git). A
//! scenario with `requires = ghost-recon` puts them in `C:\GRECON` of a
//! system disk with the whole ReactOS tree and room for the installation;
//! without them, it is skipped.
//!
//! Two directories of the CD stay out, as no Microsoft binary goes on a disk
//! xtask builds (`CLAUDE.md`, rule 1): `directx8\`, the DirectX 8.0
//! redistributable, and `ubicom\`, the installer of the ubi.com client, whose
//! cabinet holds Microsoft's C and C++ runtimes, MFC and ATL. `data2.cab`
//! goes as it is, though the game's files in it may hold Microsoft libraries
//! (a `dbghelp.dll`, which the bench puts away before the game's first
//! start): the maintainer confirmed it on 2026-12-12, as
//! for OpenOffice's installer and its `vcredist_x86.exe` in the bench of the
//! M7; these are the maintainer's files, on a test disk built on their
//! machine, never in Git nor in a published image. Nothing is changed in the
//! files that go: SafeDisc is not worked around (`docs/compat/ghost-recon.md`).

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::sha256::{hex, Sha256};
use crate::{Args, Result, Workspace};

/// A file of the CD, pinned.
pub struct CdFile {
    /// Its path on the CD, `/` between directories, as the CD names it.
    pub path: &'static str,
    pub size: u64,
    pub sha256: &'static str,
}

const fn pin(path: &'static str, size: u64, sha256: &'static str) -> CdFile {
    CdFile { path, size, sha256 }
}

/// The files that go to the disk: the whole CD but [`LEFT_OUT`]. The
/// installer is InstallShield 6.30 (`Setup.exe`, `ikernel.ex_`, its script
/// `Setup.inx`, its cabinets `data1` and `data2`); SafeDisc v2 shows in the
/// protected `GhostRecon.exe` (its `stxt371` and `stxt774` sections), the
/// installer copying it from the CD's root, and in `00000001.TMP`,
/// `drvmgt.dll` and `secdrv.sys` (Macrovision's).
pub const CD_FILES: &[CdFile] = &[
    pin("00000001.TMP", 2_048, "4468f13f25ba4bffa3351a31fd0250d56f169560424898d6d7b6f56c55a7807c"),
    pin("00000409.016", 153_720, "0879c1291af1031e6aabe4b7162bbba7f786d17c6810654f4d557c92b81e7faa"),
    pin("00000409.256", 308_276, "26571e515efee3445b57417e4d7f1ccf48c7c672eee36c722f7b9a1c7a0967a7"),
    pin("Autorun.inf", 53, "3ef247051366ca6c866571c1f9b1cad823aa6d87f7ff19a0456b5cb25666c27a"),
    pin("Autorun/AutoRun.bmp", 875_752, "2f59f028cf65545b801a61479eafbd6bed699b54fd4da3efc850a9c446d4b58c"),
    pin("Autorun/AutoRun.exe", 86_016, "c78fd91164c4f7bacd227d252babff4a3c4aaaa6c35a8c355bc930b3af584b60"),
    pin("data1.cab", 984_914, "e20d6f36339e0cc67ed00b80f9fefe06efd356d3eb85b11c1a08c2fbb0708847"),
    pin("data1.hdr", 642_275, "9e380b4592bd0242c356a95aca590adbf0acbf2fa8fbfb0fd86523e46277d288"),
    pin("data2.cab", 549_643_435, "af2394efc8ee4172a0c3fa4cfa736c71749b7f225883476bb7b513a63d14e03d"),
    pin("drvmgt.dll", 34_304, "916b1767d80b932d5b05b24fd75294e27291fd9bceb9eb6d057df334f8679f6b"),
    pin("Ghost.ico", 7_078, "6aacbded1a5640b187df028ec3bd20658c25095a306498b85303307066cfba48"),
    pin("GhostRecon.exe", 5_757_681, "2720603c70354f4ecd60de7ff60c0f2a4953482d7c28b369fc4ec0a5ef41c189"),
    pin("Help/Images/closeall.jpg", 18_858, "3b3f386c9b3486d5476b6e33dfd229b1a29d74506664fc1dfd15e7c342e52ba8"),
    pin("Help/Images/DiskSpace.jpg", 27_216, "4ce3f2bf68bc2a923175d4b71a96ac68033b2757b308eae5ced2f15547c25678"),
    pin("Help/Images/dxdiag.jpg", 61_457, "a061e3fc7701fb327fbca49e11c517c7ce6d5c000d5c1116f1101cd7a9dc00e6"),
    pin("Help/Images/DxDisplay.jpg", 71_091, "fb56d2c9257c2f0d34dd85f919794696f3158f4d162a4962225237e7557e0481"),
    pin("Help/Images/dxsound.jpg", 55_741, "637387d0321986b30c1034a928c7f9f104a01822070f47c9fcc73c33565eb88c"),
    pin("Help/Images/OptPerf.jpg", 38_018, "8e62a35d8b250804807caa9a5d7c8eb0fa96df66de4738e4be8b74aeaea727c6"),
    pin("Help/Redstorm.url", 42, "43e7dc3c61eecc168ed85611f5c99e7048a22dd76950638bf22b5023b698362d"),
    pin("Help/RSEblack.ico", 766, "b74b09c41b337de6344bccfaff6e05aab36b0e6ac799d5a7bddfbfe8bada8d9b"),
    pin("Help/Support.htm", 89_904, "54a34ef8ca8bad3901370e89270c597d991c9b48a9d1be2275112a2ef0a20090"),
    pin("igor.exe", 5_427_265, "c192a0621302654930173b353d0747e4e4889e6f91706fae6e2000cedd20a1df"),
    pin("IgorHelp.txt", 3_434, "a87edbc8aebe1542416c12b2e8d4f4ea3535b889616c807c801af7fc93c8e789"),
    pin("IgorScripting.txt", 31_678, "fa1bbffbad2c58116e7b45d2d7aadcd8f687f59bec1843c979f8a1c8b9a7c2e1"),
    pin("ikernel.ex_", 340_866, "230c8e005cc85e8e905b0d03206bd08f83d99b2bdcfd321c3d114e96aac28112"),
    pin("layout.bin", 435, "149ae8f2a52559b7bc4632fa2c08914a6cf0d6da81ef48f0f2cf125e052bf33b"),
    pin("ReadMe.txt", 19_748, "bba791beaae63986eb4b7fbf0d148452f1eeee10637d1e573834ca668e93da54"),
    pin("Registration/UBI1.exe", 3_129_344, "341c449d32deec4f5cedfbbbddf6fdf9578d14358f053010c479ac1ab7c56f85"),
    pin("RSEblack.ico", 766, "b74b09c41b337de6344bccfaff6e05aab36b0e6ac799d5a7bddfbfe8bada8d9b"),
    pin("secdrv.sys", 28_624, "65d7e6d64c7bea67772c0cde8682e2b88eb2ba205dde0cf1842b7361c39e58e1"),
    pin("Setup.bmp", 921_656, "f2a81c965fd49e1a68daa8165a16fd867c003e9ff9a2465052b1612512e35314"),
    pin("Setup.exe", 54_784, "b6ccb202d86457955f980237d2e4d6033b369c2497154414daf349926309cd4d"),
    pin("Setup.ini", 83, "5530c0fd4d696cccbc028ef224c205c67f6516a7bf6d0d6e1f612bc3be7c20b7"),
    pin("Setup.inx", 140_605, "ac3d0fb0136a7527a47059718dd92419605248a1fe4d14e49bc9296bee15bc53"),
    pin("ubicom.ico", 10_134, "deaa3b9e381e5faf9d25b826f9028d686077195be29b624a11407cea2e69693f"),
];

/// The directories of the CD that stay out, and why.
pub const LEFT_OUT: &[(&str, &str)] = &[
    ("directx8", "the DirectX 8.0 redistributable, Microsoft's"),
    ("ubicom", "the ubi.com client's installer, whose cabinet holds Microsoft's runtimes, MFC and ATL"),
];

/// The variable that names the directory of the CD's files, when
/// `--from` does not.
pub const SOURCE_VARIABLE: &str = "MINO_GHOST_RECON_CD";

/// Where the CD's files go on the system disk: `C:\GRECON`, the CD's label.
pub const CD_DIR: &str = "GRECON";

/// The room the installation gets on the system disk, in MiB: the full
/// installation takes 1 012 MiB (the sizes of `data1.hdr`), and
/// InstallShield's engine, its temporary files and the system's writes come
/// on top.
pub const FREE_MIB: u32 = 1_400;

/// Where it all goes.
pub fn dir(ws: &Workspace) -> PathBuf {
    ws.root.join("third_party").join("ghost-recon")
}

/// The copied files, under `dir`.
const TREE: &str = "cd";

/// The stamp `fetch-ghost-recon` writes once every file is copied and
/// checked: the pins it checked ([`stamp_text`]).
const STAMP: &str = "cd.sha256";

/// The text of the stamp: a line per file, its SHA-256 and its path. A pin
/// that changes makes the copy stale.
fn stamp_text() -> String {
    CD_FILES.iter().map(|file| format!("{}  {}\n", file.sha256, file.path)).collect()
}

/// The CD's files for the system disk, as (host file, path on the disk):
/// `None` until `fetch-ghost-recon` copied and checked them, or when a file
/// is missing or no longer of its size.
pub fn disk_files(ws: &Workspace) -> Option<Vec<(PathBuf, String)>> {
    disk_files_in(&dir(ws))
}

fn disk_files_in(dir: &Path) -> Option<Vec<(PathBuf, String)>> {
    if fs::read_to_string(dir.join(STAMP)).ok()? != stamp_text() {
        return None;
    }
    let mut files = Vec::new();
    for file in CD_FILES {
        let host = dir.join(TREE).join(file.path);
        if fs::metadata(&host).ok()?.len() != file.size {
            return None;
        }
        files.push((host, format!("{CD_DIR}/{}", file.path)));
    }
    Some(files)
}

/// The SHA-256 of `reader`'s bytes, each also written to `sink`; and their
/// count.
pub(crate) fn digest_copy(mut reader: impl Read, mut sink: impl Write) -> std::io::Result<(u64, String)> {
    let mut hash = Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    let mut count = 0u64;
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
        sink.write_all(&buffer[..n])?;
        count += n as u64;
    }
    sink.flush()?;
    Ok((count, hex(&hash.finish())))
}

/// Checks `size` and `sha256` against the pin of `file`.
fn check(file: &CdFile, size: u64, sha256: &str) -> Result<()> {
    if size != file.size {
        return Err(format!("{}: {size} bytes, expected {}", file.path, file.size));
    }
    if sha256 != file.sha256 {
        return Err(format!("{}: SHA-256 {sha256}, expected {}", file.path, file.sha256));
    }
    Ok(())
}

/// Copies `file` from the directory `from` into `tree`, checked on the way:
/// a copy that does not match its pin is removed. A copy already there that
/// matches stays.
fn copy_checked(file: &CdFile, from: &Path, tree: &Path) -> Result<()> {
    let to = tree.join(file.path);
    if let Ok(existing) = fs::File::open(&to) {
        if let Ok((size, sha256)) = digest_copy(existing, std::io::sink()) {
            if check(file, size, &sha256).is_ok() {
                return Ok(());
            }
        }
    }
    let source = from.join(file.path);
    let reader = fs::File::open(&source).map_err(|e| format!("{}: {e}", source.display()))?;
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let name = to.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    let partial = to.with_file_name(format!("{name}.partial"));
    let sink = fs::File::create(&partial).map_err(|e| format!("{}: {e}", partial.display()))?;
    let (size, sha256) =
        digest_copy(reader, std::io::BufWriter::new(sink)).map_err(|e| format!("{}: {e}", source.display()))?;
    if let Err(e) = check(file, size, &sha256) {
        let _ = fs::remove_file(&partial);
        return Err(format!("{e}: not the pinned CD"));
    }
    fs::rename(&partial, &to).map_err(|e| format!("{}: {e}", to.display()))
}

/// `cargo xtask fetch-ghost-recon [--from DIR]`: checks and copies the CD's
/// files from DIR (or [`SOURCE_VARIABLE`]) into `third_party/ghost-recon/`,
/// then stamps them. Nothing is downloaded.
pub fn fetch(ws: &Workspace, mut args: Args) -> Result<()> {
    let from = args.value("--from")?.or_else(|| std::env::var(SOURCE_VARIABLE).ok());
    args.finish()?;
    let dir = dir(ws);
    let Some(from) = from.map(PathBuf::from) else {
        if disk_files_in(&dir).is_some() {
            println!("xtask: Ghost Recon's CD is already in {}", dir.display());
            return Ok(());
        }
        return Err(format!(
            "fetch-ghost-recon: the directory of the CD's files: --from DIR or {SOURCE_VARIABLE} (nothing is downloaded)"
        ));
    };
    if !from.join("Setup.exe").is_file() {
        return Err(format!("{}: no Setup.exe, not the CD's files", from.display()));
    }
    let _ = fs::remove_file(dir.join(STAMP));
    let tree = dir.join(TREE);
    for file in CD_FILES {
        copy_checked(file, &from, &tree)?;
    }
    fs::write(dir.join(STAMP), stamp_text()).map_err(|e| format!("{}: {e}", dir.display()))?;
    println!("xtask: Ghost Recon's CD: {} files checked, in {}", CD_FILES.len(), tree.display());
    for (left, why) in LEFT_OUT {
        println!("xtask:   left out: {left}\\ ({why})");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each pin once, nothing of the directories left out, the installer
    /// and the protected program there.
    #[test]
    fn the_pins_leave_out_the_microsoft_redistributables() {
        let mut paths: Vec<String> = CD_FILES.iter().map(|file| file.path.to_ascii_lowercase()).collect();
        let count = paths.len();
        paths.sort_unstable();
        paths.dedup();
        assert_eq!(paths.len(), count, "a path pinned twice");
        for (left, _) in LEFT_OUT {
            let prefix = format!("{left}/");
            assert!(!paths.iter().any(|path| path.starts_with(&prefix)), "{left} must stay out");
        }
        for needed in ["setup.exe", "setup.inx", "ikernel.ex_", "data1.hdr", "data1.cab", "data2.cab", "ghostrecon.exe"]
        {
            assert!(paths.iter().any(|path| path == needed), "{needed} missing");
        }
        for file in CD_FILES {
            assert_eq!(file.sha256.len(), 64, "{}", file.path);
            assert!(file.sha256.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()), "{}", file.path);
        }
    }

    #[test]
    fn a_file_is_checked_by_size_then_digest() {
        let file = CdFile { path: "a.cab", size: 3, sha256: "00" };
        assert!(check(&file, 2, "00").unwrap_err().contains("2 bytes, expected 3"));
        assert!(check(&file, 3, "01").unwrap_err().contains("SHA-256 01"));
        assert!(check(&file, 3, "00").is_ok());
    }

    #[test]
    fn the_copy_hashes_what_it_writes() {
        let mut written = Vec::new();
        let (count, sha256) = digest_copy(&b"abc"[..], &mut written).unwrap();
        assert_eq!((count, written.as_slice()), (3, &b"abc"[..]));
        assert_eq!(sha256, crate::userland::digest(b"abc"));
    }

    /// A copy that does not match its pin is refused and removed; the disk
    /// has the files only once stamped, all there and of their size, in
    /// `C:\GRECON` under their names on the CD.
    #[test]
    fn the_cd_goes_to_the_disk_once_checked_and_stamped() {
        let root = std::env::temp_dir().join(format!("mino-ghost-recon-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (from, dir) = (root.join("from"), root.join("dir"));
        fs::create_dir_all(from.join("Help")).unwrap();
        assert!(disk_files_in(&dir).is_none(), "not fetched");

        let leaked = |bytes: &[u8]| -> &'static str { Box::leak(crate::userland::digest(bytes).into_boxed_str()) };
        let good = CdFile { path: "Help/Support.htm", size: 5, sha256: leaked(b"pages") };
        fs::write(from.join("Help/Support.htm"), b"pagez").unwrap();
        let tree = dir.join(TREE);
        assert!(copy_checked(&good, &from, &tree).unwrap_err().contains("not the pinned CD"));
        assert!(!tree.join("Help/Support.htm").exists() && !tree.join("Help/Support.htm.partial").exists());
        fs::write(from.join("Help/Support.htm"), b"pages").unwrap();
        copy_checked(&good, &from, &tree).unwrap();
        assert_eq!(fs::read(tree.join("Help/Support.htm")).unwrap(), b"pages");
        fs::remove_file(from.join("Help/Support.htm")).unwrap();
        copy_checked(&good, &from, &tree).expect("a checked copy already there stays");

        for file in CD_FILES {
            let host = tree.join(file.path);
            fs::create_dir_all(host.parent().unwrap()).unwrap();
            fs::File::create(&host).unwrap().set_len(file.size).unwrap();
        }
        assert!(disk_files_in(&dir).is_none(), "copied, not stamped");
        fs::write(dir.join(STAMP), stamp_text()).unwrap();
        let files = disk_files_in(&dir).expect("copied and stamped");
        assert_eq!(files.len(), CD_FILES.len());
        assert!(files.iter().any(|(_, fat)| fat == "GRECON/Setup.exe"));
        assert!(files.iter().any(|(_, fat)| fat == "GRECON/Help/Images/DxDisplay.jpg"));

        fs::write(dir.join(STAMP), "another pin\n").unwrap();
        assert!(disk_files_in(&dir).is_none(), "stamped for other pins");
        fs::write(dir.join(STAMP), stamp_text()).unwrap();
        fs::File::create(tree.join("Setup.ini")).unwrap().set_len(82).unwrap();
        assert!(disk_files_in(&dir).is_none(), "a file no longer of its size");
        fs::remove_file(tree.join("Setup.ini")).unwrap();
        assert!(disk_files_in(&dir).is_none(), "a file missing");
        let _ = fs::remove_dir_all(&root);
    }
}
