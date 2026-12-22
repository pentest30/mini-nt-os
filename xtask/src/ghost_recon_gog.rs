//! Ghost Recon 1.4 from GOG, the maintainer's installer
//! (`docs/compat/ghost-recon.md`): the game of the first criterion of M8,
//! whose `GhostRecon.exe` carries no SafeDisc. The installer is the
//! maintainer's own: nothing of it is in Git, nothing is downloaded.
//! `cargo xtask fetch-ghost-recon-gog --from FILE` (or
//! `MINO_GHOST_RECON_GOG=FILE`) checks it against its pin (its size, its
//! SHA-256) and copies it into `third_party/ghost-recon/gog/` (not in Git). A
//! scenario with `requires = ghost-recon-gog` puts it in `C:\GOG` of the
//! ICD's disk (`requires = icd`: the game draws through wined3d and the Mesa
//! ICD), with the whole ReactOS tree and room for the installation; without
//! it, the scenario is skipped.
//!
//! The installer is Inno Setup 5.5.7, signed by GOG. Its own index says what
//! it holds (`docs/compat/ghost-recon.md`): the game's files, among them
//! SafeDisc's `drvmgt.dll` and `secdrv.sys`, which the protected CD release
//! needed and this `GhostRecon.exe` does not load, and a `dbghelp.dll` of
//! Microsoft's, which the bench puts away before the game's first start;
//! GOG's own helpers (`scriptInterpreter.exe`, which writes the game's
//! registry keys, `crcdll.dll`, `uninstall.dll`), `botva2.dll` and
//! `InnoCallback.dll`. No redistributable of Microsoft's (DirectX, Visual
//! C++, .NET): the installer starts none. It goes byte for byte: nothing is
//! changed in it, as for the CD.

use std::fs;
use std::path::{Path, PathBuf};

use crate::ghost_recon::{self, digest_copy};
use crate::{Args, Result, Workspace};

/// A file pinned by its name, its size and its SHA-256.
struct Pin {
    name: &'static str,
    size: u64,
    sha256: &'static str,
}

/// The installer of the GOG release, 1.4.0.0 (build 19232).
const INSTALLER: Pin = Pin {
    name: "setup_tom_clancys_ghost_recon_1.4.0.0_(19232).exe",
    size: 528_591_248,
    sha256: "7338f5ea2a04dd1bf2e2a7a5a7b8022585a2eb0f8b38a2db8cc24bf41c19b9f9",
};

/// The variable that names the installer, when `--from` does not.
pub const SOURCE_VARIABLE: &str = "MINO_GHOST_RECON_GOG";

/// Where the installer goes on the system disk: `C:\GOG`.
pub const DISK_DIR: &str = "GOG";

/// The room the installation gets on the system disk, in MiB: the game's
/// files take 932 MiB (the sizes its index gives them once inflated), each
/// part waits in `{tmp}` until it is inflated in place, and the game, the
/// uninstaller and the system write beside them.
pub const FREE_MIB: u32 = 1_400;

/// The copy, under `ghost_recon::dir`.
const TREE: &str = "gog";

/// The stamp `fetch-ghost-recon-gog` writes once the copy is checked.
const STAMP: &str = "gog.sha256";

/// The text of the stamp: the pin's SHA-256 and the installer's name. A pin
/// that changes makes the copy stale.
fn stamp_text(pin: &Pin) -> String {
    format!("{}  {}\n", pin.sha256, pin.name)
}

/// The installer for the system disk, as (host file, path on the disk):
/// `None` until `fetch-ghost-recon-gog` copied and checked it, or when it is
/// no longer of its size.
pub fn disk_files(ws: &Workspace) -> Option<Vec<(PathBuf, String)>> {
    disk_files_in(&INSTALLER, &ghost_recon::dir(ws))
}

fn disk_files_in(pin: &Pin, dir: &Path) -> Option<Vec<(PathBuf, String)>> {
    if fs::read_to_string(dir.join(STAMP)).ok()? != stamp_text(pin) {
        return None;
    }
    let host = dir.join(TREE).join(pin.name);
    if fs::metadata(&host).ok()?.len() != pin.size {
        return None;
    }
    Some(vec![(host, format!("{DISK_DIR}/{}", pin.name))])
}

/// Copies `from` into `dir`, checked on the way, then stamps it: a copy that
/// does not match the pin is removed. A copy already there that matches
/// stays.
fn copy_checked(pin: &Pin, from: &Path, dir: &Path) -> Result<()> {
    let check = |size: u64, sha256: &str| -> Result<()> {
        if size != pin.size {
            return Err(format!("{}: {size} bytes, expected {}", from.display(), pin.size));
        }
        if sha256 != pin.sha256 {
            return Err(format!("{}: SHA-256 {sha256}, expected {}", from.display(), pin.sha256));
        }
        Ok(())
    };
    let _ = fs::remove_file(dir.join(STAMP));
    let tree = dir.join(TREE);
    let to = tree.join(pin.name);
    let already = fs::File::open(&to)
        .ok()
        .and_then(|existing| digest_copy(existing, std::io::sink()).ok())
        .is_some_and(|(size, sha256)| check(size, &sha256).is_ok());
    if !already {
        let reader = fs::File::open(from).map_err(|e| format!("{}: {e}", from.display()))?;
        fs::create_dir_all(&tree).map_err(|e| format!("{}: {e}", tree.display()))?;
        let partial = tree.join(format!("{}.partial", pin.name));
        let sink = fs::File::create(&partial).map_err(|e| format!("{}: {e}", partial.display()))?;
        let (size, sha256) =
            digest_copy(reader, std::io::BufWriter::new(sink)).map_err(|e| format!("{}: {e}", from.display()))?;
        if let Err(e) = check(size, &sha256) {
            let _ = fs::remove_file(&partial);
            return Err(format!("{e}: not the pinned installer"));
        }
        fs::rename(&partial, &to).map_err(|e| format!("{}: {e}", to.display()))?;
    }
    fs::write(dir.join(STAMP), stamp_text(pin)).map_err(|e| format!("{}: {e}", dir.display()))
}

/// `cargo xtask fetch-ghost-recon-gog [--from FILE]`: checks the installer
/// FILE (or [`SOURCE_VARIABLE`]) and copies it into
/// `third_party/ghost-recon/gog/`. Nothing is downloaded.
pub fn fetch(ws: &Workspace, mut args: Args) -> Result<()> {
    let from = args.value("--from")?.or_else(|| std::env::var(SOURCE_VARIABLE).ok());
    args.finish()?;
    let dir = ghost_recon::dir(ws);
    let Some(from) = from.map(PathBuf::from) else {
        if disk_files_in(&INSTALLER, &dir).is_some() {
            println!("xtask: Ghost Recon's GOG installer is already in {}", dir.join(TREE).display());
            return Ok(());
        }
        return Err(format!(
            "fetch-ghost-recon-gog: the GOG installer, {}: --from FILE or {SOURCE_VARIABLE} (nothing is downloaded)",
            INSTALLER.name
        ));
    };
    copy_checked(&INSTALLER, &from, &dir)?;
    println!("xtask: Ghost Recon's GOG installer checked, in {}", dir.join(TREE).display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pin_is_the_maintainers_installer() {
        assert_eq!(INSTALLER.size, 528_591_248);
        assert_eq!(INSTALLER.sha256.len(), 64);
        assert!(INSTALLER.sha256.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert!(fatfs::path(&format!("{DISK_DIR}/{}", INSTALLER.name)).is_ok(), "a FAT path");
    }

    /// A copy that does not match the pin is refused and removed; the disk
    /// has the installer only once stamped and of its size, in `C:\GOG`
    /// under its own name.
    #[test]
    fn the_installer_goes_to_the_disk_once_checked_and_stamped() {
        let root = std::env::temp_dir().join(format!("mino-ghost-recon-gog-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let dir = root.join("dir");
        let sha256: &'static str = Box::leak(crate::userland::digest(b"setup").into_boxed_str());
        let pin = Pin { name: "setup_x_(1).exe", size: 5, sha256 };
        assert!(disk_files_in(&pin, &dir).is_none(), "not fetched");

        let from = root.join("downloaded.exe");
        fs::write(&from, b"setuq").unwrap();
        assert!(copy_checked(&pin, &from, &dir).unwrap_err().contains("not the pinned installer"));
        assert!(!dir.join(TREE).join("setup_x_(1).exe").exists());
        assert!(!dir.join(TREE).join("setup_x_(1).exe.partial").exists());
        assert!(disk_files_in(&pin, &dir).is_none(), "refused, not stamped");
        fs::write(&from, b"setu").unwrap();
        assert!(copy_checked(&pin, &from, &dir).unwrap_err().contains("4 bytes, expected 5"));

        fs::write(&from, b"setup").unwrap();
        copy_checked(&pin, &from, &dir).unwrap();
        let files = disk_files_in(&pin, &dir).expect("copied and stamped");
        assert_eq!(files, [(dir.join(TREE).join("setup_x_(1).exe"), "GOG/setup_x_(1).exe".to_string())]);
        assert_eq!(fs::read(&files[0].0).unwrap(), b"setup");
        fs::remove_file(&from).unwrap();
        copy_checked(&pin, &from, &dir).expect("a checked copy already there stays");

        fs::write(dir.join(STAMP), "another pin\n").unwrap();
        assert!(disk_files_in(&pin, &dir).is_none(), "stamped for another pin");
        fs::write(dir.join(STAMP), stamp_text(&pin)).unwrap();
        fs::File::create(dir.join(TREE).join("setup_x_(1).exe")).unwrap().set_len(4).unwrap();
        assert!(disk_files_in(&pin, &dir).is_none(), "no longer of its size");
        let _ = fs::remove_dir_all(&root);
    }
}
