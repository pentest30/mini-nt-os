//! The reference game of M8's second criterion (`docs/compat/m8-direct3d.md`,
//! « Le jeu de référence du second critère ») : Quake, the data of
//! LibreQuake under the Mark V engine in its Direct3D 8 build. Both archives
//! are pinned by their official source, their size and their SHA-256;
//! `cargo xtask fetch-game` downloads them into `third_party/game/` (not in
//! Git), checks them and unpacks the files the disk needs, with their
//! licences. A scenario with `requires = game` (and `icd`) puts them in
//! `C:\QUAKE` of its system disk, beside the Mesa ICD and the rest of the
//! ReactOS tree.

use std::fs;
use std::path::{Path, PathBuf};

use crate::{zip, Args, Result, Workspace};

/// A pinned archive, and what it gives the disk.
pub struct Archive {
    /// Its name in `third_party/game/downloads/`.
    pub file: &'static str,
    /// Where it is published (followed with curl, HTTPS only).
    pub url: &'static str,
    pub size: u64,
    pub sha256: &'static str,
    /// What goes to the disk: (its name in the archive, its path in
    /// [`GAME_DIR`]).
    pub files: &'static [(&'static str, &'static str)],
}

/// Mark V (2017-01-13), a FitzQuake under the GPL version 2 (`gnu.txt`, the
/// only text of the archive). Its Direct3D 8 build goes through MH's
/// wrapper of OpenGL and imports `d3d8.dll` alone, without D3DX or an HLSL
/// compiler. The archive also has the OpenGL build (`mark_v.exe`) and the
/// Direct3D 9 one (`dx9_mark_v.exe`), whose wrapper compiles an HLSL vertex
/// shader at run time, which the `d3dcompiler_43` of the pinned ReactOS
/// does not (`docs/compat/m8-direct3d.md`).
pub const MARK_V: Archive = Archive {
    file: "1028_mark_v_beta_dx9_opengl_dx8.zip",
    url: "https://www.quaddicted.com/files/engines/1028_mark_v_beta_dx9_opengl_dx8.zip",
    size: 2_269_962,
    sha256: "4f7b26345bb30b1e66bd8f222e0fa9c6c0ef77c55e4ec8707a70a3afa5f57fae",
    files: &[("dx8_mark_v.exe", "dx8_mark_v.exe"), ("gnu.txt", "gnu.txt")],
};

/// LibreQuake v0.09-beta (2025-11-05), its « lite » release, for older
/// engines: `id1` with its maps (BSP29) and its three demos (protocol 15),
/// art under the BSD licence, QuakeC under the GPL version 2; its licence
/// notices go with it. The SHA-256 is the one GitHub publishes for the
/// release asset.
pub const LIBREQUAKE: Archive = Archive {
    file: "librequake-0.09-beta-lite.zip",
    url: "https://github.com/lavenderdotpet/LibreQuake/releases/download/v0.09-beta/lite.zip",
    size: 55_987_573,
    sha256: "428e736b2f01d953e09a08c60bee975bdc4a0ac2219e97fa095c8af41754da83",
    files: &[
        ("lite/id1/pak0.pak", "id1/pak0.pak"),
        ("lite/id1/pak1.pak", "id1/pak1.pak"),
        ("lite/id1/docs/README-IMPORTANT-LICENCE-INFO", "id1/docs/README-IMPORTANT-LICENCE-INFO"),
        ("lite/id1/docs/COPYING", "id1/docs/COPYING"),
        ("lite/id1/docs/CREDITS", "id1/docs/CREDITS"),
        ("lite/id1/docs/misc-docs/COPYING", "id1/docs/misc-docs/COPYING"),
        ("lite/id1/docs/misc-docs/LibreProgsDeluxe.md", "id1/docs/misc-docs/LibreProgsDeluxe.md"),
        ("lite/id1/docs/misc-docs/pop.lmp.md", "id1/docs/misc-docs/pop.lmp.md"),
        ("lite/id1/docs/freedoom-docs/COPYING.adoc", "id1/docs/freedoom-docs/COPYING.adoc"),
        ("lite/id1/docs/freedoom-docs/CREDITS", "id1/docs/freedoom-docs/CREDITS"),
    ],
};

/// The two archives, in the order they unpack.
pub const ARCHIVES: [&Archive; 2] = [&MARK_V, &LIBREQUAKE];

/// Where the game goes on the system disk: `C:\QUAKE`, the engine's base
/// directory, `id1` under it.
pub const GAME_DIR: &str = "QUAKE";

/// Where it all goes.
pub fn dir(ws: &Workspace) -> PathBuf {
    ws.root.join("third_party").join("game")
}

/// The unpacked files, under `dir`.
const TREE: &str = "quake";

/// The archives, under `dir`.
const DOWNLOADS: &str = "downloads";

/// The stamp `fetch-game` writes once everything is unpacked: the pins of the
/// archives it unpacked ([`stamp_text`]).
const STAMP: &str = "quake.sha256";

/// The text of the stamp: a line per archive, its SHA-256 and its name. A
/// pin that changes makes the unpacked tree stale.
fn stamp_text() -> String {
    ARCHIVES.iter().map(|archive| format!("{}  {}\n", archive.sha256, archive.file)).collect()
}

/// The game for the system disk, as (host file, path on the disk): `None`
/// until `fetch-game` unpacked the pinned archives, or when a file is
/// missing.
pub fn disk_files(ws: &Workspace) -> Option<Vec<(PathBuf, String)>> {
    disk_files_in(&dir(ws))
}

fn disk_files_in(dir: &Path) -> Option<Vec<(PathBuf, String)>> {
    if fs::read_to_string(dir.join(STAMP)).ok()? != stamp_text() {
        return None;
    }
    let mut files = Vec::new();
    for archive in ARCHIVES {
        for (_, path) in archive.files {
            let host = dir.join(TREE).join(path);
            if !host.is_file() {
                return None;
            }
            files.push((host, format!("{GAME_DIR}/{path}")));
        }
    }
    Some(files)
}

/// Checks `bytes` against `archive`: its size, then its SHA-256.
fn check(archive: &Archive, bytes: &[u8]) -> Result<()> {
    if bytes.len() as u64 != archive.size {
        return Err(format!("{}: {} bytes, expected {}", archive.file, bytes.len(), archive.size));
    }
    let got = crate::userland::digest(bytes);
    if got != archive.sha256 {
        return Err(format!("{}: SHA-256 {got}, expected {}", archive.file, archive.sha256));
    }
    Ok(())
}

/// Writes the `files` of `archive` from its `bytes` under `tree`; an entry
/// the archive does not have is an error.
fn unpack(archive: &Archive, bytes: &[u8], tree: &Path) -> Result<()> {
    let entries = zip::entries(bytes).map_err(|e| format!("{}: {e}", archive.file))?;
    for (name, path) in archive.files {
        let entry = entries.iter().find(|e| e.name == *name).ok_or_else(|| format!("{}: no {name}", archive.file))?;
        let to = tree.join(path);
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let file = fs::File::create(&to).map_err(|e| format!("{}: {e}", to.display()))?;
        zip::extract(bytes, entry, std::io::BufWriter::new(file)).map_err(|e| format!("{}: {e}", archive.file))?;
    }
    Ok(())
}

/// `cargo xtask fetch-game`: downloads each archive missing, checks a copy
/// already there (one copied by hand counts once checked), unpacks the files
/// of the disk and stamps them.
pub fn fetch(ws: &Workspace, args: Args) -> Result<()> {
    args.finish()?;
    let dir = dir(ws);
    if disk_files_in(&dir).is_some() {
        println!("xtask: the reference game is already in {}", dir.display());
        return Ok(());
    }
    let downloads = dir.join(DOWNLOADS);
    fs::create_dir_all(&downloads).map_err(|e| format!("{}: {e}", downloads.display()))?;
    let _ = fs::remove_file(dir.join(STAMP));
    let tree = dir.join(TREE);
    if tree.exists() {
        fs::remove_dir_all(&tree).map_err(|e| format!("{}: {e}", tree.display()))?;
    }
    for archive in ARCHIVES {
        let path = downloads.join(archive.file);
        let mut bytes = fs::read(&path).ok().filter(|bytes| check(archive, bytes).is_ok());
        if bytes.is_none() {
            let _ = fs::remove_file(&path);
            crate::userland::download(archive.url, &path)?;
            let downloaded = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            if let Err(e) = check(archive, &downloaded) {
                let _ = fs::remove_file(&path);
                return Err(format!("{e}: download refused"));
            }
            bytes = Some(downloaded);
        }
        let bytes = bytes.expect("checked above");
        println!("xtask: {}: SHA-256 checked", archive.file);
        unpack(archive, &bytes, &tree)?;
        println!("xtask: {}: {} files unpacked", archive.file, archive.files.len());
    }
    fs::write(dir.join(STAMP), stamp_text()).map_err(|e| format!("{}: {e}", dir.display()))?;
    println!("xtask: the reference game is in {}", tree.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each file goes once to the disk, the engine at the root of
    /// `C:\QUAKE`, the data in its `id1`, with the licences of both.
    #[test]
    fn each_file_goes_once_to_the_game_directory() {
        let mut paths: Vec<&str> = ARCHIVES.iter().flat_map(|a| a.files.iter().map(|(_, path)| *path)).collect();
        let count = paths.len();
        paths.sort_unstable();
        paths.dedup();
        assert_eq!(paths.len(), count, "a path given twice");
        for needed in ["dx8_mark_v.exe", "gnu.txt", "id1/pak0.pak", "id1/pak1.pak", "id1/docs/COPYING"] {
            assert!(paths.contains(&needed), "{needed} missing");
        }
        assert!(paths.contains(&"id1/docs/misc-docs/COPYING"), "the GPL of LibreQuake's QuakeC");
        for archive in ARCHIVES {
            assert!(archive.url.starts_with("https://"), "{}: HTTPS only", archive.file);
            assert_eq!(archive.sha256.len(), 64);
        }
    }

    /// The stamp names each pin: a pin that changes makes the tree stale.
    #[test]
    fn the_stamp_follows_the_pins() {
        let text = stamp_text();
        assert_eq!(text.lines().count(), ARCHIVES.len());
        for archive in ARCHIVES {
            assert!(text.contains(&format!("{}  {}", archive.sha256, archive.file)));
        }
    }

    #[test]
    fn an_archive_is_checked_by_size_then_digest() {
        let archive = Archive { file: "a.zip", url: "https://x", size: 3, sha256: "00", files: &[] };
        assert!(check(&archive, b"ab").unwrap_err().contains("2 bytes, expected 3"));
        assert!(check(&archive, b"abc").unwrap_err().contains("SHA-256"));
        let digest = crate::userland::digest(b"abc");
        let leaked: &'static str = Box::leak(digest.into_boxed_str());
        assert!(check(&Archive { sha256: leaked, ..archive }, b"abc").is_ok());
    }

    /// The files of an archive are unpacked where the disk wants them, and
    /// the disk has them only once stamped, all of them there.
    #[test]
    fn the_game_goes_to_the_disk_once_unpacked_and_stamped() {
        let root = std::env::temp_dir().join(format!("mino-game-disk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        assert!(disk_files_in(&root).is_none(), "not fetched");

        for archive in ARCHIVES {
            let contents: Vec<(String, Vec<u8>)> =
                archive.files.iter().map(|(name, _)| (name.to_string(), name.as_bytes().to_vec())).collect();
            let mut files: Vec<(&str, &[u8])> =
                contents.iter().map(|(name, bytes)| (name.as_str(), bytes.as_slice())).collect();
            files.push(("lite/id1/music/track02.ogg", &b"not for the disk"[..]));
            unpack(archive, &zip::stored(&files), &root.join(TREE)).unwrap();
        }
        assert!(disk_files_in(&root).is_none(), "unpacked, not stamped");
        fs::write(root.join(STAMP), stamp_text()).unwrap();
        let files = disk_files_in(&root).expect("unpacked and stamped");
        assert_eq!(files.len(), MARK_V.files.len() + LIBREQUAKE.files.len());
        assert_eq!(files[0].1, "QUAKE/dx8_mark_v.exe");
        assert!(files.iter().any(|(_, fat)| fat == "QUAKE/id1/pak0.pak"));
        let pak0 = files.iter().find(|(_, fat)| fat == "QUAKE/id1/pak0.pak").unwrap();
        assert_eq!(fs::read(&pak0.0).unwrap(), b"lite/id1/pak0.pak");
        assert!(!root.join(TREE).join("id1/music").exists(), "only the listed files");

        fs::write(root.join(STAMP), "another pin\n").unwrap();
        assert!(disk_files_in(&root).is_none(), "stamped for other archives");
        fs::write(root.join(STAMP), stamp_text()).unwrap();
        fs::remove_file(root.join(TREE).join("id1/pak1.pak")).unwrap();
        assert!(disk_files_in(&root).is_none(), "a file missing");

        let without = zip::stored(&[("gnu.txt", &b"GPL"[..])]);
        assert!(unpack(&MARK_V, &without, &root.join("other")).unwrap_err().contains("no dx8_mark_v.exe"));
        let _ = fs::remove_dir_all(&root);
    }
}
