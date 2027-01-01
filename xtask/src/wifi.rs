//! Le firmware de la carte Wi-Fi RTL8852BE (M9, `docs/compat/m9-wifi.md`) :
//! `cargo xtask fetch-wifi` le prend dans linux-firmware, à un commit épinglé,
//! le vérifie par sa taille et son SHA-256, et le range dans
//! `third_party/wifi/` (hors de Git) avec sa licence, qui permet de le
//! redistribuer. `cargo xtask image` le met alors sur le disque ; sans lui, le
//! pilote dit qu'il manque.

use std::fs;
use std::path::PathBuf;

use crate::{Args, Result, Workspace};

struct File {
    /// Son nom dans linux-firmware, et sur le PC.
    name: &'static str,
    /// Son chemin sur le disque de Mino.
    on_disk: &'static str,
    size: u64,
    sha256: &'static str,
}

/// Le commit de linux-firmware.
const COMMIT: &str = "9a2a3333228a853a6e1f0fbb4ce0176335c337df";

const FILES: [File; 2] = [
    File {
        name: "rtw89/rtw8852b_fw-1.bin",
        on_disk: "WINDOWS/SYSTEM32/DRIVERS/RTW8852B.BIN",
        size: 1_245_944,
        sha256: "5b68415e3bfe72715d63a70703d4471b04b5475b8ff69cfdc8cdf48233cd5d3a",
    },
    File {
        name: "LICENSES/LICENCE.rtlwifi-firmware.txt",
        on_disk: "WINDOWS/SYSTEM32/DRIVERS/RTW8852B.TXT",
        size: 2_115,
        sha256: "a61351665b4f264f6c631364f85b907d8f8f41f8b369533ef4021765f9f3b62e",
    },
];

impl File {
    fn path(&self, ws: &Workspace) -> PathBuf {
        let name = self.name.rsplit('/').next().expect("a name");
        ws.root.join("third_party").join("wifi").join(name)
    }

    /// Le fichier, s'il est là et que c'est le bon.
    fn checked(&self, ws: &Workspace) -> Result<PathBuf> {
        let path = self.path(ws);
        let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if bytes.len() as u64 != self.size {
            return Err(format!("{}: {} bytes, expected {}", self.name, bytes.len(), self.size));
        }
        let got = crate::userland::digest(&bytes);
        if got != self.sha256 {
            return Err(format!("{}: SHA-256 {got}, expected {}", self.name, self.sha256));
        }
        Ok(path)
    }
}

/// Le firmware et sa licence pour le disque de Mino, en (fichier du PC, chemin
/// sur le disque) ; rien tant que `fetch-wifi` ne les a pas rangés.
pub fn disk_files(ws: &Workspace) -> Vec<(PathBuf, String)> {
    let files: Result<Vec<_>> = FILES.iter().map(|file| Ok((file.checked(ws)?, file.on_disk.to_string()))).collect();
    files.unwrap_or_default()
}

/// `cargo xtask fetch-wifi`.
pub fn fetch(ws: &Workspace, args: Args) -> Result<()> {
    args.finish()?;
    for file in &FILES {
        if file.checked(ws).is_err() {
            let path = file.path(ws);
            let directory = path.parent().expect("under third_party");
            fs::create_dir_all(directory).map_err(|e| format!("{}: {e}", directory.display()))?;
            let _ = fs::remove_file(&path);
            let url = format!("https://gitlab.com/kernel-firmware/linux-firmware/-/raw/{COMMIT}/{}", file.name);
            crate::userland::download(&url, &path)?;
            if let Err(e) = file.checked(ws) {
                let _ = fs::remove_file(&path);
                return Err(format!("{e}: download refused"));
            }
        }
        println!("xtask: {}: SHA-256 checked", file.name);
    }
    Ok(())
}
