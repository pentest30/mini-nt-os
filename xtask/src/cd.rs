//! The discs of the CD drive of a scenario (`cd = 1`, M9,
//! `docs/compat/m9-cd.md`): two images made by the library that also reads them
//! in the kernel (`libs/iso9660`, its `builder`), in the directory of the run.
//! `docs/compat/m9-cd.md` says how a disc made by others was checked.

use std::path::{Path, PathBuf};

use ::iso9660::builder::{image, Item};

use crate::Result;

/// The program that the first disc holds, among those of `tests/native/`.
const PROGRAM: &str = "CD1.EXE";

/// The image of the disc `number` (1 or 2) in the directory `run_dir`.
pub fn path(run_dir: &Path, number: u32) -> PathBuf {
    run_dir.join(format!("cd{number}.iso"))
}

/// The bytes of a file of the discs, which `tests/native/cd1.c` checks too.
fn pattern(length: u32, seed: u32) -> Vec<u8> {
    (0..length).map(|i| (i * 7 + i / 251 + seed) as u8).collect()
}

fn first(program: Vec<u8>) -> Vec<u8> {
    let folder = vec![
        Item::file("Lisez-moi d'abord.txt", "Bonjour"),
        Item::file("données.bin", pattern(300_000, 1)),
        Item::directory("Vide", vec![]),
    ];
    let items = vec![
        Item::file("README.TXT", "Mino reads this disc.\r\n"),
        Item::directory("Un dossier au nom long", folder),
        Item::file("A program of the disc.exe", program),
    ];
    image("MINO_ONE", &items)
}

fn second() -> Vec<u8> {
    image("MINO_TWO", &[Item::file("README.TXT", "Another disc.\r\n"), Item::file("large.bin", pattern(200_000, 2))])
}

/// Makes both discs in `run_dir`; `files` are those of the boot disk
/// (`HOST:FAT_PATH`), the program among them.
pub fn create(run_dir: &Path, files: &[String]) -> Result<()> {
    let program = files
        .iter()
        .filter_map(|file| file.rsplit_once(':'))
        .find_map(|(host, name)| (name == PROGRAM).then_some(host))
        .ok_or_else(|| format!("cd: no {PROGRAM} among the test programs (`requires = native`)"))?;
    let program = std::fs::read(program).map_err(|e| format!("{program}: {e}"))?;
    for (number, disc) in [(1, first(program)), (2, second())] {
        let path = path(run_dir, number);
        std::fs::write(&path, disc).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}
