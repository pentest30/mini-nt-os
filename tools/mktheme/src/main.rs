//! `mktheme FICHIER` : écrit `Sillage.msstyles`.
//! `mktheme --images RÉPERTOIRE` : écrit ses images en `.bmp`, pour les
//! regarder. `xtask` n'appelle que la bibliothèque.

use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let written = match args[..] {
        ["--images", directory] => images(Path::new(directory)),
        [file] if !file.starts_with('-') => std::fs::write(file, mktheme::sillage()),
        _ => {
            eprintln!("usage: mktheme FICHIER | mktheme --images RÉPERTOIRE");
            return ExitCode::FAILURE;
        }
    };
    match written {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mktheme: {e}");
            ExitCode::FAILURE
        }
    }
}

fn images(directory: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(directory)?;
    for (name, image) in mktheme::images::all() {
        let bitmap = image.bitmap();
        // Un fichier .bmp a un en-tête de plus que la ressource.
        let mut file = b"BM".to_vec();
        file.extend_from_slice(&(14 + bitmap.len() as u32).to_le_bytes());
        file.extend_from_slice(&[0; 4]);
        file.extend_from_slice(&54u32.to_le_bytes());
        file.extend_from_slice(&bitmap);
        std::fs::write(directory.join(format!("{name}.bmp")), file)?;
    }
    Ok(())
}
