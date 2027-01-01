//! What the boot loader is built with, checked by `lint`.
//!
//! The firmware may refuse a line of text: VirtualBox's does, now and then
//! (`docs/compat/vbox.md`). The `uefi` crate panics on it by default, so Mino
//! stopped in its loader on a line of its journal. The loader is built without
//! that feature: the line is lost and the boot goes on.

use crate::{Result, Workspace, LOADER_TARGET};
use std::process::Command;

/// The feature of the `uefi` crate that makes its logger panic when the
/// firmware's console fails.
const PANICS_ON_THE_CONSOLE: &str = "panic-on-logger-errors";

/// Fails if the loader stops on an error of the firmware's console: the
/// features cargo resolves for it, wherever they are turned on.
pub fn check(ws: &Workspace) -> Result<()> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let args = ["tree", "-p", "mino-loader", "--target", LOADER_TARGET, "-e", "normal", "--prefix", "none"];
    let output = Command::new(&cargo)
        .args(args)
        .args(["-f", "{p}|{f}"])
        .current_dir(&ws.root)
        .output()
        .map_err(|e| format!("cannot run cargo: {e}"))?;
    if !output.status.success() {
        return Err(format!("`cargo tree` failed ({}): {}", output.status, String::from_utf8_lossy(&output.stderr)));
    }
    console_errors_ignored(&String::from_utf8_lossy(&output.stdout))
}

/// Reads `cargo tree`'s lines, `NAME vVERSION|FEATURE,FEATURE`.
fn console_errors_ignored(tree: &str) -> Result<()> {
    let features = tree
        .lines()
        .filter_map(|line| line.split_once('|'))
        .find(|(package, _)| package.starts_with("uefi v"))
        .map(|(_, features)| features)
        .ok_or("the loader's dependencies have no `uefi` crate: xtask/src/loader.rs is out of date")?;
    // `(*)` ends the line of a crate already listed.
    if features.split([',', ' ']).any(|feature| feature == PANICS_ON_THE_CONSOLE) {
        return Err(format!(
            "the loader stops when the firmware refuses a line of text: `uefi` has its default feature \
             `{PANICS_ON_THE_CONSOLE}` (Cargo.toml: `default-features = false`)"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_loader_that_panics_on_the_console_is_refused() {
        let tree = |features: &str| format!("mino-loader v0.1.0 (C:\\mino)|\nlog v0.4.29|\nuefi v0.26.0|{features}\n");
        assert!(console_errors_ignored(&tree("alloc,default,global_allocator,logger,panic-on-logger-errors")).is_err());
        assert!(console_errors_ignored(&tree("alloc,panic-on-logger-errors (*)")).is_err());
        assert_eq!(console_errors_ignored(&tree("alloc,global_allocator,logger")), Ok(()));
        assert_eq!(console_errors_ignored(&tree("")), Ok(()));
    }

    #[test]
    fn a_tree_without_the_crate_is_not_taken_for_a_good_one() {
        assert!(console_errors_ignored("").is_err());
        assert!(console_errors_ignored("uefi-macros v0.13.0 (proc-macro)|\nuefi-raw v0.5.0|\n").is_err());
    }
}
