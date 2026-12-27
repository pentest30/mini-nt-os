//! The boot scenarios that CI runs, checked by `cargo xtask lint`.
//!
//! Each scenario of `tests/boot/` is in the matrix of
//! `.github/workflows/ci.yml` (`--scenario NAME`), or needs what only the
//! maintainer's PC has ([`local_need`]), or is in [`LEFT_OUT`] with its
//! reason. Without this check, 91 of the 167 scenarios that CI could run were
//! not in it on 2026-12-24, and two of them failed on `main` with nobody to
//! see it.
//!
//! A job fetches ReactOS and installs the compilers only if it says so
//! (`userland: true`, `native: true`…): one whose scenarios need them must.
//! `winsock` was in a job that said neither, on 2026-12-26: `--no-skip` would
//! have made it fail on `main`.
//!
//! A scenario in the matrix can still be skipped there, for lack of another
//! tool the job does not install: CI calls `cargo xtask test --no-skip`, which
//! fails then.

use std::path::Path;

use crate::scenario::{self, Scenario};
use crate::Result;

/// The workflow whose jobs boot the scenarios.
const WORKFLOW: &str = ".github/workflows/ci.yml";

/// The scenarios CI could run and does not, each with its reason. A fixed
/// scenario leaves this list for a job of [`WORKFLOW`].
const LEFT_OUT: [(&str, &str); 0] = [];

/// Checks the workflow of the workspace at `root` against its scenarios; the
/// error lists each problem.
pub fn check(root: &Path) -> Result<()> {
    let workflow = std::fs::read_to_string(root.join(WORKFLOW)).map_err(|e| format!("{WORKFLOW}: {e}"))?;
    let scenarios = scenario::load_all(&root.join("tests").join("boot"), &[])?;
    let jobs = jobs(&workflow);
    let run: Vec<&str> = jobs.iter().flat_map(|job| job.scenarios.iter().copied()).collect();
    let mut problems = problems(&scenarios, &run, &LEFT_OUT);
    problems.extend(jobs.iter().flat_map(|job| job.lacks(&scenarios)));
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("boot scenarios and {WORKFLOW} do not agree:\n  {}", problems.join("\n  ")))
    }
}

/// What `sc` needs that stays on the maintainer's PC: CI has neither the
/// installers of the bench, nor the ICD, nor the games.
fn local_need(sc: &Scenario) -> Option<&'static str> {
    [
        (sc.app.is_some(), "an installer of the bench (`app`)"),
        (sc.requires_ghost_recon, "Ghost Recon's CD"),
        (sc.requires_ghost_recon_gog, "Ghost Recon's GOG installer"),
        (sc.requires_game, "the reference game"),
        (sc.requires_icd, "the Mesa ICD"),
        (sc.requires_accelerator, "an accelerator of QEMU"),
    ]
    .into_iter()
    .find_map(|(needed, what)| needed.then_some(what))
}

/// An entry of the workflow's matrix, or another list item of the workflow.
#[derive(Debug, Default, PartialEq)]
struct Job<'a> {
    /// The names after each `--scenario`.
    scenarios: Vec<&'a str>,
    /// The keys whose value is `true`: what the job fetches or installs.
    installs: Vec<&'a str>,
}

/// The items of the workflow, each from its `- name:`, comments left out.
fn jobs(workflow: &str) -> Vec<Job<'_>> {
    let mut jobs = vec![Job::default()];
    for line in workflow.lines() {
        // A comment starts at a `#` that starts the line or follows a blank.
        let words: Vec<&str> = line.split_whitespace().take_while(|word| !word.starts_with('#')).collect();
        if words.starts_with(&["-", "name:"]) {
            jobs.push(Job::default());
        }
        let job = jobs.last_mut().expect("there is one from the start");
        if let [key, "true"] = words[..] {
            job.installs.extend(key.strip_suffix(':'));
        }
        job.scenarios.extend(words.windows(2).filter(|pair| pair[0] == "--scenario").map(|pair| pair[1]));
    }
    jobs
}

impl Job<'_> {
    /// What the job's scenarios need that it neither fetches nor installs.
    fn lacks(&self, scenarios: &[Scenario]) -> Vec<String> {
        let mut problems = Vec::new();
        for sc in scenarios.iter().filter(|sc| self.scenarios.contains(&sc.name.as_str())) {
            for (needed, key) in [
                (sc.requires_userland, "userland"),
                (sc.requires_native, "native"),
                (sc.requires_rostests, "rostests"),
                (sc.ntfs_disk, "ntfs"),
            ] {
                if needed && !self.installs.contains(&key) {
                    problems.push(format!("the job of `{}` lacks `{key}: true`, which it needs", sc.name));
                }
            }
        }
        problems
    }
}

/// What does not agree between the scenarios, those CI runs (`run`) and those
/// it leaves out (`left_out`, with their reasons).
fn problems(scenarios: &[Scenario], run: &[&str], left_out: &[(&str, &str)]) -> Vec<String> {
    let mut problems = Vec::new();
    for sc in scenarios {
        let name = sc.name.as_str();
        let in_ci = run.contains(&name);
        let excepted = left_out.iter().any(|(left, _)| *left == name);
        match (local_need(sc), in_ci, excepted) {
            (Some(need), true, _) => problems.push(format!("CI runs `{name}`, which needs {need}: it cannot")),
            (Some(need), false, true) => {
                problems.push(format!("`{name}` needs {need}: it does not go in LEFT_OUT (xtask/src/ci.rs)"));
            }
            (None, true, true) => {
                problems.push(format!("CI runs `{name}`: it leaves LEFT_OUT (xtask/src/ci.rs)"));
            }
            (None, false, false) => problems.push(format!(
                "`{name}` does not run in CI: put it in a job of {WORKFLOW}, or in LEFT_OUT (xtask/src/ci.rs) with \
                 the reason"
            )),
            (Some(_), false, false) | (None, true, false) | (None, false, true) => {}
        }
    }
    let unknown = |name: &str| !scenarios.iter().any(|sc| sc.name == name);
    for name in run.iter().filter(|name| unknown(name)) {
        problems.push(format!("CI runs `{name}`, which is not in tests/boot/"));
    }
    for (name, reason) in left_out {
        if unknown(name) {
            problems.push(format!("LEFT_OUT (xtask/src/ci.rs) has `{name}`, which is not in tests/boot/"));
        }
        if reason.trim().is_empty() {
            problems.push(format!("LEFT_OUT (xtask/src/ci.rs) does not say why `{name}` is there"));
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scenario(name: &str, keys: &str) -> Scenario {
        Scenario::parse(name, &format!("expect = a\n{keys}")).unwrap()
    }

    fn found(scenarios: &[Scenario], run: &[&str], left_out: &[(&str, &str)]) -> Vec<String> {
        problems(scenarios, run, left_out)
    }

    #[test]
    fn reads_the_scenarios_of_the_jobs_and_not_the_comments() {
        let workflow = "\
jobs:
  qemu:
    # Later: --scenario in-a-comment
    strategy:
      matrix:
        include:
          - name: two of them
            args: --scenario menu --scenario next-menu --smp 4 # --scenario after-a-comment
          - name: folded
            args: >-
              --scenario cmd
              --scenario console --cpu intel
          #  args: --scenario taken-out
    steps:
      - run: cargo xtask test --boot ${{ matrix.args }}
";
        let run: Vec<_> = jobs(workflow).into_iter().flat_map(|job| job.scenarios).collect();
        assert_eq!(run, ["menu", "next-menu", "cmd", "console"]);
    }

    #[test]
    fn a_job_that_lacks_what_its_scenarios_need_is_reported() {
        let scenarios = [scenario("winsock", "requires = userland, native"), scenario("smoke", "")];
        let workflow = |keys: &str| {
            format!(
                "\
          - name: another job
            args: --scenario smoke
          - name: Winsock
            args: --scenario smoke --scenario winsock
{keys}
          - name: the next job
            args: --scenario smoke
            userland: true
            native: true
"
            )
        };
        let lacks = |keys: &str| -> Vec<String> {
            jobs(&workflow(keys)).iter().flat_map(|job| job.lacks(&scenarios)).collect()
        };
        assert_eq!(lacks("            userland: true\n            native: true"), [""; 0]);
        assert_eq!(lacks("            userland: true"), ["the job of `winsock` lacks `native: true`, which it needs"]);
        assert_eq!(lacks("            userland: false\n            # native: true").len(), 2);
    }

    #[test]
    fn a_scenario_neither_in_ci_nor_left_out_is_reported() {
        let scenarios = [scenario("menu", ""), scenario("cmd", "")];
        let problems = found(&scenarios, &["menu"], &[]);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].starts_with("`cmd` does not run in CI"), "{problems:?}");
        assert!(found(&scenarios, &["menu", "cmd"], &[]).is_empty());
        assert!(found(&scenarios, &["menu"], &[("cmd", "fails on main")]).is_empty());
    }

    #[test]
    fn a_scenario_that_needs_the_maintainers_pc_stays_out_of_ci() {
        for keys in [
            "app = keepass",
            "requires = userland, icd",
            "requires = userland, icd, game",
            "requires = userland, ghost-recon",
            "requires = userland, icd, ghost-recon-gog",
            "requires = accelerator",
        ] {
            let scenarios = [scenario("local", keys)];
            assert!(found(&scenarios, &[], &[]).is_empty(), "{keys}");
            assert_eq!(found(&scenarios, &["local"], &[]).len(), 1, "{keys}: skipped in CI");
            assert_eq!(found(&scenarios, &[], &[("local", "why")]).len(), 1, "{keys}: no exception needed");
        }
        let fetched = [scenario("fetched", "requires = userland, native")];
        assert_eq!(found(&fetched, &[], &[]).len(), 1, "CI fetches the userland and installs the compilers");
    }

    #[test]
    fn an_exception_goes_with_its_scenario_and_says_why() {
        let scenarios = [scenario("menu", "")];
        let both = found(&scenarios, &["menu"], &[("menu", "fails on main")]);
        assert_eq!(both, ["CI runs `menu`: it leaves LEFT_OUT (xtask/src/ci.rs)"]);
        let gone = found(&scenarios, &["menu", "renamed"], &[("old", "fails on main")]);
        assert_eq!(gone.len(), 2, "{gone:?}");
        assert_eq!(found(&scenarios, &[], &[("menu", " ")]).len(), 1, "a reason is needed");
    }
}
