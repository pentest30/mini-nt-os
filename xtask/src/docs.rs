//! Checks of the docs that parallel pull requests edit, run by
//! `cargo xtask lint`.
//!
//! Two branches that each add to the same table, list or paragraph often
//! merge without a conflict, and the result keeps both copies, or puts the
//! additions in the order of the merges rather than of their numbers. Seen in
//! `docs/revues/mergestorm-vortex.md` (two `**Total**` rows, neither the sum
//! of the rows), in `docs/03-decisions.md` (two open PRs each numbering their
//! decision ADR-027; ADR-030 merged before ADR-029) and in `CLAUDE.md` (a
//! clause copied in front of two other sentences). Git reports no conflict
//! for any of these; the checks below do.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use crate::Result;

/// The review log whose tally is checked.
const REVIEW_LOG: &str = "docs/revues/mergestorm-vortex.md";
/// The architecture decisions, numbered in their index and in their sections.
const DECISIONS: &str = "docs/03-decisions.md";
/// The file checked for repeated text.
const CLAUDE_MD: &str = "CLAUDE.md";
/// The shortest run of words that counts as repeated text. The clause a
/// merge copied in `CLAUDE.md` had 9 words; no run of 8 repeats on purpose.
const REPEATED_WORDS: usize = 8;
/// The tally's columns after the PR, in their order.
const TALLY_COLUMNS: [&str; 7] =
    ["Remarques", "Fondées", "Partiellement", "Inatteignables", "Fausses", "Sans suite", "Manqués"];

/// Runs every check on the workspace's docs; the error lists each problem.
pub fn check(root: &Path) -> Result<()> {
    let read = |name: &str| std::fs::read_to_string(root.join(name)).map_err(|e| format!("{name}: {e}"));
    let mut problems = Vec::new();
    let mut add = |name: &str, found: Vec<String>| problems.extend(found.into_iter().map(|p| format!("{name}: {p}")));
    add(REVIEW_LOG, review_tally(&read(REVIEW_LOG)?));
    add(DECISIONS, decision_numbers(&read(DECISIONS)?));
    add(CLAUDE_MD, repeated_text(&read(CLAUDE_MD)?, REPEATED_WORDS));
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("docs damaged, by a merge perhaps:\n  {}", problems.join("\n  ")))
    }
}

/// The cells of a Markdown table row, trimmed; `None` for any other line.
fn table_cells(line: &str) -> Option<Vec<&str>> {
    let inner = line.trim().strip_prefix('|')?.strip_suffix('|')?;
    Some(inner.split('|').map(str::trim).collect())
}

/// The number at the start of `text` (`027 — …` gives 27).
fn leading_number(text: &str) -> Option<u32> {
    text.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

/// The tally of the review log: in the table under its header (`| PR |
/// Remarques | … |`), one row per PR, by increasing PR, whose remarks are the
/// sum of their five verdicts, and one `**Total**` row, the sum of each
/// column; no other row.
fn review_tally(text: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let mut rows: Vec<(usize, u32, [u32; 7])> = Vec::new();
    let mut totals: Vec<(usize, [u32; 7])> = Vec::new();
    // From the tally's header to the first line that is not a table row.
    let mut in_tally = false;
    for (index, line) in text.lines().enumerate() {
        let line_number = index + 1;
        let Some(cells) = table_cells(line) else {
            in_tally = false;
            continue;
        };
        if cells[0] == "PR" && cells[1..] == TALLY_COLUMNS[..] {
            in_tally = true;
            continue;
        }
        let separator = cells.iter().all(|cell| !cell.is_empty() && cell.bytes().all(|b| b == b'-' || b == b':'));
        if !in_tally || separator {
            continue;
        }
        // `[122](https://github.com/…/pull/122)` for a PR, `**Total**` for the sum.
        let pr = cells[0].strip_prefix('[').and_then(|cell| cell.split_once("](")).and_then(|(n, _)| n.parse().ok());
        if cells.len() != 1 + TALLY_COLUMNS.len() || (pr.is_none() && cells[0] != "**Total**") {
            problems.push(format!(
                "line {line_number}: a tally row that is neither `| [PR](link) | 7 numbers |` nor `| **Total** | 7 numbers |`"
            ));
            continue;
        }
        let parsed: Option<Vec<u32>> = cells[1..].iter().map(|cell| cell.trim_matches('*').parse().ok()).collect();
        let Some(Ok(numbers)) = parsed.map(<[u32; 7]>::try_from) else {
            problems.push(format!("line {line_number}: a tally cell that is not a number"));
            continue;
        };
        match pr {
            Some(pr) => rows.push((line_number, pr, numbers)),
            None => totals.push((line_number, numbers)),
        }
    }
    if rows.is_empty() {
        problems.push(
            "no tally rows found (`| [PR](link) | 7 numbers |` under the `| PR | Remarques | … |` header)".into(),
        );
    }
    for &(line, pr, numbers) in &rows {
        let verdicts: u32 = numbers[1..6].iter().sum();
        if numbers[0] != verdicts {
            problems.push(format!(
                "line {line}: PR {pr} has {} remarks, but its verdicts add up to {verdicts}",
                numbers[0]
            ));
        }
    }
    for pair in rows.windows(2) {
        let ((_, previous, _), (line, pr, _)) = (pair[0], pair[1]);
        if pr <= previous {
            problems.push(format!("line {line}: PR {pr} after PR {previous}; the rows go by increasing PR, each once"));
        }
    }
    match totals.as_slice() {
        [(line, total)] => {
            for (column, name) in TALLY_COLUMNS.iter().enumerate() {
                let sum: u32 = rows.iter().map(|(_, _, numbers)| numbers[column]).sum();
                if total[column] != sum {
                    problems.push(format!(
                        "line {line}: the total of {name} is {}, the rows add up to {sum}",
                        total[column]
                    ));
                }
            }
        }
        [] => problems.push("no `**Total**` row".into()),
        _ => {
            let lines: Vec<String> = totals.iter().map(|(line, _)| line.to_string()).collect();
            problems.push(format!("{} `**Total**` rows (lines {}), one expected", totals.len(), lines.join(", ")));
        }
    }
    problems
}

/// The decisions: their index rows (`| 027 | … |`) and their sections
/// (`## ADR-027 — …`) give the same numbers, each once, in increasing order.
fn decision_numbers(text: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let mut index: Vec<(usize, u32)> = Vec::new();
    let mut sections: Vec<(usize, u32)> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if let Some(rest) = line.strip_prefix("## ADR-") {
            match leading_number(rest) {
                Some(number) => sections.push((i + 1, number)),
                None => problems.push(format!("line {}: an ADR heading without a number", i + 1)),
            }
        } else if let Some(cells) = table_cells(line) {
            if cells[0].len() == 3 && cells[0].bytes().all(|b| b.is_ascii_digit()) {
                index.push((i + 1, leading_number(cells[0]).unwrap_or_default()));
            }
        }
    }
    for (what, list) in [("index row", &index), ("section", &sections)] {
        if list.is_empty() {
            problems.push(format!("no ADR {what} found"));
        }
        for pair in list.windows(2) {
            let ((_, previous), (line, number)) = (pair[0], pair[1]);
            if number <= previous {
                problems.push(format!(
                    "line {line}: the {what} of ADR-{number:03} after ADR-{previous:03}; each number once, increasing"
                ));
            }
        }
    }
    let numbers = |list: &[(usize, u32)]| list.iter().map(|&(_, number)| number).collect::<BTreeSet<_>>();
    let (indexed, written) = (numbers(&index), numbers(&sections));
    for number in indexed.difference(&written) {
        problems.push(format!("ADR-{number:03} has an index row but no section"));
    }
    for number in written.difference(&indexed) {
        problems.push(format!("ADR-{number:03} has a section but no index row"));
    }
    problems
}

/// Runs of at least `words` words that appear twice, as a merge leaves when
/// it copies a clause in front of another sentence. Words are split on
/// whitespace, so a run may cross a line break; each repeat is reported once,
/// as long as it goes on, with the line of its first appearance.
fn repeated_text(text: &str, words: usize) -> Vec<String> {
    let mut tokens: Vec<&str> = Vec::new();
    let mut lines: Vec<usize> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        for word in line.split_whitespace() {
            tokens.push(word);
            lines.push(i + 1);
        }
    }
    let mut problems = Vec::new();
    let mut first_seen: HashMap<&[&str], usize> = HashMap::new();
    let mut start = 0;
    while start + words <= tokens.len() {
        let run = &tokens[start..start + words];
        let Some(&first) = first_seen.get(run) else {
            first_seen.insert(run, start);
            start += 1;
            continue;
        };
        let mut length = words;
        while start + length < tokens.len()
            && first + length < start
            && tokens[first + length] == tokens[start + length]
        {
            length += 1;
        }
        problems.push(format!(
            "line {}: \"{}\" repeats line {} (reword one if the repeat is meant)",
            lines[start],
            tokens[start..start + length].join(" "),
            lines[first]
        ));
        start += length;
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tally as the review log writes it.
    fn tally(rows: &[(u32, [u32; 7])], totals: &[[u32; 7]]) -> String {
        let cells = |numbers: &[u32; 7], bold: bool| {
            numbers.iter().map(|n| if bold { format!(" **{n}** |") } else { format!(" {n} |") }).collect::<String>()
        };
        let mut text = String::from("## Bilan\n\n| PR | Remarques | Fondées | Partiellement | Inatteignables | Fausses | Sans suite | Manqués |\n|---|---|---|---|---|---|---|---|\n");
        for (pr, numbers) in rows {
            text +=
                &format!("| [{pr}](https://github.com/pentest30/mini-nt-os/pull/{pr}) |{}\n", cells(numbers, false));
        }
        for total in totals {
            text += &format!("| **Total** |{}\n", cells(total, true));
        }
        text
    }

    const ROWS: [(u32, [u32; 7]); 2] = [(231, [1, 1, 0, 0, 0, 0, 0]), (232, [8, 4, 2, 0, 2, 0, 0])];

    #[test]
    fn a_consistent_tally_passes() {
        assert_eq!(review_tally(&tally(&ROWS, &[[9, 5, 2, 0, 2, 0, 0]])), Vec::<String>::new());
    }

    #[test]
    fn a_merge_that_kept_two_totals_is_caught() {
        // Main after the PRs 232 and 233 (2026-12-11): each PR's total stayed.
        let problems = review_tally(&tally(&ROWS, &[[9, 5, 2, 0, 2, 0, 0], [1, 1, 0, 0, 0, 0, 0]]));
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].starts_with("2 `**Total**` rows"), "{problems:?}");
    }

    #[test]
    fn a_total_that_is_not_the_sum_is_caught() {
        let problems = review_tally(&tally(&ROWS, &[[8, 5, 2, 0, 1, 0, 0]]));
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].contains("the total of Remarques is 8, the rows add up to 9"), "{problems:?}");
    }

    #[test]
    fn a_row_whose_verdicts_do_not_add_up_is_caught() {
        let rows = [(231, [2, 1, 0, 0, 0, 0, 0])];
        let problems = review_tally(&tally(&rows, &[[2, 1, 0, 0, 0, 0, 0]]));
        assert_eq!(problems, ["line 5: PR 231 has 2 remarks, but its verdicts add up to 1"]);
    }

    #[test]
    fn a_pr_row_twice_is_caught() {
        let rows = [ROWS[0], ROWS[0]];
        let problems = review_tally(&tally(&rows, &[[2, 2, 0, 0, 0, 0, 0]]));
        assert_eq!(problems, ["line 6: PR 231 after PR 231; the rows go by increasing PR, each once"]);
    }

    #[test]
    fn a_malformed_tally_row_is_caught() {
        // Neither row was checked, and the total, left as it was, still matched (Vortex, PR 253).
        let text = tally(&ROWS, &[[9, 5, 2, 0, 2, 0, 0]]).replace(
            "| **Total**",
            "| 233 | 2 | 1 | 0 | 0 | 0 | 0 | 0 |\n| [234](https://github.com/pentest30/mini-nt-os/pull/234) | 1 | 1 | 0 | 0 | 0 | 0 |\n| **Total**",
        );
        let problems = review_tally(&text);
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].starts_with("line 7: a tally row that is neither"), "{problems:?}");
        assert!(problems[1].starts_with("line 8: a tally row that is neither"), "{problems:?}");
    }

    #[test]
    fn rows_outside_the_tally_are_ignored() {
        // Another table of the log, after the tally, with a row of the tally's shape.
        let text = tally(&ROWS, &[[9, 5, 2, 0, 2, 0, 0]])
            + "\n| PR | Où | Remarque | Verdict | Pourquoi | Suite | Commit |\n|---|---|---|---|---|---|---|\n\
               | [233](https://github.com/pentest30/mini-nt-os/pull/233) | 9 | 1 | 0 | 0 | 0 | 0 | 0 |\n";
        assert_eq!(review_tally(&text), Vec::<String>::new());
    }

    #[test]
    fn a_missing_tally_is_caught() {
        let problems = review_tally("## Bilan\n\nNothing yet.\n");
        assert_eq!(problems.len(), 2, "{problems:?}");
    }

    /// Decisions as `docs/03-decisions.md` writes them: the index, then the sections.
    fn decisions(index: &[u32], sections: &[u32]) -> String {
        let mut text = String::from("| # | Décision | Statut |\n|---|---|---|\n");
        for n in index {
            text += &format!("| {n:03} | Une décision | Acceptée |\n");
        }
        for n in sections {
            text += &format!("\n## ADR-{n:03} — Une décision\n\nTexte.\n");
        }
        text
    }

    #[test]
    fn decisions_in_order_pass() {
        assert_eq!(decision_numbers(&decisions(&[27, 28, 29], &[27, 28, 29])), Vec::<String>::new());
    }

    #[test]
    fn adr_030_merged_before_adr_029_is_caught() {
        // Main after the PRs 243 and 244 (2026-12-12), in the index and the sections.
        let problems = decision_numbers(&decisions(&[28, 30, 29], &[28, 30, 29]));
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].contains("the index row of ADR-029 after ADR-030"), "{problems:?}");
        assert!(problems[1].contains("the section of ADR-029 after ADR-030"), "{problems:?}");
    }

    #[test]
    fn two_decisions_with_one_number_are_caught() {
        // The PRs 238 and 239 each proposed an ADR-027 (2026-12-12).
        let problems = decision_numbers(&decisions(&[26, 27, 27], &[26, 27, 27]));
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems.iter().all(|p| p.contains("ADR-027 after ADR-027")), "{problems:?}");
    }

    #[test]
    fn a_decision_without_its_index_row_is_caught() {
        let problems = decision_numbers(&decisions(&[27], &[27, 28]));
        assert_eq!(problems, ["ADR-028 has a section but no index row"]);
    }

    #[test]
    fn the_clause_a_merge_copied_is_caught() {
        // CLAUDE.md at 3987c3ab: the end of one sentence, copied in front of two others.
        let text = "  ReactOS fige à son premier message, un défaut\n  \
                    de ReactOS que le banc contourne en terminant PeaZip. SystemParametersInfo(SPI_GETWORKAREA) rend\n  \
                    centre ses fenêtres. OpenOffice ouvre son Start Center.\n  \
                    de ReactOS que le banc contourne en terminant PeaZip. Ke n'a plus de limite de 64 threads\n";
        let problems = repeated_text(text, REPEATED_WORDS);
        assert_eq!(
            problems,
            ["line 4: \"de ReactOS que le banc contourne en terminant PeaZip.\" repeats line 2 (reword one if the repeat is meant)"]
        );
    }

    #[test]
    fn a_shorter_repeat_passes() {
        let text = "`cargo xtask lint` et `cargo xtask test` passent.\nPuis `cargo xtask lint` et `cargo xtask test` encore.\n";
        assert_eq!(repeated_text(text, REPEATED_WORDS), Vec::<String>::new());
    }
}
