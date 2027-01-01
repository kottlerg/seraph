// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/runs_report.rs

//! `runs-report`: the local runs recorded on a branch (`crate::run_record`), as
//! the block a pull request's body carries.
//!
//! The report holds each run that counts at a commit of the branch's own line,
//! the first parents of its head that the base does not hold. It states what
//! ran, at which commit, and how it ended; which runs the change owes and why
//! is the body's prose. It is made from the records alone, so `pr-check`
//! renders it again and refuses a block that differs.
//!
//! The runs are grouped by launch: one command line on one image. Of each, the
//! runs at the newest commit it ran at are listed, every one of them, and those
//! at earlier commits are counted. A listed run is marked replaced only where
//! docs/testing.md § Coverage tiers (When the runs are owed) says another run's
//! outcome stands for it and the records show which.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::affected::git;
use crate::built_from::short;
use crate::cli::RunsReportArgs;
use crate::commands::release_scope::Digest;
use crate::context::Context as BuildContext;
use crate::error::{Context as _, Result, bail};
use crate::run_record::{self, Image, Kind, PASS, Part, Record, UNFINISHED};
use crate::util::step;

/// The lines the block starts and ends with.
pub const START: &str = "<!-- runs-report -->";
pub const END: &str = "<!-- /runs-report -->";

/// The base whose commits are not the branch's own.
const BASE: &str = "origin/master";

/// The digest of a report with no row it covers.
pub const NO_RUNS: &str = "none";

/// The longest text of a run the report quotes, in characters.
const QUOTE_MAX: usize = 160;

/// Entry point for `cargo xtask runs-report`.
pub fn run(ctx: &BuildContext, args: &RunsReportArgs) -> Result<()>
{
    let report = Report::read(&ctx.root, BASE, &args.head)?;
    for left_out in report.left_out()
    {
        eprintln!("left out: {left_out}");
    }
    let block = report.block();
    match &args.body_file
    {
        None => print!("{block}"),
        Some(file) =>
        {
            let body = std::fs::read_to_string(file)
                .with_context(|| format!("reading {}", file.display()))?;
            std::fs::write(file, with_block(&body, &block)?)
                .with_context(|| format!("writing {}", file.display()))?;
            step(&format!("Runs report written into {}", file.display()));
        }
    }
    Ok(())
}

/// The runs recorded on a branch.
#[derive(Debug, Default)]
pub struct Report
{
    /// The runs that count at a commit of the branch's own line, by the
    /// commit, the newest first, and then in the order they were made.
    pub runs: Vec<Record>,
    /// The runs made at a commit of the line that count at none of them.
    uncounted: Vec<Record>,
    /// The files of the store that hold no record.
    unread: Vec<PathBuf>,
}

impl Report
{
    /// The report of the branch whose head is `head`, over `base`, from the
    /// store of the checkout at `root`.
    ///
    /// # Errors
    /// When git cannot read the branch.
    pub fn read(root: &Path, base: &str, head: &str) -> Result<Self>
    {
        let line = git(
            root,
            &["rev-list", "--first-parent", head, "--not", base, "--"],
        )?;
        let line: Vec<&str> = line.lines().collect();
        let (records, unread) =
            run_record::store(root).map_or_else(Default::default, |s| run_record::read_all(&s));
        Ok(Self {
            unread,
            ..Self::of(&line, records)
        })
    }

    /// The report of `records`, in the order they were made, on the branch
    /// whose commits are `line`, the newest first.
    pub(crate) fn of(line: &[&str], records: Vec<Record>) -> Self
    {
        let place = |commit: &str| line.iter().position(|c| *c == commit);
        let mut runs: Vec<(usize, Record)> = Vec::new();
        let mut uncounted = Vec::new();
        for record in records
        {
            if let Some(at) = record.at.commit().and_then(place)
            {
                runs.push((at, record));
            }
            else if record.at.commit().is_none()
                && record.launcher.as_deref().and_then(place).is_some()
            {
                uncounted.push(record);
            }
        }
        // Stable, so the runs at one commit keep their order.
        runs.sort_by_key(|(at, _)| *at);
        Self {
            runs: runs.into_iter().map(|(_, record)| record).collect(),
            uncounted,
            unread: Vec::new(),
        }
    }

    /// A line for each run or file the report leaves out, saying why.
    fn left_out(&self) -> Vec<String>
    {
        let uncounted = self.uncounted.iter().map(|record| {
            format!(
                "{} ({}): {}",
                record.command,
                record.outcome,
                record.at.reason().unwrap_or_default()
            )
        });
        let unread = self
            .unread
            .iter()
            .map(|path| format!("{} holds no record that reads", path.display()));
        uncounted.chain(unread).collect()
    }

    /// The runs by launch, in the order of their kinds and of each launch's
    /// first listed run.
    fn launches(&self) -> Vec<Launch<'_>>
    {
        let mut by_launch: BTreeMap<(Kind, &str, Vec<&str>), Launch<'_>> = BTreeMap::new();
        for record in &self.runs
        {
            let image = record.image.iter().flat_map(|image| {
                // A separator no command line holds keeps the lists apart.
                let parts = [&image.builds, &image.packs, &image.harnesses];
                parts
                    .into_iter()
                    .flat_map(|list| list.iter().map(String::as_str).chain(["\n"]))
            });
            let launch = by_launch
                .entry((record.kind, &record.command, image.collect()))
                .or_default();
            let newest = launch.listed.first().is_none_or(|r| r.at == record.at);
            if newest
            {
                launch.listed.push(record);
            }
            else
            {
                launch.earlier.push(record);
            }
        }
        let mut launches: Vec<Launch<'_>> = by_launch.into_values().collect();
        launches.sort_by_key(|launch| launch.listed.first().map(|r| (r.kind, r.nanos())));
        launches
    }

    /// The listed runs that did not pass and that no other run's outcome
    /// stands for. An image comparison is none: that the images differ is
    /// what it was asked.
    pub fn standing_failures(&self) -> Vec<&Record>
    {
        self.launches()
            .iter()
            .flat_map(Launch::standing_failures)
            .collect()
    }

    /// The digest of the rows an audit judges: every launch of a host run,
    /// and every fuzz or proof run that failed, at whichever commit and
    /// whatever ran after it. One left unfinished says nothing, so it is left
    /// out, and `pr-check` misses the pass it owes. An audit states the
    /// digest, so the gate can tell a block that only gained passing fuzz and
    /// proof runs since from one the audit has not read (docs/conventions.md
    /// § Pre-merge review). A pass can move a launch in the list and take an
    /// earlier failure off it, so those two kinds are read from the runs and
    /// not from the launches.
    pub fn digest(&self) -> String
    {
        let mut rows: Vec<String> = Vec::new();
        for launch in self.launches()
        {
            if launch.listed.first().is_some_and(|r| r.kind.is_host())
            {
                rows.extend(launch.lines());
            }
        }
        let failed =
            |r: &&Record| !r.kind.is_host() && r.outcome != PASS && r.outcome != UNFINISHED;
        rows.extend(self.runs.iter().filter(failed).map(|r| row(r, None)));
        if rows.is_empty()
        {
            return NO_RUNS.to_owned();
        }
        let mut digest = Digest::new();
        for row in &rows
        {
            digest.field(row);
        }
        digest.hex()
    }

    /// The block, its closing newline included.
    pub fn block(&self) -> String
    {
        let launches = self.launches();
        let mut lines = vec![START.to_owned()];
        if launches.is_empty()
        {
            lines.push("No local run is recorded on this branch.".to_owned());
        }
        else
        {
            lines.push(
                "Local runs recorded on this branch, by `cargo xtask runs-report`:".to_owned(),
            );
            lines.push(String::new());
            lines.extend(launches.iter().flat_map(Launch::lines));
        }
        lines.push(String::new());
        lines.push(format!("Host runs digest: `{}`", self.digest()));
        lines.push(END.to_owned());
        lines.push(String::new());
        lines.join("\n")
    }
}

/// The runs of one launch.
#[derive(Default)]
struct Launch<'a>
{
    /// Those at the newest commit it ran at, in the order they were made.
    listed: Vec<&'a Record>,
    /// Those at earlier commits.
    earlier: Vec<&'a Record>,
}

impl<'a> Launch<'a>
{
    /// Why another run's outcome stands for the listed run `index`, if one's
    /// does.
    fn replaced(&self, index: usize) -> Option<&'static str>
    {
        let record = self.listed.get(index)?;
        let later = self.listed.get(index.saturating_add(1)..)?;
        // A part the user stopped says nothing, as one QEMU's crash ended.
        let crash = |part: &Part| {
            part.outcome == UNFINISHED
                || part
                    .outcome
                    .starts_with(crate::commands::run::classified::QEMU_CRASH_LABEL)
        };
        let failed = || record.parts.iter().filter(|part| part.outcome != PASS);
        if record.outcome == PASS || later.is_empty()
        {
            return None;
        }
        if record.outcome == UNFINISHED
        {
            return Some("the run after it");
        }
        if failed().next().is_some() && failed().all(crash)
        {
            return Some("the run after it, since QEMU crashed");
        }
        // Whether a failure was of a timing check is for a reader, so only a
        // hang is replaced here.
        let hung = failed().next().is_some() && failed().all(|p| p.outcome == "HANG" || crash(p));
        (record.beside && hung && later.iter().any(|r| r.alone && !r.beside))
            .then_some("its `--alone` re-run, since it hung beside another QEMU")
    }

    fn standing_failures(&self) -> Vec<&'a Record>
    {
        self.listed
            .iter()
            .enumerate()
            .filter(|(index, record)| {
                record.outcome != PASS
                    && record.kind != Kind::Images
                    && self.replaced(*index).is_none()
            })
            .map(|(_, record)| *record)
            .collect()
    }

    /// The launch as the report's list gives it.
    fn lines(&self) -> Vec<String>
    {
        let Some(first) = self.listed.first()
        else
        {
            return Vec::new();
        };
        let mut lines = vec![format!("- {} {}", first.kind.name(), code(&first.command))];
        if let Some(image) = &first.image
        {
            lines.push(format!("  - {}", image_text(image)));
        }
        for (index, record) in self.listed.iter().enumerate()
        {
            lines.push(format!("  - {}", row(record, self.replaced(index))));
        }
        if !self.earlier.is_empty()
        {
            let mut outcomes: BTreeMap<&str, usize> = BTreeMap::new();
            for record in &self.earlier
            {
                let count = outcomes.entry(&record.outcome).or_default();
                *count = count.saturating_add(1);
            }
            let outcomes: Vec<String> = outcomes
                .iter()
                .map(|(outcome, count)| format!("{count} {outcome}"))
                .collect();
            lines.push(format!("  - at earlier commits: {}", outcomes.join(", ")));
        }
        lines
    }
}

/// How an image was made and what it boots.
fn image_text(image: &Image) -> String
{
    let made: Vec<String> = image
        .builds
        .iter()
        .chain(&image.packs)
        .map(|command| code(command))
        .collect();
    let boots = if image.harnesses.is_empty()
    {
        "no harness".to_owned()
    }
    else
    {
        image.harnesses.join(", ")
    };
    format!("image: {}; boots {boots}", made.join(", then "))
}

/// A listed run, `replaced` saying why another's outcome stands for it.
fn row(record: &Record, replaced: Option<&str>) -> String
{
    let mut facts = vec![format!(
        "at `{}`: {}",
        short(record.at.commit().unwrap_or_default()),
        record.outcome
    )];
    if let Some(by) = replaced
    {
        facts.push(format!("replaced by {by}"));
    }
    if let Some(detail) = &record.detail
    {
        facts.push(code(detail));
    }
    if record.kind == Kind::Bench
    {
        facts.push(format!("full report `seraph-runs/{}.txt`", record.id));
    }
    let (passed, failed): (Vec<&Part>, Vec<&Part>) =
        record.parts.iter().partition(|part| part.outcome == PASS);
    facts.extend(failed.into_iter().chain(passed).map(part_text));
    if let Some(mib) = record.peak_mib
    {
        facts.push(format!("peak resident memory {mib} MiB"));
    }
    if record.kind == Kind::Boot || record.kind == Kind::Case
    {
        facts.extend(record.accel.clone());
        facts.extend(
            record
                .clocksource
                .as_ref()
                .map(|clock| format!("clocksource {clock}")),
        );
        facts.push(
            match (record.alone, record.beside)
            {
                (true, true) => "`--alone`, but not alone: another QEMU ran beside it",
                (true, false) => "`--alone`",
                (false, true) => "beside another QEMU",
                (false, false) => "no other QEMU seen",
            }
            .to_owned(),
        );
    }
    facts.join("; ")
}

/// One thing a run ran: its name, its outcome, and in parentheses its time, its
/// count and its note.
fn part_text(part: &Part) -> String
{
    let time = part.ms.map(|ms| {
        // Rounded to tenths of a second.
        let tenths = ms.saturating_add(50) / 100;
        format!("{}.{} s", tenths / 10, tenths % 10)
    });
    let count = part.count.map(|count| format!("{count} executions"));
    let note = part.note.as_ref().map(|note| code(note));
    let facts: Vec<String> = [time, count, note].into_iter().flatten().collect();
    let mut text = format!("{} {}", code(&part.name), part.outcome);
    if !facts.is_empty()
    {
        text = format!("{text} ({})", facts.join(", "));
    }
    text
}

/// `text` in a code span on one line, cut at [`QUOTE_MAX`] characters unless it
/// is a command line, which is kept whole.
fn code(text: &str) -> String
{
    let line = text.replace(['`', '\n', '\r'], " ");
    let kept: String = if line.starts_with("cargo xtask ") || line.chars().count() <= QUOTE_MAX
    {
        line
    }
    else
    {
        line.chars().take(QUOTE_MAX).chain("...".chars()).collect()
    };
    format!("`{}`", kept.trim())
}

// ── The block in a body ───────────────────────────────────────────────────────

/// The lines `body` holds its one block at, its first and its last; `None` when
/// it holds none, more than one, or one with no end.
fn place_of(lines: &[&str]) -> Option<(usize, usize)>
{
    let at = |marker: &str| -> Vec<usize> {
        lines
            .iter()
            .enumerate()
            .filter(|(_, line)| line.trim() == marker)
            .map(|(index, _)| index)
            .collect()
    };
    match (&at(START)[..], &at(END)[..])
    {
        ([start], [end]) if start < end => Some((*start, *end)),
        _ => None,
    }
}

/// The block `body` holds, as [`Report::block`] renders one; `None` when it
/// holds no one block.
pub fn block_of(body: &str) -> Option<String>
{
    let lines: Vec<&str> = body.lines().map(str::trim_end).collect();
    let (start, end) = place_of(&lines)?;
    let mut block = lines.get(start..=end)?.join("\n");
    block.push('\n');
    Some(block)
}

/// `body` without its block.
pub fn without_block(body: &str) -> String
{
    let lines: Vec<&str> = body.lines().collect();
    let Some((start, end)) = place_of(&lines)
    else
    {
        return body.to_owned();
    };
    let prose: Vec<&str> = lines
        .iter()
        .enumerate()
        .filter(|(index, _)| !(start..=end).contains(index))
        .map(|(_, line)| *line)
        .collect();
    prose.join("\n")
}

/// `body` with `block` in place of the one it holds, or at the end of its
/// `## Validation` section when it holds none.
///
/// # Errors
/// A body with markers that do not enclose one block, or with neither a block
/// nor the section.
fn with_block(body: &str, block: &str) -> Result<String>
{
    let lines: Vec<&str> = body.lines().collect();
    let marked = lines.iter().any(|l| [START, END].contains(&l.trim()));
    let (before, after) = if let Some((start, end)) = place_of(&lines)
    {
        (
            lines.get(..start).unwrap_or_default().to_vec(),
            lines.get(end.saturating_add(1)..).unwrap_or_default(),
        )
    }
    else if marked
    {
        bail!("the body's {START} and {END} lines do not enclose one block");
    }
    else
    {
        let Some(heading) = lines.iter().position(|l| l.trim() == "## Validation")
        else
        {
            bail!("the body has no `## Validation` section to hold the report");
        };
        let next = lines
            .iter()
            .enumerate()
            .skip(heading.saturating_add(1))
            .find(|(_, line)| line.starts_with("## "))
            .map_or(lines.len(), |(index, _)| index);
        let mut before = lines.get(..next).unwrap_or_default().to_vec();
        while before.last().is_some_and(|line| line.trim().is_empty())
        {
            before.pop();
        }
        before.push("");
        (before, lines.get(next..).unwrap_or_default())
    };
    let mut out = before;
    out.extend(block.lines());
    if after.first().is_some_and(|line| !line.trim().is_empty())
    {
        out.push("");
    }
    out.extend(after);
    let mut out = out.join("\n");
    out.push('\n');
    Ok(out)
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::built_from::At;
    use crate::run_record::FAIL;
    use crate::run_record::tests::boot;

    const LINE: [&str; 3] = ["cccccccccccccccc", "bbbbbbbbbbbbbbbb", "aaaaaaaaaaaaaaaa"];

    /// A boot at `commit` whose one run ended as `outcome`.
    fn ended(nanos: u64, commit: &str, outcome: &str) -> Record
    {
        let mut record = boot(nanos, commit);
        record.parts[0].outcome = outcome.to_owned();
        if outcome != PASS
        {
            FAIL.clone_into(&mut record.outcome);
        }
        record
    }

    fn report(records: Vec<Record>) -> Report
    {
        Report::of(&LINE, records)
    }

    fn standing(records: Vec<Record>) -> Vec<String>
    {
        let report = report(records);
        let failures = report.standing_failures();
        failures.iter().map(|r| r.id.clone()).collect()
    }

    // Defect caught: a run of another branch, or of a tree no commit holds, in
    // the report, and one left out with nothing said.
    #[test]
    fn a_report_holds_the_runs_that_count_on_the_branch_alone()
    {
        let mut nowhere = boot(3, LINE[0]);
        nowhere.at = At::Nowhere("edited".to_owned());
        let mut elsewhere = nowhere.clone();
        elsewhere.launcher = Some("dddd".to_owned());
        let report = report(vec![
            boot(1, LINE[2]),
            boot(2, "dddddddddddddddd"),
            nowhere,
            elsewhere,
            boot(4, LINE[0]),
            boot(5, LINE[2]),
        ]);
        let ids: Vec<&str> = report.runs.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["4-7", "1-7", "5-7"]);
        assert_eq!(
            report.left_out(),
            ["cargo xtask run --runs 1 (PASS): edited"]
        );
    }

    #[test]
    fn a_launch_lists_its_newest_commit_and_counts_the_others()
    {
        let mut other = boot(5, LINE[1]);
        other.command.push_str(" --icount");
        let block = report(vec![
            ended(1, LINE[2], "FAIL"),
            boot(2, LINE[2]),
            boot(3, LINE[0]),
            boot(4, LINE[0]),
            other,
        ])
        .block();
        let row = "  - at `cccccccccccc`: PASS; `run 1` PASS (12.3 s); kvm; clocksource tsc; \
                   no other QEMU seen";
        let image = "  - image: `cargo xtask build`; boots ktest";
        let digest = report(Vec::new()).block();
        assert!(digest.contains("No local run is recorded"), "{digest}");
        assert!(digest.contains("digest: `none`"), "{digest}");
        let lines: Vec<&str> = block.lines().collect();
        assert_eq!(
            lines[..9],
            [
                START,
                "Local runs recorded on this branch, by `cargo xtask runs-report`:",
                "",
                "- boot `cargo xtask run --runs 1`",
                image,
                row,
                row,
                "  - at earlier commits: 1 FAIL, 1 PASS",
                "- boot `cargo xtask run --runs 1 --icount`",
            ]
        );
        assert_eq!(lines.last(), Some(&END));
    }

    // Defect caught: a failure hidden by a later pass the rules give no weight,
    // and a run the rules replace that still stands.
    #[test]
    fn a_failure_stands_unless_the_rules_replace_it()
    {
        let at = LINE[0];
        let pass = |n| boot(n, at);
        let hang = |beside| {
            let mut record = ended(1, at, "HANG");
            record.beside = beside;
            record
        };
        let mut alone = pass(2);
        alone.alone = true;
        assert_eq!(standing(vec![ended(1, at, "FAIL"), pass(2)]), ["1-7"]);
        assert_eq!(standing(vec![ended(1, at, "FAIL"), alone.clone()]), ["1-7"]);
        assert_eq!(
            standing(vec![ended(1, at, "QEMU-CRASH rc=139"), pass(2)]),
            [""; 0]
        );
        assert_eq!(
            standing(vec![pass(0), ended(1, at, "QEMU-CRASH rc=139")]),
            ["1-7"]
        );
        assert_eq!(standing(vec![hang(true), pass(2)]), ["1-7"]);
        assert_eq!(standing(vec![hang(false), alone.clone()]), ["1-7"]);
        assert_eq!(standing(vec![hang(true), alone.clone()]), [""; 0]);
        // One whose own QEMUs ran side by side was not alone, and says so.
        let mut crowded = alone.clone();
        crowded.beside = true;
        assert!(row(&crowded, None).ends_with("another QEMU ran beside it"));
        assert!(row(&alone, None).ends_with("`--alone`"));
        assert_eq!(standing(vec![hang(true), crowded]), ["1-7"]);
        // The re-run's outcome is the one that stands.
        alone.parts[0].outcome = "HANG".to_owned();
        FAIL.clone_into(&mut alone.outcome);
        assert_eq!(standing(vec![hang(true), alone]), ["2-7"]);
        let mut unfinished = pass(1);
        UNFINISHED.clone_into(&mut unfinished.outcome);
        assert_eq!(standing(vec![unfinished.clone(), pass(2)]), [""; 0]);
        assert_eq!(standing(vec![unfinished]), ["1-7"]);
        let mut stopped = ended(1, at, "FAIL");
        stopped.parts.push(Part {
            outcome: UNFINISHED.to_owned(),
            ..Part::default()
        });
        assert_eq!(standing(vec![stopped, pass(2)]), ["1-7"]);
        let mut images = ended(1, at, "FAIL");
        images.kind = Kind::Images;
        assert_eq!(standing(vec![images]), [""; 0]);
    }

    // Defect caught: a host run dropped or changed after the audit read it,
    // which the gate lets through; and a proof run a sync owes that costs an
    // audit.
    #[test]
    fn the_digest_changes_with_every_row_an_audit_judges_and_no_other()
    {
        let of = |records: Vec<Record>| report(records).digest();
        let host = boot(1, LINE[1]);
        let digest = of(vec![host.clone()]);
        assert_ne!(digest, NO_RUNS);
        let mut proof = boot(2, LINE[0]);
        proof.kind = Kind::Proof;
        assert_eq!(of(vec![host.clone(), proof.clone()]), digest);
        assert_eq!(of(vec![proof.clone()]), NO_RUNS);
        FAIL.clone_into(&mut proof.outcome);
        assert_ne!(of(vec![host.clone(), proof]), digest);
        assert_ne!(of(Vec::new()), digest);
        assert_ne!(of(vec![host.clone(), boot(3, LINE[1])]), digest);
        let mut slower = host;
        slower.parts[0].ms = Some(99_999);
        assert_ne!(of(vec![slower]), digest);
    }

    // Defect caught: a passing proof or fuzz run made after the audit that
    // owes the audit again, because it took an earlier failure off the list or
    // moved its launch past another's.
    #[test]
    fn a_passing_proof_run_leaves_the_digest_of_earlier_failures()
    {
        let of = |records: &[Record]| report(records.to_vec()).digest();
        let proof = |nanos, at, outcome: &str, target: &str| {
            let mut record = ended(nanos, at, outcome);
            record.kind = Kind::Proof;
            record.command.push_str(target);
            if outcome == UNFINISHED
            {
                UNFINISHED.clone_into(&mut record.outcome);
            }
            record
        };
        let mut runs = vec![
            proof(1, LINE[1], FAIL, " a"),
            proof(2, LINE[1], "QEMU-CRASH rc=139", " b"),
        ];
        let digest = of(&runs);
        for pass in [
            proof(7, LINE[1], UNFINISHED, " b"),
            proof(3, LINE[1], PASS, " b"),
            proof(4, LINE[1], PASS, " a"),
            proof(5, LINE[0], PASS, " a"),
        ]
        {
            runs.push(pass);
            assert_eq!(of(&runs), digest);
        }
        runs.push(proof(6, LINE[0], FAIL, " b"));
        assert_ne!(of(&runs), digest);
    }

    // Defect caught: a block GitHub returns with CRLF line ends read as another
    // one, or a second write that leaves two.
    #[test]
    fn a_block_goes_into_the_validation_section_once()
    {
        let (one, two) = (
            report(vec![boot(1, LINE[0])]).block(),
            report(Vec::new()).block(),
        );
        let body = "## Validation\n\nProse.\n\n## Files\n\nx\n";
        let first = with_block(body, &one).unwrap();
        assert_eq!(
            first,
            format!("## Validation\n\nProse.\n\n{one}\n## Files\n\nx\n")
        );
        assert_eq!(block_of(&first.replace('\n', "\r\n")), Some(one));
        let second = with_block(&first, &two).unwrap();
        assert_eq!(block_of(&second), Some(two.clone()));
        assert_eq!(without_block(&second).matches("runs-report").count(), 0);
        assert!(second.ends_with("\n## Files\n\nx\n"), "{second}");
        assert_eq!(block_of(body), None);
        with_block("## Files\n", &two).unwrap_err();
        with_block(&format!("{first}{two}"), &two).unwrap_err();
        assert_eq!(block_of(&format!("{first}{two}")), None);
    }

    // Defect caught: text of a guest's log that ends the code span or the
    // block it is quoted in.
    #[test]
    fn a_quoted_text_stays_in_its_code_span()
    {
        assert_eq!(
            code("a `b`\n<!-- /runs-report -->"),
            "`a  b  <!-- /runs-report -->`"
        );
        assert_eq!(code(&"x".repeat(200)).len(), QUOTE_MAX + "`...`".len());
        let command = format!("cargo xtask bench-check {}", "log ".repeat(60));
        assert_eq!(code(&command), format!("`{}`", command.trim()));
    }
}
