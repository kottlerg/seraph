// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/cells.rs

//! cells command: the CI cells a change owes (docs/testing.md § Coverage
//! tiers). Each file the change touches is placed by the layer record
//! (`crate::layers`), and the change owes the cells of its most demanding
//! file: a kernel-layer file or an input of every cell owes every cell, a
//! services-layer file the svctest and usertest cells and the bench cell's
//! ubench boots, a programs-layer file the usertest cells alone, and
//! documentation or host tooling alone owes no boot.
//! Without a base the command owes every cell.
//!
//! The base is a commit (`--since`), or the newest commit of a revision's
//! first-parent history whose `build-test` run on a push to `master` passed
//! (`--since-green`, a push to `master`: a cell a red or unfinished `master`
//! run left unproven stays owed until a run passes it), or passed, or has
//! not finished with no newer commit's run red or cancelled
//! (`--since-covered`, a pull request: a cell a `master` run is still
//! proving is left to that run, and one a red or cancelled run left
//! unproven, or took in and failed on, stays owed). The diff is taken from the merge base of the base
//! and `HEAD` (`affected::changed_files`). `build-test.yml` builds its
//! validate, build and bench matrices from `--github-output`.
//!
//! The selection also says whether the run owes the kani jobs, which prove
//! from the same base. A run proves the change no other run proves or is
//! proving, so a pull request whose base is the revision `--since-covered`
//! names itself, `master`'s tip, whose own run passed or is proving its
//! change, owes no proof: `master`'s push run of its merge proves its own
//! change. While a red or cancelled `master` run leaves a change unproven,
//! the base lies below the tip and the pull request's run proves from it, so
//! a head that merges onto a red tip shows the tip's proofs green too
//! (docs/conventions.md § CI Gating). Every other run owes the kani jobs.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::affected::{self, Workspace};
use crate::cli::{CellsArgs, Tester};
use crate::context::Context as BuildContext;
use crate::error::{Context as _, Result, bail};
use crate::fuzz_targets;
use crate::layers::{self, Class, Layer, Placed, Presence};

/// The architectures every validate and bench cell runs on.
const ARCHES: [&str; 2] = ["x86_64", "riscv64"];

/// The profiles of the validate cells.
const PROFILES: [&str; 2] = ["debug", "release"];

/// The testers of the validate cells, in the order the workflow lists them.
const TESTERS: [Tester; 3] = [Tester::Svctest, Tester::Usertest, Tester::Ktest];

/// The history `--since-green` and `--since-covered` search, in
/// first-parent commits, and the `master` runs they read.
const GREEN_SEARCH: u32 = 200;

/// Which `master` runs make a commit a base: the runs that prove the cells
/// of the change before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Proving
{
    /// A run that passed (`--since-green`).
    Passed,
    /// A run that passed, or one that has not finished with no red or
    /// cancelled run on a newer commit (`--since-covered`).
    PassedOrRunning,
}

impl Proving
{
    /// How the selection's log names the base this way gives.
    fn describe(self) -> &'static str
    {
        match self
        {
            Self::Passed => "passed",
            Self::PassedOrRunning => "passed, or has not finished below no red or cancelled run",
        }
    }
}

/// What a change owes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owed
{
    /// The testers whose validate cells it owes, on every architecture and
    /// profile.
    pub testers: &'static [Tester],
    /// Whether it owes the bench cell, whose ubench boots measure the
    /// ubench and fsbench suites.
    pub bench: bool,
    /// Whether it owes the bench cell's ktest boots (the bench-only ktest
    /// image) too.
    pub ktest_bench: bool,
}

/// Every cell.
pub const EVERY_CELL: Owed = Owed {
    testers: &TESTERS,
    bench: true,
    ktest_bench: true,
};

/// No cell.
const NO_CELL: Owed = Owed {
    testers: &[],
    bench: false,
    ktest_bench: false,
};

/// What a change whose most demanding file is of `class` owes: the cells
/// whose images hold that file's layer. The ktest image holds the kernel
/// layer alone, and so does the bench cell's ktest image; the svctest image
/// and the bench cell's ubench image hold the services layer and the kernel
/// layer below it, and no file of the programs layer; the usertest image
/// holds every layer (`layers::Image`).
#[must_use]
pub fn owed_by(class: Class) -> Owed
{
    match class
    {
        Class::Docs | Class::Host => NO_CELL,
        Class::Layer(Layer::Programs) => Owed {
            testers: &[Tester::Usertest],
            bench: false,
            ktest_bench: false,
        },
        Class::Layer(Layer::Services) => Owed {
            testers: &[Tester::Svctest, Tester::Usertest],
            bench: true,
            ktest_bench: false,
        },
        Class::Layer(Layer::Kernel) | Class::Build => EVERY_CELL,
    }
}

/// The selection: the base it was made from and how, each changed file's
/// placement, and what the change owes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection
{
    /// The base and how it was chosen; `None` when there is none.
    pub base: Option<(String, String)>,
    /// Each changed file and its placement.
    pub placed: Vec<(String, Placed)>,
    /// What the change owes.
    pub owed: Owed,
    /// The fuzz targets the change owes ([`fuzz_owed`]).
    pub fuzz: FuzzOwed,
    /// Why the run owes the kani jobs; `None` when it does not: a pull
    /// request whose base is `master`'s tip ([`kani_owed`]).
    pub kani: Option<String>,
}

/// The fuzz targets' package: its binaries, one per target, and its
/// manifest, which names the crates they fuzz.
const FUZZ_TARGETS: &str = "xtask/fuzz/targets";

/// The fuzz engine's package, which every target links.
const FUZZ_ENGINE: &str = "xtask/fuzz/engine";

/// The wrapper shim's package, whose `sancov-rustc` mode builds every
/// target.
const FUZZ_SHIM: &str = "xtask/wrapper-shim";

/// The files beside the packages above whose change can change every
/// target's run: the workflow that defines the fuzz job, the fuzz driver
/// (`cargo xtask fuzz` and the target list it runs), and the code that
/// installs the wrapper shim.
const FUZZ_EVERY: &[&str] = &[
    ".github/workflows/build-test.yml",
    "xtask/src/commands/fuzz.rs",
    "xtask/src/fuzz_targets.rs",
    "xtask/src/rust_src.rs",
];

/// The package of the rest of xtask, an input of the fuzz job only in
/// [`FuzzScope::Every`]: on a push to `master` and on a pull request whose
/// base lies below `master`'s tip.
const FUZZ_DRIVER: &str = "xtask";

/// The workflows, inputs of the fuzz job only in [`FuzzScope::Every`].
const FUZZ_WORKFLOWS: &[&str] = &[".github/workflows/"];

/// Which targets a run owes when its change owes the fuzz job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FuzzScope
{
    /// Each target the change can affect (a pull request whose base is
    /// `master`'s tip, a dispatch from a commit).
    Owed,
    /// Every target, when the change can affect any target or reaches xtask
    /// or a workflow (a push to `master`, a pull request whose base lies
    /// below `master`'s tip, a run with no base): the run that catches a
    /// target the narrower selection missed, and its repeat after a red or
    /// cancelled `master` run.
    Every,
}

/// The fuzz targets a change owes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FuzzOwed
{
    /// Why every target is owed; `None` when not.
    pub every: Option<String>,
    /// Otherwise each owed target, by name, with why.
    pub targets: Vec<(String, String)>,
}

impl FuzzOwed
{
    /// Every target, for `why`.
    fn every(why: impl Into<String>) -> Self
    {
        Self {
            every: Some(why.into()),
            targets: Vec::new(),
        }
    }

    /// Whether the change owes the fuzz job.
    fn owed(&self) -> bool
    {
        self.every.is_some() || !self.targets.is_empty()
    }

    /// The arguments of `cargo xtask fuzz` that run the owed targets:
    /// `--all`, or each target's name; empty when none is owed.
    fn args(&self) -> String
    {
        if self.every.is_some()
        {
            return "--all".to_owned();
        }
        let names: Vec<&str> = self.targets.iter().map(|(name, _)| name.as_str()).collect();
        names.join(" ")
    }
}

/// A fuzz target and the directories of the crates it fuzzes.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FuzzTarget
{
    name: String,
    crates: Vec<String>,
}

/// The fuzz targets of the checkout at `root`, the planted ones aside, each
/// with the crates it fuzzes ([`target_crates`]).
fn fuzz_targets(root: &Path, workspace: &Workspace) -> Result<Vec<FuzzTarget>>
{
    let manifest_path = root.join(FUZZ_TARGETS).join("Cargo.toml");
    let manifest = std::fs::read_to_string(&manifest_path)
        .with_context(|| format!("reading {}", manifest_path.display()))?;
    let deps = manifest_deps(&manifest);
    let mut targets = Vec::new();
    for name in fuzz_targets::target_names(root)?
    {
        if fuzz_targets::is_planted(&name)
        {
            continue;
        }
        let path = root
            .join(fuzz_targets::TARGETS_DIR)
            .join(format!("{name}.rs"));
        let source = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        let crates = target_crates(&source, &deps, workspace);
        targets.push(FuzzTarget { name, crates });
    }
    Ok(targets)
}

/// The path dependencies of the fuzz targets' manifest `manifest`, each as
/// the name its sources call it by (the key, `-` read as `_`) and its
/// directory relative to the root; the engine aside, which every target
/// links.
fn manifest_deps(manifest: &str) -> Vec<(String, String)>
{
    let mut deps = Vec::new();
    let mut in_deps = false;
    for line in manifest.lines().map(str::trim)
    {
        if line.starts_with('[')
        {
            in_deps = line == "[dependencies]";
            continue;
        }
        if !in_deps
        {
            continue;
        }
        let Some((key, value)) = line.split_once('=')
        else
        {
            continue;
        };
        let Some(path) = value
            .split_once("path = \"")
            .and_then(|(_, rest)| rest.split_once('"'))
            .map(|(path, _)| path)
        else
        {
            continue;
        };
        let dir = normalize(&format!("{FUZZ_TARGETS}/{path}"));
        if dir != FUZZ_ENGINE
        {
            deps.push((key.trim().replace('-', "_"), dir));
        }
    }
    deps
}

/// `path` with each `..` component taken against the one before it.
fn normalize(path: &str) -> String
{
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/')
    {
        match part
        {
            ".." =>
            {
                parts.pop();
            }
            "" | "." =>
            {}
            _ => parts.push(part),
        }
    }
    parts.join("/")
}

/// The directories of the crates the target of `source` fuzzes: the package
/// its checked-in inputs (`inputs: Some("<dir>")`) lie in, and each of
/// `deps` (the manifest's, [`manifest_deps`]) whose name the source calls
/// a path through (`<name>::`), in that order, each once.
fn target_crates(source: &str, deps: &[(String, String)], workspace: &Workspace) -> Vec<String>
{
    let mut crates: Vec<String> = Vec::new();
    let inputs = source
        .split_once("inputs: Some(\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(dir, _)| dir);
    if let Some(package) = inputs.and_then(|dir| workspace.package_of(dir))
    {
        crates.push(package.dir.clone());
    }
    for (name, dir) in deps
    {
        let called = source.match_indices(&format!("{name}::")).any(|(at, _)| {
            source
                .get(..at)
                .and_then(|before| before.chars().next_back())
                .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
        });
        if called && !crates.contains(dir)
        {
            crates.push(dir.clone());
        }
    }
    crates
}

/// The fuzz targets of `targets` the change `changed` owes in `scope`.
/// Every target, when the change is an input of every build, of
/// [`FUZZ_EVERY`], of the targets' package (Markdown aside), or of the
/// engine's or the wrapper shim's build. Otherwise each target the change
/// reaches through an input of the build of a crate it fuzzes, and each
/// target with no crate known, so a selection that cannot read a target runs
/// it. In [`FuzzScope::Every`], every target when any is owed, or when the
/// change reaches xtask's build or a workflow.
fn fuzz_owed(
    workspace: &Workspace,
    targets: &[FuzzTarget],
    changed: &[String],
    scope: FuzzScope,
) -> Result<FuzzOwed>
{
    let wide = affected::first_under(changed, affected::WORKSPACE_WIDE)
        .or_else(|| affected::first_under(changed, FUZZ_EVERY))
        .or_else(|| {
            changed
                .iter()
                .find(|f| affected::under(f, FUZZ_TARGETS) && !affected::is_markdown(f))
        });
    if let Some(file) = wide
    {
        return Ok(FuzzOwed::every(file.clone()));
    }
    let named =
        |input: affected::Input| format!("{}, an input of crate {}", input.file, input.package);
    for dir in [FUZZ_ENGINE, FUZZ_SHIM]
    {
        if let Some(input) = workspace.first_input(dir, changed)?
        {
            return Ok(FuzzOwed::every(named(input)));
        }
    }
    let mut owed = Vec::new();
    for target in targets
    {
        if target.crates.is_empty()
        {
            owed.push((
                target.name.clone(),
                "no crate it fuzzes is known".to_owned(),
            ));
            continue;
        }
        for dir in &target.crates
        {
            if let Some(input) = workspace.first_input(dir, changed)?
            {
                owed.push((target.name.clone(), named(input)));
                break;
            }
        }
    }
    if scope == FuzzScope::Every
    {
        let why = match owed.first()
        {
            Some((name, why)) => Some(format!("{why}, which target {name} fuzzes")),
            None => match workspace.first_input(FUZZ_DRIVER, changed)?
            {
                Some(input) => Some(named(input)),
                None => affected::first_under(changed, FUZZ_WORKFLOWS).cloned(),
            },
        };
        return Ok(why.map_or_else(FuzzOwed::default, FuzzOwed::every));
    }
    Ok(FuzzOwed {
        every: None,
        targets: owed,
    })
}

/// Entry point for `cargo xtask cells`.
pub fn run(ctx: &BuildContext, args: &CellsArgs) -> Result<()>
{
    // A push to master runs every fuzz target its change can reach any of,
    // and so does a pull request's run that proves a change a red or
    // cancelled master run left unproven (covered_scope).
    let mut scope = if args.since_green.is_some()
    {
        FuzzScope::Every
    }
    else
    {
        FuzzScope::Owed
    };
    let (base, kani) = match (&args.since, &args.since_green, &args.since_covered)
    {
        (Some(commit), None, None) => (
            Some((commit.clone(), format!("--since {commit}"))),
            Some("the base is given".to_owned()),
        ),
        (None, Some(rev), None) => (
            green_base(&ctx.root, rev, Proving::Passed).map(|(commit, how, _)| (commit, how)),
            Some("a push to master proves every commit since its base".to_owned()),
        ),
        (None, None, Some(rev)) =>
        {
            let base = green_base(&ctx.root, rev, Proving::PassedOrRunning);
            let found = base
                .as_ref()
                .map(|(commit, _, tip)| (commit.as_str(), *tip));
            let kani = kani_owed(rev, found);
            scope = covered_scope(found);
            (base.map(|(commit, how, _)| (commit, how)), kani)
        }
        (None, None, None) => (None, Some("no base".to_owned())),
        _ => bail!("give one of --since, --since-green and --since-covered"),
    };
    let mut selection = select(&ctx.root, base, scope)?;
    selection.kani = kani;
    print!("{}", report(&selection));
    if let Some(file) = &args.github_output
    {
        append(file, &github_output(&selection))?;
    }
    Ok(())
}

/// The selection from `base` to the working tree of the checkout at `root`,
/// the fuzz targets in `scope`.
fn select(root: &Path, base: Option<(String, String)>, scope: FuzzScope) -> Result<Selection>
{
    let Some((commit, how)) = base
    else
    {
        return Ok(Selection {
            base: None,
            placed: Vec::new(),
            owed: EVERY_CELL,
            fuzz: FuzzOwed::every("no base"),
            kani: Some("no base".to_owned()),
        });
    };
    let changed = affected::changed_files(root, &commit)?;
    let workspace = Workspace::load(root)?;
    let fuzz = fuzz_owed(
        &workspace,
        &fuzz_targets(root, &workspace)?,
        &changed,
        scope,
    )?;
    let (placed, owed) = place_change(&workspace, changed, |file| {
        if root.join(file).exists()
        {
            Presence::Present
        }
        else
        {
            Presence::Deleted
        }
    })?;
    Ok(Selection {
        base: Some((commit, how)),
        placed,
        owed,
        fuzz,
        kani: Some("the base is given".to_owned()),
    })
}

/// Why a pull request's run owes the kani jobs, `base` being the base
/// `--since-covered rev` found (the commit, and whether it is `rev`'s own
/// commit); `None` when it owes none. A base that is `rev` itself, `master`'s
/// tip, leaves `master`'s change to `master`'s run of it, which passed or is
/// proving it, and the pull request's own change to `master`'s push run of its
/// merge. A base below the tip means a red or cancelled `master` run left the
/// change since it unproven, so the run proves from it, its own change
/// included. No base owes every proof.
fn kani_owed(rev: &str, base: Option<(&str, bool)>) -> Option<String>
{
    match base
    {
        None => Some("no base".to_owned()),
        Some((_, true)) => None,
        Some((commit, false)) => Some(format!(
            "the base {commit} lies below {rev}: a red or cancelled master run left the change \
             since it unproven"
        )),
    }
}

/// The fuzz scope of a pull request's run, `base` being the base
/// `--since-covered` found (the commit, and whether it is the tip's own),
/// as [`kani_owed`] reads it. A base at `master`'s tip leaves `master`'s
/// change to `master`'s run, which runs every target it owes, so the run
/// owes the targets its own change reaches. A base below the tip means a red
/// or cancelled `master` run left the change since it unproven, a fuzz run
/// that failed on a target the pull request's change does not reach among
/// what it may have left, so the run owes every target as that push run did;
/// so does no base.
fn covered_scope(base: Option<(&str, bool)>) -> FuzzScope
{
    match base
    {
        Some((_, true)) => FuzzScope::Owed,
        Some((_, false)) | None => FuzzScope::Every,
    }
}

/// Each of `changed` placed in `workspace`'s layer record, `presence` saying
/// whether the working tree holds it, and what the change owes.
///
/// # Errors
/// A changed file no row places, each named.
fn place_change(
    workspace: &Workspace,
    changed: Vec<String>,
    presence: impl Fn(&str) -> Presence,
) -> Result<(Vec<(String, Placed)>, Owed)>
{
    let mut placed = Vec::new();
    let mut unplaced = Vec::new();
    for file in changed
    {
        match layers::place(workspace, &file, presence(&file))
        {
            Ok(p) => placed.push((file, p)),
            Err(e) => unplaced.push(e.to_string()),
        }
    }
    if !unplaced.is_empty()
    {
        bail!(
            "cells: {} changed file(s) no row places:\n  {}",
            unplaced.len(),
            unplaced.join("\n  ")
        );
    }
    let owed = most_demanding(&placed).map_or(NO_CELL, |(_, p)| owed_by(p.class));
    Ok((placed, owed))
}

/// The most demanding of `placed`, the first on a tie.
fn most_demanding(placed: &[(String, Placed)]) -> Option<&(String, Placed)>
{
    placed.iter().reduce(|best, next| {
        if next.1.class.demand() > best.1.class.demand()
        {
            next
        }
        else
        {
            best
        }
    })
}

/// The base `--since-green rev` (`proving` [`Proving::Passed`]) or
/// `--since-covered rev` names: the newest commit of `rev`'s first-parent
/// history with a `build-test` run on a push to `master` that `proving`
/// counts, with how it was chosen and whether it is `rev`'s own commit;
/// `None`, after a warning, when the history or the runs cannot be read or
/// hold no such commit, so the change owes every cell.
fn green_base(root: &Path, rev: &str, proving: Proving) -> Option<(String, String, bool)>
{
    let found = first_parents(root, rev).and_then(|history| {
        let runs = master_runs(root)?;
        Ok(found_base(&history, &runs, proving))
    });
    let how = proving.describe();
    match found
    {
        Ok(Some((commit, tip))) => Some((
            commit,
            format!("the newest commit of {rev}'s first-parent history whose master run {how}"),
            tip,
        )),
        Ok(None) =>
        {
            println!(
                "WARNING: no commit of {rev}'s last {GREEN_SEARCH} first-parent commits has a \
                 master run that {how}; every cell is owed"
            );
            None
        }
        Err(e) =>
        {
            println!("WARNING: the master runs could not be read ({e:#}); every cell is owed");
            None
        }
    }
}

/// The base of `history` (`rev`'s first-parent history, newest first) that
/// `proving` counts in `runs` ([`base_commit`]), and whether it is `rev`'s
/// own commit, the first of `history`.
fn found_base(history: &[String], runs: &json::Value, proving: Proving) -> Option<(String, bool)>
{
    base_commit(history, runs, proving)
        .map(|commit| (commit.clone(), history.first() == Some(commit)))
}

/// Why a pull request's run owes the kani jobs, from `history`, the
/// first-parent history of `rev` (`master`'s tip) newest first, and `runs`,
/// `gh run list`'s list of `master`'s push runs: [`kani_owed`] of the base
/// `--since-covered rev` finds in them. `None` when it owes none.
#[cfg(test)]
pub(crate) fn pull_request_kani(rev: &str, history: &[String], runs: &json::Value)
-> Option<String>
{
    let base = found_base(history, runs, Proving::PassedOrRunning);
    kani_owed(
        rev,
        base.as_ref().map(|(commit, tip)| (commit.as_str(), *tip)),
    )
}

/// The first-parent history of `rev`, newest first, `GREEN_SEARCH` long at
/// most.
fn first_parents(root: &Path, rev: &str) -> Result<Vec<String>>
{
    let count = format!("--max-count={GREEN_SEARCH}");
    let out = affected::git(root, &["rev-list", "--first-parent", &count, rev, "--"])?;
    Ok(out.lines().map(str::to_owned).collect())
}

/// The newest `build-test` runs on pushes to `master`, as `gh run list`
/// gives each: its head commit, status and conclusion.
fn master_runs(root: &Path) -> Result<json::Value>
{
    let limit = GREEN_SEARCH.to_string();
    let runs = crate::gh::json(
        root,
        &[
            "run",
            "list",
            "--workflow",
            "build-test.yml",
            "--branch",
            "master",
            "--event",
            "push",
            "--limit",
            &limit,
            "--json",
            "headSha,status,conclusion,attempt",
        ],
    )?;
    if !matches!(runs, json::Value::Array(_))
    {
        bail!("gh run list returned no list");
    }
    Ok(runs)
}

/// What a commit's newest `master` run proved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RunState
{
    /// It concluded `success`.
    Passed,
    /// Its first attempt has not finished.
    Running,
    /// It failed, was cancelled or was skipped, or a re-run of it has not
    /// finished: it proved nothing yet.
    Unproven,
    /// The commit has no run.
    None,
}

/// The state of the newest run of `commit` in `runs` (`gh run list`'s list,
/// newest first). A re-run in progress (`attempt` above 1) follows an
/// attempt that concluded, most often without succeeding, so it counts as
/// unproven until it concludes: its commit's change stays owed meanwhile.
fn run_state(runs: &[json::Value], commit: &str) -> RunState
{
    let Some(run) = runs
        .iter()
        .find(|run| run.get("headSha").and_then(json::Value::as_str) == Some(commit))
    else
    {
        return RunState::None;
    };
    if run.get("status").and_then(json::Value::as_str) != Some("completed")
    {
        if run
            .get("attempt")
            .and_then(json::Value::as_u64)
            .unwrap_or(1)
            > 1
        {
            RunState::Unproven
        }
        else
        {
            RunState::Running
        }
    }
    else if run.get("conclusion").and_then(json::Value::as_str) == Some("success")
    {
        RunState::Passed
    }
    else
    {
        RunState::Unproven
    }
}

/// The first commit of `history` (newest first) whose run in `runs`
/// (`gh run list`'s list) `proving` counts: one that concluded `success`,
/// and with [`Proving::PassedOrRunning`] one that has not finished, unless a
/// newer commit of `history` has a red, cancelled or skipped run. A run that
/// proved nothing leaves its commit's change owed, and a running commit below
/// it too: the newer commit's push run took that change in and failed, so
/// the running commit's own run is the only one left to prove it, and it may
/// still fail.
fn base_commit<'a>(
    history: &'a [String],
    runs: &json::Value,
    proving: Proving,
) -> Option<&'a String>
{
    let runs = runs.as_array().map_or(&[][..], Vec::as_slice);
    let mut below_unproven = false;
    history.iter().find(|commit| match run_state(runs, commit)
    {
        RunState::Passed => true,
        RunState::Running => proving == Proving::PassedOrRunning && !below_unproven,
        RunState::Unproven =>
        {
            below_unproven = true;
            false
        }
        RunState::None => false,
    })
}

/// The tester's name as the workflow's matrix writes it.
fn tester_name(tester: Tester) -> &'static str
{
    match tester
    {
        Tester::Svctest => "svctest",
        Tester::Usertest => "usertest",
        Tester::Ktest => "ktest",
    }
}

/// The log of a selection: the base, each changed file with its class and
/// why, and the owed cells.
fn report(selection: &Selection) -> String
{
    let mut out = String::new();
    match &selection.base
    {
        None => out.push_str("==> cells: no base, so every cell is owed\n"),
        Some((commit, how)) =>
        {
            let _ = writeln!(
                out,
                "==> cells: the change from {commit} ({how}): {} file(s)",
                selection.placed.len()
            );
            for (file, placed) in &selection.placed
            {
                let _ = writeln!(out, "  {:<8}  {file}: {}", placed.class.label(), placed.why);
            }
            if let Some((file, placed)) = most_demanding(&selection.placed)
            {
                let _ = writeln!(
                    out,
                    "==> the most demanding file: {file} ({})",
                    placed.class.label()
                );
            }
        }
    }
    let owed = selection.owed;
    let validate: Vec<String> = validate_cells(owed)
        .iter()
        .map(|(arch, profile, tester)| format!("{arch} {profile} {tester}"))
        .collect();
    let _ = writeln!(
        out,
        "==> validate cells owed: {}",
        if validate.is_empty()
        {
            "none".to_owned()
        }
        else
        {
            validate.join(", ")
        }
    );
    let _ = writeln!(
        out,
        "==> bench cell owed, on {}: {}",
        ARCHES.join(" and "),
        match (owed.bench, owed.ktest_bench)
        {
            (false, _) => "no",
            (true, false) => "the ubench boots",
            (true, true) => "the ktest and ubench boots",
        }
    );
    let fuzz = &selection.fuzz;
    match &fuzz.every
    {
        Some(why) =>
        {
            let _ = writeln!(out, "==> fuzz targets owed: every target ({why})");
        }
        None if fuzz.targets.is_empty() =>
        {
            let _ = writeln!(out, "==> fuzz targets owed: none");
        }
        None =>
        {
            let _ = writeln!(out, "==> fuzz targets owed: {}", fuzz.targets.len());
            for (name, why) in &fuzz.targets
            {
                let _ = writeln!(out, "  {name}: {why}");
            }
        }
    }
    let _ = writeln!(
        out,
        "==> kani jobs owed: {}",
        selection.kani.as_ref().map_or_else(
            || "no (the base is master's tip, whose run passed or is proving its change; \
                master's push run of the merge proves this change)"
                .to_owned(),
            |why| format!("yes ({why})")
        )
    );
    out
}

/// The owed validate cells, as (arch, profile, tester), in the workflow's
/// order.
fn validate_cells(owed: Owed) -> Vec<(&'static str, &'static str, &'static str)>
{
    let mut cells = Vec::new();
    for arch in ARCHES
    {
        for profile in PROFILES
        {
            for tester in TESTERS.iter().filter(|t| owed.testers.contains(t))
            {
                cells.push((arch, profile, tester_name(*tester)));
            }
        }
    }
    cells
}

/// The trees the owed cells boot, as (arch, profile, bench), in the
/// workflow's order: every architecture and profile when a validate cell is
/// owed, and the release trees when the bench cell is, whose bench-only
/// image is built from its architecture's release tree (`bench` true).
#[must_use]
pub fn build_trees(owed: Owed) -> Vec<(&'static str, &'static str, bool)>
{
    let mut trees = Vec::new();
    for arch in ARCHES
    {
        for profile in PROFILES
        {
            let bench = owed.bench && profile == "release";
            if !owed.testers.is_empty() || bench
            {
                trees.push((arch, profile, bench));
            }
        }
    }
    trees
}

/// The workflow's outputs (`key=value` lines for `$GITHUB_OUTPUT`): the
/// validate matrix, the build matrix of the trees its cells and the bench
/// cell boot, and the bench matrix, as `include` lists, whether each is owed,
/// whether the bench cell's ktest boots are, whether the fuzz job is and the
/// arguments of `cargo xtask fuzz` that run its owed targets, whether the
/// kani jobs are, and the base commit the selection measured from, empty
/// when there is none.
fn github_output(selection: &Selection) -> String
{
    let owed = selection.owed;
    let validate: Vec<String> = validate_cells(owed)
        .iter()
        .map(|(arch, profile, tester)| {
            format!(r#"{{"arch":"{arch}","profile":"{profile}","tester":"{tester}"}}"#)
        })
        .collect();
    let build: Vec<String> = build_trees(owed)
        .iter()
        .map(|(arch, profile, bench)| {
            format!(r#"{{"arch":"{arch}","profile":"{profile}","bench":{bench}}}"#)
        })
        .collect();
    let bench: Vec<String> = if owed.bench
    {
        ARCHES
            .iter()
            .map(|arch| format!(r#"{{"arch":"{arch}"}}"#))
            .collect()
    }
    else
    {
        Vec::new()
    };
    format!(
        "validate={{\"include\":[{}]}}\nvalidate-owed={}\nbuild={{\"include\":[{}]}}\n\
         build-owed={}\nbench={{\"include\":[{}]}}\nbench-owed={}\nktest-bench={}\n\
         fuzz-owed={}\nfuzz-args={}\nkani-owed={}\nbase={}\n",
        validate.join(","),
        !validate.is_empty(),
        build.join(","),
        !build.is_empty(),
        bench.join(","),
        owed.bench,
        owed.ktest_bench,
        selection.fuzz.owed(),
        selection.fuzz.args(),
        selection.kani.is_some(),
        selection
            .base
            .as_ref()
            .map_or("", |(commit, _)| commit.as_str())
    )
}

/// Append `text` to `file`, creating it.
pub(crate) fn append(file: &PathBuf, text: &str) -> Result<()>
{
    use std::io::Write as _;
    let mut out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(file)
        .with_context(|| format!("opening {}", file.display()))?;
    out.write_all(text.as_bytes())
        .with_context(|| format!("writing {}", file.display()))
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::layers::{Image, Install, Role};

    fn placed(class: Class) -> Placed
    {
        Placed {
            class,
            why: String::new(),
        }
    }

    fn output(owed: Owed, fuzz: Option<&str>) -> String
    {
        github_output(&Selection {
            base: None,
            placed: Vec::new(),
            owed,
            fuzz: fuzz.map_or_else(FuzzOwed::default, FuzzOwed::every),
            kani: None,
        })
    }

    fn owed(classes: &[Class]) -> Owed
    {
        let placed: Vec<(String, Placed)> = classes
            .iter()
            .enumerate()
            .map(|(i, c)| (format!("f{i}"), placed(*c)))
            .collect();
        most_demanding(&placed).map_or(NO_CELL, |(_, p)| owed_by(p.class))
    }

    // Defect caught: a change owing the cells of a file other than its most
    // demanding one: a service change beside documentation owing no boot, or
    // a kernel change beside a service change owing no ktest.
    #[test]
    fn a_change_owes_the_cells_of_its_most_demanding_file()
    {
        let services = Class::Layer(Layer::Services);
        let programs = Class::Layer(Layer::Programs);
        let kernel = Class::Layer(Layer::Kernel);
        assert_eq!(owed(&[Class::Docs]), NO_CELL);
        assert_eq!(owed(&[Class::Docs, Class::Host]), NO_CELL);
        assert_eq!(owed(&[]), NO_CELL);
        let upper = owed(&[Class::Docs, services]);
        assert_eq!(upper.testers, [Tester::Svctest, Tester::Usertest]);
        assert!(upper.bench && !upper.ktest_bench);
        let top = owed(&[Class::Host, programs]);
        assert_eq!(top.testers, [Tester::Usertest]);
        assert!(!top.bench && !top.ktest_bench);
        assert_eq!(owed(&[programs, services]), upper);
        assert_eq!(owed(&[services, kernel, programs]), EVERY_CELL);
        assert_eq!(owed(&[Class::Host, Class::Build]), EVERY_CELL);
    }

    /// The image kind each validate cell's tester boots, as the validate
    /// job stages it: the ktest bundle, svctest's services-layer image, and
    /// usertest's test image.
    fn image_of(tester: Tester) -> Image
    {
        match tester
        {
            Tester::Ktest => Image::Kernel,
            Tester::Svctest => Image::Services,
            Tester::Usertest => Image::Harness,
        }
    }

    /// Whether an image of `kind` holds a file of `layer`: the kernel
    /// layer's files are on every image's ESP, and the other layers' on its
    /// root and data partitions as [`Image::holds`] says.
    fn image_holds(kind: Image, layer: Layer) -> bool
    {
        layer == Layer::Kernel
            || [Role::System, Role::Test]
                .into_iter()
                .any(|role| kind.holds(Install { layer, role }))
    }

    // Defect caught: a layer owing a cell whose image holds none of its
    // files, so a program change boots svctest or the bench cell for
    // nothing; or a cell whose image holds a layer's files left unowed by a
    // change to that layer, so the change merges with a cell that could fail
    // unrun.
    #[test]
    fn a_layer_owes_exactly_the_cells_whose_images_hold_it()
    {
        for layer in [Layer::Kernel, Layer::Services, Layer::Programs]
        {
            let owed = owed_by(Class::Layer(layer));
            for tester in TESTERS
            {
                assert_eq!(
                    owed.testers.contains(&tester),
                    image_holds(image_of(tester), layer),
                    "{layer:?} {tester:?}"
                );
            }
            // The bench cell boots the ubench suite on a services-layer
            // image and its ktest boots on the kernel layer's.
            assert_eq!(owed.bench, image_holds(Image::Services, layer), "{layer:?}");
            assert_eq!(
                owed.ktest_bench,
                image_holds(Image::Kernel, layer),
                "{layer:?}"
            );
        }
    }

    // Defect caught: a program change owing a svctest, ktest or bench cell; a
    // core service change owing a ktest cell or no svctest cell; a crate a
    // service and a program both link owed by the program's layer, so a
    // change to it boots no svctest, or one the kernel and a program both
    // link owing less than every cell; a profile or a recipe owed by another
    // layer than its row's (the console profile, whose leader is the shell,
    // owing svctest; sessiond's recipe or the terminal's, a service's, owing
    // usertest alone); or a changed file no row places owing nothing instead
    // of failing the selection.
    #[test]
    fn a_change_owes_by_the_lowest_layer_its_files_reach()
    {
        let package = |name: &str, dir: &str, deps: &[&str]| affected::Package {
            name: name.to_owned(),
            dir: dir.to_owned(),
            deps: deps.iter().map(|d| (*d).to_owned()).collect(),
        };
        let ws = Workspace::new(
            vec![
                package("kernel", "core/kernel", &["shared/kshared"]),
                package("ktest", "core/ktest", &[]),
                package("vfsd", "services/vfsd", &["shared/both"]),
                package(
                    "shell",
                    "apps/shell",
                    &["shared/both", "shared/kshared", "shared/progonly"],
                ),
                package("both", "shared/both", &[]),
                package("kshared", "shared/kshared", &[]),
                package("progonly", "shared/progonly", &[]),
            ],
            &[],
        );
        let owes = |files: &[&str]| {
            let changed = files.iter().map(|f| (*f).to_owned()).collect();
            place_change(&ws, changed, |_| Presence::Present).map(|(_, owed)| owed)
        };
        let usertest = Owed {
            testers: &[Tester::Usertest],
            bench: false,
            ktest_bench: false,
        };
        let services = Owed {
            testers: &[Tester::Svctest, Tester::Usertest],
            bench: true,
            ktest_bench: false,
        };
        for (files, want) in [
            (&["apps/shell/src/main.rs"][..], usertest),
            (
                &["shared/progonly/src/lib.rs", "docs/testing.md"][..],
                usertest,
            ),
            (
                &["rootfs/system/config/profiles/console.profile"][..],
                usertest,
            ),
            (
                &["rootfs/system/config/svcmgr/services/sessiond.svc"][..],
                services,
            ),
            (
                &["rootfs/system/config/svcmgr/services/terminal.svc"][..],
                services,
            ),
            (&["services/vfsd/src/main.rs"][..], services),
            (&["shared/both/src/lib.rs"][..], services),
            (
                &["apps/shell/src/main.rs", "services/vfsd/src/main.rs"][..],
                services,
            ),
            (&["shared/kshared/src/lib.rs"][..], EVERY_CELL),
            (&["core/kernel/src/lib.rs"][..], EVERY_CELL),
            (
                &["apps/shell/src/main.rs", "core/ktest/src/main.rs"][..],
                EVERY_CELL,
            ),
        ]
        {
            assert_eq!(owes(files).unwrap(), want, "{files:?}");
        }
        let refused = owes(&["apps/shell/src/main.rs", "tools/new.sh"])
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains("tools/new.sh") && refused.contains("add its row"),
            "{refused}"
        );
    }

    // Defect caught: a matrix the workflow cannot take: an owed cell missing
    // or listed twice, a cell named in another order than the check names
    // branch protection reads, or an empty matrix reported as owed.
    #[test]
    fn the_workflow_outputs_list_each_owed_cell_once()
    {
        let none = output(NO_CELL, None);
        assert!(
            none.contains("validate={\"include\":[]}\nvalidate-owed=false\n"),
            "{none}"
        );
        assert!(
            none.contains("bench={\"include\":[]}\nbench-owed=false\n"),
            "{none}"
        );
        let upper = output(owed_by(Class::Layer(Layer::Services)), Some("f"));
        assert!(upper.contains(r#"{"arch":"riscv64","profile":"release","tester":"usertest"}"#));
        assert!(!upper.contains("ktest\"}"), "{upper}");
        assert!(
            upper.contains("bench-owed=true\nktest-bench=false\nfuzz-owed=true\n"),
            "{upper}"
        );
        assert!(
            none.ends_with("fuzz-owed=false\nfuzz-args=\nkani-owed=false\nbase=\n"),
            "{none}"
        );
        let every = output(EVERY_CELL, None);
        assert_eq!(every.matches("\"tester\"").count(), 12, "{every}");
        assert!(every.starts_with(
            r#"validate={"include":[{"arch":"x86_64","profile":"debug","tester":"svctest"},"#
        ));
        assert!(every.contains(r#"bench={"include":[{"arch":"x86_64"},{"arch":"riscv64"}]}"#));
    }

    // Defect caught: a cell or bench boot whose tree no build job makes, a
    // tree built twice, a tree built that no owed cell boots, or the
    // bench-only image built from a tree other than its architecture's
    // release tree.
    #[test]
    fn each_booted_tree_is_built_once()
    {
        let none = output(NO_CELL, None);
        assert!(
            none.contains("build={\"include\":[]}\nbuild-owed=false\n"),
            "{none}"
        );
        let every = output(EVERY_CELL, None);
        assert!(
            every.contains(concat!(
                r#"build={"include":[{"arch":"x86_64","profile":"debug","bench":false},"#,
                r#"{"arch":"x86_64","profile":"release","bench":true},"#,
                r#"{"arch":"riscv64","profile":"debug","bench":false},"#,
                r#"{"arch":"riscv64","profile":"release","bench":true}]}"#,
                "\nbuild-owed=true\n"
            )),
            "{every}"
        );
        let upper = owed_by(Class::Layer(Layer::Services));
        assert_eq!(build_trees(upper).len(), 4);
        let bench_only = Owed {
            testers: &[],
            bench: true,
            ktest_bench: false,
        };
        assert_eq!(
            build_trees(bench_only),
            [("x86_64", "release", true), ("riscv64", "release", true)]
        );
        for (arch, profile, _) in validate_cells(EVERY_CELL)
        {
            assert_eq!(
                build_trees(EVERY_CELL)
                    .iter()
                    .filter(|(a, p, _)| (*a, *p) == (arch, profile))
                    .count(),
                1
            );
        }
    }

    /// `gh run list`'s list of runs, newest first, from each commit's status
    /// and conclusion.
    fn runs(states: &[(&str, &str, &str)]) -> json::Value
    {
        let list: Vec<String> = states
            .iter()
            .map(|(sha, status, conclusion)| {
                format!(r#"{{"headSha":"{sha}","status":"{status}","conclusion":"{conclusion}"}}"#)
            })
            .collect();
        json::parse(&format!("[{}]", list.join(","))).unwrap()
    }

    fn history(commits: &[&str]) -> Vec<String>
    {
        commits.iter().map(|c| (*c).to_owned()).collect()
    }

    // Defect caught: the base taken from a red or unfinished run's commit, so
    // the cells it left unproven are owed by no later run, or from an older
    // passing commit than the newest.
    #[test]
    fn the_green_base_is_the_newest_commit_with_a_passing_master_run()
    {
        let history = history(&["c4", "c3", "c2", "c1"]);
        let passed = runs(&[
            ("x9", "completed", "success"),
            ("c2", "completed", "success"),
            ("c1", "completed", "success"),
        ]);
        assert_eq!(
            base_commit(&history, &passed, Proving::Passed).map(String::as_str),
            Some("c2")
        );
        let none = runs(&[("x9", "completed", "success")]);
        assert_eq!(base_commit(&history, &none, Proving::Passed), None);
        assert_eq!(base_commit(&history, &none, Proving::PassedOrRunning), None);
    }

    // Defect caught: a pull request charged the change of a master commit
    // whose own run is still proving it (a run started minutes after a merge
    // re-proved the whole merge, the workflow among its files, so every proof
    // crate); or a red or cancelled run's commit taken as a base, so the
    // cells it left unproven are owed by no later run; or a running commit
    // below a red or cancelled one taken as a base, so its change, which the
    // red run took in and failed on, merges unproven if its own run then
    // fails; or a push to master counting a run that has not finished, which
    // breaks master's own chain of proof.
    #[test]
    fn a_pull_request_leaves_a_running_master_commit_to_its_run()
    {
        let base = |states: &[(&str, &str, &str)], proving| {
            let commits: Vec<&str> = states.iter().map(|(sha, _, _)| *sha).collect();
            base_commit(&history(&commits), &runs(states), proving).cloned()
        };
        // A running tip, above a red commit and a running one: the tip's own
        // push run took in both.
        let running_tip = [
            ("c4", "in_progress", ""),
            ("c3", "completed", "failure"),
            ("c2", "queued", ""),
            ("c1", "completed", "success"),
        ];
        assert_eq!(base(&running_tip, Proving::Passed).as_deref(), Some("c1"));
        assert_eq!(
            base(&running_tip, Proving::PassedOrRunning).as_deref(),
            Some("c4")
        );
        // A red or cancelled tip, above running commits: their change stays
        // owed.
        for conclusion in ["failure", "cancelled", "skipped"]
        {
            let unproven_tip = [
                ("c4", "completed", conclusion),
                ("c3", "in_progress", ""),
                ("c2", "queued", ""),
                ("c1", "completed", "success"),
            ];
            assert_eq!(
                base(&unproven_tip, Proving::PassedOrRunning).as_deref(),
                Some("c1"),
                "{conclusion}"
            );
            assert_eq!(base(&unproven_tip, Proving::Passed).as_deref(), Some("c1"));
        }
        // A red tip above a passed commit.
        let red_tip = [
            ("c2", "completed", "failure"),
            ("c1", "completed", "success"),
        ];
        assert_eq!(
            base(&red_tip, Proving::PassedOrRunning).as_deref(),
            Some("c1")
        );
        // A commit with no run yet is no base, and does not hide a running
        // one below it.
        let unqueued_runs = runs(&[("c2", "in_progress", ""), ("c1", "completed", "success")]);
        assert_eq!(
            base_commit(
                &history(&["c3", "c2", "c1"]),
                &unqueued_runs,
                Proving::PassedOrRunning
            )
            .map(String::as_str),
            Some("c2")
        );
    }

    // Defect caught: a re-run of a red master commit read as running, so a
    // pull request selected during the re-run takes that commit as its base
    // and is not charged the change the failed attempt left unproven.
    #[test]
    fn a_re_running_master_commit_is_no_base_until_it_concludes()
    {
        let runs = json::parse(
            r#"[{"headSha":"c2","status":"in_progress","conclusion":"","attempt":2},
                {"headSha":"c1","status":"completed","conclusion":"success","attempt":1}]"#,
        )
        .unwrap();
        assert_eq!(
            base_commit(&history(&["c2", "c1"]), &runs, Proving::PassedOrRunning)
                .map(String::as_str),
            Some("c1")
        );
    }

    // Defect caught: the kani jobs measuring their crates from another base
    // than the cells, so a proof a red or unfinished master run left
    // unproven is owed by no later run once an unrelated change turns master
    // green.
    #[test]
    fn the_kani_jobs_select_from_the_base_of_the_cells()
    {
        let with = github_output(&Selection {
            base: Some(("c2".to_owned(), String::new())),
            placed: Vec::new(),
            owed: NO_CELL,
            fuzz: FuzzOwed::default(),
            kani: Some(String::new()),
        });
        assert!(with.ends_with("\nkani-owed=true\nbase=c2\n"), "{with}");
        let workflow = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows/build-test.yml"),
        )
        .unwrap();
        assert!(workflow.contains("      base: ${{ steps.cells.outputs.base }}\n"));
        let kani = workflow
            .split("\n  kani:\n")
            .nth(1)
            .and_then(|rest| rest.split("\n  fuzz:\n").next())
            .unwrap();
        assert!(kani.contains("\n    needs: select\n"), "{kani}");
        assert!(
            kani.contains("uses: ./.github/workflows/kani.yml"),
            "{kani}"
        );
        assert!(kani.contains("needs.select.outputs.base"), "{kani}");
        assert!(!kani.contains("github.event.before"), "{kani}");
    }

    // Defect caught: a pull request's run proving master's change while
    // master's own run passed it or is proving it, or its own change, which
    // master's push run of its merge proves; or one proving nothing while a
    // red or cancelled master run left a proof unproven, so a head merged onto
    // a red tip has not shown the tip's proofs green; or a run with no base
    // owing no proof.
    #[test]
    fn a_pull_request_proves_only_what_a_red_master_run_left_unproven()
    {
        assert_eq!(kani_owed("HEAD^1", Some(("c4", true))), None);
        assert!(
            kani_owed("HEAD^1", Some(("c1", false)))
                .is_some_and(|why| why.contains("c1 lies below HEAD^1")),
        );
        assert_eq!(kani_owed("HEAD^1", None).as_deref(), Some("no base"));
        let tip = Selection {
            base: Some(("c4".to_owned(), String::new())),
            placed: Vec::new(),
            owed: NO_CELL,
            fuzz: FuzzOwed::default(),
            kani: kani_owed("HEAD^1", Some(("c4", true))),
        };
        assert!(github_output(&tip).contains("\nkani-owed=false\n"));
        assert!(
            report(&tip).contains("==> kani jobs owed: no ("),
            "{}",
            report(&tip)
        );
    }

    // Defect caught: a pull request's run whose base lies below master's tip,
    // after a red or cancelled master run, owing only the fuzz targets its own
    // change reaches, so a target that failed on master is not run again
    // before a head merges onto the red tip; or a run at the tip owing every
    // target.
    #[test]
    fn a_pull_request_below_the_tip_owes_every_fuzz_target_the_push_run_did()
    {
        assert_eq!(covered_scope(Some(("c4", true))), FuzzScope::Owed);
        assert_eq!(covered_scope(Some(("c1", false))), FuzzScope::Every);
        assert_eq!(covered_scope(None), FuzzScope::Every);
        let (ws, targets) = fuzz_workspace();
        let owes = |base: Option<(&str, bool)>, file: &str| {
            fuzz_owed(&ws, &targets, &[file.to_owned()], covered_scope(base)).unwrap()
        };
        assert_eq!(
            owes(Some(("c4", true)), "xtask/src/commands/pr_check.rs").args(),
            ""
        );
        assert_eq!(
            owes(Some(("c4", true)), "shared/crc/src/lib.rs").args(),
            "gpt"
        );
        assert_eq!(
            owes(Some(("c1", false)), "xtask/src/commands/pr_check.rs").args(),
            "--all"
        );
        assert_eq!(
            owes(Some(("c1", false)), "shared/crc/src/lib.rs").args(),
            "--all"
        );
        assert_eq!(owes(Some(("c1", false)), "docs/testing.md").args(), "");
    }

    // Defect caught: the kani jobs run on a pull request that owes no proof,
    // or skipped on a run that owes one; or the summary passing a skipped
    // kani call the run owed, or failing one it did not owe.
    #[test]
    fn the_kani_call_runs_when_the_selection_owes_it()
    {
        let workflow = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows/build-test.yml"),
        )
        .unwrap();
        assert!(workflow.contains("      kani-owed: ${{ steps.cells.outputs.kani-owed }}\n"));
        let kani = workflow
            .split("\n  kani:\n")
            .nth(1)
            .and_then(|rest| rest.split("\n  fuzz:\n").next())
            .unwrap();
        assert!(
            kani.contains("\n    if: needs.select.outputs.kani-owed == 'true'\n"),
            "{kani}"
        );
        let summary = workflow.split("\n  summary:\n").nth(1).unwrap();
        assert!(
            summary.contains("KANI_OWED: ${{ needs.select.outputs.kani-owed }}\n"),
            "{summary}"
        );
        assert!(summary.contains("kani) owed=$KANI_OWED ;;\n"), "{summary}");
    }

    // Defect caught: a pull request's base found as a push's is, so a run
    // started while master's tip is still running re-proves that tip's whole
    // change; or a push's found as a pull request's is, so master's own runs
    // leave a commit whose run then fails unproven.
    #[test]
    fn a_pull_request_and_a_push_find_their_bases_apart()
    {
        let workflow = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows/build-test.yml"),
        )
        .unwrap();
        assert!(
            workflow.contains("\n            pull_request) base=(--since-covered HEAD^1) ;;\n"),
            "{workflow}"
        );
        assert!(
            workflow.contains("\n            push) base=(--since-green HEAD^1) ;;\n"),
            "{workflow}"
        );
    }

    // Defect caught: a cell or bench boot that builds its own tree, runs a
    // `cargo` command a cell without the toolchain cannot, waits on no build
    // job, is skipped with every other cell when one build entry fails, or
    // fetches an artifact no build job ships.
    #[test]
    fn the_cells_boot_the_trees_the_build_jobs_ship()
    {
        let workflow = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows/build-test.yml"),
        )
        .unwrap();
        let job = |name: &str, next: &str| {
            workflow
                .split(&format!("\n  {name}:\n"))
                .nth(1)
                .and_then(|rest| rest.split(&format!("\n  {next}:\n")).next())
                .unwrap()
                .to_owned()
        };
        let build = job("build", "validate");
        let validate = job("validate", "bench");
        let bench = job("bench", "summary");
        assert!(build.contains("${{ fromJSON(needs.select.outputs.build) }}"));
        assert!(build.contains("if: needs.select.outputs.build-owed == 'true'"));
        let tree = "name: tree-${{ matrix.arch }}-${{ matrix.profile }}\n";
        let image = "name: tree-${{ matrix.arch }}-bench\n";
        for (cell, name) in [(&validate, tree), (&bench, image)]
        {
            assert!(cell.contains("\n    needs: [select, build]\n"), "{cell}");
            assert!(
                cell.contains("!cancelled() && needs.build.result != 'skipped'\n"),
                "{cell}"
            );
            assert!(cell.contains("mode: fetch\n"), "{cell}");
            assert!(cell.contains(name), "{cell}");
            assert!(build.contains(name), "{name}");
            assert!(!cell.contains("actions/carry"), "{cell}");
            for line in cell.lines().map(str::trim_start)
            {
                assert!(!line.starts_with("cargo "), "{line}");
            }
        }
        assert!(build.contains("mode: ship\n"));
        assert!(build.contains("uses: ./.github/actions/carry\n"));
        assert!(validate.contains("boot: ${{ matrix.tester == 'usertest' }}"));
    }

    /// A workspace of two fuzz targets, `gpt` over `services/vfsd/gpt`, which
    /// reaches `shared/crc`, and `pstore` over `services/logd/codec`, with
    /// the engine, the wrapper shim, xtask and an unrelated kernel.
    fn fuzz_workspace() -> (Workspace, Vec<FuzzTarget>)
    {
        let package = |name: &str, dir: &str, deps: &[&str]| affected::Package {
            name: name.to_owned(),
            dir: dir.to_owned(),
            deps: deps.iter().map(|d| (*d).to_owned()).collect(),
        };
        let ws = Workspace::new(
            vec![
                package(
                    "fuzz-targets",
                    FUZZ_TARGETS,
                    &[FUZZ_ENGINE, "services/vfsd/gpt", "services/logd/codec"],
                ),
                package("fuzz-engine", FUZZ_ENGINE, &[]),
                package("seraph-wrapper-shim", FUZZ_SHIM, &[]),
                package("vfsd-gpt", "services/vfsd/gpt", &["shared/crc"]),
                package("logd-codec", "services/logd/codec", &[]),
                package("crc", "shared/crc", &[]),
                package("kernel", "core/kernel", &[]),
                package("xtask", "xtask", &["shared/json"]),
                package("json", "shared/json", &[]),
            ],
            &[],
        );
        let target = |name: &str, dir: &str| FuzzTarget {
            name: name.to_owned(),
            crates: vec![dir.to_owned()],
        };
        let targets = vec![
            target("gpt", "services/vfsd/gpt"),
            target("pstore", "services/logd/codec"),
        ];
        (ws, targets)
    }

    // Defect caught: a pull request's fuzz job skipping a target whose crate,
    // or a crate that crate depends on, the change reaches; running targets
    // the change cannot affect, or any target for a change to an unrelated
    // part of xtask; or running fewer than every target for a change to the
    // engine, the fuzz driver, the targets' crate, the wrapper shim, the
    // workflow or an input of every build.
    #[test]
    fn a_pull_request_owes_the_fuzz_targets_its_change_reaches()
    {
        let (ws, targets) = fuzz_workspace();
        let select_for =
            |file: &str| fuzz_owed(&ws, &targets, &[file.to_owned()], FuzzScope::Owed).unwrap();
        let names = |owed: &FuzzOwed| -> Vec<String> {
            assert_eq!(owed.every, None, "{owed:?}");
            owed.targets.iter().map(|(name, _)| name.clone()).collect()
        };
        assert_eq!(names(&select_for("shared/crc/src/lib.rs")), ["gpt"]);
        assert!(
            select_for("shared/crc/src/lib.rs").targets[0]
                .1
                .contains("shared/crc/src/lib.rs")
        );
        assert_eq!(
            names(&select_for("services/vfsd/gpt/fuzz/gpt/seeds/a")),
            ["gpt"]
        );
        assert_eq!(
            names(&select_for("services/logd/codec/src/lib.rs")),
            ["pstore"]
        );
        let both = fuzz_owed(
            &ws,
            &targets,
            &[
                "services/logd/codec/src/lib.rs".to_owned(),
                "services/vfsd/gpt/src/lib.rs".to_owned(),
            ],
            FuzzScope::Owed,
        )
        .unwrap();
        assert_eq!(names(&both), ["gpt", "pstore"]);
        assert_eq!(both.args(), "gpt pstore");
        for file in [
            "xtask/src/commands/pr_check.rs",
            "xtask/Cargo.toml",
            "shared/json/src/lib.rs",
            ".github/workflows/fuzz.yml",
            "xtask/fuzz/targets/README.md",
            "services/vfsd/gpt/README.md",
            "core/kernel/src/lib.rs",
            "docs/testing.md",
        ]
        {
            let owed = select_for(file);
            assert_eq!(owed, FuzzOwed::default(), "{file}");
            assert!(!owed.owed() && owed.args().is_empty(), "{file}");
        }
        for file in [
            "xtask/fuzz/engine/src/lib.rs",
            "xtask/fuzz/targets/src/bin/gpt.rs",
            "xtask/fuzz/targets/Cargo.toml",
            "xtask/src/commands/fuzz.rs",
            "xtask/src/fuzz_targets.rs",
            "xtask/src/rust_src.rs",
            "xtask/wrapper-shim/src/main.rs",
            ".github/workflows/build-test.yml",
            "Cargo.lock",
            "rust-toolchain.toml",
        ]
        {
            let owed = select_for(file);
            assert!(
                owed.every.as_deref().is_some_and(|why| why.contains(file)),
                "{file}: {owed:?}"
            );
            assert_eq!(owed.args(), "--all", "{file}");
        }
    }

    // Defect caught: a target the selection cannot place in a crate left
    // unrun, so a target added without a crate it names escapes every pull
    // request's run.
    #[test]
    fn a_target_with_no_crate_known_is_always_owed()
    {
        let (ws, mut targets) = fuzz_workspace();
        targets.push(FuzzTarget {
            name: "lost".to_owned(),
            crates: Vec::new(),
        });
        let owed = fuzz_owed(&ws, &targets, &["docs/a.md".to_owned()], FuzzScope::Owed).unwrap();
        assert_eq!(owed.args(), "lost");
    }

    // Defect caught: master's push run running fewer than every target for a
    // change that reaches one, or for a change to xtask or a workflow, the
    // run that catches what a pull request's narrower selection missed; or
    // running the fuzz job for a change that reaches none of them.
    #[test]
    fn a_push_to_master_owes_every_target_for_a_change_that_reaches_any()
    {
        let (ws, targets) = fuzz_workspace();
        let select_for =
            |file: &str| fuzz_owed(&ws, &targets, &[file.to_owned()], FuzzScope::Every).unwrap();
        for file in [
            "shared/crc/src/lib.rs",
            "services/logd/codec/src/lib.rs",
            "xtask/src/commands/pr_check.rs",
            "shared/json/src/lib.rs",
            ".github/workflows/fuzz.yml",
            "xtask/fuzz/engine/src/lib.rs",
        ]
        {
            let owed = select_for(file);
            assert!(
                owed.every.as_deref().is_some_and(|why| why.contains(file)),
                "{file}: {owed:?}"
            );
            assert!(owed.targets.is_empty() && owed.args() == "--all", "{file}");
        }
        for file in ["core/kernel/src/lib.rs", "docs/testing.md"]
        {
            assert_eq!(select_for(file), FuzzOwed::default(), "{file}");
        }
    }

    // Defect caught: a target read as fuzzing a crate it does not, or as not
    // fuzzing one it names by a path, or one named inside another name
    // (`my_ipc::` for `ipc`); or a path dependency of the targets' manifest
    // resolved to another directory.
    #[test]
    fn a_target_fuzzes_the_crates_of_its_inputs_and_its_paths()
    {
        let manifest = "bin = [\n    { name = \"fat\", path = \"src/bin/fat.rs\" },\n]\n\n\
                        [package]\nname = \"fuzz-targets\"\n\n[dependencies]\n\
                        fatfs-parse = { path = \"../../../services/fs/fat/fat-parse\" }\n\
                        fuzz-engine = { path = \"../engine\" }\n\
                        ipc = { path = \"../../../shared/ipc\" }\n\
                        logd-codec = { path = \"../../../services/logd/codec\" }\n\n\
                        [lints]\nworkspace = true\n";
        let deps = manifest_deps(manifest);
        assert_eq!(
            deps,
            [
                (
                    "fatfs_parse".to_owned(),
                    "services/fs/fat/fat-parse".to_owned()
                ),
                ("ipc".to_owned(), "shared/ipc".to_owned()),
                ("logd_codec".to_owned(), "services/logd/codec".to_owned()),
            ]
        );
        let package = |name: &str, dir: &str| affected::Package {
            name: name.to_owned(),
            dir: dir.to_owned(),
            deps: Vec::new(),
        };
        let ws = Workspace::new(
            vec![
                package("fatfs-parse", "services/fs/fat/fat-parse"),
                package("ipc", "shared/ipc"),
                package("logd-codec", "services/logd/codec"),
            ],
            &[],
        );
        let fat = "inputs: Some(\"services/fs/fat/fat-parse/fuzz/fat\"),\n\
                   max_len: fatfs_parse::MAX_SECTOR_SIZE,\n\
                   property: fatfs_parse::property::fat_holds,\n";
        assert_eq!(
            target_crates(fat, &deps, &ws),
            ["services/fs/fat/fat-parse"]
        );
        let pstore = "inputs: Some(\"services/logd/codec/fuzz/pstore\"),\n\
                      max_len: my_ipc::MAX + ipc::property::MAX_INPUT,\n";
        assert_eq!(
            target_crates(pstore, &deps, &ws),
            ["services/logd/codec", "shared/ipc"]
        );
        let unnamed = "max_len: my_ipc::MAX,\n";
        assert_eq!(target_crates(unnamed, &deps, &ws), Vec::<String>::new());
    }

    // Defect caught: a target of the tree that the selection places in no
    // crate, or in a crate other than the one its checked-in inputs lie in,
    // so a pull request's run omits it or runs it for the wrong change.
    #[test]
    fn every_target_of_the_tree_fuzzes_the_crate_of_its_inputs()
    {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let ws = Workspace::load(root).unwrap();
        let targets = fuzz_targets(root, &ws).unwrap();
        assert!(targets.iter().any(|t| t.name == "gpt"), "{targets:?}");
        for target in &targets
        {
            assert!(!fuzz_targets::is_planted(&target.name));
            let source = std::fs::read_to_string(
                root.join(fuzz_targets::TARGETS_DIR)
                    .join(format!("{}.rs", target.name)),
            )
            .unwrap();
            let first = target
                .crates
                .first()
                .unwrap_or_else(|| panic!("{target:?}"));
            assert!(
                source.contains(&format!("inputs: Some(\"{first}/fuzz/")),
                "{target:?}"
            );
        }
    }

    // Defect caught: the fuzz job given no targets to run while owed, or
    // targets while not owed.
    #[test]
    fn the_workflow_outputs_name_the_owed_fuzz_targets()
    {
        let some = Selection {
            base: None,
            placed: Vec::new(),
            owed: NO_CELL,
            fuzz: FuzzOwed {
                every: None,
                targets: vec![("elf".to_owned(), String::new())],
            },
            kani: None,
        };
        assert!(github_output(&some).contains("\nfuzz-owed=true\nfuzz-args=elf\n"));
        assert!(report(&some).contains("==> fuzz targets owed: 1\n  elf: \n"));
        let every = output(NO_CELL, Some("Cargo.lock"));
        assert!(
            every.contains("\nfuzz-owed=true\nfuzz-args=--all\n"),
            "{every}"
        );
        let workflow = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows/build-test.yml"),
        )
        .unwrap();
        assert!(workflow.contains("      fuzz-args: ${{ steps.cells.outputs.fuzz-args }}\n"));
        let fuzz = workflow.split("\n  fuzz:\n").nth(1).unwrap();
        assert!(
            fuzz.contains("TARGETS: ${{ needs.select.outputs.fuzz-args }}\n"),
            "{fuzz}"
        );
        assert!(fuzz.contains("run: cargo xtask fuzz $TARGETS\n"), "{fuzz}");
    }

    // Defect caught: a selection with no base owing less than every cell.
    #[test]
    fn no_base_owes_every_cell()
    {
        let selection = select(Path::new("/nonexistent"), None, FuzzScope::Owed).unwrap();
        assert_eq!(selection.owed, EVERY_CELL);
        assert_eq!(selection.fuzz.args(), "--all");
        assert!(selection.kani.is_some());
        assert!(report(&selection).contains("no base, so every cell is owed"));
    }
}
