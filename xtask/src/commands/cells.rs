// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/cells.rs

//! cells command: the CI cells a change owes (docs/testing.md § Coverage
//! tiers). Each file the change touches is placed by the layer record
//! (`crate::layers`), and the change owes the cells of its most demanding
//! file: a kernel-layer file or an input of every cell owes every cell, a
//! services-layer file the svctest, one-CPU and usertest cells and the bench
//! cell's ubench boots, a programs-layer file the usertest cells alone, and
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
//! validate, one-cpu, build and bench matrices from `--github-output`.
//!
//! The report also names the fuzz targets the change reaches by more than
//! comments (docs/testing.md § Fuzzing) and the proof harnesses it adds or
//! changes (`crate::proof_runs`, docs/testing.md § Bounded verification),
//! each a local run a pull request owes, and the crates whose build under Kani
//! the change owes (`crate::commands::kani_build`), which the `kani-build` job
//! of a pull request's run makes. No `build-test` run proves a harness or
//! holds a fuzz job: `kani-fuzz.yml` runs them on `master`
//! (docs/conventions.md § CI Gating).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::affected::{self, Workspace};
use crate::cli::{CellsArgs, Tester};
use crate::commands::{kani_build, pr_check};
use crate::context::Context as BuildContext;
use crate::error::{Context as _, Result, bail};
use crate::fuzz_targets;
use crate::layers::{self, Class, Layer, Placed, Presence};
use crate::proof_runs::{self, Tree};

/// The architectures every validate, one-CPU and bench cell runs on.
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

impl Owed
{
    /// Whether it owes the one-CPU cell, on every architecture. The cell boots
    /// the svctest cells' image at one CPU, so a change owes it exactly when it
    /// owes them.
    fn one_cpu(self) -> bool
    {
        self.testers.contains(&Tester::Svctest)
    }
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
    /// The fuzz targets the change owes a local run of ([`fuzz_owed`]).
    pub fuzz: FuzzOwed,
    /// The proof harnesses the change owes a local run of; none without a
    /// base, since each is owed for what a change does to it.
    pub proofs: Vec<proof_runs::Owed>,
    /// The crates whose build under Kani the change owes
    /// ([`kani_build::owed`]); `None`, every crate that holds a harness,
    /// without a base.
    pub kani_build: Option<Vec<kani_build::Owed>>,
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
/// target's run: the fuzz driver (`cargo xtask fuzz` and the target list it
/// runs) and the code that installs the wrapper shim.
const FUZZ_EVERY: &[&str] = &[
    "xtask/src/commands/fuzz.rs",
    "xtask/src/fuzz_targets.rs",
    "xtask/src/rust_src.rs",
];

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

/// The fuzz targets of a checkout, for asking what a change owes of them.
#[derive(Debug)]
pub struct FuzzSelector
{
    workspace: Workspace,
    targets: Vec<FuzzTarget>,
}

impl FuzzSelector
{
    /// The targets of the checkout at `root`, as its working tree has them.
    ///
    /// # Errors
    /// When the workspace or a target's source cannot be read.
    pub fn load(root: &Path) -> Result<Self>
    {
        let workspace = Workspace::load(root)?;
        let targets = fuzz_targets(root, &workspace)?;
        Ok(Self { workspace, targets })
    }

    /// The targets the change of the files `changed` owes a local run of, each
    /// with why ([`fuzz_owed`]).
    ///
    /// # Errors
    /// As [`fuzz_owed`].
    pub fn owed(&self, changed: &[String]) -> Result<Vec<(String, String)>>
    {
        let owed = fuzz_owed(&self.workspace, &self.targets, changed)?;
        Ok(match owed.every
        {
            Some(why) => self
                .targets
                .iter()
                .map(|target| (target.name.clone(), why.clone()))
                .collect(),
            None => owed.targets,
        })
    }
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

/// The files of `changed`, the change from `base` ([`affected::changed_files`]),
/// that can owe a local fuzz run or a build under Kani: all but those it
/// changes in comment and blank lines alone, for which docs/testing.md
/// § Coverage tiers (Documentation-only and comment-only changes) owes no fuzz
/// run, and which change nothing Kani compiles.
pub(crate) fn code_changed(root: &Path, base: &str, changed: &[String]) -> Result<Vec<String>>
{
    let merge_base = affected::merge_base(root, base)?;
    let diff = affected::git(
        root,
        &[
            "diff",
            "-U0",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            &merge_base,
            "--",
        ],
    )?;
    let embedded = affected::embedded_at(root, "HEAD")?;
    Ok(beyond_comments(changed, &diff, &embedded))
}

/// `files`, a change's, without those `diff`, the same change as a unified diff
/// made with `--no-renames`, alters in comment and blank lines alone. A file
/// of `embedded`, whose text a source embeds verbatim, stays whatever its
/// lines, and so does one the diff shows no line of.
fn beyond_comments(files: &[String], diff: &str, embedded: &[String]) -> Vec<String>
{
    let changes = pr_check::diff_changes(diff);
    files
        .iter()
        .filter(|file| {
            let mut own = changes.iter().filter(|c| c.path == **file).peekable();
            embedded.contains(file) || own.peek().is_none() || own.any(|c| c.code)
        })
        .cloned()
        .collect()
}

/// The fuzz targets of `targets` the change `changed` owes a local run of.
/// Every target, when the change is an input of every build, of
/// [`FUZZ_EVERY`], of the targets' package (Markdown aside), or of the
/// engine's or the wrapper shim's build. Otherwise each target the change
/// reaches through an input of the build of a crate it fuzzes, and each
/// target with no crate known, so a selection that cannot read a target runs
/// it.
fn fuzz_owed(workspace: &Workspace, targets: &[FuzzTarget], changed: &[String])
-> Result<FuzzOwed>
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
    Ok(FuzzOwed {
        every: None,
        targets: owed,
    })
}

/// Entry point for `cargo xtask cells`.
pub fn run(ctx: &BuildContext, args: &CellsArgs) -> Result<()>
{
    let base = match (&args.since, &args.since_green, &args.since_covered)
    {
        (Some(commit), None, None) => Some((commit.clone(), format!("--since {commit}"))),
        (None, Some(rev), None) => green_base(&ctx.root, rev, Proving::Passed),
        (None, None, Some(rev)) => green_base(&ctx.root, rev, Proving::PassedOrRunning),
        (None, None, None) => None,
        _ => bail!("give one of --since, --since-green and --since-covered"),
    };
    let selection = select(&ctx.root, base)?;
    print!("{}", report(&selection));
    if let Some(file) = &args.github_output
    {
        append(file, &github_output(&selection))?;
    }
    Ok(())
}

/// The selection from `base` to the working tree of the checkout at `root`.
fn select(root: &Path, base: Option<(String, String)>) -> Result<Selection>
{
    let Some((commit, how)) = base
    else
    {
        return Ok(Selection {
            base: None,
            placed: Vec::new(),
            owed: EVERY_CELL,
            fuzz: FuzzOwed::every("no base"),
            proofs: Vec::new(),
            kani_build: None,
        });
    };
    let changed = affected::changed_files(root, &commit)?;
    let workspace = Workspace::load(root)?;
    let code = code_changed(root, &commit, &changed)?;
    let fuzz = fuzz_owed(&workspace, &fuzz_targets(root, &workspace)?, &code)?;
    let kani_build = kani_build::owed(root, &workspace, &commit, &code)?;
    let proofs = proof_runs::owed(root, &affected::merge_base(root, &commit)?, Tree::Work)?;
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
        proofs,
        kani_build: Some(kani_build),
    })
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
/// counts, with how it was chosen; `None`, after a warning, when the history or the runs cannot be read or
/// hold no such commit, so the change owes every cell.
fn green_base(root: &Path, rev: &str, proving: Proving) -> Option<(String, String)>
{
    let found = first_parents(root, rev).and_then(|history| {
        let runs = master_runs(root)?;
        Ok(base_commit(&history, &runs, proving).cloned())
    });
    let how = proving.describe();
    match found
    {
        Ok(Some(commit)) => Some((
            commit,
            format!("the newest commit of {rev}'s first-parent history whose master run {how}"),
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

/// The report's lines of the cells `owed` names.
fn owed_cells(owed: Owed) -> String
{
    let mut out = String::new();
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
        "==> one-CPU cell owed, on {}: {}",
        ARCHES.join(" and "),
        if owed.one_cpu() { "yes" } else { "no" }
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
    out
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
    out.push_str(&owed_cells(selection.owed));
    let fuzz = &selection.fuzz;
    match &fuzz.every
    {
        Some(why) =>
        {
            let _ = writeln!(out, "==> local fuzz runs owed: every target ({why})");
        }
        None if fuzz.targets.is_empty() =>
        {
            let _ = writeln!(out, "==> local fuzz runs owed: none");
        }
        None =>
        {
            let _ = writeln!(out, "==> local fuzz runs owed: {}", fuzz.targets.len());
            for (name, why) in &fuzz.targets
            {
                let _ = writeln!(out, "  {name}: {why}");
            }
        }
    }
    if fuzz.every.is_some() || !fuzz.targets.is_empty()
    {
        let _ = writeln!(out, "  run: cargo xtask fuzz {}", fuzz.args());
    }
    let proofs = &selection.proofs;
    let _ = writeln!(
        out,
        "==> local proof runs owed: {}",
        match (&selection.base, proofs.len())
        {
            (None, _) => "none (no base, so no change to a harness)".to_owned(),
            (Some(_), 0) => "none".to_owned(),
            (Some(_), owed) => owed.to_string(),
        }
    );
    for proof in proofs
    {
        let _ = writeln!(
            out,
            "  {} {}: {}\n    run: {}",
            proof.package,
            proof.path,
            proof.why,
            proof.command()
        );
    }
    match selection.kani_build.as_deref()
    {
        None => out.push_str("==> kani-build job owed: every crate that holds a harness\n"),
        Some([]) => out.push_str("==> kani-build job owed: no\n"),
        Some(crates) =>
        {
            let _ = writeln!(out, "==> kani-build job owed: {} crate(s)", crates.len());
            for owed in crates
            {
                let _ = writeln!(out, "  {}: {}", owed.package, owed.why);
            }
        }
    }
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
/// validate matrix, the one-CPU matrix, the build matrix of the trees their
/// cells and the bench cell boot, and the bench matrix, as `include` lists, whether each is owed,
/// whether the bench cell's ktest boots are, whether a build under Kani is,
/// and the base commit the selection measured from, empty when there is none.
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
    let per_arch = |owed: bool| -> String {
        let arches: &[&str] = if owed { &ARCHES } else { &[] };
        let entries: Vec<String> = arches
            .iter()
            .map(|arch| format!(r#"{{"arch":"{arch}"}}"#))
            .collect();
        entries.join(",")
    };
    format!(
        "validate={{\"include\":[{}]}}\nvalidate-owed={}\none-cpu={{\"include\":[{}]}}\n\
         one-cpu-owed={}\nbuild={{\"include\":[{}]}}\n\
         build-owed={}\nbench={{\"include\":[{}]}}\nbench-owed={}\nktest-bench={}\n\
         kani-build-owed={}\nbase={}\n",
        validate.join(","),
        !validate.is_empty(),
        per_arch(owed.one_cpu()),
        owed.one_cpu(),
        build.join(","),
        !build.is_empty(),
        per_arch(owed.bench),
        owed.bench,
        owed.ktest_bench,
        selection
            .kani_build
            .as_ref()
            .is_none_or(|crates| !crates.is_empty()),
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
            proofs: Vec::new(),
            kani_build: Some(Vec::new()),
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
            // The one-CPU cell boots svctest's image.
            assert_eq!(
                owed.one_cpu(),
                image_holds(image_of(Tester::Svctest), layer),
                "{layer:?}"
            );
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
        assert!(
            none.contains("one-cpu={\"include\":[]}\none-cpu-owed=false\n"),
            "{none}"
        );
        let programs = output(owed_by(Class::Layer(Layer::Programs)), None);
        assert!(programs.contains("one-cpu-owed=false\n"), "{programs}");
        let upper = output(owed_by(Class::Layer(Layer::Services)), Some("f"));
        assert!(
            upper.contains(concat!(
                r#"one-cpu={"include":[{"arch":"x86_64"},{"arch":"riscv64"}]}"#,
                "\none-cpu-owed=true\n"
            )),
            "{upper}"
        );
        assert!(upper.contains(r#"{"arch":"riscv64","profile":"release","tester":"usertest"}"#));
        assert!(!upper.contains("ktest\"}"), "{upper}");
        assert!(
            upper.ends_with("bench-owed=true\nktest-bench=false\nkani-build-owed=false\nbase=\n"),
            "{upper}"
        );
        assert!(
            none.ends_with("ktest-bench=false\nkani-build-owed=false\nbase=\n"),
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

    // Defect caught: a pull request's run or a push run of master proving a
    // harness or holding a fuzz job, which then holds every merge for its
    // length; the build under Kani made where the change owes none, or on a
    // push, or its skip passing where it is owed; or the
    // workflow that runs them on master missing a trigger, holding a schedule
    // (a run while the project is idle, too seldom while it moves), or
    // cancelling a tag's or a dispatched run.
    #[test]
    fn no_gating_run_proves_or_fuzzes()
    {
        let read = |name: &str| {
            std::fs::read_to_string(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../.github/workflows")
                    .join(name),
            )
            .unwrap()
        };
        let every = output(EVERY_CELL, Some("Cargo.lock"));
        for key in ["fuzz-owed=", "fuzz-args=", "kani-owed="]
        {
            assert!(!every.contains(key), "{every}");
        }
        let gating = read("build-test.yml");
        for held in [
            "\n  kani:\n",
            "\n  fuzz:\n",
            "workflows/kani.yml",
            "cargo xtask fuzz",
            "outputs.kani-owed",
            "outputs.fuzz-owed",
            "outputs.fuzz-args",
        ]
        {
            assert!(!gating.contains(held), "build-test.yml holds {held:?}");
        }
        let build = gating
            .split("\n  kani-build:\n")
            .nth(1)
            .and_then(|rest| rest.split("\n  summary:\n").next())
            .unwrap();
        assert!(
            build.contains(
                "github.event_name != 'push' && needs.select.outputs.kani-build-owed == 'true'"
            ),
            "{build}"
        );
        // Every run of the command there is a build or the pin.
        for command in gating.split("cargo xtask kani ").skip(1)
        {
            assert!(
                command.starts_with("--build-only ") || command.starts_with("--pin"),
                "{command}"
            );
        }
        let summary = gating.split("\n  summary:\n").nth(1).unwrap();
        assert!(
            summary.contains("kani-build) owed=$KANI_BUILD_OWED ;;"),
            "{summary}"
        );
        assert!(
            summary.contains(
                "needs: [select, host-tests, qemu-debs, build, validate, one-cpu, bench, kani-build]\n"
            ),
            "{summary}"
        );
        let deep = read("kani-fuzz.yml");
        let on = deep
            .split("\non:\n")
            .nth(1)
            .and_then(|rest| rest.split("\nconcurrency:\n").next())
            .unwrap();
        assert!(
            on.contains("  push:\n    branches: [master]\n  workflow_dispatch:\n"),
            "{on}"
        );
        assert!(!deep.contains("schedule"), "{on}");
        assert!(!deep.contains("pull_request"), "{on}");
        assert!(
            deep.contains("&& 'master' || github.run_id }}\n  cancel-in-progress: false\n"),
            "{deep}"
        );
        assert!(
            deep.contains("uses: ./.github/workflows/kani.yml"),
            "{deep}"
        );
        assert!(deep.contains("run: cargo xtask fuzz --all\n"), "{deep}");
        assert!(read("kani.yml").contains("      max-parallel: 2\n"));
        // Only release.yml runs on a tag.
        for name in ["kani-fuzz.yml", "burnin.yml", "fuzz.yml"]
        {
            assert!(!read(name).contains("tags:"), "{name}");
        }
        assert!(read("release.yml").contains("    tags: ['v*.*.*']\n"));
        assert!(!read("burnin.yml").contains("workflows/kani.yml"));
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
        let validate = job("validate", "one-cpu");
        let one_cpu = job("one-cpu", "bench");
        let bench = job("bench", "kani-build");
        assert!(build.contains("${{ fromJSON(needs.select.outputs.build) }}"));
        assert!(build.contains("if: needs.select.outputs.build-owed == 'true'"));
        let tree = "name: tree-${{ matrix.arch }}-${{ matrix.profile }}\n";
        let debug = "name: tree-${{ matrix.arch }}-debug\n";
        let image = "name: tree-${{ matrix.arch }}-bench\n";
        for (cell, name, shipped) in [
            (&validate, tree, tree),
            (&one_cpu, debug, tree),
            (&bench, image, image),
        ]
        {
            assert!(cell.contains("\n    needs: [select, build]\n"), "{cell}");
            assert!(
                cell.contains("!cancelled() && needs.build.result != 'skipped'\n"),
                "{cell}"
            );
            assert!(cell.contains("mode: fetch\n"), "{cell}");
            assert!(cell.contains(name), "{cell}");
            assert!(build.contains(shipped), "{shipped}");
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

    // Defect caught: the one-CPU cell booting at another CPU count or another
    // image than the svctest cells', on a matrix the selection does not give,
    // or a skipped or failed cell the change owes that the summary passes.
    #[test]
    fn the_one_cpu_cell_boots_svctest_at_one_cpu_when_owed()
    {
        let workflow = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows/build-test.yml"),
        )
        .unwrap();
        let after = |name: &str| workflow.split(&format!("\n  {name}:\n")).nth(1).unwrap();
        let cell = after("one-cpu").split("\n  bench:\n").next().unwrap();
        for held in [
            "needs.select.outputs.one-cpu-owed == 'true'",
            "${{ fromJSON(needs.select.outputs.one-cpu) }}",
            "--svctest ci\n",
            "--cpus 1 ",
            "--test-devices",
            "--crash-reports reports",
        ]
        {
            assert!(cell.contains(held), "{held:?}: {cell}");
        }
        assert_eq!(cell.matches("--cpus").count(), 1, "{cell}");
        let select = after("select").split("\n  host-tests:\n").next().unwrap();
        for key in ["one-cpu", "one-cpu-owed"]
        {
            let line = format!("      {key}: ${{{{ steps.cells.outputs.{key} }}}}\n");
            assert!(select.contains(&line), "{line}");
        }
        let summary = after("summary");
        assert!(summary.contains("ONE_CPU_OWED: ${{ needs.select.outputs.one-cpu-owed }}\n"));
        assert!(summary.contains("one-cpu) owed=$ONE_CPU_OWED ;;\n"));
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
        let select_for = |file: &str| fuzz_owed(&ws, &targets, &[file.to_owned()]).unwrap();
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
        )
        .unwrap();
        assert_eq!(names(&both), ["gpt", "pstore"]);
        assert_eq!(both.args(), "gpt pstore");
        for file in [
            "xtask/src/commands/pr_check.rs",
            "xtask/Cargo.toml",
            "shared/json/src/lib.rs",
            ".github/workflows/fuzz.yml",
            ".github/workflows/kani-fuzz.yml",
            "xtask/fuzz/targets/README.md",
            "services/vfsd/gpt/README.md",
            "core/kernel/src/lib.rs",
            "docs/testing.md",
        ]
        {
            let owed = select_for(file);
            assert_eq!(owed, FuzzOwed::default(), "{file}");
            assert!(owed.args().is_empty(), "{file}");
        }
        for file in [
            "xtask/fuzz/engine/src/lib.rs",
            "xtask/fuzz/targets/src/bin/gpt.rs",
            "xtask/fuzz/targets/Cargo.toml",
            "xtask/src/commands/fuzz.rs",
            "xtask/src/fuzz_targets.rs",
            "xtask/src/rust_src.rs",
            "xtask/wrapper-shim/src/main.rs",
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

    // Defect caught: a change of a fuzzed crate's comments alone owing every
    // target the crate reaches, against the rule that owes a comment-only
    // change no local run; or a file changed in code, embedded in a build,
    // of an unknown type, or absent from the diff dropped with it.
    #[test]
    fn a_file_changed_in_comments_alone_owes_no_fuzz_target()
    {
        let (ws, targets) = fuzz_workspace();
        let files = [
            "services/vfsd/gpt/src/lib.rs",
            "services/logd/codec/src/lib.rs",
            "services/vfsd/gpt/fuzz/gpt/seeds/a",
            "services/vfsd/gpt/src/table.toml",
            "Cargo.lock",
        ]
        .map(str::to_owned);
        let hunk = |path: &str, lines: &str| {
            format!(
                "diff --git a/{path} b/{path}\nindex 1..2 100644\n--- a/{path}\n+++ b/{path}\n\
                 @@ -1 +1 @@\n{lines}"
            )
        };
        let diff = [
            hunk(&files[0], "-/// Old.\n+/// New.\n+\n"),
            hunk(&files[1], "-// old\n+let x = 1;\n"),
            hunk(&files[2], "+# seed\n"),
            hunk(&files[3], "+# note\n"),
        ]
        .concat();
        let embedded = [files[3].clone()];
        assert_eq!(beyond_comments(&files, &diff, &embedded), files[1..]);
        let kept = beyond_comments(&files[..2], &diff, &[]);
        let owed = fuzz_owed(&ws, &targets, &kept).unwrap();
        assert_eq!(owed.args(), "pstore");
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
        let owed = fuzz_owed(&ws, &targets, &["docs/a.md".to_owned()]).unwrap();
        assert_eq!(owed.args(), "lost");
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

    // Defect caught: the report naming none of the local fuzz runs a change
    // owes, or a command that runs other targets than those it names.
    #[test]
    fn the_report_names_the_local_fuzz_runs_owed()
    {
        let some = Selection {
            base: None,
            placed: Vec::new(),
            owed: NO_CELL,
            fuzz: FuzzOwed {
                every: None,
                targets: vec![("elf".to_owned(), String::new())],
            },
            proofs: Vec::new(),
            kani_build: Some(vec![kani_build::Owed {
                package: "elf".to_owned(),
                why: "shared/elf/src/lib.rs is an input of the crate".to_owned(),
            }]),
        };
        assert!(
            report(&some)
                .contains("==> local fuzz runs owed: 1\n  elf: \n  run: cargo xtask fuzz elf\n")
        );
    }

    // Defect caught: the report leaving out an owed proof run or its command,
    // or listing none where no base was given as if none were owed.
    #[test]
    fn the_report_names_the_local_proof_runs_owed()
    {
        let owing = |base: Option<&str>, proofs: Vec<proof_runs::Owed>| {
            report(&Selection {
                base: base.map(|c| ("--since".to_owned(), c.to_owned())),
                placed: Vec::new(),
                owed: NO_CELL,
                fuzz: FuzzOwed::default(),
                proofs,
                kani_build: Some(Vec::new()),
            })
        };
        let proof = proof_runs::Owed {
            package: "ipc".to_owned(),
            path: "reply::proofs::every_reply".to_owned(),
            name: "every_reply".to_owned(),
            why: "changed in shared/ipc/src/reply.rs".to_owned(),
            sharing: 1,
        };
        assert!(owing(Some("abc"), vec![proof]).contains(
            "==> local proof runs owed: 1\n  ipc reply::proofs::every_reply: changed in \
             shared/ipc/src/reply.rs\n    run: cargo xtask kani --component ipc --harness \
             reply::proofs::every_reply\n"
        ));
        assert!(owing(Some("abc"), Vec::new()).contains("==> local proof runs owed: none\n"));
        assert!(owing(None, Vec::new()).contains("proof runs owed: none (no base"));
    }

    // Defect caught: a selection with no base owing less than every cell.
    #[test]
    fn no_base_owes_every_cell()
    {
        let selection = select(Path::new("/nonexistent"), None).unwrap();
        assert_eq!(selection.owed, EVERY_CELL);
        assert_eq!(selection.fuzz.args(), "--all");
        assert!(github_output(&selection).contains("\nkani-build-owed=true\n"));
        let report = report(&selection);
        assert!(report.contains("no base, so every cell is owed"));
        assert!(report.contains("kani-build job owed: every crate that holds a harness\n"));
        assert!(report.contains("==> one-CPU cell owed, on x86_64 and riscv64: yes\n"));
    }
}
