// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/run_record.rs

//! The records the local runs leave, which `cargo xtask runs-report` renders in a
//! pull request's body and `cargo xtask pr-check` reads.
//!
//! A command that makes a local run writes one record, a JSON file in
//! [`STORE`] of the git common directory, which every worktree of the
//! checkout shares: the gate reads the same records from any of them, and
//! they outlive the worktree. It is written once the host admits the command,
//! with the outcome [`UNFINISHED`], and again when the command ends, so a run
//! that was killed shows. A CI runner writes none, nor does a cell's lane,
//! whose cell writes the one record.
//!
//! A process runs one command, so it has one record, which the code between
//! the command's entry point and its runs adds to ([`note`]) without passing
//! it along.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use json::{Value, json};

use crate::built_from::{self, At, Stamp, join, strings, tree_at};
use crate::context::Context as BuildContext;
use crate::error::{Context as _, Result};
use crate::host_lock;
use crate::util::step;

/// The store's directory in the git common directory.
const STORE: &str = "seraph-runs";

/// How long a record is kept whatever became of its commit.
const KEPT: Duration = Duration::from_hours(30 * 24);

/// The outcome of a run that passed.
pub const PASS: &str = "PASS";

/// The outcome of a run that failed.
pub const FAIL: &str = "FAIL";

/// The outcome of a run that has not ended, or ended before it ran anything.
pub const UNFINISHED: &str = "UNFINISHED";

/// What a record is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind
{
    /// `run --runs`.
    Boot,
    /// `test <case>` and `test --cell`.
    Case,
    /// `bench-check --mode host`.
    Bench,
    /// `compare-images`.
    Images,
    /// `fuzz`.
    Fuzz,
    /// `kani`.
    Proof,
}

impl Kind
{
    const ALL: [Self; 6] = [
        Self::Boot,
        Self::Case,
        Self::Bench,
        Self::Images,
        Self::Fuzz,
        Self::Proof,
    ];

    pub fn name(self) -> &'static str
    {
        match self
        {
            Self::Boot => "boot",
            Self::Case => "case",
            Self::Bench => "bench",
            Self::Images => "images",
            Self::Fuzz => "fuzz",
            Self::Proof => "proof",
        }
    }

    fn of(name: &str) -> Option<Self>
    {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }

    /// Whether the run is a local host run, whose need the audit judges from
    /// the diff, and not a fuzz or proof run, whose need `pr-check` computes.
    pub fn is_host(self) -> bool
    {
        !matches!(self, Self::Fuzz | Self::Proof)
    }
}

/// One thing a run ran: a boot, a case of a cell, a fuzz target, a harness, a
/// compared image.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Part
{
    pub name: String,
    pub outcome: String,
    /// How long it took.
    pub ms: Option<u64>,
    /// A fuzz target's executions, or nothing for a run not bounded by a count.
    pub count: Option<u64>,
    /// What else the report says of it.
    pub note: Option<String>,
}

/// The image a boot ran: how it was made and what it boots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image
{
    pub builds: Vec<String>,
    pub packs: Vec<String>,
    pub harnesses: Vec<String>,
}

/// One command's record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record
{
    /// Its file's name without the extension: when it was written, in
    /// nanoseconds, then the process.
    pub id: String,
    pub kind: Kind,
    /// The command line, as [`command_line`] gives it.
    pub command: String,
    /// Where it counts.
    pub at: At,
    /// The commit the command ran in, for naming a run that counts nowhere.
    pub launcher: Option<String>,
    pub image: Option<Image>,
    pub accel: Option<String>,
    pub clocksource: Option<String>,
    /// Whether another QEMU ran when the host admitted the command, or when
    /// it ended.
    pub beside: bool,
    /// Whether it was given `--alone`.
    pub alone: bool,
    pub outcome: String,
    /// The first line of why it failed, or a summary of it.
    pub detail: Option<String>,
    /// The peak resident memory of the largest process it started.
    pub peak_mib: Option<u64>,
    pub parts: Vec<Part>,
}

impl Record
{
    /// When the run was recorded, in nanoseconds since the epoch.
    pub fn nanos(&self) -> u128
    {
        nanos_of(&self.id)
    }

    fn to_json(&self) -> Value
    {
        let image = self.image.as_ref().map(|image| {
            json!({
                "builds": image.builds,
                "packs": image.packs,
                "harnesses": image.harnesses,
            })
        });
        let parts: Vec<Value> = self
            .parts
            .iter()
            .map(|part| {
                json!({
                    "name": part.name,
                    "outcome": part.outcome,
                    "ms": part.ms,
                    "count": part.count,
                    "note": part.note,
                })
            })
            .collect();
        json!({
            "kind": self.kind.name(),
            "command": self.command,
            "commit": self.at.commit(),
            "reason": self.at.reason(),
            "launcher": self.launcher,
            "image": image,
            "accel": self.accel,
            "clocksource": self.clocksource,
            "beside": self.beside,
            "alone": self.alone,
            "outcome": self.outcome,
            "detail": self.detail,
            "peak_mib": self.peak_mib,
            "parts": parts,
        })
    }

    fn from_json(id: &str, value: &Value) -> Option<Self>
    {
        let text = |value: &Value| value.as_str().map(str::to_owned);
        let image = &value["image"];
        Some(Self {
            id: id.to_owned(),
            kind: Kind::of(value["kind"].as_str()?)?,
            command: text(&value["command"])?,
            at: At::from_parts(value["commit"].as_str(), value["reason"].as_str()),
            launcher: text(&value["launcher"]),
            image: image.is_object().then(|| Image {
                builds: strings(&image["builds"]),
                packs: strings(&image["packs"]),
                harnesses: strings(&image["harnesses"]),
            }),
            accel: text(&value["accel"]),
            clocksource: text(&value["clocksource"]),
            beside: value["beside"] == true,
            alone: value["alone"] == true,
            outcome: text(&value["outcome"])?,
            detail: text(&value["detail"]),
            peak_mib: value["peak_mib"].as_u64(),
            parts: value["parts"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|part| {
                    Some(Part {
                        name: text(&part["name"])?,
                        outcome: text(&part["outcome"])?,
                        ms: part["ms"].as_u64(),
                        count: part["count"].as_u64(),
                        note: text(&part["note"]),
                    })
                })
                .collect::<Option<Vec<Part>>>()?,
        })
    }
}

fn nanos_of(id: &str) -> u128
{
    id.split('-')
        .next()
        .and_then(|nanos| nanos.parse().ok())
        .unwrap_or(0)
}

// ── The command line ──────────────────────────────────────────────────────────

/// The options left out of a recorded command line, each with whether it takes
/// a value: how the host admitted the run, which the record states where it
/// matters, and where its logs went. None changes what ran.
const UNRECORDED: &[(&str, bool)] = &[
    ("--wait-host", true),
    ("--grant", true),
    ("--host-override", false),
    ("--alone", false),
    ("--save-logs", true),
];

/// `args`, a command line of `xtask` without the program, as a record gives
/// it: without the [`UNRECORDED`] options, and with no directory of this
/// host in it, since the report goes into a public pull request. A path in
/// the checkout at `root` is given from there, any other absolute path by its
/// last component.
fn recorded_line(root: &Path, args: &[String]) -> String
{
    let mut out = vec!["cargo".to_owned(), "xtask".to_owned()];
    let mut args = args.iter();
    while let Some(arg) = args.next()
    {
        let (name, value) = match arg.split_once('=')
        {
            Some((name, value)) if name.starts_with("--") => (name, Some(value)),
            _ => (arg.as_str(), None),
        };
        if let Some((_, takes_value)) = UNRECORDED.iter().find(|(option, _)| *option == name)
        {
            if *takes_value && value.is_none()
            {
                args.next();
            }
            continue;
        }
        let word = match value
        {
            Some(value) => format!("{name}={}", placeless(root, value)),
            None => placeless(root, arg),
        };
        out.push(quoted(&word));
    }
    out.join(" ")
}

/// `word`, or, when it is an absolute path, what [`recorded_line`] gives of it.
fn placeless(root: &Path, word: &str) -> String
{
    let path = Path::new(word);
    if !path.is_absolute()
    {
        return word.to_owned();
    }
    let kept = path
        .strip_prefix(root)
        .ok()
        .or_else(|| path.file_name().map(Path::new));
    kept.map_or_else(String::new, |kept| kept.display().to_string())
}

/// `word` as a shell reads it back, on one line and with no backtick, so a
/// report can hold it in a code span.
fn quoted(word: &str) -> String
{
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-./=:,+@%".contains(c);
    if !word.is_empty() && word.chars().all(plain)
    {
        return word.to_owned();
    }
    let word = word.replace(['`', '\n', '\r'], " ").replace('\'', "'\\''");
    format!("'{word}'")
}

/// This process's command line, as a record gives it.
pub fn command_line(root: &Path) -> String
{
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    recorded_line(root, &args)
}

// ── Recording ─────────────────────────────────────────────────────────────────

/// Where a command takes what it runs from, which says where its run counts.
#[derive(Clone, Debug)]
pub enum Source
{
    /// It compiles the checkout's tree while it runs.
    Tree,
    /// It boots the sysroot's images ([`built_from::image_at`]).
    Image,
    /// Neither: the command knows where its run counts.
    Given(At),
}

/// What a command says of its run before it starts.
#[derive(Clone, Debug)]
pub struct Start
{
    pub kind: Kind,
    pub source: Source,
    pub accel: Option<String>,
    pub alone: bool,
}

impl Start
{
    /// A run of `kind` of what `source` names.
    pub fn of(kind: Kind, source: Source) -> Self
    {
        Self {
            kind,
            source,
            accel: None,
            alone: false,
        }
    }
}

/// The image in the sysroot of `ctx`, whose stamp is `stamp` and which the
/// command line `command` boots.
fn image_of(ctx: &BuildContext, stamp: Option<&Stamp>, command: &str) -> Image
{
    let (builds, mut packs) =
        stamp.map_or_default(|stamp| (stamp.builds.clone(), stamp.packs.clone()));
    // A case packs its own image, which an earlier run of the same case did
    // too: what it boots is the same.
    packs.retain(|pack| pack != command);
    let harnesses = crate::sysroot::recorded_image_harnesses(ctx).unwrap_or_default();
    Image {
        builds,
        packs,
        harnesses: harnesses.iter().map(|h| h.name().to_owned()).collect(),
    }
}

/// The process's record while its command runs.
struct Open
{
    ctx: BuildContext,
    store: PathBuf,
    record: Record,
    source: Source,
    /// The sysroot's stamp when the host admitted a run of its images.
    stamp: Option<Stamp>,
    /// Whether a run of the sysroot's images compiled from the tree too.
    compiled: bool,
    /// Whether the record is on disk: the host admitted the command.
    written: bool,
}

static OPEN: Mutex<Option<Open>> = Mutex::new(None);

fn open() -> MutexGuard<'static, Option<Open>>
{
    OPEN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The store the checkout of `ctx` writes its records to; `None` where none is
/// written: on a CI runner, in a cell's lane, and outside a git checkout.
fn store_to_write(ctx: &BuildContext) -> Option<PathBuf>
{
    if host_lock::on_ci_runner() || std::env::var_os(host_lock::LANE_LOCK_DIR_ENV).is_some()
    {
        return None;
    }
    store(&ctx.root)
}

/// The store of the checkout at `root`; `None` outside a git checkout.
pub fn store(root: &Path) -> Option<PathBuf>
{
    host_lock::git_common_dir(root).map(|common| common.join(STORE))
}

/// Make the run `body` is, and record it. `start` is asked only where a
/// record is written. The record is on disk from the host's admission
/// ([`admitted`]) on, when where the run counts is read, since the wait for
/// it can be long; a command the host refuses leaves none.
///
/// # Errors
/// As `body`. A record that cannot be written is a warning: it takes nothing
/// from the run, and `pr-check` misses it where one is owed.
pub fn recorded(
    ctx: &BuildContext,
    start: impl FnOnce() -> Start,
    body: impl FnOnce() -> Result<()>,
) -> Result<()>
{
    if let Some(store) = store_to_write(ctx)
    {
        let start = start();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos());
        *open() = Some(Open {
            ctx: BuildContext::at(ctx.root.clone()),
            store,
            record: Record {
                id: format!("{nanos}-{}", std::process::id()),
                kind: start.kind,
                command: command_line(&ctx.root),
                at: At::Nowhere("the host did not admit it".to_owned()),
                launcher: crate::affected::git(&ctx.root, &["rev-parse", "HEAD"])
                    .ok()
                    .map(|head| head.trim().to_owned()),
                image: None,
                accel: start.accel,
                clocksource: None,
                beside: false,
                alone: start.alone,
                outcome: UNFINISHED.to_owned(),
                detail: None,
                peak_mib: None,
                parts: Vec::new(),
            },
            source: start.source,
            stamp: None,
            compiled: false,
            written: false,
        });
    }
    let result = body();
    let opened = open().take();
    if let Some(mut opened) = opened
    {
        opened.close(&result, Ending::now());
    }
    result
}

/// Put the process's record on disk: the host has admitted its command, and no
/// QEMU of it runs yet. Does nothing in a process without a record, or with
/// one on disk already.
pub fn admitted()
{
    if let Some(opened) = open().as_mut().filter(|opened| !opened.written)
    {
        opened.locate();
        opened.record.beside |= !host_lock::running_qemus().is_empty();
        opened.write();
        opened.written = true;
        prune(&opened.ctx.root, &opened.store, SystemTime::now());
    }
}

/// The stamp of the image a boot of the sysroot of `ctx` runs, and where it
/// counts: as the process's record read them when the host admitted the
/// command, or as they are now in a process without a record.
pub fn admitted_image(ctx: &BuildContext) -> (Option<Stamp>, At)
{
    if let Some(opened) = open().as_ref().filter(|opened| opened.written)
    {
        return (opened.stamp.clone(), opened.record.at.clone());
    }
    let stamp = built_from::stamp(&ctx.sysroot);
    let at = built_from::image_at(ctx, stamp.as_ref());
    (stamp, at)
}

/// Say that the process has just copied the tree it compiles some of what it
/// runs from, if it has a record: the run counts nowhere when the tree is not
/// the one it was admitted with. A change after the copy takes nothing from it.
pub fn copied_tree()
{
    if let Some(opened) = open().as_mut()
    {
        opened.join_tree();
    }
}

/// Say that the process's own QEMUs run side by side, if it has a record.
pub fn side_by_side()
{
    note(|record| record.beside = true);
}

/// Say that the process compiled some of what it runs from the tree, if it has
/// a record: a tree that changed meanwhile makes the run count nowhere.
pub fn compiled_from_tree()
{
    if let Some(opened) = open().as_mut()
    {
        opened.compiled = true;
    }
}

/// Say that the process's run counts at no commit, for `reason`, if it has a
/// record that counts at one.
pub fn counts_nowhere(reason: &str)
{
    note(|record| {
        if record.at.commit().is_some()
        {
            record.at = At::Nowhere(reason.to_owned());
        }
    });
}

/// Change the process's record, if it has one.
pub fn note(change: impl FnOnce(&mut Record))
{
    if let Some(opened) = open().as_mut()
    {
        change(&mut opened.record);
    }
}

/// Add `part` to the process's record, if it has one.
pub fn part(part: Part)
{
    note(|record| {
        let part = as_ended(part, record.kind, Ending::now());
        record.parts.push(part);
    });
}

/// `part` of a run of `kind`, or the same part unfinished when it can have
/// failed because the user stopped the command: the interrupt kills what runs,
/// so only an outcome it cannot cause stands after it, a verdict read from a
/// boot's log or its clock, a proof Kani refuted, or a fuzz target's, whose
/// process the interrupt does not reach and which is recorded only once it
/// ended.
fn as_ended(mut part: Part, kind: Kind, ending: Ending) -> Part
{
    let own = match kind
    {
        Kind::Boot => matches!(part.outcome.as_str(), FAIL | "HANG" | "RESET"),
        Kind::Proof => part.outcome == "FAILED",
        Kind::Fuzz => true,
        Kind::Case | Kind::Images | Kind::Bench => false,
    };
    if ending == Ending::Interrupted && part.outcome != PASS && !own
    {
        UNFINISHED.clone_into(&mut part.outcome);
    }
    part
}

/// Keep `text`, a report too long for a pull request's body, beside the
/// process's record, if it has one.
pub fn attach(text: &str)
{
    if let Some(opened) = open().as_mut()
    {
        let name = format!("{}.txt", opened.record.id);
        let _ = fs::create_dir_all(&opened.store);
        match fs::write(opened.store.join(&name), text)
        {
            Ok(()) => step(&format!("Full report: {STORE}/{name} of the git directory")),
            Err(e) => eprintln!("WARNING: the report was not kept: {e}"),
        }
    }
}

impl Open
{
    /// Read where the run counts, and the image it boots.
    fn locate(&mut self)
    {
        self.record.at = match &self.source
        {
            Source::Tree => tree_at(&self.ctx.root),
            Source::Image =>
            {
                self.stamp = built_from::stamp(&self.ctx.sysroot);
                let stamp = self.stamp.as_ref();
                self.record.image = Some(image_of(&self.ctx, stamp, &self.record.command));
                built_from::image_at(&self.ctx, stamp)
            }
            Source::Given(at) => at.clone(),
        };
    }

    /// Leave the run to count nowhere when what it ran changed since
    /// [`Open::locate`]. A boot is checked as it copies its image
    /// (`run --runs`), so a build after that takes nothing from it.
    fn relocate(&mut self)
    {
        let record = &mut self.record;
        if matches!(self.source, Source::Image) && record.kind != Kind::Boot
        {
            let built = self.stamp.as_ref().map(|stamp| &stamp.builds);
            let now = match built_from::stamp(&self.ctx.sysroot)
            {
                Some(stamp) if Some(&stamp.builds) == built => stamp.at,
                _ => At::Nowhere("the sysroot was built again".to_owned()),
            };
            record.at = join(&self.ctx.root, &record.at, &now, "while it ran");
        }
        if self.compiled || matches!(self.source, Source::Tree)
        {
            self.join_tree();
        }
    }

    /// Leave the run to count nowhere when the tree is not the one it counts
    /// at.
    fn join_tree(&mut self)
    {
        self.record.at = join(
            &self.ctx.root,
            &self.record.at,
            &tree_at(&self.ctx.root),
            "the tree changed while it ran",
        );
    }

    /// Write the record with how the command ended, `result`.
    fn close(&mut self, result: &Result<()>, ending: Ending)
    {
        if !self.written
        {
            return;
        }
        let record = &mut self.record;
        record.beside |= !host_lock::running_qemus().is_empty();
        record.clocksource = host_lock::clocksource();
        if record.kind == Kind::Proof
        {
            record.peak_mib = children_peak_mib();
        }
        outcome(record, result, ending);
        let home = std::env::var("HOME").ok();
        record.detail = record
            .detail
            .take()
            .map(|detail| without_host_paths(&detail, &self.ctx.root, home.as_deref()));
        self.relocate();
        self.write();
        if let At::Nowhere(reason) = &self.record.at
        {
            eprintln!("note: this run counts at no commit for a pull request: {reason}");
        }
    }

    fn write(&self)
    {
        if let Err(e) = write_record(&self.store, &self.record)
        {
            eprintln!("WARNING: the run was not recorded: {e:#}");
        }
    }
}

/// The peak resident memory of the largest process this one started and waited
/// for, or that such a process waited for in turn, in MiB.
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
fn children_peak_mib() -> Option<u64>
{
    use crate::sys::unix::{RUSAGE_CHILDREN, Rusage, getrusage};
    let mut usage = Rusage::default();
    // SAFETY: `usage` is a `struct rusage` of this host (`Rusage`), which the
    // call writes before it returns and keeps no pointer to.
    let read = unsafe { getrusage(RUSAGE_CHILDREN, &raw mut usage) };
    (read == 0)
        .then(|| u64::try_from(usage.maxrss).ok())
        .flatten()
        .map(|kib| kib.div_ceil(1024))
}

/// `getrusage(2)` is declared for 64-bit Linux alone (`crate::sys`).
#[cfg(not(all(target_os = "linux", target_pointer_width = "64")))]
fn children_peak_mib() -> Option<u64>
{
    None
}

/// Whether the user stopped a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ending
{
    OfItself,
    Interrupted,
}

impl Ending
{
    /// How this process is ending.
    fn now() -> Self
    {
        if crate::term::signal::interrupted()
        {
            Self::Interrupted
        }
        else
        {
            Self::OfItself
        }
    }
}

/// State in `record` how its command ended. One that failed before any part of
/// it ended ran nothing it could be judged by, except a case, which has parts
/// only in a cell. One the user stopped failed when a part had.
fn outcome(record: &mut Record, result: &Result<()>, ending: Ending)
{
    let ended = !record.parts.is_empty() || record.kind == Kind::Case;
    let outcome = match result
    {
        Ok(()) => PASS,
        Err(_) if ended && ending == Ending::OfItself => FAIL,
        Err(_)
            if record
                .parts
                .iter()
                .any(|part| part.outcome != PASS && part.outcome != UNFINISHED) =>
        {
            FAIL
        }
        Err(_) => UNFINISHED,
    };
    outcome.clone_into(&mut record.outcome);
    if let Err(e) = result
    {
        record.detail = format!("{e:#}").lines().next().map(str::to_owned);
    }
}

/// `text` with the checkout at `root` and the home directory `home` left out
/// of its paths, since a report goes into a public pull request.
fn without_host_paths(text: &str, root: &Path, home: Option<&str>) -> String
{
    let root = root.display().to_string();
    let text = text
        .replace(&format!("{root}/"), "")
        .replace(root.as_str(), "the checkout");
    match home.filter(|home| home.len() > 1)
    {
        Some(home) => text.replace(home, "~"),
        None => text,
    }
}

fn write_record(store: &Path, record: &Record) -> Result<()>
{
    fs::create_dir_all(store).with_context(|| format!("creating {}", store.display()))?;
    let path = store.join(format!("{}.json", record.id));
    // Renamed into place, so a reader never sees half a record.
    let partial = store.join(format!("{}.partial", record.id));
    fs::write(&partial, record.to_json().to_string_pretty())
        .and_then(|()| fs::rename(&partial, &path))
        .with_context(|| format!("writing {}", path.display()))
}

// ── The store ─────────────────────────────────────────────────────────────────

/// Every record of `store`, oldest first, and the files that hold none.
pub fn read_all(store: &Path) -> (Vec<Record>, Vec<PathBuf>)
{
    let mut records = Vec::new();
    let mut unread = Vec::new();
    for entry in fs::read_dir(store).into_iter().flatten().flatten()
    {
        let path = entry.path();
        let Some(id) = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".json"))
        else
        {
            continue;
        };
        let record = fs::read_to_string(&path)
            .ok()
            .and_then(|text| json::parse(&text).ok())
            .and_then(|value| Record::from_json(id, &value));
        match record
        {
            Some(record) => records.push(record),
            None => unread.push(path),
        }
    }
    records.sort_by(|a, b| (a.nanos(), &a.id).cmp(&(b.nanos(), &b.id)));
    unread.sort();
    (records, unread)
}

/// Remove from `store` each record older than [`KEPT`] that no open pull
/// request can need: one that counts at no commit, or at a commit
/// `origin/master` holds or no branch, local or remote, reaches. Its attached
/// report goes with it. A file that cannot be removed is left.
fn prune(root: &Path, store: &Path, now: SystemTime)
{
    let Some(before) = now
        .checked_sub(KEPT)
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
    else
    {
        return;
    };
    for record in read_all(store).0
    {
        if record.nanos() < before && !needed(root, &record.at)
        {
            for extension in ["json", "txt"]
            {
                let _ = fs::remove_file(store.join(format!("{}.{extension}", record.id)));
            }
        }
    }
}

/// Whether a branch that is not merged holds the commit a run counts at.
fn needed(root: &Path, at: &At) -> bool
{
    let git = |args: &[&str]| crate::affected::git(root, args);
    at.commit().is_some_and(|commit| {
        git(&["merge-base", "--is-ancestor", commit, "origin/master"]).is_err()
            && git(&[
                "for-each-ref",
                "--count=1",
                "--contains",
                commit,
                "refs/heads",
                "refs/remotes",
            ])
            .is_ok_and(|refs| !refs.trim().is_empty())
    })
}

#[cfg(test)]
pub(crate) mod tests
{
    use super::*;
    use crate::built_from::tests::Repo;

    /// A passed boot at `commit`, recorded at `nanos`.
    pub(crate) fn boot(nanos: u64, commit: &str) -> Record
    {
        Record {
            id: format!("{nanos}-7"),
            kind: Kind::Boot,
            command: "cargo xtask run --runs 1".to_owned(),
            at: At::Commit(commit.to_owned()),
            launcher: Some(commit.to_owned()),
            image: Some(Image {
                builds: vec!["cargo xtask build".to_owned()],
                packs: Vec::new(),
                harnesses: vec!["ktest".to_owned()],
            }),
            accel: Some("kvm".to_owned()),
            clocksource: Some("tsc".to_owned()),
            beside: false,
            alone: false,
            outcome: PASS.to_owned(),
            detail: None,
            peak_mib: None,
            parts: vec![Part {
                name: "run 1".to_owned(),
                outcome: PASS.to_owned(),
                ms: Some(12_345),
                ..Part::default()
            }],
        }
    }

    fn line(args: &[&str]) -> String
    {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        recorded_line(Path::new("/home/someone/seraph"), &args)
    }

    // Defect caught: a directory of the developer's host in a public pull
    // request, and a re-run under `--alone` that reads as another launch.
    #[test]
    fn a_command_line_names_what_ran_and_no_directory_of_the_host()
    {
        assert_eq!(
            line(&[
                "run",
                "--arch",
                "riscv64",
                "--wait-host",
                "1800",
                "--grant=BASE",
                "--alone",
                "--save-logs",
                "/home/someone/logs",
                "--second-disk",
                "/home/someone/seraph/disk-data.img",
                "--runs",
                "1",
            ]),
            "cargo xtask run --arch riscv64 --second-disk disk-data.img --runs 1"
        );
        assert_eq!(
            line(&[
                "bench-check",
                "/home/someone/else/a.log",
                "--baselines=/srv/b"
            ]),
            "cargo xtask bench-check a.log --baselines=b"
        );
        assert_eq!(
            line(&["run", "--pass", "a `b` 'c'"]),
            r"cargo xtask run --pass 'a  b  '\''c'\'''"
        );
    }

    #[test]
    fn a_reason_names_no_directory_of_the_host()
    {
        let root = Path::new("/home/someone/seraph");
        assert_eq!(
            without_host_paths(
                "reading /home/someone/seraph/a.log in /home/someone/seraph: /home/someone/b",
                root,
                Some("/home/someone")
            ),
            "reading a.log in the checkout: ~/b"
        );
        assert_eq!(without_host_paths("/a/b", root, Some("/")), "/a/b");
    }

    #[test]
    fn a_record_round_trips_through_the_store()
    {
        let repo = Repo::new("round-trip");
        let store = store(&repo.0).unwrap();
        assert!(store.ends_with(".git/seraph-runs"), "{}", store.display());
        let whole = boot(5, "abc");
        let mut bare = boot(40, "abc");
        bare.kind = Kind::Proof;
        bare.at = At::Nowhere("edited".to_owned());
        bare.image = None;
        bare.accel = None;
        bare.detail = Some("why".to_owned());
        bare.peak_mib = Some(9);
        bare.beside = true;
        bare.alone = true;
        bare.parts[0].count = Some(3);
        bare.parts[0].note = Some("unwind 4".to_owned());
        for record in [&bare, &whole]
        {
            write_record(&store, record).unwrap();
        }
        fs::write(store.join("1-1.json"), "{").unwrap();
        let (read, unread) = read_all(&store);
        assert_eq!(read, [whole, bare]);
        assert_eq!(unread, [store.join("1-1.json")]);
    }

    // Defect caught: a run that was killed, or whose setup failed, recorded as
    // one that ran and failed, or not at all.
    #[test]
    fn a_run_that_ended_nothing_is_unfinished()
    {
        let fail = || Err(crate::error::err!("no QEMU\nmore"));
        let after = |record: &Record, result: &Result<()>, ending: Ending| {
            let mut record = record.clone();
            outcome(&mut record, result, ending);
            (record.outcome, record.detail)
        };
        let ran = boot(1, "abc");
        let mut nothing = ran.clone();
        nothing.parts.clear();
        let why = Some("no QEMU".to_owned());
        assert_eq!(
            after(&ran, &Ok(()), Ending::OfItself),
            (PASS.to_owned(), None)
        );
        assert_eq!(
            after(&ran, &fail(), Ending::OfItself),
            (FAIL.to_owned(), why.clone())
        );
        assert_eq!(after(&ran, &fail(), Ending::Interrupted).0, UNFINISHED);
        let mut failed = ran.clone();
        failed.parts[0].outcome = "HANG".to_owned();
        assert_eq!(after(&failed, &fail(), Ending::Interrupted).0, FAIL);
        assert_eq!(
            after(&nothing, &fail(), Ending::OfItself),
            (UNFINISHED.to_owned(), why)
        );
        nothing.kind = Kind::Case;
        assert_eq!(after(&nothing, &fail(), Ending::OfItself).0, FAIL);
    }

    // Defect caught: a failure a re-run would be taken to replace, since the
    // user stopped the set after it; and a run the interrupt itself ended
    // recorded as a failure.
    #[test]
    fn an_interrupt_leaves_only_the_failures_it_cannot_cause()
    {
        let ended = |kind, outcome: &str, ending| {
            let part = Part {
                outcome: outcome.to_owned(),
                ..Part::default()
            };
            as_ended(part, kind, ending).outcome
        };
        for (kind, outcome, after) in [
            (Kind::Boot, PASS, PASS),
            (Kind::Boot, FAIL, FAIL),
            (Kind::Boot, "HANG", "HANG"),
            (Kind::Boot, "ERR rc=130", UNFINISHED),
            (Kind::Case, FAIL, UNFINISHED),
            (Kind::Fuzz, FAIL, FAIL),
            (Kind::Proof, "FAILED", "FAILED"),
            (Kind::Proof, "FAILED (no verdict)", UNFINISHED),
        ]
        {
            assert_eq!(
                ended(kind, outcome, Ending::Interrupted),
                after,
                "{outcome}"
            );
            assert_eq!(ended(kind, outcome, Ending::OfItself), outcome);
        }
    }

    // Defect caught: an image built again, or a tree edited, while a command
    // waited for the host or ran, whose run counts at the commit read first.
    #[test]
    fn a_run_counts_where_what_it_ran_was_when_it_ran()
    {
        let repo = Repo::new("relocate");
        let ctx = repo.ctx();
        let build = |command: &str| {
            let building =
                built_from::begin_build(&ctx, built_from::Installs::Every, command.to_owned());
            built_from::end_build(&ctx, building.unwrap()).unwrap();
        };
        let open = |kind, source: Source| {
            let mut opened = Open {
                ctx: repo.ctx(),
                store: store(&repo.0).unwrap(),
                record: boot(1, "abc"),
                source,
                stamp: None,
                compiled: false,
                written: true,
            };
            opened.record.kind = kind;
            opened.locate();
            opened
        };
        let first = At::Commit(repo.commit());
        build("build");
        // What the sysroot holds at the admission is what counts.
        let mut case = open(Kind::Case, Source::Image);
        assert_eq!(case.record.at, first);
        case.relocate();
        assert_eq!(case.record.at, first);
        build("build --release");
        case.relocate();
        assert!(case.record.at.reason().unwrap().contains("built again"));
        // A tree edited meanwhile matters to what compiles from it alone.
        let mut case = open(Kind::Case, Source::Image);
        let mut compiled = open(Kind::Case, Source::Image);
        compiled.compiled = true;
        let mut tree = open(Kind::Fuzz, Source::Tree);
        repo.put("lib.rs", "// edited\n");
        for (opened, counts) in [
            (&mut case, true),
            (&mut compiled, false),
            (&mut tree, false),
        ]
        {
            assert_eq!(opened.record.at, first);
            opened.relocate();
            assert_eq!(opened.record.at == first, counts);
        }
    }

    // Defect caught: a store that grows without bound, or a prune that takes
    // the record of a branch still open.
    #[test]
    fn a_prune_keeps_what_an_unmerged_branch_can_need()
    {
        let repo = Repo::new("prune");
        let merged = repo.git(&["rev-parse", "HEAD"]);
        repo.git(&["update-ref", "refs/remotes/origin/master", "HEAD"]);
        repo.git(&["checkout", "-q", "-b", "gone"]);
        let gone = repo.commit();
        repo.git(&["checkout", "-q", "-b", "open", "master"]);
        repo.put("notes.md", "two\n");
        let held = repo.commit();
        repo.git(&["branch", "-q", "-D", "gone"]);
        let store = store(&repo.0).unwrap();
        let day = 24 * 60 * 60 * 1_000_000_000u64;
        for (at, commit) in [(1, &merged), (2, &gone), (3, &held)]
        {
            write_record(&store, &boot(at, commit)).unwrap();
        }
        let mut nowhere = boot(4, "x");
        nowhere.at = At::Nowhere("edited".to_owned());
        write_record(&store, &nowhere).unwrap();
        write_record(&store, &boot(20 * day, &merged)).unwrap();
        fs::write(store.join("1-7.txt"), "report").unwrap();
        prune(&repo.0, &store, UNIX_EPOCH + Duration::from_nanos(31 * day));
        let kept: Vec<String> = read_all(&store).0.into_iter().map(|r| r.id).collect();
        assert_eq!(kept, ["3-7".to_owned(), format!("{}-7", 20 * day)]);
        assert!(!store.join("1-7.txt").exists());
    }
}
