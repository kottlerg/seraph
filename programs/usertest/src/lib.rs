// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/usertest/src/lib.rs

//! Host-testable part of the programs-surface test orchestrator: the
//! declarations of its plan file and the supervision of one tester's run
//! (docs/testing.md § Per-program tester protocol).
//!
//! The plan file [`PLAN_PATH`] holds one `KEY = value` per line ([`Plan`]). It
//! names the testers the image holds under `TESTERS` ([`TesterList`]), bounds
//! each tester's run in `TESTER_BOUND_MS` ([`parse_bound`], [`supervise`]), and
//! the whole run of the testers in `TESTER_RUN_BOUND_MS` ([`tester_bound`]).
//!
//! usertest is the leader of a session whose creator serves the authorities its
//! testers need as named capabilities. The plan file declares, under
//! `TESTER_SEEDS`, which tester takes which:
//! `<tester>:<name>[,<name>...]`, one entry per tester, entries joined by `;`.
//! A name is a capability usertest finds by name at bootstrap; the tester's
//! bootstrap slot `k` is the `k`-th name its entry names.

use std::time::Duration;

/// The plan file usertest reads its declarations from.
pub const PLAN_PATH: &str = "/system/tests/usertest.conf";

/// The plan key that carries the seed declaration.
pub const TESTER_SEEDS: &str = "TESTER_SEEDS";

/// The plan key that names the apps of the test profile's sets, each by its
/// identifier, joined by `;`: those `/apps` lists, and `/settings` beside
/// `common` ([`view_listing`]).
pub const APPS: &str = "APPS";

/// The plan key that names the files usertest reads under `/apps`, each as
/// `<identifier>/<path>:<outcome>`, joined by `;` ([`app_files`]).
pub const APP_FILES: &str = "APP_FILES";

/// The keys a plan file may set.
const PLAN_KEYS: [&str; 6] = [
    TESTERS,
    TESTER_BOUND_MS,
    TESTER_RUN_BOUND_MS,
    TESTER_SEEDS,
    APPS,
    APP_FILES,
];

/// What a read of a file under `/apps` must find.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppFile
{
    /// The file reads whole, `len` bytes of the pattern of `seed`
    /// ([`pattern_byte`]), and refuses every change.
    Reads
    {
        len: usize, seed: u8
    },
    /// The file reads whole once, `len` bytes of the pattern of `seed`,
    /// its open and its read timed: the cost of an open and of a
    /// block-checked read (docs/limits.md, the view service's `OPENS_MAX`).
    Timed
    {
        len: usize, seed: u8
    },
    /// Its open is refused: its bytes, or its tree file, do not check
    /// against its seal.
    Refused,
    /// It opens and its block 0 reads, and the read of its block `block` is
    /// refused: that block alone does not check against its seal.
    BlockRefused
    {
        block: u64
    },
    /// No such file: the seal does not name it.
    Absent,
}

/// The files `value`, the value of [`APP_FILES`], names: each entry's path
/// under `/apps` and what its read must find. Empty entries are skipped.
///
/// # Errors
///
/// The first entry with no outcome, or an outcome that is neither
/// `refused`, `absent`, `block-refused:<block>` nor `<length>:<seed>`.
pub fn app_files(value: &str) -> Result<Vec<(String, AppFile)>, String>
{
    value
        .split(';')
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            let (path, outcome) = entry
                .split_once(':')
                .filter(|(path, _)| !path.is_empty())
                .ok_or_else(|| entry.to_string())?;
            let file = match outcome
            {
                "refused" => AppFile::Refused,
                "absent" => AppFile::Absent,
                reads if reads.starts_with("block-refused:") =>
                {
                    let block = reads.trim_start_matches("block-refused:");
                    AppFile::BlockRefused {
                        block: block.parse().map_err(|_| entry.to_string())?,
                    }
                }
                reads =>
                {
                    let (timed, reads) = reads
                        .strip_prefix("timed:")
                        .map_or((false, reads), |rest| (true, rest));
                    let (len, seed) = reads.split_once(':').ok_or_else(|| entry.to_string())?;
                    let len = len.parse().map_err(|_| entry.to_string())?;
                    let seed = seed.parse().map_err(|_| entry.to_string())?;
                    if timed
                    {
                        AppFile::Timed { len, seed }
                    }
                    else
                    {
                        AppFile::Reads { len, seed }
                    }
                }
            };
            Ok((path.to_string(), file))
        })
        .collect()
}

/// Byte `index` of the pattern of `seed` the pack writes the library app's
/// files with (`xtask/src/apps/test_sets.rs`, `pattern`): `index` mod 251,
/// times 7, plus `seed`, mod 256, so every block of a file differs.
#[must_use]
pub fn pattern_byte(index: usize, seed: u8) -> u8
{
    let byte = u8::try_from(index.checked_rem(251).unwrap_or(0)).unwrap_or(0);
    byte.wrapping_mul(7).wrapping_add(seed)
}

/// The entry `/settings` holds beside one per app: the ported tools'
/// dotfiles and XDG configuration, never an identifier.
pub const SETTINGS_COMMON: &str = "common";

/// The names a directory of the session view must list, `expected`, against
/// those it lists, `found`: each expected one absent is
/// [`Mismatch::Missing`], then each listed one not expected
/// [`Mismatch::Unnamed`]. Empty when the listing is exactly the expected
/// names, in any order.
#[must_use]
pub fn view_listing(expected: &[String], found: &[String]) -> Vec<Mismatch>
{
    expected
        .iter()
        .filter(|name| !found.contains(name))
        .map(|name| Mismatch::Missing(name.clone()))
        .chain(
            found
                .iter()
                .filter(|name| !expected.contains(name))
                .map(|name| Mismatch::Unnamed(name.clone())),
        )
        .collect()
}

/// The identifiers `value`, the value of [`APPS`], names; empty entries are
/// skipped.
#[must_use]
pub fn apps(value: &str) -> Vec<String>
{
    value
        .split(';')
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect()
}

/// Why a plan file was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanError
{
    /// The 1-based line has no `=`.
    NoSeparator(usize),
    /// The 1-based line sets a key the plan does not define.
    UnknownKey(usize, String),
    /// The 1-based line sets a key an earlier line set.
    Repeated(usize, String),
}

/// The parsed plan file: the value each key it sets carries.
#[derive(Debug, Default)]
pub struct Plan
{
    values: Vec<(String, String)>,
}

impl Plan
{
    /// Parse `text`, the plan file: one `KEY = value` per line, whitespace around the `=`
    /// and at the line's ends trimmed, blank lines and lines starting with `#` skipped.
    ///
    /// # Errors
    /// The first line that does not hold, as [`PlanError`] says.
    pub fn parse(text: &str) -> Result<Plan, PlanError>
    {
        let mut plan = Plan::default();
        for (index, raw) in text.lines().enumerate()
        {
            let line_no = index.saturating_add(1);
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#')
            {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or(PlanError::NoSeparator(line_no))?;
            let key = key.trim();
            if !PLAN_KEYS.contains(&key)
            {
                return Err(PlanError::UnknownKey(line_no, key.to_string()));
            }
            if plan.values.iter().any(|(k, _)| k == key)
            {
                return Err(PlanError::Repeated(line_no, key.to_string()));
            }
            plan.values
                .push((key.to_string(), value.trim().to_string()));
        }
        Ok(plan)
    }

    /// The value the file sets for `key`, empty when it does not set it.
    #[must_use]
    pub fn get(&self, key: &str) -> &str
    {
        self.values
            .iter()
            .find(|(k, _)| k == key)
            .map_or("", |(_, v)| v.as_str())
    }
}

/// Why a declaration was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedsError
{
    /// An entry without the `:` between the tester and its names, or with
    /// an empty tester name.
    Entry(String),
    /// An empty capability name, which no capability has.
    Name(String),
    /// A tester named by two entries.
    Repeated(String),
}

/// The parsed declaration: each tester's capability names, in the order its
/// bootstrap slots take them.
#[derive(Debug, Default)]
pub struct SeedPlan
{
    entries: Vec<(String, Vec<String>)>,
}

impl SeedPlan
{
    /// Parse `decl`, the value of [`TESTER_SEEDS`]. An empty value declares
    /// nothing.
    ///
    /// # Errors
    /// The first entry or name that does not hold, as [`SeedsError`] says.
    pub fn parse(decl: &str) -> Result<SeedPlan, SeedsError>
    {
        let mut plan = SeedPlan::default();
        for entry in decl.split(';').filter(|e| !e.is_empty())
        {
            let (tester, names) = entry
                .split_once(':')
                .filter(|(tester, _)| !tester.is_empty())
                .ok_or_else(|| SeedsError::Entry(entry.to_string()))?;
            if plan.entries.iter().any(|(t, _)| t == tester)
            {
                return Err(SeedsError::Repeated(tester.to_string()));
            }
            let names = names
                .split(',')
                .map(|n| {
                    if n.is_empty()
                    {
                        Err(SeedsError::Name(n.to_string()))
                    }
                    else
                    {
                        Ok(n.to_string())
                    }
                })
                .collect::<Result<Vec<_>, _>>()?;
            plan.entries.push((tester.to_string(), names));
        }
        Ok(plan)
    }

    /// The capability names declared for `tester`, empty when it has no entry.
    #[must_use]
    pub fn names_for(&self, tester: &str) -> &[String]
    {
        self.entries
            .iter()
            .find(|(t, _)| t == tester)
            .map_or(&[], |(_, names)| names.as_slice())
    }

    /// The testers the declaration has an entry for.
    pub fn testers(&self) -> impl Iterator<Item = &str>
    {
        self.entries.iter().map(|(t, _)| t.as_str())
    }

    /// The first declared name, with its tester, for which `held` is false:
    /// a capability usertest did not receive, which fails the run before any
    /// tester starts. `None` when `held` holds for every name.
    pub fn first_unheld(&self, held: impl Fn(&str) -> bool) -> Option<(&str, &str)>
    {
        self.entries.iter().find_map(|(tester, names)| {
            names
                .iter()
                .find(|name| !held(name))
                .map(|name| (tester.as_str(), name.as_str()))
        })
    }
}

/// The plan key that names the testers the image holds.
pub const TESTERS: &str = "TESTERS";

/// The plan key that bounds each tester's run, in milliseconds.
pub const TESTER_BOUND_MS: &str = "TESTER_BOUND_MS";

/// The plan key that bounds the whole run of the testers, in milliseconds.
pub const TESTER_RUN_BOUND_MS: &str = "TESTER_RUN_BOUND_MS";

/// The bound of the next tester's run, started `elapsed` into the whole run:
/// its own bound `per_tester`, or the time left of the whole run's bound
/// `run_bound` when that is less. `None` once the whole run's bound has
/// passed: the tester is not started, and fails.
///
/// So the testers hold a boot at most `run_bound` and one kill's drain,
/// however many the image holds and however many hang.
#[must_use]
pub fn tester_bound(
    per_tester: Duration,
    run_bound: Duration,
    elapsed: Duration,
) -> Option<Duration>
{
    let left = run_bound
        .checked_sub(elapsed)
        .filter(|left| !left.is_zero())?;
    Some(per_tester.min(left))
}

/// Why a [`TESTERS`] list was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TestersError
{
    /// The list names no tester: a run of none would pass having tested nothing.
    Empty,
    /// A tester named twice.
    Repeated(String),
}

/// The testers usertest's plan file names under [`TESTERS`], `<tester>;<tester>...`: the set the
/// testers directory must hold, no more and no fewer.
#[derive(Debug)]
pub struct TesterList
{
    names: Vec<String>,
}

/// A difference between the named testers and those the testers directory holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mismatch
{
    /// Named in [`TESTERS`], absent from the directory.
    Missing(String),
    /// In the directory, not named in [`TESTERS`].
    Unnamed(String),
}

/// The testers to run, in the order the directory gave them, and every [`Mismatch`].
#[derive(Debug, PartialEq, Eq)]
pub struct Reconciled
{
    /// The named testers the directory holds.
    pub run: Vec<String>,
    /// The named testers it lacks, then the testers it holds unnamed.
    pub mismatches: Vec<Mismatch>,
}

impl TesterList
{
    /// Parse `decl`, the value of [`TESTERS`]. Empty entries are skipped.
    ///
    /// # Errors
    /// [`TestersError::Empty`] for a list of no tester, [`TestersError::Repeated`] for a tester
    /// named twice.
    pub fn parse(decl: &str) -> Result<TesterList, TestersError>
    {
        let mut names: Vec<String> = Vec::new();
        for name in decl.split(';').filter(|n| !n.is_empty())
        {
            if names.iter().any(|n| n == name)
            {
                return Err(TestersError::Repeated(name.to_string()));
            }
            names.push(name.to_string());
        }
        if names.is_empty()
        {
            return Err(TestersError::Empty);
        }
        Ok(TesterList { names })
    }

    /// The first tester `plan` declares seeds for that this list does not name: a declaration
    /// for a tester that never runs.
    #[must_use]
    pub fn unlisted_seed_entry<'a>(&self, plan: &'a SeedPlan) -> Option<&'a str>
    {
        plan.testers().find(|t| !self.names.iter().any(|n| n == t))
    }

    /// Compare the list with `found`, the testers the directory holds: the named ones present
    /// run, in `found`'s order, and each named one absent and each present one unnamed is a
    /// [`Mismatch`].
    #[must_use]
    pub fn reconcile(&self, found: &[String]) -> Reconciled
    {
        let named = |f: &String| self.names.contains(f);
        let run = found.iter().filter(|f| named(f)).cloned().collect();
        let mismatches = self
            .names
            .iter()
            .filter(|n| !found.contains(n))
            .map(|n| Mismatch::Missing(n.clone()))
            .chain(
                found
                    .iter()
                    .filter(|f| !named(f))
                    .map(|f| Mismatch::Unnamed(f.clone())),
            )
            .collect();
        Reconciled { run, mismatches }
    }
}

/// Parse `value`, the value of [`TESTER_BOUND_MS`]: a decimal count of milliseconds above zero.
/// `None` for any other value, which bounds no run.
#[must_use]
pub fn parse_bound(value: &str) -> Option<Duration>
{
    match value.parse::<u64>()
    {
        Ok(ms) if ms > 0 => Some(Duration::from_millis(ms)),
        _ => None,
    }
}

/// One tester's run as [`supervise`] drives it: the process, the readers of its two output
/// streams, and the clock.
pub trait Supervised
{
    /// The tester's exit status.
    type Status: Copy;

    /// The exit status once the tester has ended, `None` while it runs.
    ///
    /// # Errors
    /// The wait failed; the tester's state is unknown.
    fn try_wait(&mut self) -> Result<Option<Self::Status>, String>;

    /// Whether both output streams have reached their end and their readers are done.
    fn streams_closed(&self) -> bool;

    /// Stop the tester.
    ///
    /// # Errors
    /// The stop failed, and the tester may still run.
    fn kill(&mut self) -> Result<(), String>;

    /// The time since the tester started.
    fn elapsed(&self) -> Duration;

    /// Wait one poll interval.
    fn pause(&mut self);
}

/// How a supervised run ended.
#[derive(Debug, PartialEq, Eq)]
pub enum RunEnd<S>
{
    /// The tester exited with this status, and its streams closed, within the bound.
    Finished(S),
    /// The bound passed first.
    Overran(Overrun),
}

/// What [`supervise`] saw of a run the bound cut short.
#[derive(Debug, PartialEq, Eq)]
pub struct Overrun
{
    /// The tester had exited within the bound and only its output was still open, so nothing
    /// was killed.
    pub exited_in_bound: bool,
    /// The error of a kill that failed.
    pub kill_error: Option<String>,
    /// The tester's exit was seen by the end of the drain.
    pub reaped: bool,
    /// Both streams were closed by the end of the drain.
    pub streams_closed: bool,
}

impl Overrun
{
    /// The reason of the tester's FAIL line, for a run bounded by `bound`.
    #[must_use]
    pub fn reason(&self, bound: Duration) -> String
    {
        let ms = bound.as_millis();
        let mut reason = if self.exited_in_bound
        {
            format!("exited, output still open at {ms} ms")
        }
        else
        {
            format!("no exit within {ms} ms")
        };
        if let Some(e) = &self.kill_error
        {
            reason.push_str("; kill: ");
            reason.push_str(e);
        }
        else if !self.reaped
        {
            reason.push_str("; no exit after the kill");
        }
        if !self.streams_closed
        {
            reason.push_str("; output still open after the drain");
        }
        reason
    }
}

/// Run `run` to its end or to `bound`, whichever is first. A tester still running at the bound
/// is killed; then, for up to `drain` more, its exit and the close of its streams are awaited,
/// so the caller joins the readers when they are done and leaves them otherwise.
///
/// # Errors
/// A wait failed before the bound: the tester was killed, and the reason names the wait's error
/// and any kill error.
pub fn supervise<R: Supervised>(
    run: &mut R,
    bound: Duration,
    drain: Duration,
) -> Result<RunEnd<R::Status>, String>
{
    let mut status = None;
    while run.elapsed() < bound
    {
        if status.is_none()
        {
            status = match run.try_wait()
            {
                Ok(s) => s,
                Err(e) => return Err(kill_after_failed_wait(run, &e)),
            };
        }
        if let Some(s) = status
            && run.streams_closed()
        {
            return Ok(RunEnd::Finished(s));
        }
        run.pause();
    }
    let exited_in_bound = status.is_some();
    let kill_error = if exited_in_bound
    {
        None
    }
    else
    {
        run.kill().err()
    };
    let end = run.elapsed().saturating_add(drain);
    loop
    {
        if status.is_none()
        {
            status = run.try_wait().ok().flatten();
        }
        let streams_closed = run.streams_closed();
        if (status.is_some() && streams_closed) || run.elapsed() >= end
        {
            return Ok(RunEnd::Overran(Overrun {
                exited_in_bound,
                kill_error,
                reaped: status.is_some(),
                streams_closed,
            }));
        }
        run.pause();
    }
}

/// Kill `run` after its wait failed with `error`, so no tester outlives its verdict, and give
/// the reason of its FAIL line.
fn kill_after_failed_wait<R: Supervised>(run: &mut R, error: &str) -> String
{
    match run.kill()
    {
        Ok(()) => format!("wait: {error}"),
        Err(k) => format!("wait: {error}; kill: {k}"),
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn names(list: &[&str]) -> Vec<String>
    {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    // The defect caught: a tester whose bound runs past the whole run's, so
    // hung testers hold a boot longer than the run's bound and its drain.
    #[test]
    fn a_tester_bound_is_cut_to_the_run_left()
    {
        let s = Duration::from_secs;
        assert_eq!(tester_bound(s(20), s(60), s(0)), Some(s(20)));
        assert_eq!(tester_bound(s(20), s(60), s(50)), Some(s(10)));
        assert_eq!(tester_bound(s(20), s(60), s(40)), Some(s(20)));
    }

    // The defect caught: a tester started once the whole run's bound has
    // passed, which would get a bound of zero or one past the run's.
    #[test]
    fn no_tester_starts_past_the_run_bound()
    {
        let s = Duration::from_secs;
        assert_eq!(tester_bound(s(20), s(60), s(60)), None);
        assert_eq!(tester_bound(s(20), s(60), s(61)), None);
    }

    // The defect caught: an empty list, which would let a run of no tester pass, or a tester
    // named twice, which the run would count once.
    #[test]
    fn an_empty_list_and_a_repeated_tester_are_refused()
    {
        assert_eq!(TesterList::parse("").unwrap_err(), TestersError::Empty);
        assert_eq!(TesterList::parse(";;").unwrap_err(), TestersError::Empty);
        assert_eq!(
            TesterList::parse("hello;shell;hello").unwrap_err(),
            TestersError::Repeated("hello".to_string())
        );
    }

    #[test]
    fn the_named_testers_present_run_in_the_directory_order()
    {
        let list = TesterList::parse("shell;hello").unwrap();
        assert_eq!(
            list.reconcile(&names(&["hello", "shell"])),
            Reconciled {
                run: names(&["hello", "shell"]),
                mismatches: Vec::new(),
            }
        );
    }

    // The defect caught: a tester the image lost, or one it holds that nothing names, passing
    // unnoticed; an empty directory among them.
    #[test]
    fn a_missing_named_tester_and_an_unnamed_present_one_are_each_a_mismatch()
    {
        let list = TesterList::parse("hello;shell;stdiotest").unwrap();
        assert_eq!(
            list.reconcile(&names(&["extra", "hello", "stdiotest"])),
            Reconciled {
                run: names(&["hello", "stdiotest"]),
                mismatches: vec![
                    Mismatch::Missing("shell".to_string()),
                    Mismatch::Unnamed("extra".to_string()),
                ],
            }
        );
        assert_eq!(
            list.reconcile(&[]).mismatches,
            vec![
                Mismatch::Missing("hello".to_string()),
                Mismatch::Missing("shell".to_string()),
                Mismatch::Missing("stdiotest".to_string()),
            ]
        );
    }

    #[test]
    fn a_declared_name_usertest_did_not_receive_is_found()
    {
        // Defect caught: a name usertest did not receive found only when its
        // tester is spawned, after the testers before it ran, rather than
        // before any tester starts.
        let plan = SeedPlan::parse("hello:pwrmgr.deny;log:logd.query,logd.control").unwrap();
        let held = |received: &'static [&'static str]| move |name: &str| received.contains(&name);
        assert_eq!(
            plan.first_unheld(held(&["pwrmgr.deny", "logd.query", "logd.control"])),
            None
        );
        assert_eq!(
            plan.first_unheld(held(&["pwrmgr.deny", "logd.query"])),
            Some(("log", "logd.control"))
        );
        assert_eq!(plan.first_unheld(held(&[])), Some(("hello", "pwrmgr.deny")));
        assert_eq!(SeedPlan::parse("").unwrap().first_unheld(held(&[])), None);
    }

    #[test]
    fn a_seed_entry_for_a_tester_the_list_does_not_name_is_found()
    {
        let plan = SeedPlan::parse("hello:a;crashme:b").unwrap();
        assert_eq!(
            TesterList::parse("hello")
                .unwrap()
                .unlisted_seed_entry(&plan),
            Some("crashme")
        );
        assert_eq!(
            TesterList::parse("crashme;hello")
                .unwrap()
                .unlisted_seed_entry(&plan),
            None
        );
    }

    #[test]
    fn the_bound_is_a_positive_count_of_milliseconds()
    {
        assert_eq!(parse_bound("120000"), Some(Duration::from_secs(120)));
        for refused in ["", "0", "-5", "2s", "1.5"]
        {
            assert_eq!(parse_bound(refused), None, "{refused:?}");
        }
    }

    /// A tester run on a clock that each pause advances by [`Fake::STEP`]: it exits at
    /// `exit_at` (never when `None`), or at a kill when `dies_on_kill`; its streams close at
    /// `close_at`, or at its death by a kill when `closes_on_kill`.
    struct Fake
    {
        now: Duration,
        exit_at: Option<Duration>,
        close_at: Option<Duration>,
        dies_on_kill: bool,
        closes_on_kill: bool,
        wait_fails: bool,
        killed_at: Option<Duration>,
    }

    impl Fake
    {
        const STEP: Duration = Duration::from_millis(20);

        fn new(exit_at: Option<u64>, close_at: Option<u64>) -> Fake
        {
            Fake {
                now: Duration::ZERO,
                exit_at: exit_at.map(Duration::from_millis),
                close_at: close_at.map(Duration::from_millis),
                dies_on_kill: true,
                closes_on_kill: true,
                wait_fails: false,
                killed_at: None,
            }
        }
    }

    impl Supervised for Fake
    {
        type Status = i32;

        fn try_wait(&mut self) -> Result<Option<i32>, String>
        {
            if self.wait_fails
            {
                return Err("refused".to_string());
            }
            Ok(self.exit_at.filter(|&t| t <= self.now).map(|_| 0))
        }

        fn streams_closed(&self) -> bool
        {
            self.close_at.is_some_and(|t| t <= self.now)
        }

        fn kill(&mut self) -> Result<(), String>
        {
            self.killed_at = Some(self.now);
            if !self.dies_on_kill
            {
                return Err("denied".to_string());
            }
            self.exit_at = Some(self.now);
            if self.closes_on_kill
            {
                self.close_at = Some(self.now);
            }
            Ok(())
        }

        fn elapsed(&self) -> Duration
        {
            self.now
        }

        fn pause(&mut self)
        {
            self.now += Fake::STEP;
        }
    }

    const BOUND: Duration = Duration::from_millis(1000);
    const DRAIN: Duration = Duration::from_millis(200);

    #[test]
    fn a_tester_that_exits_within_the_bound_finishes_with_its_status_unkilled()
    {
        let mut run = Fake::new(Some(400), Some(420));
        assert_eq!(supervise(&mut run, BOUND, DRAIN), Ok(RunEnd::Finished(0)));
        assert_eq!(run.killed_at, None);
    }

    // The defect caught: a hung tester holding the run, or one killed before its bound.
    #[test]
    fn a_tester_still_running_at_the_bound_is_killed_there_and_reported()
    {
        let mut run = Fake::new(None, None);
        let end = supervise(&mut run, BOUND, DRAIN).unwrap();
        assert_eq!(run.killed_at, Some(BOUND));
        let RunEnd::Overran(overrun) = end
        else
        {
            panic!("finished: {end:?}");
        };
        assert_eq!(overrun.reason(BOUND), "no exit within 1000 ms");
    }

    // The defect caught: a tester whose output a process it started holds open, after its own
    // exit, holding the run; nothing is left to kill.
    #[test]
    fn output_open_past_the_bound_after_an_exit_ends_the_run_without_a_kill()
    {
        let mut run = Fake::new(Some(400), None);
        let RunEnd::Overran(overrun) = supervise(&mut run, BOUND, DRAIN).unwrap()
        else
        {
            panic!("finished");
        };
        assert_eq!(run.killed_at, None);
        assert_eq!(run.now, BOUND + DRAIN);
        assert_eq!(
            overrun.reason(BOUND),
            "exited, output still open at 1000 ms; output still open after the drain"
        );
    }

    // The defect caught: a killed tester whose output stays open holding the run past the
    // drain.
    #[test]
    fn a_killed_tester_whose_output_stays_open_ends_the_run_at_the_drain()
    {
        let mut run = Fake::new(None, None);
        run.closes_on_kill = false;
        let RunEnd::Overran(overrun) = supervise(&mut run, BOUND, DRAIN).unwrap()
        else
        {
            panic!("finished");
        };
        assert_eq!(run.now, BOUND + DRAIN);
        assert_eq!(
            overrun.reason(BOUND),
            "no exit within 1000 ms; output still open after the drain"
        );
    }

    #[test]
    fn a_kill_that_fails_is_reported()
    {
        let mut run = Fake::new(None, None);
        run.dies_on_kill = false;
        let RunEnd::Overran(overrun) = supervise(&mut run, BOUND, DRAIN).unwrap()
        else
        {
            panic!("finished");
        };
        assert_eq!(
            overrun.reason(BOUND),
            "no exit within 1000 ms; kill: denied; output still open after the drain"
        );
    }

    // The defect caught: a tester left running after the wait on it failed.
    #[test]
    fn a_failed_wait_kills_the_tester()
    {
        let mut run = Fake::new(None, None);
        run.wait_fails = true;
        assert_eq!(
            supervise(&mut run, BOUND, DRAIN),
            Err("wait: refused".to_string())
        );
        assert_eq!(run.killed_at, Some(Duration::ZERO));
    }

    // The defect caught: a tester handed the capabilities of another entry, or in an order other
    // than its entry's, which fixes the bootstrap slot each lands in.
    #[test]
    fn each_tester_takes_the_names_its_entry_lists_in_order()
    {
        let plan = SeedPlan::parse("hello:pwrmgr.deny;log:logd.query,logd.control").unwrap();
        assert_eq!(plan.names_for("hello"), names(&["pwrmgr.deny"]));
        assert_eq!(
            plan.names_for("log"),
            names(&["logd.query", "logd.control"])
        );
    }

    // The defect caught: a tester without an entry handed a capability it never declared.
    #[test]
    fn a_tester_without_an_entry_and_an_empty_declaration_take_nothing()
    {
        let plan = SeedPlan::parse("hello:pwrmgr.deny").unwrap();
        assert_eq!(plan.names_for("deadline"), &[] as &[String]);
        assert_eq!(
            SeedPlan::parse("").unwrap().names_for("hello"),
            &[] as &[String]
        );
    }

    // The defect caught: a tester declared an empty name, which no capability
    // has, taken instead of failing the run.
    #[test]
    fn an_empty_name_is_refused()
    {
        assert_eq!(
            SeedPlan::parse("hello:").unwrap_err(),
            SeedsError::Name(String::new())
        );
        assert_eq!(
            SeedPlan::parse("hello:a,,b").unwrap_err(),
            SeedsError::Name(String::new())
        );
    }

    // The defect caught: an entry with no tester or no separator, or a tester named twice,
    // accepted and its names given to the wrong tester.
    #[test]
    fn malformed_entries_and_repeated_testers_are_refused()
    {
        assert_eq!(
            SeedPlan::parse("hello").unwrap_err(),
            SeedsError::Entry("hello".to_string())
        );
        assert_eq!(
            SeedPlan::parse(":a").unwrap_err(),
            SeedsError::Entry(":a".to_string())
        );
        assert_eq!(
            SeedPlan::parse("hello:a;hello:b").unwrap_err(),
            SeedsError::Repeated("hello".to_string())
        );
    }

    // The defect caught: a plan file read with its comments, blank lines or padding taken as
    // part of a value.
    #[test]
    fn a_plan_file_with_its_four_keys_comments_and_blank_lines_is_read()
    {
        let plan = Plan::parse(
            "# the testers\n\n  TESTERS = hello;shell  \nTESTER_BOUND_MS=2000\n\
             TESTER_RUN_BOUND_MS\t=\t60000\n  # note\nTESTER_SEEDS = hello:pwrmgr.deny\n",
        )
        .unwrap();
        assert_eq!(plan.get(TESTERS), "hello;shell");
        assert_eq!(plan.get(TESTER_BOUND_MS), "2000");
        assert_eq!(plan.get(TESTER_RUN_BOUND_MS), "60000");
        assert_eq!(plan.get(TESTER_SEEDS), "hello:pwrmgr.deny");
    }

    // The defect caught: a key the file does not set reading as something other than empty,
    // which the declarations then take for a value.
    #[test]
    fn a_key_the_file_lacks_reads_empty()
    {
        let plan = Plan::parse("TESTERS = hello\n").unwrap();
        assert_eq!(plan.get(TESTER_SEEDS), "");
        assert_eq!(Plan::parse("").unwrap().get(TESTERS), "");
    }

    // The defect caught: a line without `=` skipped, so a mistyped plan runs with a value
    // missing.
    #[test]
    fn a_line_without_a_separator_is_refused_at_its_line()
    {
        assert_eq!(
            Plan::parse("TESTERS = hello\n\nTESTER_BOUND_MS 2000\n").unwrap_err(),
            PlanError::NoSeparator(3)
        );
    }

    // The defect caught: a misspelt key ignored, or a key set twice with one value silently
    // winning.
    #[test]
    fn an_unknown_key_and_a_repeated_key_are_refused_at_their_line()
    {
        assert_eq!(
            Plan::parse("TESTERS = hello\nTESTER_BOUND = 5\n").unwrap_err(),
            PlanError::UnknownKey(2, "TESTER_BOUND".to_string())
        );
        assert_eq!(
            Plan::parse("TESTERS = hello\n# c\nTESTERS = shell\n").unwrap_err(),
            PlanError::Repeated(3, "TESTERS".to_string())
        );
    }

    // The defect caught: a session view's directory that leaves out an app
    // of the profile's sets, or lists one no set names, taken as a pass.
    #[test]
    fn a_view_listing_must_be_exactly_the_expected_names()
    {
        let expected = apps("a.b;c.d;");
        assert_eq!(expected, names(&["a.b", "c.d"]));
        assert_eq!(view_listing(&expected, &names(&["c.d", "a.b"])), Vec::new());
        assert_eq!(
            view_listing(&expected, &names(&["c.d", "e.f"])),
            vec![
                Mismatch::Missing("a.b".to_string()),
                Mismatch::Unnamed("e.f".to_string())
            ]
        );
        assert_eq!(view_listing(&[], &[]), Vec::new());
    }

    // The defect caught: a read of a file under /apps whose outcome is
    // misread, so a refused file is read as one to read, or an entry with no
    // outcome is skipped and the file it names goes unchecked.
    #[test]
    fn an_app_file_entry_reads_as_its_outcome()
    {
        assert_eq!(
            app_files("a/s:100:1;b/l:refused;;c/u:absent;d/t:timed:4096:3;e/b:block-refused:2")
                .unwrap(),
            vec![
                ("a/s".to_string(), AppFile::Reads { len: 100, seed: 1 }),
                ("b/l".to_string(), AppFile::Refused),
                ("c/u".to_string(), AppFile::Absent),
                ("d/t".to_string(), AppFile::Timed { len: 4096, seed: 3 }),
                ("e/b".to_string(), AppFile::BlockRefused { block: 2 }),
            ]
        );
        assert_eq!(
            app_files("e/b:block-refused:x").unwrap_err(),
            "e/b:block-refused:x"
        );
        assert_eq!(app_files("a/s").unwrap_err(), "a/s");
        assert_eq!(app_files("a/s:timed:100").unwrap_err(), "a/s:timed:100");
        assert_eq!(app_files(":absent").unwrap_err(), ":absent");
        assert_eq!(app_files("a/s:100").unwrap_err(), "a/s:100");
        assert_eq!(app_files("a/s:100:256").unwrap_err(), "a/s:100:256");
        assert_eq!(app_files("").unwrap(), Vec::new());
    }

    // The defect caught: a pattern other than the pack's, so every read of
    // the library app's files fails, or a pattern whose blocks repeat, so a
    // read of the wrong block passes.
    #[test]
    fn the_pattern_is_the_packs()
    {
        assert_eq!(pattern_byte(0, 2), 2);
        assert_eq!(pattern_byte(1, 2), 9);
        assert_eq!(pattern_byte(250, 0), 250u8.wrapping_mul(7));
        assert_eq!(pattern_byte(251, 5), 5);
        assert_ne!(pattern_byte(4096, 2), pattern_byte(0, 2));
    }
}
