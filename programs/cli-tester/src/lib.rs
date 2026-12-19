// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/cli-tester/src/lib.rs

//! What the per-program testers of the command-line tools share: a fixture
//! directory of the tester's own under `/scratch`, its job's scratch, which
//! every process of the job shares, a run of the tool under test in it, and the
//! tester's verdict lines (docs/testing.md § Per-program tester protocol).
//!
//! Each run launches `/commands/<tool>` in the tester's job, with
//! `Command::current_dir` naming the fixture directory, so the tool's working
//! directory is one whose path `std::env::current_dir` reports, and relative
//! operands resolve in it.

#![expect(
    clippy::expect_used,
    reason = "a per-program tester's support is test code, where unwrap and expect are permitted \
              (docs/coding-standards.md § Error Handling): a fixture that cannot be made, or a \
              run that cannot be spawned, aborts the tester, and the panic's non-zero exit is \
              its FAIL verdict"
)]

use std::process::Command;

/// The directory under which each tester makes its fixture directory: its
/// job's scratch, which the tool under test's launch view holds too.
const FIXTURE_ROOT: &str = "/scratch";

/// The named capabilities only the hello and log testers' entries ask for,
/// which no tester of a command-line tool receives.
const OTHERS_CAPS: [&str; 3] = ["pwrmgr.deny", "logd.query", "logd.control"];

/// Whether the tester holds the named capability `name`.
#[cfg(target_os = "seraph")]
fn holds(name: &str) -> bool
{
    std::os::seraph::bootstrap_cap(name).is_some()
}

/// The host, which only compiles the support (its workspace's host check),
/// holds no named capability.
#[cfg(not(target_os = "seraph"))]
fn holds(_: &str) -> bool
{
    false
}

/// One tool's tester: the tool's name and its fixture directory.
pub struct Tester
{
    tool: &'static str,
    dir: String,
}

/// What one run of the tool gave: its exit code and its two streams.
pub struct Run
{
    /// The exit code, None when the tool did not exit (it was killed).
    pub code: Option<i32>,
    /// What the tool wrote to stdout.
    pub out: String,
    /// What the tool wrote to stderr.
    pub err: String,
}

impl Run
{
    /// Whether stdout's lines are exactly `lines`.
    #[must_use]
    pub fn out_is(&self, lines: &[&str]) -> bool
    {
        self.out.lines().eq(lines.iter().copied())
    }
}

impl Tester
{
    /// The tester of `/commands/<tool>`, with an empty fixture directory
    /// `/scratch/<tool>-t`; one a failed earlier run left is removed first.
    /// A tester that holds a named capability of another tester's entry
    /// fails: its grant gives it more than its entry asks.
    ///
    /// # Panics
    ///
    /// When the directory cannot be removed or made: the tester's FAIL.
    #[must_use]
    pub fn new(tool: &'static str) -> Self
    {
        let dir = format!("{FIXTURE_ROOT}/{tool}-t");
        let tester = Self { tool, dir };
        for name in OTHERS_CAPS
        {
            tester.check_state(
                !holds(name),
                &format!("the tester holds {name}, which its entry does not ask"),
            );
        }
        if std::fs::metadata(&tester.dir).is_ok()
        {
            std::fs::remove_dir_all(&tester.dir).expect("remove the fixture directory a run left");
        }
        std::fs::create_dir(&tester.dir).expect("create the fixture directory");
        tester
    }

    /// The fixture directory's absolute path.
    #[must_use]
    pub fn dir(&self) -> &str
    {
        &self.dir
    }

    /// The absolute path of `name` in the fixture directory.
    #[must_use]
    pub fn path(&self, name: &str) -> String
    {
        format!("{}/{name}", self.dir)
    }

    /// Write `bytes` to `name` in the fixture directory.
    ///
    /// # Panics
    ///
    /// When the file cannot be written: the tester's FAIL.
    pub fn write(&self, name: &str, bytes: &[u8])
    {
        std::fs::write(self.path(name), bytes).expect("write a fixture file");
    }

    /// Run the tool with `args` in the fixture directory.
    #[must_use]
    pub fn run(&self, args: &[&str]) -> Run
    {
        self.run_in(&self.dir, args)
    }

    /// Run the tool with `args` in the directory `dir`.
    ///
    /// # Panics
    ///
    /// When the tool cannot be spawned or waited for: the tester's FAIL.
    #[must_use]
    pub fn run_in(&self, dir: &str, args: &[&str]) -> Run
    {
        let output = Command::new(format!("/commands/{}", self.tool))
            .args(args)
            .current_dir(dir)
            .output()
            .expect("run the tool under test");
        Run {
            code: output.status.code(),
            out: String::from_utf8_lossy(&output.stdout).into_owned(),
            err: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    /// Fail the tester with `what` and the run's streams unless `holds`.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "`holds` is the outcome of the check, which the tester reports"
    )]
    pub fn check(&self, holds: bool, what: &str, run: &Run)
    {
        if !holds
        {
            println!("[{}-tester] FAIL {what}", self.tool);
            println!(
                "[{}-tester] exit {:?} stdout {:?} stderr {:?}",
                self.tool, run.code, run.out, run.err
            );
            std::process::exit(1);
        }
    }

    /// Fail the tester with `what` unless `holds`, for a check of no run.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "`holds` is the outcome of the check, which the tester reports"
    )]
    pub fn check_state(&self, holds: bool, what: &str)
    {
        if !holds
        {
            println!("[{}-tester] FAIL {what}", self.tool);
            std::process::exit(1);
        }
    }

    /// Remove the fixture directory and report the pass.
    ///
    /// # Panics
    ///
    /// When the directory cannot be removed: the tester's FAIL.
    pub fn pass(self)
    {
        std::fs::remove_dir_all(&self.dir).expect("remove the fixture directory");
        println!("[{}-tester] PASS", self.tool);
    }
}
