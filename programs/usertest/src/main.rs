// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/usertest/src/main.rs

//! Programs-surface test orchestrator.
//!
//! Compares the testers under `/system/tests/programs/` with those its plan file names,
//! spawns each named one present as a child process under the plan's
//! bounds, and reports a pass/fail verdict from the child's exit status. Each
//! child (per-program tester) drives its target `/programs/<name>` through
//! that program's real I/O surface; see
//! [docs/testing.md](../../../docs/testing.md) for the protocol.

#![expect(
    clippy::expect_used,
    reason = "usertest is a test harness: a broken invariant panics, and the run ends without its \
              pass marker, which fails it as a failed host test does; the build lints the harness \
              without the test configuration's relaxation of this lint, and the rule holds for \
              the whole harness, so the suppression is crate-wide"
)]

use std::io::{Read, Write};
use std::os::seraph::process::CommandExt;
use std::os::seraph::startup_info;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

mod inherit;
mod launch;
mod spawn;
mod tmpfs;

use usertest::{
    APP_FILES, APPS, AppFile, Mismatch, PLAN_PATH, Plan, RunEnd, SETTINGS_COMMON, SeedPlan,
    Supervised, TESTER_BOUND_MS, TESTER_RUN_BOUND_MS, TESTER_SEEDS, TESTERS, TesterList, app_files,
    apps, parse_bound, pattern_byte, supervise, tester_bound, view_listing,
};

const TESTERS_DIR: &str = "/system/tests/programs";

/// How often a running tester's exit and the close of its output are
/// checked.
const POLL: Duration = Duration::from_millis(20);

/// How long, after a tester's bound, its kill is given to end it and close
/// its output before the run goes on without them.
const DRAIN: Duration = Duration::from_secs(5);

/// The plan file's declarations: which capabilities each tester takes, which testers
/// the image holds, the bound of each tester's run and that of the whole run.
struct Declarations
{
    plan: SeedPlan,
    testers: TesterList,
    bound: Duration,
    run_bound: Duration,
    /// The apps of the test profile's sets, by identifier.
    apps: Vec<String>,
    /// The files read under `/apps`, and what each read must find.
    app_files: Vec<(String, AppFile)>,
}

fn main()
{
    std::os::seraph::log::register_name(b"usertest");

    std::os::seraph::log!("starting");

    let decl = match declarations()
    {
        Ok(decl) => decl,
        Err(refusal) =>
        {
            std::os::seraph::log!("{refusal}");
            std::os::seraph::log!("SOME TESTS FAILED");
            return;
        }
    };

    let mut failed = check_view(&decl.apps)
        .saturating_add(check_floor())
        .saturating_add(check_clock())
        .saturating_add(check_app_files(&decl.app_files))
        .saturating_add(launch::check());
    let reconciled = decl.testers.reconcile(&discover_testers());
    for mismatch in &reconciled.mismatches
    {
        match mismatch
        {
            Mismatch::Missing(name) =>
            {
                std::os::seraph::log!("{name}: FAIL, not in {TESTERS_DIR}");
            }
            Mismatch::Unnamed(name) =>
            {
                std::os::seraph::log!("{name}: FAIL, not named in {TESTERS}");
            }
        }
        failed = failed.saturating_add(1);
    }

    let mut passed = 0usize;
    let run_start = Instant::now();
    for name in &reconciled.run
    {
        let Some(bound) = tester_bound(decl.bound, decl.run_bound, run_start.elapsed())
        else
        {
            std::os::seraph::log!(
                "{name}: FAIL, not started: the run's bound of {} ms passed",
                decl.run_bound.as_millis()
            );
            failed = failed.saturating_add(1);
            continue;
        };
        std::os::seraph::log!("running {TESTERS_DIR}/{name}");
        match run_one(name, &decl.plan, bound)
        {
            Ok(()) =>
            {
                std::os::seraph::log!("{name}: PASS");
                passed = passed.saturating_add(1);
            }
            Err(reason) =>
            {
                std::os::seraph::log!("{name}: FAIL, {reason}");
                failed = failed.saturating_add(1);
            }
        }
    }

    std::os::seraph::log!("testers passed={passed} failed={failed}");
    if failed == 0
    {
        std::os::seraph::log!("ALL TESTS PASSED");
    }
    else
    {
        std::os::seraph::log!("SOME TESTS FAILED");
    }
}

/// Read the declarations from the plan file [`PLAN_PATH`]. A refusal, the log
/// line that says why, fails the run before any tester starts.
fn declarations() -> Result<Declarations, String>
{
    let text =
        std::fs::read_to_string(PLAN_PATH).map_err(|e| format!("{PLAN_PATH} not read: {e}"))?;
    let file = Plan::parse(&text).map_err(|e| format!("{PLAN_PATH} refused: {e:?}"))?;
    let plan = SeedPlan::parse(file.get(TESTER_SEEDS))
        .map_err(|e| format!("{TESTER_SEEDS} refused: {e:?}"))?;
    let testers =
        TesterList::parse(file.get(TESTERS)).map_err(|e| format!("{TESTERS} refused: {e:?}"))?;
    if let Some(tester) = testers.unlisted_seed_entry(&plan)
    {
        return Err(format!(
            "{TESTER_SEEDS} refused: {tester} is not named in {TESTERS}"
        ));
    }
    if let Some((tester, name)) =
        plan.first_unheld(|name| std::os::seraph::bootstrap_cap(name).is_some())
    {
        return Err(format!(
            "{TESTER_SEEDS} refused: {tester}'s {name} is no capability usertest received"
        ));
    }
    let bound_ms = file.get(TESTER_BOUND_MS);
    let bound =
        parse_bound(bound_ms).ok_or_else(|| format!("{TESTER_BOUND_MS} refused: {bound_ms:?}"))?;
    let run_bound_ms = file.get(TESTER_RUN_BOUND_MS);
    let run_bound = parse_bound(run_bound_ms)
        .ok_or_else(|| format!("{TESTER_RUN_BOUND_MS} refused: {run_bound_ms:?}"))?;
    let app_files =
        app_files(file.get(APP_FILES)).map_err(|e| format!("{APP_FILES} refused: {e:?}"))?;
    Ok(Declarations {
        plan,
        testers,
        bound,
        run_bound,
        apps: apps(file.get(APPS)),
        app_files,
    })
}

/// The directory under `/files` the storage check makes and removes.
const STORAGE_DIR: &str = "/files/usertest-view";

/// Check the session view usertest leads (docs/filesystem-layout.md § Session
/// view): `/apps` lists exactly `apps`, the apps of the test profile's sets,
/// `/settings` `common` and one entry per app, and a directory under
/// `/files`, which crosses into the owner's storage, takes a create, a rename
/// and a remove; the in-memory trees hold apart and carry their sockets and
/// FIFOs ([`tmpfs::checks`]). Each check logs its verdict; the count of
/// failed checks is returned.
fn check_view(apps: &[String]) -> usize
{
    let mut settings = vec![SETTINGS_COMMON.to_string()];
    settings.extend(apps.iter().cloned());
    let mut failed = 0usize;
    for (dir, expected) in [("/apps", apps.to_vec()), ("/settings", settings)]
    {
        let verdict = list(dir).and_then(|found| {
            let mismatches = view_listing(&expected, &found);
            if mismatches.is_empty()
            {
                Ok(())
            }
            else
            {
                Err(format!("listed {found:?}: {mismatches:?}"))
            }
        });
        failed = failed.saturating_add(report(&format!("view {dir}"), verdict));
    }
    failed = failed.saturating_add(report("view /files", storage_round_trip()));
    for (what, verdict) in tmpfs::checks()
    {
        failed = failed.saturating_add(report(what, verdict));
    }
    failed
}

/// Check the wall clock of a session process (abi/process-abi/README.md
/// § ProcessInfo): usertest, a session's leader, was given `timed` by name in
/// its named rounds (`process_abi::TIMED_NAME`), and
/// `std::time::SystemTime::now`, which looks for it by that name first, reads
/// past the Unix epoch. Logs its verdict and returns 1 when it failed.
fn check_clock() -> usize
{
    let name = process_abi::TIMED_NAME;
    let verdict = std::os::seraph::bootstrap_cap(name)
        .filter(|&cap| cap != 0)
        .ok_or_else(|| format!("no capability named {name}"))
        .and_then(|_| {
            let since = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default();
            if since.is_zero()
            {
                return Err(format!("the wall clock reads the Unix epoch, {name} held"));
            }
            Ok(())
        });
    report("floor clock", verdict)
}

/// Check the memory floor of a session process (abi/process-abi/README.md):
/// memmgr refuses usertest, a session's leader, the full pool status
/// (`QUERY_POOL_STATUS`, `UNAUTHORIZED`), the machine's memory shape, and
/// answers the coarse one (`QUERY_PRESSURE`) with a level and two flags.
/// Logs its verdict and returns 1 when it failed.
fn check_floor() -> usize
{
    use ipc::{IpcMessage, memmgr_errors, memmgr_labels};
    let memmgr = startup_info().memmgr_endpoint;
    let verdict = launch::ipc_call(
        memmgr,
        &IpcMessage::new(memmgr_labels::QUERY_POOL_STATUS),
        "QUERY_POOL_STATUS",
    )
    .and_then(|reply| match reply.label
    {
        memmgr_errors::UNAUTHORIZED => Ok(()),
        label => Err(format!(
            "QUERY_POOL_STATUS replied {label:#x}, not UNAUTHORIZED"
        )),
    })
    .and_then(|()| {
        launch::ipc_call(
            memmgr,
            &IpcMessage::new(memmgr_labels::QUERY_PRESSURE),
            "QUERY_PRESSURE",
        )
    })
    .and_then(|reply| {
        if reply.label != memmgr_errors::SUCCESS
        {
            return Err(format!("QUERY_PRESSURE replied {:#x}", reply.label));
        }
        memmgr_labels::decode_pressure(reply.words())
            .map(|_| ())
            .ok_or_else(|| format!("QUERY_PRESSURE reply {:?} malformed", reply.words()))
    });
    report("floor memmgr", verdict)
}

/// Bytes an inline read takes at a time: fewer than an inline `FS_READ`
/// reply carries (`namespace_protocol::driver::READ_MAX`), and no divisor of
/// a block, so the reads cross the blocks' bounds.
const INLINE_READ: usize = 200;

/// Read each file `files` names under `/apps`, the view's app trees, which
/// the view service serves from the store, each block checked against the
/// app's seal (services/viewd/docs/apps.md): a file to read reads whole as
/// sealed, is listed in its directory, and it and its directory refuse every
/// change; a file whose bytes do not check is named and refused; a file the
/// seal does not name is absent. Each read logs its verdict; the count of
/// failed reads is returned.
fn check_app_files(files: &[(String, AppFile)]) -> usize
{
    files
        .iter()
        .map(|(path, file)| {
            let path = format!("/apps/{path}");
            let verdict = match *file
            {
                AppFile::Reads { len, seed } =>
                {
                    reads_as_sealed(&path, len, seed).and_then(|()| refuses_changes(&path))
                }
                AppFile::Timed { len, seed } => timed_read(&path, len, seed),
                AppFile::Refused => refused(&path),
                AppFile::BlockRefused { block } => block_refused(&path, block),
                AppFile::Absent => absent(&path),
            };
            report(&format!("view {path}"), verdict)
        })
        .fold(0, usize::saturating_add)
}

/// Why `bytes`, read `how`, are not `len` bytes of the pattern of `seed`.
fn as_sealed(bytes: &[u8], len: usize, seed: u8, how: &str) -> Result<(), String>
{
    if bytes.len() != len
    {
        return Err(format!("{how}: {} bytes, not {len}", bytes.len()));
    }
    match bytes
        .iter()
        .enumerate()
        .find(|&(index, &byte)| byte != pattern_byte(index, seed))
    {
        Some((index, byte)) => Err(format!(
            "{how}: byte {index} is {byte:#x}, not {:#x}",
            pattern_byte(index, seed)
        )),
        None => Ok(()),
    }
}

/// Open the file at `path` and read it whole once, in one read, which takes
/// it as pages (`FS_READ_MEMORY`), and log how long each took: the open
/// checks the tree file's top node against the seal's root, and the read
/// checks each block by its path (services/viewd/docs/apps.md § Block
/// checks). docs/limits.md states the cost of a block-checked read from
/// these lines.
fn timed_read(path: &str, len: usize, seed: u8) -> Result<(), String>
{
    let start = Instant::now();
    let mut file = std::fs::File::open(path).map_err(|e| format!("not opened: {e}"))?;
    let opened = start.elapsed();
    let mut whole = Vec::new();
    file.read_to_end(&mut whole)
        .map_err(|e| format!("not read: {e}"))?;
    let read = start.elapsed().saturating_sub(opened);
    as_sealed(&whole, len, seed, "read whole")?;
    std::os::seraph::log!(
        "view {path}: {len} bytes, opened in {} us, read in {} us",
        opened.as_micros(),
        read.as_micros()
    );
    Ok(())
}

/// Find the file at `path` listed in its directory, and read it whole
/// twice: in one read, which takes a file of more than an inline reply's
/// bytes as pages (`FS_READ_MEMORY`), and in reads of [`INLINE_READ`] bytes
/// (`FS_READ`).
fn reads_as_sealed(path: &str, len: usize, seed: u8) -> Result<(), String>
{
    let (dir, name) = path.rsplit_once('/').unwrap_or(("/", path));
    if !list(dir)?.iter().any(|listed| listed == name)
    {
        return Err(format!("not listed in {dir}"));
    }
    let whole = std::fs::read(path).map_err(|e| format!("not read: {e}"))?;
    as_sealed(&whole, len, seed, "read whole")?;
    let mut file = std::fs::File::open(path).map_err(|e| format!("not opened: {e}"))?;
    let mut inline = Vec::new();
    let mut buf = [0u8; INLINE_READ];
    loop
    {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("not read inline: {e}"))?;
        if n == 0
        {
            break;
        }
        inline.extend_from_slice(buf.get(..n).unwrap_or_default());
    }
    as_sealed(&inline, len, seed, "read inline")
}

/// Find that the file at `path` and its directory refuse every change: a
/// write, a create, a mkdir, a rename and a remove.
fn refuses_changes(path: &str) -> Result<(), String>
{
    let dir = path.rsplit_once('/').map_or("/", |(dir, _)| dir);
    let new = format!("{dir}/usertest-new");
    let written = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|mut file| file.write_all(b"x"));
    let changes = [
        ("written", written.is_ok()),
        ("made a file beside", std::fs::write(&new, b"x").is_ok()),
        ("made a directory beside", std::fs::create_dir(&new).is_ok()),
        ("renamed", std::fs::rename(path, &new).is_ok()),
        ("removed", std::fs::remove_file(path).is_ok()),
    ];
    match changes.iter().find(|(_, done)| *done)
    {
        Some((change, _)) => Err(format!("{change}, where the app tree is read-only")),
        None => Ok(()),
    }
}

/// Find the file at `path` named and its read refused, as the view service
/// refuses a file whose bytes do not check against its seal.
fn refused(path: &str) -> Result<(), String>
{
    std::fs::metadata(path).map_err(|e| format!("not found where its seal names it: {e}"))?;
    match std::fs::read(path)
    {
        Ok(bytes) => Err(format!(
            "read {} bytes, where its check refuses it",
            bytes.len()
        )),
        Err(_) => Ok(()),
    }
}

/// Open the file at `path`, read its block 0, and find the read of
/// its block `block` refused: the view service checks each block alone, by
/// its path in the file's tree, when it is read, so a file with one changed
/// block opens and serves its other blocks (services/viewd/docs/apps.md
/// § Block checks).
fn block_refused(path: &str, block: u64) -> Result<(), String>
{
    use std::io::{Seek, SeekFrom};

    let block_len = 4096;
    let mut file = std::fs::File::open(path).map_err(|e| format!("not opened: {e}"))?;
    let mut first = vec![0u8; block_len];
    file.read_exact(&mut first)
        .map_err(|e| format!("block 0 not read: {e}"))?;
    let offset = block.saturating_mul(4096);
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("no seek to block {block}: {e}"))?;
    let mut changed = vec![0u8; block_len];
    match file.read_exact(&mut changed)
    {
        Ok(()) => Err(format!("block {block} read, where its check refuses it")),
        Err(_) => Ok(()),
    }
}

/// Find no file at `path`, which the app's seal does not name, though its
/// store directory holds one.
fn absent(path: &str) -> Result<(), String>
{
    match std::fs::metadata(path)
    {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("refused other than as absent: {e}")),
        Ok(_) => Err("found, where its seal does not name it".to_string()),
    }
}

/// Log `what`'s verdict, `PASS` or `FAIL` with the reason: 1 for a failure,
/// 0 for a pass.
fn report(what: &str, verdict: Result<(), String>) -> usize
{
    match verdict
    {
        Ok(()) =>
        {
            std::os::seraph::log!("{what}: PASS");
            0
        }
        Err(reason) =>
        {
            std::os::seraph::log!("{what}: FAIL, {reason}");
            1
        }
    }
}

/// The names `dir` lists, taken lossily.
fn list(dir: &str) -> Result<Vec<String>, String>
{
    std::fs::read_dir(dir)
        .map_err(|e| format!("{dir} not read: {e}"))?
        .map(|entry| {
            entry
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .map_err(|e| format!("{dir} not read: {e}"))
        })
        .collect()
}

/// Create a file in a new directory under `/files`, rename it, read it at
/// its new name, remove it and the directory, checking after each step that
/// the old name is gone. A directory an earlier run left is removed first.
fn storage_round_trip() -> Result<(), String>
{
    const BYTES: &[u8] = b"session view";
    let gone = |path: &str, what: &str| {
        if std::fs::metadata(path).is_ok()
        {
            Err(format!("{path} still present after {what}"))
        }
        else
        {
            Ok(())
        }
    };
    if std::fs::metadata(STORAGE_DIR).is_ok()
    {
        std::fs::remove_dir_all(STORAGE_DIR)
            .map_err(|e| format!("{STORAGE_DIR} left by a run not removed: {e}"))?;
    }
    std::fs::create_dir(STORAGE_DIR).map_err(|e| format!("mkdir {STORAGE_DIR}: {e}"))?;
    let from = format!("{STORAGE_DIR}/created");
    let to = format!("{STORAGE_DIR}/renamed");
    std::fs::write(&from, BYTES).map_err(|e| format!("create {from}: {e}"))?;
    std::fs::rename(&from, &to).map_err(|e| format!("rename {from} to {to}: {e}"))?;
    gone(&from, "the rename")?;
    let read = std::fs::read(&to).map_err(|e| format!("read {to}: {e}"))?;
    if read != BYTES
    {
        return Err(format!("{to} holds {read:?}, not what was written"));
    }
    std::fs::remove_file(&to).map_err(|e| format!("remove {to}: {e}"))?;
    gone(&to, "the remove")?;
    if !list(STORAGE_DIR)?.is_empty()
    {
        return Err(format!("{STORAGE_DIR} not empty after the remove"));
    }
    std::fs::remove_dir(STORAGE_DIR).map_err(|e| format!("rmdir {STORAGE_DIR}: {e}"))?;
    gone(STORAGE_DIR, "the rmdir")
}

/// The names of the files under `/system/tests/programs/`, sorted for the same
/// order on every boot. A directory that cannot be read is logged and holds
/// none, so every tester the plan file names is reported missing and the run
/// fails; a name that is not UTF-8 is taken lossily, and fails the run as
/// one the plan file does not name.
fn discover_testers() -> Vec<String>
{
    let entries = match std::fs::read_dir(TESTERS_DIR)
    {
        Ok(it) => it,
        Err(e) =>
        {
            std::os::seraph::log!("{TESTERS_DIR} read failed, err={e}");
            return Vec::new();
        }
    };
    let mut out: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|e| e.path().is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    out.sort();
    out
}

/// Spawn the tester `name` with a copy of each capability `plan` declares for it
/// as its bootstrap caps, forward its stdout and stderr to the boot log
/// under a per-tester prefix, each on a thread of its own, and turn its exit
/// status into a pass/fail. A tester with no declared seeds gets no creator
/// endpoint. A run that outlives `bound` fails, its tester killed.
fn run_one(name: &str, plan: &SeedPlan, bound: Duration) -> Result<(), String>
{
    let caps = copy_seeds(plan.names_for(name))?;
    let mut command = Command::new(format!("{TESTERS_DIR}/{name}"));
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    if !caps.is_empty()
    {
        command.bootstrap_caps(&caps);
    }
    let start = Instant::now();
    // The spawn waits for a seeded tester to take its bootstrap caps; the
    // bound covers that wait too, so a tester hung before it fails the spawn
    // (`TimedOut`) and the run goes on to the next.
    let deadline = start
        .checked_add(bound)
        .ok_or_else(|| String::from("spawn: the bound is past the clock's range"))?;
    let mut child = std::os::seraph::with_call_deadline(deadline, || command.spawn())
        .map_err(|e| format!("spawn: {e}"))?;

    // Each stream is drained on its own thread, so a tester blocked on a
    // full pipe ring of one stream never stops the other from closing, and
    // this thread is free to bound the run. A reader that failed to spawn
    // dropped the stream's read end, so the tester's writes to it fail
    // instead of blocking.
    let mut spawn_errors = Vec::new();
    let mut readers = Vec::new();
    let streams = [
        ("out", child.stdout.take().map(reader_input)),
        ("err", child.stderr.take().map(reader_input)),
    ];
    for (stream, input) in streams
    {
        let Some(input) = input
        else
        {
            continue;
        };
        let tester = name.to_string();
        match std::thread::Builder::new()
            .name(format!("{name}-std{stream}"))
            .spawn(move || forward_lines(&tester, stream, input))
        {
            Ok(handle) => readers.push(handle),
            Err(e) => spawn_errors.push(format!("std{stream} reader spawn: {e}")),
        }
    }

    let mut run = TesterRun {
        child,
        readers,
        start,
    };
    let end = supervise(&mut run, bound, DRAIN)?;
    // Readers still running hold a stream a process the tester started keeps
    // open; they are left to end with it.
    if run.streams_closed()
    {
        for reader in run.readers
        {
            reader
                .join()
                .map_err(|_| "output reader panicked".to_string())?;
        }
    }
    let status = match end
    {
        RunEnd::Finished(status) => status,
        RunEnd::Overran(overrun) => return Err(overrun.reason(bound)),
    };
    if let Some(e) = spawn_errors.into_iter().next()
    {
        return Err(e);
    }
    if status.success()
    {
        Ok(())
    }
    else
    {
        Err(match status.code()
        {
            Some(c) => format!("exit={c}"),
            None => "killed by notification".to_string(),
        })
    }
}

/// A tester's output stream as its reader thread takes it.
fn reader_input(stream: impl std::io::Read + Send + 'static) -> Box<dyn std::io::Read + Send>
{
    Box::new(stream)
}

/// A copy of each capability `names` names, found by name in the bootstrap
/// rounds, for one tester. A name with no capability, which [`declarations`]
/// refuses before any tester starts, fails the tester, and a failure releases
/// the copies made before it.
fn copy_seeds(names: &[String]) -> Result<Vec<u64>, String>
{
    let mut caps = Vec::new();
    for name in names
    {
        let copied = match std::os::seraph::bootstrap_cap(name)
        {
            Some(seed) => copy_seed(seed),
            None => Err(format!("no capability named {name}")),
        };
        match copied
        {
            Ok(cap) => caps.push(cap),
            Err(e) =>
            {
                for &cap in caps.iter().filter(|&&cap| cap != 0)
                {
                    let _ = syscall::cap_delete(cap);
                }
                return Err(e);
            }
        }
    }
    Ok(caps)
}

/// One tester's run as `supervise` drives it: the child, the threads that
/// read its output, and its start.
struct TesterRun
{
    child: Child,
    readers: Vec<JoinHandle<()>>,
    start: Instant,
}

impl Supervised for TesterRun
{
    type Status = ExitStatus;

    fn try_wait(&mut self) -> Result<Option<ExitStatus>, String>
    {
        self.child.try_wait().map_err(|e| e.to_string())
    }

    fn streams_closed(&self) -> bool
    {
        self.readers.iter().all(JoinHandle::is_finished)
    }

    fn kill(&mut self) -> Result<(), String>
    {
        self.child.kill().map_err(|e| e.to_string())
    }

    fn elapsed(&self) -> Duration
    {
        self.start.elapsed()
    }

    fn pause(&mut self)
    {
        std::thread::sleep(POLL);
    }
}

/// Drain a child stream and emit each line through the log under
/// `[<tester>:<stream>]`. Truncates lines at the log buffer; binary
/// output is silently dropped past the first NUL.
fn forward_lines<R: std::io::Read>(tester: &str, stream: &str, mut r: R)
{
    // A read chunk, not a line limit: the loop reads until EOF and `line`
    // grows to hold a line of any length.
    let mut buf = [0u8; 512];
    let mut line: Vec<u8> = Vec::with_capacity(512);
    loop
    {
        match r.read(&mut buf)
        {
            Ok(0) | Err(_) => break,
            Ok(n) =>
            {
                // `Read::read` reports at most the buffer's length.
                let chunk = buf
                    .get(..n)
                    .expect("read reported more bytes than its buffer");
                for &b in chunk
                {
                    if b == b'\n'
                    {
                        let s = String::from_utf8_lossy(&line);
                        std::os::seraph::log!("  [{tester}:{stream}] {s}");
                        line.clear();
                    }
                    else
                    {
                        line.push(b);
                    }
                }
            }
        }
    }
    if !line.is_empty()
    {
        let s = String::from_utf8_lossy(&line);
        std::os::seraph::log!("  [{tester}:{stream}] {s}");
    }
}

/// A copy of `seed` with its own rights, for one tester to take.
fn copy_seed(seed: u64) -> Result<u64, String>
{
    let tag_rights = syscall::cap_info(seed, syscall_abi::CAP_INFO_TAG_RIGHTS)
        .map_err(|e| format!("seed rights: {e}"))?;
    // CAP_INFO_TAG_RIGHTS packs the tag above bit 32 and the rights below it.
    let rights = tag_rights & 0xFFFF_FFFF;
    syscall::cap_copy(seed, startup_info().self_cspace, rights)
        .map_err(|e| format!("seed copy: {e}"))
}
