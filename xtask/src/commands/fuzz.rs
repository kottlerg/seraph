// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/fuzz.rs

//! Fuzz command: build the fuzz targets of `xtask/fuzz/targets` with
//! `SanitizerCoverage` and run them under the in-tree engine
//! (`xtask/fuzz/engine`); `--self-test` checks that the engine finds the
//! planted defects within their budgets and reproduces each from its seed.
//!
//! The build is `cargo build --profile fuzz` for the host target, with
//! `--cfg fuzzing`, the `SanitizerCoverage` flags and, where the host target
//! supports it, `AddressSanitizer` in `RUSTFLAGS`, which cargo fingerprints,
//! and the wrapper shim's `sancov-rustc` mode as `RUSTC_WORKSPACE_WRAPPER`,
//! which drops the coverage flags from the engine's own units.

use std::ffi::OsString;
use std::fs;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

use crate::error::{Context, Result, bail};

use crate::cli::FuzzArgs;
use crate::context::Context as BuildContext;
use crate::fuzz_targets::{is_planted, target_names};
use crate::run_record::{self, Kind, Part, Source, Start};
use crate::rust_src;
use crate::util::{CI_CARGO_ENV, run_cmd, run_cmd_capture, step};

/// The executions of a run given neither `--runs` nor `--time`: the count
/// the `fuzz` job of `kani-fuzz.yml` runs each target for, and a pull
/// request's owed local run.
pub const DEFAULT_RUNS: u64 = 200_000;

/// The wall-clock cap, in seconds, of a target's run of [`DEFAULT_RUNS`]: a
/// backstop above the slowest target's run in `kani-fuzz.yml`'s `fuzz` job (4
/// to 7 minutes, by the runner, beside the targets that share its CPUs), so
/// a target that slows the job fails, named, in minutes instead of holding it
/// for hours (docs/testing.md § Fuzzing).
pub const DEFAULT_CAP_SECS: u64 = 960;

/// How often a run is checked for its end, its cap and Ctrl+C.
const CAP_POLL: Duration = Duration::from_millis(200);

/// The engine's crate, which the wrapper builds without the coverage flags.
const ENGINE_CRATE: &str = "fuzz_engine";

/// The `SanitizerCoverage` flags: an inline 8-bit counter per edge, the table
/// of edges, and compare tracing.
const SANCOV_FLAGS: [&str; 5] = [
    "-Cpasses=sancov-module",
    "-Cllvm-args=-sanitizer-coverage-level=3",
    "-Cllvm-args=-sanitizer-coverage-inline-8bit-counters",
    "-Cllvm-args=-sanitizer-coverage-pc-table",
    "-Cllvm-args=-sanitizer-coverage-trace-compares",
];

/// The exit status of a target binary whose run found and reported a
/// failing input (`fuzz_engine::EXIT_FAILED`).
const EXIT_FAILED: i32 = 1;

/// A planted target of the self-test and the execution budget within which
/// the engine must find its defect from seed 0.
struct Planted
{
    name: &'static str,
    budget: u64,
}

/// The planted targets: a multi-byte magic compare, a length field that
/// overflows, and a state reached only through a nested structure without a
/// checksum.
const PLANTED: [Planted; 3] = [
    Planted {
        name: "planted-magic",
        budget: 20_000,
    },
    Planted {
        name: "planted-length",
        budget: 20_000,
    },
    Planted {
        name: "planted-nested",
        budget: 200_000,
    },
];

/// Entry point for `cargo xtask fuzz`.
pub fn run(ctx: &BuildContext, args: &FuzzArgs) -> Result<()>
{
    let names = target_names(&ctx.root)?;
    if args.list
    {
        for name in names.iter().filter(|name| !is_planted(name))
        {
            println!("{name}");
        }
        return Ok(());
    }
    let selected = selected(&names, args)?;
    if args.replay.is_some() && selected.len() != 1
    {
        bail!("--replay runs one target");
    }
    if args.self_test
    {
        return self_test(ctx, &build(ctx)?);
    }
    run_record::recorded(
        ctx,
        || Start::of(Kind::Fuzz, Source::Tree),
        || fuzz(ctx, args, &selected),
    )
}

/// Build the fuzz targets and run each of `selected`.
fn fuzz(ctx: &BuildContext, args: &FuzzArgs, selected: &[String]) -> Result<()>
{
    // `main` had the host admit the command as a build.
    run_record::admitted();
    let bin_dir = build(ctx)?;
    let cap = cap(args);
    let jobs = args
        .jobs
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, std::num::NonZero::get));
    let command = |name: &str| {
        let mut command = Command::new(bin_dir.join(name));
        command
            .args(engine_args(&ctx.root, &work_dir(ctx, name), args))
            .env("RUST_BACKTRACE", "1");
        command
    };
    // As each ends, so that an interrupt of a later one takes nothing from it.
    let record = |name: &str, status: Option<ExitStatus>| {
        run_record::part(recorded_part(name, status, cap, executions(args)));
    };
    let ended: Vec<(String, Option<ExitStatus>)> = if selected.len() == 1 || jobs <= 1
    {
        let mut ended = Vec::new();
        for name in selected
        {
            step(&format!("Fuzzing {name}"));
            let status = run_capped(&mut command(name), cap, &crate::term::signal::interrupted)
                .with_context(|| format!("running the fuzz target {name}"))?;
            if status.is_none()
            {
                eprintln!(
                    "fuzz: {name}: over the {} s cap",
                    cap.map_or(0, |c| c.as_secs())
                );
            }
            record(name, status);
            ended.push((name.clone(), status));
        }
        ended
    }
    else
    {
        let runs = selected
            .iter()
            .map(|name| {
                let work = work_dir(ctx, name);
                fs::create_dir_all(&work)
                    .with_context(|| format!("creating {}", work.display()))?;
                Ok(Run {
                    name: name.clone(),
                    command: command(name),
                    log: work.join(RUN_LOG),
                })
            })
            .collect::<Result<Vec<Run>>>()?;
        run_parallel(runs, jobs, cap, &crate::term::signal::interrupted, &record)?
    };
    judge(&ended, cap, args.replay.as_deref())
}

/// The executions a run of `args` gives each target; `None` for one that
/// another bound ends, or that runs given inputs alone.
fn executions(args: &FuzzArgs) -> Option<u64>
{
    let counted = args.time.is_none() && args.replay.is_none() && !args.minimize;
    counted.then(|| args.runs.unwrap_or(DEFAULT_RUNS))
}

/// The part the run of the target `name` that ended with `status` (`None` when
/// `cap` stopped it) adds to the command's record, `count` being the
/// executions it was asked for.
fn recorded_part(
    name: &str,
    status: Option<ExitStatus>,
    cap: Option<Duration>,
    count: Option<u64>,
) -> Part
{
    let (outcome, note) = match status.map(|status| (status, status.code()))
    {
        Some((_, Some(0))) => (run_record::PASS, None),
        Some((_, Some(EXIT_FAILED))) => (run_record::FAIL, Some("a failing input".to_owned())),
        Some((status, _)) => (run_record::FAIL, Some(status.to_string())),
        None => (
            run_record::FAIL,
            Some(format!("over the {} s cap", cap.map_or(0, |c| c.as_secs()))),
        ),
    };
    Part {
        name: name.to_owned(),
        outcome: outcome.to_owned(),
        ms: None,
        count,
        note,
    }
}

/// Judge the runs that `ended`, each a target's name and its exit status, or
/// `None` when `cap` stopped it: fail naming each target that found a
/// failing input, ran past the cap, or failed otherwise. With `replay`, the
/// one run replayed that input, and any failure is the input's.
fn judge(
    ended: &[(String, Option<ExitStatus>)],
    cap: Option<Duration>,
    replay: Option<&Path>,
) -> Result<()>
{
    let mut failed = Vec::new();
    let mut over = Vec::new();
    let mut broken = Vec::new();
    for (name, status) in ended
    {
        let Some(status) = status
        else
        {
            over.push(name.as_str());
            continue;
        };
        match status.code()
        {
            Some(0) =>
            {}
            Some(EXIT_FAILED) if replay.is_none() => failed.push(name.as_str()),
            _ if replay.is_some() => bail!("{name}: the replayed input fails ({status})"),
            _ => broken.push(format!("{name} ({status})")),
        }
    }
    failed.sort_unstable();
    over.sort_unstable();
    broken.sort_unstable();
    let mut findings = Vec::new();
    if !broken.is_empty()
    {
        findings.push(format!("fuzz runs that failed: {}", broken.join(", ")));
    }
    if !failed.is_empty()
    {
        findings.push(format!(
            "fuzz targets with a failing input: {} (each report is under \
             target/xtask/fuzz/<target>/crashes/)",
            failed.join(", ")
        ));
    }
    if !over.is_empty()
    {
        findings.push(format!(
            "fuzz targets over the {} s cap: {}",
            cap.map_or(0, |c| c.as_secs()),
            over.join(", ")
        ));
    }
    if !findings.is_empty()
    {
        bail!("{}", findings.join("\n"));
    }
    Ok(())
}

/// The targets `args` names among `names`: every target but the planted
/// ones for `--all`, else each target given, once, in the order given; none
/// for `--self-test`. Fails on a name that is no target.
fn selected(names: &[String], args: &FuzzArgs) -> Result<Vec<String>>
{
    if args.all
    {
        return Ok(names
            .iter()
            .filter(|name| !is_planted(name))
            .cloned()
            .collect());
    }
    let mut selected: Vec<String> = Vec::new();
    for target in &args.target
    {
        if !names.contains(target)
        {
            bail!("no fuzz target {target}; `cargo xtask fuzz --list` names them");
        }
        if !selected.contains(target)
        {
            selected.push(target.clone());
        }
    }
    Ok(selected)
}

/// The wall-clock cap of each target's run of `args`: `--cap`, else
/// [`DEFAULT_CAP_SECS`] for a run of the default count, else none.
fn cap(args: &FuzzArgs) -> Option<Duration>
{
    let default_count =
        args.runs.is_none() && args.time.is_none() && args.replay.is_none() && !args.minimize;
    args.cap
        .or(default_count.then_some(DEFAULT_CAP_SECS))
        .map(Duration::from_secs)
}

/// Why [`run_until`] stopped a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop
{
    /// The run reached its cap.
    Cap,
    /// The user pressed Ctrl+C.
    Interrupted,
}

/// Run `command` to its end, or, with a `cap`, until the cap: its exit
/// status, or `None` when the cap stopped it. The command runs in a process
/// group of its own, capped or not, which the cap kills whole ([`run_until`]), so the
/// search the target binary supervises in a child of itself stops with it.
/// Outside the terminal's foreground group, the run does not receive Ctrl+C,
/// so the wait polls `interrupted` (`crate::term::signal::interrupted`)
/// and, once it reports Ctrl+C, kills the group the same way and fails.
fn run_capped(
    command: &mut Command,
    cap: Option<Duration>,
    interrupted: &dyn Fn() -> bool,
) -> Result<Option<ExitStatus>>
{
    let started = Instant::now();
    let stop = || {
        if cap.is_some_and(|cap| started.elapsed() >= cap)
        {
            Some(Stop::Cap)
        }
        else if interrupted()
        {
            Some(Stop::Interrupted)
        }
        else
        {
            None
        }
    };
    match run_until(command, &stop)?
    {
        Ok(status) => Ok(Some(status)),
        Err(Stop::Cap) => Ok(None),
        Err(Stop::Interrupted) => bail!("interrupted"),
    }
}

/// Run `command` in a process group of its own until it ends, its exit
/// status, or until `stop`, polled every [`CAP_POLL`], gives a reason:
/// then every process of the group is sent `SIGKILL` before the command's
/// own process is reaped, and the reason is returned. A kill that finds no
/// process of the group (`ESRCH`; a host may skip the command's process
/// once it has ended unreaped) leaves nothing running; any other failed kill
/// of the group is an error, since the group may still run.
fn run_until(
    command: &mut Command,
    stop: &dyn Fn() -> Option<Stop>,
) -> Result<std::result::Result<ExitStatus, Stop>>
{
    let mut child = command.process_group(0).spawn()?;
    loop
    {
        if let Some(status) = child.try_wait()?
        {
            return Ok(Ok(status));
        }
        if let Some(why) = stop()
        {
            kill_group(&mut child)?;
            return Ok(Err(why));
        }
        std::thread::sleep(CAP_POLL);
    }
}

/// Send `SIGKILL` to every process of the process group `child` leads, then
/// reap `child`. A kill that finds no process of the group (`ESRCH`; a host
/// may skip the command's process once it has ended unreaped) leaves nothing
/// running; any other failed kill of the group is an error, since the group
/// may still run.
fn kill_group(child: &mut Child) -> Result<()>
{
    // The group's id is the child's pid, negated for `kill` to name the
    // group.
    let group = i32::try_from(child.id())
        .ok()
        .and_then(i32::checked_neg)
        .context("a pid past i32")?;
    // SAFETY: `kill` takes two integers and touches no memory of this
    // process.
    let sent = unsafe { crate::sys::unix::kill(group, crate::sys::unix::SIGKILL) };
    let error = std::io::Error::last_os_error();
    if sent != 0 && error.raw_os_error() != Some(crate::sys::unix::ESRCH)
    {
        let _ = child.kill();
        child.wait()?;
        bail!("killing the process group {}: {error}", child.id());
    }
    child.wait()?;
    Ok(())
}

/// The file in a target's working directory that a run beside others writes
/// its output to.
const RUN_LOG: &str = "run.log";

/// A target's run to make beside others: its command and the file its output
/// goes to.
struct Run
{
    name: String,
    command: Command,
    log: PathBuf,
}

/// The runs of [`run_parallel`] under way. Dropped with any left, as an
/// error return leaves them, it kills each one's group, so no search outlives
/// the command uncapped.
struct UnderWay(Vec<Running>);

impl Drop for UnderWay
{
    fn drop(&mut self)
    {
        for run in &mut self.0
        {
            // An error here leaves nothing more to try: kill_group has
            // already fallen back to killing the run's own process.
            let _ = kill_group(&mut run.child);
        }
    }
}

/// A run of [`run_parallel`] under way.
struct Running
{
    name: String,
    child: Child,
    started: Instant,
    log: PathBuf,
}

/// Make `runs`, at most `jobs` at a time, in the order given, each in a
/// process group of its own with its output in its log: each run's exit
/// status, or `None` when `cap`, timed from the run's own start, stopped
/// it, in the order the runs ended. As each ends, `on_end` is told its name
/// and status, and its log is printed whole under its name, so the outputs of
/// runs side by side do not interleave. Once `interrupted` reports Ctrl+C,
/// every run under way is killed with its group and the call fails; any other
/// failure kills them too before the call returns it.
fn run_parallel(
    runs: Vec<Run>,
    jobs: usize,
    cap: Option<Duration>,
    interrupted: &dyn Fn() -> bool,
    on_end: &dyn Fn(&str, Option<ExitStatus>),
) -> Result<Vec<(String, Option<ExitStatus>)>>
{
    let mut pending = runs.into_iter();
    let mut running = UnderWay(Vec::new());
    let mut ended = Vec::new();
    loop
    {
        while running.0.len() < jobs.max(1)
        {
            let Some(mut run) = pending.next()
            else
            {
                break;
            };
            let out = fs::File::create(&run.log)
                .with_context(|| format!("creating {}", run.log.display()))?;
            let err = out.try_clone()?;
            let child = run
                .command
                .stdout(out)
                .stderr(err)
                .process_group(0)
                .spawn()
                .with_context(|| format!("running the fuzz target {}", run.name))?;
            println!("fuzz: {}: started", run.name);
            running.0.push(Running {
                name: run.name,
                child,
                started: Instant::now(),
                log: run.log,
            });
        }
        if running.0.is_empty()
        {
            return Ok(ended);
        }
        if interrupted()
        {
            let mut failed = None;
            for mut run in running.0.drain(..)
            {
                if let Err(error) = kill_group(&mut run.child)
                {
                    failed.get_or_insert(error);
                }
            }
            if let Some(error) = failed
            {
                return Err(error);
            }
            bail!("interrupted");
        }
        let mut index = 0;
        while let Some(run) = running.0.get_mut(index)
        {
            let status = match run.child.try_wait()?
            {
                Some(status) => Some(status),
                None if cap.is_some_and(|cap| run.started.elapsed() >= cap) =>
                {
                    kill_group(&mut run.child)?;
                    None
                }
                None =>
                {
                    index = index.saturating_add(1);
                    continue;
                }
            };
            let run = running.0.remove(index);
            on_end(&run.name, status);
            step(&format!("Fuzzing {}", run.name));
            let log = fs::read(&run.log).unwrap_or_default();
            print!("{}", String::from_utf8_lossy(&log));
            match status
            {
                Some(status) => println!(
                    "fuzz: {}: {status} after {} s",
                    run.name,
                    run.started.elapsed().as_secs()
                ),
                None => eprintln!(
                    "fuzz: {}: over the {} s cap",
                    run.name,
                    cap.map_or(0, |c| c.as_secs())
                ),
            }
            ended.push((run.name, status));
        }
        std::thread::sleep(CAP_POLL);
    }
}

/// The working directory of `target`: its corpus, its crashes, and the
/// engine's files.
fn work_dir(ctx: &BuildContext, target: &str) -> PathBuf
{
    ctx.target_dir.join("xtask").join("fuzz").join(target)
}

/// The engine's command line of a run of `args`.
fn engine_args(root: &Path, work: &Path, args: &FuzzArgs) -> Vec<OsString>
{
    let mut out: Vec<OsString> = vec![
        "--root".into(),
        root.into(),
        "--work".into(),
        work.into(),
        "--seed".into(),
        args.seed.to_string().into(),
    ];
    if let Some(file) = &args.replay
    {
        out.extend(["--replay".into(), file.into()]);
    }
    else if args.minimize
    {
        out.push("--minimize".into());
    }
    else if let Some(time) = args.time
    {
        out.extend(["--time".into(), time.to_string().into()]);
    }
    else
    {
        out.extend([
            "--runs".into(),
            args.runs.unwrap_or(DEFAULT_RUNS).to_string().into(),
        ]);
    }
    out
}

/// The host's target triple, from `rustc -vV`.
fn host_triple() -> Result<String>
{
    let version = run_cmd_capture(Command::new("rustc").arg("-vV"))?;
    version
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(str::to_owned)
        .context("`rustc -vV` names no host")
}

/// Whether rustc supports `AddressSanitizer` on `triple`, by its target
/// specification's `supported-sanitizers`.
fn asan_supported(triple: &str) -> Result<bool>
{
    let spec = run_cmd_capture(Command::new("rustc").env("RUSTC_BOOTSTRAP", "1").args([
        "-Zunstable-options",
        "--print",
        "target-spec-json",
        "--target",
        triple,
    ]))?;
    Ok(sanitizers_include_address(&spec))
}

/// Whether the target specification `spec` lists `address` among its
/// supported sanitizers.
fn sanitizers_include_address(spec: &str) -> bool
{
    let Ok(spec) = json::parse(spec)
    else
    {
        return false;
    };
    matches!(
        spec.get("supported-sanitizers"),
        Some(json::Value::Array(list)) if list.iter().any(|s| s.as_str() == Some("address"))
    )
}

/// The `RUSTFLAGS` of the fuzz build, encoded for `CARGO_ENCODED_RUSTFLAGS`.
fn rustflags(asan: Asan) -> String
{
    let mut flags = vec!["--cfg", "fuzzing"];
    flags.extend(SANCOV_FLAGS);
    if asan == Asan::On
    {
        flags.push("-Zsanitizer=address");
    }
    flags.join("\x1f")
}

/// Whether the fuzz build uses `AddressSanitizer`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asan
{
    On,
    Off,
}

/// Build every fuzz target instrumented and return the directory holding the
/// binaries.
fn build(ctx: &BuildContext) -> Result<PathBuf>
{
    let host = host_triple()?;
    let asan = if asan_supported(&host)?
    {
        Asan::On
    }
    else
    {
        Asan::Off
    };
    let wrapper = rust_src::install_rustc_wrapper(ctx, "fuzz-shim", rust_src::SANCOV_WRAPPER)?;
    step(&format!(
        "Building the fuzz targets for {host} (AddressSanitizer {})",
        if asan == Asan::On
        {
            "on"
        }
        else
        {
            "off: unsupported on this target"
        }
    ));
    run_cmd(
        Command::new("cargo")
            .current_dir(&ctx.root)
            .envs(CI_CARGO_ENV)
            .env("CARGO_ENCODED_RUSTFLAGS", rustflags(asan))
            .env("RUSTC_WORKSPACE_WRAPPER", &wrapper)
            .env("SERAPH_SHIM_UNINSTRUMENTED", ENGINE_CRATE)
            .env("RUSTC_BOOTSTRAP", "1")
            .args([
                "build",
                "--profile",
                "fuzz",
                "-p",
                "fuzz-targets",
                "--bins",
                "--target",
            ])
            .arg(&host),
    )
    .context("building the fuzz targets")?;
    Ok(ctx.target_dir.join(host).join("fuzz"))
}

/// What a planted target's run found.
#[derive(Debug, PartialEq, Eq)]
struct Finding
{
    execution: u64,
    location: String,
    input: Vec<u8>,
}

/// Run each planted target from seed 0 within its budget, twice, and fail
/// unless both runs find its defect at its own site at the same execution with
/// the same minimized input.
fn self_test(ctx: &BuildContext, bin_dir: &Path) -> Result<()>
{
    for planted in &PLANTED
    {
        step(&format!("Self-test: {}", planted.name));
        let first = run_planted(ctx, bin_dir, planted)?;
        let second = run_planted(ctx, bin_dir, planted)?;
        if first != second
        {
            bail!(
                "{}: a rerun from seed 0 differs: {first:?} then {second:?}",
                planted.name
            );
        }
        println!(
            "{}: found at execution {} of a budget of {}, minimized to {} bytes; \
             a rerun reproduced both",
            planted.name,
            first.execution,
            planted.budget,
            first.input.len()
        );
    }
    Ok(())
}

/// Run `planted` from a clean working directory and read its finding.
fn run_planted(ctx: &BuildContext, bin_dir: &Path, planted: &Planted) -> Result<Finding>
{
    let work = work_dir(ctx, planted.name);
    if work.exists()
    {
        fs::remove_dir_all(&work).with_context(|| format!("removing {}", work.display()))?;
    }
    let status = Command::new(bin_dir.join(planted.name))
        .arg("--root")
        .arg(&ctx.root)
        .arg("--work")
        .arg(&work)
        .args(["--seed", "0", "--runs"])
        .arg(planted.budget.to_string())
        .status()
        .with_context(|| format!("running {}", planted.name))?;
    if status.code() != Some(EXIT_FAILED)
    {
        bail!(
            "{}: the engine did not find the planted defect within {} executions ({status})",
            planted.name,
            planted.budget
        );
    }
    let crashes = work.join("crashes");
    let report = fs::read_dir(&crashes)
        .with_context(|| format!("reading {}", crashes.display()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .find(|path| path.extension().is_some_and(|ext| ext == "txt"))
        .with_context(|| format!("no report under {}", crashes.display()))?;
    let text = fs::read_to_string(&report)?;
    let (execution, location) = parse_report(&text)
        .with_context(|| format!("{}: no execution or location line", report.display()))?;
    if !location.contains(&format!("src/bin/{}.rs", planted.name))
    {
        bail!(
            "{}: the run found a failure outside the planted defect, at {location}",
            planted.name
        );
    }
    let input = fs::read(report.with_extension(""))?;
    Ok(Finding {
        execution,
        location,
        input,
    })
}

/// The `execution:` and `location:` lines of an engine report.
fn parse_report(text: &str) -> Option<(u64, String)>
{
    let line = |key: &str| text.lines().find_map(|line| line.strip_prefix(key));
    let execution = line("execution: ")?.trim().parse().ok()?;
    Some((execution, line("location: ")?.trim().to_owned()))
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::cli::HostArgs;

    fn args() -> FuzzArgs
    {
        FuzzArgs {
            target: vec!["gpt".into()],
            all: false,
            list: false,
            self_test: false,
            runs: None,
            time: None,
            seed: 7,
            jobs: None,
            cap: None,
            replay: None,
            minimize: false,
            host: HostArgs::default(),
        }
    }

    fn mode(args: &FuzzArgs) -> Vec<String>
    {
        engine_args(Path::new("/r"), Path::new("/w"), args)
            .into_iter()
            .skip(6)
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    // Defect caught: a run given no budget left unbounded, or an option of the
    // command that does not reach the engine.
    #[test]
    fn each_option_reaches_the_engine_and_the_default_budget_is_the_ci_count()
    {
        let mut args = args();
        let head: Vec<OsString> = engine_args(Path::new("/r"), Path::new("/w"), &args)
            .into_iter()
            .take(6)
            .collect();
        assert_eq!(
            head,
            ["--root", "/r", "--work", "/w", "--seed", "7"].map(OsString::from)
        );
        assert_eq!(mode(&args), ["--runs", &DEFAULT_RUNS.to_string()]);
        args.runs = Some(5);
        assert_eq!(mode(&args), ["--runs", "5"]);
        args.runs = None;
        args.time = Some(60);
        assert_eq!(mode(&args), ["--time", "60"]);
        args.minimize = true;
        assert_eq!(mode(&args), ["--minimize"]);
        args.replay = Some("crash".into());
        assert_eq!(mode(&args), ["--replay", "crash"]);
    }

    #[test]
    fn the_engine_s_report_gives_its_execution_and_location()
    {
        let report = "target: t\nfailure: boom\nlocation: src/bin/t.rs:4:9\nexecution: 812\n";
        assert_eq!(parse_report(report), Some((812, "src/bin/t.rs:4:9".into())));
        assert_eq!(parse_report("location: x\n"), None);
    }

    #[test]
    fn address_sanitizer_is_used_only_where_the_target_supports_it()
    {
        assert!(sanitizers_include_address(
            r#"{"supported-sanitizers": ["address", "leak"]}"#
        ));
        assert!(!sanitizers_include_address(
            r#"{"supported-sanitizers": ["cfi"]}"#
        ));
        assert!(!sanitizers_include_address(r#"{"arch": "riscv64"}"#));
        assert!(rustflags(Asan::On).ends_with("\x1f-Zsanitizer=address"));
        assert!(!rustflags(Asan::Off).contains("sanitizer=address"));
    }

    // Defect caught: a planted target run by `--all` or listed, or a fuzz
    // target of the directory left out.
    #[test]
    fn the_targets_are_the_binaries_of_the_targets_crate_and_the_planted_ones_are_set_apart()
    {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let names = target_names(root).unwrap();
        assert!(names.contains(&"gpt".to_owned()), "{names:?}");
        for planted in &PLANTED
        {
            assert!(names.contains(&planted.name.to_owned()), "{}", planted.name);
            assert!(is_planted(planted.name));
        }
        assert!(!is_planted("gpt"));
        let manifest = fs::read_to_string(root.join("xtask/fuzz/targets/Cargo.toml")).unwrap();
        for name in names
        {
            assert!(
                manifest.contains(&format!(
                    "{{ name = \"{name}\", path = \"src/bin/{name}.rs\", test = false }}"
                )),
                "{name}"
            );
        }
    }

    // Defect caught: a target that failed, or that the cap stopped, recorded
    // as passed; and a run of fewer executions, or of none counted, recorded as
    // one of the default count.
    #[test]
    fn a_target_s_record_gives_its_outcome_and_its_executions()
    {
        use std::os::unix::process::ExitStatusExt as _;
        let cap = Some(Duration::from_secs(9));
        let ended = |wait: i32| {
            let part = recorded_part("gpt", Some(ExitStatus::from_raw(wait)), cap, Some(5));
            (part.outcome, part.count, part.note.is_some())
        };
        assert_eq!(ended(0), ("PASS".to_owned(), Some(5), false));
        assert_eq!(ended(EXIT_FAILED << 8), ("FAIL".to_owned(), Some(5), true));
        assert_eq!(ended(9), ("FAIL".to_owned(), Some(5), true));
        let capped = recorded_part("gpt", None, cap, None);
        assert_eq!(capped.outcome, "FAIL");
        assert_eq!(capped.note.as_deref(), Some("over the 9 s cap"));
        assert_eq!(executions(&args()), Some(DEFAULT_RUNS));
        let mut few = args();
        few.runs = Some(5);
        assert_eq!(executions(&few), Some(5));
        few.time = Some(60);
        assert_eq!(executions(&few), None);
        let mut replay = args();
        replay.replay = Some("x".into());
        assert_eq!(executions(&replay), None);
    }

    // Defect caught: the gating run of the default count left without its
    // cap, so a slow target holds the job for hours; or a cap put on a timed
    // run, a replay or a minimization, or an explicit `--cap` ignored.
    #[test]
    fn the_default_count_is_capped_and_an_explicit_cap_wins()
    {
        let mut counted = args();
        assert_eq!(cap(&counted), Some(Duration::from_secs(DEFAULT_CAP_SECS)));
        counted.runs = Some(5);
        assert_eq!(cap(&counted), None);
        counted.cap = Some(7);
        assert_eq!(cap(&counted), Some(Duration::from_secs(7)));
        let mut timed = args();
        timed.time = Some(60);
        assert_eq!(cap(&timed), None);
        let mut replay = args();
        replay.replay = Some("x".into());
        assert_eq!(cap(&replay), None);
    }

    /// Whether the `/proc/<pid>/status` text `status` shows that its process
    /// was sent `SIGKILL`: it is a zombie or dead, `SIGKILL` is pending for
    /// it, or its reaper is releasing it. A kill of its process group queues
    /// the signal on the process's shared pending set (`ShdPnd`), where it
    /// stays until the release. A status read that reached the process before
    /// the release and reads its signal state after the release has detached
    /// it reports `Threads: 0` and no pending signal, while its `State:`
    /// line, read earlier, can still say running. A live process has at least
    /// one thread, so the check holds from the kill on, however long the host
    /// takes to run the exit.
    fn sigkill_shown(status: &str) -> bool
    {
        let field = |key: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .map(str::trim)
        };
        let kill_bit = 1u64 << (crate::sys::unix::SIGKILL - 1);
        field("State:").is_some_and(|state| state.starts_with(['Z', 'X']))
            || field("Threads:") == Some("0")
            || ["ShdPnd:", "SigPnd:"].iter().any(|key| {
                field(key)
                    .and_then(|mask| u64::from_str_radix(mask, 16).ok())
                    .is_some_and(|mask| mask & kill_bit != 0)
            })
    }

    /// Whether the process `pid` was sent `SIGKILL`: it is gone from
    /// `/proc`, or its status shows the kill ([`sigkill_shown`]). Otherwise
    /// the status lines that say why, for the failure to report.
    fn sent_sigkill(pid: &str) -> std::result::Result<(), String>
    {
        const SHOWN: [&str; 7] = [
            "Name:", "State:", "PPid:", "NSpgid:", "Threads:", "SigPnd:", "ShdPnd:",
        ];
        match fs::read_to_string(Path::new("/proc").join(pid).join("status"))
        {
            Ok(status) if !sigkill_shown(&status) => Err(status
                .lines()
                .filter(|line| SHOWN.iter().any(|key| line.starts_with(key)))
                .collect::<Vec<_>>()
                .join("; ")),
            _ => Ok(()),
        }
    }

    // Defect caught: a killed process read during its release, which reports
    // no pending signal and can still read running, taken for one the kill
    // missed; or a live process with no SIGKILL pending taken for a killed
    // one.
    #[test]
    fn a_killed_process_shows_the_kill_until_it_leaves_proc()
    {
        let status = |state: &str, threads: u32, shared: &str| {
            format!(
                "Name:\tsleep\nState:\t{state}\nThreads:\t{threads}\n\
                 SigPnd:\t0000000000000000\nShdPnd:\t{shared}\n"
            )
        };
        let none = "0000000000000000";
        let kill = "0000000000000100";
        assert!(!sigkill_shown(&status("S (sleeping)", 1, none)));
        let term = "0000000000004000";
        assert!(!sigkill_shown(&status("R (running)", 1, term)));
        assert!(sigkill_shown(&status("S (sleeping)", 1, kill)));
        assert!(sigkill_shown(&status("R (running)", 1, kill)));
        assert!(sigkill_shown(&status("Z (zombie)", 1, kill)));
        assert!(sigkill_shown(&status("X (dead)", 0, none)));
        assert!(sigkill_shown(&status("R (running)", 0, none)));
    }

    /// A shell that starts a child, `sleep 600`, writes the child's pid to
    /// `pid_file`, waits on it, and, should the child end and the shell
    /// still run, writes `ended` beside `pid_file`: a run that the kill of
    /// its group stopped leaves no `ended`.
    fn parent_of_a_sleeper(pid_file: &Path) -> Command
    {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            &format!(
                "sleep 600 & echo $! > {}; wait $!; echo $? > {}",
                pid_file.display(),
                pid_file.with_file_name("ended").display()
            ),
        ]);
        command
    }

    // Defect caught: a stopped run left running, or a child it spawned (the
    // search a target supervises) left running after the stop, or the kill
    // of the group still in flight when the run returns.
    #[test]
    fn a_stopped_run_is_killed_with_its_children()
    {
        let dir = std::env::temp_dir().join(format!("xtask-fuzz-stop-{}", std::process::id()));
        // A failed earlier run of the same pid left its files.
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("pid");
        // Stopped once the grandchild has written its pid.
        let stop = || {
            fs::read_to_string(&pid_file)
                .is_ok_and(|s| s.ends_with('\n'))
                .then_some(Stop::Cap)
        };
        let ended = run_until(&mut parent_of_a_sleeper(&pid_file), &stop).unwrap();
        assert_eq!(ended, Err(Stop::Cap));
        let pid = fs::read_to_string(&pid_file).unwrap();
        sent_sigkill(pid.trim())
            .unwrap_or_else(|state| panic!("the child of the stopped run was not killed: {state}"));
        assert!(
            !dir.join("ended").exists(),
            "the stopped run ended on its own"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    // Defect caught: a run past its cap left running, or a run that ends
    // within its cap reported as over it.
    #[test]
    fn a_run_past_its_cap_is_stopped_and_one_within_it_is_not()
    {
        let mut sleeper = Command::new("sleep");
        sleeper.arg("600");
        let ended = run_capped(&mut sleeper, Some(Duration::ZERO), &|| false).unwrap();
        assert!(ended.is_none());
        let ended = run_capped(
            &mut Command::new("true"),
            Some(Duration::from_secs(60)),
            &|| false,
        )
        .unwrap();
        assert!(ended.is_some_and(|s| s.success()));
    }

    // Defect caught: Ctrl+C ignored by a run, capped or not, whose process
    // group the terminal's SIGINT does not reach, or taken as that target's
    // failure alone, so `--all` goes on to the next target; or the group left
    // running after it.
    #[test]
    fn an_interrupted_run_is_stopped_with_its_children_and_fails()
    {
        for (name, cap) in [
            ("capped", Some(Duration::from_secs(60))),
            ("uncapped", None),
        ]
        {
            let dir =
                std::env::temp_dir().join(format!("xtask-fuzz-int-{name}-{}", std::process::id()));
            // A failed earlier run of the same pid left its files.
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let pid_file = dir.join("pid");
            // Interrupted once the grandchild has written its pid.
            let interrupted = || fs::read_to_string(&pid_file).is_ok_and(|s| s.ends_with('\n'));
            let error = run_capped(&mut parent_of_a_sleeper(&pid_file), cap, &interrupted)
                .expect_err("an interrupted run fails");
            assert!(error.to_string().contains("interrupted"), "{name}: {error}");
            let pid = fs::read_to_string(&pid_file).unwrap();
            sent_sigkill(pid.trim()).unwrap_or_else(|state| {
                panic!("{name}: the child of the interrupted run was not killed: {state}")
            });
            assert!(
                !dir.join("ended").exists(),
                "{name}: the interrupted run ended on its own"
            );
            fs::remove_dir_all(&dir).unwrap();
        }
        let ended = run_capped(&mut Command::new("true"), None, &|| false).unwrap();
        assert!(ended.is_some_and(|s| s.success()));
    }

    fn sh(script: &str) -> Command
    {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        command
    }

    // Defect caught: a target named twice run twice, a name that is no target
    // run as nothing, or `--all` running a planted target.
    #[test]
    fn the_named_targets_run_once_each_and_all_skips_the_planted_ones()
    {
        let names = ["gpt", "fat", "planted-overflow"].map(String::from);
        let mut args = args();
        args.target = ["fat", "gpt", "fat"].map(String::from).to_vec();
        assert_eq!(selected(&names, &args).unwrap(), ["fat", "gpt"]);
        args.target = vec!["nope".into()];
        selected(&names, &args).unwrap_err();
        args.target = Vec::new();
        args.all = true;
        assert_eq!(selected(&names, &args).unwrap(), ["gpt", "fat"]);
    }

    // Defect caught: a target that found a failing input, ran past its cap or
    // failed otherwise passed over, or one target's failure hiding another's.
    #[test]
    fn the_judgement_names_every_target_that_did_not_pass()
    {
        let status = |script: &str| sh(script).status().unwrap();
        let ended = vec![
            ("ok".to_owned(), Some(status("exit 0"))),
            (
                "found".to_owned(),
                Some(status(&format!("exit {EXIT_FAILED}"))),
            ),
            ("slow".to_owned(), None),
            ("broke".to_owned(), Some(status("exit 3"))),
        ];
        let error = judge(&ended, Some(Duration::from_secs(9)), None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("failed: broke (exit status: 3)"), "{error}");
        assert!(error.contains("failing input: found "), "{error}");
        assert!(error.contains("over the 9 s cap: slow"), "{error}");
        judge(&ended[..1], None, None).unwrap();
    }

    // Defect caught: runs side by side exceeding the job count, one's output
    // lost or interleaved with another's, its status misreported, or a run
    // past its cap left running.
    #[test]
    fn runs_side_by_side_keep_their_outputs_and_statuses_apart()
    {
        let dir = std::env::temp_dir().join(format!("xtask-fuzz-par-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let run = |name: &str, script: &str| Run {
            name: name.to_owned(),
            command: sh(script),
            log: dir.join(format!("{name}.log")),
        };
        let counter = dir.join("live");
        let gate = format!(
            "echo x >> {0}; n=$(wc -l < {0}); [ \"$n\" -le 2 ] || exit 9;",
            counter.display()
        );
        let runs = vec![
            run(
                "a",
                &format!(
                    "{gate} echo from-a; sleep 0.3; sed -i 1d {}",
                    counter.display()
                ),
            ),
            run(
                "b",
                &format!(
                    "{gate} echo from-b >&2; sed -i 1d {}; exit 4",
                    counter.display()
                ),
            ),
            run(
                "c",
                &format!("{gate} sed -i 1d {}; echo from-c", counter.display()),
            ),
            run("d", "sleep 30"),
        ];
        let ended =
            run_parallel(runs, 2, Some(Duration::from_secs(2)), &|| false, &|_, _| {}).unwrap();
        let get = |name: &str| ended.iter().find(|(n, _)| n == name).unwrap().1;
        assert_eq!(get("a").unwrap().code(), Some(0));
        assert_eq!(get("b").unwrap().code(), Some(4));
        assert_eq!(get("c").unwrap().code(), Some(0));
        assert_eq!(get("d"), None);
        assert_eq!(fs::read_to_string(dir.join("b.log")).unwrap(), "from-b\n");
        assert_eq!(fs::read_to_string(dir.join("a.log")).unwrap(), "from-a\n");
        let _ = fs::remove_dir_all(&dir);
    }

    // Defect caught: Ctrl+C during runs side by side leaving them running, or
    // losing the failure of one that had ended.
    #[test]
    fn an_interrupt_kills_every_run_side_by_side()
    {
        let dir = std::env::temp_dir().join(format!("xtask-fuzz-par-int-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let start = Instant::now();
        let runs = [("failed", "exit 1"), ("a", "sleep 30"), ("b", "sleep 30")]
            .map(|(name, script)| Run {
                name: name.to_owned(),
                command: sh(script),
                log: dir.join(format!("{name}.log")),
            })
            .into_iter()
            .collect::<Vec<Run>>();
        let ended = std::cell::RefCell::new(Vec::new());
        let on_end = |name: &str, status: Option<ExitStatus>| {
            ended
                .borrow_mut()
                .push((name.to_owned(), status.and_then(|s| s.code())));
        };
        // Once the failed one has ended.
        let interrupted = || !ended.borrow().is_empty();
        let error = run_parallel(runs, 2, None, &interrupted, &on_end).unwrap_err();
        assert!(error.to_string().contains("interrupted"));
        assert_eq!(*ended.borrow(), [("failed".to_owned(), Some(1))]);
        assert!(start.elapsed() < Duration::from_secs(10));
        let _ = fs::remove_dir_all(&dir);
    }

    // Defect caught: a run side by side left running uncapped after the
    // command fails on another run's error.
    #[test]
    fn a_failure_kills_the_runs_side_by_side_under_way()
    {
        let dir = std::env::temp_dir().join(format!("xtask-fuzz-par-fail-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let alive = dir.join("alive");
        let _ = fs::remove_file(&alive);
        let runs = vec![
            Run {
                name: "first".to_owned(),
                command: sh(&format!("sleep 1; touch {}", alive.display())),
                log: dir.join("first.log"),
            },
            Run {
                name: "second".to_owned(),
                command: sh("true"),
                log: dir.join("missing").join("second.log"),
            },
        ];
        let error = run_parallel(runs, 2, None, &|| false, &|_, _| {}).unwrap_err();
        assert!(error.to_string().contains("creating"), "{error}");
        std::thread::sleep(Duration::from_millis(1500));
        assert!(!alive.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
