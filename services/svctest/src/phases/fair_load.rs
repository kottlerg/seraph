// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/fair_load.rs

//! Core-service calls under fair-class load: a probe's calls to timed (the
//! wall clock, `GET_WALL_TIME`) and to logd (a log write) with no load, then
//! under three loads at the default fair level: [`LOAD_THREADS`] CPU-bound
//! threads of svctest itself, then, in a child of svctest, as many threads
//! that call logd in a loop, and both. The probe runs pinned to the last CPU,
//! [`SPINNERS_ON_PROBE_CPU`] of the CPU-bound threads pinned beside it and
//! the rest spread over the other CPUs, or every one beside it on a machine of
//! one CPU (`svctest_fair_judge::spinner_cpu`).
//!
//! The bound a timed call under the CPU-bound load meets is the one
//! core/kernel/docs/scheduler.md § Service Call Latency derives: timed's
//! request work, two switches and the RT work on the two CPUs, tens of
//! microseconds, and the bound's D term, the turns of the spinners pinned
//! beside the probe that fall due while the call waits, at most one turn of
//! each. They fall due only when fair work their due points do not count runs
//! on the probe's CPU, such as a thread passed there that runs on, so D meets
//! few calls. The phase checks the bound with margins for the host, which the
//! kernel does not bound: nine calls in ten within [`TIMED_BOUND`], each call
//! the kernel delayed past it holding at most a turn and a quarter of each
//! spinner at the probe CPU's tail in spinner time
//! (`svctest_fair_judge::held_bound`), and their median within
//! [`MEDIAN_FACTOR`] times the quiet median; each run logs the median, p90,
//! p99 and slowest call. It
//! judges timed's calls under the CPU-bound load by those margins, and every
//! one of logd's calls under the mixed load outside host stalls against
//! [`LOGD_CALL_BOUND`], taken over at least [`MIN_JUDGED_CALLS`] calls: the
//! bound the same section gives a call to a service with a backlog, derived
//! from this layout's threads and levels. Seven callers in a loop give logd a
//! backlog, and the bound allows for it: logd runs on for at most a turn of
//! each other caller and a slice of its own, and the passes on logd's CPU and
//! the probe's give way to the turns of the threads at those CPUs' tails that
//! fall due meanwhile (the bound's D term), the spinners pinned beside the
//! probe among them, at most one turn of each. The section does not say how
//! often D meets a call, so it bounds each call and not their median: the
//! median and p90 of logd's calls under the mixed load are logged, not
//! judged. Both request paths block only in IPC, the precondition of the
//! bound. logd's calls under the CPU-bound load and every call under the
//! flood are logged and not judged.
//!
//! The spinners pinned beside the probe are the witness that tells a call the
//! kernel delayed from one the host delayed. They count their progress in
//! memory the probe reads around each timed call. The call runs wholly on the
//! probe's CPU, timed passed there and the probe passed back, so they advance
//! over it only when the kernel ran one of them while the call waited; a host
//! that stops the CPU stops them too. A call past [`TIMED_BOUND`] over which
//! they advanced at least one [`MISS_SHARE`]th of the steps their rate over
//! the probe's window gives is a kernel miss, judged by the spinner time it
//! held, its steps at that rate: the kernel's share of its wait, which a host
//! stall that also lengthens the call does not add to. One over which they
//! advanced less is a host stall, left out of the judged calls, and more than
//! [`HOST_STALLS_MAX`] of them fail the phase as host stalls. Each call past
//! [`TIMED_BOUND`] is logged with the witness's figures and its cause
//! (`svctest_fair_judge`).
//!
//! Under the mixed load the spinners are no such witness: logd and its callers
//! are not pinned, so the kernel may run them on the probe's CPU while the
//! spinners wait, or on any other. A watcher at [`STALL_WATCH_LEVEL`], above
//! every fair level, pinned to each CPU, sleeps a millisecond at a time
//! instead. The kernel runs it at each wake whatever fair work its CPU holds,
//! and a sleeper is woken by the tick of the CPU it slept on, so a sleep that
//! took past [`STALL_GAP`] is the host holding that watcher's CPU. A hold of
//! the probe's CPU delays the probe's calls and the ends of its own sleeps
//! between them; a hold of another CPU delays a call whose logd or callers run
//! there. A logd call past [`TIMED_BOUND`] that a stall of any CPU overlaps is
//! left out of the judged calls, whether or not the kernel delayed it too; one
//! no stall overlaps stays. With fewer than [`MIN_JUDGED_CALLS`] calls left,
//! the phase runs the mixed load again and judges the calls of every run
//! together, until that many are left or the probe has had [`JUDGE_RAN_FOR`]
//! outside the stalls that held it over the runs and made fewer than that many
//! calls, judged or left out: that shortfall is the kernel running the probe
//! too little and fails the phase (`svctest_fair_judge`). A hold of another
//! CPU stops the probe only while one of its calls waits on what the hold
//! keeps, so only its part inside the probe's calls counts out of that time.
//! The floor is a liveness check of the probe, which a host stall does not
//! fail: a stall takes calls out of the count, and the next run makes them up.
//!
//! With a watcher on every CPU the stalls could leave the judgement to the few
//! calls they spared, so the calls left out are bounded: at most one in
//! [`LEFT_OUT_SHARE`] of the calls the runs judged together made. Past that,
//! the phase runs the load again as for a shortfall the host stalls caused,
//! and the calls of a later run that no stall met bring the share back under
//! the bound.
//!
//! At most [`MIXED_RUNS`] runs are made, which bounds the boot's length. A
//! host that stalls the CPUs through all of them, so that they leave the probe
//! less than [`JUDGE_RAN_FOR`] to run, leave out of the judgement calls it
//! made, or leave out more than one in [`LEFT_OUT_SHARE`] of them, fails the
//! phase as host stalls, though the
//! phase does not control the host: the phase then judged nothing, and a pass
//! would let the host's scheduling alone pass it. The watchers' attribution
//! also rests on the kernel waking an RT sleeper on time, so a kernel that
//! delayed the watchers' wakes would show its delay as host stalls, and a pass
//! on them could hide the defect the phase is there to catch. The failure is
//! a timing failure in the sense of docs/testing.md § Coverage tiers (When
//! the runs are owed): a boot that ran beside another QEMU and fails this way
//! is run again once with `--alone`, and the re-run's outcome stands.

use std::os::seraph::thread::BuilderExt;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use ipc::IpcMessage;
use ipc::stream_labels::{LEVEL_INFO, STREAM_BYTES, WINDOW_FULL, level_bits};
use svctest_fair_judge::{
    CallRules, CallVerdict, Rate, Run, Shortfall, SlowCause, Span, TimedRules, TimedVerdict,
    WitnessedCall, quantile,
};

use crate::bootstrap::Caps;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: "fair_load",
        run: fair_load_phase,
    }]
}

/// The threads of each kind of load: seven beside the probe fill 4 CPUs
/// twice over.
const LOAD_THREADS: u64 = 7;

/// The CPU-bound threads pinned to the probe's CPU at two CPUs or more, so
/// that a fair thread is always queued there and the witness is always running
/// there between calls. On a machine of one CPU every one is pinned there.
const SPINNERS_ON_PROBE_CPU: u64 = 2;

/// A spinner's work between two increments of its progress count.
const STEP_ITERATIONS: u32 = 1_000;

/// A spinner's steps between two reads of the clock.
const STEPS_PER_BLOCK: u32 = 100;

/// The share, as a divisor, of a slow call's expected witness steps at or
/// above which the call is a kernel miss: a quarter. A call the kernel delays
/// by running a spinner advances the witness at nearly the full rate over the
/// wait; one the host delays advances it by nothing over the stall.
const MISS_SHARE: u64 = 4;

/// The host stalls a run of the CPU-bound load tolerates.
const HOST_STALLS_MAX: usize = 3;

/// The probe's rounds with no load, and at most as many under each load; a
/// round is one call to logd and one to timed.
const PROBE_ROUNDS: usize = 100;

/// The probe's pause after each call.
const GAP: Duration = Duration::from_millis(10);

/// How long a load runs.
const LOAD_FOR: Duration = Duration::from_secs(3);

/// How long a load runs before the probe's first call under it.
const SETTLE: Duration = Duration::from_millis(300);

/// The probe's last call under a load starts this long before the load ends.
const MARGIN: Duration = Duration::from_millis(300);

/// The threshold for nine timed calls in ten under the CPU-bound load, a
/// fifth of the default level's slice: a margin over the derived bound of tens
/// of microseconds for the host preempting a vCPU, not the bound itself. The
/// bound's D term, a spinner's turn, meets few calls in this layout, so nine
/// in ten are clear of it.
const TIMED_BOUND: Duration = Duration::from_millis(2);

/// The bound on the median timed call under the CPU-bound load, as a
/// multiple of the quiet median.
const MEDIAN_FACTOR: u32 = 10;

/// The calls outside host stalls the judgement of logd's calls under the
/// mixed load is taken over at least, so that a probe the kernel ran too
/// little fails rather than pass on a few calls. The probe makes about thirty
/// logd calls under the mixed load on a riscv64 debug boot at 4 CPUs under
/// TCG.
const MIN_JUDGED_CALLS: usize = 10;

/// The time outside host stalls, summed over the runs of the mixed load, in
/// which the probe is to make [`MIN_JUDGED_CALLS`] logd calls: most of one
/// probe window (`LOAD_FOR` less `SETTLE` and `MARGIN`, 2.4 s), in which
/// the probe makes about thirty on a riscv64 debug boot at 4 CPUs under TCG.
/// Fewer calls made, judged or left out, over this much are the kernel's
/// shortfall; fewer over less, or enough made of which the stalls left out
/// too many, are the host's, which another run makes up.
const JUDGE_RAN_FOR: Duration = Duration::from_secs(2);

/// The share, as a divisor, of the logd calls the mixed load's runs made
/// that the stalls may leave out of the judgement: one in two. More left out
/// runs the load again, and fails the phase as host stalls once
/// [`MIXED_RUNS`] are made, so that the stalls of a watcher on every CPU
/// cannot leave the bound to judge only the calls they spared.
const LEFT_OUT_SHARE: usize = 2;

/// The runs of the mixed load the phase makes at most to leave
/// [`MIN_JUDGED_CALLS`] logd calls outside host stalls: about 3.3 s each, so
/// a host that stalls the probe for more than three quarters of every run
/// still ends the phase within 17 s.
const MIXED_RUNS: usize = 5;

/// The slice of the default fair level, the spinners' and the callers', in
/// milliseconds: one tick a level at 1 ms ticks
/// (core/kernel/docs/scheduler.md § Time Slice Policy).
const FAIR_SLICE_MS: u64 = 10;

/// The slice of logd's level, 18 in `shared/ipc`'s `sched_policy`, in
/// milliseconds.
const LOGD_SLICE_MS: u64 = 18;

/// logd's run-on past the probe's request (core/kernel/docs/scheduler.md
/// § Service Call Latency): each tick of it is charged to the turn of a
/// caller logd serves or to logd's own slice, so it is at most a turn of each
/// of the [`LOAD_THREADS`] callers and a slice of logd.
const RUN_ON_MS: u64 = LOAD_THREADS * FAIR_SLICE_MS + LOGD_SLICE_MS;

/// The bound's D term: the turns of the threads at the tail of logd's CPU,
/// and of the probe's when logd runs elsewhere, that fall due while the call
/// waits, at most one turn of each thread queued there. Every load thread is
/// counted, the [`LOAD_THREADS`] spinners and the [`LOAD_THREADS`] callers,
/// so the term holds wherever the kernel places them.
const DUE_TURNS_MS: u64 = 2 * LOAD_THREADS * FAIR_SLICE_MS;

/// The front segment of the probe's CPU ahead of the reply when logd runs
/// on another CPU (§ Service Call Latency, "A caller pinned off the server's
/// CPU"): the threads passed there before the probe, each for at most the
/// rest of its turn, at most the callers and logd.
const FRONT_MS: u64 = RUN_ON_MS;

/// The bound on every logd call under the mixed load outside host stalls:
/// the run-on, the due turns and the front segment ([`RUN_ON_MS`],
/// [`DUE_TURNS_MS`], [`FRONT_MS`], 316 ms), and a quarter more for the
/// terms the bound adds that this layout does not count in turns: the work of
/// the queued requests, under a millisecond, the switches, the RT work on the
/// two CPUs (the stall watchers' wakes there), and host preemptions of either
/// CPU shorter than [`STALL_GAP`], which the stall watchers do not see.
const LOGD_CALL_BOUND: Duration = Duration::from_millis(
    (RUN_ON_MS + DUE_TURNS_MS + FRONT_MS) + (RUN_ON_MS + DUE_TURNS_MS + FRONT_MS) / 4,
);

/// The stall watcher's level: the lowest strict-priority level, above every
/// fair thread, and the top of svctest's band (svctest.svc's `sched_max`).
const STALL_WATCH_LEVEL: u8 = 21;

/// The stall watcher's sleep.
const STALL_WATCH_SLEEP: Duration = Duration::from_millis(1);

/// The length past which one of a stall watcher's sleeps is a host stall of
/// its CPU, whose tick wakes it: half the default level's slice, well past a
/// 1 ms sleep's wake at the next tick and the RT work above the watcher's
/// level.
const STALL_GAP: Duration = Duration::from_millis(5);

/// A load a child of svctest runs: its role, its CPU-bound threads, and its
/// logd callers.
struct Load
{
    role: &'static str,
    spinners: u64,
    callers: u64,
}

/// The flood, which the phase logs, and the callers of the mixed load, whose
/// CPU-bound threads are svctest's own, pinned as under the CPU-bound load so
/// that they are the witness.
const LOADS: [Load; 2] = [FLOOD, MIXED_CALLERS];

const FLOOD: Load = Load {
    role: "fair-load-flood",
    spinners: 0,
    callers: LOAD_THREADS,
};

const MIXED_CALLERS: Load = Load {
    role: "fair-load-mixed",
    spinners: 0,
    callers: LOAD_THREADS,
};

/// One probe's call times, when each logd call started, and for each timed
/// call the witness's steps over it (empty with no witness).
struct Probe
{
    logd: Vec<Duration>,
    logd_at: Vec<Instant>,
    timed: Vec<Duration>,
    witness: Vec<u64>,
}

/// A run of the CPU-bound load: the probe's calls and the witness's rate,
/// and the probe's window (from the end of its settle, where it was to start,
/// to its end), its logd calls and the host stalls the stall watchers saw, the
/// probe CPU's and the other CPUs' in order of their starts, as spans from the
/// load's start (no stall without the watchers).
struct SpinRun
{
    probe: Probe,
    rate: Rate,
    window: Span,
    logd: Vec<Span>,
    stalls: Vec<Span>,
    other_stalls: Vec<Span>,
}

fn fair_load_phase(_: &Caps)
{
    let cpus = syscall::system_info(syscall_abi::SystemInfoType::CpuCount as u64)
        .expect("fair_load: the CPU count");
    let probe_cpu = u32::try_from(cpus.saturating_sub(1)).expect("fair_load: a CPU index");
    let quiet = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                pin_self(probe_cpu);
                probe(Instant::now(), Duration::MAX, None)
            })
            .join()
            .unwrap_or_else(|_| panic!("fair_load: the quiet probe panicked"))
    });
    report("quiet", &quiet);
    let spun = spin_load("fair-load-spin", probe_cpu, None);
    report("fair-load-spin", &spun.probe);
    // The spinner time a kernel miss holds at most: a turn and a quarter of
    // each spinner at the probe CPU's tail, the bound's D term in this layout
    // (25 ms with two, every spinner on a machine of one CPU).
    let held = svctest_fair_judge::held_bound(
        svctest_fair_judge::spinners_beside(LOAD_THREADS, SPINNERS_ON_PROBE_CPU, probe_cpu),
        Duration::from_millis(FAIR_SLICE_MS),
    );
    judge(&spun.probe, spun.rate, quantile(&quiet.timed, 50), held);
    let child = spawn_load(&FLOOD);
    let started = Instant::now();
    let flooded = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                pin_self(probe_cpu);
                std::thread::sleep(SETTLE);
                probe(started, LOAD_FOR.saturating_sub(MARGIN), None)
            })
            .join()
            .unwrap_or_else(|_| panic!("fair_load: the probe under {} panicked", FLOOD.role))
    });
    reap_load(child, &FLOOD);
    report(FLOOD.role, &flooded);
    let mut mixed = Vec::with_capacity(MIXED_RUNS);
    let verdict = loop
    {
        let run = spin_load(MIXED_CALLERS.role, probe_cpu, Some(&MIXED_CALLERS));
        report(MIXED_CALLERS.role, &run.probe);
        mixed.push(run);
        let verdict = judge_runs(&mixed);
        match verdict
        {
            CallVerdict::TooFew {
                judged,
                ran,
                cause: Shortfall::HostStalls,
                ..
            } if mixed.len() < MIXED_RUNS =>
            {
                std::os::seraph::log!(
                    "fair_load: {}: host stalls left judged={judged} logd calls over ran={} us, \
                     running the load again",
                    MIXED_CALLERS.role,
                    ran.as_micros()
                );
            }
            CallVerdict::TooManyLeftOut { left_out, made, .. } if mixed.len() < MIXED_RUNS =>
            {
                std::os::seraph::log!(
                    "fair_load: {}: host stalls left out left_out={left_out} of made={made} logd \
                     calls, running the load again",
                    MIXED_CALLERS.role
                );
            }
            CallVerdict::Judged { .. }
            | CallVerdict::TooFew { .. }
            | CallVerdict::TooManyLeftOut { .. } => break verdict,
        }
    };
    judge_calls("logd", MIXED_CALLERS.role, &mixed, verdict);
}

/// Start a child of svctest that runs `load`.
fn spawn_load(load: &Load) -> std::process::Child
{
    Command::new("/tests/svctest")
        .arg(load.role)
        .spawn()
        .unwrap_or_else(|e| panic!("fair_load: spawning {} failed: {e}", load.role))
}

/// Wait for the child running `load`, and fail the phase unless it succeeded.
fn reap_load(mut child: std::process::Child, load: &Load)
{
    let exit = child
        .wait()
        .unwrap_or_else(|e| panic!("fair_load: waiting for {} failed: {e}", load.role));
    assert!(exit.success(), "fair_load: {} exited {exit}", load.role);
}

/// Run the CPU-bound load in svctest's own threads for [`LOAD_FOR`], with
/// the spinners `svctest_fair_judge::spinner_cpu` pins to `probe_cpu` as the
/// witness ([`SPINNERS_ON_PROBE_CPU`] of them, or every one on a machine of
/// one CPU) and the rest spread over the other CPUs, beside the child running
/// `callers` when given, with a stall watcher pinned to each CPU, and the
/// probe pinned to `probe_cpu`, the last; log what the spinners and the
/// watchers did under `what`, and return the run.
fn spin_load(what: &str, probe_cpu: u32, callers: Option<&Load>) -> SpinRun
{
    let witness = AtomicU64::new(0);
    let child = callers.map(spawn_load);
    let started = Instant::now();
    let watchers = callers.map_or_else(Vec::new, |_| start_watchers(probe_cpu, started));
    let ((calls, rate, from), blocks) = std::thread::scope(|scope| {
        let spinners: Vec<_> = (0..LOAD_THREADS)
            .map(|n| {
                let cpu = svctest_fair_judge::spinner_cpu(n, SPINNERS_ON_PROBE_CPU, probe_cpu);
                let counts = (cpu == probe_cpu).then_some(&witness);
                scope.spawn(move || {
                    pin_self(cpu);
                    spin(started, counts)
                })
            })
            .collect();
        let probing = scope.spawn(|| {
            pin_self(probe_cpu);
            std::thread::sleep(SETTLE);
            let from = Instant::now();
            let first = witness.load(Ordering::Relaxed);
            let calls = probe(started, LOAD_FOR.saturating_sub(MARGIN), Some(&witness));
            let rate = Rate {
                steps: witness.load(Ordering::Relaxed).saturating_sub(first),
                over: from.elapsed(),
            };
            (calls, rate, from)
        });
        let probed = probing
            .join()
            .unwrap_or_else(|_| panic!("fair_load: the probe under {what} panicked"));
        let blocks = spinners
            .into_iter()
            .map(|h| h.join().unwrap_or(0))
            .fold(0u64, u64::saturating_add);
        (probed, blocks)
    });
    let (stalls, other_stalls) = join_watchers(watchers, what);
    if let (Some(child), Some(load)) = (child, callers)
    {
        reap_load(child, load);
    }
    let beside =
        svctest_fair_judge::spinners_beside(LOAD_THREADS, SPINNERS_ON_PROBE_CPU, probe_cpu);
    std::os::seraph::log!(
        "fair_load: {what}: spin load, spinners={LOAD_THREADS} blocks={blocks} \
         probe_cpu={probe_cpu} probe_cpu_spinners={beside} witness_steps={} \
         took={} us",
        rate.steps,
        rate.over.as_micros()
    );
    let since = |at: Instant| at.saturating_duration_since(started);
    // The window opens where the probe was to start, at the end of its
    // settle, so a probe the kernel or the host kept from starting has that
    // time inside its window, where the judgement weighs it.
    let opened = SETTLE.min(since(from));
    let window = Span {
        at: opened,
        took: since(from).saturating_add(rate.over).saturating_sub(opened),
    };
    if callers.is_some()
    {
        std::os::seraph::log!(
            "fair_load: {what}: stall watch, stalls={} stalled={} us other_stalls={} \
             other_stalled={} us window={} us late={} us",
            stalls.len(),
            svctest_fair_judge::stalled_within(&stalls, window).as_micros(),
            other_stalls.len(),
            svctest_fair_judge::stalled_within(&other_stalls, window).as_micros(),
            window.took.as_micros(),
            since(from).saturating_sub(opened).as_micros()
        );
    }
    let logd = calls
        .logd_at
        .iter()
        .zip(&calls.logd)
        .map(|(&at, &took)| Span {
            at: since(at),
            took,
        })
        .collect();
    SpinRun {
        probe: calls,
        rate,
        window,
        logd,
        stalls,
        other_stalls,
    }
}

/// Start a stall watcher on each CPU up to `probe_cpu`, the last, so that a
/// hold of whichever CPU logd or a caller runs on is seen; each watches from
/// `started`.
fn start_watchers(probe_cpu: u32, started: Instant) -> Vec<JoinHandle<Vec<Span>>>
{
    (0..=probe_cpu)
        .map(|cpu| {
            std::thread::Builder::new()
                .spawn_at_priority(STALL_WATCH_LEVEL, move || watch_stalls(cpu, started))
                .unwrap_or_else(|e| {
                    panic!("fair_load: spawning the stall watcher of CPU {cpu} failed: {e}")
                })
        })
        .collect()
}

/// Wait for the stall watchers [`start_watchers`] started under `what`, and
/// return the stalls of the probe's CPU, the last watcher's, and those of the
/// other CPUs in order of their starts.
fn join_watchers(watchers: Vec<JoinHandle<Vec<Span>>>, what: &str) -> (Vec<Span>, Vec<Span>)
{
    let mut watched: Vec<Vec<Span>> = watchers
        .into_iter()
        .map(|h| {
            h.join()
                .unwrap_or_else(|_| panic!("fair_load: a stall watcher under {what} panicked"))
        })
        .collect();
    let stalls = watched.pop().unwrap_or_default();
    let mut other_stalls: Vec<Span> = watched.into_iter().flatten().collect();
    other_stalls.sort_unstable_by_key(|stall| stall.at);
    (stalls, other_stalls)
}

/// The stall watcher: pinned to `cpu`, sleep [`STALL_WATCH_SLEEP`] at a
/// time until [`LOAD_FOR`] has passed since `started`, and return each sleep
/// that took past [`STALL_GAP`], as a span from `started`.
fn watch_stalls(cpu: u32, started: Instant) -> Vec<Span>
{
    pin_self(cpu);
    let mut stalls = Vec::new();
    while started.elapsed() < LOAD_FOR
    {
        let at = Instant::now();
        std::thread::sleep(STALL_WATCH_SLEEP);
        let took = at.elapsed();
        if took > STALL_GAP
        {
            stalls.push(Span {
                at: at.saturating_duration_since(started),
                took,
            });
        }
    }
    stalls
}

/// Pin the calling thread to `cpu` and yield, so it runs there from now on.
fn pin_self(cpu: u32)
{
    let cap = std::os::seraph::thread::current_thread_cap();
    syscall::thread_set_affinity(cap, cpu)
        .unwrap_or_else(|e| panic!("fair_load: pinning a thread to CPU {cpu} failed ({e})"));
    std::thread::yield_now();
}

/// Fail the phase unless the timed calls under the CPU-bound load meet the
/// bound's margins, judged under the witness's `rate`
/// (`svctest_fair_judge::judge_timed`): at most [`HOST_STALLS_MAX`] host
/// stalls, left out; nine in ten of the rest at most [`TIMED_BOUND`]; each
/// kernel miss holding at most `held` of spinner time; and their
/// median at most [`MEDIAN_FACTOR`] times `quiet_median`. Each call past
/// [`TIMED_BOUND`] is logged with the witness's steps over it and the steps
/// the rate gives it.
fn judge(probe: &Probe, rate: Rate, quiet_median: Duration, held: Duration)
{
    let calls: Vec<WitnessedCall> = probe
        .timed
        .iter()
        .zip(&probe.witness)
        .map(|(&took, &advanced)| WitnessedCall { took, advanced })
        .collect();
    let rules = TimedRules {
        slow: TIMED_BOUND,
        miss_share: MISS_SHARE,
        held,
        median: quiet_median.saturating_mul(MEDIAN_FACTOR),
        stalls_max: HOST_STALLS_MAX,
    };
    for slow in svctest_fair_judge::slow_calls(&calls, rate, &rules)
    {
        std::os::seraph::log!(
            "fair_load: timed call took {} us, advanced={} expected={} cause={}",
            slow.took.as_micros(),
            slow.advanced,
            slow.expected,
            match slow.cause
            {
                SlowCause::KernelMiss => "a kernel miss",
                SlowCause::HostStall => "a host stall",
            }
        );
    }
    match svctest_fair_judge::judge_timed(&calls, rate, &rules)
    {
        TimedVerdict::Within { .. } => (),
        TimedVerdict::WitnessStill => panic!(
            "fair_load: the witness took no step under the CPU-bound load over {} us",
            rate.over.as_micros()
        ),
        TimedVerdict::TooManyStalls { stalls } => panic!(
            "fair_load: {stalls} timed calls under the CPU-bound load were host stalls, past \
             {HOST_STALLS_MAX}"
        ),
        TimedVerdict::NoneJudged => panic!("fair_load: no timed call under the CPU-bound load"),
        TimedVerdict::P90Past { p90 } => panic!(
            "fair_load: the p90 timed call under the CPU-bound load took {} us, past {} us",
            p90.as_micros(),
            TIMED_BOUND.as_micros()
        ),
        TimedVerdict::HeldPast { took, held: ran } => panic!(
            "fair_load: a timed call under the CPU-bound load took {} us and held {} us of \
             spinner time, past {} us",
            took.as_micros(),
            ran.as_micros(),
            held.as_micros()
        ),
        TimedVerdict::MedianPast { median } => panic!(
            "fair_load: the median timed call under the CPU-bound load took {} us, past \
             {MEDIAN_FACTOR} times the quiet median of {} us",
            median.as_micros(),
            quiet_median.as_micros()
        ),
    }
}

/// The judgement of the logd calls of the mixed load's `runs` together
/// against [`LOGD_CALL_BOUND`], those past [`TIMED_BOUND`] that a host stall
/// of their run, of any CPU, overlaps left out, at most one in
/// [`LEFT_OUT_SHARE`].
fn judge_runs(runs: &[SpinRun]) -> CallVerdict
{
    let rules = CallRules {
        bound: LOGD_CALL_BOUND,
        min_calls: MIN_JUDGED_CALLS,
        slow: TIMED_BOUND,
        ran_for: JUDGE_RAN_FOR,
        left_out_share: LEFT_OUT_SHARE,
    };
    let runs: Vec<Run<'_>> = runs
        .iter()
        .map(|run| Run {
            calls: &run.logd,
            stalls: &run.stalls,
            other_stalls: &run.other_stalls,
            window: run.window,
        })
        .collect();
    svctest_fair_judge::judge_calls(&runs, &rules)
}

/// Fail the phase unless `verdict`, the judgement of the calls to `service`
/// under the load `what` over `runs`, found every judged call at most
/// [`LOGD_CALL_BOUND`], over at least [`MIN_JUDGED_CALLS`] calls, with at
/// most one in [`LEFT_OUT_SHARE`] left out. A shortfall of calls, or too many
/// left out, fails it whatever its cause, once the runs are spent for one the
/// host stalls caused (the module documentation says why).
fn judge_calls(service: &str, what: &str, runs: &[SpinRun], verdict: CallVerdict)
{
    let window = runs
        .iter()
        .map(|run| run.window.took)
        .fold(Duration::ZERO, Duration::saturating_add);
    let made = runs.len();
    let calls = runs
        .iter()
        .map(|run| run.logd.len())
        .fold(0, usize::saturating_add);
    match verdict
    {
        CallVerdict::Judged {
            slowest,
            judged,
            within,
        } =>
        {
            std::os::seraph::log!(
                "fair_load: {what}: {service} judged={judged} left_out={} runs={made} \
                 slowest={} us bound={} us",
                calls.saturating_sub(judged),
                slowest.as_micros(),
                LOGD_CALL_BOUND.as_micros()
            );
            assert!(
                within,
                "fair_load: a {service} call under {what} took {} us, past {} us",
                slowest.as_micros(),
                LOGD_CALL_BOUND.as_micros()
            );
        }
        CallVerdict::TooFew {
            judged,
            ran,
            stalled,
            cause: Shortfall::HostStalls,
        } => panic!(
            "fair_load: too few {service} calls under {what} outside host stalls over {made} \
             runs, judged={judged} min={MIN_JUDGED_CALLS} ran={} us stalled={} us window={} us",
            ran.as_micros(),
            stalled.as_micros(),
            window.as_micros()
        ),
        CallVerdict::TooFew {
            judged,
            ran,
            cause: Shortfall::Kernel,
            ..
        } => panic!(
            "fair_load: too few {service} calls under {what} to judge over {made} runs, \
             judged={judged} min={MIN_JUDGED_CALLS} ran={} us window={} us",
            ran.as_micros(),
            window.as_micros()
        ),
        CallVerdict::TooManyLeftOut {
            judged, left_out, ..
        } => panic!(
            "fair_load: host stalls left out too many {service} calls under {what} over {made} \
             runs, left_out={left_out} of calls={calls}, past one in {LEFT_OUT_SHARE}, \
             judged={judged} window={} us",
            window.as_micros()
        ),
    }
}

fn report(what: &str, probe: &Probe)
{
    for (service, took) in [("timed", &probe.timed), ("logd", &probe.logd)]
    {
        std::os::seraph::log!(
            "fair_load: {what}: {service} calls={} median={} us p90={} us p99={} us slowest={} us",
            took.len(),
            quantile(took, 50).as_micros(),
            quantile(took, 90).as_micros(),
            quantile(took, 99).as_micros(),
            quantile(took, 100).as_micros()
        );
    }
}

/// Up to [`PROBE_ROUNDS`] rounds, each a logd call and a timed call, each
/// followed by [`GAP`], until `window` has passed since `from`; with a
/// `witness`, its steps over each timed call.
fn probe(from: Instant, window: Duration, witness: Option<&AtomicU64>) -> Probe
{
    let steps = || witness.map_or(0, |w| w.load(Ordering::Relaxed));
    let cap = std::os::seraph::log::acquire();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut out = Probe {
        logd: Vec::with_capacity(PROBE_ROUNDS),
        logd_at: Vec::with_capacity(PROBE_ROUNDS),
        timed: Vec::with_capacity(PROBE_ROUNDS),
        witness: Vec::with_capacity(PROBE_ROUNDS),
    };
    // The first read resolves timed's capability; every later one is one call.
    let _ = SystemTime::now();
    let line = b"fair_load probe\n";
    let label = STREAM_BYTES | ((line.len() as u64) << 16) | level_bits(LEVEL_INFO);
    let msg = IpcMessage::builder(label).bytes(0, line).build();
    for n in 0..PROBE_ROUNDS
    {
        if from.elapsed() >= window
        {
            break;
        }
        let at = Instant::now();
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call_timeout(cap, &msg, ipc_buf, log::LOG_CALL_TIMEOUT_MS) }
            .unwrap_or_else(|e| panic!("fair_load: logd call {n} not answered ({e})"));
        out.logd.push(at.elapsed());
        out.logd_at.push(at);
        if reply.label == WINDOW_FULL
        {
            std::thread::sleep(Duration::from_millis(reply.word(0)));
        }
        std::thread::sleep(GAP);
        let before = steps();
        let at = Instant::now();
        let _ = std::hint::black_box(SystemTime::now());
        out.timed.push(at.elapsed());
        if witness.is_some()
        {
            out.witness.push(steps().saturating_sub(before));
        }
        std::thread::sleep(GAP);
    }
    out
}

/// Child mode: run the load `role` names, if it names one.
pub fn reentry_main(role: &str)
{
    if let Some(load) = LOADS.iter().find(|load| load.role == role)
    {
        run_load(load);
    }
}

/// Run `load`'s threads for [`LOAD_FOR`], log what they did, and exit.
fn run_load(load: &Load) -> !
{
    let started = Instant::now();
    let (blocks, calls) = std::thread::scope(|scope| {
        let spinners: Vec<_> = (0..load.spinners)
            .map(|_| scope.spawn(move || spin(started, None)))
            .collect();
        let callers: Vec<_> = (0..load.callers)
            .map(|_| scope.spawn(move || call_logd(started)))
            .collect();
        let blocks = spinners
            .into_iter()
            .map(|h| h.join().unwrap_or(0))
            .fold(0u64, u64::saturating_add);
        let calls = callers
            .into_iter()
            .map(|h| h.join().unwrap_or(0))
            .fold(0u64, u64::saturating_add);
        (blocks, calls)
    });
    std::os::seraph::log!(
        "fair_load: {}: spinners={} blocks={blocks} callers={} calls={calls}",
        load.role,
        load.spinners,
        load.callers
    );
    std::process::exit(0);
}

/// Spin until the load ends, adding each step to `witness` if given;
/// returns the blocks of work done.
fn spin(started: Instant, witness: Option<&AtomicU64>) -> u64
{
    let mut blocks = 0u64;
    let mut x = 1u64;
    while started.elapsed() < LOAD_FOR
    {
        for _ in 0..STEPS_PER_BLOCK
        {
            for _ in 0..STEP_ITERATIONS
            {
                x = std::hint::black_box(x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1));
            }
            if let Some(w) = witness
            {
                w.fetch_add(1, Ordering::Relaxed);
            }
        }
        blocks = blocks.saturating_add(1);
    }
    blocks
}

/// Call logd in a loop until the load ends; returns the calls answered.
fn call_logd(started: Instant) -> u64
{
    let cap = std::os::seraph::log::acquire();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let line = b"fair_load flood\n";
    let label = STREAM_BYTES | ((line.len() as u64) << 16) | level_bits(LEVEL_INFO);
    let msg = IpcMessage::builder(label).bytes(0, line).build();
    let mut calls = 0u64;
    while started.elapsed() < LOAD_FOR
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        if unsafe { ipc::ipc_call_timeout(cap, &msg, ipc_buf, log::LOG_CALL_TIMEOUT_MS) }.is_ok()
        {
            calls = calls.saturating_add(1);
        }
    }
    calls
}
