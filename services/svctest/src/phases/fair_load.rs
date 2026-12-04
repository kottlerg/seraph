// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/fair_load.rs

//! Core-service calls under fair-class load: a probe's calls to timed (the
//! wall clock, `GET_WALL_TIME`) and to logd (a log write) with no load, then
//! under three loads at the default fair level: [`LOAD_THREADS`] CPU-bound
//! threads of svctest itself, then, in a child of svctest, as many threads
//! that call logd in a loop, and both. The probe runs pinned to the last CPU,
//! [`SPINNERS_ON_PROBE_CPU`] of the CPU-bound threads pinned beside it and
//! the rest spread over the other CPUs.
//!
//! The bound a timed call under the CPU-bound load meets is the one
//! core/kernel/docs/scheduler.md § Service Call Latency derives: timed's
//! request work, two switches and the RT work on the two CPUs, tens of
//! microseconds. The phase checks it with margins for the host, which the
//! kernel does not bound: nine calls in ten within [`TIMED_BOUND`], every one
//! within [`SLOWEST_BOUND`], and their median within [`MEDIAN_FACTOR`] times
//! the quiet median; each run logs the median, p90, p99 and slowest call. It
//! judges timed's calls under the CPU-bound load by those margins, and logd's
//! under the mixed load by their median alone, within [`MEDIAN_FACTOR`] times
//! the quiet median and never under [`TIMED_BOUND`], taken over at least
//! [`MIN_MEDIAN_CALLS`] calls outside host stalls. Seven callers in a loop
//! give logd a backlog that the bound allows for (the queued requests' work,
//! and a slice of logd), several milliseconds for some calls on both
//! architectures and as much under the flood, which runs no spinner. The
//! median still tells the kernel delaying the reply on the probe's CPU, which
//! two spinner slices make about 20 ms at nearly every call, from that
//! backlog. Both request paths block only in IPC, the precondition of the
//! bound. logd's calls under the CPU-bound load, every call under the flood,
//! and the tail of logd's calls under the mixed load are logged and not
//! judged.
//!
//! The spinners pinned beside the probe are the witness that tells a call the
//! kernel delayed from one the host delayed. They count their progress in
//! memory the probe reads around each timed call. By the bound, no fair thread
//! but the pair runs on the probe's CPU during the call, so they advance only
//! when the kernel ran one of them while the call waited; a host that stops
//! the CPU stops them too. A call past [`TIMED_BOUND`] over which they
//! advanced at least one [`MISS_SHARE`]th of the steps their rate over the
//! probe's window gives is a kernel miss and is judged; one over which they
//! advanced less is a host stall, logged with its figures and left out of the
//! judged calls, and more than [`HOST_STALLS_MAX`] of them fail the phase as
//! host stalls.
//!
//! Under the mixed load the spinners are no such witness: logd and its
//! callers are not pinned, so the kernel may run them on the probe's CPU while
//! the spinners wait. A watcher at [`STALL_WATCH_LEVEL`], above every fair
//! level, pinned to the probe's CPU, sleeps a millisecond at a time instead.
//! The kernel runs it at each wake whatever fair work the CPU holds, and only
//! CPU 0's tick wakes a sleeper, so a sleep that took past [`STALL_GAP`] is the
//! host holding the probe's CPU or CPU 0. Either hold delays the probe's
//! calls: CPU 0's tick also ends the probe's own sleeps between calls, and
//! logd and its callers may run on CPU 0. A logd call past [`TIMED_BOUND`]
//! that such a stall overlaps is left out of the median, whether or not the
//! kernel delayed it too; one no stall overlaps stays. With fewer than
//! [`MIN_MEDIAN_CALLS`] calls left, the phase fails without a median, as host
//! stalls when the stalls left the probe less than one round to run or its
//! calls over the time outside the stalls come at a rate that gives that many
//! over its whole window, and as the kernel running the probe too little
//! otherwise (`svctest_fair_judge`).
//!
//! A shortfall the host stalls caused fails the boot as well, though the
//! phase does not control the host: the phase then judged nothing, and a pass
//! would let the host's scheduling alone pass it. The watcher's attribution
//! also rests on the kernel waking an RT sleeper on time, so a kernel that
//! delayed the watcher's wakes would show its delay as host stalls, and a pass
//! on them could hide the defect the phase is there to catch. The failure is
//! a timing failure in the sense of docs/testing.md § Coverage tiers (When
//! the runs are owed): a boot that ran beside another QEMU and fails this way
//! is run again once with `--alone`, and the re-run's outcome stands.

use std::os::seraph::thread::BuilderExt;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use ipc::IpcMessage;
use ipc::stream_labels::{LEVEL_INFO, STREAM_BYTES, WINDOW_FULL, level_bits};
use svctest_fair_judge::{MedianRules, MedianVerdict, Shortfall, Span, quantile};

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

/// The CPU-bound threads pinned to the probe's CPU, so that a fair thread is
/// always queued there and the witness is always running there between calls.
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
/// of microseconds for the host preempting a vCPU, not the bound itself.
const TIMED_BOUND: Duration = Duration::from_millis(2);

/// The threshold for every timed call under the CPU-bound load, half the
/// default level's slice: a margin, not the bound. A call that waited out a
/// spinner's slice, the delay the bound removes, still fails it, while one
/// call the host delays past [`TIMED_BOUND`] (2.8 ms once on riscv64 under
/// TCG in CI) does not.
const SLOWEST_BOUND: Duration = Duration::from_millis(5);

/// The bound on the median timed call under the CPU-bound load, as a
/// multiple of the quiet median.
const MEDIAN_FACTOR: u32 = 10;

/// The calls outside host stalls a median under a load is taken over at
/// least: the median of ten is past its bound only when five calls are. The
/// probe makes about thirty logd calls under the mixed load on a riscv64 debug
/// boot at 4 CPUs under TCG.
const MIN_MEDIAN_CALLS: usize = 10;

/// The stall watcher's level: the lowest strict-priority level, above every
/// fair thread, and the top of svctest's band (svctest.svc's `sched_max`).
const STALL_WATCH_LEVEL: u8 = 21;

/// The stall watcher's sleep.
const STALL_WATCH_SLEEP: Duration = Duration::from_millis(1);

/// The length past which one of the stall watcher's sleeps is a host stall
/// of its CPU or of CPU 0, whose tick wakes it: half the default level's
/// slice, well past a 1 ms sleep's wake at the next tick and the RT work above
/// the watcher's level.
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

/// The witness's rate over a probe's window: its steps, and the window.
struct Rate
{
    steps: u64,
    over: Duration,
}

/// A run of the CPU-bound load: the probe's calls and the witness's rate,
/// and the probe's window (from the end of its settle, where it was to start,
/// to its end), its logd calls and the host stalls the stall watcher saw, as
/// spans from the load's start (no stall without the watcher).
struct SpinRun
{
    probe: Probe,
    rate: Rate,
    window: Span,
    logd: Vec<Span>,
    stalls: Vec<Span>,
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
    let spun = spin_load("fair-load-spin", probe_cpu, cpus, None);
    report("fair-load-spin", &spun.probe);
    judge(&spun.probe, &spun.rate, quantile(&quiet.timed, 50));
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
    let mixed = spin_load(MIXED_CALLERS.role, probe_cpu, cpus, Some(&MIXED_CALLERS));
    report(MIXED_CALLERS.role, &mixed.probe);
    judge_median(
        "logd",
        MIXED_CALLERS.role,
        &mixed,
        quantile(&quiet.logd, 50),
    );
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
/// [`SPINNERS_ON_PROBE_CPU`] spinners pinned to `probe_cpu` as the witness
/// and the rest spread over the other CPUs, beside the child running
/// `callers` when given, with the stall watcher, and the probe pinned to
/// `probe_cpu`; log what the spinners and the watcher did under `what`, and
/// return the run.
fn spin_load(what: &str, probe_cpu: u32, cpus: u64, callers: Option<&Load>) -> SpinRun
{
    let witness = AtomicU64::new(0);
    let child = callers.map(spawn_load);
    let started = Instant::now();
    let watcher = callers.map(|_| {
        std::thread::Builder::new()
            .spawn_at_priority(STALL_WATCH_LEVEL, move || watch_stalls(probe_cpu, started))
            .unwrap_or_else(|e| panic!("fair_load: spawning the stall watcher failed: {e}"))
    });
    let ((calls, rate, from), blocks) = std::thread::scope(|scope| {
        let spinners: Vec<_> = (0..LOAD_THREADS)
            .map(|n| {
                let cpu = spinner_cpu(n, probe_cpu, cpus);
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
    let stalls = watcher.map_or_else(Vec::new, |h| {
        h.join()
            .unwrap_or_else(|_| panic!("fair_load: the stall watcher under {what} panicked"))
    });
    if let (Some(child), Some(load)) = (child, callers)
    {
        reap_load(child, load);
    }
    std::os::seraph::log!(
        "fair_load: {what}: spin load, spinners={LOAD_THREADS} blocks={blocks} \
         probe_cpu={probe_cpu} probe_cpu_spinners={SPINNERS_ON_PROBE_CPU} witness_steps={} \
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
            "fair_load: {what}: stall watch, stalls={} stalled={} us window={} us late={} us",
            stalls.len(),
            svctest_fair_judge::stalled_within(&stalls, window).as_micros(),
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
    }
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

/// The CPU spinner `n` is pinned to: the first [`SPINNERS_ON_PROBE_CPU`] to
/// `probe_cpu`, the last CPU, and the rest in turn to the CPUs below it, or
/// to `probe_cpu` too on a machine of one CPU.
fn spinner_cpu(n: u64, probe_cpu: u32, cpus: u64) -> u32
{
    let others = cpus.saturating_sub(1);
    if n < SPINNERS_ON_PROBE_CPU || others == 0
    {
        return probe_cpu;
    }
    u32::try_from(
        n.saturating_sub(SPINNERS_ON_PROBE_CPU)
            .checked_rem(others)
            .unwrap_or(0),
    )
    .expect("fair_load: a CPU index")
}

/// Pin the calling thread to `cpu` and yield, so it runs there from now on.
fn pin_self(cpu: u32)
{
    let cap = std::os::seraph::thread::current_thread_cap();
    syscall::thread_set_affinity(cap, cpu)
        .unwrap_or_else(|e| panic!("fair_load: pinning a thread to CPU {cpu} failed ({e})"));
    std::thread::yield_now();
}

/// The steps the witness takes at `rate` over `took`.
fn expected_steps(rate: &Rate, took: Duration) -> u64
{
    let scaled = u128::from(rate.steps).saturating_mul(took.as_micros());
    let steps = scaled.checked_div(rate.over.as_micros()).unwrap_or(scaled);
    u64::try_from(steps).unwrap_or(u64::MAX)
}

/// Fail the phase unless the timed calls under the CPU-bound load, the host
/// stalls left out, meet the bound's margins: nine in ten at most
/// [`TIMED_BOUND`], every one at most [`SLOWEST_BOUND`], and their median
/// at most [`MEDIAN_FACTOR`] times `quiet_median`; and unless at most
/// [`HOST_STALLS_MAX`] calls were host stalls.
fn judge(probe: &Probe, rate: &Rate, quiet_median: Duration)
{
    let mut timed = Vec::with_capacity(probe.timed.len());
    let mut stalls = 0usize;
    for (&took, &advanced) in probe.timed.iter().zip(&probe.witness)
    {
        if took <= TIMED_BOUND
        {
            timed.push(took);
            continue;
        }
        let expected = expected_steps(rate, took);
        let miss = advanced.saturating_mul(MISS_SHARE) >= expected;
        std::os::seraph::log!(
            "fair_load: timed call took {} us, advanced={advanced} expected={expected} cause={}",
            took.as_micros(),
            if miss
            {
                "a kernel miss"
            }
            else
            {
                "a host stall"
            }
        );
        if miss
        {
            timed.push(took);
        }
        else
        {
            stalls = stalls.saturating_add(1);
        }
    }
    assert!(
        stalls <= HOST_STALLS_MAX,
        "fair_load: {stalls} timed calls under the CPU-bound load were host stalls, past \
         {HOST_STALLS_MAX}"
    );
    assert!(
        !timed.is_empty(),
        "fair_load: no timed call under the CPU-bound load"
    );
    let p90 = quantile(&timed, 90);
    assert!(
        p90 <= TIMED_BOUND,
        "fair_load: the p90 timed call under the CPU-bound load took {} us, past {} us",
        p90.as_micros(),
        TIMED_BOUND.as_micros()
    );
    let slowest = quantile(&timed, 100);
    assert!(
        slowest <= SLOWEST_BOUND,
        "fair_load: a timed call under the CPU-bound load took {} us while the witness \
         advanced, past {} us",
        slowest.as_micros(),
        SLOWEST_BOUND.as_micros()
    );
    let median = quantile(&timed, 50);
    assert!(
        median <= quiet_median.saturating_mul(MEDIAN_FACTOR),
        "fair_load: the median timed call under the CPU-bound load took {} us, past {MEDIAN_FACTOR} \
         times the quiet median of {} us",
        median.as_micros(),
        quiet_median.as_micros()
    );
}

/// Fail the phase unless the median of the calls to `service` in `run` under
/// the load `what`, those past [`TIMED_BOUND`] that a host stall overlaps
/// left out, is taken over at least [`MIN_MEDIAN_CALLS`] calls and is at most
/// [`MEDIAN_FACTOR`] times `quiet_median`, or [`TIMED_BOUND`] when that is
/// more. A shortfall of calls fails it whatever its cause, host stalls
/// included (the module documentation says why).
fn judge_median(service: &str, what: &str, run: &SpinRun, quiet_median: Duration)
{
    let bound = quiet_median.saturating_mul(MEDIAN_FACTOR).max(TIMED_BOUND);
    let rules = MedianRules {
        bound,
        min_calls: MIN_MEDIAN_CALLS,
        slow: TIMED_BOUND,
        round: GAP.saturating_mul(2),
    };
    match svctest_fair_judge::judge_median(&run.logd, &run.stalls, run.window, &rules)
    {
        MedianVerdict::Judged { median, within, .. } => assert!(
            within,
            "fair_load: the median {service} call under {what} took {} us, past {} us",
            median.as_micros(),
            bound.as_micros()
        ),
        MedianVerdict::TooFew {
            judged,
            stalled,
            cause: Shortfall::HostStalls,
        } => panic!(
            "fair_load: too few {service} calls under {what} outside host stalls, \
             judged={judged} min={MIN_MEDIAN_CALLS} stalled={} us window={} us",
            stalled.as_micros(),
            run.window.took.as_micros()
        ),
        MedianVerdict::TooFew {
            judged,
            stalled,
            cause: Shortfall::Kernel,
        } => panic!(
            "fair_load: too few {service} calls under {what} for a median, judged={judged} \
             min={MIN_MEDIAN_CALLS} ran={} us window={} us",
            run.window.took.saturating_sub(stalled).as_micros(),
            run.window.took.as_micros()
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
