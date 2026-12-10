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
//! kernel delayed by running a spinner from one it did not. They count their
//! progress in memory the probe reads around each timed call. The call runs
//! wholly on the probe's CPU, timed passed there and the probe passed back, so
//! they advance over it only when the kernel ran one of them while the call
//! waited. A host hold of the probe's CPU stops them as it stops the call, so a
//! call past [`TIMED_BOUND`] over which they advanced, by at least one
//! [`MISS_SHARE`]th of the steps their rate over the probe's window gives the
//! call's time outside the recorded host holds inside it, is a kernel miss,
//! judged by the spinner time it held, its steps at that rate: the kernel's
//! share of its wait, which a host hold that also lengthens the call does not
//! add to. Over a call they advanced less over, the probe's CPU ran neither
//! them nor the call outside those holds. The host may have held it, or the kernel, or
//! strict-priority work. Such a call is a host stall when the host holds of the
//! probe's CPU inside it bring it within [`TIMED_BOUND`]. Host stalls are left
//! out of the judged calls, and more than [`HOST_STALLS_MAX`] of them fail the
//! phase. Any other such call is a guest stall, judged by its length. Each call
//! past [`TIMED_BOUND`] is logged with the witness's figures, the host time
//! inside it, and its cause (`svctest_fair_judge`).
//!
//! The host holds come from the kernel's late-tick record
//! (core/kernel/docs/scheduler.md § Late Ticks). Each run of a load starts a
//! reader at [`RECORD_LEVEL`] on every CPU, pinned there, which reads its CPU's
//! record every [`READ_EVERY`], from before the load starts until the probe's
//! last call has returned. The record holds each tick that entered a tick
//! period or more past its deadline, and the part of that lateness the kernel
//! can prove was the host's:
//!
//! - all of it when the tick interrupted user code away from the PC the CPU
//!   last resumed user mode at;
//! - from the later of the deadline and the halt when the tick interrupted the
//!   idle halt;
//! - none when the tick interrupted the kernel, or user code at that PC.
//!
//! That part is a host hold of the CPU. What the readers see follows from it:
//!
//! - A hold of any CPU, whatever runs there: the probe's, logd's or a
//!   caller's.
//! - Not a hold too short to make a tick a period late, nor the part of a hold
//!   before the deadline of the tick it delayed, at most a period per hold.
//!   The margins of the bounds cover those.
//! - Not a hold that ends while the CPU runs in the kernel, or at the PC it
//!   resumes user mode at: the record counts that lateness as the guest's. A
//!   call such a hold delays stays judged, and past its bound fails the phase.
//!   A boot that ran beside another QEMU and fails this way is run again once
//!   with `--alone` (docs/testing.md § Coverage tiers, When the runs are owed).
//!
//! Guest work makes no host hold, and a call is excused only by time at which
//! the host held every CPU of its path (below), so a call that guest work
//! delays stays in the judgement, but for the limit under TCG below. A ready
//! thread at a higher strict-priority level, such as a driver at
//! `AUX_DRIVER_PRIORITY` writing logd's output, delays no tick, and neither
//! does kernel time with interrupts on. A tick the kernel delayed with
//! interrupts masked is the guest's. This bounds the interrupts-off case: the
//! host part holds no time the guest ran with interrupts masked, apart from the
//! handler of an NMI or SSE event taken in the idle halt, which runs for
//! microseconds. The hardlockup detector
//! and the softlockup watchdog bound the masked spans themselves and fail the
//! run. A record the ring overwrote before its reader reached it is logged, and
//! excuses nothing.
//!
//! A call is excused only by host time that certainly delayed it, but for the
//! limit below (`svctest_fair_judge::path_held`): the time inside it at which the host
//! held every CPU of its path, the CPUs it may run on from its start to its
//! completion. At such an instant no CPU that could advance the call ran guest
//! code, where each record's host part is a hold of its vCPU; at any other
//! instant one may have, and the instant may be guest delay. A timed call runs pinned to the probe's CPU, its whole path. A logd
//! call's path is every CPU: the probe is pinned, but logd is not, and the
//! kernel may serve the call on any CPU (core/kernel/docs/scheduler.md
//! § Service Call Latency). A logd call under the mixed load past
//! [`LOGD_CALL_BOUND`] is therefore excused, and left out of the judged calls,
//! only when the time inside it at which the host held every CPU brings it
//! within the bound. Every other call stays, however much a hold overlaps it.
//!
//! The limit is the record's (core/kernel/docs/scheduler.md § Late Ticks).
//! Under TCG without icount, QEMU's main-loop thread raises every vCPU's timer
//! interrupt, so a hold of that thread delays every vCPU's tick at once, and
//! each record counts the lateness as the host's: the hold reads as a hold of
//! every CPU, and hides a masked span that ended inside it. For its length no
//! CPU can take a tick, so no tick-driven preemption happens, and the part of
//! a call's latency inside it that waited on a tick is the host's. What the
//! rule cannot exclude is guest work that coincides with the hold and needs no
//! tick, such as logd serving other callers' requests ahead of the probe's:
//! that guest time can be excused, at most the hold's length in a call, and
//! the calls so excused count toward [`LEFT_OUT_SHARE`]. The shortfall check
//! can take as much from a window. Under KVM, and under TCG with icount, each
//! vCPU's timer is its own thread's, and the limit does not arise.
//!
//! The rule under-excuses, which is its safe side: a pass never rests on time
//! the guest took, but for the limit above. A hold of the probe's CPU, or of
//! logd's, while another CPU ran the call or guest work ahead of it, excuses
//! nothing, however long, though it may have delayed the call; the phase
//! cannot tell that hold from one beside a call that guest work delayed. A
//! logd call fails the phase when host holds inside it that never cover every
//! CPU at once add up to its excess over the bound: a hold of logd's CPU or of
//! the probe's alone, however long, holds of both at different moments, or
//! several holds of one CPU. The bound is 395 ms against calls of a few
//! milliseconds to about 20 ms on the reference host, so such holds add up to
//! most of the bound inside one call. That failure is a timing failure as
//! below.
//!
//! The calls the holds excuse are therefore bounded: at most one in
//! [`LEFT_OUT_SHARE`] of the calls that the runs judged together made. Past
//! that, the phase runs the load again, as for a shortfall of calls. With
//! fewer than [`MIN_JUDGED_CALLS`] calls left, the phase runs the mixed load
//! again and judges the calls of every run together. It stops when that many
//! are left, or when the probe made fewer than that many calls, judged or left
//! out, over runs in which the kernel's scheduling bound owed it that many:
//! a round per call and a start per run of time outside the holds, the
//! probe's calls and its pauses on logd's word (`svctest_fair_judge`'s
//! `round_bound` and `start_bound`), from the turn of the fair queue on the
//! probe's CPU ([`mixed_turn`]). A thread linked at the tail of its CPU's fair
//! queue runs within two turns and a tick of fair work
//! (core/kernel/docs/scheduler.md § Run Queue Structure, "The bound"), and a
//! round of the probe is two sleeps of [`GAP`], each ended by such a link.
//! That shortfall is the kernel running the probe less than its bound owes,
//! and it fails the phase. At one CPU the turn holds every spinner, every
//! caller and logd, and the bound owes the minimum only over more than one
//! window, so the phase judges two runs or more there. The floor is a
//! liveness check of the probe, which a hold of every CPU does not fail: such
//! a hold takes calls out of the count, and the next run makes them up. A
//! hold of only some CPUs counts as time the probe ran, by the same safe side,
//! so a host that held some CPUs long enough to cut the probe's calls below
//! the floor fails the phase as the kernel's shortfall, a timing failure as
//! below. A hold of QEMU's main loop under TCG without icount is the
//! exception: it counts as a hold of every CPU (above).
//!
//! At most [`MIXED_RUNS`] runs are made, which bounds the boot's length. The
//! phase does not control the host, but a host that holds the CPUs through all
//! of the runs fails it, as a shortfall of time. It does so when the holds
//! leave the probe less time than the bound owes the minimum in, excuse calls
//! it made, or excuse more than one in [`LEFT_OUT_SHARE`] of them. The phase
//! then judged nothing, and a pass would let the host's scheduling alone pass
//! it. The attribution rests on the kernel's classification of each late
//! tick, which gives the guest every tick taken in the kernel, so a kernel
//! that delayed the calls cannot show its delay as host holds, apart from the
//! limits above. The failure is a timing failure in the sense of
//! docs/testing.md § Coverage tiers (When the runs are owed): a boot that ran
//! beside another QEMU and fails this way is run again once with `--alone`,
//! and the re-run's outcome stands.

use std::os::seraph::thread::BuilderExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant, SystemTime};

use ipc::IpcMessage;
use ipc::stream_labels::{LEVEL_INFO, STREAM_BYTES, WINDOW_FULL, level_bits};
use svctest_fair_judge::{
    CallRules, CallVerdict, LateTick, Rate, Run, Shortfall, SlowCause, Span, TimedRules,
    TimedVerdict, WitnessedCall, quantile,
};
use syscall_abi::{LATE_TICKS_LOST, LATE_TICKS_NEXT, LATE_TICKS_SPAN, SyscallError};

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
/// wait; one the host delays advances it by nothing over the hold.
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

/// The calls the host holds do not excuse that the judgement of logd's
/// calls under the mixed load is taken over at least, so that a probe the kernel ran too
/// little fails rather than pass on a few calls. The probe makes about thirty
/// logd calls a run under the mixed load on a riscv64 debug boot at 4 CPUs
/// under TCG, and about six on an x86_64 debug boot at one CPU under KVM.
const MIN_JUDGED_CALLS: usize = 10;

/// The timer tick: the scheduler's slices are counted in ticks of 1 ms
/// (core/kernel/docs/scheduler.md § Time Slice Policy), and a sleep ends at
/// the first tick past its deadline.
const TICK: Duration = Duration::from_millis(1);

/// The share, as a divisor, of the logd calls the mixed load's runs made
/// that the host holds may excuse: one in two. More excused runs the load
/// again, and fails the phase as host holds once [`MIXED_RUNS`] are made, so
/// that a host that held every CPU through most of the calls cannot leave the
/// bound to judge only the calls it spared.
const LEFT_OUT_SHARE: usize = 2;

/// The runs of the mixed load the phase makes at most to leave
/// [`MIN_JUDGED_CALLS`] logd calls the host holds do not excuse: about 3.3 s
/// each, so a host that holds the CPUs for more than three quarters of every
/// run still ends the phase within 17 s.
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

/// The bound on every logd call under the mixed load that the host holds do
/// not excuse: the run-on, the due turns and the front segment
/// ([`RUN_ON_MS`], [`DUE_TURNS_MS`], [`FRONT_MS`], 316 ms), and a quarter
/// more for the terms the bound adds that this layout does not count in
/// turns: the work of the queued requests, under a millisecond, the switches,
/// the RT work on the two CPUs (the record readers' wakes), and the host
/// time the late-tick record does not show, a period at most of each hold. A
/// hold that ends while its CPU runs in the kernel is counted in no term: a
/// call it delays past the bound fails the phase as a timing failure (the
/// module documentation).
const LOGD_CALL_BOUND: Duration = Duration::from_millis(
    (RUN_ON_MS + DUE_TURNS_MS + FRONT_MS) + (RUN_ON_MS + DUE_TURNS_MS + FRONT_MS) / 4,
);

/// The record readers' level: the lowest strict-priority level, above every
/// fair thread, and the top of svctest's band (svctest.svc's `sched_max`), so
/// that the load does not keep a reader from its CPU's record.
const RECORD_LEVEL: u8 = 21;

/// A record reader's sleep between two reads of its CPU's record. A record
/// is a tick at least a period late, and the next tick falls due a period
/// after it enters, so a CPU writes at most one record every two periods, 10
/// in this time against the ring's 32 (`LATE_TICK_RING`): a reader that
/// keeps to it loses none.
const READ_EVERY: Duration = Duration::from_millis(20);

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

/// One probe's call times, when each call started, for each timed call the
/// witness's steps over it (empty with no witness), and the time it paused
/// on logd's `WINDOW_FULL` replies.
struct Probe
{
    logd: Vec<Duration>,
    logd_at: Vec<Instant>,
    timed: Vec<Duration>,
    timed_at: Vec<Instant>,
    witness: Vec<u64>,
    paused: Duration,
}

/// A run of the CPU-bound load: the probe's calls and the witness's rate,
/// and the probe's window (from the end of its settle, where it was to start,
/// to its end), its logd and timed calls, and the host holds of each CPU, by
/// CPU, the probe's last, as spans from the load's start.
struct SpinRun
{
    probe: Probe,
    rate: Rate,
    window: Span,
    logd: Vec<Span>,
    timed: Vec<Span>,
    holds: Vec<Vec<Span>>,
}

impl SpinRun
{
    /// The host holds of the probe's CPU, the last.
    fn probe_holds(&self) -> &[Span]
    {
        self.holds.last().map_or(&[], Vec::as_slice)
    }

    /// The host holds of every CPU, the path of a logd call.
    fn every_cpu(&self) -> Vec<&[Span]>
    {
        self.holds.iter().map(Vec::as_slice).collect()
    }
}

/// What a record reader read of its CPU's late-tick record: the records,
/// and the records the ring overwrote before the reader reached them.
#[derive(Default)]
struct Record
{
    ticks: Vec<LateTick>,
    lost: u64,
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
    judge(&spun, quantile(&quiet.timed, 50), held);
    let turn = mixed_turn(probe_cpu);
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
        let verdict = judge_runs(&mixed, turn);
        match verdict
        {
            CallVerdict::TooFew {
                judged,
                ran,
                host,
                cause: Shortfall::Time,
            } if mixed.len() < MIXED_RUNS =>
            {
                std::os::seraph::log!(
                    "fair_load: {}: judged={judged} logd calls over ran={} us host={} us, short \
                     of the time the bound owes the minimum in, running the load again",
                    MIXED_CALLERS.role,
                    ran.as_micros(),
                    host.as_micros()
                );
            }
            CallVerdict::TooManyLeftOut { left_out, made, .. } if mixed.len() < MIXED_RUNS =>
            {
                std::os::seraph::log!(
                    "fair_load: {}: host holds excused left_out={left_out} of made={made} logd \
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
/// `callers` when given, with a record reader on every CPU, and the probe
/// pinned to `probe_cpu`, the last CPU; log what the spinners and the readers
/// did under `what`, and return the run.
fn spin_load(what: &str, probe_cpu: u32, callers: Option<&Load>) -> SpinRun
{
    let witness = AtomicU64::new(0);
    let readers = start_readers(probe_cpu);
    let child = callers.map(spawn_load);
    // The record's clock is the one `Instant` reads, so a record's deadline
    // less `origin_us` is its offset from `started`, to the microseconds
    // between the two reads.
    let origin_us = syscall::system_info(syscall_abi::SystemInfoType::ElapsedUs as u64)
        .expect("fair_load: the elapsed clock");
    let started = Instant::now();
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
    let holds = join_readers(
        what,
        readers,
        origin_us,
        window,
        since(from).saturating_sub(opened),
    );
    let spans = |at: &[Instant], took: &[Duration]| -> Vec<Span> {
        at.iter()
            .zip(took)
            .map(|(&at, &took)| Span {
                at: since(at),
                took,
            })
            .collect()
    };
    let logd = spans(&calls.logd_at, &calls.logd);
    let timed = spans(&calls.timed_at, &calls.timed);
    SpinRun {
        probe: calls,
        rate,
        window,
        logd,
        timed,
        holds,
    }
}

/// The record readers of a run of a load, one per CPU, and the flag that
/// ends their reads.
struct Readers
{
    handles: Vec<std::thread::JoinHandle<Record>>,
    done: Arc<AtomicBool>,
}

/// Start a record reader ([`read_record`]) on every CPU up to `probe_cpu`,
/// the last, at [`RECORD_LEVEL`], and return once each has set its cursor on
/// its CPU's record, so that the load, started after, runs with every CPU's
/// record read and none of the readers' start inside its time.
fn start_readers(probe_cpu: u32) -> Readers
{
    // Every reader, and this thread.
    let ready = Arc::new(Barrier::new((0..=probe_cpu).count().saturating_add(1)));
    let done = Arc::new(AtomicBool::new(false));
    let handles = (0..=probe_cpu)
        .map(|cpu| {
            let (ready, done) = (Arc::clone(&ready), Arc::clone(&done));
            std::thread::Builder::new()
                .spawn_at_priority(RECORD_LEVEL, move || read_record(cpu, &ready, &done))
                .unwrap_or_else(|e| {
                    panic!("fair_load: spawning the record reader of CPU {cpu} failed: {e}")
                })
        })
        .collect();
    ready.wait();
    Readers { handles, done }
}

/// End the reads of `readers`, those of the load `what` whose probe has made
/// its last call, wait for them, log what they read over the probe's
/// `window`, which opened `late` before the probe's first call, and return
/// the host holds of each CPU, by CPU, as spans from `origin_us` on the
/// record's clock.
fn join_readers(
    what: &str,
    readers: Readers,
    origin_us: u64,
    window: Span,
    late: Duration,
) -> Vec<Vec<Span>>
{
    readers.done.store(true, Ordering::Release);
    let records: Vec<Record> = readers
        .handles
        .into_iter()
        .map(|h| {
            h.join()
                .unwrap_or_else(|_| panic!("fair_load: a record reader under {what} panicked"))
        })
        .collect();
    let holds: Vec<Vec<Span>> = records
        .iter()
        .map(|record| {
            record
                .ticks
                .iter()
                .filter_map(|tick| tick.host_hold(origin_us))
                .collect()
        })
        .collect();
    let every: Vec<Span> = holds.iter().flatten().copied().collect();
    let sum = |of: fn(&Record) -> u64| records.iter().map(of).fold(0u64, u64::saturating_add);
    let ticks: usize = records.iter().map(|r| r.ticks.len()).sum();
    std::os::seraph::log!(
        "fair_load: {what}: late ticks, cpus={} records={} holds={} host_every_cpu={} us \
         host_any_cpu={} us probe_cpu_host={} us guest_late={} us lost={} window={} us \
         late={} us",
        records.len(),
        ticks,
        every.len(),
        svctest_fair_judge::path_held(&holds.iter().map(Vec::as_slice).collect::<Vec<_>>(), window)
            .as_micros(),
        svctest_fair_judge::host_within(&every, window).as_micros(),
        svctest_fair_judge::host_within(holds.last().map_or(&[][..], Vec::as_slice), window)
            .as_micros(),
        sum(|r| r
            .ticks
            .iter()
            .map(|t| t.guest_us())
            .fold(0u64, u64::saturating_add)),
        sum(|r| r.lost),
        window.took.as_micros(),
        late.as_micros()
    );
    holds
}

/// A record reader: pinned to `cpu`, set its cursor on that CPU's late-tick
/// record, meet the other readers at `ready`, then read the record every
/// [`READ_EVERY`] until `done` is set, and once more, and return what it read.
fn read_record(cpu: u32, ready: &Barrier, done: &AtomicBool) -> Record
{
    pin_self(cpu);
    // A thread's first call on a CPU sets its cursor at the CPU's next
    // record and answers `InvalidState`.
    let first = syscall::late_ticks(LATE_TICKS_LOST);
    assert!(
        first == Err(SyscallError::InvalidState as i64),
        "fair_load: the first read of CPU {cpu}'s late-tick record answered {first:?}"
    );
    ready.wait();
    let mut record = Record::default();
    while !done.load(Ordering::Acquire)
    {
        std::thread::sleep(READ_EVERY);
        drain_record(cpu, &mut record);
    }
    drain_record(cpu, &mut record);
    let lost = syscall::late_ticks(LATE_TICKS_LOST).unwrap_or_else(|e| {
        panic!("fair_load: reading CPU {cpu}'s lost late-tick records failed ({e})")
    });
    record.lost = record.lost.saturating_add(lost);
    record
}

/// Read every record of `cpu`'s late-tick record past the calling thread's
/// cursor into `record`. A record the ring overwrote between the reads of
/// its deadline and its span is counted as lost.
fn drain_record(cpu: u32, record: &mut Record)
{
    loop
    {
        let deadline = syscall::late_ticks(LATE_TICKS_NEXT).unwrap_or_else(|e| {
            panic!("fair_load: reading CPU {cpu}'s late-tick record failed ({e})")
        });
        if deadline == 0
        {
            return;
        }
        match syscall::late_ticks(LATE_TICKS_SPAN)
        {
            Ok(span) =>
            {
                record.ticks.push(LateTick::from_words(deadline, span));
            }
            Err(e) if e == SyscallError::InvalidState as i64 =>
            {
                record.lost = record.lost.saturating_add(1);
            }
            Err(e) =>
            {
                panic!("fair_load: reading a span of CPU {cpu}'s late-tick record failed ({e})")
            }
        }
    }
}

/// Pin the calling thread to `cpu` and yield, so it runs there from now on.
fn pin_self(cpu: u32)
{
    let cap = std::os::seraph::thread::current_thread_cap();
    syscall::thread_set_affinity(cap, cpu)
        .unwrap_or_else(|e| panic!("fair_load: pinning a thread to CPU {cpu} failed ({e})"));
    std::thread::yield_now();
}

/// Fail the phase unless the timed calls of `run`, the CPU-bound load, meet
/// the bound's margins, judged under the witness's rate and the host holds of
/// the probe's CPU (`svctest_fair_judge::judge_timed`): at most
/// [`HOST_STALLS_MAX`] host stalls, left out; nine in ten of the rest at most
/// [`TIMED_BOUND`]; each kernel miss holding at most `held` of spinner time;
/// and their median at most [`MEDIAN_FACTOR`] times `quiet_median`. Each call
/// past [`TIMED_BOUND`] is logged with the witness's steps over it, the steps
/// the rate gives it, and the host time inside it.
fn judge(run: &SpinRun, quiet_median: Duration, held: Duration)
{
    let rate = run.rate;
    let calls: Vec<WitnessedCall> = run
        .timed
        .iter()
        .zip(&run.probe.witness)
        .map(|(&call, &advanced)| WitnessedCall {
            at: call.at,
            took: call.took,
            advanced,
        })
        .collect();
    let rules = TimedRules {
        slow: TIMED_BOUND,
        miss_share: MISS_SHARE,
        held,
        median: quiet_median.saturating_mul(MEDIAN_FACTOR),
        stalls_max: HOST_STALLS_MAX,
    };
    for slow in svctest_fair_judge::slow_calls(&calls, rate, run.probe_holds(), &rules)
    {
        std::os::seraph::log!(
            "fair_load: timed call took {} us, advanced={} expected={} host={} us cause={}",
            slow.took.as_micros(),
            slow.advanced,
            slow.expected,
            slow.host.as_micros(),
            match slow.cause
            {
                SlowCause::KernelMiss => "a kernel miss",
                SlowCause::HostStall => "a host stall",
                SlowCause::GuestStall => "a guest stall",
            }
        );
    }
    match svctest_fair_judge::judge_timed(&calls, rate, run.probe_holds(), &rules)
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

/// The fair queue's turn on the probe's CPU `probe_cpu` under the mixed
/// load, besides the probe: the spinners pinned beside it and every caller
/// at [`FAIR_SLICE_MS`], and logd's slice, since the callers and logd are
/// not pinned and may all queue there. 158 ms at one CPU, 108 ms at more.
fn mixed_turn(probe_cpu: u32) -> Duration
{
    let beside =
        svctest_fair_judge::spinners_beside(LOAD_THREADS, SPINNERS_ON_PROBE_CPU, probe_cpu);
    Duration::from_millis(
        beside
            .saturating_add(LOAD_THREADS)
            .saturating_mul(FAIR_SLICE_MS)
            .saturating_add(LOGD_SLICE_MS),
    )
}

/// The judgement of the logd calls of the mixed load's `runs` together
/// against [`LOGD_CALL_BOUND`], those past it that the time their run's host
/// held every CPU excuses left out, at most one in [`LEFT_OUT_SHARE`], and a
/// shortfall of calls judged against the time the kernel's bound owes the
/// probe [`MIN_JUDGED_CALLS`] rounds in where the probe's CPU queues `turn`
/// ([`mixed_turn`]). A logd call's path is every CPU, since logd is not
/// pinned.
fn judge_runs(runs: &[SpinRun], turn: Duration) -> CallVerdict
{
    let rules = CallRules {
        bound: LOGD_CALL_BOUND,
        min_calls: MIN_JUDGED_CALLS,
        round: svctest_fair_judge::round_bound(GAP, turn, TICK),
        start: svctest_fair_judge::start_bound(turn, TICK),
        left_out_share: LEFT_OUT_SHARE,
    };
    let paths: Vec<Vec<&[Span]>> = runs.iter().map(SpinRun::every_cpu).collect();
    let runs: Vec<Run<'_>> = runs
        .iter()
        .zip(&paths)
        .map(|(run, path)| Run {
            calls: &run.logd,
            path,
            window: run.window,
            paused: run.probe.paused,
        })
        .collect();
    svctest_fair_judge::judge_calls(&runs, &rules)
}

/// Fail the phase unless `verdict`, the judgement of the calls to `service`
/// under the load `what` over `runs`, found every judged call at most
/// [`LOGD_CALL_BOUND`], over at least [`MIN_JUDGED_CALLS`] calls, with at
/// most one in [`LEFT_OUT_SHARE`] left out. A shortfall of calls, or too many
/// left out, fails it whatever its cause, once the runs are spent for a
/// shortfall of time (the module documentation says why).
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
            host,
            cause: Shortfall::Time,
        } => panic!(
            "fair_load: too few {service} calls under {what} over {made} runs in less time than \
             the bound owes the minimum in, judged={judged} min={MIN_JUDGED_CALLS} ran={} us \
             host={} us window={} us",
            ran.as_micros(),
            host.as_micros(),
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
            "fair_load: host holds excused too many {service} calls under {what} over {made} \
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
        timed_at: Vec::with_capacity(PROBE_ROUNDS),
        witness: Vec::with_capacity(PROBE_ROUNDS),
        paused: Duration::ZERO,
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
            let paused = Instant::now();
            std::thread::sleep(Duration::from_millis(reply.word(0)));
            out.paused = out.paused.saturating_add(paused.elapsed());
        }
        std::thread::sleep(GAP);
        let before = steps();
        let at = Instant::now();
        let _ = std::hint::black_box(SystemTime::now());
        out.timed.push(at.elapsed());
        out.timed_at.push(at);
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
