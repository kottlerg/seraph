// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/bench/timer.rs

//! Timer-tick benchmark: one tick of the kernel's periodic timer, taken from
//! user mode.
//!
//! The harness thread, alone on CPU 0, runs at a fair level for this benchmark
//! alone ([`FAIR_LEVEL`]), so a sample is the tick of a fair thread and the
//! kernel counts it (`syscall::fair_ticks`, whose count leaves out the ticks of
//! the harness's own strict-priority level). It times windows back to back,
//! each a short spin of [`SPIN_STEPS`] steps between two counter reads. A window
//! holds only the spin and the reads unless the CPU left user mode inside it,
//! which, with no other thread runnable there and no device active, is the
//! timer's interrupt, or the host lengthened it. A window well past the
//! shortest is therefore a tick only when the kernel's count, read outside
//! every window, went up by one, with no long gap before the window that the
//! tick could have fallen in (`bench::ThresholdLoop`). A sample is the entry from user mode, the timer
//! interrupt's handler and the scheduler tick, and the return, beside the spin
//! and the reads, which the shortest window measures. The spin makes the
//! windows most of the loop, so that most ticks fall inside one. The line is a
//! threshold row (shared/bench/README.md § Threshold rows): it reports the
//! threshold as `threshold=`. Under icount at one CPU a sample is therefore
//! the tick path's instructions and the spin's, whatever the tick's phase; the
//! ticks of CPU 0 that also run the watchdog's scans land in the tail, not the
//! p50.

use ::bench::{Counters, Observed, THRESHOLD_KEY, ThresholdCalibration};

use super::Harness;

/// The benchmark's name.
const NAME: &str = "timer_tick";

/// The level the harness thread runs the benchmark at: a fair one, as
/// applications run at, whose slice of ten ticks puts a slice's end in one
/// sample of ten, off the p50.
const FAIR_LEVEL: u8 = 10;

/// Most ticks the benchmark times: 128 of the kernel's 1 ms ticks.
const MAX_TICKS: u32 = 128;

/// Windows of the calibration pass that finds the shortest window and gap.
const CALIBRATION_WINDOWS: u32 = 1024;

/// Steps of the spin inside each window: a few tens of instructions, which
/// make a window several times longer than the untimed stretch of the loop
/// around it.
const SPIN_STEPS: u32 = 16;

/// Most windows the measured loop takes before it reports the ticks it has:
/// many times the windows [`MAX_TICKS`] ticks take at a loop of about a
/// hundred instructions, so it ends only a loop that sees no tick.
const MAX_WINDOWS: u64 = 1 << 24;

/// The multiplier of the linear congruential generator that varies the
/// untimed stretch between two windows (Knuth's MMIX constant).
const LCG_MUL: u64 = 6_364_136_223_846_793_005;

/// The increment of that generator (Knuth's MMIX constant).
const LCG_INC: u64 = 1_442_695_040_888_963_407;

/// One window: the spin between two counter reads, which it returns. Not
/// inlined, so that every window of the benchmark is read at
/// the same two addresses whatever the compiler makes of the loops around it,
/// which `cargo xtask path-account` pairs as the windows of one loop.
#[inline(never)]
fn window(counters: &Counters) -> (u64, u64)
{
    let open = counters.read();
    for step in 0..SPIN_STEPS
    {
        core::hint::black_box(step);
    }
    let close = counters.read();
    (open.cycles, close.cycles)
}

/// The untimed stretch between two windows. A tick that falls there is not
/// timed. Under icount the loop is deterministic, so with a stretch of fixed
/// length a tick period of a whole number of iterations could put every tick
/// there; a stretch of 0 to 3 further steps, drawn anew from `state` each
/// iteration, moves the ticks' phase.
fn stretch(state: &mut u64)
{
    *state = state.wrapping_mul(LCG_MUL).wrapping_add(LCG_INC);
    for step in 0..(*state >> 62)
    {
        core::hint::black_box(step);
    }
}

pub(super) fn bench_timer_tick(ctx: &crate::TestContext, h: &mut Harness)
{
    if syscall::thread_set_priority(ctx.thread_cap, FAIR_LEVEL, ctx.sched_control_cap).is_err()
    {
        return h.skip(NAME, "the harness thread could not take a fair level");
    }
    time_ticks(h);
    // PRIORITY_MAX == INIT_PRIORITY: the harness thread's own level.
    if syscall::thread_set_priority(
        ctx.thread_cap,
        syscall_abi::PRIORITY_MAX,
        ctx.sched_control_cap,
    )
    .is_err()
    {
        crate::log("bench: restoring the harness thread's level failed");
    }
}

/// The benchmark, on the harness thread at [`FAIR_LEVEL`].
fn time_ticks(h: &mut Harness)
{
    let ticks = h.iters().min(MAX_TICKS);
    let (mut samples, counters) = h.recorder();

    let mut state = 0u64;
    let mut calibration = ThresholdCalibration::new();
    for _ in 0..CALIBRATION_WINDOWS
    {
        let (open, close) = window(counters);
        calibration.observe(open, close);
        stretch(&mut state);
    }
    let mut row = calibration.finish();

    // The first call only marks the CPU's count, whatever it answers.
    let _ = syscall::fair_ticks();
    let mut taken = 0u32;
    for _ in 0..MAX_WINDOWS
    {
        let (open, close) = window(counters);
        let observed = row.observe(open, close);
        // Two ticks in one window are a stall of the CPU, not a tick.
        if observed != Observed::Quiet
            && syscall::fair_ticks() == Ok(1)
            && observed == Observed::Window
        {
            samples.record(close.wrapping_sub(open));
            taken = taken.saturating_add(1);
            if taken >= ticks
            {
                break;
            }
        }
        stretch(&mut state);
    }

    let summary = samples.summary();
    h.report(NAME, &[], summary, &[(THRESHOLD_KEY, row.threshold())]);
}
