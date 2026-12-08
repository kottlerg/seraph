// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/bench/timer.rs

//! Timer-tick benchmark: one tick of the kernel's periodic timer, taken from
//! user mode.
//!
//! The harness thread, alone on CPU 0, times windows back to back, each a
//! short spin of [`SPIN_STEPS`] steps between two counter reads. A window
//! holds only the spin and the reads unless the CPU left user mode inside it;
//! with no other thread runnable there and no device active, what takes it out
//! is the timer's interrupt, so a window well past the shortest is one tick:
//! the entry from user mode, the timer interrupt's handler and the scheduler
//! tick, and the return, beside the spin and the reads, which the shortest
//! window measures. The spin makes the windows most of the loop, so that most
//! ticks fall inside one. The line is a threshold row (shared/bench/README.md
//! § Threshold rows): it keeps the windows past its threshold and reports the
//! threshold as `threshold=`. Under icount at one CPU a sample is therefore
//! the tick path's instructions and the spin's, whatever the tick's phase; the
//! ticks of CPU 0 that also run the watchdog's scans land in the tail, not the
//! p50.

use ::bench::{Counters, THRESHOLD_KEY};

use super::Harness;

/// Most ticks the benchmark times: 128 of the kernel's 1 ms ticks.
const MAX_TICKS: u32 = 128;

/// Windows of the calibration pass that finds the shortest window.
const CALIBRATION_WINDOWS: u32 = 1024;

/// Steps of the spin inside each window: a few tens of instructions, which
/// make a window several times longer than the untimed stretch of the loop
/// around it.
const SPIN_STEPS: u32 = 16;

/// The threshold is this many times the shortest window. A window of the spin
/// alone is under a hundred instructions, or a hundred cycles or so on
/// hardware, and a tick's round trip from user mode several hundred, so a tick
/// clears the threshold and a window of the spin alone, a cache miss included,
/// does not.
const THRESHOLD_FACTOR: u64 = 2;

/// Most windows the measured loop takes before it reports the ticks it has:
/// many times the windows [`MAX_TICKS`] ticks take at a loop of about a
/// hundred instructions, so it ends only a loop that sees no tick.
const MAX_WINDOWS: u64 = 1 << 24;

/// The multiplier of the linear congruential generator that varies the
/// untimed stretch between two windows (Knuth's MMIX constant).
const LCG_MUL: u64 = 6_364_136_223_846_793_005;

/// The increment of that generator (Knuth's MMIX constant).
const LCG_INC: u64 = 1_442_695_040_888_963_407;

/// One window: the spin between two counter reads, and their difference. Not
/// inlined, so that every window of the benchmark is read at
/// the same two addresses whatever the compiler makes of the loops around it,
/// which `cargo xtask path-account` pairs as the windows of one loop.
#[inline(never)]
fn window(counters: &Counters) -> u64
{
    let open = counters.read();
    for step in 0..SPIN_STEPS
    {
        core::hint::black_box(step);
    }
    let close = counters.read();
    close.since(&open).cycles
}

pub(super) fn bench_timer_tick(_ctx: &crate::TestContext, h: &mut Harness)
{
    let ticks = h.iters().min(MAX_TICKS);
    let (mut samples, counters) = h.recorder();

    let mut shortest = u64::MAX;
    for _ in 0..CALIBRATION_WINDOWS
    {
        shortest = shortest.min(window(counters));
    }
    let threshold = shortest.saturating_mul(THRESHOLD_FACTOR);

    let mut taken = 0u32;
    let mut state = 0u64;
    for _ in 0..MAX_WINDOWS
    {
        let sample = window(counters);
        if sample > threshold
        {
            samples.record(sample);
            taken = taken.saturating_add(1);
            if taken >= ticks
            {
                break;
            }
        }
        // A tick that falls between two windows is not timed. Under icount
        // the loop is deterministic, so with a stretch between windows of
        // fixed length a tick period of a whole number of iterations could
        // put every tick there; a stretch of 0 to 3 further steps, drawn
        // anew each iteration, moves the ticks' phase.
        state = state.wrapping_mul(LCG_MUL).wrapping_add(LCG_INC);
        for step in 0..(state >> 62)
        {
            core::hint::black_box(step);
        }
    }

    let summary = samples.summary();
    h.report("timer_tick", &[], summary, &[(THRESHOLD_KEY, threshold)]);
}
