// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/bounded_wait.rs

//! Clock-bounded busy waits with a spin-count fallback.
//!
//! A kernel spin on a hardware or cross-CPU condition is bounded in time, not in loop
//! iterations, because an iteration's cost depends on the CPU and on the device (see
//! docs/limits.md § Cross-Cutting Findings, spin-count timeouts). The clock is whatever
//! the caller passes: microseconds from `timer::elapsed_us` for the IPI waits, the frame
//! allocator and tag-pool lock waits, the tag eviction retry, and the boot's wait for each
//! AP to come online; raw TSC ticks for the x86-64 PIT calibration poll. When the clock
//! gives no reading (the timer is not yet calibrated), the elapsed time is estimated from
//! the spin count at [`MAX_SPINS_PER_UNIT`]. That estimate is never larger than the true
//! time on any plausible CPU, so the fallback can wait longer than the budget but never
//! times out early.
//!
//! A wait whose passes can be held off by work it does not control (an interrupt handler
//! nested in a pass, or its vCPU descheduled by the host) bounds the time it spent looking
//! at its condition instead: [`PassClock`] counts each pass's duration up to a pass bound.
//! The IPI ack wait does, and its escalation ladder is [`AckLadder`]
//! (core/kernel/docs/scheduling-internals.md § IPI Watchdog Ladder).

/// Upper bound on spin iterations per clock unit, used to estimate elapsed time when the
/// clock gives no reading. One iteration is at least one cycle, and 10 000 cycles per
/// microsecond is a 10 GHz clock, above any shipping CPU, so `spins / MAX_SPINS_PER_UNIT`
/// never overstates elapsed microseconds. The fallback is used only by microsecond clocks:
/// the TSC-tick clock of the PIT poll always reads.
pub const MAX_SPINS_PER_UNIT: u64 = 10_000;

/// Time, in microseconds, a kernel spin on a lock or a cross-CPU condition that
/// another CPU releases within microseconds may last before the waiter declares a
/// deadlock and halts. It equals the never-acked step of the IPI ack ladder
/// ([`ACK_NEVER_ACKED_US`], asserted at build time): a healthy holder, even one whose host core
/// the hypervisor deschedules, releases far sooner, so reaching the budget means the
/// holder will never release. It bounds no capacity.
pub const DEADLOCK_BUDGET_US: u64 = 5_000_000;

/// Elapsed-time tracker for one bounded wait.
///
/// [`WaitTimer::start`] records the clock at the start of the wait. Each
/// [`WaitTimer::elapsed`] call counts one spin and returns the time since the start: the
/// clock delta when both the start and the current reading exist, else the spin-count
/// estimate. A wait that started without a reading stays on the estimate even if the
/// clock starts reading later, since a delta from a missing start would measure time
/// since boot, not since the wait began.
pub struct WaitTimer
{
    start: Option<u64>,
    spins: u64,
}

impl WaitTimer
{
    /// Begin a wait at clock reading `now` (`None` when the clock gives no reading).
    #[must_use]
    pub const fn start(now: Option<u64>) -> Self
    {
        Self {
            start: now,
            spins: 0,
        }
    }

    /// Count one spin and return the elapsed clock units since [`WaitTimer::start`],
    /// given the current reading `now`.
    pub fn elapsed(&mut self, now: Option<u64>) -> u64
    {
        self.spins = self.spins.saturating_add(1);
        match (self.start, now)
        {
            (Some(start), Some(now)) => now.saturating_sub(start),
            _ => self.spins / MAX_SPINS_PER_UNIT,
        }
    }
}

/// Elapsed time of a [`PassClock`] wait after one pass, in the clock's units.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PassTime
{
    /// Time the wait spent in its own passes: each pass's duration, capped at the pass
    /// bound, summed.
    pub listened: u64,
    /// Time since the wait started.
    pub wall: u64,
    /// Duration of the longest pass so far, uncapped.
    pub longest_pass: u64,
}

/// Elapsed-time tracker for a bounded wait whose passes can be held off by work the
/// waiter does not control: an interrupt handler nested in a pass, or the waiter's vCPU
/// descheduled by its host.
///
/// Each [`PassClock::pass`] counts one spin and returns a [`PassTime`]. Its `wall` is the
/// time since [`PassClock::start`], as [`WaitTimer::elapsed`] reads it. Its `listened` adds
/// each pass's duration (the clock delta since the previous pass) capped at the pass bound
/// given at the start, so a pass held off for longer than the bound counts the bound alone,
/// and with every pass under the bound `listened` equals `wall`. A bound on `listened`
/// therefore measures the time the waiter spent looking at its condition, not the time
/// spent away from it. A wait that started without a clock reading runs on the spin-count
/// estimate for both values, as [`WaitTimer`] does; the estimate advances by spins only,
/// so it counts no time spent away from the loop.
pub struct PassClock
{
    start: Option<u64>,
    last: u64,
    listened: u64,
    longest_pass: u64,
    spins: u64,
    pass_bound: u64,
}

impl PassClock
{
    /// Begin a wait at clock reading `now` (`None` when the clock gives no reading), each
    /// pass counting at most `pass_bound` toward the listened time.
    #[must_use]
    pub const fn start(now: Option<u64>, pass_bound: u64) -> Self
    {
        Self {
            start: now,
            last: match now
            {
                Some(t) => t,
                None => 0,
            },
            listened: 0,
            longest_pass: 0,
            spins: 0,
            pass_bound,
        }
    }

    /// Count one pass ending at clock reading `now` and return the wait's elapsed time.
    /// A reading earlier than the previous one counts as a pass of no time.
    pub fn pass(&mut self, now: Option<u64>) -> PassTime
    {
        self.spins = self.spins.saturating_add(1);
        let (Some(start), Some(now)) = (self.start, now)
        else
        {
            let estimate = self.spins / MAX_SPINS_PER_UNIT;
            return PassTime {
                listened: estimate,
                wall: estimate,
                longest_pass: 0,
            };
        };
        let pass = now.saturating_sub(self.last);
        self.last = self.last.max(now);
        self.listened = self.listened.saturating_add(pass.min(self.pass_bound));
        self.longest_pass = self.longest_pass.max(pass);
        PassTime {
            listened: self.listened,
            wall: self.last.saturating_sub(start),
            longest_pass: self.longest_pass,
        }
    }
}

// ── IPI ack ladder ────────────────────────────────────────────────────────────

/// Pass bound, in microseconds, of the IPI ack wait's [`PassClock`]. A pass of the wait is
/// an atomic load, a spin hint, a clock read and, at most once each, a resend or a
/// backtrace request, microseconds at most, and a timer tick nested in it is microseconds
/// too; a pass longer than this ran something else, so the ladder counts this much of it.
pub const ACK_PASS_BOUND_US: u64 = 1_000;

/// Listened time, in microseconds, at which the ack wait re-sends its IPI to the CPUs that
/// have not acked (Phase B).
pub const ACK_RESEND_US: u64 = 250_000;

/// Listened time, in microseconds, at which the ack wait asks the target for a backtrace
/// (Phase C).
pub const ACK_BACKTRACE_US: u64 = 750_000;

/// Listened time, in microseconds, at which the ack wait declares the target never acked
/// and halts (Phase D).
pub const ACK_NEVER_ACKED_US: u64 = 5_000_000;

// The never-acked step and the deadlock budget name one bound: a change to either alone
// fails the build.
const _: () = assert!(ACK_NEVER_ACKED_US == DEADLOCK_BUDGET_US);

/// Time, in microseconds, the ack wait may spend outside its own passes (wall time less
/// listened time) before it reports the stall once. It is the resend step: time away from
/// the loop as long as the wait's own first escalation is abnormal.
pub const ACK_STALL_REPORT_US: u64 = 250_000;

/// One action of the IPI ack ladder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckStep
{
    /// Keep waiting.
    Wait,
    /// Re-send the IPI to the CPUs that have not acked (Phase B).
    Resend,
    /// Ask the target for a backtrace, or on an architecture without one, warn (Phase C).
    Backtrace,
    /// Report that the wait spent [`ACK_STALL_REPORT_US`] outside its passes.
    ReportStall,
    /// Report the target as never acked and halt (Phase D).
    Fatal,
}

/// The IPI ack wait's escalation (core/kernel/docs/scheduling-internals.md § IPI Watchdog
/// Ladder), as a function of a [`PassClock`]'s reading and the actions already taken.
pub struct AckLadder
{
    resent: bool,
    backtraced: bool,
    stall_reported: bool,
}

impl AckLadder
{
    /// A ladder that has taken no action.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            resent: false,
            backtraced: false,
            stall_reported: false,
        }
    }

    /// The action due after a pass whose clock reads `time` (microseconds), recorded as
    /// taken. At most one action is due per pass, in the order resend, backtrace, stall
    /// report, fatal, so every earlier phase has acted before [`AckStep::Fatal`] is due.
    /// Each but the fatal is due once per wait.
    pub fn step(&mut self, time: &PassTime) -> AckStep
    {
        if !self.resent && time.listened >= ACK_RESEND_US
        {
            self.resent = true;
            return AckStep::Resend;
        }
        if !self.backtraced && time.listened >= ACK_BACKTRACE_US
        {
            self.backtraced = true;
            return AckStep::Backtrace;
        }
        if !self.stall_reported && time.wall.saturating_sub(time.listened) >= ACK_STALL_REPORT_US
        {
            self.stall_reported = true;
            return AckStep::ReportStall;
        }
        if time.listened >= ACK_NEVER_ACKED_US
        {
            return AckStep::Fatal;
        }
        AckStep::Wait
    }
}

/// Spin until `cond` holds or `budget` clock units elapse; return whether `cond` held.
///
/// `now` reads the clock (`None` when it gives no reading; see the module doc for the
/// fallback). `cond` is evaluated before each elapsed-time check, so a condition that
/// already holds returns `true` without spinning.
pub fn spin_until(
    mut cond: impl FnMut() -> bool,
    mut now: impl FnMut() -> Option<u64>,
    budget: u64,
) -> bool
{
    let mut timer = WaitTimer::start(now());
    loop
    {
        if cond()
        {
            return true;
        }
        if timer.elapsed(now()) >= budget
        {
            return false;
        }
        core::hint::spin_loop();
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn condition_that_holds_returns_true_before_the_budget()
    {
        let mut polls = 0;
        let held = spin_until(
            || {
                polls += 1;
                polls == 3
            },
            || Some(0),
            10,
        );
        assert!(held);
        assert_eq!(polls, 3);
    }

    #[test]
    fn clock_past_the_budget_ends_the_wait()
    {
        let mut t = 0u64;
        let held = spin_until(
            || false,
            || {
                t += 4;
                Some(t)
            },
            10,
        );
        assert!(!held);
        // The start reads 4; the wait ends at the first reading at least 10 units later (16).
        assert_eq!(t, 16);
    }

    #[test]
    fn missing_clock_falls_back_to_the_spin_estimate()
    {
        let mut spins = 0u64;
        let held = spin_until(
            || {
                spins += 1;
                false
            },
            || None,
            2,
        );
        assert!(!held);
        assert_eq!(spins, 2 * MAX_SPINS_PER_UNIT);
    }

    #[test]
    fn a_clock_that_appears_mid_wait_is_not_read_as_time_since_the_start()
    {
        // Started without a reading; a later reading of 1e9 (time since boot) must not end a
        // 10-unit wait at once.
        let mut timer = WaitTimer::start(None);
        assert_eq!(timer.elapsed(Some(1_000_000_000)), 0);
    }

    #[test]
    fn passes_under_the_bound_listen_for_the_whole_wall_time()
    {
        let mut clock = PassClock::start(Some(100), 10);
        clock.pass(Some(103));
        let time = clock.pass(Some(113));
        assert_eq!(
            time,
            PassTime {
                listened: 13,
                wall: 13,
                longest_pass: 10,
            }
        );
    }

    #[test]
    fn a_pass_held_off_past_the_bound_counts_only_the_bound()
    {
        // The second pass nested a 120 000-unit handler: the wall time shows it, the listened
        // time counts 10 of it.
        let mut clock = PassClock::start(Some(0), 10);
        clock.pass(Some(2));
        let time = clock.pass(Some(120_002));
        assert_eq!(
            time,
            PassTime {
                listened: 12,
                wall: 120_002,
                longest_pass: 120_000,
            }
        );
    }

    #[test]
    fn a_pass_clock_without_a_start_reading_runs_on_the_spin_estimate()
    {
        let mut clock = PassClock::start(None, 10);
        let mut time = clock.pass(Some(1_000_000_000));
        for _ in 1..3 * MAX_SPINS_PER_UNIT
        {
            time = clock.pass(Some(1_000_000_000));
        }
        assert_eq!(
            time,
            PassTime {
                listened: 3,
                wall: 3,
                longest_pass: 0,
            }
        );
    }

    /// The ladder's steps for a wait whose listened time equals its wall time and reaches
    /// each of `readings` in turn.
    fn ladder_steps<const N: usize>(readings: [u64; N]) -> [AckStep; N]
    {
        let mut ladder = AckLadder::new();
        readings.map(|t| {
            ladder.step(&PassTime {
                listened: t,
                wall: t,
                longest_pass: 0,
            })
        })
    }

    #[test]
    fn the_ladder_acts_on_listened_time_in_phase_order_each_phase_once()
    {
        let steps = ladder_steps([
            ACK_RESEND_US - 1,
            ACK_RESEND_US,
            ACK_RESEND_US + 1,
            ACK_BACKTRACE_US,
            ACK_BACKTRACE_US + 1,
            ACK_NEVER_ACKED_US - 1,
            ACK_NEVER_ACKED_US,
        ]);
        assert_eq!(
            steps,
            [
                AckStep::Wait,
                AckStep::Resend,
                AckStep::Wait,
                AckStep::Backtrace,
                AckStep::Wait,
                AckStep::Wait,
                AckStep::Fatal,
            ]
        );
    }

    #[test]
    fn a_reading_past_every_phase_takes_each_earlier_phase_before_the_fatal()
    {
        let past = ACK_NEVER_ACKED_US + 1;
        assert_eq!(
            ladder_steps([past, past, past]),
            [AckStep::Resend, AckStep::Backtrace, AckStep::Fatal]
        );
    }

    #[test]
    fn a_wait_held_off_for_minutes_reports_the_stall_once_and_does_not_escalate()
    {
        // A wait that listened 2 ms across two minutes of nested handlers: the convoy the
        // pass clock answers. Its ladder reports the stall once and stays in Phase A.
        let mut ladder = AckLadder::new();
        let time = PassTime {
            listened: 2_000,
            wall: 120_000_000,
            longest_pass: 119_000_000,
        };
        assert_eq!(ladder.step(&time), AckStep::ReportStall);
        assert_eq!(ladder.step(&time), AckStep::Wait);
    }
}

/// Bounded proofs of the pass clock and the ack ladder (docs/testing.md § Bounded
/// verification).
#[cfg(kani)]
mod proofs
{
    use super::{
        ACK_BACKTRACE_US, ACK_NEVER_ACKED_US, ACK_RESEND_US, AckLadder, AckStep, PassClock,
        PassTime,
    };

    /// Passes of the clock harness.
    const PASSES: usize = 4;

    /// Over `PASSES` passes of a clock that reads at the start and on every pass, with
    /// readings that never go backwards and any pass bound: each pass adds at most the bound
    /// to the listened time, the listened time never exceeds the wall time, and while every
    /// pass is within the bound the two are equal. Four passes cover a first pass, a pass
    /// after a capped one and a pass after an uncapped one; every reading and the bound are
    /// symbolic over every value.
    #[kani::proof]
    #[kani::unwind(5)]
    fn listened_time_is_capped_per_pass_and_never_exceeds_wall_time()
    {
        let start: u64 = kani::any();
        let bound: u64 = kani::any();
        let mut clock = PassClock::start(Some(start), bound);
        let mut prev_reading = start;
        let mut prev_listened = 0u64;
        let mut every_pass_within_bound = true;
        for _ in 0..PASSES
        {
            let now: u64 = kani::any();
            kani::assume(now >= prev_reading);
            every_pass_within_bound &= now - prev_reading <= bound;
            let time = clock.pass(Some(now));
            assert!(time.listened - prev_listened <= bound);
            assert!(time.listened <= time.wall);
            assert_eq!(time.wall, now - start);
            if every_pass_within_bound
            {
                assert_eq!(time.listened, time.wall);
            }
            prev_reading = now;
            prev_listened = time.listened;
        }
    }

    /// Steps of the ladder harness.
    const STEPS: usize = 4;

    /// Over `STEPS` passes with any readings: the fatal is due only after the resend and
    /// the backtrace were, and only at a listened time of at least the never-acked step; the
    /// resend, the backtrace and the stall report are each due at most once. Four steps
    /// cover the three one-shot actions and a fatal after them; each reading is symbolic over
    /// every value.
    #[kani::proof]
    #[kani::unwind(5)]
    fn the_fatal_follows_every_earlier_phase_and_one_shot_steps_repeat_never()
    {
        let mut ladder = AckLadder::new();
        let (mut resends, mut backtraces, mut reports) = (0u32, 0u32, 0u32);
        for _ in 0..STEPS
        {
            let time = PassTime {
                listened: kani::any(),
                wall: kani::any(),
                longest_pass: kani::any(),
            };
            match ladder.step(&time)
            {
                AckStep::Resend =>
                {
                    assert!(time.listened >= ACK_RESEND_US);
                    resends += 1;
                }
                AckStep::Backtrace =>
                {
                    assert!(time.listened >= ACK_BACKTRACE_US);
                    backtraces += 1;
                }
                AckStep::ReportStall => reports += 1,
                AckStep::Fatal =>
                {
                    assert!(time.listened >= ACK_NEVER_ACKED_US);
                    assert!(resends == 1 && backtraces == 1);
                }
                AckStep::Wait =>
                {}
            }
        }
        assert!(resends <= 1 && backtraces <= 1 && reports <= 1);
    }
}
