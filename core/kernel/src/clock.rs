// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/clock.rs

//! The monotonic clock over a hardware counter that a system sleep may reset.
//!
//! Each architecture's `timer` module owns one [`MonotonicClock`] over its
//! counter (the TSC, the `time` CSR). The clock is the counter plus one offset,
//! in the counter's own unit. It reads 0 when the timer is initialised, and it
//! is set again only on the wake from a sleep, to the value it held before the
//! sleep, whatever the counter reads by then: the counter restarts on some
//! machines and runs on across the sleep on others (docs/power-management.md
//! § The Monotonic Clock).
//!
//! A clock value is what the kernel stamps, compares and converts. A counter
//! value is what the hardware compares, so a deadline is turned into one when
//! it is written to the timer ([`MonotonicClock::counter_at`], and
//! [`MonotonicClock::armed_at`] for one that can have passed). A wait that
//! begins and ends between two sleeps may read the counter itself.

use core::sync::atomic::{AtomicU64, Ordering};

/// A monotonic clock: a hardware counter plus an offset.
///
/// The offset is written while one CPU runs, at the timer's initialisation and
/// on the wake from a sleep, and every other CPU is started after it, so the
/// start orders the write before that CPU's reads and Relaxed is enough.
pub struct MonotonicClock
{
    /// Added to the counter, wrapping: a restarted counter lies below the
    /// clock and a counter that ran since power-on lies above it.
    offset: AtomicU64,
    /// The clock value it was last set to, under the same rule: 0 from the
    /// timer's initialisation, and after a sleep the value it went on from.
    went_on: AtomicU64,
}

impl MonotonicClock
{
    /// A clock not yet set: it reads the counter.
    pub const fn new() -> Self
    {
        Self {
            offset: AtomicU64::new(0),
            went_on: AtomicU64::new(0),
        }
    }

    /// Make the clock read `clock` when the counter reads `counter`: 0 at the
    /// timer's initialisation, the value held before a sleep on the wake.
    ///
    /// Only one CPU may be running, with interrupts off.
    pub fn set(&self, clock: u64, counter: u64)
    {
        self.offset
            .store(clock.wrapping_sub(counter), Ordering::Relaxed);
        self.went_on.store(clock, Ordering::Relaxed);
    }

    /// The clock value from which the clock went on at the wake from the last
    /// sleep, 0 while there has been none.
    #[inline]
    pub fn went_on_at(&self) -> u64
    {
        self.went_on.load(Ordering::Relaxed)
    }

    /// The clock's value when the counter reads `counter`.
    #[inline]
    pub fn at(&self, counter: u64) -> u64
    {
        counter.wrapping_add(self.offset.load(Ordering::Relaxed))
    }

    /// The counter's value when the clock reads `clock`: what a timer that
    /// compares the counter is armed with for a deadline still to come. A value from
    /// before the last set has none once the counter restarted: it wraps to one the
    /// counter never reaches.
    #[inline]
    pub fn counter_at(&self, clock: u64) -> u64
    {
        clock.wrapping_sub(self.offset.load(Ordering::Relaxed))
    }

    /// What a timer that compares the counter is armed with for `deadline` on the
    /// clock, when the counter reads `counter`: `counter` itself once the clock has
    /// passed the deadline, so that the interrupt comes at once, and the last counter
    /// value for a deadline past it.
    #[inline]
    pub fn armed_at(&self, deadline: u64, counter: u64) -> u64
    {
        let now = self.at(counter);
        if deadline <= since_start(now)
        {
            return counter;
        }
        counter.saturating_add(deadline.wrapping_sub(now))
    }
}

/// Counter units from the clock's start to the clock value `clock`: 0 for a
/// value from before the start, which a CPU whose counter trails the boot
/// CPU's by more than the time since the start reads.
#[inline]
pub fn since_start(clock: u64) -> u64
{
    clock.cast_signed().max(0).cast_unsigned()
}

/// The timer tick `us` microseconds after the clock's start, at `rate` ticks a
/// second; 0 while the timer has no rate.
#[inline]
pub fn tick_of(us: u64, rate: u64) -> u64
{
    us.saturating_mul(rate) / 1_000_000
}

/// The first microsecond of the clock that falls in timer tick `tick` at `rate`
/// ticks a second, [`tick_of`]'s inverse, rounded up so that the time returned is
/// never still in the tick before; 0 while the timer has no rate.
#[inline]
pub fn us_of_tick(tick: u64, rate: u64) -> u64
{
    if rate == 0
    {
        return 0;
    }
    tick.saturating_mul(1_000_000).div_ceil(rate)
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::arch::current::timer::{TEST_COUNTS_PER_US, TEST_RATE, counts_of, us_of};
    use crate::sched::late_tick::{Interrupted, classify};

    /// Timer ticks a second, the kernel's 1 ms period.
    const TICK_RATE: u64 = 1_000;

    /// Counter units in one timer tick.
    const PERIOD: u64 = 1_000 * TEST_COUNTS_PER_US;

    /// The counter when the timer is initialised: it has run since power-on.
    const START: u64 = 7_654_321;

    /// The counter just before the sleep, 90.5 ms after the start.
    const BEFORE: u64 = START + 90 * PERIOD + PERIOD / 2;

    /// What the counter reads at the wake: near 0 where the sleep reset it, and
    /// an hour on where it ran on.
    const WAKES: [u64; 3] = [0, 1_234, BEFORE + 3_600_000 * PERIOD];

    /// The architecture's conversion of a clock value to microseconds.
    fn us(clock: u64) -> u64
    {
        us_of(since_start(clock), TEST_RATE).expect("the test clock has a rate")
    }

    /// The tick a clock value falls in, as `timer::tick_at` computes it.
    fn tick(clock: u64) -> u64
    {
        tick_of(us(clock), TICK_RATE)
    }

    /// A clock started at [`START`], and its value just before the sleep.
    fn slept() -> (MonotonicClock, u64)
    {
        let clock = MonotonicClock::new();
        clock.set(0, START);
        let held = clock.at(BEFORE);
        (clock, held)
    }

    #[test]
    fn the_clock_starts_at_zero()
    {
        let (clock, held) = slept();
        assert_eq!(clock.at(START), 0);
        assert_eq!(us(held), 90_500);
        assert_eq!(tick(held), 90);
    }

    #[test]
    fn a_value_from_before_the_start_reads_zero()
    {
        let (clock, _) = slept();
        assert_eq!(us(clock.at(START - 1)), 0);
        assert_eq!(tick(clock.at(START - PERIOD)), 0);
    }

    #[test]
    fn a_clock_without_a_rate_gives_no_time()
    {
        assert_eq!(us_of(PERIOD, 0), None);
        assert_eq!(tick_of(90_500, 0), 0);
    }

    #[test]
    fn the_clock_continues_from_its_value_before_the_sleep()
    {
        for wake in WAKES
        {
            let (clock, held) = slept();
            clock.set(held, wake);
            assert_eq!(clock.at(wake), held, "counter {wake} at the wake");
            assert_eq!(us(clock.at(wake)), 90_500, "counter {wake} at the wake");
            // It counts on from there at the counter's rate.
            assert_eq!(us(clock.at(wake + 3 * PERIOD)), 93_500, "counter {wake}");
            assert_eq!(tick(clock.at(wake + 3 * PERIOD)), 93, "counter {wake}");
        }
    }

    #[test]
    fn the_clock_continues_across_a_second_sleep()
    {
        for first in WAKES
        {
            for second in WAKES
            {
                let (clock, held) = slept();
                clock.set(held, first);
                let again = clock.at(first + 10 * PERIOD);
                clock.set(again, second);
                assert_eq!(us(clock.at(second)), 100_500, "wakes {first}, {second}");
            }
        }
    }

    // Defect guarded: a last wake named before there was one, or named by the
    // counter's value, which a reader compares with the clock's.
    #[test]
    fn the_last_wake_is_named_by_the_clock_value_it_went_on_from()
    {
        for wake in WAKES
        {
            let (clock, held) = slept();
            assert_eq!(clock.went_on_at(), 0);
            clock.set(held, wake);
            assert_eq!(clock.went_on_at(), held, "counter {wake} at the wake");
            let again = clock.at(wake + 10 * PERIOD);
            clock.set(again, 0);
            assert_eq!(
                clock.went_on_at(),
                again,
                "counter {wake} at the first wake"
            );
        }
    }

    #[test]
    fn a_deadline_is_armed_at_the_counter_value_it_falls_due_at()
    {
        for wake in WAKES
        {
            let (clock, held) = slept();
            let deadline = held + 5 * PERIOD;
            assert_eq!(clock.counter_at(deadline), BEFORE + 5 * PERIOD);
            clock.set(held, wake);
            assert_eq!(clock.counter_at(deadline), wake + 5 * PERIOD, "wake {wake}");
        }
    }

    // Defect guarded: a deadline that passed before the sleep, armed after a wake that
    // restarted the counter at a value the counter never reaches, or one past the
    // counter's last value armed at one it has passed.
    #[test]
    fn a_passed_deadline_is_armed_at_once_and_a_later_one_when_it_falls_due()
    {
        let passes = |clock: &MonotonicClock, counter: u64| {
            let now = clock.at(counter);
            for passed in [0, 1, PERIOD, now - 1, now]
            {
                assert_eq!(clock.armed_at(passed, counter), counter, "due {passed}");
            }
            for ahead in [1, 5 * PERIOD]
            {
                assert_eq!(clock.armed_at(now + ahead, counter), counter + ahead);
            }
            assert!(clock.armed_at(u64::MAX, counter) > u64::MAX / 2, "never");
        };
        let (clock, held) = slept();
        passes(&clock, BEFORE);
        // A CPU whose counter trails the boot CPU's reads a clock before its start.
        assert_eq!(clock.armed_at(0, START - 3), START - 3);
        assert_eq!(clock.armed_at(5, START - 3), START + 5);
        for wake in WAKES
        {
            clock.set(held, wake);
            passes(&clock, wake);
            passes(&clock, wake + 7 * PERIOD);
        }
    }

    #[test]
    fn sleep_deadlines_keep_their_order_and_what_was_left_of_them()
    {
        for wake in WAKES
        {
            let (clock, held) = slept();
            // Deadlines as `sched::sleep_deadline_after_ms` sets them, in ticks.
            let (sooner, later) = (tick(held) + 5, tick(held) + 40);
            clock.set(held, wake);
            assert!(tick(clock.at(wake)) < sooner, "wake {wake}");
            assert!(tick(clock.at(wake + 4 * PERIOD)) < sooner, "wake {wake}");
            let first = tick(clock.at(wake + 5 * PERIOD));
            assert!(first >= sooner && first < later, "wake {wake}");
            assert!(tick(clock.at(wake + 40 * PERIOD)) >= later, "wake {wake}");
        }
    }

    #[test]
    fn heartbeats_keep_their_order_and_their_age()
    {
        for wake in WAKES
        {
            let (clock, held) = slept();
            let earlier = tick(clock.at(BEFORE - 20 * PERIOD));
            let last = tick(held);
            clock.set(held, wake);
            let now = tick(clock.at(wake + PERIOD));
            assert!(earlier < last && last < now, "wake {wake}");
            assert_eq!((now - last, now - earlier), (1, 21), "wake {wake}");
        }
    }

    #[test]
    fn a_tick_due_across_the_sleep_is_late_by_the_time_awake_alone()
    {
        for wake in WAKES
        {
            let (clock, held) = slept();
            let due = held + PERIOD / 2;
            clock.set(held, wake);
            let on_time = clock.at(wake + PERIOD);
            assert_eq!(classify(on_time, due, PERIOD, Interrupted::Kernel), None);
            let late = clock.at(wake + 3 * PERIOD);
            assert_eq!(
                classify(late, due, PERIOD, Interrupted::Kernel),
                Some((2 * PERIOD + PERIOD / 2, 0)),
                "wake {wake}"
            );
        }
    }

    // Defect guarded: a sleep's deadline armed a count before the tick it is
    // keyed at, whose interrupt then finds nothing due.
    #[test]
    fn a_tick_is_armed_at_its_first_clock_value()
    {
        let clock_of = |tick| counts_of(us_of_tick(tick, TICK_RATE), TEST_RATE);
        for tick in [1, 2, 499, 500, 86_400_000]
        {
            let armed = clock_of(tick);
            assert_eq!(super::tests::tick(armed), tick);
            assert_eq!(super::tests::tick(armed - 1), tick - 1);
        }
        assert_eq!(clock_of(0), 0);
    }

    // Defect guarded: an inverse that rounds down where a tick is no whole number
    // of microseconds, or a counter that a microsecond is no whole number of.
    #[test]
    fn a_tick_that_is_no_whole_number_of_microseconds_rounds_up()
    {
        for tick in 1..1_000
        {
            let us = us_of_tick(tick, 1_024);
            assert_eq!(tick_of(us, 1_024), tick);
            assert_eq!(tick_of(us - 1, 1_024), tick - 1);
        }
        assert_eq!(us_of_tick(5, 0), 0, "no rate");
    }

    // Defect guarded: a list with no sleeper, keyed at the last tick there is,
    // taken for one due at a wrapped clock value.
    #[test]
    fn the_last_tick_lies_far_past_every_other_deadline()
    {
        let never = counts_of(us_of_tick(u64::MAX, TICK_RATE), TEST_RATE);
        assert!(never > 100 * 365 * 86_400_000 * PERIOD);
    }
}
