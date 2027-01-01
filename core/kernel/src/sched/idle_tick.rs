// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/idle_tick.rs

//! The stopped tick of an idle CPU (core/kernel/docs/scheduler.md § The Stopped
//! Tick).
//!
//! An idle CPU's own tick stops the tick ([`settle`]): it arms the CPU's timer
//! for the first time at which the timer has work there, in place of the next
//! tick. A CPU that idles for less than a tick therefore writes no timer
//! register. The dispatch that takes the CPU off its idle thread starts the
//! tick again ([`restart`]), so every other thread runs with it.
//!
//! The mark of a stopped tick is `PerCpuScheduler::tick_stopped`, and the
//! deadline the timer is armed for is the late-tick record's (`late_tick`). Each
//! write of the timer is made beside a write of both, with interrupts disabled,
//! by the CPU whose timer it is.

#[cfg(not(test))]
use super::late_tick::{self, TickTimes};
#[cfg(not(test))]
use super::run_queue::PerCpuScheduler;
#[cfg(not(test))]
use crate::arch::current::timer;

/// The clock an idle CPU's timer is to interrupt at next, given `next_tick`, when
/// its next tick is due, and `dues`, the times its timer has work at: the first of
/// them, or `None` when that comes no later than the next tick, which then stays.
/// A time that has passed keeps the tick, so work a tick left undone is done at
/// the next.
fn stop_until<const N: usize>(next_tick: u64, dues: [u64; N]) -> Option<u64>
{
    let first = dues.into_iter().fold(u64::MAX, u64::min);
    (first > next_tick).then_some(first)
}

/// The end of the tick of an idle CPU, `cpu`, this one, whose interrupt had the
/// given `times`: stop the tick until the CPU's timer has work, or let it go on.
/// It goes on while a thread is queued, a stop is asked of the CPU (which reads as
/// a queued thread) or the watchdog is part way through a scan.
///
/// The timer has work at the first of:
///
/// - the longest idle interval from this tick, which the watchdog allows
///   ([`super::LONGEST_IDLE_MS`]);
/// - the earliest deadline of the CPU's sleep list. No other CPU adds to the
///   list, and a thread that sleeps here lists itself while the tick runs;
/// - the architecture's own work (`timer::own_work_due`);
/// - the time at which the kernel log's reader stalls.
///
/// A thread queued here after the check is followed by its waker's store or IPI,
/// which the idle loop or the interrupt's return dispatches, and the dispatch
/// restarts the tick.
///
/// # Safety
/// Called from this CPU's `timer_tick`, `sched` its scheduler and the idle thread its
/// current thread, with interrupts disabled and no lock held.
#[cfg(not(test))]
pub unsafe fn settle(sched: &PerCpuScheduler, cpu: usize, times: TickTimes)
{
    let until = if sched.has_runnable() || super::watchdog_mid_scan(cpu)
    {
        None
    }
    else
    {
        let longest = times
            .period
            .saturating_mul(super::ticks_for_ms(super::LONGEST_IDLE_MS));
        // SAFETY: cpu is this CPU, so below CPU_COUNT, and it takes ticks.
        let sleepers = unsafe { super::sleep_list_for(cpu) };
        let earliest = sleepers
            .earliest
            .load(core::sync::atomic::Ordering::Relaxed);
        stop_until(
            times.entry.saturating_add(times.period),
            [
                times.entry.saturating_add(longest),
                timer::clock_at_tick(earliest),
                timer::own_work_due(),
                crate::klog::stall_due_us().map_or(u64::MAX, timer::clock_at_us),
            ],
        )
    };
    let Some(due) = until
    else
    {
        // The interrupt armed a tick, except in x86-64's one-shot mode, whose timer
        // raises nothing more until it is started again.
        // SAFETY: as this call's.
        unsafe { restart(sched) };
        return;
    };
    // SAFETY: this CPU's timer runs (this is its interrupt), interrupts disabled.
    unsafe { timer::stop_tick(due) };
    late_tick::set_due(due);
    sched.mark_tick_stopped();
}

/// Start this CPU's tick again if it is stopped: one load and a branch when it is not.
///
/// # Safety
/// `sched` is this CPU's scheduler, and interrupts are disabled.
#[cfg(not(test))]
#[inline]
pub unsafe fn restart(sched: &PerCpuScheduler)
{
    if sched.tick_stopped()
    {
        // SAFETY: a stopped tick is one of a running timer; interrupts are disabled.
        let (now, next) = unsafe { timer::restart_tick() };
        let past = late_tick::restart(now, next);
        sched.clear_tick_stopped();
        if past != 0
        {
            super::watchdog_skip(past);
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect guarded: a CPU that sleeps past the first of its due times.
    #[test]
    fn a_tick_stops_until_the_first_due_time()
    {
        assert_eq!(stop_until(1_000, [500_000, 7_000, u64::MAX]), Some(7_000));
        assert_eq!(stop_until(1_000, [500_000, u64::MAX]), Some(500_000));
        assert_eq!(stop_until(1_000, [7_000, 6_999]), Some(6_999));
    }

    // Defect guarded: a timer armed for a time that has passed, or for one the
    // next tick reaches anyway, which costs two register writes for nothing; and
    // sleepers a full batch left due, which need the next tick.
    #[test]
    fn a_tick_goes_on_when_work_is_due_by_the_next_one()
    {
        assert_eq!(stop_until(1_000, [500_000, 999]), None);
        assert_eq!(stop_until(1_000, [500_000, 1_000]), None);
        assert_eq!(stop_until(1_000, [500_000, 0]), None);
        assert_eq!(stop_until(1_000, [500_000, 1_001]), Some(1_001));
    }
}
