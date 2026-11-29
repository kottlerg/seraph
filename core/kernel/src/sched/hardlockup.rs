// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/hardlockup.rs

//! The hardlockup detector, the softlockup watchdog's per-CPU detector
//! (core/kernel/docs/scheduling-internals.md § Softlockup Watchdog, detector
//! 4).
//!
//! Each CPU's reserved cycle counter overflows after about [`PERIOD_SECONDS`]
//! of the cycles it counts, and the overflow interrupts the CPU whatever its
//! interrupt-enable state: an NMI on x86-64, the SBI SSE local PMU overflow
//! event on riscv64. The architecture's handler calls [`on_overflow`] with
//! what the interrupted frame shows, and re-arms the counter whatever the
//! outcome. A CPU interrupted in kernel mode with interrupts masked whose own
//! timer heartbeat is older than twice the heartbeat checks' grace
//! ([`stall_ticks`]) is hardlocked ([`fires`]); it prints its own frame, and
//! the first detector of the boot to claim the dump latch runs the dump.
//!
//! [`on_overflow`] runs in that context, which can interrupt any kernel code
//! with interrupts masked, a lock holder included: it takes no lock (the dump
//! only try-locks), prints through `kprintln_nmi!`, and writes only atomics.

/// The overflow period: seconds of the cycles the reserved counter counts.
/// A detection latency, not a threshold: [`fires`] decides on the heartbeat's
/// age, whenever the overflow arrives.
#[cfg_attr(
    all(target_arch = "x86_64", not(test)),
    expect(
        dead_code,
        reason = "riscv64's SSE handler is the only caller until the x86-64 overflow NMI (#1088)"
    )
)]
pub const PERIOD_SECONDS: u64 = 2;

/// The heartbeat age, in ticks, past which an overflow reports its CPU
/// hardlocked, from `grace`, the heartbeat checks' threshold: twice it. A CPU
/// wedged while another CPU still ticks is the heartbeat checks' to report,
/// within one sweep of their grace running out (at most
/// `ceil((cpu_count - 1) / 128)` scans of 0.5 s, less than the grace at every
/// CPU count). The second grace keeps this detector's report after theirs,
/// with the allowance for a starved observer the grace itself gives, so the
/// detector adds the wedged CPU's own frame to their report and is the first
/// to report only a wedge no CPU observes
/// (core/kernel/docs/scheduling-internals.md § Softlockup Watchdog).
#[must_use]
#[cfg_attr(
    all(target_arch = "x86_64", not(test)),
    expect(
        dead_code,
        reason = "riscv64's SSE handler is the only caller until the x86-64 overflow NMI (#1088)"
    )
)]
pub const fn stall_ticks(grace: u64) -> u64
{
    grace.saturating_mul(2)
}

/// Whether an overflow on a CPU reports it hardlocked: the interrupted context
/// ran in kernel mode with interrupts masked, and the CPU's own timer
/// heartbeat, stamped at `heartbeat` (0 before its first tick), is more than
/// `stall` ticks older than `now`. A context with interrupts enabled takes
/// its timer, so an idle CPU never fires, whatever its cycle counter counts
/// while it halts; user mode always runs with interrupts enabled.
#[must_use]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "kernel_mode and interrupts_masked are data: two bits of the interrupted frame"
)]
#[cfg_attr(
    all(target_arch = "x86_64", not(test)),
    expect(
        dead_code,
        reason = "riscv64's SSE handler is the only caller until the x86-64 overflow NMI (#1088)"
    )
)]
pub const fn fires(
    kernel_mode: bool,
    interrupts_masked: bool,
    heartbeat: u64,
    now: u64,
    stall: u64,
) -> bool
{
    kernel_mode && interrupts_masked && heartbeat != 0 && now > heartbeat.saturating_add(stall)
}

/// The largest value of a counter `width` bits wide; a width of 0 or of 64
/// and above is a 64-bit counter.
#[cfg_attr(
    all(target_arch = "x86_64", not(test)),
    expect(
        dead_code,
        reason = "riscv64's SSE handler is the only caller until the x86-64 overflow NMI (#1088)"
    )
)]
const fn counter_max(width: u8) -> u64
{
    if width == 0 || width >= 64
    {
        u64::MAX
    }
    else
    {
        (1u64 << width).wrapping_sub(1)
    }
}

/// The overflow period in counted cycles, for a counter of `width` bits that
/// counts `rate` cycles a second: [`PERIOD_SECONDS`] of them, at least one and
/// at most the counter's whole range.
#[must_use]
#[cfg_attr(
    all(target_arch = "x86_64", not(test)),
    expect(
        dead_code,
        reason = "riscv64's SSE handler is the only caller until the x86-64 overflow NMI (#1088)"
    )
)]
pub const fn period(rate: u64, width: u8) -> u64
{
    let cycles = rate.saturating_mul(PERIOD_SECONDS);
    let max = counter_max(width);
    if cycles == 0
    {
        1
    }
    else if cycles > max
    {
        max
    }
    else
    {
        cycles
    }
}

/// The value a counter of `width` bits starts from to overflow after
/// `period` increments (`period` from [`period`]): the counter's range less
/// `period`, so the increment that wraps it to zero is the `period`-th.
#[must_use]
#[cfg_attr(
    all(target_arch = "x86_64", not(test)),
    expect(
        dead_code,
        reason = "riscv64's SSE handler is the only caller until the x86-64 overflow NMI (#1088)"
    )
)]
pub const fn initial_value(period: u64, width: u8) -> u64
{
    counter_max(width).wrapping_sub(period).wrapping_add(1) & counter_max(width)
}

/// The cycle rate a calibration measured: `cycles` counted while a clock of
/// `clock_hz` advanced `ticks`, in cycles a second; `None` for no tick.
#[must_use]
#[cfg_attr(
    all(target_arch = "x86_64", not(test)),
    expect(
        dead_code,
        reason = "riscv64's SSE handler is the only caller until the x86-64 overflow NMI (#1088)"
    )
)]
pub fn rate(cycles: u64, ticks: u64, clock_hz: u64) -> Option<u64>
{
    if ticks == 0
    {
        return None;
    }
    let per_second = u128::from(cycles)
        .saturating_mul(u128::from(clock_hz))
        .checked_div(u128::from(ticks))?;
    Some(u64::try_from(per_second).unwrap_or(u64::MAX))
}

/// Whether a hardlockup reporter is printing ([`PrintTurn`]).
#[cfg(not(test))]
#[cfg_attr(
    all(target_arch = "x86_64", not(test)),
    expect(
        dead_code,
        reason = "riscv64's SSE handler is the only caller until the x86-64 overflow NMI (#1088)"
    )
)]
static PRINTING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The longest a reporter waits for another to finish printing, in
/// microseconds: longer than a whole dump takes at the serial line's rate, so
/// two reporters' lines do not interleave, and bounded, so a reporter that
/// never finishes delays the others only once.
#[cfg(not(test))]
#[cfg_attr(
    all(target_arch = "x86_64", not(test)),
    expect(
        dead_code,
        reason = "riscv64's SSE handler is the only caller until the x86-64 overflow NMI (#1088)"
    )
)]
const PRINT_WAIT_US: u64 = 5_000_000;

/// One reporter's turn to print: taken with a bounded wait, released on drop.
/// `kprintln_nmi!` writes whatever another CPU's write is doing, so without
/// it the CPUs of an all-CPU wedge, which overflow together, would interleave
/// their lines.
#[cfg(not(test))]
#[cfg_attr(
    all(target_arch = "x86_64", not(test)),
    expect(
        dead_code,
        reason = "riscv64's SSE handler is the only caller until the x86-64 overflow NMI (#1088)"
    )
)]
struct PrintTurn
{
    held: bool,
}

#[cfg(not(test))]
impl PrintTurn
{
    #[cfg_attr(
        all(target_arch = "x86_64", not(test)),
        expect(
            dead_code,
            reason = "riscv64's SSE handler is the only caller until the x86-64 overflow NMI (#1088)"
        )
    )]
    fn take() -> Self
    {
        use core::sync::atomic::Ordering;
        let start = crate::arch::current::timer::elapsed_us().unwrap_or(0);
        loop
        {
            if PRINTING
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return Self { held: true };
            }
            let now = crate::arch::current::timer::elapsed_us().unwrap_or(0);
            if now.saturating_sub(start) > PRINT_WAIT_US
            {
                return Self { held: false };
            }
            core::hint::spin_loop();
        }
    }
}

#[cfg(not(test))]
impl Drop for PrintTurn
{
    fn drop(&mut self)
    {
        if self.held
        {
            PRINTING.store(false, core::sync::atomic::Ordering::Release);
        }
    }
}

/// The detector's check on this CPU's own overflow, from the architecture's
/// overflow handler: `kernel_mode` and `interrupts_masked` are the
/// interrupted context's, and `print_frame` prints that context's frame
/// through `kprintln_nmi!`. On a hardlocked CPU ([`fires`]) it prints the
/// frame and the detector's line once per CPU; the first detector of the boot
/// to claim the dump latch also runs the dump, printing through
/// `kprintln_nmi!`. Defers, as the heartbeat checks do, to an in-flight TLB
/// shootdown, whose own ladder reports a stuck acknowledgement.
#[cfg(not(test))]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "kernel_mode and interrupts_masked are data: two bits of the interrupted frame"
)]
#[cfg_attr(
    all(target_arch = "x86_64", not(test)),
    expect(
        dead_code,
        reason = "riscv64's SSE handler is the only caller until the x86-64 overflow NMI (#1088)"
    )
)]
pub(crate) fn on_overflow(kernel_mode: bool, interrupts_masked: bool, print_frame: &dyn Fn())
{
    use core::sync::atomic::Ordering;
    let tps = crate::arch::current::timer::ticks_per_second();
    if tps == 0
    {
        return;
    }
    let diag = super::this_cpu_diag();
    let heartbeat = diag.tick_heartbeat.load(Ordering::Relaxed);
    let now = crate::arch::current::timer::current_tick();
    if !fires(
        kernel_mode,
        interrupts_masked,
        heartbeat,
        now,
        stall_ticks(super::heartbeat_stall_ticks(tps)),
    ) || crate::mm::tlb_shootdown::any_pending()
        || diag.hardlockup_reported.swap(true, Ordering::Relaxed)
    {
        return;
    }
    let cpu = crate::arch::current::cpu::current_cpu();
    let dump = super::watchdog_claim_dump();
    let _turn = PrintTurn::take();
    print_frame();
    crate::kprintln_nmi!(
        "watchdog: cpu{} hardlocked (last={} now={})",
        cpu,
        heartbeat,
        now
    );
    if dump
    {
        super::DUMP_FROM_NMI.store(true, Ordering::Relaxed);
        super::watchdog_dump("hardlockup: heartbeat stalled with interrupts masked");
    }
}

/// Why a CPU did not arm the detector: the step that failed, a word the
/// boot log names, and the error the firmware returned for it, 0 for none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotArmed
{
    pub reason: &'static str,
    pub error: i64,
}

impl NotArmed
{
    /// A step that failed with no firmware error.
    pub const fn because(reason: &'static str) -> Self
    {
        Self { reason, error: 0 }
    }
}

/// A firmware error code in hexadecimal, its sign kept: `-0x2`.
struct ErrorCode(i64);

impl core::fmt::Display for ErrorCode
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        let sign = if self.0 < 0 { "-" } else { "" };
        write!(f, "{sign}{:#x}", self.0.unsigned_abs())
    }
}

/// Log the outcome of arming the detector on CPU `cpu`: the boot CPU logs
/// either, an AP only a failure, which it names.
#[cfg(not(test))]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "boot is data: whether this CPU is the one that logs a success"
)]
pub(crate) fn log_arming(boot: bool, cpu: u32, outcome: Result<u64, NotArmed>)
{
    match outcome
    {
        Ok(period) if boot => crate::kprintln!("hardlockup: armed period={} cycles", period),
        Ok(_) =>
        {}
        Err(e) if boot && e.error == 0 =>
        {
            crate::kprintln!("hardlockup: not armed reason={}", e.reason);
        }
        Err(e) if boot => crate::kprintln!(
            "hardlockup: not armed reason={} error={}",
            e.reason,
            ErrorCode(e.error)
        ),
        Err(e) if e.error == 0 =>
        {
            crate::kprintln!("hardlockup: cpu{} not armed reason={}", cpu, e.reason);
        }
        Err(e) => crate::kprintln!(
            "hardlockup: cpu{} not armed reason={} error={}",
            cpu,
            e.reason,
            ErrorCode(e.error)
        ),
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a rule that fires on an idle CPU (interrupts enabled), on
    // user mode, before the CPU's first tick, or at the grace's edge.
    #[test]
    fn only_a_masked_kernel_context_with_a_stale_heartbeat_fires()
    {
        let stall = 8_000;
        assert!(fires(true, true, 1_000, 9_001, stall));
        assert!(!fires(true, true, 1_000, 9_000, stall));
        assert!(!fires(true, false, 1_000, 90_000, stall));
        assert!(!fires(false, true, 1_000, 90_000, stall));
        assert!(!fires(true, true, 0, 90_000, stall));
        // A heartbeat stamped after now (another CPU's clock read) is fresh.
        assert!(!fires(true, true, 9_500, 9_000, stall));
        assert!(!fires(true, true, u64::MAX, u64::MAX, stall));
    }

    // Defect caught: a detector that fires at the heartbeat checks' own
    // grace, so it races the observer that reports a CPU wedged while
    // another ticks and its report can come first or alone.
    #[test]
    fn the_detector_waits_a_grace_past_the_heartbeat_checks()
    {
        let grace = 8_000;
        let stall = stall_ticks(grace);
        assert_eq!(stall, 16_000);
        // Where the observer fires, and through the second grace, it does not.
        assert!(!fires(true, true, 1_000, 1_000 + grace + 1, stall));
        assert!(!fires(true, true, 1_000, 1_000 + stall, stall));
        assert!(fires(true, true, 1_000, 1_000 + stall + 1, stall));
        assert_eq!(stall_ticks(u64::MAX), u64::MAX);
    }

    // Defect caught: a period that overflows the counter's range, is zero
    // (an overflow on every increment), or ignores the rate.
    #[test]
    fn the_period_is_two_seconds_within_the_counter()
    {
        assert_eq!(period(1_000_000_000, 64), 2_000_000_000);
        assert_eq!(period(3_000_000_000, 48), 6_000_000_000);
        assert_eq!(period(1 << 40, 40), (1 << 40) - 1);
        assert_eq!(period(0, 64), 1);
        assert_eq!(period(u64::MAX, 64), u64::MAX);
        assert_eq!(period(u64::MAX, 0), u64::MAX);
    }

    // Defect caught: a start value one increment off, or past the width.
    #[test]
    fn the_initial_value_overflows_after_the_period()
    {
        for (p, width) in [
            (2_000_000_000u64, 64u8),
            (6_000_000_000, 48),
            (1, 40),
            ((1 << 40) - 1, 40),
        ]
        {
            let start = initial_value(p, width);
            let max = counter_max(width);
            assert!(start <= max);
            // `p - 1` increments reach the maximum; the `p`-th wraps.
            assert_eq!(start.wrapping_add(p - 1) & max, max, "{p} {width}");
            assert_eq!(start.wrapping_add(p) & max, 0, "{p} {width}");
        }
        assert_eq!(initial_value(u64::MAX, 64), 1);
    }

    // Defect caught: a rate that overflows the product, divides by a zero
    // window, or inverts the ratio.
    #[test]
    fn the_rate_is_the_cycles_per_clock_second()
    {
        // 1 ms of a 10 MHz timebase, 1 GHz of cycles.
        assert_eq!(rate(1_000_000, 10_000, 10_000_000), Some(1_000_000_000));
        // Host-tick counting at 3 GHz.
        assert_eq!(rate(3_000_000, 10_000, 10_000_000), Some(3_000_000_000));
        assert_eq!(rate(1, 0, 10_000_000), None);
        assert_eq!(rate(u64::MAX, 1, u64::MAX), Some(u64::MAX));
        assert_eq!(rate(0, 10, 10), Some(0));
    }

    // Defect caught: an SBI error printed in two's complement or decimal,
    // against docs/coding-standards.md § Log Messages.
    #[test]
    fn an_error_code_prints_in_signed_hexadecimal()
    {
        extern crate std;
        use std::format;
        assert_eq!(format!("{}", ErrorCode(-2)), "-0x2");
        assert_eq!(format!("{}", ErrorCode(0x10)), "0x10");
        assert_eq!(format!("{}", ErrorCode(i64::MIN)), "-0x8000000000000000");
    }
}
