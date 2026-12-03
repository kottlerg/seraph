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
        reason = "riscv64 measures its cycle rate; x86-64 takes the TSC rate its timer measured"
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

/// The turn the watchdog's reporters take to print ([`PrintTurn`]): the
/// holding CPU plus one, 0 while no reporter holds it.
#[derive(Debug)]
pub struct Turn
{
    holder: core::sync::atomic::AtomicU32,
}

/// How [`Turn::take`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken
{
    /// The turn is the CPU's until it releases it ([`Turn::release`]).
    Held,
    /// The CPU already holds it: a report nested in its own, an overflow
    /// handler that interrupted the CPU's report, which prints at once
    /// rather than wait on itself.
    Nested,
    /// Another CPU held it past the wait; the reporter prints without it.
    TimedOut,
}

impl Turn
{
    /// No holder.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            holder: core::sync::atomic::AtomicU32::new(0),
        }
    }

    /// Take the turn for CPU `cpu`, waiting while another CPU holds it for
    /// at most `wait_us` microseconds of the clock `now_us`.
    pub fn take(&self, cpu: u32, wait_us: u64, now_us: &mut dyn FnMut() -> u64) -> Taken
    {
        use core::sync::atomic::Ordering;
        let me = cpu.wrapping_add(1);
        let start = now_us();
        loop
        {
            match self
                .holder
                .compare_exchange(0, me, Ordering::Acquire, Ordering::Relaxed)
            {
                Ok(_) => return Taken::Held,
                Err(holder) if holder == me => return Taken::Nested,
                Err(_) =>
                {}
            }
            if now_us().saturating_sub(start) > wait_us
            {
                return Taken::TimedOut;
            }
            core::hint::spin_loop();
        }
    }

    /// Release the turn CPU `cpu` holds; a CPU that does not hold it
    /// changes nothing.
    pub fn release(&self, cpu: u32)
    {
        use core::sync::atomic::Ordering;
        let _ = self.holder.compare_exchange(
            cpu.wrapping_add(1),
            0,
            Ordering::Release,
            Ordering::Relaxed,
        );
    }
}

/// The watchdog's print turn, which every watchdog report takes
/// ([`PrintTurn`]).
#[cfg(not(test))]
static TURN: Turn = Turn::new();

/// The longest a reporter waits for another to finish printing, in
/// microseconds: longer than a dump of an ordinary registry takes at the serial
/// line's rate, so two reporters' lines do not interleave, and bounded, so a
/// reporter that has not finished, a dump that goes on through a large
/// registry one batch per tick or one that never ends, delays the others only
/// once.
#[cfg(not(test))]
const PRINT_WAIT_US: u64 = 5_000_000;

/// One watchdog report's turn to print ([`TURN`]): taken with a bounded
/// wait, released on drop. Every report takes it: the heartbeat checks' and
/// the other detectors' with the dump latch, for their whole report
/// (`sched::watchdog_claim_report`), and each hardlockup detector for its
/// lines ([`on_overflow`]). `kprintln_nmi!` writes whatever another CPU's
/// write is doing, the console lock included, so without the turn the CPUs
/// of an all-CPU wedge, which overflow together, would interleave their
/// lines, and a detector's lines would land inside another report.
#[cfg(not(test))]
pub(super) struct PrintTurn
{
    cpu: u32,
    held: bool,
}

#[cfg(not(test))]
impl PrintTurn
{
    pub(super) fn take() -> Self
    {
        let cpu = crate::arch::current::cpu::current_cpu();
        let taken = TURN.take(cpu, PRINT_WAIT_US, &mut || {
            crate::arch::current::timer::elapsed_us().unwrap_or(0)
        });
        Self {
            cpu,
            held: taken == Taken::Held,
        }
    }
}

#[cfg(not(test))]
impl PrintTurn
{
    /// Keep the turn held past this guard, for a report that goes on printing
    /// at later timer ticks of this CPU (the watchdog dump's registry walk,
    /// `sched::watchdog_dump_resume`), which releases it at its end with
    /// [`release_kept_turn`]. Returns whether a turn was kept: `false` when
    /// the take timed out, so there is none to release.
    pub(super) fn keep(mut self) -> bool
    {
        let held = self.held;
        self.held = false;
        held
    }
}

/// Release the turn this CPU kept with [`PrintTurn::keep`]; a CPU that does
/// not hold the turn changes nothing.
#[cfg(not(test))]
pub(super) fn release_kept_turn()
{
    TURN.release(crate::arch::current::cpu::current_cpu());
}

#[cfg(not(test))]
impl Drop for PrintTurn
{
    fn drop(&mut self)
    {
        if self.held
        {
            TURN.release(self.cpu);
        }
    }
}

/// The steps of one CPU's hardlockup report, which [`report`] orders.
pub trait Report
{
    /// Print the kernel-log records no reader has acknowledged.
    fn flush(&mut self);
    /// Print the interrupted context's frame.
    fn frame(&mut self);
    /// Print the detector's line.
    fn line(&mut self);
    /// Run the watchdog dump.
    fn dump(&mut self);
}

/// Whether a detector claimed the watchdog's dump latch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Latch
{
    /// This detector claimed it: its report runs the dump.
    Claimed,
    /// An earlier detector claimed it and runs the dump.
    Taken,
}

/// One CPU's hardlockup report, in its order: the kernel-log records no
/// reader has acknowledged first, as before every failure report, since in
/// an all-CPU wedge no reader runs again; then the CPU's frame and its
/// detector line; then, for the detector that claimed the dump latch
/// ([`Latch::Claimed`]), the dump.
pub fn report(steps: &mut dyn Report, latch: Latch)
{
    steps.flush();
    steps.frame();
    steps.line();
    if latch == Latch::Claimed
    {
        steps.dump();
    }
}

/// The [`Report`] of [`on_overflow`]: every line through
/// `console::nmi_write_fmt`, which takes no lock.
#[cfg(not(test))]
struct OverflowReport<'a>
{
    print_frame: &'a dyn Fn(),
    cpu: u32,
    heartbeat: u64,
    now: u64,
}

#[cfg(not(test))]
impl Report for OverflowReport<'_>
{
    fn flush(&mut self)
    {
        crate::klog::flush(crate::klog::FlushOut::Nmi);
    }

    fn frame(&mut self)
    {
        (self.print_frame)();
    }

    fn line(&mut self)
    {
        crate::kprintln_nmi!(
            critical: "watchdog: cpu{} hardlocked (last={} now={})",
            self.cpu,
            self.heartbeat,
            self.now
        );
    }

    fn dump(&mut self)
    {
        super::DUMP_FROM_NMI.store(true, core::sync::atomic::Ordering::Relaxed);
        super::watchdog_dump("hardlockup: heartbeat stalled with interrupts masked", None);
    }
}

/// The detector's check on this CPU's own overflow, from the architecture's
/// overflow handler: `kernel_mode` and `interrupts_masked` are the
/// interrupted context's, and `print_frame` prints that context's frame
/// through `kprintln_nmi!`. On a hardlocked CPU ([`fires`]) it reports
/// once per CPU, under its print turn ([`PrintTurn`]): the kernel-log
/// records no reader has acknowledged (`klog::flush` through
/// `console::nmi_write_fmt`), the frame and the detector's line, and, for
/// the first detector of the boot to claim the dump latch, the dump, printing
/// through `kprintln_nmi!` ([`report`]). Defers, as the heartbeat checks
/// do, to an in-flight TLB shootdown, whose own ladder reports a stuck
/// acknowledgement.
#[cfg(not(test))]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "kernel_mode and interrupts_masked are data: two bits of the interrupted frame"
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
    let latch = if super::watchdog_claim_dump()
    {
        Latch::Claimed
    }
    else
    {
        Latch::Taken
    };
    let _turn = PrintTurn::take();
    let mut steps = OverflowReport {
        print_frame,
        cpu: crate::arch::current::cpu::current_cpu(),
        heartbeat,
        now,
    };
    report(&mut steps, latch);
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

/// A firmware error code in the form its definition gives it, a signed
/// decimal (an SBI error, `-2`; docs/coding-standards.md § Log Messages).
struct ErrorCode(i64);

impl core::fmt::Display for ErrorCode
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        write!(f, "{}", self.0)
    }
}

/// Which CPU an arming outcome is of ([`arming_logged`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArmingCpu
{
    /// The boot CPU, which arms first.
    Boot,
    /// An AP, on a boot whose boot CPU armed (`boot_armed`) or did not.
    Ap
    {
        boot_armed: bool
    },
}

/// Whether an arming outcome takes a boot-log line: the boot CPU's always,
/// so the log says whether the detector armed; an AP's only a failure on a
/// boot whose boot CPU armed. Where the boot CPU did not arm, its line names
/// the reason, which a platform without the detector's source gives every
/// CPU, so an AP's line would repeat it once per CPU.
#[must_use]
pub const fn arming_logged(cpu: ArmingCpu, outcome: &Result<u64, NotArmed>) -> bool
{
    match cpu
    {
        ArmingCpu::Boot => true,
        ArmingCpu::Ap { boot_armed } => boot_armed && outcome.is_err(),
    }
}

/// Whether the boot CPU armed the detector, which it stores before any AP
/// starts ([`log_arming`]).
#[cfg(not(test))]
static BOOT_ARMED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Log the outcome of arming the detector on CPU `cpu`, where it takes a
/// line ([`arming_logged`]): the boot CPU logs either, an AP a failure, which
/// it names.
#[cfg(not(test))]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "boot is data: whether this CPU is the one that logs a success"
)]
pub(crate) fn log_arming(boot: bool, cpu: u32, outcome: Result<u64, NotArmed>)
{
    use core::sync::atomic::Ordering;
    let who = if boot
    {
        BOOT_ARMED.store(outcome.is_ok(), Ordering::Relaxed);
        ArmingCpu::Boot
    }
    else
    {
        // Relaxed: the boot CPU stored it before it started this AP, whose
        // start orders it.
        ArmingCpu::Ap {
            boot_armed: BOOT_ARMED.load(Ordering::Relaxed),
        }
    };
    if !arming_logged(who, &outcome)
    {
        return;
    }
    match outcome
    {
        Ok(period) if boot => crate::kprintln!("hardlockup: armed period={} cycles", period),
        Ok(_) =>
        {}
        Err(e) if boot && e.error == 0 =>
        {
            crate::kprintln!(warn: "hardlockup: not armed reason={}", e.reason);
        }
        Err(e) if boot => crate::kprintln!(
            warn: "hardlockup: not armed reason={} error={}",
            e.reason,
            ErrorCode(e.error)
        ),
        Err(e) if e.error == 0 =>
        {
            crate::kprintln!(warn: "hardlockup: cpu{} not armed reason={}", cpu, e.reason);
        }
        Err(e) => crate::kprintln!(
            warn: "hardlockup: cpu{} not armed reason={} error={}",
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

    // Defect caught: every AP repeating the boot CPU's reason, one line per
    // CPU, or an AP's own failure unlogged while the boot CPU armed.
    #[test]
    fn an_ap_logs_a_failure_only_where_the_boot_cpu_armed()
    {
        let failed = Err(NotArmed::because("no-counter"));
        assert!(arming_logged(ArmingCpu::Boot, &Ok(1)));
        assert!(arming_logged(ArmingCpu::Boot, &failed));
        assert!(arming_logged(ArmingCpu::Ap { boot_armed: true }, &failed));
        assert!(!arming_logged(ArmingCpu::Ap { boot_armed: true }, &Ok(1)));
        assert!(!arming_logged(ArmingCpu::Ap { boot_armed: false }, &failed));
        assert!(!arming_logged(ArmingCpu::Ap { boot_armed: false }, &Ok(1)));
    }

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

    // Defect caught: a report that prints the CPU's frame before the
    // kernel-log records no reader has acknowledged, or without them, so an
    // all-CPU wedge, in which no reader runs again, never shows them; or one
    // that runs the dump for a detector that did not claim it.
    #[test]
    fn a_report_flushes_the_log_before_its_frame()
    {
        extern crate std;
        use std::vec::Vec;
        struct Steps(Vec<&'static str>);
        impl Report for Steps
        {
            fn flush(&mut self)
            {
                self.0.push("flush");
            }
            fn frame(&mut self)
            {
                self.0.push("frame");
            }
            fn line(&mut self)
            {
                self.0.push("line");
            }
            fn dump(&mut self)
            {
                self.0.push("dump");
            }
        }
        let mut claimed = Steps(Vec::new());
        report(&mut claimed, Latch::Claimed);
        assert_eq!(claimed.0, ["flush", "frame", "line", "dump"]);
        let mut other = Steps(Vec::new());
        report(&mut other, Latch::Taken);
        assert_eq!(other.0, ["flush", "frame", "line"]);
    }

    // Defect caught: a print turn two CPUs hold at once, so a detector's
    // lines land inside another report; a CPU that waits on the turn it
    // holds (an overflow nested in its own report, stalled for the whole
    // wait); a wait without bound; or a release by a CPU that does not hold
    // the turn.
    #[test]
    fn the_print_turn_is_one_cpus_and_its_wait_is_bounded()
    {
        let turn = Turn::new();
        let mut clock = 0u64;
        let mut tick = move || {
            clock = clock.wrapping_add(10);
            clock
        };
        assert_eq!(turn.take(1, 100, &mut tick), Taken::Held);
        assert_eq!(turn.take(1, 100, &mut tick), Taken::Nested);
        assert_eq!(turn.take(2, 100, &mut tick), Taken::TimedOut);
        turn.release(2);
        assert_eq!(turn.take(2, 100, &mut tick), Taken::TimedOut);
        turn.release(1);
        assert_eq!(turn.take(2, 100, &mut tick), Taken::Held);
        assert_eq!(turn.take(0, 0, &mut tick), Taken::TimedOut);
        turn.release(2);
        assert_eq!(turn.take(0, 0, &mut tick), Taken::Held);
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

    // Defect caught: an SBI error printed in two's complement or hexadecimal,
    // not in the signed decimal its definition gives it, against
    // docs/coding-standards.md § Log Messages.
    #[test]
    fn an_error_code_prints_in_signed_decimal()
    {
        extern crate std;
        use std::format;
        assert_eq!(format!("{}", ErrorCode(-2)), "-2");
        assert_eq!(format!("{}", ErrorCode(0x10)), "16");
        assert_eq!(format!("{}", ErrorCode(i64::MIN)), "-9223372036854775808");
    }
}
