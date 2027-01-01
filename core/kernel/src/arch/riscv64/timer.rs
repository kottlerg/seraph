// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/riscv64/timer.rs

//! RISC-V supervisor-mode timer using the Sstc extension (`stimecmp` CSR).
//!
//! The RISC-V time-compare mechanism works by scheduling a deadline: the
//! supervisor timer interrupt is pending exactly while `time` CSR ≥
//! `stimecmp`, so writing a future deadline both re-arms the timer and
//! clears the pending condition — no firmware round-trip per tick. A hart that
//! runs a thread takes a tick each period; an idle one stops its tick
//! ([`stop_tick`]) until its timer has work (`sched::idle_tick`).
//!
//! The timebase frequency is discovered by the bootloader (ACPI RHCT or the
//! DTB `/cpus` `timebase-frequency` property) and carried in
//! `KernelMmio::timebase_freq`. Sstc support, likewise discovered per hart,
//! is carried in `KernelMmio::hart_caps`. [`init`] refuses to boot when
//! either is missing: Sstc is RVA23-mandated and classified Required by
//! [platform-requirements.md](../../../../../docs/platform-requirements.md),
//! and there is no compiled-in timebase fallback.
//!
//! The monotonic clock is the `time` CSR plus one offset ([`crate::clock`]), so
//! it continues where it was across a system sleep, whether the CSR restarted or
//! ran on. Every stamp the kernel keeps and every deadline is a clock value;
//! `stimecmp` takes the `time` value a deadline falls due at. [`delay_us`] and a
//! hart's first deadline read the CSR itself.

use core::sync::atomic::{AtomicU64, Ordering};

use super::encoding::{ticks_for_period, ticks_to_us, us_to_ticks};
use super::interrupts;
#[cfg(not(test))]
use crate::clock::{self, MonotonicClock};

// ── Constants ─────────────────────────────────────────────────────────────────

/// `stimecmp` CSR number (Sstc extension). Written by CSR number because the
/// kernel's target feature set (`xtask/targets/riscv64imac-seraph-none.json`) does
/// not include Sstc, so the assembler lacks the Sstc mnemonics.
#[cfg(not(test))]
const CSR_STIMECMP: u16 = 0x14D;

// ── Tick state ────────────────────────────────────────────────────────────────

/// Scheduler ticks (timer periods) per second, `1_000_000 / period_us`;
/// returned by [`ticks_per_second`].
static TICKS_PER_SEC: AtomicU64 = AtomicU64::new(0);

/// Ticks per period (stored to rearm the timer on each interrupt).
static TIMER_PERIOD_TICKS: AtomicU64 = AtomicU64::new(0);

// ── High-resolution time state ────────────────────────────────────────────────

/// The monotonic clock over the `time` CSR, started when [`init`] arms the
/// timer ("boot time = 0").
#[cfg(not(test))]
static CLOCK: MonotonicClock = MonotonicClock::new();

/// Discovered `time` CSR frequency in Hz. Written once by [`init`] (which
/// validates it as non-zero and ≤ `u32::MAX`); zero before that.
static TIMEBASE_FREQ_HZ: AtomicU64 = AtomicU64::new(0);

// ── CSR helpers ───────────────────────────────────────────────────────────────

/// Write the Sstc supervisor timer compare CSR with the next deadline.
///
/// `val` is the absolute `time` CSR value at which the next interrupt fires.
/// The supervisor timer pending bit (`sip.STIP`) is a hardware comparison
/// (`time` ≥ `stimecmp`), so a future deadline also clears a pending tick.
#[cfg(not(test))]
fn write_stimecmp(val: u64)
{
    // SAFETY: S-mode CSR write, no memory access. Requires the Sstc
    // extension and M-mode delegation (`menvcfg.STCE`), both established
    // by the boot firmware on hardware that passes init()'s Sstc gate.
    unsafe {
        core::arch::asm!(
            "csrw {csr}, {val}",
            csr = const CSR_STIMECMP,
            val = in(reg) val,
            options(nostack, nomem),
        );
    }
}

/// Read the `time` CSR (supervisor-mode read of the machine-mode timer).
#[cfg(not(test))]
pub(super) fn read_time() -> u64
{
    let t: u64;
    // SAFETY: time CSR is always readable in S-mode; read-only, no side effects.
    unsafe {
        core::arch::asm!("csrr {0}, time", out(reg) t, options(nostack, nomem));
    }
    t
}

// ── Public interface ──────────────────────────────────────────────────────────

/// The firmware's timebase frequency (`KernelMmio::timebase_freq`), in Hz.
/// Halts the boot when it is zero (undiscovered) or above `u32::MAX`. Each
/// boot reader of the timebase (the APLIC probe's wait, then [`init`]) takes
/// it from here, so a bad timebase halts the boot with this message before
/// anything is computed from it.
pub(super) fn checked_timebase_freq() -> u64
{
    let freq = crate::platform::kernel_mmio().timebase_freq;
    if freq == 0 || freq > u64::from(u32::MAX)
    {
        crate::fatal("timebase-frequency undiscovered or out of range");
    }
    freq
}

/// Initialise the supervisor timer for periodic preemption at `period_us` µs.
///
/// Verifies the bootloader-discovered hart capabilities (Sstc) and timebase,
/// arms the first `stimecmp` deadline, stores the period, and enables
/// supervisor interrupts (`sstatus.SIE`). Refuses to boot — with a
/// diagnostic — on hardware without Sstc or without a discovered timebase,
/// per the subsystem-gate policy in
/// [platform-requirements.md](../../../../../docs/platform-requirements.md)
/// § Boot-Time Feature Gate.
///
/// Must be called after `interrupts::init()` and after
/// `platform::capture_kernel_mmio()`.
///
/// # Safety
/// Must execute in supervisor mode from a single-threaded context.
#[cfg(not(test))]
pub unsafe fn init(period_us: u64)
{
    let km = crate::platform::kernel_mmio();

    if km.hart_caps & boot_protocol::HART_CAP_SSTC == 0
    {
        // log-lint: allow(capitalised) Sstc is the extension's name
        crate::fatal("Sstc not advertised for every hart, required by RVA23");
    }
    let freq = checked_timebase_freq();
    TIMEBASE_FREQ_HZ.store(freq, Ordering::Relaxed);

    let period_ticks = ticks_for_period(freq, period_us).max(1);
    TIMER_PERIOD_TICKS.store(period_ticks, Ordering::Relaxed);
    // A zero period is taken as one microsecond.
    TICKS_PER_SEC.store(
        1_000_000u64.checked_div(period_us).unwrap_or(1_000_000),
        Ordering::Relaxed,
    );

    let now = read_time();
    write_stimecmp(now.wrapping_add(period_ticks));

    // The clock starts at the moment the timer is armed.
    CLOCK.set(0, now);

    crate::kprintln!("timer: Sstc stimecmp, timebase {} Hz", freq);

    // Enable supervisor interrupts — the timer will now fire.
    // SAFETY: stvec is installed.
    unsafe {
        interrupts::enable();
    }
}

/// Start this hart's supervisor timer with the tick rate [`init`] stored: an AP's at
/// its start, and that of a hart whose timer [`stop_this_cpu`] stopped, the boot hart
/// after a sleep or a refused one included.
///
/// The boot hart must have called [`init`] first: it populates the timebase and
/// period and gates Sstc for every hart (the bootloader confirms the
/// capability across all enabled harts, so no per-AP probe is needed).
/// Arms the first `stimecmp` deadline and enables supervisor interrupts.
///
/// # Safety
/// S-mode, where interrupts may be enabled: the caller holds no lock.
/// `interrupts::init` or [`interrupts::init_ap`] must have configured `stvec` and
/// `sie` on this hart since it last started.
#[cfg(not(test))]
pub unsafe fn init_ap(period_us: u64)
{
    let freq = TIMEBASE_FREQ_HZ.load(Ordering::Relaxed);
    if freq == 0
    {
        crate::fatal("timer: init_ap before BSP timer::init");
    }
    let mut period_ticks = TIMER_PERIOD_TICKS.load(Ordering::Relaxed);
    if period_ticks == 0
    {
        // Defensive: recompute from the stored timebase. This path should
        // not occur in practice since APs start after Phase 5.
        period_ticks = ticks_for_period(freq, period_us).max(1);
    }
    write_stimecmp(read_time().wrapping_add(period_ticks));
    // Enable supervisor interrupts — the timer will now fire.
    // SAFETY: stvec is installed, and interrupts may be enabled (contract).
    unsafe {
        interrupts::enable();
    }
}

/// No-op test stub.
#[cfg(test)]
pub unsafe fn init_ap(_period_us: u64) {}

/// Stop this hart's preemption timer, running or stopped: a deadline `time` never
/// reaches. [`init_ap`] starts it again. It raises no new tick. One raised before can
/// still be taken where interrupts are enabled, since the privileged specification
/// lets `sip.STIP` follow `stimecmp` only eventually, and its handler arms the timer
/// again.
///
/// # Safety
/// S-mode on a hart whose timer [`init`] or [`init_ap`] started, with interrupts
/// disabled.
#[cfg(not(test))]
pub unsafe fn stop_this_cpu()
{
    write_stimecmp(u64::MAX);
}

/// Make this hart's next timer interrupt come at clock `due` instead of at the
/// next tick, which its idle tick asks for (`sched::idle_tick`). A value the clock
/// has passed raises the interrupt at once.
///
/// # Safety
/// S-mode on a hart whose timer runs, with interrupts disabled.
#[cfg(not(test))]
pub unsafe fn stop_tick(due: u64)
{
    write_stimecmp(CLOCK.armed_at(due, read_time()));
}

/// Start this hart's tick again after [`stop_tick`], a period from now, and return
/// the clock now and the one at which the tick is due. A timer interrupt still
/// pending is dropped.
///
/// # Safety
/// As [`stop_tick`].
#[cfg(not(test))]
pub unsafe fn restart_tick() -> (u64, u64)
{
    let now = clock_now();
    let next = now.wrapping_add(TIMER_PERIOD_TICKS.load(Ordering::Relaxed));
    write_stimecmp(CLOCK.counter_at(next));
    (now, next)
}

/// The clock from which this hart's timer interrupt next has work of the
/// architecture's own: never, on riscv64 (`u64::MAX`).
#[cfg(not(test))]
pub fn own_work_due() -> u64
{
    u64::MAX
}

/// Handle a supervisor timer interrupt.
///
/// Called from `trap_dispatch` on scause = 5 (supervisor timer interrupt),
/// with the interrupted `sepc` when the tick interrupted U-mode (`user_pc`),
/// `None` otherwise. Reads the clock once and rearms the timer a period
/// from it, records the tick's lateness against the deadline the previous tick
/// armed (`sched::late_tick::on_tick`), then calls the scheduler tick which
/// may preempt the current thread. The monotonic tick counter is derived from the `time`
/// CSR (see [`current_tick`]) so that sleep deadlines stay phase-locked
/// with userspace `Instant::now()` regardless of which hart delivers the
/// next ISR.
pub fn handle_tick(user_pc: Option<u64>)
{
    let period = TIMER_PERIOD_TICKS.load(Ordering::Relaxed);
    // Rearm before calling schedule() so the next tick is not missed; the
    // stimecmp write also clears the pending STIP condition.
    #[cfg(not(test))]
    let times = {
        // An IPI sent through the firmware would be lost (its interrupt is not
        // enabled): a debug boot fails at the next tick instead.
        debug_assert!(
            !super::interrupts::software_interrupt_pending(),
            "riscv64: a supervisor software interrupt is pending; the kernel sends none"
        );
        let now = clock_now();
        let next = now.wrapping_add(period);
        write_stimecmp(CLOCK.counter_at(next));
        crate::sched::late_tick::on_tick(now, next, period, user_pc)
    };
    #[cfg(test)]
    let _ = (period, user_pc);
    // SAFETY: called from interrupt handler on a valid kernel stack.
    #[cfg(not(test))]
    unsafe {
        crate::sched::timer_tick(times);
    }
}

/// Return the current monotonic tick count.
///
/// Derived from the `time` CSR so that sleep deadlines and userspace
/// `Instant::now()` (which reads `elapsed_us` via `SYS_SYSTEM_INFO`) share
/// a single counter. Returns `0` if `init()` has not yet been called.
#[cfg(not(test))]
pub fn current_tick() -> u64
{
    tick_at(clock_now())
}

/// Test stub — host tests have no `time` CSR.
#[cfg(test)]
pub use crate::host::arch::current_tick;

/// The clock [`current_tick`] counts, read raw: the monotonic clock in
/// timebase ticks. A stamp taken on a hot path, which a reader converts with
/// [`tick_at`] when it needs the tick, pays a CSR read and none of
/// `current_tick`'s divisions.
#[cfg(not(test))]
#[inline]
pub fn clock_now() -> u64
{
    CLOCK.at(read_time())
}

/// Make the clock continue from `held`, the value [`clock_now`] returned just
/// before a system sleep, whatever the `time` CSR reads after it
/// (docs/power-management.md § The Monotonic Clock).
///
/// The wake calls it on the boot hart before anything reads the clock, with
/// interrupts off and before it starts another hart.
#[cfg(not(test))]
pub fn continue_clock(held: u64)
{
    CLOCK.set(held, read_time());
}

/// Microseconds on the clock of [`elapsed_us`] at which it went on after the last
/// system sleep ([`continue_clock`]), 0 while there has been none:
/// `SYS_SYSTEM_INFO(WokeAtUs)`.
#[cfg(not(test))]
pub fn woke_at_us() -> u64
{
    us_at(CLOCK.went_on_at()).unwrap_or(0)
}

/// Test stub — host tests have no `time` CSR.
#[cfg(test)]
pub fn clock_now() -> u64
{
    0
}

/// The tick [`current_tick`] returns when the clock reads `clock`, a value
/// [`clock_now`] returned: 0 before `init()`, and for a clock value from
/// before it.
#[cfg(not(test))]
pub fn tick_at(clock: u64) -> u64
{
    us_at(clock).map_or(0, |us| {
        clock::tick_of(us, TICKS_PER_SEC.load(Ordering::Relaxed))
    })
}

/// Test stub — host tests have no `time` CSR.
#[cfg(test)]
pub fn tick_at(_clock: u64) -> u64
{
    0
}

/// The first clock value in tick `tick`: [`tick_at`]'s inverse, rounded up, so a
/// timer armed for it interrupts in that tick and not at the end of the one before.
#[cfg(not(test))]
pub fn clock_at_tick(tick: u64) -> u64
{
    clock_at_us(clock::us_of_tick(
        tick,
        TICKS_PER_SEC.load(Ordering::Relaxed),
    ))
}

/// The first clock value `us` microseconds after `init()`: [`us_at`]'s inverse,
/// rounded up.
#[cfg(not(test))]
pub fn clock_at_us(us: u64) -> u64
{
    counts_of(us, TIMEBASE_FREQ_HZ.load(Ordering::Relaxed))
}

/// Return the configured number of ticks per second.
pub fn ticks_per_second() -> u64
{
    TICKS_PER_SEC.load(Ordering::Relaxed)
}

// The host tests' machine stands in for it.
#[cfg(test)]
pub use crate::host::arch::elapsed_us;

/// Return microseconds elapsed since timer initialisation, or `None` if
/// `init()` has not yet been called (pre-Phase 5).
///
/// Uses the `time` CSR directly — no interrupt dependency. Resolution is
/// one timebase tick (100 ns at 10 MHz); the value is truncated to whole µs.
#[cfg(not(test))]
pub fn elapsed_us() -> Option<u64>
{
    us_at(clock_now())
}

/// Microseconds from `init()` to the clock value `clock`, or `None` before
/// `init()`: [`elapsed_us`]'s conversion, which the late-tick record
/// (`sched::late_tick`) applies to the clock values it stamps.
#[cfg(not(test))]
pub fn us_at(clock: u64) -> Option<u64>
{
    us_of(
        clock::since_start(clock),
        TIMEBASE_FREQ_HZ.load(Ordering::Relaxed),
    )
}

/// `ticks` timebase ticks in microseconds at `rate` ticks a second
/// ([`TIMEBASE_FREQ_HZ`]); `None` while the rate is 0, before [`init`].
#[inline]
pub fn us_of(ticks: u64, rate: u64) -> Option<u64>
{
    (rate != 0).then(|| ticks_to_us(ticks, rate))
}

/// The least number of timebase ticks that [`us_of`] converts to `us` microseconds
/// at `rate` ticks a second.
#[inline]
pub fn counts_of(us: u64, rate: u64) -> u64
{
    us_to_ticks(us, rate)
}

/// The rate the clock's host tests run at, in [`us_of`]'s unit: a 10 MHz
/// timebase.
#[cfg(test)]
pub const TEST_RATE: u64 = 10_000_000;

/// Counter ticks in a microsecond at [`TEST_RATE`].
#[cfg(test)]
pub const TEST_COUNTS_PER_US: u64 = 10;

/// Busy-wait for approximately `us` microseconds using the `time` CSR.
///
/// Requires [`init`] to have run (the discovered timebase converts µs to
/// ticks); there is no pre-init fallback because no pre-init caller exists.
#[expect(
    dead_code,
    reason = "required by the arch interface (core/kernel/docs/arch-interface.md § `timer`); no \
              riscv64 caller exists"
)]
#[cfg(not(test))]
pub fn delay_us(us: u64)
{
    let freq = TIMEBASE_FREQ_HZ.load(Ordering::Relaxed);
    debug_assert!(freq != 0, "timer::delay_us before timer::init");
    let deadline = read_time().saturating_add(ticks_for_period(freq, us));
    while read_time() < deadline
    {
        core::hint::spin_loop();
    }
}

/// No-op test stub.
#[expect(
    dead_code,
    reason = "test stub of an arch-interface item (core/kernel/docs/arch-interface.md § `timer`)"
)]
#[cfg(test)]
pub fn delay_us(_us: u64) {}
