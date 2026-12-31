// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/x86_64/irq_level_no_false_recovery.rs

//! Integration (x86-64): the I/O APIC's stuck-entry check recovers no
//! level-triggered line that is delivering, nor one that is idle.
//!
//! Each CPU with a level-triggered line routed to it checks the line's
//! redirection entry about every 100 ms, and EOIs the pin of an entry that reads
//! unmasked with Remote IRR set, at two checks in a row, while the CPU holds the
//! vector in neither its IRR nor its ISR (`core/kernel/src/arch/x86_64/ioapic.rs`
//! module doc § Stuck entries). A line in service passes through that reading
//! at every delivery, between the I/O APIC's send and the handler's mask, with
//! the vector in the CPU's IRR or ISR; a check that read the two out of order,
//! or ignored the CPU's registers, would recover it.
//!
//! The stand-in device is the UART level rig of `irq_shared_line`: the
//! UART line, routed level-triggered and active-high, raised by the UART's
//! transmit-empty interrupt (`crate::arch::serial::raise_tx_interrupt`). One
//! binding on it, and then:
//!
//! 1. a storm: the line held asserted across [`STORM_MS`] (more than five check
//!    periods), acknowledged at each delivery, so every unmask is delivered at
//!    once; every acknowledgement must be followed by a delivery;
//! 2. an idle line: lowered, acknowledged and left unmasked for [`IDLE_MS`]
//!    (more than two check periods), while the thread sleeps on the CPU the line is
//!    routed to, which idles with its tick stopped
//!    (`core/kernel/docs/scheduler.md` § The Stopped Tick). The halts of its idle
//!    thread count its timer interrupts: it takes one for each check, which it arms
//!    its timer for, and few others;
//! 3. the kernel log since the storm began must hold no recovery line
//!    ([`RECOVERY_WORDS`]).

use syscall::{
    IRQ_MODE_LEVEL, RIGHTS_ALL, cap_create_notification, cap_delete, cap_derive, irq_ack,
    irq_register, irq_route, kernel_log_read, notification_wait_timeout, thread_set_affinity,
};
use syscall_abi::{KLOG_RECORD_MAX, kernel_log_records};

use crate::arch::serial::{UART_IRQ, quiet_tx_interrupt, raise_tx_interrupt};
use crate::{TestContext, TestResult};

/// How long the line is held asserted, in ms: more than five check periods.
const STORM_MS: u64 = 600;
/// How long the line is left unmasked and idle, in ms: more than two check
/// periods, so a line suspected at one check would be recovered at the next, and two
/// of the longest intervals an idle CPU with no line lets pass.
const IDLE_MS: u64 = 1000;
/// The interval between two checks (`ioapic::CHECK_PERIOD_MS`), in ms.
const CHECK_PERIOD_MS: u64 = 100;
/// The least halts of the line's CPU in one [`IDLE_MS`]: a CPU that checks its line
/// takes ten timer interrupts there, of which a host that holds the CPU can merge some,
/// and one that arms its timer for no check takes three.
const LEAST_HALTS: u64 = 7;
/// The halts allowed beside one per check, as in `integration::idle_tick_stops`.
const OTHER_HALTS: u64 = 10;
/// Windows of [`IDLE_MS`] before the CPU's timer fails.
const WINDOWS: u32 = 3;
/// The CPU the line is routed to: the boot CPU, while it has a free vector
/// (`interrupts::route_device_irq`).
const LINE_CPU: u32 = 0;
/// The affinity argument that clears a thread's hard affinity.
const AFFINITY_ANY: u32 = u32::MAX;
/// Wait for a delivery that must come, in ms, through [`crate::scaled_bound`].
const DELIVERY_TIMEOUT_MS: u64 = 1000;
/// The words of the kernel's recovery line (`ioapic::check_line`).
const RECOVERY_WORDS: &[u8] = b"ioapic: stuck entry recovered";

pub fn run(ctx: &TestContext) -> TestResult
{
    if !crate::serial::is_ready()
    {
        return Err("integration::irq_level_no_false_recovery: UART not initialised");
    }
    if ctx.kernel_log_cap == 0
    {
        return Err("integration::irq_level_no_false_recovery: no KernelLog descriptor");
    }
    let line = crate::unit::hw::isolate_irq_id(ctx, UART_IRQ)
        .ok_or("integration::irq_level_no_false_recovery: cannot derive the UART line")?;
    let result = cap_derive(line, RIGHTS_ALL)
        .map_err(|_| "integration::irq_level_no_false_recovery: cap_derive failed")
        .and_then(|holder| {
            let result = on_line(ctx, holder);
            quiet_tx_interrupt();
            cap_delete(holder).ok();
            result
        });
    cap_delete(line).ok();
    result
}

/// Route `holder`'s line level-triggered, bind it, and run the module doc's
/// steps.
fn on_line(ctx: &TestContext, holder: u64) -> TestResult
{
    irq_route(holder, IRQ_MODE_LEVEL)
        .map_err(|_| "integration::irq_level_no_false_recovery: route refused")?;
    let ntf = cap_create_notification(ctx.memory_base)
        .map_err(|_| "integration::irq_level_no_false_recovery: cap_create_notification failed")?;
    let result = irq_register(holder, ntf, IRQ_MODE_LEVEL)
        .map_err(|_| "integration::irq_level_no_false_recovery: binding refused")
        .and_then(|()| {
            crate::klog::drain();
            let from = crate::klog::written().saturating_add(1);
            storm(holder, ntf)?;
            let idled = idle(ctx, holder);
            thread_set_affinity(ctx.thread_cap, AFFINITY_ANY).ok();
            idled?;
            no_recovery_since(ctx.kernel_log_cap, from)
        });
    cap_delete(ntf).ok();
    result
}

/// Step 1: hold the line asserted and acknowledge each delivery until
/// [`STORM_MS`] have passed; every acknowledgement must be followed by a
/// delivery.
fn storm(holder: u64, ntf: u64) -> TestResult
{
    raise_tx_interrupt();
    let start = crate::elapsed_us();
    loop
    {
        // The binding owes from its registration, so the first acknowledgement
        // unmasks the line, and each later one too.
        irq_ack(holder).map_err(|_| "integration::irq_level_no_false_recovery: irq_ack failed")?;
        match notification_wait_timeout(ntf, crate::scaled_bound(DELIVERY_TIMEOUT_MS))
        {
            Ok(bits) if bits & 1 != 0 =>
            {}
            _ =>
            {
                return Err(
                    "integration::irq_level_no_false_recovery: an asserted level line was not \
                     delivered at its unmask",
                );
            }
        }
        if crate::elapsed_us().saturating_sub(start) >= STORM_MS.saturating_mul(1000)
        {
            return Ok(());
        }
    }
}

/// Step 2: lower the line, acknowledge the last delivery, and leave the line
/// unmasked and idle for [`IDLE_MS`], asleep on its CPU, whose halts it counts.
/// The thread stays pinned there.
fn idle(ctx: &TestContext, holder: u64) -> TestResult
{
    quiet_tx_interrupt();
    irq_ack(holder).map_err(|_| "integration::irq_level_no_false_recovery: irq_ack failed")?;
    for _ in 0..WINDOWS
    {
        let (halts, slept_ms) = crate::integration::idle_tick_stops::halts_over_a_sleep(
            ctx.thread_cap,
            LINE_CPU,
            IDLE_MS,
        )?;
        let most = slept_ms
            .div_ceil(CHECK_PERIOD_MS)
            .saturating_add(OTHER_HALTS);
        crate::log_args(format_args!(
            "irq_level_no_false_recovery: slept_ms={slept_ms} halts={halts} least={LEAST_HALTS} \
             most={most}"
        ));
        if halts >= LEAST_HALTS && halts <= most
        {
            return Ok(());
        }
    }
    Err(
        "integration::irq_level_no_false_recovery: an idle CPU with a level line did not have its \
         timer interrupt at the line's checks",
    )
}

/// Step 3: read the kernel log from record `from` on, leaving ktest's
/// acknowledgement as it is, and fail on a recovery line.
fn no_recovery_since(cap: u64, from: u64) -> TestResult
{
    // One record of the longest line at least; each read returns whole records.
    let mut buf = [0u8; KLOG_RECORD_MAX];
    let mut next = from;
    loop
    {
        let n = kernel_log_read(cap, next, crate::klog::written(), &mut buf)
            .map_err(|_| "integration::irq_level_no_false_recovery: kernel_log_read failed")?;
        if n == 0
        {
            return Ok(());
        }
        for rec in kernel_log_records(buf.get(..n).unwrap_or_default())
        {
            if rec
                .text
                .windows(RECOVERY_WORDS.len())
                .any(|words| words == RECOVERY_WORDS)
            {
                return Err(
                    "integration::irq_level_no_false_recovery: a level line in service was \
                     recovered as stuck",
                );
            }
            next = rec.seq.saturating_add(1);
        }
    }
}
