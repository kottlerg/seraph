// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/system_sleep.rs

//! Tier 1 tests for `SYS_SYSTEM_SLEEP`: the refusals of the system sleep entry
//! (core/kernel/docs/syscalls.md § `SYS_SYSTEM_SLEEP`).
//!
//! No case here puts the machine to sleep (`integration::system_sleep` does): a call
//! that passes every check is made only where the entry refuses it
//! (`sleep::ENTRY_REFUSES`). What the capability is, and whether the machine can
//! sleep, are the architecture's (`crate::arch::sleep`).

use syscall::{
    cap_create_notification, cap_delete, cap_derive, irq_ack, irq_register, irq_route, system_info,
    thread_set_affinity, thread_sleep, thread_yield,
};
use syscall_abi::{RIGHTS_ALL, SYS_SYSTEM_SLEEP, SyscallError, SystemInfoType};

use crate::arch::sleep;
use crate::{TestContext, TestResult};

/// `SYS_THREAD_SET_AFFINITY`'s value clearing a hard affinity.
const AFFINITY_ANY: u32 = u32::MAX;

/// An operand both architectures take: on x86-64 both sleep types 0.
const OPERAND: u64 = 0;

/// What a refusal for `error` returns.
fn refused(error: SyscallError) -> Result<(), i64>
{
    Err(error as i64)
}

/// The entry refuses, in this order, a malformed operand or a nonzero argument
/// past it, whatever the capability; a handle that names no capability or one
/// of another type; and a capability of the right type without the right. The
/// architecture's own refusals follow (`sleep::refusals`).
pub fn refuses_without_the_authority(ctx: &TestContext) -> TestResult
{
    let authority = sleep::authority(ctx).ok_or("system_sleep: ktest holds no authority")?;
    for &operand in sleep::MALFORMED_OPERANDS
    {
        if syscall::system_sleep(0, operand) != refused(SyscallError::InvalidArgument)
        {
            return Err("system_sleep: a malformed operand was not refused first");
        }
    }
    for unused in 2..6
    {
        let args: [u64; 6] = core::array::from_fn(|n| match n
        {
            0 => authority,
            1 => OPERAND,
            _ => u64::from(n == unused),
        });
        let [a0, a1, a2, a3, a4, a5] = args;
        // SAFETY: the call takes no pointer, and an argument past the operand
        // that is not 0 is refused before anything else is read
        // (raw_syscall6's contract).
        let ret = unsafe { syscall::raw_syscall6(SYS_SYSTEM_SLEEP, a0, a1, a2, a3, a4, a5) };
        if ret != SyscallError::InvalidArgument as i64
        {
            return Err("system_sleep: a nonzero unused argument was not refused");
        }
    }

    if syscall::system_sleep(0, OPERAND) != refused(SyscallError::InvalidCapability)
    {
        return Err("system_sleep: no capability was not refused");
    }
    let other = cap_create_notification(ctx.memory_base)
        .map_err(|_| "system_sleep: cap_create_notification failed")?;
    let of_another_type = syscall::system_sleep(other, OPERAND);
    cap_delete(other).ok();
    if of_another_type != refused(SyscallError::InvalidCapability)
    {
        return Err("system_sleep: a capability of another type was not refused");
    }

    let weak = cap_derive(authority, sleep::RIGHTS_WITHOUT_SLEEP)
        .map_err(|_| "system_sleep: cap_derive failed")?;
    let without_the_right = syscall::system_sleep(weak, OPERAND);
    cap_delete(weak).ok();
    if without_the_right != refused(SyscallError::InsufficientRights)
    {
        return Err("system_sleep: a capability without the right was not refused");
    }
    sleep::refusals(ctx)
}

/// On a machine that can sleep, the entry refuses with `Interrupted` while a
/// binding of a routed line owes an acknowledgement, which a binding does from
/// its first moment: the line is on the boot CPU, where every line goes while that
/// has room, and the check follows the stop of every other CPU. The caller is on
/// the boot CPU, then on the last, and every CPU runs a thread again after each
/// call. Where the entry refuses (`sleep::ENTRY_REFUSES`), it does so with
/// `NotSupported` once the binding has acknowledged. On a machine that cannot sleep,
/// `NotSupported` comes before the lines are looked at.
pub fn refuses_while_a_line_owes(ctx: &TestContext) -> TestResult
{
    // What an entry over an owed acknowledgement returns.
    let expected = if sleep::can_sleep(ctx)
    {
        SyscallError::Interrupted
    }
    else
    {
        crate::log("system_sleep: the machine offers no sleep state, so no line is looked at");
        SyscallError::NotSupported
    };
    let id = *crate::arch::ROUTABLE_HIGH_IRQ_IDS
        .first()
        .ok_or("system_sleep: no routable id")?;
    let line =
        crate::unit::hw::isolate_irq_id(ctx, id).ok_or("system_sleep: cannot isolate the line")?;
    let result = cap_create_notification(ctx.memory_base)
        .map_err(|_| "system_sleep: cap_create_notification failed")
        .and_then(|ntf| {
            let checked = line_debt(ctx, line, ntf, expected);
            cap_delete(ntf).ok();
            checked
        });
    cap_delete(line).ok();
    result
}

/// The checks of [`refuses_while_a_line_owes`] on `line`, an Interrupt cap over
/// one unrouted line, bound to `ntf`: `expected` while the line owes, and
/// `NotSupported` after where the entry refuses.
fn line_debt(ctx: &TestContext, line: u64, ntf: u64, expected: SyscallError) -> TestResult
{
    let authority = sleep::authority(ctx).ok_or("system_sleep: ktest holds no authority")?;
    let bound =
        cap_derive(line, RIGHTS_ALL).map_err(|_| "system_sleep: cap_derive of the line failed")?;
    let checked = irq_route(bound, 0)
        .and_then(|()| irq_register(bound, ntf, 0))
        .map_err(|_| "system_sleep: routing or binding the line failed")
        .and_then(|()| refused_from_each_end(ctx, authority, expected))
        .and_then(|()| {
            if !sleep::ENTRY_REFUSES
            {
                return Ok(());
            }
            irq_ack(bound).map_err(|_| "system_sleep: irq_ack failed")?;
            if syscall::system_sleep(authority, OPERAND) == refused(SyscallError::NotSupported)
            {
                every_cpu_runs(ctx)
            }
            else
            {
                Err("system_sleep: the entry did not refuse with NotSupported")
            }
        });
    cap_delete(bound).ok();
    checked
}

/// A call from the boot CPU and one from the last CPU are refused with `expected`,
/// and leave every CPU running.
fn refused_from_each_end(ctx: &TestContext, authority: u64, expected: SyscallError) -> TestResult
{
    let last = cpu_count()?.saturating_sub(1);
    let checked = [0, last].into_iter().try_for_each(|cpu| {
        run_on(ctx, cpu)?;
        if syscall::system_sleep(authority, OPERAND) != refused(expected)
        {
            return Err("system_sleep: an entry over an owed acknowledgement was not refused");
        }
        every_cpu_runs(ctx)
    });
    thread_set_affinity(ctx.thread_cap, AFFINITY_ANY).ok();
    checked
}

/// The CPUs of the boot.
fn cpu_count() -> Result<u32, &'static str>
{
    system_info(SystemInfoType::CpuCount as u64)
        .ok()
        .and_then(|cpus| u32::try_from(cpus).ok())
        .ok_or("system_sleep: system_info(CpuCount) failed")
}

/// Move the harness thread to `cpu`.
fn run_on(ctx: &TestContext, cpu: u32) -> TestResult
{
    thread_set_affinity(ctx.thread_cap, cpu)
        .and_then(|()| thread_yield())
        .map_err(|_| "system_sleep: moving the harness thread failed")?;
    if system_info(SystemInfoType::CurrentCpu as u64) == Ok(u64::from(cpu))
    {
        Ok(())
    }
    else
    {
        Err("system_sleep: the harness thread did not reach a CPU")
    }
}

/// The harness thread runs on each CPU checked, and its timed sleep there ends.
fn every_cpu_runs(ctx: &TestContext) -> TestResult
{
    let cpus = cpu_count()?;
    let checked = (0..crate::cpu_sample::count(cpus)).try_for_each(|k| {
        run_on(ctx, crate::cpu_sample::checked_cpu(k, cpus)?)?;
        thread_sleep(1).map_err(|_| "system_sleep: thread_sleep failed")
    });
    thread_set_affinity(ctx.thread_cap, AFFINITY_ANY).ok();
    checked
}
