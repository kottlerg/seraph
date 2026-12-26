// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/mutual_hold.rs

//! Stress: two threads hold and release each other's address space, so each
//! can be the caller of a hold that waits for the other and the thread the
//! other's hold waits for.
//!
//! ## The hazard
//!
//! `SYS_ASPACE_HOLD` returns once no thread of the space is on a CPU, and its
//! caller spins meanwhile. Two threads that hold each other's space at once
//! would each wait for the other to leave its CPU, which neither does while it
//! spins. A caller that finds itself marked by a hold of its own space
//! therefore undoes its hold and leaves its CPU, and its call returns
//! `Interrupted` (core/kernel/src/sched/hold.rs).
//!
//! ## How this exercises it
//!
//! Each of [`ROUNDS`] rounds makes two address spaces ([`ProgramSpace`]) with one
//! thread each, pinned to CPUs 0 and 1. Each thread makes [`PAIRS`] holds
//! of the other's space, each followed by a release, back to back.
//!
//! Required: both threads finish their programs within the wait bound (a
//! deadlock, or a hold left behind by an undone call, keeps one off its CPU for
//! good); every hold returned success or `Interrupted`; the release after a
//! successful hold succeeded, and the one after an interrupted hold returned
//! `InvalidState` (the space was not left held); and across the rounds some hold
//! was interrupted, so the two calls met.
//!
//! A program is short: on a host where one thread reaches its CPU later than
//! the other by more than the other's whole program, no holds meet, and that
//! lag is much the same in every round. So after the fixed rounds, while no
//! hold has been interrupted, more rounds run, up to
//! [`super::MAX_EXTRA_ROUNDS`], with a delay between the two starts that sweeps
//! over such lags, either thread started first ([`stagger`]). The log counts
//! them.
//!
//! Needs **≥ 2 CPUs**.

use syscall::{system_info, thread_set_affinity};
use syscall_abi::{SYS_ASPACE_HOLD, SYS_ASPACE_RELEASE, SyscallError, SystemInfoType};

use crate::program_space::{Call, MAX_CALLS, ProgramSpace, STUB_VA};
use crate::tally::log_cell_u64;
use crate::{TestContext, TestResult};

/// This cell's log name.
const CELL: &str = "stress::mutual_hold";

/// Fixed rounds, each on two fresh address spaces.
const ROUNDS: u32 = 16;

/// Holds, each with its release, that each thread makes in a round.
const PAIRS: usize = MAX_CALLS / 2;

/// Scratch VAs (crate docs § Scratch VAs) of the two threads' records in
/// ktest's space.
const HOST_DATA_VAS: [u64; 2] = [0x3E_2B00_0000, 0x3E_2B10_0000];

/// Holds of a round that returned success, and `Interrupted`.
#[derive(Default)]
struct Seen
{
    held: u64,
    interrupted: u64,
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::mutual_hold: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("stress::mutual_hold SKIP (need 2+ CPUs)");
        return Ok(());
    }
    let mut seen = Seen::default();
    for _ in 0..ROUNDS
    {
        round(ctx, &mut seen, 0, 0)?;
    }
    let mut extra_rounds = 0u32;
    while seen.interrupted == 0 && extra_rounds < super::MAX_EXTRA_ROUNDS
    {
        extra_rounds = extra_rounds.saturating_add(1);
        let (first, delay) = stagger(extra_rounds);
        round(ctx, &mut seen, first, delay)?;
    }
    log_cell_u64(CELL, " held=", seen.held);
    log_cell_u64(CELL, " interrupted=", seen.interrupted);
    log_cell_u64(CELL, " extra_rounds=", u64::from(extra_rounds));
    if seen.interrupted == 0
    {
        return Err("stress::mutual_hold: no hold met the other's (never armed)");
    }
    Ok(())
}

/// The thread extra round `seq` starts first, and the spins before it starts the
/// other: 0 to 32767, a multiplicative hash of the round, the thread alternating
/// by round. ktest's own thread can share a CPU with one of the two, which then
/// runs only once it sleeps; the delay moves the two apart only in the rounds
/// that start that thread second.
fn stagger(seq: u32) -> (usize, u32)
{
    let first = usize::from((seq & 1) == 0);
    (first, seq.wrapping_mul(2_654_435_761) >> 17)
}

/// Run both programs to their end, the one of thread `first` started `delay`
/// spins before the other's, and check their results.
fn round(ctx: &TestContext, seen: &mut Seen, first: usize, delay: u32) -> TestResult
{
    let code = crate::arch::code_stub::syscall_program();
    let mut left = ProgramSpace::new(ctx, HOST_DATA_VAS[0], &code)?;
    let mut right = ProgramSpace::new(ctx, HOST_DATA_VAS[1], &code)?;
    prepare(ctx, &mut left, right.aspace(), 0)?;
    prepare(ctx, &mut right, left.aspace(), 1)?;
    let (leads, follows) = if first == 0
    {
        (&left, &right)
    }
    else
    {
        (&right, &left)
    };
    leads.start(0)?;
    for _ in 0..delay
    {
        core::hint::spin_loop();
    }
    follows.start(0)?;
    for sp in [&left, &right]
    {
        sp.wait_past(
            0,
            PAIRS.saturating_mul(2),
            0,
            "stress::mutual_hold: a thread did not finish its holds",
        )?;
    }
    check(&left, seen)?;
    check(&right, seen)
}

/// Make `sp`'s thread, pinned to `cpu`, with [`PAIRS`] holds and releases of the
/// space `other` as its program.
fn prepare(ctx: &TestContext, sp: &mut ProgramSpace, other: u64, cpu: u32) -> TestResult
{
    let handle = sp.give(other)?;
    let mut calls: [Call; PAIRS * 2] = [[SYS_ASPACE_HOLD, handle, 0, 0, 0]; PAIRS * 2];
    for call in calls.iter_mut().skip(1).step_by(2)
    {
        *call = [SYS_ASPACE_RELEASE, handle, 0, 0, 0];
    }
    sp.set_program(0, &calls)?;
    sp.add_thread(ctx, 0, STUB_VA, 0)?;
    thread_set_affinity(sp.thread(0), cpu).map_err(|_| "stress::mutual_hold: pin a thread failed")
}

/// Check each hold's result, and its release's against it.
fn check(sp: &ProgramSpace, seen: &mut Seen) -> TestResult
{
    let interrupted = (SyscallError::Interrupted as i64).cast_unsigned();
    let not_held = (SyscallError::InvalidState as i64).cast_unsigned();
    for pair in 0..PAIRS
    {
        let hold = pair.saturating_mul(2);
        let released = sp.result(0, hold.saturating_add(1));
        match sp.result(0, hold)
        {
            0 if released == 0 => seen.held = seen.held.saturating_add(1),
            word if word == interrupted && released == not_held =>
            {
                seen.interrupted = seen.interrupted.saturating_add(1);
            }
            _ =>
            {
                return Err("stress::mutual_hold: a hold or its release returned a wrong result");
            }
        }
    }
    Ok(())
}
