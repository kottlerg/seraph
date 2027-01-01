// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/icount.rs

//! Tier I: what a kernel path costs in retired instructions, under QEMU's
//! icount (docs/testing.md § Benchmarks).
//!
//! Under icount the cycle counter advances one per retired instruction, so at
//! one CPU the count of a window that does not idle is what the guest did in it,
//! whatever the host did meanwhile. Outside icount the counter follows the
//! host's time: a step that wakes a thread on another CPU can lose the host
//! core to that CPU's vCPU, and its cycles then say nothing of what it cost.
//! So a step that wakes a thread has its cost judged here and in no tier an
//! ordinary boot runs.
//!
//! A case that compares the cost of a step at two sizes runs its rounds in
//! Tier 1 too, on every boot, where only their calls are checked.

use syscall_abi::SystemInfoType;

use crate::unit::{revoke_calls, sent_children, sent_payer, wait_set_capacity};
use crate::{TestContext, TestResult, run_test};

/// Rounds of each size; the least count of each step is its cost. Rounds differ
/// by some tens of instructions but for one a timer tick lands in, which the
/// others leave out.
const ROUNDS: u32 = 3;

/// How many times a step may cost at the large size what it costs at the small.
/// Measured on both architectures, a step that does not pay for what the client
/// sized costs at most 1.09 times as much, and one that pays at least 13 times.
const MAX_RATIO: u64 = 2;

/// The rounds of a case, as many of each size as the count says: `Err` when a
/// call of a round failed, else the verdict on the least costs, which holds
/// under icount at one CPU alone.
type Rounds = fn(&TestContext, u32) -> Result<TestResult, &'static str>;

/// Run every Tier I case, then the architecture's own.
///
/// Out of line: `cargo xtask path-account trace` finds this function by its
/// symbol and takes no counter read made after its entry for a benchmark's
/// (xtask/README.md § `cargo xtask path-account`).
#[inline(never)]
pub fn run_all(ctx: &TestContext)
{
    run_test!("icount::sent_children", judge(ctx, sent_children::rounds));
    run_test!("icount::revoke_calls", judge(ctx, revoke_calls::rounds));
    run_test!("icount::sent_payer", judge(ctx, sent_payer::rounds));
    run_test!(
        "icount::wait_set_capacity",
        judge(ctx, wait_set_capacity::rounds)
    );
    crate::arch::run_icount(ctx);
}

/// The verdict of `rounds` at one CPU. At more the vCPUs share icount's clock,
/// so a window also counts what the others retired, and there is no verdict.
fn judge(ctx: &TestContext, rounds: Rounds) -> TestResult
{
    let cpus = syscall::system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "icount: system_info(CpuCount) failed")?;
    if cpus != 1
    {
        crate::log("SKIP (a cost is judged at one CPU)");
        return Ok(());
    }
    rounds(ctx, ROUNDS)?
}

/// Whether a step that costs `one` at the small size grew with the large one,
/// where it costs `many`.
pub fn grew(one: u64, many: u64) -> bool
{
    many > one.saturating_mul(MAX_RATIO)
}

/// The cycle counter of the CPU the thread runs on: under icount, instructions.
pub fn cycles() -> u64
{
    ::bench::Counters::open().read().cycles
}
