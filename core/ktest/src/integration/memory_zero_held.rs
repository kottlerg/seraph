// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/memory_zero_held.rs

//! Integration: a hold of an address space ends a long `SYS_MEMORY_ZERO` of a
//! thread of it at the call's next batch as a continuation, and holds the
//! thread there, at the syscall instruction with the call's arguments advanced
//! past the pages zeroed; the release completes the call
//! (core/kernel/docs/syscalls.md § Continued Syscalls, § `SYS_MEMORY_ZERO`
//! (79), § `SYS_ASPACE_HOLD` (71)). Every continued call reads the hold
//! through one test between its batches or pieces, so this case stands for all
//! of them.
//!
//! A child in a space of its own ([`ProgramSpace`]), pinned to
//! [`TARGET_CPU`], zeroes a piece of [`PIECE_PAGES`] pages in one call. The
//! harness, pinned to [`HOLD_CPU`], has written the pattern to the piece's
//! batches ([`ZeroLoop`]); it spins until the call has zeroed the first batch,
//! holds the space, and reads the child's registers
//! (`SYS_THREAD_READ_REGS`), the instruction they point at, and the piece.
//!
//! An attempt is conclusive when the registers name part of the piece as done
//! ([`continued_at`]). It passes when those pages are the piece's zeroed
//! prefix and the rest reads the pattern, now and [`SETTLE_MS`] later, the
//! child reads as stopped in user mode, and the call then returns success after
//! the release with the whole piece zero. An attempt whose call ended before the
//! hold landed tells nothing, and is made again, up to [`ATTEMPT_LIMIT`]
//! times: the hold is made at the first of 512 batches, so only a host that
//! takes the harness's CPU away for the rest of the call leaves one so.
//!
//! A kernel that runs the call to its end whatever holds its caller finds the
//! child only after the call, so no attempt is conclusive and the case fails;
//! one that continues the call from the wrong page leaves the zeroed prefix
//! apart from the registers, or the piece not all zero.

use syscall::{
    cap_info, mem_map, mem_unmap_reclaim, memory_merge, memory_split, system_info, thread_read_mem,
    thread_read_regs, thread_set_affinity, thread_sleep,
};
use syscall_abi::{
    CAP_INFO_MEMORY_SIZE, MAP_WRITABLE, PAGE_SIZE, SYS_MEMORY_ZERO, SystemInfoType,
    THREAD_REGS_STOPPED,
};

use crate::alias_span::{ARG0_OFFSET, ARG2_OFFSET, SYSCALL_INSN};
use crate::arch::code_stub::syscall_program;
use crate::program_space::{ProgramSpace, STUB_VA};
use crate::zero_loop::{BATCH_PAGES, PIECE_PAGES, ZeroLoop};
use crate::{TestContext, TestResult};

/// The CPU of the child.
const TARGET_CPU: u32 = 1;
/// The CPU of the harness.
const HOLD_CPU: u32 = 0;
/// The scratch VAs of the piece and of the child's data frame in ktest's space
/// (crate docs § Scratch VAs).
const PIECE_VA: u64 = 0x1_7800_0000;
const HOST_DATA_VA: u64 = 0x3E_2B00_0000;
/// Attempts made at most before the case fails for want of a conclusive one.
const ATTEMPT_LIMIT: u32 = 16;
/// The harness's wait for the call's first batch (ms), applied through
/// [`crate::scaled_bound`].
const FIRST_BATCH_TIMEOUT_MS: u64 = 10_000;
/// How long the harness sleeps before it reads the held piece again.
const SETTLE_MS: u64 = 10;
/// Register-file buffer size; holds the arch `TrapFrame`.
const REGS_BUF: usize = 512;
const _: () = assert!(REGS_BUF as u64 >= crate::arch::TRAP_FRAME_BYTES);

/// The piece's pattern and its zeroed prefix.
static PIECE: ZeroLoop = ZeroLoop::new(PIECE_VA);

/// What one attempt showed.
enum Attempt
{
    /// The hold found the child at a continuation of its call, and the release
    /// completed the call.
    Passed,
    /// The call ended before the hold landed: try again.
    Inconclusive,
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "memory_zero_held: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("memory_zero_held SKIP (needs 2 CPUs)");
        return Ok(());
    }
    let size = cap_info(ctx.memory_base, CAP_INFO_MEMORY_SIZE)
        .map_err(|_| "memory_zero_held: cap_info(memory_base, SIZE) failed")?;
    let keep = size
        .checked_sub(PIECE_PAGES * PAGE_SIZE)
        .ok_or("memory_zero_held: memory_base is smaller than the piece")?;
    let piece = memory_split(ctx.memory_base, keep)
        .map_err(|_| "memory_zero_held: split the piece off memory_base failed")?;
    let outcome = with_piece(ctx, piece);
    memory_merge(ctx.memory_base, piece)
        .map_err(|_| "memory_zero_held: merge the piece back failed")?;
    outcome
}

/// Map `piece`, make the attempts from [`HOLD_CPU`], and unmap it.
fn with_piece(ctx: &TestContext, piece: u64) -> TestResult
{
    // SAFETY: PIECE_VA is a scratch VA (crate docs § Scratch VAs), so the span
    // holds no Rust object or IPC page of ktest.
    unsafe {
        mem_map(
            piece,
            ctx.aspace_cap,
            PIECE_VA,
            0,
            PIECE_PAGES,
            MAP_WRITABLE,
        )
    }
    .map_err(|_| "memory_zero_held: map the piece failed")?;
    let outcome = thread_set_affinity(ctx.thread_cap, HOLD_CPU)
        .map_err(|_| "memory_zero_held: pin the harness failed")
        .and_then(|()| attempts(ctx, piece));
    let unpinned = thread_set_affinity(ctx.thread_cap, u32::MAX);
    // The reclaiming unmap returns the page tables the map drew from ktest's
    // page pool, which later tests' maps draw on.
    // SAFETY: the span is the scratch mapping above, which only the harness
    // reads.
    unsafe { mem_unmap_reclaim(ctx.aspace_cap, PIECE_VA, PIECE_PAGES) }
        .map_err(|_| "memory_zero_held: unmap the piece failed")?;
    outcome?;
    unpinned.map_err(|_| "memory_zero_held: restore the harness's affinity failed")
}

/// Make attempts until one is conclusive, at most [`ATTEMPT_LIMIT`].
fn attempts(ctx: &TestContext, piece: u64) -> TestResult
{
    for _ in 0..ATTEMPT_LIMIT
    {
        if let Attempt::Passed = attempt(ctx, piece)?
        {
            return Ok(());
        }
        crate::log("memory_zero_held attempt inconclusive");
    }
    Err("memory_zero_held: no attempt of ATTEMPT_LIMIT was conclusive")
}

/// One attempt: start the child on its call, hold it inside, judge what the
/// hold shows, and release it.
fn attempt(ctx: &TestContext, piece: u64) -> Result<Attempt, &'static str>
{
    // SAFETY: the piece is mapped writable at PIECE_VA, no reference covers it,
    // and no child runs.
    unsafe { PIECE.write_pattern() };
    let mut sp = ProgramSpace::new(ctx, HOST_DATA_VA, &syscall_program())?;
    let handle = sp.give(piece)?;
    sp.set_program(0, &[[SYS_MEMORY_ZERO, handle, 0, PIECE_PAGES, 0]])?;
    sp.add_thread(ctx, 0, STUB_VA, 0)?;
    thread_set_affinity(sp.thread(0), TARGET_CPU)
        .map_err(|_| "memory_zero_held: pin the child failed")?;
    sp.start(0)?;
    await_first_batch()?;
    sp.hold()?;
    let verdict = judge(&sp, handle)?;
    sp.release()?;
    sp.wait_past(
        0,
        1,
        0,
        "memory_zero_held: the call did not return after the release",
    )?;
    if sp.result(0, 0) != 0
    {
        return Err("memory_zero_held: the call did not return success");
    }
    // SAFETY: the piece is mapped at PIECE_VA, no reference covers it, and the
    // child's one call has returned.
    if unsafe { PIECE.zeroed_prefix() } != Ok(PIECE_PAGES)
    {
        return Err("memory_zero_held: the continued call did not zero the rest of the piece");
    }
    Ok(verdict)
}

/// Spin until the child's call has zeroed the piece's first batch.
fn await_first_batch() -> TestResult
{
    let deadline = crate::elapsed_us()
        .saturating_add(crate::scaled_bound(FIRST_BATCH_TIMEOUT_MS).saturating_mul(1000));
    // SAFETY: the piece is mapped at PIECE_VA and no reference covers it.
    while !unsafe { PIECE.first_batch_zeroed() }
    {
        if crate::elapsed_us() > deadline
        {
            return Err("memory_zero_held: the call did not zero its first batch in time");
        }
        core::hint::spin_loop();
    }
    Ok(())
}

/// Judge what the held child of `sp` shows, its call made with `handle`.
fn judge(sp: &ProgramSpace, handle: u64) -> Result<Attempt, &'static str>
{
    let mut regs = [0u8; REGS_BUF];
    let read = thread_read_regs(sp.thread(0), 0, &mut regs)
        .map_err(|_| "memory_zero_held: thread_read_regs of the held child failed")?;
    let Some(done) = continued_at(handle, &regs)
    else
    {
        return Ok(Attempt::Inconclusive);
    };
    if !at_syscall_instruction(sp, &regs)
    {
        return Err("memory_zero_held: the held child is not at its syscall instruction");
    }
    if read.held != THREAD_REGS_STOPPED
    {
        return Err("memory_zero_held: the child held at a continuation does not read as stopped");
    }
    for _ in 0..2
    {
        // SAFETY: the piece is mapped at PIECE_VA, no reference covers it, and
        // the child is held off its CPU.
        let prefix = unsafe { PIECE.zeroed_prefix() };
        if prefix != Ok(done)
        {
            crate::log_u64("memory_zero_held: pages done by the registers=", done);
            crate::log_u64(
                "memory_zero_held: zeroed prefix=",
                prefix.unwrap_or(u64::MAX),
            );
            return Err("memory_zero_held: the held child's registers and the piece disagree");
        }
        thread_sleep(SETTLE_MS).ok();
    }
    Ok(Attempt::Passed)
}

/// The pages the register file `regs` of the held child names as done, when it
/// is that of a continuation of the child's call on `piece`: the
/// syscall-number register still holds `SYS_MEMORY_ZERO`, the handle is
/// unchanged, the offset is advanced to a batch boundary inside the piece, and
/// the page count is reduced by the same pages.
fn continued_at(piece: u64, regs: &[u8]) -> Option<u64>
{
    let word = |offset| crate::spawn::reg_word(regs, offset).ok();
    let nr = word(crate::arch::SYSCALL_NR_OFFSET)?;
    let cap = word(ARG0_OFFSET)?;
    let done = word(crate::arch::ARG1_OFFSET)?;
    let left = word(ARG2_OFFSET)?;
    (nr == SYS_MEMORY_ZERO
        && cap == piece
        && done > 0
        && done < PIECE_PAGES
        && done.is_multiple_of(BATCH_PAGES)
        && PIECE_PAGES.checked_sub(done) == Some(left))
    .then_some(done)
}

/// Whether the instruction pointer of `regs` is at a syscall instruction of
/// the child's space, read through the child's cap.
fn at_syscall_instruction(sp: &ProgramSpace, regs: &[u8]) -> bool
{
    let mut insn = [0u8; SYSCALL_INSN.len()];
    crate::spawn::reg_word(regs, crate::arch::IP_OFFSET)
        .is_ok_and(|ip| thread_read_mem(sp.thread(0), ip, &mut insn).is_ok())
        && insn == SYSCALL_INSN
}
