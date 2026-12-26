// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/hold_wake_race.rs

//! Stress: hold and release an address space while a delivery wakes its parked
//! thread, and check that the thread takes every delivery exactly once.
//!
//! ## The hazard
//!
//! `SYS_ASPACE_HOLD` marks a parked thread, and the wake that ends its park
//! then leaves the thread stopped instead of runnable;
//! `SYS_ASPACE_RELEASE` unmarks a thread still parked and starts one a wake
//! stopped (core/kernel/src/sched/hold.rs). The wake and both walks decide
//! under the thread's `sched_lock`. A wake that read the mark before a release
//! cleared it, and stopped the thread after the release had passed it, would
//! leave the thread stopped in a free space for good; a release that started a
//! thread whose wake was still under way would run it twice, or before its
//! delivery was deposited.
//!
//! ## How this exercises it
//!
//! A child pinned to CPU 1, in its own address space ([`ProgramSpace`]),
//! receives [`ROUNDS`] entries from an event queue, one after another. A sender
//! pinned to CPU 2 posts one entry a round. The controller, pinned to CPU 0,
//! waits in each round until the child reads parked in its receive, lets the
//! sender post after a varying delay, and holds and releases the child's space
//! after a varying delay of its own, so the post's wake lands before, during or
//! after either walk. In every [`HELD_EVERY`]th round it lets the sender post
//! only once the hold has returned and releases only once the post has, so some
//! wakes are known to land under a complete hold whatever the host's timing.
//!
//! Required: the child reads parked again in every round (a wake lost to the
//! hold leaves it stopped, its receive never made again); after the last
//! round every receive has returned success, and the queue is empty (a receive
//! that returned with no entry would leave one behind).
//!
//! Needs **≥ 3 CPUs**.

use core::sync::atomic::{AtomicU32, Ordering};

use syscall::{
    cap_copy, cap_delete, event_post, event_queue_create, event_try_recv, system_info, thread_exit,
    thread_read_regs, thread_set_affinity,
};
use syscall_abi::{
    RIGHTS_EQ_POST, SYS_EVENT_RECV, SyscallError, SystemInfoType, THREAD_REGS_SYSCALL,
};

use crate::program_space::{ProgramSpace, STUB_VA};
use crate::{ChildStack, TestContext, TestResult, spawn};

/// Rounds, each one delivery and one hold.
const ROUNDS: u32 = 1000;

/// Every this many rounds, the delivery is made under a complete hold.
const HELD_EVERY: u32 = 8;

/// CPUs needed: the controller, the child and the sender.
const MIN_CPUS: u64 = 3;

/// The participants' CPUs.
const CONTROLLER_CPU: u32 = 0;
const CHILD_CPU: u32 = 1;
const SENDER_CPU: u32 = 2;

/// Capacity of the queue: a round posts one entry, and the child has taken it
/// before the next.
const QUEUE_CAPACITY: u32 = 4;

/// Scratch VA (crate docs § Scratch VAs) of the child's records in ktest's
/// space.
const HOST_DATA_VA: u64 = 0x3E_2B00_0000;

/// Bound on the controller's waits for the child to park and for the sender to
/// post, in microseconds, through [`crate::scaled_bound`].
const ROUND_WAIT_US: u64 = 2_000_000;

/// Controller → sender: the round, counted from 1, whose entry it is to post;
/// `u32::MAX` ends it.
static ARMED: AtomicU32 = AtomicU32::new(0);
/// Sender → controller: the round whose post has returned.
static POSTED: AtomicU32 = AtomicU32::new(0);
/// Set by the sender when a post fails.
static POST_FAILED: AtomicU32 = AtomicU32::new(0);

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::hold_wake_race: system_info(CpuCount) failed")?;
    if cpus < MIN_CPUS
    {
        crate::log("stress::hold_wake_race SKIP (need 3+ CPUs)");
        return Ok(());
    }
    thread_set_affinity(ctx.thread_cap, CONTROLLER_CPU)
        .map_err(|_| "stress::hold_wake_race: pin controller failed")?;
    let result = with_queue(ctx);
    let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "stress::hold_wake_race: restore controller affinity failed");
    result?;
    restore
}

/// Make the queue, run the cell on it, and delete it.
fn with_queue(ctx: &TestContext) -> TestResult
{
    let queue = event_queue_create(ctx.memory_base, QUEUE_CAPACITY)
        .map_err(|_| "stress::hold_wake_race: event_queue_create failed")?;
    let result = cell(ctx, queue);
    let deleted =
        cap_delete(queue).map_err(|_| "stress::hold_wake_race: delete of the queue failed");
    result?;
    deleted
}

/// Start the child and the sender, run the rounds, and check that the child took
/// every entry. Both are deleted when their guards drop.
fn cell(ctx: &TestContext, queue: u64) -> TestResult
{
    for counter in [&ARMED, &POSTED, &POST_FAILED]
    {
        counter.store(0, Ordering::Release);
    }
    let mut sp = ProgramSpace::new(ctx, HOST_DATA_VA, &crate::arch::code_stub::syscall_repeat())?;
    let handle = sp.give(queue)?;
    sp.set_repeat(0, [SYS_EVENT_RECV, handle, 0, 0, 0], u64::from(ROUNDS))?;
    sp.add_thread(ctx, 0, STUB_VA, 0)?;
    thread_set_affinity(sp.thread(0), CHILD_CPU)
        .map_err(|_| "stress::hold_wake_race: pin child failed")?;
    sp.start(0)?;

    let sender = spawn::new_child(ctx)?;
    let post_end = cap_copy(queue, sender.cs, RIGHTS_EQ_POST)
        .map_err(|_| "stress::hold_wake_race: cap_copy of the queue failed")?;
    // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), 0) }?;
    // SAFETY: the stack is `super::STRESS_STACKS[0]`, this cell's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    unsafe {
        spawn::configure_and_start_pinned(&sender, sender_entry, stack, post_end, SENDER_CPU)
    }?;

    let result = rounds(&sp);
    ARMED.store(u32::MAX, Ordering::Release);
    result?;
    sp.wait_past(
        0,
        1,
        0,
        "stress::hold_wake_race: the child did not finish its receives",
    )?;
    if sp.result(0, 0) != 0
    {
        return Err("stress::hold_wake_race: a receive of the child failed");
    }
    if event_try_recv(queue) != Err(SyscallError::WouldBlock as i64)
    {
        return Err("stress::hold_wake_race: a receive returned without taking an entry");
    }
    Ok(())
}

/// Run the rounds.
fn rounds(sp: &ProgramSpace) -> TestResult
{
    for round in 1..=ROUNDS
    {
        await_parked(sp.thread(0))?;
        if round.is_multiple_of(HELD_EVERY)
        {
            sp.hold()?;
            ARMED.store(round, Ordering::Release);
            await_posted(round)?;
            sp.release()?;
        }
        else
        {
            ARMED.store(round, Ordering::Release);
            // A hash other than the sender's, so the two delays vary apart.
            spin((round ^ 0x3C3C).wrapping_mul(3_266_489_917));
            sp.hold()?;
            spin(round.wrapping_mul(0x9E37_79B1).rotate_left(7));
            sp.release()?;
            await_posted(round)?;
        }
        if POST_FAILED.load(Ordering::Acquire) != 0
        {
            return Err("stress::hold_wake_race: a post failed");
        }
    }
    Ok(())
}

/// Spin 0 to 1023 rounds, the top bits of `hash`.
fn spin(hash: u32)
{
    for _ in 0..(hash >> 22)
    {
        core::hint::spin_loop();
    }
}

/// Wait until the child reads parked in its receive.
fn await_parked(child: u64) -> TestResult
{
    let mut regs = [0u8; 8];
    super::require_within(
        crate::scaled_bound(ROUND_WAIT_US),
        "stress::hold_wake_race: the child did not park in its next receive",
        // A running child is refused, which is not yet the state awaited.
        || thread_read_regs(child, 0, &mut regs).is_ok_and(|read| read.held == THREAD_REGS_SYSCALL),
    )
}

/// Wait until the sender's post of `round` has returned.
fn await_posted(round: u32) -> TestResult
{
    super::require_within(
        crate::scaled_bound(ROUND_WAIT_US),
        "stress::hold_wake_race: the sender did not post",
        || POSTED.load(Ordering::Acquire) == round,
    )
}

/// Sender: post one entry for each round it is armed for, after a varying
/// delay.
extern "C" fn sender_entry(queue: u64) -> !
{
    let mut done = 0u32;
    loop
    {
        let armed = ARMED.load(Ordering::Acquire);
        if armed == u32::MAX
        {
            thread_exit()
        }
        if armed == done
        {
            core::hint::spin_loop();
            continue;
        }
        spin(armed.wrapping_mul(2_654_435_761));
        if event_post(queue, u64::from(armed)).is_err()
        {
            POST_FAILED.store(1, Ordering::Release);
        }
        done = armed;
        POSTED.store(armed, Ordering::Release);
    }
}
