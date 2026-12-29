// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/receive_cap_race.rs

//! Stress: race a receive against the delete, the revoke or the move of the
//! capability it is made through. Once that syscall has returned, no call
//! reaches the receive and it does not stay parked, wherever it was: before
//! its capability was resolved, between that and its park, or parked
//! ([docs/ipc-design.md](../../../../docs/ipc-design.md) § Endpoints).
//!
//! ## How this exercises it
//!
//! Needs 3 CPUs. The controller runs on CPU 0, the receiver on CPU 1 and the
//! keeper on CPU 2, all three in ktest's own `CSpace`. The keeper receives on
//! the endpoint through the controller's capability all along, answers each
//! call, and receives again on `Interrupted`. Each round the controller
//! derives a capability with the Receive right and hands it to the receiver,
//! which receives through it; it takes the capability out of its slot, and
//! then calls the endpoint. The receiver receives until its handle is refused.
//!
//! In a swept round the hand-over and the removal are each followed by a spin
//! that a sweep varies from the receiver waiting up to 64 steps longer to the
//! controller doing so, so the removal crosses the receive from before its
//! capability is resolved to after its park. In every [`PARKED_EVERY`]th round
//! the controller first waits until the receiver is blocked in its receive.
//!
//! ## Pass criterion
//!
//! The keeper answers every call, and in every round the receiver ends, each
//! within the bound of its wait, having seen `Interrupted` at most once and
//! then `InvalidCapability`; in a parked round it has seen `Interrupted`. The
//! cell logs how many swept rounds ended each way.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use syscall::{
    MsgRegs, cap_create_endpoint, cap_create_thread, cap_delete, cap_derive, cap_move,
    cap_revoke_all, raw_ipc_call_timeout, raw_ipc_recv, raw_ipc_reply, system_info, thread_exit,
    thread_set_affinity, thread_yield,
};
use syscall_abi::{RIGHTS_EP_RECEIVE, SYS_IPC_RECV, SyscallError, SystemInfoType};

use crate::tally::BadTally;
use crate::{ChildStack, TestContext, TestResult, spawn};

/// The log name of this cell.
const CELL: &str = "stress::receive_cap_race";

/// Rounds of each way.
const ROUNDS: u32 = 512;

/// Every how many rounds the receiver is parked before the removal.
const PARKED_EVERY: u32 = 8;

/// Spins one step of a sweep offset is worth.
const STEP: u64 = 32;

/// Sweep offsets of the swept rounds: a round's offset runs from
/// `-SWEEP_HALF` to `SWEEP_HALF`.
const SWEEP_HALF: i64 = 64;

/// Distinct offsets of the sweep, `-SWEEP_HALF` through `SWEEP_HALF`.
const SWEEP_SPAN: u32 = 129;

/// Bound on the controller's call and on its wait for the receiver's end, in
/// milliseconds, before `crate::scaled_bound`.
const WAIT_MS: u64 = 2000;

/// Poll bound for a child to park, before `crate::scaled_polls`.
const MAX_POLLS: u32 = 2000;

/// The CPU the controller runs on.
const CONTROLLER_CPU: u32 = 0;

/// The CPU the receiver runs on.
const RECEIVER_CPU: u32 = 1;

/// The CPU the keeper runs on.
const KEEPER_CPU: u32 = 2;

/// CPUs the cell needs.
const MIN_CPUS: u64 = 3;

/// `SYS_THREAD_SET_AFFINITY`'s value clearing a hard affinity.
const AFFINITY_ANY: u32 = u32::MAX;

/// Yields the controller takes to reach its CPU.
const MAX_YIELDS: u32 = 64;

/// The label of the controller's calls and of the keeper's answers.
const LABEL_KEEPER: u64 = 0x7187;

/// The label of an answer the receiver makes, which no call may get.
const LABEL_RECEIVER: u64 = 0x7188;

/// The receiver's and the keeper's stack in `super::STRESS_STACKS`.
const RECEIVER_STACK: usize = 0;
const KEEPER_STACK: usize = 1;

/// The round whose capability [`HANDLE`] holds, 1-based so the initial 0
/// hands over none.
static ROUND: AtomicU32 = AtomicU32::new(0);

/// The capability of [`ROUND`], and the spins the receiver makes before it
/// receives through it.
static HANDLE: AtomicU64 = AtomicU64::new(0);
static DELAY: AtomicU64 = AtomicU64::new(0);

/// The last round the receiver has ended, and the receives of it that
/// returned `Interrupted`.
static ENDED: AtomicU32 = AtomicU32::new(0);
static INTERRUPTED: AtomicU32 = AtomicU32::new(0);

/// Receives of either child that returned what no round allows.
static BAD: BadTally = BadTally::new();

/// Calls the receiver took.
static STALE_CALLS: AtomicU32 = AtomicU32::new(0);

/// How a round takes the receiver's capability out of its slot.
#[derive(Clone, Copy)]
enum Way
{
    /// `cap_delete` of it.
    Delete,
    /// `cap_revoke` of the capability it is derived from.
    Revoke,
    /// `cap_move` of it, to another slot of the `CSpace`.
    Move,
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::receive_cap_race: system_info(CpuCount) failed")?;
    if cpus < MIN_CPUS
    {
        crate::log("stress::receive_cap_race SKIP (need 3+ CPUs)");
        return Ok(());
    }
    let result = pin_self(ctx).and_then(|()| rounds(ctx));
    let restored = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY);
    result?;
    restored.map_err(|_| "stress::receive_cap_race: restore affinity failed")
}

/// Pin the controller to [`CONTROLLER_CPU`] and run there.
fn pin_self(ctx: &TestContext) -> TestResult
{
    thread_set_affinity(ctx.thread_cap, CONTROLLER_CPU)
        .map_err(|_| "stress::receive_cap_race: pin failed")?;
    for _ in 0..MAX_YIELDS
    {
        if system_info(SystemInfoType::CurrentCpu as u64) == Ok(u64::from(CONTROLLER_CPU))
        {
            return Ok(());
        }
        let _ = thread_yield();
    }
    Err("stress::receive_cap_race: the controller never ran on its CPU")
}

/// Every round of every way, on one endpoint and one pair of children.
fn rounds(ctx: &TestContext) -> TestResult
{
    BAD.reset();
    STALE_CALLS.store(0, Ordering::Relaxed);
    ROUND.store(0, Ordering::Relaxed);
    ENDED.store(0, Ordering::Relaxed);
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "stress::receive_cap_race: cap_create_endpoint failed")?;
    let keeper = start(ctx, KEEPER_STACK, keeper_entry, ep, KEEPER_CPU)?;
    let receiver = start(ctx, RECEIVER_STACK, receiver_entry, 0, RECEIVER_CPU)?;

    let mut round = 0u32;
    for (way, name) in [
        (Way::Delete, " delete"),
        (Way::Revoke, " revoke"),
        (Way::Move, " move"),
    ]
    {
        let mut ended_in = [0u64; 2];
        for index in 0..ROUNDS
        {
            round = round.saturating_add(1);
            let interrupted = one(ctx, way, ep, receiver.th, round, index).inspect_err(|_| {
                crate::tally::log_cell_u64(CELL, name, u64::from(index));
            })?;
            let [refused, parked] = &mut ended_in;
            let count = if interrupted { parked } else { refused };
            *count = count.saturating_add(1);
        }
        let [refused, parked] = ended_in;
        crate::log_args(format_args!(
            "{CELL}{name} interrupted={parked} refused={refused}"
        ));
    }
    // The children go before the endpoint: neither may see `NoReceiver`.
    drop(receiver);
    drop(keeper);
    cap_delete(ep).map_err(|_| "stress::receive_cap_race: cap_delete ep failed")?;
    BAD.check(
        CELL,
        "stress::receive_cap_race: a receive returned an unexpected result",
    )
}

/// Round `round`, the `index`th of `way`: whether the receiver's receive
/// returned `Interrupted`, rather than meet a handle already refused.
fn one(
    ctx: &TestContext,
    way: Way,
    ep: u64,
    receiver: u64,
    round: u32,
    index: u32,
) -> Result<bool, &'static str>
{
    // `gone` is derived from `parent`, whose revoke reaches it wherever it
    // has moved and leaves the controller's own capability alone.
    let parent = cap_derive(ep, RIGHTS_EP_RECEIVE)
        .map_err(|_| "stress::receive_cap_race: derive of the parent failed")?;
    let gone = cap_derive(parent, RIGHTS_EP_RECEIVE)
        .map_err(|_| "stress::receive_cap_race: derive of the capability failed")?;

    let parked = index.is_multiple_of(PARKED_EVERY);
    let offset = i64::from(index % SWEEP_SPAN).saturating_sub(SWEEP_HALF);
    let spins = offset.unsigned_abs().saturating_mul(STEP);
    let (own_delay, its_delay) = if parked
    {
        (0, 0)
    }
    else if offset >= 0
    {
        (spins, 0)
    }
    else
    {
        (0, spins)
    };
    HANDLE.store(gone, Ordering::Relaxed);
    DELAY.store(its_delay, Ordering::Relaxed);
    ROUND.store(round, Ordering::Release);
    if parked
    {
        spawn::wait_until_in_syscall(receiver, SYS_IPC_RECV, crate::scaled_polls(MAX_POLLS))
            .map_err(|_| "stress::receive_cap_race: the receiver never parked")?;
    }
    spin(own_delay);
    match way
    {
        Way::Delete => cap_delete(gone),
        Way::Revoke => cap_revoke_all(parent),
        Way::Move => cap_move(gone, ctx.cspace_cap).map(drop),
    }
    .map_err(|_| "stress::receive_cap_race: the removal of the capability failed")?;

    let bound = crate::scaled_bound(WAIT_MS);
    let answer = raw_ipc_call_timeout(
        ep,
        LABEL_KEEPER,
        0,
        0,
        u32::try_from(bound).unwrap_or(u32::MAX),
        &MsgRegs::default(),
    )
    .map_err(|_| "stress::receive_cap_race: a call was not answered")?;
    if answer.label != LABEL_KEEPER || STALE_CALLS.load(Ordering::Acquire) != 0
    {
        return Err("stress::receive_cap_race: a call reached a receive whose capability was gone");
    }
    super::require_within(
        bound.saturating_mul(1000),
        "stress::receive_cap_race: a receive stayed parked after its capability had gone",
        || ENDED.load(Ordering::Acquire) == round,
    )?;
    let interrupted = INTERRUPTED.load(Ordering::Relaxed);
    if interrupted > 1 || (parked && interrupted == 0)
    {
        return Err(
            "stress::receive_cap_race: a receive was not ended once by the capability's removal",
        );
    }
    cap_revoke_all(parent)
        .and(cap_delete(parent))
        .map_err(|_| "stress::receive_cap_race: teardown of the derived caps failed")?;
    Ok(interrupted == 1)
}

/// Start a child at `entry` with `arg` in ktest's own `CSpace`, on its stack
/// `stack` and CPU `cpu`.
fn start(
    ctx: &TestContext,
    stack: usize,
    entry: extern "C" fn(u64) -> !,
    arg: u64,
    cpu: u32,
) -> Result<spawn::SpawnedChild, &'static str>
{
    let th = cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, 0)
        .map_err(|_| "stress::receive_cap_race: create child failed")?;
    let child = spawn::SpawnedChild { th, cs: 0 };
    // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let top = unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), stack) }?;
    // SAFETY: the stack is this child's `super::STRESS_STACKS` entry, this
    // test's own `ChildStack`, on which no other live thread runs
    // (`ChildStack`'s rule): the cell starts each child once.
    unsafe { spawn::configure_and_start_pinned(&child, entry, top, arg, cpu) }
        .map_err(|_| "stress::receive_cap_race: start of a child failed")?;
    Ok(child)
}

/// Spin `count` times.
fn spin(count: u64)
{
    for _ in 0..count
    {
        core::hint::spin_loop();
    }
}

/// Receiver: each round, receive through the round's capability until its
/// handle is refused.
extern "C" fn receiver_entry(_arg: u64) -> !
{
    let mut last = 0u32;
    loop
    {
        let round = ROUND.load(Ordering::Acquire);
        if round == last
        {
            core::hint::spin_loop();
            continue;
        }
        last = round;
        let ep = HANDLE.load(Ordering::Relaxed);
        let mut interrupted = 0u32;
        spin(DELAY.load(Ordering::Relaxed));
        loop
        {
            match raw_ipc_recv(ep)
            {
                Ok(_) =>
                {
                    STALE_CALLS.fetch_add(1, Ordering::AcqRel);
                    raw_ipc_reply(LABEL_RECEIVER, 0, 0, &MsgRegs::default()).ok();
                }
                Err(e) if e == SyscallError::Interrupted as i64 =>
                {
                    interrupted = interrupted.saturating_add(1);
                }
                Err(e) if e == SyscallError::InvalidCapability as i64 => break,
                Err(e) =>
                {
                    BAD.record_error(e);
                    break;
                }
            }
        }
        INTERRUPTED.store(interrupted, Ordering::Relaxed);
        ENDED.store(round, Ordering::Release);
    }
}

/// Keeper: answer every call on `ep`, receiving again on `Interrupted`.
extern "C" fn keeper_entry(ep: u64) -> !
{
    loop
    {
        match raw_ipc_recv(ep)
        {
            Ok(_) =>
            {
                raw_ipc_reply(LABEL_KEEPER, 0, 0, &MsgRegs::default()).ok();
            }
            Err(e) if e == SyscallError::Interrupted as i64 => (),
            Err(e) =>
            {
                BAD.record_error(e);
                thread_exit()
            }
        }
    }
}
