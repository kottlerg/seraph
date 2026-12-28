// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/async_wake_placement.rs

//! Integration: a fair thread woken with no pass, whose preferred CPU runs
//! another thread while a CPU of its wake window idles, is placed on an idle
//! CPU by the wake itself (core/kernel/docs/scheduler.md § Thread
//! Assignment).
//!
//! ## The hazard
//!
//! A wake that keeps a fair thread on a busy preferred CPU whose load is within
//! the imbalance threshold of the least load leaves it queued behind the
//! thread the CPU runs, a load of 2 against an idle CPU's 0, while another CPU
//! idles. A producer that wakes its consumer through a notification and runs
//! on then shares one CPU with it, the consumer waiting
//! until the producer blocks or the CPU's idle push moves it a tick or two
//! later; a pipeline whose handoffs drain within a tick never runs its two
//! sides in parallel.
//!
//! ## How this exercises it
//!
//! Needs 2 CPUs (skips otherwise). The harness pins itself to the last CPU, P.
//! A worker at the default fair level runs on P, reads its own placement counts
//! (`CAP_INFO_THREAD_PLACEMENT`) while still pinned there, clears its
//! affinity, so that P is its preferred CPU, and parks on a notification. The
//! harness, blocked meanwhile, waits a further millisecond for the worker's
//! switch-out, sends the notification from P, where it runs on, and only then
//! blocks for the worker's report. The worker records the CPU it woke on and
//! the growth of its wake-move and pull counts since that read, pins itself
//! back to P, and parks again, for [`ROUNDS`] rounds.
//!
//! A last round, [`PULLED_ROUND`], has P push the worker to an idle CPU
//! before it parks: once the worker has cleared its affinity, the harness, at an RT
//! level above the worker's, spins on P without a syscall that blocks, so the
//! worker stands queued there until P's tick pushes it to an idle CPU
//! (core/kernel/docs/scheduler.md § Load Balancing). The worker records the
//! CPU it then sees itself run on, and parks. The wake usually finds that CPU,
//! its preferred one, idle, and keeps it there with no wake move, but a second
//! push may take the worker elsewhere, back to P included, before it parks or
//! after the wake and before that CPU runs it.
//!
//! ## Pass criterion
//!
//! A round that woke off P was moved off it by its wake, its wake-move count
//! grown by 1, or by a push, its wake-move count grown by 0 and its pull count
//! by at least 1; a round off P with neither fails. A push does not judge a
//! round: a CPU's idle push takes a thread that has stood queued behind its
//! running one for a tick, so a push can follow the wake's move when the CPU
//! the wake linked the worker on runs another thread; and the harness, whose RT
//! wake from its timed wait preempts the worker on P, can leave it queued there
//! between its unpin and its park, so a push can take it before the wake, which
//! then keeps it on the idle CPU the push chose. The counts cannot tell that
//! push from one after a wake that left the worker on P. At least half the
//! [`ROUNDS`] rounds are moved off P by their wake (a round whose send beat
//! the park takes the bits without a wake, and stays on P); without the rule
//! every wake links the worker on its preferred CPU, with no wake move. The
//! pulled round is judged by the CPU the worker saw itself pushed to, not the
//! one it woke on, which a second push can change: that CPU is off P, the pull
//! count grown, and the move judged by the same rule.

use core::sync::atomic::{AtomicU32, Ordering};

use syscall::{
    cap_copy, cap_create_notification, cap_delete, notification_send, notification_wait,
    notification_wait_timeout, system_info, thread_exit, thread_set_affinity, thread_yield,
};
use syscall_abi::SystemInfoType;

use crate::{ChildStack, TestContext, TestResult, spawn};

/// Wakes placed, one per round, before [`PULLED_ROUND`].
const ROUNDS: u32 = 16;

/// The round in which P pushes the worker to an idle CPU before it parks.
const PULLED_ROUND: u32 = ROUNDS + 1;

/// Rounds recorded: [`ROUNDS`], then [`PULLED_ROUND`].
const RECORDED: usize = PULLED_ROUND as usize;

/// `SYS_THREAD_SET_AFFINITY`'s value clearing a hard affinity.
const AFFINITY_ANY: u32 = u32::MAX;

/// Yields the harness or the worker takes to reach its pinned CPU.
const MAX_YIELDS: u32 = 64;

/// 1 ms waits the harness gives the worker to park, and then to report a
/// round; applied through [`crate::scaled_polls`].
const PARK_POLLS: u32 = 2_000;
const REPORT_POLLS: u32 = 2_000;

/// Wall-time budget (µs) the harness holds P in [`PULLED_ROUND`] for P to
/// push the queued worker: a guard against a push that never comes, not a
/// bound the round judges. The idle push's one-tick confirmation and its
/// try-lock retries take a few ms; a host that stops P's vCPU or the idle CPUs'
/// for the rest of a second stops the push or the worker's run after it.
/// Applied through [`crate::scaled_bound`].
const PULL_BUDGET_US: u64 = 1_000_000;

/// The round the worker is about to park for (1-based; 0 before the first).
static PARKING: AtomicU32 = AtomicU32::new(0);

/// The round in which the worker, its affinity cleared, waits on P for a push
/// ([`PULLED_ROUND`]; 0 before it).
static AWAITING_PULL: AtomicU32 = AtomicU32::new(0);

/// The CPU the worker woke on in each round, and the growth of its wake-move
/// and pull counts from its read before that round's unpin to its wake.
static WOKE_ON: [AtomicU32; RECORDED] = [const { AtomicU32::new(u32::MAX) }; RECORDED];
static MOVES: [AtomicU32; RECORDED] = [const { AtomicU32::new(0) }; RECORDED];
static PULLS: [AtomicU32; RECORDED] = [const { AtomicU32::new(0) }; RECORDED];

/// The CPU the worker saw itself run on in [`PULLED_ROUND`] once it left
/// its wait for the push ([`await_pull`]), before it parked.
static PULLED_TO: AtomicU32 = AtomicU32::new(u32::MAX);

/// Syscall failures in the worker.
static WORKER_ERRORS: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy)]
struct WorkerArgs
{
    /// The worker's copy of its own Thread cap.
    me: u64,
    /// Its copy of `go` (wait).
    go: u64,
    /// Its copy of `done` (notify).
    done: u64,
    /// P.
    home: u32,
}

static WORKER_ARGS: spawn::ArgBlock<WorkerArgs, 1> = spawn::ArgBlock::new(WorkerArgs {
    me: 0,
    go: 0,
    done: 0,
    home: 0,
});

/// The worker's stack.
static mut STACKS: [ChildStack; 1] = [const { ChildStack::ZERO }; 1];

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "async_wake_placement: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("async_wake_placement SKIP (needs 2 CPUs)");
        return Ok(());
    }
    let home = u32::try_from(cpus.saturating_sub(1))
        .map_err(|_| "async_wake_placement: CPU count past u32")?;

    let go = cap_create_notification(ctx.memory_base)
        .map_err(|_| "async_wake_placement: cap_create_notification go failed")?;
    let Ok(done) = cap_create_notification(ctx.memory_base)
    else
    {
        let _ = cap_delete(go);
        return Err("async_wake_placement: cap_create_notification done failed");
    };
    let mut worker = spawn::SpawnedChild::EMPTY;
    let result = pin_self(ctx, home).and_then(|()| rounds(ctx, home, go, done, &mut worker));
    let _ = worker.delete_thread();
    let _ = worker.delete_cspace();
    let restored = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY);
    let deleted_go = cap_delete(go);
    let deleted_done = cap_delete(done);
    result?;
    restored.map_err(|_| "async_wake_placement: restore affinity failed")?;
    deleted_go.map_err(|_| "async_wake_placement: cap_delete go failed")?;
    deleted_done.map_err(|_| "async_wake_placement: cap_delete done failed")?;
    Ok(())
}

/// The CPU this thread runs on.
#[expect(clippy::cast_possible_truncation, reason = "a CPU index fits u32")]
fn current_cpu() -> u32
{
    system_info(SystemInfoType::CurrentCpu as u64).map_or(u32::MAX, |cpu| cpu as u32)
}

/// Yield until this thread, just pinned to `cpu`, runs there.
fn reach(cpu: u32) -> bool
{
    for _ in 0..MAX_YIELDS
    {
        if current_cpu() == cpu
        {
            return true;
        }
        let _ = thread_yield();
    }
    current_cpu() == cpu
}

/// Pin the harness to `cpu` and run there.
fn pin_self(ctx: &TestContext, cpu: u32) -> TestResult
{
    thread_set_affinity(ctx.thread_cap, cpu).map_err(|_| "async_wake_placement: pin failed")?;
    if !reach(cpu)
    {
        return Err("async_wake_placement: the harness never ran on its CPU");
    }
    Ok(())
}

/// Start the worker on `home`, run the rounds, and check where the wakes
/// placed it.
fn rounds(
    ctx: &TestContext,
    home: u32,
    go: u64,
    done: u64,
    worker: &mut spawn::SpawnedChild,
) -> TestResult
{
    PARKING.store(0, Ordering::Release);
    AWAITING_PULL.store(0, Ordering::Release);
    PULLED_TO.store(u32::MAX, Ordering::Release);
    WORKER_ERRORS.store(0, Ordering::Release);
    for woke_on in &WOKE_ON
    {
        woke_on.store(u32::MAX, Ordering::Release);
    }
    for count in MOVES.iter().chain(&PULLS)
    {
        count.store(0, Ordering::Release);
    }
    let _ = notification_wait_timeout(go, 1);
    let _ = notification_wait_timeout(done, 1);
    *worker = spawn::new_child(ctx).map_err(|_| "async_wake_placement: spawn worker failed")?;
    let me = cap_copy(worker.th, worker.cs, syscall_abi::RIGHTS_THREAD_CONTROL)
        .map_err(|_| "async_wake_placement: cap_copy thread failed")?;
    let worker_go = cap_copy(go, worker.cs, syscall_abi::RIGHTS_NTF_WAIT)
        .map_err(|_| "async_wake_placement: cap_copy go failed")?;
    let worker_done = cap_copy(done, worker.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
        .map_err(|_| "async_wake_placement: cap_copy done failed")?;
    // SAFETY: slot 0 < 1; the worker has not started, and the entry's previous
    // worker, from an earlier run, has been deleted.
    let arg = unsafe {
        WORKER_ARGS.publish(
            0,
            WorkerArgs {
                me,
                go: worker_go,
                done: worker_done,
                home,
            },
        )
    };
    // SAFETY: `STACKS` is a static array of stacks, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(STACKS), 0) }?;
    // SAFETY: the stack is this test's own `STACKS` slot, on which no other
    // live thread runs (`ChildStack`'s rule).
    unsafe { spawn::configure_and_start_pinned(worker, worker_entry, stack, arg, home) }
        .map_err(|_| "async_wake_placement: start worker failed")?;

    for round in 1..=ROUNDS
    {
        wake_round(round, go, done)?;
    }
    hold_for_pull(PULLED_ROUND, done)?;
    wake_round(PULLED_ROUND, go, done)?;
    if WORKER_ERRORS.load(Ordering::Acquire) != 0
    {
        return Err("async_wake_placement: a worker syscall failed");
    }
    check(home)
}

/// One round: block while the worker, on this CPU, reaches its park and
/// switches out, wake it from this CPU, and block for its report.
fn wake_round(round: u32, go: u64, done: u64) -> TestResult
{
    let mut parking = false;
    for _ in 0..crate::scaled_polls(PARK_POLLS)
    {
        let _ = notification_wait_timeout(done, 1);
        if PARKING.load(Ordering::Acquire) == round
        {
            parking = true;
            break;
        }
    }
    if !parking
    {
        return Err("async_wake_placement: the worker never reached its park");
    }
    let _ = notification_wait_timeout(done, 1);
    notification_send(go, 1).map_err(|_| "async_wake_placement: send go failed")?;
    for _ in 0..crate::scaled_polls(REPORT_POLLS)
    {
        if notification_wait_timeout(done, 1).is_ok_and(|bits| bits != 0)
        {
            return Ok(());
        }
    }
    Err("async_wake_placement: the worker never reported its wake")
}

/// `PULLED_ROUND`: block until the worker has cleared its affinity for
/// `round` and stands queued on this CPU behind this thread, whose RT wake from
/// its timed wait preempted it, then hold the CPU, with no syscall that
/// blocks, until the worker reaches its park, which it does only off this CPU,
/// once this CPU's tick has pushed it to an idle CPU.
fn hold_for_pull(round: u32, done: u64) -> TestResult
{
    let mut unpinned = false;
    for _ in 0..crate::scaled_polls(PARK_POLLS)
    {
        let _ = notification_wait_timeout(done, 1);
        if AWAITING_PULL.load(Ordering::Acquire) == round
        {
            unpinned = true;
            break;
        }
    }
    if !unpinned
    {
        return Err("async_wake_placement: the worker never cleared its affinity for the pull");
    }
    let budget_us = crate::scaled_bound(PULL_BUDGET_US);
    let start = elapsed_us().ok_or("async_wake_placement: system_info(ElapsedUs) failed")?;
    while PARKING.load(Ordering::Acquire) != round
    {
        let now = elapsed_us().ok_or("async_wake_placement: system_info(ElapsedUs) failed")?;
        if now.wrapping_sub(start) > budget_us
        {
            return Err("async_wake_placement: the worker was not pushed off its CPU");
        }
    }
    Ok(())
}

/// Microseconds since boot, `None` when the read fails.
fn elapsed_us() -> Option<u64>
{
    system_info(SystemInfoType::ElapsedUs as u64).ok()
}

/// What moved the worker off P in a round that woke off it.
enum Left
{
    /// Its wake: one wake move.
    Wake,
    /// A push, before its park or after a wake that kept it on P: no wake
    /// move, and a pull counted.
    Pull,
}

/// What `moves` wake moves and `pulls` pulls, a round's growth of each, say
/// moved the worker off P in a round that woke off it; `None` when they
/// account for no move.
fn left_by(moves: u32, pulls: u32) -> Option<Left>
{
    match (moves, pulls)
    {
        (1, _) => Some(Left::Wake),
        (0, 1..) => Some(Left::Pull),
        _ => None,
    }
}

/// Fail a round that woke off `home` by neither a wake move nor a push, a
/// [`PULLED_ROUND`] that no push took off `home` before its park (judged by
/// the CPU the worker saw itself pushed to, [`PULLED_TO`], since a later push
/// may move it back before it runs again), or a run of [`ROUNDS`] rounds of
/// which fewer than half their wake moved off `home`.
fn check(home: u32) -> TestResult
{
    let mut placed = 0u32;
    let mut pulled = 0u32;
    for (round, ((woke_on, moves), pulls)) in
        (1..=PULLED_ROUND).zip(WOKE_ON.iter().zip(&MOVES).zip(&PULLS))
    {
        let cpu = woke_on.load(Ordering::Acquire);
        let moves = moves.load(Ordering::Acquire);
        let pulls = pulls.load(Ordering::Acquire);
        // The pulled round left home before its park, for the CPU the worker
        // saw itself run on; where it woke is logged, not judged.
        let cpu = if round == PULLED_ROUND
        {
            let pulled_to = PULLED_TO.load(Ordering::Acquire);
            crate::log_args(format_args!(
                "async_wake_placement pull round pulled_to={pulled_to} woke_on={cpu} wake_moves={moves} pulls={pulls}"
            ));
            if pulled_to == home || pulls == 0
            {
                return Err(
                    "async_wake_placement: no pull took the worker off its CPU before its park",
                );
            }
            pulled_to
        }
        else
        {
            cpu
        };
        if cpu == home
        {
            continue;
        }
        let Some(left) = left_by(moves, pulls)
        else
        {
            crate::log_args(format_args!(
                "async_wake_placement round left its CPU unexplained round={round} cpu={cpu} wake_moves={moves} pulls={pulls}"
            ));
            return Err(
                "async_wake_placement: a round left the worker's CPU by neither its wake nor a pull",
            );
        };
        if round == PULLED_ROUND
        {
            continue;
        }
        match left
        {
            Left::Wake => placed = placed.saturating_add(1),
            Left::Pull => pulled = pulled.saturating_add(1),
        }
    }
    crate::log_args(format_args!(
        "async_wake_placement placed={placed} pulled={pulled}"
    ));
    if placed < ROUNDS / 2
    {
        return Err(
            "async_wake_placement: fewer than half the wakes left a busy preferred CPU for an idle one",
        );
    }
    Ok(())
}

/// The worker's wake-move and pull counts, `None` when a read fails.
#[expect(
    clippy::cast_possible_truncation,
    reason = "each count is a 32-bit counter"
)]
fn counts(me: u64) -> Option<[u32; 2]>
{
    let moves = syscall::cap_info_thread_placement(me, syscall_abi::THREAD_PLACEMENT_WAKE_MOVES);
    let pulls = syscall::cap_info_thread_placement(me, syscall_abi::THREAD_PLACEMENT_PULLS);
    Some([moves.ok()? as u32, pulls.ok()? as u32])
}

/// Record round `round`'s CPU and count differences.
fn record(round: u32, cpu: u32, before: [u32; 2], after: [u32; 2])
{
    let Some(index) = round.checked_sub(1).and_then(|i| usize::try_from(i).ok())
    else
    {
        return;
    };
    let [moves_before, pulls_before] = before;
    let [moves_after, pulls_after] = after;
    if let (Some(woke_on), Some(moves), Some(pulls)) =
        (WOKE_ON.get(index), MOVES.get(index), PULLS.get(index))
    {
        moves.store(moves_after.wrapping_sub(moves_before), Ordering::Release);
        pulls.store(pulls_after.wrapping_sub(pulls_before), Ordering::Release);
        woke_on.store(cpu, Ordering::Release);
    }
}

/// Each round: read this thread's counts while pinned to `home`, so that no
/// push before the read moves it, clear its affinity (it stays on `home` until
/// it parks, unless a push takes it), in [`PULLED_ROUND`] wait for the push
/// ([`await_pull`]), publish the round, park on `go`, record the CPU the wake
/// placed it on and the counts' growth, pin back to `home`, return there, and
/// report on `done`.
extern "C" fn worker_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `rounds` published for this worker.
    let WorkerArgs { me, go, done, home } = unsafe { spawn::child_args(arg) };
    let fail = || {
        WORKER_ERRORS.fetch_add(1, Ordering::AcqRel);
    };
    for round in 1..=PULLED_ROUND
    {
        let before = counts(me);
        if thread_set_affinity(me, AFFINITY_ANY).is_err()
        {
            fail();
        }
        if round == PULLED_ROUND
        {
            await_pull(round, home);
        }
        PARKING.store(round, Ordering::Release);
        if notification_wait(go).is_err()
        {
            fail();
        }
        let cpu = current_cpu();
        match (before, counts(me))
        {
            (Some(before), Some(after)) => record(round, cpu, before, after),
            _ => fail(),
        }
        if thread_set_affinity(me, home).is_err() || !reach(home)
        {
            fail();
        }
        if notification_send(done, 1).is_err()
        {
            fail();
        }
    }
    thread_exit()
}

/// Publish that this thread, its affinity cleared, waits in `round` for a
/// push, and run until a CPU other than `home` runs it, or for the push
/// budget, past which it parks where it is and [`check`] fails the round;
/// record in [`PULLED_TO`] the CPU it last saw itself run on.
fn await_pull(round: u32, home: u32)
{
    AWAITING_PULL.store(round, Ordering::Release);
    let budget_us = crate::scaled_bound(PULL_BUDGET_US);
    let Some(start) = elapsed_us()
    else
    {
        return;
    };
    let mut cpu = current_cpu();
    while cpu == home
    {
        if elapsed_us().is_none_or(|now| now.wrapping_sub(start) > budget_us)
        {
            break;
        }
        cpu = current_cpu();
    }
    PULLED_TO.store(cpu, Ordering::Release);
}
