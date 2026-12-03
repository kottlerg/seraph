// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/stop_fault_sender.rs

//! Stress: stop and restart a thread faulting in a loop while its fault
//! handler dequeues each fault from the endpoint's send queue and replies
//! `RESUME`, so a stop's cancellation of a fault delivery races the
//! handler's receive and reply.
//!
//! ## The hazard
//!
//! A faulting thread whose handler is not yet receiving is queued on the
//! handler endpoint's send queue (`BlockedOnSend`, in fault delivery); once
//! the handler has received the fault it awaits the reply. A stop cancels
//! either park, by unlinking the faulter from the send queue or by claiming
//! the reply first, and the start that follows delivers the fault again
//! (`cancel_ipc_block` in core/kernel/src/syscall/thread.rs;
//! docs/fault-handling.md § Delivery, Resume, and Kill). A cancel that lost
//! the unlink or the reply claim owns nothing: the handler's `RESUME` stands
//! and the faulter resumes when started. Either way the faulter must never
//! die, and every reply that returned `Ok` must resume exactly one fault.
//!
//! ## How this exercises it
//!
//! A faulter on CPU 1 loops: count an attempt, store to an unmapped page
//! (faulting), unmap the page the handler mapped, count the completion. A
//! handler on CPU 2 loops: spin a varying delay (so the faulter is usually
//! queued before the receive), receive, map the page, reply `RESUME`, and
//! count the reply if it returned `Ok`. A reply that failed lost its claim
//! to a stop, which leaves the page mapped and the fault to be delivered
//! again; the handler maps nothing for the next fault it receives, counts it
//! as a redelivery, and replies `RESUME`. The controller, pinned to CPU 0,
//! runs [`CYCLES`] rounds:
//! wait for a fault attempt in flight and for the handler's
//! next receive entry, spin a varying phase (short on odd rounds, so stops
//! cluster around the dequeue; long on even ones, so they also land after the
//! reply), stop the faulter, restart it, and wait for it to complete the fault.
//! Every wait is bounded; one that expires is tallied and the round proceeds.
//! A stop lands between the handler's receive and its reply only when the
//! host runs CPUs 0 and 2 at once in that short window, which a host that
//! does not run the guest's CPUs at once does in few rounds or none; so while
//! no reply has failed, held rounds run past [`CYCLES`], up to
//! [`super::MAX_EXTRA_ROUNDS`]: the handler holds the reply to the fault it
//! receives in one until the controller's stop has returned (bounded by
//! [`HOLD_WAIT_US`]), so that stop claims the received fault. The log counts
//! the held rounds run.
//! The controller drains the kernel log at the top of each round and in its
//! wait for the handler's quit answer, so the reader stays attached: between
//! two drains a round runs at most three in-round waits of [`ROUND_WAIT_US`],
//! far inside the kernel's `KLOG_STALL_MS`
//! (core/kernel/docs/kernel-log.md § Readers).
//!
//! Required at the end: the faulter never died (a death fails the round at
//! once, and the kernel's record of the killed fault is written whole), the
//! completed faults equal the `Ok` replies, the redeliveries the handler
//! received equal its failed replies, no map, unmap, or receive failed, and
//! the race armed: some stop landed with a fault attempt in flight that the
//! faulter then completed, and some stop claimed a received fault before its
//! reply.
//!
//! Needs **≥ 3 CPUs**.

use core::sync::atomic::{AtomicU32, Ordering};

use ipc::IpcMessage;
use ipc::recv_guard::RecvGuard;
use syscall::{
    cap_create_endpoint, cap_create_notification, cap_create_thread, cap_delete, ipc_buffer_set,
    mem_map, mem_unmap, notification_send, notification_wait, system_info, thread_configure,
    thread_exit, thread_set_affinity, thread_sleep, thread_start, thread_stop,
};
use syscall_abi::{
    EXIT_VOLUNTARY, FAULT_LABEL, FAULT_REPLY_KILL, FAULT_REPLY_RESUME, MAP_WRITABLE, SyscallError,
    SystemInfoType,
};

use crate::tally::{BadTally, log_error};
use crate::{ChildStack, TestContext, TestResult, spawn};

/// This cell's log name.
const CELL: &str = "stress::stop_fault_sender";

/// Stop/start rounds.
const CYCLES: u32 = 1000;

/// The controller's, the faulter's, and the handler's CPUs. The syncer shares
/// the faulter's: it runs only once the faulter exited, and parks in its
/// notification wait before.
const CONTROLLER_CPU: u32 = 0;
const FAULTER_CPU: u32 = 1;
const HANDLER_CPU: u32 = 2;
const SYNCER_CPU: u32 = FAULTER_CPU;

/// CPUs needed: one each for the controller, the faulter, and the handler, the
/// syncer sharing the faulter's.
const MIN_CPUS: u64 = 3;

/// Unmapped user VA the faulter stores to; canonical in every paging mode
/// (below the 2^38 Sv39 user half). Distinct from other tests' VAs.
const RESERVED_VA: u64 = 0x3E_8000_0000;

/// Badge bound with the fault handler and delivered in each fault message.
const FAULT_BADGE: u64 = 0xC0FF_EE08;

/// Label of the syncer's call to the handler, which answers it and exits.
/// The handler exits on nothing else short of its receive guard's fatal exit
/// (a failed receive is retried), and the controller's wait for an answer
/// polls the handler's exit, so a call left queued on an endpoint nothing
/// receives on blocks only the syncer.
const QUIT_LABEL: u64 = 0x5EC1;

/// Bound on each in-round wait, in microseconds.
const ROUND_WAIT_US: u64 = 100_000;

/// Bound on the controller's wait for the handler to answer the quit call, in
/// microseconds. The handler answers once it finishes the message it holds,
/// which takes no blocking syscall; a handler whose receives fail meanwhile
/// has already failed the cell (each failed receive is tallied), so the bound
/// need not outlast its receive guard's backoff.
///
/// Applied through [`crate::scaled_bound`], which stretches it past
/// [`crate::UNSCALED_CPUS`] CPUs.
const QUIT_WAIT_US: u64 = 1_000_000;

/// Bound on the handler's hold of a held round's reply, in microseconds: the
/// controller's stop returns once the faulter, parked awaiting the reply, is
/// stopped, so only a failed round leaves the hold to end here.
///
/// Applied through [`crate::scaled_bound`], which stretches it past
/// [`crate::UNSCALED_CPUS`] CPUs.
const HOLD_WAIT_US: u64 = 1_000_000;

/// Spins between a waiting controller's polls of the children's exits and
/// the clock (syscalls); between polls it only reads the counters.
const POLL_SPINS: u32 = 1024;

/// Bound on the waits for a child to exit or come up, in 1 ms polls.
/// Applied through [`crate::scaled_polls`], which stretches it past
/// [`crate::UNSCALED_CPUS`] CPUs.
const EXIT_POLLS: u32 = 2000;

/// Stress stack indices of the faulter, the handler, and the syncer.
const FAULTER_STACK: usize = 0;
const HANDLER_STACK: usize = 1;
const SYNCER_STACK: usize = 2;

/// Set by the controller once the rounds are done: the faulter exits at its
/// next loop top (the handler exits on the syncer's [`QUIT_LABEL`] call
/// instead, so it serves every fault delivered before it).
static QUIT: AtomicU32 = AtomicU32::new(0);
/// Set by the handler once its IPC buffer is registered.
static HANDLER_READY: AtomicU32 = AtomicU32::new(0);
/// Fault attempts the faulter began, and faults it completed (the store done
/// and the page unmapped again).
static ATTEMPTS: AtomicU32 = AtomicU32::new(0);
static PROGRESS: AtomicU32 = AtomicU32::new(0);
/// The faulter's unmaps that failed (with the last error).
static UNMAP_FAILED: BadTally = BadTally::new();
/// Receives the handler entered.
static RECV_ENTERED: AtomicU32 = AtomicU32::new(0);
/// Fault replies that returned `Ok` after a successful map: faults the
/// handler resumed.
static RESUMED: AtomicU32 = AtomicU32::new(0);
/// Fault replies that failed: a stop claimed the fault under the handler.
static REPLY_FAILED: AtomicU32 = AtomicU32::new(0);
/// Faults the handler received with the page still mapped by its service of
/// a delivery a stop claimed: the deliveries made again at the restart.
static REDELIVERED: AtomicU32 = AtomicU32::new(0);
/// The held round in progress, counting from 1 (0 in the fixed rounds): the
/// handler holds the reply to a fault it receives in it until the
/// controller's stop has returned ([`STOP_RETURNED`]).
static HOLD_GEN: AtomicU32 = AtomicU32::new(0);
/// The held round whose fault the handler received and holds.
static HELD_RECEIVED: AtomicU32 = AtomicU32::new(0);
/// The held round whose stop returned: the handler replies.
static STOP_RETURNED: AtomicU32 = AtomicU32::new(0);
/// Set by the syncer once its quit call returned, answered or not.
static QUIT_DONE: AtomicU32 = AtomicU32::new(0);
/// Set by the handler once it took the quit call, before its reply, so a
/// handler that exits after answering it is not taken for one that exited
/// before it.
static QUIT_ANSWERED: AtomicU32 = AtomicU32::new(0);
/// The syncer's quit call when it failed or was answered with another label
/// (with the result).
static BAD_SYNCS: BadTally = BadTally::new();
/// The handler's maps that failed; and its receives that failed or returned
/// a message that is neither a fault nor the quit call, and its quit or echo
/// replies that failed (each with the last such result).
static MAP_FAILED: BadTally = BadTally::new();
static BAD_RECVS: BadTally = BadTally::new();

/// A child's IPC buffer page (one live user each).
#[repr(C, align(4096))]
struct IpcBufPage([u64; 512]);
// Used only by the handler, of which one runs per test.
static mut HANDLER_IPC_BUF: IpcBufPage = IpcBufPage([0u64; 512]);
// Used only by the syncer, of which one runs per test.
static mut SYNCER_IPC_BUF: IpcBufPage = IpcBufPage([0u64; 512]);

/// The handler's arguments, handed to its entry by address.
#[derive(Clone, Copy)]
struct HandlerArgs
{
    ep: u64,
    aspace: u64,
    frame: u64,
}

static HANDLER_ARGS: spawn::ArgBlock<HandlerArgs, 1> = spawn::ArgBlock::new(HandlerArgs {
    ep: 0,
    aspace: 0,
    frame: 0,
});

/// The syncer's arguments, handed to its entry by address.
#[derive(Clone, Copy)]
struct SyncerArgs
{
    /// The endpoint the syncer calls the handler on.
    ep: u64,
    /// The notification the controller sends sync requests on.
    notif: u64,
}

static SYNCER_ARGS: spawn::ArgBlock<SyncerArgs, 1> =
    spawn::ArgBlock::new(SyncerArgs { ep: 0, notif: 0 });

/// What the test creates; each is released on every path. The children run
/// in ktest's own `CSpace`, so they share the test's cap handles and a
/// respawn copies nothing.
#[derive(Default)]
struct Parts
{
    ep: Option<u64>,
    frame: Option<u64>,
    sync_notif: Option<u64>,
    handler: Option<u64>,
    syncer: Option<u64>,
    faulter: Option<u64>,
}

/// What the rounds saw.
#[derive(Default)]
struct Tally
{
    /// Rounds whose stop landed with a fault attempt in flight.
    stopped_in_fault: u32,
    /// Of those, rounds whose faulter went on to complete the fault.
    survived_in_fault: u32,
    /// Rounds in which a reply returned `Ok` while the stop call was in
    /// progress (logged only: the window is narrow).
    reply_during_stop: u32,
    /// Waits that expired.
    starved: u32,
    /// Held rounds run past [`CYCLES`].
    held_rounds: u32,
}

/// How a bounded wait on the faulter ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wait
{
    Done,
    Exited,
    Expired,
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::stop_fault_sender: system_info(CpuCount) failed")?;
    if cpus < MIN_CPUS
    {
        crate::log("ktest: stress::stop_fault_sender SKIP (need 3+ CPUs)");
        return Ok(());
    }
    for counter in [
        &QUIT,
        &HANDLER_READY,
        &ATTEMPTS,
        &PROGRESS,
        &RECV_ENTERED,
        &RESUMED,
        &REPLY_FAILED,
        &REDELIVERED,
        &HOLD_GEN,
        &HELD_RECEIVED,
        &STOP_RETURNED,
        &QUIT_DONE,
        &QUIT_ANSWERED,
    ]
    {
        counter.store(0, Ordering::Release);
    }
    for tally in [&UNMAP_FAILED, &MAP_FAILED, &BAD_RECVS, &BAD_SYNCS]
    {
        tally.reset();
    }

    thread_set_affinity(ctx.thread_cap, CONTROLLER_CPU)
        .map_err(|_| "stress::stop_fault_sender: pin controller failed")?;
    let result = with_parts(ctx);
    let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "stress::stop_fault_sender: restore controller affinity failed");
    let tally = result?;
    restore?;
    report(&tally)
}

/// Log the tallies and check them: nothing failed, every resumed fault was
/// completed and no other, every claimed delivery was made again, and the
/// race armed.
fn report(tally: &Tally) -> TestResult
{
    let progress = PROGRESS.load(Ordering::Acquire);
    let resumed = RESUMED.load(Ordering::Acquire);
    let reply_failed = REPLY_FAILED.load(Ordering::Acquire);
    let redelivered = REDELIVERED.load(Ordering::Acquire);
    for (label, value) in [
        (
            "ktest: stress::stop_fault_sender stopped_in_fault=",
            tally.stopped_in_fault,
        ),
        (
            "ktest: stress::stop_fault_sender survived_in_fault=",
            tally.survived_in_fault,
        ),
        (
            "ktest: stress::stop_fault_sender reply_during_stop=",
            tally.reply_during_stop,
        ),
        ("ktest: stress::stop_fault_sender starved=", tally.starved),
        (
            "ktest: stress::stop_fault_sender held_rounds=",
            tally.held_rounds,
        ),
        ("ktest: stress::stop_fault_sender completed=", progress),
        ("ktest: stress::stop_fault_sender resumed=", resumed),
        (
            "ktest: stress::stop_fault_sender reply_failed=",
            reply_failed,
        ),
        ("ktest: stress::stop_fault_sender redelivered=", redelivered),
    ]
    {
        crate::log_u64(label, u64::from(value));
    }
    MAP_FAILED.check(
        CELL,
        "stress::stop_fault_sender: a map by the handler failed",
    )?;
    UNMAP_FAILED.check(
        CELL,
        "stress::stop_fault_sender: an unmap by the faulter failed",
    )?;
    BAD_RECVS.check(
        CELL,
        "stress::stop_fault_sender: a receive by the handler failed or returned an unexpected \
         message, or the quit reply failed",
    )?;
    if progress < resumed
    {
        return Err("stress::stop_fault_sender: a fault the handler resumed was not completed");
    }
    if progress > resumed
    {
        return Err("stress::stop_fault_sender: the faulter completed a fault no reply resumed");
    }
    if redelivered != reply_failed
    {
        return Err(
            "stress::stop_fault_sender: the faults delivered again differ from the replies a \
             stop claimed (a claimed fault was not delivered again at the restart)",
        );
    }
    if tally.survived_in_fault == 0
    {
        return Err(
            "stress::stop_fault_sender: no stop landed with a fault in flight that the faulter \
             completed (never armed)",
        );
    }
    if reply_failed == 0
    {
        return Err(
            "stress::stop_fault_sender: no stop claimed a received fault before its reply \
             (never armed)",
        );
    }
    Ok(())
}

/// Create the endpoint, the page, and the children, run [`CYCLES`] rounds,
/// end the children, and release everything whatever the outcome.
fn with_parts(ctx: &TestContext) -> Result<Tally, &'static str>
{
    let mut parts = Parts::default();
    let result = setup(ctx, &mut parts).and_then(|()| {
        let mut tally = Tally::default();
        let ran = rounds(&parts, &mut tally);
        let ended = finish(&parts);
        ran?;
        ended?;
        Ok(tally)
    });
    let released = release(ctx, &parts);
    let tally = result?;
    released.map(|()| tally)
}

/// Create the endpoint, take a page from the frame pool, start the handler
/// and wait until it receives, start the syncer, then start the faulter.
fn setup(ctx: &TestContext, parts: &mut Parts) -> TestResult
{
    let ep = *parts.ep.insert(
        cap_create_endpoint(ctx.memory_base)
            .map_err(|_| "stress::stop_fault_sender: create endpoint failed")?,
    );
    let frame = *parts.frame.insert(
        crate::frame_pool::alloc().ok_or("stress::stop_fault_sender: frame pool exhausted")?,
    );
    // SAFETY: the single entry is published once, before the handler starts.
    let arg = unsafe {
        HANDLER_ARGS.publish(
            0,
            HandlerArgs {
                ep,
                aspace: ctx.aspace_cap,
                frame,
            },
        )
    };
    create_thread(
        ctx,
        &mut parts.handler,
        handler_entry,
        HANDLER_STACK,
        arg,
        HANDLER_CPU,
    )?;
    let handler = parts
        .handler
        .ok_or("stress::stop_fault_sender: no handler")?;
    thread_start(handler).map_err(|_| "stress::stop_fault_sender: start handler failed")?;
    await_handler_ready(handler)?;
    spawn_syncer(ctx, parts, ep)?;
    spawn_faulter(ctx, parts)
}

/// Create the syncer's request notification, then the syncer, handed the
/// endpoint and the notification through [`SYNCER_ARGS`], and start it.
fn spawn_syncer(ctx: &TestContext, parts: &mut Parts, ep: u64) -> TestResult
{
    let notif = *parts.sync_notif.insert(
        cap_create_notification(ctx.memory_base)
            .map_err(|_| "stress::stop_fault_sender: create sync notification failed")?,
    );
    // SAFETY: the single entry is published once, before the syncer starts.
    let arg = unsafe { SYNCER_ARGS.publish(0, SyncerArgs { ep, notif }) };
    create_thread(
        ctx,
        &mut parts.syncer,
        syncer_entry,
        SYNCER_STACK,
        arg,
        SYNCER_CPU,
    )?;
    let syncer = parts.syncer.ok_or("stress::stop_fault_sender: no syncer")?;
    thread_start(syncer).map_err(|_| "stress::stop_fault_sender: start syncer failed")
}

/// Create a thread in ktest's own `CSpace`, configured to enter `entry(arg)`
/// on stress stack `stack` and pinned to `cpu`, not yet started. The thread
/// is recorded in `slot` before anything else can fail.
fn create_thread(
    ctx: &TestContext,
    slot: &mut Option<u64>,
    entry: extern "C" fn(u64) -> !,
    stack: usize,
    arg: u64,
    cpu: u32,
) -> TestResult
{
    let th = *slot.insert(
        cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0)
            .map_err(|_| "stress::stop_fault_sender: create thread failed")?,
    );
    // stress stacks 0, 1, and 2 belong to this test's faulter,
    // handler, and syncer; stress tests run sequentially, and the faulter's
    // stack is reused only after the thread on it exited and was deleted.
    // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let top = unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), stack) }?;
    // SAFETY: the entry is an `extern "C" fn(u64) -> !` of the entry ABI, and the
    // stack is this child's own, on which no other live thread runs (`ChildStack`'s
    // rule, as noted where the stack is chosen).
    unsafe { thread_configure(th, entry as *const () as u64, top, arg) }
        .map_err(|_| "stress::stop_fault_sender: thread_configure failed")?;
    thread_set_affinity(th, cpu).map_err(|_| "stress::stop_fault_sender: pin thread failed")
}

/// Create a faulter, bind the endpoint as its fault handler, and start it.
fn spawn_faulter(ctx: &TestContext, parts: &mut Parts) -> TestResult
{
    create_thread(
        ctx,
        &mut parts.faulter,
        faulter_entry,
        FAULTER_STACK,
        ctx.aspace_cap,
        FAULTER_CPU,
    )?;
    let th = parts
        .faulter
        .ok_or("stress::stop_fault_sender: no faulter")?;
    let ep = parts.ep.ok_or("stress::stop_fault_sender: no endpoint")?;
    crate::bind_fault_handler(th, ep, FAULT_BADGE)
        .map_err(|_| "stress::stop_fault_sender: thread_set_fault_handler failed")?;
    thread_start(th).map_err(|_| "stress::stop_fault_sender: start faulter failed")
}

/// Wait, bounded, until the handler has registered its IPC buffer, so no
/// fault or quit call queues on an endpoint nothing receives on.
fn await_handler_ready(handler: u64) -> TestResult
{
    for _ in 0..crate::scaled_polls(EXIT_POLLS)
    {
        if HANDLER_READY.load(Ordering::Acquire) != 0
        {
            return Ok(());
        }
        if spawn::is_exited(handler)?
        {
            return Err("stress::stop_fault_sender: the handler exited before it was ready");
        }
        thread_sleep(1).map_err(|_| "stress::stop_fault_sender: ready poll sleep failed")?;
    }
    Err("stress::stop_fault_sender: the handler never registered its IPC buffer")
}

/// Run [`CYCLES`] rounds against the faulter.
fn rounds(parts: &Parts, tally: &mut Tally) -> TestResult
{
    let th = parts
        .faulter
        .ok_or("stress::stop_fault_sender: no faulter")?;
    let handler = parts
        .handler
        .ok_or("stress::stop_fault_sender: no handler")?;
    for cycle in 0..CYCLES
    {
        // Between rounds, outside every timed window: the kernel's record of
        // a killed faulter, if the last round failed on one, is written here
        // and before the failure's line.
        crate::klog::drain();
        round(th, handler, cycle, tally)?;
    }
    // A stop lands between the handler's receive and its reply only when the
    // host runs the controller's and the handler's CPUs at once at that
    // moment; held rounds make the window wide where the fixed rounds did
    // not hit it.
    while REPLY_FAILED.load(Ordering::Acquire) == 0 && tally.held_rounds < super::MAX_EXTRA_ROUNDS
    {
        crate::klog::drain();
        tally.held_rounds = tally.held_rounds.saturating_add(1);
        held_round(th, handler, tally.held_rounds, tally)?;
    }
    HOLD_GEN.store(0, Ordering::Release);
    Ok(())
}

/// Held round `round`: publish it, wait until the handler has received a
/// fault and holds its reply, then stop the faulter, let the handler reply
/// (which fails: the stop claimed the fault), restart the faulter, and wait
/// for it to complete the fault delivered again.
fn held_round(th: u64, handler: u64, round: u32, tally: &mut Tally) -> TestResult
{
    HOLD_GEN.store(round, Ordering::Release);
    let held = await_faulter(th, handler, tally, || {
        HELD_RECEIVED.load(Ordering::Acquire) == round
    })?;
    match held
    {
        Wait::Done => stop_and_restart(th, handler, round, tally),
        Wait::Exited => faulter_exited(th),
        // Release a hold that began after the wait gave up.
        Wait::Expired =>
        {
            STOP_RETURNED.store(round, Ordering::Release);
            Ok(())
        }
    }
}

/// One round against the live faulter `th`, served by `handler`.
fn round(th: u64, handler: u64, cycle: u32, tally: &mut Tally) -> TestResult
{
    if arm(th, handler, cycle, tally)? == Wait::Exited
    {
        return faulter_exited(th);
    }
    stop_and_restart(th, handler, 0, tally)
}

/// Wait for a fault attempt in flight, then for the handler's next receive
/// entry (or the faulter completing the fault meanwhile), then spin the
/// round's phase. Returns [`Wait::Exited`] if the faulter exited meanwhile.
fn arm(th: u64, handler: u64, cycle: u32, tally: &mut Tally) -> Result<Wait, &'static str>
{
    let attempted = await_faulter(th, handler, tally, || {
        ATTEMPTS.load(Ordering::Acquire) != PROGRESS.load(Ordering::Acquire)
    })?;
    if attempted == Wait::Exited
    {
        return Ok(Wait::Exited);
    }
    // Snapshot both counters only now, after the attempt was seen: a
    // snapshot taken before the first wait could already differ (an attempt
    // completed and the next began meanwhile), and the second wait would
    // return at once instead of aligning to a receive entry.
    let progress = PROGRESS.load(Ordering::Acquire);
    let entered = RECV_ENTERED.load(Ordering::Acquire);
    let receiving = await_faulter(th, handler, tally, || {
        RECV_ENTERED.load(Ordering::Acquire) != entered
            || PROGRESS.load(Ordering::Acquire) != progress
    })?;
    if receiving == Wait::Exited
    {
        return Ok(Wait::Exited);
    }
    for _ in 0..phase_spins(cycle)
    {
        core::hint::spin_loop();
    }
    Ok(Wait::Done)
}

/// The round's phase between the handler's receive entry and the stop, a
/// multiplicative hash of the round: 0 to 511 spins on odd rounds (around the
/// dequeue) and 0 to 8191 on even ones (also past the reply).
fn phase_spins(cycle: u32) -> u32
{
    let hash = cycle.wrapping_mul(2_654_435_761);
    if cycle % 2 == 1
    {
        hash >> 23
    }
    else
    {
        hash >> 19
    }
}

/// Stop the faulter, note whether a fault attempt was in flight and whether
/// a reply returned `Ok` during the stop, restart it, and wait for it to
/// complete the fault. A faulter that exited fails the round. `held` is the
/// held round (0 in the fixed rounds), whose hold ends once the stop
/// returned.
fn stop_and_restart(th: u64, handler: u64, held: u32, tally: &mut Tally) -> TestResult
{
    let resumed = RESUMED.load(Ordering::Acquire);
    let stopped = thread_stop(th);
    if held != 0
    {
        STOP_RETURNED.store(held, Ordering::Release);
    }
    if let Err(e) = stopped
    {
        if e == SyscallError::InvalidState as i64 && spawn::is_exited(th)?
        {
            return faulter_exited(th);
        }
        log_error("ktest: stress::stop_fault_sender thread_stop error=", e);
        return Err("stress::stop_fault_sender: thread_stop failed");
    }
    // Stopped: the faulter's counters are stable until the restart.
    let in_fault = ATTEMPTS.load(Ordering::Acquire) != PROGRESS.load(Ordering::Acquire);
    if in_fault
    {
        tally.stopped_in_fault = tally.stopped_in_fault.saturating_add(1);
    }
    if RESUMED.load(Ordering::Acquire) != resumed
    {
        tally.reply_during_stop = tally.reply_during_stop.saturating_add(1);
    }
    let before = PROGRESS.load(Ordering::Acquire);
    if let Err(e) = thread_start(th)
    {
        if e == SyscallError::InvalidArgument as i64 && spawn::is_exited(th)?
        {
            return faulter_exited(th);
        }
        log_error("ktest: stress::stop_fault_sender thread_start error=", e);
        return Err("stress::stop_fault_sender: thread_start failed");
    }
    let completed = || PROGRESS.load(Ordering::Acquire) != before;
    match await_faulter(th, handler, tally, completed)?
    {
        Wait::Done =>
        {
            if in_fault
            {
                tally.survived_in_fault = tally.survived_in_fault.saturating_add(1);
            }
            Ok(())
        }
        Wait::Exited => faulter_exited(th),
        Wait::Expired => Ok(()),
    }
}

/// Spin until `done` holds, the faulter `th` has exited, or
/// [`ROUND_WAIT_US`] elapsed; an expired wait is tallied. A `handler` that
/// has exited meanwhile (its receive guard's fatal exit ends that thread
/// alone) fails the round at once: nothing would answer the faulter's
/// faults or the syncer's calls again. The exits and the clock are
/// syscalls, polled every [`POLL_SPINS`] spins so the reaction to `done`
/// stays tight.
fn await_faulter(
    th: u64,
    handler: u64,
    tally: &mut Tally,
    done: impl Fn() -> bool,
) -> Result<Wait, &'static str>
{
    let start = elapsed_us()?;
    let mut spins = 0u32;
    loop
    {
        if done()
        {
            return Ok(Wait::Done);
        }
        spins = spins.wrapping_add(1);
        if spins.is_multiple_of(POLL_SPINS)
        {
            if spawn::is_exited(th)?
            {
                return Ok(Wait::Exited);
            }
            if spawn::is_exited(handler)?
            {
                return Err("stress::stop_fault_sender: the handler exited during a round");
            }
            if elapsed_us()?.saturating_sub(start) > ROUND_WAIT_US
            {
                tally.starved = tally.starved.saturating_add(1);
                return Ok(Wait::Expired);
            }
        }
        core::hint::spin_loop();
    }
}

/// Microseconds since boot; the clock every bounded wait is measured on.
fn elapsed_us() -> Result<u64, &'static str>
{
    system_info(SystemInfoType::ElapsedUs as u64)
        .map_err(|_| "stress::stop_fault_sender: system_info(ElapsedUs) failed")
}

/// The faulter `th` exited during the rounds: log its exit reason and fail.
/// A stop never kills it (the module docs), and it exits voluntarily only
/// after the rounds.
fn faulter_exited(th: u64) -> TestResult
{
    let reason = spawn::wait_until_exited(th, crate::scaled_polls(EXIT_POLLS))
        .map_err(|_| "stress::stop_fault_sender: the faulter's exit reason could not be read")?;
    crate::klog::drain();
    crate::log_u64("ktest: stress::stop_fault_sender exit reason=", reason);
    Err("stress::stop_fault_sender: the faulter exited during the rounds (a stop killed it)")
}

/// Have the syncer make its quit call to the handler, wait for the call to
/// return, and check the handler's answer, which proves it served every
/// fault delivered before the call.
///
/// The call blocks the syncer, not the controller: a handler that exits
/// (its receive guard's fatal exit) before it receives the call leaves the
/// call queued for good, so the controller's wait is bounded by
/// [`QUIT_WAIT_US`] and polls the handler's and the syncer's exits, failing
/// at once on a handler that exited without answering or a syncer that
/// exited without completing the call. The syncer is deleted with the rest,
/// wherever it is.
fn quit_handler(parts: &Parts) -> TestResult
{
    let notif = parts
        .sync_notif
        .ok_or("stress::stop_fault_sender: no sync notification")?;
    let handler = parts
        .handler
        .ok_or("stress::stop_fault_sender: no handler")?;
    let syncer = parts.syncer.ok_or("stress::stop_fault_sender: no syncer")?;
    notification_send(notif, 1)
        .map_err(|_| "stress::stop_fault_sender: the quit request send failed")?;
    let bound = crate::scaled_bound(QUIT_WAIT_US);
    let start = elapsed_us()?;
    let mut spins = 0u32;
    while QUIT_DONE.load(Ordering::Acquire) == 0
    {
        spins = spins.wrapping_add(1);
        if spins.is_multiple_of(POLL_SPINS)
        {
            // The one controller wait not bounded by `ROUND_WAIT_US`.
            crate::klog::drain();
            // Each exit is read before the flag its thread sets ahead of
            // exiting, so a thread that exits just after doing its part is
            // not taken for one that exited before it.
            if spawn::is_exited(handler)? && QUIT_ANSWERED.load(Ordering::Acquire) == 0
            {
                return Err("stress::stop_fault_sender: the handler exited before the quit answer");
            }
            if spawn::is_exited(syncer)? && QUIT_DONE.load(Ordering::Acquire) == 0
            {
                return Err(
                    "stress::stop_fault_sender: the syncer exited before its call returned",
                );
            }
            if elapsed_us()?.saturating_sub(start) > bound
            {
                return Err("stress::stop_fault_sender: the handler did not answer the quit call");
            }
        }
        core::hint::spin_loop();
    }
    BAD_SYNCS.check(
        CELL,
        "stress::stop_fault_sender: the quit call to the handler failed or was answered with \
         another label",
    )
}

/// End the children: set [`QUIT`], restart the faulter if a failed round
/// left it stopped, wait for it to exit voluntarily, then have the syncer
/// send the handler its quit call, and wait for both to exit.
fn finish(parts: &Parts) -> TestResult
{
    QUIT.store(1, Ordering::Release);
    if let Some(th) = parts.faulter
    {
        // A running or exited faulter refuses the start with InvalidArgument.
        if let Err(e) = thread_start(th)
            && e != SyscallError::InvalidArgument as i64
        {
            log_error("ktest: stress::stop_fault_sender final restart error=", e);
            return Err("stress::stop_fault_sender: final restart of the faulter failed");
        }
        let reason = spawn::wait_until_exited(th, crate::scaled_polls(EXIT_POLLS))
            .map_err(|_| "stress::stop_fault_sender: the faulter did not exit")?;
        if reason != EXIT_VOLUNTARY
        {
            crate::klog::drain();
            crate::log_u64("ktest: stress::stop_fault_sender exit reason=", reason);
            return Err("stress::stop_fault_sender: the faulter did not exit voluntarily");
        }
    }
    crate::log("ktest: stress::stop_fault_sender rounds done");
    quit_handler(parts)?;
    let handler = parts
        .handler
        .ok_or("stress::stop_fault_sender: no handler")?;
    spawn::wait_until_exited(handler, crate::scaled_polls(EXIT_POLLS))
        .map_err(|_| "stress::stop_fault_sender: the handler did not exit")?;
    let syncer = parts.syncer.ok_or("stress::stop_fault_sender: no syncer")?;
    spawn::wait_until_exited(syncer, crate::scaled_polls(EXIT_POLLS))
        .map_err(|_| "stress::stop_fault_sender: the syncer did not exit")
        .map(|_| ())
}

/// Delete the children (a deletion ends a thread wherever it is, so the
/// stacks are free for the next test even after a failed round), unmap the
/// page, return it to the pool, and delete the notification and the
/// endpoint.
fn release(ctx: &TestContext, parts: &Parts) -> TestResult
{
    let mut ok = true;
    // The faulter first: its fault binding holds a reference on the endpoint.
    for th in [parts.faulter, parts.syncer, parts.handler]
        .into_iter()
        .flatten()
    {
        ok &= cap_delete(th).is_ok();
    }
    // SAFETY: `RESERVED_VA` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    let unmapped = unsafe { mem_unmap(ctx.aspace_cap, RESERVED_VA, 1) }.is_ok();
    ok &= unmapped;
    if let Some(frame) = parts.frame.filter(|_| unmapped)
    {
        // SAFETY: the page is unmapped and no thread of this test is left to
        // map it.
        unsafe { crate::frame_pool::free(frame) };
    }
    for cap in [parts.sync_notif, parts.ep].into_iter().flatten()
    {
        ok &= cap_delete(cap).is_ok();
    }
    if ok
    {
        Ok(())
    }
    else
    {
        Err("stress::stop_fault_sender: release failed")
    }
}

/// Faulter: until told to quit, count an attempt, store to the reserved
/// page, unmap the page the handler mapped for it, and count the completion.
extern "C" fn faulter_entry(arg: u64) -> !
{
    let aspace = arg;
    let page = RESERVED_VA as *mut u64;
    while QUIT.load(Ordering::Acquire) == 0
    {
        let attempt = ATTEMPTS.fetch_add(1, Ordering::AcqRel);
        // SAFETY: deliberately faulting: the page is unmapped, and the bound
        // handler maps it and replies RESUME, so the store completes on
        // re-execution; a delivery a stop cancels is made again at the
        // restart.
        unsafe {
            page.write_volatile(u64::from(attempt));
        }
        // SAFETY: `RESERVED_VA` is a scratch VA (crate docs § Scratch VAs), so the
        // span holds no Rust object or IPC page of ktest.
        if let Err(e) = unsafe { mem_unmap(aspace, RESERVED_VA, 1) }
        {
            UNMAP_FAILED.record_error(e);
        }
        PROGRESS.fetch_add(1, Ordering::AcqRel);
    }
    thread_exit()
}

/// Handler: register the IPC buffer, then loop: spin a varying delay, receive,
/// and answer. A fault is answered by [`service_fault`]; the quit call is
/// echoed and ends the loop. Anything else is tallied and echoed. A `RecvGuard`
/// bounds the retries of a failed receive (docs/ipc-design.md § Receive-Failure
/// Policy).
extern "C" fn handler_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `setup` published for the handler.
    let args: HandlerArgs = unsafe { spawn::child_args(arg) };
    // Sole user of HANDLER_IPC_BUF (one handler per test; stress
    // tests run sequentially).
    let buf = core::ptr::addr_of_mut!(HANDLER_IPC_BUF).cast::<u64>();
    // SAFETY: `buf` is this thread's own page-aligned IPC page (the static above),
    // registered by one thread at a time; no Rust object lives in it, and the
    // thread reaches it only through the raw `buf` pointer.
    if unsafe { ipc_buffer_set(buf as u64) }.is_err()
    {
        thread_exit()
    }
    HANDLER_READY.store(1, Ordering::Release);
    let mut guard = RecvGuard::new(crate::tally::recv_diag);
    let mut receives = 0u32;
    // The page is mapped by a service whose reply a stop claimed.
    let mut mapped = false;
    loop
    {
        // 0 to 16383 spins (a multiplicative hash of the receive count), so
        // the faulter is usually queued before the receive.
        receives = receives.wrapping_add(1);
        for _ in 0..(receives.wrapping_mul(2_654_435_761) >> 18)
        {
            core::hint::spin_loop();
        }
        RECV_ENTERED.fetch_add(1, Ordering::AcqRel);
        // SAFETY: `buf` was registered as this thread's IPC buffer above.
        let recv_result =
            unsafe { ipc::ipc_recv(args.ep, buf) }.inspect_err(|&e| BAD_RECVS.record_error(e));
        let msg = match recv_result
        {
            Ok(msg) =>
            {
                guard.on_success();
                msg
            }
            // The endpoint goes only after this thread is deleted, so its
            // loss ends the loop. The guard retries any other failure: with
            // backoff, and, once a streak proves the failure persistent, a
            // `SYS_ASPACE_EXIT` with `EXIT_RECV_WEDGE` that ends this thread
            // alone (the kernel stops no sibling, and ktest has no procmgr to
            // reap them). Every
            // controller wait, the wait for the quit answer included, polls
            // this thread's exit and fails the round; a syncer call left
            // queued blocks only the syncer, which the release deletes.
            Err(e) if e == SyscallError::InvalidCapability as i64 => break,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        if msg.label == FAULT_LABEL && msg.badge == FAULT_BADGE
        {
            hold_reply();
            service_fault(&args, buf, &mut mapped);
            continue;
        }
        if msg.label == QUIT_LABEL
        {
            QUIT_ANSWERED.store(1, Ordering::Release);
        }
        else
        {
            BAD_RECVS.record(msg.label);
        }
        // SAFETY: as above.
        let echoed = unsafe { ipc::ipc_reply(&IpcMessage::new(msg.label), buf) };
        // The quit reply answers the syncer's blocked call, so its failure
        // is a test defect (unlike a fault reply's, which a stop's
        // cancellation causes by design); tally it so the report names it.
        if let Err(e) = echoed
        {
            BAD_RECVS.record_error(e);
        }
        if msg.label == QUIT_LABEL
        {
            break;
        }
    }
    thread_exit()
}

/// In a held round whose stop has not yet returned, publish the received
/// fault and wait, bounded by [`HOLD_WAIT_US`], for the stop. A fault
/// received again after that stop finds the round's stop returned and is
/// served at once.
fn hold_reply()
{
    let round = HOLD_GEN.load(Ordering::Acquire);
    if round == 0 || STOP_RETURNED.load(Ordering::Acquire) == round
    {
        return;
    }
    HELD_RECEIVED.store(round, Ordering::Release);
    let bound = crate::scaled_bound(HOLD_WAIT_US);
    let Ok(start) = elapsed_us()
    else
    {
        return;
    };
    let mut spins = 0u32;
    while STOP_RETURNED.load(Ordering::Acquire) != round
    {
        spins = spins.wrapping_add(1);
        if spins.is_multiple_of(POLL_SPINS)
            && elapsed_us().map_or(true, |now| now.saturating_sub(start) > bound)
        {
            return;
        }
        core::hint::spin_loop();
    }
}

/// Map the page at the faulting VA and reply RESUME, counting a reply that
/// returned `Ok` (the reply claim won, so the fault is resumed) and one that
/// failed (a stop claimed the fault first). `mapped` says the page is still
/// mapped by a service whose reply failed: the fault is that delivery made
/// again at the restart, so it is counted as one and the page not mapped
/// again. A map that fails is tallied and the fault declined, so the faulter
/// does not re-fault for good.
fn service_fault(args: &HandlerArgs, buf: *mut u64, mapped: &mut bool)
{
    let disposition = if *mapped
    {
        REDELIVERED.fetch_add(1, Ordering::AcqRel);
        FAULT_REPLY_RESUME
    }
    else
    {
        // SAFETY: `args.aspace` is ktest's own address space (`setup` passes
        // `ctx.aspace_cap`), and `RESERVED_VA` is a scratch VA (crate docs
        // § Scratch VAs), so the span holds no Rust object or IPC page of ktest.
        match unsafe { mem_map(args.frame, args.aspace, RESERVED_VA, 0, 1, MAP_WRITABLE) }
        {
            Ok(()) => FAULT_REPLY_RESUME,
            Err(e) =>
            {
                MAP_FAILED.record_error(e);
                FAULT_REPLY_KILL
            }
        }
    };
    // SAFETY: `buf` is the handler's registered IPC buffer.
    let replied = unsafe { ipc::ipc_reply(&IpcMessage::new(disposition), buf) };
    match replied
    {
        Ok(()) if disposition == FAULT_REPLY_RESUME =>
        {
            *mapped = false;
            RESUMED.fetch_add(1, Ordering::AcqRel);
        }
        Ok(()) =>
        {}
        Err(_) =>
        {
            *mapped = disposition == FAULT_REPLY_RESUME;
            REPLY_FAILED.fetch_add(1, Ordering::AcqRel);
        }
    }
}

/// Syncer: register the IPC buffer, wait for the controller's request on
/// the notification, call the handler with [`QUIT_LABEL`], tally a call
/// that failed or was answered with another label, set [`QUIT_DONE`], and
/// exit. `arg` is the [`SYNCER_ARGS`] entry that holds the endpoint and the
/// notification.
extern "C" fn syncer_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `spawn_syncer` published for the syncer.
    let SyncerArgs { ep, notif } = unsafe { spawn::child_args(arg) };
    // Sole user of SYNCER_IPC_BUF (one syncer per test; stress tests
    // run sequentially).
    let buf = core::ptr::addr_of_mut!(SYNCER_IPC_BUF).cast::<u64>();
    // SAFETY: `buf` is this thread's own page-aligned IPC page (the static above),
    // registered by one thread at a time; no Rust object lives in it, and the
    // thread reaches it only through the raw `buf` pointer.
    if unsafe { ipc_buffer_set(buf as u64) }.is_err()
    {
        thread_exit()
    }
    // A failed wait exits at once; the controller's wait polls this thread's
    // exit and fails.
    if notification_wait(notif).is_ok()
    {
        // SAFETY: `buf` was registered as this thread's IPC buffer above.
        match unsafe { ipc::ipc_call(ep, &IpcMessage::new(QUIT_LABEL), buf) }
        {
            Ok(reply) if reply.label == QUIT_LABEL =>
            {}
            Ok(reply) => BAD_SYNCS.record(reply.label),
            Err(e) => BAD_SYNCS.record_error(e),
        }
        QUIT_DONE.store(1, Ordering::Release);
    }
    thread_exit()
}
