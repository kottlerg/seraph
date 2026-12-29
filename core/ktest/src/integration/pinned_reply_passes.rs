// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/pinned_reply_passes.rs

//! Integration: a fair caller pinned to one CPU, whose fair server runs on
//! another, passes the fair threads queued on its own CPU at the reply, on
//! its own turn, which the pass does not refill
//! (core/kernel/docs/scheduler.md § Service Call Latency).
//!
//! ## The hazard
//!
//! A reply whose caller's hard affinity names a CPU other than its server's
//! cannot pass the caller on the server's CPU. Linked at the tail of its own
//! CPU's fair queue, the caller waits there for the slice of every fair
//! thread queued ahead of it, and for the rest of the slice of the thread that
//! CPU dispatched when the caller blocked in its call: about one whole slice
//! of a CPU-bound neighbour per call. Passed there without displacing the
//! running neighbour, it still waits out that slice.
//!
//! ## How this exercises it
//!
//! Needs 2 CPUs and the `SchedControl` cap (skips otherwise). A fair server
//! pinned to CPU 0 answers every call with `SYS_IPC_REPLY_RECV`. On the last
//! CPU, a CPU-bound spinner at fair [`SPINNER_LEVEL`], whose slice is
//! [`SPINNER_LEVEL`] ticks, counts its steps. A caller at fair
//! [`CALLER_LEVEL`], pinned beside it, makes [`ROUNDS`] rounds: it computes
//! for [`WORK_TICKS`] ticks, then calls the server. The server replies once the
//! spinner has stepped since the call, asleep until then so that it charges
//! the caller's turn nothing: a reply that found the caller still on its way
//! off its CPU would have no spinner to pass it over, and how often one does is
//! the host's choice.
//!
//! The host sets how long a call takes and how many a stretch of time holds,
//! so the test counts neither. It counts rounds, and the ticks of the last
//! CPU's fair clock (`SYS_SYSTEM_INFO(FairTicks)`), by which the kernel
//! itself charges a slice and a turn. Two counts come of it:
//!
//! - **The wait after a reply**: the ticks the spinner runs between the
//!   server's mark, made right before its reply, and the caller's return. The
//!   time the request and the server take is not in it.
//! - **The turn**: the ticks the caller computes without leaving its CPU to the
//!   spinner. The spinner steps only while the caller is off that CPU, so a
//!   step made while the caller computes shows that the caller's turn ended.
//!
//! ## Pass criterion
//!
//! At most half of the calls are late: wait [`LATE_TICKS`] ticks or more
//! after the reply, on a turn that had ticks left. A passed caller waits for
//! the wake IPI and one switch. A kernel that leaves the caller at the tail, or
//! passes it without displacing the spinner, makes it wait out the spinner's
//! slice at nearly every call: most of its [`SPINNER_LEVEL`] ticks when the
//! request is short, and what is left of it, any part alike, when the request
//! outlasts slices, so most calls are late however slow the host.
//!
//! A turn is charged with the caller's ticks and with the server's, so it can
//! end while the server runs, and the reply then links the caller at the tail.
//! The server reads its own CPU's clock for that: a wait on a turn that the two
//! counts together show may have run out ([`Turn::may_have_ended`]) is the
//! turn's end and no late call. A host stall makes a call late only where it
//! falls between the server's mark and the caller's CPU taking the wake IPI of
//! its reply, for [`LATE_TICKS`] ticks of that CPU: a window of one system call
//! and one IPI. One emulated boot of 128 harts, eight to a host CPU, made 4 of
//! the 40 calls late, which the limit of half leaves room for. A stall anywhere
//! else in the call, or one that stops the caller's CPU, adds no tick to the
//! wait.
//!
//! At most half of the caller's turns are long: more than [`TURN_MAX`] ticks
//! computed between two runs of the spinner. The turn is [`CALLER_LEVEL`] ticks
//! and the marker tick, and a call and a pass start none, so the caller computes
//! at most that long before it goes to the tail, behind the spinner. A turn that
//! ends in a call shows as a wait there, unless the spinner has fewer than
//! [`LATE_TICKS`] ticks of its slice left: it then counts as one with the next.
//! That takes a tick of the turn in the call and one of the last few remainders
//! of twenty, so few turns do. A pass that starts a fresh turn never
//! lets one end, since the caller computes [`WORK_TICKS`] ticks of each: it
//! computes until the end of its rounds, or until the spinner is due
//! (core/kernel/docs/scheduler.md § Run Queue Structure), past
//! [`TURN_MAX`] either way.
//!
//! Both criteria apply unscaled at every CPU count. Past 16 CPUs a boot under
//! an emulator oversubscribes its host, which lengthens the calls and adds only
//! the late ones above. The one bound in wall time is the wait for the rounds,
//! [`DONE_MS`], whose expiry reports a caller that is stuck.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use ipc::IpcMessage;
use syscall::{
    cap_copy, cap_create_endpoint, cap_create_notification, cap_delete, fair_ticks,
    notification_send, notification_wait_timeout, system_info, thread_exit, thread_sleep,
};
use syscall_abi::SystemInfoType;

use crate::{ChildStack, TestContext, TestResult, spawn};

/// The level of the server and of the caller: the default spawn level.
const CALLER_LEVEL: u8 = 10;

/// The level of the spinner: the highest fair level, whose slice of 20 ticks
/// is the longest a caller can be made to wait.
const SPINNER_LEVEL: u8 = 20;

/// The CPU the server is pinned to.
const SERVER_CPU: u32 = 0;

/// The rounds the caller makes: ten turns of computing or more, each followed
/// by a slice of the spinner.
const ROUNDS: u64 = 40;

/// The ticks the caller computes in each round: well below its turn, so that a
/// turn a pass started afresh never ends.
const WORK_TICKS: u64 = 3;

/// The wait after a reply (ticks) from which a call is late. A passed caller's
/// wait holds one tick, or two when a tick falls on each side of the switch.
const LATE_TICKS: u64 = 3;

/// The most ticks one turn of the caller holds: its quantum and the marker tick
/// its call leaves in its slice.
const TURN_MAX: u64 = CALLER_LEVEL as u64 + 1;

/// The spinner's work between two increments of its step count.
const STEP_ITERATIONS: u32 = 1_000;

/// How long the parent waits for the caller's rounds (ms), which take about
/// 400 ms, and the 1 ms polls it gives the spinner to stop (applied through
/// [`crate::scaled_bound`] and [`crate::scaled_polls`]).
const DONE_MS: u64 = 10_000;
const EXIT_POLLS: u32 = 2_000;

/// `done` bits: the caller finished its rounds; the spinner stopped.
const CALLER_BIT: u64 = 0x1;
const SPINNER_BIT: u64 = 0x2;

/// Set by the parent to end the spinner.
static STOP: AtomicBool = AtomicBool::new(false);

/// The spinner's steps so far.
static STEPS: AtomicU64 = AtomicU64::new(0);

/// The round of the caller's latest call, from 1, and the round the server
/// last marked as it was about to reply.
static ROUND: AtomicU64 = AtomicU64::new(0);
static REPLIED: AtomicU64 = AtomicU64::new(0);

/// The round of the last call in which the spinner has stepped.
static STEPPED: AtomicU64 = AtomicU64::new(0);

/// The ticks the spinner has run since the server's mark of this round.
static WAITED: AtomicU64 = AtomicU64::new(0);

/// The ticks that found a fair thread running on the server's CPU between the
/// server's last two marks: those of this round's request.
static SERVED: AtomicU64 = AtomicU64::new(0);

/// The caller's results: its calls, the late ones, the longest wait after a
/// reply (ticks), its turns, those longer than [`TURN_MAX`], and the longest
/// (ticks).
static CALLS: AtomicU64 = AtomicU64::new(0);
static LATE: AtomicU64 = AtomicU64::new(0);
static LONGEST_WAIT: AtomicU64 = AtomicU64::new(0);
static TURNS: AtomicU64 = AtomicU64::new(0);
static LONG_TURNS: AtomicU64 = AtomicU64::new(0);
static LONGEST_TURN: AtomicU64 = AtomicU64::new(0);

/// Syscall failures in the children.
static CHILD_ERRORS: AtomicU32 = AtomicU32::new(0);

/// A child's arguments, handed to its entry by address.
#[derive(Clone, Copy)]
struct ChildArgs
{
    /// Its copy of `done`; unused by the server.
    done: u64,
    /// Its copy of the endpoint; unused by the spinner.
    ep: u64,
    /// Its slot: its stack and IPC page.
    slot: usize,
}

static CHILD_ARGS: spawn::ArgBlock<ChildArgs, 3> = spawn::ArgBlock::new(ChildArgs {
    done: 0,
    ep: 0,
    slot: 0,
});

/// Stacks and IPC pages, one per child slot.
static mut STACKS: [ChildStack; 3] = [const { ChildStack::ZERO }; 3];
static mut IPC_PAGES: [crate::IpcPage; 3] = [const { crate::IpcPage::ZERO }; 3];

/// The slots of the three children.
const SERVER: usize = 0;
const SPINNER: usize = 1;
const CALLER: usize = 2;

pub fn run(ctx: &TestContext) -> TestResult
{
    if ctx.sched_control_cap == 0
    {
        crate::log("pinned_reply_passes SKIP (no SchedControl cap in initial cap set)");
        return Ok(());
    }
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "pinned_reply_passes: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("pinned_reply_passes SKIP (needs 2 CPUs)");
        return Ok(());
    }
    let home = u32::try_from(cpus.saturating_sub(1))
        .map_err(|_| "pinned_reply_passes: CPU index too wide")?;
    STOP.store(false, Ordering::Release);
    STEPS.store(0, Ordering::Release);
    for counter in [
        &ROUND,
        &REPLIED,
        &STEPPED,
        &WAITED,
        &SERVED,
        &CALLS,
        &LATE,
        &LONGEST_WAIT,
        &TURNS,
        &LONG_TURNS,
        &LONGEST_TURN,
    ]
    {
        counter.store(0, Ordering::Release);
    }
    CHILD_ERRORS.store(0, Ordering::Release);
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "pinned_reply_passes: cap_create_endpoint failed")?;
    let Ok(done) = cap_create_notification(ctx.memory_base)
    else
    {
        let _ = cap_delete(ep);
        return Err("pinned_reply_passes: cap_create_notification failed");
    };
    let mut children = [const { spawn::SpawnedChild::EMPTY }; 3];
    let result = run_children(ctx, home, ep, done, &mut children);

    // Stop the spinner on every path and give it the drain to post its bit;
    // the server stays parked in its receive. Delete them wherever they are.
    STOP.store(true, Ordering::Release);
    let mut seen = 0;
    for _ in 0..crate::scaled_polls(EXIT_POLLS)
    {
        if seen & SPINNER_BIT != 0
        {
            break;
        }
        seen |= notification_wait_timeout(done, 1).unwrap_or(0);
    }
    for child in &mut children
    {
        let _ = child.delete_thread();
        let _ = child.delete_cspace();
    }
    let _ = cap_delete(done);
    let _ = cap_delete(ep);
    result?;
    if CHILD_ERRORS.load(Ordering::Acquire) != 0
    {
        return Err("pinned_reply_passes: a child syscall failed");
    }
    judge()
}

/// Judge the caller's rounds against the criteria.
fn judge() -> TestResult
{
    let calls = CALLS.load(Ordering::Acquire);
    let late = LATE.load(Ordering::Acquire);
    let turns = TURNS.load(Ordering::Acquire);
    let long_turns = LONG_TURNS.load(Ordering::Acquire);
    crate::log_args(format_args!(
        "pinned_reply_passes calls={calls} late={late} longest_wait_ticks={} \
         turns={turns} long_turns={long_turns} longest_turn_ticks={}",
        LONGEST_WAIT.load(Ordering::Acquire),
        LONGEST_TURN.load(Ordering::Acquire)
    ));
    if late.saturating_mul(2) > calls
    {
        return Err(
            "pinned_reply_passes: a pinned caller waited the fair threads on its CPU after replies",
        );
    }
    if long_turns.saturating_mul(2) > turns
    {
        return Err("pinned_reply_passes: the caller's turn never ran out: passes refilled it");
    }
    Ok(())
}

/// Spawn the child of `slot` at `level`, give it `ep` with `ep_rights`
/// (none when 0) and `done` when set, and start it on `entry`, pinned to
/// `cpu`.
fn start_child(
    ctx: &TestContext,
    child: &mut spawn::SpawnedChild,
    slot: usize,
    entry: extern "C" fn(u64) -> !,
    (level, cpu): (u8, u32),
    (ep, ep_rights): (u64, u64),
    done: Option<u64>,
) -> TestResult
{
    let ipc_page = if slot == SPINNER
    {
        0
    }
    else
    {
        crate::IpcPage::addr_at(core::ptr::addr_of_mut!(IPC_PAGES), slot)?
    };
    *child = spawn::new_child_at(ctx, ctx.sched_control_cap, level, ipc_page)
        .map_err(|_| "pinned_reply_passes: spawn child failed")?;
    let done = match done
    {
        Some(done) => cap_copy(done, child.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
            .map_err(|_| "pinned_reply_passes: cap_copy done failed")?,
        None => 0,
    };
    let ep = if ep_rights == 0
    {
        0
    }
    else
    {
        cap_copy(ep, child.cs, ep_rights)
            .map_err(|_| "pinned_reply_passes: cap_copy endpoint failed")?
    };
    // SAFETY: entry `slot` is this child's alone, and it has not started.
    let arg = unsafe { CHILD_ARGS.publish(slot, ChildArgs { done, ep, slot }) };
    // SAFETY: `STACKS` is a static array of stacks, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(STACKS), slot) }?;
    // SAFETY: the stack is this test's own `STACKS` slot, on which no other
    // live thread runs (`ChildStack`'s rule).
    unsafe { spawn::configure_and_start_pinned(child, entry, stack, arg, cpu) }
        .map_err(|_| "pinned_reply_passes: start child failed")
}

/// Start the server, the spinner and, queued behind it, the caller, and wait
/// for the caller's rounds.
fn run_children(
    ctx: &TestContext,
    home: u32,
    ep: u64,
    done: u64,
    children: &mut [spawn::SpawnedChild; 3],
) -> TestResult
{
    let [server, spinner, caller] = children;
    start_child(
        ctx,
        server,
        SERVER,
        server_entry,
        (CALLER_LEVEL, SERVER_CPU),
        (ep, syscall_abi::RIGHTS_EP_RECEIVE),
        None,
    )?;
    start_child(
        ctx,
        spinner,
        SPINNER,
        spinner_entry,
        (SPINNER_LEVEL, home),
        (0, 0),
        Some(done),
    )?;
    start_child(
        ctx,
        caller,
        CALLER,
        caller_entry,
        (CALLER_LEVEL, home),
        (ep, syscall_abi::RIGHTS_EP_SEND),
        Some(done),
    )?;
    // One wait and no polls: a parent woken on the caller's CPU would take it
    // from the caller.
    let bits = notification_wait_timeout(done, crate::scaled_bound(DONE_MS))
        .map_err(|_| "pinned_reply_passes: notification_wait_timeout failed")?;
    if bits & CALLER_BIT == 0
    {
        return Err("pinned_reply_passes: the caller never finished its rounds");
    }
    Ok(())
}

/// IPC page `slot`, the IPC buffer this thread was created with.
fn ipc_buffer(slot: usize) -> Option<*mut u64>
{
    let addr = crate::IpcPage::addr_at(core::ptr::addr_of_mut!(IPC_PAGES), slot).ok()?;
    Some(addr as *mut u64)
}

/// Count a child syscall failure.
fn fail()
{
    CHILD_ERRORS.fetch_add(1, Ordering::AcqRel);
}

/// The server: receive once, then, for every request, sleep until the spinner
/// has stepped in its round, mark the round in [`REPLIED`] and answer with a
/// reply-and-receive, whose receive parks. Runs until a receive fails; the
/// test deletes it, parked.
extern "C" fn server_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start_child` published for the server.
    let ChildArgs { ep, slot, .. } = unsafe { spawn::child_args(arg) };
    let Some(buf) = ipc_buffer(slot)
    else
    {
        fail();
        thread_exit()
    };
    // SAFETY: buf is this thread's IPC buffer.
    if unsafe { ipc::ipc_recv(ep, buf) }.is_err()
    {
        thread_exit()
    }
    let reply = IpcMessage::new(0);
    // The first read marks this CPU and answers nothing.
    let _ = fair_ticks();
    loop
    {
        let round = ROUND.load(Ordering::Acquire);
        while STEPPED.load(Ordering::Acquire) != round
        {
            if thread_sleep(1).is_err()
            {
                fail();
                thread_exit()
            }
        }
        SERVED.store(fair_ticks().unwrap_or(0), Ordering::Release);
        REPLIED.store(round, Ordering::Release);
        // SAFETY: as for the receive.
        if unsafe { ipc::ipc_reply_recv(ep, &reply, buf, 0) }.is_err()
        {
            thread_exit()
        }
    }
}

/// The spinner: step until [`STOP`], counting each step, and count to
/// [`WAITED`] the ticks of each step that ends after the server marked the round
/// the caller waits in; then post [`SPINNER_BIT`].
///
/// The first read of the fair clock in a round also holds the ticks the caller
/// computed since the spinner's last one. It counts nothing: the server marks a
/// round only after [`STEPPED`] names it.
extern "C" fn spinner_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start_child` published for the spinner.
    let ChildArgs { done, .. } = unsafe { spawn::child_args(arg) };
    let mut x = 1u64;
    // The first read marks this CPU and answers nothing.
    let _ = fair_ticks();
    while !STOP.load(Ordering::Acquire)
    {
        for _ in 0..STEP_ITERATIONS
        {
            x = core::hint::black_box(x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1));
        }
        STEPS.fetch_add(1, Ordering::AcqRel);
        let round = ROUND.load(Ordering::Acquire);
        let Ok(ticks) = fair_ticks()
        else
        {
            fail();
            break;
        };
        // A round the caller has begun since was read across its computing.
        if REPLIED.load(Ordering::Acquire) == round && ROUND.load(Ordering::Acquire) == round
        {
            WAITED.fetch_add(ticks, Ordering::AcqRel);
        }
        STEPPED.store(round, Ordering::Release);
    }
    let _ = notification_send(done, SPINNER_BIT);
    thread_exit()
}

/// The ticks charged to the caller's turn since it last left its CPU to the
/// spinner.
#[derive(Default)]
struct Turn
{
    /// Those it computed.
    computed: u64,
    /// Those of the server's CPU while its requests were served.
    served: u64,
}

impl Turn
{
    /// Count `ticks` more computed, and the turn itself where it begins and
    /// where it grows longer than [`TURN_MAX`].
    fn compute(&mut self, ticks: u64)
    {
        let before = self.computed;
        self.computed = before.saturating_add(ticks);
        if before == 0 && self.computed != 0
        {
            TURNS.fetch_add(1, Ordering::AcqRel);
        }
        if before <= TURN_MAX && self.computed > TURN_MAX
        {
            LONG_TURNS.fetch_add(1, Ordering::AcqRel);
        }
        LONGEST_TURN.fetch_max(self.computed, Ordering::AcqRel);
    }

    /// Whether the turn can have run out: it holds [`CALLER_LEVEL`] ticks, of
    /// which two can have found the caller in the entry or the return of a
    /// call, where neither count sees them.
    fn may_have_ended(&self) -> bool
    {
        let counted = self.computed.saturating_add(self.served);
        counted.saturating_add(2) >= u64::from(CALLER_LEVEL)
    }
}

/// The caller: make [`ROUNDS`] rounds of [`WORK_TICKS`] ticks of computing and
/// a call, then post [`CALLER_BIT`].
extern "C" fn caller_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start_child` published for the caller.
    let ChildArgs { done, ep, slot } = unsafe { spawn::child_args(arg) };
    let rounds = (|| {
        let buf = ipc_buffer(slot)?;
        let request = IpcMessage::new(1);
        let mut turn = Turn::default();
        for round in 1..=ROUNDS
        {
            compute(&mut turn)?;
            // The round first: the spinner counts nothing in a round the server
            // has not marked, should it run between the two.
            ROUND.store(round, Ordering::Release);
            WAITED.store(0, Ordering::Release);
            // SAFETY: buf is this thread's IPC buffer.
            unsafe { ipc::ipc_call(ep, &request, buf) }.ok()?;
            let waited = WAITED.load(Ordering::Acquire);
            CALLS.fetch_add(1, Ordering::AcqRel);
            LONGEST_WAIT.fetch_max(waited, Ordering::AcqRel);
            turn.served = turn.served.saturating_add(SERVED.load(Ordering::Acquire));
            if waited >= LATE_TICKS
            {
                if !turn.may_have_ended()
                {
                    LATE.fetch_add(1, Ordering::AcqRel);
                }
                turn = Turn::default();
            }
        }
        Some(())
    })();
    if rounds.is_none()
    {
        fail();
    }
    let _ = notification_send(done, CALLER_BIT);
    thread_exit()
}

/// Compute until this CPU's fair clock has counted [`WORK_TICKS`] ticks with no
/// step of the spinner among them, and count them to `turn`, which starts again
/// where the spinner ran. `None` when the clock cannot be read.
fn compute(turn: &mut Turn) -> Option<()>
{
    // Mark the clock: the ticks of the call before are not computing. The
    // caller's first read answers nothing.
    let _ = fair_ticks();
    let mut steps = STEPS.load(Ordering::Acquire);
    let mut worked = 0;
    while worked < WORK_TICKS
    {
        let ticks = fair_ticks().ok()?;
        if STEPS.load(Ordering::Acquire) == steps
        {
            worked = worked.saturating_add(ticks);
            turn.compute(ticks);
        }
        else
        {
            // The spinner ran, before the read of the clock or after it: mark
            // the clock again, so that no tick of its slice counts.
            *turn = Turn::default();
            worked = 0;
            let _ = fair_ticks();
            steps = STEPS.load(Ordering::Acquire);
        }
    }
    Some(())
}
