// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/fault_reply_placement.rs

//! Integration: a fault resume answered by `SYS_IPC_REPLY_RECV` whose receive parks
//! wakes the faulter through the synchronous wake rule, unless the faulter's
//! turn ran out while a fair handler served the fault on it, and a fault
//! delivery from an unpinned faulter admits a handler that outranks it onto the
//! faulter's CPU when that CPU queues nothing else (core/kernel/docs/scheduler.md
//! § Service Call Latency, § Time Slice Policy; docs/fault-handling.md
//! § Mechanism Overview).
//!
//! ## The hazard
//!
//! A fault resume that the synchronous wake rule does not count places the
//! faulter as any wake, away from the CPU its handler is about to leave idle.
//! A fault delivery that keeps a handler off a faulter's CPU because it
//! outranks the faulter sends the handler across CPUs for every fault of a
//! pager loop, though the faulter's CPU is idle the moment the faulter
//! blocks.
//!
//! ## How this exercises it
//!
//! Needs 3 CPUs and the `SchedControl` cap (skips otherwise). The harness pins
//! itself to CPU 0. P is CPU 1 and K is CPU 2. A faulter F, a child in ktest's
//! address space at fair level [`FAIR`], has its `FAULT_CLASS_VM` handler bound to
//! an endpoint a handler thread H receives on. Each round F pins itself to K,
//! yields until it runs there, sleeps a tick there, clears its affinity, and
//! stores to one unmapped scratch page. The sleep's wake links F at the tail of
//! K, which starts a fresh turn (scheduler.md § Time Slice Policy): a fault
//! delivery to a fair handler lends the faulter's turn to it as a call does, and
//! a reply after that turn ran out wakes the faulter with no hint, at the tail,
//! which the synchronous wake rule does not count. H maps a pool frame at the
//! faulting page and answers `FAULT_REPLY_RESUME` with `ipc_reply_recv`, which
//! parks, as no other fault is pending. [`ROUNDS`] rounds run per [`Case`], after
//! one warm-up round whose counts are not judged, so H's latest receive is an
//! `ipc_reply_recv` in every judged round:
//!
//! - fair pinned: H at the fair level, pinned to P.
//! - rt pinned: H at the RT level [`RT`], pinned to P.
//! - rt unpinned: H at the RT level, pinned to P until its first park, then
//!   unpinned by H itself before its first `ipc_reply_recv`.
//! - fair, turn runs out: as fair pinned, with H running on F's turn before
//!   each reply until P's timer has counted [`HOLD_TICKS`] ticks that found a
//!   fair thread running (`SYS_SYSTEM_INFO(FairTicks)`), twice the turn, so that
//!   every reply finds it run out.
//!
//! F reads its own placement counts (`CAP_INFO_THREAD_PLACEMENT`: wakes that
//! reached the synchronous wake rule, those it placed on the waker's CPU, and
//! the load balancer's pulls) before and after the faulting store, and its CPU
//! after it, and the span from its sleep's return to the store's. H reads its
//! own wakes and local placements before its `ipc_reply_recv` and after the
//! receive returns the next fault, and the CPU it runs on then.
//!
//! The scratch VAs are the low band's `0x1_C000_0000` up, one 2 MiB leaf-table
//! span per case, whose leaf tables the harness makes beforehand.
//!
//! ## Pass criterion
//!
//! - fair pinned, rt pinned: in every counted round F's wakes rose by exactly
//!   one; in every round where F's local placements rose, F's CPU after the
//!   store is P unless F's pulls rose; and local placements rose in at least
//!   half the counted rounds, of which there is at least one. A fair pinned
//!   round whose wakes did not rise is excluded when F's turn can have run out
//!   in it: the turn holds [`TURN_TICKS`] ticks from the sleep's wake, and a
//!   tick charges it only while F runs on K, or H runs on F's turn on P, each
//!   CPU's timer taking one tick the span need not show, so a round whose
//!   store returns less than [`TURN_TICKS`] - [`TURN_SLACK_TICKS`] ticks after
//!   the sleep cannot have run it out, and fails. An RT handler takes no turn,
//!   so the rt cases exclude no round.
//! - rt unpinned: in every judged round H's wakes rose by exactly one (the
//!   delivery's wake); in at least half the judged rounds H's local placements
//!   rose and H's receive returned on K; and F's CPU after the store equals H's
//!   CPU of that round unless F's pulls rose.
//! - fair, turn runs out: in every judged round F's wakes did not rise, but
//!   a round whose hold ended at [`HOLD_CAP_US`] short of [`HOLD_TICKS`] is
//!   excluded when they did, since its turn need not have run out; at least
//!   one round is counted.
//! - A round whose local placements moved by more than its wakes fails.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use ipc::IpcMessage;
use syscall::{
    cap_copy, cap_create_endpoint, cap_create_notification, cap_delete, cap_info_thread_placement,
    fair_ticks, notification_send, notification_wait_timeout, system_info, thread_exit,
    thread_set_affinity, thread_sleep, thread_yield,
};
use syscall_abi::{
    FAULT_REPLY_RESUME, MAP_WRITABLE, PAGE_SIZE, SystemInfoType, THREAD_PLACEMENT_CPU,
};

use crate::{ChildStack, TestContext, TestResult, spawn};

/// Faults judged per case.
const ROUNDS: u32 = 8;

/// The handler's CPU.
const P: u32 = 1;

/// The faulter's CPU at each fault.
const K: u32 = 2;

/// The harness's CPU, away from K and P.
const HARNESS_CPU: u32 = 0;

/// The fair level of the faulter, and of the handler of the fair case.
const FAIR: u8 = 10;

/// The handler's RT level, as `rt_reply_pull` uses.
const RT: u8 = 24;

/// The ticks of the fresh turn F's sleep starts each round: a fair thread's
/// quantum is its level in ticks (core/kernel/docs/scheduler.md § Time Slice
/// Policy).
const TURN_TICKS: u64 = FAIR as u64;

/// Microseconds of one timer tick (scheduler.md § Time Slice Policy, the
/// 1 ms tick).
const TICK_US: u64 = 1_000;

/// Ticks a round's measured span can miss: the tick in flight when the
/// span begins, one charged on the sleep's return path after F's dispatch,
/// before the span's first read, and the tick in flight on P when H starts
/// on F's turn, since P's timer is not in step with K's and the turn is
/// charged on both.
const TURN_SLACK_TICKS: u64 = 3;

/// Ticks of P's timer that found a fair thread running, H pinned there, that
/// H runs through on F's turn before each reply in the run-out case, read
/// with `SYS_SYSTEM_INFO(FairTicks)`: two turns, so that the turn has run out
/// whatever F spent of it first, and still when another fair thread on P took
/// half of them. A hold timed by the clock alone can end with the turn left,
/// since a CPU the host stalls takes one tick on resume, whatever the stall's
/// length (core/kernel/docs/scheduler.md § Run Limit).
const HOLD_TICKS: u64 = 2 * TURN_TICKS;

/// Microseconds after which H's hold ends short of [`HOLD_TICKS`], so a CPU
/// whose fair ticks stop rising ends the round rather than the test.
const HOLD_CAP_US: u64 = 1_000_000;

/// `SYS_THREAD_SET_AFFINITY`'s value clearing a hard affinity.
const AFFINITY_ANY: u32 = u32::MAX;

/// Yields a thread takes to reach its pinned CPU.
const MAX_YIELDS: u32 = 64;

/// 1 ms waits the harness gives F to finish its faults; applied through
/// [`crate::scaled_polls`].
const DONE_POLLS: u32 = 4_000;

/// Scratch VA (crate docs § Scratch VAs) of case 0's first page; case `i`
/// starts `i` leaf-table spans (2 MiB) above it. No other test or bench uses
/// the range.
const FAULT_VA: u64 = 0x1_C000_0000;

/// Bytes one leaf table spans, on both architectures.
const LEAF_SPAN: u64 = 512 * PAGE_SIZE;

/// Faults per case: the warm-up and [`ROUNDS`].
const FAULTS: u32 = ROUNDS + 1;

/// Badge of the endpoint cap bound as F's handler.
const FAULT_BADGE: u64 = 0xFA17_0002;

/// One case: H's level, whether H unpins itself, and whether H runs F's turn
/// out before each reply.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Case
{
    FairPinned,
    RtPinned,
    RtUnpinned,
    FairRunsOut,
}

impl Case
{
    fn name(self) -> &'static str
    {
        match self
        {
            Self::FairPinned => "fair pinned",
            Self::RtPinned => "rt pinned",
            Self::RtUnpinned => "rt unpinned",
            Self::FairRunsOut => "fair, turn runs out",
        }
    }

    fn handler_level(self) -> u8
    {
        if matches!(self, Self::FairPinned | Self::FairRunsOut)
        {
            FAIR
        }
        else
        {
            RT
        }
    }
}

const CASES: [Case; 4] = [
    Case::FairPinned,
    Case::RtPinned,
    Case::RtUnpinned,
    Case::FairRunsOut,
];

/// The case running, as its index in [`CASES`].
static CASE: AtomicU32 = AtomicU32::new(0);

/// F's counts across each judged round's store, as differences: wakes that
/// reached the synchronous wake rule, those placed on the waker's CPU, and
/// pulls; and the CPU F ran on after the store.
static F_WAKES: [AtomicU32; ROUNDS as usize] = [const { AtomicU32::new(0) }; ROUNDS as usize];
static F_LOCAL: [AtomicU32; ROUNDS as usize] = [const { AtomicU32::new(0) }; ROUNDS as usize];
static F_PULLS: [AtomicU32; ROUNDS as usize] = [const { AtomicU32::new(0) }; ROUNDS as usize];
static F_CPU: [AtomicU32; ROUNDS as usize] = [const { AtomicU32::new(u32::MAX) }; ROUNDS as usize];

/// Microseconds from F's sleep's return to its store's, each judged round.
static SPAN_US: [AtomicU64; ROUNDS as usize] = [const { AtomicU64::new(0) }; ROUNDS as usize];

/// The fair ticks of H's hold before each judged round's resume, in the
/// run-out case.
static HELD_TICKS: [AtomicU64; ROUNDS as usize] = [const { AtomicU64::new(0) }; ROUNDS as usize];

/// H's counts across the receive that returned each judged round's fault, as
/// differences, and the CPU that receive returned on.
static H_WAKES: [AtomicU32; ROUNDS as usize] = [const { AtomicU32::new(0) }; ROUNDS as usize];
static H_LOCAL: [AtomicU32; ROUNDS as usize] = [const { AtomicU32::new(0) }; ROUNDS as usize];
static H_CPU: [AtomicU32; ROUNDS as usize] = [const { AtomicU32::new(u32::MAX) }; ROUNDS as usize];

/// Syscall failures in the children.
static CHILD_ERRORS: AtomicU32 = AtomicU32::new(0);

/// A child's arguments, handed to its entry by address.
#[derive(Clone, Copy)]
struct ChildArgs
{
    /// Its copy of its own Thread cap.
    me: u64,
    /// F's copy of `done`; unused by H.
    done: u64,
    /// H's copy of the endpoint, of the pool frame and of the address space.
    ep: u64,
    frame: u64,
    aspace: u64,
    /// Its slot: its stack and IPC page.
    slot: usize,
}

static CHILD_ARGS: spawn::ArgBlock<ChildArgs, 2> = spawn::ArgBlock::new(ChildArgs {
    me: 0,
    done: 0,
    ep: 0,
    frame: 0,
    aspace: 0,
    slot: 0,
});

/// Stacks and IPC pages: H on 0, F on 1.
static mut STACKS: [ChildStack; 2] = [const { ChildStack::ZERO }; 2];
static mut IPC_PAGES: [crate::IpcPage; 2] = [const { crate::IpcPage::ZERO }; 2];

const HANDLER: usize = 0;
const FAULTER: usize = 1;

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "fault_reply_placement: system_info(CpuCount) failed")?;
    if cpus < 3
    {
        crate::log("fault_reply_placement SKIP (needs 3 CPUs)");
        return Ok(());
    }
    if ctx.sched_control_cap == 0
    {
        crate::log("fault_reply_placement SKIP (no SchedControl cap in initial cap set)");
        return Ok(());
    }
    let result = thread_set_affinity(ctx.thread_cap, HARNESS_CPU)
        .map_err(|_| "fault_reply_placement: pin failed")
        .and_then(|()| {
            if reach(HARNESS_CPU)
            {
                Ok(())
            }
            else
            {
                Err("fault_reply_placement: the harness never ran on its CPU")
            }
        })
        .and_then(|()| {
            CASES
                .iter()
                .enumerate()
                .try_for_each(|(index, &case)| run_case(ctx, index, case))
        });
    let restored = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY);
    result?;
    restored.map_err(|_| "fault_reply_placement: restore affinity failed")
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

/// The address of fault page `n` of case `index`.
fn fault_page(index: usize, n: u32) -> u64
{
    FAULT_VA
        .wrapping_add((index as u64).wrapping_mul(LEAF_SPAN))
        .wrapping_add(u64::from(n).wrapping_mul(PAGE_SIZE))
}

/// Make the leaf table of case `index`'s pages by mapping `frame` at its first page
/// and unmapping it, so no fault includes a table's allocation.
fn make_leaf_table(ctx: &TestContext, frame: u64, index: usize) -> TestResult
{
    let va = fault_page(index, 0);
    // SAFETY: the page is a scratch VA (crate docs § Scratch VAs), holding no
    // Rust object or IPC page of ktest.
    unsafe { syscall::mem_map(frame, ctx.aspace_cap, va, 0, 1, MAP_WRITABLE) }
        .map_err(|_| "fault_reply_placement: mem_map of a leaf table's page failed")?;
    // SAFETY: as for the map.
    unsafe { syscall::mem_unmap(ctx.aspace_cap, va, 1) }
        .map_err(|_| "fault_reply_placement: mem_unmap of a leaf table's page failed")
}

/// Run one case with its own endpoint, frame, children and `done` notification.
fn run_case(ctx: &TestContext, index: usize, case: Case) -> TestResult
{
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "fault_reply_placement: cap_create_endpoint failed")?;
    let Ok(done) = cap_create_notification(ctx.memory_base)
    else
    {
        let _ = cap_delete(ep);
        return Err("fault_reply_placement: cap_create_notification failed");
    };
    let Some(frame) = crate::frame_pool::alloc()
    else
    {
        let _ = cap_delete(done);
        let _ = cap_delete(ep);
        return Err("fault_reply_placement: frame_pool alloc failed");
    };
    let mut children = [const { spawn::SpawnedChild::EMPTY }; 2];
    let result = make_leaf_table(ctx, frame, index)
        .and_then(|()| rounds(ctx, index, case, (ep, done, frame), &mut children));
    for child in &mut children
    {
        let _ = child.delete_thread();
        let _ = child.delete_cspace();
    }
    // SAFETY: the range is this case's scratch pages, which hold no Rust
    // object, and both children are gone.
    let unmapped = unsafe {
        syscall::mem_unmap_reclaim(ctx.aspace_cap, fault_page(index, 0), u64::from(FAULTS))
    }
    .is_ok();
    if unmapped
    {
        // SAFETY: `frame` is from the pool and no page maps it any more.
        unsafe { crate::frame_pool::free(frame) };
    }
    let deleted_done = cap_delete(done);
    let deleted_ep = cap_delete(ep);
    result?;
    if !unmapped
    {
        return Err("fault_reply_placement: unmapping the fault pages failed");
    }
    deleted_done.map_err(|_| "fault_reply_placement: cap_delete done failed")?;
    deleted_ep.map_err(|_| "fault_reply_placement: cap_delete endpoint failed")
}

/// Start the case's threads, wait for F's faults, and check them.
fn rounds(
    ctx: &TestContext,
    index: usize,
    case: Case,
    (ep, done, frame): (u64, u64, u64),
    children: &mut [spawn::SpawnedChild; 2],
) -> TestResult
{
    CASE.store(u32::try_from(index).unwrap_or(0), Ordering::Release);
    CHILD_ERRORS.store(0, Ordering::Release);
    for cpu in F_CPU.iter().chain(&H_CPU)
    {
        cpu.store(u32::MAX, Ordering::Release);
    }
    for count in F_WAKES
        .iter()
        .chain(&F_LOCAL)
        .chain(&F_PULLS)
        .chain(&H_WAKES)
        .chain(&H_LOCAL)
    {
        count.store(0, Ordering::Release);
    }
    for value in SPAN_US.iter().chain(&HELD_TICKS)
    {
        value.store(0, Ordering::Release);
    }
    let [handler, faulter] = children;
    let handler_args = ChildArgs {
        me: 0,
        done: 0,
        ep: 0,
        frame: 0,
        aspace: 0,
        slot: 0,
    };
    // H's caps need its cspace, which `start_child` makes; create the child
    // first, copy the caps, then start it.
    let h_ep_args = |child: &spawn::SpawnedChild| -> Result<ChildArgs, &'static str> {
        Ok(ChildArgs {
            ep: cap_copy(ep, child.cs, syscall_abi::RIGHTS_EP_RECEIVE)
                .map_err(|_| "fault_reply_placement: cap_copy endpoint failed")?,
            frame: cap_copy(frame, child.cs, syscall::RIGHTS_ALL)
                .map_err(|_| "fault_reply_placement: cap_copy frame failed")?,
            aspace: cap_copy(ctx.aspace_cap, child.cs, syscall::RIGHTS_ALL)
                .map_err(|_| "fault_reply_placement: cap_copy aspace failed")?,
            ..handler_args
        })
    };
    // Create H's child, copy its caps, then start it.
    *handler = spawn::new_child_at(ctx, ctx.sched_control_cap, case.handler_level())
        .map_err(|_| "fault_reply_placement: spawn handler failed")?;
    let args = h_ep_args(handler)?;
    start_prepared(handler, (HANDLER, P), handler_entry, args)?;

    *faulter = spawn::new_child_at(ctx, ctx.sched_control_cap, FAIR)
        .map_err(|_| "fault_reply_placement: spawn faulter failed")?;
    crate::bind_fault_handler_classes(faulter.th, ep, FAULT_BADGE, syscall_abi::FAULT_CLASS_VM)
        .map_err(|_| "fault_reply_placement: thread_set_fault_handler failed")?;
    let f_args = ChildArgs {
        done: cap_copy(done, faulter.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
            .map_err(|_| "fault_reply_placement: cap_copy done failed")?,
        ..handler_args
    };
    start_prepared(faulter, (FAULTER, K), faulter_entry, f_args)?;

    let mut finished = false;
    for _ in 0..crate::scaled_polls(DONE_POLLS)
    {
        if notification_wait_timeout(done, 1).is_ok_and(|bits| bits != 0)
        {
            finished = true;
            break;
        }
    }
    if !finished
    {
        return Err("fault_reply_placement: the faulter never finished its faults");
    }
    if CHILD_ERRORS.load(Ordering::Acquire) != 0
    {
        return Err("fault_reply_placement: a child syscall failed");
    }
    check(case)
}

/// Start the already created `child`: its own Thread cap copied in, `args`
/// published, pinned to `cpu`.
fn start_prepared(
    child: &spawn::SpawnedChild,
    (slot, cpu): (usize, u32),
    entry: extern "C" fn(u64) -> !,
    mut args: ChildArgs,
) -> TestResult
{
    args.me = cap_copy(child.th, child.cs, syscall_abi::RIGHTS_THREAD_CONTROL)
        .map_err(|_| "fault_reply_placement: cap_copy thread failed")?;
    args.slot = slot;
    // SAFETY: entry `slot` is this child's alone; it has not started, and the
    // previous case's child of the slot has been deleted.
    let arg = unsafe { CHILD_ARGS.publish(slot, args) };
    // SAFETY: `STACKS` is a static array of stacks, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(STACKS), slot) }?;
    // SAFETY: the stack is this test's own `STACKS` slot, on which no other
    // live thread runs (`ChildStack`'s rule).
    unsafe { spawn::configure_and_start_pinned(child, entry, stack, arg, cpu) }
        .map_err(|_| "fault_reply_placement: start child failed")
}

/// Log a failed round's values, in one line short of the log's 128-byte cut,
/// and return `msg`, which the harness logs after it.
fn failed(case: Case, round: usize, msg: &'static str) -> TestResult
{
    let ld = |a: &[AtomicU32; ROUNDS as usize]| {
        a.get(round).map_or(0, |cell| cell.load(Ordering::Acquire))
    };
    crate::log_args(format_args!(
        "fault_reply_placement {} round {}: fw={} fl={} fp={} fc={} hw={} hl={} hc={} span_us={} \
         held={}",
        case.name(),
        round.saturating_add(1),
        ld(&F_WAKES),
        ld(&F_LOCAL),
        ld(&F_PULLS),
        ld(&F_CPU),
        ld(&H_WAKES),
        ld(&H_LOCAL),
        ld(&H_CPU),
        span_of(round),
        held_of(round),
    ));
    Err(msg)
}

/// How [`judge`] counts a round.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Round
{
    /// Counted, and placed on the CPU the case expects: the faulter on the
    /// handler's in the pinned cases, the handler on the faulter's in the
    /// unpinned one; in the run-out case, every round that passes.
    Placed,
    /// Counted, and placed elsewhere, which the case allows.
    Elsewhere,
    /// Left out: a fair pinned round whose resume made no counted wake, in
    /// which F's turn can have run out, or a run-out round whose resume made
    /// one after a hold short of [`HOLD_TICKS`].
    Excluded,
}

/// F's span of judged round `round`, in microseconds.
fn span_of(round: usize) -> u64
{
    SPAN_US
        .get(round)
        .map_or(0, |cell| cell.load(Ordering::Acquire))
}

/// The fair ticks of H's hold before judged round `round`'s resume.
fn held_of(round: usize) -> u64
{
    HELD_TICKS
        .get(round)
        .map_or(0, |cell| cell.load(Ordering::Acquire))
}

/// Whether F's turn can have run out in a round whose store returned
/// `span_us` after F's sleep returned: whether the ticks of the span, with
/// [`TURN_SLACK_TICKS`] it can miss, reach [`TURN_TICKS`].
fn turn_can_run_out(span_us: u64) -> bool
{
    (span_us / TICK_US).saturating_add(TURN_SLACK_TICKS) >= TURN_TICKS
}

/// Judge one round of `case` against the counts F and H recorded: how it
/// counts ([`Round`]), or the criterion it fails.
fn judge(case: Case, round: usize) -> Result<Round, &'static str>
{
    let ld = |a: &[AtomicU32; ROUNDS as usize]| {
        a.get(round).map_or(0, |cell| cell.load(Ordering::Acquire))
    };
    let (fw, fl, fp, fc) = (ld(&F_WAKES), ld(&F_LOCAL), ld(&F_PULLS), ld(&F_CPU));
    let (hw, hl, hc) = (ld(&H_WAKES), ld(&H_LOCAL), ld(&H_CPU));
    if fc == u32::MAX || hc == u32::MAX
    {
        return Err("fault_reply_placement: a round was not recorded");
    }
    if fl > fw || hl > hw
    {
        return Err("fault_reply_placement: a round's local placements exceeded its wakes");
    }
    match case
    {
        Case::RtUnpinned =>
        {
            if hw != 1
            {
                return Err("fault_reply_placement: a fault delivery's wake count was not one");
            }
            if fc != hc && fp == 0
            {
                return Err(
                    "fault_reply_placement: a faulter resumed off its handler's CPU, unpulled",
                );
            }
            return Ok(
                if hl > 0 && hc == K
                {
                    Round::Placed
                }
                else
                {
                    Round::Elsewhere
                },
            );
        }
        Case::FairRunsOut =>
        {
            if fw != 0
            {
                // A hold cut short by its cap need not have run the turn out.
                if held_of(round) < HOLD_TICKS
                {
                    return Ok(Round::Excluded);
                }
                return Err(
                    "fault_reply_placement: a fault resume whose faulter's turn ran out reached \
                     the synchronous wake rule",
                );
            }
            return Ok(Round::Placed);
        }
        Case::FairPinned | Case::RtPinned =>
        {}
    }
    if fw != 1
    {
        // A fair handler serves the fault on F's turn; a reply after it ran
        // out wakes F with no hint, which the rule does not count.
        if case == Case::FairPinned && fw == 0 && turn_can_run_out(span_of(round))
        {
            return Ok(Round::Excluded);
        }
        return Err("fault_reply_placement: a fault resume's wake count was not one");
    }
    if fl > 0 && fc != P && fp == 0
    {
        return Err(
            "fault_reply_placement: a faulter placed on the handler's CPU ran elsewhere, unpulled",
        );
    }
    Ok(
        if fl > 0
        {
            Round::Placed
        }
        else
        {
            Round::Elsewhere
        },
    )
}

/// Check each round of `case` ([`judge`]), and that some round was counted
/// and at least half the counted rounds were placed on the CPU the case
/// expects.
fn check(case: Case) -> TestResult
{
    let (mut placed, mut counted) = (0u32, 0u32);
    for round in 0..ROUNDS as usize
    {
        match judge(case, round)
        {
            Ok(Round::Placed) =>
            {
                placed = placed.saturating_add(1);
                counted = counted.saturating_add(1);
            }
            Ok(Round::Elsewhere) => counted = counted.saturating_add(1),
            Ok(Round::Excluded) =>
            {}
            Err(msg) => return failed(case, round, msg),
        }
    }
    let what = match case
    {
        Case::RtUnpinned => "handler placed on the faulter's CPU",
        Case::FairRunsOut => "faulter resumed with no synchronous wake",
        Case::FairPinned | Case::RtPinned => "faulter placed on the handler's CPU",
    };
    crate::log_args(format_args!(
        "fault_reply_placement {}: {what} in {placed} of {counted} rounds counted, excluded={}",
        case.name(),
        ROUNDS.saturating_sub(counted)
    ));
    if counted == 0
    {
        return Err("fault_reply_placement: no round of a case was counted");
    }
    if placed.saturating_mul(2) < counted
    {
        return Err(match case
        {
            Case::RtUnpinned =>
            {
                "fault_reply_placement: a handler outranking an unpinned faulter was placed on \
                 its CPU in fewer than half the rounds"
            }
            Case::FairPinned | Case::RtPinned | Case::FairRunsOut =>
            {
                "fault_reply_placement: a fault resume placed its faulter on the handler's CPU \
                 in fewer than half the rounds"
            }
        });
    }
    Ok(())
}

/// A thread's [wakes, local, pulls] of its own placement, `None` when a read
/// fails.
#[expect(
    clippy::cast_possible_truncation,
    reason = "each count is a 32-bit counter"
)]
fn counts(me: u64) -> Option<[u32; 3]>
{
    Some([
        cap_info_thread_placement(me, syscall_abi::THREAD_PLACEMENT_SYNC_WAKES).ok()? as u32,
        cap_info_thread_placement(me, syscall_abi::THREAD_PLACEMENT_SYNC_LOCAL).ok()? as u32,
        cap_info_thread_placement(me, syscall_abi::THREAD_PLACEMENT_PULLS).ok()? as u32,
    ])
}

/// The CPU a thread's placement view reports for it.
#[expect(clippy::cast_possible_truncation, reason = "a CPU index fits u32")]
fn placement_cpu(me: u64) -> u32
{
    cap_info_thread_placement(me, THREAD_PLACEMENT_CPU).map_or(u32::MAX, |cpu| cpu as u32)
}

/// Count a child syscall failure.
fn fail()
{
    CHILD_ERRORS.fetch_add(1, Ordering::AcqRel);
}

/// Store `a - b` of each count of `after` over `before` into the `index` entry of
/// `rows`.
fn store_deltas(rows: &[&[AtomicU32; ROUNDS as usize]], index: usize, before: &[u32], after: &[u32])
{
    for (row, (b, a)) in rows.iter().zip(before.iter().zip(after))
    {
        if let Some(cell) = row.get(index)
        {
            cell.store(a.wrapping_sub(*b), Ordering::Release);
        }
    }
}

/// Receive a fault on `ep` through the registered IPC buffer `buf`; its
/// faulting address. Out of line, so the message's frame is not the caller's.
#[inline(never)]
fn recv_fault(ep: u64, buf: *mut u64) -> Result<u64, i64>
{
    // SAFETY: buf is the caller's registered per-thread IPC buffer.
    unsafe { ipc::ipc_recv(ep, buf) }.map(|msg| msg.word(1))
}

/// Resume the faulted thread and receive the next fault on `ep`, in one
/// `ipc_reply_recv`; the next fault's address.
#[inline(never)]
fn resume_and_recv(ep: u64, buf: *mut u64) -> Result<u64, i64>
{
    let reply = IpcMessage::builder(FAULT_REPLY_RESUME).build();
    // SAFETY: buf is the caller's registered per-thread IPC buffer.
    unsafe { ipc::ipc_reply_recv(ep, &reply, buf, 0) }.map(|msg| msg.word(1))
}

/// Run without blocking until P's timer has counted [`HOLD_TICKS`] ticks that
/// found a fair thread running, so that the ticks charge the turn H serves the
/// fault on, or until [`HOLD_CAP_US`] has passed; the ticks counted. The first
/// read marks P in H's thread, or ends the count of the previous hold, and
/// counts nothing. A read or a clock that fails ends the hold, rather than
/// spinning on it.
fn hold() -> u64
{
    let start = crate::elapsed_us();
    let _ = fair_ticks();
    let mut ticks = 0u64;
    while ticks < HOLD_TICKS
    {
        let Ok(more) = fair_ticks()
        else
        {
            break;
        };
        ticks = ticks.saturating_add(more);
        let now = crate::elapsed_us();
        if now == 0 || now.saturating_sub(start) >= HOLD_CAP_US
        {
            break;
        }
        core::hint::spin_loop();
    }
    ticks
}

/// H: receive the first fault, then serve every fault by mapping the frame
/// at the faulting page and answering `FAULT_REPLY_RESUME` with
/// `ipc_reply_recv`. In the unpinned case it clears its affinity before its
/// first `ipc_reply_recv`; in the run-out case it holds each fault for
/// [`HOLD_TICKS`] fair ticks before the reply ([`hold`]), and records them
/// for the judged round the reply resumes. Each receive after the first records H's
/// counts across the `ipc_reply_recv` and the CPU it returned on, for fault
/// `n`.
extern "C" fn handler_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `rounds` published for H.
    let ChildArgs {
        me,
        ep,
        frame,
        aspace,
        slot,
        ..
    } = unsafe { spawn::child_args(arg) };
    let Some(buf) = ({
        let addr = crate::IpcPage::addr_at(core::ptr::addr_of_mut!(IPC_PAGES), slot).ok();
        // SAFETY: entry `slot` of `IPC_PAGES` is H's own IPC page; no Rust object
        // lives in it.
        addr.filter(|&a| unsafe { syscall::ipc_buffer_set(a) }.is_ok())
            .map(|a| a as *mut u64)
    })
    else
    {
        fail();
        thread_exit()
    };
    let case = CASES
        .get(CASE.load(Ordering::Acquire) as usize)
        .copied()
        .unwrap_or(Case::FairPinned);
    let Ok(mut request) = recv_fault(ep, buf)
    else
    {
        thread_exit()
    };
    let mut n = 0u32;
    loop
    {
        let page = request & !(PAGE_SIZE - 1);
        // SAFETY: the page is a scratch VA the test left unmapped for this
        // fault (crate docs § Scratch VAs); no Rust object lives there.
        if unsafe { syscall::mem_map(frame, aspace, page, 0, 1, MAP_WRITABLE) }.is_err()
        {
            fail();
            break;
        }
        if case == Case::RtUnpinned && n == 0 && thread_set_affinity(me, AFFINITY_ANY).is_err()
        {
            fail();
        }
        if case == Case::FairRunsOut
        {
            let held = hold();
            // The reply resumes fault `n`, F's judged round `n - 1`.
            if let Some(cell) = n
                .checked_sub(1)
                .and_then(|i| usize::try_from(i).ok())
                .and_then(|i| HELD_TICKS.get(i))
            {
                cell.store(held, Ordering::Release);
            }
        }
        let before = counts(me);
        let Ok(next) = resume_and_recv(ep, buf)
        else
        {
            break;
        };
        let cpu = placement_cpu(me);
        let after = counts(me);
        n = n.saturating_add(1);
        if let Some(index) = usize::try_from(n.wrapping_sub(1))
            .ok()
            .filter(|&i| i < ROUNDS as usize)
        {
            match (before, after)
            {
                (Some(b), Some(a)) =>
                {
                    store_deltas(&[&H_WAKES, &H_LOCAL], index, &b, &a);
                    if let Some(cell) = H_CPU.get(index)
                    {
                        cell.store(cpu, Ordering::Release);
                    }
                }
                _ => fail(),
            }
        }
        request = next;
    }
    thread_exit()
}

/// F: each fault, pin to K and yield until there, sleep a tick there for a
/// fresh turn, clear its affinity, read its counts, store to a fresh unmapped
/// page (faulting), read its counts and CPU again, and record them with the
/// span from the sleep's return to the store's for each judged fault; then
/// report on `done`.
extern "C" fn faulter_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `rounds` published for F.
    let ChildArgs { me, done, .. } = unsafe { spawn::child_args(arg) };
    let index = CASE.load(Ordering::Acquire) as usize;
    for n in 0..FAULTS
    {
        if thread_set_affinity(me, K).is_err() || !reach(K)
        {
            fail();
        }
        // The sleep's wake links F at the tail of K, where it is pinned, which
        // starts a fresh turn for the fault.
        let _ = thread_sleep(1);
        let span_start = crate::elapsed_us();
        if thread_set_affinity(me, AFFINITY_ANY).is_err()
        {
            fail();
        }
        let before = counts(me);
        let page = fault_page(index, n) as *mut u64;
        // SAFETY: the page is a scratch VA (crate docs § Scratch VAs) the
        // harness left unmapped for this store; H, bound as this thread's
        // fault handler, maps a frame there and resumes it. No Rust object
        // lives there.
        unsafe { page.write_volatile(u64::from(n)) };
        let span = crate::elapsed_us().saturating_sub(span_start);
        let cpu = placement_cpu(me);
        let after = counts(me);
        if let Some(slot) = n.checked_sub(1).and_then(|i| usize::try_from(i).ok())
        {
            match (before, after)
            {
                (Some(b), Some(a)) =>
                {
                    store_deltas(&[&F_WAKES, &F_LOCAL, &F_PULLS], slot, &b, &a);
                    if let Some(cell) = F_CPU.get(slot)
                    {
                        cell.store(cpu, Ordering::Release);
                    }
                    if let Some(cell) = SPAN_US.get(slot)
                    {
                        cell.store(span, Ordering::Release);
                    }
                }
                _ => fail(),
            }
        }
    }
    let _ = notification_send(done, 1);
    let _ = thread_sleep(0);
    thread_exit()
}
