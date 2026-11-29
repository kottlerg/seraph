// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/direct_switch_order.rs

//! Integration: a waker that parks switches straight to the fair thread its
//! wake passed only when the link path would run that thread next, and keeps
//! the link path's order otherwise (core/kernel/docs/scheduler.md § Service
//! Call Latency).
//!
//! ## The hazard
//!
//! A call that binds a parked fair server on its own CPU, and a
//! reply-and-receive whose receive parks, pass the woken thread into the
//! front segment of that CPU's fair queue; the kernel switches to it directly,
//! with no link and no dequeue, when a pass linked there would be the next
//! thread dequeued. A switch made when it would not be (an earlier pass in the
//! front segment, or a queued RT thread) runs the woken thread ahead of a
//! thread the rules run first, and one made to a thread whose affinity
//! excludes the CPU runs it where it may not run.
//!
//! ## How this exercises it
//!
//! Needs 2 CPUs and the `SchedControl` cap (skips otherwise). The harness pins
//! itself to CPU [`HARNESS_CPU`] and starts each case's threads pinned to CPU
//! [`CPU`], where they stamp a shared sequence counter at the events the case
//! orders. Every case's server makes one receive and one plain reply.
//!
//! - `direct`: a fair caller calls a parked fair server with a fair thread
//!   queued at the tail behind it (the direct switch).
//! - `front`: a fair server answers a fair caller with a plain
//!   `SYS_IPC_REPLY`, passing it into the front segment, then calls a second
//!   parked fair server (the front segment is not empty).
//! - `rt`: an RT caller calls a parked fair server with an RT thread of its
//!   level queued behind it (a queued thread above the fair queue).
//! - `affinity`: a fair caller calls a parked fair server pinned to
//!   [`HARNESS_CPU`] (an affinity that leaves the caller's CPU out).
//!
//! ## Pass criterion
//!
//! Every thread of each case finishes, and: in `direct` the server receives
//! before the queued thread runs again; in `front` the first caller returns
//! before the second server receives; in `rt` the RT thread runs before the
//! server receives; in `affinity` the server receives on its own CPU.

use core::sync::atomic::{AtomicU32, Ordering};

use ipc::IpcMessage;
use syscall::{
    cap_copy, cap_create_endpoint, cap_create_notification, cap_delete, notification_send,
    notification_wait, notification_wait_timeout, system_info, thread_exit, thread_set_affinity,
    thread_sleep, thread_yield,
};
use syscall_abi::SystemInfoType;

use crate::{ChildStack, TestContext, TestResult, spawn};

/// The fair level of every fair thread and the level of the RT pair.
const FAIR: u8 = 10;
const RT: u8 = 24;

/// The CPU every case's threads share, but the `affinity` case's server.
const CPU: u32 = 1;

/// The harness's CPU, and the `affinity` case's server's.
const HARNESS_CPU: u32 = 0;

/// `SYS_THREAD_SET_AFFINITY`'s value clearing a hard affinity.
const AFFINITY_ANY: u32 = u32::MAX;

/// Yields the harness takes to reach its pinned CPU.
const MAX_YIELDS: u32 = 64;

/// Milliseconds the harness gives a started thread to park before it starts
/// the next.
const SETTLE_MS: u64 = 5;

/// 1 ms waits the harness gives a case's threads to finish, and each to exit;
/// applied through [`crate::scaled_polls`].
const DONE_POLLS: u32 = 4_000;
const EXIT_POLLS: u32 = 2_000;

/// The events a case orders, each an index of [`STAMPS`].
const SERVER_RECEIVED: usize = 0;
const CALLER_RETURNED: usize = 1;
const PEER_RAN: usize = 2;

/// The sequence counter, and the value it gave each event (0 before it).
static SEQUENCE: AtomicU32 = AtomicU32::new(0);
static STAMPS: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];

/// The CPU the stamping server received on.
static SERVER_CPU: AtomicU32 = AtomicU32::new(u32::MAX);

/// Syscall failures in the children.
static CHILD_ERRORS: AtomicU32 = AtomicU32::new(0);

/// What a child does.
#[derive(Clone, Copy)]
enum Role
{
    /// Receive on `ep`, stamp [`SERVER_RECEIVED`] and the CPU, reply.
    Server,
    /// Receive on `ep`, reply, then call `ep2`.
    ForwardingServer,
    /// Wait on `go` when it is set, call `ep`, stamp [`CALLER_RETURNED`].
    Caller,
    /// Notify `go`, yield, stamp [`PEER_RAN`].
    Peer,
}

/// A child's arguments, handed to its entry by address.
#[derive(Clone, Copy)]
struct ChildArgs
{
    role: Role,
    /// Its copy of the case's endpoint and second endpoint (0 when unused).
    ep: u64,
    ep2: u64,
    /// Its copy of `done`, and of `go` (0 when unused).
    done: u64,
    go: u64,
    /// The bit it posts on `done` when it finishes.
    bit: u64,
    /// Its slot: its stack and IPC page.
    slot: usize,
}

static CHILD_ARGS: spawn::ArgBlock<ChildArgs, 3> = spawn::ArgBlock::new(ChildArgs {
    role: Role::Peer,
    ep: 0,
    ep2: 0,
    done: 0,
    go: 0,
    bit: 0,
    slot: 0,
});

/// Stacks and IPC pages, one per child slot.
static mut STACKS: [ChildStack; 3] = [const { ChildStack::ZERO }; 3];
static mut IPC_PAGES: [crate::IpcPage; 3] = [const { crate::IpcPage::ZERO }; 3];

/// One thread of a case, in start order.
#[derive(Clone, Copy)]
struct Thread
{
    role: Role,
    level: u8,
    cpu: u32,
    /// Whether it waits on (a caller) or notifies (a peer) `go`.
    go: bool,
}

/// A case: its name, its threads, and the order it checks.
struct Case
{
    name: &'static str,
    threads: &'static [Thread],
    check: fn() -> TestResult,
}

/// A thread that does not use `go`.
const fn thread(role: Role, level: u8, cpu: u32) -> Thread
{
    Thread {
        role,
        level,
        cpu,
        go: false,
    }
}

/// A thread that waits on (a caller) or notifies (a peer) `go`.
const fn gated(role: Role, level: u8, cpu: u32) -> Thread
{
    Thread {
        role,
        level,
        cpu,
        go: true,
    }
}

const CASES: [Case; 4] = [
    Case {
        name: "direct",
        threads: &[
            thread(Role::Server, FAIR, CPU),
            gated(Role::Caller, FAIR, CPU),
            gated(Role::Peer, FAIR, CPU),
        ],
        check: check_direct,
    },
    Case {
        name: "front",
        threads: &[
            thread(Role::Server, FAIR, CPU),
            thread(Role::ForwardingServer, FAIR, CPU),
            thread(Role::Caller, FAIR, CPU),
        ],
        check: check_front,
    },
    Case {
        name: "rt",
        threads: &[
            thread(Role::Server, FAIR, CPU),
            gated(Role::Caller, RT, CPU),
            gated(Role::Peer, RT, CPU),
        ],
        check: check_rt,
    },
    Case {
        name: "affinity",
        threads: &[
            thread(Role::Server, FAIR, HARNESS_CPU),
            thread(Role::Caller, FAIR, CPU),
        ],
        check: check_affinity,
    },
];

/// `direct`: the passed server receives before the thread queued at the tail
/// runs again.
fn check_direct() -> TestResult
{
    before(
        SERVER_RECEIVED,
        PEER_RAN,
        "direct_switch_order: the passed server ran after a thread queued at the tail",
    )
}

/// `front`: the caller passed first returns before the server passed after it
/// receives.
fn check_front() -> TestResult
{
    before(
        CALLER_RETURNED,
        SERVER_RECEIVED,
        "direct_switch_order: a passed server ran ahead of an earlier pass",
    )
}

/// `rt`: the queued RT thread runs before the passed fair server receives.
fn check_rt() -> TestResult
{
    before(
        PEER_RAN,
        SERVER_RECEIVED,
        "direct_switch_order: a passed fair server ran ahead of a queued RT thread",
    )
}

/// `affinity`: the server receives on the CPU it is pinned to.
fn check_affinity() -> TestResult
{
    if SERVER_CPU.load(Ordering::Acquire) == HARNESS_CPU
    {
        Ok(())
    }
    else
    {
        Err("direct_switch_order: a server pinned elsewhere ran on its caller's CPU")
    }
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "direct_switch_order: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("ktest: direct_switch_order SKIP (needs 2 CPUs)");
        return Ok(());
    }
    if ctx.sched_control_cap == 0
    {
        crate::log("ktest: direct_switch_order SKIP (no SchedControl cap in initial cap set)");
        return Ok(());
    }
    let result = pin_self(ctx).and_then(|()| CASES.iter().try_for_each(|case| run_case(ctx, case)));
    let restored = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY);
    result?;
    restored.map_err(|_| "direct_switch_order: restore affinity failed")
}

/// The CPU this thread runs on.
#[expect(clippy::cast_possible_truncation, reason = "a CPU index fits u32")]
fn current_cpu() -> u32
{
    system_info(SystemInfoType::CurrentCpu as u64).map_or(u32::MAX, |cpu| cpu as u32)
}

/// Pin the harness to [`HARNESS_CPU`] and run there.
fn pin_self(ctx: &TestContext) -> TestResult
{
    thread_set_affinity(ctx.thread_cap, HARNESS_CPU)
        .map_err(|_| "direct_switch_order: pin failed")?;
    for _ in 0..MAX_YIELDS
    {
        if current_cpu() == HARNESS_CPU
        {
            return Ok(());
        }
        let _ = thread_yield();
    }
    if current_cpu() == HARNESS_CPU
    {
        Ok(())
    }
    else
    {
        Err("direct_switch_order: the harness never ran on its CPU")
    }
}

/// Whether event `first` was stamped, and before event `then`, which was
/// stamped too; `message` otherwise.
fn before(first: usize, then: usize, message: &'static str) -> TestResult
{
    let (first, then) = (stamp_of(first), stamp_of(then));
    if first == 0 || then == 0
    {
        return Err("direct_switch_order: an ordered event was not stamped");
    }
    if first < then { Ok(()) } else { Err(message) }
}

/// Run `case`: create its endpoints and notifications, start its threads,
/// wait for them, check its order and delete everything it made.
fn run_case(ctx: &TestContext, case: &Case) -> TestResult
{
    SEQUENCE.store(0, Ordering::Release);
    for stamp in &STAMPS
    {
        stamp.store(0, Ordering::Release);
    }
    SERVER_CPU.store(u32::MAX, Ordering::Release);
    CHILD_ERRORS.store(0, Ordering::Release);
    let mut caps = [0u64; 4];
    let mut children = [const { spawn::SpawnedChild::EMPTY }; 3];
    let result = make_caps(ctx, &mut caps).and_then(|()| {
        let [ep, ep2, done, go] = caps;
        start_and_wait(ctx, case, (ep, ep2, done, go), &mut children)
    });
    for child in &mut children
    {
        if child.th != 0
        {
            let _ = spawn::wait_until_exited(child.th, crate::scaled_polls(EXIT_POLLS));
        }
        let _ = child.delete_thread();
        let _ = child.delete_cspace();
    }
    for &cap in &caps
    {
        if cap != 0
        {
            let _ = cap_delete(cap);
        }
    }
    result?;
    if CHILD_ERRORS.load(Ordering::Acquire) != 0
    {
        crate::log_args(format_args!(
            "ktest: direct_switch_order case={}",
            case.name
        ));
        return Err("direct_switch_order: a child syscall failed");
    }
    (case.check)().inspect_err(|_| {
        crate::log_args(format_args!(
            "ktest: direct_switch_order case={} server={} caller={} peer={} server_cpu={}",
            case.name,
            stamp_of(SERVER_RECEIVED),
            stamp_of(CALLER_RETURNED),
            stamp_of(PEER_RAN),
            SERVER_CPU.load(Ordering::Acquire),
        ));
    })
}

/// Create a case's two endpoints and its `done` and `go` notifications into
/// `caps`, in that order; a cap not made stays 0.
fn make_caps(ctx: &TestContext, caps: &mut [u64; 4]) -> TestResult
{
    let [ep, ep2, done, go] = caps;
    *ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "direct_switch_order: cap_create_endpoint failed")?;
    *ep2 = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "direct_switch_order: cap_create_endpoint failed")?;
    *done = cap_create_notification(ctx.memory_base)
        .map_err(|_| "direct_switch_order: cap_create_notification failed")?;
    *go = cap_create_notification(ctx.memory_base)
        .map_err(|_| "direct_switch_order: cap_create_notification failed")?;
    Ok(())
}

/// Start `case`'s threads, the second server first, each given time to park,
/// and wait for every one's bit.
fn start_and_wait(
    ctx: &TestContext,
    case: &Case,
    caps: (u64, u64, u64, u64),
    children: &mut [spawn::SpawnedChild; 3],
) -> TestResult
{
    let (ep, ep2, done, go) = caps;
    let mut all = 0;
    for (slot, (spec, child)) in case.threads.iter().zip(children.iter_mut()).enumerate()
    {
        let bit = 1u64 << slot;
        all |= bit;
        // A forwarding server receives on the first endpoint and calls the
        // second, on which the case's plain server receives.
        let (own_ep, own_ep2) = match spec.role
        {
            Role::ForwardingServer => (ep, ep2),
            Role::Server if has_forwarder(case) => (ep2, 0),
            Role::Server | Role::Caller | Role::Peer => (ep, 0),
        };
        start_child(ctx, child, slot, *spec, (own_ep, own_ep2), (done, go), bit)?;
        let _ = thread_sleep(SETTLE_MS);
    }
    let mut seen = 0;
    for _ in 0..crate::scaled_polls(DONE_POLLS)
    {
        if seen & all == all
        {
            return Ok(());
        }
        seen |= notification_wait_timeout(done, 1).unwrap_or(0);
    }
    crate::log_args(format_args!(
        "ktest: direct_switch_order case={} done={seen:#x} of {all:#x}",
        case.name
    ));
    Err("direct_switch_order: a case's threads did not finish")
}

/// Whether `case` has a forwarding server.
fn has_forwarder(case: &Case) -> bool
{
    case.threads
        .iter()
        .any(|t| matches!(t.role, Role::ForwardingServer))
}

/// Spawn the child of `slot` as `spec` says, give it the endpoints of `eps`
/// it uses and `done` and `go` of `ntfs`, and start it pinned to its CPU.
fn start_child(
    ctx: &TestContext,
    child: &mut spawn::SpawnedChild,
    slot: usize,
    spec: Thread,
    eps: (u64, u64),
    ntfs: (u64, u64),
    bit: u64,
) -> TestResult
{
    *child = spawn::new_child_at(ctx, ctx.sched_control_cap, spec.level)
        .map_err(|_| "direct_switch_order: spawn child failed")?;
    let (ep, ep2) = eps;
    let (done, go) = ntfs;
    let ep_rights = match spec.role
    {
        Role::Server | Role::ForwardingServer => syscall_abi::RIGHTS_EP_RECEIVE,
        Role::Caller => syscall_abi::RIGHTS_EP_SEND,
        Role::Peer => 0,
    };
    let ep = if ep_rights == 0
    {
        0
    }
    else
    {
        cap_copy(ep, child.cs, ep_rights)
            .map_err(|_| "direct_switch_order: cap_copy endpoint failed")?
    };
    let ep2 = if ep2 == 0
    {
        0
    }
    else
    {
        cap_copy(ep2, child.cs, syscall_abi::RIGHTS_EP_SEND)
            .map_err(|_| "direct_switch_order: cap_copy endpoint failed")?
    };
    let done = cap_copy(done, child.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
        .map_err(|_| "direct_switch_order: cap_copy done failed")?;
    let go = if spec.go
    {
        cap_copy(
            go,
            child.cs,
            syscall_abi::RIGHTS_NTF_NOTIFY | syscall_abi::RIGHTS_NTF_WAIT,
        )
        .map_err(|_| "direct_switch_order: cap_copy go failed")?
    }
    else
    {
        0
    };
    let args = ChildArgs {
        role: spec.role,
        ep,
        ep2,
        done,
        go,
        bit,
        slot,
    };
    // SAFETY: entry `slot` is this child's alone, and it has not started.
    let arg = unsafe { CHILD_ARGS.publish(slot, args) };
    // SAFETY: `STACKS` is a static array of stacks, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(STACKS), slot) }?;
    // SAFETY: the stack is this test's own `STACKS` slot, on which no other
    // live thread runs (`ChildStack`'s rule): the previous case's child of the
    // slot has exited.
    unsafe { spawn::configure_and_start_pinned(child, child_entry, stack, arg, spec.cpu) }
        .map_err(|_| "direct_switch_order: start child failed")
}

/// Register IPC page `slot` as this thread's IPC buffer.
fn ipc_buffer(slot: usize) -> Option<*mut u64>
{
    let addr = crate::IpcPage::addr_at(core::ptr::addr_of_mut!(IPC_PAGES), slot).ok()?;
    // SAFETY: entry `slot` of `IPC_PAGES` is this child's own IPC page, used by
    // one thread at a time (`IpcPage`'s rule); no Rust object lives in it, and
    // the child reaches it only through the raw pointer returned.
    unsafe { syscall::ipc_buffer_set(addr) }.ok()?;
    Some(addr as *mut u64)
}

/// The sequence value `event` was stamped with (0 before it was).
fn stamp_of(event: usize) -> u32
{
    STAMPS.get(event).map_or(0, |s| s.load(Ordering::Acquire))
}

/// Stamp `event` with the next sequence value.
fn stamp(event: usize)
{
    let value = SEQUENCE.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
    if let Some(stamp) = STAMPS.get(event)
    {
        stamp.store(value, Ordering::Release);
    }
}

/// Count a child syscall failure.
fn fail()
{
    CHILD_ERRORS.fetch_add(1, Ordering::AcqRel);
}

/// Every child: run its role, post its bit and exit.
extern "C" fn child_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start_child` published for this child.
    let args: ChildArgs = unsafe { spawn::child_args(arg) };
    if run_role(&args).is_none()
    {
        fail();
    }
    let _ = notification_send(args.done, args.bit);
    thread_exit()
}

/// The work of `args.role`; `None` when a syscall failed.
fn run_role(args: &ChildArgs) -> Option<()>
{
    match args.role
    {
        Role::Server | Role::ForwardingServer =>
        {
            let buf = ipc_buffer(args.slot)?;
            receive(args.ep, buf)?;
            if matches!(args.role, Role::Server)
            {
                stamp(SERVER_RECEIVED);
                SERVER_CPU.store(current_cpu(), Ordering::Release);
            }
            reply(buf)?;
            if matches!(args.role, Role::ForwardingServer)
            {
                call(args.ep2, buf)?;
            }
            Some(())
        }
        Role::Caller =>
        {
            let buf = ipc_buffer(args.slot)?;
            if args.go != 0
            {
                notification_wait(args.go).ok()?;
            }
            call(args.ep, buf)?;
            stamp(CALLER_RETURNED);
            Some(())
        }
        Role::Peer =>
        {
            notification_send(args.go, 1).ok()?;
            thread_yield().ok()?;
            stamp(PEER_RAN);
            Some(())
        }
    }
}

// Each IPC operation has its own frame, so a role's frame holds one message
// at a time.

/// Receive one message on `ep` into `buf`, this thread's IPC buffer.
#[inline(never)]
fn receive(ep: u64, buf: *mut u64) -> Option<()>
{
    // SAFETY: buf is this thread's registered IPC buffer.
    unsafe { ipc::ipc_recv(ep, buf) }.ok().map(drop)
}

/// Reply with an empty message through `buf`, this thread's IPC buffer.
#[inline(never)]
fn reply(buf: *mut u64) -> Option<()>
{
    // SAFETY: buf is this thread's registered IPC buffer.
    unsafe { ipc::ipc_reply(&IpcMessage::new(0), buf) }.ok()
}

/// Call `ep` with an empty message through `buf`, this thread's IPC buffer.
#[inline(never)]
fn call(ep: u64, buf: *mut u64) -> Option<()>
{
    // SAFETY: buf is this thread's registered IPC buffer.
    unsafe { ipc::ipc_call(ep, &IpcMessage::new(1), buf) }
        .ok()
        .map(drop)
}
