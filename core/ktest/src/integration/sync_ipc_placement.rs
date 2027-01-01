// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/sync_ipc_placement.rs

//! Integration: a call runs its receiver on the caller's CPU when the receiver
//! is a fair thread that does not outrank the caller, whatever that CPU
//! queues (the pass); when it is an RT thread, the CPU queues no other thread
//! and it does not outrank the caller, or outranks it but last received
//! through `SYS_IPC_REPLY_RECV` and the caller has no hard affinity; and
//! leaves it to the other placement rules otherwise. So it does for a receiver
//! parked in its receive and for one parked at a wait set that holds the
//! endpoint (core/kernel/docs/scheduling-internals.md § Wake Protocol
//! Invariants, "Target CPU selection").
//!
//! ## The hazard
//!
//! Without the synchronous wake rule, a server parked on one CPU is woken on
//! that CPU by every call from another, so a pair that starts apart stays
//! apart and each round trip pays a wake IPI to a halted CPU. When the rule
//! reaches only a server parked in its receive, a pair whose server waits at a
//! wait set stays apart in the same way. Without the pass, a fair server woken
//! on a CPU that queues fair threads waits a slice of each before it serves the
//! call. With the rule too wide, an RT server
//! runs ahead of a thread queued on the caller's CPU while its own CPU idles;
//! joins an RT caller it outranks and answers with a plain reply only to
//! split from it at each reply, whose wake leaves the server's CPU, so each
//! round trip still wakes another CPU; or runs ahead of a caller that calls it
//! from a CPU it is pinned to, whose reply wake then waits behind it. With the
//! rule too narrow, an RT server that answers its
//! unpinned fair callers with `SYS_IPC_REPLY_RECV` (which wakes such a caller
//! onto the server's CPU with the server gone when its receive parks) stays
//! apart from them.
//!
//! ## How this exercises it
//!
//! Needs 3 CPUs and the `SchedControl` cap (skips otherwise). The harness
//! pins itself to CPU 0. For each [`Case`], a caller is pinned to K (CPU 2),
//! with a fair spinner pinned beside it when the case asks, and an unpinned
//! server runs on its home CPU, P (CPU 1) or, in one case, K, clears its
//! affinity there, and parks in its receive, or at a wait set that holds the
//! endpoint. The caller waits for the park, lets the server's switch-out
//! finish, and calls; in a case whose caller is unpinned, it clears its
//! affinity on K right before the call and pins itself to K again before the
//! next round's wait. Around each receive the server reads its own placement
//! counts (`CAP_INFO_THREAD_PLACEMENT`): the wakes that reached the rule, those
//! the rule placed on the waker's CPU, and the load balancer's pulls. It
//! records them with the CPU the receive returned on. [`ROUNDS`] rounds per
//! case. A server that replies with `SYS_IPC_REPLY_RECV` takes its first call
//! with a plain receive (no reply is owed yet), and holds each later reply
//! while it returns to its home CPU, then replies and parks in one
//! `SYS_IPC_REPLY_RECV`; its first round is judged as a plain receive's. When it
//! parks at a wait set, that `SYS_IPC_REPLY_RECV` tries once, and a plain
//! receive takes the call once the set's wait ends.
//!
//! ## Pass criterion
//!
//! The rule's own counts say which rounds it decided, so every such round is
//! judged. A round whose wake did not reach the rule is excluded, and the log
//! gives the count of those rounds. Such a round is one whose call found the
//! server not yet parked, or its context save on P still in flight.
//!
//! - In a case that allows the rule, every counted round is placed on K and
//!   runs there, unless a pull moved the server off K's queue first.
//! - In a case that does not, no counted round is placed on K.
//! - No round of a case that does not allow the rule runs on K, unless a pull
//!   moved the server there: an idle K may pull it off P's queue.
//! - A case that allows the rule fails when no round is counted.
//! - A round whose counts moved by more than its one wake fails.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use ipc::IpcMessage;
use syscall::{
    cap_copy, cap_create_endpoint, cap_create_notification, cap_delete, notification_send,
    notification_wait_timeout, system_info, thread_exit, thread_set_affinity, thread_sleep,
    thread_yield, wait_set_add, wait_set_create, wait_set_wait,
};
use syscall_abi::SystemInfoType;

use crate::{ChildStack, TestContext, TestResult, spawn};

/// Calls per case.
const ROUNDS: u32 = 8;

/// The caller's CPU.
const K: u32 = 2;

/// The CPU the server parks on.
const P: u32 = 1;

/// The harness's CPU, away from K and P.
const HARNESS_CPU: u32 = 0;

/// A fair level and an RT level for the threads of a case.
const FAIR: u8 = 10;
const RT: u8 = 24;

/// `SYS_THREAD_SET_AFFINITY`'s value clearing a hard affinity.
const AFFINITY_ANY: u32 = u32::MAX;

/// Yields a thread takes to reach its pinned CPU.
const MAX_YIELDS: u32 = 64;

/// 1 ms waits the caller gives the server to reach its park, and the harness
/// gives the caller to finish; applied through [`crate::scaled_polls`].
const PARK_POLLS: u32 = 2_000;
const DONE_POLLS: u32 = 4_000;

/// Milliseconds the caller waits after the server announced its park, for the
/// server's switch-out on P to complete before the call.
const SETTLE_MS: u64 = 2;

/// One case: the levels of the server and the caller, whether a fair spinner
/// is queued on K, whether the server replies with `SYS_IPC_REPLY_RECV`,
/// whether it parks at a wait set that holds the endpoint, whether the caller
/// stays pinned to K for its call (or clears its affinity once on K), the CPU
/// the server parks on each round (P, or K, where a server that served an
/// unpinned caller last ran), and whether the rule runs the server on K (in a
/// `SYS_IPC_REPLY_RECV` case, from its second round, the first receive being
/// a plain one).
#[derive(Clone, Copy)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "a row of the case table: each flag is one independent condition of the case"
)]
struct Case
{
    name: &'static str,
    server: u8,
    caller: u8,
    spinner: bool,
    reply_recv: bool,
    at_set: bool,
    caller_pinned: bool,
    server_home: u32,
    on_k: bool,
}

const CASES: [Case; 11] = [
    Case {
        name: "fair",
        server: FAIR,
        caller: FAIR,
        spinner: false,
        reply_recv: false,
        at_set: false,
        caller_pinned: true,
        server_home: P,
        on_k: true,
    },
    Case {
        name: "fair, thread queued on K",
        server: FAIR,
        caller: FAIR,
        spinner: true,
        reply_recv: false,
        at_set: false,
        caller_pinned: true,
        server_home: P,
        on_k: true,
    },
    Case {
        name: "RT",
        server: RT,
        caller: RT,
        spinner: false,
        reply_recv: false,
        at_set: false,
        caller_pinned: true,
        server_home: P,
        on_k: true,
    },
    Case {
        name: "RT, fair thread queued on K",
        server: RT,
        caller: RT,
        spinner: true,
        reply_recv: false,
        at_set: false,
        caller_pinned: true,
        server_home: P,
        on_k: false,
    },
    Case {
        name: "RT server, fair caller",
        server: RT,
        caller: FAIR,
        spinner: false,
        reply_recv: false,
        at_set: false,
        caller_pinned: true,
        server_home: P,
        on_k: false,
    },
    Case {
        name: "RT server replying with reply_recv, unpinned fair caller",
        server: RT,
        caller: FAIR,
        spinner: false,
        reply_recv: true,
        at_set: false,
        caller_pinned: false,
        server_home: P,
        on_k: true,
    },
    Case {
        name: "RT server replying with reply_recv, pinned fair caller",
        server: RT,
        caller: FAIR,
        spinner: false,
        reply_recv: true,
        at_set: false,
        caller_pinned: true,
        server_home: P,
        on_k: false,
    },
    Case {
        name: "RT server last run on K replying with reply_recv, pinned fair caller",
        server: RT,
        caller: FAIR,
        spinner: false,
        reply_recv: true,
        at_set: false,
        caller_pinned: true,
        server_home: K,
        on_k: false,
    },
    Case {
        name: "fair server at a wait set",
        server: FAIR,
        caller: FAIR,
        spinner: false,
        reply_recv: false,
        at_set: true,
        caller_pinned: true,
        server_home: P,
        on_k: true,
    },
    Case {
        name: "RT server at a wait set, fair caller",
        server: RT,
        caller: FAIR,
        spinner: false,
        reply_recv: false,
        at_set: true,
        caller_pinned: true,
        server_home: P,
        on_k: false,
    },
    Case {
        name: "RT server at a wait set replying with reply_recv, unpinned fair caller",
        server: RT,
        caller: FAIR,
        spinner: false,
        reply_recv: true,
        at_set: true,
        caller_pinned: false,
        server_home: P,
        on_k: true,
    },
];

/// Whether the current case's server replies with `SYS_IPC_REPLY_RECV`.
static REPLY_RECV: AtomicBool = AtomicBool::new(false);

/// The CPU the current case's server returns to before each receive.
static SERVER_HOME: AtomicU32 = AtomicU32::new(P);

/// The round the server is about to park for (1-based; 0 before the first).
static PARKING: AtomicU32 = AtomicU32::new(0);

/// The CPU the server ran each round on, as its receive returned there.
static RAN_ON: [AtomicU32; ROUNDS as usize] = [const { AtomicU32::new(u32::MAX) }; ROUNDS as usize];

/// The server's placement counts across each round's receive, as differences:
/// the wakes that reached the synchronous wake rule, those it placed on the
/// waker's CPU, and the load balancer's pulls.
static REACHED: [AtomicU32; ROUNDS as usize] = [const { AtomicU32::new(0) }; ROUNDS as usize];
static LOCAL: [AtomicU32; ROUNDS as usize] = [const { AtomicU32::new(0) }; ROUNDS as usize];
static PULLED: [AtomicU32; ROUNDS as usize] = [const { AtomicU32::new(0) }; ROUNDS as usize];

/// The `CAP_INFO_THREAD_PLACEMENT` views the server reads around a receive,
/// in the order of [`REACHED`], [`LOCAL`] and [`PULLED`].
const COUNTED_VIEWS: [u64; 3] = [
    syscall_abi::THREAD_PLACEMENT_SYNC_WAKES,
    syscall_abi::THREAD_PLACEMENT_SYNC_LOCAL,
    syscall_abi::THREAD_PLACEMENT_PULLS,
];

/// Syscall failures in the children.
static CHILD_ERRORS: AtomicU32 = AtomicU32::new(0);

/// A child's arguments, handed to its entry by address.
#[derive(Clone, Copy)]
struct ChildArgs
{
    /// The child's copy of its own Thread cap (the server's), or of `done`
    /// (the caller's, notify).
    cap: u64,
    /// Its copy of the endpoint.
    ep: u64,
    /// Its slot: its IPC page.
    slot: usize,
    /// The caller's copy of its own Thread cap when it clears its affinity
    /// for each call, 0 otherwise (and for the server).
    own: u64,
    /// The server's copy of the wait set it parks at, 0 when it parks in its
    /// receive (and for the caller).
    set: u64,
}

static CHILD_ARGS: spawn::ArgBlock<ChildArgs, 2> = spawn::ArgBlock::new(ChildArgs {
    cap: 0,
    ep: 0,
    slot: 0,
    own: 0,
    set: 0,
});

/// Stacks: the server on 0, the caller on 1, the spinner on 2.
static mut STACKS: [ChildStack; 3] = [const { ChildStack::ZERO }; 3];

/// IPC pages of the server (0) and the caller (1).
static mut IPC_PAGES: [crate::IpcPage; 2] = [const { crate::IpcPage::ZERO }; 2];

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "sync_ipc_placement: system_info(CpuCount) failed")?;
    if cpus < 3
    {
        crate::log("sync_ipc_placement SKIP (needs 3 CPUs)");
        return Ok(());
    }
    if ctx.sched_control_cap == 0
    {
        crate::log("sync_ipc_placement SKIP (no SchedControl cap in initial cap set)");
        return Ok(());
    }
    let result =
        pin_self(ctx).and_then(|()| CASES.iter().try_for_each(|&case| run_case(ctx, case)));
    let restored = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY);
    result?;
    restored.map_err(|_| "sync_ipc_placement: restore affinity failed")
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

/// Pin the harness to [`HARNESS_CPU`] and run there.
fn pin_self(ctx: &TestContext) -> TestResult
{
    thread_set_affinity(ctx.thread_cap, HARNESS_CPU)
        .map_err(|_| "sync_ipc_placement: pin failed")?;
    if !reach(HARNESS_CPU)
    {
        return Err("sync_ipc_placement: the harness never ran on its CPU");
    }
    Ok(())
}

/// Start `child` on stack `slot`, pinned to `cpu`.
fn start(
    child: &spawn::SpawnedChild,
    entry: extern "C" fn(u64) -> !,
    slot: usize,
    arg: u64,
    cpu: u32,
) -> TestResult
{
    // SAFETY: `STACKS` is a static array of stacks, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(STACKS), slot) }?;
    // SAFETY: the stack is this test's own `STACKS` slot, on which no other
    // live thread runs (`ChildStack`'s rule).
    unsafe { spawn::configure_and_start_pinned(child, entry, stack, arg, cpu) }
        .map_err(|_| "sync_ipc_placement: start child failed")
}

/// Run one case with its own endpoint, wait set, children and `done`
/// notification.
fn run_case(ctx: &TestContext, case: Case) -> TestResult
{
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "sync_ipc_placement: cap_create_endpoint failed")?;
    let Ok(done) = cap_create_notification(ctx.memory_base)
    else
    {
        let _ = cap_delete(ep);
        return Err("sync_ipc_placement: cap_create_notification failed");
    };
    let Ok(set) = wait_set_create(ctx.memory_base, 1)
    else
    {
        let _ = cap_delete(done);
        let _ = cap_delete(ep);
        return Err("sync_ipc_placement: wait_set_create failed");
    };
    let mut children = [const { spawn::SpawnedChild::EMPTY }; 3];
    let result = rounds(ctx, case, [ep, set, done], &mut children);
    for child in &mut children
    {
        let _ = child.delete_thread();
        let _ = child.delete_cspace();
    }
    let deleted_set = cap_delete(set);
    let deleted_done = cap_delete(done);
    let deleted_ep = cap_delete(ep);
    result?;
    deleted_set.map_err(|_| "sync_ipc_placement: cap_delete wait set failed")?;
    deleted_done.map_err(|_| "sync_ipc_placement: cap_delete done failed")?;
    deleted_ep.map_err(|_| "sync_ipc_placement: cap_delete endpoint failed")
}

/// Start the case's threads, wait for the caller's rounds, and check where
/// the server ran. The objects are the case's endpoint, wait set and `done`
/// notification.
fn rounds(
    ctx: &TestContext,
    case: Case,
    [ep, set, done]: [u64; 3],
    children: &mut [spawn::SpawnedChild; 3],
) -> TestResult
{
    PARKING.store(0, Ordering::Release);
    REPLY_RECV.store(case.reply_recv, Ordering::Release);
    SERVER_HOME.store(case.server_home, Ordering::Release);
    CHILD_ERRORS.store(0, Ordering::Release);
    for ran_on in &RAN_ON
    {
        ran_on.store(u32::MAX, Ordering::Release);
    }
    for count in REACHED.iter().chain(&LOCAL).chain(&PULLED)
    {
        count.store(0, Ordering::Release);
    }
    let [server, caller, spinner] = children;

    let server_page = crate::IpcPage::addr_at(core::ptr::addr_of_mut!(IPC_PAGES), 0)?;
    *server = spawn::new_child_at(ctx, ctx.sched_control_cap, case.server, server_page)
        .map_err(|_| "sync_ipc_placement: spawn server failed")?;
    let me = cap_copy(server.th, server.cs, syscall_abi::RIGHTS_THREAD_CONTROL)
        .map_err(|_| "sync_ipc_placement: cap_copy thread failed")?;
    let server_ep = cap_copy(ep, server.cs, syscall_abi::RIGHTS_EP_RECEIVE)
        .map_err(|_| "sync_ipc_placement: cap_copy endpoint failed")?;
    let server_set = if case.at_set
    {
        wait_set_add(set, ep, 0).map_err(|_| "sync_ipc_placement: wait_set_add failed")?;
        cap_copy(set, server.cs, syscall_abi::RIGHTS_WS_WAIT)
            .map_err(|_| "sync_ipc_placement: cap_copy wait set failed")?
    }
    else
    {
        0
    };
    // SAFETY: entry 0 is the server's alone; it has not started, and the
    // previous case's server has been deleted.
    let arg = unsafe {
        CHILD_ARGS.publish(
            0,
            ChildArgs {
                cap: me,
                ep: server_ep,
                slot: 0,
                own: 0,
                set: server_set,
            },
        )
    };
    start(server, server_entry, 0, arg, P)?;

    if case.spinner
    {
        *spinner = spawn::new_child_at(ctx, ctx.sched_control_cap, FAIR, 0)
            .map_err(|_| "sync_ipc_placement: spawn spinner failed")?;
        start(spinner, spinner_entry, 2, 0, K)?;
    }

    let caller_page = crate::IpcPage::addr_at(core::ptr::addr_of_mut!(IPC_PAGES), 1)?;
    *caller = spawn::new_child_at(ctx, ctx.sched_control_cap, case.caller, caller_page)
        .map_err(|_| "sync_ipc_placement: spawn caller failed")?;
    let caller_done = cap_copy(done, caller.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
        .map_err(|_| "sync_ipc_placement: cap_copy done failed")?;
    let caller_ep = cap_copy(ep, caller.cs, syscall_abi::RIGHTS_EP_SEND)
        .map_err(|_| "sync_ipc_placement: cap_copy endpoint failed")?;
    let own = if case.caller_pinned
    {
        0
    }
    else
    {
        cap_copy(caller.th, caller.cs, syscall_abi::RIGHTS_THREAD_CONTROL)
            .map_err(|_| "sync_ipc_placement: cap_copy thread failed")?
    };
    // SAFETY: entry 1 is the caller's alone; it has not started, and the
    // previous case's caller has been deleted.
    let arg = unsafe {
        CHILD_ARGS.publish(
            1,
            ChildArgs {
                cap: caller_done,
                ep: caller_ep,
                slot: 1,
                own,
                set: 0,
            },
        )
    };
    start(caller, caller_entry, 1, arg, K)?;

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
        return Err("sync_ipc_placement: the caller never finished its rounds");
    }
    if CHILD_ERRORS.load(Ordering::Acquire) != 0
    {
        return Err("sync_ipc_placement: a child syscall failed");
    }
    check(case)
}

/// Check each round of `case` against the counts its server recorded.
fn check(case: Case) -> TestResult
{
    let mut on_k = 0u32;
    let mut counted = 0u32;
    for (index, (((ran_on, reached), local), pulled)) in RAN_ON
        .iter()
        .zip(&REACHED)
        .zip(&LOCAL)
        .zip(&PULLED)
        .enumerate()
    {
        // A reply_recv server's first receive is a plain one.
        let allowed = case.on_k && !(case.reply_recv && index == 0);
        let cpu = ran_on.load(Ordering::Acquire);
        let reached = reached.load(Ordering::Acquire);
        let local = local.load(Ordering::Acquire);
        let pulled = pulled.load(Ordering::Acquire);
        if cpu == K
        {
            on_k = on_k.saturating_add(1);
        }
        if reached > 1 || local > reached
        {
            return Err(
                "sync_ipc_placement: the rule's counts moved by more than a round's one wake",
            );
        }
        if !allowed && cpu == K && pulled == 0
        {
            return Err(
                "sync_ipc_placement: a call ran its server on the caller's CPU past the guard",
            );
        }
        if reached == 0
        {
            continue;
        }
        counted = counted.saturating_add(1);
        if allowed && local == 0
        {
            return Err(
                "sync_ipc_placement: a call the rule allows was not placed on the caller's CPU",
            );
        }
        if !allowed && local != 0
        {
            return Err("sync_ipc_placement: the rule placed a guarded call on the caller's CPU");
        }
        if allowed && cpu != K && pulled == 0
        {
            crate::log_args(format_args!(
                "sync_ipc_placement {}: a server placed on the caller's CPU ran on CPU {cpu}",
                case.name
            ));
            return Err(
                "sync_ipc_placement: a wake placed on the caller's CPU ran elsewhere unpulled",
            );
        }
    }
    crate::log_args(format_args!(
        "sync_ipc_placement {}: rounds counted={counted} excluded={} on_caller_cpu={on_k}",
        case.name,
        ROUNDS.saturating_sub(counted)
    ));
    if case.on_k && counted == 0
    {
        return Err("sync_ipc_placement: no round of a case the rule allows reached the rule");
    }
    Ok(())
}

/// The server's [`COUNTED_VIEWS`] of its own placement, `None` when a read
/// fails.
#[expect(
    clippy::cast_possible_truncation,
    reason = "each count is a 32-bit counter"
)]
fn counts(me: u64) -> Option<[u32; 3]>
{
    let mut out = [0u32; 3];
    for (slot, &view) in out.iter_mut().zip(&COUNTED_VIEWS)
    {
        *slot = syscall::cap_info_thread_placement(me, view).ok()? as u32;
    }
    Some(out)
}

/// IPC page `slot`, the IPC buffer this thread was created with.
fn ipc_buffer(slot: usize) -> Option<*mut u64>
{
    let addr = crate::IpcPage::addr_at(core::ptr::addr_of_mut!(IPC_PAGES), slot).ok()?;
    Some(addr as *mut u64)
}

/// Each round: pin to its home CPU ([`SERVER_HOME`]) and run there, clear the
/// affinity (the server stays there until it parks), read its placement
/// counts, publish the round, receive, record the counts' differences across
/// the receive, and reply with the CPU the receive returned on: at once with
/// `SYS_IPC_REPLY`, or, in a `SYS_IPC_REPLY_RECV` case, in the next round's
/// receive. Runs until a receive fails; its case deletes it, parked.
extern "C" fn server_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `rounds` published for the server.
    let ChildArgs {
        cap: me,
        ep,
        slot,
        set,
        ..
    } = unsafe { spawn::child_args(arg) };
    let fail = || {
        CHILD_ERRORS.fetch_add(1, Ordering::AcqRel);
    };
    let Some(buf) = ipc_buffer(slot)
    else
    {
        fail();
        thread_exit()
    };
    let reply_recv = REPLY_RECV.load(Ordering::Acquire);
    let home = SERVER_HOME.load(Ordering::Acquire);
    // The label of the reply the next receive owes, in a SYS_IPC_REPLY_RECV case.
    let mut owed: Option<u64> = None;
    let mut round = 0u32;
    loop
    {
        round = round.saturating_add(1);
        if thread_set_affinity(me, home).is_err() || !reach(home)
        {
            fail();
        }
        if thread_set_affinity(me, AFFINITY_ANY).is_err()
        {
            fail();
        }
        let before = counts(me);
        PARKING.store(round, Ordering::Release);
        if !next_call(ep, set, owed.take(), buf)
        {
            break;
        }
        let cpu = current_cpu();
        match (before, counts(me))
        {
            (Some(before), Some(after)) =>
            {
                record(round, before, after);
            }
            _ => fail(),
        }
        if reply_recv
        {
            owed = Some(u64::from(cpu));
            continue;
        }
        let reply = IpcMessage::new(u64::from(cpu));
        // SAFETY: as for the receive.
        if unsafe { ipc::ipc_reply(&reply, buf) }.is_err()
        {
            fail();
        }
    }
    thread_exit()
}

/// Receive the next call on `ep` through the IPC buffer `buf`, after the reply
/// `owed` to the pending caller, if any; whether it succeeded. With a wait set
/// `set` (not 0) that holds `ep`, the server parks there instead of in the
/// receive: the receive of its reply tries once.
fn next_call(ep: u64, set: u64, owed: Option<u64>, buf: *mut u64) -> bool
{
    let timeout_ms = if set == 0 { 0 } else { syscall::WAIT_TRY_ONCE };
    if let Some(label) = owed
    {
        let received = reply_and_receive(ep, label, buf, timeout_ms);
        if received || set == 0
        {
            return received;
        }
    }
    if set != 0 && wait_set_wait(set).is_err()
    {
        return false;
    }
    // SAFETY: buf is the calling thread's IPC buffer (the server's `ipc_buffer`).
    unsafe { ipc::ipc_recv(ep, buf) }.is_ok()
}

/// Reply `label` to the pending caller and receive the next call on `ep` in
/// one `SYS_IPC_REPLY_RECV` with `timeout_ms`, through the IPC buffer `buf`;
/// whether it received one. Out of line, so the server's frame holds neither
/// message.
#[inline(never)]
fn reply_and_receive(ep: u64, label: u64, buf: *mut u64, timeout_ms: u64) -> bool
{
    let reply = IpcMessage::new(label);
    // SAFETY: buf is the calling thread's IPC buffer (the server's
    // `ipc_buffer`).
    unsafe { ipc::ipc_reply_recv(ep, &reply, buf, timeout_ms) }.is_ok()
}

/// Record round `round`'s count differences, `before` and `after` its
/// receive, in [`REACHED`], [`LOCAL`] and [`PULLED`]; a round past
/// [`ROUNDS`] records nothing.
fn record(round: u32, before: [u32; 3], after: [u32; 3])
{
    let Some(index) = round.checked_sub(1).and_then(|i| usize::try_from(i).ok())
    else
    {
        return;
    };
    for (counts, (b, a)) in [&REACHED, &LOCAL, &PULLED]
        .into_iter()
        .zip(before.into_iter().zip(after))
    {
        if let Some(count) = counts.get(index)
        {
            count.store(a.wrapping_sub(b), Ordering::Release);
        }
    }
}

/// Each round: wait for the server to announce its park, give its switch-out
/// [`SETTLE_MS`], call, and record the CPU the reply names; then report on
/// `done`. A caller handed its own Thread cap re-pins itself to K before
/// the wait and clears its affinity right before the call.
extern "C" fn caller_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `rounds` published for the caller.
    let ChildArgs {
        cap: done,
        ep,
        slot,
        own,
        ..
    } = unsafe { spawn::child_args(arg) };
    let fail = || {
        CHILD_ERRORS.fetch_add(1, Ordering::AcqRel);
    };
    let Some(buf) = ipc_buffer(slot)
    else
    {
        fail();
        let _ = notification_send(done, 1);
        thread_exit()
    };
    let request = IpcMessage::new(0);
    for (round, ran_on) in (1..=ROUNDS).zip(&RAN_ON)
    {
        let mut parking = false;
        for _ in 0..crate::scaled_polls(PARK_POLLS)
        {
            if PARKING.load(Ordering::Acquire) == round
            {
                parking = true;
                break;
            }
            let _ = thread_sleep(1);
        }
        if !parking
        {
            fail();
            break;
        }
        // An unpinned caller returns to K, waits there pinned, and clears
        // its affinity right before the call.
        if own != 0 && (thread_set_affinity(own, K).is_err() || !reach(K))
        {
            fail();
            break;
        }
        let _ = thread_sleep(SETTLE_MS);
        if own != 0 && thread_set_affinity(own, AFFINITY_ANY).is_err()
        {
            fail();
            break;
        }
        // SAFETY: buf is this thread's IPC buffer.
        let Ok(reply) = (unsafe { ipc::ipc_call(ep, &request, buf) })
        else
        {
            fail();
            break;
        };
        ran_on.store(
            u32::try_from(reply.label).unwrap_or(u32::MAX),
            Ordering::Release,
        );
    }
    let _ = notification_send(done, 1);
    thread_exit()
}

/// Yield in a loop on the pinned CPU, so a thread is queued there whenever
/// another runs.
extern "C" fn spinner_entry(_arg: u64) -> !
{
    loop
    {
        let _ = thread_yield();
    }
}
