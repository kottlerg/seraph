// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/numa_wake_placement.rs

//! Integration: a wake whose placement scan finds idle CPUs on more than one
//! NUMA node places its thread on one of its own node, the node of its
//! preferred CPU, for a fair thread and for an RT thread
//! (core/kernel/docs/scheduler.md § NUMA Awareness).
//!
//! ## The hazard
//!
//! A placement scan that breaks a tie on the load (or on the rank and the
//! load, for an RT thread) and on the busy SMT siblings by the first CPU read
//! sends a thread woken off a busy preferred CPU to the lowest-indexed idle
//! CPU, whatever its node. The pages the thread backed while it ran stay on
//! its old node, so every miss it takes there crosses the interconnect, while
//! an idle CPU of its own node was as good on every term the scan weighs.
//!
//! ## How this exercises it
//!
//! Needs 3 CPUs, of which some CPU shares its node with another (skips
//! otherwise). The node term is tested on a boot of more than one NUMA node,
//! the two-node ktest boot (`--cpus 4 --numa-nodes 2 --mem 1024`); on one
//! node, every CPU being of P's node, the case tests only that a wake off its
//! busy preferred CPU goes to an idle CPU. P is the last CPU that shares its
//! node and whose node does not hold the first other CPU, the one a node-blind
//! scan of idle CPUs picks; on a layout with no such CPU, the last CPU that
//! shares its node. The harness, at its RT level, pins itself to P. A worker
//! runs on P, clears its affinity, so that P is its preferred CPU, and parks
//! on a notification; the harness waits a further millisecond for the
//! worker's switch-out, sends the notification from P, where it runs on, and
//! then blocks for the worker's report. P runs the
//! harness, which the worker does not outrank, so the wake goes to an idle
//! CPU: every other CPU idles, ties on its load, its rank and its busy
//! siblings, and differs only by node. The worker records the CPU it woke on,
//! pins itself back to P, and parks again, for [`ROUNDS`] rounds. A first
//! worker runs at the default fair level, a second at [`RT_WORKER_PRIORITY`],
//! below the harness's level, when the `SchedControl` cap is present.
//!
//! ## Pass criterion
//!
//! For each worker, at least half the [`ROUNDS`] rounds wake on a CPU of P's
//! node other than P (a round whose send beat the park stays on P, and a CPU
//! of P's node that runs a thread at the wake sends the worker to another
//! node, as the rule requires). Without the node term every wake that leaves
//! P goes to the lowest-indexed idle CPU, which P's choice puts on another
//! node; on a layout where no P allows that, as on one node, the test cannot
//! tell the two rules apart, and says so in its log line, which names the
//! boot's node count (`nodes=1 ... discriminates=false`).

use core::sync::atomic::{AtomicU32, Ordering};

use syscall::{
    cap_copy, cap_create_notification, cap_delete, cpu_node, notification_send, notification_wait,
    notification_wait_timeout, system_info, thread_exit, thread_set_affinity, thread_yield,
};
use syscall_abi::SystemInfoType;

use crate::{ChildStack, TestContext, TestResult, spawn};

/// Wakes placed per worker, one per round.
const ROUNDS: u32 = 16;

/// The RT worker's level: an RT level below the harness's `INIT_PRIORITY`
/// (30), so that P, which runs the harness, is no CPU where it runs at once.
const RT_WORKER_PRIORITY: u8 = 24;

/// `SYS_THREAD_SET_AFFINITY`'s value clearing a hard affinity.
const AFFINITY_ANY: u32 = u32::MAX;

/// Yields the harness or the worker takes to reach its pinned CPU.
const MAX_YIELDS: u32 = 64;

/// 1 ms waits the harness gives the worker to park, and then to report a
/// round; applied through [`crate::scaled_polls`].
const PARK_POLLS: u32 = 2_000;
const REPORT_POLLS: u32 = 2_000;

/// The round the worker is about to park for (1-based; 0 before the first).
static PARKING: AtomicU32 = AtomicU32::new(0);

/// The CPU the worker woke on in each round.
static WOKE_ON: [AtomicU32; ROUNDS as usize] =
    [const { AtomicU32::new(u32::MAX) }; ROUNDS as usize];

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

/// The worker's stack, which each worker uses in turn.
static mut STACKS: [ChildStack; 1] = [const { ChildStack::ZERO }; 1];

/// Where the CPUs lie: P, the node of each CPU (of the first 64), the count of
/// CPUs read, and the boot's CPU and NUMA node counts.
struct Layout
{
    home: u32,
    nodes: [Option<u64>; 64],
    count: u32,
    total: u64,
    node_count: u64,
}

impl Layout
{
    /// The node of `cpu`: of the first 64 CPUs, as read into `nodes`; of a
    /// later CPU of the boot, read now; `None` past the boot's CPUs.
    fn node(&self, cpu: u32) -> Option<u64>
    {
        if cpu < self.count
        {
            usize::try_from(cpu)
                .ok()
                .and_then(|i| self.nodes.get(i).copied().flatten())
        }
        else if u64::from(cpu) < self.total
        {
            cpu_node(u64::from(cpu)).ok()
        }
        else
        {
            None
        }
    }

    /// Whether `cpu` is a CPU of P's node other than P.
    fn home_mate(&self, cpu: u32) -> bool
    {
        cpu != self.home
            && self
                .node(self.home)
                .is_some_and(|home| self.node(cpu) == Some(home))
    }

    /// Whether the lowest-indexed CPU other than P, a node-blind scan's pick
    /// among idle CPUs, lies on another node than P.
    fn discriminates(&self) -> bool
    {
        (0..self.count)
            .find(|&cpu| cpu != self.home)
            .is_some_and(|first| !self.home_mate(first))
    }
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "numa_wake_placement: system_info(CpuCount) failed")?;
    let node_count = system_info(SystemInfoType::NodeCount as u64)
        .map_err(|_| "numa_wake_placement: system_info(NodeCount) failed")?;
    if cpus < 3
    {
        crate::log("numa_wake_placement SKIP (needs 3 CPUs)");
        return Ok(());
    }
    let count = u32::try_from(cpus.min(64)).map_err(|_| "numa_wake_placement: CPU count")?;
    let mut layout = Layout {
        home: count.saturating_sub(1),
        nodes: [None; 64],
        count,
        total: cpus,
        node_count,
    };
    for (cpu, node) in (0..u64::from(count)).zip(layout.nodes.iter_mut())
    {
        *node = cpu_node(cpu).ok();
    }
    // P: the last CPU that shares its node and that a node-blind pick, the
    // first CPU read, would leave for another node; else the last CPU that
    // shares its node.
    let shares = |layout: &Layout| (0..count).any(|cpu| layout.home_mate(cpu));
    let mut fallback = None;
    let mut chosen = None;
    for home in (0..count).rev()
    {
        layout.home = home;
        if shares(&layout)
        {
            fallback = fallback.or(Some(home));
            if layout.discriminates()
            {
                chosen = Some(home);
                break;
            }
        }
    }
    let Some(home) = chosen.or(fallback)
    else
    {
        crate::log("numa_wake_placement SKIP (no CPU shares its node)");
        return Ok(());
    };
    layout.home = home;

    let go = cap_create_notification(ctx.memory_base)
        .map_err(|_| "numa_wake_placement: cap_create_notification go failed")?;
    let Ok(done) = cap_create_notification(ctx.memory_base)
    else
    {
        let _ = cap_delete(go);
        return Err("numa_wake_placement: cap_create_notification done failed");
    };
    let result = pin_self(ctx, layout.home).and_then(|()| {
        worker_rounds(ctx, &layout, go, done, None)?;
        if ctx.sched_control_cap == 0
        {
            crate::log("numa_wake_placement rt SKIP (no SchedControl cap in initial cap set)");
            return Ok(());
        }
        worker_rounds(ctx, &layout, go, done, Some(RT_WORKER_PRIORITY))
    });
    let restored = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY);
    let deleted_go = cap_delete(go);
    let deleted_done = cap_delete(done);
    result?;
    restored.map_err(|_| "numa_wake_placement: restore affinity failed")?;
    deleted_go.map_err(|_| "numa_wake_placement: cap_delete go failed")?;
    deleted_done.map_err(|_| "numa_wake_placement: cap_delete done failed")?;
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
    thread_set_affinity(ctx.thread_cap, cpu).map_err(|_| "numa_wake_placement: pin failed")?;
    if !reach(cpu)
    {
        return Err("numa_wake_placement: the harness never ran on its CPU");
    }
    Ok(())
}

/// Start a worker on P, at the default fair level or at `rt`, run its rounds,
/// delete it, and check where its wakes placed it.
fn worker_rounds(
    ctx: &TestContext,
    layout: &Layout,
    go: u64,
    done: u64,
    rt: Option<u8>,
) -> TestResult
{
    let mut worker = spawn::SpawnedChild::EMPTY;
    let result = start_and_wake(ctx, layout.home, go, done, rt, &mut worker);
    let _ = worker.delete_thread();
    let _ = worker.delete_cspace();
    result?;
    check(layout, if rt.is_some() { "rt" } else { "fair" })
}

/// Start the worker on `home` and run the rounds.
fn start_and_wake(
    ctx: &TestContext,
    home: u32,
    go: u64,
    done: u64,
    rt: Option<u8>,
    worker: &mut spawn::SpawnedChild,
) -> TestResult
{
    PARKING.store(0, Ordering::Release);
    WORKER_ERRORS.store(0, Ordering::Release);
    for woke_on in &WOKE_ON
    {
        woke_on.store(u32::MAX, Ordering::Release);
    }
    let _ = notification_wait_timeout(go, 1);
    let _ = notification_wait_timeout(done, 1);
    *worker = match rt
    {
        Some(level) => spawn::new_child_at(ctx, ctx.sched_control_cap, level, 0),
        None => spawn::new_child(ctx),
    }
    .map_err(|_| "numa_wake_placement: spawn worker failed")?;
    let me = cap_copy(worker.th, worker.cs, syscall_abi::RIGHTS_THREAD_CONTROL)
        .map_err(|_| "numa_wake_placement: cap_copy thread failed")?;
    let worker_go = cap_copy(go, worker.cs, syscall_abi::RIGHTS_NTF_WAIT)
        .map_err(|_| "numa_wake_placement: cap_copy go failed")?;
    let worker_done = cap_copy(done, worker.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
        .map_err(|_| "numa_wake_placement: cap_copy done failed")?;
    // SAFETY: slot 0 < 1; the worker has not started, and the entry's previous
    // worker, from the fair phase or an earlier run, has been deleted.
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
    // live thread runs (`ChildStack`'s rule): the previous worker was deleted.
    unsafe { spawn::configure_and_start_pinned(worker, worker_entry, stack, arg, home) }
        .map_err(|_| "numa_wake_placement: start worker failed")?;

    for round in 1..=ROUNDS
    {
        wake_round(round, go, done)?;
    }
    if WORKER_ERRORS.load(Ordering::Acquire) != 0
    {
        return Err("numa_wake_placement: a worker syscall failed");
    }
    Ok(())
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
        return Err("numa_wake_placement: the worker never reached its park");
    }
    let _ = notification_wait_timeout(done, 1);
    notification_send(go, 1).map_err(|_| "numa_wake_placement: send go failed")?;
    for _ in 0..crate::scaled_polls(REPORT_POLLS)
    {
        if notification_wait_timeout(done, 1).is_ok_and(|bits| bits != 0)
        {
            return Ok(());
        }
    }
    Err("numa_wake_placement: the worker never reported its wake")
}

/// Fail a worker of which fewer than half the [`ROUNDS`] rounds woke on a CPU
/// of P's node other than P.
fn check(layout: &Layout, class: &str) -> TestResult
{
    let mut home_node = 0u32;
    let mut other_node = 0u32;
    for woke_on in &WOKE_ON
    {
        let cpu = woke_on.load(Ordering::Acquire);
        if layout.home_mate(cpu)
        {
            home_node = home_node.saturating_add(1);
        }
        else if cpu != layout.home
        {
            other_node = other_node.saturating_add(1);
        }
    }
    crate::log_args(format_args!(
        "numa_wake_placement {class} nodes={} home_node={home_node} other_node={other_node} discriminates={}",
        layout.node_count,
        layout.discriminates()
    ));
    if home_node < ROUNDS / 2
    {
        return Err(
            "numa_wake_placement: fewer than half the wakes went to an idle CPU of the thread's node",
        );
    }
    Ok(())
}

/// Each round: clear this thread's affinity (it stays on `home` until it
/// parks), publish the round, park on `go`, record the CPU the wake placed it
/// on, pin back to `home`, return there, and report on `done`.
extern "C" fn worker_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `start_and_wake` published for this worker.
    let WorkerArgs { me, go, done, home } = unsafe { spawn::child_args(arg) };
    let fail = || {
        WORKER_ERRORS.fetch_add(1, Ordering::AcqRel);
    };
    for (round, woke_on) in (1..=ROUNDS).zip(&WOKE_ON)
    {
        if thread_set_affinity(me, AFFINITY_ANY).is_err()
        {
            fail();
        }
        PARKING.store(round, Ordering::Release);
        if notification_wait(go).is_err()
        {
            fail();
        }
        woke_on.store(current_cpu(), Ordering::Release);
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
