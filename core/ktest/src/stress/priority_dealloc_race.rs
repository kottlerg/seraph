// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/priority_dealloc_race.rs

//! Stress: race `sys_thread_set_priority` against `cap_delete(Thread)` and
//! the load balancer.
//!
//! Reproduces issue #122 / #207 family hazards by writing the same
//! scheduler-owned TCB fields (`priority`, `state`, `run_queue_next`) from
//! cross-CPU syscalls under contention, and by freeing a TCB while it is
//! `current` on another CPU:
//!
//!   * **Phase 1** churns priority on every worker each cycle and, once
//!     per 4-cycle window, also flips affinity — the load balancer /
//!     active migration races the priority-change's locate-and-relocate
//!     and exercises the cross-CPU outgoing re-enqueue branch under heavy
//!     contention.
//!   * **Phase 2** raises each worker to the cell's top level, pins it to a
//!     remote CPU and waits until the worker reports running there, then
//!     does two rapid priority writes followed by
//!     `cap_delete(Thread)` — the dealloc commit + drain protocol
//!     race the priority-change in flight *and* a target that is `current`
//!     on another CPU (the #207 free-vs-`current`-read window).
//!
//! Pass criterion: harness boots clean to `[ktest] ALL TESTS PASSED`. Any
//! double-link, stale-link UAF, or magic-cookie corruption surfaces as a
//! kernel debug-assert / panic that the harness reports as FAIL.

use core::sync::atomic::{AtomicU32, Ordering};

use syscall::{
    cap_copy, cap_create_notification, cap_delete, notification_send, notification_wait_timeout,
    system_info, thread_set_affinity, thread_set_priority, thread_sleep,
};
use syscall_abi::SystemInfoType;

use crate::{ChildStack, TestContext, TestResult, spawn};

const NUM_WORKERS: usize = 16;
const CYCLES: usize = 200;

/// Spins between a worker's reads of its own CPU: rare enough that the
/// worker stays in userspace almost all the time, as a running target.
const CPU_CHECK_SPINS: u32 = 4096;

/// Bound on the controller's wait for a pinned worker to report its CPU, in
/// slices of [`CPU_WAIT_SLICE_MS`]; applied through [`crate::scaled_bound`].
const CPU_WAIT_SLICES: u64 = 1000;
const CPU_WAIT_SLICE_MS: u64 = 5;

/// The CPU each worker last saw itself on (`u32::MAX` before it first
/// runs); a worker sends its bit on its `moved` notification each time this
/// changes.
static WORKER_CPU: [AtomicU32; NUM_WORKERS] = [const { AtomicU32::new(u32::MAX) }; NUM_WORKERS];

/// Per-worker arguments, handed to `spinner_entry` by address.
#[derive(Clone, Copy)]
struct SpinnerArgs
{
    /// The worker's notify copy of the controller's `moved` notification.
    moved: u64,
    /// Worker index: its `moved` bit and its [`WORKER_CPU`] entry.
    index: usize,
}

static SPINNER_ARGS: spawn::ArgBlock<SpinnerArgs, NUM_WORKERS> =
    spawn::ArgBlock::new(SpinnerArgs { moved: 0, index: 0 });

/// The workers' guards; Phase 2 deletes each, and a failed phase leaves
/// the rest for the cleanup in [`run`].
struct Workers
{
    children: [spawn::SpawnedChild; NUM_WORKERS],
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = syscall::system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::priority_dealloc_race: system_info(CpuCount) failed")?;
    let cpu_mod = u32::try_from(cpus).unwrap_or(1).max(1);
    for cpu in &WORKER_CPU
    {
        cpu.store(u32::MAX, Ordering::Release);
    }
    let moved = cap_create_notification(ctx.memory_base)
        .map_err(|_| "stress::priority_dealloc_race: cap_create_notification failed")?;

    let mut workers = Workers {
        children: [const { spawn::SpawnedChild::EMPTY }; NUM_WORKERS],
    };
    let result = spawn_workers(ctx, moved, &mut workers)
        .and_then(|()| churn_and_delete(ctx, moved, cpu_mod, &mut workers));
    // A failed phase leaves spinning workers that would starve the floor-
    // priority children of every later cell; delete them on every path.
    for child in &mut workers.children
    {
        let _ = child.delete_thread();
        let _ = child.delete_cspace();
    }
    let deleted = cap_delete(moved);
    result?;
    deleted.map_err(|_| "stress::priority_dealloc_race: cap_delete moved failed")?;
    Ok(())
}

/// Start the workers, each reporting its CPU on `moved`, and wait until
/// every one has run (they are created at the floor, strictly below this
/// thread) — priority placement only matters once they have been on a queue.
fn spawn_workers(ctx: &TestContext, moved: u64, workers: &mut Workers) -> TestResult
{
    for (i, child) in workers.children.iter_mut().enumerate()
    {
        *child = spawn::new_child(ctx)
            .map_err(|_| "stress::priority_dealloc_race: spawn::new_child failed")?;
        let child = &*child;
        let child_moved = cap_copy(moved, child.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
            .map_err(|_| "stress::priority_dealloc_race: cap_copy moved failed")?;
        // SAFETY: i < NUM_WORKERS; entry i's previous worker (if any, from
        // an earlier run) was deleted before that run returned.
        let arg = unsafe {
            SPINNER_ARGS.publish(
                i,
                SpinnerArgs {
                    moved: child_moved,
                    index: i,
                },
            )
        };
        // stress tests run sequentially; only this test uses these
        // STRESS_STACKS slots during its run.
        // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
        let stack_top =
            unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), i) }?;
        // SAFETY: the stack is `super::STRESS_STACKS[i]`, this test's own `ChildStack`,
        // on which no other live thread runs (`ChildStack`'s rule).
        unsafe { spawn::configure_and_start(child, spinner_entry, stack_top, arg) }
            .map_err(|_| "stress::priority_dealloc_race: configure_and_start failed")?;
    }
    let mut moved_bits = 0u64;
    crate::tally::await_all(
        moved,
        &mut moved_bits,
        (1u64 << NUM_WORKERS) - 1,
        "stress::priority_dealloc_race: a worker never ran",
    )
}

/// Phase 1 (priority churn with affinity flips) and Phase 2 (pin, churn and
/// delete each worker through its guard).
fn churn_and_delete(
    ctx: &TestContext,
    moved: u64,
    cpu_mod: u32,
    workers: &mut Workers,
) -> TestResult
{
    // ── Phase 1: priority churn ± affinity flips. ────────────────────────
    //
    // Surface: an affinity-driven migration to a different CPU's
    // queue, racing the priority-change's locate-and-relocate sequence.
    //
    // Affinity flips run every 4 cycles — dense enough to exercise the
    // cross-CPU `schedule()` outgoing-thread re-enqueue branch and the
    // `context_saved` publication barrier closed by issue #144.
    for cycle in 0..CYCLES
    {
        // CYCLES and NUM_WORKERS are compile-time constants well below
        // u32::MAX, so the narrow casts are safe; `try_from` keeps clippy
        // honest.
        let cycle_u32 = u32::try_from(cycle).unwrap_or(0);
        for (i, th) in workers.children.iter().map(|w| w.th).enumerate()
        {
            let prio: u8 = if cycle.wrapping_add(i) & 1 == 0 { 3 } else { 9 };
            let _ = thread_set_priority(th, prio, ctx.sched_control_cap);
            if cycle % 4 == 0
            {
                let i_u32 = u32::try_from(i).unwrap_or(0);
                let target_cpu = i_u32
                    .saturating_add(cycle_u32)
                    .checked_rem(cpu_mod)
                    .ok_or("stress::priority_dealloc_race: cpu modulus is zero")?;
                let _ = thread_set_affinity(th, target_cpu);
            }
        }
        // Periodically sleep so workers actually run between churn rounds
        // (they sit strictly below the controller's priority).
        if cycle % 8 == 0
        {
            let _ = thread_sleep(1);
        }
    }

    // ── Phase 2: dealloc racing a remote-running, priority-churned target. ─
    //
    // Stale-link surface: dealloc reads priority under the thread's sched_lock and
    // calls remove_from_queue on its resident CPU; a concurrent set_priority that
    // changes the priority field without relocating the queue entry would
    // leave a stale link the dealloc misses.
    //
    // #207 surface: each worker is pinned to a CPU and reports running there
    // *before* deletion, so `cap_delete` drives the dealloc drain
    // protocol against a TCB that is `current` on another CPU — the exact
    // free-vs-`current`-read window the timer-tick magic assert guards.
    // `(i + 1) % cpus` spreads the workers across CPUs; with cpus > 1 most
    // land on a CPU other than the controller's, which is the case of interest
    // (it is not guaranteed for every worker — the controller's own CPU may
    // coincide with a target, which is harmless).
    for (i, (worker, reported_cpu)) in workers.children.iter_mut().zip(&WORKER_CPU).enumerate()
    {
        let i_u32 = u32::try_from(i).unwrap_or(0);
        let target_cpu = i_u32
            .saturating_add(1)
            .checked_rem(cpu_mod)
            .ok_or("stress::priority_dealloc_race: cpu modulus is zero")?;
        // Forget the CPU the worker reported in Phase 1, which may equal
        // the target, so only a report it makes from here satisfies the
        // wait below. Phase 1 left the workers spinning at levels 3 and 9;
        // at the top level of the cell this worker runs on its pinned CPU
        // whatever spins there, so it can report it.
        reported_cpu.store(u32::MAX, Ordering::Release);
        let _ = thread_set_priority(worker.th, 11, ctx.sched_control_cap);
        let _ = thread_set_affinity(worker.th, target_cpu);
        // Churn and delete the worker once it reports running on its pinned
        // CPU (the remote CPU dispatches it on its own).
        await_worker_on(moved, i, target_cpu)?;
        let _ = thread_set_priority(worker.th, 5, ctx.sched_control_cap);
        let _ = thread_set_priority(worker.th, 11, ctx.sched_control_cap);
        worker
            .delete_thread()
            .map_err(|_| "stress::priority_dealloc_race: cap_delete thread failed")?;
        worker
            .delete_cspace()
            .map_err(|_| "stress::priority_dealloc_race: cap_delete cspace failed")?;
    }
    Ok(())
}

/// Wait, bounded by [`CPU_WAIT_SLICES`], until worker `index` reports
/// running on `cpu`. Each slice blocks on `moved`, so a worker sharing this
/// thread's CPU runs meanwhile.
fn await_worker_on(moved: u64, index: usize, cpu: u32) -> TestResult
{
    let worker_cpu = WORKER_CPU
        .get(index)
        .ok_or("stress::priority_dealloc_race: worker index out of range")?;
    for _ in 0..crate::scaled_bound(CPU_WAIT_SLICES)
    {
        if worker_cpu.load(Ordering::Acquire) == cpu
        {
            return Ok(());
        }
        notification_wait_timeout(moved, CPU_WAIT_SLICE_MS)
            .map_err(|_| "stress::priority_dealloc_race: wait on moved failed")?;
    }
    if worker_cpu.load(Ordering::Acquire) == cpu
    {
        Ok(())
    }
    else
    {
        Err("stress::priority_dealloc_race: a pinned worker never ran on its CPU")
    }
}

/// Spin, reading this worker's CPU every [`CPU_CHECK_SPINS`] spins and, when
/// it changed, publishing it in [`WORKER_CPU`] and sending this worker's bit
/// on `moved` (both read from the [`SpinnerArgs`] entry at `arg`).
#[expect(clippy::cast_possible_truncation, reason = "a CPU index fits u32")]
extern "C" fn spinner_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the `SPINNER_ARGS.publish` value for this worker;
    // the entry is not rewritten while the worker lives.
    let SpinnerArgs { moved, index } = unsafe { spawn::child_args(arg) };
    let Some(worker_cpu) = WORKER_CPU.get(index)
    else
    {
        // The parent's bounded wait reports a worker that never ran.
        syscall::thread_exit()
    };
    loop
    {
        if let Ok(cpu) = system_info(SystemInfoType::CurrentCpu as u64)
        {
            let cpu = cpu as u32;
            if worker_cpu.swap(cpu, Ordering::AcqRel) != cpu
            {
                notification_send(moved, 1u64 << index).ok();
            }
        }
        for _ in 0..CPU_CHECK_SPINS
        {
            core::hint::spin_loop();
        }
    }
}
