// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/bench/tlb.rs

//! TLB benchmarks: the shootdown latency, the reach, and the cost of a
//! large leaf's promotion.
//!
//! `tlb_reach` and `tlb_reach_leaf` (below) time loads over a growing number
//! of pages, on the harness thread alone; `large_leaf_promote` times the map
//! that completes a 2 MiB window with the pinned spinners below running. The shootdown benchmarks pre-spawn one worker thread per available CPU (besides ktest's
//! own CPU 0), each pinned to a distinct CPU and running in ktest's
//! address space — so the aspace is `current` on every CPU during
//! the measure loop. The benchmark loop then `mem_map`s + `mem_unmap`s
//! a single page; per-iteration bracketing isolates the `mem_unmap`
//! call (which triggers an IPI shootdown on every CPU with the aspace
//! `current`).
//!
//! The result line's `cpus=` column and its `workers=` extra (the pinned
//! workers that ran) keep SMP and UP runs apart.
//!
//! ## Worker shutdown contract
//!
//! The workers are asked to leave their loop before the bench's
//! `cap_delete` cleanup: `cap_delete` of a pinned thread still running
//! the bench loop, on a CPU with no other ready threads, was observed to
//! race a kernel preemption point and hang the harness past the CI
//! per-run watchdog on both `x86_64` and `riscv64` in release mode.
//!
//! The mitigation is cooperative, and it narrows that window rather than
//! closing it: workers check `EXIT_REQUESTED` between yields and call
//! `thread_exit` themselves, so a deleted worker that reported is at most
//! finishing its last two syscalls (the done send and the exit). By the time
//! the parent calls `cap_delete`, every worker has sent its done bit and is
//! about to exit (it may not yet be Exited: the bit precedes `thread_exit`),
//! or failed to report within the parent's bounded wait (logged). A worker
//! that failed to report may never have seen `EXIT_REQUESTED` and may still
//! be in its `thread_yield` loop when it is deleted, the condition the hang
//! above arose in. Either may still be running when deleted, which the
//! kernel's Thread teardown drains.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use syscall::{
    cap_create_notification, cap_delete, notification_send, system_info, thread_exit, thread_yield,
};
use syscall_abi::{CAP_INFO_MEMORY_PHYS_BASE, CAP_INFO_MEMORY_SIZE, PAGE_SIZE, SystemInfoType};

use ::bench::{Counters, Value};

use super::{Harness, MAX_SAMPLES, Measured};
use crate::{ChildStack, spawn};

/// Ceiling on the worker count. CPU 0 is ktest's own; pin children to
/// 1..=`MAX_PINNED`. 7 covers up to an 8-vCPU host with headroom over
/// the 4-vCPU QEMU configuration ktest currently boots under, and
/// keeps `SHOOTDOWN_STACKS` BSS at 7 × 32 KiB (each `ChildStack` with its
/// guard) = 224 KiB.
const MAX_PINNED: usize = 7;
static mut SHOOTDOWN_STACKS: [ChildStack; MAX_PINNED] = [const { ChildStack::ZERO }; MAX_PINNED];

/// Per-worker arguments, handed to `shootdown_spinner_entry` by address.
#[derive(Clone, Copy)]
struct SpinnerArgs
{
    ready: u64,
    done: u64,
    bit_index: usize,
}

static SPINNER_ARGS: spawn::ArgBlock<SpinnerArgs, MAX_PINNED> = spawn::ArgBlock::new(SpinnerArgs {
    ready: 0,
    done: 0,
    bit_index: 0,
});

/// Set by the parent before its `cap_delete` cleanup. Workers poll this
/// between yields and exit cleanly when set; the parent then waits, bounded,
/// on the per-worker exited-bits before deleting any Thread cap, so each
/// deleted Thread has either reported and is about to exit (it may still be
/// running), or failed to report within the bound (logged).
static EXIT_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Worker entry: `notification_send` this worker's unique bit on `ready`, then
/// loop yielding until the parent sets `EXIT_REQUESTED`. On exit,
/// notify the parent's `done_slot` with the same unique bit so the
/// parent knows it's safe to `cap_delete`.
///
/// `arg`: address of this worker's [`SpinnerArgs`]. Each worker sends a unique
/// bit: notification bits coalesce (see docs/ipc-design.md § Notifications), so
/// identical bits from N workers would wake the parent's bounded wait once
/// and leave it waiting out its bound for the rest.
extern "C" fn shootdown_spinner_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry the bench published for this worker.
    let SpinnerArgs {
        ready: ready_slot,
        done: done_slot,
        bit_index,
    } = unsafe { spawn::child_args(arg) };
    let bit = 1u64 << bit_index;

    notification_send(ready_slot, bit).ok();
    while !EXIT_REQUESTED.load(Ordering::Acquire)
    {
        let _ = thread_yield();
    }
    notification_send(done_slot, bit).ok();
    thread_exit()
}

/// The pinned spinners of a TLB benchmark: one worker on each CPU but
/// ktest's CPU 0, up to [`MAX_PINNED`], each yielding in ktest's address
/// space, so the space is `current` on every CPU and each shootdown of it
/// reaches them all. One `Spinners` lives at a time: they share
/// `SHOOTDOWN_STACKS`.
struct Spinners
{
    workers: [spawn::SpawnedChild; MAX_PINNED],
    spawned: usize,
    ready: u64,
    done: u64,
}

impl Spinners
{
    /// Spawn and start the spinners, and wait, bounded, for each to report
    /// ready; `None` when a notification cannot be created. A worker that
    /// fails to spawn ends the spawning, so fewer may run
    /// ([`Spinners::spawned`]).
    fn start(ctx: &crate::TestContext) -> Option<Self>
    {
        let cpus = system_info(SystemInfoType::CpuCount as u64).unwrap_or(1);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "usize is 64 bits on every ktest target (x86_64, riscv64), so the u64 CPU count \
                      converts losslessly; the result is then capped at MAX_PINNED"
        )]
        let pin_count = (cpus.saturating_sub(1) as usize).min(MAX_PINNED);

        // Reset the cross-bench flag so a re-run sees the worker shutdown
        // contract from a clean state.
        EXIT_REQUESTED.store(false, Ordering::Release);

        let Ok(ready) = cap_create_notification(ctx.memory_base)
        else
        {
            return None;
        };
        let Ok(done) = cap_create_notification(ctx.memory_base)
        else
        {
            cap_delete(ready).ok();
            return None;
        };

        let mut workers = [const { spawn::SpawnedChild::EMPTY }; MAX_PINNED];
        let mut spawned: usize = 0;

        // Spawn one pinned spinner per non-ktest CPU.
        for i in 0..pin_count
        {
            let Ok(mut child) = spawn::new_child(ctx)
            else
            {
                break;
            };
            let Ok(child_ready) =
                syscall::cap_copy(ready, child.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
            else
            {
                child.delete_thread().ok();
                child.delete_cspace().ok();
                break;
            };
            let Ok(child_done) = syscall::cap_copy(done, child.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
            else
            {
                child.delete_thread().ok();
                child.delete_cspace().ok();
                break;
            };
            // Bench tier runs sequentially, and one Spinners at a time holds
            // SHOOTDOWN_STACKS.
            // SAFETY: `SHOOTDOWN_STACKS` is a static array of stacks, reached only through `addr_of!`.
            let Ok(stack_top) =
                (unsafe { ChildStack::top_at(core::ptr::addr_of!(SHOOTDOWN_STACKS), i) })
            else
            {
                child.delete_thread().ok();
                child.delete_cspace().ok();
                break;
            };
            // i runs 0..pin_count ≤ MAX_PINNED ≤ 7; fits in u32.
            let Some(cpu) = i.checked_add(1).and_then(|c| u32::try_from(c).ok())
            else
            {
                child.delete_thread().ok();
                child.delete_cspace().ok();
                break;
            };
            // SAFETY: worker `i` has not been started yet; each is started once.
            let arg = unsafe {
                SPINNER_ARGS.publish(
                    i,
                    SpinnerArgs {
                        ready: child_ready,
                        done: child_done,
                        bit_index: i,
                    },
                )
            };
            // SAFETY: the stack is `SHOOTDOWN_STACKS[i]`, this test's own `ChildStack`,
            // on which no other live thread runs (`ChildStack`'s rule).
            if unsafe {
                spawn::configure_and_start_pinned(
                    &child,
                    shootdown_spinner_entry,
                    stack_top,
                    arg,
                    cpu,
                )
            }
            .is_err()
            {
                child.delete_thread().ok();
                child.delete_cspace().ok();
                break;
            }
            let Some(slot) = workers.get_mut(i)
            else
            {
                child.delete_thread().ok();
                child.delete_cspace().ok();
                break;
            };
            *slot = child;
            spawned = spawned.saturating_add(1);
        }

        // Wait for every spawned child's unique ready-bit (saturate then drop
        // the loop). Identical bits from N workers would coalesce into one
        // wakeup (docs/ipc-design.md § Notifications), so each worker sends `1 << i`.
        let _ = await_worker_bits(ready, spawned, "bench  tlb: a worker never reported ready");

        Some(Spinners {
            workers,
            spawned,
            ready,
            done,
        })
    }

    /// The spinners that started.
    fn spawned(&self) -> usize
    {
        self.spawned
    }

    /// Ask the spinners to leave their loop, wait, bounded, for each to
    /// report done, and delete them ([`teardown`]); returns how many ran.
    fn stop(mut self) -> usize
    {
        EXIT_REQUESTED.store(true, Ordering::Release);
        let _ = teardown(&mut self.workers, self.spawned, self.ready, self.done);
        self.spawned
    }
}

pub(super) fn bench_tlb_shootdown(ctx: &crate::TestContext, h: &mut Harness)
{
    const BENCH_VA: u64 = 0x1_6200_0000;

    // Log a start line up front so failures in the spawn / notification_wait /
    // measure loop are bisectable on the boot log instead of looking
    // like the bench never ran. The result line follows the teardown.
    crate::log("bench tlb_shootdown_unmap start");

    let Some(spinners) = Spinners::start(ctx)
    else
    {
        return h.skip("tlb_shootdown_unmap", "cap_create_notification failed");
    };

    let Some(memory_cap) = crate::frame_pool::alloc()
    else
    {
        spinners.stop();
        return h.skip("tlb_shootdown_unmap", "worker setup failed");
    };

    let iters = h.iters();
    let (mut samples, counters) = h.recorder();
    // Whether the frame is left mapped at BENCH_VA (an unmap failed).
    let mut still_mapped = false;

    for _ in 0..iters
    {
        // SAFETY: `BENCH_VA` is a scratch VA (crate docs § Scratch VAs), so the
        // span holds no Rust object or IPC page of ktest.
        if unsafe {
            syscall::mem_map(
                memory_cap,
                ctx.aspace_cap,
                BENCH_VA,
                0,
                1,
                syscall::MAP_WRITABLE,
            )
        }
        .is_err()
        {
            break;
        }
        // Measure the unmap — that's the path that issues the shootdown IPI.
        let t0 = counters.read();
        // SAFETY: `BENCH_VA` is a scratch VA (crate docs § Scratch VAs), so the
        // span holds no Rust object or IPC page of ktest.
        let unmapped = unsafe { syscall::mem_unmap(ctx.aspace_cap, BENCH_VA, 1) }.is_ok();
        let t1 = counters.read();
        if !unmapped
        {
            still_mapped = true;
            break;
        }
        samples.record(t1.since(&t0).cycles);
    }
    let summary = samples.summary();

    // A frame still mapped stays out of the pool rather than alias the next
    // test's mapping.
    if !still_mapped
    {
        // SAFETY: memory_cap is from pool and mapped nowhere: every map in the
        // loop was undone by a successful unmap, or failed.
        unsafe { crate::frame_pool::free(memory_cap) };
    }

    let spawned = spinners.stop();

    h.report(
        "tlb_shootdown_unmap",
        &[],
        summary,
        &[("workers", spawned as u64)],
    );
}

/// Wait for every spawned worker's `done` bit, then `cap_delete` all
/// thread + cspace caps. Each worker `notification_send`s its `1 << i` bit on
/// `done` right before `thread_exit`; the parent accumulates all bits
/// before issuing any `cap_delete`, so every Thread deleted is about to
/// exit, though it may not yet be Exited. If a worker does not report
/// within the bound, the timeout is logged. Either way a Thread may still
/// be running when deleted, which the kernel's Thread teardown drains.
///
/// Returns the done bits that arrived ([`await_worker_bits`]).
fn teardown(
    workers: &mut [spawn::SpawnedChild; MAX_PINNED],
    spawned: usize,
    ready: u64,
    done: u64,
) -> u64
{
    let reported = await_worker_bits(done, spawned, "bench  tlb: a worker never reported done");
    for worker in workers.iter_mut().take(spawned)
    {
        worker.delete_thread().ok();
        worker.delete_cspace().ok();
    }
    cap_delete(ready).ok();
    cap_delete(done).ok();
    reported
}

/// Wait, bounded (`tally::await_all`), for each of the first `spawned`
/// workers' bit (`1 << i`) on `notif`. On a timeout or a failed wait, log
/// `label` and return, so a worker that never reports cannot hang the bench
/// (the benches produce no verdict; their teardown deletes the workers).
///
/// Returns the worker bits that arrived.
fn await_worker_bits(notif: u64, spawned: usize, label: &'static str) -> u64
{
    if spawned == 0
    {
        return 0;
    }
    // `1u64 << spawned` would overflow at `spawned == 64`, but MAX_PINNED
    // caps it well below that.
    let Some(all) = u32::try_from(spawned)
        .ok()
        .and_then(|n| 1u64.checked_shl(n))
        .and_then(|bit| bit.checked_sub(1))
    else
    {
        crate::log(label);
        return 0;
    };
    let mut acc = 0u64;
    if crate::tally::await_all(notif, &mut acc, all, label).is_err()
    {
        crate::log(label);
    }
    acc
}

// ── Concurrent-initiator variant ───────────────────────────────────────────────
//
// `bench_tlb_shootdown` above measures a single initiator (CPU 0) shooting down
// `N` passive holders. This variant makes every pinned worker an initiator: each
// loops map/unmap on its own VA and times its own `mem_map` (a Fresh rewrite)
// and `mem_unmap` (a synchronous shootdown); the shootdown protocol and which
// rewrites skip it are specified in core/kernel/docs/memory-internals.md § SMP
// TLB Shootdown. Under that design the concurrent unmap latency tracks the
// single-initiator one; this bench is the regression guard for that parity: a
// change that reintroduced system-wide shootdown serialization (the issue #188
// bottleneck) would show up as the concurrent unmap percentiles diverging above
// `bench_tlb_shootdown`'s at the same CPU count.
//
// Workers are pinned (CPUs `1..=W`, matching `bench_tlb_shootdown`) and each
// opens its own counters there, so each bracket starts and ends on the same
// CPU — an unpinned worker could migrate mid-unmap and read two unsynchronized
// cycle counters. The workers share the bench's [`Harness::iters`] operations
// between them, each recording its own stripe of `CONC_MAP_SAMPLES` and
// `CONC_UNMAP_SAMPLES`; the parent reads the stripes of the workers whose done
// bit arrived, and reports one line per operation (`op=map`, `op=unmap`).

/// Distinct VA base for the concurrent bench (clear of `BENCH_VA`).
const CONC_VA_BASE: u64 = 0x1_6400_0000;
/// Per-worker VA stride (16-page spacing; matches `VA_STRIDE` in
/// `core/ktest/src/stress/concurrent_map_unmap.rs`).
const CONC_VA_STRIDE: u64 = 0x1_0000;

// Worker ceiling reuses `MAX_PINNED` so the thread/cspace arrays share the
// `teardown` helper's fixed-size signature.
static mut CONC_STACKS: [ChildStack; MAX_PINNED] = [const { ChildStack::ZERO }; MAX_PINNED];

/// Per-worker arguments, handed to `conc_worker_entry` by address.
#[derive(Clone, Copy)]
struct ConcArgs
{
    ready: u64,
    done: u64,
    memory: u64,
    aspace: u64,
    bit_index: usize,
    /// Iterations this worker runs, and the length of its sample stripe.
    iters: usize,
    /// Index of this worker's first sample in the sample arrays.
    stripe: usize,
}

static CONC_ARGS: spawn::ArgBlock<ConcArgs, MAX_PINNED> = spawn::ArgBlock::new(ConcArgs {
    ready: 0,
    done: 0,
    memory: 0,
    aspace: 0,
    bit_index: 0,
    iters: 0,
    stripe: 0,
});

/// Release barrier: workers spin here after notifying ready so every worker
/// starts its measured loop at the same instant (maximising overlap, which is
/// the contention the bench measures).
static CONC_GO: AtomicBool = AtomicBool::new(false);

/// The workers' map latencies (cycles), each worker's in its own stripe
/// ([`ConcArgs::stripe`]). Each loop map is a Fresh rewrite (the VA was just
/// unmapped), which skips the remote shootdown (see
/// core/kernel/docs/memory-internals.md § SMP TLB Shootdown), so its cost
/// stays near a bare syscall's while the unmap still carries the synchronous
/// shootdown.
static CONC_MAP_SAMPLES: [AtomicU64; MAX_SAMPLES] = [const { AtomicU64::new(0) }; MAX_SAMPLES];

/// The workers' unmap latencies (cycles), striped as [`CONC_MAP_SAMPLES`].
static CONC_UNMAP_SAMPLES: [AtomicU64; MAX_SAMPLES] = [const { AtomicU64::new(0) }; MAX_SAMPLES];

/// Iterations each worker completed, its map and its unmap sample both
/// stored.
///
/// Relaxed is sufficient for the samples and this count: the parent reads them
/// only for a worker whose `done` bit arrived, and the
/// `notification_send`/`notification_wait` round-trip establishes the
/// happens-before that publishes them.
static CONC_COMPLETED: [AtomicU64; MAX_PINNED] = [const { AtomicU64::new(0) }; MAX_PINNED];

/// Concurrent-initiator worker. `arg`: address of this worker's
/// [`ConcArgs`].
///
/// Each worker sends its unique `1 << bit_index` on both `ready` and `done`;
/// notification bits coalesce (see docs/ipc-design.md § Notifications), so
/// identical bits from concurrent workers would hang the parent's wait loop.
extern "C" fn conc_worker_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry the bench published for this worker.
    let ConcArgs {
        ready: ready_slot,
        done: done_slot,
        memory,
        aspace,
        bit_index,
        iters,
        stripe,
    } = unsafe { spawn::child_args(arg) };
    let bit = 1u64 << bit_index;
    // The worker starts pinned to its CPU, so its counters are that CPU's.
    let counters = Counters::open();

    let Some(va) = (bit_index as u64)
        .checked_mul(CONC_VA_STRIDE)
        .and_then(|off| CONC_VA_BASE.checked_add(off))
    else
    {
        notification_send(done_slot, bit).ok();
        thread_exit();
    };

    // Ready, then wait for the common GO so all initiators contend together.
    notification_send(ready_slot, bit).ok();
    while !CONC_GO.load(Ordering::Acquire)
    {
        let _ = thread_yield();
    }

    let completed = CONC_COMPLETED.get(bit_index);
    for j in 0..iters
    {
        // Time the map — a Fresh rewrite (the VA is unmapped at loop top); see
        // core/kernel/docs/memory-internals.md § SMP TLB Shootdown.
        let m0 = counters.read();
        // SAFETY: `va` is a scratch VA (crate docs § Scratch VAs), so the
        // span holds no Rust object or IPC page of ktest.
        let mr = unsafe { syscall::mem_map(memory, aspace, va, 0, 1, syscall::MAP_WRITABLE) };
        let m1 = counters.read();
        if mr.is_err()
        {
            notification_send(done_slot, bit).ok();
            thread_exit();
        }
        // Time the unmap — the path that issues the shootdown IPI volley.
        let t0 = counters.read();
        // SAFETY: `va` is a scratch VA (crate docs § Scratch VAs), so the
        // span holds no Rust object or IPC page of ktest.
        let r = unsafe { syscall::mem_unmap(aspace, va, 1) };
        let t1 = counters.read();
        if r.is_err()
        {
            notification_send(done_slot, bit).ok();
            thread_exit();
        }
        let slot = stripe.saturating_add(j);
        if let (Some(map), Some(unmap), Some(completed)) = (
            CONC_MAP_SAMPLES.get(slot),
            CONC_UNMAP_SAMPLES.get(slot),
            completed,
        )
        {
            map.store(m1.since(&m0).cycles, Ordering::Relaxed);
            unmap.store(t1.since(&t0).cycles, Ordering::Relaxed);
            completed.store(j.saturating_add(1) as u64, Ordering::Relaxed);
        }
    }

    notification_send(done_slot, bit).ok();
    thread_exit()
}

/// Concurrent-initiator TLB-shootdown latency bench (see module note above).
#[expect(
    clippy::too_many_lines,
    reason = "setup + ready/go barrier + cooperative teardown form one sequence"
)]
pub(super) fn bench_tlb_shootdown_concurrent(ctx: &crate::TestContext, h: &mut Harness)
{
    crate::log("bench tlb_shootdown_concurrent start");

    let cpus = system_info(SystemInfoType::CpuCount as u64).unwrap_or(1);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "usize is 64 bits on every ktest target (x86_64, riscv64), so the u64 CPU count \
                  converts losslessly; the result is then capped at MAX_PINNED"
    )]
    let want = (cpus.saturating_sub(1) as usize).min(MAX_PINNED);
    if want == 0
    {
        // UP guest: no remote CPU to shoot down, nothing to contend on.
        return h.skip("tlb_shootdown_concurrent", "one CPU");
    }

    // Reset shared state so a re-run starts clean.
    CONC_GO.store(false, Ordering::Release);
    for completed in &CONC_COMPLETED
    {
        completed.store(0, Ordering::Release);
    }

    let Ok(ready) = cap_create_notification(ctx.memory_base)
    else
    {
        return h.skip("tlb_shootdown_concurrent", "cap_create_notification failed");
    };
    let Ok(done) = cap_create_notification(ctx.memory_base)
    else
    {
        cap_delete(ready).ok();
        return h.skip("tlb_shootdown_concurrent", "cap_create_notification failed");
    };

    // One pool frame per worker.
    let mut memory_caps = [0u64; MAX_PINNED];
    let mut allocated = 0usize;
    for f in memory_caps.iter_mut().take(want)
    {
        match crate::frame_pool::alloc()
        {
            Some(fr) =>
            {
                *f = fr;
                allocated = allocated.saturating_add(1);
            }
            None => break,
        }
    }

    // The bench's iterations, shared among the workers, each stripe within the
    // sample arrays.
    let per_worker = (h.iters() as usize)
        .div_ceil(allocated.max(1))
        .min(MAX_SAMPLES.checked_div(allocated).unwrap_or(0));

    let mut workers = [const { spawn::SpawnedChild::EMPTY }; MAX_PINNED];
    let mut spawned = 0usize;
    for i in 0..allocated
    {
        let Ok(mut child) = spawn::new_child(ctx)
        else
        {
            break;
        };
        let Ok(child_ready) = syscall::cap_copy(ready, child.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
        else
        {
            child.delete_thread().ok();
            child.delete_cspace().ok();
            break;
        };
        let Ok(child_done) = syscall::cap_copy(done, child.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
        else
        {
            child.delete_thread().ok();
            child.delete_cspace().ok();
            break;
        };
        let Some(&memory_cap) = memory_caps.get(i)
        else
        {
            child.delete_thread().ok();
            child.delete_cspace().ok();
            break;
        };
        let Ok(child_memory) = syscall::cap_copy(memory_cap, child.cs, syscall::RIGHTS_ALL)
        else
        {
            child.delete_thread().ok();
            child.delete_cspace().ok();
            break;
        };
        let Ok(child_aspace) = syscall::cap_copy(ctx.aspace_cap, child.cs, syscall::RIGHTS_ALL)
        else
        {
            child.delete_thread().ok();
            child.delete_cspace().ok();
            break;
        };

        // Bench tier runs sequentially; this is the only use of
        // CONC_STACKS[i].
        // SAFETY: `CONC_STACKS` is a static array of stacks, reached only through `addr_of!`.
        let Ok(stack_top) = (unsafe { ChildStack::top_at(core::ptr::addr_of!(CONC_STACKS), i) })
        else
        {
            child.delete_thread().ok();
            child.delete_cspace().ok();
            break;
        };
        // i < allocated ≤ MAX_PINNED (7), so i + 1 fits in u32; i < want ≤ cpus-1,
        // so CPU index i+1 is online.
        let Some(cpu) = i.checked_add(1).and_then(|c| u32::try_from(c).ok())
        else
        {
            child.delete_thread().ok();
            child.delete_cspace().ok();
            break;
        };
        // SAFETY: worker `i` has not been started yet; each is started once.
        let arg = unsafe {
            CONC_ARGS.publish(
                i,
                ConcArgs {
                    ready: child_ready,
                    done: child_done,
                    memory: child_memory,
                    aspace: child_aspace,
                    bit_index: i,
                    iters: per_worker,
                    stripe: i.saturating_mul(per_worker),
                },
            )
        };
        // SAFETY: the stack is `CONC_STACKS[i]`, this test's own `ChildStack`,
        // on which no other live thread runs (`ChildStack`'s rule).
        if unsafe {
            spawn::configure_and_start_pinned(&child, conc_worker_entry, stack_top, arg, cpu)
        }
        .is_err()
        {
            child.delete_thread().ok();
            child.delete_cspace().ok();
            break;
        }
        let Some(slot) = workers.get_mut(i)
        else
        {
            child.delete_thread().ok();
            child.delete_cspace().ok();
            break;
        };
        *slot = child;
        spawned = spawned.saturating_add(1);
    }

    // Wait for every worker's unique ready bit, then release them together.
    let _ = await_worker_bits(ready, spawned, "bench  tlb: a worker never reported ready");
    CONC_GO.store(true, Ordering::Release);

    // Cooperative teardown: wait every worker's done bit (each is about to
    // thread_exit), then delete caps; a worker may still be running when
    // deleted (its bit precedes thread_exit, or it missed the bounded wait).
    let reported = teardown(&mut workers, spawned, ready, done);

    for (i, fr) in memory_caps.iter().enumerate().take(allocated)
    {
        // Defensively unmap each worker's VA before returning the frame to the
        // pool: a worker that hit an (unexpected) mem_unmap error exits with its
        // VA still mapped, and frame_pool::free requires the frame unmapped.
        // mem_unmap is idempotent, so this is a no-op for the normal path and
        // for frames whose worker never spawned. A frame whose unmap fails
        // stays out of the pool rather than alias the next test's mapping.
        let Some(va) = (i as u64)
            .checked_mul(CONC_VA_STRIDE)
            .and_then(|off| CONC_VA_BASE.checked_add(off))
        else
        {
            // The frame stays out of the pool, as when its unmap fails.
            continue;
        };
        // SAFETY: `va` is a scratch VA (crate docs § Scratch VAs), so the
        // span holds no Rust object or IPC page of ktest.
        if unsafe { syscall::mem_unmap(ctx.aspace_cap, va, 1) }.is_ok()
        {
            // SAFETY: frame is from the pool and its mapping was just removed.
            unsafe { crate::frame_pool::free(*fr) };
        }
    }

    let extras = [("workers", spawned as u64)];
    let map = gather(h.buffer(), &CONC_MAP_SAMPLES, reported, spawned, per_worker);
    h.report(
        "tlb_shootdown_concurrent",
        &[("op", Value::Word("map"))],
        map,
        &extras,
    );
    let unmap = gather(
        h.buffer(),
        &CONC_UNMAP_SAMPLES,
        reported,
        spawned,
        per_worker,
    );
    h.report(
        "tlb_shootdown_concurrent",
        &[("op", Value::Word("unmap"))],
        unmap,
        &extras,
    );
}

/// Copy into `buf` the samples of `samples` that the first `spawned` workers
/// whose bit is in `reported` completed, each from its stripe of
/// `per_worker` entries, and summarise them: samples of the workers' CPUs,
/// with no idle-halt count of CPU 0's.
fn gather(
    buf: &mut [u64],
    samples: &[AtomicU64; MAX_SAMPLES],
    reported: u64,
    spawned: usize,
    per_worker: usize,
) -> super::Measured
{
    let mut recorder = ::bench::Samples::new(buf);
    for (i, completed) in CONC_COMPLETED.iter().enumerate().take(spawned)
    {
        if reported & (1u64 << i) == 0
        {
            continue;
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "usize is 64 bits on every ktest target (x86_64, riscv64)"
        )]
        let count = (completed.load(Ordering::Relaxed) as usize).min(per_worker);
        let stripe = samples
            .iter()
            .skip(i.saturating_mul(per_worker))
            .take(count);
        for sample in stripe
        {
            recorder.record(sample.load(Ordering::Relaxed));
        }
    }
    super::Measured::of_other_cpus(recorder.summary())
}

// ── TLB reach ─────────────────────────────────────────────────────────────────

/// The `pages=` cases of `tlb_reach`, each a power of two, in increasing
/// order: each case maps the pages the one before it left out.
const REACH_PAGES: [u64; 5] = [16, 64, 256, 1024, 4096];

/// Scratch VA (crate docs § Scratch VAs) of `tlb_reach`'s first page; its
/// pages run up from it, 16 MiB at the largest case.
const REACH_VA: u64 = 0x1_A000_0000;

/// Loads one `tlb_reach` sample times: the line's `accesses=` extra, by
/// which a reader divides its columns for the cycles of one access.
const REACH_ACCESSES: u64 = 256;

/// The step, in pages, between two loads of `tlb_reach`, taken modulo the
/// case's page count. Odd, so the walk visits every page of a power-of-two
/// count before it repeats one, and large, so consecutive loads land on
/// pages far apart.
const REACH_STRIDE: u64 = 509;

/// The offsets within a page a `tlb_reach` load may add: a word-aligned
/// offset inside the page.
const REACH_OFFSET_MASK: u64 = PAGE_SIZE - 8;

/// Benchmark `tlb_reach`: the cost of a load as the pages it touches grow
/// past what the TLBs hold. One pool frame is mapped at every page of the
/// case, so every load reads the one word at the frame's start and hits the
/// data cache: what grows with `pages=` is the translation's cost alone. Each
/// sample is [`REACH_ACCESSES`] loads, each at the page [`REACH_STRIDE`] pages
/// on from the last, and each address taking the word the previous load read
/// (always 0), so every load waits for the one before it. Under icount each
/// case counts the same instructions; the line's worth is the host-mode time.
pub(super) fn bench_tlb_reach(ctx: &crate::TestContext, h: &mut Harness)
{
    let Some(frame) = crate::frame_pool::alloc()
    else
    {
        return h.skip(REACH_NAME, "frame_pool alloc failed");
    };
    let mut mapped: u64 = 0;
    for &pages in &REACH_PAGES
    {
        if let Err(e) = map_reach_pages(ctx, frame, &mut mapped, pages)
        {
            h.skip(REACH_NAME, format_args!("pages={pages}: {e}"));
            break;
        }
        let summary = reach_case::<REACH_VA>(h, pages);
        h.report(
            REACH_NAME,
            &[("pages", Value::Num(pages))],
            summary,
            &[("accesses", REACH_ACCESSES)],
        );
    }
    // SAFETY: the range is the scratch pages this benchmark mapped, which hold
    // no Rust object.
    let unmapped = mapped == 0
        || unsafe { syscall::mem_unmap_reclaim(ctx.aspace_cap, REACH_VA, mapped) }.is_ok();
    // A frame an unmap left mapped stays out of the pool rather than alias the
    // next test's mapping.
    if unmapped
    {
        // SAFETY: `frame` is from the pool, and no page maps it any more.
        unsafe { crate::frame_pool::free(frame) };
    }
}

/// The name of [`bench_tlb_reach`]'s lines.
const REACH_NAME: &str = "tlb_reach";

/// Map `frame` at each `tlb_reach` page from `*mapped` up to `pages`,
/// counting each in `*mapped`; the first page's map also writes the 0 every
/// load reads.
fn map_reach_pages(
    ctx: &crate::TestContext,
    frame: u64,
    mapped: &mut u64,
    pages: u64,
) -> Result<(), &'static str>
{
    while *mapped < pages
    {
        let page = reach_page::<REACH_VA>(*mapped);
        // SAFETY: the page is a scratch VA (crate docs § Scratch VAs), so it
        // holds no Rust object or IPC page of ktest.
        unsafe { syscall::mem_map(frame, ctx.aspace_cap, page, 0, 1, syscall::MAP_WRITABLE) }
            .map_err(|_| "mem_map failed")?;
        if *mapped == 0
        {
            // SAFETY: the page was just mapped writable at a scratch VA, where
            // no Rust object lives.
            unsafe { (page as *mut u64).write_volatile(0) };
        }
        *mapped = mapped.saturating_add(1);
    }
    Ok(())
}

/// The address of page `i` of a reach mapping from `BASE`
/// ([`REACH_VA`] or [`LEAF_REACH_VA`] and its alias); `i` is below the
/// largest case, so the sum stays in the low scratch band.
fn reach_page<const BASE: u64>(i: u64) -> u64
{
    i.wrapping_mul(PAGE_SIZE).wrapping_add(BASE)
}

/// One reach load: the word at the start of page `index` from `BASE`,
/// offset by the previous load's word, kept in the page.
#[inline]
fn reach_load<const BASE: u64>(index: u64, previous: u64) -> u64
{
    let address = reach_page::<BASE>(index).wrapping_add(previous & REACH_OFFSET_MASK);
    // SAFETY: the address is a word-aligned offset inside a reach page below
    // the case's count, which the benchmark mapped readable at a scratch VA,
    // where no Rust object lives.
    unsafe { (address as *const u64).read_volatile() }
}

/// Case `pages=pages` of a reach benchmark over the pages from `BASE`,
/// already mapped: one untimed pass over every page, then
/// [`Harness::iters`] timed samples, whose summary it returns.
fn reach_case<const BASE: u64>(h: &mut Harness, pages: u64) -> Measured
{
    let mask = pages.wrapping_sub(1);
    let mut index: u64 = 0;
    let mut word: u64 = 0;
    for _ in 0..pages
    {
        word = reach_load::<BASE>(index, word);
        index = index.wrapping_add(REACH_STRIDE) & mask;
    }
    let iters = h.iters();
    let (mut samples, counters) = h.recorder();
    for _ in 0..iters
    {
        let t0 = counters.read();
        for _ in 0..REACH_ACCESSES
        {
            word = reach_load::<BASE>(index, word);
            index = index.wrapping_add(REACH_STRIDE) & mask;
        }
        samples.record(counters.read().since(&t0).cycles);
    }
    samples.summary()
}

// ── Large leaves ──────────────────────────────────────────────────────────────

/// Pages of a 2 MiB window, the span of one large leaf
/// (core/kernel/docs/memory-internals.md § Large Leaves).
const WINDOW_PAGES: u64 = 512;

/// Bytes of a 2 MiB window.
const WINDOW_BYTES: u64 = WINDOW_PAGES * PAGE_SIZE;

/// A run of frames from a 2 MiB-aligned physical address, split off the top
/// of `memory_base` and merged back by [`AlignedRun::release`].
struct AlignedRun
{
    cap: u64,
}

impl AlignedRun
{
    /// Split off a run of at least `bytes`, with whatever lies above it;
    /// `None` when `memory_base` cannot give one.
    fn split(ctx: &crate::TestContext, bytes: u64) -> Option<Self>
    {
        let base = syscall::cap_info(ctx.memory_base, CAP_INFO_MEMORY_PHYS_BASE).ok()?;
        let size = syscall::cap_info(ctx.memory_base, CAP_INFO_MEMORY_SIZE).ok()?;
        let phys = base.checked_add(size)?.checked_sub(bytes)? & !(WINDOW_BYTES - 1);
        let keep = phys.checked_sub(base).filter(|&keep| keep > 0)?;
        let cap = syscall::memory_split(ctx.memory_base, keep).ok()?;
        Some(AlignedRun { cap })
    }

    /// Map run pages `first..first + count` writable at the `count` pages
    /// from `at` in ktest's address space.
    ///
    /// # Safety
    /// The pages from `at` are scratch VAs (crate docs § Scratch VAs).
    unsafe fn map(&self, ctx: &crate::TestContext, at: u64, first: u64, count: u64) -> bool
    {
        // SAFETY: the caller's contract.
        unsafe {
            syscall::mem_map(
                self.cap,
                ctx.aspace_cap,
                at,
                first,
                count,
                syscall::MAP_WRITABLE,
            )
        }
        .is_ok()
    }

    /// Merge the run back into `memory_base`, once no page maps it.
    fn release(self, ctx: &crate::TestContext)
    {
        if syscall::memory_merge(ctx.memory_base, self.cap).is_err()
        {
            crate::log("bench  tlb: a run did not merge back into memory_base");
        }
    }
}

/// Whether the window at `va`, every page of it mapped and read accessed (as
/// a page `SYS_MEM_MAP` installs is), is one large leaf. A harvest that does
/// not cover a large leaf's window reads its one accessed bit for every page
/// in the range and leaves it set, so two harvests of the window's first half
/// both read the whole half; over 4 KiB leaves, or riscv64 64 KiB groups, the
/// first clears what it reads and the second reads none
/// (core/kernel/docs/syscalls.md § `SYS_ASPACE_HARVEST`).
fn reads_large(ctx: &crate::TestContext, va: u64) -> bool
{
    let half = WINDOW_PAGES / 2;
    let mut bitmap = [0u8; 32];
    let first = syscall::aspace_harvest(ctx.aspace_cap, va, half, &mut bitmap);
    let second = syscall::aspace_harvest(ctx.aspace_cap, va, half, &mut bitmap);
    first == Ok(half) && second == Ok(half)
}

/// Scratch VA (crate docs § Scratch VAs) of `large_leaf_promote`'s window,
/// 2 MiB aligned.
const PROMOTE_VA: u64 = 0x1_A200_0000;

/// Pages of the map `large_leaf_promote` times: the window's last 64 KiB.
const PROMOTE_CHUNK: u64 = 16;

/// The name of [`bench_large_leaf_promote`]'s lines.
const PROMOTE_NAME: &str = "large_leaf_promote";

/// Benchmark `large_leaf_promote`: one `SYS_MEM_MAP` of the last
/// [`PROMOTE_CHUNK`] pages of a 2 MiB-aligned window whose other pages map a
/// 2 MiB-aligned run in order, at the same offsets, with the spinners pinned
/// on every other CPU, so a promotion's invalidation reaches each of them.
/// Variant `promote=yes` maps the rest of the window, so the call promotes
/// it; `promote=no` leaves the window's first page unmapped, so the call's
/// check stops at it. The difference is one promotion: the window's check,
/// the store, the invalidation on every CPU and the fold. An untimed unmap of
/// the chunk follows each sample, which demotes the leaf under `yes`. Extras
/// `workers` (the spinners that ran) and `promoted`, 1 when an untimed
/// completion before the loop made the window one large leaf
/// ([`reads_large`]).
pub(super) fn bench_large_leaf_promote(ctx: &crate::TestContext, h: &mut Harness)
{
    let Some(run) = AlignedRun::split(ctx, WINDOW_BYTES)
    else
    {
        return h.skip(PROMOTE_NAME, "memory_split failed");
    };
    let Some(spinners) = Spinners::start(ctx)
    else
    {
        run.release(ctx);
        return h.skip(PROMOTE_NAME, "cap_create_notification failed");
    };
    let workers = spinners.spawned() as u64;
    for case in PROMOTE_FIRST
    {
        promote_case(ctx, h, &run, case, workers);
    }
    spinners.stop();
    run.release(ctx);
}

/// The first page of [`PROMOTE_VA`]'s window that [`bench_large_leaf_promote`]'s
/// `promote=yes` case maps, the window's first, and its `promote=no` case,
/// the one after it: the timed map completes the window only from the first.
const PROMOTE_FIRST: [(&str, u64); 2] = [("yes", 0), ("no", 1)];

/// The first page of [`bench_large_leaf_promote`]'s timed chunk.
const PROMOTE_TAIL: u64 = WINDOW_PAGES - PROMOTE_CHUNK;

/// Case `promote=promote` of [`bench_large_leaf_promote`] on `run`, whose
/// untimed map covers the window's pages from `first` up to the chunk; it
/// leaves no page of the window mapped.
fn promote_case(
    ctx: &crate::TestContext,
    h: &mut Harness,
    run: &AlignedRun,
    (promote, first): (&str, u64),
    workers: u64,
)
{
    let variant = [("promote", Value::Word(promote))];
    let tail = PROMOTE_TAIL;
    let chunk_va = tail.wrapping_mul(PAGE_SIZE).wrapping_add(PROMOTE_VA);
    let first_va = first.wrapping_mul(PAGE_SIZE).wrapping_add(PROMOTE_VA);
    // SAFETY: the window is a scratch VA (crate docs § Scratch VAs).
    let mut ready = unsafe { run.map(ctx, first_va, first, tail.wrapping_sub(first)) };
    // SAFETY: as above.
    let promoted = ready
        && unsafe { run.map(ctx, chunk_va, tail, PROMOTE_CHUNK) }
        && reads_large(ctx, PROMOTE_VA);
    // SAFETY: as above; the chunk holds no Rust object.
    ready = ready && unsafe { syscall::mem_unmap(ctx.aspace_cap, chunk_va, PROMOTE_CHUNK) }.is_ok();
    let iters = if ready { h.iters() } else { 0 };
    let (mut samples, counters) = h.recorder();
    for _ in 0..iters
    {
        let t0 = counters.read();
        // SAFETY: as above.
        let mapped = unsafe { run.map(ctx, chunk_va, tail, PROMOTE_CHUNK) };
        let t1 = counters.read();
        if !mapped
        {
            break;
        }
        samples.record(t1.since(&t0).cycles);
        // SAFETY: as above.
        if unsafe { syscall::mem_unmap(ctx.aspace_cap, chunk_va, PROMOTE_CHUNK) }.is_err()
        {
            break;
        }
    }
    let summary = samples.summary();
    // SAFETY: as above; no page of the window holds a Rust object.
    if unsafe { syscall::mem_unmap_reclaim(ctx.aspace_cap, PROMOTE_VA, WINDOW_PAGES) }.is_err()
    {
        crate::log("bench  tlb: large_leaf_promote's window did not unmap");
    }
    h.report(
        PROMOTE_NAME,
        &variant,
        summary,
        &[("workers", workers), ("promoted", u64::from(promoted))],
    );
}

/// Scratch VA (crate docs § Scratch VAs) of `tlb_reach_leaf`'s `leaf=2m`
/// mapping, 2 MiB aligned; its pages run up from it, 16 MiB.
const LEAF_REACH_VA: u64 = 0x1_B000_0000;

/// Scratch VA of `tlb_reach_leaf`'s `leaf=4k` mapping, 2 MiB aligned, as
/// many pages from it; it maps the run from its second frame, so no window of
/// it is one large leaf nor one riscv64 64 KiB group, and it uses as many leaf
/// tables as the `leaf=2m` mapping does before its promotions.
const LEAF_REACH_ALIAS_VA: u64 = 0x1_B200_0000;

/// The `pages=` cases of `tlb_reach_leaf`, as [`REACH_PAGES`]'s largest.
const LEAF_REACH_PAGES: [u64; 2] = [1024, 4096];

/// Pages of each `tlb_reach_leaf` mapping, its largest case; the run holds
/// one frame more, for the `leaf=4k` mapping's shift.
const LEAF_REACH_RUN_PAGES: u64 = 4096;

/// The name of [`bench_tlb_reach_leaf`]'s lines.
const LEAF_REACH_NAME: &str = "tlb_reach_leaf";

/// Benchmark `tlb_reach_leaf`: [`bench_tlb_reach`]'s loads over a
/// 2 MiB-aligned run's frames mapped in order at a 2 MiB-aligned VA, so each
/// load reads its own frame, variant `leaf=`: `2m`, the run's first
/// [`LEAF_REACH_RUN_PAGES`] frames, where each 2 MiB window is one large
/// leaf, and `4k`, as many frames from its second, one page off the 2 MiB
/// congruence, where every page is a 4 KiB leaf. The two read frames of the
/// same run at the same offsets in the same order: what differs is the
/// translations' size. Extra `windows`: the windows of the mapping that read
/// as one large leaf ([`reads_large`]).
pub(super) fn bench_tlb_reach_leaf(ctx: &crate::TestContext, h: &mut Harness)
{
    let Some(run) = AlignedRun::split(ctx, (LEAF_REACH_RUN_PAGES + 1) * PAGE_SIZE)
    else
    {
        return h.skip(LEAF_REACH_NAME, "memory_split failed");
    };
    leaf_reach_case::<LEAF_REACH_VA>(ctx, h, &run, ("2m", 0));
    leaf_reach_case::<LEAF_REACH_ALIAS_VA>(ctx, h, &run, ("4k", 1));
    run.release(ctx);
}

/// Case `leaf=leaf` of [`bench_tlb_reach_leaf`]: map `run`'s frames from
/// `first` at the pages from `BASE`, count its large windows, zero the first
/// word of each page, run each `pages=` case, and unmap it.
fn leaf_reach_case<const BASE: u64>(
    ctx: &crate::TestContext,
    h: &mut Harness,
    run: &AlignedRun,
    (leaf, first): (&str, u64),
)
{
    // SAFETY: the pages from BASE are scratch VAs (crate docs § Scratch VAs).
    let mapped = unsafe { run.map(ctx, BASE, first, LEAF_REACH_RUN_PAGES) };
    if mapped
    {
        leaf_reach_measure::<BASE>(ctx, h, leaf);
    }
    // SAFETY: the range is the scratch pages this case mapped, which hold no
    // Rust object.
    if unsafe { syscall::mem_unmap_reclaim(ctx.aspace_cap, BASE, LEAF_REACH_RUN_PAGES) }.is_err()
    {
        crate::log("bench  tlb: tlb_reach_leaf's mapping did not unmap");
    }
    if !mapped
    {
        h.skip(LEAF_REACH_NAME, format_args!("leaf={leaf}: mem_map failed"));
    }
}

/// The measured part of case `leaf=leaf` of [`bench_tlb_reach_leaf`], over
/// the pages mapped from `BASE`.
fn leaf_reach_measure<const BASE: u64>(ctx: &crate::TestContext, h: &mut Harness, leaf: &str)
{
    let windows = (0..LEAF_REACH_RUN_PAGES / WINDOW_PAGES)
        .filter(|&w| reads_large(ctx, w.wrapping_mul(WINDOW_BYTES).wrapping_add(BASE)))
        .count() as u64;
    for i in 0..LEAF_REACH_RUN_PAGES
    {
        // SAFETY: the page was just mapped writable at a scratch VA, where no
        // Rust object lives.
        unsafe { (reach_page::<BASE>(i) as *mut u64).write_volatile(0) };
    }
    for pages in LEAF_REACH_PAGES
    {
        let summary = reach_case::<BASE>(h, pages);
        h.report(
            LEAF_REACH_NAME,
            &[("leaf", Value::Word(leaf)), ("pages", Value::Num(pages))],
            summary,
            &[("accesses", REACH_ACCESSES), ("windows", windows)],
        );
    }
}
