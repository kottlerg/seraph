// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/stop_resume_race.rs

//! Stress: race `sys_thread_stop` against a concurrent `sys_thread_start`
//! (resume) on the same `Running` thread — the `thread_stop` cross-CPU drain
//! liveness invariant.
//!
//! ## The hazard
//!
//! A concurrent `sys_thread_start` that resumes the target out of `Stopped`
//! while `sys_thread_stop`'s cross-CPU drain spins must not wedge the drain;
//! the invariant and its `state == Stopped` re-check are specified in
//! core/kernel/docs/thread-lifecycle-and-sleep.md § `sys_thread_stop` Cross-CPU
//! Stop Protocol (core/kernel/src/syscall/thread.rs `sys_thread_stop`).
//!
//! ## How this exercises it
//!
//! Each cycle pins three children to three distinct CPUs:
//!   * VICTIM spins in pure userspace (no syscalls) so it stays `Running` on
//!     its CPU.
//!   * STOPPER issues `thread_stop(victim)` — opening the cross-CPU drain.
//!   * STARTER issues `thread_start(victim)` — the resume that, when it lands
//!     during the drain, re-dispatches the victim and (without the drain's
//!     `state == Stopped` re-check) wedges the stopper.
//!
//! STOPPER and STARTER are released at the same instant by a shared-memory
//! barrier (the [`RELEASE`] `AtomicU32`), so the resume overlaps the drain.
//! The resume also drives the drain in `sys_thread_start`'s settle loop
//! (`start_under_all_locks`, the #314/#293 drain) on every cycle where the
//! stop commits first, a smoke check of that code.
//!
//! This cell does **not** reproduce the #314/#293 cross-CPU double-dispatch: the
//! resume force-links onto the victim's *own* CPU (`select_target_cpu` returns
//! the hard-affinity / save-window-pinned CPU), and the all-CPU-locks
//! discipline closes the force-link-while-`current` window
//! (core/kernel/docs/thread-lifecycle-and-sleep.md § Lifecycle State Machine).
//! It targets the sibling liveness invariant of the stop drain instead.
//!
//! ## Anti-vacuous guard
//!
//! A run that never armed (victim never `Running`, or a racer never issued)
//! would pass trivially. Each cycle proves the setup: VICTIM signals
//! [`BIT_VICTIM_RUNNING`] only after it is executing, STOPPER/STARTER signal
//! [`BIT_STOPPER_READY`]/[`BIT_STARTER_READY`] before parking on the barrier,
//! and [`BIT_STOP_DONE`]/[`BIT_START_DONE`] after their syscalls return. The
//! controller requires all five every cycle and asserts that every cycle
//! armed. As with `stop_reply_race`, this proves the armable setup, not the
//! exact wedging sub-interleaving — a regression surfaces as a kernel hang
//! (the stopper's `thread_stop` never returns, so `BIT_STOP_DONE` never
//! arrives; the victim CPU keeps running the resumed spinner, so the harness
//! timeout reports the hang), not as a test assertion.
//!
//! ## Pass criterion
//!
//! Needs **≥ 3 CPUs**: the three roles must occupy three distinct cores so the
//! stop is a real cross-CPU drain (stopper ≠ victim) and the resume runs
//! concurrently with it (starter ≠ stopper). With the drain's
//! `state == Stopped` re-check in place the harness boots clean to
//! `[ktest] ALL TESTS PASSED`. Reverting the drain's `state == Stopped`
//! re-check wedges the stopper and the run hangs (the harness timeout reports
//! it; the drain's `sched: spin over 100 ms, site=sys_thread_stop` diagnostic names the
//! target) — raised by the kernel, not by this test.

use core::sync::atomic::{AtomicU32, Ordering};

use syscall::{
    cap_copy, cap_create_notification, cap_delete, notification_send, notification_wait,
    system_info, thread_exit, thread_start, thread_stop,
};
use syscall_abi::{RIGHTS_THREAD_CONTROL, SystemInfoType};

use crate::{ChildStack, TestContext, TestResult, spawn};

/// Stop-vs-resume races to run. 256 gives the drain/resume overlap many chances
/// across the CPU rotation while staying well under a second.
const CYCLES: u32 = 256;

/// Notification NOTIFY right — what a child needs to `notification_send`.
const RIGHTS_SIGNAL: u64 = syscall_abi::RIGHTS_NTF_NOTIFY;

/// Bounded barrier spin: a racer stops waiting after this many iterations even
/// if [`RELEASE`] never flips (defense-in-depth against a lost release — the
/// race still fires, just less synchronised). Large enough that a timer tick
/// preempts the spin long before it is reached on a healthy kernel.
const SPIN_BUDGET: u32 = 8_000_000;

/// VICTIM raises this once it is executing in its spin loop (proves `Running`).
const BIT_VICTIM_RUNNING: u64 = 1 << 0;
/// STOPPER raises this before parking on the barrier.
const BIT_STOPPER_READY: u64 = 1 << 1;
/// STARTER raises this before parking on the barrier.
const BIT_STARTER_READY: u64 = 1 << 2;
/// STOPPER raises this after `thread_stop` returns.
const BIT_STOP_DONE: u64 = 1 << 3;
/// STARTER raises this after `thread_start` returns.
const BIT_START_DONE: u64 = 1 << 4;

/// All three setup witnesses — required before the barrier is released.
const ALL_READY: u64 = BIT_VICTIM_RUNNING | BIT_STOPPER_READY | BIT_STARTER_READY;
/// Both post-release witnesses — required before the cycle is cleaned up.
const ALL_DONE: u64 = BIT_STOP_DONE | BIT_START_DONE;

/// Shared-memory release barrier. Children run in ktest's address space
/// (`ctx.aspace_cap`), so this module static is visible to all three. The
/// controller flips it to 1 to release STOPPER and STARTER at the same instant.
static RELEASE: AtomicU32 = AtomicU32::new(0);

/// A racer's arguments, handed to `stopper_entry` / `starter_entry` by
/// address.
#[derive(Clone, Copy)]
struct RacerArgs
{
    /// The racer's CONTROL copy of the victim's Thread cap.
    victim: u64,
    /// The racer's signal copy of the cycle's `done` notification.
    done: u64,
}

/// Entry [`STOPPER_ARG`] is the stopper's, entry [`STARTER_ARG`] the
/// starter's; each cycle's racers are deleted before the next cycle publishes.
static RACER_ARGS: spawn::ArgBlock<RacerArgs, 2> =
    spawn::ArgBlock::new(RacerArgs { victim: 0, done: 0 });
const STOPPER_ARG: usize = 0;
const STARTER_ARG: usize = 1;

#[expect(
    clippy::too_many_lines,
    reason = "one stress cell's setup, cycle loop, and teardown; the three child starts' `unsafe` \
              wrappers push it past the limit, and splitting would thread each cycle's caps and \
              stacks through helpers"
)]
pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::stop_resume_race: system_info(CpuCount) failed")?;
    // Three roles on three distinct CPUs: the stop must be a cross-CPU drain
    // (stopper ≠ victim) and the resume must run concurrently with it (starter
    // ≠ stopper). On 2 CPUs a role pairing collapses and the drain/resume
    // overlap is lost, so skip.
    if cpus < 3
    {
        crate::log("ktest: stress::stop_resume_race SKIP (need 3+ CPUs)");
        return Ok(());
    }
    let cpu_mod = u32::try_from(cpus).unwrap_or(1).max(1);

    // Anti-vacuous accumulator: every cycle must arm the setup exactly once.
    let mut armed_cycles = 0u32;

    for cycle in 0..CYCLES
    {
        // Distinct for cpus >= 3: offsets 0,1,2 never collide mod n.
        let victim_cpu = super::rotation_slot(cycle, CYCLES, cpu_mod);
        let stop_cpu = victim_cpu
            .saturating_add(1)
            .checked_rem(cpu_mod)
            .ok_or("stress::stop_resume_race: cpu modulus is zero")?;
        let start_cpu = victim_cpu
            .saturating_add(2)
            .checked_rem(cpu_mod)
            .ok_or("stress::stop_resume_race: cpu modulus is zero")?;

        // Arm the barrier closed before the racers can read it.
        RELEASE.store(0, Ordering::Release);

        let done = cap_create_notification(ctx.memory_base)
            .map_err(|_| "stress::stop_resume_race: cap_create_notification failed")?;

        // ── VICTIM: spin Running on victim_cpu; signal on done. ──────────────
        let mut victim =
            spawn::new_child(ctx).map_err(|_| "stress::stop_resume_race: spawn victim failed")?;
        let victim_done = cap_copy(done, victim.cs, RIGHTS_SIGNAL)
            .map_err(|_| "stress::stop_resume_race: cap_copy victim done failed")?;
        // SAFETY: stack index 0 is the victim's; sequential cycles never alias
        // (victim.delete_thread() drains the spinner before the next cycle).
        // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
        let victim_stack =
            unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), 0) }?;
        // SAFETY: the stack is `super::STRESS_STACKS[0]`, this test's own `ChildStack`,
        // on which no other live thread runs (`ChildStack`'s rule).
        unsafe {
            spawn::configure_and_start_pinned(
                &victim,
                victim_entry,
                victim_stack,
                victim_done,
                victim_cpu,
            )
        }
        .map_err(|_| "stress::stop_resume_race: start victim failed")?;

        // ── STOPPER: CONTROL on victim + signal on done; pinned stop_cpu. ────
        let mut stopper =
            spawn::new_child(ctx).map_err(|_| "stress::stop_resume_race: spawn stopper failed")?;
        let stopper_victim = cap_copy(victim.th, stopper.cs, RIGHTS_THREAD_CONTROL)
            .map_err(|_| "stress::stop_resume_race: cap_copy stopper victim failed")?;
        let stopper_done = cap_copy(done, stopper.cs, RIGHTS_SIGNAL)
            .map_err(|_| "stress::stop_resume_race: cap_copy stopper done failed")?;
        // SAFETY: entry STOPPER_ARG < 2; the previous cycle's stopper was
        // deleted before this cycle began.
        let stopper_arg = unsafe {
            RACER_ARGS.publish(
                STOPPER_ARG,
                RacerArgs {
                    victim: stopper_victim,
                    done: stopper_done,
                },
            )
        };
        // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
        let stopper_stack =
            unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), 1) }?;
        // SAFETY: the stack is `super::STRESS_STACKS[1]`, this test's own `ChildStack`,
        // on which no other live thread runs (`ChildStack`'s rule).
        unsafe {
            spawn::configure_and_start_pinned(
                &stopper,
                stopper_entry,
                stopper_stack,
                stopper_arg,
                stop_cpu,
            )
        }
        .map_err(|_| "stress::stop_resume_race: start stopper failed")?;

        // ── STARTER: CONTROL on victim + signal on done; pinned start_cpu. ───
        let mut starter =
            spawn::new_child(ctx).map_err(|_| "stress::stop_resume_race: spawn starter failed")?;
        let starter_victim = cap_copy(victim.th, starter.cs, RIGHTS_THREAD_CONTROL)
            .map_err(|_| "stress::stop_resume_race: cap_copy starter victim failed")?;
        let starter_done = cap_copy(done, starter.cs, RIGHTS_SIGNAL)
            .map_err(|_| "stress::stop_resume_race: cap_copy starter done failed")?;
        // SAFETY: entry STARTER_ARG < 2; the previous cycle's starter was
        // deleted before this cycle began.
        let starter_arg = unsafe {
            RACER_ARGS.publish(
                STARTER_ARG,
                RacerArgs {
                    victim: starter_victim,
                    done: starter_done,
                },
            )
        };
        // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
        let starter_stack =
            unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), 2) }?;
        // SAFETY: the stack is `super::STRESS_STACKS[2]`, this test's own `ChildStack`,
        // on which no other live thread runs (`ChildStack`'s rule).
        unsafe {
            spawn::configure_and_start_pinned(
                &starter,
                starter_entry,
                starter_stack,
                starter_arg,
                start_cpu,
            )
        }
        .map_err(|_| "stress::stop_resume_race: start starter failed")?;

        // Wait until the victim is Running and both racers are parked on the
        // barrier — the armable setup. Notification sends coalesce (OR), so one
        // accumulator collects all three witnesses.
        let mut acc = 0u64;
        crate::tally::await_all(
            done,
            &mut acc,
            ALL_READY,
            "stress::stop_resume_race: victim and racers never all reported ready",
        )?;
        armed_cycles = armed_cycles.saturating_add(1);

        // Fire both racers at the same instant. Do NOT yield here — that would
        // narrow the stop-drain / resume overlap.
        RELEASE.store(1, Ordering::Release);

        // Wait for both racing syscalls to return. If a regression wedges the
        // stopper's thread_stop drain, BIT_STOP_DONE never arrives and the run
        // hangs (the harness timeout reports it) — the FAIL signal.
        while acc & ALL_DONE != ALL_DONE
        {
            let bits = notification_wait(done)
                .map_err(|_| "stress::stop_resume_race: notification_wait(done) failed")?;
            acc |= bits;
        }

        // ── Per-cycle cleanup (order is load-bearing). ───────────────────────
        //
        // The victim Thread object has three refs (victim.th + the two CONTROL
        // copies in the racer CSpaces); it drains only when the LAST is
        // deleted. Reap the racer threads first (th before cs, the spawn
        // convention), then drop both racer CSpaces (releasing the two copies),
        // then victim.th — the last ref. Its dealloc commits the terminal
        // Exited state (which no concurrent start can resume), so the drain
        // deschedules the spinner and completes before the next cycle reuses its
        // stack.
        stopper
            .delete_thread()
            .map_err(|_| "stress::stop_resume_race: cap_delete stopper th failed")?;
        starter
            .delete_thread()
            .map_err(|_| "stress::stop_resume_race: cap_delete starter th failed")?;
        stopper
            .delete_cspace()
            .map_err(|_| "stress::stop_resume_race: cap_delete stopper cs failed")?;
        starter
            .delete_cspace()
            .map_err(|_| "stress::stop_resume_race: cap_delete starter cs failed")?;
        victim
            .delete_thread()
            .map_err(|_| "stress::stop_resume_race: cap_delete victim th failed")?;
        victim
            .delete_cspace()
            .map_err(|_| "stress::stop_resume_race: cap_delete victim cs failed")?;
        cap_delete(done).map_err(|_| "stress::stop_resume_race: cap_delete done failed")?;
    }

    // Non-vacuous: the setup armed on every cycle, so a clean boot reflects the
    // stop-vs-resume drain path actually executing, not a setup that no-op'd.
    if armed_cycles != CYCLES
    {
        return Err("stress::stop_resume_race: race never armed on some cycle");
    }

    Ok(())
}

// ── Child entries ─────────────────────────────────────────────────────────

/// VICTIM: announce `Running`, then spin in pure userspace forever. No
/// syscalls after the signal, so it stays `current` on its CPU until a stop
/// drains it or the controller `cap_delete`s it.
extern "C" fn victim_entry(arg: u64) -> !
{
    let done = arg;
    notification_send(done, BIT_VICTIM_RUNNING).ok();
    loop
    {
        core::hint::spin_loop();
    }
}

/// STOPPER: park on the barrier, then `thread_stop(victim)` while the victim is
/// `Running` on another CPU — opening the cross-CPU drain the resume races.
extern "C" fn stopper_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the `RACER_ARGS.publish` value for this stopper; the
    // entry is not rewritten while the stopper lives.
    let RacerArgs { victim, done } = unsafe { spawn::child_args(arg) };
    notification_send(done, BIT_STOPPER_READY).ok();
    wait_for_release();
    let _ = thread_stop(victim);
    notification_send(done, BIT_STOP_DONE).ok();
    thread_exit()
}

/// STARTER: park on the barrier, then `thread_start(victim)` concurrently with
/// STOPPER — the resume that re-dispatches the victim mid-drain.
extern "C" fn starter_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the `RACER_ARGS.publish` value for this starter; the
    // entry is not rewritten while the starter lives.
    let RacerArgs { victim, done } = unsafe { spawn::child_args(arg) };
    notification_send(done, BIT_STARTER_READY).ok();
    wait_for_release();
    let _ = thread_start(victim);
    notification_send(done, BIT_START_DONE).ok();
    thread_exit()
}

/// Spin on the shared barrier until the controller releases it. Bounded by
/// [`SPIN_BUDGET`] so a lost release cannot hang the harness.
fn wait_for_release()
{
    let mut spins = 0u32;
    while RELEASE.load(Ordering::Acquire) == 0
    {
        if spins >= SPIN_BUDGET
        {
            break;
        }
        spins = spins.saturating_add(1);
        core::hint::spin_loop();
    }
}
