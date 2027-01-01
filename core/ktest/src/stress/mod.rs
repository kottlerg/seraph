// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/mod.rs

//! Tier S — Stress and torture tests. The file layout (one file per race or
//! resource invariant), when the tier runs, and the CPU minimums cells skip
//! below are specified in `core/ktest/README.md` § Source Layout and § Tier S.
//!
//! Each stress test uses [`run_integration_test!`](crate::run_integration_test)
//! for logging and PASS/FAIL counting.

mod affinity_park_handoff;
mod affinity_swap_handoff;
mod anchored_create_revoked;
mod aspace_harvest_race;
mod cancel_contended_source;
mod cap_delete_reply_wake;
mod cap_delete_running;
mod cap_revoke_under_use;
mod cap_tree_deep;
mod concurrent_event_producers;
mod concurrent_ipc;
mod concurrent_map_unmap;
mod concurrent_notification;
mod configure_start_race;
mod copy_source_delete;
mod cpu_watch;
mod cspace_recycle;
mod cspace_registry_arena;
mod double_enqueue_storm;
mod event_queue_fill_drain;
mod event_try_recv_post_race;
mod failed_create_kill;
mod fault_bind_race;
mod fpu_migration_churn;
mod hold_wake_race;
mod idle_wake_race;
mod irq_route_delete_race;
mod lifecycle_storm;
mod load_balance_handoff_steal;
mod log_signal_rebind;
mod merge_tail_create;
pub(crate) mod msg_inject_delete_race;
mod mutual_hold;
mod priority_dealloc_race;
mod receive_cap_race;
mod recv_thread_delete_call;
mod reply_caller_delete;
mod reply_pair_delete;
mod retype_concurrent;
mod revoke_against_derivers;
mod sleep_list_wide;
mod sleep_shootdown;
mod stack_depth;
mod thread_cap_delete_under_use;
mod thread_churn;
mod thread_mutual_delete;
mod timed_expiry_contended;
mod timed_out_waiters_passed;
mod timed_wait_reuse;
mod timed_wait_source_delete;
mod timed_waiter_thread_delete;
mod upcall_park_race;
mod wait_set_member_teardown;
mod wait_set_park_race;
mod waiter_claimed_delete;
mod waiter_source_delete;

use syscall::{system_info, thread_sleep};
use syscall_abi::SystemInfoType;

use crate::{ChildStack, TestContext, TestResult, run_integration_test};

/// Number of shared child stacks, and so the maximum children a stress cell
/// runs on [`STRESS_STACKS`] stacks at once.
/// `sleep_list_wide` carries its own 256 × 4 KiB child stacks, each above its
/// 16 KiB guard (256 × 20 KiB = 5 MiB more BSS), so it runs 256 concurrent
/// children, past this cap; `lifecycle_storm` and `sleep_shootdown` carry their own
/// guarded stacks for up to 128 CPUs.
///
/// 64 matches the width of the `u64` notification bitmask used by tests that
/// allocate one bit per worker (`concurrent_notification`, `retype_concurrent`,
/// `cap_revoke_under_use`). Bumping past 64 requires refactoring those
/// tests to use an atomic-counter ledger instead of one bit per worker.
/// 64 × 32 KiB `ChildStack` (16 KiB of stack and its 16 KiB guard) = 2 MiB
/// BSS — fits comfortably in ktest's segment caps.
const MAX_STRESS_THREADS: usize = 64;

/// Shared child stacks for stress tests. Tests run sequentially so stacks
/// are never aliased.
// Only accessed by one stress test at a time (sequential execution).
// Each test uses distinct indices.
static mut STRESS_STACKS: [ChildStack; MAX_STRESS_THREADS] = [ChildStack::ZERO; MAX_STRESS_THREADS];

/// Bound on the held rounds a cell runs after its fixed rounds while the
/// race one of its checks requires has not armed: rounds in which the
/// helper's action lands while the helper is known to be running, so the
/// check needs the host to run the helper's CPU in time in one of them
/// rather than in the fixed rounds (`core/ktest/README.md` § Tier S, the
/// `MAX_EXTRA_ROUNDS` knob).
const MAX_EXTRA_ROUNDS: u32 = 1000;

/// Polls [`await_within`] makes busily before it polls in 1 ms sleeps.
const BUSY_POLLS: u32 = 100_000;

/// Poll `done` until it holds, for at most `bound_us` microseconds on the
/// `ElapsedUs` clock. The first [`BUSY_POLLS`] polls are busy, so a helper
/// already running is seen at once; later ones sleep 1 ms, so a helper that
/// shares the caller's CPU can run. Returns whether `done` held in time; a
/// clock read that fails, at the start or at a poll, is the wait's own
/// failure, so a clock the wait cannot read never leaves it unbounded.
fn await_within(bound_us: u64, mut done: impl FnMut() -> bool) -> Result<bool, &'static str>
{
    let start = elapsed_us()?;
    let mut polls = 0u32;
    while !done()
    {
        if elapsed_us()?.saturating_sub(start) > bound_us
        {
            return Ok(false);
        }
        if polls < BUSY_POLLS
        {
            polls = polls.saturating_add(1);
            core::hint::spin_loop();
        }
        else
        {
            let _ = thread_sleep(1);
        }
    }
    Ok(true)
}

/// Like [`await_within`], but a wait that times out fails with `message`.
fn require_within(bound_us: u64, message: &'static str, done: impl FnMut() -> bool) -> TestResult
{
    if await_within(bound_us, done)?
    {
        Ok(())
    }
    else
    {
        Err(message)
    }
}

/// Microseconds since boot; the clock [`await_within`] is bounded on.
fn elapsed_us() -> Result<u64, &'static str>
{
    system_info(SystemInfoType::ElapsedUs as u64)
        .map_err(|_| "stress: system_info(ElapsedUs) failed")
}

/// The placement slot of `cycle`, out of `cycles`, for a cell that rotates
/// its pinned children over `span` CPUs: with `cycles < span` the cycles'
/// slots are spaced evenly over the whole span (`cycle * span / cycles`), so
/// a cell whose count is below the width still places children up to its
/// highest CPU indices; with `cycles >= span` it is `cycle % span`.
fn rotation_slot(cycle: u32, cycles: u32, span: u32) -> u32
{
    let span = span.max(1);
    let slot = if cycles < span
    {
        // The product of two u32 values fits a u64, so it never saturates.
        u64::from(cycle)
            .saturating_mul(u64::from(span))
            .checked_div(u64::from(cycles.max(1)))
            .and_then(|spaced| spaced.checked_rem(u64::from(span)))
            .unwrap_or(0)
    }
    else
    {
        u64::from(cycle.checked_rem(span).unwrap_or(0))
    };
    // slot < span, a u32.
    u32::try_from(slot).unwrap_or(0)
}

/// Run all stress tests.
#[expect(
    clippy::large_stack_frames,
    clippy::too_many_lines,
    reason = "one `run_integration_test!` line per cell runs the dispatch past the line limit; \
              no large local: the estimate sums the temporaries of its `run_integration_test!` \
              expansions (the logged names, the closure passed to `run_isolated` and its \
              `TestResult`, about 220 B each), and the compiled frame is under 1 KiB; on init's 16 \
              KiB stack"
)]
pub fn run_all(ctx: &TestContext)
{
    run_integration_test!("stress::cap_tree_deep", cap_tree_deep::run(ctx));
    run_integration_test!("stress::cspace_recycle", cspace_recycle::run(ctx));
    run_integration_test!(
        "stress::cspace_registry_arena",
        cspace_registry_arena::run(ctx)
    );
    run_integration_test!("stress::copy_source_delete", copy_source_delete::run(ctx));
    run_integration_test!("stress::merge_tail_create", merge_tail_create::run(ctx));
    run_integration_test!(
        "stress::anchored_create_revoked",
        anchored_create_revoked::run(ctx)
    );
    run_integration_test!("stress::failed_create_kill", failed_create_kill::run(ctx));
    run_integration_test!(
        "stress::event_queue_fill_drain",
        event_queue_fill_drain::run(ctx)
    );
    run_integration_test!("stress::idle_wake_race", idle_wake_race::run(ctx));
    run_integration_test!("stress::thread_churn", thread_churn::run(ctx));
    run_integration_test!("stress::cap_delete_running", cap_delete_running::run(ctx));
    run_integration_test!(
        "stress::cap_delete_reply_wake",
        cap_delete_reply_wake::run(ctx)
    );
    run_integration_test!(
        "stress::priority_dealloc_race",
        priority_dealloc_race::run(ctx)
    );
    run_integration_test!(
        "stress::configure_start_race",
        configure_start_race::run(ctx)
    );
    run_integration_test!("stress::sleep_list_wide", sleep_list_wide::run(ctx));
    run_integration_test!("stress::cpu_watch", cpu_watch::run(ctx));
    run_integration_test!("stress::upcall_park_race", upcall_park_race::run(ctx));
    run_integration_test!("stress::fault_bind_race", fault_bind_race::run(ctx));
    run_irq(ctx);
    run_integration_test!(
        "stress::waiter_claimed_delete",
        waiter_claimed_delete::run(ctx)
    );
    run_integration_test!(
        "stress::waiter_source_delete",
        waiter_source_delete::run(ctx)
    );
    run_integration_test!(
        "stress::cancel_contended_source",
        cancel_contended_source::run(ctx)
    );
    run_integration_test!("stress::hold_wake_race", hold_wake_race::run(ctx));
    run_integration_test!("stress::mutual_hold", mutual_hold::run(ctx));
    run_integration_test!("stress::reply_caller_delete", reply_caller_delete::run(ctx));
    run_integration_test!("stress::reply_pair_delete", reply_pair_delete::run(ctx));
    run_integration_test!(
        "stress::recv_thread_delete_call",
        recv_thread_delete_call::run(ctx)
    );
    run_integration_test!("stress::receive_cap_race", receive_cap_race::run(ctx));
    run_integration_test!(
        "stress::thread_cap_delete_under_use",
        thread_cap_delete_under_use::run(ctx)
    );
    run_integration_test!(
        "stress::thread_mutual_delete",
        thread_mutual_delete::run(ctx)
    );
    run_integration_test!("stress::lifecycle_storm", lifecycle_storm::run(ctx));
    run_integration_test!("stress::sleep_shootdown", sleep_shootdown::run(ctx));
    run_integration_test!(
        "stress::timed_wait_source_delete",
        timed_wait_source_delete::run(ctx)
    );
    run_integration_test!(
        "stress::timed_waiter_thread_delete",
        timed_waiter_thread_delete::run(ctx)
    );
    run_integration_test!(
        "stress::wait_set_member_teardown",
        wait_set_member_teardown::run(ctx)
    );
    run_integration_test!("stress::wait_set_park_race", wait_set_park_race::run(ctx));
    run_integration_test!("stress::timed_wait_reuse", timed_wait_reuse::run(ctx));
    run_integration_test!(
        "stress::timed_expiry_contended",
        timed_expiry_contended::run(ctx)
    );
    run_integration_test!(
        "stress::timed_out_waiters_passed",
        timed_out_waiters_passed::run(ctx)
    );
    run_integration_test!("stress::log_signal_rebind", log_signal_rebind::run(ctx));
    run_integration_test!(
        "stress::double_enqueue_storm",
        double_enqueue_storm::run(ctx)
    );
    run_integration_test!(
        "stress::affinity_swap_handoff",
        affinity_swap_handoff::run(ctx)
    );
    run_integration_test!(
        "stress::affinity_park_handoff",
        affinity_park_handoff::run(ctx)
    );
    run_integration_test!(
        "stress::event_try_recv_post_race",
        event_try_recv_post_race::run(ctx)
    );
    run_integration_test!(
        "stress::load_balance_handoff_steal",
        load_balance_handoff_steal::run(ctx)
    );
    run_integration_test!(
        "stress::concurrent_notification",
        concurrent_notification::run(ctx)
    );
    run_integration_test!("stress::concurrent_ipc", concurrent_ipc::run(ctx));
    run_integration_test!(
        "stress::cap_revoke_under_use",
        cap_revoke_under_use::run(ctx)
    );
    run_integration_test!(
        "stress::revoke_against_derivers",
        revoke_against_derivers::run(ctx)
    );
    run_integration_test!(
        "stress::concurrent_map_unmap",
        concurrent_map_unmap::run(ctx)
    );
    run_integration_test!("stress::aspace_harvest_race", aspace_harvest_race::run(ctx));
    run_integration_test!("stress::retype_concurrent", retype_concurrent::run(ctx));
    run_integration_test!("stress::fpu_migration_churn", fpu_migration_churn::run(ctx));
    run_integration_test!(
        "stress::concurrent_event_producers",
        concurrent_event_producers::run(ctx)
    );
    // Last: reports the kernel stacks' deepest use after every other cell.
    run_integration_test!("stress::stack_depth", stack_depth::run(ctx));
}

/// The device-interrupt cells: a wired line's binding changes, then a
/// message-signaled target's free, each raced against deliveries.
fn run_irq(ctx: &TestContext)
{
    run_integration_test!(
        "stress::irq_route_delete_race",
        irq_route_delete_race::run(ctx)
    );
    // Registered only where a user-mode write raises a message
    // (`crate::arch::MSG_INJECTABLE`); elsewhere the `core/kernel/src/irq.rs`
    // host interleaving tests cover the race.
    if crate::arch::MSG_INJECTABLE
    {
        run_integration_test!(
            "stress::msg_inject_delete_race",
            msg_inject_delete_race::run(ctx)
        );
    }
}
