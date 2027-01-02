// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/mod.rs

//! Tier 2 — cross-subsystem integration tests. The file layout (one file per
//! scenario) and each file's scenario are specified in `core/ktest/README.md`
//! § Source Layout and § Tier 2; [`run_all`] dispatches them.
//!
//! Architecture-only scenarios live behind `crate::arch` (`run_integration`),
//! and the scenarios here reach their per-arch helpers and constants (for
//! example `crate::arch::fpu`, `crate::arch::IP_OFFSET`) through it.

pub mod affinity_lent_turn_latency;
pub mod arena_reclaim;
pub mod aspace_exit_notification;
pub mod aspace_fault_notification_late_bind;
pub mod aspace_fault_notification_once;
pub mod aspace_harvest_no_fault;
pub mod aspace_hold;
pub mod async_wake_placement;
pub mod busy_cpu_placement;
pub mod cap_delegation_chain;
pub mod cap_generation_stale_handle;
pub mod cap_generation_wide;
pub mod cap_move_into_fresh_cspace_then_ipc;
pub mod cap_transfer;
pub mod cap_transfer_large;
pub mod child_stack_guard;
pub mod cpu_stop_restart;
pub mod cross_cspace_revoke_no_alias;
pub mod cspace_nested_teardown;
pub mod cspace_waiters_teardown;
pub mod death_notification_late_bind;
pub mod death_observer_outlives_queue_caps;
pub mod delete_continued;
pub mod destroyed_source_interrupts;
pub mod device_buffer;
pub mod direct_switch_order;
pub mod endpoint_no_receiver;
pub mod fair_share_progress;
pub mod fair_wake_behind_callers;
pub mod fault_class_bindings;
pub mod fault_debug;
pub mod fault_exception_no_handler_kills;
pub mod fault_exception_redirect;
pub mod fault_forward;
pub mod fault_handler_declines_kills;
pub mod fault_handler_rebind;
pub mod fault_kills_thread;
pub mod fault_pager_roundtrip;
pub mod fault_redirect;
pub mod fault_reply_placement;
pub mod fault_resume_modifies_pc;
pub mod fault_syscall_buffer;
pub mod fpu_survives_ipc_call;
pub mod freed_object_bytes_zeroed;
pub mod handoff_pair_progress;
pub mod idle_past_watchdog_threshold;
pub mod idle_pull_starved_ready;
pub mod idle_push_backlog;
pub mod idle_tick_stops;
pub mod ipc_receiver_order;
pub mod irq_preserves_user_regs;
pub mod irq_shared_line;
pub mod mapping_call_delivery;
pub mod mem_map_retyped_refused;
pub mod mem_unmap_preempt;
pub mod memory_lifecycle;
pub mod memory_zero_held;
pub mod memory_zero_preempt;
pub mod mmio_buried_delete;
pub mod mmio_mappings_bounded;
pub mod mmio_revoke_unmaps;
pub mod multi_caller_ipc_fifo;
pub mod numa_topology;
pub mod numa_wake_placement;
pub mod park_interrupted_upcall;
pub mod pinned_reply_passes;
pub mod pmu;
pub mod priority_preemption;
pub mod pulled_server_keeps_pass;
pub mod queued_waiters_fifo;
pub mod range_copy_lineage;
pub mod read_regs_blocked_syscall;
pub mod receive_cap_gone;
pub mod receive_wakes;
pub mod reply_binding_displaced;
pub mod reply_recv_placement;
pub mod return_work;
pub mod retype_over_mapped_refused;
pub mod retype_reclaim;
pub mod rt_push_waiting;
pub mod rt_reply_pull;
pub mod rt_wake_placement;
pub mod rt_wake_preempt;
pub mod run_limit;
pub mod shared_memory_two_aspaces;
pub mod smt_siblings;
pub mod sync_ipc_placement;
pub mod system_sleep;
pub mod thread_ext_regs;
pub mod thread_lifecycle;
pub mod thread_list_pages;
pub mod thread_memory;
pub mod thread_placement;
pub mod thread_upcall;
pub mod timed_sleep_each_cpu;
pub mod tlb_coherency;
pub mod tlb_widen_retry;
pub mod user_mode_controls;
pub mod user_span;
pub mod varstore_isolation;
pub mod wait_concurrency;
pub mod write_regs_blocked_syscall;

use crate::TestContext;
use crate::run_integration_test;

/// Run all Tier 2 integration tests.
///
/// To add a new scenario: implement it in a new file in this directory, declare
/// it with `pub mod` above, then add a `run_integration_test!` call here.
#[expect(
    clippy::too_many_lines,
    reason = "run_all is a flat dispatch table; splitting it adds no clarity"
)]
#[expect(
    clippy::large_stack_frames,
    reason = "no large local: the estimate sums the temporaries of its `run_integration_test!` \
              expansions (the logged names, the closure passed to `run_isolated` and its \
              `TestResult`, about 220 B each), and the compiled frame is under 1 KiB; on init's 16 \
              KiB stack"
)]
pub fn run_all(ctx: &TestContext)
{
    run_integration_test!("integration::thread_lifecycle", thread_lifecycle::run(ctx));
    run_integration_test!(
        "integration::death_notification_late_bind",
        death_notification_late_bind::run(ctx)
    );
    run_integration_test!(
        "integration::aspace_fault_notification_late_bind",
        aspace_fault_notification_late_bind::run(ctx)
    );
    run_integration_test!(
        "integration::aspace_fault_notification_once",
        aspace_fault_notification_once::run(ctx)
    );
    run_integration_test!(
        "integration::aspace_exit_notification",
        aspace_exit_notification::run(ctx)
    );
    run_integration_test!("integration::aspace_hold", aspace_hold::run(ctx));
    run_integration_test!(
        "integration::death_observer_outlives_queue_caps",
        death_observer_outlives_queue_caps::run(ctx)
    );
    run_integration_test!("integration::cap_transfer", cap_transfer::run(ctx));
    run_integration_test!(
        "integration::cap_transfer_large",
        cap_transfer_large::run(ctx)
    );
    run_integration_test!("integration::wait_concurrency", wait_concurrency::run(ctx));
    run_integration_test!("integration::memory_lifecycle", memory_lifecycle::run(ctx));
    run_integration_test!(
        "integration::multi_caller_ipc_fifo",
        multi_caller_ipc_fifo::run(ctx)
    );
    run_integration_test!(
        "integration::park_interrupted_upcall",
        park_interrupted_upcall::run(ctx)
    );
    run_integration_test!(
        "integration::reply_binding_displaced",
        reply_binding_displaced::run(ctx)
    );
    run_integration_test!(
        "integration::destroyed_source_interrupts",
        destroyed_source_interrupts::run(ctx)
    );
    run_integration_test!(
        "integration::endpoint_no_receiver",
        endpoint_no_receiver::run(ctx)
    );
    run_integration_test!("integration::receive_cap_gone", receive_cap_gone::run(ctx));
    run_integration_test!(
        "integration::receive_wakes::revoke",
        receive_wakes::run(ctx, receive_wakes::Way::Revoke)
    );
    run_integration_test!(
        "integration::receive_wakes::move",
        receive_wakes::run(ctx, receive_wakes::Way::Move)
    );
    run_integration_test!(
        "integration::receive_wakes::call",
        receive_wakes::run(ctx, receive_wakes::Way::Call)
    );
    run_integration_test!(
        "integration::queued_waiters_fifo",
        queued_waiters_fifo::run(ctx)
    );
    run_integration_test!(
        "integration::cap_delegation_chain",
        cap_delegation_chain::run(ctx)
    );
    crate::arch::run_integration(ctx);
    run_integration_test!(
        "integration::varstore_isolation",
        varstore_isolation::run(ctx)
    );
    run_integration_test!("integration::tlb_coherency", tlb_coherency::run(ctx));
    run_integration_test!("integration::retype_reclaim", retype_reclaim::run(ctx));
    run_integration_test!(
        "integration::cspace_nested_teardown",
        cspace_nested_teardown::run(ctx)
    );
    run_integration_test!(
        "integration::cspace_waiters_teardown",
        cspace_waiters_teardown::run(ctx)
    );
    run_integration_test!(
        "integration::delete_continued::gives_way_cspace",
        delete_continued::gives_way(ctx, delete_continued::CSPACE)
    );
    run_integration_test!(
        "integration::delete_continued::gives_way_thread",
        delete_continued::gives_way(ctx, delete_continued::THREAD)
    );
    run_integration_test!(
        "integration::delete_continued::thread_ends_cspace",
        delete_continued::thread_ends(ctx, delete_continued::CSPACE)
    );
    run_integration_test!(
        "integration::delete_continued::thread_ends_thread",
        delete_continued::thread_ends(ctx, delete_continued::THREAD)
    );
    run_integration_test!(
        "integration::delete_continued::another_delete_cspace",
        delete_continued::another_delete(ctx, delete_continued::CSPACE, delete_continued::THREAD)
    );
    run_integration_test!(
        "integration::delete_continued::another_delete_thread",
        delete_continued::another_delete(ctx, delete_continued::THREAD, delete_continued::THREAD)
    );
    run_integration_test!(
        "integration::delete_continued::another_delete_mixed",
        delete_continued::another_delete(ctx, delete_continued::THREAD, delete_continued::CSPACE)
    );
    run_integration_test!(
        "integration::delete_continued::woken_at_its_steps_cspace",
        delete_continued::woken_at_its_steps(ctx, delete_continued::CSPACE)
    );
    run_integration_test!(
        "integration::delete_continued::woken_at_its_steps_thread",
        delete_continued::woken_at_its_steps(ctx, delete_continued::THREAD)
    );
    run_integration_test!(
        "integration::delete_continued::callers_end",
        delete_continued::callers_end(ctx)
    );
    run_integration_test!(
        "integration::mem_map_retyped_refused",
        mem_map_retyped_refused::run(ctx)
    );
    run_integration_test!(
        "integration::freed_object_bytes_zeroed",
        freed_object_bytes_zeroed::run(ctx)
    );
    run_integration_test!(
        "integration::retype_over_mapped_refused",
        retype_over_mapped_refused::run(ctx)
    );
    run_integration_test!(
        "integration::mmio_revoke_unmaps",
        mmio_revoke_unmaps::run(ctx)
    );
    run_integration_test!(
        "integration::mmio_mappings_bounded",
        mmio_mappings_bounded::run(ctx)
    );
    run_integration_test!(
        "integration::mmio_buried_delete",
        mmio_buried_delete::run(ctx)
    );
    run_integration_test!(
        "integration::range_copy_lineage",
        range_copy_lineage::run(ctx)
    );
    run_integration_test!("integration::arena_reclaim", arena_reclaim::run(ctx));
    run_integration_test!("integration::irq_shared_line", irq_shared_line::run(ctx));
    run_integration_test!(
        "integration::priority_preemption",
        priority_preemption::run(ctx)
    );
    run_integration_test!("integration::rt_wake_preempt", rt_wake_preempt::run(ctx));
    run_integration_test!(
        "integration::memory_zero_preempt",
        memory_zero_preempt::run(ctx)
    );
    run_integration_test!("integration::memory_zero_held", memory_zero_held::run(ctx));
    run_integration_test!(
        "integration::mem_unmap_preempt",
        mem_unmap_preempt::run(ctx)
    );
    run_integration_test!(
        "integration::mapping_call_delivery_run_limit",
        mapping_call_delivery::run_limit(ctx)
    );
    run_integration_test!(
        "integration::mapping_call_delivery_upcall",
        mapping_call_delivery::upcall(ctx)
    );
    run_integration_test!(
        "integration::rt_wake_placement",
        rt_wake_placement::run(ctx)
    );
    run_integration_test!(
        "integration::fair_share_progress",
        fair_share_progress::run(ctx)
    );
    run_integration_test!(
        "integration::fair_wake_behind_callers",
        fair_wake_behind_callers::run(ctx)
    );
    run_integration_test!(
        "integration::handoff_pair_progress",
        handoff_pair_progress::run(ctx)
    );
    run_integration_test!(
        "integration::pinned_reply_passes",
        pinned_reply_passes::run(ctx)
    );
    run_integration_test!(
        "integration::pulled_server_keeps_pass",
        pulled_server_keeps_pass::run(ctx)
    );
    run_integration_test!(
        "integration::direct_switch_order",
        direct_switch_order::run(ctx)
    );
    run_integration_test!(
        "integration::idle_pull_starved_ready",
        idle_pull_starved_ready::run(ctx)
    );
    run_integration_test!(
        "integration::idle_push_backlog",
        idle_push_backlog::run(ctx)
    );
    run_integration_test!("integration::rt_push_waiting", rt_push_waiting::run(ctx));
    run_integration_test!("integration::smt_siblings", smt_siblings::run(ctx));
    run_integration_test!("integration::numa_topology", numa_topology::run(ctx));
    run_integration_test!(
        "integration::busy_cpu_placement",
        busy_cpu_placement::run(ctx)
    );
    run_integration_test!(
        "integration::async_wake_placement",
        async_wake_placement::run(ctx)
    );
    run_integration_test!(
        "integration::numa_wake_placement",
        numa_wake_placement::run(ctx)
    );
    run_integration_test!("integration::thread_placement", thread_placement::run(ctx));
    run_integration_test!(
        "integration::sync_ipc_placement",
        sync_ipc_placement::run(ctx)
    );
    run_integration_test!(
        "integration::reply_recv_placement",
        reply_recv_placement::run(ctx)
    );
    run_integration_test!(
        "integration::fault_reply_placement",
        fault_reply_placement::run(ctx)
    );
    run_integration_test!("integration::rt_reply_pull", rt_reply_pull::run(ctx));
    run_integration_test!(
        "integration::affinity_lent_turn_latency",
        affinity_lent_turn_latency::run(ctx)
    );
    run_integration_test!(
        "integration::ipc_receiver_order",
        ipc_receiver_order::run(ctx)
    );
    run_integration_test!(
        "integration::shared_memory_two_aspaces",
        shared_memory_two_aspaces::run(ctx)
    );
    run_integration_test!(
        "integration::cap_move_into_fresh_cspace_then_ipc",
        cap_move_into_fresh_cspace_then_ipc::run(ctx)
    );
    run_integration_test!(
        "integration::cross_cspace_revoke_no_alias",
        cross_cspace_revoke_no_alias::run(ctx)
    );
    run_integration_test!(
        "integration::cap_generation_stale_handle",
        cap_generation_stale_handle::run(ctx)
    );
    run_integration_test!(
        "integration::cap_generation_wide",
        cap_generation_wide::run(ctx)
    );
    run_integration_test!(
        "integration::fpu_survives_ipc_call",
        fpu_survives_ipc_call::run(ctx)
    );
    run_integration_test!(
        "integration::fault_kills_thread",
        fault_kills_thread::run(ctx)
    );
    run_integration_test!(
        "integration::child_stack_guard",
        child_stack_guard::run(ctx)
    );
    run_integration_test!(
        "integration::fault_pager_roundtrip",
        fault_pager_roundtrip::run(ctx)
    );
    run_integration_test!(
        "integration::fault_resume_modifies_pc",
        fault_resume_modifies_pc::run(ctx)
    );
    run_integration_test!(
        "integration::fault_handler_declines_kills",
        fault_handler_declines_kills::run(ctx)
    );
    run_integration_test!("integration::run_limit", run_limit::run(ctx));
    run_integration_test!("integration::fault_forward", fault_forward::run(ctx));
    run_integration_test!("integration::fault_redirect", fault_redirect::run(ctx));
    run_integration_test!(
        "integration::fault_handler_rebind",
        fault_handler_rebind::run(ctx)
    );
    run_integration_test!(
        "integration::fault_class_bindings",
        fault_class_bindings::run(ctx)
    );
    run_integration_test!(
        "integration::fault_syscall_buffer",
        fault_syscall_buffer::run(ctx)
    );
    run_integration_test!("integration::user_span", user_span::run(ctx));
    run_integration_test!(
        "integration::aspace_harvest_no_fault",
        aspace_harvest_no_fault::run(ctx)
    );
    run_integration_test!("integration::thread_upcall", thread_upcall::run(ctx));
    run_integration_test!("integration::return_work", return_work::run(ctx));
    run_integration_test!(
        "integration::fault_exception_redirect",
        fault_exception_redirect::run(ctx)
    );
    run_integration_test!("integration::fault_debug", fault_debug::run(ctx));
    run_integration_test!("integration::thread_memory", thread_memory::run(ctx));
    run_integration_test!(
        "integration::thread_list_pages",
        thread_list_pages::run(ctx)
    );
    run_integration_test!("integration::thread_ext_regs", thread_ext_regs::run(ctx));
    run_integration_test!("integration::device_buffer", device_buffer::run(ctx));
    run_integration_test!(
        "integration::fault_exception_no_handler_kills",
        fault_exception_no_handler_kills::run(ctx)
    );
    run_integration_test!(
        "integration::irq_preserves_user_regs",
        irq_preserves_user_regs::run(ctx)
    );
    run_integration_test!("integration::tlb_widen_retry", tlb_widen_retry::run(ctx));
    run_integration_test!(
        "integration::write_regs_blocked_syscall",
        write_regs_blocked_syscall::run(ctx)
    );
    run_integration_test!(
        "integration::read_regs_blocked_syscall",
        read_regs_blocked_syscall::run(ctx)
    );
    run_integration_test!(
        "integration::user_mode_controls",
        user_mode_controls::run(ctx)
    );
    run_integration_test!("integration::pmu", pmu::run(ctx));
    run_integration_test!(
        "integration::idle_past_watchdog_threshold",
        idle_past_watchdog_threshold::run(ctx)
    );
    run_integration_test!(
        "integration::timed_sleep_each_cpu",
        timed_sleep_each_cpu::run(ctx)
    );
    run_integration_test!("integration::idle_tick_stops", idle_tick_stops::run(ctx));
    run_integration_test!(
        "integration::cpu_stop_refusals",
        cpu_stop_restart::refusals(ctx)
    );
    // Before the cells below, which then run on a machine that slept.
    run_integration_test!("integration::system_sleep_wakes", system_sleep::wakes(ctx));
    run_integration_test!(
        "integration::system_sleep_counters_released",
        system_sleep::counters_released(ctx)
    );
    run_integration_test!(
        "integration::system_sleep_rival_callers",
        system_sleep::rival_callers(ctx)
    );
    // The rest need the query a release kernel refuses.
    if cfg!(debug_assertions)
    {
        run_integration_test!(
            "integration::cpu_stop_each_cpu",
            cpu_stop_restart::each_cpu(ctx)
        );
        run_integration_test!(
            "integration::cpu_stop_others_run_on",
            cpu_stop_restart::others_run_on(ctx)
        );
        run_integration_test!(
            "integration::cpu_stop_keeps_threads",
            cpu_stop_restart::keeps_threads(ctx)
        );
        run_integration_test!(
            "integration::cpu_stop_level_line",
            cpu_stop_restart::level_line(ctx)
        );
        run_integration_test!(
            "integration::cpu_stop_cycles_under_wakes",
            cpu_stop_restart::cycles_under_wakes(ctx)
        );
    }
}
