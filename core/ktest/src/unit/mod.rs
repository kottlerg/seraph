// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/mod.rs

//! Tier 1 — per-syscall isolation tests.
//!
//! The module list, what each module covers, the per-syscall coverage
//! requirement, and where a new syscall's tests go are defined in
//! [core/ktest/README.md](../../README.md) § Tier 1 — `src/unit/`; how
//! architecture-specific tests are dispatched is in its § Test structure.

pub mod aspace_hold;
pub mod boot_device;
pub mod boot_reclaim;
pub mod cap;
pub mod cap_batches;
pub mod cap_info;
pub mod creation_windows;
pub mod crypto;
pub mod dispatch;
pub mod entropy;
pub mod event;
pub mod fpu;
pub mod hw;
pub mod init_layout;
pub mod ipc;
pub mod klog;
pub mod large_leaf;
pub mod locked_windows;
pub mod mapping_windows;
pub mod memory_copy;
pub mod memory_write;
pub mod memory_zero;
pub mod mm;
pub mod notification;
pub mod pstore;
pub mod reaper;
pub mod retype;
pub mod revoke_calls;
pub mod sent_children;
pub mod sent_payer;
pub mod sole_reference;
pub mod sysinfo;
pub mod system_sleep;
pub mod teardown_windows;
pub mod thread;
pub mod wait_set;
pub mod wait_set_capacity;

use crate::TestContext;
use crate::run_test;

/// Run all Tier 1 tests in order.
///
/// To add a new test: implement a `pub fn test_name(ctx: &TestContext) -> TestResult`
/// in the appropriate submodule, then add a `run_test!` call here.
#[expect(
    clippy::too_many_lines,
    reason = "run_all is a flat dispatch table; splitting it adds no clarity"
)]
#[expect(
    clippy::large_stack_frames,
    reason = "no large local: the estimate sums the temporaries of its `run_test!` expansions \
              (the logged names, the closure passed to `run_isolated` and its `TestResult`, about \
              220 B each), and the compiled frame is under 1 KiB; on init's 16 KiB stack"
)]
pub fn run_all(ctx: &TestContext)
{
    // ── Boot handover state (first, before any test maps memory) ──────────────
    run_test!(
        "boot_reclaim::reclaimed_bootloader_pages_are_zero",
        boot_reclaim::reclaimed_bootloader_pages_are_zero(ctx)
    );
    run_test!(
        "boot_reclaim::drained_ram_frames_are_zero",
        boot_reclaim::drained_ram_frames_are_zero(ctx)
    );
    run_test!(
        "pstore::region_cap_maps_and_keeps_a_record",
        pstore::region_cap_maps_and_keeps_a_record(ctx)
    );
    run_test!(
        "boot_device::init_info_carries_the_boot_device",
        boot_device::init_info_carries_the_boot_device(ctx)
    );

    // ── Syscall dispatch ──────────────────────────────────────────────────────
    run_test!(
        "dispatch::hot_and_neighbouring_cold_numbers_reach_their_handlers",
        dispatch::hot_and_neighbouring_cold_numbers_reach_their_handlers(ctx)
    );
    run_test!(
        "dispatch::number_reaches_its_own_handler",
        dispatch::number_reaches_its_own_handler(ctx)
    );
    run_test!(
        "dispatch::vacant_numbers_are_unknown",
        dispatch::vacant_numbers_are_unknown(ctx)
    );
    run_test!(
        "dispatch::numbers_past_the_bound_are_unknown",
        dispatch::numbers_past_the_bound_are_unknown(ctx)
    );

    // ── Capability syscalls ───────────────────────────────────────────────────
    run_test!("cap::create_notification", cap::create_notification(ctx));
    run_test!("cap::create_endpoint", cap::create_endpoint(ctx));
    run_test!(
        "cap::anchored_create_links_under_anchor",
        cap::anchored_create_links_under_anchor(ctx)
    );
    run_test!(
        "cap::anchored_create_refusals_leave_nothing",
        cap::anchored_create_refusals_leave_nothing(ctx)
    );
    run_test!(
        "cap::create_untaken_argument_err",
        cap::create_untaken_argument_err(ctx)
    );
    run_test!("cap::create_event_q", cap::create_event_q(ctx));
    run_test!("cap::create_cspace", cap::create_cspace(ctx));
    run_test!("cap::create_aspace", cap::create_aspace(ctx));
    run_test!("cap::create_thread", cap::create_thread(ctx));
    run_test!("cap::create_wait_set", cap::create_wait_set(ctx));
    run_test!("cap::copy", cap::copy(ctx));
    run_test!("cap::move", cap::r#move(ctx));
    run_test!("cap::derive_attenuation", cap::derive_attenuation(ctx));
    run_test!("cap::revoke_invalidates", cap::revoke_invalidates(ctx));
    run_test!("cap::revoke_large_subtree", cap::revoke_large_subtree(ctx));
    run_test!("cap::move_large_subtree", cap::move_large_subtree(ctx));
    run_test!(
        "cap::delete_intermediate_keeps_grandchildren_revocable",
        cap::delete_intermediate_keeps_grandchildren_revocable(ctx)
    );
    run_test!(
        "cap::revoke_spares_a_siblings_descendants",
        cap::revoke_spares_a_siblings_descendants(ctx)
    );
    run_test!("cap::delete", cap::delete(ctx));
    run_test!(
        "cap::copy_into_non_cspace_err",
        cap::copy_into_non_cspace_err(ctx)
    );
    run_test!("cap::delete_null_slot_ok", cap::delete_null_slot_ok(ctx));
    run_test!("cap::lookup_bounds", cap::lookup_bounds(ctx));
    run_test!("cap::derive_zero_rights", cap::derive_zero_rights(ctx));
    run_test!(
        "cap::derive_untaken_range_err",
        cap::derive_untaken_range_err(ctx)
    );
    run_test!("cap::revoke_null_slot_err", cap::revoke_null_slot_err(ctx));
    run_test!(
        "cap::create_event_q_zero_capacity_err",
        cap::create_event_q_zero_capacity_err(ctx)
    );
    run_test!(
        "cap::create_event_q_over_max_err",
        cap::create_event_q_over_max_err(ctx)
    );
    run_test!("cap::derive_badge", cap::derive_badge(ctx));
    run_test!(
        "cap::derive_badge_zero_err",
        cap::derive_badge_zero_err(ctx)
    );
    run_test!(
        "cap::derive_badge_rebadge_err",
        cap::derive_badge_rebadge_err(ctx)
    );
    run_test!(
        "cap::derive_inherits_badge",
        cap::derive_inherits_badge(ctx)
    );
    run_test!(
        "cap::derive_badge_on_notification",
        cap::derive_badge_on_notification(ctx)
    );
    run_test!("cap::endpoint_badge_reads", cap::endpoint_badge_reads(ctx));
    run_test!(
        "cap::endpoint_badge_refusals",
        cap::endpoint_badge_refusals(ctx)
    );
    run_test!(
        "cap::endpoint_identify_matches",
        cap::endpoint_identify_matches(ctx)
    );
    run_test!(
        "cap::endpoint_identify_refusals",
        cap::endpoint_identify_refusals(ctx)
    );
    run_test!(
        "cap::cspace_teardown_multibatch",
        cap::cspace_teardown_multibatch(ctx)
    );
    run_test!(
        "cap::cspace_teardown_keeps_children_revocable",
        cap::cspace_teardown_keeps_children_revocable(ctx)
    );
    run_test!(
        "cap::cspace_teardown_reverse_chain_stays_revocable",
        cap::cspace_teardown_reverse_chain_stays_revocable(ctx)
    );
    run_test!(
        "cap::cspace_delete_stops_bound_thread",
        cap::cspace_delete_stops_bound_thread(ctx)
    );
    run_test!(
        "cap::cspace_self_delete_stops_caller",
        cap::cspace_self_delete_stops_caller(ctx)
    );
    run_test!(
        "cap::spawned_child_drop_stops_running_child",
        cap::spawned_child_drop_stops_running_child(ctx)
    );

    // ── Capability inspection (SYS_CAP_INFO) ──────────────────────────────────
    run_test!(
        "cap_info::tag_rights_aspace",
        cap_info::tag_rights_aspace(ctx)
    );
    run_test!(
        "cap_info::tag_rights_memory",
        cap_info::tag_rights_memory(ctx)
    );
    run_test!(
        "cap_info::tag_rights_notification",
        cap_info::tag_rights_notification(ctx)
    );
    run_test!("cap_info::memory_fields", cap_info::memory_fields(ctx));
    run_test!("cap_info::memory_mappings", cap_info::memory_mappings(ctx));
    run_test!("cap_info::sole_reference", cap_info::sole_reference(ctx));
    run_test!(
        "cap_info::memory_caps_carry_retype_right",
        cap_info::memory_caps_carry_retype_right(ctx)
    );
    run_test!(
        "cap_info::ram_descriptors_match_caps",
        cap_info::ram_descriptors_match_caps(ctx)
    );
    run_test!(
        "cap_info::phys_base_needs_the_right",
        cap_info::phys_base_needs_the_right(ctx)
    );
    run_test!(
        "cap_info::creation_masks_match_abi",
        cap_info::creation_masks_match_abi(ctx)
    );
    run_test!("cap_info::cspace_fields", cap_info::cspace_fields(ctx));
    run_test!(
        "cap_info::null_slot_invalid",
        cap_info::null_slot_invalid(ctx)
    );
    run_test!(
        "cap_info::tag_mismatch_invalid_arg",
        cap_info::tag_mismatch_invalid_arg(ctx)
    );
    run_test!(
        "cap_info::unknown_field_invalid_arg",
        cap_info::unknown_field_invalid_arg(ctx)
    );

    // ── Retype primitive (augment, budget exhaustion, deep PT walk) ──────────
    run_test!(
        "retype::aspace_augment_grows_budget",
        retype::aspace_augment_grows_budget(ctx)
    );
    run_test!(
        "retype::cspace_augment_grows_budget",
        retype::cspace_augment_grows_budget(ctx)
    );
    run_test!(
        "retype::pt_budget_exhaustion_returns_oom",
        retype::pt_budget_exhaustion_returns_oom(ctx)
    );
    run_test!(
        "retype::deep_pt_walk_consumes_pool",
        retype::deep_pt_walk_consumes_pool(ctx)
    );
    run_test!(
        "retype::region_unmap_reclaims_pt_budget",
        retype::region_unmap_reclaims_pt_budget(ctx)
    );
    run_test!(
        "retype::concurrent_regions_release_pt_budget_on_unmap",
        retype::concurrent_regions_release_pt_budget_on_unmap(ctx)
    );
    run_test!(
        "retype::cspace_grow_consumes_pool",
        retype::cspace_grow_consumes_pool(ctx)
    );
    run_test!(
        "retype::cspace_dir_page_survives_failed_grow",
        retype::cspace_dir_page_survives_failed_grow(ctx)
    );
    run_test!(
        "retype::aspace_delete_stops_bound_thread",
        retype::aspace_delete_stops_bound_thread(ctx)
    );
    run_test!(
        "retype::aspace_self_delete_stops_caller",
        retype::aspace_self_delete_stops_caller(ctx)
    );
    run_test!(
        "retype::cspace_pool_exhaust_then_augment",
        retype::cspace_pool_exhaust_then_augment(ctx)
    );
    run_test!(
        "retype::cspace_augment_many",
        retype::cspace_augment_many(ctx)
    );
    run_test!(
        "retype::aspace_augment_many",
        retype::aspace_augment_many(ctx)
    );
    run_test!(
        "retype::pool_seeding_takes_interrupts",
        retype::pool_seeding_takes_interrupts(ctx)
    );
    run_test!(
        "retype::cspace_teardown_takes_interrupts",
        retype::cspace_teardown_takes_interrupts(ctx)
    );
    run_test!(
        "retype::aspace_teardown_takes_interrupts",
        retype::aspace_teardown_takes_interrupts(ctx)
    );
    run_test!(
        "revoke_calls::frees_one_batch",
        revoke_calls::frees_one_batch(ctx)
    );
    run_test!("revoke_calls::derives_pay", revoke_calls::derives_pay(ctx));
    run_test!(
        "revoke_calls::more_roots_than_listed",
        revoke_calls::more_roots_than_listed(ctx)
    );
    run_test!(
        "revoke_calls::root_deleted_midway",
        revoke_calls::root_deleted_midway(ctx)
    );
    run_test!(
        "revoke_calls::rounds",
        revoke_calls::rounds(ctx, 1).map(drop)
    );
    run_test!(
        "cap_batches::cspace_drain_takes_interrupts",
        cap_batches::cspace_drain_takes_interrupts(ctx)
    );
    run_test!(
        "sent_children::freed_by_the_root_revoke",
        sent_children::freed_by_the_root_revoke(ctx)
    );
    run_test!(
        "sent_payer::reclaimed_after_the_delete",
        sent_payer::reclaimed_after_the_delete(ctx)
    );
    run_test!(
        "reaper::finishes_beside_rt_hogs",
        reaper::finishes_beside_rt_hogs(ctx)
    );
    run_test!(
        "reaper::a_flood_spends_only_its_own_memory",
        reaper::a_flood_spends_only_its_own_memory(ctx)
    );
    run_test!(
        "latency::judgement_separates_masking_from_a_held_probe",
        crate::latency::judgement_separates_masking_from_a_held_probe(ctx)
    );
    run_test!(
        "latency::a_stretch_runs_between_acknowledgements",
        crate::latency::a_stretch_runs_between_acknowledgements(ctx)
    );
    run_test!(
        "latency::a_long_stretch_fails_only_in_every_call",
        crate::latency::a_long_stretch_fails_only_in_every_call(ctx)
    );
    run_test!(
        "teardown_windows::cascade_takes_interrupts",
        teardown_windows::cascade_takes_interrupts(ctx)
    );
    run_test!(
        "teardown_windows::release_pass_takes_interrupts",
        teardown_windows::release_pass_takes_interrupts(ctx)
    );
    run_test!(
        "teardown_windows::observer_release_takes_interrupts",
        teardown_windows::observer_release_takes_interrupts(ctx)
    );
    run_test!(
        "teardown_windows::observer_release_held_probe_is_inconclusive",
        teardown_windows::observer_release_held_probe_is_inconclusive(ctx)
    );
    run_test!(
        "teardown_windows::frame_release_takes_interrupts",
        teardown_windows::frame_release_takes_interrupts(ctx)
    );
    run_test!(
        "teardown_windows::mmio_withdrawal_takes_interrupts",
        teardown_windows::mmio_withdrawal_takes_interrupts(ctx)
    );
    run_test!(
        "teardown_windows::death_post_takes_interrupts",
        teardown_windows::death_post_takes_interrupts(ctx)
    );
    run_test!(
        "teardown_windows::death_post_held_probe_is_inconclusive",
        teardown_windows::death_post_held_probe_is_inconclusive(ctx)
    );
    run_test!(
        "locked_windows::notification_drain_takes_interrupts",
        locked_windows::notification_drain_takes_interrupts(ctx)
    );
    run_test!(
        "locked_windows::event_queue_drain_takes_interrupts",
        locked_windows::event_queue_drain_takes_interrupts(ctx)
    );
    run_test!(
        "locked_windows::wait_set_drain_takes_interrupts",
        locked_windows::wait_set_drain_takes_interrupts(ctx)
    );
    run_test!(
        "locked_windows::endpoint_receivers_drain_takes_interrupts",
        locked_windows::endpoint_receivers_drain_takes_interrupts(ctx)
    );
    run_test!(
        "locked_windows::endpoint_callers_drain_takes_interrupts",
        locked_windows::endpoint_callers_drain_takes_interrupts(ctx)
    );
    run_test!(
        "locked_windows::bound_thread_stop_takes_interrupts",
        locked_windows::bound_thread_stop_takes_interrupts(ctx)
    );
    run_test!(
        "locked_windows::aspace_hold_takes_interrupts",
        locked_windows::aspace_hold_takes_interrupts(ctx)
    );

    // ── Memory management syscalls ────────────────────────────────────────────
    run_test!("mm::memory_split_merge", mm::memory_split_merge(ctx));
    run_test!(
        "mm::memory_split_shared_object_refused",
        mm::memory_split_shared_object_refused(ctx)
    );
    run_test!(
        "mm::memory_merge_shared_object_refused",
        mm::memory_merge_shared_object_refused(ctx)
    );
    run_test!(
        "mm::memory_split_after_cspace_teardown",
        mm::memory_split_after_cspace_teardown(ctx)
    );
    run_test!(
        "mm::memory_split_without_retype_keeps_ledger",
        mm::memory_split_without_retype_keeps_ledger(ctx)
    );
    run_test!("mm::frame_pool_placement", mm::frame_pool_placement(ctx));
    run_test!("mm::mem_map_unmap", mm::mem_map_unmap(ctx));
    run_test!("mm::mem_protect", mm::mem_protect(ctx));
    run_test!(
        "mm::mem_protect_unmapped_err",
        mm::mem_protect_unmapped_err(ctx)
    );
    run_test!("mm::mem_unmap_idempotent", mm::mem_unmap_idempotent(ctx));
    run_test!(
        "mm::mem_map_unaligned_vaddr_err",
        mm::mem_map_unaligned_vaddr_err(ctx)
    );
    run_test!(
        "mm::mem_map_kernel_half_err",
        mm::mem_map_kernel_half_err(ctx)
    );
    run_test!(
        "mm::mem_map_below_floor_err",
        mm::mem_map_below_floor_err(ctx)
    );
    run_test!(
        "mm::memory_split_at_zero_err",
        mm::memory_split_at_zero_err(ctx)
    );
    run_test!(
        "mm::mem_protect_exceeds_cap_rights_err",
        mm::mem_protect_exceeds_cap_rights_err(ctx)
    );
    run_test!("mm::mem_map_multi_page", mm::mem_map_multi_page(ctx));
    run_test!(
        "mm::mem_map_zero_pages_err",
        mm::mem_map_zero_pages_err(ctx)
    );
    run_test!(
        "mm::mem_map_offset_beyond_memory_err",
        mm::mem_map_offset_beyond_memory_err(ctx)
    );
    run_test!(
        "mm::mem_unmap_unaligned_err",
        mm::mem_unmap_unaligned_err(ctx)
    );
    run_test!("mm::mem_protect_wx_err", mm::mem_protect_wx_err(ctx));
    run_test!("mm::mem_map_wx_prot_err", mm::mem_map_wx_prot_err(ctx));
    run_test!(
        "mm::mem_prot_unknown_bit_err",
        mm::mem_prot_unknown_bit_err(ctx)
    );
    run_test!(
        "mm::memory_split_at_end_err",
        mm::memory_split_at_end_err(ctx)
    );
    run_test!(
        "mm::init_segment_caps_aligned",
        mm::init_segment_caps_aligned(ctx)
    );
    run_test!(
        "mm::aspace_harvest_reports_touched_pages",
        mm::aspace_harvest_reports_touched_pages(ctx)
    );
    run_test!(
        "mm::aspace_harvest_refusals",
        mm::aspace_harvest_refusals(ctx)
    );
    run_test!(
        "mm::aspace_harvest_bitmap_fault_clears_nothing",
        mm::aspace_harvest_bitmap_fault_clears_nothing(ctx)
    );
    run_test!(
        "mm::aspace_harvest_kernel_copy_sets_accessed",
        mm::aspace_harvest_kernel_copy_sets_accessed(ctx)
    );
    run_test!("mm::napot_group_coalesces", mm::napot_group_coalesces(ctx));
    run_test!(
        "mm::napot_group_demotes_and_reforms",
        mm::napot_group_demotes_and_reforms(ctx)
    );
    run_test!("mm::napot_group_map_paths", mm::napot_group_map_paths(ctx));
    run_test!(
        "mm::napot_group_teardown_releases_frames",
        mm::napot_group_teardown_releases_frames(ctx)
    );
    run_test!(
        "large_leaf::one_map_and_32_chunk_maps_promote",
        large_leaf::one_map_and_32_chunk_maps_promote(ctx)
    );
    run_test!(
        "large_leaf::a_window_not_one_translation_stays_4k",
        large_leaf::a_window_not_one_translation_stays_4k(ctx)
    );
    run_test!(
        "large_leaf::unmap_protect_and_remap_demote",
        large_leaf::unmap_protect_and_remap_demote(ctx)
    );
    run_test!(
        "large_leaf::harvest_with_and_without_split",
        large_leaf::harvest_with_and_without_split(ctx)
    );
    run_test!(
        "large_leaf::teardown_releases_frames",
        large_leaf::teardown_releases_frames(ctx)
    );
    run_test!(
        "large_leaf::cross_cpu_access_during_promotion",
        large_leaf::cross_cpu_access_during_promotion(ctx)
    );

    // ── Kernel zero of a Memory cap's pages (SYS_MEMORY_ZERO) ─────────────────
    run_test!(
        "memory_zero::zeroes_the_range_and_nothing_else",
        memory_zero::zeroes_the_range_and_nothing_else(ctx)
    );
    run_test!(
        "memory_zero::refuses_without_map_and_write",
        memory_zero::refuses_without_map_and_write(ctx)
    );
    run_test!(
        "memory_zero::refuses_a_malformed_range",
        memory_zero::refuses_a_malformed_range(ctx)
    );
    run_test!(
        "memory_zero::refuses_below_the_retype_cursor",
        memory_zero::refuses_below_the_retype_cursor(ctx)
    );
    run_test!(
        "memory_zero::refuses_a_deleted_handle",
        memory_zero::refuses_a_deleted_handle(ctx)
    );
    run_test!(
        "memory_zero::zero_takes_interrupts",
        memory_zero::zero_takes_interrupts(ctx)
    );
    run_test!(
        "creation_windows::creation_takes_interrupts",
        creation_windows::creation_takes_interrupts(ctx)
    );
    run_test!(
        "mapping_windows::unmap_takes_interrupts",
        mapping_windows::unmap_takes_interrupts(ctx)
    );
    run_test!(
        "mapping_windows::map_takes_interrupts",
        mapping_windows::map_takes_interrupts(ctx)
    );
    run_test!(
        "mapping_windows::unmap_reclaim_takes_interrupts",
        mapping_windows::unmap_reclaim_takes_interrupts(ctx)
    );
    run_test!(
        "mapping_windows::protect_takes_interrupts",
        mapping_windows::protect_takes_interrupts(ctx)
    );

    // ── Kernel write of a Memory cap's pages (SYS_MEMORY_WRITE) ───────────────
    run_test!(
        "memory_write::writes_the_range_and_nothing_else",
        memory_write::writes_the_range_and_nothing_else(ctx)
    );
    run_test!(
        "memory_write::a_source_fault_writes_the_pages_before_it",
        memory_write::a_source_fault_writes_the_pages_before_it(ctx)
    );
    run_test!(
        "memory_write::refuses_without_map_and_write",
        memory_write::refuses_without_map_and_write(ctx)
    );
    run_test!(
        "memory_write::refuses_a_malformed_range",
        memory_write::refuses_a_malformed_range(ctx)
    );
    run_test!(
        "memory_write::refuses_a_bad_source",
        memory_write::refuses_a_bad_source(ctx)
    );
    run_test!(
        "memory_write::refuses_below_the_retype_cursor",
        memory_write::refuses_below_the_retype_cursor(ctx)
    );
    run_test!(
        "memory_write::refuses_a_deleted_handle",
        memory_write::refuses_a_deleted_handle(ctx)
    );
    run_test!(
        "memory_write::a_source_overlapping_the_destination_copies_in_ascending_order",
        memory_write::a_source_overlapping_the_destination_copies_in_ascending_order(ctx)
    );
    run_test!(
        "memory_write::refuses_a_device_source",
        memory_write::refuses_a_device_source(ctx)
    );

    // ── Kernel copy between Memory caps' pages (SYS_MEMORY_COPY) ─────────────
    run_test!(
        "memory_copy::copies_the_range_and_nothing_else",
        memory_copy::copies_the_range_and_nothing_else(ctx)
    );
    run_test!(
        "memory_copy::refuses_without_the_rights_each_side_needs",
        memory_copy::refuses_without_the_rights_each_side_needs(ctx)
    );
    run_test!(
        "memory_copy::refuses_a_malformed_range",
        memory_copy::refuses_a_malformed_range(ctx)
    );
    run_test!(
        "memory_copy::refuses_below_either_retype_cursor",
        memory_copy::refuses_below_either_retype_cursor(ctx)
    );
    run_test!(
        "memory_copy::a_freed_retype_reads_as_a_mapping_does",
        memory_copy::a_freed_retype_reads_as_a_mapping_does(ctx)
    );
    run_test!(
        "memory_copy::refuses_a_deleted_handle",
        memory_copy::refuses_a_deleted_handle(ctx)
    );
    run_test!(
        "memory_copy::one_object_copies_disjoint_ranges_and_refuses_overlap",
        memory_copy::one_object_copies_disjoint_ranges_and_refuses_overlap(ctx)
    );

    // ── Notification syscalls ───────────────────────────────────────────────────────
    run_test!("notification::send", notification::send(ctx));
    run_test!(
        "notification::send_wait_blocking",
        notification::send_wait_blocking(ctx)
    );
    run_test!(
        "notification::send_before_wait_immediate",
        notification::send_before_wait_immediate(ctx)
    );
    run_test!(
        "notification::wait_insufficient_rights",
        notification::wait_insufficient_rights(ctx)
    );
    run_test!(
        "notification::multiple_sends_before_wait_accumulate_bits",
        notification::multiple_sends_before_wait_accumulate_bits(ctx)
    );
    run_test!(
        "notification::send_zero_bits_rejected",
        notification::send_zero_bits_rejected(ctx)
    );
    run_test!(
        "notification::send_insufficient_rights",
        notification::send_insufficient_rights(ctx)
    );
    run_test!(
        "notification::wait_timeout_fires",
        notification::wait_timeout_fires(ctx)
    );
    run_test!(
        "notification::wait_timeout_returns_bits_first",
        notification::wait_timeout_returns_bits_first(ctx)
    );
    run_test!(
        "notification::try_wait_empty_would_block",
        notification::try_wait_empty_would_block(ctx)
    );
    run_test!(
        "notification::try_wait_takes_pending_bits",
        notification::try_wait_takes_pending_bits(ctx)
    );
    run_test!(
        "notification::wait_high_bit_roundtrip",
        notification::wait_high_bit_roundtrip(ctx)
    );
    run_test!(
        "notification::wait_high_bit_parked_wakeup",
        notification::wait_high_bit_parked_wakeup(ctx)
    );

    // ── Event queue syscalls ──────────────────────────────────────────────────
    run_test!("event::create", event::create(ctx));
    run_test!("event::post_recv_fifo", event::post_recv_fifo(ctx));
    run_test!(
        "event::post_recv_entry_round_trips_both_words",
        event::post_recv_entry_round_trips_both_words(ctx)
    );
    run_test!("event::queue_full_err", event::queue_full_err(ctx));
    run_test!(
        "event::recv_blocks_until_post",
        event::recv_blocks_until_post(ctx)
    );
    run_test!(
        "event::post_insufficient_rights",
        event::post_insufficient_rights(ctx)
    );
    run_test!(
        "event::recv_insufficient_rights",
        event::recv_insufficient_rights(ctx)
    );
    run_test!(
        "event::try_recv_empty_returns_wouldblock",
        event::try_recv_empty_returns_wouldblock(ctx)
    );
    run_test!(
        "event::recv_timeout_fires_on_empty_queue",
        event::recv_timeout_fires_on_empty_queue(ctx)
    );
    run_test!(
        "event::recv_timeout_payload_zero_wins",
        event::recv_timeout_payload_zero_wins(ctx)
    );
    run_test!(
        "event::recv_timeout_payload_nonzero_wins",
        event::recv_timeout_payload_nonzero_wins(ctx)
    );
    run_test!(
        "event::recv_timeout_zero_blocks_forever",
        event::recv_timeout_zero_blocks_forever(ctx)
    );

    // ── Sole-reference observers (SYS_CAP_BIND_SOLE_REFERENCE) ───────────────
    run_test!(
        "sole_reference::other_copy_deleted_posts_once",
        sole_reference::other_copy_deleted_posts_once(ctx)
    );
    run_test!(
        "sole_reference::bind_on_sole_reference_posts_at_once",
        sole_reference::bind_on_sole_reference_posts_at_once(ctx)
    );
    run_test!(
        "sole_reference::bind_racing_delete_posts_once",
        sole_reference::bind_racing_delete_posts_once(ctx)
    );
    run_test!(
        "sole_reference::two_bindings_each_post_once",
        sole_reference::two_bindings_each_post_once(ctx)
    );
    run_test!(
        "sole_reference::bindings_past_the_budget_each_post_once",
        sole_reference::bindings_past_the_budget_each_post_once(ctx)
    );
    run_test!(
        "sole_reference::leftover_posts_reach_a_busy_cpu",
        sole_reference::leftover_posts_reach_a_busy_cpu(ctx)
    );
    run_test!(
        "sole_reference::leftover_posts_while_their_cpu_stays_in_the_kernel",
        sole_reference::leftover_posts_while_their_cpu_stays_in_the_kernel(ctx)
    );
    run_test!(
        "sole_reference::stay_late_polls_use_up_no_attempt",
        sole_reference::stay_late_polls_use_up_no_attempt(ctx)
    );
    run_test!(
        "sole_reference::stay_source_funds_its_largest_pool",
        sole_reference::stay_source_funds_its_largest_pool(ctx)
    );
    run_test!(
        "sole_reference::moved_copy_does_not_post",
        sole_reference::moved_copy_does_not_post(ctx)
    );
    run_test!(
        "sole_reference::queue_outlives_its_capabilities",
        sole_reference::queue_outlives_its_capabilities(ctx)
    );
    run_test!(
        "sole_reference::death_posts_once",
        sole_reference::death_posts_once(ctx)
    );
    run_test!(
        "sole_reference::exhausted_pool_out_of_memory",
        sole_reference::exhausted_pool_out_of_memory(ctx)
    );
    run_test!(
        "sole_reference::bind_argument_errors",
        sole_reference::bind_argument_errors(ctx)
    );

    // ── Wait set syscalls ─────────────────────────────────────────────────────
    run_test!(
        "wait_set::capacity_is_caller_sized",
        wait_set::capacity_is_caller_sized(ctx)
    );
    run_test!(
        "wait_set::add_notification_immediate",
        wait_set::add_notification_immediate(ctx)
    );
    run_test!(
        "wait_set::add_queue_immediate",
        wait_set::add_queue_immediate(ctx)
    );
    run_test!(
        "wait_set::busy_member_does_not_crowd_out",
        wait_set::busy_member_does_not_crowd_out(ctx)
    );
    run_test!(
        "wait_set::backlog_served_beside_arrivals",
        wait_set::backlog_served_beside_arrivals(ctx)
    );
    run_test!(
        "wait_set::woken_member_stays_queued",
        wait_set::woken_member_stays_queued(ctx)
    );
    run_test!("wait_set::blocking_wait", wait_set::blocking_wait(ctx));
    run_test!("wait_set::ready_at_add", wait_set::ready_at_add(ctx));
    run_test!(
        "wait_set::shared_set_waiters",
        wait_set::shared_set_waiters(ctx)
    );
    run_test!(
        "wait_set::stale_endpoint_entry_skipped",
        wait_set::stale_endpoint_entry_skipped(ctx)
    );
    run_test!(
        "wait_set::member_outlives_its_sent_capability",
        wait_set::member_outlives_its_sent_capability(ctx)
    );
    run_test!(
        "wait_set::try_wait_empty_would_block",
        wait_set::try_wait_empty_would_block(ctx)
    );
    run_test!(
        "wait_set::try_wait_returns_ready_badge",
        wait_set::try_wait_returns_ready_badge(ctx)
    );
    run_test!(
        "wait_set::wait_timeout_expires",
        wait_set::wait_timeout_expires(ctx)
    );
    run_test!(
        "wait_set::wait_timeout_woken_before_expiry",
        wait_set::wait_timeout_woken_before_expiry(ctx)
    );
    run_test!("wait_set::remove", wait_set::remove(ctx));
    run_test!(
        "wait_set::source_freed_with_its_last_capability_notification",
        wait_set::source_freed_with_its_last_capability_notification(ctx)
    );
    run_test!(
        "wait_set::source_freed_with_its_last_capability_eventqueue",
        wait_set::source_freed_with_its_last_capability_eventqueue(ctx)
    );
    run_test!(
        "wait_set::source_freed_with_its_last_capability_endpoint",
        wait_set::source_freed_with_its_last_capability_endpoint(ctx)
    );
    run_test!(
        "wait_set::set_deleted_before_its_member",
        wait_set::set_deleted_before_its_member(ctx)
    );
    run_test!(
        "wait_set::dead_member_leaves_the_others_waking",
        wait_set::dead_member_leaves_the_others_waking(ctx)
    );
    run_test!(
        "wait_set::anchored_members_freed_by_revoke",
        wait_set::anchored_members_freed_by_revoke(ctx)
    );
    run_test!(
        "wait_set::set_and_member_in_one_cascade",
        wait_set::set_and_member_in_one_cascade(ctx)
    );
    run_test!(
        "wait_set_capacity::rounds",
        wait_set_capacity::rounds(ctx, 1).map(drop)
    );

    // ── IPC syscalls ──────────────────────────────────────────────────────────
    run_test!("ipc::call_reply_recv", ipc::call_reply_recv(ctx));
    run_test!(
        "ipc::recv_finds_queued_caller",
        ipc::recv_finds_queued_caller(ctx)
    );
    run_test!("ipc::recv_try_once_empty", ipc::recv_try_once_empty(ctx));
    run_test!("ipc::recv_timeout_expires", ipc::recv_timeout_expires(ctx));
    run_test!(
        "ipc::watched_recv_ends_at_peer_death",
        ipc::watched_recv_ends_at_peer_death(ctx)
    );
    run_test!(
        "ipc::recv_try_once_takes_queued_caller",
        ipc::recv_try_once_takes_queued_caller(ctx)
    );
    run_test!(
        "ipc::recv_try_once_keeps_reply_binding",
        ipc::recv_try_once_keeps_reply_binding(ctx)
    );
    run_test!(
        "ipc::call_timeout_no_receiver",
        ipc::call_timeout_no_receiver(ctx)
    );
    run_test!(
        "ipc::call_timeout_late_reply_refused",
        ipc::call_timeout_late_reply_refused(ctx)
    );
    run_test!("ipc::buffer_address_err", ipc::buffer_address_err(ctx));
    run_test!(
        "ipc::send_insufficient_rights_err",
        ipc::send_insufficient_rights_err(ctx)
    );
    run_test!("ipc::call_with_data_words", ipc::call_with_data_words(ctx));
    run_test!(
        "ipc::regs_round_trip_no_buffer",
        ipc::regs_round_trip_no_buffer(ctx)
    );
    run_test!(
        "ipc::regs_and_buffer_delivery",
        ipc::regs_and_buffer_delivery(ctx)
    );
    run_test!(
        "ipc::words_past_count_never_reach_recipient",
        ipc::words_past_count_never_reach_recipient(ctx)
    );
    run_test!(
        "ipc::reply_recv_without_pending_reply_refused",
        ipc::reply_recv_without_pending_reply_refused(ctx)
    );
    run_test!(
        "ipc::fault_message_in_registers",
        ipc::fault_message_in_registers(ctx)
    );
    run_test!(
        "ipc::call_with_cap_transfer",
        ipc::call_with_cap_transfer(ctx)
    );
    run_test!("ipc::recv_delivers_badge", ipc::recv_delivers_badge(ctx));
    run_test!(
        "ipc::recv_unbadged_returns_zero",
        ipc::recv_unbadged_returns_zero(ctx)
    );
    run_test!(
        "ipc::recv_snapshot_survives_buffer_clobber",
        ipc::recv_snapshot_survives_buffer_clobber(ctx)
    );
    run_test!(
        "ipc::reply_oom_wakes_caller_with_transfer_failed",
        ipc::reply_oom_wakes_caller_with_transfer_failed(ctx)
    );
    run_test!(
        "ipc::call_stale_cap_handle_rejected",
        ipc::call_stale_cap_handle_rejected(ctx)
    );
    run_test!(
        "ipc::call_duplicate_cap_slot_rejected",
        ipc::call_duplicate_cap_slot_rejected(ctx)
    );
    run_test!(
        "ipc::call_fault_label_refused",
        ipc::call_fault_label_refused(ctx)
    );
    run_test!(
        "ipc::reply_duplicate_cap_slot_rejected",
        ipc::reply_duplicate_cap_slot_rejected(ctx)
    );
    run_test!(
        "ipc::reply_stale_cap_handle_rejected",
        ipc::reply_stale_cap_handle_rejected(ctx)
    );
    run_test!(
        "ipc::call_four_caps_transfer",
        ipc::call_four_caps_transfer(ctx)
    );
    run_test!(
        "ipc::recv_succeeds_on_exhausted_general_slots",
        ipc::recv_succeeds_on_exhausted_general_slots(ctx)
    );

    // ── Address-space hold ────────────────────────────────────────────────────
    run_test!(
        "aspace_hold::invalid_capability",
        aspace_hold::invalid_capability(ctx)
    );
    run_test!(
        "aspace_hold::insufficient_rights",
        aspace_hold::insufficient_rights(ctx)
    );
    run_test!(
        "aspace_hold::hold_right_alone",
        aspace_hold::hold_right_alone(ctx)
    );
    run_test!(
        "aspace_hold::derive_cannot_add_hold",
        aspace_hold::derive_cannot_add_hold(ctx)
    );
    run_test!(
        "aspace_hold::state_machine",
        aspace_hold::state_machine(ctx)
    );
    run_test!(
        "aspace_hold::delete_held_space",
        aspace_hold::delete_held_space(ctx)
    );

    // ── Thread syscalls ───────────────────────────────────────────────────────
    run_test!("thread::configure_start", thread::configure_start(ctx));
    run_test!("thread::yield", thread::r#yield(ctx));
    run_test!("thread::read_regs_windows", thread::read_regs_windows(ctx));
    run_test!(
        "thread::start_self_invalid_argument",
        thread::start_self_invalid_argument(ctx)
    );
    run_test!(
        "thread::rewrite_before_start",
        thread::rewrite_before_start(ctx)
    );
    run_test!(
        "thread::derive_band_enforced",
        thread::derive_band_enforced(ctx)
    );
    run_test!(
        "thread::derive_band_after_slot_reuse",
        thread::derive_band_after_slot_reuse(ctx)
    );
    run_test!(
        "thread::derive_band_full_cspace",
        thread::derive_band_full_cspace(ctx)
    );
    run_test!(
        "thread::create_priority_args",
        thread::create_priority_args(ctx)
    );
    run_test!(
        "thread::set_priority_in_band",
        thread::set_priority_in_band(ctx)
    );
    run_test!(
        "thread::set_priority_no_cap_err",
        thread::set_priority_no_cap_err(ctx)
    );
    run_test!(
        "thread::set_priority_wide_arg_err",
        thread::set_priority_wide_arg_err(ctx)
    );
    run_test!(
        "thread::set_priority_zero_err",
        thread::set_priority_zero_err(ctx)
    );
    run_test!(
        "thread::set_priority_31_err",
        thread::set_priority_31_err(ctx)
    );
    run_test!(
        "thread::set_priority_parked_and_exited",
        thread::set_priority_parked_and_exited(ctx)
    );
    run_test!(
        "thread::set_priority_lowers_the_caller",
        thread::set_priority_lowers_the_caller(ctx)
    );
    run_test!(
        "thread::set_priority_changes_the_order_on_another_cpu",
        thread::set_priority_changes_the_order_on_another_cpu(ctx)
    );
    run_test!(
        "thread::set_affinity_valid",
        thread::set_affinity_valid(ctx)
    );
    run_test!(
        "thread::set_affinity_invalid_err",
        thread::set_affinity_invalid_err(ctx)
    );
    run_test!(
        "thread::set_affinity_wide_arg_err",
        thread::set_affinity_wide_arg_err(ctx)
    );
    run_test!(
        "thread::set_fault_handler_badge_arg_err",
        thread::set_fault_handler_badge_arg_err(ctx)
    );
    run_test!(
        "thread::configure_running_thread_err",
        thread::configure_running_thread_err(ctx)
    );
    run_test!(
        "thread::configure_non_user_address_err",
        thread::configure_non_user_address_err(ctx)
    );
    run_test!(
        "thread::affinity_bind_cpu1",
        thread::affinity_bind_cpu1(ctx)
    );
    run_test!(
        "thread::affinity_respected",
        thread::affinity_respected(ctx)
    );
    run_test!(
        "thread::default_affinity_runs",
        thread::default_affinity_runs(ctx)
    );
    run_test!(
        "thread::affinity_migrate_ready_queued",
        thread::affinity_migrate_ready_queued(ctx)
    );
    run_test!(
        "thread::affinity_migrate_running",
        thread::affinity_migrate_running(ctx)
    );
    run_test!(
        "thread::load_balancer_redistributes_skewed",
        thread::load_balancer_redistributes_skewed(ctx)
    );
    run_test!(
        "thread::load_balancer_skips_pinned",
        thread::load_balancer_skips_pinned(ctx)
    );
    run_test!("thread::sleep_blocks_ms", thread::sleep_blocks_ms(ctx));
    run_test!(
        "thread::sleep_zero_is_noop",
        thread::sleep_zero_is_noop(ctx)
    );
    run_test!(
        "thread::bind_death_fires_on_exit",
        thread::bind_death_fires_on_exit(ctx)
    );
    run_test!(
        "thread::bind_death_nodes_come_from_the_queue",
        thread::bind_death_nodes_come_from_the_queue(ctx)
    );
    run_test!(
        "thread::bind_death_invalid_cap_err",
        thread::bind_death_invalid_cap_err(ctx)
    );

    // ── Extended-state (FPU / SIMD / V) isolation ────────────────────────────
    run_test!("fpu::preempt_isolation", fpu::preempt_isolation(ctx));
    run_test!(
        "fpu::preempt_isolation_cross_cpu",
        fpu::preempt_isolation_cross_cpu(ctx)
    );
    run_test!("fpu::migrate_round_trip", fpu::migrate_round_trip(ctx));
    run_test!("fpu::initial_state", fpu::initial_state(ctx));

    // ── Hardware access syscalls ──────────────────────────────────────────────
    run_test!("hw::mmio_map", hw::mmio_map(ctx));
    run_test!(
        "hw::mmio_map_below_floor_err",
        hw::mmio_map_below_floor_err(ctx)
    );
    run_test!("hw::mmio_derive_range", hw::mmio_derive_range(ctx));
    run_test!(
        "hw::irq_register_unroutable_id_err",
        hw::irq_register_unroutable_id_err(ctx)
    );
    run_test!("hw::irq_register_high_id", hw::irq_register_high_id(ctx));
    run_test!(
        "hw::irq_route_holds_the_line",
        hw::irq_route_holds_the_line(ctx)
    );
    run_test!("hw::irq_remap_refusals", hw::irq_remap_refusals(ctx));
    run_test!(
        "system_sleep::refuses_without_the_authority",
        system_sleep::refuses_without_the_authority(ctx)
    );
    run_test!(
        "system_sleep::refuses_while_a_line_owes",
        system_sleep::refuses_while_a_line_owes(ctx)
    );
    run_test!("hw::irq_msg_alloc_mints", hw::irq_msg_alloc_mints(ctx));
    run_test!(
        "hw::irq_msg_alloc_refusals",
        hw::irq_msg_alloc_refusals(ctx)
    );
    run_test!(
        "hw::irq_msg_info_wired_err",
        hw::irq_msg_info_wired_err(ctx)
    );
    run_test!("hw::irq_msg_register", hw::irq_msg_register(ctx));
    run_test!(
        "hw::irq_binding_holds_its_notification",
        hw::irq_binding_holds_its_notification(ctx)
    );
    run_test!(
        "hw::irq_msg_exhaustion_and_reuse",
        hw::irq_msg_exhaustion_and_reuse(ctx)
    );
    run_test!(
        "hw::irq_msg_every_slot_one_notification",
        hw::irq_msg_every_slot_one_notification(ctx)
    );
    run_test!("hw::irq_derive_range", hw::irq_derive_range(ctx));

    // ── Architecture-specific tests (`crate::arch::run_unit`) ────────────────────
    crate::arch::run_unit(ctx);

    // ── System info syscalls ──────────────────────────────────────────────────
    run_test!("sysinfo::kernel_version", sysinfo::kernel_version(ctx));
    run_test!("sysinfo::cpu_count", sysinfo::cpu_count(ctx));
    run_test!("sysinfo::page_size", sysinfo::page_size(ctx));
    run_test!(
        "sysinfo::boot_protocol_version",
        sysinfo::boot_protocol_version(ctx)
    );
    run_test!("sysinfo::unknown_kind_err", sysinfo::unknown_kind_err(ctx));
    run_test!("sysinfo::elapsed_us", sysinfo::elapsed_us(ctx));
    run_test!("sysinfo::current_cpu", sysinfo::current_cpu(ctx));
    run_test!("sysinfo::cpu_count_smp", sysinfo::cpu_count_smp(ctx));
    run_test!(
        "sysinfo::boot_image_synchronised",
        sysinfo::boot_image_synchronised(ctx)
    );
    run_test!("sysinfo::user_va_top", sysinfo::user_va_top(ctx));
    run_test!(
        "sysinfo::stack_high_water_classes",
        sysinfo::stack_high_water_classes(ctx)
    );
    run_test!(
        "sysinfo::thread_retype_bytes_funds_one_thread",
        sysinfo::thread_retype_bytes_funds_one_thread(ctx)
    );
    run_test!(
        "sysinfo::endpoint_retype_bytes_funds_one_endpoint",
        sysinfo::endpoint_retype_bytes_funds_one_endpoint(ctx)
    );
    run_test!(
        "sysinfo::live_cspace_count",
        sysinfo::live_cspace_count(ctx)
    );
    run_test!(
        "sysinfo::speculation_controls_views",
        sysinfo::speculation_controls_views(ctx)
    );
    run_test!(
        "sysinfo::smt_sibling_range",
        sysinfo::smt_sibling_range(ctx)
    );
    run_test!(
        "sysinfo::idle_halts_rise_across_a_sleep",
        sysinfo::idle_halts_rise_across_a_sleep(ctx)
    );
    run_test!(
        "sysinfo::idle_halts_mark_per_thread_and_cpu",
        sysinfo::idle_halts_mark_per_thread_and_cpu(ctx)
    );
    run_test!(
        "sysinfo::fair_ticks_count_a_spin",
        sysinfo::fair_ticks_count_a_spin(ctx)
    );
    run_test!(
        "sysinfo::fair_ticks_mark_per_thread_and_cpu",
        sysinfo::fair_ticks_mark_per_thread_and_cpu(ctx)
    );
    run_test!("sysinfo::late_ticks_words", sysinfo::late_ticks_words(ctx));
    run_test!(
        "sysinfo::late_ticks_mark_per_thread_and_cpu",
        sysinfo::late_ticks_mark_per_thread_and_cpu(ctx)
    );
    run_test!(
        "sysinfo::sched_stages_words",
        sysinfo::sched_stages_words(ctx)
    );

    // ── Entropy syscalls ──────────────────────────────────────────────────────
    run_test!(
        "entropy::getrandom_fills_buffer",
        entropy::getrandom_fills_buffer(ctx)
    );
    run_test!(
        "entropy::getrandom_unmapped_ptr_invalid_address",
        entropy::getrandom_unmapped_ptr_invalid_address(ctx)
    );
    run_test!(
        "entropy::getrandom_readonly_ptr_invalid_address",
        entropy::getrandom_readonly_ptr_invalid_address(ctx)
    );
    run_test!(
        "entropy::getrandom_over_max_len_invalid_arg",
        entropy::getrandom_over_max_len_invalid_arg(ctx)
    );
    run_test!(
        "entropy::getrandom_reseed_interval_stream",
        entropy::getrandom_reseed_interval_stream(ctx)
    );
    run_test!(
        "entropy::entropy_contribute_then_draw",
        entropy::entropy_contribute_then_draw(ctx)
    );
    run_test!(
        "entropy::entropy_contribute_cap_refusals",
        entropy::entropy_contribute_cap_refusals(ctx)
    );
    run_test!(
        "entropy::entropy_contribute_arg_refusals",
        entropy::entropy_contribute_arg_refusals(ctx)
    );

    // ── Kernel log ────────────────────────────────────────────────────────────
    run_test!("klog::read_refusals", klog::read_refusals(ctx));
    run_test!("klog::bind_refusals", klog::bind_refusals(ctx));
    run_test!(
        "klog::fault_lines_are_records",
        klog::fault_lines_are_records(ctx)
    );
    run_test!(
        "klog::bound_notification_signalled",
        klog::bound_notification_signalled(ctx)
    );
    run_test!(
        "klog::idle_cpu_signals_reader",
        klog::idle_cpu_signals_reader(ctx)
    );
    run_test!(
        "klog::bind_replaced_and_cleared",
        klog::bind_replaced_and_cleared(ctx)
    );
    run_test!(
        "klog::stalled_reader_falls_back",
        klog::stalled_reader_falls_back(ctx)
    );

    // ── Init bootstrap layout (ASLR, #39) ─────────────────────────────────────
    run_test!(
        "init_layout::init_info_va_in_window",
        init_layout::init_info_va_in_window(ctx)
    );
    run_test!(
        "init_layout::sp_in_init_stack_window",
        init_layout::sp_in_init_stack_window(ctx)
    );
    run_test!(
        "init_layout::image_base_randomized",
        init_layout::image_base_randomized(ctx)
    );

    // ── Shared crypto primitives ──────────────────────────────────────────────
    run_test!("crypto::sha512_kats", crypto::sha512_kats(ctx));
    run_test!("crypto::ed25519_kats", crypto::ed25519_kats(ctx));
    run_test!(
        "crypto::chacha20_poly1305_kats",
        crypto::chacha20_poly1305_kats(ctx)
    );
    run_test!("crypto::shake_kats", crypto::shake_kats(ctx));
    run_test!("crypto::ml_dsa_kats", crypto::ml_dsa_kats(ctx));
}
