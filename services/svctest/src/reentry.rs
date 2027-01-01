// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/reentry.rs

//! argv-driven child-mode dispatch.
//!
//! Several phases respawn `/system/tests/svctest` with a role token as argv[1]
//! (some roles take further arguments after it, e.g. `blobs-large-child`'s
//! long argv token) to exercise child-side behaviour: namespace and
//! `/programs`-subtree attenuation, cwd-cap delivery, argv/env delivery,
//! exit-code propagation (from the main thread and from a spawned one), a
//! receive loop's fatal exit and a setup failure's exit, each on a spawned
//! thread, per-process randomness and ASLR divergence, `Child` kill and
//! drop teardown, procmgr's teardown of a
//! child whose create reply it cannot deliver, procmgr's death forward to
//! logd, procmgr's post of a process's end to its end queue and, once, to its
//! death relay, std's opens of its files in one session, fatfs's release of the
//! open of a killed client and of one whose open reply it cannot deliver,
//! fatfs's return of the session pages of a client that dies holding a session,
//! virtio-blk's end of the registered region of a client that dies, memmgr's
//! hold on a dead child's frame that a live kernel object still occupies,
//! memmgr's hold of a child to the memory max its creator set, its commitment
//! of a heap's growth, memmgr's eviction of a child's cold pages and their
//! restore, a child's attachment of a memory object, its call of an executable
//! one, procmgr's snapshot of a live child, its refusal of a child's thread
//! registrations past its bound, its registration of a child as the crash
//! service, and what a mapped lent page reads across a forced unmount.
//!
//! Five roles are launched by svcmgr from a test recipe, not spawned by a
//! phase, so each argv token must match its recipe's `argv`: `reboot`, from
//! the `reboot` recipe the `shutdown` case's reboot boot stages,
//! `suspend`, from the `suspend-press` and `suspend-alarm` recipes its
//! `power-button` and `wake-devmgr` boots stage,
//! `device-sleep`, from the `device-sleep` recipe the `tpm` case stages,
//! `pstore-writer`, from the `pstore-writer` recipe the `pstore-logd` case
//! stages, and `reserve-creator`, from the `reserve-creator` recipe
//! (`rootfs/system/config/svcmgr/tests/`) that the `logd_reserve` phase uses.
//!
//! The child-mode function for each role lives in the phase module that
//! spawns it; `dispatch` consults each module's `reentry_main(role)` so a
//! new role is registered alongside its phase, not in a central switch.
//!
//! A module's `reentry_main` diverges on a matching role, by exiting
//! (`std::process::exit`) or, for `park-child`, `reclaim-child`,
//! `open-reclaim-child`, and `blk-region-child`, by parking until its
//! spawner tears it down, and returns on a miss;
//! `dispatch` cascades through the modules and returns to its caller only
//! when no module took control.

use crate::phases;

/// The roles svcmgr launches from a test recipe, which can start before the
/// harness itself (`svcmgr_defs::launch_order` starts a provider ahead of a
/// pure consumer, such as svctest).
const RECIPE_ROLES: [&str; 5] = [
    "reboot",
    "suspend",
    "reserve-creator",
    phases::pstore_writer::ROLE,
    phases::devmgr_sleep::ROLE,
];

/// The display name svctest registers with logd when run with `role` as
/// argv[1]: a recipe role's own token, since it can start first and would
/// otherwise take the first instance of `svctest`, whose bare `[svctest]`
/// label the harness's pass marker is matched under
/// (`services/logd/docs/sinks.md` § Display names); `svctest` for the
/// harness and for every child a phase spawns, which runs after it.
pub fn log_name(role: Option<&str>) -> &[u8]
{
    match role
    {
        Some(role) if RECIPE_ROLES.contains(&role) => role.as_bytes(),
        _ => b"svctest",
    }
}

/// If any phase module's `reentry_main` matches `role`, control never
/// returns (the child exits by its exit-code convention, or parks until its
/// spawner tears it down).
/// Otherwise returns normally so the parent test sequence proceeds.
pub fn dispatch(role: &str)
{
    phases::namespace::reentry_main(role);
    phases::procmgr::reentry_main(role);
    phases::process_tree::reentry_main(role);
    phases::destroy_share::reentry_main(role);
    phases::fs_std::reentry_main(role);
    phases::fs_opens::reentry_main(role);
    phases::vfsd_caps::reentry_main(role);
    phases::blk_regions::reentry_main(role);
    phases::fs_sessions::reentry_main(role);
    phases::fs_create_open::reentry_main(role);
    phases::exit_code::reentry_main(role);
    phases::setup_failure::reentry_main(role);
    phases::fair_load::reentry_main(role);
    phases::recv_guard::reentry_main(role);
    phases::no_receiver::reentry_main(role);
    phases::random::reentry_main(role);
    phases::memmgr::reentry_main(role);
    phases::pager_declines::reentry_main(role);
    phases::budget::reentry_main(role);
    phases::lent_threads::reentry_main(role);
    phases::node_handle::reentry_main(role);
    phases::charge_node::reentry_main(role);
    phases::node_reclaim::reentry_main(role);
    phases::heap_commit::reentry_main(role);
    phases::discard::reentry_main(role);
    phases::memory_objects::reentry_main(role);
    phases::memory_object_text::reentry_main(role);
    phases::image_sharing::reentry_main(role);
    phases::snapshot::reentry_main(role);
    phases::checkpoint::reentry_main(role);
    phases::job_control::reentry_main(role);
    phases::restore::reentry_main(role);
    phases::swap::reentry_main(role);
    phases::swap_commit::reentry_main(role);
    phases::numa_refill::reentry_main(role);
    phases::unmount::reentry_main(role);
    phases::pwrmgr::reentry_main(role);
    phases::devmgr_sleep::reentry_main(role);
    phases::pstore_writer::reentry_main(role);
    phases::logd_restart::reentry_main(role);
    phases::logd_flood::reentry_main(role);
    phases::critical_creates::reentry_main(role);
    phases::pipestress::reentry_main(role);
    phases::std_runtime::reentry_main(role);
    phases::thread_bound::reentry_main(role);
    phases::crash::reentry_main(role);
    phases::crash_block::reentry_main(role);
}
