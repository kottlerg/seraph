// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/src/process.rs

//! Process table, creation, and lifecycle management.
//!
//! Manages the process table and provides the function that creates a
//! process from an in-memory ELF image, which its caller read and, for every
//! create but an agent's (`CREATE_UNSEALED`), verified ([`crate::image`]), as
//! well as starting suspended processes.

use crate::image_cache::{self, Executable, ImageGuard};
use crate::loader::{self, ScratchMapping};
use death_set::DeathSet;
use ipc::{IpcMessage, memmgr_errors, memmgr_labels, procmgr_errors};
use process_abi::{PROCESS_ABI_VERSION, PROCESS_MAIN_TLS_MAX_PAGES, resolve_stack_pages};
use process_layout::{ProcessLayout, choose_process_layout};
pub use process_table::image_share::Sharing;
use process_table::image_share::{self, ImageKey, SegmentSpan, ShareLayout};
use process_table::teardowns::Turn;
use std::os::seraph::{ReservedRange, reserve_pages, unreserve_pages};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use syscall_abi::{
    FAULT_CLASS_EXCEPTION, FAULT_CLASS_UPCALL, FAULT_CLASS_VM, PAGE_SIZE, SyscallError,
};

/// Mint a fresh process badge: a badge of kind 0 with no rights over 48 bits
/// drawn from the kernel entropy pool ([`syscall::random_u64`],
/// `process_table::draw_process_badge`). The same value is procmgr's process-table
/// key, the badged SEND-cap badge on the log endpoint (logd keys slots by the
/// full `u64`), and procmgr's death-EQ correlator. Drawing it at random —
/// rather than the former monotonic counter — keeps the per-process
/// identifier and the spawn rate it would otherwise leak unguessable; the
/// capability is still the sole authority, so this is defense-in-depth. The
/// 48-bit identity field (`ipc::badge`) holds 2^48 badges, far more than
/// live processes, so a redraw on a badge in use ends.
///
/// Single allocation point so the value threads to `populate_child_info`
/// (writes the badged SEND derivation into `pi.log_send_cap`) AND
/// `finalize_creation` (table key, death-EQ correlator, process-handle badge).
/// The badge is reserved in the table from the draw
/// (`ProcessTable::reserve_badge`), with `creator`, the badge the create
/// request came on, so no concurrent create draws it, until
/// `finalize_creation` inserts its entry or the returned reservation drops.
///
/// Redraws until the badge clears `LOG_BADGE_FIRST_CHILD` — keeping it out
/// of the reserved log-badge / no-correlator range that the old monotonic
/// counter held structurally by starting at 16 — and avoids the reserved
/// init-reap correlator; see `process_table::badge_is_acceptable`. It also
/// redraws a badge a live process
/// already holds, or a create in progress reserved, so the death correlator
/// names one live process.
///
/// # Errors
/// `procmgr_errors::OUT_OF_MEMORY`, the code § Label 1 and § Label 13 of
/// `services/procmgr/docs/ipc-interface.md` give a failed badge allocation,
/// when the entropy draw fails (a kernel-contract violation), failing the
/// spawn rather than minting a weak badge, or when the heap cannot hold the
/// reservation; `procmgr_errors::INVALID_ARGUMENT` when `creator` has ended
/// or a destroy of it has begun since the request's checks, as for a create
/// from a badge that names no live process, or the set `given` names, a tree
/// creator's, has ended.
fn next_process_badge(
    tables: &Tables,
    creator: u64,
    on: process_table::CreateOn,
    given: Option<u64>,
) -> Result<BadgeReservation<'_>, u64>
{
    let badge = draw_process_badge(
        || syscall::random_u64().map_err(|_| procmgr_errors::OUT_OF_MEMORY),
        |t| {
            let reserved = tables
                .lock()
                .table
                .reserve_badge_with(t, creator, on, given);
            match reserved
            {
                Ok(()) => Ok(true),
                Err(process_table::InsertError::BadgeInUse) => Ok(false),
                Err(process_table::InsertError::OutOfMemory) => Err(procmgr_errors::OUT_OF_MEMORY),
                Err(process_table::InsertError::CreatorEnded) =>
                {
                    Err(procmgr_errors::INVALID_ARGUMENT)
                }
            }
        },
    )?;
    Ok(BadgeReservation { tables, badge })
}

/// A badge [`next_process_badge`] reserved for a create in progress. Its
/// drop ends the reservation, which the entry's insertion has already ended
/// on success; a failed create that was the last member of its job ends the
/// job, whose observers it posts the job's end after the lock
/// (`process_table::ProcessTable::release_badge`). It takes the table lock,
/// so it never drops while its thread holds that lock.
struct BadgeReservation<'a>
{
    tables: &'a Tables,
    badge: u64,
}

impl BadgeReservation<'_>
{
    fn badge(&self) -> u64
    {
        self.badge
    }
}

impl Drop for BadgeReservation<'_>
{
    fn drop(&mut self)
    {
        // A set this reservation held last stays on the table's freed list,
        // which the next teardown or release returns to memmgr: the drop has
        // no IPC buffer to call it with.
        let ended = self.tables.lock().table.release_badge(self.badge);
        crate::job_control::post_job_end(&ended);
    }
}

/// procmgr's process table and recent-exits ring, behind the one lock its
/// request workers and its reaper share (`services/procmgr/README.md`
/// § Concurrency). Every holder of the lock makes only syscalls that do not
/// block on another process, and an IPC call is made after the lock is
/// released, with one departure: a growth of procmgr's heap calls memmgr,
/// which does not call procmgr. A log line calls nothing, since procmgr's log
/// sender sends it, unless no sender could be started: it then calls logd,
/// which answers without waiting on the lock, for a bounded time
/// (`services/procmgr/README.md` § Log sender).
///
/// The stop thread waits on `stops`, with the lock released, for a marked
/// process to stop, and the teardown threads on `teardowns` for a teardown
/// that may begin (`crate::endings`). An event of a process's holds waits on
/// `holds`, with the lock released, for the commit of the one in flight
/// before it, at most one kernel hold or release (`job_control::transition`).
/// The retire thread waits on `retired` for a sweep that retired a thread.
pub struct Tables
{
    state: Mutex<TableState>,
    stops: Condvar,
    teardowns: Condvar,
    holds: Condvar,
    retired: Condvar,
}

/// What [`Tables`] guards.
pub struct TableState
{
    pub table: ProcessTable,
    pub recent: RecentExits,
    /// The identities of the last ended processes created from an app, which
    /// `QUERY_SENDER_IDENTITY` answers from once a sender has ended; each is
    /// recorded as its process's end is settled, and its own end as the
    /// process is stopped (`crate::endings`).
    pub ended_identities: process_table::app_create::EndedIdentities,
}

impl Tables
{
    /// An empty table and ring.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            state: Mutex::new(TableState {
                table: ProcessTable::new(),
                recent: RecentExits::new(),
                ended_identities: process_table::app_create::EndedIdentities::new(),
            }),
            stops: Condvar::new(),
            teardowns: Condvar::new(),
            holds: Condvar::new(),
            retired: Condvar::new(),
        }
    }

    /// Wait, with the lock `state` holds released, until a commit of a
    /// process's holds, or the end of a verb on a job (a start of a member a
    /// stop holds among them), wakes the waiters
    /// ([`Tables::notify_holds`]), and return the lock taken again.
    pub fn wait_holds<'a>(&self, state: MutexGuard<'a, TableState>) -> MutexGuard<'a, TableState>
    {
        self.holds
            .wait(state)
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Wake every event of a process's holds waiting for a commit, and every
    /// verb on a job waiting for the one before it to end
    /// ([`Tables::wait_holds`]). Called with no lock held.
    pub fn notify_holds(&self)
    {
        self.holds.notify_all();
    }

    /// Lock the table and the ring. procmgr is built with `panic = "abort"`,
    /// so no holder unwinds and a poisoned lock is never seen; it is taken as
    /// it is.
    pub fn lock(&self) -> MutexGuard<'_, TableState>
    {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wait, with the lock `state` holds released, until a hold marks a
    /// process ([`Tables::wake_stops`]), and return the lock taken again. The
    /// stop thread's alone.
    pub fn wait_stops<'a>(&self, state: MutexGuard<'a, TableState>) -> MutexGuard<'a, TableState>
    {
        self.stops
            .wait(state)
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Wake the stop thread. Called with no lock held, after a hold that may
    /// have marked a process.
    pub fn wake_stops(&self)
    {
        self.stops.notify_one();
    }

    /// Wait, with the lock `state` holds released, until a teardown may begin
    /// ([`Tables::wake_teardowns`]), and return the lock taken again. The
    /// teardown threads' alone.
    pub fn wait_teardowns<'a>(
        &self,
        state: MutexGuard<'a, TableState>,
    ) -> MutexGuard<'a, TableState>
    {
        self.teardowns
            .wait(state)
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Wake the teardown threads. Called with no lock held, after a hold that
    /// stopped a process, ended a teardown, which its parent's and its tree's
    /// next one wait for, or released a reclaim.
    pub fn wake_teardowns(&self)
    {
        self.teardowns.notify_all();
    }

    /// Wait, with the lock `state` holds released, until a sweep retires a
    /// thread ([`sweep_registry`]), and return the lock taken again. The retire
    /// thread's alone.
    pub fn wait_retired<'a>(&self, state: MutexGuard<'a, TableState>)
    -> MutexGuard<'a, TableState>
    {
        self.retired
            .wait(state)
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// Draw the entropy one bootstrap-layout choice consumes (ASLR, #39).
///
/// `None` means the draw failed — a kernel-contract violation once the pool
/// is seeded, which it is before any userspace runs.
fn draw_layout_entropy() -> Option<[u8; process_layout::LAYOUT_ENTROPY_BYTES]>
{
    let mut entropy = [0u8; process_layout::LAYOUT_ENTROPY_BYTES];
    let n = syscall::getrandom(&mut entropy).ok()?;
    (n == entropy.len() as u64).then_some(entropy)
}

/// Choose a child's bootstrap layout from fresh entropy, degrading to the
/// deterministic default layout (with a log line) if the draw fails.
fn choose_child_layout() -> ProcessLayout
{
    let entropy = draw_layout_entropy();
    if entropy.is_none()
    {
        std::os::seraph::log!(warn: "layout entropy draw failed");
    }
    choose_process_layout(entropy.as_ref())
}

/// Whether a child's `ET_DYN` image with load span `[span_min, span_end)` may
/// load at `bias`: against the image zone sized to the address space, which
/// every process of this boot shares with procmgr (`std::os::seraph::user_va_top`).
fn child_image_fits(bias: u64, span_min: u64, span_end: u64) -> bool
{
    let zones = process_layout::growth_zones(std::os::seraph::user_va_top());
    process_layout::validate_image_placement_below(bias, span_min, span_end, zones.image_zone_end)
}

/// Draw an `ET_DYN` image load bias (ASLR, #39), degrading to the window base
/// (never bias 0 — the image still relocates through the single PIE path)
/// with a log line if the entropy draw fails.
fn choose_image_bias_or_default() -> u64
{
    if let Ok(r) = syscall::random_u64()
    {
        return process_layout::choose_image_bias(r);
    }
    std::os::seraph::log!(warn: "image-bias entropy draw failed");
    process_layout::IMAGE_WINDOW.base
}

/// The `POST` cap on the death queue of the logd instance that registered
/// last (`procmgr_labels::REGISTER_DEATH_EQ`); zero before the first
/// registration. Every teardown after a registration posts the dead process's
/// death entry to it ([`forward_death_to_logd`]), so the queue carries no
/// death-observer nodes and no pool of its own bounds the processes logd
/// hears of.
///
/// A leaf lock: its holder makes one non-blocking syscall, the post of a
/// death or the swap of a registration, takes no other lock and makes no IPC
/// call (`services/procmgr/README.md` § Concurrency). A forward holds it
/// across its post, so the cap a registration replaces, which the
/// registration's handler deletes once the swap is made, is never posted to
/// after its deletion, and its slot is never reused under a post.
static LOGD_DEATH_EQ: Mutex<u64> = Mutex::new(0);

/// Install `logd_eq`, the `POST` cap on a registering logd instance's death
/// queue, in place of the cap a previous registration installed, which this
/// returns (zero for none) for the caller to delete. Called by
/// `REGISTER_DEATH_EQ`'s handler, which serves only a `DEATH_EQ_AUTHORITY`
/// caller.
///
/// Each registration replaces the last, so a restarted logd's queue takes
/// every death after its registration. A badge is set once, so only a holder
/// of an un-badged source on procmgr's endpoint can mint the authority
/// (`docs/capability-model.md` § Kernel guarantees): svcmgr, which mints it
/// for each logd launch alone, and init until its reap. The queue a
/// registration replaces is the one of the instance svcmgr destroyed before
/// it created the registering one.
pub fn install_logd_death_eq(logd_eq: u64) -> u64
{
    let mut current = LOGD_DEATH_EQ.lock().unwrap_or_else(PoisonError::into_inner);
    core::mem::replace(&mut *current, logd_eq)
}

/// `SYS_EVENT_POST`'s refusal of a post to a full queue.
const QUEUE_FULL: i64 = SyscallError::QueueFull as i64;

/// Post the death entry `(exit_reason, badge)` of a process procmgr tears
/// down to the death queue logd registered last, so logd evicts the process's
/// slot. A no-op before logd registers. A post the full queue refuses is
/// dropped, as the kernel drops a post to a full observer queue: logd's drain
/// of the full queue starts its resync, which evicts the slot. The post is
/// made under [`LOGD_DEATH_EQ`]'s lock, and a failure's log line after it.
pub(crate) fn forward_death_to_logd(badge: u64, exit_reason: u64)
{
    let entry = syscall::EventEntry {
        payload: exit_reason,
        tag: badge,
    };
    let posted = {
        let logd_eq = LOGD_DEATH_EQ.lock().unwrap_or_else(PoisonError::into_inner);
        if *logd_eq == 0
        {
            return;
        }
        syscall::event_post_entry(*logd_eq, entry)
    };
    match posted
    {
        Ok(()) | Err(QUEUE_FULL) => (),
        Err(e) =>
        {
            std::os::seraph::log!(warn: "death forward to logd failed, badge={badge} err={e}");
        }
    }
}

// Pure process-table, badge, recent-exit, and create-request argv/env logic
// (`decode_header`, `checked_total`, `ArgvEnvTally`) lives in the
// host-testable `procmgr-process-table` crate; the syscall/IPC-bearing
// operations below stay in the service and drive its lookups. Re-exported so
// the `process::{ProcessTable, ProcessEntry, RecentExits}` paths `main.rs`
// uses, and its `process::split_create_caps` call sites in the create
// handlers, resolve through this module.
pub use process_table::{
    ArgvEnvRefusal, CreateTailCaps, ImageSpan, ProcessEntry, ProcessTable, QueryState, RecentExits,
    draw_process_badge, release_token_badge, resolve_spawn_sched, split_create_caps,
};

// ── Process table (impure operations) ─────────────────────────────────────────

/// Service-private extension trait carrying the syscall/IPC-bearing
/// operations on the (now-foreign) [`ProcessTable`]. Rust forbids inherent
/// `impl` blocks on a type from another crate, so the pipe- and
/// namespace-configuration methods — which `cap_copy`, `cap_delete`, and map
/// the child's `ProcessInfo` page — live here as a trait the service alone
/// sees. Pure slot/badge logic stays on the type itself in the crate.
///
/// `pub(crate)` so the IPC dispatch handlers in `main.rs` can bring it into
/// scope and keep calling `table.configure_pipe(..)` / `configure_namespace(..)`
/// with the original method syntax.
pub(crate) trait TableExt
{
    fn configure_pipe(
        &mut self,
        badge: u64,
        self_aspace: u64,
        direction: u64,
        memory_cap: u64,
        data_notification: u64,
        space_notification: u64,
    ) -> Result<(), u64>;

    fn configure_namespace(&mut self, badge: u64, root_cap: u64, cwd_cap: u64) -> Result<(), u64>;

    fn configure_creator(
        &mut self,
        badge: u64,
        self_aspace: u64,
        endpoint: u64,
        rounds: u32,
    ) -> Result<(), u64>;
}

impl TableExt for ProcessTable
{
    /// Install one direction's shmem pipe on a suspended child
    /// identified by `badge`.
    ///
    /// `direction` is one of `ipc::procmgr_labels::PIPE_DIR_STDIN`,
    /// `PIPE_DIR_STDOUT`, `PIPE_DIR_STDERR`. The three caps are
    /// `cap_copy`'d into the child's `CSpace` with `RIGHTS_MEM_MAP_RW` for
    /// the memory cap and `RIGHTS_ALL` for the two notifications. Per pipe,
    /// each end rings one notification and waits on the other (the writer
    /// rings `data` and waits on `space`, the reader the reverse, each
    /// ringing only for a wait its peer announced in the ring header; the
    /// parent's death bridge rings both), and both ends hold both caps with
    /// Notify and Wait rights (`abi/process-abi` `ProcessInfo` pipe fields),
    /// so the child's copies carry Notify and Wait whichever end it holds.
    /// The resulting slot indices are written into the matching
    /// `<dir>_memory_cap` / `<dir>_data_notification_cap` /
    /// `<dir>_space_notification_cap` fields of the child's `ProcessInfo`.
    ///
    /// Each direction is configured at most once before start; different
    /// directions are independent. Every check precedes the copies, and a
    /// copy that fails revokes the copies already made, so a rejected call
    /// installs nothing in the child. (procmgr has no syscall that deletes a
    /// slot in another `CSpace`, so an installed triple cannot be replaced.)
    ///
    /// # Errors
    /// - `procmgr_errors::INVALID_BADGE` — no entry for `badge`.
    /// - `procmgr_errors::ALREADY_STARTED` — target is already running.
    /// - `procmgr_errors::INVALID_ARGUMENT` — bad direction selector, any
    ///   cap is zero, or the direction is already configured.
    /// - `procmgr_errors::OUT_OF_MEMORY` — mapping / `cap_copy` failure.
    fn configure_pipe(
        &mut self,
        badge: u64,
        self_aspace: u64,
        direction: u64,
        memory_cap: u64,
        data_notification: u64,
        space_notification: u64,
    ) -> Result<(), u64>
    {
        if memory_cap == 0 || data_notification == 0 || space_notification == 0
        {
            return Err(procmgr_errors::INVALID_ARGUMENT);
        }
        if !matches!(
            direction,
            ipc::procmgr_labels::PIPE_DIR_STDIN
                | ipc::procmgr_labels::PIPE_DIR_STDOUT
                | ipc::procmgr_labels::PIPE_DIR_STDERR
        )
        {
            return Err(procmgr_errors::INVALID_ARGUMENT);
        }
        let entry = self
            .find_mut_by_badge(badge)
            .ok_or(procmgr_errors::INVALID_BADGE)?;
        if entry.started
        {
            return Err(procmgr_errors::ALREADY_STARTED);
        }
        let pi_memory = entry.pi_memory_cap;
        let child_cspace = entry.cspace_cap;

        let scratch = ScratchMapping::map(self_aspace, pi_memory, 1, syscall::MAP_WRITABLE)
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
        let scratch_va = scratch.va();

        // SAFETY: scratch_va is mapped writable for one page; PI struct
        // lives at offset 0 per the ABI.
        let pi = unsafe { process_abi::process_info_mut(scratch_va) };

        let fields = match direction
        {
            ipc::procmgr_labels::PIPE_DIR_STDIN => (
                &mut pi.stdin_memory_cap,
                &mut pi.stdin_data_notification_cap,
                &mut pi.stdin_space_notification_cap,
            ),
            ipc::procmgr_labels::PIPE_DIR_STDOUT => (
                &mut pi.stdout_memory_cap,
                &mut pi.stdout_data_notification_cap,
                &mut pi.stdout_space_notification_cap,
            ),
            _ => (
                &mut pi.stderr_memory_cap,
                &mut pi.stderr_data_notification_cap,
                &mut pi.stderr_space_notification_cap,
            ),
        };
        if *fields.0 != 0
        {
            return Err(procmgr_errors::INVALID_ARGUMENT);
        }

        let [memory_slot, data_slot, space_slot] = copy_all_into_child(
            child_cspace,
            [
                (memory_cap, syscall::RIGHTS_MEM_MAP_RW),
                (data_notification, syscall::RIGHTS_ALL),
                (space_notification, syscall::RIGHTS_ALL),
            ],
        )
        .ok_or(procmgr_errors::OUT_OF_MEMORY)?;
        *fields.0 = memory_slot;
        *fields.1 = data_slot;
        *fields.2 = space_slot;

        Ok(())
    }

    /// Install per-process root and (optional) cwd caps on a suspended
    /// child. Caps are consumed: ownership transfers to the entry on
    /// success and they are `cap_delete`'d on failure (so the wire-side
    /// caller never has to worry about cleanup after a successful call
    /// returns). Previously-installed caps are `cap_delete`'d procmgr-
    /// side before being replaced.
    ///
    /// # Errors
    /// - `procmgr_errors::INVALID_BADGE` — no entry for `badge` (caps dropped).
    /// - `procmgr_errors::ALREADY_STARTED` — target is already running (caps dropped).
    /// - `procmgr_errors::INVALID_ARGUMENT` — `root_cap` is zero.
    fn configure_namespace(&mut self, badge: u64, root_cap: u64, cwd_cap: u64) -> Result<(), u64>
    {
        if root_cap == 0
        {
            if cwd_cap != 0
            {
                let _ = syscall::cap_delete(cwd_cap);
            }
            return Err(procmgr_errors::INVALID_ARGUMENT);
        }
        let Some(entry) = self.find_mut_by_badge(badge)
        else
        {
            let _ = syscall::cap_delete(root_cap);
            if cwd_cap != 0
            {
                let _ = syscall::cap_delete(cwd_cap);
            }
            return Err(procmgr_errors::INVALID_BADGE);
        };
        if entry.started
        {
            let _ = syscall::cap_delete(root_cap);
            if cwd_cap != 0
            {
                let _ = syscall::cap_delete(cwd_cap);
            }
            return Err(procmgr_errors::ALREADY_STARTED);
        }
        if entry.namespace_override != 0
        {
            let _ = syscall::cap_delete(entry.namespace_override);
        }
        entry.namespace_override = root_cap;
        if entry.cwd_override != 0
        {
            let _ = syscall::cap_delete(entry.cwd_override);
        }
        entry.cwd_override = cwd_cap;
        Ok(())
    }

    /// Install `endpoint`, a checked endpoint SEND
    /// (`process_table::creator::check_request`), as the creator endpoint of
    /// the suspended child identified by `badge`, whose rounds protocol is
    /// `rounds`: a copy in the child's `CSpace`, descended from `endpoint`
    /// through a procmgr-side intermediate ([`copy_all_into_child`]), and the
    /// `ProcessInfo` fields `creator_endpoint_cap` and `creator_rounds`.
    /// The caller deletes `endpoint` whatever the outcome.
    ///
    /// # Errors
    /// As `process_table::creator::check_target` says, and
    /// `procmgr_errors::OUT_OF_MEMORY` when the page cannot be mapped or the
    /// copy fails, which then installs nothing.
    fn configure_creator(
        &mut self,
        badge: u64,
        self_aspace: u64,
        endpoint: u64,
        rounds: u32,
    ) -> Result<(), u64>
    {
        use process_table::creator::{CreatorTarget, check_target};
        let entry = self.find_mut_by_badge(badge);
        let restored = entry.as_ref().is_some_and(|e| e.start_sp != 0);
        // The page is read only for a child that may take the endpoint.
        check_target(
            entry.as_ref().map(|e| CreatorTarget {
                started: e.started,
                has_creator: false,
                restored,
            }),
            rounds,
        )?;
        let Some(entry) = entry
        else
        {
            return Err(procmgr_errors::INVALID_BADGE);
        };
        let scratch =
            ScratchMapping::map(self_aspace, entry.pi_memory_cap, 1, syscall::MAP_WRITABLE)
                .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
        // SAFETY: the scratch mapping is writable for one page; the
        // ProcessInfo struct lives at offset 0 per the ABI.
        let pi = unsafe { process_abi::process_info_mut(scratch.va()) };
        check_target(
            Some(CreatorTarget {
                started: false,
                has_creator: pi.creator_endpoint_cap != 0,
                restored,
            }),
            rounds,
        )?;
        let [slot] = copy_all_into_child(entry.cspace_cap, [(endpoint, syscall::RIGHTS_ALL)])
            .ok_or(procmgr_errors::OUT_OF_MEMORY)?;
        pi.creator_endpoint_cap = slot;
        pi.creator_rounds = rounds;
        Ok(())
    }
}

/// Copy each `(cap, rights)` pair into `child_cspace`, all or none. A pair
/// whose cap is `0` is skipped, and its slot is `0`.
///
/// Each copy is made from a procmgr-side intermediate derived from the cap,
/// so the child's copy descends from that intermediate alone. If a derive or
/// copy fails, revoking the intermediates removes the copies already made
/// from the child's `CSpace` (a revoke reaches descendants across the
/// boundary, per `docs/capability-model.md` § Revocation) without touching
/// any other descendant of the caller's caps. The intermediates are deleted
/// either way; the child's copies outlive them.
///
/// Returns the child-side slots, or `None` with nothing installed.
fn copy_all_into_child<const N: usize>(child_cspace: u64, caps: [(u64, u64); N])
-> Option<[u64; N]>
{
    let mut intermediates = [0u64; N];
    let mut slots = [0u64; N];
    let mut complete = true;
    for ((&(cap, rights), intermediate_slot), child_slot) in caps
        .iter()
        .zip(intermediates.iter_mut())
        .zip(slots.iter_mut())
    {
        if cap == 0
        {
            continue;
        }
        let Ok(intermediate) = syscall::cap_derive(cap, rights)
        else
        {
            complete = false;
            break;
        };
        *intermediate_slot = intermediate;
        let Ok(slot) = syscall::cap_copy(intermediate, child_cspace, rights)
        else
        {
            complete = false;
            break;
        };
        *child_slot = slot;
    }
    for &intermediate in &intermediates
    {
        if intermediate == 0
        {
            continue;
        }
        if !complete
        {
            let _ = syscall::cap_revoke_all(intermediate);
        }
        let _ = syscall::cap_delete(intermediate);
    }
    complete.then_some(slots)
}

// ── Result type ─────────────────────────────────────────────────────────────

/// The executable a child an app's entry made runs, which its `ProcessInfo`
/// names (`process_abi::ProcessInfo::exec_name`): the identifier of the app
/// whose seal lists it and its seal path there
/// (`crate::app_create::LoadedApp::exec_name`); for an agent, no identifier
/// and the path its creator walked to its executable
/// (`process_abi::ProcessInfo::agent_exec`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExecName<'a>
{
    pub identifier: &'a [u8],
    pub path: &'a [u8],
}

impl ExecName<'_>
{
    /// No executable name: a child no app's entry made.
    pub const NONE: Self = ExecName {
        identifier: &[],
        path: &[],
    };
}

/// The creator endpoint a create carries (its cap[1], `0` for none) and the
/// rounds protocol it serves there
/// (`process_table::creator::create_rounds`), which [`populate_child_info`]
/// installs in the child.
#[derive(Clone, Copy)]
pub struct CreatorEndpoint
{
    pub cap: u64,
    pub rounds: u32,
}

/// The binary a create loads (`create_process_from_bytes`): the key that
/// names it by its body ([`ImageKey`]), which the child's entry keeps, and
/// the executable its `ProcessInfo` names.
#[derive(Clone, Copy)]
pub struct Image<'a>
{
    pub key: &'a ImageKey,
    pub exec: ExecName<'a>,
}

/// Result of a successful process creation call.
pub struct CreateResult
{
    /// Badged endpoint cap for the caller to use with `START_PROCESS`: a
    /// process handle, or a launcher handle for a `CREATE_FROM_APP` child
    /// (`process_table::CreatorHandle`).
    pub process_handle: u64,
    /// Derived Thread cap to transfer to caller (CONTROL right); `0` for a
    /// `CREATE_FROM_APP` child, whose creator holds no capability of its
    /// threads.
    pub thread_for_caller: u64,
    /// The child's process badge (its table key), so a create whose reply
    /// cannot be delivered can destroy the child.
    pub badge: u64,
    /// The max in pages the child's memmgr budget node took after memmgr's
    /// clamp, `u64::MAX` for none: the create reply's `data[0]`.
    pub memory_max: u64,
    /// Slot in procmgr's `CSpace` of the child's node handle, the create
    /// reply's last cap (`procmgr_labels::CREATE_NODE_HANDLE`); `0` when not
    /// asked for. The reply moves it to the creator; every path that does not
    /// reply it deletes it.
    pub node_handle: u64,
    /// The load bias the child's image took (`0` for an `ET_EXEC` image),
    /// which the request's handler logs once it has replied (`log_spawn` in
    /// `main.rs`).
    pub image_bias: u64,
    /// The child's name, its `argv[0]`, which the bias line names.
    pub name: process_table::ProcessName,
}

/// Resolved placement for a child, produced by `crate::resolve_create_sched`
/// from the create-label fields and the creator: its scheduling and its
/// memmgr registration. Invariant: `1 <= priority <= band_max <=`
/// [`ipc::sched_policy::PROCMGR_PRIORITY`], below the baseline's top,
/// `MEMMGR_PRIORITY` (`process_table::Creator::UNBADGED`).
#[derive(Clone, Copy)]
pub struct ChildSched
{
    /// Priority level the child's initial thread is created at.
    pub priority: u8,
    /// Upper bound of the baseline `SchedControl` band minted into the
    /// child (`[1, band_max]`).
    pub band_max: u8,
    /// How the child registers with memmgr (`process_table::child_budget`):
    /// its physical-address class, its budget node's parent, reserve
    /// membership, and max.
    pub budget: process_table::ChildBudget,
    /// The signature policy: the creator's until the child's image is
    /// verified, the roles the image may hold; then the child's own
    /// (`process_table::sign_policy::child_roles`), which its entry keeps.
    pub sign_roles: objsig::RoleSet,
    /// The badge the create request came on, the child's parent in the
    /// process tree: a live process, or `0` for the un-badged creator.
    pub creator: u64,
    /// Whether the label set `procmgr_labels::CREATE_CONTAIN`.
    pub contained: bool,
    /// Whether the child is a fatal service the un-badged creator asked
    /// with `procmgr_labels::CREATE_FATAL` (`process_table::child_fatal`).
    pub fatal: bool,
    /// The kind of badge the create came on: a session creator's makes the
    /// child root a session tree its holder may configure
    /// (`process_table::ProcessEntry::session_root`).
    pub on: process_table::CreateOn,
    /// Whether the label set `procmgr_labels::CREATE_PRIVATE_IMAGE`, which on
    /// a session creator marks the tree the child roots
    /// (`process_table::jobs::TreeAttrs::private_image`).
    pub private_image: bool,
    /// The set of the tree creator the create came on, which the child is
    /// recorded with in place of its creator's
    /// (`process_table::ProcessTable::reserve_badge_with`); `None` for a
    /// create on any other badge.
    pub trust_set: Option<u64>,
    /// Slot in procmgr's `CSpace` of the child's copy of its creator's log
    /// source (`process_table::ProcessEntry::log_source`), which the child's
    /// entry takes at its insert; `0` for the master log endpoint, and for a
    /// child created on a session creator, whose source its tree
    /// configuration states (`procmgr_labels::TREE_LOG_SOURCE`).
    pub log_source: u64,
}

/// What memmgr's `REGISTER_PROCESS` reply gave procmgr for a child
/// (`crate::register_with_memmgr`): the child-billed SEND cap, the child's
/// memmgr badge, and the max its budget node took. A failed registration is
/// [`MemmgrRegistration::NONE`], with memmgr's refusal when memmgr refused it.
#[derive(Clone, Copy)]
pub struct MemmgrRegistration
{
    /// Slot in procmgr's `CSpace` of the badged SEND memmgr minted for the
    /// child; `0` when the registration failed.
    pub cap: u64,
    /// The child's memmgr badge, sent back in `PROCESS_DIED`.
    pub badge: u64,
    /// The max in pages the child's node took after memmgr's clamp
    /// (`data[1]` of the reply), `u64::MAX` for none.
    pub max: u64,
    /// Slot in procmgr's `CSpace` of the node handle to the child's budget
    /// node (`caps[1]` of the reply, with `REGISTER_NODE_HANDLE`); `0` for
    /// none.
    pub node_handle: u64,
    /// memmgr's error code when it refused the registration, which the create
    /// answers as [`process_table::memmgr_refusal`] does; `0` otherwise.
    pub refusal: u64,
}

impl MemmgrRegistration
{
    /// No registration: memmgr is unwired, or refused or failed the call.
    pub const NONE: Self = Self {
        cap: 0,
        badge: 0,
        max: u64::MAX,
        node_handle: 0,
        refusal: 0,
    };
}

// ── Child setup helpers ─────────────────────────────────────────────────────

/// Universal bootstrap caps procmgr threads through into every child.
///
/// Procmgr's own service endpoint plus the log-cap derivation source.
///
/// The child receives a SEND on `procmgr_endpoint` badged with its process
/// badge, so it can call procmgr, and, unless its start installs it, a SEND
/// derived from `log_send_source` and badged the same way, so `seraph::log!`
/// writes go directly to the logd its tree logs to with the kernel-attached
/// identity.
///
/// Stdio caps (stdin, stdout, stderr) are intentionally NOT part of this
/// struct: they are not a universal property of processes, and each can
/// route to a different endpoint. A spawner that wants the child to have
/// any stdio pipe wiring installs it via separate `CONFIGURE_PIPE`
/// IPCs (one per piped direction) between `CREATE_PROCESS` and
/// `START_PROCESS`.
pub struct UniversalCaps
{
    pub procmgr_endpoint: u64,
    /// The un-badged SEND the child's log SEND is derived from
    /// (`child_log_source`): a copy of the creator's session log source when
    /// it has one, else procmgr's own on the system's master log endpoint.
    /// Zero for a child whose log SEND its start installs
    /// ([`start_log_source`]), and when procmgr has no log endpoint: the
    /// create then leaves `pi.log_send_cap` zero, and a child never given one
    /// drops what it logs.
    pub log_send_source: u64,
    /// Badged SEND cap on memmgr's service endpoint, freshly minted by
    /// `memmgr_labels::REGISTER_PROCESS` for this child. The cap lives in
    /// procmgr's `CSpace` on entry; `populate_child_info` copies it into
    /// the child's `CSpace` and records the destination slot in
    /// `ProcessInfo.memmgr_endpoint_cap`. Zero when memmgr is not yet
    /// reachable (procmgr itself, init); the child's heap-bootstrap then
    /// no-ops and the child cannot allocate.
    pub memmgr_endpoint: u64,
    /// Memmgr-side process badge paired with `memmgr_endpoint`. Sent in
    /// `memmgr_labels::PROCESS_DIED` at child teardown so memmgr can
    /// reclaim the right ledger entry. Zero when memmgr is not wired.
    pub memmgr_badge: u64,
    /// The max in pages the child's memmgr budget node took
    /// (`MemmgrRegistration::max`), `u64::MAX` for none; relayed in the
    /// create reply.
    pub memmgr_max: u64,
    /// Un-badged SEND cap on svcmgr's service endpoint, sourced from
    /// the slot procmgr received during init bootstrap. Used as the
    /// `cap_derive_badge` source for minting a per-child badged SEND
    /// (badge = child's process badge) attenuated to QUERY-only rights.
    /// The minted cap is installed in `ProcessInfo.service_registry_cap`
    /// and is how a child resolves service names via
    /// `svcmgr_labels::QUERY_ENDPOINT`. Zero when svcmgr is not yet
    /// reachable, and for a child in a session tree, which holds no
    /// registry; such a child receives zero in `pi.service_registry_cap`
    /// and `registry_client::lookup` no-ops.
    pub registry_send_source: u64,
    /// Baseline `SchedControl` cap in procmgr's `CSpace` (procmgr's own
    /// `ProcessInfo.sched_control_cap`, band
    /// `[1, sched_policy::BASELINE_PRIORITY_MAX]`). Source of every child's
    /// band: one `cap_copy_range` of its levels `[1, band_max]` into the
    /// child's `CSpace`, `band_max` being at most `PROCMGR_PRIORITY`, below the
    /// baseline's top; the result is recorded in the child's
    /// `ProcessInfo.sched_control_cap`. Also the authority procmgr invokes to
    /// create child threads at their assigned level. Zero when procmgr was
    /// given no baseline; children then receive zero, are created at the floor,
    /// and cannot set any priority.
    pub sched_baseline: u64,
    /// Whether the child is demand-paged ([`Paging`]).
    pub paging: Paging,
    /// The handle the create's reply gives its creator
    /// (`process_table::CreatorHandle`).
    pub handle: process_table::CreatorHandle,
    /// Procmgr's own (procmgr-badged) SEND cap on memmgr's endpoint, used to
    /// issue the procmgr-only `DELEGATE_ASPACE`. Distinct from
    /// [`Self::memmgr_endpoint`] (the child's badged cap). Zero when memmgr is
    /// not reachable.
    pub self_memmgr_ep: u64,
}

/// Whether a child is demand-paged. Demand paging is the default; a child is
/// pinned only when the caller set `procmgr_labels::CREATE_PINNED` (a DMA
/// driver that must be eager-mapped). For a demand-paged child,
/// `finalize_creation` delegates the child `AddressSpace` to memmgr, binds the
/// child's main-thread fault handler to it, and, once both took effect,
/// advertises the pager in `ProcessInfo` (`advertise_pager`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Paging
{
    /// Served by memmgr's default system pager.
    Demand,
    /// Eager-mapped, with no pager.
    Pinned,
}

impl Paging
{
    /// The paging a create request's `label` asks for.
    #[must_use]
    pub const fn of_label(label: u64) -> Self
    {
        if label & ipc::procmgr_labels::CREATE_PINNED == 0
        {
            Self::Demand
        }
        else
        {
            Self::Pinned
        }
    }
}

/// TLS template metadata extracted from a child's `PT_TLS` segment,
/// propagated verbatim into `ProcessInfo` for spawned-thread block
/// population. `memsz == 0` signals "binary has no TLS segment".
#[derive(Clone, Copy, Default)]
pub struct ChildTlsTemplate
{
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

/// Result of `prepare_main_tls`: the memory cap procmgr retains for teardown
/// plus the `tls_base` VA of the main thread's first register file
/// (`SYS_THREAD_WRITE_REGS`).
///
/// Both fields are zero when the child has no `PT_TLS` segment.
#[derive(Clone, Copy, Default)]
pub struct MainTls
{
    pub memory_cap: u64,
    pub base_va: u64,
}

/// Pages procmgr maps at once while it copies a create request's argv and
/// env: the caller's pages and the child's each pass through one window of
/// this many pages, re-mapped for every chunk.
///
/// The window bounds procmgr's own page-table cost per create, which no
/// spawner funds, to the tables two 256 KiB spans need, whatever the blobs'
/// size; a larger window only saves map calls. The blobs themselves are
/// bounded by `process_abi::ARGV_ENV_MAX_PAGES` alone.
const ARGV_ENV_COPY_WINDOW_PAGES: u64 = 64;

/// The argv and env a create request carries: the caller's Memory cap and
/// its header, bounded by the cap and the argv/env region
/// ([`check_argv_env`]). The cap stays the handler's to delete.
pub struct ArgvEnvRequest
{
    cap: u64,
    header: ipc::procmgr_labels::ArgvEnvHeader,
    total: u64,
}

/// Check the argv and env of a create request that sets `CREATE_ARGV_ENV`:
/// decode the header at data word `first_word`, bound the blobs by
/// `argv_env_cap`'s size and by `process_abi::ARGV_ENV_MAX_BYTES`, and check
/// each blob's string count against its length. Maps and acquires nothing, so
/// the handler calls it before any resource and replies `INVALID_ARGUMENT` on
/// `Err`; the strings are checked on the child's copy ([`copy_argv_env`]).
///
/// # Errors
/// The [`ArgvEnvRefusal`] the header earns, and [`ArgvEnvRefusal::NotMemory`]
/// when `argv_env_cap` is not a Memory cap.
pub fn check_argv_env(
    req: &IpcMessage,
    first_word: usize,
    argv_env_cap: u64,
) -> Result<ArgvEnvRequest, ArgvEnvRefusal>
{
    let header = process_table::decode_header(req, first_word)?;
    let cap_bytes = syscall::cap_info(argv_env_cap, syscall_abi::CAP_INFO_MEMORY_SIZE)
        .map_err(|_| ArgvEnvRefusal::NotMemory)?;
    let total = process_table::checked_total(header, cap_bytes, process_abi::ARGV_ENV_MAX_BYTES)?;
    Ok(ArgvEnvRequest {
        cap: argv_env_cap,
        header,
        total,
    })
}

/// A child's argv/env region before it is mapped: the checked copy of the
/// blobs in pages on the child's memmgr account, and the header that locates
/// them. `memory` is zero, and nothing is mapped, for a child without argv
/// or env.
pub struct ChildArgvEnv
{
    memory: CapGuard,
    pages: u64,
    header: ipc::procmgr_labels::ArgvEnvHeader,
    /// The child's name, the first string of its argv (`LIST_PROCESSES`).
    name: process_table::ProcessName,
}

impl ChildArgvEnv
{
    /// The region of a child created without argv and env.
    pub fn empty() -> Self
    {
        Self {
            memory: CapGuard::new(0),
            pages: 0,
            header: ipc::procmgr_labels::ArgvEnvHeader::default(),
            name: process_table::ProcessName::EMPTY,
        }
    }
}

/// The argv/env region of a restored child: pages on its account, at
/// `child_memmgr_send`, holding the checkpoint's blobs, which `fill`
/// writes, located by `header`
/// (`process_table::restore::Layout::argv_env_header`) and checked as a
/// create's copy is (`process_table::ArgvEnvTally`).
///
/// # Errors
/// [`crate::memmgr_alloc_pages_contig`]'s code when memmgr does not supply
/// the pages; `OUT_OF_MEMORY` when they cannot be mapped in procmgr;
/// `fill`'s code; `NOT_RESTORABLE` when the blobs do not hold the strings
/// the header counts.
pub fn restored_argv_env(
    self_aspace: u64,
    child_memmgr_send: u64,
    ipc_buf: *mut u64,
    header: ipc::procmgr_labels::ArgvEnvHeader,
    fill: impl FnOnce(&mut [u8]) -> Result<(), u64>,
) -> Result<ChildArgvEnv, u64>
{
    // The header was bounded by `ARGV_ENV_MAX_BYTES`, so neither sum overflows.
    let total = header.args_bytes.saturating_add(header.env_bytes);
    if total == 0
    {
        return Ok(ChildArgvEnv::empty());
    }
    let pages = total.div_ceil(PAGE_SIZE);
    let memory = CapGuard::new(crate::memmgr_alloc_pages_contig(
        child_memmgr_send,
        pages,
        ipc_buf,
    )?);
    let scratch = ScratchMapping::map(self_aspace, memory.cap(), pages, syscall::MAP_WRITABLE)
        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
    // SAFETY: the scratch VA is mapped writable for `pages` pages, procmgr's
    // own, until `scratch` drops below; no other reference points into it.
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(
            scratch.va() as *mut u8,
            // At most `ARGV_ENV_MAX_BYTES`, page-rounded.
            pages.saturating_mul(PAGE_SIZE) as usize,
        )
    };
    fill(bytes)?;
    let mut tally = process_table::ArgvEnvTally::new(header);
    tally.feed(bytes.get(..total as usize).unwrap_or_default());
    drop(scratch);
    let name = tally.finish().map_err(|_| procmgr_errors::NOT_RESTORABLE)?;
    Ok(ChildArgvEnv {
        memory,
        pages,
        header,
        name,
    })
}

/// Why [`copy_argv_env`] took no copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgvEnvCopyError
{
    /// The create fails with this `procmgr_errors` code; everything
    /// [`copy_argv_env`] acquired is released.
    Reply(u64),
    /// A copy window's unmap failed, so pages of the child's run (writable)
    /// and of the caller's (read-only) may still be mapped in procmgr. The
    /// window's VA stays reserved; the handler withholds the child's memmgr
    /// record (it sends no `PROCESS_DIED`) and replies
    /// `ARGV_ENV_STILL_MAPPED`, on which the caller withholds its run, so
    /// memmgr re-grants no frame procmgr may still map.
    StillMapped,
}

impl ArgvEnvCopyError
{
    /// The `procmgr_errors` code the create replies.
    pub fn code(self) -> u64
    {
        match self
        {
            Self::Reply(code) => code,
            Self::StillMapped => procmgr_errors::ARGV_ENV_STILL_MAPPED,
        }
    }
}

/// Release the child's memmgr registration `mms` after [`copy_argv_env`]
/// failed with `e`: retire the record (`PROCESS_DIED`, which returns every
/// page billed to the child) for a [`ArgvEnvCopyError::Reply`], and withhold
/// it, slot and record kept, for [`ArgvEnvCopyError::StillMapped`], so
/// memmgr keeps out of its pool the frames procmgr may still map.
pub fn settle_failed_argv_env(mms: MemmgrSendGuard, e: ArgvEnvCopyError)
{
    if e == ArgvEnvCopyError::StillMapped
    {
        std::os::seraph::log!(
            warn: "argv/env copy left pages mapped"
        );
        let _ = mms.disarm();
    }
}

/// A failed map of [`CopyWindows::map`]: which window, and the kernel's
/// error.
enum WindowMapError
{
    /// The caller's pages (`src`): the error says whose fault it is.
    Src(i64),
    /// The child's pages (`dst`), which procmgr allocated: procmgr's
    /// resources ran out.
    Dst,
}

/// Two VA windows of [`ARGV_ENV_COPY_WINDOW_PAGES`] pages in procmgr's own
/// address space, the caller's and the child's pages mapped through them a
/// chunk at a time. Dropping it unmaps whatever is mapped and releases the
/// VA, unless an unmap failed (`stuck`): the VA then stays reserved, so no
/// later reservation lands on pages still mapped there.
struct CopyWindows
{
    self_aspace: u64,
    src: Option<ReservedRange>,
    dst: Option<ReservedRange>,
    mapped: u64,
    stuck: bool,
}

impl CopyWindows
{
    fn reserve(self_aspace: u64) -> Result<Self, ArgvEnvCopyError>
    {
        let oom = ArgvEnvCopyError::Reply(procmgr_errors::OUT_OF_MEMORY);
        let src = reserve_pages(ARGV_ENV_COPY_WINDOW_PAGES).map_err(|_| oom)?;
        let Ok(dst) = reserve_pages(ARGV_ENV_COPY_WINDOW_PAGES)
        else
        {
            unreserve_pages(src);
            return Err(oom);
        };
        Ok(Self {
            self_aspace,
            src: Some(src),
            dst: Some(dst),
            mapped: 0,
            stuck: false,
        })
    }

    fn src_va(&self) -> u64
    {
        self.src.as_ref().map_or(0, ReservedRange::va_start)
    }

    fn dst_va(&self) -> u64
    {
        self.dst.as_ref().map_or(0, ReservedRange::va_start)
    }

    /// Map `pages` pages, from page `offset` of each cap, at the two windows:
    /// `src` read-only, `dst` writable. The kernel maps page by page and stops
    /// at the first failure, so a failed map unmaps both windows' whole
    /// `pages`-page spans (unmapping a page that was never mapped is
    /// harmless) before it returns; an unmap that fails leaves `stuck` set.
    fn map(&mut self, src: u64, dst: u64, offset: u64, pages: u64) -> Result<(), WindowMapError>
    {
        self.unmap();
        let (aspace, src_va, dst_va) = (self.self_aspace, self.src_va(), self.dst_va());
        self.mapped = pages;
        // SAFETY: the window is a reservation from procmgr's arena that this
        // value owns, `pages` is at most its size, and no Rust object or IPC
        // page lies in it; the only accesses to it are the raw-pointer reads
        // of `copy_argv_chunk`, while it is mapped.
        let src_mapped = unsafe {
            std::os::seraph::mem_map_funded(
                src,
                aspace,
                src_va,
                offset,
                pages,
                syscall::MAP_FROM_CAP,
            )
        };
        let mapped = if let Err(code) = src_mapped
        {
            Err(WindowMapError::Src(code))
        }
        else
        {
            // SAFETY: as for the source window, with the raw-pointer writes
            // of `copy_argv_chunk`.
            let dst_mapped = unsafe {
                std::os::seraph::mem_map_funded(
                    dst,
                    aspace,
                    dst_va,
                    offset,
                    pages,
                    syscall::MAP_WRITABLE,
                )
            };
            dst_mapped.map_err(|_| WindowMapError::Dst)
        };
        if mapped.is_err()
        {
            self.unmap();
        }
        mapped
    }

    /// Unmap both windows' last-mapped spans, setting `stuck` when an unmap
    /// fails.
    fn unmap(&mut self)
    {
        if self.mapped == 0
        {
            return;
        }
        // SAFETY: the source window is this value's own reservation, mapped
        // at most `mapped` pages by `map`; nothing references it.
        let src = unsafe { syscall::mem_unmap(self.self_aspace, self.src_va(), self.mapped) };
        // SAFETY: the destination window is this value's own reservation,
        // mapped at most `mapped` pages by `map`; nothing references it.
        let dst = unsafe { syscall::mem_unmap(self.self_aspace, self.dst_va(), self.mapped) };
        self.stuck |= src.is_err() || dst.is_err();
        self.mapped = 0;
    }
}

impl Drop for CopyWindows
{
    fn drop(&mut self)
    {
        self.unmap();
        if self.stuck
        {
            std::os::seraph::log!(warn: "argv/env copy window unmap failed");
            return;
        }
        if let Some(src) = self.src.take()
        {
            unreserve_pages(src);
        }
        if let Some(dst) = self.dst.take()
        {
            unreserve_pages(dst);
        }
    }
}

/// Copy the blobs `request` describes into fresh pages on the child's memmgr
/// account (`child_memmgr_send`), through [`CopyWindows`], and check their
/// strings on the copy ([`process_table::ArgvEnvTally`]).
///
/// The caller's pages are read only by raw-pointer copies into the child's
/// pages, which no one else maps yet, so a caller that rewrites its pages
/// meanwhile changes only what the child receives, and the check covers
/// exactly that.
///
/// # Errors
/// [`ArgvEnvCopyError::Reply`] with `INVALID_ARGUMENT` when the copy fails
/// its string check or the kernel refuses the caller's pages for a reason
/// other than procmgr's memory (no map right, retyped bytes in the range),
/// with `LIMIT` when the max of the child's budget node or of an ancestor
/// refuses the pages, and with `OUT_OF_MEMORY` when memmgr cannot otherwise
/// supply them or procmgr cannot derive its caps or reserve or map its windows;
/// [`ArgvEnvCopyError::StillMapped`] when a window's unmap failed.
pub fn copy_argv_env(
    self_aspace: u64,
    child_memmgr_send: u64,
    ipc_buf: *mut u64,
    request: &ArgvEnvRequest,
) -> Result<ChildArgvEnv, ArgvEnvCopyError>
{
    use ArgvEnvCopyError::Reply;

    // Empty blobs, whose header counts no string (`checked_total`).
    if request.total == 0
    {
        return Ok(ChildArgvEnv::empty());
    }
    let pages = request.total.div_ceil(PAGE_SIZE);
    let (memory, src, dst) = copy_caps(child_memmgr_send, ipc_buf, request.cap, pages)?;
    let mut windows = CopyWindows::reserve(self_aspace)?;
    let mut tally = process_table::ArgvEnvTally::new(request.header);
    let mut offset = 0;
    let mut copied = Ok(());
    while offset < pages && copied.is_ok()
    {
        // The loop condition keeps `offset` below `pages`.
        let chunk_pages = pages.saturating_sub(offset).min(ARGV_ENV_COPY_WINDOW_PAGES);
        copied = copy_argv_chunk(
            &mut windows,
            &src,
            &dst,
            offset,
            chunk_pages,
            request,
            &mut tally,
        );
        // `chunk_pages` is at most `pages - offset`, so the sum is at most `pages`.
        offset = offset.saturating_add(chunk_pages);
    }
    let stuck = windows.stuck;
    drop(windows);
    if stuck
    {
        return Err(ArgvEnvCopyError::StillMapped);
    }
    copied?;
    let name = tally.finish().map_err(|refusal| {
        std::os::seraph::log!(warn: "create argv/env refused: {refusal:?}");
        Reply(procmgr_errors::INVALID_ARGUMENT)
    })?;
    Ok(ChildArgvEnv {
        memory,
        pages,
        header: request.header,
        name,
    })
}

/// The caps [`copy_argv_env`] copies through: the child's fresh run of
/// `pages` pages on its memmgr account, a map-only derivation of the
/// caller's `request_cap`, and a writable derivation of the child's run.
///
/// # Errors
/// [`ArgvEnvCopyError::Reply`] with [`crate::memmgr_alloc_pages_contig`]'s
/// code when memmgr does not supply the run, and with `OUT_OF_MEMORY` when a
/// derivation fails. A derivation masks rights the
/// source lacks rather than refusing them, so its failure is procmgr's own
/// slot shortfall; a caller's cap without the map right is refused when its
/// window is mapped.
fn copy_caps(
    child_memmgr_send: u64,
    ipc_buf: *mut u64,
    request_cap: u64,
    pages: u64,
) -> Result<(CapGuard, CapGuard, CapGuard), ArgvEnvCopyError>
{
    let oom = ArgvEnvCopyError::Reply(procmgr_errors::OUT_OF_MEMORY);
    let memory = CapGuard::new(
        crate::memmgr_alloc_pages_contig(child_memmgr_send, pages, ipc_buf)
            .map_err(ArgvEnvCopyError::Reply)?,
    );
    let src =
        CapGuard::new(syscall::cap_derive(request_cap, syscall::RIGHTS_MEM_MAP).map_err(|_| oom)?);
    let dst = CapGuard::new(
        syscall::cap_derive(memory.cap(), syscall::RIGHTS_MEM_MAP_RW).map_err(|_| oom)?,
    );
    Ok((memory, src, dst))
}

/// Copy the `chunk_pages` pages of the blobs from page `offset` through
/// `windows`, zero the child's page tail past the blobs, and feed the copy to
/// `tally`.
///
/// # Errors
/// [`ArgvEnvCopyError::Reply`] with `OUT_OF_MEMORY` when a window map fails
/// for want of procmgr's resources, and with `INVALID_ARGUMENT` when the
/// kernel refuses the caller's pages for any other reason.
fn copy_argv_chunk(
    windows: &mut CopyWindows,
    src: &CapGuard,
    dst: &CapGuard,
    offset: u64,
    chunk_pages: u64,
    request: &ArgvEnvRequest,
    tally: &mut process_table::ArgvEnvTally,
) -> Result<(), ArgvEnvCopyError>
{
    windows
        .map(src.cap(), dst.cap(), offset, chunk_pages)
        .map_err(|e| match e
        {
            WindowMapError::Src(code) if code != SyscallError::OutOfMemory as i64 =>
            {
                ArgvEnvCopyError::Reply(procmgr_errors::INVALID_ARGUMENT)
            }
            WindowMapError::Src(_) | WindowMapError::Dst =>
            {
                ArgvEnvCopyError::Reply(procmgr_errors::OUT_OF_MEMORY)
            }
        })?;
    // `chunk_pages` is at most the window size, so the product is small.
    let chunk_bytes = chunk_pages.saturating_mul(PAGE_SIZE) as usize;
    // `offset` is below `pages = ceil(total / PAGE_SIZE)`, so `offset * PAGE_SIZE` is below `total`.
    let blob_bytes = request
        .total
        .saturating_sub(offset.saturating_mul(PAGE_SIZE))
        .min(chunk_bytes as u64) as usize;
    // SAFETY: the source window maps `chunk_bytes` bytes read-only until the
    // next `map`, past which the value does not live, and `blob_bytes` is at
    // most that. The caller may write its pages meanwhile; procmgr reaches them
    // through this value alone.
    let lent = unsafe { shmem::PeerMemory::new(windows.src_va() as *const u8, blob_bytes) };
    // SAFETY: the destination window maps `chunk_bytes` writable bytes for
    // procmgr alone (the child is not running and maps no page of its run
    // yet), apart from the source window; the slice covers only it, and
    // nothing else writes it while the slice lives, until the next `map`.
    let dst_bytes =
        unsafe { core::slice::from_raw_parts_mut(windows.dst_va() as *mut u8, chunk_bytes) };
    // The page tail past the blobs carries no earlier owner's bytes.
    // `blob_bytes` is at most `chunk_bytes`, the window length, so the split
    // always succeeds.
    let Some((blob, tail)) = dst_bytes.split_at_mut_checked(blob_bytes)
    else
    {
        return Err(ArgvEnvCopyError::Reply(procmgr_errors::INVALID_ARGUMENT));
    };
    // `blob` is as long as the span, so the read is never refused.
    lent.read(0, blob)
        .map_err(|_| ArgvEnvCopyError::Reply(procmgr_errors::INVALID_ARGUMENT))?;
    tail.fill(0);
    // The tally checks the strings on the copy the child gets.
    tally.feed(blob);
    Ok(())
}

/// Pages of argv/env region a child's seed page-table pool covers without
/// funding: one last-level table's span. The region starts on the page after
/// the `ProcessInfo` page, so a region this size needs at most one
/// last-level table beyond the page's own, plus one table for each upper
/// level whose boundary it crosses, which the spare pages of the child's
/// seed pool (`ASPACE_RETYPE_PAGES`) hold; a larger region is funded in full
/// by [`fund_child_page_tables`].
const ARGV_ENV_SEED_COVERED_PAGES: u64 = 512;

/// Add to `child_aspace`'s page-table pool, from pages on the child's memmgr
/// account, the tables a `pages`-page argv/env region needs: one last-level
/// table per 512 pages plus the region's boundary and upper-level tables.
/// The whole need is added, so the region leaves the pool's existing budget
/// to the child's other surfaces. A region of at most
/// [`ARGV_ENV_SEED_COVERED_PAGES`] adds nothing.
///
/// # Errors
/// [`crate::memmgr_alloc_pages_contig`]'s code when memmgr does not supply the
/// pages; `OUT_OF_MEMORY` when the donation fails.
fn fund_child_page_tables(
    child_aspace: u64,
    child_memmgr_send: u64,
    pages: u64,
    ipc_buf: *mut u64,
) -> Result<(), u64>
{
    if pages <= ARGV_ENV_SEED_COVERED_PAGES
    {
        return Ok(());
    }
    // `pages` is a page count of a 64-bit byte total, so the sum cannot overflow.
    let table_pages = pages.div_ceil(512).saturating_add(4);
    let frame = CapGuard::new(crate::memmgr_alloc_pages_contig(
        child_memmgr_send,
        table_pages,
        ipc_buf,
    )?);
    // The address space's donation record holds its own reference on the
    // frames, so procmgr's slot is deleted when `frame` drops.
    syscall::pool_donate(frame.cap(), child_aspace, table_pages)
        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
    Ok(())
}

/// Map `argv_env`'s pages read-only into `child_aspace` directly after the
/// `ProcessInfo` page (`process_abi::ARGV_ENV_REGION_OFFSET`), funding the
/// child's page tables for them first.
///
/// # Errors
/// [`fund_child_page_tables`]'s code when the funding fails; `OUT_OF_MEMORY`
/// when the derivation or the map fails.
///
/// # Safety
/// `child_aspace` must name a child's address space, never procmgr's own:
/// the function maps pages into it, at the VA the child's layout leaves after
/// its `ProcessInfo` page, without checking what procmgr holds there.
unsafe fn map_child_argv_env(
    child_aspace: u64,
    child_memmgr_send: u64,
    ipc_buf: *mut u64,
    argv_env: &ChildArgvEnv,
    layout: &ProcessLayout,
) -> Result<(), u64>
{
    fund_child_page_tables(child_aspace, child_memmgr_send, argv_env.pages, ipc_buf)?;
    let ro = CapGuard::new(
        syscall::cap_derive(argv_env.memory.cap(), syscall::RIGHTS_MEM_MAP)
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?,
    );
    let Some(region_va) = layout
        .process_info_va
        .checked_add(process_abi::ARGV_ENV_REGION_OFFSET)
    else
    {
        return Err(procmgr_errors::OUT_OF_MEMORY);
    };
    // SAFETY: the caller's contract: `child_aspace` is a child's address
    // space, never procmgr's own, so the map changes nothing procmgr runs on.
    // The region lies inside the tail every layout leaves after the
    // `ProcessInfo` page (`process-layout` pins `1 + ARGV_ENV_MAX_PAGES` to it,
    // and `check_argv_env` bounded the pages by `ARGV_ENV_MAX_BYTES`). A
    // partial map is torn down with the child's address space when the
    // create fails.
    unsafe {
        syscall::mem_map(
            ro.cap(),
            child_aspace,
            region_va,
            0,
            argv_env.pages,
            syscall::MAP_FROM_CAP,
        )
    }
    .map_err(|_| procmgr_errors::OUT_OF_MEMORY)
}

/// The Memory caps [`populate_child_info`] leaves the child's table entry:
/// the `ProcessInfo` page's and the argv/env region's (zero without one).
/// Both guarded, so a later failure of the create releases them.
struct ChildInfoCaps
{
    pi_memory: CapGuard,
    argv_env_memory: CapGuard,
    /// The child's name, carried from its argv to its table entry.
    name: process_table::ProcessName,
}

impl ChildInfoCaps
{
    /// Hand both caps to the child's table entry, which now owns them.
    fn disarm(self)
    {
        let _ = self.pi_memory.disarm();
        let _ = self.argv_env_memory.disarm();
    }
}

/// Populate a `ProcessInfo` page for a child process and map it read-only,
/// with the argv/env region after it when `argv_env` carries any bytes, and
/// the executable name `exec` of a child an app's entry made.
///
/// Installs the creator endpoint cap (if any) and the procmgr service
/// endpoint into the child `CSpace` and records their slots in the child's
/// `ProcessInfo`, with the creator endpoint's rounds protocol. Stdio pipe slots (memory cap + two notification caps per
/// direction) are left zero here and are populated afterwards by
/// [`ProcessTable::configure_pipe`], which remaps the same `pi_memory`
/// writable, installs caller-supplied caps via `cap_copy` into the
/// child's `CSpace`, and writes the slot indices into the PI page. This
/// split keeps the core `CREATE_PROCESS` path stdio-agnostic and lets
/// spawners pipe each direction independently.
///
/// # Errors
/// `procmgr_errors::LIMIT` when the max of the child's budget node or of an
/// ancestor refuses the page or the argv/env region's page tables;
/// `procmgr_errors::INVALID_ARGUMENT` when `exec` names a half of the
/// executable name and not the other, or one past `ProcessInfo`'s bounds,
/// which no checked seal path or identifier is;
/// `procmgr_errors::OUT_OF_MEMORY` when the page's allocation, its
/// mapping, a capability derivation or copy into the child, or the
/// argv/env region's funding or mapping fails otherwise: every create label
/// names these codes for these failures
/// (`services/procmgr/docs/ipc-interface.md` § Label 1 and § Label 13).
///
/// # Safety
/// `child_aspace` must name a child's address space, never procmgr's own:
/// the function maps pages into it, at VAs the child's layout chooses,
/// without checking what procmgr holds there.
#[expect(
    clippy::similar_names,
    reason = "child_aspace/child_cspace are intentionally parallel"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "each cluster is a small fixed-size bundle; collapsing them into one struct shifts \
              the verbosity to the call sites without reducing the total parameter count"
)]
#[expect(
    clippy::too_many_lines,
    reason = "this is the single transaction that owns one temporary scratch mapping for the PI \
              page — splitting would require threading the partial state through helpers that all \
              need the same self_aspace + child_cspace + write context"
)]
unsafe fn populate_child_info(
    self_aspace: u64,
    child_aspace: u64,
    child_cspace: u64,
    child_thread: u64,
    creator: CreatorEndpoint,
    universals: &UniversalCaps,
    tls: &ChildTlsTemplate,
    argv_env: ChildArgvEnv,
    ipc_buf: *mut u64,
    stack_pages: u32,
    process_badge: u64,
    sched: &ChildSched,
    layout: &ProcessLayout,
    restore_sp: u64,
    exec: &ExecName<'_>,
) -> Result<ChildInfoCaps, u64>
{
    // Guarded from allocation: every early `Err` below deletes the slot.
    let pi_memory = CapGuard::new(crate::memmgr_alloc_page(
        universals.memmgr_endpoint,
        ipc_buf,
    )?);
    let scratch = ScratchMapping::map(self_aspace, pi_memory.cap(), 1, syscall::MAP_WRITABLE)
        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
    let scratch_va = scratch.va();
    // SAFETY: scratch_va mapped writable, one page.
    unsafe { core::ptr::write_bytes(scratch_va as *mut u8, 0, PAGE_SIZE as usize) };

    let child_thread_in_child =
        syscall::cap_copy(child_thread, child_cspace, syscall::RIGHTS_THREAD)
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
    // Without `RIGHTS_AS_HOLD`: procmgr alone holds the child's space (its
    // captures), so no copy the child passes on can hold or release it.
    let child_aspace_in_child =
        syscall::cap_copy(child_aspace, child_cspace, syscall::RIGHTS_AS_DELEGATE)
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
    let child_cspace_in_child =
        syscall::cap_copy(child_cspace, child_cspace, syscall::RIGHTS_CS_ALL)
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;

    let creator_ep_in_child = if creator.cap != 0
    {
        // Preserve source rights: try ALL first (for services where
        // creator_endpoint doubles as a recv endpoint, e.g. fatfs service ep);
        // fall back to SEND for badged send caps used by the bootstrap protocol.
        syscall::cap_copy(creator.cap, child_cspace, syscall::RIGHTS_ALL)
            .or_else(|_| syscall::cap_copy(creator.cap, child_cspace, syscall::RIGHTS_EP_SEND))
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?
    }
    else
    {
        0
    };

    // procmgr's own service endpoint: install a SEND+GRANT copy
    // badged with the child's `process_badge` alone. The badge gives
    // procmgr's handlers a kernel-delivered identity for every IPC
    // the child makes, on which alone `DECLARE_NO_DEBUG` and
    // `REGISTER_THREAD` are served (the creator's process handle
    // is of kind `procmgr_labels::PROCESS_HANDLE`), and it
    // locks the child OUT of `cap_derive_badge` on this cap —
    // `SYS_CAP_DERIVE` gives no badge to a source that has one,
    // so the child cannot mint a parallel cap with a privileged
    // badge value (`procmgr_labels::DEATH_EQ_AUTHORITY`, etc.). The
    // un-badged source cap stays in procmgr's own CSpace; outside it,
    // init holds un-badged copies and hands svcmgr a badge-0 source at
    // the handover, from which svcmgr mints real-logd's
    // `DEATH_EQ_AUTHORITY` cap (`services/init/docs/bootstrap.md`
    // § Per-stage authority transfers). Zero when procmgr has no procmgr
    // above it — e.g. procmgr itself, when init populates its
    // `ProcessInfo`.
    let procmgr_ep_in_child = if universals.procmgr_endpoint != 0
    {
        let badged = CapGuard::new(
            syscall::cap_derive_badge(
                universals.procmgr_endpoint,
                syscall::RIGHTS_EP_SEND_GRANT,
                process_badge,
            )
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?,
        );
        syscall::cap_copy(badged.cap(), child_cspace, syscall::RIGHTS_EP_SEND_GRANT)
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?
    }
    else
    {
        0
    };

    // Badged SEND cap on the log endpoint of the child's tree, the system's
    // or its session's: derived from the un-badged source cap with badge =
    // child's process badge; none when the child's start installs it
    // (`UniversalCaps::log_send_source`). Child's std `_start` installs it via
    // `::log::install_badged_cap`; `seraph::log!` writes ride it
    // directly with no discovery roundtrip. Logd attributes the
    // writes by the kernel-delivered badge, which equals procmgr's
    // process badge, which is also the death-EQ correlator —
    // self-reconciliation across the three views.
    let log_send_in_child = if universals.log_send_source != 0
    {
        let proc_side = CapGuard::new(
            syscall::cap_derive_badge(
                universals.log_send_source,
                syscall::RIGHTS_EP_SEND,
                process_badge,
            )
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?,
        );
        syscall::cap_copy(proc_side.cap(), child_cspace, syscall::RIGHTS_EP_SEND)
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?
    }
    else
    {
        0
    };

    // Mirror of the log_send derivation, for the system-wide service-
    // discovery handle. The badge carries only the child's process badge, a
    // client badge with no rights — without `svcmgr_labels::PUBLISH_AUTHORITY`
    // — so the cap answers QUERY_ENDPOINT only; svcmgr's request gate
    // refuses a PUBLISH_ENDPOINT whose badge lacks the right. See
    // `docs/capability-model.md` § Kind and rights pattern.
    let registry_send_in_child = if universals.registry_send_source != 0
    {
        let proc_side = CapGuard::new(
            syscall::cap_derive_badge(
                universals.registry_send_source,
                syscall::RIGHTS_EP_SEND,
                process_badge,
            )
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?,
        );
        syscall::cap_copy(proc_side.cap(), child_cspace, syscall::RIGHTS_EP_SEND)
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?
    }
    else
    {
        0
    };

    // Stdio pipe caps are not installed here — CONFIGURE_PIPE remaps
    // this same pi_memory writable and fills in one direction's triple
    // (memory cap + data notification + space notification) per call, before the child
    // is started. Children that ship without any CONFIGURE_PIPE call
    // see all-zero stdio memory-cap/notification slots, which std maps to silent
    // println! / EOF on stdin.

    // Baseline SchedControl: the child's band `[1, sched.band_max]`, the
    // levels of the baseline up to its top (`ChildSched`), copied into the
    // child as a range of the baseline.
    let sched_in_child = if universals.sched_baseline != 0
    {
        syscall::cap_copy_range(
            universals.sched_baseline,
            child_cspace,
            syscall::RIGHTS_ALL,
            0,
            ipc::sched_policy::levels_up_to(sched.band_max),
        )
        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?
    }
    else
    {
        0
    };

    // SAFETY: scratch_va is page-aligned and mapped writable.
    let pi = unsafe { process_abi::process_info_mut(scratch_va) };
    pi.version = PROCESS_ABI_VERSION;
    pi.self_thread_cap = child_thread_in_child;
    pi.self_aspace_cap = child_aspace_in_child;
    pi.self_cspace_cap = child_cspace_in_child;
    pi.sched_control_cap = sched_in_child;
    pi.initial_priority = sched.priority;
    pi.ipc_buffer_vaddr = layout.ipc_buffer_va;
    pi.creator_endpoint_cap = creator_ep_in_child;
    // A create's cap[1] serves the creator's own rounds, or named ones under
    // `CREATE_CREATOR_NAMED`; a creator whose create has no room for cap[1]
    // installs its endpoint with `CONFIGURE_CREATOR` instead.
    pi.creator_rounds = creator.rounds;
    pi.procmgr_endpoint_cap = procmgr_ep_in_child;
    pi.memmgr_endpoint_cap = if universals.memmgr_endpoint != 0
    {
        // Plain `cap_copy` here is structurally safe — and
        // intentionally asymmetric with the
        // `cap_derive_badge(..., process_badge)` shape used for
        // `procmgr_endpoint_cap` just above. The reason:
        // `universals.memmgr_endpoint` is the per-child badged cap
        // memmgr minted in its `REGISTER_PROCESS` handler
        // `handle_register_process` (`services/memmgr/src/main.rs`) via
        // `cap_derive_badge(service_ep, SEND_GRANT, new_badge)`,
        // returned via IPC in `register_with_memmgr`
        // (`services/procmgr/src/main.rs`). The source is
        // already kernel-badged with a memmgr-private per-child
        // value; `cap_copy` propagates the badge to the child slot.
        // Children therefore cannot derive a badge to mint a
        // privileged twin on memmgr's endpoint (the `src_badge != 0`
        // rejection applies). SEND_GRANT lets the child grant onward;
        // no current protocol uses that, mirrored shape with
        // `procmgr_endpoint_cap`.
        syscall::cap_copy(
            universals.memmgr_endpoint,
            child_cspace,
            syscall::RIGHTS_EP_SEND_GRANT,
        )
        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?
    }
    else
    {
        0
    };
    pi.stdin_memory_cap = 0;
    pi.stdout_memory_cap = 0;
    pi.stderr_memory_cap = 0;
    // System-root cap is installed at start_process time from the
    // per-process cap delivered via CONFIGURE_NAMESPACE. Defer the
    // copy so a child without an installed cap leaves the slot zero
    // and there is no inter-CSpace cap_delete primitive to clean up.
    pi.system_root_cap = 0;
    pi.current_dir_cap = 0;
    pi.log_send_cap = log_send_in_child;
    pi.service_registry_cap = registry_send_in_child;
    pi.stdin_data_notification_cap = 0;
    pi.stdin_space_notification_cap = 0;
    pi.stdout_data_notification_cap = 0;
    pi.stdout_space_notification_cap = 0;
    pi.stderr_data_notification_cap = 0;
    pi.stderr_space_notification_cap = 0;
    pi.tls_template_vaddr = tls.vaddr;
    pi.tls_template_filesz = tls.filesz;
    pi.tls_template_memsz = tls.memsz;
    pi.tls_template_align = tls.align;
    pi.stack_top_vaddr = layout.stack_top;
    pi.stack_pages = stack_pages;
    // TLS block base, or zero when the binary has no PT_TLS (mirrors
    // `tls_template_memsz == 0`); the block is mapped only in the TLS case.
    pi.main_tls_vaddr = if tls.memsz != 0 { layout.tls_base } else { 0 };
    // The restore word: zero for a fresh process, the checkpoint's restore
    // stack pointer for a restored one, where its main thread starts
    // (docs/checkpoint-restore.md § Restore entry and handle rebinding).
    pi.restore_sp = restore_sp;
    // The executable of a child an app's entry made, or the path an agent's
    // creator walked to its executable; zero for any other.
    let named = if exec.identifier.is_empty()
    {
        exec.path.is_empty() || pi.set_agent_exec(exec.path)
    }
    else
    {
        pi.set_exec_name(exec.identifier, exec.path)
    };
    if !named
    {
        return Err(procmgr_errors::INVALID_ARGUMENT);
    }
    // The pager fields stay zero here: `finalize_creation` writes them only
    // once the pager binding has taken effect (`advertise_pager`).

    // The argv blob, then the env blob, live in the argv/env region directly
    // after this page; the offsets locate them from the page base. An empty
    // blob is recorded as absent (offset, length and count zero).
    if argv_env.pages != 0
    {
        // SAFETY: the caller's contract: `child_aspace` is a child's address
        // space, never procmgr's own.
        unsafe {
            map_child_argv_env(
                child_aspace,
                universals.memmgr_endpoint,
                ipc_buf,
                &argv_env,
                layout,
            )
        }?;
    }
    let h = argv_env.header;
    (pi.args_offset, pi.args_bytes, pi.args_count) = if h.args_bytes == 0
    {
        (0, 0, 0)
    }
    else
    {
        (
            process_abi::ARGV_ENV_REGION_OFFSET,
            h.args_bytes,
            h.args_count,
        )
    };
    (pi.env_offset, pi.env_bytes, pi.env_count) = if h.env_bytes == 0
    {
        (0, 0, 0)
    }
    else
    {
        (
            // `check_argv_env` bounded the header's byte counts by `ARGV_ENV_MAX_BYTES`.
            process_abi::ARGV_ENV_REGION_OFFSET.saturating_add(h.args_bytes),
            h.env_bytes,
            h.env_count,
        )
    };

    drop(scratch);

    let pi_ro = CapGuard::new(
        syscall::cap_derive(pi_memory.cap(), syscall::RIGHTS_MEM_MAP)
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?,
    );
    // SAFETY: the caller's contract: `child_aspace` is a child's address
    // space, never procmgr's own, so the map changes nothing procmgr runs on.
    unsafe {
        syscall::mem_map(
            pi_ro.cap(),
            child_aspace,
            layout.process_info_va,
            0,
            1,
            syscall::MAP_FROM_CAP,
        )
    }
    .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
    // pi_memory and argv_env_memory stay in procmgr's CSpace as the teardown
    // handles (revoke cascades to any descendants); the mappings don't need
    // the map-only derivations to outlive this call, so their guards delete
    // them on return.
    Ok(ChildInfoCaps {
        pi_memory,
        argv_env_memory: argv_env.memory,
        name: argv_env.name,
    })
}

/// Intermediate state returned by [`alloc_main_tls_memory`] — a memory cap
/// mapped writable in procmgr's aspace at `scratch.va()` plus the layout
/// numbers needed to populate it and to finalise the mapping into the
/// child.
///
/// The memory cap is guarded: dropping the struct before
/// [`finalize_main_tls`] succeeds unmaps the scratch view (`scratch` is
/// declared first, so it drops first) and deletes the cap.
struct MainTlsAlloc
{
    scratch: ScratchMapping,
    memory: CapGuard,
    tls_base_offset: u64,
    tls_base_va: u64,
    /// Mapped base VA of the TLS block (the chosen `layout.tls_base`); the block
    /// is mapped here and `tls_base_va = tls_block_base + tls_base_offset`.
    tls_block_base: u64,
    /// Pages the block spans, mapped at the scratch VA and then in the child.
    pages: u64,
}

impl MainTlsAlloc
{
    fn scratch_va(&self) -> u64
    {
        self.scratch.va()
    }

    /// Bytes mapped at the scratch VA: the whole block, page-rounded.
    fn scratch_bytes(&self) -> u64
    {
        // `pages` is at most `PROCESS_MAIN_TLS_MAX_PAGES`, checked at allocation.
        self.pages.saturating_mul(PAGE_SIZE)
    }
}

/// Allocate a memory cap for the main thread's TLS block, map it writable in
/// procmgr's own aspace at a transient scratch VA, and zero it.
///
/// The block spans the pages its `PT_TLS` memsz needs
/// ([`process_abi::tls_block_layout`]), from one contiguous Memory cap.
/// Callers write the `.tdata` template starting at the scratch VA and then
/// call [`finalize_main_tls`] to install the TCB self-pointer and remap the
/// memory cap into the child.
///
/// # Errors
/// `INVALID_ELF` when the binary has no TLS, when the block exceeds
/// `PROCESS_MAIN_TLS_MAX_PAGES` (the region the layout leaves after the TLS
/// draw), or when alignment demands would outrun the page mapping;
/// [`crate::memmgr_alloc_page`]'s or [`crate::memmgr_alloc_pages_contig`]'s
/// code when memmgr does not supply the pages; and
/// [`ScratchMapping::map`]'s code when the scratch mapping fails.
fn alloc_main_tls_memory(
    self_aspace: u64,
    tls: &ChildTlsTemplate,
    child_memmgr_send: u64,
    ipc_buf: *mut u64,
    layout: &ProcessLayout,
) -> Result<MainTlsAlloc, u64>
{
    let (block_size, block_align, tls_base_offset) =
        process_abi::tls_block_layout(tls.memsz, tls.align);

    let pages = block_size.div_ceil(PAGE_SIZE);
    if block_size == 0 || pages > PROCESS_MAIN_TLS_MAX_PAGES || block_align > PAGE_SIZE
    {
        return Err(procmgr_errors::INVALID_ELF);
    }

    let tls_memory = CapGuard::new(
        if pages == 1
        {
            crate::memmgr_alloc_page(child_memmgr_send, ipc_buf)?
        }
        else
        {
            crate::memmgr_alloc_pages_contig(child_memmgr_send, pages, ipc_buf)?
        },
    );
    let scratch = ScratchMapping::map(self_aspace, tls_memory.cap(), pages, syscall::MAP_WRITABLE)?;
    let scratch_va = scratch.va();

    // SAFETY: scratch_va is mapped writable for `pages` pages.
    unsafe {
        core::ptr::write_bytes(
            scratch_va as *mut u8,
            0,
            // `pages` is at most `PROCESS_MAIN_TLS_MAX_PAGES`, checked above.
            pages.saturating_mul(PAGE_SIZE) as usize,
        );
    }

    // `tls_base_offset` is within the block, which `PROCESS_MAIN_TLS_MAX_PAGES` bounds.
    let Some(tls_base_va) = layout.tls_base.checked_add(tls_base_offset)
    else
    {
        return Err(procmgr_errors::INVALID_ELF);
    };

    Ok(MainTlsAlloc {
        scratch,
        memory: tls_memory,
        tls_base_offset,
        tls_base_va,
        tls_block_base: layout.tls_base,
        pages,
    })
}

/// Install the TCB self-pointer at `scratch_va + tls_base_offset`, drop
/// the scratch mapping from procmgr's aspace, derive an RW cap, and map
/// the block into the child at the chosen TLS block base.
///
/// # Errors
/// `procmgr_errors::INSUFFICIENT_RIGHTS` when the RW cap cannot be derived;
/// `procmgr_errors::MAP_FAILED` when the block cannot be mapped into the
/// child.
///
/// # Safety
/// `child_aspace` must name a child's address space, never procmgr's own:
/// the function maps pages into it, at VAs the child's layout chooses,
/// without checking what procmgr holds there.
unsafe fn finalize_main_tls(
    alloc: MainTlsAlloc,
    _self_aspace: u64,
    child_aspace: u64,
) -> Result<MainTls, u64>
{
    // SAFETY: scratch_va is mapped writable for the whole block, which holds
    // the TCB at `tls_base_offset`.
    unsafe {
        process_abi::tls_install_tcb(
            alloc.scratch_va() as *mut u8,
            alloc.tls_base_offset,
            alloc.tls_base_va,
        );
    }

    drop(alloc.scratch);

    let tls_rw = CapGuard::new(
        syscall::cap_derive(alloc.memory.cap(), syscall::RIGHTS_MEM_MAP_RW)
            .map_err(|_| procmgr_errors::INSUFFICIENT_RIGHTS)?,
    );
    // SAFETY: the caller's contract: `child_aspace` is a child's address
    // space, never procmgr's own, so the map changes nothing procmgr runs on.
    unsafe {
        syscall::mem_map(
            tls_rw.cap(),
            child_aspace,
            alloc.tls_block_base,
            0,
            alloc.pages,
            syscall::MAP_FROM_CAP,
        )
    }
    .map_err(|_| procmgr_errors::MAP_FAILED)?;
    // The memory cap stays as the teardown handle; tls_rw is transient and
    // its guard deletes it on return.
    Ok(MainTls {
        memory_cap: alloc.memory.disarm(),
        base_va: alloc.tls_base_va,
    })
}

/// Allocate, populate from an in-memory `.tdata` slice, and map the main
/// thread's TLS block. Wraps the two-phase helpers above for the
/// create-from-bytes path.
///
/// `relocate` runs over the populated template copy before the block is
/// finalized; PIE spawns re-apply the `.tdata`-targeting `RELATIVE`
/// relocations there (the in-image template copy is relocated separately
/// during segment loading).
///
/// # Errors
/// [`alloc_main_tls_memory`]'s codes; `INVALID_ELF` when the template is
/// larger than the block; [`finalize_main_tls`]'s when the block cannot be
/// mapped into the child.
///
/// # Safety
/// `child_aspace` must name a child's address space, never procmgr's own:
/// the function maps pages into it, at VAs the child's layout chooses,
/// without checking what procmgr holds there.
#[expect(
    clippy::too_many_arguments,
    reason = "each is a distinct creation input (caps, template, IPC scratch, chosen layout); \
              grouping them would not reduce coupling"
)]
unsafe fn prepare_main_tls_from_bytes(
    self_aspace: u64,
    child_aspace: u64,
    tls: &ChildTlsTemplate,
    template_bytes: &[u8],
    child_memmgr_send: u64,
    ipc_buf: *mut u64,
    layout: &ProcessLayout,
    relocate: impl FnOnce(&mut [u8]),
) -> Result<MainTls, u64>
{
    if tls.memsz == 0
    {
        return Ok(MainTls::default());
    }
    let alloc = alloc_main_tls_memory(self_aspace, tls, child_memmgr_send, ipc_buf, layout)?;
    if template_bytes.len() as u64 > alloc.scratch_bytes()
    {
        return Err(procmgr_errors::INVALID_ELF);
    }
    let scratch_va = alloc.scratch_va();
    // SAFETY: scratch_va is mapped writable; length was bounded above.
    unsafe {
        core::ptr::copy_nonoverlapping(
            template_bytes.as_ptr(),
            scratch_va as *mut u8,
            template_bytes.len(),
        );
    }
    // SAFETY: the template region [0, len) was just populated and stays
    // mapped writable until finalize drops the scratch mapping.
    let template =
        unsafe { core::slice::from_raw_parts_mut(scratch_va as *mut u8, template_bytes.len()) };
    relocate(template);
    // SAFETY: the caller's contract covers `child_aspace`.
    unsafe { finalize_main_tls(alloc, self_aspace, child_aspace) }
}

/// Allocate the main thread's TLS block of a restored process, fill all of
/// it with `fill`, the checkpoint's bytes of the block, and map it as
/// [`finalize_main_tls`] does.
///
/// # Errors
/// [`alloc_main_tls_memory`]'s codes; `fill`'s; [`finalize_main_tls`]'s.
///
/// # Safety
/// As [`prepare_main_tls_from_bytes`]'s.
unsafe fn prepare_main_tls_restored(
    self_aspace: u64,
    child_aspace: u64,
    tls: &ChildTlsTemplate,
    child_memmgr_send: u64,
    ipc_buf: *mut u64,
    layout: &ProcessLayout,
    fill: impl FnOnce(&mut [u8]) -> Result<(), u64>,
) -> Result<MainTls, u64>
{
    let alloc = alloc_main_tls_memory(self_aspace, tls, child_memmgr_send, ipc_buf, layout)?;
    // SAFETY: the scratch VA is mapped writable for the whole block until
    // finalize drops the scratch mapping; no other reference points into it.
    let block = unsafe {
        core::slice::from_raw_parts_mut(
            alloc.scratch_va() as *mut u8,
            // At most `PROCESS_MAIN_TLS_MAX_PAGES` pages, checked at allocation.
            alloc.scratch_bytes() as usize,
        )
    };
    fill(block)?;
    // SAFETY: the caller's contract covers `child_aspace`.
    unsafe { finalize_main_tls(alloc, self_aspace, child_aspace) }
}

/// Map the stack of a restored process, filled by `fill` from the
/// stack's base with the checkpoint's bytes, and a fresh IPC buffer page,
/// at the layout's addresses.
///
/// # Errors
/// `fill`'s code; for a stack or IPC-buffer page that cannot be had or
/// mapped, `LIMIT` when the max of the child's node or of an ancestor
/// refused it and `OUT_OF_MEMORY` otherwise
/// ([`process_table::stack_page_refusal`]).
///
/// # Safety
/// As [`map_child_stack_and_ipc`]'s.
unsafe fn map_restored_stack_and_ipc(
    self_aspace: u64,
    child_aspace: u64,
    child_memmgr_send: u64,
    ipc_buf: *mut u64,
    stack_pages: u32,
    layout: &ProcessLayout,
    fill: impl FnOnce(u64, &mut [u8]) -> Result<(), u64>,
) -> Result<(), u64>
{
    let stack_base = u64::from(stack_pages)
        .checked_mul(PAGE_SIZE)
        .and_then(|bytes| layout.stack_top.checked_sub(bytes))
        .ok_or(procmgr_errors::OUT_OF_MEMORY)?;
    let mut filled = Ok(());
    // SAFETY: the caller's contract covers `child_aspace`.
    unsafe {
        loader::load_elf_segment_into_child(
            stack_base,
            u64::from(stack_pages),
            syscall::MAP_WRITABLE,
            None,
            self_aspace,
            child_aspace,
            child_memmgr_send,
            ipc_buf,
            |stack| filled = fill(stack_base, stack),
        )
    }
    .map_err(process_table::stack_page_refusal)?;
    filled?;
    // SAFETY: the caller's contract covers `child_aspace`.
    unsafe {
        map_fresh_child_page(
            child_aspace,
            child_memmgr_send,
            ipc_buf,
            layout.ipc_buffer_va,
        )
    }
    .map_err(process_table::stack_page_refusal)
}

/// Map the child's stack and IPC buffer page: a restored process's
/// stack holds its checkpoint's bytes ([`map_restored_stack_and_ipc`]), a
/// fresh process's is zeroed ([`map_child_stack_and_ipc`]).
///
/// # Errors
/// For a page that cannot be had or mapped, `LIMIT` when the max of the
/// child's node or of an ancestor refused it and `OUT_OF_MEMORY` for any
/// other cause the helper reports ([`process_table::stack_page_refusal`];
/// § Label 1 and § Label 13); the checkpoint's code for a stack it cannot
/// fill.
///
/// # Safety
/// As [`map_child_stack_and_ipc`]'s.
unsafe fn map_stack_and_ipc(
    restore: Option<&crate::restore::Source>,
    self_aspace: u64,
    child_aspace: u64,
    child_memmgr_send: u64,
    ipc_buf: *mut u64,
    stack_pages: u32,
    layout: &ProcessLayout,
) -> Result<(), u64>
{
    match restore
    {
        Some(source) =>
        // SAFETY: the caller's contract covers `child_aspace`.
        unsafe {
            map_restored_stack_and_ipc(
                self_aspace,
                child_aspace,
                child_memmgr_send,
                ipc_buf,
                stack_pages,
                layout,
                |base, stack| source.fill(base, stack),
            )
        },
        // SAFETY: as above.
        None => unsafe {
            map_child_stack_and_ipc(
                child_aspace,
                child_memmgr_send,
                ipc_buf,
                stack_pages,
                layout,
            )
        }
        .map_err(process_table::stack_page_refusal),
    }
}

/// Map stack and IPC buffer pages into a child address space.
///
/// No explicit guard-page map. The page immediately below the stack
/// (`layout.stack_top - stack_pages * PAGE_SIZE - PAGE_SIZE`) stays unmapped by
/// construction — `process-layout` chooses disjoint VAs for the stack and the
/// other bootstrap surfaces so the gap is always present. Stack overflow faults
/// on the guard VA instead of silently writing into adjacent mappings.
///
/// # Errors
/// [`map_fresh_child_page`]'s, for the first page that fails.
///
/// # Safety
/// `child_aspace` must name a child's address space, never procmgr's own:
/// the function maps pages into it, at VAs the child's layout chooses,
/// without checking what procmgr holds there.
unsafe fn map_child_stack_and_ipc(
    child_aspace: u64,
    child_memmgr_send: u64,
    ipc_buf: *mut u64,
    stack_pages: u32,
    layout: &ProcessLayout,
) -> Result<(), u64>
{
    let Some(stack_base) = u64::from(stack_pages)
        .checked_mul(PAGE_SIZE)
        .and_then(|bytes| layout.stack_top.checked_sub(bytes))
    else
    {
        return Err(procmgr_errors::MAP_FAILED);
    };
    for i in 0..stack_pages
    {
        // SAFETY: the caller's contract covers `child_aspace`.
        unsafe {
            map_fresh_child_page(
                child_aspace,
                child_memmgr_send,
                ipc_buf,
                // `i` is below `stack_pages`, so the page lies inside the stack
                // span whose base was checked above.
                stack_base.saturating_add(u64::from(i).saturating_mul(PAGE_SIZE)),
            )
        }?;
    }
    // SAFETY: the caller's contract covers `child_aspace`.
    unsafe {
        map_fresh_child_page(
            child_aspace,
            child_memmgr_send,
            ipc_buf,
            layout.ipc_buffer_va,
        )
    }
}

/// Allocate one child-billed page and map it read-write into the child at
/// `va`. procmgr's transient slots are dropped on every path: the mapping
/// owns no cap reference, and memmgr's record pins the page until
/// `PROCESS_DIED`.
///
/// # Errors
/// [`crate::memmgr_alloc_page`]'s code when memmgr grants no page;
/// `procmgr_errors::INSUFFICIENT_RIGHTS` when its RW cap cannot be derived;
/// `procmgr_errors::MAP_FAILED` when it cannot be mapped into the child.
///
/// # Safety
/// `child_aspace` must name a child's address space, never procmgr's own:
/// the function maps pages into it, at VAs the child's layout chooses,
/// without checking what procmgr holds there.
unsafe fn map_fresh_child_page(
    child_aspace: u64,
    child_memmgr_send: u64,
    ipc_buf: *mut u64,
    va: u64,
) -> Result<(), u64>
{
    let memory = CapGuard::new(crate::memmgr_alloc_page(child_memmgr_send, ipc_buf)?);
    let rw = CapGuard::new(
        syscall::cap_derive(memory.cap(), syscall::RIGHTS_MEM_MAP_RW)
            .map_err(|_| procmgr_errors::INSUFFICIENT_RIGHTS)?,
    );
    // SAFETY: the caller's contract: `child_aspace` is a child's address
    // space, never procmgr's own, so the map changes nothing procmgr runs on.
    unsafe { syscall::mem_map(rw.cap(), child_aspace, va, 0, 1, syscall::MAP_FROM_CAP) }
        .map_err(|_| procmgr_errors::MAP_FAILED)
}

/// Determine protection flags for an ELF segment.
fn segment_prot(seg: &elf::LoadSegment) -> u64
{
    if seg.executable
    {
        syscall::MAP_EXECUTABLE
    }
    else if seg.writable
    {
        syscall::MAP_WRITABLE
    }
    else
    {
        syscall::MAP_READ
    }
}

/// Derive caller-facing caps, wire the child's pager and crash binding, and
/// record the process in the table, with the death relay
/// (`parent_relay_cap`, `0` for none), which its entry then owns. procmgr
/// posts the child's end to the relay itself at its reap or destroy
/// (`endings::TeardownTail::finish`) rather than binding it to the child's address
/// space, so the relay receives one post whoever ends the child, and a
/// re-parent takes it away.
///
/// The entry is inserted last, under the table lock, so a request served on
/// another worker never finds a child whose wiring is still in progress; the
/// pager's delegation, an IPC call to memmgr, runs with no lock held.
///
/// # Errors
/// `procmgr_errors::OUT_OF_MEMORY` when a death observer cannot be bound,
/// a caller-facing cap cannot be derived, or the table cannot grow: each is
/// procmgr's own memory or slots running out. `INVALID_ARGUMENT` when the
/// creator ended, or a destroy of it began, while the child was built
/// (`process_table::InsertError::CreatorEnded`). On every error the caller
/// still owns the relay.
#[expect(
    clippy::similar_names,
    reason = "child_aspace/child_cspace are intentionally parallel"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "grouping these into a struct would add complexity without reducing call sites — this \
              helper is called from one place"
)]
fn finalize_creation(
    child_aspace: u64,
    child_cspace: u64,
    child_thread: u64,
    info_caps: &ChildInfoCaps,
    entry_point: u64,
    main_tls: MainTls,
    tables: &Tables,
    self_endpoint: u64,
    deaths: &Mutex<DeathSet>,
    memmgr: MemmgrRegistration,
    badge: u64,
    paging: Paging,
    handle: process_table::CreatorHandle,
    self_memmgr_ep: u64,
    parent_relay_cap: u64,
    sched: ChildSched,
    image: ImageSpan,
    image_ref: u64,
    image_key: ImageKey,
    ipc_buf: *mut u64,
    layout: &ProcessLayout,
    self_aspace: u64,
    restored: Option<&ipc::procmgr_snapshot::Checkpoint>,
) -> Result<CreateResult, u64>
{
    use ipc::procmgr_snapshot::{CHECKPOINT_NO_CORE, CHECKPOINT_NO_DEBUG};
    // A restored process's declarations, as `DECLARE_NO_DEBUG` and
    // `DECLARE_NO_CORE` give them, hold from its entry's insert, so no
    // debugger reaches a process its checkpoint declared undebuggable
    // (docs/checkpoint-restore.md § Restore creation).
    let declarations = restored.map_or(0, |c| c.declarations);
    let no_debug = declarations & CHECKPOINT_NO_DEBUG != 0;
    let pi_memory_cap = info_caps.pi_memory.cap();
    // The node handle stays with the caller's `MemmgrSendGuard`, which hands
    // it to the result once the creation is complete.
    let (memmgr_send_cap, memmgr_badge) = (memmgr.cap, memmgr.badge);

    bind_death_observers(deaths, child_thread, child_aspace, badge)?;

    let (process_handle, thread_for_caller) =
        caller_caps(self_endpoint, child_thread, badge, handle)?;

    // Demand-paged wiring (best-effort): delegate the child address space to
    // memmgr and bind the main thread's fault handler to it, then advertise
    // the pager in `ProcessInfo`. A failure at any step degrades to "no
    // pager" (the child keeps its memory eager) rather than failing an
    // otherwise-complete creation; the advertisement is written last, so the
    // page never names a pager the child does not have. Which processes are
    // exempt from the default pager is in docs/fault-handling.md § Default
    // System Pager. A child that attaches a shared image (`image_ref`), or a
    // restored one, is refused without a pager instead: nothing maps its
    // image's attached pages, or the regions remade from its checkpoint, but
    // a fault memmgr serves.
    let paged = paging == Paging::Demand
        && memmgr_send_cap != 0
        && self_memmgr_ep != 0
        && bind_pager(
            child_aspace,
            child_thread,
            memmgr_send_cap,
            memmgr_badge,
            self_memmgr_ep,
            ipc_buf,
        );
    if paged
    {
        advertise_pager(self_aspace, pi_memory_cap, memmgr_badge);
    }
    else if image_ref != 0 || restored.is_some()
    {
        std::os::seraph::log!(warn: "spawn refused: shared image or restore without a pager");
        crate::release_caps(&[thread_for_caller, process_handle]);
        return Err(procmgr_errors::OUT_OF_MEMORY);
    }
    // A declared child is bound to neither the crash endpoint nor a
    // debugger's (`unbind_declared`).
    if !no_debug
    {
        bind_crash_endpoint(child_thread, badge);
    }

    let inserted = tables.lock().table.insert(ProcessEntry {
        badge,
        aspace_cap: child_aspace,
        cspace_cap: child_cspace,
        thread_cap: child_thread,
        pi_memory_cap,
        tls_memory_cap: main_tls.memory_cap,
        argv_env_memory_cap: info_caps.argv_env_memory.cap(),
        memmgr_send_cap,
        memmgr_badge,
        namespace_override: 0,
        log_source: sched.log_source,
        cwd_override: 0,
        band_max: sched.band_max,
        reserve: sched.budget.reserve,
        fatal: sched.fatal,
        entry_point,
        tls_base_va: main_tls.base_va,
        stack_top_vaddr: layout.stack_top,
        // A restored process starts at its checkpoint's restore stack pointer.
        start_sp: restored.map_or(0, |c| c.restore_sp),
        process_info_va: layout.process_info_va,
        started: false,
        dma_hold: false,
        no_debug,
        no_core: declarations & CHECKPOINT_NO_CORE != 0,
        image,
        threads: process_table::ThreadRegistry::new(),
        name: info_caps.name,
        sign_roles: sched.sign_roles,
        debugger: 0,
        // The insert takes the parent from the badge's reservation.
        parent: sched.creator,
        contained: sched.contained,
        doomed: false,
        turn: 0,
        queued: 0,
        end: None,
        relay: parent_relay_cap,
        // The create owns the entry until its reply delivers the handle.
        unanswered: true,
        end_queue: 0,
        end_correlator: 0,
        image_ref,
        ended_with: None,
        image_key,
        quiesce: process_table::quiesce::Quiesce::for_child(paged, sched.budget.phys),
        app: None,
        // Read before the child first runs, so no call of the child's
        // precedes it. A failed read names no moment: QUERY_SENDER_IDENTITY
        // then names the process for none.
        created_us: crate::uptime_us().unwrap_or(u64::MAX),
        holds: process_table::holds::SpaceHolds::default(),
        observers: process_table::observers::Observers::default(),
        events: process_table::events::Events::default(),
        end_note: None,
        tree: process_table::jobs::TreePlace::asked(sched.private_image),
    });
    inserted.map_err(|e| {
        // The badge was reserved when it was minted, so no other entry holds
        // it: the heap is exhausted, or the creator ended. Drop the caps we
        // minted for the caller; the caller's guards still own the child
        // kernel objects and per-child memory caps and will release them when
        // finalize returns an error.
        crate::release_caps(&[thread_for_caller, process_handle]);
        insert_refusal(e)
    })?;

    Ok(CreateResult {
        process_handle,
        thread_for_caller,
        badge,
        memory_max: memmgr.max,
        node_handle: 0,
        image_bias: image.load_bias,
        name: info_caps.name,
    })
}

/// Bind death observers from procmgr's death queues, correlator `badge`,
/// on the child's main thread `child_thread` and on its address space
/// `child_aspace`.
///
/// # Errors
/// `OUT_OF_MEMORY` when either binding fails: the spawn is refused.
fn bind_death_observers(
    deaths: &Mutex<DeathSet>,
    child_thread: u64,
    child_aspace: u64,
    badge: u64,
) -> Result<(), u64>
{
    // Bind a death observer from procmgr's death queues on the child's main
    // thread. Correlator = the table badge; on death, the reaper marks the
    // entry it names (`endings::reap_dead`). A pool that runs out is followed
    // by a further queue, so a failure here is procmgr's memory running out.
    let bound = crate::lock(deaths).bind_thread(child_thread, badge);
    if let Err(e) = bound
    {
        std::os::seraph::log!(warn: "main-thread death bind failed, err={e}");
        return Err(procmgr_errors::OUT_OF_MEMORY);
    }

    // Also bind an address-space observer with the SAME correlator, so a
    // terminal fault or a process exit (`SYS_ASPACE_EXIT`) in a *spawned*
    // (non-main) thread — which the main-thread binding above does not cover —
    // still reaches the reaper, whose mark has the stop and teardown threads
    // end the process. When the main thread's fault or exit is its address
    // space's first end, both observers fire with the same correlator and the
    // process is reaped exactly once: the second event finds its entry marked,
    // or gone. Without it a worker thread's fault or exit would never reap the
    // process, so its failure refuses the spawn; the caller's guards destroy
    // the child, which returns the main-thread observer's node.
    let bound = crate::lock(deaths).bind_aspace(child_aspace, badge);
    if let Err(e) = bound
    {
        std::os::seraph::log!(warn: "address-space death bind failed, err={e}");
        return Err(procmgr_errors::OUT_OF_MEMORY);
    }
    Ok(())
}

/// The caps a create's reply gives its caller, derived for the child `badge`
/// whose main thread is `child_thread`: the handle `handle` names, a badged
/// SEND on procmgr's endpoint `self_endpoint`, and, for a process handle, a
/// copy of the thread cap, `0` for a launcher handle. The handle's badge
/// names this process on its later `START_PROCESS`, `CONFIGURE_*`,
/// `QUERY_PROCESS`, and `DESTROY_PROCESS` calls; its kind tells it from the
/// child's own procmgr cap, so `DECLARE_NO_DEBUG` and `REGISTER_THREAD`,
/// which name their sender, are refused on it (`procmgr_labels::TABLE`).
///
/// # Errors
/// `procmgr_errors::OUT_OF_MEMORY` when either cannot be derived; none is
/// left.
fn caller_caps(
    self_endpoint: u64,
    child_thread: u64,
    badge: u64,
    handle: process_table::CreatorHandle,
) -> Result<(u64, u64), u64>
{
    // A process badge is a kind 0 badge with no rights
    // (`process_table::draw_process_badge`), so it fits the identity field.
    let handle_badge = handle.badge(badge).ok_or(procmgr_errors::OUT_OF_MEMORY)?;
    let process_handle = syscall::cap_derive_badge(
        self_endpoint,
        syscall::RIGHTS_EP_SEND_GRANT,
        handle_badge.raw(),
    )
    .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
    if !handle.gives_thread()
    {
        return Ok((process_handle, 0));
    }
    let Ok(thread_for_caller) = syscall::cap_derive(child_thread, syscall::RIGHTS_THREAD)
    else
    {
        let _ = syscall::cap_delete(process_handle);
        return Err(procmgr_errors::OUT_OF_MEMORY);
    };
    Ok((process_handle, thread_for_caller))
}

/// The create reply code for a refused insert of a child's entry: the creator
/// ended, or a destroy of it began, while the child was built, as for a create
/// from a badge that names no live process; else the table could not grow (the
/// badge was reserved, so no other entry holds it).
fn insert_refusal(e: process_table::InsertError) -> u64
{
    match e
    {
        process_table::InsertError::CreatorEnded => procmgr_errors::INVALID_ARGUMENT,
        process_table::InsertError::BadgeInUse | process_table::InsertError::OutOfMemory =>
        {
            procmgr_errors::OUT_OF_MEMORY
        }
    }
}

/// Bind a child's main thread's exception class to the crash endpoint
/// (`crate::crash`), badged with the child's process badge, so its
/// exceptions, and the virtual-memory faults memmgr forwards, reach the crash
/// service, or procmgr's decliner while none is registered. The kernel starts
/// each thread the child creates in its own address space with its creator's
/// binding (`SYS_CAP_CREATE_THREAD`). Best-effort: a
/// failure, logged, leaves the class unbound, and an exception then takes the
/// outcome it has with no handler.
fn bind_crash_endpoint(child_thread: u64, badge: u64)
{
    if crate::crash::endpoint() != 0 && !bind_exception_class(child_thread, badge)
    {
        std::os::seraph::log!(warn: "crash endpoint not bound");
    }
}

/// Bind `thread`'s exception class to the crash endpoint under `badge`.
/// Returns whether the binding took effect; with no crash endpoint it never
/// does.
fn bind_exception_class(thread: u64, badge: u64) -> bool
{
    let ep = crate::crash::endpoint();
    if ep == 0
    {
        return false;
    }
    let Ok(badged) = syscall::cap_derive_badge(ep, syscall::RIGHTS_EP_SEND, badge)
    else
    {
        return false;
    };
    let bound = syscall::thread_set_fault_handler(thread, badged, FAULT_CLASS_EXCEPTION).is_ok();
    // The binding holds its own reference on the endpoint; procmgr needs no
    // copy of the badged cap.
    let _ = syscall::cap_delete(badged);
    bound
}

// ── Thread registry ─────────────────────────────────────────────────────────

/// Why [`register_thread`] registered nothing.
pub enum Unregistered
{
    /// The registry holds all the pages its process paid for cover
    /// (`process_table::RegisterRefusal::Unpaid`): the call is repeated with
    /// the answer of the process's account.
    Unpaid,
    /// Refused, with this reply code.
    Refused(u64),
}

/// Register the thread `thread_cap` names with the process the request's
/// `badge` names (`REGISTER_THREAD`), consuming the cap on success.
///
/// The cap must be a Thread cap with `RIGHTS_THREAD`. A registry whose sweep
/// is due (`ThreadRegistry::needs_sweep`: its sweep count, all its pages
/// cover, or the bound, and enough requests since the last sweep) first drops
/// the threads that are gone ([`thread_is_listed`]). A thread whose exception class is bound under the
/// sender's process badge or a crash badge (`ProcessEntry::is_crash_binding`), as one
/// that copied its spawner's bindings is, or under a debugger's badge while
/// the process has no debugger watched, as one that copied a debugger's
/// binding is once that debugger has gone (`ProcessEntry::rebinds_on_register`),
/// is bound again under a fresh crash badge, so its faults name it, and,
/// with no debugger watched, a debugger's upcall binding on it is unbound; a
/// binding under any other badge, a watched debugger's, or none, is left as
/// it is. The binding is told by its badge alone, which is all
/// `SYS_THREAD_GET_FAULT_HANDLER` returns, so a debugger binds under
/// a badge of kind `procmgr_labels::DEBUGGER_BINDING`
/// (`services/procmgr/docs/ipc-interface.md` § `REGISTER_THREAD`). The entry
/// records whose thread the binding showed before any rebind, carried
/// through a thread procmgr already lists under that binding
/// (`ProcessTable::origin_of`), which decides what a restore binds back. A
/// thread refused at the bound, for the heap, for a page its process's account
/// refused, or under [`process_table::Headroom::Short`] (procmgr's own
/// `CSpace` short of its headroom, which the registry's Thread cap would draw)
/// runs unregistered, so a debugger's binding on it is taken back then, under
/// the process badge; one refused because its process declared itself
/// undebuggable is unbound as the declaration unbinds its threads.
///
/// # Errors
/// [`Unregistered::Refused`] with the reply code: `INVALID_BADGE` when no live
/// process carries `badge`, `NOT_ATTACHABLE` when it declared itself undebuggable,
/// `INVALID_ARGUMENT` when the cap is not a Thread cap with `RIGHTS_THREAD`,
/// `THREAD_LIMIT` at `procmgr_labels::REGISTERED_THREADS_MAX`,
/// `OUT_OF_MEMORY` when the heap cannot hold the entry or under
/// `Headroom::Short`, and the code of a refused page (`offer`) when the
/// registry holds all its pages cover. The caller deletes the cap on every
/// one of these. [`Unregistered::Unpaid`], after which nothing changed but a
/// sweep due, asks for a page: the caller repeats the call with the account's
/// answer in `offer`, off the table lock in between, and gives back a page
/// that `offer` still holds after it.
pub fn register_thread(
    badge: u64,
    thread_cap: u64,
    tables: &Tables,
    headroom: process_table::Headroom,
    offer: &mut process_table::PageOffer,
) -> Result<(), Unregistered>
{
    let table = &mut tables.lock().table;
    // A crash badge the thread copied from a spawner that has exited, and
    // that a sweep dropped, is still procmgr's: its kind tells it. A cap that
    // is not a Thread cap reads unbound and is refused below.
    let current = binding(thread_cap, FAULT_CLASS_EXCEPTION);
    // Whose thread it is, as its binding shows now, before procmgr rebinds
    // it: a restore reads it (`ProcessTable::restore_action`).
    let origin = table.origin_of(badge, current);
    let entry = match process_table::register_target(table, badge)
    {
        Ok(entry) => entry,
        Err(process_table::AttachRefusal::NotAttachable) =>
        {
            // A thread spawned before its process declared copied a binding
            // procmgr or a debugger made: unbind it as the declaration did.
            if is_full_thread_cap(thread_cap)
                && let Some(entry) = table.find_by_badge(badge)
            {
                unbind_declared(entry, thread_cap);
            }
            return Err(Unregistered::Refused(procmgr_errors::NOT_ATTACHABLE));
        }
        Err(_) => return Err(Unregistered::Refused(procmgr_errors::INVALID_BADGE)),
    };
    if !is_full_thread_cap(thread_cap)
    {
        return Err(Unregistered::Refused(procmgr_errors::INVALID_ARGUMENT));
    }
    let rebind = entry.rebinds_on_register(current);
    // With no debugger watched, a debugger's upcall binding the thread
    // copied is a gone debugger's too.
    let unwatched = entry.debugger == 0;
    if entry.threads.needs_sweep()
    {
        sweep_registry(tables, entry);
    }
    if let Err(refusal) = entry.threads.reserve_within(headroom, offer)
    {
        let Some(code) = refusal.code()
        else
        {
            return Err(Unregistered::Unpaid);
        };
        // The thread runs unregistered, so no attach lists it and no restore
        // reaches it later: a debugger's binding it copied, a watched one's
        // too, goes back to the crash endpoint under the process badge,
        // which its faults then carry.
        if current.is_some_and(process_table::is_debugger_badge)
        {
            if !bind_exception_class(thread_cap, badge)
            {
                std::os::seraph::log!(warn: "crash binding of a refused thread not restored");
            }
            release_debugger_upcall(thread_cap);
        }
        return Err(Unregistered::Refused(code));
    }
    let crash_badge = if rebind { table.mint_crash_badge() } else { 0 };
    let bound = crash_badge != 0 && bind_exception_class(thread_cap, crash_badge);
    if bound && unwatched
    {
        release_debugger_upcall(thread_cap);
    }
    let entry = table
        .find_mut_by_badge(badge)
        .ok_or(Unregistered::Refused(procmgr_errors::INVALID_BADGE))?;
    entry.threads.push(process_table::RegisteredThread::new(
        thread_cap,
        if bound { crash_badge } else { 0 },
        origin,
    ));
    Ok(())
}

/// Whether `cap` is a Thread cap carrying every right of `RIGHTS_THREAD`:
/// the rights `ATTACH_PROCESS` hands out.
fn is_full_thread_cap(cap: u64) -> bool
{
    if cap == 0 || syscall::cap_info(cap, syscall_abi::CAP_INFO_THREAD_STATE).is_err()
    {
        return false;
    }
    syscall::cap_info(cap, syscall_abi::CAP_INFO_TAG_RIGHTS).is_ok_and(|packed| {
        let rights = packed & 0xFFFF_FFFF;
        rights & syscall_abi::RIGHTS_THREAD == syscall_abi::RIGHTS_THREAD
    })
}

/// Whether a registered thread's cap still names a thread that has not
/// exited: the runtime's revocation at its reclaim (or any other) leaves the
/// slot stale, and an exited thread is no longer listed.
pub fn thread_is_listed(cap: u64) -> bool
{
    syscall::cap_info(cap, syscall_abi::CAP_INFO_THREAD_STATE)
        .is_ok_and(|packed| (packed >> 32) as u32 != syscall_abi::THREAD_STATE_EXITED)
}

/// Release what a process's registry holds, at its teardown: every thread
/// ([`release_registered_thread`]), and the caps of the pages the process paid
/// for, which memmgr frees with the rest of its record. The registry's own
/// memory is the caller's to drop, so nothing here takes the heap's lock
/// ([`at_release_priority`]).
pub(crate) fn release_registry(registry: &process_table::ThreadRegistry)
{
    registry.iter().for_each(release_registered_thread);
    for &page in registry.pages()
    {
        let _ = syscall::cap_delete(page);
    }
}

/// Run `release`, whose length the capabilities a client made decide, on the
/// calling thread at [`ipc::sched_policy::RELEASE_PRIORITY`], and
/// return the thread to [`ipc::sched_policy::PROCMGR_PRIORITY`]. At procmgr's
/// own level it would keep every thread below it from its CPU for as long as
/// the client chose; in the fair class it shares the CPU, and every thread of
/// the levels above goes first at the end of each syscall `release` makes, and
/// between two steps of a delete that frees a `CSpace` or an address space.
///
/// `release` makes syscalls alone: a lock of procmgr's, the heap's included,
/// an IPC call or a log line made here would leave a procmgr thread at its
/// own level waiting for one a busy service keeps from running. The return
/// cannot fail where the lowering did not: both name the same two caps, and
/// procmgr's band covers both levels. Where the lowering fails, `release` runs
/// at the thread's own level.
pub(crate) fn at_release_priority(release: impl FnOnce())
{
    use ipc::sched_policy::{PROCMGR_PRIORITY, RELEASE_PRIORITY};
    let thread = std::os::seraph::thread::current_thread_cap();
    let sched = std::os::seraph::startup_info().sched_control_cap;
    let lowered = syscall::thread_set_priority(thread, RELEASE_PRIORITY, sched).is_ok();
    release();
    if lowered && let Err(e) = syscall::thread_set_priority(thread, PROCMGR_PRIORITY, sched)
    {
        std::os::seraph::log!(error: "release priority not raised again, err={e}");
    }
}

/// Release one registered thread at its process's teardown: revoke every copy
/// of its cap, then delete it. A slot the runtime already revoked, or one the
/// retire thread or a declaration deleted meanwhile, fails both calls
/// harmlessly, its handle's generation being stale. It takes as long as the
/// copies make it, so no thread that serves requests calls it.
fn release_registered_thread(thread: process_table::RegisteredThread)
{
    let _ = syscall::cap_revoke_all(thread.cap);
    let _ = syscall::cap_delete(thread.cap);
}

/// Take the threads of `entry` that are gone off its list, under the table lock
/// the caller holds. The cap of one no attach handed out is deleted, which
/// takes a time nobody chooses: what lies below it, its own process derived,
/// and keeps. One that was lent is retired (`process_table::retire`), and the
/// retire thread is woken to end the copies.
pub fn sweep_registry(tables: &Tables, entry: &mut ProcessEntry)
{
    let retired = entry.threads.sweep(
        |t| thread_is_listed(t.cap),
        |t| {
            let _ = syscall::cap_delete(t.cap);
        },
    );
    if retired
    {
        // The one thread it wakes then waits for the lock the caller holds.
        tables.retired.notify_one();
    }
}

/// Make one `SYS_CAP_REVOKE` of `cap`, a lent thread's, and return whether
/// nothing is left below it: it ended the last copy, or it failed, as for a cap
/// a teardown or the thread's runtime has ended. Called with no lock held.
pub fn revoke_once(cap: u64) -> bool
{
    syscall::cap_revoke(cap) != Err(syscall_abi::SyscallError::Interrupted as i64)
}

/// Serve one request of the declaration of the process `badge`
/// (`DECLARE_NO_DEBUG`), once memmgr has marked it no-lend: mark it
/// undebuggable and delete the debugger watch an attach left, then release its
/// registered threads and unbind its main thread
/// (`process_table::retire::declare`). The revokes run on the calling thread
/// at its own level, with no lock held, at most
/// `process_table::retire::DECLARE_REVOKES` of them, so one request holds its
/// worker for a bounded time and no other. Returns the reply:
/// `SUCCESS`, `DECLARE_MORE`, or `INVALID_BADGE` when no live process holds the
/// badge.
pub fn declare_no_debug(tables: &Tables, badge: u64) -> u64
{
    let watch = tables.lock().table.declare_no_debug(badge);
    if let Some(watch) = watch.filter(|cap| *cap != 0)
    {
        let _ = syscall::cap_delete(watch);
    }
    process_table::retire::declare(
        |revoked| {
            tables
                .lock()
                .table
                .declare_step(badge, revoked, unbind_declared, |cap| {
                    let _ = syscall::cap_delete(cap);
                })
        },
        revoke_once,
    )
}

/// Bind the process `badge` names back to the crash endpoint after a
/// debugger's attach (`DETACH_PROCESS`, or the attached debugger's death),
/// and release the debugger watch. The main thread is bound again under its
/// process badge when its exception class is unbound, or bound by a debugger
/// or by procmgr under another badge (`ProcessEntry::restores`). Each
/// registered thread takes the action `ProcessTable::restore_action` names
/// by the origin its registration recorded: one recorded as the process's
/// own is bound again under its crash badge, minted for one that has none,
/// when the main thread's rule would bind it; any other, one left under
/// another process's badge included, is never bound to the crash endpoint,
/// a debugger's binding on it unbound. Each upcall class a debugger bound is
/// unbound, so no thread stays bound to a dead debugger's endpoint. A thread
/// whose bind fails keeps the binding it has, as does every thread that
/// needs a fresh crash badge when procmgr's heap cannot hold them. A
/// declared process (`DECLARE_NO_DEBUG`) is never bound back, and a badge
/// naming no live process changes nothing.
pub fn restore_crash_bindings(table: &mut ProcessTable, badge: u64)
{
    let Some(entry) = table.find_mut_by_badge(badge)
    else
    {
        return;
    };
    let watch = core::mem::take(&mut entry.debugger);
    if watch != 0
    {
        let _ = syscall::cap_delete(watch);
    }
    if entry.no_debug
    {
        return;
    }
    // Out of the entry while it is walked: the rule reads the table.
    let mut threads = core::mem::take(&mut entry.threads);
    let action = |table: &ProcessTable, t: &process_table::RegisteredThread| {
        table.restore_action(badge, t, binding(t.cap, FAULT_CLASS_EXCEPTION))
    };
    let unbadged = (0..threads.len())
        .filter_map(|i| threads.get(i))
        .filter(|t| action(table, t) == process_table::RestoreAction::Bind(0))
        .count();
    let mut fresh: Vec<u64> = Vec::new();
    if fresh.try_reserve_exact(unbadged).is_ok()
    {
        for _ in 0..unbadged
        {
            fresh.push(table.mint_crash_badge());
        }
    }
    else
    {
        std::os::seraph::log!(warn: "no heap for crash badges");
    }
    for t in threads.iter_mut()
    {
        match action(table, &*t)
        {
            process_table::RestoreAction::Bind(under) =>
            {
                let under = match under
                {
                    0 => fresh.pop().unwrap_or(0),
                    b => b,
                };
                if under != 0 && bind_exception_class(t.cap, under)
                {
                    t.crash_badge = under;
                }
            }
            process_table::RestoreAction::Unbind =>
            {
                let _ = syscall::thread_set_fault_handler(t.cap, 0, FAULT_CLASS_EXCEPTION);
            }
            process_table::RestoreAction::Leave => (),
        }
        release_debugger_upcall(t.cap);
    }
    // Nothing above removes the entry.
    let Some(entry) = table.find_mut_by_badge(badge)
    else
    {
        return;
    };
    entry.threads = threads;
    if entry.restores(
        binding(entry.thread_cap, FAULT_CLASS_EXCEPTION),
        entry.badge,
    ) && !bind_exception_class(entry.thread_cap, entry.badge)
    {
        std::os::seraph::log!(warn: "crash binding of a detached main thread not restored");
    }
    release_debugger_upcall(entry.thread_cap);
}

/// Restore the crash bindings of every process whose attached debugger
/// (`ATTACH_PROCESS` `caps[0]`) is gone: its thread exited, or its cap went
/// with its process's teardown. procmgr's reaper calls it on every pass,
/// which a process's death, the debugger's among them, wakes; a request
/// worker calls it before it serves each request, since a watch thread other
/// than its process's main thread posts no death when it exits; and a
/// teardown thread calls it after each teardown. Each
/// caller holds the table lock, and logs a line for each process restored,
/// whose count this returns, once it releases the lock.
#[must_use]
pub fn check_debuggers(table: &mut ProcessTable) -> usize
{
    let mut gone: Vec<u64> = Vec::new();
    table.for_each(|e| {
        if e.debugger != 0 && !thread_is_listed(e.debugger) && gone.try_reserve(1).is_ok()
        {
            gone.push(e.badge);
        }
    });
    for &badge in &gone
    {
        restore_crash_bindings(table, badge);
    }
    gone.len()
}

/// Keep `watch`, the main-thread cap of the debugger an `ATTACH_PROCESS`
/// carried (`0`: none), as the watch of `entry`, the attach's target, across
/// `reply`, which sends the attach's reply and returns whether it was
/// delivered; returns that. The watch is held before the reply is sent
/// (`ProcessEntry::watch_across_reply`): a debugger can bind the target's
/// threads and die as soon as it has its reply, and a watch kept only after
/// the reply could find the debugger's cap already revoked, take it for no
/// Thread cap, and keep none, so no check would restore the bindings. A
/// delivered reply deletes the watch it replaced; a failed one deletes the
/// new watch and keeps the earlier. A cap that is not a Thread cap is deleted
/// before the reply, and no watch is kept. The caller holds the table lock
/// throughout, so no check sees the watch of an attach whose reply then
/// fails.
pub fn watch_debugger(entry: &mut ProcessEntry, watch: u64, reply: impl FnOnce() -> bool) -> bool
{
    let thread = if watch != 0
        && syscall::cap_info(watch, syscall_abi::CAP_INFO_THREAD_STATE).is_err()
    {
        let _ = syscall::cap_delete(watch);
        0
    }
    else
    {
        watch
    };
    let outcome = entry.watch_across_reply(thread, |_| reply());
    if outcome.stale != 0
    {
        let _ = syscall::cap_delete(outcome.stale);
    }
    outcome.delivered
}

/// Unbind `thread`, a thread of the declared process `entry`
/// (`DECLARE_NO_DEBUG`), from procmgr and from any debugger: its exception
/// class when procmgr or a debugger bound it (`ProcessEntry::declare_unbinds`),
/// and its upcall class when a debugger bound it. A handler the process bound
/// itself stays.
pub fn unbind_declared(entry: &ProcessEntry, thread: u64)
{
    if entry.declare_unbinds(binding(thread, FAULT_CLASS_EXCEPTION))
    {
        let _ = syscall::thread_set_fault_handler(thread, 0, FAULT_CLASS_EXCEPTION);
    }
    release_debugger_upcall(thread);
}

/// The badge `thread`'s `class` is bound under; `None` when it is unbound or
/// the binding cannot be read.
fn binding(thread: u64, class: u64) -> Option<u64>
{
    syscall::thread_get_fault_handler(thread, class)
        .ok()
        .flatten()
}

/// Unbind `thread`'s upcall class when a debugger bound it
/// (`process_table::is_debugger_badge`): a debugger that is gone, or whose
/// target procmgr takes back, leaves no thread bound to an endpoint it no
/// longer receives on. A pending upcall is then dropped and the thread
/// resumes (docs/fault-handling.md § Asynchronous Upcalls).
fn release_debugger_upcall(thread: u64)
{
    if binding(thread, FAULT_CLASS_UPCALL).is_some_and(process_table::is_debugger_badge)
    {
        let _ = syscall::thread_set_fault_handler(thread, 0, FAULT_CLASS_UPCALL);
    }
}

/// Delegate a child's address space to memmgr and bind its main thread's
/// fault handler to `memmgr_send_cap`. Returns `true` only when both took
/// effect, so the child's demand faults reach a pager that can map them.
fn bind_pager(
    child_aspace: u64,
    child_thread: u64,
    memmgr_send_cap: u64,
    memmgr_badge: u64,
    self_memmgr_ep: u64,
    ipc_buf: *mut u64,
) -> bool
{
    // Hand memmgr its own copy of the child AS, keyed by the child's memmgr
    // badge, over procmgr's (procmgr-badged) endpoint so it lands on the
    // privileged DELEGATE_ASPACE tier. procmgr keeps `child_aspace`. The
    // handout mask withholds HOLD, and CONTROL is masked out too: memmgr only
    // maps pages into the AS; the authority to register terminal-end death
    // observers and to hold the space stays with procmgr (the creator), which
    // keeps `child_aspace` with both.
    let Ok(as_copy) = syscall::cap_derive(
        child_aspace,
        syscall::RIGHTS_AS_DELEGATE & !syscall::RIGHTS_AS_CONTROL,
    )
    else
    {
        return false;
    };
    let msg = IpcMessage::builder(memmgr_labels::DELEGATE_ASPACE)
        .word(0, memmgr_badge)
        .cap(as_copy)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let delegated = unsafe { ipc::ipc_call(self_memmgr_ep, &msg, ipc_buf) }
        .is_ok_and(|r| r.label == memmgr_errors::SUCCESS);
    // Drop the copy whatever the outcome: one the IPC moved has a stale
    // handle, whose delete is harmless, and one a failed call or a refused
    // transfer left here is freed (docs/ipc-design.md § Message Format).
    let _ = syscall::cap_delete(as_copy);
    if !delegated
    {
        return false;
    }
    // Bind only after the AS is delegated, so memmgr can service the first
    // fault. The kernel stamps each fault with the derivation badge of
    // memmgr_send_cap, which memmgr minted as the child's memmgr badge. The
    // virtual-memory class alone: memmgr forwards the faults it cannot back
    // to the exception class, which `bind_crash_endpoint` binds, and is no
    // upcall handler, so the upcall class stays unbound and a post to the
    // child's thread is refused.
    syscall::thread_set_fault_handler(child_thread, memmgr_send_cap, FAULT_CLASS_VM).is_ok()
}

/// Advertise the pager in a child's `ProcessInfo` (still writable through
/// `pi_memory_cap` until the child starts), so the runtime knows the process is
/// demand-paged and backs its heap floor on demand; a thread the runtime
/// spawns starts with its spawner's binding (`SYS_CAP_CREATE_THREAD`). The
/// child's badged memmgr endpoint is
/// the pager endpoint: the kernel stamps each fault with that cap's derivation
/// badge, `memmgr_badge`, so the fault is attributed to the right memmgr
/// record, and `pager_badge` records the same value for the runtime's
/// information. When the page cannot be mapped the fields stay zero and the
/// child runs as if it had no pager, which is safe: its memory stays eager.
fn advertise_pager(self_aspace: u64, pi_memory_cap: u64, memmgr_badge: u64)
{
    let Ok(scratch) = ScratchMapping::map(self_aspace, pi_memory_cap, 1, syscall::MAP_WRITABLE)
    else
    {
        return;
    };
    // SAFETY: the scratch mapping is the child's ProcessInfo page, mapped
    // writable for one page; the struct lives at offset 0 per the ABI.
    let pi = unsafe { process_abi::process_info_mut(scratch.va()) };
    pi.pager_endpoint_cap = pi.memmgr_endpoint_cap;
    pi.pager_badge = memmgr_badge;
}

// ── Process creation (from memory) ──────────────────────────────────────────

/// The `len` bytes of `bytes` at `offset`, or `None` when the range overflows or
/// leaves the slice.
fn file_range(bytes: &[u8], offset: u64, len: u64) -> Option<&[u8]>
{
    let end = offset.checked_add(len)?;
    bytes.get(usize::try_from(offset).ok()?..usize::try_from(end).ok()?)
}

/// The page-rounded `[start, end)` of a `PT_GNU_RELRO` span of `size` bytes at
/// `va`, biased by `bias`; `None` when the arithmetic overflows.
fn relro_page_range(va: u64, size: u64, bias: u64) -> Option<(u64, u64)>
{
    let start = va.checked_add(bias)?;
    let end = start.checked_add(size)?.checked_add(0xFFF)?;
    Some((start & !0xFFF, end & !0xFFF))
}

/// A binary's body that this image serves: a valid executable for
/// this machine whose release note declares a release from
/// `process_abi::MIN_SERVED_RELEASE` to `process_abi::RELEASE`
/// (docs/ipc-design.md § Interface Versions). It proves nothing of who made
/// the body: the caller of a signed binary's create verified it before, and
/// an agent's (`procmgr_labels::CREATE_UNSEALED`) is its creator's own bytes,
/// so the load trusts no field of any body. [`ServedBody::check`] is its
/// only constructor and [`create_process_from_bytes`] loads nothing else, so
/// every create, whatever its label, passes the check before a child exists.
#[derive(Clone, Copy)]
pub struct ServedBody<'a>
{
    bytes: &'a [u8],
}

impl<'a> ServedBody<'a>
{
    /// Check `body`, the binary the log names `name`: validate it as an
    /// executable for this machine, then its release note
    /// (`elf::check_release`). A refused note logs one warning naming
    /// `name`, the cause and the releases this image serves.
    ///
    /// # Errors
    /// `INVALID_ELF` when `body` is not a valid executable for this
    /// machine; `RELEASE_NOT_SERVED` when it carries no release note, one
    /// that does not decode, or one declaring a release this image does not
    /// serve.
    pub fn check(body: &'a [u8], name: &[u8]) -> Result<Self, u64>
    {
        let machine = crate::arch::current::EXPECTED_ELF_MACHINE;
        let (ehdr, _) =
            elf::validate_executable(body, machine).map_err(|_| procmgr_errors::INVALID_ELF)?;
        if let Err(refusal) = elf::check_release(&ehdr, body)
        {
            std::os::seraph::log!(
                warn: "release refused: {}: {}; this image serves {} to {}",
                name.escape_ascii(),
                refusal,
                process_abi::MIN_SERVED_RELEASE,
                process_abi::RELEASE
            );
            return Err(procmgr_errors::RELEASE_NOT_SERVED);
        }
        Ok(Self { bytes: body })
    }
}

/// Prepare the TLS block of a child's main thread: none for an image with
/// no TLS template, the checkpoint's block for a restore from `restore`,
/// and otherwise a copy of the template `tls_seg` places in `module_bytes`,
/// with the `.tdata`-targeting relocations of `rela_bytes` re-applied to it
/// at `bias`. Kept out of [`create_process_from_bytes`], whose frame would
/// otherwise hold each branch's temporaries beside its own and pass the
/// stack-size threshold.
///
/// # Errors
/// `INVALID_ELF` for a template outside the file;
/// [`prepare_main_tls_restored`]'s and [`prepare_main_tls_from_bytes`]'s
/// codes.
///
/// # Safety
/// As [`prepare_main_tls_from_bytes`]'s: `child_aspace`, the second of the
/// pair, must name a child's address space, never procmgr's own.
#[expect(
    clippy::too_many_arguments,
    reason = "each is a distinct creation input one of the three branches reads, as \
              prepare_main_tls_from_bytes's are"
)]
unsafe fn main_thread_tls(
    (self_aspace, child_aspace): (u64, u64),
    tls_template: &ChildTlsTemplate,
    tls_seg: Option<elf::TlsSegment>,
    (module_bytes, rela_bytes, bias): (&[u8], Option<&[u8]>, u64),
    child_memmgr_send: u64,
    ipc_buf: *mut u64,
    layout: &ProcessLayout,
    restore: Option<&crate::restore::Source>,
) -> Result<MainTls, u64>
{
    let machine = crate::arch::current::EXPECTED_ELF_MACHINE;
    if tls_template.memsz == 0
    {
        Ok(MainTls::default())
    }
    else if let Some(source) = restore
    {
        // SAFETY: the caller's contract covers `child_aspace`.
        unsafe {
            prepare_main_tls_restored(
                self_aspace,
                child_aspace,
                tls_template,
                child_memmgr_send,
                ipc_buf,
                layout,
                |block| source.fill(layout.tls_base, block),
            )
        }
    }
    else if let Some(seg) = tls_seg
        && let Some(tdata) = file_range(module_bytes, seg.offset, seg.filesz)
    {
        // SAFETY: the caller's contract covers `child_aspace`.
        unsafe {
            prepare_main_tls_from_bytes(
                self_aspace,
                child_aspace,
                tls_template,
                tdata,
                child_memmgr_send,
                ipc_buf,
                layout,
                |template| {
                    // Re-apply the .tdata-targeting relocations to this
                    // independent copy; the image copy was relocated (and
                    // counted) during segment loading.
                    if let Some(table) = rela_bytes
                    {
                        let _ =
                            elf::apply_relative_relocs(table, machine, bias, seg.vaddr, template);
                    }
                },
            )
        }
    }
    else
    {
        // A TLS template outside the file.
        Err(procmgr_errors::INVALID_ELF)
    }
}

/// Create a process from an in-memory ELF byte slice (suspended).
///
/// `binary` names the binary by its body, which the child's entry keeps, and
/// the executable of a child an app's entry made, which its `ProcessInfo`
/// names. Under [`Sharing::Shared`], a demand-paged child attaches its
/// segments that are not writable shared from the binary's image object
/// ([`share_image`]), and has its writable segments loaded private; any other
/// child, or one whose object cannot be had, has every segment loaded
/// private (services/procmgr/README.md § Image Sharing).
///
/// # Errors
/// `INVALID_ELF` when the image fails validation or is past a bound on what
/// procmgr loads ([`image_segments`]), its relocations do not all land, its
/// stack note is out of range, its `PT_TLS` reaches past the image, or its TLS
/// block is oversized, overaligned, or smaller than its template
/// ([`alloc_main_tls_memory`], [`prepare_main_tls_from_bytes`]);
/// `LIMIT` when the max of the child's budget node or of an ancestor refuses
/// a charge on the child's account (a kernel object's slab, a page, an
/// attachment); `OUT_OF_MEMORY` when a kernel object, memory cap, badge,
/// page, or the table entry cannot be had otherwise; a segment load's
/// `LIMIT` or `OUT_OF_MEMORY` (its pages, or the room procmgr lists them in),
/// `MAP_FAILED` (a scratch or child mapping), or `INSUFFICIENT_RIGHTS` (a
/// rights derivation) ([`loader::load_elf_segment_into_child`]); an attachment's
/// `LIMIT`, `OUT_OF_MEMORY` or `MAP_FAILED` ([`image_cache::attach`]); and the main
/// TLS block's and [`populate_child_info`]'s other codes.
#[expect(
    clippy::similar_names,
    reason = "aspace/cspace are intentionally parallel kernel object names"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "each argument is a distinct input the caller holds separately: the image, procmgr's \
              own caps and tables, the child's universals, argv and env, death set, parent relay \
              and scheduling, and the IPC buffer"
)]
#[expect(
    clippy::too_many_lines,
    reason = "in-memory process creation is one transaction that owns the child's kernel objects \
              and its segment loads; splitting it would thread the partial state through helpers"
)]
pub fn create_process_from_bytes(
    body: ServedBody<'_>,
    self_aspace: u64,
    tables: &Tables,
    self_endpoint: u64,
    creator: CreatorEndpoint,
    universals: &UniversalCaps,
    argv_env: ChildArgvEnv,
    deaths: &Mutex<DeathSet>,
    parent_relay_cap: u64,
    sched: ChildSched,
    binary: &Image<'_>,
    sharing: Sharing,
    restore: Option<&crate::restore::Source>,
    ipc_buf: *mut u64,
) -> Result<CreateResult, u64>
{
    let machine = crate::arch::current::EXPECTED_ELF_MACHINE;
    let module_bytes = body.bytes;
    // Every parse of the image, each of which accepted it: an ET_DYN image's
    // RELATIVE relocation table, each record inside the load span (an ET_EXEC
    // image is fully linked and any vestigial table is ignored), and every
    // segment inside the file. The plan is unbiased.
    let plan = elf::plan(module_bytes, machine).map_err(|_| procmgr_errors::INVALID_ELF)?;
    let segments = image_segments(&plan.ehdr, module_bytes)?;
    let bias = image_bias(plan.span, plan.kind, restore)?;
    let entry = plan
        .entry
        .checked_add(bias)
        .ok_or(procmgr_errors::INVALID_ELF)?;
    let (rela_bytes, total_relocs) = (plan.relocs, plan.reloc_count);

    // PT_GNU_RELRO (biased, page-rounded): fully-covered pages of writable
    // segments are mapped read-only after relocation.
    let ro_range = plan
        .relro
        .map(|(va, sz)| relro_page_range(va, sz, bias))
        .map(|range| range.ok_or(procmgr_errors::INVALID_ELF))
        .transpose()?;

    // A note outside `1..=MAX_PROCESS_STACK_PAGES` refuses the binary.
    let stack_pages = resolve_stack_pages(plan.stack_note).ok_or(procmgr_errors::INVALID_ELF)?;

    let tls_seg = plan.tls;
    let tls_vaddr = match tls_seg
    {
        Some(s) => s
            .vaddr
            .checked_add(bias)
            .ok_or(procmgr_errors::INVALID_ELF)?,
        None => 0,
    };
    let tls_template = tls_seg.map_or_default(|s| ChildTlsTemplate {
        vaddr: tls_vaddr,
        filesz: s.filesz,
        memsz: s.memsz,
        align: s.align,
    });

    // A restore takes the checkpoint's bootstrap layout, and only a
    // checkpoint of this body whose executable pages are all this image's
    // own (docs/checkpoint-restore.md § Restore creation); both are checked
    // before the load acquires anything for the child.
    let layout = match restore
    {
        None => choose_child_layout(),
        Some(source) =>
        {
            restored_layout(source.layout(), binary.key, &segments, bias, &tls_template)?
        }
    };

    // The child's kernel objects and per-child memory caps are guarded from
    // creation: every early return below releases them, and only a successful
    // `finalize_creation` hands them to the table entry.
    let child_objs = create_child_kernel_objects(
        universals.memmgr_endpoint,
        universals.sched_baseline,
        sched.priority,
        layout.ipc_buffer_va,
        ipc_buf,
    )?;
    let (child_aspace, child_cspace, child_thread) = (
        child_objs.aspace(),
        child_objs.cspace(),
        child_objs.thread(),
    );

    let child_memmgr_send = universals.memmgr_endpoint;

    // Declared after the child's guards, so a failed create drops the
    // reference before they release the child.
    let shared = share_image(
        self_aspace,
        &segments,
        module_bytes,
        bias,
        (sharing == Sharing::Shared).then_some(binary.key),
        universals.paging,
        ipc_buf,
    );

    let mut applied_relocs = 0u64;
    // A restore's first failed fill of a segment, which ends the loading.
    let mut filled = Ok(());
    let mut image = ImageSpan {
        load_bias: bias,
        ..ImageSpan::default()
    };
    for (index, seg) in segments.iter().enumerate()
    {
        if seg.memsz == 0
        {
            continue;
        }

        let prot = segment_prot(seg);
        // The segment's addresses and file range come from the image; any
        // that overflows or leaves the file refuses it.
        let seg_vaddr = seg
            .vaddr
            .checked_add(bias)
            .ok_or(procmgr_errors::INVALID_ELF)?;
        let seg_end = seg_vaddr
            .checked_add(seg.memsz)
            .ok_or(procmgr_errors::INVALID_ELF)?;
        if seg.executable
        {
            image.add_text(seg_vaddr, seg_end);
        }
        let first_page = seg_vaddr & !0xFFF;
        let last_page_end = seg_end
            .checked_add(0xFFF)
            .ok_or(procmgr_errors::INVALID_ELF)?
            & !0xFFF;
        let num_pages = last_page_end.saturating_sub(first_page) / PAGE_SIZE;
        let file_data =
            file_range(module_bytes, seg.offset, seg.filesz).ok_or(procmgr_errors::INVALID_ELF)?;
        // `first_page` is `seg_vaddr` rounded down, so the difference is below a page.
        let dest_offset = seg_vaddr.saturating_sub(first_page) as usize;

        if let Some(shared) = &shared
            && let Some(Some(slot)) = shared.layout.segments.get(index)
        {
            let executable = if seg.executable
            {
                Executable::Yes
            }
            else
            {
                Executable::No
            };
            image_cache::attach(
                child_memmgr_send,
                shared.object.handle(),
                first_page,
                num_pages,
                slot.object_page,
                executable,
                ipc_buf,
            )?;
            continue;
        }

        // SAFETY: `child_aspace` is the fresh address space
        // `create_child_kernel_objects` retyped for this child above.
        unsafe {
            loader::load_elf_segment_into_child(
                first_page,
                num_pages,
                prot,
                if seg.writable { ro_range } else { None },
                self_aspace,
                child_aspace,
                child_memmgr_send,
                ipc_buf,
                |buf| {
                    // A restored process's writable segments hold the
                    // checkpoint's bytes, relocated when they were first
                    // loaded; its other segments are the image's, as a fresh
                    // process's.
                    if seg.writable
                        && let Some(source) = restore
                    {
                        filled = source.fill(first_page, buf);
                        return;
                    }
                    let copy_len = file_data.len().min(seg.memsz as usize);
                    // `buf` spans `num_pages` pages from `first_page`, which
                    // hold `dest_offset + memsz`, and `copy_len` is at most
                    // `memsz` and the file data length: both ranges are present.
                    if let Some(dst) =
                        buf.get_mut(dest_offset..dest_offset.saturating_add(copy_len))
                        && let Some(src) = file_data.get(..copy_len)
                    {
                        dst.copy_from_slice(src);
                    }
                    // Writable segments only, matching the kernel's init
                    // applier: a target in text/rodata goes unapplied and the
                    // applied-count check below rejects the image.
                    // A span the buffer lacks applies nothing, which the
                    // applied-count check rejects.
                    if seg.writable
                        && let Some(table) = rela_bytes
                        && let Some(span) =
                            buf.get_mut(dest_offset..dest_offset.saturating_add(seg.memsz as usize))
                    {
                        // The count is at most the table's record count.
                        applied_relocs = applied_relocs.saturating_add(elf::apply_relative_relocs(
                            table, machine, bias, seg.vaddr, span,
                        ));
                    }
                },
            )
        }?;
        if filled.is_err()
        {
            break;
        }
    }
    filled?;
    // Every pre-validated record must have landed in exactly one segment;
    // a shortfall means a target in a gap between segments. A restore
    // applies none: its writable segments hold relocated bytes.
    if restore.is_none() && applied_relocs != total_relocs
    {
        std::os::seraph::log!(
            warn: "reloc application mismatch applied={applied_relocs} expected={total_relocs}"
        );
        return Err(procmgr_errors::INVALID_ELF);
    }

    // The main thread's TLS is prepared in `main_thread_tls`, which keeps its
    // branches' temporaries out of this frame.
    // SAFETY: `child_aspace` is the fresh address space
    // `create_child_kernel_objects` retyped for this child above.
    let main_tls = unsafe {
        main_thread_tls(
            (self_aspace, child_aspace),
            &tls_template,
            tls_seg,
            (module_bytes, rela_bytes, bias),
            child_memmgr_send,
            ipc_buf,
            &layout,
            restore,
        )
    }?;

    let main_tls_memory = CapGuard::new(main_tls.memory_cap);

    let reservation = next_process_badge(tables, sched.creator, sched.on, sched.trust_set)?;
    let process_badge = reservation.badge();
    // SAFETY: `child_aspace` is the fresh address space
    // `create_child_kernel_objects` retyped for this child above.
    let info_caps = unsafe {
        populate_child_info(
            self_aspace,
            child_aspace,
            child_cspace,
            child_thread,
            creator,
            universals,
            &tls_template,
            argv_env,
            ipc_buf,
            stack_pages,
            process_badge,
            &sched,
            &layout,
            restore.map_or(0, |source| source.layout().checkpoint.restore_sp),
            &binary.exec,
        )
    }?;
    // SAFETY: `child_aspace` is the fresh address space
    // `create_child_kernel_objects` retyped for this child above.
    unsafe {
        map_stack_and_ipc(
            restore,
            self_aspace,
            child_aspace,
            child_memmgr_send,
            ipc_buf,
            stack_pages,
            &layout,
        )
    }?;

    // A restored child its checkpoint declared undebuggable is marked no-lend
    // before its entry's insert, as `DECLARE_NO_DEBUG` marks a declarer
    // (`mark_no_lend`), so that no restore of a lent chunk of it is declined
    // with code 11 (docs/checkpoint-restore.md § Restore creation). The guards
    // release every resource on a failed mark.
    if restore.is_some_and(|source| {
        source.layout().checkpoint.declarations & ipc::procmgr_snapshot::CHECKPOINT_NO_DEBUG != 0
    }) && mark_no_lend(universals.self_memmgr_ep, universals.memmgr_badge, ipc_buf)
        != procmgr_errors::SUCCESS
    {
        std::os::seraph::log!(warn: "restore refused: no-lend mark of a declared process failed");
        return Err(procmgr_errors::OUT_OF_MEMORY);
    }

    // The guards stay armed across `finalize_creation`, so its failure
    // releases every resource; on success the table entry owns them.
    let result = finalize_creation(
        child_aspace,
        child_cspace,
        child_thread,
        &info_caps,
        entry,
        main_tls,
        tables,
        self_endpoint,
        deaths,
        MemmgrRegistration {
            cap: child_memmgr_send,
            badge: universals.memmgr_badge,
            max: universals.memmgr_max,
            node_handle: 0,
            refusal: 0,
        },
        process_badge,
        universals.paging,
        universals.handle,
        universals.self_memmgr_ep,
        parent_relay_cap,
        sched,
        image,
        shared.as_ref().map_or(0, |s| s.object.id()),
        *binary.key,
        ipc_buf,
        &layout,
        self_aspace,
        restore.map(|source| &source.layout().checkpoint),
    )?;
    let _ = child_objs.disarm();
    info_caps.disarm();
    let _ = main_tls_memory.disarm();
    // The entry holds the reference now; its teardown releases it.
    let _ = shared.map(|s| s.object.into_id());
    Ok(result)
}

/// The `PT_LOAD` segments of the image `module_bytes`, whose validated header
/// is `ehdr`, once they are known to be within what procmgr loads: every list
/// of them, and every count of their pages, is then bounded
/// (`process_table::image_load`).
///
/// # Errors
/// `INVALID_ELF` for an image `process_table::image_load` refuses, or one
/// with a segment outside the file or with more file data than memory;
/// `OUT_OF_MEMORY` when the heap refuses the list.
fn image_segments(ehdr: &elf::Elf64Ehdr, module_bytes: &[u8])
-> Result<Vec<elf::LoadSegment>, u64>
{
    // A segment the iterator refuses counts as nothing here and is refused
    // below.
    process_table::image_load::check(elf::load_segments(ehdr, module_bytes).map(|segment| {
        segment.map_or_else(
            |_| process_table::image_load::Segment::default(),
            |s| process_table::image_load::Segment {
                vaddr: s.vaddr,
                memsz: s.memsz,
                writable: s.writable,
                executable: s.executable,
            },
        )
    }))?;
    let mut segments = Vec::new();
    segments
        .try_reserve_exact(elf::load_segments(ehdr, module_bytes).count())
        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
    for segment in elf::load_segments(ehdr, module_bytes)
    {
        segments.push(segment.map_err(|_| procmgr_errors::INVALID_ELF)?);
    }
    Ok(segments)
}

/// The load bias of an image of `kind` whose load span before the bias is
/// `(span_min, span_end)`: a restored image takes its checkpoint's bias, a
/// fully linked one 0, a position-independent one a chosen bias.
///
/// # Errors
/// `INVALID_ELF` when a chosen bias does not place the image;
/// `NOT_RESTORABLE` when the checkpoint's bias does not (a fully linked
/// image cannot move from 0).
fn image_bias(
    (span_min, span_end): (u64, u64),
    kind: elf::ElfKind,
    restore: Option<&crate::restore::Source>,
) -> Result<u64, u64>
{
    let (bias, unplaced) = match (restore, kind)
    {
        (Some(source), _) => (
            source.layout().header.load_bias,
            procmgr_errors::NOT_RESTORABLE,
        ),
        (None, elf::ElfKind::Exec) => (0, procmgr_errors::INVALID_ELF),
        (None, elf::ElfKind::Dyn) => (choose_image_bias_or_default(), procmgr_errors::INVALID_ELF),
    };
    let placed = match kind
    {
        elf::ElfKind::Exec => bias == 0,
        elf::ElfKind::Dyn => child_image_fits(bias, span_min, span_end),
    };
    if placed { Ok(bias) } else { Err(unplaced) }
}

/// The page-rounded `[start, end)` spans of the executable segments of
/// `segments` at `bias`.
///
/// # Errors
/// `INVALID_ELF` when an address overflows; `OUT_OF_MEMORY` when the heap
/// refuses the list.
fn text_spans(segments: &[elf::LoadSegment], bias: u64) -> Result<Vec<(u64, u64)>, u64>
{
    let span = |seg: &elf::LoadSegment| {
        let start = seg.vaddr.checked_add(bias)?;
        let end = start.checked_add(seg.memsz)?.checked_add(0xFFF)?;
        Some((start & !0xFFF, end & !0xFFF))
    };
    let mut spans = Vec::new();
    spans
        .try_reserve_exact(segments.len())
        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
    for seg in segments
        .iter()
        .filter(|seg| seg.executable && seg.memsz != 0)
    {
        spans.push(span(seg).ok_or(procmgr_errors::INVALID_ELF)?);
    }
    Ok(spans)
}

/// The bootstrap layout of a process restored from `checkpoint`'s layout
/// into the image `image_key` names, loaded at `bias` from `segments`,
/// with the TLS template `tls`: the checkpoint's `ProcessInfo` page, stack top and IPC buffer, and the TLS
/// block whose thread pointer is the checkpoint's.
///
/// # Errors
/// `NOT_RESTORABLE` when the checkpoint is not of this body or its
/// executable pages are not all the image's own
/// (`process_table::restore::Layout::binds`), or its words do not fit the
/// image: a TLS base without a template or a template without one, a block
/// base off a page, or a restore stack pointer outside the stack's
/// reservation, the `MAX_PROCESS_STACK_PAGES` pages below its top that hold
/// its committed pages and its demand growth;
/// `INVALID_ELF` when a segment's address overflows; `OUT_OF_MEMORY` when the
/// heap refuses the list of the text's spans.
fn restored_layout(
    checkpoint: &process_table::restore::Layout,
    image_key: &process_table::image_share::ImageKey,
    segments: &[elf::LoadSegment],
    bias: u64,
    tls: &ChildTlsTemplate,
) -> Result<ProcessLayout, u64>
{
    let image = ipc::procmgr_snapshot::Image {
        hash: image_key.hash,
        len: image_key.len,
    };
    let text = text_spans(segments, bias)?;
    if !checkpoint.binds(image, &text)
    {
        return Err(procmgr_errors::NOT_RESTORABLE);
    }
    fitted_layout(checkpoint, tls).ok_or(procmgr_errors::NOT_RESTORABLE)
}

/// [`restored_layout`]'s placement of the checkpoint's words, `None` when
/// they do not fit the image.
fn fitted_layout(
    checkpoint: &process_table::restore::Layout,
    tls: &ChildTlsTemplate,
) -> Option<ProcessLayout>
{
    let c = &checkpoint.checkpoint;
    let tls_base = if tls.memsz == 0
    {
        (c.tls_base == 0).then_some(0)?
    }
    else
    {
        let (_, _, offset) = process_abi::tls_block_layout(tls.memsz, tls.align);
        c.tls_base
            .checked_sub(offset)
            .filter(|base| *base != 0 && base.is_multiple_of(PAGE_SIZE))?
    };
    // The point's frame may lie below the committed pages, in the demand
    // growth the runtime registers below them, which the restore remakes
    // with the checkpoint's other regions; the layout leaves the whole
    // reservation to the stack.
    let reservation = c
        .stack_top
        .checked_sub(u64::from(process_abi::MAX_PROCESS_STACK_PAGES).checked_mul(PAGE_SIZE)?)?;
    (reservation..c.stack_top)
        .contains(&c.restore_sp)
        .then_some(ProcessLayout {
            process_info_va: c.process_info_va,
            stack_top: c.stack_top,
            tls_base,
            ipc_buffer_va: c.ipc_buffer_va,
        })
}

/// The image object a child attaches its segments that are not writable
/// from, and where each lies in it.
struct SharedImage
{
    /// Where each segment of the image lies in the object, in program-header
    /// order (`None` for a segment loaded private).
    layout: ShareLayout,
    /// The child's reference to the object.
    object: ImageGuard,
}

/// The image object of the binary whose body is `module_bytes`,
/// for a child placed at `bias` whose `PT_LOAD` segments are `segments`:
/// the cached object of the body `image_key` names, or one sealed now, its
/// pages filled as the private loader fills the same segments (zeroed, then
/// each segment's file bytes at its offset in its first page;
/// [`image_cache::object_for`]). `None`, so the image is loaded private
/// whole, when the creator asked for a private image (no `image_key`), the
/// child is pinned, the bias is not a whole number of pages (the object's
/// bytes would depend on it), the layout shares nothing
/// ([`image_share::share_layout`]), a segment's file range leaves the image
/// (the private load then refuses it), the heap refuses a list, or the object
/// cannot be had.
fn share_image(
    self_aspace: u64,
    segments: &[elf::LoadSegment],
    module_bytes: &[u8],
    bias: u64,
    image_key: Option<&ImageKey>,
    paging: Paging,
    ipc_buf: *mut u64,
) -> Option<SharedImage>
{
    let key = image_key?;
    if paging != Paging::Demand || !bias.is_multiple_of(PAGE_SIZE)
    {
        return None;
    }
    let mut spans: Vec<SegmentSpan> = Vec::new();
    spans.try_reserve_exact(segments.len()).ok()?;
    spans.extend(segments.iter().map(|seg| SegmentSpan {
        vaddr: seg.vaddr,
        memsz: seg.memsz,
        writable: seg.writable,
    }));
    let layout = image_share::share_layout(&spans)?;
    // Each shared segment's file bytes, at most its size in memory, and the
    // object byte they start at.
    let mut parts: Vec<(usize, &[u8])> = Vec::new();
    parts.try_reserve_exact(segments.len()).ok()?;
    for (seg, slot) in segments.iter().zip(&layout.segments)
    {
        let Some(slot) = slot
        else
        {
            continue;
        };
        let data = file_range(module_bytes, seg.offset, seg.filesz)?;
        let data = data.get(..data.len().min(usize::try_from(seg.memsz).ok()?))?;
        let at = slot
            .object_page
            .checked_mul(PAGE_SIZE)?
            .checked_add(seg.vaddr % PAGE_SIZE)?;
        parts.push((usize::try_from(at).ok()?, data));
    }
    let object = image_cache::object_for(
        self_aspace,
        key,
        layout.pages,
        |bytes| {
            // Each part lies in its segment's pages of the object, which the
            // layout sized to hold the segment's bytes in memory.
            for &(at, data) in &parts
            {
                if let Some(dst) = bytes.get_mut(at..at.saturating_add(data.len()))
                {
                    dst.copy_from_slice(data);
                }
            }
        },
        ipc_buf,
    )?;
    Some(SharedImage { layout, object })
}

// ── Per-creation resource guards ────────────────────────────────────────────
//
// A create accumulates resources whose ownership transfers step by step: a
// child-billed memmgr send cap, the three child kernel-object caps, and the
// per-child PI/TLS memory caps. Each guard type below releases its resource in `Drop` if it
// has not been transferred to the success path via `disarm()`. Constructed at
// the point of acquisition; disarmed only after the caps have been moved into
// the final destination.

/// Holds a child-billed memmgr SEND cap and its memmgr-side badge from
/// `REGISTER_PROCESS` until the child's table entry owns them.
///
/// While armed, dropping the guard retires the child's memmgr record: it
/// sends `PROCESS_DIED` for the badge over procmgr's own memmgr endpoint, so
/// memmgr returns every page already billed to the child (retype slabs,
/// segment pages, the `ProcessInfo` and TLS pages) and frees the record,
/// then deletes the SEND slot. Declare it before the child's other guards so
/// it drops after them: memmgr then reclaims pages no kernel object or
/// procmgr-held cap still uses.
pub(crate) struct MemmgrSendGuard
{
    cap: u64,
    badge: u64,
    max: u64,
    node_handle: u64,
    memmgr_ep: u64,
    ipc_buf: *mut u64,
}

impl MemmgrSendGuard
{
    /// Guard the registration `register_with_memmgr` returned; `memmgr_ep`
    /// is procmgr's own memmgr endpoint, the one `PROCESS_DIED` is accepted
    /// on.
    pub(crate) fn new(registration: MemmgrRegistration, memmgr_ep: u64, ipc_buf: *mut u64) -> Self
    {
        Self {
            cap: registration.cap,
            badge: registration.badge,
            max: registration.max,
            node_handle: registration.node_handle,
            memmgr_ep,
            ipc_buf,
        }
    }

    pub(crate) fn cap(&self) -> u64
    {
        self.cap
    }

    pub(crate) fn badge(&self) -> u64
    {
        self.badge
    }

    /// The max the child's budget node took, `u64::MAX` for none.
    pub(crate) fn max(&self) -> u64
    {
        self.max
    }

    /// Take the node handle out of the guard, for the create reply: the
    /// guard no longer deletes it. `0` when there is none.
    pub(crate) fn take_node_handle(&mut self) -> u64
    {
        core::mem::take(&mut self.node_handle)
    }

    /// Delete the node handle, if the guard still holds one.
    fn delete_node_handle(&mut self)
    {
        let cap = self.take_node_handle();
        if cap != 0
        {
            let _ = syscall::cap_delete(cap);
        }
    }

    /// Settle the guard on a create's outcome: on success the node handle
    /// goes to the result and the SEND slot and the badge to the child's
    /// table entry; on failure the guard drops, retiring the registration.
    pub(crate) fn settle(mut self, result: &mut Result<CreateResult, u64>)
    {
        if let Ok(created) = result
        {
            created.node_handle = self.take_node_handle();
            let _ = self.disarm();
        }
    }

    /// Give up the SEND slot and the badge to the caller, who now owns
    /// them. A node handle still in the guard is deleted: take it first with
    /// [`MemmgrSendGuard::take_node_handle`] to keep it.
    pub(crate) fn disarm(mut self) -> (u64, u64)
    {
        let p = (self.cap, self.badge);
        self.cap = 0;
        self.badge = 0;
        p
    }
}

impl Drop for MemmgrSendGuard
{
    fn drop(&mut self)
    {
        notify_memmgr_died(self.memmgr_ep, self.badge, self.ipc_buf, Repeats::AtOnce);
        if self.cap != 0
        {
            let _ = syscall::cap_delete(self.cap);
        }
        self.delete_node_handle();
    }
}

/// Holds the three child kernel-object caps (aspace, cspace, thread) until
/// `finalize_creation` records them in the process table. Drops in
/// reverse-creation order (thread → cspace → aspace).
struct ChildKernelObjects
{
    aspace: u64,
    cspace: u64,
    thread: u64,
}

impl ChildKernelObjects
{
    fn new(aspace: u64, cspace: u64, thread: u64) -> Self
    {
        Self {
            aspace,
            cspace,
            thread,
        }
    }

    fn aspace(&self) -> u64
    {
        self.aspace
    }

    fn cspace(&self) -> u64
    {
        self.cspace
    }

    fn thread(&self) -> u64
    {
        self.thread
    }

    fn disarm(mut self) -> (u64, u64, u64)
    {
        let t = (self.aspace, self.cspace, self.thread);
        self.aspace = 0;
        self.cspace = 0;
        self.thread = 0;
        t
    }
}

impl Drop for ChildKernelObjects
{
    /// Release the three objects as a teardown does
    /// (`endings::Objects::release`): revoke each before
    /// deleting it. Once `populate_child_info` has run, the child's `CSpace`
    /// holds copies of all three (its own `CSpace` among them), and those
    /// descendants would keep every object alive after a bare `cap_delete`.
    fn drop(&mut self)
    {
        for cap in [self.thread, self.cspace, self.aspace]
        {
            if cap != 0
            {
                let _ = syscall::cap_revoke_all(cap);
                let _ = syscall::cap_delete(cap);
            }
        }
    }
}

/// Create a child's `AddressSpace`, `CSpace`, and initial `Thread` from
/// child-billed retype slabs, the thread at `priority` under procmgr's
/// baseline `SchedControl` (`sched_baseline`; zero creates it at the floor)
/// with its IPC buffer at `ipc_buffer_va` of the child's space, where the
/// caller maps the page before the child starts.
///
/// Every slab and kernel-object cap is guarded from the moment it exists,
/// so a failure at any step leaves nothing in procmgr's `CSpace`; the
/// returned guard owns the three kernel objects until disarmed.
///
/// # Errors
/// [`crate::memmgr_alloc_pages_contig`]'s code (`LIMIT` or
/// `OUT_OF_MEMORY`) when memmgr grants no retype slab;
/// `procmgr_errors::OUT_OF_MEMORY` when the thread-retype size cannot be read,
/// or a retype fails: § Label 1 and § Label 13 of
/// `services/procmgr/docs/ipc-interface.md` name every kernel-object
/// allocation failure so.
fn create_child_kernel_objects(
    memmgr_send: u64,
    sched_baseline: u64,
    priority: u8,
    ipc_buffer_va: u64,
    ipc_buf: *mut u64,
) -> Result<ChildKernelObjects, u64>
{
    let oom = procmgr_errors::OUT_OF_MEMORY;
    let slab = CapGuard::new(crate::memmgr_alloc_pages_contig(
        memmgr_send,
        crate::ASPACE_RETYPE_PAGES,
        ipc_buf,
    )?);
    let aspace = CapGuard::new(
        syscall::cap_create_aspace(slab.cap(), crate::ASPACE_RETYPE_PAGES).map_err(|_| oom)?,
    );
    // The retype keeps its own reference on the region; drop the slab slot.
    drop(slab);
    let slab = CapGuard::new(crate::memmgr_alloc_pages_contig(
        memmgr_send,
        crate::CSPACE_RETYPE_PAGES,
        ipc_buf,
    )?);
    let cspace = CapGuard::new(
        syscall::cap_create_cspace(slab.cap(), crate::CSPACE_RETYPE_PAGES).map_err(|_| oom)?,
    );
    drop(slab);
    let slab = CapGuard::new(crate::memmgr_alloc_pages_contig(
        memmgr_send,
        crate::thread_retype_pages().ok_or(oom)?,
        ipc_buf,
    )?);
    let (sched_cap, create_priority) = if sched_baseline != 0
    {
        (sched_baseline, priority)
    }
    else
    {
        (0, 0)
    };
    let thread = syscall::cap_create_thread(
        slab.cap(),
        aspace.cap(),
        cspace.cap(),
        sched_cap,
        create_priority,
        ipc_buffer_va,
    )
    .map_err(|_| oom)?;
    drop(slab);
    Ok(ChildKernelObjects::new(
        aspace.disarm(),
        cspace.disarm(),
        thread,
    ))
}

/// `cap_delete`s a single cap slot on drop unless disarmed. Zero on
/// construction means "no cap yet"; the guard becomes a no-op.
pub(crate) struct CapGuard
{
    cap: u64,
}

impl CapGuard
{
    pub(crate) fn new(cap: u64) -> Self
    {
        Self { cap }
    }

    pub(crate) fn cap(&self) -> u64
    {
        self.cap
    }

    pub(crate) fn disarm(mut self) -> u64
    {
        let c = self.cap;
        self.cap = 0;
        c
    }
}

impl Drop for CapGuard
{
    fn drop(&mut self)
    {
        if self.cap != 0
        {
            let _ = syscall::cap_delete(self.cap);
        }
    }
}

// ── Calls on memmgr for a process ───────────────────────────────────────────

/// Have memmgr make the range `[va, va + len)` of the process its badge
/// `memmgr_badge` names resident (`memmgr_labels::MAKE_RESIDENT`), and
/// return the `MAKE_RESIDENT` reply code with, on `SUCCESS`, where memmgr
/// stopped: the range's end when it is all resident, else the address to ask
/// again from, memmgr bounding the work of one request; memmgr's word 1,
/// `memmgr_labels::RESIDENT_PENDING` when that address is a chunk on disk the
/// swap service was asked to restore, else `0`; and memmgr's word 2, where
/// its walk stopped. The code is
/// `INVALID_ARGUMENT` for a range memmgr refuses, and `OUT_OF_MEMORY` when
/// memmgr could not restore a chunk of it, or the call failed.
pub fn make_resident(
    memmgr_ep: u64,
    memmgr_badge: u64,
    va: u64,
    len: u64,
    ipc_buf: *mut u64,
) -> (u64, [u64; 3])
{
    let msg = IpcMessage::builder(memmgr_labels::MAKE_RESIDENT)
        .word(0, memmgr_badge)
        .word(1, va)
        .word(2, len)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    match unsafe { ipc::ipc_call(memmgr_ep, &msg, ipc_buf) }
    {
        Ok(reply) if reply.label == memmgr_errors::SUCCESS => (
            procmgr_errors::SUCCESS,
            [reply.word(0), reply.word(1), reply.word(2)],
        ),
        Ok(reply) if reply.label == memmgr_errors::INVALID_ARGUMENT =>
        {
            (procmgr_errors::INVALID_ARGUMENT, [0; 3])
        }
        _ => (procmgr_errors::OUT_OF_MEMORY, [0; 3]),
    }
}

/// Have memmgr mark the process its badge `memmgr_badge` names no-lend
/// (`memmgr_labels::MARK_NO_LEND`), so no eviction lends a chunk of it to a
/// short committed draw and none of it stays lent: memmgr declines the
/// restore of a lent chunk with code 11, which would end the crash service, or
/// hold a process it waits on. Asked for a process that declared itself
/// undebuggable, at its declaration and at the restore of a checkpoint that
/// declared it. memmgr unlends a bounded number
/// of chunks a request, so this asks again from where each reply stopped,
/// and succeeds only on the reply that says the walk is done
/// (`process_table::no_lend::mark`). Returns `SUCCESS`, `INVALID_BADGE` when
/// memmgr holds no record of the badge, and `OUT_OF_MEMORY` when a call
/// failed or memmgr refused it otherwise.
pub fn mark_no_lend(memmgr_ep: u64, memmgr_badge: u64, ipc_buf: *mut u64) -> u64
{
    process_table::no_lend::mark(|from| {
        let msg = IpcMessage::builder(memmgr_labels::MARK_NO_LEND)
            .word(0, memmgr_badge)
            .word(1, from)
            .build();
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call(memmgr_ep, &msg, ipc_buf) };
        process_table::no_lend::step_of(reply.ok().as_ref())
    })
}

/// Have memmgr give each page of the range `[va, va + len)` of the process its
/// badge `memmgr_badge` names that maps a memory object's frame a copy of its
/// own (`memmgr_labels::MAKE_PRIVATE`), and return the reply code with, on
/// `SUCCESS`, where memmgr stopped: the range's end when it is all done, else
/// the address to ask again from, memmgr bounding the copies of one request.
/// The code is `INVALID_ARGUMENT` for a range memmgr refuses, and
/// `OUT_OF_MEMORY` when memmgr could not make a copy, or the call failed.
pub fn make_private(
    memmgr_ep: u64,
    memmgr_badge: u64,
    va: u64,
    len: u64,
    ipc_buf: *mut u64,
) -> (u64, u64)
{
    let msg = IpcMessage::builder(memmgr_labels::MAKE_PRIVATE)
        .word(0, memmgr_badge)
        .word(1, va)
        .word(2, len)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    match unsafe { ipc::ipc_call(memmgr_ep, &msg, ipc_buf) }
    {
        Ok(reply) if reply.label == memmgr_errors::SUCCESS =>
        {
            (procmgr_errors::SUCCESS, reply.word(0))
        }
        Ok(reply) if reply.label == memmgr_errors::INVALID_ARGUMENT =>
        {
            (procmgr_errors::INVALID_ARGUMENT, 0)
        }
        _ => (procmgr_errors::OUT_OF_MEMORY, 0),
    }
}

/// Have memmgr count the pages of the range `[va, va + len)` of the process
/// its badge `memmgr_badge` names by residency state
/// (`memmgr_labels::QUERY_RESIDENCY`), and the resident ones on the NUMA node
/// `node` names (`n + 1` for node `n`, 0 for none), and return the reply
/// code with, on `SUCCESS`, memmgr's reply words: where it stopped, the
/// range's end when it is all counted, else the address to ask again from,
/// memmgr bounding the walk of one request; the pages counted in each state;
/// and those on the node. The code is
/// `INVALID_ARGUMENT` for a range memmgr refuses, and `OUT_OF_MEMORY` when
/// the call failed.
pub fn query_residency(
    memmgr_ep: u64,
    memmgr_badge: u64,
    va: u64,
    len: u64,
    node: u64,
    ipc_buf: *mut u64,
) -> (u64, [u64; memmgr_labels::RESIDENCY_WORDS])
{
    let msg = IpcMessage::builder(memmgr_labels::QUERY_RESIDENCY)
        .word(0, memmgr_badge)
        .word(1, va)
        .word(2, len)
        .word(3, node)
        .build();
    let mut words = [0; memmgr_labels::RESIDENCY_WORDS];
    // SAFETY: ipc_buf is the registered IPC buffer page.
    match unsafe { ipc::ipc_call(memmgr_ep, &msg, ipc_buf) }
    {
        Ok(reply) if reply.label == memmgr_errors::SUCCESS =>
        {
            for (i, word) in words.iter_mut().enumerate()
            {
                *word = reply.word(i);
            }
            (procmgr_errors::SUCCESS, words)
        }
        Ok(reply) if reply.label == memmgr_errors::INVALID_ARGUMENT =>
        {
            (procmgr_errors::INVALID_ARGUMENT, words)
        }
        _ => (procmgr_errors::OUT_OF_MEMORY, words),
    }
}

/// The pause between two `PROCESS_DIED` calls of one teardown while memmgr
/// replies `TEARDOWN_WAIT`: a grant of the dead process is being zeroed, or
/// another call makes its part of the revokes of its grants, at most
/// `TEARDOWN_STEPS` kernel calls (docs/limits.md § memmgr). A zero takes memmgr
/// at most about a second (`GRANT_REPLY_PAGES`,
/// services/memmgr/docs/ipc-interface.md § Label 1), so the teardown asks
/// again at most about a thousand times for it; each call is a short hold of
/// memmgr's ledger lock, rather than a hold in a loop of back-to-back calls.
const TEARDOWN_WAIT_PAUSE_MS: u64 = 1;

/// How [`notify_memmgr_died`] goes on while memmgr replies `TEARDOWN_MORE`.
#[derive(Debug)]
pub(crate) enum Repeats<'a>
{
    /// Once the teardown thread, whose turn this is, has given way
    /// ([`give_way`]): the process ran, so its client chose how many batches its
    /// record takes, by the memory it held and by what others derived from its
    /// grants. Only on a teardown thread, for which no request waits.
    GivingWay(&'a mut Turn),
    /// At once, at the caller's level: the process never ran, so its record
    /// holds what its create charged to it and no more, and the caller may be
    /// a worker that serves requests.
    AtOnce,
}

/// Let the threads below procmgr's level have the CPU between two calls of a
/// teardown: at [`ipc::sched_policy::RELEASE_PRIORITY`] every ready thread of a
/// level above goes first. Once `turn` is over the thread yields there too, so
/// that every ready fair thread goes first, and its next turn begins as it
/// returns. So a thread of a level between waits for one call at most, and a
/// fair one shares the CPU with the teardown as with a fair thread. It returns
/// at once when no thread is ready. Called with no lock held
/// ([`at_release_priority`]).
fn give_way(turn: &mut Turn)
{
    let over = turn.is_over(crate::now_ns());
    at_release_priority(|| {
        if over
        {
            let _ = syscall::thread_yield();
        }
    });
    if over
    {
        *turn = Turn::begun(crate::now_ns());
    }
}

/// Notify memmgr that a process died. Memmgr returns every memory cap attributed
/// to the process badge to the free pool, one bounded batch per call, so the
/// call is repeated as `repeats` says while memmgr replies `TEARDOWN_MORE`, and
/// after a pause of `TEARDOWN_WAIT_PAUSE_MS` while it replies `TEARDOWN_WAIT`;
/// once it replies the end, the memory is back (services/memmgr/docs/ipc-interface.md
/// § Label 4). An interrupted call is made again. Idempotent on memmgr's side.
///
/// Every call is made at the caller's own level: memmgr's batch is bounded, and
/// a call made in the fair class would leave the reply to wait for the threads
/// that share it.
pub(crate) fn notify_memmgr_died(
    memmgr_ep: u64,
    memmgr_badge: u64,
    ipc_buf: *mut u64,
    mut repeats: Repeats<'_>,
)
{
    if memmgr_ep == 0 || memmgr_badge == 0
    {
        return;
    }
    let msg = IpcMessage::builder(memmgr_labels::PROCESS_DIED)
        .word(0, memmgr_badge)
        .build();
    // Each call tears down one bounded batch; memmgr says when more is left.
    loop
    {
        // SAFETY: ipc_buf is the registered IPC buffer page.
        match unsafe { ipc::ipc_call(memmgr_ep, &msg, ipc_buf) }
        {
            Ok(reply)
                if reply.label == memmgr_errors::SUCCESS
                    && reply.word(0) == memmgr_labels::TEARDOWN_MORE =>
            {
                if let Repeats::GivingWay(turn) = &mut repeats
                {
                    give_way(turn);
                }
            }
            Ok(reply)
                if reply.label == memmgr_errors::SUCCESS
                    && reply.word(0) == memmgr_labels::TEARDOWN_WAIT =>
            {
                std::thread::sleep(std::time::Duration::from_millis(TEARDOWN_WAIT_PAUSE_MS));
            }
            Err(e) if e == SyscallError::Interrupted as i64 =>
            {}
            Ok(_) | Err(_) => return,
        }
    }
}

// ── Process start ───────────────────────────────────────────────────────────

/// Start a previously created (suspended) process.
///
/// Patches the child's `ProcessInfo.system_root_cap` and `current_dir_cap`
/// from the caps installed via `CONFIGURE_NAMESPACE`. A child an app's entry
/// or `CREATE_UNSEALED` made takes both, its bundle cap and its granted table
/// from the view committed for it instead ([`deliver_view`]). A slot no cap
/// was given for stays zero — the child runs without
/// that authority. Patches `ProcessInfo.log_send_cap` of a process
/// created on a session creator or a tree creator from the log source its
/// tree configuration committed ([`start_log_source`]), which its create
/// left zero. Writes `numbers`, the start's number of the child
/// and of its spawner, into `ProcessInfo.number` and `parent_number`,
/// unchecked and kept nowhere else; a start without them leaves both zero.
/// `finalize_creation` already bound the child's main thread to one of
/// procmgr's death queues, so this just configures the thread and kicks it.
///
/// # Errors
/// Returns the `START_PROCESS` reply code (`services/procmgr/docs/ipc-interface.md`
/// § Label 2), the refusals of
/// `process_table::ProcessTable::start_refusal` first, in its order:
/// - `procmgr_errors::INVALID_BADGE` (4) — no process in `table` carries
///   `badge`, or a destroy of it has begun.
/// - `procmgr_errors::ALREADY_STARTED` (5) — the process was started before.
/// - `procmgr_errors::VIEW_PENDING` (30) — an app's entry or
///   `CREATE_UNSEALED` made the process, and no view is committed for it.
/// - `procmgr_errors::LOG_SOURCE_UNSET` (35) — the process was created on a
///   session creator or a tree creator and its tree configuration has not
///   committed a log source (`procmgr_labels::TREE_LOG_SOURCE`).
/// - `procmgr_errors::OUT_OF_MEMORY` (2) — a namespace or cwd override or a
///   view's caps are pending, the start carries numbers, or it installs the
///   log cap, and the scratch mapping of the child's `ProcessInfo` page, the
///   mint of the log cap, or the copy of a cap into the child's `CSpace`
///   failed.
/// - `procmgr_errors::THREAD_CONFIGURE_FAILED` (3) —
///   `thread_configure_with_tls` of the child's main thread failed.
/// - `procmgr_errors::THREAD_START_FAILED` (6) — `thread_start` of the
///   child's main thread failed with an error other than `Interrupted`,
///   which is retried.
pub fn start_process(
    badge: u64,
    numbers: Option<(u32, u32)>,
    table: &mut ProcessTable,
    (self_aspace, log_ep): (u64, u64),
) -> Result<(), u64>
{
    table.start_refusal(badge)?;
    let entry = table
        .find_mut_by_badge(badge)
        .ok_or(procmgr_errors::INVALID_BADGE)?;
    let log = start_log_source(entry, badge, log_ep)?;

    if numbers.is_some()
        || entry.namespace_override != 0
        || entry.cwd_override != 0
        || log.is_some()
    {
        let pi_memory = entry.pi_memory_cap;
        let child_cspace = entry.cspace_cap;
        let scratch = ScratchMapping::map(self_aspace, pi_memory, 1, syscall::MAP_WRITABLE)
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
        let scratch_va = scratch.va();
        // SAFETY: scratch_va is page-aligned and mapped writable; PI struct
        // lives at offset 0 per the ABI.
        let pi = unsafe { process_abi::process_info_mut(scratch_va) };
        if let Some((number, parent_number)) = numbers
        {
            pi.number = number;
            pi.parent_number = parent_number;
        }
        if let Some(log) = log
        {
            install_log_cap(&mut pi.log_send_cap, log, child_cspace)?;
        }
        // The copies keep the endpoint rights of the caps the spawner
        // installed, `RIGHTS_EP_GRANT` among them when they carry it: a
        // create in an anchor moves the child's session cap through it
        // (ipc-interface.md § Label 12). The kernel intersects the mask with
        // the source's rights.
        if entry.namespace_override != 0
        {
            let slot = syscall::cap_copy(
                entry.namespace_override,
                child_cspace,
                syscall::RIGHTS_EP_SEND_GRANT,
            )
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
            pi.system_root_cap = slot;
            let _ = syscall::cap_delete(entry.namespace_override);
            entry.namespace_override = 0;
        }
        if entry.cwd_override != 0
        {
            let slot = syscall::cap_copy(
                entry.cwd_override,
                child_cspace,
                syscall::RIGHTS_EP_SEND_GRANT,
            )
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
            pi.current_dir_cap = slot;
            let _ = syscall::cap_delete(entry.cwd_override);
            entry.cwd_override = 0;
        }
    }
    let (pi_memory, child_cspace) = (entry.pi_memory_cap, entry.cspace_cap);
    deliver_view(table, badge, pi_memory, child_cspace, self_aspace)?;
    let entry = table
        .find_mut_by_badge(badge)
        .ok_or(procmgr_errors::INVALID_BADGE)?;

    // SAFETY: the thread is bound to the child's address space, never
    // procmgr's own, so its entry state touches nothing procmgr runs on.
    unsafe {
        syscall::thread_configure_with_tls(
            entry.thread_cap,
            entry.entry_point,
            if entry.start_sp != 0
            {
                entry.start_sp
            }
            else
            {
                entry.stack_top_vaddr
            },
            entry.process_info_va,
            entry.tls_base_va,
        )
    }
    .map_err(|_| procmgr_errors::THREAD_CONFIGURE_FAILED)?;

    // `Interrupted` means procmgr's thread was stopped while the start waited
    // for the child's thread to settle; nothing was started, so the start is
    // retried.
    loop
    {
        match syscall::thread_start(entry.thread_cap)
        {
            Ok(()) => break,
            Err(e) if e == SyscallError::Interrupted as i64 =>
            {}
            Err(_) => return Err(procmgr_errors::THREAD_START_FAILED),
        }
    }

    entry.started = true;
    let _ = table.take_view(badge);
    Ok(())
}

/// Mint the `log_send_cap` of `(source, badge)` into the child's `CSpace`
/// `child_cspace` and write its slot to `slot`, its `ProcessInfo` field,
/// unless an earlier start that failed past it wrote one.
///
/// # Errors
/// `OUT_OF_MEMORY` when the mint or the copy fails.
fn install_log_cap(
    slot: &mut u64,
    (source, badge): (u64, u64),
    child_cspace: u64,
) -> Result<(), u64>
{
    if *slot != 0
    {
        return Ok(());
    }
    let minted = CapGuard::new(
        syscall::cap_derive_badge(source, syscall::RIGHTS_EP_SEND, badge)
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?,
    );
    *slot = syscall::cap_copy(minted.cap(), child_cspace, syscall::RIGHTS_EP_SEND)
        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
    Ok(())
}

/// The source and the badge of the `log_send_cap` the start of `entry`, the
/// process `badge`, installs, `log_ep` being procmgr's master log source:
/// `None` for a process whose create installed it, and for a session root
/// whose stated source is the master's while procmgr has no log endpoint.
/// A session root's source is the one its committed tree configuration
/// states (`process_table::jobs::TreePlace::log_at_start`), its badge the
/// process's own, or of logd's session-service kind over its identity for a
/// service of the session.
///
/// # Errors
/// `LOG_SOURCE_UNSET` for a session root whose configuration stated no log
/// source; `INVALID_BADGE` for a badge the service kind cannot carry.
fn start_log_source(
    entry: &ProcessEntry,
    badge: u64,
    log_ep: u64,
) -> Result<Option<(u64, u64)>, u64>
{
    use process_table::jobs::LogStart;
    let (source, log_badge) = match entry.tree.log_at_start()?
    {
        LogStart::AtCreate => return Ok(None),
        LogStart::System => (log_ep, badge),
        LogStart::Session => (entry.log_source, badge),
        LogStart::Service => (
            entry.log_source,
            ipc::badge::Badge::new(
                ipc::log_labels::SESSION_SERVICE,
                ipc::badge::Rights::NONE,
                ipc::badge::Badge::from_raw(badge).identity(),
            )
            .ok_or(procmgr_errors::INVALID_BADGE)?
            .raw(),
        ),
    };
    Ok((source != 0).then_some((source, log_badge)))
}

/// Copy the committed view of the process `badge` into it, all or none: its
/// root and cwd caps into `ProcessInfo.system_root_cap` and
/// `ProcessInfo.current_dir_cap` and its bundle cap into
/// `ProcessInfo.bundle_cap`, with the endpoint rights a `CONFIGURE_NAMESPACE`
/// cap keeps, and its granted table into `ProcessInfo.granted`, each cap with
/// the rights the installer gave it. A granted entry whose capability was
/// revoked since its install is left out of the table, and the rest stay in
/// order. procmgr's copies are deleted once the child holds its own, and the
/// view is marked delivered (`ProcessTable::view_delivered`), so a retried
/// start copies nothing again. A process with no view, or one already
/// delivered, is left as it is.
///
/// # Errors
/// `OUT_OF_MEMORY` when the `ProcessInfo` page cannot be mapped or a copy
/// fails for a reason other than a revoked granted entry; nothing is
/// installed, and the view stays committed.
fn deliver_view(
    table: &mut ProcessTable,
    badge: u64,
    pi_memory: u64,
    child_cspace: u64,
    self_aspace: u64,
) -> Result<(), u64>
{
    let Some(view) = table.staged_view(badge)
    else
    {
        return Ok(());
    };
    if view.caps().next().is_none()
    {
        return Ok(());
    }
    let granted = view.granted();
    // A granted entry whose capability its holder revoked since the install
    // (sessiond's copy of a server-session endpoint the server's close
    // revoked) is left out, as the revoke would have taken it from the child
    // had it come after the start. A revoke between the check and the copy
    // fails the copy, and the copy is retried without that entry: each retry
    // leaves out one more, so the loop ends.
    let names_cap = |cap: u64| syscall::cap_info(cap, syscall_abi::CAP_INFO_TAG_RIGHTS).is_ok();
    let scratch = ScratchMapping::map(self_aspace, pi_memory, 1, syscall::MAP_WRITABLE)
        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
    let mut live = [false; process_abi::GRANTED_MAX];
    let slots = loop
    {
        for (live, entry) in live.iter_mut().zip(granted)
        {
            *live = names_cap(entry.cap);
        }
        let mut pairs = [(0u64, 0u64); 3 + process_abi::GRANTED_MAX];
        for (pair, cap) in pairs
            .iter_mut()
            .zip([view.root(), view.cwd(), view.bundle()])
        {
            *pair = (cap, syscall::RIGHTS_EP_SEND_GRANT);
        }
        for ((pair, entry), &live) in pairs.iter_mut().skip(3).zip(granted).zip(&live)
        {
            if live
            {
                *pair = (entry.cap, syscall::RIGHTS_ALL);
            }
        }
        if let Some(slots) = copy_all_into_child(child_cspace, pairs)
        {
            break slots;
        }
        let revoked = granted
            .iter()
            .zip(&live)
            .any(|(entry, &live)| live && !names_cap(entry.cap));
        if !revoked
        {
            return Err(procmgr_errors::OUT_OF_MEMORY);
        }
    };
    // SAFETY: the scratch VA is page-aligned and mapped writable; the
    // `ProcessInfo` struct lives at offset 0 per the ABI.
    let pi = unsafe { process_abi::process_info_mut(scratch.va()) };
    let [root, cwd, bundle, granted_slots @ ..] = slots;
    if root != 0
    {
        pi.system_root_cap = root;
    }
    if cwd != 0
    {
        pi.current_dir_cap = cwd;
    }
    pi.bundle_cap = bundle;
    let delivered = granted
        .iter()
        .zip(granted_slots)
        .filter(|&(_, slot)| slot != 0);
    let mut count = 0u32;
    for (out, (entry, slot)) in pi.granted.iter_mut().zip(delivered)
    {
        *out = process_abi::GrantedCap {
            cap: slot,
            ..*entry
        };
        count = count.saturating_add(1);
    }
    // At most `GRANTED_MAX`, 16.
    pi.granted_count = count;
    for cap in view.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    table.view_delivered(badge);
    Ok(())
}
