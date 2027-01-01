// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/src/endings.rs

//! The end of a process: the destroys, the reap and the stated end that mark
//! it, the thread that stops the marked processes, and the threads that tear
//! them down (services/procmgr/README.md § Process Ends).
//!
//! A request worker and the reaper mark, each in one hold of the table lock,
//! and none of them runs a teardown, which takes as long as the process's
//! client made it: a worker that did would keep every other request waiting.
//! A worker stops the one process its request names itself, so the reply
//! says that no thread of it runs; the stop thread ([`stop_loop`]) stops the
//! rest. The teardown threads ([`teardown_loop`]) release what a stopped
//! process held and post its end. Whose turn each step is, the table says
//! (`process_table::teardowns`). The retire thread ([`retire_loop`]) ends what
//! a debugger derived from the threads that exited in a process that runs on.

use crate::image_cache;
use crate::process::{
    Repeats, TableState, Tables, at_release_priority, forward_death_to_logd, notify_memmgr_died,
    release_registry,
};
use process_table::ends::End;
use process_table::holds::{HoldEvent, KernelAnswer, Plan};
use process_table::observers::Observer;
use process_table::teardowns::{Teardown, Turn};
use process_table::{ProcessEntry, resync_exit_reason};
use std::sync::MutexGuard;
use syscall_abi::SyscallError;

// ── Marking ─────────────────────────────────────────────────────────────────

/// Destroy the process `badge` names together with every process below it
/// (`DESTROY_PROCESS`).
///
/// One hold of the table lock marks the subtree doomed
/// (`ProcessTable::doom_subtree`): from then on procmgr refuses a create from
/// any of its processes, and the insert of a child one of them was creating,
/// so none escapes the destroy by starting a child. Then the process is
/// stopped ([`stop_process`]), so at the return no thread of it runs, and
/// none runs again, whatever the destroy found: a process the reaper marked
/// first is stopped as well, and one the table no longer holds was stopped
/// before its teardown took it. The stop thread stops the processes below it
/// and the teardown threads tear them all down, the process itself last,
/// after the return.
pub fn destroy_process(badge: u64, tables: &Tables)
{
    let _ = mark_destroyed(&mut tables.lock(), badge, None);
    tables.wake_stops();
    stop_process(tables, badge);
}

/// Mark the process `badge` names for a destroy, as [`destroy_process`] marks
/// it, for an `INTERRUPT` whose default is a destroy, and leave its stop to
/// the stop thread or to the caller's [`stop_process`]: in the hold that
/// marks its subtree, its end is noted as the interrupt's ([`End::interrupted`]), so
/// its observers are told `OBSERVE_CAUSE_INTERRUPTED` with `code`, unless it
/// ended first, whose end stands ([`End::of`]). A process another destroy
/// marked keeps that destroy's end. Returns `false` when no live process
/// holds `badge`.
pub fn destroy_interrupted(badge: u64, code: u32, tables: &Tables) -> bool
{
    let found = mark_destroyed(&mut tables.lock(), badge, Some(End::interrupted(code)));
    tables.wake_stops();
    found
}

/// Destroy the child `child` of the process `parent` together with every
/// process below it, as [`destroy_process`] does (`DESTROY_CHILD`). The
/// check that `child` is a child of `parent` and the marking of its subtree
/// are one hold of the table lock, so a re-parenting cannot move the child
/// out from under the check. Returns `false` when `child` names no live
/// child of `parent`, after the stop of one that is marked already, so a
/// caller refused because its child ended knows that no thread of it runs.
pub fn destroy_child(parent: u64, child: u64, tables: &Tables) -> bool
{
    let found = {
        let mut state = tables.lock();
        state.table.is_child(parent, child) && mark_destroyed(&mut state, child, None)
    };
    tables.wake_stops();
    stop_process(tables, child);
    found
}

/// Destroy every process of the job `id` (`DESTROY_JOB`, or `DESTROY_PROCESS`
/// on a handle naming the job), in rounds of one hold of the table lock each
/// ([`mark_job`]). The stop thread stops the members and the teardown threads
/// tear them down, after the return.
#[inline(never)]
pub fn destroy_job(id: u64, tables: &Tables)
{
    while mark_job(&mut tables.lock(), id)
    {}
    tables.wake_stops();
}

/// One round of [`destroy_job`], under the table lock: mark every member of
/// the job `id`, with every process below it, and every create of the job in
/// progress, whatever its creator (`process_table::ProcessTable::doom_job`),
/// so nothing joins the job after it but a child of a create an ended member
/// had already asked for, which the next round marks. A member that had ended
/// is marked as its reap marks it instead, one per round ([`end_if_ended`]).
/// Returns whether there was one: a round without one is the last, so the
/// rounds are bounded by the members that had ended and the requests they had
/// sent.
fn mark_job(state: &mut TableState, id: u64) -> bool
{
    let doom = state
        .table
        .doom_job(id, |entry| ended_exit_reason(entry).is_some());
    // When a second reading of its end fails it is doomed instead, so each
    // round takes one member at least out of the next.
    doom.ended
        .is_some_and(|member| mark_destroyed(state, member, None))
}

/// Under the table lock, mark the process `badge` names for a destroy, its
/// end noted as `note`: a process that has ended is marked as its reap marks
/// it ([`end_if_ended`]), and one that runs is doomed with every process
/// below it. Returns `false` when no live process holds `badge`.
fn mark_destroyed(state: &mut TableState, badge: u64, note: Option<End>) -> bool
{
    if end_if_ended(state, badge)
    {
        return true;
    }
    if let Some(note) = note
        && let Some(entry) = state.table.find_mut_by_badge(badge).filter(|e| !e.doomed)
    {
        entry.end_note = Some(note);
    }
    state.table.doom_subtree(badge)
}

/// Under the table lock, mark the process `badge` names as its death would
/// ([`reap_dead`]) when it has already ended, by an exit of its main thread
/// or the end of its address space (a terminal fault or process exit of any
/// of its threads), and no destroy has marked it:
/// a destroy that reaches procmgr before the reaper does takes the end as
/// the reaper would, so the process's children are re-parented (or, for a
/// contained process, marked) whichever comes first. `false`, with nothing
/// done, when no live entry holds `badge`, when a destroy has marked it, or
/// when it is still running.
fn end_if_ended(state: &mut TableState, badge: u64) -> bool
{
    let exit_reason = state
        .table
        .find_by_badge(badge)
        .filter(|entry| !entry.doomed)
        .and_then(ended_exit_reason);
    exit_reason.is_some_and(|reason| mark_ended(state, badge, |_| End::exited(reason)))
}

/// Under the table lock, give the process `badge` names its end
/// (`ProcessTable::end_process`), which `end` makes of the reason it ended
/// with ([`ended_exit_reason`]), `None` when it runs: its children are re-parented, or doomed when
/// it was created contained, and `QUERY_SENDER_IDENTITY` answers for it from
/// the ended identities on. `false`, with nothing done, when no live process
/// holds `badge`, or a destroy has marked it.
fn mark_ended(state: &mut TableState, badge: u64, end: impl FnOnce(Option<u64>) -> End) -> bool
{
    let ended = state.table.find_by_badge(badge).and_then(ended_exit_reason);
    let marked = state.table.end_process(badge, end(ended), delete_relay);
    if marked
    {
        record_identity(state, badge);
    }
    marked
}

/// Under the table lock, move the app identity of the process `badge` names,
/// whose end is settled, to the ended identities.
fn record_identity(state: &mut TableState, badge: u64)
{
    if let Some(entry) = state.table.entry_mut(badge)
        && let Some(identity) = entry.app.take()
    {
        let created_us = entry.created_us;
        state.ended_identities.record(badge, created_us, identity);
    }
}

/// End the process `badge` names as it states (`EXIT_AS`): `end`, the
/// [`End`] its teardown gives it, unless it ended first, whose end stands
/// ([`End::of`]). It is marked as its exit marks it
/// (`ProcessTable::end_process`), and stopped before the return. Returns
/// `false` when no live process holds `badge`, or a destroy has marked it,
/// whose teardown then ends it.
pub fn exit_as(badge: u64, end: End, tables: &Tables) -> bool
{
    let marked = mark_ended(&mut tables.lock(), badge, |ended| End::of(ended, Some(end)));
    tables.wake_stops();
    stop_process(tables, badge);
    marked
}

/// Reap the process `badge` names after its death: mark it ended
/// (`ProcessTable::end_process`, which re-parents its children, or dooms them
/// when it was created contained) with the reason the kernel recorded for its
/// end ([`ended_exit_reason`]), so the relay, the end queue, logd and the
/// recent-exits ring read what `QUERY_PROCESS` answered before the reap,
/// whichever of its death posts arrived first; `exit_reason`, the post's,
/// only when neither reading shows an end (a read that failed). The stop
/// thread stops what other threads of it run and the teardown threads tear it
/// down. Nothing when the badge is unknown (an earlier event already reaped
/// it) or a destroy has marked it.
#[inline(never)]
pub fn reap_dead(badge: u64, exit_reason: u64, tables: &Tables)
{
    let marked = mark_ended(&mut tables.lock(), badge, |ended| {
        End::exited(ended.unwrap_or(exit_reason))
    });
    if marked
    {
        tables.wake_stops();
    }
}

/// Release the memory held back for the ended `CREATE_DMA_HOLD` child
/// `badge` (`RELEASE_HOLD`, `ProcessTable::release_hold`): a teardown thread
/// returns it to memmgr once the child is torn down. Returns whether a hold
/// of a stopped child was released.
pub fn release_hold(badge: u64, tables: &Tables) -> bool
{
    let released = tables.lock().table.release_hold(badge);
    if released
    {
        tables.wake_teardowns();
    }
    released
}

/// The reason `entry`'s process ended with when it has ended before procmgr
/// reaped it: the reason an earlier `QUERY_PROCESS` answer fixed
/// ([`ProcessEntry::ended_with`]), or else its address space's terminal end,
/// the first terminal fault or process exit of any of its threads, or else,
/// when the space has not ended, the reason the kernel retained for its
/// exited main thread ([`resync_exit_reason`]); `None` while it runs.
/// Reads the entry and kernel state only.
fn ended_exit_reason(entry: &ProcessEntry) -> Option<u64>
{
    if entry.ended_with.is_some()
    {
        return entry.ended_with;
    }
    let main_thread = syscall::cap_info(entry.thread_cap, syscall_abi::CAP_INFO_THREAD_STATE).ok();
    let aspace_end = syscall::cap_info(entry.aspace_cap, syscall_abi::CAP_INFO_ASPACE_END).ok();
    resync_exit_reason(main_thread, syscall_abi::THREAD_STATE_EXITED, aspace_end)
}

/// Delete the death relay of a re-parented child
/// (`ProcessTable::end_process`): its creator has ended, and no end of the
/// child is posted to it.
fn delete_relay(relay: u64)
{
    let _ = syscall::cap_delete(relay);
}

// ── Stopping ────────────────────────────────────────────────────────────────

/// Stop the marked process `badge` for good (`HoldEvent::Ends`): procmgr's
/// hold of its space, taken here or kept from the stop, capture or dump that
/// stands, is never released, so when this returns no thread of the process
/// runs, and none runs again. An event of its holds in flight is waited for,
/// at most one kernel call; the hold itself is made with no lock held.
///
/// The stop settles the process's end (`ProcessTable::settle_stop`): a
/// process a destroy marked gets the end it reached before the stop, if it
/// reached one, since no thread of it can reach another. Its life has ended
/// for `QUERY_SENDER_IDENTITY` from here on, and its teardown may begin.
///
/// Nothing when the table holds no marked process of that badge, when it is
/// stopped already, or when its create is unanswered: it never ran, and its
/// create refuses it ([`destroy_created`]).
pub fn stop_process(tables: &Tables, badge: u64)
{
    let mut state = tables.lock();
    loop
    {
        let Some(entry) = state
            .table
            .entry_mut(badge)
            .filter(|e| e.is_marked() && !e.unanswered && !e.holds.over())
        else
        {
            return;
        };
        match entry.holds.plan(HoldEvent::Ends)
        {
            Plan::Wait =>
            {
                state = tables.wait_holds(state);
                continue;
            }
            Plan::Done(_) =>
            {}
            Plan::Call(call) =>
            {
                // The entry keeps the cap: no teardown takes it before the
                // commit.
                let aspace = entry.aspace_cap;
                drop(state);
                let answer = hold_for_good(aspace);
                state = tables.lock();
                if let Some(entry) = state.table.entry_mut(badge)
                {
                    let _ = entry.holds.commit(HoldEvent::Ends, call, answer);
                }
            }
        }
        break;
    }
    // No call of the process's reaches logd after this moment. A failed read
    // records an end at 0, a span that names no moment.
    let stopped_us = crate::uptime_us().unwrap_or(0);
    let ended = state.table.entry(badge).and_then(ended_exit_reason);
    let _ = state.table.settle_stop(badge, ended);
    record_identity(&mut state, badge);
    state.ended_identities.end(badge, stopped_us);
    drop(state);
    tables.notify_holds();
    tables.wake_teardowns();
}

/// Hold the space `aspace` names, asking again while the wait for its
/// threads is interrupted. `InvalidState` is a hold that stands, which only
/// procmgr takes; any other error is a space that is gone.
fn hold_for_good(aspace: u64) -> KernelAnswer
{
    loop
    {
        match syscall::aspace_hold(aspace)
        {
            Ok(()) => return KernelAnswer::Made,
            Err(e) if e == SyscallError::Interrupted as i64 =>
            {}
            Err(e) if e == SyscallError::InvalidState as i64 => return KernelAnswer::Refused,
            Err(_) => return KernelAnswer::Ended,
        }
    }
}

/// The stop thread: stop the marked processes, each in its tree's turn
/// (`ProcessTable::next_stop`). It runs no teardown and waits on none, so a
/// marked process waits for the stops alone that come before it, each at most
/// one kernel hold and the commit of one event in flight.
pub fn stop_loop(tables: &Tables) -> !
{
    loop
    {
        let mut state = tables.lock();
        let badge = loop
        {
            match state.table.next_stop()
            {
                Some(badge) => break badge,
                None => state = tables.wait_stops(state),
            }
        };
        drop(state);
        stop_process(tables, badge);
    }
}

// ── Retired threads ─────────────────────────────────────────────────────────

/// The retire thread: end the copies of the caps of registered threads that
/// exited after an attach handed them out (`process_table::retire`), one
/// `SYS_CAP_REVOKE` in each process's turn, and then delete procmgr's cap.
///
/// A debugger chooses how many copies there are, so each call is made with no
/// lock held and at the level of every such release ([`at_release_priority`]).
/// A service that keeps its CPU busy can hold this thread off, and nothing of
/// procmgr's waits for it: until a retired thread's copies have ended it counts
/// against its own process's registry, and a teardown ends it with the rest.
pub fn retire_loop(tables: &Tables) -> !
{
    loop
    {
        let mut state = tables.lock();
        let (badge, cap) = loop
        {
            match state.table.next_retired()
            {
                Some(next) => break next,
                None => state = tables.wait_retired(state),
            }
        };
        drop(state);
        let mut ended = false;
        at_release_priority(|| ended = crate::process::revoke_once(cap));
        if ended && tables.lock().table.take_registered(badge, cap).is_some()
        {
            let _ = syscall::cap_delete(cap);
        }
    }
}

// ── Teardown ────────────────────────────────────────────────────────────────

/// A teardown thread: take the next teardown that may begin
/// (`ProcessTable::next_teardown`), run it, and make the checks an end calls
/// for ([`crate::reap_checks`]), since a stop posts no death that wakes the
/// reaper.
pub fn teardown_loop(ctx: &crate::ProcmgrCtx, ipc_buf: *mut u64) -> !
{
    let mut turn = Turn::begun(crate::now_ns());
    loop
    {
        run_teardown(&ctx.tables, ctx.memmgr_ep, ipc_buf, &mut turn);
        crate::reap_checks(ctx);
    }
}

/// Wait for a teardown that may begin, and run it. `turn` is the thread's, which
/// goes on from one teardown to the next, so that the calls of several in a row
/// count together.
#[inline(never)]
fn run_teardown(tables: &Tables, memmgr_ep: u64, ipc_buf: *mut u64, turn: &mut Turn)
{
    let (state, next) = await_teardown(tables, turn);
    let badge = match next
    {
        Teardown::Process(entry) => tear_down(state, entry, memmgr_ep, ipc_buf, turn),
        Teardown::Reclaim(held) =>
        {
            drop(state);
            reclaim(
                memmgr_ep,
                held.memmgr_badge,
                held.memmgr_send_cap,
                ipc_buf,
                Repeats::GivingWay(turn),
            );
            held.badge
        }
    };
    let job_observers = tables.lock().table.end_teardown(badge);
    tables.wake_teardowns();
    crate::job_control::post_job_end(&job_observers);
}

/// Wait for a teardown that may begin, and return it with the table lock
/// still held from its take. A wait leaves the CPU, so `turn` begins again
/// after it.
#[inline(never)]
fn await_teardown<'a>(tables: &'a Tables, turn: &mut Turn)
-> (MutexGuard<'a, TableState>, Teardown)
{
    let mut waited = false;
    let mut state = tables.lock();
    loop
    {
        if let Some(next) = state.table.next_teardown()
        {
            if waited
            {
                *turn = Turn::begun(crate::now_ns());
            }
            return (state, next);
        }
        waited = true;
        state = tables.wait_teardowns(state);
    }
}

/// Tear down the process of `entry`, taken in the hold of the table lock
/// `state` is, and return its badge. Its exit is recorded in the recent-exits
/// ring in that hold, so a `QUERY_PROCESS` served on another worker finds the
/// process in the one or the other, never unknown.
#[inline(never)]
fn tear_down(
    mut state: MutexGuard<'_, TableState>,
    entry: ProcessEntry,
    memmgr_ep: u64,
    ipc_buf: *mut u64,
    turn: &mut Turn,
) -> u64
{
    // Settled by its stop, which every teardown follows.
    let end = entry.end.unwrap_or_else(End::destroyed);
    state
        .recent
        .record(entry.badge, end.reason, crate::now_ns());
    let tail = teardown_entry(entry, end, &mut state);
    drop(state);
    at_release_priority(|| tail.objects.release());
    tail.finish(memmgr_ep, ipc_buf, Repeats::GivingWay(turn))
}

/// Destroy the child `badge` names whose create procmgr refuses after its
/// entry was inserted (a reply it cannot deliver, a hold it cannot arm), on
/// the create's worker, before its reply: the creator of a refused create
/// holds nothing that would tell it of a later end. The child never ran, so
/// it started no process, and no attach reached it before its create is
/// answered (`process_table::attach_target`), so nothing but procmgr's own
/// copies lies below its objects: its teardown takes no longer than its create
/// did, and it runs at procmgr's own level throughout. Its exit is not recorded,
/// since no handle to it survives. Its death relay is deleted unposted, as for
/// a create refused before its entry was inserted (`CREATE_DEATH_RELAY`): the
/// creator was told the create failed, and holds no child to end. Nothing when
/// the badge is unknown.
pub fn destroy_created(badge: u64, memmgr_ep: u64, ipc_buf: *mut u64, tables: &Tables)
{
    let tail = {
        let mut state = lock_unheld(badge, tables);
        let Some(entry) = state.table.take_refused(badge, delete_relay)
        else
        {
            return;
        };
        let tail = teardown_entry(entry, End::destroyed(), &mut state);
        drop(state);
        tail
    };
    tail.objects.release();
    let _ = tail.finish(memmgr_ep, ipc_buf, Repeats::AtOnce);
    let job_observers = tables.lock().table.end_refused(badge);
    crate::job_control::post_job_end(&job_observers);
}

/// Lock the table with no verb on the job of the child `badge` holding it.
fn lock_unheld(badge: u64, tables: &Tables) -> MutexGuard<'_, TableState>
{
    let mut state = tables.lock();
    while state
        .table
        .entry(badge)
        .is_some_and(|e| e.holds.in_flight())
    {
        state = tables.wait_holds(state);
    }
    state
}

/// Have memmgr reclaim the memory of the dead process `memmgr_badge`, its calls
/// repeated as `repeats` says, then delete `send`, procmgr's badged memmgr SEND
/// for it, `0` for none.
fn reclaim(memmgr_ep: u64, memmgr_badge: u64, send: u64, ipc_buf: *mut u64, repeats: Repeats<'_>)
{
    notify_memmgr_died(memmgr_ep, memmgr_badge, ipc_buf, repeats);
    if send != 0
    {
        let _ = syscall::cap_delete(send);
    }
}

/// The step of a teardown under the table lock: settle what the table holds
/// of the child, and return the rest: its kernel objects, which the caller
/// releases first after the lock ([`Objects::release`]), and what follows them
/// ([`TeardownTail::finish`]).
///
/// The caller holds the table lock from the entry's take to the return, and
/// the work here does not grow with what the child holds: a client chooses
/// how many capabilities and threads its process has, and every request that
/// reads the table, and the reaper, wait on this lock. So the child's kernel
/// objects are released after the lock. The child was stopped before the take,
/// so a holder of `LIST_PROCESSES` that no longer finds a process knows that
/// no thread of it runs.
///
/// The memmgr reclaim of a started child created with `CREATE_DMA_HOLD` is
/// parked in the table's held reclaims instead of sent: a device the child
/// drove may still be writing its frames, so they return to memmgr only on the
/// creator's `RELEASE_HOLD` on the child's release token ([`release_hold`];
/// docs/process-lifecycle.md § Process Death). Its `CSpace` goes as any
/// child's: a frame a client lent the child for its device stays out of
/// memmgr's pool through devmgr's DMA-mapping capability instead
/// (docs/device-management.md § DMA-Safe Teardown).
///
/// The tail posts the end `end`: the exit reason and the event its observers
/// are posted ([`End`]: `OBSERVE_CAUSE_EXITED` for an end procmgr reaps,
/// `OBSERVE_CAUSE_DESTROYED` for a destroy that ended a running process, or
/// the end an `INTERRUPT`'s destroy noted or an `EXIT_AS` stated).
///
/// For each kernel object procmgr held on behalf of a child
/// (`thread`, `aspace`, `cspace`, `ProcessInfo` memory cap) the release
/// first `cap_revoke`s to kill every descendant cap anywhere in the system —
/// crucially, the self-ref copies procmgr installed inside the child's
/// `CSpace` during `populate_child_info`. Without the revoke, those
/// descendants keep the object alive: e.g. the child's own `cspace_cap` slot
/// inside its `CSpace` holds a reference to the `CSpace` itself, so
/// `cap_delete` on procmgr's copy alone would leave refcount at 1 and leak
/// the whole aspace + everything the `CSpace` references.
///
/// Once revoked, `cap_delete` on procmgr's remaining root cap drops the
/// final reference. The kernel's `dealloc_object` path then tears down the
/// `CSpace` (dec-refing every slot it contains) and the `AddressSpace`'s
/// page tables. The child's heap / stack / IPC / `ProcessInfo` pages are
/// `owns_memory = false` derivations of memmgr's pool, so dropping them
/// frees nothing to the sealed buddy; memmgr reclaims those pages into its
/// pool via the process-death notification.
fn teardown_entry(mut entry: ProcessEntry, end: End, state: &mut TableState) -> TeardownTail
{
    // memmgr reclaims every memory cap attributed to this child's memmgr
    // badge after the lock, unless the reclaim is held for the creator's
    // `RELEASE_HOLD`.
    let parked = state.table.holds_mut().park(&entry);
    // The child's handles close, the tree creators minted for it end, and
    // its hold of its set drops; what they held is returned after the lock.
    let indexes = state.table.settle_trust(&entry);
    let freed_sets = state.table.trust_mut().take_freed();
    TeardownTail {
        badge: entry.badge,
        objects: Objects {
            thread: entry.thread_cap,
            threads: core::mem::take(&mut entry.threads),
            revoked: [
                entry.cspace_cap,
                entry.aspace_cap,
                entry.pi_memory_cap,
                entry.argv_env_memory_cap,
                entry.tls_memory_cap,
            ],
            deleted: [
                entry.debugger,
                entry.holds.dump().map_or(0, |dump| dump.watch),
                entry.end_quiesce(),
                entry.namespace_override,
                entry.cwd_override,
                entry.log_source,
            ],
            view: state.table.take_view(entry.badge),
        },
        end,
        reclaim: (!parked).then_some((entry.memmgr_badge, entry.memmgr_send_cap)),
        relay: entry.relay,
        end_queue: entry.end_queue,
        end_correlator: entry.end_correlator,
        image_ref: entry.image_ref,
        observers: entry.observers.take(),
        indexes,
        freed_sets,
    }
}

/// What a torn-down child's entry named of its kernel objects and of the
/// capabilities procmgr held on its behalf, `0` for none
/// ([`Objects::release`]).
struct Objects
{
    /// The child's main thread.
    thread: u64,
    /// The threads it registered, with the pages it paid for them.
    threads: process_table::ThreadRegistry,
    /// The other caps whose every copy goes with procmgr's, in the order they
    /// are released: the `CSpace`, which owns every cap the child held, the
    /// runtime's own thread caps among them, before the address space, whose
    /// release walks the page tables; then the `ProcessInfo` page, the argv
    /// and env region and the TLS block, which no other object references.
    revoked: [u64; 5],
    /// The caps procmgr alone holds: the debugger's and the dumper's watch,
    /// the quiesce notification, the root and cwd caps `CONFIGURE_NAMESPACE`
    /// installed, left only when the child was destroyed before its start,
    /// which consumes them, and the log source, whose handle is stale when a
    /// session's end revoked it.
    deleted: [u64; 6],
    /// The view staged for the child and never delivered.
    view: Option<process_table::view::StagedView>,
}

impl Objects
{
    /// Revoke and delete every object and capability. It takes as long as the
    /// capabilities the child held make it, so a teardown thread runs it with
    /// no lock held and at the level of every such release
    /// ([`at_release_priority`]), and it makes syscalls alone: the memory of
    /// `self` goes back to the heap after it, at the caller's drop. No
    /// thread of the child runs meanwhile ([`stop_process`]; one whose create
    /// is refused never ran), so none adds a capability to what the revokes
    /// walk, or sends a request.
    ///
    /// The bound death-notification observers in the child thread's TCB and
    /// address space are released automatically when the objects are torn
    /// down by the cap-revokes: no explicit unbind syscall is required.
    fn release(&self)
    {
        // Threads first, so the scheduler drops any residual reference to the
        // aspace before its page tables go: the main thread, then the
        // registered ones, whose caps, and every copy `ATTACH_PROCESS` handed
        // out, go with procmgr's.
        let _ = syscall::cap_revoke_all(self.thread);
        let _ = syscall::cap_delete(self.thread);
        release_registry(&self.threads);
        for cap in self.revoked.into_iter().filter(|cap| *cap != 0)
        {
            let _ = syscall::cap_revoke_all(cap);
            let _ = syscall::cap_delete(cap);
        }
        for cap in self.deleted.into_iter().filter(|cap| *cap != 0).chain(
            self.view
                .iter()
                .flat_map(process_table::view::StagedView::caps),
        )
        {
            let _ = syscall::cap_delete(cap);
        }
    }
}

/// What a teardown ([`teardown_entry`]) leaves for after the table lock.
#[must_use]
struct TeardownTail
{
    badge: u64,
    /// The child's kernel objects, which the caller releases before
    /// [`Self::finish`].
    objects: Objects,
    /// The child's end: the exit reason the relay, the end queue and logd
    /// are posted, and the event its observers are.
    end: End,
    /// The child's memmgr badge and procmgr's badged memmgr SEND for it,
    /// unless its reclaim was parked.
    reclaim: Option<(u64, u64)>,
    /// The child's death relay, `0` for none.
    relay: u64,
    /// The child's end queue, `0` for none, and the correlator posted to it.
    end_queue: u64,
    end_correlator: u64,
    /// The child's reference to its image object, `0` for none.
    image_ref: u64,
    /// The child's observers (`OBSERVE`), taken out of the entry with it, so
    /// no stop or continue is posted to them after the end.
    observers: Vec<Observer>,
    /// The child's verified-index handles, closed at its end, whose runs lie
    /// on its account (`process_table::ProcessTable::settle_trust`).
    indexes: process_table::trust_sets::IndexHolds,
    /// The runs of the sets whose last holder the end was.
    freed_sets: Vec<process_table::trust_sets::HeldRun>,
}

impl TeardownTail
{
    /// Give back the child's verified indexes; have memmgr reclaim its memory,
    /// then drop procmgr's badged SEND copy, unless the reclaim was parked;
    /// then release the child's reference to its image object, the last one
    /// releasing the object ([`image_cache::release`]), which memmgr frees once
    /// no region attaches it, a parked reclaim's included; then post the
    /// child's end; then forward the death to logd. Returns the child's badge.
    /// Called with no lock held, once the child's kernel objects are released
    /// ([`Objects::release`]), with `repeats` for the calls to memmgr.
    ///
    /// The end goes to the death relay as the entry `(exit_reason, 0)` and to
    /// the end queue as `(exit_reason, end_correlator)`, the entries a death
    /// observer bound with those correlators receives, and to each observer
    /// (`OBSERVE`) as the end's `ObserverEvent` ([`End::observed`]), tagged
    /// with the observer's correlator; each cap is deleted after its post. Each
    /// is posted here alone, and the teardown that leads here takes the entry
    /// once, so each receives one post in the child's life. The child leaves
    /// its job once this returns, so the end of a job it was the last member of
    /// is posted after its own (`process_table::ProcessTable::end_teardown`).
    /// They follow the reclaim, and the teardown of all below the child, so a
    /// holder that learns of the end finds the pages of the subtree a destroy
    /// ended back in memmgr's pool, unless held. A post to a full queue is
    /// dropped, as the kernel drops a death post.
    fn finish(self, memmgr_ep: u64, ipc_buf: *mut u64, repeats: Repeats<'_>) -> u64
    {
        // The child's index runs come down from procmgr before memmgr
        // reclaims its account, and the sets it held last go back.
        for held in self.indexes.iter().flatten()
        {
            crate::trust::release_index(held, ipc_buf);
        }
        crate::trust::release_sets(&self.freed_sets, memmgr_ep, ipc_buf);
        if let Some((memmgr_badge, memmgr_send_cap)) = self.reclaim
        {
            reclaim(memmgr_ep, memmgr_badge, memmgr_send_cap, ipc_buf, repeats);
        }
        image_cache::release(self.image_ref, ipc_buf);
        for (queue, tag) in [(self.relay, 0), (self.end_queue, self.end_correlator)]
        {
            if queue != 0
            {
                let entry = syscall::EventEntry {
                    payload: self.end.reason,
                    tag,
                };
                let _ = syscall::event_post_entry(queue, entry);
                let _ = syscall::cap_delete(queue);
            }
        }
        for observer in &self.observers
        {
            crate::job_control::post(observer, self.end.observed);
            let _ = syscall::cap_delete(observer.queue);
        }
        forward_death_to_logd(self.badge, self.end.reason);
        self.badge
    }
}
