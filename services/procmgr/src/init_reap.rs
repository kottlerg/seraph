// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/src/init_reap.rs

//! Init reap-handoff: receives init's own kernel-object caps and
//! reclaimable Memory caps in the post-Phase-3 exit IPCs, binds death-EQ
//! observers on both init threads (main + init-logd), and once both have
//! exited — init threadless — tears down init's `AddressSpace`/`Thread`
//! objects, donates the Memory caps to memmgr, and deletes its cap on init's
//! `CSpace`, the last reference to it, so the kernel frees that `CSpace` and
//! releases the caps init still holds (`docs/process-lifecycle.md` § Init
//! reap). A probe endpoint moved into init's `CSpace` just before that
//! deletion confirms the release, and `QUERY_INIT_REAP` reports it. init-logd
//! outlives the main thread until the svcmgr-launched real-logd pulls its
//! handover, so the reap waits for the later of the two deaths; reclaiming
//! init's aspace/cspace while a thread still runs in them would fault it.
//!
//! The handoff's state machine (`process_table::InitReap`, host-tested
//! there) accepts the rounds and `INIT_TEARDOWN_DONE` only from an un-badged
//! cap (init's, or svcmgr's mint source; see
//! `services/procmgr/docs/ipc-interface.md` § `REGISTER_INIT_TEARDOWN`),
//! counts the two init-thread deaths, and reaps on the last one, whether or
//! not `INIT_TEARDOWN_DONE` armed it (a threadless init can send nothing
//! more). The handoff is one-shot: after the reap every request is refused.
//! This module performs the syscalls and IPC around it: the rounds and
//! `INIT_TEARDOWN_DONE` on procmgr's request workers, the death count and
//! the reap on its reaper, each step's state change under the `STATE` lock
//! (services/procmgr/README.md § Concurrency).
//!
//! The reap is purely death-driven, and a handover that never completes
//! leaves init's caps held, a benign hold
//! (`services/procmgr/docs/ipc-interface.md` § `INIT_TEARDOWN_DONE`);
//! `do_reap` tears init's objects down in the order
//! `docs/process-lifecycle.md` § Init reap specifies.

#![expect(
    clippy::expect_used,
    reason = "procmgr's request workers and its reaper share this state behind the `STATE` lock \
              (its crash decliner never reaches it). `expect` on `.lock()` cannot fire: procmgr is \
              built with `panic = \"abort\"`, so no holder unwinds and the lock is never poisoned. \
              A Vec inside the state avoids any unsafe statics"
)]

use std::sync::{Mutex, OnceLock};

use crate::request::Request;
use death_set::DeathSet;
use ipc::serve::Reply;
use ipc::{IpcMessage, memmgr_errors, memmgr_labels, procmgr_errors, procmgr_labels};
use process_table::{CapDisposition, DeathOutcome, InitReap, Refusal, poll_within};
use syscall_abi::{
    CAP_INFO_MEMORY_AVAILABLE, CAP_INFO_MEMORY_MAPPINGS_MAX_PAGES, CAP_INFO_MEMORY_SIZE,
    MSG_CAP_SLOTS_MAX, PAGE_SIZE,
};

/// The release probe's outcome (a `procmgr_labels::INIT_REAP_PROBE_*`
/// value), set once the reap has run, for `QUERY_INIT_REAP`. One value holds
/// both facts the reply states, so no query sees a reap without its outcome.
static REAPED: OnceLock<u64> = OnceLock::new();

/// Wall-clock time procmgr waits for the kernel to tear down each object the
/// reap depends on, init's `AddressSpace` and its `CSpace`: 500 ms. Init sent
/// procmgr both capabilities, so the kernel's reaper thread tears the objects
/// down after procmgr's `cap_delete` has returned, in the order of the deletes
/// ([core/kernel/docs/capability-internals.md § Reaper](../../../core/kernel/docs/capability-internals.md#reaper)).
/// The bound is time rather than a count of reads, so a loaded system that
/// stretches each pause does not run it out while the reaper is still working.
const TEARDOWN_BUDGET_NS: u64 = 500_000_000;

/// Wait between two reads of what a teardown changes: 1 ms, which leaves the
/// CPU to the kernel's reaper.
fn pause()
{
    let _ = syscall::thread_sleep(1);
}

/// An Endpoint procmgr retypes from a fresh one-page grant and moves into
/// init's `CSpace` just before deleting its cap on that `CSpace`. Freeing the
/// `CSpace` releases the endpoint, whose bytes return to the page, so the
/// page's `available_bytes` rising across the deletion shows init's caps
/// were released.
struct ReleaseProbe
{
    /// procmgr's slot for the one-page grant the endpoint is retyped from.
    page: u64,
    /// The grant's region id, naming it to `RELEASE_MEMORY_CAPS`.
    region_id: u64,
    /// The page's `available_bytes` with the endpoint alive.
    available_before: u64,
}

impl ReleaseProbe
{
    /// Retype the probe endpoint and move it into init's `CSpace` through
    /// procmgr's `cspace` cap. `None` when any step fails, after undoing the
    /// steps that succeeded; the reap then reports no probe result.
    fn place(memmgr_ep: u64, cspace: u64, ipc_buf: *mut u64) -> Option<Self>
    {
        let (page, region_id) = crate::memmgr_alloc_contig_grant(memmgr_ep, 1, ipc_buf).ok()?;
        let Ok(endpoint) = syscall::cap_create_endpoint(page)
        else
        {
            release_page(memmgr_ep, page, region_id, ipc_buf);
            return None;
        };
        // Read before the move, while a failure can still be undone; the
        // move changes no byte of the page.
        let Ok(available_before) = syscall::cap_info(page, CAP_INFO_MEMORY_AVAILABLE)
        else
        {
            let _ = syscall::cap_delete(endpoint);
            release_page(memmgr_ep, page, region_id, ipc_buf);
            return None;
        };
        if syscall::cap_move(endpoint, cspace).is_err()
        {
            let _ = syscall::cap_delete(endpoint);
            release_page(memmgr_ep, page, region_id, ipc_buf);
            return None;
        }
        Some(Self {
            page,
            region_id,
            available_before,
        })
    }

    /// Judge the probe after procmgr's cap on init's `CSpace` is deleted, and
    /// return the page to memmgr once the endpoint is gone. A held endpoint
    /// still backs the page, so the page is then kept (its cap dropped, its
    /// pages still billed to procmgr) rather than reissued under a live
    /// object.
    fn settle(self, memmgr_ep: u64, ipc_buf: *mut u64) -> u64
    {
        let released = poll_within(
            TEARDOWN_BUDGET_NS,
            crate::now_ns,
            || {
                syscall::cap_info(self.page, CAP_INFO_MEMORY_AVAILABLE)
                    .is_ok_and(|after| after > self.available_before)
            },
            pause,
        );
        if released
        {
            release_page(memmgr_ep, self.page, self.region_id, ipc_buf);
            return procmgr_labels::INIT_REAP_PROBE_RELEASED;
        }
        let _ = syscall::cap_delete(self.page);
        procmgr_labels::INIT_REAP_PROBE_HELD
    }
}

/// Drop procmgr's cap on a one-page grant and return the page to memmgr's
/// pool by its region id (`RELEASE_MEMORY_CAPS`).
fn release_page(memmgr_ep: u64, page: u64, region_id: u64, ipc_buf: *mut u64)
{
    let _ = syscall::cap_delete(page);
    let msg = IpcMessage::builder(memmgr_labels::RELEASE_MEMORY_CAPS)
        .word(0, 1)
        .word(1, region_id)
        .build();
    // SAFETY: ipc_buf is procmgr's registered IPC buffer.
    let _ = unsafe { ipc::ipc_call(memmgr_ep, &msg, ipc_buf) };
}

/// Handle `QUERY_INIT_REAP`: reply with whether the reap has run and the
/// release probe's outcome.
pub fn handle_query(reply: &mut Reply)
{
    let outcome = REAPED.get().copied();
    let msg = IpcMessage::builder(procmgr_errors::SUCCESS)
        .word(0, u64::from(outcome.is_some()))
        .word(
            1,
            outcome.unwrap_or(procmgr_labels::INIT_REAP_PROBE_UNCHECKED),
        )
        .build();
    reply.set(msg);
}

/// Init's kernel-object and reclaim-Memory caps, accumulated across
/// `REGISTER_INIT_TEARDOWN` rounds and consumed by `run_reap`.
///
/// `aspace`/`cspace`/`main_thread`/`logd_thread` are the procmgr-side
/// slots holding the moved-in caps; `donate_caps` is the list of
/// reclaimable Memory caps (ELF segments, user stack pages, `InitInfo`
/// pages, bootloader/bundle reclaim ranges, the AP-trampoline memory cap,
/// and boot-module ELF sources).
pub struct InitReapState
{
    aspace: u64,
    cspace: u64,
    main_thread: u64,
    logd_thread: u64,
    donate_caps: Vec<u64>,
}

/// The handoff: `Empty` until init's first `REGISTER_INIT_TEARDOWN`,
/// `Collecting` while rounds arrive and the two init-thread deaths are
/// counted, and `Reaped` (terminal) once `run_reap` has torn init down.
/// A holder can make two IPC calls, departures from holding no lock across
/// a call: a growth of procmgr's heap calls memmgr, and the log line of a
/// refused round calls logd, bounded at `LOG_CALL_TIMEOUT_MS`. Neither
/// waits on the lock: memmgr does not call procmgr, and logd's owner
/// thread, which answers a log call, calls no thread of logd's and no
/// service but memmgr (`services/logd/docs/ipc-interface.md` § Owner
/// thread), while procmgr's log lines never wait on logd's hold window
/// (`set_no_wait`; `process::Tables`).
static STATE: Mutex<InitReap<InitReapState>> = Mutex::new(InitReap::Empty);

/// Refuse a handoff request through the worker's slot `reply`, and dispose
/// of the caps it moved into procmgr's `CSpace` as `refusal` says. The
/// refusal is left in the slot; a caller with work after it sends it first.
///
/// A badged sender is not init: its caps are deleted and it gets
/// `UNAUTHORIZED`. An un-badged sender gets `INVALID_ARGUMENT`, and its caps
/// stay in procmgr's `CSpace` while they may still be init's live ones
/// (a request the gate refused, whose counts no round of init's has, never
/// reaches here, and the gate deleted its caps):
///   * an `AddressSpace` cap would trip `dealloc_object`'s
///     `inactive_everywhere()` assert — init's threads still run on it while
///     this IPC is in flight;
///   * a Memory cap would buddy-free pages that init's live address space
///     still maps, the aliasing window the reap ordering exists to prevent.
///
/// Init observes the error reply and aborts its handoff, so those caps are a
/// one-shot leak on a failure-only path. After the reap no init mapping is
/// left, and the caps are deleted.
fn refuse(refusal: Refusal, caps: &[u64], reply: &mut Reply)
{
    let (code, disposition) = match refusal
    {
        Refusal::Unauthorized => (procmgr_errors::UNAUTHORIZED, CapDisposition::Release),
        Refusal::Invalid(disposition) => (procmgr_errors::INVALID_ARGUMENT, disposition),
    };
    match disposition
    {
        CapDisposition::Release => crate::release_caps(caps),
        CapDisposition::Keep =>
        {
            std::os::seraph::log!(
                warn: "init-reap: round refused, caps_left={}",
                caps.len()
            );
        }
    }
    reply.set_status(code);
}

/// Handle a `REGISTER_INIT_TEARDOWN` IPC.
///
/// `data[0] != 0` marks the first round (carrying the 4 kernel-object
/// caps); subsequent rounds carry only reclaimable Memory caps. Only an
/// un-badged cap (`req.badge() == 0`: init's, or svcmgr's mint source) is
/// accepted, and only before the reap.
/// On the first round, binds death-EQ observers on both init threads (main +
/// init-logd) with `INIT_REAP_CORRELATOR`, taking the death-set lock inside
/// the init-reap lock: the one order the two are held in, since the reaper
/// handles the init deaths it drained ([`run_reap`]) after it releases the
/// death-set lock.
pub fn handle_register(
    req: &Request<'_>,
    ipc_buf: *mut u64,
    service_ep: u64,
    deaths: &Mutex<DeathSet>,
    reply: &mut Reply,
)
{
    let caps = req.caps();
    let is_first = req.word(0) != 0;
    let mut guard = STATE.lock().expect("init-reap state poisoned");

    if !is_first
    {
        match guard.donation(req.badge())
        {
            Ok(state) =>
            {
                state.donate_caps.extend_from_slice(caps);
                reply.set_status(procmgr_errors::SUCCESS);
            }
            Err(refusal) => refuse(refusal, caps, reply),
        }
        return;
    }

    if let Err(refusal) = guard.check_first_round(req.badge(), caps.len())
    {
        refuse(refusal, caps, reply);
        return;
    }
    // `check_first_round` accepted exactly `FIRST_ROUND_CAPS` caps; any other
    // count takes its refusal path (the caps are kept).
    let &[aspace, cspace, main_thread, logd_thread] = caps
    else
    {
        refuse(Refusal::Invalid(CapDisposition::Keep), caps, reply);
        return;
    };
    // Bind a death-EQ observer on both init threads under the same
    // correlator. Both are alive at this point (init's main is mid-handoff;
    // init-logd is still serving the log endpoint), so neither bind lands
    // on an already-exited thread. The reap waits for both.
    let bound = {
        let deaths = crate::lock(deaths);
        deaths
            .bind_thread(main_thread, procmgr_labels::INIT_REAP_CORRELATOR)
            .is_ok()
            && deaths
                .bind_thread(logd_thread, procmgr_labels::INIT_REAP_CORRELATOR)
                .is_ok()
    };
    if !bound
    {
        // The refusal and its log line follow the lock's release; the
        // refusal is sent before the log line, alone from the worker's slot
        // (`Reply::pooled`).
        drop(guard);
        refuse(Refusal::Invalid(CapDisposition::Keep), caps, reply);
        // SAFETY: ipc_buf is the worker's registered IPC buffer page.
        unsafe { reply.flush(service_ep, ipc_buf) };
        std::os::seraph::log!(warn: "init-reap: cap_bind_death failed");
        return;
    }
    guard.open(InitReapState {
        aspace,
        cspace,
        main_thread,
        logd_thread,
        donate_caps: Vec::with_capacity(32),
    });
    drop(guard);
    reply.set_status(procmgr_errors::SUCCESS);
}

/// Handle `INIT_TEARDOWN_DONE`: mark the handoff armed. Only an un-badged
/// cap (init's, or svcmgr's mint source) is accepted, once, while the
/// handoff is open. The request gate admitted it with no cap.
pub fn handle_done(req: &Request<'_>, reply: &mut Reply)
{
    let mut guard = STATE.lock().expect("init-reap state poisoned");
    match guard.done(req.badge())
    {
        Ok(()) => reply.set_status(procmgr_errors::SUCCESS),
        Err(refusal) => refuse(refusal, req.caps(), reply),
    }
}

/// Count one init-thread death (a death-EQ event tagged with
/// `INIT_REAP_CORRELATOR`) and execute the reap on the last one, once init is
/// threadless, whether or not `INIT_TEARDOWN_DONE` armed the handoff: a
/// threadless init can send no further round. A death with no open handoff
/// (none opened, or the reap already ran) is a no-op.
pub fn run_reap(memmgr_ep: u64, ipc_buf: *mut u64)
{
    let outcome = STATE.lock().expect("init-reap state poisoned").death();
    match outcome
    {
        DeathOutcome::Ignored =>
        {}
        DeathOutcome::Pending(remaining) =>
        {
            std::os::seraph::log!(
                debug: "init-reap: init thread exited, running={}",
                remaining
            );
        }
        DeathOutcome::Reap(state) => do_reap(state, memmgr_ep, ipc_buf),
    }
}

/// Tear init down once it is threadless: both threads `Exited` via the normal
/// handover path (init-logd exits on real-logd's `HANDOVER_RELEASE`). Ordering
/// matters — see the inline steps.
fn do_reap(state: InitReapState, memmgr_ep: u64, ipc_buf: *mut u64)
{
    // Consume the teardown state — this reap is one-shot.
    let InitReapState {
        aspace,
        cspace,
        main_thread,
        logd_thread,
        donate_caps,
    } = state;

    // 1. Reap init-logd's TCB. It is `Exited` (it released on real-logd's
    //    `HANDOVER_RELEASE` and exited); the kernel's teardown removes it
    //    from scheduler queues and frees its memory.
    let _ = syscall::cap_delete(logd_thread);

    // 2. Reap init's main thread TCB; it exited earlier in the countdown, so
    //    the cap_delete just starts its teardown.
    let _ = syscall::cap_delete(main_thread);

    // 3. Destroy init's AddressSpace. Revoke first to clear any
    //    derived child caps, then delete to drop procmgr's reference
    //    (the last one: init's CSpace moved its copy over via IPC, and
    //    on riscv64 init-logd deleted the UART Mmio cap whose mapping
    //    record also referenced the space as it exited).
    //    The teardown returns its pool donations and ends its user-page
    //    mappings, after the delete has returned.
    let _ = syscall::cap_revoke_all(aspace);
    let _ = syscall::cap_delete(aspace);

    // 4. Donate every reclaim Memory cap to memmgr, once no mapping names
    //    its pages: the kernel refuses to retype a mapped page, so a
    //    range memmgr reissued earlier could fail its holder. Init is
    //    threadless, so a wait that ran out gives nobody access to a
    //    reissued page, and the donation goes ahead.
    if !await_unmapped(&donate_caps)
    {
        std::os::seraph::log!(warn: "init-reap: init's pages are still mapped, donating them");
    }
    let (donated_caps, donated_pages, pool_total) =
        donate_to_memmgr(memmgr_ep, &donate_caps, ipc_buf);

    // 5. Revoke and delete procmgr's cap on init's CSpace last. It is the
    //    last reference to that CSpace (the kernel keeps none once init
    //    runs), so the deletion starts its teardown, which releases the
    //    caps init still holds (described in
    //    `docs/process-lifecycle.md` § Init reap). The probe is placed
    //    first and read on either side of this step only, so it observes
    //    exactly this release and changes the order of nothing else.
    let probe = ReleaseProbe::place(memmgr_ep, cspace, ipc_buf);
    let _ = syscall::cap_revoke_all(cspace);
    let _ = syscall::cap_delete(cspace);
    let outcome = probe.map_or(procmgr_labels::INIT_REAP_PROBE_UNCHECKED, |p| {
        p.settle(memmgr_ep, ipc_buf)
    });
    // The reap runs once, so the cell is empty here.
    let _ = REAPED.set(outcome);
    if outcome == procmgr_labels::INIT_REAP_PROBE_HELD
    {
        std::os::seraph::log!(warn: "init-reap: init's CSpace survived the deletion of its last cap");
    }

    // 6. Summary line so the operator can confirm the reap actually ran.
    std::os::seraph::log!(
        "init reaped: donated_caps={} donated_pages={} pool_reclaim_pages={}",
        donated_caps,
        donated_pages,
        pool_total,
    );
}

/// Wait until no user mapping names a page of the Memory regions `caps`, for
/// at most [`TEARDOWN_BUDGET_NS`]. A window found unmapped is not read again:
/// nothing maps init's pages once init is threadless. Returns whether the wait
/// ended in time.
fn await_unmapped(caps: &[u64]) -> bool
{
    let mut index = 0usize;
    let mut page = 0u64;
    poll_within(
        TEARDOWN_BUDGET_NS,
        crate::now_ns,
        || {
            while let Some(&cap) = caps.get(index)
            {
                // A cap that names no Memory has no page to wait for.
                let pages = syscall::cap_info(cap, CAP_INFO_MEMORY_SIZE).unwrap_or(0) / PAGE_SIZE;
                let window = pages
                    .saturating_sub(page)
                    .min(CAP_INFO_MEMORY_MAPPINGS_MAX_PAGES);
                if window == 0
                {
                    index = index.saturating_add(1);
                    page = 0;
                    continue;
                }
                if syscall::cap_info_memory_mappings(cap, page, window).is_ok_and(|n| n != 0)
                {
                    return false;
                }
                page = page.saturating_add(window);
            }
            true
        },
        pause,
    )
}

fn donate_to_memmgr(memmgr_ep: u64, caps: &[u64], ipc_buf: *mut u64) -> (u32, u64, u64)
{
    if memmgr_ep == 0 || caps.is_empty()
    {
        return (0, 0, 0);
    }
    let mut total_caps: u32 = 0;
    let mut total_pages: u64 = 0;
    let mut pool_total: u64 = 0;
    // One message carries at most `MSG_CAP_SLOTS_MAX` caps; the loop below
    // sends as many rounds as `caps` needs.
    let chunk_size = MSG_CAP_SLOTS_MAX;
    let mut i = 0;
    while i < caps.len()
    {
        // `i` is below `caps.len()`, so the sum is bounded by the length.
        let end = i.saturating_add(chunk_size).min(caps.len());
        let mut builder = IpcMessage::builder(memmgr_labels::DONATE_MEMORY_CAPS);
        for &slot in caps.get(i..end).unwrap_or_default()
        {
            builder = builder.cap(slot);
        }
        let msg = builder.build();
        // SAFETY: ipc_buf is procmgr's registered IPC buffer.
        if let Ok(reply) = unsafe { ipc::ipc_call(memmgr_ep, &msg, ipc_buf) }
            && reply.label == memmgr_errors::SUCCESS
        {
            total_caps = total_caps.saturating_add(reply.word(0) as u32);
            total_pages = total_pages.saturating_add(reply.word(1));
            pool_total = reply.word(2);
        }
        i = end;
    }
    (total_caps, total_pages, pool_total)
}
