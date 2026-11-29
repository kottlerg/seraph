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

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use death_set::DeathSet;
use ipc::serve::Reply;
use ipc::{IpcMessage, memmgr_errors, memmgr_labels, procmgr_errors, procmgr_labels};
use process_table::{CapDisposition, DeathOutcome, InitReap, Refusal, poll_within};
use syscall_abi::{CAP_INFO_MEMORY_AVAILABLE, MSG_CAP_SLOTS_MAX};

/// Whether the reap has run, for `QUERY_INIT_REAP`.
static REAPED: AtomicBool = AtomicBool::new(false);

/// The release probe's outcome (a `procmgr_labels::INIT_REAP_PROBE_*`
/// value), for `QUERY_INIT_REAP`.
static PROBE_OUTCOME: AtomicU64 = AtomicU64::new(procmgr_labels::INIT_REAP_PROBE_UNCHECKED);

/// Wall-clock time procmgr reads the probe page for after the deletion before
/// the probe is judged held: 500 ms. The kernel normally frees init's `CSpace`
/// inside procmgr's `cap_delete`; a concurrent syscall pin on it defers the
/// free to that pin's release, which the yields between reads wait out. The
/// bound is time rather than a count of yields, so a loaded system that
/// stretches each yield does not run it out while a pin is still releasing.
const PROBE_SETTLE_BUDGET_NS: u64 = 500_000_000;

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
        if syscall::cap_move(endpoint, cspace, 0).is_err()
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
            PROBE_SETTLE_BUDGET_NS,
            crate::now_ns,
            || {
                syscall::cap_info(self.page, CAP_INFO_MEMORY_AVAILABLE)
                    .is_ok_and(|after| after > self.available_before)
            },
            || {
                let _ = syscall::thread_yield();
            },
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
/// release probe's outcome. The message names no caps, so procmgr deletes
/// any it moved.
pub fn handle_query(req: &IpcMessage, reply: &mut Reply)
{
    crate::release_caps(req.caps());
    let msg = IpcMessage::builder(procmgr_errors::SUCCESS)
        .word(0, u64::from(REAPED.load(Ordering::Relaxed)))
        .word(1, PROBE_OUTCOME.load(Ordering::Relaxed))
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
/// waits on the lock: memmgr does not call procmgr, and logd's receive
/// workers, which answer a log call, call no other service, while
/// procmgr's log lines never wait on logd's hold window (`set_no_wait`;
/// `process::Tables`).
static STATE: Mutex<InitReap<InitReapState>> = Mutex::new(InitReap::Empty);

/// Refuse a handoff request through the worker's slot `reply`, and dispose
/// of the caps it moved into procmgr's `CSpace` as `refusal` says. The
/// refusal is left in the slot; a caller with work after it sends it first.
///
/// A badged sender is not init: its caps are deleted and it gets
/// `UNAUTHORIZED`. An un-badged sender gets `INVALID_ARGUMENT`, and its caps
/// stay in procmgr's `CSpace` while they may still be init's live ones:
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
                warn: "init-reap: refusing a round; {} caps left in procmgr",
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
/// un-badged cap (`req.badge == 0`: init's, or svcmgr's mint source) is
/// accepted, and only before the reap.
/// On the first round, binds death-EQ observers on both init threads (main +
/// init-logd) with `INIT_REAP_CORRELATOR`, taking the death-set lock inside
/// the init-reap lock: the one order the two are held in, since the reaper
/// handles the init deaths it drained ([`run_reap`]) after it releases the
/// death-set lock.
pub fn handle_register(
    req: &IpcMessage,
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
        match guard.donation(req.badge)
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

    if let Err(refusal) = guard.check_first_round(req.badge, caps.len())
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
        std::os::seraph::log!(warn: "init-reap: thread_bind_notification failed; refusing handoff");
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
/// handoff is open. The message names no caps, so procmgr deletes any it
/// moved, accepted or refused.
pub fn handle_done(req: &IpcMessage, reply: &mut Reply)
{
    let mut guard = STATE.lock().expect("init-reap state poisoned");
    match guard.done(req.badge)
    {
        Ok(()) =>
        {
            crate::release_caps(req.caps());
            reply.set_status(procmgr_errors::SUCCESS);
        }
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
                debug: "init-reap: an init thread exited; {} still running",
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
    //    `HANDOVER_RELEASE` and exited); `dealloc_object` removes it from
    //    scheduler queues and frees the slot.
    let _ = syscall::cap_delete(logd_thread);

    // 2. Reap init's main thread TCB; it exited earlier in the countdown, so
    //    the cap_delete just drives the dealloc.
    let _ = syscall::cap_delete(main_thread);

    // 3. Destroy init's AddressSpace. Revoke first to clear any
    //    derived child caps, then delete to drop procmgr's reference
    //    (the last one: init's CSpace moved its copy over via IPC, and
    //    on riscv64 init-logd deleted the UART Mmio cap whose mapping
    //    record also referenced the space as it exited).
    //    `dealloc_object` for AddressSpace returns its pool donations
    //    via `retype_free`; user-page mappings disappear at the same
    //    moment.
    let _ = syscall::cap_revoke_all(aspace);
    let _ = syscall::cap_delete(aspace);

    // 4. Donate every reclaim Memory cap to memmgr. Safe now that
    //    init's AS is dead: no live mapping references the phys
    //    ranges, so memmgr can reissue them without aliasing, and the
    //    kernel, which refuses to retype a mapped page, lets their
    //    holders retype them.
    let (donated_caps, donated_pages, pool_total) =
        donate_to_memmgr(memmgr_ep, &donate_caps, ipc_buf);

    // 5. Revoke and delete procmgr's cap on init's CSpace last. It is the
    //    last reference to that CSpace (the kernel keeps none once init
    //    runs), so the deletion frees it and the kernel's CSpace teardown
    //    releases the caps init still holds (described in
    //    `docs/process-lifecycle.md` § Init reap). The probe is placed
    //    first and read on either side of this step only, so it observes
    //    exactly this release and changes the order of nothing else.
    let probe = ReleaseProbe::place(memmgr_ep, cspace, ipc_buf);
    let _ = syscall::cap_revoke_all(cspace);
    let _ = syscall::cap_delete(cspace);
    let outcome = probe.map_or(procmgr_labels::INIT_REAP_PROBE_UNCHECKED, |p| {
        p.settle(memmgr_ep, ipc_buf)
    });
    PROBE_OUTCOME.store(outcome, Ordering::Relaxed);
    REAPED.store(true, Ordering::Relaxed);
    if outcome == procmgr_labels::INIT_REAP_PROBE_HELD
    {
        std::os::seraph::log!(warn: "init-reap: init's CSpace survived the deletion of its last cap");
    }

    // 6. Summary line so the operator can confirm the reap actually ran.
    std::os::seraph::log!(
        "init reaped: donated {} caps = {} pages ({} KiB) to memmgr; \
         pool reclaim total {} pages",
        donated_caps,
        donated_pages,
        // `donated_pages` is a sum of memmgr-reported page counts.
        donated_pages.saturating_mul(4),
        pool_total,
    );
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
