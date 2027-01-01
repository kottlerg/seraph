// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/src/main.rs

//! Seraph process manager — IPC server for process lifecycle management.
//!
//! Receives requests via IPC to create, configure, and start new processes.
//! Creates each from a signed object, a boot module's Memory cap or a file,
//! read once into memory of its own and verified against the trust store
//! before it is parsed ([`image`]). See `services/procmgr/docs/ipc-interface.md`.
//!
//! `CREATE_PROCESS` and `CREATE_FROM_FILE` accept the child's module source and
//! the caller's bootstrap endpoint (a badged send cap); the endpoint is
//! installed in the child `CSpace` and recorded in `ProcessInfo` as the
//! `creator_endpoint_cap`. The child requests its initial cap set from the
//! caller over IPC at startup. procmgr itself has no knowledge of the child's
//! service-specific capabilities.

#![expect(
    clippy::cast_possible_truncation,
    reason = "targets 64-bit only; u64/usize conversions lossless"
)]

mod app_create;
mod app_read;
mod arch;
mod client_wait;
mod crash;
mod death_queues;
mod endings;
mod image;
mod image_cache;
mod init_reap;
mod job_control;
mod job_tree;
mod loader;
mod process;
mod request;
mod restore;
mod retained;
mod sleeps;
mod snapshot;
mod trust;
mod trust_store;
mod unsealed;
mod view_install;

use ipc::gate::Admitted;
use ipc::procmgr_labels::ProcmgrOp;
use ipc::serve::Reply;
use ipc::{IpcMessage, memmgr_errors, memmgr_labels, procmgr_errors, procmgr_labels};
// Brings `configure_pipe` / `configure_namespace` into method-call scope; their
// pipe/namespace logic moved onto an extension trait when `ProcessTable` was
// extracted into the `procmgr-process-table` crate.
use process::TableExt;
use process_table::app_read::{Deadline, SealCache};
use process_table::client_waits::ClientWaits;
use process_table::holds::{HoldEvent, StopCause};
use process_table::jobs::JobVerbKind;
use request::Request;
use std::os::seraph::startup_info;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Init → procmgr bootstrap plan (two rounds on procmgr's creator endpoint).
/// Round 1:
///   caps[0]: service endpoint (procmgr receives requests on this)
///   caps[1]: un-badged SEND copy of the system log endpoint. Procmgr
///            keeps it and derives from it the badged SEND it installs as
///            a child's `ProcessInfo.log_send_cap`, at the child's create,
///            or at its start for a child on a session or tree creator
///            whose log source is this endpoint. No child gets the
///            un-badged SEND itself, from which a SEND of any badge,
///            and so another sender's, can be derived.
///            Zero means no log endpoint is available yet; children
///            born in that window receive zero and silent-drop
///            `std::os::seraph::log!`.
///   caps[2]: un-badged SEND copy of svcmgr's service endpoint (the
///            global service registry). Procmgr derives a badged SEND
///            per child outside every session tree for
///            `ProcessInfo.service_registry_cap`; the child can
///            `QUERY_ENDPOINT` but not `PUBLISH_ENDPOINT`.
///            Zero means no registry is available yet.
///   caps[3]: map-only Memory cap on the `trust-store` boot module, with
///            data[0] the store's length in bytes ([`trust_store`]).
///            Absent when init holds no store; procmgr then stops.
/// Round 2:
///   caps[0]: SEND on devmgr's registry endpoint that carries
///            `devmgr_labels::PHASE_QUERY` alone, on which procmgr asks
///            whether a system sleep holds the disks ([`sleeps`]).
struct InitBootstrap
{
    service_ep: u64,
    log_ep: u64,
    registry_ep: u64,
    /// The trust store's Memory cap and length in bytes.
    trust_store: Option<(u64, u64)>,
    phase_query: u64,
}

fn bootstrap_from_init(creator_ep: u64, ipc_buf: *mut u64) -> Option<InitBootstrap>
{
    if creator_ep == 0
    {
        return None;
    }
    // SAFETY: caller passes the registered IPC buffer page.
    let round = unsafe { ipc::bootstrap::request_round(creator_ep, ipc_buf) }.ok()?;
    if round.cap_count < 1 || round.done
    {
        return None;
    }
    // SAFETY: as above.
    let round2 = unsafe { ipc::bootstrap::request_round(creator_ep, ipc_buf) }.ok()?;
    if round2.cap_count < 1 || !round2.done
    {
        return None;
    }
    Some(InitBootstrap {
        service_ep: round.caps[0],
        log_ep: if round.cap_count >= 2
        {
            round.caps[1]
        }
        else
        {
            0
        },
        registry_ep: if round.cap_count >= 3
        {
            round.caps[2]
        }
        else
        {
            0
        },
        trust_store: (round.cap_count >= 4 && round.data_words >= 1)
            .then(|| (round.caps[3], round.data[0])),
        phase_query: round2.caps[0],
    })
}

fn main() -> !
{
    // logd calls procmgr, so no thread of procmgr's waits on logd's window: a
    // line logd refuses is dropped and counted
    // (`services/logd/docs/ipc-interface.md` § Hold window), also when the log
    // sender started below could not be.
    std::os::seraph::log::set_no_wait();
    std::os::seraph::log::register_name(b"procmgr");
    let startup = startup_info();

    #[expect(
        clippy::cast_ptr_alignment,
        reason = "IPC buffer is registered by `_start`; reinterpret as `*mut u64`"
    )]
    let ipc_buf = startup.ipc_buffer.cast::<u64>();

    // Bootstrap service endpoint + log endpoint from init.
    let Some(boot) = bootstrap_from_init(startup.creator_endpoint, ipc_buf)
    else
    {
        syscall::thread_exit();
    };
    sleeps::start(boot.phase_query);

    // The trust store, copied and parsed once (docs/signing.md § Trust
    // Store); without one that parses procmgr stops, and creates no process.
    // Every create verifies its object against it.
    let Some((store_cap, store_len)) = boot.trust_store
    else
    {
        std::os::seraph::log!(error: "init handed no trust store");
        syscall::thread_exit();
    };
    let Some(trust_store) = trust_store::receive(startup.self_aspace, store_cap, store_len)
    else
    {
        syscall::thread_exit();
    };

    // The death queues and the wait set the reaper waits on, which holds
    // them alone; further queues join it as pools run out, and it is
    // replaced by a wider one as they fill it.
    let Some(deaths) = death_set::DeathSet::new_death_only(
        WS_BADGE_DEATH,
        death_queues::DEATH_EQ_CAPACITY,
        process_table::death_queues::FIRST_POOL_OBSERVERS,
    )
    else
    {
        syscall::thread_exit();
    };

    // The crash endpoint every process procmgr creates binds its exception
    // class to, and the thread that declines its faults while no crash
    // service is registered; before any process is created.
    crash::start();

    // Every thread of procmgr shares the context for procmgr's life, which
    // never ends, so it is leaked rather than counted.
    let ctx: &'static ProcmgrCtx = Box::leak(Box::new(ProcmgrCtx {
        self_aspace: startup.self_aspace,
        self_cspace: startup.self_cspace,
        self_endpoint: boot.service_ep,
        log_ep: boot.log_ep,
        registry_ep: boot.registry_ep,
        memmgr_ep: startup.memmgr_endpoint,
        deaths: Mutex::new(deaths),
        tables: process::Tables::new(),
        sched_baseline: startup.sched_control_cap,
        trust_store,
        cert_cache: Mutex::new(objsig::CertificateCache::new()),
        seal_cache: Mutex::new(SealCache::new()),
        client_waits: Mutex::new(ClientWaits::new()),
    }));

    // The memmgr record image objects are sealed on, before any create.
    image_cache::register_store(ctx.memmgr_ep, std::os::seraph::current_ipc_buf());
    // The thread that lets app bodies be retained, and releases them.
    retained::start();

    // procmgr's ProcessInfo names no procmgr endpoint, so its own spawned
    // threads send no `REGISTER_THREAD` and start without waiting on it
    // (runtime/ruststd/README.md § Thread registration).
    if !start_ending_threads(ctx)
    {
        std::os::seraph::log!(error: "a thread that ends processes not started");
        syscall::thread_exit();
    }
    if std::thread::Builder::new()
        .name("procmgr-reaper".into())
        .spawn(move || reap_loop(ctx))
        .is_err()
    {
        std::os::seraph::log!(error: "reaper thread not started");
        syscall::thread_exit();
    }

    // From here on procmgr's lines go through its log sender, so no request,
    // stop or teardown waits on logd, whose restart is made of all three. Not
    // earlier: each failure above ends procmgr with its line the last thing it
    // does, which a queue would lose (README.md § Log sender).
    std::os::seraph::log::send_from_thread();

    let pool = recv_pool::RecvPool::new(
        boot.service_ep,
        procmgr_labels::TABLE,
        recv_pool::log_recv_failure,
        move |req, buf, reply| {
            dispatch_ipc(req, buf.as_ptr(), ctx, reply);
        },
    );
    // The main thread is the last worker, so a failed spawn leaves at least
    // one serving.
    if let Err(e) = pool.spawn("procmgr-recv", RECV_WORKERS - 1)
    {
        std::os::seraph::log!(
            warn: "{} of {RECV_WORKERS} request workers started: {}",
            // `running` counts started workers, bounded by `RECV_WORKERS`.
            e.running.saturating_add(1),
            e.error
        );
    }
    pool.serve_on_current()
}

/// Start the thread that stops the marked processes, the thread that ends the
/// copies of retired threads' caps, and the threads that tear processes down
/// (`endings`). Returns `false` when either of the first two or every one of the
/// third could not start: no process would then end, or a debugged one's threads
/// would fill its registry for good. Fewer teardown threads
/// than `TEARDOWN_THREADS` tear processes down later, which a warning says.
fn start_ending_threads(ctx: &'static ProcmgrCtx) -> bool
{
    if std::thread::Builder::new()
        .name("procmgr-retire".into())
        .spawn(move || endings::retire_loop(&ctx.tables))
        .is_err()
    {
        return false;
    }
    if std::thread::Builder::new()
        .name("procmgr-stop".into())
        .spawn(move || endings::stop_loop(&ctx.tables))
        .is_err()
    {
        return false;
    }
    let wanted = process_table::teardowns::TEARDOWN_THREADS;
    let started = (0..wanted)
        .take_while(|_| {
            std::thread::Builder::new()
                .name("procmgr-teardown".into())
                .spawn(move || {
                    let ipc_buf = std::os::seraph::current_ipc_buf();
                    if ipc_buf.is_null()
                    {
                        std::os::seraph::log!(error: "teardown thread has no IPC buffer");
                        syscall::thread_exit();
                    }
                    endings::teardown_loop(ctx, ipc_buf)
                })
                .is_ok()
        })
        .count();
    if started < wanted
    {
        std::os::seraph::log!(warn: "{started} of {wanted} teardown threads started");
    }
    started > 0
}

/// Threads receiving on procmgr's service endpoint, the main thread among
/// them: a concurrency setting that bounds no capacity, since callers past it
/// queue on the endpoint. A create that waits on a slow file server, on
/// memmgr, or on the kernel holds one worker, and the others go on serving.
const RECV_WORKERS: usize = 4;

// The requests waiting on servers their senders chose leave one worker that
// never waits on such a server (`process_table::client_waits`).
const _: () = assert!(process_table::client_waits::WAITS_MAX == RECV_WORKERS - 1);

/// The reaper: wait on the death queues, and on every wake drain them, reap
/// each dead process, which marks it for the threads of `endings`, and make
/// the checks a death calls for ([`reap_checks`]). The only thread that waits on the death-only wait set.
fn reap_loop(ctx: &ProcmgrCtx) -> !
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    if ipc_buf.is_null()
    {
        std::os::seraph::log!(error: "reaper has no IPC buffer");
        syscall::thread_exit();
    }
    // A failing wait counts toward the guard's fatal streak. A wait the
    // replacement of the wait set cancels (`Interrupted`, or
    // `InvalidCapability` for a wait that began after the delete) counts
    // once, and the next pass reads the new set.
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    let mut batch: Vec<syscall::DeathEvent> = Vec::new();
    loop
    {
        // Read under the lock and waited on after it: a bind that grows the
        // death queues may replace the set meanwhile.
        let ws = lock(&ctx.deaths).ws_cap();
        if let Err(e) = syscall::wait_set_wait(ws)
        {
            guard.on_failure(e);
            continue;
        }
        guard.on_success();
        dispatch_death(ctx, ipc_buf, &mut batch);
        reap_checks(ctx);
    }
}

/// The checks a death calls for, which the reaper makes on every pass, a
/// worker before it serves each request, and a teardown thread after each
/// teardown, since a stop of a process posts no death to wake the reaper
/// (docs/process-lifecycle.md, `EXIT_KILLED`):
/// take the crash endpoint's receive side back from a crash
/// service that is gone, restore the crash bindings of every process
/// whose debugger is gone, and end the dump of every process that lives on
/// without its dumper or without the thread dumped
/// ([`job_control::check_dumps`]). It also reads the init reap's release probe
/// until the kernel has freed init's `CSpace` ([`init_reap::check_release`]).
fn reap_checks(ctx: &ProcmgrCtx)
{
    crash::check_registrant();
    // The guard drops at the end of the statement, so the log lines below
    // follow the lock's release.
    let restored = process::check_debuggers(&mut ctx.tables.lock().table);
    job_control::check_dumps(&ctx.tables);
    init_reap::check_release(ctx.memmgr_ep);
    for _ in 0..restored
    {
        std::os::seraph::log!("debugger gone; crash bindings restored");
    }
}

/// Lock `mutex`, taking a poisoned lock as it is: procmgr is built with
/// `panic = "abort"`, so no holder unwinds.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T>
{
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Microseconds since boot, the clock logd stamps its sender slots by, so a
/// process's span ([`process_table::ProcessEntry::created_us`]) compares
/// with the moment `QUERY_SENDER_IDENTITY` names; `None` when the kernel
/// does not answer.
pub(crate) fn uptime_us() -> Option<u64>
{
    syscall::system_info(syscall_abi::SystemInfoType::ElapsedUs as u64).ok()
}

/// Monotonic time since procmgr's start, in nanoseconds, for the
/// recent-exits retention window and the deadlines on file servers. Saturates
/// rather than wraps (a `u64` of nanoseconds covers about 584 years).
pub(crate) fn now_ns() -> u64
{
    u64::try_from(sleeps::clock_start().elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// `WaitSet` badge for procmgr's death event queues, all of them.
const WS_BADGE_DEATH: u64 = 1;

/// Pages requested from memmgr per spawned child for the child's Thread
/// retype slab: `SystemInfoType::ThreadRetypeBytes` in pages (guard page,
/// kernel stack, wrapper/TCB, extended-state save area, which the boot CPU sizes, and
/// with shadow stacks on a shadow-stack page), all consumed by the kernel. Queried once
/// and cached; `None` if the query fails, which fails the spawn.
pub(crate) fn thread_retype_pages() -> Option<u64>
{
    use std::sync::atomic::{AtomicU64, Ordering};
    static CACHED: AtomicU64 = AtomicU64::new(0);
    let cached = CACHED.load(Ordering::Relaxed);
    if cached != 0
    {
        return Some(cached);
    }
    let bytes = syscall::system_info(syscall_abi::SystemInfoType::ThreadRetypeBytes as u64).ok()?;
    let pages = bytes.div_ceil(syscall_abi::PAGE_SIZE);
    CACHED.store(pages, Ordering::Relaxed);
    Some(pages)
}

/// Pages requested from memmgr for the child's `AddressSpace` retype slab.
/// Every page reaches the kernel: page 0 holds the wrapper, page 1 the
/// root PT, and the remaining 46 form the initial PT growth pool.
///
/// Sized to cover the typical small-process mapping pattern: 3-6 LOAD
/// segments + stack + IPC buffer + TLS + `ProcessInfo` memory cap. Each
/// distinct user VA region whose PT entry isn't already populated
/// consumes up to 3 intermediate PT pages (PDPT/PD/PT on x86-64; 4, with a
/// shared PML4, under 5-level paging), and ASLR (#39) spreads the four
/// bootstrap surfaces across distinct 64 GiB window strides — one shared
/// PDPT plus up to 3 pages per surface (~13 pooled pages) where the
/// pre-ASLR clustered layout shared one PDPT/PD/PT triple. Larger
/// processes refill by `pool_donate`.
pub(crate) const ASPACE_RETYPE_PAGES: u64 = 48;

/// Pages requested from memmgr for the child's `CSpace` retype slab.
/// Each slot page holds `L2_SIZE` capability slots (currently 56 slots
/// × 72 B = 4032 B/page); the kernel reserves the slab's page 0 as the
/// wrapper page.
///
/// Seeded for the expected startup population of a spawned child
/// (bootstrap caps plus working headroom); a child that outgrows the
/// pool sees the refillable `OutOfMemory` and self-funds via
/// `pool_donate`. All 8 pages reach the kernel: page 0 is the wrapper, one
/// holds the bodies of the child's own derivations, its `SchedControl` band
/// (`process::populate_child_info`) the first of them, and the 6 slot pages give
/// 6 × 56 − 1 = 335 usable slots.
pub(crate) const CSPACE_RETYPE_PAGES: u64 = 8;

/// Register a new child with memmgr as `budget` says
/// (`memmgr_labels::REGISTER_PROCESS`: its class and reserve membership in
/// the flags in `data[0]`, its budget node's parent in `data[1]`, and its max
/// in `data[2]` with `REGISTER_MAX`, `REGISTER_NODE_HANDLE` for a creator that
/// asked for the child's node handle, and `REGISTER_CHARGE_NODE` with the
/// handle in `caps[0]` for one that charges the child to a node handle, which
/// the call moves to memmgr or this function deletes). On success returns the registration:
/// the SEND cap slot, the child's memmgr badge, the max the node took after
/// memmgr's clamp, and the node handle when asked for. On any failure (memmgr unwired, IPC error, a refused
/// parent, OOM) returns [`process::MemmgrRegistration::NONE`], carrying memmgr's
/// error code when memmgr refused the call.
///
/// The cap slot lands in procmgr's `CSpace`; procmgr both:
///  * uses it for every per-child memory-cap allocation (so memmgr accounts
///    them to the child's record from the moment they leave the pool); and
///  * copies it into the child's `ProcessInfo.memmgr_endpoint_cap` so the
///    child's std heap-bootstrap can call `REQUEST_MEMORY_CAPS` on it.
///
/// The badge is opaque to procmgr, apart from the phys-class bit
/// `process_table::Creator::phys_class` reads. It is sent back in the
/// `PROCESS_DIED` payload at child teardown so memmgr can reclaim the
/// right record, and as the parent of the child's own children's nodes.
#[expect(
    clippy::not_unsafe_ptr_arg_deref,
    reason = "procmgr is a binary, not a library, and every caller passes its thread's registered \
              IPC buffer page as `ipc_buf`"
)]
pub fn register_with_memmgr(
    memmgr_ep: u64,
    budget: &process_table::ChildBudget,
    ipc_buf: *mut u64,
) -> process::MemmgrRegistration
{
    if memmgr_ep == 0
    {
        if budget.charge != 0
        {
            let _ = syscall::cap_delete(budget.charge);
        }
        return process::MemmgrRegistration::NONE;
    }
    let mut msg = IpcMessage::builder(memmgr_labels::REGISTER_PROCESS)
        .word(0, budget.register_flags())
        .word(1, budget.parent)
        .word(2, budget.max.unwrap_or(0));
    if budget.charge != 0
    {
        msg = msg.cap(budget.charge);
    }
    let msg = msg.build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(memmgr_ep, &msg, ipc_buf) };
    let refusal = match &reply
    {
        Ok(reply) if reply.label == memmgr_errors::SUCCESS => None,
        Ok(reply) => Some(reply.label),
        Err(_) => Some(0),
    };
    if let Some(label) = refusal
    {
        // The charge node's handle is still procmgr's when the call did not
        // transfer it; deleting a moved slot is harmless.
        if budget.charge != 0
        {
            let _ = syscall::cap_delete(budget.charge);
        }
        if label != 0
        {
            std::os::seraph::log!(warn: "memmgr refused the child's registration: label={label:#x}");
        }
        return process::MemmgrRegistration {
            refusal: label,
            ..process::MemmgrRegistration::NONE
        };
    }
    let Ok(reply) = reply
    else
    {
        return process::MemmgrRegistration::NONE;
    };
    // With `REGISTER_NODE_HANDLE` the node handle is the second cap; a cap
    // past what was asked for is deleted.
    let node_handle = reply.caps().get(1).copied().unwrap_or(0);
    let node_handle = if budget.node_handle
    {
        node_handle
    }
    else
    {
        if node_handle != 0
        {
            let _ = syscall::cap_delete(node_handle);
        }
        0
    };
    process::MemmgrRegistration {
        cap: reply.caps().first().copied().unwrap_or(0),
        badge: reply.word(0),
        max: reply.word(1),
        node_handle,
        refusal: 0,
    }
}

/// Allocate exactly one page from memmgr. Returns the cap slot of the
/// (single-page) Memory cap in procmgr's `CSpace`. Caller is responsible for
/// `mem_map`-ping it where appropriate.
///
/// Memory caps allocated against `child_send_cap` are accounted to that child's
/// memmgr record and reclaimed on `PROCESS_DIED`. Memory caps allocated against
/// procmgr's own `pi.memmgr_endpoint_cap` are accounted to procmgr.
///
/// # Errors
/// `LIMIT` when memmgr refuses the page for the max of the account's budget
/// node or of an ancestor ([`process_table::memmgr_refusal`]), and
/// `OUT_OF_MEMORY` on any other failure (memmgr unwired, its other refusals,
/// a failed call, a malformed reply).
#[expect(
    clippy::not_unsafe_ptr_arg_deref,
    reason = "procmgr is a binary, not a library, and every caller passes its thread's registered \
              IPC buffer page as `ipc_buf`"
)]
pub fn memmgr_alloc_page(memmgr_send: u64, ipc_buf: *mut u64) -> Result<u64, u64>
{
    if memmgr_send == 0
    {
        std::os::seraph::log!(warn: "page alloc: no memmgr endpoint");
        return Err(procmgr_errors::OUT_OF_MEMORY);
    }
    let msg = IpcMessage::builder(memmgr_labels::REQUEST_MEMORY_CAPS)
        .word(0, 1)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let reply = match unsafe { ipc::ipc_call(memmgr_send, &msg, ipc_buf) }
    {
        Ok(r) => r,
        Err(e) =>
        {
            std::os::seraph::log!(warn: "page alloc: memmgr call failed: err={e}");
            return Err(procmgr_errors::OUT_OF_MEMORY);
        }
    };
    if reply.label != memmgr_errors::SUCCESS
    {
        std::os::seraph::log!(
            warn: "page alloc refused: label={:#x} pool_total={} pool_runs={} pool_max={}",
            reply.label,
            reply.word(0),
            reply.word(1),
            reply.word(2)
        );
        return Err(process_table::memmgr_refusal(reply.label));
    }
    if reply.word(0) != 1
    {
        std::os::seraph::log!(
            warn: "page alloc: malformed memmgr reply: count={} caps={}",
            reply.word(0),
            reply.caps().len()
        );
        release_grant(memmgr_send, &reply, ipc_buf);
        return Err(procmgr_errors::OUT_OF_MEMORY);
    }
    reply
        .caps()
        .first()
        .copied()
        .ok_or(procmgr_errors::OUT_OF_MEMORY)
}

/// Allocate exactly `pages` contiguous pages from `memmgr_send` as a
/// single Memory cap. Returns the cap slot in procmgr's `CSpace`.
///
/// Used to back kernel-object retypes whose source Memory cap must be
/// contiguous (e.g. `Thread`, `AddressSpace`, `CSpace`); as
/// [`memmgr_alloc_contig_grant`], without the region id.
///
/// # Errors
/// [`memmgr_alloc_contig_grant`]'s.
pub fn memmgr_alloc_pages_contig(
    memmgr_send: u64,
    pages: u64,
    ipc_buf: *mut u64,
) -> Result<u64, u64>
{
    memmgr_alloc_contig_grant(memmgr_send, pages, ipc_buf).map(|(cap, _)| cap)
}

/// Allocate exactly `pages` contiguous pages from `memmgr_send` as a
/// single Memory cap. Returns the cap slot in procmgr's `CSpace` and the
/// grant's region id, which names the run to `RELEASE_MEMORY_CAPS`.
///
/// The request sets `REQUIRE_CONTIGUOUS`, so memmgr answers with one cap of
/// exactly `pages` pages or an error. A reply of any other shape is refused,
/// and every cap it carried is returned to memmgr's pool ([`release_grant`])
/// rather than left billed to the account behind `memmgr_send`.
///
/// # Errors
/// `LIMIT` when memmgr refuses the pages for the max of the account's budget
/// node or of an ancestor ([`process_table::memmgr_refusal`]), and
/// `OUT_OF_MEMORY` on any other failure (memmgr unwired, its other refusals,
/// a failed call, a malformed reply).
#[expect(
    clippy::not_unsafe_ptr_arg_deref,
    reason = "procmgr is a binary, not a library, and every caller passes its thread's registered \
              IPC buffer page as `ipc_buf`"
)]
pub fn memmgr_alloc_contig_grant(
    memmgr_send: u64,
    pages: u64,
    ipc_buf: *mut u64,
) -> Result<(u64, u64), u64>
{
    let oom = procmgr_errors::OUT_OF_MEMORY;
    if memmgr_send == 0 || pages == 0 || pages > u64::from(u32::MAX)
    {
        return Err(oom);
    }
    let flags = u64::from(memmgr_labels::REQUIRE_CONTIGUOUS) << 32;
    let msg = IpcMessage::builder(memmgr_labels::REQUEST_MEMORY_CAPS)
        .word(0, pages | flags)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(memmgr_send, &msg, ipc_buf) }.map_err(|_| oom)?;
    if reply.label != memmgr_errors::SUCCESS
    {
        release_caps(reply.caps());
        return Err(process_table::memmgr_refusal(reply.label));
    }
    let caps = reply.caps();
    if let Some((_, &[region_id])) = ipc::memmgr_grant_layout(&reply)
        && let Some(&first_cap) = caps.first()
        && syscall::cap_info(first_cap, syscall_abi::CAP_INFO_MEMORY_SIZE)
            .is_ok_and(|size| pages.checked_mul(4096) == Some(size))
    {
        return Ok((first_cap, region_id));
    }
    release_grant(memmgr_send, &reply, ipc_buf);
    Err(oom)
}

/// Return every cap of a `REQUEST_MEMORY_CAPS` success reply procmgr does not
/// keep: delete procmgr's slots and name each run to memmgr by its region id
/// (`RELEASE_MEMORY_CAPS`), so the pages go back to the pool instead of
/// staying billed until the account's `PROCESS_DIED`. A reply whose layout
/// does not decode names no id; its slots are deleted only.
#[expect(
    clippy::not_unsafe_ptr_arg_deref,
    reason = "procmgr is a binary, not a library, and every caller passes its thread's registered \
              IPC buffer page as `ipc_buf`"
)]
pub fn release_grant(memmgr_send: u64, reply: &IpcMessage, ipc_buf: *mut u64)
{
    release_caps(reply.caps());
    let Some((_, region_ids)) = ipc::memmgr_grant_layout(reply)
    else
    {
        return;
    };
    let mut msg =
        IpcMessage::builder(memmgr_labels::RELEASE_MEMORY_CAPS).word(0, region_ids.len() as u64);
    for (i, &id) in region_ids.iter().enumerate()
    {
        // `i` indexes `region_ids`, so it is below the slice length.
        msg = msg.word(i.saturating_add(1), id);
    }
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let _ = unsafe { ipc::ipc_call(memmgr_send, &msg.build(), ipc_buf) };
}

/// Delete procmgr's cap `cap` of the run `region`, granted on the account
/// `memmgr`, and return the run to it (`RELEASE_MEMORY_CAPS`).
fn release_region(memmgr: u64, cap: u64, region: u64, ipc_buf: *mut u64)
{
    let _ = syscall::cap_delete(cap);
    let msg = IpcMessage::builder(memmgr_labels::RELEASE_MEMORY_CAPS)
        .word(0, 1)
        .word(1, region)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let _ = unsafe { ipc::ipc_call(memmgr, &msg, ipc_buf) };
}

/// General-allocation headroom of procmgr's `CSpace` below which it tops the
/// pool up. procmgr holds several caps per live child, so a burst of spawns
/// draws slots quickly; the mark leaves room for a full spawn even if the
/// top-up itself fails once.
const CSPACE_LOW_WATER: u64 = 256;

/// Headroom a top-up funds: about 18 slot pages.
const CSPACE_TOPUP_SLOTS: u64 = 1024;

/// procmgr's own `CSpace` held above [`CSPACE_LOW_WATER`] general slots
/// (services/procmgr/README.md § `CSpace` headroom).
static HEADROOM: std::os::seraph::CSpaceHeadroom =
    std::os::seraph::CSpaceHeadroom::new(CSPACE_LOW_WATER, CSPACE_TOPUP_SLOTS);

/// Keep procmgr's own `CSpace` above [`CSPACE_LOW_WATER`] general slots.
/// Each request runs it before it is served, and a segment load before each
/// few pages of the segment (`loader::load_elf_segment_into_child`); a worker
/// that finds another topping up goes on, since the low-water mark leaves room for every
/// worker's request. A failed top-up is retried on the next request, and the
/// log names only the first failure of a streak.
///
/// Returns [`process_table::Headroom::Short`] when the `CSpace` was short of
/// the mark and its top-up was refused. A request that would keep
/// capabilities in procmgr's `CSpace` in a number that grows with requests
/// is then refused: a create before it is served
/// ([`process_table::headroom_refusal`]), a thread registration at its
/// reservation (`process::register_thread`), so the slots left, and the IPC
/// receive reserve the next top-up's reply needs, are not taken.
fn hold_cspace_headroom(self_cspace: u64) -> process_table::Headroom
{
    let held = HEADROOM.hold(self_cspace);
    if HEADROOM.failure_to_report()
    {
        std::os::seraph::log!(warn: "CSpace headroom top-up failed");
    }
    if held
    {
        process_table::Headroom::Held
    }
    else
    {
        process_table::Headroom::Short
    }
}

/// Serve one request a worker received on the service endpoint, on that
/// worker's IPC buffer `ipc_buf`. The worker's request gate
/// (`procmgr_labels::TABLE`) admitted it, so an arm runs only for a label its
/// table serves on the request's badge, with the rights and the word and cap
/// counts of its row. Each arm takes the table lock only for its own reads and
/// writes of the table, and makes its IPC calls with no lock held
/// (services/procmgr/README.md § Concurrency).
#[expect(
    clippy::too_many_lines,
    reason = "one match arm per procmgr label, each a few lines that hand the request to its \
              handler; splitting the match would scatter the dispatch table"
)]
fn dispatch_ipc(
    admitted: &Admitted<'_, ProcmgrOp>,
    ipc_buf: *mut u64,
    ctx: &ProcmgrCtx,
    reply: &mut Reply,
)
{
    let headroom = hold_cspace_headroom(ctx.self_cspace);
    // A debugger's or a dumper's watch that is a thread other than its
    // process's main thread posts no death when it exits, and a crash
    // service's death may not have reached the reaper yet, so every request
    // makes the checks before it is served, as the reaper does on a death.
    reap_checks(ctx);
    let req = Request::new(admitted);
    if headroom == process_table::Headroom::Short
        && let Some(code) = process_table::headroom_refusal(req.op())
    {
        release_caps(req.caps());
        reply.set_status(code);
        return;
    }
    let req = match trust::serve_tree_creator(req, ctx)
    {
        Ok(req) => req,
        Err(code) =>
        {
            release_caps(req.caps());
            reply.set_status(code);
            return;
        }
    };
    let req = &req;

    // Every cap a request transfers has already moved into procmgr's
    // CSpace. Each arm keeps or releases every one of them, on a reject arm
    // too, so no request grows procmgr's CSpace
    // (`services/procmgr/docs/ipc-interface.md` § Capability Transfer).
    match req.op()
    {
        ProcmgrOp::CreateProcess => handle_create(req, ipc_buf, ctx, ObjectSource::Module, reply),
        ProcmgrOp::CreateFromFile => handle_create(req, ipc_buf, ctx, ObjectSource::File, reply),
        ProcmgrOp::CreateFromApp => app_create::handle_create_from_app(req, ipc_buf, ctx, reply),
        ProcmgrOp::CreateUnsealed => unsealed::handle_create_unsealed(req, ipc_buf, ctx, reply),

        ProcmgrOp::StartProcess =>
        {
            let status = match procmgr_labels::start_numbers(req.words())
            {
                Ok(numbers) => start_in_job(req.badge(), numbers, ctx),
                Err(code) => code,
            };
            reply.set_status(status);
        }

        ProcmgrOp::DestroyProcess =>
        {
            // The badge identifies which process to destroy, with
            // every process below it. The reply says that it is stopped;
            // the teardown may still run. On a handle naming a job, every
            // process of the job is destroyed (`endings::destroy_job`).
            destroy_named(req, ctx);
            reply.set_status(procmgr_errors::SUCCESS);
        }

        ProcmgrOp::DestroyChild =>
        {
            // The badge names the parent, `data[0]` the child.
            let destroyed = endings::destroy_child(req.badge(), req.word(0), &ctx.tables);
            reply.set_status(
                if destroyed
                {
                    procmgr_errors::SUCCESS
                }
                else
                {
                    procmgr_errors::INVALID_BADGE
                },
            );
        }

        ProcmgrOp::Narrow => handle_narrow(req, ctx, reply),

        // The kernel call of these three waits on no lock
        // (`job_control::transition`); a `STOP_SELF`'s reply reaches its
        // sender after a `CONTINUE`.
        ProcmgrOp::Stop =>
        {
            let event = HoldEvent::Stop(StopCause::Requested);
            reply.set_status(stop_or_continue(req, event, JobVerbKind::Stop, ctx));
        }
        ProcmgrOp::Continue =>
        {
            let verb = JobVerbKind::Continue;
            reply.set_status(stop_or_continue(req, HoldEvent::Continue, verb, ctx));
        }
        ProcmgrOp::StopSelf =>
        {
            let event = HoldEvent::Stop(StopCause::OwnRequest);
            let code = job_control::handle_stop_or_continue(&ctx.tables, req.badge(), event);
            reply.set_status(code);
        }

        ProcmgrOp::Observe =>
        {
            let job = named_job(req, ctx);
            reply.set_status(job_control::handle_observe(req, job, &ctx.tables));
        }
        ProcmgrOp::Interrupt => serve_interrupt(req, ctx, reply),
        ProcmgrOp::TakeEvents => serve_take_events(req, ctx, reply),
        // The sender is stopped by the reply, which then reaches no caller.
        ProcmgrOp::ExitAs =>
        {
            reply.set_status(job_control::handle_exit_as(req, &ctx.tables));
        }
        ProcmgrOp::ListChildren => handle_list_children(req, ipc_buf, ctx, reply),

        // A registration makes no syscall; it runs under the table lock.
        ProcmgrOp::RegisterEndQueue =>
        {
            handle_register_end_queue(req, &mut ctx.tables.lock().table, reply);
        }

        ProcmgrOp::ReleaseHold =>
        {
            // The badge is the ended child's, which the release token it
            // came on names.
            let released = endings::release_hold(req.badge(), &ctx.tables);
            reply.set_status(
                if released
                {
                    procmgr_errors::SUCCESS
                }
                else
                {
                    procmgr_errors::INVALID_BADGE
                },
            );
        }

        ProcmgrOp::QueryProcess =>
        {
            // Reply data:
            //   word 0 = state code (see `procmgr_process_state`)
            //   word 1 = exit_reason (only meaningful for `EXITED`)
            let (state, exit_reason) = resolve_query_state(req.badge(), &mut ctx.tables.lock());
            let msg = IpcMessage::builder(procmgr_errors::SUCCESS)
                .word(0, state)
                .word(1, exit_reason)
                .build();
            reply.set(msg);
        }

        // A bind makes syscalls only, under the table lock.
        ProcmgrOp::BindDeathObserver =>
        {
            handle_bind_death_observer(req, &ctx.tables.lock().table, reply);
        }

        ProcmgrOp::ReadVerified => handle_read_verified(req, ipc_buf, ctx, reply),
        ProcmgrOp::ReadAppFile => app_read::handle_read_app_file(req, ipc_buf, ctx, reply),

        ProcmgrOp::OpenIndex => trust::handle_open_index(req, ipc_buf, ctx, reply),
        ProcmgrOp::ReadMember => trust::handle_read_member(req, ipc_buf, ctx, reply),
        ProcmgrOp::ReadIndex => trust::handle_read_index(req, ipc_buf, ctx, reply),
        ProcmgrOp::TrustExtend => trust::handle_trust_extend(req, ipc_buf, ctx, reply),
        // The badge names the record of the index or of the tree creator.
        ProcmgrOp::CloseIndex => trust::handle_close_index(req.badge(), ipc_buf, ctx, reply),
        ProcmgrOp::ReleaseTreeCreator =>
        {
            trust::handle_release_tree_creator(req.badge(), ipc_buf, ctx, reply);
        }

        ProcmgrOp::MintViewInstaller => view_install::handle_mint_view_installer(req, ctx, reply),
        ProcmgrOp::InstallView => view_install::handle_install_view(req, ctx, reply),

        ProcmgrOp::ConfigureTree => job_tree::handle_configure_tree(req, ctx, reply),
        ProcmgrOp::ListJobs => job_tree::handle_list_jobs(req, ipc_buf, ctx, reply),
        ProcmgrOp::DestroyJob => job_tree::handle_destroy_job(req, ctx, reply),

        ProcmgrOp::QueryIdentity => app_create::handle_query_identity(req, ipc_buf, ctx, reply),
        ProcmgrOp::QueryRoot => app_create::handle_query_root(req, ipc_buf, ctx, reply),
        ProcmgrOp::QuerySenderIdentity =>
        {
            app_create::handle_query_sender_identity(req, ctx, reply);
        }

        ProcmgrOp::Snapshot => handle_snapshot(req, ipc_buf, ctx, reply),
        ProcmgrOp::Quiesce => handle_quiesce(req, ipc_buf, ctx, reply),
        ProcmgrOp::Checkpoint => handle_checkpoint(req, ipc_buf, ctx, reply),

        // Each maps the child's ProcessInfo page and copies caps into its
        // CSpace: syscalls, and a failed copy's log line, under the table
        // lock (services/procmgr/README.md § Concurrency).
        ProcmgrOp::ConfigurePipe =>
        {
            handle_configure_pipe(req, ctx.self_aspace, &mut ctx.tables.lock().table, reply);
        }
        ProcmgrOp::ConfigureCreator =>
        {
            handle_configure_creator(req, ctx.self_aspace, &mut ctx.tables.lock().table, reply);
        }
        ProcmgrOp::ConfigureNamespace =>
        {
            handle_configure_namespace(req, &mut ctx.tables.lock().table, reply);
        }

        ProcmgrOp::RegisterDeathEq => handle_register_death_eq(req, reply),
        ProcmgrOp::QueryLiveProcesses =>
        {
            handle_query_live_processes(req, &ctx.tables.lock().table, reply);
        }

        ProcmgrOp::RegisterInitTeardown =>
        {
            init_reap::handle_register(req, ipc_buf, ctx.self_endpoint, &ctx.deaths, reply);
        }
        ProcmgrOp::InitTeardownDone => init_reap::handle_done(req, reply),
        ProcmgrOp::QueryInitReap => init_reap::handle_query(reply),

        // It waits for the crash decliner to park, with no lock held.
        ProcmgrOp::RegisterCrashService =>
        {
            handle_register_crash_service(req, ctx, ipc_buf, reply);
        }
        ProcmgrOp::CrashReporter => handle_crash_reporter(req, ctx, reply),
        ProcmgrOp::HoldFaulted =>
        {
            reply.set_status(job_control::handle_hold_faulted(req, &ctx.tables));
        }

        // These call memmgr outside the table lock.
        ProcmgrOp::MakeResident =>
        {
            handle_make_resident(req, ipc_buf, &ctx.tables, ctx.memmgr_ep, reply);
        }
        ProcmgrOp::MakePrivate =>
        {
            handle_make_private(req, ipc_buf, &ctx.tables, ctx.memmgr_ep, reply);
        }
        ProcmgrOp::QueryResidency =>
        {
            handle_query_residency(req, ipc_buf, &ctx.tables, ctx.memmgr_ep, reply);
        }
        ProcmgrOp::DeclareNoDebug =>
        {
            // A process of a tree marked no-opt-out declares nothing; the
            // mark never changes once the process starts, so the check holds
            // after the lock.
            let allowed = ctx.tables.lock().table.opt_out(req.badge());
            match allowed
            {
                Ok(()) =>
                {
                    handle_declare_no_debug(
                        req.badge(),
                        ipc_buf,
                        &ctx.tables,
                        ctx.memmgr_ep,
                        reply,
                    );
                }
                Err(code) => reply.set_status(code),
            }
        }

        // These are served under the table lock: each makes syscalls
        // (`ATTACH_PROCESS`'s reply among them), and a failed rebind's log
        // line (services/procmgr/README.md § Concurrency).
        ProcmgrOp::AttachProcess =>
        {
            handle_attach_process(req, ipc_buf, &ctx.tables, ctx.self_endpoint, reply);
        }
        ProcmgrOp::ListProcesses => handle_list_processes(req, &ctx.tables.lock().table, reply),
        ProcmgrOp::DetachProcess => handle_detach_process(req, &mut ctx.tables.lock().table, reply),
        ProcmgrOp::RegisterThread =>
        {
            handle_register_thread(req, ctx, headroom, ipc_buf, reply);
        }
        ProcmgrOp::DeclareNoCore =>
        {
            // The mark is read by `ATTACH_PROCESS` alone
            // (`services/procmgr/docs/ipc-interface.md` § `DECLARE_NO_CORE`).
            let table = &mut ctx.tables.lock().table;
            let code = match table.opt_out(req.badge())
            {
                Err(code) => code,
                Ok(()) if table.declare_no_core(req.badge()) => procmgr_errors::SUCCESS,
                Ok(()) => procmgr_errors::INVALID_BADGE,
            };
            reply.set_status(code);
        }
    }
}

/// Delete each nonzero slot in `caps` from procmgr's `CSpace`: the caps a
/// request transferred that its wire layout does not name, or every cap of a
/// refused request.
pub(crate) fn release_caps(caps: &[u64])
{
    for &slot in caps
    {
        if slot != 0
        {
            let _ = syscall::cap_delete(slot);
        }
    }
}

/// Handle `REGISTER_DEATH_EQ` — store the caller's `EventQueue` cap as
/// logd's death queue, to which every later teardown posts the dead
/// process's death entry (`process::forward_death_to_logd`).
///
/// Wire format:
/// * a client badge carrying `procmgr_labels::DEATH_EQ_AUTHORITY`
///   (who holds it is in `services/procmgr/docs/ipc-interface.md`
///   § `REGISTER_DEATH_EQ`).
/// * `caps[0]` = `EventQueue` cap with POST right.
///
/// Reply: `procmgr_errors::SUCCESS` once stored, in place of the queue a
/// previous registration stored, whose cap is deleted
/// (`process::install_logd_death_eq`); `INVALID_ARGUMENT` for a null
/// `caps[0]`.
///
/// It writes no log line: the registering logd waits on this reply before its
/// owner thread takes the log endpoint.
fn handle_register_death_eq(req: &Request<'_>, reply: &mut Reply)
{
    let logd_eq = req.cap(0);
    if logd_eq == 0
    {
        reply.set_status(procmgr_errors::INVALID_ARGUMENT);
        return;
    }
    // Every teardown from here on forwards its death to the new queue. The
    // replaced cap, the previous logd instance's, is no longer posted to.
    let replaced = process::install_logd_death_eq(logd_eq);
    if replaced != 0
    {
        let _ = syscall::cap_delete(replaced);
    }
    reply.set_status(procmgr_errors::SUCCESS);
}

/// Handle `REGISTER_THREAD` — keep the sending thread's cap in its process's
/// registry (`process::register_thread`;
/// `services/procmgr/docs/ipc-interface.md` § `REGISTER_THREAD`). The cap of
/// a refused request is deleted. Under
/// [`process_table::Headroom::Short`] the registration is refused
/// `OUT_OF_MEMORY` at its reservation.
///
/// Served under the table lock, apart from the page a registry that holds all
/// its pages cover asks the sender's account for: the memmgr call runs off the
/// lock, and the registration is then made again with its answer. A page
/// another thread of the process made needless meanwhile goes back.
fn handle_register_thread(
    req: &Request<'_>,
    ctx: &ProcmgrCtx,
    headroom: process_table::Headroom,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    use process::Unregistered;
    use process_table::PageOffer;

    let thread = req.cap(0);
    let register = |offer: &mut PageOffer| {
        process::register_thread(req.badge(), thread, &ctx.tables, headroom, offer)
    };
    let mut made = register(&mut PageOffer::Unasked);
    if matches!(made, Err(Unregistered::Unpaid))
    {
        let page = sender_account(req.badge(), ctx, |_| true).and_then(|(account, _)| {
            let (cap, region) = memmgr_alloc_contig_grant(account.cap(), 1, ipc_buf)?;
            Ok((account, cap, region))
        });
        let mut offer = match &page
        {
            Ok((_, cap, _)) => PageOffer::Page(*cap),
            Err(code) => PageOffer::Refused(*code),
        };
        made = register(&mut offer);
        if let (Ok((account, _, region)), PageOffer::Page(cap)) = (&page, offer)
        {
            release_region(account.cap(), cap, *region, ipc_buf);
        }
    }
    let code = match made
    {
        Ok(()) => procmgr_errors::SUCCESS,
        // An answered registration is never unpaid.
        Err(Unregistered::Unpaid) => procmgr_errors::OUT_OF_MEMORY,
        Err(Unregistered::Refused(code)) => code,
    };
    if code != procmgr_errors::SUCCESS
    {
        release_caps(&[thread]);
    }
    reply.set_status(code);
}

/// Handle `REGISTER_CRASH_SERVICE` — hand the crash endpoint's receive side
/// to the caller (`services/procmgr/docs/ipc-interface.md`
/// § `REGISTER_CRASH_SERVICE`).
///
/// Wire format: the caller's badge carries `procmgr_labels::DEBUG_AUTHORITY`;
/// `caps[0]` is a copy of the service's own procmgr cap, which names its
/// process ([`crash_service_thread`]). Reply: `SUCCESS` with a `RECV` cap on
/// the crash endpoint; `INVALID_ARGUMENT` for a cap that is not on procmgr's
/// endpoint, or with no crash endpoint; `INVALID_BADGE` when it names no
/// live process; `CRASH_SERVICE_PRESENT` while a registered service lives,
/// another registration is being made, or the last service's capabilities are
/// not released within the wait for it; `OUT_OF_MEMORY` when a cap cannot be
/// derived. `caps[0]` is deleted whatever the outcome. The reply is sent
/// before the registration's log line, alone from the worker's slot
/// ([`reply_now`]), and one that does not reach the caller undoes the
/// registration.
fn handle_register_crash_service(
    req: &Request<'_>,
    ctx: &ProcmgrCtx,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    let service = process::CapGuard::new(req.cap(0));
    let thread = crash_service_thread(ctx, service.cap());
    drop(service);
    let thread = match thread
    {
        Ok(thread) => thread,
        Err(code) =>
        {
            reply.set_status(code);
            return;
        }
    };
    match crash::register(thread)
    {
        Ok(registered) =>
        {
            let answer = IpcMessage::builder(procmgr_errors::SUCCESS)
                .cap(registered.recv)
                .build();
            if !reply_now(reply, &answer, ctx.self_endpoint, ipc_buf)
            {
                // The caller holds no RECV cap, so the registration is
                // undone and the decliner receives again.
                let _ = syscall::cap_delete(registered.recv);
                crash::unregister(&registered);
                std::os::seraph::log!(warn: "crash service reply undeliverable");
                return;
            }
            std::os::seraph::log!("crash service registered");
        }
        Err(refusal) =>
        {
            let code = match refusal
            {
                crash::RegisterRefusal::NoEndpoint => procmgr_errors::INVALID_ARGUMENT,
                crash::RegisterRefusal::Ended => procmgr_errors::INVALID_BADGE,
                crash::RegisterRefusal::Present => procmgr_errors::CRASH_SERVICE_PRESENT,
                crash::RegisterRefusal::OutOfSlots => procmgr_errors::OUT_OF_MEMORY,
            };
            reply.set_status(code);
        }
    }
}

/// An observe cap of the main thread of the process `service` names, a copy
/// of that process's own cap on procmgr's endpoint, derived from the cap
/// procmgr holds of it: the teardown of the process revokes it.
///
/// # Errors
/// The reply code: `INVALID_ARGUMENT` for a cap that is not on procmgr's
/// endpoint, `INVALID_BADGE` when its badge is no live process's, and
/// `OUT_OF_MEMORY` when the derive fails.
fn crash_service_thread(ctx: &ProcmgrCtx, service: u64) -> Result<process::CapGuard, u64>
{
    let badge = view_install::handle_badge(ctx, service).ok_or(procmgr_errors::INVALID_ARGUMENT)?;
    let derived = {
        let tables = ctx.tables.lock();
        tables
            .table
            .find_by_badge(badge.raw())
            .map(|entry| syscall::cap_derive(entry.thread_cap, syscall_abi::RIGHTS_THREAD_OBSERVE))
    };
    derived
        .ok_or(procmgr_errors::INVALID_BADGE)?
        .map(process::CapGuard::new)
        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)
}

/// Handle `ATTACH_PROCESS` — reply with the Thread caps procmgr holds for a
/// process, from the index the request names, and where its image lies
/// (`services/procmgr/docs/ipc-interface.md` § `ATTACH_PROCESS`).
///
/// The list is the main thread at index 0, then each registered thread in
/// registration order, those that are gone swept out first, so no exited
/// thread is listed. The request's badge may be a thread crash badge, which
/// names its process and, in the reply's named-thread word, that thread.
/// `caps[0]`, when the request carries one, is the debugger watch: an attach
/// that succeeds keeps it as the target's, from before its reply is sent
/// (`process::watch_debugger`), and every other deletes it. A request that
/// carries one is refused while a dump holds the process
/// (`ProcessEntry::takes_debugger`).
/// The reply goes under the table lock, alone from the worker's slot
/// ([`reply_now`]), since what follows it reads whether it was delivered.
fn handle_attach_process(
    req: &Request<'_>,
    ipc_buf: *mut u64,
    tables: &process::Tables,
    service_ep: u64,
    reply: &mut Reply,
)
{
    let table = &mut tables.lock().table;
    let watch = req.cap(0);
    let asked = procmgr_labels::AttachRequest::decode(req.message());
    let (entry, named) = match process_table::attach_target(table, asked.target)
    {
        Ok(found) => found,
        Err(refusal) =>
        {
            release_caps(&[watch]);
            reply.set_status(refusal.code());
            return;
        }
    };
    if watch != 0 && !entry.takes_debugger()
    {
        release_caps(&[watch]);
        reply.set_status(procmgr_errors::SPACE_HELD);
        return;
    }
    let mut page = Err(PageFailed::Gone);
    for _ in 0..ATTACH_PAGE_TRIES
    {
        process::sweep_registry(tables, entry);
        page = derive_attach_page(entry, asked.first);
        if !matches!(page, Err(PageFailed::Gone))
        {
            break;
        }
    }
    let Ok((derived, n)) = page
    else
    {
        release_caps(&[watch]);
        reply.set_status(procmgr_errors::OUT_OF_MEMORY);
        return;
    };
    let answer = attach_reply(
        entry,
        named.index_in(entry),
        derived.get(..n).unwrap_or_default(),
    );
    let send = || reply_now(reply, &answer, service_ep, ipc_buf);
    if !process::watch_debugger(entry, watch, send)
    {
        // The caller holds none of the caps, so the attach did not succeed,
        // and its watch is not kept.
        release_caps(derived.get(..n).unwrap_or_default());
    }
}

/// The `ATTACH_PROCESS` reply for `entry`: its thread count, image, badge,
/// the named thread's index `named`, its flags, and the thread caps
/// `caps`. Built apart from `handle_attach_process`, so the builder's
/// by-value steps do not share that function's stack frame.
#[inline(never)]
fn attach_reply(entry: &process::ProcessEntry, named: u64, caps: &[u64]) -> IpcMessage
{
    let mut reply = IpcMessage::builder(procmgr_errors::SUCCESS)
        .word(0, (entry.threads.len() as u64).saturating_add(1))
        .word(1, entry.image.load_bias)
        .word(2, entry.image.text_start)
        .word(3, entry.image.text_end)
        .word(4, entry.process_info_va)
        .word(procmgr_labels::ATTACH_WORD_PROCESS_BADGE, entry.badge())
        .word(procmgr_labels::ATTACH_WORD_NAMED_THREAD, named)
        .word(procmgr_labels::ATTACH_WORD_FLAGS, entry.attach_flags());
    for &cap in caps
    {
        reply = reply.cap(cap);
    }
    reply.build()
}

/// Handle `LIST_PROCESSES` — reply with one page of live processes, in
/// ascending badge order after the cursor the request names, each with its
/// name (`services/procmgr/docs/ipc-interface.md` § `LIST_PROCESSES`).
/// `INVALID_ARGUMENT` for a `data[0]` other than 0 or 1.
fn handle_list_processes(req: &Request<'_>, table: &process::ProcessTable, reply: &mut Reply)
{
    let Some(after) = procmgr_labels::list_after(req.message())
    else
    {
        reply.set_status(procmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let mut words = [0u64; syscall_abi::MSG_DATA_WORDS_MAX];
    let mut count = 0;
    for (badge, name) in table
        .listed_after(after)
        .take(procmgr_labels::LIST_PROCESSES_PAGE)
    {
        if procmgr_labels::pack_list_entry(&mut words, count, badge, name.as_bytes())
        {
            // `count` is below `LIST_PROCESSES_PAGE`, the number of entries taken.
            count = count.saturating_add(1);
        }
    }
    words[0] = count as u64;
    let used = count
        .saturating_mul(procmgr_labels::LIST_PROCESSES_WORDS_PER_ENTRY)
        .saturating_add(1);
    let mut msg = IpcMessage::builder(procmgr_errors::SUCCESS);
    // `pack_list_entry` counted only the entries it fitted, so `used` is within `words`.
    for (i, &w) in words.get(..used).unwrap_or_default().iter().enumerate()
    {
        msg = msg.word(i, w);
    }
    reply.set(msg.build());
}

/// Handle `DETACH_PROCESS` — bind the process `data[0]` names back to the
/// crash endpoint (`process::restore_crash_bindings`;
/// `services/procmgr/docs/ipc-interface.md` § `DETACH_PROCESS`).
fn handle_detach_process(req: &Request<'_>, table: &mut process::ProcessTable, reply: &mut Reply)
{
    let code = match process_table::detach_target(table, req.word(0))
    {
        Ok(entry) =>
        {
            let badge = entry.badge();
            process::restore_crash_bindings(table, badge);
            procmgr_errors::SUCCESS
        }
        Err(refusal) => refusal.code(),
    };
    reply.set_status(code);
}

/// Handle `CRASH_REPORTER` — reply with a SEND on the log source of the
/// process `data[0]` names, badged `log_labels::CRASH_REPORT` over its
/// badge (`services/procmgr/docs/ipc-interface.md` § `CRASH_REPORTER`).
/// The source is the session's log endpoint the entry keeps, or procmgr's
/// master log source; both are un-badged, which `cap_derive_badge`
/// requires. The SEND is derived under the table lock, while the entry holds
/// its source, as a child's copy of it is (`child_log_source`), so a
/// teardown never deletes the source under the derivation.
fn handle_crash_reporter(req: &Request<'_>, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    let tables = ctx.tables.lock();
    let derived = process_table::crash_reporter_target(&tables.table, req.word(0))
        .ok_or(procmgr_errors::INVALID_BADGE)
        .and_then(|(badge, source)| {
            let source = if source == 0 { ctx.log_ep } else { source };
            syscall::cap_derive_badge(
                source,
                syscall::RIGHTS_EP_SEND,
                ipc::log_labels::crash_report_badge(badge),
            )
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)
        });
    drop(tables);
    match derived
    {
        Ok(reporter) => reply.set_or_delete_caps(
            IpcMessage::builder(procmgr_errors::SUCCESS)
                .cap(reporter)
                .build(),
        ),
        Err(code) => reply.set_status(code),
    }
}

/// Handle `MAKE_RESIDENT` — have memmgr make the range `data[1]`, `data[2]`
/// (an address and a length) of the process `data[0]` names resident, so a
/// debugger whose `SYS_THREAD_READ_MEM` failed on a page of an evicted chunk
/// reads it when it retries (`services/procmgr/docs/ipc-interface.md`
/// § `MAKE_RESIDENT`). A process that declared itself undebuggable is served
/// too: making its pages resident reads and writes nothing of it, and only
/// does what its own next touch of them would. The target is found under the
/// table lock, and memmgr is called after it, as for `RELEASE_HOLD`. A
/// success carries memmgr's words 0 to 2: where it stopped, which the sender
/// asks again from until it is the range's end, whether it stopped at a chunk
/// on disk the swap service was asked to restore, and where its walk stopped.
fn handle_make_resident(
    req: &Request<'_>,
    ipc_buf: *mut u64,
    tables: &process::Tables,
    memmgr_ep: u64,
    reply: &mut Reply,
)
{
    let target = tables
        .lock()
        .table
        .find_by_badge(req.word(0))
        .map(|e| e.memmgr_badge);
    let (code, words) = match target
    {
        Some(badge) => process::make_resident(memmgr_ep, badge, req.word(1), req.word(2), ipc_buf),
        None => (procmgr_errors::INVALID_BADGE, [0; 3]),
    };
    if code != procmgr_errors::SUCCESS
    {
        reply.set_status(code);
        return;
    }
    let msg = IpcMessage::builder(code)
        .word(0, words[0])
        .word(1, words[1])
        .word(2, words[2])
        .build();
    reply.set(msg);
}

/// Handle `MAKE_PRIVATE` — have memmgr give each page of the range
/// `data[1]`, `data[2]` (an address and a length) of the process `data[0]`
/// names that maps a memory object's frame a copy of its own, so a debugger's
/// text write of `SYS_THREAD_WRITE_MEM` there patches that process alone
/// (`services/procmgr/docs/ipc-interface.md` § `MAKE_PRIVATE`). A process
/// that declared itself undebuggable is refused `NOT_ATTACHABLE`: no
/// debugger may write it, so the copies would only cost it memory. The target
/// is found under the table lock, and memmgr is called after it, as for
/// `MAKE_RESIDENT`. A success carries memmgr's word 0, where it stopped,
/// which the sender asks again from until it is the range's end.
fn handle_make_private(
    req: &Request<'_>,
    ipc_buf: *mut u64,
    tables: &process::Tables,
    memmgr_ep: u64,
    reply: &mut Reply,
)
{
    let target = tables
        .lock()
        .table
        .find_by_badge(req.word(0))
        .map(|e| (e.memmgr_badge, e.no_debug));
    let (code, reached) = match target
    {
        Some((_, true)) => (procmgr_errors::NOT_ATTACHABLE, 0),
        Some((badge, false)) =>
        {
            process::make_private(memmgr_ep, badge, req.word(1), req.word(2), ipc_buf)
        }
        None => (procmgr_errors::INVALID_BADGE, 0),
    };
    if code != procmgr_errors::SUCCESS
    {
        reply.set_status(code);
        return;
    }
    let msg = IpcMessage::builder(code).word(0, reached).build();
    reply.set(msg);
}

/// Handle `QUERY_RESIDENCY` — have memmgr count the pages of the range
/// `data[1]`, `data[2]` (an address and a length) of the process `data[0]`
/// names by residency state, and the resident ones on the NUMA node `data[3]`
/// names (`services/procmgr/docs/ipc-interface.md`
/// § Label 36: `QUERY_RESIDENCY`). A process that declared itself
/// undebuggable is refused `NOT_ATTACHABLE`: the count reads its layout and
/// which of its pages went cold, which it withheld from every debugger. The
/// target is found under the table lock, and memmgr is called after it, as
/// for `MAKE_RESIDENT`. A success carries memmgr's reply words unchanged:
/// where it stopped, which the sender asks again from until it is the range's
/// end, and the pages counted in each state.
fn handle_query_residency(
    req: &Request<'_>,
    ipc_buf: *mut u64,
    tables: &process::Tables,
    memmgr_ep: u64,
    reply: &mut Reply,
)
{
    let target = tables
        .lock()
        .table
        .find_by_badge(req.word(0))
        .map(|e| (e.memmgr_badge, e.no_debug));
    let (code, words) = match target
    {
        Some((_, true)) => (
            procmgr_errors::NOT_ATTACHABLE,
            [0; memmgr_labels::RESIDENCY_WORDS],
        ),
        Some((badge, false)) => process::query_residency(
            memmgr_ep,
            badge,
            req.word(1),
            req.word(2),
            req.word(3),
            ipc_buf,
        ),
        None => (
            procmgr_errors::INVALID_BADGE,
            [0; memmgr_labels::RESIDENCY_WORDS],
        ),
    };
    if code != procmgr_errors::SUCCESS
    {
        reply.set_status(code);
        return;
    }
    reply.set(IpcMessage::builder(code).words(0, &words).build());
}

/// Times an attach sweeps and derives its page again when a registered
/// thread's cap went between its sweep and its derive (the runtime revoked
/// it, reclaiming the thread): each try sweeps that thread out, so a retry
/// fails only when another thread goes meanwhile.
const ATTACH_PAGE_TRIES: usize = 4;

/// Why [`derive_attach_page`] derived no page.
enum PageFailed
{
    /// A registered thread's cap went before its derive; sweep and retry.
    Gone,
    /// The derive of a cap that is there failed (`OUT_OF_MEMORY`).
    OutOfMemory,
}

/// Derive the caps of `entry`'s attach list from index `first`, at most
/// `ATTACH_THREADS_PAGE`: the main thread at 0, then the registered threads,
/// each marked lent before its derive (`ThreadRegistry::lend`): no other
/// request hands a registered thread's cap out.
/// Returns them and their count; on failure, deletes the ones derived.
fn derive_attach_page(
    entry: &mut process::ProcessEntry,
    first: usize,
) -> Result<([u64; procmgr_labels::ATTACH_THREADS_PAGE], usize), PageFailed>
{
    let count = entry.threads.len().saturating_add(1);
    let mut derived = [0u64; procmgr_labels::ATTACH_THREADS_PAGE];
    let mut n = 0;
    for index in first..count.min(first.saturating_add(procmgr_labels::ATTACH_THREADS_PAGE))
    {
        let source = match index
        {
            0 => entry.thread_cap,
            _ => entry.threads.lend(index.saturating_sub(1)).unwrap_or(0),
        };
        let Ok(cap) = syscall::cap_derive(source, syscall_abi::RIGHTS_THREAD)
        else
        {
            release_caps(derived.get(..n).unwrap_or_default());
            return Err(
                if index > 0 && !process::thread_is_listed(source)
                {
                    PageFailed::Gone
                }
                else
                {
                    PageFailed::OutOfMemory
                },
            );
        };
        // The range holds at most `ATTACH_THREADS_PAGE` indices, so `n` is below the array length.
        let Some(slot) = derived.get_mut(n)
        else
        {
            let _ = syscall::cap_delete(cap);
            break;
        };
        *slot = cap;
        n = n.saturating_add(1);
    }
    Ok((derived, n))
}

/// Handle `DECLARE_NO_DEBUG` from the process `badge` names, on its own
/// procmgr cap. First have memmgr mark it no-lend (`process::mark_no_lend`),
/// outside the table lock, as for `MAKE_RESIDENT`: memmgr declines the
/// restore of a lent chunk with code 11, which would end the crash service, or
/// hold a process it waits on, so the mark comes before the unbinding, and a
/// failed mark fails the declaration with nothing removed. A process
/// created while memmgr was unwired (memmgr badge 0) has no memmgr record,
/// lends nothing and takes no mark, and one declared already has it. Then mark
/// it undebuggable, delete the debugger watch an attach left, release every
/// thread it registered, the copies an attach handed out first, and unbind them
/// and its main thread from the crash endpoint and from any debugger
/// (`process::declare_no_debug`); a
/// thread it spawns after starts unbound, as its spawner is
/// (`SYS_CAP_CREATE_THREAD`). Reply
/// `SUCCESS`, `DECLARE_MORE` while copies are left, which the declarer asks
/// again on, `INVALID_BADGE` when the badge names no live process,
/// `UNAUTHORIZED` from a process of a tree marked no-opt-out (checked first,
/// so nothing is marked), or `OUT_OF_MEMORY` when the mark failed
/// (`services/procmgr/docs/ipc-interface.md` § `DECLARE_NO_DEBUG`).
fn handle_declare_no_debug(
    badge: u64,
    ipc_buf: *mut u64,
    tables: &process::Tables,
    memmgr_ep: u64,
    reply: &mut Reply,
)
{
    let sender = tables
        .lock()
        .table
        .find_by_badge(badge)
        .map(|e| (e.memmgr_badge, e.no_debug));
    let marked = match sender
    {
        None => procmgr_errors::INVALID_BADGE,
        Some((0, _) | (_, true)) => procmgr_errors::SUCCESS,
        Some((m, false)) => process::mark_no_lend(memmgr_ep, m, ipc_buf),
    };
    reply.set_status(
        if marked == procmgr_errors::SUCCESS
        {
            process::declare_no_debug(tables, badge)
        }
        else
        {
            marked
        },
    );
}

/// Handle `BIND_DEATH_OBSERVER` — bind the queue of `caps[0]` as a
/// terminal-end death observer, correlator `data[0]`, on the address
/// space of the child the process handle names
/// (`services/procmgr/docs/ipc-interface.md` § Label 25:
/// `BIND_DEATH_OBSERVER`). The request gate serves it on a process handle
/// alone; procmgr's own copy of the child's address space keeps its `Control` right. The queue cap is
/// deleted on every path: the kernel binding holds its own reference to the
/// queue.
fn handle_bind_death_observer(req: &Request<'_>, table: &process::ProcessTable, reply: &mut Reply)
{
    let queue = req.cap(0);
    let code = if queue == 0
    {
        procmgr_errors::INVALID_ARGUMENT
    }
    else
    {
        match table.find_by_badge(req.badge())
        {
            None => procmgr_errors::INVALID_BADGE,
            Some(entry) => match syscall::cap_bind_death(entry.aspace_cap, queue, req.word(0))
            {
                Ok(()) => procmgr_errors::SUCCESS,
                Err(e) if e == syscall_abi::SyscallError::OutOfMemory as i64 =>
                {
                    procmgr_errors::OUT_OF_MEMORY
                }
                Err(_) => procmgr_errors::INVALID_ARGUMENT,
            },
        }
    };
    if queue != 0
    {
        let _ = syscall::cap_delete(queue);
    }
    reply.set_status(code);
}

/// Serve `INTERRUPT`, admitted by `procmgr_labels::TABLE` with two
/// words and no cap on a handle carrying the right of the label's name, or a
/// process handle.
fn serve_interrupt(req: &Request<'_>, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    let job = named_job(req, ctx);
    match job_control::handle_interrupt(req, job, &ctx.tables)
    {
        Ok(outcome) => reply.set(
            IpcMessage::builder(procmgr_errors::SUCCESS)
                .word(0, outcome)
                .build(),
        ),
        Err(code) => reply.set_status(code),
    }
}

/// Serve `TAKE_EVENTS`, admitted by `procmgr_labels::TABLE` with no
/// word and no cap on the sender's own cap.
fn serve_take_events(req: &Request<'_>, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    match job_control::handle_take_events(req.badge(), &ctx.tables)
    {
        Ok(taken) =>
        {
            let (words, count) = taken.words();
            reply.set(
                IpcMessage::builder(procmgr_errors::SUCCESS)
                    .words(0, words.get(..count).unwrap_or_default())
                    .build(),
            );
        }
        Err(code) => reply.set_status(code),
    }
}

/// The id of the job `req` names: `Some` when the handle it came on is of a
/// kind that names a job (`process_table::jobs::names_job`) and its identity
/// is a live job's first process's badge (docs/process-lifecycle.md § Jobs and Job Control).
#[inline(never)]
fn named_job(req: &Request<'_>, ctx: &ProcmgrCtx) -> Option<u64>
{
    if !process_table::jobs::names_job(req.sender().kind())
    {
        return None;
    }
    let tables = ctx.tables.lock();
    tables.table.job_named(req.badge()).map(|job| job.id)
}

/// Serve `STOP` or `CONTINUE` on the handle `req` came on: on one naming a
/// job, `verb` acts on each of its members
/// (`job_control::job_stop_or_continue`), else `event` on the process it
/// names (`job_control::handle_stop_or_continue`). Returns the reply code.
#[inline(never)]
fn stop_or_continue(req: &Request<'_>, event: HoldEvent, verb: JobVerbKind, ctx: &ProcmgrCtx)
-> u64
{
    if named_job(req, ctx).is_some()
    {
        job_control::job_stop_or_continue(&ctx.tables, req.badge(), verb)
    }
    else
    {
        job_control::handle_stop_or_continue(&ctx.tables, req.badge(), event)
    }
}

/// Destroy what the handle `req`, a `DESTROY_PROCESS`, came on names: every
/// process of the job a handle naming a job names (`endings::destroy_job`),
/// else the process it names with every process below it (`endings::destroy_process`).
#[inline(never)]
fn destroy_named(req: &Request<'_>, ctx: &ProcmgrCtx)
{
    match named_job(req, ctx)
    {
        Some(job) => endings::destroy_job(job, &ctx.tables),
        None => endings::destroy_process(req.badge(), &ctx.tables),
    }
}

/// Serve `START_PROCESS` on the process `badge` names, held when its job is
/// stopped (`job_control::start_in_job`): the start makes syscalls only, under
/// the table lock (`process::start_process`). `numbers` are the start's, which
/// the process's `ProcessInfo` takes. Returns the reply code.
#[inline(never)]
fn start_in_job(badge: u64, numbers: Option<(u32, u32)>, ctx: &ProcmgrCtx) -> u64
{
    job_control::start_in_job(&ctx.tables, badge, |table| {
        process::start_process(badge, numbers, table, (ctx.self_aspace, ctx.log_ep))
    })
}

/// Handle `LIST_CHILDREN` — reply with one page of the children of the
/// process the handle names, each with its name and its subtree's pages
/// (`services/procmgr/docs/ipc-interface.md` § Label 27: `LIST_CHILDREN`).
/// The request gate serves it on a process handle and a launcher handle
/// carrying `procmgr_labels::LAUNCHER_RIGHT_LIST_CHILDREN`.
///
/// The page is read under the table lock: each child's badge, its name, and a
/// copy of procmgr's memmgr SEND for it, badged with the child's memmgr
/// badge. After the release each copy's `QUERY_MEMORY_USAGE` reads the
/// child's subtree pages, `data[2]` of the reply, and the copy is deleted:
/// the call to memmgr waits on no lock, and a child torn down meanwhile
/// leaves its copy valid, which memmgr then answers for an unknown badge,
/// listed as `0`. `INVALID_BADGE` when the handle names no live process;
/// `INVALID_ARGUMENT` for a `data[0]` other than 0 or 1.
fn handle_list_children(req: &Request<'_>, ipc_buf: *mut u64, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    let Some(after) = procmgr_labels::list_after(req.message())
    else
    {
        reply.set_status(procmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let mut page =
        [(0u64, process_table::ProcessName::EMPTY, 0u64); procmgr_labels::LIST_CHILDREN_PAGE];
    let mut count = 0usize;
    {
        let state = ctx.tables.lock();
        if state.table.find_by_badge(req.badge()).is_none()
        {
            drop(state);
            reply.set_status(procmgr_errors::INVALID_BADGE);
            return;
        }
        for (slot, child) in page
            .iter_mut()
            .zip(state.table.children_after(req.badge(), after))
        {
            let usage = if child.memmgr_send_cap == 0
            {
                0
            }
            else
            {
                syscall::cap_derive(child.memmgr_send_cap, syscall::RIGHTS_EP_SEND).unwrap_or(0)
            };
            *slot = (child.badge(), child.name, usage);
            // `count` counts the slots of `page`, so it cannot overflow.
            count = count.saturating_add(1);
        }
    }
    let mut words = [0u64; syscall_abi::MSG_DATA_WORDS_MAX];
    for (index, (badge, name, usage)) in page.iter().take(count).enumerate()
    {
        let pages = subtree_pages(*usage, ipc_buf);
        if *usage != 0
        {
            let _ = syscall::cap_delete(*usage);
        }
        // `LIST_CHILDREN_PAGE` entries fit the data words after the count.
        let _ = procmgr_labels::pack_child_entry(&mut words, index, *badge, name.as_bytes(), pages);
    }
    words[0] = count as u64;
    let used = count
        .saturating_mul(procmgr_labels::LIST_CHILDREN_WORDS_PER_ENTRY)
        .saturating_add(1);
    let mut msg = IpcMessage::builder(procmgr_errors::SUCCESS);
    for (i, &w) in words.get(..used).unwrap_or_default().iter().enumerate()
    {
        msg = msg.word(i, w);
    }
    reply.set(msg.build());
}

/// The pages charged to the budget node, and every node below it, of the
/// process whose memmgr badge `usage` (a SEND on memmgr's endpoint) carries:
/// `data[2]` of its `QUERY_MEMORY_USAGE` reply; `0` for no cap, a refusal
/// (memmgr no longer knows the badge), or a failed call.
fn subtree_pages(usage: u64, ipc_buf: *mut u64) -> u64
{
    if usage == 0
    {
        return 0;
    }
    let msg = IpcMessage::new(memmgr_labels::QUERY_MEMORY_USAGE);
    // SAFETY: ipc_buf is the registered IPC buffer page.
    match unsafe { ipc::ipc_call(usage, &msg, ipc_buf) }
    {
        Ok(reply) if reply.label == memmgr_errors::SUCCESS => reply.word(2),
        _ => 0,
    }
}

/// Handle `REGISTER_END_QUEUE` — record `caps[0]` as the sender's end
/// queue, posted `data[0]` as the correlator with its end
/// (`services/procmgr/docs/ipc-interface.md` § Label 29:
/// `REGISTER_END_QUEUE`). The request gate serves it on a client badge
/// alone, so the badge is the sender's own. Replies `SUCCESS`;
/// `INVALID_ARGUMENT` for a null queue cap; `INVALID_BADGE` when the badge
/// names no live process (the un-badged creator's); `END_QUEUE_PRESENT` when
/// the sender registered one before. The queue of a refused request is
/// deleted.
fn handle_register_end_queue(
    req: &Request<'_>,
    table: &mut process::ProcessTable,
    reply: &mut Reply,
)
{
    let queue = req.cap(0);
    let code = if queue == 0
    {
        procmgr_errors::INVALID_ARGUMENT
    }
    else
    {
        match table.register_end_queue(req.badge(), queue, req.word(0))
        {
            Ok(()) => procmgr_errors::SUCCESS,
            Err(process_table::EndQueueRefusal::NotFound) => procmgr_errors::INVALID_BADGE,
            Err(process_table::EndQueueRefusal::Present) => procmgr_errors::END_QUEUE_PRESENT,
        }
    };
    if code != procmgr_errors::SUCCESS && queue != 0
    {
        let _ = syscall::cap_delete(queue);
    }
    reply.set_status(code);
}

/// Handle `QUERY_LIVE_PROCESSES` — reply with one page of live process
/// badges, in ascending order, after the cursor the request names
/// (`services/procmgr/docs/ipc-interface.md` § `QUERY_LIVE_PROCESSES`).
/// The request gate serves it with `DEATH_EQ_AUTHORITY` alone, since a badge
/// names a process handle. `INVALID_ARGUMENT` for a `data[0]` other than 0
/// or 1.
fn handle_query_live_processes(req: &Request<'_>, table: &process::ProcessTable, reply: &mut Reply)
{
    let Some(after) = procmgr_labels::list_after(req.message())
    else
    {
        reply.set_status(procmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let mut page = [0u64; procmgr_labels::LIVE_PROCESSES_PAGE];
    let count = table.live_badges_after(after, &mut page);
    let mut msg = IpcMessage::builder(procmgr_errors::SUCCESS).word(0, count as u64);
    // `live_badges_after` fills at most `page.len()` slots and returns that count.
    for (i, &badge) in page.get(..count).unwrap_or_default().iter().enumerate()
    {
        // `i` is below `count`, so the sum is bounded by the page length.
        msg = msg.word(i.saturating_add(1), badge);
    }
    reply.set(msg.build());
}

/// Answer `QUERY_PROCESS` for the addressed entry, from `state`, the table
/// state the caller holds locked.
///
/// Consults the kernel for the authoritative records, the main thread's
/// lifecycle snapshot (`CAP_INFO_THREAD_STATE`) and the address space's
/// terminal end (`CAP_INFO_ASPACE_END`), so a child whose main thread exited
/// or any of whose threads took a terminal fault or exited the process is
/// reported
/// as EXITED even before procmgr's own death-event drain has reaped the
/// entry (`process_table::QueryEntry::state`). Without this, the userspace
/// death-eq drain races a parent's "wait then `QUERY_PROCESS`" sequence and
/// produces a transient ALIVE answer for an already-dead child. The first
/// `EXITED` answer for a live entry fixes its reason
/// (`ProcessTable::latch_end`), which later answers and its reap or destroy
/// carry, so an end of the address space after a main-thread exit the query
/// already reported changes no answer.
fn resolve_query_state(badge: u64, state: &mut process::TableState) -> (u64, u64)
{
    use ipc::procmgr_process_state;
    let process::TableState { table, recent, .. } = state;
    if let Some(entry) = table.query_by_badge(badge)
    {
        let main_thread =
            syscall::cap_info(entry.thread_cap, syscall_abi::CAP_INFO_THREAD_STATE).ok();
        let aspace_end = syscall::cap_info(entry.aspace_cap, syscall_abi::CAP_INFO_ASPACE_END).ok();
        match entry.state(main_thread, syscall_abi::THREAD_STATE_EXITED, aspace_end)
        {
            process::QueryState::Exited(reason) => (
                procmgr_process_state::EXITED,
                table.latch_end(badge, reason),
            ),
            process::QueryState::Alive => (procmgr_process_state::ALIVE, 0u64),
            process::QueryState::Created => (procmgr_process_state::CREATED, 0u64),
        }
    }
    else if let Some(reason) = recent.find(badge, now_ns())
    {
        (procmgr_process_state::EXITED, reason)
    }
    else
    {
        (procmgr_process_state::UNKNOWN, 0u64)
    }
}

/// Death-queue dispatch, on the reaper. Drains all pending death events on
/// every death queue and reaps each by correlator (the process badge,
/// `endings::reap_dead`).
///
/// The drain moves the events into `batch` under the death-set lock, and
/// they are handled after it is released: the init reap makes IPC calls to
/// memmgr and takes the init-reap lock, which `REGISTER_INIT_TEARDOWN`
/// holds while it binds on the death set, so no handling runs under the
/// death-set lock. `batch` keeps its room from pass to pass. An event the
/// heap has no room for is dropped as a full queue drops a post, and the
/// pass resyncs.
///
/// A drain that takes [`death_queues::DEATH_EQ_CAPACITY`] events or more
/// from one queue may have followed a full queue, and the kernel drops a post
/// to a full queue. Any dropped post leaves at least a full queue of events
/// behind it, which this drain or the next one receives, so the drain that
/// crosses the capacity ends after the drop; [`resync_deaths`] then finds the
/// process whose post was lost.
fn dispatch_death(ctx: &ProcmgrCtx, ipc_buf: *mut u64, batch: &mut Vec<syscall::DeathEvent>)
{
    let memmgr_ep = ctx.memmgr_ep;
    batch.clear();
    let mut dropped = false;
    let full = lock(&ctx.deaths).drain(|death| {
        if batch.try_reserve(1).is_ok()
        {
            batch.push(death);
        }
        else
        {
            dropped = true;
        }
    });
    for death in batch.iter()
    {
        if death.correlator == procmgr_labels::INIT_REAP_CORRELATOR
        {
            // An init thread exited. `run_reap` counts down the two init
            // threads and, on the last exit, tears down init's Thread and
            // AddressSpace objects, donates its reclaimable Memory caps to
            // memmgr's pool, and deletes its CSpace cap, which frees the CSpace
            // and releases the caps init still holds
            // (`docs/process-lifecycle.md` § Init reap).
            init_reap::run_reap(memmgr_ep, ipc_buf);
            continue;
        }
        endings::reap_dead(death.correlator, death.exit_reason, &ctx.tables);
    }
    if full || dropped
    {
        std::os::seraph::log!(warn: "a death queue drained full");
        resync_deaths(&ctx.tables);
    }
}

/// Reap every live entry whose main thread the kernel reports exited, or
/// whose address space it reports ended: the recovery for the death posts a
/// full queue dropped. Reads each entry's main-thread state
/// (`CAP_INFO_THREAD_STATE`) and its address space's terminal end
/// (`CAP_INFO_ASPACE_END`), both of which the kernel records before it
/// posts, so a process whose main-thread post, or whose address-space post
/// for a worker thread's fault or process exit, was dropped is found here
/// ([`process::resync_exit_reason`]). A process that exits or faults after
/// the scan posts to a queue this drain has emptied.
///
/// An init death the full queue dropped is not recovered here; init's reap
/// then waits, the benign hold of a handover that never completes
/// (`services/procmgr/README.md` § Init reap).
fn resync_deaths(tables: &process::Tables)
{
    let mut dead: Vec<(u64, u64)> = Vec::new();
    // The scan reads kernel state only, under the table lock
    // (`ProcessTable::resync_dead`).
    let listed_all = tables.lock().table.resync_dead(
        syscall_abi::THREAD_STATE_EXITED,
        |entry| {
            (
                syscall::cap_info(entry.thread_cap, syscall_abi::CAP_INFO_THREAD_STATE).ok(),
                syscall::cap_info(entry.aspace_cap, syscall_abi::CAP_INFO_ASPACE_END).ok(),
            )
        },
        &mut dead,
    );
    if !listed_all
    {
        std::os::seraph::log!(warn: "death resync could not list every dead process");
    }
    for (badge, exit_reason) in dead
    {
        endings::reap_dead(badge, exit_reason, tables);
    }
}

/// Send `msg` now through the worker's slot `reply`, for a handler with work
/// after its reply, and return whether it reached the caller
/// ([`Reply::undelivered`]). The pool's slot is `Reply::pooled`, so the flush
/// sends it alone and a call waiting on `service_ep` stays queued for the
/// next free worker (shared/ipc/README.md § Serving).
fn reply_now(reply: &mut Reply, msg: &IpcMessage, service_ep: u64, ipc_buf: *mut u64) -> bool
{
    reply.set(*msg);
    // SAFETY: ipc_buf is the worker's registered IPC buffer page.
    unsafe { reply.flush(service_ep, ipc_buf) };
    !reply.undelivered()
}

/// [`reply_now`] of a reply that carries the label `code` alone.
fn reply_status_now(reply: &mut Reply, code: u64, service_ep: u64, ipc_buf: *mut u64) -> bool
{
    reply.set_status(code);
    // SAFETY: ipc_buf is the worker's registered IPC buffer page.
    unsafe { reply.flush(service_ep, ipc_buf) };
    !reply.undelivered()
}

/// Handle `CONFIGURE_PIPE` — install one direction's shmem-backed
/// stdio pipe on a suspended child.
///
/// Wire format (see `ipc::procmgr_labels::CONFIGURE_PIPE`):
/// * `data[0]` = direction (`PIPE_DIR_STDIN` / `STDOUT` / `STDERR`)
/// * `data[1]` = ring byte capacity (informational; procmgr does not
///   re-init the header — the spawner already called `SpscHeader::init`)
/// * `caps[0]` = memory cap (one shmem page)
/// * `caps[1]` = data-available notification cap
/// * `caps[2]` = space-available notification cap
fn handle_configure_pipe(
    req: &Request<'_>,
    self_aspace: u64,
    table: &mut process::ProcessTable,
    reply: &mut Reply,
)
{
    let badge = req.badge();
    let (memory_cap, data_notification, space_notification) = (req.cap(0), req.cap(1), req.cap(2));
    let configured = procmgr_labels::pipe_direction(req.message())
        .ok_or(procmgr_errors::INVALID_ARGUMENT)
        .and_then(|direction| {
            table.configure_pipe(
                badge,
                self_aspace,
                direction,
                memory_cap,
                data_notification,
                space_notification,
            )
        });
    let code = match configured
    {
        Ok(()) => procmgr_errors::SUCCESS,
        Err(code) => code,
    };

    // On success configure_pipe cap_copy'd each cap into the child's
    // CSpace; on failure it installed none. Either way procmgr's slots are
    // dropped, so refcounts hit zero when both peers later release.
    release_caps(&[memory_cap, data_notification, space_notification]);

    reply.set_status(code);
}

/// Handle `NARROW`: answer a request sent on a launcher handle with a SEND on procmgr's endpoint badged with the kind and
/// rights it asks for over the same process
/// (`process_table::narrowed_badge`), or refuse it with that decision's
/// code. The check reads the table under its lock; the derivation, a
/// syscall, follows with no lock held. A handle derived for a process a
/// destroy has since marked names no live process, and every request on it
/// is refused as on the handle it came from. Wire layout:
/// [`procmgr_labels::NARROW`].
fn handle_narrow(req: &Request<'_>, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    let sender = req.sender().raw();
    let narrowed = process_table::narrowed_badge(&ctx.tables.lock().table, sender, req.message());
    let derived = narrowed.and_then(|badge| {
        syscall::cap_derive_badge(
            ctx.self_endpoint,
            syscall::RIGHTS_EP_SEND_GRANT,
            badge.raw(),
        )
        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)
    });
    match derived
    {
        Ok(handle) => reply.set_or_delete_caps(
            IpcMessage::builder(procmgr_errors::SUCCESS)
                .cap(handle)
                .build(),
        ),
        Err(code) => reply.set_status(code),
    }
}

/// Handle `CONFIGURE_NAMESPACE` — install per-process root and
/// (optional) cwd caps on a suspended child. Caps are consumed by
/// procmgr on both success and failure paths; the wire-side caller
/// MUST NOT reuse the slots after the call.
///
/// Wire format (see `ipc::procmgr_labels::CONFIGURE_NAMESPACE`):
/// * `caps[0]` — root cap to deliver to the child at start (mandatory).
/// * `caps[1]` — cwd cap to deliver to the child at start (optional;
///   absent leaves `current_dir_cap` zero in the child).
fn handle_configure_namespace(
    req: &Request<'_>,
    table: &mut process::ProcessTable,
    reply: &mut Reply,
)
{
    let code = match table.configure_namespace(req.badge(), req.cap(0), req.cap(1))
    {
        Ok(()) => procmgr_errors::SUCCESS,
        Err(code) => code,
    };
    reply.set_status(code);
}

/// Handle `CONFIGURE_CREATOR`: install the creator endpoint in `caps[0]` on a
/// suspended child, serving the rounds protocol in `data[0]`
/// (`process_table::creator`). `caps[0]` is deleted, on success and on
/// every failure.
fn handle_configure_creator(
    req: &Request<'_>,
    self_aspace: u64,
    table: &mut process::ProcessTable,
    reply: &mut Reply,
)
{
    let endpoint = req.cap(0);
    let send = endpoint != 0
        && syscall::cap_info(endpoint, syscall::CAP_INFO_TAG_RIGHTS).is_ok_and(|packed| {
            packed >> 32 == u64::from(syscall_abi::CAP_TAG_ENDPOINT)
                && packed & syscall::RIGHTS_EP_SEND != 0
        });
    let checked = process_table::creator::check_request(process_table::creator::CreatorRequest {
        cap: endpoint,
        send,
        protocol: req.word(0),
    });
    let code = match checked
        .and_then(|rounds| table.configure_creator(req.badge(), self_aspace, endpoint, rounds))
    {
        Ok(()) => procmgr_errors::SUCCESS,
        Err(code) => code,
    };
    release_caps(&[endpoint]);
    reply.set_status(code);
}

/// A create request that passed [`check_create_request`].
struct CheckedCreate<'a>
{
    /// The child's placement, with its creator's signature policy.
    sched: process::ChildSched,
    /// The checked argv/env request; `None` without `CREATE_ARGV_ENV`.
    argv_env: Option<process::ArgvEnvRequest>,
    /// The name the creator expects the object to be signed under.
    name: &'a [u8],
}

/// The checks a create request passes before procmgr acquires anything for
/// the child: its creator, scheduling fields, memory max, class and
/// signature policy ([`resolve_create_sched`]), its name block, which must
/// hold a name in the canonical form
/// (`process_table::sign_policy::requested_name`), and, when the label sets
/// `CREATE_ARGV_ENV`, the header of its argv and env against the
/// `argv_env_cap` that holds them (`process::check_argv_env`). Its data
/// word 0, the object's length, must be 1 to
/// `procmgr_labels::READ_VERIFIED_IMAGE_MAX` bytes, the bound of every image
/// procmgr reads (`process_table::app_read::line_is_readable`), and a
/// `CREATE_RESTORE` label sets none of `CREATE_PINNED`, `CREATE_PHYS_ACCESS`
/// and `CREATE_DMA_HOLD`. `None` means the request must be rejected with
/// `INVALID_ARGUMENT`.
fn check_create_request<'a>(
    req: &Request<'a>,
    argv_env_cap: u64,
    table: &process::ProcessTable,
) -> Option<CheckedCreate<'a>>
{
    let sched = resolve_create_sched(
        req,
        table,
        procmgr_labels::CREATE_RESERVED_MASK,
        procmgr_labels::CREATE_FIRST_WORD,
    )?;
    let Some(name) = process_table::sign_policy::requested_name(req.message())
    else
    {
        std::os::seraph::log!(warn: "create without a name in the canonical form refused");
        return None;
    };
    if !process_table::app_read::line_is_readable(
        req.word(0),
        procmgr_labels::READ_VERIFIED_IMAGE_MAX,
    )
    {
        std::os::seraph::log!(warn: "create of an object of {} bytes refused", req.word(0));
        return None;
    }
    // A restored process is demand-paged and holds no device memory: its
    // regions are made again on memmgr and backed by its faults
    // (docs/checkpoint-restore.md § Restore creation).
    let unrestorable = procmgr_labels::CREATE_PINNED
        | procmgr_labels::CREATE_PHYS_ACCESS
        | procmgr_labels::CREATE_DMA_HOLD;
    if req.label() & procmgr_labels::CREATE_RESTORE != 0 && req.label() & unrestorable != 0
    {
        std::os::seraph::log!(warn: "restore with a pinned, physical or DMA-hold flag refused");
        return None;
    }
    let argv_env = if req.label() & procmgr_labels::CREATE_ARGV_ENV == 0
    {
        None
    }
    else
    {
        match process::check_argv_env(
            req.message(),
            procmgr_labels::CREATE_FIRST_WORD,
            argv_env_cap,
        )
        {
            Ok(request) => Some(request),
            Err(refusal) =>
            {
                std::os::seraph::log!(warn: "create argv/env refused: {refusal:?}");
                return None;
            }
        }
    };
    Some(CheckedCreate {
        sched,
        argv_env,
        name,
    })
}

/// Resolve a create request against its creator: the scheduling fields
/// against the creator's spawn ceiling, and the child's memmgr registration
/// (its budget node's parent, its max, reserve membership and class) against
/// the creator's node and class; the child's signature policy starts as the
/// creator's (`process_table::Creator::sign_roles`). `None` means the request
/// must be rejected with
/// `INVALID_ARGUMENT`: a label bit of `refused` is set (the label's
/// still-reserved bits, and for `CREATE_FROM_APP` the create flags an app may
/// not take), the badge names no
/// creator (`process_table::ProcessTable::creator_of`), the requested band
/// exceeds the creator's, the requested priority falls outside the resolved
/// band, `CREATE_MEMORY_MAX` comes without its word, `CREATE_PHYS_ACCESS`
/// or `CREATE_RESERVE` comes from a creator that may not ask for it, or
/// `CREATE_RESERVE` comes with `CREATE_CHARGE_NODE`
/// (`process_table::child_budget`), or `CREATE_FATAL` comes from a creator
/// other than the un-badged one (`process_table::child_fatal`), or
/// `CREATE_SESSION_CREATOR` comes from a creator that is not a fatal service
/// or with `CREATE_DMA_HOLD` (`process_table::child_session_creator`), or
/// `CREATE_DMA_HOLD` comes from a creator that is not a fatal service
/// (`process_table::child_dma_hold`).
///
/// Creator: badge `0` is init (the unbadged service-endpoint holder), or
/// svcmgr's un-badged mint source, with the full baseline ceiling, and its
/// children not charged to a node handle are top-level reserve nodes; a
/// charged child sits under the handle's node outside the reserve. A nonzero
/// badge is a live procmgr-spawned process, whose ceiling is its own minted
/// band and under whose node the child's sits. Any other badge (a reaped process's own cap or
/// handle, a verb-badged cap, a release token) is refused: its child would
/// escape every memory max.
///
/// The memory max, when `CREATE_MEMORY_MAX` is set, is read after the
/// argv/env header from `first_word`, the first word of the label's optional
/// fields (`process_table::decode_memory_max`).
fn resolve_create_sched(
    req: &Request<'_>,
    table: &process::ProcessTable,
    refused: u64,
    first_word: usize,
) -> Option<process::ChildSched>
{
    let label = req.label();
    if label & refused != 0
    {
        return None;
    }
    let Some(creator) = table.creator_of(req.badge())
    else
    {
        std::os::seraph::log!(warn: "create from a badge that names no live process refused");
        return None;
    };
    let requested_priority = ((label >> procmgr_labels::CREATE_PRIORITY_SHIFT)
        & procmgr_labels::CREATE_SCHED_FIELD_MASK) as u8;
    let requested_band = ((label >> procmgr_labels::CREATE_BAND_MAX_SHIFT)
        & procmgr_labels::CREATE_SCHED_FIELD_MASK) as u8;
    let (priority, band_max) = process::resolve_spawn_sched(
        requested_priority,
        requested_band,
        creator.band_max,
        ipc::sched_policy::DEFAULT_SPAWN_PRIORITY,
    )?;
    let budget = process_table::decode_memory_max(req.message(), first_word)
        .and_then(|max| process_table::child_budget(label, max, &creator));
    let budget = budget.and_then(|budget| {
        let fatal = process_table::child_fatal(label, &creator)?;
        process_table::child_session_creator(label, &creator)?;
        process_table::child_dma_hold(label, &creator)?;
        Ok((budget, fatal))
    });
    let (budget, fatal) = match budget
    {
        Ok(budget) => budget,
        Err(refusal) =>
        {
            std::os::seraph::log!(warn: "create budget refused: {refusal:?}");
            return None;
        }
    };
    Some(process::ChildSched {
        priority,
        band_max,
        budget,
        sign_roles: creator.sign_roles,
        creator: req.badge(),
        contained: label & procmgr_labels::CREATE_CONTAIN != 0,
        fatal,
        on: create_on(req),
        private_image: label & procmgr_labels::CREATE_PRIVATE_IMAGE != 0,
        trust_set: req.tree_set(),
        log_source: 0,
    })
}

/// The kind of badge the create `req` came on (`process::ChildSched::on`).
fn create_on(req: &Request<'_>) -> process_table::CreateOn
{
    if req.sender().kind() == procmgr_labels::SESSION_CREATOR
    {
        process_table::CreateOn::SessionCreator
    }
    else
    {
        process_table::CreateOn::Other
    }
}

/// Why [`arm_held_reclaim`] armed no hold.
#[derive(Clone, Copy)]
enum HoldRefusal
{
    /// The heap cannot reserve the room the child's parked record takes
    /// (`ArmError::OutOfMemory`).
    NoRoom,
    /// No live entry holds the child's badge (`ArmError::NotFound`). The
    /// child's insertion just before rules it out: until the create is
    /// answered only the create's own refusal takes the entry
    /// (`ProcessEntry::unanswered`), a destroy that marks it meanwhile
    /// included, so this arm is reached only if the table lost the entry.
    NotFound,
    /// The release token could not be derived; the hold is armed, and the
    /// child's destroy settles it.
    NoToken,
}

/// Arm the held reclaim of a child created with `CREATE_DMA_HOLD`, reserving
/// its record's room, so its teardown never has to free its frames for want
/// of a record, and derive the child's release token, the SEND on procmgr's
/// endpoint of kind `procmgr_labels::RELEASE_TOKEN` over `badge`, on which alone
/// `RELEASE_HOLD` releases the hold. Returns the token's slot.
///
/// # Errors
/// The [`HoldRefusal`] naming why no hold is armed; the caller refuses the
/// create ([`refuse_unarmed_create`]).
fn arm_held_reclaim(result: &process::CreateResult, ctx: &ProcmgrCtx) -> Result<u64, HoldRefusal>
{
    let armed = ctx.tables.lock().table.arm_dma_hold(result.badge);
    armed.map_err(|e| match e
    {
        process_table::ArmError::OutOfMemory => HoldRefusal::NoRoom,
        process_table::ArmError::NotFound => HoldRefusal::NotFound,
    })?;
    let token = process::release_token_badge(result.badge).ok_or(HoldRefusal::NoToken)?;
    syscall::cap_derive_badge(ctx.self_endpoint, syscall::RIGHTS_EP_SEND, token)
        .map_err(|_| HoldRefusal::NoToken)
}

/// Refuse a `CREATE_DMA_HOLD` create whose hold [`arm_held_reclaim`] could
/// not arm, for the reason `why`, as [`refuse_created`] does (on `NotFound`
/// the table holds no entry for the teardown to take, so nothing more is
/// released).
fn refuse_unarmed_create(
    result: &process::CreateResult,
    why: HoldRefusal,
    ipc_buf: *mut u64,
    ctx: &ProcmgrCtx,
    reply: &mut Reply,
)
{
    match why
    {
        HoldRefusal::NoRoom =>
        {
            std::os::seraph::log!(warn: "no room for a held reclaim");
        }
        HoldRefusal::NotFound =>
        {
            std::os::seraph::log!(warn: "held-reclaim child missing from the table");
        }
        HoldRefusal::NoToken =>
        {
            std::os::seraph::log!(warn: "release token not derived");
        }
    }
    refuse_created(result, ipc_buf, ctx, reply);
}

/// Refuse a create whose child exists but whose reply cannot be made whole:
/// delete the reply's caps, destroy the child, which has not run, and answer
/// `OUT_OF_MEMORY`, sent before the create's log line
/// ([`reply_status_now`]).
fn refuse_created(
    result: &process::CreateResult,
    ipc_buf: *mut u64,
    ctx: &ProcmgrCtx,
    reply: &mut Reply,
)
{
    release_caps(&[result.thread_for_caller, result.process_handle]);
    if result.node_handle != 0
    {
        let _ = syscall::cap_delete(result.node_handle);
    }
    endings::destroy_created(result.badge, ctx.memmgr_ep, ipc_buf, &ctx.tables);
    reply_status_now(
        reply,
        procmgr_errors::OUT_OF_MEMORY,
        ctx.self_endpoint,
        ipc_buf,
    );
}

/// Derive the session creator a `CREATE_SESSION_CREATOR` create's reply
/// carries: a SEND|GRANT on procmgr's endpoint of kind
/// `procmgr_labels::SESSION_CREATOR` with every right of
/// `procmgr_labels::SESSION_CREATOR_RIGHTS` over the child's badge, so a
/// create on it is the child's own (`process_table::request_badge`) and it
/// names nothing once the child is gone. `None` when it cannot be derived.
fn mint_session_creator(result: &process::CreateResult, ctx: &ProcmgrCtx) -> Option<u64>
{
    let badge = ipc::badge::Badge::new(
        procmgr_labels::SESSION_CREATOR,
        procmgr_labels::SESSION_CREATOR_RIGHTS,
        result.badge,
    )?;
    syscall::cap_derive_badge(
        ctx.self_endpoint,
        syscall::RIGHTS_EP_SEND_GRANT,
        badge.raw(),
    )
    .ok()
}

/// Arm the held reclaim of a created child when its create `label` carries
/// `CREATE_DMA_HOLD` ([`arm_held_reclaim`]), derive its session creator
/// when the label carries `CREATE_SESSION_CREATOR` ([`mint_session_creator`];
/// the two exclude each other, `process_table::child_session_creator`),
/// then reply the creation ([`reply_create_result`]), or refuse it when no
/// hold can be armed or no session creator derived.
fn arm_and_reply_create(
    label: u64,
    result: &process::CreateResult,
    ipc_buf: *mut u64,
    ctx: &ProcmgrCtx,
    reply: &mut Reply,
)
{
    let release_token = if label & procmgr_labels::CREATE_DMA_HOLD == 0
    {
        None
    }
    else
    {
        match arm_held_reclaim(result, ctx)
        {
            Ok(token) => Some(token),
            Err(why) =>
            {
                refuse_unarmed_create(result, why, ipc_buf, ctx, reply);
                return;
            }
        }
    };
    let session_creator = if label & procmgr_labels::CREATE_SESSION_CREATOR == 0
    {
        None
    }
    else
    {
        let Some(cap) = mint_session_creator(result, ctx)
        else
        {
            std::os::seraph::log!(warn: "session creator not derived");
            refuse_created(result, ipc_buf, ctx, reply);
            return;
        };
        Some(cap)
    };
    reply_create_result(result, release_token, session_creator, ipc_buf, ctx, reply);
}

/// Reply with a successful process creation result, or destroy the child
/// when the reply cannot deliver it or a destroy has marked it.
///
/// The reply is made under the table lock, through
/// `ProcessTable::answer_create`, so a destroy marks the child either
/// before the reply, which is then not made and the create is refused with
/// `INVALID_ARGUMENT`, as for a create a destroy marked before its insert,
/// or after it, once the creator holds the child. Until the answer the
/// destroy leaves the entry to this create, so a refused create deletes the
/// death relay unposted. The reply is sent alone from the worker's slot
/// ([`reply_now`]), which does not block on the caller, and every answer,
/// the refusal too, goes before the create's log line.
///
/// Reply caps: `[process_handle, thread, release_token?, node_handle?,
/// session_creator?]`, the token only for a `CREATE_DMA_HOLD` child, the
/// node handle only for a `CREATE_NODE_HANDLE` one and the session creator
/// only for a `CREATE_SESSION_CREATOR` one; a `CREATE_FROM_APP` child's reply carries its
/// launcher handle in place of the process handle and no thread
/// (`process_table::CreatorHandle`); `data[0]` is the max the child's memmgr budget
/// node took, `u64::MAX` for none. The reply's cap transfer is all-or-nothing: when
/// the caller's `CSpace` cannot take every cap (or the caller is gone), the
/// caller resumes with `IPC_REPLY_TRANSFER_FAILED` and no caps, and every cap
/// stays in procmgr's `CSpace`. No one then holds the handle that could start
/// or destroy the suspended child, so procmgr deletes the caps and tears the
/// child down as `DESTROY_PROCESS` does.
fn reply_create_result(
    result: &process::CreateResult,
    release_token: Option<u64>,
    session_creator: Option<u64>,
    ipc_buf: *mut u64,
    ctx: &ProcmgrCtx,
    reply: &mut Reply,
)
{
    // The reply's caps in their order, each but the process handle present
    // only when the create asked for it.
    let caps = [
        Some(result.process_handle),
        (result.thread_for_caller != 0).then_some(result.thread_for_caller),
        release_token,
        (result.node_handle != 0).then_some(result.node_handle),
        session_creator,
    ];
    let mut msg = IpcMessage::builder(procmgr_errors::SUCCESS).word(0, result.memory_max);
    for cap in caps.into_iter().flatten()
    {
        msg = msg.cap(cap);
    }
    let msg = msg.build();
    let answer = ctx.tables.lock().table.answer_create(result.badge, || {
        reply_now(reply, &msg, ctx.self_endpoint, ipc_buf)
    });
    if answer != process_table::CreateAnswer::Answered
    {
        if answer == process_table::CreateAnswer::Undelivered
        {
            std::os::seraph::log!(warn: "create reply undeliverable");
        }
        release_caps(&[result.thread_for_caller, result.process_handle]);
        for cap in caps[2..].iter().flatten()
        {
            let _ = syscall::cap_delete(*cap);
        }
        // No handle to this child survives, so nothing can query its exit.
        endings::destroy_created(result.badge, ctx.memmgr_ep, ipc_buf, &ctx.tables);
        if answer == process_table::CreateAnswer::Refused
        {
            reply_status_now(
                reply,
                procmgr_errors::INVALID_ARGUMENT,
                ctx.self_endpoint,
                ipc_buf,
            );
        }
    }
}

/// Where a create request's object comes from: the source cap, `caps[0]`, of
/// `CREATE_PROCESS` or of `CREATE_FROM_FILE`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ObjectSource
{
    /// A Memory cap holding the object from its first byte (a boot module).
    Module,
    /// A file node cap on the caller's fs driver.
    File,
}

/// Handle `CREATE_PROCESS` (`source` [`ObjectSource::Module`]) and
/// `CREATE_FROM_FILE` (`source` [`ObjectSource::File`]): create a suspended
/// process from a signed object, verified before any of it is parsed
/// (docs/signing.md § Verifier Discipline).
///
/// Wire layout: see [`procmgr_labels::CREATE_PROCESS`] and
/// [`procmgr_labels::CREATE_FROM_FILE`]; both lay out their data words alike:
/// word 0 the object's length, then the argv/env header, the memory max and
/// the name block, each present or not. Caps: `[source, creator_endpoint?,
/// charge?, argv_env? | snapshot?, relay?]`, `charge` only with
/// `CREATE_CHARGE_NODE`, `argv_env` only with `CREATE_ARGV_ENV`, the
/// checkpoint's object handle `snapshot` only with `CREATE_RESTORE` and
/// `relay` only with `CREATE_DEATH_RELAY`; caps between the creator
/// endpoint and them are deleted. procmgr owns every transferred cap: the source is deleted once
/// its object is copied (a file's opened, read and closed first), the creator
/// endpoint once the child holds its own copy, the argv/env cap once its
/// blobs are copied, the object handle once the create is done with the
/// checkpoint, the charge node's handle goes to memmgr with the
/// registration, and the relay is kept in the child's table entry by
/// `finalize_creation` on success; every cap of a refused request is
/// deleted here, except that a `CREATE_FROM_FILE` refused `BUSY` carries
/// them back ([`client_wait::ClientWait::admit`]). Stdio pipe
/// wiring is installed by separate `CONFIGURE_PIPE` IPCs on the returned
/// `process_handle` between create and `START_PROCESS`.
fn handle_create(
    req: &Request<'_>,
    ipc_buf: *mut u64,
    ctx: &ProcmgrCtx,
    source: ObjectSource,
    reply: &mut Reply,
)
{
    let label = req.label();
    let all_caps = req.caps();

    // A request that flags a tail cap its caps cannot supply apart from the
    // source cap is malformed: taking that cap as a tail cap too would
    // release one slot twice.
    let Some(caps) =
        process::split_create_caps(all_caps, process::CreateTailCaps::of_create(label))
    else
    {
        release_caps(all_caps);
        reply.set_status(procmgr_errors::INVALID_ARGUMENT);
        return;
    };

    // Resolve the scheduling fields, the name and the argv/env before any
    // resource acquisition. The transferred caps are procmgr's to release on
    // the reject path; a file cap is not opened yet, so its fs driver holds
    // no state for it.
    let checked = check_create_request(req, caps.argv_env, &ctx.tables.lock().table);
    let Some(mut checked) = checked
    else
    {
        release_caps(all_caps);
        reply.set_status(procmgr_errors::INVALID_ARGUMENT);
        return;
    };
    // A file create waits on the file's server, which its sender chose: it
    // is admitted under the bound on such requests, or refused `BUSY` with
    // every cap it delivered, before procmgr releases any of them.
    let wait = match source
    {
        ObjectSource::Module => None,
        ObjectSource::File => match client_wait::ClientWait::admit(req, ctx, ipc_buf, reply)
        {
            Some(wait) => Some(wait),
            None => return,
        },
    };
    release_caps(caps.extra);
    checked.sched.budget.charge = caps.charge;
    checked.sched.sign_roles =
        process_table::sign_policy::create_roles(checked.sched.sign_roles, checked.sched.on);

    let request = CreateRequest {
        label,
        object: Object::Signed {
            source,
            cap: process::CapGuard::new(caps.source),
            len: req.word(0),
            name: checked.name,
            deadline: wait
                .as_ref()
                .map_or(Deadline::PASSED, |wait| wait.file_deadline(req.word(0))),
        },
        creator_ep: caps.creator,
        argv_env: checked.argv_env,
        argv_env_cap: caps.argv_env,
        snapshot: caps.snapshot,
        relay: caps.relay,
    };
    let result = create_child(ctx, request, &mut checked.sched, ipc_buf);
    // The servers the sender chose are done with: the reply waits on none.
    drop(wait);
    answer_create(label, result, &caps, checked.sched, ipc_buf, ctx, reply);
}

/// Answer a create whose child [`create_child`] made or refused, `caps`
/// being its request's: the child holds its own copies of the creator
/// endpoint and of the argv and env, or no child exists, so procmgr's slots
/// are released on both arms before the reply. The charge node's handle went
/// to memmgr with the registration, or is released here when the create
/// failed before it (deleting a moved slot is harmless). A made child is
/// replied ([`arm_and_reply_create`]) and logged ([`log_spawn`]).
fn answer_create(
    label: u64,
    result: Result<process::CreateResult, u64>,
    caps: &process_table::CreateCaps<'_>,
    sched: process::ChildSched,
    ipc_buf: *mut u64,
    ctx: &ProcmgrCtx,
    reply: &mut Reply,
)
{
    release_caps(&[caps.creator, caps.argv_env, caps.charge]);
    match result
    {
        Ok(result) =>
        {
            arm_and_reply_create(label, &result, ipc_buf, ctx, reply);
            log_spawn(&result, sched);
        }
        Err(code) =>
        {
            // `finalize_creation` moves the relay into the child's table
            // entry once that entry exists, and every error return but one
            // precedes it: the relay is still procmgr's, and is dropped here.
            // After the failed remake of a restore's regions
            // (`discard_created`) the entry's end has deleted it already, and
            // the delete of its stale handle here fails harmlessly.
            release_caps(&[caps.relay]);
            reply.set_status(code);
        }
    }
}

/// Handle `READ_VERIFIED`: read the file `caps[0]` names once into one run of
/// frames on the sender's memmgr account, verify the copy in the role
/// (`objsig::RoleSet::READABLE`, driver only for a sender whose signature
/// policy loads drivers) and under the name the request gives, and give the
/// sender the run read-only with the pin of the root that verified it
/// (docs/signing.md § Verifier Discipline). Wire layout:
/// [`procmgr_labels::READ_VERIFIED`].
///
/// The sender's memmgr SEND is derived under the table lock, so a teardown of
/// the sender that deletes its own slot meanwhile leaves this request a cap
/// that names the same account, or one memmgr refuses, never another cap
/// that took the slot. The read and the verification hold no lock. The file
/// cap is deleted on every path (opened, read and closed first once the
/// request is admitted) but a `BUSY` refusal, which carries it back
/// ([`client_wait::ClientWait::admit`]). A run the reply
/// cannot deliver is released to the sender's account here.
fn handle_read_verified(req: &Request<'_>, ipc_buf: *mut u64, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    let caps = req.caps();
    let file_cap = req.cap(0);
    let read = process_table::sign_policy::verified_read(req.message()).filter(|_| file_cap != 0);
    let Some(read) = read
    else
    {
        release_caps(caps);
        reply.set_status(procmgr_errors::INVALID_ARGUMENT);
        return;
    };
    // The sender's account, and whether its node is a reserve node, which
    // the read session's node then is too (image::read_file), once its
    // signature policy admits the read's role.
    let (memmgr, reserve) = match sender_account(req.badge(), ctx, |roles| read.admitted_by(roles))
    {
        Ok(account) => account,
        Err(code) =>
        {
            release_caps(caps);
            reply.set_status(code);
            return;
        }
    };
    // The read waits on the file's server, which the sender chose: admitted
    // under the bound on such requests, or refused `BUSY` with every cap it
    // delivered, before procmgr releases any of them.
    let Some(wait) = client_wait::ClientWait::admit(req, ctx, ipc_buf, reply)
    else
    {
        return;
    };
    let result = image::read_file(
        ctx.self_aspace,
        file_cap,
        read.len,
        image::Account {
            memmgr: memmgr.cap(),
            reserve,
        },
        ipc_buf,
        image::Shape::Contiguous,
        wait.file_deadline(read.len),
    )
    .and_then(|buffer| {
        let verified = image::verify(ctx, buffer.bytes(), read.name, read.roles())
            .map_err(|_| procmgr_errors::SIGNATURE_REFUSED)?;
        let body_len = verified.body.len() as u64;
        let (digest, pin) = (
            verified.attrs.body_hash,
            objsig::enrol::pin(verified.anchor.key),
        );
        let run = buffer.into_read_only()?;
        Ok((body_len, digest, pin, run))
    });
    drop(wait);
    match result
    {
        Ok((body_len, digest, pin, run)) =>
        {
            let answer = procmgr_labels::ReadVerifiedReply {
                body_len,
                region: run.region,
                pages: run.pages,
                digest,
                pin,
            };
            reply_verified_run(&answer, &run, memmgr.cap(), ctx, ipc_buf, reply);
        }
        Err(code) => reply.set_status(code),
    }
}

/// The account of the sender `badge`: a copy of its memmgr SEND, which the
/// guard deletes, and whether its budget node is a system-reserve node; once
/// its signature policy meets `admits`.
///
/// # Errors
///
/// `UNAUTHORIZED` when the policy does not meet `admits`; `OUT_OF_MEMORY`
/// when the SEND cannot be copied, or the sender has none;
/// `INVALID_BADGE` when no live process has the badge.
fn sender_account(
    badge: u64,
    ctx: &ProcmgrCtx,
    admits: impl FnOnce(objsig::RoleSet) -> bool,
) -> Result<(process::CapGuard, bool), u64>
{
    let mut reserve = false;
    let mut admitted = false;
    let memmgr = {
        let state = ctx.tables.lock();
        state
            .table
            .find_by_badge(badge)
            .map(|entry| {
                reserve = entry.reserve;
                admitted = admits(entry.sign_roles);
                entry.memmgr_send_cap
            })
            .map(|cap| {
                if cap == 0
                {
                    None
                }
                else
                {
                    syscall::cap_derive(cap, syscall::RIGHTS_ALL).ok()
                }
            })
    };
    match memmgr
    {
        Some(Some(cap)) if !admitted =>
        {
            let _ = syscall::cap_delete(cap);
            Err(procmgr_errors::UNAUTHORIZED)
        }
        Some(Some(cap)) => Ok((process::CapGuard::new(cap), reserve)),
        Some(None) => Err(procmgr_errors::OUT_OF_MEMORY),
        None => Err(procmgr_errors::INVALID_BADGE),
    }
}

/// Reply to a `READ_VERIFIED` with `answer`'s words and the verified run
/// `run`, moving its cap to the sender. A run the reply cannot deliver goes
/// back to the sender's account, which `memmgr` names.
fn reply_verified_run(
    answer: &procmgr_labels::ReadVerifiedReply,
    run: &image::ReadOnlyRun,
    memmgr: u64,
    ctx: &ProcmgrCtx,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    let answer = IpcMessage::builder(procmgr_errors::SUCCESS)
        .words(0, &answer.words())
        .cap(run.cap)
        .build();
    if !reply_now(reply, &answer, ctx.self_endpoint, ipc_buf)
    {
        // The cap stayed in procmgr's CSpace: the sender is gone or could not
        // take it, so the run goes back to its account.
        release_region(memmgr, run.cap, run.region, ipc_buf);
    }
}

/// Handle `SNAPSHOT`: capture the live process `data[0]` names into a memory
/// object sealed on the account `caps[0]`, a memmgr SEND the sender presents
/// ([`snapshot::capture`]; `services/procmgr/docs/ipc-interface.md`
/// § Label 33: `SNAPSHOT`). Wire layout: [`procmgr_labels::SNAPSHOT`].
///
/// The request is checked, and the target taken ([`capture_target`]), under
/// the table lock, so a teardown of the target meanwhile leaves caps that name
/// its objects or that the kernel refuses, never another cap that took the
/// slot. The capture calls the account, a server its sender chose: a checked request is admitted under the bound on such
/// requests, or refused `BUSY` with every cap it delivered
/// ([`client_wait::ClientWait::admit`]), and stays counted until its reply
/// and the release of an object the reply did not deliver are done. The
/// capture holds no lock, and takes this worker for its length. The account
/// cap of a request not refused `BUSY` is deleted on every path.
fn handle_snapshot(req: &Request<'_>, ipc_buf: *mut u64, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    let account = req.cap(0);
    let mut image_ref = 0;
    let target = {
        let table = &mut ctx.tables.lock().table;
        process_table::snapshot_target(table, req.word(0), account)
            .map_err(|refusal| {
                snapshot::Failure::code(process_table::SnapshotRefusal::code(refusal), "target")
            })
            .and_then(|entry| {
                image_ref = entry.image_ref;
                capture_target(&ctx.tables, entry)
            })
    };
    // Logged, when it is, after the table lock.
    let target = target.map_err(snapshot::Failure::reported);
    // A checked request is admitted, or refused `BUSY` before procmgr
    // releases or calls any cap it delivered.
    let wait = match target
    {
        Ok(_) => match client_wait::ClientWait::admit(req, ctx, ipc_buf, reply)
        {
            Some(wait) => Some(wait),
            None => return,
        },
        Err(_) => None,
    };
    let account = process::CapGuard::new(account);
    let captured = target.and_then(|target| {
        let target = with_image(target, image_ref);
        snapshot::capture(&capture_context(ctx, ipc_buf), &target, account.cap(), None)
    });
    let _ = reply_captured(captured, ipc_buf, ctx.self_endpoint, reply);
    // The account's server is done with only now: an object the reply did
    // not deliver was released on it.
    drop(wait);
}

/// Handle `QUIESCE`: record or end the sender's quiesce point
/// (`services/procmgr/docs/ipc-interface.md` § Label 34: `QUIESCE`;
/// docs/checkpoint-restore.md § Quiesce point). The request gate serves it on
/// a client badge alone, so the badge is the sender's own. Wire layout:
/// [`procmgr_labels::QUIESCE`]. The Notification of a refused request is
/// deleted; an ended point's Notification is
/// deleted after the table lock. A point whose entry reply cannot be
/// delivered is ended again: its sender is no longer waiting at it.
fn handle_quiesce(req: &Request<'_>, ipc_buf: *mut u64, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    let notify = process::CapGuard::new(req.cap(0));
    let mut recorded = None;
    let code = match procmgr_labels::QuiesceRequest::decode(req.message())
    {
        Some(procmgr_labels::QuiesceRequest::End) =>
        {
            let ended = ctx.tables.lock().table.quiesce_end(req.badge());
            ended.map_or_else(
                |code| code,
                |freed| {
                    drop(process::CapGuard::new(freed));
                    procmgr_errors::SUCCESS
                },
            )
        }
        Some(procmgr_labels::QuiesceRequest::Enter {
            restore_sp,
            notify: cap,
        }) if is_notify_cap(cap) =>
        {
            let entered = ctx
                .tables
                .lock()
                .table
                .quiesce_enter(req.badge(), restore_sp, cap);
            match entered
            {
                Ok(generation) =>
                {
                    // The entry owns the Notification from here.
                    let _ = notify.disarm();
                    recorded = Some(generation);
                    procmgr_errors::SUCCESS
                }
                Err(code) => code,
            }
        }
        _ => procmgr_errors::INVALID_ARGUMENT,
    };
    let delivered = reply_status_now(reply, code, ctx.self_endpoint, ipc_buf);
    if let Some(generation) = recorded.filter(|_| !delivered)
    {
        let freed = ctx
            .tables
            .lock()
            .table
            .quiesce_end_at(req.badge(), generation);
        drop(process::CapGuard::new(freed));
    }
}

/// Whether `cap` is a Notification cap with the right to signal it.
fn is_notify_cap(cap: u64) -> bool
{
    syscall::cap_info(cap, syscall_abi::CAP_INFO_TAG_RIGHTS).is_ok_and(|packed| {
        let tag = (packed >> 32) & 0xFF;
        tag == u64::from(syscall_abi::CAP_TAG_NOTIFICATION)
            && packed & syscall_abi::RIGHTS_NTF_NOTIFY != 0
    })
}

/// Handle `CHECKPOINT`: capture the process the handle names at its quiesce
/// point into a memory object sealed on the account `caps[0]`, as
/// [`handle_snapshot`] captures, with a checkpoint section
/// (`services/procmgr/docs/ipc-interface.md` § Label 35: `CHECKPOINT`;
/// docs/checkpoint-restore.md § Checkpoint). The request gate serves it on a
/// process handle alone. Wire layout: [`procmgr_labels::CHECKPOINT`].
///
/// The point is found, and the target's caps derived, under the table lock.
/// A checked request is admitted under the bound on the requests waiting on
/// servers their senders chose, counted under the process the handle names,
/// or refused `BUSY` with every cap it delivered, as [`handle_snapshot`]
/// admits. Under the hold the capture checks, under the table lock again,
/// that the point it found is still recorded, and takes a copy of its
/// Notification. A complete capture whose reply is delivered signals that
/// copy, so the process learns a checkpoint of its point reached its
/// controller; any other outcome signals nothing. The copy is deleted on
/// every path.
fn handle_checkpoint(req: &Request<'_>, ipc_buf: *mut u64, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    use ipc::procmgr_snapshot::{Checkpoint, Image};
    let account = req.cap(0);
    let mut image_ref = 0;
    let found = {
        let table = &mut ctx.tables.lock().table;
        process_table::quiesce::checkpoint_target(table, req.badge(), account)
            .map_err(|refusal| {
                snapshot::Failure::code(
                    process_table::quiesce::CheckpointRefusal::code(refusal),
                    "target",
                )
            })
            .and_then(|(entry, point)| {
                image_ref = entry.image_ref;
                let section = Checkpoint {
                    restore_sp: point.restore_sp,
                    process_info_va: entry.process_info_va,
                    // Read from the process's `ProcessInfo` under the hold.
                    ipc_buffer_va: 0,
                    stack_top: entry.stack_top_vaddr,
                    tls_base: entry.tls_base_va,
                    args_offset: 0,
                    args_bytes: 0,
                    args_count: 0,
                    env_offset: 0,
                    env_bytes: 0,
                    env_count: 0,
                    declarations: checkpoint_declarations(entry),
                    image: Image {
                        hash: entry.image_key.hash,
                        len: entry.image_key.len,
                    },
                };
                Ok((
                    capture_target(&ctx.tables, entry)?,
                    section,
                    point.generation,
                ))
            })
    };
    // Logged, when it is, after the table lock.
    let found = found.map_err(snapshot::Failure::reported);
    // As for `SNAPSHOT`: admitted, or refused `BUSY` before procmgr releases
    // or calls any cap the request delivered.
    let wait = match found
    {
        Ok(_) => match client_wait::ClientWait::admit(req, ctx, ipc_buf, reply)
        {
            Some(wait) => Some(wait),
            None => return,
        },
        Err(_) => None,
    };
    let account = process::CapGuard::new(account);
    let captured = found.and_then(|(target, section, generation)| {
        let target = with_image(target, image_ref);
        let mut check = || {
            let table = &ctx.tables.lock().table;
            table
                .quiesce_notify(req.badge(), generation)
                .and_then(|cap| {
                    syscall::cap_derive(cap, syscall_abi::RIGHTS_NTF_NOTIFY)
                        .map(process::CapGuard::new)
                        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)
                })
        };
        let mut consent = snapshot::Consent {
            check: &mut check,
            section,
        };
        snapshot::capture(
            &capture_context(ctx, ipc_buf),
            &target,
            account.cap(),
            Some(&mut consent),
        )
    });
    // The copy is taken out before the reply consumes the capture, and is
    // deleted when it drops, after the signal.
    let (captured, notify) = match captured
    {
        Ok(mut c) =>
        {
            let notify = core::mem::replace(&mut c.notify, process::CapGuard::new(0));
            (Ok(c), notify)
        }
        Err(code) => (Err(code), process::CapGuard::new(0)),
    };
    let complete = captured.as_ref().is_ok_and(|c| c.complete);
    if reply_captured(captured, ipc_buf, ctx.self_endpoint, reply) && complete
    {
        let _ = syscall::notification_send(notify.cap(), 1);
    }
    // As for `SNAPSHOT`, counted until the release of an object the reply
    // did not deliver is done.
    drop(wait);
}

/// The declarations a checkpoint of `entry` records (`CHECKPOINT_*`).
fn checkpoint_declarations(entry: &process::ProcessEntry) -> u64
{
    use ipc::procmgr_snapshot::{
        CHECKPOINT_NO_CORE, CHECKPOINT_NO_DEBUG, CHECKPOINT_PRIVATE_IMAGE,
    };
    [
        (entry.no_debug, CHECKPOINT_NO_DEBUG),
        (entry.no_core, CHECKPOINT_NO_CORE),
        (entry.image_ref == 0, CHECKPOINT_PRIVATE_IMAGE),
    ]
    .into_iter()
    .filter(|(set, _)| *set)
    .fold(0, |bits, (_, bit)| bits | bit)
}

/// The context a capture on this worker runs in.
fn capture_context(ctx: &ProcmgrCtx, ipc_buf: *mut u64) -> snapshot::Context<'_>
{
    snapshot::Context {
        tables: &ctx.tables,
        memmgr_ep: ctx.memmgr_ep,
        ipc_buf,
    }
}

/// The capture target of `entry`, taken under the table lock the caller
/// holds: the caps of its address space and main thread, derived, and the
/// handles of its registered threads ([`registered_threads`]). The image is
/// attached after the lock ([`with_image`]).
///
/// # Errors
/// `OUT_OF_MEMORY` when a cap cannot be derived or the heap refuses the
/// thread list, its step and the derive's error carried for the caller to
/// log after the lock ([`snapshot::Failure::reported`]).
fn capture_target(
    tables: &process::Tables,
    entry: &mut process::ProcessEntry,
) -> Result<snapshot::Target, snapshot::Failure>
{
    let derive = |cap| {
        syscall::cap_derive(cap, syscall::RIGHTS_ALL)
            .map(process::CapGuard::new)
            .map_err(|e| snapshot::Failure::failed("target-caps", e))
    };
    let (aspace, thread) = (derive(entry.aspace_cap)?, derive(entry.thread_cap)?);
    Ok(snapshot::Target {
        badge: entry.badge,
        aspace,
        thread,
        registered: registered_threads(tables, entry)?,
        memmgr_badge: entry.memmgr_badge,
        load_bias: entry.image.load_bias,
        image: None,
    })
}

/// `target` with the image it attaches, by its reference `image_ref`, taken
/// under the image cache's lock alone: a teardown meanwhile drops the
/// reference, and the capture then names no image, memmgr writing the pages
/// it attaches as any other object's.
fn with_image(mut target: snapshot::Target, image_ref: u64) -> snapshot::Target
{
    target.image =
        image_cache::snapshot_image(image_ref).map(|(handle, key)| snapshot::TargetImage {
            handle: process::CapGuard::new(handle),
            image: ipc::procmgr_snapshot::Image {
                hash: key.hash,
                len: key.len,
            },
        });
    target
}

/// Reply to a capture's sender with its object, or with its error, through
/// the worker's slot `reply`, sent now ([`reply_now`]): the release of an
/// undelivered object and the caller's deletion of the account cap follow it.
/// Return whether a reply with the object was delivered. An object the reply
/// cannot deliver is released: the sender is gone or could not take the
/// handle.
fn reply_captured(
    captured: Result<snapshot::Captured, u64>,
    ipc_buf: *mut u64,
    service_ep: u64,
    reply: &mut Reply,
) -> bool
{
    match captured
    {
        Ok(captured) =>
        {
            let complete = if captured.complete
            {
                ipc::procmgr_snapshot::SNAPSHOT_COMPLETE
            }
            else
            {
                0
            };
            let answer = IpcMessage::builder(procmgr_errors::SUCCESS)
                .word(0, captured.pages)
                .word(1, complete)
                .cap(captured.handle)
                .build();
            let delivered = reply_now(reply, &answer, service_ep, ipc_buf);
            if !delivered
            {
                snapshot::release_object(captured.handle, captured.budget, ipc_buf);
            }
            delivered
        }
        Err(code) =>
        {
            reply_status_now(reply, code, service_ep, ipc_buf);
            false
        }
    }
}

/// The handles of `entry`'s registered threads, swept first so no thread
/// that exited is listed, each with its `ATTACH_PROCESS` index, for a capture
/// to record their state ([`snapshot::TargetThread::cap`]). The capture reads
/// through procmgr's own caps and hands none out.
///
/// # Errors
/// `OUT_OF_MEMORY` when the heap refuses the list.
fn registered_threads(
    tables: &process::Tables,
    entry: &mut process::ProcessEntry,
) -> Result<Vec<snapshot::TargetThread>, snapshot::Failure>
{
    process::sweep_registry(tables, entry);
    let mut out = Vec::new();
    out.try_reserve_exact(entry.threads.len())
        .map_err(|_| snapshot::Failure::oom("threads-heap"))?;
    for i in 0..entry.threads.len()
    {
        let Some(thread) = entry.threads.get(i)
        else
        {
            break;
        };
        out.push(snapshot::TargetThread {
            index: (i as u64).saturating_add(1),
            cap: thread.cap,
        });
    }
    Ok(out)
}

/// The object a create loads its child from.
enum Object<'a>
{
    /// A signed object (`CREATE_PROCESS`, `CREATE_FROM_FILE`), verified
    /// under the name the request gives.
    Signed
    {
        source: ObjectSource,
        /// The source cap, deleted when the guard drops, after the object is
        /// read or on any earlier failure.
        cap: process::CapGuard,
        /// The object's length in bytes, data word 0.
        len: u64,
        /// The name the object must be signed under.
        name: &'a [u8],
        /// The deadline of a file's read
        /// ([`client_wait::ClientWait::file_deadline`]);
        /// [`Deadline::PASSED`] for a module, whose read calls no server.
        deadline: Deadline,
    },
    /// An app's executable (`CREATE_FROM_APP`), found and checked through
    /// its verified seal ([`app_create::load`]).
    App(app_create::AppObject<'a>),
    /// An agent's executable (`CREATE_UNSEALED`), which no signature names
    /// ([`unsealed::create`]).
    Unsealed(unsealed::UnsealedObject<'a>),
}

/// What [`create_child`] takes from a checked create request.
struct CreateRequest<'a>
{
    label: u64,
    object: Object<'a>,
    creator_ep: u64,
    argv_env: Option<process::ArgvEnvRequest>,
    argv_env_cap: u64,
    /// The checkpoint's object handle of a `CREATE_RESTORE` request, zero
    /// otherwise; `create_child` owns it.
    snapshot: u64,
    relay: u64,
}

/// Read a create's object (`read`) once into a buffer granted on the child's
/// `account`: a module's copy ([`image::read_module`]) or a file's
/// ([`image::read_file`], within the read's deadline), whose create
/// [`handle_create`] admitted under the bound on the requests waiting on
/// servers their senders chose ([`client_wait`]).
///
/// # Errors
///
/// The read's code.
fn read_object(
    ctx: &ProcmgrCtx,
    read: SignedRead,
    account: image::Account,
    ipc_buf: *mut u64,
) -> Result<image::ImageBuffer, u64>
{
    match read.kind
    {
        ObjectSource::Module =>
        {
            let buffer = image::read_module(
                ctx.self_aspace,
                read.cap.cap(),
                read.len,
                account.memmgr,
                ipc_buf,
            );
            drop(read.cap);
            buffer
        }
        ObjectSource::File => image::read_file(
            ctx.self_aspace,
            read.cap.disarm(),
            read.len,
            account,
            ipc_buf,
            image::Shape::BestEffort,
            read.deadline,
        ),
    }
}

/// Create the child of a checked request: register it with memmgr, copy its
/// argv and env, read its object once into a buffer on its account
/// ([`image::read_module`], [`image::read_file`]), verify the copy under the
/// request's name and `sched`'s signature policy ([`image::verify`]), narrow
/// the policy by the verified role set, check that the image serves the
/// body's release ([`process::ServedBody::check`]), and load the body
/// (`process::create_process_from_bytes`), its read-only segments shared with
/// the binary's other instances unless the label sets
/// `procmgr_labels::CREATE_PRIVATE_IMAGE` or the creator carries the
/// private-image tree attribute
/// (`process_table::ProcessTable::creates_private`). The buffer goes back to memmgr
/// before the registration settles. Single exit: any failure, a refused
/// signature among them, creates nothing and releases what it took.
///
/// A create from an app (`Object::App`) reads its executable instead through
/// the app's verified seal, on the same account ([`app_create::load`]), takes
/// the app role alone as its policy
/// (`process_table::sign_policy::app_child_roles`), and records the app's
/// identity on the child's entry once the child exists
/// (`process_table::ProcessTable::record_app`).
///
/// A create of an agent (`Object::Unsealed`) reads the file its creator
/// walked and loads it with no signature check, private, with the app role
/// alone as its policy, and records its creator's identity on its entry,
/// marked an agent ([`unsealed::create`]).
///
/// A restore (`procmgr_labels::CREATE_RESTORE`) first opens the checkpoint
/// whose object handle the request carries ([`restore::Source::open`]),
/// takes the child's argv and env from it, loads the verified body at the
/// checkpoint's layout with its bootstrap surfaces' bytes, private when the
/// checkpoint declares its image private, and, once the child exists,
/// makes its regions again ([`restore::Regions::remake`]); a failure there
/// destroys the child (docs/checkpoint-restore.md § Restore creation).
///
/// # Errors
/// `LIMIT` when memmgr refuses the registration with `LIMIT` (the node the
/// child's node would go under, the creator's or the one a
/// `CREATE_CHARGE_NODE` handle names, is `memmgr_labels::MAX_NODE_DEPTH`
/// deep), `OUT_OF_MEMORY` when memmgr does not register the child
/// otherwise; the argv/env
/// copy's code ([`process::ArgvEnvCopyError::code`]); the read's code;
/// `SIGNATURE_REFUSED` when the object does not verify; an app's codes
/// ([`app_create::load`]); `INVALID_ELF` or
/// `RELEASE_NOT_SERVED` when the body is refused by its check; the load's
/// code;
/// for a restore, the checkpoint's codes (`INVALID_ARGUMENT` for a handle
/// memmgr does not take, `NOT_RESTORABLE` for an object or a layout that
/// is not a restorable checkpoint of this body) and the regions'.
fn create_child(
    ctx: &ProcmgrCtx,
    request: CreateRequest<'_>,
    sched: &mut process::ChildSched,
    ipc_buf: *mut u64,
) -> Result<process::CreateResult, u64>
{
    // procmgr owns the object handle from here on every path.
    let snapshot = (request.snapshot != 0).then(|| process::CapGuard::new(request.snapshot));
    // The protocol the create's creator endpoint serves, refused before
    // anything is acquired for the child.
    let creator = process::CreatorEndpoint {
        cap: request.creator_ep,
        rounds: process_table::creator::create_rounds(request.label, request.creator_ep)?,
    };
    // memmgr's badged SEND for the child: every page procmgr takes for the
    // child, the object's buffer included, is billed to the child's record
    // from the moment it leaves the pool. The guard owns the registration
    // until the child's table entry does: on a failed create it retires the
    // record (PROCESS_DIED, which returns every page already billed to the
    // child) and drops the slot, except after an argv/env copy window that
    // would not unmap, whose record `settle_failed_argv_env` withholds.
    // A child outside every session tree may read the full pool status
    // (`memmgr_labels::POOL_STATUS`) and holds the service registry
    // (`ProcessInfo.service_registry_cap`); one in a session reads the
    // coarse status alone and holds no registry, its wall clock coming by
    // name (`process_abi::TIMED_NAME`). The creator's tree attributes never
    // change once it is inserted, so the reservation below records the same
    // tree.
    let in_session = ctx
        .tables
        .lock()
        .table
        .creates_in_session(sched.creator, sched.on);
    sched.budget.pool_status = !in_session;
    let registration = register_with_memmgr(ctx.memmgr_ep, &sched.budget, ipc_buf);
    let mms = process::MemmgrSendGuard::new(registration, ctx.memmgr_ep, ipc_buf);
    if mms.cap() == 0
    {
        // `LIMIT` when the node the child's node would go under, the
        // creator's or a `CREATE_CHARGE_NODE` handle's, is as deep as a
        // budget chain goes (`memmgr_labels::MAX_NODE_DEPTH`); out of memory
        // otherwise.
        return Err(process_table::memmgr_refusal(registration.refusal));
    }

    // The child's log source, before anything is loaded for it.
    let (log_send_source, log_source) = child_log_source(ctx, sched)?;
    sched.log_source = log_source.cap();

    // A restore's checkpoint, read through a window on the child's account,
    // which drops before the registration settles.
    let source = snapshot
        .map(|handle| {
            restore::Source::open(handle, ctx.memmgr_ep, ctx.self_aspace, mms.cap(), ipc_buf)
        })
        .transpose()?;
    // A checkpoint that declares its process undebuggable or core-less is not
    // restored below a creator of a tree marked no-opt-out, whose processes
    // may make neither declaration (`procmgr_labels::TREE_NO_OPT_OUT`).
    if source
        .as_ref()
        .is_some_and(|s| s.layout().checkpoint.opted_out())
        && let Err(code) = ctx.tables.lock().table.restores_declared(sched.creator)
    {
        return Err(code);
    }

    // The child's checked copy of the argv and env, on its account; a
    // malformed blob refuses the create here.
    let argv_env = match child_argv_env(ctx, &request, source.as_ref(), mms.cap(), ipc_buf)
    {
        Ok(argv_env) => argv_env,
        Err(e) => return Err(refuse_argv_env(source, mms, e)),
    };

    let account = image::Account {
        memmgr: mms.cap(),
        reserve: sched.budget.reserve,
    };
    let loader = Loader {
        ctx,
        universals: process::UniversalCaps {
            procmgr_endpoint: ctx.self_endpoint,
            log_send_source,
            memmgr_endpoint: mms.cap(),
            memmgr_badge: mms.badge(),
            memmgr_max: mms.max(),
            registry_send_source: if in_session { 0 } else { ctx.registry_ep },
            sched_baseline: ctx.sched_baseline,
            paging: process::Paging::of_label(request.label),
            handle: process_table::CreatorHandle::of_label(request.label),
            self_memmgr_ep: ctx.memmgr_ep,
        },
        creator,
        relay: request.relay,
        argv_env,
        sharing: child_sharing(ctx, request.label, source.as_ref(), sched.creator),
        source: source.as_ref(),
        ipc_buf,
    };
    let mut result = load_object(request.object, account, sched, loader);
    let regions = source.map(restore::Source::into_regions);
    mms.settle(&mut result);
    // The child's entry owns its log source once it is inserted; a child
    // made and then discarded below deleted it with its entry, and the
    // guard's delete of that stale handle is refused.
    if result.is_ok()
    {
        let _ = log_source.disarm();
    }
    if let (Ok(created), Some(regions)) = (&result, &regions)
        && let Err(code) = remake_regions(ctx, created.badge, regions, ipc_buf)
    {
        discard_created(created, ctx, ipc_buf);
        return Err(code);
    }
    result
}

/// Load the child from `object` on its `account` with `loader`, as its kind
/// says: a signed object ([`create_signed`]), an app's executable
/// ([`create_app`]) or an agent's ([`unsealed::create`]). Each kind's
/// buffer goes back to memmgr before the caller settles the registration.
/// Kept out of line, so that [`create_child`]'s frame holds no kind's
/// arguments.
///
/// # Errors
/// The kind's codes.
#[inline(never)]
fn load_object(
    object: Object<'_>,
    account: image::Account,
    sched: &mut process::ChildSched,
    loader: Loader<'_>,
) -> Result<process::CreateResult, u64>
{
    match object
    {
        Object::Signed {
            source: kind,
            cap,
            len,
            name,
            deadline,
        } => create_signed(
            SignedRead {
                kind,
                cap,
                len,
                deadline,
            },
            name,
            account,
            sched,
            loader,
        ),
        Object::App(app) => create_app(app, account, sched, loader),
        Object::Unsealed(object) => unsealed::create(object, account, sched, loader),
    }
}

/// How a create of label `label` below the creator `creator` shares its
/// image: a checkpoint `source` of a private image restores private, and a
/// creator that carries the private-image tree attribute creates private;
/// otherwise as the label asks.
fn child_sharing(
    ctx: &ProcmgrCtx,
    label: u64,
    source: Option<&restore::Source>,
    creator: u64,
) -> process::Sharing
{
    if source.is_some_and(restore::Source::private_image)
        || ctx.tables.lock().table.creates_private(creator)
    {
        process::Sharing::Private
    }
    else
    {
        process::Sharing::of_label(label)
    }
}

/// The log source of the child of the create `sched` places: the source its
/// `log_send_cap` is minted from at its create, and the copy of its
/// creator's source its entry keeps (`ChildSched::log_source`), which the
/// guard deletes unless the create succeeds. A child created on a session
/// creator gets neither: its tree configuration states its source, and its
/// start installs the cap (`procmgr_labels::TREE_LOG_SOURCE`). A child of a
/// process whose source is a session's gets a copy of it, derived under the
/// table lock while the creator's entry holds it; every other child is
/// minted from procmgr's master log source, which it keeps no copy of.
///
/// # Errors
/// `OUT_OF_MEMORY` when the copy cannot be derived: a creator whose source
/// a session's end revoked is refused, so none of its children logs to the
/// master endpoint in its session's stead.
fn child_log_source(
    ctx: &ProcmgrCtx,
    sched: &process::ChildSched,
) -> Result<(u64, process::CapGuard), u64>
{
    if sched.on == process_table::CreateOn::SessionCreator
    {
        return Ok((0, process::CapGuard::new(0)));
    }
    let tables = ctx.tables.lock();
    let source = tables
        .table
        .find_by_badge(sched.creator)
        .map_or(0, |creator| creator.log_source);
    if source == 0
    {
        return Ok((ctx.log_ep, process::CapGuard::new(0)));
    }
    let copy = syscall::cap_derive(source, syscall::RIGHTS_EP_SEND)
        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
    drop(tables);
    Ok((copy, process::CapGuard::new(copy)))
}

/// What every create loads its checked body with
/// (`process::create_process_from_bytes`), the same for each object.
struct Loader<'r>
{
    ctx: &'r ProcmgrCtx,
    universals: process::UniversalCaps,
    creator: process::CreatorEndpoint,
    relay: u64,
    argv_env: process::ChildArgvEnv,
    sharing: process::Sharing,
    source: Option<&'r restore::Source>,
    ipc_buf: *mut u64,
}

impl Loader<'_>
{
    /// Load `body`, the binary `image_key` names, as the child placed by
    /// `sched`, whose `ProcessInfo` names `exec`. The binary is named by
    /// its body, which the child's entry keeps; a creator's private image
    /// shares nothing (services/procmgr/README.md § Image Sharing).
    fn load(
        self,
        body: process::ServedBody<'_>,
        image_key: &process_table::image_share::ImageKey,
        exec: process::ExecName<'_>,
        sched: process::ChildSched,
    ) -> Result<process::CreateResult, u64>
    {
        process::create_process_from_bytes(
            body,
            self.ctx.self_aspace,
            &self.ctx.tables,
            self.ctx.self_endpoint,
            self.creator,
            &self.universals,
            self.argv_env,
            &self.ctx.deaths,
            self.relay,
            sched,
            &process::Image {
                key: image_key,
                exec,
            },
            self.sharing,
            self.source,
            self.ipc_buf,
        )
    }
}

/// The read of a signed object a create loads: from a module or a file
/// (`kind`), `len` bytes from `cap`, which the read takes, the calls of a
/// file's read bounded by `deadline` as well.
struct SignedRead
{
    kind: ObjectSource,
    cap: process::CapGuard,
    len: u64,
    deadline: Deadline,
}

/// Create the child of a signed object: `read` it once into a buffer on the
/// child's `account` ([`read_object`]), verify the
/// copy under `name` in the creator's roles less the app role, in which a
/// seal is signed ([`image::verify`]), narrow `sched`'s policy by the verified
/// role set, check that the image serves the body's release, and load it.
/// The buffer goes back to memmgr on return.
///
/// # Errors
/// The read's code; `SIGNATURE_REFUSED` when the object does not verify;
/// `INVALID_ELF` or `RELEASE_NOT_SERVED` when the body is refused by its
/// check; the load's code.
fn create_signed(
    read: SignedRead,
    name: &[u8],
    account: image::Account,
    sched: &mut process::ChildSched,
    loader: Loader<'_>,
) -> Result<process::CreateResult, u64>
{
    let buffer = read_object(loader.ctx, read, account, loader.ipc_buf)?;
    let image_roles = process_table::sign_policy::image_roles(sched.sign_roles);
    let verified = image::verify(loader.ctx, buffer.bytes(), name, image_roles)
        .map_err(|_| procmgr_errors::SIGNATURE_REFUSED)?;
    sched.sign_roles =
        process_table::sign_policy::child_roles(sched.sign_roles, verified.attrs.roles);
    // Every create loads only a body the image serves.
    let body = process::ServedBody::check(verified.body, name)?;
    let image_key = process_table::image_share::ImageKey {
        hash: verified.attrs.body_hash,
        len: verified.attrs.body_len,
    };
    loader.load(body, &image_key, process::ExecName::NONE, *sched)
}

/// Create the child of an app: find its executable through the app's
/// verified seal, retained or read on the child's `account`
/// ([`app_create::load`]), which carries no signature of its own, give the
/// child the app role alone as its policy
/// (`process_table::sign_policy::app_child_roles`), check that the image
/// serves the body's release, load it, naming its executable in its
/// `ProcessInfo` (`app_create::LoadedApp::exec_name`), and record the app's
/// identity on its entry (`process_table::ProcessTable::record_app`). A body
/// this create read is then retained if it may be ([`retained::keep`]), and its
/// buffer goes back to memmgr on return.
///
/// # Errors
/// [`app_create::load`]'s codes; `INVALID_ELF` or `RELEASE_NOT_SERVED` when
/// the body is refused by its check; the load's code.
fn create_app(
    app: app_create::AppObject<'_>,
    account: image::Account,
    sched: &mut process::ChildSched,
    loader: Loader<'_>,
) -> Result<process::CreateResult, u64>
{
    let (ctx, ipc_buf) = (loader.ctx, loader.ipc_buf);
    let sharing = loader.sharing;
    let app = app_create::load(ctx, app, account, sharing, ipc_buf)?;
    sched.sign_roles = process_table::sign_policy::app_child_roles(sched.sign_roles);
    let body = process::ServedBody::check(app.body.bytes(), &app.exec)?;
    let created = loader.load(body, &app.key, app.exec_name(), *sched)?;
    // The child is suspended and its handle is only in the reply the create
    // has not made, so no request reads its identity before it is recorded.
    ctx.tables
        .lock()
        .table
        .record_app(created.badge, app.identity);
    // The bytes passed their line's check, the release check and the load.
    if let app_create::AppBody::Read(buffer) = &app.body
    {
        retained::keep(ctx.self_aspace, &app.key, sharing, buffer.bytes(), ipc_buf);
    }
    Ok(created)
}

/// Settle a create whose argv and env could not be taken (`e`) and return
/// its reply code. A restore's window `source` is on the child's account:
/// it goes back to memmgr, on the registration's SEND, before the
/// registration `mms` settles and that SEND is deleted.
fn refuse_argv_env(
    source: Option<restore::Source>,
    mms: process::MemmgrSendGuard,
    e: process::ArgvEnvCopyError,
) -> u64
{
    drop(source);
    process::settle_failed_argv_env(mms, e);
    e.code()
}

/// The child's argv and env, on its account at `child_memmgr`: a restored
/// child's are its checkpoint's ([`restore::Source::argv_env`]), any
/// other's a checked copy of the request's blobs
/// ([`process::copy_argv_env`]). The caller's argv/env cap is released once
/// its blobs are taken.
///
/// # Errors
/// The copy's error; a restore's code as an
/// [`process::ArgvEnvCopyError::Reply`].
fn child_argv_env(
    ctx: &ProcmgrCtx,
    request: &CreateRequest<'_>,
    source: Option<&restore::Source>,
    child_memmgr: u64,
    ipc_buf: *mut u64,
) -> Result<process::ChildArgvEnv, process::ArgvEnvCopyError>
{
    if let Some(source) = source
    {
        return source
            .argv_env(ctx.self_aspace, child_memmgr, ipc_buf)
            .map_err(process::ArgvEnvCopyError::Reply);
    }
    let argv_env = match &request.argv_env
    {
        Some(argv_env) => process::copy_argv_env(ctx.self_aspace, child_memmgr, ipc_buf, argv_env),
        None => Ok(process::ChildArgvEnv::empty()),
    };
    release_caps(&[request.argv_env_cap]);
    argv_env
}

/// Make the regions of the restored child `badge` again
/// ([`restore::Regions::remake`]) on a copy of its memmgr SEND, which its
/// entry holds; the create still owns the entry, so it is there. The copy
/// carries the grant right, since each `FILL_REGION` carries the object's
/// handle.
///
/// # Errors
/// `OUT_OF_MEMORY` when the copy cannot be had; the remake's codes.
fn remake_regions(
    ctx: &ProcmgrCtx,
    badge: u64,
    regions: &restore::Regions,
    ipc_buf: *mut u64,
) -> Result<(), u64>
{
    let memmgr = ctx
        .tables
        .lock()
        .table
        .find_by_badge(badge)
        .and_then(|entry| {
            syscall::cap_derive(entry.memmgr_send_cap, syscall::RIGHTS_EP_SEND_GRANT).ok()
        })
        .map(process::CapGuard::new)
        .ok_or(procmgr_errors::OUT_OF_MEMORY)?;
    regions.remake(memmgr.cap(), ipc_buf)
}

/// Delete the caps a create's reply would have carried and destroy the
/// child, which the create still owns: a restore whose regions could not be
/// made again ([`remake_regions`]).
fn discard_created(created: &process::CreateResult, ctx: &ProcmgrCtx, ipc_buf: *mut u64)
{
    release_caps(&[
        created.thread_for_caller,
        created.process_handle,
        created.node_handle,
    ]);
    endings::destroy_created(created.badge, ctx.memmgr_ep, ipc_buf, &ctx.tables);
}

/// Log a created child's image bias and its scheduling placement, after the
/// create's reply, so the creator waits on neither line, also when procmgr has
/// no log sender and sends its lines as it logs them
/// (`services/procmgr/README.md` § Log sender). The bias line is the one a
/// debugger reads the image's placement from
/// (`docs/userspace-memory-model.md` § Image Placement), and names the child,
/// since concurrent creates interleave their lines; no `ProcessInfo`
/// field carries the bias, and an `ET_EXEC` image, at bias 0, has none. The
/// scheduling line evidences every process's level and band in the boot log,
/// since no syscall reads a priority back.
fn log_spawn(result: &process::CreateResult, sched: process::ChildSched)
{
    if result.image_bias != 0
    {
        std::os::seraph::log!(
            "spawn image bias=0x{:x} ({})",
            result.image_bias,
            result.name
        );
    }
    std::os::seraph::log!(
        debug: "spawn priority={} band=[1,{}]",
        sched.priority,
        sched.band_max
    );
}

/// Long-lived procmgr state every request worker and the reaper share. The
/// cap fields are fixed for the lifetime of the process; the death set and
/// the tables are behind their locks (services/procmgr/README.md
/// § Concurrency).
pub struct ProcmgrCtx
{
    pub self_aspace: u64,
    /// procmgr's own `CSpace`, whose headroom each request tops up.
    pub self_cspace: u64,
    pub self_endpoint: u64,
    /// Un-badged SEND cap on the log endpoint received from init
    /// during procmgr's own bootstrap. Procmgr uses it as the
    /// `cap_derive_badge` source for minting a badged SEND cap per
    /// child it spawns (badge = the child's process badge). The
    /// minted cap is placed in the child's `ProcessInfo.log_send_cap`.
    /// Zero if init did not provide one (very early boot); children
    /// born in that window receive zero and silent-drop
    /// `std::os::seraph::log!`.
    pub log_ep: u64,
    /// Un-badged SEND cap on svcmgr's service endpoint, received from init
    /// during procmgr's own bootstrap. Used as the `cap_derive_badge` source
    /// for minting a per-child badged SEND (badge = the child's process
    /// badge), installed in the child's `ProcessInfo.service_registry_cap`
    /// so the child can issue `svcmgr_labels::QUERY_ENDPOINT` against svcmgr
    /// for service-name lookups; a child in a session tree receives none.
    /// Zero if init has not yet wired it; children born in that window
    /// receive zero and `registry_client::lookup` no-ops.
    pub registry_ep: u64,
    /// Badged SEND cap on memmgr's service endpoint, identifying procmgr.
    /// Used to mint per-child memmgr SENDs via `REGISTER_PROCESS`, to
    /// notify `PROCESS_DIED`, and as the destination for procmgr's own
    /// memory-cap allocations (memmgr auto-registers procmgr's badge at
    /// bootstrap so `REQUEST_MEMORY_CAPS` on this cap is allowed).
    pub memmgr_ep: u64,
    /// The death-notification event queues and the wait set that holds
    /// them alone (every queue under `WS_BADGE_DEATH`), which the reaper
    /// waits on. Every spawned child binds its main thread and its address
    /// space on the queues with `correlator = entry.badge`. A bind that grows
    /// the set funds the new queue or wait set from memmgr while the lock is
    /// held, an IPC call under a lock: memmgr calls no procmgr label, so the
    /// call cannot wait on the lock's holder. The init-reap lock is the one
    /// lock taken around this one (`init_reap::handle_register`); the table
    /// lock is never held with it.
    pub deaths: Mutex<death_set::DeathSet>,
    /// The process table and the recent-exits ring.
    pub tables: process::Tables,
    /// Procmgr's baseline `SchedControl` cap, delivered via its own
    /// `ProcessInfo.sched_control_cap` (band
    /// `[1, sched_policy::BASELINE_PRIORITY_MAX]`). The fan-out source for
    /// every child band (one `cap_copy_range` of the levels `[1, band_max]`
    /// into the child's `CSpace`) and the authority behind creating child
    /// threads at their assigned level. Zero if init delegated none; children
    /// are then created at the floor and cannot set any priority.
    pub sched_baseline: u64,
    /// The trust store every create's object is verified against
    /// ([`image::verify`]), parsed once from procmgr's copy, which lives for
    /// procmgr's life.
    pub trust_store: objsig::TrustStore<'static>,
    /// The certificates whose signature has verified, so each certificate of
    /// the chain every object of one signer carries is checked once; a memo,
    /// copied out and back by each verification ([`image::verify`]).
    pub cert_cache: Mutex<objsig::CertificateCache>,
    /// The roots of the app seals procmgr verified last, under their seal
    /// hash, root pin and the usage the verifying anchors gave that root
    /// (`process_table::app_read::SealCache`), which `READ_APP_FILE` and
    /// `CREATE_FROM_APP` read before they read a seal.
    pub seal_cache: Mutex<SealCache>,
    /// The requests waiting on servers their senders chose
    /// (`process_table::client_waits`, [`client_wait`]): file and app creates,
    /// verified reads, app file reads, a statement's reads and trust
    /// extensions, snapshots and checkpoints, bounded per sender and in all.
    pub client_waits: Mutex<ClientWaits>,
}
