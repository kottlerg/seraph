// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/src/main.rs

//! Seraph service manager — monitors services, detects crashes via a
//! growable set of death-notification event queues, and restarts them per
//! their restart policy.
//!
//! svcmgr is loaded from the root filesystem by init (via procmgr's
//! `CREATE_FROM_FILE`). Init serves svcmgr its handover endowment
//! over bootstrap rounds, then sends `HANDOVER_COMPLETE` through a SEND
//! badged `HANDOVER_BADGE` (a client badge carrying `HANDOVER_AUTHORITY`) and
//! exits. svcmgr runs for the lifetime of the system.
//!
//! Every supervised service other than memmgr and procmgr has two death
//! observers on svcmgr's death queues: one on its main thread and one on its
//! address space, which posts the first terminal end of any of its threads, a
//! fault or a `sys_aspace_exit`. memmgr's and procmgr's are on the core-death
//! queue instead (`observe_core_deaths`), whose entries pwrmgr acts on; only
//! the resync finds such a death here. Both observers post the service's
//! `DeathTag`, its table slot and instance, as the correlator; a further queue joins when
//! every pool is out of nodes. The main wait set, which `death_set::DeathSet`
//! owns and widens as the queues fill it, holds the service endpoint (badge
//! 0), every death queue (badge 1) and the memory-pressure Notification
//! (badge 2), which wakes a restart that waits for memory. On death wakeup
//! svcmgr drains the queues and routes each payload to its `ServiceEntry` via
//! the tag, dropping a post of an instance already routed. A stop is served by a
//! thread of its own, on an endpoint of its own (`stop.rs`), which posts the
//! death of the service it stopped to the first death queue.
//! Multiplexing avoids consuming a wait-set slot per supervised process.
//!
//! See `svcmgr/docs/ipc-interface.md` and `svcmgr/docs/restart-protocol.md`.

mod arch;
mod bounded_file;
mod classes;
mod config;
mod death_queues;
mod definitions;
mod emergency;
mod endowed_servers;
mod headroom;
mod log_turn;
mod restart;
mod service;
mod stop;

use definitions::reconcile::{PendingRegistration, ServiceTable};
use ipc::gate::{Admitted, gate};
use ipc::serve::Reply;
use ipc::svcmgr_labels::Op;
use ipc::{IpcMessage, svcmgr_labels};
use registry::{Resolver, Visibility};
use service::bootstrap_caps;
use std::os::seraph::{StartupInfo, startup_info};
use svcmgr_defs::DeathTag;
use svcmgr_defs::drivers_dir;
use svcmgr_defs::held_lines::{Hangs, KillOf, Line, SinkHeld};
use svcmgr_defs::launch_retry;
use svcmgr_defs::memory_wait::{MemoryWaits, Timer, Waiters, Wake};
use svcmgr_defs::serial_clients::{Release, SINK_OPEN_BOUND_MS, Step, shorter_timeout};
use svcmgr_defs::sink_watch::{
    Due, GATE_LINES_RETRY_MS, HungLine, Kill, KillLines, Killed, NotOpenLine, OpenLine, SinkStart,
    Watch, kill_lines,
};
use syscall_abi::SyscallError;

/// Monotonic time since the first call, in nanoseconds, for the windowed
/// restart budget. Saturates rather than wraps.
pub(crate) fn now_ns() -> u64
{
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let start = START.get_or_init(std::time::Instant::now);
    u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

// ── Halt ───────────────────────────────────────────────────────────────────

/// Halt the CPU in an infinite loop. Used on unrecoverable failures.
pub fn halt_loop() -> !
{
    loop
    {
        arch::current::halt();
    }
}

// ── Entry point ────────────────────────────────────────────────────────────

fn main() -> !
{
    std::os::seraph::log::register_name(b"svcmgr");
    let info = startup_info();

    // IPC buffer was registered by `std::os::seraph::_start`. The raw
    // pointer is all the new `ipc::ipc_call`/`ipc_recv`/`ipc_reply` and
    // `ipc::bootstrap::*` wrappers need.
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "IPC buffer is page-aligned by the boot protocol"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();

    // State is created before the endowment is drained so `bootstrap_caps`
    // can park the substrate `(name, thread_cap)` pairs directly in
    // `state.pending`; `HANDOVER_COMPLETE` reconciles them later.
    let mut state = SvcmgrState {
        table: ServiceTable::new(),
        pending: Vec::new(),
        registry: registry::Registry::new(),
        handover_done: false,
        deferred: None,
        shutdown_held: false,
    };

    let Some(caps) = bootstrap_caps(info, ipc_buf, &mut state.pending)
    else
    {
        syscall::thread_exit();
    };

    std::os::seraph::log!("started");

    if caps.service_ep == 0
    {
        std::os::seraph::log!(error: "no service endpoint");
        halt_loop();
    }
    if info.procmgr_endpoint == 0
    {
        std::os::seraph::log!(error: "no procmgr endpoint");
        halt_loop();
    }

    // The main wait set, holding the service endpoint, room for the
    // memory-pressure Notification and the log sink's open Notification
    // (`event_loop`), and the first death queue; further queues join it as
    // pools run out, and it is replaced by a wider one as they fill it.
    let Some(deaths) = death_set::DeathSet::new(
        caps.service_ep,
        WS_BADGE_SERVICE,
        2,
        WS_BADGE_DEATHS,
        death_queues::DEATHS_EQ_CAPACITY,
        death_queues::FIRST_POOL_OBSERVERS,
    )
    else
    {
        std::os::seraph::log!(error: "main wait set not created");
        halt_loop();
    };

    // Before any service that takes the stop authority is launched.
    let Some(stop_ep) = stop::start(&deaths)
    else
    {
        halt_loop();
    };

    // From here on svcmgr's lines go through its log sender, so nothing the log
    // sink does or fails to do holds this thread, the only one that serves a
    // death, a client's request or a timer, nor the stop thread, which has no
    // request before a launch. Not earlier: each failure above ends svcmgr
    // with its line the last thing it does, which a queue would lose, and
    // init-logd receives until reconciliation launches the log sink. A sender
    // that does not start is not fatal: std says so once, and each line is
    // then sent as it is logged (README.md § Log sender).
    std::os::seraph::log::send_from_thread();

    // Publish the well-known names svcmgr owns, configure devmgr's device
    // classes and publish their SENDs, and hand devmgr its drivers dir — all
    // from the handover endowment caps — before the event loop, so they are
    // in place before `HANDOVER_COMPLETE` drives reconciliation and any
    // launched consumer resolves them.
    publish_well_known(&mut state.registry, &caps);
    bounded_file::learn_phases(caps.devmgr_registry);
    classes::configure(
        &mut state.registry,
        caps.devmgr_registry,
        &state.pending,
        ipc_buf,
    );
    install_drivers_dir(&caps, &state.pending, ipc_buf);

    let core_death_queue = observe_core_deaths(info, &state.pending);

    std::os::seraph::log!(debug: "waiting for handover");

    event_loop(
        info,
        &caps,
        deaths,
        (core_death_queue, stop_ep),
        ipc_buf,
        &mut state,
    );
}

/// Entries and observers of the core-death queue: one main-thread and one
/// address-space observer each for svcmgr, memmgr and procmgr, each posting
/// once in its life.
const CORE_DEATH_CAPACITY: u32 = 6;

/// Create the core-death queue and bind on it the death observers of the core
/// set (docs/supervision.md § Core Set and System Death): svcmgr's own main
/// thread and address space, under `pwrmgr_labels::CORE_DEATH_SVCMGR`, and
/// memmgr's and procmgr's, through the thread and `Control`-only
/// address-space caps init endowed in their `SUBSTRATE` rounds (`pending`),
/// under their own correlators (`svcmgr_defs::core_death_correlator`). Each
/// main thread's exit and the first terminal end of any thread of each
/// member post an entry, and a member already dead posts its retained reason
/// as the bind lands. The binds need Control, which svcmgr alone holds, so
/// svcmgr makes them and hands the shutdown actuator only a receive-only
/// derivation of the queue ([`restart::mint_core_death_recv`]); svcmgr routes
/// no core death itself. Returns the queue, or `0`, logged, when it cannot
/// be created or no observer binds; each observer that does not bind is
/// logged.
fn observe_core_deaths(info: &StartupInfo, pending: &[PendingRegistration]) -> u64
{
    let Some(queue) = std::os::seraph::object_slab_retype(
        std::os::seraph::event_queue_retype_bytes(
            u64::from(CORE_DEATH_CAPACITY),
            u64::from(CORE_DEATH_CAPACITY),
        ),
        |slab| {
            syscall::event_queue_create_observed(slab, CORE_DEATH_CAPACITY, CORE_DEATH_CAPACITY)
                .ok()
        },
    )
    else
    {
        std::os::seraph::log!(error: "core-death queue not created");
        return 0;
    };
    let mut bound = bind_core_member(
        queue,
        "svcmgr",
        info.self_thread,
        info.self_aspace,
        ipc::pwrmgr_labels::CORE_DEATH_SVCMGR,
    );
    for registration in pending
    {
        let Some(correlator) = svcmgr_defs::core_death_correlator(registration.name_str())
        else
        {
            continue;
        };
        let aspace = match registration.observer
        {
            svcmgr_endowment::SubstrateObserver::AddressSpace(cap) => cap,
            svcmgr_endowment::SubstrateObserver::ProcessHandle(_)
            | svcmgr_endowment::SubstrateObserver::None => 0,
        };
        bound |= bind_core_member(
            queue,
            registration.name_str(),
            registration.thread_cap,
            aspace,
            correlator,
        );
    }
    if !bound
    {
        std::os::seraph::log!(error: "no core-death observer bound");
        let _ = syscall::cap_delete(queue);
        return 0;
    }
    queue
}

/// Bind the core member `name`'s main-thread observer through `thread` and
/// its address-space observer through `aspace` (`0`: none endowed) on
/// `queue`, under `correlator`, the address-space one with
/// the flag `pwrmgr_labels::CORE_DEATH_ADDRESS_SPACE` set, so pwrmgr tells the
/// two ends apart. Each observer that does not bind is logged at error level;
/// whether either bound.
fn bind_core_member(queue: u64, name: &str, thread: u64, aspace: u64, correlator: u64) -> bool
{
    let thread_bound = syscall::cap_bind_death(thread, queue, correlator).is_ok();
    if !thread_bound
    {
        std::os::seraph::log!(error: "main-thread core-death observer of {name} not bound");
    }
    let aspace_bound = aspace != 0
        && syscall::cap_bind_death(
            aspace,
            queue,
            correlator | ipc::pwrmgr_labels::CORE_DEATH_ADDRESS_SPACE,
        )
        .is_ok();
    if !aspace_bound
    {
        std::os::seraph::log!(error: "address-space core-death observer of {name} not bound");
    }
    thread_bound || aspace_bound
}

/// Publish the well-known names svcmgr owns into its own discovery
/// registry, from the caps init endowed at handover. These are internal
/// `registry.publish` calls (no `PUBLISH_AUTHORITY` right — svcmgr owns
/// the registry). Each provider's own `provides` names are published
/// separately on the launch path ([`definitions::launch`]).
fn publish_well_known(registry: &mut registry::Registry, caps: &service::SvcmgrCaps)
{
    // rootfs.root — SEND on vfsd's synthetic root, endowed pre-derived by
    // init from its system-root cap. Seed-only: the whole namespace, across
    // every mount, reaches only the recipes that seed it.
    publish_endowed_send(
        registry,
        caps.rootfs_root,
        ipc::published_names::ROOTFS_ROOT,
    );
    // vfsd.mount / vfsd.deny / vfsd.swap — SENDs on vfsd's service
    // endpoint, endowed pre-badged by init (client badges carrying
    // `MOUNT_AUTHORITY`, no right (`DENY_BADGE`), and `SWAP_AUTHORITY`). Seed-only: svctest
    // alone seeds the first two; swapd's recipe seeds `vfsd.swap`, which
    // svctest's seeds too, to drive only its request gate's refusals.
    publish_endowed_send(registry, caps.vfsd_mount, ipc::published_names::VFSD_MOUNT);
    publish_endowed_send(registry, caps.vfsd_deny, ipc::published_names::VFSD_DENY);
    publish_endowed_send(registry, caps.vfsd_swap, ipc::published_names::VFSD_SWAP);
    // vfsd.sessions — vfsd's session minter, a SEND of its session-minter
    // kind that init mints from vfsd's source, since svcmgr holds none it
    // could mint it from. Seed-only, its seeds keeping `GRANT`: `OPEN_SESSION`
    // and `WATCH_OWNERS` move caps to vfsd. sessiond's recipes seed it.
    publish_endowed(
        registry,
        caps.vfsd_sessions,
        ipc::published_names::VFSD_SESSIONS,
        Visibility::SeedOnlyGrant,
    );
    // vfsd.sessions.test — vfsd's second session minter, badged for identity
    // 1, minted by init like `vfsd.sessions`. Seed-only, its seeds keeping
    // `GRANT`: svctest's recipe seeds it.
    publish_endowed(
        registry,
        caps.vfsd_sessions_test,
        ipc::published_names::VFSD_SESSIONS_TEST,
        Visibility::SeedOnlyGrant,
    );
    // memmgr.swap — memmgr's swap authority, endowed pre-badged by init
    // (`SWAP_AUTHORITY`) with `GRANT`, which its seeds keep: each swap label
    // but `SWAP_DONE` moves a cap to memmgr. Seed-only: swapd's
    // recipe seeds it, and svctest's seeds it too, as a second swap client
    // that registers nothing.
    publish_endowed(
        registry,
        caps.memmgr_swap,
        ipc::published_names::MEMMGR_SWAP,
        Visibility::SeedOnlyGrant,
    );
    // memmgr.hold — memmgr's hold authority, endowed pre-badged by init
    // (`HOLD_AUTHORITY`) with `GRANT`, which its seed keeps: the registration
    // moves two caps to memmgr. Seed-only: crashd's recipe alone seeds it.
    publish_endowed(
        registry,
        caps.memmgr_hold,
        ipc::published_names::MEMMGR_HOLD,
        Visibility::SeedOnlyGrant,
    );

    // svcmgr — SEND on svcmgr's own service endpoint (crasher seeds it),
    // badged so no consumer holds an unbadged source it could re-badge with
    // a kind or a right.
    match syscall::cap_derive_badge(
        caps.service_ep,
        syscall::RIGHTS_EP_SEND,
        svcmgr_labels::PUBLISHED_SEND_BADGE,
    )
    {
        Ok(send) =>
        {
            if registry
                .publish(ipc::published_names::SVCMGR, send, Visibility::Public)
                .is_err()
            {
                std::os::seraph::log!(warn: "publish svcmgr failed");
                let _ = syscall::cap_delete(send);
            }
        }
        Err(_) => std::os::seraph::log!(warn: "derive svcmgr SEND failed"),
    }
    // svcmgr.grant — the published `svcmgr` SEND's badge on a `SEND|GRANT`:
    // a client badge with no right, so every label it reaches answers as
    // through `svcmgr`,
    // but its requests can carry caps, which `dispatch_ipc` deletes.
    // Seed-only, its seeds keeping `GRANT`, and seeded by svctest alone, as
    // the test twin that drives that deletion; besides it only devmgr's
    // `PUBLISH_AUTHORITY` SEND can carry a cap to this endpoint.
    publish_minted_send(
        registry,
        caps.service_ep,
        "svcmgr service",
        ipc::published_names::SVCMGR_GRANT,
        svcmgr_labels::PUBLISHED_SEND_BADGE,
        Visibility::SeedOnlyGrant,
    );

    publish_devmgr_names(registry, caps.devmgr_registry);
    publish_logd_names(registry, caps.master_log_source);
}

/// Publish devmgr's authority names, each a SEND minted from the endowed
/// devmgr-registry `source`: `devmgr.registry`, `devmgr.shutdown`,
/// `devmgr.bind`, `devmgr.acpi`, `devmgr.sleep` and `devmgr.phase`
/// (`services/svcmgr/docs/service-definitions.md`).
fn publish_devmgr_names(registry: &mut registry::Registry, source: u64)
{
    // devmgr.registry / devmgr.shutdown / devmgr.bind / devmgr.acpi /
    // devmgr.sleep / devmgr.phase — badged SENDs minted from the endowed badge-0
    // `SEND|GRANT` source. The badge bits ride through
    // `registry_lookup_derived`'s plain `cap_derive` to consumers.
    // Each is a client badge carrying registry rights
    // (`ipc::devmgr_labels::authority_badge`), so each is seed-only:
    // `QUERY_ENDPOINT` refuses it, and only the recipes that seed the name
    // hold its rights.
    // `devmgr.bind` keeps `GRANT` for its seeds (`SeedOnlyGrant`), since
    // `BIND_DRIVERS` moves a directory cap to devmgr.
    let query = ipc::devmgr_labels::REGISTRY_QUERY_AUTHORITY;
    for (name, rights, visibility) in [
        (
            ipc::published_names::DEVMGR_REGISTRY,
            query,
            Visibility::SeedOnly,
        ),
        (
            ipc::published_names::DEVMGR_SHUTDOWN,
            query.union(ipc::devmgr_labels::SHUTDOWN_DEVICE_AUTHORITY),
            Visibility::SeedOnly,
        ),
        (
            ipc::published_names::DEVMGR_BIND,
            query.union(ipc::devmgr_labels::BIND_AUTHORITY),
            Visibility::SeedOnlyGrant,
        ),
        (
            ipc::published_names::DEVMGR_ACPI,
            query.union(ipc::devmgr_labels::ACPI_AUTHORITY),
            Visibility::SeedOnly,
        ),
        (
            ipc::published_names::DEVMGR_SLEEP,
            ipc::devmgr_labels::SLEEP_AUTHORITY,
            Visibility::SeedOnly,
        ),
        (
            ipc::published_names::DEVMGR_PHASE,
            ipc::devmgr_labels::PHASE_QUERY,
            Visibility::SeedOnly,
        ),
    ]
    {
        publish_minted_send(
            registry,
            source,
            "devmgr-registry",
            name,
            ipc::devmgr_labels::authority_badge(rights),
            visibility,
        );
    }
}

/// Publish logd's authority names, each a SEND minted from the reserved
/// master-log `source`: `logd.query`, `logd.follow`, `logd.control`,
/// `logd.flush`, `logd.sessions` and `logd.sessions.test`
/// (`services/logd/docs/ipc-interface.md` § Endpoint).
fn publish_logd_names(registry: &mut registry::Registry, source: u64)
{
    use ipc::log_labels::{
        LOG_CONTROL_AUTHORITY, LOG_FLUSH_AUTHORITY, LOG_FOLLOW_AUTHORITY, LOG_QUERY_AUTHORITY,
        authority_badge,
    };
    // logd.query, logd.follow and logd.control — SENDs minted from the
    // reserved master-log source, each a client badge carrying one right:
    // `LOG_QUERY_AUTHORITY` (logd's query labels and the interactive
    // followers' subscriptions), `LOG_FOLLOW_AUTHORITY` (the external sinks'
    // reads and subscriptions) and `LOG_CONTROL_AUTHORITY` (`SINK_LIST` and
    // `SINK_SET`). Seed-only, as every name whose badge has a kind or a
    // right; the two that subscribe keep `GRANT` for their seeds, since
    // `LOG_SUBSCRIBE` moves a signal to logd.
    for (name, badge, visibility) in [
        (
            ipc::published_names::LOGD_QUERY,
            authority_badge(LOG_QUERY_AUTHORITY),
            Visibility::SeedOnlyGrant,
        ),
        (
            ipc::published_names::LOGD_FOLLOW,
            authority_badge(LOG_FOLLOW_AUTHORITY),
            Visibility::SeedOnlyGrant,
        ),
        (
            ipc::published_names::LOGD_CONTROL,
            authority_badge(LOG_CONTROL_AUTHORITY),
            Visibility::SeedOnly,
        ),
        // logd.sessions and logd.sessions.test — logd's session minters, SENDs
        // of its session-minter kind over identities 0 and 1, on which logd
        // serves only its session-minter labels. Seed-only, their seeds
        // keeping `GRANT`: `OPEN_SESSION` moves caps to logd. sessiond's
        // recipes seed the first, svctest's the second.
        (
            ipc::published_names::LOGD_SESSIONS,
            ipc::log_labels::SESSION_MINTER_BADGE,
            Visibility::SeedOnlyGrant,
        ),
        (
            ipc::published_names::LOGD_SESSIONS_TEST,
            ipc::log_labels::SESSION_MINTER_TEST_BADGE,
            Visibility::SeedOnlyGrant,
        ),
    ]
    {
        publish_minted_send(registry, source, "master-log", name, badge, visibility);
    }

    // logd.flush — a client badge carrying `LOG_FLUSH_AUTHORITY`, minted from
    // the same source: logd's flush barrier, which the shutdown actuator
    // waits on before it powers off and crashd before it declines a fault,
    // either of which can end logd with lines unwritten. Seed-only.
    publish_minted_send(
        registry,
        source,
        "master-log",
        ipc::published_names::LOGD_FLUSH,
        authority_badge(LOG_FLUSH_AUTHORITY),
        Visibility::SeedOnly,
    );
}

/// Publish the endowed, pre-derived SEND `cap` seed-only as `name`, as-is:
/// `registry_lookup_derived` re-derives a SEND per consumer and the badge
/// survives. Logs and skips when the cap is absent; deletes it when the
/// publish fails.
fn publish_endowed_send(registry: &mut registry::Registry, cap: u64, name: &[u8])
{
    publish_endowed(registry, cap, name, Visibility::SeedOnly);
}

/// [`publish_endowed_send`] with `visibility`: [`Visibility::SeedOnlyGrant`]
/// for an endowed `SEND|GRANT` whose seeds keep `GRANT`.
fn publish_endowed(registry: &mut registry::Registry, cap: u64, name: &[u8], visibility: Visibility)
{
    let shown = core::str::from_utf8(name).unwrap_or("?");
    if cap == 0
    {
        std::os::seraph::log!(warn: "{shown} not published: no source cap");
        return;
    }
    if registry.publish(name, cap, visibility).is_err()
    {
        std::os::seraph::log!(warn: "publish {shown} failed");
        let _ = syscall::cap_delete(cap);
    }
}

/// Publish `name` with `visibility`, a seed-only one, as a `badge`-badged
/// SEND minted from the endowed `source` (named `source_name` in the log),
/// with `GRANT` for [`Visibility::SeedOnlyGrant`]; logs and skips when the
/// source is absent or the derive or publish fails.
fn publish_minted_send(
    registry: &mut registry::Registry,
    source: u64,
    source_name: &str,
    name: &[u8],
    badge: u64,
    visibility: Visibility,
)
{
    let shown = core::str::from_utf8(name).unwrap_or("?");
    if source == 0
    {
        std::os::seraph::log!(warn: "{shown} not published: no {source_name} source cap");
        return;
    }
    let rights = if visibility == Visibility::SeedOnlyGrant
    {
        syscall::RIGHTS_EP_SEND_GRANT
    }
    else
    {
        syscall::RIGHTS_EP_SEND
    };
    match syscall::cap_derive_badge(source, rights, badge)
    {
        Ok(send) =>
        {
            if registry.publish(name, send, visibility).is_err()
            {
                std::os::seraph::log!(warn: "publish {shown} failed");
                let _ = syscall::cap_delete(send);
            }
        }
        Err(_) => std::os::seraph::log!(warn: "derive {shown} cap failed"),
    }
}

/// The absolute path of the drivers directory devmgr is handed, which
/// `SET_DRIVERS_DIR` also carries so devmgr names each driver by its install
/// path.
const DRIVERS_DIR_PATH: &str = "/system/services/drivers";

/// Hand devmgr a `LOOKUP | READ | READDIR`-attenuated `/system/services/drivers/`
/// subtree cap and its path via `SET_DRIVERS_DIR`, so devmgr can list the
/// directory, read the declaration of each driver binary in it, and spawn the
/// drivers that match its devices (the consoles and the per-arch RTC among
/// them), and, when the walk finds it, the same-rights cap of the platform
/// description tables' directory (`devmgr_labels::PLATFORM_TABLES_PATH`),
/// whose tables devmgr reads first. svcmgr walks its universal root for each
/// dir and mints a `DRIVERS_DIR_AUTHORITY` `SEND|GRANT` from the endowed
/// devmgr-registry source.
///
/// The walks go through vfsd and the call goes to devmgr, so the step reads
/// each one's liveness before it and after every call to it that fails, and
/// ends at a dead one (`svcmgr_defs::drivers_dir::run`,
/// `endowed_servers::death`): a call to a dead server fails with
/// `NoReceiver`, which does not itself say that the server died.
///
/// Best-effort: any other failure leaves devmgr without a drivers dir, so
/// none of its drivers starts (the consoles and the RTC among them); timed
/// sees `NO_DEVICE` on its first `QUERY_DEVICE` through the `rtc` class
/// and degrades to its no-RTC path; the rest of startup proceeds.
fn install_drivers_dir(
    caps: &service::SvcmgrCaps,
    pending: &[PendingRegistration],
    ipc_buf: *mut u64,
)
{
    if caps.devmgr_registry == 0
    {
        std::os::seraph::log!(error: "SET_DRIVERS_DIR skipped: no devmgr registry source");
        return;
    }
    let root_cap = std::os::seraph::root_dir_cap();
    if root_cap == 0
    {
        std::os::seraph::log!(error: "SET_DRIVERS_DIR skipped: no root_dir_cap");
        return;
    }
    let mut calls = DriversDirCalls {
        root_cap,
        devmgr_registry: caps.devmgr_registry,
        pending,
        ipc_buf,
    };
    match drivers_dir::run(
        &mut calls,
        DRIVERS_DIR_PATH,
        ipc::devmgr_labels::PLATFORM_TABLES_PATH,
    )
    {
        drivers_dir::Outcome::Installed { .. } =>
        {
            std::os::seraph::log!(debug: "SET_DRIVERS_DIR ok");
        }
        drivers_dir::Outcome::Rejected =>
        {
            std::os::seraph::log!(error: "SET_DRIVERS_DIR rejected");
        }
        drivers_dir::Outcome::Dead(server) =>
        {
            let server = match server
            {
                drivers_dir::Server::Vfsd => endowed_servers::VFSD,
                drivers_dir::Server::Devmgr => endowed_servers::DEVMGR,
            };
            std::os::seraph::log!(warn: "SET_DRIVERS_DIR skipped: {server} is dead");
        }
        drivers_dir::Outcome::NoDriversDir(e) =>
        {
            std::os::seraph::log!(error: "SET_DRIVERS_DIR: walk {DRIVERS_DIR_PATH} failed: {e}");
        }
        drivers_dir::Outcome::NotSent(why) =>
        {
            std::os::seraph::log!(error: "SET_DRIVERS_DIR not sent: {why}");
        }
        drivers_dir::Outcome::Lost =>
        {
            std::os::seraph::log!(error: "SET_DRIVERS_DIR received by devmgr and not answered");
        }
    }
}

/// The calls of the `SET_DRIVERS_DIR` step (`svcmgr_defs::drivers_dir`):
/// walks of `root_cap`, served by vfsd, the request on a
/// `DRIVERS_DIR_AUTHORITY` SEND derived from `devmgr_registry`, and the
/// servers' liveness read from their registrations in `pending`.
struct DriversDirCalls<'a>
{
    root_cap: u64,
    devmgr_registry: u64,
    pending: &'a [PendingRegistration],
    ipc_buf: *mut u64,
}

impl drivers_dir::Calls for DriversDirCalls<'_>
{
    type Cap = u64;
    type Error = std::io::Error;

    fn dead(&mut self, server: drivers_dir::Server) -> bool
    {
        let name = match server
        {
            drivers_dir::Server::Vfsd => endowed_servers::VFSD,
            drivers_dir::Server::Devmgr => endowed_servers::DEVMGR,
        };
        endowed_servers::death(self.pending, name, self.ipc_buf).is_some()
    }

    fn walk(&mut self, path: &str) -> std::io::Result<u64>
    {
        // Attenuated rights: only what devmgr needs to list the subtree, walk
        // into it, and read its files; the namespace server intersects per
        // hop.
        let rights = u64::from(
            namespace_protocol::rights::LOOKUP
                | namespace_protocol::rights::READ
                | namespace_protocol::rights::READDIR,
        );
        let root = self.root_cap;
        crate::bounded_file::persisted(|| std::os::seraph::namespace_lookup_dir(root, path, rights))
    }

    fn send(&mut self, drivers: u64, tables: Option<u64>) -> drivers_dir::Sent
    {
        // `RIGHTS_EP_SEND_GRANT` (not bare SEND): SET_DRIVERS_DIR transfers
        // the dir caps, and the IPC kernel requires the GRANT bit to move
        // caps.
        let Ok(bind_ep) = syscall::cap_derive_badge(
            self.devmgr_registry,
            syscall::RIGHTS_EP_SEND_GRANT,
            ipc::devmgr_labels::authority_badge(ipc::devmgr_labels::DRIVERS_DIR_AUTHORITY),
        )
        else
        {
            return drivers_dir::Sent::NotSent("DRIVERS_DIR_AUTHORITY derive failed");
        };
        let sent = send_drivers_dir(bind_ep, drivers, tables, self.ipc_buf);
        let _ = syscall::cap_delete(bind_ep);
        match sent
        {
            Ok(ipc::devmgr_errors::SUCCESS) => drivers_dir::Sent::Accepted,
            Ok(_) => drivers_dir::Sent::Rejected,
            Err(failed) => failed,
        }
    }

    fn release(&mut self, cap: u64)
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// Send `SET_DRIVERS_DIR` on `bind_ep`: `drivers_dir`, its path, and
/// `tables_dir` second when the walk found it. Returns the reply's label;
/// `Err` with `Sent::NotSent`, naming why, when the request is not sendable
/// or the call fails before devmgr received it, so the kernel did not move
/// the caps and svcmgr still holds them, and with `Sent::Lost` when the call
/// fails with `Interrupted`, after devmgr received it and the caps moved
/// (docs/ipc-design.md § Endpoints). A function of its own, so the request and its reply live in this frame
/// alone and [`install_drivers_dir`]'s holds neither.
fn send_drivers_dir(
    bind_ep: u64,
    drivers_dir: u64,
    tables_dir: Option<u64>,
    ipc_buf: *mut u64,
) -> Result<u64, drivers_dir::Sent>
{
    let builder = IpcMessage::builder(ipc::devmgr_labels::SET_DRIVERS_DIR).cap(drivers_dir);
    let builder = match tables_dir
    {
        Some(cap) => builder.cap(cap),
        None => builder,
    };
    let msg = ipc::with_name_block(
        builder,
        ipc::devmgr_labels::DRIVERS_DIR_PATH_WORD,
        DRIVERS_DIR_PATH.as_bytes(),
        ipc::devmgr_labels::DRIVERS_DIR_PATH_MAX,
    )
    .ok_or(drivers_dir::Sent::NotSent("path not sendable"))?
    .build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    unsafe { ipc::ipc_call(bind_ep, &msg, ipc_buf) }
        .map(|reply| reply.label)
        .map_err(|e| {
            if e == SyscallError::Interrupted as i64
            {
                drivers_dir::Sent::Lost
            }
            else
            {
                drivers_dir::Sent::NotSent("ipc error")
            }
        })
}

/// `WaitSet` badge for svcmgr's service endpoint.
const WS_BADGE_SERVICE: u64 = 0;
/// `WaitSet` badge for svcmgr's death event queues, all of them.
const WS_BADGE_DEATHS: u64 = 1;
/// `WaitSet` badge for the Notification memmgr signals on a change of its
/// pressure level.
const WS_BADGE_PRESSURE: u64 = 2;
/// `WaitSet` badge for the Notification the log sink signals once its
/// console writers are open (`RestartCtx::sink_open_notification`).
const WS_BADGE_SINK_OPEN: u64 = 3;

/// Monitored service table, pending-registration table, discovery
/// registry, and handover flag. Held across the event loop for the
/// lifetime of the process.
///
/// `pending` is populated by [`service::bootstrap_caps`] as it drains
/// init's handover endowment (one substrate `(name, thread_cap)` round
/// each). On `HANDOVER_COMPLETE`
/// [`definitions::reconcile::reconcile_and_launch`] pairs each entry with
/// a `.svc` recipe, binds death-notification, and populates `services`.
/// After reconciliation `pending` is effectively read-only — the
/// unconsumed entries persist as logged configuration errors but are not
/// re-used.
pub struct SvcmgrState
{
    /// Supervised services and their restart recipes, index-aligned via the
    /// death correlator; grows on the heap with no fixed count.
    pub table: ServiceTable,
    /// Substrate registrations parked from init's endowment.
    pub pending: Vec<PendingRegistration>,
    pub registry: registry::Registry,
    /// Set by the one `HANDOVER_COMPLETE` svcmgr honours; a repeat is
    /// rejected so reconciliation cannot launch a second instance of every
    /// defined service.
    pub handover_done: bool,
    /// The serial clients the reconciliation left to launch once the log sink
    /// has opened its console writers, and svcmgr's wait for that
    /// (`svcmgr_defs::serial_clients`); `None` when none waits.
    pub deferred: Option<definitions::reconcile::Deferred>,
    /// A graceful shutdown [`initiate_graceful_shutdown`] held until the
    /// serial clients have launched, since no shutdown actuator was recorded
    /// while they waited (`svcmgr_defs::serial_clients::shutdown_waits_for_release`),
    /// or until the shutdown actuator's first launch no longer waits to be
    /// retried or held (`svcmgr_defs::launch_retry`).
    pub shutdown_held: bool,
}

/// Main event loop: dispatches IPC registrations and death notifications.
fn event_loop(
    info: &StartupInfo,
    caps: &service::SvcmgrCaps,
    deaths: death_set::DeathSet,
    (core_death_queue, stop_ep): (u64, u64),
    ipc_buf: *mut u64,
    state: &mut SvcmgrState,
) -> !
{
    let pressure_notification = pressure_member(&deaths);
    let sink_open_notification = sink_open_member(&deaths);
    let restart_ctx = restart::RestartCtx {
        procmgr_ep: info.procmgr_endpoint,
        stop_ep,
        bootstrap_ep: caps.bootstrap_ep,
        ipc_buf,
        deaths,
        master_log_source: caps.master_log_source,
        log_handover_source: core::cell::Cell::new(caps.log_handover_source),
        procmgr_death_auth_source: caps.procmgr_death_auth_source,
        kernel_log_source: caps.kernel_log_source,
        pstore_memory_source: caps.pstore_memory_source,
        entropy_source: caps.entropy_source,
        pmu_source: core::cell::Cell::new(caps.pmu_source),
        core_death_queue,
        pressure_notification,
        memory_waits: core::cell::Cell::new(MemoryWaits::new(pressure_notification != 0)),
        sink_open_notification,
        sink_start: core::cell::Cell::new(None),
        sink_held: core::cell::Cell::new(None),
        sink_hang: core::cell::Cell::new(Hangs::default()),
        init_logd: core::cell::Cell::new(svcmgr_defs::sink_watch::InitLogd::Serves),
        sink_kill_lines: core::cell::Cell::new(KillLines::Printed),
        writers_opened: core::cell::Cell::new(false),
    };

    // One guard covers both spin shapes: a failing wait_set_wait, and a
    // level-triggered wait set that keeps reporting ready while the recv in
    // dispatch_ipc keeps failing. Only a successful recv counts as progress; a
    // recv that finds nothing queued is neither.
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    // The reply of the request the last turn served. No reply rides the wait
    // set's wait, so a turn's last reply goes alone at the top of the next
    // pass, before its work and its wait (`Reply::in_wait_set`).
    let mut reply = Reply::in_wait_set();
    loop
    {
        // SAFETY: ipc_buf is the registered IPC buffer.
        unsafe { reply.flush(caps.service_ep, ipc_buf) };
        headroom::hold_and_report(memory_waiters(state));
        // The main loop's timers; one that was due was handled, and the loop
        // goes round again before it waits.
        let Some(timeout_ms) = wait_timeout(state, &restart_ctx)
        else
        {
            continue;
        };
        // Read every time: a bind that grows the death queues may have
        // replaced the wait set.
        let badge = match syscall::wait_set_wait_timeout(restart_ctx.deaths.ws_cap(), timeout_ms)
        {
            Ok(badge) => badge,
            // The timeout expired: the next pass finds the deadline due.
            Err(e) if timeout_ms != 0 && e == SyscallError::WouldBlock as i64 => continue,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };

        match badge
        {
            WS_BADGE_SERVICE =>
            {
                dispatch_ipc(caps.service_ep, state, &restart_ctx, &mut guard, &mut reply);
            }
            WS_BADGE_DEATHS => dispatch_deaths(state, &restart_ctx),
            WS_BADGE_PRESSURE =>
            {
                // Take the bits before the read, so a change after the read
                // signals again. Only the level's bit retries (`Wake::signal`):
                // an opening of memmgr's draw room alone is the timer's.
                let bits =
                    syscall::notification_try_wait(restart_ctx.pressure_notification).unwrap_or(0);
                if let Some(wake) = Wake::signal(bits, std::os::seraph::MEMORY_PRESSURE_BIT)
                {
                    retry_memory_waits(state, &restart_ctx, wake);
                }
            }
            WS_BADGE_SINK_OPEN => read_sink_open(state, &restart_ctx),
            other => std::os::seraph::log!(warn: "unexpected wait-set badge {other}"),
        }
    }
}

/// The table slot of the log-sink service, the entry whose recipe sets
/// `log_sink`.
fn log_sink_slot(table: &ServiceTable) -> Option<usize>
{
    table
        .recipes
        .iter()
        .position(|recipe| recipe.as_ref().is_some_and(|r| r.log_sink))
}

/// The name of the log-sink service ([`log_sink_slot`]).
fn log_sink_name(table: &ServiceTable) -> Option<&str>
{
    table
        .services
        .get(log_sink_slot(table)?)
        .map(service::ServiceEntry::name_str)
}

/// Read the log-sink open Notification: record the step bits the running
/// instance signalled ([`sink_steps`]), and release the serial clients on the
/// console writers' bit.
fn read_sink_open(state: &mut SvcmgrState, ctx: &restart::RestartCtx)
{
    if ctx.sink_open_notification == 0
    {
        return;
    }
    let bits = syscall::notification_try_wait(ctx.sink_open_notification).unwrap_or(0);
    sink_steps(state, ctx, bits);
    if svcmgr_defs::serial_clients::writers_open(bits)
        && let Some(Step::Release(release)) = poll_serial_clients(state, true)
    {
        release_serial_clients(state, ctx, release);
    }
}

/// Record the step `bits` the running log-sink instance signalled
/// (`SinkStart::on_bits`), and once its gate opens log the lines owed at it
/// ([`log_gate_lines`]).
fn sink_steps(state: &SvcmgrState, ctx: &restart::RestartCtx, bits: u64)
{
    let Some(mut start) = ctx.sink_start.get()
    else
    {
        return;
    };
    let opened = start.on_bits(bits, now_ns());
    ctx.sink_start.set(Some(start));
    if opened
    {
        let _ = log_gate_lines(state, ctx);
    }
}

/// Log what svcmgr owes at the running log-sink instance's open gate
/// (`SinkStart::gate_lines_owed`): the held lines, when no print took them
/// first (`restart::log_held`), then the open line. They are logged only when
/// the log sender's queue has room for all of them (`GATE_LINES_MAX`): the
/// queue drops the newest line when it is full, and the lines svcmgr logged
/// while no log sink received can have filled it, so without the check the
/// lines about the log sink's own death would be the ones lost. It holds the
/// turn at logging ([`log_turn`]) from its look at the room to its last line, so
/// the room it saw is still there when it logs. Until then the held lines stay
/// owed, and an instance that dies meanwhile has them printed
/// (`restart::print_owed_lines`). Returns how long the main loop waits, in
/// milliseconds, before it tries again; 0 when nothing is owed, which arms no
/// timer.
fn log_gate_lines(state: &SvcmgrState, ctx: &restart::RestartCtx) -> u64
{
    let Some(mut start) = ctx.sink_start.get().filter(SinkStart::gate_lines_owed)
    else
    {
        return 0;
    };
    let Some(service) = log_sink_name(&state.table)
    else
    {
        return 0;
    };
    let Some(turn) = log_turn::with_room()
    else
    {
        return GATE_LINES_RETRY_MS;
    };
    if let Some(mut held) = ctx.sink_held.get()
    {
        restart::log_held(service, &mut held);
        ctx.sink_held.set(Some(held));
    }
    let line = OpenLine {
        service,
        kind: start.kind(),
        times: start.times(),
    };
    std::os::seraph::log!("{line}");
    drop(turn);
    start.gate_lines_logged();
    ctx.sink_start.set(Some(start));
    0
}

/// A deadline of the log-sink instance's watch passed, and the open
/// Notification has been read since: make what is due
/// (`SinkStart::due`), nothing when that read opened the gate. Each is made
/// once per instance.
fn sink_watch_due(state: &mut SvcmgrState, ctx: &restart::RestartCtx)
{
    let Some(mut start) = ctx.sink_start.get()
    else
    {
        return;
    };
    let due = start.due(now_ns());
    ctx.sink_start.set(Some(start));
    match due
    {
        None =>
        {}
        Some(Due::Report(reached)) =>
        {
            print_sink_lines(state, ctx, |service| {
                Line::NotOpen(NotOpenLine { service, reached })
            });
        }
        Some(Due::Kill(kill)) => kill_hung_sink(state, ctx, kill),
    }
}

/// Print `first(service)` for the log-sink service, then the held lines of
/// the death the running instance restarted when it still owes them
/// (`SinkHeld::take`), on the serial driver (`emergency::print`), since no
/// log sink takes svcmgr's lines.
fn print_sink_lines(
    state: &mut SvcmgrState,
    ctx: &restart::RestartCtx,
    first: impl for<'a> FnOnce(&'a str) -> Line<'a>,
)
{
    write_sink_lines(state, ctx, KillLines::Printed, first);
}

/// Write `first(service)` for the log-sink service, then the held lines of
/// the death the running instance restarted when it still owes them
/// (`SinkHeld::take`), as `how` says: logged while init-logd still serves
/// the log endpoint, and otherwise printed on the serial driver
/// (`emergency::print`), since no log sink takes svcmgr's lines.
fn write_sink_lines(
    state: &mut SvcmgrState,
    ctx: &restart::RestartCtx,
    how: KillLines,
    first: impl for<'a> FnOnce(&'a str) -> Line<'a>,
)
{
    let SvcmgrState {
        table, registry, ..
    } = state;
    let Some(service) = log_sink_name(table)
    else
    {
        return;
    };
    let mut held = ctx.sink_held.get();
    let owed = held.as_mut().and_then(SinkHeld::take);
    ctx.sink_held.set(held);
    let died = owed.into_iter().flat_map(|(lines, _)| lines.died(service));
    let lines = core::iter::once(first(service)).chain(died);
    emergency::write(how, registry, ctx.ipc_buf, lines);
}

/// Kill the running log-sink instance as `kill` says
/// (`services/svcmgr/docs/restart-protocol.md` § Hung log sink): write the
/// hang first when the report was not made, since the destroy takes
/// the instance's retained lines with it, logged while init-logd still serves
/// the log endpoint and printed when no init-logd is beside the instance, or
/// written later, with the death's held lines or its down lines, when its
/// handover may be under way (`kill_lines`); then, when the kernel already
/// shows the instance dead, route that death, its held lines naming the hang
/// ([`restart::RestartCtx::sink_hang`]); otherwise destroy it, bounded
/// (`restart::kill_hung_sink`), the call made only while memmgr and procmgr
/// are alive ([`substrate_alive`]). An answered destroy routes the death as
/// `EXIT_KILLED` through the restart protocol; an unanswered or refused one
/// ends the log sink down with no further call to procmgr
/// (`restart::hung_sink_down`), and a critical log sink starts the graceful
/// shutdown.
fn kill_hung_sink(state: &mut SvcmgrState, ctx: &restart::RestartCtx, kill: Kill)
{
    let Kill { hang, print } = kill;
    let lines = ctx
        .sink_start
        .get()
        .map_or(KillLines::Printed, |start| kill_lines(&start, hang.reached));
    // A kill whose lines are held writes nothing: the hang goes with the
    // held lines of the death it routes, or with its down lines.
    if print && lines != KillLines::Held
    {
        write_sink_lines(state, ctx, lines, |service| {
            Line::Hung(HungLine { service, hang })
        });
    }
    ctx.drop_sink_start();
    let Some(idx) = log_sink_slot(&state.table)
    else
    {
        return;
    };
    let Some(entry) = state.table.services.get(idx)
    else
    {
        return;
    };
    let Some(tag) = DeathTag::new(idx, entry.instance)
    else
    {
        return;
    };
    if !entry.active
    {
        return;
    }
    if let Some(exit_reason) = observed_death(entry)
    {
        // The death the kill routes carries the hang in its held lines, as
        // a destroy's does (`restart::kill_hung_sink`): a kill whose lines
        // are held wrote nothing else of it.
        ctx.sink_hang
            .set(ctx.sink_hang.get().record(KillOf::Routed, hang));
        ctx.sink_kill_lines.set(lines);
        let exit_reason = process_death_reason(state, ctx, tag, exit_reason);
        route_death(tag, exit_reason, state, ctx);
        return;
    }
    let procmgr = if substrate_alive(state)
    {
        restart::Procmgr::Callable
    }
    else
    {
        restart::Procmgr::Down
    };
    let SvcmgrState {
        table, registry, ..
    } = state;
    let Some(entry) = table.services.get_mut(idx)
    else
    {
        return;
    };
    let killed = restart::kill_hung_sink(
        &mut entry.process_handle,
        procmgr,
        ctx,
        (KillOf::Routed, hang),
        lines,
    );
    let outcome = match killed
    {
        Killed::Route { exit_reason } =>
        {
            route_death(tag, exit_reason, state, ctx);
            return;
        }
        Killed::Down(down) => restart::hung_sink_down(entry, ctx, registry, down),
    };
    if outcome == restart::DeathOutcome::Unrecoverable
    {
        initiate_graceful_shutdown(state, ctx);
    }
}

/// The main loop's wait timeout in milliseconds (0: none), the shortest of
/// its five timers; `None` when one of them was due and has been handled, so
/// the loop goes round again before it waits.
///
/// - The retry timer of the restarts that wait for memory
///   (`MemoryWaits::poll_timer`): its deadline is kept across every wake, so
///   no stream of requests holds a timed retry off, and with no restart
///   waiting, or no level read and the log sink's not among them, it is off,
///   so svcmgr makes no idle wake-up.
/// - The launch retries (`svcmgr_defs::launch_retry::poll`): each keeps the
///   time it falls due at across every wake, so no stream of requests holds
///   one off, and with none waiting it is off.
/// - The serial clients' wait for the log sink's signal: its bound and an
///   absent log sink are read before every wait, the signal on its badge, or
///   the console writers' bit svcmgr cleared before a log-sink start.
/// - The watch of the log-sink instance's start (`SinkStart::poll`): its
///   report and its kill. When one is due, the open Notification is read
///   before it is decided, so a gate bit sent while svcmgr was busy is not
///   reported as a closed gate or killed as a hang, and a step bit read then
///   re-arms the kill.
/// - The lines owed at an open gate while the log sender's queue has no room for
///   them ([`log_gate_lines`]): with none owed it is off.
fn wait_timeout(state: &mut SvcmgrState, ctx: &restart::RestartCtx) -> Option<u64>
{
    let waiting = memory_waiters(state);
    let mut waits = ctx.memory_waits.get();
    let timer = waits.poll_timer(waiting, now_ns());
    ctx.memory_waits.set(waits);
    let memory_ms = match timer
    {
        Timer::Off => 0,
        Timer::Wait { ms } => ms,
        Timer::Due =>
        {
            retry_memory_waits(state, ctx, Wake::Timer);
            return None;
        }
    };
    let launch_ms = match launch_retry::poll(launch_retries(state), now_ns())
    {
        Timer::Off => 0,
        Timer::Wait { ms } => ms,
        Timer::Due =>
        {
            retry_launches(state, ctx);
            return None;
        }
    };
    let sink_open_ms = match poll_serial_clients(state, ctx.writers_opened.take())
    {
        None => 0,
        Some(Step::Wait { ms }) => ms,
        Some(Step::Release(release)) =>
        {
            release_serial_clients(state, ctx, release);
            return None;
        }
    };
    let watch = ctx
        .sink_start
        .get()
        .map_or(Watch::Idle, |start| start.poll(now_ns()));
    let watch_ms = match watch
    {
        Watch::Idle => 0,
        Watch::Wait { ms } => ms,
        Watch::Due =>
        {
            read_sink_open(state, ctx);
            sink_watch_due(state, ctx);
            return None;
        }
    };
    let gate_lines_ms = log_gate_lines(state, ctx);
    Some(
        [launch_ms, sink_open_ms, watch_ms, gate_lines_ms]
            .into_iter()
            .fold(memory_ms, shorter_timeout),
    )
}

/// The retries every launch that waits in the launch retry waits for
/// (`svcmgr_defs::launch_retry`): the restarts' and the first launches'.
fn launch_retries(state: &SvcmgrState) -> impl Iterator<Item = &launch_retry::LaunchRetry>
{
    state
        .table
        .services
        .iter()
        .filter_map(|svc| svc.launch_retry.as_ref().map(|r| &r.retry))
        .chain(state.table.launch_retries())
}

/// Make every launch retry due now (`svcmgr_defs::launch_retry`): the
/// restarts' (`restart::retry_launch`), then the first launches', and the
/// launches held behind them that it releases
/// (`definitions::reconcile::retry_launches`), routing each outcome as a
/// death's: an unrecoverable one starts the graceful shutdown once every retry
/// is made, as does a shutdown held while the shutdown actuator's first launch
/// waited, once it no longer waits.
fn retry_launches(state: &mut SvcmgrState, ctx: &restart::RestartCtx)
{
    let now = now_ns();
    let mut unrecoverable = false;
    for idx in 0..state.table.services.len()
    {
        let SvcmgrState {
            table, registry, ..
        } = state;
        let (Some(entry), Ok(slot)) = (table.services.get_mut(idx), u32::try_from(idx))
        else
        {
            continue;
        };
        let recipe = table.recipes.get(idx).and_then(Option::as_ref);
        if restart::retry_launch(entry, ctx, slot, recipe, registry, now)
            == Some(restart::DeathOutcome::Unrecoverable)
        {
            unrecoverable = true;
        }
    }
    let reconciled = definitions::reconcile::retry_launches(
        &mut state.pending,
        &mut state.table,
        ctx,
        &mut state.registry,
        now,
    );
    // A first launch given up, or landed with its recipe, may leave the PMU
    // source held for none; while the serial clients wait, their recipes are
    // not yet in the table, and the reconciliation's end makes the check.
    if state.deferred.is_none()
    {
        restart::delete_unheld_pmu_source(ctx, &state.table);
    }
    let held = state.shutdown_held && state.deferred.is_none() && !state.table.actuator_waits();
    if held
    {
        state.shutdown_held = false;
    }
    if unrecoverable || held || reconciled == definitions::reconcile::Reconciled::Unrecoverable
    {
        initiate_graceful_shutdown(state, ctx);
    }
}

/// Which services wait for memory to restart: none, some, or the log sink
/// among them (`MemoryWaits::poll_timer`, `Waiters::takes_line`).
fn memory_waiters(state: &SvcmgrState) -> Waiters
{
    state
        .table
        .services
        .iter()
        .filter_map(|svc| svc.memory_wait.as_ref())
        .fold(Waiters::None, |waiters, wait| {
            if wait.log_sink
            {
                Waiters::LogSink
            }
            else if waiters == Waiters::None
            {
                Waiters::Some
            }
            else
            {
                waiters
            }
        })
}

/// Add the Notification memmgr signals on a change of its pressure level
/// (`std::os::seraph::memory_pressure_notification`) to the main wait set
/// under [`WS_BADGE_PRESSURE`], and return it; `0`, logged, when svcmgr has no
/// registration or the add fails. Without it no restart waits for memory but
/// the log sink's, which waits on any failure of its create
/// (`svcmgr_defs::memory_wait`).
fn pressure_member(deaths: &death_set::DeathSet) -> u64
{
    let Some(notification) = std::os::seraph::memory_pressure_notification()
    else
    {
        std::os::seraph::log!(warn: "no memory-pressure registration");
        return 0;
    };
    if let Err(err) = deaths.add_member(notification, WS_BADGE_PRESSURE)
    {
        std::os::seraph::log!(
            warn: "memory-pressure Notification not added to the wait set, err={err}"
        );
        return 0;
    }
    notification
}

/// Create the Notification the log sink signals once its console writers are
/// open and add it to the main wait set under [`WS_BADGE_SINK_OPEN`], and
/// return it; `0`, logged, when it cannot be made or added. Without it no
/// serial client waits for the log sink (`svcmgr_defs::serial_clients`), and
/// the kill of a hung log sink bounds its round alone
/// (`svcmgr_defs::sink_watch::SinkStart::without_steps`).
fn sink_open_member(deaths: &death_set::DeathSet) -> u64
{
    let Some(notification) =
        std::os::seraph::object_slab_retype(std::os::seraph::NOTIFICATION_RETYPE_BYTES, |slab| {
            syscall::cap_create_notification(slab).ok()
        })
    else
    {
        std::os::seraph::log!(warn: "log-sink open Notification not created");
        return 0;
    };
    if let Err(err) = deaths.add_member(notification, WS_BADGE_SINK_OPEN)
    {
        std::os::seraph::log!(
            warn: "log-sink open Notification not added to the wait set, err={err}"
        );
        let _ = syscall::cap_delete(notification);
        return 0;
    }
    notification
}

/// Where the serial clients' wait for the log sink's signal stands
/// (`svcmgr_defs::serial_clients::SinkOpenWait::poll`), `signalled` being
/// whether the log sink's Notification carried a signal; `None` when no
/// serial client waits. A log sink is present while an entry whose recipe sets
/// `log_sink` is active or its restart waits for memory, or while the first
/// launch of a recipe that sets it waits, to be retried or held
/// (`svcmgr_defs::serial_clients::log_sink_present`).
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`signalled` is whether the log sink's Notification carried a signal, which the wait reads"
)]
fn poll_serial_clients(state: &SvcmgrState, signalled: bool) -> Option<Step>
{
    let deferred = state.deferred.as_ref()?;
    // A first launch that waits has a reserved slot with no recipe, so the
    // scan of the entries does not find it.
    let launch_present = svcmgr_defs::serial_clients::log_sink_present(
        false,
        false,
        state.table.launch_waits(|def| def.log_sink),
    );
    let sink_present = launch_present
        || state
            .table
            .services
            .iter()
            .zip(&state.table.recipes)
            .any(|(svc, recipe)| {
                recipe.as_ref().is_some_and(|r| r.log_sink)
                    && svcmgr_defs::serial_clients::log_sink_present(
                        svc.active,
                        svc.memory_wait.is_some(),
                        false,
                    )
            });
    Some(deferred.wait.poll(signalled, sink_present, now_ns()))
}

/// End the serial clients' wait for `release`: log which exit ended it, the
/// bound's at warn, then launch them
/// (`definitions::reconcile::launch_deferred`) and finish the
/// reconciliation ([`finish_reconciliation`]).
fn release_serial_clients(state: &mut SvcmgrState, ctx: &restart::RestartCtx, release: Release)
{
    let Some(deferred) = state.deferred.take()
    else
    {
        return;
    };
    match release
    {
        Release::Signal => std::os::seraph::log!("serial clients released: log sink open"),
        Release::NoSink => std::os::seraph::log!("serial clients released: no log sink runs"),
        Release::Bound => std::os::seraph::log!(
            warn: "serial clients released: no log sink open signal in {SINK_OPEN_BOUND_MS} ms"
        ),
    }
    let reconciled = definitions::reconcile::launch_deferred(
        deferred,
        &mut state.pending,
        &mut state.table,
        ctx,
        &mut state.registry,
    );
    finish_reconciliation(state, ctx, reconciled);
    resync_deaths(state, ctx);
}

/// End the reconciliation once every recipe it launches is launched, the
/// serial clients included: delete the PMU source when no recipe svcmgr keeps
/// holds the key, and log the count of monitored services. A death routed
/// during the launches that was unrecoverable, or a shutdown held while the
/// serial clients waited, starts the graceful shutdown now, the shutdown
/// actuator having been recorded.
fn finish_reconciliation(
    state: &mut SvcmgrState,
    ctx: &restart::RestartCtx,
    reconciled: definitions::reconcile::Reconciled,
)
{
    restart::delete_unheld_pmu_source(ctx, &state.table);
    std::os::seraph::log!(
        "monitoring {} service(s) after reconciliation",
        state.table.services.len()
    );
    let held = core::mem::take(&mut state.shutdown_held);
    if held || reconciled == definitions::reconcile::Reconciled::Unrecoverable
    {
        initiate_graceful_shutdown(state, ctx);
    }
}

/// Handle `wake` for the restarts that wait for memory: read memmgr's level,
/// record it (which arms or disarms the retry timer), and when it makes a
/// retry due (`MemoryWaits::wake`: a signal read below `CRITICAL`, or the
/// timer) retry the restart of every waiting service it reaches
/// (`restart::retry_memory_wait`; the timer's at an unread level reaches the
/// log sink alone),
/// routing each outcome as a death's: an unrecoverable one starts the
/// graceful shutdown once every retry is made.
fn retry_memory_waits(state: &mut SvcmgrState, ctx: &restart::RestartCtx, wake: Wake)
{
    let mut waits = ctx.memory_waits.get();
    waits.record_level(restart::pressure_level());
    ctx.memory_waits.set(waits);
    let Some(retry) = waits.wake(wake)
    else
    {
        return;
    };
    let mut unrecoverable = false;
    for idx in 0..state.table.services.len()
    {
        let SvcmgrState {
            table, registry, ..
        } = state;
        let (Some(entry), Ok(slot)) = (table.services.get_mut(idx), u32::try_from(idx))
        else
        {
            continue;
        };
        let recipe = table.recipes.get(idx).and_then(Option::as_ref);
        if restart::retry_memory_wait(entry, ctx, slot, recipe, registry, retry)
            == Some(restart::DeathOutcome::Unrecoverable)
        {
            unrecoverable = true;
        }
    }
    if unrecoverable
    {
        initiate_graceful_shutdown(state, ctx);
    }
}

/// Receive a request on the service endpoint, check it at the request gate
/// (`svcmgr_labels::TABLE`), which answers a refused one and deletes its
/// capabilities, and serve an admitted one: the handover, or a
/// discovery-registry publish or query. `ctx`
/// carries the procmgr / bootstrap / death-queue state the
/// `HANDOVER_COMPLETE` → `reconcile_and_launch` path needs to spawn
/// `.svc`-defined services. The reply is left in `reply`, empty here, for the loop to send, and
/// sent at once where work follows it.
///
/// The receive does not wait: the readiness the wait set reported can lapse before it, a queued
/// caller's timed call expiring or the caller dying (docs/ipc-design.md § Waiting on Multiple
/// Sources), and svcmgr's main thread must then go back to the wait set, which holds its death
/// queues.
fn dispatch_ipc(
    service_ep: u64,
    state: &mut SvcmgrState,
    ctx: &restart::RestartCtx,
    guard: &mut ipc::recv_guard::RecvGuard,
    reply: &mut Reply,
)
{
    let ipc_buf = ctx.ipc_buf;
    // SAFETY: ipc_buf is the registered IPC buffer.
    let msg = match unsafe { ipc::ipc_try_recv(service_ep, ipc_buf) }
    {
        Ok(msg) => msg,
        Err(e) if e == SyscallError::WouldBlock as i64 => return,
        Err(e) =>
        {
            guard.on_failure(e);
            return;
        }
    };
    guard.on_success();

    let request = match gate(&svcmgr_labels::TABLE, &msg)
    {
        Ok(request) => request,
        Err(refused) =>
        {
            reply.set(refused.reply());
            return;
        }
    };
    match request.op()
    {
        Op::HandoverComplete =>
        {
            // Honoured once.
            if state.handover_done
            {
                reply.set_status(ipc::svcmgr_errors::UNAUTHORIZED);
                return;
            }
            state.handover_done = true;
            // Reply before the reconciliation: init's call returns and it
            // goes on to its teardown and exit, while svcmgr runs the
            // (potentially slow) scan and launch path.
            reply.set_status(ipc::svcmgr_errors::SUCCESS);
            // SAFETY: ipc_buf is the registered IPC buffer.
            unsafe { reply.flush(service_ep, ipc_buf) };
            std::os::seraph::log!(debug: "handover complete");
            let reconciled = definitions::reconcile::reconcile_and_launch(
                &mut state.pending,
                &mut state.table,
                ctx,
                &mut state.registry,
            );
            let (reconciled, deferred) = match reconciled
            {
                Ok(reconciled) => reconciled,
                Err(exit_reason) =>
                {
                    // No recipe was read: the PMU source is held for none.
                    restart::delete_unheld_pmu_source(ctx, &state.table);
                    route_namespace_server_death(state, ctx, exit_reason);
                    return;
                }
            };
            // A critical service that died during its bootstrap rounds and
            // that svcmgr could not recover: its death was routed during the
            // reconciliation, and the shutdown waits for the actuator to be
            // recorded. With serial clients still to launch, the recipes are
            // finished with once they are (`release_serial_clients`), and the
            // shutdown starts now when the actuator is recorded, and is held
            // until then otherwise (`initiate_graceful_shutdown`).
            match deferred
            {
                None => finish_reconciliation(state, ctx, reconciled),
                Some(deferred) =>
                {
                    state.deferred = Some(deferred);
                    if reconciled == definitions::reconcile::Reconciled::Unrecoverable
                    {
                        initiate_graceful_shutdown(state, ctx);
                    }
                }
            }
            // A devmgr that died before its bind is recorded with the caps
            // init endowed; route its death now.
            resync_deaths(state, ctx);
        }
        Op::PublishEndpoint =>
        {
            reply.set_status(handle_publish_endpoint(&request, &mut state.registry));
        }
        Op::QueryEndpoint => handle_query_endpoint(&request, &mut state.registry, reply),
    }
}

/// Handle `PUBLISH_ENDPOINT`: add a `name → cap` mapping to the discovery
/// registry. The name is the request's
/// (`svcmgr_labels::unpack_named_request`) and the cap the one it carries,
/// which the gate requires. A cap of 0, which names no capability and which
/// the kernel never delivers, is refused `INSUFFICIENT_CAPS`. Every reject
/// path deletes the cap, that of a svcmgr whose `CSpace` headroom could not
/// be held among them, since a stored cap keeps its slot.
fn handle_publish_endpoint(request: &Admitted<'_, Op>, registry: &mut registry::Registry) -> u64
{
    let delivered_cap = request.caps().first().copied().unwrap_or(0);
    let reject = |code: u64| -> u64 {
        if delivered_cap != 0
        {
            let _ = syscall::cap_delete(delivered_cap);
        }
        code
    };

    let named = svcmgr_labels::unpack_named_request(request.label(), request.words());
    let Some(name) = named.as_ref().and_then(|(buf, len)| buf.get(..*len))
    else
    {
        return reject(ipc::svcmgr_errors::INVALID_NAME);
    };
    if delivered_cap == 0
    {
        return ipc::svcmgr_errors::INSUFFICIENT_CAPS;
    }
    if !headroom::hold()
        || registry
            .publish(name, delivered_cap, Visibility::Public)
            .is_err()
    {
        return reject(ipc::svcmgr_errors::REGISTER_REJECTED);
    }
    ipc::svcmgr_errors::SUCCESS
}

/// Look up `name` in the discovery registry and derive a fresh `RIGHTS_EP_SEND`
/// cap on the published endpoint, `RIGHTS_EP_SEND_GRANT` for a
/// [`Visibility::SeedOnlyGrant`] entry, which only [`Resolver::Seed`] resolves,
/// so `QUERY_ENDPOINT` never yields `GRANT`. A device class's SEND gets a badge
/// with a holder number of its own ([`registry::Registry::holder_badge`]), so
/// devmgr tells the clients of a class apart. A derive that finds the stored
/// cap gone removes the entry, and any other failure keeps it
/// (`svcmgr_defs::resolve`). Returns a `svcmgr_errors::*` code on miss or
/// derivation failure.
///
/// Shared by `QUERY_ENDPOINT` (IPC, [`Resolver::Query`]: seed-only names
/// answer `UNKNOWN_NAME`) and svcmgr's own resolution ([`Resolver::Seed`]:
/// each `.svc` `seed = ...` name on the launch and restart paths).
pub(crate) fn registry_lookup_derived(
    registry: &mut registry::Registry,
    name: &[u8],
    resolver: Resolver,
) -> Result<u64, u64>
{
    svcmgr_defs::resolve::resolve(
        registry,
        name,
        resolver,
        |found, badge| {
            let rights = if found.grant
            {
                syscall::RIGHTS_EP_SEND_GRANT
            }
            else
            {
                syscall::RIGHTS_EP_SEND
            };
            match badge
            {
                Some(badge) => syscall::cap_derive_badge(found.cap, rights, badge),
                None => syscall::cap_derive(found.cap, rights),
            }
        },
        |cap| {
            let _ = syscall::cap_delete(cap);
        },
    )
}

/// Handle `QUERY_ENDPOINT`: look up a name in the discovery registry and
/// reply with a derived SEND cap if found. A reply that does not deliver the
/// cap deletes it from svcmgr's `CSpace` (`Reply::set_or_delete_caps`), so
/// none accumulates over svcmgr's lifetime.
fn handle_query_endpoint(
    request: &Admitted<'_, Op>,
    registry: &mut registry::Registry,
    reply: &mut Reply,
)
{
    let named = svcmgr_labels::unpack_named_request(request.label(), request.words());
    let Some(name) = named.as_ref().and_then(|(buf, len)| buf.get(..*len))
    else
    {
        reply.set_status(ipc::svcmgr_errors::INVALID_NAME);
        return;
    };
    match registry_lookup_derived(registry, name, Resolver::Query)
    {
        Ok(derived) =>
        {
            reply.set_or_delete_caps(
                IpcMessage::builder(ipc::svcmgr_errors::SUCCESS)
                    .cap(derived)
                    .build(),
            );
        }
        Err(code) => reply.set_status(code),
    }
}

/// Drain all pending death notifications from every death queue. Each
/// death event carries the dying service's [`DeathTag`] (its table slot and
/// instance) as its correlator and the exit reason. The wait-set notifies once
/// per not-empty → empty transition, so a single wakeup may cover several
/// deaths; the try-recv loop runs until every queue empties.
///
/// A drain that takes [`death_queues::DEATHS_EQ_CAPACITY`] events or more
/// from one queue may have followed a full queue, whose dropped posts leave a
/// full queue's worth of events behind them for this drain or the next; the
/// drain that crosses the capacity then runs [`resync_deaths`].
///
/// A death is routed with the reason procmgr gives the process
/// ([`process_death_reason`]), not the post's own.
fn dispatch_deaths(state: &mut SvcmgrState, ctx: &restart::RestartCtx)
{
    let full = ctx.deaths.drain(|death| {
        let tag = DeathTag::from_correlator(death.correlator);
        let exit_reason = process_death_reason(state, ctx, tag, death.exit_reason);
        route_death(tag, exit_reason, state, ctx);
    });
    if full
    {
        std::os::seraph::log!(warn: "death queue drained full");
        resync_deaths(state, ctx);
    }
}

/// The reason to route a death of `tag` with, which a death post or
/// svcmgr's own caps ([`observed_death`]) report as `posted`: for a
/// procmgr-created service whose current instance `tag` names, the reason
/// procmgr gives the process (`restart::process_reason`), since the post and
/// the caps can show the main thread's own end, which is the process's only
/// when it is the first (docs/process-lifecycle.md § Exit reason); `posted`
/// when procmgr does not answer `EXITED`, for a death [`route_death`] drops
/// or a service svcmgr holds no process handle of, and while the substrate is
/// down ([`substrate_alive`]), since the call blocks until procmgr answers.
/// Every caller of [`route_death`] but the resync, which chooses the same way
/// (`svcmgr_defs::death_caps::resync`), routes the reason this gives.
fn process_death_reason(
    state: &SvcmgrState,
    ctx: &restart::RestartCtx,
    tag: DeathTag,
    posted: u64,
) -> u64
{
    match state.table.services.get(tag.index())
    {
        Some(svc)
            if svc.process_handle != 0
                && svc.aspace_cap == 0
                && svcmgr_defs::death_tag::routes(tag, svc.active, svc.instance)
                && substrate_alive(state) =>
        {
            restart::process_reason(svc.process_handle, posted, ctx.ipc_buf)
        }
        _ => posted,
    }
}

/// Route one death to its `ServiceEntry` by its tag's slot and run the
/// restart decision, when the entry is active and the tag names its current
/// instance (`svcmgr_defs::death_tag::routes`). Each instance's observers
/// post under its own instance, so a post of an instance already routed (the
/// second of the two posts a main-thread fault or exit that is the address
/// space's first terminal end makes, or a post a resync overtook) is dropped.
///
/// The death of a core member (memmgr, procmgr), which only the resync finds
/// here since its observers are on the core-death queue, is not svcmgr's to
/// route: the shutdown actuator powers the system off on that queue's entry
/// (docs/supervision.md § Core Set and System Death). The entry is marked
/// inactive, so svcmgr calls the dead member no more, and nothing else runs:
/// no line, no restart decision, and no graceful shutdown, each of which
/// could wait on the dead member.
fn route_death(tag: DeathTag, exit_reason: u64, state: &mut SvcmgrState, ctx: &restart::RestartCtx)
{
    let idx = tag.index();
    let Some(svc) = state.table.services.get(idx)
    else
    {
        std::os::seraph::log!(warn: "death post for unknown slot {idx}");
        return;
    };
    if !svcmgr_defs::death_tag::routes(tag, svc.active, svc.instance)
    {
        return;
    }
    if svc.aspace_cap != 0
    {
        if let Some(svc) = state.table.services.get_mut(idx)
        {
            svc.active = false;
        }
        return;
    }

    // Split disjoint field borrows so handle_death gets the entry, its
    // restart recipe, and the registry (for seed re-resolution) at once.
    let SvcmgrState {
        table, registry, ..
    } = state;
    let Some(entry) = table.services.get_mut(idx)
    else
    {
        return;
    };
    let outcome = restart::handle_death(
        entry,
        exit_reason,
        ctx,
        tag,
        table.recipes.get(idx).and_then(Option::as_ref),
        registry,
        None,
    );
    if matches!(outcome, restart::DeathOutcome::Unrecoverable)
    {
        initiate_graceful_shutdown(state, ctx);
    }
}

/// Route the death of vfsd, the server of svcmgr's namespace root, found
/// before reconciliation recorded it (`endowed_servers::death`): system
/// death, as for any death of vfsd (docs/supervision.md § Core Set and System
/// Death). svcmgr cannot read a recipe through a dead vfsd, so it supervises
/// no service: it releases every substrate registration, whose services run
/// on unsupervised, and takes the path a `critical` service's unrecoverable
/// death takes, [`initiate_graceful_shutdown`]. No shutdown actuator can be
/// recorded, since the actuator's recipe and binary are read through vfsd, so
/// that path logs the degraded state.
fn route_namespace_server_death(
    state: &mut SvcmgrState,
    ctx: &restart::RestartCtx,
    exit_reason: u64,
)
{
    std::os::seraph::log!(
        critical: "{}: no recipe read, {} died before reconciliation, exit_reason={exit_reason:#x}",
        definitions::SERVICES_DIR,
        endowed_servers::VFSD
    );
    definitions::reconcile::release_unsupervised(&mut state.pending, "vfsd is dead");
    initiate_graceful_shutdown(state, ctx);
}

/// The exit reason of `entry`'s current instance when the kernel shows it
/// dead, else `None`, read from the caps svcmgr holds on it: the reason
/// recorded for its main thread when that thread has exited; `EXIT_KILLED`
/// when the thread cap no longer resolves, since procmgr's teardown of the
/// process revokes it; and, for a service init created by raw syscalls
/// (memmgr, procmgr), whose address space svcmgr holds, the retained
/// end when one of its threads has ended it. A fault or exit of a
/// worker thread of a procmgr-created service shows here only once procmgr
/// has torn the service down.
fn observed_death(entry: &service::ServiceEntry) -> Option<u64>
{
    restart::caps_death(entry.thread_cap, entry.aspace_cap)
}

/// Route a death for every active service whose current instance is dead:
/// the recovery for death posts a full queue dropped, and, after
/// reconciliation, for a devmgr whose observers could not be bound because
/// it had already died. The resync is `svcmgr_defs::death_caps::resync` over
/// [`ResyncCtx`]: the deaths svcmgr's own caps show ([`observed_death`])
/// first, then, while memmgr and procmgr are active and alive
/// ([`substrate_alive`]), each service the caps show alive is asked of
/// procmgr (`restart::queried_death`), which reads the space's retained
/// fault of a worker thread. A restart binds the new instance's observers,
/// whose posts go to the queue this drain has emptied. A post for a service
/// routed here that does arrive later carries the dead instance, and
/// [`route_death`] drops it.
fn resync_deaths(state: &mut SvcmgrState, ctx: &restart::RestartCtx)
{
    svcmgr_defs::death_caps::resync(&mut ResyncCtx { state, ctx });
}

/// svcmgr's service table and the calls its death resync makes
/// (`svcmgr_defs::death_caps::ResyncTable`).
struct ResyncCtx<'a>
{
    state: &'a mut SvcmgrState,
    ctx: &'a restart::RestartCtx,
}

impl svcmgr_defs::death_caps::ResyncTable for ResyncCtx<'_>
{
    fn slots(&self) -> usize
    {
        self.state.table.services.len()
    }

    fn slot(&self, idx: usize) -> Option<svcmgr_defs::death_caps::ResyncSlot>
    {
        self.state
            .table
            .services
            .get(idx)
            .map(|svc| svcmgr_defs::death_caps::ResyncSlot {
                active: svc.active,
                instance: svc.instance,
                process_handle: svc.process_handle,
            })
    }

    fn caps_death(&self, idx: usize) -> Option<u64>
    {
        self.state.table.services.get(idx).and_then(observed_death)
    }

    fn route(&mut self, tag: DeathTag, exit_reason: u64)
    {
        route_death(tag, exit_reason, self.state, self.ctx);
    }

    fn substrate_alive(&self) -> bool
    {
        substrate_alive(self.state)
    }

    fn queried_death(&mut self, process_handle: u64) -> Option<u64>
    {
        restart::queried_death(process_handle, self.ctx.ipc_buf)
    }

    fn process_reason(&mut self, process_handle: u64, caps: u64) -> u64
    {
        restart::process_reason(process_handle, caps, self.ctx.ipc_buf)
    }
}

/// Whether every service whose address space svcmgr holds (memmgr and
/// procmgr, which init created by raw syscalls) is active and shown alive by
/// the kernel, so a call into procmgr is answered.
fn substrate_alive(state: &SvcmgrState) -> bool
{
    state
        .table
        .services
        .iter()
        .filter(|svc| svc.aspace_cap != 0)
        .all(|svc| svc.active && observed_death(svc).is_none())
}

/// Ask the shutdown actuator to power the system off: derive a SEND stamped
/// with the badge of the provides entry its recipe's `shutdown_actuator` names
/// (`shutdown_actuator = <name>`) from the actuator's own service endpoint,
/// and call `pwrmgr_labels::SHUTDOWN`, the actuator's request label, with
/// `SHUTDOWN_AFTER_FAILURE`, through it. The registry is not consulted: its entry for the name may
/// be another publisher's. Called from [`route_death`] when a `system_critical` service
/// dies unrecoverably.
///
/// An actuator whose entry is active but whose current instance the kernel
/// shows dead ([`observed_death`]) has a death not yet routed; that death is
/// routed first, so the actuator restarts under
/// its own policy or ends down. svcmgr then calls only a running actuator
/// (entry active, thread not exited). With no actuator recorded, or the
/// actuator down (its own permanent death included), svcmgr logs the
/// degraded state and returns: the actuator's endpoint outlives it, so a call
/// would wait with no receiver to answer. The call waits at most
/// `pwrmgr_labels::SHUTDOWN_ANSWER_TIMEOUT_MS`, which an actuator that hangs
/// uses up; one that dies once it has received the call ends it with an error
/// when procmgr tears it down. svcmgr then logs that the system is not powered
/// off and goes on supervising what still runs. No fallback raw-shutdown path
/// exists.
///
/// While serial clients wait to launch and no actuator is recorded, the
/// actuator may be one of them: the shutdown is held, logged, and started once
/// they have launched ([`finish_reconciliation`]). While the actuator's first
/// launch waits to be retried, or is held behind a launch that does
/// (`svcmgr_defs::launch_retry`), the shutdown is held, logged, and started
/// once it no longer waits ([`retry_launches`]).
fn initiate_graceful_shutdown(state: &mut SvcmgrState, ctx: &restart::RestartCtx)
{
    if svcmgr_defs::serial_clients::shutdown_waits_for_release(
        state.table.shutdown_actuator.is_some(),
        state.deferred.is_some(),
    )
    {
        if !state.shutdown_held
        {
            std::os::seraph::log!("graceful shutdown held until the serial clients launch");
        }
        state.shutdown_held = true;
        return;
    }
    if state.table.shutdown_actuator.is_none() && state.table.actuator_waits()
    {
        if !state.shutdown_held
        {
            std::os::seraph::log!("graceful shutdown held until the shutdown actuator launches");
        }
        state.shutdown_held = true;
        return;
    }
    let Some(actuator) = state.table.shutdown_actuator
    else
    {
        std::os::seraph::log!(
            alert: "graceful shutdown impossible: no shutdown actuator"
        );
        return;
    };
    let Some(entry) = state.table.services.get(actuator.slot)
    else
    {
        std::os::seraph::log!(
            alert: "graceful shutdown impossible: shutdown actuator not in the service table"
        );
        return;
    };
    if entry.active
        && let Some(exit_reason) = observed_death(entry)
        && let Some(tag) = DeathTag::new(actuator.slot, entry.instance)
    {
        let exit_reason = process_death_reason(state, ctx, tag, exit_reason);
        route_death(tag, exit_reason, state, ctx);
    }
    let Some(entry) = state.table.services.get(actuator.slot)
    else
    {
        return;
    };
    if !service_running(entry)
    {
        std::os::seraph::log!(
            alert: "graceful shutdown impossible: shutdown actuator {} down",
            entry.name_str()
        );
        return;
    }

    let Ok(shutdown_cap) = syscall::cap_derive_badge(
        entry.provided_endpoint,
        syscall::RIGHTS_EP_SEND,
        actuator.badge,
    )
    else
    {
        std::os::seraph::log!(
            alert: "graceful shutdown impossible: no SEND on shutdown actuator {}",
            entry.name_str()
        );
        return;
    };

    // The machine goes down without svcmgr's exit, so what its log sender still
    // holds, why it shuts down among it, goes first: within one bound, so a log
    // sink that does not answer delays the shutdown no longer than a print does.
    restart::send_queued();

    // A shutdown svcmgr starts follows a failure: the actuator keeps logd's
    // persistent store, so the next boot shows it.
    let shutdown_msg = IpcMessage::builder(ipc::pwrmgr_labels::SHUTDOWN)
        .word(0, ipc::pwrmgr_labels::SHUTDOWN_AFTER_FAILURE)
        .build();
    let bound_ms = ipc::pwrmgr_labels::SHUTDOWN_ANSWER_TIMEOUT_MS;
    // SAFETY: `ctx.ipc_buf` is the registered IPC buffer.
    let reply =
        unsafe { ipc::ipc_call_timeout(shutdown_cap, &shutdown_msg, ctx.ipc_buf, bound_ms) };
    // On the success path the actuator powers off and this never returns.
    let _ = syscall::cap_delete(shutdown_cap);
    match reply
        .map(|reply| ipc::reply::take::<0, 0>(&reply, &[ipc::pwrmgr_errors::INVALID_REQUEST]))
    {
        Ok(Ok(_)) => std::os::seraph::log!(
            alert: "graceful shutdown impossible: the shutdown actuator answered and the system runs on"
        ),
        Ok(Err(fault)) => std::os::seraph::log!(
            alert: "graceful shutdown impossible: shutdown actuator: {fault}"
        ),
        Err(e) => std::os::seraph::log!(
            alert: "graceful shutdown impossible: no answer of the shutdown actuator within {bound_ms} ms, err={e}"
        ),
    }
}

/// Whether `entry`'s service is running: the entry is active, holds an
/// instance, and the kernel does not show that instance dead
/// ([`observed_death`]).
fn service_running(entry: &service::ServiceEntry) -> bool
{
    entry.active && entry.thread_cap != 0 && observed_death(entry).is_none()
}
