// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/src/definitions/launch.rs

//! First-launch spawn path driven by a parsed `.svc` [`Definition`].
//!
//! Mirrors restart's spawn primitives ([`crate::restart`]) so that
//! services launched by svcmgr post-handover go through exactly the
//! same procmgr surface (`CREATE_FROM_FILE` → `CONFIGURE_NAMESPACE`
//! → `START_PROCESS` → bootstrap rounds) that restart uses. Returns
//! the [`Launched`] handles; for a supervised launch [`launch`] binds
//! the service's death observers itself, before `START_PROCESS`.

use ipc::bootstrap::{RoundEnd, ServeFailure};
use ipc::procmgr_labels;
use registry::Resolver;
use svcmgr_defs::DeathTag;
use svcmgr_defs::boot_round::{HungInBootstrap, round_deadline_ns};
use svcmgr_defs::class::class_publication;
use svcmgr_defs::held_lines::{Down, KillOf};
use svcmgr_defs::provides::Endpoints;
use svcmgr_defs::seed_cycle;
use svcmgr_defs::sink_watch::{Killed, Kind, SinkStart};
use svcmgr_defs::stop_board::Instance;

use super::{Definition, NamespaceShape, ProvidedName, build_blob, cwd_rights};
use crate::registry_lookup_derived;
use svcmgr_defs::memory_wait::{CreateCause, CreateFailure};

use crate::restart::{
    CreatedProcess, FailureLine, RestartCtx, StartupBlobs, bind_death_observers, caps_death,
    destroy_partial_child, kill_hung_round, mint_core_death_recv, mint_debug_authority,
    mint_entropy_authority, mint_pmu_authority, mint_stop_authority, observe_end, start_process,
    walk_and_create_from_file,
};

/// Outcome of a successful launch — the bits svcmgr records on the
/// resulting `ServiceEntry`.
pub struct Launched
{
    pub thread_cap: u64,
    pub process_handle: u64,
    /// The queue procmgr posts the child's end to
    /// (`restart::observe_end`).
    pub end_queue: u64,
    /// Persistent sources of the endpoints of a `provides = ...` service,
    /// stored on the `ServiceEntry` so restarts re-serve a fresh RECV on
    /// the same objects: those [`precreate`] made for a provider a seed
    /// cycle seeds before its launch, otherwise ones the launch creates. The
    /// service endpoint's is zero for pure-consumer services, the shutdown
    /// endpoint's for a service without one
    /// ([`Definition::shutdown_endpoint`]).
    pub provided: Endpoints,
    /// Persistent stop-endpoint source for a `stop_endpoint = yes` service,
    /// stored on the `ServiceEntry` like [`Self::provided`]. Zero
    /// for every other service.
    pub stop_endpoint: u64,
    /// The node handle of the child's budget node for an `oom_stop = yes`
    /// service ([`CreatedProcess::node_handle`]); zero for every other.
    pub node_handle: u64,
    /// The exit reason of a child that died during its bootstrap rounds, or
    /// `EXIT_KILLED` for one that hung in them past their deadline, which the
    /// caller routes as the service's death; `None` for a child that took
    /// them.
    pub died: Option<u64>,
    /// A log-sink child that hung before its bootstrap request and that
    /// procmgr did not destroy (`restart::kill_hung_sink`): the caller ends
    /// the log sink down with no further call to procmgr
    /// (`restart::hung_sink_down`), not routing `died`.
    pub not_destroyed: Option<Down>,
}

/// Whether a launch is of the recognised shutdown actuator, which owns the
/// core set's death: it is created pinned, and its bootstrap round carries a
/// receive-only derivation of the core-death queue (docs/supervision.md
/// § Core Set and System Death).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role
{
    /// The shutdown actuator `reconcile_and_launch` recognised.
    ShutdownActuator,
    /// Every other service.
    Ordinary,
}

/// The sources a failed launch deletes: `stop_endpoint`, and of `provided`,
/// its provider endpoints, those the launch created, `0` for each when they
/// are `precreated`, the ones [`precreate`] made, which the caller releases or
/// keeps for the launch's retry.
const fn created_endpoints(
    provided: Endpoints,
    precreated: Endpoints,
    stop_endpoint: u64,
) -> [u64; 3]
{
    if precreated.service == 0
    {
        [provided.service, provided.shutdown, stop_endpoint]
    }
    else
    {
        [0, 0, stop_endpoint]
    }
}

/// Create the endpoints of `def`, a provider: its service endpoint, and its
/// shutdown endpoint when it has one ([`Definition::shutdown_endpoint`]).
/// `None`, nothing left created, when a create fails.
fn create_endpoints(def: &Definition) -> Option<Endpoints>
{
    let service = std::os::seraph::create_endpoint()?;
    if !def.shutdown_endpoint()
    {
        return Some(Endpoints {
            service,
            shutdown: 0,
        });
    }
    let Some(shutdown) = std::os::seraph::create_endpoint()
    else
    {
        delete_caps(&[service]);
        return None;
    };
    Some(Endpoints { service, shutdown })
}

/// Push onto `caps`, a child's bootstrap slots after its session creator, a
/// RECV on each of the endpoints that ride the last slots, from svcmgr's
/// sources of them: the stop endpoint, then the shutdown endpoint, each only
/// when its source is not `0`. The error names the endpoint whose derive
/// failed; `caps` is then the caller's to delete.
pub(crate) fn push_last_recvs(
    caps: &mut Vec<u64>,
    stop_endpoint: u64,
    shutdown_endpoint: u64,
) -> Result<(), &'static str>
{
    for (name, source) in [("stop", stop_endpoint), ("shutdown", shutdown_endpoint)]
    {
        if source != 0
        {
            let recv = syscall::cap_derive(source, syscall::RIGHTS_EP_RECEIVE).map_err(|_| name)?;
            caps.push(recv);
        }
    }
    Ok(())
}

/// Delete a set of cap slots, skipping the zero sentinel. Used on the
/// launch/restart cleanup paths where a partially-assembled cap set must
/// be released; deleting an already-transferred slot is a kernel no-op.
pub(crate) fn delete_caps(caps: &[u64])
{
    for &c in caps
    {
        if c != 0
        {
            let _ = syscall::cap_delete(c);
        }
    }
}

/// Assemble a child's positional bootstrap slots: the provider
/// service-endpoint RECV (`provided_recv`, slot 0) ahead of the positional
/// `seeds`. A `provided_recv` of `0` (pure consumer) is skipped. Any number
/// of slots is served, over as many rounds as they need (see
/// [`serve_boot_slots`]). Consumes `seeds`.
pub(crate) fn assemble_boot_caps(provided_recv: u64, seeds: Vec<u64>) -> Vec<u64>
{
    let mut caps: Vec<u64> = Vec::with_capacity(seeds.len().saturating_add(1));
    if provided_recv != 0
    {
        caps.push(provided_recv);
    }
    caps.extend(seeds);
    caps
}

/// Serve a child's bootstrap rounds from its positional `slots` (`0` marks
/// an absent cap). A round carries at most `MSG_CAP_SLOTS_MAX` caps, so the
/// slots are split over [`ipc::bootstrap::slot_rounds`] windows, one round
/// each, the last marked done. The kernel refuses a message carrying a null
/// cap slot, so each round transfers only its window's present caps, in slot
/// order, with the window's presence word in `data[0]`; the child
/// concatenates the rounds with [`ipc::bootstrap::request_slots`] (encoding
/// in [service-definitions.md § `seed`](../../docs/service-definitions.md#seed)).
/// Shared by the launch and restart paths.
///
/// Each round's wait for the child's request is watched
/// ([`ipc::bootstrap::serve_round_until`]): every
/// [`ipc::bootstrap::WATCH_POLL_MS`] svcmgr reads the child's main thread
/// through `thread_cap` ([`caps_death`]), so a child that dies before a
/// request ends the serve
/// instead of holding svcmgr's main thread, and with it every death svcmgr
/// routes, for good. The read is svcmgr's own `cap_info`, which no other
/// service answers. A child the stop thread stopped reads as alive there until
/// procmgr tears it down, so for `stoppable`, the tag of a child on the stop
/// thread's board, the board is asked too (`crate::stop::is_stopped`), and a
/// stop is a death with `EXIT_KILLED`; `None` for the log sink, which is never
/// on it. Then `deadline_ns`, svcmgr's monotonic time, is read: a
/// live child from which no request was received by then ends the serve
/// ([`RoundEnd::Stopped`]). The deadline covers every round, counted from
/// the child's `START_PROCESS`: the log sink's kill deadline
/// (`SinkStart::kill_deadline_ns`), and for every other service the
/// bootstrap round bound (`svcmgr_defs::boot_round::round_deadline_ns`).
///
/// # Errors
/// The [`RoundEnd`] of the first round that fails: the child's death, the
/// round's refusal, or the deadline passed; the caps of the rounds after it
/// are still the caller's.
pub(crate) fn serve_boot_slots(
    ctx: &RestartCtx,
    child_badge: u64,
    thread_cap: u64,
    slots: &[u64],
    deadline_ns: u64,
    stoppable: Option<DeathTag>,
) -> Result<(), RoundEnd<()>>
{
    let death = || {
        caps_death(thread_cap, 0).or_else(|| {
            stoppable
                .is_some_and(crate::stop::is_stopped)
                .then_some(syscall_abi::EXIT_KILLED)
        })
    };
    let rounds = ipc::bootstrap::slot_round_count(slots.len());
    for (k, packed) in ipc::bootstrap::slot_rounds(slots).enumerate()
    {
        // SAFETY: `ctx.ipc_buf` is the registered IPC buffer.
        unsafe {
            ipc::bootstrap::serve_round_until(
                ctx.bootstrap_ep,
                child_badge,
                ctx.ipc_buf,
                k.saturating_add(1) == rounds,
                packed.caps(),
                &[packed.presence()],
                ipc::bootstrap::WATCH_POLL_MS,
                death,
                || (crate::now_ns() >= deadline_ns).then_some(()),
            )
        }?;
    }
    Ok(())
}

/// Which launch of the log-sink service [`mint_logd_boot_caps`] mints for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum LaunchKind
{
    /// The reconciliation launch, and a respawn while procmgr does not report
    /// init reaped (`svcmgr_defs::log_sink_handover_owed`): init-logd may
    /// still serve the log endpoint, so the round carries the
    /// `HANDOVER_PULL` SEND, unless init-logd has exited and so revoked
    /// svcmgr's source of it.
    First,
    /// A respawn once procmgr reports init reaped: init-logd has exited, so
    /// the `HANDOVER_PULL` slot is `0`.
    Restart,
}

/// Mint the nine bootstrap caps real-logd expects, from the reserved
/// log-sink sources svcmgr holds for the system's life, from the
/// `devmgr.class.*` publications ([`crate::classes`]) and from the `timed`
/// publication:
///   * `[0]` master-log endpoint RECV (svcmgr's source stays valid, so a
///     fresh RECV reattaches each (re)launched logd to the same object that
///     every sender's `log_send_cap` targets);
///   * `[1]` a SEND on init-logd's handover endpoint for the one-shot
///     `HANDOVER_PULL`, present only for [`LaunchKind::First`] — a restart
///     after init's reap has no init-logd to pull from, so this is `0` and logd
///     skips the history pull;
///   * `[2]` a `DEATH_EQ_AUTHORITY` `SEND|GRANT` on procmgr (logd registers sender
///     death-notifications for slot reclaim) — `SEND|GRANT` because that
///     registration transfers a cap;
///   * `[3]` the `serial` class SEND (`devmgr.class.serial`), through which
///     logd resolves the serial driver with `QUERY_DEVICE`;
///   * `[4]` the `framebuffer` class SEND (`devmgr.class.framebuffer`), the
///     same for the framebuffer driver;
///   * `[5]` a `KernelLog` cap carrying `Read`, through which logd reads the
///     kernel's console lines (`services/logd/README.md` § Bootstrap caps);
///   * `[6]` the `timed` SEND, through which logd reads the wall clock
///     (`services/logd/docs/sinks.md` § Wall time);
///   * `[7]` a signal-only copy of the Notification svcmgr waits on for the
///     serial clients (`RestartCtx::sink_open_notification`), which logd
///     signals once its console writers are open
///     (`svcmgr_defs::serial_clients`);
///   * `[8]` a `Memory` cap carrying Map and Write over the persistent-store
///     region, in which logd keeps its ring of records
///     (`services/logd/docs/sinks.md` § Persistent store).
///
/// A publication is named by its class file's stem, not by the class the
/// file configures; these two carry the `serial` and `framebuffer` classes
/// because the shipped `serial.class` and `framebuffer.class` set no `class`
/// key naming another.
///
/// logd's recipe declares `log_sink`, which excludes `seed`, so svcmgr
/// resolves these three publications for it here. logd provides no name,
/// so it launches after every provider, `timed` among them
/// (`svcmgr_defs::launch_order`), and its first launch is held behind a
/// launch of `timed` that waits to be retried
/// (`svcmgr_defs::LOG_SINK_RESOLVES`, `launch_retry::held_by`); the
/// publications persist for its respawns.
/// A source absent from the endowment, an unpublished class, or a derive
/// that fails, yields `0` in its slot. The slots are positional; [`serve_boot_slots`] transfers
/// only the present caps and names the slot each fills in the round's
/// presence word, so a round with an absent slot, such as every
/// [`LaunchKind::Restart`] round, still reaches logd.
pub(crate) fn mint_logd_boot_caps(
    ctx: &RestartCtx,
    kind: LaunchKind,
    registry: &mut registry::Registry,
) -> Vec<u64>
{
    let recv = if ctx.master_log_source != 0
    {
        syscall::cap_derive(ctx.master_log_source, syscall::RIGHTS_EP_RECEIVE).unwrap_or(0)
    }
    else
    {
        0
    };
    let handover_source = ctx.log_handover_source.get();
    let handover_send = if kind == LaunchKind::First && handover_source != 0
    {
        syscall::cap_derive(handover_source, syscall::RIGHTS_EP_SEND).unwrap_or(0)
    }
    else
    {
        0
    };
    let death_auth = if ctx.procmgr_death_auth_source != 0
    {
        // A client badge carrying the death-queue right over identity 0,
        // which names no process.
        let badge = ipc::badge::Badge::with_identity_bits(
            ipc::badge::Kind::CLIENT,
            procmgr_labels::DEATH_EQ_AUTHORITY,
            0,
        );
        syscall::cap_derive_badge(
            ctx.procmgr_death_auth_source,
            syscall::RIGHTS_EP_SEND_GRANT,
            badge.raw(),
        )
        .unwrap_or(0)
    }
    else
    {
        0
    };
    let mut class_send = |class: &[u8]| {
        class_publication(class)
            .and_then(|name| registry_lookup_derived(registry, &name, Resolver::Seed).ok())
            .unwrap_or(0)
    };
    let serial = class_send(b"serial");
    let framebuffer = class_send(b"framebuffer");
    let [timed_name] = svcmgr_defs::LOG_SINK_RESOLVES;
    let timed =
        registry_lookup_derived(registry, timed_name.as_bytes(), Resolver::Seed).unwrap_or(0);
    let kernel_log = if ctx.kernel_log_source != 0
    {
        syscall::cap_derive(ctx.kernel_log_source, syscall::RIGHTS_KLOG_READ).unwrap_or(0)
    }
    else
    {
        0
    };
    let sink_open = if ctx.sink_open_notification != 0
    {
        syscall::cap_derive(ctx.sink_open_notification, syscall::RIGHTS_NTF_NOTIFY).unwrap_or(0)
    }
    else
    {
        0
    };
    // Map and Write only, the rights the region's capability carries.
    let pstore = if ctx.pstore_memory_source != 0
    {
        syscall::cap_derive(ctx.pstore_memory_source, syscall::RIGHTS_MEM_MAP_RW).unwrap_or(0)
    }
    else
    {
        0
    };
    std::vec![
        recv,
        handover_send,
        death_auth,
        serial,
        framebuffer,
        kernel_log,
        timed,
        sink_open,
        pstore
    ]
}

/// The SEND svcmgr publishes for the provided name `p` on the one of `provided`,
/// its provider's endpoints, that serves it ([`ProvidedName::endpoint`]),
/// stamped with its [`ProvidedName::badge`] (`cap_derive_badge` when
/// non-zero, plain `cap_derive` for a bare entry), the badge riding through
/// to a consumer unchanged, and `SEND|GRANT` for an entry ending `:grant`
/// ([`ProvidedName::grant`]), so its seeds can move caps to the provider.
/// `None` when the derive fails.
fn provided_send(provided: Endpoints, p: &ProvidedName) -> Option<u64>
{
    let endpoint = provided.of(p.endpoint);
    let rights = if p.grant
    {
        syscall::RIGHTS_EP_SEND_GRANT
    }
    else
    {
        syscall::RIGHTS_EP_SEND
    };
    let derived = if p.badge == 0
    {
        syscall::cap_derive(endpoint, rights)
    }
    else
    {
        syscall::cap_derive_badge(endpoint, rights, p.badge)
    };
    derived.ok()
}

/// Publish each name in a provider's `provides` list under the discovery
/// registry once its endpoints exist, so consumers launched after it
/// resolve them: its SEND ([`provided_send`]) at the name's visibility
/// ([`ProvidedName::visibility`]). A name whose badge carries a kind or a
/// right (`svcmgr_defs::provides::badge_is_authority`) is published
/// seed-only, so `QUERY_ENDPOINT` refuses it; a `:grant` name is published
/// [`registry::Visibility::SeedOnlyGrant`]. The endpoints persist on
/// the `ServiceEntry`, so the SENDs stay valid across restarts. No-op for
/// a pure consumer, whose list is empty.
fn publish_provided(
    endpoints: Endpoints,
    provides: &[ProvidedName],
    registry: &mut registry::Registry,
    svc_name: &str,
)
{
    for p in provides
    {
        let Some(send) = provided_send(endpoints, p)
        else
        {
            std::os::seraph::log!(
                warn: "launch {svc_name}: provider SEND derive for {:?} failed",
                p.name
            );
            continue;
        };
        if registry
            .publish(p.name.as_bytes(), send, p.visibility())
            .is_err()
        {
            std::os::seraph::log!(warn: "launch {svc_name}: publish {:?} failed", p.name);
            let _ = syscall::cap_delete(send);
        }
    }
}

/// Create the endpoints of `def` ([`create_endpoints`]), a provider a recipe placed before
/// it in launch order seeds (a seed cycle, `svcmgr_defs::seed_cycle::seeded_ahead`),
/// before the reconciliation launches any recipe, and reserve its provided
/// names seed-only (`seed_cycle::reserve`), so a seed of one resolves at the
/// launch and every restart of that recipe, and a call made through it waits
/// in its endpoint's queue, svcmgr holding the source, until `def`'s launch
/// receives on it. The endpoints are then the ones [`launch`] takes for `def`.
/// `None`, logged, with nothing left created or reserved, when svcmgr's
/// `CSpace` has no headroom for them or the create, a derive or a publish
/// fails: the seeds of `def`'s names made before its
/// launch then resolve to nothing, as a seed of a provider not yet launched
/// does.
pub(crate) fn precreate(def: &Definition, registry: &mut registry::Registry) -> Option<Endpoints>
{
    let endpoints = crate::headroom::hold_for(def.provides.len())
        .then(|| create_endpoints(def))
        .flatten();
    let Some(endpoints) = endpoints
    else
    {
        std::os::seraph::log!(warn: "seed cycle: {} endpoint create failed", def.name);
        return None;
    };
    match seed_cycle::reserve(
        registry,
        &def.provides,
        |p| provided_send(endpoints, p),
        |cap| delete_caps(&[cap]),
    )
    {
        Ok(()) => Some(endpoints),
        Err(p) =>
        {
            std::os::seraph::log!(warn: "seed cycle: {} reserve {:?} failed", def.name, p.name);
            delete_caps(&[endpoints.service, endpoints.shutdown]);
            None
        }
    }
}

/// Publish `def`'s provided names at its launch, `provided` its
/// endpoints: each on its own ([`publish_provided`]), or, when they are
/// `precreated`, the ones [`precreate`] made, the names reserved on them
/// (`seed_cycle::publish_reserved`), a public name becoming queryable with
/// the SEND its seeds were derived from and a seed-only one staying as
/// reserved.
fn publish_launched(
    def: &Definition,
    provided: Endpoints,
    precreated: Endpoints,
    registry: &mut registry::Registry,
)
{
    if precreated.service == 0
    {
        publish_provided(provided, &def.provides, registry, &def.name);
        return;
    }
    seed_cycle::publish_reserved(
        registry,
        &def.provides,
        |cap| delete_caps(&[cap]),
        |p| std::os::seraph::log!(warn: "launch {}: publish {:?} failed", def.name, p.name),
    );
}

/// The endpoints of the launch of `def`, whose child `created` is:
/// `precreated` when made, the ones [`precreate`] made, otherwise new ones
/// ([`create_endpoints`]); none for a pure consumer. `None`, the partial child
/// destroyed, when a create fails.
fn provider_endpoints(
    def: &Definition,
    created: &CreatedProcess,
    ctx: &RestartCtx,
    precreated: Endpoints,
) -> Option<Endpoints>
{
    if def.provides.is_empty() || precreated.service != 0
    {
        return Some(precreated);
    }
    let endpoints = create_endpoints(def);
    if endpoints.is_none()
    {
        std::os::seraph::log!(warn: "launch {}: provider endpoint create failed", def.name);
        destroy_partial_child(created.process_handle, created.thread_cap, ctx.ipc_buf);
        delete_caps(&[created.session_creator]);
    }
    endpoints
}

/// Release the endpoints [`precreate`] made for `def`, `endpoints` their sources,
/// once `def`'s first launch is given up (`seed_cycle::release`): its
/// reserved names are removed and the sources deleted, so neither endpoint has a
/// Receive right left, and every call made through a seed of one, waiting or
/// later, fails with `NoReceiver`.
pub(crate) fn release_precreated(
    def: &Definition,
    endpoints: Endpoints,
    registry: &mut registry::Registry,
)
{
    seed_cycle::release(registry, &def.provides, endpoints, |cap| {
        delete_caps(&[cap]);
    });
    std::os::seraph::log!("seed cycle: {} endpoint deleted", def.name);
}

/// Assemble the non-log-sink bootstrap cap set: create the persistent
/// provider endpoints (when `provides` is non-empty) so svcmgr owns the
/// restart-stable sources, or take `precreated`, the ones [`precreate`] made
/// when it made them, resolve the `seed` caps, and lead with the service
/// endpoint's RECV as cap[0] ahead of the positional seeds. Returns
/// `(provided, stop_endpoint, boot_caps)`; `provided` is none for a pure
/// consumer, `stop_endpoint` `0` without `stop_endpoint = yes`. Runs after
/// namespace + death bind and before `START_PROCESS`, so any failure destroys
/// the partial child and returns `None`, deleting the endpoints created here
/// and leaving `precreated` to the caller. The recognised
/// shutdown actuator ([`Role::ShutdownActuator`]) also receives a receive-only
/// derivation of the core-death queue, in the slot after its seeds and
/// authority caps. A `session_creator = yes` service's session creator, from
/// its create reply ([`CreatedProcess::session_creator`]), rides the slot after
/// those; this function delivers it into the set or deletes it. A
/// `stop_endpoint = yes` service's persistent stop endpoint is created here
/// too; its RECV rides the slot after those, and the shutdown endpoint's the
/// slot after that ([`push_last_recvs`]).
fn assemble_provided_boot_caps(
    def: &Definition,
    created: &CreatedProcess,
    ctx: &RestartCtx,
    registry: &mut registry::Registry,
    role: Role,
    precreated: Endpoints,
) -> Option<(Endpoints, u64, Vec<u64>)>
{
    let provided = provider_endpoints(def, created, ctx, precreated)?;
    let stop_endpoint = if def.stop_endpoint
    {
        let Some(ep) = std::os::seraph::create_endpoint()
        else
        {
            std::os::seraph::log!(warn: "launch {}: stop endpoint create failed", def.name);
            delete_caps(&created_endpoints(provided, precreated, 0));
            delete_caps(&[created.session_creator]);
            destroy_partial_child(created.process_handle, created.thread_cap, ctx.ipc_buf);
            return None;
        };
        ep
    }
    else
    {
        0
    };

    // Resolve seeds after namespace setup. Resolution cannot fail: an
    // unresolved name becomes `0` in its slot (see `resolve_seeds`). A
    // debug-authority holder's authority cap rides the slot after them, a
    // stop-authority holder's the slot after that, and the entropy- and
    // PMU-authority holders' the slots after those, in that order; then the
    // shutdown actuator's core-death RECV and a session-creating service's
    // session creator.
    let mut seed_caps = resolve_seeds(&def.seed, &def.name, registry);
    if def.debug_authority
    {
        seed_caps.push(mint_debug_authority(ctx));
    }
    if def.stop_authority
    {
        seed_caps.push(mint_stop_authority(ctx));
    }
    if def.entropy_authority
    {
        seed_caps.push(mint_entropy_authority(ctx));
    }
    if def.pmu_authority
    {
        seed_caps.push(mint_pmu_authority(ctx));
    }
    if role == Role::ShutdownActuator
    {
        seed_caps.push(mint_core_death_recv(ctx));
    }
    if created.session_creator != 0
    {
        seed_caps.push(created.session_creator);
    }
    if let Err(endpoint) = push_last_recvs(&mut seed_caps, stop_endpoint, provided.shutdown)
    {
        std::os::seraph::log!(warn: "launch {}: {endpoint} RECV derive failed", def.name);
        delete_caps(&seed_caps);
        delete_caps(&created_endpoints(provided, precreated, stop_endpoint));
        destroy_partial_child(created.process_handle, created.thread_cap, ctx.ipc_buf);
        return None;
    }

    // A provider's own service-endpoint RECV is cap[0], ahead of the positional
    // seeds. Derive it before assembly so a derive failure tears the partial
    // child down cleanly.
    let provided_recv = if provided.service != 0
    {
        let Ok(recv) = syscall::cap_derive(provided.service, syscall::RIGHTS_EP_RECEIVE)
        else
        {
            std::os::seraph::log!(warn: "launch {}: provider RECV derive failed", def.name);
            delete_caps(&seed_caps);
            delete_caps(&created_endpoints(provided, precreated, stop_endpoint));
            destroy_partial_child(created.process_handle, created.thread_cap, ctx.ipc_buf);
            return None;
        };
        recv
    }
    else
    {
        0
    };
    Some((
        provided,
        stop_endpoint,
        assemble_boot_caps(provided_recv, seed_caps),
    ))
}

/// Spawn a service from its parsed `.svc` definition.
///
/// Returns `Ok(Launched)` on success, with the child running and
/// its bootstrap rounds delivered, or with the child dead during them
/// ([`Launched::died`]): the rounds not served are released, the provided
/// names are published as for a child that took them, since the endpoints
/// outlive the instance, and the caller routes the death. Returns the
/// failure if any step fails, the class of the create's own cause
/// ([`walk_and_create_from_file`]: [`CreateFailure::NotRead`] when the binary
/// was not read), [`CreateFailure::OutOfMemory`] when svcmgr's `CSpace` has
/// no headroom for the launch, which then creates nothing
/// ([`crate::headroom::hold_for`]), or [`CreateFailure::Other`] for a step
/// after the create;
/// in that case the child has been destroyed and any resolved seed caps
/// and its node handle have been released, and `precreated` is left to the
/// caller; a create whose reply caps never reach svcmgr (see
/// [`walk_and_create_from_file`]) leaves no child, since procmgr destroys
/// a child whose create reply it cannot deliver.
///
/// A seed that fails to resolve leaves its slot absent: the round omits it
/// and clears its presence bit, so the child's decoder sees `0` in that
/// position. This matches the "absent dep ⇒ skip" pattern consumers use
/// for an optional seed; consumers that don't tolerate a missing cap fail on
/// first use, which is the right surface for a real misconfiguration.
///
/// `bind_target` is the death tag of the service's table slot and first
/// instance: both death observers are bound on `ctx.deaths` under it before
/// `START_PROCESS` ([`bind_death_observers`]), one on the main thread and
/// one on the address space, so a death of any thread of the service, from
/// the instant it runs, reaches svcmgr, whatever its `restart` policy. A bind
/// that fails destroys the child and fails the launch: svcmgr runs no service
/// it launched without observing its death.
///
/// `role` marks the recognised shutdown actuator, which is created pinned and
/// whose round carries a receive-only derivation of the core-death queue
/// (docs/supervision.md § Core Set and System Death).
///
/// `precreated` is the endpoints [`precreate`] made for `def` when a seed
/// cycle seeds it before its launch, none otherwise. The launch serves their
/// RECVs in place of ones on new endpoints, and once the child is started
/// publishes the names reserved on them ([`publish_reserved`]) in place of
/// publishing new ones.
pub fn launch(
    def: &Definition,
    ctx: &RestartCtx,
    registry: &mut registry::Registry,
    bind_target: DeathTag,
    role: Role,
    precreated: Endpoints,
) -> Result<Launched, CreateFailure>
{
    if !crate::headroom::hold_for(def.seed.len().saturating_add(def.provides.len()))
    {
        std::os::seraph::log!(warn: "launch {}: no CSpace headroom", def.name);
        return Err(CreateFailure::OutOfMemory);
    }
    let (argv_blob, argv_count) = build_blob(&def.argv);
    let (env_blob, env_count) = build_blob(&def.env);
    let blobs = StartupBlobs {
        argv: &argv_blob,
        argv_count,
        env: &env_blob,
        env_count,
    };

    let created = walk_and_create_from_file(
        &def.binary,
        blobs,
        procmgr_labels::create_sched_bits(def.priority.unwrap_or(0), def.sched_max.unwrap_or(0))
            | svcmgr_defs::create_flags(
                def.reserve,
                def.oom_stop,
                def.stop_source.is_some(),
                role == Role::ShutdownActuator,
                def.private_image,
                def.session_creator,
            ),
        ctx.procmgr_ep,
        ctx.bootstrap_ep,
        ctx.ipc_buf,
    )
    .map_err(CreateCause::failure)?;

    let launched = launch_created(def, &created, ctx, registry, bind_target, role, precreated);
    if launched.is_none()
    {
        // Every failure after the create destroyed the child; its node
        // handle, which memmgr now refuses, is released here.
        delete_caps(&[created.node_handle]);
    }
    launched.ok_or(CreateFailure::Other)
}

/// The steps of [`launch`] after the create: namespace, death observers,
/// bootstrap caps, `START_PROCESS` and the bootstrap rounds, then the
/// publication of the provided names, on `precreated` when made. `None` when
/// a step fails, the child destroyed; a child that died during its rounds is
/// no failed step ([`Launched::died`]).
fn launch_created(
    def: &Definition,
    created: &CreatedProcess,
    ctx: &RestartCtx,
    registry: &mut registry::Registry,
    bind_target: DeathTag,
    role: Role,
    precreated: Endpoints,
) -> Option<Launched>
{
    if !configure_namespace(def, created, ctx)
    {
        delete_caps(&[created.session_creator]);
        return None;
    }

    // Bind the death observers BEFORE start_process so any immediate
    // post-start death is captured. Thread is suspended at this
    // point — no userspace code has run yet.
    let bound = bind_death_observers(
        ctx,
        created.thread_cap,
        created.process_handle,
        bind_target.correlator(),
    );
    let Some(end_queue) = bound
        .then(|| observe_end(created.process_handle, ctx.ipc_buf))
        .flatten()
    else
    {
        std::os::seraph::log!(warn: "launch {}: death observer bind failed", def.name);
        destroy_partial_child(created.process_handle, created.thread_cap, ctx.ipc_buf);
        delete_caps(&[created.session_creator]);
        return None;
    };

    let launched = start_created(
        def,
        created,
        ctx,
        registry,
        (bind_target, role, precreated, end_queue),
    );
    if launched.is_none()
    {
        delete_caps(&[end_queue]);
    }
    launched
}

/// The steps of [`launch_created`] once the observers are bound, from the
/// bootstrap caps on. The started child, unless it is the log sink, is on the
/// stop thread's board (`crate::stop::publish`) through its rounds, a stop of it
/// a death during them. `None` when a step fails, the child destroyed and
/// `end_queue` left to the caller.
fn start_created(
    def: &Definition,
    created: &CreatedProcess,
    ctx: &RestartCtx,
    registry: &mut registry::Registry,
    (bind_target, role, precreated, end_queue): (DeathTag, Role, Endpoints, u64),
) -> Option<Launched>
{
    // Bootstrap cap set + (for providers) the persistent endpoints.
    // The log-sink service (real-logd) gets a svcmgr-minted round from the
    // reserved log-sink sources; the parser guarantees it declares neither
    // `provides` nor `seed`, so it never enters the provider/seed path, nor
    // `session_creator`, so its create reply carries no session creator.
    let (provided, stop_endpoint, boot_caps) = if def.log_sink
    {
        (
            Endpoints::default(),
            0,
            mint_logd_boot_caps(ctx, LaunchKind::First, registry),
        )
    }
    else
    {
        assemble_provided_boot_caps(def, created, ctx, registry, role, precreated)?
    };

    if def.log_sink
    {
        ctx.clear_sink_open();
    }
    let created_ns = crate::now_ns();
    if !start_process(created.process_handle, ctx.ipc_buf, FailureLine::Written)
    {
        delete_caps(&boot_caps);
        delete_caps(&created_endpoints(provided, precreated, stop_endpoint));
        destroy_partial_child(created.process_handle, created.thread_cap, ctx.ipc_buf);
        return None;
    }
    if !def.log_sink
    {
        crate::stop::publish_instance(
            bind_target,
            Instance {
                number: bind_target.instance,
                process: created.process_handle,
                thread: created.thread_cap,
                aspace: 0,
                node: created.node_handle,
                endpoint: crate::stop::source_endpoint(provided.service, stop_endpoint),
            },
        );
    }

    // The rounds end at their deadline: the log sink's kill deadline
    // (`SinkStart::kill_deadline_ns`), every other service's bound.
    let sink = def
        .log_sink
        .then(|| SinkStart::new(Kind::Launch, ctx.init_logd_now(), created_ns));
    let deadline_ns = round_deadline_ns(created_ns, sink.as_ref());
    let mut process_handle = created.process_handle;
    let mut not_destroyed = None;
    let died = match serve_boot_slots(
        ctx,
        created.child_badge,
        created.thread_cap,
        &boot_caps,
        deadline_ns,
        (!def.log_sink).then_some(bind_target),
    )
    {
        Ok(()) => None,
        Err(RoundEnd::Stopped(())) =>
        {
            delete_caps(&boot_caps);
            let (died, down) = hung_in_rounds(
                &def.name,
                sink,
                created_ns,
                &mut process_handle,
                ctx,
                registry,
            );
            not_destroyed = down;
            Some(died)
        }
        Err(RoundEnd::Failed(ServeFailure::ChildDied(exit_reason))) =>
        {
            // The caps of the rounds not served are still svcmgr's (deleting
            // a transferred slot is a no-op). The dead child is the caller's
            // to route, and no line is written here: the death's lines are
            // the routing's, which holds the log sink's until a next instance
            // runs.
            delete_caps(&boot_caps);
            Some(exit_reason)
        }
        Err(RoundEnd::Failed(ServeFailure::Refused)) =>
        {
            std::os::seraph::log!(warn: "launch {}: bootstrap serve failed", def.name);
            // The started child was answered an error, or is still blocked in
            // its request when the receive itself failed. Either way it lacks
            // capabilities of its set; destroy it.
            delete_caps(&boot_caps);
            // First, since it takes the child, whose endpoints these are, off
            // the stop thread's board.
            destroy_partial_child(created.process_handle, created.thread_cap, ctx.ipc_buf);
            delete_caps(&created_endpoints(provided, precreated, stop_endpoint));
            return None;
        }
    };

    if def.log_sink && died.is_none()
    {
        ctx.sink_held.set(None);
        ctx.sink_started(Kind::Launch, created_ns);
    }

    // Publish the provided names now that the endpoints exist, so consumers
    // launched after this provider resolve them.
    publish_launched(def, provided, precreated, registry);

    Some(Launched {
        thread_cap: created.thread_cap,
        process_handle,
        end_queue,
        provided,
        stop_endpoint,
        node_handle: created.node_handle,
        died,
        not_destroyed,
    })
}

/// The first launch of service `name`, started at `started_ns`, from which
/// no bootstrap request was received by its rounds' deadline: the exit reason its death is
/// routed with, and the reason the log sink ends down instead when procmgr
/// did not destroy it. The log sink's instance, `sink` its start, is killed
/// as hung (`kill_hung_round`); any other service's is logged and routed as
/// `EXIT_KILLED`, and the routing's release destroys it.
fn hung_in_rounds(
    name: &str,
    sink: Option<SinkStart>,
    started_ns: u64,
    process_handle: &mut u64,
    ctx: &RestartCtx,
    registry: &mut registry::Registry,
) -> (u64, Option<Down>)
{
    let Some(start) = sink
    else
    {
        let line = HungInBootstrap::new(name, started_ns, crate::now_ns());
        std::os::seraph::log!(warn: "{line}");
        return (syscall_abi::EXIT_KILLED, None);
    };
    match kill_hung_round(name, start, process_handle, ctx, registry, KillOf::Routed)
    {
        Killed::Route { exit_reason } => (exit_reason, None),
        Killed::Down(down) => (syscall_abi::EXIT_KILLED, Some(down)),
    }
}

/// Resolve each `seed = ...` name to a derived `RIGHTS_EP_SEND` cap on
/// the published endpoint. Unresolved names become `0` in their slot
/// so positional ordering is preserved; [`serve_boot_slots`] leaves an
/// absent slot off the round and clears its presence bit.
///
/// Shared by the launch path and the restart path (which passes the
/// service's stored [`crate::service::RestartRecipe`] seeds), so a
/// restarted child gets the same positional cap set it got on first
/// launch. `svc_name` is for logging only.
pub(crate) fn resolve_seeds(
    seed: &[String],
    svc_name: &str,
    registry: &mut registry::Registry,
) -> Vec<u64>
{
    let mut caps: Vec<u64> = Vec::with_capacity(seed.len());
    for name in seed
    {
        match registry_lookup_derived(registry, name.as_bytes(), Resolver::Seed)
        {
            Ok(cap) => caps.push(cap),
            Err(code) =>
            {
                std::os::seraph::log!(warn: "launch {svc_name}: seed {name:?} unresolved, code={code}");
                caps.push(0);
            }
        }
    }
    caps
}

/// Create the service's state directory when `def.state` asks for one
/// ([`crate::restart::ensure_state_dir`]), resolve `def.namespace` into the
/// child's namespace cap, then hand it (plus `def.cwd`) to
/// [`crate::restart::configure_namespace_caps`], the cwd-walk +
/// `CONFIGURE_NAMESPACE` delivery shared with the restart path. On any
/// failure the partial child is destroyed and `false` is returned.
fn configure_namespace(def: &Definition, created: &CreatedProcess, ctx: &RestartCtx) -> bool
{
    let process_handle = created.process_handle;
    let thread_cap = created.thread_cap;

    // The subtree's path and rights, `None` for the universal namespace.
    let subtree = match &def.namespace
    {
        NamespaceShape::None =>
        {
            if def.cwd.is_some()
            {
                std::os::seraph::log!(warn: "launch {}: cwd with namespace=none rejected", def.name);
                destroy_partial_child(process_handle, thread_cap, ctx.ipc_buf);
                return false;
            }
            return true;
        }
        NamespaceShape::Universal => None,
        NamespaceShape::Subtree { path, rights } => Some((path, *rights)),
    };

    // Before the walk, which a subtree on the directory needs to find.
    if def.state && !crate::restart::ensure_state_dir(&def.name, FailureLine::Written)
    {
        destroy_partial_child(process_handle, thread_cap, ctx.ipc_buf);
        return false;
    }

    let root_cap = std::os::seraph::root_dir_cap();
    if root_cap == 0
    {
        std::os::seraph::log!(warn: "launch {}: no root_dir_cap configured", def.name);
        destroy_partial_child(process_handle, thread_cap, ctx.ipc_buf);
        return false;
    }
    let Some(info) = std::os::seraph::try_startup_info()
    else
    {
        std::os::seraph::log!(warn: "launch {}: no startup info for cap_copy", def.name);
        destroy_partial_child(process_handle, thread_cap, ctx.ipc_buf);
        return false;
    };

    let ns_cap = match subtree
    {
        None =>
        {
            let Ok(c) = syscall::cap_copy(root_cap, info.self_cspace, syscall::RIGHTS_EP_SEND)
            else
            {
                std::os::seraph::log!(warn: "launch {}: cap_copy of root failed", def.name);
                destroy_partial_child(process_handle, thread_cap, ctx.ipc_buf);
                return false;
            };
            c
        }
        Some((path, rights)) =>
        {
            match crate::bounded_file::persisted(|| {
                std::os::seraph::namespace_lookup_dir(root_cap, path, u64::from(rights))
            })
            {
                Ok(c) => c,
                Err(e) =>
                {
                    std::os::seraph::log!(
                        warn: "launch {}: subtree walk {:?} failed: {e}",
                        def.name,
                        path
                    );
                    destroy_partial_child(process_handle, thread_cap, ctx.ipc_buf);
                    return false;
                }
            }
        }
    };

    // cwd walk + CONFIGURE_NAMESPACE delivery + cap cleanup is shared
    // with the restart path so both paths install cwd identically.
    crate::restart::configure_namespace_caps(
        ns_cap,
        def.cwd.as_deref(),
        cwd_rights(subtree.map(|(_, rights)| rights)),
        root_cap,
        (process_handle, thread_cap),
        ctx,
        FailureLine::Written,
    )
}
