// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/src/definitions/reconcile.rs

//! Post-handover reconciliation between the substrate registrations init
//! delivers in the handover endowment and the on-disk
//! `/system/config/svcmgr/services/` recipe set.
//!
//! Three outcomes per `.svc` file:
//!
//! 1. **Defined AND registered** — for devmgr and vfsd, bind
//!    death-notification on the registered thread cap and on the service's
//!    address space, through the process handle init endowed with it; for
//!    memmgr and procmgr, whose observers are on the core-death queue
//!    (`observe_core_deaths` in `main.rs`), bind neither and record the
//!    endowed thread and address-space caps. Record the recipe's fixed
//!    fields on the matching `ServiceEntry` and the launch surfaces the
//!    restart replays ([`recipe_from`]) in the parallel `RestartRecipe`
//!    table.
//! 2. **Defined only** — call [`super::launch::launch`] to spawn the
//!    service (it binds death-notification before `START_PROCESS`, whatever
//!    the `restart` policy), then persist a `ServiceEntry`. A service that
//!    died during its bootstrap rounds has its death routed at once, by its restart policy
//!    (`restart::handle_death`), before the next recipe is launched. A
//!    launch whose create fails because the binary was not read waits to be
//!    retried, its slot reserved, and each recipe a seed of which names a
//!    name it provides is held behind it ([`retry_launches`],
//!    `svcmgr_defs::launch_retry`).
//! 3. **Registered without definition** — log a hard error and refuse
//!    to bind. svcmgr cannot restart what it has no recipe for; this
//!    is a configuration error.
//!
//! The serial clients, the recipes that write the console through the serial
//! driver, launch after every other recipe, once svcmgr's wait for the log
//! sink's signal that its console writers are open ends
//! (`svcmgr_defs::serial_clients`): [`reconcile_and_launch`] returns them as
//! [`Deferred`], and the main loop launches them ([`launch_deferred`]).
//!
//! After reconciliation the supervision loop runs unchanged.

use super::parse::parse;
use super::{Definition, NamespaceShape, RestartPolicy, SERVICES_DIR, launch, shutdown_actuator};
use svcmgr_defs::DeathTag;
use svcmgr_defs::launch_retry::{LAUNCH_RETRY_LIMIT, LaunchRetry, first_released, held_by};
use svcmgr_defs::provides::Endpoints;
use svcmgr_defs::serial_clients::SinkOpenWait;
use svcmgr_endowment::SubstrateObserver;

use crate::config::IndexedDir;
use crate::endowed_servers;
use crate::restart::{
    DeathOutcome, RestartCtx, bind_fault_observer, handle_death, later_retry, observe_end,
};
use crate::service::{
    POLICY_ALWAYS, POLICY_NEVER, POLICY_ON_FAILURE, RestartRecipe, ServiceEntry, try_string,
};

/// Entry in svcmgr's pending-registration table populated from init's
/// handover endowment (one substrate `SUBSTRATE` round each). Each entry
/// pairs a service name with the thread cap svcmgr will bind
/// death-notification on once the matching `.svc` definition is found, and
/// the cap it binds the observer of the service's address space through.
pub struct PendingRegistration
{
    /// The service name the substrate round carried, at most
    /// `ipc::svcmgr_labels::NAME_MAX` bytes.
    pub name: String,
    pub thread_cap: u64,
    /// The cap svcmgr binds the death observer of the service's address
    /// space through: a `Control`-only address-space cap (memmgr, procmgr) or
    /// the procmgr process handle (devmgr, vfsd).
    pub observer: SubstrateObserver,
    /// Set to `true` once a `.svc` definition has consumed this entry, or
    /// when the scan has no memory for the parsed recipes and releases it
    /// unsupervised (`release_unsupervised`). Entries still `false` after
    /// the file scan get the `registered without definition` error path.
    pub consumed: bool,
}

impl PendingRegistration
{
    pub fn name_str(&self) -> &str
    {
        &self.name
    }

    pub fn matches(&self, name: &str) -> bool
    {
        self.name == name
    }
}

/// The service its recipe declares the system's shutdown actuator
/// (`shutdown_actuator = <name>`), recorded once its supervised entry, and
/// the service endpoint that entry holds, are in the table.
#[derive(Clone, Copy)]
pub struct ShutdownActuator
{
    /// The actuator's slot in [`ServiceTable::services`].
    pub slot: usize,
    /// The badge of the `provides` entry `<name>` names (a client-kind entry
    /// carrying the shutdown right), which svcmgr stamps on the SEND it derives
    /// from the actuator's own endpoint to call the shutdown request.
    /// Derived from the endpoint, not resolved by name from the registry, whose
    /// entry for the name may be another publisher's.
    pub badge: u64,
}

/// The service table and its index-aligned restart recipes, grown together,
/// and the shutdown actuator among them.
///
/// A slot is never reused, so its index names one service in every death
/// post for svcmgr's lifetime ([`DeathTag`]); a launch that fails leaves its
/// reserved slot inactive, and a launch that waits to be retried keeps its
/// slot reserved and inactive meanwhile. Both vectors grow on the heap with no
/// fixed count.
pub struct ServiceTable
{
    pub services: Vec<ServiceEntry>,
    /// `None` for a slot with no recipe (a reserved slot whose launch failed
    /// or waits to be retried).
    pub recipes: Vec<Option<RestartRecipe>>,
    /// The first launches that wait, in launch order: to be retried, their
    /// create having failed because the binary was not read, or held behind
    /// such a launch (`svcmgr_defs::launch_retry`). Grows on the heap with no
    /// fixed count; one entry per recipe at most.
    launches: Vec<PendingLaunch>,
    /// `None` when no recipe declares one, or the declaring service's
    /// supervised entry did not land; graceful shutdown is then impossible.
    pub shutdown_actuator: Option<ShutdownActuator>,
    /// The endpoints svcmgr created before any launch for the providers a
    /// seed cycle seeds ahead of their launch (`launch::precreate`), each held
    /// until its provider's first launch takes it or is given up. Grows on the
    /// heap with no fixed count; one entry per recipe at most.
    precreated: Vec<Precreated>,
}

/// The endpoints svcmgr created, and whose names it reserved, before the first
/// launch of `name`, a provider a seed cycle seeds ahead of its launch.
struct Precreated
{
    name: String,
    endpoints: Endpoints,
}

impl ServiceTable
{
    pub const fn new() -> Self
    {
        Self {
            services: Vec::new(),
            recipes: Vec::new(),
            launches: Vec::new(),
            shutdown_actuator: None,
            precreated: Vec::new(),
        }
    }

    /// The endpoints created ahead of the first launch of the service `name`
    /// (`launch::precreate`); both `0` when there are none.
    fn precreated(&self, name: &str) -> Endpoints
    {
        self.precreated
            .iter()
            .find(|p| p.name == name)
            .map_or_else(Endpoints::default, |p| p.endpoints)
    }

    /// Remove the endpoints created ahead of the first launch of `name` from
    /// the table and return them, `None` when there are none: the launch that took
    /// them now holds them on the service's entry, or their release is the caller's.
    fn take_precreated(&mut self, name: &str) -> Option<Endpoints>
    {
        let at = self.precreated.iter().position(|p| p.name == name)?;
        Some(self.precreated.swap_remove(at).endpoints)
    }

    /// Release the endpoints created ahead of the first launch of `def`, which
    /// is given up (`launch::release_precreated`), so every call made through
    /// a seed of one fails; nothing when there are none.
    fn give_up_precreated(&mut self, def: &Definition, registry: &mut registry::Registry)
    {
        if let Some(endpoints) = self.take_precreated(&def.name)
        {
            launch::release_precreated(def, endpoints, registry);
        }
    }

    /// The retries the first launches that wait to be retried wait for.
    pub fn launch_retries(&self) -> impl Iterator<Item = &LaunchRetry>
    {
        self.launches
            .iter()
            .filter_map(|l| l.retry.as_ref().map(|r| &r.retry))
    }

    /// Whether the first launch of a recipe for which `key` holds waits, to be
    /// retried or held: its slot has no recipe meanwhile, so a scan of
    /// [`ServiceTable::recipes`] does not find it.
    pub fn launch_waits(&self, key: impl Fn(&Definition) -> bool) -> bool
    {
        self.launches.iter().any(|l| key(&l.def))
    }

    /// Whether the recognised shutdown actuator's first launch waits, to be
    /// retried or held.
    pub fn actuator_waits(&self) -> bool
    {
        self.launches
            .iter()
            .any(|l| l.role == launch::Role::ShutdownActuator)
    }

    /// Add `launch` after the launches that wait. When the heap cannot grow
    /// the list the launch is given up, logged, its slot, when it reserved
    /// one, left inactive, and its pre-created endpoints released.
    fn hold(&mut self, launch: PendingLaunch, registry: &mut registry::Registry)
    {
        if self.launches.try_reserve(1).is_err()
        {
            std::os::seraph::log!(
                warn: "no memory to hold the launch of {}",
                launch.def.name
            );
            std::os::seraph::log!(error: "launch failed: {}", launch.def.name);
            self.give_up_precreated(&launch.def, registry);
            return;
        }
        // Within the slot reserved above, so the push cannot grow.
        self.launches.push(launch);
    }

    /// Reserve the next slot, inactive, with its row on the stop thread's board
    /// (`crate::stop::add_row`), and return its index and the death
    /// tag of its first instance. `None`, changing nothing, when the heap
    /// cannot grow either vector or the board, or the index does not fit a
    /// tag's slot.
    fn reserve(&mut self) -> Option<(usize, DeathTag)>
    {
        let idx = self.services.len();
        let tag = DeathTag::new(idx, 0)?;
        self.services.try_reserve(1).ok()?;
        self.recipes.try_reserve(1).ok()?;
        if !crate::stop::add_row()
        {
            return None;
        }
        self.services.push(ServiceEntry::empty());
        self.recipes.push(None);
        Some((idx, tag))
    }

    /// Store `entry` and `recipe` in the slot `idx` that [`Self::reserve`]
    /// returned. `None` when `idx` is not a slot of the table.
    fn install(&mut self, idx: usize, entry: ServiceEntry, recipe: RestartRecipe) -> Option<()>
    {
        *self.services.get_mut(idx)? = entry;
        *self.recipes.get_mut(idx)? = Some(recipe);
        Some(())
    }
}

/// A first launch that waits: its create failed because the service's binary
/// was not read and it waits to be retried, or a seed of it names a name such
/// a launch before it provides and it is held behind that launch
/// (`svcmgr_defs::launch_retry`).
pub struct PendingLaunch
{
    def: Definition,
    role: launch::Role,
    /// The retry it waits for and the slot its first attempt reserved;
    /// `None` for a held launch, which has reserved none.
    retry: Option<FirstRetry>,
}

/// The retry a first launch waits for, and the slot and death tag its first
/// attempt reserved, which every retry launches into.
#[derive(Clone, Copy)]
struct FirstRetry
{
    idx: usize,
    tag: DeathTag,
    retry: LaunchRetry,
}

/// How a reconciliation left the system: whether the death of a service that
/// died during its bootstrap rounds, routed during it, was unrecoverable (a
/// `critical` service svcmgr cannot recover), so the caller starts the
/// graceful shutdown once every recipe is handled and the shutdown actuator
/// recorded.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reconciled
{
    /// Every death routed during the reconciliation left the system running.
    Running,
    /// A death routed during the reconciliation was unrecoverable.
    Unrecoverable,
}

/// Whether `name` is a service recipe's file name: it ends in `.svc`, compared
/// case-sensitively.
#[expect(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "`.svc` filenames are ASCII by convention; a case-insensitive compare would obscure \
              typos rather than tolerate them"
)]
fn is_recipe_name(name: &str) -> bool
{
    name.ends_with(".svc")
}

/// Top-level entry called from `dispatch_ipc` on `HANDOVER_COMPLETE`.
///
/// Reads `/system/config/svcmgr/services/` through its signed index
/// ([`IndexedDir`]), parses every `.svc` file the index names, and routes each
/// definition through the right path. An index that is missing or that
/// procmgr refuses reads no recipe: it is logged, and every pending
/// registration is reported as one without a definition. `pending` is consumed:
/// entries that match a definition are marked `consumed`; entries
/// left unconsumed once every recipe has launched, the deferred serial
/// clients included ([`launch_deferred`]), are reported as a configuration
/// error; when the scan has no memory for the parsed recipes they are
/// released to run unsupervised instead.
///
/// The scan reads through vfsd, so vfsd's liveness is read before it and
/// after every read that fails ([`endowed_servers::death`]): a later call
/// through a dead vfsd fails with `NoReceiver`, which does not itself say
/// that vfsd died. `Err` carries the exit reason of a
/// vfsd found dead; nothing is then recorded or launched, and `pending` is
/// left as it was, for the caller to route the death.
///
/// A supervised service that dies during its bootstrap rounds has its death
/// routed before the next recipe is launched; [`Reconciled`] reports whether
/// such a death was unrecoverable. The serial clients are not launched here
/// when svcmgr has the Notification the log sink signals: they are returned
/// as [`Deferred`], `None` when there are none.
///
/// # Errors
/// vfsd's exit reason when it is dead before or during the scan.
pub fn reconcile_and_launch(
    pending: &mut [PendingRegistration],
    table: &mut ServiceTable,
    ctx: &RestartCtx,
    registry: &mut registry::Registry,
) -> Result<(Reconciled, Option<Deferred>), u64>
{
    let server_death = |pending: &[PendingRegistration]| -> Result<(), u64> {
        endowed_servers::death(pending, endowed_servers::VFSD, ctx.ipc_buf).map_or(Ok(()), Err)
    };
    server_death(pending)?;
    std::os::seraph::log!(debug: "scanning {SERVICES_DIR}");

    let dir = match IndexedDir::open(SERVICES_DIR)
    {
        Ok(dir) => dir,
        Err(e) =>
        {
            server_death(pending)?;
            std::os::seraph::log!(
                warn: "{SERVICES_DIR}/index not read, err={:?}",
                e.kind()
            );
            // Still report pending-without-def errors so an index that is
            // missing or refused does not silently swallow them.
            report_orphans(pending);
            return Ok((Reconciled::Running, None));
        }
    };
    dir.report_unnamed();

    // The copies and collections this scan and `parse` make are fallible, and
    // the launch-order sort sorts in place: a recipe whose name, path or
    // fields the heap cannot hold is dropped with a log line and the others
    // still launch, and with no room for the parsed list none launches. The
    // index holds the names in byte order, so the parse diagnostics repeat
    // from boot to boot; the launch order is `svcmgr_defs::launch_order`'s,
    // below.
    let mut entries: Vec<String> = Vec::new();
    for name in dir.names()
    {
        if !is_recipe_name(name)
        {
            std::os::seraph::log!(warn: "{SERVICES_DIR}/{name}: named by the index, not a recipe");
            continue;
        }
        if entries.try_reserve(1).is_err()
        {
            std::os::seraph::log!(warn: "{SERVICES_DIR}/{name}: no memory to list");
            continue;
        }
        let Some(name) = try_string(name)
        else
        {
            std::os::seraph::log!(warn: "{SERVICES_DIR}/{name}: no memory to list");
            continue;
        };
        // Within the slot reserved above, so the push cannot grow.
        entries.push(name);
    }

    // Parse every recipe first, then put them in launch order: providers
    // (services that publish their own endpoint via `provides = ...`) ahead
    // of pure consumers, and a provider after each provider whose name it
    // seeds, so a provided name is in the discovery registry before any
    // service launched here resolves it (`svcmgr_defs::launch_order`).
    let Some(mut defs) = parse_recipes(&dir, &entries, pending, ctx.ipc_buf)?
    else
    {
        std::os::seraph::log!(warn: "{SERVICES_DIR}: no memory to parse {} recipes", entries.len());
        release_unsupervised(pending, "no memory for the recipes");
        return Ok((Reconciled::Running, None));
    };
    svcmgr_defs::launch_order(&mut defs);
    precreate_seeded_ahead(&defs, pending, table, registry);
    // The serial clients launch after every other recipe, once the log sink
    // has opened its console writers (`svcmgr_defs::serial_clients`); with no
    // Notification for the log sink to signal, none waits.
    let deferred_from = if ctx.sink_open_notification == 0
    {
        defs.len()
    }
    else
    {
        svcmgr_defs::serial_clients::defer_serial_clients(&mut defs)
    };

    // One entropy-authority holder, the first declaration in launch order;
    // any later one is a configuration error, launched without the cap.
    svcmgr_defs::keep_one_entropy_holder(&mut defs, |def| {
        std::os::seraph::log!(
            warn: "second entropy_authority ignored: {}",
            def.name
        );
    });
    // One PMU-authority holder, chosen the same way.
    svcmgr_defs::keep_one_pmu_holder(&mut defs, |def| {
        std::os::seraph::log!(
            warn: "second pmu_authority ignored: {}",
            def.name
        );
    });

    // One actuator, the first declaration in launch order; any later one is
    // a configuration error, launched as an ordinary service.
    let actuator = shutdown_actuator(&defs);
    let clients_deferred = deferred_from < defs.len();
    // The recipes launched now leave `defs`, which keeps the serial clients.
    let reconciled = launch_defs(
        defs.drain(..deferred_from),
        actuator,
        pending,
        table,
        ctx,
        registry,
    );
    // A pending registration a serial client's recipe matches is consumed
    // when that recipe launches, so the orphans are reported once every
    // recipe has launched: here when none is deferred, otherwise at the end
    // of `launch_deferred`.
    if !clients_deferred
    {
        report_orphans(pending);
    }
    let deferred = clients_deferred.then(|| Deferred {
        defs,
        actuator: actuator.and_then(|a| a.checked_sub(deferred_from)),
        wait: SinkOpenWait::new(crate::now_ns()),
    });
    Ok((reconciled, deferred))
}

/// The serial clients a reconciliation leaves to launch once the log sink has
/// opened its console writers (`svcmgr_defs::serial_clients`): their parsed
/// recipes, in launch order.
pub struct Deferred
{
    defs: Vec<Definition>,
    /// The index in `defs` of the recognised shutdown actuator.
    actuator: Option<usize>,
    /// svcmgr's wait for the log sink's signal, which its main loop polls.
    pub wait: SinkOpenWait,
}

/// Launch the serial clients `deferred` holds, once svcmgr's wait for the log
/// sink's signal has ended, as the reconciliation launches the recipes before
/// them ([`launch_defs`]), then report the pending registrations no recipe
/// consumed ([`report_orphans`]), every recipe having launched.
pub fn launch_deferred(
    deferred: Deferred,
    pending: &mut [PendingRegistration],
    table: &mut ServiceTable,
    ctx: &RestartCtx,
    registry: &mut registry::Registry,
) -> Reconciled
{
    let reconciled = launch_defs(
        deferred.defs.into_iter(),
        deferred.actuator,
        pending,
        table,
        ctx,
        registry,
    );
    report_orphans(pending);
    reconciled
}

/// Create, before the reconciliation launches any recipe, the endpoints of
/// each provider of `defs`, a recipe set in launch order, that a recipe placed
/// before it seeds (`svcmgr_defs::seed_cycle::seeded_ahead`, which only a seed
/// cycle produces), and reserve its names (`launch::precreate`), so the seed
/// resolves at that recipe's launch. A pair whose provider or seeder is bind-only
/// (`pending` holds its registration) needs none: svcmgr creates no endpoint
/// for a bind-only provider, and launches no bind-only seeder. A provider the
/// heap cannot record is released at once, logged, its seeds then resolving to
/// nothing.
fn precreate_seeded_ahead(
    defs: &[Definition],
    pending: &[PendingRegistration],
    table: &mut ServiceTable,
    registry: &mut registry::Registry,
)
{
    let bind_only = |def: &Definition| pending.iter().any(|p| !p.consumed && p.matches(&def.name));
    for (seeder, provider) in svcmgr_defs::seed_cycle::seeded_ahead(defs)
    {
        let (Some(seeder), Some(provider)) = (defs.get(seeder), defs.get(provider))
        else
        {
            continue;
        };
        if bind_only(seeder) || bind_only(provider) || table.precreated(&provider.name).service != 0
        {
            continue;
        }
        let Some(endpoints) = launch::precreate(provider, registry)
        else
        {
            continue;
        };
        let name = table
            .precreated
            .try_reserve(1)
            .ok()
            .and_then(|()| try_string(&provider.name));
        let Some(name) = name
        else
        {
            std::os::seraph::log!(warn: "seed cycle: no memory to record {}'s endpoint", provider.name);
            launch::release_precreated(provider, endpoints, registry);
            continue;
        };
        // Within the slot reserved above, so the push cannot grow.
        table.precreated.push(Precreated { name, endpoints });
        std::os::seraph::log!(
            "seed cycle: {} endpoint created, seeder={}",
            provider.name,
            seeder.name
        );
    }
}

/// Route each of `defs`, in launch order, to the bind-only or launch path
/// ([`start_definition`]), `actuator` being the index among them of the
/// recognised shutdown actuator, which is recorded once its entry lands; a
/// later declaration of one is logged and ignored. A definition svcmgr
/// launches, not a bind-only one, a seed of which names a name provided by a
/// launch of [`ServiceTable::launches`], one that waits to be retried or is
/// held itself, is held behind it
/// (`svcmgr_defs::launch_retry::held_by`) and launched once no launch before
/// it holds it ([`release_held`]). Reports whether a death routed meanwhile
/// was unrecoverable.
fn launch_defs(
    defs: impl Iterator<Item = Definition>,
    actuator: Option<usize>,
    pending: &mut [PendingRegistration],
    table: &mut ServiceTable,
    ctx: &RestartCtx,
    registry: &mut registry::Registry,
) -> Reconciled
{
    let mut reconciled = Reconciled::Running;
    for (i, def) in defs.enumerate()
    {
        let role = if Some(i) == actuator
        {
            launch::Role::ShutdownActuator
        }
        else
        {
            launch::Role::Ordinary
        };
        if role == launch::Role::Ordinary && def.shutdown_actuator.is_some()
        {
            std::os::seraph::log!(
                warn: "second shutdown_actuator ignored: {}",
                def.name
            );
        }
        // A bind-only entry launches nothing, so no provider holds it.
        let bind_only = pending.iter().any(|p| !p.consumed && p.matches(&def.name));
        let holder = if bind_only
        {
            None
        }
        else
        {
            table
                .launches
                .iter()
                .find(|l| held_by(&def, [&l.def]).is_some())
        };
        if let Some(holder) = holder
        {
            std::os::seraph::log!("{}: launch held, provider={}", def.name, holder.def.name);
            table.hold(
                PendingLaunch {
                    def,
                    role,
                    retry: None,
                },
                registry,
            );
            continue;
        }
        if let Some(waits) =
            start_definition(def, role, pending, table, ctx, registry, &mut reconciled)
        {
            table.hold(waits, registry);
        }
    }

    reconciled
}

/// Make again every first launch of [`ServiceTable::launches`] whose retry is
/// due at `now_ns` ([`attempt_launch`]), into the slot its first attempt
/// reserved, then launch each held launch that no launch before it holds any
/// longer ([`release_held`]). A launch whose binary is again not read waits
/// in its place for its next retry. Reports whether a death routed meanwhile
/// was unrecoverable.
pub fn retry_launches(
    pending: &mut [PendingRegistration],
    table: &mut ServiceTable,
    ctx: &RestartCtx,
    registry: &mut registry::Registry,
    now_ns: u64,
) -> Reconciled
{
    let mut reconciled = Reconciled::Running;
    let mut i = 0;
    while let Some(launch) = table.launches.get(i)
    {
        let Some(FirstRetry { idx, tag, retry }) = launch.retry.filter(|r| r.retry.due(now_ns))
        else
        {
            i = i.saturating_add(1);
            continue;
        };
        let launch = table.launches.remove(i);
        std::os::seraph::log!(
            debug: "{}: launch retried, retry={} limit={LAUNCH_RETRY_LIMIT}",
            launch.def.name,
            retry.retry()
        );
        let at = Attempt {
            idx,
            tag,
            made: retry.retry(),
        };
        if let Some(waits) = attempt_launch(
            launch.def,
            launch.role,
            at,
            table,
            ctx,
            registry,
            &mut reconciled,
        )
        {
            // In the room the removal left, so the insert cannot grow.
            table.launches.insert(i, waits);
            i = i.saturating_add(1);
        }
    }
    release_held(pending, table, ctx, registry, &mut reconciled);
    reconciled
}

/// Launch, in launch order, each held launch of [`ServiceTable::launches`]
/// that no launch before it holds any longer
/// (`svcmgr_defs::launch_retry::first_released`): the provider it was held
/// behind launched, or that provider's retries were given up and its seed
/// from it is unresolved, as any seed of a provider whose launch failed is.
/// A released launch whose binary is not read waits in its place.
fn release_held(
    pending: &mut [PendingRegistration],
    table: &mut ServiceTable,
    ctx: &RestartCtx,
    registry: &mut registry::Registry,
    reconciled: &mut Reconciled,
)
{
    while let Some(j) = first_released(&table.launches, |l| &l.def, |l| l.retry.is_none())
    {
        let launch = table.launches.remove(j);
        if let Some(waits) = start_definition(
            launch.def,
            launch.role,
            pending,
            table,
            ctx,
            registry,
            reconciled,
        )
        {
            // In the room the removal left, so the insert cannot grow.
            table.launches.insert(j, waits);
        }
    }
}

/// Read and parse the recipe file of each of `entries`, `.svc` file names
/// the index of `dir` (the services directory) names, each through procmgr's
/// verified read ([`IndexedDir::read`]). A recipe that is missing, that
/// procmgr refuses, or that does not parse is dropped with a log line, at warn
/// and naming its path, as every report of a configuration file svcmgr does
/// not apply is ([`crate::config`]).
/// `None` when the heap cannot hold the list of parsed recipes. The files are
/// read through vfsd, whose liveness is read from its registration in
/// `pending` after every read that fails ([`endowed_servers::death`]).
///
/// # Errors
/// vfsd's exit reason when a read failed and vfsd is dead.
fn parse_recipes(
    dir: &IndexedDir,
    entries: &[String],
    pending: &[PendingRegistration],
    ipc_buf: *mut u64,
) -> Result<Option<Vec<Definition>>, u64>
{
    let mut defs: Vec<Definition> = Vec::new();
    if defs.try_reserve_exact(entries.len()).is_err()
    {
        return Ok(None);
    }
    for filename in entries
    {
        let service_name = filename.strip_suffix(".svc").unwrap_or(filename);
        let verified = match dir.read(filename)
        {
            Ok(verified) => verified,
            Err(e) =>
            {
                if let Some(exit_reason) =
                    endowed_servers::death(pending, endowed_servers::VFSD, ipc_buf)
                {
                    return Err(exit_reason);
                }
                std::os::seraph::log!(
                    warn: "{}/{filename}: named by the index, not read, err={:?}",
                    dir.dir(),
                    e.kind()
                );
                continue;
            }
        };
        let Ok(contents) = core::str::from_utf8(verified.bytes())
        else
        {
            std::os::seraph::log!(warn: "parse {}/{filename}: not UTF-8", dir.dir());
            continue;
        };
        match parse(service_name, contents)
        {
            // Within the capacity reserved above, so the push cannot grow.
            Ok(d) => defs.push(d),
            Err(e) => std::os::seraph::log!(warn: "parse {}/{filename}: {e}", dir.dir()),
        }
    }
    Ok(Some(defs))
}

/// Record the shutdown actuator `service` at its supervised `slot`, with the
/// `badge` of the provided name it declares. A `slot` of `None` (its launch or
/// bind did not land), or an entry that holds no service endpoint (a
/// bind-only entry, for which svcmgr creates none), leaves no actuator
/// recorded, logged.
fn record_shutdown_actuator(
    table: &mut ServiceTable,
    service: &str,
    badge: u64,
    slot: Option<usize>,
)
{
    match slot
    {
        Some(slot)
            if table
                .services
                .get(slot)
                .is_some_and(|entry| entry.provided_endpoint != 0) =>
        {
            table.shutdown_actuator = Some(ShutdownActuator { slot, badge });
        }
        _ => std::os::seraph::log!(error: "shutdown actuator {service} has no supervised endpoint"),
    }
}

/// Route one parsed `Definition` to the bind-only or launch path, and record
/// the shutdown actuator once its entry lands (`role`). `role` marks the
/// recognised shutdown actuator: a supervised launch of it, and each restart,
/// is created pinned and carries the receive-only derivation of the
/// core-death queue (`launch::launch`). Returns the launch, to wait in
/// [`ServiceTable::launches`] for its retry, when its create failed because
/// its binary was not read ([`attempt_launch`]); `None` otherwise.
fn start_definition(
    def: Definition,
    role: launch::Role,
    pending: &mut [PendingRegistration],
    table: &mut ServiceTable,
    ctx: &RestartCtx,
    registry: &mut registry::Registry,
    reconciled: &mut Reconciled,
) -> Option<PendingLaunch>
{
    // Match against pending registrations parked from init's
    // handover endowment.
    if let Some(slot) = pending
        .iter_mut()
        .find(|p| !p.consumed && p.matches(&def.name))
    {
        slot.consumed = true;
        std::os::seraph::log!(debug: "bind only: {}", def.name);
        // init-created service: init endowed its thread cap and the cap
        // its address space is observed through. Bind happens after the fact
        // (the thread has been running since its bootstrap spawn);
        // `bind_only` states why a death in that window is still delivered.
        let idx = bind_only(&def, slot, table, ctx);
        record_actuator(&def, role, table, idx);
        return None;
    }

    // Not registered by init → svcmgr launches it.
    std::os::seraph::log!("launching {}", def.name);

    // Every launch is supervised, a `restart = never` one included, whose
    // death is observed and logged and never restarted (`handle_death`).
    // Reserve the service-table slot BEFORE calling launch so the
    // death-notification binding can land on a committed correlator. Bind happens inside launch.rs between
    // CONFIGURE_NAMESPACE and START_PROCESS (thread still suspended)
    // so any immediate post-start death is captured cleanly.
    // On launch failure the slot is "burned" (stays at default,
    // active=false); dispatch_deaths' `!active` guard skips it. Slots are
    // never reused, so a burned slot costs one heap entry; healthy boots
    // never burn. A launch that waits to be retried keeps its slot reserved,
    // inactive, until it lands or fails.
    //
    // The correlator is deliberately the service-table index and the
    // instance (`DeathTag`), not a randomized value (#249): it is opaque to
    // the kernel, delivered only to svcmgr's own private death queues (never
    // in an IPC body, cap, or logged value), and consumed directly as
    // `services[idx]` on death dispatch. With no untrusted observer there is
    // nothing to enumerate, and a random epoch would buy nothing.
    let Some((idx, tag)) = table.reserve()
    else
    {
        std::os::seraph::log!(
            warn: "no memory for {}'s service-table slot",
            def.name
        );
        table.give_up_precreated(&def, registry);
        record_actuator(&def, role, table, None);
        return None;
    };
    let at = Attempt { idx, tag, made: 0 };
    attempt_launch(def, role, at, table, ctx, registry, reconciled)
}

/// Which attempt of a first launch [`attempt_launch`] makes: the slot
/// `idx` reserved for it and the death tag `tag` of its first instance,
/// and `made`, 0 for the launch itself and `n` for its retry `n`.
#[derive(Clone, Copy)]
struct Attempt
{
    idx: usize,
    tag: DeathTag,
    made: u32,
}

/// Make attempt `at` of the launch of `def` into its reserved slot, and
/// record the shutdown actuator once its entry lands (`role`). Returns the
/// launch, to wait in [`ServiceTable::launches`] for its next retry, when its
/// create failed because its binary was not read and its retries are not
/// given up (`svcmgr_defs::launch_retry`); `None` otherwise: the service
/// launched, or its launch failed, logged, its slot left inactive.
///
/// A supervised service that died during its bootstrap rounds
/// (`launch::Launched::died`) is recorded as launched, then its death is
/// routed as any death is, by its restart policy, budget and `critical` flag
/// ([`handle_death`]); an unrecoverable outcome is set in `reconciled`.
/// Routed here, not left to the death queues, so a log sink that died is
/// restarted before svcmgr's next lines and a restart's instance runs before
/// the services launched after it. The death posts of the dead instance carry
/// an instance already routed, and are dropped. A service that died so is
/// logged at once ([`log_boot_death`]).
fn attempt_launch(
    def: Definition,
    role: launch::Role,
    at: Attempt,
    table: &mut ServiceTable,
    ctx: &RestartCtx,
    registry: &mut registry::Registry,
    reconciled: &mut Reconciled,
) -> Option<PendingLaunch>
{
    let Attempt { idx, tag, made } = at;
    // Build the entry before launching, so a heap that cannot hold its name
    // and paths launches nothing rather than an instance svcmgr could not
    // supervise.
    let (Some(mut entry), Some(mut recipe)) = (build_entry(&def), recipe_from(&def))
    else
    {
        std::os::seraph::log!(warn: "no memory for {}'s entry", def.name);
        table.give_up_precreated(&def, registry);
        record_actuator(&def, role, table, None);
        return None;
    };
    recipe.shutdown_actuator = role == launch::Role::ShutdownActuator;
    entry.launched = true;
    crate::stop::describe(idx, &entry, &recipe);

    let precreated = table.precreated(&def.name);
    let launched = match launch::launch(&def, ctx, registry, tag, role, precreated)
    {
        Ok(launched) => launched,
        Err(failure) =>
        {
            if failure.retried_later()
                && let Some(retry) = later_retry(&def.name, made, failure)
            {
                return Some(PendingLaunch {
                    def,
                    role,
                    retry: Some(FirstRetry { idx, tag, retry }),
                });
            }
            std::os::seraph::log!(error: "launch failed: {}", def.name);
            table.give_up_precreated(&def, registry);
            record_actuator(&def, role, table, None);
            return None;
        }
    };
    // The entry holds the pre-created endpoints from here, as any provider's.
    table.take_precreated(&def.name);

    entry.thread_cap = launched.thread_cap;
    entry.process_handle = launched.process_handle;
    entry.end_queue = launched.end_queue;
    entry.provided_endpoint = launched.provided.service;
    entry.shutdown_endpoint = launched.provided.shutdown;
    entry.stop_endpoint = launched.stop_endpoint;
    entry.node_handle = launched.node_handle;
    if table.install(idx, entry, recipe).is_none()
    {
        record_actuator(&def, role, table, None);
        return None;
    }
    if let Some(exit_reason) = launched.died
        && let Some(entry) = table.services.get_mut(idx)
    {
        log_boot_death(&def, exit_reason);
        let recipe = table.recipes.get(idx).and_then(Option::as_ref);
        let outcome = match launched.not_destroyed
        {
            Some(down) => crate::restart::hung_sink_down(entry, ctx, registry, down),
            None => handle_death(entry, exit_reason, ctx, tag, recipe, registry, None),
        };
        if outcome == DeathOutcome::Unrecoverable
        {
            *reconciled = Reconciled::Unrecoverable;
        }
    }
    record_actuator(&def, role, table, Some(idx));
    None
}

/// Record `def` as the shutdown actuator when `role` marks it, `slot` being
/// the slot of the entry its bind or launch recorded, `None` when none landed
/// ([`record_shutdown_actuator`]).
fn record_actuator(
    def: &Definition,
    role: launch::Role,
    table: &mut ServiceTable,
    slot: Option<usize>,
)
{
    if role == launch::Role::ShutdownActuator
        && let Some(provided) = &def.shutdown_actuator
    {
        record_shutdown_actuator(table, &def.name, provided.badge, slot);
    }
}

/// Log the death of a service launched from `def` before its bootstrap
/// request. The line reaches the serial line through whichever logger serves
/// the log endpoint: a dead log sink's first launch leaves init-logd serving
/// it. The `shutdown` case's death boots match the line's `died in bootstrap`.
fn log_boot_death(def: &Definition, exit_reason: u64)
{
    std::os::seraph::log!(
        warn: "{} died in bootstrap, exit reason {exit_reason:#x}",
        def.name
    );
}

/// Bind-only path: bind death-notification on a thread init already
/// started in Phase 1/2/3, and the observer of its address space through the
/// cap init endowed with it, and record the `ServiceEntry`. For devmgr and
/// vfsd, which init created through procmgr, that cap is the process handle,
/// through which procmgr binds the observer
/// (`procmgr_labels::BIND_DEATH_OBSERVER`) and which the entry keeps. memmgr
/// and procmgr, which init created by raw syscalls, come with a
/// `Control`-only address-space cap: their observers are on the core-death
/// queue, bound at svcmgr's start (`observe_core_deaths` in `main.rs`), whose
/// entries the shutdown actuator acts on, so svcmgr binds neither here and
/// records both caps: for the liveness reads of the resync and of the check
/// made before each call into procmgr (`substrate_alive`), and with the
/// non-zero `aspace_cap`, which no other entry holds, as the mark by which
/// `route_death` leaves a core member's death to pwrmgr.
///
/// Binding after the thread was started loses no death: the kernel retains a
/// thread's `exit_reason` past death and `cap_bind_death`
/// serialises on the thread's `sched_lock`, and it retains the address
/// space's first terminal end and replays it to a later address-space bind,
/// so a death in the window between init's spawn and this bind is delivered
/// to the death queues when the bind lands (#106 Window 2). A devmgr or vfsd
/// that died in that window and that procmgr has already torn down has had its
/// thread cap revoked, so both binds fail; the entry is recorded with that cap
/// all the same, and the resync that follows reconciliation reads the revoked
/// cap as `EXIT_KILLED` and routes the death. A vfsd found dead before or
/// during the recipe scan, which reads through vfsd, never reaches this path:
/// [`reconcile_and_launch`] ends there and returns its death. A thread bind that
/// fails on a live service (the death set out of memory) leaves the main
/// thread's exit to a later resync. A failed address-space bind on a live
/// service is logged and leaves the main thread's observer standing: init
/// cannot be asked again, and the service is still supervised for its main
/// thread's death.
///
/// Returns the slot of the recorded entry, or `None` when none is recorded;
/// the registration's caps are then released.
fn bind_only(
    def: &Definition,
    pending: &PendingRegistration,
    table: &mut ServiceTable,
    ctx: &RestartCtx,
) -> Option<usize>
{
    let release = || release_registration(pending);
    let Some((idx, tag)) = table.reserve()
    else
    {
        std::os::seraph::log!(
            warn: "no memory for {}'s service-table slot",
            def.name
        );
        release();
        return None;
    };
    let (Some(mut entry), Some(recipe)) = (build_entry(def), recipe_from(def))
    else
    {
        std::os::seraph::log!(
            warn: "{} runs unsupervised: no memory for its entry",
            def.name
        );
        release();
        return None;
    };
    // A core member's observers are on the core-death queue, not svcmgr's.
    let core = svcmgr_defs::core_death_correlator(pending.name_str()).is_some();
    if !core
        && ctx
            .deaths
            .bind_thread(pending.thread_cap, tag.correlator())
            .is_err()
    {
        // Recorded all the same: a revoked thread cap is a death the resync
        // after reconciliation routes.
        std::os::seraph::log!(warn: "bind only {}: death observer bind failed", def.name);
    }
    entry.thread_cap = pending.thread_cap;
    let bound = match pending.observer
    {
        SubstrateObserver::AddressSpace(aspace) =>
        {
            entry.aspace_cap = aspace;
            true
        }
        SubstrateObserver::ProcessHandle(handle) =>
        {
            entry.process_handle = handle;
            entry.end_queue = observe_end(handle, ctx.ipc_buf).unwrap_or(0);
            if entry.end_queue == 0
            {
                std::os::seraph::log!(warn: "no end queue for {}", def.name);
            }
            bind_fault_observer(&ctx.deaths, handle, tag.correlator(), ctx.ipc_buf)
        }
        SubstrateObserver::None => false,
    };
    if !bound
    {
        std::os::seraph::log!(
            warn: "no address-space observer for {}",
            def.name
        );
    }
    crate::stop::describe(idx, &entry, &recipe);
    crate::stop::publish(tag, &entry);
    table.install(idx, entry, recipe)?;
    Some(idx)
}

/// Release every cap of a pending registration svcmgr does not supervise.
fn release_registration(pending: &PendingRegistration)
{
    let observer = match pending.observer
    {
        SubstrateObserver::AddressSpace(cap) | SubstrateObserver::ProcessHandle(cap) => cap,
        SubstrateObserver::None => 0,
    };
    for cap in [pending.thread_cap, observer]
    {
        if cap != 0
        {
            let _ = syscall::cap_delete(cap);
        }
    }
}

/// Clone the launch surfaces the restart path replays from a parsed
/// definition: argv/env/cwd/seed byte-for-byte, the log-sink,
/// debug-authority, `oom_stop`, stop-authority, entropy-authority,
/// PMU-authority, `session_creator`, reserve, `private_image` and state flags, the `stop_source` class, and the scheduling
/// fields. `shutdown_actuator` starts clear; the caller sets it for the
/// recognised shutdown actuator, and the restart reads it for the pinned
/// create and the core-death RECV. The name, binary, policy and namespace
/// live on the `ServiceEntry` instead ([`build_entry`]). `None` when the
/// heap cannot hold the copies.
fn recipe_from(def: &Definition) -> Option<RestartRecipe>
{
    let cwd = match &def.cwd
    {
        Some(cwd) => Some(try_string(cwd)?),
        None => None,
    };
    Some(RestartRecipe {
        argv: try_strings(&def.argv)?,
        env: try_strings(&def.env)?,
        cwd,
        seed: try_strings(&def.seed)?,
        log_sink: def.log_sink,
        debug_authority: def.debug_authority,
        oom_stop: def.oom_stop,
        stop_authority: def.stop_authority,
        entropy_authority: def.entropy_authority,
        pmu_authority: def.pmu_authority,
        reserve: def.reserve,
        private_image: def.private_image,
        session_creator: def.session_creator,
        stop_source: def.stop_source,
        shutdown_actuator: false,
        state: def.state,
        priority: def.priority.unwrap_or(0),
        sched_max: def.sched_max.unwrap_or(0),
    })
}

/// Copy every string of `strings`, or `None` when the heap cannot hold them.
fn try_strings(strings: &[String]) -> Option<Vec<String>>
{
    let mut out = Vec::new();
    out.try_reserve_exact(strings.len()).ok()?;
    for s in strings
    {
        out.push(try_string(s)?);
    }
    Some(out)
}

/// Construct a `ServiceEntry` from the parsed definition, with no caps yet:
/// the caller fills the thread cap, process handle and provided endpoint.
/// Maps the `.svc` `restart`/`critical`/`namespace` values onto the
/// in-memory `ServiceEntry` representation `restart::handle_death`
/// reads. `None` when the heap cannot hold the entry's name or paths.
fn build_entry(def: &Definition) -> Option<ServiceEntry>
{
    let mut entry = ServiceEntry::empty();

    entry.name = try_string(&def.name)?;

    entry.vfs_path = try_string(&def.binary)?;

    entry.restart_policy = match def.restart
    {
        RestartPolicy::Never => POLICY_NEVER,
        RestartPolicy::Always => POLICY_ALWAYS,
        RestartPolicy::OnFailure => POLICY_ON_FAILURE,
    };
    entry.system_critical = def.system_critical;
    entry.active = true;

    match &def.namespace
    {
        NamespaceShape::None =>
        {
            entry.ns_policy_kind = ipc::svcmgr_labels::NS_POLICY_NONE;
        }
        NamespaceShape::Universal =>
        {
            entry.ns_policy_kind = ipc::svcmgr_labels::NS_POLICY_UNIVERSAL;
        }
        NamespaceShape::Subtree { path, rights } =>
        {
            entry.ns_policy_kind = ipc::svcmgr_labels::NS_POLICY_SUBTREE;
            entry.ns_subtree_path = try_string(path)?;
            entry.ns_subtree_rights = *rights;
        }
    }

    Some(entry)
}

/// Release the caps of every pending registration not yet consumed when
/// svcmgr can supervise none of them, for `reason`, which the log line for
/// each names: the scan has no memory to parse the recipes, or vfsd, through
/// which they are read, is dead. The init-spawned services run on,
/// unsupervised, and none is reported as a configuration error.
pub fn release_unsupervised(pending: &mut [PendingRegistration], reason: &str)
{
    for slot in pending.iter_mut().filter(|p| !p.consumed)
    {
        std::os::seraph::log!(
            warn: "{} runs unsupervised: {reason}",
            slot.name_str()
        );
        release_registration(slot);
        slot.consumed = true;
    }
}

/// Log every entry in `pending` that was never matched by a `.svc`
/// definition and release its caps, once every recipe of the reconciliation
/// has launched. Per the reconciliation
/// contract these are hard errors but non-fatal — svcmgr keeps
/// running for the services that did resolve cleanly. Releasing the
/// caps here avoids leaking a slot per orphaned registration
/// over svcmgr's lifetime. Each reported entry is marked consumed, so no
/// later match binds the caps released here and no later report releases
/// them again.
fn report_orphans(pending: &mut [PendingRegistration])
{
    for slot in pending.iter_mut().filter(|p| !p.consumed)
    {
        std::os::seraph::log!(
            warn: "registered without definition: {}",
            slot.name_str()
        );
        release_registration(slot);
        slot.consumed = true;
    }
}
