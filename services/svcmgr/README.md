# svcmgr

Service supervisor and discovery registry. Started by init before
init exits; runs for the lifetime of the system (boot order in
[docs/process-lifecycle.md](../../docs/process-lifecycle.md)). svcmgr is a
self-driven process: it spawns into an already-running system (root
mounted; vfsd, procmgr, devmgr, fs/block drivers up), reads service
*definitions* from `/system/config/svcmgr/services/`, and reconciles them
against the substrate registrations init delivers in the handover
endowment to either supervise the running instance or launch a fresh
one ([docs/service-definitions.md](docs/service-definitions.md) § Reconciliation).

svcmgr also owns the system-wide discovery registry: it publishes the well-known names into the
registry itself, its own names from the source caps init endows it with at handover, a
`devmgr.class.<stem>` per device class file (`<stem>` is the file's name without `.class`), and each
provider's `provides` names, like `pwrmgr.shutdown`, `acpid.power` and `timed`, from the provider's
launch, or for a provider a seed cycle seeds ahead of its launch, from the endpoints svcmgr creates
for it first, its names reserved for seeds until it launches
([docs/service-definitions.md](docs/service-definitions.md) § Reconciliation). Consumers resolve any
name through their `.svc` `seed = ...` line at launch time, and a public name also via
`QUERY_ENDPOINT`, which answers `UNKNOWN_NAME` for a seed-only one, as every name whose cap carries
authority is. `QUERY_ENDPOINT` never yields `GRANT`; a seed is `SEND`, and `SEND|GRANT` for the
names whose requests move caps. The table of
[docs/service-definitions.md](docs/service-definitions.md) § `seed` gives every name with its cap
and whether it is public. The endowment and registry wire format are in
[docs/ipc-interface.md](docs/ipc-interface.md).

svcmgr is also the stop authority: a service whose recipe sets `stop_authority = yes` receives a
SEND on svcmgr's stop endpoint badged `STOP_BADGE`, of the stop kind, through which it lists the
services svcmgr would stop, with each one's memory usage, and has svcmgr stop one, through the
shared stop labels (`LIST_CANDIDATES`, `STOP_CANDIDATE`), and through which it learns the other stop
sources, the services whose recipes set `stop_source`, each with a stop-badged SEND on its service
endpoint, or on its stop endpoint when its recipe sets `stop_endpoint = yes` (`LIST_STOP_SOURCES`).
svcmgr stops only a service it launched whose recipe opts in with `oom_stop = yes` and that is
neither `critical`, nor `restart = never`, nor in a core role, and routes the stop through the
service's restart policy ([docs/ipc-interface.md](docs/ipc-interface.md) § Stop authority;
[docs/service-definitions.md](docs/service-definitions.md) § `oom_stop`). The stop endpoint has a
thread of its own, so a stop never waits for a restart, which can wait for the memory the stop would
free.

svcmgr supervises the top-level services and is itself in the core set with
memmgr and procmgr: none of the three restarts, and the death of memmgr or
procmgr powers the system off, and so does svcmgr's own: svcmgr binds the death
observers of all three on one core-death queue, whose receive-only derivation
it serves the shutdown actuator, pwrmgr, which powers the system off on an
entry; svcmgr routes none of the three deaths. svcmgr holds no
process-creation capabilities; every launch and restart goes through procmgr
([docs/supervision.md](../../docs/supervision.md)).

---

## Source Layout

```
svcmgr/
├── Cargo.toml
├── README.md
├── src/
│   ├── main.rs                    # main() (std runtime), IPC dispatch,
│   │                              # dispatch_deaths, initiate_graceful_shutdown
│   ├── classes.rs                 # Device class files configured with devmgr
│   ├── config.rs                  # A configuration directory read through its
│   │                              # signed index (procmgr's READ_VERIFIED)
│   ├── death_queues.rs            # Death-queue ring capacity and first pool
│   ├── endowed_servers.rs         # Liveness of vfsd and devmgr before
│   │                              # reconciliation records them
│   ├── headroom.rs                # svcmgr's own CSpace held above its
│   │                              # low-water mark
│   ├── log_turn.rs                # The two threads' turn at logging, which
│   │                              # keeps the log sender's queue room for the
│   │                              # lines about the log sink's death
│   ├── service.rs                 # ServiceEntry, RestartRecipe, SvcmgrCaps,
│   │                              # restart-policy constants
│   ├── restart.rs                 # Shared spawn primitives
│   │                              # (walk_and_create_from_file, mint_child_creator,
│   │                              # configure_namespace_caps, start_process),
│   │                              # restart's apply_namespace_policy,
│   │                              # death handling, DeathOutcome
│   ├── stop.rs                    # The stop thread: STOP_CANDIDATE /
│   │                              # LIST_CANDIDATES / LIST_STOP_SOURCES on
│   │                              # the stop endpoint, and the board of
│   │                              # services the main thread keeps for it
│   ├── definitions/
│   │   ├── mod.rs                 # On-disk definitions; re-exports svc-defs
│   │   ├── launch.rs              # First-launch path
│   │   └── reconcile.rs           # PendingRegistration + reconcile_and_launch
│   └── arch/                      # Per-arch halt() entry
├── svc-defs/                      # `svcmgr-defs` crate: host-tested `.svc`
│                                  # Definition types, parser (over the line
│                                  # grammar of `shared/svc-grammar`), argv/env
│                                  # wire-blob encoder (`build_blob`), the
│                                  # `cwd_rights`
│                                  # decisions, the device class file
│                                  # parser, the death correlator and
│                                  # cap decoding (`death_tag`, `death_caps`),
│                                  # the stop eligibility rule and the lists'
│                                  # cursor (`stop`), the stop thread's board
│                                  # (`stop_board`), the
│                                  # resolution of a published name
│                                  # (`resolve`), the order
│                                  # of the SET_DRIVERS_DIR step and its
│                                  # liveness reads (`drivers_dir::run`),
│                                  # the serial clients' deferral and
│                                  # wait (`serial_clients`), and the
│                                  # launch retry's bound, delays and hold
│                                  # (`launch_retry`)
├── endowment/                     # `svcmgr-endowment`, its own component
│                                  # shared with init: host-tested codec of
│                                  # init's handover endowment (see
│                                  # endowment/README.md)
└── docs/
    ├── ipc-interface.md           # handover endowment, HANDOVER_COMPLETE,
    │                              # PUBLISH_ENDPOINT / QUERY_ENDPOINT,
    │                              # STOP_CANDIDATE / LIST_CANDIDATES /
    │                              # LIST_STOP_SOURCES
    ├── restart-protocol.md        # Death detection, restart sequencing,
    │                              # launch retry, shared spawn primitives,
    │                              # criticality semantics
    └── service-definitions.md     # `.svc` recipe authoritative spec
```

---

## Responsibilities

- **Handover endowment** — drain init's bootstrap-round endowment in
  [`service::bootstrap_caps`](src/service.rs): svcmgr's own endpoints,
  the publish-role source caps (`rootfs.root` SEND, devmgr-registry
  `SEND|GRANT` source, the `vfsd.mount`, `vfsd.deny` and `vfsd.swap` SENDs on vfsd's
  service endpoint), the `EntropyControl` source carrying `Contribute`, which svcmgr never
  publishes and derives the `entropy_authority` service's copy from, the `PmuControl` source
  carrying `Configure`, which svcmgr never publishes and derives the `pmu_authority` service's copy
  from, the `memmgr.swap` and `memmgr.hold` `SEND|GRANT`s on memmgr's endpoint, the SEND on
  init-logd's handover endpoint, which svcmgr never publishes, one
  `(name, thread_cap, observer)` round per substrate service init bootstrapped before svcmgr
  existed (the observer is a Control-only address-space cap or a process handle), and a terminal
  `LOGD_SOURCES` round carrying the log-sink source caps svcmgr holds
  for the system's lifetime (the master-log source, a badge-0
  `SEND|GRANT` death-auth source on procmgr's service endpoint, an optional `KernelLog`
  source carrying `Read`, and an optional `Memory` source carrying Map and Write over the
  persistent-store region). Recipes
  (binary, argv, env, restart policy, criticality, namespace shape, seed
  names) live on disk, not on the wire — see
  [docs/service-definitions.md](docs/service-definitions.md). The round
  layout is specified in
  [docs/ipc-interface.md](docs/ipc-interface.md#handover-endowment-bootstrap-rounds).
- **Reconciliation** — at `HANDOVER_COMPLETE` read the
  signed `index` of `/system/config/svcmgr/services/` and each `<name>.svc` it names through
  procmgr's verified read, parse each verified body, and pair it with the pending-registration table
  (substrate triples parked from the endowment). Three outcomes: `bind only` (parked AND defined),
  `launching` (defined only), `registered without definition` (parked AND no recipe → hard error).
  With no memory for the parsed list, or for a bind-only entry's record, an endowed service runs on
  unsupervised (logged, not reported as a configuration error); a recipe dropped for memory is
  reported like a malformed one. A vfsd found dead before or during the read, which goes through it,
  ends reconciliation with every endowed service unsupervised, and its death is routed as system
  death ([docs/restart-protocol.md](docs/restart-protocol.md) § Death detection). See
  [docs/service-definitions.md](docs/service-definitions.md) § Reconciliation.
- **Launch** — for `defined only` services, spawn via the shared
  primitives in [`restart.rs`](src/restart.rs)
  (`walk_and_create_from_file`, `configure_namespace_caps`,
  `start_process`) and serve the seed bootstrap rounds, routing the death
  of a child that dies before its request instead of waiting on it; only
  restart resolves the namespace through `apply_namespace_policy`
  ([docs/restart-protocol.md](docs/restart-protocol.md) § Shared spawn
  primitives, § Death detection). A launch or restart whose create failed
  because the binary was not read is made again within a bound, its
  consumers held meanwhile ([docs/restart-protocol.md](docs/restart-protocol.md)
  § Launch retry).
- **Health monitoring** — bind two death observers per supervised
  service to svcmgr's death queues, one on the main thread and one on the
  address space (posted by the first terminal end of any thread), both
  with the `DeathTag` correlator `(instance << 32) | slot`, adding a queue
  when every pool is out of nodes. Detect crashes via async
  notifications, resyncing from the kernel's thread and address-space
  states after a drain that may have followed a full queue
  ([docs/restart-protocol.md](docs/restart-protocol.md) § Death detection). The service table, its
  restart recipes, the pending registrations, and the discovery registry all grow on the heap, with
  no fixed count.
- **Restart management** — on detected crash, route through
  [`restart::handle_death`](src/restart.rs); shared spawn primitives re-spawn the service from the
  recorded recipe. The `.svc` file is the single source of truth for both launch and restart — fixed
  fields on `ServiceEntry`, the argv/env/cwd/seed, the log-sink, debug-authority, stop-authority,
  entropy-authority, PMU-authority, `oom_stop`, `reserve`, `private_image` and `session_creator`
  flags, the `stop_source` class, and the scheduling fields on a parallel `RestartRecipe` — so a
  restart reproduces the first-launch surfaces ([docs/restart-protocol.md](docs/restart-protocol.md)
  § Recipe storage). Whether a service restarts is decided by its `restart` policy + budget alone;
  `critical` is orthogonal (see graceful shutdown below and
  [docs/restart-protocol.md](docs/restart-protocol.md) § Decision tree).
- **Discovery registry** — svcmgr publishes the names it owns directly
  (internal `registry.publish`); `PUBLISH_ENDPOINT` is the external
  write-API (reserved for a future devmgr publisher) and `QUERY_ENDPOINT`
  the lookup, served on the per-process SEND seeded into
  `ProcessInfo.service_registry_cap` ([docs/ipc-interface.md](docs/ipc-interface.md) § Messages).
- **Graceful shutdown** — when a `critical = yes` service is permanently
  down (restart not attempted, budget exhausted, or restart failed), derive a
  SEND from the shutdown actuator's own service endpoint, stamped with the
  badge of the provides entry its recipe's
  [`shutdown_actuator`](docs/service-definitions.md#shutdown_actuator) names, and
  issue `pwrmgr_labels::SHUTDOWN` with `SHUTDOWN_AFTER_FAILURE` through it, so the
  actuator keeps logd's persistent store for the next boot
  ([docs/restart-protocol.md](docs/restart-protocol.md) § Decision tree).

---

## Namespace authority

Init spawns svcmgr with the **universal** `system_root_cap`
([docs/process-lifecycle.md](../../docs/process-lifecycle.md) § Init → remaining services).
svcmgr reads `/system/config/svcmgr/services/*.svc` directly via `std::fs`,
walks the recipe's `binary` path for first-launch, and applies per-service
namespace attenuation from each `.svc` `namespace = ...` line via
`procmgr_labels::CONFIGURE_NAMESPACE`
([docs/service-definitions.md](docs/service-definitions.md) § `namespace`).
Restart-time attenuation reads the same `ServiceEntry`-stored policy that
reconcile installed ([docs/restart-protocol.md](docs/restart-protocol.md)
§ Recipe storage).

svcmgr reads only `/system/config/svcmgr/services/`, through its signed index. The sibling directory
`/system/config/svcmgr/tests/` holds opt-in test-harness recipes, and
`/system/config/svcmgr/debug/` the GDB stub's recipe template
([services/gdbstub/README.md](../gdbstub/README.md)); svcmgr never reads
either. The test gating contract — copy a `tests/<harness>.svc` into
`services/` between build and run — is owned by
[docs/testing.md](../../docs/testing.md).

---

## CSpace headroom

svcmgr keeps a few capabilities for each service it supervises and one for each name it publishes,
so its `CSpace`'s slots grow with the services it launches. It holds its headroom above a low-water
mark through `std::os::seraph::CSpaceHeadroom`, whose rule
[runtime/ruststd/README.md](../../runtime/ruststd/README.md) § CSpace slot headroom states: below
`CSPACE_LOW_WATER` plus a page's slots, or a growth budget below a page, it funds the slot-page pool
from memmgr for `CSPACE_TOPUP_SLOTS` ([`headroom.rs`](src/headroom.rs)). The mark is the slots one
launch takes apart from its recipe's names, and the four the stop thread takes for one
`LIST_STOP_SOURCES` reply, which a launch then leaves free: 52.

svcmgr holds it before each turn of its main loop and before it stores a `PUBLISH_ENDPOINT`'s
capability, and, with a slot more for each name the recipe seeds or provides, before each launch,
each restart, and the endpoints it creates for a provider ahead of a seed cycle. A failed top-up is
retried at the next hold, and the main loop logs a run of them once, after the log sink's wait when
the run outlasts one, since no log sink receives a line meanwhile. While a top-up is refused, a
publish is answered `REGISTER_REJECTED`, and a launch or restart the free slots do not cover fails
as refused for want of memory before it creates anything, so a restart waits for memory
([docs/restart-protocol.md](docs/restart-protocol.md) § Decision tree). Any other request keeps no
capability. A name's derive that fails for want of a slot all the same leaves the name published
([docs/ipc-interface.md](docs/ipc-interface.md) § Label 4: `QUERY_ENDPOINT`).

---

## Log sender

svcmgr serves every death, client request and timer on its main thread, and every stop on its stop
thread, and it is the process that restarts logd. It therefore starts its log sender
(`std::os::seraph::log::send_from_thread`,
[runtime/ruststd/README.md](../../runtime/ruststd/README.md#log-sender) § Log sender) once its setup
has succeeded, so no log call of either thread waits on the log sink: a line is queued, and the
sender, a runtime thread, sends it. The lines before that, a setup failure's among them, are sent as
they are logged, to init-logd, since a setup failure ends svcmgr by a fault, which would lose a
queued line ([docs/supervision.md](../../docs/supervision.md#setup-failure) § Setup Failure).

- **A line logged while no log sink receives** waits in the queue (16 KiB) and reaches the next
  instance stamped with the time it was logged, late by up to 1024 µs and the time its own call
  waits for the log sink; so the one the sender was sending when the log sink stopped receiving is
  stamped when the next instance receives it
  ([logd IPC interface](../logd/docs/ipc-interface.md#stream_labelsstream_bytes-10)). Lines past the
  queue's room are dropped and counted.
- **A line about the log sink's own death or hang** is not queued until a log sink is certain to
  take it, since svcmgr prints it on the serial driver when none is, and a queued line cannot be
  taken back
  ([docs/restart-protocol.md](docs/restart-protocol.md#log-sink-start-and-emergency-print) § Log
  sink start and emergency print).
- **A full queue while init-logd serves.** svcmgr logs the lines about the log sink's own death or
  hang to init-logd at once, and first gives the sender up to `PRINT_BOUND_MS` (2 s) to send what it
  holds when the queue has no room for them: the one wait on a receiver of its lines that svcmgr's
  main thread makes outside a shutdown, on init-logd and not on logd.
- **Before a graceful shutdown** svcmgr gives the sender up to `PRINT_BOUND_MS` (2 s) to send what
  it holds, since the machine goes down without svcmgr's exit.
- **No sender.** A sender that cannot be started leaves svcmgr sending its lines as it logs them,
  warned once. Each of its threads then waits on the log sink in each log call, bounded only by the
  log library ([shared/log/README.md](../../shared/log/README.md) § Bounds): 5 s in all, and then 10
  ms a line, on a log sink that stops answering, and in the worst case, a log sink that answers
  every call just inside its bound, up to 5 s a line, by which each event svcmgr serves meanwhile is
  delayed, the watch of a log sink's start included.

svctest stops logd and requires svcmgr to go on: its stop thread to answer stops (the
`svcmgr_log_sink_stopped` phase), and its main thread to restart a service that died and answer a
client (`svcmgr_log_sink_stopped_death`) ([services/svctest/README.md](../svctest/README.md)).

---

## Service definitions

The authoritative spec lives in
[docs/service-definitions.md](docs/service-definitions.md). A
minimal example:

```
binary    = /system/tests/svctest
argv      = svctest run
env       = SERAPH_TEST=1 SERAPH_MODE=boot
restart   = never
critical  = no
namespace = universal
cwd       = /data/owners
seed      = rootfs.root pwrmgr.shutdown devmgr.registry devmgr.bind vfsd.mount vfsd.deny
```

Recognised keys: `binary` (required), `argv`, `env`, `restart` (required), `critical` (required),
`namespace` (required), `cwd`, `seed`, `provides`, `log_sink`, `shutdown_actuator`,
`debug_authority`, `stop_authority`, `entropy_authority`, `pmu_authority`, `session_creator`,
`stop_source`, `stop_endpoint`, `oom_stop`, `reserve`, `private_image`, `state`, `priority`,
`sched_max`. Unknown keys are hard errors. Restart values: `never | on_failure | always`. Critical
values: `yes | no`. Namespace forms: `none | universal | subtree:<path>:<rights>`. `priority` /
`sched_max` are the service's scheduling placement (level and `SchedControl` band ceiling, validated
against svcmgr's own band); the parser and types live in the host-tested `svc-defs` crate.

---

## Cap publication

svcmgr publishes every well-known name into its own registry — there is no init-side
`PUBLISH_ENDPOINT` traffic. The names svcmgr owns are published in `main()` right after the
endowment is drained, from the source caps init endows svcmgr with at handover; the provider names
are published on each provider's launch path from its `provides` line
([docs/service-definitions.md](docs/service-definitions.md) § `provides`), and reserved for seeds
before it for a provider a seed cycle seeds ahead of its launch (§ Reconciliation there). Names are
FS-driver- and platform-agnostic by design; consumers resolve them through their `.svc` `seed = ...`
lines, and the public ones also via direct `QUERY_ENDPOINT` calls. The names, with the cap and the
publisher of each and whether it is public, are in the table of
[docs/service-definitions.md](docs/service-definitions.md) § `seed`. The handover endowment and
`PUBLISH_ENDPOINT` / `QUERY_ENDPOINT` wire format are specified in
[docs/ipc-interface.md](docs/ipc-interface.md).

Centralised name constants live in `ipc::published_names`.

---

## Criticality

`critical` is binary (`yes` / `no`) and orthogonal to `restart`: it
governs only what happens once a service is permanently down, not
whether it restarts ([docs/service-definitions.md](docs/service-definitions.md)
§ `critical`). A `critical = yes` service triggers a graceful
shutdown through the shutdown actuator, the service whose recipe declares
`shutdown_actuator`, on permanent death (restart not attempted, budget
exhausted, or restart failed); a `critical = no` service is logged and
the system continues degraded. Edge case: with the actuator itself down,
its own death included, nothing can power the system off; svcmgr logs the
degraded state. See
[docs/restart-protocol.md](docs/restart-protocol.md) for the decision
tree.

---

## Restart policy

Each `.svc` carries `restart = never | on_failure | always`. Restarts
are budgeted per window: three (`RESTART_BURST`) within one 60 s window
(`RESTART_WINDOW_NS`), held per service in a `RestartBudget` from the
[`restart-budget`](../../shared/restart-budget/README.md) crate. A death
once the open window's restarts are spent leaves the service permanently
down — degraded, or a graceful shutdown for `critical = yes`; a service
that crashes less often restarts every time. See
[docs/restart-protocol.md](docs/restart-protocol.md).

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/architecture.md](../../docs/architecture.md) | System design, init/procmgr/svcmgr roles |
| [docs/capability-model.md](../../docs/capability-model.md) | Capability types, kind and rights pattern, revocation |
| [docs/process-lifecycle.md](../../docs/process-lifecycle.md) | Userspace boot order, init's Handover stage, process-death flow |
| [docs/supervision.md](../../docs/supervision.md) | Supervision hierarchy, core set, restart shapes, late-launch rule |
| [docs/coding-standards.md](../../docs/coding-standards.md) | Formatting, naming, safety rules |
| [docs/documentation-standards.md](../../docs/documentation-standards.md) | Document hierarchy, authority, backlinks |
| [services/svcmgr/endowment/README.md](endowment/README.md) | `svcmgr-endowment`: the handover-endowment wire codec svcmgr decodes with |

---

## Summarized By

[Architecture Overview](../../docs/architecture.md),
[Process Lifecycle](../../docs/process-lifecycle.md), [Testing](../../docs/testing.md),
[services/init/README.md](../init/README.md)
