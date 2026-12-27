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

svcmgr also owns the system-wide discovery registry: it publishes the well-known names it owns
(`rootfs.root`, `svcmgr`, `svcmgr.grant`, `devmgr.registry`, `devmgr.shutdown`, `devmgr.bind`,
`devmgr.acpi`, `vfsd.mount`, `vfsd.deny`, `vfsd.swap`, `vfsd.sessions`, `vfsd.sessions.test`,
`memmgr.swap`, `memmgr.hold`, `logd.query`, `logd.follow`, `logd.control`, `logd.flush`,
`logd.sessions`, `logd.sessions.test`, a `devmgr.class.<stem>` per device class file (`<stem>` is
the file's name without `.class`), and each provider's `provides` names like `pwrmgr.shutdown` /
`acpid.power` / `timed`) into the registry itself — from the source caps init endows it with at
handover, and from each provider's launch, or for a provider a seed cycle seeds ahead of its launch,
from the endpoint svcmgr creates for it first, its names reserved for seeds until it launches
([docs/service-definitions.md](docs/service-definitions.md) § Reconciliation). Consumers resolve any
name through their `.svc` `seed = ...` line at launch time, and the public names (`svcmgr`, `timed`,
in an svctest image or a test image `pwrmgr.deny` and `acpid.deny`, and in an svctest image
`crashd.deny` too) also via `QUERY_ENDPOINT`; a name whose cap carries authority is seed-only, so
`QUERY_ENDPOINT` answers it `UNKNOWN_NAME`. `QUERY_ENDPOINT` never yields `GRANT`; a seed is `SEND`
except `devmgr.bind`, `memmgr.swap`, `memmgr.hold`, `logd.query`, `logd.follow`, `svcmgr.grant`, the
session-minter names (`vfsd.sessions`, `logd.sessions` and their `.test` twins) and each `:grant`
name (`sessiond.operator`, `sessiond.console`, `crashd.core`, and the test twins `acpid.power.test`,
`pwrmgr.shutdown.test`, `timed.test` and `stopsrc.ctl.test`), which are `SEND|GRANT`. The endowment
and registry wire format are in [docs/ipc-interface.md](docs/ipc-interface.md).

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
`LIST_STOP_SOURCES` reply, which a launch then leaves free: 49.

svcmgr holds it before each turn of its main loop and before it stores a `PUBLISH_ENDPOINT`'s
capability, and, with a slot more for each name the recipe seeds or provides, before each launch,
each restart, and each endpoint it creates ahead of a seed cycle. A failed top-up is retried at the
next hold, and the main loop logs a run of them once, after the log sink's wait when the run
outlasts one, since no log sink receives a line meanwhile. While a top-up is refused, a publish is
answered `REGISTER_REJECTED`, and a launch or restart the free slots do not cover fails as refused
for want of memory before it creates anything, so a restart waits for memory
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

svcmgr publishes every well-known name into its own registry — there is
no init-side `PUBLISH_ENDPOINT` traffic. Every name of the table above
`pwrmgr.shutdown` is published in `main()` right after the endowment is
drained, from the source caps init
endows svcmgr with at handover; the provider names are published on each
provider's launch path from its `provides` line
([docs/service-definitions.md](docs/service-definitions.md) § `provides`), and reserved for seeds
before it for a provider a seed cycle seeds ahead of its launch (§ Reconciliation there). Names are
FS-driver- and platform-agnostic by
design; consumers resolve them through their `.svc` `seed = ...` lines,
and the public ones also via direct `QUERY_ENDPOINT` calls (the Query
column). The handover endowment and
`PUBLISH_ENDPOINT` / `QUERY_ENDPOINT` wire format are specified in
[docs/ipc-interface.md](docs/ipc-interface.md).

| Name | Source | Cap shape | Query |
|---|---|---|---|
| `rootfs.root` | svcmgr (endowed `rootfs.root` SEND) | badged SEND on vfsd's namespace endpoint at its synthetic root: the namespace root, which crosses mounts | no |
| `svcmgr` | svcmgr (its own service ep) | `PUBLISHED_SEND_BADGE`-badged SEND on svcmgr's own service endpoint (a client badge with no rights) | yes |
| `svcmgr.grant` | svcmgr (its own service ep) | `PUBLISHED_SEND_BADGE`-badged `SEND\|GRANT` on svcmgr's own service endpoint (a client badge with no rights), svctest's test twin for requests that carry caps, which svcmgr deletes; its seeds keep `GRANT` (seeded by svctest only) | no |
| `devmgr.registry` | svcmgr (minted from the endowed devmgr-registry source) | `REGISTRY_QUERY_AUTHORITY`-badged SEND on devmgr's registry endpoint | no |
| `devmgr.shutdown` | svcmgr (minted from the endowed devmgr-registry source) | `REGISTRY_QUERY_AUTHORITY \| SHUTDOWN_DEVICE_AUTHORITY`-badged SEND on devmgr's registry endpoint (seeded by pwrmgr only) | no |
| `devmgr.bind` | svcmgr (minted from the endowed devmgr-registry source) | `REGISTRY_QUERY_AUTHORITY \| BIND_AUTHORITY`-badged `SEND\|GRANT` on devmgr's registry endpoint, gating `BIND_DRIVERS`, which moves a directory cap (seeded by svctest only) | no |
| `devmgr.acpi` | svcmgr (minted from the endowed devmgr-registry source) | `REGISTRY_QUERY_AUTHORITY \| ACPI_AUTHORITY`-badged SEND on devmgr's registry endpoint, gating the labels acpid calls (seeded by acpid only) | no |
| `devmgr.class.<stem>` | svcmgr (from the endowed devmgr-registry source, with the badge of a `MINT_CLASS_SEND` reply, one per class file) | class SEND on devmgr's registry endpoint: the badge names the class's slot, the class file's rights and a holder number of the seed's own ([Device class files](docs/service-definitions.md#device-class-files)) | no |
| `vfsd.mount` | svcmgr (endowed `MOUNT_AUTHORITY` SEND) | `MOUNT_AUTHORITY`-badged SEND on vfsd's service endpoint (seeded by svctest and the hotplug-check disk mode) | no |
| `vfsd.deny` | svcmgr (endowed `DENY_BADGE` SEND) | no-authority (`DENY_BADGE`) SEND on vfsd's service endpoint, the negative-test twin (seeded by svctest only) | no |
| `vfsd.swap` | svcmgr (endowed `SWAP_AUTHORITY` SEND) | `SWAP_AUTHORITY`-badged SEND on vfsd's service endpoint, the `GET_SWAP_PARTITION` surface (seeded by swapd's recipe; by svctest's too, to drive only the request gate's refusal of `GET_SWAP_PARTITION`) | no |
| `memmgr.swap` | svcmgr (endowed `SWAP_AUTHORITY` `SEND\|GRANT`) | `SWAP_AUTHORITY`-badged `SEND\|GRANT` on memmgr's endpoint, the swap labels of memmgr's disk tier; its seeds keep `GRANT` (seeded by swapd's recipe; by svctest's too, as a second swap client that registers nothing) | no |
| `memmgr.hold` | svcmgr (endowed `HOLD_AUTHORITY` `SEND\|GRANT`) | `HOLD_AUTHORITY`-badged `SEND\|GRANT` on memmgr's endpoint, the registration of the endpoint memmgr redirects the faults it has no memory for to (`HOLD_REGISTER`); its seeds keep `GRANT` (seeded by crashd's recipe only) | no |
| `logd.query` | svcmgr (minted from the reserved master-log source) | `LOG_QUERY_AUTHORITY`-badged `SEND\|GRANT` on the master log endpoint: logd's `QUERY_SLOTS`, `QUERY_HISTORY` and `LOG_SUBSCRIBE` from the `SUBSCRIBERS_MAX` pool ([logd IPC interface](../logd/docs/ipc-interface.md) § Queries, § Subscriptions); its seeds keep `GRANT`, since `LOG_SUBSCRIBE` moves a signal to logd (seeded by svctest, and by sessiond's usertest-image recipe, though no profile takes it, so no session holds it) | no |
| `logd.follow` | svcmgr (minted from the reserved master-log source) | `LOG_FOLLOW_AUTHORITY`-badged `SEND\|GRANT` on the master log endpoint, for external sinks: the same reads and `LOG_SUBSCRIBE` from the `SINK_SUBSCRIBERS_MAX` pool ([logd IPC interface](../logd/docs/ipc-interface.md) § Queries, § Subscriptions); its seeds keep `GRANT` (seeded by logdisk's recipe and svctest's) | no |
| `logd.control` | svcmgr (minted from the reserved master-log source) | `LOG_CONTROL_AUTHORITY`-badged SEND on the master log endpoint: logd's `SINK_LIST` and `SINK_SET` ([logd IPC interface](../logd/docs/ipc-interface.md) § Sink control; seeded by svctest, and by sessiond's usertest-image recipe for the test profile's view service, which grants it to the log tester's launch and to `log`'s in its job) | no |
| `logd.flush` | svcmgr (minted from the reserved master-log source) | `LOG_FLUSH_AUTHORITY`-badged SEND on the master log endpoint: logd's `LOG_FLUSH` barrier ([logd IPC interface](../logd/docs/ipc-interface.md) § Flush barrier; seeded by pwrmgr, which waits on it before a power-off or reset, acpid, which waits on it before the register write of one, crashd, which waits on it before it declines a fault, and svctest) | no |
| `vfsd.sessions` | svcmgr (endowed `SESSION_MINTER_BADGE` `SEND\|GRANT`) | `SEND\|GRANT` on vfsd's service endpoint of vfsd's session-minter kind, on which vfsd serves the session-minter labels (seeded by sessiond's recipes, which open every session's vfsd endpoint on it) | no |
| `vfsd.sessions.test` | svcmgr (endowed `SESSION_MINTER_TEST_BADGE` `SEND\|GRANT`) | `SEND\|GRANT` on vfsd's service endpoint of vfsd's session-minter kind over identity 1, whose sessions vfsd keeps apart from sessiond's (seeded by svctest's recipe) | no |
| `logd.sessions` | svcmgr (minted from the reserved master-log source) | `SEND\|GRANT` on the master log endpoint of logd's session-minter kind, on which logd serves the session-minter labels (seeded by sessiond's recipes, which open every session's log endpoint on it) | no |
| `logd.sessions.test` | svcmgr (minted from the reserved master-log source) | `SEND\|GRANT` on the master log endpoint of logd's session-minter kind over identity 1, whose sessions logd keeps apart from sessiond's (seeded by svctest's recipe) | no |
| `pwrmgr.shutdown` | svcmgr (`pwrmgr.svc` [provider](docs/service-definitions.md)) | `SHUTDOWN_AUTHORITY`-badged SEND on pwrmgr's service endpoint | no |
| `pwrmgr.deny` | svcmgr (the test `pwrmgr.svc` [provider](docs/service-definitions.md), svctest images and test images only) | no-authority SEND on pwrmgr's service endpoint (negative-test twin) | yes |
| `pwrmgr.shutdown.test` | svcmgr (the test `pwrmgr.svc` [provider](docs/service-definitions.md), svctest images and test images only) | `SHUTDOWN_AUTHORITY`-badged `SEND\|GRANT` on pwrmgr's service endpoint (seeded by svctest only) | no |
| `acpid.power` | svcmgr (`acpid.svc` [provider](docs/service-definitions.md)) | `POWER_AUTHORITY`-badged SEND on acpid's service endpoint, gating `SLEEP`, `RESET` and `WAIT_EVENT` (seeded by pwrmgr only) | no |
| `acpid.power.test` | svcmgr (the test `acpid.svc` [provider](docs/service-definitions.md), svctest images and test images only) | `POWER_AUTHORITY`-badged `SEND\|GRANT` on acpid's service endpoint (seeded by svctest only) | no |
| `acpid.deny` | svcmgr (the test `acpid.svc` [provider](docs/service-definitions.md), svctest images and test images only) | no-authority SEND on acpid's service endpoint (negative-test twin) | yes |
| `swapd.restore` | svcmgr (`swapd.svc` [provider](docs/service-definitions.md)) | no-authority `SEND\|GRANT` on swapd's endpoint, whose request gate admits nothing on it (seeded by svctest only) | no |
| `timed` | svcmgr (`timed.svc` [provider](docs/service-definitions.md)) | SEND on timed's service endpoint | yes |
| `timed.test` | svcmgr (the test `timed.svc` [provider](docs/service-definitions.md), svctest images only) | `SEND\|GRANT` carrying no right on timed's service endpoint (seeded by svctest only) | no |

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
