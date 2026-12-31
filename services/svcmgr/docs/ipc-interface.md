# svcmgr IPC Interface

IPC interface specification for svcmgr: the init handover endowment,
handover-driven reconciliation, the discovery-registry publish /
query surface, and the stop authority's stop and list.

---

## Endpoints

svcmgr serves two IPC endpoints, each with one receiver and one gate table:

- the **service endpoint**, whose Receive-side capability the handover endowment delivers. svcmgr's
  main thread multiplexes it with the death-notification EventQueues via a WaitSet, and serves the
  handover, the publishes and the queries on it.
- the **stop endpoint**, which svcmgr creates at its start, before it launches a holder of the
  [stop authority](#stop-authority). svcmgr's stop thread alone receives on it, and serves the stop
  labels and `LIST_STOP_SOURCES`, so no request, death or restart the main thread is occupied with
  delays a stop. No name is published on it.

svcmgr's start fails when it can create neither the stop endpoint nor its thread
([Supervision § Setup Failure](../../../docs/supervision.md#setup-failure)).

A SEND on the service endpoint whose badge is a client badge with no rights over a process identity
([Badge discipline](#badge-discipline)) is delivered to every process outside a session's tree via
[`ProcessInfo.service_registry_cap`](../../../abi/process-abi/README.md#processinfo) so userspace
consumers can `QUERY_ENDPOINT` for the public published names. Besides devmgr's `PUBLISH_BADGE`
SEND, only the seeds of `svcmgr.grant` hold a `SEND|GRANT` on the endpoint.

---

## Badge discipline

svcmgr reads a badge on either endpoint as the kind and rights pattern defines it: identity in bits
0..=47, rights in bits 48..=59, kind in bits 60..=63 ([Capability Model § Kind and rights
pattern](../../../docs/capability-model.md#kind-and-rights-pattern)). svcmgr takes every request
through the request gate ([IPC Design § Request
Contract](../../../docs/ipc-design.md#request-contract)) against the constant table of the endpoint
it came on, `svcmgr_labels::TABLE` for the service endpoint and `svcmgr_labels::STOP_TABLE` for the
stop endpoint, which states the badge kind, the right, the word count and the capability count of
each label the endpoint serves.

| Kind | Code | Rights | Identity |
|---|---|---|---|
| client | 0 | publish (right 0, `PUBLISH_AUTHORITY`), handover (right 1, `HANDOVER_AUTHORITY`) | the process a per-process badge names; 0 for a badge that names nothing |
| stop | 1 (`stop_labels::STOP_AUTHORITY`) | none | 0 |

The stop kind has the same code on svcmgr's stop endpoint and on every stop source's endpoint.

| Label | Endpoint | Badge | Data words | Caps |
|---|---|---|---|---|
| `HANDOVER_COMPLETE` (2) | service | a client badge carrying handover | 0 | 0 |
| `PUBLISH_ENDPOINT` (3) | service | a client badge carrying publish | 1 to 8 | 1 |
| `QUERY_ENDPOINT` (4) | service | any client badge, whatever its rights | 1 to 8 | 0 |
| `STOP_CANDIDATE` (5), `LIST_CANDIDATES` (6), `LIST_STOP_SOURCES` (7) | stop | a stop-kind badge only | 1 | 0 |

Every badge is minted by the server or one of its trusted minters, never by a holder:

| Badge | Minted by | Carried by |
|---|---|---|
| `PUBLISH_BADGE` (client, publish, identity 0) | init | devmgr's SEND, for `PUBLISH_ENDPOINT` |
| `HANDOVER_BADGE` (client, handover, identity 0) | init | init's SEND for the `HANDOVER_COMPLETE` call, deleted after |
| `PUBLISHED_SEND_BADGE` (client, no rights, identity 1) | svcmgr | the SEND published as `svcmgr` and `svcmgr.grant` |
| a process badge (client, no rights, a process identity) | procmgr | each process's `service_registry_cap` |
| `stop_labels::STOP_BADGE` (stop, no rights, identity 0) | svcmgr | a `stop_authority = yes` service's SEND, and each [`LIST_STOP_SOURCES`](#label-7-list_stop_sources) entry's SEND |

Any other request, the other endpoint's labels included, replies `REQUEST_REFUSED` with the
reason in `data[0]`, and changes nothing. The stop authority therefore serves neither
`QUERY_ENDPOINT` nor `PUBLISH_ENDPOINT`, and no SEND on the service endpoint stops a service.

---

## Handover endowment (bootstrap rounds)

svcmgr's entire startup state arrives over init's bootstrap-round
protocol (the same mechanism that delivers every service's startup caps),
not a dedicated registration label. init serves the rounds on its
bootstrap endpoint; svcmgr drains them in
[`service::bootstrap_caps`](../src/service.rs). Each round is tagged by
kind in `data[0]`. The kernel refuses a message carrying a null cap slot,
so a source cap init could not provide is not sent as `0`: the `CAPS` and
`LOGD_SOURCES` rounds carry only the caps present, in slot order, and a
presence word sets bit `i` when slot `i` is present. A round whose
presence word names a bit with no slot, or a different number of caps than
the round delivered, is malformed. The round kinds and this encoding are
the [`svcmgr-endowment`](../endowment/README.md) crate, which init encodes
and svcmgr decodes with.

**First rounds — `CAPS` (`data[0] = 1`, not terminal):** a positional
slot list, split into windows of `MSG_CAP_SLOTS_MAX` slots, one `CAPS`
round per window (`ipc::bootstrap::slot_rounds`); the fourteen slots below take four rounds (slots
0-3, 4-7, 8-11, then 12-13), and a longer list takes more with no change to the encoding.

| Field | Value |
|---|---|
| slot 0 | svcmgr's service endpoint (RECV; required) |
| slot 1 | svcmgr's own bootstrap endpoint (RECV — serves launched/restarted children; required) |
| slot 2 | SEND on vfsd's synthetic root (the namespace root, which crosses mounts; [namespace-composition.md](../../vfsd/docs/namespace-composition.md)), derived from init's system-root cap (published as `rootfs.root`; absent if init could not derive it) |
| slot 3 | `SEND\|GRANT`, badge-0 source on devmgr's registry endpoint (absent if init holds none or its derive fails) |
| slot 4 | SEND on vfsd's service endpoint badged with the client right `vfsd_labels::MOUNT_AUTHORITY` (published seed-only as `vfsd.mount`; absent if its derive fails) |
| slot 5 | `vfsd_labels::DENY_BADGE`-badged SEND on vfsd's service endpoint (published seed-only as `vfsd.deny`; absent if its derive fails) |
| slot 6 | SEND on vfsd's service endpoint badged with the client right `vfsd_labels::SWAP_AUTHORITY` (published seed-only as `vfsd.swap`; absent if its derive fails) |
| slot 7 | `EntropyControl` source carrying `Contribute`, derived from the root capability the kernel mints into init; svcmgr never publishes it, and derives the [`entropy_authority`](service-definitions.md#entropy_authority) service's copy from it on every launch (absent if init holds none or its derive fails) |
| slot 8 | `memmgr_labels::SWAP_AUTHORITY`-badged `SEND\|GRANT` on memmgr's endpoint (published seed-only, its seeds keeping `GRANT`, as `memmgr.swap`; absent if its derive fails) |
| slot 9 | `PmuControl` source carrying `Configure`, derived from the root capability the kernel mints into init; svcmgr never publishes it, derives the [`pmu_authority`](service-definitions.md#pmu_authority) service's copy from it on every launch, and deletes it once the recipes are read when no recipe holds the key (absent if init holds none or its derive fails) |
| slot 10 | `vfsd_sessions`: SEND on vfsd's service endpoint badged `vfsd_labels::SESSION_MINTER_BADGE` (a session-minter kind, no rights, identity 0), minted by init from its vfsd source with `GRANT` since svcmgr holds none to mint it from (published seed-only, its seeds keeping `GRANT`, as `vfsd.sessions`; absent if its derive fails) |
| slot 11 | `vfsd_sessions_test`: SEND on vfsd's service endpoint badged `vfsd_labels::SESSION_MINTER_TEST_BADGE` (a session-minter kind, no rights, identity 1), minted by init like slot 10 (published seed-only, its seeds keeping `GRANT`, as `vfsd.sessions.test`; absent if its derive fails) |
| slot 12 | `memmgr_labels::HOLD_AUTHORITY`-badged `SEND\|GRANT` on memmgr's endpoint (published seed-only, its seeds keeping `GRANT`, as `memmgr.hold`; absent if its derive fails) |
| slot 13 | un-badged SEND on init-logd's handover endpoint; svcmgr never publishes it, and mints real-logd's one-shot SEND (the `HANDOVER_PULL` drain then `HANDOVER_RELEASE`) from it on the first launch and on a restart until procmgr reports init reaped, whose first restart deletes it; init-logd revokes it as it exits (see [`log_sink`](service-definitions.md#log_sink); absent if its derive fails) |
| caps[..] | the present slots of the round's window, in slot order |
| data[0] | `1` (`CAPS`) |
| data[1] | presence word, relative to the round's window: bit `i` is set when window slot `i` is present |
| data[2] | rounds left: the number of `CAPS` rounds after this one (`0` on the last) |

svcmgr mints the `devmgr.registry` publish cap
(`REGISTRY_QUERY_AUTHORITY`), the `devmgr.shutdown`, `devmgr.bind` and `devmgr.acpi` publish caps
(`REGISTRY_QUERY_AUTHORITY` plus `SHUTDOWN_DEVICE_AUTHORITY`, `BIND_AUTHORITY` or
`ACPI_AUTHORITY`), the `devmgr.sleep` publish cap (`SLEEP_AUTHORITY` alone), the `devmgr.phase`
publish cap (`PHASE_QUERY` alone), the
`MINT_CLASS_SEND` cap (`CLASS_AUTHORITY`) with which it configures devmgr's device classes
([service-definitions.md § Device class files](service-definitions.md#device-class-files)), and
the `SET_DRIVERS_DIR` cap (`DRIVERS_DIR_AUTHORITY`) from the devmgr-registry source, and publishes
the five vfsd SENDs as they arrive (their badges ride through to the
seeding recipe unchanged). A malformed `CAPS` round (including one past the
rounds the list takes, one whose rounds-left word disagrees with them, one
that carries a slot past the list, or a last round that leaves a required
endpoint absent), aborts bootstrap (svcmgr exits).

**After the `CAPS` rounds — `SUBSTRATE` (`data[0] = 2`, not terminal):**
one per init-bootstrapped substrate service (memmgr, procmgr, devmgr,
vfsd) whose thread cap init captured; logd is not a substrate. See init's
[Handover](../../init/docs/bootstrap.md#handover) stage.

| Field | Value |
|---|---|
| caps[0] | the service's main thread cap (Control right) for death-notification binding |
| caps[1] | the observer cap, present exactly when `data[2]` is non-zero |
| data[0] | `2` (`SUBSTRATE`) |
| data[1] | `name_len` (byte length of the service name) |
| data[2] | `observer_kind`: `0` none; `1` address space (caps[1] is a Control-only `AddressSpace` cap); `2` process handle (caps[1] is the service's procmgr process handle) |
| data[3..] | service name bytes packed LE into `u64` words (`svcmgr_labels::pack_name`; at most `svcmgr_labels::NAME_MAX` = 64 bytes) |

**Final round — `LOGD_SOURCES` (`data[0] = 3`, terminal):**

| Field | Value |
|---|---|
| caps[..] | the present slots, in slot order |
| slot 0 | `master_log_source`: `RIGHTS_ALL` source on init's master log endpoint; svcmgr mints real-logd's master-log RECV from it on every (re)launch (see [`log_sink`](service-definitions.md#log_sink)), and the caps it publishes as `logd.query`, `logd.follow`, `logd.control` and `logd.flush`, each a client badge over identity 0 carrying one right (`log_labels::authority_badge` of `LOG_QUERY_AUTHORITY`, `LOG_FOLLOW_AUTHORITY`, `LOG_CONTROL_AUTHORITY` or `LOG_FLUSH_AUTHORITY`), and the session-minter SEND it publishes as `logd.sessions` (`log_labels::SESSION_MINTER_BADGE`); holding it keeps the log endpoint alive across a logd crash (absent if its derive fails) |
| slot 1 | `procmgr_death_auth_source`: badge-0 `SEND\|GRANT` source on procmgr's service endpoint; svcmgr mints real-logd's `DEATH_EQ_AUTHORITY` `SEND\|GRANT` cap from it per launch (absent if its derive fails), and the `DEBUG_AUTHORITY` `SEND\|GRANT` cap of a `debug_authority = yes` service |
| slot 2 | `kernel_log_source`: `KernelLog` source carrying `Read`, derived by init from the root `KernelLog` capability the kernel mints into it; svcmgr mints real-logd's slot-5 `KernelLog` cap (`RIGHTS_KLOG_READ`) from it per launch (absent if init holds none or its derive fails) |
| slot 3 | `pstore_memory_source`: the persistent-store region's `Memory` cap carrying Map and Write, init's `InitInfo.pstore_memory_cap` moved to svcmgr; svcmgr derives real-logd's slot-8 `Memory` cap (`RIGHTS_MEM_MAP_RW`) from it per launch (absent when the boot has no region or its derive fails) |
| data[0] | `3` (`LOGD_SOURCES`) |
| data[1] | presence word: bit 0 `MASTER_LOG`, bit 1 `PROCMGR_DEATH_AUTH`, bit 2 `KERNEL_LOG` (`logd_present::KERNEL_LOG`), bit 3 `PSTORE_MEMORY` (`logd_present::PSTORE_MEMORY`) |

A round that fails ends the endowment: init serves none after it, and the
failure reaches svcmgr's request as an error, on which it exits. svcmgr logs
a malformed `LOGD_SOURCES` round, deletes the caps it delivered, and
continues with every source absent.

svcmgr holds the sources for the system's life and mints real-logd's
[`log_sink`](service-definitions.md#log_sink) bootstrap round from them on
every (re)launch. An absent source leaves the matching slot of logd's round
absent, which the round's presence word records (see
[`seed`](service-definitions.md#seed)); logd runs without that slot's cap, or,
for the master-log source, exits at startup.

svcmgr parks each substrate `(name, thread, observer)` triple in its pending-registration table.
memmgr and procmgr carry an address-space cap, devmgr and vfsd a process handle; svcmgr keeps the
cap as the entry's `aspace_cap` or `process_handle`. Through devmgr's and vfsd's it binds the second
death observer at reconciliation; through memmgr's and procmgr's, with their thread caps, it binds
both of theirs at its start on the core-death queue, not on its own death queues
([restart-protocol.md](restart-protocol.md#death-detection)). It does **not** bind devmgr's or
vfsd's death-notification at endowment time — the matching `.svc` definition is paired at
reconciliation, on [`HANDOVER_COMPLETE`](#label-2-handover_complete). After draining the endowment
svcmgr publishes the well-known names it owns (`rootfs.root`, `svcmgr`, `svcmgr.grant`,
`devmgr.registry`, `devmgr.shutdown`, `devmgr.bind`, `devmgr.acpi`, `devmgr.sleep`, `devmgr.phase`,
`vfsd.mount`,
`vfsd.deny`, `vfsd.swap`, `vfsd.sessions`, `vfsd.sessions.test`, `memmgr.swap`, `memmgr.hold`,
`logd.query`, `logd.follow`, `logd.control`, `logd.flush`, `logd.sessions`, `logd.sessions.test`)
into its own registry, configures devmgr's device classes and publishes each as
`devmgr.class.<stem>` (the class file's name without `.class`), and installs devmgr's
`/system/services/drivers/` cap via `SET_DRIVERS_DIR`, with the cap of
`/system/config/devmgr/platform/` as its optional second cap when the walk to it succeeds, before
entering the event loop. Both read through vfsd and call devmgr, and are skipped when either is dead
([restart-protocol.md § Death detection](restart-protocol.md#death-detection)).

---

## Messages

All requests use `SYS_IPC_CALL` (synchronous call/reply). The message
label field identifies the operation.

A request's caps arrive in svcmgr's `CSpace` before svcmgr serves it. Only `PUBLISH_ENDPOINT` takes
one, its `caps[0]`, which svcmgr stores or deletes (§ Label 3); the gate deletes every cap of a
request it refuses, whatever its label or badge.

A request that carries a name packs it eight bytes a word, first byte lowest, in exactly the words
its `name_len` needs, the last one padded with zero bytes.

### Label 2: `HANDOVER_COMPLETE`

Notifications that init has finished serving the handover endowment. svcmgr honours it once, and
only from a caller whose badge is a client badge carrying `svcmgr_labels::HANDOVER_AUTHORITY` (right
1; [Badge discipline](#badge-discipline)): init derives a SEND badged `HANDOVER_BADGE` for the call
and deletes it after. Only svcmgr and its trusted minters hold an unbadged SEND on the endpoint
(init, and procmgr's per-child source), and every other SEND is already badged without the right:
devmgr's with `PUBLISH_BADGE`, the published `svcmgr` name's with
`svcmgr_labels::PUBLISHED_SEND_BADGE`, and each per-process `service_registry_cap` with a client
badge procmgr mints with no rights (see [Capability
Model](../../../docs/capability-model.md#kind-and-rights-pattern)). The gate refuses any other
caller, and a repeat gets `UNAUTHORIZED`; neither triggers anything.
On the honoured call svcmgr replies `SUCCESS` immediately (so init can proceed to teardown), then
runs [`definitions::reconcile::reconcile_and_launch`](../src/definitions/reconcile.rs):

1. Read the signed `index` of `/system/config/svcmgr/services/` and each `.svc` it names through
   procmgr's `READ_VERIFIED` in the configuration role, and parse each verified body into a
   [`Definition`](../src/definitions/mod.rs).
2. Reconcile against the pending-registration table (the substrate triples
   parked from the endowment):
   * **parked AND defined** — bind death-notification (devmgr and vfsd; memmgr's and procmgr's
     observers are already on the core-death queue), record the recipe's fixed fields on the
     `ServiceEntry` and its argv/env/cwd/seed, log-sink, debug-authority, stop-authority,
     entropy-authority, PMU-authority, `oom_stop`, `reserve`, `private_image` and `session_creator`
     flags, `stop_source` class, and scheduling fields in the parallel `RestartRecipe` table.
   * **defined only** — launch via [`definitions::launch`](../src/definitions/launch.rs).
   * **parked without definition** — log `registered without definition: <name>`.
3. After reconciliation the supervision loop continues unchanged.

See [service-definitions.md](service-definitions.md) for the
authoritative reconciliation table.

**Request:**

| Field | Value |
|---|---|
| label | `2` |
| badge | MUST be a client badge carrying `HANDOVER_AUTHORITY`; refused by the gate otherwise. |

**Reply:**

| label value | Meaning |
|---|---|
| `0` (`SUCCESS`) | Handover accepted; reconciliation runs after the reply. |
| `UNAUTHORIZED` | The handover already ran. |

### Label 3: `PUBLISH_ENDPOINT`

Insert a `name → cap` mapping into svcmgr's discovery registry. The name is
public: svcmgr cannot read the delivered cap's badge, so any
[`QUERY_ENDPOINT`](#label-4-query_endpoint) caller resolves it, and a
publisher MUST NOT publish through this label a cap whose badge carries a kind or rights.

**Request:**

| Field | Value |
|---|---|
| label | `3 \| (name_len << 16)` |
| words 0.. | `name` bytes |
| caps[0] | The endpoint the name resolves to (transferred to svcmgr). |
| badge | MUST be a client badge carrying [`PUBLISH_AUTHORITY`](#publish-authority); refused by the gate otherwise. |

**Reply:**

| label value | Meaning |
|---|---|
| `0` (`SUCCESS`) | Stored |
| `INVALID_NAME` | `name_len` is 0 or exceeds `svcmgr_labels::NAME_MAX` (64), the message carries more or fewer words than `name_len` needs, or a byte past the name is not zero |
| `INSUFFICIENT_CAPS` | `caps[0]` is zero |
| `REGISTER_REJECTED` | Name already registered, or svcmgr has no memory to keep the entry: its heap cannot grow the registry, or its `CSpace` headroom is refused ([README.md § CSpace headroom](../README.md#cspace-headroom)) |

### Label 4: `QUERY_ENDPOINT`

Look up a name in the discovery registry; reply transfers a
freshly-derived `RIGHTS_EP_SEND` cap on the published endpoint. `QUERY_ENDPOINT` never yields
`GRANT`, for any name.

Only public names resolve. A name whose cap carries authority is published seed-only and answers
`UNKNOWN_NAME`, as an unknown name does: `rootfs.root`, every `devmgr.*` name (`devmgr.bind`,
`devmgr.acpi`, `devmgr.sleep` and `devmgr.phase` included), `vfsd.mount`, `vfsd.swap`,
`vfsd.sessions`, `vfsd.sessions.test`, `memmgr.swap`, `memmgr.hold`, `logd.query`, `logd.follow`,
`logd.control`, `logd.flush`, `logd.sessions`, `logd.sessions.test`, and each provider name whose
badge carries a kind or rights bit, or whose SEND carries `GRANT` (today `pwrmgr.shutdown`,
`pwrmgr.shutdown.test`, `pwrmgr.suspend`, `acpid.power`, `acpid.power.test`, `timed.test`,
`stopsrc.ctl.test`, `swapd.restore`, `sessiond.operator`, `sessiond.console`, `sessiond.shutdown`
and `crashd.core`). `vfsd.deny` and `svcmgr.grant` carry no authority but are seed-only too: they
are svctest's test twins, reached only through svctest's recipe. `vfsd.sessions` and `logd.sessions`
are SENDs of the session-minter kind of vfsd and logd; sessiond's recipes seed both, and `timed`
besides, and svctest's seeds `vfsd.sessions.test` and `logd.sessions.test`. vfsd and logd serve
their session-minter labels on their minter kinds ([vfsd's IPC
interface](../../vfsd/docs/vfs-ipc-interface.md) § Session minter; [logd's IPC
interface](../../logd/docs/ipc-interface.md) § Session minter), on which sessiond opens every
session's vfsd endpoint and log endpoint. `svcmgr.grant` is a `SEND|GRANT` on svcmgr's own service
endpoint under the published `svcmgr` badge, through which svctest sends requests that carry caps,
which svcmgr deletes. A seed-only name reaches a process only through a recipe's `seed = ...` line,
which svcmgr resolves itself, so its authority stays with the recipes that seed it
([service-definitions.md § `seed`](service-definitions.md#seed)). A seed is `SEND` except
`devmgr.bind`, `memmgr.swap`, `memmgr.hold`, `logd.query`, `logd.follow`, `svcmgr.grant`, the four
session-minter names (`vfsd.sessions`, `logd.sessions` and their `.test` twins) and each `:grant`
entry (`sessiond.operator`, `sessiond.console`, `crashd.core`, `swapd.restore`, and the test twins
`acpid.power.test`, `pwrmgr.shutdown.test`, `timed.test` and `stopsrc.ctl.test`), which are
`SEND|GRANT`: `BIND_DRIVERS` moves a directory cap and the kernel requires `GRANT` for that, the
swap labels and `HOLD_REGISTER` move caps to memmgr, `LOG_SUBSCRIBE` moves a signal to logd,
`OPEN_SESSION` moves a session's caps to vfsd or logd, and a `:grant` name's seeds move caps to its
provider. The public names are `svcmgr`, `timed`, any name published through
[`PUBLISH_ENDPOINT`](#label-3-publish_endpoint), and, only in an image that stages pwrmgr's and
acpid's test recipes (an svctest image or a test image), `pwrmgr.deny` and `acpid.deny`, only in an
image that stages sessiond's test recipe (an svctest or ubench image), `sessiond.deny`, only in an
svctest image, which stages crashd's test recipe, `crashd.deny`, and, in an image that stages
svctest's fixtures, the names their recipes publish with neither a right nor `GRANT`, `stopsrc.ctl`
among them.

**Request:**

| Field | Value |
|---|---|
| label | `4 \| (name_len << 16)` |
| words 0.. | `name` bytes |

**Reply:**

| label value | Caps | Meaning |
|---|---|---|
| `0` (`SUCCESS`) | `[derived_send]` | Name resolved; cap transferred |
| `UNKNOWN_NAME` | — | No mapping for `name`, or `name` is seed-only |
| `INSUFFICIENT_CAPS` | — | Stored cap could not be derived. When it is gone (the publisher's endpoint was revoked), the entry is removed and a later query answers `UNKNOWN_NAME`; on any other failure (svcmgr's `CSpace` short of a slot) the entry stays and a later query may succeed |
| `INVALID_NAME` | — | `name_len` is 0 or exceeds `svcmgr_labels::NAME_MAX` (64), the message carries more or fewer words than `name_len` needs, or a byte past the name is not zero |

### Label 5: `STOP_CANDIDATE`

Stop a supervised service for a [stop-authority](#stop-authority) holder: the shared stop label
`stop_labels::STOP_CANDIDATE`, which svcmgr serves as the service class's stop source ([Session
Supervision § Stop Sources](../../../docs/session-supervision.md#stop-sources)). The service is
named by the key [`LIST_CANDIDATES`](#label-6-list_candidates) lists it under: the `DeathTag`
correlator `(instance << 32) | slot` of its table slot and the instance that runs ([Death
notification](#death-notification)), so a key names one instance and no other. svcmgr stops the
service only when the eligibility rule allows it ([service-definitions.md §
`oom_stop`](service-definitions.md#oom_stop)) and the instance the key names runs. The stop thread
destroys the process through the procmgr process handle svcmgr holds as the service's creator
(`procmgr_labels::DESTROY_PROCESS`), so the authority to kill a process never leaves svcmgr, takes
the instance off its list, posts the death to svcmgr's first death queue as `EXIT_KILLED`
(`0x2000`), and replies `SUCCESS`. The main thread routes that death through the service's restart
policy and budget ([Restart policy](#restart-policy)), as it routes a death the kernel posts
([Restart Protocol § Death detection](restart-protocol.md#death-detection)): an `on_failure` or
`always` service restarts while its budget lasts, and a death past it leaves the service permanently
down. The reply does not wait for the restart. Nor does it wait for procmgr's teardown of the
stopped process: until that has run, a call on the endpoint the service provides can be taken by a
receive the process was parked in, and fails with `Interrupted` when the teardown ends it. From the
reply on, no list names the instance and a second stop of its key is refused; the restarted instance
has a new key.

An instance can be stopped from its start on, its bootstrap rounds included, so a service that hangs
in them at critical memory can be stopped: svcmgr's main thread, which serves the rounds, finds the
stop on the stop thread's board within `WATCH_POLL_MS`, whether or not procmgr has torn the process
down, and routes it as a death during the bootstrap.

Each refusal is logged with its reason and changes nothing. The reply labels are the stop labels'
codes, not `svcmgr_errors`.

**Request:**

| Field | Value |
|---|---|
| label | `5` |
| data[0] | The key: `(instance << 32) \| slot` |
| badge | MUST be of the [stop kind](#stop-authority); refused by the gate otherwise. |

**Reply**, the first that applies, in this order:

| label value | Meaning |
|---|---|
| `NO_CANDIDATE` (2) | The slot holds no service, the eligibility rule refuses the service (a `restart = never` service among them, which svcmgr never restarts), no instance runs (it is restarting, waits for memory, is permanently down, or the kernel shows it dead, a death the main thread routes from its own post), or the key's instance is not the one that runs |
| `UNAVAILABLE` (3) | memmgr or procmgr is dead, so a destroy would not be answered, or procmgr did not destroy the process |
| `0` (`SUCCESS`) | The instance is destroyed; the main thread routes its death, without the reply waiting for it |

### Label 6: `LIST_CANDIDATES`

List, one page per call, the services a [`STOP_CANDIDATE`](#label-5-stop_candidate) would stop
now: the shared stop label `stop_labels::LIST_CANDIDATES`, each entry with its key, its rank,
the pages its memory budget node and that node's subtree hold, and its name. A service is listed
when the eligibility rule allows it, an instance runs, and svcmgr holds a node handle to its budget
node: svcmgr asks procmgr for one (`CREATE_NODE_HANDLE`) at each create of an `oom_stop = yes`
service, and reads the usage through it (memmgr `NODE_QUERY_USAGE`'s `data[2]`;
[memmgr IPC Interface § Node Handles](../../memmgr/docs/ipc-interface.md#node-handles)). A service
whose usage memmgr does not give is logged and left out of the page. Every service has the rank
`stop_labels::RANK_SERVICE` (0).

The walk is in svcmgr's table order, from a slot cursor: the first call passes `0`, and each next
call passes the reply's `data[1]`. A page holds at most `stop_labels::LIST_CANDIDATES_PAGE` (5)
entries, and a page of fewer ends the walk. svcmgr never reuses a slot, so a cursor names the same
place for svcmgr's lifetime; a service that starts or stops between two calls is listed by the
state at the call that reaches its slot. A request delivers no cap, and svcmgr deletes any it
carries.

Every stop source serves this label with this layout, and a source of the program class lists its
jobs at `stop_labels::rank_job(r)` (r) and its sessions at `stop_labels::rank_session(r)` (2^32 + r
for r < 2^32). sessiond lists a session and its jobs at the r that image policy's `rank.<profile>`
gives the session's profile, 0 when it gives none; `RANK_JOB` is `rank_job(0)` (0) and
`RANK_SESSION` is `rank_session(0)` (2^32, 4294967296), the ranks of a profile of r 0;
`stop_labels::RANK_ABOVE_SESSIONS` (2^33) is above every session rank. Its cursor is its own.

**Request:**

| Field | Value |
|---|---|
| label | `6` |
| data[0] | Cursor: `0`, or the `data[1]` of the previous reply |
| badge | MUST be of the [stop kind](#stop-authority); refused by the gate otherwise. |

**Reply:**

| label value | Meaning |
|---|---|
| `0` (`SUCCESS`) | One page, laid out below |
| `UNAVAILABLE` (3) | memmgr or procmgr is dead, so no usage can be read |

| Field | Value |
|---|---|
| data[0] | Entries in this page, `0..=LIST_CANDIDATES_PAGE` |
| data[1] | The cursor the next call passes, greater than the one asked (`u64::MAX`, which no walk reaches, is answered with itself); svcmgr's is the table's length when the walk reached its end, or one past a cursor asked at or beyond it |
| data[2 + 12·i] | Entry `i`: the key [`STOP_CANDIDATE`](#label-5-stop_candidate) names it by |
| data[3 + 12·i] | Entry `i`: the rank within its source's class, the lower stopped first |
| data[4 + 12·i] | Entry `i`: the pages its budget node and subtree hold |
| data[5 + 12·i] | Entry `i`: the name's length in bytes, `1..=NAME_MAX` |
| data[6 + 12·i ..= 13 + 12·i] | Entry `i`: the name's bytes, packed as `svcmgr_labels::pack_name` packs them |

`stop_labels::pack_candidate` and `unpack_candidate` write and read an entry.

### Label 7: `LIST_STOP_SOURCES`

List, one page per call, the stop sources other than svcmgr: the running services whose recipes set
[`stop_source`](service-definitions.md#stop_source), each with its class and a SEND badged
`stop_labels::STOP_BADGE`, of the [stop kind](#stop-authority), on the endpoint on which the source
serves [`STOP_CANDIDATE`](#label-5-stop_candidate) and [`LIST_CANDIDATES`](#label-6-list_candidates)
([Session Supervision § Stop Sources](../../../docs/session-supervision.md#stop-sources)). That
endpoint is the service endpoint, or, for a recipe that sets
[`stop_endpoint = yes`](service-definitions.md#stop_endpoint), the second, stop endpoint svcmgr
creates for it, on which no name is published and whose RECV the instance receives in the bootstrap
slot that section states. svcmgr derives each SEND (`cap_derive_badge`) from the original of that
endpoint it holds for the service's life; the endpoint persists across the source's restarts. The
class is the recipe's, never the source's own claim. A service is listed while an instance runs; one
whose SEND svcmgr cannot derive is logged and left out of the page.

The walk is in svcmgr's table order, from a slot cursor, as
[`LIST_CANDIDATES`](#label-6-list_candidates)' is. A page holds at most
`svcmgr_labels::LIST_STOP_SOURCES_PAGE` (4) entries, one per cap a message carries
(`MSG_CAP_SLOTS_MAX`), and a page of fewer ends the walk. The reply moves each SEND out of
svcmgr's CSpace into the caller's; a reply that does not deliver deletes them.

**Request:**

| Field | Value |
|---|---|
| label | `7` |
| data[0] | Slot cursor: `0`, or the `data[1]` of the previous reply |
| badge | MUST be of the [stop kind](#stop-authority); refused by the gate otherwise. |

**Reply:**

| label value | Caps | Meaning |
|---|---|---|
| `0` (`SUCCESS`) | `[send_0, …, send_(n-1)]` | One page of `n` entries, laid out below; `caps[i]` is entry `i`'s SEND |

| Field | Value |
|---|---|
| data[0] | Entries in this page, `0..=LIST_STOP_SOURCES_PAGE` |
| data[1] | The cursor the next call passes, greater than the one asked, as [`LIST_CANDIDATES`](#label-6-list_candidates)' is |
| data[2 + 10·i] | Entry `i`: the class, `stop_labels::CLASS_PROGRAM` (1) for `stop_source = program` |
| data[3 + 10·i] | Entry `i`: the name's length in bytes |
| data[4 + 10·i ..= 11 + 10·i] | Entry `i`: the name's bytes, packed as `svcmgr_labels::pack_name` packs them |

`svcmgr_labels::pack_stop_source` and `unpack_stop_source` write and read an entry.

---

## Publish authority

`svcmgr_labels::PUBLISH_AUTHORITY` is right 0 of the client kind (badge bit 48) and gates
`PUBLISH_ENDPOINT` for *external* publishers. svcmgr publishes the well-known names it owns
(`rootfs.root`, `svcmgr`, `svcmgr.grant`, the four `devmgr.*` names, the four `vfsd.*` names,
`logd.query`, `logd.follow`, `logd.control`, `logd.flush`, the two `logd.sessions*` names, and each
provider's `provides` names) directly into its own registry, so those need no badge. The gate exists
for a future external publisher — devmgr holds a `PUBLISH_BADGE` SEND from its bootstrap bundle,
reserved for driver registrations. The SEND distributed to every process outside a session's tree
via `ProcessInfo.service_registry_cap` carries a per-process client badge *without* the right, so
it is accepted for `QUERY_ENDPOINT` only.

Cap derivation for an external publish cap MUST use `RIGHTS_EP_SEND_GRANT`,
not `RIGHTS_EP_SEND`: `PUBLISH_ENDPOINT` carries the value cap in the
message body, and the IPC kernel requires the GRANT bit on the
caller's send-cap to transfer caps.

See [Capability Model § Kind and rights
pattern](../../../docs/capability-model.md#kind-and-rights-pattern) for the rationale.

---

## Stop authority

`stop_labels::STOP_AUTHORITY` is the stop kind (kind 1, no rights) that gates the stop labels,
[`STOP_CANDIDATE`](#label-5-stop_candidate) and [`LIST_CANDIDATES`](#label-6-list_candidates),
and [`LIST_STOP_SOURCES`](#label-7-list_stop_sources). svcmgr mints a SEND on its own stop
endpoint badged `stop_labels::STOP_BADGE` (the stop kind over identity 0) for a service whose recipe
sets [`stop_authority = yes`](service-definitions.md#stop_authority), at each launch and restart,
and delivers it in the service's bootstrap rounds, in the slot after the seeds and the
debug-authority slot. The cap reaches no process by any other path: the name is never published, the
per-process `service_registry_cap` and the published `svcmgr` SEND carry client badges, and a
process badge procmgr mints is a client badge with no rights
([Capability Model](../../../docs/capability-model.md#kind-and-rights-pattern)). A holder learns
which services it may stop and stops one; it never holds a process handle or any other kill
authority, and a service the eligibility rule refuses stays out of its reach.

svcmgr's stop thread answers a holder from a board (`svcmgr_defs::stop_board`) with what a stop
needs of each supervised service: its name, whether the rule allows a stop, its class as a stop
source, and the capabilities of its running instance. The main thread keeps the board: an instance
enters it once `START_PROCESS` has succeeded, and leaves it before svcmgr deletes any capability of
it. The log sink's instance never enters it: the rule refuses its stop whether it runs or not, and
the kill of a hung one ([Restart protocol](restart-protocol.md#hung-log-sink) § Hung log sink) must
not wait for the board. The stop thread holds the board's lock across at most one call, to procmgr
or memmgr, and gives way to a main thread that waits for the lock before it takes it again; the main
thread holds it across none. So a stop waits for no restart, and the main thread for one such call
at most. A stop therefore waits only for procmgr and memmgr to answer. Its path takes
no memory: replies are built on the thread's own touched stack, its lines go to svcmgr's log sender,
and the `CSpace` slots of one [`LIST_STOP_SOURCES`](#label-7-list_stop_sources) page are kept free
for it ([README § CSpace headroom](../README.md#cspace-headroom)).

The stop kind has the same code on a SEND to a stop source's endpoint, where it authorises that
source's stop labels; a source's gate table holds a row of that kind for each
(`stop_labels::rows`). svcmgr mints such a SEND
(`STOP_BADGE`) only in a [`LIST_STOP_SOURCES`](#label-7-list_stop_sources) reply, to a holder
of its own stop authority. The parser accepts `stop_source` only on a recipe whose every provided
name is badged ([service-definitions.md § `stop_source`](service-definitions.md#stop_source)), so
no holder of a source's provided name holds the stop kind.

---

## Death notification

svcmgr maintains a growable set of death EventQueues. At
reconciliation time, every supervised service has its main thread
bound to one of them, and its address space bound to one, each with the
`DeathTag` correlator `(instance << 32) | slot`. The
WaitSet holds the service endpoint (badge 0), every death queue
(badge 1), the memory-pressure Notification that wakes a restart
waiting for memory (badge 2; [restart-protocol.md § Decision
tree](restart-protocol.md#decision-tree)), and the Notification the log sink signals at each step
of its start: its owner thread started, its console writers open, its owner's gate open (badge 3).
The writers bit releases the serial clients
([service-definitions.md § Serial clients](service-definitions.md#serial-clients)); the others feed
the start record and the watch of a restarted instance's gate
([restart-protocol.md § Log sink start and emergency
print](restart-protocol.md#log-sink-start-and-emergency-print)).

When the main thread exits (clean or fault), or any thread makes the address space's first terminal
end (a fault or an exit), the kernel posts the death entry `(exit_reason, correlator)` to the queue
its observer was bound on (see [restart-protocol.md](restart-protocol.md#death-detection)). svcmgr
drains every queue and routes each payload whose tag names the slot's active, current instance
to its `ServiceEntry`, then dispatches through
[`restart::handle_death`](../src/restart.rs).

Exit reason encoding:

| Value | Meaning |
|---|---|
| `0` | clean exit (`SYS_THREAD_EXIT`) |
| `1..=0x0FFF` | voluntary exit code |
| `0x1000..=0x1FFF` (`EXIT_FAULT_BASE + vector`, or `EXIT_RUN_LIMIT`) | fault (exception vector / scause + base, or a run-limit fault) |
| `0x2000` (`EXIT_KILLED`) | killed, by procmgr or by svcmgr's [`STOP_CANDIDATE`](#label-5-stop_candidate) |

The full space is defined in
[process-lifecycle.md](../../../docs/process-lifecycle.md#exit-reason).

---

## Restart policy

See [service-definitions.md](service-definitions.md#restart) for the
`.svc` representation. svcmgr's in-memory shape:

| Policy | Behaviour |
|---|---|
| `POLICY_NEVER` | Never restart |
| `POLICY_ON_FAILURE` | Restart only when `exit_reason >= EXIT_FAULT_BASE` |
| `POLICY_ALWAYS` | Restart on every exit |

Restarts are budgeted per window (`restart_budget::RestartBudget`: three per
60 s). A death once the open window's restarts are spent leaves the service
permanently down — degraded, or a graceful shutdown for `critical = yes` —
see [restart-protocol.md](restart-protocol.md).

---

## Criticality

See [service-definitions.md](service-definitions.md#critical) for the
`.svc` representation. svcmgr's in-memory shape is a single
`ServiceEntry.system_critical: bool`, consulted only once a service is
permanently down (restart is decided independently by the restart
policy + budget):

| `system_critical` | Behaviour once permanently down |
|---|---|
| `false` (`critical = no`) | Logged; service marked inactive; system continues degraded |
| `true` (`critical = yes`) | Initiate graceful shutdown through the [`shutdown_actuator`](service-definitions.md#shutdown_actuator) |

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/ipc-design.md](../../../docs/ipc-design.md) | IPC message format, EventQueue semantics |
| [docs/capability-model.md](../../../docs/capability-model.md) | Kind and rights pattern, cap rights |
| [service-definitions.md](service-definitions.md) | `.svc` recipe format and reconciliation |
| [restart-protocol.md](restart-protocol.md) | Restart sequencing, shared spawn primitives |

---

## Summarized By

[Capability Model](../../../docs/capability-model.md),
[Device Management](../../../docs/device-management.md),
[Process Lifecycle](../../../docs/process-lifecycle.md),
[Supervision](../../../docs/supervision.md),
[services/init/README.md](../../init/README.md),
[init Bootstrap Stages](../../init/docs/bootstrap.md),
[procmgr IPC Interface](../../procmgr/docs/ipc-interface.md),
[services/svcmgr/README.md](../README.md),
[services/svcmgr/endowment/README.md](../endowment/README.md),
[services/svctest/README.md](../../svctest/README.md),
[shared/registry-client/README.md](../../../shared/registry-client/README.md),
[shared/registry/README.md](../../../shared/registry/README.md)
