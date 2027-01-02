# `.svc` Service Definitions

Authoritative spec for the `/system/config/svcmgr/services/<name>.svc` files
svcmgr reads at `HANDOVER_COMPLETE` to reconcile the substrate
registrations init delivers in the handover endowment with the on-disk
service recipes.

## Authority

`.svc` files are the **single source of truth** for a service's
recipe. First-launch (svcmgr launches the service post-handover) and
restart (svcmgr respawns a crashed service) read the same file. No
recipe travels on the wire.

## Filesystem layout

* Directory: `/system/config/svcmgr/services/`
* Filename: `<name>.svc`. The `<name>` portion is the key under which
  the service is reconciled with svcmgr — for a substrate service, the
  `name` carried in its
  [handover-endowment `SUBSTRATE` round](ipc-interface.md#handover-endowment-bootstrap-rounds).
  `<name>` is 1 to `ipc::svcmgr_labels::NAME_MAX` (64) bytes, the svcmgr
  protocol's one name limit; a longer name is a parser error.
  Filenames are ASCII; case-sensitive `.svc` suffix.
* Files are shipped via `rootfs/system/config/svcmgr/services/` and installed
  into the sysroot by xtask's recursive `install_rootfs` copy (see
  [Build System](../../../docs/build-system.md#build-output-the-sysroot)). No
  build-system change is required to add a new recipe — drop the
  file in `rootfs/system/config/svcmgr/services/` and rebuild.
* Every file is signed in the configuration role under its install path, and the directory's
  `index` file, which the pack writes from the files the directory holds, is signed under
  `/system/config/svcmgr/services/index` ([docs/signing.md](../../../docs/signing.md) §
  Configuration). A directory holds only `.svc` files and its index. A recipe edited on an image is
  refused until it is signed again, which the repack path (`cargo xtask mkdisk --repack-only`) does.

## Grammar

Line-oriented `key = value`, split by the line grammar of
[`shared/svc-grammar`](../../../shared/svc-grammar/README.md), which svcmgr's definition and class
parsers and devmgr's platform description table parser share. Lines starting with `#` are
comments. Blank lines are tolerated. Whitespace around `=` is tolerated.
Unknown keys are **hard errors** — a typo cannot silently degrade a
service.

```
# /system/tests/svctest — services-surface test harness.
binary    = /system/tests/svctest
priority  = 10
sched_max = 21
argv      = svctest run
env       = SERAPH_TEST=1 SERAPH_MODE=boot
restart   = never
critical  = no
namespace = universal
cwd       = /data/owners
seed      = rootfs.root pwrmgr.shutdown devmgr.registry devmgr.bind vfsd.mount vfsd.deny
```

## Keys

| Key | Required | Value |
|---|---|---|
| `binary` | yes | Absolute path under svcmgr's root, in the canonical form of [docs/signing.md](../../../docs/signing.md) § Signed Attributes (no empty, `.` or `..` component, no trailing `/`) and at most `procmgr_labels::CREATE_NAME_MAX` (256) bytes, since svcmgr names the binary to procmgr by it and procmgr verifies the image was signed under it; any other path is a parser error. The entry svcmgr restarts from holds it at its own length (see [Restart Protocol](restart-protocol.md#recipe-storage)). Walked from `system_root_cap` at launch / restart. |
| `argv` | no | Space-separated tokens. Becomes NUL-separated, NUL-terminated bytes on the wire. Bounded; see [`argv` / `env`](#argv--env). |
| `env` | no | Space-separated `KEY=VAL` tokens. Same NUL packing and bounds as `argv`. |
| `restart` | yes | One of `never`, `on_failure`, `always`. |
| `critical` | yes | `yes` or `no`. Whether the system is viable without this service once it is permanently down. Orthogonal to `restart`. |
| `namespace` | yes | One of `none`, `universal`, `subtree:<path>:<rights>`. |
| `cwd` | no | Path interpreted relative to svcmgr's universal root; must lie inside the namespace (see [`cwd`](#cwd)). Forbidden when `namespace = none`. |
| `seed` | no | Space-separated discovery-registry names, resolved positionally (cap[i] = i-th name; cap[i+1] for a `provides` service). Any number of names; slots past one bootstrap round's `MSG_CAP_SLOTS_MAX` (4) caps ride in further rounds; see [`seed`](#seed). |
| `provides` | no | Space-separated entries, each a name alone or `name:<kind>[+<right>]...[:grant]`. svcmgr creates this service's endpoint, serves its RECV as bootstrap `cap[0]`, and publishes one badged SEND per entry into the discovery registry; an entry whose right the provider serves on its shutdown endpoint (sessiond's `shutdown`) has svcmgr create that endpoint too and serve its RECV in the last bootstrap slot. See [`provides`](#provides). |
| `log_sink` | no | `yes` or `no` (default `no`). Marks the service as the system log sink (real-logd); svcmgr mints its bootstrap round from the reserved log-sink sources init endows. Mutually exclusive with `seed` and `provides`. See [`log_sink`](#log_sink). |
| `shutdown_actuator` | no | One name of this recipe's `provides` list, of the client kind carrying the right that admits the shutdown request (not `:grant`). Declares the service the system's shutdown actuator: svcmgr calls the shutdown request through that name when a `critical = yes` service is permanently down, and serves it a receive-only derivation of the core-death queue in the bootstrap slot after its `seed` caps and its authority slots. Needs `restart` other than `never`, and `reserve = yes`. See [`shutdown_actuator`](#shutdown_actuator). |
| `debug_authority` | no | `yes` or `no` (default `no`). Endows the service with procmgr's debug authority, a `DEBUG_AUTHORITY` `SEND\|GRANT` on procmgr, in the bootstrap slot after its `seed` caps. Mutually exclusive with `log_sink`. See [`debug_authority`](#debug_authority). |
| `stop_authority` | no | `yes` or `no` (default `no`). Endows the service with svcmgr's stop authority, a stop-kind SEND (`stop_labels::STOP_BADGE`) on svcmgr's stop endpoint, in the bootstrap slot after its `seed` caps and its debug-authority slot. Mutually exclusive with `log_sink`. See [`stop_authority`](#stop_authority). |
| `entropy_authority` | no | `yes` or `no` (default `no`). Endows the service with the kernel's entropy-contribution authority, an `EntropyControl` capability carrying `Contribute`, in the bootstrap slot after its `seed` caps and its debug- and stop-authority slots. One service holds it: the first recipe in launch order that sets it. Mutually exclusive with `log_sink`. A core role. See [`entropy_authority`](#entropy_authority). |
| `pmu_authority` | no | `yes` or `no` (default `no`). Endows the service with the kernel's performance-counter authority, a `PmuControl` capability carrying `Configure`, in the bootstrap slot after its `seed` caps and its debug-, stop- and entropy-authority slots. One service holds it: the first recipe in launch order that sets it. With no recipe holding it, svcmgr deletes its source once the recipes are read. Mutually exclusive with `log_sink`. A core role. See [`pmu_authority`](#pmu_authority). |
| `session_creator` | no | `yes` or `no` (default `no`). Asks procmgr for a session creator over the service at each create (`CREATE_SESSION_CREATOR`), a `SEND\|GRANT` on procmgr of the session-creator kind, and delivers it in the bootstrap slot after its `seed` caps, its authority slots and its core-death slot. Mutually exclusive with `log_sink`. Not a core role. See [`session_creator`](#session_creator). |
| `stop_source` | no | `program`. Makes the service a stop source of that class: svcmgr creates it contained and lists it, with a stop-badged SEND on its stop endpoint (`stop_endpoint = yes`) or its service endpoint, to a stop-authority holder. A core role. Needs `provides` with every entry badged (no bare name), and `restart` other than `never`. See [`stop_source`](#stop_source). |
| `stop_endpoint` | no | `yes` \| `no` (default `no`). Gives a stop source a stop endpoint apart from its service endpoint: svcmgr creates and holds it, serves its RECV in the bootstrap slot after the seeds, the authority slots, the core-death slot and the session creator, and lists the source with a stop-badged SEND on it. Needs `stop_source`. See [`stop_endpoint`](#stop_endpoint). |
| `oom_stop` | no | `yes` or `no` (default `no`). Opts the service in to being stopped by a stop-authority holder. Refused, as a parser error, on a recipe the eligibility rule refuses. See [`oom_stop`](#oom_stop). |
| `reserve` | no | `yes` or `no` (default `no`). Creates the service inside memmgr's system reserve. A core role: the eligibility rule never stops it. See [`reserve`](#reserve). |
| `private_image` | no | `yes` or `no` (default `no`). Loads the service's image private, so its text and read-only data are not shared with the binary's other instances. Not a core role. See [`private_image`](#private_image). |
| `state` | no | `yes` or `no` (default `no`). svcmgr makes the service's state directory, `/data/machine/state/<name>`, before each launch and restart walks its namespace. Needs a namespace that reaches the directory. See [`state`](#state). |
| `priority` | no | Priority level (`1..=30`) the service's initial thread is created at. Unset: procmgr's default (`sched_policy::DEFAULT_SPAWN_PRIORITY`, clamped to the band). See [`priority` / `sched_max`](#priority--sched_max). |
| `sched_max` | no | Band ceiling (`1..=30`): the service's `SchedControl` covers `[1, sched_max]`. Must be ≥ `priority` when both are set. Unset: the service inherits a copy of svcmgr's own band. |

There is deliberately no paging key. Demand paging is procmgr's system-wide default
(see [Fault Handling](../../../docs/fault-handling.md#default-system-pager)); every
svcmgr-launched service is demand-paged except the shutdown actuator, which svcmgr creates
pinned (`procmgr_labels::CREATE_PINNED`) by its role (see
[`shutdown_actuator`](#shutdown_actuator)). The other pinned opt-out is for DMA drivers, which
devmgr spawns.

## `argv` / `env`

Both lists are packed as NUL-separated, NUL-terminated bytes into the
argv/env Memory cap svcmgr's `CREATE_FROM_FILE` to procmgr carries (see
[procmgr's IPC interface](../../procmgr/docs/ipc-interface.md#label-1-create_process)
§ Label 1, **argv and env**) and replayed on every restart. The parser
rejects a recipe whose packing the child could not receive:

* the two blobs together, counting one NUL per token, are at most
  `process_abi::ARGV_ENV_MAX_BYTES` (just under 1 GiB), the child's argv/env
  region ([abi/process-abi/README.md](../../../abi/process-abi/README.md)
  § argv / env region); no token count or per-blob bound applies below it
  (`TooLarge`);
* no token contains a NUL byte: the blob is NUL-delimited, so an embedded
  NUL would add a string boundary the header's count does not carry, and
  procmgr would refuse the create. The parser rejects such a line as
  `InvalidValue`.

An `env` entry `SERAPH_LOG=<level>` sets the most verbose level a std-built service's
`seraph::log!` sends ([logd IPC interface](../../logd/docs/ipc-interface.md) § Levels). It
reaches only a service svcmgr launches: svcmgr only binds the services init spawns (procmgr,
devmgr, vfsd; § Reconciliation), so an `env` key in their recipes reaches nothing. logd, which
svcmgr launches, reads its sinks' settings from the `LOGD_SINK_SERIAL`, `LOGD_SINK_FRAMEBUFFER`
and `LOGD_SINK_PSTORE` entries and the host name from `LOGD_HOSTNAME`
([logd sinks](../../logd/docs/sinks.md) § Settings).

## `restart`

| Value | Semantics |
|---|---|
| `never` | Never restarted, even on fault. Its death, a clean exit included, is still observed and logged (`service died: <name>`), and its entry then stays inactive. Used for integration-test harnesses and fixtures (e.g. `svctest`) whose run ends with their exit. |
| `on_failure` | Restart only on a fault exit (`exit_reason >= EXIT_FAULT_BASE`). Clean exits are treated as intentional. |
| `always` | Restart on every exit, clean or faulty. Default for daemons that should never terminate during normal operation. |

Restarts are budgeted per window (`restart_budget::RestartBudget`): a
service may restart three times (`RESTART_BURST`) within one 60 s window
(`RESTART_WINDOW_NS`), the window opening at the first restart after the
previous one has passed. A death once the open window's restarts
are spent leaves the service permanently down: degraded, or a graceful
shutdown for `critical = yes` (see [`critical`](#critical)). A service that
crashes less often than that restarts every time. See
[restart-protocol.md](restart-protocol.md).

## `critical`

`critical` answers one question — *can the system keep running without
this service once it is permanently down?* — and nothing else. It is
**orthogonal to `restart`**: `restart` (+ the budget) alone decides
whether and when svcmgr respawns a dead service; `critical` is consulted
only once a service is permanently down (restart not attempted, budget
exhausted, or a restart attempt failed).

| Value | Behaviour once permanently down |
|---|---|
| `no` | Logged; service marked inactive. The system continues degraded. |
| `yes` | svcmgr logs `critical service unrecoverable: <name>` at alert and issues [`pwrmgr_labels::SHUTDOWN`](../../../shared/ipc/src/pwrmgr_labels.rs) through the [`shutdown_actuator`](#shutdown_actuator). See [restart-protocol.md](restart-protocol.md). |

Because the two fields are independent, any combination is valid — e.g.
`restart = always` + `critical = no` (the `crasher` fixture: respawned on
every fault, but its eventual permanent death is non-fatal).

**The shutdown actuator's own death** is the edge case. pwrmgr, the
actuator, is `restart = on_failure` + `critical = no`: a crashed pwrmgr is
recoverable (svcmgr re-creates it and it re-acquires its actuator authority from
devmgr or acpid — see [services/pwrmgr/README.md](../../pwrmgr/README.md)), and its
*permanent* death is deliberately non-fatal. It is `critical = no` precisely
because the graceful-shutdown escalation routes through the actuator — if
the actuator is the dead service, nothing can power the system off, so
escalation would be circular. The honest terminal state is
logged-and-continue. Setting `critical = yes` on the actuator would be
self-defeating for this reason: svcmgr logs the degraded state instead of
shutting down (see [`shutdown_actuator`](#shutdown_actuator)).

## `namespace`

The primary lever for confining a service to only what it needs.

| Form | Effect |
|---|---|
| `none` | No namespace cap delivered. The child's `ProcessInfo.system_root_cap` stays zero; std-side absolute-path filesystem operations return `Unsupported` (see [Namespace Model](../../../docs/namespace-model.md#initial-capability-delivery)). Default tight choice for services with no filesystem dependency. |
| `universal` | `cap_copy` of svcmgr's own root (the system universal root). Reserved for services that need genuine root authority. The recipes that declare it are `sessiond`'s, which resolves and starts programs, and those of five test services: `svctest` (the namespace tester), `stopsrc` and `reserve-creator`, which start programs, `hotplug-check-disk`, which mounts, writes and reads under `/data/owners`, and `ubench`, whose benchmarks start programs and write under `/data/owners`; the recipes of the init-bootstrapped substrate services declare `none`, since init, not svcmgr, spawned them. |
| `subtree:<path>:<rights>` | Walk `<path>` from svcmgr's root requesting `<rights>` per hop, hand the resulting directory cap to the child. `<path>` is absolute, names a directory below the root, and is at most `ipc::MAX_PATH_LEN` (4096) bytes; longer is a parser error, and so is a path with no components (`subtree:/`, which no namespace server would attenuate; use `universal`). `<rights>` is a `+`-joined list of rights names (`LOOKUP`, `READDIR`, `STAT`, `READ`, `WRITE`, `EXEC`, `MUTATE_DIR`, `ADMIN` — see [`shared/namespace-protocol/src/rights.rs`](../../../shared/namespace-protocol/src/rights.rs)). Unknown rights names are parser errors. Empty rights list is a parser error. |

Example subtree clause:

```
namespace = subtree:/data:LOOKUP+READDIR+STAT+READ+WRITE
```

## `cwd`

When set, svcmgr walks `<cwd>` from its own root with `LOOKUP+READDIR+STAT+READ`
rights and passes the resulting directory cap as the child's
`ProcessInfo.current_dir_cap`; under `namespace = subtree:<path>:<rights>` it
requests only those of the four rights that `<rights>` grants, so the cwd cap
never exceeds the namespace cap. The path must resolve inside the namespace.
With a subtree namespace, a `cwd` that is neither `<path>` nor a path below it
(compared by whole components, so `/data2` is outside `/data`) is a parser
error, as is a `cwd` whose `<rights>` lack `LOOKUP`; namespace servers reject
`.` and `..` components, so an accepted path cannot walk back out. Under
`namespace = universal`, a `cwd` of `/` is a parser error: it names svcmgr's
root itself, and rights narrow only at an `NS_LOOKUP` hop, as [Namespace Model §
Per-Entry Rights and
Visibility](../../../docs/namespace-model.md#per-entry-rights-and-visibility)
defines, so the walk cannot hand over the root with those rights. With
`namespace = none`, `cwd` is a parser error.

`std::env::current_dir()` returns `Unsupported` until a path string
is recorded via `std::env::set_current_dir`; the cap and the
path-string surface are independent (see
[runtime/ruststd/README.md](../../../runtime/ruststd/README.md#namespace-capabilities)).
See svctest's `env_cwd_unset_phase` for the assertion.

## `priority` / `sched_max`

The service's scheduling placement, forwarded as the `CREATE_PRIORITY` /
`CREATE_BAND_MAX` fields of svcmgr's `CREATE_FROM_FILE` label (see
[procmgr's IPC interface](../../procmgr/docs/ipc-interface.md)) and
replayed byte-for-byte on every restart:

* `priority` — the level the service's initial thread is created at; the
  runtime spawns its further threads at the same level by default, unless
  `std::os::seraph::thread::BuilderExt::spawn_at_priority` places one
  elsewhere in the band. Unset: procmgr's default,
  `sched_policy::DEFAULT_SPAWN_PRIORITY` clamped to the band.
* `sched_max` — the ceiling of the `SchedControl` band the service
  receives (`[1, sched_max]`), which is also its own spawn ceiling for
  `std::process::Command` children. Unset: a copy of svcmgr's band.

Both values are validated by procmgr against svcmgr's own band ceiling
(`sched_policy::SVCMGR_PRIORITY`, currently 21) — a recipe requesting more
than svcmgr holds fails the spawn with `INVALID_ARGUMENT`. The parser
rejects values outside `1..=30` and `sched_max < priority` (a service's
band must cover its own starting level). The system-wide level map lives
in `shared/ipc`'s `sched_policy` module; recipes carry only the levels of
svcmgr-launched services.

## `seed`

Space-separated discovery-registry names. svcmgr resolves each name to a freshly-derived
`RIGHTS_EP_SEND` cap on the published endpoint (`RIGHTS_EP_SEND_GRANT` for `devmgr.bind`, whose
`BIND_DRIVERS` moves a directory cap and so needs `GRANT`, for `memmgr.swap` and `memmgr.hold`,
whose labels move caps to memmgr, for `logd.query` and `logd.follow`, whose `LOG_SUBSCRIBE` moves a
signal to logd, for `svcmgr.grant`, whose requests carry caps, for the session-minter names
`vfsd.sessions`, `logd.sessions` and their `.test` twins, whose `OPEN_SESSION` moves a session's
caps to vfsd or logd, and for each [`:grant`](#provides) name) and injects them positionally into
the child's bootstrap rounds:

```
seed = rootfs.root pwrmgr.shutdown pwrmgr.deny
```

becomes slots `[rootfs_root_send, pwrmgr_shutdown_send, pwrmgr_deny_send]` of the child's bootstrap
rounds. A `provides` service's provider RECV takes slot 0, ahead of the seeds. A recipe may name any
number of seeds, each of at most `NAME_MAX` (64) bytes, the registry's bound on a name; a longer one
is a parser error.

A bootstrap round carries at most `MSG_CAP_SLOTS_MAX` (currently 4) caps, so svcmgr splits the slot
list into windows of that many slots and serves one round per window, the last marked done
(`ipc::bootstrap::slot_rounds`); a list of four slots or fewer is one round. An unresolved name
leaves its slot absent. The kernel refuses a message carrying a null cap slot, so each round
transfers only its window's present caps, in slot order, and carries a presence word in `data[0]`:
bit `i` is set when slot `i` of the window holds a cap (`ipc::bootstrap::pack_slots`). The child
concatenates the rounds with `ipc::bootstrap::request_slots`, which yields `0` for an absent slot,
releases a cap past the slots the child reads, and refuses a round whose word is missing, sets a bit
at or above `MSG_CAP_SLOTS_MAX`, or names a different number of caps than the round delivered. The
[`log_sink`](#log_sink) round uses the same encoding. Consumers that tolerate `cap == 0 → skip`
continue to work; consumers that don't fail on first use, which is the right surface for a real
misconfiguration. svctest does both: its `ns` phase skips on a zero cap, and its svcmgr seed-only
and second-seed-round phases fail the run on any unresolved seed (per [services/svctest/README.md §
Run Sequence](../../svctest/README.md#run-sequence)).

Well-known names are centralised in
[`ipc::published_names`](../../../shared/ipc/src/published_names.rs). Every name
resolves as a seed; only those marked in the Query column also resolve
through `QUERY_ENDPOINT`, which refuses a seed-only name and never yields `GRANT`
([ipc-interface.md § Label 4](ipc-interface.md#label-4-query_endpoint)):

| Name | Publisher | Cap shape | Query |
|---|---|---|---|
| `rootfs.root` | svcmgr (endowed `rootfs.root` SEND) | badged SEND on vfsd's namespace endpoint at its synthetic root, with full namespace rights: the namespace root, which crosses mounts (derived from init's system-root cap) | no |
| `pwrmgr.shutdown` | svcmgr (`pwrmgr.svc` provider) | client-kind SEND on pwrmgr's service endpoint carrying `SHUTDOWN_AUTHORITY` | no |
| `pwrmgr.deny` | svcmgr (the test `pwrmgr.svc` provider, svctest images and test images only) | client-kind SEND carrying no right on pwrmgr's service endpoint (negative-test twin) | yes |
| `pwrmgr.shutdown.test` | svcmgr (the test `pwrmgr.svc` provider, svctest images and test images only) | client-kind `SEND\|GRANT` on pwrmgr's service endpoint carrying `SHUTDOWN_AUTHORITY` (seeded by svctest only) | no |
| `pwrmgr.suspend` | svcmgr (`pwrmgr.svc` provider) | client-kind SEND on pwrmgr's service endpoint carrying `SUSPEND_AUTHORITY`, gating `SUSPEND` ([power-management.md](../../../docs/power-management.md)) (seeded by svctest and the `shutdown` case's `suspend-press` and `suspend-alarm` fixtures only) | no |
| `acpid.power` | svcmgr (`acpid.svc` provider) | client-kind SEND on acpid's service endpoint carrying `POWER_AUTHORITY`, gating `SLEEP`, `RESET`, `WAIT_EVENT` and acpid's part of a system sleep (seeded by pwrmgr only) | no |
| `acpid.power.test` | svcmgr (the test `acpid.svc` provider, svctest images and test images only) | client-kind `SEND\|GRANT` on acpid's service endpoint carrying `POWER_AUTHORITY` (seeded by svctest only) | no |
| `acpid.deny` | svcmgr (the test `acpid.svc` provider, svctest images and test images only) | client-kind SEND carrying no right on acpid's service endpoint (negative-test twin) | yes |
| `sessiond.deny` | svcmgr (the test `sessiond.svc` provider, svctest and ubench images only) | client-kind SEND carrying no right on sessiond's service endpoint (negative-test twin; ubench waits on it for sessiond's start) | yes |
| `timed` | svcmgr (`timed.svc` provider) | un-badged SEND on timed's service endpoint (wall-clock) | yes |
| `timed.test` | svcmgr (the test `timed.svc` provider, svctest images only) | client-kind `SEND\|GRANT` carrying no right on timed's service endpoint (seeded by svctest only) | no |
| `stopsrc.ctl` | svcmgr (the `stopsrc.svc` fixture provider, the svctest images that stage it) | client-kind SEND carrying no right on the fixture's service endpoint | yes |
| `stopsrc.ctl.test` | svcmgr (the `stopsrc.svc` fixture provider, the svctest images that stage it) | client-kind `SEND\|GRANT` carrying no right on the fixture's service endpoint (seeded by svctest only) | no |
| `svcmgr` | svcmgr (its own service endpoint) | `PUBLISHED_SEND_BADGE`-badged SEND on svcmgr's own service endpoint (client kind, no rights, identity 1: it serves `QUERY_ENDPOINT` only) | yes |
| `svcmgr.grant` | svcmgr (its own service ep) | `PUBLISHED_SEND_BADGE`-badged `SEND\|GRANT` on svcmgr's own service endpoint (client kind, no rights), svctest's test twin for requests that carry caps, which svcmgr deletes; its seeds keep `GRANT` (seeded by svctest only) | no |
| `devmgr.registry` | svcmgr (minted from the endowed devmgr-registry source) | client-kind SEND on devmgr's registry endpoint carrying `REGISTRY_QUERY_AUTHORITY` over identity 0 (`devmgr_labels::authority_badge`) | no |
| `devmgr.shutdown` | svcmgr (minted from the endowed devmgr-registry source) | client-kind SEND on devmgr's registry endpoint carrying `REGISTRY_QUERY_AUTHORITY` and `SHUTDOWN_DEVICE_AUTHORITY` (seeded by pwrmgr only) | no |
| `devmgr.bind` | svcmgr (minted from the endowed devmgr-registry source) | client-kind `SEND\|GRANT` on devmgr's registry endpoint carrying `REGISTRY_QUERY_AUTHORITY` and `BIND_AUTHORITY`, gating `BIND_DRIVERS`, which moves a directory cap (seeded by svctest only) | no |
| `devmgr.acpi` | svcmgr (minted from the endowed devmgr-registry source) | client-kind SEND on devmgr's registry endpoint carrying `REGISTRY_QUERY_AUTHORITY` and `ACPI_AUTHORITY`, gating the labels acpid calls (seeded by acpid only) | no |
| `devmgr.sleep` | svcmgr (minted from the endowed devmgr-registry source) | client-kind SEND on devmgr's registry endpoint carrying `SLEEP_AUTHORITY` alone, gating the steps of a system sleep's device phase ([power-management.md](../../../docs/power-management.md) § Devices) (seeded by pwrmgr's recipe and svctest's only) | no |
| `devmgr.phase` | svcmgr (minted from the endowed devmgr-registry source) | client-kind SEND on devmgr's registry endpoint carrying `PHASE_QUERY` alone, gating the question whether a system sleep's device phase is open ([power-management.md](../../../docs/power-management.md) § What a client sees) (seeded by sessiond, crashd and svctest) | no |
| `devmgr.class.<stem>` | svcmgr (from the endowed devmgr-registry source, with the badge of a `MINT_CLASS_SEND` reply, one per class file; `<stem>` is the class file's name without `.class`) | class SEND on devmgr's registry endpoint: a badge of its class kind carrying the class file's rights over the class's slot and a holder number of the seed's own ([Device class files](service-definitions.md#device-class-files)) | no |
| `vfsd.mount` | svcmgr (endowed `MOUNT_AUTHORITY` SEND) | client-kind SEND on vfsd's service endpoint carrying the mount right (`vfsd_labels::authority_badge`) over identity 0 (seeded by svctest and the hotplug-check disk mode) | no |
| `vfsd.deny` | svcmgr (endowed `DENY_BADGE` SEND) | no-rights (`DENY_BADGE`: client kind, identity 1) SEND on vfsd's service endpoint, the negative-test twin (seeded by svctest only) | no |
| `vfsd.swap` | svcmgr (endowed `SWAP_AUTHORITY` SEND) | client-kind SEND on vfsd's service endpoint carrying the swap right over identity 0, the `GET_SWAP_PARTITION` surface (seeded by swapd's recipe; by svctest's too, to drive only the request gate's refusal of `GET_SWAP_PARTITION`) | no |
| `memmgr.swap` | svcmgr (endowed `SWAP_AUTHORITY` `SEND\|GRANT`) | `SWAP_AUTHORITY`-badged `SEND\|GRANT` on memmgr's endpoint, the swap labels of memmgr's disk tier; its seeds keep `GRANT` (seeded by swapd's recipe; by svctest's too, as a second swap client that registers nothing) | no |
| `memmgr.hold` | svcmgr (endowed `HOLD_AUTHORITY` `SEND\|GRANT`) | `HOLD_AUTHORITY`-badged `SEND\|GRANT` on memmgr's endpoint, the registration of the endpoint memmgr redirects the faults it has no memory for to (`HOLD_REGISTER`); its seeds keep `GRANT` (seeded by crashd's recipe only) | no |
| `sessiond.operator` | svcmgr (`sessiond.svc` provider) | client-kind `SEND\|GRANT` on sessiond's service endpoint carrying `OPERATOR_AUTHORITY`, the operator authority, which is not of the stop kind, and `REMOTE_AUTHORITY`, under which image policy knows its interface as `remote` (seeded by svctest) | no |
| `sessiond.console` | svcmgr (`sessiond.svc` provider) | client-kind `SEND\|GRANT` on sessiond's service endpoint carrying `OPERATOR_AUTHORITY` and `CONSOLE_AUTHORITY`, the local console's operator authority, whose opens may take the slots sessiond reserves for local-console logins (seeded by terminal) | no |
| `sessiond.shutdown` | svcmgr (`sessiond.svc` provider) | client-kind SEND on sessiond's shutdown endpoint carrying `SHUTDOWN_AUTHORITY`, gating `END_SESSIONS`, which ends every session before a power-off or reset, and `RESUME_SESSIONS`, which admits opens again when the act did not take effect (seeded by pwrmgr, and by svctest) | no |
| `swapd.restore` | svcmgr (`swapd.svc` provider) | client-kind `SEND\|GRANT` on swapd's endpoint with no right, of which swapd's gate admits no request: it serves the redirect kind alone (`swapd_labels::REDIRECT_BADGE`, which swapd mints for memmgr) (seeded by svctest only, to check those refusals) | no |
| `crashd.core` | svcmgr (`crashd.svc` provider) | client-kind `SEND\|GRANT` carrying `LIVE_CORE_AUTHORITY` on crashd's live-core endpoint, the authority to ask for a live core, whose request moves the account the capture is charged to (seeded by svctest only) | no |
| `crashd.deny` | svcmgr (the test `crashd.svc` provider, svctest images only) | client-kind SEND carrying no right on crashd's live-core endpoint (negative-test twin) | yes |
| `logd.query` | svcmgr (minted from the reserved master-log source) | client-kind `SEND\|GRANT` carrying the query right (`log_labels::authority_badge`) over identity 0 on the master log endpoint: logd's `QUERY_SLOTS`, `QUERY_HISTORY` and `LOG_SUBSCRIBE` from the `SUBSCRIBERS_MAX` pool ([logd IPC interface](../../logd/docs/ipc-interface.md) § Queries, § Subscriptions); its seeds keep `GRANT`, since `LOG_SUBSCRIBE` moves a signal to logd (seeded by svctest, and by sessiond's usertest-image recipe, though no profile takes it, so no session holds it) | no |
| `logd.follow` | svcmgr (minted from the reserved master-log source) | client-kind `SEND\|GRANT` carrying the follow right over identity 0 on the master log endpoint, for external sinks: the same reads and `LOG_SUBSCRIBE` from the `SINK_SUBSCRIBERS_MAX` pool ([logd IPC interface](../../logd/docs/ipc-interface.md) § Queries, § Subscriptions); its seeds keep `GRANT` (seeded by logdisk's recipe and svctest's) | no |
| `logd.control` | svcmgr (minted from the reserved master-log source) | client-kind SEND carrying the control right over identity 0 on the master log endpoint: logd's `SINK_LIST` and `SINK_SET` ([logd IPC interface](../../logd/docs/ipc-interface.md) § Sink control; seeded by svctest, and by sessiond's usertest-image recipe for the test profile's view service, which grants it to the log tester's launch and to `log`'s in its job) | no |
| `logd.flush` | svcmgr (minted from the reserved master-log source) | client-kind SEND carrying the flush right over identity 0 on the master log endpoint: logd's `LOG_FLUSH` barrier ([logd IPC interface](../../logd/docs/ipc-interface.md) § Flush barrier; seeded by pwrmgr, which waits on it before a power-off or reset, acpid, which waits on it before the register write of one, crashd, which waits on it before it declines a fault, and svctest) | no |
| `vfsd.sessions` | svcmgr (endowed session-minter SEND, CAPS slot `VFSD_SESSIONS`) | `vfsd_labels::SESSION_MINTER`-kind SEND (kind 1, no rights, identity 0) on vfsd's service endpoint, published seed-only, its seeds keeping `GRANT` (`OPEN_SESSION` and `WATCH_OWNERS` move caps to vfsd) (seeded by sessiond's recipes, which open every session's vfsd endpoint on it) | no |
| `vfsd.sessions.test` | svcmgr (endowed session-minter SEND, CAPS slot `VFSD_SESSIONS_TEST`) | `vfsd_labels::SESSION_MINTER`-kind SEND (kind 1, no rights, identity 1) on vfsd's service endpoint, published seed-only, its seeds keeping `GRANT`, whose sessions vfsd keeps apart from sessiond's (seeded by svctest's recipe) | no |
| `logd.sessions` | svcmgr (minted from the reserved master-log source) | `log_labels::SESSION_MINTER`-kind SEND (kind 1, no rights, identity 0) on the master log endpoint, published seed-only, its seeds keeping `GRANT` (`OPEN_SESSION` moves the session's endpoint caps to logd) (seeded by sessiond's recipes, which open every session's log endpoint on it) | no |
| `logd.sessions.test` | svcmgr (minted from the reserved master-log source) | `log_labels::SESSION_MINTER`-kind SEND (kind 1, no rights, identity 1) on the master log endpoint, published seed-only, its seeds keeping `GRANT`, whose sessions logd keeps apart from sessiond's (seeded by svctest's recipe) | no |

The table leaves out the unbadged name that each other fixture recipe of svctest's with a `provides`
line publishes, such as `memhog.ctl` and `svctest.reserve`: it is public, and no recipe seeds it.

## `provides`

Declares the registry names a service's own endpoints are published under. svcmgr creates a service
endpoint, serves its RECV as bootstrap `cap[0]` (ahead of the `seed` caps), and publishes one SEND
per entry, on the service endpoint but for the entries below. If a RECV derive fails, on first
launch or on a restart, svcmgr destroys the new child instead of shifting the seeds down into
cap[0]. Providers launch ahead of pure consumers during reconciliation, and a provider after each
provider whose name it seeds (§ Reconciliation), so a provided name is resolvable before any service
launched in the scan queries it; the endpoints of a provider a seed
cycle seeds ahead of its launch are created, and its names reserved for seeds, before the scan
launches any recipe (§ Reconciliation). Each endpoint persists across
restarts (svcmgr holds the source), so a cached client cap survives a
crash-restart and no re-publish is needed.

The provider's row of `PROVIDERS` states the endpoint each right is served on. Every right is served
on the service endpoint but sessiond's `shutdown`, which is served on a shutdown endpoint, so
pwrmgr's request never queues behind the callers of the service endpoint
([services/sessiond/README.md](../../sessiond/README.md) § Service threads). An entry that names
such a right publishes its SEND on that endpoint; the recipe needs no key for it, and cannot publish
the right on the service endpoint. svcmgr creates the shutdown endpoint and holds its original as it
does the service endpoint's, and on every launch serves the instance a derivation of it carrying the
receive right alone in the last bootstrap slot, after the [`stop_endpoint`](#stop_endpoint) slot
(`cap[7]` for sessiond, after its four seeds, its session creator and its stop endpoint). The
parser refuses an entry whose rights are served on two endpoints, as
`sessiond.shutdown:client+operator+shutdown`.

Each space-separated entry is a name, alone or with a suffix after a `:`. The suffix selects the
badge svcmgr stamps on that name's SEND (the badge rides through to a consumer unchanged): a kind
and rights of the provider's endpoint, which reads its badges in the kind and rights layout
([Capability Model](../../../docs/capability-model.md#kind-and-rights-pattern)).

| Suffix | Badge | Use |
|---|---|---|
| *(none)* | `0` (unbadged) | Plain SEND, for an endpoint whose server serves every client whatever its rights: a consumer can badge an unbadged SEND itself. e.g. `timed`. |
| `<kind>[+<right>]...[:grant]` | the kind and rights over identity `1` (`PROVIDED_IDENTITY`) | A kind and rights, each by the name the provider's row of svc-defs `PROVIDERS` gives it. `:grant` publishes the SEND with `GRANT`, so each recipe seeding the name receives `SEND\|GRANT`. e.g. `pwrmgr.shutdown:client+shutdown`, `sessiond.operator:client+operator+remote:grant`. |

`PROVIDERS` has a row for acpid (`client`, right `power`), crashd (`client`, right `live-core`),
pwrmgr (`client`, rights `shutdown` and `suspend`), sessiond (`client`, rights `operator`,
`shutdown`, `console` and `remote`), and stopsrc, swapd and timed (`client`, no named right).
`<name>:client` mints badge `1`: the client kind, no rights, identity `1`, on which no label that
needs a right is served. The parser refuses an entry that names a number (a raw bit position), the
stop kind (`stop`, which svcmgr alone mints), a kind or right the provider does not define (a
provider with no row defines none), a right repeated, rights served on two endpoints, or an empty
piece.

A provided name is published seed-only ([ipc-interface.md § Label
4](ipc-interface.md#label-4-query_endpoint)) when its badge has any kind or rights bit (bits 48 to
63) or the entry carries `:grant`; otherwise it
is public, and `QUERY_ENDPOINT` resolves it.

```
provides = pwrmgr.shutdown:client+shutdown pwrmgr.deny:client
```

A negative-test twin is named `<provider>.deny` and exists only to be refused, for a refusal test or
a harness that waits for the provider to serve, so a recipe that provides a name of that form is a
test feature: the image packer makes an image staging one a test image, unless it stages a
services-layer harness, which makes it a services-layer image, and the image check refuses one in
the default image ([Testing](../../../docs/testing.md) § Harnesses). A `:client` entry under another
name is no twin. pwrmgr's and acpid's default recipes provide no twin; their test recipes under
`/system/config/svcmgr/tests/`, which the svctest and usertest stagings stage over them
([Testing](../../../docs/testing.md) § Gating), add `pwrmgr.deny:client` and
`pwrmgr.shutdown.test:client+shutdown:grant`, and `acpid.deny:client` and
`acpid.power.test:client+power:grant`. sessiond's test recipe, which the svctest and ubench stagings
stage, adds `sessiond.deny:client`, and crashd's and timed's, which the svctest staging stages,
`crashd.deny:client` and `timed.test:client:grant`.

A `:grant` name is for a server whose clients hand it capabilities: sessiond's interfaces hand it
each session's end queue, death relay and stdio rings. The exceptions are `swapd.restore` and the
test entries `acpid.power.test`, `pwrmgr.shutdown.test`, `timed.test` and `stopsrc.ctl.test`: their
providers take no capability from them, and the suffix keeps each name seed-only and lets svctest
check that the provider's gate deletes the capabilities of a request it refuses; for `swapd.restore`
it also means that no process can queue calls on swapd's endpoint. A seeder of the name can send the
provider any cap it holds, of any type and with any rights, so the provider treats each received cap
as untrusted input: it checks the cap's type and rights (`cap_info`) before it keeps the cap or
forwards it, and deletes a cap it does not keep. The parser refuses a `:grant` entry as the
[`shutdown_actuator`](#shutdown_actuator) name, since the shutdown request moves no cap; a
[`stop_source`](#stop_source) may provide one, since the entry is badged.

## `log_sink`

`yes` marks the service as the system's master log sink — real-logd, the
receive-side owner of the master log endpoint. Exactly one recipe carries
`log_sink = yes`.

A log-sink service's bootstrap round is **not** assembled from `seed` or `provides`. svcmgr mints it
from the reserved log-sink sources init endows at handover (the master-log endpoint source, the SEND
on init-logd's handover endpoint, the procmgr `SEND|GRANT` death-auth source, the `KernelLog` source
and the persistent-store `Memory` source — see
[`process-lifecycle.md`](../../../docs/process-lifecycle.md)) and from its `devmgr.class.serial`,
`devmgr.class.framebuffer` and `timed` publications, and from the Notification it waits on for the
[serial clients](#serial-clients). The round has nine positional slots, carried with a presence word
as [`seed`](#seed) describes, so an absent slot rides as no cap:

| Index | Cap |
|---|---|
| 0 | `RECV` on the master log endpoint |
| 1 | `SEND` on init-logd's handover endpoint (single-use; the `HANDOVER_PULL` drain then the terminal `HANDOVER_RELEASE`, then deleted; see the [logd handover protocol](../../logd/docs/handover-protocol.md#call-shape)). Absent on a restart once init-logd has exited, which revokes svcmgr's source, or procmgr reports init reaped — no init-logd remains to pull from; present on a restart before that ([Restart Protocol § Death detection](restart-protocol.md#death-detection)) |
| 2 | badged `SEND\|GRANT` on procmgr carrying `DEATH_EQ_AUTHORITY` (logd registers per-sender death-notifications for slot reclaim; see [logd README](../../logd/README.md#bootstrap-caps)) |
| 3 | the `serial` class SEND, derived from the `devmgr.class.serial` publication (logd resolves the serial driver via `QUERY_DEVICE`; see [logd README](../../logd/README.md#bootstrap-caps)) |
| 4 | the `framebuffer` class SEND, derived from the `devmgr.class.framebuffer` publication (logd resolves the framebuffer driver via `QUERY_DEVICE`) |
| 5 | a `KernelLog` cap carrying `Read`, derived with `RIGHTS_KLOG_READ` from the endowed `KernelLog` source (logd reads the kernel's console lines through it; see [logd handover protocol](../../logd/docs/handover-protocol.md#kernel-log)) |
| 6 | the `timed` SEND, derived from the `timed` publication (logd reads the wall clock through it; see [logd sinks](../../logd/docs/sinks.md#wall-time)) |
| 7 | a signal-only copy of svcmgr's log-sink open Notification, derived with `RIGHTS_NTF_NOTIFY` (logd signals one bit per step of its start, `OWNER_STARTED`, `CONSOLE_WRITERS_OPEN` and `GATE_OPEN`, then deletes it after `GATE_OPEN`; see [Serial clients](#serial-clients) and [Restart Protocol § Log sink start and emergency print](restart-protocol.md#log-sink-start-and-emergency-print)) |
| 8 | a `Memory` cap carrying Map and Write over the persistent-store region, derived with `RIGHTS_MEM_MAP_RW` from the endowed persistent-store source (logd keeps its ring of the log in it; see [logd sinks](../../logd/docs/sinks.md#persistent-store)) |

Because these slots are svcmgr-minted, `seed` and `provides` have no
position in the round; declaring either alongside `log_sink = yes` is a
parser error. The same svcmgr-minted round drives the first launch (`cap[1]` present, history pulled
from init-logd per the [logd handover protocol](../../logd/docs/handover-protocol.md)). A slot whose
source is absent from the endowment or not published (slots 3 and 4 when no class file configured
the class, slot 5 when init held no `KernelLog`, slot 6 when no recipe provides `timed` or its
launch's retries were given up, slot 7 when svcmgr has no log-sink open Notification, slot 8 when
the boot has no persistent-store region), or whose derive fails, is absent from the round; logd
requires only `cap[0]`.
svcmgr holds the master-log source, the `KernelLog` source and the persistent-store source for
the system's life, so the round
also drives every restart (`cap[1]` absent and the history pull skipped once
init-logd has exited; present, with the pull, on a
restart before that), each relaunched logd
re-attaching a fresh RECV to the same endpoint object every sender already
targets, with `restart` and `critical` behaving as for any other service. On a
`log_sink` service's death svcmgr writes no line before the respawn, since no
logd receives until then, and writes the death's lines once the new instance
runs ([restart-protocol.md](restart-protocol.md#supervision-hierarchy)). The
one exception is a first launch that dies before its bootstrap request, whose
`died in bootstrap` line svcmgr writes at once, since init-logd still
receives on the endpoint then ([restart-protocol.md](restart-protocol.md#death-detection)).

```
binary    = /system/services/logd
restart   = on_failure
critical  = yes
namespace = none
log_sink  = yes
```

## `shutdown_actuator`

`shutdown_actuator = <name>` declares the service the system's shutdown actuator, the one service
that powers the platform off. `<name>` is one entry of the recipe's own [`provides`](#provides)
list, of the client kind carrying the right that admits the shutdown request on the service's
endpoint (`provides::actuates`; the provider's row of svc-defs `PROVIDERS` names it, and only
pwrmgr's has one, `shutdown`) and without `:grant`. When a
`critical = yes` service is permanently down, svcmgr derives a SEND stamped with that entry's
badge, which carries the right the actuator's gate tests, from the actuator's own service
endpoint, and calls
[`pwrmgr_labels::SHUTDOWN`](../../../shared/ipc/src/pwrmgr_labels.rs), the request label the
actuator serves, through it. It does not resolve `<name>` from the discovery registry, which keeps a
name's first publisher: the registry's entry for `<name>` may be another service's endpoint, or,
when the recipe also lists `<name>:client` first, the SEND that carries no right. svcmgr picks the
actuator only by this key.

The actuator is restarted, and it is a reserve service, since a wake from a system sleep runs
through it ([`reserve`](#reserve)): the parser rejects the key on a `restart = never` recipe, on one
without `reserve = yes`, a name that is not one of the recipe's `provides` entries, an entry not of
the client kind or not carrying that right, a `:grant` entry, a value of more than one name, and a
repeated key. Only the first recipe that declares the key, in reconciliation's launch order, is the
actuator; svcmgr logs each later one (`second shutdown_actuator ignored: <service>`) and launches it
as an ordinary service. An actuator whose entry holds no service endpoint (one init spawned, which
svcmgr only binds) is not recorded, and svcmgr logs `shutdown actuator <service> has no supervised
endpoint` at error.

svcmgr calls the actuator only while it runs: its entry is active and the kernel reports its
thread not exited. The actuator's service endpoint outlives it, so a call to a dead actuator would
hold svcmgr's main thread for the call's whole bound, `SHUTDOWN_ANSWER_TIMEOUT_MS`
([docs/limits.md](../../../docs/limits.md)), with no receiver to answer. An actuator whose entry is
active but whose thread has exited has a death svcmgr has not yet routed; svcmgr routes it first, so
the actuator restarts under its own `restart` policy or ends down, and then checks again. When no
actuator is recorded, or the recorded one is down (its own permanent death included), svcmgr logs
`graceful shutdown impossible` and the system continues degraded. An actuator that hangs in the
call uses up that bound too; one that dies once it has received the call ends it with an error when
procmgr tears it down.

The recognised actuator owns the death of the core set
([Supervision § Observing the Core Set](../../../docs/supervision.md#observing-the-core-set)).
svcmgr creates it pinned, with `procmgr_labels::CREATE_PINNED`, on its first launch and on every
restart, so it takes no page fault on memmgr ([Fault Handling § Default System
Pager](../../../docs/fault-handling.md#default-system-pager)); the role sets the flag, and no
recipe key does. On each launch it also serves the actuator a derivation carrying only the receive
right of the core-death queue, which the death observers of svcmgr's, memmgr's and procmgr's main
threads and address spaces post to, in the bootstrap slot after the `seed` caps and after any
debug-, stop-, entropy- and PMU-authority slots (`cap[6]` for pwrmgr). A derive that
fails, or a queue svcmgr could not make, leaves the slot absent. A recipe that declares the key but
is not recognised is created demand-paged and gets no such slot.

```
binary            = /system/services/pwrmgr
restart           = on_failure
critical          = no
namespace         = none
provides          = pwrmgr.shutdown:client+shutdown pwrmgr.suspend:client+suspend
seed              = devmgr.shutdown acpid.power logd.flush sessiond.shutdown devmgr.sleep
reserve           = yes
shutdown_actuator = pwrmgr.shutdown
```

## `debug_authority`

`yes` endows the service with procmgr's debug authority: on its first launch and on every restart,
svcmgr mints a `SEND|GRANT` on procmgr badged `procmgr_labels::DEBUG_AUTHORITY` from the un-badged
procmgr source init endows it, and delivers it in the bootstrap slot after the `seed` caps (after a
`provides` service's own RECV and its seeds; `cap[0]` for a service with neither). A derive that
fails leaves the slot absent. The authority serves procmgr's `REGISTER_CRASH_SERVICE`,
`ATTACH_PROCESS`, `LIST_PROCESSES`, `DETACH_PROCESS`, `MAKE_RESIDENT`, `MAKE_PRIVATE`, `SNAPSHOT`,
`QUERY_RESIDENCY`, `CRASH_REPORTER` and `HOLD_FAULTED` ([procmgr IPC
Interface](../../procmgr/docs/ipc-interface.md) § Crash Endpoint and Debug Authority, § Label 63:
`CRASH_REPORTER`); this key is the only path that mints it, so an image whose recipes set it nowhere
has no attach path. A holder declares itself undebuggable to procmgr itself (`DECLARE_NO_DEBUG`), so
no holder attaches to another or to itself. The crash service's recipe, `crashd.svc`, sets it
([services/crashd/README.md](../../crashd/README.md)), as does the GDB stub's template,
`system/config/svcmgr/debug/gdbstub.svc` ([services/gdbstub/README.md](../../gdbstub/README.md)).

`debug_authority = yes` alongside `log_sink = yes` is a parser error: the log sink's round is
minted from the log-sink sources and has no slot for it.

```
binary          = /system/services/crashd
restart         = on_failure
critical        = no
namespace       = none
debug_authority = yes
```

## `stop_authority`

`yes` endows the service with svcmgr's stop authority: on its first launch and on every restart,
svcmgr mints a SEND on its own stop endpoint badged `stop_labels::STOP_BADGE` (the stop kind over
identity 0) and delivers it in the bootstrap slot after the `seed` caps and, for a `debug_authority
= yes` service, after the debug-authority slot. A derive that fails leaves the slot absent. The stop
kind is the only kind that serves svcmgr's `STOP_CANDIDATE`, `LIST_CANDIDATES` and
`LIST_STOP_SOURCES` ([ipc-interface.md § Stop authority](ipc-interface.md#stop-authority)): the
holder learns which services it may stop, with each one's memory usage, and has svcmgr stop one, and
it learns the [stop sources](#stop_source), each reached through a SEND svcmgr derives for it.
svcmgr does the stopping, through the process handle it holds as the service's creator, so the
holder never holds a kill authority, and stops only what the [`oom_stop`](#oom_stop) rule allows.
This key is the only path that mints the cap.

`stop_authority = yes` alongside `log_sink = yes` is a parser error, as for `debug_authority`. A
holder has a core role, so no holder stops another or itself. A holder with
`restart = never` is allowed: svctest's recipe sets the key.

## `entropy_authority`

`yes` endows the service with the kernel's entropy-contribution authority: on its first launch
and on every restart, svcmgr derives a copy of the `EntropyControl` source init endows it
([ipc-interface.md § Handover endowment](ipc-interface.md#handover-endowment-bootstrap-rounds)),
carrying `Contribute`, the type's one right, and delivers it in the bootstrap slot after the `seed`
caps and, for a service that sets them, after the debug-authority and stop-authority slots. A
source init could not endow, or a derive that fails, leaves the slot absent. The capability
serves `SYS_ENTROPY_CONTRIBUTE`, which mixes bytes into the kernel pool with no entropy credit
([docs/capability-model.md § `EntropyControl`](../../../docs/capability-model.md#entropycontrol));
this key is the only path that delivers it, and svcmgr never publishes the source.

One service holds the authority. svcmgr keeps the key on the first recipe that sets it in launch
order (`svcmgr_defs::keep_one_entropy_holder`) and clears it on every later one, which it launches
without the capability and logs (`second entropy_authority ignored: <name>`). The
default image's holder is entropyd ([services/entropyd/README.md](../../entropyd/README.md)).

`entropy_authority = yes` alongside `log_sink = yes` is a parser error, as for `debug_authority`.
The key is a core role, so the [`oom_stop`](#oom_stop) rule never stops the holder.

```
binary            = /system/services/entropyd
restart           = on_failure
critical          = no
namespace         = none
seed              = devmgr.class.hwrng
entropy_authority = yes
```

## `pmu_authority`

`yes` endows the service with the kernel's performance-counter authority: on its first launch and on
every restart, svcmgr derives a copy of the `PmuControl` source init endows it ([ipc-interface.md §
Handover endowment](ipc-interface.md#handover-endowment-bootstrap-rounds)), carrying `Configure`,
the type's one right, and delivers it in the bootstrap slot after the `seed` caps and, for a service
that sets them, after the debug-, stop- and entropy-authority slots. A source init could not endow,
a source svcmgr has deleted, or a derive that fails, leaves the slot absent. The capability serves
`SYS_CAP_INFO`'s counter description, `SYS_PMU_CONFIGURE` and `SYS_PMU_BIND`, through which the
holder programs a CPU's counters and grants its own threads their reads ([docs/capability-model.md §
`PmuControl`](../../../docs/capability-model.md#pmucontrol)); this key is the only path that
delivers it, and svcmgr never publishes the source.

One service holds the authority. svcmgr keeps the key on the first recipe that sets it in launch
order (`svcmgr_defs::keep_one_pmu_holder`) and clears it on every later one, which it launches
without the capability and logs (`second pmu_authority ignored: <name>`).

Once it has read the recipes at the handover, whatever the scan's outcome, svcmgr deletes the
source when no recipe it keeps sets the key and no first launch of one waits, to be retried or
held, and logs `PmuControl source deleted` at debug: a system that measures nothing keeps no
counter authority past the scan. A first launch that waits keeps the source until it lands or is
given up, and svcmgr checks again after each retry of the first launches. The default image sets the
key on no recipe, so it holds none; svctest's recipe sets it, for its `pmu_authority` phase.

`pmu_authority = yes` alongside `log_sink = yes` is a parser error, as for `debug_authority`. The
key is a core role, so the [`oom_stop`](#oom_stop) rule never stops the holder.

## `session_creator`

`yes` makes svcmgr set `procmgr_labels::CREATE_SESSION_CREATOR` on the service's create, on its
first launch and on every restart, on its own procmgr cap: procmgr honours the flag only from a
fatal service, which svcmgr is. procmgr's reply carries a session creator as its last cap: a
`SEND|GRANT` on procmgr's endpoint of kind `procmgr_labels::SESSION_CREATOR`, with every right of
the kind, naming the new instance ([procmgr IPC
Interface](../../procmgr/docs/ipc-interface.md) § Session creator). A create made on it is the
instance's own create, and one that starts an app's hidden entry is admitted whatever the
instance's identity. svcmgr delivers it in the bootstrap slot after the `seed` caps, after any
debug-, stop-, entropy- and PMU-authority slots and the shutdown actuator's core-death slot, and
before the [`stop_endpoint`](#stop_endpoint) slot and the shutdown endpoint's
([`provides`](#provides)) (`cap[5]` for sessiond, after its four seeds). A launch that fails after
the create deletes it with the rest of the round; svcmgr keeps no copy, so a restart's create mints
the next instance its own, and the old one names a process that is gone.

`session_creator = yes` alongside `log_sink = yes` is a parser error: the log sink's round is
minted from the log-sink sources and has no slot for it. The key is not a core role: a holder is
stopped as the [`oom_stop`](#oom_stop) rule allows, and the authority dies with it. sessiond's
recipes set it, since sessiond creates each session's leader on it
([services/sessiond/README.md](../../sessiond/README.md)).

```
provides        = sessiond.operator:client+operator+remote:grant
session_creator = yes
```

## `stop_source`

`program` makes the service a stop source of the program class ([Session Supervision § Stop
Sources](../../../docs/session-supervision.md#stop-sources)): a service that holds kill authority
over a set of processes and offers a stop-authority holder the stop of them. It serves the shared
stop labels (`ipc::stop_labels`) on its service endpoint, or on a stop endpoint of its own when its
recipe sets [`stop_endpoint`](#stop_endpoint), on a badge of the stop kind alone, the rows its
request gate takes from `stop_labels::rows`. While an instance runs, svcmgr lists it in
`LIST_STOP_SOURCES` ([ipc-interface.md § Label 7](ipc-interface.md#label-7-list_stop_sources)) with
the class this key names and a SEND on that endpoint badged `stop_labels::STOP_BADGE`. The class is
read from the recipe, never from the source, so a source cannot claim the service class to delay its
own stop. `program` is the one value; any other is a parser error. sessiond's recipe sets it, the
default image's program-class source ([services/sessiond/README.md](../../sessiond/README.md)); the
`stopsrc` test fixture's does too ([service-modes §
stopsrc](../../fixtures/service-modes/README.md#stopsrc)).

The key is a core role, so the [`oom_stop`](#oom_stop) rule never stops a source and
`LIST_CANDIDATES` never lists one. The parser rejects it on a recipe without `provides`, since a
source is reached on its service endpoint; on one with a bare `provides` entry, since a bare entry
publishes an unbadged SEND, from which any holder could derive a SEND badged with the stop kind, so
every entry names a kind; and with `restart = never`,
since a source that ends is then gone for the rest of the boot, and svcmgr lists only a running
source.

svcmgr creates each instance of a source contained, on its launch and on every restart
(`procmgr_labels::CREATE_CONTAIN`,
[procmgr IPC Interface § Process Tree](../../procmgr/docs/ipc-interface.md#process-tree)): when the
instance ends, procmgr destroys what is left of its subtree, so no process the source started
outlives it, a candidate it listed is gone with it, and its next instance starts with none.

```
binary      = /system/tests/fixtures/service-modes
argv        = service-modes stopsrc
restart     = always
critical    = no
namespace   = universal
provides    = stopsrc.ctl:client stopsrc.ctl.test:client:grant
stop_source = program
```

## `stop_endpoint`

`yes` gives a [`stop_source`](#stop_source) a stop endpoint apart from its service endpoint, so its
answers to a stop-authority holder do not queue behind its other callers ([Session Supervision §
Stop Sources](../../../docs/session-supervision.md#stop-sources)). svcmgr creates the endpoint at
the service's first launch and holds its original for the service's life, as it holds the provided
endpoint, so a SEND on it that is still held reaches the next instance. On every launch it serves
the instance a derivation of it carrying the receive right alone, in the bootstrap slot after the
`seed` caps, any authority slots and the session creator, before the shutdown endpoint's when it has
one (`cap[6]` for sessiond, after its four seeds and its session creator), and `LIST_STOP_SOURCES`
hands a stop-authority holder the stop-badged SEND on this endpoint in place of one on the service
endpoint. svcmgr publishes no name on it, so the only SENDs on it are those the stop-source list
hands out. A create or derive that fails fails the launch.

The parser rejects `yes` on a recipe without `stop_source`, since only a stop source is listed.
sessiond's recipe sets it: its stop thread is the stop endpoint's one receiver
([services/sessiond/README.md](../../sessiond/README.md)).

```
provides      = sessiond.operator:client+operator+remote:grant
stop_source   = program
stop_endpoint = yes
```

## `oom_stop`

`yes` opts the service in to being stopped by a [`stop_authority`](#stop_authority) holder, and
makes svcmgr ask procmgr for a node handle to the service's memory budget node at each create
(`CREATE_NODE_HANDLE`), through which `LIST_CANDIDATES` reads its usage. Opting in is not enough:
svcmgr stops a service only when this rule, `svcmgr_defs::stop::stop_refusal`, allows it,
refusing for the first row that applies:

| Row | The service | Refused because |
|---|---|---|
| 1 | was started by init (memmgr, procmgr, devmgr, vfsd), so svcmgr only binds it | not launched by svcmgr |
| 2 | has `restart = never`, so a stop would end it for good | never restarted |
| 3 | has `critical = yes` | the system is not viable without it |
| 4 | holds a core role: `log_sink`, `debug_authority`, `stop_authority`, `entropy_authority`, `pmu_authority`, `reserve`, `shutdown_actuator` or `stop_source` | the system's log, crash reporting, stopping, shutdown, entropy contribution and measurement rest on it |
| 5 | does not set `oom_stop = yes` | not opted in |

Eligibility is read from the recipe's keys alone, never from the service's name. The parser
applies the same rule to a recipe that sets `oom_stop = yes`, as a service svcmgr launches, and
rejects one the rule refuses (`oom_stop = yes` with `restart = never`, `critical = yes`, or a
core role), naming the reason, so an opt-in that could never take effect is an error where it is
written. The parser cannot tell a recipe of a service init starts from one svcmgr launches, so it
applies the rule to that recipe too: each of them sets `restart = never` and `critical = yes`, so
setting the key there is a parse error, and svcmgr then refuses to bind the service's registration
as one registered without definition (§ Reconciliation).

A stop is routed as the death `EXIT_KILLED` through the service's restart policy and budget, so
an `on_failure` or `always` service restarts while its budget lasts
([Restart Protocol](restart-protocol.md)).

```
binary    = /system/tests/fixtures/service-modes
argv      = service-modes crasher worker-fault
restart   = on_failure
critical  = no
namespace = none
provides  = crasher.worker
oom_stop  = yes
```

## `reserve`

`yes` creates the service inside memmgr's system reserve: svcmgr sets procmgr's
`CREATE_RESERVE` on each create, so the service's budget node is a reserve node, which may take
the free pages memmgr keeps in reserve
([memmgr Memory Pool § Distribution policy](../../memmgr/docs/memory-pool.md#distribution-policy);
[procmgr IPC Interface](../../procmgr/docs/ipc-interface.md) § Messages, **Memory max and
reserve**). procmgr honours the flag because svcmgr's own node is a reserve node. Without the key
a service svcmgr launches is outside the reserve. The key acts on svcmgr's creates only: a service
init starts is placed by init, and init's children (devmgr, vfsd and svcmgr) are reserve nodes
without it. A reserve service has a core role, so no stop-authority holder stops it.

A service is a reserve service when it acts to end a memory-pressure episode, or when a reserve
service calls it on that path: outside the reserve, a first touch of its heap or stack while the
free pool is at the reserve is declined and kills it, and svcmgr's create of its next instance is
refused while the pool stays there. svcmgr then holds the restart in a memory wait and retries it
as memory comes free, the death charged to the restart budget once, until the wait's limit of timed
retries leaves it down ([Restart Protocol § Decision tree](restart-protocol.md#decision-tree), the
memory wait); a reserve service's create procmgr refuses for want of memory leaves it permanently
down, and a `critical = yes` one shuts the system down, except the log sink's, whose restart waits
on any failure of its create until `LOG_SINK_RETRY_LIMIT` timed retries leave it down (the same
section, the log sink's wait). Seven recipes of the default image set the key. oomd's lists and
stops services ([services/oomd/docs/operation.md](../../oomd/docs/operation.md)), sessiond's lists
and stops sessions and jobs ([docs/session-supervision.md](../../../docs/session-supervision.md)),
crashd's reports, holds and dumps a fault memmgr declined for want of memory
([services/crashd/docs/operation.md](../../crashd/docs/operation.md) § Hold), and logd's receives
the lines each of the three writes with a synchronous call
([services/logd/README.md](../../logd/README.md)), and swapd's writes chunks out at `CRITICAL` and
restores them ([services/swapd/README.md](../../swapd/README.md)).

A service on the path of a wake from a system sleep is a reserve service too: from the `SUSPEND` of
the swap disk's driver to its `RESUME`, no page can come back from disk or leave for it, so the
machine must come back whatever its memory ([memmgr Memory Pool § Disk
tier](../../memmgr/docs/memory-pool.md#disk-tier), **A system sleep**). That is why pwrmgr's and
acpid's recipes set the key, and why a shutdown actuator's must: pwrmgr takes the machine through
the sleep, and acpid prepares the hardware for it and handles its events after the wake, all while
the disks are held. pwrmgr's pages are never evicted without it, since svcmgr creates it pinned, but
outside the reserve memmgr refuses its growth at the growth floor, which ends it, and its restart
waits for memory as above. The cost is a reserve service's: with the whole reserve spent, the create
of pwrmgr's next instance is refused and it stays down for good, where outside the reserve its
restart would have waited.

With logd in the reserve, every `critical = yes` service is a reserve node. The rule reaches past
svcmgr's recipes: vfsd creates blockd, which swapd's start takes its partition through, in the
reserve, and the servers a reserve service's restart reads its binary through are reserve nodes
too, devmgr creating the block drivers in the reserve and vfsd the root mount's filesystem driver,
so the restart takes no memory outside the reserve; the walk to the binary of a restart, warm since
the first start walked it, is refused for want of memory only for a path that start did not reach,
and the restart then waits as any service's does ([memmgr Memory Pool § Distribution
policy](../../memmgr/docs/memory-pool.md#distribution-policy), **System reserve**; [Restart Protocol
§ Decision tree](restart-protocol.md#decision-tree)).

## `private_image`

`yes` loads the service's image private: svcmgr sets procmgr's `CREATE_PRIVATE_IMAGE` on each
create ([procmgr IPC Interface](../../procmgr/docs/ipc-interface.md) § Label 1
(**Private image**)). Without the key a demand-paged service attaches its text and read-only data
shared with the binary's other instances, and a process that maps that text can observe by cache
timing which of its code runs. A service that holds keys sets it. The key is not a core role: it
does not affect whether a stop-authority holder may stop the service.

## `state`

`yes` gives the service a state directory on the root partition, `/data/machine/state/<name>`
(`svcmgr_defs::state_dir`, `<name>` the recipe's file name without `.svc`), for the machine state
the service keeps across its restarts and across boots
([docs/filesystem-layout.md](../../../docs/filesystem-layout.md) § The machine's tree). Before each
launch and each restart walks the service's namespace and `cwd`, svcmgr looks the directory up and
makes it when it is absent, through its own universal root, so a full volume fails no launch whose
directory is there; it uses no other authority, and a directory already there is kept with its
contents. A launch or restart that can neither make nor find the directory fails as a failed
namespace walk does. The namespace must reach the directory: `universal`, or a `subtree:` whose path
is the directory or a directory above it, compared by whole components. Any other namespace, `none`
included, is a parser error. A subtree on the directory itself confines the service to its own
state:

```
namespace = subtree:/data/machine/state/crasher-worker:LOOKUP+STAT+READ+WRITE+MUTATE_DIR
state     = yes
```

## Device class files

devmgr's device classes are configured from class files, not from source. svcmgr reads the signed
`index` of `/system/config/devmgr/classes/` and every `<class>.class` file it names, shipped from
`rootfs/system/config/devmgr/classes/`, each through procmgr's `READ_VERIFIED` in the configuration
role, before it sends `SET_DRIVERS_DIR`; it parses only the verified bodies. A named file that is
missing or refused is reported and passed over, a file of the directory the index does not name is
reported and not read, and an index that is missing or refused leaves no class configured. The files
are signed as the recipes are, the index under `/system/config/devmgr/classes/index`. For each file
it sends devmgr `devmgr_labels::MINT_CLASS_SEND`, on a derivation of its endowed badge-0
devmgr-registry source whose client badge carries `CLASS_AUTHORITY`, and publishes the class of the
badge devmgr replies with seed-only as `devmgr.class.<stem>`, `<stem>` being the file name without
`.class` (`ipc::published_names::DEVMGR_CLASS_PREFIX`). A service reaches a class only when its
`seed` line names that publication. svcmgr derives each seed of it from the same source, with that
badge and a holder number it gives no other seed of the boot, a restarted instance's included, so a
client's share of what devmgr keeps for a class is its own; the derive asks devmgr nothing. A file
that cannot be parsed, or whose class devmgr refuses, is logged and skipped. Each report of a file
or an index svcmgr does not read, a file it cannot parse, or a class it does not configure or
publish is a line at warn naming the file's install path, and a pass that configures no class names
the directory, as the recipes' reports do (§ Reconciliation); a boot that logs one fails `cargo
xtask run --runs` the same way. The files are read through vfsd and the classes minted by devmgr,
and either found dead ends the pass ([restart-protocol.md § Death
detection](restart-protocol.md#death-detection)).

The grammar is the `.svc` grammar: line-oriented `key = value`, `#` comments, an unknown or
repeated key an error. The class name is the `class` key, or the file stem (the file name without
`.class`) when the key is absent: 1 to `ipc::devmgr_labels::MAX_CLASS_NAME_BYTES` (32) bytes of
`[a-z0-9_-]`. A second file may name an existing class with its own `grants`, and publishes a
differently attenuated SEND on that class under its own stem: `serial-deny.class`
(`class = serial`, `grants = client`) publishes `devmgr.class.serial-deny`, through which a
`QUERY_DEVICE` reply carries no right. The keys:

| Key | Required | Value |
|---|---|---|
| `class` | no | The class name (default the file stem) |
| `grants` | yes | `client`, then `+<right>` for each right, none repeated: the client kind of the class's driver endpoint and the rights a `QUERY_DEVICE` reply through the class SEND carries (`devmgr_labels::driver_badge`), each right by the name the class's row of svc-defs `class::CLASSES` gives it |

The parser refuses another kind, a right the class's row does not name (a class with no row names
none, so only `client` is read for it), a raw bit position, a right repeated, and an empty piece.
devmgr mints the class SEND with a badge of its class kind carrying those rights over the class's
slot (`devmgr_labels::class_badge`), of holder 0. The shipped classes:

| Class | `grants` |
|---|---|
| `block` | `client+mount` (`blk_labels::MOUNT_AUTHORITY`) |
| `serial` | `client+write+read` (serial `WRITE`, `READ`) |
| `framebuffer` | `client+write` (framebuffer `WRITE`) |
| `rtc` | `client+read` (rtc `READ`) |
| `input` | `client+read` (input `READ`) |
| `hwrng` | `client+read` (hwrng `READ`) |
| `debug-port` | `client+write+read` (serial `WRITE`, `READ`) |

init requests the `block` class SEND itself, for vfsd's root mount.

## Reconciliation

At `HANDOVER_COMPLETE` svcmgr reads the recipes of `/system/config/svcmgr/services/`, parses each
`<name>.svc`, and reconciles against the pending-registration table
(substrate triples parked from the handover endowment):

| Definition | Pending registration | Outcome |
|---|---|---|
| present | present | **bind only** — bind both death observers through the endowed thread cap and observer cap (devmgr and vfsd; memmgr's and procmgr's are bound at svcmgr's start on the core-death queue, [Supervision § Observing the Core Set](../../../docs/supervision.md#observing-the-core-set)); record the recipe's fixed fields on a `ServiceEntry` and its argv/env/cwd/seed, log-sink, debug-authority, stop-authority, entropy-authority, PMU-authority, `oom_stop`, `reserve`, `private_image`, `state` and `session_creator` flags, `stop_source` class, and scheduling fields in the parallel `RestartRecipe` table for restart use. |
| present | absent | **launching** — svcmgr launches the service via [`definitions::launch`](../src/definitions/launch.rs): walk `binary`, `CREATE_FROM_FILE` with argv/env, the scheduling fields and the create flags `reserve`, `oom_stop`, `stop_source` and `private_image` ask for (`CREATE_RESERVE`, `CREATE_NODE_HANDLE`, `CREATE_CONTAIN`, `CREATE_PRIVATE_IMAGE`), `CONFIGURE_NAMESPACE` with the namespace+cwd (the state directory made first for `state = yes`), bind both death observers (whatever the `restart` policy, so they are in place before the thread runs; a bind that fails destroys the child and the launch fails), `START_PROCESS`, serve the seed bootstrap rounds, and record a `ServiceEntry`. A create that failed because the binary was not read is made again within a bound ([Restart Protocol § Launch retry](restart-protocol.md#launch-retry)). |
| absent | present | **warn** — `registered without definition: <name>`, and svcmgr does not bind it. svcmgr has no recipe; an endowed name without a matching `.svc` is a configuration error. |

svcmgr reads the directory's signed `index` file through procmgr's `READ_VERIFIED` in the
configuration role, then each file the index names the same way, refuses a body whose SHA-512 is not
the one its index line holds, and parses only the bodies it accepts. It reports and passes over a
named file that is missing, refused, or whose body does not match its line, as it does a file that
does not parse, and reports the files of the directory the index does not name without reading them.
The filesystem driver, which svcmgr does not trust, gives the listing, so svcmgr reads its first
`MAX_DIR_ENTRIES` (4096) entries, reports a longer one as cut, names the first `UNNAMED_KEPT` (16)
files the index does not name on a line each, and gives the others as a count
([`shared/unnamed-files`](../../../shared/unnamed-files/README.md)); a listing that fails is
reported as such. When the index is missing or refused it reads no file of the directory: no recipe
is launched, and each service init registered is reported as registered without definition. Each of
these reports is a line at warn naming the install path of the file, or of the index or the
directory, and svcmgr logs no line naming a path of the directory at warn or a more severe level for
any other event: `cargo xtask run --runs` fails a boot that logs one, before or after its pass
marker ([xtask/README.md](../../../xtask/README.md#cargo-xtask-run) § `cargo xtask run`), so the
level and the path are fixed parts of these lines.

svcmgr launches the **launching** entries in launch order, which
`svcmgr_defs::launch_order` computes over every parsed recipe: providers (a non-empty
`provides`) ahead of pure consumers, each group in service-name order, and among the providers
each one after every provider whose name it seeds. svcmgr publishes a provided name only once
its provider has launched, a seed cycle's reservations below aside, so this order is what lets one
provider seed another's name: pwrmgr seeds `acpid.power`, so acpid launches first. A seed naming
a name no recipe provides orders nothing. The serial clients and the recipes that seed their names
come after every other launching entry, once the log sink has opened its console writers
([Serial clients](#serial-clients)).

When providers seed each other in a cycle, the first of them in name order is placed first, ahead
of the providers of the cycle it seeds (`svcmgr_defs::seed_cycle::seeded_ahead`). Before it
launches any recipe, svcmgr creates the endpoints of each provider seeded so, the shutdown endpoint
among them when it has one ([`provides`](#provides)), and reserves the provider's names on them
seed-only, logged `seed cycle: <provider> endpoint created, seeder=<seeder>` at info. The seed then
resolves, at the seeder's launch and at each of its restarts, and a call made through it waits in
its endpoint's queue, svcmgr holding the endpoint's source, until the provider launches and receives
on it. `QUERY_ENDPOINT` finds a public name of the provider from its launch, as any provider's. A
pre-creation that fails is logged at warn and leaves nothing reserved, and the seed resolves to
nothing at the seeder's launch. When the provider's first launch is given up, svcmgr removes the
reserved names and deletes the endpoints' sources, logged `seed cycle: <provider> endpoint deleted`
at info, so the calls waiting in the queues and every later call through the seed fail with
`NoReceiver` ([Restart Protocol § Launch retry](restart-protocol.md#launch-retry)). Outside a cycle
no endpoint is created before its provider's launch.

A member of a seed cycle therefore must not call a peer of the cycle before the member has taken
its bootstrap rounds: svcmgr serves a launch's rounds before it launches the next recipe, so such a
call waits for good on a peer launched after the member.

The order promises only which launch is attempted first, within the one pass:

- A provider launches whether or not the launch of a provider it seeds from succeeded; the seed
  of a provider whose launch failed is unresolved at its launch, as any unresolved seed is.
- A launch whose create failed because the binary was not read is made again within a bound, and
  each launch a seed of which names a name it provides is held, logged, until it has launched or
  its retries are given up ([Restart Protocol § Launch
  retry](restart-protocol.md#launch-retry)); a provider earlier in the order holds a later one,
  never the reverse. The log sink, which declares no seed, is held so behind a launch providing
  `timed`, the publication its round resolves (`svcmgr_defs::LOG_SINK_RESOLVES`).
- A **bind only** service, which init already launched, is not launched again, so its place in
  the order does nothing.
- A restarted service's seeds are resolved again at its restart, from what the registry then
  holds; a provider's endpoints, and so its published names, outlive its restarts.

Out of memory changes two outcomes. When the scan has no room for the list of parsed recipes, it
launches nothing and releases every pending registration's thread cap: each endowed service runs
on unsupervised, and none is reported as a configuration error. When a **bind only** entry's
`ServiceEntry` or restart recipe cannot be built, svcmgr logs `<name> runs unsupervised: no
memory for its entry` and releases that thread cap; a **launching** entry in the same state is
not launched. A recipe the heap cannot copy at parse time is dropped like a malformed one.

A vfsd found dead before or during the scan, which reads through vfsd, ends reconciliation as a
scan with no room for the parsed list does: nothing is recorded or launched, every pending
registration is released, and svcmgr routes vfsd's death as system death
([restart-protocol.md § Death detection](restart-protocol.md#death-detection)) on a critical line
naming the directory, so this pass too is reported as the others are.

## Serial clients

A **serial client** is a recipe, other than the log sink's, that seeds `devmgr.class.serial`: it
writes the console through the serial driver, as the terminal and svctest do. init-logd writes the
UART by direct port writes until it acknowledges the log sink's `HANDOVER_RELEASE`, and the two
writers share no lock, so a serial client's bytes written in that window would land inside
init-logd's lines ([console model](../../../docs/console-model.md) § Ownership across the boot
lifecycle). svcmgr therefore launches the serial clients after every other **launching** entry,
and only once the log sink has opened its console writers, which it does once init-logd has
acknowledged the release, or once its handover attempts have ended without that
([logd handover protocol](../../logd/docs/handover-protocol.md#startup-ordering)). A recipe that
seeds a name a deferred recipe provides is deferred with it, after its provider, so launch order
holds among the deferred recipes too (`svcmgr_defs::serial_clients::defer_serial_clients`).

svcmgr creates a Notification at its start, adds it to its main wait set
([ipc-interface.md § Death notification](ipc-interface.md#death-notification)), and gives the log
sink a signal-only copy in slot 7 of its round ([`log_sink`](#log_sink)) on every launch. The log
sink signals one bit per step of its start (`logd_codec::sink_open`): `OWNER_STARTED` once its
owner thread has started, `CONSOLE_WRITERS_OPEN` once its writers are open, and `GATE_OPEN` once its
owner's gate is open, then deletes it. svcmgr releases the serial clients on `CONSOLE_WRITERS_OPEN`
alone (`svcmgr_defs::serial_clients::writers_open`), so a bit signalled for another step releases
nothing; it reads the others to record the instance's start and to watch a restarted instance's
gate ([restart-protocol.md § Log sink start and emergency
print](restart-protocol.md#log-sink-start-and-emergency-print)). It clears the
Notification before each log-sink start, and a `CONSOLE_WRITERS_OPEN` bit cleared so still releases
the serial clients. svcmgr's wait ends by one of three exits
(`svcmgr_defs::serial_clients::SinkOpenWait`), each logged on its own line before the serial
clients launch:

| Exit | Line | Level |
|---|---|---|
| the log sink signals | `serial clients released: log sink open` | info |
| no log-sink instance runs or waits to launch: no recipe sets `log_sink`, its launch failed or was given up, or it is marked down | `serial clients released: no log sink runs` | info |
| `SINK_OPEN_BOUND_MS` (8000 ms) passes with no signal | `serial clients released: no log sink open signal in 8000 ms` | warn |

The bound is derived from the log sink's handover bounds
([logd handover protocol](../../logd/docs/handover-protocol.md#call-shape) § Call shape): when
init-logd answers none of its calls, the attempts end after at most three calls of
`HANDOVER_CALL_TIMEOUT_MS` (1000 ms; the pull, the release's last attempt, which can start just
before the release's retry budget ends, and the pull that follows a release that ran out) and the
retry budget `RELEASE_RETRY_BUDGET_US` (1 s), 4000 ms in all. The bound is twice that: the
second half covers the log sink's steps before the handover (its bootstrap round, its journal's
bounds from memmgr, and its resolution of the serial and framebuffer drivers through devmgr, which
takes the driver devmgr serves at once and waits for none to appear, and which `DRIVER_RESOLVE_MS`
(1000 ms) bounds together), which take a fraction of a second on a healthy boot.
The bound is a tuning bound: running out costs only the order it keeps, and the serial clients
then can write beside init-logd. It shares the main loop's timed wait with a restart waiting for
memory ([restart-protocol.md § Decision tree](restart-protocol.md#decision-tree)), so svcmgr serves
its endpoint and routes deaths throughout the wait.

A log sink that dies before it signals is waited for through its restart, under the same
deadline, a restart waiting for memory included; one marked down ends the wait by the second exit.
A restarted log sink signals again once its writers are open, which svcmgr, with no serial client
left to launch, ignores. When svcmgr could not create the Notification or add it to its wait set,
which it logs at warn, no recipe is deferred and slot 7 is absent from the log sink's round.

The shutdown actuator can be a serial client, or seed a name one provides, and is then recorded only
once they launch. A graceful shutdown that a `critical` service's unrecoverable death starts while
the serial clients wait, and no actuator is recorded, is held until they have launched, with the
line `graceful shutdown held until the serial clients launch`; with the actuator recorded it starts
at once ([restart-protocol.md § Death detection](restart-protocol.md#death-detection)).

With no log-sink instance there is no handover: init-logd writes the UART for the life of the
boot, and the serial clients, launched at once, can write inside its lines. svcmgr logs
`monitoring <n> service(s) after reconciliation` once the serial clients have launched.

## Relevant Design Documents

| Document | Content |
|---|---|
| [README.md](../README.md) | Component scope, responsibilities, restart policy |
| [ipc-interface.md](ipc-interface.md) | handover endowment, `HANDOVER_COMPLETE`, `PUBLISH_ENDPOINT` / `QUERY_ENDPOINT`, `STOP_CANDIDATE` / `LIST_CANDIDATES` / `LIST_STOP_SOURCES` |
| [restart-protocol.md](restart-protocol.md) | Restart sequencing, shared spawn primitives, criticality semantics |
| [shared/ipc/src/published_names.rs](../../../shared/ipc/src/published_names.rs) | `published_names` constants |
| [shared/ipc/src/svcmgr_labels.rs](../../../shared/ipc/src/svcmgr_labels.rs) | `svcmgr_labels::*` |
| [shared/ipc/src/svcmgr_errors.rs](../../../shared/ipc/src/svcmgr_errors.rs) | `svcmgr_errors::*` |
| [shared/ipc/src/stop_labels.rs](../../../shared/ipc/src/stop_labels.rs) | `stop_labels::*` |

---

## Summarized By

[Fault Handling](../../../docs/fault-handling.md), [Process
Lifecycle](../../../docs/process-lifecycle.md), [Session
Supervision](../../../docs/session-supervision.md),
[services/crashd/README.md](../../crashd/README.md), [crashd
Operation](../../crashd/docs/operation.md), [init Bootstrap
Stages](../../init/docs/bootstrap.md),
[services/logd/README.md](../../logd/README.md), [logd handover
protocol](../../logd/docs/handover-protocol.md), [logd IPC
interface](../../logd/docs/ipc-interface.md),
[services/pwrmgr/README.md](../../pwrmgr/README.md),
[services/svcmgr/README.md](../README.md), [svcmgr IPC
Interface](ipc-interface.md), [Restart Protocol](restart-protocol.md),
[services/svctest/README.md](../../svctest/README.md)
