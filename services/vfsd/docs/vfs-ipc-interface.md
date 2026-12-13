# vfsd Service Interface

IPC interface vfsd exposes on its un-badged **service endpoint**.
Four labels: `MOUNT`, `UNMOUNT`, `GET_SYSTEM_ROOT_CAP`, and
`GET_SWAP_PARTITION`. The namespace surface (`NS_LOOKUP` / `NS_FORWARD` /
`NS_STAT` / `NS_READDIR` against the synthetic system root) lives on a separate endpoint and is
specified in
[`shared/namespace-protocol/README.md`](../../../shared/namespace-protocol/README.md);
the synthetic-root composition that backs it is described in
[`namespace-composition.md`](namespace-composition.md).

The system-root cap is requested by init via
`vfsd_labels::GET_SYSTEM_ROOT_CAP`. vfsd self-mounts root before any
service thread starts receiving, so the pull blocks until the root
filesystem is up; if the self-mount failed, vfsd replies `NO_MOUNT`
and init FATALs. Vfsd derives a fresh badged SEND on its own namespace
endpoint addressing `NodeId::ROOT` at full namespace rights and replies
with it. Init holds the cap as the seed for all later namespace-cap
distribution; children of init receive a `cap_copy` of it via
`procmgr_labels::CONFIGURE_NAMESPACE` (see
[services/init/docs/bootstrap.md](../../init/docs/bootstrap.md#root-acquisition)).
Clients consume it via
`std::os::seraph::root_dir_cap()`. Vfsd holds no namespace cap on
procmgr's behalf — there is no boot-time push.

vfsd self-mounts the Seraph root partition at `/` at startup, then mounts the EFI System
Partition at `/esp` and the data partition at `/data/owners` (both best-effort); additional
partitions are discovered by their type GUID, not by a config file (see
[docs/storage.md](../../../docs/storage.md#gpt-role-guid-discovery)).
Label `12` on the service endpoint is reserved and MUST NOT be reused for an unrelated request.

---

## Endpoint

vfsd holds the receive side of one un-badged service endpoint,
created and delivered by init at vfsd's bootstrap (round 1, `caps[0]`). Round 1 also
carries the boot device record, six data words laid out by
[`shared/ipc/src/vfsd_bootstrap.rs`](../../../shared/ipc/src/vfsd_bootstrap.rs). vfsd exits at
bootstrap on a round 1 without a well-formed record, stores the record with its capabilities, and
logs it at startup (`boot ESP` and `boot controller`). It takes the boot disk from the record:
without its ESP part, or without exactly one held disk at its location carrying that ESP, there
is no boot disk, no partition takes any role, and the root self-mount fails
([storage.md](../../../docs/storage.md#gpt-role-guid-discovery)).
Init holds a SEND badged with the seed right for `GET_SYSTEM_ROOT_CAP`
during boot; it issues no `MOUNT`, since vfsd self-mounts root (see
[services/init/docs/bootstrap.md](../../init/docs/bootstrap.md#per-stage-authority-transfers)).
At handover init endows svcmgr with four more SENDs on the endpoint, each
badged and so not re-badgeable: one carrying `MOUNT_AUTHORITY` alone,
which svcmgr publishes seed-only as `vfsd.mount`, one carrying
`DENY_BADGE` (`1`, no rights), published seed-only as `vfsd.deny`, one
carrying `SWAP_AUTHORITY` alone, published seed-only as `vfsd.swap`, and the
session minter (§ Service endpoint badges), published seed-only as `vfsd.sessions`.
svctest seeds `vfsd.mount` and `vfsd.deny`, to drive `MOUNT`'s and
`UNMOUNT`'s refusal and rejection paths and to unmount and remount the
data partition; the `hotplug-check` disk fixture's recipe also seeds
`vfsd.mount`, to mount the hot-added disk's data partition. `vfsd.swap` is swapd's, and
svctest's recipe seeds it too, to drive only the stale-version refusal of `GET_SWAP_PARTITION`
(`LABEL_VERSION_MISMATCH`), which hands nothing out; a hand-out to svctest would revoke swapd's
partition cap.

| Right | Constant | Gates | Holder |
|---|---|---|---|
| 0 | `vfsd_labels::MOUNT_AUTHORITY` | `MOUNT`, `UNMOUNT` | svcmgr's `vfsd.mount` |
| 1 | `vfsd_labels::SEED_AUTHORITY` | `GET_SYSTEM_ROOT_CAP` | init only |
| 2 | `vfsd_labels::SWAP_AUTHORITY` | `GET_SWAP_PARTITION` | svcmgr's `vfsd.swap` |

---

## Service endpoint badges

The service endpoint's badges use the kind and rights layout
([docs/capability-model.md](../../../docs/capability-model.md) § Kind and rights pattern):
identity bits 0 to 47, rights bits 48 to 59, kind bits 60 to 63. vfsd serves a label only on a
badge of the label's kind that carries the label's rights (`vfsd_labels::served_on`).

| Kind | Code | Rights | Served |
|---|---|---|---|
| client | 0 | `MOUNT_AUTHORITY` (0), `SEED_AUTHORITY` (1), `SWAP_AUTHORITY` (2) | the labels below |
| session minter | 1 | none | no label |

- `MOUNT` and `UNMOUNT` need the mount right, `GET_SYSTEM_ROOT_CAP` the seed right, and
  `GET_SWAP_PARTITION` the swap right. A client badge without the right is refused.
- Init mints each authority SEND with `vfsd_labels::authority_badge(right)`: that right over
  identity 0. `DENY_BADGE` (`1`) is the client kind with no rights over identity 1, so it is served
  no label.
- The session minter is `vfsd_labels::SESSION_MINTER_BADGE`, the session-minter kind over
  identity 0. Init mints it onto the SEND it endows svcmgr with in the endowment's CAPS slot 10,
  and svcmgr publishes it seed-only, without `GRANT`, as `vfsd.sessions`. sessiond's and svctest's
  recipes seed it. vfsd serves no label on it; labels that mint a per-session namespace through it
  are design intent; not yet implemented.
- A request on a badge that does not serve its label is refused with `vfsd_errors::UNAUTHORIZED`
  for a known label and `UNKNOWN_OPCODE` for an unknown one, whatever the badge's kind.

All requests use `SYS_IPC_CALL` (synchronous call/reply). Numeric
labels live in `ipc::vfsd_labels` in `shared/ipc`. A reply that hands the
caller a cap (`MOUNT`'s root cap, `GET_SYSTEM_ROOT_CAP`'s system-root cap,
`GET_SWAP_PARTITION`'s partition cap) moves a cap vfsd keeps no use for:
when the reply is not delivered (the caller is gone, or its `CSpace` cannot
take the cap), vfsd deletes the cap
([`shared/ipc/src/serve.rs`](../../../shared/ipc/src/serve.rs),
`Reply::set_or_delete_caps`).

---

## Label 10: `MOUNT`

Mounts the root or the data role at a path, resolved as the startup
self-mount resolves it: on the boot disk, or, for a data path the storage
statement names, its named partition
([docs/storage.md](../../../docs/storage.md#gpt-role-guid-discovery)). vfsd
self-mounts root, `/esp`, and the data paths at startup through the same
resolution path; the in-tree callers are test fixtures alone: svctest,
whose cases drive the rejection paths below and mount the data partition
again after an `UNMOUNT`, at `/data/owners` and elsewhere, and the
`hotplug-check` disk fixture. The caller's badge MUST be a
client badge carrying `MOUNT_AUTHORITY`: vfsd replies `UNAUTHORIZED` otherwise, before it
reads the request.

Mount the partition identified by a Seraph-minted GPT type GUID at the
given path. vfsd resolves the role byte to a type GUID (arch-conditional
for the root role, arch-neutral for data; see
[`services/vfsd/src/role_guids.rs`](../src/role_guids.rs)),
resolves the partition with `resolve_role` in
[`services/vfsd/src/main.rs`](../src/main.rs): the partition the signed
storage statement names for the role on the disk the statement binds it to,
when vfsd holds that disk and has not marked it removed
([`gpt::resolve_named`](../gpt/src/lib.rs)), else the boot disk's
partition of the type GUID
([`gpt::lookup_on_disk`](../gpt/src/lib.rs); DPS-style priority
tie-break on attribute bits 48-63, on the boot disk alone; a tie at the
highest priority is rejected with `NO_MOUNT` (fatal only for the root self-mount); see
[docs/storage.md](../../../docs/storage.md#gpt-role-guid-discovery)),
registers the partition bound with the virtio-blk instance of the disk
that holds it, spawns a fatfs driver, sends `FS_MOUNT` (see
[services/fs/docs/fs-driver-protocol.md](../../fs/docs/fs-driver-protocol.md))
to validate the BPB, stores the mount's record (the driver's caps and
the partition cap; see
[`namespace-composition.md`](namespace-composition.md#mount-record)
§ Mount record) in `VfsdRootBackend`, and replies with a badged SEND on
the new filesystem's namespace endpoint addressing its root. A mount
on `/` once root is already mounted, on a path that is already a mount
point, at `/data` or at or below `/data/machine`, which stay on the root
filesystem
([`namespace-composition.md`](namespace-composition.md#kept-nodes)
§ Kept nodes), or on a path with a component the namespace protocol cannot
name, is rejected (`TABLE_FULL`) before any partition is registered or
driver spawned. Before the role lookup vfsd queries devmgr for the block devices
it served since vfsd's last query (from the first instance ordinal not yet
queried) and holds them, so a partition the statement names resolves on
the disk it binds it to whenever devmgr serves that disk, under the rules
of [docs/storage.md](../../../docs/storage.md#gpt-role-guid-discovery): a
disk added or inserted again after startup is found, and takes a role only
by the statement, at the location it names; it is not ranked against the
boot disk's partitions. A partition is mounted
once: a mount of a partition a mount holds, at another path, one
restarting or whose removal is under way included, is rejected (`TABLE_FULL`) before any
driver is spawned, so no two drivers serve one partition. A mount that
fails after the spawn (the `FS_MOUNT` probe, an install a concurrent
`MOUNT` beat, an install past the tree's
`MAX_MOUNTS` or one that cannot allocate its tree nodes, or a disk removed
during the mount) retires the partition grant vfsd made: it revokes the caps
derived from the partition cap and retires its badge with virtio-blk
(`BLK_RETIRE_PARTITION`), which removes the partition from virtio-blk's
table and ends the driver's block regions of it. It then revokes the new
driver's service endpoint, which stops the driver, and deletes the
driver's process handle and death queue.

When the requested role is the rootfs (`MountRole::Root`, byte `0`),
vfsd additionally reads the storage statement and auto-mounts the boot
ESP at `/esp`, each data partition the statement names at its path, and,
unless the statement names one for `/data/owners`, the boot disk's data
partition at `/data/owners`, inside the same handler before replying — the
same logic the startup self-mount uses. Every auto-mount is
best-effort: a partition that is missing, tied, or not taken logs a
diagnostic and is skipped (leaving its path to resolve through the
root-fs fall-through) without propagating into the root mount reply
(see [docs/storage.md](../../../docs/storage.md#gpt-role-guid-discovery)).
The ESP is the partition the bootloader's HardDrive descriptor names on
the boot disk; the boot disk's data partition is its partition of the
arch-neutral `SERAPH_DATA` type GUID.

**Request**

| Field | Value |
|---|---|
| `label` | `10` |
| `data[0]` low byte | `MountRole` discriminant (`0` = `Root`; `1` = `Data`; other roles reserved) |
| `data[1]` | Mount path length (1..=`MAX_MOUNT_PATH_LEN`, the 496 bytes the 62 data words after `data[1]` carry) |
| `data[2..]` | Mount path bytes packed little-endian |

**Reply (success)**

| Field | Value |
|---|---|
| `label` | `vfsd_errors::SUCCESS` (0) |
| `caps[0]` | Badged SEND on the new filesystem's namespace endpoint, addressing its root (omitted if cap derivation failed; the mount itself still landed) |

**Reply (error)**: `label = vfsd_errors::*` (`UNAUTHORIZED` for a
badge without `MOUNT_AUTHORITY`, `NOT_FOUND` for an
unknown role byte or invalid path length, `NO_MOUNT` if the role
resolves to no partition after the query for new disks (none of the
role's type on the boot disk, or the named partition not on the disk the
statement binds it to, of another type there, or there twice),
if duplicate-priority partitions are detected, or if the disk was
removed during the mount, `SPAWN_FAILED`, `IO_ERROR`, `TABLE_FULL` if
the synthetic-root install fails: root already mounted, the path
already a mount point (one restarting or whose removal is under way included), the
path `/data` or at or below `/data/machine`, the role's partition already mounted at
another path (likewise), a path
component the namespace protocol's name rule rejects, the tree already
holding `MAX_MOUNTS` (1023) mounts
([`namespace-composition.md`](namespace-composition.md#synthetic-root-state)),
or no memory to grow the tree).

A mount path may have several components: each component above the mount point becomes a
synthetic intermediate, through which lookups of the root filesystem's entries of the same
directory still fall through
([`namespace-composition.md`](namespace-composition.md#synthetic-root-state)).

---

## Label 11: `UNMOUNT`

Unmount the filesystem mounted at a path. Who may mount may unmount: the caller's badge MUST
be a client badge carrying `MOUNT_AUTHORITY`, and vfsd replies `UNAUTHORIZED` otherwise, before it
reads the request. `/` is never unmounted. The path is the mount point a `MOUNT` named, so `/esp`
and `/data/owners` are covered.

vfsd stops resolving lookups across the mount, then sends the driver `FS_UNMOUNT`
([fs-driver-protocol.md](../../fs/docs/fs-driver-protocol.md#label-19-fs_unmount) § Label 19),
with `fs_labels::UNMOUNT_FORCE` when the request carries `UNMOUNT_FORCE`, bounded by a timeout.
When the driver answers `BUSY` to an unforced request, the mount is kept: lookups cross it again
and vfsd replies `BUSY` with the driver's count of live opens, unless the mount's disk was lost
meanwhile, when vfsd unmounts the mount as the loss does and replies `NO_MOUNT`. Only opens
count: a client whose cwd is under the mount, or that holds a node cap there, is not asked.
Otherwise, whether the driver answered `SUCCESS`, anything else or nothing in time, vfsd tears
the driver down: it revokes the partition cap, revokes and deletes the driver's service endpoint,
waits a bounded time for the driver's death, destroys its process, and removes the mount's record
([`namespace-composition.md`](namespace-composition.md#unmount) § Unmount). The path then falls
through to the root filesystem: lookups and listings serve its directory of the same name, or
find the name absent when it has none.

Every cap a client holds on the mount (an open file, a node cap, a cwd) dies with the endpoint;
a call on one fails, which std reports as `ErrorKind::StaleNetworkFileHandle`
([runtime/ruststd/README.md](../../../runtime/ruststd/README.md#namespace-capabilities)
§ Namespace capabilities). A cache page a client mapped stays mapped, readable and stale, until
the client unmaps it
([docs/storage.md](../../../docs/storage.md#failure-and-revocation-invariants)). A later
`MOUNT` at the path installs on the same node.

**Request**

| Field | Value |
|---|---|
| `label` | `11`, with `vfsd_labels::UNMOUNT_FORCE` (bit 16) to unmount with files open |
| `data[0]` | Caller's `ipc::VFSD_LABELS_VERSION` |
| `data[1]` | Mount path length (1..=`MAX_MOUNT_PATH_LEN`, as for `MOUNT`) |
| `data[2..]` | Mount path bytes packed little-endian |

**Reply (success)**: `label = vfsd_errors::SUCCESS` (0), once the driver is gone.

**Reply (busy)**: `label = vfsd_errors::BUSY` (11), `data[0]` = the driver's count of live
opens; the mount is kept.

**Reply (error)**: `label = vfsd_errors::*` (`UNAUTHORIZED` for a badge without
`MOUNT_AUTHORITY` and for `/`, `LABEL_VERSION_MISMATCH` when `data[0]` differs from vfsd's
`VFSD_LABELS_VERSION`, `NOT_FOUND` for an invalid path length, `NO_MOUNT` when no mount is at
the path, its unmount is already under way or its driver is restarting, and when the mount's disk
was lost while the driver answered `BUSY`).

---

## Label 13: `GET_SYSTEM_ROOT_CAP`

Seed pull of the system-root cap by init; the delivery chain is in the introduction. The
caller's badge MUST be a client badge carrying `SEED_AUTHORITY`: vfsd replies `UNAUTHORIZED`
otherwise, before it checks the version word.

**Request**

| Field | Value |
|---|---|
| `label` | `13` |
| `data[0]` | Caller's `ipc::VFSD_LABELS_VERSION` |

**Reply (success)**

| Field | Value |
|---|---|
| `label` | `vfsd_errors::SUCCESS` (0) |
| `caps[0]` | Fresh badged SEND on vfsd's namespace endpoint addressing `NodeId::ROOT` at full namespace rights |

**Reply (error)**: `label = vfsd_errors::*` (`UNAUTHORIZED` for a badge without
`SEED_AUTHORITY`, `LABEL_VERSION_MISMATCH` when `data[0]` differs from vfsd's
`VFSD_LABELS_VERSION`, `NO_MOUNT` when the root self-mount failed, and `IO_ERROR` if the
cap derivation fails).

---

## Label 14: `GET_SWAP_PARTITION`

Hand the swap service a raw cap on the swap partition, the partition of the
`SERAPH_SWAP` type GUID ([docs/storage.md](../../../docs/storage.md#gpt-role-guid-discovery)).
vfsd never mounts it and runs no filesystem driver on it: the cap is a partition-badged
`SEND_GRANT` on the block driver of the disk that holds the partition, through which its holder
reads and writes the partition's blocks, and no block outside it
([services/drivers/virtio/blk/README.md](../../drivers/virtio/blk/README.md)). The caller's badge
MUST be a client badge carrying `SWAP_AUTHORITY`: vfsd replies `UNAUTHORIZED`
otherwise, before it checks the version word.

Every request derives the caller's cap from a grant of its own. One holder at a time reaches the
partition: a request first cuts off the grant the previous one made, if one stands (revoke the
caps derived from the kept cap, the previous holder's among them; retire the grant, which ends
the block regions registered through it and refuses every later request carrying its badge;
delete the kept cap;
[virtio-blk README](../../drivers/virtio/blk/README.md#grants-and-regions) § Grants and regions).
A grant its holder retired already counts as cut off. The request then resolves the role (the
same resolution as `MOUNT`: the statement's `swap` line, else the boot disk by type GUID and
priority), registers the partition's range with that disk's block driver as a new grant, keeps
the partition cap the driver returns until the next request cuts it off, and derives the new
holder's cap from it. vfsd's startup does none of this, so a disk with no swap partition is a
supported configuration: vfsd boots and mounts as it would otherwise, and each request then
replies `NO_MOUNT`. A lookup or registration that fails keeps nothing, and the next request
tries again. One lock covers the whole hand-out, so two concurrent requests leave exactly one
live cap. A retire that fails other than for the block driver's death derives nothing, leaving
the previous holder the only one, and the next request tries the cut-off again; a registration
or a derivation that fails leaves no holder, never a stale one, until a later request succeeds.
The pure decisions are [`vfsd-swap`](../swap/src/lib.rs) and [`vfsd-grant`](../grant/src/lib.rs),
host-tested.

**Request**

| Field | Value |
|---|---|
| `label` | `14` |
| `data[0]` | Caller's `ipc::VFSD_LABELS_VERSION` |

**Reply (success)**

| Field | Value |
|---|---|
| `label` | `vfsd_errors::SUCCESS` (0) |
| `caps[0]` | Partition-badged `SEND_GRANT` on the block driver, addressing the swap partition |

**Reply (error)**: `label = vfsd_errors::*` (`UNAUTHORIZED` for a badge without
`SWAP_AUTHORITY`, `LABEL_VERSION_MISMATCH` when `data[0]` differs from vfsd's
`VFSD_LABELS_VERSION`, `NO_MOUNT` when the swap role resolves to no partition (none of the swap
type on the boot disk, two there tied at the highest priority, or the partition the statement names
not on the disk it binds it to, of another type there, or there twice), and `IO_ERROR` when the
registration, the cut-off of the previous holder's grant, or the derivation fails).

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [namespace-composition.md](namespace-composition.md) | Synthetic-root composition, transparent root delegation |
| [shared/namespace-protocol/README.md](../../../shared/namespace-protocol/README.md) | NS_* wire surface |
| [services/fs/docs/fs-driver-protocol.md](../../fs/docs/fs-driver-protocol.md) | Filesystem-driver IPC (FS_MOUNT and per-node ops) |
| [docs/ipc-design.md](../../../docs/ipc-design.md) | IPC message format, cap transfer |
| [docs/capability-model.md](../../../docs/capability-model.md) | Badge semantics, derivation tree |

---

## Summarized By

[Storage](../../../docs/storage.md),
[Filesystem Driver Protocol](../../fs/docs/fs-driver-protocol.md),
[services/init/README.md](../../init/README.md),
[init Bootstrap Stages](../../init/docs/bootstrap.md), [services/vfsd/README.md](../README.md),
[Synthetic Root and Namespace Composition](namespace-composition.md)
