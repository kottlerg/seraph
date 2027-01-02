# vfsd Service Interface

IPC interface vfsd exposes on its un-badged **service endpoint**.
Four client labels: `MOUNT`, `UNMOUNT`, `GET_SYSTEM_ROOT_CAP`, and
`GET_SWAP_PARTITION`; and the session minters' labels 20 to 27 (§ Session minter), which open a
session's endpoint and mint its roots. The namespace surface (`NS_LOOKUP` / `NS_FORWARD` /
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

vfsd holds the receive side of one un-badged service endpoint, created and delivered by init at
vfsd's bootstrap (round 1, `caps[0]`). Round 1 also carries the `block` class SEND (`caps[1]`), the
SEND on which vfsd asks devmgr whether a system sleep holds the disks (`caps[2]`), and the boot
device record, six data words laid out by
[`shared/ipc/src/vfsd_bootstrap.rs`](../../../shared/ipc/src/vfsd_bootstrap.rs). vfsd exits at
bootstrap on a round 1 without a well-formed record, stores the record with its capabilities, and
logs it at startup (`boot ESP` and `boot controller`). It takes the boot disk from the record:
without its ESP part, or without exactly one held disk at its location carrying that ESP, there is
no boot disk, no partition takes any role, and the root self-mount fails
([storage.md](../../../docs/storage.md#gpt-role-guid-discovery)). Init holds a SEND badged with the
seed right for `GET_SYSTEM_ROOT_CAP` during boot; it issues no `MOUNT`, since vfsd self-mounts root
(see [services/init/docs/bootstrap.md](../../init/docs/bootstrap.md#per-stage-authority-transfers)).
At handover init endows svcmgr with five more SENDs on the endpoint, each badged and so not
re-badgeable: one carrying `MOUNT_AUTHORITY` alone, which svcmgr publishes seed-only as
`vfsd.mount`, one carrying `DENY_BADGE` (`1`, no rights), published seed-only as `vfsd.deny`, one
carrying `SWAP_AUTHORITY` alone, published seed-only as `vfsd.swap`, and the two session minters (§
Service endpoint badges), published seed-only as `vfsd.sessions` and `vfsd.sessions.test`. svctest
seeds `vfsd.mount` and `vfsd.deny`, to drive `MOUNT`'s and `UNMOUNT`'s refusal and rejection paths
and to unmount and remount the data partition; the `hotplug-check` disk fixture's recipe also seeds
`vfsd.mount`, to mount the hot-added disk's data partition. `vfsd.swap` is swapd's, and svctest's
recipe seeds it too, to drive only `GET_SWAP_PARTITION`'s refusal by the request gate, which hands
nothing out; a hand-out to svctest would revoke swapd's partition cap.

| Right | Constant | Gates | Holder |
|---|---|---|---|
| 0 | `vfsd_labels::MOUNT_AUTHORITY` | `MOUNT`, `UNMOUNT` | svcmgr's `vfsd.mount` |
| 1 | `vfsd_labels::SEED_AUTHORITY` | `GET_SYSTEM_ROOT_CAP` | init only |
| 2 | `vfsd_labels::SWAP_AUTHORITY` | `GET_SWAP_PARTITION` | svcmgr's `vfsd.swap` |

---

## Service endpoint badges

The service endpoint's badges use the kind and rights layout
([docs/capability-model.md](../../../docs/capability-model.md) § Kind and rights pattern): identity
bits 0 to 47, rights bits 48 to 59, kind bits 60 to 63.

### Request table

Every request on the service endpoint passes the request gate
([docs/ipc-design.md](../../../docs/ipc-design.md) § Admission) with `vfsd_labels::TABLE`, which has
one row for each label: the badge's kind, the rights it must carry, and the data words and the
capabilities the request may have. A request no row admits (an unknown label, a badge of another
kind or without the right, another word or capability count) is answered `REQUEST_REFUSED` with the
reason in `data[0]`, and the gate deletes its caps; no handler runs. The sections below list the
errors of an admitted request alone.

| Kind | Code | Rights | Served |
|---|---|---|---|
| client | 0 | `MOUNT_AUTHORITY` (0), `SEED_AUTHORITY` (1), `SWAP_AUTHORITY` (2) | the labels below |
| session minter | 1 | none | labels 20 to 27 (§ Session minter) |

- `MOUNT` and `UNMOUNT` need the mount right, `GET_SYSTEM_ROOT_CAP` the seed right, and
  `GET_SWAP_PARTITION` the swap right. The gate refuses a client badge without the right.
- Init mints each authority SEND with `vfsd_labels::authority_badge(right)`: that right over
  identity 0. `DENY_BADGE` (`1`) is the client kind with no rights over identity 1, so no row admits
  a request on it.
- The session minters are `vfsd_labels::SESSION_MINTER_BADGE` and `SESSION_MINTER_TEST_BADGE`, the
  session-minter kind over identities 0 and 1. Init mints them, with `GRANT`, onto the SENDs it
  endows svcmgr with in the endowment's CAPS slots 10 and 11, and svcmgr publishes them seed-only,
  their seeds keeping `GRANT`, as `vfsd.sessions` and `vfsd.sessions.test`. sessiond's recipes seed
  the first; only svctest's, a test recipe, seeds the second. No client label is served on them, and
  no session-minter label on any other kind.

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

Mounts the root or the data role at a path, resolved as the startup self-mount resolves it: on the
boot disk, or, for a data path the storage statement names, its named partition
([docs/storage.md](../../../docs/storage.md#gpt-role-guid-discovery)). vfsd self-mounts root,
`/esp`, and the data paths at startup through the same resolution path; the in-tree callers are test
fixtures alone: svctest, whose cases drive the rejection paths below and mount the data partition
again after an `UNMOUNT`, at `/data/owners` and elsewhere, and the `hotplug-check` disk fixture. The
caller's badge MUST be a client badge carrying `MOUNT_AUTHORITY`.

Mount the partition identified by a Seraph-minted GPT type GUID at the
given path. vfsd resolves the role byte to a type GUID (arch-conditional
for the root role, arch-neutral for data; see
[`services/vfsd/src/role_guids.rs`](../src/role_guids.rs)),
resolves the partition with `resolve_role` in
[`services/vfsd/src/main.rs`](../src/main.rs): the partition the signed
storage statement names for the role on the disk the statement binds it to,
when vfsd holds that disk and has not marked it removed
([`roles::resolve_named`](../roles/src/lib.rs)), else the boot disk's
partition of the type GUID
([`roles::lookup_on_disk`](../roles/src/lib.rs); DPS-style priority
tie-break on attribute bits 48-63, on the boot disk alone; a tie at the
highest priority is rejected with `NO_MOUNT` (fatal only for the root self-mount); see
[docs/storage.md](../../../docs/storage.md#gpt-role-guid-discovery)),
has blockd register the partition bound with the virtio-blk instance of the disk
that holds it ([services/blockd/README.md](../../blockd/README.md#requests)), spawns a fatfs driver,
sends `FS_MOUNT` (see [services/fs/docs/fs-driver-protocol.md](../../fs/docs/fs-driver-protocol.md))
to validate the BPB, stores the mount's record (the driver's caps and the grant cap of the
partition, whose own cap went to the driver; see
[`namespace-composition.md`](namespace-composition.md#mount-record) § Mount record) in
`VfsdRootBackend`, and replies with a badged SEND on the new filesystem's namespace endpoint
addressing its root. A mount on `/` once root is already mounted, on a path that is already a mount
point, at `/data` or at or below `/data/machine`, which stay on the root filesystem
([`namespace-composition.md`](namespace-composition.md#kept-nodes) § Kept nodes), below
`/data/owners` ([`namespace-composition.md`](namespace-composition.md#sealed-nodes) § Sealed nodes),
or on a path with a component the namespace protocol cannot name, is rejected (`TABLE_FULL`) before
any partition is registered or driver spawned. Before the role lookup vfsd has blockd look for the
block devices devmgr served since the last lookup and takes the disks it holds, so a partition the
statement names resolves on the disk it binds it to whenever devmgr serves that disk, under the
rules of [docs/storage.md](../../../docs/storage.md#gpt-role-guid-discovery): a disk added or
inserted again after startup is found, and takes a role only by the statement, at the location it
names; it is not ranked against the boot disk's partitions. A partition is mounted once: a mount of
a partition a mount holds, at another path, one restarting or whose removal is under way included,
is rejected (`TABLE_FULL`) before any driver is spawned, so no two drivers serve one partition. A
mount that fails after the spawn (the `FS_MOUNT` probe, an install a concurrent `MOUNT` beat, an
install past the tree's `MAX_MOUNTS` or one that cannot allocate its tree nodes, or a disk removed
during the mount) retires the partition grant vfsd made (`BLK_RETIRE_PARTITION`), which removes the
partition from virtio-blk's table and ends the driver's partition cap and block regions of it. It
then ends the new driver's service endpoint, which stops a driver that receives on it, ends the
driver's process (`DESTROY_PROCESS`), whatever it does, and deletes the process handle and the death
queue. A grant whose retire fails is cut off again before the partition is granted anew, and a mount
of the partition is refused (`IO_ERROR`) while that fails
([`namespace-composition.md`](namespace-composition.md#revocation) § Revocation).

When the requested role is the rootfs (`MountRole::Root`, byte `0`),
vfsd additionally reads the storage statement and auto-mounts the boot
ESP at `/esp`, each data partition the statement names at its path, and,
unless the statement names one for `/data/owners`, the boot disk's data
partition at `/data/owners`, inside the same handler before replying — the
same logic the startup self-mount uses. Every auto-mount is
best-effort: a partition that is missing, tied, or not taken logs a
diagnostic and is skipped (leaving a path other than `/data/owners` to
resolve through the root-fs fall-through; `/data/owners`, sealed, stays an
empty directory) without propagating into the root mount reply
(see [docs/storage.md](../../../docs/storage.md#gpt-role-guid-discovery)).
The ESP is the partition the bootloader's HardDrive descriptor names on
the boot disk; the boot disk's data partition is its partition of the
arch-neutral `SERAPH_DATA` type GUID.

**Request**

| Field | Value |
|---|---|
| `label` | `10` |
| `data[0]` low byte | `MountRole` discriminant (`0` = `Root`; `1` = `Data`; other roles reserved) |
| `data[1]` | Mount path length (1..=`MAX_MOUNT_PATH`, the 496 bytes the 62 data words after `data[1]` carry) |
| `data[2..]` | Mount path bytes packed little-endian |

**Reply (success)**

| Field | Value |
|---|---|
| `label` | `vfsd_errors::SUCCESS` (0) |
| `caps[0]` | Badged SEND on the new filesystem's namespace endpoint, addressing its root (omitted if cap derivation failed; the mount itself still landed) |

**Reply (error)**: `label = vfsd_errors::*` (`NOT_FOUND` for an unknown role byte or invalid path
length, `NO_BLOCK_LAYER` while no blockd serves (the last one died and the next has not read the
disks yet, so the client can ask again, or the restart budget is spent and none follows), `NO_MOUNT`
if the role resolves to no partition after the query for new disks (none of the role's type on the
boot disk, or the named partition not on the disk the statement binds it to, of another type there,
or there twice), if duplicate-priority partitions are detected, or if the disk
was removed during the mount, `SPAWN_FAILED`, `IO_ERROR`, the partition's last grant not retired
included, `TABLE_FULL` if the synthetic-root install fails: root already mounted, the path already a
mount point (one restarting or whose removal is under way included), the path `/data` or at or below
`/data/machine`, the role's partition already mounted at another path (likewise), a path component
the namespace protocol's name rule rejects, or that may be another spelling of a name in use beside
it ([`namespace-composition.md`](namespace-composition.md#spellings-of-one-entry)), the tree already
holding `MAX_MOUNTS` (1023) mounts, or `MAX_NODES` (4096) nodes of which too few are vacant
([`namespace-composition.md`](namespace-composition.md#synthetic-root-state)), or no memory to grow
the tree, and `BUSY` with nothing mounted or begun when a system sleep holds the disks and the other
service threads are taken, or when three other requests are mounting or waiting for a driver to
unmount). A `MOUNT` refused `BUSY` succeeds after the sleep, or once one of those has ended.

A `MOUNT` sent while a system sleep holds the disks waits until it no longer does
([`namespace-composition.md`](namespace-composition.md#a-held-disk) § A held disk).

A mount path is the list of its non-empty components: `/data/owners`, `data/owners` and
`/data//owners/` are one path, which vfsd takes in the first spelling, so a storage statement that
names a partition for `/data/owners` names it for each. A path with no component is `/`.

A mount path may have several components: each component above the mount point becomes a
synthetic intermediate, through which lookups of the root filesystem's entries of the same
directory still fall through
([`namespace-composition.md`](namespace-composition.md#synthetic-root-state)).

---

## Label 11: `UNMOUNT`

Unmount the filesystem mounted at a path. Who may mount may unmount: the caller's badge MUST be a
client badge carrying `MOUNT_AUTHORITY`. `/` is never unmounted. The path is the mount point a
`MOUNT` named, so `/esp` and `/data/owners` are covered.

vfsd stops resolving lookups across the mount, then sends the driver `FS_UNMOUNT`
([fs-driver-protocol.md](../../fs/docs/fs-driver-protocol.md#label-19-fs_unmount) § Label 19),
with `fs_labels::UNMOUNT_FORCE` when the request carries `UNMOUNT_FORCE`, bounded by a timeout,
which a system sleep that holds the disk extends
([`namespace-composition.md`](namespace-composition.md#a-held-disk) § A held disk).
When the driver answers `BUSY` to an unforced request, the mount is kept: lookups cross it again
and vfsd replies `BUSY` with the driver's count of live opens, unless the mount's disk was lost
meanwhile, when vfsd unmounts the mount as the loss does and replies `NO_MOUNT`. Only opens
count: a client whose cwd is under the mount, or that holds a node cap there, is not asked.
Otherwise, whether the driver answered `SUCCESS`, anything else or nothing in time, vfsd tears
the driver down: it retires the partition grant, ends the driver's service endpoint,
waits a bounded time for the driver's death, destroys its process, and removes the mount's record
([`namespace-composition.md`](namespace-composition.md#unmount) § Unmount). The path then falls
through to the root filesystem: lookups and listings serve its directory of the same name, or
find the name absent when it has none. `/data/owners` alone does not: it is sealed, and stays an
empty directory ([`namespace-composition.md`](namespace-composition.md#sealed-nodes) § Sealed
nodes).

Every cap a client holds on the mount (an open file, a node cap, a cwd) dies with the endpoint,
some of them after the reply, on vfsd's reaper
([`namespace-composition.md`](namespace-composition.md#revocation) § Revocation);
a call on one fails either way, which std reports as `ErrorKind::StaleNetworkFileHandle`
([runtime/ruststd/README.md](../../../runtime/ruststd/README.md#namespace-capabilities)
§ Namespace capabilities). A page a driver lent a client stays mapped, holding the bytes it was
lent with, until the client unmaps it
([docs/storage.md](../../../docs/storage.md#failure-and-revocation-invariants)). A later
`MOUNT` at the path installs on the same node.

**Request**

| Field | Value |
|---|---|
| `label` | `11`, with `vfsd_labels::UNMOUNT_FORCE` (bit 16) to unmount with files open |
| `data[0]` | Mount path length (1..=`MAX_MOUNT_PATH`, as for `MOUNT`) |
| `data[1..]` | Mount path bytes packed little-endian |

**Reply (success)**: `label = vfsd_errors::SUCCESS` (0), once the driver is gone.

**Reply (busy)**: `label = vfsd_errors::BUSY` (11), `data[0]` = the driver's count of live opens;
the mount is kept. The count is 0 when the driver was not asked: a system sleep holds the disk, and
the request would have kept the last free service thread, or three other requests are mounting or
waiting for a driver to unmount. It succeeds after the sleep, or once one of those has ended.

**Reply (error)**: `label = vfsd_errors::*` (`UNAUTHORIZED` for `/`, `NOT_FOUND` for an invalid path
length, `NO_MOUNT` when no mount is at the path, its unmount is already under way or its driver is
restarting, and when the mount's disk was lost while the driver answered `BUSY`).

---

## Label 13: `GET_SYSTEM_ROOT_CAP`

Seed pull of the system-root cap by init; the delivery chain is in the introduction. The caller's
badge MUST be a client badge carrying `SEED_AUTHORITY`.

**Request**

| Field | Value |
|---|---|
| `label` | `13` |
| body | empty |

**Reply (success)**

| Field | Value |
|---|---|
| `label` | `vfsd_errors::SUCCESS` (0) |
| `caps[0]` | Fresh badged SEND on vfsd's namespace endpoint addressing `NodeId::ROOT` at full namespace rights |

**Reply (error)**: `label = vfsd_errors::*` (`NO_MOUNT` when the root self-mount failed, and
`IO_ERROR` if the cap derivation fails).

---

## Label 14: `GET_SWAP_PARTITION`

Hand the swap service a raw cap on the swap partition, the partition of the `SERAPH_SWAP` type GUID
([docs/storage.md](../../../docs/storage.md#gpt-role-guid-discovery)). vfsd never mounts it and runs
no filesystem driver on it: the cap is a partition-badged `SEND_GRANT` on the block driver of the
disk that holds the partition, through which its holder reads and writes the partition's blocks, and
no block outside it ([shared/blk-server/README.md](../../../shared/blk-server/README.md)).
The caller's badge MUST be a client badge carrying `SWAP_AUTHORITY`.

Every request hands the caller the partition cap of a grant of its own. One holder at a time reaches
the partition: a request first cuts off the grant the previous one made, if one stands (retire the
grant, which ends the previous holder's cap and the block regions registered through it, and after
which no request of that holder is served; delete the kept grant cap;
[shared/blk-server](../../../shared/blk-server/README.md#grants-and-regions) § Grants and regions).
The request then resolves the role (the
same resolution as `MOUNT`: the statement's `swap` line, else the boot disk by type GUID and
priority), has blockd register the partition's range with that disk's block driver as a new grant,
keeps the grant cap the driver returns until the next request cuts it off, and returns the partition
cap. vfsd's startup does none of this, so a disk with no swap partition is a supported
configuration: vfsd boots and mounts as it would otherwise, and each request then replies
`NO_MOUNT`. A lookup or registration that fails keeps nothing, and the next request tries again. One
lock covers the whole hand-out, so two concurrent requests leave exactly one live cap. A retire that
fails other than for the block driver's death hands out nothing, leaving the previous holder the
only one, and the next request tries the cut-off again; a registration that fails leaves no holder,
never a stale one, until a later request succeeds. The pure decisions are
[`vfsd-swap`](../swap/src/lib.rs) and [`vfsd-grant`](../grant/src/lib.rs), host-tested.

**Request**

| Field | Value |
|---|---|
| `label` | `14` |
| body | empty |

**Reply (success)**

| Field | Value |
|---|---|
| `label` | `vfsd_errors::SUCCESS` (0) |
| `caps[0]` | Partition-badged `SEND_GRANT` on the block driver, addressing the swap partition |

**Reply (error)**: `label = vfsd_errors::*` (`NO_MOUNT` when the swap role resolves to no partition
(none of the swap type on the boot disk, two there tied at the highest priority, or the partition
the statement names not on the disk it binds it to, of another type there, or there twice),
`NO_BLOCK_LAYER` while no blockd serves, the previous holder cut off all the same, and `IO_ERROR`
when the registration, the cut-off of the previous holder's grant, or the derivation fails).

---

## Session minter

A session minter opens a session's endpoint with vfsd and asks vfsd for the session's roots on it
([docs/capability-model.md](../../../docs/capability-model.md) § Per-session endpoint pattern). Its
requests are labels 20 to 27 on the service endpoint, whose rows of `vfsd_labels::TABLE` (§ Request
table) admit them on a badge of the session-minter kind alone, with no right. vfsd deletes the caps
of every request it refuses. The badge's identity names the minter (`vfsd_labels::Minter`), a closed
set: identity 0 is sessiond's `vfsd.sessions`, identity 1 svctest's `vfsd.sessions.test`, which only
a test recipe seeds; vfsd refuses any other identity with `UNAUTHORIZED`. A minter's sessions and
watches are its own: an id of another minter's is refused as if it named none, and `RESET_SESSIONS`
ends the caller's alone. Both minters are seed-only SENDs whose seeds keep `GRANT`, since
`OPEN_SESSION` and `WATCH_OWNERS` move caps to vfsd.

### Sessions

The minter makes the session's endpoint and keeps its original, derives from it a receive-only
copy and a `SEND|GRANT` parent it keeps, and derives from the parent the `SEND|GRANT` it hands
vfsd. vfsd mints every capability of the session from that SEND, each with `GRANT` so a request on
it can carry caps, so the minter's revoke of the parent ends each of them in every `CSpace`, while
the receive-only copy, outside the parent's subtree, stays a member of vfsd's wait set until
`END_SESSION` takes it out.

`OPEN_SESSION` takes a slot of vfsd's session table, a page charged to the node of the charge-only
handle the request carries (memmgr's `REQUEST_CHARGE_NODE`), and a place in the wait set of the
slot's group of 64. The page holds the session's anchors; vfsd maps it at the slot's page of a
window it reserves for them. Each wait set, and the receive thread that serves it, is made at the
first session of its group, and kept. Until the receive side has joined the set, no request finds
the session: an `END_SESSION` or `RESET_SESSIONS` served meanwhile does not reach it, and an
`OPEN_SESSION` whose join fails gives its slot and page back. The session's id is its slot in bits
0 to 15 and the slot's generation in bits 16 to 47; a slot's generation moves on each time it is
freed and is never 0, so an ended session's id names no later one.

On the session's endpoint vfsd serves the namespace protocol
([shared/namespace-protocol/README.md](../../../shared/namespace-protocol/README.md)), each request
admitted by that protocol's table (`driver::TABLE`) as on the namespace endpoint, on two kinds of
node:

- A node of vfsd's synthetic tree is served as on the system root
  ([namespace-composition.md](namespace-composition.md) § Session endpoints), with every node cap
  minted on the session's endpoint, except that a sealed node (`/data/owners`) is an empty
  directory whose mount no walk crosses: an owner's directory is reached only through its own root.
- An anchor, node `(1 << 39) | index`, is a root inside a filesystem. vfsd holds a driver cap on
  that directory at the anchor's rights, and relays each request on the anchor to it: `NS_LOOKUP`,
  and `NS_FORWARD` with a path, as an `NS_FORWARD` at the rights the caller's badge and request
  allow; `NS_STAT` and `NS_READDIR` as they came, without caps; `NS_FORWARD` with no path is
  answered on the session's endpoint, and `NS_LOOKUP` with no name refused as on any node; any other
  label is relayed with its caps only when the caller's badge carries exactly the anchor's rights,
  and is refused `PermissionDenied` otherwise. A held cap that has died (its driver restarted, or
  its mount was removed) is walked to again once, on the session's endpoint to the driver. A
  request's relay, that walk included, is bounded as a whole by vfsd's fall-through bound (§
  Bounds). vfsd relays derivations of the caller's caps, never the caps themselves, and revokes
  those of a relay not answered within the bound wherever they went. A copy the driver made of one
  can outlive the answer when the driver made more than 256
  ([namespace-composition.md](namespace-composition.md) § Revocation).

A driver's answer to a relay comes back as it is. vfsd's own refusal of a request on an anchor is in
the codes of the request's protocol (`vfsd_session::refusal::refusal_label`): `NsError` for the
`NS_*` labels, `fs_errors` for any other.

| Refusal | `NS_*` | Other labels |
|---|---|---|
| The caller's badge carries other rights than the anchor's | — | `PERMISSION_DENIED` |
| No anchor of the session at the index, or the walk to a dead cap's directory learned that none is there | `NotFound` | `NOT_FOUND` |
| That walk met a bound (§ Bounds, or the driver's own) | `OutOfResources` | `TOO_MANY_OPEN` |
| The request carries caps, and vfsd's `CSpace` cannot be topped up or its reaper has no room to take them back | — | `TOO_MANY_OPEN` |
| That walk failed otherwise, or met a mount being restarted; the relay was not sent, was cut off, or was not answered within the bound | `IoError` | `IO_ERROR` |

vfsd reaches each filesystem driver for a session on an endpoint it makes for that session and
that driver at the session's first reach of it, and mints every cap of the session on the
driver's side on it: an anchor's start, a mount crossing and a fall-through, so every cap a relay,
a crossing or a fall-through returns, the driver's open and filesystem-session caps included, is
the driver's mint on that endpoint and dies with the session
([namespace-composition.md](namespace-composition.md) § Per-session driver endpoints), as do the
caps vfsd mints on the session's endpoint (roots, anchor roots, the synthetic nodes reached from
them). A walk that would reach a ninth driver is answered `OutOfResources`, as is one whose
driver serves its most per-session endpoints, or one that would make an endpoint while vfsd's
`CSpace` cannot be topped up or its reaper has no room for the endpoint's end.

### Owners notices

A minter watches `/data/owners` with `WATCH_OWNERS`. When the mount there is torn down (an
`UNMOUNT`, its disk withdrawn, or its restart budget spent;
[namespace-composition.md](namespace-composition.md) § Unmount), vfsd sets `OWNERS_LOST` on each
watch's Notification; when a mount is installed there again, `OWNERS_RETURNED`. The bits coalesce,
so a watcher reads `OWNERS_STATE` after each notice, and once after its watch is made, for whether
a mount is there and the losses since vfsd started.

### Bounds

| Bound | Value | Refusal |
|---|---|---|
| Sessions, across minters | 1024 (`vfsd_labels::MAX_SESSIONS`) | `TABLE_FULL` |
| Anchors per session | 16 (`vfsd_labels::MAX_ANCHORS`) | `TABLE_FULL` |
| Root path | 240 bytes (`vfsd_labels::MAX_ROOT_PATH`) | `INVALID_ARGUMENT` |
| Owners watches, across minters | 4 (`vfsd_labels::MAX_OWNER_WATCHES`) | `TABLE_FULL` |
| Sessions per wait set and receive thread | 64; 16 sets | — |
| Filesystem drivers a session reaches | 8 (`vfsd_session::drivers::MAX_SESSION_DRIVERS`) | `OutOfResources` on a walk; `TABLE_FULL` to `PATH_ROOT` and `OWNER_ROOT` |

A request on a session's endpoint, a request on the namespace endpoint and a `PATH_ROOT` each wait
for filesystem drivers for the fall-through bound (`FALLTHROUGH_TIMEOUT_MS`, 10 s) in all, however
many calls they make. An `OWNER_ROOT`, which makes directories, has the bound five times: for the
walk to `/data/owners`, for each of the owner's three directories and for the narrowing. A session
that waits for a driver delays no session of another wait set, and those of its own for the bound at
most for each of its requests.

While a system sleep holds the disks no bound of this section passes: the request waits for the end
of the sleep's device phase and has its bound again
([namespace-composition.md](namespace-composition.md#a-held-disk) § A held disk, which owns the
rule, what a request that is not left to wait is answered, and the one request the bound still
ends).

A session's end (`END_SESSION`, or each session of a `RESET_SESSIONS`) calls each driver the session
reached once (`FS_END_SESSION_ENDPOINT`). The calls of one request to one driver share the
fall-through bound, and a driver that failed a call or used the bound up is called no more in the
request (`vfsd_session::waits`). A request therefore waits at most the bound times the driver
instances its sessions reached: 8 bounds for an `END_SESSION`, and for a `RESET_SESSIONS` the bound
times the distinct instances across the minter's sessions.

The records are the host-tested [`vfsd-session`](../session/src/lib.rs) crate's.

---

## Label 20: `OPEN_SESSION`

Open a session on the endpoint whose receive side the request carries (§ Sessions).

| Field | Value |
|---|---|
| `label` | `20` |
| `caps[0]` | Receive-only copy of the session's endpoint |
| `caps[1]` | `SEND\|GRANT` on the endpoint, derived from the minter's parent, from which vfsd mints |
| `caps[2]` | Charge-only handle to the node the session's page is charged to |

**Reply**: `SUCCESS` with `data[0]` the session's id; `INVALID_ARGUMENT` for fewer than three caps,
a `caps[0]` that is not a `RECEIVE` on an endpoint, a `caps[1]` that is not a `SEND|GRANT` on
one, or a `caps[2]` that is no handle to a live node; `TABLE_FULL` at 1024 sessions;
`OUT_OF_MEMORY` when memmgr refuses the page for memory or a limit of the node, the page cannot be
mapped, the wait set or its thread cannot be made, or vfsd's `CSpace` cannot be topped up
([namespace-composition.md](namespace-composition.md) § `CSpace` headroom); `IO_ERROR` when the
call to memmgr fails or its reply carries no usable page, or the receive side does not join the set.

---

## Label 21: `END_SESSION`

End the session `data[0]` names, after the minter revoked the parent: vfsd takes the receive side
out of its wait set, deletes its caps of the session and the anchors' held caps, ends its
endpoints to the filesystem drivers the session reached (§ Bounds), and gives the page back, once
its receive thread has answered a request of the session it is serving. From the reply on, neither
vfsd nor a driver takes a request on a capability of the session. One that vfsd's receive thread
took before, or that a driver which did not answer `FS_END_SESSION_ENDPOINT` took, may still finish
after it. vfsd's reaper may still be ending the capabilities the drivers minted, and gives back the
run their endpoints were made from when they are gone
([namespace-composition.md](namespace-composition.md) § Per-session driver endpoints).
**Reply**: `SUCCESS`; `NO_SESSION` when the id names no open session of the caller.

---

## Label 22: `PATH_ROOT`

Mint a root of session `data[0]` at namespace rights `data[1]` on the directory at the absolute
path `data[2]` bytes long, packed from `data[3]`. A path that ends on a synthetic node with no
mount on it is a root on that node; one that reaches a mount, or a name the synthetic tree does not
hold, is an anchor (§ Sessions), which vfsd walks to on the session's endpoint to the driver of
the mount or the fall-through it starts at. A session's second root of the same path and rights
reuses its anchor.

**Reply**: `SUCCESS` with `caps[0]` the root; `NO_SESSION`; `INVALID_ARGUMENT` for rights outside
the namespace rights, an empty path, one longer than 240 bytes or than its data words, or one that
is not absolute or holds an invalid component; `UNAUTHORIZED` for `/data/owners` and below, and for
any other spelling of `/data` or of `/data/owners`, since only `OWNER_ROOT` reaches an owner's
directory; `NOT_FOUND` when no directory is at the path, a component of it is another spelling of a
name the synthetic tree shows, the mount the path meets is being restarted, the walk or the
narrowing to the rights fails otherwise or goes unanswered within vfsd's bound, or the session's
endpoint to its driver cannot be made; `TABLE_FULL` when the session holds 16 anchors, or reaches 8
drivers and the path needs another, or the driver serves its most per-session endpoints or answers
the walk or the narrowing `OutOfResources`, or vfsd's `CSpace` cannot be topped up for the anchor or
that endpoint, or its reaper has no room for the endpoint's end; `BUSY` while a system sleep holds
the disks and vfsd keeps its last free service thread, for the minter to send the request again
([namespace-composition.md](namespace-composition.md#a-held-disk) § A held disk); `IO_ERROR` when
the mint fails.

---

## Label 23: `OWNER_ROOT`

Mint the owner directory `/data/owners/<owner id>/` of session `data[0]` at namespace rights
`data[1]`, the owner id's 16 bytes in `data[2]` (bytes 0 to 7) and `data[3]` (bytes 8 to 15),
each little-endian, named by 32 lower-case hexadecimal digits. When the directory is absent vfsd
creates it with `files/` and `settings/` first; a directory that lacks either is given it
([docs/filesystem-layout.md](../../../docs/filesystem-layout.md) § Owners). The root is an anchor.

**Reply**: `SUCCESS` with `caps[0]` the root; `NO_SESSION`; `INVALID_ARGUMENT`; `NO_MOUNT` while no
mount is at `/data/owners` or its unmount is under way; `TABLE_FULL` and `BUSY`, as for
`PATH_ROOT`, a `BUSY` one having made some of the directories or none; `IO_ERROR` when the
session's endpoint to the driver cannot be made, its mount begins a restart meanwhile, the driver
refuses or does not answer a lookup or a creation within vfsd's bound, or the narrowing or the mint
fails.

---

## Label 24: `RESET_SESSIONS`

End every session and watch of the caller, as `END_SESSION` and `UNWATCH_OWNERS` do: a restarted
minter's first request. **Reply**: `SUCCESS` with `data[0]` the sessions ended.

---

## Label 25: `WATCH_OWNERS`

Watch `/data/owners` with the Notification `caps[0]` (§ Owners notices). **Reply**: `SUCCESS`
with `data[0]` the watch's id; `INVALID_ARGUMENT` without a cap; `TABLE_FULL` at 4 watches.

---

## Label 26: `UNWATCH_OWNERS`

End the caller's watch `data[0]`, deleting its Notification. **Reply**: `SUCCESS`; `NO_SESSION`
when the id names no watch of the caller.

---

## Label 27: `OWNERS_STATE`

**Reply**: `SUCCESS` with `data[0]` 1 while a mount is at `/data/owners` and 0 otherwise, and
`data[1]` the losses since vfsd started.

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
