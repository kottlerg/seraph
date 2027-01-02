# Synthetic Root and Namespace Composition

vfsd is a namespace server that owns no on-disk storage. Its
`NamespaceBackend` implementation, `VfsdRootBackend`, composes a
synthetic system root from per-mount driver namespace endpoints
captured at boot time and on each successful `MOUNT`. Clients holding
the system-root cap walk into mounted filesystems through this
composition; the cross-server reply mints them a freshly-attenuated cap
on the owning filesystem driver directly, after which vfsd is out of the
path.

---

## Authority

This document is authoritative for vfsd's namespace-server behavior:
the shape of the synthetic root, the mount-tree representation and the
record each mount keeps, the mount-crossing mint that attenuates rights
across a terminal mount, and what of a request falls through to the root
mount.

The wire protocol is defined by
[`shared/namespace-protocol/README.md`](../../../shared/namespace-protocol/README.md).
The cap-as-namespace model is defined by
[`docs/namespace-model.md`](../../../docs/namespace-model.md).

---

## Synthetic root state

`VfsdRootBackend` owns a single tree of `TreeNode`s in a bounded pool on
vfsd's heap. Each node carries:

| Field | Purpose |
|---|---|
| `name` | Path component captured when the node was made |
| `generation` | Which use of its pool index the node is |
| `parent` / `first_child` / `next_sibling` | Tree links |
| `slot` | The node's mount, with its state (§ Mount record): none, mounted, restarting, or being removed |
| `live` | Count of mounted and restarting mounts in the node's subtree, the node's own included, and one for each sealed node there; a node other than the root is *visible* exactly when it is non-zero |
| `sealed` / `seals` | Whether the node is sealed, and the count of sealed nodes in its subtree, the node included (§ Sealed nodes) |
| `kept` / `keeps` | Whether the node is kept on the root filesystem, and the count of kept nodes in its subtree, the node included (§ Kept nodes) |
| `held` | Count of what keeps the node in the tree: the mounts in any state, the seals and the keeps in its subtree, the node included |
| `vacated` | When the node was last left with nothing held, in the tree's count of such events |

The synthetic root is `NodeId::ROOT` (pool index 0) and always exists. An
install adds one node per path component not yet in the tree. A node is a
*terminal* when it holds a mounted mount, a *synthetic intermediate* when it
holds none but is visible, and *vacant* when nothing is held at or below it.

The tree holds at most `MAX_MOUNTS` (1023) mounts, the root mount and those
restarting or being removed included: each is one member of the watch set
beside the class watch (§ Driver death and device loss). It holds at most
`MAX_NODES` (4096) nodes, the root included. A vacant node stays in the pool,
since a client may hold a cap on it, and a later install at its path takes it
again. An install that finds the pool full takes the place of vacant nodes,
the one vacant the longest first; it takes none on its own path, and never a
node with a mount, a seal or a keep at or below it. Which nodes it needs is
planned whole before any is taken, so an install past either bound, or one
that cannot allocate its nodes, is refused (`TABLE_FULL`) and leaves the tree
as it was.

A `NodeId` is the node's pool index and, above it, the node's generation,
which rises each time the index is taken for another node, so a cap on a node
that left the tree names no other node. A request on such a cap is answered
`IoError`. A filesystem driver answers `NotFound` for a node it dropped,
because it drops one only when its directory entry is gone; a node leaves
vfsd's tree while its directory may still be there, which only a new walk
learns. An index whose generations are used up keeps its last node for good.

`do_mount` asks `can_install` before it registers a partition or starts a
driver, and installs once the driver serves. Of two concurrent `MOUNT`s that
both pass the check, the one that installs second can find its path, the
partition or the last room taken: its `install` refuses, the tree stays as it
was, its driver is torn down and its partition grant cut off, and it is
answered `TABLE_FULL`.

A component follows the namespace protocol's
name rule (`namespace_protocol::validate_name`, at most `MAX_NAME_LEN`,
255 bytes), and a `MOUNT` path is bounded only by the bytes the request
carries (`vfsd_labels::MAX_MOUNT_PATH`; see
[`vfs-ipc-interface.md`](vfs-ipc-interface.md#label-10-mount)). The tree
is the `vfsd-root-backend` crate
([`services/vfsd/root-backend/src/lib.rs`](../root-backend/src/lib.rs)).

The tree keeps no cap for what falls through but the root mount's: a request
that falls through is answered by a walk from the root mount to the node's
path (§ NS_LOOKUP composition), so an install or an unmount walks nothing and
a node has no state in which its names are not yet known.

The in-tree mount set is the root mount (`/`) plus the `/esp` and
`/data/owners` auto-mounts. `/data` is the synthetic intermediate above
`/data/owners`, and its other names fall through to the root filesystem's
`/data`, where `/data/machine` is. svctest's unmount phases also mount the
data partition at `/system/config/svcmgr/tests` and at
`/svctest-unbacked/dir/data`.

### Sealed nodes

vfsd seals `/data/owners` (`VfsdRootBackend::seal`) when it builds the
tree, before the root mount, so owners' storage is never served from the
root filesystem
([`docs/storage.md`](../../../docs/storage.md#gpt-role-guid-discovery)).
A sealed node counts itself in `live`, so it is visible for the life of
the tree whatever the state of its mount, and its name never falls
through. With no mount crossed on it, it is an empty synthetic
directory: a walk below it stays in vfsd and ends `NotFound`, and a
listing of it is empty. That holds alike when the mount was skipped at
boot, is being removed, or was torn down; the crate's host tests show
that one state. While the mount is restarting, a lookup of the node is
answered `IoError`, as of any restarting mount (§ Driver restart), and a
capability already held on the node, or a session's endpoint, serves the
empty directory. No mount is installed below a sealed node:
`can_install` and `install` refuse the path (`TABLE_FULL`, as for a kept
node), so nothing below it is ever crossed or falls through.

No other spelling of its name reaches the root filesystem either
(§ Spellings of one entry). svctest's unmount phases check this at boot:
the root filesystem of the svctest image carries a decoy copy of the data
partition's tree under `/data/owners`, and no spelling of its path resolves
while the data partition is unmounted or mounted again.

### Spellings of one entry

The root filesystem's FAT driver matches a name whatever its case, ignores
trailing dots and spaces, and resolves 8.3 aliases, so one directory entry
has many names, of which the tree holds one. `may_name_same` says whether two
names may name one entry, and is the only rule by which the tree tells: a name
that is not a visible child's but may name the same entry never falls
through. A lookup of it is answered `NotFound`, a listing leaves the root
filesystem's entry of that name out, and `walk_start` finds nothing there, so
the root filesystem's own directory under a mount point is shadowed whatever
its spelling. `install`, `seal` and `keep` refuse a path with a component that
may name the same entry as another node beside it that is held, so no
directory has two nodes in use. `PATH_ROOT` refuses a spelling of a sealed node
or of one above it as it refuses the node (§ Session endpoints).

The rule errs to the safe side. Which 8.3 alias a long name got depends on the
other entries of its directory, which the tree does not know, so every name
shaped as an alias the visible child could have is taken for one: beside a
mount at `/my-storage`, a root-filesystem entry whose own name is `MY-STO~1` is
not reachable. The crate's host tests hold the rule against the FAT driver's
own matching (`fatfs-parse`): it is symmetric, and refuses every pair that
matching resolves to one entry.

### Kept nodes

vfsd keeps `/data/machine` (`VfsdRootBackend::keep`) when it builds the
tree, beside the seal, so machine state stays on the root filesystem
([`docs/storage.md`](../../../docs/storage.md#gpt-role-guid-discovery)).
No mount is installed on a kept node, below it, or on a node above it other
than the root: `can_install` and `install` refuse the path, so a mount at
`/data` or at or below `/data/machine` is refused (`TABLE_FULL`) before
any partition is registered or driver spawned, whether a line of the
storage statement or a runtime `MOUNT` asks for it. A kept node holds no
mount and counts nothing in `live`: it is not visible on its own account,
and its name falls through to the root filesystem's directory. The crate's
host tests show the refusal, and svctest's unmount phases ask for each such
mount at boot while the data partition is free to mount.

### Mount record

Every mount, the root mount included, keeps one record on the node it
is mounted on (`root_backend::Mount`), holding what vfsd needs to reach
the mount's driver and to tear it down:

| Field | Holds |
|---|---|
| `cap` | The cap the tree resolves the mount through: below `/`, the *unbadged* SEND on the driver's namespace endpoint (§ Mount-crossing mint); for `/`, the badged SEND on the root fs, on which every name that falls through is reached |
| `receive` | The receive half of the driver's service endpoint: `RECEIVE` alone, from which the cap the driver receives on derives (§ Revocation) |
| `clients` | The clients' half of the driver's service endpoint: an unbadged `SEND\|GRANT\|IDENTIFY`, from which the cap the driver mints on and every other cap on the endpoint derive (§ Revocation) |
| `process` | procmgr's process handle for the driver, from the create reply |
| `instance` | The driver's instance number, one per driver vfsd starts, a restart's included; each session's endpoint to the driver is kept under it (§ Per-session driver endpoints) |
| `death_queue` | `RECV` on the driver's death queue (below) |
| `grant` | The grant cap virtio-blk returned on `REGISTER_PARTITION`, which blockd sent and handed on beside the partition cap the driver holds; vfsd cuts the driver off the partition by retiring the grant (`BLK_RETIRE_PARTITION` on this cap), which ends the partition cap and the block regions the driver registered, and deleting this cap (§ Revocation). A restart replaces it with a new grant's |
| `disk` | The index, in vfsd's disk list, of the disk that holds the partition |
| `length_lba` | The partition's length in blocks; with `first_lba`, the range a restart registers again |
| `first_lba` | The partition's first LBA on that disk; with `disk`, it names the partition, so a `MOUNT` of a partition a record holds, mounted or being removed, is refused before its driver is spawned and one driver serves a partition |

The death queue is an event queue of capacity 1 with no death-observer
node. The create request carries a `POST`-only derivation of the queue
under `CREATE_DEATH_RELAY`, to which procmgr posts the driver's end
once, after its teardown, whoever ends it, a terminal fault in any of
its threads included, with the one exit reason procmgr gives the process
([procmgr IPC
interface](../../procmgr/docs/ipc-interface.md#label-1-create_process)
§ Label 1, **Death relay**). That post is the queue's only entry. vfsd
binds no thread of the driver to the queue, and deletes the create
reply's `Thread` cap unused: a thread's own end is the process's only
when it is the first
([docs/process-lifecycle.md](../../../docs/process-lifecycle.md#exit-reason)
§ Exit reason), so a main-thread binding could post a reason the driver
did not end with ahead of the relay's. Both spawn paths,
`CREATE_PROCESS` from the boot module and `CREATE_FROM_FILE`, carry the
relay. While lookups cross the mount, the queue is a member of the watch
set, and its death restarts the mount's driver or ends the mount
(§ Driver restart); an unmount waits on it for the driver's death
(§ Unmount).

A record is in one of three states. While *mounted*, lookups cross it.
While *restarting*, its driver has died and vfsd is starting another (§
Driver restart): the node stays visible, so its name never falls through
to the root filesystem, and a lookup that would cross it is answered
`IoError`. Removing a mount below `/` takes two steps:
`VfsdRootBackend::begin_unmount` moves the record to *being removed*,
after which no lookup crosses it and no install may take the node, and
`VfsdRootBackend::remove_mount` clears the record once the caller has torn
the driver down, leaving the node vacant unless a mount below it keeps it
visible as an intermediate. `VfsdRootBackend::restore_mount` instead moves
a record being removed back to *mounted*, when the driver refuses the
unmount. The tree keeps a restart budget with each record (§ Driver
restart), which a restore keeps. The root mount is never removed or
restarted: its loss ends vfsd (§ Driver death and device loss).
`NS_LOOKUP`, an `NS_FORWARD` with a path, `NS_READDIR`, the shadowing of
fall-through entries, and a node's child count skip a node that is not
visible, so the name of a vacant node, or of a node whose own mount is
being removed with no mount below it, falls through to the root filesystem
as an absent name does. Only those requests fall through: `NS_STAT` on a
synthetic node, and an `NS_FORWARD` with no path, which re-mints the node
at fewer rights, are answered locally (§ NS_LOOKUP composition), and an
`FS_*` request on one is answered `fs_errors::UNKNOWN_OPCODE`, so nothing
is created on the root filesystem through one. An `UNMOUNT` (§ Unmount), a
driver's death once its mount's restart budget is spent, and a disk's loss
(§ Driver death and device loss) are the callers of `begin_unmount`; a
restart that cannot start its driver ends as a removal too (§ Driver
restart).

A `MOUNT` that fails after its driver started releases what its record would
have held: it cuts off the partition grant and ends the driver's service
endpoint, every cap on it with it (§ Revocation), ends the driver with
`DESTROY_PROCESS`, since a driver that does not receive never sees its endpoint
go, and deletes the process handle and the death queue. A restart whose new
driver took no place in the tree releases it the same way (§ Driver restart).

### Unmount

`UNMOUNT` ([`vfs-ipc-interface.md`](vfs-ipc-interface.md#label-11-unmount) § Label 11) removes
the mount at a path in this order:

1. `find` the path's node and `begin_unmount` it, so no lookup crosses the mount from here on,
   taking its death queue out of the watch set in the same hold (§ Driver death and device loss).
   A node with no mount, or one whose removal or restart is under way, is refused, as is `/`.
2. Send the driver `FS_UNMOUNT` on a SEND derived from the record's `clients`, bounded by a timeout,
   with `UNMOUNT_FORCE` when the request carries it. While a system sleep holds the disk the request
   waits past the timeout and is sent again (§ A held disk). A `BUSY` answer to an unforced request
   ends the unmount: `restore_mount` puts the record back, and its death queue back in the watch
   set, and vfsd replies `BUSY`. When the mount's disk was lost meanwhile, vfsd then unmounts the
   mount as the loss does (§ Driver death and device loss) and replies `NO_MOUNT`.
3. Otherwise, whether the driver answered `SUCCESS` (it has released every open and exits), anything
   else, or nothing in time, tear the driver down without relying on it: retire the grant that the
   record's `grant` cap names, its block regions with it (§ Revocation), so the driver reaches the
   disk no more; end its service endpoint (§ Revocation), which stops a driver still receiving at
   once and has the reaper end every cap on it; wait, bounded, for the death on the record's
   `death_queue`; then send `DESTROY_PROCESS` on the record's `process`, which a driver that exited
   takes as a no-op, and delete the process handle and the death queue.
4. `remove_mount` the record and reply `SUCCESS`. When a mount below it remains, the node is
   now a synthetic intermediate.

Only the request that began a node's removal ends it, so a concurrent `MOUNT` at the path is
refused (`TABLE_FULL`) and a concurrent `UNMOUNT` of it finds the removal under way (`NO_MOUNT`)
until then. The node stays in the tree, vacant unless a mount below it remains, and a later `MOUNT`
at the path installs on it (§ Synthetic root state).

### Driver death and device loss

Once it has spawned the service threads, vfsd's main thread is the *watch thread*: it waits on one
wait set, the *watch set*, of `WAIT_SET_MAX_MEMBERS` (1024) members, made whole at startup so no
growth replaces it under the blocked waiter. The set holds vfsd's watch of devmgr's `block` class
(`devmgr_labels::WATCH_CLASS`, registered before the startup discovery, so no change after it is
missed) and the death queue of every mount lookups cross; its size is what bounds the tree to
`MAX_MOUNTS` (§ Synthetic root state). A death or a class change from before the thread first
waits stays pending in the set.

Whoever begins a mount's removal (an `UNMOUNT`, a death, a loss) or its restart (a death) takes
the mount's death queue out of the set in the same hold of the tree's lock as `begin_unmount` or
`begin_restart`; a refused `UNMOUNT` puts the queue back in the hold that restores the mount, a
`MOUNT` adds it in the hold that installs the mount, and a restart adds the new driver's queue in
the hold that ends the restart. The watch thread acts on a readiness only when, in one hold, the
queue belongs to a mount lookups cross and yields a death entry, so a readiness taken before another
remover claimed the mount, or one for a node a later mount reuses, finds nothing to act on.

- **A driver's death.** The watch thread claims the mount: it begins its restart (§ Driver restart),
  or, when the mount's restart budget is spent, its removal, and tears it down without the driver,
  which no longer answers: it cuts off the partition grant and ends the driver's service
  endpoint, as an unmount does (§ Unmount), destroys what is left of the process, and removes the
  record. The path then falls through to the root filesystem, or, for `/data/owners`, stays an
  empty directory (§ Sealed nodes). Either way every cap a client held
  through the mount dies. The thread then probes the mount's disk, since a driver whose block device
  was revoked exits at its next block request
  ([docs/storage.md](../../../docs/storage.md#failure-and-revocation-invariants) § Failure and
  Revocation Invariants).
- **A change of the class.** devmgr signals the watch when it serves a block driver and when it
  withdraws one. The watch thread probes every held disk. A discovery of new disks (before a
  runtime role lookup) probes each once it is held, since devmgr can withdraw one after discovery
  asked about it and before the watch thread can see it held.
- **The probe** asks devmgr about the disk's instance ordinal (`QUERY_DEVICE` on the `block`
  class); `WITHDRAWN` means the disk is gone for good, since devmgr never serves an ordinal
  again. The probe does not call the disk's own cap: devmgr takes a removed device's driver out of
  its class, signalling the watches, before it revokes the driver's endpoint
  ([devmgr hotplug](../../devmgr/docs/hotplug.md#removal) § Removal), and a call on a driver that is
  live but wedged would block the watch thread.
- **A disk's loss.** A disk found withdrawn is marked removed:
  its partitions leave every role lookup, while it keeps its index in the disk list, which the
  records of its mounts name. Each mount on it is claimed and unmounted as a forced `UNMOUNT` is
  (§ Unmount): `FS_UNMOUNT` with `UNMOUNT_FORCE`, bounded, then the teardown, whether the driver
  answered or not. An idle driver, or one serving from its page cache, has touched no block since
  the removal and has not exited; the class watch is what sees its disk go. A mount the claims
  passed, because a `MOUNT` installed it or a refused `UNMOUNT` restored it after them, is torn
  down the same way by that request, which checks the disk after the install or the restore and
  replies `NO_MOUNT`; the disk is marked removed before the claims, so the claims or that check
  see the mount. The claims pass a mount that is restarting, whose restart checks the disk
  itself (§ Driver restart).
- **The root.** Once vfsd has mounted the root, before it serves anything, it sends
  `DECLINE_RESTART` on its `block` class SEND for the root disk's ordinal, so devmgr does not
  restart that disk's driver. The death of the root mount's driver, or the loss of its disk, ends
  vfsd: it logs `FATAL: root filesystem lost` with the cause and exits with code 1 through
  `sys_aspace_exit`, which ends the whole process whichever thread makes it
  ([docs/process-lifecycle.md](../../../docs/process-lifecycle.md#exit-reason)
  § Exit reason). vfsd is critical and never restarted
  ([vfsd.svc](../../../rootfs/system/config/svcmgr/services/vfsd.svc)), so svcmgr shuts the system
  down ([docs/supervision.md](../../../docs/supervision.md)).

### Driver restart

A mount below `/` whose driver dies is restarted in place, in the revoke-and-re-resolve shape
([docs/supervision.md](../../../docs/supervision.md#restart-shapes) § Restart Shapes): a node cap's
badge names state in the dead instance, which a new one cannot honour. The root mount is never
restarted: its driver's death ends vfsd (§ Driver death and device loss).

- **Budget.** The tree keeps a restart budget with each mount's record
  ([shared/restart-budget](../../../shared/restart-budget/README.md): `RESTART_BURST`, 3,
  restarts in a `RESTART_WINDOW_NS`, 60 s, window). A `MOUNT` starts it whole; a restart, and a
  refused `UNMOUNT`'s restore, keep it. A death that finds it spent tears the mount down, as
  § Driver death and device loss says.
- **Begin.** In the hold that takes the death, the watch thread charges the budget and holds the
  mount *restarting* (`VfsdRootBackend::begin_restart`), and takes its death queue out of the set.
  While restarting, the mount is crossed by no lookup and its name stays visible: a lookup that
  would cross it is answered `IoError`, never resolved through the root filesystem, an `UNMOUNT` of
  it is answered `NO_MOUNT` and a `MOUNT` at its path `TABLE_FULL`, as during a removal, and a
  disk's loss passes it. The watch thread then tears the dead instance down: it retires the grant
  that the record's `grant` cap names, the block regions registered through it with it (§
  Revocation); ends the driver's service endpoint, and with it every cap a client holds through the
  mount, so each fails closed (§ Revocation); and destroys what is left of the process and deletes
  its handle and death queue, and ends every session's endpoint to the dead instance (§ Per-session
  driver endpoints). It starts the new driver on a thread of its own, since that start reads the
  root filesystem and can block, while the watch thread must stay free to see the root's death and a
  disk's loss.
- **Start.** The restart thread checks that the disk is not removed, cuts off the dead driver's
  grant when the watch thread's cut-off of it failed (§ Revocation), registers the partition's range
  (`first_lba`, `length_lba`) again through blockd, a new grant, waiting up to 60 s
  (`RESTART_WAIT`) for a blockd when none serves, and starts a
  driver with its partition cap on a new service endpoint,
  with a new death queue, as a runtime `MOUNT` does: from the installed `/system/services/fs/fatfs`,
  through `CREATE_FROM_FILE`, never from the boot module, named `fatfs:` and the mount's path, and
  probed with `FS_MOUNT`. Every spawn, a `MOUNT`'s and a restart's, ends: the wait for the new
  driver's bootstrap round ends at its death or at a bound (`bootstrap::ROUNDS_BOUND_MS`, 12 s),
  and the probe at another (`PROBE_TIMEOUT_MS`, 10 s); a driver past either is destroyed.
- **End.** In one hold the new driver's death queue joins the set and its record replaces the dead
  one's (`VfsdRootBackend::finish_restart`), the new record keeping the new grant; lookups cross
  into it from then on, so a client resolves the mount's path again and reaches the new driver. The
  thread then checks the disk again, as a `MOUNT` does after its install, and tears the mount down
  as a forced `UNMOUNT` when the disk was lost meanwhile.
- **Failure.** A retire of the dead driver's grant that the restart thread tries again and that
  fails again, other than for the block driver's death, a removed disk, a registration that fails, a
  driver that does not start, or a death queue the set refuses ends the restart as a removal
  (`VfsdRootBackend::abandon_restart`): a new grant the restart made is cut off, the record removed
  as at the end of an unmount, and the path falls through to the root filesystem, or, for
  `/data/owners`, stays an empty directory (§ Sealed nodes).

A disk added or inserted again is a new driver at a new ordinal. vfsd mounts none of its
partitions on its own: each runtime role lookup first has blockd look for the disks served since
the last one and takes those it holds, so a `MOUNT` resolves a partition the statement names on the
disk the statement binds it to, the boot disk or the disk at its PCI location, whenever devmgr
serves that disk; a disk elsewhere carrying the partition's GUIDs takes nothing
([`vfs-ipc-interface.md`](vfs-ipc-interface.md#label-10-mount) § Label 10).

---

## NS_LOOKUP composition

`NS_LOOKUP(parent, path)`, and `NS_FORWARD(parent, path)` with a path, against
any cap on vfsd's namespace endpoint dispatch in two stages, from
`vfsd::namespace_loop`. An `NS_FORWARD` with no path re-mints the
addressed node at the rights it asks for within its badge's
([`shared/namespace-protocol/README.md`](../../../shared/namespace-protocol/README.md)
§ NS_FORWARD), in the protocol crate:

1. **Local-child match.** The namespace-protocol crate walks the path's
   components, calling `VfsdRootBackend::lookup`, which searches a node's
   visible children (§ Mount record), for each. A match on a child whose
   mount is restarting is answered `IoError` (§ Driver restart). A
   match on a *terminal* child returns
   an `EntryTarget::External` view carrying the driver's unbadged
   endpoint and the peer root node; the namespace-protocol crate
   ([`shared/namespace-protocol/README.md`](../../../shared/namespace-protocol/README.md)
   § NS_LOOKUP) mints a fresh `cap_derive_badge` on that endpoint carrying the
   composed `parent_rights ∩ entry.max_rights ∩ caller_requested` rights. The
   reply cap belongs to the underlying filesystem driver's namespace
   endpoint; subsequent walks bypass vfsd entirely, and the walk stops
   there, the reply's consumed count telling the client how many
   components remain for the driver. A match on a *synthetic
   intermediate* child returns an `EntryTarget::Local` view; the walk
   goes on to the next component in that node only when the node is
   sealed (`VfsdRootBackend::continues_walk`), since the names of any
   other fall through; else it stops there: the protocol crate mints a
   `cap_derive_badge` on `namespace_ep` addressing the intermediate's
   `NodeId`, so the client's next `NS_LOOKUP`, carrying the rest of the
   path, lands back on vfsd, where stage 2 can forward it.

2. **Fall-through.** If the path's first component may name no visible
   child in any spelling (§ Spellings of one entry) and the parent is not
   sealed, the name is the root filesystem's, in its directory at the
   parent's path. vfsd's dispatcher (`fallthrough::serve` in
   `services/vfsd/src/fallthrough.rs`) copies that path and lets the
   tree's lock go, walks the root mount to the directory on vfsd's own
   rights, relays the request there, and replies with the upstream
   response. A request on the system root itself needs no walk. The
   request is relayed as an `NS_FORWARD` carrying the same path, so the
   root filesystem walks the whole path and the reply travels back
   unchanged. Its rights word (`namespace_protocol::NodeRequest::relay`)
   bounds the walk by the caller's rights, the inbound cap's badge
   rights (within the request's own bound, for a relayed `NS_FORWARD`),
   and asks for the caller's requested rights. This is required because
   vfsd's walk to the directory gives it a cap of full namespace rights:
   the root filesystem would walk a relayed `NS_LOOKUP` with those
   rights, minting caps of rights the caller lacks and revealing entries
   the caller's rights hide. Bounded by the caller's rights, the root
   filesystem checks `LOOKUP` and visibility at each component, and
   composes each entry's rights, as for the caller's own cap
   ([`shared/namespace-protocol/README.md`](../../../shared/namespace-protocol/README.md)
   § NS_FORWARD), which keeps walking monotonically attenuating across
   the boundary, as
   [`docs/namespace-model.md`](../../../docs/namespace-model.md#cross-server-entries)
   § Cross-server entries requires of a relay.

   `NotFound` is the root filesystem's own answer, to the relay or to the
   walk: that it has no such directory. Every other failure is answered as
   one: the driver's error, or `IoError` when a call fails or has not
   returned within the request's one bound, `FALLTHROUGH_TIMEOUT_MS` (10 s),
   which a system sleep that holds the disk extends (§ A held disk).
   What each outcome is answered with is the host-tested
   `root_backend::fallthrough`.

   The fall-through preserves the namespace-model rule that root-fs
   entries remain reachable unless explicitly shadowed by a
   registered mount: paths like `/system/services/svcmgr` reach the root
   fs through the synthetic root's fall-through. Mount-point names
   take precedence so that a future `/system/services` mount (if installed)
   shadows the root-fs entry without changing the root filesystem's
   on-disk contents.

3. If neither stage matches, for a name of a sealed node or another
   spelling of a visible child's, the protocol crate replies `NotFound`.

`NS_READDIR` against a synthetic tree node enumerates its local children
first, then the entries of the root filesystem's directory at the node's
path, skipping any that may name a local child, through the same
`fallthrough::serve`. Each request reads that directory from its first
entry, so a whole listing costs the square of its entries in calls. A
listing therefore shows both the node's mounts and the underlying
root-fs contents, consistent with lookup fall-through. The calls one
request makes to the root filesystem's driver, the walk to the directory
included, share one bound (`FALLTHROUGH_TIMEOUT_MS`, 10 s), and each
reply is decoded whole (`client::readdir_reply`). The listing ends at
the directory's end, or when the root filesystem has no such directory;
any other failure is answered as one, as a lookup's is, past the bound
or at a reply the protocol does not allow `IoError`. `NS_STAT` against a
synthetic node reports the node itself (a directory) and does not
consult the fall-through.

---

## Mount-crossing mint

A successful terminal `MOUNT` mints **one** badged SEND on the driver's
namespace endpoint at full rights — `caller_root_cap`, returned to the
`MOUNT` caller (or dropped on the internal `auto_mount_role` path that
handles the `/esp` and `/data/owners` mounts without a synchronous caller). The
backend then retains the driver's **unbadged** namespace endpoint
(`driver_ep`) as the `cap` of the terminal node's mount record.

Every `NS_LOOKUP` that crosses the mount mints a *fresh* badged SEND on
that endpoint carrying the composed
`parent_rights ∩ entry.max_rights ∩ caller_requested` rights (the
`EntryTarget::External` arm of the protocol crate's walk; see
[`shared/namespace-protocol/README.md`](../../../shared/namespace-protocol/README.md)
§ NS_LOOKUP). Storing the unbadged
endpoint — rather than a pre-badged root cap — is what carries
attenuation across the mount boundary
([`docs/namespace-model.md`](../../../docs/namespace-model.md#cross-server-entries)
§ Cross-server entries): a node cap's rights live in its
badge, and the kernel forbids re-badging an already-badged cap
(`SYS_CAP_DERIVE` gives no new badge to a badged source; see
[`docs/capability-model.md`](../../../docs/capability-model.md#kernel-guarantees)
§ Kernel guarantees), so a stored badged cap
could only ever be `cap_derive`-copied at its original full rights,
laundering authority. The root mount is the exception — its
`cap` is a *badged* SEND on the root fs, safe because the caller's
rights bound each relayed request (§ NS_LOOKUP composition) and no reply
cap is minted from it.

### Revocation

The supported revocation primitive for a mount is **destroy the fs
driver**: ending the driver's endpoint (a driver's service and namespace
endpoint are one) invalidates every cap ever issued on it: the mount
record's `cap`, every per-lookup reply cap, and the `MOUNT` caller's
copy. This is the `kill the server` shape documented in
[`docs/namespace-model.md`](../../../docs/namespace-model.md#revocation).

A client derives what it likes from a cap it was given, so how long a revoke
that reaches the clients' caps takes is their choice, and no thread of vfsd
that serves a request, watches the drivers or restarts one makes such a revoke.
vfsd therefore holds each endpoint it makes for a driver, its service endpoint
and each session's (§ Per-session driver endpoints), as two halves
(`src/endpoint.rs`), both derived from the cap the endpoint was created with,
which vfsd then deletes, so that neither is in the other's subtree:

- the **receive half**, `RECEIVE` alone. The cap the driver receives on
  derives from it, and no client holds one that does.
- the **clients' half**, an unbadged `SEND|GRANT|IDENTIFY`. The cap the driver
  mints on derives from it, and so does every cap on the endpoint vfsd or the
  driver issues.

To end an endpoint, vfsd revokes the receive half itself, one call that reaches
the driver's one cap: a receive the driver waits in ends, and it can start no
other, so from then on it takes no request on the endpoint, whatever caps on it
still stand. One it took before may still finish. It then deletes that half, on
the same thread, and every call that waits on the endpoint fails. Of a driver that
derived more from its cap than the one call covers, it hands the half to its
reaper ([`shared/cap-reaper`](../../../shared/cap-reaper/README.md)) instead, and the
calls fail when that has deleted it. The reaper, one thread that carries each
revoke on in turns, always gets the clients' half, and a cap a client holds is
gone when its revoke has reached it. A client that derived
a large tree so delays the other ends by one turn each time, and no request. The
reaper makes those revokes in the fair class, below vfsd's level, so a tree
keeps no service from a CPU for longer than one call ([shared/cap-reaper § The
level](../../../shared/cap-reaper/README.md#the-level)). The room for the end of
both halves is promised before the endpoint is made, so an endpoint that exists
can always be ended; a mount or a session's reach for which the heap has no such
room fails.

A filesystem driver also derives what it likes, from a cap that came with a request
vfsd relayed to it (§ Session endpoints), and a client can be the driver's accomplice.
vfsd relays a derivation of its own, and takes it back when the driver did not answer:
the thread that relayed makes one revoke call for each cap, which ends at most 256
capabilities, and hands the reaper what is left. The caller is answered then, so a copy
the driver made past those can outlive the answer until the reaper has reached it. The
room for each end is promised before the relay, and a request for which there is none
is refused.

The driver's block-device authority is one grant of virtio-blk's,
which vfsd ends through the record's `grant`: it retires the grant
(`BLK_RETIRE_PARTITION` on `grant`), after which virtio-blk ends the
grant's regions and its endpoint, revoking the driver's partition cap and
region caps, and serves no request of the driver whenever it was sent; then
vfsd deletes `grant`
([shared/blk-server](../../../shared/blk-server/README.md#grants-and-regions)
§ Grants and regions). A partition granted again is registered again, a
new grant; a restart and each swap hand-out do so. The
block driver's death makes the retire fail with the grant already gone. A
retire answered `OUT_OF_BOUNDS` on `grant` finds the grant already
retired, by an earlier retire whose reply was lost, and completes the
cut-off
([shared/blk-server](../../../shared/blk-server/README.md#label-10-blk_retire_partition)
§ Label 10). Any other failure is logged, and vfsd then keeps the cap: the
driver may still reach the partition. vfsd grants a partition to a
mount only through its ledger of grants (`src/grants.rs`), which allows one
grant of a partition at a time and holds the kept cap of each whose cut-off
failed. The next `MOUNT` or restart that wants the partition cuts that grant
off first, and is refused (`IO_ERROR`), or becomes a removal
(§ Driver restart), when the retire fails again; the loss of the disk drops
the cap, its grant gone with the block driver. The sequence and the ledger
are the host-tested `vfsd-grant` crate.
Per-cap revocation — invalidating one issued node cap without affecting
its siblings — is not supported by this scheme. A session's capabilities on
a driver are revoked together, by the end of the session's endpoint to it
(§ Per-session driver endpoints).

---

## Session endpoints

A session minter opens a session's endpoint with vfsd and asks for the session's roots on it
([vfs-ipc-interface.md](vfs-ipc-interface.md) § Session minter). vfsd mints every capability it
issues on a session's endpoint from the SEND the minter handed it, so the minter's revoke of that
SEND's parent ends each of them, and serves every request on the endpoint itself:

- **A synthetic node** is served as on the system root (§ NS_LOOKUP composition), through
  `root_backend::SessionTree`, with every node cap minted on the session's endpoint, except that a
  sealed node (§ Sealed nodes) is an empty directory whose mount no walk crosses, whatever the state
  of the mount: owners' storage is reached only through an owner directory's own root
  (`OWNER_ROOT`). A walk that crosses a mount is answered with a cap minted on the session's
  endpoint to the mount's driver, and a name that falls through is relayed to the root filesystem
  as on the system root, vfsd's walk to the directory and the relay both on the session's endpoint
  to it (§ Per-session driver endpoints). A listing carries no cap, so it goes on vfsd's own root
  cap.
- **An anchor** is a root inside a filesystem: a mount point, a directory below one, or one below a
  name that falls through. When the root is asked for, vfsd enters the filesystem where its tree
  says (`VfsdRootBackend::walk_start`: the first mount on the path, or the root mount for a path
  that falls through) on the session's endpoint to that driver, walks the rest of
  the path there one component at a time, keeps the driver's cap on it at the anchor's rights in the
  session's record page, and relays each request on the anchor to that cap: a walk as an
  `NS_FORWARD` at the rights the caller's badge and request allow, `NS_STAT` and `NS_READDIR` as
  they came; any other label with its caps only on a badge that carries exactly the anchor's rights.
  A held cap that has died (its driver restarted, or its mount was removed) is walked to again once,
  the same way, and the request sent on what the walk found, all within the request's one bound
  (`FALLTHROUGH_TIMEOUT_MS`). A request is answered `NotFound` only when that walk learns that no
  directory is there; one whose walk meets a bound is answered `OutOfResources`, as is one with caps
  that vfsd has no room to take back (§ Revocation, § `CSpace` headroom), which is not relayed; and
  one whose walk fails otherwise or meets a mount being restarted, or that is not answered within
  the bound, `IoError`, the caps it carried revoked wherever they went (§ Revocation). A filesystem
  request reads each in `fs_errors`' codes ([vfs-ipc-interface.md](vfs-ipc-interface.md) §
  Sessions).

A path that ends on a synthetic node with no mount on it is a root on that node; one that reaches a
mount, or a name the tree does not hold, is an anchor (`VfsdRootBackend::session_root`).
`/data/owners` and below, and any spelling of `owners` or `data` that is not the node's (§ Spellings
of one entry), are refused to `PATH_ROOT`.

Each open session's receive side is a member of one of vfsd's session wait sets, 64 sessions to a
set, and the set's receive thread serves its sessions' requests in turn; a set and its thread are
made at the first session of their group and kept. Every wait of one request for filesystem drivers
(the making of an endpoint, or the wait for another request that is making it, a walk, or the
relay) ends by one deadline (`src/deadline.rs`), `FALLTHROUGH_TIMEOUT_MS` after the
request was received, or later when a system sleep holds a disk (§ A held disk). A request so holds
the thread up to that bound, and a session's request queued behind those of its set's other sessions
waits up to the bound for each.

`OPEN_SESSION` takes as the receive side only an endpoint cap with `RECEIVE`. The minter can still
revoke it, at any time, and the kernel takes a member out of a wait set only by a live cap on it:
the endpoint then stays in the set, with a place there, and is reported for as long as a call is
queued on it. Such a set is *stray* (`ipc::wait_set::WaitSet`), and vfsd replaces it: the set's
receive thread before its next wait, when a receive finds the receive side gone, and an
`OPEN_SESSION` before a session joins the set, when an ended session's receive side could not be
taken out. The receive side of each open session that still has one moves from the old set to a new
one; the old one is then deleted, which lets the stray member go and wakes the thread to wait on the
new one. A session whose receive side is gone is served no more, and stays open until its minter
ends it.

The session state's lock (`Sessions::state`) is held across no IPC. It is taken inside
`root_backend`'s where one step needs both, a request on a synthetic node and the owners notices of
a mount's change, and never the other way round.

vfsd tells each owners watch when the mount at `/data/owners` is removed, by an `UNMOUNT`, its
driver's death with its restart budget spent, a restart that fails or its disk's loss (§ Unmount,
§ Driver death and device loss, § Driver restart), and when a mount is installed there again
(`OWNERS_LOST`, `OWNERS_RETURNED`). sessiond holds one watch, made at its start
([services/sessiond/README.md](../../sessiond/README.md)).

---

## Per-session driver endpoints

A session reaches each filesystem driver on an endpoint vfsd makes for that session and that
driver instance, so every capability of the session's walks into a filesystem, the driver's open
and filesystem-session capabilities included, dies with the session
([capability-model.md](../../../docs/capability-model.md) § Per-session endpoint pattern;
[fs-driver-protocol.md](../../fs/docs/fs-driver-protocol.md) § Per-session endpoints). The records
are the host-tested `vfsd-session` crate's (`drivers::Drivers`), kept beside the session table
under `Sessions::state`: a session takes its row when it opens and frees it when it ends, so a
request served for an ended session reaches no row.

- **Reach.** At the session's first reach of a driver instance (a walk that crosses a mount, a
  lookup relayed to the root filesystem, an anchor's walk), vfsd makes the endpoint. The session's
  first reach of any driver requests its run through the charge-only handle of its `OPEN_SESSION`
  (`REQUEST_MEMORY_CAPS` with `REQUEST_CHARGE_NODE`), charged to the session's node: `ceil(8 × the
  kernel's endpoint debit class / 4096)` contiguous pages, one page while the class is 512 bytes or
  less, from which each of the session's endpoints is retyped. vfsd keeps the endpoint's two halves
  (§ Revocation) and hands the driver a cap derived from each, a `RECEIVE` and an unbadged
  `SEND|GRANT|IDENTIFY` (`FS_ADD_SESSION_ENDPOINT`), within the request's deadline (§ Session
  endpoints). No lock is held meanwhile: the record holds the session's entry for the instance as
  *being made*, and the run as *being taken*. Another request of the session that needs that
  endpoint, or the run, waits for the making to end, within its own deadline, and looks at the
  record again; every other request goes on. So a driver that does not answer delays the requests
  that need an endpoint to it, of whichever session, and no request that needs none.
- **Mint.** vfsd mints every capability of the session on the driver's side on the clients' half,
  under `Sessions::state`: a mount crossing (`SessionTree`'s external target is that half), and the
  filesystem's root, where a request that falls through and an anchor's walk start; the driver mints
  every reply capability on the endpoint the request came in on, so the rest of each walk is on it
  too. A capability derived from the half and used after the lock is let go is ended by the half's
  revoke, and its handle then fails closed.
- **Bound.** A session reaches at most 8 driver instances (`MAX_SESSION_DRIVERS`). A walk that would
  reach a ninth, or whose driver refuses the endpoint at its own bound (`TOO_MANY_OPEN`) or for
  memory (`OUT_OF_MEMORY`), or for which vfsd's `CSpace` cannot be topped up (§ `CSpace` headroom)
  or its reaper has no room for the endpoint's end (§ Revocation), is answered
  `NsError::OutOfResources`, and `PATH_ROOT` and `OWNER_ROOT` `TABLE_FULL`; any other failure to
  make the endpoint is answered `IoError`.
- **End.** The session's end (`END_SESSION`, `RESET_SESSIONS`) hands each clients' half to the
  reaper, which ends every capability minted for the session wherever it went, then calls each
  driver (`FS_END_SESSION_ENDPOINT`), a request's calls to one driver within one bound together, and
  none again in the request after one failed, then ends the receive half of each endpoint
  ([vfs-ipc-interface.md](vfs-ipc-interface.md) § Bounds). A driver that takes the request up only
  after that finds its receive side revoked, and replaces the wait set it was in
  ([fs-driver-protocol.md](../../fs/docs/fs-driver-protocol.md) § Label 26). The reply so says that
  no driver takes a request of the session any more, not that every capability of it is gone, nor
  that a driver which did not answer has finished the request it holds. The end of each half holds
  the session's run, and the thread that ends the last of them gives it back, so the run stays
  charged to the session's node until the reaper is done. An endpoint a driver was not told of
  leaves the driver's wait set as it dies, but keeps its slot of the driver's
  `MAX_SESSION_ENDPOINTS` until that driver dies.
- **Teardown.** A driver's teardown (an unmount, a death, a restart) ends every session's endpoint
  to its instance after the driver's service endpoint: vfsd frees its record and ends both its
  halves (§ Revocation), telling no one. An endpoint being made for the instance meanwhile fails its
  hand-over, or finds its record freed, and is not kept. A session's next reach makes a fresh
  endpoint with the driver that replaced it, retyped from the same run, since an endpoint's debit is
  credited back when it dies.

## A held disk

A system sleep holds the disks from the suspend of each `block` driver to its resume
([docs/power-management.md](../../../docs/power-management.md#devices) § Devices), for longer, when
devices answer slowly, than any bound vfsd puts on a filesystem driver. A filesystem driver waits
for its disk without a bound and serves one request at a time, so it answers nothing meanwhile, as
one that failed does. vfsd tells the two apart by devmgr's answer to `QUERY_DEVICE_PHASE`, sent on
a SEND that carries `PHASE_QUERY` alone: whether a device phase is open, and how long ago the last
one ended. It asks when a bound has passed, and before each step that cannot be sent twice (below).
It does not ask the block driver, which it trusts less than itself, and which could say without end
that it is held.

**The rule** ([shared/held-disk](../../../shared/held-disk/README.md), host-tested; `src/hold.rs`
and `src/deadline.rs` serve it). A driver is given up when it has not answered for the whole of its
bound, counted from the start of the request's wait or from the end of the last phase, whichever is
later.

- While a phase is open, the request waits in vfsd and asks again every 100 ms. One question at a
  time is under way however many requests wait, and each takes an answer to a question asked after
  its own need of it. When the phase has ended, the request is sent again, with its whole bound.
- With no phase in the wait, the driver is given up at its bound, as it is when devmgr does not
  answer a question within 5 s. A phase that ended no more than 100 ms after the wait began counts
  as over before it, unless devmgr answered in the wait that it was open, since vfsd counts the end
  back from each answer and it moves by a few milliseconds.
- A walk of a path ends with `IoError` both when its bound passes and when the driver answers that,
  so vfsd asks devmgr after either, and makes the walk again when a phase was open during it. A walk
  that vfsd's own namespace answers `Held` is made again until the bound ends, and then ends with
  `IoError`. A `Held` of the driver's own is `IoError` to vfsd too. So `PATH_ROOT` and
  `OWNER_ROOT`, which their minter sends again after a `BUSY`, are answered that only when vfsd
  refused the request itself (**The threads**, below), and no driver can say that a sleep holds it.

A driver that is stuck is therefore given up once its bound has passed since the last phase that
overlapped the wait, and devmgr has answered. Neither a filesystem driver nor a disk can stretch
that: devmgr bounds each step of a phase and ends the phase of an owner that stops
([docs/power-management.md](../../../docs/power-management.md#devices) § Devices), and only a holder
of `SLEEP_AUTHORITY` opens another one.

**What is sent twice.** The kernel withdraws a call whose bound passes, and the driver may already
have taken it, so its second sending must do no harm after a first that was carried out and whose
reply was lost:

- `FS_MOUNT`, and the walks and listings change nothing in the driver but the capabilities they
  answer with, and those of a lost reply end with the driver's endpoint or the session.
- `FS_UNMOUNT` that was carried out ends the driver's process, which the mount's death queue says; a
  `BUSY` one changed nothing.
- `FS_ADD_SESSION_ENDPOINT` answered `EXISTS` the second time, for a key vfsd never uses twice, was
  carried out the first time, and `FS_END_SESSION_ENDPOINT` answered `NOT_FOUND` likewise.
- `OWNER_ROOT`'s `FS_MKDIR` answered `EXISTS` walks to the directory, as for one that was there
  before.

A request on an anchor that carries caps or changes a directory (`FS_SESSION`, `FS_CREATE`,
`FS_MKDIR`, `FS_REMOVE`, `FS_RENAME` and the other labels that are neither a walk, an `NS_STAT` nor
an `NS_READDIR`) is sent once. vfsd asks devmgr before it sends one, and waits an open phase out
first. One the driver had already taken when a phase began, and whose reply that phase keeps back
past the bound, is answered `IoError` or `IO_ERROR`, and whether it was carried out is not known, as
for any driver that does not answer in time.

A `MOUNT` waits an open phase out before it starts, since the driver's binary is read from the root
filesystem, and its walks, its wait for the driver's process and its probe follow the rule.

**The threads.** A phase may last longer than a client should wait for a request that needs no
driver, so the requests that wait for one never hold all of an endpoint's threads
(`vfsd_session::hold::Places`): one that would take the last free thread of the service or the
namespace endpoint into a wait for a phase is refused instead.

| Request | Refused as |
|---|---|
| `NS_LOOKUP`, `NS_FORWARD`, `NS_READDIR` on the namespace endpoint | `NsError::Held`; std sends a walk or a listing again |
| `UNMOUNT` | `BUSY` with 0 open files, the mount kept, its driver not asked |
| `MOUNT` | `BUSY`, nothing mounted and nothing begun |
| `PATH_ROOT`, `OWNER_ROOT` | `BUSY`; sessiond sends it again |
| `END_SESSION`, `RESET_SESSIONS` | not refused; the driver is not told, as one that does not answer |

An `UNMOUNT` whose driver was asked is not refused any more: a mount restored under a driver that
then exits would be taken for one that died. It keeps its place until the driver answers, exits or
is given up. Nor is a `MOUNT` that has begun: its caller could not tell what of it was done. It
keeps one place from there to its end, for all its waits, those of the auto-mounts after a root
mount included. vfsd asks a driver to unmount, and begins a `MOUNT`, only while at most two others
of the service endpoint's four threads keep theirs (`Places::keep`), so with every thread taken
there is always a request to give up. An `UNMOUNT` or a `MOUNT` past that is answered as in the
table, phase or not.

Requests that are still within their bound when a phase opens can hold every thread until the first
bound passes, as behind any driver that does not answer. The receive thread of a session wait set
serves its own 64 sessions at most and waits the phase out: they all wait for the one phase, which
their files on the held disks do too. The watch thread's forced unmount of a mount whose disk is
lost never waits for a phase.

svctest's `vfsd_held_disk` phase holds the disks past the bounds, with lookups, a session's walk and
roots, an `UNMOUNT` and the other clients' requests waiting, one more on the service endpoint than
its threads let into the phase.

---

## `CSpace` headroom

vfsd runs on the `CSpace` its creator seeds, and keeps capabilities for each session it serves:
the session's receive side, the SEND it mints on, its charge-only handle and its record page;
the run of each session that reaches a driver; the two halves and the driver's service SEND of
each per-session endpoint; and the driver cap of each anchor. So its slots grow with the
sessions, past what the seeded `CSpace` holds. vfsd holds its headroom above a low-water mark
through `std::os::seraph::CSpaceHeadroom`, whose rule
[runtime/ruststd/README.md](../../../runtime/ruststd/README.md) § CSpace slot headroom states:
below `CSPACE_LOW_WATER` plus a page's slots, or a growth budget below a page, it funds the
slot-page pool from memmgr for `CSPACE_TOPUP_SLOTS`, twice the mark (`src/headroom.rs`).

The mark is the most one request takes at once, for each vfsd thread that can take slots while one
tops up: the caps the request carries, a relay's derivations of them and its reply's caps, the
caps of a driver's reply to an endpoint's hand-over, a per-session endpoint made for it, and an
anchor's walk, which holds more than that of a request that falls through, for the service
threads, the namespace threads, a receive thread for each session wait set, the watch thread, the
workers and a restart's thread: about 730 slots.

vfsd holds it before each operation that keeps slots past its request: `OPEN_SESSION`, the making of
a session's endpoint to a driver (§ Per-session driver endpoints), an anchor's walk, and a relay
that carries caps, whose end the reaper may have to finish (§ Revocation). A failed top-up is
retried at the next hold, and a run of them is logged once. While the headroom is short of the mark
and its top-up was refused, the operation keeps no capability, so the slots left and the IPC receive
reserve the next top-up's reply needs stay free: `OPEN_SESSION` is answered `OUT_OF_MEMORY`, a walk
that would make an endpoint and a request with caps on an anchor `NsError::OutOfResources`
(`TOO_MANY_OPEN` in `fs_errors`' codes), and `PATH_ROOT` and `OWNER_ROOT` `TABLE_FULL`
([vfs-ipc-interface.md](vfs-ipc-interface.md)).

---

## Two endpoints, one process

vfsd holds two un-badged endpoints:

- **Service endpoint** — `MOUNT`, `UNMOUNT`, `GET_SYSTEM_ROOT_CAP`, `GET_SWAP_PARTITION`, and the
  session minters' labels (§ Session endpoints), whose walks and owner-directory creation call only
  filesystem drivers, within their bounds, and memmgr. Multi-threaded recv (`SERVICE_THREAD_COUNT`
  handlers) so that independent requests proceed while one handler waits on a fatfs spawn. The count
  is a concurrency knob, not a correctness bound: nothing a handler waits on, its own IPC or a lock
  held across another request's, calls the service endpoint, since what a `MOUNT` handler blocks on
  (the worker pool, procmgr's `CREATE_FROM_FILE`, whose `FS_READ_MEMORY`s go to the fs driver that
  minted the file cap, the `/system/services/fs/fatfs` walk the namespace dispatcher serves, the new
  driver's bootstrap round and the `FS_MOUNT` probe, each within a bound, and a system sleep's end,
  § A held disk) and what an `UNMOUNT` handler blocks on (the driver's `FS_UNMOUNT` and its death,
  each within a bound, and procmgr's `DESTROY_PROCESS`) never calls the service endpoint, and
  neither does the discovery of new disks a `MOUNT` and each `GET_SWAP_PARTITION` run before their
  role lookup: blockd's `SETTLE`, `GET_DISK` and `GET_PARTITIONS`, devmgr's `QUERY_DEVICE_LOCATION`,
  and the forced unmount of a mount on a new disk found withdrawn, which blocks as an `UNMOUNT`
  does. A `GET_SWAP_PARTITION` also waits for the discovery lock, held across one discovery, and for
  the swap lock, which its holder keeps across a hand-out: one `BLK_RETIRE_PARTITION` call to the
  block driver, within `BLK_ANSWER_TIMEOUT_MS`, one discovery, within twice `ANSWER_TIMEOUT_MS` (40
  s), and one `GRANT_PARTITION` call to blockd, within `GRANT_TIMEOUT_MS` (70 s). A `PATH_ROOT`
  waits for filesystem drivers for `FALLTHROUGH_TIMEOUT_MS` in all, the wait for another request
  that is making the same session's endpoint included (§ Per-session driver endpoints); an
  `OWNER_ROOT`, which makes directories, for that long at each of its steps; and an `END_SESSION` or
  a `RESET_SESSIONS` for that long at each driver its sessions reached
  ([vfs-ipc-interface.md](vfs-ipc-interface.md) § Bounds); a system sleep extends each of these
  waits for all handlers but one (§ A held disk). None of blockd, devmgr, memmgr, the block drivers
  and the filesystem drivers calls vfsd's service endpoint. A request past the last free handler
  waits in the endpoint queue.
- **Namespace endpoint** — `NS_LOOKUP`, `NS_FORWARD`, `NS_STAT`,
  `NS_READDIR`. Multi-threaded recv (`NAMESPACE_THREAD_COUNT`, 3
  dispatchers); the `NamespaceBackend` methods are
  in-memory walks of one node's children or ancestors, made under the
  `root_backend` lock, which no dispatcher holds across a call. The only
  blocking calls are those of a request that falls through, which share one
  bound of `FALLTHROUGH_TIMEOUT_MS` (10 s): a root driver that stops
  answering holds a dispatcher up to that bound per request, so a lookup
  waits behind such requests only when each dispatcher has one, and a lookup
  that crosses another mount never reaches the root driver itself. While a
  system sleep holds the disks one dispatcher is left free (§ A held disk).
  Besides the tree and the sessions' records, each behind its lock, the
  dispatchers share only the state of § A held disk. The same
  endpoint is the kernel-derivation parent for every system-root cap vfsd
  ever issues via `cap_derive_badge` (the synthetic root cap, plus a fresh
  cap per synthetic intermediate descent). Every request on it passes the
  request gate with the namespace protocol's table (`driver::TABLE`), which
  a request on a filesystem driver's endpoint passes too, since a node cap
  may lead to either; a request the table refuses is answered
  `REQUEST_REFUSED`, and an `FS_*` label it admits is answered
  `fs_errors::UNKNOWN_OPCODE`, since vfsd's own nodes hold no file. No
  `NS_*` request carries a cap, and none a caller sends stays in vfsd: the
  gate deletes those of a request it refuses, a dispatcher those of an
  `FS_*` request. Such a cap arrives only through a synthetic intermediate's
  cap, minted `SEND_GRANT`: the system-root cap is `SEND` alone. Nor does a
  reply leave a cap behind: a lookup reply's node cap, minted by vfsd's own
  dispatch or, for a fall-through lookup, by the root filesystem, is kept by
  no one in vfsd, and vfsd deletes it when the reply is not delivered (the
  caller is gone, or its `CSpace` cannot take the cap).

At startup vfsd spawns the namespace dispatchers first, then self-mounts
root, `/esp`, and `/data/owners`, then spawns the service threads, and its
main thread becomes the watch thread (§ Driver death and device loss). The
dispatchers run first because the `/esp` and `/data/owners` mounts take the
post-boot fatfs spawn path: vfsd resolves `/system/services/fs/fatfs` with an
`NS_LOOKUP` walk through its own system-root cap, which re-enters the
namespace endpoint, before handing the file cap to procmgr's
`CREATE_FROM_FILE`. Service threads start only after the self-mounts,
so `GET_SYSTEM_ROOT_CAP` is never served against an unmounted root; its
reply contract, including `NO_MOUNT` when the root self-mount failed,
is specified in [`vfs-ipc-interface.md`](vfs-ipc-interface.md).

vfsd starts blockd before any of this, and a thread that restarts it after the root is mounted
([`docs/storage.md`](../../../docs/storage.md#block-layer) § Block Layer). Every blockd is created
with `CREATE_RESERVE`, since swapd's start waits for one.

vfsd is also the owner of fs-process lifecycle: `MOUNT` spawns the
fatfs driver via `worker_pool` (or, on the very first mount, from the
boot module). Each create names its binary for procmgr's verification
by its install path, `/system/services/fs/fatfs`, the boot module's name and the
on-disk file's alike. Each driver's `argv[0]` is `fatfs:` and its mount path
(`fatfs:/`, `fatfs:/data/owners`), the name procmgr's `LIST_PROCESSES` reports
for it. The root mount's driver is created with `CREATE_RESERVE`, a node
of the system reserve, since every binary a reserve service's restart
reads is read through it; every other mount's driver, a restarted one
included, is created outside the reserve
([memory-pool.md](../../memmgr/docs/memory-pool.md) § Distribution
policy, **System reserve**). The first-mount `CREATE_PROCESS` is permanent and structural —
`/system/services/fs/fatfs` is unreachable until root mounts, so moving spawn
responsibility elsewhere is a chicken-and-egg inversion.

Wire-label numbers for both surfaces live in `ipc::vfsd_labels` and
`ipc::ns_labels`.

---

## Lifetime

A successful `install` stores the mount's record (§ Mount record); the
tree keeps it until the mount is removed, and the record's caps are
vfsd's to release. A mount below `/` lasts until an `UNMOUNT` (§
Unmount), its driver's death with its restart budget spent, a restart
that fails (§ Driver restart), or its disk's loss (§ Driver death and
device loss) removes it, which releases the record's caps, a restart
replacing the driver's caps and its partition grant in the record: the
dead grant is cut off and the new record keeps the new grant (§ Driver
restart); the root mount lasts until vfsd exits, which its loss makes it
do. Per-process `system_root_cap` distribution (different processes
seeing different roots) is not implemented; a session's roots are minted on
the session's own endpoint (§ Session endpoints).

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [shared/namespace-protocol/README.md](../../../shared/namespace-protocol/README.md) | NS_* wire surface and dispatch crate |
| [docs/namespace-model.md](../../../docs/namespace-model.md) | Cap-as-namespace principles, sandboxing |
| [services/fs/docs/fs-driver-protocol.md](../../fs/docs/fs-driver-protocol.md) | Filesystem-driver-specific labels (FS_READ, FS_READ_MEMORY, …) |
| [services/vfsd/docs/vfs-ipc-interface.md](vfs-ipc-interface.md) | vfsd service-endpoint surface (MOUNT, UNMOUNT, GET_SYSTEM_ROOT_CAP, GET_SWAP_PARTITION) |

---

## Summarized By

[Storage](../../../docs/storage.md), [services/fs/README.md](../../fs/README.md),
[services/vfsd/README.md](../README.md)
