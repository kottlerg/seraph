# Filesystem Driver Protocol

IPC surface a filesystem driver implements **on top of** the cap-
native namespace protocol. The namespace surface (`NS_LOOKUP`,
`NS_FORWARD`, `NS_STAT`, `NS_READDIR`, name validation, rights
composition, error codes) is specified in
[`shared/namespace-protocol/README.md`](../../../shared/namespace-protocol/README.md);
this document covers the labels that remain fs-driver-specific:

- `FS_MOUNT` — vfsd-to-driver BPB-validation probe at mount time.
- `FS_UNMOUNT` — vfsd-to-driver unmount, after which the driver exits.
- `FS_ADD_SESSION_ENDPOINT` / `FS_END_SESSION_ENDPOINT` — vfsd-to-driver:
  serve, or stop serving, the endpoint vfsd made for one of its sessions
  ([Per-session endpoints](#per-session-endpoints)).
- `FS_SESSION` — start a session, whose opens' records live in pages
  charged to a node of the client.
- `FS_OPEN` — mint a per-open cap on a file node cap, in a session the
  request names.
- `FS_READ` — inline read on a file node cap or open cap.
- `FS_READ_MEMORY` / `FS_RELEASE_MEMORY` — memory-cap reads of an open, each
  lent in a page of its own that the client pays for and gives back.
- `FS_CLOSE` — release an open's driver-side bookkeeping; the holder
  still `cap_delete`s its open cap.
- `FS_WRITE` / `FS_WRITE_MEMORY` — inline and memory-cap writes on a file node
  cap or open cap, at an offset or at the file's end.
- `FS_CREATE` / `FS_MKDIR` — create a file or an empty directory in a
  directory; a create can open the new file in a session in the same
  request.
- `FS_REMOVE` — unlink a file or empty directory.
- `FS_RENAME` — rename an entry within one directory.
- `FS_TRUNCATE` — set a file's length.
- `FS_BIND` / `FS_CONNECT` — make a socket in a directory, and connect
  to one ([Sockets and FIFOs](#sockets-and-fifos)).
- `FS_MKFIFO` / `FS_OPEN_FIFO_READ` / `FS_OPEN_FIFO_WRITE` — make a FIFO
  in a directory, and open its read or write end.
- `END_OF_DIR` — readdir terminator, reused by `NS_READDIR`.

A driver runs as a separate process. It passes every request it
receives, on the service endpoint and on a per-session endpoint alike,
to the request gate (`ipc::gate`) with
`namespace_protocol::driver::TABLE`, before any handler runs. The table
has a row for each label and each kind of cap the label is sent on, with
the rights, the word counts and the capability counts the request may
have. A request that no row admits is answered
`ipc::gate::REQUEST_REFUSED` with the refusal's code in `data[0]`, its
caps deleted; so is a label no row names, a label on the wrong kind of
cap (an open's own label on a node cap, `FS_OPEN` or a directory label
on an open cap, any label on a session cap), a badge that lacks the
label's right or carries no rights, a request with a word more or less
than its section below lists, and one with a capability more. A request
with fewer capabilities than its section lists is admitted, since a
request whose transfer failed arrives with none, and its handler refuses
it as the section says. A request the table admits is answered as its
section says, and no section below repeats the gate's refusals among its
errors. The kinds of cap, by the badge's shape:

- `badge == 0` — service-level request from vfsd (`FS_MOUNT`,
  `FS_UNMOUNT`, `FS_ADD_SESSION_ENDPOINT` and
  `FS_END_SESSION_ENDPOINT`), on the service endpoint alone. One the
  table admits on a per-session endpoint is answered
  `fs_errors::UNKNOWN_OPCODE`, its caps deleted.
- `badge != 0` carrying namespace rights in bits 40..64, with the
  `OPEN_INSTANCE` (48) and `SESSION` (49) bits clear — node-cap request (badge layout per
  [`shared/namespace-protocol/README.md`](../../../shared/namespace-protocol/README.md)
  § Badge shape). Per-node opcodes (`NS_*`, `FS_SESSION`, `FS_OPEN`, `FS_READ`,
  `FS_WRITE`, `FS_WRITE_MEMORY`, `FS_TRUNCATE`, `FS_CREATE`, `FS_REMOVE`,
  `FS_MKDIR`, `FS_RENAME`, `FS_BIND`, `FS_CONNECT`, `FS_MKFIFO`,
  `FS_OPEN_FIFO_READ`, `FS_OPEN_FIFO_WRITE`) are dispatched by label.
- `badge != 0` with `OPEN_INSTANCE` set alone — open-cap request: the
  badge names one open the driver minted at [`FS_OPEN`](#label-18-fs_open),
  by a 54-bit id in bits 0..40 and 50..64.
  The open's own opcodes (`FS_READ_MEMORY`, `FS_RELEASE_MEMORY`,
  `FS_CLOSE`) and the stateless file opcodes (`FS_READ`, `FS_WRITE`,
  `FS_WRITE_MEMORY`, `FS_TRUNCATE`, and `NS_STAT`, the one `NS_*` label an
  open cap takes) are dispatched by label, the latter on the open's node.
- `badge != 0` with `SESSION` set alone — a session cap, minted at
  [`FS_SESSION`](#label-23-fs_session). It carries no request of its own;
  `FS_OPEN`, and `FS_CREATE` with `CREATE_OPEN`, carry a copy of it as a
  capability.

A badge with both kind bits names nothing, and no row admits it. A request on
an open cap whose open is closed, whose node was freed, or whose session ended
is answered `fs_errors::INVALID_BADGE`, and `NS_STAT`, whose replies carry
`NsError` codes, `NsError::NotFound`
(`namespace_protocol::driver::dead_open`). vfsd's namespace endpoints admit
the table but keep no opens: they answer `NS_STAT` on any open cap `NotFound`
too, never reading an open's id as a node's, and every `FS_*` label
`fs_errors::UNKNOWN_OPCODE`, as on a node cap.

vfsd's namespace endpoints and the view service's drivers gate on the
same table. The view service's tmpfs backend
([services/viewd/docs/tmpfs.md](../../viewd/docs/tmpfs.md)) is no driver
vfsd mounts: it serves no un-badged request, and answers the four
service-level labels `UNKNOWN_OPCODE`.

---

## Endpoint surface

A filesystem driver receives on its service endpoint and on the
[per-session endpoints](#per-session-endpoints) vfsd adds. The service
endpoint is used as both:

- the un-badged **service endpoint** (vfsd holds a SEND, derives
  per-node badged SENDs, and the driver derives per-open badged SENDs);
  and
- the un-badged **namespace endpoint** routed through
  `namespace_protocol::dispatch_request` for `NS_*` dispatch.

vfsd delivers two caps on the endpoint in the driver's bootstrap round, one
to receive on and an un-badged SEND to mint on; see
[Bootstrap caps](#bootstrap-caps). The driver mints every cap a request
returns (a node, open or session cap, by `cap_derive_badge`) on the
endpoint the request came in on, from the SEND vfsd handed it for that
endpoint.

Numeric label values live in `ipc::fs_labels` (this document) and
`ipc::ns_labels` (namespace-protocol document).

---

## Refusals: memory, bounds, and failures

A refusal the client did not cause by what it asked (a malformed request,
missing rights, a name taken) is one of four labels, each with its own
causes; no cause is answered under two of them. Memory and bounds split by
one rule: `OUT_OF_MEMORY` is memory refused for what the request itself
makes or reads (a buffer, a page of the session's, a node kept while its
entry exists, the liveness object, the page tables of its maps), and
`TOO_MANY_OPEN` is the driver's per-client bookkeeping that clients'
sessions and opens hold (its ids, its capability slots, its session index,
its window for session pages, an open's page table, and what it lets one
client hold of them), full, at the client's bound, or unable to grow
however it would be funded. It lifts as other clients close, or, where its
growth was refused (the session index's first page, a `CSpace` top-up), as
memory comes back, so a client MAY retry it later. The labels below list
each cause that applies to them.

- `OUT_OF_MEMORY` (16): memory the request needs was refused, which a later
  request can outlive. memmgr refuses a page charged to the session's node
  for want of memory (the free pool at a floor the node may not take), or
  the driver's own memory is refused: its heap cannot grow for a buffer the
  request needs, memmgr refuses a page of its node table or the liveness
  Notification's object, or the page tables the map of a session page or of
  an `FS_WRITE_MEMORY` source page needs are refused. The driver's own
  memory is charged to its own node or a sub-node of it (the fat driver's:
  [storage-layout.md](../fat/docs/storage-layout.md) § Components), so a
  max met there is the driver's want of memory, answered here, or, for its
  per-client bookkeeping, `TOO_MANY_OPEN`; never a bound of the client's.
- `LIMIT` (14): a bound of the client's: the max of the session's node, or of
  an ancestor, refuses a page charged to it; and at `FS_MOUNT`, the block
  device's region bound.
- `TOO_MANY_OPEN` (3): a bound of the driver's (the rule above): its
  session and open ids are spent, its window for session pages is full, an
  open's outstanding-page table is full, the client's endpoint holds all
  the sessions, capability slots or nodes the driver lets it (§ Per-session
  endpoints), its node table holds its most nodes, its session index cannot
  have its first page, or its `CSpace` takes no more capabilities (it has
  fewer free slots than the request takes and cannot grow, whether memmgr
  refuses the page or the kernel the growth, or it has no slot for a
  capability the request keeps). The fat driver charges the session index
  and the `CSpace`'s growth to a sub-node outside the system reserve, so
  this is how a read of a reserve service sees them at `CRITICAL`
  ([storage-layout.md](../fat/docs/storage-layout.md) § Components).
- `IO_ERROR` (2): a failure: a block access failed, the volume is corrupt,
  the driver's cache has no page to read a block into (memmgr refuses it one
  and it holds none it can reuse; the client MAY retry), the driver could not
  mint a capability, a call to memmgr failed or its reply carried no usable
  page, or the kernel refused a session page's map for a reason other than
  memory.

---

## Label 10: `FS_MOUNT`

Mount-time probe. Sent by vfsd on the un-badged service endpoint
after the driver process is spawned and the partition is registered
with virtio-blk. The driver MUST read the superblock / BPB through
its block device endpoint and reply success or a typed error.

**Request**

| Field | Value |
|---|---|
| `label` | `10` |
| body | empty |

**Reply (success)**: `label = 0`, empty body.

**Reply (error)**: `label = ipc::fs_errors::*`, e.g. `IO_ERROR` (the
block device's `BLK_GET_GEOMETRY`, a registration of the driver's
transfer buffers, the mapping of one for the device, or the BPB read
failed), `LIMIT` (the block device refused a buffer at its region bound or
devmgr's, `REGION_LIMIT`), or
`NOT_FOUND` for a malformed BPB, one whose sector size is not the
device's logical block size (the driver reads one block per sector, 512
to 4096 bytes), one whose sectors per cluster are not a power of two,
one that declares more sectors than the partition holds, or one with
fewer than 4085 clusters (FAT12, which the driver does not read).

The block device endpoint arrives in the driver's bootstrap round;
see [Bootstrap caps](#bootstrap-caps).

---

## Label 19: `FS_UNMOUNT`

Unmount. Sent by vfsd on the un-badged service endpoint, as `FS_MOUNT` is,
when it serves an `UNMOUNT`
([services/vfsd/docs/vfs-ipc-interface.md](../../vfsd/docs/vfs-ipc-interface.md#label-11-unmount)
§ Label 11). After a success reply the driver exits and serves no further
request.

**Request**

| Field | Value |
|---|---|
| `label` | `19`, with the flag bits below |
| body | empty |

| Label bit | Flag |
|---|---|
| 16 | `fs_labels::UNMOUNT_FORCE`: unmount although opens are live, releasing them |

The driver first ends every session whose client is gone, as the sweep of [§
Label 23](#label-23-fs_session) does, which releases the opens made in it; every
open left is live. Without `UNMOUNT_FORCE`, a live open makes the driver reply
`BUSY`, with the number of live opens in `data[0]`, and serve on; a session with
no open does not count. Otherwise it releases every open as
[`FS_CLOSE`](#label-3-fs_close) does, which ends the open's outstanding pages.
It ends every session left, with the copies of the session's liveness cap, and
gives its pages back to memmgr; [§ Driver exit](#driver-exit) says what becomes
of a copy it has not ended when it exits. It then writes the volume's `FSInfo`
hints (FAT32), replies success, and exits with `fs_labels::EXIT_UNMOUNTED` ([§
Driver exit](#driver-exit)).

Only opens make the driver busy. A node cap, such as a client's working
directory, is not counted, since the driver cannot count the holders of a
capability. A page a client mapped stays mapped after the release, since a
revoke removes no mapping
([Capability Model § Revocation](../../../docs/capability-model.md#revocation)).

The driver serves one request at a time, so an unmount runs after the
request in flight and before any later one. After the reply the driver
receives nothing: a client that calls through a node cap or an open cap
afterwards finds no receiver until vfsd tears the endpoint down. vfsd does
that after any answer but `BUSY` to an unforced request, and after no
answer in its timeout: it retires the partition grant and ends the service
endpoint, waits a bounded time for the driver's death, and destroys the
process, so a driver that does not exit is killed
([services/vfsd/docs/namespace-composition.md](../../vfsd/docs/namespace-composition.md#unmount)
§ Unmount).

**Reply (success)**: `label = 0`, empty body; the driver then exits.

**Reply (error)**: `label = ipc::fs_errors::*`: `BUSY` (live opens
remain and `UNMOUNT_FORCE` is clear; `data[0]` is their number). The
driver serves on after it.

---

## Per-session endpoints

vfsd serves each of its sessions on an endpoint of the session's own, and
reaches each driver a session's walks reach on another endpoint of that
session's own ([namespace-composition.md](../../vfsd/docs/namespace-composition.md)
§ Per-session driver endpoints): at the session's first
reach of a driver, vfsd makes an endpoint, keeps a `RECEIVE` cap and an
un-badged `SEND|GRANT|IDENTIFY` cap on it, its two halves, and hands the
driver a cap derived from each
([`FS_ADD_SESSION_ENDPOINT`](#label-25-fs_add_session_endpoint)). The
driver serves requests on it as on the service endpoint, apart from the
service-level ones, and mints every cap a request there returns from that
SEND, so every node, open and session cap of the session's walks descends
from vfsd's half, whose revoke at the session's end kills them all. A
filesystem session started on the endpoint
([`FS_SESSION`](#label-23-fs_session)) is the endpoint's, and ends with it.

vfsd ends the endpoint once it has handed that half to its reaper, whose
revoke may still run
([`FS_END_SESSION_ENDPOINT`](#label-26-fs_end_session_endpoint)): the
driver takes its receive side out of the wait set it is in, deletes both
caps, and ends every filesystem session started on it, closing its opens
and giving back its pages. vfsd then ends the receive half, after which
the driver receives on the endpoint no more, whether it answered or not
([namespace-composition.md](../../vfsd/docs/namespace-composition.md)
§ Revocation).

The driver keeps each per-session endpoint in a slot of a fixed table under
a fixed total, and the slots' receive sides join wait sets of a fixed size,
each served by one receive thread made with the set at its first endpoint;
the fat driver's bounds are in
[services/fs/fat/README.md](../fat/README.md) § Per-session endpoints. An
add past the total is refused `TOO_MANY_OPEN`. A driver's records of a
session are charged to the node its `FS_SESSION` names, not to the
endpoint, so vfsd hands no charge handle with the endpoint. What the driver
pays itself for a client, it counts against the endpoint the client's
requests come in on and bounds there: the sessions, the capability slots of
their records and lent pages, and the nodes its walks reach. A request past
one of these is refused `TOO_MANY_OPEN`, a lookup `OutOfResources`, while
other endpoints are served; the fat driver's bounds are in
[docs/limits.md](../../../docs/limits.md) § fs-fat.

A driver serves one request at a time whichever endpoint it came in on: the
fat driver's threads dispatch under one lock
([services/fs/fat/README.md](../fat/README.md) § Dispatch). A driver that
dies takes its per-session endpoints with it; vfsd makes fresh ones with the
restarted driver at each session's next reach of it.

---

## Label 25: `FS_ADD_SESSION_ENDPOINT`

Serve a per-session endpoint. Sent by vfsd on the un-badged service
endpoint.

**Request**

| Field | Value |
|---|---|
| `label` | `25` |
| `data[0]` | vfsd's key for the endpoint, nonzero |
| `caps[0]` | The endpoint's receive side |
| `caps[1]` | An un-badged `SEND` with `GRANT` and `IDENTIFY` on the same endpoint, from which the driver mints; a session cap minted from it carries `IDENTIFY` only when it does |

**Reply (success)**: `label = 0`, empty body, no cap. The driver serves
the endpoint from then on.

**Reply (error)**: `label = ipc::fs_errors::*`, and both caps deleted:
`INVALID_ARGUMENT` for a zero key, a cap missing, or two caps that are not a
receive side and an un-badged SEND on one endpoint (`SYS_ENDPOINT_BADGE` of the
second through the first); `EXISTS` when the key names an endpoint the driver
serves; `TOO_MANY_OPEN` when the driver serves its most per-session endpoints,
or cannot fund the capability slots the endpoint holds and keep those a read on
the service endpoint takes; `OUT_OF_MEMORY` when the wait set or its receive
thread could not be made, or a wait set that holds a revoked receive side not
replaced (§ Label 26).

---

## Label 26: `FS_END_SESSION_ENDPOINT`

Stop serving a per-session endpoint. Sent by vfsd on the un-badged service
endpoint when the session ends. The SEND the driver was handed, and any
cap minted from it, may be dead already.

**Request**

| Field | Value |
|---|---|
| `label` | `26` |
| `data[0]` | The key `FS_ADD_SESSION_ENDPOINT` named |

**Reply (success)**: `label = 0`, empty body, no cap. The receive side is
out of its wait set (below), both caps are deleted, and every filesystem session
started on the endpoint has ended, its opens closed and its pages given
back, a lent page's once every capability derived from it has ended, which
can be after the reply ([§ Label 23](#label-23-fs_session), Session end).

**Reply (error)**: `label = ipc::fs_errors::*`: `INVALID_ARGUMENT` for a
zero key, `NOT_FOUND` when no endpoint has the key.

**A receive side already revoked.** vfsd revokes the receive side when the driver
has not answered within its bound, and the driver can take the request up after
that. The kernel takes a member out of a wait set only by a live cap on it, so the
endpoint would stay in the set, with a place there, and be reported for as long as
a call is queued on it. A driver that waits on a wait set therefore replaces such a
set (`ipc::wait_set::WaitSet`): the live receive sides move to a new one, and the
old one is deleted. When memory is short for the new one, the endpoint leaves the
set only once a later try has replaced it, or when it dies.

---

## Label 18: `FS_OPEN`

Open a file in a session. The driver records a new **open** of the node the
file node cap names in the session the request's session cap names
([§ Label 23](#label-23-fs_session)) and replies with an **open cap**: a
badged SEND on its endpoint whose badge names the open by a 54-bit id,
carries the node cap's rights in bits 40..48, and sets the `OPEN_INSTANCE`
kind bit (48)
([`shared/namespace-protocol/README.md`](../../../shared/namespace-protocol/README.md)
§ Badge shape). Every open is distinct: two opens of one file, by one client
or two, are two opens, each with its own outstanding pages. The open's records
live in the session's pages, charged to the client's node, and the open lives
no longer than its session. Every open is made in a session, so every record
the driver keeps of a client's opens is paid for by that client's node, and a
client at its node's max is refused while other clients' opens go on: an
`FS_OPEN` without a session cap is refused.

**Request**

| Field | Value |
|---|---|
| `label` | `18` |
| body | empty (target identified by the node cap's badge) |
| `caps[0]` | A copy of the session cap, with any rights (std and procmgr send a `SEND`-only copy) |

The badge must carry a non-empty rights mask and name a file. The driver
reads the badge of `caps[0]` on its own endpoint and deletes the cap
once read. No `caps[0]`, or a capability on any other endpoint, is
refused `INVALID_ARGUMENT`; a capability on the driver's endpoint whose
badge names no live session (an ended session's cap, an open cap, a node cap)
is refused `INVALID_BADGE`. The session cap is the request's one capability:
the request gate refuses a second (`REQUEST_REFUSED`, `CapCount`), and deletes
both.

**Reply (success)**

| Field | Value |
|---|---|
| `label` | `0` |
| `caps[0]` | Open cap (`SEND_GRANT`, the node cap's rights) |

[`FS_READ_MEMORY`](#label-7-fs_read_memory),
[`FS_RELEASE_MEMORY`](#label-8-fs_release_memory), and
[`FS_CLOSE`](#label-3-fs_close) MUST be sent on the open cap. The stateless
file labels ([`FS_READ`](#label-2-fs_read), [`FS_WRITE`](#label-4-fs_write),
[`FS_WRITE_MEMORY`](#label-12-fs_write_memory),
[`FS_TRUNCATE`](#label-17-fs_truncate)) accept either the node cap or the open
cap, with the rights its badge carries. So does `NS_STAT`, which needs `STAT`:
a client that keeps the open cap alone learns the file's length and kind from
it, as they are at the request, since others may write the file
([shared/namespace-protocol/README.md](../../../shared/namespace-protocol/README.md)
§ NS_STAT).

**Reply (error)**: `label = ipc::fs_errors::*`: `INVALID_BADGE` (the badge names
no node, or a directory; or `caps[0]` is a capability on the driver's endpoint
that names no live session), `INVALID_ARGUMENT` (no `caps[0]`, or one on another
endpoint; or the open's record needs another page and memmgr refuses the
session's handle, as it does once the node's handle state has ended), `LIMIT`
(the open's record needs another page and the max of the session's node or of an
ancestor refuses it), `TOO_MANY_OPEN` (the open ids are spent, the driver's
window for session pages is full, its `CSpace` takes no more capabilities, or
the client's endpoint holds all the slots it may), `OUT_OF_MEMORY` (the open's
record needs another page and memmgr refuses it for want of memory: the free
pool is at a floor the session's node may not take; or the driver's own memory
for the open is refused: its heap, or the page tables the page's map needs),
`IO_ERROR` (the driver could not mint the cap, memmgr's call fails or its reply
carries no usable page, or the kernel refuses the page's map otherwise). Every
refusal deletes the carried cap
([Refusals](#refusals-memory-bounds-and-failures)).

**Lifetime and bounds of an open.** It lives until its
`FS_CLOSE`, until an [`FS_REMOVE`](#label-14-fs_remove) or
[`FS_RENAME`](#label-16-fs_rename) frees its node, which releases every open
of the node, or until its session ends ([§ Label 23](#label-23-fs_session)).
Its id is drawn from one 54-bit counter, shared with session ids, that never
repeats in the driver's life, so an open cap kept past its open's end is
answered `INVALID_BADGE`, or `NotFound` to `NS_STAT`, never with another
open's state; once the counter is spent the driver answers `TOO_MANY_OPEN`.
Its client pays for its record and for each page a read lends it, on its
session's node, whose max bounds both. An open cap alone does not keep the
open alive: its session does (§ Label 23, **Delegation**).

An `FS_OPEN` whose reply cannot reach the client (it died mid-call, or its
`CSpace` cannot take the reply's cap) moves no cap, and the driver releases
that open before it serves another request.

The std client opens each file in its process's session with the file's
driver ([runtime/ruststd/README.md](../../../runtime/ruststd/README.md)
§ Filesystem sessions), and sends `FS_CLOSE` for every open `File` when its
process exits normally, through `main` returning or `std::process::exit`
([runtime/ruststd/README.md](../../../runtime/ruststd/README.md) § Process
Entry and `StartupInfo`); a crash or a kill sends none, and the open goes
when its session ends, at the sweep memmgr's signal of the process's death
starts (§ Label 23, **Session end**). procmgr opens the file of each image
read in a session of its own for that read ([procmgr IPC
interface](../../procmgr/docs/ipc-interface.md#label-13-create_from_file) §
Label 13, **Read session**).

## Label 23: `FS_SESSION`

Start a **session**: a client's account with the driver, whose records live
in pages the client pays for. The client makes a node for its sessions (a
sub-node of its own, with the max it grants the filesystem), derives a
charge-only handle to it (`NODE_CHARGE_HANDLE`,
[services/memmgr/docs/ipc-interface.md](../../memmgr/docs/ipc-interface.md#node-handles)
§ Node Handles), and passes the handle here. The driver takes each page the
session needs as a one-page grant charged to that node
(`REQUEST_MEMORY_CAPS` with `REQUEST_CHARGE_NODE`, [§ Label
1](../../memmgr/docs/ipc-interface.md#label-1-request_memory_caps)), so the
records of the session's opens, and of the pages they hold, cost the
client's node and not the driver's: a client at its node's max is refused
`LIMIT` while other clients' requests go on. The reply carries a **session
cap**, which every [`FS_OPEN`](#label-18-fs_open) in the session carries,
as does every [`FS_CREATE`](#label-13-fs_create) that opens its file in it,
and the session's **liveness cap**.

**Request**

| Field | Value |
|---|---|
| `label` | `23` |
| body | empty |
| `caps[0]` | Node handle to the client's node, charge-only (`NODE_CHARGE_HANDLE`), which the driver keeps for the session's life |

The badge is any node cap of the driver with a non-empty rights mask;
the session is not tied to that node.

**Reply (success)**

| Field | Value |
|---|---|
| `label` | `0` |
| `caps[0]` | Session cap (`SEND` and `IDENTIFY`, no namespace rights): its badge sets the `SESSION` kind bit (49) and carries the session's 54-bit id ([`shared/namespace-protocol/README.md`](../../../shared/namespace-protocol/README.md) § Badge shape) |
| `caps[1]` | Liveness cap (a Notification cap with no rights) |

**Reply (error)**: `label = ipc::fs_errors::*`: `INVALID_BADGE` (a node cap
whose node the driver no longer holds, as after an
[`FS_REMOVE`](#label-14-fs_remove) of its entry; the mount's root cap is always
accepted), `INVALID_ARGUMENT` (`caps[0]` is missing, or memmgr refuses it as a
node handle), `LIMIT` (the max of the node or of an ancestor refuses the
session's first page), `OUT_OF_MEMORY` (memmgr refuses that page for want of
memory: the free pool is at a floor the node may not take, as outside the system
reserve while memory is critical; or the driver's own memory for the session is
refused: the liveness Notification's object, its heap, a place in its reaper's
queue included, or the page tables the page's map needs), `IO_ERROR` (the call
to memmgr fails, its reply carries no usable page, the driver could not mint the
session cap, or the kernel refuses the page's map otherwise), `TOO_MANY_OPEN`
(the session ids are spent, the driver's window for session pages is full, its
session index cannot have its first page, its `CSpace` takes no more
capabilities, or the client's endpoint holds all the sessions or slots it may).
Every refusal deletes the handle
([Refusals](#refusals-memory-bounds-and-failures)).

**Session cap.** A session cap names its session to `FS_OPEN` and
carries no request of its own: the request gate refuses any label sent
on it. Whoever holds a copy can open in the session, charged to the
session's node, with any file node cap it holds on the endpoint the
session was started on. A node cap of the same driver on another
endpoint ([§ Per-session endpoints](#per-session-endpoints)) needs a
session started through a cap on that one. The session cap's `IDENTIFY`
right lets the client ask the kernel whether a node cap it holds is on
the same endpoint (`SYS_ENDPOINT_IDENTIFY`,
[core/kernel/docs/syscalls.md](../../../core/kernel/docs/syscalls.md#sys_endpoint_identify-73)),
so a client with several sessions finds the one a file's node cap opens
in without asking any server; the copy an `FS_OPEN` carries needs only
`SEND`.

**Pages and records.** A session's node pays for its record pages and for
each page a read lends its opens ([§ Label 7](#label-7-fs_read_memory)), the
one the driver may keep for the session's next read among them. The record
pages hold the session's records and nothing of the driver's own. Each page
is 64 slots of 64 bytes, the first a header. The session's first page, taken
at `FS_SESSION`, holds the session's record and is held for the session's
life. An open's record takes two slots, and each page an open holds from
[`FS_READ_MEMORY`](#label-7-fs_read_memory) one more, in the lowest page of
the session with room. When no page has room, the driver takes the session
another page charged to the node, and an `FS_OPEN` or `FS_READ_MEMORY` whose
page the node's max refuses is answered `LIMIT`. A page other than the first
goes back to memmgr, its charge to the node with it, when its last record
goes.

What stays on the driver's own node: for each session the slots of three
capabilities (the handle, the liveness object's parent, the first page's Memory
cap) and the liveness Notification, from the driver's own memory; a capability
slot for each further page; for each page an open in a session holds the slot of
the page's capability; and the index from ids to records, at most two 4-byte
heads per live session or open. The fat driver keeps the index, and the pages
that grow its `CSpace` for these slots past what it funds at start, on a
sub-node of its own outside the system reserve, and at `CRITICAL`, with those
pages refused, serves a request on its service endpoint while the slots one
request takes are free, and one on a per-session endpoint while it also leaves
those a read on the service endpoint takes, and refuses it `TOO_MANY_OPEN` once
they are not ([storage-layout.md](../fat/docs/storage-layout.md) § Components).
The client pays in its own `CSpace` for the capabilities it receives.

**Liveness cap.** For each session the driver retypes one Notification from its
own memory, so the driver funds the object, keeps a capability to it, and hands
the client a derivation of that capability with no rights, which can neither
signal nor wait. The session lives while any copy of the liveness cap lives
outside the driver: its client keeps the cap for the session's life, and a
client that dies takes its copy with its `CSpace`. Ending the session ends every
copy of the liveness cap still in the subtree of the driver's capability and
frees the object once no copy is left. A driver bounds the calls it makes for
that in the thread that serves its other clients, and a copy past them lives
until its reaper has ended it, or, when the driver exits first, until its holder
drops it ([§ Driver exit](#driver-exit)), as
[services/fs/session/README.md](../session/README.md#ends) § Ends states; it
names no session meanwhile. The client's own copy stays in that subtree wherever
an IPC transfer or `SYS_CAP_MOVE` takes it, so it dies exactly when the session
does. A copy derived from another copy, the client's or any later holder's,
stays in the subtree wherever its derivation path runs, since deleting a
capability and tearing down the `CSpace` holding it both hand its derivations to
the nearest ancestor outside that `CSpace`, as
[core/kernel/docs/capability-internals.md](../../../core/kernel/docs/capability-internals.md#teardown-drain)
§ Teardown Drain states. A revoke at the driver's capability therefore reaches
every copy, including one derived through a dead `CSpace`.

**Session end.** The driver ends a session whose client holds no copy of its
liveness cap any more: it releases every open made in it as `FS_CLOSE` would,
ends the copies of the liveness cap, deletes the handle, and gives every page
back, which returns the session's whole charge to its node, a lent page's once
every capability derived from it has ended. It finds such sessions by asking the
kernel whether its own capability is the only reference left to the session's
Notification (`SYS_CAP_INFO` `CAP_INFO_SOLE_REFERENCE`,
[core/kernel/docs/syscalls.md](../../../core/kernel/docs/syscalls.md#sys_cap_info-36)
§ `SYS_CAP_INFO`); once it is, it stays so, since only the driver holds a
capability through which to add a reference. It reads every session so in a
**sweep**, which it makes when memmgr signals it the end of a donation
(`REGISTER_DONATION_END`, [§ Label
34](../../memmgr/docs/ipc-interface.md#label-34-register_donation_end): the
release of a node the driver holds a charged grant on, or the death of the
node's owner), on `FS_SESSION` once the sessions made since its last sweep reach
the larger of 64 and the live sessions that sweep left, so a sweep costs at most
two inquiries per session made, and at [`FS_UNMOUNT`](#label-19-fs_unmount). It
reads one session so at an [`FS_CLOSE`](#label-3-fs_close) that closes the
session's last open. A client ends a session by deleting its liveness cap and
then releasing the session's node (`NODE_RELEASE`), which signals the driver; a
session whose liveness cap is deleted and whose node lives on ends at the next
sweep, or at the close of its last open. A client that deletes its liveness cap
before it closes the session's last open has the session ended by that close,
its charge returned before the reply, but for such a lent page's. A session
started on a per-session endpoint also ends when that endpoint ends ([§ Label
26](#label-26-fs_end_session_endpoint)). Until the session ends its pages stay
charged to its node, after the node's release too, and a page it needs then is
refused with `INVALID_ARGUMENT`. When the driver dies, memmgr returns every page
of its sessions, and the charge, to the nodes they were charged to ([§ Driver
exit](#driver-exit)).

**Delegation.** An open made in a session lives only while a copy of the
session's liveness cap is held. A holder other than the client keeps a
delegated open alive only by also holding such a copy, which the delegator
hands over beside the open cap, and that copy keeps the whole session, every
open made in it and their charge to the creator's node, alive while it
lives. A delegator SHOULD move its own copy (an IPC transfer or
`SYS_CAP_MOVE`) rather than derive one for the holder, so the copy stays
one the session's end revokes.

---

## Label 2: `FS_READ`

Inline read against a file node cap or open cap, whose badge must carry
the `READ` namespace right.

Used for short reads (≤ 504 bytes that fit within the current page);
larger or page-straddling reads use
[`FS_READ_MEMORY`](#label-7-fs_read_memory). Which label a read uses is
client-side policy: the server accepts either, and answers an inline
request for more than 504 bytes with a short read of at most 504; see
[Inline-vs-memory-cap crossover](#inline-vs-memory-cap-crossover-client-policy).

**Request**

| Field | Value |
|---|---|
| `label` | `2` |
| `data[0]` | Byte offset |
| `data[1]` | Maximum bytes to read; the server clamps it to 504 bytes (`(MSG_DATA_WORDS_MAX - 1) × 8`, the inline reply ceiling after the count word) |

**Reply (success)**

| Field | Value |
|---|---|
| `label` | `0` |
| `data[0]` | Bytes actually read |
| `data[1..]` | File data, packed little-endian |

A read at or past end of file succeeds with `data[0] = 0`. A client takes only
a reply of this shape, with no cap, at most the bytes it asked for, and no
word past the ones they fill (`ipc::fs_labels::read_reply`).

**Reply (error)**: `label = ipc::fs_errors::*`: `INVALID_BADGE` (the
badge names no node, a directory, or a closed open), `IO_ERROR` (the
file's cluster chain is corrupt, a block read failed, or the driver's
cache has no page to read the block into).

---

## Label 7: `FS_READ_MEMORY`

Memory-cap read. The driver copies the file's bytes around the requested one
into a page of their own and lends the client that page: a single-page
Memory cap with attenuated rights (`MAP` only: read-only mapping
authority). The client maps the memory cap, reads up to `bytes_valid`
bytes starting at `memory_data_offset`, unmaps it, and gives it back by
sending [`FS_RELEASE_MEMORY`](#label-8-fs_release_memory) on the open cap. The
request MUST be sent on an open cap whose badge carries `READ`.

The request `offset` has no alignment requirement; the driver reports
where the file's content for `offset` lies within the lent page
(`memory_data_offset`) and how many contiguous valid bytes follow
(`bytes_valid`). `bytes_valid` is bounded by file end, the underlying
filesystem cluster boundary, and the page tail
(`PAGE_SIZE - memory_data_offset`).

**What a lent page holds.** These rules bind every driver of this
protocol:

- A lent page MUST hold bytes of the file, as they stood at the read, and
  zeros in every other byte. It MUST NOT show a byte of another file, of the
  filesystem's structures, or of what the file held before its present
  content. A driver therefore never lends a page of its cache.
- A lent page's bytes MUST NOT change while the client can see them,
  whatever the client does after the release: a later write, truncate or
  removal of the file does not reach it, so a client that needs the new
  bytes reads again.
- A driver MUST NOT fill a released page again, or give it to another
  client, until every capability derived for the client is revoked and no
  address space but the driver's own maps it. A page that a client still maps
  goes back to memmgr, which keeps it out of its pool while it is mapped.

**Who pays.** The lent page is a one-page grant charged to the node of the
open's session, through the session's charge handle, and an open is always
in a session, so no lent page is the driver's to pay for. It stays charged
until memmgr has it back, a page the client never unmaps included. A driver MAY
keep one released page for each session, still charged to the session's node,
to fill for that session's next read with no call to memmgr; it gives the page
back at the session's end and when memmgr's memory-pressure level turns `Low`
or `Critical`.

**How many.** An open holds at most 16 lent pages at once
(`fs_session::lent::PAGES_PER_OPEN`); a read past that is refused
`TOO_MANY_OPEN` until the client releases one.

A refusal for want of memory or at a bound (`OUT_OF_MEMORY`, `LIMIT`,
`TOO_MANY_OPEN`) refuses the page, not the bytes: a client MAY read them
with [`FS_READ`](#label-2-fs_read), which takes no page, and std's `File`
does.

The cookie is client-chosen, opaque to the driver, and MUST be non-
zero.

**Request**

| Field | Value |
|---|---|
| `label` | `7` |
| `data[0]` | Byte offset (any) |
| `data[1]` | Release cookie (non-zero, client-chosen) |

The request carries no caps. The lent page is an outstanding page of
the open the badge names, and of no other: the open's own
[`FS_RELEASE_MEMORY`](#label-8-fs_release_memory) or
[`FS_CLOSE`](#label-3-fs_close), or its session's end, gives it back. A
success reply whose memory cap the client's `CSpace` cannot take arrives as
`IPC_REPLY_TRANSFER_FAILED` with no cap, and the driver then takes the page
back as `FS_RELEASE_MEMORY` would, so the open holds no page the
client never received.

**Reply (success)**

| Field | Value |
|---|---|
| `label` | `0` |
| `data[0]` | `bytes_valid` (zero on EOF) |
| `data[1]` | Cookie echoed back |
| `data[2]` | `memory_data_offset` (omitted on EOF) |
| `caps[0]` | Memory cap (`MAP` rights, single page; omitted on EOF) |

A client takes only a reply of this shape
(`ipc::fs_labels::read_memory_reply`), and releases the cookie of one it does
not take.

**Reply (error)**: `label = ipc::fs_errors::*`: `INVALID_BADGE` (a closed open,
or an open whose node was freed), `BAD_MEMORY_OFFSET` (cookie zero),
`TOO_MANY_OPEN` (the open holds its most lent pages, the client's endpoint holds
all the slots it may, the driver's `CSpace` takes no more capabilities, or its
window for session pages is full), `LIMIT`, `OUT_OF_MEMORY` and
`INVALID_ARGUMENT` (the lent page, or the session page its record needs, is
refused as for [`FS_OPEN`](#label-18-fs_open), or, `OUT_OF_MEMORY`, the driver's
heap has no room for the page's place in its reaper's queue), `IO_ERROR` (the
file's cluster chain is corrupt, a block read failed, the driver's cache has no
page to read the block into, or a page of the session's fails as for `FS_OPEN`).

---

## Inline-vs-memory-cap crossover (client policy)

The choice between [`FS_READ`](#label-2-fs_read) and
[`FS_READ_MEMORY`](#label-7-fs_read_memory) is **client-side policy**, not
protocol. The server accepts whichever label arrives; the cost of the
wrong pick falls entirely on the client.

The reference policy lives in `runtime/ruststd/src/sys/fs/seraph.rs`:

```text
inline iff  want <= READ_INLINE_THRESHOLD
       AND  (offset mod PAGE_SIZE) + want <= PAGE_SIZE
memory cap  otherwise
```

`READ_INLINE_THRESHOLD = 504` bytes. This is the FS_READ IPC payload
ceiling — `MSG_DATA_WORDS_MAX` (64, in `abi/syscall`) data words × 8
bytes, minus the 8-byte length prefix in word 0. Above this size a
single inline reply cannot carry the bytes; below it the per-call cost
is strictly cheaper than the memory-cap path on both supported architectures.

The page-alignment clause forces the memory-cap path for any read that straddles a
page tail even if its size fits inline, because the memory-cap path's
single-page granularity matches the on-disk page-cache layout, whereas
an inline reply spanning two pages would force the server to assemble
contiguous bytes across the boundary.

### Measured per-call cost (`fsbench`, release builds)

[services/fixtures/fsbench/README.md](../../fixtures/fsbench/README.md) owns the method: 256 timed
iterations of "seek to 0; read N bytes via the chosen path" against a 64 KiB file the driver has
cached, reported as percentiles
([§ Output](../../fixtures/fsbench/README.md#output)). A memory-cap read includes the driver's copy
into the page it lends. Each cost below is of the whole read, all its calls together.

**Time, x86_64** (hardware cycles under KVM at 4 CPUs, the client pinned to a CPU its driver does
not run on; the median over five boots of each boot's p50)

| Size (B) | Inline calls | Inline cycles | Memory-cap calls | Memory-cap cycles |
|---------:|-------------:|--------------:|------------:|-------------:|
| 16       | 1            | 45 289        | 1           | 110 643      |
| 1 024    | 3            | 194 876       | 1           | 107 635      |
| 4 096    | 9            | 796 138       | 1           | 111 431      |
| 16 384   | 36           | 3 133 802     | 4           | 434 827      |
| 65 536   | 144          | 12 569 398    | 16          | 1 755 345    |

**Instructions** (QEMU icount at one CPU; the baselines CI holds each build to,
`xtask/baselines/bench/icount/<arch>/fsbench.read`)

| Size (B) | x86_64 inline | x86_64 memory-cap | riscv64 inline | riscv64 memory-cap |
|---------:|--------------:|------------------:|---------------:|-------------------:|
| 16       | 6 420         | 44 810            | 11 426         | 68 827             |
| 1 024    | 32 964        | 44 810            | 57 936         | 68 827             |
| 4 096    | 131 730       | 44 810            | 231 594        | 68 827             |
| 16 384   | 537 866       | 179 855           | 939 777        | 275 987            |
| 65 536   | 2 310 388     | 720 679           | 3 954 781      | 1 105 293          |

A read that fits one inline call costs less inline by both measures: 0.4× the memory-cap read's
time, and 0.14× (x86_64) and 0.17× (riscv64) its instructions. From 4 KiB on, the memory-cap path
costs less by both. In between the measures disagree: three inline calls for 1 KiB take fewer
instructions than one memory-cap read and 1.8× its time, since each call wakes the driver's CPU.
The threshold is the IPC payload ceiling, so a `read` never needs a second inline call where one
memory-cap read would serve it.

---

## Label 8: `FS_RELEASE_MEMORY`

Gives back a page an [`FS_READ_MEMORY`](#label-7-fs_read_memory) lent. The
client sends it on the open cap the page was read through, once it has
finished reading the page and unmapped it. Release has this one direction: a
lent page takes nothing from its driver, so a driver never asks for one back
([docs/storage.md](../../../docs/storage.md#failure-and-revocation-invariants)
§ Failure and Revocation Invariants, **Lent pages and revocation**).

**Request**

| Field | Value |
|---|---|
| `label` | `8` |
| `data[0]` | Release cookie from the [`FS_READ_MEMORY`](#label-7-fs_read_memory) reply |

The driver ends every capability derived from the page for the client and gives
the page back to memmgr, or keeps it for the session's next read ([§ Label
7](#label-7-fs_read_memory)). A client that derived more from its capability
than one `SYS_CAP_REVOKE` covers has the reply before the rest has ended, and
its node stays charged for the page until then
([services/fs/session/README.md](../session/README.md#ends) § Ends). A revoke
removes no mapping ([Capability Model §
Revocation](../../../docs/capability-model.md#revocation)), so a client that did
not unmap the page keeps reading the bytes it was lent. Its node then stays
charged for the page until it unmaps it or dies, and the session's next read
takes a new page from memmgr.

**Reply (success)**: `label = 0`, empty body. A cookie that matches
no outstanding page of the open is a no-op success.

**Reply (error)**: `label = fs_errors::*`: `INVALID_BADGE` on a closed
open.

---

## Label 3: `FS_CLOSE`

End the open the open cap names: the driver takes back that open's
outstanding [`FS_READ_MEMORY`](#label-7-fs_read_memory) pages as
[`FS_RELEASE_MEMORY`](#label-8-fs_release_memory) would, and retires its id,
so the open cap answers `INVALID_BADGE` from then on. Other opens of the file,
by this client or another, keep their pages. The node itself is not freed:
every holder of the entry shares it, so it lives until
[`FS_REMOVE`](#label-14-fs_remove) or [`FS_RENAME`](#label-16-fs_rename)
unlinks the entry, and the node cap the open was made from still reaches
its file. The open cap is **not** freed here — the holder still
`cap_delete`s its open cap to free its slot. The open leaves its session's
pages: a page other than the session's first goes back to
memmgr, its charge with it, when its last record goes
([§ Label 23](#label-23-fs_session)); the session lives on with its
other opens. A close that leaves a session with no open, when its client
holds no copy of the session's liveness cap any more, ends the session as a
sweep would before the driver replies, so its whole charge is back on its
node when the reply arrives, but for a lent page whose client derived more
from it than the driver's calls covered ([§ Label 23](#label-23-fs_session),
Session end).

**Request**

| Field | Value |
|---|---|
| `label` | `3` |
| body | empty (target identified by the open cap's badge) |

**Reply (success)**: `label = 0`, empty body.

**Reply (error)**: `label = fs_errors::*`: `INVALID_BADGE` on an open
already closed, released with its node, or ended with its session.

---

## Label 4: `FS_WRITE`

Inline write to a file. Badge = file node cap or open cap; the badge must
carry the `WRITE` namespace right.

**Request**:

| Field | Value |
|---|---|
| `label` | `FS_WRITE \| (byte_len << 16)` (bits 0-15 = label, bits 16-31 = payload bytes, ≤504), with `WRITE_APPEND` (bit 32) for an append |
| `data[0]` | File byte offset; 0 in an append |
| `bytes(1, &payload)` | Payload bytes (`byte_len` of them) starting at byte 8 |

**Reply (success)**: `label = 0`, `data[0]` = bytes_written. A caller iterates
on a short count; the FAT driver always reports the whole payload and replies
an error (`NO_SPACE`) instead of a short count. The reply to an append also
carries `data[1]` = the file's length after the write, the position the client
stands at next.

**Append.** A request with `WRITE_APPEND` writes its payload at the file's
end. The driver reads the end and writes there within the one request, with no
other change of the file between, so two clients that append to one file
overwrite nothing of each other's and leave no gap; the client names no
offset, since any it knew could have passed. A longer write is several
requests, each of which goes to the end as it finds it, so another client's
bytes can lie between them. An append needs the `WRITE` right and no other. A
driver that does not know the flag refuses the label (`REQUEST_REFUSED`), as
the gate refuses any label no row names.

A write whose offset lies past the file's end extends the file, and the bytes between the old
end and the offset read as zeros, through [`FS_READ`](#label-2-fs_read) and
[`FS_READ_MEMORY`](#label-7-fs_read_memory) alike. A driver MUST NOT return a byte the file
never held, whatever its on-disk format leaves in the storage the write takes: a freed file's
data, or a block past the old end.

**Reply (extended)**: `label = EXTENDED` (17), `data[0]` = the file's new length. A driver that
serves one request at a time bounds how much of the gap one request fills: the FAT driver fills at
most 64 KiB (`fat_parse::file_write::GAP_MAX`). A request whose offset lies farther past the end
writes none of its payload. The driver makes the file longer by the bound, its
new bytes reading as zeros, and replies `EXTENDED` with a length that is still
below the offset. The client sends the same request again until the reply is
another one; the std client does so inside one `write`. An append has no gap
and is never answered `EXTENDED`. A client that stops before that, or whose
repeat fails, leaves the file as long as the last `EXTENDED` said, zeros past
its old end. A write far past the end of a file on a volume without room for
it is such a case: the requests extend the file until one is refused
`NO_SPACE`.

**Errors**: `INVALID_BADGE`, `IS_A_DIRECTORY`, `INVALID_ARGUMENT` (a
`byte_len` of zero, or one past the payload bytes the message carries, or an
append whose `data[0]` is not 0), `IO_ERROR` (a failed block access, or a
corrupt chain), `OUT_OF_MEMORY` (the driver's heap cannot hold a buffer the
write needs; the sector being written is left as it was, cached and on the
device), `NO_SPACE` (no free cluster, or the write would end past `u32::MAX`
bytes, the largest FAT file size; the driver refuses the latter before
allocating). A failed write leaves the file's length as it was, and the driver
gives back the storage it took for it
([crash-safety.md](../fat/docs/crash-safety.md) § Write ordering); bytes of
the file the write covers may already hold the new data.

---

## Label 12: `FS_WRITE_MEMORY`

Bulk write from a caller-supplied source Memory cap. Mirror of
`FS_READ_MEMORY` for the write direction. Threshold for inline vs
the memory-cap path is the same 504-byte boundary that governs reads today; the
crossover Issue tracks per-arch tuning.

**Request**:

| Field | Value |
|---|---|
| `label` | `FS_WRITE_MEMORY` (12), with `WRITE_APPEND` (bit 32) for an append |
| `data[0]` | File byte offset; 0 in an append |
| `data[1]` | Bytes to write from the memory cap (`≤ PAGE_SIZE - memory_data_offset`) |
| `data[2]` | Byte offset within the source memory cap where the data begins |
| `caps[0]` | Source Memory cap (`MAP` rights, read-only mapping authority; one page) |

**Reply (success)**: `label = 0`, `data[0]` = bytes_written, and for an append
`data[1]` = the file's length after the write, `caps[0]` = the source Memory
cap moved back to the caller.

An append goes to the file's end as [`FS_WRITE`](#label-4-fs_write) says.

The driver mem-maps the source memory cap read-only into its own address
space for the duration of the copy. The cap returns to the caller in
every reply of the driver's (mirror of the read-memory ownership
discipline); only a request the request gate refuses loses it, since the
gate deletes what it refuses. The driver MUST NOT keep a mapping of the
source page, or any capability to it, past its reply: once the reply
arrives the caller may write the page again and lend it for its next
write, or return it to memmgr's pool, which another process can then be
granted. `std::fs::File` lends the same page for each of its writes, and
revokes what a driver kept of it with one `SYS_CAP_REVOKE` when it drops
([ruststd README](../../../runtime/ruststd/README.md#file-write-frames) § File
write frames).

A write whose offset lies past the file's end leaves the gap reading as zeros, and one farther past
it than the driver fills in one request is answered `EXTENDED`, as for
[`FS_WRITE`](#label-4-fs_write); `caps[0]` of that reply is the source Memory cap moved back.

**Errors**: `INVALID_BADGE`, `IS_A_DIRECTORY`, `IO_ERROR` and
`OUT_OF_MEMORY` (as for [`FS_WRITE`](#label-4-fs_write); `OUT_OF_MEMORY`
also when the page tables the map of the source page needs are refused),
`NO_SPACE` (as for `FS_WRITE`), `IO_ERROR` too for no `caps[0]` or one that is
not a Memory cap with `MAP`, `BAD_MEMORY_OFFSET` (a count of zero, or bytes
past the page), `INVALID_ARGUMENT` (an append whose `data[0]` is not 0).

---

## Label 13: `FS_CREATE`

Create a new file in a directory, and, with the `CREATE_OPEN` flag, open it
in the same request. Badge = parent-directory cap; the badge must carry the
`MUTATE_DIR` namespace right.

**Request**:

| Field | Value |
|---|---|
| `label` | `FS_CREATE \| (name_len << 16)`, with the flags below in bits 32 and 33 |
| `bytes(0, &name)` | Name bytes starting at byte 0 |
| `caps[0]` | With `CREATE_OPEN` only: a copy of the session cap, as [`FS_OPEN`](#label-18-fs_open) takes it |

The flags (`ipc::fs_labels`):

- `CREATE_OPEN` (bit 32): open the new file in the session `caps[0]` names
  and reply with the open cap instead of a node cap.
- `CREATE_OPEN_EXISTING` (bit 33), valid only with `CREATE_OPEN`: when the
  directory already holds a file of that name, open that file instead of
  answering `EXISTS`. Opening a file found by name resolves the name, so the
  badge must then carry `LOOKUP` too, as an `NS_LOOKUP` of it would.

A request without `CREATE_OPEN` carries no cap, and the driver deletes any it
carries.

**Reply (success)**, without `CREATE_OPEN`: `label = 0`, `data[0]` =
`NodeKind` (= File), `caps[0]` = node cap for the newly-created file. The
new file starts empty (size 0, no allocated cluster). The cap's rights are
the parent cap's rights intersected with `STAT | READ | WRITE | EXEC`.

**Reply (success)**, with `CREATE_OPEN`: `label = 0`, `data[0]` =
`NodeKind` (= File), `data[1]` = the file's size (0 for a new file),
`caps[0]` = the open cap, as `FS_OPEN` replies it, carrying the rights a
node cap on the file would; no node cap. The open lives as one `FS_OPEN`
made, in the session `caps[0]` named.

**Atomic create and open.** With `CREATE_OPEN`, the driver settles
everything that can refuse the open before it writes the directory entry: it
reads the session cap, records the open in the session (taking the session
another page when its pages are full, charged to the session's node), takes
the new node's slot in its node table, and mints the open cap. An open the
client's node refuses therefore leaves no entry, and a client needs no
`FS_REMOVE` to undo a create whose open failed, which would race any other
process that reached the new file in between. A write of the entry that
fails closes the open. A reply the client cannot take (it died mid-call, or
its `CSpace` cannot take the cap) moves no cap; the driver closes the open,
and the entry stays, as after a plain `FS_CREATE` whose client died.

**Errors**, in the order the driver checks them; each refusal deletes the
carried caps:

- `INVALID_ARGUMENT`: `CREATE_OPEN_EXISTING` without `CREATE_OPEN`; an
  empty name, one longer than the message, an invalid name (one
  `namespace_protocol::validate_name` refuses), or one no FAT long name
  can hold (holding U+FFFF, or longer than 255 UTF-16 code units).
- `PERMISSION_DENIED`: the badge carries none of `STAT`, `READ`, `WRITE`
  and `EXEC`, so the new file's cap would carry no rights.
- With `CREATE_OPEN`, `INVALID_ARGUMENT`: no `caps[0]`, or one on
  another endpoint; and `INVALID_BADGE`: a `caps[0]` on the driver's
  endpoint that names no live session.
- `INVALID_BADGE`: the badge names no directory.
- With `CREATE_OPEN`, the open's refusals as `FS_OPEN` lists them (`LIMIT`,
  `OUT_OF_MEMORY`, `INVALID_ARGUMENT`, `TOO_MANY_OPEN`, `IO_ERROR`), and
  `IO_ERROR` when the driver cannot mint the open cap.
- `TOO_MANY_OPEN`: the driver's node table is full or cannot fund the capability
  slot of a new page, or the client's endpoint holds all the nodes it may.
  `OUT_OF_MEMORY`: the node table needs a new page and memmgr refuses it for
  want of memory, as it does at `CRITICAL`, since the driver charges the table
  to a sub-node of its own outside the system reserve
  ([storage-layout.md](../fat/docs/storage-layout.md) § Components).
- With `CREATE_OPEN_EXISTING`, when the directory holds an entry of that
  name: `PERMISSION_DENIED` (the badge lacks `LOOKUP`), `IS_A_DIRECTORY` (the
  entry is a directory).
- `EXISTS` (the directory already holds an entry of that name, and the
  request does not open an existing file), `NO_SPACE`, `IO_ERROR`,
  `OUT_OF_MEMORY` (the driver's heap cannot hold a buffer the directory's
  walk or the entry's write needs): writing the entry failed.

Every refusal but the last group leaves the directory as it was: the driver
refuses before writing anything, and no entry is created.

The std client creates every file with `CREATE_OPEN`, and opens an existing
one for `OpenOptions::create` with `CREATE_OPEN_EXISTING`
([runtime/ruststd/README.md](../../../runtime/ruststd/README.md)
§ Filesystem sessions).

---

## Label 14: `FS_REMOVE`

Unlink a file or empty directory. Badge = parent-directory cap with
`MUTATE_DIR`.

**Request**:

| Field | Value |
|---|---|
| `label` | `FS_REMOVE \| (name_len << 16)` |
| `bytes(0, &name)` | Name bytes |

**Reply (success)**: `label = 0`, empty body.

**Errors**: `INVALID_ARGUMENT` (an empty name, one longer than the
message, or one `namespace_protocol::validate_name` refuses),
`NOT_FOUND`, `NOT_EMPTY` (directory has entries other than `.` and
`..`), `IO_ERROR`, `OUT_OF_MEMORY` (the driver's heap cannot hold a
buffer the directory's walk or a slot's write needs), `INVALID_BADGE`
(the badge is not a directory node).

`FS_REMOVE` is not atomic: the driver marks the entry's LFN slots, then
its 8.3 slot, each with its own block write (see
[`crash-safety.md`](../fat/docs/crash-safety.md)). A sector write the block
device fails leaves the driver's cached copy of that sector as it was
before the write, though the device may hold either version. When a
block access of the removal fails, the driver settles the request by
where it left the 8.3 slot: a failure before the 8.3 slot's own write
leaves the entry live, and when that write failed, the driver reads the
slot back from the device, past its cache:

- **Entry still live**: the driver writes back the first bytes of the LFN
  slots it marked and replies the error (`IO_ERROR`, or `OUT_OF_MEMORY` when
  the write failed for want of the driver's heap, which leaves the sector as
  it was on the device too). The entry stays,
  with its long name and its node, so caps held on it keep working. An
  LFN slot whose restore also fails stays marked, leaving the entry
  visible only under its short alias.
- **Entry deleted**: the removal took effect. The driver frees the entry's
  cluster chain, drops its node, and replies as for a removal whose writes
  all succeeded.
- **Slot unreadable** (only after the 8.3 slot's write failed): the
  driver replies the read's error (`IO_ERROR` for a failed read,
  `OUT_OF_MEMORY` when its heap cannot hold the read's buffer) and drops
  the entry's node, since it may be
  gone; caps held on it then reply `INVALID_BADGE`. The entry may remain
  on the device without its LFN run.

A node the driver drops no longer names anything, so a later `FS_CREATE`
that reuses the slot cannot reach a stale node through a held cap. The
driver reuses a dropped node's id for a later node under a new generation,
so a held cap on the dropped node is answered `INVALID_BADGE`, never with
the content of the node that reused the id.

---

## Label 15: `FS_MKDIR`

Create a new (empty) directory. Same shape as `FS_CREATE`. Allocates
one cluster, zero-fills it, and populates `.` / `..` entries before
the directory entry is inserted in the parent.

**Reply (success)**: `label = 0`, `data[0]` = `NodeKind` (= Dir),
`caps[0]` = node cap for the new directory, carrying the parent cap's
rights.

It takes neither `FS_CREATE` flag: a request carrying `CREATE_OPEN` or
`CREATE_OPEN_EXISTING` is refused `INVALID_ARGUMENT`.

**Errors**: as `FS_CREATE` without `CREATE_OPEN`, except that it is
never refused `PERMISSION_DENIED`: a directory's cap keeps every parent
right, so it is never empty.

---

## Label 16: `FS_RENAME`

Rename a directory entry within a single directory. Badge =
directory cap with `MUTATE_DIR`.

**Request**:

| Field | Value |
|---|---|
| `label` | `FS_RENAME` (16) |
| `data[0]` | Source name length |
| `data[1]` | Destination name length |
| `bytes(2, &concat(src, dst))` | Source bytes immediately followed by destination bytes (no padding) starting at byte 16 |

Both names share the data area after the two length words, so
`data[0] + data[1]` MUST be at most `(MSG_DATA_WORDS_MAX - 2) * 8` =
496 bytes. The bound is less than two names of the per-name maximum
(`MAX_NAME_LEN`, 255 bytes, per
[`shared/namespace-protocol/README.md`](../../../shared/namespace-protocol/README.md)):
a pair of individually valid names can exceed it, and a client MUST NOT
send such a pair. The server replies `INVALID_ARGUMENT` to a zero length, or
to lengths whose sum exceeds the name bytes the message carries after the
two length words.

**Reply (success)**: `label = 0`, empty body.

Cross-directory rename is deferred: the request carries one directory
cap, so a destination in another directory cannot be named. A server
can resolve a second directory cap on its own endpoint to a `NodeId`
by reading its badge with `SYS_ENDPOINT_BADGE`, which needs Receive on
that endpoint; no driver does so yet. Tracked as
[Issue #89](https://github.com/kottlerg/seraph/issues/89).

`FS_RENAME` is not atomic — see
[`services/fs/fat/docs/crash-safety.md`](../fat/docs/crash-safety.md)
for the post-crash visible states. Before it writes, the driver makes room
for the destination's node in its node table; it inserts the destination
entry, then removes the source as [`FS_REMOVE`](#label-14-fs_remove) does,
drops the source's node once the source is gone, and makes the
destination's node, so a walk of the new path takes no new memory
([storage-layout.md](../fat/docs/storage-layout.md) § Components). An error inserting
the destination is replied as it stands. When a block access of the
source's removal fails, the driver settles the request by where it left
the source's 8.3 slot, as `FS_REMOVE` does:

- **Source still live**: the driver undoes the rename. It marks the
  destination's slots deleted first, so a failure part-way leaves at
  worst both names and never neither, then writes back the first bytes of
  the source's LFN slots it marked, and replies the error (`IO_ERROR` or
  `OUT_OF_MEMORY`, as `FS_REMOVE` says).
  The source keeps its node.
- **Source deleted**: the rename took effect. The driver drops the
  source's node and replies success.
- **Slot unreadable** (only after the source's 8.3 write failed): the
  driver replies the read's error, as `FS_REMOVE` does, without undoing
  anything and drops the
  source's node. Both names may remain.

**Errors**: `INVALID_ARGUMENT` (malformed name lengths, an invalid source or
destination name, or a destination no FAT long name can hold, as `FS_CREATE`
refuses them), `NOT_FOUND` (source missing), `EXISTS` (destination occupied),
`NO_SPACE`, `IO_ERROR` (a failed block access, or a corrupt directory),
`INVALID_BADGE` (the badge is not a directory node), `TOO_MANY_OPEN` (the node
table is full, or the client's endpoint holds all the nodes it may) and
`OUT_OF_MEMORY` (its new page is refused for want of memory, as `FS_CREATE`
says, or the driver's heap cannot hold a buffer the rename needs). None of the
`INVALID_ARGUMENT` and `TOO_MANY_OPEN` refusals, nor an `OUT_OF_MEMORY` for the
node table's page, writes anything.

---

## Label 17: `FS_TRUNCATE`

Set a file's length. Badge = file node cap or open cap with `WRITE`.

**Request**:

| Field | Value |
|---|---|
| `label` | `FS_TRUNCATE` (17) |
| `data[0]` | New length in bytes |

**Reply (success)**: `label = 0`, empty body.

v1 supports only `new_len == 0`; non-zero replies `IO_ERROR`. The
wire shape is forward-compatible with later extend-with-zero-fill
semantics, tracked by the `ruststd::fs` completeness-gaps issue. The
truncate-to-zero path patches the directory entry's first-cluster and
size fields to 0, then frees the old FAT cluster chain. An `IO_ERROR`
from freeing the chain arrives after the patch: the file is already
empty and its old clusters are orphaned, as
[`crash-safety.md`](../fat/docs/crash-safety.md) states.

**Errors**: `INVALID_BADGE`, `IS_A_DIRECTORY`, `IO_ERROR`
(directory-entry write or chain walk failure, or non-zero `new_len`
until the v2 extend path lands), `OUT_OF_MEMORY` (the driver's heap
cannot hold a buffer the directory-entry write or the chain's freeing
needs).

---

## Sockets and FIFOs

A socket and a FIFO are rendezvous nodes: they hold no bytes, and a directory
lists them with their kinds, `NodeKind::Socket` and `NodeKind::Fifo`. Each holds
kernel objects its server made for it: a socket an endpoint, a FIFO one pipe, a
ring page that holds shmem's SPSC ring
([`shared/shmem/README.md`](../../../shared/shmem/README.md)) and two
notifications, `data` (bytes came) and `space` (room came). The caps the labels
below hand out are derived from those objects, and `FS_REMOVE` of the node ends
every one of them, so a removed name reaches nobody; of what a client derived
from one past what one `SYS_CAP_REVOKE` covers, the rest ends after the reply. A
socket's cap carries at most `STAT` and `WRITE`, a FIFO's `STAT`, `READ` and
`WRITE`. Neither is a file: `FS_OPEN` on one answers `INVALID_BADGE`, as on a
directory, and `FS_READ`, `FS_WRITE`, `FS_WRITE_MEMORY` and `FS_TRUNCATE`, where
the cap's rights admit them, `INVALID_ARGUMENT`.

The view service's tmpfs backend serves these labels
([services/viewd/docs/tmpfs.md](../../viewd/docs/tmpfs.md) § Sockets and
FIFOs). A driver of an on-disk filesystem holds no rendezvous node and
answers them `UNKNOWN_OPCODE`.

---

## Label 27: `FS_BIND`

Make a socket. Badge = directory node cap with `MUTATE_DIR`.

**Request**: as `FS_MKDIR`'s, `label` = `FS_BIND \| (name_len << 16)`
and the name in `bytes(0, &name)`; it takes neither `FS_CREATE` flag.

**Reply (success)**: `label = 0`, `data[0]` = `NodeKind` (= Socket),
`caps[0]` = node cap for the socket, carrying the parent cap's rights
narrowed to the socket's; `caps[1]` = the one receive cap on the socket's
endpoint. The driver keeps none and no other request hands one out: the
binder alone answers the socket's connections, and once its cap is gone
their calls return `NoReceiver`. A reply that is not delivered removes the
socket again.

**Errors**: as `FS_MKDIR`'s; and `PERMISSION_DENIED` when the badge
carries neither `STAT` nor `WRITE`, so the socket's cap would carry no
rights, no socket made; and `IO_ERROR` when the reply's caps cannot be
made, the socket then removed again.

---

## Label 28: `FS_CONNECT`

Connect to a socket. Badge = the socket's node cap with `WRITE`.

**Request**: `label` = `FS_CONNECT` (28), no words, no caps.

**Reply (success)**: `label = 0`, `caps[0]` = a send cap, with grant, on
the socket's endpoint, badged with the connection's number. The number is
not zero and the socket never repeats it, so the binder tells its
connections apart by the badge its receive reports.

**Errors**: `INVALID_ARGUMENT` (the node is not a socket),
`INVALID_BADGE` (no live node), `NO_SPACE` (the socket's numbers are
spent), `IO_ERROR` (the cap cannot be made; its number is spent).

---

## Label 29: `FS_MKFIFO`

Make a FIFO, with its pipe. Same shape as `FS_MKDIR`.

**Reply (success)**: `label = 0`, `data[0]` = `NodeKind` (= Fifo),
`caps[0]` = node cap for the FIFO, carrying the parent cap's rights
narrowed to the FIFO's.

**Errors**: as `FS_MKDIR`'s; and `PERMISSION_DENIED` when the badge
carries none of `STAT`, `READ` and `WRITE`, so the FIFO's cap would
carry no rights, no FIFO made.

---

## Label 30: `FS_OPEN_FIFO_READ` and Label 31: `FS_OPEN_FIFO_WRITE`

Open the read or the write end of a FIFO's pipe. Badge = the FIFO's node
cap with `READ` (label 30) or `WRITE` (label 31).

**Request**: `label` = `FS_OPEN_FIFO_READ` (30) or
`FS_OPEN_FIFO_WRITE` (31), no words, no caps.

**Reply (success)**:

| Field | Value |
|---|---|
| `data[0]` | The ring's capacity in bytes, a power of two |
| `caps[0]` | The ring page, `MAP` and `WRITE`: an SPSC header, then the ring's bytes |
| `caps[1]` | The notification this end waits on, `WAIT`: `data` for the read end, `space` for the write end |
| `caps[2]` | The notification this end rings, `NOTIFY`: `space` for the read end, `data` for the write end |

Every open of the pipe gets the same ring until an end sets its header's
`closed` flag. The pipe is then spent: the next open of either end makes the
FIFO a new pipe first, and ends every cap of the spent one, as `FS_REMOVE` does.
An end that still maps the spent ring keeps its mapping, and its notifications
answer no more.

**Errors**: `INVALID_ARGUMENT` (the node is not a FIFO), `INVALID_BADGE`
(no live node), the page refusals of [Refusals: memory, bounds, and
failures](#refusals-memory-bounds-and-failures) for a new pipe's pages,
`IO_ERROR` (the reply's caps cannot be made).

---

## Label 6: `END_OF_DIR`

End-of-directory marker reused as a reply label by `NS_READDIR`. See
[`shared/namespace-protocol/README.md`](../../../shared/namespace-protocol/README.md).
No request side; clients distinguish "end of iteration" from "name
at this index" by reply label.

---

## Bootstrap caps

A filesystem driver obtains its service-specific caps in a single
`ipc::bootstrap` round: at startup it calls
`ipc::bootstrap::request_round` on its `creator_endpoint`, and vfsd
replies with one round marked done, carrying three caps and zero data
words:

| Slot | Cap |
|---|---|
| `caps[0]` | Block device endpoint (`SEND_GRANT`, partition-scoped badge on virtio-blk; GRANT because registering a region lends the driver a Memory cap) |
| `caps[1]` | Driver service endpoint, `RECEIVE` alone: what the driver receives on |
| `caps[2]` | The same endpoint, an un-badged `SEND\|GRANT\|IDENTIFY`: what the driver mints every cap on it from |

A round with fewer than three caps, or not marked done, is a bootstrap
failure and the driver exits. The log and procmgr endpoints are not
part of this round; the driver takes them from `ProcessInfo` (read
through `std::os::seraph::startup_info()`), per
[abi/process-abi/README.md](../../../abi/process-abi/README.md)
§ ProcessInfo.

The block device endpoint is partition-scoped: vfsd registers the
partition bound with virtio-blk before delivering this cap, so the
driver reads by partition-relative LBA and virtio-blk enforces the
bound on every block transfer. vfsd keeps the grant cap of the same
grant for the mount, with which it retires the grant and so ends this cap. See
[`services/vfsd/docs/vfs-ipc-interface.md`](../../vfsd/docs/vfs-ipc-interface.md)
§ Label 10: `MOUNT` for the registration step and
[`shared/blk-server/README.md`](../../../shared/blk-server/README.md).
The retire ends the driver's region caps too
([Loss of the block device](#loss-of-the-block-device)).

The driver puts no bound on a block request. virtio-blk gives each partition's holder one request
in turn, so a request waits for one request of every other partition in use, and its silence says
nothing of the block driver
([services/drivers/virtio/blk/README.md](../../drivers/virtio/blk/README.md) § Service order).

---

## Durability

A block device may hold a completed write in a volatile cache, and land the writes it holds in any
order, until it is asked to make them durable
([shared/blk-server/README.md § Durability](../../../shared/blk-server/README.md#durability)). A
driver that changes its volume:

- MUST have made every block the request wrote durable before it replies success, on a device that
  serves the flush. A request that could not is answered `IO_ERROR`, or as its label's section says
  of a failed block access; the change may then be on the device or not. The requests that write are
  `FS_WRITE`, `FS_WRITE_MEMORY`, `FS_CREATE`, `FS_REMOVE`, `FS_MKDIR`, `FS_RENAME` and
  `FS_TRUNCATE`; `FS_UNMOUNT` writes hints alone, and replies success whether they landed or not.
- MUST keep the order of writes its own consistency rests on across the device's cache, by a flush
  or a durable write between two it orders (the FAT driver's:
  [crash-safety.md](../fat/docs/crash-safety.md) § Order on the device).
- Serves on a device that refuses the flush (`NO_FLUSH`), and logs that once per mount: its
  answered writes are then as durable as the device makes them.

A client therefore needs no request of its own to have its data kept over a loss of power, and there
is no label for one.

---

## Loss of the block device

The driver loses its block device for good when vfsd retires the partition (`BLK_RETIRE_PARTITION`,
at an unmount, a restart, or any other cut-off) or the block driver dies. Either revokes the block
device capability and the driver's region caps, and the driver does the same in both cases: it does
not learn which one it was, and has no use for the device in either. A request it had queued when
the partition was retired fails once virtio-blk has revoked those capabilities
([shared/blk-server/README.md](../../../shared/blk-server/README.md)
§ Label 10: `BLK_RETIRE_PARTITION`). It tells
that loss from a failure that passes by asking the kernel about the cap the failed `SYS_IPC_CALL`
was sent on (the region cap, for a transfer) and about the block device capability (`SYS_CAP_INFO`,
[core/kernel/docs/syscalls.md](../../../core/kernel/docs/syscalls.md#sys_cap_info-36) §
`SYS_CAP_INFO`): a capability that names nothing any more (`InvalidCapability`) was revoked. The
driver then logs the loss, answers the request in flight as for any failed block access (`IO_ERROR`,
or what the label's section names), issues no further block request, and exits with
`fs_labels::EXIT_DEVICE_GONE` ([§ Driver exit](#driver-exit)) before it receives another request. A
request the driver took up while it answered an earlier one, before the loss was found, is answered
as for any failed block access as well, and the capabilities it carried are deleted. The exception
is an `FS_UNMOUNT` whose `FSInfo` write finds the loss: it replies success and exits with
`EXIT_UNMOUNTED`, as § Driver exit states. Until a block request reaches the device, the driver does
not learn of the loss: an idle driver, or one serving requests from its page cache, serves on. A
failed call through a capability that still names its endpoint, and an error reply from the block
driver, are transient: the request fails as its label's section states, and the driver serves on.

---

## Driver exit

A driver ends its service in two cases, each with its own exit code, a
`fs_labels` constant. Its death observers receive the exit reason
`syscall_abi::encode_exit_code(code)`
([abi/syscall/src/lib.rs](../../../abi/syscall/src/lib.rs) § Exit reason
constants).

| Code | Constant | Cause |
|---|---|---|
| `0` | `EXIT_UNMOUNTED` | The driver replied success to [`FS_UNMOUNT`](#label-19-fs_unmount) |
| `1` | `EXIT_DEVICE_GONE` | A block request found the block device gone, a region cap or the block device capability revoked ([§ Loss of the block device](#loss-of-the-block-device)) |

A driver's death in any way returns its sessions' pages, and their charge,
to the nodes they were charged to: memmgr releases a dead process's grants
([services/memmgr/docs/memory-pool.md](../../memmgr/docs/memory-pool.md#distribution-policy)
§ Distribution policy, **Charged grants**). memmgr also revokes every copy of a
lent page. A copy of a liveness cap that the driver had not ended stays valid
until its holder deletes it: it names no session, carries no right, and keeps
the memory of the dead driver's Notification from being used again. An
`FS_UNMOUNT` does not wait for its reaper, so it can leave such copies, as a
driver's crash does.

An `FS_UNMOUNT` whose `FSInfo` write is the request that finds the
capability revoked still replies success and exits with `EXIT_UNMOUNTED`:
the `FSInfo` fields are hints, and every open was released before the
write.

A driver also ends on its own before or outside its service, with codes
that are not `fs_labels` constants:

- `EXIT_SETUP_FAILED` (`0x0F11`), when its setup fails, before it serves any
  request, or when a receive thread it starts has no IPC buffer page
  ([docs/supervision.md § Setup Failure](../../../docs/supervision.md#setup-failure));
- ruststd's startup-failure codes (`0x0F01..=0x0F02`), before `main`;
- `EXIT_RECV_WEDGE` (`0x0F10`), when a receive loop or an endpoint wait set
  of it wedges
  ([docs/ipc-design.md](../../../docs/ipc-design.md) § Receive-Failure
  Policy).

Any other end of a driver is a fault or a kill, such as vfsd's
destruction of a driver that an unmount found still running
([§ Label 19](#label-19-fs_unmount)).

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [shared/namespace-protocol/README.md](../../../shared/namespace-protocol/README.md) | `NS_*` wire surface, name and rights rules |
| [docs/namespace-model.md](../../../docs/namespace-model.md) | Cap-as-namespace principles |
| [docs/ipc-design.md](../../../docs/ipc-design.md) | IPC message format, cap transfer |
| [services/vfsd/docs/namespace-composition.md](../../vfsd/docs/namespace-composition.md) | How vfsd composes the system root from per-mount caps |
| [shared/blk-server/README.md](../../../shared/blk-server/README.md) | The block contract: partition badges, regions, the flush |
| [services/drivers/virtio/blk/README.md](../../drivers/virtio/blk/README.md) | The block driver: the order it serves its clients in, slow requests |

---

## Summarized By

[Namespace Model](../../../docs/namespace-model.md), [Storage](../../../docs/storage.md),
[runtime/ruststd/README.md](../../../runtime/ruststd/README.md),
[services/fixtures/fsbench/README.md](../../fixtures/fsbench/README.md),
[services/fs/README.md](../README.md), [services/fs/fat/README.md](../fat/README.md),
[services/vfsd/README.md](../../vfsd/README.md),
[vfsd Service Interface](../../vfsd/docs/vfs-ipc-interface.md)
