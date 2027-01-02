# fat

Seraph FAT16 / FAT32 filesystem driver, one process per mount.

---

## Source Layout

```
fat/
├── Cargo.toml
├── README.md
├── fat-parse/                  # `fatfs-parse`: BPB/dir decoders, slot scans, cluster bounds,
│                               #   FAT entries, FSInfo hints, file positions, name encoding,
│                               #   LFN slots and tails, node slab, cache bounds and victim
│                               #   pick, page index, a file write's sector runs, the read-only
│                               #   directory walks; the decoders' properties, fuzz seeds and
│                               #   proofs
├── docs/
│   ├── crash-safety.md         # Per-op write ordering and post-crash visible states
│   └── storage-layout.md       # Allocator, directory mutation, page cache, NodeTable, sessions
└── src/
    ├── main.rs                 # Service loop, pressure thread, FS_* handlers, write engine
    ├── held.rs                 # Slow-request line of a dispatching thread
    ├── bpb.rs                  # BPB parser, FatState fields
    ├── alloc.rs                # Cluster allocator, FAT-mirror writes, FSInfo flush
    ├── dir.rs                  # Directory walks and mutation (insert/remove/rename)
    ├── fat.rs                  # FAT-entry reads and chain walks
    ├── cache.rs                # PageCache: read/write through BLK_*_FROM_MEMORY
    ├── file.rs                 # ReadState, the cache as the sessions' Driver
    ├── charge.rs               # Store node: tables and cache, charged outside the reserve
    └── backend.rs              # NamespaceBackend impl + NodeTable
```

---

## IPC surface

Each label's wire shape and error set are specified in
[`../docs/fs-driver-protocol.md`](../docs/fs-driver-protocol.md).

| Label | Unbadged? | Description |
|---|---|---|
| `FS_MOUNT` | yes | vfsd's BPB-validation probe at mount time |
| `FS_UNMOUNT` | yes | vfsd's unmount: refused `BUSY` while an open is live unless forced, else every open released, every session ended, and the driver exits |
| `FS_ADD_SESSION_ENDPOINT` | yes | serve the endpoint vfsd made for one of its sessions (§ Per-session endpoints) |
| `FS_END_SESSION_ENDPOINT` | yes | stop serving it: out of its wait set, its caps deleted, every session started on it ended |
| `NS_LOOKUP` / `NS_FORWARD` / `NS_STAT` / `NS_READDIR` | no | namespace dispatch |
| `FS_SESSION` | no | start a session whose records live in pages charged to the client's node, on a node cap |
| `FS_OPEN` | no | mint a per-open cap on a file cap, in the session the request's session cap names |
| `FS_READ` | no | inline read on a file cap or open cap |
| `FS_READ_MEMORY` | no | read into a page charged to the client's node and lent by a `Memory` cap, on an open cap |
| `FS_RELEASE_MEMORY` | no | the client gives an `FS_READ_MEMORY` page back |
| `FS_CLOSE` | no | end one open, releasing its pages and its records |
| `FS_WRITE` | no | inline write on a file cap or open cap |
| `FS_WRITE_MEMORY` | no | caller-supplied source `Memory` cap |
| `FS_CREATE` | no | new file in a directory; with `CREATE_OPEN`, opened in a session in the same request, the open recorded before the entry is written |
| `FS_REMOVE` | no | unlink a file or empty directory |
| `FS_MKDIR` | no | new empty directory |
| `FS_RENAME` | no | rename within a single directory |
| `FS_TRUNCATE` | no | shrink a file to zero (v1: `new_len == 0` only) |

`FS_RENAME` is single-directory only: the request carries one directory
cap, so a destination in another directory cannot be named.
Cross-directory rename is deferred; see
[`../docs/fs-driver-protocol.md`](../docs/fs-driver-protocol.md) § Label 16: `FS_RENAME`.

Every request passes the request gate with
[`namespace_protocol::driver::TABLE`](../../../shared/namespace-protocol/src/driver.rs) before any
handler runs, which checks its rights (`WRITE` for the write / truncate labels, `MUTATE_DIR` for
the directory-mutation labels) among the rest, as
[`shared/namespace-protocol/README.md`](../../../shared/namespace-protocol/README.md) § Request
gate specifies. The exact wire shapes are defined in
[`shared/ipc/src/fs_labels.rs`](../../../shared/ipc/src/fs_labels.rs) and
[`fs_errors.rs`](../../../shared/ipc/src/fs_errors.rs), and documented in
[`../docs/fs-driver-protocol.md`](../docs/fs-driver-protocol.md).

Cap-monotonic attenuation: `FS_CREATE` / `FS_MKDIR` mint a child cap
with rights `caller_parent ∩ kind_max` where `kind_max` is
`{STAT, READ, WRITE, EXEC}` for files and `NamespaceRights::ALL` for
directories. A caller with `MUTATE_DIR`-only on a parent cannot widen
into `READ` or `WRITE` on the created entry. A file whose cap would
carry no rights (a parent with none of the file rights) is refused with
`PERMISSION_DENIED` before anything is written, so no entry is created
(see [`../docs/fs-driver-protocol.md`](../docs/fs-driver-protocol.md) § Label 13: `FS_CREATE`).

---

## Storage layout

The driver's storage engine is a cluster allocator (`src/alloc.rs`), directory mutation
(`src/dir.rs`), a write-through page cache whose slots take pages on demand and give idle ones back
under memory pressure, up to 256 or 1/512 of RAM, whichever is more, and which fills a sequential
scan's miss with a run of up to 16 pages in one block request and writes a file's contiguous sectors
a page at a time in one block request (`src/cache.rs`), a node table that dedupes by on-disk slot,
keeps a node while its entry exists and an endpoint that reached it lives, bounds what the
per-session endpoints hold of it, and recycles the nodes that go (`src/backend.rs`), the cache's
pages, the node table and the session index all in pages charged to a sub-node of the driver's own
outside the system reserve (`src/charge.rs`), and the sessions and the opens made in them, whose
records and the pages they are lent are charged to a node of their client (`fs-session`,
`src/file.rs`). Sectors are the device's logical blocks, 512 to 4096 bytes. Each component's
behavior is specified in [docs/storage-layout.md](docs/storage-layout.md).

---

## Per-session endpoints

vfsd reaches fatfs for each of its sessions on an endpoint it makes for that session
([fs-driver-protocol.md](../docs/fs-driver-protocol.md) § Per-session endpoints). fatfs keeps each
in a slot of a fixed table (`fs_session::endpoints`), and mints every cap a request returns on
the endpoint the request came in on, so a session's node, open and filesystem-session caps die
with the endpoint, which vfsd ends at the session's end.

| Bound | Value | Refusal |
|---|---|---|
| Per-session endpoints | 1024 (`MAX_SESSION_ENDPOINTS`, vfsd's session bound) | `TOO_MANY_OPEN`, as when memory is critical and one more would take capability slots kept for a service's restart (`SESSION_REQUEST_SLOTS`) |
| Endpoints per wait set and receive thread | 64 (`ENDPOINTS_PER_SET`) | — |
| Receive threads for per-session endpoints | 16 (`MAX_ENDPOINT_SETS`), each made with its set at the set's first endpoint and kept | `OUT_OF_MEMORY` when one cannot be made, or a stray set not replaced |

The table is on fatfs's heap, made at start; a wait set's object and its thread's stack are fatfs's
own memory. A set is replaced when vfsd revoked the receive side of one of its endpoints before
fatfs took it out ([fs-driver-protocol.md](../docs/fs-driver-protocol.md) § Label 26); when there is
no memory to replace it, the set's thread pauses `RENEW_BACKOFF` (100 ms) before each request it
serves, and tries again. vfsd hands no charge handle with an endpoint: a session's records are
charged to the node its `FS_SESSION` names. The sessions, capability slots and nodes one endpoint
may hold of fatfs are bounded ([services/fs/session/README.md](../session/README.md) § Bounds on a
client; [docs/limits.md](../../../docs/limits.md) § fs-fat), and an ended endpoint's slot of the
table takes no new endpoint until the nodes it held are let go.

## Dispatch

The service loop, on `main`'s thread, receives on the service endpoint, and each wait set's receive
thread on its per-session endpoints. A thread serves a request, sends its reply and does the work
between turns (a session sweep, a pressure release) under one driver lock, so
one request of a mount is served at a time, whichever endpoint it came in on. A receive thread whose
request found the block device gone wakes the service loop, which ends the driver once that reply is
sent ([fs-driver-protocol.md](../docs/fs-driver-protocol.md) § Loss of the block device).

fatfs makes no log call while it holds the driver lock. A log call can wait on logd for
`LOG_CALL_TIMEOUT_MS` (5 s) while logd is not receiving, and every request queued behind the lock
would wait as long. The driver lock is taken with a hold of the thread's log lines
([runtime/ruststd/README.md](../../../runtime/ruststd/README.md) § Held log lines). The lock is
released before the hold ends, so a line logged under the lock, by fatfs or by a crate it calls, is
sent once the lock is free. A path that ends the driver under the lock (an unmount, the block
device's loss) sends the held lines first (`std::os::seraph::log::send_held`), since it serves no
further request. fatfs starts its log sender at its start
(`std::os::seraph::log::send_from_thread`,
[runtime/ruststd/README.md](../../../runtime/ruststd/README.md#log-sender) § Log sender), so
neither a hold's end nor a line logged before a reply (the slow-request line among them) waits on
the log receiver.

---

## Slow requests

One request of a mount is served at a time, under the driver lock, so a request that runs long
delays every request queued behind it. A request held 5 seconds or longer, from its receipt to the
end of its turn, which can come before a reply left for the next receive is sent, is logged once
that turn ends, as a warning naming its label and
saying how much of its time its block calls took and how many it made:

```text
slow request: FS_REMOVE label=14 held=12034 ms block_time=11870 ms block_calls=2311
```

The bound is vfsd's bound on the driver's answer to `FS_UNMOUNT` (`FS_UNMOUNT_TIMEOUT_MS`,
[docs/limits.md](../../../docs/limits.md)), the tightest a client puts on a call to this driver: a
request held that long has outlasted the bound of any such call queued behind it, and an unmount
queued behind it has timed out, so vfsd tears the mount down without the driver's cooperation, or,
when a system sleep held the disk, asks again
([namespace-composition.md](../../vfsd/docs/namespace-composition.md#a-held-disk) § A held disk).
The other bounds on a call to this driver, procmgr's on a call on a file cap and vfsd's on a
fall-through call and on the mount probe, are 10 seconds.
A request whose block calls took most of its time stalled in the block path, which the
virtio-blk driver's own slow-request line splits further
([virtio/blk § Slow requests](../../drivers/virtio/blk/README.md#slow-requests)); one whose
block calls took little stalled in fatfs or in another service it called. A request held less
costs two clock reads, and each block call two more.

---

## Crash window

FAT has no commit ordering. Per-op write ordering is documented in
[`docs/crash-safety.md`](docs/crash-safety.md), including the
post-crash visible states for each mutation. v0.1.0 accepts these
windows.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/crash-safety.md](docs/crash-safety.md) | Per-op write ordering and post-crash visible states |
| [docs/storage-layout.md](docs/storage-layout.md) | Allocator, directory mutation, page cache, NodeTable, eviction |
| [services/fs/docs/fs-driver-protocol.md](../docs/fs-driver-protocol.md) | Wire shapes for every FS_* label |
| [docs/namespace-model.md](../../../docs/namespace-model.md) | Cap-as-namespace, rights attenuation |
| [shared/namespace-protocol/README.md](../../../shared/namespace-protocol/README.md) | `NS_*` wire surface and `NamespaceBackend` trait |
| [services/fs/session/README.md](../session/README.md) | The sessions, opens and held pages fatfs keeps through `fs-session` |

---

## Summarized By

None
