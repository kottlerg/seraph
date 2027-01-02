# fs

Filesystem driver implementations, each running as a separate process launched
and managed by vfsd.

---

## Source Layout

```
fs/
├── README.md
├── fat/                            # FAT16/FAT32 filesystem driver (binary)
│   └── README.md                   # fat driver scope and layout
├── zfs/                            # ZFS on-disk format specification; driver not yet implemented
│   ├── README.md                   # zfs driver scope, provenance, layout
│   └── docs/                       # the format, one document per layer
├── session/                        # fs-session: sessions, opens, held pages every driver keeps
│                                   #   (library)
│   └── README.md                   # fs-session scope and layout
└── docs/
    ├── adding-a-filesystem.md      # Procedure for adding a filesystem driver
    └── fs-driver-protocol.md       # IPC protocol between vfsd and fs drivers
```

---

## Filesystem Driver Model

Each filesystem implementation is a standalone userspace process. A
driver is a namespace server: it serves the cap-native `NS_*`
protocol against per-node badged SEND caps on its own endpoint (see
[`shared/namespace-protocol/README.md`](../../shared/namespace-protocol/README.md) § Badge shape),
plus the fs-driver-specific `FS_*` labels (mount, read, write, and
directory mutation) specified in
[`docs/fs-driver-protocol.md`](docs/fs-driver-protocol.md). At mount
time vfsd keeps the driver's unbadged namespace endpoint; each lookup
that crosses the mount mints an attenuated node cap on that endpoint,
and later operations on that cap go to the driver directly, bypassing
vfsd (see
[`vfsd/docs/namespace-composition.md`](../vfsd/docs/namespace-composition.md)
§ Mount-crossing mint). See [`vfsd/README.md`](../vfsd/README.md) for the
composition layer.

Filesystem drivers do not access hardware directly. They receive
partition-scoped block device IPC endpoints from vfsd (originating
from devmgr's device registry) and perform all storage I/O through
those endpoints (delivery in
[`docs/fs-driver-protocol.md`](docs/fs-driver-protocol.md) § Bootstrap caps). See
[`docs/device-management.md`](../../docs/device-management.md) for
how block device endpoints are established.

A filesystem driver crash does not affect other mounted filesystems
or the block device driver; vfsd observes the death and restarts the
driver of a mount below `/` by revoke and re-resolve, within a per-mount
restart budget, and tears the mount down only when the budget is spent or
the restart cannot start the driver; the death of the root mount's driver
ends vfsd and shuts the system down (see
[`docs/storage.md`](../../docs/storage.md) § Failure and Revocation Invariants,
[`vfsd/docs/namespace-composition.md`](../vfsd/docs/namespace-composition.md)
§ Driver restart).

A driver that can serve the root, one a boot bundle can carry as the root filesystem's driver,
follows the four rules for the inputs of a fatal service, since its death is system death: every
decoder of less-trusted input carries a property, a fuzz target and proof harnesses; every wait on a
less-trusted server is bounded; every resource held for a client is bounded against that client; and
a reply from a less-trusted server is decoded before it is acted on
([`docs/supervision.md`](../../docs/supervision.md) § Filesystem Drivers That Can Serve the Root).
That is `fat/` today, whose gaps [`docs/threat-model.md`](../../docs/threat-model.md) § Disk Images
lists.

The root mount's driver is a node of the system reserve, since every binary a reserve service's
restart reads is read through it, and every other mount's driver is outside it. A driver charges the
stores that grow with what its clients do, and the growth of its capability space for them, to a
sub-node of its own outside the reserve, never to its heap, so no client's request draws on the
reserve past the slots one request takes, and it keeps a node its service endpoint reached while the
entry exists, so a service's walk of a path once reached takes no new memory
([`memmgr/docs/memory-pool.md`](../memmgr/docs/memory-pool.md) § Distribution policy, **System
reserve**; [`fat/docs/storage-layout.md`](fat/docs/storage-layout.md) § Components). It counts the
sessions, capability slots and nodes of each client and refuses a request past the client's bound
([`session/README.md`](session/README.md) § Bounds on a client).

---

## Existing Filesystem Drivers

| Crate | Filesystem | Status |
|---|---|---|
| [`fat/`](fat/README.md) | Read/write FAT16/FAT32 (write-through, flushed before each reply) | Working |

---

## Adding a Filesystem

A new filesystem is a subdirectory of `fs/` holding a binary crate that implements
`namespace_protocol::NamespaceBackend` and the `FS_*` labels; the procedure is in
[docs/adding-a-filesystem.md](docs/adding-a-filesystem.md).

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/adding-a-filesystem.md](docs/adding-a-filesystem.md) | Procedure for adding a filesystem driver |
| [session/README.md](session/README.md) | Sessions, opens and held pages every driver keeps |
| [zfs/README.md](zfs/README.md) | The ZFS driver's scope and format specification (design intent) |
| [docs/namespace-model.md](../../docs/namespace-model.md) | Cap-as-namespace principles |
| [docs/ipc-design.md](../../docs/ipc-design.md) | IPC semantics, message format |
| [docs/device-management.md](../../docs/device-management.md) | Block device endpoint origin |
| [docs/storage.md](../../docs/storage.md) | Storage composition, fs-driver and block contracts, failure invariants |
| [docs/supervision.md](../../docs/supervision.md) | Rules for the inputs of a driver that can serve the root |
| [docs/coding-standards.md](../../docs/coding-standards.md) | Formatting, naming, safety rules |
| [shared/namespace-protocol/README.md](../../shared/namespace-protocol/README.md) | `NS_*` wire surface and `NamespaceBackend` trait |

---

## Summarized By

[Architecture Overview](../../docs/architecture.md)
