# vfsd

Virtual filesystem daemon. vfsd is a namespace server with no on-disk
storage: it composes a synthetic system root from per-mount badged
SEND caps on filesystem drivers, mints the root cap that every
process receives in `ProcessInfo.system_root_cap`, and stays out of
the I/O path after the walk. vfsd self-mounts the Seraph root partition
(and the ESP) at startup; init issues no `MOUNT`. See
[`docs/namespace-composition.md`](docs/namespace-composition.md) and
[`docs/storage.md`](../../docs/storage.md).

---

## Source Layout

```
vfsd/
├── Cargo.toml
├── README.md
├── disks/                   # `vfsd-disks` crate: pure host-tested table of the disks vfsd knows,
│                            # and how it is filled from the block layer's records
├── grant/                   # `vfsd-grant` crate: pure host-tested cut-off of a partition grant
│                            # and ledger of the grants of mounts
├── roles/                   # `vfsd-roles` crate: pure host-tested choice of the boot disk and of
│                            # the partition that takes a role; its property (src/property.rs),
│                            # its proof harnesses (`proofs` in src/lib.rs, docs/testing.md
│                            # § Bounded verification) and fuzz inputs (fuzz/vfsd-roles/), the
│                            # fuzz target `vfsd-roles` (docs/testing.md § Fuzzing)
├── root-backend/            # `vfsd-root-backend` crate: pure host-tested VfsdRootBackend
│                            # (NamespaceBackend impl), what a request that falls through is
│                            # answered with, and which names may spell one FAT entry
├── session/                 # `vfsd-session` crate: pure host-tested records of the session
│                            # minters' sessions: the session table, anchors, owners watches,
│                            # each session's endpoints to the fs drivers it reaches, what a
│                            # session's end waits for each driver, and how many threads of
│                            # an endpoint may wait for a disk that a sleep holds
├── swap/                    # `vfsd-swap` crate: pure host-tested swap-partition hand-out
├── src/
│   ├── main.rs              # Entry, root self-mount, service + namespace loops, MOUNT,
│   │                        # UNMOUNT and GET_SWAP_PARTITION handlers
│   ├── blockd.rs            # The block layer: its start, its restart, and the requests to it
│   ├── child.rs             # Creating and starting a child process, from a boot module or a file
│   ├── deadline.rs          # The bound on what one request waits for fs drivers
│   ├── driver.rs            # Spawning and tearing down fatfs driver instances
│   ├── endpoint.rs          # The two halves of a driver's endpoint, and the reaper that ends them
│   │                        # and the caps of a relay no driver answered
│   ├── fallthrough.rs       # Requests on the synthetic tree the root filesystem answers
│   ├── grants.rs            # Granting a partition to a mount and cutting a grant off
│   ├── headroom.rs          # vfsd's own `CSpace` held above a low-water mark of slots
│   ├── hold.rs              # What devmgr answers of a sleep's device phase, shared by every wait
│   ├── lock.rs              # vfsd's state locks, each taken with a hold of the log lines
│   ├── partition.rs         # What vfsd asks devmgr and a block driver about a held disk itself
│   ├── restart.rs           # Restart of a dead fs driver on its own thread
│   ├── role_guids.rs        # Compile-time arch-conditional root, ESP, data and swap GUIDs
│   ├── sessions/            # The session minters' labels 20-27 and the owners notices (mod.rs),
│   │                        # and each session's endpoints to the fs drivers (drivers.rs)
│   ├── watch.rs             # The watch thread: fs-driver deaths and disk removals
│   ├── worker.rs            # Worker thread implementation
│   └── worker_pool.rs       # Bootstrap-endpoint pool for spawned drivers
└── docs/
    ├── namespace-composition.md   # Synthetic root, root-mount delegation
    └── vfs-ipc-interface.md       # Service-endpoint labels and their wire shapes
```

---

## Responsibilities

- **Namespace composition** — owns `VfsdRootBackend`, the in-process
  `NamespaceBackend` that surfaces installed mounts as cross-server
  entries on the synthetic system root, and forwards a lookup or a
  listing of a name no mount shadows, in any FAT spelling, to the root
  filesystem's directory at the same path, walked to for each request.
  See
  [`docs/namespace-composition.md`](docs/namespace-composition.md).
- **Root self-mount** — at startup, once blockd has read every disk's GPT,
  vfsd mounts the Seraph root partition at `/`, the ESP at `/esp`, and
  the data partition at `/data/owners` on its own initiative, before any
  service thread begins serving. The namespace dispatchers are spawned
  first because the `/esp` and `/data/owners` mounts re-enter vfsd's namespace
  endpoint to resolve `/system/services/fs/fatfs`; service threads are spawned
  only after the mounts, so `GET_SYSTEM_ROOT_CAP` is never served
  against an unmounted root. The `/esp` and `/data/owners` mounts are
  best-effort: an absent partition is skipped (non-fatal), after which
  `/esp` falls through to the root partition and `/data/owners` is vfsd's
  empty directory. See
  [`docs/namespace-composition.md`](docs/namespace-composition.md#two-endpoints-one-process)
  and [`docs/storage.md`](../../docs/storage.md).
- **Service endpoint** — handles `MOUNT`, `UNMOUNT`, `GET_SYSTEM_ROOT_CAP` and
  `GET_SWAP_PARTITION` on its un-badged service endpoint, with multi-threaded
  recv so independent requests proceed while one waits on a driver spawn. A
  request waits on another's IPC only through a lock: a `GET_SWAP_PARTITION`
  on the discovery lock and the swap lock, held across a discovery of new
  disks, one call to the block driver (`BLK_RETIRE_PARTITION`) and one to
  blockd (`GRANT_PARTITION`). A `PATH_ROOT` or `OWNER_ROOT` waits, bounded, for
  another request that is making the same session's endpoint to a driver, and
  for no other session's. None of those servers calls the service endpoint, so
  the thread count is a concurrency knob, not a correctness bound. `MOUNT`
  mounts the root or the data role at a path, resolved as the self-mount
  resolves it, gated on the `MOUNT_AUTHORITY` badge right, as the request
  table gates every label of the endpoint; root, `/esp`, and the data paths
  are self-mounted, and svctest and the hotplug-check fixture (disk mode) are
  its only in-tree callers. `UNMOUNT`, on the same badge right, removes a
  mount below `/`: it asks the driver to unmount (refused `BUSY` while a file
  is open, unless forced), tears the driver down, and leaves the path falling
  through to the root filesystem, apart from `/data/owners`, which stays
  sealed and empty
  ([`docs/namespace-composition.md`](docs/namespace-composition.md#sealed-nodes)
  § Sealed nodes). See
  [`docs/vfs-ipc-interface.md`](docs/vfs-ipc-interface.md) and
  [`docs/namespace-composition.md`](docs/namespace-composition.md#unmount).
- **Sessions** — vfsd serves the session-minter labels `OPEN_SESSION`, `END_SESSION`, `PATH_ROOT`,
  `OWNER_ROOT`, `RESET_SESSIONS`, `WATCH_OWNERS`, `UNWATCH_OWNERS` and `OWNERS_STATE` (labels
  20-27) on the session minters' kind, keeping a record per session (the host-tested
  `vfsd-session` crate) and up to 4 watches of `/data/owners`, which it notifies `OWNERS_LOST` and
  `OWNERS_RETURNED` when the mount is removed and installed again. A session reaches each fs driver
  on an endpoint vfsd makes for that session and driver, so every capability of its walks dies with
  it. sessiond opens every session on them
([services/sessiond/README.md](../sessiond/README.md)). See
  [`docs/vfs-ipc-interface.md`](docs/vfs-ipc-interface.md) § Session minter and
  [`docs/namespace-composition.md`](docs/namespace-composition.md) § Session endpoints and
  § Per-session driver endpoints.
- **Swap-partition hand-out** — `GET_SWAP_PARTITION`, gated on the
  `SWAP_AUTHORITY` badge right, hands the swap service a raw partition cap
  on the `SERAPH_SWAP` partition, which vfsd never mounts. Each request
  cuts off the grant handed out before (retire, delete), then looks
  the partition up and registers it as a new grant, so vfsd's startup does
  not depend on one and one holder at a time reaches the partition. The
  hand-out's decisions are the host-tested `vfsd-swap` crate, the cut-off
  the `vfsd-grant` crate. See
  [`docs/vfs-ipc-interface.md`](docs/vfs-ipc-interface.md) and
  [`docs/storage.md`](../../docs/storage.md).
- **System-root cap delivery** — vfsd does not push a system-root
  cap anywhere at boot. Init pulls one via
  `vfsd_labels::GET_SYSTEM_ROOT_CAP`; service threads start only after
  the root self-mount, so the pull blocks until root is up; if the root
  mount failed, vfsd replies `NO_MOUNT` and init aborts. Init then
  distributes per-child copies via
  `procmgr_labels::CONFIGURE_NAMESPACE` on every spawn. Procmgr
  itself holds no namespace cap — children spawned without an
  explicit `CONFIGURE_NAMESPACE` cap see
  `ProcessInfo.system_root_cap == 0`. See
  [`docs/vfs-ipc-interface.md`](docs/vfs-ipc-interface.md) and
  [`docs/storage.md`](../../docs/storage.md).
- **Filesystem driver lifecycle** — vfsd is the dispatcher for fs
  driver processes. The root self-mount spawns fatfs from a boot
  module cap; subsequent mounts walk vfsd's own held system-root cap
  to `/system/services/fs/fatfs` and pass the resulting file cap to procmgr
  via `CREATE_FROM_FILE`. The boot-module path is permanent and
  structural — `/system/services/fs/fatfs` is unreachable until root mounts,
  so spawning the fatfs that brings the root online cannot be moved
  elsewhere. vfsd supplies each driver with a partition-scoped block
  device endpoint, the partition cap of a grant whose grant cap vfsd keeps, and
  two caps on its own service endpoint, one to receive on and one to mint
  on (see
  [`services/fs/docs/fs-driver-protocol.md`](../fs/docs/fs-driver-protocol.md#bootstrap-caps)).
  Each mount keeps a record of its driver: the two halves of its service
  endpoint, the process handle, a death queue the driver's exit or fault posts to,
  and the grant cap of its partition (see
  [`docs/namespace-composition.md`](docs/namespace-composition.md#mount-record)),
  from which an unmount tears the driver down. Each driver's `argv[0]`
  is `fatfs:` and its mount path (`fatfs:/`, `fatfs:/data/owners`).
- **Driver death and device loss** — vfsd's main thread, once the service threads run, waits on the
  death queue of every mount and on a watch of devmgr's `block` class. A driver's death restarts the
  driver of its mount, revoke and re-resolve: every cap through the dead instance fails closed, a
  new driver from the installed `/system/services/fs/fatfs` serves the same partition at the same
  path, and lookups into the mount are answered `IoError` meanwhile; once the mount's restart budget
  (shared/restart-budget) is spent, a death tears the mount down and the path falls through to the
  root filesystem, or, for `/data/owners`, stays an empty directory (see
  [`docs/namespace-composition.md`](docs/namespace-composition.md#driver-restart)). A disk devmgr
  withdrew is marked removed and each mount on it torn down as a forced unmount; the loss of the
  root mount's driver or disk ends vfsd, and svcmgr shuts the system down. Once the root is mounted,
  vfsd sends `DECLINE_RESTART` on the `block` class SEND for the root disk's ordinal, so devmgr does
  not restart that disk's driver. One request's calls to filesystem drivers are bounded together (10
  s, answered `IoError`); a driver whose disk a system sleep holds is not taken for a failed one,
  and a request waits until the sleep's device phase is over
  ([`docs/namespace-composition.md`](docs/namespace-composition.md#a-held-disk) § A held disk). See
  [`docs/namespace-composition.md`](docs/namespace-composition.md#driver-death-and-device-loss). On
  both paths a vfsd logging at any level but info creates the driver with its own level as the
  driver's `SERAPH_LOG` env entry, so a driver logs at vfsd's level ([init
  bootstrap](../init/docs/bootstrap.md) § Log levels). See
  [`docs/namespace-composition.md`](docs/namespace-composition.md) and
  [`docs/storage.md`](../../docs/storage.md).
- **Block-layer supervision** — vfsd starts [blockd](../blockd/README.md), which finds the disks,
  reads their partition tables and has partitions granted, and is its one client. The first
  instance comes from a boot module, since the root is mounted through it, and each later one from
  `/system/services/blockd`. Once the root is mounted, a thread of vfsd's (`vfsd-blockd`) waits for
  blockd's death and starts the next, `RESTART_BURST` times in a window (shared/restart-budget), a
  start that fails made again up to `START_RETRY_LIMIT` times, 1 s to 32 s apart, and not charged;
  the next one has read the disks before vfsd asks it anything. Every instance is a node of the
  system reserve (`CREATE_RESERVE`), since swapd's start waits for one. What was mounted serves on
  throughout. While no blockd serves, a `MOUNT` and a `GET_SWAP_PARTITION` are refused
  `NO_BLOCK_LAYER`; an fs driver's restart and an auto-mount, which nobody would ask for again, wait
  up to 60 s (`RESTART_WAIT`) for one. vfsd takes no answer of blockd's on trust: each call has a
  bound, each record is decoded strictly, and an instance that breaks either is ended and replaced.
- **Roles and mount discovery** — vfsd keeps a table of the disks blockd holds: each one's identity,
  location and partitions (`vfsd-disks`). It fills the table at startup, and adds the disks served
  since before each runtime role lookup (a `MOUNT`, a `GET_SWAP_PARTITION`), having blockd look for
  them (`SETTLE`). While a disk that blockd has not read yet sits at the boot disk's location, since
  its driver waits for devmgr to map a page or a system sleep holds it, startup repeats the
  discovery until the disk is read or its driver refuses or fails: with no boot disk there is no
  root filesystem, so a devmgr that never answers holds vfsd's startup, and blockd logs the disk
  that waits. Any other disk not read yet does not hold it; a partition of it that the storage
  statement auto-mounts is then skipped, and a later `MOUNT` finds it. vfsd then identifies
  the boot disk (`roles::find_boot_disk`: the held disk at the PCI location the bootloader
  reported that carries the boot ESP) and resolves the arch-conditional
  root GUID in `src/role_guids.rs` on it via `roles::lookup_on_disk` for
  the self-mount; the DPS priority tie-break runs on the boot disk alone,
  and a tie at the highest priority is ambiguous. Another disk takes a
  role only where the signed storage statement `/system/config/vfsd/storage.conf`
  names its partition by unique partition GUID on the disk it binds it
  to, the boot disk or the disk at a PCI location (`roles::resolve_named`,
  which reads only that disk); a
  disk neither the boot disk nor named takes no role, and with no boot
  disk the root self-mount fails. After root, vfsd reads the statement and
  auto-mounts the boot ESP (the partition the bootloader's descriptor
  names on the boot disk) at `/esp`, each data partition the statement
  names at its path, and, unless it names one for `/data/owners`, the boot
  disk's `SERAPH_DATA` partition at `/data/owners`; there is no
  `mounts.conf` and no `INGEST_CONFIG_MOUNTS` IPC. The runtime `MOUNT`
  handler decodes a `MountRole` byte from the wire payload and reuses
  the same resolution path. See
  [`docs/namespace-composition.md`](docs/namespace-composition.md),
  [`docs/vfs-ipc-interface.md`](docs/vfs-ipc-interface.md), and
  [`docs/storage.md`](../../docs/storage.md).

vfsd does not touch hardware directly. All storage I/O is mediated
through partition-scoped block device IPC endpoints, which the
virtio-blk instance that holds the partition makes at blockd's request. See
[`docs/storage.md`](../../docs/storage.md).

vfsd makes no log call while it holds a lock its request path needs. A log call can wait on logd for
`LOG_CALL_TIMEOUT_MS` (5 s) while logd is not receiving, and every request that needs the lock
would wait as long. Each of vfsd's state locks (the runtime's tree, disk, discovery, swap and
boot-module locks, and the session locks) is taken with a hold of the thread's log lines
([runtime/ruststd/README.md](../../runtime/ruststd/README.md#held-log-lines) § Held log lines), in
`src/lock.rs`. The lock is released before the hold ends, so a line logged under the lock, by
vfsd or by a crate it calls, is sent once the lock is free. A loss of the root filesystem, which
ends vfsd under the tree's lock, sends the held lines before the exit. The worker pool's locks,
each paired with a condition variable, are taken without a hold, and nothing logs under them.
vfsd starts its log sender at its start (`std::os::seraph::log::send_from_thread`,
[runtime/ruststd/README.md](../../runtime/ruststd/README.md#log-sender) § Log sender), so neither a
hold's end nor a line logged before a reply (a fall-through's warning among them) waits on the log
receiver.

---

## After the walk

Once a client holds a node cap returned by `NS_LOOKUP` through the
synthetic root or via transparent root delegation, every subsequent
operation (`NS_LOOKUP` on subdirectories, `FS_OPEN`, `FS_READ` / `FS_READ_MEMORY`,
`FS_CLOSE`) goes directly to the owning filesystem driver. vfsd is
not on the request path. See
[`docs/storage.md`](../../docs/storage.md).

---

## Relationship to devmgr

devmgr discovers storage hardware, spawns block device drivers, and
publishes their endpoints in the device registry. vfsd holds the
`block` class SEND on that registry and hands each blockd a copy, with which
blockd obtains the `MOUNT_AUTHORITY`-badged whole-disk cap on every virtio-blk
instance. For each mount, and for the swap partition on each
`GET_SWAP_PARTITION`, vfsd asks blockd for a grant (`GRANT_PARTITION`), blockd
sends `REGISTER_PARTITION` on the cap of the disk that holds the partition, and
vfsd gets that virtio-blk instance's partition-badged cap, for the holder, and the
grant cap, which it keeps. vfsd itself uses the class SEND to watch the class, to
ask whether a disk it holds is still served, and to have devmgr not restart the
root disk's driver. See
[`docs/device-management.md`](../../docs/device-management.md) and
[`docs/storage.md`](../../docs/storage.md).

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/namespace-model.md](../../docs/namespace-model.md) | Cap-as-namespace principles, sandboxing |
| [docs/capability-model.md](../../docs/capability-model.md) | Badge semantics, derivation, revocation |
| [docs/ipc-design.md](../../docs/ipc-design.md) | IPC semantics, endpoints, message format |
| [docs/device-management.md](../../docs/device-management.md) | Device registry, block device endpoints |
| [services/blockd/README.md](../blockd/README.md) | The block layer: what it does with each request of vfsd's |
| [docs/storage.md](../../docs/storage.md) | Storage-stack composition, GPT role-GUID discovery, mount lifecycle |
| [docs/architecture.md](../../docs/architecture.md) | vfsd role in the boot lifecycle |
| [shared/namespace-protocol/README.md](../../shared/namespace-protocol/README.md) | NS_* wire surface |
| [services/fs/docs/fs-driver-protocol.md](../fs/docs/fs-driver-protocol.md) | Filesystem-driver protocol (FS_MOUNT, FS_READ, FS_READ_MEMORY, …) |

---

## Summarized By

None
