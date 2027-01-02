# Storage

System-scope composition of the Seraph storage stack: how
[`vfsd`](../services/vfsd/README.md), the block layer
([`blockd`](../services/blockd/README.md)),
[filesystem drivers](../services/fs/README.md), and block drivers are linked by capability
delegation and how mounts are established at boot.

---

## Composition Principle

Storage is four kinds of independent userspace process linked
exclusively by capability delegation:

| Layer | Process | Owns |
|---|---|---|
| Block | `virtio-blk` (one per virtio-blk device devmgr can give an interrupt: an MSI-X vector, else its wired line, a shared `INTx` line included; the block layer holds every instance's disks) | Hardware MMIO, IRQ, descriptor rings |
| Block layer | `blockd` (single instance, restarted by vfsd) | Disk discovery, GPT parsing, partition grants |
| Filesystem | one fs driver per mount (e.g. `fatfs`) | On-disk format, BPB, FAT chains |
| Namespace | `vfsd` (single instance) | Synthetic root, mount tree, which partition takes a role |

The kernel transports capabilities and bytes; it holds no filesystem
state and contains no filesystem code. All composition is in
userspace.

Four system-scope invariants govern the stack:

- **vfsd holds no on-disk storage and is off the I/O path after the
  walk.** Once a client has walked `NS_LOOKUP` into a mounted
  filesystem, subsequent reads and writes go directly to the owning
  fs driver. vfsd is not a proxy.
- **One fs-driver process per mount.** A crash in one mount cannot
  corrupt another. `vfsd` spawns every fs driver.
- **Block access is partition-scoped at the capability layer.** The
  block driver serves only badged callers: blockd holds a
  `blk_labels::MOUNT_AUTHORITY`-badged whole-disk cap minted by devmgr for
  each block driver, and fs drivers hold partition-identity-badged caps
  the block driver mints on `REGISTER_PARTITION`; unbadged callers are
  rejected. blockd is the sole holder of the whole-disk caps, and vfsd,
  which starts it, the one process that could be another, while no
  service definition seeds `devmgr.class.block`, and no shipped one
  does: devmgr mints one on `QUERY_DEVICE` only for a caller whose SEND
  is a `block` class SEND, which init requests for vfsd, vfsd hands a
  copy of to each blockd, and svcmgr publishes seed-only as
  `devmgr.class.block`. A definition that seeds
  that name gives its service whole-disk authority, `REGISTER_PARTITION`
  included. Out-of-bounds LBAs are rejected by
  the block driver on every request. See
  [`shared/blk-server/README.md`](../shared/blk-server/README.md).
- **System root is delivered, never discovered.** Every process
  spawned with a namespace receives its authority as
  `ProcessInfo.system_root_cap` installed by
  `procmgr_labels::CONFIGURE_NAMESPACE` on spawn; only init pulls the
  seed, from vfsd via `GET_SYSTEM_ROOT_CAP`.
  There is no ambient mount table and no global lookup.

The cap-as-namespace principles these invariants rest on are
specified in [`namespace-model.md`](namespace-model.md).

---

## Capability Delegation Chain

Storage authority flows from the kernel's initial cap mint outward in
one direction. Each arrow is one capability transfer or request;
revoking a block driver's service endpoint cuts off every partition
cap beneath it, and one partition's holder is cut off by retiring its
grant.

```
kernel (phase 7) mints Mmio caps from BootInfo.mmio_apertures and the root IRQ range cap
  → init delegates Mmio + IRQ caps to devmgr
    → devmgr binds virtio-blk; delegates per-device MMIO + IRQ
      → devmgr creates the block service endpoint and hands it to virtio-blk at spawn
        → vfsd starts blockd and hands it a copy of its block class SEND
          → blockd queries devmgr's registry → each disk's MOUNT_AUTHORITY-badged SEND_GRANT
            → vfsd asks blockd for a partition of a disk's table (GRANT_PARTITION)
              → blockd issues REGISTER_PARTITION (the cap of the partition's disk only)
                → virtio-blk makes the partition an endpoint and returns a partition-badged
                  SEND_GRANT on it, and the grant cap that retires it; blockd hands both on
                  → vfsd keeps the grant cap; spawns fs driver; injects the partition cap
                    → vfsd sends FS_MOUNT; fs driver reads BPB, replies OK
                      → vfsd captures fs driver's root namespace cap
                        → init pulls system root via GET_SYSTEM_ROOT_CAP
                          → init distributes copies via CONFIGURE_NAMESPACE
```

The swap partition takes a shorter branch from the `REGISTER_PARTITION` step: on each
`GET_SWAP_PARTITION` from the holder of the `vfsd.swap` SEND, vfsd cuts off the grant it made
before (retire it, delete its grant cap), has blockd register the partition again as a new grant,
runs no fs driver on it, and hands the caller the new partition cap
([`services/vfsd/docs/vfs-ipc-interface.md`](../services/vfsd/docs/vfs-ipc-interface.md)
§ Label 14).

The kernel half (BootInfo → Mmio mint → devmgr → driver binding)
is owned by [`device-management.md`](device-management.md). The
phase-7 mint of the root IRQ range cap is owned by
[`capability-model.md`](capability-model.md) §"Initial Capability
Distribution". Badge semantics, derivation, and revocation are owned by
[`capability-model.md`](capability-model.md) §"Badges".

`REGISTER_PARTITION` is rejected unless the caller's badge carries
`blk_labels::MOUNT_AUTHORITY`: only the holder of the devmgr-minted whole-disk cap
can mint a partition binding, and blockd does so for vfsd alone, its one client.
Who can hold such a cap is § Composition Principle's third invariant. The block driver
enforces the LBA bound on every read and write against the caller's
badge. See
[`shared/blk-server/README.md`](../shared/blk-server/README.md).

---

## GPT Role-GUID Discovery

Partition identity in Seraph is a GPT type GUID on the boot disk, and a
unique partition GUID a signed statement names on the disk it binds it to,
the boot disk or the disk at a PCI location; never a position on a disk, a
label, or a filesystem UUID. The model is:

- **Seraph-minted root GUIDs are arch-distinguished**, following the
  Discoverable Partitions Specification convention. A single disk
  image may carry both an `x86_64` and a `riscv64` root partition;
  the vfsd binary selects by its own compile-time `target_arch`.
  Authoritative GUID values are
  [`SERAPH_ROOT_X86_64`](../abi/boot-protocol/src/role_guids.rs),
  [`SERAPH_ROOT_RISCV64`](../abi/boot-protocol/src/role_guids.rs),
  and the arch-neutral [`SERAPH_DATA`](../abi/boot-protocol/src/role_guids.rs)
  and [`SERAPH_SWAP`](../abi/boot-protocol/src/role_guids.rs)
  in [`abi/boot-protocol/src/role_guids.rs`](../abi/boot-protocol/src/role_guids.rs).
- **The boot disk is the disk the firmware booted from.** The bootloader
  reports the boot ESP's GPT descriptor (partition number, first LBA,
  size, unique partition GUID) and the PCI location of the controller
  beneath it, which reach vfsd in init's bootstrap round
  ([boot-flow.md](../core/boot/docs/boot-flow.md#step-1-uefi-protocol-discovery),
  [vfs-ipc-interface.md](../services/vfsd/docs/vfs-ipc-interface.md)). After its startup discovery
  (below), vfsd takes as the boot disk the one held disk at that
  location, compared whole, segment included, that carries an
  ESP-type partition matching the descriptor. With no location reported
  (a controller that is no PCI function; the tree has none), the boot disk
  is the one held disk carrying the descriptor. No disk at the location,
  none there carrying the descriptor, or two or more carrying it, and there
  is no boot disk: vfsd logs `no boot disk:` with the reason, the
  reported location and descriptor and each held disk's location, no
  partition takes any role, and the root self-mount fails. The boot disk is
  fixed for the boot.
- **The root and `/esp` resolve on the boot disk alone.** The root is the
  boot disk's partition of the arch root type GUID of the highest
  priority (below); a tie there is a fatal boot error that must be
  repaired, and only the boot disk's own writer can make one. The EFI
  System Partition is the descriptor's partition, auto-mounted at `/esp`
  immediately after the root self-mount and the statement's read; the
  mount is best-effort and its failure non-fatal.
- **Another disk takes a role only by the storage statement.** The
  statement is `/system/config/vfsd/storage.conf` on the root filesystem
  ([`shared/storage-statement`](../shared/storage-statement/README.md)
  owns its format), signed in the configuration role under its install
  path ([signing.md](signing.md#configuration)). vfsd reads it once per
  boot, through procmgr's verified read, after the root self-mount and
  before the `/esp` and data auto-mounts. Each line names a role's
  partition by the disk it must be on and its unique partition GUID:
  `data <mount path> <disk> <GUID>`, any number at distinct paths other
  than `/data`, `/data/machine` or a path below it, and a path below
  `/data/owners`, and
  `swap <disk> <GUID>`, at most one. The disk is `boot`, the boot disk
  wherever it is found, or `pci:SSSS:BB:DD.F`, the PCI location devmgr
  reports for a disk, which blockd logs for each disk it holds after
  `PCI `, followed by `/` and the disk's place beneath that function when
  its driver serves several disks. A statement that is missing, refused by the verified read, or
  refused whole by the parser is logged and names nothing: every role
  then resolves on the boot disk. A named role takes the named partition
  only, only on the disk the line binds it to (the boot disk, or a held
  disk at the location, compared whole, segment included), and only when
  it carries the role's type GUID. A partition carrying the named GUID on
  any other disk neither takes the role nor denies it. With none on the
  bound disk the role is not taken: vfsd logs that the partition is not
  on its disk, naming the first other disk it saw it on, or that it found
  none; two on the bound disk, or one of another type there, and it is
  not taken either; each is logged and never fatal. A role the statement
  does not name resolves on the boot disk by type GUID and priority.
- **A disk neither the boot disk nor named takes no role**, at any
  priority. It is still held and its GPT read, since a partition the
  statement names, or one on a disk added later, may be on it. A copy of
  a named disk at another location takes nothing and denies nothing, and
  a copy of the boot disk is not at the boot controller's location and
  takes nothing. A disk that moves to another location loses the roles
  the statement binds to its old one until the statement names the new
  one.
- **Data partitions are auto-mounted.** After `/esp`, vfsd mounts each data
  partition the statement names at its path, then, unless the statement
  names one for `/data/owners`, the boot disk's `SERAPH_DATA` partition at
  `/data/owners`, owners' storage
  ([filesystem-layout.md](filesystem-layout.md) § The machine's tree). Each
  mount is best-effort: when no partition resolves (none present, a tie, or
  a named partition not on its disk), vfsd skips the mount, never fatally,
  and a path other than `/data/owners` falls through to the root partition,
  serving any tree present there (or resolving as absent if none).
- **`/data/owners` is never served from the root partition.** vfsd seals
  the node in its synthetic tree before the root mount: with no partition
  mounted there (the mount skipped, being removed, or torn down) it is an
  empty directory, while its mount is restarting a lookup of it fails
  `IoError`, a mount below it is refused, and no lookup or listing reaches
  the root filesystem through it, or through a name of `/data` that the root
  filesystem's FAT driver would match to it (another case, trailing dots or
  spaces, an 8.3 alias). Owners' files are therefore on the data partition
  or nowhere, whatever the root partition holds at that path. The root
  partition holds `/data/machine`, the machine's state.
- **Machine state never leaves the root partition.** vfsd refuses a mount
  at `/data` and at or below `/data/machine`, whether a statement line or
  a runtime `MOUNT` asks for it: a statement line there is logged and not
  taken, never fatally, and the request is answered `TABLE_FULL`. No
  mount hides `/data/machine` or moves what is below it to another
  filesystem.
- **The swap partition is never mounted.** It carries no filesystem: vfsd
  resolves it, by the statement's `swap` line or else on the boot disk by
  the arch-neutral `SERAPH_SWAP` type GUID, on each
  `GET_SWAP_PARTITION` request, not at startup, and hands the swap
  service a raw partition cap on it. A boot with no swap partition boots
  as one with: the request then replies `NO_MOUNT`. The in-tree image
  carries one, the last partition of `disk.img`, or of `disk-data.img`
  in the split layout, where the staged statement names it.
- **Every disk is held.** At startup vfsd has blockd find every disk: it sends
  `QUERY_DEVICE` on the block class SEND at instance ordinals 0, 1, …, passing a
  `WITHDRAWN` one (a disk whose driver devmgr withdrew when it died), until another
  reply is not `SUCCESS`, holds the whole-disk cap of every disk of every block
  driver devmgr serves with the PCI location devmgr reports for its device
  (`QUERY_DEVICE_LOCATION`), and parses each disk's GPT: the primary, or, when the
  primary's header or entry array fails its CRC32 or `MyLBA` check or cannot be read,
  the backup at the disk's last LBA, as UEFI 2.10 § 5.3.2 directs, and the backup too
  when the primary's array holds more used entries than blockd keeps of one disk
  (`MAX_PARTITIONS`, 256, in `services/blockd/gpt`), when a used entry leaves the header's
  `first_usable_lba..=last_usable_lba`, or when two used entries share a block; blockd
  writes neither copy. vfsd
  takes each disk's identity, location and partitions into a table of its own. Before a
  runtime `MOUNT` and each `GET_SWAP_PARTITION` resolve their role, vfsd has blockd
  look again from the first ordinal not yet queried, and takes each disk devmgr served
  since, a disk added or inserted again after startup among them, so a partition the
  statement names on such a disk is found. A disk whose block driver waits for devmgr to
  map blockd's transfer page, or is held by a system sleep, is read by blockd once it can
  be and found by a later discovery, and startup repeats its own while such a disk may be
  the boot disk. A disk neither of whose GPT copies can be read and validated contributes
  no partition. The partition's `REGISTER_PARTITION` goes to the block driver of the
  disk that holds it, and each mount and hand-out logs that disk's location.
- **DPS-style priority.** Where several of the boot disk's partitions
  carry a role's type GUID, GPT attribute bits 48–63 are compared as an
  unsigned priority; the highest wins. A tie at the highest priority is
  ambiguous: for the root role a fatal boot error that must be repaired;
  the `/data/owners` auto-mount skips the mount, and `GET_SWAP_PARTITION`
  replies `NO_MOUNT`. Priority is read on the boot disk alone: no
  partition of another disk is ranked against the boot disk's.
- **Nothing else binds.** There is no `mounts.conf`, no `/etc/fstab`,
  no kernel command line carrying mount config, no on-disk
  filesystem label or filesystem UUID consulted by vfsd. The boot disk's
  type GUIDs and the signed statement's partition GUIDs are the binding.

**Known limit: the PCI segment.** Bus, device and function agree between
the bootloader's report and devmgr's on every platform: devmgr keeps the
bus numbers the firmware assigned
([pci-enumeration.md](../services/devmgr/docs/pci-enumeration.md)). The
segment is a software number on both sides, the firmware root bridge's
and the one devmgr gives each ECAM range, and the two can differ on a
platform described by a Device Tree alone with more than one ECAM host
bridge whose nodes carry no `linux,pci-domain`. There no disk is at the
reported location, so there is no boot disk and the boot halts. The fix
belongs in how devmgr numbers segments, not in a wider match in vfsd,
which would let a disk at another location stand in for the boot disk.
QEMU `q35` and `virt` under EDK2 describe PCI by MCFG with one segment
and cannot hit it.

The boot disk and the statement are the only mount-discovery mechanism. The
`MOUNT` request's wire shape (a `MountRole` byte and a mount path)
is owned by [`services/vfsd/docs/vfs-ipc-interface.md`](../services/vfsd/docs/vfs-ipc-interface.md).

---

## Mount Establishment Lifecycle

Three actors cooperate to bring a filesystem online:

**init** holds the un-badged vfsd service endpoint it created plus a
`SEED_AUTHORITY`-badged SEND derived from it (required by the
`GET_SYSTEM_ROOT_CAP` gate). Init issues no `MOUNT` — vfsd
self-mounts root; the `vfsd_labels::MOUNT_AUTHORITY`-badged SEND it endows svcmgr
with (published as `vfsd.mount`) reaches only test fixtures, svctest and the
`hotplug-check` disk fixture, each staged by its case. Init pulls the system root via
`GET_SYSTEM_ROOT_CAP` (which vfsd serves only once root is mounted, so
the call blocks until the root filesystem is up, and replies `NO_MOUNT`
if the root self-mount failed), then distributes
per-child copies on every spawn via
`procmgr_labels::CONFIGURE_NAMESPACE`. Init retains no further
filesystem access of its own. The `GET_SYSTEM_ROOT_CAP` contract is
owned by
[`services/vfsd/docs/vfs-ipc-interface.md`](../services/vfsd/docs/vfs-ipc-interface.md).

**vfsd** starts blockd, which reads every disk's GPT, identifies the
boot disk among them, then self-mounts the root partition: it resolves
the arch root GUID on the boot disk's table, has blockd register the
partition bound with the virtio-blk instance of the boot disk,
spawns the fs driver, sends `FS_MOUNT` to validate the BPB, and
captures the driver's root cap into the synthetic root (see
[`services/vfsd/docs/namespace-composition.md`](../services/vfsd/docs/namespace-composition.md)).
It then reads the storage statement and auto-mounts the ESP at `/esp`
and the data partitions (§ GPT Role-GUID Discovery). All of these run
before any service thread serves a request, so `GET_SYSTEM_ROOT_CAP`
never observes an unmounted root. The runtime `MOUNT` label carries a
`MountRole` byte (`Root` or `Data`; any other byte is rejected) and a
mount path, and shares this resolution path.

**fs driver** runs as a separate process. After `FS_MOUNT` succeeds,
it serves the cap-native `NS_*` protocol plus the surviving
`FS_*` labels against per-node badged SEND caps on its own
endpoint, and the labels of an open against the per-open caps its
`FS_OPEN` mints. The block endpoint it receives is partition-scoped at
delivery time; the fs driver reads and writes by partition-relative
LBA. See
[`services/fs/docs/fs-driver-protocol.md`](../services/fs/docs/fs-driver-protocol.md).

### First-mount structural constraint

The first fatfs process and the first blockd are spawned from boot-module caps, not via
the namespace. `/system/services/fs/fatfs` and `/system/services/blockd` are unreachable
until root mounts, so the two processes that bring root online cannot be spawned from disk —
chicken-and-egg. Every subsequent mount's fs-driver spawn, and every restart of blockd, walks
vfsd's own held system-root cap to the program's path and passes the resulting file cap
to procmgr via `CREATE_FROM_FILE`. The first-mount path is permanent
by structure. See
[`services/vfsd/docs/namespace-composition.md`](../services/vfsd/docs/namespace-composition.md)
§ Two endpoints, one process.

---

## fs ↔ block IPC Contract

The contract between fs drivers and the block driver has five
elements:

- **Two tiers of cap.** Whole-disk `blk_labels::MOUNT_AUTHORITY`-badged on the
  driver's service endpoint (blockd; § Composition Principle) versus
  per-partition badged, each partition grant on an endpoint of its own (fs
  drivers); unbadged callers are rejected. The block driver distinguishes by the
  kernel-supplied caller badge, serves its service endpoint first, and gives
  each partition's holder one request in turn, so no holder's backlog delays
  blockd or another holder.
- **Partition-scoped LBA.** Reads and writes carry an LBA relative
  to the caller badge's partition base. The block driver enforces
  the bound on every request.
- **Registered DMA regions.** Every read and write moves through a
  region: a partition or whole-disk holder registers a Memory cap as a
  region (`BLK_REGISTER_REGION`), as fatfs, swapd, and blockd's GPT
  discovery do with their transfer buffers, and no Memory cap moves per
  transfer (LBAs and counts are in the device's logical blocks). The
  driver has the region mapped for the device, signals the holder when
  it is, and keeps it, and the holder transfers through the region cap it gets back
  (`BLK_READ_REGION`, `BLK_WRITE_REGION`) with no cap on each request, until the region is
  unregistered (`BLK_UNREGISTER_REGION`, the end of the holder's lease, or `BLK_RETIRE_PARTITION`,
  which whoever registered the partition sends on the grant cap it kept, ending that grant of the
  partition for good). After a request the device loses, the driver resets the device before it
  replies and then fails every later transfer with `DeviceFault`; if the device does not acknowledge
  the reset, the driver exits without replying.
- **Flush.** A completed write may still be in the disk's volatile cache. `BLK_FLUSH`, on a
  partition or whole-disk cap, makes every write completed before it durable, and a write with
  `WRITE_FUA` is durable before its reply. A disk that can promise neither refuses both, and the
  client decides whether to serve on.
- **Read-only grant.** `REGISTER_PARTITION` fixes what the grant may do for its life. No cap of a
  read-only grant writes a block or flushes the disk. vfsd asks for every partition read-write.

Authoritative wire shapes for `REGISTER_PARTITION`, `BLK_GET_GEOMETRY`,
the region and grant labels 6 to 11, `BLK_FLUSH` and `BLK_GET_DISK` live in
[`shared/blk-server/README.md`](../shared/blk-server/README.md).
The fs-driver side — `FS_MOUNT`, `FS_UNMOUNT`, `FS_SESSION`, `FS_OPEN`,
`FS_READ`, `FS_READ_MEMORY`, `FS_RELEASE_MEMORY`, `FS_WRITE`,
`FS_WRITE_MEMORY`, `FS_TRUNCATE`, `FS_CLOSE`, and the directory-mutation
labels — is owned by
[`services/fs/docs/fs-driver-protocol.md`](../services/fs/docs/fs-driver-protocol.md).

DMA safety (IOMMU vs. no-IOMMU policy) is a devmgr concern, not a
storage concern; see [`device-management.md`](device-management.md)
§"DMA Safety Model".

---

## Block Layer

blockd is the one process between the block drivers and vfsd. It finds the disks, reads what is on
them, and grants partitions. [services/blockd/README.md](../services/blockd/README.md) owns how.

- **On the control path only.** No read, write or flush passes through blockd: a partition's holder
  calls the block driver on the capability blockd handed on. So the layer adds no step and no copy
  to a transfer, and its death stops none.
- **Parsing is apart from naming.** A disk's bytes are its maker's, and vfsd, which every path
  lookup needs and whose death ends the system, reads none of them but through blockd's records,
  which it decodes strictly.
- **Stackable.** A process that serves the block contract itself, over a block capability it holds,
  is a disk like a driver's to blockd once vfsd registers it (`PRESENT_DISKS`), and its disks take
  roles by the same rules. No such process is in the tree.
- **vfsd supervises it.** blockd runs before svcmgr does, since svcmgr is read from the root
  filesystem, and a restart needs what vfsd holds: the class SEND and the path to the program.
  vfsd's table of disks, the grants and the mounts outlive each blockd.
- **In the system reserve.** swapd, which ends a memory-pressure episode, takes its partition
  through blockd at each start, so vfsd creates blockd with `CREATE_RESERVE`, and its restart waits
  for no memory the episode holds.

---

## Failure and Revocation Invariants

The supported failure-handling primitives are:

- **fs-driver crash.** vfsd observes each driver's death on the
  mount's death queue and restarts the driver of a mount below `/`,
  revoke and re-resolve: it revokes every derivation of the dead
  driver's endpoint, so every cap a client held through the mount
  fails closed, and starts a new driver on the same partition from the
  installed `/system/services/fs/fatfs`, never from the boot module. Until the
  new driver serves, a lookup into the mount is answered `IoError` and
  its path does not fall through; then clients resolve the path again
  and reach the new driver. Restarts are bounded by a per-mount budget
  (`RESTART_BURST`, 3, per `RESTART_WINDOW_NS`, 60 s;
  [shared/restart-budget](../shared/restart-budget/README.md)); a death
  that finds it spent, or a restart that cannot start the driver, tears
  the mount down: vfsd retires the partition grant, revokes the driver's
  endpoint, removes the mount, and the path falls through to the root
  filesystem, or, for `/data/owners`, stays an empty directory, as after
  an unmount. The sequence is owned by
  [`services/vfsd/docs/namespace-composition.md`](../services/vfsd/docs/namespace-composition.md#driver-restart)
  § Driver restart. vfsd also revokes each session's endpoint to the
  dead driver, and a session reaches the new driver on a new endpoint
  of its own at its next walk into the mount
  ([`services/vfsd/docs/namespace-composition.md`](../services/vfsd/docs/namespace-composition.md)
  § Per-session driver endpoints). Other mounts and the block driver
  are unaffected.
- **Block-layer crash.** vfsd observes blockd's death on a death queue
  and starts another from the installed `/system/services/blockd`, which
  finds the drivers through devmgr and reads the disks again. Every mount
  and the swap partition serve on meanwhile, since none reaches its disk
  through blockd. Until the next one has read the disks, a `MOUNT` and a
  `GET_SWAP_PARTITION` are refused `NO_BLOCK_LAYER`, while the restart of
  an fs driver waits for it, up to 60 s (`RESTART_WAIT`), so a mount is not
  lost to two deaths at once. Restarts are bounded by a budget of the same
  size as a mount's, and a start that fails, which the budget is not
  charged, is made again over about a minute (`START_RETRY_LIMIT`). A death
  that finds the budget spent, or whose next start never succeeds, is logged
  critical and is the last: the mounts serve on, every request that needs
  the block layer is refused, and a dead fs driver's mount is torn down. A blockd that
  breaks the protocol, or does not answer within its bound, is ended and
  counts as one that died. A death before the root is mounted fails the
  root self-mount, and the boot with it.
- **Device loss.** vfsd watches devmgr's `block` class and, on each
  change and each driver death, asks devmgr whether each disk it holds
  is still served. A disk devmgr withdrew is marked removed, its
  partitions leave every role lookup, and each mount on it is torn
  down as a forced unmount, the driver idle or not. A disk inserted
  again is a new device: no mount follows on its own, and the next
  role lookup finds it by asking devmgr first.
- **Loss of the root.** The death of the root filesystem's driver, or
  the loss of its disk, makes vfsd log `FATAL: root filesystem lost`
  and exit; vfsd is critical and never restarted, so svcmgr shuts the
  system down. One request's calls that fall through to the root
  filesystem are bounded together (10 s, answered `IoError`), so a root
  driver that stops answering delays a lookup into another mount by that
  bound for each such request queued ahead of it, not indefinitely. The
  sequence is owned by
  [`services/vfsd/docs/namespace-composition.md`](../services/vfsd/docs/namespace-composition.md#driver-death-and-device-loss)
  § Driver death and device loss.
- **Block device revocation.** An fs driver learns that its block
  device was taken from it (vfsd retired the partition, which revokes
  the driver's block device capability and its region caps;
  or the block driver died) at its first block request afterwards:
  it answers that request as for any failed block access (`IO_ERROR`,
  or what the label's section names) and exits. Until a request
  reaches the device, an idle driver, or one serving requests from its
  page cache, serves on. A failed block call through a capability
  still live, or an error reply, fails only its request
  ([`services/fs/docs/fs-driver-protocol.md`](../services/fs/docs/fs-driver-protocol.md)
  § Loss of the block device). The driver's exit is then an fs-driver
  crash, as above, unless the request was an `FS_UNMOUNT`, which
  replies success and ends as an unmount (§ Driver exit there).
- **Unmount.** `UNMOUNT`, on a badge carrying `MOUNT_AUTHORITY`, removes
  a mount below `/`. vfsd stops resolving lookups across it and sends
  the driver `FS_UNMOUNT`; the driver refuses an unforced unmount `BUSY`
  while a file is open, and the mount is kept. Otherwise vfsd tears the
  driver down without relying on its answer: it retires the partition
  grant, revokes the driver's namespace endpoint, waits a bounded time
  for the driver's death and destroys its process. The endpoint's
  revocation cascades through the kernel derivation graph and
  invalidates every cap derived from it: vfsd's caps for the mount, the
  `MOUNT` caller's copy, and every node cap, open file and working
  directory a client holds through the mount. This is the supported
  primitive for "tear down a mount"; the sequence is owned by
  [`services/vfsd/docs/namespace-composition.md`](../services/vfsd/docs/namespace-composition.md)
  § Unmount.
- **Fall-through after an unmount.** The unmounted path resolves
  through the root filesystem, as a skipped auto-mount does: lookups
  and listings serve the root partition's directory of the same name,
  or resolve the name as absent when the root partition has none (the
  in-tree image has none for `/esp`). `/data/owners` stays the empty
  sealed directory instead (§ GPT Role-GUID Discovery). Only lookups and
  listings fall through a synthetic node, so nothing is created on the
  root filesystem through one.
- **Owners notices.** When the `/data/owners` mount is removed (an
  unmount, a withdrawn disk, or a spent restart budget), vfsd sets
  `OWNERS_LOST` on each owners watch's Notification, and
  `OWNERS_RETURNED` when a mount is installed there again
  ([`services/vfsd/docs/vfs-ipc-interface.md`](../services/vfsd/docs/vfs-ipc-interface.md)
  § Session minter). sessiond holds such a watch: on a loss it hangs
  up every session that holds owner storage, and it opens no session
  that uses owner storage until the return
  ([session-supervision.md](session-supervision.md) § Session end).
- **Stale handles.** A call on a cap that died with its mount fails;
  std reports it as `ErrorKind::StaleNetworkFileHandle`
  ([`runtime/ruststd/README.md`](../runtime/ruststd/README.md)
  § Namespace capabilities). A page a driver lent a client stays
  mapped and readable, holding the bytes it was lent with, until
  the client unmaps it: memmgr keeps the dead driver's frame while a
  mapping of it remains
  ([`services/memmgr/README.md`](../services/memmgr/README.md)
  § Responsibilities).
- **Lent pages and revocation.** A revoke removes authority, never a
  mapping ([capability-model.md](capability-model.md) § Revocation), so
  no fs driver can take back a page a client maps, and none gives such a
  page to another use. This binds every fs driver, however large its
  cache. A driver therefore lends a read's bytes as a copy, in a page
  charged to the node of the client's session, never in a page of its
  cache. A page a client keeps, by a capability or a mapping, costs that
  client's node alone, whose max bounds how many it keeps: it takes
  nothing from the driver and nothing from another client's reads, so no
  driver asks a client to give one back
  ([`services/fs/docs/fs-driver-protocol.md`](../services/fs/docs/fs-driver-protocol.md)
  § Label 7, § Label 8).
- **Per-cap revocation is not supported.** A terminal mount retains
  the driver's unbadged namespace endpoint and mints a fresh
  attenuated cap per lookup; there is no scheme to invalidate one
  issued node cap without cascading to its siblings. See
  [`services/vfsd/docs/namespace-composition.md`](../services/vfsd/docs/namespace-composition.md)
  §"Revocation".

---

## Data at Rest

Pages written to swap are encrypted and authenticated. memmgr seals each chunk it hands the swap
service with ChaCha20-Poly1305 (`shared/crypto`) under a 256-bit key it draws from `SYS_GETRANDOM`
at start, with a nonce it never repeats within a boot, before the bytes leave its own memory, and
checks the tag of every slot handed back before it decrypts it
([`services/memmgr/docs/memory-pool.md`](../services/memmgr/docs/memory-pool.md#disk-tier) § Disk
tier). The key is held by memmgr only: it is never sent, so the swap service, the block driver and
the disk see ciphertext alone. It lives for one boot, so swap holds nothing a later boot can read,
and a slot's bytes open only as the last seal of the chunk that holds it: bytes changed on disk,
another chunk's bytes, or an older seal fail the tag, and the faulting process is killed rather
than handed them.

The rule covers swap alone. Filesystem contents on the root and data partitions are stored as
written; a block-level encrypting service, key derivation and an unlock flow are not part of the
storage system ([#149](https://github.com/kottlerg/seraph/issues/149) D29,
[#152](https://github.com/kottlerg/seraph/issues/152) D32).

---

## What the Storage System Is Not

To prevent inference of behavior that does not exist:

- **No kernel-side filesystem code.** The kernel has no notion of
  files, directories, mounts, or filesystem labels. It transports
  caps and bytes, nothing more.
- **No ambient mount table.** No `/proc/mounts`, no namespace
  inheritance, no kernel mount-table syscall. Mounts are entries in
  vfsd's synthetic root, reachable only via a held cap on vfsd's
  namespace endpoint.
- **No filesystem labels or filesystem UUIDs as identity.** Partition
  identity is the GPT type GUID plus DPS attribute-bit priority on the
  boot disk, and the GPT unique partition GUID the signed statement names
  on the disk it binds it to. Filesystem-level labels (FAT volume label, ext4
  superblock UUID, etc.) are not consulted by vfsd.
- **No unsigned mount configuration.** The one configuration file is the
  storage statement, signed in the configuration role, which only names
  partitions for roles; there is no `mounts.conf`, no `/etc/fstab`,
  and no kernel command line carrying mount config.
- **No role from a disk's own say-so.** A disk other than the boot disk
  takes no role by its type GUIDs or priority bits, whatever they are;
  only the statement gives it one, and only on the disk it names: a
  partition's unique GUID and type, which any disk can copy, take a named
  role only at the location the statement binds it to. The location is
  where the disk sits, not a property the disk proves: a disk placed at
  that location while the named one is absent takes its roles
  ([threat-model.md](threat-model.md) § Disk Images).
- **No process-global filesystem authority.** A process delivered no
  namespace cap has no filesystem access; `std::fs` returns
  `Unsupported`. There is no fallback to a system identity. See
  [`runtime/ruststd/README.md`](../runtime/ruststd/README.md).

---

## Summarized By

[Architecture Overview](architecture.md), [Boot Media](boot-media.md),
[System Bootstrap](bootstrap.md), [Build System](build-system.md),
[Filesystem Layout](filesystem-layout.md), [Power Management](power-management.md),
[Supervision](supervision.md),
[rootfs/README.md](../rootfs/README.md),
[services/blockd/README.md](../services/blockd/README.md),
[services/drivers/README.md](../services/drivers/README.md),
[services/drivers/virtio/blk/README.md](../services/drivers/virtio/blk/README.md),
[services/fs/README.md](../services/fs/README.md),
[init Bootstrap Stages](../services/init/docs/bootstrap.md),
[services/vfsd/README.md](../services/vfsd/README.md),
[vfsd Service Interface](../services/vfsd/docs/vfs-ipc-interface.md),
[xtask/README.md](../xtask/README.md)
