# Storage

System-scope composition of the Seraph storage stack: how
[`vfsd`](../services/vfsd/README.md),
[filesystem drivers](../services/fs/README.md), and block drivers are linked by capability
delegation and how mounts are established at boot.

---

## Composition Principle

Storage is layers of independent userspace processes linked exclusively by capability delegation:

| Layer | Process | Owns |
|---|---|---|
| Block device | `virtio-blk` (one per virtio-blk device devmgr can give an interrupt: an MSI-X vector, else its wired line, a shared `INTx` line included; vfsd binds every instance) | Hardware MMIO, IRQ, descriptor rings |
| Block layer (design intent; not yet implemented, [#1957](https://github.com/kottlerg/seraph/issues/1957)) | the block-layer service (single instance), and the block servers no device driver is: stacked services, RAM and loop devices (§ Block Layer) | Whole-disk capabilities, partition tables; a stacked service its volume's transform |
| Filesystem | one fs driver per storage unit, which is one mount as built (e.g. `fatfs`) | On-disk format, BPB, FAT chains |
| Namespace | `vfsd` (single instance) | Synthetic root, partition roles, mount tree; GPT discovery until the block layer takes it |

The kernel transports capabilities and bytes; it holds no filesystem state and contains no
filesystem code. All composition is in userspace.

Five system-scope invariants govern the stack:

- **vfsd holds no on-disk storage and is off the I/O path after the walk.** Once a client has
  walked `NS_LOOKUP` into a mounted filesystem, subsequent reads and writes go directly to the
  owning fs driver, and from it directly to the block server of its partition. vfsd is not a
  proxy, and the block layer is none either (§ Block Layer).
- **One fs-driver process per storage unit, one service endpoint per mount.** A storage unit is
  one partition, or a pool of partitions that hold one filesystem together (§ Storage Units and
  the Statement). Storage units separate crash domains: a crash in one cannot corrupt another, so
  the system's data and users' data belong in separate units. `vfsd` spawns every fs driver. As
  built, every unit is one partition mounted once, so there is one driver process per mount; a
  unit of several partitions ([#1958](https://github.com/kottlerg/seraph/issues/1958)) and
  several mounts of one unit, each on an endpoint of its own
  ([#2005](https://github.com/kottlerg/seraph/issues/2005)), are design intent, not yet
  implemented.
- **Block access is partition-scoped at the capability layer.** The block driver serves only
  badged callers: vfsd holds a `blk_labels::MOUNT_AUTHORITY`-badged whole-disk cap minted by
  devmgr for each block driver, and fs drivers hold partition-identity-badged caps the block
  driver mints on `REGISTER_PARTITION`; unbadged callers are rejected. vfsd is the sole holder of
  the whole-disk caps while no service definition seeds `devmgr.class.block`, and no shipped one
  does: devmgr mints one on `QUERY_DEVICE` only for a caller whose SEND is a `block` class SEND,
  which init requests for vfsd and svcmgr publishes seed-only as `devmgr.class.block`. A
  definition that seeds that name gives its service whole-disk authority, `REGISTER_PARTITION`
  included. The whole-disk caps move from vfsd to the block layer (design intent; not yet
  implemented, [#1957](https://github.com/kottlerg/seraph/issues/1957)). Out-of-bounds LBAs are
  rejected by the block driver on every request. See
  [`shared/blk-server/README.md`](../shared/blk-server/README.md).
- **vfsd never parses a filesystem.** It reads no on-disk structure of any filesystem, neither to
  choose a driver nor to learn a volume's state, so every filesystem decoder runs in a process
  that restarts, except the root filesystem's ([supervision.md](supervision.md) § Core Set and
  System Death). Of a disk's blocks vfsd decodes the partition table alone, and none once the
  block layer parses the table (design intent; not yet implemented,
  [#1957](https://github.com/kottlerg/seraph/issues/1957)): vfsd then reads the block layer's
  fixed-size records.
- **System root is delivered, never discovered.** Every process spawned with a namespace receives
  its authority as `ProcessInfo.system_root_cap` installed by
  `procmgr_labels::CONFIGURE_NAMESPACE` on spawn; only init pulls the seed, from vfsd via
  `GET_SYSTEM_ROOT_CAP`. There is no ambient mount table and no global lookup.

The cap-as-namespace principles these invariants rest on are specified in
[`namespace-model.md`](namespace-model.md).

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
        → vfsd queries devmgr's registry → each disk's blk_labels::MOUNT_AUTHORITY-badged SEND_GRANT
          → vfsd issues REGISTER_PARTITION (whole-disk endpoint of the partition's disk only)
            → virtio-blk makes the partition an endpoint and returns a partition-badged SEND_GRANT
              on it, and the grant cap that retires it, in the reply
              → vfsd keeps the grant cap; spawns fs driver; injects the partition cap
                → vfsd sends FS_MOUNT; fs driver reads BPB, replies OK
                  → vfsd captures fs driver's root namespace cap
                    → init pulls system root via GET_SYSTEM_ROOT_CAP
                      → init distributes copies via CONFIGURE_NAMESPACE
```

The swap partition takes a shorter branch from the `REGISTER_PARTITION` step: on each
`GET_SWAP_PARTITION` from the holder of the `vfsd.swap` SEND, vfsd cuts off the grant it made
before (retire it, delete its grant cap), registers the partition again as a new grant, runs no fs
driver on it, and hands the caller the new partition cap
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
can mint a partition binding. vfsd is the only such holder while no
service definition seeds `devmgr.class.block` (§ Composition Principle): devmgr
mints a whole-disk cap on `QUERY_DEVICE` only for a caller
whose SEND is a `block` class SEND, which init requests for
vfsd and svcmgr publishes seed-only as `devmgr.class.block`. The block driver
enforces the LBA bound on every read and write against the caller's
badge. See
[`shared/blk-server/README.md`](../shared/blk-server/README.md).

### The chain with the block layer

Design intent; not yet implemented ([#1957](https://github.com/kottlerg/seraph/issues/1957); the
attach of each member, [#1958](https://github.com/kottlerg/seraph/issues/1958)).

```
devmgr creates a block driver's service endpoint and hands it to the driver at spawn
  → the block layer queries devmgr's registry → each disk's whole-disk SEND_GRANT
    → vfsd asks the block layer for a partition of a disk, read-write or read-only
      → the block layer issues REGISTER_PARTITION on the block server of that disk
        → the server returns the partition cap and the grant cap that retires it
          → the block layer hands both to vfsd and keeps neither
            → vfsd keeps the grant cap; spawns the storage unit's fs driver
              → vfsd attaches each member's partition cap, one request per member
                → vfsd sends FS_MOUNT; the driver replies OK
                  → vfsd captures the mount's root namespace cap
```

From there the chain is the one above. Three rules hold on it:

- vfsd holds no whole-disk capability and issues no `REGISTER_PARTITION`. Its `block` class SEND
  serves three uses: to watch the class, to decline the restart of the root disk's driver, and to
  endow each instance of the block layer.
- Every cut-off is vfsd's alone: it holds the grant cap of every partition any fs driver, stacked
  service or swap service uses, and needs no other process to retire one.
- A stacked service stands between two links. vfsd hands it the partition caps it consumes, as it
  hands an fs driver its members, and registers the volume it presents with the block layer, and
  the chain goes on from that volume as from a disk (§ Block Layer).

---

## Block Layer

Design intent; not yet implemented: the service and the registration of stacked services
([#1957](https://github.com/kottlerg/seraph/issues/1957)), RAM and loop devices
([#1960](https://github.com/kottlerg/seraph/issues/1960)), a stacked test service
([#1965](https://github.com/kottlerg/seraph/issues/1965)) and the health query
([#1976](https://github.com/kottlerg/seraph/issues/1976)). As built, vfsd holds the whole-disk
capabilities, parses the partition tables and registers each partition itself, and every block
server is a `virtio-blk` instance. The contract (§ The Block Contract) and the crate every server of
it uses are built.

The block-layer service registers the system's block devices, holds their whole-disk
capabilities, parses their partition tables, and has the block server of each partition mint the
capability its holder uses.

- **It is on the control path only.** Every transfer, flush and region registration goes from the
  holder to the block server of its range, through a capability that server minted. No request of
  the block contract that moves or persists data passes through the block layer.
- **It keeps nothing a restart loses.** It hands vfsd each partition's capability and grant cap
  and keeps neither. A fresh instance queries the devices from devmgr again, parses the tables
  again, and learns of every block server that devmgr did not bind from vfsd, which started that
  server and holds its endpoint.
- **It is restartable, and vfsd supervises it.** vfsd starts it from the boot bundle for the root
  mount and from its installed path at every later start, as it starts fs drivers (§ First-mount
  structural constraint), and restarts it by revoke and re-resolve within a restart budget. Its
  death ends no transfer and no mount, the root's included: every mount whose driver lives goes on
  serving. Three operations need a partition from it, and so need it alive: `MOUNT`,
  `GET_SWAP_PARTITION`, and the restart of an fs driver. While it restarts, the two requests fail
  with a stated error within a bounded time. The restart of an fs driver waits for the next
  instance, within a bound, and the wait charges nothing to the unit's budget; until it ends, a
  lookup into the unit's mounts is answered `IoError`, as during any restart. When the bound passes,
  or once the block layer's own budget is spent, the restart has failed and the unit is torn down (§
  Failure and Revocation Invariants). A restart of the block layer can work at all because the data
  path bypasses it: the new instance loads its image through the root filesystem, whose transfers
  the dead one never carried.
- **Partition tables are parsed in it, and not in vfsd.** vfsd reads fixed-size partition records
  from it and decides every role over them (§ GPT Role-GUID Discovery). vfsd is a fatal service
  and the block layer is less-trusted to it, so vfsd decodes the records, and bounds its waits,
  under [Supervision](supervision.md) § Fatal Services.
- **It answers for content without interpreting it.** For driver selection it compares a bounded
  window of a partition with the signatures vfsd passes it and answers with a fixed-size record
  (§ Mount Establishment Lifecycle, [#884](https://github.com/kottlerg/seraph/issues/884)). It
  decodes no filesystem.
- **It names each disk by its location** (§ Disk Location), one whole-disk capability per disk,
  several for a driver that serves several disks.

### Block servers

Every process that serves the block contract is a block server: a device driver devmgr binds, a
stacked service, a RAM device or a loop device. All of them serve the same contract (§ The Block
Contract) through one shared, host-tested crate,
[`shared/blk-server`](../shared/blk-server/README.md), that holds the grants, regions, bounds and
outcome-to-reply map, so a holder cannot tell from the contract what serves it. vfsd starts every
block server devmgr does not bind, keeps its endpoint, and registers it with the block layer.

A **stacked service** consumes one or more block capabilities and presents a volume on an
endpoint of its own:

- The volume is no larger than what the service consumes less its own header, and no request on
  the volume reaches a block outside the consumed capabilities.
- It holds the partition capabilities vfsd hands it and no whole-disk capability.
- On a flush it completes its own pending writes, forwards the flush, and replies once the
  forwarded flush has replied. It forwards a forced-unit-access write as one.
- Over a read-only capability it presents a read-only volume.
- Its death is the loss of the block device for every holder above it (§ Failure and Revocation
  Invariants).

A **RAM device** serves zero-filled blocks whose memory is charged to its creator. A **loop
device** serves the bytes of a file its creator named by capability, holds that file authority
and no other, and is read-only when the capability lacks `WRITE`; its durability is that of the
filesystem the file is on.

### Health

The block contract carries a health query, on a capability kind of its own: its holder reads a
disk's health and moves no data, and a holder of a data capability reads none. Each block server
keeps its disks' failed-request counts and latency counters in the shared crate, since no
transfer passes the block layer, and answers them with the device's own health data where the
device has any. A storage monitor service owns the polling and the thresholds; no block server
and no fs driver judges a disk. [#1976](https://github.com/kottlerg/seraph/issues/1976) specifies
the reply, the counters and the monitor.

---

## Partition Tables

A disk's GUID Partition Table is less-trusted input: whoever can write the disk chooses it
([threat-model.md](threat-model.md) § Disk Images). These rules decide which partitions a disk
contributes:

- **A table copy is accepted whole or refused.** A copy is refused when its header's signature,
  size, CRC32 or `MyLBA` does not hold; when the disk's block size is not a power of two from 512
  to 4096 bytes, or the entry size not `128 * 2^n` bytes within one block; when the entry array
  neither starts at LBA 2 or later and ends by `first_usable_lba` nor starts after
  `last_usable_lba` and ends by the header's own LBA; when the header's own LBA lies in
  `first_usable_lba..=last_usable_lba`; when a read of it fails; when the array's CRC32 does not
  hold over exactly the header's entry count; and when the array holds more used entries than
  `MAX_PARTITIONS` (256).
- **An entry whose range is inverted or overflows is no partition.** The copy's other entries
  stand.
- **Partitions lie inside the usable range and are disjoint.** A copy is refused when a used entry
  leaves `first_usable_lba..=last_usable_lba`, or when two used entries share a block, since each
  partition is granted to a holder of its own. The range is the same header's claim, so a partition
  can cover the disk's other copy ([threat-model.md](threat-model.md) § Disk Images).
- **The backup stands in for a refused primary.** The primary is read first, and, only when it is
  refused or cannot be read, the backup at the disk's last LBA, as UEFI 2.10 § 5.3.2 directs.
  Neither copy is ever written.
- **A disk neither of whose copies is accepted contributes no partition.** It stays held.
- **No list is cut short.** The memory of a disk's partition list, at most 16 KiB, is reserved
  before the disk is read, so no role is resolved over a list that a failed allocation shortened.

The decoder is a pure crate, `services/vfsd/gpt`, with a property, a fuzz target and proof
harnesses. It runs in vfsd as built, and moves to the block layer, which alone then parses
partition tables (design intent; not yet implemented,
[#1957](https://github.com/kottlerg/seraph/issues/1957)). A CRC32 detects a corrupt table, not a
writer who recomputes it: these rules bound what a hostile table can do to its reader, and the
role rules of § GPT Role-GUID Discovery bound what it can claim.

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
  reports for a disk, which vfsd logs for each disk it holds after
  `PCI `. A statement that is missing, refused by the verified read, or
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
  priority. vfsd still holds it and parses its GPT, since a partition the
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
- **A pool member takes no role by its type GUID.** A partition belongs to a storage unit of
  several partitions only where a signed line names it (§ Storage Units and the Statement; design
  intent, not yet implemented, [#1958](https://github.com/kottlerg/seraph/issues/1958)).
- **The swap partition is never mounted.** It carries no filesystem: vfsd
  resolves it, by the statement's `swap` line or else on the boot disk by
  the arch-neutral `SERAPH_SWAP` type GUID, on each
  `GET_SWAP_PARTITION` request, not at startup, and hands the swap
  service a raw partition cap on it. A boot with no swap partition boots
  as one with: the request then replies `NO_MOUNT`. The in-tree image
  carries one, the last partition of `disk.img`, or of `disk-data.img`
  in the split layout, where the staged statement names it.
- **Every disk is held.** At startup vfsd sends `QUERY_DEVICE` on the block class SEND
  at instance ordinals 0, 1, …, passing a `WITHDRAWN` one (a disk whose
  driver devmgr withdrew when it died), until another reply is not
  `SUCCESS`, holds the whole-disk cap of every block driver devmgr
  serves with the PCI location devmgr reports for its device
  (`QUERY_DEVICE_LOCATION`), and parses each disk's GPT under the rules of § Partition Tables.
  Before a runtime
  `MOUNT` and each `GET_SWAP_PARTITION` resolve their role, vfsd queries again from
  the first ordinal not yet queried and holds each disk devmgr served
  since, a disk added or inserted again after startup among them, so a
  partition the statement names on such a disk is found. A disk whose
  block driver waits for devmgr to map vfsd's transfer page, or is held
  by a system sleep, is set aside unread and read by a later discovery,
  and startup repeats its own while such a disk may be the boot disk
  ([vfsd README](../services/vfsd/README.md)).
  The partition's `REGISTER_PARTITION` goes to the block driver of the
  disk that holds it, and each mount and hand-out logs that disk's
  location. The block layer takes over the holding and the parsing, and
  vfsd keeps the role rules over its records (design intent; not yet
  implemented, [#1957](https://github.com/kottlerg/seraph/issues/1957)).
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

## Storage Units and the Statement

A **storage unit** is the set of partitions that hold one filesystem together, and what one
fs-driver process serves. It is one partition, or a pool: several partitions whose filesystem
spans them (ZFS). The storage statement, `/system/config/vfsd/storage.conf`, names every unit
other than those the boot disk's type GUIDs give (§ GPT Role-GUID Discovery).

As built, every unit is one partition, a `data` line names one and mounts it, and the statement's
whole format is that of [`shared/storage-statement`](../shared/storage-statement/README.md). What
follows, except the form and meaning of a `data` line, is design intent, not yet implemented: the
`unit` and `mount` lines and the units of several partitions
([#1958](https://github.com/kottlerg/seraph/issues/1958)), datasets and the access word's effect
on a pool ([#2005](https://github.com/kottlerg/seraph/issues/2005)), the `hostid` line
([#2003](https://github.com/kottlerg/seraph/issues/2003)), and the root unit's entry
([#2012](https://github.com/kottlerg/seraph/issues/2012)).

### Lines

```
unit <name> <access> <disk> <GUID> [<disk> <GUID> ...]
mount <path> <unit> [<subpath>] [rights=<rights>]
hostid <8 hex digits>
```

- **`unit`** names a unit's member partitions, each by the disk it must be on and its unique
  partition GUID, as a `data` line names its one. The access word is `rw` or `ro` and is never
  left out. Under `ro` every member's capability is a read-only grant, which the block server
  enforces (§ The Block Contract), so nothing writes the medium, the unit's own driver included.
  A member's type GUID is not one that gives another role: an architecture's root, the EFI System
  Partition or `SERAPH_SWAP`.
- **`mount`** names what mounts where: a mount path, a unit, and a subpath the unit's driver
  interprets (a dataset, for ZFS). vfsd hands the subpath to the driver and gives it no meaning.
  `rights` is the mount's ceiling (§ Mount Policy), a `+`-joined list of the rights names that a
  service definition's `namespace = subtree:` takes ([Service
  Definitions](../services/svcmgr/docs/service-definitions.md)). A subpath holds no `=`, so the
  two optional fields cannot be confused. The path obeys the rules of a `data` line's path.
- **`data`** stays as it is, and reads as a one-member `rw` unit mounted whole at its path, with
  no ceiling.
- **`hostid`**, at most one, carries the installation's host identifier, a random non-zero 32-bit
  value made with the image or the installation. vfsd hands it to each driver it starts. A pool's
  driver records it in a pool it writes and compares it with the owner an imported pool records.

Lines stand in any order, and the statement is accepted whole or not at all. Beside the refusals
the format has, these refuse it: a unit with no member, a unit named twice, a partition named
twice on any lines, a `mount` line whose unit no line names, one unit and subpath mounted twice,
a mount path named twice over the `data` and `mount` lines together, an empty rights list, and a
`hostid` of zero. A unit no `mount` line names starts no driver.

What one machine adds to its image's statement goes in a statement of the machine's own,
`/data/machine/boot/storage.conf`, signed on the machine and of the same form (design intent; not
yet implemented, [#1416](https://github.com/kottlerg/seraph/issues/1416);
[signing.md](signing.md) § Configuration).

One membership serves every dataset of a pool, so no two lines can disagree on it, and the form
names no filesystem ([driver-binding.md](driver-binding.md) § Principle). A member list on each
`data` line would repeat a pool's members for each of its datasets, and units implied by equal
member lists would turn a mistyped GUID into a second unit.

### Membership

- **The statement alone gives membership.** vfsd attaches the partitions a unit's line names and
  no other. A partition whose on-disk labels claim membership of a pool is a member of nothing
  until a signed line names it.
- **The driver cross-checks and never searches.** A pool's driver reads the labels of the members
  attached to it and refuses a member the others disagree with. When a member is missing it
  refuses the mount, or, where the pool's redundancy allows, opens the pool without the member
  ([#2009](https://github.com/kottlerg/seraph/issues/2009)). It names no other partition to vfsd,
  and vfsd offers none.
- **One driver serves a partition.** A partition one unit holds is refused to every other unit
  and role, as built for a mount's partition.
- **Write access is the statement's to give.** A pool is imported read-write only where its unit
  says `rw` and the driver can write every feature the pool uses. Any other import is read-only,
  with no allocation and no replay of its intent log.

### The root unit

A root unit of one partition resolves on the boot disk by its type GUID, as built. A root unit of
several partitions takes its membership from a signed configuration entry of the boot bundle
under `/system/config/`, which the bootloader verifies as it does the bundle's other
configuration ([boot-media.md](boot-media.md) § Constraints on Later Work), since the statement
is on the root itself. The entry names its members as a `unit` line does, and each carries the
architecture's root type GUID. When the bundle carries the entry, the root is that unit or the
root does not mount: no partition takes the root role by type GUID and priority.

The pool's own labels are not an alternative. They are a disk's own say-so, and the newest valid
pool state wins among them, so whoever can write one member could choose the root. A root unit of
one partition alone would rule out a redundant root. The cost of the entry is that a change of
the root's members recomposes the bundle.

The entry names the disks of one machine. Who signs it for a pool made on that machine, which no
distributor can sign for, is open: [#2012](https://github.com/kottlerg/seraph/issues/2012) and
[#1416](https://github.com/kottlerg/seraph/issues/1416), the machine's local signer, settle it.

---

## Disk Location

A disk's location names where the disk sits, and is how the statement, vfsd and the logs name it.
It proves nothing about the disk (§ What the Storage System Is Not).

As built, a location is the PCI address of the disk's controller, `pci:SSSS:BB:DD.F`, and every
block driver serves one disk. The driver of a controller that serves several disks needs a finer
fact (design intent; not yet implemented,
[#1957](https://github.com/kottlerg/seraph/issues/1957), and the drivers named below): a
**sub-location**, written after the address and a `/`, that names the disk among those one driver
serves. The block contract carries it already: `BLK_GET_DISK` answers a disk's sub-location
([`shared/blk-server/README.md`](../shared/blk-server/README.md) § Label 13), and
`ipc::blk_location` reads and writes its text.

| Controller | Sub-location | Names | Driver |
|---|---|---|---|
| NVMe | `ns:<namespace ID>` | The namespace | [#1974](https://github.com/kottlerg/seraph/issues/1974) |
| SCSI | `scsi:<target>:<LUN>` | The logical unit of a target | [#1973](https://github.com/kottlerg/seraph/issues/1973) |
| AHCI | `ahci:<port>` | The port | [#1975](https://github.com/kottlerg/seraph/issues/1975) |
| USB | `usb:<port>.<port>...:<LUN>` | The ports from the root hub to the device, and its logical unit | [#1987](https://github.com/kottlerg/seraph/issues/1987) |

- A disk whose driver serves one disk has no sub-location, and a line that writes one for it
  names no disk.
- A sub-location is compared whole, with its kind, so a line written for one kind of controller
  never names a disk of another kind placed at the same address.
- Every line that names a disk takes the sub-location. `boot` takes none: it is one disk already.
- A driver that serves several disks offers each as a disk of its own, with its own whole-disk
  capability and its sub-location, through `BLK_GET_DISK`.
- The boot disk stays the one disk, among those beneath the controller the bootloader reported,
  that carries the boot ESP's descriptor
  ([#1978](https://github.com/kottlerg/seraph/issues/1978)).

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

**vfsd** parses every held disk's GPT once at startup, identifies the
boot disk among them, then self-mounts the root partition: it resolves
the arch root GUID on the boot disk's parsed table, registers the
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

### Driver selection and attach

As built, vfsd starts `fatfs` for every mount, and the driver's partition capability arrives in
its bootstrap round. The rest of this subsection is design intent, not yet implemented.

- **A driver is selected by its own declaration**
  ([#884](https://github.com/kottlerg/seraph/issues/884)). Each fs driver declares, in the note
  that carries a device driver's declaration ([driver-binding.md](driver-binding.md) § Driver
  Declarations), the content signatures of what it mounts, each optionally narrowed by a
  partition type GUID. vfsd passes the signatures to the block layer, which compares them with
  the partition (§ Block Layer). A partition no declaration matches, and one that the
  declarations of two drivers match, is logged and not mounted. vfsd names no fs driver. The
  members of a unit are matched one by one, and all must select one driver.
- **A filesystem that has a checker is checked before its driver starts** (§ Consistency Checking
  and Health, [#1961](https://github.com/kottlerg/seraph/issues/1961)).
- **Members are attached one at a time**
  ([#1958](https://github.com/kottlerg/seraph/issues/1958)). The bootstrap round carries the
  service endpoint alone. vfsd then sends one attach request per member, in the order of the
  unit's line, each carrying one partition capability, and after them `FS_MOUNT`, which names how
  many it attached. A driver refuses a member count it does not serve. A restart attaches every
  member again in the same order.
- **Each mount of a unit has its own `FS_MOUNT`**
  ([#2005](https://github.com/kottlerg/seraph/issues/2005)), which carries the subpath, and its
  own service endpoint. Revoking one mount's endpoint ends that mount and no other.

### First-mount structural constraint

The first fatfs process is spawned from the boot-module cap, not via
the namespace. `/system/services/fs/fatfs` is unreachable until root mounts, so the
fatfs that brings root online cannot be spawned from disk —
chicken-and-egg. Every subsequent mount's fs-driver spawn walks vfsd's own
held system-root cap to `/system/services/fs/fatfs` and passes the resulting file cap
to procmgr via `CREATE_FROM_FILE`. The first-mount path is permanent
by structure. The boot bundle names the root filesystem's driver, `fatfs` as built
([boot-media.md](boot-media.md) § Constraints on Later Work). See
[`services/vfsd/docs/namespace-composition.md`](../services/vfsd/docs/namespace-composition.md)
§ Two endpoints, one process.

---

## Mount Policy

Who decides that a filesystem is mounted, and what its clients may do in it:

| Class | What it is | Decided by |
|---|---|---|
| System mounts | The root and `/esp` on the boot disk, the boot disk's `/data/owners`, and what the statement names | The boot disk's type GUIDs and the signed statement, at boot |
| Removable media (design intent; not yet implemented) | A disk that arrives in a running system and that no signed line names | Open: [#1988](https://github.com/kottlerg/seraph/issues/1988) decides who mounts one, at which path, under which ceiling and with which authority |
| Foreign media (design intent; not yet implemented) | The volume of a loop device; a pool another system made | The holder of the right to make the device ([#1960](https://github.com/kottlerg/seraph/issues/1960)); the pool's `unit` line ([#2005](https://github.com/kottlerg/seraph/issues/2005)) |

- **A medium takes no role and no path of its own accord.** Labels and properties on it ask for
  nothing, and its type GUIDs give a role on the boot disk alone.
- **A mount has one ceiling, set by policy and by nothing on the medium it mounts** (design intent;
  not yet implemented, [#1958](https://github.com/kottlerg/seraph/issues/1958)). The ceiling is a
  set of namespace rights. Every capability vfsd mints on the mount's root, a session's included,
  carries at most the ceiling, so each lookup beneath it narrows from there
  ([namespace-model.md](namespace-model.md) § Per-Entry Rights and Visibility). On-disk attributes
  and properties narrow further beneath it and widen nothing.
- **A system mount's ceiling is the `rights` of its signed line** (design intent; not yet
  implemented, [#1958](https://github.com/kottlerg/seraph/issues/1958)), and every right when the
  line gives none or the mount has no line. The protected paths are applied beside it, and no
  ceiling opens one (§ Protected Paths). A ceiling fixed per class in vfsd could not mount one
  data volume read-only by policy, and one taken from a property of the medium would let the
  medium decide.

The ceiling and the unit's access word bound different parties (design intent; not yet implemented,
[#1958](https://github.com/kottlerg/seraph/issues/1958)). The ceiling bounds the clients of one
mount, and two mounts of one unit may differ. The access word bounds the driver, which a ceiling
does not: a driver may write on its own account, to replay a log or record an access time. The root
capability of a mount of an `ro` unit carries neither `WRITE` nor `MUTATE_DIR`.

Both hold only while the statement is read. A writer of the root disk can delete or corrupt the
statement and cannot forge one. The roles it gave to other disks are then not taken, but the boot
disk's own data partition mounts by its type GUID, read-write and with no ceiling, whatever the
statement said of it ([threat-model.md](threat-model.md) § Disk Images, Gaps).
[#2895](https://github.com/kottlerg/seraph/issues/2895) makes a missing or refused statement fail
closed, or records why the gap stays.

---

## The fs-Driver Contract

Every fs driver is a namespace server that vfsd starts, and serves one storage unit:

- **It serves the namespace protocol and the `FS_*` labels**
  ([services/fs/docs/fs-driver-protocol.md](../services/fs/docs/fs-driver-protocol.md)), lends a
  read's bytes as a copy, makes what a request wrote durable before it reports success, on a device
  that serves the flush, and exits when its block device is taken from it (§ Failure and Revocation
  Invariants).
- **It declares what it mounts, and takes its members one at a time** (§ Driver selection and
  attach; design intent, not yet implemented,
  [#884](https://github.com/kottlerg/seraph/issues/884),
  [#1958](https://github.com/kottlerg/seraph/issues/1958)).
- **Its block authority is its unit's.** The partitions of its unit are the only block
  capabilities it holds, and it reaches no device and no other unit.
- **A driver that can serve the root follows the four rules of a fatal service** for its decoders,
  waits, per-client resources and replies, since its death is system death
  ([supervision.md](supervision.md) § Filesystem Drivers That Can Serve the Root, which states how
  each rule applies and the review that can drop the proof requirement for these drivers'
  decoders). fatfs is the one such driver today. [threat-model.md](threat-model.md) § Disk Images
  lists the code that meets each rule and the rules fatfs does not meet yet.

Every filesystem that the system writes also owes the following. They are design intent, and no
filesystem meets all of them yet; the Issues that build a filesystem's driver carry them for it,
those of exFAT ([#1971](https://github.com/kottlerg/seraph/issues/1971)), ext4
([#1992](https://github.com/kottlerg/seraph/issues/1992)) and ZFS
([#2005](https://github.com/kottlerg/seraph/issues/2005)) among them:

- a consistency checker ([#1961](https://github.com/kottlerg/seraph/issues/1961)), or a scrub where
  the format checksums every block ([#2006](https://github.com/kottlerg/seraph/issues/2006));
- a property, a fuzz target and proofs on every decoder of on-disk bytes, as FAT has
  ([threat-model.md](threat-model.md) § Disk Images);
- a documented account of what a crash at each point of a write leaves, as FAT has ([Crash
  Safety](../services/fs/fat/docs/crash-safety.md));
- a test that what one boot wrote survives into the next
  ([#86](https://github.com/kottlerg/seraph/issues/86));
- the host's own tools for the format as an independent oracle in CI, over the images a run leaves
  ([#1961](https://github.com/kottlerg/seraph/issues/1961)).

---

## The Block Contract

The contract between a block server and the holders of its capabilities, the fs drivers and the
swap service among them. As built, the block driver is the only block server. The contract has five
elements:

- **Two tiers of cap.** Whole-disk `blk_labels::MOUNT_AUTHORITY`-badged on the
  driver's service endpoint (vfsd; § Composition Principle) versus
  per-partition badged, each partition grant on an endpoint of its own (fs
  drivers); unbadged callers are rejected. The block driver distinguishes by the
  kernel-supplied caller badge, serves its service endpoint first, and gives
  each partition's holder one request in turn, so no holder's backlog delays
  vfsd or another holder.
- **Partition-scoped LBA.** Reads and writes carry an LBA relative
  to the caller badge's partition base. The block driver enforces
  the bound on every request.
- **Registered DMA regions.** Every read and write moves through a
  region: a partition or whole-disk holder registers a Memory cap as a
  region (`BLK_REGISTER_REGION`), as fatfs, swapd, and vfsd's GPT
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
  partition or whole-disk cap, replies once every write the server had completed before it took the
  request up is durable. It orders nothing else: a write still in flight may or may not be covered,
  so a holder that needs an order waits for its writes, flushes, and only then sends the next ones.
  It covers the whole disk, so one partition's flush also makes its neighbours' writes durable,
  which costs time and discloses nothing. A write with `WRITE_FUA` is durable before its reply,
  and says nothing of any other write. A disk that can promise neither refuses both, and the client
  decides whether to serve on.
- **Read-only grant.** `REGISTER_PARTITION` fixes what the grant may do for its life, and no
  holder can widen it. No cap of a read-only grant writes a block or flushes the disk. vfsd
  registers every partition read-write.

A stacked service, a RAM device and a loop device serve every element as a device driver does
(§ Block Layer; design intent, not yet implemented,
[#1957](https://github.com/kottlerg/seraph/issues/1957),
[#1960](https://github.com/kottlerg/seraph/issues/1960)).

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

## Consistency Checking and Health

Design intent; not yet implemented ([#1961](https://github.com/kottlerg/seraph/issues/1961); the
checkers of single filesystems have Issues of their own). As built, no volume is checked before
it mounts, `fatfs` keeps no dirty flag, and the host checks only the images it packs.

- **A checker is one crate per filesystem, used three ways**: by xtask on the host, over the
  images a run leaves, beside the host's own tool; by a checker program in the system, before a
  mount; and as the oracle of fuzz targets that drive a driver's own logic over a corrupt volume.
  The three cannot then disagree on what consistent means.
- **The check comes before the driver, and cannot write.** vfsd starts the filesystem's checker
  with a read-only grant of the partition (§ The Block Contract), waits for its verdict within a
  bound, and only then starts the driver.
- **The checker reads the dirty state.** It is started for every mount of a filesystem that has
  one, and answers at once for a volume whose own flag says it was closed cleanly. vfsd never
  reads the flag, which is a structure of the filesystem (§ Composition Principle).
- **A volume that fails its check mounts read-only.** So does one whose checker dies or misses
  its bound. The driver receives a read-only grant, the mount's root capability carries neither
  `WRITE` nor `MUTATE_DIR`, and vfsd logs the verdict. The root takes the same path: the system
  boots on a read-only root rather than halting.
- **A checker reports and repairs nothing.** Repair is decided per filesystem once its checker
  has been proven against the host's tools.
- **Each driver keeps its volume's dirty flag**: set before the first write after a mount, and
  cleared at a clean unmount once a flush has made every write durable.
- **ZFS has a scrub and no checker** ([#2006](https://github.com/kottlerg/seraph/issues/2006)):
  every block it reads is checksummed.

The health of a device is a separate question from the consistency of a volume. The block
contract's health query answers it, and the storage monitor service alone judges it (§ Block
Layer, Health; [#1976](https://github.com/kottlerg/seraph/issues/1976)).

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
  and reach the new driver. Restarts are bounded by a budget per storage unit, one mount as built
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
- **Units of several partitions or mounts** (design intent; not yet implemented,
  [#1958](https://github.com/kottlerg/seraph/issues/1958),
  [#2005](https://github.com/kottlerg/seraph/issues/2005)). Restart, its budget and teardown are
  per storage unit, and the bullets above hold for every mount and member of the unit together. A
  driver's death revokes the endpoint of every mount of the unit and retires every member's
  grant, and a restart registers and attaches every member again. The loss of any member's disk
  tears the whole unit down, as a forced unmount, until degraded operation is defined for pools
  with redundancy ([#2009](https://github.com/kottlerg/seraph/issues/2009)).
- **A stacked service's death** (design intent; not yet implemented,
  [#1957](https://github.com/kottlerg/seraph/issues/1957)) is the loss of the block device for
  every holder above it, and is handled as that loss is.
- **The block layer's death** (design intent; not yet implemented,
  [#1957](https://github.com/kottlerg/seraph/issues/1957)) ends no transfer and no mount. An fs
  driver that dies while the block layer is down restarts once it is back, within a bound (§ Block
  Layer).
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

## Rights Metadata

Design intent; not yet implemented. [#1996](https://github.com/kottlerg/seraph/issues/1996)
decides the attribute schema: the names on disk, the encoding, and the form of the write
authority. As built, no fs driver reads rights from a medium.

- **`seraph.*` attributes are the durable record of rights policy** on a filesystem that has
  extended attributes. `user.*` is the applications'. No other attribute namespace carries
  policy.
- **Capabilities are never persisted.** A trusted component derives them again at each mount or
  login, from the attributes and the built-in policy.
- **An attribute only restricts.** `seraph.max_rights` and `seraph.visible_requires` are the
  persistent form of an entry's two masks, and enter the rule every lookup follows,
  `parent_rights ∩ entry.max_rights ∩ requested` ([namespace-model.md](namespace-model.md) §
  Per-Entry Rights and Visibility). `seraph.owner_identity` may hide an entry from other
  principals of the same mount. None raises a right above the mount's ceiling, on any mount, and
  none confers authority outside its mount.
- **Writing a `seraph.*` attribute needs a capability of its own**, which only the trusted
  component, or tooling that acts for it, holds. `WRITE` on the file does not suffice.
- **On-disk uid, gid, mode and ACLs are presentation.** They are read and exposed to
  compatibility tooling, and no access decision uses them.
- **A filesystem without extended attributes is supported, degraded.** On FAT and exFAT the
  rights come from the built-in policy and the mount's ceiling. FAT's read-only attribute is its
  one analogue of `seraph.max_rights` ([#84](https://github.com/kottlerg/seraph/issues/84)).

---

## Protected Paths

Design intent; not yet implemented ([#1997](https://github.com/kottlerg/seraph/issues/1997)).

Some paths of the system tree are closed to every holder but those designated, whatever the
medium says. vfsd carries a table of them, compiled in. Each entry names a path and a rights bit
of its own, and sets the path's `visible_requires` to that bit, so that only a capability
carrying the bit sees the path. The first entry is `/system/services`.

- **The table takes precedence over every attribute and every mount's ceiling.** The effective
  rights on an entry are the intersection of the built-in policy, the attribute rights and the
  held capability, so an attribute can narrow a protected path further and never open it.
- **Hidden is indistinguishable from absent.** A lookup without the bit is answered `NotFound`,
  and a listing leaves the entry out with no gap in its indices.
- **Every path to an entry passes the check.** vfsd hands out no capability of an fs driver's to
  a directory above a protected entry, since a walk from it would reach the entry with no check
  of vfsd's.
- **The bit gates sight and nothing else.** Its holders gain no right on what the entry leads to,
  and the bit of one entry reveals no other.

---

## Encryption Placement

Where data is encrypted, and by which process. As built, swap alone is encrypted; filesystem
contents on the root and data partitions are stored as written.

### Swap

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

### Volumes

Design intent; not yet implemented ([#1999](https://github.com/kottlerg/seraph/issues/1999), the
encrypting service; [#2000](https://github.com/kottlerg/seraph/issues/2000), unlocking a data
volume).

- **The system's confidentiality layer is a block-level stacked service** (§ Block Layer),
  beneath the filesystem and the same for every filesystem. The fs driver above it and the block
  server below it are unchanged, neither holds a key, and the server below sees ciphertext alone.
- **The cipher is open.** It is AES-256-XTS alone if
  [#2556](https://github.com/kottlerg/seraph/issues/2556) makes hardware AES a requirement of
  both architectures. Otherwise it is Adiantum, which is fast and constant-time without such
  hardware, with AES-XTS where the hardware is present. Neither authenticates, so this layer does
  not detect a writer of the disk who corrupts an encrypted volume.
- **A header precedes the volume** and holds the volume key, wrapped in key slots. A passphrase
  opens a slot through Argon2id. A recovery key is a random symmetric key with a slot of its own,
  so no step of the mechanism uses a public key.
- **The statement says that a volume is encrypted**, never its type GUID or its bytes, so a
  plaintext filesystem put in the place of an encrypted volume is not mounted. Until the volume
  is unlocked its path is locked: a lookup into it fails and does not fall through to the root
  filesystem.
- **ZFS's native encryption is in addition**
  ([#2013](https://github.com/kottlerg/seraph/issues/2013)), for the datasets of single owners
  and for pools exchanged with other systems. It authenticates, and it leaves dataset names,
  properties and sizes in plaintext, so it does not replace the block layer's.
- **The null-cipher service is a test fixture**
  ([#1965](https://github.com/kottlerg/seraph/issues/1965)), in no image profile.

Two further uses of the mechanism are designed elsewhere: a volume per user unlocked at login
([#152](https://github.com/kottlerg/seraph/issues/152)), and a root volume unlocked at boot
([#686](https://github.com/kottlerg/seraph/issues/686); [boot-media.md](boot-media.md) §
Constraints on Later Work).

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
  partitions for roles, and for storage units and their mounts (design intent; § Storage Units and
  the Statement); there is no `mounts.conf`, no `/etc/fstab`,
  and no kernel command line carrying mount config.
- **No role from a disk's own say-so.** A disk other than the boot disk
  takes no role by its type GUIDs or priority bits, whatever they are;
  only the statement gives it one, and only on the disk it names: a
  partition's unique GUID and type, which any disk can copy, take a named
  role only at the location the statement binds it to. The location is
  where the disk sits, not a property the disk proves: a disk placed at
  that location while the named one is absent takes its roles
  ([threat-model.md](threat-model.md) § Disk Images).
- **No mount configuration on a medium.** No property of a filesystem names a mount path, asks to
  be mounted, or selects what boots. A ZFS dataset's `mountpoint` and `canmount` and a pool's
  `bootfs` are presentation at most (design intent; no ZFS driver exists,
  [#2005](https://github.com/kottlerg/seraph/issues/2005)): a dataset mounts where signed
  configuration says or not at all.
- **No pool assembly from a label scan.** No process looks through the disks for partitions that
  claim to belong together (§ Storage Units and the Statement, Membership).
- **No volume management outside a filesystem.** No layer builds a mirror, a stripe or a logical
  volume from partitions. Redundancy is a pool's, inside its fs driver (design intent; not yet
  implemented, [#2009](https://github.com/kottlerg/seraph/issues/2009)).
- **No access control from on-disk ownership.** No uid, gid, mode or ACL decides an access (§
  Rights Metadata).
- **No persisted capabilities.** Nothing on a medium is, or names, a capability.
- **No snapshot in the namespace.** No path of a mount leads to an older state of it. Access to a
  snapshot is a capability of its own (design intent; not yet implemented,
  [#2010](https://github.com/kottlerg/seraph/issues/2010)).
- **No process-global filesystem authority.** A process delivered no
  namespace cap has no filesystem access; `std::fs` returns
  `Unsupported`. There is no fallback to a system identity. See
  [`runtime/ruststd/README.md`](../runtime/ruststd/README.md).

---

## Summarized By

[Architecture Overview](architecture.md), [Boot Media](boot-media.md),
[System Bootstrap](bootstrap.md), [Build System](build-system.md),
[Filesystem Layout](filesystem-layout.md), [Namespace Model](namespace-model.md),
[Power Management](power-management.md), [Supervision](supervision.md),
[Threat Model](threat-model.md),
[rootfs/README.md](../rootfs/README.md),
[services/drivers/README.md](../services/drivers/README.md),
[services/drivers/virtio/blk/README.md](../services/drivers/virtio/blk/README.md),
[services/fs/README.md](../services/fs/README.md),
[init Bootstrap Stages](../services/init/docs/bootstrap.md),
[memmgr Memory Pool](../services/memmgr/docs/memory-pool.md),
[services/swapd/README.md](../services/swapd/README.md),
[services/vfsd/README.md](../services/vfsd/README.md),
[vfsd Service Interface](../services/vfsd/docs/vfs-ipc-interface.md),
[xtask/README.md](../xtask/README.md)
