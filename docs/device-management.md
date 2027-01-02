# Device Management

Device management is a userspace concern. The kernel mints initial capabilities from
boot-provided resource descriptors and enforces hardware access control. All
enumeration, binding, and policy live in `devmgr`.

---

## Boot-Provided Resource Descriptors

The kernel consumes `BootInfo.mmio_apertures` during Phase 7 of
initialization and mints one `Mmio` capability per entry its Phase 6 validates; on RISC-V it
mints one more for the console UART range `BootInfo.kernel_mmio` names, which may also lie
inside an aperture.
These apertures, the arch-specific `BootInfo.kernel_mmio`, and the framebuffer description
are the only device descriptors the bootloader produces. Device-level firmware parsing
(enumerating devices from ACPI / DTB) is a userspace concern, and the kernel contains no
parser.

The kernel mints these capabilities in
[`core/kernel/docs/initialization.md`](../core/kernel/docs/initialization.md) § Phase 7:
Capability System; the full set it mints is listed in
[`docs/capability-model.md`](capability-model.md) § Initial Capability Distribution; the
bootloader's descriptor production is specified in
[`core/boot/docs/firmware-parsing.md`](../core/boot/docs/firmware-parsing.md).

See [`abi/boot-protocol/src/lib.rs`](../abi/boot-protocol/src/lib.rs) for
the `MmioAperture`, `MmioApertureSlice`, and `KernelMmio` type
definitions.

---

## Raw Firmware Passthrough

The `acpi_rsdp` and `device_tree` fields in `BootInfo` are passed through
to userspace as opaque physical addresses. Device-level discovery —
resolving which aperture covers which device, which GSI goes to which
pin, the PCI bus topology — happens in userspace by re-walking ACPI and
DTB from these passthrough addresses.

The kernel parses neither table: it reads only the DTB header's magic and `totalsize` (to
size the blob's cap and keep its pages out of the buddy pool) and mints read-only Memory
caps over the RSDP page, the DTB blob, and each `AcpiReclaimable` region, which init
forwards to devmgr.

---

## devmgr: Userspace Device Manager

`devmgr` is a privileged userspace process launched during bootstrap (started by init
via procmgr). It is the single point responsible for platform enumeration and driver
binding in a running system.

### What devmgr receives from init

devmgr receives from init a platform capability set sufficient for
enumeration and per-driver delegation (MMIO apertures, firmware-table
Memory caps, the IRQ range, and a full-rights derivation of the root `IoPort` on x86-64 or an
`SbiControl` derivation narrowed to Reset and Suspend on RISC-V, the roots staying with init); its
SchedControl band arrives from procmgr via `ProcessInfo`.
Init exits after bootstrap; devmgr is `restart = never`, `critical = yes`,
so its death triggers a graceful shutdown rather than re-delegation. The
per-round list of what init delivers is specified in
[`services/devmgr/docs/responsibilities.md`](../services/devmgr/docs/responsibilities.md)
§ Capabilities Received; init's side of the transfer is summarized in
[`services/init/docs/bootstrap.md`](../services/init/docs/bootstrap.md) §
Per-stage authority transfers.

### What devmgr does

devmgr's per-responsibility specification — firmware-table parsing,
PCI enumeration, driver binding, device-registry IPC, and hotplug —
is in [`services/devmgr/docs/responsibilities.md`](../services/devmgr/docs/responsibilities.md)
§ Responsibilities. This document covers only the system-scope
boundary devmgr sits inside.

### Security boundary

devmgr's hardware, platform, and scheduling authority is only what it receives at bootstrap
(the platform set init delegates, plus the SchedControl band procmgr delivers in its
`ProcessInfo`) and the `/system/services/drivers/` cap svcmgr sends after handover (see Driver
binary sources). Its authority is not re-delegable after bootstrap: init exits, and svcmgr
treats devmgr as `restart = never`, `critical = yes`, so devmgr's death triggers a graceful
shutdown.

---

## DMA Safety Model

DMA access in Seraph operates in one of two modes, distinguished by whether an
IOMMU is present and whether it has been programmed, at devmgr's direction, to scope DMA for a
given device:

**IOMMU-isolated (safe):** When an IOMMU is present and has been configured for
the target device, DMA transactions initiated by that device are
confined by the IOMMU's translation tables to the physical frames devmgr has
explicitly mapped. A driver cannot DMA outside its authorised regions even if
its process is compromised. This is the expected mode on modern x86-64
hardware and on RISC-V platforms that implement the IOMMU extension.

**DMA-unsafe:** When no IOMMU is present, or when devmgr chooses not to have
an available IOMMU configured for a device, unconfined DMA is physically
possible. A driver may still be authorised by devmgr to DMA in this mode,
but no hardware enforcement constrains the device; a compromised driver
can reach any physical address the device can address.

devmgr is responsible for detecting the platform IOMMU situation and deciding per-device policy;
the IOMMU itself is programmed by a separate IOMMU driver devmgr directs (§ IOMMU Discovery and
Programming). The IOMMU is preferred but not required
([platform-requirements.md](platform-requirements.md#iommu-and-dma-confinement)), unless the
system's signed boot-time policy requires it (§ Required DMA Confinement): under the default
policy, when none is present, or the one present cannot be programmed, devmgr logs once that DMA
runs unconfined and spawns every DMA-capable driver in the DMA-unsafe mode, refusing and
restricting none. devmgr
programs VT-d on x86-64 through the `iommu-vtd` driver and the RISC-V IOMMU on riscv64 through the
`iommu-riscv` driver; every device a remapping unit translates runs IOMMU-isolated, and a device
no unit translates runs DMA-unsafe.

In either mode a block device reaches its driver's own rings and buffers, mapped at setup, and
each buffer a client registered with the block driver, from its registration until the driver
signals the client that the device's access was withdrawn, after the unregistration; no buffer is
mapped for the duration of one request (§ DMA Authorisation). The driver answers a registration
and an unregistration before devmgr has made or withdrawn the mapping, and serves nothing on a
region in between. Until the mapping is withdrawn devmgr keeps the frames out of memmgr's pool, and
when devmgr did not withdraw it, the driver signals that, since the device may still reach the
frames ([shared/blk-server/README.md](../shared/blk-server/README.md) § Label 6 and § Label 9).

The kernel is agnostic to DMA mode: it does not read or write IOMMU
registers, does not track per-device DMA state, and does not return a
DMA-safety verdict.

### Required DMA Confinement

The boot-time policy's `dma-confinement` setting ([signing.md](signing.md#configuration)
§ Configuration; its format in [`shared/boot-policy`](../shared/boot-policy/README.md)) is
`opportunistic`, the default and the behaviour above, or `required`. devmgr reads it from the
policy boot module init forwards, before it starts the IOMMU driver or any other driver, and logs
it (`boot policy: dma-confinement = <value>`); no policy module, or one that does not parse, reads
as `required`.

Under `required`, devmgr gives a DMA-capable device its DMA grant, and so starts its driver, only
when a remapping unit confines the device in a domain of its own (`firmware::dma::admits`, applied
where every DMA grant is made). It refuses every other DMA-capable device with a console line
naming the driver, the device's segment, bus, device and function, and the setting, and starts no
driver for it. Each way a device can be left unconfined ends in that refusal: no IOMMU found, no
IOMMU driver module, no unit that can be programmed, an IOMMU driver not ready within the settle
bound or dead before its ready report (each logged once, saying that no DMA-capable device is given
a driver), and a device no unit translates. A device whose unit is not programmed, and every
confined device once the IOMMU driver has failed closed (§ IOMMU Driver Restart), are refused under
either setting. No device is given unconfined DMA under `required`; a device that takes no DMA is
bound as before.

The machine does not boot when a device the boot needs is refused: with the root disk's controller
refused, vfsd cannot mount the root filesystem and init halts, after devmgr's line naming the device
and the setting. Such a machine is recovered in either of two ways: give it an IOMMU that confines
the device (enable VT-d or the RISC-V IOMMU in firmware, or restore the firmware's DMAR or RIMT),
or boot it from a bundle whose policy sets `dma-confinement = opportunistic`, signed in the
configuration role by a key the machine's trust store trusts for it.

### DMA-Safe Teardown

A device can keep writing the frames its driver posted to it after the driver is gone, until the
device is stopped, and with no IOMMU confining the device to those frames the writes land on
whatever owns them next. A DMA-capable driver's frames therefore return to
memmgr's free pool only after its device's DMA is confirmed stopped, whether the driver died on
its own or devmgr withdrew it:

1. **Driver stopped.** devmgr destroys the driver (`DESTROY_PROCESS`), and procmgr replies once no
   thread of it runs or will run again, so a driver withdrawn while it runs loses its device only
   after its last instruction and ends without a fault. Its frames stay held (step 4).
2. **Bus mastering off.** devmgr clears the function's Bus Master Enable (bit 2 of the Command
   register) through a configuration-page capability it keeps and never delegates, and reads the
   register back. While the bit is clear the function issues no memory or I/O request of its own, so
   it performs no DMA and signals no MSI (PCI Local Bus Specification r3.0 § 6.2.2; PCI Express Base
   Specification r4.0 § 7.5.1.1.3). The driver holds no configuration-space capability, so nothing
   it passed on can set the bit again, and devmgr needs no cooperation of the driver. The read-back
   is also what confirms the DMA already issued has landed. On PCI Express a Completion does not
   pass a Posted Request in the same direction unless its Relaxed Ordering or ID-Based Ordering
   attribute lets it, and neither does here: a Configuration Request carries neither attribute (PCI
   Express Base Specification r4.0 § 2.2.7), its Completion copies its Request's attributes (§
   2.2.9), and ID-Based Ordering would let it pass only a Posted Request of another Requester, while
   the function's own writes carry its ID (§ 2.4.1). So the read-back's Completion reaches the
   processor only after every memory write the function posted before it. Conventional PCI orders a
   read's completion behind earlier posted writes the same way (PCI Local Bus Specification r3.0
   Appendix E).
3. **Device taken and reset.** devmgr then sets the function's Command Interrupt Disable bit through
   the configuration page it keeps, and begins the end of every copy of the driver's BAR, Interrupt
   and DMA capabilities. The driver, or a process it sent a copy to, derived as many as it liked, so
   devmgr's control thread makes one bounded revoke call for each and leaves the rest to its reaper
   thread. Once no copy of a BAR capability is left, whose holder could program the device again,
   devmgr runs the reset the driver's declaration names (the VirtIO status reset, a PCI Express
   Function Level Reset, or none), waiting for a VirtIO reset to be confirmed for at most
   `RESET_TIMEOUT` (5 s) and for a Function Level Reset `FLR_COMPLETION_MS` (100 ms). A device whose
   declaration names no reset, or one the device does not offer, is never confirmed quiet.
4. **Memory freed.** procmgr holds back the `PROCESS_DIED` of a driver devmgr created with
   `CREATE_DMA_HOLD`, however the driver died, so memmgr keeps its frames on the driver's record,
   out of the pool. devmgr releases the hold (`RELEASE_HOLD`) only when the IOMMU blocked the
   device, or when the Bus Master Enable read-back is clear, no BAR copy is left and the
   reset is confirmed; a device that meets neither leaves the frames quarantined on that record,
   counted and never handed out again, for the rest of the boot.

The device itself is given to no driver, its function not removed and the machine not put to sleep
over it until no copy of any of the capabilities is left. A driver that derived much so delays its
own memory and its own device, not devmgr's work for others, and a sleep or an eject for at most
`WITHDRAWAL_WAIT` (10 s, [limits.md](limits.md)), after which devmgr refuses it.

Only devmgr can release the hold. procmgr serves `RELEASE_HOLD` only on the release token the
driver's create reply carries, a capability badged with a badge of kind
`procmgr_labels::RELEASE_TOKEN` over the driver's process badge, and refuses it on the driver's
process handle and on every copy of the driver's own procmgr capability (procmgr's [§ Label
3](../services/procmgr/docs/ipc-interface.md#label-3-release_hold)). devmgr keeps the token with the
device and passes it to no one, so a compromised driver that granted its procmgr capability onward
before it died cannot have its frames freed early.

A frame a client lends a driver for a registered region (the memory capability a virtio-blk client
registers) is on the client's memmgr record, which no hold covers. devmgr holds it instead, by a
mapping its lender cannot withdraw. When it starts its DMA thread, devmgr creates the **hold
space**, an address space of its own in which no thread runs, and before a mapping's frames are
given to the device (before the IOMMU `MAP`, or before the reply for an unconfined device) it maps
the whole region of the capability it keeps there, read-only. A revoke withdraws capabilities but no
mapping made through them
([core/kernel/docs/syscalls.md](../core/kernel/docs/syscalls.md#sys_cap_revoke-15)
§ `SYS_CAP_REVOKE`), so while the hold stands:

- memmgr finds the frames mapped and keeps them on its deferred list, out of its pool and still
  charged to the lender's budget, whatever the lender revokes or releases and if it dies
  ([services/memmgr/docs/memory-pool.md](../services/memmgr/docs/memory-pool.md#reclamation)
  § Reclamation, condition 4);
- the kernel refuses every retype over the frames, so no kernel object is carved from memory a
  device can write
  ([core/kernel/docs/syscalls.md](../core/kernel/docs/syscalls.md#capability-syscalls)
  § Capability Syscalls).

A capability revoked before the hold is mapped, and one whose region already holds a kernel
object, cannot be mapped there, and `DMA_MAP` refuses it (`INVALID_REQUEST`). One revoked after
that, before the IOMMU driver takes it, is refused the same way and undone like any refused map: the
driver never had it, so no instance of the driver is ended for it. devmgr unmaps the
hold, and then deletes its capability, only once the device can no longer reach the frames: after
the IOMMU `UNMAP` for a confined device, once the table no longer holds the mapping for an
unconfined one, and at a withdrawal on the terms below. A hold whose device may still reach the
range at a point devmgr does not see stays for the rest of the boot: one whose IOMMU `MAP` or
`UNMAP` a withdrawal overtook, one whose `MAP` the IOMMU driver refused with `HARDWARE_TIMEOUT`
(the unit did not complete a flush or an invalidation, so entries the map wrote, or ones it undid,
may stand; the driver then fails the unit for the life of its instance, and devmgr refuses the
device's later `DMA_MAP`s with `IOMMU_FAILED` until a restart of the IOMMU driver replays its
records, so a device keeps at most one such hold per instance), and one whose `MAP` an instance
of the IOMMU driver took and died before devmgr recorded its outcome, with no instance serving
again to take it once more (§ IOMMU Driver Restart). Once devmgr unmaps a hold, frames their
lender has already released leave the deferred list at memmgr's next recheck, which a
`PROCESS_DIED`, a `RELEASE_MEMORY_CAPS` or an `UNREGISTER_REGION` makes, and any selection memmgr
cannot otherwise satisfy makes first; no allocation is refused for them, but nothing bounds how
long they wait on a system that makes no such request.

No thread may ever run in the hold space: it would read every frame lent to a device, and an
unmap there would have to stop the CPUs it ran on. devmgr keeps the space's only capability, with
its `Map` right alone, inside its DMA service (`HoldSpace` in
[services/devmgr/src/dma.rs](../services/devmgr/src/dma.rs)), which passes it to no call but the
map and the unmap of a hold, and creating a thread in an address space takes a capability to it.
A mapping spans at most `MAX_MAPPING_BYTES` (2 MiB) and a device holds at most
`MAX_MAPPINGS_PER_DEVICE` (1088, [limits.md](limits.md)), so one device's holds take at most
2176 MiB of the hold space and about 8.5 MiB of devmgr's memory in page tables, however often its
driver, or a client registering memory with it, maps the same frames.

A driver programs its device only with the device address of a DMA mapping of the frame
(§ DMA Authorisation), and devmgr holds the frame for each standing mapping:

- **While the driver lives.** The driver's own frames stay mapped from its setup. A registered
  region's frame, once mapped, stays so, and the driver keeps its capability, until the region is
  unregistered and its mapping withdrawn after that: by its client;
  by the driver once the client holds no liveness capability for it, its process gone; by the
  retire of the partition grant the client registered it through, which the holder of the
  grant cap (vfsd) sends to cut the client off
  ([shared/blk-server](../shared/blk-server/README.md#grants-and-regions)
  § Grants and regions); or by the driver at the next transfer after the client revoked
  the capability it registered, which takes the driver's and devmgr's copies with it, since
  both derive from the client's. From that revoke until the mapping is withdrawn the frames stay
  mapped for the device and held in the hold space, out of memmgr's pool. A transfer the device
  loses is answered only once the device acknowledged its reset, the region staying registered.
- **When the driver is gone.** A driver that dies mid-transfer, or exits after an unacknowledged
  reset, leaves its mappings standing and their frames held, and its own capabilities go with its
  `CSpace`. When devmgr withdraws the device it unmaps the holds and deletes its mapping
  capabilities only once the IOMMU blocks the device, or once the Bus Master Enable read-back, the
  end of the BAR copies and the reset all confirm; otherwise it keeps both for the rest of the boot,
  beside the driver's quarantined record.

Where an IOMMU confines the device, devmgr's first act once the driver is stopped is to withdraw the
device's DMA authorisation (§ DMA Authorisation), which blocks the device in the IOMMU (the IOMMU
driver's `BLOCK`) before Bus Master Enable is cleared. A device the IOMMU blocks can no longer reach
the driver's frames, so devmgr releases the hold after step 3 once the block is in place, whether or
not the Bus Master Enable read-back, the end of the BAR copies and the reset confirm; with no IOMMU
confining the device, or a block the IOMMU driver did not complete, the release waits on all three
as step 4 states.

The steps, their owners, and their bounds are specified in
[services/devmgr/docs/responsibilities.md](../services/devmgr/docs/responsibilities.md#withdrawal)
§ Withdrawal,
[docs/process-lifecycle.md](process-lifecycle.md#process-death) § Process Death (the held
reclaim), and
[services/memmgr/docs/ipc-interface.md](../services/memmgr/docs/ipc-interface.md#label-4-process_died)
§ Label 4 (`PROCESS_DIED`). As an observation, not a guarantee the order relies on, QEMU's
virtio-pci devices also stop processing their queues when Bus Master Enable is cleared.

What the boots exercise of this order is stated in
[services/devmgr/docs/responsibilities.md](../services/devmgr/docs/responsibilities.md#withdrawal)
§ Withdrawal.

---

## DMA Authorisation

A DMA-capable driver programs its device only with device addresses devmgr hands it, never with
a physical address. devmgr gives each PCI-bound driver whose declaration declares DMA
([driver-binding.md](driver-binding.md#driver-declarations) § Driver Declarations) a DMA
capability, and no other driver one: a SEND on devmgr's DMA endpoint badged with the device's
badge, delivered with the driver's other per-device caps at spawn. On it the driver sends
`DMA_MAP` (`ipc::devmgr_dma_labels`) with a Memory cap over the frames the device must reach and
the access it needs (the device reads, or reads and writes); the cap must carry `MAP` rights,
and `MAP|WRITE` for a device that writes. devmgr keeps the cap while the mapping stands, holds
its frames by a read-only mapping of the cap's whole region in its hold space (§ DMA-Safe
Teardown), and replies the device address of its first byte, which is what the driver writes into
descriptors and rings. `DMA_UNMAP` withdraws a mapping by that address, and devmgr unmaps the
hold and deletes the cap it kept.
A driver maps its own rings and buffers once at setup. A block driver maps each staging buffer a
client registers with it once, after the registration, and every block transfer names a registered
region by a region cap and an offset and makes no call to devmgr: no buffer is mapped for one
request, and no client's capability moves to the driver per transfer. The driver makes both calls on
a thread of its own, so no request of a client waits for devmgr, and signals each region's client
what came of them
([services/drivers/virtio/blk/README.md](../services/drivers/virtio/blk/README.md#dma-discipline) §
DMA Discipline). The block driver's region table and the event queues that end a dead client's
regions grow as regions are registered, each partition grant holding at most
`MAX_REGIONS_PER_PARTITION` regions, so one disk's mappings are bounded by the live grants on it and
by `MAX_MAPPINGS_PER_DEVICE`; vfsd, the mount authority, keeps one live grant per partition, within
that bound ([limits.md](limits.md)).

devmgr returns every device address; no driver chooses one. With an IOMMU confining the device,
the address is an IOVA in the device's domain, which devmgr allocates first fit from 1 MiB below
the device's limit (the width the device's remapping unit translates, narrowed to the DMA address
width the device's driver declares; [limits.md](limits.md)), outside every firmware-reserved range
the domain maps at its own address and, behind a VT-d unit, outside the interrupt address range
`0xFEE0_0000` to `0xFEEF_FFFF`, whose writes VT-d takes as interrupt requests and never translates
(Intel VT-d specification § 3.14), and the mapping is installed in the IOMMU's tables, through the
IOMMU driver (§ IOMMU Discovery and Programming), before devmgr replies, and withdrawn from them
before devmgr deletes its cap at `DMA_UNMAP`, so the device reaches exactly the frames mapped for
it and its reserved ranges. With none, the device can reach memory only at physical
addresses, so the address devmgr returns is the frames' physical address and the mapping is
bookkeeping alone. The protocol and the driver's code are the same in both modes.

The cost confinement adds to a block transfer is bounded. A registered-region transfer makes no
call to devmgr or to an IOMMU driver, so the CPU does the same work for it in both modes; what an
IOMMU adds is its translation of the device's accesses. The bound is 10%: with the IOMMU attached,
the lowest p50 of fsbench's 4 KiB and 64 KiB frame-path writes (`fsbench.write`, the rows whose
samples hold block transfers;
[services/fixtures/fsbench/README.md](../services/fixtures/fsbench/README.md#method) § Method)
is at most 10% above the same under `--iommu absent`, on both architectures, measured as
[testing.md](testing.md#benchmarks-bench-cell) § Benchmarks describes. The bound is one-sided: it
limits what confinement adds, and an attached set that reads lower breaks nothing. The last
measurement, at one head, ran two sets of 5 boots per mode, the attached set first. Each cell gives
the lowest p50 and, in brackets, the range of the five runs' p50s, in cycles (instructions under
icount):

| Mode | Size | Attached | Absent | Difference |
|---|---|---|---|---|
| icount, x86_64, 1 CPU | 4 KiB | 45880 (45880-54102) | 45765 (45765-50557) | +0.25% |
| icount, x86_64, 1 CPU | 64 KiB | 785193 (785193-956229) | 757507 (757507-797145) | +3.7% |
| icount, riscv64, 1 CPU | 4 KiB | 55432 (55432-56025) | 55431 (55431-69619) | +0.00% |
| icount, riscv64, 1 CPU | 64 KiB | 953083 (953083-1105759) | 938320 (938320-973889) | +1.6% |
| host, x86_64, 4 CPUs | 4 KiB | 201814 (201814-231973) | 207772 (207772-253685) | -2.9% |
| host, x86_64, 4 CPUs | 64 KiB | 3168934 (3168934-3761611) | 3611624 (3611624-4121397) | -12.3% |

Under icount, which shows the direction of the cost, every difference is an addition of at most
3.7%. In host mode the attached set reads lower at both sizes. At 4 KiB the two ranges overlap. At
64 KiB they overlap only between 3611624 and 3761611, so the spread does not account for the whole
difference. The sets ran in one order, so an effect of that order is not excluded. The bound holds
in both modes, and has three limits:

- The IOMMU measured is QEMU's software model (`intel-iommu`, `riscv-iommu-pci`), which
  translates on the host. The bound says nothing of a hardware IOMMU: the cost of a hardware
  IOTLB's misses per transfer is not measured.
- Each write's sample holds the wait for the device's completion, which under QEMU is its
  emulation of the request and a copy into the host's page cache, with no flush of the host's disk
  ([xtask/README.md](../xtask/README.md#attached-devices) § Attached devices), so the comparison
  resolves the IOMMU's cost only to within that wait's spread.
- Nothing re-checks the bound. The `bench` cell gates no window that waits on a device, and host
  mode gates nothing, so a change that put devmgr or IOMMU work back on the transfer path shows
  only in review, against the rule above that a transfer makes no call to devmgr, or in a new
  measurement.

devmgr serves the DMA endpoint on a thread of its own, apart from its control thread, because that
thread makes nested calls (a driver spawn from the root filesystem reads the binary through a
filesystem driver and the block driver, whose start waits for its buffers' mappings) and settles
batches whose drivers map their rings before they report ready, and a mapping must never wait on it.
The thread runs at the boot drivers' level (`ipc::sched_policy::BOOT_DRIVER_PRIORITY`, above
devmgr's own) because a block driver's clients wait for its answer before their first transfer. The
two threads share the table of devices and mappings under one lock, held only around table
operations and never across IPC: a mapping whose IOMMU `MAP` or `UNMAP` is in flight is pending in
the table, so a withdrawal meanwhile neither races its commit nor deletes the cap the call carries.
A device holds at most `MAX_MAPPINGS_PER_DEVICE` mappings, each of at most `MAX_MAPPING_BYTES`
([limits.md](limits.md)). When devmgr withdraws a driver it revokes every copy of the device's DMA
capability, drops the device's mappings, and blocks a confined device in the IOMMU, so a request
still queued is refused and the device reaches nothing.

---

## IOMMU Discovery and Programming

IOMMU topology is a userspace concern. The bootloader emits no IOMMU
descriptor; ACPI and DTB reach userspace only as the opaque
`BootInfo.acpi_rsdp` / `BootInfo.device_tree` physical addresses (see Raw
Firmware Passthrough), over which the kernel mints read-only Memory caps,
and `devmgr` performs the IOMMU-topology walk itself, from the table of its architecture's IOMMU
family. On x86-64 it reads the ACPI DMAR's VT-d remapping units (DRHDs), their device scopes, and
the reserved memory regions (RMRRs). The one boot-side concession is an MMIO aperture the
bootloader seeds over each DRHD's register range, so the kernel mints a cap devmgr can carve the
unit's registers from ([core/boot/docs/acpi.md](../core/boot/docs/acpi.md)). On riscv64 it reads
the ACPI RISC-V IO Mapping Table (RIMT, specification v1.0): each RISC-V IOMMU that is a PCI
function, whose registers are its BAR 0 inside a PCI window the bootloader already seeds, and each
root complex's ID mappings, the requester-ID ranges each IOMMU translates. The firmware the
riscv64 boot targets hands the bootloader ACPI only, so no Device Tree `iommu-map` is read. The
RIMT describes no reserved memory region.

The IOMMU's arch-specific logic (its registers, translation tables, cache invalidation, and fault
reporting) runs in a separate IOMMU driver process, one per IOMMU family, not in devmgr: VT-d's is
`iommu-vtd` ([services/drivers/iommu/vtd/README.md](../services/drivers/iommu/vtd/README.md)) and
the RISC-V IOMMU's is `iommu-riscv`
([services/drivers/iommu/riscv/README.md](../services/drivers/iommu/riscv/README.md)), both over the
family-independent `iommu-core`
([services/drivers/iommu/core/README.md](../services/drivers/iommu/core/README.md)) and the shared
table-page store `iommu-store`
([services/drivers/iommu/store/README.md](../services/drivers/iommu/store/README.md)). For each unit
it discovers, devmgr carves an `Mmio` cap for the unit's register range through the same
aperture-carving flow as any other device (for a RISC-V IOMMU, then turning on the function's
memory decode and bus mastering through its configuration page, the hand-over's last step, so an
IOMMU not handed over is left as the firmware left it) and delivers it to that family's
IOMMU driver, with the unit's PCI segment and its scope resolved against the PCI topology, keeping
its own for a restart (§ IOMMU Driver Restart). With each unit it delivers the unit's anchor: a
zeroed page devmgr allocates from memmgr and keeps for the boot, which the driver makes the unit's
root structure (the VT-d root table, the RISC-V device-directory root). devmgr keeps the DMA
endpoint, its `devmgr_dma_labels` contract, and per-device policy, and reaches the IOMMU driver over
`ipc::iommu_labels` to attach a device to a domain of its own, install and withdraw mappings,
block a device, and take the faults the units recorded, so drivers see the same protocol
whichever IOMMU, or none, sits behind it. The kernel does not read or write IOMMU registers and
holds no per-IOMMU state.

At boot devmgr matches the IOMMU family record against the boot-module declarations and spawns
the matched driver from its boot module, delivering it the units in its resource list
([driver-binding.md](driver-binding.md#matching) § Matching), before any DMA-capable driver, in
a settle batch of its own (`CREATE_PROCESS` with `CREATE_PINNED`, since the units walk its table
pages, `CREATE_DMA_HOLD`, `CREATE_PHYS_ACCESS`, since the units are programmed with physical
addresses (§ Physical Addresses), and `CREATE_RESERVE`, since it is on the storage path the swap
service calls to end a pressure episode, at `BOOT_DRIVER_PRIORITY`, since devmgr's DMA thread calls
it on every mapping). The driver programs each unit with empty tables beneath its anchor and turns
translation on, so from its ready report every function a unit translates reaches nothing until
devmgr attaches it, the functions no driver binds included. devmgr keeps the release token of the
driver's hold and releases the hold only once a restarted instance has committed tables of its own
(§ IOMMU Driver Restart): until then a unit may walk any of the instance's table and queue pages.
For each DMA-capable device devmgr then decides, before it grants the device DMA:

- **Confined.** A unit translates the device: devmgr attaches it (`ATTACH`), maps the regions the
  firmware reserves for it (below) in that domain, and grants it DMA there.
- **Refused.** A device whose `ATTACH` fails is refused, since its unit blocks it. So is a device
  whose reserved regions cannot be mapped (below). So is a device whose unit devmgr could not hand
  over: that unit is never programmed, so it does not block the device, but devmgr does not run a
  device unconfined behind an IOMMU it found. So is a device the RIMT gives an IOMMU device ID other
  than its requester ID, since the IOMMU driver addresses each device's context by its requester ID.
- **Unconfined.** No unit translates the device: it runs DMA-unsafe.

Firmware can require a device to keep reaching fixed physical ranges once the IOMMU is on: a VT-d
RMRR names the functions that reach its range (USB controllers with legacy emulation, integrated
graphics, some storage units). Each range firmware reserves for a confined device is mapped in the
device's domain at its own address (an identity mapping), read-write, rounded out to whole pages,
after `ATTACH` and before the DMA grant (`MAP_RESERVED`, which carries no cap, since no Memory cap
covers firmware-reserved memory), and devmgr logs each range against the device. The range stands
for the domain's life: the driver's `DMA_UNMAP` cannot reach it, the IOMMU driver refuses its
`UNMAP`, and the domain's `BLOCK` withdraws it with the rest. devmgr's IOVA allocator gives no
mapping of the device an address inside one (§ DMA Authorisation). devmgr refuses the device, with a
log line, when a range overlaps memory memmgr pools, which the device would then reach (a platform
error: firmware must report its reserved ranges as reserved), when a range passes what its unit
translates, when more than `MAX_RESERVED_RANGES_PER_DEVICE` ranges remain once the ones that touch
are merged ([limits.md](limits.md)), or when a mapping fails, blocking the device again. devmgr
learns what memmgr pools from init at its bootstrap, as the extent of every Memory cap init holds
but the firmware tables', which is everything memmgr pools then or at init's reap
([services/init/docs/bootstrap.md](../services/init/docs/bootstrap.md)); when that set is not known
in full, devmgr refuses every device with a reserved range. The check covers pooled memory only:
RAM the kernel holds for itself is not checked. The RIMT describes no
reserved region, and no Device Tree reserved range is read, so on riscv64 no device has one. A
device reaches its reserved ranges only from its `ATTACH`: from the IOMMU driver's ready report
until then it reaches nothing, as every function a unit translates does, and a device no driver
binds is never attached, so the firmware's own use of its ranges (an SMM handler's USB legacy
emulation) stops when the driver reports ready.

A device's message-signalled interrupt is a write to an interrupt address. On x86-64 VT-d does not
translate a write to the interrupt range through a domain's tables (interrupt remapping governs
it), so `iommu-vtd` refuses `MAP_MSI`, and devmgr gives no mapping of a device a VT-d unit
confines an IOVA in that range, where the device's DMA would never reach it. `iommu-vtd` owns the
interrupt remapping table its units share and programs it through `REMAP_SETUP`, `REMAP_SET` and
`REMAP_CLEAR`, which `iommu-riscv` refuses; devmgr turns remapping on and writes each interrupt
source's entry (§ Interrupt Delivery). On riscv64 the write goes to a hart's IMSIC interrupt file
and the RISC-V IOMMU translates it as any other DMA, so a confined device reaches only the files
its domain maps: `MAP_MSI` maps one file's page at its own address, with no cap, for the domain's
life, as `MAP_RESERVED` does a reserved range. devmgr maps the file of each hart a device's
message-signalled targets sit on before it enables the device's MSI or MSI-X, and keeps the file's
page out of the IOVAs it gives the device's mappings (§ Message-Signaled Interrupts). Why the
RISC-V IOMMU's MSI page tables stay off is specified in
[services/drivers/iommu/riscv/README.md](../services/drivers/iommu/riscv/README.md#msi-confinement)
§ MSI Confinement.

When no unit is found, no IOMMU driver module was delivered, or the driver does not report ready
within the settle bound, devmgr logs once that DMA runs unconfined and every device runs so, unless
the boot-time policy requires confinement, when it refuses every DMA-capable device instead
(§ Required DMA Confinement). A
driver that fails its own setup turns translation off again before it exits, so it leaves no device
blocked. A driver that dies or hangs after it turned a unit's translation on, before it reported
ready, leaves that unit blocking every device behind it, which devmgr does not undo: it releases
the register caps of a driver that never reported ready. Its log line says so, and those devices'
DMA fails. The case that is not an absent IOMMU is a driver that dies after it reported ready: the
units go on translating through the tables it left, so devmgr cannot fall back to unconfined DMA,
and restarts the driver (§ IOMMU Driver Restart). Invalidation is synchronous, through VT-d's
invalidation queue and through the RISC-V IOMMU's command queue, each polled to completion, two IPC
hops per mapping. Mappings are made at a driver's setup and at a block region's registration and
unregistration, so a block transfer makes none (§ DMA Authorisation). Faults are polled, not
signalled, because no IOMMU driver programs a message-signaled interrupt for fault events
([#325](https://github.com/kottlerg/seraph/issues/325)), and devmgr logs each one against its
device.

When devmgr binds a DMA-capable driver, it spawns the driver
with `procmgr_labels::CREATE_PINNED`, so the driver's memory is eager-mapped,
and delivers its resource list (BAR `Mmio` caps and, when the declaration takes an interrupt,
its message-signaled vectors or its wired line, § Message-Signaled Interrupts), endpoint caps, and
DMA
capability (§ DMA Authorisation). With no IOMMU confining the device the physical
isolation is absent, and devmgr runs the device unconfined (§ DMA Safety
Model); the kernel is agnostic to both outcomes.

### IOMMU Driver Restart

When the IOMMU driver dies after its ready report, the units go on translating through its tables,
whose pages its DMA hold keeps, so every confined device's existing DMA continues. devmgr restarts
the driver beneath the units without turning translation off: a new instance rebuilds every
translation structure from devmgr's records beneath the anchors devmgr owns, and swaps the rebuilt
entries into the anchors in place. No unit's root pointer is rewritten while it translates, and no
state the dead instance wrote is trusted.

devmgr keeps for the boot what a restart needs: each unit's register cap and anchor; a copy of the
driver's boot-module image in pages it allocates, since a retained derivation of the module's cap
pins init's donated pool run, and the binary in the drivers directory cannot be read before the root
filesystem is mounted, whose mount waits for its regions' `DMA_MAP`s, which need the IOMMU driver;
the release token of each instance's DMA hold; each domain's handle, which devmgr names in its
`ATTACH` from a count it keeps for the boot, so that no instance gives a handle a dead one gave,
under which a call left pending across the death would reach another function's domain, and its
domain ID, which `ATTACH` replies; on x86-64 the interrupt remapping table, which devmgr allocates
and hands to the driver in `REMAP_SETUP`, with every entry it set; and the `DmaTable` (§ DMA
Authorisation), which holds every confined device's domain, reserved ranges, interrupt files and
mappings.

**Death.** Each instance has a death watch thread of devmgr's own, which sees the death at once,
independent of the control thread, which may be blocked in a call to the dead instance. It marks the
IOMMU client restarting and answers every call queued on the dead instance's endpoint with an error
for the rest of the boot. While the driver restarts, the DMA thread's `DMA_MAP` and `DMA_UNMAP` wait
until an instance serves again or the driver has failed, and the fault-log thread's take fails. That
wait has no bound of its own: the control thread, which may first finish a bind pass and its settle,
waits for no call of the DMA thread's, and each of its steps (a file read, a driver's bootstrap
rounds, a settle, the replay) ends at a bound. A DMA-thread call that fails with `HARDWARE_TIMEOUT`
while its instance still reads as serving waits up to `DEATH_REPORT_WAIT` (1 s) for the watch to
report that instance's death, since the call can end before the watch receives the death post, and
only then decides whether the failure is the call's outcome or the call is made again on the
restarted instance. While a system sleep holds the units that wait has no bound, since the sleep can
have cost the call its answer: after an aborted sleep the failure is judged as above, and after a
wake the call is made again on the new instance. An answer that comes meanwhile holds, and is
recorded as at any other time, so the wake's instance is given what it says. An instance that does
not answer a call within the answer bound (`iommu_labels::IOMMU_ANSWER_TIMEOUT_MS`, 30 s, above
every command wait of a request, so a driver whose unit stalls answers `HARDWARE_TIMEOUT` first) is
destroyed by the thread that made the call, as is one whose reply is none the protocol allows: what
the call did to the tables is not known, and a restart rebuilds them from devmgr's records. A
destroy posts no death, so that thread marks the client restarting, posts the end to the instance's
death watch, and hands it to the control thread, which restarts the driver as after a kill. No
device but one whose replay is refused loses a mapping by it, since the units go on translating
through the destroyed instance's tables until the commit. An instance that dies after its commit but
before devmgr serves it is marked so by its watch, and devmgr then marks the client restarting
rather than serving it. A boot instance that dies after its ready report, before or after its settle
ends, is a serving instance that died: devmgr restarts the driver before it sets up interrupt
remapping or binds a device. A death by a fault or a kill (the process's exit reason, as procmgr
gives it on devmgr's process handle for the driver, `EXIT_FAULT_BASE` and above) is restarted; an
exit of its own is the driver's decision to stop serving, and devmgr fails closed (below).

**Attempt.** The control thread restarts the driver in a settle batch of its own. Each attempt is
charged to the driver's restart budget (`RESTART_BURST` in `RESTART_WINDOW_NS`,
[restart-budget](../shared/restart-budget/README.md)) and spawns an instance from devmgr's image
copy over the same units, with a new service endpoint and each unit flagged to be adopted
([shared/driver-binding/README.md](../shared/driver-binding/README.md)). Such an instance must find
each unit translating from its anchor, or it reports no ready; it leaves translation and, on VT-d,
interrupt remapping on, replaces only the unit's command queue (VT-d's invalidation queue) and, on
RISC-V, its fault queue, and builds into staging root pages of its own. The dead instance may have
made an entry not valid and died before its invalidation completed, and filling such an entry is
safe only after one, so the instance first invalidates every cached device-directory entry on
RISC-V, when it adopts the unit, and every cached remapping entry on VT-d, at `REMAP_SETUP`. Once it
reports ready with every unit width devmgr knows, those the boot instance reported (`QUERY_UNIT`),
devmgr replays its records into it: for each confined device of the `DmaTable`, `ATTACH` with the
recorded handle and domain ID, `MAP_RESERVED` for each reserved range, `MAP_MSI` for each interrupt
file it reaches (riscv64), and `MAP_HELD` for each mapping it may reach, standing or with its unmap
in flight, which names the mapping by the physical base and length devmgr recorded when it held the
frames, with no cap, since the driver that lent the frames may have revoked its cap, which withdraws
no mapping; an instance takes it only in such a replay, until its commit. On VT-d,
`REMAP_SETUP` on the kept table, then `REMAP_SET` for each entry set. `COMMIT` then copies each
staged root entry into the anchor, one aligned 64-bit store per entry wherever the old entry matches
devmgr's records, so a function sees either its old or its new context, both of which translate as
devmgr's records say, and runs a global invalidation with drain; on VT-d it then clears each
remapping entry not set since the restart. With no table in devmgr's records, it turns interrupt
remapping off instead: a `REMAP_SETUP` the dead instance did not answer can have turned it on, which
blocks every interrupt message in the format the kernel then still uses, and devmgr holds that
table's pages for the boot, since a unit may read them. A driver that died before devmgr set
remapping up is restarted so, and devmgr's `REMAP_SETUP` to the instance that serves then sets a new
table up. The replay's calls and the commit share one answer bound. From the commit the instance
serves: every call waiting for the restart is made on it, as is a `MAP` or `UNMAP` the dead instance
answered or left unanswered, and devmgr destroys every dead instance and releases its hold, now that
no unit walks its pages, and logs the restart with the domains and mappings rebuilt and the holds
released.

**Failure.** A device whose replay fails has its driver withdrawn without a restart: devmgr blocks
the domain again when a step after its `ATTACH` is refused, so the domain is absent from the new
tables and the device is blocked once the commit is made. An attempt fails when its instance does
not report ready, reports other widths, answers an `ATTACH` with another handle or domain ID than it
named, refuses that block, is refused the remapping table or an entry, or fails `COMMIT`: the units
stay on the tables they translate through, the instance is destroyed and its hold kept, since its
queues may have been walked, and the next attempt follows. When the restart budget is spent, devmgr
no longer holds what a restart needs, or the death was an exit of the driver's own, devmgr fails
closed: it logs once, refuses every later `DMA_MAP` of every confined device, and withdraws the
driver of every confined device.

**After a sleep.** A system sleep takes the units' registers with the power, so nothing translates
after the wake and there is nothing to adopt ([power-management.md](power-management.md) § After the
wake). devmgr destroys the instance that served and starts another from its image copy, with each
unit flagged to be rebuilt (`FLAG_REBUILD`): the instance clears the kept anchors, turns off a
translation the firmware left on, sets the unit up as at boot, and takes devmgr's records as a
restarted instance does, `MAP_HELD` until its `COMMIT` included. A list in which one unit is to be
rebuilt and another not is refused. The first attempt is charged to no budget, each later one to the
driver's. An attempt whose instance fails to set the units up anew leaves translation off. One that
fails once its instance was ready, in the replay or at the `COMMIT`, leaves the units translating
through that instance's tables, so its hold is kept, as a restart's is, until a later instance
commits.

The steps after the wake also run on a machine that did not sleep: devmgr takes them itself when the
phase's owner goes away once every function is quiet. Setting a unit up anew there would take the
route of every interrupt away until its remapping entry is set again, and an edge-triggered one
raised meanwhile would be lost. So the VT-d driver reads its units first, and when every one still
translates from its anchor and remaps interrupts, it adopts them as a restarted instance does, and
no entry in use changes. The RISC-V driver has no such check: that IOMMU does not remap interrupts,
so setting it up anew takes the route of no wired line.

devmgr resumes no kept driver and starts no other before this instance has committed, so no driver
masters the bus or acknowledges a wired interrupt line until then. The driver of a device whose
domain was not rebuilt is withdrawn before the first is resumed. When no attempt succeeds, devmgr
gives no function that was confined its bus mastering back. It fails the driver closed, as above,
or, where interrupt remapping is on, withdraws nothing and answers the phase's step with
`NO_INTERRUPT_ROUTE`, since no interrupt has a route any more. What decides is
`firmware::iommu_restart::after_sleep`.

devmgr deletes a dead instance's endpoint and event queue once a later instance has committed,
which ends the thread that answered the endpoint; a thread still holding the endpoint fails its
call, since a deleted cap's handle is refused even once its slot is reused
([capability-model.md](capability-model.md)).

### Physical Addresses

No DMA-capable driver reads a physical address, and none can: every address it programs comes from
`DMA_MAP` (§ DMA Authorisation), and the only address of its own memory any reply gives it is the
device address `DMA_MAP` returns for an unconfined device, which is the frames' physical address by
necessity. Two processes read physical addresses, devmgr and the IOMMU driver, the phys-class
processes: devmgr turns a driver's cap into a device mapping, reading the frames' physical base for
an unconfined device's address, and for a confined device to record it with the mapping once its
hold maps the frames, for a restarted IOMMU driver (§ IOMMU Driver Restart); and the IOMMU driver
programs its units with the physical addresses of its own table pages, of every frame `MAP` installs
and of every one `MAP_HELD` names. init creates devmgr, and devmgr the IOMMU driver,
with `procmgr_labels::CREATE_PHYS_ACCESS`, so memmgr's grants to them keep the Memory `Phys` right
([capability-model.md](capability-model.md#memory) § Memory); every other process's grants, every
device driver's included, lack it, and memmgr's grant reply names its runs by opaque region ids,
carrying no physical address (see
[`services/memmgr/docs/ipc-interface.md`](../services/memmgr/docs/ipc-interface.md#label-1-request_memory_caps)
§ Label 1). A driver's cap lacks `Phys`, so the two read its frames' base by presenting a `Phys`
cap of their own as the credential `SYS_CAP_INFO`'s `CAP_INFO_MEMORY_PHYS_BASE` takes (see
[`core/kernel/docs/cross-boundary-disclosure.md`](../core/kernel/docs/cross-boundary-disclosure.md)
§ Physical-address surfaces, which classifies every surface that still carries a physical
address).

---

## PCI Configuration Across a Sleep

A system sleep clears every PCI function's configuration, and no IOMMU translates from the wake
until its driver has committed. [power-management.md](power-management.md#devices) § Devices owns
the order of the whole device phase; this section states what devmgr saves and restores of each
function, and in which order. The logic is `firmware::sleep` (`Configuration`), which refuses a step
taken out of this order. devmgr's device phase (`services/devmgr/src/sleep.rs`) runs it. svctest's
`system_sleep` phase restores what a sleep of the machine cleared, and its `devmgr_sleep`,
`swap_sleep` and `system_sleep_abort` phases take the steps on a machine that does not sleep.

**What is saved.** For each PCI record not removed: the header's BARs, expansion ROM, cache line and
interrupt line, and for a bridge its bus numbers, windows and Bridge Control; the Device, Link, Slot
and Root Control registers of the PCI Express capability; the MSI capability and the MSI-X Message
Control; the Resizable BAR controls; the Access Control Services control with its egress vector; the
Command register; and whether the IOMMU confined the function. The MSI-X table lies in a memory BAR
and is saved through devmgr's own cap on its pages (§ Message-Signaled Interrupts), for a function
whose driver is kept. MSI-X with no table saved comes back disabled. A register bit that starts an
action when it is written (Initiate Function Level Reset, Retrain Link, Secondary Bus Reset) is
saved clear, and no status register is written.

**The order.**

1. **Before the sleep.** Save every function, then turn Bus Master Enable off on each, those behind
   a bridge before the bridge, and read each back. A RISC-V IOMMU's own function and the bridges
   above it keep it. A function whose bit reads back on fails the step, and the sleep is aborted,
   which gives every function its bus mastering back. The one exception is a function of the
   chipset's own whose bit is hard-wired on (the host bridge, an LPC bridge), which is let through
   and logged: one of base class 06 with a type-0 header, on a root bus, with no bridge above it,
   that has no driver bound and is not confined by the IOMMU.
2. **After the wake.** Turn Bus Master Enable off on every function, whatever the firmware left
   there. Then restore each function without it, in bus order, so a bridge routes to the functions
   behind it before they are reached; a slot whose power the restore turns on again is waited for.
   A function is written only when it reads as its record. One whose bit stays on is logged, and
   unless step 1 would let it through it counts as removed, or, when it was not saved, is never
   bound: the wake cannot be aborted.
3. **The comparison.** A function that is gone, that another one replaced, that did not answer as
   its record from the first to the last read of its save, or that does not take its BARs back
   counts as removed, with every function behind it when it is a bridge. Its driver is withdrawn in
   step 4, when a unit can block the device again. A function that was not saved has its bus
   mastering turned off and is noted.
4. **The IOMMU.** Turn on the bus mastering of a RISC-V IOMMU's function and of the bridges above
   it, and start the IOMMU driver. Once it has committed, or there is no IOMMU, or devmgr has failed
   closed and withdrawn every confined device, the drivers of the removed functions are withdrawn,
   and then the bridges get their saved bus mastering back. No start of a driver of a removed
   function that was pending is made. Its record is removed once the withdrawal is over, and behind
   a hotplug slot the pages of its BARs return to the slot's windows
   ([services/devmgr/docs/hotplug.md](../services/devmgr/docs/hotplug.md#removal) § Removal).
5. **The kept drivers.** A function gets its saved bus mastering back before its driver is resumed.
   One that was confined before the sleep and is not confined again is refused, under either value
   of `dma-confinement`.
6. **After the answer.** Once devmgr has answered pwrmgr that the devices are back, a function noted
   in step 3 that stands behind a hotplug slot is added by its slot, as one plugged in
   ([power-management.md](power-management.md#devices) § Devices). Any other is logged and not used
   until the next boot: its BARs have no address.

---

## Interrupt Delivery

Implementation status: the kernel's binding mechanism below, its trigger and polarity mode,
devmgr's sharing of a line among the devices on it, the kernel's minting of message-signaled
targets, devmgr's giving of them to drivers (§ Message-Signaled Interrupts), and VT-d interrupt
remapping (§ IOMMU Discovery and Programming) are implemented.

A driver receives a wired interrupt line as a single-line `Interrupt` cap and binds it to a
Notification with `SYS_IRQ_REGISTER`; the line was routed first by `SYS_IRQ_ROUTE`, which devmgr
makes through the cap it carves. The kernel models each wired line as a source with up to
`MAX_IRQ_BINDINGS` (64) bindings, one per bound Interrupt object; a copy or derivation of an
Interrupt cap references a fresh object over the same line, so every capability to a line is a
binding of its own. devmgr splits each PCI device's line once from its range, the first time a
device on it needs it, routes the line through that cap in the line's mode, holds the cap for the
boot, and hands every driver on the line, the first included, a derivation of it, so PCI
functions that share an `INTx` line are all served
([services/devmgr/docs/pci-enumeration.md](../services/devmgr/docs/pci-enumeration.md)
§ Per-Device Capability Creation). The line of a platform record is the exception: devmgr carves
it exclusive, keeps it, and gives the record's driver, the serial driver for the UART's line, a
derivation it revokes when it withdraws the driver (devmgr's
[responsibilities.md § Withdrawal](../services/devmgr/docs/responsibilities.md#withdrawal)).

- **Route.** `SYS_IRQ_ROUTE` through a single-line Interrupt cap carrying `RIGHTS_IRQ_MINT` routes
  the line at its controller in the call's trigger and polarity mode, leaves it masked, and makes
  the cap's object a route holder; a further object routing the line in the same mode becomes
  another holder, and one in another mode is refused with `InvalidArgument`.
- **Bind.** `SYS_IRQ_REGISTER` through an unbound object adds a binding to a routed line, refused
  with `InvalidState` on a line not routed; every new binding masks the line and owes an
  acknowledgement, so the line stays masked until the new receiver's first `SYS_IRQ_ACK`. Every
  binding passes the route's mode, or is refused with `InvalidArgument`. Through a bound object it
  rebinds that binding to the new notification. A binding past the bound is refused with
  `QuotaExceeded`.
- **Deliver.** Each assertion marks every binding as owing an acknowledgement, masks the line,
  completes at the controller, and then signals every bound notification; an assertion the
  controller forwarded before the mask took effect is delivered too, so a receiver can be
  signalled again before it acknowledges. A receiver whose device did not assert reads its
  device's interrupt status and finds nothing. A CPU that starts again after a stop signals the
  receivers of every source it serves once, message targets included, since an interrupt raised for
  it meanwhile was lost ([core/kernel/docs/cpu-stop.md](../core/kernel/docs/cpu-stop.md)
  § Interrupts); every CPU does at the wake from a system sleep. So every receiver MUST take a
  signal as a reason to look at its device, never as proof that the device raised one. Every
  receiver on a line devmgr may share MUST acknowledge each delivery promptly, whether or not it has
  a request in flight: the line stays masked until every binding has acknowledged, so a receiver
  that acknowledges only while it serves a request of its own holds the line masked for the others
  on it while it is idle, and their devices' interrupts are lost (on a line programmed
  edge-triggered) or delayed (on a level-triggered one) until it next does. The VirtIO drivers
  therefore run an interrupt-service thread that acknowledges every delivery
  ([services/drivers/docs/driver-model.md](../services/drivers/docs/driver-model.md)
  rule 5) and also reads its device's interrupt status on a bounded timeout, which recovers an
  edge-triggered line's lost edge (below). A driver that does not acknowledge promptly needs its
  line kept exclusive; devmgr keeps the line of every record but a PCI function's exclusive
  ([driver-binding.md](driver-binding.md) § Declaration Bounds), the UART's among them, whose
  serial driver acknowledges after each pass over the UART
  ([services/drivers/serial/README.md](../services/drivers/serial/README.md#interrupts)
  § Interrupts). The UART line is never a PCI `INTx` line on either machine (x86-64 COM1 is ISA
  IRQ 4; the riscv64 `virt` NS16550 is APLIC source 10, against `INTx` sources 32 to 35), so the
  exclusivity costs no device a cap in practice.
- **Acknowledge.** `SYS_IRQ_ACK` clears its own binding's debt and unmasks the line only when no
  binding owes one; a repeated acknowledgement changes nothing.
- **Unbind.** A binding goes when its Interrupt object is freed (its capability deleted, revoked, or
  torn down with its holder's CSpace); the line is unmasked when the remaining bindings owe nothing,
  stays routed and masked while a route holder remains with no binding, and is released at its
  controller once neither a holder nor a binding remains. A bound binding holds a reference on its
  Notification, so deleting the Notification's capabilities leaves the binding in place until its
  Interrupt object rebinds or is freed. A driver that dies, or is destroyed, while its device
  asserts a level-triggered line leaves the device asserting with no receiver to clear it, so the
  line's other receivers are signalled again on each unmask; devmgr ends that by setting the
  function's Interrupt Disable bit, and running its declared reset, when it withdraws the device's
  driver
  ([services/drivers/docs/driver-model.md](../services/drivers/docs/driver-model.md#withdrawal) §
  Withdrawal).

The contract is specified in [core/kernel/docs/syscalls.md](../core/kernel/docs/syscalls.md) §
`SYS_IRQ_ROUTE`, § `SYS_IRQ_REGISTER` and § `SYS_IRQ_ACK`. On riscv64 the line's APLIC source mode
is programmed with the mode's trigger and polarity, and the unmask of a level-sensitive source pends
it again while it is asserted, so an assertion still held at the unmask is delivered
(core/kernel/src/arch/riscv64/aia.rs). On x86-64 the line's I/O APIC entry is programmed with the
mode's trigger and polarity (core/kernel/src/arch/x86_64/ioapic.rs), and a level-triggered entry
likewise delivers at the unmask an assertion still held. A level-triggered entry left with its
Remote IRR set and no EOI to come, which would forward nothing more, is found by a check each CPU
runs on its own lines about every 100 ms and has its pin EOI'd, with a WARN line
(core/kernel/src/arch/x86_64/ioapic.rs § Stuck entries). devmgr gives each PCI driver the mode of
its `INTx` line, which every driver on the line then passes: on x86-64 the trigger and polarity of
the MADT Interrupt Source Override that names the line's GSI, field by field, with the PCI default
(level-triggered, active-low) for a field the override leaves conforming to its bus and for a line
no override names; on riscv64 level-triggered, active-high
([services/devmgr/docs/pci-enumeration.md](../services/devmgr/docs/pci-enumeration.md) step 4). On a
line programmed edge-triggered and shared, an assertion while the line is masked or another device
holds it high raises no new edge, and the device stays asserted until its interrupt status is read,
so no later assertion on the line raises one either. The VirtIO interrupt-service thread's timed
read (`ISR_POLL_MS`) clears that assertion and signals the waiting path, so the loss is latency, not
a hang. The same read keeps a driver working on a line that delivers nothing at all, so the loop
reports a run of `UNDELIVERED_WARN` interrupts it found with no delivery between them through its
driver, which logs it at WARN (services/drivers/virtio/core/README.md). A device whose driver asks
for message-signaled vectors gets them in place of its wired line (below); a vector is its device's
alone, so none of this applies to it.
The kernel delivers each routed line to one CPU, chosen when the line is routed: the boot CPU, which
alone runs when the machine goes to sleep ([power-management.md](power-management.md) § An event
that arrives before the sleep), or the next online CPU in turn when that cannot take the line. The
message targets take the CPUs that are online in turn, so the interrupts of devices that use
messages spread over the CPUs. On x86-64 with interrupt remapping off only CPUs whose APIC id an I/O
APIC can name (below `0xFF`, the broadcast id) take part; with it on (`SYS_IRQ_REMAP`) only CPUs
whose index is below 302, and under `IRQ_REMAP_ON` whose APIC id is below `0xFF`. Each x86-64 CPU
has its own 217 device vectors, shared by the routed lines and the message targets on that CPU, and
a route or mint fails only when no eligible CPU has a free vector; on riscv64 a hart's IMSIC
identities, but the one the kernel keeps for its IPIs, are shared the same way by routed APLIC
sources and message targets. The mechanism is specified in
[core/kernel/docs/arch-interface.md](../core/kernel/docs/arch-interface.md) § `interrupts`.

### Message-Signaled Interrupts

A PCI function signals a message-signaled interrupt by writing its message, an address and a data
value, to memory as a bus master, and devmgr sets a function's Bus Master Enable only for a
declaration that asks for DMA and for a RISC-V IOMMU that is a PCI function, after it has cleared
the MSI Enable and MSI-X Enable the firmware left, so a function sends no message but those devmgr
writes ([services/devmgr/docs/pci-enumeration.md](../services/devmgr/docs/pci-enumeration.md) step
3). devmgr therefore gives a driver's function its interrupt by this rule
(`firmware::pci::interrupt_plan`):

- A declaration that asks for message-signaled vectors (an interrupt need with a nonzero vector
  count, [driver-binding.md](driver-binding.md#driver-declarations) § Driver Declarations) and for
  DMA gets MSI-X when the function has the capability, as many vectors as it asks for up to the
  function's table size, table entries 0 onwards; else MSI, one vector; else the function's wired
  line.
- A declaration that asks for no vectors, or does not ask for DMA, gets the function's wired line
  whatever capabilities the function has.
- A function with neither a wired line (its Interrupt Pin is 0, or devmgr finds no line for it)
  nor a message-signaled vector it can be given gets no interrupt: its driver is bound without one
  when its need is optional and not bound when its need is required. A declaration that does not
  ask for DMA is always such a case on a function with no wired line.

MSI is given one vector whatever the function supports: the kernel mints each target on a CPU of
its own choosing, and the several vectors of multi-message MSI need consecutive data values to
one address, which separate targets do not have.

For each vector devmgr mints a target with `SYS_IRQ_MSG_ALLOC`, through a copy of its interrupt
range cap carrying `RIGHTS_IRQ_MINT`, and reads the target's message with `SYS_CAP_INFO`. For MSI it
checks that the message fits the function's capability (an address below 4 GiB for a 32-bit
capability, and 16 bits of data) before any interrupt file is mapped. On riscv64, where the RISC-V
IOMMU translates the device's writes, it then maps the interrupt file each target sits on into the
device's domain (`MAP_MSI`, § IOMMU Discovery and Programming); on x86-64 VT-d does not translate a
write to the interrupt range (below). For MSI devmgr writes the message into the function's MSI
capability, unmasks its vector where the function masks per vector, and enables MSI with one vector.
For MSI-X it carves a cap of its own on the pages holding the function's table, sets Memory Space
Enable (so the table's BAR decodes, whatever the firmware left) and MSI-X Enable under Function
Mask, masks every table entry, writes each vector's message into its entry, entry 0 onwards, reads
it back, and unmasks that entry, then clears Function Mask; every other entry stays masked. An entry
that reads back otherwise fails the step. devmgr
sets the function's Interrupt Disable in both cases. Each vector is one `Interrupt` resource, whose
copy carries `RIGHTS_IRQ_NOTIFY` only and which the driver binds with `SYS_IRQ_REGISTER` in mode 0.
A step that fails at the bind (a mint, a message that does not fit, an interrupt file, the table's
pages, the configuration page) falls back: MSI-X to MSI when the function has it, else to the wired
line, and MSI to the wired line. A step that fails after it mapped an interrupt file, or whose
`MAP_MSI` call failed with `HARDWARE_TIMEOUT` (the IOMMU driver may have died after mapping it), is
the exception: the domain keeps a mapped file until it is blocked (`UNMAP` refuses it), so a
fallback would leave the device reaching a hart's file no target of its own sits on, and devmgr
refuses the bind instead, which blocks the domain. A `MAP_MSI` devmgr does not send, because no
IOMMU driver instance serves while a restart runs, mapped nothing, and its step falls back. When it
withdraws the driver devmgr clears MSI Enable, and MSI-X Enable with Function Mask set, beside
Interrupt Disable, before the declared reset; it deletes its cap on the table's pages, and a target
is freed once no cap to it remains. The table's entries keep their messages until the next bind
masks and rewrites them before it enables MSI-X again.

devmgr is the one writer of every message: no driver of a function devmgr may give MSI-X is
delivered the pages holding that function's MSI-X table or Pending Bit Array. devmgr withholds each
structure's pages, its span rounded out to the 4 KiB a function keeps it apart from other registers
in (PCI Local Bus Specification r3.0 § 6.8.2), from every such driver, and delivers the rest of
each BAR as up to three `Mmio` ranges, each naming its offset in its BAR
([driver-binding.md](driver-binding.md#binding) § Binding). A driver therefore neither retargets
nor masks a vector: it names its vectors in its device's own registers and suppresses its device's
interrupts at the device (VirtIO's `NO_VECTOR` and event suppression; NVMe's and a NIC's per-queue
interrupt enables). A function whose driver is given the VirtIO register layout (one that declares
the VirtIO status reset) is given MSI-X only when every register region of that layout lies clear
of those pages, since its driver needs them; otherwise devmgr delivers them and the function falls
back to its wired line. Such a function is given no MSI, since VirtIO over PCI signals by MSI-X
vectors or its wired line alone (VirtIO 1.2 § 4.1.4.5, § 4.1.5.1.2;
`firmware::pci::deliverable_messages`). The RISC-V IOMMU driver is delivered the first page of its
unit's BAR 0, the unit's registers (§ IOMMU Discovery and Programming), which hold the unit's MSI
configuration table (`msi_cfg_tbl`, RISC-V IOMMU specification); devmgr gives the unit no vectors,
and the driver keeps the unit's interrupts off and polls its queues, so no message is written
there.

On x86-64 with VT-d interrupt remapping on (§ IOMMU Discovery and Programming), a device's interrupt
write is delivered only through a remapping entry devmgr had the IOMMU driver write for the
device's own requester ID: a remappable message naming an entry written for another requester, or
an entry not present, is blocked, and so is every compatibility-format message. With remapping off
(the DMAR offers none, a VT-d unit was not handed to the driver, the units translate more than one
PCI segment, whose functions the one shared table, naming a requester with no segment, would not
tell apart, an I/O APIC has no source ID in the DMAR, or the driver or the kernel refused the
setup, each logged by devmgr), a device whose DMA engine writes to the interrupt range can raise
any vector on any CPU whose APIC id is below `0xFF`, the exception vectors 16 to 31 included, behind
an IOMMU or not; its driver cannot do so through the MSI-X table, which only devmgr writes. On
riscv64 behind the RISC-V IOMMU a device's writes reach only the interrupt files its domain maps.

A VT-d unit that does not complete a command of the setup, or of turning remapping off after the
kernel refused it, can go on remapping while the kernel hands out the compatibility format, which
that unit then blocks. devmgr logs this at ERROR and goes on: a blocked interrupt is lost and
reaches no CPU, so the devices behind the unit may stop working, and none gains a vector by it.

---

## Relationship to Other Services

```
init
 ├── devmgr  (platform caps + firmware table caps)
 │    ├── driver/iommu-vtd         (VT-d unit MMIO caps; iommu_labels, devmgr only; x86-64)
 │    ├── driver/iommu-riscv       (IOMMU BAR 0 MMIO caps; iommu_labels, devmgr only; riscv64)
 │    ├── driver/virtio-blk        (MMIO + IRQ caps; block class)
 │    ├── driver/virtio-input      (MMIO + opt. IRQ; input class; on-disk)
 │    ├── driver/virtio-console    (MMIO + opt. IRQ; debug-port class; on-disk)
 │    ├── driver/virtio-rng        (MMIO + opt. IRQ; DMA; hwrng class; on-disk)
 │    ├── driver/tpm               (MMIO cap; hwrng class; on-disk; x86-64)
 │    ├── driver/serial            (UART hw + IRQ caps; serial class)
 │    ├── driver/framebuffer       (MMIO cap; framebuffer class)
 │    └── driver/{cmos-rtc,goldfish-rtc} (RTC hw cap; rtc class)
 ├── vfsd  (holds the block class SEND)
 │    └── blockd  (storage endpoints via QUERY_DEVICE on a copy of that SEND)
 ├── ...
 └── svcmgr
      ├── logd     (serial, framebuffer endpoints via QUERY_DEVICE on class SENDs)
      ├── pwrmgr   (acpid power requests on x86-64; SbiControl via QUERY_SHUTDOWN_DEVICE on RISC-V)
      ├── timed    (RTC endpoint via QUERY_DEVICE on the rtc class SEND)
      ├── entropyd (each hwrng driver's endpoint via QUERY_DEVICE on the hwrng class SEND)
      └── terminal (input, framebuffer, serial endpoints via QUERY_DEVICE on class SENDs)
```

blockd and the consumers svcmgr launches after handover (logd, pwrmgr, timed, entropyd, terminal)
query devmgr's registry for their device endpoints and hardware caps, which devmgr serves only after
initial enumeration and binding complete. A device endpoint is queried with
`devmgr_labels::QUERY_DEVICE`, where its device sits with `devmgr_labels::QUERY_DEVICE_LOCATION`,
and a class's changes are watched with `devmgr_labels::WATCH_CLASS`, each sent on a class SEND: a
SEND on devmgr's registry endpoint whose badge is of the class kind and names a class slot and the
rights the reply carries. The class and the rights come from the badge, never the message,
and the request gate refuses a registry SEND not of the class kind ([ipc-design.md](ipc-design.md) §
Request Contract). svcmgr mints each class SEND (`devmgr_labels::MINT_CLASS_SEND`, gated on
`CLASS_AUTHORITY`) from a class file and publishes it seed-only as `devmgr.class.<stem>` (the class
file's name without `.class`) ([driver-binding.md](driver-binding.md) § Device Classes). The
dependency ordering is fixed by init's bootstrap sequence (devmgr before vfsd) and by svcmgr
launching those consumers only after handover; devmgr and vfsd are `restart = never`, so no restart
ordering exists.

devmgr binds each PCI device the most specific driver declaration matches
([driver-binding.md](driver-binding.md) § Matching), each driver with its own service endpoint; a
declaration that requires an interrupt binds only a device devmgr can give a wired line (a device
on a line another device already holds gets a derivation of that line, § Interrupt Delivery).
devmgr serves any driver it spawns, the platform drivers (serial, framebuffer, and RTC) included,
only once it has reported its device set up (`devmgr_labels::DRIVER_READY`). A driver that dies
first, its device setup failed, or that neither reports nor dies within devmgr's settle bound
(`SETTLE_TIMEOUT`, 10 s: twice the VirtIO reset timeout, the longest bounded wait of a driver's
setup) is withdrawn and never served; one still pending at the bound is destroyed. The time devmgr
spends in the settle withdrawing another batch's driver that died does not count, and a report
queued by the bound is taken. devmgr waits
for every driver of a batch to report, die, or overrun the bound before it serves that batch's
classes (devmgr's
[responsibilities.md § Responsibilities](../services/devmgr/docs/responsibilities.md#responsibilities)
gives the settle, the bound's derivation, and the serving order). `QUERY_DEVICE` selects one of a
class's drivers by an instance ordinal in `data[0]` (0 is the first): the
ordinal counts the served drivers of that class in PCI segment, bus, device, function order, is
not stable across boots, and is fixed once the class settles. devmgr
observes the death of every driver for the rest of the boot (an exit of its main thread, or a
terminal end of any of its threads:
[Supervision § Supervision Hierarchy](supervision.md#supervision-hierarchy)): a served driver
that dies is withdrawn, its service endpoint revoked so callers queued on it return, and a
tombstone holds its ordinal, whose query replies `devmgr_errors::WITHDRAWN` while the ordinals
after it keep their drivers; a withdrawn serial, framebuffer, or RTC driver's query replies
`WITHDRAWN` too. Past the last served driver of a class the reply is `devmgr_errors::NO_DEVICE`.
blockd queries every block ordinal from 0, passing a `WITHDRAWN` one, until another reply is not
`SUCCESS`, and holds every live disk; the terminal sends none, so it binds the first input instance.

The debug port is a byte transport apart from the console's UART, which a debugger stub, the
[GDB stub](../services/gdbstub/README.md), owns to speak to a host debugger: the first
virtio-console device in PCI order (its declaration's instance limit is 1), driven by the
[virtio-console driver](../services/drivers/virtio/console/README.md), which serves the serial
protocol. devmgr hands it out only on `QUERY_DEVICE` sent on the `debug-port` class SEND, which
svcmgr publishes seed-only as `devmgr.class.debug-port`, so only a service whose definition
seeds that name reaches the port. A machine presents the device only
when a launch asks for it (`--debug-port`); a boot without it has no debug port, and the query
replies `NO_DEVICE`. A further console device is left unbound.

### Driver binary sources

devmgr loads driver binaries from one of two places:

- **Boot bundle** — bootstrap-essentials (virtio-blk, and the IOMMU driver of the architecture's
  family, `iommu-vtd` on x86-64 and `iommu-riscv` on riscv64, which must confine the disk before its
  driver maps a ring) ship in the bundle and arrive untagged as Memory caps in devmgr's MODULE
  bootstrap rounds, with any platform description table a root mount needs; each module's round
  words carry its size and its bundle entry name, which devmgr gives procmgr to verify the module
  under. devmgr tells a module by its content: it reads the declaration of each ELF image, parses
  valid UTF-8 text named under `/system/config/devmgr/platform/` as a platform description table (a
  bundled table keeps the boot-module role, [signing.md](signing.md) § Configuration), and logs and
  releases anything else. It binds the PCI and platform records those declarations match in the
  boot settle batch (the IOMMU family record in a batch of its own before it), and spawns every
  driver via `procmgr_labels::CREATE_PROCESS`. A bundle copy runs only in the pass that binds it,
  apart from devmgr's copy of the IOMMU driver's image, from which every restart of that driver
  starts (§ IOMMU Driver Restart); a device added later, a disk included, binds the copy under
  `/system/services/drivers/` at the auxiliary tier ([driver-binding.md](driver-binding.md) §
  Declaration Bounds).
- **On-disk rootfs** — non-essentials (the serial and framebuffer drivers of the consoles, the
  per-arch RTC, bound to its platform record, the [virtio-input keyboard
  driver](../services/drivers/virtio/input/README.md), the debug port's virtio-console driver, the
  virtio-rng driver, the [TPM driver](../services/drivers/tpm/README.md), and the test-only
  `test-dma`) live at `/system/services/drivers/` and are created by
  `procmgr_labels::CREATE_PROCESS` from a copy of the run procmgr verified for the file
  (`READ_VERIFIED`, driver role) that the directory's signed `index` names. The test-only
  `test-fault` binary lives in `/system/tests/drivers/`, which no boot-time pass reads; devmgr binds
  it only on `devmgr_labels::BIND_DRIVERS` (gated on `BIND_AUTHORITY`, which only svctest's
  seed-only `devmgr.bind` cap carries), so a boot without svctest binds none. Every binary there
  carries its declaration in the ELF note section `.note.seraph.driver`; devmgr reads the
  declaration of each named entry's verified body once `SET_DRIVERS_DIR` arrives and binds the PCI
  devices still unbound: virtio-input, virtio-console, virtio-rng, and test-dma, none of which is on
  the read-the-disk critical path, ship only there and are bound there. A device whose declaration
  takes its interrupt as optional and for which devmgr can give no wired line (for instance, its
  line lies outside the Interrupt range devmgr holds) is delivered a resource list with no
  `Interrupt` resource, and its driver polls its queue. Post-handover, svcmgr walks its universal
  root to `/system/services/drivers/` and hands devmgr that subtree cap via
  `devmgr_labels::SET_DRIVERS_DIR` (gated by `DRIVERS_DIR_AUTHORITY`, minted from the
  devmgr-registry source init endows svcmgr with; sent at `LOOKUP | READ | READDIR` rights only —
  devmgr lists the directory and cannot reach outside the drivers subtree), with the directory's
  absolute path as a name block, under which devmgr names each driver it starts (`<path>/<entry>`),
  and, when the walk finds it, the directory of the platform description tables as an optional
  second cap at the same rights ([driver-binding.md](driver-binding.md#platform-description-tables)
  § Platform Description Tables). The handshake is specified in
  [`services/init/docs/bootstrap.md`](../services/init/docs/bootstrap.md) and
  [`services/svcmgr/docs/ipc-interface.md`](../services/svcmgr/docs/ipc-interface.md). Devmgr
  replies SUCCESS before doing any spawn work so svcmgr never blocks on driver bring-up; the actual
  walk + verified reads + `CREATE_PROCESS` + bootstrap rounds, and the settle of those drivers, run
  on devmgr's control thread after the reply, while its registry workers go on serving; a query that
  would find no driver waits until the settle has ended. The spawn is at-most-once per boot, apart
  from the restart of a served driver that dies, which devmgr serves at the class's next ordinal
  ([Driver Restart](../services/devmgr/docs/responsibilities.md#driver-restart)), and the retry of a
  drivers-directory start or restart whose verified read or create procmgr refuses with an error a
  later one can outlive ([Create retry](../services/devmgr/docs/responsibilities.md#create-retry));
  on failure (binary missing, ELF corrupt, hardware-carve failure, OOM, a driver that died or did
  not report ready within the settle bound, etc.) devmgr replies `devmgr_errors::NO_DEVICE` on
  subsequent `QUERY_DEVICE` calls on the rtc, input, hwrng, and debug-port classes and clients
  ([timed](../services/timed/README.md) degrades to its no-RTC path; the terminal, today's only
  input class consumer, keeps waiting, and [entropyd](../services/entropyd/README.md) waits on its
  class watch). Before `SET_DRIVERS_DIR` arrives the reply is the same `NO_DEVICE`, so a client that
  cannot proceed without the device waits on a `WATCH_CLASS` watch
  ([driver-binding.md](driver-binding.md) § Device Classes; the terminal, entropyd, the GDB stub and
  the debug-echo fixture do), while a client with a no-device path treats the first `NO_DEVICE` as
  terminal (`devmgr_errors::NO_DEVICE` in `shared/ipc` owns the rule). Keeping non-essentials out of
  the boot bundle keeps the ESP-loaded image to what the system needs before the rootfs is mounted,
  so on-disk loading is preferred for anything not on the read-the-disk-in-the-first-place critical
  path.

Storage-side cap delegation downstream of devmgr (whole-disk
endpoint → blockd → partition-scoped endpoint → vfsd → fs driver) is
specified in [`docs/storage.md`](storage.md).

---

## Summarized By

[Device Tree Parsing](../core/boot/docs/dtb.md),
[Firmware Parsing](../core/boot/docs/firmware-parsing.md),
[Kernel Cross-Boundary Disclosure Inventory](../core/kernel/docs/cross-boundary-disclosure.md),
[Architecture Overview](architecture.md), [Capability Model](capability-model.md),
[Console Model](console-model.md),
[Memory Model](memory-model.md), [Platform Requirements](platform-requirements.md),
[Power Management](power-management.md), [Storage](storage.md),
[Supervision](supervision.md), [Threat Model](threat-model.md),
[services/devmgr/README.md](../services/devmgr/README.md),
[devmgr Responsibilities and Capabilities](../services/devmgr/docs/responsibilities.md),
[services/drivers/README.md](../services/drivers/README.md),
[services/drivers/cmos/README.md](../services/drivers/cmos/README.md),
[Driver Model](../services/drivers/docs/driver-model.md),
[services/drivers/goldfish-rtc/README.md](../services/drivers/goldfish-rtc/README.md),
[services/drivers/iommu/core/README.md](../services/drivers/iommu/core/README.md),
[services/drivers/iommu/riscv/README.md](../services/drivers/iommu/riscv/README.md),
[services/drivers/iommu/store/README.md](../services/drivers/iommu/store/README.md),
[services/drivers/iommu/vtd/README.md](../services/drivers/iommu/vtd/README.md),
[services/drivers/test-dma/README.md](../services/drivers/test-dma/README.md),
[services/drivers/test-fault/README.md](../services/drivers/test-fault/README.md),
[services/drivers/virtio/blk/README.md](../services/drivers/virtio/blk/README.md),
[services/drivers/virtio/console/README.md](../services/drivers/virtio/console/README.md),
[services/drivers/virtio/core/README.md](../services/drivers/virtio/core/README.md),
[services/drivers/virtio/input/README.md](../services/drivers/virtio/input/README.md),
[init Bootstrap Stages](../services/init/docs/bootstrap.md),
[services/memmgr/README.md](../services/memmgr/README.md),
[memmgr IPC Interface](../services/memmgr/docs/ipc-interface.md),
[services/vfsd/README.md](../services/vfsd/README.md), [xtask/README.md](../xtask/README.md)

