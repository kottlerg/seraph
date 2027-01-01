# virtio/blk

VirtIO block device driver. Exposes one DMA IPC interface to block clients:
registered regions, staging buffers a client registers once, which the
driver maps for the device once and which each transfer names by a region
cap and an offset. Every LBA and count on the interface is
in the device's logical blocks: 512 bytes, or the size the device reports
when it offers `VIRTIO_BLK_F_BLK_SIZE` (up to 4096, so 4Kn media serve in
4096-byte blocks). The driver converts to VirtIO's 512-byte request sectors.

---

## Source Layout

```
virtio/blk/
├── Cargo.toml
├── README.md
└── src/
    ├── lib.rs                 # Geometry, transfer-length bound, grant table, region table
    │                          #   (fresh identifiers, badges, correlators, region states and
    │                          #   bound), sweep queues, outcome-to-reply mapping, request timing
    │                          #   (host-tested)
    ├── jobs.rs                # The queue of the devmgr thread's work (host-tested)
    ├── line.rs                # The binding of a wired line, given up for a system sleep
    │                          #   (host-tested)
    ├── sleep.rs               # The hold of a system sleep, and the control thread's side of it
    │                          #   (host-tested)
    ├── main.rs                # Driver entry, IPC service loop, region handlers, sweeper, reaper
    │                          #   and control threads, interrupt-service thread, fail-stop
    ├── device.rs              # The device's bring-up, at the start and after a sleep, and how it
    │                          #   is taken down for one
    ├── dma.rs                 # The devmgr thread: DMA_MAP and DMA_UNMAP of the regions
    ├── headroom.rs            # The driver's own CSpace held above its low-water mark
    └── io.rs                  # IoLayout (header + status DMA), descriptor chain submission
```

---

## Endpoint

The driver carries a declaration in the ELF note section `.note.seraph.driver` (PCI `1AF4:1001`
and `1AF4:1042`, class `block`, interrupt required, DMA, VirtIO status reset, boot tier), and
devmgr binds it to each matching device ([driver-binding.md](../../../../docs/driver-binding.md)).
Devmgr spawns the driver, creates its service endpoint, and delivers the resource list of
`driver_binding::resources`: an `Mmio` cap for every range of the BARs the device's VirtIO
register regions name, each with its PCI BAR index and its offset in the BAR, clipped to the pages
the regions reach and less any page holding the device's MSI-X table or Pending Bit Array, the
interrupt (one MSI-X vector, which the declaration asks for, or the wired line with its
`SYS_IRQ_REGISTER` mode), then the end round with the service endpoint, a per-device badged devmgr
query endpoint, and the device's DMA capability (read by
`virtio_core::bootstrap::DeliveredDevice`). The driver maps the ranges into one register window
and reaches each region through its own BAR's mapping. Under MSI-X it routes the requestq to vector
0 and configuration changes to `NO_VECTOR`, and exits if the device refuses either; it logs the
interrupt it was given at debug (`interrupt: MSI-X` or `interrupt: wired line`). Once
its device is set up, immediately before its service loop, the driver reports
`DRIVER_READY` on the devmgr query endpoint; devmgr serves the driver's
endpoint only after that report, so a driver that exits in its device setup
is never handed to a client (see [devmgr
Responsibilities](../../../devmgr/docs/responsibilities.md#responsibilities)). vfsd
obtains a whole-disk `SEND_GRANT` cap through devmgr's `QUERY_DEVICE` on the `block` class SEND,
carrying `MOUNT_AUTHORITY`. The delegation chain is owned by
[docs/storage.md](../../../../docs/storage.md) § Capability Delegation Chain.

The driver is kept through a system sleep
([docs/power-management.md](../../../../docs/power-management.md#devices) § Devices): its
declaration says so, the end round also carries the RECV of its control endpoint, and § System Sleep
says how it takes devmgr's `SUSPEND` and `RESUME`.

The driver serves two kinds of endpoint. The **service endpoint** is the one devmgr made. Each
partition grant has a **grant endpoint** of its own, which the driver makes at the registration as
a derivation child of the service endpoint (`SYS_CAP_CREATE`'s anchor), so devmgr's revoke of the
service endpoint takes every grant endpoint and every cap minted from one with it. A request on an
un-badged cap reaches nothing. The kernel-supplied badge says what a cap is:

1. **Whole-disk cap** (on the service endpoint, a client badge carrying `MOUNT_AUTHORITY`, right
   0, over identity 1): minted by devmgr on `QUERY_DEVICE` on the `block` class and held by vfsd.
   Reads and writes are bounded only by device capacity. Permitted to issue `REGISTER_PARTITION`.
2. **Grant cap** (on the service endpoint, `blk_labels::grant_badge`: the grant kind, kind 3, over
   the grant's identity): returned by `REGISTER_PARTITION` and kept by the registrant, vfsd. It
   serves `BLK_RETIRE_PARTITION` alone.
3. **Partition cap** (on the grant endpoint, `blk_labels::partition_badge`: a client badge with no
   right over the grant's identity, 2 or more, one per registration, never reused, within the
   48-bit identity field): returned by `REGISTER_PARTITION` beside the grant cap; vfsd hands it to
   the partition's holder. The kernel rejects re-badging a badged source, so no caller derives a
   partition cap itself. Reads and writes are bounded by the LBA range registered for the badge.

A whole-disk cap and a partition cap may register regions (`BLK_REGISTER_REGION`). Each region
gets its own **region cap**, a `SEND` the driver mints on the endpoint the registration came on,
with a region badge (`blk_labels::region_badge`): of the region kind (kind 1), over the region's
identity. The request gate admits only the four region labels on a region cap, and
those labels on no other; the cap names its one
region, bounded by the range of the badge that registered it; every holder of
a partition cap shares the partition badge, so the partition badge alone names
no region. The badges of the kinds never collide. Each registration takes a fresh
identity from a counter that only grows, so a region cap of an ended
registration names nothing. The badges of a fourth kind (`blk_labels::DRIVER`, kind 2) are held
only by three threads of the driver's own, the sweeper and the devmgr thread (§ DMA
Discipline) and the control thread (§ System Sleep).

### Service order

The service loop serves one request at a time. Before each it tries the service endpoint, and with
nothing there it takes the next ready endpoint of a wait set that holds the service endpoint and
every grant endpoint. The wait set returns its ready members in turn and puts one that is still
ready behind the others
([ipc-internals.md](../../../../core/kernel/docs/ipc-internals.md) § Wait Set), so:

- A request on the service endpoint waits for the request in service and for those ahead of it on
  that endpoint, and for no grant's backlog. The endpoint's senders are the holder of the whole-disk
  cap and of the grant caps (vfsd, whose threads each wait for the answer), and three threads of the
  driver's, each with one request there at a time: the sweeper, which sends one for each region
  whose liveness cap its client dropped, the devmgr thread, which sends one for each region devmgr
  answered for, and the control thread, which passes on devmgr's verbs. A region's registration was
  itself served before, so a holder makes neither send faster than its own turns let it register.
- A request on a grant endpoint waits, besides, for at most one request of every other grant that
  has one waiting, and for those ahead of it on its own endpoint. A holder that keeps many
  requests queued delays itself.

The order costs each transfer of a filesystem driver that keeps one in flight, as fatfs does, one
wake of an idle CPU. The driver replies with a receive that tries once, and waits at the wait set in
a second syscall, so the kernel sees it run on past the reply; and since the driver outranks its
client, an RT thread too, the reply's wake leaves the driver's CPU
([scheduler.md](../../../../core/kernel/docs/scheduler.md#thread-assignment) § Thread Assignment). A
driver that blocked in one receive would wake the client on its own CPU as it parks. The call after
it finds the driver at the set and brings it to the client's CPU, with no such wake, so the driver
follows its client and changes CPU 1.2 to 2.0 times a transfer. How much time that is has not been
isolated. On the reference host (KVM, 4 CPUs, idle vCPUs halting; 10 ubench boots each, in one
window), the median p50 of `fsbench.write size=65536` was 3.43 million cycles at ff0d83c6e, whose
driver blocked in one receive on one endpoint, and 3.93 million at 8bef9ece4 with the call's
placement above; the code between the two holds other changes too. What the order buys is the two
bounds above: no holder's backlog delays another holder's request or the service endpoint's.

No request the driver serves waits for devmgr. An IOMMU driver that hangs or restarts holds a
`DMA_MAP` or a `DMA_UNMAP` for as long as that takes
([docs/device-management.md](../../../../docs/device-management.md#iommu-driver-restart) § IOMMU
Driver Restart), and the devmgr thread alone waits for it: a registration, an unregistration, a
retire and a sweep are answered before it, and what devmgr answered reaches a region's client as a
signal (§ Label 6 and § Label 9). What waits is the regions behind that call, whose clients can ask
how they stand (§ Label 11), and the end of a retired grant's endpoint, on which no request is
served any more: a call its cut-off holder has queued there fails once the regions of the grant are
unmapped.

The two waits give `blk_labels::BLK_ANSWER_TIMEOUT_MS` (60 s) its meaning. It is past the first,
since the longest request in service is a transfer, which ends within 50 s, with a reset within 5 s
after a lost one. No answer on the service endpoint by the bound therefore says that the driver has
failed, and an answer `REGION_PENDING` within it that the driver waits, for devmgr or for the end of
a system sleep. The bound does not cover the second wait, so silence on a partition or region cap
says nothing of the driver, and the filesystem drivers and swapd wait for its answer without a
bound.

A system sleep changes neither. While it holds the device the service endpoint is answered, and the
requests on the partition and region caps of a grant wait for its end, which no fixed bound covers:
the hold lasts through devmgr's steps for the other kept drivers and, when the owner of the device
phase is lost, for the 60 s devmgr waits for its next step (§ System Sleep).

---

## Grants and regions

A partition grant is one registration of a range, named by its identity. The driver keeps the
grants and the regions registered through them in one model, `virtio_blk::Grants`,
which its host tests drive:

- A grant is **registered** from the `REGISTER_PARTITION` that makes it until the
  `BLK_RETIRE_PARTITION` sent on its grant cap, then **retired**.
  A registration whose reply does not reach its caller (the caller is gone,
  or its `CSpace` cannot take the caps, which the driver then deletes) is
  retired before the driver serves its next request, since no cap
  names it and no `BLK_RETIRE_PARTITION` can.
  Each registration takes a fresh identity from a counter that only grows, a
  range already registered included, so a retired identity is never used
  again by this driver. A new driver serves a new service endpoint, which no cap
  of the old one reaches.
- A region belongs to the one badge it was registered through, a partition
  badge or a whole-disk badge, and cannot outlive a partition grant: the
  retire unregisters every region of the grant, as `BLK_UNREGISTER_REGION`
  does, before its reply.
- A region is **pending** from its registration, until devmgr has answered for it, and then
  **mapped** or **refused**. A pending or refused region serves no transfer. It holds its place
  among its badge's regions until it is unregistered.
- No request of a retired grant's holder is served, whenever its sender sent
  it. The partition cap and the region caps of a grant reach its grant endpoint
  alone, and the retire takes that endpoint out of the wait set before its reply.
  A request already queued there fails once the reaper thread deletes the
  endpoint (§ DMA Discipline), and a cap of it names nothing from then on.

Whoever registered a range cuts its holder off with `BLK_RETIRE_PARTITION` on the grant cap, and
then deletes that cap. The holder cannot retire the grant: its caps carry other kinds. To grant the
range again the registrant registers it again. After the retire the cut-off holder reaches
nothing, and the next holder's identity and endpoint are others, so nothing the cut-off holder sent
reaches the next grant. vfsd is that registrant
([namespace-composition.md](../../../vfsd/docs/namespace-composition.md#revocation)
§ Revocation). The whole-disk badge is not retired: devmgr mints and revokes
it, and no granter grants it again.

At most `MAX_GRANTS` (1023) grants stand at once, a retired one counted until its endpoint is
deleted and none of its regions is unsettled (§ DMA Discipline): the wait set holds 1024 members,
one of them the service endpoint. A registration past it is refused `REGISTER_REJECTED`. vfsd keeps
at most one grant of each partition it found, and takes 256 a disk at most (`MAX_PARTITIONS`,
[docs/limits.md](../../../../docs/limits.md)), so it does not reach the bound.

---

## Messages

All operations use `SYS_IPC_CALL` (synchronous call/reply). Labels are
defined in `shared/ipc::blk_labels`; error codes in `shared/ipc::blk_errors`.

The driver's request gate
([docs/ipc-design.md](../../../../docs/ipc-design.md) § Request Contract) checks every request
against `blk_labels::TABLE` before a handler runs. A request whose label the driver does not
define (3 and 4 among them, which name no request), whose badge is of another kind than its
label's or lacks the right it needs, or whose data words and caps are not the counts stated below
is answered `ipc::gate::REQUEST_REFUSED`, its caps deleted.

### Label 2: `REGISTER_PARTITION`

Register a partition LBA range and receive a `SEND_GRANT` cap scoped to it and
the cap that retires it. Admitted only on a `MOUNT_AUTHORITY`-badged cap (the
whole-disk cap).
Each registration is a new grant under a fresh identity, a range already
registered included, until `BLK_RETIRE_PARTITION` retires it, or until the
reply carrying its caps fails to reach the caller (§ Grants and regions). The
driver's table holds one entry per live grant and grows with them, up to
`MAX_GRANTS`. A registration that fails leaves no grant, no endpoint in the
wait set and no cap.

**Request:**

| Field | Value |
|---|---|
| label | 2 |
| data[0] | Base LBA |
| data[1] | Length in blocks (`>= 1`; base + length within device capacity) |

**Reply:**

| Field | Value |
|---|---|
| label | 0 (success), or `REGISTER_REJECTED` (4) for a range that is empty or past the capacity, or a grant the driver cannot make, one past `MAX_GRANTS` included |
| caps[0] | On success, the partition cap: `SEND_GRANT` on the grant's endpoint |
| caps[1] | On success, the grant cap: `SEND` on the service endpoint, serving label 10 alone |

### Label 5: `BLK_GET_GEOMETRY`

Report the device's logical block size and the caller's addressable length.
Callable with a whole-disk or a partition cap: a `MOUNT_AUTHORITY` badge addresses the
whole device, a partition badge its registered range. vfsd reads the block
size before it reads the GPT, and fatfs before it reads the BPB; the geometry
is fixed for the device's life.

**Request:**

| Field | Value |
|---|---|
| label | 5 |

**Reply:**

| Field | Value |
|---|---|
| label | 0 (success), or `OUT_OF_BOUNDS` (3) for a badge naming no range |
| data[0] | On success, the logical block size in bytes (a power of two, 512 to 4096) |
| data[1] | On success, the length in blocks: the device capacity, or the partition's length |

### Label 6: `BLK_REGISTER_REGION`

Register a staging buffer. Sent on a partition or whole-disk cap. The driver
checks the Memory cap, admits the region and answers, then has it mapped for the
device once with the access the request names (`DMA_MAP`). It signals the result on the
region's liveness Notification, and keeps the Memory cap, and the mapping, until the region is
unregistered: by `BLK_UNREGISTER_REGION`, by the `BLK_RETIRE_PARTITION` of the
grant it was registered through, by the end of the client's lease (the last copy of the
liveness cap outside the driver is gone, its process having died or deleted
it), by the next transfer after the client revoked the Memory cap it
registered, or by devmgr's withdrawal of the driver. The
client keeps its own copy of the Memory cap, and keeps only the partition's
own data in the region: the device may write it for the whole registration,
so the client copies data out once before it parses or checks it.

The driver signals one of three bits (`blk_labels`) once devmgr has answered:

| Bit | Name | Meaning |
|---|---|---|
| 0 | `REGION_READY` | The region is mapped and serves transfers |
| 1 | `REGION_REFUSED_LIMIT` | devmgr refused the mapping at one of its bounds; a transfer and `BLK_REGION_STATE` are answered `REGION_LIMIT` |
| 2 | `REGION_REFUSED_FAULT` | devmgr refused it for another reason; they are answered `DEVICE_FAULT` |

Until then they are answered `REGION_PENDING`. A region that ends first gets no result, only its
end's bit (§ Label 9). A refused region stays registered, and counts, until its client unregisters
it or drops the liveness cap. A client waits with `ipc::blk_region::mapped`, which looks for the
signal in rounds of one second and asks `BLK_REGION_STATE` between them: a thread parked on a
Notification is not woken when the driver dies, and that call then fails.

**Request:**

| Field | Value |
|---|---|
| label | 6 |
| data[0] | The device's access: `REGION_DEVICE_READS` (1), the device only reads the region, which serves `BLK_WRITE_REGION` alone; or `REGION_DEVICE_READS_WRITES` (3), which serves both transfer labels |
| caps[0] | Memory cap over the region, `MAP`, and `MAP | WRITE` for access 3; the driver keeps it (the caller keeps a copy) |

**Reply:**

| Field | Value |
|---|---|
| label | 0 (success) or one of the error codes below |
| caps[0] | On success, the region cap: a `SEND` on the endpoint the request came on, naming this region alone |
| caps[1] | On success, the liveness cap: a derivation, with `WAIT` alone, of a Notification the driver made for the region and signals its client on; the registration ends once no copy of it is left outside the driver |

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 3 | `OUT_OF_BOUNDS` | The badge is neither a whole-disk badge nor a registered partition's |
| 5 | `INVALID_MEMORY_CAP` | The cap is absent, not a Memory cap, empty, or missing the rights the access needs; or `data[0]` names no access |
| 7 | `DEVICE_FAULT` | The driver has failed stop after a lost request |
| 8 | `REGION_LIMIT` | The partition already holds `MAX_REGIONS_PER_PARTITION` (4) live regions, or `MAX_UNSETTLED_REGIONS` (8) with the ended ones the driver has not settled yet (§ DMA Discipline), or the driver could not fund the region's table entry, sweep queue (its `MAX_SWEEP_QUEUES` queues full included), room for its end or capabilities |

A refused request deletes the Memory cap it carried. devmgr's bounds, which `REGION_REFUSED_LIMIT`
reports, are `TOO_MANY_MAPPINGS` at its `MAX_MAPPINGS_PER_DEVICE` and `OUT_OF_RESOURCES` for a
region larger than its `MAX_MAPPING_BYTES` or for want of device address space or memory.

### Label 7: `BLK_READ_REGION`

Read blocks of the region's partition into the region. Sent on a region cap.
The driver programs the chain at the region's device address plus the
offset and makes no call to devmgr.

**Request:**

| Field | Value |
|---|---|
| label | 7 |
| data[0] | Starting LBA, relative to the base of the partition that registered the region |
| data[1] | Block count (`>= 1`) |
| data[2] | Byte offset in the region, a multiple of the logical block size |

**Reply:** label 0 (success) or one of the error codes below; no data, no
cap.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 1 | `DEVICE_STATUS_IOERR` | VirtIO device returned `VIRTIO_BLK_S_IOERR` |
| 2 | `DEVICE_STATUS_UNSUPP` | VirtIO device returned `VIRTIO_BLK_S_UNSUPP` |
| 3 | `OUT_OF_BOUNDS` | The cap names no live region, or the run leaves the partition; or the Memory cap the driver kept for the region no longer answers `cap_info`, its client having revoked the cap it registered, and the driver has unregistered the region as label 9 does, before programming the device |
| 5 | `INVALID_MEMORY_CAP` | The offset is not a block multiple, the run passes the region's end, the count is 0 or past the u32 descriptor length, or the region is one the device only reads |
| 7 | `DEVICE_FAULT` | No usable completion: the request could not be queued, the device wrote a status outside `VirtIO`'s set, or the device lost the request; after a lost request, every later request (see DMA Discipline); or devmgr refused the region for a reason other than its bounds. The region stays registered |
| 8 | `REGION_LIMIT` | devmgr refused the region at one of its bounds |
| 9 | `REGION_PENDING` | The region serves no transfer yet: devmgr has not answered for it, or a system sleep holds the device (§ System Sleep). The driver has not failed, and nothing was transferred |

### Label 8: `BLK_WRITE_REGION`

Write blocks of the region's partition from the region: the request words,
reply and error codes of `BLK_READ_REGION`, with label 8, and either access
serves it.

### Label 9: `BLK_UNREGISTER_REGION`

Unregister the region. Sent on its region cap, with no data word. The driver takes the region from
its table before the reply, so a later request on a copy of its region cap is answered
`OUT_OF_BOUNDS`. It then has the mapping withdrawn (`DMA_UNMAP`, which replies once the device
reaches none of the region's frames) and signals the outcome on the liveness Notification:

| Bit | Name | Meaning |
|---|---|---|
| 3 | `REGION_WITHDRAWN` | The device reaches no frame of the region |
| 4 | `REGION_NOT_WITHDRAWN` | devmgr did not withdraw the mapping: the device may still reach the frames |

The reply says neither. A client that puts other data in the frames itself waits for
`REGION_WITHDRAWN` first (`ipc::blk_region::withdrawn`), and leaves them alone after
`REGION_NOT_WITHDRAWN`. One that gives them back to memmgr need not wait: devmgr's hold keeps them
out of memmgr's pool until the device reaches none of them. Every way a region ends is signalled
so, before its caps are revoked, and a region that was never mapped is signalled
`REGION_WITHDRAWN`.

After the signal the reaper thread deletes the Memory cap the driver kept and revokes every copy of
the region cap (§ DMA Discipline), and a call on such a copy then fails. The driver leaves the
liveness cap to its client, so the outcome is there to be read whenever the client looks, and the
client deletes the cap itself; until every copy is gone the region counts against its badge's
`MAX_UNSETTLED_REGIONS`. Served after the driver has failed stop too. Reply: label 0 (success), or
`OUT_OF_BOUNDS` (3) for a cap naming no live region (a second unregistration included).

### Label 10: `BLK_RETIRE_PARTITION`

Retire the partition grant whose grant cap the request is sent on, with no data word (§ Grants and
regions). The driver takes the grant from its table and its endpoint from the wait set, so it
serves no request on the partition cap, on a region cap of the grant or on a copy of either, those
already queued included, and unregisters every region registered through the grant as
`BLK_UNREGISTER_REGION` does, all before the reply. The reply does not say that the device reaches
none of their frames: each region's liveness Notification does, to the holder. Once each region's
outcome is signalled, the reaper thread deletes the grant's endpoint with
every cap minted from it, and the caps of its regions (§ DMA Discipline): a call queued on the
endpoint then fails with `NoReceiver`, and a later one with `InvalidCapability`. Served after the
driver has failed stop too. Reply: label 0 (success), whether or not the grant held a region; or
`OUT_OF_BOUNDS` (3) for a retired grant's cap (a second retire included).

A driver that died before the retire took its grants and regions with it: devmgr withdraws a
dead driver and revokes its service endpoint, from which every grant endpoint and every cap of a
grant derives
([docs/device-management.md](../../../../docs/device-management.md#dma-safe-teardown)
§ DMA-Safe Teardown), so the registrant's call failing for the driver's death
leaves nothing to retire. A registrant whose retire is answered `OUT_OF_BOUNDS` holds the cap of a
grant that an earlier retire ended, its reply lost: its cut-off is complete. Any other failure may
leave the grant registered and its holder reaching the partition, and the registrant then grants the
range to no new holder.

A holder sees the same two errors when its grant is retired and when the driver dies. Its reaction
is the same too: the device is lost to it for good, whichever of the two it was
([fs-driver-protocol.md](../../../fs/docs/fs-driver-protocol.md) § Loss of the block device).

### Label 11: `BLK_REGION_STATE`

Ask how the region stands. Sent on its region cap, with no data word. The call reaches neither
devmgr nor the device, and is served after the driver has failed stop too. Reply: label 0 for a
mapped region; `REGION_PENDING` (9) for one that waits for devmgr, and for a mapped one while a
system sleep holds the device (§ System Sleep); `REGION_LIMIT` (8) or `DEVICE_FAULT` (7) for a
refused one; or `OUT_OF_BOUNDS` (3) for a cap naming no live region.

### Internal labels: `SWEEP`, `MAPPED`, `SUSPEND` and `RESUME`

`virtio_blk::SWEEP` (`0x100`) is the sweeper thread's request to the service
loop, `data[0]` the correlator of a sole-reference post and `data[1]` the
sweep queue it came from (§ DMA Discipline).
`virtio_blk::MAPPED` (`0x101`) is the devmgr thread's: `data[0]` is a region's correlator, and
`data[1]` and `data[2]` are what devmgr answered for it, the state and the device address. The
service loop records it and signals the client, and answers `OUT_OF_BOUNDS` for a region that has
ended meanwhile, whose mapping the thread then withdraws.
`virtio_blk::SUSPEND` (`0x102`) and `virtio_blk::RESUME` (`0x103`) are the control thread's, with no
data word: devmgr's verb of the name, answered with a `driver_power_labels` code (§ System Sleep).

The service loop checks a request whose badge is of the `blk_labels::DRIVER` kind, which only the
three threads' `SWEEPER_BADGE`, `DMA_BADGE` and `POWER_BADGE` are, against `virtio_blk::OWN_TABLE`,
whose four rows these are; on any other badge the labels are ones the driver does not define.

---

## DMA Discipline

The driver programs the device only with device addresses devmgr returns
from `DMA_MAP` on the driver's DMA capability, never with a physical address
([docs/device-management.md](../../../../docs/device-management.md#dma-authorisation)
§ DMA Authorisation). It maps its virtqueue rings and its single 1-page DMA
buffer for the request header and status byte (offsets 0 and 1024) once at
setup, for the device to read and write. The data segment of every read or
write is a registered region: no Memory cap moves to the driver for a
transfer, and the driver never maps a region into its own address space (it
never touches the data).

The devmgr thread (`blk-dma`) makes every `DMA_MAP` and `DMA_UNMAP` of a region, and the service
loop none. The service loop hands it each as a job: the mapping of a region just registered, the
unmapping of a mapped one that has left the table, and the end of a retired grant whose regions
have jobs. The thread does them in turn, so it signals a grant's regions before the grant's
endpoint goes. The service loop never waits for it, and the queue's lock is held across no syscall.
A region or a grant has one job there at a time at most, whose room is promised before it is
registered, so handing one over never fails. The mapping of a region that ends while its job waits
is dropped, and the region's end is then complete at once. One devmgr is being asked about is ended
by the thread, which learns it from the answer to its report and withdraws the mapping. How many
jobs stand ahead of a client's is bounded by the other badges' regions, at most
`MAX_UNSETTLED_REGIONS` each, and one thread serves them however many there are.

A registered region is mapped once, after `BLK_REGISTER_REGION`, and its
transfers make no call to devmgr, with or without an IOMMU: the device reaches
the region from the signal `REGION_READY` at the latest to the signal `REGION_WITHDRAWN`. The
driver keeps the region's Memory cap, from which devmgr's copy for the
mapping is derived, and a region record of its partition, identifier, device
address, length and access, in a table on its heap that grows as regions are
registered: the room for a region's record is reserved before the region is
admitted, and its record and room go at its unregistration. Each partition
grant holds at most `MAX_REGIONS_PER_PARTITION` (4) live regions, the
whole-disk badge counting as one, and at most `MAX_UNSETTLED_REGIONS` (8)
with the ended ones the driver has not settled (below); no other
count bounds the table, so the driver holds memory for the regions its
clients registered alone. One
disk's regions are bounded by the live grants on it and by devmgr's
`MAX_MAPPINGS_PER_DEVICE`, which refuses a region (`REGION_REFUSED_LIMIT`)
even on a grant below its own 4; vfsd, the mount authority, keeps one live
grant per partition, within that bound ([docs/limits.md](../../../../docs/limits.md)).
No unmap is deferred without its client's knowledge: the region serves nothing from the
unregistration on, `REGION_WITHDRAWN` is signalled only after `DMA_UNMAP` withdrew the mapping, and
until then devmgr's hold keeps the frames out of memmgr's pool and from a retype.

A client whose process ends without unregistering its regions loses its
lease through the liveness cap. The driver binds each region's liveness
Notification to one of its sweep queues with `SYS_CAP_BIND_SOLE_REFERENCE`,
the correlator the region's identifier, so the kernel posts once the
driver's parent cap is the Notification's only reference: once the client's
`CSpace` teardown, or its own deletion of the cap, has removed every copy. The
driver makes the sweep queues as registrations need them, from its own
memory: the first, of `FIRST_SWEEP_QUEUE` (64) entries and observer nodes,
at the first registration, and, once every queue has a binding awaiting its
post for each of its entries, the next at twice the last one's capacity, up
to `MAX_SWEEP_QUEUES` (8) queues; a registration that finds them all full is
refused `REGION_LIMIT`. A binding counts against its queue from its bind
until the service loop has applied its post, so no queue runs out of
observer nodes or entries. The queues are kept for the driver's life. A
sweeper thread waits on a wait set over the queues, receives each post from
the queue the set returns without blocking, and hands it to the service loop
as a `SWEEP` request on a `SEND` of its own, so the region table is touched
only by the service loop's thread and no lock is held across a device wait or
a call to devmgr. The service loop unregisters the region the post names as
`BLK_UNREGISTER_REGION` would, with no further block request needed. An
unregistered region's binding posts too, once its client has dropped the
liveness cap: that post settles the region, frees its place in the queue, and has the
driver's own cap of the Notification deleted.

A client derives what it likes from its partition cap, its region cap, its liveness cap and the
Memory cap it registered, so how long the end of the driver's copies takes is the client's choice.
The service loop takes an ended region from the table, the devmgr thread has it unmapped, and the
capabilities go to a reaper thread, which deletes the Memory cap (what the client derived from its
own copy stays the client's) and revokes and deletes the driver's parent of the region cap. A
retired grant's endpoint goes the same way: the reaper revokes every cap minted from it, deletes it,
which fails the calls still queued on it, and gives its memory back. One turn of the reaper covers
one region or grant until its caps are gone or the kernel ends a revoke at the descendants one call
covers (`Interrupted`), and an unfinished one goes behind the others, so a client that derived a
large tree puts one turn ahead of another client's region, not the tree. The reaper makes those
calls in the fair class, below the driver's level, so a tree keeps no service from a CPU for longer
than one call ([shared/cap-reaper § The level](../../../../shared/cap-reaper/README.md#the-level)).
The thread and its queue are the shared [`cap-reaper`](../../../../shared/cap-reaper/README.md)
crate's; room in the queue is promised at the registration of a region or a grant, so neither end
fails for want of it.

An ended region stays unsettled, and charged to the badge it was registered through, until
its post is applied, which takes its client's drop of the liveness cap, and the reaper has finished
with it, so a client that
registers and unregisters in a loop, or derives a large tree from each
region, is refused `REGION_LIMIT` at its own bound, before it takes the
others' places in the sweep queues or fills the reaper's or the devmgr thread's. A client that
keeps the liveness cap of an ended region keeps that place, and no one else's, for as long. A
retired grant counts against `MAX_GRANTS` until the reaper has finished with it and every region of
it is settled, so a cut-off holder that keeps such a cap costs its registrant one grant's place,
until its process ends.

Until the
device's access to the region is withdrawn, devmgr holds its
frames out of memmgr's pool by a mapping of its own, which a revoke of the
cap the client registered does not withdraw
([docs/device-management.md](../../../../docs/device-management.md#dma-safe-teardown)
§ DMA-Safe Teardown). Such a revoke takes the driver's and devmgr's copies of
the cap with it: before each region transfer the driver checks that its kept
cap still answers `cap_info`, and unregisters a region whose cap does not,
before it programs the device, so a revoked region ends at its next transfer
and devmgr lets go of its frames then.
Unregistration relies on the depth of 1 below: no request on the region is
in flight while the service loop unregisters it, and none starts after, so none is when the devmgr
thread has it unmapped. A deeper queue would count
each region's requests and unmap once none is left.

The driver keeps one request in flight and waits for the completion of
that chain, checking the used ring and parking on the completion
notification, for at most 50 seconds, checking the ring at least once a
second whatever signals it ([§ Slow requests](#slow-requests)). An
interrupt-service thread, the only
waiter on the notification bound to the device's interrupt, signals the
completion notification: it runs virtio-core's `isr::serve_interrupts`. On
the wired line that reads the ISR and acknowledges every delivery at once,
a request in flight or not, as a driver on a shared line must
([driver-model.md](../../docs/driver-model.md) rule 5), and reads the ISR
on a bounded timeout too, so an interrupt whose edge was lost is still
seen, and logs what the line's deliveries show: its first delivery once
(`interrupt: first delivery on the wired line`, which the shared-line
storage cell requires), a run of interrupts the timed read alone found at
warn, and the line's return after one
([virtio-core](../core/README.md)); on an MSI-X vector it relays each delivery.
The depth of 1 is the design: the service loop receives one request, waits for its completion,
and replies before it receives the next, so the virtqueue is sized to one
three-descriptor chain (four descriptors, one ring page). A device whose
queue cannot hold three descriptors is refused at setup: the driver logs and
exits.

A request the device loses, by timing out or by publishing a used-ring element the virtqueue refuses
(an index past the outstanding chains, or an id heading none) or one naming another chain, may still
be in flight, so the transfer cannot be answered while the device can still DMA into or out of its
region. The driver resets the device first: once the reset is acknowledged, the device no longer
accesses the virtqueue or the buffers it describes (`VirtIO` 1.2 §2.4.1). It then replies
`DEVICE_FAULT`, and fails stop: every later region transfer and registration is answered
`DEVICE_FAULT`, so clients see an error rather than block on an endpoint nobody serves. A lost
region transfer leaves its region registered: the reset device reaches none of it, and its
unregistration is still served. A device that does not acknowledge the reset within a bounded poll
may still be transferring (the driver waits up to five seconds on the monotonic clock), so the
driver logs and exits without replying, rather than tell the client the transfer ended while the
device may still write; the region mappings stand, and devmgr's hold of each keeps its frames out of
memmgr's pool until devmgr has confirmed the device stopped
([docs/device-management.md](../../../../docs/device-management.md#dma-safe-teardown) § DMA-Safe
Teardown).

The notify-after-avail-update memory-ordering pair (release fence on the
producer, the device's implicit load-acquire on the doorbell MMIO)
matches the VirtIO 1.2 §2.9.3 driver-notification contract.

---

## System Sleep

devmgr takes the driver into a sleep with `SUSPEND` and back with `RESUME`
([docs/power-management.md](../../../../docs/power-management.md#devices) § Devices). A control
thread (`driver_power::start`) alone receives them, passes each to the service loop as a request on
the service endpoint, and answers devmgr with what the loop answered. The loop alone touches the
device and the queue, so it takes them down and sets them up itself, between two requests.

**`SUSPEND`.** The loop tries the service endpoint before every other, so it takes the verb once the
request in service has ended: a transfer in flight completes and is answered first. The control
thread waits `driver_power::DRAIN_BOUND` for the loop. Past it the kernel withdraws the verb, devmgr
is answered `BUSY`, which aborts the sleep, and the loop goes on serving. In the loop the driver

1. resets the device and waits for the reset to be acknowledged, after which the device reaches no
   memory and raises no interrupt;
2. has the interrupt-service thread acknowledge what was delivered so far and stop;
3. unbinds a wired line. Another disk on it is suspended later, and each of its interrupts until
   then would leave a binding of this driver owing an acknowledgement, upon which the kernel refuses
   the sleep. A binding goes with its `Interrupt` capability, so the driver binds a derivation of
   the one devmgr gave it, and deletes that here. It first derives the one it binds next, and
   answers `FAILED` if it cannot, so that it needs no memory for it after the wake. An MSI-X vector
   is the device's alone and stays bound.

A device that does not acknowledge the reset is answered `FAILED`, and serves nothing until a
`RESUME`.

**While the device is down** the loop receives on the service endpoint alone. A partition's holder,
a filesystem driver or swapd, has its requests queued on the grant's own endpoint, where they wait.
On the service endpoint everything that needs no device is served: the geometry, a partition's
registration and its retirement, a region's registration, unregistration and state, and what the
sweeper and the devmgr thread send. A transfer, which there is vfsd's read of a partition table, is
answered `REGION_PENDING`, and so is the state of a region that serves otherwise. The devmgr thread
runs on: a `DMA_MAP` or `DMA_UNMAP` that devmgr holds back until its IOMMU driver serves again keeps
neither verb waiting.

**`RESUME`.** The driver sets the device up as at its start: reset, features, geometry, the vectors,
and the queue over the rings it has, which it zeroes once the reset is acknowledged. The rings' and
the regions' device addresses stand, since devmgr keeps the mappings. A device that accepts other
features, or reports another geometry or a smaller queue, is not the one the clients hold, and the
answer is `FAILED`, as for one that does not come back. A wired line is bound again after that, and
the interrupt-service thread starts again last. A `RESUME` to a loop whose device serves changes
nothing and succeeds. The control thread passes every one on, because the loop can have taken a
`SUSPEND` just as its bound passed: it is then down although devmgr was answered `BUSY`, and the
`RESUME` that follows every refusal brings it back.

A driver that lost a request before the sleep (§ DMA Discipline) resets the device again and stays
failed: its clients go on being answered `DEVICE_FAULT`, and both verbs succeed.

---

## CSpace headroom

The driver keeps three capabilities for each region, the liveness Notification's until the region
is settled, and one for each partition grant, so its
`CSpace`'s slots grow with its clients. The service loop holds its headroom above a low-water mark
before each registration, of a region or of a partition, and before it unbinds a wired line
(§ System Sleep), through `std::os::seraph::CSpaceHeadroom`, whose rule
[runtime/ruststd/README.md](../../../../runtime/ruststd/README.md) § CSpace slot headroom states:
below `CSPACE_LOW_WATER`, the slots one registration takes, it funds the slot-page pool from memmgr
for `CSPACE_TOPUP_SLOTS` ([`headroom.rs`](src/headroom.rs); values:
[docs/limits.md](../../../../docs/limits.md)). When memmgr refuses the top-up and the free slots do
not cover the registration, it is refused with nothing taken, a region's with `REGION_LIMIT` and a
partition's with `REGISTER_REJECTED`, and every transfer goes on being served, since none takes a
slot. The driver's other threads register nothing; the slot or two their runtime can take, for the
heap or for logd's endpoint after its restart, are within the mark, which counts a whole message's
capabilities for each of the runtime's three grants.

---

## Slow requests

While a request is in flight the request path checks the used ring at least once a second
(`COMPLETION_CHECK`), whether an interrupt signals it or not, and the interrupt-service thread
records the time of each interrupt it relays. A region transfer that takes one second or longer,
from its submission to the device to its completion, or whose completion a check found with no
interrupt, is logged before its reply as a warning that says where its time went (one line, wrapped
here):

```text
slow request: write blocks=1 sector=136304 badge=0x1000000000000003 time=35279 ms
    completion=interrupt waits=36 cause=device empty_at=35001 ms relay_at=35278 ms max_gap=1001 ms
```

The badge is the region cap's (of the region kind). Each time is measured from the submission:

| Field | Value |
|---|---|
| `completion` | What ended the last completion wait before the completion was found: `interrupt`, an interrupt the interrupt-service thread relayed; `wait-end`, the wait's end with no signal; `wait-failed`, a failed wait; `first-poll`, no wait at all |
| `waits` | The completion waits made |
| `empty_at` | The last check that found the used ring without the completion, `none` when the first found it |
| `relay_at` | The interrupt relayed for the completion: one after the check before the one that found it, or in the 50 ms the request path gives a completion it found without one (`RELAY_GRACE_MS`), `none` when there was none |
| `max_gap` | The longest interval between two checks, the submission counting as the first |
| `cause` | The reading of the fields above |

`cause` names the layer that held the request:

- `device`: the device completed late. The ring held no completion at the check before the one
  that found it, and its interrupt reached the request path at once; or no completion came within
  the bound.
- `interrupt`: no interrupt signalled the completion. A check found it after a wait no interrupt
  ended, and none was relayed in the grace after. The interrupt did not reach the
  interrupt-service thread, or that thread did not run; the check recovered the request, and this
  line is the warning that says so.
- `wake`: the request path woke late. Its interrupt was relayed for at least half the request's
  time before the request path found the completion, or the request path went unchecked, past its
  one-second period, for at least half of the request's time.

A request still in flight five seconds after its submission (`STALLED_REQUEST`) is logged once
while it lasts, as a warning, at the first one-second check at or past that time. A boot log so
names a stalled request before a client's bound ends a call waiting on it when more than six seconds
of that bound are left at the request's submission. A client's bound starts at its call, before the
submission, and earlier block calls of the same call spend part of it: vfsd's 10 s bound on a call
that falls through to the root filesystem leaves four seconds for them, the usual case and not a
guarantee. vfsd's 5 s bound on a filesystem driver's answer to
`FS_UNMOUNT` starts before the filesystem driver submits its request, so it ends first and the line
follows it:

```text
request in flight: write blocks=1 sector=136304 badge=0x1000000000000003 time=5000 ms
```

The line says the device had not completed the request: the request is in QEMU, which the guest
cannot see into. A boot under `cargo xtask run --runs` keeps the host's view of it, the stall
record, which says whether the device took the request and what QEMU's threads and the host's I/O
were waiting on
([xtask § Stall record](../../../../xtask/README.md#cargo-xtask-run)).

A request lost after 50 seconds logs the slow-request line besides its own. A request takes
milliseconds otherwise; the one-second bound is a fifth of vfsd's bound on a filesystem driver's
answer to `FS_UNMOUNT` (`FS_UNMOUNT_TIMEOUT_MS`, 5 s, [docs/limits.md](../../../../docs/limits.md)),
the tightest bound a client puts on a call that waits on a filesystem driver and so on this driver,
since a filesystem request makes several block calls, and the five-second bound is that bound
itself. The fatfs driver logs a request it held too long, with the time its block calls took
([fat § Slow requests](../../../fs/fat/README.md#slow-requests)). A request the device completes
within its first wait adds four clock reads to its path and a check of the used ring after the
interrupt; the interrupt-service thread adds a clock read and a store to each interrupt it relays.
The driver starts its log sender at its start (`std::os::seraph::log::send_from_thread`,
[runtime/ruststd/README.md](../../../../runtime/ruststd/README.md#log-sender) § Log sender), so a
line logged before a reply waits on no log receiver while logd is down. The `blk-stall` case of
`cargo xtask test` holds a request at the device and withholds an interrupt on a booted system and
checks both lines
([xtask § The `blk-stall` case](../../../../xtask/README.md#the-blk-stall-case)).

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [services/drivers/docs/driver-model.md](../../docs/driver-model.md) | Driver lifecycle and capability delegation |
| [services/drivers/docs/virtio-architecture.md](../../docs/virtio-architecture.md) | VirtIO transport abstraction, virtqueue internals |
| [services/fs/docs/fs-driver-protocol.md](../../../fs/docs/fs-driver-protocol.md) | Filesystem-driver IPC; the filesystem drivers are clients of this driver |
| [services/swapd/docs/operation.md](../../../swapd/docs/operation.md) | The swap service, the other client: raw slot reads and writes through its partition cap (`BLK_GET_GEOMETRY`, `BLK_REGISTER_REGION`, `BLK_READ_REGION`, `BLK_WRITE_REGION`) |
| [docs/device-management.md](../../../../docs/device-management.md) | Driver lifecycle, DMA safety, security boundary |
| [docs/ipc-design.md](../../../../docs/ipc-design.md) | IPC semantics, endpoints, message format |
| [docs/capability-model.md](../../../../docs/capability-model.md) | Capability types, rights, delegation, badges |

---

## Summarized By

[Storage](../../../../docs/storage.md),
[Filesystem Driver Protocol](../../../fs/docs/fs-driver-protocol.md)
