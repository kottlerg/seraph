# virtio/blk

VirtIO block device driver. It serves the block contract of
[`shared/blk-server`](../../../../shared/blk-server/README.md), which that README specifies, for
one device, disk 0 and the only one. Every LBA and count on the contract is in the device's logical
blocks: 512 bytes, or the size the device reports when it offers `VIRTIO_BLK_F_BLK_SIZE` (up to
4096, so 4Kn media serve in 4096-byte blocks). The driver converts to VirtIO's 512-byte request
sectors.

---

## Source Layout

```
virtio/blk/
├── Cargo.toml
├── README.md
└── src/
    ├── lib.rs                 # The device's geometry and sectors, a request's outcome, the
    │                          #   driver's own labels, request timing (host-tested)
    ├── line.rs                # The binding of a wired line, given up for a system sleep
    │                          #   (host-tested)
    ├── sleep.rs               # The hold of a system sleep, and the control thread's side of it
    │                          #   (host-tested)
    ├── request.rs             # The device's requests: their headers and chains, the features they
    │                          #   need, and a durable write's two (host-tested)
    ├── main.rs                # Driver entry, IPC service loop, region handlers, sweeper, reaper
    │                          #   and control threads, interrupt-service thread, fail-stop
    ├── device.rs              # The device's bring-up, at the start and after a sleep, and how it
    │                          #   is taken down for one
    ├── dma.rs                 # The devmgr thread: DMA_MAP and DMA_UNMAP of the regions
    ├── headroom.rs            # The driver's own CSpace held above its low-water mark
    └── io.rs                  # IoLayout (header + status DMA), a request's submission and its wait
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
Responsibilities](../../../devmgr/docs/responsibilities.md#responsibilities)). blockd
obtains a whole-disk `SEND_GRANT` cap through devmgr's `QUERY_DEVICE` on the `block` class SEND,
carrying `MOUNT_AUTHORITY`. The delegation chain is owned by
[docs/storage.md](../../../../docs/storage.md) § Capability Delegation Chain.

The driver is kept through a system sleep
([docs/power-management.md](../../../../docs/power-management.md#devices) § Devices): its
declaration says so, the end round also carries the RECV of its control endpoint, and § System Sleep
says how it takes devmgr's `SUSPEND` and `RESUME`.

The driver serves its clients on two kinds of endpoint, the service endpoint devmgr made and one
grant endpoint for each partition grant, by what the badge of the cap says
([shared/blk-server § Capabilities](../../../../shared/blk-server/README.md#capabilities)). The
badges of kind `blk_labels::DRIVER` are held only by three threads of the driver's own: the sweeper
and the devmgr thread (§ DMA Discipline), and the control thread (§ System Sleep).

### Service order

The service loop serves one request at a time. Before each it tries the service endpoint, and with
nothing there it takes the next ready endpoint of a wait set that holds the service endpoint and
every grant endpoint. The wait set returns its ready members in turn and puts one that is still
ready behind the others
([ipc-internals.md](../../../../core/kernel/docs/ipc-internals.md) § Wait Set), so:

- A request on the service endpoint waits for the request in service and for those ahead of it on
  that endpoint, and for no grant's backlog. The endpoint's senders are the holder of the whole-disk
  cap (blockd) and that of the grant caps (vfsd), whose threads each wait for the answer, and three
  threads of the driver's, each with one request there at a time: the sweeper, which sends one for
  each region whose liveness cap its client dropped, the devmgr thread, which sends one for each
  region devmgr answered for, and the control thread, which passes on devmgr's verbs. A region's
  registration was itself served before, so a holder makes neither send faster than its own turns
  let it register.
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
signal ([shared/blk-server](../../../../shared/blk-server/README.md) § Label 6 and § Label 9). What
waits is the regions behind that call, whose clients can ask how they stand (§ Label 11 there), and
the end of a retired grant's endpoint, on which no request is served any more: a call its cut-off
holder has queued there fails once the regions of the grant are unmapped.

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

## Internal labels: `SWEEP`, `MAPPED`, `SUSPEND` and `RESUME`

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

## Device requests

The driver makes three requests of the device (`VirtIO` 1.2 § 5.2.6): a read and a write of a run of
sectors, each a chain of the header, the data and the status byte, and a flush, a chain of the
header and the status byte alone.

**The flush.** The driver accepts `VIRTIO_BLK_F_FLUSH` when the device offers it, and logs which at
its start (`flush=negotiated` or `flush=not-offered` on the `disk:` line). What a completed write
is worth depends on it (§ 5.2.5.1, § 5.2.6.2):

- **Negotiated.** The device may hold a completed write in a volatile cache until a flush completes.
  `BLK_FLUSH` is one flush request, and its success says that every write the device completed
  before it is durable. `VirtIO` has no write that is durable by itself, so a `WRITE_FUA` write is
  the write and then a flush, which is sent once the device has completed the write with success.
  The two share the 50 seconds of one request, and each is a request of its own in the lines of §
  Slow requests.
- **Not offered.** The standard promises nothing of a completed write: the device may commit it at
  once, and may not. The driver answers `BLK_FLUSH` and a `WRITE_FUA` write `NO_FLUSH`, the write
  before the device sees it, and serves every other request.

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

The driver keeps one request in flight and waits for the completion of that chain, checking the used
ring and parking on the completion notification, for at most 50 seconds, checking the ring at least
once a second whatever signals it ([§ Slow requests](#slow-requests)). An interrupt-service thread,
the only waiter on the notification bound to the device's interrupt, signals the completion
notification: it runs virtio-core's `isr::serve_interrupts`. On the wired line that reads the ISR
and acknowledges every delivery at once, a request in flight or not, as a driver on a shared line
must ([driver-model.md](../../docs/driver-model.md) rule 5), and reads the ISR on a bounded timeout
too, so an interrupt whose edge was lost is still seen, and logs what the line's deliveries show:
its first delivery once (`interrupt: first delivery on the wired line`, which the shared-line
storage cell requires), a run of interrupts the timed read alone found at warn, and the line's
return after one ([virtio-core](../core/README.md)); on an MSI-X vector it relays each delivery. The
depth of 1 is the design: the service loop receives one request, waits for its completion, and
replies before it receives the next, so the virtqueue is sized to one three-descriptor chain (four
descriptors, one ring page). A device whose queue cannot hold three descriptors, those of a
transfer, is refused at setup: the driver logs and exits.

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
request in service has ended: a transfer or a flush in flight completes and is answered first. The
control thread waits `driver_power::DRAIN_BOUND` for the loop. Past it the kernel withdraws the
verb, devmgr is answered `BUSY`, which aborts the sleep, and the loop goes on serving. In the loop
the driver

1. flushes a device that serves a flush, since the sleep may take its power and with it every write
   in its cache, which no client knows to ask for. The flush has `driver_power::DRAIN_BOUND`. One
   that fails or outlasts it is answered `FAILED`, with the reset left to the `RESUME` that follows,
   which ends its chain;
2. resets the device and waits for the reset to be acknowledged, after which the device reaches no
   memory and raises no interrupt;
3. has the interrupt-service thread acknowledge what was delivered so far and stop;
4. unbinds a wired line. Another disk on it is suspended later, and each of its interrupts until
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
sweeper and the devmgr thread send. A transfer, which there is blockd's read of a partition table,
and a flush are answered `REGION_PENDING`, and so is the state of a region that serves otherwise.
The devmgr thread runs on: a `DMA_MAP` or `DMA_UNMAP` that devmgr holds back until its IOMMU driver
serves again keeps neither verb waiting.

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
records the time of each interrupt it relays. A request that takes one second or longer, from its
submission to the device to its completion, or whose completion a check found with no interrupt, is
logged before its reply as a warning that says where its time went (one line, wrapped here):

```text
slow request: write blocks=1 sector=136304 badge=0x1000000000000003 time=35279 ms
    completion=interrupt waits=36 cause=device empty_at=35001 ms relay_at=35278 ms max_gap=1001 ms
```

The request is a `read`, a `write` or a `flush`, whose `blocks` and `sector` are 0. The badge is
that of the cap the client sent it on: the region cap's for a transfer, and for a flush the
partition or whole-disk cap's, or the control thread's for the one of a sleep. Each time is measured
from the submission:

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
| [shared/blk-server/README.md](../../../../shared/blk-server/README.md) | The block contract this driver serves: its capabilities, grants, regions, durability and messages |
| [docs/device-management.md](../../../../docs/device-management.md) | Driver lifecycle, DMA safety, security boundary |
| [docs/ipc-design.md](../../../../docs/ipc-design.md) | IPC semantics, endpoints, message format |
| [docs/capability-model.md](../../../../docs/capability-model.md) | Capability types, rights, delegation, badges |

---

## Summarized By

[Storage](../../../../docs/storage.md),
[Filesystem Driver Protocol](../../../fs/docs/fs-driver-protocol.md)
