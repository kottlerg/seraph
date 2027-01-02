# shared/blk-server

The block contract, and the decisions every server of it makes on its clients' requests, whether
the server drives a device or serves a volume from other block capabilities.

The contract is one DMA IPC interface to a disk: registered regions, staging buffers a client
registers once, which the server maps for the device once and which each transfer names by a region
cap and an offset. Every LBA and count on it is in the disk's logical blocks, 512 to 4096 bytes.

---

## Source Layout

```
blk-server/
├── Cargo.toml
├── README.md
└── src/
    ├── lib.rs              # The crate's surface
    ├── geometry.rs         # Block size and capacity, the length bound of one transfer, and a
    │                       #   volume's blocks on the disk below it
    ├── grants.rs           # Partition grants, what a badge reaches, and a grant's retirement
    ├── jobs.rs             # The queue of the thread that maps and unmaps the regions
    ├── outcome.rs          # How a request on the storage ended, and the reply code it gives
    ├── regions.rs          # Registered regions: identifiers, badges, states, bounds, spans
    ├── sweep.rs            # The event queues the regions' liveness bindings post to
    └── transfer.rs         # Whether a registration, a transfer, a flush or a request for one of
                            #   the server's disks is carried out, and on which blocks
```

`no_std` with `alloc`. It makes no syscall and holds no capability: a server keeps its own beside
each grant and region, and the crate hands them back when one ends. Host-tested
(`cargo xtask test`).

---

## Consumers

| Consumer | What it serves |
|---|---|
| [`services/drivers/virtio/blk`](../../services/drivers/virtio/blk/README.md) | A VirtIO block device, its regions mapped for the device through devmgr |

---

## Capabilities

A server serves two kinds of endpoint. The **service endpoint** is the one it was started with; for
a device's driver, the one devmgr made. Each partition grant has a **grant endpoint** of its own,
which the server makes at the registration as a derivation child of the service endpoint
(`SYS_CAP_CREATE`'s anchor), so a revoke of the service endpoint takes every grant endpoint and
every cap minted from one with it. A request on an un-badged cap reaches nothing. The
kernel-supplied badge says what a cap is:

1. **Whole-disk cap** (on the service endpoint, a client badge carrying `MOUNT_AUTHORITY`, right
   0, over the disk's identity, `blk_labels::disk_badge`): disk 0's is minted by devmgr on
   `QUERY_DEVICE` on the `block` class and held by blockd, and a later disk's by the server
   (§ Label 13). Reads and writes are bounded only by the disk's capacity. Permitted to issue
   `REGISTER_PARTITION`.
2. **Grant cap** (on the service endpoint, `blk_labels::grant_badge`: the grant kind, kind 3, over
   the grant's identity): returned by `REGISTER_PARTITION` and kept by vfsd, to which the
   registrant, blockd, hands it. It serves `BLK_RETIRE_PARTITION` alone.
3. **Partition cap** (on the grant endpoint, `blk_labels::partition_badge`: a client badge with no
   right over the grant's identity, one per registration, never reused, within the 48-bit identity
   field): returned by `REGISTER_PARTITION` beside the grant cap; vfsd hands it to the partition's
   holder. The kernel rejects re-badging a badged source, so no caller derives a partition cap
   itself. Reads and writes are bounded by the LBA range registered for the badge, and a read-only
   grant's serves no write and no flush.

A whole-disk cap and a partition cap may register regions (`BLK_REGISTER_REGION`). Each region
gets its own **region cap**, a `SEND` the server mints on the endpoint the registration came on,
with a region badge (`blk_labels::region_badge`): of the region kind (kind 1), over the region's
identity. The request gate admits only the four region labels on a region cap, and those labels on
no other; the cap names its one region, bounded by the range and the access of the badge that
registered it; every holder of a partition cap shares the partition badge, so the partition badge
alone names no region. The badges of the kinds never collide. Each registration takes a fresh
identity from a counter that only grows, so a region cap of an ended registration names nothing.
The badges of a fourth kind (`blk_labels::DRIVER`, kind 2) are held only by a server's own threads,
and no label of the contract is served on one.

---

## Grants and regions

A partition grant is one registration of a range, named by its identity. A server keeps the grants
and the regions registered through them in one model, `Grants`, whose host tests drive it:

- A grant is **registered** from the `REGISTER_PARTITION` that makes it until the
  `BLK_RETIRE_PARTITION` sent on its grant cap, then **retired**. A registration whose reply does
  not reach its caller (the caller is gone, or its `CSpace` cannot take the caps, which the server
  then deletes) is retired before the server serves its next request, since no cap names it and no
  `BLK_RETIRE_PARTITION` can. Each registration takes a fresh identity from a counter that only
  grows, a range already registered included, so a retired identity is never used again by this
  server. A new server serves a new service endpoint, which no cap of the old one reaches.
- A grant's access, read-only or read-write, is set at its registration and holds for its life. It
  is the partition's whole bound on writing: no cap of a read-only grant, of the partition or of a
  region, writes a block or flushes the disk, whatever its holder asks.
- A region belongs to the one badge it was registered through, a partition badge or a whole-disk
  badge, and cannot outlive a partition grant: the retire unregisters every region of the grant, as
  `BLK_UNREGISTER_REGION` does, before its reply.
- A region is **pending** from its registration, until it is known whether the device can be given
  it, and then **mapped** or **refused**. A pending or refused region serves no transfer. It holds
  its place among its badge's regions until it is unregistered.
- No request of a retired grant's holder is served, whenever its sender sent it. The partition cap
  and the region caps of a grant reach its grant endpoint alone, and the retire takes that endpoint
  out of the server's wait set before its reply. A request already queued there fails once the
  server deletes the endpoint, and a cap of it names nothing from then on.

The holder of the grant cap cuts the range's holder off with `BLK_RETIRE_PARTITION` on it, and
then deletes that cap. The range's holder cannot retire the grant: its caps carry other kinds. To
grant the range again the registrant registers it again. After the retire the cut-off holder reaches
nothing, and the next holder's identity and endpoint are others, so nothing the cut-off holder sent
reaches the next grant. vfsd holds the grant caps, and blockd registers for it
([namespace-composition.md](../../services/vfsd/docs/namespace-composition.md#revocation) §
Revocation). A whole-disk badge is not retired: its cap ends with the server's service endpoint, and
no granter grants it again.

At most `MAX_GRANTS` (1023) grants stand at once, a retired one counted until its endpoint is
deleted and none of its regions is unsettled: the wait set holds 1024 members, one of them the
service endpoint. A registration past it is refused `REGISTER_REJECTED`. vfsd keeps at most one
grant of each partition it found, and takes 256 a disk at most (`MAX_PARTITIONS`,
[docs/limits.md](../../docs/limits.md)), so it does not reach the bound.

How a server orders the requests on its endpoints, maps a region for its device, notices that a
region's client is gone, and deletes what an ended grant or region leaves is its own. virtio-blk's
are in its README ([§ Service order](../../services/drivers/virtio/blk/README.md#service-order),
[§ DMA Discipline](../../services/drivers/virtio/blk/README.md#dma-discipline)).

---

## Durability

A completed write is not by itself durable: the disk may hold it in a volatile cache, and may make
the writes it holds durable in any order, until a flush. The contract gives a client two ways to
say what has to be durable, and a disk that can do neither refuses both:

- **`BLK_FLUSH`** makes every write completed before it durable, and then replies (§ Label 12).
- **`WRITE_FUA`** on a write makes that write alone durable before its reply (§ Label 8).

A server never answers either with success when the disk below it gives no such guarantee; it
answers `NO_FLUSH`, and the client decides whether to serve on. A server that caches or remaps
writes itself carries its own state to the disk below with them, so that a success means the same
at every depth of a stack.

---

## Messages

All operations use `SYS_IPC_CALL` (synchronous call/reply). Labels are defined in
`shared/ipc::blk_labels`; error codes in `shared/ipc::blk_errors`.

A server's request gate ([docs/ipc-design.md](../../docs/ipc-design.md) § Request Contract) checks
every request against `blk_labels::TABLE` before a handler runs. A request whose label the contract
does not define (3 and 4 among them, which name no request), whose badge is of another kind than its
label's or lacks the right it needs, or whose data words and caps are not the counts stated below is
answered `ipc::gate::REQUEST_REFUSED`, its caps deleted.

### Label 2: `REGISTER_PARTITION`

Register a partition LBA range of the disk the whole-disk cap names, and receive a `SEND_GRANT` cap
scoped to it and the cap that retires it. Admitted only on a `MOUNT_AUTHORITY`-badged cap (a
whole-disk cap). Each registration is a new grant under a fresh identity, a range already registered
included, until `BLK_RETIRE_PARTITION` retires it, or until the reply carrying its caps fails to
reach the caller (§ Grants and regions). The server's table holds one entry per live grant and grows
with them, up to `MAX_GRANTS`. A registration that fails leaves no grant, no endpoint in the wait
set and no cap.

**Request:**

| Field | Value |
|---|---|
| label | 2 |
| data[0] | Base LBA |
| data[1] | Length in blocks (`>= 1`; base + length within the disk's capacity) |
| data[2] | What the grant may do for its life: `PARTITION_READ_ONLY` (1), or `PARTITION_READ_WRITE` (3), which serves the writes and the flush too |

**Reply:**

| Field | Value |
|---|---|
| label | 0 (success), or `REGISTER_REJECTED` (4) for a range that is empty or past the capacity, an access that is neither value, or a grant the server cannot make, one past `MAX_GRANTS` included |
| caps[0] | On success, the partition cap: `SEND_GRANT` on the grant's endpoint |
| caps[1] | On success, the grant cap: `SEND` on the service endpoint, serving label 10 alone |

### Label 5: `BLK_GET_GEOMETRY`

Report the disk's logical block size and the caller's addressable length. Callable with a
whole-disk or a partition cap, whatever its access: a `MOUNT_AUTHORITY` badge addresses the whole
disk, a partition badge its registered range. blockd reads the block size before it reads the GPT,
and fatfs before it reads the BPB; the geometry is fixed for the server's life.

**Request:**

| Field | Value |
|---|---|
| label | 5 |

**Reply:**

| Field | Value |
|---|---|
| label | 0 (success), or `OUT_OF_BOUNDS` (3) for a badge naming no range |
| data[0] | On success, the logical block size in bytes (a power of two, 512 to 4096) |
| data[1] | On success, the length in blocks: the disk's capacity, or the partition's length |

### Label 6: `BLK_REGISTER_REGION`

Register a staging buffer. Sent on a partition or whole-disk cap. The server checks the Memory cap,
admits the region and answers, then has it mapped for the device once with the access the request
names (a device's driver by devmgr's `DMA_MAP`). It signals the result on the region's liveness
Notification, and keeps the Memory cap, and the mapping, until the region is unregistered: by
`BLK_UNREGISTER_REGION`, by the `BLK_RETIRE_PARTITION` of the grant it was registered through, by
the end of the client's lease (the last copy of the liveness cap outside the server is gone, its
process having died or deleted it), by the next transfer after the client revoked the Memory cap it
registered, or by the withdrawal of the server. The client keeps its own copy of the Memory cap, and
keeps only the partition's own data in the region: the device may write it for the whole
registration, so the client copies data out once before it parses or checks it.

The server signals one of three bits (`blk_labels`) once it knows whether the region is mapped:

| Bit | Name | Meaning |
|---|---|---|
| 0 | `REGION_READY` | The region is mapped and serves transfers |
| 1 | `REGION_REFUSED_LIMIT` | The mapping was refused at a bound; a transfer and `BLK_REGION_STATE` are answered `REGION_LIMIT` |
| 2 | `REGION_REFUSED_FAULT` | It was refused for another reason; they are answered `DEVICE_FAULT` |

Until then they are answered `REGION_PENDING`. A region that ends first gets no result, only its
end's bit (§ Label 9). A refused region stays registered, and counts, until its client unregisters
it or drops the liveness cap. A client waits with `ipc::blk_region::mapped`, which looks for the
signal in rounds of one second and asks `BLK_REGION_STATE` between them: a thread parked on a
Notification is not woken when the server dies, and that call then fails.

**Request:**

| Field | Value |
|---|---|
| label | 6 |
| data[0] | The device's access: `REGION_DEVICE_READS` (1), the device only reads the region, which serves `BLK_WRITE_REGION` alone; or `REGION_DEVICE_READS_WRITES` (3), which serves both transfer labels |
| caps[0] | Memory cap over the region, `MAP`, and `MAP | WRITE` for access 3; the server keeps it (the caller keeps a copy) |

**Reply:**

| Field | Value |
|---|---|
| label | 0 (success) or one of the error codes below |
| caps[0] | On success, the region cap: a `SEND` on the endpoint the request came on, naming this region alone |
| caps[1] | On success, the liveness cap: a derivation, with `WAIT` alone, of a Notification the server made for the region and signals its client on; the registration ends once no copy of it is left outside the server |

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 3 | `OUT_OF_BOUNDS` | The badge is neither a whole-disk badge nor a registered partition's |
| 5 | `INVALID_MEMORY_CAP` | The cap is absent, not a Memory cap, empty, or missing the rights the access needs; or `data[0]` names no access |
| 7 | `DEVICE_FAULT` | The server has failed stop after a lost request |
| 8 | `REGION_LIMIT` | The partition already holds `MAX_REGIONS_PER_PARTITION` (4) live regions, or `MAX_UNSETTLED_REGIONS` (8) with the ended ones the server has not settled yet, or the server could not fund the region's table entry, its liveness watch, room for its end or capabilities |

A refused request deletes the Memory cap it carried. Under a device's driver `REGION_REFUSED_LIMIT`
reports devmgr's bounds: `TOO_MANY_MAPPINGS` at its `MAX_MAPPINGS_PER_DEVICE`, and
`OUT_OF_RESOURCES` for a region larger than its `MAX_MAPPING_BYTES` or for want of device address
space or memory.

### Label 7: `BLK_READ_REGION`

Read blocks of the region's partition into the region. Sent on a region cap. The device writes them
at the region's mapped address plus the offset, and the server asks no other service for anything.

**Request:**

| Field | Value |
|---|---|
| label | 7 |
| data[0] | Starting LBA, relative to the base of the partition that registered the region |
| data[1] | Block count (`>= 1`) |
| data[2] | Byte offset in the region, a multiple of the logical block size |

**Reply:** label 0 (success) or one of the error codes below; no data, no cap.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 1 | `DEVICE_STATUS_IOERR` | The device failed the request (`VIRTIO_BLK_S_IOERR`) |
| 2 | `DEVICE_STATUS_UNSUPP` | The device does not support the request (`VIRTIO_BLK_S_UNSUPP`) |
| 3 | `OUT_OF_BOUNDS` | The cap names no live region, or the run leaves the partition; or the Memory cap the server kept for the region no longer answers `cap_info`, its client having revoked the cap it registered, and the server has unregistered the region as label 9 does, before the device was asked |
| 5 | `INVALID_MEMORY_CAP` | The offset is not a block multiple, the run passes the region's end, the count is 0 or past the longest transfer (`Geometry::transfer_len`), or the region is one the device only reads |
| 7 | `DEVICE_FAULT` | No usable completion: the request could not be queued, the device answered with a status it does not define, or the device lost the request; after a lost request, every later request; or the region's mapping was refused for a reason other than a bound. The region stays registered |
| 8 | `REGION_LIMIT` | The region's mapping was refused at a bound |
| 9 | `REGION_PENDING` | The region serves no transfer yet: its mapping has not been answered, or a system sleep holds the device. The server has not failed, and nothing was transferred |

### Label 8: `BLK_WRITE_REGION`

Write blocks of the region's partition from the region. Either access of the region serves it. The
request is the words of `BLK_READ_REGION` with label 8, and one more:

| Field | Value |
|---|---|
| data[3] | The write's flags: `WRITE_FUA` (bit 0), or 0 |

With `WRITE_FUA` the write is durable before its reply (forced unit access). The flag says nothing
of any other write, one completed before it included. Without it the write is durable once a later
`BLK_FLUSH` has succeeded (§ Durability).

The reply is `BLK_READ_REGION`'s, with its error codes and these, each answered before a block is
written:

| Code | Name | Meaning |
|---|---|---|
| 10 | `READ_ONLY` | The region was registered through a read-only partition grant |
| 11 | `NO_FLUSH` | The write carries `WRITE_FUA`, and the disk cannot say when a write is durable |
| 12 | `UNKNOWN_FLAG` | `data[3]` carries a bit no flag names |

A `WRITE_FUA` write answered with any other error may be on the disk, durable or not: the write may
have completed and what makes it durable failed.

### Label 9: `BLK_UNREGISTER_REGION`

Unregister the region. Sent on its region cap, with no data word. The server takes the region from
its table before the reply, so a later request on a copy of its region cap is answered
`OUT_OF_BOUNDS`. It then has the mapping withdrawn (a device's driver by `DMA_UNMAP`, which replies
once the device reaches none of the region's frames) and signals the outcome on the liveness
Notification:

| Bit | Name | Meaning |
|---|---|---|
| 3 | `REGION_WITHDRAWN` | The device reaches no frame of the region |
| 4 | `REGION_NOT_WITHDRAWN` | The mapping was not withdrawn: the device may still reach the frames |

The reply says neither. A client that puts other data in the frames itself waits for
`REGION_WITHDRAWN` first (`ipc::blk_region::withdrawn`), and leaves them alone after
`REGION_NOT_WITHDRAWN`. One that gives them back to memmgr need not wait: devmgr's hold keeps them
out of memmgr's pool until the device reaches none of them. Every way a region ends is signalled
so, before its caps are revoked, and a region that was never mapped is signalled
`REGION_WITHDRAWN`.

After the signal the server deletes the Memory cap it kept and revokes every copy of the region cap,
and a call on such a copy then fails. The server leaves the liveness cap to its client, so the
outcome is there to be read whenever the client looks, and the client deletes the cap itself; until
every copy is gone the region counts against its badge's `MAX_UNSETTLED_REGIONS`. Served after the
server has failed stop too. Reply: label 0 (success), or `OUT_OF_BOUNDS` (3) for a cap naming no
live region (a second unregistration included).

### Label 10: `BLK_RETIRE_PARTITION`

Retire the partition grant whose grant cap the request is sent on, with no data word (§ Grants and
regions). The server takes the grant from its table and its endpoint from the wait set, so it
serves no request on the partition cap, on a region cap of the grant or on a copy of either, those
already queued included, and unregisters every region registered through the grant as
`BLK_UNREGISTER_REGION` does, all before the reply. The reply does not say that the device reaches
none of their frames: each region's liveness Notification does, to the holder. Once each region's
outcome is signalled, the server deletes the grant's endpoint with every cap minted from it, and the
caps of its regions: a call queued on the endpoint then fails with `NoReceiver`, and a later one
with `InvalidCapability`. Served after the server has failed stop too. Reply: label 0 (success),
whether or not the grant held a region; or `OUT_OF_BOUNDS` (3) for a retired grant's cap (a second
retire included).

A server that died before the retire took its grants and regions with it. For a device's driver,
devmgr withdraws it and revokes its service endpoint, from which every grant endpoint and every cap
of a grant derives ([docs/device-management.md](../../docs/device-management.md#dma-safe-teardown)
§ DMA-Safe Teardown), so the registrant's call failing for the driver's death leaves nothing to
retire. A registrant whose retire is answered `OUT_OF_BOUNDS` holds the cap of a grant that an
earlier retire ended, its reply lost: its cut-off is complete. Any other failure may leave the grant
registered and its holder reaching the partition, and the registrant then grants the range to no new
holder.

A holder sees the same two errors when its grant is retired and when the server dies. Its reaction
is the same too: the device is lost to it for good, whichever of the two it was
([fs-driver-protocol.md](../../services/fs/docs/fs-driver-protocol.md) § Loss of the block device).

### Label 11: `BLK_REGION_STATE`

Ask how the region stands. Sent on its region cap, with no data word. The call reaches neither the
device nor any other service, and is served after the server has failed stop too. Reply: label 0 for
a mapped region; `REGION_PENDING` (9) for one whose mapping is not answered yet, and for a mapped
one while a system sleep holds the device; `REGION_LIMIT` (8) or `DEVICE_FAULT` (7) for a refused
one; or `OUT_OF_BOUNDS` (3) for a cap naming no live region.

### Label 12: `BLK_FLUSH`

Make durable every write the server completed before it took this request up. Sent on a whole-disk
or a partition cap, with no data word. It covers the whole disk, whoever wrote, and says nothing of
a write still in flight: a client that needs an order waits for its writes, sends the flush, and
sends the later writes after its reply.

**Reply:** label 0 (success) or one of these; no data, no cap. After any of them the writes the
flush was to cover are as durable as before it.

| Code | Name | Meaning |
|---|---|---|
| 1 | `DEVICE_STATUS_IOERR` | The device failed the flush |
| 2 | `DEVICE_STATUS_UNSUPP` | The device does not support it, though it offered it |
| 3 | `OUT_OF_BOUNDS` | The badge is neither a whole-disk badge nor a registered partition's |
| 7 | `DEVICE_FAULT` | No usable completion, or the server has failed stop, as for a transfer |
| 9 | `REGION_PENDING` | A system sleep holds the device; nothing was flushed |
| 10 | `READ_ONLY` | The cap is of a read-only partition grant |
| 11 | `NO_FLUSH` | The disk cannot say when a write is durable. The server's other requests are served |

### Label 13: `BLK_GET_DISK`

Ask a server for one of the disks it serves. Sent on disk 0's whole-disk cap, the one devmgr mints:
a server of several disks (a controller's namespaces, ports or logical units) serves them all on one
service endpoint, and the badge of a whole-disk cap says which disk it is of. Each disk has a
geometry, a partition table and grants of its own.

**Request:**

| Field | Value |
|---|---|
| label | 13 |
| data[0] | The disk's number, from 0 |

**Reply:**

| Field | Value |
|---|---|
| label | 0 (success), or `OUT_OF_BOUNDS` (3) for a number past the last disk, and on any cap but disk 0's |
| data[0..3] | On success, the disk's sub-location: where it sits beneath the server's controller, in the words below |
| caps[0] | On success for a disk past the first, its whole-disk cap: a `SEND_GRANT` on the service endpoint |

A client counts the disks by asking from 0 until `OUT_OF_BOUNDS`. The numbers are the server's own
and hold for its life; what names a disk across a restart is its sub-location beside the
controller's own location.

| Kind | data[0] | data[1] | data[2] | Text (`ipc::blk_location`) |
|---|---|---|---|---|
| The server's only disk | 0 | 0 | 0 | none |
| NVMe namespace | 1 | Namespace ID, neither 0 nor the broadcast value | 0 | `ns:<ID>` |
| SCSI logical unit | 2 | Target, 0 to 255 | LUN, 0 to 16383 | `scsi:<target>:<LUN>` |
| AHCI port | 3 | Port, 0 to 31 | 0 | `ahci:<port>` |
| USB logical unit | 4 | The ports from the root hub to the device, one byte each from the lowest, 0 past the last: 1 to 6 of them | LUN, 0 to 15 | `usb:<port>.<port>...:<LUN>` |

A client refuses a reply whose words are none of these (`SubLocation::from_words`).

---

## Summarized By

[Storage](../../docs/storage.md),
[services/drivers/virtio/blk/README.md](../../services/drivers/virtio/blk/README.md),
[Filesystem Driver Protocol](../../services/fs/docs/fs-driver-protocol.md)
