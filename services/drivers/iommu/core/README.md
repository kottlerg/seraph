# iommu/core

The family-independent half of every IOMMU driver (`iommu-core`), a library each family's
driver binary links: what the driver takes from the resource list devmgr delivers it, the
`ipc::iommu_labels` service with its per-domain checks, the polled fault queue, the `TableStore`
the family's translation structures are built in, and the `Backend` trait the family implements.
A family's driver is its `main` and its `Backend`: VT-d's is [`iommu-vtd`](../vtd/README.md)
and the RISC-V IOMMU's is [`iommu-riscv`](../riscv/README.md), both building their tables in the
pages of [`iommu-store`](../store/README.md). The split, and devmgr's side of it, are specified in
[docs/device-management.md](../../../../docs/device-management.md#iommu-discovery-and-programming)
§ IOMMU Discovery and Programming.

- **Delivery.** The driver receives the resource list of `driver_binding::resources`
  ([docs/driver-binding.md](../../../../docs/driver-binding.md#matching) § Matching): one group per
  remapping unit, in unit-index order, each the unit's round (its PCI segment, whether it translates
  every function of its segment no other unit names, how a restarted instance finds the unit
  (`FLAG_ADOPT`, `FLAG_REBUILD`), its anchor, one Memory cap, and its scope, each function or
  bridged bus range devmgr resolved from the firmware's description of it), then the unit's register
  `Mmio` range and, when devmgr gives it one, its fault interrupt; then the end round with the
  driver's service endpoint and its devmgr query cap. `Delivery::from_list` refuses any other shape:
  no unit or more than `MAX_IOMMU_UNITS`, a resource before the first unit, a unit without exactly
  one register range of 1 to `MAX_UNIT_REGISTER_PAGES` whole pages, an `IoPort`, more than one
  interrupt per unit, units that state different starts, a missing endpoint, or a DMA capability.
  The driver reads no firmware table.
- **Service.** The receive loop checks every request against `iommu_labels::TABLE`, the request
  gate's table ([docs/ipc-design.md § Request
  Contract](../../../../docs/ipc-design.md#request-contract)), and refuses one it does not admit,
  its caps deleted. Before the backend runs, the service checks the unit or domain the request
  names, that an `ATTACH`'s requester ID is one the unit translates (the first unit whose scope
  names it, else its segment's catch-all unit), that a `MAP`'s cap is a Memory cap with the rights
  its access needs, that a range is page-aligned, nonempty, within the unit's width, and clear of
  the domain's other ranges, and the bounds on domains and ranges
  ([docs/limits.md](../../../../docs/limits.md)). It keeps a mapped cap while its range is installed
  and deletes it at `UNMAP`, at `BLOCK`, or at once on a refusal. A `MAP_HELD` range, one devmgr
  recorded and holds the frames of, comes with its physical address and no cap, is taken only by a
  driver that takes a replay, until its `COMMIT`, with the checks of a `MAP`, and is withdrawn like
  one by `UNMAP` and `BLOCK`. A `MAP_RESERVED` range, a firmware-reserved range devmgr names by its
  physical address, is installed at that address, read-write, with no cap; `UNMAP` refuses it and
  `BLOCK` withdraws it. A `MAP_MSI` page, an interrupt file devmgr names by its physical address, is
  installed the same way by the family's backend, under a bound of its own; VT-d's backend refuses
  it. A function attached twice keeps its first domain; domain ID 0 is never given. An `ATTACH`
  names the handle (`data[2]`) and the domain ID (`data[3]`) to take, 0 for either to have the
  driver pick the handle or the lowest free ID, and replies the handle and the domain ID
  (`data[1]`); a handle or an ID another domain holds, or one the unit does not have, is refused. A
  unit whose backend times out is treated as failed and refuses every later request.
- **Interrupt remapping.** `REMAP_SETUP` sets up one remapping table for every unit, of a power of
  two of entries up to `MAX_REMAP_ENTRIES`, once (0 entries turns it off again), in the zeroed,
  physically contiguous memory of the Memory cap devmgr gives in `caps[0]` (at least 16 bytes an
  entry), which the backend keeps, and replies whether
  its destinations are 32-bit; it is refused while the units translate more than one PCI segment,
  since an entry names its requester by a source ID with no segment; `REMAP_SET` and `REMAP_CLEAR`
  name an entry below the table's size, and a set's destination, vector (16 and above), trigger,
  and source ID are checked within their widths before the backend runs. The RISC-V IOMMU's
  backend refuses the setup, its MSIs being reached through `MAP_MSI`. A remapping command that
  times out, one that turns remapping off included, answers `HARDWARE_TIMEOUT` and fails the
  remapping: every later remapping request but one to turn it off is refused.
- **Faults.** A thread of the driver's own polls the units' fault records every `FAULT_POLL_MS`
  into a bounded queue, and `TAKE_FAULTS` polls once more and hands devmgr the oldest, each with
  the unit's reason code in 16 bits (VT-d's 8-bit fault reason, the RISC-V IOMMU's 12-bit
  `CAUSE`) and the faulting address, or the handle a blocked remapped interrupt named.
- **Table pages.** Every family's tables are 4 KiB pages of 64-bit words a unit reads by physical
  address. The family's walks run over a `TableStore`: the driver's is `iommu-store`, the host
  tests' a heap store.
- **Physical bases.** A `MAP` request carries a driver's frames, whose caps lack the Memory `Phys`
  right, so `KernelCaps` reads their physical bases presenting a credential: a page the driver
  takes from memmgr at startup (`KernelCaps::new`), which keeps the right because devmgr spawns
  the driver phys-class. A `MAP_HELD` names the base devmgr read the same way
  ([docs/device-management.md](../../../../docs/device-management.md#physical-addresses)
  § Physical Addresses).
- **Slots.** The driver keeps the cap of each mapped range, so its `CSpace` grows with the ranges
  every device holds. A `MAP` first asks its `CapOps` for room (`CapOps::room`; the driver's is
  `iommu_store::headroom`), and is refused with `OUT_OF_RESOURCES`, its cap deleted, when there is
  none, so the driver keeps the slots its next receive needs.
- **Setup.** The driver programs every unit empty and turns translation on before it reports
  ready; a unit that fails turns every unit's translation off again (VT-d's translation enable
  cleared, a RISC-V IOMMU returned to Bare), so a driver whose setup fails leaves no device
  blocked. A driver that dies after a unit's translation is on leaves the unit translating through
  its tables, which devmgr's restarted instance adopts (Restart below).
- **Rebuild.** After a system sleep the units have lost their state. devmgr starts the driver with
  `FLAG_REBUILD` on its units: the backend programs them as at boot (`Start::Reset`), and the
  service takes devmgr's replay (`Units::replays`), which builds each domain and the remapping table
  in place. `COMMIT` ends the replay without a call to the backend. A driver whose units all still
  translate and remap interrupts adopts them instead (`Units::adopt_standing`; Restart below). No
  function has its bus mastering on meanwhile. A set-up anew that fails before the driver reports
  ready turns every unit's translation off, as a failed setup does; one that fails later leaves the
  units translating through the driver's tables, whose pages devmgr keeps. When no attempt succeeds
  devmgr fails the IOMMU and leaves the bus mastering of the devices it confined off
  ([docs/power-management.md](../../../../docs/power-management.md#devices) § Devices).
- **Restart.** A driver devmgr restarts starts with `FLAG_ADOPT` on its units (`Start::Adopt`,
  `Units::start`), and each unit must be translating from its anchor, or the backend refuses it and
  the driver does not report ready. The backend leaves translation, and on VT-d interrupt remapping,
  on, replaces only the unit's queues, and builds every attach under a staging root of its own, so
  the unit keeps translating through the dead instance's tables. devmgr replays its records in: each
  `ATTACH` names the handle and domain ID the function held, a `REMAP_SETUP` gives the table the
  units already remap from, which the backend adopts as it stands, and a `REMAP_SET` is recorded. A
  `REMAP_SETUP` after the commit gives a new table (`Start::adopts_table`). `COMMIT`
  (`Backend::commit`), accepted once, copies each staged root entry into the unit's anchor by the
  write rule of `anchor.rs`, then invalidates each unit's translation caches, draining the device
  accesses in flight; on VT-d it then makes not present each remapping entry not set since the
  adoption, or turns interrupt remapping off when no `REMAP_SETUP` was made since. The rule orders
  each entry's stores so a unit reads the old or the new entry, both holding the same ranges under
  the same domain ID: a differing word alone is one aligned 64-bit store, a valid entry made not
  valid stores its valid word alone and keeps the others, a new one stores its valid word last, and
  an entry that differs in several words is made not valid and invalidated first. An entry not valid
  is filled with no invalidation before it, so an adoption first invalidates what the dead instance
  may have cleared and not invalidated (the RISC-V directory's entries, VT-d's remapping entries; a
  VT-d root entry is one word, which no unit reads in part), and a commit that fails refuses every
  later change. From the reply on no unit reaches a page of the dead instance's. A boot instance
  builds directly beneath the anchor.

The receive loop and the poll loop reach the one service through a lock the driver supplies, held
for one request or one poll. Under it a request that needs table pages the store lacks takes them
from memmgr, and a heap allocation may grow the heap (a memmgr call too); the poll waits those calls
out, and no call into devmgr is made under the lock. A line the backend or its store logs comes
under the lock and before the reply, so each driver starts its log sender at its start
(`std::os::seraph::log::send_from_thread`,
[runtime/ruststd/README.md](../../../../runtime/ruststd/README.md#log-sender) § Log sender): the
line is queued, and no reply waits on logd. A driver whose sender cannot be started sends its lines
as it logs them, warned once. A setup failure ends the driver through `std::process::exit`, which
drains the sender first ([docs/supervision.md](../../../../docs/supervision.md#setup-failure)
§ Setup Failure). Everything but the two loops is host-tested over a fake backend.

---

## Source Layout

```
iommu/core/
├── Cargo.toml
├── README.md
└── src/
    ├── lib.rs           # Crate root: the Backend trait, its errors, Access, a unit's limits,
    │                    #   a remapping entry
    ├── anchor.rs        # The write rule a restarted driver's commit copies a staged root entry
    │                    #   into an anchor by
    ├── delivery.rs      # What the driver takes from its resource list, the unit lookup
    ├── faults.rs        # The bounded queue of polled faults
    ├── service.rs       # iommu_labels handling, domain records, the receive and poll loops
    └── table.rs         # The TableStore every family's tables are built in
```

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/device-management.md](../../../../docs/device-management.md) | DMA safety model, DMA authorisation, IOMMU discovery and programming |
| [docs/limits.md](../../../../docs/limits.md) | The units, scopes, domains, ranges, remapping-table, and fault-queue bounds |

---

## Summarized By

[services/drivers/README.md](../../README.md)
