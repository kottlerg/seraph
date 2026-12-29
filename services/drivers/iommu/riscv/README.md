# iommu/riscv

The RISC-V IOMMU driver (`iommu-riscv`): the separate driver process that programs RISC-V IOMMUs
(RISC-V IOMMU Architecture Specification v1.0) for devmgr. devmgr discovers each IOMMU that is a PCI
function through the ACPI RIMT, turns on the function's memory decode and bus mastering, delivers
the first page of its BAR 0, which holds every register, to this driver in its resource list,
with the IOMMU's anchor page, keeping its own register cap for a restart, and drives it
over `ipc::iommu_labels` from behind its DMA endpoint, so device
drivers keep the `devmgr_dma_labels` contract whichever IOMMU sits behind it
([docs/device-management.md](../../../../docs/device-management.md#iommu-discovery-and-programming)
§ IOMMU Discovery and Programming). It is riscv64 only, and ships as a boot module, since it must
confine the root disk before the disk's driver maps a ring; it carries a declaration in the ELF note
section `.note.seraph.driver` (IOMMU family `rimt`), which devmgr matches against the IOMMU family
record in a pass of its own, delivering it the units in its resource list. The delivery decode,
the request checks, and the fault queue are [`iommu-core`](../core/README.md)'s, and the table
pages [`iommu-store`](../store/README.md)'s; this crate is the RISC-V IOMMU `Backend`.

The driver runs each IOMMU with first-stage translation only, the second stage Bare, since the
system runs no guests:

- each IOMMU gets a one-page command queue (256 commands) and a one-page fault queue (128 records),
  their interrupts left disabled, and a device directory deep enough for every 16-bit PCI
  requester ID (two levels with 32-byte device contexts, three with the 64-byte ones an IOMMU
  offering `MSI_FLAT` uses), tried in that order and kept at the first depth the IOMMU retains;
- at a boot instance's setup an IOMMU left translating goes Off first, the queues are stopped and
  reprogrammed, every cached directory and translation entry is invalidated, and only then does
  `ddtp` select the empty directory, from which on every device the IOMMU translates reaches nothing
  until it is attached;
- each domain gets Sv48 page tables where the IOMMU offers them and Sv39 otherwise; a device may
  issue IOVAs one bit narrower than the format (47 or 38 bits), since a zero-extended address with
  the format's top bit set is not a valid virtual address;
- `ATTACH` writes the device's context (`tc.V`, the `iosatp` root, `ta.PSCID` as the domain ID), its
  valid word last, and invalidates its directory entry; `MAP` writes leaf entries readable,
  user-level (every device access without a supervisor process ID is), and accessed, and writable
  and dirty for a write mapping, since the IOMMU's own A/D updating stays off; `UNMAP` invalidates
  the page or the domain, and `BLOCK` clears the context's valid word alone and invalidates its
  directory entry and its domain, each ordering the device accesses before it (`IOFENCE.C` with `PR`
  and `PW`); a new valid entry needs no invalidation, since the IOMMU caches no invalid one;
- every command batch ends in an `IOFENCE.C` and is polled to completion within
  `COMMAND_TIMEOUT`, so the reply follows the hardware; a command error stops the queue and fails
  the IOMMU, as a timeout does; batching is [#772](https://github.com/kottlerg/seraph/issues/772);
- each register write is ordered after every structure store before it and before the next
  register write, and the fault records after the tail that publishes them and before the head
  that frees their slots, with the [`mmio`](../../../../shared/mmio/README.md) barriers, since on
  RISC-V a memory fence orders no device access; the fault queue, which the IOMMU writes, is read
  through a raw pointer only;
- faults are polled from the fault queue, since the IOMMU's interrupts are message-signalled
  ([#325](https://github.com/kottlerg/seraph/issues/325)), and reported with their 12-bit `CAUSE`
  and the faulting page;
- a setup that fails, or a driver that cannot report ready, returns every IOMMU to Bare, passing
  DMA through untranslated, so devmgr runs it unconfined.

Restart. A driver devmgr restarts adopts each IOMMU (`FLAG_ADOPT`): the IOMMU must be translating
through a directory rooted at its anchor, in the mode the dead instance chose; the backend waits for
the dead instance's commands to complete, replaces both queues with its own, leaving the mode as it
stands, invalidates every cached directory entry, and builds devmgr's replayed devices under a
staging root page of the same depth. `COMMIT` copies each staged root entry into the anchor (a
non-leaf entry is one word; a one-level directory's entry is a whole device context, made not valid
and invalidated first when more than one of its words changed), then invalidates every cached
directory entry and translation, ordering the device accesses before it. The faults the dead
instance had not read are dropped with its fault queue. A boot instance builds directly beneath the
anchor.

Rebuild. After a system sleep the IOMMUs have lost their registers, and devmgr starts a driver that
sets each up again as a boot instance does (`FLAG_REBUILD`): one found translating goes Off first,
its queues are reprogrammed, and `ddtp` selects the emptied anchor. The replay builds the devices
directly beneath it. The driver does not look for an IOMMU that kept its state, as the VT-d driver
does for its interrupt remapping: a RISC-V IOMMU remaps no interrupt, so setting it up anew takes
the route of no wired line. No device is resumed until that instance has answered `COMMIT`, and when
a setup fails for good, which returns every IOMMU to Bare, no device that was confined runs
unconfined ([docs/device-management.md](../../../../docs/device-management.md#iommu-driver-restart)
§ IOMMU Driver Restart).

The IOMMU reads its directory, tables, and queues coherently with the processor caches, as the
platform's PCI host declares (`dma-coherent`) and QEMU's `riscv-iommu-pci` does; the specification
states no coherence rule, and a platform whose IOMMU reads past the caches would need each table
write cleaned from them, which the driver does not do.

The library (`iommu_riscv`) holds the register fields, the commands, the fault record, the device
context, and the directory and page-table walks. They are host-tested, the walks over a
heap-backed `iommu_core::TableStore`.

---

## MSI Confinement

A device signals a message-signalled interrupt on riscv64 by writing the interrupt identity to the
`seteipnum` register of a hart's supervisor-level IMSIC interrupt file
([#325](https://github.com/kottlerg/seraph/issues/325)). Behind a RISC-V IOMMU that write is a
device request like any other: the device's first stage translates it, so a device reaches only the
interrupt files its domain maps; an MSI to any other faults, reported as every other fault is.
`MAP_MSI` maps one file's page into a domain at its own address, read-write (a first-stage entry
cannot allow writes without reads), with no cap; `UNMAP` refuses it and the domain's `BLOCK`
withdraws it with the rest. devmgr maps the files of the harts a device's interrupt targets sit
on, so the device can write to those harts' supervisor-level files and to no other hart's, nor to
any machine-level or guest file (devmgr sends `MAP_MSI` before it enables a device's vectors, and
a device given none reaches no interrupt file). The confinement is per file: a device can write
any interrupt identity into a file it reaches, so a forged identity can signal another receiver on
that hart, or raise the kernel's IPI there, which carries no data: the hart looks for a shootdown
request and a runnable thread, and finds what is really there.

The IOMMU's MSI page tables (`msiptp`, available where the IOMMU offers `MSI_FLAT` and uses the
64-byte device context) stay Off. The specification requires `msiptp.MODE` Off whenever the second
stage is Bare, as the driver's is: MSI page tables map a guest's virtual interrupt files, the
recognized address being the output of the first stage. In flat mode they would confine a device
to whole files as the first stage does, so leaving them Off loses no confinement; using them would
mean translating each domain through the second stage instead of the first.

---

## Source Layout

```
iommu/riscv/
├── Cargo.toml
├── README.md
└── src/
    ├── lib.rs           # Library root (host-tested register, command, and table logic)
    ├── regs.rs          # Register offsets and fields, ddtp and queue encodings, commands,
    │                    #   fault-record decode
    ├── tables.rs        # Device directory and context; first-stage tables over a page store
    ├── main.rs          # Driver binary: bootstrap, register mapping, setup, the two loops
    └── backend.rs       # The RISC-V IOMMU Backend: setup, attach, map, unmap, block, fault poll
```

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/device-management.md](../../../../docs/device-management.md) | DMA safety model, DMA authorisation, IOMMU discovery and programming |
| [docs/limits.md](../../../../docs/limits.md) | The command bound, the queue sizes, and the IOVA width |

---

## Summarized By

[services/drivers/README.md](../../README.md)
