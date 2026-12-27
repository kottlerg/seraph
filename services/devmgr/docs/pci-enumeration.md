# PCI Enumeration

PCI device enumeration via ECAM MMIO: configuration space access, BAR
discovery, interrupt routing resolution, and device-to-driver matching.

---

## ECAM Configuration Space

PCI Express Enhanced Configuration Access Mechanism (ECAM) maps the 4 KiB
extended configuration space of each PCI function to a contiguous MMIO
region. devmgr locates every ECAM window itself, each as a
`firmware::EcamLocation` (`phys_base`, `size`, `segment`, `start_bus`,
`end_bus`): one per allocation entry of the ACPI MCFG table, else one per
`pci-host-ecam-generic` node of the Device Tree blob, else the riscv64 QEMU
`virt` platform default (`arch::current::platform_default_ecam`), reading the
firmware tables through the read-only Memory caps init delivers. Each read
maps only the pages that hold the table, at the table's own offset in its
ACPI region (`firmware::acpi::table_window`), so a table anywhere in a region
is readable; the DTB is mapped whole. An MCFG entry or DTB node that yields
no window is skipped and the walk continues. For each window devmgr then
carves the ECAM `Mmio` sub-cap from the boot-provided MMIO aperture cap that
covers it, maps it, and scans it. A window no aperture covers, or that
cannot be mapped, is logged and not scanned; the boot halts only when no
window yields a scan. After the scan devmgr unmaps the window and keeps its
cap, with its location, in a table of its own (`DevmgrCaps.config_space`,
apart from the apertures, so no BAR carve can reach configuration space),
from which it carves the configuration page of each function it binds a
driver to (step 3 of § Per-Device Capability Creation), of each function
acpid's configuration access or a hotplug arrival reads, and of each
hotplug port it manages ([hotplug.md](hotplug.md)). A window that table
cannot hold is logged, and its functions get no driver.

### Address Calculation

```
offset = ((bus - start_bus) << 20) | (device << 15) | (function << 12) | register
```

The offset is from the window's `phys_base`, the configuration space of
`start_bus`; an MCFG entry's base address is where bus 0 would decode, so
devmgr places the window `start_bus` MiB above it. Each function occupies
4 KiB (one page). The bus range is the `EcamLocation`'s `start_bus` /
`end_bus` fields: the MCFG entry's start and end bus numbers; for a DTB node,
its `bus-range` property, else bus 0 onward, clamped to the buses its `reg`
covers and to 255 (the `reg` is decoded in the parent's `#address-cells` /
`#size-cells`, and its address is the configuration space of the first bus);
for the platform default, 0..=255. The window's `size` is 1 MiB per bus of
that range on every path. Its `segment` is the MCFG entry's PCI segment
group; for a DTB node, its `linux,pci-domain` property, else the lowest
segment no other ECAM node's property or earlier fallback takes; for the
platform default, 0. A DTB node whose `linux,pci-domain` is short or above
65535 yields no window. A table whose window is empty, inverted, or
overflows a 64-bit physical address yields no ECAM. The offset arithmetic is
`firmware::pci::config_offset`; devmgr reads a bus outside
`start_bus..=end_bus` as all-ones.

### Scan Procedure

The walk is `firmware::scan::scan`, which reaches configuration space through
the `ConfigSpace` accessor devmgr implements over the mapped window. It
collects every present function into a growable list; when the list cannot
grow, the scan stops, logged with the first function it could not record,
and keeps the functions found before it (a window that recorded any counts
as scanned). The functions of every window are
then ordered by segment, bus, device, and function.

1. Map the ECAM `Mmio` cap into devmgr's address space.
2. For each bus in range, each device 0-31, function 0:
   - Read vendor ID (offset 0x00, u16). Skip if `0xFFFF`.
   - Read header type (offset 0x0E, u8). If bit 7 set, scan functions 1-7.
3. For each present function:
   - Read device ID (offset 0x02), and the revision ID and class code
     (0x08-0x0B: revision, programming interface, subclass, class), which
     the match keys of § Driver Matching include and of which the class and
     subclass exempt a host bridge from the decode toggle below.
   - For a type-0 header, read the subsystem vendor and subsystem ID (0x2C,
     0x2E) and size the BARs (offsets 0x10-0x24). For a type-1 (PCI-to-PCI
     bridge) header, read the
     secondary (0x19) and subordinate (0x1A) bus numbers, the buses behind
     the bridge, against which devmgr resolves the device scopes of the ACPI
     DMAR. devmgr writes no bus number: it keeps the numbering the firmware
     programmed, so a function's bus is the one the bootloader read for it,
     which vfsd's boot-disk match relies on
     ([storage.md](../../../docs/storage.md#gpt-role-guid-discovery)).
   - Read interrupt line (0x3C) and interrupt pin (0x3D).
   - For a type-0 header, walk its capability list for the MSI (0x05) and
     MSI-X (0x11) capabilities (`firmware::pci::Msi`, `firmware::pci::Msix`):
     MSI's vector count and its 64-bit address and per-vector masking bits,
     and MSI-X's table size and the BAR and offset of its table and of its
     Pending Bit Array. An MSI-X capability whose table or Pending Bit Array
     does not lie inside a sized MMIO BAR is not recorded. A walk ends at a
     pointer below 0x40, which names no capability but the standard header,
     and after 48 entries, as many as a list without a cycle holds
     (`firmware::pci::CapabilityWalk`).
   - For a function of the VirtIO vendor ID (`0x1AF4`), walk its capability
     list for the VirtIO register regions (§ Per-Device Capability Creation,
     step 1).

### BAR Discovery

To determine BAR size: write `0xFFFF_FFFF` to the BAR register, read back,
restore the original value, and decode. Bit 0 distinguishes MMIO (0) from
I/O (1). For MMIO BARs, bits 2:1 encode the type (0 = 32-bit, 2 = 64-bit).
A 64-bit MMIO BAR is sized from both registers: the upper register is probed
the same way, and the two read-backs form one 64-bit mask. The size is the
lowest writable address bit of the mask (`firmware::pci::mmio_bar_size` /
`io_bar_size`), so a device that hardwires its high address bits to zero
keeps its size.

I/O and Memory decode (Command register bits 0 and 1) are cleared for the
probe, so the device never decodes at the all-ones sizing address, and the
original Command value is restored afterwards; the Command register is
written only when a decode bit was set. A host bridge (base class 0x06,
subclass 0x00) is probed with decode left on, since turning it off can cut
off resources the running system decodes through it.

devmgr assigns no BAR of a function the boot scan finds: firmware placed
them. It places and programs the MMIO BARs of a function a hotplug arrival
adds, in its slot's memory windows
([hotplug.md](hotplug.md#add-job) § Add Job).

---

## Driver Matching

devmgr matches each function against the declarations its driver binaries
carry, by the function's identity keys: vendor and device ID, and class code
(class, subclass, programming interface) under a declaration's mask
([docs/driver-binding.md](../../../docs/driver-binding.md#matching)
§ Matching). It binds each function at most once, to its most specific
match, in the order of the records: segment, bus, device, function for the
boot scan's, then each address a hotplug arrival added in its order of
arrival, a later function at a removed one's address taking that record's
place ([hotplug.md](hotplug.md#add-job) § Add Job), in the boot pass over the
boot modules' declarations, the drivers-directory pass at
`SET_DRIVERS_DIR` ([responsibilities.md](responsibilities.md#responsibilities)
§ Responsibilities), and a hotplug batch's pass
([hotplug.md](hotplug.md#binding) § Binding). The scan names no device: the VirtIO device IDs each
VirtIO driver serves are in its own declaration. A function a declaration
requires an interrupt for but that gets no IRQ cap (for instance, its line
lies outside the Interrupt range devmgr holds) is not bound. A function on a
line another function already holds gets an IRQ cap too (step 4). The
subsystem IDs and revision are recorded; matching on them is design intent;
not yet implemented ([#165](https://github.com/kottlerg/seraph/issues/165)).

---

## Per-Device Capability Creation

For each matched device, devmgr:

1. For a driver that declares the VirtIO status reset, the declaration
   devmgr gives the VirtIO register layout, locates the function's VirtIO
   register regions (`VirtioPciStartupInfo::register_layout`): the
   distinct BARs the common, notification, and ISR regions name, and the
   device-configuration region when the declaration requires it (a device
   type with device-specific configuration; one with none, such as the
   entropy device of VirtIO 1.2 § 5.4.4, declares it absent, and a region
   such a device presents anyway is ignored), at most four, in ascending
   BAR index, each sized to the pages the regions in it reach.
   The scan (`firmware::scan`) takes, for each type, the first structure in
   the capability list that lies wholly inside one of the device's MMIO BARs
   and that the transport can use (`virtio_core::structure_usable`; VirtIO
   1.2 § 4.1.4.1), skipping a later structure of a type already located, one
   in an I/O BAR, one naming a reserved BAR index, one reaching past its
   BAR's end, a common structure shorter than the 0x38 bytes of registers
   the transport addresses in it (`COMMON_CFG_LEN`) or at an offset not
   4-aligned (§ 4.1.4.3.1), a notification structure whose offset or
   `notify_off_multiplier` is not 2-aligned (§ 4.1.4.4.1), and a
   device-configuration structure at an offset not 4-aligned (§ 4.1.4.6),
   since each would make a register access misaligned. A function left with no region
   of one of the types its driver's layout takes (VirtIO 1.2 § 4.1.4
   requires the common, notification, and ISR regions of every device, and
   the device-configuration region of a block, console, or input device)
   presents no layout and is refused, logged. A driver that declares
   another reset is given no layout, and its function is bound as any
   other, whatever it presents.
2. Carves an `Mmio` sub-cap for each of those BARs out of the BAR pages devmgr holds where they
   cover it (those of the functions behind a managed hotplug slot, [hotplug.md](hotplug.md#add-job)
   § Add Job, and every BAR cap a withdrawal or a failed bind gave back), else out of the
   boot-provided MMIO aperture that covers it, spanning the BAR's first pages up to that reach at
   most. The driver maps each BAR into that many pages of its register window, and `SYS_MMIO_MAP`
   maps a cap's whole region, so a larger cap would map past the BAR's share of the window. For a
   function whose driver is given no layout it carves a sub-cap for every MMIO BAR, whole; I/O BARs
   are not delivered. For a function devmgr may give MSI-X (`firmware::pci::deliverable_messages`)
   it leaves out of each BAR the pages holding the MSI-X table and Pending Bit Array, which no
   driver is delivered (docs/device-management.md § Message-Signaled Interrupts), and carves the
   rest as up to three sub-caps (`firmware::pci::delivered_ranges`), each recording its offset in
   its BAR; a BAR those pages cover whole is not delivered. A function whose driver's VirtIO
   register layout has a region on a page with them may not be given MSI-X, and its BARs are carved
   without the cut. A cap covers whole pages, so a range with a page that also holds an MMIO BAR of
   another recorded function (one shorter than a page, or not aligned to one;
   `firmware::pci_records::PciRecords::page_sharer`) refuses the device, logged: its driver would
   reach that function's registers. devmgr moves no BAR the firmware placed, so neither of two such
   functions gets a driver that is delivered the shared page. A BAR the layout names that is not an
   MMIO BAR, or a range neither the held BAR pages nor an aperture covers, refuses the device too,
   each with the caps already carved released. The aperture's lower and upper remainders stay in
   devmgr's growable aperture table (`firmware::resource::SpanTable`) as ranges of the aperture's
   one cap, from which each carve derives a child over its own range: no cap exists for a remainder,
   and a span's `source` is the whole aperture's, never to be deleted or delivered for it.
3. Carves the `Mmio` cap of the function's configuration page (4 KiB at
   `firmware::pci::function_config_phys`) out of the kept ECAM window that decodes its segment and
   bus. devmgr keeps the cap and delegates it to no driver: at the bind it clears the function's MSI
   Enable and MSI-X Enable through it, whatever interrupt the driver is given, so no message the
   firmware left enabled is sent once the function is a bus master, and writes the Command register
   (Memory Space Enable on, Bus Master Enable on only for a DMA declaration, Interrupt Disable clear
   only for a driver given the line), and when it withdraws the driver it clears the function's Bus
   Master Enable through it before it takes the BAR caps, and sets its Interrupt Disable after (see
   [responsibilities.md](responsibilities.md#responsibilities) § Responsibilities). A function no
   kept window decodes, or whose carve fails, refuses the device, logged, with its BAR caps
   released. For a DMA declaration devmgr then gives the device DMA. Where an IOMMU unit translates
   the device, it first attaches the device to an IOMMU domain of its own through the IOMMU driver
   and maps there, at their own addresses, the ranges an RMRR reserves for it, and refuses a device
   whose reserved ranges cannot be mapped, whose unit it could not hand over, or whose attach fails
   (see
   [docs/device-management.md](../../../docs/device-management.md#iommu-discovery-and-programming) §
   IOMMU Discovery and Programming). It registers the device in its DMA table with that confinement
   and derives the device's DMA capability, a SEND badged with the device badge on its DMA endpoint
   ([responsibilities.md](responsibilities.md) § Responsibilities). A device that cannot be given
   DMA is refused, logged, with its BAR and configuration-page caps released.
4. For a declaration that takes an interrupt, gives the device message-signaled
   vectors or its wired line by the rule of
   [docs/device-management.md](../../../docs/device-management.md#message-signaled-interrupts)
   § Message-Signaled Interrupts, after the DMA grant of step 3: for MSI-X a
   minted `Interrupt` cap per vector, devmgr's own cap on the pages holding the
   table, kept until the driver is withdrawn, Memory Space Enable set so the
   table decodes, each vector's message written into its table entry, entry 0
   onwards, read back, and unmasked, and MSI-X enabled with every other entry
   masked; for MSI one minted cap, its message, once checked to fit the
   capability, written into it and MSI enabled with one vector. On riscv64
   behind the RISC-V IOMMU each target's interrupt file is then mapped into the
   device's domain (`MAP_MSI`), before the vectors are enabled; a message that
   does not fit maps none. A step that fails falls back to MSI where the
   function has it, then to the wired line, except that one that fails after it
   mapped an interrupt file, or whose `MAP_MSI` failed with `HARDWARE_TIMEOUT`
   (the file may be mapped), refuses the device, logged, with its caps released
   and its domain blocked. For the wired line it gives the device its own
   single-line `Interrupt` cap for its GSI (its firmware-programmed IRQ line,
   else the arch `INTx` fallback for the pin and device number its interrupt
   reaches the root bus with, the pin swizzled at each bridge between,
   PCI-to-PCI Bridge Architecture Specification § 9.1; on x86-64 the line the
   PIC-model `_PRT` table routes there of the nearest PCI-to-PCI bridge above it
   that has one, reached at that bridge's secondary bus, or of the host bridge,
   on riscv64 the line the firmware's static routes give, which devmgr reads
   once before any device is bound: the `_PRT` Package of each host bridge in
   the ACPI definition blocks, its link devices resolved by their `_CRS`, else,
   when the MADT names no APLIC (so the bootloader numbered the domains by the
   Device Tree's rule), the Device Tree's PCI host `interrupt-map`, each parent
   APLIC domain's sources numbered from that domain's first interrupt id as
   [abi/boot-protocol/README.md](../../../abi/boot-protocol/README.md) § riscv64
   Interrupt Ids gives it; a firmware that states neither, or only an
   `interrupt-map` under the MADT's numbering or beside an MADT devmgr cannot
   read whole, gives no line, logged). The first time any device asks for a GSI,
   devmgr derives the line's cap from its Interrupt range cap (`SYS_CAP_DERIVE`
   with a range) and routes the line through it (`SYS_IRQ_ROUTE`, in the line's
   mode, below); the lines below and above it stay in devmgr's table of lines
   not given out, so devices are served in any GSI order. devmgr keeps the
   line's cap for the boot in a table of held lines, one entry per GSI
   (`firmware::lines::HeldLines`), and gives the device a derivation of it
   (`SYS_CAP_DERIVE`, NOTIFY); a later device whose GSI is already held gets
   another derivation of the same cap, so devices on a shared `INTx` line each
   bind their own receiver (docs/device-management.md § Interrupt Delivery).
   Releasing a device's caps deletes only its own derivation; the line stays
   held for the others. The device's IRQ comes with its line's mode, the one the
   route recorded and every binding passes (`SYS_IRQ_REGISTER`), the same for
   every device on the line. On x86-64 devmgr reads the MADT's Interrupt Source
   Overrides once at startup (`firmware::acpi::madt_source_overrides`), logging
   each, and takes the line's trigger and polarity from the override naming its
   GSI, field by field; a field the override leaves conforming to its bus, and a
   line no override names, take the PCI default, level-triggered and active-low
   (`firmware::acpi::line_mode`). A missing MADT, or one whose header is
   malformed, is logged once and every line takes the PCI default; a structure
   malformed partway through ends the walk after the overrides before it, logged
   once (`firmware::acpi::madt_well_formed`), and a line a later override would
   have named takes the default. On riscv64 every line takes level-triggered,
   active-high, which the kernel validates and programs nothing from.
5. Requests procmgr to create the driver process: `CREATE_PROCESS` for a
   boot-module driver (in the boot pass, from a derived copy of the module
   cap per device; the original is released once the pass ends) or
   `CREATE_PROCESS` for a drivers-directory one (in the drivers-directory
   pass, once `SET_DRIVERS_DIR` delivers the drivers directory), from a copy of the Memory cap
   of the run procmgr verified for the file (`READ_VERIFIED`, driver role), a DMA
   declaration's with `CREATE_PINNED` and `CREATE_DMA_HOLD`, so procmgr
   holds the driver's memory after its death until devmgr releases it, at
   the priority of its declared tier as its source allows. Both
   creates carry the binary's exact size in data word 0 and its name after
   the argv/env header (`procmgr_labels::with_create_name`), the name procmgr
   verifies the signature under: the bundle entry name for a boot module, the
   install path (`<drivers directory path>/<entry>`) for a drivers-directory
   file. Both carry an argv/env (`CREATE_ARGV_ENV`): that name as the
   driver's one argument, under which procmgr lists it to a debugger
   (`procmgr_labels::LIST_PROCESSES`), and, from a devmgr logging at any
   level but info, devmgr's own level as the driver's one env entry
   (`SERAPH_LOG`), so a driver logs at devmgr's level
   ([init bootstrap](../../init/docs/bootstrap.md) § Log levels). No driver
   reads its argument or its argument count. A reply of
   `SIGNATURE_REFUSED` is logged and the driver not started.
6. Starts the driver (`START_PROCESS`). A driver whose bootstrap fails after
   this step is withdrawn from its device as a live driver.
7. Serves the driver's bootstrap as the resource list of
   `driver_binding::resources`
   ([shared/driver-binding/README.md](../../../shared/driver-binding/README.md)):
   one round per resource, each naming its kind in `data[0]`: an `Mmio`
   round per sub-cap of step 2, in carve order, with its PCI BAR index,
   physical base, size, and offset in its BAR, then the `Interrupt` rounds
   of step 4: one
   of kind `Wired` with the line's mode, which the driver passes to
   `SYS_IRQ_REGISTER`, or one per vector of kind `Msi` or `MsiX` with its
   vector index and mode 0. The terminal round carries the
   service endpoint, a SEND badged with the device's badge on the private
   driver endpoint of the driver's settle batch, and, for a DMA declaration,
   a copy of the device's DMA capability. With no `Interrupt` resource
   virtio-input and virtio-console poll. A VirtIO driver places the
   delivered ranges in the layout it computes from its `QUERY_DEVICE_INFO`
   reply, each at its BAR's share of its register window plus its offset,
   and exits unless every range lies inside its BAR's share, no two
   overlap, and every register region lies inside a range
   (`RegisterLayout::place`).
8. Binds two death observers on devmgr's driver death queues, with the
   device badge as the correlator: one on the driver's main thread, and one
   procmgr binds on its address space (`BIND_DEATH_OBSERVER`); keeps the
   driver's process handle while the driver is served, to read its exit
   reason on its death and to destroy it when it is withdrawn.
9. Once every driver of the batch (the boot batch: the boot pass, then the
   serial and framebuffer drivers; the on-disk batch: the RTC driver, then
   the drivers-directory pass) has been spawned, settles the batch: serves
   the drivers' `QUERY_DEVICE_INFO` and `DRIVER_READY` calls on the private
   endpoint and takes their deaths until every driver has reported ready or
   died or the settle bound elapses, then takes every death still queued,
   revokes the private endpoint, serves the drivers that reported ready and
   were not seen to die, at instance ordinals fixed from then on, and
   withdraws the rest, destroying any still pending. A served driver's later
   death withdraws it and leaves a tombstone at its ordinal (see
   [responsibilities.md](responsibilities.md#responsibilities)
   § Responsibilities).

---

## Summarized By

[Device Management](../../../docs/device-management.md),
[devmgr Responsibilities and Capabilities](responsibilities.md)
