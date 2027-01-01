# acpid and devmgr

What devmgr gives acpid, what it refuses, and what it keeps of acpid's results.

---

## Capabilities

svcmgr mints acpid's one capability on devmgr, the `devmgr.acpi` seed: a SEND on devmgr's registry
endpoint badged `REGISTRY_QUERY_AUTHORITY | ACPI_AUTHORITY`, published seed-only, and seeded
by acpid's recipe alone. `ACPI_AUTHORITY` gates every label acpid alone calls; devmgr's request
gate refuses them on any other badge. Through the seed acpid acquires:

- the DSDT and the SSDTs, each a read-only `Memory` capability over the reclaimable region that
  holds it (`QUERY_ACPI_TABLE`);
- on x86-64, an `IoPort` over each FADT register block it names: the PM1a event and control
  blocks, GPE0, and `SMI_CMD` with the `ACPI_ENABLE` value (`QUERY_ACPI_RESOURCES`). RISC-V
  platforms have none;
- on x86-64, the FADT's `RESET_REG` with its `RESET_VALUE` (`QUERY_ACPI_RESOURCES` with
  `ACPI_RESET`), on a hardware-reduced platform or not: an `IoPort` over its port, or an `Mmio`
  over the page that holds it in `SystemMemory`, with the register's address. devmgr answers it
  on its control thread; a memory register is checked and kept as a sleep register is (below),
  and a port is served unchecked, as the other register blocks are, since a PC chipset's
  `RESET_REG`, port 0xCF9, lies among the configuration-mechanism ports a region grant is
  refused;
- on a hardware-reduced x86-64 platform, which has none of those blocks, the FADT's
  `SLEEP_CONTROL_REG` and `SLEEP_STATUS_REG` (`QUERY_ACPI_RESOURCES` with `ACPI_SLEEP_CONTROL`
  and `ACPI_SLEEP_STATUS`): an `IoPort` over a port, or an `Mmio` over the page that holds a
  memory register, with the register's address. devmgr answers them on its control thread,
  checks each as it checks a region grant (§ Region grants), and keeps a memory page as it keeps a
  granted one, so a region grant of the same page and a restarted acpid get derivations of the
  one grant;
- on x86-64, the SCI (`QUERY_ACPI_RESOURCES` with `ACPI_SCI`): an `Interrupt` capability on the
  FADT's `SCI_INT` line, routed through the MADT's interrupt source overrides, with the line's
  GSI and the mode it is routed in. devmgr holds the line for the boot, as it holds a shared
  device line, and derives a capability from it on every call, so a restarted acpid takes it
  again; the reply says whether devmgr served the SCI earlier in the boot, which tells acpid it
  is a restart. A hardware-reduced FADT, every RISC-V platform's, has no SCI;
- each interrupt of a Generic Event Device (`QUERY_ACPI_RESOURCES` with `ACPI_EVENT_LINE`; § Event
  lines);
- each operation region devmgr grants it (§ Region grants);
- each configuration-space access devmgr makes for it (§ Configuration access).

Every capability is a derivation of one devmgr holds. The wire contract of each label is the
`devmgr_labels` documentation in
[shared/ipc/src/devmgr_labels.rs](../../../shared/ipc/src/devmgr_labels.rs).

---

## Event lines

acpid asks for an interrupt of an event device ([README.md](../README.md) § Event devices) by what
the device's `_CRS` says of it: its number, and whether an `IRQ ()` descriptor names it, whose
number is an ISA IRQ that the MADT's overrides route on x86-64, or an `Interrupt ()` one, whose
number is a GSI, or an interrupt id on RISC-V. devmgr replies with an `Interrupt` capability that
carries the notify right alone, the line's GSI and the mode it is routed in.

acpid runs the firmware's AML, so devmgr does not take the line from it. At its start devmgr reads
the DSDT and the SSDTs, evaluating no AML, for the devices identified `ACPI0013`, and keeps the
interrupts their `_CRS` buffers name (`firmware::event_lines`). It serves an interrupt that this
list holds, and takes the line, its trigger and its polarity from the list, never from acpid. It
refuses with `REFUSED`, logged:

- an interrupt no event device names, the line of another device among them. So the interrupts of an
  event device whose `_HID`, `_CID` or `_CRS` is a control method are not served;
- an interrupt whose line the event devices describe with two triggers or polarities, since a line
  has one.

The line is held for the boot and a capability derived from it on every call, as for the SCI, so a
restarted acpid takes it again, and a PCI device on the same line keeps its own. A line devmgr
carved for one device alone, or one already routed in another mode, is not served (`NO_DEVICE`,
logged). A line can be shared, and while acpid has not acknowledged it the kernel keeps it masked
for every device on it ([docs/device-management.md](../../../docs/device-management.md) § Interrupt
Delivery). While the machine's devices are asleep devmgr refuses the SCI and an event line with
`BUSY`.

---

## Region grants

acpid asks devmgr (`ACPI_REGION_GRANT`) for a `SystemIO` region's span on its first field
access, and for a `SystemMemory` region the page an access reaches, on the first access to that
page. devmgr refuses, and logs the refusal with the range it collides with:

- a range overlapping a resource of any device record (a PCI BAR, a platform record's `Mmio` or
  `IoPort`), whether or not a driver has been started for it, apart from a resource container's,
  the firmware's own registers
  ([docs/driver-binding.md](../../../docs/driver-binding.md#device-records) § Device Records);
- the register window of each interrupt controller the MADT describes, which the kernel
  programs (the local APIC, each I/O APIC, the APLIC, each hart's IMSIC interrupt file), and
  on x86-64 the legacy ports the kernel owns: the two 8259s and their edge/level control
  registers (0x20-0x21, 0xA0-0xA1, 0x4D0-0x4D1), the PIT (0x40-0x43) and its gate port 0x61,
  and the COM1 console (0x3F8-0x3FF);
- the configuration-mechanism ports 0xCF8-0xCFF, through which every function's configuration
  space is reachable;
- the FACS, whose Global Lock and waking vector acpid does not own;
- memory that no `Mmio` aperture devmgr still holds covers: RAM, runtime-services memory, ACPI NVS,
  the ranges devmgr has carved for itself or a driver, and the BAR pages it holds: those of the
  functions behind a managed hotplug slot, and the BAR caps a withdrawal or a failed bind gave back
  ([devmgr's hotplug.md](../../devmgr/docs/hotplug.md#add-job) § Add Job). The apertures never cover
  the first three ([core/boot/docs/firmware-parsing.md](../../../core/boot/docs/firmware-parsing.md)
  § Firmware exclusion). A hot-added BAR is placed only in what the apertures hold, so it never
  lands on a page granted here.

A port grant is an `IoPort` over exactly the range. A memory grant is an `Mmio` over one page,
carved from an aperture; a memory request that crosses a page boundary is invalid. devmgr keeps
each carved page's capability and hands acpid a derivation, so a page is granted again to a
restarted acpid, and whether a page is granted does not depend on which of two overlapping
regions reached it first. devmgr keeps at most `MAX_REGION_PAGES` pages
([docs/limits.md](../../../docs/limits.md)) for regions: a page past them, and one it does not keep
yet while its `CSpace` is short of its headroom or its memory is short, is not carved, and the
request is refused `OUT_OF_RESOURCES`, logged, so acpid cannot grow devmgr's capabilities without
a bound; a page kept is still granted. A refused range fails the field access, and the method that
made it aborts ([startup.md](startup.md) § Failures); a page refused `OUT_OF_RESOURCES` is asked for
again at its next access.

---

## Configuration access

A `PCI_Config` field access is one `ACPI_PCI_CONFIG` call. devmgr allows a read of any function: one
no device record holds, or a removed one, reads all-ones without an access, as an absent function
does. It allows a write only at offset 0x40 and above, past the header whose BARs, Command register
and bus numbers devmgr programs, of a function whose record is unbound: no driver has been started
for it, and devmgr has not taken it as a RISC-V IOMMU unit, whose memory decode and bus mastering it
turned on for the IOMMU driver, or as the port of a hotplug slot it manages, whose Slot Control and
Slot Status its poller writes. Of such a function it refuses a write that overlaps, by any byte, a
capability that chooses where the function's requests go or which addresses it answers
(`firmware::config_guard`): MSI and MSI-X, Enhanced Allocation, the Flattening Portal Bridge,
VirtIO's configuration access capability, and the extended capabilities Access Control Services,
SR-IOV, Multicast, Resizable BAR and VF Resizable BAR. The firmware can leave an unbound function a
bus master, and the IOMMU translates nothing for a PCI Express port, so a message acpid placed in
one would be a write to any address. devmgr finds the capabilities by walking the function's own
lists at each write, so it relies on nothing acpid says. Every other capability stays writable, the
Power Management, PCI Express and Advanced Error Reporting ones among them, which firmware methods
write, and a vendor's or a chipset's own registers, which devmgr cannot judge. Any other write is
refused and logged. The access runs on devmgr's control thread (§ Ordering), so no bind of the
function interleaves with it.

---

## Pushes

acpid pushes three results per PCI host bridge, named by its segment and bus, and a `PRT_TABLE`
per PCI-to-PCI bridge below it that the namespace gives a `_PRT` of its own:

- `OSC_RESULT`: whether `_OSC` was evaluated, its status dword, the control dword it granted,
  and the control acpid asked for. devmgr keeps the first for the boot.
- `BRIDGE_WINDOWS`: the `_CRS` memory, I/O and bus windows, on the bus side of the bridge.
- `PRT_TABLE`: the routes of one bus, one word per device of four 16-bit pin lanes, of the mode
  `PRT_ROUTES` (the model acpid selected) or, on x86-64, `PRT_PIC_MODE` (read before
  `_PIC(1)`). The bus is the host bridge's root bus, or the secondary bus of the PCI-to-PCI
  bridge the push names by its address, which acpid reads through the Secondary Bus Number of
  each bridge above it.

A function's interrupt is routed by the table of the nearest PCI-to-PCI bridge above it that
has one, or, with none, by its host bridge's (ACPI 6.5 § 6.2.13). devmgr keeps windows and
routes only once they agree with its boot records, checked against each boot function on the
bridge's buses, those of its windows, and a table against those functions it routes; a host
bridge's `PRT_TABLE` that comes before the bridge's windows are held is refused, as acpid pushes
the windows first, and acpid pushes the PCI-to-PCI bridges' tables, the deepest first, before
the host bridge's. A PCI-to-PCI bridge's table is refused unless devmgr records a configured
bridge at its address in the host bridge's segment, and that bridge then routes the functions
below it by its own tables alone, by none until one passes:

- **Windows.** The windows hold exactly one bus window, which holds the bridge's bus and ends at
  or below bus 255. Each
  memory BAR lies inside a memory window and inside an aperture devmgr was given at boot; each
  I/O BAR lies inside an I/O window. A BAR at address 0, which the firmware left unassigned, is
  not checked.
- **Routes.** Each function with an interrupt pin that falls to the table is routed at the pin
  and device its interrupt reaches the table's bus with, swizzled at each bridge between. On
  x86-64 the `PRT_PIC_MODE` table must route it to the line in its Interrupt Line register,
  which the firmware programmed in the PIC model, and the `PRT_ROUTES` table is kept only once
  the `PRT_PIC_MODE` table is held: the same `_PRT` read in the APIC model, whose GSIs no
  register states, so it is checked for being routed. On RISC-V the `PRT_ROUTES` table must
  route each function to the line devmgr gives it, which devmgr reads before any push from
  the firmware's static routes: the host bridges' `_PRT` Packages in the definition blocks,
  else, when the MADT names no APLIC, the Device Tree's PCI host `interrupt-map`
  ([services/devmgr/docs/pci-enumeration.md](../../devmgr/docs/pci-enumeration.md)
  § Per-Device Capability Creation).

A bridge is recorded only on a bus that an ECAM window devmgr scanned decodes, since no other bus
has a device record to check or route: a push for another is refused `REFUSED`, logged. devmgr
records at most `MAX_HOST_BRIDGES` host bridges ([docs/limits.md](../../../docs/limits.md)), each by
its first push that passes its check, and refuses a push for a further one, or one it has no memory
for, `OUT_OF_RESOURCES`. acpid logs a refused push and goes on.

A push that disagrees is refused with `REFUSED` and logged with the check it failed. The
refusal is fail-closed: devmgr holds nothing from it, and the bridge has no windows or routes
from acpid for the boot unless a later push passes. A consumer then finds them not held
(`QUERY_HOST_BRIDGE`). On x86-64 devmgr's interrupt routing reads the held `PRT_PIC_MODE` table
that routes a function whose Interrupt Line is unset, a hot-added one
([services/devmgr/docs/hotplug.md](../../devmgr/docs/hotplug.md#binding) § Binding); it reads
no other table, and its resource placement reads neither. Each check counts the boot functions
it covered.

devmgr keeps the first windows and the first table of each mode that pass, and the first
`_OSC` result, for the boot. A later push equal to the held one is accepted; one that differs
is logged and the held one stays, so a restarted acpid cannot change what devmgr acts on.
devmgr acts on the held `_OSC` result for PCI Express hotplug alone: it manages a slot below the
bridge only when the control dword grants native hotplug control, or the platform description
table does, and otherwise leaves the slot to the firmware, whose events acpid posts (§ Hotplug
events; [services/devmgr/docs/hotplug.md](../../devmgr/docs/hotplug.md#event-sources) § Event
Sources).

`QUERY_HOST_BRIDGE(ordinal)`, under `REGISTRY_QUERY_AUTHORITY`, serves what devmgr holds per
bridge, in segment then bus order: the `_OSC` status and control, whether the routes and the
windows are held, and the functions each check covered. Its production consumer is a service
that drives a PCI Express port feature and must know whether `_OSC` granted it to the OS;
svctest reads it on every boot.

---

## Hotplug events

acpid posts each hotplug event of a slot the firmware drives with `ACPI_HOTPLUG`: the event,
`HOTPLUG_ADDED` or `HOTPLUG_REMOVED`, and the port above the slot ([README.md](../README.md#hotplug)
§ Hotplug). devmgr runs it as a job of that slot on its control thread, after the jobs posted before
it, and replies when the job has ended, with the number of functions it recorded or removed; the
registry worker that received the call waits for that reply. It replies `NO_DEVICE` to a port that
is no hotplug slot of its boot scan, and `REFUSED` to a slot it does not leave to the firmware: one
it manages, one whose grant has not come, and one it could not hold. It replies `OUT_OF_RESOURCES`
to an add while its `CSpace` headroom is short, or past the slot's budget of adds
([services/devmgr/docs/hotplug.md](../../devmgr/docs/hotplug.md#acpi-hotplug) § ACPI Hotplug), which
records nothing. It replies `WITHDRAWING` to an add while a driver behind the slot is still being
withdrawn, which records nothing, and to a removal whose drivers are still being withdrawn 10 s
after it began, or when a system sleep's device phase opens, which goes on without acpid. acpid
gives the slot's `_OST` a failure for either answer, and runs no `_EJ0` for such a removal: the
firmware notifies the eject request again on its next GPE. A removal's other reply comes once the
drivers are withdrawn and the records removed, so the `_EJ0` acpid runs on it lets go of a card that
nothing uses ([services/devmgr/docs/hotplug.md](../../devmgr/docs/hotplug.md#acpi-hotplug) § ACPI
Hotplug).

---

## Ordering

`QUERY_ACPI_RESOURCES` for a register block (the PM1a and GPE0 blocks, `SMI_CMD`) is answered on the
registry worker that receives it, from the FADT alone. The SCI, an event line, `RESET_REG`, the
sleep registers and every other acpid request run on devmgr's control thread, which owns the
interrupt lines, the device records, the apertures and the configuration space: a region check and
its carve, a configuration access and a push are decided against records no bind changes meanwhile.
A request waits while the control thread runs a bind pass and its settle, and holds one of devmgr's
registry workers meanwhile. devmgr admits as many of acpid's requests at a time as acpid has threads
that call it (`devmgr_labels::ACPI_CALLERS`): the evaluation thread and the hotplug thread, one
request each. acpid makes a `Devmgr` handle for each of those threads, no more, and a handle is
neither copied nor shared (`src/devmgr.rs`), so a third calling thread needs the count raised. A
request that finds no place, since other clients' requests hold them, is refused `BUSY`, and acpid
sends it again until devmgr admits it
([services/devmgr/docs/responsibilities.md](../../devmgr/docs/responsibilities.md#registry-workers)
§ Registry Workers). devmgr never calls acpid, so a dead or stalled acpid blocks no devmgr work. A
request runs to its end whatever happens to acpid: a reply that cannot be delivered deletes only the
capability copy it carried.

---

## Summarized By

[Capability Model](../../../docs/capability-model.md),
[services/acpid/README.md](../README.md),
[devmgr Responsibilities and Capabilities](../../devmgr/docs/responsibilities.md)
