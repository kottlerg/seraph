# Driver Binding

The data-driven model by which devmgr enumerates devices, matches each to a driver that
declares it, binds the two, and serves the bound driver to consumers by device class.

Implementation status: partly implemented
([#165](https://github.com/kottlerg/seraph/issues/165)); § Status names what is design intent;
not yet implemented.

---

## Status

Implemented: every driver binary carries its declaration (§ Driver Declarations); init forwards
every boot module outside its bootstrap set to devmgr untagged; devmgr reads the declarations of
the boot modules and of the drivers-directory entries the directory's signed index names, each
entry's only from a copy procmgr verified in the driver role whose body is the one the index
holds, within § Declaration Bounds; it
enumerates every kind of device record of § Device Records (PCI, the ACPI namespace, the SPCR,
the boot framebuffer, a platform description table, the IOMMU family), matches the declarations
against the records (§ Matching), binds each matched PCI, platform, and IOMMU record through one
path that delivers the resource list (§ Binding), and withdraws a bound driver in the order
§ Binding gives. Both hotplug sources are implemented: PCI Express native hotplug, and the
firmware's ACPI PCI hotplug, whose events acpid posts to devmgr (§ Hotplug).

Device classes (§ Device Classes) are implemented: class SENDs, `QUERY_DEVICE`,
`MINT_CLASS_SEND`, and the class files.

[services/devmgr/docs/responsibilities.md](../services/devmgr/docs/responsibilities.md#responsibilities)
§ Responsibilities specifies the running system.

---

## Principle

A module declares what it serves; the always-shipped core discovers the declaration. No
resident binary that every deployment ships (init, devmgr, vfsd, svcmgr, procmgr, memmgr) MAY
carry knowledge of one particular driver or filesystem driver: its name, its binary path, its
match keys, its device addresses, or a code path written for it alone. A deployment then ships
only the drivers it needs, and a driver it does not ship costs every resident binary nothing.

What the core keeps is knowledge of standards and of the system's own structure:

- bus and firmware standards: PCI configuration space, the VirtIO PCI transport, the ACPI
  tables devmgr reads, and the IOMMU table formats (DMAR, RIMT);
- the fixed bootstrap set and its order (init, memmgr, procmgr, devmgr, vfsd, svcmgr;
  [process-lifecycle.md](process-lifecycle.md));
- the binding and query mechanism: carving, DMA authorisation, the settle, withdrawal, and
  the class-keyed registry query, in which a device class is an opaque name the core does not
  interpret (§ Device Classes);
- the classes whose drivers are kept through a system sleep, and their order in it
  (§ Declaration Bounds, Kept).

No shared crate, no resident binary's source, and no central table in the core grows with the
number of drivers. Adding a driver is installing its binary, which the drivers directory's
signed index then names ([signing.md](signing.md) § Configuration, Directory index), so the
deployer's signature, not the directory's contents alone, decides which installed drivers
bind; adding a device class is adding its protocol and its class file, and, for a class whose
class file grants rights, its row in svcmgr's class table (§ Device Classes), and, for a class
whose driver must be kept through a system sleep, its place among the kept classes
(`driver_binding::decl::KEPT_CLASSES`) and in devmgr's order of them
(`firmware::phase::Kept::of_class`).
The build (`xtask`) and the source tree grow with each module, and MAY list modules by name:
they build packages, and a deployment chooses which to install.

---

## Device Records

devmgr's bus enumerators turn what the platform describes into device records. An enumerator
knows its bus or firmware standard and no driver.

| Enumerator | Source | Identity keys |
|---|---|---|
| PCI | Every ECAM window ([pci-enumeration.md](../services/devmgr/docs/pci-enumeration.md)) | Vendor, device, subsystem vendor and device, class, subclass, programming interface, revision |
| ACPI namespace | Static `Device` objects of the DSDT and SSDTs whose `_HID`, `_CID`, `_UID`, and `_CRS` are `Name` objects | `_HID`, each `_CID` |
| ACPI SPCR | The Serial Port Console Redirection table | The console UART's interface type |
| Boot framebuffer | The bootloader's framebuffer description | One fixed key, `boot-framebuffer` |
| Platform description | A per-machine data table (§ Platform Description Tables), chosen by the ACPI OEM table ID | The key each entry names |
| IOMMU | The ACPI DMAR's remapping units (x86-64) or the RIMT's IOMMUs (riscv64) | One record per IOMMU family, keyed `dmar` or `rimt`, holding every unit's register range and scope |

devmgr evaluates no AML. AML is firmware code whose methods reach I/O ports, memory and
configuration space, so it runs in acpid, a restartable service that holds only the register
blocks the FADT declares and the regions devmgr grants it, one at a time, against the policy of
[services/acpid/README.md](../services/acpid/README.md) (§ Region grants). devmgr consumes
acpid's results: the `_OSC` grant and the `_PRT` routes, and the hotplug events of the slots the
firmware drives. The ACPI namespace enumerator itself still reads only `Device`
objects whose identifying and resource objects are static `Name` objects, and skips one that
defines any of them as a `Method`. It does not evaluate `_STA`: a `Device` whose `_STA` is a
`Name` with bit 0 clear is not reported, and one whose `_STA` is a `Method` is reported. The
platform description covers a device the machine's tables do not describe in that form; it is
data, so a new machine adds a table, not devmgr code.

One device has one record, apart from a RISC-V IOMMU (below). Records are merged by resource
identity: a record whose `Mmio` base or `IoPort` base an earlier record already holds adds its
identity keys to that record rather than standing alone. A record keeps the first key of each
single-valued kind it is given (the `_HID`, the SPCR interface type, the platform key): a later
description's key of a kind the record already carries is dropped, so a declaration matches the
merged record by the first description's key of that kind. A later `_CID` the record lacks is added
while the record holds fewer than four. The console UART that the namespace describes as `PNP0501`
and the SPCR names is therefore one record carrying both keys. A PCI function the RIMT names as an
IOMMU keeps its own PCI record beside the IOMMU record, which holds its unit. devmgr marks the PCI
record bound once it has taken the function as a unit for the IOMMU driver, with its memory decode
and bus mastering turned on, whether or not the driver then starts: no binding pass gives the
function to another driver, and acpid is refused every configuration write to it. A function devmgr
does not take keeps an unbound record, as any other function does. devmgr marks the record of a PCI
Express hotplug slot's port bound the same way once it manages the slot, since its poller writes the
port's slot registers ([services/devmgr/docs/hotplug.md](../services/devmgr/docs/hotplug.md)
§ Grant).

A platform record is a resource container when its `_HID` and each of its `_CID`s is one of the
IDs below and it carries no other key. The firmware describes its own registers with such a
record, not a device a driver drives (on QEMU q35, the PCI and CPU hotplug blocks at ports
0xCC0-0xCE3, which its AML reads), so the record is the firmware's: no bind pass binds it, and
devmgr does not refuse acpid a region for overlapping it. Any other refusal still holds, another
record's resource the region overlaps among them
([services/acpid/docs/devmgr.md](../services/acpid/docs/devmgr.md) § Region grants). A record
with any other key, a container `_CID` beside a device's `_HID` among them, is a device's.

| ID | Meaning | Definition |
|---|---|---|
| `PNP0A05` | Generic container device | ACPI 6.5 § 5.6.7 (Device Class-Specific Objects) and § 9.6 (Generic Container Device) |
| `PNP0A06` | Generic container device, extended I/O bus | ACPI 6.5 § 5.6.7 and § 9.6 |
| `ACPI0004` | Module device | ACPI 6.5 § 5.6.7 and § 9.10 (Module Device) |
| `PNP0C02` | Motherboard resources: ranges the platform reserves | Not an ACPI-defined ID: the Plug and Play ID list, whose IDs ACPI 6.5 § 6.1.5 admits as `_HID` values |

The list is `firmware::binding::CONTAINER_IDS`.

A record carries the device's resources, typed:

| Resource | Fields |
|---|---|
| `Mmio` | PCI BAR index (PCI only), physical base, size |
| `IoPort` (x86-64) | Base port, count |
| `Interrupt` | Kind and vector count: `Wired` (one line: its GSI or riscv64 interrupt id, its trigger and polarity mode, whether devmgr may share it, which only a PCI function's line may be, and whether it can wake the machine) or `MessageSignaled` (`Msi` or `MsiX`, the vectors the function supports) |
| `Dma` | The requester ID the IOMMU scope is resolved against |
| `Config` (PCI) | The function's configuration page, which devmgr keeps and delegates to no driver |

A wired line's wake mark comes from what described the line: the wake-capable bit of an ACPI
interrupt descriptor, the `wake` of a platform description table, or, for the line of a CMOS RTC on
fixed ACPI hardware, the FADT, whose flags say whether the RTC's alarm wakes the machine. No driver
is told of it: devmgr joins it with a driver's answer that an alarm is set
([power-management.md](power-management.md#before-the-sleep) § Before the sleep).

The interrupt resource is never one GSI: a record states its kind and a count, so a function
that offers several message-signaled vectors is described as such, and the binding delivers one
capability per vector it grants. devmgr mints a message-signaled target per vector
(`SYS_IRQ_MSG_ALLOC`) and programs the function's MSI or MSI-X capability, for a declaration that
asks for vectors and for DMA
([device-management.md](device-management.md#message-signaled-interrupts) § Message-Signaled
Interrupts).

### Platform Description Tables

A platform description table is a per-machine text file in the `.svc` grammar of the device
class files (line-oriented `key = value`; a line starting `#` is a comment; blank lines are
skipped), parsed by the one grammar parser of
[`shared/svc-grammar`](../shared/svc-grammar/README.md). It carries:

- `oem_table_id = <id>`: at most 8 bytes, compared with the OEM table ID of the XSDT header,
  space padded;
- one `device = <key> <resource>...` line per device, `<key>` being the platform key a driver's
  declaration matches, and each resource one of `mmio <base> <size>`, `io <base> <count>`, or
  `wired <line> <mode> [wake]`, with mode `level-high`, `level-low`, `edge-high`, or `edge-low`,
  and `wake` when an interrupt on the line ends the machine's sleep
  ([power-management.md](power-management.md#wake-sources) § Wake Sources);
- `pcie_native_hotplug = yes` or `no`: at most once, `no` when absent; `yes` grants devmgr
  native control of the machine's PCI Express hotplug slots, for a machine whose `_OSC`
  withholds it while no other agent drives the slots
  ([services/devmgr/docs/hotplug.md](../services/devmgr/docs/hotplug.md#event-sources) § Event
  Sources).

A table holds at most `MAX_TABLE_BYTES` = 8192 bytes, `MAX_PLATFORM_DEVICES` = 16 devices,
`MAX_PLATFORM_KEY_BYTES` = 32 bytes per key, and `MAX_PLATFORM_RESOURCES` = 4 resources per
device; a table past a bound is rejected whole and logged.

Tables live in the tree at `services/devmgr/platform/<machine>.platform`. The build
(`xtask/src/sysroot.rs`, `data_files`) installs them per architecture under
`/system/config/devmgr/platform/` (`devmgr_labels::PLATFORM_TABLES_PATH`; riscv64:
`/system/config/devmgr/platform/qemu-virt.platform`, from
`services/devmgr/platform/qemu-virt.platform`; x86-64: none), and signs each with the data role
alone under its install path ([signing.md](signing.md) § Signed Attributes). devmgr uses the table
whose `oem_table_id` equals the XSDT's OEM table ID. With no such table there are no platform-table
records, and devmgr logs that once.

A table belongs to the bundle only when it describes a device the root mount needs, since the bundle
is the bootstrap closure ([boot-media.md](boot-media.md) § The Bootstrap Closure); none in the tree
does, so no bundle list names one. Every other table is read by devmgr from the root filesystem.
svcmgr hands devmgr the tables' directory with `SET_DRIVERS_DIR`, beside the drivers directory
(`LOOKUP | READ | READDIR`; absent when the directory is, as on x86-64), and devmgr's
drivers-directory job, before its pass, lists it, passes over an entry whose name is not one path
component (`namespace_protocol::validate_name`), logged, since the file server chose it, and reads
each table through procmgr's verified read (`procmgr_labels::READ_VERIFIED`): procmgr copies the
file into frames charged to devmgr, verifies the copy in the data role under the table's install
path, and returns the body read-only. The directory is read up to three times (`TABLE_READINGS`)
when a reading found no table of the machine and the listing, or the read of a table, failed with an
error a later one can outlive. devmgr parses only that body (`firmware::platform::parse_body`),
since a table grants a driver register ranges, I/O ports and interrupt lines, and can grant native
hotplug control ([signing.md](signing.md) § Which Stage Verifies What, § Verifier Discipline). A
table procmgr refuses, or whose body is not a table, is logged and passed over. devmgr appends the
matching table's device records after the records it enumerated at boot, and deletes the directory
cap; the pass that follows binds them, `qemu-virt.platform`'s RTC among them.

A table that does describe a device the root mount needs is a boot module of the bundle, by its
install path, which the bootloader verified in the boot-module role; init forwards it to devmgr with
the driver modules, devmgr tells it from a driver image by its content and its name under
`/system/config/devmgr/platform/` (§ Driver Declarations) and parses its body after the parse-only
split of its trailer (`firmware::platform::parse_module`). When a boot module's table matches the
machine, devmgr reads no table from the root filesystem.

Until devmgr knows its tables (a boot module's table matched, or the read from the root filesystem
is done, or devmgr knows there is no table to read), it leaves no PCI Express hotplug slot to the
firmware: a slot whose host bridge's `_OSC` result withholds native control, or failed, stays
`Waiting`, so that result cannot settle the slot (`Grant::Firmware`, final) ahead of the table's
`pcie_native_hotplug` grant. A slot whose `_OSC` result grants native control is managed at once:
a table can only add native control, never withdraw it
([services/devmgr/docs/hotplug.md](../services/devmgr/docs/hotplug.md#grant) § Grant).

---

## Driver Declarations

Every driver binary carries its declaration in an ELF note section, `.note.seraph.driver`,
located by the same section-header walk `shared/elf` performs for the stack-size note
(`.note.seraph.stack`). One shared `no_std` crate, host-tested, encodes the declaration in
the driver and decodes it in devmgr. The binary is the single carrier: a boot-bundle module
and a driver on the root filesystem are declared the same way, a package is one file that is
installed, updated, and removed by itself, a declaration cannot drift from the binary it
describes, and a signature over the binary would cover its declaration with it.

| Field | Meaning |
|---|---|
| Name | The driver's name in log lines |
| Match entries | One or more keys of § Device Records: a PCI vendor and device, or a PCI class, subclass, and programming interface under a mask; an ACPI `_HID` or `_CID`; an SPCR interface type; a platform key; an IOMMU family key; the `boot-framebuffer` key |
| Class | The name of the device class the driver serves (§ Device Classes) |
| Instance limit | The most devices of its match the driver serves at once; absent means every one |
| Interrupt need | None, optional, or required, and for a message-signaled capable driver the vector count it requests, given only beside DMA ([device-management.md](device-management.md#message-signaled-interrupts) § Message-Signaled Interrupts) |
| DMA | Whether the device performs DMA: the driver is then created `CREATE_PINNED` and `CREATE_DMA_HOLD` and given a DMA capability ([device-management.md](device-management.md#dma-authorisation) § DMA Authorisation) |
| DMA address width | Optional, valid only beside DMA: the address bits the device's DMA reaches, 12 to 64; absent means the device has no limit of its own. devmgr limits the device's IOVA space to the smaller of this and its unit's width (§ Declaration Bounds) |
| Physical access | Whether the driver programs hardware with physical addresses: it is then created `CREATE_PHYS_ACCESS` ([device-management.md](device-management.md#physical-addresses) § Physical Addresses). Accepted only for an IOMMU record (§ Declaration Bounds) |
| Withdrawal reset | How devmgr stops the device when it withdraws the driver: the VirtIO `device_status` reset, a PCI Express Function Level Reset, or none, beside the interrupt disable every PCI function gets (§ Binding). The VirtIO reset also makes the driver one of the VirtIO register layout and states whether its device type has a device-specific configuration region, which the layout then includes ([services/devmgr/docs/pci-enumeration.md](../services/devmgr/docs/pci-enumeration.md) § Per-Device Capability Creation) |
| Reserve | Not a field: a declaration of the `block` device class has its driver created `CREATE_RESERVE`, inside memmgr's system reserve, since it is the storage path swapd calls to end a pressure episode; so is the IOMMU driver. procmgr honours the flag because devmgr's own node is a reserve node. The grant follows the declared class, from either source (§ Declaration Bounds) |
| Kept | Whether the driver is kept through a system sleep, answering `SUSPEND` and `RESUME` on a control endpoint, where devmgr withdraws any other driver and starts it again ([power-management.md](power-management.md) § Devices). Absent means it is not kept. Accepted only for the classes `block`, `rtc` and `hwrng` (§ Declaration Bounds) |
| Priority tier | Boot (`sched_policy::BOOT_DRIVER_PRIORITY`) or auxiliary (`AUX_DRIVER_PRIORITY`) |

A declaration names standards only: the withdrawal reset and the interrupt kind are methods
devmgr implements once, for every driver that declares them.

devmgr collects declarations from two places:

- **Boot modules.** init forwards to devmgr, untagged, a copy of every boot module outside the
  bootstrap set (init, procmgr, memmgr, devmgr, vfsd, `blockd`, which init delivers to vfsd,
  `fatfs`, which it delivers too until filesystem drivers declare themselves,
  `/system/config/init/log-levels.conf`, the log-level configuration init reads itself, and
  `trust-store`, which init hands to procmgr), and devmgr tells them apart by content, apart from
  the boot-time policy (`/system/config/boot/policy.conf`), which it tells by its name and reads
  ([device-management.md](device-management.md#required-dma-confinement) § Required DMA
  Confinement): an ELF image is a driver, whose `.note.seraph.driver` note devmgr decodes; valid
  UTF-8 text named under `/system/config/devmgr/platform/`
  (`boot_protocol::bundle::is_platform_table`) is a platform description table (§ Platform
  Description Tables), the name binding it to the boot-module role the bootloader verified it in, so
  a key trusted for configuration alone supplies none ([signing.md](signing.md) § Configuration). A
  driver image whose note is missing or does not decode, a table that is rejected, and any other
  module are logged and released.
- **The drivers directory.** On `SET_DRIVERS_DIR` devmgr reads `/system/services/drivers/index`, the
  directory's signed index, through procmgr's verified read in the configuration role, has
  procmgr read each entry the index names once and verify it as a driver image under its
  install path (`procmgr_labels::READ_VERIFIED` in the driver role), accepts the verified copy
  only when its body's SHA-512 is the one the index holds for the entry, and reads the note from
  that copy alone, which it then creates the driver from ([signing.md](signing.md) § Configuration,
  Directory index; § Verifier Discipline). An entry that does not verify is passed over, procmgr
  logging the refusal; one whose body is not the index's, or that the directory lacks, is
  reported and passed over; and a file of the directory the index does not name is reported and
  not read, which devmgr learns by listing the directory (`NS_READDIR`, so svcmgr sends the
  subtree cap with `READDIR` beside `LOOKUP | READ`). With no index, or one procmgr refuses,
  no driver of the directory is read, a refusal a later read can outlive being retried first
  ([services/devmgr/docs/responsibilities.md](../services/devmgr/docs/responsibilities.md)
  § Create retry). A binary whose declaration matches no recorded device is
  not loaded.

### Declaration Bounds

A declaration is untrusted input to devmgr, and devmgr acts only on one a key the system trusts
signed for its driver: a boot-bundle declaration from a module the bootloader verified whose body
is the one the bundle's signed index holds, a drivers-directory one from a copy procmgr verified in
the driver role under the entry's install path whose body is the one the directory's signed index
holds ([signing.md](signing.md) § Threat Model). Writing `/system/services/drivers/` therefore
supplies no declaration, and runs no driver, that the deployer did not install: a driver the index
does not name is not read, an older signed copy of one it names is refused, and a removed one is
reported. Writing the bootstrap bundle supplies none either: the bootloader refuses a bundle with an
entry its index does not name, or with a body its index does not hold. A whole older directory or
bundle with its older index still verifies, as an older configuration directory does
([signing.md](signing.md) § Threat Model, Driver removal, addition or mixing, and Bundle entry
removal, addition or mixing). The bounds below make sure a declaration never claims more than its
device and the system's policy give it, whoever signed it:

- **Resources.** devmgr carves only from the device record. A declaration selects among the
  record's resources; it cannot name an address, a port, an interrupt, or a DMA right the
  record lacks, so a DMA declaration for a record with no `Dma` resource gets no DMA
  capability.
- **No preemption.** A bind pass binds only unbound records, and the passes over boot-bundle
  declarations run first. A drivers-directory declaration cannot take a device a boot driver
  holds, however specific its key.
- **Source.** The boot priority tier and an IOMMU family key are accepted only from a
  boot-bundle declaration. Physical access is accepted only from a boot-bundle declaration that
  matches an IOMMU record. A drivers-directory declaration of any of them is logged and
  ignored, and a drivers-directory driver runs at the auxiliary tier. A boot-bundle copy of a
  driver runs only for the bootstrap, in the IOMMU pass or the boot pass; every later start of a
  driver, a device's bind after a hot-add included, is from its canonical path under
  `/system/services/drivers/`, as vfsd starts fatfs from the bundle for the root mount alone and
  from `/system/services/fs/fatfs` for every later mount. The one exception is a restart of the
  IOMMU driver, which devmgr starts from the copy of the driver's image it keeps for the boot
  ([boot-media.md](boot-media.md) § Bootstrap-Only Boot Copies).
- **Withdrawal.** devmgr shares a wired line only among PCI functions and acpid, which takes the
  SCI and the lines of ACPI event devices; it carves the line of any other record exclusive, as
  it carves the console UART's. Whatever reset a declaration names, withdrawing the driver of a
  PCI function disables the function's wired interrupt (§ Binding). A reset of none therefore
  cannot leave a shared line asserting for the others on it.
- **Class.** Declaring a class decides which of that class's consumers talk to the driver; it
  grants no access, since the class's policy is configuration (§ Device Classes). Consumers
  treat a driver's data as untrusted. The `block` class also has the driver created inside
  memmgr's system reserve, where it may take the reserve's pages and is never evicted, from a
  declaration of either source. A source bound would give nothing. The root disk's driver is
  never restarted
  ([devmgr responsibilities § Root disk](../services/devmgr/docs/responsibilities.md#root-disk)),
  so the boot-bundle copy the boot pass binds serves that disk for the whole boot, and every
  later start of a `block` driver, a restart or a bind after a hot-add, is from its
  drivers-directory entry (§ Source). Either way the key that signed the driver's binary for
  its install path already decides the code of the storage path in the reserve.
- **DMA width.** The width limits the device's IOVA space and never widens it past what its
  remapping unit translates; devmgr knows no device's DMA width, so a driver declares its own.
  A width without DMA, outside 12 to 64 bits, or repeated rejects the declaration whole. A
  confined device's IOVA space starts at 1 MiB, so devmgr refuses to confine, and so to bind,
  a device whose width leaves it no IOVA there (20 bits or fewer).
- **Kept.** A kept driver is not withdrawn for a sleep, so it can refuse the sleep and holds its
  device through it. Only the drivers that cannot be started again may be: those of the `block`,
  `rtc` and `hwrng` classes (`driver_binding::decl::KEPT_CLASSES`). A declaration of another class,
  or of none, that asks for it is rejected whole.
- **Form.** Every field has a fixed bound (the match entries, the name's length, the vector
  count). A declaration that exceeds one, carries an unknown field kind, or fails to decode is
  rejected whole and logged. devmgr's reads of a candidate binary are bounded too, and lie
  within the boot module or the verified body: the ELF header, the section header table, and
  the one note. procmgr bounds the verified read of a drivers-directory image
  (`procmgr_labels::READ_VERIFIED_IMAGE_MAX`, 16 MiB, [limits.md](limits.md)).

---

## Matching

devmgr builds one match table from the declarations it has collected, and extends it when the
drivers directory arrives. For each unbound device record it takes the most specific match
over all the record's keys, ranked from most to least specific:

1. an exact PCI vendor and device, an IOMMU family key, or a platform key;
2. an SPCR interface type;
3. an ACPI `_HID`;
4. a PCI class;
5. an ACPI `_CID`;
6. the `boot-framebuffer` key. It is the generic fallback for the framebuffer the firmware set
   up, so a driver that matches the display device by any other key binds in its place.

Two declarations equally specific for one device are a conflict: devmgr logs it and binds neither. A
driver's instance limit counts its devices in record order (the boot scan's PCI functions by
segment, bus, device, function, then each PCI function that arrives later in its order of arrival,
or in the place of the removed function whose address it has; then the platform records in the
firmware's table order). A device no declaration matches stays recorded and unbound, and a later
declaration (a driver installed afterwards, through `BIND_DRIVERS`, or a hotplug pass) can still
match it. A hotplug pass is a drivers-directory pass over the directory `SET_DRIVERS_DIR` installed,
run against the records still unbound once a hotplug arrival has added one
([services/devmgr/docs/hotplug.md](../services/devmgr/docs/hotplug.md#binding) § Binding). A limited
driver's bound devices are counted by driver name, within a pass and across passes, so two
declarations of one name share one count and a later pass binds the driver only to the devices its
limit leaves. A PCI device's hotplug removal returns its instance once the removal has withdrawn the
driver and removed the record, so the limit bounds the devices the driver serves at once, and a
later pass can bind the driver to the device that replaces it. A withdrawal for any other cause, the
driver's death among them, returns nothing: the record stays, and no pass binds it again for the
same function once its driver is withdrawn.

The IOMMU driver is matched by its family key against the IOMMU record (the declaration's
`IommuFamily` match against `dmar` on x86-64 or `rimt` on riscv64), so one driver process serves
every unit of its family. Its resource list is one group per unit (§ Binding): the unit's round,
carrying its PCI segment, its scope, its anchor (one `Memory` cap) and how the instance starts the
unit (at boot, adopting it at a restart, or rebuilding it after a sleep), then the unit's register
`Mmio` range, and its fault interrupt when devmgr gives it one. Its binding keeps what
[device-management.md](device-management.md#iommu-discovery-and-programming) § IOMMU Discovery and
Programming specifies:

- it is bound in a pass and settle batch of its own, before the boot pass over every other
  boot-module driver;
- every unit's register `Mmio` capability and anchor are delivered to it, and devmgr keeps its
  own register capability and the anchor for the boot, for a restart
  ([device-management.md](device-management.md#iommu-driver-restart) § IOMMU Driver Restart);
- it is created `CREATE_PINNED`, `CREATE_DMA_HOLD`, and `CREATE_PHYS_ACCESS` at the boot tier,
  from its declaration's DMA and physical-access fields, and `CREATE_RESERVE`, inside memmgr's
  system reserve;
- it is given no DMA capability;
- devmgr keeps its hold's release token, and releases the hold of a dead instance once a
  restarted instance has committed.

devmgr is its only consumer, over `ipc::iommu_labels`; it serves no device class.

---

## Binding

`bind(device, driver)` is the one path that starts a driver, at boot, at `SET_DRIVERS_DIR`,
at `BIND_DRIVERS`, and for a hot-added device:

1. Carve one capability per resource of the record the declaration needs: each `Mmio` from the BAR
   pages devmgr holds where they cover it, else from the apertures, and each `IoPort` from devmgr's
   port capability, and keep the `Config` page. devmgr holds the BAR pages of the functions behind a
   managed hotplug slot
   ([services/devmgr/docs/hotplug.md](../services/devmgr/docs/hotplug.md#add-job) § Add Job) and
   every BAR capability a withdrawal or a failed bind gave back. A PCI function one of whose
   delivered pages also holds a BAR of another function is not bound ([devmgr's PCI enumeration §
   Per-Device Capability
   Creation](../services/devmgr/docs/pci-enumeration.md#per-device-capability-creation)). The BARs
   of a PCI function devmgr may give MSI-X are carved less the pages holding its MSI-X table and
   Pending Bit Array, which devmgr keeps and delivers to no driver, so one BAR may be up to three
   `Mmio` capabilities, each naming its BAR and its offset in it
   ([device-management.md](device-management.md#message-signaled-interrupts) § Message-Signaled
   Interrupts).
2. For a DMA declaration, give the device its DMA grant, confining it where an IOMMU unit
   translates it.
3. Give the interrupt capabilities the declaration's need and the record's kind allow: a PCI
   function's message-signaled vectors or its wired line
   ([device-management.md](device-management.md#message-signaled-interrupts) § Message-Signaled
   Interrupts), after the DMA grant, since on riscv64 a vector's interrupt file is mapped into the
   device's IOMMU domain before the function may signal it.
4. Create the driver through procmgr with the flags and priority its declaration implies,
   within § Declaration Bounds, from its boot module, or from the copy of its file procmgr
   verified when devmgr read its declaration, which procmgr verifies again. Only the IOMMU pass
   and the boot pass start a driver from a boot module ([boot-media.md](boot-media.md)
   § Bootstrap-Only Boot Copies).
5. Deliver the capabilities over the bootstrap protocol as a self-describing resource list: each
   capability with its resource kind and its fields, then the service endpoint, the devmgr query
   capability, the DMA capability, and, for a kept driver, the receive side of its control endpoint.
   One delivery shape serves every driver. The IOMMU record's list also carries one unit round
   before each unit's resources, carrying the unit's segment, scope, anchor and how to start it; a
   driver bound to any other record refuses a list that carries one (`driver_binding::resources`).
6. Record the driver in the pass's settle batch; the settle, the serving of ready drivers, and
   the withdrawal of the rest are unchanged
   ([responsibilities.md](../services/devmgr/docs/responsibilities.md#responsibilities)
   § Responsibilities and § Withdrawal).

`BIND_DRIVERS` (gated on `BIND_AUTHORITY`) carries a directory cap and its absolute path; devmgr
replies at once and its control thread runs a drivers-directory pass over it against the records
still unbound, through that directory's signed index and under the declaration bounds of the
`SET_DRIVERS_DIR` pass (§ Driver Declarations), and settles the drivers
it binds under the production settle bound. A pass binds a record at most once for the function
that holds it, and none binds it again once that function's driver is withdrawn, until a hotplug
arrival at the function's address takes the record over, which a pass may then bind again. So a
second request over the same directory binds nothing unless a function has arrived since. Only
devmgr's restart of a served driver that died and its retry of a start whose read or create procmgr
refused start that driver again on the record, which stays bound
([Create retry](../services/devmgr/docs/responsibilities.md#create-retry)).

Each bind pass is one settle batch: the IOMMU pass, the boot pass over boot-module drivers,
the pass at `SET_DRIVERS_DIR`, one pass per `BIND_DRIVERS`, and a hotplug pass. Withdrawing a
driver runs three steps in order:

1. the DMA and Bus Master Enable steps that apply to every DMA-capable device;
2. for a PCI function, setting the Interrupt Disable bit of its Command register through the
   kept `Config` page, so the function stops asserting its wired line whoever else shares it,
   and clearing its MSI Enable and MSI-X Enable, MSI-X's Function Mask set, so it signals none
   of its message-signaled targets;
3. the reset the declaration names.

---

## Device Classes

A device class is a name (`block`, `serial`, `audio`) shared by the drivers that serve one
service protocol and the consumers that speak it. devmgr does not interpret the name: it
interns each class name a declaration or a class file gives it into a bounded runtime table,
and its source lists no class. svcmgr's class-file parser lists those whose class file may grant
rights (`svc-defs`' `class::CLASSES`), each with its protocol's right names.

A class's access policy is configuration, set where every other access is set, never by a
driver:

- **Class file.** `/system/config/devmgr/classes/<name>.class`, in the `.svc` grammar
  ([service-definitions.md](../services/svcmgr/docs/service-definitions.md#grammar)), gives
  the class's name (an optional `class = <name>` key; the file's stem when absent) and the
  client kind and rights devmgr stamps on the SEND it hands out (`grants = client[+<right>]...`).
- **Publication.** For each class file, svcmgr sends devmgr `MINT_CLASS_SEND`, a label gated on
  `CLASS_AUTHORITY` that only svcmgr and init hold, and receives a class SEND: a SEND on devmgr's
  registry endpoint whose badge is of devmgr's class kind and carries the class's rights over its
  slot, with the badge itself in the reply. The request carries the rights and the class name (at
  most `MAX_CLASS_NAME_BYTES` = 32 bytes). svcmgr publishes the class seed-only as
  `devmgr.class.<stem>` (the file's stem, so a second file publishes a differently attenuated SEND
  on one class) before it sends `SET_DRIVERS_DIR`. A service reaches a class only when its `.svc`
  `seed` line names that publication. svcmgr derives each seed of it from its own badge-less SEND on
  the registry endpoint, with the class's badge and a holder number no other seed was given, so
  devmgr tells the clients of a class apart and svcmgr's launches wait on no answer of devmgr's.
- **Bootstrap.** The one class a bootstrap service needs before svcmgr runs is block, for
  vfsd's root mount. init requests it over the same label, with the block protocol's mount
  right, as part of the fixed bootstrap structure (§ Principle), and reads no class file for
  it. Every other consumer, logd included, is launched by svcmgr and reaches its classes
  through svcmgr's publications.
- **Badge.** One generic badge layout (`devmgr_labels::class_badge`), defined once beside the
  registry protocol, carries the slot, the rights and a holder number: 0 on the SEND devmgr mints,
  and one of its own on each SEND svcmgr seeds. devmgr counts what it keeps for a client of a class
  against that badge ([supervision.md](supervision.md) § Fatal Services, rule 3). No class has an
  authority bit of its own; `BIND_AUTHORITY` gates only `BIND_DRIVERS`.

Every driver of a class is served under its class file's policy, so no declaration can widen
access to its class, and a deployment that installs no class file for a class serves it to no
one.

One registry label, `QUERY_DEVICE`, serves every class. It carries an instance ordinal in `data[0]`
(0 is the first) and takes the class and its rights from the caller's class SEND, never from the
message; the request gate refuses a registry SEND not of the class kind
([ipc-design.md](ipc-design.md) § Request Contract). devmgr answers with the SEND on the served
driver at that ordinal, a client badge carrying the badge's rights, `WITHDRAWN` at a withdrawn
driver's ordinal, and `NO_DEVICE` past the last served driver of the class, which a class whose
drivers the drivers-directory pass binds is at every ordinal before `SET_DRIVERS_DIR` arrives. A
query received while that pass or its settle runs, whose answer would name no driver, waits until
both are done and is answered from the settled drivers. A class's ordinals are assigned in the order
its drivers are first served: within one pass in record order, and a later pass appends after every
ordinal an earlier pass assigned. An ordinal never moves once its pass settles, and a withdrawn
driver's ordinal stays as a tombstone. A class configured with no served driver, and a served class
no class file configured, are logged after the drivers-directory settle. devmgr's class table holds
at most 64 classes.

A consumer learns that a class changed through a second label on its class SEND, `WATCH_CLASS`,
which the request gate refuses like `QUERY_DEVICE` on a SEND not of the class kind. A class SEND
carries no grant right, so devmgr creates the watch's Notification itself and replies with a copy
that carries the wait right only, with the ordinals the class has served so far, withdrawn ones
included. devmgr signals the Notification, without blocking, in the hold of its registry lock that
serves a new driver of the class and in each that withdraws one, so a consumer that registers and
then probes `QUERY_DEVICE` from its last known ordinal misses no change. A consumer that cannot run
without a class's driver waits on the watch while the class serves none, and never polls
`QUERY_DEVICE`. The holder of a class SEND has at most `MAX_HOLDER_WATCHES` = 2 watches of the
class, a class holds at most `MAX_CLASS_WATCHERS` = 8, and a registration past either is refused
`WATCHERS_FULL`. A watch lasts while its consumer holds a copy of the Notification: devmgr drops it,
the next time it signals the class or refuses a registration for one of the two bounds, once its own
copy is the only reference left, as it is after the consumer deletes its copy or exits.

A consumer asks where a served driver's device sits with `QUERY_DEVICE_LOCATION` on its class SEND,
which the request gate refuses like `QUERY_DEVICE` on a SEND not of the class kind. devmgr answers
with the PCI segment, bus, device, and function of the function it bound the driver at that ordinal
to, `NO_LOCATION` for a driver of a platform device, and `WITHDRAWN` and `NO_DEVICE` at the ordinals
`QUERY_DEVICE` answers them at. An ordinal is not stable across boots; the location names the
device. vfsd keeps each disk's location ([services/vfsd/README.md](../services/vfsd/README.md)).

The class's protocol (its labels, message layouts, and right positions) is the contract
between its drivers and its consumers, and is the one artefact both compile against. It is
per class, never per driver. devmgr reads none of it but the union of the classes' right positions,
which bounds what a class file may grant (`devmgr_labels::CLASS_RIGHTS`). svcmgr reads each class's
right names alone, from `class::CLASSES` in `services/svcmgr/svc-defs`: a class with no row there
can grant `client` with no right, and a class file of it that names a right is refused. So adding a
class whose drivers gate a request on a right also adds its row there, and extends `CLASS_RIGHTS`
when the class defines a right position the union lacks. The existing protocols live in
`shared/ipc`; a new class's protocol SHOULD be a crate of its own.

---

## Hotplug

Hotplug adds no binding path: an enumerator that learns of an added device appends its
record and runs a bind pass over it; one that learns of a removed device withdraws its
driver, which leaves a tombstone at its ordinal. The pass is a drivers-directory pass, so an
added device binds from `/system/services/drivers/` at the auxiliary tier, whatever its class, a
disk included (§ Declaration Bounds, Source). Either change signals the class's watches (§ Device
Classes), so a consumer learns of it without probing. The event sources are specified in
[services/devmgr/docs/hotplug.md](../services/devmgr/docs/hotplug.md): devmgr appends and binds a
function added to a PCI Express slot it controls natively, under the host bridge's `_OSC` or the
platform description table's `pcie_native_hotplug` grant, and withdraws the driver of a function
removed from one before it powers the slot off. On a slot the firmware drives, it does the same on
the device checks and eject requests acpid posts from the firmware's `Notify`, and withdraws before
acpid ejects the card.

---

## Test Fixtures

A fixture driver is bound through `bind(device, driver)` against a device the test launch
attaches (`cargo xtask run --test-devices`), like any driver, and a test reaches it through
`QUERY_DEVICE` on the test class, whose class file only a test deployment installs.

- `test-dma` binds QEMU's `edu` device (PCI `1234:11e8`) in the `SET_DRIVERS_DIR` pass.
- `test-fault` is installed in `/system/tests/drivers/`, whose signed index the pack of a
  services-layer image or a test image writes and which no boot-time pass reads, and binds the QEMU
  `pci-testdev` functions (PCI `1b36:0005`) only through `BIND_DRIVERS`. Each instance takes
  its role from its resource list: no BAR 2 serves, a 16 KiB BAR 2 exits once its round arrives so
  devmgr abandons that bind and goes on, a 4 KiB BAR 2 never reports ready, and an 8 KiB BAR 2
  fails its bootstrap so devmgr destroys it mid-bootstrap.

---

## Summarized By

[Architecture Overview](architecture.md), [Boot Media](boot-media.md),
[Device Management](device-management.md), [Threat Model](threat-model.md),
[services/acpid/README.md](../services/acpid/README.md),
[PCI Enumeration](../services/devmgr/docs/pci-enumeration.md),
[devmgr Responsibilities and Capabilities](../services/devmgr/docs/responsibilities.md),
[services/drivers/README.md](../services/drivers/README.md),
[Driver Model](../services/drivers/docs/driver-model.md),
[services/drivers/test-dma/README.md](../services/drivers/test-dma/README.md),
[services/drivers/virtio/blk/README.md](../services/drivers/virtio/blk/README.md),
[shared/driver-binding/README.md](../shared/driver-binding/README.md)
