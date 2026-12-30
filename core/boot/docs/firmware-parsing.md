# Firmware Parsing

The bootloader performs narrow, targeted firmware parsing to populate
seven parts of `BootInfo`:

1. `cpu_count` / `bsp_id` / `cpu_ids` — the CPU topology handed to the
   kernel for SMP bring-up.
2. `kernel_mmio` — the arch-specific MMIO register bases the kernel
   itself consumes (LAPIC / IOAPIC on x86-64 via ACPI MADT; UART
   and the supervisor-level APLIC domains and IMSIC layout on RISC-V via
   ACPI MADT + SPCR, with any fields left zero by ACPI filled from the DTB;
   see [acpi.md](acpi.md) and [dtb.md](dtb.md)), plus the riscv64 hart
   facts carried in the same struct (`timebase_freq`, `hart_caps`). Not a
   capability surface, except on RISC-V, where the kernel mints one
   additional `Mmio` capability over the console UART range (`uart_base` /
   `uart_size`). That range can also lie inside an aperture: the ACPI
   seeder's arch defaults (`default_mmio_apertures`) cover the QEMU virt UART
   page, and the DTB seeder adds any `ns16550a` node's first `reg` entry (see
   [docs/capability-model.md](../../../docs/capability-model.md#initial-capability-distribution)).
3. `mmio_apertures` — firmware parsing contributes coarse `{phys_base, size}`
   MMIO seed regions, which are clipped by the UEFI memory map and merged
   into the final aperture list this field carries (see
   [`mmio_apertures` construction](#mmio_apertures-construction)). The kernel mints
   one `Mmio` capability per aperture entry its Phase 6 validates (see
   [initialization.md](../../kernel/docs/initialization.md#phase-7-capability-system)).
4. `boot_entropy_seed` / `boot_entropy_len` — the DTB `/chosen/rng-seed`
   fallback, consulted only when `EFI_RNG_PROTOCOL` yields no seed
   (DTB-only; see [boot-flow.md](boot-flow.md) step 5c).
5. `vmgenid_paddr` — the VM Generation ID GUID address from the QEMU
   VMGENID SSDT scan, run wherever an RSDP is present (only x86-64 QEMU
   wires the device today); zero when absent.
6. `numa` — the NUMA topology handed to the kernel: each CPU's node, each RAM range's node and
   the distances between the nodes. It comes from the ACPI SRAT (with the MADT, which maps a
   RINTC affinity's ACPI processor UID to its hart, and the SLIT when present) when an RSDP
   exists, else from the device tree's `numa-node-id` properties and `/distance-map` (see
   [acpi.md](acpi.md), [dtb.md](dtb.md) and [boot-flow.md](boot-flow.md) step 5). A firmware
   that names no topology gives all zero.
7. `sleep` — the sleep registers and the FACS's address, from the ACPI FADT wherever an RSDP
   is present, for the kernel's system sleep entry (see [acpi.md](acpi.md) and
   [power-management.md](../../../docs/power-management.md) § The Sleep Entry); all zero when the
   firmware does not name every register a sleep needs.

The bootloader does **not** emit per-device capabilities, interrupt
descriptors, PCI ECAM descriptors, or firmware-table read-only caps.
Device-level work lives in userspace, which re-parses ACPI / DTB from
the passthrough addresses in `BootInfo.acpi_rsdp` and
`BootInfo.device_tree` (see
[device-management.md](../../../docs/device-management.md#raw-firmware-passthrough)).

Detailed per-parser invariants — ACPI table-walk and DTB-walk specifics —
are owned by [acpi.md](acpi.md) and [dtb.md](dtb.md). This document covers
the surface the bootloader consumes from firmware and the dispatch rules.

---

## Architecture Dispatch

Firmware table location is obtained from `EFI_CONFIGURATION_TABLE`:

| GUID | `BootInfo` field | Typical architecture |
|---|---|---|
| `EFI_ACPI_20_TABLE_GUID` | `acpi_rsdp` | x86-64 (and ACPI-capable RISC-V platforms such as QEMU+EDK2 virt) |
| `EFI_DTB_TABLE_GUID` | `device_tree` | RISC-V firmware that installs the FDT table (not QEMU+EDK2, which publishes ACPI only) |

The configuration table is a flat array (`SystemTable->NumberOfTableEntries`
entries, each a `(GUID, pointer)` pair). The bootloader scans the array
unconditionally for each GUID, stopping at the first matching entry, and
records the physical address of each found table in the appropriate
`BootInfo` field. If a GUID is
absent, its field is zeroed.

Both fields may be non-zero on a platform that exposes both ACPI and a
DTB; no currently targeted host does, since QEMU+EDK2 on RISC-V hands
the bootloader ACPI only. On RISC-V the bootloader runs ACPI first for
`kernel_mmio` and then lets the DTB pass fill in any field ACPI left
zero; the two never overwrite each other. Userspace handles both
passthrough addresses the same way.

---

## Table Bounds

Every firmware table is hostile input: its own length field (an SDT header's `Length`, a device
tree header's `totalsize`) is a value the firmware wrote, and a bootloader that made a slice of
that many bytes from the table's address would read wherever the value points. The bootloader
therefore makes a slice of firmware memory in one place,
[`core/boot/src/tables.rs::TableMap::view`](../src/tables.rs), and only for a range the UEFI
memory map gives wholly to firmware data:

1. The RSDP is viewed at its fixed 36 bytes; each SDT, the XSDT included, first as its 36-byte
   header, then at the length the header reports; the device tree first as its 40-byte header,
   then at its `totalsize`.
2. Each view is checked by `boot_firmware::region::firmware_range` against the memory map's
   descriptors: every byte of the range must lie in a descriptor of an accepted type, abutting
   descriptors joined, and no descriptor of a refused type may overlap it. A range whose end
   overflows the address space is refused.
3. A refused view makes no slice. The table reads as absent, as a malformed one does, and the
   console reports the table, its address range, and the memory type or the hole that refused it
   (once per address; the reads before the serial console is up report nothing).

The memory map is the cap on a hostile length: whatever a length field says, a slice cannot reach
memory the map types as memory-mapped I/O, a hole, or free memory. Reserved memory is accepted (the
table below gives why), and on some platforms it also holds device registers the map does not type
as memory-mapped I/O, which a length running into it could reach. No constant caps a table's size.
The decoders in `core/boot/firmware` and `shared/firmware-tables` then read only inside the slice
they are given, which their property checks, fuzz targets and proof harnesses establish
([core/boot/firmware/README.md](../firmware/README.md),
[docs/testing.md](../../../docs/testing.md#bounded-verification)).

The map is the one `efi_main` takes before the console is up, and it bounds every read of the
boot: those of step 5, the count pass of the aperture seeds ahead of step 6, and step 9's after
`ExitBootServices`, the last of which precedes the map's scrub and its record for the kernel to
reclaim. One map gives every reader the same verdict on each table, so step 9's fill pass reads
the tables the count pass counted and no others. When that `GetMemoryMap` fails, every view is
refused and the boot proceeds as on a platform without firmware tables.

The accepted types are those UEFI 2.10 lets a table or a device tree occupy:

| Type | Accepted | Why |
|---|---|---|
| `EfiACPIReclaimMemory` | yes | ACPI tables loaded at boot may live here (recommended) (§ 2.3.2 and the per-architecture § 2.3.x lists); the device tree must (§ 4.6.1.3; EBBR § 2.4.2) |
| `EfiACPIMemoryNVS` | yes | ACPI tables may live here, and the FACS must (§ 2.3.x) |
| `EfiRuntimeServicesData` | yes | a configuration table loaded at boot may live here (recommended) (§ 2.3.x); the RSDP is one (§ 4.6) |
| `EfiBootServicesData` | yes | a configuration table loaded at boot may live here (§ 2.3.x); EDK2's QEMU platforms leave the device tree here |
| `EfiLoaderData` | yes | a UEFI application may modify or replace the device tree (§ 4.6.1.3), and its data is this type (Table 7.5) |
| `EfiReservedMemoryType` | yes | § 2.3.2 states an intent that no configuration table lives here, not a requirement; accepted so firmware that leaves a table there still boots with it |
| `EfiLoaderCode`, `EfiBootServicesCode`, `EfiRuntimeServicesCode` | no | code, which holds no table |
| `EfiConventionalMemory` | no | free memory (Table 7.5), which no table occupies |
| `EfiUnusableMemory` | no | memory with errors (Table 7.5) |
| `EfiMemoryMappedIO`, `EfiMemoryMappedIOPortSpace` | no | device registers, whose reads have side effects |
| `EfiPalCode` | no | Itanium firmware code |
| `EfiPersistentMemory` | no | `AllocatePages` refuses the type (§ 7.2.1), so firmware cannot place a table there |
| `EfiUnacceptedMemoryType` | no | memory not yet accepted by the guest, which faults on access |
| any other value | no | undefined types, and the OEM and OS ranges, whose contents UEFI does not define |

No real-hardware memory map has been checked against this list; QEMU's (q35 and virt, under EDK2)
place every table the bootloader reads in an accepted type.

---

## Per-parser invariants

Table-walk details — RSDP/XSDT/MADT/MCFG validation, entry-type
handling, signature matching, per-field extraction rules — live
with the parser each covers:

- ACPI walk invariants: [acpi.md](acpi.md).
- Device Tree walk invariants: [dtb.md](dtb.md).

The decoders are slice-taking functions in two host-tested crates: the format layer both the
bootloader and devmgr read (RSDP, SDT header, XSDT, MADT and DMAR structure steps, MCFG, SPCR,
the flattened device tree's header and token walk) in
[shared/firmware-tables](../../../shared/firmware-tables/README.md), and the bootloader's own
readings of them (CPU IDs, AIA, hart capabilities, the TPM and VMGENID scans, the aperture
seeds, the NUMA topology, the memory-map check) in [core/boot/firmware](../firmware/README.md).

This document covers only the cross-parser coordination: dispatch
(above), table bounds (above), aperture construction (below), and parsing-depth policy.

---

## `mmio_apertures` construction

The aperture list delivered in `BootInfo.mmio_apertures` is assembled
after `ExitBootServices` by
[`core/boot/src/memory_map.rs::derive_mmio_apertures`](../src/memory_map.rs):

1. Take no aperture from the raw UEFI memory map itself: its
   `EfiMemoryMappedIO` and `EfiMemoryMappedIOPortSpace` descriptors are the
   ranges the firmware asks the operating system to map for its runtime
   services, which after `ExitBootServices` the UEFI specification leaves to
   the firmware tables to describe as devices, and the firmware's variable
   store's flash is one of them on the EDK2 and OVMF builds the project runs
   ([§ Firmware exclusion](#firmware-exclusion)). The map clips the seeds of
   step 2 instead.
2. Collect the seeds produced by
   [`core/boot/src/tables.rs::aperture_seeds`](../src/tables.rs) for every
   firmware source that is present (`boot_firmware::seeds::acpi_table_seeds` over
   each ACPI table, the arch defaults, then `boot_firmware::dtb::Tree::seeds`), and
   the GOP framebuffer, which
   UEFI typically reports as `EfiReservedMemoryType` and only the bootloader can
   carry past `ExitBootServices`. The seeds go to a buffer step 6 sized from a
   count pass of the same walk over the same tables, ahead of step 6,
   one slot more for the framebuffer, so every seed has a slot; the ACPI
   seeder's heuristic PCI windows go to a separate buffer, sized the same way. A
   seed past its buffer would be dropped with a diagnostic, which only a table
   changed between the two passes could cause. Each seed is first clipped to the memory map as
   [§ Firmware exclusion](#firmware-exclusion) defines, so it contributes only
   the gaps the subtracted ranges leave, and a seed wholly inside one contributes
   nothing.
3. Merge every piece, as it is collected, into the output list kept sorted by
   `phys_base`, joining adjacent and overlapping entries, so the list is minimal
   and non-overlapping at every step and no scratch buffer bounds the input.
4. Cap at the array's capacity, `memory_map::aperture_capacity` of the step 6
   entry array's capacity: every aperture starts at a seed's base or at the end
   of a descriptor clipped out of a seed, and no map read from the
   step 7 buffer holds more descriptors than the entry array
   ([memory-map.md](memory-map.md) § Sizing the Entry Array), so with the seeds step 6
   counted the apertures always fit. When more pieces than
   the capacity are disjoint at once, a later piece could still bridge them, so the
   list is rebuilt by taking the pieces in ascending `phys_base` order, which keeps
   exactly the lowest apertures the array holds of the full merge; when the full
   merge holds more, the highest are dropped with a diagnostic.

The firmware tables, the arch defaults and the framebuffer are the only
sources; the UEFI memory map decides only what each seed loses. A window the
map reports as `Reserved` or as MMIO (LAPIC / IOAPIC / APLIC / IMSIC / ECAM /
BAR windows, on real firmware often runtime MMIO) becomes an aperture where a
seed names it.

### Firmware exclusion

Apertures are coarse but **not indiscriminate**. No aperture covers RAM or
firmware-exclusive state, and none covers firmware runtime MMIO that no naming
source names. Step 1 takes nothing from the map, and step 2 clips each seed by
its class:

- **Named seeds** are LAPIC, IOAPIC, APLIC, IMSIC, ECAM, VT-d remapping units (DMAR), the
  TPM's register window (TPM2), UART, RTC, `virtio,mmio` and other DTB nodes, and the
  framebuffer. They are windows a firmware table, the DTB, or GOP names as a device's registers
  or frame buffer, or that the arch defaults fix at a platform-defined register address
  (`default_mmio_apertures`, and `tpm_register_window` for a TPM the `TPM2` table reports).
  - Every range of the RAM-class types (`EfiConventionalMemory`, `EfiBootServicesCode`,
    `EfiBootServicesData`, `EfiLoaderCode`, `EfiLoaderData`, `EfiACPIReclaimMemory`,
    `EfiPersistentMemory`) and of the firmware-exclusive types (`EfiRuntimeServicesCode`,
    `EfiRuntimeServicesData`, `EfiACPIMemoryNVS`) is subtracted.
  - `EfiReservedMemoryType` is not subtracted: firmware reports the GOP framebuffer and
    some interrupt-controller and ECAM windows as Reserved, and a named seed covers such a
    range only where the device it names lives.
  - `EfiMemoryMappedIO` and `EfiMemoryMappedIOPortSpace` are not subtracted either: real
    firmware reports ECAM and interrupt-controller windows as runtime MMIO, and a named seed
    names the device there. A named seed that overlaps such a descriptor is kept and logged
    (`boot: MMIO apertures: named window ... overlaps firmware runtime MMIO ...; kept`), so a
    boot shows a named window over a range the firmware also keeps for its runtime services.
  - The riscv64 defaults are the QEMU virt ECAM, UART, and RTC windows. The bootloader does
    not identify the platform, so it appends them on every riscv64 boot whose ACPI
    validates. They hold only on QEMU virt, the one riscv64 platform it is built for. On any
    other platform those addresses name no device, and Reserved memory under them stays in
    an aperture.
- **Heuristic windows** are the MCFG-derived 32-bit and 64-bit PCI BAR windows and the
  riscv64 default PCI windows (`default_pci_windows`), placed by a QEMU layout
  heuristic rather than named by firmware. Every range the memory map describes is
  subtracted, `EfiReservedMemoryType` and MMIO included, so only the map's holes
  remain. Firmware-reserved DRAM inside such a window (SMM memory, graphics stolen
  memory) and firmware runtime MMIO therefore never become apertures.
- **MMIO descriptors** are no source. The UEFI specification gives
  `EfiMemoryMappedIO` and `EfiMemoryMappedIOPortSpace` one use, the ranges the
  firmware's runtime services need mapped, and leaves the description of the
  system's devices after `ExitBootServices` to the firmware tables. The firmware's
  variable store's flash is such a range: the riscv64 EDK2 reports `virt`'s second
  pflash unit, and OVMF built without SMM its whole flash, as runtime MMIO
  ([docs/boot-media.md](../../../docs/boot-media.md) § Firmware Variable Store). So the
  bootloader hands on no aperture over the store on the firmware the project runs, by
  the maintainer's decision whatever the descriptor's attributes say, and fails closed
  on a firmware that reports a device window only as an MMIO descriptor: that window
  reaches no driver until a firmware table or the device tree names it.

Userspace therefore never receives an `Mmio` capability over RAM, over
runtime-services or ACPI NVS memory, or over Reserved memory or runtime MMIO
that no named seed covers (see
[abi/boot-protocol](../../../abi/boot-protocol/README.md#contract-for-a-compliant-bootloader)).
The kernel re-checks the RAM half at Phase 6, rejecting any aperture that intersects a
RAM-class memory-map region
([initialization.md](../../kernel/docs/initialization.md#phase-6-platform-resource-validation)).

---

## Parsing Depth

The bootloader's firmware parsing is deliberately narrow. It does not:

- Evaluate ACPI AML bytecode (DSDT, SSDT method evaluation); acpid, a userspace service, does
  ([services/acpid/README.md](../../../services/acpid/README.md)).
- Walk the ACPI namespace to resolve `_CRS`, `_HID`, or device
  dependencies.
- Parse DTB `interrupt-map` properties or complex `ranges` translations
  beyond the PCI host-bridge ranges.
- Enumerate PCI buses or read PCI configuration space.
- Identify specific device models or driver requirements.
- Enumerate IOMMU topology: of the ACPI DMAR it reads only each VT-d unit's register window, to
  seed an aperture over it ([acpi.md](acpi.md)); the units' scopes, reserved regions, and
  programming are devmgr's.
- Produce per-device capabilities of any kind.

All of these but AML evaluation are `devmgr`'s responsibility. The bootloader produces the
minimum set of coarse descriptors the kernel needs to mint initial
capabilities; per-device assignment is a userspace concern re-derived
from the ACPI/DTB passthrough addresses in `BootInfo` (see
[device-management.md](../../../docs/device-management.md#raw-firmware-passthrough)).

---

## Summarized By

[core/boot/README.md](../README.md), [ACPI Parsing](acpi.md), [Boot Flow](boot-flow.md),
[Device Tree Parsing](dtb.md), [UEFI Environment](uefi-environment.md),
[Device Management](../../../docs/device-management.md),
[services/drivers/goldfish-rtc/README.md](../../../services/drivers/goldfish-rtc/README.md)
