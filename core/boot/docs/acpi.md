# ACPI Parsing

ACPI table-walk invariants for the bootloader's narrow extractors.
Higher-level flow (how ACPI parsing feeds the boot sequence) is owned by
[firmware-parsing.md](firmware-parsing.md); this document owns the
invariants internal to the ACPI walker itself.

The decoders are slice-taking functions: the format layer (RSDP, SDT header, XSDT, the MADT and DMAR
structure steps, MCFG, SPCR) in
[`shared/firmware-tables`](../../../shared/firmware-tables/README.md), and the bootloader's readings
(CPU IDs, AIA, RHCT, TPM2, VMGENID, the NUMA topology, the aperture seeds) in
[`core/boot/firmware/src/acpi.rs`](../firmware/src/acpi.rs) and
[`core/boot/firmware/src/seeds.rs`](../firmware/src/seeds.rs). The walk from the RSDP to each
table's bytes is [`core/boot/src/tables.rs`](../src/tables.rs)'s `Acpi`, which views every table
through the memory map ([firmware-parsing.md](firmware-parsing.md) § Table Bounds), and the
arch-specific extractors are
[`core/boot/src/arch/x86_64/acpi_kernel_mmio.rs`](../src/arch/x86_64/acpi_kernel_mmio.rs) and
[`core/boot/src/arch/riscv64/acpi_kernel_mmio.rs`](../src/arch/riscv64/acpi_kernel_mmio.rs).

---

## Scope

The bootloader parses a minimal subset of ACPI: the RSDP, XSDT, MADT,
MCFG, DMAR and TPM2 (for aperture seeds alone), (RISC-V only) SPCR and RHCT, the FADT's sleep
registers and the FACS it names, and every SSDT, which it scans for the QEMU VMGENID `VGIA` named
DWORD without evaluating AML. Every other table (DSDT, BERT, EINJ, …) is left untouched; it remains
reachable from the RSDP via the passthrough `BootInfo.acpi_rsdp`
pointer, and any userspace component that needs it re-parses the tree
itself (see [firmware-parsing.md](firmware-parsing.md)).

SPCR is consumed only on RISC-V and only for the UART base address:
once by the pre-Step-1 serial-init path (see [console.md](console.md))
and once by the `kernel_mmio` extractor (Step 9, `populate_kernel_mmio`). No other SPCR field
is extracted. SPCR is not walked on x86-64 because the x86-64 console
path uses a fixed-convention COM1 I/O-port UART that requires no
discovery.

The bootloader does **not** evaluate AML. It reads static table fields
only; ACPI namespace evaluation, `_CRS`/`_HID`/`_PRT` resolution, device
binding, and IOMMU-topology discovery are userspace concerns; see
[firmware-parsing.md](firmware-parsing.md) §"Parsing Depth". AML runs in acpid, a userspace
service that starts after the kernel has taken what it needs from the tables
([services/acpid/README.md](../../../services/acpid/README.md)).

---

## Revision Gating

Only ACPI 2.0 and later are supported. The RSDP revision byte at
offset 15 must be ≥ 2; otherwise every bootloader ACPI walker returns
empty output (the RSDP address is still passed through in `BootInfo.acpi_rsdp`).
ACPI 1.0 (RSDT-only) systems are outside the targeted platform set.

The XSDT pointer at RSDP offset 24 is the authoritative table root; the
32-bit `RsdtAddress` at offset 16 is ignored.

---

## Tables Consumed

| Table | Signature | Extracted into |
|---|---|---|
| MADT | `"APIC"` | `BootInfo.cpu_count` / `cpu_ids` via LAPIC (type 0), Local x2APIC (type 9, 32-bit IDs), and RINTC (type 0x18). On x86-64: `BootInfo.kernel_mmio` LAPIC base (MADT header + type-5 override) and IOAPIC entries (type 1). On RISC-V: `BootInfo.kernel_mmio.aplics` (each domain's base, size, external interrupt sources and GSI base) from every APLIC entry (type 0x1A) with a non-zero base, in table order; and `kernel_mmio.imsic`, the index widths and identity count from the IMSIC entry (type 0x19) and the base from the first enabled RINTC's IMSIC file address less that hart's offset in the layout, reported only when every enabled RINTC's IMSIC file lies at the layout's address for its hart ID. Aperture seeds for LAPIC, IOAPIC and every RISC-V APLIC domain, and one per IMSIC file an enabled RINTC entry names; the aperture merge joins abutting files into one aperture per IMSIC group and leaves the gaps between groups unseeded. |
| MCFG | `"MCFG"` | Aperture seeds for each ECAM window and the derived 32-bit / 64-bit PCI BAR windows (QEMU-layout heuristic: real hardware advertises these windows through the host bridge's `_CRS`, which the bootloader does not evaluate; see [firmware-parsing.md](firmware-parsing.md) §"Parsing Depth"). An absent MCFG contributes no seed; the arch's platform defaults below are appended either way. The ECAM windows are named seeds; the PCI BAR windows are heuristic windows, which reach `mmio_apertures` only where the memory map leaves them undescribed or reports MMIO (see [firmware-parsing.md](firmware-parsing.md) §"Firmware exclusion"). |
| DMAR | `"DMAR"` | x86-64 VT-d platforms: an aperture seed for each DMA Remapping Hardware Unit's register set (DRHD, type 0: its register base and `2^size` pages). No other table names those pages, and devmgr hands each to the VT-d IOMMU driver as an `Mmio` cap ([docs/device-management.md](../../../docs/device-management.md#iommu-discovery-and-programming) § IOMMU Discovery and Programming). A DRHD with a zero or unaligned base is skipped. The bootloader reads nothing else from the DMAR; devmgr walks it for the units' scopes. |
| TPM2 | `"TPM2"` | An aperture seed for the TPM's register window, the arch's (`arch::current::tpm_register_window`: on x86-64 the PC Client TPM range, `0xFED4_0000` for `0x5000` bytes, its five localities; none on riscv64), when the table's start method is 6 (the FIFO interface) or 7 (the CRB interface started through its start register) with the CRB control area inside that window. The table names no range of its own, no other table names the TPM's pages, and devmgr hands them to the TPM driver as an `Mmio` cap ([services/drivers/docs/tpm.md](../../../services/drivers/docs/tpm.md) § Discovery). Any other start method, a table too short to hold one, or a control area outside the window seeds nothing. The bootloader reads nothing else from the TPM2 table. |
| SPCR | `"SPCR"` | RISC-V only: `BootInfo.kernel_mmio.uart_base` (from the Generic Address Structure of the first SPCR, of at least the 80 bytes through its GSI field, whose address-space identifier is MMIO). `uart_size` is set to the ns16550a conventional 0x100 (SPCR does not carry a region size; the later DTB pass fills `uart_base` / `uart_size` only when ACPI left `uart_base` zero). The pre-Step-1 serial-init path uses the same walk to pick up a UART base for early diagnostics (see [console.md](console.md)). |
| RHCT | `"RHCT"` | RISC-V only, Step 9 (`populate_kernel_mmio`): `BootInfo.kernel_mmio.timebase_freq` from the time-base-frequency field, and the `HART_CAP_*` bits (Sstc, Svpbmt, Svinval, Svnapot, Ssaia, Zawrs, Zicfiss) named by every ISA-string node (a per-bit AND; zero when no ISA-string node exists); and whether every one names Zimop and Zcmop, which the bootloader checks itself and does not pass on. |
| SRAT | `"SRAT"` | `BootInfo.numa`: each enabled Processor Local APIC (type 0), Processor Local x2APIC (type 2) and RINTC (type 7) affinity gives its CPU's proximity domain (a RINTC names its hart through the ACPI processor UID the MADT's RINTC entry carries), and each enabled Memory Affinity (type 1) gives a RAM range with its domain. Domains become dense node ids in ascending order ([boot-flow.md](boot-flow.md) § Step 5). |
| SLIT | `"SLIT"` | `BootInfo.numa` distances: the byte at `from * localities + to` for each pair of nodes' domains. Taken only when every pair is well-formed (10 on the diagonal, above 10 elsewhere); otherwise the kernel takes its default distances. Read only beside an SRAT. |
| FADT | `"FACP"` | Every architecture where an RSDP is present, Step 9: `BootInfo.sleep`. On ACPI fixed hardware, the ports `PM1a_CNT_BLK` and, when present, `PM1b_CNT_BLK`; with `HW_REDUCED_ACPI` set, `SLEEP_CONTROL_REG` and `SLEEP_STATUS_REG`, each a port or a byte of memory; and the FACS's address, `X_FIRMWARE_CTRL` when it is non-zero, else `FIRMWARE_CTRL`. The record is whole or all zero. The decoder is the one devmgr serves acpid's registers from ([shared/firmware-tables](../../../shared/firmware-tables/README.md)), so the kernel checks a caller's capability against the register devmgr carved it over. |
| FACS | `"FACS"` | Its signature and a length of 64 bytes or more, as the check that the address the FADT gives holds one; its 64 bytes must lie in memory the map gives to firmware data ([firmware-parsing.md](firmware-parsing.md) § Table Bounds). Nothing is read out of it. |
| SSDT | `"SSDT"` | Every architecture where an RSDP is present, Step 9: `BootInfo.vmgenid_paddr`, the non-zero, 4 KiB-aligned `VGIA` named-DWORD value plus the 40-byte GUID offset; an SSDT whose OEM table ID starts with `VMGENID` is preferred, otherwise the first SSDT carrying the pattern. No AML is evaluated. |

After the table walk, the seeder (`core/boot/src/tables.rs::aperture_seeds`) appends the arch's
platform defaults whenever the RSDP revision and the XSDT validate, MCFG present or absent: the
register windows (`arch::current::default_mmio_apertures`) as named seeds and the PCI windows
(`arch::current::default_pci_windows`) as heuristic windows. Both lists are empty on x86-64; on
riscv64 the register windows are the QEMU virt ECAM window and the ns16550a UART and Goldfish RTC
register pages (the seeder reads only MADT, MCFG, DMAR, and TPM2, so no table seeds those two pages;
the aperture seeder does not read SPCR), and the PCI windows are the 32-bit and 64-bit windows. Any
overlap with the MCFG-derived seeds is collapsed by `derive_mmio_apertures` (see
[firmware-parsing.md](firmware-parsing.md) §"`mmio_apertures` construction"). Like the MCFG
heuristic windows, the default PCI windows ignore the memory map (the riscv64 64-bit window `[16
GiB, 32 GiB)` covers RAM on a virt guest with more than about 14 GiB); `derive_mmio_apertures` keeps
only the parts of a heuristic window the map leaves undescribed (see
[firmware-parsing.md](firmware-parsing.md) §"Firmware exclusion").

Every signature outside this table is ignored by the bootloader. Userspace consumes
the remaining ACPI tree via `BootInfo.acpi_rsdp`; see [firmware-parsing.md](firmware-parsing.md).

---

## Error Handling

Malformed tables are skipped, not fatal:
- A table the memory map refuses reads as absent, with a diagnostic naming it, its range and
  the memory type or hole that refused it ([firmware-parsing.md](firmware-parsing.md) § Table
  Bounds); a refused RSDP or XSDT reads as no ACPI.
- A bad XSDT length or a short read yields empty extractor output (for the CPU
  topology, the single-CPU fallback: `cpu_count = 1`, `cpu_ids[0] = bsp_id`; for the
  aperture seeds, no platform defaults either).
- An absent MCFG yields no ECAM or PCI BAR seeds; the platform-default apertures (see
  § Tables Consumed) are still appended.
- An MADT entry with an impossible length byte stops the walk early.
- Unknown MADT entry types are silently skipped.
- On RISC-V, an enabled RINTC entry whose IMSIC file address is zero, or does not lie at the
  IMSIC layout's address for its hart ID, leaves `kernel_mmio.imsic` zero, with a diagnostic
  naming the hart.
- An MCFG allocation entry with a zero base, an end bus below its start bus, or an ECAM
  window whose start or end overflows a 64-bit physical address is skipped, along with its
  derived PCI BAR windows.

No diagnostic is logged for a malformed or absent table; beside the refusals above, the walkers'
only diagnostics report surplus entries (more than `MAX_CPUS` enabled CPUs, on x86-64 more than
`MAX_IOAPICS` IOAPICs, or aperture seeds past the seed buffers) and, on RISC-V, an IMSIC file off
its layout. The bootloader proceeds with whatever it successfully extracted. The kernel falls back
to its compile-time defaults for any zero MMIO base field but the riscv64 `aplics` and `imsic`,
which it requires: a zero `imsic` halts it at Phase 4 and an empty `aplics` at Phase 5. A zero
riscv64 `timebase_freq` or a missing Sstc, Svpbmt, Svinval, Svnapot or Ssaia `hart_caps` bit (filled
by the RHCT walk; the DTB `/cpus` walk then supplies `timebase_freq` when ACPI left it zero and ORs
in further `hart_caps` bits) halts the kernel at Phase 5 (see [boot-flow.md](boot-flow.md) §"Step
9"). A missing Zawrs bit only makes the kernel idle in WFI instead of WRS.NTO. Zimop or Zcmop that
neither source names for every hart ends the boot in the bootloader
(`BootError::ExtensionNotReported`), before the kernel is entered.

---

## What Lives Elsewhere

- Aperture merging / sort / cap invariants are owned by
  [firmware-parsing.md](firmware-parsing.md) §"`mmio_apertures` construction"; the
  implementation is `derive_mmio_apertures` in
  [`core/boot/src/memory_map.rs`](../src/memory_map.rs).
- The ACPI RSDP physical address is discovered from the UEFI
  configuration table in [`core/boot/src/firmware.rs`](../src/firmware.rs);
  [firmware-parsing.md](firmware-parsing.md) §"Architecture Dispatch"
  covers the dispatch invariants.
- CPU-count / CPU-ID population interacts with the SMP fields in
  `BootInfo`; [boot-flow.md](boot-flow.md) §"Step 9" owns the final
  population invariants.

---

## Summarized By

[Boot Flow](boot-flow.md), [Early Console](console.md), [Firmware Parsing](firmware-parsing.md),
[TPM 2.0 Driver](../../../services/drivers/docs/tpm.md),
[services/drivers/goldfish-rtc/README.md](../../../services/drivers/goldfish-rtc/README.md)
