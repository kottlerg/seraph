# abi/boot-protocol

Binary boot protocol contract between the bootloader and the kernel.

---

## Overview

Defines `BootInfo` and all associated types passed from the bootloader to the
kernel entry point. Includes the `BOOT_PROTOCOL_VERSION` constant; the kernel
halts at entry if the bootloader's version does not match (see
[core/kernel/docs/initialization.md](../../core/kernel/docs/initialization.md)
§ Phase 0: Entry Validation).

**Constraints:** `no_std`, `#[repr(C)]` for every struct and `#[repr(u32)]` for every
enum `BootInfo` carries, no dependencies outside `core`. Every breaking change to the protocol
(the `BootInfo` layout, what a field holds, a requirement on a compliant bootloader, or the CPU
entry contract) MUST increment `BOOT_PROTOCOL_VERSION`
([docs/conventions.md](../../docs/conventions.md) § ABI / wire-protocol versions).

The crate source under `src/` is the authoritative specification — `lib.rs` for
the `BootInfo` layout and the sibling modules for the bundle, layout-arithmetic, paging, and
GUID contracts (see Source Layout); type fields, discriminants, doc-comment invariants, and
version-history rationale all live there, not duplicated in markdown.
Beyond the crate's structure, this README covers only what the source cannot: the
third-party-bootloader policy and the high-level responsibilities required of any
compliant bootloader.

What each bootloader step establishes, and the sequence of steps the
reference bootloader takes, is documented at the component level in
[`core/boot/docs/`](../../core/boot/docs/) — particularly
[`core/boot/docs/kernel-handoff.md`](../../core/boot/docs/kernel-handoff.md) for the
CPU-state contract at entry, and
[`core/boot/docs/boot-flow.md`](../../core/boot/docs/boot-flow.md) for the ten-step
sequence.

---

## Compliant Bootloader

The Seraph bootloader in [`core/boot/`](../../core/boot/README.md) is the **reference
implementation**. Any compliant bootloader that satisfies the contract
defined by this crate — the `BootInfo` layout, the
`BOOT_PROTOCOL_VERSION` check, and the CPU/memory state at kernel entry
— MAY be used in its place. The kernel has no knowledge of the specific
bootloader that produced a `BootInfo`; only the contract matters.

### Contract for a compliant bootloader

A compliant bootloader MUST, before jumping to the kernel entry point:

- Verify the kernel ELF is valid and has a recognisable entry point.
- Load all ELF LOAD segments into allocated physical memory; on x86-64, wholly
  below 4 GiB (`BootInfo.kernel_physical_base` in [`src/lib.rs`](src/lib.rs)).
- Zero BSS segments.
- Respect ELF segment permissions (readable, writable, executable) when
  establishing initial page table entries; never map any region as both
  writable and executable (W^X; see
  [docs/memory-model.md](../../docs/memory-model.md) § W^X Enforcement).
- Expose, as the last entry of `BootInfo.modules`, the trust store named `TRUST_STORE_MODULE`
  (`trust-store`), which procmgr requires before it creates any process
  ([docs/signing.md](../../docs/signing.md) § Trust Store). It is the effective store of the boot,
  at version 3: the built-in anchors, the enrolled roots whose key files matched their pins, with
  the `MACHINE_LOCAL` flag where an anchor carries it, and the revoked key ids of both stores.
- Obtain the final UEFI memory map after all allocations are complete.
- Call `ExitBootServices` successfully before jumping to the kernel.
- Populate every field of `BootInfo` per the per-field semantics in
  [`src/lib.rs`](src/lib.rs).
- Set `BootInfo.version = BOOT_PROTOCOL_VERSION` at the version defined
  by the crate the kernel was built against.
- Guarantee that the `BootInfo` structure and all referenced data
  remain mapped and readable at kernel entry.
- Establish the CPU state documented in
  [`core/boot/docs/kernel-handoff.md`](../../core/boot/docs/kernel-handoff.md)
  for the target architecture.

A compliant bootloader MUST NOT:

- Leave UEFI boot services active at kernel entry.
- Assume anything about the kernel's internal layout beyond the ELF
  headers.
- Include in `BootInfo.mmio_apertures` any region that is inaccessible,
  RAM (a region the memory map classifies as `Usable`, `Loaded`,
  `AcpiReclaimable`, or `Persistent`), or reserved for firmware's exclusive
  use: UEFI runtime-services code and data, ACPI NVS, firmware-reserved
  memory that no naming source names as a device's registers or frame buffer,
  and a range the memory map reports as MMIO (`EfiMemoryMappedIO`,
  `EfiMemoryMappedIOPortSpace`) that no naming source names, which the
  firmware keeps for its runtime services (its variable store's flash among
  them on EDK2 and OVMF).
  The naming sources are a firmware table, the device tree, the framebuffer,
  and a register window the bootloader fixes at the address the platform it is
  built for defines (a UART, RTC, or ECAM window). Such a fixed window holds
  only on that platform: a bootloader that cannot identify the platform it
  runs on applies it on every boot of its architecture on which it uses that
  window (the reference bootloader: every riscv64 boot whose ACPI validates).
  A region firmware reports as reserved or as MMIO MAY be included where a
  naming source names it (the GOP framebuffer, an interrupt controller, an ECAM
  window). A PCI window placed by a layout heuristic rather than named by such
  a source MUST exclude every range the memory map describes. The
  reference bootloader's rule, and the platform its riscv64 fixed windows
  assume, are in
  [core/boot/docs/firmware-parsing.md](../../core/boot/docs/firmware-parsing.md)
  § Firmware exclusion. The kernel rejects an aperture that intersects RAM at
  Phase 6
  ([core/kernel/docs/initialization.md](../../core/kernel/docs/initialization.md)
  § Phase 6).

---

## riscv64 Interrupt Ids

On riscv64 an interrupt id names one wired source of one supervisor-level APLIC domain
(`KernelMmio.aplics`): source `s` of a domain is id `gsi_base + s`, for `s` in
`1..=sources` (`AplicDomain` in [`src/lib.rs`](src/lib.rs)). A compliant bootloader sets each
domain's `gsi_base` as follows, and every other component that turns a firmware description of a
line into an id applies the same rule:

- **ACPI.** `gsi_base` is the MADT APLIC structure's Global System Interrupt Base, so an id is
  the GSI the firmware's other tables (a `_PRT` route, a `_CRS` interrupt, the SPCR) name the
  line by.
- **Devicetree.** A devicetree names a line by its APLIC node and source, and has no GSI, so the
  id is defined here. The supervisor-level domains are the `riscv,aplic` nodes with a `reg`
  whose `msi-parent` is the supervisor-level IMSIC. Ordered by the base of their first `reg`
  window, tree order between equal bases, each domain's `gsi_base` is the sum of the
  `riscv,num-sources` of the domains before it. On QEMU's `virt` machine this gives the
  numbering its ACPI tables give.

The kernel routes only an id below the width of its interrupt id space (`ROOT_IRQ_COUNT`); it
refuses a domain whose ids pass that width or overlap another domain's
([core/kernel/docs/initialization.md](../../core/kernel/docs/initialization.md) § Phase 5).

---

## Source Layout

```
boot-protocol/
├── Cargo.toml
├── README.md
├── fuzz/boot-protocol/  # the fuzz target's checked-in inputs (docs/testing.md § Fuzzing)
└── src/
    ├── lib.rs           # BootInfo and its types, BOOT_PROTOCOL_VERSION, MAX_CPUS, NumaInfo and
    │                    #   MAX_NUMA_*, the
    │                    #   KernelMmio and HART_CAP_* facts, KASLR_* flags, BootDevice; the
    │                    #   framebuffer record's proof harnesses (docs/testing.md § Bounded
    │                    #   verification)
    ├── bundle.rs        # bootstrap.bundle wire format (header, entries, INIT_ENTRY_NAME) and
    │                    #   its parser's proof harnesses
    ├── property.rs      # the parsers' property, which the fuzz target `boot-protocol`, the
    │                    #   replay test and the proofs drive; test, Kani and fuzz builds only
    ├── layout.rs        # direct-map layout and stack-paint words both bootloader and kernel use
    ├── riscv_paging.rs  # RISC-V paging-mode constants and satp encoding
    ├── role_guids.rs    # GPT partition type GUIDs for role-based discovery
    └── x86_paging.rs    # x86-64 paging-depth geometry (4- or 5-level, CR4.LA57)
```

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [core/boot/docs/kernel-handoff.md](../../core/boot/docs/kernel-handoff.md) | CPU and memory state at kernel entry |
| [core/boot/docs/boot-flow.md](../../core/boot/docs/boot-flow.md) | Reference bootloader's steps, including `BootInfo` population |
| [core/kernel/docs/initialization.md](../../core/kernel/docs/initialization.md) | Phase 0 entry validation of `BootInfo` |
| [docs/bootstrap.md](../../docs/bootstrap.md) | Boot lifecycle: the bootloader loading the bundle `bundle.rs` encodes and handing over `BootInfo` |
| [docs/memory-model.md](../../docs/memory-model.md) | Kernel virtual layout (direct map, KASLR), W^X enforcement, boot-time memory map |
| [docs/storage.md](../../docs/storage.md) | GPT role-GUID discovery, whose partition type GUIDs `role_guids.rs` defines |

---

## Summarized By

[core/boot/README.md](../../core/boot/README.md),
[Boot Flow](../../core/boot/docs/boot-flow.md),
[Firmware Parsing](../../core/boot/docs/firmware-parsing.md),
[Kernel Handoff Contract](../../core/boot/docs/kernel-handoff.md),
[Architecture Overview](../../docs/architecture.md), [System Bootstrap](../../docs/bootstrap.md),
[Build System](../../docs/build-system.md), [Memory Model](../../docs/memory-model.md)
