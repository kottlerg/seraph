# Device Tree Parsing

Flat Device Tree (FDT/DTB) walk invariants for the bootloader's
structured-resource extraction on RISC-V. Higher-level flow (how ACPI
and DTB parsing plug into Step 5 of the boot sequence) is owned by
[firmware-parsing.md](firmware-parsing.md); this document owns only the
invariants internal to DTB parsing itself.

The walks are slice-taking functions in
[`core/boot/firmware/src/dtb.rs`](../firmware/src/dtb.rs) (`boot_firmware::dtb::Tree`), over the
header check and token walk of
[`shared/firmware-tables/src/fdt.rs`](../../../shared/firmware-tables/src/fdt.rs), which devmgr
reads too. The blob reaches them as a slice
[`core/boot/src/tables.rs`](../src/tables.rs) views through the memory map at the header's
`totalsize` ([firmware-parsing.md](firmware-parsing.md) § Table Bounds).

---

## Scope

The bootloader extracts a minimal set of platform resources from the
DTB: MMIO-backed peripherals matched by known `compatible` strings,
the supervisor-level AIA interrupt controllers (§ AIA Controllers), PCI
host bridges, the `/cpus` hart IDs (the
CPU-topology fallback when no ACPI is present), the `/cpus` hart
capabilities (`timebase-frequency`, the `HART_CAP_*` bits, and whether
every hart has Zimop and Zcmop) and the
boot hart's `mmu-type` claim for paging-mode negotiation, and the NUMA topology (§ NUMA
Topology). It also extracts the `/chosen/rng-seed` boot-entropy fallback and scrubs the
property in place while the blob is still writable (before
`ExitBootServices`), since the same blob is later handed to userspace;
which firmware exposes which entropy source is documented in
[boot-flow.md](boot-flow.md). The `rng-seed` reader is a flat scan that
takes the first property of that name anywhere in the tree, and the scrub
writes through the same memory-map view as every read. The DTB's
physical address is passed through unchanged in `BootInfo.device_tree`
because device-level discovery, IOMMU topology included, is a userspace
concern; `devmgr`'s own firmware-table parsing is specified under
Parse firmware tables in
[`services/devmgr/docs/responsibilities.md`](../../../services/devmgr/docs/responsibilities.md#responsibilities).
See [`docs/device-management.md`](../../../docs/device-management.md) for
the system-scope IOMMU model.

The bootloader does **not** resolve `interrupt-map` tables, complex
`ranges` translations, phandle graphs, or node-tree semantics beyond a
flat walk, apart from the two phandle references § AIA Controllers
resolves: an APLIC's `msi-parent` and an IMSIC's `interrupts-extended`
entries. Driver binding and property-evaluation logic belong to
`devmgr` (see [`docs/device-management.md`](../../../docs/device-management.md)).

---

## Header Validation

The DTB header is validated before any parsing. A blob that fails
validation, or one the memory map refuses (its 40-byte header, or the
`totalsize` bytes the header reports, outside the memory the map gives to
firmware data; [firmware-parsing.md](firmware-parsing.md) § Table Bounds),
yields no resources (the walkers return `None` or zero) and
the bootloader proceeds without DTB-derived resources; the
`BootInfo.device_tree` passthrough is unaffected. The bootloader never
halts on a rejected blob itself. The kernel falls back to its compiled-in
defaults for any zero MMIO base but the riscv64 `aplics` and `imsic`,
which it requires. On a RISC-V platform whose hart facts come from the DTB
alone (no ACPI RHCT), a rejected blob names no ISA extension for any hart, so
step 9 ends the boot (`BootError::ExtensionNotReported`, see
[boot-flow.md](boot-flow.md) §"Step 9"); where only the interrupt controllers
do (no MADT AIA entries), it leaves `imsic` zero and `aplics` empty, which
halts the kernel at Phase 4. The kernel sizes the
passed-through blob from its own header to keep its pages out of the frame
allocator, and halts at Phase 3 when the magic is wrong, the `totalsize` is below
the 40-byte header, or the blob extends past the direct-mapped span (see
[initialization.md](../../kernel/docs/initialization.md) § Phase 3: Kernel Page
Tables).

Validation checks:
- `magic == 0xD00DFEED` (big-endian per the FDT spec).
- `totalsize` covers the 40-byte header and lies inside the memory-map view.
- `off_dt_struct + size_dt_struct` and `off_dt_strings + size_dt_strings`
  (overflow-checked) do not exceed `totalsize`.

A property name is read only inside the strings block, and a token only inside
the structure block, at an offset from the blob's start that is a multiple of 4.

All header fields and struct-block tokens are big-endian per the FDT
specification, regardless of target CPU byte order.

---

## Cell-Size Assumptions

The compatible-node walker (`Tree::for_each_compatible`) assumes
`#address-cells = 2` and `#size-cells = 2`; the CPU-node walker
(`Tree::for_each_cpu`) reads each `/cpus` child's `reg` as one
big-endian u32 hart ID (`#address-cells = 1`, `#size-cells = 0`). The
2/2 assumption is the standard for RISC-V QEMU virt and every production
RISC-V platform targeted. Nodes that override these with different
values are parsed as if the defaults applied; any resulting
misinterpretation is bounded (the node's `reg` entries become garbage; a
garbage first entry with non-zero size still becomes an `MmioAperture`
seed, and for an APLIC, IMSIC or UART node the garbage first entry
becomes the corresponding `kernel_mmio` base). The AIA walk also assumes
`#interrupt-cells = 1` on each hart's `riscv,cpu-intc`, so each IMSIC
`interrupts-extended` entry is two cells (§ AIA Controllers). The
bootloader does not follow cell inheritance; `devmgr`'s DTB reader
(`services/devmgr/firmware/src/dtb.rs`) does, for the `pci-host-ecam-generic`
nodes it reads: it decodes each node's `reg` in its parent's `#address-cells`
and `#size-cells` (one or two cells each, the specification defaults when the
parent sets none) and skips a node under any other size. For those nodes'
`INTx` routes it also reads each `interrupt-map` and the APLIC and IMSIC
nodes its entries name, numbering the APLIC domains as this walk does
([abi/boot-protocol/README.md](../../../abi/boot-protocol/README.md) § riscv64
Interrupt Ids) on every tree this walk reads as the specification lays it out:
an APLIC under a parent whose cell sizes are not 2/2, whose `reg` this walk
misreads, can be numbered differently by the two, and such a tree is outside
the 2/2 assumption above. Both refuse an IMSIC whose `interrupts-extended`
ends in a partial entry. It translates no `ranges`.

Walker limits: `MAX_DEPTH = 32` for node nesting and `MAX_REG_ENTRIES = 8`
for `reg` tuples per node. A node's PCI `ranges` entries carry no bound: the
walker keeps the property's bytes and `boot_firmware::dtb::pci_ranges` reads
every entry from them. A walk skips the properties of nodes nested past `MAX_DEPTH` and
drops the entries past the `reg` bound, and reports either
with one console line per boot — the
bootloader does not need exhaustive coverage, because device-level
discovery is a userspace concern (see Responsibilities in
[`services/devmgr/docs/responsibilities.md`](../../../services/devmgr/docs/responsibilities.md#responsibilities)).

---

## Compatible-String Matching

MMIO peripherals are matched by an exact entry in the node's
`compatible` string list (`ns16550a`, `virtio,mmio`, …). A match
contributes its first `reg` entry as an `MmioAperture` seed; PCI host
bridges additionally contribute their MMIO `ranges` windows, and the
supervisor-level IMSIC every `reg` window (§ AIA Controllers). Unknown
`compatible` strings are skipped
without warning; `devmgr` is responsible for identifying every other
device (see [`docs/device-management.md`](../../../docs/device-management.md)).

PCI host bridges match `pci-host-ecam-generic`.
The bootloader reads no node's `interrupts` and does not resolve
`interrupt-parent`; associating lines with an interrupt controller belongs to
`devmgr` (design intent, not yet implemented; see Parse firmware tables in
[`services/devmgr/docs/responsibilities.md`](../../../services/devmgr/docs/responsibilities.md#responsibilities)).

The UART (`kernel_mmio.uart_base` and `uart_size`, and the early console's
base) is the first `ns16550a` node's first `reg` window with a non-zero base.

---

## AIA Controllers

A RISC-V AIA platform's tree carries an IMSIC (`riscv,imsics`) and an
APLIC (`riscv,aplic`) for each privilege level the firmware sets up. The
machine-level ones belong to the SBI firmware, which keeps them from the
supervisor, so the bootloader reports only the supervisor-level pair, in
`kernel_mmio.aplics` and `kernel_mmio.imsic` and as aperture seeds
(`boot_firmware::dtb::Tree::aia`):

- The supervisor-level IMSIC is the first `riscv,imsics` node whose
  `interrupts-extended` names at least one hart and only the supervisor
  external interrupt (9). Its layout is its first `reg` base, its
  `riscv,num-ids`, and its `riscv,guest-index-bits`,
  `riscv,hart-index-bits`, `riscv,group-index-bits` and
  `riscv,group-index-shift`, each absent one taking the binding's default:
  guest and group bits 0, group shift 24, and hart bits the fewest that
  index every `interrupts-extended` entry.
- The supervisor-level APLIC domains are every `riscv,aplic` node with a
  `reg` whose `msi-parent` is that IMSIC's `phandle`, in ascending base
  order. Each gives the base and size of its first `reg` entry and its
  `riscv,num-sources`, and its `gsi_base` is the sum of the sources of
  those before it (the rule is in
  [abi/boot-protocol/README.md](../../../abi/boot-protocol/README.md)
  § riscv64 Interrupt Ids).
- The IMSIC is reported only when every enabled hart's file lies where the
  layout puts it for the hart's ID. A hart's file is the one its
  `interrupts-extended` position names: the entry whose phandle is that
  of the `riscv,cpu-intc` child of the hart's CPU node, counted in files
  of `2^(12 + guest-index-bits)` bytes across the node's `reg` windows in
  order. A hart missing from `interrupts-extended` (a hart whose
  `riscv,cpu-intc` is absent or has no `phandle` is), or a file elsewhere,
  leaves `kernel_mmio.imsic` zero, with one diagnostic naming the hart.
  The APLIC does not depend on that check.
- The aperture seeds are each APLIC domain's first `reg` window and every `reg`
  window of the IMSIC, whatever the check found.

---

## NUMA Topology

When the firmware gives no ACPI RSDP, the bootloader reads the NUMA topology from the tree: the
first cell of the `numa-node-id` property of each enabled `/cpus` CPU node (the hart's domain) and
of each memory node (a `device_type` of `memory`, whose `reg` entries are two address cells and two
size cells, each a RAM range of that domain). A CPU with no `numa-node-id` has no domain and is on
node 0; a memory node with none contributes ranges of no domain. The distance from one domain to
another is the third cell of the first `(from, to, distance)` triplet of the `distance-matrix` of
the `numa-distance-map-v1` node `/distance-map`, or of the first `(to, from, distance)` one, since
the binding makes a distance given one way hold both. A tree with no `numa-node-id` gives no
topology. How the nodes, ranges and distances become `BootInfo.numa` is owned by
[boot-flow.md](boot-flow.md) § Step 5.

---

## Error Handling

Malformed nodes are skipped; partial results are returned. An unreadable
or unknown token, or a property whose length runs past the structure
block, ends the walk with the partial results collected so far. A bad
header aborts DTB parsing entirely (see §Header Validation). Nothing is
logged for skipped nodes, apart from the IMSIC check of § AIA
Controllers, and the bootloader never halts on a DTB parse error.

---

## What Lives Elsewhere

- Aperture merging / sort / cap invariants are owned
  by [firmware-parsing.md](firmware-parsing.md)
  §"`mmio_apertures` construction" and implemented by
  `derive_mmio_apertures` in
  [`core/boot/src/memory_map.rs`](../src/memory_map.rs).
- The DTB physical address is discovered from the UEFI configuration
  table in [`core/boot/src/firmware.rs`](../src/firmware.rs);
  [firmware-parsing.md](firmware-parsing.md) §"Architecture Dispatch"
  covers the dispatch invariants.
- Per-hart count discovery overlaps with SMP fields in `BootInfo`;
  [boot-flow.md](boot-flow.md) §"Step 9" owns the `BootInfo`
  population invariants.

---

## Summarized By

[Boot Flow](boot-flow.md), [Early Console](console.md)
