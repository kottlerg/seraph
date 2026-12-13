# ELF Loading

The bootloader loads and validates three categories of binaries from the EFI System
Partition: kernel ELF, init ELF, and boot modules.

---

## Categories

- **Kernel ELF** — fully validated and loaded as a single contiguous span at a
  firmware-chosen physical base (`AllocateAnyPages` on RISC-V; `AllocateMaxAddress` below
  4 GiB on x86-64), preserving the ELF's relative segment offsets.
- **Init ELF** — fully validated and ELF-parsed; segments allocated at any available
  physical address. Result is an `InitImage` passed to the kernel in `BootInfo.init_image`.
- **Boot modules** — opaque flat binaries loaded verbatim into physical memory and
  passed to the kernel via `BootInfo.modules`. The bootloader verifies each one's signature
  ([boot-flow.md](boot-flow.md) § Step 4) and does not otherwise inspect or interpret its
  content; what they are is init's concern.

All loading occurs before `ExitBootServices`. W^X is enforced for the kernel and
init ELFs before handoff: any `PT_LOAD` segment with both write and execute permissions
is a fatal error (init at load time, the kernel when its page tables are built; see
§ LOAD Segment Processing).

---

## File Paths

Files are opened via `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` on the ESP volume. The
bootloader carries its hardcoded ESP paths in
[`core/boot/src/main.rs`](../src/main.rs), the key files' directory in
[`core/boot/src/enrolment.rs`](../src/enrolment.rs) (see
[uefi-environment.md](uefi-environment.md)):

| File | Hardcoded ESP path |
|---|---|
| Kernel | `\EFI\seraph\kernel` |
| Bootstrap bundle | `\EFI\seraph\bootstrap.bundle` |
| KASLR override knob | `\EFI\seraph\nokaslr` (presence-only) |
| Persistent-store off knob | `\EFI\seraph\nopstore` (presence-only; [boot-flow.md](boot-flow.md#persistent-store)) |
| Steps 6 and 7 redo test knob | `\EFI\seraph\mapredo` (presence-only; [memory-map.md](memory-map.md#sizing-the-entry-array)) |
| Trust request | `\EFI\seraph\trust-request` (optional; [docs/signing.md](../../../docs/signing.md) § Trust Store) |
| Key files | `\EFI\seraph\keys\<pin>`, the directory in `core/boot/src/enrolment.rs`, each name the 128 lowercase hex digits of the pin of a pinned root or of `lock_root` (read, and written when a request or a migration adds one; [docs/signing.md](../../../docs/signing.md) § Trust Store, Key files) |

All paths use backslash separators as required by the UEFI file
protocol. There is no per-file extension mechanism: the bundle is a
single composed artifact carrying the userspace `init` entry plus every
module init needs to bootstrap the system, parsed by the bundle module
in [`abi/boot-protocol/src/bundle.rs`](../../../abi/boot-protocol/src/bundle.rs).
Adding a new boot module is therefore a line in its harness's bundle list
in [`rootfs/system/config/bundle/`](../../../rootfs/system/config/bundle/), not a
bootloader change.

---

## ELF Validation

ELF-header and program-header *format* validation is performed by the shared ELF crate;
the ruleset (minimum size, magic, class, data encoding, version, type, machine,
program-header entry size and count, and program-header table bounds) is implemented by
`elf::validate_executable` in [`shared/elf`](../../../shared/elf/README.md). Any
`elf::ElfError` returned by the shared crate is surfaced by the bootloader as
[`BootError::InvalidElf`](../src/error.rs).

The kernel image carries an additional *placement* ruleset enforced by the bootloader
(`validate_kernel_layout` in [`core/boot/src/elf.rs`](../src/elf.rs)), because the image
is relocated to a dynamically chosen physical base and the relocation is sound only if it
holds: every `PT_LOAD` segment is 4 KiB-aligned in both `p_vaddr` and `p_paddr`, all
segments share one `p_vaddr → p_paddr` offset, no two segments' physical ranges overlap,
and the entry point lies within a `PT_LOAD` segment. A violation is surfaced as
`BootError::InvalidElf`.

The kernel is a **static-PIE** (`ET_DYN`) image
([build-system.md](../../../docs/build-system.md#custom-targets)); an `ET_EXEC` kernel is
still accepted and pinned to zero slide. Its `.rela.dyn` table is pre-located and validated
during load — `RELATIVE`-only, every target inside the load span — and `relocate_kernel`
applies it (`*target = slide + addend`) through the copied span before the page tables
are built, then biases `KernelInfo`'s virtual base and entry by the KASLR slide
([boot-flow.md](boot-flow.md#step-5d-apply-the-kaslr-slide)). The slide is 2 MiB-aligned
within the top-2 GiB window (0 when there is no KASLR entropy, the `nokaslr` knob is
present, or the kernel is `ET_EXEC`; see
[memory-model.md](../../../docs/memory-model.md#virtual-address-space-layout)).
The dynamic-linking sections lld emits under `-pie` (`.rela.dyn`, `.dynamic`, `.got`, …)
are placed inside the image's read-only region by the kernel linker scripts, so they keep
the single-linear-offset invariant above and Phase 3 maps them read-only
([initialization.md](../../kernel/docs/initialization.md#phase-3-kernel-page-tables)).

The shared-crate format validation applies to both the kernel ELF and the init ELF; the placement
ruleset above is kernel-only. Boot modules (the `BootInfo.modules` slice) are not ELF-validated by
the bootloader — they are loaded as opaque flat binaries once their signatures verify. Their
validation and execution is init's responsibility.

---

## LOAD Segment Processing

Once [`shared/elf`](../../../shared/elf/README.md) has yielded the validated
`PT_LOAD` program-header array, the bootloader layers UEFI-specific placement
on each segment:

1. Enforce W^X (init ELF): `init_segment_flags` rejects a segment with both `PF_W`
   and `PF_X` during `load_init`, before any frame is allocated for that segment,
   and surfaces it as [`BootError::WxViolation`](../src/error.rs).
2. Allocate physical frames via `AllocatePages`, classified `EfiLoaderData`:
   - **Kernel ELF** — one span covering the whole image at a firmware-chosen
     physical base, allocated by `arch::current::allocate_kernel_span`: any free
     base on RISC-V (`AllocateAnyPages`), and on x86-64 a span lying wholly below
     4 GiB (`AllocateMaxAddress`), since the AP trampoline loads the kernel's root
     page table, which sits in the image's BSS, with a 32-bit move; each segment is copied to
     `span_base + (p_paddr - link_phys)`, preserving the ELF's relative
     offsets. The chosen base is recorded in `BootInfo.kernel_physical_base`.
   - **Init ELF** — `AllocateAnyPages` per segment, preserving the in-page
     byte offset of `p_vaddr` so the kernel can map each segment's pages at its
     virtual address onto the allocated frames without a second copy.
3. Copy `p_filesz` bytes from the file into the allocated region.
4. Zero the BSS tail (`p_memsz - p_filesz` bytes).

The page-table builder ([page-tables.md](page-tables.md)) consumes the
recorded `(phys_base, virt_base, size, writable, executable)` of each kernel segment
(`LoadedSegment`); init segments are identity-mapped read/write for the handoff and their
permissions reach the kernel as `InitSegment.flags` (§ Init ELF Loading). A kernel segment
with both `PF_W` and `PF_X` is not rejected by `load_kernel`; the page-table builder's `map`
rejects it with `BootError::WxViolation` before touching any table
([Boot Flow § Step 6](boot-flow.md#step-6-allocate-and-build-page-tables)). Every kernel
mapping is implicitly readable; only the writable / executable bits come from
`p_flags`:

| `p_flags` | Page table flags |
|---|---|
| `PF_R` (only) | Readable |
| `PF_R \| PF_W` | Readable, Writable |
| `PF_R \| PF_X` | Readable, Executable |
| `PF_R \| PF_W \| PF_X` | Rejected (`WxViolation`) |

A pure BSS segment (`p_filesz == 0`, `p_memsz > 0`) incurs no file read;
the entire allocation is produced by step 4.

---

## Entry Point

The kernel entry point is `e_entry` from the ELF header, biased by the KASLR slide and
recorded as [`KernelInfo.entry_virtual`](../src/elf.rs). The bootloader installs the
kernel's initial page tables ([page-tables.md](page-tables.md)) before transferring
control, so the jump target is always this (biased) virtual address; no physical entry
address is computed or used. `validate_kernel_layout` confirms `e_entry` falls within a
`PT_LOAD` segment (checked on the unbiased link addresses, before the slide is applied).

---

## Init ELF Loading

Init is loaded and pre-parsed into an `InitImage` for the kernel. Init segments are
allocated via `AllocateAnyPages` (init is a userspace ELF
whose `p_paddr` values fall in low memory already occupied by UEFI firmware). Unlike
the kernel — placed as one contiguous span — each init segment is allocated
independently and the in-page byte offset of `p_vaddr` is preserved, so the kernel
can map each segment's pages at its virtual address onto the allocated frames without a
second copy.

```
For each PT_LOAD segment:
1. Reject PF_W | PF_X with BootError::WxViolation; derive flags otherwise.
2. AllocatePages(AllocateAnyPages, EfiLoaderData, page_count, &phys_base).
   page_count = ceil(((p_vaddr mod PAGE_SIZE) + p_memsz) / PAGE_SIZE).
3. Zero the whole allocation (page_count * PAGE_SIZE bytes): the slack before the
   in-page offset and past p_memsz, and the BSS tail [p_filesz, p_memsz).
4. Copy p_filesz bytes from file offset p_offset into phys_base + (p_vaddr mod PAGE_SIZE).
5. Record an InitSegment { phys_addr: phys_base + (p_vaddr mod PAGE_SIZE),
   virt_addr: p_vaddr, size: p_memsz, flags }.
```

`flags` is derived from `p_flags`: a segment with both `PF_W` and `PF_X` is
rejected with `BootError::WxViolation` (§ Categories); otherwise `ReadExecute` if
`PF_X` is set, `ReadWrite` if `PF_W` is set, `Read` if neither. The resulting `InitImage`
(entry point + segment array) is stored in `BootInfo.init_image`. The kernel uses
the `phys_addr`/`virt_addr` pairs to build init's page tables without an ELF parser; see
[initialization.md](../../kernel/docs/initialization.md#phase-9-init-creation-and-scheduler-entry).

Both `ET_EXEC` and `ET_DYN` init images are accepted
(`elf::validate_executable`). For `ET_DYN`, `InitImage.flags` carries
`INIT_IMAGE_FLAG_PIE` and the image's `.rela.dyn` table is pre-located
through the segment containing it: `rela_phys = seg.phys_addr +
(table_vaddr − seg.virt_addr)` (in-page offsets preserved), `rela_size =
DT_RELASZ`. The `PT_GNU_RELRO` span rides along unbiased
(`relro_vaddr`/`relro_size`) so the kernel can seal the covered pages
read-only after relocation. Segment `virt_addr`s and the entry point
stay unbiased link VAs — the kernel draws the load bias and applies the
`RELATIVE` relocations itself (the kernel, not the bootloader, owns the
layout draw; see
[initialization.md](../../kernel/docs/initialization.md#phase-9-init-creation-and-scheduler-entry),
[`core/kernel/src/mm/init_reloc.rs`](../../kernel/src/mm/init_reloc.rs), and ASLR
[#39](https://github.com/kottlerg/seraph/issues/39)). An `ET_DYN` image
whose dynamic section describes any other relocation format
(`DT_REL`/`DT_RELR`/active `DT_JMPREL`) is rejected as invalid.

---

## Boot Module Loading

Boot modules are flat binary images for early userspace services (e.g.
procmgr, devmgr), and the text platform description tables devmgr reads
([driver-binding.md](../../../docs/driver-binding.md#platform-description-tables)
§ Platform Description Tables). The bootloader does not open per-module files —
every bundle module body is already inside the bundle that
[Boot Flow § Step 2](boot-flow.md#step-2-load-bootstrap-bundle) loads. Per
module, the bootloader's bundle walker:

```
1. Validate the bundle header with `boot_protocol::bundle::parse_header`,
   then read each of its `entry_count` entry headers with `bundle::entry_at`.
2. Skip the entry literally named "init" (that body becomes init's
   ELF source, parsed separately) and the signed index
   (`bundle::INDEX_ENTRY_NAME`), whose pages are reclaimed.
3. For every other entry, record a `BootModule { name, physical_base,
   size }` where `physical_base = bundle_phys + entry.offset` and
   `size = entry.size` (the file-byte size, trailer included, not
   the body's rounded allocation).
```

Bundle bodies are 4 KiB-aligned per `BODY_ALIGNMENT`, so
`physical_base` is page-aligned and a downstream consumer that needs
a page-rounded allocation (the kernel's `mint_module_memory_caps`,
which rounds `size` up to the next page boundary for the Memory cap)
does not need to copy or relocate bytes. Init receives a `Memory`
cap for each module in its initial `CSpace`, resolved by name through
the `InitInfo` module-name table
([init bootstrap.md](../../../services/init/docs/bootstrap.md#initial-cspace-at-_start))
and is responsible for validating and starting each service.

---

## Extensibility

The bundle is the single boot-module container. Adding a new boot
module is a line in its harness's bundle list in
[`rootfs/system/config/bundle/`](../../../rootfs/system/config/bundle/); the bootloader
binary needs no change. `BootInfo.modules.count` is the bundle's
entry count without `init` and the index, plus one, the `trust-store`
module, which is always last; the kernel iterates the modules without assuming a fixed
count or ordering, and init looks
modules up by name in the `InitInfo` module-name table rather than by
ordinal ([init bootstrap.md](../../../services/init/docs/bootstrap.md#initial-cspace-at-_start)).

---

## Summarized By

[core/boot/README.md](../README.md), [Boot Flow](boot-flow.md), [Page Tables](page-tables.md),
[UEFI Environment](uefi-environment.md), [core/kernel/README.md](../../kernel/README.md),
[Kernel Cross-Boundary Disclosure Inventory](../../kernel/docs/cross-boundary-disclosure.md),
[System Bootstrap](../../../docs/bootstrap.md),
[Testing](../../../docs/testing.md),
[Userspace Memory Model](../../../docs/userspace-memory-model.md),
[shared/elf/README.md](../../../shared/elf/README.md)
