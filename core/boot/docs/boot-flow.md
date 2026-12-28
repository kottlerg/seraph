# Boot Flow

This document describes the bootloader's execution from `efi_main` to kernel handoff.
The contract at handoff is defined in [kernel-handoff.md](kernel-handoff.md)
(CPU state and register contents) and in the
[`abi/boot-protocol/`](../../../abi/boot-protocol/README.md) crate (`BootInfo` layout
and version); this document covers how the bootloader fulfils that contract.

---

## Boot Sequence

The following ten numbered steps correspond to the bootloader's execution order, with
5b to 5d as sub-steps of step 5 executed before step 6. Each step is described briefly
here; detailed implementation is in the referenced document.

### Step 1: UEFI Protocol Discovery

`efi_main` receives an `EFI_HANDLE image_handle` and a pointer to the UEFI system
table. Before step 1, `efi_main` switches to the bootloader's own stack
([uefi-environment.md](uefi-environment.md) § Stack), then discovers the serial UART
(`arch::current::pre_serial_init`; a no-op on x86-64) and initializes the serial console. Step
1 then locates the protocols needed for the rest of the boot: it opens the loaded-image and
file-system protocols, then connects every controller so firmware binds drivers such as
virtio-gpu to GOP, and only then queries GOP:

- `EFI_LOADED_IMAGE_PROTOCOL` — to find the device handle for the boot volume
- `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` — to open the EFI System Partition filesystem
- `EFI_GRAPHICS_OUTPUT_PROTOCOL` — to record the framebuffer, if present
- `EFI_DEVICE_PATH_PROTOCOL` and `EFI_PCI_IO_PROTOCOL` — to record the boot device, if reported

`EFI_LOADED_IMAGE_PROTOCOL` is opened with `BootServices->OpenProtocol` on the image
handle, `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` with `BootServices->HandleProtocol` on the device
handle, and GOP handles are enumerated with `BootServices->LocateHandleBuffer` and opened
with `HandleProtocol`. Failure to locate either of the first two is fatal; an absent GOP
is not.

The boot device record is read from the device path of the loaded image's device handle
(`EFI_DEVICE_PATH_PROTOCOL`). The bootloader walks the path, bounded at 4096 bytes, and
reduces it to the `HardDrive` node before the End Entire node: a GPT partition with a GUID
signature, a nonzero partition number and size, and an extent that does not wrap. It finds the
deepest handle on that path that carries `EFI_PCI_IO_PROTOCOL` with
`BootServices->LocateDevicePath` and reads its location with `GetLocation`. It logs two lines,
`boot ESP` and `boot controller`. Each part is recorded present or all zero, and the bootloader
goes on without either. vfsd takes the boot disk from the record: without the ESP part there is
no boot disk and the root self-mount fails, and without the location every held disk carrying
the ESP is a candidate ([storage.md](../../../docs/storage.md#gpt-role-guid-discovery)).

After step 1 the bootloader reads the firmware's UEFI Secure Boot state, its `SecureBoot` and
`SetupMode` variables, and logs it in one line: `on`, `off` with the reason (the firmware does
not implement it, setup mode, keys enrolled with verification off, or a `SetupMode` that is
missing or not of the shape the firmware gives it), or `unknown` when `SecureBoot` is not of
that shape ([docs/signing.md](../../../docs/signing.md) § Secure Boot). No state stops the boot
unless the lock requires Secure Boot (below). It then logs that the lock is not in force where
the running system can rewrite the firmware variable store the floor and the lock live in
([docs/signing.md](../../../docs/signing.md) § Trust Store, The effective lock): on every riscv64
boot, and on an x86_64 boot whose firmware installs neither MM communication protocol, as OVMF
built without SMM does ([docs/boot-media.md](../../../docs/boot-media.md) § Firmware Variable
Store). The line comes before anything that can refuse the boot reads the floor or the lock.

It then parses the trust store its build embedded
([docs/signing.md](../../../docs/signing.md) § Trust Store), the built-in half of the store
steps 3 and 4 verify every object against (step 3). A store that does not parse is fatal
(`BootError::TrustStore`).

The bootloader then reads the machine's security floor from its UEFI variable
([docs/signing.md](../../../docs/signing.md) § Rollback Floor) and logs it beside the store's.
A machine's floor above the store's is fatal (`BootError::FloorAboveStore`), and so is a
malformed variable (`BootError::FloorMalformed`), before any object is loaded; a read the
firmware fails is one warning, and the boot runs on the store's floor.

Once the floor check has passed, the bootloader reads the enrolled store from its UEFI variable,
into a static buffer, and settles the effective lock: the stricter of the built-in store's lock
and the variable's, logged with the store that set each field, and the variable's `lock_root`,
`machine_id` and `generation` when it has a lock ([docs/signing.md](../../../docs/signing.md)
§ Trust Store, The effective lock). A malformed variable is fatal (`BootError::EnrolledMalformed`,
whose message names the recovery); a read the firmware fails is one warning, and the boot runs on
the built-in store and applies no request. A lock that requires Secure Boot is fatal when the
state is not `on` (`BootError::SecureBootRequired`). Under a lock that refuses the debug knobs,
each presence-only knob the bootloader finds (`nopstore`, `nokaslr`, `mapredo`) is logged and not
applied.

Next, before any other allocation of the boot but the bootloader's stack and the buffer of the
entry memory-map snapshot, the bootloader reserves the persistent-store region (§ Persistent
store below), unless the `\EFI\seraph\nopstore` knob is present and the lock applies it.

Detail: [uefi-environment.md](uefi-environment.md)

### Step 2: Load Bootstrap Bundle

The bootloader opens `\EFI\seraph\bootstrap.bundle` on the ESP and reads
the entire file into one UEFI page allocation. The bundle wire format is
defined by [`abi/boot-protocol::bundle`](../../../abi/boot-protocol/src/bundle.rs):
a little-endian header (`SRPHBNDL` magic + version + entry count) followed
by `entry_count` × `BundleEntryHeader { name, offset, size }` and per-
entry bodies at 4096-byte aligned offsets. Step 2 rejects only an empty
file (`BootError::InvalidBundle`); header validation (`bundle::parse_header`,
at the start of step 4) rejects bad magic / version / out-of-bounds offsets /
misaligned bodies as `BootError::InvalidBundle`; a file that cannot be opened
(`EFI_NOT_FOUND` included) is `BootError::FileNotFound` — the bundle is
load-bearing for every boot because init lives inside it.

The kernel ELF and the bootloader EFI binary itself remain loose files
on the ESP. Only `\EFI\seraph\kernel`, `\EFI\seraph\bootstrap.bundle`,
and the EFI fallback bootloader (`\EFI\BOOT\BOOTX64.EFI` or
`BOOTRISCV64.EFI`) need to exist for a boot to succeed.

Detail: [uefi-environment.md](uefi-environment.md)

### Step 3: Load Kernel ELF

The kernel is read whole from the hardcoded path `\EFI\seraph\kernel` into one
allocation. Step 5's scan of the configuration table and step 5c's entropy draw then run, ahead of
the trust store: the enrolled store's version 2 is written only with the `machine_id` the draw
gives. Before the kernel or the bundle is verified, the bootloader settles the trust store the boot
runs on ([docs/signing.md](../../../docs/signing.md) § Trust Store):

- It reads the key file of each root the enrolled store pins, and of its `lock_root`,
  `\EFI\seraph\keys\<pin>`, and holds a root only when its file's SHA-512 equals the pin; a root
  whose key file is missing or differs is unusable for the boot, with a warning. It merges the
  enrolled store with the built-in store under the effective lock.
- When the ESP holds a trust request, `\EFI\seraph\trust-request` of at most `REQUEST_MAX_LEN`
  (190,172 bytes), it decides it against the kernel and the bundle as read: it skips one that
  changes nothing, refuses one past the enrolled store's bound, holding a change neither a
  signature nor the console may authorize under the lock, or under whose resulting store the
  kernel or a bundle entry would not verify, applies one the current store verifies in the
  enrolment role, a loosening of the lock signed under its `lock_root`, one that only restores
  key files, or one the console confirms within 60 seconds
  ([uefi-environment.md](uefi-environment.md) § Console Input), and writes the key files it adds
  or restores, then the new enrolled store, the raised floor between them when the store is first
  written at version 2. A refused request is logged and the boot runs on the current store; no
  outcome of a request is fatal.
- It logs each anchor of the resulting store with its label (escaped to printable ASCII,
  [docs/signing.md](../../../docs/signing.md) § Trust Store), key id and source (built in or
  enrolled), an anchor marked `LOCAL` as locally generated and one whose key id is revoked as
  revoked, then the store's counts and security floor.

Once the kernel and every bundle entry have verified (step 4), a store of version 1 that no request
rewrote is migrated when the boot drew entropy: the bootloader writes each enrolled root's key file,
then the raised floor, then the variable at version 2; a failure leaves version 1, with a warning,
and the next boot migrates it again ([docs/signing.md](../../../docs/signing.md) § Trust Store,
Migration).

The verifier holds each certificate whose signature verifies for the rest of the boot, so the
certificate every object of one signing key carries is verified once
([docs/signing.md](../../../docs/signing.md) § Verification). The kernel is then verified against
that store as the kernel named `kernel`
([docs/signing.md](../../../docs/signing.md) § Verifier Discipline); a refusal is fatal
(`BootError::SignatureRefused`, naming the object). Only the body the verifier returns is
parsed: its ELF header is validated, the LOAD segments are placed in a single
contiguous span allocated at a firmware-chosen physical base (any free base on
RISC-V; wholly below 4 GiB on x86-64, where the AP trampoline loads the kernel's
root page table, which sits in the image's BSS, with a 32-bit move), and the
kernel virtual addresses, entry point, and chosen physical base
(`BootInfo.kernel_physical_base`) are recorded. The file read buffer is then
zeroed and freed ([memory-map.md](memory-map.md) § Allocation-Class Classification).
The kernel is a static-PIE (`ET_DYN`) image; its `.rela.dyn` table is
pre-located and validated here (`RELATIVE`-only, every target inside the
load span) so a later step can apply it. (An `ET_EXEC` kernel is still
accepted and pinned to slide 0.)

A kernel segment requesting both writable and executable permissions is not
rejected here: it is fatal (`BootError::WxViolation`) when step 6 maps it
([elf-loading.md § LOAD Segment Processing](elf-loading.md#load-segment-processing)).

Detail: [elf-loading.md](elf-loading.md)

### Step 4: Parse Bundle (Init ELF + Boot Modules)

The bootloader walks the bundle header from step 2 twice. The first walk (`verify_bundle`)
checks the bundle against its signed index and verifies every entry before any entry is parsed or
exposed, in the strict order [docs/signing.md](../../../docs/signing.md) § Which Stage Verifies
What sets, each step only once the one before it has passed:

1. The header alone (`bundle_index_entry`): at most `MAX_BOOT_MODULES + 1` entries; each body
   starting at or past the page boundary after the previous entry's body (bodies are in header
   order, no two on one page, [bundle.rs](../../../abi/boot-protocol/src/bundle.rs)); every name
   `init` or an install path, so none is `trust-store`, a name the bootloader reserves; no name
   twice; and the index entry `/system/config/boot/bundle.index` (`bundle::INDEX_ENTRY_NAME`) among
   them. A failure is `BootError::InvalidBundle`.
2. The index, verified in the configuration or the boot-configuration role
   (`objsig::RoleSet::BOOT_POLICY`) under its name; only then is its verified body
   parsed (`objsig::index`, `Names::Bundle`), a body that does not parse being
   `BootError::InvalidBundle`.
3. The set, on names alone (`bundle_set_matches`): every entry but the index named by the index,
   every name of the index an entry's, and the index not naming itself. No other entry is verified
   before the set matches.
4. Each other entry, verified under its entry name, `init` as init, the boot-time policy
   (`bundle::POLICY_ENTRY_NAME`) as configuration or boot-configuration, every other entry under
   `/system/config/` but a platform table (`bundle::is_configuration`) as configuration, and every
   other entry, the tables included, as a boot module, its body's SHA-512 compared with its index
   line; and a boot-time policy entry `/system/config/boot/policy.conf` among them
   ([docs/signing.md](../../../docs/signing.md) § Configuration), its absence being
   `BootError::InvalidBundle`.

A refusal is fatal: `BootError::SignatureRefused` for an object the verifier refuses, and
`BootError::BundleIndex` for an entry the index does not name, a name of the index the bundle
lacks, or a body other than its line's, each naming the entry. The second walk produces both
[`InitImage`](../../../abi/boot-protocol/src/lib.rs) and the `BootModule[]` array.

**Init** is the bundle entry whose name (NUL-trimmed) equals
`bundle::INIT_ENTRY_NAME` (`"init"`). The body the verifier returned — a slice of the
bundle allocation, its trailer excluded — receives full ELF treatment: header validation, W^X
check, and per-segment loading. Each `PT_LOAD` segment is allocated at
any available physical address via `AllocateAnyPages`, zeroed whole (the
segment's Memory cap reaches userspace at init's reap, slack pages included),
and file data copied in. The resulting `InitImage` is stored in
`BootInfo.init_image`. Exactly one bundle entry MUST carry this name;
zero or two is `BootError::InvalidBundle`.

**Boot modules** are every bundle entry but `init` and the index, which no stage after the
bootloader reads. For each one the bootloader synthesises a
`BootModule { name, physical_base: bundle_phys + entry.offset, size }` record directly, `size` being
the whole signed object, its trailer included — there is no per-module allocation or copy because
the bundle bodies are already 4096-byte aligned within the bundle allocation. At most
`MAX_BOOT_MODULES - 1` entries are modules; a larger bundle fails here by name. Past its signature,
the bootloader does not inspect module content; what each module does and in what order init spawns
them is init's concern ([elf-loading.md § Boot Module Loading](elf-loading.md#boot-module-loading)).
Each module is named by its install path: typically `/system/services/procmgr`,
`/system/services/memmgr`, `/system/services/devmgr`, `/system/services/vfsd`,
`/system/services/drivers/virtio-blk`, `/system/services/fs/fatfs`, and
`/system/services/drivers/iommu-vtd` on x86-64 or `/system/services/drivers/iommu-riscv` on riscv64,
the log-level configuration `/system/config/init/log-levels.conf`, and the boot-time policy
`/system/config/boot/policy.conf` (the authoritative lists are the init harness's bundle lists,
`init.x86_64.list` and `init.riscv64.list` in
[`rootfs/system/config/bundle/`](../../../rootfs/system/config/bundle/)).

Last, the bootloader copies the trust store the boot verified with into a page allocation of its
own, the slack after it zeroed, and describes it as the boot module `trust-store`
(`TRUST_STORE_MODULE`), which step 9 lists after the bundle's modules (docs/signing.md § Trust
Store).

Step 6 identity-maps the whole bundle allocation, of which the bundle's module bodies are
slices, and the `trust-store` module's own pages.

With the kernel and every bundle entry verified, the bootloader writes the store's floor to the
machine's floor variable when it is the higher one and no first write at version 2 raised it, the
boot's last variable call
([uefi-environment.md](uefi-environment.md) § Variable Services); a write the firmware refuses is
one warning, and the boot continues on the store's floor.

Detail: [elf-loading.md](elf-loading.md)

### Step 5: Firmware Discovery and CPU Topology

The UEFI configuration table is scanned for two GUIDs:
- `EFI_ACPI_20_TABLE_GUID` → physical address of the ACPI RSDP
- `EFI_DTB_TABLE_GUID` → physical address of the Device Tree blob

Both GUIDs are searched unconditionally; absent entries produce a zero field in
`BootInfo`. Whichever tables are present are passed through to userspace as
opaque physical addresses (`BootInfo.acpi_rsdp`, `BootInfo.device_tree`); see
[firmware-parsing.md](firmware-parsing.md).

The bootloader extracts three narrow views from the tables discovered here for
the kernel's own consumption:

- **CPU topology** — MADT Local APIC / Local x2APIC / `RINTC` entries (ACPI)
  and `/cpus` nodes (DTB) populate `BootInfo.cpu_count`, `bsp_id`, and `cpu_ids`.
  Derived here in step 5: a first walk counts the enabled CPU entries, which sizes the
  `cpu_ids` pages (one more for a BSP the table omits, at most `MAX_CPUS`), and a second
  fills them; their address and the count are written into `BootInfo` in step 9.
- **NUMA topology** — read after the CPU topology, from the ACPI SRAT when an RSDP exists (with the
  MADT, to map a RINTC affinity's ACPI processor UID to its hart, and the SLIT when present), else
  from the device tree's `numa-node-id` properties on cpu and memory nodes and its `/distance-map`.
  Node ids are dense, in ascending order of the firmware's domain. A CPU the firmware names no
  domain for is on node 0, and RAM outside every range is on no node. Each range is cut inward to
  whole pages, so a page that a range covers only in part, or that two ranges share, is on no node.
  The per-CPU node array, the RAM ranges and the distance matrix are built in pages of their own,
  which `BootInfo.numa` names. The distances are the firmware's when every pair is well-formed (10
  on the diagonal, above 10 elsewhere), else none. A firmware that gives no SRAT or no
  `numa-node-id` gives no topology; one whose ranges outnumber `MAX_NUMA_RANGES`, whose nodes
  outnumber `MAX_NUMA_NODES` or whose ranges overlap gives the kernel none either, with the console
  line `boot: numa: topology dropped: ...`, and the boot continues. A topology logs
  `boot: numa: nodes=N ranges=R distances=firmware|default`.
- **`kernel_mmio`** — arch-specific MMIO bases: LAPIC / IOAPIC on x86-64
  (from MADT), UART (SPCR) and the supervisor-level APLIC
  domains and IMSIC layout (MADT) on RISC-V, or DTB compatible nodes, plus
  the riscv64 hart facts (`timebase_freq`, `hart_caps`).
  Extracted into `BootInfo` in step 9.

A third extraction, run in step 9, produces **seed entries** for `mmio_apertures` — coarse
`{phys_base, size}` regions the kernel mints as `Mmio` capabilities. The seed covers LAPIC / IOAPIC
/ APLIC / IMSIC / CLINT / UART / ECAM / BAR windows / VT-d remapping units / `virtio,mmio`
transports from the firmware tables, the arch's platform-default MMIO apertures the ACPI seeder
appends ([acpi.md](acpi.md) § Tables Consumed), and the GOP framebuffer. Each seed is clipped to
the memory map (named seeds lose the RAM-class and firmware-exclusive ranges, heuristic PCI
windows every range the map describes) and merged there; the UEFI memory map's `MemoryMappedIO`
regions, which the firmware keeps for its runtime services, are no source of their own
(firmware-parsing.md § [`mmio_apertures`
construction](firmware-parsing.md#mmio_apertures-construction)).

The paging depth is negotiated here, before step 6 fixes the table hierarchy depth: on
RISC-V from the DTB `mmu-type` claim and a `satp` probe (see
[page-tables.md](page-tables.md) § Mode negotiation), on x86-64 from the CPUID LA57 bit,
reserving the LA57 toggle page when the depth differs from the firmware's (see
[page-tables.md](page-tables.md) § x86-64: Negotiated Paging Depth).

### Step 5b: Allocate the AP Trampoline Page

One 4 KiB page is reserved for the AP startup trampoline: below 1 MiB on
x86-64 (SIPI vector constraint), any page on RISC-V (SBI HSM has no placement
constraint). Allocation failure records zero, and the kernel then halts at Phase 8
when more than one CPU is listed
([kernel initialisation § Phase 8](../../kernel/docs/initialization.md)); the page is
reported in `BootInfo.ap_trampoline_page`. The below-1 MiB allocation is described in
[uefi-environment.md](uefi-environment.md).

### Step 5c: Boot Entropy Seed

Steps 5 and 5c run ahead of step 3's trust-store decisions, which take the draw's `machine_id`
(`objsig::enrol::machine_id`, a domain-separated SHA-512 of the seed). The bootloader draws
**conditioned early-boot entropy** from UEFI `EFI_RNG_PROTOCOL` (`GetRNG`, default algorithm) while
boot services are live: a 32-byte pool seed recorded in `BootInfo.boot_entropy_seed` /
`boot_entropy_len`, and an independent 16-byte KASLR draw (two 64-bit words, kept separate so
neither reveals the other) for the image slide and direct-map base. It narrows the kernel's
boot-time entropy hole before any early consumer draws randomness. The protocol is backed by RDRAND
on x86-64 OVMF and by the firmware's `VirtioRngDxe` driver binding the `virtio-rng-pci` device on
both arches (the mechanism that gives riscv64 a boot seed at all, since its EDK2 exposes no RNG on
its own and hands the bootloader ACPI rather than a DTB). A DTB `/chosen/rng-seed` reader is a
secondary fallback for firmware that delivers a DTB: a draw of at least 24 bytes is split, the first
16 bytes to the KASLR words and the rest to the pool seed, and a shorter draw feeds the pool alone;
the property is scrubbed from the blob in place ([dtb.md](dtb.md)). A firmware pool draw that
succeeds while the separate KASLR draw fails keeps the 32-byte pool seed and leaves the KASLR
entropy absent. When neither source yields a seed the length is zero, the KASLR entropy is absent,
the kernel seeds the pool from its remaining sources (hardware RNG where present, jitter), and the
layout is deterministic. See [core/kernel/docs/entropy.md](../../kernel/docs/entropy.md).

Detail: [firmware-parsing.md](firmware-parsing.md)

### Step 5d: Apply the KASLR Slide

Before the page tables are built, the bootloader chooses a 2 MiB-aligned kernel
image slide within the top-2 GiB window from the KASLR entropy (0 when no entropy,
when the `\EFI\seraph\nokaslr` override knob is present, or for an `ET_EXEC` kernel,
whose direct-map base is still randomized), applies the kernel's
`RELATIVE` relocations through the loaded span, and biases the recorded kernel
virtual base and entry point. The matching 1 GiB-aligned direct-map base is chosen
in step 9 once the final memory map is known. The chosen layout and its entropy
source are recorded in `BootInfo.kaslr_flags` (KASLR, #252). Relocation and slide
detail: [elf-loading.md](elf-loading.md).

### Step 6: Allocate and Build Page Tables

Initial page tables are constructed for the kernel. All page table frames are
allocated from UEFI before `ExitBootServices`. The tables map:

- The kernel ELF segments at their (KASLR-biased) virtual addresses, with segment permissions
- A read-write, non-executable identity map of the `BootInfo` structure, all boot modules,
  and the 64 KiB kernel handoff stack the bootloader allocates (`KERNEL_STACK_PAGES`),
  among others, so the kernel can read them before replacing the page tables; the full
  set is in [page-tables.md](page-tables.md#contract-at-kernel-entry)
- A read-execute identity map of the handoff trampoline's page or pages, so execution
  continues across the root-table switch

W^X is verified during construction: no leaf PTE has both writable and executable permissions.

Step 6 also sizes and allocates the arrays step 9 fills: the `MemoryMapEntry` array (the
reach of the step 7 map buffer for the firmware's descriptor count plus slack,
[memory-map.md](memory-map.md#sizing-the-entry-array)),
the two aperture seed buffers (a count pass of the ACPI and DTB seeders,
[firmware-parsing.md](firmware-parsing.md)), and the `MmioAperture` array from both.

The handoff stack is `HANDOFF_STACK_BYTES` (`boot_protocol::layout`) of whole pages, so its
top is page-aligned, and the kernel is entered with the stack pointer at that top
(step 10). The bootloader fills the stack with `STACK_PAINT` and writes
`HANDOFF_STACK_BASE_MARK` at its lowest word. The kernel relies on both for its stack depth
report: it rounds its entry stack pointer up to a page to find the stack's top, confirms the
bottom by the mark, and measures the deepest use from the lowest word no longer painted that
its depth scan finds
([memory-internals.md](../../kernel/docs/memory-internals.md#kernel-stack-depth) § Kernel
Stack Depth).

The stack is allocated with one more page below it, its guard, which no identity-map region
covers, so an overflow of the stack faults instead of overwriting the allocation beneath it.
The kernel's Phase 3 identity window over the stack leaves the guard out as well
([initialization.md](../../kernel/docs/initialization.md#phase-3-kernel-page-tables)
§ Phase 3), and so does the kernel's direct map, which the stack is reached through from the
end of Phase 3: finding the base mark at the stack's derived base, the kernel leaves the guard
frame unmapped there
([memory-internals.md](../../kernel/docs/memory-internals.md#kernel-stack-guards) § Kernel Stack
Guards), so an overflow faults throughout the boot.

Detail: [page-tables.md](page-tables.md)

### Step 7: Query Final Memory Map

The UEFI memory map is queried immediately before `ExitBootServices`. Every UEFI
allocation performed after the previous query invalidates the map key; this final
query must be the last allocation-generating action before the exit call. The raw map
stays in its buffer; step 9 translates it from UEFI memory types to the `MemoryType`
values defined in the boot protocol and sorts it by `physical_base`, per the policy in
[memory-map.md](memory-map.md).

When the final map's buffer could hold more descriptors than the entry array step 6
sized (the buffer bounds step 8's re-query too), the bootloader frees every allocation
of steps 6 and 7 (the page-table frame pool included) and runs both again with twice
the slack, up to `MEM_MAP_ATTEMPTS` (3) times; a buffer that still outgrows the array
fails the boot with `BootError::MemoryMapKeptGrowing`
([memory-map.md](memory-map.md#sizing-the-entry-array)). The presence-only
`\EFI\seraph\mapredo` test knob makes the first attempt redo whatever its map's size.

Detail: [uefi-environment.md](uefi-environment.md)

### Step 8: ExitBootServices

`ExitBootServices` is called with the map key from step 7. If the call fails due to
a stale key (indicating that UEFI performed allocations between the query and the
call), the memory map is re-queried into the existing buffer and the call is retried,
in a bounded loop (up to `EXIT_BOOT_SERVICES_MAX_ATTEMPTS`). This tolerates a key
that is invalidated repeatedly under host CPU contention. After a successful exit,
UEFI boot services are unavailable; no further UEFI calls are made.

Detail: [uefi-environment.md](uefi-environment.md)

### Step 9: Populate BootInfo

`BootInfo` is populated in-place in a physical memory region allocated before step 8.
Pointer and resource-address fields hold physical addresses; `init_image` carries init's
unbiased link virtual addresses, and the only kernel virtual addresses are the
KASLR-biased `kernel_virtual_base` and `direct_map_base`, which the kernel scrubs from
this donated page after consuming them. The `version` field is set to
`BOOT_PROTOCOL_VERSION` (currently `33`). Fields are populated as follows:

| Field | Source |
|---|---|
| `version` | `BOOT_PROTOCOL_VERSION` constant from `boot-protocol` crate |
| `memory_map` | UEFI memory map from step 7 (as re-queried by any step 8 retry), translated and sorted here |
| `kernel_physical_base` | Physical address of kernel LOAD segments from step 3 |
| `kernel_virtual_base` | KASLR-biased kernel image virtual base (link base + slide from step 5d) |
| `kernel_size` | Total span of kernel ELF LOAD segments from step 3 |
| `init_image` | Pre-parsed init ELF segments and entry point from step 4 |
| `modules` | Name, physical base, and size of each bundle entry but `init` and the index from step 4, at most `MAX_BOOT_MODULES - 1` (`MAX_BOOT_MODULES` is 85; a larger bundle fails step 4 by name), in an array step 6 allocates at the bundle's size, then the `trust-store` module step 4 allocated; never empty |
| `framebuffer` | GOP framebuffer from step 1 (zeroed if GOP is absent) |
| `boot_device` | Boot device record from step 1: the ESP's GPT descriptor (partition number, first block, size in blocks, partition GUID) and its controller's PCI location, each flagged present or all zero |
| `acpi_rsdp` | Physical address of ACPI RSDP from step 5; zero if GUID absent |
| `device_tree` | Physical address of DTB from step 5; zero if GUID absent |
| `kernel_mmio` | Arch-specific MMIO bases and riscv64 hart facts, extracted from the firmware tables discovered in step 5 and written here in step 9 (see [firmware-parsing.md](firmware-parsing.md)). MMIO bases the extractor cannot populate stay zero and the kernel falls back to its compiled-in defaults, except the riscv64 `aplics` and `imsic` fields, empty or zero when neither source reports them, which the kernel requires: a zero `imsic` halts it at [Phase 4](../../kernel/docs/initialization.md#phase-4-typed-memory-cap-surface), and an empty `aplics` at Phase 5; a zero riscv64 `timebase_freq` or missing Sstc, Svpbmt, Svinval, Svnapot or Ssaia `hart_caps` bit is fatal at kernel [Phase 5](../../kernel/docs/initialization.md#phase-5-architecture-hardware-initialisation); a missing Zawrs bit only makes the kernel idle in WFI. On riscv64 the same pass ends the boot (`BootError::ExtensionNotReported`) unless the firmware names Zimop and Zcmop for every hart, which the kernel image cannot run without ([docs/platform-requirements.md](../../../docs/platform-requirements.md#boot-time-feature-gate) § Boot-Time Feature Gate). |
| `mmio_apertures` | Coarse `{phys_base, size}` array assembled in step 9 (the firmware-table, arch-default and framebuffer seeds merged, each clipped to the memory map as firmware-parsing.md § Firmware exclusion defines; the map's MMIO regions are no source), in pages allocated in step 6 and sized from the entry array's capacity and the seeders' seed counts (`memory_map::aperture_capacity`). Empty if no source names a window. |
| `cpu_count` | Count of distinct hardware IDs among the enabled or online-capable Local APIC / Local x2APIC entries from MADT (x86-64) or the enabled RINTC entries (RISC-V), the BSP counted once whether or not the MADT lists it, capped at `MAX_CPUS`; or the DTB hart count (RISC-V); always ≥ 1 |
| `bsp_id` | APIC ID of the BSP (x86-64) or boot hart ID from `EFI_RISCV_BOOT_PROTOCOL` (RISC-V) |
| `cpu_ids` | Physical address of the per-CPU hardware identifiers, `cpu_count` `u32`s in pages of their own allocated in step 5; `cpu_ids[0] == bsp_id` |
| `numa` | `NumaInfo` from step 5: the node count, the range count, and the physical addresses of the per-CPU node array (`cpu_count` `u32`s parallel to `cpu_ids`), the RAM ranges (`NumaRange` `{base, size, node}`: page-aligned, ascending, non-overlapping, adjacent ranges of one node joined) and the `node_count` squared distance bytes (row-major; zero when the firmware gave none), all in pages of their own. All zero (`NumaInfo::NONE`) names no topology: the kernel takes one node. The kernel checks and copies the block at Phase 4 ([initialization.md § Phase 4](../../kernel/docs/initialization.md)). |
| `ap_trampoline_page` | 4 KiB physical frame for AP startup code. x86-64: below 1 MiB (SIPI vector constraint). RISC-V: any 4 KiB page (SBI HSM has no placement constraint). Zero if allocation failed; the kernel then halts at Phase 8 when more than one CPU is listed ([initialization.md § Phase 8](../../kernel/docs/initialization.md)). |
| `reclaim_ranges` | `ReclaimSlice` over a dedicated 4 KiB scratch page recording bootloader pages the kernel reclaims into the cap surface. Populated from `BootAllocations` (`BootInfo` page, module descriptor array, memory-map entry array, MMIO aperture array, the named and heuristic aperture-seed buffers, the reclaim-array page itself, the AP trampoline page), the CPU-id and NUMA pages from step 5, the raw UEFI memory-map buffer from step 7 (zeroed after its last read here), the buffer of the memory map `efi_main` took at entry, which bounds every firmware-table read (zeroed after the read of the sleep registers, its last reader), `page_table.reclaim_spans()` (the bootloader's page-table frame pool as one range, and on x86-64 the LA57 toggle page when one is installed), and per-gap carve-outs over the bundle allocation — the header + entry table + leading pad, the init ELF source body (no longer needed after `load_init` copied segments out), the bundle's index body (read only by step 4's verification), and any inter-module or trailing slack pages. Module bodies, and the `trust-store` module's pages outside the bundle, are skipped here because `cap::mint_module_memory_caps` already mints Memory caps over them; pushing them again would double-register pages in the buddy ledger. Each `ReclaimRange` carries a `flags: u32`; bit 0 (`RECLAIM_FLAG_LATE`) marks the AP trampoline entry so the kernel defers minting it until the post-SMP-bringup late-reclaim pass. All other entries are minted by `cap::mint_reclaim_memory_caps`, which `cap::init_capability_system` calls in Phase 7 after `populate_cspace` returns ([initialization.md § Phase 7](../../kernel/docs/initialization.md#phase-7-capability-system)). |
| `boot_entropy_seed` | Conditioned entropy seed for the pool, drawn from `EFI_RNG_PROTOCOL` (or a DTB `/chosen/rng-seed` fallback) in step 5c; valid for `boot_entropy_len` bytes, remainder zero. Absorbed into the kernel entropy pool at Phase 5 ([entropy.md](../../kernel/docs/entropy.md)). The separate KASLR entropy words never appear in `BootInfo`. |
| `boot_entropy_len` | Valid leading byte count of `boot_entropy_seed`; zero when neither source yields a seed, in which case the kernel seeds from its remaining sources. |
| `vmgenid_paddr` | Physical address of the 16-byte ACPI VMGENID GUID (QEMU VMGENID SSDT scan in step 9, run wherever an RSDP is present; only x86-64 QEMU wires the device today; see [firmware-parsing.md](firmware-parsing.md)); zero when absent. |
| `direct_map_base` | KASLR-chosen direct-map virtual base — a 1 GiB-aligned base at or above the paging mode's kernel-half floor, chosen in step 9 from the KASLR entropy and the final memory map. A KASLR secret; the kernel scrubs it at Phase 5, after its Phase-3 consumers have run. |
| `kaslr_flags` | `KASLR_*` status bits: which layout dimensions were randomized, the entropy source, and any skip reason (knob / window-limited); `KASLR_IMAGE_RANDOMIZED` marks a slide drawn from entropy whichever slot it selected, so an `ET_EXEC` image with entropy carries its source bits with that bit clear. Zero means an entirely un-randomized layout. |
| `pstore` | The persistent-store region reserved in step 1 (§ Persistent store): its physical base, `PSTORE_REGION_BYTES`, and `PSTORE_FRESH` when it was placed at a base no earlier boot recorded; all zero when none was reserved |
| `sleep` | How the machine enters a system sleep, read from the FADT and the FACS in step 9 wherever an RSDP is present (see [acpi.md](acpi.md)); all zero when the FADT does not name every register its kind needs, or the FACS it names is not one. The x86-64 kernel checks the record at [Phase 6](../../kernel/docs/initialization.md#phase-6-platform-resource-validation); the RISC-V kernel does not read it. |

All arrays pointed to by `BootInfo` fields reside in bootloader `EfiLoaderData`
allocations, which the translated memory map marks as `Loaded`, ensuring they survive
until the kernel reclaims or remaps them ([memory-map.md](memory-map.md)).

### Step 10: Kernel Handoff

The bootloader logs the deepest use of its own stack and judges it
([uefi-environment.md](uefi-environment.md) § Stack). CPU state is then established per the boot
protocol and the kernel entry point is called.
This step is the point of no return: the bootloader has no code to execute after the
jump, and `kernel_entry` is declared `-> !`.

The architecture-specific CPU-state contract and register-setup sequence are owned
by [kernel-handoff.md](kernel-handoff.md).

---

## BootInfo Population Details

Every pointer in `BootInfo` is a physical address. The kernel cannot dereference
these pointers through its own virtual address space until its direct physical map is
active (Phase 3 of [kernel initialisation](../../kernel/docs/initialization.md)). Before
that point, the kernel accesses
`BootInfo` fields through the identity mapping established in step 6.

The `BootInfo` structure itself must not be placed in a region the kernel will
reclaim before reading all fields. In practice this means placing it in a range the
memory map marks as `Loaded`, which the kernel treats as in-use until it explicitly
chooses to reclaim it ([memory-map.md](memory-map.md)).

Slices within `BootInfo` (`memory_map`, `modules`, `mmio_apertures`, `reclaim_ranges`) point to
separately allocated physical regions. These regions must also remain readable until
the kernel has consumed them.

---

## Persistent store

The persistent-store region is `PSTORE_REGION_BYTES` (64 KiB) of RAM that the bootloader
reserves at the same physical base on every boot, so that what one boot writes there can be read
by the next after a warm reset, which leaves RAM as it was. The kernel owns its first page, a
header holding a boot count; the rest is for the system log's previous-boot record
([initialization.md § Phase 7](../../kernel/docs/initialization.md#phase-7-capability-system)).
The bootloader never writes the region's bytes.

The base is remembered in the UEFI variable `SeraphPstore` under the Seraph vendor GUID: eight
bytes, the base little-endian, with exactly the attributes non-volatile and boot-services access
([uefi-environment.md](uefi-environment.md) § Variable Services). Without runtime access, no
variable service reaches it once boot services have exited; on riscv64, and on x86_64 under OVMF
built without SMM, the running system writes it in the variable store's flash
([docs/boot-media.md](../../../docs/boot-media.md) § Firmware Variable Store), and a base the
firmware no longer gives is placed afresh. `pstore::reserve` runs before any
other allocation of the boot but two, which the firmware places (`AllocateAnyPages`): the
bootloader's own stack, which `efi_main` allocates first ([uefi-environment.md](uefi-environment.md)
§ Stack), and the buffer of the memory-map snapshot it takes next
([firmware-parsing.md](firmware-parsing.md) § Table Bounds). Those two are the only allocations of
the boot that can hold the base an earlier boot recorded, and only a base the `AllocateAnyPages`
fallback below chose, in which case the region is placed afresh. The reservation runs as follows:

1. It reads the variable. Another length, other attributes, or a base that is zero, not
   page-aligned, or wraps the address space is ignored and later overwritten.
2. With a recorded base, it asks the firmware for the region at that base
   (`AllocatePages(AllocateAddress)`, `EfiLoaderData`). When the firmware gives it, the region
   is kept, and nothing is written.
3. Otherwise it places the region afresh, records the new base in the variable, and reports the
   region fresh (`PSTORE_FRESH`): no earlier boot's bytes are in it, and the kernel zeroes it.
   It reads the firmware's memory map, takes the largest run of conventional memory, and asks
   for the region 64 MiB above the run's base (`pstore::PLACEMENT_OFFSET`), or at the run's
   middle in a run under 128 MiB, rounded down to a multiple of 64 KiB (`pstore::placement`,
   `AllocateAddress`); when the firmware refuses that, it reserves the region anywhere
   (`AllocateAnyPages`). Firmware takes its own pages from the ends of free memory, EDK2
   top-down from the top of the highest run and at fixed addresses low in RAM, and a page it takes
   and frees on a later boot, before the bootloader runs, does not keep its bytes (OVMF overwrites
   it on every boot at the top, where `AllocateAnyPages` puts the region). The offset keeps the
   region clear of both ends, and keeps the rest of the run above it in one piece, the largest
   piece of RAM the kernel hands out
   ([initialization.md § Phase 7](../../kernel/docs/initialization.md#phase-7-capability-system)),
   which a region in the run's middle would halve.
4. When the firmware gives no pages, or refuses the variable write, the boot has no region: the
   pages of a refused write are freed, since the next boot could not find them. Neither stops the
   boot.

Each outcome is one console line under the `pstore:` topic. The size never comes from the
variable. The region is `EfiLoaderData`, so the memory map reports it as `Loaded`, and the kernel
keeps it out of the RAM it hands out ([memory-map.md](memory-map.md)).

The presence-only knob `\EFI\seraph\nopstore` (staged by `cargo xtask mkdisk --knob nopstore`)
switches the reservation off: no variable is read or written, an existing one is left as it is,
`BootInfo.pstore` is all zero, and the system runs with no region. The knob is unsigned, so whoever
can write the ESP can switch the region off; that costs a diagnostic, not a protection.

---

## Summarized By

[core/boot/README.md](../README.md), [ACPI Parsing](acpi.md), [Early Console](console.md),
[Device Tree Parsing](dtb.md), [ELF Loading](elf-loading.md),
[Firmware Parsing](firmware-parsing.md), [Kernel Handoff Contract](kernel-handoff.md),
[Memory Map Translation](memory-map.md),
[Page Tables](page-tables.md), [UEFI Environment](uefi-environment.md),
[Kernel Entropy Subsystem](../../kernel/docs/entropy.md),
[Kernel Initialization Sequence](../../kernel/docs/initialization.md),
[Memory Subsystem Internals](../../kernel/docs/memory-internals.md),
[Architecture Overview](../../../docs/architecture.md),
[System Bootstrap](../../../docs/bootstrap.md), [xtask/README.md](../../../xtask/README.md)
