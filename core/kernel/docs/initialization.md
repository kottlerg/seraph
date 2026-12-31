# Kernel Initialization Sequence

This document describes the kernel's initialization sequence from `kernel_entry()` to
the first userspace instruction of init. The sequence is divided into numbered phases,
each with a completion criterion and a defined failure mode.

A phase failure halts the kernel with a diagnostic message unless the phase's
failure mode states otherwise: Phase 0 halts silently (no console yet), a headless boot
continues (§ Phase 1), a bad aperture entry is skipped (§ Phase 6), and an entropy self-test
FAIL is reported and the boot continues (§ Phase 8).

For the boot protocol contract (CPU state and register contents, BootInfo
layout) that Phase 0 depends on, see
[`core/boot/docs/kernel-handoff.md`](../../boot/docs/kernel-handoff.md) and the
[`abi/boot-protocol/`](../../../abi/boot-protocol/) crate.

---

## Phase 0: Entry Validation

**Entry point:** `kernel_entry(boot_info: *const BootInfo)`

```
1. Verify boot_info pointer is non-null and naturally aligned for BootInfo
2. Read boot_info.version
3. Compare against BOOT_PROTOCOL_VERSION
4. If mismatch: halt immediately (cannot trust any other BootInfo fields)
5. Validate memory_map.count > 0 and memory_map.entries is non-null
6. Validate init_image.segment_count > 0 (init must have at least one segment)
7. Validate init_image.entry_point != 0
8. Validate kernel_virtual_base: at or an IMAGE_SLIDE_ALIGN multiple above KERNEL_LINK_BASE,
   and kernel_virtual_base + kernel_size does not wrap
9. Validate direct_map_base: in the kernel half and 1 GiB-aligned
10. Validate that the direct map (direct_map_base + boot_protocol::direct_map_ceiling) ends
    at or below kernel_virtual_base
11. Validate that a slid image (kernel_virtual_base above KERNEL_LINK_BASE) carries
    KASLR_IMAGE_RANDOMIZED in kaslr_flags
12. Validate that cpu_ids is non-null and its cpu_count entries (at most MAX_CPUS) end at or
    below the highest RAM address the memory map describes, so the direct map reaches them
13. arch::current::paging::init_paging_mode: read the paging mode (RISC-V: satp.MODE;
    x86-64: CR4.LA57, 4- or 5-level), halt if direct_map_base is below that mode's
    kernel-half base (RISC-V: also if satp names no supported mode), then publish the mode
    and direct_map_base
```

Phase 0 produces no output; the console is not available until Phase 1.

**Failure mode:** Infinite halt via `arch::current::cpu::halt_loop`: interrupts are
disabled, then `hlt` (x86-64) or `wfi` (RISC-V) runs in a loop, so a spurious wakeup halts
again.

**Completion criterion:** `boot_info` pointer is valid, `version` matches, the KASLR layout
(image base, direct-map base, no overlap) is accepted by `validate_boot_info` and
`init_paging_mode`, and `init_paging_mode` has published the direct-map base.

---

## Phase 1: Early Console

```
1. Call console::init(&boot_info)
   - x86-64: checks boot_info.framebuffer.physical_base; if non-zero,
     initialises a simple pixel-writing framebuffer console;
     also attempts to initialise a COM1 serial port at 115200 8N1
   - RISC-V: initialises the ns16550 UART over MMIO at BootInfo.kernel_mmio.uart_base
     (the platform default when zero), rebased to the direct map after Phase 3;
     framebuffer initialisation same as x86-64 if present
2. Emit a startup banner with the kernel version (KERNEL_VERSION) and architecture name
   (ARCH_NAME), then the boot protocol version
3. Report the KASLR layout, then run the platform feature gate
   (arch::current::cpu::verify_baseline): refuse hardware missing a required
   baseline feature with a diagnostic, before any subsystem that assumes the
   baseline runs
4. Load the kernel's segment descriptors (arch::current::gdt::load_boot_segments): on
   x86-64, the BSP's GDT without its TSS, which Phase 5 adds, and the segment registers
   reloaded from it, so a #GP the step below recovers from is delivered through a
   descriptor the kernel's page tables map, which the firmware's GDT is not (nothing on
   RISC-V)
5. Enumerate the CPU's transient-execution vulnerabilities, log the table, select and
   publish the user-to-kernel controls it calls for and log them
   (arch::current::speculation::select_mitigations), then set the boot CPU's per-CPU
   controls (arch::current::speculation::apply_mitigations_this_cpu) (x86-64; nothing on
   RISC-V)
6. Hold the boot CPU to the memory types the paging encoders select
   (arch::current::cpu::establish_memory_types): on x86-64, read IA32_PAT and, when it is
   not PAT_LAYOUT (the power-on layout: WB, WT, UC-, UC in entries 0 to 3 and again in 4 to
   7), write it by the SDM sequence (caches disabled and flushed with wbinvd, TLBs flushed,
   the write, then the same again) and read it back; nothing on RISC-V, where Svpbmt
   encodes the type in the leaf
```

The step-3 gate and the baseline it enforces are defined in
[platform-requirements.md](../../../docs/platform-requirements.md) § Boot-Time Feature Gate. The
step-5 table and controls are defined in [transient-execution.md](transient-execution.md); each AP
sets its own per-CPU controls in `kernel_entry_ap`, before it enters user mode. The step-6 memory
types are those [arch-interface.md](arch-interface.md) § `paging` defines; each AP establishes
its own in `kernel_entry_ap`, right after it loads the IDT.

The early console is allocation-free and output-only.

**Failure mode:** If no output device is found, initialisation continues silently.
This is not fatal — a headless system is valid. A missing required feature halts
with a descriptive message. An IA32_PAT write that does not read back halts with
"FATAL: pat: IA32_PAT write not kept, cpu=<k> value=<v>"; an AP halts the same way.

**Completion criterion:** `console::init()` has returned and `verify_baseline`
has accepted the platform.

---

## Phase 2: Memory Map Parsing

```
1. Define the free memory: every boot_info.memory_map entry with
   memory_type == MemoryType::Usable, its start aligned up and its end aligned down to
   PAGE_SIZE, less the boot payload:
   a. Frames containing the kernel image
      (boot_info.kernel_physical_base .. kernel_physical_base + kernel_size)
   b. Frames containing init segments
      (boot_info.init_image.segments[i].phys_addr + size for each i)
   c. Frames containing boot modules
      (boot_info.modules.entries[i].physical_base + size for each i)
   d. Frames containing the BootInfo structure itself
   e. The AP trampoline page (boot_info.ap_trampoline_page, when non-zero)
   Exclusions are rounded outward to page boundaries. The subtraction streams: each usable
   entry is cut against the exclusions as it is read (mm::init::for_each_payload_free_piece),
   so no list of ranges or exclusions is kept and no count of memory-map entries, usable
   ranges, or boot modules is bounded.
2. Check that free memory survives, and record the BootInfo address, boot_info.device_tree,
   and the direct-mapped span (compute_max_physical_address) for Phase 3
   (mm::init::init_physical_memory). Nothing is written to free RAM: the bootloader's
   tables do not map it.
3. Emit the merged memory map and a DRAM summary (usable, loaded, firmware-reserved,
   ACPI-reclaimable, plus persistent and MMIO-window totals when present) in scaled
   KiB/MiB/GiB units (mm::init::print_memory_map)
4. Accept or refuse the persistent-store region (mm::pstore::accept), while BootInfo's
   pointers are identity-mapped: BootInfo.pstore all zero logs "pstore: no region";
   otherwise PstoreRegion::check requires a page-aligned base, PSTORE_REGION_BYTES,
   no flag but PSTORE_FRESH, a span inside one Loaded memory-map entry, and no overlap with
   any other range BootInfo names (the kernel image, BootInfo itself, its memory-map,
   CPU-id and NUMA arrays, the AP trampoline page, the init segments, the boot modules, the reclaim
   ranges, the framebuffer, and the device tree blob's header). A refused region logs
   "pstore: region refused, <defect>", stays Loaded memory no one uses, and the boot runs
   with no region ([boot-flow.md](../../boot/docs/boot-flow.md) § Persistent store)
5. Cache BootInfo.kernel_mmio (platform::capture_kernel_mmio): Phase 3 maps the MMIO it
   names once BootInfo's identity map is gone, and later phases read the bootloader-discovered
   bases from the cache
```

The buddy allocator's free-list links live in the free pages
([memory-internals.md](memory-internals.md) § Buddy Allocator), so it is populated only
once the direct map is live, in Phase 3.

**Memory at this point:** Nothing is allocated. The kernel has no heap (see Phase 4).

**Failure mode:** If total usable RAM is zero after exclusions, halt with message
"FATAL: no usable physical memory after exclusions". This indicates a corrupt memory map.

**Completion criterion:** Free memory survives the boot payload, and Phase 3 can derive it
again from the recorded BootInfo address.

---

## Phase 3: Kernel Page Tables

```
1. Allocate a root page table frame from the BSS seed `BOOT_TABLE_POOL`
   (BOOT_TABLE_POOL_SIZE = 64 frames) and zero it. No Phase 3 page-table frame comes from
   the buddy allocator, which is populated in step 9.
2. Size the stage-2 carve: an upper bound on the table frames step 5 allocates
   (mm::paging::stage2_table_bound), and take that many frames from the start of the
   first free piece that holds them (mm::init::find_boot_table_carve; Phase 2's free
   memory, also avoiding everything from the device tree blob to the end of the run of
   address-contiguous memory-map entries that holds it, since the blob's size is not
   readable yet). No such piece is fatal.
3. Stage 1, from the seed: map the kernel image at its virtual addresses —
   - Text segment: readable, executable, not writable
   - Rodata segment: readable, not writable, not executable
   - Data/BSS segment: readable, writable, not executable
   (Section bounds from the linker-script symbols __text_start..__bss_end; physical
   addresses from the BootInfo kernel_virtual_base / kernel_physical_base offset; 4 KiB pages)
   — the identity window (VA == PA) that holds the handoff stack, used until the stack is
   rebased onto the direct map right after Phase 3 (mm::paging::handoff_stack_window: from
   t - HANDOFF_STACK_BYTES to t + HANDOFF_STACK_BYTES, where t is the stack pointer
   kernel_entry records rounded up to a page, the stack's top under the reference
   bootloader; it holds the entry frame whatever its alignment, leaves out the reference
   bootloader's guard page below the stack, and under a bootloader that enters below a page
   boundary covers at least HANDOFF_STACK_BYTES less 4 KiB below the entry stack pointer),
   and the direct map of the
   first two 2 MiB chunks covering the carve (mm::paging::carve_bootstrap_end; all of them
   when there are fewer), which hold at least 513 of its frames whenever it spans more, so
   the seed's need is fixed by the image, not by RAM.
4. Activate the tables: arch::current::paging::activate(root_phys). From here nothing
   reads BootInfo until step 9: everything later steps map was read from it before.
5. Stage 2, from the carve, reached through the direct map. First map the carve's other
   chunks, each from frames of the part already mapped (mm::paging::map_carve_rest: a chunk
   takes at most one table per level and makes 512 more frames reachable, and the pool hands
   out only frames the direct map reaches), with a full local TLB fence after each chunk,
   since its frames are written through the new entries next and RISC-V may cache an
   invalid entry. Then map the direct physical map —
   - Map [0, max RAM address) rounded up to 2 MiB — the top of every Usable, Loaded,
     AcpiReclaimable, and Persistent entry, holes included (boot_protocol::max_ram_address)
     — at direct_map_base() + phys, less the carve's chunks
   - Use 2 MiB large pages (megapages on RISC-V); 1 GiB gigapages are not used, except that a
     2 MiB chunk holding an arch kernel MMIO page (xAPIC, I/O APIC or a sleep register that
     lies in memory, on x86-64) is mapped as 4 KiB pages, the MMIO pages uncacheable, and
     so is the chunk holding the handoff stack's guard page, which is left unmapped
     (mm::paging::handoff_guard_phys: the page below the stack base derived from the entry
     stack pointer, when that base holds HANDOFF_STACK_BASE_MARK;
     [memory-internals.md](memory-internals.md) § Kernel Stack Guards)
   - The 2 MiB chunks holding an accepted persistent-store region (Phase 2) are mapped as
     4 KiB pages, the region's write-through and the rest write-back: the region has no
     write-back alias, since one frame under two memory types is undefined on x86-64
     (Intel SDM Vol. 3A, PAT) (mm::paging::direct_map_page_flags;
     mm::paging::stage2_table_bound counts their tables)
   - Permissions: readable, writable, not executable; write-back except those MMIO pages
     and the persistent-store region
   direct_map_base() is the runtime KASLR-chosen base from BootInfo — a
   1 GiB-aligned base at or above the paging mode's kernel-half floor
   (0xFFFF800000000000 at x86-64 4-level and Sv48, 0xFF00000000000000 at x86-64
   5-level and Sv57), published by init_paging_mode
   at kernel entry after validation. Before step 1's mappings, a guard re-checks that
   the whole direct map (RAM plus any framebuffer / kernel MMIO above the RAM
   ceiling — the shared boot_protocol::direct_map_ceiling) ends at or below
   the kernel image base; overlap is fatal.
   Then map the remaining boot-time windows: the framebuffer at direct_map_base() + phys
   when it lies above the RAM ceiling; the arch kernel MMIO regions above that ceiling,
   uncacheable (xAPIC, I/O APIC and sleep registers on x86-64; UART, APLIC and IMSIC on
   RISC-V, where one below the ceiling takes its memory type from the platform PMAs); and the AP
   trampoline page as a 4 KiB RWX identity page, unmapped in Phase 8. BootInfo and boot modules
   are not mapped: after activation the kernel reaches them through the direct map.
6. Activate the root again, which drops any translation cached while stage 2 filled
   entries stage 1 left empty, and record the carve frames stage 2 used
   (mm::init::record_boot_table_carve); the unused tail of the carve stays free memory.
7. The bootloader page table is no longer referenced; its frames are
   recorded in `BootInfo.reclaim_ranges` (boot protocol v7) and minted
   as reclaimable Memory caps into init's CSpace during Phase 7 by
   `cap::mint_reclaim_memory_caps`, alongside the other bootloader
   scratch pages (`BootInfo` page, descriptor arrays, MMIO aperture
   array, reclaim-array page, CPU-id pages, NUMA pages) and the bundle's non-module pages
   (header + entry table + 4 KiB pad, init ELF source body, and any
   inter-module or trailing slack — module bodies are excluded because
   `mint_module_memory_caps` already covers them).
8. The direct-map base is a KASLR secret and is reported only on the serial-only path at
   Phase 1, never via the framebuffer-mirrored console
9. Populate the buddy allocator (mm::init::populate_buddy), the first act of Phase 3 once
   the new tables are active; nothing allocates from Phase 2 until it, and an allocation
   before it halts the kernel:
   a. If boot_info.device_tree is non-zero, read the FDT header through the direct map
      and size the blob from its totalsize. The only bounds are the FDT format's (a u32
      totalsize no smaller than the 40-byte header) and the direct-mapped span; a blob
      outside them halts the boot. Record the extent, rounded outward to pages, for the
      Phase 7 DTB Memory cap.
   b. The buddy allocator is the static mm::FRAME_ALLOCATOR, built at compile time by the
      const BuddyAllocator::new(); orders run from 0 (one 4 KiB page) to the compile-time
      constant `MAX_ORDER` = 11 (2048 pages = 8 MiB). Stream Phase 2's free memory again,
      through the direct map, less the blob and the step-6 carve, and call
      BuddyAllocator::add_region(phys_start, phys_end) for each piece, which writes each
      block's free-list header through the direct map.
   c. Emit: "buddy allocator: N free pages"
```

`MAX_ORDER` and the boot allocations larger than one block are specified in
[memory-internals.md](memory-internals.md) § Buddy Allocator.

The direct-map page sizes, the kernel-half floor, and the KASLR placement of the direct map
are defined in [memory-model.md](../../../docs/memory-model.md) § Virtual Address Space Layout
and § Paging. The bootloader page table retired in step 7 is described in
[page-tables.md](../../boot/docs/page-tables.md), and the scratch pages and bundle layout
reclaimed alongside it in [boot-flow.md](../../boot/docs/boot-flow.md). The step-8 disclosure
rule is recorded in [cross-boundary-disclosure.md](cross-boundary-disclosure.md).

After this phase, the kernel can access any physical frame at `direct_map_base() + phys`.
All kernel pointers derived from physical addresses use this translation.

**Failure mode:** No free piece holding the carve is fatal before the switch:
"FATAL: no free RAM range holds the page-table carve". Running out of table frames
is fatal: "FATAL: boot page-table frames exhausted"; in stage 1 it means a seed too
small for the kernel image, and stage 2 cannot run out, since the carve is an upper bound
(a host test checks the bound against the tables a large direct map allocates). A direct
map that would
overlap the kernel image window halts with
"FATAL: direct map would overlap the kernel image window". A
`boot_info.device_tree` naming no valid FDT blob inside the direct-mapped span halts with
"FATAL: BootInfo.device_tree names no valid FDT blob", after a line giving its
address, the reason, and the span's end.

**Completion criterion:** The kernel is executing with its own page tables active, and
`BuddyAllocator` is populated and reports usable frames.

---

## Phase 4: Typed-Memory Cap Surface

```
1. No kernel heap is set up: the kernel runs no `GlobalAlloc`, and every
   kernel-object body is carved out of a Memory capability by retype
   (`core/kernel/src/cap/retype.rs`) — the SEED reserve for the objects the boot mints from
   Phase 7 on, a caller-supplied capability at each `SYS_CAP_CREATE` or `SYS_CAP_CREATE_THREAD` — or
   placed in a chunk of the body arena of the `CSpace` a memory split or range derive inserts into
   ([capability-internals.md](capability-internals.md) § Body Arena).
   The phase carries no setup cost; the machinery is live once `SEED_MEMORY`
   is installed in Phase 7.
2. Seed the guard-table reserve, one frame per 2 MiB chunk of RAM, from which the kernel-stack
   guard pages split the direct map (`mm::stack_guard::seed`;
   [memory-internals.md](memory-internals.md) § Kernel Stack Guards). Decide whether the kernel
   runs on shadow stacks: on x86-64 when the BSP reports CET shadow stacks and the step-5
   selection of Phase 1 rewrites no return, on riscv64 when every hart has Zicfiss and the
   firmware lets the boot hart turn its shadow stacks on (`shadow_stack::decide`;
   [return-address-integrity.md](return-address-integrity.md)); with them on, every Thread slot
   ends in a shadow-stack page (`thread_slot::set_shadow_stack_pages`)
3. Fix every CPU set's width at the boot's CPU count (`cpu_mask::set_boot_cpu_count`,
   `cpu_count.div_ceil(64)` words), then allocate per-CPU subsystem storage from the buddy
   allocator while it still holds large contiguous blocks (before the Phase-7 user-cap
   drain): the scheduler slabs (per-CPU schedulers, idle TCBs, idle-stack tops plus one idle
   kernel stack per CPU, above a guard page the direct map leaves unmapped and, with shadow
   stacks on, the CPU's shadow-stack pages, written
   and given the shadow-stack encoding ([memory-internals.md](memory-internals.md)
   § Shadow-Stack Pages), watchdog ticks and breadcrumbs), one more such stack for the reaper's
   thread, the PerCpuData, APIC-ID,
   TLB-shootdown request and TLB acknowledgement-set slabs, and on x86-64 the per-AP
   GDT/TSS, IST stacks, and NMI-backtrace storage, on riscv64 each CPU's IMSIC identity
   row, sized from the IMSIC's identity count, halting when the bootloader reported no
   supervisor-level IMSIC or a count outside 63..=2047 (`sched::init_storage`); then the entropy
   subsystem's per-CPU CSPRNGs, central pool, jitter accumulators, and self-test sample slab
   (`entropy::init_storage`); then the per-CPU syscall scratch buffers, 4 KiB each
   (`syscall::scratch::init_storage`); then the SMT topology's per-CPU core-key slots (8 B each)
   and sibling-ring entries (4 B each) (`topology::init_storage`)
4. Check, copy and publish the NUMA topology (`numa::init`), after the per-CPU storage and before
   the frame map table and the Phase-7 drain, which cuts RAM at the topology's range boundaries.
   The block `BootInfo.numa` names is checked as untrusted input: its counts within
   `MAX_NUMA_NODES` and `MAX_NUMA_RANGES`, its arrays in RAM and aligned, every CPU's node and
   every range's node below the node count, the ranges non-empty, page-aligned, ascending and
   non-overlapping with no unjoined adjacent ranges of one node, every node holding a CPU or a
   range, and the distances well-formed (10 on the diagonal, above 10 elsewhere). A block that
   passes is copied into kernel storage (the per-CPU `NUMA_CPU_NODES` slab and zeroed slabs for the
   range table and the distance matrix) and logged as "numa: nodes=N ranges=R
   distances=firmware|default". An all-zero block logs "numa: nodes=1 ranges=0 distances=default";
   a block that fails a check is dropped with "numa: topology dropped, <reason>", and the machine
   is one node. The boot never refuses on a NUMA block
5. Allocate the frame map table: a chunk table with one slot per GiB of the DRAM span,
   and one 1 MiB chunk of per-frame user-mapping counts for each GiB that holds RAM
   (`mm::frame_map::init`; see [memory-internals.md](memory-internals.md) § Frame Map Table)
6. Allocate the `CSpace` registry arena: a chunk table sized from DRAM, and one 1 MiB chunk
   of 65,536 registry entries per 65,536 pages of DRAM (`cap::init_cspace_registry`; see
   [capability-internals.md](capability-internals.md) § CSpace Registry)
7. Copy `BootInfo.cpu_ids` into the APIC-ID slab (`percpu::init_apic_ids`), so Phase 5
   can name the BSP by its hardware id (the riscv64 IMSIC file the APLIC targets)
```

Retype-based kernel object memory, which replaces a kernel heap, is specified in
[memory-internals.md](memory-internals.md) § Kernel Object Memory; the entropy
subsystem's per-CPU state is described in [entropy.md](entropy.md).

**Failure mode:** a failed per-CPU storage, NUMA storage, guard-table reserve, frame map table, or
`CSpace` registry allocation, an idle or SSE stack's guard page the direct map cannot unmap, or a
CPU's shadow-stack page it cannot give the shadow-stack encoding, halts the kernel.

**Completion criterion:** the guard-table reserve, per-CPU storage (each idle and SSE stack's guard
page unmapped), the NUMA topology (published, or dropped to one node), the frame map table, and the
`CSpace` registry are allocated; there is no kernel allocator to activate.

---

## Phase 5: Architecture Hardware Initialisation

Architecture-specific hardware initialization; x86-64 and RISC-V diverge here.

### x86-64

```
1. Enable SMEP and SMAP in CR4 (fatal if CPUID lacks either; both are required and
   already gated in Phase 1), set CR4.UMIP where CPUID reports it, and clear every CR4
   control ring 3 reaches that the kernel does not grant (VME, PVI, TSD, PCE, FSGSBASE, KL,
   PKE, UINTR) and PKS, so ring 3 reads the timestamp counter and no performance counter
   (a thread `SYS_PMU_BIND` granted reads them while it runs on a CPU with a user configuration;
   perfmon.md § The grant), and has no
   virtual interrupts, Key Locker, protection keys or user interrupts (each AP repeats this step in
   interrupts::init_ap)
2. Enable XSAVE (x87 | SSE | AVX in XCR0), set CR0.MP and CR0.NE and clear CR0.EM and
   CR0.AM (x87 errors as #MF, no ring-3 alignment checking); CR0.TS stays clear
3. Construct and install the permanent GDT and the BSP's TSS (the segment descriptors are
   loaded since Phase 1; this fills the TSS descriptor and loads the table again with it):
   - Null descriptor (index 0)
   - Kernel code segment (64-bit, DPL 0)
   - Kernel data segment (DPL 0)
   - User data segment (DPL 3)
   - User code segment (64-bit, DPL 3)
   - TSS descriptor (per CPU)
   - BSP TSS: RSP0 = the current kernel stack pointer; IST1 = double-fault and
     machine-check stack, IST2 = NMI stack (carved from BSS BSP_IST_STACKS)
   Each AP installs its own GDT/TSS from the Phase 4 per-AP storage when it starts in
   Phase 8.
4. Construct and install the IDT:
   - Exception handlers for vectors 0–31 (double fault and machine check on IST1, NMI on
     IST2)
   - APIC timer vector (32) and spurious vector (255)
   - TLB-shootdown (250) and wakeup (251) IPI vectors
   - Device IRQ vectors 33–249, one generated stub each; a vector is assigned to a GSI when
     the GSI is routed (`SYS_IRQ_ROUTE`)
   Then set the user-visible MSR controls (`cpu::set_user_msr_controls`): IA32_TSC_AUX = 0
   where CPUID reports RDTSCP or RDPID, CPUID faulting off where the CPU has it, and
   IA32_U_CET = 0 where it has CET (each AP repeats this in interrupts::init_ap)
5. Switch to x2APIC mode where CPUID advertises it, software-enable the BSP local APIC
   with every LVT masked, and mask every I/O APIC entry; then allocate the kept entry
   of each discovered GSI (`ioapic::init_entry_storage`, 8 B per GSI, one
   zero-filled run of pages through `sched::alloc_zeroed_slab`; its failure is fatal),
   which `ioapic::route` keeps and `ioapic::mask` and `ioapic::unmask` write
6. When Phase 4 decided the kernel runs on shadow stacks, give the handoff stack a shadow
   stack (one buddy page with the shadow-stack encoding) and turn them on
   (`shadow_stack::prepare_boot_cpu`, `shadow_stack::enable`;
   [return-address-integrity.md](return-address-integrity.md)): on x86-64 point
   IA32_PL0_SSP at it and IA32_INTERRUPT_SSP_TABLE_ADDR at the BSP's interrupt SSP table,
   set CR4.CET, then IA32_S_CET.SH_STK_EN, and run `setssbsy`; on riscv64 give the overflow
   stack one too, turn on the SBI firmware feature `SHADOW_STACK`, locked, load `ssp`, and
   write `senvcfg` again with 0. Emit "shadow stacks: on"
7. Configure SYSCALL/SYSRET: set EFER.SCE and clear EFER.LMSLE and EFER.UAIE; write LSTAR,
   STAR, SFMASK (clears IF, TF, DF, AC, NT and IOPL on entry)
8. Configure the preemption timer at a fixed 1 ms period (`timer::init(1_000)`):
   TSC-deadline mode where CPUID advertises it, periodic APIC timer otherwise
9. Enable interrupts (STI)
```

The step-8 timer mode selection is specified in [arch-interface.md](arch-interface.md)
§ `timer`. SMEP and SMAP are required and enabled unconditionally, and SFMASK clears the
user-controlled RFLAGS bits, AC among them, per
[memory-model.md](../../../docs/memory-model.md) § Kernel Isolation — SMEP and SMAP. After
step 5, the BSP's per-CPU install writes its per-CPU pointer to `IA32_GS_BASE` and 0 to
`IA32_KERNEL_GS_BASE`; `swapgs` exchanges the two on every ring-3 entry and exit that runs
kernel code, per [arch-interface.md](arch-interface.md) § `cpu`.

### RISC-V

```
1. Write trap handler address to stvec (direct mode) and clear sscratch
2. Configure sstatus:
   - Clear SIE (interrupts stay disabled until timer::init sets SIE at the end of this phase)
   - Clear SPP (so sret returns to U-mode by default)
   - Clear SUM (no supervisor access to user pages)
   - Set FS and VS Off (a thread's first F/D/V instruction traps and makes its state live)
3. Write sie whole with the timer and external interrupt enables alone (STIE, SEIE), whatever the
   firmware left, and clear a pending software interrupt (SSIP): the kernel's IPIs arrive as
   external interrupts (scheduling-internals.md § IPI Taxonomy), so nothing raises one, and a debug
   build's timer tick asserts that none is pending (each AP does the same in
   interrupts::init_ap)
4. Write scounteren whole with CY alone, whatever the firmware left, so U-mode reads the
   cycle counter and no other (a thread `SYS_PMU_BIND` granted also reads the configured counters
   while it runs on a CPU with a user configuration; perfmon.md § The grant; each AP writes the
   same in interrupts::init_ap)
5. Initialise AIA (`aia::init_bsp`): halt unless every hart advertises Ssaia
   (`HART_CAP_SSAIA`); then admit each supervisor-level APLIC domain the bootloader reported
   (`BootInfo.kernel_mmio.aplics`) whose register window is at least 16 KiB, whose source
   count is in 1..=1023, and whose interrupt ids (`gsi_base + 1..=gsi_base + sources`,
   [abi/boot-protocol/README.md](../../../abi/boot-protocol/README.md) § riscv64 Interrupt Ids)
   are below `ROOT_IRQ_COUNT` and disjoint from an admitted domain's; put each in MSI delivery
   mode with every source disabled and inactive, enable it, and keep it if it reads back MSI
   delivery mode. A domain refused after its window check passed is disabled (`domaincfg` written
   0), so one the firmware left enabled forwards nothing. A refused domain is logged with its id
   range and the check it failed
   (`aia: APLIC domain refused gsi-base=<gsi-base> sources=<sources> check=<check>`), its base on
   the serial port alone, and the domains the bootloader
   could not hand over are counted in a log line; the boot halts when no domain is admitted.
   The BSP's IMSIC file is initialised, and the domains probed, after its per-CPU install
   (below). Then allocate the per-id route words, one per id below the highest an admitted
   domain implements (`aia::init_route_storage`)
6. Arm stimecmp (Sstc) for the initial tick, using the bootloader-discovered
   timebase; halts if Sstc or the timebase was not discovered
7. Enable interrupts (set sstatus.SIE)
```

On both architectures, right after the interrupt-controller step, the BSP allocates the IRQ
routing table from the buddy allocator (`irq::init_table`, one zero-filled run of pages through
`sched::alloc_zeroed_slab`), before any line is routed; its failure is fatal. The table holds one
entry per line the discovered controllers implement (`interrupts::irq_line_count`: the I/O APICs'
GSIs on x86-64, on RISC-V every id through the highest an admitted APLIC domain implements;
`irq::IrqRoute`, 40 B), plus one delivery gate
per boot CPU (`irq::DeliveryGate`, 64 B). A message-signaled target takes no entry: its state is
funded by its minter, and the kernel reserves nothing per target at boot beyond the controllers'
per-CPU slot rows (Phase 4) and the gates.

Right after its per-CPU install, the BSP reports its extended-state save-area size
(`fpu::report_save_area`), which sizes every Thread slot (`sched::thread_slot`) and the
Phase 7 seed reserve: on x86-64 the XSAVE size of the enabled components (CPUID leaf 0xD), on
RISC-V `304 + 32 * vlenb` from the boot hart's `vlenb`, read there rather than at step 2 so
the fatal trap a hart without V takes at the read finds its per-CPU pointer installed. A
`vlenb` of 0, above 8192, or not a power of two halts the boot by name; each AP checks its own
`vlenb` against the boot hart's at bring-up (Phase 8) and halts the boot on a mismatch.

Next the BSP disables, for user mode, the state the kernel does not switch
(`cpu::disable_unswitched_user_state`), after its per-CPU install for the same reason. RISC-V
writes `sstateen0` with no state enabled and halts the boot by name when the write traps (no
Ssstateen, or firmware that left `mstateen0.SE0` clear) or does not read back, then writes
`senvcfg` whole with 0, so user mode has no cache-block operation, pointer masking, landing
pads or shadow stack, and halts the boot by name the same way when that write traps (firmware
that left `mstateen0.ENVCFG` clear, or a hart without `senvcfg`) or does not read back; each AP
does the same at bring-up (Phase 8). x86-64 has no state-enable register:
the XCR0 set of step 2 is the extended state ring 3 reaches, and the XSAVE switch saves all of it
([platform-requirements.md](../../../docs/platform-requirements.md) § riscv64 Classification).

Right after, the BSP describes its performance counters (`perfmon::init_this_cpu`) and logs
`pmu: counters=<n> width=<bits> events=<mask>`, or `pmu: no counters` where it has none
([perfmon.md](perfmon.md) § Per-CPU state). Once its timer runs (after step 8 below), it arms its
hardlockup detector on the kernel counter (`perfmon::arm_this_cpu`), since the x86-64 overflow
period is set at the TSC rate `timer::init` takes, and logs `hardlockup: armed period=<n> cycles`
or `hardlockup: not armed reason=<r>` ([scheduling-internals.md](scheduling-internals.md)
§ Softlockup Watchdog, detector 4).

Then the BSP initialises its own state that needs its per-CPU pointer
(`interrupts::init_bsp_local`). x86-64 turns its machine checks on
(`machine_check::enable_this_cpu`), whose report names the CPU: where CPUID reports the
machine-check banks, it writes all ones to `IA32_MCG_CTL`, where `IA32_MCG_CAP` reports it, and to
each bank's control register, acknowledges each of AMD's scalable banks (`MCA_CONFIG.McaXEnable`),
and logs an error a bank holds from before and clears it; where CPUID reports `#MC`, it sets
`CR4.MCE`. Until then a machine check resets the machine, unless the firmware left the bit set. Each
AP does the same at bring-up, in `interrupts::init_ap` (Phase 8).

RISC-V initialises the BSP's supervisor-level IMSIC file, the one the layout places at the BSP's
hart id (`BootInfo.cpu_ids[0]`, which need not be 0; halts when that id is past the APLIC target's
14-bit hart index or outside the IMSIC layout): its first access to the AIA CSRs (`siselect`,
`sireg`, `stopei`) recovers from a trap and halts the boot by name when the firmware keeps them from
S-mode (`mstateen0.CSRIND` or `mstateen0.IMSIC` clear), then delivery off, threshold 0, every
identity's pending bit cleared and enable bit set, then delivery on. It runs after the per-CPU
install because the trap entry reads the per-CPU stack floor and the recovery reads `current_cpu()`;
nothing needs the file earlier, since interrupts stay disabled until the timer step and no line is
routed or message target minted before Phase 9. Each AP initialises its file the same way in
`interrupts::init_ap` (Phase 8), before it announces itself online, and no hart is sent an IPI
before it has.

Right after the BSP's file, RISC-V probes each admitted APLIC domain (`aia::probe_domains`;
[aia.rs](../src/arch/riscv64/aia.rs) module doc § Probe): it puts one of the domain's sources in
Detached mode (Edge1 where Detached does not read back), targets it at an identity of the BSP's file
other than the IPIs', sets its pending bit through `setipnum`, and waits up to 10 ms for the
identity's bit in the file's `eip` registers, then makes the source inactive and clears the bit. The
kernel cannot read a supervisor-level domain's MSI address configuration, which the M-mode firmware
programs, and the forward proves that it reaches the BSP's file. A domain whose forward does not
arrive is logged as refused (`check=probe`) and implements no id; the boot halts when none is left,
with a `FATAL:` line naming the first refused domain's base and check.

Within the architecture hardware path, after interrupt and per-CPU setup and before the
syscall entry and preemption timer are configured, the BSP checks the boot-gated paging
extensions, then enables hardware address-space tags (x86-64 PCID with INVPCID where present,
RISC-V ASID, whose absence is fatal) and allocates the tag pool, sized to the probed tag
count, and the per-CPU tag-state slab (`PER_CPU_TAG_STATE`), sized to the boot CPU count and
trimmed to `TAG_STATE_BUDGET_BYTES` but never below more tags than CPUs, from the buddy
allocator. Where
PCID/INVPCID is absent (x86-64), or the tags are too few for the CPU count (either
architecture), neither is allocated and context switch keeps the full-flush path; a RISC-V
hart without ASIDs is refused. Both are fixed kernel reserves allocated before the
Phase 7 drain; see
[memory-model.md](../../../docs/memory-model.md) § TLB Management.

After the architecture hardware path, the BSP seeds the entropy pool from the
firmware boot seed in `BootInfo`, the hardware RNG (health-gated where present),
and boot-time jitter, and opens the kernel draw API; with neither a firmware
seed nor a hardware RNG this degrades to jitter only. The BSP reads the seed in
place from the `BootInfo` page (no kernel-side copy is made), then scrubs the
seed, its length, and the two KASLR bases from that page (a Phase-7 reclaim
range). See [entropy.md](entropy.md).

**Failure mode:** Hardware initialisation failures halt with a descriptive
message. The x86-64 required-feature baseline is checked in Phase 1. On RISC-V, Phase 1
gates only the SBI HSM and RFENCE extensions; the boot hart's Vector extension, the ASID-tagged
TLB, Sstc and the timebase, and the Svpbmt/Svinval/Svnapot paging extensions are refused here,
at their initialization sites, and Ssstateen and the firmware's `senvcfg` grant where the BSP
writes `sstateen0` and `senvcfg` (each secondary hart's Vector extension, `vlenb`, Ssstateen,
`senvcfg` grant and ASID-tagged TLB in Phase 8). A boot hart
without V halts through the fatal illegal-instruction trap at its `vlenb` read; the named
message covers a `vlenb` of 0, above 8192, or not a power of two
([platform-requirements.md](../../../docs/platform-requirements.md) § Boot-Time Feature Gate).

**Completion criterion:** Interrupts are enabled, the preemption timer is running,
and the syscall entry mechanism is installed.

---

## Phase 6: Platform Resource Validation

Validates `mmio_apertures` before Phase 7 mints capabilities from it
(`kernel_mmio` was captured into the kernel-local cache in Phase 2), and decides whether the machine
can sleep.

```
1. If mmio_apertures.count == 0: skip aperture validation, proceed with empty set.
2. Verify mmio_apertures.entries is non-null (required when count > 0).
3. Verify the slice falls within boot-provided physical memory:
   - The entire range [entries, entries + count * size_of::<MmioAperture>())
     must be within regions the memory map marks as Usable or Loaded.
4. For each MmioAperture entry:
   - Verify phys_base is page-aligned; skip with warning if not.
   - Verify size > 0 and size is page-aligned; skip with warning if not.
   - Verify phys_base + size does not wrap u64; skip with warning if not.
   - Reject an entry that intersects a memory-map region of type Usable, Loaded,
     AcpiReclaimable, or Persistent: skip it with a warning naming the region. A
     compliant bootloader never emits one (abi/boot-protocol § Contract for a
     compliant bootloader); an Mmio cap over RAM would let its holder map and
     write frames outside Memory-cap accounting.
   - Every other entry is accepted. Nothing is copied: Phase 7 mints from the BootInfo
     list through the same filter (platform::ValidatedApertures), so no aperture count is
     bounded.
5. arch::current::sleep::init, from BootInfo.sleep:
   - x86-64: keep the record when SleepRegisters::check passes it, else drop it whole with a
     warning that names the defect; an absent record logs one line. The check asks for a known
     kind; for each register the kind needs, aligned to its width and inside its space, and a
     memory one outside RAM; and for a FACS aligned to 64 bytes, below the highest RAM address,
     and outside every range Phase 7 mints a capability over (the map's RAM and ACPI regions,
     the apertures, the RSDP's page and the device tree), since the kernel writes the
     address the machine resumes at there. A register in memory must also fit the direct map
     below the kernel image, where Phase 3 mapped it.
   - RISC-V: probe the firmware for SBI System Suspend; the record is not read.
```

**Failure mode:** Null `entries` when `count > 0` halts with
"FATAL: mmio_apertures.entries is null with non-zero count"; an entries slice not
wholly inside Usable/Loaded memory halts with
"FATAL: mmio_apertures slice falls outside Usable/Loaded memory". Individual bad
entries (malformed, or intersecting RAM): emit a warning and skip; each counts as skipped.

**Completion criterion:** The validated aperture view is available to
Phase 7, and `SYS_SYSTEM_SLEEP` has its platform answer.

---

## Phase 7: Capability System

```
0. Write the persistent-store region's header through the direct map
   (mm::pstore::init_header), before its capability exists: zero the whole region when
   BootInfo flags it PSTORE_FRESH or its header's magic or version is not this kernel's
   (syscall_abi::PstoreHeader), and start the boot count at 0; otherwise raise the boot
   count by one. One line reports it: "pstore: 64 KiB region zeroed, fresh", "... zeroed,
   header invalid", or "pstore: 64 KiB region kept, boot count <n>"
1. Seed the kernel page-table pool and reserve init's INIT_STACK_PAGES stack frames from the
   pristine buddy, then reserve init's InitInfo region, sized for this boot
   (`cap::reserve_init_backing`): the buddy counts its coalesced extents without draining
   (`BuddyAllocator::coalesced_extent_count`), and the region holds that count plus two (taking the
   region and returning its buddy block's tail can each split one extent), one descriptor per
   AcpiReclaimable memory-map entry, MMIO aperture, boot module and reclaim range, and
   FIXED_BOOT_DESCRIPTORS more (`cap::init_info_descriptor_bound`), in the fewest pages that hold
   them past the header and a boot-module name table of one entry per module, one contiguous zeroed
   extent. A boot whose bound passes INIT_INFO_DESCRIPTOR_CAPACITY, the 7,482 slots of the
   protocol's INIT_INFO_MAX_PAGES = 64 ceiling past a full name table, halts with "FATAL: boot
   descriptors exceed the InitInfo region ceiling". Then drain the remaining buddy RAM as
   address-sorted, maximal contiguous extents (`BuddyAllocator::drain_coalesced`), seal the buddy,
   and install SEED_MEMORY over the front seed_reserve_bytes() of the largest drained extent
   (`cap::drain_and_install_seed`). The drain cuts each coalesced extent at every NUMA range
   boundary (each range's base and end, `numa::next_boundary`), and the count that sizes the
   region cuts the same way, so no RAM Memory cap init receives spans two nodes. The drain writes
   each extent into a slot of the region's descriptor array, the 32-byte slots past the header and
   the name table, extent i in slot i; more extents than slots halt the boot with "FATAL: drained
   RAM extents exceed the InitInfo descriptor capacity", the one check the in-place mint of step 3a
   relies on. Every capability Phases 7 and 8 mint then has its descriptor written into that array,
   in place, so no copy of it exists, and a boot whose capabilities outnumber the slots halts by
   name in Phase 7 or 8 ("cap:
   boot capabilities exceed the InitInfo descriptor capacity"). Phase 9's capabilities reach init
   through InitInfo header fields instead. seed_reserve_bytes() is the boot footprint, sized with
   the region (about 250 KiB on the 512 MiB QEMU boots): the root CSpace slab, init's address-space
   and thread slabs (the thread slab sized from the boot CPU's save area, so it grows with a wider
   vector length), and one 128-byte body for each descriptor slot and for each Memory capability
   Phase 9 mints (init segments, InitInfo pages, init stack pages), plus alignment slack. Every
   drained extent exposed to userspace (each drained extent, and the seed extent's tail past the
   reserve) is zeroed through the direct map before step 3 mints it: free RAM still holds what
   firmware and the bootloader left there, the bootloader's stack among it, and the buddy's
   free-list headers. The "cap: RAM drained to userspace" line reports the time the zeroing took
2. Boot-retype the root CSpace from SEED_MEMORY (`boot_retype_cspace`, `root_cspace_init_pages()`
   pages: one wrapper page plus a slot-page pool holding at least every capability body the boot
   mints (`boot_body_bound`), ROOT_CSPACE_BOOT_EXTRA_SLOTS = 4 (slot 0 and init's AddressSpace,
   Thread and CSpace caps), and ROOT_CSPACE_INIT_HEADROOM_SLOTS = 1280 slots for init's bootstrap,
   and ROOT_CSPACE_BODY_PAGES = 1 page for the body of init's first memory split, after which
   init funds its own bodies) and register it as CSpace id 0:
   - Slot 0 is permanently null
3. Populate the root CSpace with initial capabilities:
   a. Memory capabilities for the RAM drained from the buddy allocator in step 1: one per
      drained contiguous extent, the seed extent contributing only its tail past
      seed_reserve_bytes(). They are the first capabilities minted, in slot order (the drain's,
      the largest extent promoted to slot 0), with
      nothing between them: each extent is read whole from its slot, and its descriptor is
      written over it, so slot i holds extent i and then descriptor i, and every extent not
      yet read lies in a slot above the one being written
   b. Mmio capabilities (Map | Write rights): on RISC-V, first one over the
      kernel console UART (`BootInfo.kernel_mmio.uart_base`, or the platform
      default when that is zero; the range can also lie inside an aperture), then one per
      validated `BootInfo.mmio_apertures` entry.
      Userspace narrows these into per-device sub-caps and distributes them
      to drivers.
   c. One SchedControl capability spanning the full userspace priority range
      `[1, PRIORITY_MAX]` — holding it (plus its band) authorises creating a thread at a priority
      within that band. Init narrows it by derivation into a baseline band and an
      elevated remainder and delegates derivations per policy (see
      [capability-model.md § SchedControl](../../../docs/capability-model.md))
   d. One root Interrupt range capability (Notify and Mint rights) covering every valid
      IRQ id on the architecture (ROOT_IRQ_COUNT: 32768 on both);
      userspace narrows it to single-IRQ children via SYS_CAP_DERIVE.
   e. Map-only Memory capabilities over firmware tables (not retypable, not
      buddy-backed): one per `AcpiReclaimable` memory-map region (as many
      as the map reports), then the page holding `BootInfo.acpi_rsdp`, then the
      `BootInfo.device_tree` blob. Then, when Phase 2 accepted one, a Memory
      capability over the persistent-store region carrying Map and Write (not
      retypable, not buddy-backed; `InitInfo.pstore_memory_cap`). Every user mapping
      of its frames is write-through, whatever capability maps it
      (`PageFlags::for_frame`).
   f. One root IoPort capability (x86-64 only, Use rights) covering the full
      64K I/O port space, which init subdivides for services that need port
      I/O; or one SbiControl capability (RISC-V only) carrying every
      sanctioned SBI right, for init to forward sanctioned SBI extensions and
      attenuate per-consumer derivations.
   g. One EntropyControl capability carrying Contribute, authorising the holder to
      contribute bytes to the entropy pool through SYS_ENTROPY_CONTRIBUTE; init finds it by
      its `CapDescriptor` (`CapType::EntropyControl`, `aux0 = aux1 = 0`)
   h. One KernelLog capability carrying Read, authorising the holder to read the kernel log
      through SYS_KERNEL_LOG_READ and to bind a notification to it through SYS_KERNEL_LOG_BIND;
      init finds it by its `CapDescriptor` (`CapType::KernelLog`, `aux0 = aux1 = 0`)
   i. One PmuControl capability carrying Configure, authorising the holder to describe,
      configure and bind the user performance counters through SYS_CAP_INFO
      (CAP_INFO_PMU_COUNTERS), SYS_PMU_CONFIGURE and SYS_PMU_BIND; init finds it by its
      `CapDescriptor` (`CapType::PmuControl`, `aux0 = aux1 = 0`)
   j. Memory capabilities for the boot module images, via
      `cap::mint_module_memory_caps` (one per `BootInfo.modules` entry), which
      also writes each module's name entry into the `InitInfo` module-name
      table, which follows the header at `MODULE_NAMES_OFFSET`, in place in
      the region step 1 reserved, and the entry count into the header
   k. (Init's AddressSpace, Thread, and CSpace capabilities and the Memory capabilities
      for its segments, InitInfo pages, and stack pages are added in Phase 9)

   Because step 1 reserves Phase 9's backing before the drain takes the
   remainder, Phase 9 consumes only pages already accounted as kernel-reserved.
4. Mint reclaimable Memory caps from `BootInfo.reclaim_ranges` via
   `cap::mint_reclaim_memory_caps`:
   - One cap per range with `owns_memory = true` and full byte ledger;
     inserted into the root CSpace so the cap reaches init through the
     standard `CapDescriptor` walk in Phase 9.
   - The buddy ledger records each range's pages in `total_pages` via
     `register_owned_range`; the range is never placed on the free
     list. Init donates every reclaim cap to memmgr's pool at reap,
     and the buddy is sealed after handoff, so no reclaim page returns
     to it.
   - The ranges keep their contents here: the kernel reads the `BootInfo` page and
     the reclaim array through Phase 9, and Phase 9 zeroes every recorded range
     before init is enqueued (`cap::scrub_reclaim_ranges`).
5. Record the root CSpace pointer in a global for use in Phase 9
6. Emit: "capability system initialised, N slots populated"
```

The SbiControl rights are defined in
[capability-model.md § SbiControl](../../../docs/capability-model.md#sbicontrol-risc-v-only).
Init's reap-time donation of the reclaim caps is described in
[process-lifecycle.md § Init reap](../../../docs/process-lifecycle.md#init-reap), and the
sealed buddy in
[userspace-memory-model.md § Ownership Boundaries](../../../docs/userspace-memory-model.md#ownership-boundaries).

**Failure mode:** An allocation or insertion failure during CSpace construction halts
through `fatal` with a message naming the failed site (for example "cannot allocate
Mmio capability for aperture"). A run of caps `InitInfo` names as a `base`/`count` range (the
RAM Memory caps, the hardware caps, the ACPI-region Memory caps) whose members do not land in
consecutive slots also halts, naming the run and the first slot out of place (for example
"RAM Memory caps are not in consecutive slots").

**Completion criterion:** Root CSpace exists and contains capabilities for all
boot-provided hardware resources, including the reclaimable Memory caps
covering bootloader scratch pages (`BootInfo` page, descriptor arrays,
MMIO aperture array, aperture-seed buffers, reclaim-array page, CPU-id pages, NUMA pages, transient
page-table frames)
and the bundle's non-module pages (header + entry table + 4 KiB pad,
init ELF source body, inter-module and trailing slack — module bodies
are excluded because `mint_module_memory_caps` already covers them).
The scratch pages and bundle layout are described in
[boot-flow.md](../../boot/docs/boot-flow.md).

---

## Phase 8: Scheduler and SMP Bringup

```
1. Use the per-CPU run queues initialised with the scheduler slab in Phase 4:
   NUM_RUN_QUEUES (13) queues per CPU (one per RT level, one the fair levels share, one
   for the idle level), each an intrusive singly-linked FIFO of TCBs (head/tail, linked
   through run_queue_next)
2. For each CPU (including the BSP):
   a. Use the idle kernel stack pre-allocated at per-CPU storage init
      (Phase 4); read its top from the IDLE_STACK_TOPS slab
   b. Initialise the CPU's idle TCB in place in its slot of the IDLE_TCBS slab (allocated in
      Phase 4):
      - Priority: IDLE_PRIORITY (lowest, reserved; never preempted)
      - Entry: arch::current::context::new_state(idle_thread_entry, stack_top, cpu_id,
        ThreadKind::Idle)
      - Idle thread entry waits in a loop (monitored wait or cpu::halt_until_interrupt(),
        scheduler.md § Idle Thread), checking for pending work before each wait
   c. Register the idle TCB as the CPU scheduler's idle and current thread and as the CPU's
      PerCpuData::current (set_idle, set_current, percpu::init_current_thread)
3. Emit: "scheduler initialised, N CPUs"
3a. Record the boot CPU's core key (`topology::record_this_cpu(0)`) before starting the APs
4. Copy the startup code into the trampoline page (ap_start::init). Then, for each AP listed
   in BootInfo.cpu_ids[1..cpu_count] (ap_start::start):
   a. Patch per-AP startup parameters into the trampoline page (`ap_trampoline::prepare_start`)
   b. Send SIPI (x86-64) / SBI HSM hart_start after a data fence (RISC-V)
   c. Spin until the AP is in the online set (`cpu_online::is_online`, an Acquire load of
      what the AP writes with Release as it enters) before launching the next AP (the Acquire
      load doubles as the barrier guaranteeing the AP has jumped from the trampoline page to its
      kernel-VA entry). The spin is bounded by elapsed time, AP_ONLINE_BUDGET_US per AP.
      Before it enters the set the AP records its core key
      (`topology::record_this_cpu(cpu_id)` in `kernel_entry_ap`), and after it the AP
      flushes its whole TLB (cpu-stop.md § The online set).
4a. Build the sibling rings (`topology::build_sibling_rings`): halts by name when a CPU's key
   is missing or repeated; emits "topology: N core(s), at most M thread(s) per core"
5. Run the entropy power-on self-test across all online CPUs: each CPU captured
   a sample from its generator during bringup, and the BSP now checks per-CPU
   independence and basic sanity, printing PASS/FAIL.
6. Tear down the low-VA identity mapping at the trampoline PA via
   mm::paging::unmap_identity_page (TLB shootdown to all other CPUs).
7. Check that the direct map leaves out the handoff stack's guard page (when Phase 3 found
   one), every idle stack's guard page, and on riscv64 every SSE stack's guard page, and emit
   the guard-table reserve's use
   ("stack guards: N of M guard tables left"; [memory-internals.md](memory-internals.md)
   § Kernel Stack Guards).
```

Each AP describes its own performance counters in `kernel_entry_ap` (`perfmon::init_this_cpu`),
after `cpu::disable_unswitched_user_state` and before its transient-execution controls, and logs
no line. After its timer starts (`timer::init_ap`) it arms its hardlockup detector
(`perfmon::arm_this_cpu`), logging `hardlockup: cpu<k> not armed reason=<r>` only when it does
not arm on a boot whose BSP armed.

The run-queue structure, idle priority, and idle-thread loop are specified in
[scheduler.md](scheduler.md) § Run Queue Structure and § Idle Thread; the step-5
self-test in [entropy.md](entropy.md) § Boot wiring and lifecycle.

The kernel keeps the trampoline page for the starts after a stop ([cpu-stop.md](cpu-stop.md) § The
restart), which map it again while they run, and for the boot CPU's own start at the wake from a
sleep (§ The Boot CPU's Wake there). Its parameter block carries the AP entry point and the
idle-stack VAs, which would reveal the layout, so no capability covers it: it is in no
`BootInfo.reclaim_ranges` entry ([boot-flow.md](../../boot/docs/boot-flow.md) § Step 9: Populate
BootInfo). (Both arches install the identity mapping in Phase 3 — the
trampoline must remain executable at its PA while PC walks the
post-`csrw satp` / post-CR3-write instructions.)

APs depend only on Phase 3–8 state (direct map, per-CPU storage, interrupts, the entropy
pool, scheduler idle threads); they never touch init's address space or any Phase-9
state, so SMP bringup completes within Phase 8.

**Failure mode:** Phase 8 allocates nothing from the buddy: the scheduler slab, the idle TCB slab,
and the idle stacks come from the Phase 4 per-CPU storage, and a failure to allocate them halts in
Phase 4. Step 7 halts on a mapped guard page ("the handoff stack's guard page is mapped", "an idle
stack's guard page is mapped"). A rejected `start_ap` (riscv64, where SBI reports a hart it cannot
start), or a zero `BootInfo.ap_trampoline_page` with more than one CPU listed, is fatal (a system of
one CPU boots without the page, and `SYS_SYSTEM_SLEEP` returns `NotSupported` on it): every CPU
the boot reported is assumed started from Phase 8 on (affinity, the per-CPU tables, scheduler
placement), so a CPU that cannot be started halts the boot with a descriptive message. On x86-64, a
kernel root page table above 4 GiB is fatal before the first SIPI: the AP trampoline loads CR3 with
a 32-bit move. The trampoline also loads `CR4` with paging off, with `PAE` and, when the BSP runs
5-level paging, `LA57`, so every AP walks the kernel root at the BSP's depth. A started CPU that
does not announce itself within `AP_ONLINE_BUDGET_US` (10 s) halts the boot with "FATAL: smp: a
listed CPU did not come online", after a line naming the CPU's index and hardware id, the last
bring-up step the AP recorded (`step=`), and on riscv64 the firmware's state of the hart; on x86-64
that wait is the only signal, since SIPI delivery is unacknowledged and `start_ap` cannot report a
delivery failure. The AP records a step in one word (`ap_step`) as each stage of `kernel_entry_ap`
completes, and the boot CPU clears the word before each start, since APs start one at a time, so a
hart that does not come online stopped in the stage after the last step it recorded. The steps, in
order, each named with the stage that completes it: `not-entered` (it never reached
`kernel_entry_ap`: it is in the firmware or the trampoline), `entered`, `per-cpu` (`gdt::init_ap`,
`percpu::init_ap` and its stack floor), `trap-vector` (`idt::load`), `memory-types`
(`cpu::establish_memory_types`), `interrupt-controller` (`interrupts::init_ap`), `user-state`
(`cpu::disable_unswitched_user_state`), `perfmon` (`perfmon::init_this_cpu`), `mitigations`
(`speculation::apply_mitigations_this_cpu`), `shadow-stack` (`shadow_stack::prepare_ap` and
`enable`, which run only when the boot CPU turned shadow stacks on), `syscall` (`syscall::init`),
`timer` (`timer::init_ap`: its timer runs and its interrupts are enabled), `hardlockup`
(`perfmon::arm_this_cpu`), `tagged-tlb` (`paging::enable_tagged_tlb` and the check of its tag
count), `announce` (it is about to print its online line), and `entropy` (the online line and
`entropy::init_ap`, told apart by whether the line printed); after `entropy` only
`topology::record_this_cpu` and the entry into the online set remain.
`timer::init_ap` waits on nothing, so a hart that stopped in it was in an interrupt it took as it
enabled interrupts, or, on riscv64, halted by its `fatal` path (`timer: init_ap before BSP
timer::init`, a timebase the boot CPU never recorded), which prints its message; and from `timer` on
a hart can stop in an interrupt taken past its last step; a hart the host stopped running stops at
whatever step it had reached. Each record is one relaxed store that nothing waits on. On riscv64 the
line also carries `hart_status=`, the SBI HSM status `hart_get_status` returns for the hart (`0x0`
started, `0x2` start pending: the firmware never handed the hart to S-mode), or `hart_status_err=`
with the SBI error (`ap_trampoline::firmware_start_status`). An AP that provides fewer hardware TLB
tags than the BSP configured halts itself with "AP provides fewer hardware TLB tags than the BSP
configured" before announcing itself, so the BSP's wait then expires the same way. An x86-64 AP that
lacks the CET shadow stacks the BSP turned on halts itself the same way ("AP lacks the CET shadow
stacks the BSP enabled", from `shadow_stack::prepare_ap` in `kernel_entry_ap`, which otherwise turns
them on before the AP's timer), and so does a riscv64 hart whose firmware refuses them ("this hart
cannot run on the shadow stacks the boot hart decided on", from `shadow_stack::enable`). An x86-64
AP that does not enumerate a transient-execution MSR control the BSP selected halts itself the same
way, before it touches the MSR ("CPU lacks the <control> the boot CPU selected", from
`speculation::apply_mitigations_this_cpu` in `kernel_entry_ap`;
[transient-execution.md](transient-execution.md) § Controls). On riscv64 an AP that cannot be an
APLIC MSI target (a firmware hart id past the target's hart index, or outside the reported IMSIC
layout) halts itself the same way at its IMSIC file's initialisation, before announcing itself, as
does an AP whose firmware keeps the AIA CSRs from S-mode ("AIA: siselect, sireg or stopei not
accessible from S-mode", from the same initialisation), an AP whose `vlenb` differs from the boot
hart's ("a secondary hart's vlenb differs from the boot hart's"), one without the Vector extension,
which takes a fatal illegal-instruction trap at its `vlenb` read, one whose `sstateen0` the kernel
cannot write or that does not read back ("sstateen0 not accessible from S-mode, required by RVA23"
or "sstateen0 kept a U-mode state enable set", from `cpu::disable_unswitched_user_state` in
`kernel_entry_ap`), one whose `senvcfg` the kernel cannot write or that does not read back ("senvcfg
not accessible from S-mode, required by RVA23" or "senvcfg kept a U-mode environment enable set",
from the same call), or one without an ASID-tagged TLB ("RISC-V ASID-tagged TLB unsupported", from
`paging::enable_tagged_tlb` in `kernel_entry_ap`). An entropy self-test FAIL (step 5) is printed and
the boot continues; the marker is matched by the `run --runs` fail regex, which turns a QEMU run red
(see [entropy.md](entropy.md) § Testing).

**Completion criterion:** Per-CPU scheduler state and idle threads are
initialised for all CPUs, every AP is in the online set, and the
trampoline identity mapping is torn down.

---

## Phase 9: Init Creation and Scheduler Entry

**Status: Implemented.**

Creates init's AddressSpace and Thread from `BootInfo.init_image` segments, then
calls `sched::enter()`.

```
1. Validate boot_info.init_image:
   a. Verify segment_count > 0
   b. Verify entry_point != 0
   c. PIE rebase (INIT_IMAGE_FLAG_PIE set — the userspace targets link init as a static
      PIE, #39): draw the load bias from the entropy pool
      (process_layout::choose_image_bias; window base if unseeded),
      validate the biased span (validate_image_placement), apply the
      .rela.dyn RELATIVE relocations through the direct map
      (mm/init_reloc.rs; targets must fall in writable segments, anything
      unresolvable is fatal), bias every segment virt_addr and the
      entry point, then seal PT_GNU_RELRO: writable segments covered by
      the relro range flip to Read (splitting at the range end if it
      lands mid-segment). Logged as "init: PIE bias=0x… relocations=N".
2. Create the init address space (`boot_retype_aspace`): carve a slab from
   the SEED Memory cap; page 0 holds the wrapper object and the in-place
   `AddressSpace`, page 1 the zeroed root page table with kernel root
   entries 256–511 (the kernel half in every paging mode) copied from the
   active root so the kernel remains reachable from init's address space,
   and the remaining pages seed the space's page-table pool
3. Map init segments into the init address space:
   a. For each InitSegment in init_image.segments[0..segment_count]:
      - Align virt_addr and phys_addr to page boundaries before mapping
      - Map the page-aligned virtual address to the page-aligned physical frame
      - The in-page offset (virt_addr & 0xFFF) is preserved implicitly: the CPU
        adds it to the physical frame address at translation time
      - Apply permissions from segment.flags (Read → RO, ReadWrite → RW,
        ReadExecute → RX); W^X is enforced (ReadWrite cannot also be executable)
      - Once every segment is mapped, synchronise instruction fetch on every CPU
        (`mm::icache::sync_user_code`; on RISC-V a local `fence.i`, a data fence and
        SBI RFENCE `remote_fence_i`): the bootloader loaded the segments and step 1 relocated
        them through data stores ([memory-internals.md](memory-internals.md)
        § Instruction-Fetch Synchronisation)
   b. Mint the AddressSpace cap (MAP) for init's address space into
      the root CSpace, then a reclaimable Memory cap per init segment
      (page-aligned base and size, full rights, `owns_memory = true`, the
      range added to the buddy ledger by `register_owned_range`) so init can
      donate the frames to memmgr on reap
   c. Write the InitInfo header's other fields in place in front of the CapDescriptor array
      Phases 7 and 8 left in the contiguous region Phase 7 reserved (no copy of the header is
      built on the stack), map every page of the region read-only at the chosen
      InitInfo VA (`choose_init_layout().init_info_va`), mint a reclaimable Memory cap per
      page into the root CSpace, and record the page count in the header's
      `init_info_memory_count`. The framebuffer geometry and the boot device record come from
      `BootInfo` through the direct map: `BootDevice::check` validates `boot_info.boot_device`,
      and the record is copied field for field into `InitInfo.boot_device`; the kernel acts on none
      of it
4. Map init's user stack (inlined in `kernel_entry_post_rebase`):
   a. Take the INIT_STACK_PAGES (4) frames reserved from the buddy in
      Phase 7, before the user-cap drain, one at a time so each phys
      address is captured for the reclaim Memory cap minted alongside it
   b. Zero each frame
   c. Map below the chosen init stack top (`choose_init_layout().init_stack_top`,
      drawn per boot from the init-stack-guard window in `process-layout`;
      deterministic default only if entropy is unavailable) with read/write
      permissions
   d. Mint a reclaimable Memory cap per stack page into the root CSpace
      so init can donate the pages to memmgr on reap
   e. `STACK_GUARD_PAGES` (4) guard pages (unmapped) sit immediately below the stack, so an
      overflow faults, by a frame larger than a page included
      ([docs/build-system.md](../../../docs/build-system.md) § Custom Targets)
5. Create init's TCB:
   a. Retype init's Thread slot from SEED_MEMORY in the layout SYS_CAP_CREATE_THREAD uses
      (`sched::thread_slot`): a guard page, unmapped from the direct map with no shootdown,
      its guard epoch stamped in init's TCB (`mm::stack_guard::hole`), then init's kernel stack
      (KERNEL_STACK_PAGES = 4 pages = 16 KiB), the ThreadObject and TCB page, the
      save area, and with shadow stacks on init's shadow stack, laid out and given the
      shadow-stack encoding by the same `hole` call, which ends stale translations of the page
      as [memory-internals.md](memory-internals.md) § Shadow-Stack Pages states
   b. new_state(entry=init_image.entry_point, stack_top=kstack_top,
      arg=choose_init_layout().init_info_va, kind=ThreadKind::User) stores entry_point in
      saved_state.rip (x86-64) or .ra (RISC-V) and the InitInfo VA as the arg
      forwarded to init's a0/rdi on first entry
   c. Priority: INIT_PRIORITY (30)
   d. Mint the Thread cap (CONTROL) for init's thread into the root CSpace
   e. Mint the CSpace cap (INSERT | DELETE | DERIVE) for the root CSpace into
      itself, then patch both slots into InitInfo. The cap takes over the CSpace's
      creation reference, the kernel's hold on it through boot, so from here the
      root CSpace is an ordinary CSpace held by its capabilities (capability-internals.md
      [§ Initial CSpace Population](capability-internals.md#initial-cspace-population))
   f. cspace: take the root CSpace pointer with `cap::take_root_cspace` (which clears
      ROOT_CSPACE) and store it, with its id and registry epoch, in the init TCB
6. Zero every `BootInfo.reclaim_ranges` entry, late-flagged ones included, through the
   direct map (`cap::scrub_reclaim_ranges`), so no page the bootloader wrote reaches init
   with its contents intact: its transient page tables encode the slid kernel layout. The
   last kernel read of the `BootInfo` page (the framebuffer geometry and the boot device record for
   InitInfo in step 3c) precedes it. Entries are read by value and the pages holding the reclaim
   array are zeroed last. Emit: "reclaim scrub: zeroed N pages over M ranges"
7. Build the reaper's thread and enqueue it on the BSP's run queue
   (`sched::reaper_thread::start`; [scheduling-internals.md](scheduling-internals.md) § Reaper
   Thread), then enqueue the init TCB there at INIT_PRIORITY, which outranks it
8. Call sched::enter() — does not return:
   a. Dequeue the highest-priority ready thread (init), then, with interrupts disabled,
      flush the BSP's whole TLB when init's guard epoch is newer than its record
      (`mm::stack_guard::flush_before_run`, as a switch-in would), and with shadow stacks
      on point IA32_PL0_SSP at init's shadow-stack token, or on riscv64 `ssp` at init's
      shadow stack (`shadow_stack::load_thread_token`), which a switch-in would also set
   b. Build an initial user-mode TrapFrame on init's kernel stack:
      rip/sepc=entry_point, rsp/sp=chosen init stack top, cs=USER_CS, ss=USER_DS,
      rflags=0x202 (IF=1)
   c. x86-64: `first_entry_to_user` composes the CR3 value (init's root, OR'd with its
      claimed PCID when tagging is enabled) and calls switch_and_enter_user(cr3, tf_ptr),
      which switches RSP to init's kernel stack, writes CR3, builds the iretq frame, and
      executes cli; swapgs (user GS base active, per-CPU pointer parked in
      IA32_KERNEL_GS_BASE); iretq
   d. RISC-V: `first_entry_to_user` activates init's address space (`AddressSpace::activate`:
      a satp write, ASID-tagged when tagging is enabled, with a flush only when the per-CPU
      generation check requires one), then calls return_to_user(tf_ptr), which restores
      registers and executes sret
```

The PIE bias window, relocation rules, and init stack placement are defined in
[userspace-memory-model.md](../../../docs/userspace-memory-model.md) § Image Placement and
§ Bootstrap Cross-Boundary VAs; the kernel-half root entries and W^X rule in
[memory-model.md](../../../docs/memory-model.md) § Virtual Address Space Layout and § Paging;
the reap-time donation of the segment, InitInfo, and stack pages in
[process-lifecycle.md § Init reap](../../../docs/process-lifecycle.md#init-reap).

**Implementation notes:**
- CSpace hand-off (step 5f): `sched::enter()` calls `set_running(sched, init_tcb)` so
  `current_tcb()` returns the init TCB during init's syscalls; init's TCB holds the former
  root CSpace (step 5f).
- The x86-64 `switch_and_enter_user` function switches the stack pointer to init's kernel
  stack before writing CR3 and builds the `iretq` frame there. The boot stack was rebased
  onto the direct map in Phase 3 (`rebase_boot_stack`), and init's page tables share that
  mapping through the copied kernel root entries 256–511.
- Init segment frames stay mapped in init's address space; their reclaimable Memory
  caps (step 3b) are donated at reap
  ([process-lifecycle.md § Init reap](../../../docs/process-lifecycle.md#init-reap)).

**Failure mode:** Allocation failure halts with a diagnostic message identifying the
failed step. Invalid init_image (zero segment_count or zero entry_point) halts with
"init image missing or has no entry point". A `reclaim_ranges` count above
`MAX_RECLAIM_RANGES` halts at step 6 with
"reclaim_ranges count exceeds MAX_RECLAIM_RANGES". A guard page below init's kernel
stack the direct map cannot unmap halts with "cannot unmap init's kernel stack guard
page". Init's segment, stack, or
InitInfo-region Memory caps not landing in consecutive slots halts with "init segment
Memory caps are not in consecutive slots" (or the stack's or InitInfo's equivalent). A
`BootInfo.boot_device` that fails `BootDevice::check` prints "bootinfo: boot_device malformed,
<defect>" and halts with "FATAL: malformed BootInfo.boot_device".

**Completion criterion:** Init is executing in user mode (ring-3 / U-mode).

---

## Fatal Boot Failure Handling

At any phase, if the kernel cannot continue:

```rust
pub(crate) fn fatal(msg: &str) -> !
{
    kprintln_direct!("FATAL: {}", msg);
    arch::current::cpu::halt_loop();
}
```

`halt_loop` disables interrupts and halts the calling CPU permanently (`hlt` on x86-64,
`wfi` on RISC-V).

A `fatal()` on the BSP after Phase 9 also ends the BSP-hosted watchdog detectors (all-idle
softlockup, owed-wake, AP silence), which run only on the BSP, and the expiry of the BSP's own sleep
list and carry queue, so no park still listed there or held in that queue times out, the queue
holding parks other CPUs popped too; another CPU whose tick takes a lock the BSP held stops its own
expiries and retries with it. On a multi-CPU system an AP's BSP-heartbeat check
(`bsp_stall_check`) then reports the halted BSP as a stalled heartbeat once its grace window
elapses, unless a TLB shootdown is pending: the check defers to one, and a shootdown naming the
halted BSP ends in the IPI watchdog's `fatal` instead (described below) (see
[thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md#sleep-list-invariants) § Sleep List
Invariants and [scheduling-internals.md](scheduling-internals.md#softlockup-watchdog) § Softlockup
Watchdog).

Secondary CPU failures after Phase 9 (user-mode entry) are handled by `fatal()` on
that CPU only; the BSP and other CPUs continue until one needs the halted CPU: it acks no
further IPI, so the next TLB shootdown that names it ends in the IPI watchdog's `fatal` (see
[scheduling-internals.md](scheduling-internals.md#ipi-watchdog-ladder) § IPI Watchdog Ladder).
A teardown of the thread it interrupted does not complete, and a `SYS_ASPACE_HOLD` of its address
space does not return (see
[thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md#dealloc_objectthread-drain-protocol)
§ `dealloc_object(Thread)` Drain Protocol, invariant 3, and
[§ Address-Space Hold](thread-lifecycle-and-sleep.md#address-space-hold)).
The expiry of the halted CPU's own sleep list and carry queue ends with it, as for the BSP above.

---

## Initialization Summary

| Phase | Key Action | Failure |
|---|---|---|
| 0 | Validate BootInfo version | Silent halt |
| 1 | Early console; platform feature gate | Halt: missing required baseline feature (no console is non-fatal) |
| 2 | Free physical ranges from memory map | Halt: no usable RAM |
| 3 | Kernel page tables + direct map; buddy allocator populated | Halt: no free range holds the page-table carve; table frames exhausted; direct map would overlap the kernel image window; BootInfo.device_tree names no valid FDT blob |
| 4 | Typed-memory cap surface; guard-table reserve; per-CPU storage; frame map table; `CSpace` registry | Halt: guard-table reserve, per-CPU storage, frame map table, or `CSpace` registry allocation failed; an idle or SSE stack's guard page not unmapped; a CPU's shadow-stack page not converted |
| 5 | CPU hardware (IDT/GDT/TSS/stvec); shadow stacks where present; seed entropy pool | Halt: hardware initialisation failure |
| 6 | Platform resource validation | Halt: null entries with non-zero count, or entries slice outside Usable/Loaded memory; malformed or RAM-intersecting entries skipped |
| 7 | Capability system + root CSpace | Halt: OOM; boot descriptors exceed the InitInfo region ceiling; drained RAM extents or boot capabilities exceed the InitInfo descriptor capacity |
| 8 | Scheduler + idle threads, SMP bringup, entropy self-test | Halt: rejected start_ap (riscv64); kernel root page table above 4 GiB (x86-64); zero ap_trampoline_page with more than one CPU listed; a started CPU that does not announce itself within `AP_ONLINE_BUDGET_US`, including an AP that halts itself (too few TLB tags; an x86-64 AP without the CET shadow stacks the BSP enabled; a riscv64 hart id no APLIC MSI can target; a riscv64 `vlenb` other than the boot hart's, no Vector extension, no writable `sstateen0` or `senvcfg`, AIA CSRs kept from S-mode, or no ASID-tagged TLB); a mapped handoff or idle stack guard page; an entropy self-test FAIL is printed and the boot continues |
| 9 | Init creation, reclaim-range scrub, scheduler entry (user mode) | Halt: invalid InitImage, OOM, init's kernel stack guard page not unmapped, a reclaim_ranges count above MAX_RECLAIM_RANGES, or a malformed BootInfo.boot_device |

---

## Summarized By

[abi/boot-protocol/README.md](../../../abi/boot-protocol/README.md),
[core/boot/README.md](../../boot/README.md), [Boot Flow](../../boot/docs/boot-flow.md),
[ELF Loading](../../boot/docs/elf-loading.md),
[Firmware Parsing](../../boot/docs/firmware-parsing.md),
[Kernel Handoff Contract](../../boot/docs/kernel-handoff.md),
[Memory Map Translation](../../boot/docs/memory-map.md),
[Page Tables](../../boot/docs/page-tables.md), [core/kernel/README.md](../README.md),
[Capability Subsystem Internals](capability-internals.md),
[Stopping and Restarting a CPU](cpu-stop.md),
[Kernel Cross-Boundary Disclosure Inventory](cross-boundary-disclosure.md),
[Kernel Entropy Subsystem](entropy.md), [Memory Subsystem Internals](memory-internals.md),
[SMP Scheduling and Locking Invariants](scheduling-internals.md),
[System Bootstrap](../../../docs/bootstrap.md),
[Capability Model](../../../docs/capability-model.md),
[Device Management](../../../docs/device-management.md),
[Memory Model](../../../docs/memory-model.md),
[Userspace Memory Model](../../../docs/userspace-memory-model.md),
[init Bootstrap Stages](../../../services/init/docs/bootstrap.md),
[shared/elf/README.md](../../../shared/elf/README.md)
