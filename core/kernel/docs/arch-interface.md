# Architecture Abstraction Layer

How architecture-specific kernel behaviour is isolated under `arch/<target>/` and reached
by architecture-neutral code through a single module-boundary dispatch surface.

---

All architecture-specific behaviour in the Seraph kernel lives under `core/kernel/src/arch/`.
Architecture-neutral code reaches it through the `arch::current` module alias — calling
`arch::current::<module>::<function>`. `arch/mod.rs` selects the active architecture's
module as `current` via `#[cfg(target_arch)]`.

The dispatch surface is **free functions and concrete types grouped into per-concern
submodules**, not cross-architecture traits.
[coding-standards.md](../../../docs/coding-standards.md) §C permits this — the arch-dispatch
surface may be "traits, type aliases, or re-exports", and a module boundary that re-exports
per-architecture free functions satisfies the rule — and requires architecture-neutral code
to route arch divergence through the surface rather than `#[cfg(target_arch)]` blocks. There
are no `trait` definitions or hand-written trait `impl`s under `arch/` (only `#[derive]`d
standard traits); inherent `impl` blocks on concrete types (`SavedState`, `TrapFrame`, …) are
normal.

Every function in the dispatch surface MUST be defined on every supported architecture
([coding-standards.md](../../../docs/coding-standards.md) §C). The per-architecture build
checks completeness for every surface item that architecture-neutral code calls: if one is
missing on the target being compiled, its `arch::current::…` call fails to resolve and the
build breaks. Items with no neutral caller are not checked this way: `interrupts::disable`,
`timer::delay_us`, `paging::user_fault_is_spurious`, and `TrapFrame::set_ipc_return_with_badge`.
Of these, `timer::delay_us` and `paging::user_fault_is_spurious` are called only by
arch-internal code; the rest have no caller. The recovery of a fault inside `cpu::copy_user` is
arch-internal and not on the surface: x86-64 ends the copy in place (`cpu::in_user_copy`), and
riscv64 resumes at a fixup (`cpu::user_copy_fixup`, or `cpu::user_copy_refused_fixup` for an
access the bus refused).

---

## Module Structure

```
core/kernel/src/arch/
├── mod.rs          # The only #[cfg(target_arch)] site; aliases the active arch as `current`;
│                   # defines the shared `ThreadKind`
├── nospec.rs       # Arch-neutral speculation-safe bounds over `current::speculation`
├── x86_64/
│   ├── mod.rs      # Module declarations and arch constants (ARCH_NAME, …)
│   ├── paging.rs   ├── context.rs  ├── interrupts.rs ├── timer.rs
│   ├── syscall.rs  ├── cpu.rs      ├── console.rs    ├── trap_frame.rs
│   ├── gdt.rs      ├── idt.rs      ├── ioapic.rs     ├── fpu.rs
│   ├── platform.rs ├── ap_trampoline.rs ├── entropy.rs ├── speculation.rs
│   ├── pmu.rs      ├── shadow_stack.rs └── sleep.rs
└── riscv64/
    ├── mod.rs      ├── aia.rs      # APLIC (MSI mode) and IMSIC
    ├── aia_encoding.rs # AIA register-map arithmetic; no arch-module deps
    ├── paging.rs   ├── context.rs  ├── interrupts.rs ├── timer.rs
    ├── syscall.rs  ├── cpu.rs      ├── console.rs    ├── trap_frame.rs
    ├── gdt.rs      ├── idt.rs      ├── sbi.rs        ├── fpu.rs
    ├── platform.rs ├── ap_trampoline.rs ├── entropy.rs ├── speculation.rs
    ├── shadow_stack.rs ├── pmu.rs     ├── sleep.rs
    ├── sse.rs      # SBI SSE: hardlockup delivery
    └── encoding.rs # F/D/V, page/tick math, PTE permissions; no arch-module deps
```

`arch/mod.rs` performs the conditional compilation, and also defines the one type it holds
itself, `ThreadKind`, which both architectures' `context::new_state` take (see § `context`):

```rust
#[cfg(target_arch = "x86_64")]
#[path = "x86_64/mod.rs"]
pub mod current;

#[cfg(target_arch = "riscv64")]
#[path = "riscv64/mod.rs"]
pub mod current;
```

Each architecture's tests run with its module as `current`: `cargo xtask test` runs the host
tests on the host and again built for riscv64 under QEMU's user-mode emulator
([xtask/README.md](../../../xtask/README.md) § `cargo xtask test`). The bounded proofs run on the
host only, so `arch/mod.rs` also includes `riscv64/encoding.rs` as `riscv64_encoding` under
`cfg(kani)` on any other architecture, which puts that module's proofs in the host's run
([docs/testing.md](../../../docs/testing.md#bounded-verification) § Bounded verification).

The sections below document the **cross-architecture contract surface** — the functions,
types, and module-level constants architecture-neutral code depends on, plus the items every
architecture defines without a neutral caller (listed above). Some submodules are mostly
arch-private support code (`gdt`, `idt`, `ioapic`/`sbi`, `fpu`, `platform`, `ap_trampoline`)
whose internals are not part of the contract; the items neutral code calls from them are
listed, with their signatures, in § Module-level constants and free functions.

Addresses cross this boundary as raw `u64`. Page-permission, page-table-rewrite, and
fault-access types (`PageFlags`, `MapOutcome`, `PagingError`, `UserAccess`) are
architecture-neutral and defined in `mm::paging`; the per-architecture code maps them to and
from hardware bits.

---

## `paging` — `arch::current::paging`

Manages hardware page tables. A page table is referenced by its physical root frame
(`root_phys`) and a direct-map virtual alias (`root_virt`) — not an owned table object;
intermediate frames come from the kernel page-table pool on the kernel-direct path and
from the address-space object's own pool on the pooled path, and only the latter takes
them back, through a reclaiming unmap ([memory-internals.md](memory-internals.md) § Page Table
Node Ownership). The direct-map placement and kernel-half floor the functions below publish
are specified in [memory-model.md](../../../docs/memory-model.md) § Virtual Address Space
Layout.

```rust
/// Install `root_phys` as the active page table for the current CPU with a full
/// TLB flush: x86-64 writes CR3 with PCID 0 (flushing PCID 0's entries); RISC-V
/// writes `satp` with ASID 0 and executes `sfence.vma`. It installs the kernel
/// page table during boot setup, before tagging exists. On the
/// `AddressSpace::activate` path it is the untagged fallback, used when hardware
/// tagging is disabled (and on an unreachable defensive branch should
/// `tag_allocator::claim` return tag 0); the tagged context-switch path uses
/// `activate_tagged` (below). See docs/memory-model.md.
///
/// # Safety
/// `root_phys` must be a valid page-table root mapping current code, stack, and
/// the direct map.
pub unsafe fn activate(root_phys: u64);

/// Write the page-table root without an explicit flush (idle / kernel
/// transitions, where the outgoing space's stale user entries are harmless).
/// RISC-V writes `satp` (ASID 0) without `sfence.vma`. On x86-64 this loads the
/// kernel root under PCID 0 with CR3 bit 63 (no invalidation) when `CR4.PCIDE`
/// is set; without PCID a CR3 write necessarily flushes, so it degrades to
/// `activate`.
pub unsafe fn write_satp_no_fence(root_phys: u64);

/// Read the active page-table root physical address (CR3 on x86-64 with the low
/// bits masked; `satp` PPN on RISC-V).
pub unsafe fn read_root_phys() -> u64;

/// Publish the active paging mode and the KASLR-chosen direct-map base at
/// kernel entry, before any consumer of the VA layout runs, from the validated
/// `BootInfo`. RISC-V decodes `satp.MODE` (the bootloader hands over a running
/// translation regime under the negotiated Sv39/Sv48/Sv57 mode); x86-64 reads
/// `CR4.LA57` (the bootloader hands over 4-level paging, or 5-level when CPUID
/// reports LA57). Halts the CPU on a base outside the active mode's kernel half
/// or not 1 GiB-aligned.
pub fn init_paging_mode(info: &boot_protocol::BootInfo);

/// Base virtual address of the direct physical map: the KASLR-chosen base from
/// `BootInfo` — a 1 GiB-aligned base at or above the kernel-half floor
/// (0xFFFF800000000000 at x86-64 4-level and Sv48, 0xFF00000000000000 at
/// x86-64 5-level and Sv57; see docs/memory-model.md § Virtual Address Space
/// Layout), published by `init_paging_mode`. A runtime
/// `AtomicU64` on both arches (a single relaxed load); wrapped by
/// `mm::paging::direct_map_base()` for architecture-neutral consumers.
pub fn direct_map_base() -> u64;

/// Exclusive upper bound of user-accessible virtual addresses: on x86-64 the
/// boot depth's canonical lower half less its top page (`(1 << 47) - 4096`, or
/// `(1 << 56) - 4096` under `CR4.LA57`), the page kept unmappable so every
/// hardware-saved ring-3 return RIP is canonical; the active mode's half
/// boundary on RISC-V. Wrapped by `mm::user_va_top()` — the
/// single kernel-wide user-VA gate.
pub fn user_va_top() -> u64;

/// Map `phys` at `virt` in the user region of the address space rooted at
/// `root_virt`, recording `grant` in two software bits of the leaf
/// (memory-internals.md § Leaf Grant). Returns how the rewrite changed any
/// prior mapping (`MapOutcome`), which the caller uses to decide whether a
/// remote TLB shootdown is required. The caller must invalidate the local TLB
/// for `virt`.
pub unsafe fn map_user_page(
    root_virt: u64,
    virt: u64,
    phys: u64,
    flags: PageFlags,
    grant: LeafGrant,
) -> Result<MapOutcome, ()>;

/// As `map_user_page`, but draws intermediate page-table frames from the
/// address-space object's own pool rather than the kernel page-table pool. A
/// map over a page of a large leaf demotes the large leaf first
/// (memory-internals.md § Large Leaves).
pub unsafe fn map_user_page_pooled(
    root_virt: u64,
    virt: u64,
    phys: u64,
    flags: PageFlags,
    grant: LeafGrant,
    aso: &AddressSpaceObject,
) -> Result<MapOutcome, ()>;

/// Pages one `map_user_group_pooled` call maps: 16 on RISC-V, one Svnapot
/// 64 KiB group; 1 on x86-64, which has no group and never takes that path.
pub const USER_MAP_GROUP_PAGES: usize;

/// As `map_user_page_pooled` for the `USER_MAP_GROUP_PAGES` pages from
/// `virt` to the contiguous frames from `phys`, both aligned to the group,
/// written as one group under the `pt_lock` the caller holds: `true` once
/// every page is mapped, `false` with no leaf written when a page of the
/// window is already mapped or no page-table frame is left
/// (memory-internals.md § NAPOT Contiguity (RISC-V)). x86-64 returns `false`.
pub unsafe fn map_user_group_pooled(
    root_virt: u64,
    virt: u64,
    phys: u64,
    flags: PageFlags,
    grant: LeafGrant,
    aso: &AddressSpaceObject,
) -> bool;

/// Change permissions on an existing user mapping without changing the frame,
/// the mapping's memory type, or its grant; `PagingError::NotGranted`, with
/// the leaf unchanged, when `flags` asks for write or execute the grant lacks.
/// A protect of a page of a large leaf to the rights it holds sets the leaf's
/// A and keeps it whole; any other demotes it first, from `aso`'s demotion
/// stack (memory-internals.md § Large Leaves). The `bool` beside the outcome
/// is `true` only for a 4 KiB leaf of a pooled leaf table whose first and last
/// entries are present and whose frame is congruent with `virt` modulo 2 MiB,
/// the windows `SYS_MEM_PROTECT` then checks for promotion; `false` for a page
/// of a large leaf.
pub unsafe fn protect_user_page(
    root_virt: u64,
    virt: u64,
    flags: PageFlags,
    aso: &AddressSpaceObject,
) -> Result<(MapOutcome, bool), PagingError>;

/// Remove the user mapping for `virt`, demoting a large leaf that maps it
/// first, and invalidate the local-CPU TLB entry for it (`flush_page`); the
/// caller performs any remote shootdown.
pub unsafe fn unmap_user_page(root_virt: u64, virt: u64, aso: &AddressSpaceObject);

/// Make the 2 MiB window at `window` one large leaf when its 512 leaves are
/// one translation and its leaf table came from the space's pool, returning
/// the replaced table's frame; `None`, changing nothing, otherwise. One store
/// replaces the table pointer, so every page stays mapped. The caller holds
/// `pt_lock` with preemption disabled, then invalidates the space on every
/// CPU that runs it and calls `finish_user_promotion` under the same hold
/// (memory-internals.md § Large Leaves).
pub unsafe fn promote_user_window(root_virt: u64, window: u64) -> Option<u64>;

/// Close a promotion after that invalidation: fold the A and D the processor
/// set in the replaced table into the large leaf, and push the table onto
/// `aso`'s demotion stack.
pub unsafe fn finish_user_promotion(
    root_virt: u64,
    window: u64,
    old_table: u64,
    aso: &AddressSpaceObject,
);

/// Clear every leaf in `[virt_base, virt_base + page_count * 4 KiB)` and,
/// with `EmptyTables::Reclaim`, free each intermediate table the span leaves
/// empty back to `aso`'s pool — only a table whose parent entry carries the
/// pooled-table bit the pooled map path set when it installed the table
/// (core/kernel/docs/memory-internals.md § Page Table Node Ownership); with
/// `EmptyTables::Keep` every table stays. Returns the number of tables freed,
/// and passes the frame of each present leaf it clears to `on_leaf`, in VA
/// order. With `EmptyTables::Reclaim`, a large leaf the span covers whole
/// passes its 512 frames and frees its demotion-stack frame to the pool; one
/// the span cuts, and every one under `EmptyTables::Keep`, is demoted first,
/// so under `Keep` its leaf table stays.
/// The caller holds the address space's `pt_lock` and performs the shootdown.
pub unsafe fn unmap_user_region_pooled(
    root_virt: u64,
    virt_base: u64,
    page_count: usize,
    aso: &AddressSpaceObject,
    tables: EmptyTables,
    on_leaf: &mut impl FnMut(u64),
) -> usize;

/// Pass the frame of every present 4 KiB leaf in the user half of the page
/// table rooted at `root_virt`, and each of the 512 frames of a large leaf, to
/// `on_leaf`, changing nothing, and run
/// `on_table` before each table's entries are read, the root's included;
/// drives the frame-map release of an address space's teardown, which opens
/// an interrupt window in `on_table`
/// (core/kernel/docs/memory-internals.md § Frame Map Table).
pub unsafe fn for_each_user_leaf(
    root_virt: u64,
    on_table: &mut impl FnMut(),
    on_leaf: &mut impl FnMut(u64),
);

/// Pass the VA of each present 4 KiB leaf in `[virt_base, virt_base +
/// page_count * 4 KiB)` whose accessed bit is set to `on_accessed`, in VA
/// order, changing nothing; the read half of `SYS_ASPACE_HARVEST`
/// (core/kernel/docs/memory-internals.md § Accessed Bits). On RISC-V a NAPOT
/// member reads accessed when any member of its group has A set, and on both
/// each page of a large leaf when the large leaf has A set. The caller holds
/// the address space's `pt_lock`.
pub unsafe fn read_user_accessed(
    root_virt: u64,
    virt_base: u64,
    page_count: usize,
    on_accessed: &mut impl FnMut(u64),
);

/// Clear the accessed bit of each present 4 KiB leaf in the span whose VA
/// `reported` names, with an atomic update of the leaf word, and flush no TLB
/// entry. RISC-V clears a NAPOT member in place, without demoting its group.
/// A large leaf is cleared only when the span covers its window and
/// `reported` names every page of it; with `split`, one with A set and a
/// reported page is demoted instead and its reported pages cleared, and the
/// function returns `true`, so the caller invalidates the space on every CPU
/// that runs it. The caller holds `pt_lock`.
pub unsafe fn clear_user_accessed(
    root_virt: u64,
    virt_base: u64,
    page_count: usize,
    reported: &impl Fn(u64) -> bool,
    split: Option<&AddressSpaceObject>,
) -> bool;

/// Pass each present 4 KiB user leaf of `[start, hi)` (on RISC-V, each Svnapot
/// group member, and each page of a large leaf, as its own page) to `on_leaf`
/// in VA order, as its VA, its frame and its raw bits, examining at most
/// `budget` table entries at any level, each page of a large leaf counting as
/// one entry, as the 4 KiB leaf it stands for would, and stop at the first
/// leaf `on_leaf` does not take. Returns the first VA not finished: that
/// leaf's, the start of the span of the entry the budget stopped before (the
/// page, for a page of a large leaf), or `hi`. Drives `SYS_THREAD_LIST_PAGES`
/// (`AddressSpace::list_pages`). The caller holds the address space's
/// `pt_lock`.
pub unsafe fn scan_user_leaves(
    root_virt: u64,
    start: u64,
    hi: u64,
    budget: usize,
    on_leaf: &mut impl FnMut(u64, u64, u64) -> bool,
) -> u64;

/// Walk the user tables and return `(phys, flags_word)` mapped at `virt`, or
/// None if unmapped. A page of a user large leaf translates to its frame in the
/// window, with the bits of the 4 KiB leaf the large leaf stands for; both
/// architectures return None at any other leaf above the last level rather than
/// read its frame as a table. RISC-V decodes Svnapot 64 KiB group members
/// internally, so `phys` is always the exact per-page frame; the raw flags word
/// may carry the N bit.
pub unsafe fn translate_user_page(root_virt: u64, virt: u64) -> Option<(u64, u64)>;

/// Invalidate the local-CPU TLB entry for a single virtual address
/// (x86-64 `invlpg`; RISC-V `sfence.vma virt`).
pub unsafe fn flush_page(virt: u64);

/// Invalidate the current CPU's TLB for the loaded address space (x86-64 CR3
/// reload: the loaded PCID's non-global entries when `CR4.PCIDE` is set, all
/// non-global entries otherwise; RISC-V `sfence.vma zero, zero`: every entry
/// for every ASID, global ones included).
pub unsafe fn flush_tlb_all();

/// Whether the per-VA invalidations (`flush_page`, `inval_page`) also drop the
/// cached paging-structure entries that name a freed intermediate table
/// (x86-64 `true`: `invlpg`; RISC-V `false`: a VA-form fence is only required to
/// invalidate leaf entries). Region teardown that frees tables uses the full
/// flush where this is `false`.
pub const VA_INVAL_DROPS_TABLE_CACHES: bool;

/// Install `root_phys` as the active page table under hardware address-space
/// tag `tag` (x86-64 PCID / RISC-V ASID) **without** flushing the TLB, so the
/// outgoing space's cached translations survive (x86-64 sets CR3 bit 63 with
/// `CR4.PCIDE`; RISC-V writes `satp` with the ASID and no `sfence.vma`). Only
/// valid when tagging is enabled; the caller performs any required tag
/// invalidation (the generation check in `AddressSpace::activate`).
pub unsafe fn activate_tagged(root_phys: u64, tag: u16);

/// Invalidate the current-CPU TLB entry for `virt` tagged with `tag`,
/// independent of the tag currently loaded (x86-64 INVPCID type 0;
/// RISC-V `sfence.vma virt, asid`).
pub unsafe fn flush_page_tagged(virt: u64, tag: u16);

/// Invalidate all current-CPU entries tagged with `tag` (x86-64 INVPCID type 1;
/// RISC-V `sfence.vma zero, asid`). Used when a tag is reassigned or a
/// switched-away space accrued unmaps.
pub unsafe fn flush_tag(tag: u16);

/// Open a batched-invalidation window (RISC-V `sfence.w.inval`; x86-64 no-op).
/// The single-VA primitives above intentionally remain plain `sfence.vma` —
/// a bracket only pays for itself across multiple addresses.
pub unsafe fn inval_batch_begin();

/// Invalidate `virt` inside an open window (RISC-V `sinval.vma virt, zero`:
/// every ASID; x86-64 `invlpg`: the loaded PCID and global entries).
pub unsafe fn inval_page(virt: u64);

/// Invalidate `virt` within `tag` inside an open window (RISC-V
/// `sinval.vma virt, asid`; x86-64 INVPCID type 0).
pub unsafe fn inval_page_tagged(virt: u64, tag: u16);

/// Close the window (RISC-V `sfence.inval.ir`; x86-64 no-op). The queued
/// invalidations are architecturally complete when this returns.
pub unsafe fn inval_batch_end();

/// Per-CPU enable of tagged TLBs; returns the number of hardware tags available.
/// x86-64 sets `CR4.PCIDE` and returns 4096, or `0` where PCID/INVPCID are absent
/// (the kernel keeps a full-flush fallback). RISC-V
/// probes the `satp` ASID width and returns `1 << width`; a hart with no ASID
/// support is refused, since tagged TLBs are gated as required on RISC-V.
/// Called on the BSP (whose return seeds the tag pool) and on
/// every AP (which must set its own `CR4.PCIDE` before any tagged CR3 load).
pub unsafe fn enable_tagged_tlb() -> usize;

/// BSP-only boot gate for paging extensions the kernel uses unconditionally.
/// RISC-V refuses to boot unless the bootloader confirmed Svpbmt, Svinval, and
/// Svnapot on every enabled hart (`KernelMmio::hart_caps`); x86-64 provides a
/// no-op (its paging baseline is asserted by
/// `cpu::verify_baseline` and `enable_nx`). Runs after `crate::platform::capture_kernel_mmio`,
/// before the first userspace mapping or TLB shootdown.
pub unsafe fn verify_paging_extensions();

/// Classify a user page fault as spurious (the live PTE already permits
/// `access`, the faulting load, store, or fetch — a stale entry the handler
/// resolves by retrying) versus a real fault. On RISC-V a permitting leaf that
/// lacks the A bit, or the D bit on a store, is spurious too: the walk sets the
/// bits with a compare-and-swap before the retry (Svade;
/// core/kernel/docs/memory-internals.md § Accessed Bits).
/// Only a user-accessible leaf can make a fault spurious, so a kernel-half `va`
/// never is (x86-64 refuses one before walking). Called only by each
/// architecture's own page-fault handler, for a user-mode fault and for a
/// fault inside `cpu::copy_user`, not by neutral code.
pub unsafe fn user_fault_is_spurious(va: u64, access: UserAccess) -> bool;

/// The `FAULT_ACCESS_PRESENT` bit of the fault message the syscall dispatcher
/// builds for a restartable syscall's user-copy fault at `va`
/// (`syscall::deliver_copy_fault`): on x86-64, whether the caller's live
/// tables map `va`, as `#PF`'s P bit reports a user-mode fault; on RISC-V
/// always false, as for every RISC-V fault message.
pub unsafe fn copy_fault_present(va: u64) -> bool;

/// Rebase the boot stack from its identity mapping into the direct map during
/// early paging setup, by adding `direct_map_base` to the stack pointer
/// (x86-64 `add rsp`; RISC-V `add sp, sp`). Both architectures rebase; only
/// the host-test build stubs it out.
pub unsafe fn rebase_boot_stack(direct_map_base: u64);

/// Map a 4 KiB page / a large page in a table rooted at `root_va`, drawing
/// intermediate frames from `pool` (boot page-table construction).
pub fn map_page(
    root_va: u64,
    virt: u64,
    phys: u64,
    flags: PageFlags,
    pool: &mut PoolState,
) -> Result<(), PagingError>;
pub fn map_large_page(
    root_va: u64,
    virt: u64,
    phys: u64,
    flags: PageFlags,
    pool: &mut PoolState,
) -> Result<(), PagingError>;

/// Enable no-execute (x86-64 sets `IA32_EFER.NXE`; no-op on RISC-V, where the
/// PTE X bit always applies).
pub unsafe fn enable_nx();

/// Read the current stack pointer (`rsp` / `sp`) before page-table activation.
pub fn read_stack_pointer() -> u64;

/// Clear the kernel identity-map leaf for `pa` and shoot it down on every CPU.
pub unsafe fn unmap_identity_page(pa: u64);

/// The kernel's paging entries, as `mm::direct_map` edits them: the holes below
/// the kernel stacks and the shadow-stack pages of the direct map
/// (memory-internals.md § Kernel Stack Guards). The trait gives the index an
/// address selects at a level, what an entry above the lowest level is
/// (absent, a large leaf, or a table), the entry that names a table, the
/// 4 KiB leaf the direct map maps a RAM page with, and the address a table
/// frame is reached at.
pub struct KernelEntries;
impl EntryFormat for KernelEntries { /* ... */ }

/// Level of the root table, 0 being the leaf tables.
pub fn root_level() -> usize;

/// Whether a CPU may cache a not-present entry, so that a page made present
/// again can fault on a CPU that kept it until that CPU flushes: `false` on
/// x86-64, `true` on RISC-V (no Svvptc requirement).
pub const CACHES_NOT_PRESENT_ENTRIES: bool;

/// The access a user leaf PTE (from `translate_user_page`) grants, as
/// `PageFlags`, or `None` when it is not present or not user-accessible.
/// `readable` is always set on x86-64; `cache` is the leaf's memory type
/// (`memory_type_of`): on x86-64 PWT alone is `WriteThrough` and PCD, with or
/// without PWT, `Uncacheable`; on RISC-V PBMT=NC is `WriteThrough` and IO, or
/// the reserved encoding, `Uncacheable`. The thread-memory copies
/// (`AddressSpace::copy_user_bytes`) refuse an `Uncacheable` leaf, and the page
/// listing (`AddressSpace::list_pages`) reports that refusal.
pub fn user_leaf_flags(pte: u64) -> Option<PageFlags>;

/// The grant a user leaf PTE (from `translate_user_page`) records: the Write
/// and Execute rights of the capability that installed it (memory-internals.md
/// § Leaf Grant). The text-write check of `AddressSpace::copy_user_bytes`
/// reads it.
pub fn user_leaf_grant(pte: u64) -> LeafGrant;

/// Drop this CPU's cached translations of the kernel address `virt` in every
/// address space: RISC-V `sfence.vma virt, zero`; x86-64 `invlpg` without
/// tagged TLBs and INVPCID's all-context form (the whole TLB) with them,
/// since the direct map's entries are not global and no instruction drops one
/// address from every PCID. A shootdown request on the kernel root makes each
/// target run it (memory-internals.md § SMP TLB Shootdown).
pub unsafe fn flush_kernel_page(virt: u64);

/// Drop every translation this CPU caches, in every address space: x86-64
/// INVPCID's all-context form with tagged TLBs and a CR3 reload without them;
/// RISC-V `sfence.vma zero, zero`. The kernel-stack guards' flush at a
/// switch-in and in `sched::enter` before init's first run
/// (memory-internals.md § Kernel Stack Guards).
pub unsafe fn flush_all_contexts();
```

Which paging and TLB features each architecture requires, and which it uses opportunistically,
is specified in [platform-requirements.md](../../../docs/platform-requirements.md) § x86-64
Classification and § riscv64 Classification.

`PageFlags` (`mm::paging`) is an architecture-neutral record with fields `readable`,
`writable`, `executable`, and `cache`, a `CacheMode`. `readable` is meaningful only on RISC-V
(x86-64 has no read-disable bit). `cache` selects the leaf's memory type explicitly on both
architectures, so the type does not depend on platform PMAs (`memory_type_bits` on x86-64,
`encoding::pbmt_bits` on RISC-V):

| `CacheMode` | x86-64 | RISC-V | Used for |
|---|---|---|---|
| `WriteBack` | neither PWT nor PCD (PAT entry 0, WB) | PBMT=PMA | RAM |
| `WriteThrough` | PWT (PAT entry 1, WT) | PBMT=NC | the persistent-store region |
| `Uncacheable` | PCD and PWT (PAT entry 3, strong UC) | PBMT=IO | device memory |

`WriteThrough` makes every store reach memory as it is made, so a warm reset, which keeps RAM
and drops the caches, keeps it: x86-64 WT caches reads and writes stores through; RISC-V NC is
non-cacheable main memory, idempotent and weakly ordered, whose reads are uncached too. The x86-64
column holds because every CPU is held to `cpu::PAT_LAYOUT`, the power-on layout
(`cpu::establish_memory_types`, § `cpu`). A RAM frame's type is the frame's own:
`PageFlags::for_frame` gives `WriteThrough` inside the persistent-store region and `WriteBack`
elsewhere (`mm::pstore::cache_mode`), for the direct map and for every user mapping, since one
frame mapped under two types is undefined on x86-64. Phase 3 maps the kernel's own x86-64 MMIO
pages (the xAPIC and I/O APIC registers) `Uncacheable` in the direct map: a 2 MiB direct-map chunk
holding one is mapped as 4 KiB pages, the MMIO pages strong UC and the rest write-back, so
their memory type does not depend on the firmware's MTRRs. A riscv64 APLIC, IMSIC or UART
window below the RAM ceiling stays in the large-page direct map and takes its device memory type
from the platform PMAs (PBMT=PMA); one above it is mapped in 4 KiB `Uncacheable` pages.
W^X is enforced at the memory syscall layer
(`syscall::mem` map/protect reject a writable-and-executable request with
`SyscallError::WxViolation`; see [syscalls.md](syscalls.md) § Memory Syscalls); the arch
mapping primitives require the caller to have already validated W^X.

---

## `context` — `arch::current::context`

Defines the saved register state for a thread and the mechanism to switch between threads.
The context switch is the most performance-critical path in the kernel.

```rust
/// Architecture-specific saved register state for one thread, stored in the TCB
/// and swapped on every context switch. Methods: `entry_point(&self) -> u64`,
/// `user_arg(&self) -> u64`. On RISC-V it also holds the thread's kernel stack
/// floor (`stack_floor`, set by `set_stack_floor`).
pub struct SavedState { /* arch-specific */ }

/// What a new thread first runs, selecting its first-dispatch interrupt state in
/// `new_state`: the trampoline to user mode, an idle thread's loop, or the
/// reaper's. `arch::ThreadKind`, defined in `arch/mod.rs` and shared by both
/// architectures.
pub enum ThreadKind { User, Idle, Kernel }

/// Construct a `SavedState` for a freshly created thread. `entry` is the start
/// PC and `stack_top` the initial kernel SP. `arg` is the first argument:
/// x86-64 stashes it in `rbx` (read back by `SavedState::user_arg`), RISC-V
/// delivers it in `a0`. `kind` selects the first-dispatch interrupt state on
/// x86-64 (IF clear for a `ThreadKind::User` thread's kernel trampoline and for
/// `ThreadKind::Kernel`, the reaper; set for a `ThreadKind::Idle` thread) and is
/// unused on RISC-V.
pub fn new_state(entry: u64, stack_top: u64, arg: u64, kind: ThreadKind) -> SavedState;

/// Seed the thread-local-storage base in a `SavedState` before first run
/// (x86-64 `fs_base`, loaded into `IA32_FS_BASE` on first switch; a no-op on
/// RISC-V, where the frame's `tp` carries the user TLS base).
pub fn seed_tls_base(saved: &mut SavedState, tls_base: u64);

/// Record the base of the thread's kernel stack in a `SavedState` before first
/// run. RISC-V keeps it for `switch`, which installs it as the hart's stack
/// floor (`PerCpuData::kernel_stack_floor`, the bound the S-mode trap entry
/// checks a frame against, memory-internals.md § Kernel Stack Guards); a no-op
/// on x86-64, where a guard-page fault escalates to a double fault on IST1.
pub fn set_stack_floor(saved: &mut SavedState, floor: u64);

/// Record a new thread's fresh shadow stack (`shadow_stack::init_stack`, or
/// `shadow_stack::idle_stack` for an idle thread) in a `SavedState` before
/// first run, when shadow stacks are on: x86-64 keeps the restore-token
/// address `switch` restores from (`ssp`) and the supervisor token it loads
/// into `IA32_PL0_SSP` (`ssp_token`), RISC-V the shadow-stack pointer it loads
/// (`ssp`).
pub fn set_shadow_stack(saved: &mut SavedState, stack: shadow_stack::ShadowStack);

/// What a first run that is not a switch-in (`sched::enter`, through
/// `shadow_stack::load_thread_token`) loads: the thread's supervisor
/// shadow-stack token on x86-64, its shadow-stack pointer on RISC-V; 0 with
/// shadow stacks off.
pub fn shadow_stack_token(saved: &SavedState) -> u64;

/// Switch from `current` to `next`, saving callee-saved registers into `current`
/// and restoring them from `next`. `save_flag` is published once `current`'s
/// state is fully saved, so another CPU may observe the thread as switched-out.
/// On RISC-V the stack-pointer swap is followed at once by the store of
/// `next`'s stack floor to `PerCpuData::kernel_stack_floor` (one load and one
/// store), so no trap sees one stack with another's floor. With shadow stacks
/// on, it also moves the shadow-stack pointer to `next`'s shadow stack, which
/// checks the resume address: by `ret` on x86-64, by `sspopchk` on RISC-V. On
/// x86-64 a switch from a thread to itself leaves the shadow stack as it is
/// (core/kernel/docs/return-address-integrity.md § x86-64 Mechanism, § riscv64
/// Mechanism).
///
/// # Safety
/// `current` and `next` must point to valid `SavedState` for the duration of the
/// switch, invoked from a consistent kernel-stack context.
pub unsafe extern "C" fn switch(
    current: *mut SavedState,
    next: *const SavedState,
    save_flag: *const AtomicU32,
);

/// Activate `aspace` and enter user mode for the first time via the trap frame
/// `tf`. Does not return. Tags the entry when tagging is enabled, so init does
/// not run its first quantum untagged. On both architectures the rebased boot
/// stack lies in the direct map, which every user address space shares. On
/// x86-64 the tag bookkeeping runs in Rust and the composed CR3 (root + PCID) is
/// handed to the naked `switch_and_enter_user`, which moves the stack pointer to
/// init's kernel stack, writes CR3, and builds the `iretq` frame there; on
/// RISC-V this routes through `AddressSpace::activate` (tagged `satp` write +
/// generation check) then `sret`. `aspace` must already be marked active on this
/// CPU, and `set_kernel_trap_stack` must have been called first.
pub unsafe fn first_entry_to_user(aspace: *const AddressSpace, tf: *const TrapFrame) -> !;

/// Return from a trap to userspace, restoring full user register state from `tf`.
/// Does not return.
pub unsafe extern "C" fn return_to_user(tf: *const TrapFrame) -> !;
```

---

## `interrupts` — `arch::current::interrupts`

Controls interrupt delivery, installs exception/external handlers, and provides the
inter-processor interrupt (IPI) primitives used by the TLB-shootdown and wakeup paths.

```rust
/// Disable interrupts on the current CPU; returns whether they were enabled.
pub fn disable() -> bool;
/// Enable interrupts on the current CPU.
pub unsafe fn enable();
/// Whether interrupts are currently enabled on this CPU.
pub fn are_enabled() -> bool;

/// Initialise interrupt-controller hardware and register exception handlers
/// (IDT on x86-64; `stvec` on RISC-V). `init_ap` does the per-AP equivalent.
/// `allocator` is the boot allocator: x86-64 allocates from it the kept entry
/// of each discovered GSI's I/O APIC redirection entry, whose low dword its `mask` and
/// `unmask` write; RISC-V allocates from it the route words, one per interrupt id
/// below `irq_line_count` (`aia::id_count`, one past the highest id an admitted
/// APLIC domain implements), indexed by id (`aia::init_route_storage`).
pub unsafe fn init(allocator: &mut mm::BuddyAllocator);
pub unsafe fn init_ap();
/// Initialise the BSP's own interrupt-controller state that needs its per-CPU
/// pointer, once, after `init` and `percpu::init_bsp`: RISC-V's BSP IMSIC file,
/// whose first AIA CSR access recovers from a trap (`init_ap` does the same for
/// each AP); nothing on x86-64.
pub unsafe fn init_bsp_local();

/// Acknowledge / mask / unmask an external interrupt line. On x86-64, `mask` and
/// `unmask` take a GSI at the I/O APIC, and `acknowledge` writes the local-APIC
/// EOI under `IOAPIC_LOCK` and ignores `irq` (the timer and the IPIs send theirs
/// through `interrupts::eoi`, with no lock). On RISC-V, `irq` is an interrupt id, the source
/// `irq - gsi_base` of the APLIC domain that implements it: `mask` and
/// `unmask` clear and set its enable in that domain, `unmask` also pending
/// again a level-sensitive source still asserted (the APLIC in MSI delivery mode
/// does not), and `acknowledge` does nothing, the trap's IMSIC claim having
/// cleared the identity. `unmask` is reached, under the routing
/// lock and only for a routed line, from `SYS_IRQ_ACK` through `irq::ack` and
/// from a binding's removal, each once no binding on the line owes an
/// acknowledgement. The caller then reads the line's owing mask and calls `mask`
/// when a delivery that raced the unmask marked a binding owing. A delivery marks
/// its bindings owing and then calls `mask`. So `unmask` must leave its
/// controller write ordered before the caller's later read, and `mask` must leave
/// the caller's earlier memory writes ordered before its controller write, and
/// that write before the caller's later memory writes (a delivery's signals and
/// the exit of its delivery gate), so an unmask that follows them cannot reach
/// the controller first. On RISC-V every APLIC write is preceded by `fence w,o`,
/// `mask` ends with `fence o,w`, and `unmask` ends with `fence o,r`. On x86-64,
/// `mask` and `unmask` both hold `IOAPIC_LOCK`, and each writes the line's kept
/// low dword with no read of the entry.
pub fn acknowledge(irq: u32);
pub fn mask(irq: u32);
pub fn unmask(irq: u32);

/// Route a device IRQ to a destination CPU in `mode` (the `SYS_IRQ_ROUTE`
/// trigger and polarity word) and leave it masked at the controller; the
/// driver unmasks via `SYS_IRQ_ACK`. x86-64 assigns the GSI a device IDT vector
/// of the chosen CPU and installs its IOAPIC redirection entry with `mode`'s
/// trigger and polarity bits; RISC-V assigns the id's APLIC source a target hart
/// and the lowest free identity in that hart's IMSIC file, and programs the
/// source's mode from `mode` and its target register from the two. Returns the CPU and
/// slot (`irq::Target`), which `irq` keeps for `unroute_device_irq`. Fails with
/// `irq::RouteError::NoSuchLine` for a line no discovered controller implements,
/// `Exhausted` when no eligible CPU has a free slot (x86-64: a free device
/// vector; RISC-V: a free IMSIC identity). Called by `irq::route` for a line not
/// yet routed, under its routing lock.
pub unsafe fn route_device_irq(irq: u32, mode: u32) -> Result<irq::Target, irq::RouteError>;
/// Release a routed line: mask it and free what `route_device_irq` assigned at
/// `target` (the x86-64 device vector of that CPU; the RISC-V IMSIC identity).
/// Called by `irq` when neither a route holder nor a binding remains on the line,
/// under its routing lock.
pub unsafe fn unroute_device_irq(irq: u32, target: irq::Target);

/// Give a message-signaled target a slot: the next free one of the next CPU in turn
/// (`irq::next_target_cpu`) that has one, its slot entry left unbound. On x86-64 only
/// CPUs the current format can name take part: with remapping off, those whose APIC id a
/// compatibility-format message address names (below `0xFF`). Every slot is enabled at its
/// controller from boot, so nothing else is programmed. Fails with `Exhausted` when no
/// eligible CPU has a free slot. Called by `irq::alloc_message` under the routing lock.
pub fn alloc_message_target() -> Result<irq::Target, irq::RouteError>;
/// Free the slot `target` of a message-signaled target whose slot entry no binding
/// holds. Called by `irq::free_message` under the routing lock, once no binding and no
/// capability names the target.
pub fn free_message_target(target: irq::Target);
/// The slot entry of `target` (`irq::SlotEntry`): the entry of its slot in its CPU's row
/// of device vectors (x86-64) or IMSIC identities (RISC-V), or `None` when the CPU is
/// past the boot CPUs or the slot is not a device slot.
pub fn slot_entry(target: irq::Target) -> Option<&'static irq::SlotEntry>;
/// The message a device writes to raise `target`: the physical address (x86-64:
/// `0xFEE0_0000 | apic_id << 12` in compatibility format, the handle in remappable
/// format; RISC-V: the hart's supervisor-level IMSIC file, `None` when it has none) and the
/// data (x86-64: the vector, fixed delivery, edge, or the subhandle 0 in remappable format;
/// RISC-V: the identity). Read by `SYS_CAP_INFO` (`CAP_INFO_IRQ_MSG_ADDRESS`,
/// `CAP_INFO_IRQ_MSG_DATA`).
pub fn message_address(target: irq::Target) -> Option<u64>;
pub fn message_data(target: irq::Target) -> u32;
/// Number of interrupt lines the discovered controllers implement, which sizes
/// the `irq` routing table (`irq::init_table`) at Phase 5: one past the highest I/O APIC GSI on
/// x86-64 (capped at `ROOT_IRQ_COUNT`), one past the highest id an admitted APLIC domain
/// implements on RISC-V.
pub fn irq_line_count() -> u32;

/// Switch the formats the kernel hands out (`irq::Remap`: off, on with 8-bit
/// destinations, on with 32-bit ones). Called by `irq::set_remap` under the routing
/// lock, with no source holding a slot. x86-64 then names a handle in an I/O APIC
/// entry or a message (`arch/x86_64/remap.rs`); RISC-V fails with
/// `irq::RemapError::NotSupported`.
pub fn set_remap(remap: irq::Remap) -> Result<(), irq::RemapError>;
/// The remapping entry an IOMMU needs for `target`, packed for `SYS_CAP_INFO`'s
/// `CAP_INFO_IRQ_REMAP_ENTRY` (x86-64: the handle in bits 15:0, the vector in bits 23:16
/// and the CPU's APIC id in bits 55:24, bits 63:56 zero). Fails with
/// `irq::RemapError::State` with remapping off or for a target with no handle,
/// `NotSupported` on RISC-V.
pub fn remap_entry(target: irq::Target) -> Result<u64, irq::RemapError>;
/// The handles the remapping table needs for this boot's CPUs, for `SYS_CAP_INFO`'s
/// `CAP_INFO_IRQ_REMAP_HANDLES`. `NotSupported` on RISC-V.
pub fn remap_handles() -> Result<u64, irq::RemapError>;

/// Send a TLB-shootdown or wakeup IPI to the CPU with the given hardware id
/// (APIC id on x86-64; hart id on RISC-V). The caller's earlier memory accesses
/// are visible to the target before the interrupt arrives (x86-64: fenced before
/// an x2APIC ICR write; RISC-V: `fence rw, o` before the store to the target's
/// IMSIC file).
pub unsafe fn send_tlb_shootdown_ipi(target_hw_id: u32);
pub unsafe fn send_wakeup_ipi(target_hw_id: u32);

/// Spin until `cond` holds, escalating (resend IPIs → NMI backtrace on x86-64,
/// a logged warning on RISC-V → `crate::fatal`) per
/// the timing ladder described by `ctx`. Used by the shootdown initiator's wait.
pub unsafe fn wait_for_ack(cond: impl FnMut() -> bool, ctx: &IpiWaitCtx<'_>);

/// Have logical CPU `cpu`, which the softlockup watchdog's heartbeat checks found silent,
/// print its own interrupted frame, and wait a bounded time for it; returns whether a frame
/// was printed. x86-64 sends it an NMI backtrace request; RISC-V returns false (no S-mode
/// NMI).
pub fn dump_remote_frame(cpu: usize) -> bool;
```

The `wait_for_ack` phases and their windows are specified in
[scheduling-internals.md](scheduling-internals.md) § IPI Watchdog Ladder.

External-IRQ routing is reached through the `route_device_irq` and message-target surface
functions above; the underlying controller programming (`ioapic::route` and the per-CPU
device-vector rows on x86-64; the APLIC and IMSIC programming of `arch/riscv64/aia.rs` on RISC-V)
remains arch-private. A CPU's slots are shared by the lines routed to it and the message targets
placed on it, and a device interrupt is resolved to its source against the slots of the CPU that
takes it (x86-64: `ioapic::slot_for_vector`, the entry of the vector in the current CPU's row,
which `idt::irq_dispatch` passes to `irq::dispatch_device_irq`; RISC-V: the entry `aia::claim`
returns for the claimed identity of the hart's IMSIC row, which `dispatch_external` passes; the
identity the IPIs hold in every file is claimed first and has no entry a source can take).

**Delivery destination.** Each routed line is delivered to one CPU, chosen when the line is
routed: the boot CPU, the one that stays up when the machine goes to sleep
([power-management.md](../../../docs/power-management.md) § An event that arrives before the
sleep), or, when that cannot take the line, the next CPU in turn (`irq::line_target_cpu`). A
message-signaled target takes the CPUs in turn at its mint, by logical index
(`irq::next_target_cpu`), so messages, which a PCI device uses where it can, spread over the CPUs.
What a CPU can take is one rule for both. On x86-64 the turn skips CPUs with no free device
vector, and, with interrupt remapping off, CPUs whose APIC id is `0xFF` or above: an I/O APIC
redirection entry cannot name a wider id in physical destination mode, and `0xFF` is the
broadcast id, which delivers to every CPU; a compatibility-format message address has the same
8-bit destination field. With remapping on (`SYS_IRQ_REMAP`) the turn skips CPUs whose index is
`302` or above (`REMAP_CPU_LIMIT`) and, under `IRQ_REMAP_ON`, CPUs whose APIC id is `0xFF` or
above; `IRQ_REMAP_ON_EXTENDED` places a source on any APIC id. On RISC-V the turn
skips CPUs whose IMSIC file has no free identity, and the line's APLIC source targets an
identity in the chosen hart's supervisor-level IMSIC file, so exactly one hart takes and
claims it. The line's route chooses the CPU, and the line keeps it until it is released, once
neither a route holder nor a binding remains; the next route chooses afresh.

Per-CPU table allocation that exists on one architecture only (on x86-64 the GDT/TSS, AP IST
stacks, NMI-backtrace storage, and the device-vector rows; on RISC-V each CPU's IMSIC identity
row, which Phase 5's AIA bring-up and every route read, and whose allocation halts the boot when
the bootloader reported no valid IMSIC) is reached through the `init_ap_percpu_storage`
module-level surface function, not a `cfg(target_arch)`-gated call. It runs in Phase 4, before
Phase 5's interrupt initialisation.

---

## `timer` — `arch::current::timer`

Periodic preemption timer: each timer interrupt runs `sched::timer_tick`, which decrements the
running thread's `slice_remaining` to enforce time slices; the tick counter below timestamps
sleep and IPC deadlines. On x86-64 the interrupt first runs the I/O APIC's stuck-entry check of
the CPU's level-triggered lines (`ioapic::check_stuck_entries`), which depends on that tick.

Before `timer_tick`, the interrupt reads the clock once and hands the late-tick record its entry
time, the deadline it arms for the next tick, the period, and the interrupted PC when it
interrupted user mode (`sched::late_tick::on_tick`, [scheduler.md](scheduler.md) § Late Ticks).
The record converts its clock values with `us_at`, the conversion `elapsed_us` uses. Its test of
a tick taken in user mode reads the low 32 bits of the PC this CPU's last return to user mode
resumed at, which every return to user mode stores in `PerCpuData::user_resume_pc` with
interrupts off, after its last return work: one assembly fragment per architecture,
`user_resume_store_asm!` (x86-64 `idt.rs`, riscv64 `interrupts.rs`), used by each exit stub
(x86-64 `sysretq` and every ring-3 `iretq`; riscv64 each `sret` to U-mode and the SSE
completion). A stub that returns only to kernel mode runs it never. A host test in
`sched::late_tick` counts the fragment's uses against the return instructions, so an exit added
without it fails `cargo xtask test`. The idle loop stamps
the clock before it halts and clears the stamp after (`late_tick::note_halt`, `end_halt`), and
every other interrupt taken in kernel mode clears it on entry.

**The clock.** The monotonic clock is the architecture's counter plus one offset
(`clock::MonotonicClock`), in the counter's unit. It reads 0 when the timer is initialised. A
system sleep may reset the counter or let it run on, so the wake sets the offset again
(`continue_clock`), and the clock continues from the value it had just before the sleep: it neither
jumps nor runs backwards, and time asleep does not count
([docs/power-management.md](../../../docs/power-management.md) § The Monotonic Clock; design intent:
no path sleeps yet, so nothing calls `continue_clock`). Three rules keep every value in one domain:

- A stamp that is kept, compared with another CPU's, or converted is a clock value (`clock_now`),
  never a counter value. `current_tick`, `elapsed_us`, the sleep deadlines, the heartbeats and the
  late-tick record all derive from it.
- A deadline is a clock value. It becomes a counter value where it is written to the timer
  (`MonotonicClock::counter_at`), and nowhere else.
- A wait that begins and ends with no sleep between (`delay_us`, a rate probe, the first deadline a
  CPU arms) may read the counter itself.

The tick mechanism is arch-internal: x86-64 uses TSC-deadline mode where CPUID advertises
it and falls back to the periodic local-APIC timer; riscv64 arms the Sstc `stimecmp` CSR
using the bootloader-discovered timebase (`init` refuses to boot without Sstc or a
discovered timebase, per
[platform-requirements.md](../../../docs/platform-requirements.md)).

```rust
/// Initialise the per-CPU preemption timer with a `period_us` microsecond
/// period (BSP), or the per-AP equivalent. Call after `interrupts::init`.
pub unsafe fn init(period_us: u64);
pub unsafe fn init_ap(period_us: u64);

/// Monotonic system-wide tick counter (units of timer periods), derived from the
/// monotonic clock (over the x86-64 TSC or the RISC-V `time` CSR), and its rate.
pub fn current_tick() -> u64;
pub fn ticks_per_second() -> u64;

/// That clock read raw, and the tick `current_tick` returns at a raw value:
/// a hot-path stamp reads the clock alone and a reader converts it.
pub fn clock_now() -> u64;
pub fn tick_at(clock: u64) -> u64;

/// On the wake from a system sleep, before anything reads the clock: make it
/// continue from `held`, which `clock_now` returned just before the sleep.
pub fn continue_clock(held: u64);

/// Microseconds elapsed since timer init, if available; busy-wait helper.
pub fn elapsed_us() -> Option<u64>;
/// Microseconds from timer init to the raw clock value `clock`, or `None`
/// before init: `elapsed_us`'s conversion, for the late-tick record.
pub fn us_at(clock: u64) -> Option<u64>;
pub fn delay_us(us: u64);
```

---

## `syscall` — `arch::current::syscall`

Architecture-specific syscall entry/return glue. Shared code does not call into this beyond
initialisation; the arch entry stub (x86-64 `syscall_entry`; riscv64 the `stvec` vector
`interrupts::trap_entry`, for an `ecall` from U-mode) saves user state, calls
`crate::syscall::dispatch` with no frame between them (which calls the number's handler
directly, from a `match` of the hot syscalls or, for every other number, from an out-of-line
`match` of the cold ones, [syscalls.md](syscalls.md) § Dispatch, then does the syscall's whole
exit work but the restore: the return work and `TrapFrame::step_past_syscall`),
restores state, and returns to userspace (on x86-64 no non-canonical return RIP can reach
`sysretq`, since `paging::user_va_top` keeps the top user page unmappable; the exit path
still checks and terminates the thread as for an unhandled user `#GP`, per
[syscalls.md](syscalls.md) § Syscall Entry and Exit).

```rust
/// Install the syscall entry handler on the current CPU. x86-64 sets `EFER.SCE`
/// and writes STAR / LSTAR / SFMASK. On RISC-V `init` is a no-op, because
/// `ecall` already reaches the dispatch layer through the `stvec` trap vector
/// that `interrupts::init` installs. Call once per CPU before enabling userspace.
pub unsafe fn init();
```

---

## `cpu` — `arch::current::cpu`

CPU identification, per-CPU storage, kernel-stack setup, and interrupt save/restore. Per-CPU
storage is architecture-managed (GS-base on x86-64, exchanged with the user GS base by `swapgs`
on every ring-3 entry and exit that runs kernel code; the spurious-interrupt stub, vector 255,
runs only `iretq` and touches no GS state; the `tp` register on RISC-V, with `sscratch` holding
the per-CPU pointer while in U-mode). With `FSGSBASE` disabled
(`cpu::enable_smep_smap` clears `CR4.FSGSBASE` on every CPU), ring 3 can set its GS base only
through a selector load, whose GDT descriptor base is 0, so a user GS base is never a kernel-half
address. The paranoid entry (NMI, `#DB`, `#DF`, `#MC`) cannot trust the saved CS and tells the
bases apart by that: a clear sign bit in `IA32_GS_BASE` means the user base is active. The
CS-keyed stubs do not depend on it. `FSGSBASE` is classified unsupported in
[platform-requirements.md](../../../docs/platform-requirements.md) § x86-64 Classification.

```rust
/// The 0-based logical CPU index used by arch-neutral code (`PerCpuData::cpu_id`).
pub fn current_cpu() -> u32;

/// Hold this CPU, the logical CPU `cpu`, to the memory types the paging
/// encoders select (§ `paging`), before it touches a page through a leaf of
/// another type than write-back. x86-64 reads IA32_PAT and, when it is not
/// `PAT_LAYOUT`, writes it by the SDM sequence (CR0.CD set with NW clear,
/// `wbinvd`, a TLB flush, the write, `wbinvd` and a TLB flush again, CR0
/// restored); a value that does not read back prints
/// "FATAL: pat: IA32_PAT write not kept, cpu=<k> value=<v>" and halts. RISC-V
/// does nothing: Svpbmt encodes the type in the leaf. The BSP calls it in
/// Phase 1, each AP in `kernel_entry_ap` right after it loads the IDT.
pub unsafe fn establish_memory_types(cpu: u32);

/// x86-64: the IA32_PAT value every CPU is held to, the power-on layout
/// (WB, WT, UC-, UC in entries 0 to 3 and again in 4 to 7).
pub const PAT_LAYOUT: u64 = 0x0007_0406_0007_0406;

/// The core key of logical CPU `cpu`, called on that CPU: equal for exactly the logical CPUs
/// that share one core. x86-64 shifts the x2APIC ID right by the SMT level's shift from CPUID
/// leaf 1FH when it enumerates one, else 0BH (`smt_core_key`), and returns the CPU index when
/// the leaf enumerates no level; riscv64 returns `cpu`, each hart being its own core.
/// `topology::record_this_cpu` stores it.
pub fn core_key(cpu: u32) -> u32;

/// Read the current stack pointer (`rsp` / `sp`). Used by the panic-path
/// backtrace scanner to bound the kernel-stack walk, and at `kernel_entry`'s
/// first statement to locate the handoff stack (`stack_depth`).
pub fn current_stack_pointer() -> u64;

/// Load one aligned word another CPU may be writing, as an opaque machine
/// load (`mov` / `ld`). Used by the idle-stack depth sample
/// (`stack_depth`), where a Rust read racing a plain store would be undefined
/// behaviour.
pub unsafe fn load_word_racy(p: *const u64) -> u64;

/// Store `value` to each of `words` aligned words from `p` up, the caller's
/// alone: one `rep stosq` on x86-64, eight `sd` per 64-byte line on riscv64.
/// Used by the kernel stack paint (`stack_depth`).
pub unsafe fn fill_words(p: *mut u64, words: usize, value: u64);

/// Verify the platform hardware baseline and refuse unsupported hardware with a
/// clear diagnostic. Run once in early boot after the console is live. x86-64
/// checks the CPUID-detectable required features and sets `CR0.WP`; RISC-V probes
/// for the SBI HSM and RFENCE extensions.
pub unsafe fn verify_baseline();

/// Make instruction fetch on every CPU see the stores made before the call
/// (`mm::icache::sync_user_code`, the placements of docs/memory-model.md
/// § Instruction-Fetch Coherence). RISC-V runs a local `fence.i`, a data
/// fence (`fence w, ow`) that orders those stores before the request, then SBI
/// RFENCE `remote_fence_i` on every hart, which returns once each has run one,
/// and halts on a firmware error; x86-64 does nothing, since its instruction
/// fetch is coherent with stores.
pub fn sync_instruction_fetch();

/// Disable, for user mode, every state the kernel does not save and restore on
/// a context switch. Called once per CPU after its trap vector and per-CPU
/// pointer are installed: the BSP in Phase 5 after `percpu::init_bsp`, each AP
/// in `kernel_entry_ap` after `interrupts::init_ap`. RISC-V writes `sstateen0`
/// with no state enabled and halts the boot, naming `sstateen0`, when the access
/// traps (no Ssstateen, or the firmware left `mstateen0.SE0` clear) or the value
/// does not read back, then writes `senvcfg` whole with 0 (no U-mode cache-block
/// operation, pointer masking, landing pads or shadow stack) and halts the boot,
/// naming `senvcfg`, when that access traps (the firmware left
/// `mstateen0.ENVCFG` clear) or the value does not read back; x86-64 does
/// nothing, since the extended state ring 3 reaches is the XCR0 set the XSAVE
/// switch saves.
pub unsafe fn disable_unswitched_user_state();

/// Install the current CPU's per-CPU data block at `addr`. Call once per CPU
/// before any per-CPU access.
pub unsafe fn install_percpu(addr: u64);

/// Set the kernel stack used by the next privilege transition. x86-64 writes
/// TSS.RSP0 and the SYSCALL kernel-RSP; RISC-V stores it in `PerCpuData::kernel_rsp`
/// through `tp`, from which `trap_entry` loads it. Call on every
/// switch to a user thread.
pub unsafe fn set_kernel_trap_stack(stack_top: u64);

/// Disable interrupts and return the prior state; restore it later. (x86-64
/// saves RFLAGS then `cli`; RISC-V clears `sstatus.SIE` atomically.) The
/// restore writes the saved enable state whatever the current state is, so a
/// window that enabled interrupts after saving (a preempt-disabled wait)
/// returns to the saved state on both arches (x86-64 `popfq`; RISC-V sets or
/// clears `sstatus.SIE`).
pub unsafe fn save_and_disable_interrupts() -> u64;
pub unsafe fn restore_interrupts(saved: u64);
pub unsafe fn disable_interrupts();

/// Atomically enable interrupts and halt until the next one (x86-64 `sti; hlt`;
/// RISC-V `wfi` then set `sstatus.SIE`); enter with interrupts disabled. `halt_loop`
/// disables interrupts and halts forever.
pub fn halt_until_interrupt();
pub fn halt_loop() -> !;

/// The idle loop's monitored wait (core/kernel/docs/scheduler.md § Idle
/// Thread). `init_idle_wait`, called once on the boot CPU before any other CPU
/// starts, chooses it where every CPU has it (x86-64 CPUID.01H:ECX.MONITOR;
/// RISC-V the bootloader's `HART_CAP_ZAWRS`) and returns the wait's name;
/// `idle_wait_available` reports the choice. `wait_on_word` arms the wait on
/// `word` (x86-64 `monitor`; RISC-V `lr.w`), re-reads it, and unless
/// `word & polling` is clear atomically enables interrupts and waits until a
/// store to the word or an interrupt (x86-64 `sti; mwait` with the C1 hint;
/// RISC-V `wrs.nto` then set `sstatus.SIE`); enter with interrupts disabled,
/// return with them enabled, as for `halt_until_interrupt`.
pub fn init_idle_wait() -> &'static str;
pub fn idle_wait_available() -> bool;
pub unsafe fn wait_on_word(word: &AtomicU32, polling: u32);

/// Copy `len` bytes between kernel and user memory across the SMAP/SUM access
/// window with in-kernel fault recovery: a fault on an unmapped or read-only
/// user span returns the count of bytes not copied (at least 1) instead of
/// panicking, counted from the start of the access that faulted, so the byte
/// at offset `len - returned` lies in the page that faulted; 0 means the copy
/// completed. The page-fault handler, after it
/// retries a fault the live tables already satisfy
/// (`paging::user_fault_is_spurious`), recovers the fault the arch's own way:
/// x86-64 ends the copy in place, setting `rax` to the bytes left and `rcx` to 0
/// and resuming the faulting `rep movsb`, so the return address is unchanged, as
/// a shadow stack requires (`cpu::in_user_copy` names the instruction); riscv64,
/// which copies 8-byte words when both pointers are aligned, resumes at the
/// address `cpu::user_copy_fixup` gives: a fault in its 64-byte block loop
/// re-runs the block in single words, which fault again at the faulting word,
/// and any other fault returns from a fixup. The sole sanctioned path for
/// kernel access to user pointers, called only by `crate::uaccess`, whose
/// wrappers take the user side as a checked `mm::UserSpan`: `copy_to_user` /
/// `copy_from_user` turn a fault into `SyscallError::InvalidAddress`,
/// and the restartable ones into the faulting address (`len - returned` bytes
/// in). A user access the bus refuses with an exception (a device page the
/// caller maps, at an address the device does not answer) ends the copy with
/// `uaccess::COPY_REFUSED`, which every wrapper turns into `InvalidAddress`:
/// riscv64 takes a load or store access fault and resumes at the address
/// `cpu::user_copy_refused_fixup` gives; on x86-64 such an access completes and
/// the copy never returns it.
pub unsafe fn copy_user(dst: *mut u8, src: *const u8, len: usize) -> usize;

/// Copy `len` bytes from `src` to `dst`, loading each byte of `src` once, by
/// an assembly block the compiler can neither repeat nor replace by a later
/// read of `src`: the copy of memory another party can write meanwhile, through
/// the direct map (docs/coding-standards.md § Peer-Writable Memory). It opens
/// no access window and recovers no fault, so both ranges must be mapped for
/// the kernel; they share no byte, or are the same range. x86-64 moves words,
/// then the tail in bytes, with `rep movs`; riscv64 moves 64-byte blocks, words
/// and the tail when both pointers are 8-byte aligned, and bytes otherwise.
pub unsafe fn copy_once(dst: *mut u8, src: *const u8, len: usize);

/// Debug-build check that the user-controlled privileged state a kernel entry
/// must clear is clear; a no-op in release builds. x86-64 asserts RFLAGS AC,
/// DF and TF clear (SFMASK and the IDT stubs' `cld` / `clac` establish it) and
/// is called first in `syscall::dispatch` and the exception, `#PF`, and
/// IRQ handler bodies. RISC-V asserts `sstatus.SUM` clear, the analogue (SUM,
/// like AC, lifts the supervisor-access block on user pages), and is called at
/// syscall dispatch only: a trap taken from S-mode inside a `copy_user` window
/// carries SUM.
pub fn debug_assert_kernel_entry_flags();
```

The required/opportunistic/unsupported classification and what each arch gates are in
[platform-requirements.md](../../../docs/platform-requirements.md).

Arch-private CPU helpers (CPUID/MSR/CR access and SMEP/SMAP and PCID enablement on x86-64; the
`satp` ASID-width probe on RISC-V) are not part of the cross-architecture contract surface.

---

## `console` — `arch::current::console`

Serial output available before drivers initialise; used for boot diagnostics and fatal
errors. (The framebuffer path is architecture-neutral, in `crate::console` and
`crate::framebuffer`.)

```rust
/// Initialise the serial device (the RISC-V ns16550 at `phys_base`; x86-64 COM1
/// at I/O port 0x3F8, `phys_base` ignored), write one byte, and read the UART
/// physical base (0 on x86-64). `rebase_serial` updates the MMIO base after the
/// direct map is established (a no-op on x86-64).
pub unsafe fn serial_init(phys_base: u64);
pub unsafe fn serial_write_byte(byte: u8);
pub fn uart_phys_base() -> u64;
pub unsafe fn rebase_serial(new_base: u64);
```

---

## `entropy` — `arch::current::entropy`

Hardware entropy primitives consumed by the kernel entropy subsystem
(`crate::entropy`; see [`entropy.md`](entropy.md)). The hardware RNG is optional —
neutral code gates every draw on `hw_rng_available` and always mixes the result
with timing jitter — so a CPU without one (a RISC-V hart without `Zkr`, or
whose firmware does not grant S-mode its `seed` CSR) satisfies the contract by
reporting no source.

```rust
/// Whether the CPU exposes a hardware RNG. x86-64 reports RDRAND or RDSEED via
/// CPUID; RISC-V probes the `Zkr` `seed` CSR once by reading it, under an
/// illegal-instruction fixup, and caches the answer.
pub fn hw_rng_available() -> bool;

/// Draw one 64-bit hardware-RNG word, or `None` if no source succeeded. x86-64
/// prefers RDSEED (seed-grade) with an RDRAND fallback, each with bounded retry;
/// RISC-V builds the word from four 16-bit `seed` samples, retrying a not-ready
/// source within a time budget, and a `DEAD` source reports no source from then on.
pub fn hw_rng_u64() -> Option<u64>;

/// Read a free-running cycle counter for jitter sampling; use deltas only
/// (x86-64 TSC via `rdtsc`; RISC-V the `time` CSR).
pub fn read_cycle_counter() -> u64;
```

---

## `speculation` — `arch::current::speculation`

The bound primitives the speculation-safe paths are built on (the rule is
[docs/capability-model.md](../../../docs/capability-model.md) § Capability Spaces; its use is
[capability-internals.md](capability-internals.md) § Speculative-Execution Hardening).
Architecture-neutral code calls them through `arch::nospec`, which adds `mask_index`,
`mask_index_u64`, `mask_span_u64`, `mask_span_with`, `mask_if`, and `select_ptr` over them. The
module also holds the boot-time enumeration of the CPU's transient-execution vulnerabilities
([transient-execution.md](transient-execution.md)).

```rust
/// All-ones when `index < bound`, zero otherwise, computed without a branch, so
/// the outcome holds on a mispredicted path. Inline assembly, so the compiler
/// cannot delete the mask inside the arm of the branch that guards the access,
/// and not `pure`, so it is not moved into such an arm either (x86-64 `cmp` +
/// `sbb`; RISC-V `sltu` + `neg`, base RV64I: the RVA23 floor defines no
/// speculation barrier).
pub fn index_mask(index: usize, bound: usize) -> usize;

/// `value` through an empty, non-`pure` assembly block: a copy the compiler
/// cannot relate to `value`, taken where it is written, so a later branch on
/// `value` does not let it fold a comparison of the copy.
pub fn hide(value: usize) -> usize;

/// Derive the boot CPU's transient-execution vulnerability table, select the
/// user-to-kernel controls it calls for, publish the selection, and log the
/// table and the controls. Called once on the BSP in Phase 1, after the
/// baseline check and `gdt::load_boot_segments`, before any AP starts. x86-64 reads CPUID and
/// `IA32_ARCH_CAPABILITIES`, probes `SBPB` on an AMD Family 19h part whose
/// CPUID does not settle what its IBPB flushes, and selects from the inputs a
/// `SERAPH_FORCE_RETURN_MITIGATION` build forces where one does
/// (transient-execution.md § Controls); RISC-V does nothing, since the RVA23
/// floor defines no such enumeration or control.
///
/// # Safety
/// Ring 0 / S-mode on the boot CPU, on the kernel's GDT, with interrupts off
/// and before shadow stacks are enabled: the x86-64 `SBPB` probe is a
/// fault-recovering MSR write (`idt::msr_recovering`).
pub unsafe fn select_mitigations();

/// Set the calling CPU's per-CPU controls of the selection (x86-64:
/// `IA32_SPEC_CTRL`, `EFER`, `IA32_UARCH_MISC_CTL`, and AMD's `DE_CFG`;
/// RISC-V: none). Called on the BSP in Phase 1 and on each AP in
/// `kernel_entry_ap`.
///
/// # Safety
/// Ring 0 / S-mode on the CPU being brought up, after `select_mitigations`,
/// with interrupts disabled and before its shadow stack is enabled (x86-64:
/// the `DE_CFG` access recovers from `#GP` through a handler that resumes
/// at another address than the one the CPU saved), and on x86-64 on the
/// kernel's GDT (`gdt::load_boot_segments` on the BSP, `gdt::init_ap` on an
/// AP), through whose code segment that `#GP` is delivered.
pub unsafe fn apply_mitigations_this_cpu();

/// One word of the mitigation state for `SYS_SYSTEM_INFO(SpeculationControls)`:
/// the view `view` names (`SPECULATION_VIEW_*`), `InvalidArgument` for an
/// unknown view, and `NotSupported` for every view on RISC-V.
pub fn mitigation_info(view: u64) -> Result<u64, SyscallError>;
```

---

## `pmu` — `arch::current::pmu`

The architecture half of the user performance counters
(`crate::perfmon`; see [`perfmon.md`](perfmon.md)). A CPU without counters, or one whose
firmware or hypervisor does not offer them, satisfies the contract by reporting none.

```rust
/// Per-CPU architecture state: which counters the current configuration holds and, on
/// x86-64, each event's encoding. Owned by the CPU's `PerCpuData::pmu`.
pub struct ArchPmu;

/// Describe the calling CPU's counters (`pmu::Info`: the user counters, their width, the
/// events they count) and leave every user counter stopped at zero. Called once per CPU at
/// its bring-up, by `perfmon::init_this_cpu`.
pub unsafe fn init(state: &mut ArchPmu) -> Info;

/// Program the calling CPU's user counters for the events and mode of one
/// `SYS_PMU_CONFIGURE`, replacing the CPU's previous configuration, and write each event's
/// read handle to `handles`. `NotSupported` when the CPU does not count an event.
pub unsafe fn configure(
    state: &mut ArchPmu,
    info: Info,
    events: &EventList,
    mode: PmuMode,
    handles: &mut [u8],
) -> Result<(), SyscallError>;

/// Set or clear, on the calling CPU, the control that lets user mode read counters (x86-64
/// `CR4.PCE`, every counter `RDPMC` names; riscv64 the configured counters' bits in `scounteren`),
/// for the thread about to run: `reader` is whether it holds the grant of `SYS_PMU_BIND`.
pub unsafe fn apply_grant(state: &ArchPmu, reader: bool);

/// Arm the hardlockup detector (`sched::hardlockup`) on the calling CPU's kernel counter, whose
/// overflow interrupts the CPU whatever its interrupt-enable state and calls
/// `hardlockup::on_overflow`; returns the overflow period in counted cycles, or why the CPU did
/// not arm (`NotArmed`, which the boot log names). riscv64 takes the overflow through the SBI SSE
/// local PMU overflow event (`sse`), x86-64 as an NMI from the local APIC's performance-counter
/// entry (`idt::nmi_handler`). Called once per CPU at its bring-up, by `perfmon::arm_this_cpu`,
/// after `init`, once the CPU's timer runs, with interrupts disabled.
pub unsafe fn arm_hardlockup(state: &ArchPmu) -> Result<u64, NotArmed>;

impl ArchPmu
{
    /// Whether a configuration holds counters on this CPU.
    pub const fn configured(&self) -> bool;
}
```

---

## `shadow_stack` — `arch::current::shadow_stack`

Supervisor shadow stacks, the hardware return-address integrity of
[return-address-integrity.md](return-address-integrity.md). x86-64 runs the kernel on CET
supervisor shadow stacks when the CPU reports them and the transient-execution selection uses no
control that rewrites a return, and RISC-V on Zicfiss ones when every hart has the extension and the
firmware grants them.

```rust
/// Pages of shadow-stack memory each CPU's idle block holds: the idle thread's
/// shadow stack and the two IST stacks' (with the interrupt SSP table) on
/// x86-64; the idle thread's alone on RISC-V.
pub const CPU_PAGES: usize;

/// A fresh shadow stack, as `context::set_shadow_stack` records it.
pub struct ShadowStack;

/// Whether the kernel runs on shadow stacks. Fixed by `decide` before any
/// shadow-stack page is laid out.
pub fn enabled() -> bool;

/// Decide, on the BSP in Phase 4, whether the kernel runs on shadow stacks:
/// when the BSP reports CET shadow stacks (CPUID.(EAX=7,ECX=0):ECX[7]) and
/// the Phase-1 transient-execution selection uses no control that rewrites a
/// return (`select_mitigations`). RISC-V: when the bootloader confirmed Zicfiss
/// on every enabled hart and the boot hart's firmware turns `SHADOW_STACK` on
/// when asked, or reports it on.
pub unsafe fn decide();

/// Write a CPU's `CPU_PAGES` pages at direct-map `base` while they are still
/// ordinary memory: the idle thread's fresh shadow stack (first run at
/// `idle_entry`), and on x86-64 the interrupt SSP table and the IST stacks'
/// tokens.
pub unsafe fn init_cpu_pages(base: u64, idle_entry: u64);

/// The idle thread's shadow stack in the CPU pages at `base`.
pub const fn idle_stack(base: u64) -> ShadowStack;

/// Lay out a thread's fresh shadow stack in the page at direct-map `page`
/// while it is still ordinary memory, for a first run at `entry`.
pub unsafe fn init_stack(page: u64, entry: u64) -> ShadowStack;

/// Point the CPU at a thread's shadow stack for a first run that is not a
/// switch-in, given `context::shadow_stack_token`'s value: x86-64 loads the
/// ring-0 shadow-stack pointer register with the supervisor token, RISC-V loads
/// `ssp`. `context::switch` does it on a switch.
pub unsafe fn load_thread_token(token: u64);

/// Give the BSP's handoff stack a shadow stack of its own (Phase 5), on RISC-V
/// the overflow stack too, and on x86-64 arm the BSP's registers; `prepare_ap`
/// readies an AP to run on its idle shadow stack, on x86-64 halting when the AP
/// lacks the feature the BSP enabled. Each returns what `enable` takes: the
/// supervisor token's address on x86-64, the shadow stack's top on RISC-V.
pub unsafe fn prepare_boot_cpu(allocator: &mut BuddyAllocator, cpu_pages: u64) -> u64;
pub unsafe fn prepare_ap(cpu_pages: u64) -> u64;

/// Turn shadow stacks on for this CPU. Called from a function that never
/// returns, since no frame live before the call has a shadow copy. On RISC-V it
/// halts when the firmware refuses, or when `senvcfg` does not read back 0.
pub unsafe extern "C" fn enable(start: u64);

/// Print the shadow-stack registers for the kernel exception report, serial
/// only.
pub fn report_registers();
```

---

## `trap_frame` — `arch::current::trap_frame`

The full user-mode register snapshot saved on the kernel stack at every privilege transition.
The layout is architecture-specific; these methods let shared `syscall/` and `sched/` code
operate on frames without `#[cfg(target_arch)]`.

Every entry from user mode at which the thread can be descheduled points the thread's `trap_frame`
at the frame it built, so a thread descheduled from any such entry leaves `trap_frame` naming the
frame it resumes from, the one `SYS_THREAD_READ_REGS` and `SYS_THREAD_WRITE_REGS` act on. On riscv64
every U-mode trap builds the frame in the slot just below the kernel stack top that
`SYS_CAP_CREATE_THREAD` initialises. On x86-64 the syscall entry builds it in that slot (the syscall
dispatcher republishes it), while the interrupt and exception trampolines build it below the
hardware iret words and the stub's two pushes and publish it through `idt::publish_user_frame`. The
x86-64 entries that publish nothing deschedule nothing the thread resumes from: `#DF` and `#MC`
(IST1; they halt the faulting CPU from either ring, never a thread kill), the NMI
(IST2; it returns when it takes a pending watchdog backtrace request or the hardlockup detector's
counter overflow, and otherwise halts the faulting CPU from either ring, never a thread kill; see
[scheduling-internals.md](scheduling-internals.md#nmi_stub--nmi_handler)),
and the spurious vector 255 (`iretq` only).

**Aliasing model.** While the thread is descheduled inside an entry (blocked in a syscall,
fault-blocked, or preempted), other paths access its published frame: another thread's
`SYS_THREAD_READ_REGS` on a `Stopped` or `Blocked` thread reads it, its `SYS_THREAD_WRITE_REGS` on
a fault-blocked one writes it (`sched::with_held_frame`; on a `Created` thread it writes the first
frame into the slot below the kernel stack top), and riscv64's switch-out clears its FS/VS bits. No
path of the thread itself therefore holds a reference to the frame across
a point where it can be descheduled: every trap entry takes the frame as `*mut TrapFrame` (x86-64's
trap entries; riscv64's `trap_dispatch`, the `user_exception` and `kernel_exception` paths it
calls, and `redirect_user_fault`), and the syscall dispatcher hands each handler a
`syscall::UserFrame`, a copyable raw-pointer wrapper whose accessors (`arg`, the `set_*_return`
writers) each derive a reference for that one access. A reference to the frame is formed only for
an access or a call that cannot block, and the foreign accesses happen only while the thread is
off-CPU, so no two accesses overlap.

```rust
pub struct TrapFrame { /* arch-specific layout */ }

impl TrapFrame {
    /// Syscall number (rax / a7) and primary return value (rax / a0).
    pub fn syscall_nr(&self) -> u64;
    pub fn set_return(&mut self, val: i64);

    /// User-mode instruction pointer (rip / sepc).
    pub fn instruction_pointer(&self) -> u64;

    /// Restart support for a syscall frame (core/kernel/docs/syscalls.md
    /// § Restartable Syscalls). `rewind_syscall` points the frame at the
    /// syscall instruction and returns its address (x86-64 `rip -= 2`; RISC-V
    /// `sepc` already names the `ecall`, which `step_past_syscall` steps past
    /// only after a syscall that completed). `complete_rewound_syscall(at)`
    /// undoes it when the syscall completes instead, unless the instruction
    /// pointer was rewritten since (x86-64 `rip = at + 2` when `rip == at`;
    /// RISC-V nothing).
    pub fn rewind_syscall(&mut self) -> u64;
    pub fn complete_rewound_syscall(&mut self, at: u64);

    /// The end of a completed syscall, after its return work: step the frame
    /// past the syscall instruction, `at` being the instruction pointer at the
    /// syscall's entry, unless it was rewritten since (RISC-V `sepc = at + 4`
    /// when `sepc == at`; x86-64 nothing, since `rip` names the next
    /// instruction for the whole syscall). `syscall::dispatch` calls it.
    pub fn step_past_syscall(&mut self, at: u64);

    /// Validate and sanitize a user-supplied register snapshot before resuming
    /// it in user mode. x86-64 rejects a non-user `rip` or `rsp`, forces ring-3
    /// selectors, and clears RFLAGS privilege bits; RISC-V rejects a non-user
    /// `sepc`, clears `scause`/`stval`, leaves `sp` as supplied, and replaces
    /// `sstatus` with the first-entry value (SPIE set; SPP, SIE, SUM, MXR clear;
    /// FS and VS Off). `Err(())` maps to `SyscallError::InvalidArgument`.
    pub fn sanitize_for_user_resume(&mut self) -> Result<(), ()>;

    /// Read syscall argument `n` (rdi/rsi/rdx/r10/r8/r9 or a0..a5); 0 for n >= 6.
    pub fn arg(&self, n: usize) -> u64;

    /// Write IPC return values (primary + label, optionally a badge), and the
    /// call/recv reply variants used by the IPC fast paths. Their `counts` is the
    /// delivered count word (`syscall::ipc_delivered_counts`): the data words in
    /// bits 0 to 7, the delivered capabilities in bits 8 to 15.
    pub fn set_ipc_return(&mut self, primary: u64, label: u64);
    pub fn set_ipc_return_with_badge(&mut self, primary: u64, label: u64, badge: u64);
    pub fn set_ipc_call_return(&mut self, primary: u64, reply_label: u64, counts: u64);
    pub fn set_ipc_recv_return(&mut self, primary: u64, label: u64, badge: u64, counts: u64);

    /// Initialise the frame for first entry to user mode (entry PC + user SP);
    /// other fields must be zeroed first. `set_arg0` sets the first argument.
    pub fn init_user(&mut self, entry: u64, stack: u64);
    pub fn set_arg0(&mut self, val: u64);

    /// The TLS base a register write names (x86-64 `fs_base`, which
    /// `context::seed_tls_base` stores in the saved switch state; RISC-V `tp`,
    /// restored from the frame).
    pub fn tls_base(&self) -> u64;

    /// Put the thread's TLS base into a copy of its frame (x86-64, from the saved
    /// switch state; RISC-V nothing).
    pub fn report_tls_base(&mut self, saved: &SavedState);
}
```

---

## `sleep` — `arch::current::sleep`

What `SYS_SYSTEM_SLEEP` ([syscalls.md](syscalls.md) § `SYS_SYSTEM_SLEEP`) asks of the architecture.
The order of the checks is neutral (`syscall::sleep`).

```rust
/// Phase 6: decide whether the platform can sleep. x86-64 accepts the handover's sleep
/// registers, or drops them with one line naming the defect (`SleepRegisters::check`, against
/// the memory map and the apertures Phase 7 mints from); RISC-V reads none of them and probes
/// the firmware for SUSP.
pub unsafe fn init(
    record: &SleepRegisters,
    map: &[MemoryMapEntry],
    apertures: impl Iterator<Item = (u64, u64)>,
);

/// The operand word decoded, or `None` when a bit it does not define is set. x86-64: the two
/// `SLP_TYP` values. RISC-V: empty, from 0.
pub struct Operand;
pub fn operand(word: u64) -> Option<Operand>;

/// The capability that authorises a sleep, resolved and held for the call. x86-64: `IoPort`
/// with Use, or `Mmio` with Map and Write. RISC-V: `SbiControl` with Suspend.
pub struct Authority;
pub unsafe fn authority(cspace: *mut CSpace, handle: u64) -> Result<Authority, SyscallError>;

/// Whether `init` found a way to sleep.
pub fn can_sleep() -> bool;

/// Whether the authority covers the whole sleep control register; always on RISC-V, which has
/// none.
pub fn covers(authority: &Authority) -> bool;

/// Enter the sleep. Returns `NotSupported`, having written nothing and called no firmware,
/// until the architecture has a resume path.
pub fn enter(operand: Operand) -> Result<u64, SyscallError>;
```

---

## Module-level constants and free functions — `arch::current::*`

Cross-architecture items that live directly on the arch module rather than in a per-concern
submodule:

```rust
/// Diagnostic architecture name ("x86_64" / "riscv64").
pub const ARCH_NAME: &str;

/// ELF machine type of the userspace images the kernel loads (init/ktest)
/// (`EM_X86_64` / `EM_RISCV`); `mm::init_reloc` checks relocations against it.
pub const EXPECTED_ELF_MACHINE: u16;

/// External-interrupt id range (GSIs 0..=32767 on x86-64; ids 1..=32767 on
/// RISC-V, each the source `id - gsi_base` of an APLIC domain,
/// [abi/boot-protocol/README.md](../../../abi/boot-protocol/README.md) § riscv64
/// Interrupt Ids). `SYS_IRQ_REGISTER` refuses an id outside it
/// with `InvalidArgument`, and within it an id no discovered controller
/// implements (`irq_line_count`).
pub const MIN_IRQ_ID: u32;
pub const MAX_IRQ_ID: u32;

/// Width of the root `Interrupt` range capability minted at Phase 7, the
/// interrupt id space (32768 on both: on x86-64 `MAX_IOAPICS` I/O APICs of 256
/// pins, on RISC-V `MAX_APLICS` APLIC domains of up to 1023 sources). The
/// discovered controllers implement fewer; a range derive names the other ids,
/// `SYS_IRQ_REGISTER` refuses them, and the Interrupt teardown leaves their
/// routing untouched.
pub const ROOT_IRQ_COUNT: u32;

/// Whether the architecture has an I/O port space — `IoPort` capabilities and
/// the `sys_ioport_*` syscalls are meaningful. true on x86-64; false on RISC-V.
pub const HAS_IO_PORTS: bool;

/// Whether the architecture exposes SBI firmware — a root `SbiControl`
/// capability is minted and `SYS_SBI_CALL` is forwardable. false on x86-64;
/// true on RISC-V.
pub const HAS_SBI: bool;

/// A thread's I/O Permission Bitmap as `IOPB_PARTS` page-sized parts
/// (`IOPB_PART_BYTES` each) in separately allocated pages: two on x86-64, none on
/// RISC-V, and the generation of their bytes, a kernel-wide version that every
/// change of the bytes advances and that is never 0 or reused. Types the `iopb`
/// field in `ThreadControlBlock` uniformly.
pub struct ThreadIopb { pub parts: [*mut [u8; IOPB_PART_BYTES]; IOPB_PARTS], pub generation: u64 }
pub const IOPB_PART_BYTES: usize;
pub const IOPB_PARTS: usize;

/// Forward a call the `SYS_SBI_CALL` kernel floor admits to firmware:
/// `Ok(sbiret.value)` on success, `Err(sbiret.error)` on an SBI error (and
/// always `Err(SBI_ERR_NOT_SUPPORTED)` on x86-64, which has no SBI). Called
/// only by the neutral `syscall::sbi` handler. `SanctionedSbiCall` is
/// constructed only by `syscall::sbi::sbi_floor`, so the call is one of the
/// floor's rows.
pub fn sbi_forward(call: syscall::sbi::SanctionedSbiCall) -> Result<u64, i64>;

/// Allocate architecture-specific per-CPU tables during SMP bring-up: x86-64
/// per-AP GDT/TSS, AP IST stacks, and NMI-backtrace storage; RISC-V each CPU's
/// IMSIC identity row, halting when no valid IMSIC was reported. Phase 4, before
/// Phase 5's interrupt initialisation.
pub fn init_ap_percpu_storage(cpu_count: usize, allocator: &mut mm::BuddyAllocator);
```

The `SYS_SBI_CALL` handler's rights check and `HAS_SBI` gate are specified in
[syscalls.md](syscalls.md) § `SYS_SBI_CALL`.

These items in otherwise arch-private submodules are also contract surface, because
architecture-neutral code calls them:
`gdt::{load_iopb, permit_port_range, invalidate_all_iopbs, load_boot_segments, init_ap,
bsp_tss_ptr}`,
`platform::{console_mmio, uart_base_for_boot_info, mmio_direct_map_regions}`,
`fpu::{switch_out_save, switch_in_restore, report_save_area, init_save_area}`, `idt::load`, and
`ap_trampoline::{setup_trampoline, start_ap, firmware_start_status}` (the `gdt` items are stubs on
RISC-V); the rest of those modules is arch-private:

```rust
/// Make the TSS run a thread's IOPB (x86-64): `Some` copies its parts unless this
/// CPU's TSS already holds them at their generation, and makes the bitmap live;
/// `None`, a thread without port bindings, places the bitmap offset past the TSS
/// limit, denying every port, and writes no byte. No-op on RISC-V.
pub unsafe fn gdt::load_iopb(iopb: Option<&ThreadIopb>);
/// Permit the ports of a range that one part of a thread's IOPB covers, the part's
/// first bit being port `first_port` (x86-64); no-op on RISC-V.
pub fn gdt::permit_port_range(part: &mut [u8], first_port: u32, base: u32, count: u32);
/// Make every CPU reload its TSS IOPB before its next ring-3 port access, after a
/// thread's bitmap changed while it may be running on another CPU (an IoPort
/// binding withdrawn, or a bind of a thread other than the caller) (x86-64);
/// no-op on RISC-V.
pub fn gdt::invalidate_all_iopbs();
/// Load the BSP's GDT without its TSS and reload the segment registers from it,
/// in Phase 1, so the boot CPU runs on the kernel's own descriptors before an
/// exception can be delivered through them (x86-64; the firmware's GDT lies in
/// memory the kernel's page tables do not map); no-op on RISC-V.
pub unsafe fn gdt::load_boot_segments();
/// Load a per-CPU GDT and TSS on an AP (x86-64); no-op on RISC-V.
pub unsafe fn gdt::init_ap(cpu_id: u32, rsp0: u64, ist1_top: u64, ist2_top: u64);
/// Virtual address of the BSP's static TSS (x86-64); 0 on RISC-V.
pub fn gdt::bsp_tss_ptr() -> u64;

/// Install the exception vector on the current AP: x86-64 `lidt` of the shared
/// IDT the BSP populated; RISC-V reinstalls `stvec`.
pub unsafe fn idt::load();

/// Context-switch FPU hooks (decision and ordering in
/// [scheduler.md](scheduler.md) § What Gets Saved and Restored).
/// `switch_out_save` saves the outgoing thread's live extended state (x86-64
/// XSAVE when this CPU's `fpu_owner` names it; RISC-V when `sstatus.FS`/`VS` is
/// Dirty). `switch_in_restore` loads the incoming thread's area unless the
/// registers already hold its state.
pub unsafe fn fpu::switch_out_save(tcb: *mut ThreadControlBlock);
pub unsafe fn fpu::switch_in_restore(tcb: *mut ThreadControlBlock);
/// Report the BSP's per-thread extended-state save-area size to
/// `sched::thread_slot`, which sizes every Thread retype slot: x86-64 the
/// XSAVE size of the enabled XCR0 components (CPUID leaf 0xD); RISC-V
/// `304 + 32 * vlenb` from the boot hart's `vlenb`, halting the boot on a
/// `vlenb` of 0, above 8192, or not a power of two. Called once in Phase 5,
/// after the per-CPU install, before any Thread exists.
pub unsafe fn fpu::report_save_area();
/// Write a new thread's initial extended state into its save area of `bytes`
/// bytes, the image its first load restores: x86-64 zeroes the XSAVE
/// area (`XSTATE_BV` 0, every component initial) and writes the x87 control
/// word 0x037F and `MXCSR` 0x1F80, which XRSTOR loads whatever `XSTATE_BV`
/// holds; RISC-V zeroes it, zero being every field's initial value. Called by
/// Thread creation and by Phase 9 for init's thread.
pub unsafe fn fpu::init_save_area(area: *mut u8, bytes: usize);

/// Physical (base, size) of a boot console UART needing a dedicated `Mmio`
/// capability at Phase 7: `Some` on RISC-V (ns16550, which may also lie inside an aperture);
/// `None` on x86-64 (legacy I/O-port COM1).
pub fn platform::console_mmio() -> Option<(u64, u64)>;
/// UART physical base for Phase 1 console init: the discovered UART base (or a
/// compiled-in default) on RISC-V; 0 on x86-64 (I/O-port COM1).
pub fn platform::uart_base_for_boot_info(km: &KernelMmio) -> u64;
/// The kernel-internal MMIO regions Phase 3 maps uncacheable, each as
/// `(base, size)`: the LAPIC and every I/O APIC on x86-64, wherever they lie; on
/// RISC-V the UART, APLIC and IMSIC windows at or above `ram_ceiling`, the 2
/// MiB-rounded top of RAM (one below it lies inside the RAM direct map).
pub fn platform::mmio_direct_map_regions(
    km: &KernelMmio, ram_ceiling: u64,
) -> impl Iterator<Item = (u64, u64)> + Clone;

/// Copy the AP trampoline into the page at `trampoline_pa`; call once before
/// the first `start_ap`.
pub unsafe fn ap_trampoline::setup_trampoline(trampoline_pa: u64);
/// Start one AP (x86-64 INIT+SIPI; RISC-V SBI HSM `hart_start`). Every AP reads
/// its parameters from the one block in the trampoline page, so APs start
/// sequentially: the previous AP must be online (`APS_READY` observed) first.
/// x86-64 returns `true` whenever it returns (SIPI delivery is unacknowledged)
/// and halts through `fatal` when the kernel root page table lies above 4 GiB;
/// RISC-V orders its stores of the trampoline and the parameters before the
/// request with a data fence (`fence w, ow`), since SBI gives `hart_start` no
/// memory ordering, and returns `false` when SBI rejects the request.
pub unsafe fn ap_trampoline::start_ap(
    trampoline_pa: u64,
    cpu_idx: u32,
    hw_id: u32,
    entry_fn: u64,
    stack_top: u64,
) -> bool;
/// The firmware's state of an AP the boot CPU started, for the report of one
/// that did not come online: RISC-V `Some(Ok(status))` with the SBI HSM status
/// `hart_get_status` returns, or `Some(Err(error))` with its SBI error; x86-64
/// `None`, where nothing records a start.
pub fn ap_trampoline::firmware_start_status(hw_id: u32) -> Option<Result<u64, i64>>;
```

---

## What Is Architecture-Specific vs Architecture-Neutral

**Architecture-specific** (lives in `arch/*/`):

- Page table format and hardware manipulation
- Register file layout and context switch assembly
- Exception/interrupt vector installation
- Interrupt controller interaction (APIC / APLIC and IMSIC)
- Segment descriptors, TSS (x86-64 only)
- SMEP/SMAP enforcement (x86-64); SUM bit management (RISC-V)
- Syscall instruction handling (`SYSCALL`/`SYSRET` vs `ECALL`)
- CPU feature detection (CPUID / ISA extensions)
- Hardware RNG and cycle-counter access (RDSEED/RDRAND/TSC vs the `time` CSR)
- SMP bringup (INIT/SIPI on x86-64; SBI HSM on RISC-V)

**Architecture-neutral** (lives outside `arch/`, for example in `mm/`, `cap/`, `ipc/`, `sched/`,
and `syscall/`; the one neutral module under `arch/` is `arch::nospec`, the arch-neutral forms of
§ `speculation`, kept beside the primitives they wrap):

- Buddy allocator algorithm
- Retype allocator and the page pools behind address spaces and CSpaces
- CSpace slot storage, lookup, and growth
- Capability derivation tree and revocation algorithm
- Endpoint, notification, event queue, and wait set objects
- Thread control block structure (except the arch-typed `saved_state`, `trap_frame`, and `iopb`
  fields)
- Run queue management, priority levels, and time-slice accounting
- Load balancing decisions
- Syscall dispatch table and argument validation
- Init process creation and initial CSpace population

---

## Adding a New Architecture

A new architecture port MUST:

1. Create `core/kernel/src/arch/<arch>/` with the module files listed above
2. Define every function in the dispatch surface — the build catches a missing item only
   where neutral code calls it; check by hand the items the preamble lists as having no
   neutral caller
3. Add a custom target JSON in `xtask/targets/`
4. Add a linker script in `core/kernel/linker/`, name it in `Arch::kernel_linker_script`
   (`xtask/src/arch.rs`), and include it in `core/kernel/src/main.rs`
5. Add the `#[cfg]` branch in `core/kernel/src/arch/mod.rs`
6. Add the target to the workspace build configuration

Changes to shared kernel code MUST NOT be made to satisfy an architecture port. If
implementing a surface function requires a shared-code change, that change MUST be proposed
as a modification to this document and the surface definition.

The existing x86-64 implementation is the reference. Where RISC-V diverges in the current
implementation, comments explain why. New ports should document deviations from the reference
equally clearly.

---

## Summarized By

[core/kernel/README.md](../README.md), [Kernel Entropy Subsystem](entropy.md),
[Kernel Initialization Sequence](initialization.md), [Scheduler Internals](scheduler.md),
[SMP Scheduling and Locking Invariants](scheduling-internals.md),
[Syscall Interface Specification](syscalls.md),
[Device Management](../../../docs/device-management.md),
[Platform Requirements](../../../docs/platform-requirements.md)


