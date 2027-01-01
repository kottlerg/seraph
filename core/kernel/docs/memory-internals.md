# Memory Subsystem Internals

This document covers the implementation of the kernel's memory subsystem. The design
goals (higher-half layout, buddy allocation, retype-backed kernel objects, W^X
enforcement, TLB management) are specified in
[docs/memory-model.md](../../../docs/memory-model.md). This document describes how
those goals are realised in code.

The memory subsystem comprises seven components:

1. **Buddy allocator** — boot-time physical frame allocation
2. **Kernel object memory** — objects carved out of Memory capabilities by retype,
   and the page pools behind address spaces and CSpaces
3. **Address space management** — per-process virtual address space objects
4. **TLB management** — local invalidation, tagged (PCID/ASID) no-flush context
   switch with a full-flush fallback, and SMP shootdown
5. **Instruction-fetch synchronisation** — the fence that makes code written through a
   data path visible to instruction fetch on every CPU
6. **Kernel stack allocation** — idle stacks from the buddy, every other stack from
   the thread's own slab
7. **Page table node ownership** — which page-table pages belong to an address
   space's pool and which the kernel lends

---

## Buddy Allocator (`mm/buddy.rs`)

### Data Structures

The buddy allocator manages physical memory as a set of power-of-two-sized blocks.
The implementation supports orders 0 through `MAX_ORDER` (inclusive), where an
order-`n` block contains 2^n contiguous 4 KiB pages.

Free-block links are intrusive: the first 16 bytes of every free block hold a
`FreeHeader` naming the next free block of the same order and the block's own order. The
allocator reaches a header through its `PhysWindow`, the direct physical map in the kernel, so
it is populated only once that map is live: Phase 2 records the surviving free ranges, and
`mm::init::populate_buddy` adds them as the first act of Phase 3
([initialization.md](initialization.md) § Phase 3: Kernel Page Tables). The bootloader's
tables do not map free RAM ([core/boot/docs/page-tables.md](../../boot/docs/page-tables.md)
§ What Gets Mapped), so no earlier population is possible; an allocation before population is
a boot-order defect and halts the kernel.

```rust
pub struct BuddyAllocator<W: PhysWindow = DirectMap>
{
    /// Head block address for each order's free list (0 = empty list).
    free_lists: [u64; MAX_ORDER + 1],
    // ... the page counters, the populated and Phase-7 seal flags, and the window
}
```

Physical frame 0 never enters the allocator, so address 0 ends a list. No metadata lives
outside the free pages: the number of free blocks, and so the RAM the allocator can manage, has
no bound of its own, and the allocator costs no memory per GiB. The struct is
all-zero-constructible and lives in BSS. Only blocks on a free list carry a header: a merge
clears the header of every buddy it absorbs, and `alloc` zeroes the header bytes of the block it
returns, so no free-list link survives into an allocated block; the Phase 7 drain hands blocks
out with their headers in place, and its caller zeroes every drained extent before minting it
([cross-boundary-disclosure.md](cross-boundary-disclosure.md) § Kernel state in donated
memory).

`MAX_ORDER` is 11 (largest single block: 2048 pages = 8 MiB). It bounds no allocation made
through `alloc_contiguous`, which serves a boot-time request larger than one block from a run of
address-adjacent `MAX_ORDER` blocks, found by sorting that order's free list, and returns the
run's unused tail to the free lists. The per-CPU boot slabs (`sched::alloc_per_cpu_slab`, which
sizes each from its `sched::PerCpuSlab` descriptor), the IRQ routing table (`irq::init_table`,
which holds the wired lines and one delivery gate per CPU), and the RAM-sized
tables (the frame map's and the `CSpace` registry's chunk tables, the tag pool) are allocated
through it by `sched::alloc_zeroed_slab`, so neither a CPU count nor a RAM size is capped by the
largest block; a boot that finds no long enough run halts naming the slab.

### Zone Management

The allocator manages a single zone: one `BuddyAllocator` instance covering all
usable RAM. It has no zone concept. Physical-address-range constraints (e.g.
DMA reachability) are not a kernel concern; they belong to devmgr and the
userspace memory authority, per [docs/memory-model.md](../../../docs/memory-model.md) § Buddy
Allocator.

### Allocation and Deallocation Properties

**Allocation:** Serves the requested order from the free list of that order. If empty,
splits a larger block from the next available order, inserting the unused half into
the appropriate free list. This is O(MAX_ORDER) in the worst case and near-O(1) for
well-behaved workloads.

**Deallocation and coalescing:** On free, the buddy address is computed via XOR of
the block address with its size (buddy pairs differ in exactly one bit). If the buddy
is free, the two blocks are merged and the process repeats at the next order, at most
MAX_ORDER times. Each merge removes the buddy from its order's free list by a linear search
of that list (`remove_block`), so a free costs up to MAX_ORDER levels, each linear in that
order's free-list length. Coalescing eliminates long-term fragmentation.

**Drain:** `drain_coalesced` empties every free list into one chain, sorts it by address with
a bottom-up merge sort over the intrusive links (no buffer), and hands the free memory to its
caller as maximal contiguous `(base, size)` extents. The extent count therefore follows the
fragmentation of free RAM, not its amount; a caller capacity too small for it is reported with
the full count. The drain takes a cut function and cuts each coalesced extent at every boundary it
names inside the extent (`for_each_piece`), in address order; Phase 7 passes the NUMA range
boundaries (`numa::next_boundary`), so no drained extent spans two nodes, and a call with no
boundaries emits the maximal runs.

**Count:** `coalesced_extent_count` returns the number of extents `drain_coalesced` would emit
without draining: it sorts the free blocks into the same chain, counts the maximal runs, and
pushes every block back onto the free list of its order, so the same blocks stay free at the same
orders and the free page count is unchanged. It takes the same cut function and cuts each run the
same way, so the count equals the drain's under any cut. Phase 7 sizes the `InitInfo` region from
this count before it reserves the region and drains the rest into it
([initialization.md](initialization.md) § Phase 7: Capability System).

### Thread Safety

The allocator is protected by a single spinlock (`FRAME_ALLOC_LOCK`, taken by
`mm::with_frame_allocator`); a wait for it longer than `bounded_wait::DEADLOCK_BUDGET_US` of elapsed
time halts the kernel naming the lock. It serves boot only: the Phase 7 drain empties it, and `seal`
arms a debug tripwire on later frees, so no runtime path allocates from it and contention is not a
concern.

---

## Kernel Object Memory (`cap/retype.rs`)

The kernel runs no heap and no `GlobalAlloc`
([docs/memory-model.md](../../../docs/memory-model.md) § Kernel Object Memory). Every kernel
object — the slot pages of a CSpace, thread control blocks, endpoints, notifications, event
queues, wait sets, address spaces, CSpaces, and Memory objects themselves — is carved out of
a Memory capability by retype: the body is constructed in place at the offset the retype
allocator returns, its header records the source, and the bytes go back to that source when
the object's reference count reaches zero, whether a capability (deleted, or removed by a
revoke) or a kernel-internal owner releases the last reference (see
[capability-internals.md](capability-internals.md) § Kernel Object Reference Counting). The
objects the boot mints are retyped from the SEED reserve, pinned at the Phase 7 handoff from
the front of the largest extent drained from the buddy allocator
([initialization.md](initialization.md) § Phase 7: Capability System). The bodies of
the `sys_memory_split` tail and of Mmio, IoPort, Interrupt, and narrowed SchedControl
derivations are placed in the body arena of the `CSpace` the call inserts into, and per-thread
port-binding tables in pages of the bound thread's `CSpace`, each funded from that `CSpace`'s pool
([capability-internals.md](capability-internals.md) § Body Arena); every other userspace object
comes from the capability a `SYS_CAP_CREATE` or `SYS_CAP_CREATE_THREAD` call names. Address spaces
and CSpaces additionally own a page pool for their page tables and slot pages
([capability-internals.md](capability-internals.md) § Page Pools).

The retype allocator (`core/kernel/src/cap/retype.rs`) rounds each request to a size class: two
sub-page classes of 128 and 512 bytes, or a page multiple. A sub-page request is placed from its
class's free list, else at the bump cursor, else, once the bump cursor cannot fit the request, in
one page taken from the page free list and cut into that class's slots. A page-multiple request is
placed from the page free list, else at the bump cursor. The page free list is kept in ascending
address order, a freed block merging with the free blocks on either side, so it holds one node per
run of free pages and a first-fit walk visits at most `size / PAGE_SIZE` nodes; a node that starts
below its predecessor's end, or lies outside the object, is corruption, which the walk reports once
per boot and stops at. The carve keeps freed page blocks usable by sub-page requests (SEED's, for
one, become page blocks when init's bootstrap objects return to it at init's reap). Free bytes held
in the other sub-page class, or in sub-page slots for a page-multiple request, are not placeable, so
a request can still fail while the object's `available_bytes` counts enough bytes. A carve is
permanent while the object holds a live retype (only the drain reset, when every retyped byte is
freed, undoes it, and SEED never drains, as it is pinned), so the carve trades page blocks for
sub-page capacity. A carve happens only once the bump cursor cannot serve the class, so the bump
frontier is by then spent and the class's free list empty: without the carve, the sub-page request
fails instead.

Every byte a free returns is zero before it rejoins the allocator. `retype_free` zeroes what it
frees. The callers of `retype_free_runs` (a dead pool's donations) zero every byte before the call,
and those of `retype_free_cleared` (an object's caller-sized storage) every byte past the first
page, which it zeroes itself; they do it with `clear_freed`, at most 16 pages a step. The bump
cursor moves back below freed bytes when a free sits at the frontier and when the last retyped byte
returns (the drain reset), and `SYS_MEM_MAP` maps any range at or above the cursor, so without the
clear the holder of the Memory capability would read the dead object's state
([cross-boundary-disclosure.md](cross-boundary-disclosure.md) § Kernel state in donated memory). The
clear runs before the free takes the object's locks, in batches of 16 pages with the interrupts
pending on the CPU taken between batches, so the clear masks interrupts for one batch at a time
whatever the free's size. `SYS_MEMORY_ZERO`, `SYS_MEMORY_WRITE` and `SYS_MEMORY_COPY`, which zero,
write and copy into a holder's pages above the cursor through the direct map, use the same batch
(`cap::retype::CLEAR_BATCH_PAGES`; [syscalls.md](syscalls.md) § `SYS_MEMORY_ZERO` (79),
§ `SYS_MEMORY_WRITE` (83), § `SYS_MEMORY_COPY` (84)). The only kernel-written bytes left in free
space are the allocator's own free-list words, written after the clear: a free sub-page slot's first
8 bytes (the next slot's offset) and the 16-byte header (page count and next run's offset) at the
start of every free block on the page list, each list ending at an all-ones sentinel. A freed block
that joins the free run below it gets no header of its own; when it joins the free run above it,
that run's header stays inside the merged run until its pages are retyped again. They are region
offsets and counts, which carry no address, and the drain reset leaves them in place.

Retype and pool allocation are fallible and MUST be handled as fallible at every
call site; there is no allocation that cannot fail
([docs/memory-model.md](../../../docs/memory-model.md) § Kernel Allocation is Fallible).

---

## Frame Map Table (`mm/frame_map.rs`)

The frame map table holds one 32-bit word per 4 KiB frame of RAM: the frame's count in bits 0 to
30, and its shared-text mark in bit 31 (Shared-text mark below). The count's invariant is:

> **A frame's count is at least the number of user leaf PTEs, in every address space, that name
> it or that some CPU may still use from its TLB; a count of zero means no CPU can reach the frame
> through a user mapping.**

Every path that installs or removes a user leaf keeps it, on both architectures, and the paging
code's comments refer here rather than restate it:

- **Install.** `Edit::map` raises the new frame's count before the leaf is written, so the count
  covers the leaf from the moment any CPU can walk it, and `Edit::map_group` raises the counts of
  all 16 frames of a group before it writes any leaf and lowers them again when it writes none
  (§ NAPOT Contiguity (RISC-V)). These two functions back every user mapping: `SYS_MEM_MAP`,
  `SYS_MMIO_MAP`, and the Phase-9 bootstrap maps of init's address space. Each refuses a page
  outside the user range `[USER_VA_FLOOR, user_va_top)`, or a group with any page outside it, before
  a count is raised, so no path installs a leaf below the floor
  ([docs/memory-model.md § Userspace Layout](../../../docs/memory-model.md#userspace-layout)).
- **Replace and remove.** An edit that replaces or clears a present leaf lowers the old frame's
  count after the invalidation the change owes has completed, at the edit's end or, when a piece's
  batch of such frames fills, when the batch is drained (§ Edits of an Address Space). The release
  takes proof of that invalidation, so none can precede it.
- **Teardown.** An address space's teardown lowers the count of every frame its user half still
  maps (`AddressSpace::release_frames_step`, a read-only walk of its page tables). It runs only
  after every bound thread is stopped and `wait_until_aspace_inactive` confirms no CPU has the
  space loaded; the space's stale TLB entries are then unusable, since a reissued PCID/ASID is
  flushed before the space that claims it runs. The tables are as many as the owner mapped, so
  each step of the teardown takes one leaf table, 512 frames at most, and the pending interrupts
  are taken between two steps (capability-internals.md § Teardown).

The count belongs to the frame, not to a Memory object, so it follows the frame through
derivation, split, merge, and the free of the object that mapped it.

**Retype check.** `retype_allocate` publishes its advanced bump cursor, issues a `SeqCst` fence, and
reads the counts of every page the advance covers; any nonzero count restores the cursor and fails
the retype with `OutOfMemory` before the ledger, free lists, or region bytes change. `SYS_MEM_MAP`
pins its range first (raises each frame's count), issues a `SeqCst` fence, then reads the cursor and
refuses a range below it; the pins drop when the call returns, after each installed leaf has raised
its own count. With the fences on both sides, of a racing retype and map at least one observes the
other, so a page is never both carved and mapped. `SYS_MEMORY_ZERO`, `SYS_MEMORY_WRITE` and
`SYS_MEMORY_COPY` make the same pin, fence and cursor read for each 16-page batch before they store,
so a page is never both carved and stored to. `SYS_MEMORY_COPY` makes them for the frames of both
its Memory objects, each against its own cursor. `SYS_MEMORY_WRITE` also pins each source page's
frame, under the caller's `pt_lock` while the leaf that names it is present, and reads the frame
after the lock is released: the frame's count has stayed nonzero from the leaf to the pin, so no
retype carves the frame while the copy reads it. Retypes served from a free list need no check:
their bytes lie below the cursor, which no mapping can reach once the cursor has passed them, and
the cursor passed them only after the check.

**Revoke check.** `SYS_CAP_INFO` with `CAP_INFO_MEMORY_MAPPINGS` sums a Memory region's counts, so a
server that hands a page out can tell when the client's mappings are gone. For that, a revoke of the
client's capability must stop new mappings, including a `SYS_MEM_MAP` already past its first handle
lookup. After pinning its frames and fencing, `SYS_MEM_MAP` resolves the Memory handle a second
time, and it refuses the map with `InvalidCapability` if the slot no longer names the same object. A
revoke clears the slot before the issuer's later `CAP_INFO_MEMORY_MAPPINGS`,
which fences before it reads the counts. Either the second lookup sees the cleared slot, or the
issuer's count sees the pins and then every leaf the map installs. `SYS_MEMORY_ZERO`,
`SYS_MEMORY_WRITE` and `SYS_MEMORY_COPY` resolve their handles again for each batch, after their
pins and fence, and store only when each slot still names the same object with Map and Write (a
copy's source with Map): either the revoke stops the next batch, or the issuer's count sees the
pins of the batch in flight, which drop only after its stores, so a server that waits for a zero
count sees no later write to the pages. The query reads one count per page of the window it names,
at most 512 pages of the region; a larger region is read window by window.

**Text-write check.** `SYS_THREAD_WRITE_MEM` with `THREAD_MEM_TEXT` writes a page the thread's
leaf makes read-only only when the leaf's grant holds Write or Execute (§ Leaf Grant) and its
frame's count is exactly 1 with no shared-text mark, both read in one load of the frame's word
under the target space's `pt_lock` with the leaf present
(`mm::address_space::thread_mem_write_check`). By the invariant,
a count of 1 means no other user leaf names the frame when the count is read. The count can exceed
the leaves (a `SYS_MEM_MAP` pin, or a removal whose lowering waits for its invalidation), so such a
write can be refused while the frame is, or is about to be, mapped once. The check sees the
mappings that exist when it reads the count: the target's `pt_lock` does not serialise another
space's `SYS_MEM_MAP`, so a mapping of the frame that another space makes while the write runs can
observe the written bytes, as it would had it been made just after the write. An untracked frame
counts zero and is refused.

**Shared-text mark.** `SYS_MEM_MAP` with `MAP_SHARED_TEXT` marks every frame of its range, so a
frame whose only mapping is a shared image page still refuses a text write: the text-write check
refuses a marked frame whatever its count. The call marks the frames once every check has passed,
while its pins hold their counts and before it installs any leaf, so a call a check refuses marks
nothing; one that runs out of memory partway leaves the mark on each frame of its range that a
mapping still holds when its pins go.
The mark lives in the word beside the count, and three steps change the word, each one
compare-and-swap (`mm::frame_map`): a raise adds one to the count and keeps the mark, and is
refused at the count's ceiling; a mark sets the bit only on a nonzero count; a lowering takes one
from the count and keeps the mark, except the lowering that takes the count to zero, which clears
the whole word. A mark therefore stands on no frame without a count, and once set it lasts until
the frame's count falls to zero, whatever mappings were made in between, with or without the flag:
a frame mapped both ways stays marked while any of its mappings lives. A racing flagged map and
last unmap of one frame order their two steps on the word: the unmap's lowering either finds the
map's pin and keeps the mark, or clears the word before the pin, which the mark then follows. A
frame's next life, after its count reaches zero and a retype or another map takes it, starts
unmarked. The text-write check holds the target's `pt_lock` with the target's leaf present, so
the count it loads includes that leaf. When the leaf came from a flagged map, the mark was set
before the leaf was written and cannot be cleared while the leaf counts. A removal lowers the count
only after its invalidation (Remove above), so no stale TLB entry outlives the mark. The steps'
outcomes on every word are proved by the bounded proofs of `mm::frame_map`, and every order of
the steps of two maps and an unmap by a host test there.

**Storage.** The table is two-level: a chunk table with one pointer per GiB below the top of DRAM,
allocated from the buddy, each pointer naming a 1 MiB buddy block of 262144 counters. Phase 4 sizes
the chunk table from the DRAM span and allocates a chunk for every GiB a DRAM-typed memory-map entry
touches, before the Phase-7 drain, so the table costs 8 B per GiB of span plus 1 MiB per GiB that
holds RAM (0.1%; 1 MiB on a 512 MiB guest), with no ceiling of its own. A frame in a GiB with no
chunk, device memory or a hole between RAM ranges, is untracked: its count never moves and reads as
zero. A count saturated at 2^31 - 1, its field's ceiling, refuses a further map with
`OutOfMemory`.

**Cost.** Each user leaf install and each removal performs one `SeqCst` read-modify-write on its
frame's count; `SYS_MEM_MAP` adds a pin and an unpin per page (two more), and a map or unmap of a
single page adds one page-table translation under `pt_lock` to learn the replaced or removed frame.
`MAP_SHARED_TEXT` adds one more read-modify-write per page, its mark.
A retype that advances the bump cursor reads one count per page it covers.

---

## Address Space Objects (`mm/address_space.rs`)

### Structure

Each process virtual address space is represented by an `AddressSpace` object:

```rust
pub struct AddressSpace
{
    /// Physical address of the root page table frame (PML4 or PML5 / RISC-V root).
    root_phys: u64,

    /// Virtual address of the root frame (via the direct physical map).
    root_virt: u64,

    /// Set of CPUs currently running threads in this address space (bit N = CPU
    /// N has this AS active). Queried by TLB shootdown to pick IPI targets.
    active_cpus: AtomicCpuMask,

    /// CAS spin lock serialising page-table modifications. Does NOT disable
    /// interrupts (shootdown needs IF=1 to deliver IPIs); preemption is held off
    /// by the caller.
    pt_lock: AtomicBool,

    // ... hardware tag state (`tag`, `tag_gen`, `tlb_gen`) and the
    // terminal-end observer state (`death_observers`, `death_lock`, ...)
}
```

Its wrapper object, `AddressSpaceObject`, holds the page pool the tables come from and the head
of the demotion stack (`demote_head_phys`), the leaf tables that large leaves replaced, which
changes only under `pt_lock` (§ Large Leaves).

The terminal-end observer state (the `death_observers` chain of observer nodes,
`ended`, `end_reason`) changes and is read only under `death_lock`: the bind
(`sys_cap_bind_death`) pushes a node, drawn from the observing queue's pool, under it, and
the terminal-fault path and `sys_aspace_exit` record the first end and, on that end alone, read the
chain head under it before the ending thread's `Exited` commit (`record_aspace_end`; a later
end reads none, so the space's observers are posted once), then walk the chain and post
outside it after the commit (`post_aspace_death_notification`; a linked node's links never change
until the teardown takes the chain), and `SYS_CAP_INFO`'s `CAP_INFO_ASPACE_END` reads
the retained reason under it (`AddressSpace::retained_end`).

### Lifecycle

1. **Creation** (`SYS_CAP_CREATE`): carve a slab from the source
   Memory cap; page 0 holds the wrapper object, the in-place `AddressSpace`, and
   right after it the address space's active-CPU set (`cpu_count.div_ceil(64)` words,
   `attach_active_cpus`; `ACTIVE_CPU_WORDS_FIT` checks the page holds it at `MAX_CPUS`),
   page 1 the zeroed root page table with the kernel higher half mapped (root
   entries 256–511 copied from the active root, so every address space shares the
   kernel's lower-level tables), and the remaining
   pages seed the page-table pool.

2. **Use**: threads reference the `AddressSpace` via their TCB. When scheduled, the
   scheduler calls `AddressSpace::activate` to switch the hardware page table (see
   Context Switch TLB Handling below).

3. **Modification** (`SYS_MEM_MAP`, `SYS_MEM_UNMAP`, `SYS_MEM_PROTECT`): acquire `pt_lock`, edit
   the tables through `mm::page_table::UserTables` (`map`, `unmap_span`, `protect`), then perform
   TLB management (see TLB Management section below). Each takes this CPU's pending interrupts
   between its 2 MiB pieces (§ Interrupt Windows of the Mapping Syscalls).

4. **Destruction**: when the address space's reference count reaches zero (see
   [capability-internals.md](capability-internals.md) § Kernel Object Reference
   Counting), the frame-map count of every frame its user half still maps is lowered
   (`release_frames_step`; see Frame Map Table above), then every
   donation to its page-table pool — the create-time slab included, with the root
   table and the `AddressSpace` itself — is returned to its source Memory cap
   wholesale (see Page Table Node Ownership below and
   [capability-internals.md](capability-internals.md) § Teardown).

### Fork-Like Operations

Seraph does not provide a `fork()` equivalent. New address spaces are created empty
and populated by the process loader. The kernel implements no copy-on-write. Shared memory
is established by mapping the same memory capability into multiple address spaces; memmgr
does so for a memory object, and gives a private attachment of one its own copy of a page
when the page is first written
([services/memmgr/docs/memory-pool.md](../../../services/memmgr/docs/memory-pool.md#memory-objects)
§ Memory objects).

### Edits of an Address Space

One object changes a live user address space's page tables: `mm::page_table::Edit`, over one page or
one piece of a span. The functions of `UserTables` that change a table are private to
`mm::page_table`, so every map, unmap, protect, promotion and harvest goes through it. Outside it
are the teardown walk, which only reads the tables of a space no CPU runs (§ Frame Map Table), and
the kernel root's functions (`mm::paging`), whose tables are no user space's.

An edit takes `pt_lock`, writes entries, and records what it then owes: the invalidation, and the
frames of the leaves it replaced or cleared. It settles both when it ends, on every exit, in this
order:

1. The invalidation: the `tlb_gen` bump, a local flush where this CPU's is still owed, and the
   shootdown (§ SMP TLB Shootdown); or the local flush alone, where no other CPU is owed.
2. Preemption is enabled again. It is disabled from the edit's start, since a shootdown needs it.
3. The counts of the old frames fall (§ Frame Map Table).

The order is a matter of types. A frame's release, and the reuse of a table a promotion replaced,
take a `Flushed`, which only the settling of an edit's invalidation returns.

What an edit owes (`Owed`), each covering the ones before it, but that leaves elsewhere, which only
a one-page edit owes, do not cover leaves here, which only a piece owes:

- **Nothing**, after a Fresh rewrite or a one-page Widen rewrite (§ SMP TLB Shootdown), an unmap or
  a withdrawal that cleared no leaf, a look for a mapping's pages, or a harvest that split no large
  leaf. All of these but the harvest owe leaves while an edit whose span meets theirs has its
  invalidation still to come (below).
- **Leaves here**, after a Widen rewrite in a piece: the span's leaves on this CPU.
- **Leaves elsewhere**, after a one-page Replace rewrite or a one-page unmap that cleared the page:
  the page's leaf on every other CPU.
- **Leaves**, after a Replace rewrite in a piece, or a span unmap or a withdrawal that cleared a
  leaf: the span's leaves on every CPU.
- **Tables**, after a span unmap that freed one: the span's leaves, and the cached entries that
  named the table, on every CPU.
- **The space**, after a promotion, or a harvest that split a large leaf: every translation of the
  space on every CPU.

A piece flushes no page as it writes it: what this CPU is owed waits for the settling with the rest,
so a piece makes one invalidation, plus one each time its batch fills (below), and a piece of Fresh
pages none. Where a CPU may cache a not-present entry (`CACHES_NOT_PRESENT_ENTRIES`: riscv64), its
access to such a page can fault once, on this CPU as on every other, and the retry of § SMP TLB
Shootdown answers it. A flush instead would be, above the ceiling below, one of every translation
the hart holds, to spare a fault on the few pages it touched while they were unmapped.

A one-page edit drops this CPU's translation of its page as it writes the leaf, for one instruction.
A Fresh page is flushed so only where a CPU may cache its not-present entry: a one-page map often
answers a fault on that page, which has just put the entry there.

The invalidation of a span takes the narrowest form that covers it (`page_table::edit::flush_for`):
one page's leaf, under the space's tag; the span page by page, up to `RANGE_FLUSH_CEILING_PAGES`
(32) pages; the whole space above that. A freed table takes the per-page form only where a per-VA
invalidation also drops the entries that name tables (§ TLB Management).

A piece collects the old frames as runs of contiguous frames in a batch of `RELEASE_RUNS` (16). When
the batch fills, the edit settles its invalidation there, lowers the counts, and goes on.

An edit releases `pt_lock` before it waits for other CPUs, except where it reuses a table, which no
CPU may still walk, and where its release batch fills within one hold:

- **A span unmap that freed a table** settles under the lock. The frame is handed out again only
  under the lock, so no CPU reuses it before every CPU has dropped the entry that named it.
- **A promotion** settles under the lock, since it then reads and keeps the tables it replaced
  (§ Large Leaves).
- **An edit that clears a whole piece under one hold**, a span unmap (`Edit::unmap_span`) or the
  withdrawal of an `Mmio` mapping (`Edit::unmap_if_phys`), settles under the lock each time its
  release batch fills, for the leaves cleared so far: up to 31 times for a 2 MiB piece of scattered
  frames. What it still owes at the end it settles after the release, unless it freed a table.

The contended `pt_lock` path waits with interrupts enabled, so a CPU that waits for the lock still
answers the shootdown.

**Edits whose invalidation is still to come.** Between the release of the lock and the end of its
invalidation, an edit's change is in the tables while other CPUs still use what it replaced. A
second edit can find the page so: an unmap or a withdrawal finds it cleared, a map finds it empty, a
protect finds the rights it asks for, and the look for a page of an `Mmio` mapping
(`Edit::maps_if_phys`), whose record is given up when it finds none, finds another frame. Each
changes nothing another CPU can cache and would owe nothing, yet its caller may take its return to
mean that no CPU uses the old translation. So the space records the span of each edit that made a
change and has its invalidation still to come (`AddressSpace::in_flight`,
`mm::page_table::SpansInFlight`). Such an edit records its span before it releases the lock and
removes it once the invalidation has returned. An edit that changed nothing looks at the recorded
spans under the lock (`Edit::release`): when one shares a page with its own span, it owes the leaves
of its own span, on this CPU too unless it has flushed them there. It records nothing for that,
since the span of the edit that made the change stays until no CPU uses what it replaced. If it did,
edits that overlap and change nothing would make each other owe without end.

When no recorded span meets the edit's own, no CPU uses an older translation of its span than the
tables hold:

- An edit changes no translation outside its span, the one it records. An unmap, a protect and a map
  write only leaves of the span. Where they first demote a large leaf or take a contiguity group
  apart (§ Large Leaves, § NAPOT Contiguity (RISC-V)), and where a promotion or a harvest replaces a
  whole window, the pages outside the span keep their frame and their rights, so an entry another
  CPU still holds for them is as good as the new one. A table is freed only when none of its entries
  is in use.
- Every earlier change that left an older translation in use was made under the lock, by an edit
  that then either settled under the lock, before the reader could take it, or recorded its span
  under the lock, where the reader, which took the lock later, sees it. The changes that do neither
  leave none: a Fresh or a Widen rewrite, and a harvest, which keeps every frame and its rights.
- The span is the whole one the edit covers, not the pages it has changed so far, and it stays
  through every later hold of the lock by the same edit until its invalidation has returned.
- A reader that no longer sees a span sees its removal, a Release the reader's Acquire load pairs
  with, and that comes after every CPU has answered.

The record has one word that names the slots in use, which is all that an edit reads when no
invalidation is to come, and 32 slots (`SPANS`), each one word: the address of the span's first
page, with the page count in the bits below it. A CPU has at most one span recorded, since
preemption is disabled from the record to the removal, so a machine of 32 CPUs or fewer never runs
out, and a slot comes free without any thread having to run. An edit that finds no slot is counted
instead, and every edit that changed nothing owes while that count is not zero. The other answer to
a full record, settling under the lock, would make each edit of the space wait for that edit's
shootdown.

So a map of empty pages beside another CPU's unmap interrupts no CPU, unless their spans meet or
more than 32 CPUs edit the space at once.

### Interrupt Windows of the Mapping Syscalls

A syscall runs with interrupts masked, and the pages of `SYS_MEM_MAP`, `SYS_MEM_UNMAP`,
`SYS_MEM_PROTECT` and `SYS_MMIO_MAP` are as many as the caller names: up to the Memory object's
size, or the whole user range for an unmap or a protect, mapped or not. Each page costs a page-table
walk and a leaf write. So each call works in the 2 MiB-aligned pieces of
`mm::address_space::region_pieces` (`syscall::long_call::in_pieces`), each at most one leaf table,
`MAPPING_BATCH_PAGES` (512) pages, and between two pieces takes this CPU's pending interrupts
(`cap::object::interrupt_window`) and reads its return work (`long_call::stops_after_batch`). A call
masks interrupts for one piece at a time: a TLB-shootdown or wakeup IPI sent to the CPU is
acknowledged, and its timer tick taken, between two pieces. When the return work holds work that may
not wait for the rest of the call, the call ends as a continuation, and its return to user mode
switches, stops or delivers ([syscalls.md](syscalls.md) § Continued Syscalls). No lock and no pin is
held from one piece to the next.

- **Leaf pieces.** `SYS_MEM_MAP`, `SYS_MMIO_MAP` and `SYS_MEM_PROTECT` write a piece's leaves page
  by page in one `Edit` (§ Edits of an Address Space): each page's leaf is written under its own
  `pt_lock` hold, and the invalidation that replaced, narrowed and widened leaves owe is made for
  the piece at its end, and once more each time its release batch fills. `SYS_MEM_MAP`'s mapping
  loop (`syscall::mem::map_range`) maps a whole 16-page group in one step where it can (§ NAPOT
  Contiguity (RISC-V)). A call of one page is an edit of that page: `SYS_MEM_MAP` makes it with
  `Edit::map_page`, `SYS_MEM_PROTECT` with `Edit::protect_page`, and `SYS_MEM_UNMAP` without
  `MEM_UNMAP_RECLAIM_PTS` with `Edit::unmap_page`. A call whose span lies in one piece
  (`mm::address_space::in_one_piece`) makes that piece with no piece walk.
- **`SYS_MEM_MAP`'s Memory read lock.** The Memory object's read lock orders each piece against a
  split (`SYS_MEMORY_SPLIT` shrinks the object under the write lock). Under one hold a piece's
  frames are pinned and its bound, base and retype-cursor checks made final (§ Frame Map Table,
  Retype check), and the lock is released before the piece is mapped. The pin loop covers one piece,
  so the hold masks a waiting writer for one piece at most: a split or a merge waits on the write
  lock with interrupts masked, before it takes the derivation lock
  ([scheduling-internals.md](scheduling-internals.md) § Lock Hierarchy), so a hold across the whole
  span, whose length the caller chooses, would mask that CPU for the whole call, and with it a CPU
  that waits for the other object's lock, which a waiting merge can already hold. From there the
  piece's pins, held until the piece is mapped, order it against each party the lock ordered it
  against: a retype's `any_mapped` check sees them, on this object or on a tail split off it later;
  a revocation is ordered by the handle lookup each piece makes after its pins (Revoke check); and a
  split reads neither mappings nor pins, so a split that lands while the piece is mapped leaves what
  the same split after the piece leaves, and the next piece's checks see it. A split that shrank the
  object below a later piece fails that piece's checks and ends the call, the pages of the earlier
  pieces mapped, as `SYS_MEM_MAP` documents. The pins drop on every exit, with no lock held, a
  failed piece's included.
- **The frame pins.** The pin loop, the shared-text marks of `MAP_SHARED_TEXT` and the unpins, one
  frame-map read-modify-write per frame each, cover one piece each and open no window.
- **Region walks.** `SYS_MEM_UNMAP` (`Edit::unmap_span`) and the withdrawal of a freed Mmio object's
  mappings (`AddressSpace::unmap_region_if_phys`, over `Edit::unmap_if_phys`) walk their span in the
  same pieces: each piece is one edit and one `pt_lock` hold, and is followed by a window with no
  lock held. An unmap passes over an absent table whole. With `MEM_UNMAP_RECLAIM_PTS` the walk frees
  every table its span leaves empty: a piece frees its leaf table when it empties it, and the upper
  tables when their last child goes, and a large leaf whose window lies wholly in the span is
  cleared whole, its demotion-stack frame freed to the pool (§ Large Leaves). Without it every table
  stays: a large leaf is demoted to its leaf table first, which the clear leaves linked. A piece
  of an unmap that cleared no leaf and freed no table invalidates nothing, unless an edit whose span
  meets the piece has its invalidation still to come (§ Edits of an Address Space).
- **Promotion.** `SYS_MEM_MAP` and `SYS_MEM_PROTECT` promote the 2 MiB windows a piece completed
  once the piece has ended, with no lock held, in `pt_lock` holds of at most `PROMOTE_BATCH` windows
  each, and take a window between two holds (§ Large Leaves).

---

## Leaf Grant

Every user leaf records its grant: the Write and Execute rights of the capability that installed
it, the most the leaf may ever allow (`mm::paging::LeafGrant`). Its invariant is:

> **A user leaf is writable only if its grant holds Write, and executable only if its grant holds
> Execute; the grant is fixed when the leaf is installed and no permission change alters it.**

- **Install.** `SYS_MEM_MAP` records the Memory capability's Write and Execute, whatever
  protection the call asks for, so a page mapped read-only through a capability that carries
  Write can later be made writable. `SYS_MMIO_MAP` records the Mmio capability's Write and never
  Execute. The kernel's own maps for init (`AddressSpace::map_page`) record the rights they
  install, so no permission change widens init's image, InitInfo page or stack.
- **Protect.** `SYS_MEM_PROTECT` authorises the call with the Memory capability it names, and bounds
  each page by its own leaf's grant besides: that capability need not cover the frames under the
  range. `UserTables::protect` reads the grant and rewrites the leaf under `pt_lock`, keeping the
  grant and the memory type, and refuses write or execute beyond the grant with
  `PagingError::NotGranted`, which the syscall returns as `InsufficientRights`. The pages of the
  range before the refused one keep their new permissions.
- **Text write.** `SYS_THREAD_WRITE_MEM` with `THREAD_MEM_TEXT` writes a read-only leaf only when
  its grant holds Write or Execute: the capability that mapped it let its holder change or run
  what the page holds. A page mapped through a Map-only capability, such as a firmware table
  (ACPI, the RSDP, the DTB) or a page lent read-only, refuses the write with `InsufficientRights`
  (`mm::address_space::thread_mem_write_check`; the frame's part of the check, its count and its
  shared-text mark, is § Frame Map Table's Text-write check).

**Storage.** The grant takes two software bits of the leaf, which the hardware ignores in a leaf
and which no other leaf use claims: bits 52 (Write) and 53 (Execute) on x86-64
(`GRANT_WRITE`, `GRANT_EXECUTE`), and the two RSW bits 8 (Write) and 9 (Execute) on RISC-V
(`PTE_GRANT_WRITE`, `PTE_GRANT_EXECUTE`). The other software bit the paging code uses,
`POOLED_TABLE` (bit 9 on x86-64, bit 8 on RISC-V), is set only in table entries (§ Page Table
Node Ownership); on RISC-V, where it shares bit 8 with the grant, every reader of it tells a table
entry from a leaf first. A user leaf is a 4 KiB page, or a large leaf that stands for 512 of them
(§ Large Leaves). A RISC-V NAPOT run promotes only members whose bits outside the PPN and the A and
D bits (`MEMBER_OWN`), the grant included, are identical, a large leaf only leaves that agree in
the same way (`LEAF_OWN`), and a demotion copies them, so the grant survives both.

---

## Accessed Bits

Every leaf the kernel builds carries the accessed bit (A): `PageTableEntry::new_page` and
`new_large_page` set it on both architectures, as does the x86-64 shadow-stack leaf
(`new_shadow_stack_page`), and on RISC-V `new_page` sets the dirty bit (D) too on a writable leaf.
A leaf the kernel installs, or rewrites for a map or a permission change, therefore reads accessed
until `SYS_ASPACE_HARVEST` clears A, the only path that clears it on a user leaf. A NAPOT promotion
or demotion keeps each slot's A and D (§ NAPOT Contiguity (RISC-V)), and a large leaf takes the A
and D of the leaves it replaces and gives its own to the leaves a demotion writes (§ Large
Leaves).

**Harvest.** `sys_aspace_harvest` runs in three steps:

1. `AddressSpace::read_accessed` walks the range's leaf tables under `pt_lock`, with preemption
   disabled, and records each present leaf whose A is set
   (`UserTables::read_accessed`). It changes no leaf.
2. The bitmap is copied to the caller. The copy is restartable, and a fault on it finds nothing
   changed.
3. `AddressSpace::clear_accessed` walks again under `pt_lock` and clears A on the reported pages
   that are still mapped (`UserTables::clear_accessed`).

**NAPOT groups.** On RISC-V a member of a 64 KiB group reads accessed when any member of its group
has A set (`napot_group_accessed`): a hart may set A on whichever alias it read, so a page's own
slot does not say whether that page was accessed. A harvest therefore reports every page of a group
when any was accessed, and the pager learns accessed state per 64 KiB group, the granule memmgr
ages demand chunks at. The clear changes each reported member's A in place and does not demote the
group, and clears a group only when the range covers it whole and the read reported every page of
it: a hart may have recorded an access to a page outside the range, or to one the read did not
report (a group promoted between the read and the clear), on a member that would be cleared, so the
group keeps reading accessed until such a harvest, an over-report and never an under-report. A
demotion gives every page of the group the A and D any member holds (§ NAPOT Contiguity (RISC-V)),
for the same reason.

Each update of a leaf's A or D bit is an atomic read-modify-write of the leaf word (`leaf_word`),
because the other writers of those bits do not take `pt_lock`: the hardware page walker, and on
RISC-V the fault path below. A range is at most `MAX_HARVEST_PAGES` (4096) pages, which bounds the
bitmap on the kernel stack (512 bytes) and each hold of the lock.

**Large leaves.** A large leaf holds one A bit for its 512 pages, so a harvest reports every page
of the window in its range when the leaf's A is set. Without a flag the clear changes the leaf's A
in place, only when the range covers the window whole and the read reported every page of it, as
for a NAPOT group. With `HARVEST_SPLIT` the clear demotes instead each large leaf whose A is set
and of which the read reported a page (§ Large Leaves): the reported pages' A is cleared and the
others keep the leaf's, and the call ends with one invalidation of the space on every CPU that
runs it, so the next harvest reads each page's own bit. The split runs in the clear step, after
the copy-out, so a call that faults on the bitmap changes nothing.

**No flush.** Clearing A needs no TLB invalidation. A CPU that caches the translation keeps using
it, and the next harvest reports the page only if a page walk has set A again. A cached NAPOT entry
covers its whole group, so it hides accesses to every page of the group. A stale entry costs
the pager accuracy (a hot page can look cold, be evicted, and fault back), never correctness.

**RISC-V without Svadu.** The kernel requires Svade
([docs/platform-requirements.md](../../../docs/platform-requirements.md)): when an access finds A
clear, or a store finds D clear, the hart raises a page fault instead of setting the bit. The fault
reaches `paging::user_fault_is_spurious` from both the U-mode fault path and the kernel-copy fault
path (`kernel_exception`, for a copy to or from a user page). If the live leaf is user-accessible
and permits the access, the walk sets the missing bits with one compare-and-swap of the leaf word
(`svade_update`) and reports the fault spurious. On a NAPOT member it sets them on every alias of
the group instead (§ NAPOT Contiguity (RISC-V), Interleavings with the fault path), and reports the
fault spurious even when the faulting slot already holds them, since the hart may have read another
alias. The caller then flushes the local entry and
retries. No such fault reaches a fault handler or fails a copy.

The swap runs without `pt_lock`. SIE is clear and the space is active on this hart, so a teardown
cannot reuse the table's frame before this hart acknowledges the teardown's shootdown. A swap that
loses a race also reports the fault spurious, and the retried access faults again if it still
needs the bit. On a Svadu hart with `menvcfg.ADUE` set, the
hardware sets the bits and this path never runs. The kernel makes no SBI call to change ADUE.

---

## TLB Management

Local invalidation primitives live in the per-architecture paging modules:
`arch::current::paging::flush_page` invalidates a single VA on the current CPU
(`invlpg` / `sfence.vma <va>`), and `flush_tlb_all` drops the current CPU's cached
translations (a CR3 reload, which invalidates the non-global entries of the loaded PCID /
`sfence.vma zero, zero`, which invalidates every entry). When tagging is active,
`flush_page_tagged` and `flush_tag` invalidate a single VA or a whole tag for an arbitrary
PCID/ASID (`invpcid` / `sfence.vma <va>, <asid>` and `sfence.vma zero, <asid>`),
independent of the tag currently loaded. Cross-CPU invalidation is the shootdown protocol
in `mm/tlb_shootdown.rs`. The tag pool and the per-CPU tag state live in
`mm/tag_allocator.rs`; each address space's own tag state (`tag`, `tag_gen`, `tlb_gen`) is
in its `AddressSpace`; see
[docs/memory-model.md](../../../docs/memory-model.md) for the model.

Multi-page ranges use the batched-invalidation window (`inval_batch_begin`, per-page
`inval_page` / `inval_page_tagged`, `inval_batch_end`): on RISC-V the window is the Svinval
bracket (`sfence.w.inval` … `sinval.vma` per page … `sfence.inval.ir`), architecturally
equivalent to an `sfence.vma` per page but paying the fence cost once; on x86-64 the
brackets are no-ops and the per-page calls are `invlpg` / INVPCID. The single-VA
primitives stay `sfence.vma` — for one address a bracket is three instructions instead of
one. An edit that owes a span's leaves (§ Edits of an Address Space) invalidates them with the
window when the span covers up to `RANGE_FLUSH_CEILING_PAGES` (32) pages and with the coarse full
flush above that, where one working-set refill is cheaper than per-page walks. A piece that frees
an intermediate table takes the full flush on RISC-V whatever its size: a VA-form fence need only
drop leaf entries, so it would leave a cached non-leaf entry naming the freed frame (`invlpg` drops
the paging-structure caches, so x86-64 keeps the window; `paging::VA_INVAL_DROPS_TABLE_CACHES`).

### NAPOT Contiguity (RISC-V)

User mappings are opportunistically coalesced into Svnapot 64 KiB groups: when a leaf install or a
permission change leaves an index-aligned run of 16 valid 4 KiB leaves that agree in every bit
outside the PPN and the A and D bits, with PPNs contiguous from a 64 KiB-aligned base, the arch
layer rewrites the group as one NAPOT translation (N bit set, `ppn[3:0]` carrying the size
encoding), letting hardware cache one TLB entry for the window (`try_promote_napot_64k`). The
memory type takes no part beyond agreeing, so a cacheable run coalesces as an MMIO one does. memmgr
backs a demand chunk of a 64 KiB-aligned region from a 64 KiB-aligned run where it can
([services/memmgr/docs/memory-pool.md](../../../services/memmgr/docs/memory-pool.md) § Per-CPU
caches), which is what makes demand-paged memory eligible. ruststd places a reservation of a chunk
or more 64 KiB-aligned, and memmgr carves a contiguous grant of whole chunks at a 64 KiB-aligned
frame where its pool allows
([docs/userspace-memory-model.md](../../../docs/userspace-memory-model.md) § Page Reservations,
Placement), which makes such a grant mapped there eligible too.

A `SYS_MEM_MAP` call writes a group it covers whole without that rewrite: each window of its range
whose VA and frame are both 64 KiB-aligned and whose 16 frames take one memory type
(`PageFlags::for_frames`) goes to `Edit::map_group`, which raises the 16 frames'
mapping counts and, in one `pt_lock` hold and one descent (`UserTables::map_group`), checks that
all 16 slots are invalid before it writes any (`install_napot_group`). It stores the 16 per-page
leaves, then, after a store-store fence, turns each slot into its member of the group by one atomic
XOR of the N bit and `ppn[3:0]` that keeps the slot's A and D, so that no slot is a member while
another slot of its group is still invalid, and a hart sees each slot as its per-page leaf or as
its member, which translate its VA alike. A window with a slot in use, a saturated mapping count,
or no page-table frame left is written by neither and mapped page by page, so the call leaves what
mapping page by page leaves. A group completed across calls, or around a page already mapped, still
forms by the rewrite when its last leaf is installed. The window costs one lock hold and one
descent in place of 16 installs, each of which ran the promotion check.

A and D are each member's own (`MEMBER_OWN`): a hart may set them on whichever alias it read, so
promotion and demotion rewrite each slot with one compare-and-swap loop that keeps the slot's
current A and D, and a member reads accessed when any member of its group has A (§ Accessed Bits).
Since a member's own bits do not say which page was accessed or written, a demotion then sets on
every page the A and D that any member holds, one atomic OR per slot.

Three invariants keep the hint transparent:

- **Promotion and demotion need no flush of their own.** Both encodings translate every VA in the
  group identically, so a cached pre-rewrite entry is benignly stale; each slot rewrite is one
  aligned u64 compare-and-swap, so the lock-free spurious-fault walk sees a correct view
  mid-rewrite either way.
- **Writers demote before divergence.** Any unmap, permission change, or remap touching a NAPOT
  member first restores the 16 per-page PTEs, then modifies its slot — partially rewriting a live
  group would leave siblings whose cached 64 KiB entry still translates the modified VA. The
  writer's ordinary per-VA (or span-wide) invalidation then also kills any cached group entry,
  since an `sfence.vma`/`sinval.vma` naming any address inside a NAPOT range must invalidate a
  covering cached translation. A permission change or remap that leaves the group eligible again
  promotes it again.
- **Only A and D change without `pt_lock`.** Promotion, demotion, every map, unmap and permission
  change, and a harvest's clear of A run under the address space's `pt_lock`. The writers that do
  not take it, the hardware walker on a Svadu hart and the Svade fault path (§ Accessed Bits),
  change only the A and D bits of a slot, each with one atomic update of the leaf word.

**Interleavings with the fault path.** On a Svade hart the fault path sets the missing bits on every
alias of the group, slot by slot, each by a compare-and-swap that applies only while the slot still
holds the alias word the walk read, outside A and D (`napot_set_bits`). Against each writer under
`pt_lock`:

- *Demotion.* Each slot's swap and the demotion's swap of that slot are ordered: a bit set first is
  kept by the demotion's swap, and the demotion's OR of the group's bits, which reads every slot
  after all the swaps, gives it to every page; a slot demoted first no longer holds the alias word,
  so the fault path skips it. The retried access then walks the demoted leaf and faults again only
  when that leaf still lacks the bit, which the per-page path then sets.
- *Unmap.* The unmap demotes, then clears the slot; a cleared or demoted slot never matches the
  alias word, so the fault path cannot set a bit on it or make it valid again.
- *Harvest.* The clear of A is an atomic AND on each member of a group the range covers whole and
  the read reported whole. A bit the fault path sets
  after the clear is reported by the next harvest; one set between the harvest's read and its clear
  is lost, as for any leaf ([syscalls.md §
  `SYS_ASPACE_HARVEST`](syscalls.md#sys_aspace_harvest-66)).
- *Promotion.* The fault path sets bits on all aliases only after it read a member word; before
  promotion it updates the one slot, and promotion's swap keeps that slot's A and D.

Readers decode both shapes: `EntryFormat::frame` reconstructs a NAPOT member's PA bits \[15:12\]
from the VA; the teardown walks are N-agnostic (a NAPOT member carries the same V/U/R/W/X bits, and
leaf-vs-table discrimination is by R/W/X), and the fault classifier sets the missing bits on every
alias of a NAPOT member (`napot_set_bits`, § Accessed Bits). The frame map counts each member as
one leaf of its own frame, so promotion and demotion change no count, and a teardown releases each
member's frame (§ Frame Map Table).


### Large Leaves

A 2 MiB window of a user address space, the span of one leaf table, becomes one large leaf (a
2 MiB page on x86-64, a megapage on RISC-V) when its 512 leaves are one translation, so the
hardware caches one TLB entry for it. The large leaf stands for the 512 leaves: every syscall
still works page by page, and the kernel makes the window 512 leaves again before any change
that would make its pages differ. The API keeps 4 KiB granularity, and no capability names a
large page.

**Eligibility** (`mm::page_table::large_leaf_of`, over each architecture's `EntryFormat`). Every
entry of the window is a present user leaf. The frames are contiguous from a 2 MiB-aligned frame.
The entries agree in every bit outside the frame and the A and D bits (`EntryFormat::OWN`), the
leaf grant included (§ Leaf Grant); on RISC-V a NAPOT member counts as the leaf it stands for. The
memory type is write-back (on x86-64 PWT, PCD and the 4 KiB PAT bit clear, on RISC-V a PBMT of 0),
which keeps the rules for mixing page sizes over other memory types (MTRRs, PMAs) out of the
question. On x86-64 the window is not executable (NX set), so no instruction-fetch translation ever
changes size, the case the iTLB multihit erratum (CVE-2018-12207) makes a machine check. The x86-64
baseline ([docs/platform-requirements.md](../../../docs/platform-requirements.md)) excludes AMD
family 10h, whose erratum 383 makes a mix of 2 MiB and 4 KiB translations of one range unsafe, so
no exclusion is kept per model. The leaf table came from the space's pool (`POOLED_TABLE` on its
parent entry, § Page Table Node Ownership), so init's kernel-direct tables never promote.

**Trigger.** `SYS_MEM_MAP` runs `AddressSpace::promote_windows` over its range once it has mapped
every page, with no lock held, the Memory object's read lock released before the mapping loop (§
Interrupt Windows of the Mapping Syscalls), when the call's VA and frame are congruent modulo 2 MiB:
a call's pages share one offset, so one compare spares every other call the walk. `SYS_MEM_PROTECT`
runs it after its last page, over the windows of the pages whose protect found the window possibly
one translation: a 4 KiB leaf whose frame is congruent with its VA modulo 2 MiB, in a pooled leaf
table whose first and last entries are present, which the protect's own walk reads. A window filled
across calls promotes when the call that completes it runs. For each window the check descends to
the leaf table and reads its first and last entries before the rest, since a window filled in
ascending or descending order completes at one of them: a window not yet filled costs a descent and
at most two entry reads, and a full one that is not one translation is read up to its first entry
that differs.

**Promotion** (`UserTables::promote`, `UserTables::finish_promotion`) runs under `pt_lock` with
preemption disabled, for at most `PROMOTE_BATCH` (16) windows per hold. The caller chooses the
range, so the CPU takes its pending interrupts between two holds (`cap::object::interrupt_window`).
Each hold runs:

1. One aligned 64-bit store replaces each table pointer with its large leaf. Every page maps the
   same frame with the same rights before and after it, so no entry is ever non-present, and the
   lock-free spurious-fault walk sees either shape.
2. One invalidation of the space on every CPU that runs it, paging-structure caches included,
   for the whole batch (§ Edits of an Address Space, the space owed).
   The flush must drop every cached path to the old table before step 4 reuses its first word, and
   every 4 KiB entry of the window, which would otherwise keep serving its page and hide the large
   leaf. A ranged invalidation of the window is 512 pages, past `RANGE_FLUSH_CEILING_PAGES` (32),
   above which the ranged shootdown is a full flush already, so the full flush is the cheapest
   invalidation that suffices on either architecture. On x86-64 an `invlpg` of one address of the
   window would drop the paging-structure-cache entries, which `invlpg` drops whatever their
   address, but only that page's 4 KiB TLB entry: the other 511 would stay until evicted. On RISC-V
   an `sfence.vma` naming an address need not drop the non-leaf entries cached on its path
   (`VA_INVAL_DROPS_TABLE_CACHES` is false), so a hart could still walk the old table through a
   cached pointer to it after step 4; only an `sfence.vma` with no address drops those.
3. The A and D bits any CPU set in the old table before the invalidation are ORed into the large
   leaf, D only into a writable one. A lock-free walker runs with interrupts disabled (the x86-64
   spurious-fault check, the RISC-V Svade path), so it acknowledges the shootdown only after its
   walk, and no CPU reads the old table once the shootdown returns.
4. The old table goes onto the space's demotion stack (`AddressSpaceObject::push_demotion_table`),
   linked through its first word as the pool's free list is, and stays debited from the pool.

`pt_lock` is held from the store to the push, so no demotion pops a table while a CPU may still
walk it.

**Demotion** (`UserTables::demote`, under `pt_lock`) pops a frame off the demotion stack, writes
the 512 leaves the large leaf stands for (on RISC-V as the 32 NAPOT groups the map path would
install), and, after a release fence, swaps the table pointer in by one atomic exchange; the A and
D the hardware set on the large leaf before the exchange then go to every new leaf. The stack holds
one frame for each large leaf of the space, so a demotion never fails for want of a frame; with
none it falls back to the pool, which debug builds assert against. It needs no flush: a cached 2
MiB entry translates every page as the new leaves do, and the change that follows invalidates its
own page, which drops any cached entry covering it (`invlpg` of an address inside a 2 MiB page,
`sfence.vma` of an address inside a megapage). A window is demoted first by a partial unmap
(`UserTables::unmap_span`, `UserTables::unmap`, a withdrawal through `unmap_region_if_phys`), a
protect that changes its rights (a protect to the rights the leaf holds leaves it whole and sets
its A, as the rewrite of a 4 KiB leaf would), a map over one of its pages (the pooled walk), and a
split harvest (§ Accessed Bits). A protect or a map that leaves the window one translation again
promotes it again.

**Unmap and accounting.** An unmap with `MEM_UNMAP_RECLAIM_PTS` that covers a window whole clears
the large leaf, passes its 512 frames to the frame-map release in VA order, and frees the leaf's
stack frame to the pool, the leaf table a 4 KiB unmap of the window would have emptied and freed.
One without the flag demotes the leaf first and keeps that table, as it keeps every table. Promotion
and demotion change no frame-map count and no pool debit; an unmap or a teardown of a large leaf
lowers 512 counts (§ Frame Map Table), and the stack's frames go back with the pool's donations when
the space is destroyed (§ Page Table Node Ownership).

**Readers.** `UserTables::translate` adds the page's offset in the window to the leaf's frame. The
teardown walk (`UserTables::next_leaves`) and the page-run scan (`SYS_THREAD_LIST_PAGES`) report
each of the 512 pages. The x86-64 spurious-fault check reads the large leaf as the page's leaf, and
on RISC-V the Svade path sets a missing A or D on a megapage with one compare-and-swap, as on a 4
KiB leaf.

### Context Switch TLB Handling

When tagging is enabled, a switch to a different address space calls
`AddressSpace::activate`, which claims a hardware tag for the space (lazily, on first
activation) and loads the root under that tag **without** flushing
(`arch::current::paging::activate_tagged`): x86-64 writes CR3 with the PCID and bit 63 set
(`CR4.PCIDE` is on); RISC-V writes `satp` with the ASID and no `sfence.vma`. A per-CPU
generation check then flushes only that tag if it was reissued to a different space
(`tag_gen` mismatch) or accrued unmaps while this CPU was switched away (`tlb_gen` lag;
see [docs/memory-model.md](../../../docs/memory-model.md) § TLB Management). A
`SeqCst` fence between the scheduler's `mark_active` and the generation reads is the
load-bearing barrier (paired with fences in the unmap and eviction paths) that closes the
switch-away races. Where tagging is unavailable — no hardware tags, or a tag field too
narrow to provide more usable tags than CPUs — `activate` uses the full-flush path
`arch::current::paging::activate(root_phys)` (CR3 write with `CR4.PCIDE` clear / `satp`
ASID 0 + `sfence.vma`) on every switch, after the same fence.

A CPU's bit in a space's `active_cpus` is set whenever its satp/CR3 can hold the space's root,
which lets an `AddressSpace` teardown free the root page table once the set is empty
([scheduling-internals.md](scheduling-internals.md) § Thread Registry). A switch between two user
spaces therefore sets the incoming space's bit, loads its root under its tag
(`AddressSpace::activate_if_tagged`), and only then clears the outgoing space's bit. No root is
loaded between the two user roots, since each root load costs a round trip between spaces on every
IPC. A switch to a thread with no address space loads the kernel root before the clear, and so does
a switch to a space whose tag reads 0, which clears the outgoing bit before `activate` claims a
tag.

When tagging is enabled a claim always succeeds, so no user space ever runs untagged: a full pool
evicts the least-recently-claimed tag not active on any CPU, and retries until it finds one. The
allocator keeps more usable tags than CPUs, which suffices because a CPU that waits, for the pool
or inside a claim, is active on the incoming space alone. It must be: that space's tag can read 0
although it has one, while an eviction that revoked it finds the space active and restores it, so a
CPU that kept the outgoing space through the wait could keep two tags from the eviction it waits
for. A CPU active on two spaces has read a tag for the incoming one, and clears the outgoing bit
without waiting. So once those switches have cleared their bits, each CPU keeps at most one tag
active, and one usable tag is active nowhere. Threads sharing an address space require no TLB
operation on switch ([docs/memory-model.md](../../../docs/memory-model.md) § TLB Management). The
per-CPU elided/performed flush counts are summed by the `CAP_INFO_TLB_*` `cap_info` selectors.

### SMP TLB Shootdown

When a mapping is modified in an address space that has active threads on other CPUs, stale TLB
entries on those CPUs may need invalidation. The leaf PTE is edited under the per-address-space
`pt_lock`, which is then **released before** any cross-CPU work: holding it across the IPI ack-wait
would serialize every concurrent map/unmap on the address space behind cross-CPU latency. A span
unmap that freed a table, and a promotion, hold it across the shootdown (§ Edits of an Address
Space, which states why, what each edit owes and when it settles), as does a span unmap or the
withdrawal below each time the release batch fills. A piece that writes its leaves one by one
(§ Interrupt Windows of the Mapping Syscalls) makes the remote shootdowns its Replace rewrites owe
as one, at the piece's end, and once more each time its release batch fills. The withdrawal of an
`SYS_MMIO_MAP` mapping when its Mmio object is freed (`unmap_region_if_phys`) clears each 2 MiB
piece's leaves under one `pt_lock` hold, skipping a page remapped to other memory, and invalidates
the piece after releasing it (and under it each time the release batch fills), when it cleared no
leaf only while an edit whose span meets it has its invalidation still to come; it frees no page
table and the device frames are never reallocated, so no reuse waits on it (see
[capability-internals.md](capability-internals.md) § Mmio Mappings).

The shootdown itself is lock-free — there is no global shootdown lock and no IPI
payload. Each CPU owns a request slot. The initiator publishes `(root, virt, pages, tag)`
into its own slot, sets the pending bit of each target CPU, then sends the IPI:

```
1. Edit the leaf PTE under pt_lock; release pt_lock.
2. Bump the space's tlb_gen (with tagging enabled) and fence (always), so a CPU
   that activates the space later flushes and walks the edited entry; read
   active_cpus; exclude the current CPU.
3. Publish (root, virt, pages, tag) into this CPU's request slot and set each
   target's pending bit (the bit doubles as the per-target liveness/ack badge), then
   fence and clear the bits of targets that are not online.
4. Send the shootdown IPI to the targets and wait for every pending bit to clear.
```

A target services the slot only once it observes its own pending bit set, so it never reads a
half-published request; it invalidates the named VA — or, for a range request (`pages > 1`), each
page of the span inside one batched-invalidation window — for `tag` when the request carries one (so
a CPU that has since switched to another space still flushes the right translation; an edit's range
and full-flush requests carry `tag == 0` and rely on their `tlb_gen` bump for any CPU that switched
away) and clears its bit. Range flushes from every
slot matched in one service pass share a single window, up to `ACK_BATCH` (64) serviced slots at a
time, and **every acknowledgement is deferred until the window closes**: a queued `sinval.vma` is
architecturally complete only when the closing `sfence.inval.ir` retires, so acking earlier would
let the initiator proceed against a translation the target can still use. A full-flush or
single-page slot serviced after the window opens executes its `sfence.vma`-family instruction
inside the open window — architecturally legal (the closing fence still completes the queued
`sinval.vma`s), just not part of the batch. Preemption stays disabled across the whole
edit-then-shootdown sequence.

A stopped CPU ([cpu-stop.md](cpu-stop.md) § The online set) neither answers a request nor misses
one. The initiator publishes its request, fences (`SeqCst`), and takes the CPUs that are not online
out of it (`cpu_online::release_offline`). A CPU that stops leaves the online set, fences, and
answers every request that names it with a flush of its whole TLB (`answer_at_stop`); it reads
nothing of a request but its own bit, since an initiator that released it can be writing the next
request into the slot. So the initiator sees that the CPU left, or the CPU sees the request. A CPU
that starts enters the set, fences, and flushes its whole TLB, global entries included: the
initiator sees it online and waits for it, or its flush follows the entry's edit.

The shootdown is **not** issued unconditionally. Each rewrite is classified as it
commits (`MapOutcome`):

- **Fresh** (no prior mapping) and **Widen** (same frame, no right taken away) skip the remote
  shootdown. No CPU can hold an entry granting more than the live PTE, so the worst case is a
  spurious fault the page-fault handler resolves by re-walking the live PTE and retrying, for a user
  access and for a kernel copy through a user address alike. Such a rewrite of a page whose Replace
  on another CPU has its own shootdown still to come issues one too (§ Edits of an Address Space):
  until then a CPU can hold what that one replaced.
- **Replace** (different frame, or a permission narrowing) issues the synchronous
  shootdown above: a stale entry would alias a freed/reused frame or cache revoked
  rights, which no retry can recover. An `unmap` that clears a leaf is always synchronous.

The shootdown targets only CPUs currently running the space (`active_cpus`). A CPU that
switched away still holds the space's tagged entries (the switch did not flush them), so it
is reached not by the IPI but by the per-CPU generation check on its next reactivation: step
2 bumped the space's `tlb_gen` before snapshotting `active_cpus`, and a `SeqCst` fence on
each side guarantees that for every CPU either the initiator sees it active (and IPIs it) or
it observes the bumped `tlb_gen` on reactivation (and flushes the tag). Never neither. On
the full-flush fallback (no tagging) there is no `tlb_gen` bump, the request carries
`tag == 0`, and the switch already flushed the outgoing space's entries, so a switched-away
CPU has nothing stale. The same two fences cover a CPU that switches in: either the
initiator sees it active, or the flush of its root load and every walk after it follow the
edit of step 1.

The initiator (`Edited::invalidate` of `AddressSpace`) reads the space's `tag` after step 2's
`SeqCst` fence and active-CPU snapshot, without the tag-pool lock, so an eviction can race
the read. The request is still correct. The fence orders the step-1 PTE store before the
read, so any eviction the read precedes, and any reactivation that follows that eviction,
observes the edited PTE (the evictor's own `SeqCst` fence and `TAG_POOL_LOCK` carry it to
the reactivating CPU). Eviction revokes a tag only from a space active on no CPU
(`tag_allocator::claim`, under `TAG_POOL_LOCK`: revoke, `SeqCst` fence, then the
active-mask check, restoring the tag otherwise). So for a CPU `C` in the snapshot, the tag
`T` the request carries is either the tag `C` runs the space under, and the flush is
exact, or the space lost the tag `C` ran it under to an eviction, which needed the space
inactive everywhere, so `C` deactivated it and activated it again under a fresh claim.
Then: (1) the fresh claim stamps a new `tag_gen`, so `C`'s per-CPU generation check
flushed the whole new tag at that activation, which follows the fence, and every entry `C`
caches under it was walked from the edited tables; (2) entries `C` still holds under an
evicted tag for this space are unreachable through this space, and any later load of that
tag (by its next owner, or by this space under a new claim) carries a different `tag_gen`
and flushes it first; (3) flushing `(T, va)` on `C` is at worst a redundant invalidation in
another space. A read that lands in an aborted eviction's transient revoke sees `tag == 0`;
the request then invalidates the target's loaded tag, which is this space's on every CPU
still running it, and a CPU that switched away is covered by the `tlb_gen` bump above.

### Direct Physical Map Access

The direct physical map is set up during Phase 3 of initialization
([initialization.md](initialization.md) § Phase 3: Kernel Page Tables) and covers all
usable physical memory, except the guard pages below the kernel stacks, which it leaves
unmapped (§ Kernel Stack Guards). The kernel uses `phys_to_virt` and `virt_to_phys`
helpers:

```rust
/// Convert a physical address to its direct-map virtual address.
pub fn phys_to_virt(phys: u64) -> u64
{
    direct_map_base() + phys
}

/// Convert a direct-map virtual address back to a physical address.
pub fn virt_to_phys(virt: u64) -> u64
{
    virt - direct_map_base()
}
```

`direct_map_base()` is a runtime value, not a compile-time constant: the bootloader
randomizes the direct-map base per boot (KASLR) and the kernel publishes it once at
entry (`init_paging_mode`), after which the accessor is a single relaxed atomic load.
The Phase-3 builder guards the layout with the shared `boot_protocol::direct_map_ceiling`
(RAM plus any framebuffer / kernel MMIO above the RAM ceiling), which must end at or
below the kernel image base ([initialization.md](initialization.md) § Phase 3: Kernel Page
Tables). These are the only valid paths for physical-to-virtual
conversion. Arbitrary physical addresses must not be accessed by computing offsets from
kernel image addresses.

---

## Instruction-Fetch Synchronisation (`mm/icache.rs`)

[memory-model.md § Instruction-Fetch Coherence](../../../docs/memory-model.md#instruction-fetch-coherence)
states the rule; this section records where the kernel applies it and why there.
`mm::icache::sync_user_code` counts the call and runs the arch hook
`sync_instruction_fetch` ([arch-interface.md](arch-interface.md)): on RISC-V a local `fence.i`,
a data fence (`fence w, ow`) that orders the stores before the request, as Zifencei asks of a hart
that requests a remote `fence.i` (the SBI specification gives the request no memory ordering),
then SBI RFENCE `remote_fence_i` with `hart_mask_base` = -1 (every hart), which returns once each
hart has run one; on x86-64 nothing. The call sites are:

- `sys_mem_map` asking for an executable mapping, once its permissions are decided and before it
  takes the Memory object's read lock, so before its mapping loop installs the first leaf;
- `sys_mem_protect` to executable, before its loop turns the first leaf executable, whether or
  not the pages are executable already;
- Phase 9 of initialization, after init's segments are mapped and the PIE rebase has relocated
  them, before init runs;
- `sys_thread_write_mem`, after every write, before the call returns.

The fence is placed per call that makes a mapping executable or writes through a debugger, not at
every store, for these reasons:

- **Every kernel route to executing written bytes passes a call site, `SYS_MEMORY_ZERO`,
  `SYS_MEMORY_WRITE` and `SYS_MEMORY_COPY` aside.**
  Bytes stored through a data path become executable through a new executable mapping or a protect
  to executable, and both synchronise. The kernel's own stores to a user frame through the direct
  map are the zeroing and filling of frames before they are mapped (the same case), the Phase-9
  relocation, `sys_thread_write_mem`, `SYS_MEMORY_ZERO`, `SYS_MEMORY_WRITE` and `SYS_MEMORY_COPY`.
  `sys_thread_write_mem` synchronises after every write, not only one that reaches an executable
  leaf of the target, since a writable page's frame may be mapped executable in another mapping no
  leaf of the target shows. `SYS_MEMORY_ZERO`, `SYS_MEMORY_WRITE` and `SYS_MEMORY_COPY` need the
  Write right a writable mapping needs and synchronise nothing: zeroing, writing or copying into a
  frame a mapping shows executable is a store through a writable alias, the next point's case. A
  frame freed with stale instruction lines and reused for new code is reached only through a new
  executable mapping, so frame reuse needs no call of its own.
- **Code written through a writable alias is the process's to synchronise.** W^X holds per mapping,
  not per frame: a Memory capability may carry both `Write` and `Execute`, so one frame can be
  mapped writable at one address and executable at another, in one space or two. A store through the
  writable alias reaches executable bytes with no kernel call to hang a fence on, and userspace
  cannot issue a remote `fence.i` itself (`SYS_SBI_CALL` does not forward RFENCE). The contract is
  that a process that writes code through such an alias then issues `SYS_MEM_PROTECT` to executable
  over the executable mapping; that call synchronises even when the mapping is executable already
  (see [memory-model.md § Instruction-Fetch
  Coherence](../../../docs/memory-model.md#instruction-fetch-coherence)). Tracking a frame's
  executable mappings to fence on every store through any alias would need a per-frame record and a
  fence on every write fault, a cost every process pays for a case only code generators meet.
- **Before the first leaf, not after the last.** Once a leaf is executable, a thread of the space
  may fetch through it, so the fence runs first. For `sys_mem_map` the bytes were written before
  the call through another mapping. For `sys_mem_protect` a store a thread of the same space makes
  to the page while the protect runs races the protect itself; the result of that race is the
  process's to order, as it is on hardware with coherent fetch.
- **Every hart, not the space's.** The fence is broadcast instead of sent to the CPUs in the
  space's `active_cpus` set: a thread of the space may be dispatched on any hart after the call,
  and a hart that ran the space earlier may hold stale lines for the frame from its previous use,
  so a narrower set would need a per-hart record of what each has fetched. The broadcast is paid
  once per call, not per page of the call. procmgr's loader maps each page of a segment with a
  call of its own, so an image load pays one broadcast per executable page; executable mappings
  are made at image load and by a debugger's writes, not on a hot path.
- **The cost of the call.** The remote half is a firmware call that waits for every hart. It is
  made in syscall context with interrupts disabled and no kernel lock held: `sys_mem_map` makes it
  before it takes the Memory object's read lock, `sys_mem_protect` before it takes the target
  space's `pt_lock`, and `sys_thread_write_mem` after it has dropped the target space's `pt_lock`
  and its pin. So a hart spinning on a kernel lock never waits for the caller. The firmware
  delivers the request to each hart in M-mode, whatever that hart's S-mode interrupt enable. An
  SBI error halts the kernel: the call passes no argument a caller supplies, so an error is the
  firmware's, and code that might run stale must not.

`SYS_SYSTEM_INFO(InstructionCacheSyncs)` reports the count, since under QEMU TCG a missing fence
does not fail: ktest checks that each call site is taken (`unit::sysinfo` for the Phase-9 site,
from the count its entry reads before it maps anything; `integration::thread_memory` for the map,
protect (an already-executable page included), and write sites; and `unit::retype`'s stub, which
it then runs).

---

## Kernel Stack Allocation

Each kernel thread (the kernel-side execution context for syscall and interrupt
handling) has a dedicated kernel stack of `KERNEL_STACK_PAGES` pages, above one guard
page (§ Kernel Stack Guards). Two sources exist:

- The idle threads' stacks and the reaper's come from the buddy allocator in Phase 4, one order-3
  block per CPU and one for the reaper, while the buddy still holds large contiguous blocks (before
  the Phase 7 drain): the stack is the block's top `KERNEL_STACK_PAGES` pages, the guard the page
  below it, and the pages below the guard go back to the buddy, apart from the CPU's shadow-stack
  pages when the kernel runs on shadow stacks (§ Shadow-Stack Pages). They live for the kernel's
  lifetime ([initialization.md](initialization.md) § Phase 4: Typed-Memory Cap Surface).
- Every other thread's stack is the `KERNEL_STACK_PAGES` pages above the guard page that
  starts its Thread slab — guard, stack, then the page holding the `ThreadObject` and
  TCB, then the per-thread FPU/SIMD save area, whose pages the boot CPU sizes
  (`sched::thread_slot`, `SystemInfoType::ThreadRetypeBytes`), then, with shadow stacks
  on, the thread's shadow-stack page — which
  `SYS_CAP_CREATE_THREAD` carves from the caller's Memory capability, and boot code
  carves from the SEED reserve for init's own thread; the slab returns to its source when
  the thread's reference count reaches zero (see
  [capability-internals.md](capability-internals.md) § Kernel Object Reference Counting).

### Kernel Stack Guards

Every kernel stack runs through the direct map, and the page below each is a hole in it:
an overflow faults instead of writing the memory beneath the stack. The holes
(`mm/stack_guard.rs`):

- The handoff stack's guard, which the bootloader allocates below the stack
  ([kernel-handoff.md](../../boot/docs/kernel-handoff.md)): Phase 3 builds the direct map
  without it, mapping its 2 MiB chunk in 4 KiB pages, when the stack's base holds
  `HANDOFF_STACK_BASE_MARK` (the reference layout; without the mark the page below may be
  live, and no hole is made). The frame is never handed out, so the hole is permanent.
- Each idle stack's guard, holed in Phase 4 while only the boot CPU runs (a local flush
  suffices). Permanent.
- On riscv64, each SSE stack's guard, the stack the hardlockup detector's handler runs on
  (`arch/riscv64/sse.rs`, [scheduling-internals.md](scheduling-internals.md) § Softlockup
  Watchdog), carved and holed in Phase 4 as an idle stack's is, where the firmware has the
  SBI SSE extension. Permanent.
- Each Thread slab's guard page, holed when the thread is created and mapped again when
  its slab is freed, before the page returns to its Memory capability. The page is the
  caller's memory, debited with the rest of the slab, and unusable while the thread
  exists.

A hole in a chunk the direct map maps with one 2 MiB leaf first splits the chunk into a
leaf table of the same translation. The leaf tables come from the guard-table reserve,
one frame per 2 MiB chunk of RAM (`stack_guard::reserve_frames`), seeded from the
pristine buddy in Phase 4 and counted in the kernel reserve, so a split never fails; a
split chunk stays split and its table stays consumed, and the reserve's unused frames are
never returned.

Holes and fills take no lock (`mm/direct_map.rs`), so thread creates and deletes on
different CPUs do not wait for one another here. A page's leaf entry has one writer at a
time, the page's owner: `stack_guard::close` restores the entry before the slab returns to
its Memory capability, whose allocator hands the page to its next owner under a lock, so
that owner finds the entry as the last one left it, and each edit is one atomic store. Two
owners can race only to split the 2 MiB leaf that maps both their pages. A split is made
under the reserve's lock, a leaf lock, at most once for each chunk, and the directory entry
names the table (a Release store) only after every entry of the table is written, so
no walk, a CPU's included, finds a table half filled, and no edit precedes the fill that
could lose it.

Making a thread's hole sends no shootdown and makes no local flush: nothing reaches the
guard page before the new thread first runs, and every CPU's flush record, the creating
CPU's included, predates the hole. A global guard epoch counts the holes: thread
creation advances it after the edit and stamps the new value in the TCB (`guard_epoch`),
and each CPU records the epoch of its last guard flush (`PerCpuData::guard_epoch_flushed`).
At every switch-in `schedule()` compares the incoming thread's stamp with that record and,
when the stamp is newer, reads the current epoch, flushes the CPU's whole TLB in every
address space (`flush_all_contexts`), and records the epoch it read, never a later one
(`stack_guard::flush_before_run`), as `sched::enter` does before init's first run, which no
switch-in starts. A stale translation of a thread's guard page lets an overflow through only
while that thread runs on that CPU, and every run starts with a switch-in there or with
`sched::enter`, which flushes first whenever the CPU's last flush predates the hole; the
epoch is advanced after the edit, so a CPU that reads an epoch at or past the stamp
flushes after the edit is visible. The direct map's entries are not global and are cached
under every address space a CPU has run, so on x86-64 with tagged TLBs the flush is
INVPCID's all-context form (no instruction drops one non-global address from every PCID),
a CR3 reload without tags, and `sfence.vma zero, zero` on riscv64. The cost is a compare
per switch and at most one local flush per CPU per run of newer threads, with no IPI.

Filling a hole, before the slab returns to its Memory capability, sends no shootdown
either. Where a CPU may cache the not-present entry (`CACHES_NOT_PRESENT_ENTRIES`:
riscv64, without Svvptc), the filling hart drops its own (`flush_kernel_page`,
`sfence.vma va, zero`), and another hart that kept the entry reaches the page in one of
two ways. As a kernel stack, the page belongs to a new Thread slot whose creation holes
that slot's guard and advances the guard epoch after this fill, so the hart flushes its
whole TLB before it first runs that thread (`flush_before_run`, above); a hart that faulted
on its own kernel stack would nest a trap frame on the same page before the first trap
saved its state, and this flush keeps that from happening. Any other use faults on a
different stack, and the S-mode spurious-fault retry (`paging::kernel_fault_is_spurious`)
finds the live entry valid for the load or store, flushes it locally, and re-executes.
x86-64 caches no not-present entry and needs neither.

An overflow halts the overflowing CPU with a diagnostic (`fatal`). On x86-64 the fault on
the guard cannot push its frame on the overflowed stack and escalates to a double fault,
which runs on IST1. On riscv64 an S-mode trap pushes its frame on the stack it interrupts,
so the trap entry compares the frame's base with the hart's stack floor
(`PerCpuData::kernel_stack_floor`, the base of the stack it runs on) and, below it,
switches to a static overflow stack (with shadow stacks on, and to that stack's own
shadow stack) and halts (`interrupts::kernel_stack_overflow`) instead of nesting faults
until the frames pass the guard. `context::switch` writes the incoming thread's floor
(`SavedState::stack_floor`) at its stack-pointer swap, so no trap sees one stack with
another's floor; the boot sets the handoff stack's and each AP's idle stack's before their
first switch ([arch-interface.md](arch-interface.md) § `context`). The SSE entry, which
runs on a stack of its own, sets the floor to that stack's base for the handler's run and
restores the interrupted context's floor before it completes the event.

A frame larger than a page could step over a single guard page. Each architecture keeps
every overflow on the guard by its own means:

- On x86-64 the kernel targets emit inline stack probes
  ([build-system.md](../../../docs/build-system.md) § Custom Targets): a function whose
  frame passes a page touches each page of it in turn, from the top down, and every `call`
  pushes its return address, so the stack is written at least once in every page it
  descends through, and every frame meets the guard.
- On riscv64 the probes do not give that: a `call` writes nothing to the stack, LLVM
  splits a large prologue into a first stack-pointer adjustment within the 12-bit
  immediate, whose local area below the register saves is never written, and the rest, and
  a leaf frame of up to a page is not probed at all. The span between two stores can then
  pass 10 KiB. Instead, every function of the riscv64 kernel image has a frame of at most
  2032 bytes ([coding-standards.md](../../../docs/coding-standards.md) § Kernel Stack
  Frames), which `cargo xtask build` checks on every riscv64 kernel image. A function
  stores only inside its own frame, and one that calls saves its return address there, so
  two consecutive stack stores are less than 4064 bytes apart and no 4 KiB guard page lies
  between them, whatever LLVM's prologue layout. The bound holds without probes; the
  assembly paths (the trap entry and its floor check above, `context::switch`) have fixed
  frames well below it. Syscalls that hold kilobytes of data at once hold them in the
  per-CPU syscall scratch buffer (`syscall::scratch`), not on the stack, and boot builds
  its large structures in place, in the memory they are handed over in.

Phase 8 halts unless the handoff stack's guard (when Phase 3 found one), every idle
stack's guard and every riscv64 SSE stack's guard are unmapped.

### Shadow-Stack Pages

When the kernel runs on supervisor shadow stacks (CET on x86-64, Zicfiss on riscv64;
[return-address-integrity.md](return-address-integrity.md)), every shadow stack is one
4 KiB page whose direct-map leaf has the shadow-stack encoding (on x86-64 present, R/W
clear, Dirty set; on riscv64 W set, R and X clear; `stack_guard::shadow_entry`), so
no ordinary store reaches it. `mm/stack_guard.rs` makes and ends these leaves by the same
edits, and from the same guard-table reserve, as the holes:

- Each CPU keeps `shadow_stack::CPU_PAGES` pages (its idle thread's shadow stack and, on
  x86-64, the two IST stacks') from the top of its idle block's spare, directly below the idle
  stack's guard; Phase 4 writes them and gives them the encoding while only the boot CPU
  runs (`stack_guard::shadow_on_boot_cpu`), and the rest of the spare goes back to the
  buddy. The handoff stack's shadow stack is one buddy page converted the same way in
  Phase 5, and so is the shadow stack of riscv64's overflow stack (§ Kernel Stack
  Guards). All of these are permanent.
- A Thread slab's last page is its shadow stack. Thread creation writes the page's first
  words, then converts it together with the guard hole (`stack_guard::hole`). Freeing the
  slab maps the page read-write again with the guard (`stack_guard::close`), flushes this
  CPU's entry and advances the guard epoch. A CPU that runs the page as a new kernel stack
  flushes first by the guard epoch, as above. The other CPUs' stale translations end by the
  same epoch, with no shootdown:
  - A stale writable translation of a new shadow stack, on any CPU and not only the one that
    runs the thread, lets an ordinary store reach it. The creating CPU flushes its own entry.
    While shadow stacks are on, every CPU that runs a thread compares the guard epoch with its
    record at each timer tick, and an idle CPU before each wait of its idle loop, and flushes its
    whole TLB when the epoch is newer (`stack_guard::flush_if_behind`), so at most once a tick or
    a wait; the CPU that runs the thread flushes before it does. Another CPU can therefore keep a
    writable translation of a live shadow stack until its next tick. The tick period is 1 ms, so
    the window is at most 1 ms of that CPU's running time, and longer while it runs with
    interrupts masked. A CPU that waits in its idle loop makes no store: one that falls behind
    there keeps the translation until the interrupt or wake that ends the wait, whose handler
    runs before the next pass flushes, or until the first tick of the thread it then runs.
    No correct store uses the translation: only a store through a corrupted pointer, on a CPU
    that had the page cached before the conversion, reaches the shadow stack in that window,
    and a pointer whose value an attacker chooses can as well name the page tables, which the
    direct map maps writable.
    A shootdown at creation would end the window once every online CPU had answered, for one
    interrupt to each of them at every creation. Measured on x86-64, it raises the cost of
    creating, running and deleting a thread from 17,000 to 61,000 cycles at 4 CPUs and from
    18,000 to 277,000 at 16, on a host that is itself a guest, where an interrupt between CPUs
    is dearer than on bare metal
    ([return-address-integrity.md](return-address-integrity.md) § Verification Record,
    check 9). What the refill after the tick's flush costs was not measured.
  - A stale shadow-stack translation, kept after the slab was freed, faults the CPU's first
    ordinary store to the reused page, until the CPU's next flush ends it too.
    - x86-64 raises a page fault. The ring-0 page-fault path finds the live 4 KiB leaf
      writable, flushes the entry and retries the store
      (`paging::kernel_write_fault_is_spurious`).
    - riscv64 raises a store/AMO access fault, for a store, an AMO and a store-conditional
      alike. Physical memory protection and memory attributes raise it too, so the S-mode trap
      path retries one only when the live 4 KiB leaf permits the store and the hart is behind
      the guard epoch, which `stack_guard::close` advances after its fill. The retry flushes
      the whole TLB and brings the record up to date, so a refusal by the physical memory
      system faults again and halts the hart. The check takes no lock, and up to the
      retry the trap path stores only to per-CPU data and to the stacks the hart runs on, which
      are the boot's or a thread's that the hart flushed for before it ran it, so a stale entry
      cannot fault the path that resolves it.

A shadow stack that outgrows its page runs onto the page below it. Below a Thread's
shadow stack lies its save area's last page, and below the idle shadow stack lies a buddy
page, both ordinary memory, so the shadow-stack push faults there. x86-64's IST shadow
stacks lie above the idle one and hold one event each. QEMU's TCG raises no such fault on
riscv64 ([return-address-integrity.md](return-address-integrity.md) § Verification Record,
check 3).

### Kernel Stack Depth

Every idle, thread, and handoff stack is filled with `STACK_PAINT` (`boot_protocol::layout`)
when it is allocated, so a word that no longer holds the paint was written, and its deepest use
is the span from its top down to the lowest written word the depth scan finds (`stack_depth.rs`,
below). `SYS_SYSTEM_INFO(StackHighWater)` reports the span per class
([syscalls.md](syscalls.md) § `SYS_SYSTEM_INFO`):

- Idle stacks: painted in Phase 4 as each is drawn from the buddy, and sampled across
  every CPU at the query, one CPU at a time with interrupts enabled and preemption
  disabled. The owning CPU may be running on the stack, so each word is read with the
  arch's opaque racy load (`load_word_racy`); the result is a depth the stack reached
  during the scan.
- Thread stacks: painted when `SYS_CAP_CREATE_THREAD` carves the slab, a full overwrite
  of the stack pages (and for init's thread when boot code carves it), and scanned when
  the thread's slab is freed; the query also scans the caller's own stack. A live
  thread's stack other than the caller's is not counted until it is freed.
- The handoff stack: painted by the bootloader, which marks its lowest word with
  `HANDOFF_STACK_BASE_MARK` ([boot-flow.md](../../boot/docs/boot-flow.md) § Step 6). The
  kernel records its stack pointer at `kernel_entry`'s first statement, rounds it up to
  a page boundary for the stack's top (the reference bootloader's top is page-aligned and
  `kernel_entry`'s frame is smaller than a page), confirms the bottom by the mark, and
  scans the stack in `sched::enter`, after the BSP's deepest remaining call on it and just
  before it leaves for init's kernel stack (the shallow entry frames below are not counted).
  The class reads as unlocated when the mark is absent, which an overflow of the stack, or a
  bootloader that does not mark it, causes; the error the selector then returns is in
  [syscalls.md](syscalls.md) § `SYS_SYSTEM_INFO`.

The kernel paints with the arch's `fill_words`, one `rep stosq` on x86-64 and eight `sd` per
64-byte line on riscv64. A thread's stack is painted even when its pages read zero: a retype
clears nothing, and the holder of the Memory capability may have written the bytes at or above
the retype cursor before a thread was carved over them (§ Kernel Object Memory), so zero cannot
stand for untouched.

The scan reads the first word of each 64-byte line from the stack's base up to the lowest line
whose first word was written, then walks down from the line below it word by word, line after
line, and stops after eight consecutive lines every word of which still holds the paint
(`GAP_LINES`, 512 bytes). It finds the lowest written word unless eight or more wholly unwritten
64-byte lines lie together between that word and the lowest written first word of a line above
it; a write below such a gap is not counted, and no fixed byte bound holds for that miss, as none
holds for any scan that reads fewer than every word. The scan never counts a painted word, so the
report is a lower bound on the depth the stack reached: a frame that reserves stack it never
writes is not seen either. A stack sized from the report allows, above it, for what the report
cannot show: the unwritten reserve of the deepest frame, which on riscv64 can reach the
2032-byte frame bound ([coding-standards.md](../../../docs/coding-standards.md) § Kernel Stack
Frames), and the depth of any write below an unwritten gap of 512 bytes or more.

The x86-64 interrupt stacks (the IST stacks for the NMI, double-fault and machine-check
paths) are not painted and this report does not measure them; their budget rests on the
static audit, and for the hardlockup report on the NMI stack on its comparison with the timer
interrupt's report on a thread's kernel stack, stated at `IST_STACK_SIZE`
([limits.md](../../../docs/limits.md)).

The ktest cell `stress::stack_depth` reports the three classes after Tier S. The bounds
it measured are stated at `KERNEL_STACK_PAGES` (`sched/mod.rs`) and `HANDOFF_STACK_BYTES`.

---

## Page Table Node Ownership

Intermediate page table nodes (every level below the root: PML3/PML2/PML1 on
x86-64, plus the PML4 under 5-level paging; two to four of them on RISC-V,
depending on the negotiated paging mode) are one 4 KiB page each and are owned
exclusively by the address space that contains them; no reference counting is
needed. Their source depends on the mapping path:

- `SYS_MEM_MAP` and `SYS_MMIO_MAP` into a retype-backed address space (every
  user address space, including init's bootstrap space) draw them from the
  page pool of the space's wrapper object, seeded at creation and refilled by
  `SYS_POOL_DONATE` donations from Memory caps; the map returns `OutOfMemory` when
  the pool is empty. The pooled map path marks each table it installs with a
  software bit in the parent entry (`POOLED_TABLE`); a reclaiming unmap
  (`MEM_UNMAP_RECLAIM_PTS`) returns a now-empty node to that pool only when
  its parent entry carries the bit.
- Kernel-direct mappings through `AddressSpace::map_page` (the Phase 9 init image, InitInfo
  page, and stack) draw them from the fixed kernel page-table pool
  (`mm::kernel_pt_pool`). No map syscall reaches that pool: every address space
  records its create-time donation before it is published (both constructors
  fail rather than publish one without), so `SYS_MEM_MAP` and `SYS_MMIO_MAP`
  always take the pooled path, and refuse with `OutOfMemory` should that
  invariant ever break (`AddressSpaceObject::require_create_donation`).

A leaf table that a promotion replaces stays the space's: it waits, still debited, on the space's
demotion stack until a demotion takes it back or an unmap of the whole window frees it to the pool
(§ Large Leaves).

No per-node tracking structure exists. On address-space destruction the kernel
does not walk the tables: the wrapper returns every donation wholesale to its
source Memory cap, which reclaims the pool-drawn nodes with it, and the root
table goes with the create-time slab. Kernel-direct nodes are never returned
to the kernel page-table pool. Only init's bootstrap space holds any, and
procmgr destroys it at init's reap (see
[docs/process-lifecycle.md § Init reap](../../../docs/process-lifecycle.md#init-reap)),
so they stay consumed. This residue is an accepted cost, not a defect or
design intent to reclaim: it is bounded by the pool seed (`POOL_SEED_PAGES`,
64 pages), and the pool is a fixed kernel reserve accounted as
kernel-reserved at Phase 7, so returning the nodes would make no page
available to userspace.
See [capability-internals.md](capability-internals.md) § Page Pools for the
donation-record mechanism.

---

## Summarized By

[Boot Flow](../../boot/docs/boot-flow.md),
[Kernel Handoff Contract](../../boot/docs/kernel-handoff.md),
[Page Tables](../../boot/docs/page-tables.md), [core/kernel/README.md](../README.md),
[Architecture Abstraction Layer](arch-interface.md),
[Capability Subsystem Internals](capability-internals.md),
[Stopping and Restarting a CPU](cpu-stop.md),
[Kernel Cross-Boundary Disclosure Inventory](cross-boundary-disclosure.md),
[Kernel Initialization Sequence](initialization.md), [IPC Subsystem Internals](ipc-internals.md),
[Return-Address Integrity](return-address-integrity.md), [Scheduler Internals](scheduler.md),
[SMP Scheduling and Locking Invariants](scheduling-internals.md),
[Syscall Interface Specification](syscalls.md),
[Capability Model](../../../docs/capability-model.md),
[Coding Standards](../../../docs/coding-standards.md),
[Memory Model](../../../docs/memory-model.md),
[Process Lifecycle](../../../docs/process-lifecycle.md),
[init Bootstrap Stages](../../../services/init/docs/bootstrap.md),
[services/procmgr/README.md](../../../services/procmgr/README.md)
