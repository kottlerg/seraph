# Capability Subsystem Internals

This document covers the implementation of the capability subsystem. The design —
capability types, rights, derivation, revocation, and transfer semantics — is
specified in [docs/capability-model.md](../../../docs/capability-model.md). This document
covers the data structures and algorithms that realise those semantics.

The capability subsystem comprises six components:

1. **CSpace** — per-process capability space (slot storage and lookup)
2. **CSpace registry** — the RAM-sized arena mapping a `CSpaceId` to its live CSpace and epoch
3. **Page pools** — the donated pages behind a CSpace's slots and an address
   space's page tables, and the record of every donation
4. **Capability slot** — in-memory representation of one capability
5. **Range capability objects** — the Mmio, IoPort, and Interrupt objects, which record the
   mappings, port bindings, and interrupt binding made through them so revocation can withdraw
   them
6. **Derivation tree** — cross-process tree for revocation

---

## CSpace Implementation (`cap/cspace.rs`)

### Design Constraints

From [docs/capability-model.md](../../../docs/capability-model.md) § Capability Spaces:

- O(1) lookup — descriptor-to-slot resolution on every IPC call
- Stable indices — a descriptor never changes after assignment
- Grows on demand — no upfront size prediction needed
- Pay-as-you-go — every slot page is drawn from a pool the owner funded
  with its own Memory caps, so per-process kernel memory is bounded by
  what the process paid for

### Storage: Hybrid Radix Directory

The CSpace is a hybrid radix: an inline root of 256 pointers, split into four regions, plus
pool-allocated directory pages fanning out to further leaves (similar to a page table with a
large root). The direct region's root entries name leaves; each later region's entries name
directory pages one level deeper than the region before it:

```rust
pub struct CSpace
{
    /// Direct region: inline pointers to the first L1_DIRECT leaf pages.
    direct: [AtomicPtr<CSpacePage>; L1_DIRECT],
    /// Indirect region: inline pointers to level-1 directory pages.
    indirect: [AtomicPtr<DirPage<CSpacePage>>; L1_INDIRECT],
    /// Double-indirect region: inline pointers to level-2 directory pages.
    double: [AtomicPtr<DirPage<DirPage<CSpacePage>>>; L1_DOUBLE],
    /// Triple-indirect region: inline pointers to level-3 directory pages.
    triple: [AtomicPtr<DirPage<DirPage<DirPage<CSpacePage>>>>; L1_TRIPLE],
    /// Grow cursor: leaves 0..next_leaf are allocated, contiguously.
    next_leaf: AtomicU32,
    /// The free slots (§ Free Slot Tracking).
    free: FreeSlots,
    /// The CSpace lock: growth, and a lookup of a busy slot.
    lock: Spinlock,
    // ... (identity, wrapper pointer, draining flag, diagnostics)
}

/// One page of CSpace slots (a leaf).
struct CSpacePage
{
    slots: [CapabilitySlot; L2_SIZE],
}

/// One pool-allocated directory page: DIR_FANOUT pointers to the level below.
struct DirPage<T>
{
    entries: [AtomicPtr<T>; DIR_FANOUT],
}
```

| Region | Root entries | Leaves per entry | Slots | Directory loads |
|---|---|---|---|---|
| direct | `L1_DIRECT` (128) | 1 | 0 to 7,167 | 0 |
| indirect | `L1_INDIRECT` (64) | `DIR_FANOUT` (512) | 7,168 to 1,842,175 | 1 |
| double-indirect | `L1_DOUBLE` (63) | 512² | 1,842,176 to 926,686,207 | 2 |
| triple-indirect | `L1_TRIPLE` (1) | 512³, used up to the ceiling | 926,686,208 to 4,294,967,263 | 3 |

The concrete values of `L1_DIRECT`, `L1_INDIRECT`, `L1_DOUBLE`, `L1_TRIPLE`, `DIR_FANOUT`, and
`L2_SIZE` are implementation constants chosen so that one `CSpacePage` fits a single pool page,
one `DirPage` of any level is exactly one pool page, the root keeps 256 entries (a const assert
holds the sum), and the regions reach the cap handle's index field. `L1_DIRECT`, `L1_INDIRECT`,
`L1_DOUBLE`, `L1_TRIPLE`, and `DIR_FANOUT` are not part of the public ABI, while `L2_SIZE` is
published as `CSPACE_SLOTS_PER_PAGE` (userspace funding arithmetic depends on it, and a const
assert pins the two together), so changing it is an ABI change. The directory's structural
ceiling, `MAX_SLOTS_STRUCTURAL`, is the whole leaves the 32-bit index field addresses:
`MAX_LEAVES`, 2^32 / `L2_SIZE` (76,695,844) leaves of `L2_SIZE` slots, 4,294,967,264 slots; the
last 32 indices of the field, which a whole leaf cannot hold, resolve nothing. It is the only slot
bound a CSpace has, set by the handle's ABI width rather than by the directory; capacity below it
is whatever the owner-funded slot-page pool backs (see
[docs/capability-model.md](../../../docs/capability-model.md) § Address-space and
CSpace growth budgets).

**Lookup is O(1):** A descriptor `d` selects leaf `d / L2_SIZE` and slot `d % L2_SIZE`. A leaf of
the direct region resolves through the inline root alone; a leaf of each later region through one
more directory page than the region before it, so a lookup makes at most three dependent
directory loads before the slot read, three only past slot 926,686,207. No hash, no search.

**Growth is O(1) and strictly ordered:** leaves are materialised in index
order behind the `next_leaf` cursor, so allocated leaves are always the
contiguous range `0..next_leaf`. A grow past the direct region first materialises every missing
directory page above the new leaf, top level first, from the same owner-funded pool (roughly one
extra pool page per `DIR_FANOUT` leaves, and one per `DIR_FANOUT` pages of the level below); a
directory page that outlives a failed lower-level or leaf allocation stays published — already
paid for, it serves the next grow. Pages are never freed while the CSpace is live (slot indices
must remain stable).

**Memory ordering and lock domains:** directory and leaf pointers are write-once while the CSpace is
live, published with Release after full initialisation, and read with Acquire by the lock-free
readers. A slot is taken from the free slots, filled, freed, and given back without a lock of the
CSpace: a CPU that has taken a slot owns it until its fill publishes it, and the frees of one slot
exclude one another through the global derivation write lock, which every free holds. The derivation
linkage of occupied slots changes only under that same lock (which reaches any registered CSpace's
slots through the registry). The `CSpace` lock serialises growth, and admits the lookups of a slot
too busy for the lockless entry one at a time ([§ Lockless Lookup](#lockless-lookup)); it is never
taken while the derivation lock is held ([§ Global Derivation Lock](#global-derivation-lock)). Every
field of the `CSpace` and of a slot is an atomic (the lock's own state aside), so the `CSpace` and
its slots are shared only through shared references and every method takes `&self`: a lockless
reader and a writer never hold a `&` and a `&mut` to the same memory at once, and no field is a bare
one that a lock owns. What serialises each:

| Field | Serialised by |
|---|---|
| `direct`, `indirect`, `double`, `triple` and the directory pages' entries | the `CSpace` lock for their one write each (Release); read lock-free with Acquire |
| `next_leaf` | the `CSpace` lock for its writes (Release); read lock-free with Acquire |
| `free`: the permits, the recycled stack's head, the unused cursor | none: read-modify-writes of one word each ([§ Free Slot Tracking](#free-slot-tracking)) |
| `pool_exhaustions` | none: a Relaxed diagnostic counter |
| `kobj` | written once after construction, before the `CSpace` is shared |
| `draining` | the derivation write lock ([§ Teardown Drain](#teardown-drain)) |
| a slot's header word | its fill by the CPU that took the slot, its free, its burial and the listed bit under the derivation write lock, and the lookups' read sections ([§ Lockless Lookup](#lockless-lookup)) |
| a slot's badge and object | written only by a fill or a free, as the header word, and the badge by a burial ([§ Unfinished Revokes](#unfinished-revokes)) |
| a slot's derivation links | the derivation write lock on an occupied slot, the CPU that owns it on a `Null` one (the recycled stack's link among them) |

A syscall that uses the object a handle names resolves the handle through `syscall::pin_slot` (or
`lookup_cap`, its single-type form): it reads the slot's tag, generation, rights, badge, and object
inside the slot's read section, without the `CSpace` lock, and takes a reference on the object
before it leaves the section ([§ Lockless Lookup](#lockless-lookup)), the syscall pin of
[§ Kernel Object Reference Counting](#kernel-object-reference-counting). The pin keeps the object
live for as long as the handler uses it, whatever releases the slot's own reference meanwhile: a
sibling's delete of the last capability, or another holder's revoke of an ancestor. Every
derivation of an Mmio, IoPort, or Interrupt capability, like a narrowed SchedControl derivation, is
a distinct object linked under its source
([§ Range Capability Objects](#range-capability-objects)), so
another holder's revoke of an ancestor can release it directly; for a same-object derivation, as
in the kill-process pattern, it is the delete following the revoke that releases it. Either way the
object is freed only when its count reaches zero, which a held pin defers until the syscall drops
it. Derive pins its source the same way, so the reference it takes for the
new slot never lands on a freed object, and still revalidate the source slot under the derivation
write lock before they link the new one (see [§ Global Derivation Lock](#global-derivation-lock)).
The IPC transfer pre-validation (`prevalidate_sender_caps`) reads each object's reference count
against the ceiling inside the slot's read section, where the slot keeps its reference on the
object, and so does `CAP_INFO_SOLE_REFERENCE`. The remaining lock-free readers, the capability-tree
syscalls' unlocked pre-checks, read only the tag and generation of a slot and dereference no
object. Neither holds the derivation lock: their checks only narrow the race they act on, and the
locked path re-decides.

**Slot 0** is always null. The leaf covering slot 0 exists once the CSpace
has grown, but the slot is permanently locked to the null capability,
enforced at the lookup level (see
[docs/capability-model.md](../../../docs/capability-model.md) § Capability Spaces).

### Lockless Lookup

A lookup of one slot does not take the `CSpace` lock, so lookups of different slots, and of the same
slot, run in parallel; a free of a slot excludes the lookups of that slot alone. The slot's first
word is its **header word** (`cap::slot_header::SlotHeader`, one `AtomicU64`):

| Bits | Field |
|---|---|
| 0-4 | tag (`CapTag`; 0 is `Null`) |
| 5 | used: a receive came through this Receive capability since its receives were last ended ([§ Receives Through a Capability](#receives-through-a-capability)) |
| 6 | barred: a call that carries the capability is ending its receives, or its transfer is deciding |
| 7 | sent: the capability came in a message ([§ Origin of a Capability](#origin-of-a-capability)) |
| 8 | listed: a revoke of the capability has not ended ([§ Unfinished Revokes](#unfinished-revokes)) |
| 9 | closing: a free is in progress, or the slot is buried until one ([§ Unfinished Revokes](#unfinished-revokes)) |
| 10-15 | the reader count, 0 to `READERS_MAX` (63) |
| 16-31 | rights |
| 32-62 | the per-slot generation ([§ Per-Slot Generation](#per-slot-generation)) |
| 63 | held: a lookup under the `CSpace` lock is entering, and no other enters |

**The read section.** `pin_checked` (behind `pin_slot`, `lookup_cap` and `lookup_receiver`) loads
the word. A word that is `Null` or of another generation than the handle's answers
`InvalidCapability` at once, decided on that word. Otherwise the lookup enters the slot's **read
section** with a compare-and-swap that adds one reader to the word it read (Acquire), reads the
badge and the object, takes its reference on the object, and leaves with a `fetch_sub` of its reader
(Release). The type and rights checks are computed from the word it entered on. A lost
compare-and-swap decides again on the word it found, at most `ENTER_TRIES` (4) times. A closing word
answers as the free it announces will: `InvalidCapability`. The first try is inline and tests the
word in one step (`HeaderWord::admits`); when it fails, an out-of-line path loads the word again,
decides what refused it, and makes the other tries (`CSpace::enter_slot`).

A receive marks the slot used inside its read section, and also reads the word without entering
(`NamedCap::held`, a `SeqCst` load): it asks whether the capability it resolved is still in its
slot, used and not barred, after it has published itself as a receiver or taken the endpoint's lock,
and reads neither the badge nor the object ([ipc-internals.md](ipc-internals.md) § Wait Queues,
Ordering).

**The locked fallback.** A held word, a full reader count, or a fourth lost compare-and-swap sends
the lookup to the `CSpace` lock (`CSpace::enter_slot`), under which it enters the same read section:
the lock gives it no hold on the slot, which a free can take beside it. It sets the held bit, which
bars every other entry, waits while the reader count is full, and enters with a compare-and-swap
that adds its reader and clears the bit. From the held bit on, the word changes only when a lookup
inside leaves, when the listed bit or a mark of the capability's receives changes, or when a free
closes the slot, so the fallback waits at most one read section of the lookups inside and loses at
most one compare-and-swap to each of them and to each of those changes, whatever the rate of new
lookups. On a word that no longer holds the handle's capability it clears the bit and answers
`InvalidCapability`.

**The writers.** A slot changes its tag, rights, generation, badge or object only by a fill or a
free; no path writes an occupied slot's fields in place.

- A fill (`SlotPermit::fill`, behind every insert) writes a `Null` slot that its CPU has taken from
  the free slots, which no lookup enters: the badge, the object and empty links first, then the
  occupied word, published with Release. The inserts take the new slot's badge, so a derivation or a
  move that carries a badge writes it in the fill, before the publication. The generation in the
  handle is the one the fill read before the publication, since a sibling can free and refill the
  slot from then on.
- A free (`CSpace::free_slot`), under the derivation write lock, uncounts the slot on an object that
  counts its slots ([§ Kernel Object Reference Counting](#kernel-object-reference-counting)), then
  sets the closing bit with Release, so a receive that reads the slot closed reads its endpoint's
  lowered count ([ipc-internals.md](ipc-internals.md) § Wait Queues, Ordering), waits until the
  reader count reads zero (Acquire), writes the `Null` slot, and publishes the `Null` word of the
  next generation, every other bit clear. The slot is then the freeing CPU's, which gives it
  back to the free slots. The slot's reference on the object goes into the hold's `Batch`, which
  releases it after the hold ([§ What a Leaving Capability Owes](#what-a-leaving-capability-owes)).
- A burial ([§ Unfinished Revokes](#unfinished-revokes)), under the derivation write lock, begins as
  a free does: it uncounts the slot, sets the closing bit and waits until the reader count reads
  zero. It then writes the burial's number, and whether the slot was its endpoint's last with the
  Receive right, over the badge, which no lookup of a closing slot reads, and leaves the slot closed
  and occupied until a free, which does not uncount it again, takes it.
- The listed bit is set and cleared in place (`fetch_or`, `fetch_and` of bit 8) under the
  derivation write lock. A lookup does not read it; a lookup's compare-and-swap that loses to its
  change is one of its tries.
- The used and barred bits are set and cleared in place, by one read-modify-write each: used by a
  receive in its read section, barred by a call that carries the capability in a read section of its
  own or by a transfer under the derivation write lock ([§ Receives Through a
  Capability](#receives-through-a-capability)). A lookup reads neither. The sent bit is written by
  the fill and changes only with the slot's next one.
- A new leaf's slots are `Null` words of generation 0, written before the leaf is published; the
  derivation links are written under the derivation write lock, or by the CPU that owns a `Null`
  slot, and no lookup reads them.

**The waits.** No lookup enters a closing word, since every compare-and-swap from an earlier word
fails, so a free waits at most one read section of each lookup already inside: two loads, one
reference increment and one `fetch_sub`, with interrupts masked. A lookup's read section runs in
syscall context with interrupts masked (`pin_checked` asserts it in a debug build), takes no lock,
never parks, and is never preempted, so the wait is bounded whatever the number of CPUs or the
rate of lookups. A lookup waits for nothing but its at most `ENTER_TRIES` compare-and-swaps, then
the `CSpace` lock and the fallback's entry. The read section is the innermost of the kernel's waits:
a free waits on it under the derivation write lock, a fallback under the `CSpace` lock, and nothing
is taken inside it
([scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy)).

**Memory ordering.** The fill's Release publication of the word, and the lookup's Acquire
compare-and-swap that reads it or a later read-modify-write of the word, order the badge and the
object before the section's reads of them. Each section's Release `fetch_sub` and the free's
Acquire load that reads the count zero order every read and the reference increment of every
section before the free's writes of the slot and its caller's release of the slot's reference. So
a lookup that entered on an occupied word takes its reference while the slot still holds its own,
and never reads a field of a later fill. The protocol's schedules are checked exhaustively by the
host model in `cap/lookup_model.rs`, and the header word's operations by the Kani proofs of
`cap/slot_header.rs`; the memory orderings are argued here, not model-checked.

### Speculative-Execution Hardening

The rule is [docs/capability-model.md](../../../docs/capability-model.md) § Capability Spaces:
resolving a handle, and the handler's use of it past resolution, hold under speculative execution.
A bound enforced only by a conditional branch does not hold on a mispredicted path, where the
loads behind the branch execute with the out-of-bound value, so every bound between a
user-supplied handle and the object it names is also enforced as data. The syscall handlers hold
the same line past resolution: a right a handler tests beyond those its lookup requires, and a
user-supplied value that selects a kernel array entry, a span of frames, a page-table walk, or a
dispatch table entry, are enforced as data as well (the table below). These bounds are the
kernel's defence of the user-to-kernel boundary against bounds-check bypass on both
architectures; the posture on the other transient-execution classes and on isolation between
processes is [docs/capability-model.md](../../../docs/capability-model.md)
§ Microarchitectural Isolation.

The primitives are `arch::current::speculation::index_mask` and
`arch::current::speculation::hide`. `index_mask(index, bound)` is all-ones when `index < bound`,
else zero, computed without a branch (x86-64 `cmp` then `sbb`; riscv64 `sltu` then `neg`, base
RV64I, since the RVA23 floor defines no speculation barrier). It is inline assembly so the
compiler cannot prove the mask redundant inside the arm of the guarding branch and delete it, and
it is not `pure`, so it is not moved into such an arm either. `hide` passes a value through an
empty, non-`pure` assembly block, giving a copy the compiler cannot relate to the original.
`arch::nospec` builds the arch-neutral forms on the two: `index_mask`, `mask_index`,
`mask_index_u64`, `mask_span_u64` (a byte span kept when it lies inside an object, else emptied;
`mask_span_with` is its body, which the proofs of `mm::user_span` run on a stated `index_mask`),
`mask_if` (all-ones when a condition holds), `hide`, and `select_ptr` (one of two pointers chosen by
a mask).

A mask's output is opaque but its input is not. A condition that a dominating branch has already
tested is a constant inside that branch's arm, so a condition mask (`mask_if`) taken there on the
same condition is all-ones whatever the data. Every condition mask is therefore computed either
ahead of the branch it backs, or from a value passed through `hide` ahead of that branch, which the
branch does not let the compiler fold: after a slot's read-section entry, inlined and branching on
the slot's occupancy and generation, from the hidden copy of the header word the entry returns
(`SlotHeader::enter_first`); inside an arm of a dispatch on a slot's tag, from the tag `pin_checked`
hid at resolution (`PinnedCap::tag_mask`); and for a right tested after resolution, from the rights
it hid there (`PinnedCap::rights_mask`). An index mask (`index_mask`, or a `mask_index*` or
`mask_span_u64` form) taken inside the arm of the bounds branch it backs stays data, since its
input is the index or span, whose value the branch does not fix.

| Site | User-controlled value | Load it would steer | Hardening |
|---|---|---|---|
| `CSpace::leaf_ptr`, direct arm | handle index | `direct[leaf]` past the inline root | the leaf index is masked against `L1_DIRECT`; a failed bound selects `SENTINEL_LEAF` |
| `CSpace::leaf_ptr`, indirect, double-indirect, and triple-indirect arms | handle index | the region's root array past the inline root, then each directory entry | the region-relative index is masked against the region's span (`L1_INDIRECT × DIR_FANOUT`, `L1_DOUBLE × DIR_FANOUT²`, or, in the triple region, the leaves below `MAX_LEAVES`) before any load, and each directory index is reduced below `DIR_FANOUT`; a failed bound selects `SENTINEL_LEAF` |
| Leaf and directory pointers | handle index | a null leaf or directory dereferenced at an offset below one page | no pointer is null: unallocated entries name `SENTINEL_LEAF`, `SENTINEL_DIR`, `SENTINEL_DIR2`, or `SENTINEL_DIR3`, so the path has no null test |
| `syscall::pin_checked` (`pin_slot`, `lookup_cap`, `lookup_receiver`) | handle | the handler's typed accesses of a slot's object | occupancy, generation, type, and the rights the lookup requires are computed as values from a copy of the header word the lookup entered on, hidden ahead of the read-section entry's own branch, and folded into the object through `mask_if` ahead of the branches that refuse them: on a path past a failed check, the object is null |
| `prevalidate_sender_caps` | the handle of a capability to send | the object's reference count | occupancy and generation are computed as a value from the header word the read-section entry hid and returned, and folded into the object (`CapabilitySlot::object_for`); past a failed check, the object is null |
| the lookups under `DERIVATION_LOCK` that work on the slot itself: `check_transfer_ref_limits`, `move_cap`, `sys_cap_delete`, `sys_cap_revoke`, and the tail of `sys_memory_merge` | the handle of a capability to move, delete, revoke or merge | the slot's object, again when the path frees the slot, and the objects of the slot's descendants, freed by a revoke | in the hold (each hold of a revoke), occupancy and generation are computed as a value ahead of the branch that refuses the handle, and folded into the slot's index and its address (`CSpace::live_slot`), by which alone the rest of the path names the slot; past a failed check they are index 0 and an empty slot, which hold no object and no child |
| `sys_cap_info`, `wait_set_source`, `object_for_new_slot` | the slot's tag | a cast to the wrong object or state type | each tag arm casts the pointer selected by its own tag against the hidden tag (`PinnedCap::object_of`, `PinnedCap::tag_mask`, or `object_for_new_slot`'s `hidden_tag`) |
| `sys_wait_set_add` member right | the source's rights | the source's state, locked and written | the member right's mask (`PinnedCap::rights_mask`) selects the source pointer; past a failed test it is null |
| `sys_mem_map` and `sys_mem_protect` Write and Execute | the protection requested against the Memory cap's rights | the page-table walk of the map or protect loop | the requested rights' mask (`PinnedCap::rights_mask`) selects the address-space object the loop walks; past a failed test it is null |
| `sys_cap_info`, `CAP_INFO_MEMORY_PHYS_BASE` | the queried cap's rights, or the credential handle | the Memory object's `base`, read from a cap held without `PHYS` | the queried cap's `PHYS` mask (`PinnedCap::rights_mask`), or the credential's resolution, whose lookup folds `PHYS` into its object, selects the queried object; past a failed test it is null |
| `sys_mem_map` offset, each batch of `sys_memory_zero`, `sys_memory_write` and `sys_memory_copy` (`store_batch`), and the `sys_cap_info` `CAP_INFO_MEMORY_MAPPINGS` window | page offset and count | the frame-map counters of frames past the Memory object (`FramePins::pin` and the mapping loop; `frame_map::mappings_in`), and a batch's direct-map stores past it | the byte span is clamped to the object through `mask_span_u64`; a failed bound gives the empty span |
| `sys_mem_map`, `sys_mem_unmap`, `sys_mem_protect`, `sys_mmio_map` | virtual range | the page-table walk of the map, unmap, or protect loop into the kernel half of the root | `mm::user_page_range` returns the checked range as a `UserSpan`, whose constructor clamps it to `user_va_top` as `mask_span_u64` does, and the loop walks the range it returns; a failed bound gives the empty range at 0 |
| every copy of user memory (`uaccess`, `copy_caller_memory`, `copy_user_bytes`, `pin_source_frames`) | buffer address and length | the copy's loads and stores of kernel-half addresses, or its software walk into the kernel half of the root | the copy takes a `UserSpan`, which `UserSpan::new` clamps to `user_va_top` as `mask_span_u64` does, and a part of a span is clamped to the span the same way; a failed bound gives the empty span at 0, so the copy reaches no kernel-half address |
| `sys_aspace_harvest` | virtual range and page count | the page-table walk of the harvest's read and clear into the kernel half of the root, and the bitmap stores past the 512-byte kernel-stack bitmap | `mm::user_page_range` clamps the range as for `sys_mem_map`, and the walk takes its page count from the clamped range, masked below `MAX_HARVEST_PAGES + 1` through `mask_index`; a failed bound walks the empty range |
| `sys_memory_write` source | virtual range | the source walk's translations of kernel-half addresses through the caller's page tables, and the direct-map loads of the frames they name | `mm::user_page_range` clamps the range as for `sys_mem_map`, and each batch walks a part of the clamped range (`UserSpan::part`), clamped to it the same way; a failed bound walks nothing |
| `sys_thread_list_pages` | start address and run count | the software walk of `UserTables::scan` into the kernel half of the target's root, and the run stores past the scratch buffer | the span from the start to `user_va_top` is clamped through `mask_span_u64`, and the run count is masked below `MAX_PAGE_RUNS + 1` through `mask_index_u64` before the runs are staged; a failed bound walks the empty span at 0 |
| `sys_thread_read_regs` | image offset and length | the save-area loads past the area, and the copy's stores past the scratch buffer | the length is masked below `MAX_THREAD_MEM_COPY + 1` through `mask_index`, and `image_window` clamps each part of the span to the frame and the area through `mask_span_u64`; a failed bound gives the empty copy |
| `sys_entropy_contribute` | copy length | the copy's stores of caller-chosen bytes past the 256-byte kernel-stack stage | the length is masked below `MAX_ENTROPY_CONTRIBUTE_LEN + 1` through `mask_index` before its span is made; a failed bound gives the empty copy |
| `sys_thread_set_affinity` | CPU index | the per-CPU scheduler entries `migrate_ready_thread` locks and links on | `set_affinity_locked` masks the CPU against `CPU_COUNT` through `mask_index`; a failed bound selects CPU 0 |
| `sys_thread_set_priority` | priority level | the run queue the move links the thread on | the level is masked below `PRIORITY_MAX + 1` through `mask_index`; a failed bound selects level 0 |
| `syscall::dispatch` | syscall number | a jump-table entry past the table of the hot or the cold syscalls' `match` | a number at or past `SYSCALL_NR_BOUND` (abi/syscall) is refused, and both `match`es read the number through `mask_index_u64` |
| `sys_system_info` and `sys_cap_info` dispatch | info kind, or field selector | a jump-table entry past the dispatch's table | a value at or past `SYSTEM_INFO_BOUND` or `CAP_INFO_FIELD_BOUND` is refused, and the dispatch reads it through `mask_index_u64` |
| `sys_system_info` `CpuNode` and `NodeDistance` | CPU index, or the two node indices | the per-CPU node slab's loads past the slab, and the distance matrix's past the matrix | `numa::cpu_node` reads its entry through `mask_index` below the slab's CPU count, and `numa::distance_in` its cell through `mask_index` below the matrix's length; a failed bound reads CPU 0's entry or the first cell |
| `sys_system_info` `SchedStages`, in a kernel built with its `sched-stages` feature | stage word | the stage sums' loads past the recorder's array (`sched::stages`) | the word is refused at or past `SCHED_STAGE_COUNT` unless it names a count or the arm, and the stage index is read through `mask_index` below `SCHED_STAGE_COUNT`; a failed bound reads stage 0 |

The sentinels are four statics in `cap/cspace.rs`. `SENTINEL_LEAF` is 4032 zero bytes, an all-`Null`
`CSpacePage` when viewed as one, held as a plain byte array with no interior mutability (a slot's
fields are atomics), so it is placed in read-only data. `SENTINEL_DIR` is one page of level-1
directory entries, each naming `SENTINEL_LEAF`; `SENTINEL_DIR2`'s entries name `SENTINEL_DIR`, and
`SENTINEL_DIR3`'s name `SENTINEL_DIR2`, so a walk through any unallocated entry reaches
`SENTINEL_LEAF`. A `CSpace` starts with every inline entry naming its region's sentinel, and a grow
fills a new directory page's entries with the sentinel of the level below before publishing it.
`slot` refuses the sentinel leaf after the loads, so architecturally an unallocated index still
resolves nothing, and no path writes a slot of the shared page. The masked fallback of every
`leaf_ptr` arm is the sentinel, never leaf 0, so a mispredicted bound reads only `Null` slots and
never aliases a live slot of the caller's `CSpace`. Every resolution of a handle passes through
`slot`: `pin_slot`, `lookup_cap`, the capability-tree handlers, and the IPC transfer
pre-validation.

A misspeculated use of the null object that `pin_checked` folds a failed lookup into dereferences
null at a small offset. No address space maps a page below `USER_VA_FLOOR` (64 KiB), which every
capability object and the TCB fit under (`cap::object` asserts it at compile time), so that load
never reads memory a process chose, whether or not SMAP or a clear `SUM` stop it (see
[docs/memory-model.md § Userspace Layout](../../../docs/memory-model.md#userspace-layout)). A
right a handler tests after resolution, beyond those its lookup requires, is folded the same way:
`pin_checked` passes the slot's rights through `hide` into the `PinnedCap`, and the handler selects
through `PinnedCap::rights_mask` the object its accesses past the refusal go through, so a path
past a mispredicted refusal reaches null. The table lists every such right and every
user-supplied value outside the capability path that selects a kernel array entry, a span of
frames, a page-table walk, or a dispatch table entry.

### Free Slot Tracking

A CSpace hands out and takes back its slots without a lock (`cap/free_slots.rs`), so that no CPU
holding the derivation lock waits for another CPU's use of the same CSpace. Three atomics hold the
free slots:

```rust
pub struct FreeSlots
{
    permits: AtomicUsize, // free slots no taker has claimed
    recycled: AtomicU64,  // the stack of slots given back: (changes << 32) | top index
    unused: AtomicU32,    // the next index never handed out
}
```

- **Permits.** An insert first takes a **permit** (`CSpace::general_permit`, or
  `transfer_permits` for a message's worth), lowering the count, and growing the CSpace under its
  lock when the count is short. The permit is one free slot promised to its holder, so the fill that
  spends it (`SlotPermit::fill`) cannot fail and takes no lock. A permit dropped unspent gives its
  slot back. A path that fills a slot under the derivation lock takes its permits before the hold,
  or takes them inside it only if no grow is needed (`try_transfer_permits`).
- **Recycled slots.** A freed slot is pushed onto a stack linked through the slots themselves: the
  index of the slot under it goes in the index word of its `deriv_last_child` link, which means
  nothing else on a `Null` slot. A push and a pop are one compare-and-swap of the head word.
- **Unused slots.** A slot never handed out is not on the stack: the `unused` cursor passes over the
  indices of the allocated leaves in ascending order. A grow publishes the leaf, moves `next_leaf`,
  and then gives the leaf's permits, so growth writes no slot and costs the same whatever the leaf
  holds.

The invariant is that the recycled slots and the unused slots below the leaf cursor are together at
least the permits counted plus the permits taken whose slot is not yet taken. A taker therefore
always finds a slot: the top of the stack, or, when the stack is empty, an unused index. The loops
are lock-free, so a turn repeats only when another CPU's operation changed the word. A host test
enumerates every interleaving of three CPUs that take and give back slots over these operations.

A taker pops recycled slots first and unused ones in ascending order, so on a CSpace that has freed
nothing a run of consecutive inserts gets consecutive indices, across leaf boundaries too:
`InitInfo`'s contiguous Memory-cap ranges depend on it, and the boot population checks every run it
publishes (the RAM, hardware, ACPI-region, init-segment, init-stack, and InitInfo-region caps),
halting on the first slot out of place (`cap::extend_slot_run_or_fatal`;
[initialization.md](initialization.md) § Phase 7 and § Phase 9).

**A slot popped twice.** A pop reads the head, reads the link of the slot the head names, and swaps
the head for that link. Between the two another CPU can pop that slot and more, and push the slot
back; the index is then the same and the link is not. The head word's upper half counts the stack's
changes, modulo 2^32, so the swap fails. What is left is a CPU stopped between its read and its swap
for exactly a multiple of 2^32 changes: its swap would then succeed and put a slot in use back on
the stack. Interrupts are masked between the two, so all the kernel can run there is a non-maskable
interrupt's short handler; the host of a virtual machine can stop the CPU there, and so can the
firmware. It would have to for minutes, since each change is part of a syscall that makes or deletes
a capability, and to let the CPU go on at one count in 2^32. The process that owns the CSpace
chooses how many changes it makes, but not when its CPU is stopped nor for how long. No watchdog
excludes the case: one that finds the CPU standing still reports it and does not stop the kernel. It
is accepted, as the wraps of a `SlotId`'s epoch and of a handle's generation are
([§ Representation](#representation), [§ Per-Slot Generation](#per-slot-generation)).

**A slot freed twice.** A free runs under the derivation write lock and finds the slot `Null` when
an earlier one freed it, so it is refused with a warning, and no slot is on the stack twice.

Allocation is amortised O(1) and deallocation O(1).

### IPC Receive Reserve

Every `CSpace` keeps its last `IPC_RECV_RESERVE` free slots (`CSPACE_IPC_RECV_RESERVE` in the
ABI, equal to `MSG_CAP_SLOTS_MAX`, one message's worth) for IPC capability transfer:

- **General allocations** (`general_permit`: every create, `cap_derive`, memory split, kernel boot
  mint, and `cap_move`) take a permit only while that leaves `IPC_RECV_RESERVE` slots free, and
  grow the `CSpace` until it does. When the pool cannot grow they fail with the grow's
  error (`PoolExhausted`, `OutOfMemory` to userspace; `OutOfSlots`, `QuotaExceeded`, at the
  structural ceiling) while the reserved slots stay free.
- **IPC transfer allocations** (`transfer_permits` and `try_transfer_permits`, which
  `transfer_caps` uses for call, receive, and reply delivery) take any free slot, the reserved ones
  included, all of a message's at once, and grow only when too few are free.

`pre_allocate(n)` grows until `n` slots are free, counting reserved ones. So the worst-case
`pre_allocate(MSG_CAP_SLOTS_MAX)` that `SYS_IPC_RECV` makes before parking succeeds without
growth on a `CSpace` whose general slots are exhausted, and the received caps land in the
reserve. The degradation is reserve-then-wedge:

1. General allocations fail first, visibly, with `OutOfMemory`.
2. Receives keep working, and received caps take reserved slots, until transfers have spent the
   reserve.
3. Only then does a receive fail before parking, the condition
   [docs/ipc-design.md](../../../docs/ipc-design.md) § Receive-Failure Policy handles.

Freeing a slot reopens general allocation once more than the reserve is free. The reserve is not
a lock: two threads sharing a `CSpace` can both receive into it, and a transfer that finds it
spent fails as any destination shortage does. A process keeps general headroom above the reserve
by funding its pool (`std::os::seraph::fund_cspace_slot_budget`).

---

## CSpace Registry (`cap/registry.rs`)

The registry maps a `CSpaceId` to its live `CSpace` and current epoch. It is an arena of 16-byte
entries (pointer, epoch, free-list link), one per 4 KiB page of DRAM
(`mm::init::system_ram_bytes`), so the id space never runs out before the memory that pays for
the `CSpace`s does: every `CSpace` costs its creator at least one wrapper page. Storage is
two-level: a chunk table sized from DRAM (`chunks_for_ram`) and allocated from the buddy, each
slot naming one 1 MiB buddy block of 65,536 entries (`REGISTRY_CHUNK_ORDER`), so no RAM size
exhausts it; the count stops only at `MAX_ID_CHUNKS`, past 16 TiB of DRAM, where the `u32`
`CSpaceId` width holds no more ids. `cap::init_cspace_registry` carves the table and the chunks
in Phase 4
([initialization.md](initialization.md) § Phase 4), after the Phase-2 exclusions and before the
Phase-7 drain; a short buddy is fatal.

`alloc_cspace_id` hands out the most recently retired id, else the next fresh one, under one
spinlock with O(1) holds. A vacant entry keeps its epoch and threads the free list through its
link word, so the epoch `free_cspace_id` redraws at retirement (§ Representation) persists across
the vacancy and is the one the next tenant's `register_cspace` returns. The same lock counts the
ids handed out and not yet retired (`live_cspace_count`), which
`SYS_SYSTEM_INFO(LiveCSpaceCount)` reports ([syscalls.md](syscalls.md) § `SYS_SYSTEM_INFO`):
ktest reads it to check that every `CSpace` teardown returns its id.

`lookup_cspace` takes no lock. It loads the chunk pointer (Acquire), then reads the entry's
epoch, its pointer, and its epoch again, each with Acquire, and resolves only when both epoch
reads equal the stamped epoch and the pointer is non-null. The second epoch read rejects a
concurrent unregister, retire, reuse, and register that would otherwise pair the new tenant's
pointer with the old epoch. An id no installed chunk backs resolves nothing.

---

## Page Pools (`cap/object/mod.rs`)

The wrapper object that owns a `CSpace` (`CSpaceKernelObject`) keeps the
slot-page pool in a `PagePool`; the wrapper of an `AddressSpace` keeps its
intermediate page-table pool in the same type. A pool is an intrusive free
list of the donated pages (each free page's first word links the next) plus
a record of every donation — its source Memory object, byte offset, page
count, and, at a `CSpace`'s teardown, the list of its arena pages kept past
it — so teardown can return each donation to its source, whole or, for a
`CSpace`, with those pages cut out ([§ Body Arena](#body-arena)). A
`CSpace` pool's free page also carries, in its second word, the address of
its donation's record. The wrapper, not the pool, keeps the byte budget the
pool backs.

### Donation Records

Sixteen records live inline in the wrapper; the create-time slab, which
holds the wrapper itself, is record 0. When the inline records are full,
the next donation's first pool page becomes a *record page*: a chained
page (newest first) holding up to `RECORDS_PER_PAGE` further records,
whose record 0 is the donation the page came from. A donation is recorded
before any of its pages is published to the free list, so every free page
belongs to a reclaimable record, and the number of donations is bounded
only by the memory donated — one donated page of bookkeeping per record
page. A one-page donation that opens a record page seeds nothing; the
budget reported by `SYS_CAP_INFO` is authoritative.

Seeding pushes a donation's pool pages onto the free list in batches of
`SEED_BATCH_PAGES`, each under its own hold of the pool lock and credited
to the budget as it lands, and takes the interrupts pending on its CPU
between batches (`interrupt_window`: preemption disabled, interrupts
enabled for an instruction, then the caller's interrupt state restored).
The syscall that seeds a donation therefore masks interrupts for at most
one batch of pushes at a time, whatever its `init_pages`; its total length
still grows with `init_pages`.

A record page is kernel state kept in donated memory, like the wrapper page,
the slot pages, and the page tables themselves: the kernel trusts its
contents because the donating Memory capability cannot map what it has
retyped away, nor retype pages it already maps (the retype/map boundary of
[docs/capability-model.md § Typed Memory](../../../docs/capability-model.md#typed-memory)),
and [cross-boundary-disclosure.md](cross-boundary-disclosure.md) § Kernel state
in donated memory records that surface. The records are never scanned while
the owner is live: an address space's reclaiming unmap recognises pool-owned
page tables by a bit in the parent entry, not by the records; see
[memory-internals.md](memory-internals.md) § Page Table Node Ownership.

### Teardown

When an object's last reference goes, a *teardown* ends what the object does (its threads, its
waiters, its mappings), releases what it holds, and gives its memory back. Whoever filled the object
chose how much that is, so a teardown is a sequence of steps, each of a length no client chooses,
with a pause between two. What happens in a pause is the choice of whoever runs the teardown: a
delete can give up its CPU there, and the reaper does.

**The order of the steps is a future.** It is written once, as async functions, in the crate
`kernel-teardown` ([core/kernel/teardown](../teardown/README.md)), over the trait `Steps`, whose
methods are the steps. The kernel implements them (`Kernel`, `cap/object/teardown.rs`), each with
the place of its own walk, and polls the future: a poll makes one step. The compiler makes the state
machine, so the order of about ten walks nested in each other reads as the loops they are, and a
walk added later cannot forget to keep its place.

An object to which no thread is bound has a short order, which the crate writes as phases
(`Place`, over the trait `Objects`): a thread's stop, its observers and its free; the waiters of an
event queue, a wait set or a notification, its storage and its free; the wakes of an endpoint's
ended receivers, or the release of its waiters, and then its reference. The future goes through the
same phases, so each order is written once. A `Place` is three words, and can be dropped at any
pause: a teardown begun again at the object, at its first phase, goes on with what is left. So
where a teardown leaves only such objects, its state is a `Place` and the stack of the objects left
unreferenced (`Rest`), which its driver keeps where it likes and moves.

Asynchronous code is confined to that crate, and these rules make it safe in a kernel that has no
executor:

- **Nothing is held across a pause.** The crate names no kernel type, and a step takes and returns
  plain values, so no guard and no lock can live in the future. A step that returned with a hold
  would be the one way left: `one_step`, through which every step is made, the polls included,
  asserts in a debug build that each returns with the preemption depth and the interrupt state it
  found and without `DERIVATION_LOCK`.
- **There is no executor and no waker.** A pause registers nothing; whoever has the teardown polls
  it again.
- **There is no allocation and no recursion.** The future's size is a constant of the build,
  asserted to fit where it lies. An object that another's teardown leaves unreferenced goes on a
  stack and is torn down by the same loop, a `CSpace` in a `CSpace` among them.

Other long work of the kernel gives way at the end of an entry instead (`syscall::long_call`,
[syscalls.md](syscalls.md) § Continued Syscalls): its state is its arguments, so it needs none of
this.

**Who runs it.**

| Teardown | State | Run by |
|---|---|---|
| of a `CSpace` or an `AddressSpace` whose last capability a delete frees, that capability being the `CSpace`'s own | in the object's own first page (`Host`) | the delete, a step at a time, and the reaper while the delete does not ([§ Unfinished Deletes](#unfinished-deletes)) |
| of any other object whose last capability a delete frees so, and the wakes and releases of an endpoint's waiters that a delete owes | a `Rest`, on the thread's stack, or in its TCB while the delete is stopped | as above |
| of a `CSpace` or an `AddressSpace` a create could not finish | in the object's first page | the create, to the end; the reaper when the creating thread is stopped meanwhile |
| of an object handed to the reaper ([§ Reaper](#reaper)) | on the reaper's stack | the reaper |
| of any other object | on the stack of the thread that released it | that thread, to the end (`dealloc_object`) |

The first page of a `CSpace` or an `AddressSpace` holds its wrapper and the space, and has room
behind them; the state takes at most a quarter of the page (`STATE_LIMIT`, asserted by the build).
Hosted there, a teardown needs no memory of anyone's and does not depend on a thread. The page is
the last thing it gives back: the future leaves that page and the reference of its donation out and
ends; the driver drops the future, cuts the teardown's links, and frees the page (`step`). Nothing
reads the state after that.

**The steps and their lengths.** A step ends at the bound in this table, whatever the object's size,
and every step's bound is a constant but two, which the table names.

| Step | At most |
|---|---|
| stop a thread whose last reference is gone, and take it out of every wait | that thread, with the wait until it has left its CPU |
| stop the threads bound to a space | 64 threads passed, or 8 stopped (`REGISTRY_BATCH_COST`), then the wait until each has left its CPU ([scheduling-internals.md](scheduling-internals.md) § Thread Registry) |
| free their port-binding tables | the same walk |
| free the slot of a device capability, with its object | one object: the mappings made through an `Mmio` capability, at most `MMIO_MAPPINGS` (4) times its region, with one TLB shootdown for each 2 MiB; the threads bound through an `IoPort` one, at most four |
| take slots out of the derivation forest | `MAX_DRAIN_EDITS` (256) slots |
| release the slots' references | `RELEASE_BATCH_LEAVES` (4) leaves, 224 slots |
| wake the receivers of an endpoint whose receives a delete ended; release the waiters of an endpoint, a notification, an event queue or a wait set | `DRAIN_BATCH_WAITERS` (16) waiters |
| detach a wait set's members | `DETACH_BATCH_MEMBERS` (16) |
| part the arena's pages from the `CSpace`; lease them; release the hold on them | `ARENA_BATCH_PAGES` (64) pages |
| sort a donation's kept pages | `SORT_BATCH` (256) steps of the sort |
| lower the map counts of the frames a space maps | one page table |
| release death observers | `OBSERVER_BATCH_NODES` (64) nodes |
| clear memory that goes back | `CLEAR_BATCH_PAGES` (16) pages, or `RUN_BATCH_CUTS` (128) runs |
| wait until no CPU has an address space loaded | that wait ([memory-internals.md](memory-internals.md)) |
| give memory back | `RUN_BATCH_CUTS` (128) runs in one hold of the Memory object's allocator lock, and one walk of that object's page free list |
| open a page of donation records | the sort of its `RECORDS_PER_PAGE` (127) records |
| free any other object | that object |

The two are the device capability, whose length grows with the size of its region
([docs/threat-model.md](../../../docs/threat-model.md) § IPC Handlers), and the walk of a Memory
object's page free list, whose nodes are at most the pages of the object
([docs/limits.md](../../../docs/limits.md)) and as many as its owner's splits, retypes and frees
left. Both hold the CPU in every call that makes them, a teardown's or not. A delete of an `Mmio`
capability is one such step: it has no pause, since the mappings are to be gone when a
revoke above the capability answers ([§ What a Leaving Capability
Owes](#what-a-leaving-capability-owes)).

A step runs with preemption disabled, because it can wait for another CPU, and masks interrupts
except in the windows (`interrupt_window`) that the longest steps open within themselves. Between
two steps every driver takes the interrupts pending on its CPU. A pause exposes no partial state:
the object is at refcount 0 and in no slot, those left behind it are reachable by nothing but their
links, a `CSpace`'s arena pages name it only until the step that parts them, and an `AddressSpace`'s
count of 0 refuses the pins its bound threads could ask for. No interrupt handler releases a
reference, so no teardown runs nested in another on its CPU.

**The stack of what is left** (`CascadeStack`) is linked through the objects' own headers: an object
on it has a reference count of 0, so its `ref_count` and the header's three padding bytes hold the
link to the next, while the type and `ancestor` fields its teardown reads stay intact, and the link
is cleared when it is popped. Five types keep their link in their wrapper's `deferred_next` instead
(`CascadeStack::outside_link`), because their count can be read while they are queued, and a link in
it would read as a live count. A thread still bound to a queued `AddressSpace` reaches the space's
count through `pin_thread_aspace` ([§ Kernel Object Reference
Counting](#kernel-object-reference-counting), "Thread address-space pins"), an IPC transfer reaches
a queued `CSpace`'s through the registry when it pins its receiver's (`ReceiverPin`), the kernel
log's signal reaches a queued `Notification`'s through the log's binding
([wait-protocol.md](wait-protocol.md) § An Event in an Interrupt), and an
`Endpoint` can go to the reaper with a live reference ([§ Reaper](#reaper)); a `Thread` has the
field too, so every type the reaper stops threads for has it. An object reaches zero once, so only
the call that took it there queues it, at most once at a time, and the stack holds any number of
objects without allocating. The reaper's queue uses the same links: an object is on the queue or on
a stack, never on both, and an `Endpoint`, which can be given to the queue once for each reference,
is on it once ([§ Reaper](#reaper)). The one object queued twice is a `CSpace` wrapper: once its
slots are out of the forest it goes back on the stack, beneath the objects its slots hold, so its
memory, which holds bodies of theirs, goes back after their teardowns and everything those leave ([§
Body Arena](#body-arena)). Every release a teardown makes pushes the object it orphans: an ancestor
Memory object's retype lease, a donation's lease, the references a dying `CSpace`'s slots hold (a
nested `CSpace` among them), a thread's fault-handler binding and fault redirect, and the queue
references of an owner's chain of death-observer nodes. The most recent object is torn down next,
until the stack is empty, so a chain of `CSpace`s each holding the last reference to the next, or a
`CSpace` releasing thousands of objects, takes constant stack use.

**The memory** goes back in groups. The record pages are taken newest first, each page's other
records before its record 0 (whose donation holds the page), then the inline records, the
create-time slab last. A page's other records, and the inline records but record 0, are sorted in
place by Memory object and offset, and each run of them that shares a Memory object is a group; a
record 0 is a group of its own. For each group the teardown sorts the kept pages of each donation,
gives them their leases, clears what goes back, and then frees it, up to `RUN_BATCH_CUTS` runs in
one hold (`retype_free_runs`), each batch going on where the last one left the page free list
(`FreePlace`). A group's donations that end contiguously at their Memory object's bump frontier roll
it back over them all, as returning them one by one from the highest would: a batch keeps back the
contiguous runs it ends with until a later one shows whether they reach the frontier. The memory is
cleared before the locks are taken ([memory-internals.md](memory-internals.md) § Kernel Object
Memory).

So a teardown's time grows with what the owner held: with its slots, with how much was donated, each
page of which is cleared once, and with how finely, the same memory donated as single pages costing
one record per page. No thread waits for all of it but one that asked for it, the deleter of a
capability of its own, and that one gives its CPU up between two steps. The standard runtime's map
retry donates one page per page-table shortfall (its budget top-up donates the shortfall in one
call), so a process's count is of the order of its page-table page count, one per 2 MiB of mapped
span.

### Unfinished Deletes

A delete runs the steps of what it owes until nothing is left or a pause finds return work that may
not wait ([syscalls.md](syscalls.md) § Continued Syscalls). Then it gives the teardown up on a list
(`cap::hosted::List`) and its call is continued. The state of the teardown lies in the dying
object's page (`Host`), or, for any object but a `CSpace` and an `AddressSpace`, in the thread's TCB
(`Rest`, a few words); a delete that is never stopped writes neither the list nor the TCB. From
there whoever comes first goes on:

- **Its thread**, when it makes the call again, takes the teardown off the list wherever it stands
  on it, and runs further steps. While the reaper is in a step of it, the thread waits for that one
  step (`List::reclaim`), taking interrupts, unless it was stopped itself.
- **The reaper** takes the first of the list, makes one step, and puts it back at the end. Its queue
  and this list take turns, a step of the one between two steps of the other, so neither holds the
  other back.

The teardown therefore ends whether its thread runs again, is held, ends, or never makes the call
again, and its memory never waits for that thread.

The thread's record of the delete is in its TCB (`OwedDelete`): the handle the call was made with,
and the teardown, whose words lie there too when it is a `Rest`. The teardown's node, in the dying
page or in the record, names the record. Either can go first, so both names are written under the
list's lock, a leaf, and each is cut before what it names is freed: the teardown cuts the record's
before its page goes back, and the dealloc of the thread cuts the node's. In between, while the page
is being returned, the record says so (`ENDING`), and the thread's call or dealloc waits for the end
of that one free, so a delete that returns finds the memory back. The store that ends this wait is
the only one made without the lock.

**What a delete waits for here.** The list is one for the machine, and as many deletes can be
stopped at once as there are threads, 128 of them running on 128 CPUs. What each can wait for has a
bound that does not grow with that number, but for the lock's own holds:

- **A thread that owes no delete takes no lock when it ends.** Its dealloc reads the record. A
  record that names no teardown is not written again, since only its thread, which has left its
  CPU, gives it one, and whoever cut the name did so as the last access to the record. So the free
  of a thread meets no other CPU here, nor does the teardown of a `CSpace` or an address space
  whose delete never stopped.
- **A stopped delete holds the lock a fixed number of times between two steps of its own**: once to
  give the teardown up, and at most three times to take it back, before and after each wait for the
  reaper. A step lies between two rounds of these, and each hold changes a few links. The waits
  themselves read the record alone, so waiting deletes do not keep the reaper from the lock.
- **The lock has no queue** (`BargingLock`). A waiter waits for the CPU that holds it, never for
  one that waits as well. The holds that can go before its own are a fixed number for each delete
  running at that moment; a delete that goes before it again has made a step of its own meanwhile,
  and so has the reaper.
- **The wait for the reaper is for one step** of the thread's own teardown, whose bound is that of
  a step ([§ Teardown](#teardown)), and for the free of its last page after it. It is not for the
  reaper's turn: a teardown that is on the list is taken off it at once, wherever it stands.
- **The bell is rung by whoever finds the list empty.** Its teardown stays on the list while it
  rings, unless the reaper, awake then, takes it. So ringers do not gather at the bell's lock,
  which a ring takes only when the reaper waits.

**The end of a thread waits for no step of the reaper.** That step can be the stop of a thread that
waits in turn for the ending one to leave its CPU. So the reaper takes the words of a `Rest` out of
the record for its step (`List::take`) and gives them back after it (`List::give_back`). When the
thread ends in between, its dealloc marks that the words the reaper has belong to no record
(`List::forget`), and the reaper puts what is left on its own queue. When the thread ends while the
words are in the record, its dealloc puts them there (`reaper::hand_over_rest`): the object the
teardown stands at, which the reaper begins again at its first phase, and those left unreferenced.

The handle stays in the record until the call made with it returns. The slot is empty by then, so
without the record the repeated call would fail with `InvalidCapability`; with it, the call returns
0 once the teardown is over, whoever ended it.

A thread has one record. A delete it makes between two entries of another, in an upcall handler or
through a debugger's register write, runs its own teardown as long as nothing asks for the CPU; when
it has to stop and the record is taken, it leaves what is left to the reaper for good and returns 0.
That holds for every object, and for the wakes and releases of an endpoint's waiters. The effects a
caller can then wait for are those of an object the reaper has ([§ Reaper](#reaper)).

### Reaper

The reaper is a kernel thread that tears down the objects whose teardown the thread that dropped
their last reference is not to pay for (`cap/reaper.rs`; the thread itself is
[scheduling-internals.md](scheduling-internals.md) § Reaper Thread). How long a teardown runs is the
choice of whoever filled the object, and a server that deletes what a client sent it did not choose.

**Who tears an object down.** The free of a slot releases the slot's reference through one function,
`cap::object::release_freed`, as the last act of what the hold's capabilities owe ([§ What a Leaving
Capability Owes](#what-a-leaving-capability-owes)); a delete has its own
(`teardown::release_deleted`), which goes on itself with what the caller made; every other release
of a reference goes through `release_ref`. When the reference was the last one:

| Last reference dropped by | Teardown |
|---|---|
| a delete of a capability of the `CSpace`'s own ([§ Origin of a Capability](#origin-of-a-capability)) | here, with pauses ([§ Unfinished Deletes](#unfinished-deletes)), but for a device capability's; a `CSpace` or an `AddressSpace` that another object's teardown leaves unreferenced goes to the reaper |
| a merge, of the tail it consumes | `LastRef::teardown`, which frees such an object in place |
| the free of a device capability (`Mmio`, `IoPort`, `Interrupt`) by a delete or a teardown | `LastRef::teardown`, as each release that a revoke waits for ([§ What a Leaving Capability Owes](#what-a-leaving-capability-owes)) |
| the free of any capability by a revoke, or of a buried one ([§ Unfinished Revokes](#unfinished-revokes)) by the reaper | `LastRef::teardown`: a revoke frees what others derived, whose size its caller did not choose |
| the free of a capability that came in a message, or the source of a move | `LastRef::teardown` |
| `release_ref`: a syscall's or a fault delivery's pin, a mapping record's address space, a replaced binding | `LastRef::teardown` |
| a dying `CSpace`'s slots | in that `CSpace`'s teardown, by whoever runs it, or, for a buried slot, by the revoke or the reaper that frees it first; an object of the types below whose capability had been sent to that `CSpace` goes to the reaper |
| a thread bound to the `CSpace` or `AddressSpace` it frees, or stopped meanwhile by another teardown | the reaper goes on with it from the list ([§ Unfinished Deletes](#unfinished-deletes)); a `Thread` object goes to the queue, freed by its own thread (`defer_self_teardown`) or by one that was stopped while it waited for the thread to leave its CPU |

`LastRef::teardown` gives an object whose teardown is as long as its owner made it to the reaper
whole: a `Thread` (its observers), a `CSpace`, an `AddressSpace`, an `EventQueue`, a `WaitSet`, and
a `Notification` while it has waiters. Any other object it tears down in place, in a time no client
chooses, and applies the same rule to each object that leaves unreferenced. A chain of such objects
is as long as its maker made it, so the first `IN_PLACE_OBJECTS` (8) of the cascade are torn down in
place and the rest go to the reaper; the limit covers the chains one object leaves as a rule (a
Memory object, the arena page that held its body, the Memory object that page was carved from), so
what a delete or a merge gives back is back when the call returns.

**Endpoints.** The free of the last Receive capability on an endpoint releases every thread that
waits on it. A delete of a capability of the `CSpace`'s own does so itself, a batch a step. Every
other free ends only the receives that came through the capability, and gives an endpoint that still
has a waiter to the reaper together with the slot's reference, which keeps it live; the reaper
releases the waiters, then the reference ([ipc-internals.md](ipc-internals.md) § Wait Queues). An
endpoint at a reference count of zero has no waiter left and is torn down in place.

While a Receive capability is left, a free that ended receives owes the wakes of those that waited.
A delete makes them a batch a step, and leaves them to the reaper only when it is given up for good.
Every other free, and a call that sends such a capability, wakes `DRAIN_BATCH_WAITERS` (16)
receivers at most, for all the endpoints whose receives one entry of the syscall ended, so its
length does not grow with the receivers or with the endpoints. The receivers that waited in CPU
slots come on top, at most `RECV_PARK_SLOTS` (4) a CPU, since the cut wakes them, and so does one
for each cut of an endpoint whose first queued receiver has waited through 65,536 of them
([ipc-internals.md](ipc-internals.md) § Wait Queues, Interrupt drain). An endpoint with more goes to
the reaper with the reference the thread holds on it: the freed slot's, or the call's pin. The
hand-over allocates nothing and cannot fail, and the next entry of a revoke has none of these wakes
left to make, so the receivers are woken when that entry never comes. The reaper finds from the
endpoint which of the two is owed (`kind_of`): the release of every waiter when no Receive
capability is left, the wakes of the ended receivers otherwise.

Two references on one endpoint can be given up so, one after the other, while the endpoint is on the
queue. Its link says that it is there, the last object's naming itself, and is written under the
queue's lock alone. The second hand-over finds it and releases its reference, since what the reaper
does for the first does for both; when that reference is the last one after all, the reaper having
taken the endpoint and released its own meanwhile, the thread that gave it tears the endpoint down.

**Device capabilities never wait.** An `Mmio`, `IoPort` or `Interrupt` object is torn down by the
thread that frees it, whatever its origin: a delete promises that the mappings and bindings made
through the capability are gone when it returns, a revoke that those below its capability are when
it answers that it has ended, and once a slot is free no revoke reaches its object. An `Mmio` object
has at most four mappings and an `IoPort` object at most four bound threads ([§ Mmio
Mappings](#mmio-mappings), [§ IoPort Bindings](#ioport-bindings)), which bounds that work. A
`CSpace` that waits for the reaper keeps its slots in the derivation forest, so a revoke above them
frees them there meanwhile; when its teardown starts it frees its device capabilities first, one at
a time, as a delete does ([§ Teardown Drain](#teardown-drain)). A server therefore still pays for
the mappings its client made through an `Mmio` capability it sent;
[docs/threat-model.md](../../../docs/threat-model.md) § IPC Handlers states why that is accepted.

**The queue.** One queue for the kernel, first in, first out (`ReapQueue`), so objects one thread
drops are torn down in the order it dropped them. It is linked through the objects ([§
Teardown](#teardown)), so handing one over allocates nothing and cannot fail. Its lock is a leaf.
The push that finds the queue empty signals a static `NotificationState`, the bell the reaper waits
on; any other push leaves the wake to the one that made it non-empty, since the reaper waits only
after it has found the queue empty. The list of unfinished deletes rings the same bell when it was
empty, and so does a derive that buries a slot when none was buried. Between two steps of an
object's teardown the reaper makes one step of the first unfinished delete, frees up to
`BURIED_STEP` (16) buried slots, and then runs one sole-reference pass ([§ Sole-Reference
Observers](#sole-reference-observers)), having no return to user mode to run it at.

**What bounds the backlog.** An object on the queue keeps the memory it was funded from, which comes
back to its funder's Memory object only when the reaper has torn it down. A client that leaves
objects faster than the reaper frees them therefore runs out of its own memory, and takes nothing
from another client's; what it can take is the reaper's time, one fair thread's share of a contended
CPU, which the unfinished deletes and the buried slots share while there are any, and it can delay
the reclaim of what others left behind its own
([docs/threat-model.md](../../../docs/threat-model.md) § IPC Handlers).

**What a caller can rely on.** Once the call that freed the last reference has returned, no handle
names the object. Its memory, its waiters' release and the stop of a thread bound to it can come
later. A caller that needs one of them waits for its effect: `CAP_INFO_MEMORY_AVAILABLE` of the
funding Memory, `CAP_INFO_MEMORY_MAPPINGS` of pages a dead address space mapped, a death event.

### Body Arena

Some kernel objects a syscall creates have no Memory capability in the call to be retyped from: the
body of a `SYS_MEMORY_SPLIT` tail, the fresh object of an `Mmio`, `IoPort`, or `Interrupt`
derivation ([§ Copies and Lineages](#copies-and-lineages)) and of a narrowed `SchedControl`
derivation, that of a `SYS_IRQ_MSG_ALLOC` mint, and a thread's port-binding table ([§ IoPort
Bindings](#ioport-bindings)). A `CSpace` the call names funds them from its pool, as it funds the
slot:

| Body | Funded by |
|---|---|
| A memory split's tail | the caller's `CSpace`, which receives it |
| An `Mmio`, `IoPort`, `Interrupt`, or narrowed `SchedControl` derivation | the destination `CSpace` |
| A message-signaled `Interrupt` that `SYS_IRQ_MSG_ALLOC` mints | the caller's `CSpace`, which receives it |
| A port-binding table | the bound thread's own `CSpace` |

All but the port-binding table are 128-byte chunks of the `CSpace`'s body arena (`cap/arena.rs`).
The arena carves a pool page into 32 chunks: chunk 0 holds the page's header, an `ArenaPage`, and
the other 31 go on the wrapper's free-chunk list, serialised by the pool's lock, from which
`CSpaceKernelObject::alloc_body` places a body. The header is a kernel object of its own:

| `ArenaPage` field | Content |
|---|---|
| `header` | a `KernelObjectHeader` whose reference count is the page's live chunks plus one hold, the owning `CSpace`'s while it lives and its teardown's while that runs; `ancestor` is null until the teardown keeps the page |
| `owner` | the funding `CSpaceKernelObject`, null once its teardown has passed the page |
| `next` | the owner's list of its arena pages, then its teardown's list of the pages it keeps |
| `kept_next` | the teardown's list of every page it keeps |
| `lock` | serialises `owner` against a chunk free, which pushes the chunk to the owner's list while the owner lives |
| `record` | the address of the record of the donation the page lies in, taken from the free pool page it was carved from |

A body's `header.ancestor` names its page, so its free returns the chunk there: to the owner's
list while the owner lives, releasing the page's reference either way. A page the arena takes
debits the growth budget like a slot page, so `CAP_INFO_CSPACE_CAPACITY` and
`CAP_INFO_CSPACE_BUDGET` count it, and an empty pool fails the call with the refillable
`OutOfMemory`, which `SYS_POOL_DONATE` lifts. Since a call may need a page
for its body when slot headroom is ample, a funder holds a page of budget beyond the slots it funds
(`syscall_abi::cspace_topup_pages`), or the pages of the bodies it states
(`syscall_abi::cspace_topup_pages_for`); init, which funds its own `CSpace` before its first
operation, sizes its donation with `CSPACE_BODIES_PER_PAGE` and `IOPORT_BINDING_TABLE_PAGES`, which
the ABI publishes and the kernel asserts
([init Bootstrap Stages](../../../services/init/docs/bootstrap.md)). A port-binding table takes
three whole pool pages instead, and never outlives its pool: the thread's dealloc returns it, or,
when the thread's `CSpace` dies first, that teardown does, under the thread's `sched_lock` in both
cases, and a bind allocates and installs it under the same lock only while the thread is not
`Exited`. The kernel's SEED reserve
holds only the boot footprint (initialization.md § Phase 7); the one runtime body page it backs is
the root `CSpace`'s arena page for init's first memory split, before init funds its `CSpace` itself.

A chunk body can outlive its funder: a capability moved to another `CSpace` (`SYS_CAP_MOVE`, an IPC
transfer) keeps its body in the funder's arena. The teardown keeps only the pages such bodies sit
on. The `CSpace`'s teardown visits its wrapper twice ([§ Teardown](#teardown)). The first visit
stops the `CSpace`'s threads, frees their port-binding tables, takes the slots out of the derivation
forest, puts the wrapper back on the cascade stack, and releases the slots' references. The objects
those leave, and every cascade they start, are torn down next, so the bodies the `CSpace`'s own
slots held are back in its arena before the second visit. That one passes over the arena pages,
clearing each one's `owner` under the page's lock and keeping, with the owner's hold, every page
whose count shows a live chunk; no chunk can be allocated any more, so a count of one stays one, and
a higher count never falls below the hold. Each kept page goes onto its donation record's list (its
`record` names it). Every donation then goes back with its kept pages cut out of its span
(`cap::arena::cut`): they are sorted by address, each takes a lease of its own on the Memory object
its donation came from and records it as its `ancestor`, and the runs between them go back, with the
runs of the other donations of its group. The teardown then releases its hold on each kept page.
Since the owner chose how many bodies outlive the `CSpace`, the pass, the sort, the leases and the
releases are walks of bounded steps like the others. The release of a page's last reference, its
hold's or its last chunk's, returns the page to that Memory object (the `ArenaPage` arm of
`dealloc_object`). A dead `CSpace` therefore holds, past its death, only the pages its surviving
bodies sit on, each to its Memory object, the analogue of a retyped object pinning its Memory
capability; nothing it donated depends on its own bodies, so neither a donation of a tail the
`CSpace`'s own arena funded nor two `CSpace`s funding each other's donated tails can keep a pool
alive.

The cut sorts each donation's kept pages once and walks its span with them in order, so a teardown
with `r` donation records and `h` kept pages costs `O(r + h log h)`, allocating nothing and on a
fixed stack (the sort merges ever longer sorted runs of the list in place), plus one walk of each
record's Memory object's page free list for each `RUN_BATCH_CUTS` runs it returns at most, and the
zeroing of every page it returns, `O(p)` for `p` donated pages, as the return of a donation without
kept pages costs ([§ Teardown](#teardown)). `h` counts only pages holding a body that outlives the
`CSpace`: at most one per such body, and at most the `CSpace`'s arena pages, one per 31 bodies it
funded. Each of those pages returns later, in the call that frees its last chunk, as a one-page
`retype_free`.

---

## Capability Slot (`cap/slot.rs`)

### Representation

```rust
pub struct CapabilitySlot
{
    /// Tag, used, barred and sent marks, listed, closing and held bits,
    /// reader count, rights (16 bits, interpretation tag-dependent) and
    /// per-slot generation (wrapping at 2^31): the header word of § Lockless
    /// Lookup.
    header: SlotHeader,

    /// Caller-identifying badge (0 = unbadged). Set via SYS_CAP_DERIVE.
    /// Written by the fill, immutable while a handle can name the slot;
    /// inherited by derivation. Zero on a Null slot; a buried slot's number.
    badge: AtomicU64,

    /// Pointer to the kernel object this capability refers to.
    /// Null when tag == CapTag::Null.
    object: AtomicPtr<KernelObjectHeader>,

    /// Derivation tree pointers (intrusive linked list); each an
    /// Option<SlotId> in three AtomicU32 words (`SlotLink`). On a Null slot,
    /// deriv_last_child's index word links the recycled stack.
    deriv_last_child: SlotLink,
    deriv_first_child: SlotLink,
    /// The next sibling, or the parent on a last child.
    deriv_next: SlotLink,
    /// The previous sibling, or the parent on a first child.
    deriv_prev: SlotLink,
}
```

The slot is 72 bytes (`#[repr(C)]`): the header word, the badge, the object, and four 12-byte links,
with no implicit padding. Every field is an atomic, so a slot is shared only through
`&CapabilitySlot`; the header word and the locks order the accesses that need ordering, and the
Relaxed ones compile to plain moves on both architectures. 56 slots per CSpace page = 4032 bytes,
fitting one 4096-byte pool page with 64 B of tail slack.

`SlotId` is a global identifier combining a CSpace ID, an epoch generation
tag, and a slot index: `{cspace_id: u32, epoch: u32, index: NonZeroU32}`
(12 bytes; `Option<SlotId>` niche-optimises to the same size via the
`NonZeroU32` index). This allows derivation tree traversal across CSpace
boundaries without a pointer into another CSpace's pages, and lets
`lookup_cspace(id, expected_epoch)` fail fast when a CSpace's id has been
recycled. As of #248 the epoch is a random non-zero value redrawn on each
recycle (not a monotonic counter); the equality check is unaffected, and the
random redraw excludes the prior value so an immediately-recycled `SlotId`
always fails fast. A `SlotId` stale across several recycles can match a later
random epoch with probability ~2⁻³² per recycle; this residual is accepted
because the capability, not the `SlotId`, is the authority. See #137 for the
recycling allocator design.

The registry that maps a `CSpaceId` to its live `CSpace` and epoch is described in
§ CSpace Registry above.

### Per-Slot Generation

Each slot carries a 32-bit **generation** field holding a counter that wraps at 2^31
(`CAP_GEN_BITS`), so it fits the handle's generation field and leaves the handle's bit 63 clear.
`CSpace::free_slot` increments it every time the slot is recycled. The generation is encoded into
the capability handle userspace receives — `handle = (generation << CAP_INDEX_BITS) | index` (see
[capability-model.md](../../../docs/capability-model.md) § Capability Handle Format) — and
`syscall::pin_slot` (and `lookup_cap` through it), together with the raw-resolution paths in
`syscall/cap.rs` (whose `revalidate_src_under_lock` `syscall/mem.rs` reuses), `syscall/ipc.rs`,
and `cap/transfer.rs`, rejects a handle whose generation no longer matches the
slot's, returning `InvalidCapability`. This is the #349 fix: a stale handle that reaches a recycled
slot — including a slot a cross-`CSpace` revoke freed out from under its holder — fails closed
instead of aliasing the new occupant. A never-recycled slot has generation 0, so its handle equals
the bare index — the backward-compatibility hinge that lets long-lived boot caps keep their
historical handle values.

The generation is distinct from `SlotId.epoch` (the `CSpace` registry epoch, a random value redrawn
each time the id is recycled) and from the recycled stack's change count ([§ Free Slot
Tracking](#free-slot-tracking)). It survives the free→reallocate transition: `free_slot` publishes
the `Null` word of the next generation, the stack writes only a derivation link's index word, and
the fill keeps the generation it finds. The counter wraps after 2^31 recycles of one index, a
bounded ABA window: a handle held across exactly a multiple of 2^31 recycles of its index matches
the slot's generation again and resolves to the occupant of the moment. The slot index stays in
service at wrap rather than being retired, since a retired index is a slot leaked for the `CSpace`'s
life and a hot index on the LIFO recycled stack is recycled at the rate of its create/delete cycle.

### Origin of a Capability

The sent bit records where a slot's capability came from (`slot_header::Origin`), which decides who
tears the object down when the free of the slot drops its last reference ([§ Reaper](#reaper)).

- An IPC transfer, of a call or a reply, sets it in the slot it fills.
- `SYS_CAP_MOVE` keeps the source's.
- A derivation that names the same object as its parent takes the parent's, read under the
  derivation lock, so a server that copies what it was sent and deletes both is charged no more.
- Every other capability is the `CSpace`'s own: one a create makes, a split's tail, and a derivation
  with an object of its own (a sub-range, an `Mmio`, `IoPort` or `Interrupt` derivation, a narrowed
  `SchedControl`), whose object its maker sized.

The bit is not visible to userspace, and grants and refuses nothing.

### Receives Through a Capability

Once the call that moved, deleted or revoked a Receive capability has returned, no receive made
through it takes a call ([docs/ipc-design.md](../../../docs/ipc-design.md) § Endpoints). The used
and barred bits limit what that costs to a capability that a receive came through, and keep the cost
with the thread that caused it (`cap::slot_header` states the protocol and `ipc/recv_park/mod.rs`
its ordering against the endpoint):

- A receive sets the used bit of its capability in its lookup's read section, when the word it
  entered on has neither bit. It waits only if a later read of the word, after it has published its
  park, finds the capability in place, used and not barred; otherwise it returns `Interrupted`.
- A `SYS_IPC_CALL` that carries a used Receive capability ends its receives before it sends, in the
  caller's thread, once every other check of the call has passed: it bars each such capability, ends
  the receives that wait on the endpoint (`interrupt_receives`), and clears both bits in one step. A
  capability that another call has barred refuses the call with `InvalidState`, and a refused call
  has interrupted no thread, with one exception: the call reads whether the called endpoint has a
  receiver before it bars, and when the last one goes during the drain, the call returns
  `NoReceiver` with the receives ended.
- The transfer of a call's message, which can run in the receiving server's thread, bars each
  Receive capability of the message under the derivation lock. One that was used again since the
  call, or that another call has barred, refuses the message's capabilities to their caller, which
  keeps them, and the message is delivered without any. So a transfer never owes a receiver's thread
  a drain.
- A reply's transfer, `SYS_CAP_MOVE`, `SYS_CAP_DELETE` and a revoke run in the thread that asked for
  them. They free the slot, and end the receives after it when the word they closed was used or
  barred.

A server that receives through a capability a client sent it uses it, and so pays for the end of its
receives when it deletes the capability. That end interrupts every receive that waits on the
endpoint, the client's own through another capability among them, so such a server does pay for the
threads its client keeps waiting there.

### Capability Tags

```rust
#[repr(u8)]
pub enum CapTag
{
    Null          = 0,
    Memory        = 1,   // memory authority (Untyped/retype source)
    AddressSpace  = 2,
    Endpoint      = 3,
    Notification  = 4,   // bitmask-based async notification
    EventQueue    = 5,
    Interrupt     = 6,
    Mmio          = 7,   // memory-mapped I/O region
    Thread        = 8,
    CSpace        = 9,   // capability space; explicit kernel object
    WaitSet       = 10,
    IoPort        = 11,  // x86-64 only; Phase 7 mints one root cap over the full 64K port space
    SchedControl  = 12,  // priority-band authority; carries [min, max], no rights bit
    SbiControl    = 13,  // SBI forwarding authority (RISC-V only)
    EntropyControl = 14, // authority to contribute bytes to the entropy pool
    KernelLog     = 15,  // authority to read the kernel log
    PmuControl    = 16,  // authority to configure the user performance counters
}
```

### Rights Bitmask

Rights are scoped per capability type: each slot stores one 16-bit erased rights
word (`Rights`), and the slot's `CapTag` selects which type's vocabulary
interprets it. Every type numbers its bits from 0 in its own full-width space.
The `u64` `RIGHTS_*` constants in `abi/syscall` are the single source of truth
for bit values; the kernel defines a `TypedRights<K: CapKind>` newtype per type
(`MemRights`, `EpRights`, `NtfRights`, ...) whose constants are derived from the
ABI values, so a rights constant of the wrong capability type cannot be passed
to a lookup at compile time; deriving them const-asserts each ABI bit is below
bit 16, so a type with a seventeenth right fails the build until the word
widens. A `u64` rights mask a syscall takes keeps its low 16 bits
(`Rights::from_mask`): the bits above name no right of any type, so attenuation
is unchanged. Scoping and attenuation semantics are in
[docs/capability-model.md](../../../docs/capability-model.md) § Rights and Attenuation.

Per-type vocabularies (bit positions within each type's own space):

```text
Memory        MAP=0  WRITE=1  EXECUTE=2  RETYPE=3  PHYS=4
AddressSpace  MAP=0  CONTROL=2  HOLD=3 (bit 1 unassigned)
Endpoint      SEND=0 RECEIVE=1 GRANT=2 IDENTIFY=3
Notification  NOTIFY=0 WAIT=1
EventQueue    POST=0 RECV=1
Interrupt     NOTIFY=0 MINT=1
Mmio          MAP=0  WRITE=1
Thread        CONTROL=0 OBSERVE=1 UPCALL=2
CSpace        INSERT=0 DELETE=1 DERIVE=2 REVOKE=3
WaitSet       MODIFY=0 WAIT=1
IoPort        USE=0
SchedControl  (no rights bits: presence + [min, max] band is the authority)
SbiControl    RESET=0 SUSPEND=1 BASE=3 (bits 2, 4 and 5 reserved)
EntropyControl CONTRIBUTE=0
KernelLog     READ=0
PmuControl    CONFIGURE=0
```

Rights are checked at every syscall that uses a capability. The check is a single
bitwise AND: `(slot.rights & required) == required`.

W^X is enforced at mapping time. `sys_mem_map` takes the mapping's writable and executable
flags from the requested protection bits, each of which must be backed by the Memory cap's
Write or Execute right, or from those rights when no bits are given. `sys_mem_protect`
takes them from the new protection bits, each bounded also by the Write and Execute rights of
the cap that mapped the page ([memory-internals.md § Leaf Grant](memory-internals.md#leaf-grant)).
Either syscall returns `WxViolation` when both flags are set.

A capability may carry both Write and Execute rights (representing independent
authorities). W^X is enforced when those rights are exercised on a specific
mapping — no page may be simultaneously writable and executable (see
[docs/capability-model.md](../../../docs/capability-model.md) § Memory).

### Kernel Object Reference Counting

Each kernel object (Endpoint, Notification, EventQueue, etc.) has an embedded reference
count over the capability slots that point to it and the kernel-internal owners that
hold it (the principal ones are listed below):

```rust
pub struct KernelObjectHeader
{
    ref_count: AtomicU32,
    obj_type: ObjectType,
    /// The high 24 bits of the link while the object is queued on a dealloc
    /// cascade or for the reaper (its low 32 bits sit in `ref_count`, whose
    /// count is then 0); zero at every other time. An `AddressSpace`, a
    /// `CSpace`, a `Thread`, an `Endpoint` and a `Notification` keep the link in
    /// their wrapper's `deferred_next` instead, and neither field ever holds one
    /// of theirs.
    cascade_link_hi: [u8; 3],
    /// The Memory object this object's bytes were retyped from.
    ancestor: AtomicPtr<KernelObjectHeader>,
}
```

When a slot is cleared (for example by deletion, revocation, or the teardown of the CSpace holding
it) or a kernel-internal owner releases its reference, the reference count is decremented. When it
reaches zero, the object's bytes are returned to the Memory object it was retyped from
(`retype_free`). Apart from a never-published body that a failed `SYS_CAP_CREATE_THREAD` insert
rolls back at its initial count, this is the only mechanism by which kernel objects are freed: a
failed `SYS_CAP_CREATE` insert drops the creator's reference and then frees the object like any
other — there is no explicit "destroy" syscall (see
[docs/capability-model.md](../../../docs/capability-model.md) § Auto-reclaim). A holder reads
whether the count holds anything beyond its own slot with `SYS_CAP_INFO`'s `CAP_INFO_SOLE_REFERENCE`
([syscalls.md](syscalls.md#sys_cap_info-36) § `SYS_CAP_INFO`).

A Memory object also counts, apart from its reference count, the capability slots that name it
(`MemoryObject::slot_count`): `SlotPermit::fill`, the one fill every insert goes through, raises it,
and `CSpace::free_slot`, a burial (§ Unfinished Revokes) and a dying `CSpace`'s object drop (§
Teardown) lower it, once for each slot. A slot that names an existing object is filled, and an
occupied slot freed or buried, only under the derivation lock (§ Global Derivation Lock), so the
count is exact for a holder of that lock; the dying `CSpace`'s drop runs outside it but only lowers
the count. `SYS_MEMORY_SPLIT` and `SYS_MEMORY_MERGE` read it to refuse an object another slot names
([syscalls.md](syscalls.md#sys_memory_split-33) § `SYS_MEMORY_SPLIT`).

An Endpoint counts the slots that name it with the Receive right (`EndpointState::receivers`)
through the same hooks: `SlotPermit::fill` calls `note_slot_filled`, and `CSpace::free_slot`, a
burial and a dying `CSpace`'s object drop call `note_slot_released` (`CapabilitySlot::uncount`),
each of which dispatches on the slot's tag and rights (a Memory slot to `slot_count`, an Endpoint
slot with the Receive right to `receivers`). A slot without the Receive right and a fault-handler
binding are not counted, and a wait-set membership is no reference at all. Where a release leaves
the count at zero, the endpoint's queued callers and parked receivers are released before the
reference goes, by the delete of a capability of the `CSpace`'s own, or by the reaper, which
`end_receives` gives the endpoint to ([§ Reaper](#reaper)). `CSpace::free_slot` puts the slot's
reference into its batch as a `FreedRef` (`cap/freed_ref.rs`), which carries the capability's origin
and what the free owes the endpoint: the end of the receives, when one may wait that came through
the capability, and the release of every waiter, when it was the last with the Receive right. Any
other freed capability costs one test ([§ Receives Through a
Capability](#receives-through-a-capability); [ipc-internals.md](ipc-internals.md) § Wait Queues,
Interrupt drain).

The count is the low 31 bits of the 32-bit word and cannot wrap; bit 31 is `REF_OBSERVED`, set while
a sole-reference observer is bound (§ Sole-Reference Observers), and every reader masks it
(`references_in`). The references userspace can multiply without a bound of their own, new
capability slots, retype leases, death-observer and sole-reference bindings, Mmio mapping records,
and interrupt bindings, are refused at `REF_COUNT_LIMIT` (2^30) with `QuotaExceeded`: a derivation,
badged or not, or a move takes its new slot's reference through `KernelObjectHeader::try_inc_ref`,
the one checked increment (a move's destination takes its reference before the source's is released,
so the two count together; an IPC transfer instead checks every cap of its message before its first
move, so it refuses all or none, and its moves take their references unchecked), and
`retype_allocate` refuses a retype from a Memory object whose count is at the limit, before the new
object takes its lease; an observer bind takes its reference on the queue through `try_inc_ref` too,
since the queue's creator funds any number of observer nodes, `SYS_MMIO_MAP` takes a mapping
record's reference on the address space the same way, since any number of objects can hold such a
record, and `SYS_IRQ_REGISTER` takes a binding's reference on its Notification the same way. The
limit is correct as is, not one a workload meets: each such reference costs a 72-byte slot, a retype
child of at least 128 bytes, a 40-byte observer node, or a 16-byte mapping record beside the
page-table entry its mapping holds, so 2^30 of them hold at least 16 GiB against one object, and
reaching it refuses instead of carrying the count into the flag. Every other reference is taken
unchecked, in the 2^30 of headroom between the limit and the flag, because each kind is bounded by
an object count rather than by a request. Per thread: its syscall pins (a few), its fault-handler
binding (one), its fault redirect (one), the lease of a retype it has in flight that passed
`retype_allocate`'s check just before the count reached the limit (one), and the destinations of an
IPC transfer it has in flight that passed the message check (at most `MSG_CAP_SLOTS_MAX`, four);
fewer than 16 in all. Per other object: SEED leases (the boot mints, bounded by the SEED reserve).
Exhausting the headroom would take some 2^26 threads, each with its own kernel stack and TCB (at
least 1 TiB of kernel stacks).

The principal kernel-internal owners:

- **Retype ancestry.** Each object retyped from a Memory object holds a reference on
  that ancestor (`header.ancestor`), released when the descendant is freed; the
  kernel's boot-minted objects hold the same reference on the SEED reserve.
- **Page-pool donations.** A Memory object donated to an AddressSpace's or CSpace's
  page pool is referenced by the donation record until that AddressSpace or CSpace is
  freed. The Memory object an AddressSpace or CSpace is created from is referenced
  once, by donation record 0, which serves as its retype ancestry too.
- **Arena pages.** A body a `CSpace`'s arena funded (a memory split's tail, a range or narrowed
  `SchedControl` derivation's body) holds a reference on the arena
  page it sits on, and the page a hold of its owner's; a page kept past its owner's death holds
  a lease on the Memory object its donation came from until its last chunk goes
  ([§ Body Arena](#body-arena)).
- **Mmio mapping records.** Each `SYS_MMIO_MAP` mapping an Mmio object records holds a
  reference on the target `AddressSpace`, taken through `try_inc_ref`, released when the object is
  freed and the mapping withdrawn, or when another mapping takes the record ([§ Mmio
  Mappings](#mmio-mappings)), so an address space outlives its last capability while an Mmio
  capability mapped into it lives.
- **Kernel-lifetime pins.** The SEED reserve holds a reference the kernel never releases
  (the SEED pin from `install_seed_memory`), so it is never freed. No other object is
  pinned: the root CSpace's creation reference, the kernel's hold on it through boot,
  passes to init's own CSpace capability in Phase 9
  ([§ Initial CSpace Population](#initial-cspace-population)).
- **Fault-handler binding.** `SYS_THREAD_SET_FAULT_HANDLER`, and `SYS_CAP_CREATE_THREAD` for a
  thread in the creator's own address space, take a reference on the bound Endpoint for each fault
  class they bind, released on that class's unbind or rebind, or on thread destruction. The binder
  publishes each class's endpoint and badge as one unit under the target thread's `sched_lock`
  and releases the replaced bindings' references only after it unlocks (`release_ref`); the
  create takes the creator's references under the creator's `sched_lock`, while its
  bindings still hold the endpoints.
- **Fault delivery.** `ipc::fault::fault_dispatch` reads the faulting thread's binding once,
  under that thread's own `sched_lock`, and takes its own reference on the endpoint in the same
  hold, while the binding's reference still holds it. It releases that reference after the
  delivery and before its park (the pin-before-park rule), so a concurrent rebind or unbind
  cannot free the endpoint mid-delivery; a release that drops the last reference runs the
  endpoint's teardown, whose send-queue drain kills the faulter if it is still queued there; the
  drain also runs when no capability with the Receive right on the endpoint is left.
- **Fault redirect.** A `FAULT_REPLY_REDIRECT` reply takes a reference on the Endpoint it names
  into the faulting thread's `fault_redirect` field (one per thread), held until the thread's next
  delivery takes it (as a fault delivery does a binding's) or the thread's destruction releases
  it ([fault-handling.md § Reply](../../../docs/fault-handling.md#reply)).
- **Death-observer bindings.** `SYS_CAP_BIND_DEATH` takes a reference on the bound
  EventQueue, under the owner's
  lock (the thread's `sched_lock`, the address space's `death_lock`), held for the binding's
  lifetime. The owner's teardown (a `Thread`'s or an `AddressSpace`'s)
  returns each observer node to its queue's pool and then releases the reference, queueing a
  queue it drops to zero on the dealloc cascade (§ Teardown); a death walk runs on the dying
  thread or on a faulting thread of the live address space, so the owner, and with it every observer
  reference, outlives every post. A bind after the death posts at once under the binder's
  syscall pin and takes no reference.
- **Sole-reference bindings.** `SYS_CAP_BIND_SOLE_REFERENCE` takes a reference on the bound
  EventQueue through `try_inc_ref`, held until the binding posts: the drain returns the node to
  its queue's pool and then releases the reference (§ Sole-Reference Observers). The binding holds
  no reference on the object it observes.
- **Interrupt bindings.** A bound `Interrupt` binding holds a reference on its Notification's
  object, taken by `SYS_IRQ_REGISTER` through `try_inc_ref` and released only by the change that
  takes the notification from the binding (a rebind to another notification, or the binding's
  removal when its Interrupt object is freed, `irq::unregister`), once no delivery can still hold
  the notification. A Notification a binding names is therefore not freed
  ([§ Interrupt Bindings](#interrupt-bindings)).
- **Syscall pins.** Every syscall that resolves a handle to use the object it names holds a
  reference on that object for as long as it uses it: `syscall::pin_slot` (and `lookup_cap` through
  it) takes it inside the slot's read section ([§ Lockless Lookup](#lockless-lookup)), and returns
  it as a `syscall::PinnedCap`, whose drop releases it through `cap::object::release_ref`, or whose
  `release` makes the decrement alone and hands a last reference's teardown (`cap::object::LastRef`)
  to its caller, which runs it later in the same syscall (`sys_ipc_call`, once its direct switch's
  reservation is settled). A release that drops the last reference tears the object down as
  `LastRef::teardown` does: an object whose teardown its owner sized goes to the reaper, and any
  other is freed in place ([§ Reaper](#reaper)). A pin is dropped before its syscall parks (the
  pin-before-park rule of [scheduling-internals.md § Lock
  Hierarchy](scheduling-internals.md#lock-hierarchy)): a thread killed while parked never runs the
  destructor, and the park's binding, not the pin, keeps the parked thread reachable from the
  object's teardown.
- **Thread address-space pins.** `SYS_THREAD_READ_MEM`, `SYS_THREAD_WRITE_MEM` and
  `SYS_THREAD_LIST_PAGES` reach the address space a thread executes in, which no reference of the
  thread holds: the space's teardown instead marks every bound thread `Exited`, under the thread's
  `sched_lock`, before it frees anything. `sched::pin_thread_aspace` reads the thread's state and
  space under that lock and, while the thread is not `Exited`, takes a reference with
  `KernelObjectHeader::inc_ref_if_live`, which refuses a count of zero rather than revive an object
  whose teardown has begun. A space queued on a dealloc cascade reads zero too, since the cascade
  and the reaper's queue keep its link outside the count ([§ Teardown](#teardown)). The reference is
  released through `release_ref` when the copy or the listing ends, before the syscall returns, as a
  syscall pin's is.
- **Not a reference: wait-set membership.** A wait-set member holds no reference on its source,
  and a source's back-pointer none on its set, so neither keeps the other, or the Memory
  capability that funds it, allocated. Whichever is torn down first detaches the member under
  both locks: the Endpoint, Notification and EventQueue teardowns call
  `wait_set::detach_dying_source` in their waiter drain's first lock hold, before the free, and
  `wait_set_drop` detaches every member that remains. The protocol, and the two invariants it
  keeps, are in [ipc-internals.md](ipc-internals.md) § Wait Set Add/Remove (Member Lifetime).

**Pin invariant.** A syscall pin may be taken only on an object whose count is not zero, so
`pin_slot` takes it inside the slot's read section, entered on a header word that is occupied, of
the handle's generation and not closing; and every path that frees an occupied slot, under the
derivation lock, closes the slot, waits until its read section is empty, and clears the slot before
it releases the reference the slot held (no path writes an occupied slot's tag, rights, generation,
badge or object in place): every such path frees it with `CSpace::free_slot` ([§ What a Leaving
Capability Owes](#what-a-leaving-capability-owes)). A slot observed occupied inside the section
therefore still holds its reference, and the increment lands before any release can reach zero. The
one release that clears no slot, a dying CSpace's release of its slots' references in its teardown,
runs only after every thread bound to the CSpace is stopped and off every CPU and the CSpace is
unregistered, so no `pin_slot` can be reading it.


### Sole-Reference Observers

`SYS_CAP_BIND_SOLE_REFERENCE` binds an observer node to the object a capability names, and the
kernel posts `(0, correlator)` through it once: the first time the drain finds the object at one
reference after the bind, or at the object's death
([syscalls.md](syscalls.md) § `SYS_CAP_BIND_SOLE_REFERENCE`). A server that lends a client a
derivation learns this way that the client's capabilities to it are gone, with no query of its own
to prompt.
The mechanism is `cap/sole_reference.rs`.

- **The flag.** Bit 31 of the count word, `REF_OBSERVED`, marks an observed object. It rides in
  the word so that `dec_ref` learns it from the value its `fetch_sub` returns: one signed compare
  of that value passes every decrement that leaves two or more references and finds the flagged
  words, the last release and an underflow, so with no observer bound the decrement costs what it
  did before the flag, with no memory access and no lock. Increments never
  read it, and the limit and the headroom above keep the count below it (§ Kernel Object Reference
  Counting).
- **The table.** One leaf spinlock, 256 chains keyed by a hash of the object address, and a
  pending mask with a bit per chain. A chain holds one node per observed object, the object's
  other nodes hanging off it through `ObserverNode::group`, so the work under the lock grows with
  the observed objects of a chain, not with their observers. The node is a queue's observer-pool
  node (`ipc::event_queue::ObserverNode`, a `DeathObserver` with the object and group links),
  charged to the queue's retype debit. Nothing is acquired and no reference is released under the
  lock, and it serialises every change to the flag and the chains, so the flag is set exactly while
  the object's nodes are on its chain.
- **The bind.** Under the syscall's pin on the object, the bind takes a node from the queue's pool
  and a reference on the queue, then, under the table lock, links the node and sets the flag. Its
  pin release is an ordinary decrement: when the slot is the only other holder, that release is the
  fall to one reference, which the next drain posts.
- **The fall to one.** The decrement from `REF_OBSERVED | 2` sets the pending bit of the object's
  chain, computed from the address alone. It reads the object no further: that decrement may have
  released the decrementer's last hold on it, so another CPU may already have freed it.
- **The death.** The decrement from `REF_OBSERVED | 1` leaves no reference, so its caller owns the
  object. Under the table lock it moves the object's nodes from the chain to the fired list and
  clears the word, before the caller's dealloc cascade reuses it as a link. A flagged object
  reaches zero only this way, so no binding ends without a post.
- **The drain.** A syscall return whose CPU's `SOLE_REF` bit is set, the idle loop, the reaper after
  each object, and `sched::interrupt_return_work` on an interrupt return from user mode whose CPU's
  `SOLE_REF` bit is set (scheduling-internals.md § Return Work), read one summary word when nothing
  is pending: `sole_reference::drain` is inline, a load and a branch, and its pass is out of line.
  That load is Relaxed. An ordering would not make it see a newer value, only order the accesses
  after it, and the pass orders its own through its Acquire load and AcqRel swap of the summary. A
  bit the CPU set itself, by a release or by a pass that left fired nodes, is seen by its own later
  load unless a pass that cleared the bit, on any CPU, took its work, so the release is claimed by
  this CPU's next pass or by that one; either pass may post after the call that made the release
  returns, and the budget may leave the post to a later pass, as The budget says. A bit set by
  another CPU that the load misses is drained by that CPU at its own next drain point (its syscall
  return, its next interrupt from user mode, or its idle loop), or by a CPU that runs a thread after
  its next timer tick, so the bound under The budget holds. Otherwise, under the table lock, it
  claims each object of a pending chain whose word is `REF_OBSERVED | 1` by a compare-and-swap to 1,
  moving its nodes to the fired list, and takes at most `POST_BUDGET` (64) nodes off the fired list.
  An object on a chain is live, since its death takes it off the chain under the same lock before
  its memory can be reused. A compare-and-swap that races an increment either fails, and the object
  stays bound, or wins, and the count was one. After the unlock the drain returns each node to its
  pool, posts through `sched::post_one_death_event`, and releases the binding's queue reference, so
  no post is made under `DERIVATION_LOCK` or a CSpace lock, and a binder that receives a post finds
  its node free.
- **The budget.** A death fires every node bound to the object, any number of them, each funded by
  its binder's queue. The budget bounds what one pass does for observers its thread did not bind.
  Nodes left on the fired list keep the summary's fired bit set for a later pass. A decrement that
  marks the table or fires observers posts its own CPU's `SOLE_REF` bit, a pass that leaves fired
  nodes posts it again, and the timer tick of each CPU that runs a thread posts its own while the
  summary is nonzero (`sole_reference::work_pending`), so a pass runs at the next return to user
  mode of the CPU that made the mark or left the nodes, and of every CPU a tick reaches meanwhile,
  one pass per return (scheduling-internals.md § Return Work). An idle CPU whose run queues are
  empty drains too, a pass at a time, and does not halt while the summary, read again with
  interrupts masked, is nonzero. The next pass therefore comes within a timer tick while any CPU
  runs user code, and before the CPU that made the mark halts; when every CPU is in the kernel
  across a tick, it comes at the first return to user mode or idle-loop pass after it. Each pass
  posts up to the budget. The drain that claims a post may run on a CPU other than the one whose
  release made it, so a post can reach its queue just after the call that made the release returns.
- **What a post means.** Every arrival at `REF_OBSERVED | 1` is a decrement from
  `REF_OBSERVED | 2`, which marks the chain, so a count that rests at one is always found. A count
  that falls to one and rises again before the drain looks is not claimed, and is found at its next
  fall to one or at the object's death. A bind on an object already observed links a second node,
  and each node posts once. The remaining reference may be any holder's, the binder's or another
  kernel owner's; a move, the one an IPC transfer makes at rendezvous, takes its destination's
  reference before it frees its source, so a capability in transit never dips the count.

---

## Range Capability Objects

Mmio, IoPort, and Interrupt capabilities grant hardware access that outlives the syscall that
establishes it: a page mapping, a thread's I/O permission bitmap, or a Notification's binding
to an interrupt line. Revocation must withdraw that access
([docs/capability-model.md](../../../docs/capability-model.md) § Interrupt, § Mmio, § IoPort),
so the kernel ties each grant to the object of the capability it was made through, and
withdraws it when that object is freed.

### Copies and Lineages

A `SYS_CAP_DERIVE` of an Mmio, IoPort, or Interrupt capability, of the whole range or a part,
does not share the source's object: `object_for_new_slot` places a fresh object over the range the
derive names in the arena of the `CSpace` that receives the new slot ([§ Body Arena](#body-arena)),
so every slot owns its object, and deleting the slot or revoking an ancestor of it frees it (a
syscall pin defers the free to the pinning syscall's end, as for any object). A boot mint, or a
`SYS_IRQ_MSG_ALLOC`, produces a lineage *root*; a derived object is a *copy*, which records its
root (`RangeLineage`), and the root's lineage count holds a root share while the root has
references plus one per live copy. A copy past `RANGE_COPY_LIMIT` live copies of one root returns
`QuotaExceeded`, counting the copies alone whether or not the root is still referenced. The limit
is the count's encoding bound below the root share (2^31 - 1), not a capacity: each copy costs its
funder a slot and a chunk, so the limit's copies would hold more than 400 GiB of pools. A copy's
body is freed with its last reference; the root's body is freed when its last share goes, so a
copy's root pointer never dangles. A SchedControl grants no hardware access and belongs to no
lineage: a derivation of the whole band shares the object, and a narrower one gets an object of its
own.

### Mmio Mappings

An `MmioObject` records the mappings made through it (`cap::mmio_mappings`), each an `AddressSpace`,
with a reference, and the VA of the region's first page. It has `MMIO_MAPPINGS` (4) records, so at
most four mappings of one object are live at a time, and a map past them returns `QuotaExceeded`.
The free of the object withdraws every one in the thread that deletes or revokes the capability, so
the bound is what one capability can cost that thread. A holder that maps a region in more places
derives the capability, each derivation having an object of its own ([§ Copies and
Lineages](#copies-and-lineages)).

No unmap knows through which object a device page was mapped, so a record outlives its mapping and
is checked only when its place is wanted. `sys_mmio_map` claims a record before it maps a page: the
one that names the place already, or a vacant one. When every record names another place, it asks of
each record that no other map uses whether one page of its mapping is left
(`AddressSpace::maps_region_page`), and takes the first with none, whose address-space reference it
releases through `release_ref`. As the withdrawal no longer finds that mapping, no CPU may use the
device's page through it once the record goes: while an edit whose span meets the mapping's has its
invalidation still to come, the look invalidates the span on every CPU that runs the space
([memory-internals.md § Edits of an Address Space](memory-internals.md#edits-of-an-address-space)).
The records are under one spinlock of the object, a leaf, which is not held while a mapping is
looked through: a record is marked as checked meanwhile, and a map that uses it then keeps it. A map
holds its record, and its pin on the object, until it has mapped its last page, so a record names
every page a call maps, a partial map included, and no map runs when the object is torn down.

The object's teardown runs `withdraw_mappings`: for each record,
`AddressSpace::unmap_region_if_phys` walks the span in 2 MiB pieces, and for each clears, under
`pt_lock`, each leaf that still maps the matching device page (a page the user has since remapped to
other memory is left alone), then issues one TLB invalidation for the piece on every CPU that runs
the space, after the lock is released, when it cleared none only while an edit whose span meets the
piece has its invalidation still to come, which can be that of a leaf it found cleared (plus one
under the lock each time the piece's cleared frames overflow the frame-map release batch; see
[memory-internals.md § Frame Map Table](memory-internals.md#frame-map-table)); the device frames are
never reallocated, so no frame reuse waits on the shootdown. The record's address-space reference is
then released through `release_ref`, so an address space it was the last reference to goes to the
reaper ([§ Reaper](#reaper)), as for a syscall pin. The withdrawal takes the interrupts pending on
its CPU between two records and between two pieces of one (`interrupt_window`, with no lock held; [§
Teardown](#teardown)).

### IoPort Bindings

A bound thread's `iopb` pointer names the bitmap at the head of its port-binding table
(`cap::ioport_bindings::IoPortBindings`): one page holding the bitmap's two page-sized parts
(`ThreadIopb`, ports 0 to 32767 and 32768 to 65535, each in a page of its own), the funder, and up
to `MAX_IOPORT_BINDINGS` (252) records of `(IoPort object, base, count)`, after the record cells of
its three pages. The three pages come from the pool of the bound thread's own `CSpace` ([§ Body
Arena](#body-arena)), taken and installed under the thread's `sched_lock` while it is not `Exited`,
and return there when the thread is destroyed or, first, when that `CSpace` dies. The `CSpace`'s
wrapper counts the tables its pool has out (`CSpaceKernelObject::holds_port_tables`), a table from
when all its pages are taken until the last is back, so the teardown walks the thread registry for
them only when there is one. `sys_ioport_bind` records the binding twice, in the thread's table and
in the `IoPort` object, which names the threads bound through it (`BoundThreads`), and permits the
ports, under the global lock `LINKS` and the thread's `sched_lock`. A bind through an object the
thread already records changes nothing. A distinct object past the thread's 252nd returns
`QuotaExceeded`: each binding is made through a distinct `IoPort` object, so the bound is one
thread's fan-out over separately held port ranges, and its page is funded by the thread's `CSpace`.
A thread past the object's `MAX_BOUND_THREADS` (4) returns `QuotaExceeded` too: the free of the
object withdraws every binding in the thread that deletes or revokes the capability, so the bound is
what one capability can cost that thread. A holder that binds more threads derives the capability. A
bind of another thread also invalidates every CPU's TSS bitmap (below), so a target already running
elsewhere picks up the new ports at its next port access. The bitmap is always the union of the
recorded bindings.

While `LINKS` is held, every thread an object names is live and holds a table that names the object,
and every object a table names is live; each change of a binding holds it, and no other path takes
it. An IoPort object's teardown runs `ioport_bindings::withdraw` before the object's bytes go. It
takes the threads the object names one at a time and, under `LINKS` and the thread's `sched_lock`,
drops the thread's record of the object and rebuilds the bitmap from the rest, with an interrupt
window between two threads; a bind through the object holds a pin on it, so none can record it once
the teardown runs, and an object that names no thread costs one look and no lock. The end of a
thread, or of the `CSpace` that funds its table, takes the thread out of every object the table
names (`free_table`), at most 252, in the hold that frees the table. A bind keeps the records
ordered by first port, so the rebuild denies every port and then permits, record by record, the
ports of each past the last one permitted: each port is permitted at most once, and
`gdt::permit_port_range` clears a range's whole bytes by one fill. One thread's rebuild therefore
writes the bitmap's 8 KiB at most twice and reads each record once, whatever the bindings' widths.
If any bitmap changed, `gdt::invalidate_all_iopbs` stores an out-of-limit `iopb_offset` into every
CPU's TSS, with a trailing fence, so every ring-3 port access after the revoke raises `#GP`. The
`#GP` handler (`gdt::reload_invalidated_iopb`) sees the invalid offset, reloads the running thread's
current bitmap under its `sched_lock`, restores the offset, and retries the instruction: a port the
thread still holds succeeds, one it lost faults again and is handled as a genuine `#GP`. A thread
with no bindings runs with the out-of-limit offset itself: a context switch to it stores that offset
and writes no byte of the bitmap, and its `#GP` is genuine at once, with nothing reloaded. A context
switch to a bound thread makes the TSS hold its bitmap and restores the offset, under that thread's
`sched_lock` in the hold that marks it running, so a remote bind's or withdrawal's invalidation is
never overwritten by a stale load. A switch to the idle thread, which runs no ring-3 code, touches
neither; the next thread's switch sets the offset for itself.

Each bitmap carries a generation (`ThreadIopb::generation`), drawn from one kernel-wide
64-bit counter by the table's initialisation, by every bind that records a binding, and by
every withdrawal that drops one, so it changes with the bitmap's bytes, under the same
`sched_lock`, and never repeats: no two states of any bitmap, a table freed and reallocated
at the same address or a TCB reused included, share one, and none is 0. Each CPU's TSS records
the generation of the bitmap it last copied (`TssWithIopb::held_generation`, 0 before any).
The context switch and the `#GP` reload copy a bound thread's parts only when that record
differs from the thread's generation, which they read under the thread's `sched_lock`; an
equal record means the TSS already holds exactly the bitmap's current bytes, so a thread
switched away from and back to on one CPU, with only unbound or idle threads between, costs
one offset store. A CPU's TSS is written only by that CPU, except for the offset, which
`TssWithIopb`'s alignment lets another CPU store atomically; any interleaving of a remote
invalidation with a local reload leaves the CPU either invalidated or running a bitmap loaded
under its thread's lock after the rebuild.

### Interrupt Bindings

An `InterruptObject` carries one binding (`irq::IrqBinding`): unbound until `SYS_IRQ_REGISTER`
through it, and then linked in its line's binding list in the IRQ routing table with one bit of the
line's bound and owing masks (`core/kernel/src/irq.rs`, module doc § Sharing). Since a copy is a
fresh object, each capability to a line is a binding of its own, and a line holds at most
`irq::MAX_IRQ_BINDINGS` (64). The object also carries a `route_held` flag: `SYS_IRQ_ROUTE` through
it (`irq::route`) stores it `true`, under the IRQ routing lock, and makes the object a holder of its
line's route, never a copy of it. The object's teardown removes its binding
(`irq::unregister`) before the body goes: under the IRQ routing lock it unlinks the binding, clears
its bits, waits out the delivery running on the line's CPU (`irq::DeliveryGate`, one per CPU), and
unmasks or releases the line, so no delivery reaches the freed body and the other bindings on the
line stay. It then loads `route_held` (`Relaxed`: the object's last reference is gone) and, when
set, gives up the route (`irq::drop_route_holder`); the line is released once neither a holder nor a
binding remains. A bound binding holds a counted reference on its Notification's object, taken by
`SYS_IRQ_REGISTER` and given up only by the change that takes the notification from the binding (a
rebind to another notification, or this removal), so a Notification is freed only once no binding
names it: its teardown makes no IRQ change, and deleting a Notification's capabilities leaves its
bindings in place until their Interrupt objects rebind or are freed. A range capability (more
than one line) never binds, and its arm finds nothing to remove.

A message-signaled target's capability (`SYS_IRQ_MSG_ALLOC`) is the root of a lineage of its own
over its one id (`irq::is_message`), and every derivation of it is a member of that
lineage. The root body, funded from the minting CSpace's pool, is the target's state: the slot's
entry on the target's CPU (`irq::SlotEntry`) anchors its binding, and the id is computed from the
CPU and slot (`irq::message_id`). The target outlives any one object: the object's teardown
frees it (`irq::free_message`, which releases the CPU's slot) only when the release frees the
lineage's root body, once no object of the lineage is left, and the body's funding returns to the
minting CSpace's pool, so no capability can name an id a later mint reuses.

---

## Derivation Tree (`cap/derivation.rs`)

### Structure

The derivation tree is a forest of trees — one tree per root capability, a slot with no
derivation parent. `SYS_CAP_CREATE`, `SYS_CAP_CREATE_THREAD`, and the boot population create
roots, except an endpoint or notification created with an anchor
([Anchored Creation](#anchored-creation)); the tail of a memory split is a root, and a delete or a
`CSpace` teardown can leave a slot without a parent. The tree is stored
intrinsically in the capability slots themselves (the `deriv_first_child`, `deriv_last_child`,
`deriv_next`, `deriv_prev` fields), so no external tree allocation is needed.

A slot's children are a doubly linked list, whose two ends alone name the parent:

- the parent's `deriv_first_child` and `deriv_last_child` name the ends, one slot when it has one
  child, and are both empty when it has none;
- a child's `deriv_prev` names the sibling before it, or, on the first child, the parent;
- a child's `deriv_next` names the sibling after it, or, on the last child, the parent.

```
root_cap (no parent)
├── derived_A (first child of root: prev = root_cap)
│   ├── derived_A1 (first child of A: prev = A)
│   └── derived_A2 (last child of A: next = A)
└── derived_B (last child of root: next = root_cap)
    └── derived_B1 (only child of B: prev = next = B)
```

A list of any length therefore hangs from its parent by two links each way. A delete puts the
deleted slot's children in the slot's own place in the list it was on, in their order
(`splice_out`), and a move puts the destination in the source's place with the source's children
(`replace`). Each edits the at most four slots that name the slot, whatever the number of its
children. **No operation on a capability costs more for what was derived from it, except its
revoke and the teardown of a `CSpace` it is in, which costs one splice for each slot of the
`CSpace` (MUST).** The holder of a capability it received can thus neither be made to work for its
sender's derivations, nor can it make a later holder work for its own.

**Which link is it.** No link carries a mark of its kind. An edit that takes a slot `N` out of its
place writes the slot its `deriv_prev` names through that slot's link that names `N` back:
`deriv_first_child` on a parent, `deriv_next` on a sibling. The slot its `deriv_next` names is
written through `deriv_last_child` or `deriv_prev` likewise. On an only child both links name the
parent, which names it back by both of its. A slot that does not name `N` back is not its neighbour
and is not written ([Revocation Algorithm](#revocation-algorithm), on dead links).

**A slot between two others does not know its parent, nor whether it has one.** The children of a
deleted root stay linked to each other, a list whose ends name nothing. No path asks for a slot's
parent (MUST): a revoke walks down from its root, and each path that needs a capability to be alone
in the tree establishes that some other way.

**A Memory capability alone on its object has no link.** Every child of a Memory capability is a
Memory capability on the same object: derive gives the child the source's object and refuses to
derive a part of a range, no anchor is a Memory capability ([Anchored
Creation](#anchored-creation)), and a split's tail is a root. So when one slot names a Memory object
(`MemoryObject::named_by_one_slot`), that slot has no child, no parent and no sibling, a former one
included. A split and a merge require it of their operands, and rely on it: the tail of a split is
a root because the source is one, and a merge frees the tail's slot without taking it out of a
tree. A path that links a child under a Memory capability MUST keep it on the parent's object.

**Transfer** (`SYS_CAP_MOVE`, IPC capability transfer) does not create a new
derivation tree node — the destination slot takes the donor's position in the
tree and the donor's slot becomes null (see
[docs/capability-model.md](../../../docs/capability-model.md) § Transfer for the
semantics and [Move](#move)).

**Derivation** creates a new node as a child of the source slot in the tree.

### Anchored Creation

For an endpoint or a notification, `SYS_CAP_CREATE` takes an optional anchor, an Endpoint capability
of the caller, and creates the new capability as a child of the anchor rather than as a root
(`insert_beneath` in `syscall/cap.rs`), so whoever can revoke the anchor can end the object with
every capability made from it. A wait-set membership does not keep the object past the revoke: a
member holds no reference on its source, so an anchored object in a holder's wait set is freed by
the revoke and leaves the set ([ipc-internals.md](ipc-internals.md) § Wait Set Add/Remove). A
binding a holder makes with its capability does hold a reference, a thread's fault-handler binding
of an anchored endpoint or an interrupt binding of an anchored notification, and keeps the object
until it is unbound. A server uses it to tie the objects it creates for a session to the revoke that
ends the session ([docs/capability-model.md](../../../docs/capability-model.md) § Per-session
endpoint pattern). The new slot is the one node of the tree whose object differs from its parent's
apart from the range and narrowed SchedControl derivations ([Copies and
Lineages](#copies-and-lineages)); it holds its creation rights, which narrow nothing of the anchor's
and are not narrowed by them, and its object is funded by the Memory capability the call retypes, as
a root's is.

The anchor is checked as `SYS_CAP_DERIVE` checks its source, and needs no more: no right, a live
slot of the current generation, and, under the derivation lock, the same object. The call resolves
it before it carves anything, so a stale, null, or non-Endpoint anchor costs nothing; it then
constructs the object, takes the slot's permit, and in one write hold of the derivation lock
revalidates the anchor, fills the slot, and links it as the anchor's child, as derive does. A
refusal in that hold (the anchor freed meanwhile, `InvalidCapability`) and a full CSpace unwind the
create whole: the object dropped, its bytes returned, the lease on the Memory object released. A
slot inserted and not yet linked is never seen by another derivation-lock path, since the hold that
inserts it links it. The slot is fresh and childless, so the link cannot close a cycle, and the hold
does one constant-time edit.

Only those two types take an anchor, and only an Endpoint is one, so a lineage of Memory or of a
range type never holds a capability to an object of another type, and no anchored capability is of
those types; a split and a merge rely on it ([Structure](#structure)). memmgr revokes an
intermediary Memory capability to end the grants it made from that Memory object
([services/memmgr/docs/memory-pool.md](../../../services/memmgr/docs/memory-pool.md) § Reclamation);
an Endpoint or a Notification anchored under it, or under an Mmio, IoPort, or Interrupt capability,
would be another holder's object freed by a revoke that holder does not make. An Endpoint is the
anchor the per-session pattern needs, the SEND a server is handed for a session. The other objects
stay roots: a Thread, address space, `CSpace`, event queue, or wait set under another holder's
capability would put its teardown in that holder's revoke.

### Global Derivation Lock

A single global reader-writer lock protects the derivation tree. Every path that links, moves, or
frees an occupied slot holds it for writing: derive, the memory split and merge, move and IPC
transfer, delete, revoke, and object teardown. Inserts that create a derivation root
(`SYS_CAP_CREATE` without an anchor, `SYS_CAP_CREATE_THREAD`, the boot population) take no lock but
the `CSpace`'s, for a grow — a root has no linkage to edit; an anchored create links its slot and
holds the lock as derive does ([Anchored Creation](#anchored-creation)). Lock-free readers never
traverse the tree; they resolve one slot by handle and rely on the tag and generation checks
described above.

The source of a derive, the anchor of an anchored create, the parent of a memory split, and both
caps of a memory merge are looked up unlocked, so each of those paths revalidates them under the
write lock — same tag-bearing occupancy, same generation, same object, not closed by a burial ([§
Unfinished Revokes](#unfinished-revokes)) — before touching the object or editing the tree. Every
occupied→free transition and every burial holds the lock, so a slot that revalidates stays live (and
stays the link's parent) for the rest of the hold. A slot freed or buried meanwhile fails the call
with `InvalidCapability`; the alternative — `link_child` dropping the link under a freed parent —
would leave the new capability a derivation root outside every ancestor's revoke reach, and a merge
would free a recycled tail index.

This is a deliberate design choice: the tree crosses CSpaces, a single lock needs no order among
them, and derivation-tree edits are rare relative to capability use.

**What a hold never waits for (MUST).** A holder keeps out every other edit of the machine, so
inside a hold it takes no lock that a CPU outside the hold can hold while it waits, and it queues
behind no other CPU:

- Slots are filled, freed, and given back without the `CSpace` lock
  ([§ Free Slot Tracking](#free-slot-tracking)). A path that fills a slot in a hold brings the
  permit, so no hold grows a `CSpace`. An IPC transfer that finds the receiver short of slots inside
  its hold ends it, grows the receiver outside, and holds once more
  ([Capability Transfer in IPC](#capability-transfer-in-ipc)).
- A split and a merge take the write locks of their Memory objects, and a split its tail's body from
  the arena, before the hold.
- A free waits, inside a hold, for the lookups already inside the slot's read section: at most one
  each, of a few instructions with interrupts masked ([§ Lockless Lookup](#lockless-lookup)).
- The objects a hold orphans are released after it.
- A hold prints nothing, since the console's lock is a queue. The exceptions are the warnings of a
  broken invariant, which no correct path reaches: a slot freed twice and a dead derivation link.

The rule holds the lock's cost to the edits themselves. A lock taken inside the hold adds its own
queue to every other holder's wait, and on a machine whose virtual CPUs outnumber the host's, where
the next CPU in a FIFO queue may not be running, that wait reaches seconds.

A waiter reads the state word until it is zero and only then tries its compare-and-swap, so the
waiters share the line and the holder's release is not delayed by failed attempts.

The lock is a bare CAS spin lock. Every context that takes it cannot be descheduled (syscall context
with interrupts masked, or the reaper, which masks them and gives up its CPU only where it holds no
lock) and a holder never parks (see [scheduling-internals.md](scheduling-internals.md) § Lock
Hierarchy, "Bare spin locks", for the contexts, the invariant each rests on, and the order in which
these locks nest). The lock records its write holder's CPU, thread, syscall, and call site, and a
CPU spinning for it records a lock-wait breadcrumb; the softlockup watchdog dump prints both.

A dying `CSpace`'s teardown drain (below), whose number of holds its owner sized, releases the lock
between two holds, where it takes the interrupts pending on its CPU (`interrupt_window`, as the
page-pool seeding does, [§ Donation Records](#donation-records)) or pauses ([§
Teardown](#teardown)). The window holds no lock and keeps preemption disabled, so the thread neither
switches nor migrates; it exposes nothing that the release does not already expose to other CPUs,
and the drain revalidates what it works on when it takes the lock again. The dealloc cascade's
fan-out and a dying `CSpace`'s release passes take no derivation lock; they take `interrupt_window`
between their batches themselves ([§ Teardown](#teardown)).

### Revocation Algorithm

`SYS_CAP_REVOKE` clears the subtree rooted at the target slot, one batch a call. A batch is one hold
of the derivation tree write lock and at most `MAX_REVOKE_EDITS` (256) edits (`revoke_batch`). It
repeatedly takes the first child `H` of the root out of the tree, which puts `H`'s children in its
place at the front of the root's list, frees `H`'s slot in its owning `CSpace`, and keeps the
reference the slot held (`owed::Batch`). A free of a device capability counts for
`DEVICE_EDITS` (16) edits, since the release of its reference withdraws the mappings or bindings
made through it. The call releases the references after the hold and returns: `Interrupted` while
the revoke has more to do, and the caller makes the call again.

```
revoke(root_handle):                       // one call
    acquire derivation tree write lock
    resolve the root (occupied, not closing, handle generation current)
    status = revoke_batch(root)            // ≤ MAX_REVOKE_EDITS edits
    settle the root's entry (§ Unfinished Revokes) → More, Last or Broken
    note the batches under way on other CPUs, and count this call's as one
    release derivation tree write lock
    settle what the freed slots owe            // § What a Leaving Capability Owes
    More   → return Interrupted
    Broken → return InvalidState
    Last   → wait for the batches noted; return success

revoke_batch(root):
    loop:
        H = root.first_child; Cleared if None
        MoreWork if the batch is full
        splice H out; free H's slot; keep its reference
```

Every step is O(1) and frees a slot, so a hold is at most `MAX_REVOKE_EDITS` constant-time steps
regardless of the subtree's shape or depth, the walk needs no stack, and clearing a subtree of N
nodes takes N steps across all calls, with no traversal repeated. The same bound sizes the buffer of
kept references, one a CPU (`syscall::scratch`). Nothing in the kernel holds the revoke between two
calls but its entry: the walk starts from the root's current child list in each, so what was derived
meanwhile is cleared too, and what a call freed stays freed.

Two calls on one capability, by two threads, work through one subtree: each frees what it finds
first, and each answers for itself.

Deletion consumes a slot without revoking under it: one hold splices it out, its children taking
its place so that they stay inside every ancestor's subtree, and frees it. A delete that finds the
slot already freed is a success. A capability whose revoke has not ended is deleted, moved, derived
from, split or transferred as any other. A delete of it leaves what is still below it to its
ancestors' revokes, and its revoke's next call answers `InvalidCapability`; a move ends the revoke
that was under way, and the holder of the capability in its new place begins one again. Whoever
wants the subtree gone therefore repeats the revoke until it succeeds before it deletes the
capability, as `cap_revoke_all` of `shared/syscall` does.

**The answer.** A revoke that succeeds found nothing below its root in the hold of its last batch,
and by the time it returns no mapping or binding made through a device capability that was below the
root is left, and no receive made through a Receive one, whichever call, thread or CPU took it ([§
What a Leaving Capability Owes](#what-a-leaving-capability-owes), which says what that leaves out).

A `CSpace` reaching refcount zero first stops every thread bound to it
(`sched::stop_bound_batch`, one batch a step, see
[scheduling-internals.md](scheduling-internals.md) § Thread Registry): each is marked `Exited` and
waited off every CPU before any slot page is freed, so no thread can be mid-syscall against the
dying directory, and none of the dying process's own threads can touch the derivation forest during
the drain below. If the thread running the teardown is itself stopped — it deleted the last
capability to its own `CSpace`, or a concurrent teardown stopped it — the step does not wait and
the teardown pauses: the stopped thread's syscall ends at that pause, and the reaper
([§ Reaper](#reaper)) goes on with the teardown, its wait passing once the thread has been scheduled
away. The same discipline applies to
an `AddressSpace` reaching refcount zero. A syscall on another thread that still uses a `Thread`,
`CSpace`, or `AddressSpace` it resolved holds a syscall pin on it, so the count cannot reach zero
under that syscall (see [§ Storage: Hybrid Radix Directory](#storage-hybrid-radix-directory)); and
a stop, like a dying thread's own drain, touches the object the thread waited at only while the
thread is linked in its queue, and the object's end waits until its queue links no thread (see
[thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md#dealloc_objectthread-drain-protocol) §
`dealloc_object(Thread)` Drain Protocol, steps 7 and 10). An event that ends a wait holds the object
live while it uses it: device IRQ delivery through the reference its binding holds on the
Notification, which a change gives up only after waiting out the CPU's delivery gate
(`irq::DeliveryGate`), and through one of its own while a CPU has the interrupt's signal to finish
([wait-protocol.md](wait-protocol.md) § An Event in an Interrupt), fault delivery through the
reference it pins on the handler endpoint, and the death post through the observer binding's
reference on its `EventQueue` (§ Kernel Object Reference Counting).

Every link of a live slot leads to a live slot that names it back: before a `CSpace`
unregisters, its teardown drain takes every one of its slots out of the forest,
and from the drain's first hold no IPC capability transfer
puts a capability into it ([Teardown Drain](#teardown-drain)). A **dead link**, one that does not
resolve or leads to a slot that does not name the owner back, is therefore genuine corruption. It
is contained where an edit meets it, logged, and never followed:

- A splice or a move writes no slot that does not name the edited slot back, so it cannot reach an
  unrelated capability that has since taken the index the link names. A stale sibling link can also
  name an index that a child of the edited slot has taken; that slot does name it back, as its
  parent, so an end of the slot's own child list is never taken for a neighbour.
- A child list with a dead end is dropped whole, not spliced into the parent's: the slots still on
  it are out of every ancestor's reach.
- A revoke frees the root's first child only if it names the root back. Otherwise it empties the
  root's list, and it reports either case as `InvalidState` instead of a clean revoke. A retry
  goes on with what is left. Because both ends of the list are read, a list that lost
  its front is still seen to have members.
- A delete, a move, and the drain have no error to report it with; they complete.

A slot abandoned that way keeps its own links, and its own later delete or move finds them dead in
turn. The registry epoch check keeps a link into a vanished `CSpace` from resolving in one that
recycles its id.

**Performance characteristics:** Revocation is O(N) in the number of descendants, a call at most one
batch of them, so the thread that revokes gives up its CPU to a thread that outranks it, and answers
its own clients, between two calls.

**Locking during revocation:** While the write lock is held, every other operation that takes the
derivation lock (derive, memory split and merge, move, IPC transfer, delete, revoke, the teardown
drain) waits, for one batch at most. Lock-free capability use is not blocked; once a slot is freed,
the tag and generation checks fence it. A revocation larger than one batch is not atomic against
readers: between two calls, unrevoked descendants remain usable until a call frees them or a derive
buries them, each still below every ancestor of it that is left. When the syscall succeeds, the root
was childless in its last hold.

**Release outside the lock:** The derivation tree lock and the source IPC locks are separate outer
roots of the lock hierarchy (see [scheduling-internals.md](scheduling-internals.md) § Lock
Hierarchy). `SYS_CAP_REVOKE` acquires no IPC object lock while it holds the derivation tree write
lock. It releases the references its batch kept once it has given the lock up, each as a sent
capability's: an object whose teardown is as long as its owner made it goes to the reaper, and a
device object is withdrawn here ([§ Reaper](#reaper)).

### Unfinished Revokes

Between two calls of a revoke its thread is away, and the holders of what is left can derive more.
**A revoke ends after a bounded number of calls whatever they do (MUST)**, so every derive in the
system pays towards it (`cap/unfinished.rs`). While a revoke has not ended, a call that links a new
capability below another (`SYS_CAP_DERIVE`, an anchored `SYS_CAP_CREATE`, `SYS_IRQ_MSG_ALLOC`) first
takes `PAID_BURIALS` (2) capabilities out of the tree below that revoke's capability, for the one it
adds. The parent itself can be one of the two: the call resolves it after it has paid, and then
answers `InvalidCapability`.

**The bound.** A splice gives the children of the slot it takes out that slot's parent, so it makes
no slot a child that was none, and only the calls above make a new one. A derive that pays in full
therefore leaves one capability fewer that has a parent; one that cannot has found the trees it
looked at empty. So while a revoke is listed, there are about as many derives at most as there were
capabilities with a parent when it was listed, wherever they are made: neither derives in trees of
their own nor new roots, which have no parent, let the holders raise that number. With no revoke
listed, the payment is one load.

**Burial.** The deriving thread frees nothing: the release of a freed slot's reference can end an
endpoint's receives or be an object's last, and that work is not the deriver's. It *buries* the
slot. In its own hold it splices the slot out, takes it off the count its object keeps of the slots
that name it, if it keeps one, closes it to lookups, writes the burial's number over its badge, and
puts it at the end of the **grave**, the kernel's one list of buried slots, linked through their
`deriv_prev` and `deriv_next`. From then on no handle resolves to the slot, and any use of it but a
delete answers `InvalidCapability`. It still counts as used in its `CSpace` and keeps its reference
until it is *exhumed*: freed, and its reference released, oldest first. A revoke whose tree is empty
exhumes with what is left of its batch, and the reaper exhumes a few slots a step, so no slot waits
for a revoker that never calls again. A delete of a buried slot's handle exhumes that slot in its
own hold and releases the reference as any delete does, since it too promises that what was made
through the capability is gone; the one it leaves to the reaper is the running thread's own `Thread`
object.

**The entries.** A `CSpace` has `UNFINISHED_ROOTS` (16) entries (`Unfinished`), each a slot of its
own whose revoke has not ended, marked by the listed bit of its header word; the first call that
leaves capabilities below the root takes one. An entry is in one of two states:

| State | Holds | Until |
|---|---|---|
| growing | the tree below the root was not empty when a call last looked | a call finds it empty, or a derive does |
| waiting | the number of the last burial when a call first found the tree empty | a call has found every burial up to that number exhumed; the revoke has then ended |

The `CSpace`s with a growing entry are on one list, whose head every derive reads and whose first
`CSpace`'s first growing entry it pays. An entry goes with its slot: the free, the burial and the
move of a listed slot take it off, and so does the teardown of its `CSpace`, so what is on the list
is live. A derive that meets an entry whose tree the holders emptied takes it off and goes on to the
next, eight at most, which bounds its hold; each such entry cost its revoker a call that freed a
whole batch. A revoke in a `CSpace` whose entries are all taken frees its batch as any other and
answers `Interrupted`, but nothing pays for it until one of the sixteen ends: the `CSpace`'s holder
decides how many revokes it leaves unfinished. A revoker that never finishes one costs each derive
in the system two burials, and only until its tree is empty, which its own derives and everyone's
bring about.

A waiting entry's number is what lets later burials not hold its revoke back. Apart from the
exhumed slots the answer waits for what the freed ones owe (next section).

### What a Leaving Capability Owes

A capability leaves its slot by eight paths, and the reference the slot held is released after the
hold of the derivation lock that took it: the release takes other locks, and withdraws the mappings
and bindings made through a device capability or ends the receives made through a Receive one. In
between no revoke finds the capability, so a revoke on another CPU must not answer yet. One
mechanism (`cap/owed`) does this for every path.

**States.** A capability that leaves its slot is in one of these, in this order:

| State | Holds | Ended by |
|---|---|---|
| linked | its slot, in the tree, open to lookups | a burial or a free |
| buried | its closed slot, on the grave with a number; uncounted at its object | a free: an exhumation, or a delete by its handle |
| taken | its reference, in the `Batch` of the hold that freed the slot | the end of that hold (`Batch::end_hold`) |
| owed | its reference, in that hold's `Owed`, and, when it owes what an answer waits for, the *count* | the counted part of `Owed::settle`, which ends with the count |
| settled | nothing made through it that takes effect; its threads' wakes, or a release that no answer waits for, can be left | the rest of `Owed::settle` |

**Paths.**

| Path | Takes a capability from | `By` | Counted |
|---|---|---|---|
| a call of a revoke | linked or buried to owed | `Revoke` | always |
| the reaper's exhumation | buried to owed | `Revoke` | always |
| the payment of a derive | linked to buried | none, since it frees nothing | no |
| a delete, or a merge of the linked tail it consumes | linked or buried to owed | `Delete` | a device capability, or one that a receive may wait through |
| `SYS_CAP_MOVE`, a reply's message | linked to owed, the destination linked in the same hold | `Move` | as a delete |
| a call's message | as a move | `Call`: the call has ended the receives before it sent | a device capability |
| the teardown of a `CSpace`, its device capabilities | linked or buried to owed, one a hold | `Delete` | always |
| the teardown of a `CSpace`, the others | linked or buried out of the forest, and then released | none: its threads are stopped, so no receive is left | no |

**Invariants (MUST).**

1. An answer of 0 means that no mapping or binding made through a device capability it answers for
   is left, and no receive made through a Receive one: a revoke answers for every capability that
   was below its own, a delete for its own. What this leaves out is below.
2. What is done while the count is raised takes a time that no client sets.
3. The count is raised in the hold that frees the slot, and lowered before the first act whose
   length a client can choose.

**One way through.** `CSpace::free_slot` is the only free of a slot in the forest, and hands the
reference to nothing but the `Batch` it is given. `Batch::end_hold` raises the count, if one of the
freed capabilities needs it, and gives the lock up; nothing else makes an `Owed`, and nothing but
`Owed::settle` gives its references out. A debug build asserts that neither value is dropped with a
reference in it. `settle` does, in this order:

1. While the count is raised: the cut of the receives on each endpoint a freed capability owes one
   ([ipc-internals.md](ipc-internals.md) § Wait Queues, Interrupt drain), and the release of each
   reference that is a sent capability's, which leaves to the reaper every object whose size its
   maker chose ([§ Reaper](#reaper)). A revoke's, a move's and a device capability's references are
   all released so, whatever their origin.
2. The end of the count.
3. The wakes of the receivers whose receives ended, and then the release of the references left:
   those to such endpoints, and those a delete took from the `CSpace`'s own capabilities, whose
   objects its caller made as large as it chose. The endpoint's holders choose how many receivers
   wait, so `settle` wakes one batch of them, for all its endpoints together, and gives each
   endpoint that has more to the reaper with the slot's reference ([§ Reaper](#reaper)). A delete
   makes all the wakes itself, in steps. This is the only part at which it can stop and leave the
   rest to a later entry or to the reaper ([§ Unfinished Deletes](#unfinished-deletes)): what an
   answer waits for is over in its first entry.

**The count.** `Releases` counts the batches under way in two counts in turn. One that begins counts
in the count of the present phase, and the phase advances only when the other count is zero, so two
advances after an instant every batch that was under way at it is over, however many have begun
since. A revoke that finds its tree empty and every earlier burial exhumed waits for the batches
then under way, and so does a delete that finds its slot empty, since one of them can be that of its
capability. The wait is outside the lock, with interrupt windows, in which the CPU answers the TLB
shootdowns those batches can wait for. Preemption is disabled while a CPU's batch is counted, so the
wait is at most the rest of one batch's counted part on each other CPU.

**What the first invariant leaves out.**

- A delete that finds its slot emptied by a move or a message answers 0, and the capability is not
  gone: it is at the destination, with the mappings and bindings made through it, where a revoke
  above it reaches it. The receives made through the old slot have ended.
- A syscall that holds the object pinned, a map or a bind under way among them, lets it go when it
  ends, and the mappings and bindings go then.
- A thread whose receive was ended can still wait for its wake, by another CPU or by the reaper. It
  returns `Interrupted` or `NoReceiver`, and no call is given to it.
- A delete of the destination's capability by a guessed handle, before the move that puts it there
  has returned: the mover's reference can be the object's last, and goes with the move.

`owed/model.rs` checks the invariants at every interleaving of the paths, over the kernel's own
count, rule and order, and that each wrong form of them that a review found breaks one.

### Teardown Drain

A `CSpace` reaching refcount zero takes every one of its slots out of the derivation forest before
it unregisters (`drain_dying_cspace_batch`, `core/kernel/src/cap/drain.rs`). The teardown keeps the
lineage as a delete does, by the same splice: a dying slot's children take its place. Once every
dying slot is out, a capability derived through one is below the nearest ancestor
outside the dying `CSpace`, so it stays inside every revoke above it, and it is a
derivation root only when no such ancestor exists. A capability derived through a process that has
exited therefore stays revocable by whoever delegated to that process, and an intermediate holder
cannot take a lineage out of its ancestors' reach by exiting.

```
drain(dying CSpace):
    first hold: mark the CSpace draining
    for each device capability (Mmio, IoPort, Interrupt), in index order:
        one hold: splice its slot out and free it, as a delete does
        tear its object down, with preemption disabled from before the hold
    for each slot index, in order, MAX_DRAIN_EDITS to a hold:
        splice the slot out, if it is occupied and linked
    final hold: unregister the CSpace
```

The drain's work is linear in the slots the `CSpace` spans, whatever the shape of its trees, the
order of its indices, or the number of capabilities other processes derived from its own, and each
hold splices at most `MAX_DRAIN_EDITS` slots. Its position across holds is the next slot index.

The device capabilities go first (`next_device_slot`, `free_device_slot`), each found by a scan that
takes no lock and freed under one hold, because their teardown ends mappings and bindings that a
revoke above the slot promises are gone when it returns. Until such a slot's hold the capability is
in the forest, where a revoke reaches and frees it; from the hold on its object is torn down with no
other thread able to run on the CPU between, and what it owes is counted ([§ What a Leaving
Capability Owes](#what-a-leaving-capability-owes)), so a revoke that no longer finds the slot waits
until it is over. A `CSpace` that waits for the reaper has every slot in the forest still.

Every splice leaves the forest consistent, so the drain releases the derivation lock between holds,
taking the interrupts pending on its CPU there or pausing ([§ Global Derivation
Lock](#global-derivation-lock)), and a foreign edit in a window between holds sees ordinary nodes. A
dying slot a foreign revoke freed is skipped as empty, and one that is buried leaves the grave
instead of the forest. A slot the drain has passed has no link and no thread left to derive from it,
so nothing links it again, one pass over the indices is enough, and the number of holds is fixed
when the drain starts.

The first hold marks the `CSpace` *draining*, a flag written and read under the derivation lock.
From then on IPC capability transfer resolves the `CSpace` as gone
([Capability Transfer in IPC](#capability-transfer-in-ipc)): no capability enters the `CSpace`
behind the drain, and
none leaves a slot the drain has already taken out of the forest, where the destination would take
an empty position and become a root. The drain itself, delete, and revoke resolve a
draining `CSpace` as before, since they edit its slots.

At the end no live slot of a consistent forest names the dying `CSpace`, the invariant
`free_cspace_id` relies on to recycle the id. A dead link is contained as in every splice, and the
registry epoch check keeps what is left of it fail-closed
(see [Revocation Algorithm](#revocation-algorithm)).

### Move

`SYS_CAP_MOVE` and IPC capability transfer relocate an occupied slot to a
fresh slot, which the kernel picks, in the same
or another `CSpace` (`move_cap`, `core/kernel/src/cap/transfer.rs`). The destination takes the
source's exact position in the tree, with its parent, its siblings, and its child list, and the
source is freed. That edits at most four other slots ([Structure](#structure)), so a move is one
hold of the derivation lock, whatever was derived from the capability, and atomic against every
other edit of the tree.

```
move(src, dst):
    take dst's slot permit, growing its CSpace if need be
    one hold (derivation lock):
        validate src: occupied, not closing, handle generation current
        take dst's reference on the object (QuotaExceeded at REF_COUNT_LIMIT,
            unless an IPC transfer checked the whole message first)
        fill dst with the permit
        dst takes src's links; every slot that names src names dst
        free src into the hold's batch
    after the hold: settle what the freed src slot owes
```

IPC transfer resolves both `CSpace`s through the registry under the derivation lock, from the
identity each TCB carries (`cspace_id`, `cspace_epoch`): a parked sender or receiver holds no
reference on its `CSpace`, so a raw pointer read from its TCB could name storage a teardown has
unregistered and freed, whereas a `CSpace` that resolves stays allocated for the hold —
unregistration happens under the same lock and the storage is released only after it. The freed
source slot's reference can be the object's last, when another thread freed the destination
meanwhile. It is then released as a sent capability's is, whatever its origin ([§ Reaper](#reaper)):
a transfer runs inside IPC delivery, in a thread that asked for no teardown. Of a device capability
that release withdraws the mappings and bindings made through it, so it is counted as a delete's is
([§ What a Leaving Capability Owes](#what-a-leaving-capability-owes)): a revoke that freed the
destination waits for it.

### Safe Delegation: the "Derive Twice" Pattern

Revoking a capability via `SYS_CAP_REVOKE` invalidates all its descendants while
preserving the target slot itself (see
[docs/capability-model.md](../../../docs/capability-model.md) § Revocation). To
delegate authority that can later be revoked without losing your own access:

```
1. Hold capability C (the original).
2. Derive C1 from C — you retain C1 as an intermediary.
3. Derive C2 from C1 — C2 is the delegated capability.
4. Derive C3 from C2 into the child's CSpace (SYS_CAP_DERIVE naming it as the destination).
5. To revoke: call SYS_CAP_REVOKE on your slot holding C1 until it returns 0
   (cap_revoke_all of shared/syscall makes the calls).
   This destroys every descendant of C1 — both your C2 and the child's C3.
   You still hold C and C1 with their rights intact, ready to re-delegate.
```

This pattern works because revocation is subtree-local: revoking C1 removes C1's
descendants but leaves C1 itself, C, and any siblings of C1 untouched. Delegation derives into the
child's `CSpace` so you keep your own access to C2 while the child holds a revocable
child of it. **IPC transfer** and `SYS_CAP_MOVE` instead hand the slot away — the sender's
slot is freed — but the moved cap keeps its position in the derivation tree (see
[docs/capability-model.md](../../../docs/capability-model.md) § Transfer and
[Derivation Across Processes](#derivation-across-processes)), so it stays a
descendant of C1 and a `SYS_CAP_REVOKE` on C1 still reaches it across the `CSpace`
boundary. Revoking C1 frees the child's C3 slot in the child's own `CSpace`;
per-slot generation handles ensure the child's now-stale C3 handle then fails with
`InvalidCapability` instead of aliasing a recycled slot (#349).

### Derivation Across Processes

The hazard a cross-`CSpace` derivation edge creates (#349): a revoke walks derivation
edges and `free_slot`s each descendant in its own `CSpace`. If an edge
crosses a `CSpace` boundary, revoking a source's subtree frees a slot in a foreign
`CSpace` that the recipient still legitimately holds — and because cap handles
recycle slot indices, that freed index would then alias an unrelated live object.

Per-slot generation handles keep a stale handle from aliasing a recycled slot after a
cross-`CSpace` revoke, and a syscall already in flight on the object holds a pin that keeps
the object live until the syscall drops it (see
[§ Storage: Hybrid Radix Directory](#storage-hybrid-radix-directory)). Both forms
of cross-`CSpace` sharing keep a derivation edge across the boundary:

- **IPC capability transfer / `SYS_CAP_MOVE`** hand the cap to the recipient and
  free the sender's slot, but the moved cap keeps its position in the derivation
  tree — it stays a descendant of whatever it was derived from, so an ancestor's
  `cap_revoke` reaches it across the boundary. (Same-`CSpace` moves likewise keep
  the source's position; see
  [docs/capability-model.md](../../../docs/capability-model.md) § Transfer.)
- **`SYS_CAP_DERIVE` into another `CSpace`** keeps the new cap a derivation **child** of the source
  (the "Derive Twice" pattern above), so the source can revoke the delegated capability.

In both cases a `cap_revoke` can `free_slot` the recipient's slot in its own
`CSpace`. The handle the recipient holds carries the slot's **generation**
(`handle = (generation << CAP_INDEX_BITS) | index`, per
[docs/capability-model.md](../../../docs/capability-model.md) § Capability Handle
Format); `free_slot` bumps the generation, so the recipient's now-stale handle fails
with `InvalidCapability` rather than aliasing whatever later occupies the recycled
index. See the per-slot generation discussion under
[Capability Slot](#capability-slot-capslotrs).

`SlotId` encodes `(cspace_id, epoch, index)`. The derivation tree is resolved
by:

```
resolve(slot_id):
    // O(1) registry lookup; none if unregistered or the epoch is stale
    cspace = lookup_cspace(slot_id.cspace_id, slot_id.epoch)
    slot = cspace.slot(slot_id.index)        // O(1) lookup (two or three levels)
    return none if slot is Null, else slot   // occupancy gate (resolve_slot)
```

Resolution does not require holding a lock on the target `CSpace` — the derivation
tree write lock is sufficient to prevent concurrent modification.

---

## Initial CSpace Population

Phases 7 and 9 of initialization, per [initialization.md](initialization.md)
([§ Phase 7](initialization.md#phase-7-capability-system) and
[§ Phase 9](initialization.md#phase-9-init-creation-and-scheduler-entry)), populate the
root CSpace, which becomes init's CSpace. Slots are assigned sequentially from slot 1 in
the order below; the counts in each group depend on the platform, so init must not assume
specific slot numbers.

### Initial Slot Layout

| Order | Phase | Capability |
|---|---|---|
| 0 | — | Null (permanent; always slot 0) |
| 1 | 7 | Memory capabilities (one per contiguous RAM extent drained from the buddy allocator; the seed extent contributes only its post-reserve tail) |
| 2 | 7 | Mmio capabilities, Map and Write rights (one over the kernel console UART on RISC-V, then one per validated `BootInfo.mmio_apertures` entry) |
| 3 | 7 | SchedControl capability (band `[1, PRIORITY_MAX]`) |
| 4 | 7 | One root Interrupt range capability (every valid IRQ id on the architecture; Notify and Mint rights) |
| 5 | 7 | Map-only Memory capabilities (one per `AcpiReclaimable` memory-map region, as many as the map reports, then the page holding `BootInfo.acpi_rsdp`, then the `BootInfo.device_tree` blob), then, when the boot has one, the persistent-store region's Memory capability (Map and Write) |
| 6 | 7 | One root IoPort capability over the full 64K I/O port space (x86-64 only), or one SbiControl capability carrying every sanctioned SBI right (RISC-V only) |
| 7 | 7 | One EntropyControl capability carrying Contribute |
| 8 | 7 | One KernelLog capability carrying Read |
| 9 | 7 | One PmuControl capability carrying Configure |
| 10 | 7 | Memory capabilities for boot module images (raw ELF for procmgr, devmgr, etc.) |
| 11 | 7 | Reclaimable Memory capabilities for bootloader scratch pages (`BootInfo`, descriptor arrays, MMIO aperture array, reclaim-array page, CPU-id pages, NUMA pages, transient page-table frames) and the bundle's non-module pages (header + entry table + pad, init ELF source body, inter-module and trailing slack — module bodies are excluded, covered by the boot-module Memory caps above) — one cap per `BootInfo.reclaim_ranges` entry |
| 12 | 9 | Init's own address space capability |
| 13 | 9 | Reclaimable Memory capabilities for init's ELF segments |
| 14 | 9 | Reclaimable Memory capabilities for the `InitInfo` pages |
| 15 | 9 | Reclaimable Memory capabilities for init's stack pages |
| 16 | 9 | Init's own thread capability |
| 17 | 9 | Init's own CSpace capability |

The kernel passes the slot numbers to init in the `InitInfo` block it maps into
init's address space (its VA is init's first argument; see
[abi/init-protocol/README.md](../../../abi/init-protocol/README.md)). The `CapDescriptor` array
lists each Phase 7 slot with its type; header fields name the single
caps and the base and count of several groups, including every Phase 9 group.

The root CSpace is created with one reference, the kernel's hold on it while Phases 7 to 9
populate it. Init's own CSpace capability (order 18) takes over that reference rather than
adding one, and init's thread, like every thread, holds none on the CSpace it is bound to,
so from Phase 9 on the root CSpace is an ordinary CSpace whose count is its capabilities and
syscall pins: the deletion of its last capability, procmgr's at init's reap, frees it
through the CSpace teardown ([§ Teardown](#teardown)) and releases every capability it
still holds ([process-lifecycle.md § Init reap](../../../docs/process-lifecycle.md#init-reap)).
Its id, 0, is recycled then like any other.

---

## Capability Transfer in IPC

IPC capability transfer (via `SYS_IPC_CALL` and `SYS_IPC_REPLY` capability slots) moves
all of a message's capabilities or none of them — all-or-nothing at commit. The sender names the
caps by their full handles in its IPC buffer's cap block (word `MSG_CAP_HANDLES_WORD` on); the
syscall copies them once into the message it validates and queues, so a later write to the page
changes nothing the transfer acts on. A refusal detectable
before the caller blocks fails the `SYS_IPC_CALL`; one that arises after the caller blocked delivers
the message with zero capabilities, the sender keeping its own; a refused `SYS_IPC_REPLY` transfer
returns the error to the server and wakes the caller with the `IPC_REPLY_TRANSFER_FAILED` reply in
place of the server's (see [docs/ipc-design.md](../../../docs/ipc-design.md) § Message Format). Each
capability is relocated as [Move](#move) describes, all of them in one hold:

```
transfer_caps(sender_cspace, handles, receiver_cspace):
    // Each identity (cspace_id, cspace_epoch) is copied out of its thread
    // while the thread is known to be live: the running thread, a sender
    // under the endpoint lock before its reply binding is published, or a
    // thread whose owed wake keeps it.
    one hold (derivation lock), or two:
        resolve both CSpaces through the registry from the two identities;
            either gone or draining → refuse
        validate every handle: distinct, occupied, not closing, generation current
        refuse (QuotaExceeded) if any handle's object is at REF_COUNT_LIMIT
        take len(handles) slot permits of the receiver's CSpace, the IPC
            receive reserve included, unless a first hold brought them;
            too few free → pin the receiver's CSpace, end the hold, take the
            permits outside it, growing the CSpace, and hold once more
        a call's message: bar each Receive capability; one used since the
            call, or barred by another call → lift the bars, refuse
        move every capability (its reference on dst unchecked), marked sent
    drop each freed source slot's reference as a sent capability's
    deliver the destination handles
    // The moved cap takes the source's position in the derivation tree: the
    // links that name the source (its neighbours', and the ends of its child
    // list) name the destination, across the CSpace boundary too. That edge is what
    // lets an ancestor's cap_revoke reach the moved cap; per-slot generation
    // (#349) makes the receiver's handle fail closed if such a revoke frees
    // this slot.
```

The second hold resolves and validates everything again and cannot fall short of slots, so a
transfer takes at most two holds. The receiver's `CSpace` is pinned between
them by a reference on its wrapper, which a `CSpace` whose last reference is gone refuses; the
permits go back when the second hold refuses the transfer.

IPC capability transfer is normally cross-`CSpace` (sender and receiver in distinct processes); two
threads sharing one `CSpace` can transfer between themselves. The transferred cap keeps its position
in the derivation tree, so it remains reachable by a `cap_revoke` on one of its ancestors (see
[docs/capability-model.md](../../../docs/capability-model.md) § Revocation); per-slot generation
handles make the receiver's handle fail closed if such a revoke frees the receiver's slot (#349).
The transfer is atomic against revocation, and costs the thread that runs it, the receiver of a
queued message, the same whatever the sender derived from what it sent (see [Move](#move)) and
however many threads receive on an endpoint the message carries (see [Receives Through a
Capability](#receives-through-a-capability)).

A `CSpace` whose teardown drain has begun resolves as gone (`CSpaceIdentity::lookup`; see
[Teardown Drain](#teardown-drain)): a transfer into or out of it is refused as one whose `CSpace`
has unregistered is, no capability moving and the sender keeping its own (the refusals above: a
message delivered with zero capabilities, or a reply that wakes the caller with
`IPC_REPLY_TRANSFER_FAILED`). No capability enters a dying `CSpace` behind the drain, and
none leaves a slot the drain has already taken out of the forest.

Reply capabilities are not part of the derivation tree — they are single-use, cannot be derived, and
are not tracked for revocation (see [docs/ipc-design.md](../../../docs/ipc-design.md) § The
Call/Reply Model). A reply capability is not a `CapTag` variant; it is an implicit per-thread
binding outside the process CSpace: the receiving thread's `reply_tcb` field, which the kernel
points at the caller when a call and a receive rendezvous — in `SYS_IPC_CALL` when the server is
already waiting, in `SYS_IPC_RECV` or `SYS_IPC_REPLY_RECV` when the caller is, or in kernel fault
delivery (`core/kernel/src/ipc/fault.rs`), which takes the caller role. The kernel clears the
binding when `SYS_IPC_REPLY` or `SYS_IPC_REPLY_RECV` claims it by compare-exchange in
`endpoint_reply`, before it reads the caller, validates the payload, or moves a capability (a
failure after the claim wakes the caller with the transfer-failed reply), at the thread's next
`SYS_IPC_RECV` that passes its capability check and cap-slot pre-allocation and either waits or
finds a caller (a try-once that finds none leaves the binding), which releases the unreplied caller,
when the server's teardown lets its client go (`release_bound_client`), or when another event ends
the bound caller's wait and takes the caller back (`ipc::endpoint::take_caller_back`): its own end,
an upcall posted to it, a timed call's timeout, or a change of its fault-handler binding (see
[ipc-internals.md](ipc-internals.md) § Call Path (Sender), § Receive Path (Server), and § Reply
Path, and [thread-lifecycle-and-sleep.md § BlockedOnReply Edge — Symmetry
Rules](thread-lifecycle-and-sleep.md#blockedonreply-edge--symmetry-rules)).

---

## Summarized By

[core/kernel/README.md](../README.md),
[Kernel Cross-Boundary Disclosure Inventory](cross-boundary-disclosure.md),
[IPC Subsystem Internals](ipc-internals.md), [Memory Subsystem Internals](memory-internals.md),
[Scheduler Internals](scheduler.md),
[SMP Scheduling and Locking Invariants](scheduling-internals.md),
[Syscall Interface Specification](syscalls.md),
[core/ktest/README.md](../../ktest/README.md),
[Capability Model](../../../docs/capability-model.md),
[Fault Handling](../../../docs/fault-handling.md), [IPC Design](../../../docs/ipc-design.md),
[Process Lifecycle](../../../docs/process-lifecycle.md),
[init Bootstrap Stages](../../../services/init/docs/bootstrap.md)
