# memmgr Memory Pool

Authoritative specification of memmgr's memory-cap pool: how memmgr
ingests memory caps at boot, how it allocates them, how it tracks per-process
ownership, how it reclaims on process death, how it coalesces freed
runs to sustain contiguous-allocation success, and how it bounds what each
process may take.

---

## Pool Ingest

memmgr receives the userspace RAM memory-cap pool from init at boot. The
kernel populates init's CSpace with one Memory capability per contiguous
usable physical-RAM extent: it coalesces physically-adjacent drained buddy
blocks before minting, so the cap count tracks memory-map fragmentation, not
total RAM (see
[`docs/capability-model.md`](../../../docs/capability-model.md) §"Initial
Capability Distribution" and
[`docs/userspace-memory-model.md`](../../../docs/userspace-memory-model.md#ownership-boundaries)
§"Ownership Boundaries"). Memory cap sizes vary — they reflect the firmware
memory map and may span many MiB each. Init moves the RAM caps left after its
own bootstrap allocations into memmgr's CSpace (every one while memmgr's CSpace
keeps the headroom init reserves in it), so from the handover memmgr's slot is
the only one naming each run, which the kernel requires of a run memmgr splits
or merges (see
[`core/kernel/docs/syscalls.md`](../../../core/kernel/docs/syscalls.md#sys_memory_split-33)
§"`SYS_MEMORY_SPLIT`"). The phys-table page is one of these runs: memmgr reads it
through the read-only derivation the bootstrap round carries, and once memmgr
deletes that derivation the page is a splittable run like any other. Init forwards
the memmgr/procmgr/init bootstrap arenas as in-use runs, and transfers the slot
range `(memory_base, memory_count)` to memmgr in its bootstrap IPC round; any
RAM caps init did not forward join the pool through the init-reap donation
below (see
[`docs/process-lifecycle.md`](../../../docs/process-lifecycle.md#init--memmgr)
§"Init → memmgr"). memmgr reads each ingested cap's size and physical base
from the kernel (`cap_info`), as it does for a donation, so the round bounds
neither the cap count nor a cap's size; a run's page count is a `u64`.

memmgr does not split the ingested memory caps eagerly. The free pool retains
each ingested cap at its native size; splitting happens on the
allocation path via `memory_split`, and coalescing reverses the split on
the free path.

Beyond the bootstrap pool, memmgr also receives RAM at init's reap
(`DONATE_MEMORY_CAPS`: RAM caps beyond the bootstrap round, init's
`MemoryAlloc` leftovers, init's ELF segments, InitInfo, stack, boot-module ELF
sources, reclaim scratch; see
[`services/init/docs/bootstrap.md`](../../init/docs/bootstrap.md#handover)
§"Handover"). Both entry points feed the same free
pool, so every pool frame is uniform anonymous RAM: a consumer may map any of
it read-only, read-write, or read-execute (W^X still enforced at map time). A
donated run joins the pool only when it passes the whole quiescence check
([Reclamation](#reclamation)), as a reclaimed frame does; one that another
capability (devmgr's derivation of a boot module's source), a kernel object init
retyped, or a mapping still reaches waits on the deferred list, charged to no
budget node, until a recheck finds it quiescent. The kernel refuses its merges
until then ([Coalescing](#coalescing)), and it refuses to retype a mapped page, so
a mapped run in the pool could fail the process it is granted to. procmgr donates
init's pages as soon as it has deleted init's AddressSpace, which the kernel's
reaper tears down some time later, so most of init's runs wait at first.

What pools them needs no failed selection. procmgr deletes init's CSpace after
its AddressSpace, and the reaper tears the two down in that order, so once the
CSpace is freed no mapping of init's is left. procmgr then returns the page of
its release probe
([`services/procmgr/docs/ipc-interface.md`](../../procmgr/docs/ipc-interface.md)
§"`QUERY_INIT_REAP`"), and that `RELEASE_MEMORY_CAPS` rechecks the list. One
recheck checks at most 64 runs, more than init donates on a QEMU boot (35);
runs past that, and all of them when procmgr could not place the probe, wait for
a later recheck, which every release and every process death makes.

This requires each pool frame's Memory cap to carry **WRITE, EXECUTE,
RETYPE, and PHYS** rights — memmgr derives the R/RW/RX inner from the pooled
outer on demand and `cap_derive` only narrows rights, so a frame whose outer
lacks WRITE (or EXECUTE) cannot satisfy a writable (or executable) map and would
fail the consumer's fault, and PHYS lets memmgr read each run's physical base,
the right it strips from every grant but a phys-class caller's (see
[Allocation](#allocation)). The kernel mints every donatable RAM cap with these
rights; rights gate derivation, not the live mapping (see
[`docs/capability-model.md`](../../../docs/capability-model.md#memory) §"Memory");
memmgr enforces the invariant at
both ingest and donation, rejecting a donated frame that lacks them and panicking if the first
bootstrap cap lacks them (the kernel mints the bootstrap batch uniformly, so
one cap is sufficient), so a mint-rights regression fails loudly rather than
surfacing as an intermittent consumer fault.

---

## Free-Pool Data Structure

Each free run (a Memory cap, its page count, and its physical base) is a node
in the metadata arena (below), in two AA trees (balanced binary search trees)
at once, both threaded through the runs' own nodes. One is the address tree,
ordered by physical base: the left child in the run's node, the right child in
its slot's link. The other is its node class's size tree (below), ordered by
page count, then by slot: both children in the run's node, in the two words the
address tree leaves. Each node's level in each tree takes six bits of the
page-count word, above a page count below 2^52: a node of level L roots at least
2^L - 1 nodes, and the arena holds fewer than 2^58 slots, so no level passes 58.
Each tree is at most 2 log2(P + 1) deep for P pooled runs, so one descent of the
address tree finds a run's physical neighbours (see [Coalescing](#coalescing)),
and one descent of a size tree finds a run of its class by its size, however
many runs share a size. The run count is therefore bounded by RAM, not by a
constant: no run is turned away for want of a slot, short of the arena being
unable to grow with its reserve spent. The pool keeps running totals of its free
pages and runs; its free pages count the runs the receive threads' caches hold,
which are in no tree ([Per-CPU caches](#per-cpu-caches)).

**Node classes.** Every pooled run has a node class, kept in the low bits of its
physical base, which a page-aligned base leaves free: the NUMA node the kernel
places its region on (`CAP_INFO_MEMORY_NODE`,
[core/kernel/docs/syscalls.md](../../../core/kernel/docs/syscalls.md)), or the
none class, after every node's, for a region no one node holds (one across a
node boundary, or outside every range the firmware gives a node) or a node at
or past `free_pool::MAX_NODES` (256). On a machine of more than one node
memmgr reads a run's node once, with one `cap_info` call, as the run joins the
pool; a split's remainder and a merged run keep their node's class, since they
hold the memory of the run they came from, so a piece of a none-class run
stays in that class until it is taken and returned. On a machine of one node
memmgr reads no node and every run is of class 0, so class 0's size tree is
the one size tree, as on a machine without classes. Each class has a size tree
of its own, so one descent finds a class's best fit or its largest run, the
search a refill makes ([Per-CPU caches](#per-cpu-caches)); the address tree
holds every class's runs, and a run merges only with a neighbour of its own
class ([Coalescing](#coalescing)). The pool holds four words for each size tree,
one for each node class and one for the none class (257): its root and its first
runs at three marks (below), so 8224 B in all.

**First runs.** A size tree's first run at each of three marks is kept as runs join and leave it:
the run of least page count, then slot, among those of at least the mark's pages. The marks are
one page, so the first run there is the tree's smallest, its leftmost node; one chunk
(`DEMAND_CHUNK_PAGES`, 16 pages); and one chunk less a page past a chunk (31 pages), the least run
that holds a chunk from a 64 KiB-aligned address wherever it starts (Chunk alignment, below). A run
linked into the tree, or grown in place by a merge, becomes the first at each mark it reaches when
it orders before the one kept there, with no step of the tree; when a first run leaves the tree,
moves in it as a merge or a split's remainder is linked again, or falls below its mark, the first
run at that mark is read again, one descent. A best fit of `N` pages is the first run at the
highest mark at or below `N` whenever that run covers `N`, since every run that covers `N` is at
or above that mark: every one-page request takes the smallest run, and every one-chunk request the
first run at a chunk, with no descent. A split's remainder of a first run that stays at or above
its mark keeps its place in the tree with no walk to find the run below it, since every run below
holds fewer pages than the mark. So a one-page demand fault, whose window is one page in a sparse
region (§ Demand faults), and a one-chunk grant take the same steps however the tree is shaped
while the run they take stays at or above its mark, the case of almost every such request; a
descent's length follows the order of every earlier join and leave, which the order of host-timed
events sets. A run taken whole, a remainder that falls below its mark, and the pages split off
below a chunk's aligned address, which go back to the pool, each take steps of `O(log P)` and as
long as the trees are deep: the run leaves or moves in the trees and the first run at its mark is
read again, or the pages join the pool.

Selection descends the size trees and never walks the pool. A node-blind selection, every one but a
demand fault's, takes no account of nodes: it finds the run one size tree of every run, ordered by
page count alone, would give, with one descent of class 0's tree on a machine of one node (none
for a best fit a first run covers, above), and on a machine of more one descent of each node class's
tree up to the highest node class filed and of the none class's, at most `MAX_NODES` and one:

- **Best fit.** A run covering at least `N` pages serves a
  `REQUIRE_CONTIGUOUS` request and the single-run case of best-effort
  allocation: the smallest run of at least `N` pages, the one in the lowest
  slot among runs of that size, the best of each class's best fit. A run
  of exactly `N` pages leaves whole before any larger run is split, so a
  request takes the fewest pages past `N` the pool can give, and a request a
  run covers never fails.
- **Chunk alignment.** A best-fit request of a whole number of chunks (`DEMAND_CHUNK_PAGES`, 16
  pages) is carved from a 64 KiB-aligned physical address: in the best-fit run when it holds the
  request past that address, else in the run best fit finds for the request and one chunk less a
  page, which holds it wherever it starts: for a one-chunk request the first run at that mark
  (First runs, above), with no descent, and for a larger one at most one more descent. The pages
  below that address are split off and go back to the pool. Such a chunk is congruent with a
  64 KiB-aligned virtual address, which on RISC-V the kernel maps as one Svnapot group in one step
  ([core/kernel/docs/memory-internals.md](../../../core/kernel/docs/memory-internals.md) § NAPOT
  Contiguity (RISC-V)), so every such grant takes that one path whatever the pool's layout. With no
  such run, or no free arena slot for the split-off pages, the request is carved at the best-fit
  run's base. A refused split of the pages below the address fails the selection, the pool then
  holding the pages it held.
- **Largest run.** Best-effort allocation falls back to repeatedly taking the
  largest run when no single run is large enough, and a demand fault to
  taking it once, whole (see [Demand faults](#demand-faults)): the largest of
  the last nodes of the classes' size trees, class 0's on a machine of one
  node.

Taking a whole run frees its node, removed from the address tree and its
class's size tree in one descent each; splitting one keeps the node for the
remainder, whose place in the address tree does not change (free runs are
disjoint, so its base moves only within its gap) and whose place in its size
tree does not change either while the run below it there is still smaller,
which one more descent reads; a remainder smaller than that run is taken out of
its size tree and linked again. Returning a run descends the address tree once
to its physical neighbours and merges it with each adjacent one the kernel
accepts ([Coalescing](#coalescing)); a run that merges with neither is linked
into the address tree as a leaf, the descent's path rebalanced, and linked into
its class's size tree the same way; a run that merges keeps its place in its
size tree while the run above it there is still larger, as a split's remainder
keeps it while the run below it is still smaller. A descent
keeps its path in a stack array of `PATH_MAX` (128) nodes, more than the
height of a tree of every slot an address space holds. A reclaimed frame's
descriptor node is rewritten into the run's node in place, and freed when the
run merges, so reclamation never allocates and cannot fail. A returned run that
merges needs no node. When it does not, the arena has no free node outside its
reserve (below), and the pool cannot fund an arena page, the returned run funds
it itself: its first page (all of it, for a one-page run) becomes the arena
page. When that carve fails (both arena zones are spent, the split of its first
page fails, or the page cannot be mapped because memmgr's page tables cannot be
funded), the run takes a reserved node; when the split of its first page cannot
be merged back, the remainder takes the reserved node before the head page. A
run a growth path takes from the pool and cannot use goes back without growing
the arena: merged back into the remainder its split left, else into a free node,
the reserve included. A run stays owned and counted in `pool_total` but out of
circulation only when it reaches the reserve with the reserve already spent and
the arena unable to grow.

---

## Allocation

`REQUEST_MEMORY_CAPS(want_pages, flags)` first admits `want_pages` against the budget node the grant
is charged to, the caller's own or, with `REQUEST_CHARGE_NODE`, the handle's (§ Distribution
policy): a request over the max of the node or of an ancestor fails `LIMIT`, and one that would
leave fewer free pages outside `promised` ([Commit](#commit)) than the growth floor (the system
reserve and, while chunks are swapped, the restore headroom; § Distribution policy), charged to a
node outside the reserve, or than none, fails with the out-of-memory code of its flags, before any
run leaves the pool. An admitted request then selects:

1. **`REQUIRE_CONTIGUOUS` set.** Select a run that covers `want_pages`
   by best fit (§ Free-Pool Data Structure). On hit: detach
   the run, split off exactly `want_pages` via `memory_split` if the run
   is larger than requested, from a 64 KiB-aligned address for a whole number of chunks (§ Free-Pool
   Data Structure, Chunk alignment), return one Memory cap. On miss, or if the
   split fails: return `OUT_OF_MEMORY_CONTIGUOUS`. memmgr does not
   migrate live pages to produce a contiguous run; coalescing is the
   only mechanism that restores contiguity.
2. **Best-effort.** First try a single run that covers `want_pages`
   whole, chosen as for `REQUIRE_CONTIGUOUS`. One run is the fewest possible
   caps, and best fit reuses a freed run of the requested size instead of
   re-splitting a larger one, so a workload that repeatedly frees and
   re-requests a fixed size (e.g. ruststd's per-thread Thread-retype slab)
   cycles the same run — and the same tracking anchor — rather than minting
   a fresh anchor each request. Only when no single run is large enough,
   fall back, when the pool's free pages cover `want_pages`, to taking runs
   largest first, at most as many as the IPC reply-side cap-slot limit
   allows. When those runs cover less than `want_pages`, the reply is a
   **partial grant**: success with fewer pages, which the caller requests
   again for the remainder (the RAM exists, spread over more runs than one
   reply carries). When the free pages do not cover `want_pages`, return
   `OUT_OF_MEMORY_BEST_EFFORT`. The same code is returned if deriving the
   caller's copy of a selected cap fails. A failure of pool selection carries
   three diagnostic data words (total free pages, free-run count, and the
   largest run in pages); a failure to derive the caller's copy carries none.

A selection that fails, contiguous or best-effort, first rechecks the deferred
list (see [Reclamation](#reclamation)) and, when a run moved to the pool,
selects once more before memmgr returns the out-of-memory code. A refused
admission does the same before it fails: a pooled run releases its charge and
adds free pages.

Each Memory cap returned to the caller is a derive-twice copy: memmgr
retains an intermediary in its own CSpace and hands the second derivation
to the caller. The intermediary lets memmgr reclaim the cap on
`PROCESS_DIED` even if the caller's CSpace has been torn down. The second
derivation passes every right but `RIGHTS_MEM_PHYS`, which it passes only to
a caller whose badge marks it phys-class (devmgr and the IOMMU drivers; see
[`ipc-interface.md`](ipc-interface.md#label-3-register_process) § Label 3), so
no other caller can read where its frames lie. Each grant run is recorded on
the caller's entry under the next id of the entry's region-id sequence, which
the reply returns in place of a physical address and `RELEASE_MEMORY_CAPS`
takes back (see [Per-Process Tracking](#per-process-tracking)), and charged to
the entry's budget node. A best-effort grant charges the pages it carries, which
can be fewer than the admitted `want_pages`.

---

## Frame contents

Every page memmgr hands out reads zero, or, for a chunk restored from the compressed store, reads
the contents it was stored with ([Eviction](#eviction)): each
run of a `REQUEST_MEMORY_CAPS` grant, and each run a demand fault maps (see [Demand
faults](#demand-faults)). A pooled run can hold what its last owner
wrote, and what the kernel left in it: the kernel zeroes a dead object's bytes when it frees them,
but a frame objects were retyped from keeps the retype allocator's free-list links, region offsets
and page counts
([core/kernel/docs/memory-internals.md](../../../core/kernel/docs/memory-internals.md) § Kernel
Object Memory). memmgr does not rely on any path that returns a run to the pool to clear it, so it
clears each run once, at hand-out, after selection and before the run is derived or mapped into
the process. A grant's runs are charged first and cleared with no lock held, on no record until
they are clear ([Concurrency](#concurrency), A grant's zero); a demand fault's is recorded on its
chunk first, pinned, so that its clear runs with the ledger lock released
([Demand faults](#demand-faults)). A restore's full write of the run, below, takes the place of that
clear.

The kernel clears the run through its direct map: memmgr calls `SYS_MEMORY_ZERO` once on the run's
capability, and the kernel continues the call between its batches until every page is zero
([core/kernel/docs/syscalls.md](../../../core/kernel/docs/syscalls.md#sys_memory_zero-79)
§ `SYS_MEMORY_ZERO` (79)). The clear maps nothing into memmgr's address space, so it takes no page
table and unmaps nothing. A zero frame of the zero object ([Memory objects](#memory-objects)) is
cleared the same way when memmgr takes it.

When the kernel refuses the zero, memmgr keeps the run: a grant's record and charge are undone, it
goes back to the pool whole and the request fails with `QUOTA`, and a demand fault's run goes back
to the pool and the fault is declined with code 9 ([`ipc-interface.md`](ipc-interface.md) §
Kernel-origin fault message). A further chunk of a fault's window whose zero is refused only ends
the window before it ([Demand faults](#demand-faults)).

The clearing costs one `SYS_MEMORY_ZERO` call per run, the kernel's stores over its pages in its
16-page batches. The ubench suite's `ubench.fault_fill` lines report the cycles of a demand fault
of 1, 16 and `WINDOW_MAX` (32) pages and of a 16-page grant-and-map, the measure of a change to
that work ([services/ubench/README.md](../../ubench/README.md#benchmarks) § Benchmarks).

**Written content.** A run memmgr writes whole before it hands it out needs no clear. memmgr maps
no frame to write it: the kernel writes such a run, and the pages of a Memory capability a request
carries for memmgr to write into, through its direct map. A copy of an object's pages it copies
from memmgr's capability on the object frame that holds them (`SYS_MEMORY_COPY`,
core/kernel/docs/syscalls.md § `SYS_MEMORY_COPY` (84); [Memory objects](#memory-objects),
Copies), which maps neither side. Any other content it writes from a page-aligned buffer memmgr puts
the pages together in, in memmgr's own address space (`SYS_MEMORY_WRITE`, § `SYS_MEMORY_WRITE`
(83)), which the kernel translates and pins for the call. Five request paths write so:

- a write fault in a private attachment of an object, and `MAKE_PRIVATE`, which gives a page as
  that fault does: the copy of the object page ([Memory objects](#memory-objects), Faults);
- `FILL_REGION`: the copies of an object's pages that back the caller's pages (Memory objects,
  Read and fill);
- `OBJECT_READ`: the caller's destination pages (Memory objects, Read and fill);
- `CAPTURE_CHUNKS`: the destination pages procmgr's request carries, a chunk's own pages and an
  attachment's object pages ([`ipc-interface.md`](ipc-interface.md) § Label 31: `CAPTURE_CHUNKS`);
- a restore of a compressed or on-disk chunk: each new run ([Eviction](#eviction)).

The first three copy from the object's frames, one call for each frame of the object the span
crosses, and a page past the object's end is zeroed (`SYS_MEMORY_ZERO`). `CAPTURE_CHUNKS` copies a
chunk's object pages the same way, one call for each run of them. It and a restore put a chunk's own
pages together in the receive thread's chunk buffer, 16 pages, a chunk, mapped in the thread's slot
when it starts ([Receive threads](#receive-threads)), and write each destination span or run from
it. Two more writes go out the same way: an eviction's stream into its store runs, from
the slot's output buffer, and a slot's sealed bytes into the swap service's buffer (`SWAP_TAKE`,
[Disk tier](#disk-tier)); the call writes whole pages, so each zeroes its buffer from the end of its
bytes to the end of their last page first. No write maps a page, so none funds page tables, a
restore under memory pressure among them, which the restore headroom ([Eviction](#eviction))
counts no page-table page for, and none needs a TLB invalidation. A pinned source page, of a write
or a copy, counts as a mapping of its frame while the call holds it
([Memory objects](#memory-objects), Mapping bound).

---

## Per-Process Tracking

memmgr maintains a per-process table keyed on the per-process badge memmgr
mints at procmgr's `REGISTER_PROCESS` and that is delivered with every
`REQUEST_MEMORY_CAPS` call. procmgr's own record is keyed on the bootstrap
badge init mints for it, and two reserved records (memmgr-self and init-self)
hold the memmgr and init bootstrap arenas; memmgr inserts all three at boot
and never reclaims them. Each entry records:

- The badge (process identity).
- The head of an intrusive list of the Memory cap slots memmgr has handed
  to this process, cumulatively, since `REGISTER_PROCESS`, other than the
  runs that back its demand regions: its grants, the page-table runs memmgr
  donated to its address space, and, for a reserved record, the bootstrap
  arenas.
- The root of its region tree: the demand-paged regions the process has
  registered (`REGISTER_REGION`), each with its chunk table, which holds the
  runs that back the region ([Chunk table](#chunk-table)), ordered by base
  address in an AA tree whose links are in the region nodes themselves
  ([Region tree](#region-tree)).
- The index of its caps node, an arena node made and freed with the record,
  so the record stays within the arena's slot size: it holds the delegated
  child `AddressSpace` cap, when demand-paged, the Notification cap
  `REGISTER_PRESSURE` gave, with the bits it is signalled with on a change
  of level and on an opening of the draw room
  ([Memory pressure](#memory-pressure)), the head of the list of node
  handle states and memory objects the process owns
  ([Memory objects](#memory-objects)), and the head of the list of the limit
  registrations it made and of its donation-end registration, linked both
  ways with the donation-end registration at its head
  ([Distribution policy](#distribution-policy)), and
  the count of its pages that are swapped ([Eviction](#eviction)), all of
  which go with the record.
- The next region id: a sequence from 1 that numbers the process's grants.
  Each grant's frame node keeps its id, which no later grant of the process
  reuses; bootstrap arenas and demand-fault runs carry none.
- The index of its budget node (§ Distribution policy), to which every run on
  the record and on its regions' chunk tables is charged, but a grant charged
  to a node handle's node, whose frame node names that node instead. The three boot
  records have top-level reserve nodes with no max, so their bootstrap arenas
  are charged too.

The frame, region, commitment, and chunk-table nodes live in a self-hosted metadata arena (below),
not in the record, so no fixed constant bounds per-process frame and region
counts. The arena is what makes the demand-paged thread-stack consumer (one
region plus many lazily-grown frames per thread) viable: a fixed per-process
array would cap thread count at a small constant. Frame counts are bounded by
the pages they record. Region counts are bounded by the max of the process's
budget node and the growth floor, since the slots a region keeps are charged to
that node as metadata (Metadata Arena), so a region registration or attachment
they do not leave room for is refused with `LIMIT` or
`OUT_OF_MEMORY_BEST_EFFORT`. An allocation they admit fails only when the arena
cannot grow because system RAM is exhausted, surfaced as `QUOTA`.

### Region tree

A process's regions do not overlap, so ordered by base address the region that holds an address is
the last one based at or below it, and a new or grown region can overlap only that one and the first
one based above it. memmgr keeps them in an AA tree, a balanced binary search tree whose nodes are
the region nodes: the slot's `next` link holds the right child, the region node the left child, and
the node's level shares a word with the region's protection and eviction flag, so a region still
takes one arena slot. A tree of n regions is at most `2 * log2(n + 1)` deep whatever order they were
registered in, so a demand fault's lookup of its region, the overlap check of `REGISTER_REGION` and
`EXTEND_REGION`, a removal, and the walk of a range from an address each visit O(log n) nodes under
the ledger lock G, however many regions the process registered. A teardown takes the regions off in
order, each the first and removed as any removal is ([Reclamation](#reclamation)), so the tree stays
balanced between two of its batches and each region costs O(log n).

Every change to a tree (an insert, a removal, the rotations that rebalance it) is made under G held
exclusive. A shared fault ([Demand faults](#demand-faults)) holds G shared and only reads the links;
when it writes its region node back with a new chunk-table root, it writes the links it read in the
same hold, which no one can change meanwhile.

Each record is itself an arena node, so the number of tracked processes is bounded by RAM, not by a
constant. Records are found by badge, and node handle states and memory objects by the key their
handles carry, through one linear-hash index: a bucket array of arena indices, in its own window of
memmgr's address space, that grows one page of buckets at a time from the pool. Linear hashing
splits one bucket per step once the mean chain length passes two, so the array only ever appends and
lookup stays constant-time on average; when the window is spent, buckets stop splitting and chains
lengthen, which costs lookup time and bounds no capacity. Each record also has a node of its own in
the record tree, an AA tree ordered by badge (`BadgeLink`), made with the record and freed when its
teardown begins: the eviction clock and `SWAP_TAKE`'s hand ([Eviction](#eviction)) and the
pressure pass ([Memory pressure](#memory-pressure)) take the live records in badge order through
it, one descent of O(log n) a step, whatever the index holds. The node handle states and memory
objects a record owns are on its list of handle states through a link node of each (`OwnedLink`),
made with the state and freed when the state leaves the list, and its limit registrations are on its
limit list, the donation-end registration at the head; both lists are linked both ways, so a state
or a registration leaves its list, and the donation-end registration is found, in O(1) slots,
whatever the record owns. A fault and a request for memory move
their caller's record to the head of its chain as they find it, so a process's repeated faults and
grants read one slot of the chain whatever records the badges of the boot placed before it. The
window's base is fixed, not drawn per boot like the arena's: the array holds only arena indices.
`REGISTER_PROCESS` returns `TOO_MANY_PROCESSES` only when the record's node, its caps node, its
node of the record tree, its budget node or, when procmgr asks for a node handle, its handle state
and the state's owned link cannot be allocated: system RAM is exhausted.

A grant is found by its region id in its record's grant tree, an AA tree of the record's grant links
ordered by region id (`GrantLink`): one arena node for each grant, its link, made and freed with the
grant and naming the grant's frame node. The record and its caps node have no word to spare for the
tree's root, so the root is the `next` link of the caps node, the link's one use there: the caps
node is rewritten only payload by payload, which keeps the link, never whole. A region id names one
grant of its record for the record's life, so a lookup is one descent of O(log g) of the record's g
grants and reads no node of another process: what a grant, a release or a seal costs follows from
its caller's own grants alone, whatever other processes hold. `RELEASE_MEMORY_CAPS` and
`SEAL_OBJECT` find each grant they name there and take its frame node off the record's frame list in
constant time: the frame node at the list's head moves into the taken node's slot, so the order of
the frames below the head changes and the frames do not. Neither walks the frame list, so the time
either holds G for an id grows only with the log of the grants its caller holds. A grant takes two
arena nodes, its frame node and its link: `REQUEST_MEMORY_CAPS` makes room for both for every run of
a reply before any run leaves the pool, and fails `QUOTA` when the arena cannot grow. The link of a
grant sealed into a memory object ([Memory objects](#memory-objects)) stays in the sealer's tree,
marked sealed, where no lookup of a grant finds it, so an undone seal puts its grants back without
taking a node or moving a link. Between any two operations on a live record two invariants hold:

- every grant link of the record is in the record's grant tree, ordered by region id, and in no
  other structure;
- a link is marked sealed exactly when its grant's frame is on the runs of a memory object the
  record sealed and that has not retired, and the link names that frame.

An undone seal keeps both: no link leaves the tree, and each mark is cleared in the step that puts
its frame back on the record's frame list. The link of a sealed grant is freed with its frame when
its object retires. The retire step finds the sealer's record by the object's owner badge in the
process index, its only step outside the object, whose cost the index already bounds, and takes the
link out of that record's tree; a link that does not name the retiring frame is left alone. The
sealer's teardown frees every link left in its tree once its frames are back
([Reclamation](#reclamation)), so a retire after the sealer's death finds no record and frees no
link.

---

## Demand faults

A demand-paged region is backed in chunks of `DEMAND_CHUNK_PAGES` (16) pages, aligned to the
region's base and clamped to its end. On a fault in a region, memmgr backs a window of pages around
the faulting page, which it chooses from the region's access pattern (`free_pool::window`): the
backed masks of the chunks around the page in the region's chunk table ([Chunk table](#chunk-table))
and the region's isolation score, a count kept in its node.

- **A stream.** A fault beside a backed page continues a sequential stream. Its window runs from
  the page away from the backed one, ascending or descending, for as many pages as the backed run
  beside it holds, between one chunk and `WINDOW_MAX` (32) pages, ending on a chunk boundary and
  never short of the faulting chunk's end. The score becomes 0. So a stream backs 16, 16, then 32
  pages a fault, and a page with backed pages on both sides backs itself alone.
- **An isolated fault.** A fault with no backed neighbour backs the faulting chunk's hole, as a
  fixed chunk window does, and adds one to the score, until `SPARSE_SCORE` (8) such faults have
  come in a row. From then on the region is sparse, and an isolated fault backs its page alone,
  until a fault beside a backed page shows a stream again.

Within the faulting chunk the window holds the faulting page and no page of a run memmgr mapped
before: the largest span of the chunk that holds the faulting page and no backed page, cut to the
window. Past that chunk it covers only whole chunks that hold no data, its further chunks, and stops
before the first that does. In an uncommitted region with no attachment, a further chunk that lies
in the next 2 MiB-aligned superpage window opens that window when its own fault would, and is backed
from it ([Superpage windows](#superpage-windows)), so a stream fills each window it crosses from the
window's one run, wherever the region lies. The masks show where every stream stands, so memmgr
records no stream, and any number of interleaved streams in one region is recognised. On a pool with
a free run that covers the faulting chunk's part, that part is backed by one run; each further chunk
is backed by a run of its own.

The span, the window's part in the faulting chunk, is a fault-around preference, and the process's
budget node bounds it. memmgr first admits as much of the span as the node takes ([Distribution
policy](#distribution-policy)): the span, clamped to what the max of the node and of every ancestor
leaves, and to the free pages outside `promised` ([Commit](#commit)) above, for a node outside the
system reserve, the growth floor (the reserve and, while chunks are swapped, the restore headroom).
A fault in a committed region skips this admission: its commitment carries the span's charge, and
`promised` its pages ([Commit](#commit)). A fault is declined with code 7 when the growth floor
admits not even the faulting page. It is declined with code 10 only when the max admits not even the
faulting page, or, when the map needs page-table funding, not the faulting page and the least
donation beside it, and with code 9 when the growth floor refuses that donation. A longer run whose
funding is refused is shortened first ([Client page-table funding](#client-page-table-funding)). It
then takes a run covering the admitted pages: for a whole reserved chunk, its part of its window's
run, or the faulting chunk's part of the run of the superpage window its fault opens ([Superpage
windows](#superpage-windows)), else the first run of the faulting thread's cache ([Per-CPU
caches](#per-cpu-caches)); else one from the pool, as a `REQUIRE_CONTIGUOUS` request would select it
but in the receiving thread's node order (its own node's best fit first, [Per-CPU
caches](#per-cpu-caches)), with the caches drained and the deferred list rechecked before it fails
(see [Reclamation](#reclamation)). When no free run covers them, it takes the largest free run
whole, which needs no split, and maps it over the part of the span around the faulting page: from
the faulting page up, moved down only as far as needed to stay inside the span. A later fault on a
page of the span the run did not cover is backed the same way, so the chunk fills in parts, each
part one run and one frame record. A fault in an uncommitted region is therefore declined for want
of RAM (code 7, [`ipc-interface.md`](ipc-interface.md) § Kernel-origin fault message) only when the
free pool holds no page, when every free page is in the growth floor (the system reserve and, while
chunks are swapped, the restore headroom) and the process's node is outside the reserve, or when the
split of a run larger than the pages to back fails. A fault in a committed region is declined with
code 7 only for that failed split; when its draw finds no page, even after memmgr evicted victims in
its turn, it is declined with code 11 ([Commit](#commit), Overcommit). A fault on an evicting or raw
chunk maps its runs back, and one on a compressed chunk first makes the chunk resident, a restore
with its own admission ([Eviction](#eviction)).

The ledger lock G is held for a fault's bookkeeping alone, in two sections around its work
([Concurrency](#concurrency)). In the first, the run is selected, recorded on its chunk's entry with
its mapped VA and no region id, in arena slots from the faulting thread's slot cache first
([Metadata Arena](#metadata-arena)), and charged to the process's budget node, and the chunk is
pinned. With G released, the run is zeroed ([Frame contents](#frame-contents)), or, for a private
attachment, written with its copy ([Memory objects](#memory-objects)), and mapped with the region's
protection; a map that needs page-table funding takes G for the donation alone ([Client page-table
funding](#client-page-table-funding)). In the next section, the chunk is unpinned and becomes a
candidate for eviction again ([Eviction](#eviction)). A run that was not mapped whole is unmapped
with G released, and in the next section its record and charge are taken back and it returns to the
pool, before the fault is declined. Nothing else reaches the run between the sections: eviction
passes over a pinned chunk, and the faulting process's stripe keeps out its other requests, its
other threads' faults and its teardown. A recorded run is reclaimed as any other:
`UNREGISTER_REGION` unmaps and reclaims it and `PROCESS_DIED` reclaims it (see
[Reclamation](#reclamation)). The pages move from a free run to the process, so `pool_total` is
unchanged.

The common fault holds G shared for both sections ([Concurrency](#concurrency)): a fault at
`NORMAL` on an unbacked chunk of `DEMAND_CHUNK_PAGES` pages of an uncommitted region, which the
first run of the faulting thread's cache backs whole and whose missing path nodes its slot cache
holds. Its first section admits the chunk's charge all or nothing, takes the cache's first run, and
records it on the chunk, the run's own cache slot becoming its frame record, so the record takes no
slot of the arena's free list; the limit events of the process's chain are sent there. Its second
unpins the chunk and reads whether the turn's tail has work to do ([Receive loop](#receive-loop)).
A fault that is not the common one, or whose admission a max or the growth floor refuses, goes to an
exclusive hold with nothing changed, so every decline, clamp and fault-around above is the exclusive
path's; the record and region the shared section found go with it ([Concurrency](#concurrency)).
A committed region's fault stays exclusive: its draw takes from `promised` and the free pages
together and can evict. A zero or a map that fails takes G exclusively, funds the map and maps again
as above, or takes the run back and serves the fault again under that hold.

The admission, the clamps and the fallbacks above are the faulting chunk's. A further chunk is a
prefetch, taken in the same section as the faulting chunk's run, nearest first, only while the
pressure level is `NORMAL` ([Memory pressure](#memory-pressure)) and only when the faulting chunk's
run covers the window's part in that chunk whole. Each is admitted whole or not at all, with no
clamp, recheck, limit event or eviction: in an uncommitted region by the max and the growth floor as
a shared fault's admission reads them, in a committed one by the draw's room above its floor. Its
run is the faulting thread's cache's first or one free run of exactly its pages; it is recorded,
charged and pinned as the faulting chunk's is. The first further chunk that is not unbacked and
empty, not admitted, or not covered by such a run ends the window, the chunks before it taken. With
G released every run of the window is zeroed before the first map, and the runs are then mapped in
order, the faulting chunk's first. In the next section the runs mapped whole are kept and every
other is taken back, so a zero or a map that fails past the faulting chunk only shortens the window.
The common fault's shared hold serves a window in the same way: the window must cover the faulting
chunk whole, and each further chunk is recorded as a common fault of its own would be, from the
thread's cache, its admission refused ending the window. The thread's run cache must hold a run for
every chunk of the window, and its slot cache every node the chunks' paths lack, each counted once,
or the fault goes to an exclusive hold with nothing changed, so a window is never cut short for want
of a cache. At `NORMAL` a whole reserved chunk of the window, the faulting one or a further one, is
backed with its part of its superpage window's run, its admission the cached run's, its frame record
from the thread's slot cache ([Superpage windows](#superpage-windows)); a further chunk in a window
that would open sends the fault to an exclusive hold, which opens it. An isolated fault in a sparse
region backs less than its chunk, so it takes the exclusive hold. Every chunk of a window is
recorded in one section, at most `WINDOW_MAX` / `DEMAND_CHUNK_PAGES` (2) chunks, which bounds the
section as one `FILL_REGION` stretch of `FILL_CHUNKS` chunks bounds its own.

A window spares the per-fault part of a fault's cost, never the per-chunk part. The per-fault part
is the fault's delivery to memmgr, memmgr's turn and the resume, which a window pays once. The
per-chunk part stays because the chunk is the record unit, so each chunk of a window is a run of its
own with its own Memory cap: each takes one zero and one map, two kernel calls that each pin and
check that cap, besides the zeroing of its pages and its record. Only a run that backs more than
one chunk would spare those calls. memmgr's bookkeeping does not add a walk of the chunk table per
chunk. The window's read of the masks walks the table to the directory above the faulting chunk,
and once more for each directory its reads cross. The records write from what that read found, and
walk only to make the path of a chunk whose directory the table lacks. In the next section the
unpins walk to those directories again, since a node read under one hold of G is not kept past
its release.

---

## Chunk table

Each demand region carries a chunk table with one entry for each chunk a fault has backed. An
entry records:

- The backed mask: one bit per page of the chunk, set when a run backs the page.
- The chunk's state: unbacked; resident, its pages backed by the runs on the entry's run list and
  mapped in the process; evicting; compressed; raw, its runs held unmapped on the entry's run list
  until the swap service takes them for a slot; writing or on disk, its pages taken by the swap
  service ([Disk tier](#disk-tier)); restoring, its new runs on the entry's run list while they are
  filled and mapped with G released ([Eviction](#eviction), States), its store runs or its disk node
  kept beside them until the restore completes or is undone; or lost, its swap slot's bytes having
  failed authentication. A raw flag marks a chunk held raw, from then until it is resident again or
  lost.
- A pin flag and a two-bit age.
- The job slot of its eviction while it is evicting, so a completion is applied only to the
  eviction it was posted for.
- A link: the head of the chunk's run list while it is resident, evicting or raw, and while a raw
  chunk is writing; the head of the list of store runs its pages are stored in while it is
  compressed, and while a compressed chunk is writing.
- Its disk node while it is writing or on disk, or restoring from disk, and, over the same time,
  the tag of a raw chunk's seal ([Disk tier](#disk-tier), Write-out); the head of its store runs
  while it is restoring from them.

The evicting, compressed and raw states, the pin flag, and the age are the swap path's: memmgr
reclaiming a cold chunk's runs under memory pressure and storing its pages, a fault restoring them
([Eviction](#eviction)), and the restoring state, which keeps eviction, a write-out and a second
restore off the chunk while its restore runs with G released; the writing, on-disk and lost
states are the disk tier's. A fault on an
evicting, compressed, raw or writing chunk makes the whole chunk resident before it backs anything,
so a resident chunk's every backed page is mapped; a fault on a chunk on disk is redirected to the
swap service, and one on a lost chunk is declined.

The table is a radix tree of [Metadata Arena](#metadata-arena) slots rooted in the region's node.
A directory node holds `DIR_FANOUT` (6) children: the slot indices that fit in the slot's largest
payload, so a directory node does not enlarge the slot. A leaf holds one chunk's entry. The tree is
indexed by the chunk's index in the region, its offset from the region's base in chunks, one
base-6 digit per level. Its height is fixed by the region's chunk count, as the fewest directory
levels that give every chunk a leaf: none for a region of one chunk, six for a region of 2^14
chunks (1 GiB), sixteen for one that fills a 57-bit address space's user half. A node exists only
on the path to a chunk that has an entry. The table therefore costs slots in proportion to the
chunks the process touched, at most one more than the height per chunk, not in proportion to the
VA it registered.

A fault reads the region's node and the chunk's path through the table, the height plus two slots,
whatever runs the process or the region holds. Recording a run takes a slot for its descriptor
and one for each node of the chunk's path that does not exist yet. memmgr secures those slots
before it selects the run, holds them through any page-table funding the map needs, and records
the run only once the map has succeeded: the descriptor goes onto the chunk's run list, its pages
into the mask, and any missing node of the path into the tree, all in one step. A declined fault
leaves the entry as it was.

The undo of a `REGISTER_REGION` frees a region's table with a walk that keeps its pending nodes on a
stack threaded through their own `next` links, which no table node uses otherwise. The walk needs no
memory and no recursion. `UNREGISTER_REGION` and `PROCESS_DIED` cut a table from the top instead, a
leaf at a time, `UNREGISTER_REGION` at most `REGION_SPAN_CHUNKS` (64) chunks a call and
`PROCESS_DIED` in bounded batches, freeing each directory node a cut empties (§ Reclamation). Each
takes a chunk back alike: it rewrites each run's descriptor into a run node in place, which joins
the free pool or the deferred list as any reclaimed frame does (see [Reclamation](#reclamation)),
returns each store run of a compressed chunk, writing or not, which no process ever mapped, to the
free pool, retires each run of a raw chunk, writing or not, as a resident chunk's runs, frees an
on-disk chunk's swap slot and disk node, cancels a writing chunk's write ([Disk tier](#disk-tier)),
and returns every directory and leaf node to the arena's free list.

---

## Client page-table funding

memmgr maps a demand-fault run ([Demand faults](#demand-faults)) into the faulting process's
address space, and the kernel takes the page tables that map needs from that address space's own
page-table growth pool
([docs/capability-model.md](../../../docs/capability-model.md) § Address-space and CSpace growth
budgets). The pool is shared by every mapping in the address space, the process's own and the
pager's. A process that funds the pool before it registers a region (ruststd's
`fund_aspace_pt_budget`) cannot reserve that funding for the region: any later mapping may draw it
first. So memmgr does not depend on it. When the map of a run fails with `OutOfMemory`, memmgr
funds the pool itself and maps the run again, at most four times for each leaf-table window of the
run, as it maps its own pages ([Metadata Arena](#metadata-arena)); a run lies in one window unless
it crosses a 2 MiB boundary:

1. It admits four pages against the process's budget node, or two when four would take the
   subtree of the node or of an ancestor over its max, or would take the growth floor. The demand
   run whose map needs the funding is charged only once it is recorded, so the donation is
   admitted against the max beside that run's pages. It then
   selects a contiguous run of the admitted size from the free pool, or of two when no four-page
   run is free. A donation can keep one page for the kernel's donation bookkeeping, so it never
   donates a single page. A fault in a committed region instead draws a two-page donation from the
   region's page-table reservation, which carries its charge, and admits nothing; once the
   reservation no longer holds one, its donation is admitted as above ([Commit](#commit)).
2. It records the run on the process's entry like a grant it did not map: no mapped VA and no
   region id, charged to the budget node. No `RELEASE_MEMORY_CAPS` or `UNREGISTER_REGION` can take
   it back.
3. It donates the run to the pool with `SYS_POOL_DONATE` on the delegated `AddressSpace`
   cap, and keeps its own cap to the run as the reclaim anchor. When the kernel
   refuses the donation, memmgr takes the record back and returns the run to the free pool.

The donated pages stay in the address space until it is destroyed, and `PROCESS_DIED` reclaims
them with the process's other frames. The address space's teardown releases the donation, so the
run is quiescent by then, or waits on the deferred list until it is (see
[Reclamation](#reclamation)). The pages move from a free run to the process's entry, so
`pool_total` is unchanged.

When the budget refuses the funding, because not even two pages fit under the max of the process's
node or of an ancestor beside the run being mapped, or the growth floor refuses it, and the run is
longer than one page, memmgr returns the run to the free pool and backs the fault again with a run
at least two pages shorter, down to one page, around the faulting page as before. So the funding a
fault needs never spends the room its faulting page would fit in. A one-page run whose funding the
budget refuses is declined with code 10, and one whose funding the floor refuses with code 9. A
fault whose map still fails, because the free pool cannot fund the pool or the map fails for another
reason, is declined with code 9 ([`ipc-interface.md`](ipc-interface.md) § Kernel-origin fault
message). A failed map can leave the first pages of the run mapped. memmgr unmaps the run's span,
keeping its page tables ([Commit](#commit)), before it returns the run to the free pool, so no page
of a pooled run stays mapped in the process. When that unmap fails, the run stays recorded on the
process's entry until `PROCESS_DIED`.

---

## Metadata Arena

All of memmgr's bookkeeping — free runs, deferred runs, process records and
their budget nodes and the nodes' reclaim states and counters, node handle states, their holder
links, owned links and limit registrations, per-process frame and region descriptors, grant links,
and the regions' chunk tables — is nodes drawn from a self-hosted arena rather than fixed `.bss`
arrays. memmgr is `no_std` and cannot bootstrap
a general heap against itself, but it *can* host fixed-size nodes in pages
carved from its own pool:

- Nodes are fixed-size `Slot`s (a tagged run, deferred run, budget, reclaim state, budget
  counters, process, process caps, record-tree node, node handle, owned link, holder link, limit
  registration,
  memory object, region, commitment, frame, grant link, chunk-directory, chunk, or free payload
  plus a `next` index)
  reached by a
  `u64` index, so the index never bounds the
  arena before the address space does.
- A free list threads the unused slots. Allocation pops the head; free pushes
  it back.
- Each receive thread holds a cache of at most `SLOT_CACHE_SLOTS` (12) free slots outside the
  reserve (`free_pool::SlotCache`), from which its demand faults take the slots of a run's record
  first, the run's frame descriptor and the missing nodes of its chunk's path ([Demand
  faults](#demand-faults)), and the free list after. A fault served under a shared hold of G takes
  the path's nodes from the cache alone, its frame descriptor being the run's own slot on the
  thread's run cache, and goes to an exclusive hold when the cache holds too few for its whole
  window. The cache is an
  array of slot indices in the thread's own state, so a draw from it finds its slot with no read or
  write of any other. A cached slot is off the free list and counts as allocated. In its turn's tail
  ([Receive loop](#receive-loop)), a thread whose cache holds fewer than `SLOT_CACHE_MARK` (6) slots
  refills it from the free list, and so does one whose turn handled a request other than a fault or
  a grant and whose cache holds fewer than `SLOT_CACHE_SLOTS` (12); that turn also keeps a grant's
  slots free beside the cache ([Per-CPU caches](#per-cpu-caches), Refill): at `NORMAL` the arena
  grows first when too few slots are free, and
  at any other level the cache takes only the slots already free, so the pages a growth takes stay
  with the pool. The mark is the most a stream's window takes from the cache, `WINDOW_MAX` /
  `DEMAND_CHUNK_PAGES` + `SLOT_CACHE_LEVELS` (2 + 4): a leaf for each chunk of the window, and,
  past a boundary of the chunk table, a directory for each level up to the boundary's, the chunk
  before sharing every node above. A window spans at most `DIR_FANOUT` chunks, so it crosses one
  boundary at most, and up to the fourth level in a region of up to `DIR_FANOUT`^5 chunks (486
  MiB); in a larger region one window in each `DIR_FANOUT`^5 chunks of a stream needs more and
  takes the exclusive hold. The bound is twice the mark, so a refill serves several faults. No
  cache is drained; together they hold at most 12 slots per receive thread.
- The last `ARENA_RETURN_RESERVE` (1) free slot is held back from every
  allocation except a last-resort return of a run to the pool (above), so
  every other allocation sees the arena as full while that slot is still free,
  and the arena grows first. A run such a return cannot file, the reserve spent,
  is counted stranded (`FreePool::stranded_pages`), which `QUERY_POOL_STATUS` reports
  ([ipc-interface.md](ipc-interface.md) § Label 6, `data[48]`).
- When no slot outside the reserve is free, memmgr pulls one frame from the pool
  (contiguous, one page), maps it at the next arena page in its own address
  space, and carves it into free slots. When the pool itself is empty (the
  first ingest, before it holds anything), the run being inserted funds the
  page (see [Free-Pool Data Structure](#free-pool-data-structure)), as a
  released superpage window's run does, with no selection
  ([Superpage windows](#superpage-windows), Demotion).

Arena pages lie in two zones of memmgr's address space. The low zone runs from
a per-boot drawn base (ASLR) up to the lowest bootstrap window
`shared/process-layout` draws, past the std heap and reservation-arena zones,
which memmgr, having no std runtime, does not use.
The high zone continues above the shared 2^38 layout ceiling and exists only where the boot's paging
mode has a wider user half (x86-64 4- or 5-level paging, Sv48, Sv57); under Sv39 the
kernel refuses the map and the arena ends with the low zone, which outlasts any
RAM such a machine holds. Growth stops when neither zone has a page left or RAM
is exhausted, surfaced as `QUOTA`.

Each page memmgr maps in its own `AddressSpace` (an arena or index page, a page of a window it
clears or copies through) can need new page-table pages there,
taken from the page-table pool init seeds at creation. When the kernel reports that pool
exhausted, memmgr funds it from its own free pool: it donates a contiguous run of
`ASPACE_TOPUP_PAGES` (4) frames, or two when no such run is free, to its own
`AddressSpace` with `SYS_POOL_DONATE`, deletes the frame's cap (the donation holds
its own reference), and retries the map. memmgr makes each map one leaf-table window at a time,
the 512 pages (2 MiB) one leaf page table maps under every paging mode, and funds each window at
most `PT_FUND_ROUNDS` (4) times. A window needs at most one new page table for each level below
the root, four under 5-level paging and Sv57, and a donation adds at least one, so a map of any
length maps while the pool can spare its page tables. The bound stays for the map a donation does
not cure: the kernel also refuses a map with `OutOfMemory` for a frame already named by 2^31 - 1
mappings, and without a bound memmgr would turn its free pool into page tables no map uses. The
window that fails ends its
map, which then unmaps every page it mapped, so a failed map costs at most four donations and
leaves none of its span mapped. Like arena pages, donated frames leave the free pool for good and
stay in `pool_total` as memmgr-owned metadata. A receive thread's chunk window ([Receive
threads](#receive-threads)) is funded so once, when its thread's slot is set up: memmgr maps a
chunk's pages there and unmaps them with a plain unmap, which keeps the page tables, so every later
map at the window finds its tables, funds nothing, and needs no G.

The arena only grows, and a page once carved is permanent memmgr-owned metadata. This preserves the
all-RAM-accounted identity: the page was counted in `pool_total` at ingest and is never returned,
exactly like an in-use bootstrap arena. Growth stops at the peak concurrent node count, plus the
slots the receive threads' caches hold — freed nodes return to the arena's own free list and are
reused — so spawn/grow/die churn leaks no pages. Refilling the free list can draw a pool frame and
map it from inside a fault handler; this is bounded (one frame, plus its page-table funding, plus at
most one deferred recheck per section of G and the top-ups of memmgr's `CSpace` between a pass's
batches ([CSpace headroom](#cspace-headroom)) when a selection fails; see
[Reclamation](#reclamation)), with no recursion into per-process accounting, and never breaks the
identity. For a fault in a committed region, the pages a growth takes are drawn from the region's
metadata bound ([Commit](#commit)). `QUERY_POOL_STATUS` reports the metadata's pages, the arena's,
the index's, the swap slot map's, the zero frames, the receive threads' runs and the pages retyped
into memmgr's own kernel objects, as `metadata_bytes` ([`ipc-interface.md`](ipc-interface.md) §
Label 6).

**Metadata charge.** The arena slots a process's requests keep are charged to a budget node
([Distribution policy](#distribution-policy)), so the max of a node and the growth floor bound the
arena its processes can make memmgr grow, as they bound the pages it lends them. Two kinds are
charged. A region's slots, its record's and, for a committed region or an attachment of a memory
object, its commitment's, are charged to the node of the process whose record holds the region,
from its registration until its removal. A sub-node's `SUB_NODE_SLOTS` (5), its node and its
counters, reclaim state, handle state and the state's link on its owner's list, are charged to the
node it was made under (`NODE_CREATE`, `CREATE_SUB_NODE`) until the sub-node itself is freed. A
node counts its slots and is charged a page for each 64 of them, rounded up
(`free_pool::budget::meta_pages`), inside its own usage and its subtree's. A request that takes
slots is admitted for the pages they add, with the rest of its charge, against the max of the node
and its ancestors and the growth floor, before any slot is taken; freeing the slots uncharges the
pages they no longer need. The pages hold no frame and move no page between the pool's accounts:
the arena keeps the slots' pages, and freed slots return to its free list for any later request.
So a node charged any metadata pays at least one page, and less than one page more than its slots
fill. Not charged: a process's own record and node, one for each process procmgr creates, and the
slots that come with a charged page (frame descriptors, grant and holder links, chunk-table nodes
and run descriptors, at most 18 for each page); each is bounded by what a charge already bounds
([docs/limits.md](../../../docs/limits.md) § memmgr). `QUERY_MEMORY_USAGE` and `NODE_QUERY_USAGE`
report the metadata pages of a node's own usage ([`ipc-interface.md`](ipc-interface.md) § Label
10, § Label 16).

---

## Concurrency

memmgr serves on one receive thread per CPU (§ Receive threads), and every thread reaches the same
bookkeeping: the ledger (the arena, the free pool, the deferred list, the process index and
every record), and the state beside it, the eviction and disk-tier state, the pressure level
and the draw room. All of it sits behind one ledger lock, G, a reader-writer spin lock that spins
without yielding (`free_pool::lock::SpinRwLock`): memmgr takes it shared for the common demand fault
and exclusively for everything else (below). A thread
takes G for its turn's work and releases it only around a send (a reply sent alone, and the receive
that ends the turn, § Receive loop), a demand fault's write and map of its run and the unmap that
takes a run back (§ Demand faults), a restore's fill and map of an evicted chunk's runs, for a
fault, a `MAKE_RESIDENT` or a `SWAP_RESTORE` (§ Eviction, States), a `SWAP_RESTORE`'s move to the
chunk's process's stripe and its open of the slot's bytes (§ Disk tier, Read-back), a grant's zero
(A grant's zero, below), a cache refill's split (§ Per-CPU caches), and a `PROCESS_DIED` call's
revokes of the grants its process took through a charge-only node handle (§ Reclamation); each
retake of G starts a
new section (§ Receive loop, Sections of G), and another thread's section can run between two of
them. G is never held across a receive, a reply, a wait, a sleep or a yield. A Notification send,
which never blocks, is made under G: a limit event, a pressure signal, the compression worker's
wake. Spinning is sound because no two receive threads share a CPU and no thread runs above
`MEMMGR_PRIORITY`, so G's holder is never preempted by a thread that waits for it.

G's exclusive side is a ticket lock, so exclusive takers are served in the order they arrived, and
a flag the taker it serves sets before it waits for the shared holds in flight to end. A shared
taker adds one to its own reader slot, a word alone on its cache line, and then reads the flag;
finding it set, it takes its mark back and waits for the flag to clear. Both sides write and then
read in sequentially consistent order, so either the shared taker sees the flag or the exclusive
taker sees the mark, and no shared hold overlaps an exclusive one; a test runs every interleaving
of the two protocols to check it. An exclusive take reads each installed slot, and a shared take
writes only its own. The slots are installed once, under an exclusive hold, so every exclusive
taker served after the install reads them, and a shared take before it panics. memmgr installs one
for each CPU, up to `READER_SLOTS` (128), before its first hold, and each receive thread marks its
own CPU's; on a machine of more CPUs threads share a slot, contending only on its line. An exclusive
take costs the ticket, the flag's two stores and a read of each installed slot; a shared take costs
a write of its own slot's line and a read of the flag. A thread that holds G in either mode takes it
again in neither.

Per-process exclusion is a stripe: one of `STRIPES` (256) ticket locks
(`free_pool::lock::Stripes`), picked by a mix of the key of the process a request acts for
(`stripe_key` in `src/main.rs`). That is the child a procmgr label names by its memmgr badge
in `data[0]` (`PROCESS_DIED`, `DELEGATE_ASPACE`, `MAKE_RESIDENT`, `MAKE_PRIVATE`,
`CAPTURE_CHUNKS`, `MARK_NO_LEND`, `QUERY_RESIDENCY`), and the caller's badge otherwise; a fault's
badge names the faulting process.
A thread takes its request's stripe before G and holds it until the request's reply is settled:
delivered, or its undo run (§ Receive loop, A reply not delivered). A grant drops it, with G, for
its zero, before the grant has any effect on a record, and takes it again after (A grant's zero,
below). A `PROCESS_DIED` call drops it, with G, for its revokes, once it has marked each grant it
revokes as being revoked, takes it again after, and looks the dying record up again: another
`PROCESS_DIED` call for the process may run meanwhile, revokes no marked grant, takes none
back, and answers `TEARDOWN_WAIT` (§ Reclamation). The order is stripe, then G; a
thread holds at most one stripe and takes none while it holds G. So no other request acting for
that process, a fault of another of its threads or procmgr's teardown of it, runs between a
request's effect and its undo; requests for other processes, eviction and the disk tier's labels
can, under G. A process's record and its regions are removed only by a request on its stripe
(`PROCESS_DIED`, `UNREGISTER_REGION`, the undo of a `REGISTER_REGION`), or, for a record whose
registration fails or whose reply is not delivered, before any message can name its badge. So the
record and region a request found stay that process's own while its stripe is held, across a
release of G: a demand fault that its shared section declines hands them to its exclusive hold,
which looks neither up again (§ Demand faults). A `SWAP_RESTORE` arrives on the swap service's
stripe and acts on another process's chunk: once it has resolved the chunk under G, it releases G,
drops the swap service's stripe, takes the chunk's process's, and holds that one until its reply is
settled (§ Disk tier, Read-back). A thread takes a stripe only at its turn's start, at that switch,
and after a grant's zero or a `PROCESS_DIED` call's revokes, each with G released and no stripe
held (`switch_stripe` drops the stripe held before it takes the next, `release_turn_for` before
the zero or the revokes), so the order holds by construction.

memmgr holds G shared for one path alone, the common demand fault (§ Demand faults), and exclusively
for everything else. A shared holder reads any ledger state and writes two kinds of it. The first is
atomics: each budget node's counters (its own and its subtree's charged pages and its subtree's
evictable resident pages), the free pool's cached pages, its reserved pages and the selectable pages
listed on a cache or reserved, and the pages of the frame records. The counters lie in a slot of
their own (`free_pool::BudgetCells`, `Node::Cells`) beside the node's, whose max, flags and links
stay plain, and are reached in place as atomics, never by a copy of the whole slot. The second is
slots no other thread reaches meanwhile: those of the holder's own slot cache and run cache, and the
region node, chunk table and run lists of the process whose stripe it holds, the region's isolation
score (§ Demand faults) included, and the record of each superpage window of that process, which
only its chunk table's entries name to a shared holder (§ Superpage windows). Every other write goes
through `&mut`, so the compiler rejects it from a shared holder, and the slot writes go through one
unsafe entry (`free_pool::Arena::owned`) whose contract names those slots. A shared fault's
admission is all or nothing: its charge raises each node of the chain by a compare-and-swap that
checks the node's max, and its run's pages leave the selectable pages by one that checks the growth
floor, one compare-and-swap of one counter whether the run was cached or is a reserved chunk's part
of a superpage window's run; a refusal of either takes back what was raised and sends the fault to
an exclusive hold. A node's max and the totals the floor reads change only under an exclusive hold,
so shared faults admitted at once never pass a max or the floor together. A host model runs every
interleaving of shared admissions with exclusive sections between them and catches a rollback that
skips a node and a check made apart from its write, a Kani proof shows that a reservation raises the
whole chain within each max or changes nothing, and a host test runs eight threads' shared faults
beside a thread whose exclusive sections move the maxes and drain the caches. A section's own state,
the chain its limit check reads and whether its deferred recheck has run, is the exclusive holder's
(`free_pool::SectionState`), kept in the ledger and written through `&mut` alone; a shared hold has
none.

The values memmgr reads outside a G section are set before the receive threads start and only read
after (its own address space cap, the bootstrap init handed it), or are atomics written only under
an exclusive hold of G (`pool_total`, the pressure level, the draw room open, a limit event
pending). The eviction and
disk-tier state is reached through `free_pool::lock::Claim`, which checks that one holder reaches
it at a time instead of making it so.

memmgr's compression worker, of [Eviction](#eviction), owns none of the bookkeeping: it reads the
pages a receive thread mapped for its job and writes the job's own buffer, and a job slot's state
word, written with release and read with acquire ordering, hands each slot between the worker and
the receive threads.

A fault holds G for its bookkeeping alone (§ Demand faults): the admission, the selection of its
window's runs, from the faulting thread's cache for a whole chunk (§ Per-CPU caches), and the runs'
records, in slots from the faulting thread's slot cache first (§ Metadata Arena), and charge in one
section, and the records' completion or undo in the next. The common demand fault holds G shared for
both (§ Demand faults), so the faults of different processes record their runs at once; any other
takes G exclusively. Each thread draws from and refills only its own slot cache, which no other
thread reaches. The run's zeroing or copy and its map into the client, the kernel calls that are
most of a fault's cost, run with G released, under the faulting process's stripe alone, the chunk
pinned against eviction. `MAKE_PRIVATE` and `FILL_REGION` write and map their runs under G. A
restore of an evicted chunk, for a fault, a `MAKE_RESIDENT` or a `SWAP_RESTORE`, holds G likewise (§
Eviction, States): for its admission, whose direct reclaim runs in the same section, the selection
of its runs and their record on the chunk, which is then restoring, and, after their fill and map
with G released, for its completion or its undo. The restoring state keeps eviction, a write-out and
a second restore off the chunk, and its process's stripe keeps that process's other requests off it.
A remap of an evicting or raw chunk, which maps the chunk's own runs back and fills nothing, holds G
whole. `QUERY_POOL_STATUS` reports the contended takes of G and of the stripes and the spins they
cost, and the restores and the time they held G, in `data[24]` to `data[29]`
([ipc-interface.md](ipc-interface.md) § Label 6), so a measurement shows what each lock costs. It
reports every exclusive hold of G by kind too, in `data[31]` to `data[38]`: a fault's holds until
its map, its hold after it, a cache refill's holds, and every other hold, and a fault's shared
holds, until its map and after it, in `data[39]` to `data[42]`, with the shared takes that waited
and their spins in `data[43]` and `data[44]`; each kind's count and the ticks of the holder's cycle
counter its holds lasted, so a measurement shows which sections of the fault path hold G and for how
long. Every hold is timed: the holder reads its CPU's cycle counter at the take and at the release
(`hold_ticks`), `rdtsc` between fences on x86-64 and `csrr cycle` on riscv64
(`shared/bench/src/arch/riscv64/mod.rs`). The riscv64 read is a plain CSR read the hart executes
with no trap: the kernel grants it to U-mode in `scounteren.CY` (`USER_COUNTERS`,
`core/kernel/src/arch/riscv64/interrupts.rs`), and the firmware grants it to S-mode in
`mcounteren.CY`, which the kernel's own read of `cycle` needs too (`read_cycle`,
`core/kernel/src/arch/riscv64/pmu.rs`). The two reads fall inside the hold, and at many CPUs G's
holds are the path's serial part: with the count they cost a hold about 12 instructions on riscv64
and about 22 on x86-64, read from the release build's code, where the sampled timing that preceded
it cost about 15 on every hold for its pick alone; in cycles, an estimate not measured on hardware,
a few on riscv64 and some 50 to 80 on x86-64, whose `rdtsc` between fences takes tens of cycles
each, against holds of thousands of cycles on the fault path. Timing every hold is the design
because it makes that cost the same on every hold: a sample, picked as holds are taken, would put a
timed hold in some measured windows and not in others, so a one-CPU benchmark's instruction count
would vary with which holds the pick fell on, and any pick that costs the same whether it times a
hold or not reads the counter on every hold anyway. The means are then exact rather than a sample's.
Only a holder that excludes every other counts an exclusive hold, and each receive thread counts its
shared holds in counters of its own reader slot, alone on their cache line, so the counts are
written by one holder at a time and add no write that concurrent holders would contend for.

**A grant's zero.** `REQUEST_MEMORY_CAPS` (`handle_request_memory_caps`) selects its runs under
G, admitted to the node it charges, and charges them to that node (`charge_in_flight`); then it
releases G and the requester's stripe, zeroes the runs with neither held (`zero_grant`,
`release_turn_for`), takes the stripe and G again, releases that charge, and only then records each
run on the requester's record as a frame descriptor with its region id (`push_grant`), which
charges it again, derives the requester's copy of its cap, and builds the reply. One reply grants
at most `GRANT_REPLY_PAGES`, 2^18 pages ([`ipc-interface.md`](ipc-interface.md) § Label 1), so the
zero lasts about a second at the 1 GiB/s of a slow memory system, under the run limit below; no
other memmgr thread waits on it, and only the end of its requester's teardown, should the
requester die meanwhile, waits for it (below). Four things keep a run that is not yet zero from
leaving memmgr, and keep the zero off every other request's path:

- While the zero runs, the runs are on no frame list and in no pool, and memmgr's caps are the only
  ones to them: no request reaches them, whichever stripe it holds, and the requester's other
  requests, its faults and procmgr's `PROCESS_DIED` for it run meanwhile and wait on no part of
  the zero; only the reply that ends the requester's teardown waits for the zero to end, and a call
  that finds the dying record holding nothing but such grants answers `TEARDOWN_WAIT`
  (§ Reclamation).
- The charge holds the room the grant was admitted to against every other admission, and keeps the
  node alive whatever teardown runs meanwhile: a budget node is freed only once nothing refers to
  it and nothing is charged to it. The runs count in the records' pages (`held_pages`) meanwhile,
  so the accounts `QUERY_POOL_STATUS` reports still sum to the pool's total (§ Eviction,
  Accounting). The grant is counted on the requester's record too, from the charge to its release
  (`RegionIds`), and a teardown frees no record while that count is above zero (§ Reclamation):
  a requester that dies during the zero keeps its record, its badge and its node until the grant's
  section, finding it dying, returns the runs to the pool, so the `PROCESS_DIED` reply that ends
  its teardown comes only once they are back.
- With the stripe and G taken again, the requester is looked up afresh, and the node handle it
  charges with `REQUEST_CHARGE_NODE`: when either has gone, or the arena has no slot left for the
  grant's descriptors, every run goes back to the pool, zero, and the request fails. A zero that
  fails part-way returns every run to the pool too, and the request fails with `QUOTA`.
- The requester holds no cap to a run until the reply moves its copies, which are derived only
  after every run is zero.

Two host tests cover it: `free_pool::lock`,
`a_grants_zero_holds_no_lock_its_requesters_others_wait_on`, runs the order against two requests
of the requester and its `PROCESS_DIED` on other threads, and checks that each runs during the zero
and sees the grant charged and on no record, and that the grant is not recorded once the requester
has died; `free_pool::ledger`,
`a_death_during_a_grants_zero_ends_its_teardown_only_once_the_runs_are_back`, kills the requester
while its grant's runs are out of the pool, and checks that the teardown keeps the record, its
badge and its charged node until the grant's end returns the runs, and only then ends.

**Run limit.** Every memmgr thread runs under a kernel run limit of `RUN_LIMIT_TICKS`, 5000 timer
ticks (5 s): the main receive thread from just before it serves, after the boot's ingest, and each
other receive thread and the compression worker from before their start (`set_run_limit`;
[core/kernel/docs/scheduler.md § Run Limit](../../../core/kernel/docs/scheduler.md#run-limit)). A
thread that runs that long without a blocking syscall or a yield takes a run-limit fault, which no
handler resolves, and its end is memmgr's death and system death
([docs/supervision.md § Core Set and System
Death](../../../docs/supervision.md#core-set-and-system-death)). Every turn ends in a receive, which
resets the count, and the worker's wait resets it too; a spin on G or on a stripe counts, so a
deadlock faults every spinner. The main thread's startup hold, the ingest and the boot records, is
the one hold of G no bound below covers, since the pool's size sets its length, and no thread under
the limit waits on it: the compression worker takes no G, and the other receive threads start only
once it has ended, each made in a section of its own, its runs' selection and maps and its creation
([Receive threads](#receive-threads)). A hold of G for a turn's bookkeeping lasts a few
milliseconds, and a grant's zero, which no other memmgr thread waits on, about a second at
`GRANT_REPLY_PAGES` ([docs/limits.md](../../../docs/limits.md#memmgr) § memmgr). Every other stretch
under G is held to a batch, a span or an index: a run joins the pool's ordered index in O(log P),
merged with its neighbours there; a teardown runs in batches of `TEARDOWN_STEPS`, and a region's
unmap and cut in spans of `REGION_SPAN_CHUNKS`; a grant is found by its region id in its record's
grant tree, in O(log g) of the caller's g grants; a size class's walk and a record's lists are
bounded or indexed; the revokes of a dead process's charge-only grants, whose length the lendees
choose, run under no lock, one kernel call a grant, with a yield after each call that ended its
revoke, and the first call that did not is the turn's last, so what counts is one call's
`MAX_REVOKE_EDITS` and, after the call cut short, the rest of the turn (§ Reclamation); a walk of a
budget chain (a charge, its admission and a fault's reservation, a resident count, a reclaim rate or
floor, a limit event, the free of a chain) visits at most `MAX_NODE_DEPTH` (256) nodes
(§ Distribution policy), reading at most 8 slots a node, so an eviction slice's 512 rate walks read
at most about 655 000 slots, about 7 ms at an assumed 10 ns a slot; a short selection's release of
superpage windows makes one pass over at most `RESERVING_WINDOWS_MAX` (256) windows, about 18 ms at
an estimated 2 µs a split (§ Superpage windows, Bound); a seal maps nothing, and an object's retire
unmaps nothing ([Memory objects](#memory-objects)).

---

## Per-CPU caches

Each receive thread keeps a cache of free runs of exactly `DEMAND_CHUNK_PAGES` pages, so a fault
that backs a whole chunk takes its run in one step under G, with no walk of the pool and no split
(§ Demand faults). A cache is a node of the metadata arena on the free pool's chain of caches
(`free_pool::CacheNode`), made when its thread starts to serve; its runs are run nodes in order of
physical base, in neither of the pool's structures. A thread that finds no slot for its cache serves
without one, and its faults take every run from the pool.

- **Free.** A cached run is owned, mapped nowhere and charged to no node. The pool's free pages
  count it, from the refill that takes it out of the pool to the fault that takes it or the drain
  that returns it, so the all-RAM-accounted identity reads the same whether a free page is cached
  or pooled. `QUERY_POOL_STATUS` reports the cached pages, a part of the free pages, in `data[23]`
  ([ipc-interface.md](ipc-interface.md) § Label 6). Every admission, every committed draw and the
  pressure level read the selectable pages instead (`FreePool::selectable_pages`): the runs in
  the pool and on a cache, which a failed selection drains. The run of a refill in flight is not
  among them, since no selection reaches it until the refill ends, so no charge is admitted against
  it.
- **Bound.** A cache holds at most the lesser of `CACHE_CHUNKS_MAX` (32) runs and
  `pool_total / (CACHE_POOL_SHARE * threads * DEMAND_CHUNK_PAGES)` runs, `CACHE_POOL_SHARE` being
  128 (`free_pool::cache_bound`), so all the caches together hold at most a 128th of the pool. A
  pool of fewer than 128 chunks for each receive thread caches nothing.
- **Grant.** A `REQUEST_MEMORY_CAPS` for one contiguous demand chunk takes the first run of its
  receiving thread's cache, as a fault does, once its charge is admitted, when that run starts at a
  64 KiB-aligned address, and otherwise selects from the pool (`select_admitted`), which carves the
  chunk aligned where the pool allows (§ Free-Pool Data Structure, Chunk alignment). A one-chunk
  grant from a cache filled by aligned refills then costs the same whatever layout the pool's
  history left: no selection, no split of a wider run, no arena slot taken for a remainder.
- **Refill.** After the pressure step of a turn that ends at `NORMAL` (§ Receive loop), a thread
  refills its cache when it holds fewer than half its bound, in a turn that served a fault or a
  grant or received nothing, or fewer than its bound, in a turn that handled any other request
  (`free_pool::CacheFill`). Faults and grants are memmgr's latency paths, and another request's turn
  holds the exclusive section for its request anyway, so refills are prepaid there: faults and
  one-chunk grants drawn from full caches take half the bound before one of them pays for a refill,
  its run's selection from the pool included, and a burst that draws no more pays for none. The same
  turns prepay the arena's growth for a grant: they leave `GRANT_RUN_SLOTS` and a holder link free
  beside the slot cache (`CacheFill::arena_headroom`), the slots a grant checks for before any run
  leaves the pool, so a grant that follows one grows no arena page. Faults with no other request
  between them still refill below half the bound, each refill as large as the cache's room, so their
  refills are as many as before. A turn that received nothing keeps the fault's mark, since a
  bounded wait's end, which follows host time, sets when it runs. The reply goes first, alone, and
  the level is read again past it, the refill made only at `NORMAL` still. Under G, one run of the
  cache's room leaves the pool, counted as cached, the room halved until a run covers it; with G
  released, the run is split into chunk runs; under G again, they are filed on the cache. The run
  comes from the thread's CPU's NUMA node first: each thread computes once, when it starts to serve,
  the order of the node classes it refills from (`free_pool::NodeOrder`), its CPU's node
  (`SystemInfoType::CpuNode`), then every other node by its distance from that one (`NodeDistance`,
  the firmware's SLIT), the lower index first among equals, then the none class. The room is halved
  down to one chunk in the thread's own node before any other is tried; each other class is tried in
  order only when its largest run holds a chunk, which one descent of its size tree reads, and then
  searched the same way. So a refill makes at most one descent of a size tree for each class and the
  halving search of one, and makes no kernel call to choose a node; on a machine of one node it is
  the halving search alone. The run is at most what leaves the level at `NORMAL`
  (`free_pool::normal_room`): of the free pages outside `promised`, the low threshold or one page
  above the growth floor, whichever is more, stays selectable, so a refill takes no page a committed
  region is promised and none of the growth floor. A run that covers the chunks from its first 64
  KiB-aligned physical address is preferred, when that room holds the pages below that address too:
  the refill then takes those pages with it, splits them off first and returns them to the pool, so
  every chunk run it caches starts at a 64 KiB-aligned address. A demand chunk of a 64 KiB-aligned
  region backed from the cache is then congruent with its run, and on RISC-V the kernel maps it as
  one Svnapot group
  ([core/kernel/docs/memory-internals.md](../../../core/kernel/docs/memory-internals.md) § NAPOT
  Contiguity (RISC-V)). A chunk backed from the pool, when the cache is empty, takes its run as
  `REQUIRE_CONTIGUOUS` selects it, 64 KiB-aligned as best fit carves a whole chunk, in the receiving
  thread's node order: on a pool of more than one node, the best fit among the runs of that thread's
  own node (the class `NodeOrder::home` names), one descent of its size tree, and with none there
  among those of each other node in the order the thread's refill takes them, rebuilt from the
  kernel's distances on that path alone (`free_pool::FreePool::select_near`), then the node-blind
  selection; on one node the selection is the node-blind one alone. Every pool selection a demand
  fault makes for its process's pages takes this path: the faulting chunk's span and each further
  chunk of its window, a write fault's private copy of an attachment page, and the runs of a fault's
  restore of a compressed chunk. What a refused split leaves whole goes back to the pool, and so
  does every run of a refill a drain overtook or that no arena slot took, each merging with its
  neighbours as it joins. The splits' slots are part of the `CSpace` mark (§ CSpace headroom).
- **Drain.** When the level leaves `NORMAL` (§ Memory pressure), and before any selection from the
  pool fails (§ Reclamation), every cache is returned to the pool, each run merging with its
  neighbours as it joins, so a grant, a fault or memmgr's own growth never goes without a run
  because a cache holds it, and none is admitted against the run of a refill in flight (Free,
  above).

A fault is backed from the cache, or the node, of the thread that receives it. The fault message
carries no CPU; the kernel gives a call to the receiver its own CPU holds when that CPU queues no
other thread, else to the longest-waiting queued receiver, else to one another CPU holds, those of
the caller's NUMA node first
([core/kernel/docs/ipc-internals.md](../../../core/kernel/docs/ipc-internals.md) § Wait Queues). So
a fault goes to a receive thread of the faulting CPU's node whenever one is parked there: its own
CPU's, or, while that one is busy, another thread of the node. Its frame is then local when that
node has the memory: a run of the thread's cache, which a refill fills from the node while it holds
a chunk-sized run, or a run of the node covering the request, but for a fault on a reserved chunk of
a superpage window, which is backed from the window's node (below). Otherwise the frame comes from
the next node in the thread's order, and, when no node has a covering run, from the largest free run
of any node. A fault taken by a queued receive thread (one whose CPU's table had no slot left for
memmgr's endpoint), or that finds no thread parked on its node, every one of them busy, goes to a
thread of any node, and is backed in that thread's order. The reply that resumes the faulter wakes
it as a call's reply wakes its caller, sent with that thread's next receive or, in a turn that has
work past the request, alone first ([Receive loop](#receive-loop)): a fair faulter, which memmgr's
receive threads outrank, is passed onto that thread's CPU unless its turn ran out, and a real-time
one they outrank is placed there only by a reply that goes with a receive that parks, when that CPU
queues no other thread or the RT rule, which then ranks the CPU by its queued threads alone, picks
it; a reply sent alone, or with a receive that does not park, places it on another CPU
([core/kernel/docs/scheduling-internals.md](../../../core/kernel/docs/scheduling-internals.md) §
Target CPU selection). An unpinned faulter placed there runs on the node of the thread that received
its fault. Its page lies on that node when that thread backs it from its own node, and can lie on
another node otherwise: when the thread backs it from another node (a reserved chunk of a window
opened from another node, backed from the window's node, below; a run its cache took from another
node when a refill found no chunk-sized run on the thread's own node; a fault its node has no
covering run for, backed from the next node in the thread's order or from the largest free run of
any node), and when the fault maps runs or frames backed before (an evicting or raw chunk's runs, an
attachment's origin). A fault on a chunk on disk is resumed by the swap service after its read-back
([Disk tier](#disk-tier), Read-back), whose reply places the faulter as any reply places its caller,
by that service's thread's CPU rather than memmgr's. A faulter with hard affinity returns to its own
CPU, and any other faulter the reply does not place on the receiving thread's CPU runs where the
scheduler's other rules place it. In each of these cases the faulter can run on a node other than
its page's: a limit of this design, which puts no CPU in the fault message.

A thread's *window class* is the node class its superpage windows take their runs from ([Superpage
windows](#superpage-windows)): its own node's class when a run of that node has entered the pool,
else the first node class in its order that has had one, the nearest node with memory
(`free_pool::FreePool::window_class`). The none class is never a window class: its runs are no
node's memory, and the RAM the kernel gives memmgr lies in one node. A window is taken from the
window class of the thread that receives the fault opening it, so a window never puts its 32 chunks
on a node farther than the one that thread's refill would use. A later fault on a reserved chunk of
the window takes its part whatever node its receiving thread is on, so the window lies whole on the
node it was opened from, as one large page would. The receiving thread's node stands for the
faulting thread's only while that thread stays on one node: the reply to a fault received on another
node can move an unpinned thread there, and the scheduler places its other wakes, and pulls it, by
load first, its node deciding only between CPUs it ranks alike
([core/kernel/docs/scheduler.md](../../../core/kernel/docs/scheduler.md) § NUMA Awareness): a window
released on such a fault would keep its filled chunks where they are and lose its large leaf, for no
locality the thread keeps. On a machine of one node every thread's window class is class 0.

Each thread pops from and refills only its own cache; any thread drains them all. Every step is
made under an exclusive hold of G but a refill's split, which runs with G released on a run no other
thread reaches, and a shared fault's pop, made under a shared hold, which takes its run's pages out
of the selectable pages by one compare-and-swap that checks the growth floor
([Concurrency](#concurrency)); no refill, drain or selection runs while a shared hold stands.

---

## Superpage windows

The kernel maps a 2 MiB-aligned window of a user address space as one large leaf when its 512 pages
are one translation: their frames contiguous from a 2 MiB-aligned frame, and their rights and memory
type alike ([core/kernel/docs/memory-internals.md](../../../core/kernel/docs/memory-internals.md) §
Large Leaves). memmgr backs a demand region's chunks each from a run of its own, so a window is one
translation only when its 32 chunks' runs happen to lie in order on one aligned stretch of RAM. A
superpage window makes that the rule for a window a process fills while memory is plentiful.

**Reservation.** A fault on a whole chunk of an uncommitted region with no attachment, at `NORMAL`,
whose window (`SUPERPAGE_BYTES`, 2 MiB, at a multiple of it) lies whole in the region with no chunk
of it backed or holding any entry, opens the window (`reserve_superpage`). The region's base lies on
a chunk boundary (`chunks_tile_windows`), so each of its windows is 32 whole chunks of its own: std
places every demand region so, and a region `REGISTER_REGION` registers at another page-aligned base
has chunks that straddle its windows, so no window of it opens or is re-promoted. memmgr takes one
free run off the pool that holds a 2 MiB-aligned stretch of 512 pages, from the faulting thread's
window class alone ([Per-CPU caches](#per-cpu-caches)), so the window's 32 chunks lie on the node
that thread's other chunks come from: the run the pool's search finds for 512 pages when it holds an
aligned stretch, else the one it finds for 1023 pages, which holds one wherever it starts, at most
two descents (`FreePool::take_superpage`); the pages before the stretch and after it stay in the
pool. The stretch is the window's run `W`, kept whole under its one cap (`Ledger::reserve_window`):
the faulting chunk is backed by its part of `W`, a frame record on `W`'s cap at the chunk's offset
in it (`FrameDesc::window`), which memmgr zeroes, fills and maps by that offset; every other chunk
of the window becomes `Reserved` on the window's record (`Node::Reserve`), in one walk of the chunk
table, and the record's mask holds the window's chunks still reserved. The record lives as long as
`W`: it names `W`'s cap, base and span, the chunks reserved, and the count of chunks a frame record
holds on `W`, each such frame record naming the record (`FrameDesc::window`), and it is on the
pool's chain of windows while a chunk is reserved. A later fault on a reserved chunk takes the
chunk's part of `W`, whatever node the thread that receives it is on
(`Ledger::take_reserved_chunk`): the chunk leaves the mask and is backed with its part through the
same record path as a run popped from a cache. Neither the open nor a take splits `W`, so a window
its process fills whole at `NORMAL` is backed by one aligned run under one cap, and the map of its
last chunk makes it one large leaf.

The window opens under the fault's exclusive hold of G: the shared path sends a fault that would
open one to an exclusive hold, read first from the chunks its fault window read, so a fault in a
window its process has begun to fill walks no table for it (`Ledger::window_opens`). A fault on a
reserved chunk takes its part under the shared hold, at `NORMAL`, its admission the cached run's and
its frame record from the thread's slot cache (`Ledger::take_reserved_shared`;
[Concurrency](#concurrency)), the take of the window's last reserved chunk included: that take
leaves the record, which then reserves no chunk, chained for the next exclusive holder to unchain at
the end of its turn (`FreePool::prune_filled`), since only an exclusive holder walks or writes the
pool's chain of windows. A stream's further chunk that is reserved is taken so too, under either
hold, and one in the next window, when that window would open, sends the fault to an exclusive hold,
which opens the window from that chunk ([Demand faults](#demand-faults)), so a stream opens each
window it crosses. Three faults on a window take the exclusive hold: the one that opens it, one
whose stream reaches into it while it would open, and one on part of a reserved chunk or below
`NORMAL`, which releases it (below). An exclusive fault learns whether its chunk is reserved from
the chunk's entry it read for its span in the same hold (`Ledger::reserved_as_read`). A retry after
an undo, which released G in between, reads the entry again, and only in a region that has opened a
window: a region is marked when its first window opens (`RegionNode::windowed`), and the mark stays
for the region's life (`Ledger::reserved_at`). When the thread's window class holds no aligned
stretch, the chain of windows is at its bound with none it can release (Bound, below), or the arena
cannot hold the window's records or holds its record in a slot past the 32 bits a frame record names
it in, the fault is backed as any other and the window stays as it was.

**Accounting.** A reserved chunk's part of `W` is free: mapped nowhere, charged to no budget node,
its pages counted in the pool's free pages (`QUERY_POOL_STATUS` `data[3]`) and, as `data[45]`, in
its reserved pages, and reachable by every selection, since a selection that comes up short releases
reservations before it fails (below). The admissions and the pressure level read it as free, as they
read a cached run, so a reservation moves no identity of [`ipc-interface.md`](ipc-interface.md) §
Label 6. `data[46]` counts the windows reserved, and `data[47]` the windows filled: the take of a
window's last reserved chunk counts it when every chunk of the window is held on `W`, with one
atomic add under either hold (`FreePool::count_window_filled`), so every chunk of such a window was
backed from its one run.

**Demotion.** A chunk's part leaves `W` only through its window's demotion
(`Ledger::demote_window`), which a path makes before a chunk's run goes anywhere but back to the
window: an eviction (`evict::begin`), a fault's undo whose unmap failed, and every release of a
window (below). It cuts `W` from the top with `SYS_MEMORY_SPLIT` at the edges of each chunk a frame
record holds on it: each such chunk's record moves to the cap of its own part, at offset 0, and each
run of reserved chunks between them goes to the pool as one free run, their entries unbacked; once
no chunk below is held, what is left of `W` goes back whole, with no split, the parts of chunks no
owner holds with it, and the record is closed. A window with no chunk held goes back whole, with no
split. A run of reserved chunks is filed with no selection, since a release can run inside a
selection's pass: in a free slot, or, with none free outside the arena's reserve, in a slot of an
arena page carved from the run's own first page, mapped once with no page-table funding
(`WindowCuts::map_arena_page`), and when that carve fails, through the reserve
(`Ledger::file_last`). With the reserve spent too, a run that merges with no neighbour stays owned,
counted in the pool's total and out of circulation, and its pages are counted stranded
(`FreePool::stranded_pages`), which `QUERY_POOL_STATUS` reports as `data[48]`, a part of the
pages in no account ([ipc-interface.md](ipc-interface.md) § Label 6). It stays 0 while every run
is filed, and svctest requires it 0 whenever a phase settles memory and at the end of its run.
The kernel counts a Memory object's mappings per frame
([core/kernel/docs/syscalls.md](../../../core/kernel/docs/syscalls.md) § `SYS_CAP_INFO`,
`CAP_INFO_MEMORY_MAPPINGS`), so a part split off a mapped `W` keeps the mappings of its frames, and
a live window demotes. A demotion is refused, changing nothing, while a chunk held on `W` other than
the departing one is pinned, a fault's fill or map of it in flight on `W`'s cap, or while a fault
holds the part of `W` of a chunk it has taken and not yet recorded on the chunk, which the record
counts held and the chunk table does not show: an eviction then passes over the chunk, which stays
resident, and a release passes over the window. A split the kernel refuses stops the demotion there:
the chunks below it stay on `W`, which the record keeps (`ReserveNode::span`), off the chain while
none of them is reserved. A fault that backed a chunk from its window and mapped nothing gives the
chunk back to its window, reserved again on its record (`Ledger::return_window_chunk`); a chunk
whose entry no longer allows that, a page of it backed meanwhile, leaves its part on `W` to no
owner, and `W` goes back whole once nothing else holds a part of it. So the chunk's part never
leaves `W`.

**Release.** Every path but the chunk's own fault on the whole chunk releases a window before it
acts on a reserved chunk of it: a partial fault and `FILL_REGION` release the chunk's window
(`Ledger::release_reserved_chunk`), a demotion as above. A selection that comes up short makes one
pass over the chain of windows, releasing `RELEASE_WINDOWS` (8) windows at a time, the oldest first,
and selecting again after each batch, until it is met, no chunk is reserved, or every window on the
chain has been looked at (`Ledger::select_releasing`), with a top-up of memmgr's `CSpace` before
each batch when it is short (§ CSpace headroom), after it drains the caches and before it rechecks
the deferred runs ([Reclamation](#reclamation)), so no reservation fails an allocation, a refill or
an admission the pool could meet with it released. The window records are chained oldest first, so a
release reaches the window whose reservations stood longest, the one its process touches least. A
window whose release stops with a chunk still reserved, a chunk on its run pinned or a split
refused, moves to the end of the chain and the pass goes on, each window on the chain looked at once
at most, so one such window never keeps the others' reservations.

**Bound.** At most `RESERVING_WINDOWS_MAX` (256) windows hold a reserved chunk at once, the length
of the chain. A fault that would open one more first releases the oldest window it can, as a
selection's pass does, each window on the chain looked at once at most (`Ledger::window_room`), and
opens none when none can be released; a chunk given back to a window off the chain while the chain
is full is not reserved again, its part going to no owner as above. The bound comes from a hold
budget: a short selection's pass, which may release every window on the chain, runs under one
exclusive hold of G, held to about 20 ms ([Concurrency](#concurrency), Run limit). A window's
release costs at most 31 `SYS_MEMORY_SPLIT` calls, 32 chunk lookups and 16 pool inserts, for a
window whose held and reserved chunks alternate, counts a host test checks. The splits' kernel calls
dominate: at an estimated 2 µs a split, a release costs about 70 µs and a pass over 256 windows
about 18 ms. The 2 µs is an estimate, not a measurement; measuring it takes a timed boot that
releases windows of alternating chunks under the host's exclusive timing grant. The prune of filled
records (`FreePool::prune_filled`) walks the same chain. The bound has a cost: while more than 256
windows are being filled at once, each newer one that opens releases the oldest, whose held chunks
stay but which no longer becomes one large leaf. 256 windows reserve at most 496 MiB. It also ends
the reservations of a window its thread never touches again at `NORMAL`: such a window's reserved
chunks stay free and selectable, and are released by a short selection, by an open with the chain
full once it is the oldest window on it, or by the turns below `NORMAL`.

**Retirement.** A discard, and a cut of `UNREGISTER_REGION` or of the process's teardown, first
demote each window that straddles an end of its range (`Ledger::release_window_across`), so the walk
of the chunk table that follows retires whole windows alone. The walk hands each chunk of a window
it reaches, held on `W` or reserved, to the window's retirement (`WindowRetire`), the held chunks'
charge released as any retired run's is, and once nothing holds a part of `W`, it goes back to the
pool whole, with no split, in the slot of the window's record: deferred, charged to no node, while a
page of it is still mapped, as any retired run is. A teardown's cut stops at the bottom of a window,
never inside one. No fault of the process runs beside its discard, cut or teardown, which hold its
stripe, so the demotion at an end is refused only by a split the kernel refuses; the walk then hands
part of a window, the parts of the chunks handed stay on `W`, out of circulation and counted in
`pool_total`, the record naming the chunks still held or reserved, until `W` goes back with its last
holder, at the window's retirement or its next demotion.

**Pressure.** Below `NORMAL` memmgr opens no window and completes none: a fault on a reserved chunk
releases its window and is backed as any other, so no window is made one large leaf while memory is
short, and each receive thread's turn releases the reservations of `RELEASE_WINDOWS` windows, the
oldest first, until none is left ([Memory pressure](#memory-pressure)). The clock's harvests pass
`HARVEST_SPLIT` ([Eviction](#eviction)): a large leaf whose accessed bit is set becomes 512 leaves,
its reported pages' bits cleared, so the next sweep reads each page's own bit, and the cold chunks
of a window one of whose pages stays hot age and are evicted as any other's. Without the split, the
one accessed bit of a large leaf would keep every chunk of its window warm.

**Re-promotion.** A window the clock split stays 512 leaves until memmgr protects it again. Once no
slice of the clock has run for `REPROMOTE_HOLD_US` (1 s), the level at `NORMAL` throughout, a pass
walks every process's regions in record order, a slice of `REPROMOTE_SLICE_STEPS` steps per turn at
most every `SWEEP_INTERVAL_US` (`evict::repromote`), and finds each window whose 32 chunks are
resident with every page backed, by runs whose frames lie at one offset from their addresses that is
a multiple of 2 MiB (`Ledger::promotable_windows`). It protects each, `REPROMOTE_SLICE_WINDOWS` (4)
a slice at most, under G, to its region's protection with `SYS_MEM_PROTECT`, which leaves every
page's rights as they are and makes the window one large leaf again; a window that is one already
stays one, its accessed bit set. memmgr maps every page of a demand region with the region's
protection, the restore of an evicted chunk included, so the protect changes no page's rights. A
chunk evicted and restored meanwhile lies on a run of its own, so its window is not found. A slice
of the clock starts the pass again from the first record. The pass runs in the turns of requests and
faults, so a memmgr that receives none re-promotes nothing until it does.

---

## Receive threads

memmgr cannot use the worker-pool receive helper
([shared/recv-pool/README.md](../../../shared/recv-pool/README.md)), which spawns `std` threads:
memmgr is `no_std`. It creates its receive threads with the raw thread syscalls and keeps the rules
of [IPC Design](../../../docs/ipc-design.md) § Multi-threaded servers in its own code. The main
thread, which init creates, is CPU 0's receive thread, hard-affine to CPU 0
(`SYS_THREAD_SET_AFFINITY`). Once its startup is done, it starts one more for each other CPU the
kernel reports (`SystemInfoType::CpuCount`), each in that CPU's slot of the receive-thread zone
(`THREAD_ZONE_VA`, a 128 KiB slot per CPU up to `MAX_CPUS`). It makes each thread under G, in a
section of its own, and starts it with G released, so the hold of its startup, the ingest and the
boot records, ends before any other receive thread runs, and a started thread finds G held by the
main thread only for the making of one more ([Concurrency](#concurrency), Run limit). Each thread
has:

- a thread retyped from a pool run at `MEMMGR_PRIORITY` under memmgr's `SchedControl` cap, and
  hard-affine to its CPU;
- a 48 KiB stack and an IPC buffer page, mapped from one pool run, between unmapped guard pages,
  the page given to the thread at its creation;
- a 64 KiB chunk buffer, mapped from one pool run after a guard page, where the thread puts a
  chunk's pages together before the kernel writes them out (a restore's, a capture's; [Frame
  contents](#frame-contents)), and where a `SWAP_RESTORE` opens a slot's bytes first
  ([Disk tier](#disk-tier), Read-back);
- a 64 KiB chunk window and a guard page in the CPU's slot of the chunk-window zone
  (`CHUNK_WINDOW_ZONE_VA`), where the thread alone maps, read-only, what it reads a chunk from: a
  compressed chunk's store runs, a raw chunk's runs, or the swap service's buffer holding a slot's
  bytes. Its page tables are made when the slot is set up ([Metadata Arena](#metadata-arena)), so a
  map there runs with G released, and every receive thread fills its own restore at once.

The buffer and the window are reached only through the thread's answer to its turn. The main
thread's slot holds its chunk buffer alone, mapped at startup, beside its chunk window, prepared
then; memmgr does not serve without them, as without its boot records. The runs leave the pool for
good and stay in `pool_total` as memmgr's metadata, as the compression worker's run does. A CPU
whose thread cannot be created, mapped or placed (the kernel refuses an index past its CPUs) gets
none: memmgr serves on the threads it has, since every thread receives on the one endpoint.

No receive thread has a fault handler. A fault of any receive thread ends memmgr's address space,
which the kernel ends at the first terminal end of any of its threads, and so does a panic of any,
since memmgr's panic handler exits the address space (`SYS_ASPACE_EXIT`) and not the thread alone:
either is memmgr's death, a core death that powers the system off
([docs/supervision.md](../../../docs/supervision.md) § Core Set and System Death). A receive thread
that ended alone would leave G held for good, with every other receive thread spinning on it.

Every receive thread runs at `MEMMGR_PRIORITY`, above every client, with no priority inheritance
([core/kernel/docs/scheduler.md](../../../core/kernel/docs/scheduler.md) § Priority Inversion
Mitigation): procmgr narrows every child's band to at most `PROCMGR_PRIORITY`, so after init's reap
no other thread runs at that level.

---

## Receive loop

Each receive thread serves with `SYS_IPC_REPLY_RECV`: a handler leaves its reply in the thread's
`ipc::serve::Reply` slot, built with `Reply::pooled`, and does not send it, and the reply goes out
with the thread's next receive, so the receive that follows a reply is the one the kernel's
prediction of a serving receiver reads, and a fair or lower-RT caller that is not pinned can be
placed on that thread's CPU (core/kernel/docs/scheduler.md § Thread Assignment). A turn runs from
one receive's return to the next receive, in this order:

1. **The request.** The thread takes the request's stripe, then G (§ Concurrency). The handler
   applies the request and sets the reply, or a request that took no effect sets its refusal. A
   demand fault takes G shared first (§ Demand faults); when that serves it, the turn runs steps 2
   to 6 only when a check read under its shared hold finds work (those below, with any slot cache
   below its mark, any level off `NORMAL` and a running pressure pass counted as work), its reply
   then sent alone first and G taken exclusively for them, and otherwise goes to step 7 holding no
   G. A grant releases G and its stripe for its zero (§ Concurrency, A grant's zero), a fault
   releases G for its run's write and map (§ Demand faults), a restore of an evicted chunk, for a
   fault, a `MAKE_RESIDENT` or a `SWAP_RESTORE`, for its runs' fill and map (§ Eviction, States),
   and a `SWAP_RESTORE` for its move to the chunk's process's stripe and its open of the slot's
   bytes (§ Disk tier, Read-back), and a `PROCESS_DIED` releases G and its stripe for its revokes
   (§ Reclamation).
2. **Retire.** The memory object the request queued, one at most, retires whole before the reply,
   with G held from the request's handling on: its frames retire (§ Memory objects, Release), at
   most `SEAL_OBJECT_MAX_GRANTS` (63) of them, so no later request finds them charged. An object a
   reply's undo queues retires the same
   way right after the undo, at whichever step sent the reply. Then, after the reply, one batch of
   at most `TEARDOWN_STEPS` (64) holders of node handle states dropped with holders are each sent
   their donation-end Notification and their link freed (§ Distribution policy, Charged grants).
   What is left waits for the next turn.
3. **Eviction.** The compression jobs the worker marked done are drained, and a slice of the clock
   runs when one is due (§ Eviction).
4. **Pressure signal.** The level and the draw room are recomputed, a change starts the pass that
   signals every registrant, and a slice of a running pass is sent (§ Memory pressure); a level
   below `NORMAL` drains the caches (§ Per-CPU caches).
5. **Cache refill** (§ Per-CPU caches).
6. **Slot refill** (§ Metadata Arena).
7. **The receive.** A reply with an undo, or one that names a cap it does not move (below), is sent
   alone and settled first; the limit events of the section are sent (below), G and then the stripe
   are released; after a turn that held G exclusively the headroom is read and, when it is short,
   the reply sent alone and memmgr's `CSpace` topped up under G (§ CSpace headroom); and the
   receive sends the reply still set. The main thread's receive waits a bounded time while the clock
   runs or a job is in flight (§ Eviction), so completions drain and the clock runs with no message
   arriving, and any thread's while its own turn left the retire step work or a pressure pass
   running (§ Memory pressure), so retirement and the pass go on; every other receive waits without
   bound.

A turn that received no message (the bounded wait ended, or the receive failed) runs steps 2 to 7,
and one whose receive failed skips steps 2 and 3, so that the top-up before the retry is what
refills a spent receive reserve (§ Reclamation). Every thread runs the steps after the request, so
a job the worker finishes is drained by whichever thread next holds G.

**Sections of G.** A hold of G is a section; a thread's turn is one section, or several when it
releases G in the middle of it: to send a reply alone, for a grant's zero (§ Concurrency, A grant's
zero), with its stripe, for a demand fault's write, map or unmap of its run (§ Demand faults), for
a restore's fill and map of an evicted chunk's runs (§ Eviction, States), for a `SWAP_RESTORE`'s
move to the chunk's process's stripe and its open of the slot's bytes (§ Disk tier, Read-back), or
for a cache refill's split (§ Per-CPU caches), or, with its stripe, for a `PROCESS_DIED` call's
revokes (§ Reclamation). The limit event of
each node a section's charges marked is sent at the end of that section, before G is released (§
Distribution policy), so a charge's event goes out before another thread's section can run. A
shared hold is no section: a fault served under one sends its chain's limit events under it. A
failed selection rechecks the deferred list at most once per section (§ Reclamation).

**Work in front of a reply.** Each of steps 2 to 6 first checks whether it has work to do, and a
step that has sends the reply alone (`SYS_IPC_REPLY`) before doing it, with G released for the send
and taken again after it, so no RT caller waits for a holder's donation-end send, a drain, a clock
slice, a donation or a pressure slice. The one exception is step 2's retirement of the object the
request queued, bounded by its runs, which goes before the reply so that its frames are back when
the caller hears it. A fair caller is passed onto this thread's CPU
([scheduler.md](../../../core/kernel/docs/scheduler.md) § Thread Assignment): it runs when the
thread parks, or sooner on an idle CPU that this CPU's tick pushes it to, within the idle push's
bound (§ Load Balancing of the same document), which a reply sent after the work would not let it
do. The send makes no receive: a receive that does not wait would find a call only when every other
thread is busy, and
would bind it to this thread for as long as the step's work lasts, when the next free thread would
have taken it from the queue (IPC Design § Multi-threaded servers). The checks are: a dropped handle
state with a holder left to tell, or an object queued for retirement; a job slot marked done, or a
clock slice due (the clock runs and `SWEEP_INTERVAL_US` has passed since the last ended); a change
of the level or an opening of the draw room, or a pressure pass still running; a cache below its
refill mark at `NORMAL` (§ Per-CPU caches, Refill); a slot cache below its refill mark at `NORMAL`
(§ Metadata Arena: `SLOT_CACHE_MARK` after a fault, a grant or no request, `SLOT_CACHE_SLOTS` after
any other request) with too few free arena slots to fill it, or, after any other request, too few
free beside the slot cache for a grant's slots (`CacheFill::arena_headroom`), whose work is the
arena's growth; the headroom
or the growth budget low enough to call for a top-up.
A reply that rides the receive therefore waits behind the request's own handling and, past it, only
these checks (an atomic
load per job slot, a clock read while the clock runs, after an exclusive hold the three `cap_info`
reads of the headroom, and the pressure computation), a slot refill from slots already free (at most
`SLOT_CACHE_SLOTS` slot writes), and the section's limit sends, one Notification send per node of
the charged chain that is at its limit or refused the charge, which never block. A turn that sent
its reply before its work ends in a plain receive, so after it the kernel predicts no serving
receiver for the next caller; such turns are those that do memmgr's background work.

**A reply not delivered.** The kernel wakes a caller that is gone, or whose `CSpace` cannot take a
reply's caps, with a transfer failure instead of the reply, and moves none of the reply's caps. Each
request whose effect would stay charged, or stranded in memmgr's `CSpace`, when its caller does not
learn of it leaves beside its reply the undo of that effect, which runs as soon as the send that
carried the reply returns, under G again: a grant's frames and runs and inner derivations
(`REQUEST_MEMORY_CAPS`), a registration and its caps (`REGISTER_PROCESS`), a committed region
(`REGISTER_REGION`), a region's growth (`EXTEND_REGION`), an attachment and the zero frame it took
(`ATTACH_OBJECT`), a node handle (`NODE_CREATE`, `CREATE_SUB_NODE`), and a sealed object and its
handle (`SEAL_OBJECT`). A reply with an undo is therefore never left to ride the receive: it is sent
alone and settled before the thread releases G and its stripe. A reply whose caps memmgr keeps no
use for, a charge-only handle (`NODE_CHARGE_HANDLE`) or the buffer a disk-tier request hands back
(`SWAP_TAKE`, `SWAP_RESTORE`), deletes them when it is not delivered. Nothing faults in, maps or
names what the undo takes back first: the thread holds the stripe of the process the request acted
for from before the effect until the undo, so none of that process's requests runs in between; a
registration and a sealed object are named only by the reply that carries them; a node handle is
named also by its owner's list, and `NODE_CREATE` on a handle another process owns holds the
caller's stripe and not the owner's, so the owner's teardown can drop the handle's state first and
its slot can hold another by then: the undo drops the state only while it still carries the key the
request minted; and the other threads' sections that run while G is released for the send (eviction,
retirement, other processes' requests, the disk tier's labels) take back or map no run of a grant
before it is delivered, and reach no VA of a region its process cannot fault on. They can add to the
process's frame list: an eviction that maps a chunk back can push a page-table donation there
(§ Client page-table funding). So the undo takes each run of a grant off the list by the region id
it was recorded under, wherever it lies by then (`Ledger::withdraw_grant`), and returns to the pool
only the runs it took off. They can count the effect: a limit
event sent in that span can count a charge that the undo then takes back, at worst one signal more
than the ledger then shows. The pressure step, whose pass reaches every registrant, reads the
level and the draw room again after a send it made, so it signals the ledger past the undo.

**A reply that names a kept cap.** A fault redirect to the swap service (§ Disk tier), or to the
hold ([ipc-interface.md](ipc-interface.md) § Label 41), names the registered endpoint, which the
kernel resolves without moving it. Another thread's `SWAP_REGISTER`, `HOLD_REGISTER` or
`PROCESS_DIED` can replace or drop that endpoint and delete its slot while G is released for the
send, so the redirect names a copy memmgr derives for that reply alone, and the reply, sent alone,
deletes the copy once it is settled. A redirect to the swap service for which memmgr's `CSpace` has
no slot is declined with code 12, detail 3, and one to the hold is forwarded
([ipc-interface.md](ipc-interface.md#kernel-origin-fault-message-fault_label)
§ Kernel-origin fault message).

---

## CSpace headroom

memmgr's own `CSpace` takes a slot for every frame split and inner derivation a grant makes, and
each split's tail body a 128-byte chunk of its body arena, which takes whole pages from the same
growth budget (core/kernel/docs/capability-internals.md § Body Arena), so a burst of requests draws
both fast. A `CSpace` keeps its last `CSPACE_IPC_RECV_RESERVE` free
slots for IPC capability transfer, so general allocations fail before receives do
([docs/capability-model.md](../../../docs/capability-model.md) § Address-space and CSpace growth
budgets). memmgr cannot request memory from anyone else, so it funds its own slot-page pool:

- After a turn that held G exclusively, with G released and before its receive, a receive thread
  reads memmgr's headroom (`CAP_INFO_CSPACE_CAPACITY` less `CAP_INFO_CSPACE_USED` and the reserve)
  and its growth budget (`CAP_INFO_CSPACE_BUDGET`). It takes G only for a top-up, after sending
  the reply alone.
- Every turn that can take a slot holds G exclusively: a request handled under that hold, a message
  that carries caps, a fault the shared hold does not serve whole, a tail with work, and the turn
  after a failed or timed-out receive (§ Receive loop). A demand fault served under a shared hold
  alone (§ Demand faults) takes none: its run's cap was made by the refill that filled the thread's
  cache, under an exclusive hold, and its zero and map derive no cap. Its turn skips the read, so
  the receive threads do not contend on the kernel's lock of memmgr's `CSpace` that the reads take
  for each fault.
- The mark is `CSPACE_LOW_WATER` (256 slots) plus, for each receive thread,
  `CSPACE_IPC_RECV_RESERVE`, since each receive in flight can land one message's caps whatever the
  others take, and `CACHE_CHUNKS_MAX`, the slots of a cache refill's splits, which run with G
  released (§ Per-CPU caches); the main thread also tops up before it creates each receive thread,
  whose cap takes a slot.
- Beside the mark it holds growth budget for the arena pages of its splits' bodies: one for every
  slot of `CSPACE_LOW_WATER`, since a fault's run and a superpage window's release take splits with
  no inner beside them, and `CACHE_CHUNKS_MAX` for each receive thread. The base covers one batch of
  a short selection's releases, `RELEASE_WINDOWS` windows of at most 31 splits (§ Superpage
  windows); a pass of more tops up before each batch, under its hold of G, from the free pool as it
  stands, with no release of its own. The slots cannot stand in for the bodies: the headroom also
  counts the free slots of pages the `CSpace` already has, which hold no body.
- When the budget falls below those pages, or the headroom below the mark plus their slots
  (`syscall_abi::cspace_topup_pages_for`), it pulls a contiguous run of `CSPACE_TOPUP_PAGES` (16)
  frames from the pool, or a single frame when no such run is free, and donates it to its own
  `CSpace` with `SYS_POOL_DONATE`. It then deletes the frame's cap: the donation holds its own
  reference on the frame.
- A refused donation returns the frame to the pool, and the check runs again after the next turn
  that holds G exclusively, which every turn that takes a slot does.

Like arena pages, donated frames leave the free pool for good and stay in `pool_total` as
memmgr-owned metadata, so the all-RAM-accounted identity is unaffected. Nothing bounds the growth
but the pool, so a cap memmgr kept by mistake would not wedge its receive threads; it shows instead
in its used slots, which `QUERY_POOL_STATUS` reports in `data[19]`
([ipc-interface.md](ipc-interface.md) § Label 6).

---

## Reclamation

Reclamation takes frames back from a process and returns each one to the free pool only when no
other process can still reach it. A frame reclaimed from one process can still be reachable from
another in three ways:

- **A kernel object retyped from it is alive.** An object's bytes return to its source Memory
  object only when the object's last reference goes
  ([`docs/capability-model.md`](../../../docs/capability-model.md#auto-reclaim) §"Auto-reclaim"),
  and a capability another process holds is such a reference: an endpoint a dead process created
  lives on while a server keeps a SEND to it. The live object sits below the region's retype bump
  cursor, so a pooled run would be grantable only whole and unmappable below the cursor.
- **Another address space maps it.** A user mapping outlives the revocation of the capability it
  was made through ([`docs/capability-model.md`](../../../docs/capability-model.md#memory)
  §"Memory"), so a process that still maps a frame keeps reading and writing it whoever owns it
  next.
- **Another process holds a Memory capability to it.** A capability the grantee moved to another
  process stays a derivation child of memmgr's intermediary, and one the grantee derived and handed
  out stays under that intermediary when the grantee's `CSpace` is torn down; either way its holder
  can map the frame after memmgr grants it again, or a driver holding it for a transfer can have its
  device still writing it.

memmgr therefore checks each reclaimed frame through its retained intermediary, which shares the
Memory object of every derivation it granted. The frame is **quiescent** when all four hold:

1. The intermediary is the only reference to that Memory object (`CAP_INFO_SOLE_REFERENCE`): no
   other capability to it in any `CSpace`, moved or derived, and no kernel-internal reference such
   as a retype lease or a page-pool donation. memmgr reads this first: once it holds it keeps
   holding, since no other process has a capability through which to add a reference or a mapping,
   so the reads after it cannot be raced.
2. The intermediary's size (`CAP_INFO_MEMORY_SIZE`) still covers every page memmgr granted. The
   kernel refuses a grantee's split or merge of its grant, since memmgr's intermediary names the
   same object ([`core/kernel/docs/syscalls.md`](../../../core/kernel/docs/syscalls.md)
   §"`SYS_MEMORY_SPLIT`" and §"`SYS_MEMORY_MERGE`"), so the size cannot change while memmgr holds
   the intermediary; memmgr reads it as a backstop.
3. Its available bytes (`CAP_INFO_MEMORY_AVAILABLE`) equal its size: no byte of the region is
   retyped into a live kernel object, donated to a page pool, or held by a kept body-arena page
   (the kernel credits the last such byte back and resets the region's retype allocator to virgin
   at the same point).
4. No address space maps any page of it (`CAP_INFO_MEMORY_MAPPINGS`, read window by window).

A query that fails answers no. A quiescent frame joins the free pool, and its pages are uncharged
from the budget node they were charged to. Any other frame joins the **deferred list**: its
descriptor node is rewritten into a run node in place, as a pooled frame's is, so reclamation still
never allocates and cannot fail. A deferred run is owned by memmgr and counted in `pool_total`, lent
to no process, and never granted; it keeps its budget node and stays charged to it until a recheck
pools it (§ Distribution policy), and a donated run, charged to none, waits the same way (§ Pool
Ingest). A donation checks each of its at most 4 runs once: three queries and one mapping-count
query per 512 pages of the run, with G held. On a QEMU boot init's 35 donated runs hold about 1130
pages together on riscv64 and 1270 on x86_64, so none takes more than 3 of those; a RAM cap that
init did not forward can be of any size, and takes one per 2 MiB. Before every `PROCESS_DIED`,
`RELEASE_MEMORY_CAPS`, and `UNREGISTER_REGION`, and before any selection from the free pool fails (a
`REQUEST_MEMORY_CAPS` grant, a demand fault's run, or memmgr's own arena, index, page-table, or
`CSpace` growth), memmgr rechecks the deferred list, oldest run first, after a failed selection has
drained the receive threads' caches into the pool and failed again (§ Per-CPU caches): each run that
has become quiescent joins the free pool (and the failed selection runs once more), and each that
has not goes to the back of the list, so successive rechecks visit every run. Only the first of
these in a section of G rechecks; later ones in the same section find the recheck done. A section
starts each time a receive thread takes G: for the message's handling, if any, again after each
release of G within the turn (a reply sent alone, a demand fault's write, map or unmap, a cache
refill's split, a teardown's revokes), and for the `CSpace` top-up before the next receive (§
Receive loop, Sections of G). A handler's recheck at entry therefore always runs, and so does the
top-up's before a failed receive's retry, which is what refills a spent receive reserve. One recheck
checks at most `DEFERRED_RECHECK_BATCH` (64) runs and spends at most `DEFERRED_RECHECK_WINDOWS`
(256) mapping-count queries of up to 512 pages each, plus the rest of the run that crosses that
budget, after which it stops and leaves the runs behind at the head for the next recheck. A
section's deferred kernel queries are therefore bounded by three per run checked plus 256, plus the
windows of the largest deferred run. No timer drives it; a run that becomes quiescent while no
message arrives waits for the next one, or for the next retry of a failed receive. A run whose
reaching capability, object, or mapping never goes, held by a process that never drops it, stays
deferred for the rest of the boot, and `QUERY_POOL_STATUS` reports the deferred total (see
[`ipc-interface.md`](ipc-interface.md#label-6-query_pool_status) § Label 6).

memmgr does not revoke its intermediary's derivations before pooling: a revoke reaches no mapping
already made, and it would cut off every holder below the intermediary, a holder of a derivation
the grantee made and handed out included, since the grantee's `CSpace` teardown leaves that
derivation under the intermediary, and among them a driver whose device may still write the frame.
The frame waits instead, until its holder drops the capability.

The one exception is a grant charged through a charge-only node handle (`REQUEST_CHARGE_NODE` with a
handle of `NODE_CHARGE_ONLY` rights, [`ipc-interface.md`](ipc-interface.md#node-handles) § Node
Handles). Its holder took the page on the node owner's behalf, as a session's server takes a page
for the session, and a copy it handed out is authority that ends with the holder: the view
service's ring page of a FIFO, lent to both of the FIFO's ends, is one. At the holder's death
memmgr revokes the derivations of each such grant's intermediary before the teardown takes the
grant back (step 3 below), so every copy dies with the holder, and the frame, once no mapping of it
remains, joins the free pool rather than the deferred list. A mapping made before the revoke
outlives it, as every mapping does, and keeps the frame deferred until it goes. A grant on the
holder's own account, or
charged through a full node handle, a node its holder made or was handed whole, is never revoked,
so a driver's frames and a filesystem driver's cache slots wait for their holders as above. The
revoke comes before the take-back: made after it, it could reach the run once pooled and granted
again, and cut its next grantee's grant.

On `PROCESS_DIED(badge)` from procmgr, which procmgr holds back for a started
`CREATE_DMA_HOLD` process until its creator releases it, the frames staying on
the record until then (see [`ipc-interface.md`](ipc-interface.md#label-4-process_died)
§ Label 4), memmgr tears the record down one bounded batch per call:

1. When the badge names a live record, mark it dying, clear its delegated
   address-space cap, which procmgr's revoke already reached, and take the
   record's pressure registration and delete the cap it carried ([Memory
   pressure](#memory-pressure)). The cap keeps the process's Notification, and
   the frame it was retyped from, alive, so it goes before the reclaim: the
   frame then passes the quiescence check of step 4 instead of waiting on the
   deferred list. The mark is a bit of the record's region-id word; from then
   on no lookup but the teardown's finds the record, or a node handle state it
   owns, so a request naming the badge or such a state finds nothing, as once
   the record is gone, while the badge stays in the index, so no registration
   draws it again before the record is gone.
2. Recheck the deferred list.
3. Go on with the revokes owed by the grants charged through a charge-only node handle among the
   first `TEARDOWN_STEPS` (64) frames of the record's frame list, the frames the batch can reach:
   one `SYS_CAP_REVOKE` call for each, in the list's order, up to the first the kernel cuts short
   (`Interrupted`). A revoke that ended is marked so; so is one the kernel refuses for another
   reason, whose frame the quiescence check keeps deferred while a derivation remains. The one cut
   short and those after it are owed again, for the next `PROCESS_DIED` call. The grant's lendees
   choose how many derivations there are, and so how many calls the teardown takes, but not how long
   one lasts: at most 64 kernel calls, with a yield after each that ended a revoke, so they do not
   near the run limit (§ Concurrency, Run limit), and memmgr's thread serves other requests between
   two. Each grant is marked as being revoked under G first, and the kernel calls run with neither
   G nor the dead process's stripe held, as a grant's zero does (§ Concurrency). Meanwhile no
   other call revokes a marked grant or takes it back: a call whose batch reaches it ends the batch
   and answers `TEARDOWN_WAIT`.

   The teardown ends whatever the lendees derive meanwhile. Every call that is not told to wait
   ends a batch of the first owed revoke or takes a step, and an unfinished revoke ends after a
   bounded number of calls
   ([capability-internals.md](../../../core/kernel/docs/capability-internals.md#unfinished-revokes)
   § Unfinished Revokes) as long as no more than 16 of memmgr's are unfinished at a time. A dying
   record has one at most, and procmgr tears at most `TEARDOWN_THREADS` (3) processes down at a
   time.
4. Run one batch of at most `TEARDOWN_STEPS` (64) steps, beginning none once
   the batch's quiescence checks have read `TEARDOWN_WINDOWS` (256)
   mapping-count windows; the step that reads the last is made whole. Each
   step takes the head of one of the record's lists, or the lowest-based
   region of its region tree, so the record keeps no cursor, in this order:
   - a node handle state it owns, dropped as `NODE_RELEASE` drops it, with its
     limit cap deleted; a state with holders goes to the retire step, which
     sends each holder its donation-end Notification ([Distribution
     policy](#distribution-policy); § Receive loop); or a memory object it
     owns, released ([Memory objects](#memory-objects));
   - a limit registration it made, or its donation-end registration, with its
     cap deleted;
   - a frame of its frame list, with its grant link; a grant that owes a revoke not yet made, or
     whose revoke another call is making, ends the batch before its step, so no grant is taken back
     before its revoke;
   - a link left in its grant tree, of a grant sealed into an object that has
     not retired;
   - the highest leaf of its first region's chunk table, its chunk taken back
     as the table walk above takes one; the region's length is lowered to the
     chunk past the highest leaf left, the commitment of the pages cut
     released as `SHRINK_REGION` releases it, and the region taken out of the
     tree and freed, with the rest of its commitment, once its table is empty;
   - last, once no grant of it is being zeroed ([Concurrency](#concurrency),
     A grant's zero), the record: its node and its caps node go back to the
     arena free list, its badge leaves the index, and its reference to its budget node is
     dropped, which frees the node unless a node below it refers to it, or a
     deferred run, a grant another process holds or a memory object's frames
     are still charged to it.

   Each frame taken back, from the frame list or a chunk, is rewritten into a
   run of the retained Memory cap and inserted into the free pool, merging
   with its physical neighbours ([Coalescing](#coalescing)), when it is
   quiescent, else onto the deferred list (no fresh node, so the step cannot
   fail). A step that queues a memory object for retirement, by releasing it
   or by freeing its last attachment, ends the batch, and the turn's retire
   step retires that object whole ([Memory objects](#memory-objects)), so
   the frames of a process's objects are back by the reply that ends its
   teardown.
5. Reply `TEARDOWN_MORE` while the record is left with more to take back,
   `TEARDOWN_WAIT` while it is left holding nothing but grants being zeroed, or while another
   call's revoke of the grant at the head of its frame list runs,
   and `0` once it is gone or when the badge names no record, live or dying:
   the death notification is idempotent. procmgr calls again until the reply
   is `0`, after a pause when it is `TEARDOWN_WAIT`, and when it is
   `TEARDOWN_MORE` once it has given way in the fair class
   ([procmgr's README](../../procmgr/README.md#process-ends) § Process Ends):
   the number of batches is the client's choice, and memmgr and procmgr both
   run above every other service.

Between two batches the record is a valid record holding less: each region a
valid region of its lowered length, and every page left on the record still
charged to its budget node and counted as held, so the all-RAM-accounted
identity holds and the pressure level counts those pages as not free until a
batch returns them. A batch holds G and the badge's stripe for its turn alone,
so other processes' requests, and the eviction steps, run between batches.
No unmap is performed: the dead process's CSpace is torn down by procmgr
(which revokes the AddressSpace cap; see
[`docs/capability-model.md`](../../../docs/capability-model.md) §"Kill
process pattern"), which already tore down the child's mappings. The
caller-side derivation copies of the Memory caps that stayed in the dead
process's CSpace are freed with it; a copy the process moved or derived into
another CSpace outlives it, and its reference keeps the frame on the deferred
list until it goes (check 1 above). memmgr's intermediary copies remain valid
and are what the free-pool insertion uses.

`RELEASE_MEMORY_CAPS` from a live process is the mid-life counterpart for a
caller-owned grant. The caller usually cannot transfer the cap back — having
retyped the region (e.g. into a Thread) and dropped its inner copy, it no
longer holds one — so it names each region by the region id memmgr reported
at grant. memmgr finds that id in the record's grant tree ([Per-Process
Tracking](#per-process-tracking); grants only; demand-fault runs, which carry no id and sit in their
region's chunk table, are reclaimed by `UNREGISTER_REGION`), takes the frame off the record's frame
list, returns it to the pool
when it is quiescent and to the deferred list otherwise (the node becomes
the run's node in either case; a pooled run merges with its physical neighbours
as it joins), leaving the entry's other records untouched. Unmatched
ids are ignored, so release is idempotent (a racing join-plus-reaper
double-release is harmless), and an id the entry never reissues cannot take a
later grant of the same run. The caller must have deleted every capability
to the region and every object retyped from it, and unmapped it, first; a
region released while any of them remains waits on the deferred list until
all are gone, so no other process reaches a pooled run and its next grantee
can always split it, map it whole, and retype it.

`UNREGISTER_REGION` from a live process is the mid-life counterpart for a
demand-paged region, taken from the region's top at most `REGION_SPAN_CHUNKS` (64) chunks a
call, the caller calling again until the region is gone, so a call's hold of G is bounded whatever
the region's size (ipc-interface.md § Label 9). Each call **actively unmaps** its span from the
delegated child `AddressSpace` in one `mem_unmap_reclaim` call, which also returns the page
tables it empties to that address space's page-table budget, a table it shares with the pages
below once a later call clears the last of them (the process is still alive, so the mappings
must be removed before the frames return to the pool). It then cuts the span's chunks from the
chunk table ([Chunk table](#chunk-table)), returning each backing run's cap to the pool, or to the
deferred list when the run is not quiescent (each descriptor node becoming its run's node; a pooled
run merges with its physical neighbours as it joins), and releases the commitment of the pages
cut as `SHRINK_REGION` does ([Commit](#commit)). A call that leaves part of the region marks it,
and the marked region takes no resize or discard; the call that cuts the last span removes the
region node, with its commitment node when it is committed. The entry's frame list, which holds
the frames the caller mapped itself, is left untouched. This is the reclamation
path the ruststd guarded-stack consumer uses on `join()`.

---

## Coalescing

Coalescing is a reverse-`memory_split`: two adjacent free Memory caps
covering physically-contiguous page ranges are merged into one larger
cap. Eligibility:

- One cap is in the free pool and the other is joining it.
- Both are of one node class ([Free-Pool Data Structure](#free-pool-data-structure)), so no merge
  joins two nodes' memory, even where the kernel would accept it.
- The physical-base addresses are adjacent (`base_a + size_a == base_b`).
- The kernel's `memory_merge` accepts the operation (see
  [`core/kernel/docs/syscalls.md`](../../../core/kernel/docs/syscalls.md#sys_memory_merge-50)
  §"`SYS_MEMORY_MERGE`"): the caps must have identical
  rights, the tail must be virgin (never retyped or sub-allocated), and no
  other slot may name either cap's object (no derivation or copy of either
  object, linked to it or not).

Coalescing happens at insert: every run that joins the pool (a reclaimed frame,
a run a selection took and gives back, a donation, a drained cache's run, a
deferred run a recheck pools) merges with each adjacent neighbour the kernel
accepts as it joins, so the pool never holds two adjacent runs the kernel would
merge, and no pass walks the pool. Together with best-fit selection (above),
this bounds the pool's run count under long spawn/free/die churn, and with it
the per-run tracking anchor memmgr holds in its own CSpace: best fit keeps a
fixed-size churn cycling runs of its size, and the merge keeps residual
fragmentation from drifting the run (and anchor) count up over time. Left
un-coalesced, reclaimed runs stay discrete and their anchors persist, slowly
consuming memmgr's CSpace and arena even while its RAM footprint stays bounded.
A reclaimed run whose source `MemoryObject` still holds a live retype would
decline `memory_merge` (the kernel requires a virgin tail; see
[`core/kernel/docs/syscalls.md`](../../../core/kernel/docs/syscalls.md#sys_memory_merge-50)
§"`SYS_MEMORY_MERGE`"), but such a run waits on the deferred list, not in the
pool (see [Reclamation](#reclamation)), so every pooled run is virgin.

The insert's one descent of the address tree (§ Free-Pool Data Structure) finds the run's
predecessor, the pooled run below it with the highest base, and its successor. memmgr attempts
`memory_merge` only with a neighbour that is physically adjacent (`base_a + size_a == base_b`): at
most two calls an insert, and none for a run with no adjacent neighbour. When the predecessor ends
at the run's base and the kernel merges them, the predecessor absorbs the run, and then the
successor when it starts at the joined run's end and the kernel merges that pair too; otherwise,
when the successor starts at the run's end and the kernel merges them, the run absorbs the successor
in the successor's node, whose base moves down within its gap. Each merge frees a node and a merging
run takes none, so a merge never needs a slot. The kernel declines a pair of pooled runs only for a
reason that does not pass (their rights or ownership differ: every pooled run is virgin and named by
memmgr's slot alone), so a declined pair stays as two discrete runs and no pass retries it. An
insert therefore reads O(log P) arena slots and makes at most two `memory_merge` calls under G, and
on a machine of more than one node one `cap_info` call for the joining run's node, whatever the pool
holds.

---

## Distribution policy

The kernel sets no ceiling on a process's memory: a process holds what it has been granted through
accounted, retyped Memory caps, and the kernel forbids no legitimate consumption
([docs/memory-model.md](../../../docs/memory-model.md) § Frame Allocation is Fallible). Containing
a process's memory is therefore the distributor's policy, and memmgr, which lends every page of
userspace RAM, is the distributor. The kernel accounts; memmgr decides which charges it serves.

**Budget nodes.** memmgr charges every page it lends to a process to a budget node, a memmgr object
separate from the process record. A node has a parent link, an optional max in pages, and a charge
counter for its subtree: the pages charged to the node and to every node below it. A chain from a
node to the top holds at most `MAX_NODE_DEPTH` (256) nodes, a top-level node being 1 deep: memmgr
refuses a sub-node (`NODE_CREATE`, `CREATE_SUB_NODE`) or a process's node (`REGISTER_PROCESS`) under
a node that deep with `LIMIT`, so every walk of a chain is bounded (§ Concurrency, Run limit).
procmgr registers each child under its creator's node (Create-time ceiling, below), or under the
node a `CREATE_CHARGE_NODE` handle names, so the bound holds nested sub-nodes, and a spawn chain
only while each child is charged to its creator's node; the deepest chain the default image makes, a
program a session's shell starts with its file-session and read-session sub-nodes, is about 7. A
process record points at a node; nothing assumes one node per process. The charge covers each grant,
demand-fault run of an uncommitted region and page-table donation memmgr accounts to the process
([Per-Process Tracking](#per-process-tracking)), each committed region's pages and what is left of
its page-table reservation, charged whole when the region is committed whether or not its pages hold
frames ([Commit](#commit)), and each such run on the deferred list until it rejoins the free pool
([Reclamation](#reclamation)), and the metadata charge of the arena slots the node's regions and
sub-nodes keep ([Metadata Arena](#metadata-arena)). What memmgr draws from the pool for its own
metadata (arena and index pages, its page tables and its `CSpace` growth) is charged to no node as
pages. A node outlives its process while a node below it is alive, a run charged to it is on the
deferred list, a grant another process holds is charged to it (Node handles, below), or a memory
object's frames are charged to it ([Memory objects](#memory-objects)), and its charge stays in its
parent's subtree meanwhile, so a process cannot hand its frames to another process, die, and free
its subtree's budget while the frames stay held.

**Charging.** A charge is checked against the max of the node and of every ancestor. A request that
would take a subtree over its max fails with `LIMIT`, distinct from the out-of-memory codes of
system exhaustion. A demand fault first shortens its run to what the max allows, and is declined
with code 10, distinct from code 7, only when the max admits not even the faulting page (and the
least page-table donation its map needs), or, on a chunk memmgr is evicting, holds raw or evicted,
not the donation the map of the chunk's runs needs ([Eviction](#eviction)), so a crash report tells
a budget kill from an exhaustion kill ([Demand faults](#demand-faults)). Lowering a max reclaims
nothing and kills no process: it refuses new charges until the subtree's usage falls below it. A
node without a max is limited only by its ancestors and the system reserve. No recipe, and nothing
else in the default image, sets a max, so no default per-process ceiling exists.

**System reserve.** The reserve is a count of free pages that only a charge to a reserve node may
take: a charge to any other node fails as exhaustion when it would leave fewer free pages outside
`promised` ([Commit](#commit)) than the growth floor, which is the reserve and, while chunks are
swapped, the restore headroom above it ([Eviction](#eviction), Restore headroom), and a demand fault
of such a node in an uncommitted region backs only the free pages outside `promised` above the
growth floor, declined with code 7 when they hold not even the faulting page. A charge to a reserve
node may take the reserve, but not a page `promised` holds. It is a floor for the core and a limit
on no process: memmgr's self-funding, which is charged to no node, and the reserve nodes draw on it.
Reserve membership is an attribute each node takes when it is created, not one its children inherit.
A sub-node (`NODE_CREATE`, `CREATE_SUB_NODE`) is outside the reserve unless its creator asks with
`SUB_NODE_RESERVE`, which memmgr honours only under a reserve parent and with a finite max: the max
bounds what the sub-node's subtree can take of the reserve, and `NODE_SET_MAX` may lower it but
never raise it, so what one sub-node's subtree can take of the reserve is at most the max its
creator stated. A reserve sub-node may make reserve sub-nodes of its own on the same terms, each
inside its max. The flag is a decision of the creator of each sub-node: procmgr sets it for the node
of a read session charged to a reserve account, whose max is `READ_SESSION_MAX_PAGES` (2 pages) (the
create of a reserve service, or a `READ_VERIFIED` of a reserve sender), so a reserve service's
restart is backed from the reserve as its own pages are
([services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) § Label 13, **Read
session**); every other sub-node in the default image, sessiond's session nodes among them, is made
without it and stays outside the reserve, since what a session's users charge is not the recovery
the reserve keeps memory for. The nodes of memmgr's boot records (procmgr's, and memmgr's and init's
own) and of init's children (devmgr, vfsd and svcmgr) are reserve nodes, and so is the node of a
process created with procmgr's reserve creation flag (`CREATE_RESERVE`), which procmgr honours only
from a reserve creator, as it does `CREATE_PHYS_ACCESS`. A process a reserve creator creates without
the flag is outside the reserve, so svcmgr's services are outside it unless the recipe's `reserve =
yes` has svcmgr pass the flag, as oomd's, sessiond's, crashd's, logd's, swapd's, pwrmgr's and
acpid's do ([services/svcmgr/docs/service-definitions.md](../../svcmgr/docs/service-definitions.md)
§ `reserve`). So is the block layer, blockd, which vfsd creates with the flag from its boot module
and from its installed file alike: swapd's start has vfsd ask it for the swap partition, so a blockd
outside the reserve could hold swapd's restart to an episode swapd is to end
([services/blockd/README.md](../../blockd/README.md) § Supervision). vfsd walks to blockd's file
once the root is mounted, so the walk of a restart is warm, as below. The servers a reserve
service's restart reads its binary through are reserve nodes too: devmgr creates the block drivers
in the reserve, and vfsd creates the root mount's filesystem driver, `fatfs:/`, with
`CREATE_RESERVE`, and every other mount's driver outside it
([services/vfsd/docs/namespace-composition.md](../../vfsd/docs/namespace-composition.md) § Two
endpoints, one process). That driver keeps what its clients make it store, and the growth of its
`CSpace` for the capability slots they make it hold, on a sub-node of its own made without
`SUB_NODE_RESERVE` (Server-side charges, below), so at `CRITICAL` memmgr refuses those pages: the
walk of an entry that no endpoint still live has reached by a walk, create or rename fails when it
needs a new page, a cache miss reuses a page the cache holds, and a session or an open is served
while the driver's free slots last. The walk of a path once reached on the driver's service endpoint
takes no page there, since the driver keeps such an entry's node while the entry exists
([services/fs/fat/docs/storage-layout.md](../../fs/fat/docs/storage-layout.md) § Components), so a
reserve service's restart, whose binary its first start walked, takes no memory outside the reserve.
Its read does take a few of the driver's free capability slots. While memory is critical no
session's request takes the last of them, but other services' opens on the service endpoint can; a
read refused so is a binary not read, which svcmgr's launch retry makes again. Its first start while
memory is critical can be refused its walk ([docs/supervision.md](../../../docs/supervision.md) §
Core Set and System Death). The reserve is `pool_total / 64`
([docs/limits.md](../../../docs/limits.md) § memmgr).

**Create-time ceiling.** procmgr registers each process with its creator's node as the parent (a
child of init is a top-level node: init's own record holds only init's bootstrap arenas and parents
no process) and, when the creator asks for one with `CREATE_MEMORY_MAX`, a max in pages. memmgr
clamps the max to what the parent and every ancestor have left, and refuses a reserve node under a
parent outside the reserve; procmgr relays the max the node took to the creator in the create reply
([services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md)
§ Label 1, **Memory max and reserve**). A process reads its node's usage, its max and its subtree's
usage with `QUERY_MEMORY_USAGE`.

**Server-side charges.** Memory a server spends on a client's behalf is charged to the server's
node, not to the client's. procmgr keeps, for each live process, its process-table entry (856
bytes), 6 to 14 capability slots in procmgr's `CSpace` (72 bytes each), two death-observer nodes (40
bytes each), up to 8 observers bound by procmgr's `OBSERVE` (a capability slot and 24 bytes each),
for a process created from an app, its identity record (at most 894 bytes) and, for the first
process of a job, the job's record (144 bytes) and up to 8 observers of the job, about 1.2 to 4.5
KiB with the growth of their containers, and 96 bytes for each of the first 16 threads it registers
(past them the process pays a page of its own for every 32,
[services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) § Label 22). Every
page of the process itself, at least 55 (its address-space and `CSpace` slabs, its thread, its
`ProcessInfo` page and the rest of its image), is requested on its own account and charged to its
own node, in its creator's subtree, so procmgr's share is at most 2.8% of what that node pays, and
it goes with the process. A create the max of the child's node or of an ancestor refuses fails with
procmgr's `LIMIT` ([services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) §
Label 1, **Memory max and reserve**). vfsd's lookups keep no per-client state: the capability a
lookup derives leaves with its reply. A server can charge such state to its client, with a grant
charged to the node of a charge-only handle the client hands it (Node handles, below). vfsd does so
for a session of its session minter
([services/vfsd/docs/vfs-ipc-interface.md](../../vfsd/docs/vfs-ipc-interface.md) § Session minter),
procmgr for the anchor set of a process tree
([services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) § Label 57), the
set's roots held in pages charged to the node until its tree creator and the last process recorded
with it have ended, and fatfs for a filesystem session
([services/fs/docs/fs-driver-protocol.md](../../fs/docs/fs-driver-protocol.md) § Label 23): the
records of the session, of each open made in it (128 bytes) and of each page such an open holds
mapped (64 bytes) live in pages charged to the session's node, the first held for the session's life
and each later one given back when its last record goes, and a session or an open the node's max
refuses fails with fatfs's `LIMIT` while other clients' requests go on. What fatfs keeps for its
clients is, for each session, about 0.35 KiB (three 72-byte capability slots and a 128-byte
Notification) against the 4 KiB first page the client pays; a 72-byte capability slot for each
further page; for each page an open in a session holds the 72-byte slot of the page's capability,
matched by the 72-byte slot the client's own `CSpace` gives the capability it receives; and the
index from ids to records, at most 8 bytes per live session or open, which halves as they go. The
page tables that map session pages into fatfs stay at the most pages mapped at once, at most 8 bytes
per page. fatfs refuses an open made without a session, so a client can make fatfs spend only these
slots and index entries, each beside a record the client's node pays for, and nodes, and it counts
the sessions, the slots and the nodes against the endpoint the client's requests come in on, which
it refuses past a bound ([services/fs/session/README.md](../../fs/session/README.md) § Bounds on a
client). The stores of fatfs that grow with what its clients do, that index, its node table (36
bytes for each distinct entry walked and at most about 16 of key index, and as much again as the
index for each per-session endpoint that holds it, kept until the entry is removed or renamed or the
last endpoint that reached it has ended) and its cache's pages, lie in one-page grants charged to a
sub-node of fatfs's own node made without `SUB_NODE_RESERVE`, none on its heap, and the pages that
grow its `CSpace` for the slots above past what it funds at start are charged there too, so the root
mount's driver, a reserve node (System reserve, above), draws none of them from the reserve. At
`CRITICAL` it serves a request on its service endpoint while the slots one request takes are free,
and one on a session's endpoint while it also leaves those a service's restart reads its binary
with, and refuses it `TOO_MANY_OPEN` once they are not. std makes one session for each filesystem
driver a process opens files on, charged to a sub-node of the process's own node with no max of its
own, a design decision: the process's node bounds what its sessions charge, and a fixed max would
cap the files the process can hold open whatever memory its creator granted it
([runtime/ruststd/README.md](../../../runtime/ruststd/README.md) § Filesystem sessions). procmgr
makes one session for each image or `READ_VERIFIED` read, charged to a sub-node of the account the
read's buffer is granted on with a max of 2 pages, a design decision too: that node is not procmgr's
own but the creator's, charged once per read, and the pages are the session's record and the one
lent page procmgr holds at a time
([services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) § Label 13, **Read
session**).

**Node handles.** Authority over a node is a capability: a node handle, a SEND on memmgr's
endpoint badged with a badge of kind `NODE_HANDLE` over a random key that names one node
([ipc-interface.md](ipc-interface.md) § Node Handles). A holder sets the node's max
(`NODE_SET_MAX`), clamped to its usage plus what its parent chain has left, so a max set while
the process runs never exceeds what its ancestors allow and lowering it reclaims nothing, as
above; makes sub-nodes under it (`NODE_CREATE`), so siblings charged to one sub-node share its
budget; reads its usage (`NODE_QUERY_USAGE`); sets its floor and weight (`NODE_SET_RECLAIM`,
Floors and weights, below); and registers a Notification for its limit event
(`NODE_REGISTER_LIMIT`). procmgr hands a creator its child's handle on request
(`CREATE_NODE_HANDLE`), and charges a new child to the node of a handle the creator passes
(`CREATE_CHARGE_NODE`); a process makes sub-nodes of its own node with `CREATE_SUB_NODE`; no
process holds a handle to its own node, so none can raise the max its creator set. A node's
handle state, the key its handles carry and the index of its limit registration, is an arena node
named by the link of the node's reclaim state (Floors and weights, below) and found through the
record index by its key; it holds a
reference on its node. It belongs to a process: the node's own process, or for a sub-node the owner
of the node it was made under, or the process that called `CREATE_SUB_NODE`. It goes when that
process dies or, for a sub-node, on `NODE_RELEASE`; every handle carrying its key is refused from
then on, and the node itself lives on while a process, a node below it or a charge refers to it.
The limit registration, the Notification cap and its bits, is an arena node of its own on the list
of its registrant, the process whose memmgr SEND the request carried: it goes when the registrant
dies, when a later registration replaces it, or with the handle state, so no holder leaves a cap in
memmgr past its own life.

**Charged grants.** A holder of a node handle derives a charge-only handle to the node
(`NODE_CHARGE_HANDLE`), which serves only that and `NODE_QUERY_USAGE`, and hands it to a server;
the server charges a grant to the node by passing a copy with `REQUEST_CHARGE_NODE`
([ipc-interface.md](ipc-interface.md) § Label 1), admitted against the node's chain and refused with
`LIMIT` at its max. The grant's frame node stays on the server's record and names the node it is
charged to, so its release, and the server's death, return the charge to that node. The handle
state counts its holders: a holder link, an arena node of the state's holder tree, names each
process holding grants charged to the node and how many frame nodes it holds, and goes when the last
of them returns or with the state. The tree is an AA tree ordered by the holder's badge, so a
charged grant and a release find their holder's link in O(log h) slots of the state's h holders.
When the state goes, on `NODE_RELEASE` or in its owner's teardown, memmgr keeps it, refused to
every request, with its tree, and the retire step of a later turn takes the tree's links one at a
time, sends the donation-end Notification of each link's process (`REGISTER_DONATION_END`) and
frees the link, a bounded batch at a time (§ Receive loop), then the state. A holder whose teardown
has begun, or whose record is gone, is sent nothing. The registration is one with no handle state
at the head of the registrant's limit list, which goes with the registrant;
the charges stay on the node, which outlives the state while they do, inside its parent's subtree,
so neither the client nor the owner sheds them by releasing the node or dying, and no server holds
frames charged to no node. `SEAL_OBJECT` refuses a charged grant, whose charge an object, which
outlives its sealer, could not return.

**Floors and weights.** A node handle also sets the node's floor and weight (`NODE_SET_RECLAIM`,
[ipc-interface.md](ipc-interface.md) § Label 32), which divide eviction ([Eviction](#eviction))
between nodes; admission reads neither. Each node counts its subtree's evictable resident pages R:
the backed pages of the resident chunks eviction may take ([Eviction](#eviction), Eligible pages),
counted apart for uncommitted and committed regions, since a committed chunk is evictable only
while a swap service has registered slots (Committed pages there). Each change of a chunk into or
out of the resident state updates the counts of its record's node and every ancestor, as a charge
does. The floor is the hard guarantee: memmgr evicts no chunk, in the background or by direct
reclaim, that would take R of the node, or of an ancestor with a floor, below that floor. The
weight, 1 to 10000 and 100 for a node none was set on ([docs/limits.md](../../../docs/limits.md)
§ memmgr), is the soft preference: above its floor a node's reclaim rate is
`(R - floor) / (R * weight)`, or `1 / weight` with no floor, and 0 at its floor or below; the
rate of a process's chunks is the least over its node and every ancestor, so a floor or a weight
covers the node's whole subtree and the most protective of a chain holds. The clock visits each
node's records in proportion to that rate, so it takes idle pages from a node in proportion to
`(R - floor) / weight`, and a sweep of them takes each chunk it finds cold (Selection there). A
chunk turns cold after two sweeps of its node with no access, so the weight sets how long a chunk
must stay idle before the clock takes it: about four times as long for a node of four times the
weight, which loses at most a quarter as many idle pages over the time a default node takes to lose
its own. The weight delays reclaim and caps nothing: chunks that stay idle long enough are taken
whatever the weight, down to the floor, which is the guarantee. With no floor or weight set every
rate is equal, and the clock sweeps every record every pass, as with no reclaim state at all.

A floor reserves nothing. The free pages it covers are free pages like any others until the
subtree's own pages take them, and a charge to any node is admitted against them as before. So when
every evictable page left lies under some floor, reclaim finds no victim and the out-of-memory path
decides (crashd's hold of a declined fault, oomd's stop of a job), as when nothing is evictable; the
all-RAM-accounted identity holds throughout, since a floor moves no page. No ancestor bounds the
floor or the weight set on a node below it: any process can already exempt every page of its own
from eviction with `REGION_NO_EVICT` ([ipc-interface.md](ipc-interface.md) § Label 7), so a floor or
a heavy weight gives a subtree nothing its processes could not take without one, and a floored page,
like a no-evict page, is charged and limited by the node's max and every ancestor's, which bounds
what either withholds from reclaim.

**Limit event.** After each request memmgr walks the chain from the node the request charged, or
whose max it set, to the top, and sends each node's registered bits on its Notification when the
node's subtree holds its max or more, or when the node's own max refused the request's charge. A
charge that brings a subtree to its max, each refused charge, and a max set at or below the usage
each send the bits once; a send never blocks, and the bits of sends not yet taken coalesce.

---

## Commit

A region registered with `REGION_COMMIT` is committed ([ipc-interface.md](ipc-interface.md) § Label
7). memmgr admits and charges its whole length when it registers it, and each growth by
`EXTEND_REGION` (§ Label 12) when it accepts that growth, so a refusal reaches the process as the
error reply of the call that asked, where it can fail an allocation, not as a fault, and a fault in
a committed region is declined only in the cases
[ipc-interface.md](ipc-interface.md#committed-fault-declines) § Committed fault declines lists, each
from a mechanism below (Faults, Overcommit). std's heap grows this way. It keeps its uncommitted
floor and registers one committed growth region directly above it on its first grow, which each
later grow extends, so a heap is two regions however large it grows and holds no Memory caps
([Userspace Memory Model § Byte Heap](../../../docs/userspace-memory-model.md#byte-heap)).

**Promised.** memmgr counts in `promised` what the committed regions can still take from the free
pool: for each, its pages that hold no frame yet, and what is left of its page-table reservation and
of a bound on the metadata its chunk table and run descriptors can take. Every admission reads the
free pages outside it, U: a grant, an uncommitted demand run and a page-table donation are each
admitted only when `U - F >= want`, with F the growth floor (the system reserve and, while chunks
are swapped, the restore headroom) for a charge to a node outside the reserve and 0 for a charge to
a reserve node ([Distribution policy](#distribution-policy)), and a committed registration or growth
as Overcommit below says. While the overcommit allowance is 0, which it is while no swap service has
registered a slot (Overcommit below), U is `free - promised`, so no charge takes a free page a
committed region's fault needs. `QUERY_POOL_STATUS` reports `promised` in `data[8]` and U in
`data[17]`, and the pressure level is computed from U ([Memory pressure](#memory-pressure)).

**What a commitment holds.** A committed region of `pages` pages charges its budget node its
pages and a page-table reservation: two pages (`PT_DONATION_PAGES`, the size of its page-table
donations; see Faults below) for each intermediate page table a map of the whole region can need
under any paging depth (`pool_funding::pt_pages_for`). It adds those to `promised` with a metadata
bound: for each chunk, a run descriptor for each of its pages, its leaf and its share of the
directory nodes, and one directory node for each level of the table, in arena pages
([Chunk table](#chunk-table), [Metadata Arena](#metadata-arena)). The max of the node and its
ancestors bounds the pages and the reservation; the metadata bound is charged to no node, as
memmgr's metadata pages never are, the region's own slots being charged as every region's are
([Metadata Arena](#metadata-arena)). The commitment's state (what is left of the reservation and of
the metadata bound, and the largest length the region has had) takes an arena slot of its own beside
the region's. Each part is computed from the region's whole length, so a region grown in many small
steps is charged and promised what one registration of its final length would be; the reservation is
that of the largest length the region has had, since a cut keeps it (Shrink and release below). The
computation is the host-tested `free-pool` module `commit`.

**Faults.** A fault in a committed region is admitted without the budget and RAM tests of an
uncommitted one, and its run is selected as any demand run's ([Demand faults](#demand-faults)). The
run's pages were charged with the commitment, so recording the run charges nothing more and lowers
`promised` by its pages. A page-table donation its map needs ([Client page-table
funding](#client-page-table-funding)) is two pages, drawn from the region's reservation without
admission, as is one the map of a committed chunk's runs needs on its restore or when its eviction
is cancelled ([Eviction](#eviction), States): the donation's pages leave the reservation and
`promised`, and are charged once, as the donation. The address space's page-table pool is shared, so
any other mapping of the process can take the pages a donation leaves in it. Between two maps the
reservation covers the region's donations whatever those mappings take. The kernel keeps at most one
page of a donation for its bookkeeping, so each two-page donation adds at least one page, and a map
that still runs out after a donation needs more pages than the pool held: the donations of one map
take at most two pages for each page table it creates. The tables a committed region's maps create
lie in its span and stay until it is unregistered: memmgr unmaps a cut's pages, and a run whose
fault it declines in any region, without reclaiming page tables, since the kernel reclaims a table
once it is empty, whatever span emptied it, so only the process's own unmaps and its unregistering
of a region reclaim them. So they number at most `pool_funding::pt_pages_for` of its largest length,
which the `commit` module's host tests check against a pool that every other mapping empties between
two maps. Two cases, both of the process's own doing, spend the reservation faster: a thread of the
process that maps between two rounds of one map can take the donated pages first, which costs that
map a round and the reservation a donation, and a table in the region's span that a reclaiming unmap
the process made or asked for removed (its own unmap of pages in a span that shares the table, or
its unregistering of a region that shares it) is built again. A donation the reservation no longer
holds is admitted as any other, so the process's budget and the growth floor bound what it takes,
and the fault is declined with code 10 when the max refuses even that donation, or with code 9 when
the floor does. A committed fault is also declined, with code 9, when its map fails as any map can:
no two contiguous pages are free for a donation, or a thread of the process maps between the rounds
of one map and takes the donated pages faster than four rounds fund them. The arena's growth to
record a committed fault's run ([Metadata Arena](#metadata-arena)) is drawn from the region's
metadata bound as a donation is from its reservation, without admission: the pages the growth takes
from the pool, the arena page and any page tables memmgr's own map of it needs, but not a top-up of
memmgr's `CSpace` one of its selections made, leave the bound and `promised`, so the free pages
outside `promised` do not fall for metadata the commitment already counts. Growth past what is left
of the bound takes free pages outside `promised`, as an uncommitted region's does.

**Overcommit.** An overcommit allowance A lets memmgr promise past its free pages. A commitment,
which takes no frame when it is made, is admitted when `free + A - promised - F >= want`; every
other admission takes its frames at once and reads U, the lesser of `free + A - promised` and
`free`, so the growth floor stays one of free frames, and so does the pressure level ([Memory
pressure](#memory-pressure)). A is derived from the swap tier ([Disk tier](#disk-tier)): a chunk's
pages for each free swap slot, since a slot takes one chunk, whose eviction and write free at most a
chunk's pages; less the pages the chunks evicted and not on disk (compressed, writing or lost)
already freed, their backed pages less their store pages, since each takes a slot for what is left;
plus the pages of the evicted chunks of committed regions, which `promised` holds again and which
the frames they freed or the slots they hold back: `A = 16 * free_slots - (swapped - disk - store) +
committed_swapped`. So an eviction moves a committed chunk's pages between tiers and leaves `free +
A - promised` as it was; a write spends what its chunk's slot holds no frame for, at most a chunk's
pages less one, so a partly backed chunk spends some of what A promised. `QUERY_POOL_STATUS` reports
A in `data[15]`. With no swap service registered no slot is free and no committed chunk is evicted,
A is 0, and every committed page has a free page held for it, short only of what memmgr's own
metadata, which takes free pages without admission, took. While a swap service has registered swap
slots (`Ledger::overcommits`; a registration is never withdrawn) a committed region's chunks, other
than an attachment's ([Memory objects](#memory-objects)), are evictable, and A can be spent to 0
(every slot taken, writes of partly backed chunks, the swap partition lost) with the pool still
short of `promised`
([Eviction](#eviction), Committed pages): evicting one returns its runs to the pool and adds its
pages to `promised` again, since its restore draws from `promised` as its first touch did. A
committed draw, a fault in a committed region or a restore of a committed chunk, takes any free
page while no swap slot is registered, when no chunk is lent either ([Eviction](#eviction), Lent
chunks); while one is, it takes only the pages above the committed draws' floor for a node outside
the reserve, a lent chunk's restore too: the reserve and the restore headroom of the swapped
uncommitted chunks not lent, at most the growth floor (Lent chunks).
It takes any for a reserve node. That holds whether or not the free pool covers `promised`, since
the allowance lets admission leave fewer free frames than `promised` and the floor, and the frames
that cover `promised` can then be the reserve's and the restore headroom's. That is the draw room,
which `QUERY_POOL_STATUS` reports in `data[16]` for a node outside the reserve. So an overcommitted
pool leaves the reserve to the reserve nodes and the restore headroom to the restores of the
uncommitted chunks not lent. While the free pool does not cover `promised`, or a
committed draw has found too few free pages since the draw room last opened, and the free frames
stand at or below the growth floor and the hysteresis band, memmgr evicts for frames in the
background ([Eviction](#eviction), Selection), so write-out to swap brings the draw room back while
the level stays `CRITICAL`. That eviction also serves a held commit overrun, which runs no direct
reclaim of its own while crashd holds it: while a draw is short every eviction is made for it, so it
takes any evictable chunk, an uncommitted one lent, but no uncommitted chunk of a process marked
no-lend, which is not lent, nor any uncommitted chunk while no swap slot is registered, short of a
full restore headroom the committed draws leave
([Eviction](#eviction), Lent chunks), one short of cold, one accessed since the last sweep once the
clock finds no other, never the chunk the held fault backs ([Eviction](#eviction), Selection). When
a draw finds no page, memmgr
also evicts victims in its turn as a restore's direct reclaim does ([Eviction](#eviction), Direct
reclaim), each evictable chunk, an uncommitted one lent for a node outside the reserve unless its
process is marked no-lend, never the one the fault backs, up to the same bound; a fault's span is
then clamped to the pages found, at least its faulting page. A draw still short is declined with
code 11, a commit overrun
([ipc-interface.md](ipc-interface.md) § Kernel-origin fault message); with no swap slot registered
that is a pool with no free page at all. A draw short with no chunk evictable at all (every resident
chunk ineligible, kept by its node's floors, or protected) stays the out-of-memory path's: crashd
holds it until its bound, and oomd's stop of a job frees memory.
The draw room is open at a demand chunk's pages or more, room for any one committed draw, and memmgr
signals its opening to every `REGISTER_PRESSURE` registrant that gave bits for it ([Memory
pressure](#memory-pressure), Signal); crashd holds a commit overrun until then ([crashd Operation §
Hold](../../crashd/docs/operation.md#hold)). The turn that ends with the draw room open ends that
eviction, signalled or not, and another draw can close the room again before crashd reads it, so
`QUERY_POOL_STATUS` reports in `data[22]`, with the draw room in the same reply, whether a committed
draw has found too few pages since the room last opened. A held commit overrun that reads the room
short and that word 0 is re-asked: crashd resumes it, and memmgr backs it or declines it again,
which starts the eviction again. A decline of code 7 does not start it. The admission and draw
rules and A are the host-tested `free-pool` ledger's (`promise_free`, `uncommitted_free`,
`draw_room`, `draw_floor`, `frames_short` and `allowance`).

**Shrink and release.** `SHRINK_REGION` (§ Label 13) lowers a committed region's top to a chunk
multiple, at most `REGION_SPAN_CHUNKS` (64) chunks a call: memmgr unmaps the pages past it, cuts the
chunks past it from the chunk table, which drops the directory levels the shorter region does not
need, and takes back each run on them, pooled or deferred ([Reclamation](#reclamation)). It releases
the commitment of the pages cut: the charge of those that held no run, and their part of `promised`,
their metadata bound at most what is left of the region's. It unmaps them without reclaiming page
tables, so the tables of the pages cut stay in the address space until the region is unregistered,
and the region keeps its page-table reservation: a regrowth up to the largest length the region has
had adds none. `UNREGISTER_REGION` and `PROCESS_DIED` release a committed region's whole commitment:
the charge of its pages that hold no run and of what is left of its reservation, and its part of
`promised`, what is left of its metadata bound with it.

**Discard.** `DISCARD_RANGE` (§ Label 20) takes back the frames of whole chunks of a region, of any
region, its length kept, at most `REGION_SPAN_CHUNKS` (64) chunks a call: memmgr unmaps the pages
without reclaiming page tables and clears their chunks from the chunk table (`chunk::clear`), each
run on them pooled or deferred. In an uncommitted region each run retires charged to the process's
budget node, so it is uncharged as it rejoins the pool. A committed region keeps its commitment,
whose charge carries its pages whether they hold a frame or not: its runs retire charged to no node,
and `promised` rises by their pages, which hold no frame again, and by the metadata the cleared
chunks gave back (`commit::meta_of_chunks`), what is left of the region's metadata bound rising by
it, at most to the bound of its length. A refault of a discarded page is then admitted from
`promised` as its first touch was, and is backed by a zero-filled run ([Frame
contents](#frame-contents)). A discard frees RAM without raising the free pages outside `promised`;
a cut does both. std's heap discards whole free chunks of a large freed block and cuts the free
chunks at its top ([Userspace Memory Model § Byte
Heap](../../../docs/userspace-memory-model.md#byte-heap)).

**Retries.** A committed registration or growth whose reply does not reach the caller is undone,
as a grant whose reply fails is rolled back, so a caller whose call was interrupted makes it again
and is charged once. A cut repeated finds the region at its new length and succeeds, and a discard
repeated finds no run in its range and succeeds.

## Memory objects

A memory object is an immutable set of frames that any number of processes map, each charged for
what it maps ([ipc-interface.md](ipc-interface.md) § Labels 27 to 29). The zero object is a
memory object of any length whose every page reads zero.

**Seal.** `SEAL_OBJECT` takes grants of the caller into a new object: memmgr finds each grant in the
caller's grant tree ([Per-Process Tracking](#per-process-tracking)) and moves the grants' frame
nodes off the record's frame list onto the object's, in the order the request names them, which is
the order of the object's pages. Each grant's link stays in that tree, marked sealed, and is freed
with its frame when the object retires, or by the sealer's teardown when that comes first. It seals
only grants that pass the quiescence check ([Reclamation](#reclamation)), so no capability but
memmgr's own reaches a sealed frame, no byte of it is retyped and no address space maps it: no
process can write a frame once it is sealed. The seal maps nothing: each frame keeps its grant's
descriptor, and every copy of it is the kernel's (Copies). A phys-class caller is refused, since a
device it programmed may still write the frames. The frames stay charged to the sealer's budget
node, which the object names, until the object is freed; procmgr seals the image objects the
instances of a binary share on a record of its own, its image store
([services/procmgr/README.md](../../procmgr/README.md#image-sharing) § Image Sharing). The object is
an arena node, found through the record index by the key of its handle
([ipc-interface.md](ipc-interface.md) § Object Handles) and listed on the sealer's record with its
node handle states ([Per-Process Tracking](#per-process-tracking)). A seal whose reply does not
reach the caller is undone: the frames go back onto the record's frame list under their region ids,
their links losing the sealed mark.

**Copies.** Every copy of an object page is the kernel's, from memmgr's capability on the frame that
holds it (`FrameDesc::cap_slot`; [Frame contents](#frame-contents)). An object's frames, and
memmgr's capabilities to them, stay the object's from the seal until the retire step that frees the
object (Release), which runs under G exclusive, for an object with neither handle state nor
attachment. Every copy runs under G, or under the stripe of the process whose attachment holds the
object, and an attachment goes only under its process's stripe: its `UNREGISTER_REGION`, or a
`PROCESS_DIED` call for the process, whose first call ends every lookup of its record
([Concurrency](#concurrency)). So no copy is in flight when its object retires, and none reads a
frame the pool has handed on. Each copy is one call, which the kernel continues between its batches
and which returns once every page is copied or fails. A copy into a run memmgr has just taken from
its pool (the write fault, `MAKE_PRIVATE`, `FILL_REGION`) fails only on a defect of memmgr's, and
then fails the request as its other failures do. A copy into a Memory capability the caller presents
(`OBJECT_READ`, `CAPTURE_CHUNKS`) the kernel also refuses for the caller's own reasons, a capability
without the map and write rights, revoked, or a range of it the kernel refuses, and the request is
answered `OUT_OF_MEMORY_BEST_EFFORT` ([ipc-interface.md](ipc-interface.md) § Label 31, § Label 35).
The copies, and the most one request copies:

| Copy | Held | Pages a request |
|---|---|---|
| A write fault in a private attachment (Faults) | the faulting process's stripe, G released | 1 |
| `MAKE_PRIVATE` (Make private) | G | `MAKE_PRIVATE_PAGES` (16), one a call |
| `FILL_REGION` (Read and fill) | G | `FILL_CHUNKS` (4) chunks of 16 |
| `OBJECT_READ` (Read and fill) | G | `OBJECT_READ_PAGES` (64) |
| `CAPTURE_CHUNKS` | G | `CAPTURE_SUPPLIED` (4) chunks of 16 |

**Release.** `OBJECT_RELEASE`, or the sealer's `PROCESS_DIED`, drops the object's handle state:
its key leaves the index, so every handle is refused from then on. Each attachment holds a
reference on the object, and the object is freed when it has neither. The request whose turn takes
the last of them away, whichever it is, queues the object, and memmgr retires it whole in the
retire step of that turn (§ Receive loop): each frame, at most `SEAL_OBJECT_MAX_GRANTS` of them,
retires through the quiescence check as a reclaimed frame does, pooled and uncharged from the
sealer's budget node, or deferred and still charged to it ([Reclamation](#reclamation)). A charge
keeps a budget node alive, so the node outlives the sealer while the object's frames are charged to
it.

**Attach.** `ATTACH_OBJECT` registers a region whose pages are the object's, from a first object
page on, or the zero object's. An attachment is a committed region whose commitment names its
origin ([Commit](#commit)), and is charged as a committed region of its length is, its pages,
its page-table reservation and the metadata pages its slots add (Metadata Arena), so a process
pays for every page it maps however many others map it. A private attachment is admitted and
promised as a committed region is, since a write to each of its pages can take a page. A shared
one is never writable and takes no page but its page tables, its metadata pages and the copies
`MAKE_PRIVATE` gives it (Make private): its pages count against the max of the budget node and its
ancestors, and only its page-table reservation and its metadata pages against the free pages
outside `promised`, so `promised` holds that reservation and no data page or metadata bound for it
but those copies. An attachment is never evicted, and is never resized or discarded, since its
pages are its object's; `UNREGISTER_REGION` and `PROCESS_DIED` detach it and release its
commitment as a committed region's (Commit, Shrink and release), a shared one's
holding no data page. An object's attachment may be executable, but never writable and executable
both, as a region may not be. An executable map needs a capability with the execute right, and a
leaf mapped through one lets a text write of `SYS_THREAD_WRITE_MEM` change its frame while no other
leaf maps it
([core/kernel/docs/memory-internals.md](../../../core/kernel/docs/memory-internals.md#leaf-grant)
§ Leaf Grant). So memmgr maps an object's pages into an executable attachment with the kernel's
shared-text mark, `MAP_SHARED_TEXT`
([core/kernel/docs/syscalls.md](../../../core/kernel/docs/syscalls.md#sys_mem_map-16)
§ `SYS_MEM_MAP` (16)), and the kernel refuses that write with `InvalidState` while the page maps
the object's frame, however few leaves map it. An attachment that is not executable maps its origin
through a capability with the map right alone (Faults), whose leaf the kernel refuses a text write
already. A zero-object attachment is never executable.

**Faults.** A read fault in an attachment, or a fetch fault in an executable one, maps its origin
read-only, and executable in an executable attachment, over the part of the faulting page's chunk
that no write has given a page of its own ([Chunk table](#chunk-table)): the object's pages there
that the frame holding the faulting page holds, in one map, or its zero frame at each page. memmgr
maps them through a capability it derives from its own with the map right alone, and the execute
right for an executable attachment, and deletes after the map; the kernel keeps the mapping. A leaf
records the write and execute rights of the capability it was mapped through as its grant (§ Leaf
Grant), so no leaf of an origin carries write, and `SYS_MEM_PROTECT` cannot make a frame others map
writable; a text write, which an executable leaf's grant admits, the frame's shared-text mark
refuses (Attach). A write to a private attachment gives the faulting page a page of its own, drawn
from the commitment as a committed region's fault draws its run (Commit, Faults) and recorded on its
chunk as any run is. For an object it is one page: the kernel copies the object page into it from
the object frame (Copies), which leaves no byte to clear; memmgr unmaps
the page's read-only leaf from the process, and maps the copy with the region's protection. For the
zero object it is the span a committed region's fault backs, zeroed, mapped once memmgr has unmapped
the span's leaves of its zero frame. The unmap invalidates each leaf on every CPU before it returns,
so no thread of the process reads the origin through a stale entry at a page that is then mapped
writable. A write to a shared attachment, and a fetch from one that is not executable, is declined
as its protection refuses it ([ipc-interface.md](ipc-interface.md) § Kernel-origin fault message).

**Mapping bound.** The kernel counts the leaves that map each frame up to 2^31 - 1 and refuses a
map that would take the count past it (core/kernel/docs/memory-internals.md §
[Frame Map Table](../../../core/kernel/docs/memory-internals.md#frame-map-table-mmframe_maprs)),
so a frame many address spaces map must stay under that count, or one attacher could make
another's read fail. Each attachment maps a page of its origin at most once. An object takes at
most `OBJECT_MAX_ATTACHMENTS` (2^30) attachments at once, and memmgr maps no object frame itself,
so an object frame carries at most 2^30 leaves, and besides them one pin for each receive thread
whose kernel copy reads the frame at once ([Frame contents](#frame-contents)), at most `MAX_CPUS`.
Each
zero-object attachment maps one zero
frame, which backs at most `ZERO_FRAME_SPAN` (2^30) pages of the attachments it is chosen for:
memmgr chooses the fullest whose span still takes the attachment's pages, and takes a new one only
when none does; a detach gives its pages back to the span. An attachment past either bound, an
object attached `OBJECT_MAX_ATTACHMENTS` times or a zero-object attachment longer than
`ZERO_FRAME_SPAN` pages, is refused with `LIMIT` ([ipc-interface.md](ipc-interface.md)
§ Label 28); a longer zero region is attached in several attachments.

**Make private.** `MAKE_PRIVATE` ([ipc-interface.md](ipc-interface.md) § Label 30), which procmgr
sends for a holder of its debug authority, gives each page of a range of a process's attachments
that still maps its origin a page of its own: the page a write fault in a private attachment
gives it (Faults), a copy of the object page or a zeroed page for the zero object, mapped with the
region's protection and recorded on its chunk. A debugger asks for it before it writes a
breakpoint into text the process maps from an object: the write is refused while the page maps the
object's frame (Attach), and once the page is the process's own it patches the process alone. A
private attachment promised its pages when it attached, and the copy draws one of them. A shared
one promised none, so each copy first promises a page, admitted as a committed region's pages are
against the free pages and the overcommit allowance outside `promised`, less the growth floor
outside the system reserve ([Commit](#commit)), and the copy then draws that page, so `promised`
and the attachment's release stay exact. The charge does not move, since the copy lies inside the
pages the attachment is charged for. A copy is never evicted, as no page of an attachment is, and
is freed with its attachment.

**Read and fill.** `OBJECT_READ` ([ipc-interface.md](ipc-interface.md) § Label 35) copies pages of
an object whose handle the caller presents into Memory caps it presents, through the kernel
(Copies); a process with no pager, procmgr among them,
reads an object so. `FILL_REGION` (§ Label 36) backs pages of the caller's own demand regions, or of
its private zero-object attachments, with copies of an object's pages, as a write fault backs a
page: the run selection, the charge to the caller's budget node, the page-table funding and the
chunk record are the fault's ([Demand faults](#demand-faults)), with the copy (Copies) in place of
the zero. A named page that holds data already is left as it is, so a repeated request,
after a failure part way or a lost reply, backs only the pages still holding none; a chunk the clock
has taken takes no run, and a request naming a page of it that holds no data is refused. The pages
are the caller's own, sharing no frame with the object, so the object can be released once the fill
replies.

**Checkpoint mark.** An object carries a checkpoint mark (`MemObject.checkpoint`) once procmgr's
`MARK_CHECKPOINT` (§ Label 37) sets it: procmgr marks the object it sealed from a complete
checkpoint of a quiesced process, presenting the account it sealed it on, and memmgr marks it only
when that account's badge is the record that sealed it
([docs/checkpoint-restore.md](../../../docs/checkpoint-restore.md#checkpoint) § Checkpoint). The
mark is set once, kept for the object's life, and read by `OBJECT_READ`; no label clears it.

**Zero frames.** A zero frame is a page taken from the free pool when no zero frame's span takes a
new zero-object attachment, which is refused when the pool cannot spare it, zeroed, and recorded
in an arena node on the ledger's list of zero frames. A request refused after it took the frame
gives it back to the pool; otherwise it is kept for memmgr's life and charged to no budget node,
as memmgr's metadata is. Since a zero frame is taken only when every other one's span is too full
for the new attachment, the zero frames grow only with the zero-object attachments standing at
once, each of which holds arena slots and page tables of its own.

---

## Memory pressure

memmgr tells processes how close the free pool is to the growth floor, so a process holding
memory it can give back (a cache) gives it back before a grant is refused. It acts on the level in
no other way: it only signals, and kills nothing.

**Levels.** The level is computed from the free pool's pages outside `promised` ([Commit](#commit)),
the runs on the pool's lists and on a cache included and a cache refill in flight and deferred pages
excluded (§ Per-CPU caches), against `pool_total`. It is `CRITICAL` at or
below the growth floor, the system reserve and, while chunks of uncommitted regions are swapped, the
restore headroom (§ Distribution policy; § Eviction, Restore headroom), where a grant charged to a
node outside the reserve is refused; `LOW` below `pool_total / PRESSURE_LOW_DIVISOR` pages; and
`NORMAL` otherwise. A worse level applies at once. A better one applies only once the free pool
clears that level's threshold by a hysteresis band of `pool_total / PRESSURE_BAND_DIVISOR` pages,
and at least one, so a pool that hovers at a threshold does not flip the level on every turn: the
level becomes the one the free pool less the band gives, and no worse than before. The constants are
tuning values proportional to RAM ([docs/limits.md](../../../docs/limits.md) § memmgr); the
computation is the host-tested `free-pool` module `pressure`.

**Signal.** A process registers a Notification cap and the bits to send on it with
`REGISTER_PRESSURE` ([ipc-interface.md](ipc-interface.md) § Label 11), one mask for a change of
the level and one for an opening of the draw room, each in the low 32 bits so the two fit the caps
node; the std runtime registers every process at start, with a bit for each. The cap sits in the
record's caps node ([Per-Process Tracking](#per-process-tracking)), so a process holds one slot of
memmgr's `CSpace`: a second
registration replaces the first and memmgr deletes the cap the first carried. `PROCESS_DIED`
deletes the cap before its teardown takes a frame of the process's back, since the cap keeps the
Notification, and the frame it was retyped from, alive ([Reclamation](#reclamation)).

Near the end of each turn of a receive thread, after the eviction step and before the cache refill
and the receive (§ Receive loop), memmgr recomputes the
level and the draw room ([Commit](#commit), Overcommit), and a change starts a pass over the
records in badge order ([Per-Process Tracking](#per-process-tracking)) that sends each registrant,
in one send, its level bits after a change of the level and its draw-room bits after an opening of
the draw room. The
send ORs the bits into the Notification and never blocks, so no client can hold memmgr, and bits not
yet taken coalesce: a registrant that wakes with its level bits knows the level changed at least
once, perhaps back to where it was, and with its draw-room bits that the draw room opened, and reads
the level and whether the draw room is open from `QUERY_PRESSURE`, which memmgr serves every
process and which carries no size (`QUERY_POOL_STATUS` reports them in `data[7]` and `data[16]` to
a process outside every session's tree). The
draw room's closing is signalled to no one. The host-tested `free-pool` module `pressure` decides
what a turn signals (`PressureState`), chooses the bits (`PressureBits`) and runs the pass
(`PressurePass`). A send that fails, to a cap the client revoked, is dropped.

**The pass.** A turn runs at most `PRESSURE_SLICE` steps of the pass, each a record visited
([docs/limits.md](../../../docs/limits.md) § memmgr), so the pressure step holds G for a bounded
time whatever the number of processes, and a pass over n records ends within about
n / `PRESSURE_SLICE` turns. While a pass runs, every turn's tail runs and the receive of a thread
whose turn left it running waits a bounded time (§ Receive loop), so the pass goes on with no
message arriving. The
pass keeps the badge it visited last and, for each kind of signal, the badge its pass started at; a
kind signalled again while its pass runs starts again from there, so every registrant is sent each
kind at least once after its last change, and the two kinds share the visits while both run, one
send carrying the bits of both. A record that goes mid-pass is sent nothing more; one that comes
mid-pass came after the change, and is sent it only when the pass reaches it.

---

## Eviction

Under memory pressure memmgr evicts cold pages it mapped as pager into a compressed store it keeps
in RAM, and restores them on the next fault on them. The store's pages are part of `pool_total`;
memmgr performs no device I/O ([Non-Goals](#non-goals)).

**Eligible pages.** memmgr evicts only pages it mapped as pager: the runs it backs on a demand
fault. It never evicts a granted frame, since a client holding a Memory cap to it may have retyped,
sent or DMA-mapped it; a page of a process whose budget node is a reserve node ([Distribution
policy](#distribution-policy)), since those processes free memory under exhaustion and must not
wait on a restore to do so; a page of a region registered with `REGION_NO_EVICT`
([`ipc-interface.md`](ipc-interface.md) § Label 7); a page of a memory-object attachment
([Memory objects](#memory-objects)), since its pages are its object's or a zero frame's, which
other address spaces may map; or a page of a process with no delegated address space, whose
accessed bits memmgr cannot read. A spawned thread's IPC buffer is a grant
([Userspace Memory Model § Page
Reservations](../../../docs/userspace-memory-model.md#page-reservations)), and init, memmgr and
procmgr have no pager, so eviction never reaches a page the kernel's non-restartable IPC-buffer
copies use.

**Committed pages.** With no swap slot registered ([Commit](#commit), Overcommit), memmgr evicts
only uncommitted pages (thread stacks, heap floors, `register_demand_paged` regions): evicting an
uncommitted chunk frees its frames less the store pages its contents take, while evicting a
committed chunk adds its pages to `promised` again and only takes store pages from the free pages
outside it. While a swap service has registered swap slots heap pages are evictable too, and the
allowance counts an evicted committed chunk's pages again ([Commit](#commit), Overcommit). A victim
of background eviction at `LOW` must raise the free pages outside `promised`. While slots are
registered no eviction changes the pages a commitment may still promise: an uncommitted chunk's
pages take swap the allowance no longer offers, and a committed chunk's join `promised` again. So an
eviction then raises the free pages outside `promised` only while a chunk's pages more in `promised`
keep it within the allowance, where the free pool, not `promised`, bounds those pages. A restore of
an uncommitted chunk and a reserve node's committed draw take any victim, since they need free
frames alone; eviction for frames takes a victim whose eviction frees a page above the committed
draws' floor, and while a committed draw is short any but an uncommitted chunk memmgr does not lend
(one of a record marked no-lend, or any while no swap slot is registered) before the restore
headroom the committed draws leave reaches the reserve, since its evictions lend the other
uncommitted chunks (Selection, Lent chunks, below).

**Selection.** While the pool's pressure level reads `LOW` ([Memory pressure](#memory-pressure)),
memmgr reclaims in the background until it reads `NORMAL`, and stops there. It also evicts for
frames: while the free pool does not cover `promised`, or a committed draw has found too few free
pages since the draw room last opened ([Commit](#commit), Overcommit), and the free frames stand at
or below the growth floor and the hysteresis band (or a demand chunk's pages, when the band is
less), it evicts in the background at either level, each evictable idle chunk whose eviction frees a
page above the committed draws' floor a victim (a committed chunk, an uncommitted one once the
restore headroom the committed draws leave has reached the reserve, and while a committed draw is
short any but an uncommitted one memmgr does not lend, an uncommitted one then lent: Lent chunks,
below), since the frames go to the committed draws, which `promised` keeps them for or which wait
for them, and to the restores. While the free pool covers `promised`
only the growth floor keeps a draw short, and a frame an eviction frees above the floor can go to
the next admission as well, so memmgr waits for a draw that found too few and stops when the draw
room opens. Otherwise it
does not reclaim in the background at `CRITICAL`: the free pages above the growth floor are gone, so
every frame an eviction frees past the restore headroom goes to the next admission, which a process
draining the pool makes before any victim faults. Eviction makes room for the processes that run
while memory is low; at `CRITICAL` only a restore or a committed draw evicts, for itself (Direct
reclaim, below), and the pool is otherwise left to the out-of-memory path (crashd's hold of a
declined fault, oomd's stop of a job). While the level reads `LOW` or `CRITICAL`, the main receive
thread waits for a message a bounded time and a receive thread runs a slice of the clock once the
sweep interval has passed since the last slice ended, however long that one took:
a hand walks the eligible regions of each process in turn, a bounded number of steps a slice
([docs/limits.md](../../../docs/limits.md) § memmgr gives the interval and the bounds). It takes
the processes in the order of their badges, through the record tree ([Per-Process
Tracking](#per-process-tracking)), which no lookup of the process index changes, so a pass
sweeps each process once whatever faults and grants land between its slices, and a hand whose
process is gone goes on at the next badge; `SWAP_TAKE`'s hand (below) takes them in the same order.
A pass
sweeps the records of a budget node only as often as the node's reclaim rate allows ([Distribution
policy](#distribution-policy), Floors and weights): at its first record in a pass the node's credit
grows by its rate over the greatest rate of a node the previous pass found a chunk of with no
accessed page since its sweep before, at most by a whole sweep, and the pass sweeps the node's
records when a whole sweep has built up, spending it, and otherwise passes each over in one step,
its accessed bits left for its next sweep. A node at its floor or below is never swept, and when the
previous pass found no such chunk every other node is: a pass that only ages the chunks of a fresh
spell of pressure notes their nodes, so the next pass is weighted as well. For each
span of up to 256 chunks it reads and clears the accessed bits with one `SYS_ASPACE_HARVEST`, which
splits each large leaf it finds accessed ([Superpage windows](#superpage-windows), Pressure), and
ages each resident chunk of the span with its two-bit age ([Chunk table](#chunk-table)): a chunk
with no accessed page in two sweeps is cold, and the slice posts one job for each cold chunk above
the floors of its node's chain ([Distribution policy](#distribution-policy), Floors and weights)
whose eviction raises the free pages outside `promised` at `LOW` (Committed pages, above), and for
each whose eviction frees a page above the committed draws' floor while memmgr evicts for frames
(Selection, above), as many as the compression worker has free job slots. Outside a short draw
(below) the slice
ends at the next such chunk, with the hand stopped there, and the next slice resumes at it, so the
clock passes over no chunk that background eviction would take, and a sweep of a node takes each
cold chunk it finds, so a node's weight sets how long its chunks stay idle before the clock takes
them (Floors and weights there). The cold chunks past the stop in its span are found all the same,
and kept for direct reclaim with the other victims the slice posts no job for (below). The span the
stop lies in is swept whole all the same, since its harvest cleared the accessed bits of every chunk
in it; the slice that resumes reads the bits of those chunks again, an access resetting a chunk's
age and none leaving it as the sweep left it, so no pass ages a chunk twice. While the hand is
stopped, the clock ages no chunk: it waits on at most the two jobs in flight
([docs/limits.md](../../../docs/limits.md) § memmgr, `JOB_SLOTS`), each one chunk's compression in
the worker (Compression worker, below), which a receive thread drains at its next turn, the main
thread's bounded wait bringing one, and the next slice resumes once a slot is free, at most a sweep
interval later. So under pressure a pass lasts as long as its evictions. A chunk evicted, faulted in
or unmapped before the slice resumes, or a process gone, moves the hand on as at any slice. A victim
background eviction takes also takes the place of one it does not once the slice's list is full, and
while memmgr evicts for frames, a victim whose eviction frees a page above the committed draws'
floor takes the place of one the slice found before it whose eviction does not, so the chunks a
committed draw needs are not crowded out by those it does not. While a committed draw is short (a
draw found too few free pages since the draw room last opened, so memmgr evicts for frames), a slice
also finds the chunks with no accessed page in one sweep, the older of those whose eviction frees a
page above the committed draws' floor (every chunk but an uncommitted one memmgr does not lend,
short of a full restore headroom the committed draws leave: Lent chunks, below) taking the place of
the younger, and posts, beside the cold chunks, a younger one whose eviction frees a page above the
committed draws' floor for each demand chunk's pages the draw room lacks, less those already in
flight: one, while the room
is short, since a held draw needs at most a chunk's pages, and another once that one's store pages
leave the room short still. Such a slice gives its job slots to the victims it found highest first
by whether their eviction frees a page above the committed draws' floor, then by age up to cold,
those alike in the order the sweep found them, so the draw's need overrides the sweep's order across
budget nodes within the slice, and it does not stop at a
cold chunk it has no job slot for, so a hand stopped before the draw turned short sweeps on. That
bends the weighting of Floors and weights only as far as the draw needs: the nodes' reclaim rates
still decide which nodes a pass sweeps, and so which chunks a slice can find at all, and a short
draw lasts only until the draw room opens. Outside a short draw a slice gives its job slots to the
victims in the order it found them. When a whole pass of the clock has ended since the draw was
found short, and since a slice last found such a chunk with no accessed page in a sweep that
eviction would take (one above the floors of its node's chain, and not kept from it as below),
without finding one, a slice finds every resident chunk, those accessed since the last sweep too,
and posts one of them the same way. Neither takes the chunk the held draw's fault backs, nor a
committed or lent chunk restored while the draw is short, a bounded number of them, the oldest
giving way
([docs/limits.md](../../../docs/limits.md) § memmgr): a chunk taken again once its entry gave way is
restored once more and protected again, so the overflow costs a restore and no more. The draw room's
opening ends all of this. So a held commit overrun waits for no chunk to turn cold: while a
chunk is evictable it waits at most two passes of the clock and one compression, where the
writer, keeping its committed chunks accessed, would otherwise hold it until oomd stops the job with
swap free. A short draw's commitment was admitted against the allowance, which counts the swap a
committed chunk's eviction takes, and a job slot is free, so taking a chunk accessed since the last
sweep there breaks no promise and costs that chunk one restore fault, a lent chunk's a committed
draw. The victims a slice finds and
posts no job for are kept, a bounded number, for direct reclaim, each in a free entry of the list,
and a victim found while the list is full is not kept; at `CRITICAL` a slice finds the chunks with
no accessed page in one sweep.
A slice ends at the end of a pass, or at a stop as above, so no pass ages a chunk twice. The granule
is the chunk: one unmap and one restore fault per chunk, over every run on its run list.

**States.** memmgr unmaps a victim chunk with `SYS_MEM_UNMAP`, leaving its page tables, maps its
runs into the job slot's input window of its own address space, and the chunk is evicting while the
compression worker stores its pages. A fault on an evicting chunk maps the same runs back and
cancels the eviction: the job's completion is then stale, since the chunk's entry names the job slot
of the eviction in flight. Once stored, the chunk is compressed: its runs return to the free pool
and its entry's link holds the head of its store-run list. An all-zero page takes no store space,
and a chunk whose every page is zero takes no store page. A stream that would take as many pages as
the chunk's backed pages gains nothing. While the disk tier takes one (a swap service is registered,
and more of its slots are free than raw chunks wait for one), the chunk is then raw: its runs stay
on its entry, mapped nowhere, until the swap service takes it for a slot ([Disk tier](#disk-tier),
Write-out), and a fault on it maps the same runs back, as on an evicting chunk. Otherwise memmgr
maps the runs back, and the chunk stays resident. A raw chunk keeps its frames and their charge
until its write ends, and only then frees them and counts as swapped. A slot was free for each raw
chunk when it became raw, but `SWAP_TAKE` takes compressed and raw chunks in one walk and a new
registration can lower the slots, so a raw chunk can wait, its frames held, until a slot is free
again or a fault maps it back.

A fault on a compressed chunk is restored in the fault arm within the turn, since the restore is
bounded by one chunk's decompression. A restore is not admitted against the max of the node or of
any ancestor for its pages, since the node stays charged for its evicted pages; a page-table
donation its map needs is admitted as any other ([Client page-table
funding](#client-page-table-funding)), and declined with code 10 at the max or 9 at the growth
floor, unless the chunk is a committed region's, whose reservation carries it ([Commit](#commit),
Faults). A restore of an uncommitted chunk not lent passes `F - R >= want` after the deferred
recheck ([Distribution policy](#distribution-policy), System reserve), with want the chunk's backed
pages and R the system reserve for a node outside it and 0 for a reserve node. F is the free frames
while a swap service has registered slots, and otherwise U, the free pages outside `promised`
([Commit](#commit), Promised), the RAM test of an uncommitted demand run, so every promised page
keeps its frame. With slots, a restore takes frames and no promise, since the allowance offers again
the swap its pages took, and U can stand below the growth floor (Restore headroom, below). The test
reads R, not the growth floor, so the restore draws on the restore headroom. When the free pages do
not admit it, memmgr reclaims directly (Direct reclaim, below), and declines the restore with code 7
only when that does not make room, the chunk staying compressed and its store kept. A restore of a
committed chunk, which only registered swap slots let memmgr evict, or of a lent chunk is a
committed draw instead ([Commit](#commit), Overcommit; Lent chunks, below): a committed chunk's
draws from `promised`, and either is declined with code 11 when it finds no frame. The chunk is the
granule, so a restore is never clamped to part of a chunk. memmgr takes runs covering exactly the
chunk's backed pages (no run spans an unbacked page of a chunk backed in parts), selected as a
demand fault selects ([Demand faults](#demand-faults), run selection only), and records them on the
chunk as its run list, the chunk restoring and its store runs kept on its entry: the admission, the
selection and the record are one section of G. With G released, memmgr maps the chunk's store runs
at the receive thread's chunk window ([Receive threads](#receive-threads)), decodes the chunk's
pages into the thread's chunk buffer, decompressing each stored page and zero-filling each all-zero
page, and has the kernel write every byte of every page of each run from it ([Frame
contents](#frame-contents)) before it maps the run into the process, a page-table donation the map
needs taking G for the donation alone, as a demand fault's map does. That full write replaces the
hand-out clear of [Frame contents](#frame-contents), so no byte of a run's earlier owner reaches the
process. Under G again, memmgr returns the store runs to the free pool and marks the chunk resident
on its runs, then resumes the thread. A fill or a map that fails undoes the record instead: each run
unmapped and back in the free pool, the chunk compressed on its store runs as before. A stream that
does not decode, which only a corruption of memmgr's memory makes, declines the fault with code 9
and detail 0, the chunk staying compressed. A restore that runs with G released meets no other on
its chunk: a fault and a `MAKE_RESIDENT` hold the chunk's process's stripe, as a `SWAP_RESTORE`
does once it has resolved its chunk ([Concurrency](#concurrency)), and eviction and a write-out pass
over a restoring chunk. Restores of different processes' chunks fill at once, each in its own
thread's window and buffer. A remap of an evicting or raw chunk (above) runs under G whole.

**Direct reclaim.** A restore the free pages do not admit evicts victims itself, in its turn, before
it is declined: the kept victim of the greatest age first, checked again as resident, eligible,
unaccessed for at least one sweep, and above the floors of its node's chain, and its pages' accessed
bits read once more (`SYS_ASPACE_HARVEST`), since its age is the one the last sweep over it
recorded: a set bit resets its age and passes it over. So direct reclaim never takes a chunk
accessed or restored since the last sweep, and two processes cannot trade one chunk turn after turn;
only background eviction takes one, for a short committed draw once a whole pass has found no other,
and never a committed or lent chunk restored while that draw is short (Selection, above). Any
eligible process's chunk may be taken, the faulting process's own included. For each, memmgr unmaps
the chunk, maps its runs at the input window of a synchronous slot of its own, compresses it into
that slot's output buffer with a hash table and a page buffer of its own, so it shares nothing with
the worker, unmaps the window, takes the store pages, writes the stream and swaps the chunk, whose
runs return to the free pool in the same turn; a stream that gains nothing keeps the chunk raw, or
maps it back, as above (States). It stops when the restore is admitted, or after a bounded number of
victims ([docs/limits.md](../../../docs/limits.md) § memmgr), and the restore is then declined with
code 7. The store pages a victim takes can dip below the reserve for the rest of the turn, where no
other admission runs, and each victim kept leaves more free pages than it took. Only a restore and a
committed draw ([Commit](#commit), Overcommit) reclaim directly: a first touch of an unbacked page
of an uncommitted region grows its node's charge, and at the growth floor that growth stays the
out-of-memory path's, while a restore returns pages its node is charged for already and a committed
draw takes pages its commitment was charged and promised. Compression in a receive thread costs a
restore's turn at most that bound's compressions, on a fault that would otherwise be declined;
background eviction compresses in the worker, so its latency lands on no fault or grant.

**Restore headroom.** While chunks of uncommitted regions are swapped, a charge to a node outside
the reserve leaves a restore headroom H free above the reserve R: their swapped pages, and at most
R, so it is admitted when `U - R - H >= want` with `H = min(swapped - committed_swapped, R)`, and
the level is `CRITICAL` at or below `R + H` ([Memory pressure](#memory-pressure)). A restore of an
uncommitted chunk not lent is admitted against R alone (States, above), so it draws on H; while
slots are registered it reads the free frames, since the allowance can bound U, and then the
evictions that raised H freed frames and left U where it was. A committed chunk's restore is a
committed draw, from `promised` ([Commit](#commit), Overcommit), so its pages raise no H. Without H,
the frames background eviction frees at `LOW` go to a process draining the pool, whose grants are
never victims, and by `CRITICAL` the evicted chunks of idle processes, a filesystem driver's thread
stacks woken by the pressure signal among them, find neither a free page nor a victim, and their
faults are declined. With H, the restores of up to R swapped pages find their frames whatever a
drainer took, and direct reclaim covers the rest. The cost falls on growth: each uncommitted chunk's
eviction raises H by its pages and frees them less its store pages, so eviction gives growth no page
until H reaches R, and a committed draw none but through the chunks lent to it (Lent chunks, below);
a committed chunk's eviction moves no H. A raw chunk moves neither H nor the free pages until its
write ends: mapping its own frames back needs none. With nothing swapped H is 0, and every admission
and level is as it is without eviction. H is at most R, a sixty-fourth of the pool, so `LOW`'s
threshold stays above `CRITICAL`'s. `QUERY_POOL_STATUS` reports `R + H` as `growth_floor_bytes`
([ipc-interface.md](ipc-interface.md) § Label 6). The computation is the host-tested `free-pool`
function `budget::growth_floor`.

**Lent chunks.** While a swap service has registered swap slots and a committed draw is short,
eviction is made for it (Selection, Direct reclaim, above), and an eviction of an uncommitted chunk
made then lends the chunk to the committed draws while their restore headroom
`H_d = min(U_s - lent, R)` is short of R, with `U_s` the swapped pages of uncommitted regions
(`swapped - committed_swapped`) and `lent` those of the lent chunks. With no slot registered a
committed draw reads no floor, so a loan would open it nothing, and none is made; a registration is
never withdrawn, so a lent chunk's restore always reads the draw room above a floor. A lent chunk
counts in H as any uncommitted chunk does, so growth's floor stays `R + H` and a lent eviction
gives growth no more than another gives it. The committed draws read the floor `R +
H_d`, at most the growth floor, which leaves the lent pages out, so a lent eviction opens the draw
room by the pages it frees, its backed pages less its store pages. Lending goes on past `H = R`
while `H_d < R`; once `H_d` reaches R an uncommitted chunk's eviction frees pages above both floors,
and none is lent. No chunk of a process that declared itself undebuggable is lent: the restore of a
lent chunk that memmgr declines with code 11 waits in the crash service's hold, while one is
registered ([crashd Operation](../../crashd/docs/operation.md#hold) § Hold). The crash service
itself is such a process, and the one whose faults memmgr redirects to no hold, so a decline would
end it. The others are held as any process is, but the crash service can wait on them
([docs/fault-handling.md](../../../docs/fault-handling.md) § Crash Reports, Uncovered processes),
and the hold of one would delay it. So procmgr marks the record no-lend at the declaration, before
it removes the crash binding, and at the restore of a checkpoint that declared it, before its entry
is inserted (`MARK_NO_LEND`, [ipc-interface.md](ipc-interface.md) § Label 38). The mark unlends each
chunk of the record lent already, a bounded walk a request, procmgr asking again until memmgr
reports the walk done, so its pages count in `H_d` again and its restore draws on H; an uncommitted
eviction of a marked record's chunk opens the draw room only once `H_d` reaches R, short draw or
not. A lent chunk's restore is a committed draw: it reads the draw room above `R +
H_d`, is declined with code 11 when it finds too few pages, and its chunk is protected from
background eviction after the restore while a draw is short (Selection, above). Lending moves
nothing else: `promised`, `committed_swapped`, the allowance and the free pages outside `promised`
are as they are for a chunk not lent. A chunk stays lent while it is evicted (compressed, raw,
writing, on disk or lost), its pages counted in `lent` while it holds no frame of its own, and stops
being lent when it is resident again or freed with its region. The cost falls on the lent chunk's
owner, whose restore waits on the draw room with the committed draws rather than drawing on H, its
fault held by the crash service on code 11 until the room opens; a
process draining the pool with grants still cannot take the frames a lent eviction freed, since
growth's floor counts the lent pages. `QUERY_POOL_STATUS` reports `lent` in `data[30]` and the draw
room above `R + H_d` in `data[16]` ([ipc-interface.md](ipc-interface.md) § Label 6). The rule is the
host-tested `free-pool` ledger's (`Ledger::begin_evict`, `lends`, `mark_no_lend`, `draw_floor` and
`restore_draws`).

**Compression worker.** Compression runs in one raw `no_std` thread of memmgr, at the top of the
fair class (`ipc::sched_policy::MEMMGR_WORKER_PRIORITY`), below the receive threads' priority. It
touches no ledger state: it waits on a Notification, takes each job a receive thread posted,
compresses the chunk from the slot's input window into the slot's own output buffer in memmgr's
image, and marks the slot done. A fault can map the chunk back, writable, while the worker reads it
(States, above), so the worker copies each page once into a buffer of its own and compresses the
copy ([docs/coding-standards.md](../../../docs/coding-standards.md) § Peer-Writable Memory); the
stream of a chunk mapped back is stale and is dropped. A slot's state word, written with release
and read with acquire ordering, hands the slot's buffer from one thread to the other. A receive
thread drains the done slots at each turn: it unmaps the input window, takes exactly the store pages
the stream needs from the free pool, has the kernel write the stream into them
([Frame contents](#frame-contents)), and swaps the chunk. No
Notification can wake a receive on an endpoint, so while a job is in flight the main thread's
receive waits a bounded time ([docs/limits.md](../../../docs/limits.md) § memmgr), and a receive
with no job in flight and no reclaim waits for a message as before. The compressor is LZ4-class,
`no_std`, and written in the tree (`memmgr-free-pool`'s `compress.rs`), as is the stream format
(`store.rs`): each backed page as a two-byte header and the page compressed, raw, or, for an
all-zero page, nothing. When memmgr cannot start the worker at boot it evicts nothing.

**Accounting.** The identity `system_ram == kernel_reserved + pool_total` holds across eviction and
restore, with `pool_total = free + deferred + Σ records + metadata + store`, where `store` is the
pages the compressed store holds, and `Σ records` counts a grant's runs while memmgr zeroes them,
before its record holds them (§ Concurrency, A grant's zero). `QUERY_POOL_STATUS` reports each
term, the records' pages as `held_bytes` and the metadata's as `metadata_bytes`, so a page in none
of them shows
([`ipc-interface.md`](ipc-interface.md) § Label 6). The worker's thread and Notification are
memmgr's metadata. A budget node stays charged for its evicted pages: a charge counts logical pages,
resident and swapped. A raw chunk's runs stay in its record's terms until its write ends.
`QUERY_POOL_STATUS` reports the store's size and the swapped pages' size, and `QUERY_MEMORY_USAGE` a
process's resident and swapped pages apart ([`ipc-interface.md`](ipc-interface.md)). The swapped
pages count every evicted chunk that holds no frame of its own: compressed, writing, on disk and
lost, a raw chunk once its write ends ([Disk tier](#disk-tier)), and `QUERY_POOL_STATUS` reports
the lent chunks' part of them apart (Lent chunks, above).

**Debugger reads.** `SYS_THREAD_READ_MEM` fails on a page that is not present and does not ask the
pager
([`core/kernel/docs/syscalls.md`](../../../core/kernel/docs/syscalls.md#sys_thread_read_mem-60) §
`SYS_THREAD_READ_MEM`). A debugger or crash service that gets that failure on a page of an evicted
chunk, or on a page of an attachment the process has not touched, asks procmgr, through the debug
authority, to make the range resident (`MAKE_RESIDENT`,
[procmgr's IPC interface](../../procmgr/docs/ipc-interface.md)); only a holder of the debug
authority may ask, and memmgr takes the request from procmgr alone
([`ipc-interface.md`](ipc-interface.md) § Label 21). memmgr restores each compressed chunk of the
range, and maps back each evicting or raw one; either counts as an access in the chunk's age. Over a
page of an attachment with no copy of its own it maps the origin, read-only, as a read fault does
([Memory objects](#memory-objects), Faults), which takes no page and no new charge. It walks only
the chunks that have an entry, and each chunk of an attachment, and one request makes at most a few
chunks resident and visits at most a bounded number ([docs/limits.md](../../../docs/limits.md) §
memmgr); its reply says where it stopped, and the reader asks again from there, so a request's turn
delays the faults and grants behind it no more than a few restores would. The reader then retries
its read. The request restores, maps and backs nothing else: a page of an ordinary region no fault
has backed stays not present, since a read fault there would take a fresh zeroed page. memmgr reads
no swap slot and waits on no swap service, so a chunk on disk it asks the swap service for: when the
swap service registered a want Notification, memmgr posts the chunk's slot word to a short list the
swap service takes (`SWAP_WANTED`), sends on the Notification, and replies that the range is pending
at that chunk; the swap service reads the slot and restores the chunk ahead of a fault, and the
reader, after a pause, asks again. After about a second of pauses a reader asks on from where
memmgr's walk stopped, past the chunks on disk, so a swap service that is down or cannot read the
slot leaves their pages not present and the rest of the range resident. A lost chunk, and a chunk on
disk with no swap service to ask, are passed over; a page of either stays not present
([Disk tier](#disk-tier)).

**Residency counts.** A holder of the debug authority asks procmgr how a range of a process's pages
lies across these states (`QUERY_RESIDENCY`, [`ipc-interface.md`](ipc-interface.md) § Label 39), and
memmgr takes the request from procmgr alone: it counts the range's pages resident, evicting, raw,
compressed, writing, on disk and lost, each page by its chunk's backed mask and state, and the pages
that hold no data or lie in no region, and changes nothing. The walk is `MAKE_RESIDENT`'s with
nothing restored: it visits only the chunks that have an entry, at most a bounded number per request
([docs/limits.md](../../../docs/limits.md) § memmgr), and the reply says where it stopped, from
which the reader asks again; each request's part is counted at one instant, a range counted over
several requests is not. svctest's `memmgr_swap_raw` phase counts its fixture's chunks on disk this
way.

---

## Disk tier

A compressed chunk, or a raw one ([Eviction](#eviction), States), can leave memory for a swap slot
the swap service holds on disk ([#43](https://github.com/kottlerg/seraph/issues/43)). memmgr
performs no device I/O and waits on no peer: the swap service drives every step over memmgr's swap
labels, and a fault on a chunk on disk is redirected to it by a fault reply
([`ipc-interface.md`](ipc-interface.md) § Labels 22 to 26). The labels are served only on the swap
authority, a SEND on memmgr's endpoint badged with a client badge carrying `SWAP_AUTHORITY` over
identity 0, which init mints and svcmgr publishes seed-only as `memmgr.swap`.

**Slots.** `SWAP_REGISTER` names the swap service's restore endpoint and how many slots its
partition holds. A slot holds one chunk, at the slot's index times a chunk's bytes into the
partition, so any free slot holds any chunk, whatever it compresses to. memmgr owns the slots: a
slot map grown a page at a time as far as the highest slot taken, in a window of memmgr's own
address space ([docs/limits.md](../../../docs/limits.md) § memmgr), maps each taken slot to its
chunk's disk node and threads the free slots on a list, so a slot is taken and freed in constant
time and the swap service keeps no table. The map's pages leave the pool for good and stay in its
total as memmgr's metadata, as the process index's pages do. A registration replaces
the one before it and ends the write in flight, since a new swap service knows nothing of its
predecessor's; the chunks on disk stay, so a restarted swap service restores every one of them.
`SWAP_LOST` says that the partition is lost: no slot is free until the next registration, so A falls
by their pages and nothing is written, while the registered count and the taken slots stay.

**Write-out.** `SWAP_TAKE` takes the next compressed or raw chunk: a hand over every process's
regions, walking only the chunks that have an entry, a bounded number of steps a request. memmgr
copies the chunk's stream from its store runs, or a raw chunk's backed pages in page order from its
runs, into a buffer of its own, seals it there, takes a slot and a disk node, and only then copies
the slot's bytes into the swap service's buffer, a Memory cap the request carries, which the kernel
writes from memmgr's buffer, the end of the last page past the bytes zeroed first
(`SYS_MEMORY_WRITE`, [`core/kernel/docs/syscalls.md`](../../../core/kernel/docs/syscalls.md) §
`SYS_MEMORY_WRITE` (83); [Frame contents](#frame-contents)). No memmgr frame leaves memmgr, and the
write neither faults nor blocks memmgr: the kernel reads memmgr's own buffer, and a cap the swap
service revoked first is refused, which declines the take. One `SWAP_TAKE`'s time in a memmgr
receive thread is bounded by that walk, one copy of at most a chunk's bytes, one seal of them, and
one copy of the sealed bytes, the order of a chunk's restore. The chunk is then writing: its store
runs, or a raw chunk's runs, stay on its entry until `SWAP_DONE` ends the write. A written chunk is
on disk and those runs return to the free pool, a raw chunk's pages then counting as swapped; an
unwritten one is compressed, or raw, again on them. A fault on a writing chunk restores it from its
store runs, or maps a raw chunk's runs back, and cancels the write; its slot is freed only at
`SWAP_DONE`, so a late write never lands on a slot taken since.
One write is in flight at most, and a `SWAP_TAKE` beside it is refused, so a registration ends it in
one step, whatever the slot map holds; the swap service writes one slot at a time as its block
driver serves it.

**Encryption.** A slot holds the chunk's stream encrypted and authenticated with ChaCha20-Poly1305
(`shared/crypto`) under a 256-bit key memmgr draws from `SYS_GETRANDOM` at start, followed by the
16-byte tag. A raw chunk's pages can fill the slot, so its slot holds the sealed pages alone and
memmgr keeps the tag, on the chunk's entry. The key is in memmgr's memory only and is never sent:
the swap service and the disk see only ciphertext. The nonce is a 64-bit counter memmgr never
repeats within a boot, recorded on the chunk's disk node, so a slot's bytes open only as the seal
memmgr last made of the chunk that holds it: another chunk's bytes, an older seal, or any change
fail the tag. A failed key draw leaves the disk tier off: `SWAP_REGISTER` is refused. The rule is
[docs/storage.md](../../../docs/storage.md) § Encryption Placement's.

**Read-back.** A fault on a chunk on disk replies `FAULT_REPLY_REDIRECT` naming the swap service's
endpoint ([docs/fault-handling.md](../../../docs/fault-handling.md) § Reply), with the slot word as
the redirect word: the slot, its byte count, and the generation of the seal it holds, the low bits
of its nonce counter. The word's 16-bit length field holds the byte count less one, so it names
every count from 1 byte to a full slot's 65536, a raw chunk's sixteen pages. The faulting thread
stays fault-blocked, and the swap service reads the slot and hands memmgr its bytes and the word
with `SWAP_RESTORE`, then resumes the thread. A word whose slot holds no chunk on disk, or one under
another seal, was made for a use of the slot that ended (the chunk restored, by another thread's
fault or ahead of one, or torn down, and the slot taken again since): memmgr replies `RESTORE_STALE`
and changes nothing, and the swap service resumes the thread, which faults again and is served as
the chunk now stands. So a late or repeated request never reaches a chunk it was not made for, and a
tag failure is always the failure of the chunk's own slot. memmgr resolves the word under G, then
releases G and moves to the stripe of the chunk's process ([Concurrency](#concurrency)), maps the
buffer read-only at the receive thread's chunk window, copies the bytes into the thread's chunk
buffer, and checks the tag there, so the check and the decryption read one snapshot, and every
receive thread opens a slot at once. Under G again it checks the word once more, since the slot may
have been freed, or taken again, while G was released, and replies `RESTORE_STALE` then, as above.
A good slot is restored as a compressed chunk is ([Eviction](#eviction), States), a stream decoded a
page at a time into the buffer's last page, which no stream reaches, and a raw chunk's opened pages
copied whole into the new runs: admitted, with direct reclaim, its pages written whole into new runs
and mapped with G released, its slot and disk node freed. A restore memmgr cannot make is declined
with that restore's code, and the chunk stays on disk. One a held fault waits on that it cannot make
for want of memory, with a hold registered ([ipc-interface.md](ipc-interface.md) § Label 41), is
`RESTORE_STALE` instead, the code left on the chunk's disk node: the swap service resumes the
thread, whose next fault memmgr redirects to the hold with the code, once, so the fault after a
resume from the hold goes to the swap service again. The request says whether a fault waits on it,
and one made ahead of any leaves no code, which would answer a fault that comes at any later time. A
tag failure makes the chunk lost, its slot freed: the reply carries the decline word of code 12 with
detail 1, which the swap service forwards the held fault with, so the faulting thread is killed, as
every later fault on the chunk is. A fault on a chunk on disk with no swap service registered is
declined with code 12 and detail 0. Detail 2 is the swap service's own: it could not read the
chunk's slot, and it forwards the held fault with it; the chunk stays on disk. A redirect for which
memmgr's `CSpace` has no slot for the copy of the swap service's endpoint it names (§ Receive loop)
is declined with code 12 and detail 3, and the chunk stays on disk. memmgr produces details 0, 1 and
3. `SWAP_RESTORE` names a slot word, which `SWAP_TAKE`'s reply also carries, not a fault, so the
swap service may also restore ahead of one, as it does for a debugger's `MAKE_RESIDENT` or procmgr's
`CAPTURE_CHUNKS` of a chunk on disk: memmgr posts the chunk's slot word to a list of at most
`SWAP_WANTED_WORDS` words, sends on the Notification the swap service registered for it, and the
swap service takes the words with `SWAP_WANTED` ([Eviction](#eviction), Debugger reads).

**Read-back is serial.** virtio-blk keeps one request in flight
([virtio-blk README](../../drivers/virtio/blk/README.md)), and one driver instance serves the root,
data and swap partitions of a disk, so a restore's read waits behind the request in flight (a
slot's write-out, or a filesystem request), and restores are served one after another.

**A system sleep.** The tier pauses while the swap disk's driver is suspended, with no request to
memmgr or the swap service: from its `SUSPEND` to its `RESUME` the driver leaves what it receives in
its queue ([docs/power-management.md](../../../docs/power-management.md) § What a client sees), so
the swap service's transfers wait there. No byte reaches a slot or leaves one. One chunk at most is
writing meanwhile, its slot taken and its runs kept, and no `SWAP_TAKE` follows it; a fault on it is
served from those runs. A fault on a chunk on disk waits at the swap service until the read after
the wake. memmgr waits on neither, so it serves every request, and compression, direct reclaim and
oomd go on freeing memory; only the write-out does not.

No process a wake runs through may wait on such a fault, or be refused memory while the pool stands
at the growth floor and nothing can leave for disk. Each is therefore a reserve node, whose chunks
are never evicted: devmgr, svcmgr, vfsd, the root mount's filesystem driver, the `block` drivers,
the IOMMU driver, whose next instance the wake starts, swapd, acpid and pwrmgr. memmgr and procmgr
are reserve nodes too, and have no pager. The `tpm` and `rtc` drivers are kept
through a sleep outside the reserve: devmgr suspends them before the disks and resumes them after,
so neither has work to do while a disk is held.

**Accounting.** A writing chunk's store runs stay in `store`, and a raw chunk's runs with its
record, until the write ends; an on-disk or lost chunk holds no page of `pool_total`. The swapped
pages count every evicted chunk, a raw one once it is written, and the budget node stays charged for
its pages throughout, until a restore or a teardown; a lost chunk's charge goes with its region.
`QUERY_POOL_STATUS` reports the pages on disk and the free slots apart
([`ipc-interface.md`](ipc-interface.md) § Label 6). The free slots and the chunks evicted and not on
disk give the overcommit allowance ([Commit](#commit), Overcommit). A disk node is an arena slot,
and the slot map's pages are memmgr's metadata.

---

## Failure Modes

| Failure | Cause | Caller observation |
|---|---|---|
| `OUT_OF_MEMORY_CONTIGUOUS` | No free run satisfies `REQUIRE_CONTIGUOUS`, or the grant would take a page `promised` holds, or the growth floor by a charge to a node outside the system reserve | Reply with error label; caller may retry without the flag, or fail |
| `OUT_OF_MEMORY_BEST_EFFORT` | The pool's free pages do not cover `want_pages`, or the grant, or a committed registration or growth, would take a page `promised` holds, or the growth floor by a charge to a node outside the system reserve ([Commit](#commit)) | Reply with error label; caller treats as system-wide RAM exhaustion |
| `LIMIT` | `want_pages`, or a committed registration's or growth's charge, would take the subtree of the budget node it is charged to (the caller's own, or with `REQUEST_CHARGE_NODE` the handle's), or of an ancestor, over its max | Reply with error label; caller treats as that node's budget refusing, not as RAM exhaustion |
| `QUOTA` | Tracking-metadata arena could not grow (system RAM exhausted), or the kernel refused to zero a selected run ([Frame contents](#frame-contents)) | Reply with error label; caller treats the arena's failure as system-wide RAM exhaustion |
| `TOO_MANY_PROCESSES` | A process record, its caps node or its budget node could not be allocated (system RAM exhausted) | `REGISTER_PROCESS` from procmgr fails; procmgr handles this as a process-creation failure |

memmgr never panics on allocation failure. The caller's response policy
(panic, retry, fail the operation) is its own concern; for std-built
services the heap allocator returns null, std's abort path traps, and the
terminal fault tears down the whole process (see
[`docs/userspace-memory-model.md`](../../../docs/userspace-memory-model.md#byte-heap)
§"Byte Heap").

---

## Non-Goals

- **Disk I/O.** The eviction store ([Eviction](#eviction)) is compressed
  RAM inside `pool_total`. Its disk tier ([Disk tier](#disk-tier)) is a
  separate swap service's, which reads and writes the slots; memmgr performs
  no device I/O and waits on no swap service. memmgr evicts only pages it
  mapped as pager, never a grant, a page of a process whose budget node is a
  reserve node, a no-evict region, or a memory-object attachment.
- **Live migration.** memmgr does not relocate pages held by a live
  process to defragment the pool. Defragmentation depends on processes
  exiting (or calling `RELEASE_MEMORY_CAPS`) and the merges of the runs they free.
- **MMIO and IOMMU memory caps.** Out of scope; see
  [`docs/device-management.md`](../../../docs/device-management.md).

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/userspace-memory-model.md](../../../docs/userspace-memory-model.md) | System-wide memory ownership and memory-cap contract |
| [docs/process-lifecycle.md](../../../docs/process-lifecycle.md) | Process-death notification flow that drives reclamation |
| [docs/capability-model.md](../../../docs/capability-model.md) | Memory cap rights, derivation tree, revocation |
| [memmgr/docs/ipc-interface.md](ipc-interface.md) | Wire shape of `REQUEST_MEMORY_CAPS`, `PROCESS_DIED`, etc. |

---

## Summarized By

[abi/process-abi/README.md](../../../abi/process-abi/README.md),
[Capability Model](../../../docs/capability-model.md),
[Device Management](../../../docs/device-management.md),
[Fault Handling](../../../docs/fault-handling.md),
[Memory Model](../../../docs/memory-model.md),
[Power Management](../../../docs/power-management.md),
[Process Lifecycle](../../../docs/process-lifecycle.md),
[Storage](../../../docs/storage.md),
[Userspace Memory Model](../../../docs/userspace-memory-model.md),
[runtime/ruststd/README.md](../../../runtime/ruststd/README.md),
[Crash Block Format](../../crashd/docs/block-format.md),
[Core Format](../../crashd/docs/core-format.md),
[devmgr Responsibilities and Capabilities](../../devmgr/docs/responsibilities.md),
[Filesystem Driver Protocol](../../fs/docs/fs-driver-protocol.md),
[services/gdbstub/README.md](../../gdbstub/README.md),
[services/memmgr/README.md](../README.md),
[memmgr IPC Interface](ipc-interface.md)




