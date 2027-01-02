# fs-fat storage layout

How `services/fs/fat` lays out its storage engine: the cluster allocator, directory mutation, the
page cache, the node table, and the opens and sessions. The wire surface is
specified in [fs-driver-protocol.md](../../docs/fs-driver-protocol.md), and the write ordering of
each mutation in [crash-safety.md](crash-safety.md).

---

## Components

* **Cluster allocator** (`src/alloc.rs`): linear FAT scan seeded from
  the FAT32 FSInfo `FSI_Nxt_Free` advisory hint. Mirror writes across
  all FAT copies. Invalidates the per-`FatState` private
  `cached_fat_sector` after every FAT-sector write to keep chain walks
  consistent. Best-effort FSInfo write-back after every allocation /
  free.
* **Directory mutation** (`src/dir.rs`): `insert_entry` / `remove_entry`
  / `update_entry_metadata`. A strict 8.3 name is stored as its
  upper-case short name; one whose base and extension are each of one
  case is stored with the `DIR_NTRes` case bits (`0x08` base, `0x10`
  extension, `fat_parse::short_name_case`) and no LFN run, and one that
  mixes the cases in a part, or ends in its dot, takes an LFN run, so every
  name reads back as given. Non-strict names take the specification's numeric tail
  (`~1` to `~999999`, the basis shortened to fit) at the lowest tail no
  short name in the directory carries for that basis, found in one pass
  (`fat_parse::TailSet`; a directory's 65536-entry cap always leaves one
  free), with an LFN run packed in reverse-sequence order. The long name is
  the UTF-8 name encoded as UTF-16 code units (`fat_parse::encode_lfn`, at
  most 255); a name holding U+0000 or U+FFFF, whose code units a run takes
  as the name's end, has no encoding. The trailing `0x40` LFN sequence
  flag and `LDIR_Chksum` computation match the Microsoft FAT
  specification. An insert whose slot
  run crosses the end-of-directory marker writes a new `0x00` marker into
  the slot after the run, when the directory has one, since the slots past
  the old marker may hold any bytes, and writes the slot that held the old
  marker last, so no reader meets those bytes before the whole entry has
  landed ([crash-safety.md](crash-safety.md) § Write ordering). A directory walk ends with `Corrupt`
  past the clusters the specification's 65536 entries fill
  (`fat_parse::dir_chain_limit`), so a cyclic chain ends, and a directory
  at that limit does not grow. `NS_READDIR` lists an entry whose long
  name takes more than the protocol's 255-byte name limit in UTF-8 under
  its short name, which a lookup accepts too.
* **Page cache** (`src/cache.rs`): up to its slot ceiling of single-page slots, fixed at init from
  the RAM memmgr reports (`QUERY_POOL_STATUS`): one slot per `SLOT_RAM_DIVISOR` (512) pages of RAM,
  never fewer than `SLOT_COUNT` (256; `fat_parse::slot_ceiling`). A lookup finds a cached page
  through an index of the cached pages' LBA-bases sorted with their slots (`fat_parse::page_index`),
  a binary search whose steps the slot ceiling alone sets, so it costs the same wherever the page's
  slot is: a slot's index follows the order of the requests the filesystem served before, which the
  machine's timing decides. A miss fills its slot with a run of one page, except an `FS_READ_MEMORY`
  miss on a sequential scan (the read starts where the open's last one ended, or at 0 on a fresh
  open), which fills a longer run: one `BLK_READ_REGION` of up to `fat_parse::RUN_PAGES` (16) pages
  from the read's page, bounded by the clusters the file's chain holds at consecutive numbers from
  the read's cluster, by the file's end, and by the first page already cached, each page then copied
  into a slot of its own. A fill stops at the partition's end: when the partition's length is not a
  multiple of the sectors per page, the page holding its last sectors runs past it, so the fill
  reads that page up to the end and zeroes the rest of its slot (`fat_parse::fill_sectors`), since
  the block driver refuses a read that leaves the partition and no sector of the volume lies past
  it, and a run takes no page past the end. Each block request pays a fixed cost (the interrupt, the
  IPC round trips; the run buffer is mapped for the device once, at registration), which a run pays
  once; the copy is the price, since the slots are separate pages that the cache gives back to
  memmgr one by one. A run read the device refuses falls back to a fill of the missed page alone;
  later misses fill runs again. Runs land in a process-static run buffer of `RUN_PAGES` contiguous
  pages, which memmgr may refuse at init (every fill is then a run of one through the scratch page).
  A separate process-static scratch page serves the writebacks and single-sector device reads.
  `FS_MOUNT` registers both buffers as regions on the block cap (`BLK_REGISTER_REGION`, access
  `REGION_DEVICE_READS_WRITES`, after the geometry query and before the first read; a retried mount
  registers once) and waits until the block driver signals each mapped for the device, and a refused
  one fails the mount: with `LIMIT` when the device's region bound refused it (`REGION_LIMIT`), else
  with `IO_ERROR`. Every read lands in a registered buffer and is copied out once, into its slot or
  the caller's buffer; no cache slot's page is lent to the device. A file write gathers its sectors
  into runs (`fat_parse::file_write`): sectors that follow each other on the device, across clusters
  at consecutive numbers, up to a page of them, each run written with one `BLK_WRITE_REGION`
  (`PageCache::write_run`) from the scratch page, so a 4 KiB write over a contiguous region is one
  block request where it was one per sector. Every other write (a FAT sector, a directory slot,
  FSInfo) is a run of one sector. A sector is one logical block of the device, whose size `FS_MOUNT`
  reads with `BLK_GET_GEOMETRY` before the BPB, with the partition's length, past which the BPB may
  declare no sector and the cache reads none; a page holds `PAGE_SIZE` over it. A slot takes its
  page from memmgr when a miss finds no slot that holds a page and no sector run, and the cache
  evicts only once every slot holds a page or memmgr refuses one, so an idle mount pays only for the
  pages it fills. When memmgr's memory-pressure level turns `Low` or `Critical`, a pressure thread,
  which waits on the runtime's pressure Notification, wakes the service loop with an unbadged call
  on the service endpoint, and the next dispatching thread gives memmgr back every page no reference
  holds but the `RELEASE_KEEP` (4) most recently used, which a miss evicts when memmgr refuses a
  page, as at `Critical`, and the page each session keeps for its next read (below); the slots take
  pages again on demand. Cache init funds the fs's own `CSpace` with general headroom for every slot
  page, the two device buffers' caps (`DEVICE_BUFFER_CAPS`, 6: each buffer's Memory cap, region cap
  and liveness cap), and 64 more (`std::os::seraph::fund_cspace_slot_budget`), so growing the cache
  never meets an exhausted `CSpace`; a failed funding fails cache init. Before it takes a page for
  an open's record or records a session's caps, each `FS_OPEN` and each `FS_SESSION` tops the
  `CSpace` up so the same funding stays free, less the slot pages and the device buffers' caps the
  cache already holds, so the sessions' caps grow it rather than starve reads, and each
  `FS_READ_MEMORY` does before it takes the page it lends. A per-session endpoint's add does before
  it keeps the endpoint's two caps, and so does each page a table of the store node takes (below),
  for its grant's slot. The init funding is charged to the driver's own node and every top-up to its
  store node (below); a request on the service endpoint whose top-up memmgr refuses is served while
  the slots one request takes are free, one on a per-session endpoint while `SESSION_REQUEST_SLOTS`
  are (Store node, below), and each is refused `TOO_MANY_OPEN` once they are not. Write-through: a
  write puts its bytes in the cached page before the on-disk write, and every sector of the run is
  put back when the write fails. `reload_sector` reads one sector from the device past the cache and
  refreshes the cached copy; a failed `FS_REMOVE` or `FS_RENAME` whose 8.3 slot write failed uses it
  to learn whether that slot was deleted. No capability to a cache page leaves the driver, since a
  page holds sectors as the disk lays them out: another file's, a directory's, or what a freed file
  left. A read copies the file's bytes out, into its reply or into the page it lends
  ([fs-driver-protocol.md § Label 7](../../docs/fs-driver-protocol.md#label-7-fs_read_memory)), so
  no client holds a slot, and a miss may refill any slot no request is inside.
* **Store node** (`src/charge.rs`): at start the driver makes a sub-node of its own node, with no
  max and without `SUB_NODE_RESERVE` (`CREATE_SUB_NODE`), and takes every page of the stores that
  grow with what clients do as a one-page grant charged to it (`REQUEST_CHARGE_NODE`): the cache's
  slot pages, the node table's and the session index's, each table's mapped into a window reserved
  at start as the session pages' is, and the pages that top its `CSpace` up past what it funds at
  start for the slots of sessions, opens and lent pages, donated to the `CSpace` (`fund_cspace`).
  None of them is on the heap, and for the root mount's driver, which vfsd makes a reserve node,
  none draws on the system reserve: at `CRITICAL` memmgr refuses them, and then a miss evicts, a
  walk, create or rename that needs a new page of the node table fails (`OutOfResources`,
  `OUT_OF_MEMORY`), a refused index page lengthens the index's chains, and a session, an open or a
  lent page is served on the service endpoint while the `CSpace` still has the slots one request
  takes (`REQUEST_SLOTS`, 8), and on a per-session endpoint, as the add of one, while it has those
  and the slots a service's restart reads its binary with (`SESSION_REQUEST_SLOTS`, 36), and refused
  `TOO_MANY_OPEN` once it has not, as is the first session, whose index's first page is refused. A
  max met on the driver's own node refuses these pages as `CRITICAL` does. What is charged here is
  answered, on the requests a read makes (`FS_SESSION`, `FS_OPEN`, `FS_READ_MEMORY`), as a bound of
  the driver (`TOO_MANY_OPEN`) or a cache with no page (`IO_ERROR`), never `OUT_OF_MEMORY`, so a
  reserve service's read never sees `OUT_OF_MEMORY` from outside the reserve; a change that charges
  a read's memory here keeps that. A driver refused its store node exits at start
  ([services/memmgr/docs/memory-pool.md](../../../memmgr/docs/memory-pool.md) § Distribution policy,
  **System reserve** and **Server-side charges**).
* **NodeTable** (`src/backend.rs`): dedupes by on-disk slot
  `(sector_lba, offset_in_sector)`; two distinct on-disk entries always
  allocate distinct `NodeId`s, even when both are empty files at cluster
  0. The table is a `fat_parse::node_slab::NodeSlab` in pages of the
  store node. It finds a slot's node through an ordered index of one
  page a node (`fat_parse::key_index::KeyIndex`): whoever wrote the disk
  chooses every slot, and a lookup costs the same whichever slots the
  table holds: one page searched below 510 nodes, and at most three
  however many there are. Nothing in it is random, so a walk costs the
  same in every boot. A `NodeId` packs a 24-bit index and a 16-bit
  generation, and every holder of an entry shares its one node.
  `FS_CLOSE` frees an open, never a node; `FS_REMOVE` and `FS_RENAME`
  free the unlinked slot's node, and every open of it with it. A freed
  index is reused under the next generation and retired when the
  generation would wrap, so a stale cap names no node. Each request
  holds the nodes it reaches or makes for the endpoint it came in on,
  once however often it reaches them, and a node goes when its entry is
  removed or renamed or when the last endpoint that holds it has ended;
  no memory pressure gives its page back. The service endpoint ends only
  with the driver, so a node reached there stays while its entry exists.
  Every operation that puts a file at a path makes its node there,
  `FS_CREATE` and an open that creates before they write the entry and
  `FS_RENAME` before it inserts the destination's, so a walk on the
  service endpoint of a path that was walked, created or renamed into
  place there takes no page. The walk of a path no live endpoint has
  reached can take one, and so can a per-session endpoint's first walk
  of any path, for its holds. The per-session endpoints' holds have a
  bound of their own, half of the table's, divided by
  `fs_session::share::admits`
  ([services/fs/session/README.md](../../session/README.md) § Bounds on
  a client), so what one session walks keeps no other client from a
  walk, and the service endpoint can always have the other half
  ([docs/limits.md](../../../../docs/limits.md) § fs-fat). The holds of
  an ended endpoint are dropped `DRAIN_BATCH` (1024) at a time between
  requests, and its tag serves no new endpoint until they are gone. A
  walk past a bound fails with `OutOfResources`, and a create or rename
  with `TOO_MANY_OPEN` before it writes.
* **Sessions and opens** (`services/fs/session/`, and `src/file.rs` for the driver's part): every
  `FS_OPEN` is made in a session, and the records of each session and of the opens made in it live
  in pages charged to the node of the session's charge-only handle, in a
  `fs_session::pool::SessionPool` (its module docs give the layout), as is each page an
  `FS_READ_MEMORY` lends. Each page is a one-page grant memmgr charges to that node
  (`REQUEST_CHARGE_NODE`), mapped writable into a window of the driver's address space reserved at
  start for as many pages as the machine has RAM; a session takes its first page at `FS_SESSION` and
  holds it for its life, and further ones as its opens and their lent pages need them, each given
  back with `RELEASE_MEMORY_CAPS` when its last record goes. An open holds the records of its lent
  pages, at most `PAGES_PER_OPEN` (16), in the session's pages, and no liveness cap of its own: the
  session's liveness cap keeps all its opens. A session keeps one page a read gave back for its next
  read (`Sessions::keeping`), so a client that reads a page at a time makes the driver call memmgr
  once, not once a read. An open also keeps the offset its next sequential `FS_READ_MEMORY` takes
  (the page cache's run fills key on it) and a cursor into the file's cluster chain,
  `fat_parse::ChainCursor`: the cluster index and cluster its last `FS_READ_MEMORY` reached, so the
  next one walks on from there instead of from the chain's head (`fat_parse::walk_start`). A cursor
  serves only a read at or past it on the same first cluster and in the same chain epoch, a counter
  (`FatState::chain_epoch`) that every FAT entry write moves, so no cursor outlives a change to a
  link it passed. Session and open ids come from one 54-bit counter that never repeats, indexed
  through a table of chain heads in pages of the store node that doubles and halves with the live
  records. A donation-end thread waits on the Notification registered with memmgr
  (`REGISTER_DONATION_END`) and wakes the service loop, after which the next dispatching thread
  sweeps the sessions; `FS_SESSION`, on the schedule `fs_session::sweep::SweepSchedule` sets, and
  `FS_UNMOUNT` sweep them too ([fs-driver-protocol.md § Label
  23](../../docs/fs-driver-protocol.md#label-23-fs_session)), and an `FS_CLOSE` that empties a
  session whose liveness cap is gone ends that session.
* **Helper start** (`src/main.rs`): the pressure thread and the donation-end thread act when memory
  is short, and the first touch of a thread's demand-paged stack takes pages from memmgr. Each is
  therefore spawned through std's `BuilderExt::spawn_backed` ([ruststd § Backed thread
  stacks](../../../../runtime/ruststd/README.md#backed-thread-stacks)), which has the thread touch
  `HELPER_STACK_TOUCH_BYTES` (32 KiB) of its stack as its first action, within the stack's first
  demand chunk, and returns only once the touch is done; the driver enters its service loop, and so
  answers `FS_MOUNT`, only once every spawn has returned. A helper starts acting with the pages it
  runs on already held, and a charge to the driver after its mount is a page it uses, never a
  helper's stack or thread. A helper whose spawn failed is not waited for.
* **Reaper** (`fs_session::ends`): a thread that ends what a client derived from its capability on a
  lent page or from its copy of a liveness cap, past the calls one request or sweep makes for that
  itself ([services/fs/session/README.md § Ends](../../session/README.md#ends)). The driver does not
  start without it, and it holds its stack from its start as the helpers above do
  ([shared/cap-reaper/README.md](../../../../shared/cap-reaper/README.md)). No request waits for it:
  while memory is short, what it has yet to end stays charged to the clients' nodes.

---

## Summarized By

[Userspace Hot-Path Instruction Account](../../../../core/kernel/docs/hot-path-account-userspace.md),
[services/fs/fat/README.md](../README.md)