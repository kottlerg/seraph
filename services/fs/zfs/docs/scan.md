# ZFS Scan State and Error Logs

What a pool records about a scrub or resilver in progress, the order in which a scan visits blocks
so that another implementation can continue it, and the lists of blocks found damaged.

In this document the transaction group a block was **born** in is its allocation birth
([block-pointers.md](block-pointers.md) § Birth Transaction Groups), unless the text says physical.

---

## Overview

A **scan** reads the blocks of a pool to verify and repair them. A **scrub** reads every copy of
every block; a **resilver** reads those a device missed while it was absent. An **error scrub**
reads again only the blocks that the error log names. All of their state is in the MOS, under these
keys of the object directory ([dsl.md](dsl.md) § The Object Directory):

| Key | Value | Section |
|---|---|---|
| `scan` | 24 integers of 8 bytes | § Scan State |
| `last_scrubbed_txg` | One 8-byte integer, a transaction group | § Ending a Scan |
| `errlog_last`, `errlog_scrub` | One 8-byte integer, an object number or 0 | § Error Logs |
| `error_scrub` | 9 integers of 8 bytes | § Error Scrub |
| `scrub_func` and seven others | 8-byte integers | § Scrubs of Old Pools |

Every one is optional. A reader that only reads files needs none of them. A writer that never scans
still MUST follow § Changes During a Scan when it finds a scan running, or end the scan first
(§ Ending a Scan).

The record of which transaction groups a device missed, the dirty time log (DTL), decides what a
resilver reads. It belongs to the vdevs and not to the scan state, and is out of scope here
([space-maps.md](space-maps.md) § Other Space Maps).

Source: OpenZFS `include/sys/dmu.h`, `include/sys/dsl_scan.h`, `module/zfs/spa.c`.

---

## Scan State

The value of `scan` is an array of 24 integers of 8 bytes, 192 bytes in all. It describes the last
scan, running or not. Word i is at byte offset 8 * i:

| Word | Field | Meaning |
|---|---|---|
| 0 | `scn_func` | What the scan does: 0 none, 1 scrub, 2 resilver (unobserved). 3 is the number of the error scrub, which is not kept here |
| 1 | `scn_state` | 0 none, 1 running, 2 finished, 3 canceled. 4 is the running state of the error scrub |
| 2 | `scn_queue_obj` | The object of the scan queue (§ Scan Queue). 0 when no scan runs |
| 3 | `scn_min_txg` | Blocks with a physical birth at or below this are not read |
| 4 | `scn_max_txg` | Blocks with a physical birth at or above this are not read |
| 5 | `scn_cur_min_txg` | The lower limit for the dataset being visited |
| 6 | `scn_cur_max_txg` | The upper limit for the dataset being visited |
| 7 | `scn_start_time` | Seconds since 1970-01-01 UTC |
| 8 | `scn_end_time` | The same. 0 while the scan runs |
| 9 | `scn_to_examine` | The allocated bytes of the pool when the scan began |
| 10 | `scn_examined` | The sum of ASIZE, in bytes, over the DVAs of the blocks visited |
| 11 | `scn_skipped` | The part of it that was not read |
| 12 | `scn_processed` | Bytes written to repair |
| 13 | `scn_errors` | Blocks that could not be read or repaired |
| 14 | `scn_ddt_class_max` | The last class of the deduplication tables that the scan walks (§ The Table Phase) |
| 15 | `ddb_class` | The place in the tables: the class |
| 16 | `ddb_type` | The type of table |
| 17 | `ddb_checksum` | The checksum algorithm's number |
| 18 | `ddb_cursor` | The position in that table: a ZAP cursor ([zap.md](zap.md) § Iteration) |
| 19 | `zb_objset` | The scan bookmark (§ Bookmarks): the object set |
| 20 | `zb_object` | The object |
| 21 | `zb_level` | The level, a signed integer |
| 22 | `zb_blkid` | The block id |
| 23 | `scn_flags` | Bit field, below |

| Bits | Field | Meaning |
|---|---|---|
| 0 | `VISIT_DS_AGAIN` | The dataset of the bookmark has to be visited once more after this pass (§ Changes During a Scan) (unobserved) |
| 1 | `SCRUB_PAUSED` | The scrub is paused by the user. The state stays 1 |
| 63:2 | reserved | Zero |

Words 9 to 13 are for display. No step of a scan depends on them but one: a resilver with errors
starts over at import (§ Continuing a Scan).

Checks of a decoder:

1. The key is absent: the pool was never scanned. All words are 0.
2. The entry has 24 integers of 8 bytes: use it.
3. The entry has **25** integers of 8 bytes (unobserved): some software stored an extra word before
   the flags, so word 24 holds the flags and word 23 nothing. Accept it only if word 24 has no bit
   set but bit 0, **and** `async_destroy` is not active. Use words 0 to 22, and word 24 as the
   flags. Otherwise OpenZFS does not open the pool, and a writer MUST NOT open it read-write.
4. Any other shape is damage. OpenZFS does not open the pool.
5. A state of 1 needs a function of 1 or 2 and a queue object of type 38. A writer that finds
   something else MUST NOT continue the scan.

A writer always stores 24 words. It keeps the values of a scan that is over as they are.

Source: OpenZFS `include/sys/dsl_scan.h`, `include/sys/fs/zfs.h`, `include/sys/ddt.h`,
`module/zfs/dsl_scan.c`, `module/zfs/vdev.c`.

---

## Bookmarks

A **bookmark** names one block by its place: four native 8-byte integers, 32 bytes, in the order
object set, object, level, block id. It occurs in the scan state, in the block-tree list
([dsl.md](dsl.md) § Block-Tree List) and, as text, in the error logs.

| Block | Object set | Object | Level | Block id |
|---|---|---|---|---|
| A block of an object | The dataset's object number in the MOS. 0 for the MOS itself | The object's number. 0 for the meta-dnode | 0 for data, above for indirect blocks | Its number at that level ([dmu.md](dmu.md) § The Block Tree) |
| The spill block of an object | As above | As above | 0 | -2, as unsigned 0xFFFFFFFFFFFFFFFE |
| A block of an accounting object | As above | -1 user, -2 group, -3 project ([dmu.md](dmu.md) § Accounting Objects) | As above | As above |
| The object set block | As above | 0 | -1 | 0 |
| A block of an intent log chain | As above | 0 | -2 | Its sequence number ([intent-log.md](intent-log.md) § Log Blocks) |
| A block that a write record of a log names | As above | The file's object | -2 | The record's offset divided by the block's LSIZE |

Observed pools hold places of the first kind and of the fourth, the object set block. Every other
kind: (unobserved).

Two values of the whole have a meaning of their own in the scan state:

- All four words 0: the scan starts with the MOS.
- Object set all ones, 0xFFFFFFFFFFFFFFFF: no dataset is being visited, and what is left is in the
  queue. Observed pools hold it in scans that have ended; in one that still runs: (unobserved). A
  writer that saves the state between two datasets stores this and MUST NOT store zeros, which would
  start the scan again at the MOS.

Source: OpenZFS `include/sys/zio.h`, `include/sys/dmu.h`, `module/zfs/dsl_scan.c`.

---

## Scan Queue

The object `scn_queue_obj` is a ZAP of type 38 (`SCAN_QUEUE`) in the MOS that lists the datasets
still to be visited:

| Key | Value |
|---|---|
| The object number of a DSL dataset, as an integer key ([dsl.md](dsl.md) § Integer-Keyed Maps) | One 8-byte integer, a transaction group: blocks born at or before it have been visited through another dataset. 0 means to use the dataset's `ds_prev_snap_txg` |

- The dataset the bookmark names is **not** in the queue, unless it has been put there again.
- The queue does not hold all datasets that remain. A dataset enters it when its predecessor is
  finished (§ The Order of Datasets), so a dataset that is in neither the queue nor the bookmark is
  done, follows one that is in them, or was made after the scan began.
- The object's number can change whenever the state is saved: OpenZFS frees the ZAP and creates
  another. Only word 2 of the state says which one is valid.

Source: OpenZFS `module/zfs/dsl_scan.c`.

---

## Starting a Scan

A scan starts only if no other scan, no error scrub and no sequential rebuild of a mirror or dRAID
vdev is running. In one transaction group T a writer:

1. Sets every word of `error_scrub` to 0 and stores it.
2. Creates an empty queue ZAP.
3. Stores the state, with every word not named here 0:

   | Field | Value |
   |---|---|
   | `scn_func`, `scn_state` | 1 or 2, and 1 |
   | `scn_queue_obj` | The new ZAP |
   | `scn_min_txg` | Scrub: 0, or a transaction group if only newer blocks are wanted. Resilver: the lowest that a device missed, less 1 |
   | `scn_max_txg` | Scrub: T, or a lower limit. Resilver: the highest that a device missed, plus 1 |
   | `scn_start_time`, `scn_to_examine` | As § Scan State says |
   | `scn_ddt_class_max` | 0 if `scn_min_txg` is greater than 4, else 1 |

Since word 4 is an open limit, a scrub that starts in T reads no block born in T or after. Those
were written with the scrub running and are checked by the next.

When a device that is present missed blocks, OpenZFS takes the limits of the resilver even if the
function is 1. Otherwise only a scrub may be given limits by the user. `last_scrubbed_txg` is what
OpenZFS takes for `scn_min_txg` when the user asks for the blocks written since the last scrub.

Source: OpenZFS `module/zfs/dsl_scan.c`, `module/zfs/vdev.c`, `module/zfs/zfs_ioctl.c`.

---

## The Order of a Scan

A scan has four phases, and the state says which one it is in:

| Phase | Condition | Visits |
|---|---|---|
| 1 | `ddb_class` is not greater than `scn_ddt_class_max` | The entries of the deduplication tables |
| 2 | Phase 1 is over, and `zb_objset` is 0 | The MOS, then the `$ORIGIN` snapshot |
| 3 | `zb_objset` is neither 0 nor all ones | That dataset, from the bookmark on |
| 4 | `zb_objset` is all ones, or phase 2 or 3 is over | The datasets in the queue, until it is empty |

After phase 4 a writer sets the bookmark to object set all ones and the other words 0, and ends the
scan (§ Ending a Scan).

The phases never overlap: while phase 1 runs, the bookmark is all zeros and the queue is empty.

Source: OpenZFS `module/zfs/dsl_scan.c`.

### The Table Phase

Words 15 to 18 advance through the tables with the position in a table changing fastest, then the
checksum number, then the type, then the class.

| Class | Name | Visited here |
|---|---|---|
| 0 | `ditto` | Yes. Obsolete, and not written |
| 1 | `duplicate` | If `scn_ddt_class_max` is 1 |
| 2 | `unique` | No |

There is one type, 0 (`zap`).

- `scn_cur_min_txg` and `scn_cur_max_txg` are `scn_min_txg` and `scn_max_txg`.
- Each set of DVAs in an entry with a birth that is not 0 and not above `scn_max_txg` is visited as
  one block, with a bookmark of all zeros.
- A block that has the dedup bit, and whose entry is in a class up to `scn_ddt_class_max`, is left
  out of the later phases: it has been visited here. The blocks below an indirect block are visited
  all the same.
- The phase is over when word 15 is above `scn_ddt_class_max`. The words are then class 3, type 0,
  checksum 0, cursor 0 if no table of a higher class has an entry, which a pool without tables
  reaches in one step. Otherwise they stand just after the first entry of such a class, which was
  read and not visited. A reader tests the class only.

The tables are out of scope. A writer without support for them MUST NOT continue a scan in a pool
that has any (the directory keys that start with `DDT-`). In a pool that has none it stores the four
words 3, 0, 0, 0 and goes on with phase 2.

Source: OpenZFS `module/zfs/dsl_scan.c`, `module/zfs/ddt.c`, `include/sys/ddt.h`.

### The Order of Datasets

**Phase 2.** `scn_cur_min_txg` and `scn_cur_max_txg` are `scn_min_txg` and `scn_max_txg`. The object
set of the MOS is visited as § The Order within a Dataset says, with object set 0 in the bookmarks.
Then the `$ORIGIN` snapshot is visited. It has no blocks, but it is where the datasets start:
finishing it puts its successors into the queue. In a pool before version 11, which has no
`$ORIGIN`, the oldest dataset of every directory goes into the queue instead, with its
`ds_prev_snap_txg`.

**Phase 3.** The dataset of the bookmark is visited with `scn_cur_min_txg` and `scn_cur_max_txg` as
the state has them. They MUST NOT be computed again, because the dataset can have been replaced
since (§ Changes During a Scan).

**Phase 4.** Repeat until the queue is empty:

1. Take the entry with the lowest object number out of the queue. Call its value q.
2. Set `scn_cur_min_txg` to the larger of `scn_min_txg` and q, or, if q is 0, of `scn_min_txg` and
   the dataset's `ds_prev_snap_txg`.
3. Set `scn_cur_max_txg` to `scn_max_txg`, or for a snapshot to the smaller of that and its
   `ds_creation_txg`.
4. Visit the dataset.

**Visiting a dataset**, in any phase:

1. If `scn_cur_min_txg` is not less than `scn_max_txg`, leave the dataset and everything after it:
   nothing in them is old enough. Stop here; nothing is added to the queue.
2. If it is a head, and not that of `$ORIGIN`, visit the blocks of its intent log (§ Intent Logs).
3. Visit the object set (§ The Order within a Dataset).
4. If the flag `VISIT_DS_AGAIN` is set, clear it, put the same dataset into the queue with the value
   `scn_cur_max_txg`, and stop here.
5. If `ds_next_snap_obj` is not 0, put that dataset into the queue, with this one's
   `ds_creation_txg` as the value.
6. Put every clone made from this snapshot into the queue with the same value: the members of
   `ds_next_clones_obj` if there are `ds_num_children` - 1 of them. If there are not, they are the
   datasets found through the `dd_origin_obj` of every directory ([dsl.md](dsl.md) § DSL Dataset),
   and their value is their own `ds_prev_snap_txg`, the same number.

A block is thus read once: in the oldest dataset that has it. Every snapshot comes before the
snapshots, heads and clones that follow from it. Any order of the queue would keep that; the
ascending order is what OpenZFS does, and nothing in the state depends on it.

A dataset is in the queue at most once. OpenZFS stops with a panic when it has to add one that is
there.

Source: OpenZFS `module/zfs/dsl_scan.c`.

### Intent Logs

The log of a head is visited only if `zh_claim_txg` is not 0 ([intent-log.md](intent-log.md) § Scrub
and Traversal), before the object set block, and again each time the dataset is continued: no place
in a log is ever stored. Visited are:

- the blocks of the chain that are born after `scn_cur_min_txg`, and
- the blocks that write records name, if they are born after `scn_cur_min_txg` and not before
  `zh_claim_txg`.

A checksum failure in one of them is not an error, since the end of a log is found by it.

Source: OpenZFS `module/zfs/dsl_scan.c`, `module/zfs/zil.c`.

### The Order within a Dataset

1. The object set block.
2. The blocks of the meta-dnode, and with each of its level 0 blocks the objects in it, by object
   number.
3. The blocks of the accounting objects: project, group, user, as far as the object set block has
   them.

For each object: the pointers of the dnode by index, each with everything below it before the next,
and at the end the spill block.

For each pointer:

1. A hole or a redacted pointer is left out.
2. A pointer with an **allocation** birth not greater than `scn_cur_min_txg` is left out with
   everything below it.
3. Otherwise an indirect block, a block of dnodes or an object set block is read, and everything
   below it is visited. If it cannot be read, `scn_errors` grows by 1, what is below it is lost to
   the scan, and the scan goes on.
4. The block itself is checked if its **physical** birth is not greater than `scn_cur_max_txg`, and
   is greater than `scn_min_txg` and less than `scn_max_txg`. All other blocks are only counted. An
   embedded pointer has no block.

A scrub checks every DVA of such a block. A resilver checks it if the DTL of a device in one of its
DVAs says that the device can lack it, and always if it is a gang block.

The order in which the blocks are **read** is not part of the format. OpenZFS collects them and
reads by offset on the disk, which is why it stores no place while collected blocks are still unread
(§ Saving the State).

Source: OpenZFS `module/zfs/dsl_scan.c`.

---

## Bookmark Order

The order in which § The Order within a Dataset visits blocks is a total order of the bookmarks of
one object set. Software that stores a place and software that continues from it MUST use the same
one.

Let n be the number of bits of a block id that one level of the object's indirect blocks resolves:
`dn_indblkshift` - 7. The first level 0 block below the block with level k and id b is F = b *
2^(n * k).

1. The object set block (level -1) is first.
2. Blocks of intent logs (level -2) are next, by block id.
3. Every other block has a key of four parts, compared in this order:

   | Part | Block of an object above 0 | Block of the meta-dnode (object 0) | Order |
   |---|---|---|---|
   | Object | The object's number | 32 * F, the first object below it | Ascending |
   | First block | F | 0 | Ascending |
   | Kind | 1 | 0 | Ascending |
   | Level | k | k | **Descending** |

The 32 is the number of 512-byte dnode slots in a 16,384-byte block of the meta-dnode. In general it
is that object's data block size divided by 512.

It follows that an indirect block comes before all blocks below it, and that a block of the
meta-dnode comes before all blocks of the objects it holds. The spill block, with its very high id,
is the last of its object. An example, with indirect blocks of 131,072 bytes, where n is 10:

| Block | Object set, object, level, id | Key |
|---|---|---|
| Meta-dnode block 2 | 54, 0, 0, 2 | 64, 0, 0, 0 |
| Object 64, indirect block 0 | 54, 64, 1, 0 | 64, 0, 1, 1 |
| Object 64, data block 0 | 54, 64, 0, 0 | 64, 0, 1, 0 |
| Object 64, data block 1023 | 54, 64, 0, 1023 | 64, 1023, 1, 0 |
| Object 64, indirect block 1 | 54, 64, 1, 1 | 64, 1024, 1, 1 |
| Object 64, spill block | 54, 64, 0, -2 | 64, 2^64 - 2, 1, 0 |
| Object 65, data block 0 | 54, 65, 0, 0 | 65, 0, 1, 0 |

The accounting objects, whose numbers are negative, are not in the order. They are visited at the
end, in full, and no place in them is stored.

Source: OpenZFS `module/zfs/zio.c`, `include/sys/zio.h`, `module/zfs/dsl_scan.c`.

### A Stored Place

The place at which a scan stops is the first block that has not been visited. It is always stored as
a level 0 bookmark:

- a data block, a spill block, or a level 0 block of the meta-dnode: its own bookmark;
- the object set block, if nothing of the dataset has been visited: the dataset, then object 0,
  level 0, block 0. For the MOS that is all zeros, which means the same.

A scan stops only at such a place, and never inside the accounting objects. It stops before it looks
at the pointer, so the place can be a hole, and a reader MUST NOT take that for damage.

To continue at the place P in its dataset:

1. Read the object set block.
2. Visit in order as before, but leave out each block whose whole subtree lies before P. That is the
   case when the block with the same object and level and the **next** id comes at or before P in
   the order.
3. From the first block that is itself at or after P, leave out nothing more. The block P names is
   visited.
4. Visit the accounting objects in any case.

A block that is above P, such as an indirect block on the way to it, is neither left out nor the end
of the search. It is checked, although the earlier part of the scan can have checked it too.

If P names a block that no longer exists, the next one in the order takes its place. So P stays
usable when the dataset changes: what has changed since is born too late to matter to the scan.

Source: OpenZFS `module/zfs/dsl_scan.c`, `module/zfs/zio.c`.

---

## Saving the State

- All of the state is saved together in one transaction group: the 24 words, and the queue as a
  whole.
- A saved state promises that every block before the place, in the order above, has been **read and
  checked**, and not only found. A writer that reads later than it finds MUST finish the outstanding
  reads before it saves.
- A crash or an export can lose the work since the last save, and nothing else. OpenZFS saves
  whenever a transaction group ends with no read outstanding. It brings that about every 7,200
  seconds by default, and at the end of the scan. It does not save for an export, so up to that much
  is done again.
- Between two saves OpenZFS applies the changes of § Changes During a Scan, and the pause flag, to
  the words it saved last and to the stored queue, and writes those. It does not store the newer
  place.
- A scan runs while blocks of destroyed datasets wait to be freed only if that work is stuck on a
  read error. OpenZFS frees them first ([dsl.md](dsl.md) § Free Lists at a Commit).

A scrub is **paused** by setting the flag `SCRUB_PAUSED` and continued by clearing it. No other word
changes, and the flag survives an export. A resilver is not paused.

Source: OpenZFS `module/zfs/dsl_scan.c`.

---

## Changes During a Scan

While `scn_state` is 1, paused or not, whoever changes the datasets of the pool has to change the
scan state in the same transaction group. This binds a writer that never scans as well: a bookmark
or queue entry that names a dataset that is gone makes OpenZFS stop with a panic.

| Change | The bookmark names the dataset | The queue has the dataset |
|---|---|---|
| A snapshot S of the head D is taken | `zb_objset` becomes S | The entry becomes one for S with the same value |
| The snapshot S is destroyed | `zb_objset` becomes `ds_next_snap_obj` of S, and the flag `VISIT_DS_AGAIN` is set | The entry becomes one for `ds_next_snap_obj` with the same value |
| The head D is destroyed | The bookmark becomes object set all ones, object 0, level 0, block 0 | The entry is removed |
| The contents of two heads are exchanged, as at the end of a receive or in a rollback | It becomes the other head | If only one of the two is in the queue, the entry becomes one for the other, with the same value |

- The other words of the bookmark, and `scn_cur_min_txg` and `scn_cur_max_txg`, stay as they are,
  but for the destroyed head.
- `VISIT_DS_AGAIN` is needed because the blocks of the destroyed snapshot, which are in the next
  dataset too, have been visited only up to the bookmark and only up to its `scn_cur_max_txg`. The
  second visit starts from that limit.
- A dataset in neither place needs nothing, and a new dataset needs nothing: its blocks are too new,
  or belong to an origin that the scan visits.
- Blocks that are freed or written need no change.

Source: OpenZFS `module/zfs/dsl_scan.c`, `module/zfs/dsl_dataset.c`, `module/zfs/dsl_destroy.c`.

---

## Ending a Scan

When phase 4 is over and every read is finished, or when a scan is canceled, a writer in one
transaction group:

1. Frees the queue ZAP and sets `scn_queue_obj` to 0.
2. Clears the flag `SCRUB_PAUSED`.
3. Removes the keys of § Scrubs of Old Pools if they exist.
4. Sets `scn_state` to 2 if the scan is complete, or 3 if it is canceled, and `scn_end_time` to the
   time.
5. For a complete scrub, stores `scn_max_txg` under the key `last_scrubbed_txg`. A canceled scrub
   and a resilver do not change it.
6. Rotates the error logs (§ Writing the Logs).
7. Stores the 24 words. All not named here keep their values.

- A resilver is complete only if the blocks of the DTLs were written. At its end OpenZFS removes the
  transaction groups up to `scn_max_txg` from the DTLs of the devices. A writer that does not
  maintain the DTLs MUST NOT set a resilver to finished. It MAY cancel it: the DTLs then still say
  what is missing, and OpenZFS starts a new one.
- A scan that ends with errors is complete all the same.
- OpenZFS ends a scan at the earliest in the transaction group after the one in which the last
  dataset was visited.

Source: OpenZFS `module/zfs/dsl_scan.c`, `module/zfs/vdev.c`.

---

## Continuing a Scan

A pool that is imported read-write with `scn_state` 1 has a scan to continue. The choices of a
writer are:

| Choice | Condition |
|---|---|
| Continue it from the stored state | The writer implements every phase that is left, for the function in `scn_func` |
| Start again from the beginning | Always allowed for a scrub. End it as canceled, then § Starting a Scan |
| Leave it as it is | It follows § Changes During a Scan |
| Cancel it | Always allowed. § Ending a Scan |

To continue:

1. Check the state (§ Scan State) and read the queue ZAP.
2. Check that the bookmark's dataset, if any, and every dataset in the queue exists. OpenZFS stops
   with a panic if one does not; a writer that finds this starts again.
3. If the flag `SCRUB_PAUSED` is set, wait until the user continues the scrub.
4. Go on in the phase that § The Order of a Scan gives.

OpenZFS starts a scan again, in place of continuing it, when:

- it is a resilver and `scn_errors` is not 0, because such a resilver can never clear the DTLs;
- the pool was last written by software of a version below 25, which does not keep the state up;
- a device needs a resilver for transaction groups beyond `scn_max_txg`, unless it can put that off
  (`resilver_defer`).

Errors found before the import are in `errlog_scrub`, and the continued scan adds to them.

Source: OpenZFS `module/zfs/dsl_scan.c`.

---

## Scrubs of Old Pools

Software of pool versions below 25 kept a scrub under eight keys of the object directory:
`scrub_func`, `scrub_queue`, `scrub_bookmark`, `scrub_ddt_bookmark`, `scrub_ddt_class_max`,
`scrub_min_txg`, `scrub_max_txg` and `scrub_errors`. If `scrub_func` exists, a scrub was running. It
is not continued: OpenZFS takes the object under `scrub_queue` as the queue to free, starts a new
scan, and removes the eight keys. A reader ignores them.

Source: OpenZFS `module/zfs/dsl_scan.c`.

---

## Error Logs

An error log lists the blocks that could not be read correctly and not repaired. There are two:

| Key | What it lists |
|---|---|
| `errlog_last` | The errors found by the last scrub or resilver that ended, and those met since outside a scan |
| `errlog_scrub` | The errors found by the scan that is running, and those that OpenZFS met after background work began, below |

The value of each is the object number of a ZAP of type 28 (`ERROR_LOG`). An absent key and the
value 0 both mean an empty log. The list of errors of the pool is the union of the two.

The two are not a clean division. OpenZFS enters an error in `errlog_scrub` from the first
transaction group in which it did any background work, the freeing of a destroyed dataset or
snapshot included, until a scrub, resilver or error scrub ends. A pool that was never scanned can
therefore have entries in `errlog_scrub` and none in `errlog_last`. A reader MUST NOT conclude from
`errlog_scrub` that a scan runs; § Scan State says that.

The logs have two forms. Which one is used is decided by the feature `head_errlog` alone, and for
both logs: the first if it is not enabled, the second if it is. It becomes active when it is
enabled.

### The Form without head_errlog

One entry for each block:

| Part | Content |
|---|---|
| Key | The block's bookmark as text: *object set*`:`*object*`:`*level*`:`*block id* |
| Value | An array of 1-byte integers: a name with its terminating NUL. OpenZFS writes the empty name, so one byte 0, and ignores the value when it reads |

Each part of a key is an unsigned 64-bit number in hexadecimal, in lower case, without a prefix and
without leading zeros. A negative level is written as the unsigned number of the same bits. Two
examples:

| Key | Block |
|---|---|
| `36:80:0:1f` | Object set 54, object 128, data block 31 |
| `36:0:ffffffffffffffff:0` | The object set block of object set 54 |

### The Form with head_errlog

The log has two levels, so that one entry stands for a block in all snapshots that share it:

| ZAP | Key | Value |
|---|---|---|
| The one the directory key names, type 28 | The object number of a **head** dataset, as an integer key ([dsl.md](dsl.md) § Integer-Keyed Maps) | The object number of that head's ZAP, one 8-byte integer |
| The ZAP of a head, type 28 | *object*`:`*level*`:`*block id*`:`*birth*, each part as above | As above |

- The head is that of the directory the damaged dataset belongs to. An error in a snapshot is
  entered under the head. If the head cannot be found, and for the MOS, the object set's own number
  is the key. The MOS has the key `0`.
- *birth* is the **physical** birth of the damaged block. 0 means that it is not known.

An entry says that the block with this birth is damaged, not which datasets have it. To find them,
for a birth that is not 0 and a head H that is not 0:

1. Start with the head of the directory that holds the oldest snapshot on H's chain of
   `ds_prev_snap_obj` with a `ds_creation_txg` above *birth*, or with H if there is none.
2. The head has the error if its block at the same object, level and id has that physical birth. So
   has each of its directory's snapshots with a `ds_creation_txg` above *birth* for which the same
   is true.
3. Repeat step 2 for the clones of each snapshot that has the error.
4. If no dataset has it, the error is out of date, and a writer MAY remove the entry.

With a birth of 0, or the head 0, the entry means the one block it names in that object set.

Checks of a decoder, for both forms: the object is a ZAP of type 28; each key has exactly the number
of parts of its form, and each part is at most 16 hexadecimal digits. Of the level only the low 32
bits count, as a signed number. An entry that does not fit is ignored. Damage in a log does not stop
a reader from opening the pool, but a value under one of the two directory keys that cannot be read
stops OpenZFS.

Source: OpenZFS `module/zfs/spa_errlog.c`, `include/sys/zio.h`, `module/zfs/spa.c`.

### Writing the Logs

A writer that keeps the logs:

1. Adds an error that a scan finds to `errlog_scrub`, and any other to `errlog_last`, or to
   `errlog_scrub` as OpenZFS does in the case above. It creates the ZAPs, at both levels, when the
   first entry needs them.
2. Removes the entry of a block that it has since repaired from both logs.
3. **Rotates** the logs when a scrub, resilver or error scrub ends or is canceled: frees the log
   `errlog_last` with all ZAPs below it, stores the object of `errlog_scrub` under `errlog_last`,
   and stores 0 under `errlog_scrub`. After a scan without errors both are 0.

A writer that does not keep the logs leaves them, and reports the errors it meets elsewhere. With
`head_errlog` enabled it still has one duty: when it destroys a head dataset, it removes that head's
entry from both logs and frees its ZAP. OpenZFS does this for file systems and volumes, and when a
clone is promoted it moves the entries of blocks that go to the clone: those with a *birth* below
the `ds_creation_txg` of the snapshot the clone was made from.

When `head_errlog` is enabled in a pool that has logs, the writer turns both into the second form in
the same transaction group. For each entry it finds the head, and the physical birth of the block
the bookmark names. It drops an entry whose dataset, object or block no longer exists, or whose
block is a hole. A new top-level ZAP replaces the old one, also when it is empty.

Source: OpenZFS `module/zfs/spa_errlog.c`, `module/zfs/zfeature.c`, `module/zfs/dsl_destroy.c`,
`module/zfs/dsl_dataset.c`.

---

## Error Scrub

An error scrub reads again the blocks that `errlog_last` names. Its state is under `error_scrub`, an
array of 9 integers of 8 bytes, 72 bytes in all:

| Word | Field | Meaning |
|---|---|---|
| 0 | `dep_func` | 3, or 0 if none has run since the last scan started |
| 1 | `dep_state` | 0 none, 4 running (unobserved), 2 finished, 3 canceled (unobserved) |
| 2 | `dep_cursor` | The place: a ZAP cursor ([zap.md](zap.md) § Iteration) in the ZAP that `errlog_last` names, the top one with `head_errlog`. Any but 0 and the end mark: (unobserved) |
| 3 | `dep_start_time` | Seconds since 1970-01-01 UTC |
| 4 | `dep_end_time` | The same. 0 while it runs |
| 5 | `dep_to_examine` | At the start, the number of entries of that ZAP. It falls by 1 with each block read |
| 6 | `dep_examined` | Blocks read |
| 7 | `dep_errors` | Blocks that were still bad |
| 8 | `dep_paused_flags` | 1 if paused (unobserved), else 0 |

- With `head_errlog` word 5 starts from the number of heads and not of blocks, so it can fall below
  0 and wrap. It is for display only.
- It starts only if `errlog_last` has an entry and neither a scan nor another error scrub is
  running. The state is stored at the start, in each transaction group in which it reads, and when
  it is paused or continued.
- It ends, or is canceled, by setting word 1 and word 4 and rotating the logs. What it found bad is
  in `errlog_scrub` by then.
- A scrub or resilver cannot start while it runs, and sets all 9 words to 0 when it does start.
- It has no order other than that of the ZAP, and no blocks but those in the log. A writer MAY
  cancel one that it finds running, or leave it.

Source: OpenZFS `include/sys/dsl_scan.h`, `module/zfs/dsl_scan.c`, `module/zfs/spa_errlog.c`.

---

## Summarized By

None
