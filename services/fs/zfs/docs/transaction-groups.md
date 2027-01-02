# ZFS Transaction Group Commit

How a writer takes a pool from one consistent state to the next, and what it writes when it creates,
imports and exports a pool.

---

## What a Commit Guarantees

A pool on disk is a tree whose root is the newest valid uberblock ([labels.md](labels.md)
§ Choosing the Uberblock). A commit of the transaction group (txg) *T* builds a new tree beside the
current one and then makes it current by writing an uberblock with `ub_txg` *T*. At every moment,
whatever part of the writes has reached the devices, one complete tree MUST be reachable.

Four rules give this:

1. **No overwriting.** A writer writes only to space that no block of the last committed tree uses
   ([space-maps.md](space-maps.md) § Space a Writer Does Not Use).
2. **Blocks before the uberblock.** Every block of the new tree is written, and the write caches of
   all devices written to are flushed, before the first copy of the new uberblock is issued.
3. **Labels around the uberblock.** A label that changes is written in two halves, one before and
   one after the uberblock, with a cache flush between each step (§ Labels and Uberblocks).
4. **One step.** Everything that belongs together is in one txg: a block and the space map entry
   that allocates it, a freed block and the pointer that no longer names it, an object and the entry
   that refers to it, a feature's count and the structure it counts.

The commit has succeeded when one copy of the uberblock is on stable storage. Only then are the
changes of *T* durable, and only then may a writer report them so, except through the intent log
([intent-log.md](intent-log.md) § Durability).

Source: OpenZFS `module/zfs/spa.c`, `module/zfs/vdev_label.c`, `module/zfs/dsl_pool.c`.

---

## Transaction Group Numbers

- A txg number is an unsigned 64-bit integer. 0 means "none" and is never the txg of a commit.
- OpenZFS gives the first commit of a new pool the number 4. A writer SHOULD do the same.
- Each commit has a greater number than the one before it. The numbers in the ring can have gaps,
  because a txg that changes nothing writes no uberblock.
- Every block written for *T* has the logical birth *T* ([block-pointers.md](block-pointers.md)
  § Birth Transaction Groups). No pointer in the committed tree has a birth above its `ub_txg`. The
  one exception is the chain of an unclaimed intent log, whose blocks can have births above it
  ([intent-log.md](intent-log.md) § Claim).
- After an import that went back to an earlier uberblock, a number can be used a second time
  (§ Going Back to an Earlier Uberblock).

OpenZFS has up to three txgs in progress: one that accepts changes, one that waits for its changes
to finish, and one that is being written. Commits are strictly one after the other, and the disk
never shows more than one being written. A writer MAY have a single txg in progress.

Source: OpenZFS `include/sys/txg.h`, `module/zfs/txg.c`, `module/zfs/spa.c`,
`module/zfs/spa_misc.c`.

---

## The Order of a Commit

The commit of *T*, as a whole:

1. Wait for the writes that were issued ahead of the commit for *T*: intent-log blocks, and data
   blocks that the log or a direct write has already placed.
2. Write the datasets, then the MOS, and account for every block allocated and freed, in passes
   until nothing more changes (§ Sync Passes).
3. Put the block pointer of the MOS's object set block into the new uberblock.
4. Write labels and uberblocks with their cache flushes (§ Labels and Uberblocks).
5. Release what waited for the commit: space whose delay has ended ([space-maps.md](space-maps.md)
   § Space a Writer Does Not Use), and callers that waited for *T*.

Within the tree, a block is written after the blocks it points to are complete, because its content
holds their checksums, sizes and DVAs: data blocks, indirect blocks level by level, the spill block,
the dnode blocks, the indirect blocks of the meta-dnode, and last the object set block. The order of
arrival on the device among these does not matter. Only the flush before the uberblock does.

What each commit brings up to date, as far as it changed:

| Step | Written | Specified in |
|---|---|---|
| Each changed dataset | Data, indirect blocks, dnodes, then the object set block with the intent-log header | [dmu.md](dmu.md) § What a Writer Keeps True, [intent-log.md](intent-log.md) § The Log and the Commit |
| Space used per user, group and project | The accounting objects of each changed dataset, from the difference between old and new dnodes | [dmu.md](dmu.md) § Accounting Objects |
| Each changed dataset's entry in the MOS | The dataset object's block pointer, space counts and deadlist; the DSL directories up to the root | [dsl.md](dsl.md) |
| The MOS's own space | The directory `$MOS`, by the space the MOS gained or lost | [dsl.md](dsl.md) |
| Administrative changes | Property, snapshot, feature and similar objects | [dsl.md](dsl.md), [features.md](features.md) |
| Configuration | The configuration object, when the vdev configuration changed | § The Configuration Object |
| Error logs, scrub state | Their objects | [scan.md](scan.md) |
| Allocations and frees | The space maps, or the log space map | [space-maps.md](space-maps.md) |
| The MOS | Its dnodes and object set block | § How the MOS Is Written |

A txg in which none of this changed anything is a **no-op**: OpenZFS writes no block, no label and
no uberblock for it. With multihost protection on it still writes an uberblock, with the previous
root block pointer.

**Failed writes.** A writer MUST NOT write the uberblock while any block of the new tree is not
written. OpenZFS stops all writing to the pool (it "suspends" the pool) until the device is back,
and then repeats the failed writes. A writer that cannot repeat them abandons the txg: the pool on
disk is still that of the last commit.

Source: OpenZFS `module/zfs/spa.c`, `module/zfs/dsl_pool.c`, `module/zfs/dmu_objset.c`,
`module/zfs/dbuf.c`, `module/zfs/dnode_sync.c`, `module/zfs/zio.c`.

---

## Sync Passes

Writing the MOS allocates space, which changes space maps, which are objects of the MOS and must be
written in turn. A commit therefore repeats until the MOS has no change left. Each repetition is a
**sync pass**, numbered from 1. At the end these MUST hold:

- The space maps and logs of *T* record every block that *T* allocated and freed, those of the MOS
  and of the maps themselves included. The exception is a block on one of the lists of blocks still
  to be freed ([dsl.md](dsl.md) § Free Lists at a Commit): it stays allocated.
- The object set block that the uberblock points to is the last version written.

How a writer gets there is its own choice. It can also reserve the space for the last MOS blocks
beforehand and record it before it writes them. The pass number is stored only in the debug entries
of space maps, and no reader of the tree depends on it.

### The passes of OpenZFS

Each pass does these steps in order:

1. Write the configuration object, if the configuration is marked changed. Write the lists of spares
   and L2ARC devices, and the error logs, if changed.
2. In pass 1, write the changed datasets, then their accounting objects, and the datasets a second
   time for the change the accounting made. Move the blocks the datasets freed to deadlists or to
   the list of blocks to free. Write the changed DSL directories and the use of `$MOS`. A dataset
   created in this txg can also be written in pass 2.
3. Write the MOS, if it has changes. Its object set block's pointer becomes `ub_rootbp`.
4. In pass 1, perform the administrative changes. What they change in the MOS is written in pass 2.
5. Free the blocks collected so far: in the space accounting at once, or put off, as below.
6. Advance scrubbing and asynchronous freeing. In pass 1, store the checksum salt if it is missing
   ([checksums.md](checksums.md) § The Salt).
7. In pass 1, flush metaslabs ([space-maps.md](space-maps.md) § Flushing a Metaslab).
8. For each vdev with allocations or frees, append them to its space maps or to the log. Create its
   metaslab array and space map objects where they are missing.
9. In pass 1, write the configuration object again if it is marked changed. Then, if nothing changed
   in this txg, end: it is a no-op. Otherwise free the blocks that the previous commit put off.
10. If the MOS has changes, begin the next pass.

### Rules that change with the pass

These concern a block that is written again in the same txg, so one whose pointer already has the
physical birth *T*. They make the passes converge:

| Rule | From pass | Effect |
|---|---|---|
| Rewrite in place | 2 | If the new physical size equals the old, the block is written to the same DVAs. Otherwise it gets new space, and the old is freed |
| No compression | 8 | The block is stored uncompressed, so that its physical size no longer changes |
| Put off frees | 2 | Only while `log_spacemap` is not active: a freed block is put on the deferred list and not yet into the space maps |

- Rewriting in place is allowed because no committed tree refers to a block with the physical birth
  *T*. A block with an older birth MUST NOT be overwritten.
- A rewritten block has the birth *T* and a new checksum. Its parent is written after it with the
  new pointer.
- A block that becomes all zeros becomes a hole ([block-pointers.md](block-pointers.md) § Holes).
- The last pass allocates nothing.

**The deferred list** is the block pointer list under the directory key `sync_bplist`
([dsl.md](dsl.md)). Its blocks are no longer referred to by the tree, and are still allocated in the
space maps. OpenZFS frees them and empties the list in pass 1 of the next txg that changes anything.
The list MUST exist, and can be empty. A writer that finds entries in it SHOULD free them in its
first commit, and MUST free each exactly once, in the txg in which it takes the entry off the list.
With `log_spacemap` active OpenZFS adds nothing to it.

Source: OpenZFS `module/zfs/spa.c`, `module/zfs/dsl_pool.c`, `module/zfs/zio.c`.

---

## How the MOS Is Written

The MOS has no dataset and no properties. Its blocks are written with fixed choices:

| Choice | Value |
|---|---|
| Checksum | `fletcher4`, at all levels ([checksums.md](checksums.md) § Which Algorithm Protects a Block) |
| Compression | The algorithm that "on" stands for: `lz4` when `lz4_compress` is active, else `lzjb` ([compression.md](compression.md) § Property Values) |
| Copies | 3, for every block ([block-pointers.md](block-pointers.md) § Number of Copies) |
| Deduplication, encryption | None |
| Dnode size | 512 bytes (one slot) |

A reader takes all of these from the block pointers and dnodes. A writer MUST use a checksum that
metadata may have, SHOULD use `fletcher4`, and SHOULD store three copies.

The root block pointer has type `DMU_OT_OBJSET` (11), level 0, the birth of the txg that wrote it,
and as fill count the number of objects in the MOS ([dmu.md](dmu.md) § What a Writer Keeps True).
The object set block is specified in [dmu.md](dmu.md) § The Object Set Block. Its intent-log header
is zero in the MOS: the MOS has no intent log.

Source: OpenZFS `module/zfs/dmu_objset.c`, `module/zfs/dmu.c`, `module/zfs/spa_misc.c`.

---

## The Configuration Object

The directory key `config` names the object that holds the configuration of the whole pool as a
packed nvlist. It is authoritative once the MOS is open. Its layout and the checks on it are in
[dsl.md](dsl.md) § Packed Configuration, and its keys in [labels.md](labels.md) § The
Configuration in the MOS. The key `txg` in it is the txg that wrote it.

A writer rewrites the object in each txg that changes the vdev configuration, and then also rewrites
the labels of the changed top-level vdevs in the same commit. Changes that count:

- a vdev added, removed, attached, detached, replaced or grown;
- a vdev's `metaslab_array`, `metaslab_shift`, `asize` or `DTL`;
- a per-vdev ZAP created or destroyed ([space-maps.md](space-maps.md) § Per-Vdev ZAPs);
- a leaf's persistent state (for example `offline` or `faulted`);
- the pool's name, state, version, host id or host name, or the features of `features_for_read` in
  the label ([features.md](features.md) § Features Named in the Label).

A writer SHOULD preserve the keys of the configuration that it does not understand. OpenZFS builds
the configuration anew each time and does not preserve them.

Source: OpenZFS `module/zfs/spa.c`, `module/zfs/spa_config.c`, `module/zfs/vdev.c`.

---

## Labels and Uberblocks

After the last pass, the commit of *T* ends with these steps. Each **flush** is a cache flush
command to every leaf of the vdevs named, and the next step begins only after all of them have
completed.

1. Build the uberblock ([labels.md](labels.md) § Writing Uberblocks). If nothing changed, neither
   blocks nor configuration, and multihost protection is off, stop here and write nothing.
2. **Flush** every leaf that holds a block written since the last commit.
3. If the configuration changed: write the configuration region of labels 0 and 2 on every leaf of
   each changed top-level vdev, with `txg` *T*. **Flush** these vdevs.
4. Write the uberblock into its slot in all four labels of each leaf of the chosen vdevs. **Flush**
   these vdevs.
5. If the configuration changed: write the configuration region of labels 1 and 3 on the same leaves
   as in step 3. **Flush** these vdevs.

Rules:

- Steps 3 and 5 write only the configuration region. They leave the boot environment block, the ring
  and the rest of the label as they are.
- **Chosen vdevs.** With a changed configuration, every top-level vdev. Without one, at least one.
  OpenZFS takes up to 3 that are neither log vdevs nor holes nor removed, and have a
  `metaslab_array` other than 0. It begins at a random one and prefers, in this order, those written
  in this txg, those of the special and dedup classes, then any.
- Labels on leaves that cannot be written are skipped. Their old content stays valid for the older
  uberblocks beside it, and a later import reads the newer labels of other leaves.
- Labels of spares and L2ARC devices that changed are written in steps 3 and 5 as well, and their
  failures are ignored.
- No write of the next txg may reuse space that the tree before *T* refers to until the flush of
  step 4 has completed.
- The labels written in step 5 MUST be complete and flushed before step 3 of a later commit.
  Otherwise both halves could be damaged at once.

### When a write fails

| Step | Enough | Otherwise |
|---|---|---|
| 3 and 5 | One label of the half written on each changed top-level vdev. Log vdevs, spares and L2ARC devices are not counted | Repeat from step 2 |
| 4 | One copy of the uberblock written, on any vdev with a `metaslab_array` other than 0 | Repeat from step 2 |

OpenZFS repeats the whole sequence once, with more effort for each write. If that fails too, it
suspends the pool, and repeats the sequence when the pool resumes. Repeating is safe: the same
content goes to the same places.

If a writer gives up after step 4 was issued, it does not know which tree the next import will find.
It MUST NOT write anything further to the pool in that case, except a repetition of the sequence.

**Flush failures.** OpenZFS ignores the result of a flush, and sends none to a device that has
reported that it does not support the command. A writer MUST NOT do step 4 when a flush of step 2 or
3 failed on a device that has a volatile write cache: the uberblock could then survive without the
blocks it leads to.

Source: OpenZFS `module/zfs/vdev_label.c`, `module/zfs/spa.c`, `module/zfs/uberblock.c`,
`module/zfs/zio.c`.

---

## What a Crash Can Leave

The states that a crash in the commit of *T* can leave, with *P* the txg committed before it. Writes
that were not flushed can have arrived in any combination, and a write can be torn: the checksum of
a label region, a slot or a block then does not verify.

| Crash | On disk | The next import opens |
|---|---|---|
| Before the flush of step 2 completes | Some blocks of *T* in space that is free in *P* | *P*. Nothing refers to those blocks |
| In step 3 | Also labels 0 and 2 that are old, new or damaged, in any mix | *P*. A new label has a `txg` above *P*'s uberblock and is passed over; labels 1 and 3 are intact |
| In step 4, no new uberblock valid | Labels 0 and 2 new, slots of *T* old or damaged | *P*, with labels 1 and 3 |
| In step 4, at least one new uberblock valid | Labels 0 and 2 new, some slots new | *T*, with labels 0 and 2. All blocks of *T* are on disk since step 2 |
| In step 5 | Labels 1 and 3 that are old, new or damaged | *T*, with labels 0 and 2 |
| After step 5 | All of *T* | *T* |

- A damaged slot of *T* costs at most the uberblock that was in that slot before, which is a whole
  turn of the ring older than *T* ([labels.md](labels.md) § The Uberblock Ring).
- This is why a reader takes a configuration only with a `txg` no greater than the uberblock's
  ([labels.md](labels.md) § Reading One Device's Configuration), and why it reads the rings of all
  leaves.
- A writer that has imported such a pool first rewrites all labels (§ The First Commits after an
  Import), before the next configuration change relies on them.
- Changes of *T* that were reported durable through the intent log are in the log blocks, and come
  back by replay ([intent-log.md](intent-log.md) § Replay).
- A crash while repeated labels or uberblocks are written gives no other state than these.

Source: OpenZFS `module/zfs/vdev_label.c`, `module/zfs/spa.c`.

---

## Importing a Pool

The steps in order. Each ends the import with the failure it names, unless it says otherwise.
"Writable" marks what a read-only import leaves out.

1. **Labels.** Assemble the pool from the devices' labels ([labels.md](labels.md) § Assembling a
   Pool). Without a pool GUID or a vdev tree there is no pool. Check each leaf's label against the
   tree.
2. **Uberblock.** Choose and check it, multihost activity included ([labels.md](labels.md)
   § Choosing the Uberblock). None: the pool cannot be opened.
3. **Label features.** Check the version and the `features_for_read` of the label
   ([features.md](features.md) § The Import Decision).
4. **MOS.** Read the object set block through `ub_rootbp`. Its type MUST be that of a meta object
   set ([dmu.md](dmu.md) § The Object Set Block). Failure: this state of the pool is damaged.
5. **Configuration.** Read the configuration object. Replace the assembled vdev tree by the one in
   it, keep the paths at which the devices were found, and check each leaf against it again. Refuse
   if `pool_guid` is not the one of the labels, or if a top-level vdev that is needed has too few
   leaves. OpenZFS refuses a missing log vdev too, unless it is told to go on without the logs.
6. **GUID sum.** Compare it ([labels.md](labels.md) § The GUID Sum). Different: refuse.
7. **Features of the MOS.** Read `features_for_read`, `features_for_write` and
   `feature_descriptions`, and with `enabled_txg` active `feature_enabled_txg`. Apply the rest of
   the import decision ([features.md](features.md) § The Import Decision). It can limit the import
   to read-only.
8. **Datasets.** Open the objects of the DSL ([dsl.md](dsl.md)), as in the table below.
9. **Pool values.** Read the checksum salt, the pool properties and the other directory entries of
   the table.
10. **Per-vdev ZAPs.** Compare the all-vdevs ZAP with the configuration
    ([space-maps.md](space-maps.md) § Per-Vdev ZAPs).
11. **Spares and L2ARC devices.** Read the lists under `spares` and `l2cache`, if present. A missing
    one of these devices does not stop an import.
12. **Space.** Writable: read each top-level vdev's metaslab array and space map headers, and each
    leaf's dirty time log. Then read the log space map ([space-maps.md](space-maps.md) § Replaying
    the Logs).
13. **Logs.** Writable: check that the intent logs can be claimed ([intent-log.md](intent-log.md)
    § Claim).
14. **Recent blocks.** OpenZFS reads all metadata with a birth of the uberblock's txg less 2 or
    later, and fails the import if any of it is damaged. This is a policy and not needed by the
    format.
15. Writable: claim the intent logs, and begin to commit (§ The First Commits after an Import).

A read-only import ends after step 14 and writes nothing, no label and no uberblock.

### Entries of the object directory at import

All are in the MOS's object 1. "Needed" means that OpenZFS fails the import of a version 5000 pool
without the entry. An optional entry that is absent means what the last column says; one that is
present and cannot be read fails the import.

| Key | Needed | Absent means |
|---|---|---|
| `config` | Yes | |
| `features_for_read`, `features_for_write`, `feature_descriptions` | Yes | |
| `feature_enabled_txg` | When `enabled_txg` is active | No txgs recorded |
| `root_dataset` | Yes. Its directory MUST hold the children `$MOS`, `$ORIGIN` with its snapshot, and `$FREE` | |
| `free_bpobj` | Yes | |
| `sync_bplist` | Yes | |
| `bptree_obj` | When `async_destroy` is active | Nothing is being destroyed |
| `empty_bpobj` | When `empty_bpobj` is active | No such object in use |
| `org.illumos:checksum_salt` | No | No salt yet |
| `deflate` | No | The space accounting of old pools ([dsl.md](dsl.md)) |
| `creation_version`, `history`, `pool_props` | No | Unknown; no history; all properties at their defaults |
| `errlog_last`, `errlog_scrub`, `scan`, `error_scrub`, `last_scrubbed_txg` | No | No errors recorded; never scrubbed ([scan.md](scan.md)) |
| `tmp_userrefs` | No | No temporary holds |
| `com.delphix:deleted_clones` | No | No livelist is being deleted |
| `com.delphix:vdev_zap_map` | By the rule of step 10 | |
| `com.delphix:log_spacemap_zap` | No | No logs |
| `com.delphix:zpool_checkpoint` | No | No checkpoint |
| `com.delphix:removing`, `com.delphix:obsolete_bpobj`, `com.delphix:condensing_indirect` | No | No device removal (out of scope) |

Source: OpenZFS `module/zfs/spa.c`, `module/zfs/dsl_pool.c`, `module/zfs/dsl_scan.c`,
`include/sys/dmu.h`.

---

## The First Commits after an Import

A writable import whose uberblock has the txg *N* begins with the txg *N* + 1. After going back it
begins as § Going Back to an Earlier Uberblock says.

1. **Txg *N* + 1** claims the intent logs of all datasets ([intent-log.md](intent-log.md) § Claim),
   before anything else is allocated. It changes the datasets' intent-log headers and allocates the
   log blocks.
2. The same commit, or the first one that changes anything, also stores a missing checksum salt and
   frees the blocks of the deferred list (§ Sync Passes).
3. If a claimed block has a birth above *N* + 1, commit up to that txg before the pool is used, so
   that no birth is in the future.
4. One commit marks every top-level vdev changed. So it writes the configuration object, all four
   labels of every leaf, with `state` 0 and the new host id and host name, and the uberblock on all
   of them. This MUST be done before the pool's vdev configuration is changed, and SHOULD be one of
   the first commits.
5. A vdev with `metaslab_array` 0 gets its metaslab shift and array in a later commit.

Intent logs are replayed when each dataset is mounted, and not by the import. OpenZFS then resumes
what was running: a resilver, a scrub, the deletion of datasets that are marked inconsistent,
initializing and trimming. It releases the temporary holds under `tmp_userrefs`.

Source: OpenZFS `module/zfs/spa.c`, `module/zfs/spa_config.c`, `module/zfs/dsl_pool.c`.

---

## Going Back to an Earlier Uberblock

Blocks that a txg frees stay untouched for two more txgs ([space-maps.md](space-maps.md) § Space a
Writer Does Not Use). While *N* is the newest uberblock, the trees of *N*, *N* - 1 and *N* - 2 are
therefore normally complete.

OpenZFS goes back only when the newest state cannot be opened and the user has asked for recovery:

1. Try the uberblocks in descending order of txg, each time the greatest below the last one tried,
   down to *N* - 2.
2. On a second, explicit request go further, down to txg 4. Blocks of these trees can have been
   overwritten, so OpenZFS then reads the metadata of the whole pool and not only the recent part.
3. Drop the intent logs instead of claiming them ([intent-log.md](intent-log.md) § Dropping a Log
   at Import).
4. Begin committing with the txg number of the **newest** uberblock that was abandoned, not with the
   number after the one opened. Its timestamp is later, so it is chosen over the abandoned uberblock
   of the same number.

It does not go back when the pool is in use by another host, or when the configuration it was given
is out of date.

Consequences for a writer:

- It MUST NOT write to space that the tree of its last committed uberblock refers to, and SHOULD
  also keep the trees of the two txg numbers before it.
- It MUST NOT depend on an earlier uberblock being usable. OpenZFS gives the delay up when a pool is
  nearly full.
- After going back to *R*, blocks that were written in *R* + 1 and later are free in the space maps
  of *R*, and labels can have a `txg` above *R*. The commit of step 4 of § The First Commits after
  an Import replaces these labels.

**Checkpoint.** A pool with the feature `zpool_checkpoint` active keeps a copy of an older uberblock
under the directory key `com.delphix:zpool_checkpoint`, and the space its tree needs stays allocated
or is listed in checkpoint maps ([space-maps.md](space-maps.md) § Other Space Maps). Going back to
it writes that copy as the newest uberblock ([labels.md](labels.md) § The Uberblock) and loads the
pool again. Out of scope.

Source: OpenZFS `module/zfs/spa.c`, `module/zfs/vdev_label.c`, `include/sys/txg.h`.

---

## Exporting a Pool

1. Stop accepting changes, and commit all that are outstanding. Datasets that are unmounted have no
   intent-log record left that is not committed ([intent-log.md](intent-log.md) § The Log and the
   Commit).
2. Mark every top-level vdev changed, and set the pool's state to 1, exported
   ([labels.md](labels.md) § Pool States).
3. With `log_spacemap` active, flush all metaslabs. OpenZFS does this in one txg. It shortens the
   next import, and the format does not need it.
4. Commit. All labels then have `state` 1.
5. Write nothing more to any device.

OpenZFS lets a few more txgs pass before it stops. They change nothing and so write nothing.

A pool that was not exported opens in the same way. The state in the label tells an importer only
whether another host may still be using the pool. Destroying a pool is the same procedure with
`state` 2 and without step 3.

Source: OpenZFS `module/zfs/spa.c`, `module/zfs/txg.c`.

---

## Creating a Pool

A new pool is the result of two parts: labels that do not yet make a pool, and then an ordinary
commit of txg 4.

### The labels

On every leaf, in all four labels ([labels.md](labels.md) § Label Regions):

1. Write the configuration region with `txg` 0. A reader does not assemble a pool from it.
2. Write the boot environment block empty.
3. Write the ring as [labels.md](labels.md) § The Uberblock Ring says for a new ring, so that no
   uberblock of an earlier pool on the device remains valid.

A writer MUST complete and flush this before the first commit's uberblock. A crash up to then leaves
no importable pool. What an earlier pool had on the device is lost.

Then choose each top-level vdev's `metaslab_shift` ([space-maps.md](space-maps.md) § Choosing the
shift). All space is free.

### The objects

The first commit holds at least the objects of [dsl.md](dsl.md) § The MOS of a New Pool, the file
system's objects in the root dataset ([zpl.md](zpl.md)), and these of the vdevs. Object 1 is the
object directory. The other object numbers are free, and every object is found by its entry. The
order in which they are made does not matter, only the finished tree.

| Object | Found by | Specified in |
|---|---|---|
| All-vdevs ZAP | `com.delphix:vdev_zap_map` | [space-maps.md](space-maps.md) § Per-Vdev ZAPs |
| A ZAP for each top-level vdev, each leaf, and with `vdev_zaps_v2` the root vdev | The configuration object | [space-maps.md](space-maps.md) § Per-Vdev ZAPs |
| Metaslab array of each top-level vdev | The configuration | [space-maps.md](space-maps.md) § The Metaslab Array |
| A space map for each metaslab with an allocation | The metaslab array | [space-maps.md](space-maps.md) § The Space Map Object |
| The log space map, its index and the unflushed txgs, when `log_spacemap` is used from the start | `com.delphix:log_spacemap_zap` and the top-level vdevs' ZAPs | [space-maps.md](space-maps.md) § The Log Space Map |

OpenZFS makes the objects in this order: the MOS with the object directory; the root DSL directory;
`$MOS`; `$FREE` and `free_bpobj`; `$ORIGIN`; the feature objects; the root dataset and its file
system; the history; the configuration object; `creation_version`; `deflate`; `sync_bplist`; the
pool properties and the features enabled. The commit itself then adds the salt and the objects of
the vdevs.

- Each enabled feature has its entries, with the count that the objects above give it
  ([features.md](features.md) § The Counts of the Core Set).
- All blocks have the birth 4.

### The commit

1. Write the datasets and the MOS, and converge (§ Sync Passes). The configuration object in its
   last version has `metaslab_array` and the numbers of the per-vdev ZAPs.
2. Write all labels with `txg` 4 and `state` 0, and the uberblock with `ub_txg` 4, on every leaf, in
   the order of § Labels and Uberblocks.

The pool exists from the first uberblock that is on stable storage.

Source: OpenZFS `module/zfs/spa.c`, `module/zfs/dsl_pool.c`, `module/zfs/vdev_label.c`,
`module/zfs/vdev.c`, `module/zfs/spa_history.c`, `include/sys/dmu.h`.

---

## Summarized By

None
