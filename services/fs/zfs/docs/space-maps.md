# ZFS Space Maps and Metaslabs

How a pool records which space is allocated: metaslabs, space maps, the log space map, the per-vdev
ZAPs that point at them, and the rules a writer keeps so that the record matches the block tree.

---

## Metaslabs

A top-level vdev's offset space (the space a DVA's offset addresses,
[block-pointers.md](block-pointers.md)) is divided into **metaslabs** of equal, power-of-two size.
Each has one space map. An allocated block never crosses a metaslab boundary.

The division is fixed by four values of the top-level vdev's configuration nvlist
([labels.md](labels.md)), each an unsigned 64-bit integer:

| Key | Meaning |
|---|---|
| `asize` | Allocatable size of the vdev in bytes |
| `ashift` | Base-2 logarithm of the vdev's sector, 9 to 16 |
| `metaslab_shift` | Base-2 logarithm of the metaslab size in bytes |
| `metaslab_array` | MOS object number of the metaslab array; 0 when it is not yet created |

- The number of metaslabs is `asize` >> `metaslab_shift`, rounded down. The remainder at the end of
  the vdev belongs to no metaslab and is never allocated.
- Metaslab *m* covers the bytes from *m* << `metaslab_shift` up to, not including, (*m* + 1) <<
  `metaslab_shift`. The one exception is a dRAID vdev, whose metaslabs can start later and be
  smaller; it is out of scope.
- The metaslab of a vdev offset is offset >> `metaslab_shift`.
- `metaslab_shift` never changes during the life of the vdev. When the vdev grows, `asize` grows and
  metaslabs are added at the end.

How `asize` follows from the size of a device, and where vdev offset 0 is on it, are in
[labels.md](labels.md) § The Allocatable Range.

A configuration with `metaslab_array` 0 and `metaslab_shift` 0 is a vdev that was added and not yet
prepared for allocation. It holds no blocks. A writer chooses its shift and creates its array in a
later transaction group (txg).

### Choosing the shift

The format accepts any shift that the checks of § Reading a Space Map accept, and OpenZFS checks the
count of metaslabs at no import. Its own writer chooses, for a new vdev:

1. Let *c* be `asize` >> 29.
2. If *c* is below 16, the shift is the base-2 logarithm, rounded down, of `asize` / 16.
3. If *c* is 16 to 200, the shift is 29 (512 MiB).
4. If *c* is above 200, the shift is one more than the base-2 logarithm, rounded down, of `asize`
   / 200.
5. A result below 24 becomes 24 (16 MiB, the largest block). A result above 34 becomes 34 (16 GiB),
   unless that gives more than 131,072 metaslabs; then it is one more than the base-2 logarithm,
   rounded down, of `asize` / 131,072.

A writer MUST choose at least 24, so that a block of 16 MiB fits a metaslab.

Source: OpenZFS `include/sys/metaslab_impl.h`, `include/sys/vdev_impl.h`, `include/sys/fs/zfs.h`,
`module/zfs/vdev.c`, `module/zfs/metaslab.c`.

---

## The Metaslab Array

The object that `metaslab_array` names is a MOS object of type `DMU_OT_OBJECT_ARRAY` with no bonus.
Its data is an array of native 64-bit object numbers, one per metaslab: the entry of metaslab *m* is
at byte *m* * 8 and names the metaslab's space map object.

- An entry of 0 means that the metaslab has no space map yet: all of it is free.
- A read beyond the object's last block, or in a hole, gives zeros, and so free metaslabs.
- OpenZFS creates the array with 512-byte blocks. A reader takes the block size from the dnode.
- OpenZFS creates a space map object the first time the metaslab's space changes, and writes its
  number into the array in the same txg.

The array MUST exist before any block is allocated from the vdev, and its number MUST be in the
configuration that the same commit writes to the MOS and the labels
([transaction-groups.md](transaction-groups.md) § The Configuration Object).

Source: OpenZFS `module/zfs/vdev.c`, `module/zfs/metaslab.c`.

---

## The Space Map Object

A space map is a MOS object of type `DMU_OT_SPACE_MAP`. Its data is a sequence of 64-bit native
words that are appended to and never changed in place, except when the whole map is rewritten
(§ Condensing). Its bonus, of type `DMU_OT_SPACE_MAP_HEADER`, is the header. It has two sizes.

The short header is the first 0x18 (24) bytes of the table. The long header is the whole table,
0x140 (320) bytes.

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 8 | `smp_object` | Object number of this map. Not used by OpenZFS when reading; its writer sets it at every write |
| 0x08 | 8 | `smp_length` | Bytes of the data in use, a multiple of 8. Words at or beyond it have no meaning |
| 0x10 | 8 | `smp_alloc` | Signed. Bytes the map's ALLOC entries cover, less the bytes its FREE entries cover |
| 0x18 | 40 | `smp_pad` | Reserved, zero |
| 0x40 | 256 | `smp_histogram` | 32 counts of 8 bytes each, described below |

- A reader tells the two headers apart by the dnode's bonus length: 24 or 320.
- A writer creates the long header when `spacemap_histogram` is enabled, and adds 1 to that
  feature's count for each such object. Freeing an object whose bonus is not 24 bytes long
  subtracts 1.
- `smp_alloc` is the allocated space of a metaslab's map, and is then between 0 and the metaslab
  size. It is negative (unobserved) in a checkpoint map, which holds only FREE entries
  (§ Other Space Maps).
- OpenZFS creates all space maps with 16 KiB indirect blocks. A reader takes both block sizes from
  the dnode.

| Map | Data block size OpenZFS creates |
|---|---|
| Metaslab, `log_spacemap` enabled | 128 KiB |
| Metaslab, `log_spacemap` not enabled | 16 KiB |
| Log | 128 KiB |
| Dirty time log | 4 KiB |
| Checkpoint, obsolete | 128 KiB |

### The histogram

Count *i* of `smp_histogram` is the number of free runs in the metaslab whose length in bytes is at
least 2^(*i* + `ashift`) and less than 2^(*i* + `ashift` + 1). Longer runs go into count 31, each as
the number of runs of 2^(31 + `ashift`) bytes that its power-of-two length class holds: a run of
class 2^(31 + `ashift` + *k*) adds 2^*k*.

It is an estimate, and no reader may depend on it for correctness. OpenZFS ranks metaslabs by it
before it loads one. Its writer recomputes the histogram from the free runs when it has the metaslab
loaded, and otherwise only adds the runs freed in the txg and removes nothing. Free space that is
not yet reusable (§ Space a Writer Does Not Use) is counted as free, and changes that are still only
in the log space map are included. A writer SHOULD write a histogram of the metaslab's free runs
each time it changes the metaslab's space, whether the change goes to the metaslab's map or to the
log. OpenZFS can pass over an unloaded metaslab whose histogram is zero, as if it had no free space.

Source: OpenZFS `include/sys/space_map.h`, `module/zfs/space_map.c`, `module/zfs/metaslab.c`,
`module/zfs/vdev.c`, `module/zfs/spa_log_spacemap.c`.

---

## Space Map Entries

Each entry is one or two words. The top bits of its first word tell which kind it is:

| Bits 63:62 of the first word | Entry |
|---|---|
| 0b00, 0b01 | One-word entry (bit 63 is 0; bit 62 belongs to the offset) |
| 0b10 | Debug entry, one word |
| 0b11 | Two-word entry |

Offsets and runs are in units of 1 << *shift* bytes, and offsets count from the map's *start*. Both
depend on what the map describes, and are not stored in it:

| Map | Start | Size covered | Unit |
|---|---|---|---|
| Metaslab *m* | *m* << `metaslab_shift`, a vdev offset | 1 << `metaslab_shift` | 1 << `ashift` bytes |
| Log | 0 of the vdev each entry names | Unbounded | 512 bytes, whatever the `ashift` |
| Checkpoint | 0 of the vdev | `asize` | 1 << `ashift` bytes |
| Obsolete | 0 of the vdev | `asize` | 1 byte |
| Dirty time log | 0 | Unbounded | 1 txg |

The type bit is 0 for **ALLOC** and 1 for **FREE** in both entry forms.

### One-word entry

| Bits | Field | Meaning |
|---|---|---|
| 63 | Prefix | 0 |
| 62:16 | Offset | First unit of the run, from the map's start; 47 bits |
| 15 | Type | 0 ALLOC, 1 FREE |
| 14:0 | Run | Number of units, less 1; 1 to 32,768 units |

A word of zero is a valid entry: ALLOC of one unit at offset 0.

### Two-word entry

First word:

| Bits | Field | Meaning |
|---|---|---|
| 63:62 | Prefix | 0b11 |
| 61:60 | Padding | Zero; ignored by OpenZFS |
| 59:24 | Run | Number of units, less 1; 1 to 2^36 units |
| 23:0 | Vdev | Top-level vdev id in a log space map |

Second word:

| Bits | Field | Meaning |
|---|---|---|
| 63 | Type | 0 ALLOC, 1 FREE |
| 62:0 | Offset | First unit of the run, from the map's start |

In a map that belongs to one vdev the vdev field carries no information. OpenZFS writes 0 there and
ignores it. The second word has no prefix: it is known only by its position.

The two words of an entry MUST lie in the same data block of the object. Where one word is left in a
block, a writer fills it with a padding entry and starts the two-word entry in the next block.
OpenZFS reads each block on its own and does not join an entry across two.

### Debug entry

| Bits | Field | Meaning |
|---|---|---|
| 63:62 | Prefix | 0b10 |
| 61:60 | Action | The type of the entries that follow: 0 ALLOC, 1 FREE |
| 59:50 | Sync pass | Low 10 bits of the sync pass that wrote them |
| 49:0 | Txg | Low 50 bits of the txg that wrote them |

A debug entry changes no space. One whose txg is 0 is padding, and its other fields are zero: the
word 0x8000000000000000. A debug entry counts in `smp_length` and not in `smp_alloc`.

### Examples

A vdev with `ashift` 12 and `metaslab_shift` 29; a run of 128 KiB at offset 0x100000 of metaslab 3,
which is vdev offset 0x60100000; vdev id 0; written in sync pass 1 of txg 4.

| Entry | Words |
|---|---|
| Debug entry before ALLOC entries | 0x8004000000000004 |
| Debug entry before FREE entries | 0x9004000000000004 |
| ALLOC in the metaslab's map (offset 0x100, run 32, units of 4 KiB) | 0x000000000100001F |
| FREE in the metaslab's map | 0x000000000100801F |
| ALLOC in the log (offset 0x300800, run 256, units of 512 bytes) | 0xC0000000FF000000, 0x0000000000300800 |
| FREE in the log | 0xC0000000FF000000, 0x8000000000300800 |

Source: OpenZFS `include/sys/space_map.h`, `include/sys/spa.h`, `module/zfs/space_map.c`. The
examples were computed from the tables.

---

## Reading a Space Map

A metaslab's map alone gives its state only up to the changes that the log space map still holds.
§ Replaying the Logs completes it.

1. Take the metaslab's object number from the metaslab array. If it is 0, the whole metaslab is
   free; stop.
2. Read the header. Start with the whole metaslab free.
3. Read words in order from the first to byte `smp_length`. Skip debug entries. Remove the run of
   each ALLOC entry from the free set, and add the run of each FREE entry to it.
4. The result is the free set. Every other unit is allocated.

Entries are in the order they were written, and the order matters: a run can be allocated, freed and
allocated again.

A decoder MUST check, before it uses a value:

- `metaslab_shift`: at least `ashift` and at most 63; the metaslab count it gives is no more than
  the reader can hold. `ashift`: 9 to 16. `asize`: not 0, and no larger than the device allows.
  OpenZFS refuses a top-level vdev whose `ashift` or `asize` is 0.
- The object: type `DMU_OT_SPACE_MAP`, bonus type `DMU_OT_SPACE_MAP_HEADER`, bonus length 24 or 320.
- `smp_length`: a multiple of 8, and no larger than the object's data (its highest block number plus
  1, times its block size).
- `smp_alloc` of a metaslab's map: 0 to the metaslab size.
- The first word of a two-word entry: not the last word of its block, and not the last word before
  `smp_length`.
- Each run: offset plus run, computed without overflow, is no more than the size the map covers.
- Each ALLOC entry of a metaslab's map covers space that is free at that point, and each FREE entry
  space that is allocated.
- At the end, the allocated bytes equal `smp_alloc`.

A failure means that the map is corrupt. A reader that does not write MAY ignore it, because reading
files needs no space map. A writer MUST NOT allocate from or free into that metaslab. At a writable
import OpenZFS fails when a map's object or header cannot be read; it reads the entries later, and
stops the system when one contradicts the state. At a read-only import it opens no metaslab's map.

Source: OpenZFS `module/zfs/space_map.c`, `module/zfs/range_tree.c`, `module/zfs/metaslab.c`,
`module/zfs/vdev.c`.

---

## Appending to a Space Map

A writer adds one set of runs of one type at a time:

1. If the set is empty, write no entry.
2. Append a debug entry with the type, the sync pass and the txg.
3. Append an entry for each run. A run longer than the entry form holds becomes several entries.
4. Add the set's size to `smp_alloc` for ALLOC, or subtract it for FREE. Set `smp_length` to the end
   of the last word. Set `smp_object`.

The change is part of the MOS, and becomes current with the commit like any other MOS block.

- Within one sync pass the ALLOC runs MUST be written before the FREE runs. A block can be allocated
  and freed in the same pass, and the two entries are then consistent only in this order.
- A two-word entry MUST NOT be written unless `spacemap_v2` is active.
- OpenZFS writes a two-word entry when the offset is 2^47 units or more, when the run is longer than
  32,768 units, or when the map is a log, and a one-word entry otherwise. Its reader accepts either
  form for any run that fits. A log entry MUST be a two-word entry, for its vdev id.
- OpenZFS writes the runs of a set in ascending order of offset and joins adjacent ones. Its reader
  depends on neither.
- OpenZFS's `zdb` checks the debug entries of a log (§ Consistency Checks). Nothing else depends on
  them.

Source: OpenZFS `module/zfs/space_map.c`, `module/zfs/metaslab.c`.

---

## Condensing

A map grows with every change. A writer shortens it by writing it again from the current state. When
to do so is the writer's choice. OpenZFS condenses a loaded metaslab, in sync pass 1 only, when it
has no allocatable space, or when the map is at least twice the estimated size of a condensed one
and also longer than four times the larger of its block size and the vdev's sector.

1. Free all the data of the object, set `smp_length` and `smp_alloc` to 0 and clear the histogram.
   When the object has a header or block size other than the one the writer now creates, free it,
   create another, and write its number into the metaslab array.
2. Append entries whose result is the metaslab's state. OpenZFS appends an ALLOC of the whole
   metaslab, then a FREE of every free run, including the runs not yet reusable.
3. Write the histogram.

The state written is the one before the current txg's own changes. Those are appended afterwards, to
the map or to the log, as in any txg. When the log space map is active, the condensed map includes
every earlier change that only the logs held, so condensing is also a flush, and step 4 of
§ Flushing a Metaslab follows.

Freeing and rewriting the data is safe across a crash for the same reason as every other change: the
old blocks stay in place until the commit, and are reused only after the delay of § Space a Writer
Does Not Use.

Source: OpenZFS `module/zfs/metaslab.c`, `module/zfs/space_map.c`.

---

## The Log Space Map

When the feature `log_spacemap` is active, the changes of a txg are not appended to each metaslab's
own map. They go to one **log** for the whole pool, one log object per txg. Each metaslab's map is
brought up to date (**flushed**) from time to time, and logs that no metaslab needs any more are
freed.

### The index of logs

The MOS object directory ([dsl.md](dsl.md)) entry `com.delphix:log_spacemap_zap` holds the object
number of a ZAP of type `DMU_OTN_ZAP_METADATA`. It has one entry per log:

| Part | Value |
|---|---|
| Name | The log's txg in lowercase hexadecimal, without prefix or leading zeros |
| Value | One 64-bit integer: the object number of the log |

When the directory entry is absent the pool has no logs, and every metaslab's map is complete. The
ZAP and its directory entry are created with the first log, and the count of `log_spacemap` becomes
1 at the same time. It never goes back to 0.

### A log

A log is a space map object (§ The Space Map Object). Its entries are two-word entries with the
top-level vdev id, and offsets and runs in units of 512 bytes from vdev offset 0. `smp_alloc` is the
net change of the txg and can have either sign. Its histogram is zero.

A writer creates the log of a txg at the first change of space in that txg, or when it flushes a
metaslab in that txg. In every sync pass it appends, for each metaslab with changes, the ALLOC runs
and then the FREE runs. An entry does not cross a metaslab boundary. A txg that changes no space and
flushes nothing has no log.

### The unflushed txg of each metaslab

The entry `com.delphix:ms_unflushed_phys_txgs` of a top-level vdev's ZAP (§ Per-Vdev ZAPs) holds the
number of a MOS object of type `DMU_OTN_UINT64_METADATA` with no bonus. Although it is named in a
ZAP, it is not one: its data is an array of 8-byte records, one per metaslab, at byte *m* * 8.

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 8 | `msp_unflushed_txg` | The metaslab's unflushed txg, *U* below; 0 when no log has an entry for the metaslab |

Record size: 8 bytes. OpenZFS creates the object with 128 KiB blocks.

- The metaslab's own map holds exactly the changes of the txgs **before** *U*.
- The logs of txg *U* and later hold the rest. Entries for this metaslab in an older log are already
  in its map, and MUST NOT be applied again.
- When the entry is absent from the vdev's ZAP, *U* is 0 for every metaslab of the vdev.
- A metaslab with a *U* other than 0 MUST have a space map object, and a log for exactly the txg *U*
  MUST exist.

Source: OpenZFS `include/sys/spa_log_spacemap.h`, `include/sys/metaslab_impl.h`,
`include/sys/fs/zfs.h`, `include/sys/dmu.h`, `module/zfs/spa_log_spacemap.c`,
`module/zfs/metaslab.c`, `module/zfs/zap.c`.

---

## Replaying the Logs

At a writable import, after the metaslab arrays are read:

1. For each top-level vdev that has a ZAP with `com.delphix:ms_unflushed_phys_txgs`, read the
   unflushed txg *U* of each of its metaslabs. All others have a *U* of 0.
2. Look up `com.delphix:log_spacemap_zap` in the object directory. If it is absent there are no
   logs: go to step 5. Otherwise list the (txg, object) pairs of the ZAP.
3. For each metaslab with a *U* other than 0, find the log of txg *U*. If there is none, refuse the
   import.
4. Take the logs in ascending order of txg, and the entries of each in order. For each entry:
   1. Find the top-level vdev by the entry's vdev id. Skip the entry if that vdev has no metaslabs
      any more: its type is `hole` or `indirect`.
   2. Compute the vdev offset and length in bytes (units of 512 bytes), and the metaslab.
   3. Skip the entry if the log's txg is less than the metaslab's *U*.
   4. Otherwise apply it to the metaslab's two sets of **unflushed** runs. For an ALLOC, remove from
      the unflushed frees whatever part of the run is there, and add the rest to the unflushed
      allocs. For a FREE, remove from the unflushed allocs whatever part is there, and add the rest
      to the unflushed frees.
5. A metaslab's free set is the one its map gives, less the unflushed allocs, plus the unflushed
   frees. Its allocated space is `smp_alloc` plus the size of the unflushed allocs less that of the
   unflushed frees.

Keeping the two sets is what a later flush needs. A reader that only wants the free set gets the
same result by applying the entries that step 4 keeps directly to the metaslab's state.

OpenZFS does steps 1 to 3 at a read-only import too, and fails that import when they fail. It then
reads no log.

Checks a decoder MUST make on a log entry, beside those of § Reading a Space Map. OpenZFS makes none
of the first three; it assumes that its own writer kept them.

- It is a two-word entry.
- The vdev id is less than the number of children of the root vdev.
- The metaslab index, offset >> `metaslab_shift`, is less than the vdev's metaslab count, and the
  run ends within the same metaslab.
- Offset and length are multiples of the vdev's sector.
- The run is free before an ALLOC and allocated before a FREE.

Checks on the index: the name parses as a hexadecimal number and is not 0; the value names an
allocated object of type `DMU_OT_SPACE_MAP`; no log is newer than the uberblock's txg. A failure of
any of these means that the free space is unknown, and a writable import MUST be refused.

Source: OpenZFS `module/zfs/spa_log_spacemap.c`, `module/zfs/range_tree.c`, `module/zfs/metaslab.c`.

---

## Flushing a Metaslab

A writer flushes a metaslab in sync pass 1, before it appends that txg's changes to the log:

1. Make sure that the log of the current txg *T* exists, with its entry in the index.
2. Append the metaslab's unflushed allocs to its own map as ALLOC runs, then its unflushed frees as
   FREE runs (§ Appending to a Space Map). Alternatively condense the map (§ Condensing).
3. Empty both unflushed sets.
4. Set the metaslab's unflushed txg to *T*.

The changes that txg *T* itself makes to the metaslab then go to the log of *T*, and into the
unflushed sets.

- A metaslab whose *U* is 0 and that changes in txg *T* gets *U* = *T* before its changes are
  logged. When its vdev has no array of unflushed txgs, the writer creates the object and its entry
  in the vdev's ZAP.
- A metaslab with no unflushed changes can have its *U* set to *T* with nothing appended.
- A log whose txg is less than the smallest *U*, over all metaslabs of the pool whose *U* is not 0,
  is obsolete. A writer SHOULD free the log object and MUST remove its index entry in the same txg.
- A log MUST NOT be freed while any metaslab's *U* is less than or equal to its txg.

How many metaslabs to flush in a txg is the writer's choice. OpenZFS bounds the total length of the
logs and the memory of the unflushed sets, and flushes the metaslabs with the smallest *U* first. It
stores neither bound on disk. At export it flushes every metaslab in one txg *T*, which leaves one
log, that of *T*.

A writer that supports `log_spacemap` and finds it enabled MUST use the log for every later change.
OpenZFS's `zdb` and its importer take a *U* other than 0 to mean that the metaslab's map has nothing
from txg *U* on.

Source: OpenZFS `module/zfs/spa_log_spacemap.c`, `module/zfs/metaslab.c`.

---

## Other Space Maps

Three more kinds of space map object use the same header and entries, with the start and unit that
§ Space Map Entries gives.

**Dirty time log (DTL).** A leaf's configuration key `DTL` holds the object number of a map whose
"space" is txgs: ALLOC entries cover the txgs whose writes the leaf is missing. Absent or 0 means
that nothing is missing. OpenZFS loads it at a writable import by adding the ALLOC runs and removing
FREE runs. It rewrites the map whole, with ALLOC entries only, each time it changes. When the object
is replaced, the number in the configuration changes too. A writer that does not change a DTL MUST
keep the key and the object.

**Checkpoint map.** The entry `com.delphix:pool_checkpoint_sm` of a top-level vdev's ZAP names it.
It exists only when the feature `zpool_checkpoint` is active, and holds one FREE entry for each run
that was freed since the checkpoint while the checkpoint still refers to it. Such a run stays
allocated in the metaslab's map and MUST NOT be reused. Writing a pool with a checkpoint is out of
scope.

**Obsolete map.** The entry `com.delphix:indirect_obsolete_sm` of a top-level vdev's ZAP names it.
It belongs to a removed vdev whose type is `indirect`. Device removal is out of scope.

Each object of these kinds with the long header counts in the feature `spacemap_histogram`.

Source: OpenZFS `module/zfs/vdev.c`, `module/zfs/metaslab.c`, `module/zfs/space_map.c`,
`module/zfs/spa_checkpoint.c`, `include/sys/fs/zfs.h`.

---

## Per-Vdev ZAPs

Each leaf and each top-level vdev has a ZAP in the MOS for values that belong to it. So does the
root vdev, when `vdev_zaps_v2` is active. A vdev that is both a top-level vdev and a leaf has two,
one in each role. All are of type `DMU_OTN_ZAP_METADATA`.

### How they are found

These keys are in the configuration object of the MOS
([transaction-groups.md](transaction-groups.md) § The Configuration Object), and never in a label:

| Key | In | Type | Meaning |
|---|---|---|---|
| `com.delphix:vdev_zap_leaf` | The nvlist of a leaf | Unsigned 64-bit | Object number of its leaf ZAP |
| `com.delphix:vdev_zap_top` | The nvlist of a top-level vdev | Unsigned 64-bit | Object number of its top-level ZAP |
| `com.klarasystems:vdev_zap_root` | The nvlist of the root vdev | Unsigned 64-bit | Object number of the root vdev's ZAP; present only when `vdev_zaps_v2` is active |
| `com.delphix:has_per_vdev_zaps` | The top level of the configuration | Boolean without a value | The writer of this configuration knows the per-vdev ZAPs |

The object directory entry `com.delphix:vdev_zap_map` names one more ZAP, the **all-vdevs ZAP**,
which lists them. For each per-vdev ZAP it has an entry whose name is the ZAP's object number in
lowercase hexadecimal, without prefix, and whose value is the same number as one 64-bit integer.

| `com.delphix:vdev_zap_map` | `com.delphix:has_per_vdev_zaps` | Meaning |
|---|---|---|
| Present | Present | Normal |
| Absent | Absent | No per-vdev ZAPs yet. A writer creates the map, and the ZAPs, when it next writes the configuration |
| Present | Absent | A writer that did not know these ZAPs rewrote the configuration, and lost the numbers. A writer destroys every listed ZAP and the map, then creates new ones |
| Absent | Present | Corrupt. OpenZFS stops the system |

A writer MUST:

- write the sentinel `com.delphix:has_per_vdev_zaps` and all the numbers each time it writes the
  configuration object;
- create the missing ZAPs when it writes the configuration object, and add each to the all-vdevs ZAP
  in the same txg, except for vdevs of the types `hole` and `missing` and those being removed;
- remove a ZAP's entry from the all-vdevs ZAP when it destroys the ZAP;
- create the root vdev's ZAP when `vdev_zaps_v2` is enabled, and set that feature's count to 1 then;
- preserve every entry it does not understand.

A reader checks that the listed numbers are those that the configuration holds, without duplicates,
and that each is an allocated object of type `DMU_OTN_ZAP_METADATA`.

### Entries of a top-level vdev's ZAP

"Integer" is one 64-bit integer.

| Key | Value | Meaning |
|---|---|---|
| `com.delphix:ms_unflushed_phys_txgs` | Integer | Object of the unflushed txgs (§ The Log Space Map) |
| `com.delphix:pool_checkpoint_sm` | Integer | Object of the checkpoint map (§ Other Space Maps) |
| `com.delphix:indirect_obsolete_sm` | Integer | Object of the obsolete map (§ Other Space Maps) |
| `com.delphix:obsolete_counts_are_precise` | Integer | A flag of device removal, not an object number. Out of scope |
| `org.zfsonlinux:allocation_bias` | Bytes with a terminating NUL | `log`, `special` or `dedup`: what the vdev is reserved for. Absent for a normal vdev. At most 64 bytes with the NUL |
| `org.openzfs:vdev_rebuild` | 12 integers | State of a sequential rebuild, below. Mirrors and dRAID only. Out of scope |
| `org.openzfs:raidz_expand_state`, `org.openzfs:raidz_expand_start_time`, `org.openzfs:raidz_expand_end_time`, `org.openzfs:raidz_expand_bytes_copied` | Integer each | RAID-Z expansion. Out of scope |

A writer creates `org.zfsonlinux:allocation_bias` with the ZAP, for a vdev that has a bias.

The 12 integers of `org.openzfs:vdev_rebuild`, 0x60 (96) bytes:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 8 | `vrp_rebuild_state` | 0 none, 1 active, 2 canceled (unobserved), 3 complete |
| 0x08 | 8 | `vrp_last_offset` | The end of the last range known to be rebuilt, a vdev offset in bytes. More can be on the disk |
| 0x10 | 8 | `vrp_min_txg` | The rebuild covers blocks born after this txg |
| 0x18 | 8 | `vrp_max_txg` | And born before this one |
| 0x20 | 8 | `vrp_start_time` | Seconds since 1970 |
| 0x28 | 8 | `vrp_end_time` | Seconds since 1970 |
| 0x30 | 8 | `vrp_scan_time_ms` | Run time, milliseconds |
| 0x38 | 8 | `vrp_bytes_scanned` | Bytes |
| 0x40 | 8 | `vrp_bytes_issued` | Bytes |
| 0x48 | 8 | `vrp_bytes_rebuilt` | Bytes |
| 0x50 | 8 | `vrp_bytes_est` | Estimated total, bytes |
| 0x58 | 8 | `vrp_errors` | Count of errors. Above 0: (unobserved) |

### Entries of a leaf's ZAP

Each value is one 64-bit integer.

| Key | Meaning |
|---|---|
| `com.delphix:next_offset_to_initialize` | Vdev offset in bytes at which initializing the free space continues |
| `com.delphix:vdev_initialize_state` | 0 none, 1 active, 2 canceled, 3 suspended, 4 complete |
| `com.delphix:vdev_initialize_action_time` | Time of the last change of that state, seconds since 1970 |
| `org.zfsonlinux:next_offset_to_trim` | Vdev offset in bytes at which a manual trim continues |
| `org.zfsonlinux:vdev_trim_state` | 0 none, 1 active, 2 canceled, 3 suspended, 4 complete |
| `org.zfsonlinux:vdev_trim_action_time` | Time of the last change of that state, seconds since 1970 |
| `org.zfsonlinux:vdev_trim_rate` | Requested rate, bytes per second; 0 for no limit |
| `org.zfsonlinux:vdev_trim_partial` | Not 0 when metaslabs without a space map are skipped |
| `org.zfsonlinux:vdev_trim_secure` | Not 0 for a secure trim |

OpenZFS resumes an active initialize or trim after a writable import. A writer that does neither
leaves the entries unchanged.

### Vdev properties

The properties of vdevprops(7) are entries of the same ZAPs, under the plain property name: in the
root vdev's ZAP for the root vdev, else in the top-level ZAP for a top-level vdev, else in the leaf
ZAP. A numeric or indexed property is one 64-bit integer, and a text property is bytes with a
terminating NUL.

- The settable names are `comment`, `path`, `allocating`, `failfast`, `checksum_n`, `checksum_t`,
  `io_n`, `io_t`, `slow_io_n`, `slow_io_t`, `slow_io_events`, `sit_out` and `autosit`.
- A name with a colon is a user property: text with its NUL, removed when it is set to the empty
  string.
- None of them changes how the pool's data is read.

Source: OpenZFS `include/sys/fs/zfs.h`, `include/sys/vdev_rebuild.h`, `module/zfs/vdev.c`,
`module/zfs/spa.c`, `module/zfs/spa_config.c`, `module/zfs/vdev_label.c`,
`module/zcommon/zpool_prop.c`, vdevprops(7).

---

## Space a Writer Does Not Use

**Space outside the metaslabs.** The labels, the boot area and the remainder after the last metaslab
are in no space map, and no DVA addresses them (§ Metaslabs).

**Space freed in the current txg.** The last uberblock's tree still refers to it. A writer MUST NOT
allocate it in the same txg: if the commit does not complete, the pool opens at the previous
uberblock and needs the old contents. Blocks that the current txg itself allocated and then freed
are not in that tree, but OpenZFS delays their reuse in the same way.

**Space freed in the last txgs.** OpenZFS reuses space freed in txg *T* only after txg *T* + 2 has
committed. The space map records it as free in *T*: the delay is kept in memory only, and is not
stored. It is what lets an import go back to an earlier uberblock
([transaction-groups.md](transaction-groups.md) § Going Back to an Earlier Uberblock): the trees of
the uberblocks of the last three txgs stay intact. A writer MUST NOT reuse space that the newest
committed uberblock's tree refers to, and SHOULD keep OpenZFS's delay of two further txgs.

- OpenZFS counts every txg, including one that wrote no uberblock.
- OpenZFS itself gives the delay up when the free space of the pool is no more than its reserve, and
  for a vdev that is being removed or whose RAID-Z group is being expanded. An import therefore
  cannot rely on earlier uberblocks.
- After an import the delayed space is not known. OpenZFS treats all space that the maps give as
  free as reusable at once.

**The reserve.** OpenZFS keeps part of a pool unused ("slop space") so that operations that free
space can always complete: 1/32 of the pool's space and at most 128 GiB, less (by at most half) the
metaslabs it keeps for the intent log, and at least the smaller of 128 MiB and half of the pool.
This is a limit that its writer puts on its users. It is not stored, and no reader checks it. A
writer SHOULD keep a reserve of its own, because every free needs new MOS blocks. No step of
OpenZFS's import depends on it.

**Space held for a checkpoint** (§ Other Space Maps).

Source: OpenZFS `include/sys/txg.h`, `module/zfs/metaslab.c`, `module/zfs/spa_misc.c`,
`module/zfs/vdev.c`.

---

## Consistency Checks

What must hold in every committed state. OpenZFS's `zdb` verifies all of these except where a line
says otherwise, and a checker for a writer needs the same set.

Space against blocks:

1. The space that the metaslab maps and the logs together give as allocated is exactly the union of
   the DVAs of all blocks the pool refers to, each with its allocated size. Space in the maps with
   no block is **leaked**. A block outside the allocated space is a reference to freed space.
2. No two blocks overlap, except where block cloning or deduplication records the sharing.
3. The blocks are those of the MOS and of every dataset and snapshot, with the block trees of each
   object set's meta-dnode and accounting dnodes ([dmu.md](dmu.md)), the gang headers and gang
   members, the intent-log blocks of each dataset ([intent-log.md](intent-log.md)), and the blocks
   queued for freeing: in the objects that the directory entries `sync_bplist`, `free_bpobj` and
   `bptree_obj` name, and in deleted livelists ([dsl.md](dsl.md)). Blocks that a dataset's deadlist
   names are still referred to by a snapshot and are counted there.
   With `fast_dedup` there is one more kind: a deduplicated block whose last reference is gone stays
   allocated while its entry, with a reference count of 0, waits in a log of its table. Only a
   checker that reads those logs can tell it from leaked space. One that does not MUST NOT report a
   leak as certain, or free the space, in a pool that has a directory key starting with `DDT-`
   ([dsl.md](dsl.md) § The Object Directory).
4. Runs of a checkpoint map are allocated in the metaslab maps, lie within one metaslab each, and
   are left out of item 1.
5. The sum of the allocated sizes of item 3 equals the sum of `smp_alloc` over all metaslab maps
   plus the net of the unflushed log entries. A block that several pointers refer to, by
   deduplication or block cloning, is taken once here, while the sums of a dataset charge it once
   for each pointer ([dsl.md](dsl.md) § What Each Sum Means).
6. Each DVA lies in one metaslab, and its offset and allocated size are multiples of the vdev's
   sector ([block-pointers.md](block-pointers.md)).

Within the maps:

7. The entries of a map give `smp_alloc`.
8. No entry allocates space that is allocated or frees space that is free, in a metaslab's map
   followed by its unflushed log entries.
9. The txg of the last debug entry of each log is the log's txg.
10. Each metaslab with a *U* other than 0 has a log of txg *U*. OpenZFS's import verifies this.

Objects and counts:

11. Every allocated MOS object is referred to, and every object referred to is allocated. Of this
    document: the metaslab arrays, the space maps, the DTL, checkpoint and obsolete maps, the
    unflushed txg arrays, the log index and its logs, the all-vdevs ZAP and every ZAP it lists.
12. The count of `spacemap_histogram` equals the number of space map objects with the long header:
    DTL, metaslab, obsolete, checkpoint and log maps together.
13. The number of entries of the all-vdevs ZAP is the number of per-vdev ZAPs in the configuration.

Source: OpenZFS `cmd/zdb/zdb.c`, `module/zfs/spa_log_spacemap.c`, `module/zfs/spa.c`.

---

## Summarized By

None
