# ZFS Feature Flags

How a pool names the format features it uses, how a reader decides from them whether and how it may
import the pool, and the registry of every feature at the reference release with its status in
Seraph.

---

## Pool Versions and Features

A pool's format version is a 64-bit integer held in the uberblock and in the label configuration
([labels.md](labels.md)). Three ranges exist:

| Version | Meaning |
|---|---|
| 1 to 28 | A pool whose format is described by the version number alone. It holds no feature objects |
| 29 to 4999 | Not assigned. A reader refuses the pool |
| 5000 | A pool whose format is version 28 plus the features its feature objects name |

Every structure change after version 28 is a feature. A feature is named by a GUID: a reversed DNS
name, one colon, and a short name, such as `com.delphix:async_destroy`. Before the colon the
characters `a` to `z`, `0` to `9`, `.` and `-` are valid; after it `a` to `z`, `0` to `9` and
`_`. The GUID is what the disk holds; the short name is what a compatibility file
(§ Compatibility Files) and a user interface hold.

Source: OpenZFS `include/sys/fs/zfs.h`, `module/zcommon/zfeature_common.c`, `module/zfs/zfeature.c`.

---

## Feature States

A feature is in one of three states in a pool, told by a 64-bit count kept under its GUID in one of
two ZAP objects of the meta object set (§ Feature Objects):

| State | On disk | Meaning |
|---|---|---|
| disabled | No entry in either object | The pool holds nothing of the feature, and no writer may introduce it |
| enabled | An entry with the count 0 | The pool holds nothing of the feature yet; a writer that supports the feature may introduce it |
| active | An entry with a count above 0 | The pool may hold structures of the feature |

- A reader distinguishes only zero from non-zero. What a count counts is the feature's own rule
  (§ The Counts of the Core Set), and a writer that changes the structures keeps the count by that
  rule, since the next writer uses it to decide when the feature has left the pool.
- The count changes in the same transaction group as the structures it counts.
- A feature that is enabled is never disabled again. An active feature whose count returns to 0 is
  enabled, not disabled.
- Enabling a feature first enables every feature it depends on. A pool in which a feature is enabled
  and a dependency is not violates the format, with one exception: `encryption` without
  `bookmark_v2`, which early writers produced. OpenZFS reports that case and imports the pool.

Source: OpenZFS `module/zfs/zfeature.c`, `module/zfs/spa.c`.

---

## Feature Objects

The MOS object directory ([dsl.md](dsl.md)) of a version 5000 pool names up to four ZAP objects:

| Directory key | Entry key | Entry value | Presence |
|---|---|---|---|
| `features_for_read` | Feature GUID | The count, one 8-byte integer | Required |
| `features_for_write` | Feature GUID | The count, one 8-byte integer | Required |
| `feature_descriptions` | Feature GUID | A description for people, as a string with its terminating NUL (1-byte integers) | Required |
| `feature_enabled_txg` | Feature GUID | The transaction group in which the feature was enabled, one 8-byte integer | Required when `enabled_txg` is active, else absent |

- A feature that is read-only compatible has its count in `features_for_write`; any other feature
  has it in `features_for_read`. The object an entry is in is what classifies a feature the reader
  does not know.
- No GUID is in both objects.
- A writer adds the description when it enables the feature, and never removes it. Any text is
  valid: a reader uses it only to name a feature it does not know.
- `feature_enabled_txg` holds an entry for `enabled_txg` and for each feature enabled after it. A
  feature enabled earlier has none.
- Each object has the DMU type number 196, the self-describing type for a ZAP of metadata
  ([dmu.md](dmu.md)). The three required ones are created with the pool.

Decoder checks. A missing required object, or an entry whose value is not one 8-byte integer, is
damage: the pool is refused, because the decision of § The Import Decision cannot be made.

Source: OpenZFS `include/sys/dmu.h`, `module/zfs/zfeature.c`, `module/zfs/spa.c`.

---

## Features Named in the Label

The feature objects are in the MOS, and some features change how the MOS itself is stored. The label
configuration of every member therefore holds an nvlist under the key `features_for_read`
([labels.md](labels.md)), with one pair of type boolean (no value) for each **active** feature whose
registry row says "Label". The pair's name is the GUID. The count is not in the label: presence
means active.

- A version 5000 label without `features_for_read` is damage, and the pool is refused. An empty
  nvlist is valid.
- A reader checks the names before it follows the uberblock's root block pointer. One name outside
  its read set refuses the pool.
- While the MOS is being opened the label is the only source of a feature's state.
  `dynamic_gang_header` changes how a gang block of the MOS is read
  ([block-pointers.md](block-pointers.md)), so its state is taken from the label until the feature
  objects are read.
- A writer that moves such a feature to active adds its pair, and one that returns it to enabled
  removes the pair, in the labels written by the commit of the same transaction group
  ([transaction-groups.md](transaction-groups.md)).

Source: OpenZFS `module/zfs/spa.c`, `module/zfs/spa_misc.c`, `module/zfs/spa_config.c`.

---

## Features Recorded per Dataset

A feature whose registry row says "Per dataset" is also recorded on each dataset that uses it. The
DSL dataset object becomes an extensible dataset ([dsl.md](dsl.md)) and its ZAP holds an entry under
the feature's GUID:

| Value type | Features | Entry |
|---|---|---|
| Boolean | Every one but `redacted_datasets` | One 8-byte integer, written as 0. Presence means active; the value carries nothing |
| Array | `redacted_datasets` | Zero or more 8-byte integers, the GUIDs of the snapshots the dataset was redacted with respect to. Presence means active, an empty array included (unobserved) |

- The pool-wide count of such a feature is the number of datasets, snapshots included, that hold the
  entry.
- A snapshot takes the entries of its head dataset when it is created, and a clone those of its
  origin. Each copy adds 1 to the count.
- Except for `zilsaxattr`, an entry is not removed while the dataset's contents remain, even when
  the last block that used the feature is gone. Destroying the dataset subtracts 1 for each entry it
  holds.
- A dataset that holds the entry of a feature the reader does not support is refused as a dataset;
  the pool's own import decision does not change.

A writer adds the entry, when the dataset does not hold it yet, in the transaction group that first
gives the dataset:

| Feature | Trigger |
|---|---|
| `large_blocks` | A block whose logical size is above 131,072 bytes |
| `sha512`, `skein`, `edonr`, `blake3` | A block whose pointer names that checksum |
| `zstd_compress` | A block whose pointer names zstd. OpenZFS also adds it when the `compression` property is set to zstd |
| `large_dnode` | A dnode of more than one slot ([dmu.md](dmu.md)) |
| `zilsaxattr` | A new intent-log chain, in a file system of a pool that has the feature enabled. It is removed when the chain is destroyed ([intent-log.md](intent-log.md)) |
| `longname` | A directory entry whose name is longer than 255 bytes ([zpl.md](zpl.md)) |

Source: OpenZFS `module/zfs/dsl_dataset.c`, `module/zfs/dsl_destroy.c`, `module/zfs/dnode_sync.c`,
`module/zfs/zil.c`, `module/zfs/zio_checksum.c`, `module/zfs/zio_compress.c`,
`module/os/linux/zfs/zfs_dir.c`.

---

## The Import Decision

A reader holds two sets of features:

- the **read set**, the features whose structures it decodes correctly;
- the **write set**, a subset of the read set, the features whose structures and counts it also
  maintains.

It decides in this order. Each step that refuses names the features at fault by their GUIDs.

1. The uberblock's version is not in 1 to 28 and is not 5000: refuse.
2. The version is 5000 and the label has no `features_for_read`, or names a feature outside the read
   set: refuse.
3. Open the MOS. The version is 5000 and a required feature object is missing or damaged: refuse.
4. An entry of `features_for_read` has a non-zero count and its GUID is outside the read set:
   refuse.
5. An entry of either object has a non-zero count and its GUID is outside the write set: the pool
   may be imported read-only and never read-write.
6. Otherwise the features allow a read-write import.

The features do not say everything. The deduplication tables of the older form have no feature, and
only their keys in the object directory show them. A writer that does not maintain those tables adds
to step 5 that such a pool may be imported read-only and never read-write ([dsl.md](dsl.md) § The
Object Directory).

An entry whose count is 0 never restricts an import, whether or not the reader knows the feature. A
writer that imports such a pool read-write leaves the entry as it is.

A read-only import writes nothing: no intent-log claim or replay, no label and no uberblock.

OpenZFS has one set, which serves as both: an unsupported active feature in `features_for_read`
refuses the import, and one in `features_for_write` refuses a read-write import and permits a
read-only one.

Source: OpenZFS `module/zfs/spa.c`, `module/zfs/zfeature.c`. The separation of the two sets is
Seraph's own rule.

---

## Compatibility Files

A compatibility file lists features by short name. OpenZFS reads one when it creates a pool or
enables features on it, and enables no feature outside the list. The file's name is the value of the
pool property `compatibility` ([dsl.md](dsl.md)), a string; the file itself is not in the pool.

Format of the file (unobserved):

1. Its size is 1 to 16,384 bytes, and its last byte is a newline (`0x0a`).
2. It is a sequence of lines. In each line, a `#` and everything after it is a comment.
3. What remains of a line is a list of words separated by any number of spaces, tabs and commas.
   Empty lines are valid.
4. Each word is a feature's short name. Order and repetition mean nothing.

The property's value (unobserved):

| Value | Meaning |
|---|---|
| Absent, empty, or `off` | Every feature the software supports may be enabled |
| `legacy` | No feature may be enabled |
| Anything else | File names separated by commas. Each is an absolute path, or is looked up in `/etc/zfs/compatibility.d` and then in `/usr/share/zfs/compatibility.d`. The features that **every** named file lists may be enabled |

- A file that is missing, of a wrong size, or without the final newline is an error for the whole
  value.
- OpenZFS treats an unknown word as an error in a file of the first directory (and in one named by
  an absolute path) and as a warning in a file of the second.
- The list does not have to be closed under dependencies, but enabling a feature enables its
  dependencies, so a file that omits one does not keep it out. A file SHOULD be closed.
- The property restricts what is enabled from then on. It says nothing about which features the pool
  already has, and a reader MUST NOT decide an import by it.

Source: OpenZFS `lib/libzfs/libzfs_pool.c`, `include/sys/fs/zfs.h`, zpool-features(7)
§ Compatibility feature sets.

---

## Status in Seraph

Design intent; not yet implemented: no driver code exists
([services/fs/zfs/README.md](../README.md)). The driver is built in slices, and the registry's last
column names the slice that supports each feature:

| Slice | Contents |
|---|---|
| core | One data vdev, read and written; the intent log; scrub |
| redundancy | Mirrors, RAID-Z with expansion, resilver, spares |
| datasets over time | Snapshots, clones, bookmarks, send and receive |
| native encryption | Per-dataset keys |
| remaining features | Volumes, block cloning, deduplication, dRAID, device removal, allocation classes, checkpoints, quotas and limits, and the rest |

Status values that need more than the slice:

- **core** marks the core slice's **pinned set**, its write set and the contents of its
  compatibility file: a pool Seraph creates has these features and no other, and a read-write import
  needs every active feature to be among them.
- "core (read)" marks the features the core's read set holds beyond the pinned set: `skein` and
  `edonr`, whose checksums are verified, and `longname`, whose directory entries are read. A pool in
  which one is active is imported read-only until the slice that writes it.
- "refused" marks a feature no slice supports:
  - `redacted_datasets`: a redacted dataset lacks blocks its pointers name, so its contents are
    never served. The last slice refuses the dataset and not the pool; before it, the pool is
    refused.
  - `multi_vdev_crash_dump`: its active state says that a volume holds a system crash dump written
    past the normal write path. OpenZFS for Linux and FreeBSD enables the feature and never makes it
    active.

A pool of version 1 to 28, and a pool written in the other byte order, are imported read-only in
every slice.

The pinned set is closed under the dependencies of the registry:

`async_destroy`, `blake3`, `dynamic_gang_header`, `embedded_data`, `empty_bpobj`, `enabled_txg`,
`extensible_dataset`, `head_errlog`, `hole_birth`, `large_blocks`, `large_dnode`, `log_spacemap`,
`lz4_compress`, `sha512`, `spacemap_histogram`, `spacemap_v2`, `vdev_zaps_v2`, `zilsaxattr`,
`zstd_compress`.

Source: Seraph's own plan for the driver; what an active state means is in § Registry.

---

## Registry

Every feature OpenZFS registers at the reference release, 47 in all.

- **Read-only compatible**: the count is in `features_for_write`, and a reader without support may
  still import the pool read-only.
- **Label**: the feature is named in the label while it is active.
- **Active at once**: the feature goes to the count 1 in the act of enabling it, and stays active.
- **Per dataset**: § Features Recorded per Dataset applies.

| Feature | GUID | Depends on | Read-only compatible | Label | Active at once | Per dataset | Status in Seraph |
|---|---|---|---|---|---|---|---|
| `allocation_classes` | `org.zfsonlinux:allocation_classes` | none | yes | no | no | no | remaining features |
| `async_destroy` | `com.delphix:async_destroy` | none | yes | no | no | no | **core** |
| `blake3` | `org.openzfs:blake3` | `extensible_dataset` | no | no | no | yes | **core** |
| `block_cloning` | `com.fudosecurity:block_cloning` | none | yes | no | no | no | remaining features |
| `block_cloning_endian` | `com.truenas:block_cloning_endian` | none | yes | no | no | no | remaining features |
| `bookmark_v2` | `com.datto:bookmark_v2` | `bookmarks`, `extensible_dataset` | no | no | no | no | datasets over time |
| `bookmark_written` | `com.delphix:bookmark_written` | `bookmark_v2`, `bookmarks`, `extensible_dataset` | no | no | no | no | datasets over time |
| `bookmarks` | `com.delphix:bookmarks` | `extensible_dataset` | yes | no | no | no | datasets over time |
| `device_rebuild` | `org.openzfs:device_rebuild` | none | yes | no | no | no | redundancy |
| `device_removal` | `com.delphix:device_removal` | none | no | yes | no | no | remaining features |
| `draid` | `org.openzfs:draid` | none | no | yes | no | no | remaining features |
| `dynamic_gang_header` | `com.klarasystems:dynamic_gang_header` | none | no | yes | no | no | **core** |
| `edonr` | `org.illumos:edonr` | `extensible_dataset` | no | no | no | yes | core (read), remaining features (write) |
| `embedded_data` | `com.delphix:embedded_data` | none | no | yes | yes | no | **core** |
| `empty_bpobj` | `com.delphix:empty_bpobj` | none | yes | no | no | no | **core** |
| `enabled_txg` | `com.delphix:enabled_txg` | none | yes | no | no | no | **core** |
| `encryption` | `com.datto:encryption` | `bookmark_v2`, `extensible_dataset` | no | no | no | yes | native encryption |
| `extensible_dataset` | `com.delphix:extensible_dataset` | none | no | no | no | no | **core** |
| `fast_dedup` | `com.klarasystems:fast_dedup` | none | yes | no | no | no | remaining features |
| `filesystem_limits` | `com.joyent:filesystem_limits` | `extensible_dataset` | yes | no | no | no | remaining features |
| `head_errlog` | `com.delphix:head_errlog` | none | no | no | yes | no | **core** |
| `hole_birth` | `com.delphix:hole_birth` | `enabled_txg` | no | yes | yes | no | **core** |
| `large_blocks` | `org.open-zfs:large_blocks` | `extensible_dataset` | no | no | no | yes | **core** |
| `large_dnode` | `org.zfsonlinux:large_dnode` | `extensible_dataset` | no | no | no | yes | **core** |
| `large_microzap` | `com.klarasystems:large_microzap` | `extensible_dataset`, `large_blocks` | yes | no | no | yes | remaining features |
| `livelist` | `com.delphix:livelist` | `extensible_dataset` | yes | no | no | no | datasets over time |
| `log_spacemap` | `com.delphix:log_spacemap` | `spacemap_v2` | yes | no | no | no | **core** |
| `longname` | `org.zfsonlinux:longname` | `extensible_dataset` | no | no | no | yes | core (read), remaining features (write) |
| `lz4_compress` | `org.illumos:lz4_compress` | none | no | no | yes | no | **core** |
| `multi_vdev_crash_dump` | `com.joyent:multi_vdev_crash_dump` | none | no | no | no | no | refused |
| `obsolete_counts` | `com.delphix:obsolete_counts` | `device_removal`, `extensible_dataset` | yes | no | no | no | remaining features |
| `physical_rewrite` | `com.truenas:physical_rewrite` | `extensible_dataset` | yes | no | no | yes | remaining features |
| `project_quota` | `org.zfsonlinux:project_quota` | `extensible_dataset` | yes | no | no | yes | remaining features |
| `raidz_expansion` | `org.openzfs:raidz_expansion` | none | no | yes | no | no | redundancy |
| `redacted_datasets` | `com.delphix:redacted_datasets` | `extensible_dataset` | no | no | no | yes | refused |
| `redaction_bookmarks` | `com.delphix:redaction_bookmarks` | `bookmark_v2`, `bookmarks`, `extensible_dataset` | no | no | no | no | remaining features (read) |
| `redaction_list_spill` | `com.delphix:redaction_list_spill` | `redaction_bookmarks` | no | no | no | no | remaining features (read) |
| `resilver_defer` | `com.datto:resilver_defer` | none | yes | no | no | no | redundancy |
| `sha512` | `org.illumos:sha512` | `extensible_dataset` | no | no | no | yes | **core** |
| `skein` | `org.illumos:skein` | `extensible_dataset` | no | no | no | yes | core (read), remaining features (write) |
| `spacemap_histogram` | `com.delphix:spacemap_histogram` | none | yes | no | no | no | **core** |
| `spacemap_v2` | `com.delphix:spacemap_v2` | none | yes | no | yes | no | **core** |
| `userobj_accounting` | `org.zfsonlinux:userobj_accounting` | `extensible_dataset` | yes | no | no | yes | remaining features |
| `vdev_zaps_v2` | `com.klarasystems:vdev_zaps_v2` | none | no | yes | no | no | **core** |
| `zilsaxattr` | `org.openzfs:zilsaxattr` | `extensible_dataset` | yes | no | no | yes | **core** |
| `zpool_checkpoint` | `com.delphix:zpool_checkpoint` | none | yes | no | no | no | remaining features |
| `zstd_compress` | `org.freebsd:zstd_compress` | `extensible_dataset` | no | no | no | yes | **core** |

`dynamic_gang_header` is registered as not enabled by a general upgrade of a pool: OpenZFS enables
it only when it is named, by a property or in a compatibility file.

A feature that OpenZFS registers only on its development branch is not in the registry, and an
active one is an unknown feature to § The Import Decision.

Source: OpenZFS `module/zcommon/zfeature_common.c`, `include/zfeature_common.h`, zpool-features(7).

---

## The Counts of the Core Set

What a writer counts under each feature of the pinned set, and when the feature changes state.

| Feature | The count | Becomes active | Returns to enabled |
|---|---|---|---|
| `async_destroy` | 1 while the block-tree object of the background destroy exists ([dsl.md](dsl.md)) | A dataset's blocks are handed to the background destroy and no such object exists | The object is empty and is destroyed |
| `blake3`, `large_blocks`, `large_dnode`, `sha512`, `zstd_compress` | Datasets holding the feature's entry | § Features Recorded per Dataset | The last such dataset is destroyed |
| `dynamic_gang_header` | At least 1, and of no meaning beyond that | A writer whose gang block was limited by the 512-byte header turns to larger ones | Never |
| `embedded_data`, `head_errlog`, `hole_birth`, `lz4_compress`, `spacemap_v2` | 1 | The feature is enabled | Never |
| `empty_bpobj` | References to the one shared empty block-pointer object ([dsl.md](dsl.md)) | The first reference, with which the object and its directory entry `empty_bpobj` are created | The last reference goes, with which both are removed |
| `enabled_txg` | The entries of `feature_enabled_txg`: the feature itself and those enabled since | The feature is enabled | Never |
| `extensible_dataset` | MOS objects converted to the extensible form, which is a ZAP of type 196 in an object that keeps its DSL bonus ([dsl.md](dsl.md)) | The first conversion | The last converted object is freed |
| `log_spacemap` | 1 | The first log space map is written, with which the directory entry of its index is created ([space-maps.md](space-maps.md)) | Never |
| `spacemap_histogram` | Space map objects created with the larger bonus that holds a histogram ([space-maps.md](space-maps.md)) | The first such object | The last one is freed |
| `vdev_zaps_v2` | 1 | The root vdev's ZAP is created ([space-maps.md](space-maps.md)) | Never |
| `zilsaxattr` | Datasets holding the feature's entry | § Features Recorded per Dataset | The last such dataset loses its entry or is destroyed |

- OpenZFS raises the count of `dynamic_gang_header` once for each gang block that asks for the
  feature before the first increase is done, so the count can be any number above 0. A count of 8
  was observed.
- OpenZFS accepts `lz4_compress` enabled with the count 0, which older writers left, and raises the
  count to 1 in the first transaction group after a read-write import. A reader MUST NOT conclude
  from the count 0 of this one feature that the pool holds no LZ4 block.

Source: OpenZFS `module/zfs/zfeature.c`, `module/zfs/spa.c`, `module/zfs/dsl_destroy.c`,
`module/zfs/dsl_scan.c`, `module/zfs/bpobj.c`, `module/zfs/dmu_object.c`, `module/zfs/space_map.c`,
`module/zfs/spa_log_spacemap.c`, `module/zfs/vdev.c`, `module/zfs/zio.c`, `module/zfs/zil.c`,
`module/zfs/dsl_dataset.c`. The count of 8: a pool of OpenZFS 2.4.5, observed.

---

## Summarized By

None
