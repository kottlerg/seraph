# ZFS Dataset and Snapshot Layer

The objects of the MOS that name everything else in a pool, the tree of datasets, their properties,
the lists of blocks that wait to be freed, and the rules by which space is charged to a dataset.

In this document the **birth** of a block, and the transaction group it was **born** in, are its
allocation birth ([block-pointers.md](block-pointers.md) § Birth Transaction Groups).

---

## The Object Directory

Object 1 of the MOS is a ZAP of type 1 (`OBJECT_DIRECTORY`). Each key is a string. Unless a table
says otherwise the value is one 8-byte integer, the number of an object in the MOS.

Keys a reader of the core slice uses:

| Key | Value | Object | Presence |
|---|---|---|---|
| `root_dataset` | Object number | The root DSL directory (§ DSL Directory) | Required |
| `config` | Object number | The packed configuration (§ Packed Configuration) | Required |
| `sync_bplist` | Object number | The list of deferred frees, a bpobj (§ Free Lists at a Commit) | Required |
| `features_for_read`, `features_for_write`, `feature_descriptions` | Object number | The feature objects ([features.md](features.md) § Feature Objects) | Required in version 5000, else absent |
| `feature_enabled_txg` | Object number | The same section | Present while `enabled_txg` is active |
| `free_bpobj` | Object number | The list of background frees, a bpobj (§ Free Lists at a Commit) | Required from version 26 |
| `bptree_obj` | Object number | The trees being destroyed (§ Block-Tree List) | Present exactly while `async_destroy` is active |
| `empty_bpobj` | Object number | The shared empty bpobj (§ The Shared Empty List) | Present exactly while `empty_bpobj` is active |
| `deflate` | The number 1. **Not an object number** | None | Absent in a pool whose space is not deflated (§ Space Charged for a Block) |
| `creation_version` | The pool version at creation. **Not an object number** | None | Optional |
| `pool_props` | Object number | The pool properties (§ Pool Properties) | Absent until a property is set |
| `history` | Object number | The command history (§ Pool History) | Optional |
| `errlog_last`, `errlog_scrub` | Object number, or 0 for none | The error logs ([scan.md](scan.md)) | Optional |
| `scan` | 24 integers of 8 bytes | None | Absent until the first scan ([scan.md](scan.md)) |
| `error_scrub` | 9 integers of 8 bytes | None | Optional ([scan.md](scan.md)) |
| `last_scrubbed_txg` | A transaction group number. **Not an object number** | None | Optional ([scan.md](scan.md)) |
| `org.illumos:checksum_salt` | 32 integers of 1 byte | None | The salt of the keyed checksums ([checksums.md](checksums.md)). Optional until one is used |
| `com.delphix:vdev_zap_map` | Object number | The list of the per-vdev ZAPs, a ZAP of type 0xC4 ([space-maps.md](space-maps.md)) | Tied to the configuration key `com.delphix:has_per_vdev_zaps`, below |
| `com.delphix:log_spacemap_zap` | Object number | The index of the log space maps ([space-maps.md](space-maps.md)) | Present once `log_spacemap` is active |
| `tmp_userrefs` | Object number | The temporary holds (§ Holds) | Optional |

Keys that belong to later slices:

| Key | Value | Purpose |
|---|---|---|
| `spares` | Object number of a packed nvlist | The hot spares, an nvlist array under the nvlist key `spares` |
| `l2cache` | Object number of a packed nvlist | The cache devices, an nvlist array under the nvlist key `l2cache` |
| `DDT-` *checksum* `-` *type* `-` *class* | Object number of a ZAP of type 42 | One deduplication table. An example is `DDT-sha256-zap-duplicate`. With `fast_dedup` the key is in the directory of its checksum, not in this one |
| `DDT-statistics` | Object number of a ZAP of type 43 | Statistics of the deduplication tables |
| `DDT-` *checksum* | Object number of a ZAP of type 0xC4 | The directory of one checksum's tables and logs, with `fast_dedup`. Its keys are those of the tables, `DDT-log-` *checksum* `-0` and `-1` with the object numbers of two logs of type 0xC3, and `version` and `flags`, whose values are plain numbers and name no object |
| `com.delphix:deleted_clones` | Object number of a ZAP of type 0xC4 | Livelists of destroyed clones whose blocks are still to be freed (§ Livelists) |
| `com.fudosecurity:brt:vdev:` *vdev id, decimal* | Object number of an object of type 0xC3 with a bonus of type 0xC3 | The references block cloning added to blocks of one vdev. The first word of the bonus is the object number of a ZAP of type 0xC4 with the entries, which nothing else names. Its layout is out of scope |
| `com.delphix:removing` | 7 integers of 8 bytes | Progress of a device removal |
| `com.delphix:obsolete_bpobj` | Object number of a bpobj | Blocks on a removed vdev that are no longer referenced |
| `com.delphix:condensing_indirect` | 3 integers of 8 bytes | Progress of the rewrite of a removed vdev's mapping |
| `com.delphix:zpool_checkpoint` | An uberblock as an array of 8-byte integers | The pool's checkpoint |
| `com.klarasystems:txg_log_time:minutes`, `:days`, `:months` (the same prefix) | 515 integers of 8 bytes: head, tail, length, then 256 pairs of a time and a transaction group | A record of which transaction group was current at a time |
| `scrub_func`, `scrub_queue`, `scrub_bookmark`, `scrub_ddt_bookmark`, `scrub_ddt_class_max`, `scrub_min_txg`, `scrub_max_txg`, `scrub_errors` | One or more 8-byte integers | A scrub in the form of pools before version 25 ([scan.md](scan.md)) |

Rules:

- A reader ignores a key it does not know: whether it may open the pool is decided by
  [features.md](features.md) alone. A writer keeps such a key and its value unchanged.
- **Deduplication has no feature of its own.** Only `fast_dedup` is a feature; the tables of the
  older form exist in any pool of version 21 or above that has used the `dedup` property, and
  nothing but the keys that start with `DDT-` shows them. A block whose pointer has the dedup bit
  can have more references than the pointers a writer sees. A writer that does not maintain the
  tables MUST NOT import read-write a pool that has such a key.
- `txg_log_time` is informational. OpenZFS opens a pool in which those values are absent or damaged.
  A writer that does not maintain them leaves them as they are.
- `com.delphix:vdev_zap_map` and the configuration have to agree. A pool whose configuration has
  `com.delphix:has_per_vdev_zaps` and whose directory lacks the map makes OpenZFS stop with a panic.
  The opposite case, a map without the configuration key, makes OpenZFS destroy every ZAP the map
  lists and build them again, because software that does not know per-vdev ZAPs has written the
  configuration.
- `org.illumos:checksum_salt` is created with random bytes by the first read-write import that does
  not find it. A writer MUST NOT change one that exists: every block with a keyed checksum depends
  on it.

Checks of a decoder, for every value that is an object number: the ZAP entry has exactly the integer
size and count of the table, and the object exists and has the type the table or the named section
gives. An entry of another shape is damage.

Source: OpenZFS `include/sys/dmu.h`, `module/zfs/spa.c`, `module/zfs/dsl_pool.c`,
`module/zfs/dsl_scan.c`, `module/zfs/ddt.c`, `include/sys/vdev_removal.h`,
`module/zfs/vdev_removal.c`, `module/zfs/vdev_indirect.c`, `module/zfs/spa_checkpoint.c`,
`include/zfs_crrd.h`.

---

## Packed Configuration

The object under `config` holds the pool's configuration as one packed nvlist, whose keys
[labels.md](labels.md) specifies.

| Item | Value |
|---|---|
| Object type | 3 (`PACKED_NVLIST`) |
| Data block | 16,384 bytes when OpenZFS creates it; a reader takes what the dnode says |
| Bonus type | 4 (`PACKED_NVLIST_SIZE`) |
| Bonus | 8 bytes: the length of the packed nvlist in bytes, a native 8-byte integer |
| Contents | The nvlist in the XDR encoding. What follows it, to the end of the last block, is not defined |

A reader:

1. Checks the bonus type and that the bonus has at least 8 bytes.
2. Reads exactly the bonus's length from offset 0. A length of 0, or beyond the object's data, is
   damage.
3. Decodes the nvlist. A pool whose configuration does not decode is not opened.
4. Uses its `vdev_tree` in place of the one from the labels. The sum of the vdev GUIDs of that tree,
   modulo 2^64, MUST equal the uberblock's `ub_guid_sum` ([labels.md](labels.md) § The GUID Sum).

A writer rewrites the object, and its bonus, in the same commit as any change to the configuration:
the vdev tree, the version, or a property that is kept in it
([transaction-groups.md](transaction-groups.md)). Writing it in full and padding it with zeros to a
multiple of 16,384 bytes is what OpenZFS does; only the bonus length is binding. Older writers left
the end of an earlier, longer list behind the new one.

The objects under `spares` and `l2cache` have the same form.

Source: OpenZFS `module/zfs/spa.c`, `module/zfs/spa_config.c`, `module/zfs/spa_misc.c`. The bytes
after the list: older pools, observed.

---

## Pool Properties

The object under `pool_props` is a ZAP of type 31 (`POOL_PROPS`). A key is the property's name. A
number, a switch or an index is one 8-byte integer; a string is an array of 1-byte integers with its
terminating NUL. A property without an entry has its default.

| Key | Type | Values | Default |
|---|---|---|---|
| `bootfs` | Integer | The object number of a DSL dataset in the MOS | None |
| `failmode` | Index | 0 `wait`, 1 `continue`, 2 `panic` | 0 |
| `autoreplace` | Switch | 0 off, 1 on | 0 |
| `autoexpand` | Switch | 0 off, 1 on | 0 |
| `autotrim` | Switch | 0 off, 1 on | 0 |
| `delegation` | Switch | 0 off, 1 on | 1 |
| `listsnapshots` | Switch | 0 off, 1 on | 0 |
| `multihost` | Switch | 0 off, 1 on ([labels.md](labels.md)) | 0 |
| `ashift` | Integer | The sector size exponent for vdevs added later: 0 automatic, or 9 to 16. The `ashift` of an existing vdev is in the configuration | 0 |
| `dedup_table_quota` | Integer | Bytes. 0 none, all ones automatic | All ones |
| A name that contains `:` | String | Free text of a user property | None |

- Kept elsewhere: `comment` and `compatibility` are keys of the configuration
  ([labels.md](labels.md)), and the version is in the uberblock and the configuration.
  `altroot`, `cachefile` and `readonly` are properties of one import and are not stored.
- A writer removes the entry when a string property is set to the empty string.
- A writer that destroys the dataset `bootfs` names removes that entry in the same commit.
- A reader treats an unknown key, or an index out of its range, as absent. Neither refuses the pool.

Source: OpenZFS `module/zcommon/zpool_prop.c`, `module/zfs/spa.c`, `include/sys/fs/zfs.h`.

---

## Integer-Keyed Maps

Several ZAPs below are keyed by a number or are sets of numbers. Their keys are strings all the
same:

- An **integer key** is the number in hexadecimal, in lower case, without a prefix and without
  leading zeros. Zero is `0`.
- An **integer set** has for each member an integer key whose value is the same number, as one
  8-byte integer.

Source: OpenZFS `module/zfs/zap.c`.

---

## DSL Directory

A DSL directory is a node of the tree of names: it holds what a file system or volume has whether or
not snapshots of it exist. Its data is in the bonus buffer of an object of type 12 (`DSL_DIR`) with
the bonus type 12.

256 bytes, all native 8-byte integers:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 8 | `dd_creation_time` | Seconds since 1970-01-01 UTC. Written at creation; OpenZFS reads the time of the dataset instead |
| 0x08 | 8 | `dd_head_dataset_obj` | The object of the head dataset. 0 in the directories that have none (§ Special Directories) |
| 0x10 | 8 | `dd_parent_obj` | The parent directory. 0 in the root directory |
| 0x18 | 8 | `dd_origin_obj` | The snapshot this directory's head was created from: a real origin for a clone, otherwise the `$ORIGIN` snapshot. 0 when there is neither |
| 0x20 | 8 | `dd_child_dir_zapobj` | The children: a ZAP of type 13 from a child's name to its directory object |
| 0x28 | 8 | `dd_used_bytes` | Space charged to this directory and everything below it, in bytes (§ Space Accounting) |
| 0x30 | 8 | `dd_compressed_bytes` | The sum of the physical sizes of the same blocks |
| 0x38 | 8 | `dd_uncompressed_bytes` | The sum of their sizes before compression |
| 0x40 | 8 | `dd_quota` | The limit on `dd_used_bytes`, in bytes. 0 for none |
| 0x48 | 8 | `dd_reserved` | The space reserved for the directory, in bytes. 0 for none |
| 0x50 | 8 | `dd_props_zapobj` | The properties: a ZAP of type 15 (§ Dataset Properties) |
| 0x58 | 8 | `dd_deleg_zapobj` | The delegated permissions: a ZAP of type 32, or 0 (§ Delegated Permissions) |
| 0x60 | 8 | `dd_flags` | Bit 0 (`USED_BREAKDOWN`): the next field is valid. Other bits are reserved |
| 0x68 | 40 | `dd_used_breakdown` | Five integers that divide `dd_used_bytes`, from the table below |
| 0x90 | 8 | `dd_clones` | The clones made from snapshots of this directory: an integer set of type 52 whose members are the clones' head datasets, or 0 |
| 0x98 | 104 | padding | Zero |

| Index | Name | The part of `dd_used_bytes` that is |
|---|---|---|
| 0 | `HEAD` | Referenced by the head dataset and born after the directory's origin |
| 1 | `SNAP` | Referenced by the directory's snapshots only |
| 2 | `CHILD` | The `dd_used_bytes` of the child directories |
| 3 | `CHILD_RSRV` | Reserved for child directories and not used by them |
| 4 | `REFRSRV` | Reserved by the head's `refreservation` and not used |

- With the flag set, the five entries add up to `dd_used_bytes`. Pools before version 13 have
  directories without the flag, whose breakdown is not valid.
- `dd_quota` and `dd_reserved` repeat the effective values of the `quota` and `reservation`
  properties. A writer changes the field and the property together. The field is what enforcement
  uses.

### Extended directory

A directory object is **extended** when it also holds a ZAP. The object's type is then 0xC4
(`DMU_OTN_ZAP_METADATA`), its bonus type and bonus stay as they are, and its data is the ZAP. An
object of the type 12 has no data, and a reader treats every key as absent.

| Key | Value | Meaning |
|---|---|---|
| `com.joyent:filesystem_count` | One 8-byte integer | The directories below this one, with `filesystem_limits` |
| `com.joyent:snapshot_count` | One 8-byte integer | The snapshots of this directory and those below it, with `filesystem_limits` |
| `com.ixsystems:snapshots_changed` | Two 8-byte integers: seconds, nanoseconds | The time a snapshot of the directory's dataset was last created or destroyed |
| `com.datto:crypto_key_obj` | One 8-byte integer, an object number | The wrapped keys. The dataset is encrypted, and its contents are out of scope |
| `com.delphix:livelist` | One 8-byte integer, an object number | The clone's livelist (§ Livelists) |

To extend an object, a writer changes the object type to 0xC4, creates an empty ZAP as its data, and
adds 1 to the count of `extensible_dataset`, all in one transaction group. It needs that feature to
be enabled. An extended object is never turned back; when it is freed the count falls by 1.

With `filesystem_limits` active, a writer that creates or destroys a directory or snapshot adds the
change to the count of each directory from the parent (for a snapshot, its own directory) upward,
and stops at the first that has no count. Directories whose names start with `$` are not counted.

The counts come to exist in two ways. A directory that is created while the feature is active gets
both with the value 0 (§ Creating a Dataset). Setting the first limit on a directory that has none
computes them for it and for every directory below it that has none, from the children and the
snapshots. That computation leaves out temporary snapshots, whose names start with `%`. Creating or
destroying one changes the counts like any other snapshot.

Checks of a decoder: the bonus type is 12 and the bonus has at least 256 bytes; each object number
that is not 0 names an object of the type the table gives. Otherwise the directory is damaged.

Source: OpenZFS `include/sys/dsl_dir.h`, `module/zfs/dsl_dir.c`, `module/zfs/dmu_object.c`,
`module/zfs/zap_micro.c`.

### Special Directories

Names that start with `$` cannot be given by a user. The root directory has these children:

| Name | Head dataset | Created | Use |
|---|---|---|---|
| `$MOS` | None | With the pool | Its space is the space of the MOS's own blocks |
| `$ORIGIN` | Yes, with one snapshot also named `$ORIGIN` | With the pool, from version 11 | The empty snapshot every dataset that is not a clone starts from |
| `$FREE` | None | With the pool, from version 26 | Its space is that of blocks that no dataset references and that are still to be freed |
| `$LEAK` | None | When a background free gives up blocks it cannot read | Its space is that of blocks lost in this way. Optional |

- `$MOS` is required in every pool; `$ORIGIN` with its head and snapshot from version 11; `$FREE`
  from version 26.
- `%recv` is a child directory of a file system that is being received into: a clone that replaces
  the head when the stream is complete. It is a directory like any other, with a head dataset. Other
  names that start with `%` are temporary in the same way.
- A list of datasets for a user leaves out every name that starts with `$` or `%`.

Source: OpenZFS `module/zfs/dsl_pool.c`, `include/sys/dsl_dir.h`, `module/zfs/dsl_scan.c`,
`module/zfs/dmu_recv.c`, `module/zfs/zfs_ioctl.c`.

---

## DSL Dataset

A DSL dataset names one object set. It is either the **head** of a directory, which changes, or a
**snapshot**, which does not. Its data is in the bonus buffer of an object of type 16
(`DSL_DATASET`) with the bonus type 16.

320 bytes. Every field but `ds_bp` is a native 8-byte integer:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x000 | 8 | `ds_dir_obj` | The DSL directory the dataset belongs to |
| 0x008 | 8 | `ds_prev_snap_obj` | The newest snapshot older than this dataset: of the same directory or, for the oldest, the origin. 0 for none |
| 0x010 | 8 | `ds_prev_snap_txg` | The `ds_creation_txg` of that snapshot. 0 for none |
| 0x018 | 8 | `ds_next_snap_obj` | Snapshots: the next newer snapshot of the directory, or its head if there is none. 0 in a head |
| 0x020 | 8 | `ds_snapnames_zapobj` | Heads: the snapshots by name, a ZAP of type 14 from a name to a dataset object. 0 in a snapshot |
| 0x028 | 8 | `ds_num_children` | Snapshots: 1 for the next snapshot or head, and 1 for each clone made from it. 0 in a head |
| 0x030 | 8 | `ds_creation_time` | Seconds since 1970-01-01 UTC |
| 0x038 | 8 | `ds_creation_txg` | The transaction group the dataset was created in, or 1 (below) |
| 0x040 | 8 | `ds_deadlist_obj` | The deadlist (§ Deadlists) |
| 0x048 | 8 | `ds_referenced_bytes` | Space of all blocks the dataset references |
| 0x050 | 8 | `ds_compressed_bytes` | The sum of their physical sizes |
| 0x058 | 8 | `ds_uncompressed_bytes` | The sum of their sizes before compression |
| 0x060 | 8 | `ds_unique_bytes` | Space of the blocks that only this dataset references (§ What Each Sum Means). Valid if flag bit 2 is set |
| 0x068 | 8 | `ds_fsid_guid` | A 56-bit number that is unique among the open datasets of a system. It can change, and it identifies a mount |
| 0x070 | 8 | `ds_guid` | A random 64-bit number that never changes. It identifies the dataset in streams |
| 0x078 | 8 | `ds_flags` | Bit field, below |
| 0x080 | 128 | `ds_bp` | The pointer to the object set block ([dmu.md](dmu.md) § The Object Set Block). A hole is an empty set |
| 0x100 | 8 | `ds_next_clones_obj` | Snapshots: an integer set of type 37, below, or 0 |
| 0x108 | 8 | `ds_props_obj` | Snapshots: properties of the snapshot itself, a ZAP of type 15, or 0 |
| 0x110 | 8 | `ds_userrefs_obj` | Snapshots: holds, a ZAP of type 41, or 0 (§ Holds) |
| 0x118 | 40 | padding | Zero |

`ds_flags`:

| Bits | Field | Meaning |
|---|---|---|
| 0 | `INCONSISTENT` | The contents are incomplete: a receive or a destroy has not finished (unobserved) |
| 1 | `NOPROMOTE` | The clone must not be promoted (unobserved) |
| 2 | `UNIQUE_ACCURATE` | `ds_unique_bytes` is correct. Set in every dataset from version 9 |
| 3 | `DEFER_DESTROY` | A snapshot that is destroyed when its last hold and last clone go |
| 15:4 | reserved | Zero |
| 16 | `CI_DATASET` | File names in the dataset are matched without regard to case ([zpl.md](zpl.md)), and so are its snapshot names |
| 63:17 | reserved | Zero |

- **A dataset is a snapshot exactly when `ds_num_children` is not 0.**
- `ds_creation_txg` is 1 for the `$ORIGIN` snapshot, and for a dataset created in the pool's first
  transaction group, 4.
- `ds_next_clones_obj` has one member for each clone made from the snapshot: the oldest dataset of
  the clone, which is its oldest snapshot if it has one and its head if not. It is the dataset whose
  `ds_prev_snap_obj` is this snapshot without being the `ds_next_snap_obj` of it. Pools before
  version 11 do not have it, and software of that time can have left the set incomplete: if it has
  not `ds_num_children` - 1 members, the clones are found from the `dd_origin_obj` of every
  directory.
- The chain from a head by `ds_prev_snap_obj` goes through its snapshots from new to old, crosses to
  the origin's directory for a clone, and ends at the `$ORIGIN` snapshot.

### Extended dataset

A dataset object is extended in the same way as a directory (§ Extended directory): type 0xC4, bonus
type 16. Its ZAP can hold:

| Key | Value | Meaning |
|---|---|---|
| A feature GUID | As [features.md](features.md) § Features Recorded per Dataset says | The dataset uses the feature |
| `com.delphix:bookmarks` | One 8-byte integer, an object number | The dataset's bookmarks (§ Bookmarks) |
| `com.delphix:remap_deadlist` | One 8-byte integer, an object number | A deadlist of blocks on a removed vdev. Out of scope |
| `com.datto:ivset_guid` | One 8-byte integer | Identifies the set of initialisation vectors of an encrypted snapshot. Out of scope |

and, while an interrupted receive can be resumed, the state of it:

| Key | Value | Meaning |
|---|---|---|
| `com.delphix:resume_fromguid` | 8-byte integer | The GUID of the snapshot the stream starts from. Absent for a full stream |
| `com.delphix:resume_toguid` | 8-byte integer | The GUID of the snapshot the stream makes |
| `com.delphix:resume_toname` | String with its NUL | The name of that snapshot |
| `com.delphix:resume_object`, `com.delphix:resume_offset` | 8-byte integer each | The object and the byte offset to continue from |
| `com.delphix:resume_bytes` | 8-byte integer | Bytes received so far |
| `com.delphix:resume_largeblockok`, `com.delphix:resume_embedok`, `com.delphix:resume_compressok`, `com.datto:resume_rawok` | 8-byte integer 1 | Kinds of record the stream uses. The presence of the key is the information |
| `com.delphix:resume_redact_book_snaps` | Array of 8-byte integers | GUIDs of snapshots for a redacted stream |

A dataset with `INCONSISTENT` set is not mounted or served. OpenZFS destroys one it finds at a
read-write import unless it has resume state. A writer that cannot resume a receive keeps a dataset
with resume state as it is, or destroys it as a whole.

Checks of a decoder:

1. The bonus type is 16 and the bonus has at least 320 bytes. Otherwise refuse the object.
2. `ds_dir_obj` names a directory. For a head, that directory's `dd_head_dataset_obj` is this
   object.
3. In a snapshot, `ds_prev_snap_txg` is less than `ds_creation_txg`. In a head there is no such
   relation, since its snapshots are newer than the head's creation.
4. `ds_bp` passes the checks of [block-pointers.md](block-pointers.md)
   § Checks Before Following a Pointer and has type 11 and level 0, or is a hole.
5. The ZAP of an extended dataset names no per-dataset feature outside the reader's read set.
6. A walk along `ds_prev_snap_obj` bounds its steps: from one snapshot to the next
   `ds_creation_txg` decreases, and a step where it does not is damage.

Source: OpenZFS `include/sys/dsl_dataset.h`, `module/zfs/dsl_dataset.c`, `module/zfs/dmu_recv.c`,
`module/zfs/dsl_destroy.c`, `module/zfs/dsl_scan.c`.

---

## Finding a Dataset by Name

A dataset's name is the pool's name, then the names of the directories below the root separated by
`/`, then, for a snapshot, `@` and the snapshot's name. The whole name with a terminating NUL is at
most 256 bytes. The pool's name is not in the tree: the root directory stands for it.

1. Start at the directory `root_dataset` names.
2. For each component after the pool's name, look it up in the ZAP `dd_child_dir_zapobj` of the
   current directory. The value is the next directory. No entry means that no such dataset exists.
3. The head dataset is `dd_head_dataset_obj` of the last directory. 0 means that there is none to
   open.
4. For a snapshot, look its name up in the ZAP `ds_snapnames_zapobj` of the head.

- Child names are matched exactly. The ZAP of snapshot names is created with the upper-case
  normalisation ([zap.md](zap.md)), and is searched exactly unless the head has the flag
  `CI_DATASET`, when it is searched by the normalised name.
- Neither a directory nor a snapshot holds its own name. It is found by a search of the parent's, or
  the head's, ZAP for the entry with its object number.
- The depth is not limited by the format other than by the length of the name. A reader bounds its
  walk upward along `dd_parent_obj` by 128 steps, which the name's length allows at most: each
  component takes a character and a separator.

Source: OpenZFS `module/zfs/dsl_dir.c`, `module/zfs/dsl_dataset.c`, `include/sys/fs/zfs.h`.

---

## Dataset Properties

Properties are stored in ZAPs of type 15 (`DSL_PROPS`): that of a directory (`dd_props_zapobj`)
holds those of its head dataset and is the source of inheritance; that of a snapshot
(`ds_props_obj`) holds those set on the snapshot alone, is created when the first is set, and MAY be
absent.

### Entries

| Kind of property | Value |
|---|---|
| Number, switch or index | One 8-byte integer |
| String, and every user property (a name that contains `:`) | An array of 1-byte integers with the terminating NUL |

The key is the property's name, or the name with one of these suffixes:

| Key | Value | Meaning |
|---|---|---|
| *name* | The value | Set locally |
| *name*`$recvd` | The value | Received with a stream |
| *name*`$inherit` | The 8-byte integer 0 | The property is inherited, although a received value exists |
| *name*`$iuv` | The value | The true local value, where the plain key holds a stand-in for software that does not know the value |
| `$hasrecvd` | The 8-byte integer 0 | A stream has set properties on the dataset |

- A reader ignores a key with a suffix it does not know, and a name it does not know. A writer keeps
  both.
- `$iuv` is used for two properties: `redundant_metadata` with the value 2 or 3, and `snapdir` with
  the value 2. The plain key then holds the property's default.

### Resolution

The effective value of a property for the head dataset of a directory:

1. Start at that directory.
2. In the directory's ZAP, take the first of these that exists: the `$iuv` value, if it is a value
   the reader knows; the plain value; the `$recvd` value, unless the key `$inherit` exists.
3. If none does and the property can be inherited, go to `dd_parent_obj` and repeat step 2. After
   the root directory, or at once for a property that cannot be inherited, take the default.

For a snapshot, the snapshot's own ZAP is searched first, for the plain value and then for the
`$recvd` value unless `$inherit` exists. If neither does, a property that can be inherited is
resolved from the snapshot's directory as above, and any other has its default.

An entry with another integer size, or an index value outside the property's table, is not valid. A
reader MUST NOT guess what was meant: it uses the default for a property that affects only what is
written later, and refuses the mount for one that decides how existing contents are read. OpenZFS
passes the number on and ignores values its users of the property do not know.

To change a property, a writer:

- **Sets** it: writes the plain entry, removes `$inherit`, and writes or removes `$iuv` as the value
  requires.
- **Inherits** it: removes the plain entry and `$iuv`, and, when `$hasrecvd` exists, writes
  `$inherit`.

`quota` and `reservation` are also fields of the directory (§ DSL Directory), and the writer changes
both.

Source: OpenZFS `module/zfs/dsl_prop.c`, `include/sys/dsl_prop.h`, `module/zcommon/zfs_prop.c`.

### Inherited Properties That Change What Is Written

| Property | Values | Default |
|---|---|---|
| `recordsize` | Bytes: the block size of new files, a power of two from 512 to 16,777,216. Above 131,072 needs `large_blocks` | 131,072 |
| `checksum` | 1 `on`, 2 `off`, 6 `fletcher2`, 7 `fletcher4`, 8 `sha256`, 10 `noparity`, 11 `sha512`, 12 `skein`, 13 `edonr`, 14 `blake3` | 1 |
| `compression` | 1 `on`, 2 `off`, 3 `lzjb`, 5 to 13 `gzip-1` to `gzip-9` (`gzip` is 10), 14 `zle`, 15 `lz4`, 16 `zstd`, and 16 with a level, below | 1 |
| `copies` | 1, 2, 3 ([block-pointers.md](block-pointers.md) § Number of Copies) | 1 |
| `redundant_metadata` | 0 `all`, 1 `most`, 2 `some`, 3 `none` (the same section) | 0 |
| `dedup` | 1 `on`, 2 `off`, or the number of a checksum: 8, 11, 12, 13, 14. Bit 8 (0x100) added means `verify`. Out of scope | 2 |
| `dnodesize` | 0 `legacy` (512 bytes), 1 `auto`, or 1024, 2048, 4096, 8192, 16384 bytes: the size of new dnodes. Above 512 needs `large_dnode`. OpenZFS uses 1024 for `auto` | 0 |
| `xattr` | 0 `off`, 1 `dir`, 2 `sa`: where extended attributes are written ([zpl.md](zpl.md)). `on` is 2 | 2 |
| `sync` | 0 `standard`, 1 `always`, 2 `disabled`: which writes wait for the intent log | 0 |
| `logbias` | 0 `latency`, 1 `throughput`: how data gets into the intent log ([intent-log.md](intent-log.md)) | 0 |
| `special_small_blocks` | Bytes: blocks up to this size go to the special allocation class. Out of scope | 0 |
| `longname` | 0 off, 1 on: names longer than 255 bytes may be created. Needs the feature `longname` | 0 |
| `direct` | 0 `disabled`, 1 `standard`, 2 `always`: use of uncached I/O. Nothing on disk depends on it | 1 |

Notes:

- `checksum` 1 (`on`) means fletcher4 for data. Metadata uses the property's algorithm if that is
  allowed for metadata, otherwise fletcher4 ([checksums.md](checksums.md)).
- `compression` is the algorithm in bits 6:0 and, for zstd, a level code in the bits from 7 up. The
  plain value 16 is zstd with its default level, 3. Algorithm 16 with level code 3 is the value
  16 + 3 * 128 = 400.

  | Level code | Meaning |
  |---|---|
  | 0 | No level given: the default |
  | 1 to 19 | zstd level 1 to 19 |
  | 103 to 112 | `zstd-fast-1` to `zstd-fast-10` |
  | 113 to 120 | `zstd-fast-20` to `zstd-fast-90`, in steps of 10 |
  | 121, 122, 123 | `zstd-fast-100`, `zstd-fast-500`, `zstd-fast-1000` |

- `compression` 1 (`on`) means lz4 if `lz4_compress` is active, otherwise lzjb. Metadata is
  compressed as with `on`, whatever the property says ([compression.md](compression.md)).
- The values hold for blocks written later. No reader needs them to read a block: the pointer says
  how it was written.

Source: OpenZFS `module/zcommon/zfs_prop.c`, `include/sys/fs/zfs.h`, `include/sys/zio.h`,
`include/sys/zio_compress.h`, `module/zfs/dmu.c`, `module/zfs/dmu_objset.c`,
`module/zfs/zio_compress.c`, `module/zfs/zfs_znode.c`.

### Inherited Properties of a Mount

| Property | Values | Default |
|---|---|---|
| `mountpoint` | String: an absolute path, `legacy`, or `none` | `/` with the dataset's name (below) |
| `readonly` | 0 off, 1 on | 0 |
| `atime` | 0 off, 1 on: the access time is kept | 1 |
| `relatime` | 0 off, 1 on: with `atime`, it is updated only when it is older than the modification or change time, or than a day | 1 |
| `devices`, `exec`, `setuid` | 0 off, 1 on: device files, execution and set-id bits are honoured | 1 |
| `snapdir` | 0 `hidden`, 1 `visible`, 2 `disabled`: the directory `.zfs` | 0 |
| `aclmode` | 0 `discard`, 2 `groupmask`, 3 `passthrough`, 4 `restricted`: what a mode change does to an ACL | 0 |
| `aclinherit` | 0 `discard`, 1 `noallow`, 3 `passthrough`, 4 `restricted`, 5 `passthrough-x` | 4 |
| `acltype` | 0 `off`, 1 `posix`, 2 `nfsv4` | 0 on Linux, 2 on FreeBSD |
| `overlay` | 0 off, 1 on: a mount over a directory that is not empty is allowed | 1 |
| `nbmand`, `vscan`, `zoned` (`jailed` on FreeBSD) | 0 off, 1 on | 0 |
| `primarycache`, `secondarycache`, `prefetch` | 0 `none`, 1 `metadata`, 2 `all` | 2 |
| `sharenfs`, `sharesmb` | String | `off` |
| `mlslabel` | String | `none` |
| `snapdev` | 0 `hidden`, 1 `visible`. Volumes | 0 |
| `volmode` | 0 `default`, 1 `geom` (also `full`), 2 `dev`, 3 `none`. Volumes | 0 |

An inherited `mountpoint` is extended: if the value was set on an ancestor, the dataset's path is
that value followed by `/` and the part of the dataset's name below the ancestor. `legacy` and
`none` are inherited as they are. With no value set anywhere, the value `/` stands at the top, and
the path is `/` and the dataset's full name.

Source: OpenZFS `module/zcommon/zfs_prop.c`, `include/sys/fs/zfs.h`, `include/sys/zfs_ioctl.h`,
`include/sys/zfs_acl.h`, `lib/libzfs/libzfs_dataset.c`, zfsprops(7).

### Properties That Are Not Inherited

| Property | Values | Default |
|---|---|---|
| `canmount` | 0 `off`, 1 `on`, 2 `noauto` | 1 |
| `quota`, `reservation` | Bytes, for the directory and all below it. 0 none | 0 |
| `refquota`, `refreservation` | Bytes, for the head dataset alone. 0 none. Stored only as properties | 0 |
| `filesystem_limit`, `snapshot_limit` | A number. All ones: none | All ones |
| `defaultuserquota`, `defaultgroupquota`, `defaultprojectquota`, `defaultuserobjquota`, `defaultgroupobjquota`, `defaultprojectobjquota` | The quota of an id without its own ([zpl.md](zpl.md)). 0 none | 0 |
| `keylocation` | String. Encrypted datasets | `none` |
| `context`, `fscontext`, `defcontext`, `rootcontext` | String | `none` |
| `volsize`, `volthreading` | Volumes | 0, 1 |

These are fixed when a dataset is created, and their value is not in these ZAPs:

| Property | Where the value is |
|---|---|
| `version`, `utf8only`, `normalization`, `casesensitivity` | The master node of the file system ([zpl.md](zpl.md)) |
| `volblocksize` | The dnode of the volume's data object |
| `encryption`, `keyformat`, `pbkdf2iters` | The wrapped-key object of the directory |

The values a user interface shows for `used`, `referenced`, `creation`, `guid` and the like come
from the fields of the directory and dataset. They are never entries of these ZAPs.

Source: OpenZFS `module/zcommon/zfs_prop.c`, `module/zfs/dsl_prop.c`, `module/zfs/zfs_ioctl.c`,
`module/zfs/dsl_crypt.c`.

---

## Block Pointer Lists

A **bpobj** is a list of block pointers, mostly of blocks to be freed. It is an object of type 5
(`BPOBJ`) whose data is an array of 128-byte block pointers, with a header in its bonus buffer
(type 6, `BPOBJ_HDR`).

The header is native 8-byte integers. Its size depends on the software that created the object:

| Offset | Size | Field | Meaning | In headers of |
|---|---|---|---|---|
| 0x00 | 8 | `bpo_num_blkptrs` | Entries in this object's own array | All sizes |
| 0x08 | 8 | `bpo_bytes` | Space charged for the listed blocks, those of the subobjects included | All sizes |
| 0x10 | 8 | `bpo_comp` | The sum of their physical sizes | 32 bytes and above |
| 0x18 | 8 | `bpo_uncomp` | The sum of their sizes before compression | 32 bytes and above |
| 0x20 | 8 | `bpo_subobjs` | The object that lists the subobjects, or 0. Not 0: (unobserved) | 48 bytes and above |
| 0x28 | 8 | `bpo_num_subobjs` | Entries in it. Above 0: (unobserved) | 48 bytes and above |
| 0x30 | 8 | `bpo_num_freed` | Entries marked as frees. Only in livelists. Above 0: (unobserved) | 56 bytes |

| Header size | Created when |
|---|---|
| 16 | The pool version is below 3 |
| 32 | It is 3 to 25 |
| 48 | It is 26 or above, and `livelist` is not active |
| 56 | `livelist` is active |

A reader goes by the bonus length, not by the pool version: fields beyond it are absent and read as
0. Without `bpo_comp` and `bpo_uncomp` those sums are not known. A writer of the core slice creates
headers of 48 bytes.

**Entries.** Entry i is at byte offset 128 * i, for i from 0 to `bpo_num_blkptrs` - 1. It is the
block pointer with these changes, which a reader has to expect:

| Case | What is stored |
|---|---|
| Ordinary pointer | The checksum is zero, so the block cannot be read through the entry. The fill count is zero |
| Pointer with the dedup bit | The checksum is kept. The fill count is zero |
| Embedded pointer | Only the properties word and the logical birth; the rest is zero |
| An entry that records a free, in a livelist | Bit 0 of the fill-count word is set (unobserved) |

Nothing but the properties, births and DVAs is valid in an entry. A gang entry cannot be verified
from the entry alone: its header is checked by its own embedded checksum
([block-pointers.md](block-pointers.md) § Gang Blocks).

**Subobjects** (unobserved). `bpo_subobjs` names an object of type 53 (`BPOBJ_SUBOBJ`): an array of
native 8-byte integers, each the number of another bpobj, whose entries belong to the list too. A
subobject can have subobjects. `bpo_bytes`, `bpo_comp` and `bpo_uncomp` of the outer list include
those of its subobjects; `bpo_num_blkptrs` does not. A list is empty when both counts are 0;
`bpo_subobjs` can still name an object then.

**Order.** The order of entries means nothing. OpenZFS frees from the last entry to the first,
subobjects after the object's own entries, and shortens the list as it goes, so that the lists are
right at every commit. A writer that frees a part of a list removes those entries and lowers the
three sums in the same transaction group.

**Adding a list to a list.** A writer that moves every entry of list B into list A:

1. If B is the shared empty list, drops one reference to it (§ The Shared Empty List) and stops.
2. If B is empty, frees B's object and stops.
3. Otherwise adds B as a subobject of A, or copies its entries into A and frees B. OpenZFS copies
   when B's entries fit in one block, and likewise B's list of subobjects. Either result is valid.
4. Adds B's three sums to A's.

The objects OpenZFS creates have data blocks of 131,072 bytes, and the list `sync_bplist` has
16,384.

Checks of a decoder:

1. The object's type is 5, the bonus type 6, and the bonus length at least 16.
2. `bpo_num_blkptrs` * 128 and `bpo_num_subobjs` * 8 lie inside the data of their objects.
3. Each subobject is a bpobj, and no list is reached twice. A reader bounds the depth.
4. Each entry is not a hole, and its DVAs are valid ([block-pointers.md](block-pointers.md)
   § Checks Before Following a Pointer). The checksum field is not checked.

Source: OpenZFS `include/sys/bpobj.h`, `module/zfs/bpobj.c`.

### The Shared Empty List

With `empty_bpobj` enabled, every place that needs a new, empty bpobj in a deadlist refers to one
shared object instead, named by the directory key `empty_bpobj`. It has no entries and never gets
any.

- The count of the feature is the number of references. A writer adds 1 for each place that refers
  to the object and subtracts 1 for each that stops. At the first reference it creates the object
  and the key; at the last it removes both.
- Before a writer adds an entry to a list that refers to the shared object, it creates a bpobj of
  its own for that place, puts its number there, and subtracts 1.

Source: OpenZFS `module/zfs/bpobj.c`, `module/zfs/dsl_deadlist.c`.

---

## Deadlists

The **deadlist** of a dataset holds the blocks that the previous snapshot references and the dataset
does not: those freed since that snapshot was taken. They cannot be freed while an older snapshot
holds them.

Two forms exist, told apart by the type of the object that `ds_deadlist_obj` names:

| Object type | Form |
|---|---|
| 5 (`BPOBJ`) | One bpobj. Pools before version 26 |
| 50 (`DEADLIST`) | A ZAP of bpobjs by birth, with a header |

The ZAP form has a header of 320 bytes in the bonus buffer, of type 51 (`DEADLIST_HDR`):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 8 | `dl_used` | Space charged for all blocks in the deadlist |
| 0x08 | 8 | `dl_comp` | The sum of their physical sizes |
| 0x10 | 8 | `dl_uncomp` | The sum of their sizes before compression |
| 0x18 | 296 | padding | Zero |

Each ZAP entry has an integer key (§ Integer-Keyed Maps), a transaction group number T, and as its
value the object number of a bpobj. That list holds the dead blocks born **after** T and not after
the next larger key. So a block belongs to the entry with the greatest key that is less than its
birth, and never to one equal to it.

- The birth compared is the one [block-pointers.md](block-pointers.md) § Birth Transaction Groups
  calls the allocation birth.
- The keys are 0 and the `ds_creation_txg` of every snapshot on the chain of `ds_prev_snap_obj` that
  is older than the previous snapshot. So each entry holds the blocks born in one interval between
  two snapshots. A key whose snapshot is gone can remain: it does no harm.
- The header's sums equal the sums of the bpobjs.
- A block whose birth is not greater than the smallest key has no place. OpenZFS treats it as
  damage.
- A deadlist without entries is valid only for a dataset without a previous snapshot.

A writer that adds a block to a head's deadlist finds the entry, replaces the shared empty list if
the entry refers to it, adds the block pointer, and raises the sums of the bpobj and of the header.

The deadlist of a new dataset, and that of a head after a snapshot is taken, has the keys
§ Creating a Dataset gives, each with an empty list.

Source: OpenZFS `include/sys/dsl_deadlist.h`, `module/zfs/dsl_deadlist.c`,
`module/zfs/dsl_dataset.c`.

### Livelists

A clone in a pool with `livelist` enabled has a second object in the form of a deadlist, named by
the key `com.delphix:livelist` of its extended directory. Its entries are the blocks born in the
clone and, marked by the free bit, those freed again. The directory key `com.delphix:deleted_clones`
names an integer set of the livelists of destroyed clones. Both belong to the slice of snapshots and
clones; the feature is read-only compatible, and a writer without support does not import the pool
read-write while it is active.

Source: OpenZFS `module/zfs/dsl_deadlist.c`, `module/zfs/dsl_dir.c`, `module/zfs/dsl_destroy.c`.

---

## Block-Tree List

The object `bptree_obj` is a queue of whole object sets that are being freed in the background. It
has the object type and bonus type 0xC3 (`DMU_OTN_UINT64_METADATA`) and data blocks of 131,072
bytes.

The bonus, 40 bytes of native 8-byte integers:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 8 | `bt_begin` | The index of the first entry not finished. Above 0: (unobserved) |
| 0x08 | 8 | `bt_end` | The index after the last entry. Above 1: (unobserved) |
| 0x10 | 8 | `bt_bytes` | Space charged for the blocks still to be freed |
| 0x18 | 8 | `bt_comp` | The sum of their physical sizes |
| 0x20 | 8 | `bt_uncomp` | The sum of their sizes before compression |

Entry i is 168 bytes at byte offset 168 * i, and can lie across two blocks:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 128 | `be_bp` | The pointer to the object set block |
| 0x80 | 8 | `be_birth_txg` | Only blocks born after this transaction group are freed: the older ones belong to a snapshot. Above 1: (unobserved) |
| 0x88 | 32 | `be_zb` | The place to continue from: objset, object, level and block id ([scan.md](scan.md)), or all zeros (unobserved) before the first block is freed |

Processing, in a transaction group in which the writer frees blocks:

1. For each entry from `bt_begin` to `bt_end` - 1, walk the tree of `be_bp`. Leave out every pointer
   that is a hole or was born at or before `be_birth_txg`, with all below it.
2. Free each block **after** the blocks below it: its data blocks, then the indirect block that
   names them, at the end the object set block. Anything else loses the tree when the work is
   interrupted. For each, lower the sums in the bonus and the space of `$FREE`.
3. When the writer stops in an entry, it stores the place in `be_zb`: objset all ones, the object,
   level 0, and the block id of the first block not freed. A later walk skips every subtree whose
   blocks all come before that place, in the order [scan.md](scan.md) § Bookmark Order gives, and
   frees the block at the place itself.
4. When an entry is finished, raise `bt_begin` by 1 and free the entry's range of the object.
5. When `bt_begin` equals `bt_end`, free the object, remove the key `bptree_obj`, and lower the
   count of `async_destroy` to 0.

If a block of the tree cannot be read, the blocks below it are not known. OpenZFS keeps the entry
with the place of the failure, goes on with the next entry, and marks a later one that it finishes
by writing all ones to `be_birth_txg`, which makes a walk of it find nothing. `bt_begin` then stays
at the failed entry, and it is tried again later. A writer MAY leave the remaining blocks allocated,
and MUST NOT guess their space.

Only a head dataset's tree is put here, when it is destroyed (§ Destroying a Dataset). A reader that
imports read-only ignores the object.

Source: OpenZFS `include/sys/bptree.h`, `module/zfs/bptree.c`, `module/zfs/dmu_traverse.c`,
`module/zfs/dsl_scan.c`.

---

## Free Lists at a Commit

Three lists in the MOS hold blocks that nothing references and that are still allocated in the space
maps. Read-only software ignores them. A writer processes them, and until it has, it MUST NOT
allocate their space.

| List | What it holds | When it is emptied |
|---|---|---|
| `sync_bplist` | Blocks freed late in an earlier commit | At the next commit, in full |
| `free_bpobj` | Blocks freed from a dataset whose release can take time, and the deadlists of destroyed snapshots | In the background, a part in each commit |
| `bptree_obj` | The trees of destroyed datasets | The same, after `free_bpobj` is empty |

**Deferred frees.** A commit that frees a block changes space maps, which changes the MOS, which
frees blocks. A writer ends that loop by adding late frees to `sync_bplist` and not to the space
maps ([transaction-groups.md](transaction-groups.md)). The next commit frees every block of the
list, and empties it, in its first pass. OpenZFS adds to the list from the second pass on, and only
while `log_spacemap` is not active. With `log_spacemap` active the list stays empty but still
exists. A writer empties a list it finds with entries whether or not it uses the list itself.

**Background frees.** From version 26 a block that dies in a dataset goes to `free_bpobj`, and not
directly to the space maps, if it is a gang block, has the dedup bit, or can have clones. OpenZFS
does this because their release reads from the disk. A writer MAY free a gang block at once. The
space of every block on `free_bpobj` and in `bptree_obj` is in the `HEAD` entry of `$FREE`, and
leaves it when the block is freed.

When both background lists are empty, no livelist waits, and nothing was given up, the space of
`$FREE` is zero. OpenZFS moves what is left over to `$LEAK` when it is configured to give up
unreadable trees.

Source: OpenZFS `module/zfs/spa.c`, `module/zfs/dsl_scan.c`, `module/zfs/dsl_pool.c`,
`module/zfs/dsl_dataset.c`.

---

## Holds

A hold keeps a snapshot from being destroyed. `ds_userrefs_obj` of the snapshot names a ZAP of type
41 (`USERREFS`) with one entry for each hold: the key is the hold's tag, a string chosen by the
user, and the value the time it was placed, in seconds since 1970-01-01 UTC, one 8-byte integer. The
object is 0 until the first hold, and OpenZFS keeps it when the last one goes, until the snapshot is
destroyed.

A **temporary** hold belongs to a running program. It is also entered in the ZAP `tmp_userrefs` of
the object directory, with the key *object*`-`*tag*, where *object* is the snapshot's object number
in hexadecimal as in § Integer-Keyed Maps, and the same value. OpenZFS releases every temporary hold
at a read-write import, because its program no longer runs: it removes the entry from both ZAPs.

A writer that does not release them leaves both entries. A snapshot is not destroyed while its ZAP
has an entry.

Source: OpenZFS `module/zfs/dsl_userhold.c`, `module/zfs/dsl_pool.c`.

---

## Delegated Permissions

`dd_deleg_zapobj` names a ZAP of type 32 (`DSL_PERMS`). Each key says who is given permissions and
where, and its value is the object number of a second ZAP of type 32, whose keys are the names of
the permissions and whose values are the 8-byte integer 0.

A key is a class letter, a place letter, the character `$`, and an identity:

| Class | Who | Identity |
|---|---|---|
| `u` | A user | The user id in decimal |
| `g` | A group | The group id in decimal |
| `e` | Everyone | Empty |
| `c` | Whoever creates a child dataset, on that child | Empty |
| `s` | A named set of permissions | The set's name, which starts with `@` |

| Place | Where the permissions hold |
|---|---|
| `l` | This dataset |
| `d` | The datasets below it |
| `-` | Not applicable: classes `c` and `s` |

With the class letter in upper case, the second ZAP holds names of sets and not of permissions. An
example is `ul$1000`. The pool property `delegation` turns the use of the permissions off as a
whole.

A reader that does not delegate administration ignores these objects. A writer keeps them, and frees
the first ZAP and every ZAP it names when it destroys the directory.

Source: OpenZFS `include/zfs_deleg.h`, `include/sys/fs/zfs.h`, `module/zcommon/zfs_deleg.c`,
`module/zfs/dsl_deleg.c`.

---

## Bookmarks

The key `com.delphix:bookmarks` of an extended head dataset names a ZAP of type 0xC4, created with
the upper-case normalisation. The key of an entry is the bookmark's name and the value an array of 3
or 12 8-byte integers: the GUID, creation transaction group and creation time of the snapshot it was
made from and, in the longer form, the redaction list, flags, six sums of space, and the identity of
the initialisation vectors. Bookmarks are out of scope. The features `bookmarks`, `bookmark_v2` and
`bookmark_written` are active while such entries exist ([features.md](features.md) § Registry), so a
writer without support does not import the pool read-write, and a reader ignores the key.

Source: OpenZFS `include/sys/dsl_bookmark.h`, `module/zfs/dsl_bookmark.c`.

---

## Space Accounting

### Space Charged for a Block

Three sizes are charged for a block pointer:

| Sum | Size for one block |
|---|---|
| Space (`used`, `referenced`, `unique`, `bytes`) | The sum over its DVAs of the **deflated** allocated size, below |
| Compressed | PSIZE in bytes. 0 for an embedded pointer |
| Uncompressed | LSIZE in bytes for a level 0 block of a type without the metadata property, embedded or not. For metadata, which is a level above 0 or a type with that property, the same as Compressed, so 0 when embedded |

The deflated size of a DVA is ASIZE / 512 * R, where R belongs to the DVA's top-level vdev: 131,072
divided by the number of 512-byte units that the vdev allocates for a block of 131,072 bytes,
rounded down. It takes out the parity of a RAID-Z vdev. On a single disk, and on a mirror, R is 512
and the deflated size is ASIZE. If the object directory has no `deflate` key, or its value is 0, the
size is ASIZE on every vdev.

- All copies are charged: a block with three DVAs costs the sum of three.
- A hole and a redacted pointer are charged nothing. An embedded pointer has no DVA, so no space is
  charged; of its sizes only the uncompressed one of data is.
- Blocks of an intent log are not charged to any dataset.

Source: OpenZFS `include/sys/spa.h`, `module/zfs/spa_misc.c`, `module/zfs/vdev.c`,
`module/zfs/dsl_dataset.c`.

### What Each Sum Means

| Value | Meaning |
|---|---|
| `ds_referenced_bytes` | Space of every block reached from `ds_bp`, that block included |
| `ds_unique_bytes` of a head | Space of the blocks it references that were born after its previous snapshot |
| `ds_unique_bytes` of a snapshot | Space of the blocks it references that were born after its own previous snapshot and that the next dataset of its directory does not reference. Clones are not considered |
| `dd_used_bytes` | Space charged to the directory: its head's blocks born after the origin, its snapshots' blocks, all its children, and what reservations add |

For a directory with a head, the value of `HEAD` is the space of the blocks the head references that
were born after the directory's origin. For `$MOS` it is the space of every block of the MOS, its
object set block included, and for `$FREE` that of the blocks that wait to be freed.

Every sum counts pointers and not blocks. A block that block cloning made two pointers of a dataset
refer to is charged once for each, so a dataset's sums, and the `dd_used_bytes` of the root, can be
above the space allocated.

The `ds_unique_bytes` of a head can always be computed again: unique = `ds_referenced_bytes` -
(previous snapshot's `ds_referenced_bytes` - `dl_used` of the head's deadlist).

Source: OpenZFS `module/zfs/dsl_dataset.c`, `module/zfs/dsl_dir.c`, `module/zfs/dsl_pool.c`.

### A Change of a Directory's Space

To change the space of a directory by d bytes of space, c compressed and u uncompressed, in the
breakdown entry E:

1. Write U for `dd_used_bytes` before the change and V for `dd_reserved`. Compute
   a = max(U + d, V) - max(U, V).
2. Add d, c and u to `dd_used_bytes`, `dd_compressed_bytes` and `dd_uncompressed_bytes`, and d to
   the entry E.
3. If there is a parent, its space changes by a, c and u by the same procedure, where its entry
   `CHILD` gets d and its entry `CHILD_RSRV` gets a - d.

So a parent is charged for its child the larger of what the child uses and what is reserved for it,
and the root directory's `dd_used_bytes` holds all space charged in the pool.

To change a reservation from V to W, set `dd_reserved`, and change the parent by max(U, W) - max(U,
V) bytes of space in its entry `CHILD_RSRV`, and its ancestors by the same procedure. A quota
changes no sum.

Source: OpenZFS `module/zfs/dsl_dir.c`.

### A Block Is Born

When a block is written for a head dataset with the previous snapshot's transaction group P, and its
pointer is not a hole:

1. Write s for its space, n for `ds_unique_bytes` before the change, and R for the effective
   `refreservation` in bytes (0 for none). Compute d = max(n + s, R) - max(n, R).
2. Add the three sizes to `ds_referenced_bytes`, `ds_compressed_bytes` and `ds_uncompressed_bytes`,
   and s to `ds_unique_bytes`.
3. Change the dataset's directory by d, and the compressed and uncompressed sizes (§ A Change of a
   Directory's Space), where the entry `HEAD` gets s and the entry `REFRSRV` gets d - s.
4. Add the features the block's sizes, checksum and compression call for
   ([features.md](features.md) § Features Recorded per Dataset).

A block of the MOS changes only the directory `$MOS`, in the entry `HEAD`.

Source: OpenZFS `module/zfs/dsl_dataset.c`, `module/zfs/dsl_pool.c`.

### A Block Dies

When a head dataset stops to reference a block, because it is overwritten or freed, and the pointer
is not a hole, its birth b decides:

| Case | What happens to the block | Sums |
|---|---|---|
| b > P: born after the previous snapshot, so no other dataset has it | It is freed in this commit, or put on `free_bpobj` (§ Free Lists at a Commit) | As steps 1 to 3 of § A Block Is Born with -s. A block put on `free_bpobj` is charged to `$FREE`, entry `HEAD` |
| b <= P: the previous snapshot has it | It goes to the head's **own** deadlist, and stays allocated | `ds_unique_bytes` does not change. The space moves from `HEAD` to `SNAP` of the same directory if b is greater than the `ds_creation_txg` of the directory's origin; the directory's total stays |

In both cases the block's three sizes are taken from `ds_referenced_bytes`, `ds_compressed_bytes`
and `ds_uncompressed_bytes`.

In the second case there is one change to a snapshot: if `ds_next_snap_obj` of the previous snapshot
is this head, and b is greater than that snapshot's `ds_prev_snap_txg`, then only that snapshot
still references the block, and s is added to **its** `ds_unique_bytes`.

- P is `ds_prev_snap_txg` of the head. Every dataset has one from version 11 on: that of `$ORIGIN`,
  1, when the user has made no snapshot.
- A writer MUST apply this rule to every dataset, whether it creates snapshots itself or not. **No
  feature shows that a pool has snapshots.** A writer that frees a block with b <= P destroys the
  contents of a snapshot.
- A block of the MOS is freed as in the first case, and taken from `$MOS`.

Source: OpenZFS `module/zfs/dsl_dataset.c`, `module/zfs/dsl_pool.c`.

### Reserved Space of a Head

`refreservation` R makes sure that the head can grow to R bytes of its own. The entry `REFRSRV` of
its directory is max(0, R - `ds_unique_bytes`). A writer that changes R changes the directory's
space by the difference in that entry. Enforcement of `refquota` compares `ds_referenced_bytes`, and
that of `quota` compares `dd_used_bytes` at each directory up to the root.

Source: OpenZFS `module/zfs/dsl_dataset.c`, `module/zfs/dsl_dir.c`.

---

## Creating a Dataset

A writer that creates a file system below the directory D, in the transaction group T:

1. Creates a ZAP of type 15 for properties and one of type 13 for children, both empty, and a DSL
   directory object: `dd_creation_time`, `dd_parent_obj` = D, the two ZAPs, and `USED_BREAKDOWN`
   set. Every other field is 0.
2. Adds the name to the child ZAP of D, and the change to the counts of `filesystem_limits` when it
   is active (§ Extended directory).
3. Creates a ZAP of type 14 for snapshot names, empty, with the upper-case normalisation
   ([zap.md](zap.md)).
4. Creates the dataset object from the `$ORIGIN` snapshot:

   | Field | Value |
   |---|---|
   | `ds_dir_obj` | The new directory |
   | `ds_prev_snap_obj`, `ds_prev_snap_txg` | The `$ORIGIN` snapshot and its `ds_creation_txg`, 1 |
   | `ds_snapnames_zapobj` | The ZAP of step 3 |
   | `ds_creation_time` | The time |
   | `ds_creation_txg` | T, or 1 if T is 4 |
   | `ds_deadlist_obj` | A new deadlist with a key for every key of the `$ORIGIN` head's deadlist that is less than `ds_prev_snap_txg`, which is the key 0. Each refers to an empty bpobj (§ The Shared Empty List) |
   | `ds_fsid_guid` | A random 56-bit number that is not 0 and is not in use |
   | `ds_guid` | A random 64-bit number |
   | `ds_flags` | `UNIQUE_ACCURATE`, and `CI_DATASET` for a file system whose `casesensitivity` is `insensitive`, not for `mixed` |
   | `ds_bp` and the sums | Those of the origin: a hole and 0 |
   | All others | 0 |

5. In the `$ORIGIN` snapshot, adds 1 to `ds_num_children`, and adds the dataset to the integer set
   `ds_next_clones_obj` (type 37), which it creates if it is 0.
6. Adds the dataset to the integer set `dd_clones` (type 52) of the directory `$ORIGIN`, which it
   creates if it is 0, and sets `dd_origin_obj` of the new directory to the `$ORIGIN` snapshot.
7. Sets `dd_head_dataset_obj` of the new directory. When `filesystem_limits` is active, extends the
   directory and adds both counts with the value 0 (§ Extended directory).
8. Writes the object set ([dmu.md](dmu.md), [zpl.md](zpl.md)), whose pointer replaces `ds_bp` at the
   commit, and the properties given.

All of it is in one transaction group. A clone is made the same way from another snapshot, with that
snapshot's pointer, sums and per-dataset features, and is out of scope.

Source: OpenZFS `module/zfs/dsl_dir.c`, `module/zfs/dsl_dataset.c`, `module/zfs/dsl_pool.c`,
`module/zfs/unique.c`.

---

## Destroying a Dataset

A head dataset can be destroyed when its directory has no children and no snapshot of its own: its
`ds_prev_snap_obj` is the origin. In one transaction group a writer:

1. Removes the reservation and `refreservation` (§ Space Accounting).
2. Subtracts 1 from the count of each feature the dataset holds
   ([features.md](features.md) § Features Recorded per Dataset).
3. Changes the state of a running scan ([scan.md](scan.md) § Changes During a Scan), and removes the
   dataset's error log ([scan.md](scan.md)).
4. Removes the dataset from `ds_next_clones_obj` of its origin snapshot and subtracts 1 from
   `ds_num_children` there, and removes it from `dd_clones` of the origin's directory.
5. Frees the deadlist: each bpobj, or its reference to the shared empty one, then the ZAP. The
   blocks in it belong to the origin and are **not** freed.
6. Frees the blocks of the intent log ([intent-log.md](intent-log.md)).
7. Gives the tree to the background destroy. If `async_destroy` is enabled: creates the block-tree
   list, the directory key and the count if it does not exist, adds an entry with `ds_bp` and the
   dataset's `ds_prev_snap_txg`, raises its sums by the directory's three sums, and moves those sums
   from the directory to `$FREE`. If it is not enabled, all the blocks born after `ds_prev_snap_txg`
   are freed before the dataset object is, with `INCONSISTENT` set as long as it takes more than one
   commit.
8. Frees the ZAP of snapshot names, the dataset object, the ZAPs of children, properties, clones and
   permissions, and the directory object. An extended object lowers the count of
   `extensible_dataset`.
9. Removes the name from the parent's child ZAP, the counts of `filesystem_limits`, and the property
   `bootfs` if it names the dataset.

At the end `dd_used_bytes` and every entry of the breakdown of the directory are 0.

If the origin snapshot has `DEFER_DESTROY`, no hold, and no other clone left, its own destruction
follows, which is out of scope. A writer that does not destroy snapshots MUST then refuse to destroy
the clone, or leave the snapshot with its flag; either keeps the pool valid.

Source: OpenZFS `module/zfs/dsl_destroy.c`, `module/zfs/dsl_deadlist.c`, `module/zfs/bptree.c`.

---

## Snapshots and Clones in a Pool

Creating, destroying and renaming a snapshot, and making, promoting and replacing a clone, are out
of scope. What a pool that has them looks like is not, since a writer of the core slice changes the
datasets beside them. These statements hold in a valid pool, and a writer keeps them:

1. A snapshot's pointer, sums other than `ds_unique_bytes`, GUID, creation fields and deadlist are
   never changed. Its `ds_unique_bytes` changes as § A Block Dies says.
2. `ds_next_snap_obj` of a dataset's previous snapshot is that dataset when both have the same
   directory. When they do not, the dataset is the oldest of a clone and a member of
   `ds_next_clones_obj` of the snapshot.
3. The `ds_prev_snap_txg` of a dataset is the `ds_creation_txg` of its previous snapshot.
4. Every block a dataset references with a birth not after `ds_prev_snap_txg` is referenced by the
   previous snapshot too. Every block of the previous snapshot that the dataset does not reference
   is in the dataset's deadlist.
5. A snapshot's object set does not change, and no pointer in it was born after `ds_creation_txg`.
6. The pool-wide counts of per-dataset features include the snapshots.
7. `dd_origin_obj` of a directory with a head is the snapshot where the chain from the head leaves
   the directory.

A reader opens a snapshot like a head, and never writes to it: no intent log is replayed, and access
times are not kept.

Source: OpenZFS `module/zfs/dsl_dataset.c`, `module/zfs/dsl_destroy.c`, `module/zfs/dsl_deadlist.c`.

---

## Pool History

The object under `history` is a ring of records of what was done to the pool. It has type 29
(`SPA_HISTORY`), data blocks of 131,072 bytes, and a bonus buffer of type 30
(`SPA_HISTORY_OFFSETS`) of 40 bytes, native 8-byte integers:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 8 | `sh_pool_create_len` | The length of the part at the start that is never overwritten, in bytes |
| 0x08 | 8 | `sh_phys_max_off` | The size of the object's data in use, in bytes |
| 0x10 | 8 | `sh_bof` | The logical offset of the oldest record after that part |
| 0x18 | 8 | `sh_eof` | The logical offset after the newest record |
| 0x20 | 8 | `sh_records_lost` | Records overwritten so far |

Write C for `sh_pool_create_len` and M for `sh_phys_max_off`. Logical offsets only grow. The byte
with the logical offset x is at the offset x in the object if x < C, and at C + (x - C) mod (M - C)
otherwise. A record, and its length, can therefore be cut at M and go on at C.

A record is an 8-byte **little-endian** length, in pools of either byte order, and then a packed
nvlist of that many bytes. OpenZFS writes it in the native encoding ([labels.md](labels.md) § The
Native Encoding). Older writers wrote XDR, as in the pools of version 4 to 15 that were observed, so
a reader goes by the stream header of each record.

To read the history: read the records from 0 to C, then those from `sh_bof` to `sh_eof`.

To add a record of r bytes, length included, a writer:

1. While M - C - (`sh_eof` - `sh_bof`) is not greater than r, moves `sh_bof` past the oldest record
   and adds 1 to `sh_records_lost`.
2. Writes the bytes from the logical offset `sh_eof`, and adds r to `sh_eof`.
3. If C is 0 and the record has the key `history command`, sets C and `sh_bof` to `sh_eof`. That is
   the record of the pool's creation, and what comes before it stays with it.

OpenZFS creates the object with M = 0.1 percent of the space of the pool, at least 131,072 bytes and
at most 1 GiB, and every other field 0. M does not change afterwards.

Keys of a record. All are optional to a reader, which shows what it finds:

| Key | Type | Meaning |
|---|---|---|
| `history time` | 64-bit integer | Seconds since 1970-01-01 UTC |
| `history hostname` | String | The name of the machine |
| `history command` | String | A command line |
| `history who` | 64-bit integer | The user id of the caller |
| `history zone` | String | The zone, where the system has them |
| `history internal str` | String | Text of an internal event |
| `history internal event` | 64-bit integer | The number of an internal event, in records of older software, which have no `internal_name` |
| `internal_name` | String | The name of an internal event |
| `history txg` | 64-bit integer | The transaction group of an internal event |
| `dsname`, `dsid` | String, 64-bit integer | The dataset of an internal event: its name and object number |
| `ioctl` | String | The name of an administrative call |
| `in_nvl`, `out_nvl` | nvlist | Its arguments and results |
| `out_size` | 64-bit signed integer | The size of results that are too large to keep |
| `errno` | 64-bit signed integer | Its error, if it failed |
| `elapsed_ns` | 64-bit signed integer | Its duration in nanoseconds |

Checks of a decoder: the bonus type is 30 and its length at least 40; C < M; C <= `sh_bof` <=
`sh_eof`; `sh_eof` - `sh_bof` <= M - C; a record's length is not 0 and ends at or before `sh_eof`,
or before C in the first part. Damage here affects only the history: a reader reports it and opens
the pool. A pool without the object is valid, and a writer MAY add no records; one that finds the
object damaged leaves it alone.

Source: OpenZFS `include/sys/spa_impl.h`, `module/zfs/spa_history.c`, `include/sys/fs/zfs.h`,
`module/zfs/zfs_ioctl.c`. The older encoding: older pools, observed.

---

## The MOS of a New Pool

What a writer creates in the MOS in the pool's first transaction group, 4, besides the objects of
the vdevs and metaslabs ([space-maps.md](space-maps.md)).
[transaction-groups.md](transaction-groups.md) has the order of the writes.

| Object | State |
|---|---|
| Object directory | Object 1, type 1 |
| Root DSL directory | No parent. Named by `root_dataset` |
| `$MOS` | Child of the root, no head |
| `$FREE` | Child of the root, no head |
| `free_bpobj` | A bpobj, empty, with a 48-byte header |
| `$ORIGIN` | Child of the root, with the two datasets below |
| Feature objects | [features.md](features.md) § Feature Objects, with the features enabled |
| Root dataset | The head of the root directory, made as § Creating a Dataset says from step 3 on |
| `sync_bplist` | A bpobj, empty, with a 48-byte header. Its object is stored without compression by OpenZFS |
| `config` | § Packed Configuration |
| `creation_version` | 5000 |
| `deflate` | 1 |
| `history` | Optional (§ Pool History) |
| `pool_props` | Only if a property is set |
| `org.illumos:checksum_salt` | 32 random bytes |
| `com.delphix:vdev_zap_map` | [space-maps.md](space-maps.md) |

The datasets of `$ORIGIN`:

| Field | The head | The snapshot, named `$ORIGIN` in the head's ZAP of names |
|---|---|---|
| `ds_prev_snap_obj`, `ds_prev_snap_txg` | The snapshot, 1 | 0, 0 |
| `ds_next_snap_obj` | 0 | The head |
| `ds_num_children` | 0 | 1, and 1 for each dataset made from it. With the root dataset, 2 |
| `ds_creation_txg` | 1 | 1 |
| `ds_deadlist_obj` | A deadlist with the one key 0 and an empty list | A deadlist without keys |
| `ds_snapnames_zapobj` | A ZAP with the one name | 0 |
| `ds_bp` and the sums | A hole, 0 | A hole, 0 |
| `ds_flags` | `UNIQUE_ACCURATE` | `UNIQUE_ACCURATE` |

A writer MAY leave out what the table marks optional, and the entries of § The Object Directory that
are not in the table. OpenZFS opens a pool without them.

Source: OpenZFS `module/zfs/dsl_pool.c`, `module/zfs/spa.c`, `module/zfs/dsl_dataset.c`.

---

## Summarized By

None
