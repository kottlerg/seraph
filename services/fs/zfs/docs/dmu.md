# ZFS Data Management Unit Objects

The layout of object sets and dnodes, how an object number and an offset lead to a block, the
registry of object types, and what a writer keeps true when it changes an object.

---

## The Object Set Block

An object set is described by one block, reached from the uberblock for the MOS
([labels.md](labels.md)) and from a DSL dataset for every other set ([dsl.md](dsl.md)). Its block
pointer has type 11 (`OBJSET`) and level 0, and is never embedded
([block-pointers.md](block-pointers.md)).

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x000 | 512 | `os_meta_dnode` | The meta-dnode: a dnode (§ The Dnode) whose data is the array of all dnodes of the set |
| 0x200 | 192 | `os_zil_header` | The header of the set's intent log ([intent-log.md](intent-log.md)) |
| 0x2C0 | 8 | `os_type` | The kind of set, from the table below |
| 0x2C8 | 8 | `os_flags` | Accounting state, from the bit table below |
| 0x2D0 | 32 | `os_portable_mac` | Encrypted sets: a MAC over the parts that do not depend on the pool. Zero otherwise |
| 0x2F0 | 32 | `os_local_mac` | Encrypted sets: a MAC over the accounting parts. Zero otherwise |
| 0x310 | 240 | padding | Zero. A block of the first size ends here, at 0x400 |
| 0x400 | 512 | `os_userused_dnode` | The dnode of the user accounting object |
| 0x600 | 512 | `os_groupused_dnode` | The dnode of the group accounting object. A block of the second size ends here, at 0x800 |
| 0x800 | 512 | `os_projectused_dnode` | The dnode of the project accounting object |
| 0xA00 | 1536 | padding | Zero. A block of the third size ends here, at 0x1000 |

Three sizes exist, and the logical size of the block is the only thing that tells them apart; there
is no version field:

| Logical size | Holds | OpenZFS writes it when |
|---|---|---|
| 1024 | Everything before 0x400 | The pool version is below 15 |
| 2048 | The above and the user and group dnodes | The pool version is 15 or above and `project_quota` is disabled |
| 4096 | The above and the project dnode | `project_quota` is enabled or active |

- A reader MUST accept all three sizes and refuse any other. It treats the parts that a shorter
  block does not have as zeros, which reads as dnodes of type 0: no accounting object exists.
- A writer that rewrites the block MAY extend it with zeros to the size the pool's features call
  for. It MUST NOT shorten it.
- A hole as the pointer to an object set is an empty set, read as a block of zeros.
- The two MACs are byte strings. Their computation belongs to native encryption and is out of scope.
  A dataset is recognised as encrypted from its DSL directory ([dsl.md](dsl.md)), not from these
  fields.
- The intent log header inside the block of a snapshot has no meaning. A reader ignores it.

Object set types:

| Value | Name | Meaning |
|---|---|---|
| 0 | `NONE` | Never stored in a set that is in use |
| 1 | `META` | The MOS |
| 2 | `ZFS` | A file system ([zpl.md](zpl.md)) |
| 3 | `ZVOL` | A volume. Out of scope |
| 4 | `OTHER` | Used by tests only |
| 5 | `ANY` | Never stored |

`os_flags`:

| Bits | Field | Meaning |
|---|---|---|
| 0 | `USERACCOUNTING_COMPLETE` | Every object of the set is counted in the user and group accounting objects |
| 1 | `USEROBJACCOUNTING_COMPLETE` | Every object is also counted in the object counts by user and group |
| 2 | `PROJECTQUOTA_COMPLETE` | Every object is also counted by project |
| 63:3 | reserved | Zero. A writer keeps bits it does not know |

Source: OpenZFS `include/sys/dmu_objset.h`, `include/sys/fs/zfs.h`, `module/zfs/dmu_objset.c`.

---

## The Dnode

A dnode describes one object. It occupies 1 to 32 consecutive **slots** of 512 bytes, so it is 512
to 16,384 bytes long. A dnode of more than one slot is a large dnode and needs the feature
`large_dnode` ([features.md](features.md)).

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 1 | `dn_type` | The object's type (§ Object Types). 0 marks a free slot |
| 0x01 | 1 | `dn_indblkshift` | log2 of the size in bytes of each indirect block, 12 to 17 |
| 0x02 | 1 | `dn_nlevels` | Levels of the block tree, 1 or more. 1 means that the dnode's pointers name data blocks |
| 0x03 | 1 | `dn_nblkptr` | Block pointers in the dnode, 1 to 3 |
| 0x04 | 1 | `dn_bonustype` | The type of the bonus buffer's contents, from the same registry as `dn_type` |
| 0x05 | 1 | `dn_checksum` | Checksum algorithm for the object's data blocks ([checksums.md](checksums.md)). 0 means the dataset's |
| 0x06 | 1 | `dn_compress` | Compression algorithm for the object's data blocks ([compression.md](compression.md)). 0 means the dataset's |
| 0x07 | 1 | `dn_flags` | Bit field, below |
| 0x08 | 2 | `dn_datablkszsec` | Size of a data block in 512-byte units, whatever the sector size of the pool. At least 1 |
| 0x0A | 2 | `dn_bonuslen` | Bytes of the bonus buffer in use |
| 0x0C | 1 | `dn_extra_slots` | Slots after the first that the dnode occupies, 0 to 31 |
| 0x0D | 3 | padding | Zero |
| 0x10 | 8 | `dn_maxblkid` | The highest level 0 block id of the object, counted from 0. Also 0 for an object without data |
| 0x18 | 8 | `dn_used` | Allocated space of the object, in the unit that flag bit 0 selects |
| 0x20 | 32 | padding | Zero |
| 0x40 | 448 | tail | Block pointers, bonus buffer and spill pointer of a one-slot dnode. 448 + 512 * `dn_extra_slots` bytes in general |

`dn_flags`:

| Bits | Field | Meaning |
|---|---|---|
| 0 | `USED_BYTES` | Set: `dn_used` is in bytes. Clear: in 512-byte units. OpenZFS sets it on every write in a pool of version 3 or above |
| 1 | `USERUSED_ACCOUNTED` | The object is counted in the user and group accounting objects (§ Accounting Objects) |
| 2 | `SPILL_BLKPTR` | The dnode has a spill block pointer |
| 3 | `USEROBJUSED_ACCOUNTED` | The object is counted in the object counts of the accounting objects |
| 7:4 | reserved | Zero |

### The tail

For a dnode of S slots (S = `dn_extra_slots` + 1) with N block pointers:

| Item | Start | Size |
|---|---|---|
| Block pointer i, for i from 0 to N - 1 | 0x40 + 128 * i | 128 |
| Bonus buffer | 0x40 + 128 * N | `dn_bonuslen` in use |
| Spill block pointer, when flag bit 2 is set | 512 * S - 128 (0x180 for one slot) | 128 |

The space a bonus buffer can have is 512 * S - 64 - 128 * N bytes, less 128 when there is a spill
pointer:

| Slots | N | Without spill pointer | With spill pointer |
|---|---|---|---|
| 1 | 1 | 320 | 192 |
| 1 | 2 | 192 | 64 |
| 1 | 3 | 64 | none |
| 32 | 1 | 16,192 | 16,064 |

The spill pointer is at the end of the whole dnode, not of its first slot. When the flag is clear
those bytes belong to the bonus buffer, or are unused.

### The spill block

The spill block is one block that continues the bonus buffer. System attributes use it
([zpl.md](zpl.md)).

- Its pointer has level 0 and, as its type, the value of `dn_bonustype`, not of `dn_type`.
- Its logical size is a multiple of 512 bytes, from 512 up to the pool's largest block. It is
  independent of `dn_datablkszsec`.
- It is not part of the object's block tree: it has no block id, does not enter `dn_maxblkid`, and
  does count in `dn_used`.
- A dnode whose flag is set has a spill pointer that is not a hole. A writer that removes the spill
  block clears the flag and zeroes the 128 bytes.

Source: OpenZFS `include/sys/dnode.h`, `module/zfs/dnode.c`, `module/zfs/dnode_sync.c`,
`module/zfs/dbuf.c`.

---

## Object Numbers and Slots

The data of the meta-dnode is an array of 512-byte slots in blocks of 16,384 bytes, 32 slots to a
block. **An object's number is the index of its first slot.**

To find the dnode of object n:

1. Refuse n = 0 and n >= 2^48. The valid range is 1 to 2^48 - 1. Slot 0 of the array is never used.
   The accounting objects have numbers of their own, which are not indexes (§ Accounting Objects).
2. The level 0 block id is n / 32 and the slot in the block n % 32. Find the block in the
   meta-dnode's tree (§ The Block Tree).
3. If the block is a hole or beyond the tree, the object does not exist.
4. Walk the block's slots from slot 0. A slot with `dn_type` 0 is one free slot: go to the next. A
   slot with another type starts a dnode: step over `dn_extra_slots` + 1 slots.
5. If the walk stops at the wanted slot and its type is not 0, this is the dnode. If its type is 0,
   the object does not exist. If the walk steps over the wanted slot, the number names the interior
   of a large dnode.

- A slot that belongs to a large dnode but is not its first is **interior**. It holds bonus bytes
  and MUST NOT be read as a dnode: its first byte can look like any type. Only the walk from slot 0
  tells. An interior slot is not an object, and is not free either.
- A dnode lies wholly in one block. `n % 32 + dn_extra_slots` is at most 31. A dnode that would
  cross the end of its block is damage.
- To list the objects of a set, walk every block of the meta-dnode that is not a hole in this way.
  The fill count of the pointers (§ What a Writer Keeps True) tells how many dnodes each subtree
  holds, so a subtree with 0 is skipped.

Source: OpenZFS `include/sys/dnode.h`, `module/zfs/dnode.c`, `module/zfs/dmu_object.c`.

### The meta-dnode

The meta-dnode is an ordinary one-slot dnode with these values:

| Field | Value |
|---|---|
| `dn_type` | 10 (`DNODE`) |
| `dn_datablkszsec` | 32 (16,384 bytes) |
| `dn_indblkshift` | 17 |
| `dn_nblkptr` | 3 |
| `dn_bonustype`, `dn_bonuslen` | 0 |
| `dn_nlevels` | In the MOS: 1 at creation, and it grows. In any other set OpenZFS writes 6 at creation, the number that covers 2^48 objects |

A reader takes the levels and the indirect block shift from the dnode and does not assume these. It
requires the type and the data block size: the arithmetic of object numbers rests on them. A writer
other than OpenZFS MAY create a set with fewer levels; OpenZFS reads any valid number.

Source: OpenZFS `module/zfs/dmu_objset.c`, `include/sys/dnode.h`.

---

## Object Types

`dn_type`, `dn_bonustype` and the type field of a block pointer share one 8-bit registry. A type
says three things: the **swap class**, which is how the contents change byte order; whether the
contents are **metadata**; and whether an encrypted dataset encrypts them.

Swap classes:

| Value | Name | How the contents are swapped |
|---|---|---|
| 0 | `UINT8` | Not at all |
| 1 | `UINT16` | As an array of 2-byte integers (unobserved) |
| 2 | `UINT32` | As an array of 4-byte integers (unobserved) |
| 3 | `UINT64` | As an array of 8-byte integers |
| 4 | `ZAP` | By the structure of a ZAP block ([zap.md](zap.md)) |
| 5 | `DNODE` | As an array of dnodes (§ Byte Order) |
| 6 | `OBJSET` | As an object set block (§ Byte Order) |
| 7 | `ZNODE` | As a znode bonus buffer ([zpl.md](zpl.md)) |
| 8 | `OLDACL` | As an ACL of the old form ([zpl.md](zpl.md)) (unobserved) |
| 9 | `ACL` | As an ACL ([zpl.md](zpl.md)) (unobserved) |

### Numbered types

"Md" is the metadata flag and "Enc" the encryption flag.

| Value | Name | Class | Md | Enc | Contents |
|---|---|---|---|---|---|
| 0 | `NONE` | UINT8 | yes | no | A free slot; as a bonus type, no bonus buffer |
| 1 | `OBJECT_DIRECTORY` | ZAP | yes | no | The MOS object directory |
| 2 | `OBJECT_ARRAY` | UINT64 | yes | no | An array of object numbers |
| 3 | `PACKED_NVLIST` | UINT8 | yes | no | A packed nvlist |
| 4 | `PACKED_NVLIST_SIZE` | UINT64 | yes | no | Bonus of type 3: the length in bytes |
| 5 | `BPOBJ` | UINT64 | yes | no | A list of block pointers |
| 6 | `BPOBJ_HDR` | UINT64 | yes | no | Bonus of type 5 |
| 7 | `SPACE_MAP_HEADER` | UINT64 | yes | no | Bonus of type 8 |
| 8 | `SPACE_MAP` | UINT64 | yes | no | A space map |
| 9 | `INTENT_LOG` | UINT64 | yes | yes | Blocks of an intent log |
| 10 | `DNODE` | DNODE | yes | yes | The meta-dnode's data |
| 11 | `OBJSET` | OBJSET | yes | no | An object set block |
| 12 | `DSL_DIR` | UINT64 | yes | no | A DSL directory, held in its bonus |
| 13 | `DSL_DIR_CHILD_MAP` | ZAP | yes | no | Children of a DSL directory |
| 14 | `DSL_DS_SNAP_MAP` | ZAP | yes | no | Snapshot names of a dataset |
| 15 | `DSL_PROPS` | ZAP | yes | no | Properties of a directory or snapshot |
| 16 | `DSL_DATASET` | UINT64 | yes | no | A DSL dataset, held in its bonus |
| 17 | `ZNODE` | ZNODE | yes | no | Bonus: file attributes of the old form |
| 18 | `OLDACL` | OLDACL | yes | yes | An ACL of the old form (unobserved) |
| 19 | `PLAIN_FILE_CONTENTS` | UINT8 | no | yes | The data of a file |
| 20 | `DIRECTORY_CONTENTS` | ZAP | yes | yes | A directory |
| 21 | `MASTER_NODE` | ZAP | yes | no | The master node of a file system |
| 22 | `UNLINKED_SET` | ZAP | yes | yes | Files that are unlinked and not yet freed |
| 23 | `ZVOL` | UINT8 | no | yes | The data of a volume |
| 24 | `ZVOL_PROP` | ZAP | yes | no | Properties of a volume |
| 25 | `PLAIN_OTHER` | UINT8 | no | yes | Test data (unobserved) |
| 26 | `UINT64_OTHER` | UINT64 | no | yes | Test data |
| 27 | `ZAP_OTHER` | ZAP | yes | no | Test data |
| 28 | `ERROR_LOG` | ZAP | yes | no | A persistent error log |
| 29 | `SPA_HISTORY` | UINT8 | yes | no | The pool's command history |
| 30 | `SPA_HISTORY_OFFSETS` | UINT64 | yes | no | Bonus of type 29 |
| 31 | `POOL_PROPS` | ZAP | yes | no | The pool's properties |
| 32 | `DSL_PERMS` | ZAP | yes | no | Delegated permissions |
| 33 | `ACL` | ACL | yes | yes | An ACL (unobserved) |
| 34 | `SYSACL` | UINT8 | yes | yes | A system ACL (unobserved) |
| 35 | `FUID` | UINT8 | yes | yes | The FUID domain table, a packed nvlist (unobserved) |
| 36 | `FUID_SIZE` | UINT64 | yes | no | Bonus of type 35: the length in bytes (unobserved) |
| 37 | `NEXT_CLONES` | ZAP | yes | no | Clones that follow a snapshot |
| 38 | `SCAN_QUEUE` | ZAP | yes | no | The work queue of a scan |
| 39 | `USERGROUP_USED` | ZAP | yes | yes | An accounting object |
| 40 | `USERGROUP_QUOTA` | ZAP | yes | yes | Quotas by id |
| 41 | `USERREFS` | ZAP | yes | no | Holds on a snapshot |
| 42 | `DDT_ZAP` | ZAP | yes | no | A deduplication table |
| 43 | `DDT_STATS` | ZAP | yes | no | Statistics of the deduplication tables |
| 44 | `SA` | UINT8 | yes | yes | Bonus and spill: system attributes |
| 45 | `SA_MASTER_NODE` | ZAP | yes | yes | The root of the system attribute tables |
| 46 | `SA_ATTR_REGISTRATION` | ZAP | yes | yes | System attribute registry |
| 47 | `SA_ATTR_LAYOUTS` | ZAP | yes | yes | System attribute layouts |
| 48 | `SCAN_XLATE` | ZAP | yes | no | Dataset renumbering during a scan (unobserved) |
| 49 | `DEDUP` | UINT8 | no | yes | Not the type of an object: a pseudo-type used for deduplicated blocks |
| 50 | `DEADLIST` | ZAP | yes | no | A deadlist |
| 51 | `DEADLIST_HDR` | UINT64 | yes | no | Bonus of type 50 |
| 52 | `DSL_CLONES` | ZAP | yes | no | Clones of a directory |
| 53 | `BPOBJ_SUBOBJ` | UINT64 | yes | no | Object numbers of the lists nested in a block pointer list (unobserved) |

The values 54 to 127 are not assigned. No type is added to this table: what is newer uses the
encoding below.

The class of type 44 is `UINT8` because the contents carry their own byte-order mark
([zpl.md](zpl.md)).

### Encoded types

A value with bit 7 set describes itself. What the object is for is known only from what points at
it.

| Bits | Field | Meaning |
|---|---|---|
| 7 | new type | 1 |
| 6 | metadata | The metadata flag |
| 5 | encrypted | The encryption flag (unobserved) |
| 4:0 | class | The swap class, 0 to 9. A value of 10 or above is invalid |

The values OpenZFS gives names to, as data, metadata, encrypted data and encrypted metadata:

| Class | Data | Metadata | Encrypted data | Encrypted metadata |
|---|---|---|---|---|
| `UINT8` | 0x80 | 0xC0 | 0xA0 | 0xE0 |
| `UINT16` | 0x81 | 0xC1 | 0xA1 | 0xE1 |
| `UINT32` | 0x82 | 0xC2 | 0xA2 | 0xE2 |
| `UINT64` | 0x83 | 0xC3 | 0xA3 | 0xE3 |
| `ZAP` | 0x84 | 0xC4 | 0xA4 | 0xE4 |

Observed pools hold 0xC3 and 0xC4. Every other value of the table: (unobserved).

These documents write such a type as `DMU_OTN_` and its class and kind, for example
`DMU_OTN_ZAP_METADATA` (0xC4).

An object of type 12 or 16 that is turned into an extensible object changes its type to 0xC4 and
gains ZAP contents, while its bonus type and bonus buffer stay as they were ([dsl.md](dsl.md)). Such
an object is recognised by its bonus type.

Source: OpenZFS `include/sys/dmu.h`, `module/zfs/dmu.c`, `module/zfs/dmu_object.c`.

---

## Bonus Buffer Types

| Bonus type | On objects of type | Specified in |
|---|---|---|
| 0 | Any without a bonus. `dn_bonuslen` is 0 | |
| 4 `PACKED_NVLIST_SIZE` | 3 | [dsl.md](dsl.md) |
| 6 `BPOBJ_HDR` | 5 | [dsl.md](dsl.md) |
| 7 `SPACE_MAP_HEADER` | 8 | [space-maps.md](space-maps.md) |
| 12 `DSL_DIR` | 12, or 0xC4 | [dsl.md](dsl.md) |
| 16 `DSL_DATASET` | 16, or 0xC4 | [dsl.md](dsl.md) |
| 17 `ZNODE` | The files and directories of a file system without system attributes | [zpl.md](zpl.md) |
| 30 `SPA_HISTORY_OFFSETS` | 29 | [dsl.md](dsl.md) |
| 34 `SYSACL` | 33. The buffer holds nothing | [zpl.md](zpl.md) (unobserved) |
| 36 `FUID_SIZE` | 35 | [zpl.md](zpl.md) (unobserved) |
| 44 `SA` | The files and directories of a file system with system attributes | [zpl.md](zpl.md) |
| 51 `DEADLIST_HDR` | 50 | [dsl.md](dsl.md) |
| 0xC3 `DMU_OTN_UINT64_METADATA` | 0xC3, 0xC4 | The document of the object |

- `dn_bonuslen` is 0 only when the bonus type is 0, 44 or 0xC3.
- A structure in a bonus buffer can be longer or shorter than the one a reader knows, and the length
  then tells its version. A reader takes the fields that lie inside `dn_bonuslen` and treats the
  others as its owner document says.

Source: OpenZFS `module/zfs/dnode.c`, `module/zfs/dsl_dataset.c`, `module/zfs/dsl_dir.c`,
`module/zfs/bpobj.c`, `module/zfs/bptree.c`, `module/zfs/space_map.c`, `module/zfs/spa_history.c`,
`module/zfs/spa.c`, `module/zfs/zfs_fuid.c`, `module/zfs/sa.c`.

---

## The Block Tree

The data of an object is a sequence of **level 0** blocks, all of the logical size
`dn_datablkszsec * 512`. A block of level 1 or above is an indirect block: an array of 128-byte
block pointers, always of the logical size `1 << dn_indblkshift`.

Write E for `dn_indblkshift` - 7, so that an indirect block has 2^E pointers (32 for a shift of 12,
1024 for 17), and L for `dn_nlevels`.

| Quantity | Value |
|---|---|
| Level 0 block id of byte offset o | o / data block size |
| Id at level k of the block above level 0 id b | b >> (k * E) |
| Parent of block id i at level k | Id i >> E at level k + 1 |
| Index of block id i in its parent | i & (2^E - 1) |
| Blocks at the top level, L - 1 | At most `dn_nblkptr`. Their ids are the indexes of the dnode's pointers |
| Level 0 blocks a tree can address | `dn_nblkptr` << (E * (L - 1)) |

To read level 0 block b:

1. If b > `dn_maxblkid`, or b is not less than what the tree can address, the block reads as zeros.
2. Take the dnode's pointer of index `b >> (E * (L - 1))`.
3. For each level k from L - 1 down to 1: if the pointer is a hole, the whole range below it reads
   as zeros: stop. Otherwise read the indirect block it names and take the pointer of index
   `(b >> (E * (k - 1))) & (2^E - 1)`.
4. The pointer now names level 0. If it is a hole, the block reads as zeros. Otherwise read it.

Each pointer on the way MUST agree with its place: its level is k, its type is `dn_type`, and its
logical size is that of its level. Another level, type or size is damage
([block-pointers.md](block-pointers.md)). An embedded pointer stands only at level 0, where its
payload is the block, and never has type 10 or 11.

Limits:

| Quantity | Bound |
|---|---|
| Data block | 512 to 131,072 bytes, or to 16,777,216 with `large_blocks`, a multiple of 512 |
| Data block of an object with `dn_maxblkid` above 0 | Also a power of two |
| Indirect block | 4,096 to 131,072 bytes |
| Levels | 1 to 12. 12 is what covers 2^64 bytes with the smallest data block and the smallest indirect block |

The last block of an object is stored in full, like every other. `dn_maxblkid` gives the extent of
the object in blocks. Its length in bytes, where it has one, is kept by the object's user
([zpl.md](zpl.md)).

Source: OpenZFS `include/sys/dnode.h`, `include/sys/spa.h`, `module/zfs/dbuf.c`,
`module/zfs/dnode.c`.

---

## Holes

The form of a hole, its two variants (with and without a birth) and when a writer stores which are
in [block-pointers.md](block-pointers.md) § Holes. Everything below a hole reads as zeros, at any
level, with the sizes taken from the dnode. What the tree adds:

- A hole with a birth at level k >= 1 stands for an indirect block full of holes with the same
  birth: each with level k - 1, the object's type, and the logical size of that level. A writer that
  fills in one block below such a hole MUST write the other pointers of the new indirect block in
  this way. Zeroed pointers in their place would lose the birth of the freed range, on which an
  incremental send relies.
- Below a hole without a birth, the other pointers of a new indirect block are zero bytes.

Source: OpenZFS `include/sys/spa.h`, `module/zfs/dbuf.c`, `module/zfs/dnode_sync.c`,
`module/zfs/zio.c`.

---

## Growing and Shrinking an Object

### Adding levels

An object needs the smallest L for which `dn_nblkptr << (E * (L - 1))` is above `dn_maxblkid`. To
raise the levels from L to M:

1. If every pointer of the dnode is 128 zero bytes, set `dn_nlevels` to M. Nothing moves.
2. Otherwise, create one indirect block of level L with id 0. Its first `dn_nblkptr` pointers are
   those of the dnode, unchanged. The others are zero.
3. Zero the dnode's pointers.
4. Create an indirect block with id 0 at each level from L + 1 to M - 1, whose pointer 0 names the
   block below.
5. Set the dnode's pointer 0 to the topmost of them, and `dn_nlevels` to M.

OpenZFS never lowers `dn_nlevels` when an object shrinks. A tree with more levels than it needs is
valid, and a reader accepts it. An object that is freed and allocated again starts at 1.

### Changing the block size

- The data block size changes only while the object has at most one level 0 block: `dn_maxblkid` is
  0, and no other block exists. Block 0 is then rewritten with the new size.
- The indirect block size changes only under the same condition and with `dn_nlevels` 1.
- An object whose data block size is not a power of two has one block. Before a second block is
  written, the size is raised to a power of two.

### Freeing a range

To free the level 0 blocks from a to b:

1. Free every block in the range that is not a hole, and put a hole in the place of its pointer,
   with the current txg as its birth where `hole_birth` is active. Pointers that are holes already
   stay as they are.
2. An indirect block all of whose pointers are now holes, with or without a birth, is freed as well,
   and its own pointer becomes a hole by the same rule. This repeats upwards to the dnode.
3. Other indirect blocks of the path are rewritten.
4. Subtract the allocated space of every freed block from `dn_used`.
5. If b is `dn_maxblkid` or above, set `dn_maxblkid` to a - 1, or to 0 when a is 0.

Each freed block goes to the free list or the deadlist by its birth ([dsl.md](dsl.md)).
`dn_maxblkid` is not lowered past a hole at the end: it can name a block that is a hole, and a
reader accepts this.

Source: OpenZFS `module/zfs/dnode.c`, `module/zfs/dnode_sync.c`, `module/zfs/dbuf.c`.

---

## What a Writer Keeps True

Changing any block writes a new copy of it, of every indirect block above it, of the dnode block, of
the indirect blocks of the meta-dnode, and of the object set block. At the end of a commit
([transaction-groups.md](transaction-groups.md)) the following MUST hold.

**Fill counts.** Every pointer has the fill count that [block-pointers.md](block-pointers.md)
§ Fill Count defines, at every level. Three points concern the dnode:

- A level 0 block of the meta-dnode counts the dnodes that start in it. A dnode of several slots
  counts once.
- The spill block counts 1 in its own pointer, and nothing above adds it up.
- The pointer to the object set block has the sum over the meta-dnode's pointers: the number of
  allocated objects, without the meta-dnode and the accounting objects. Pools of version 1 to 14
  hold one more.

OpenZFS finds the next object, the next data and the next hole from these counts alone. A wrong
count makes it pass over objects and data that exist.

**Births.** A block whose contents changed has the current txg as its logical birth, and so has
every block above it up to the root. Traversals skip a subtree whose birth is not newer than what
they look for, so an indirect block MUST NOT keep an old birth when something below it changed. The
other births of a pointer are in [block-pointers.md](block-pointers.md) § Birth Transaction Groups.

**`dn_used`.** The sum of the allocated space of every block of the object: all DVAs of all levels,
and the spill block. It is the space charged to datasets, which for a top-level vdev that is a
single disk equals the allocated size in the DVA ([dsl.md](dsl.md)). Holes and embedded pointers
count 0. A writer that finds flag bit 0 clear converts the value to bytes and sets the flag.

**`dn_maxblkid`.** At least the id of every level 0 block that is not a hole.

**Write policy.** For each block a writer chooses a checksum ([checksums.md](checksums.md) § Which
Algorithm Protects a Block), a compression ([compression.md](compression.md)) and a number of copies
([block-pointers.md](block-pointers.md) § Number of Copies). All three distinguish metadata, which
is a block of level 1 or above, a spill block, or a block of a type with the metadata flag, from
data, which is everything else. `dn_checksum` and `dn_compress` apply to data only. A value of 0 in
them means that the dataset's property decides. The pointer records what was used, and a reader goes
by the pointer alone.

**Unknown contents.** A writer that rewrites a dnode block for one dnode copies the other slots
unchanged, interior slots included. In the dnode it changes, it keeps the padding, the flag bits and
the bonus bytes it does not understand.

Source: OpenZFS `module/zfs/dbuf.c`, `module/zfs/dnode.c`, `module/zfs/dmu.c`, `include/sys/spa.h`,
`module/zfs/spa_misc.c`.

---

## Allocating and Freeing Objects

### Allocating

1. Choose a slot count S from 1 to 32. S above 1 needs `large_dnode` to be enabled; the first such
   dnode of a dataset makes the feature active for it ([features.md](features.md) § Features
   Recorded per Dataset).
2. Find S consecutive free slots in one dnode block, neither slot 0 of block 0 nor interior to
   another dnode. The first slot's index is the object number. A block that is a hole has 32 free
   slots.
3. Write the dnode: all S slots zeroed, then the fields below.

| Field | Value in a new dnode |
|---|---|
| `dn_type`, `dn_bonustype`, `dn_bonuslen` | As the object's user asks |
| `dn_indblkshift` | 12 to 17. OpenZFS's default is 17 |
| `dn_nlevels` | 1, or more when data is written in the same txg |
| `dn_nblkptr` | 1 when the bonus type is 44. Otherwise as many as fit: the lesser of 3 and 1 + (512 * S - 192 - `dn_bonuslen`) / 128 |
| `dn_checksum`, `dn_compress` | 0 |
| `dn_datablkszsec` | As the user asks, and 1 when the object has no data |
| `dn_extra_slots` | S - 1 |
| `dn_maxblkid`, `dn_used` | 0 before its first block is written |

The number of pointers is a writer's choice. A reader takes it from the dnode. An object number has
no meaning beyond its index, and a writer may reuse the number of a freed object. Which free slot is
taken is free too. OpenZFS spreads allocation over ranges of 128 slots for concurrency, which
constrains nobody.

### Freeing

1. Free all blocks of the object, its indirect blocks and its spill block.
2. Zero all S slots of the dnode. Each is then a free slot.
3. Reduce the fill counts above it by 1, and when no dnode is left in the dnode block, make it a
   hole. OpenZFS gets there by compression, since the block is all zero.
4. Take the object out of the accounting objects (§ Accounting Objects).

### Reallocating

An object can change type, bonus and slot count under the same number. All its old blocks are freed
first. Growing needs the added slots to be free. Slots given up are zeroed. When `dn_nblkptr` rises,
the added pointers are zeroed, since those bytes held bonus data.

Source: OpenZFS `module/zfs/dmu_object.c`, `module/zfs/dnode.c`, `module/zfs/dnode_sync.c`.

---

## Accounting Objects

An object set can count the space and the objects of each user, group and project. The counts are in
three ZAPs whose dnodes are in the object set block, not in the meta-dnode's array:

| Object | Object number | Dnode |
|---|---|---|
| User | 2^64 - 1 (-1 as a signed integer) | `os_userused_dnode` |
| Group | 2^64 - 2 (-2) | `os_groupused_dnode` |
| Project | 2^64 - 3 (-3) | `os_projectused_dnode` |

- Each is a ZAP of type 39 ([zap.md](zap.md)) with a one-slot dnode and no bonus. Until it is needed
  its dnode is all zeros.
- Only file systems (object set type 2) have them, in a pool of version 15 or above. The project
  object also needs `project_quota`.
- These objects, and the meta-dnode, are not themselves counted. Of the others, only an object whose
  bonus type is 17 or 44 has a user, a group and a project, and only such objects are counted.

Each entry has one 8-byte integer. Its key is made from the id, written in lowercase hexadecimal
without a prefix or leading zeros:

| Key | Value |
|---|---|
| The id, such as `3e8` for 1000 | Bytes used by the objects of that id |
| `obj-` and the id, such as `obj-3e8` | Number of objects of that id. Written when `userobj_accounting` is active for the dataset |

An object counts as 512 bytes, whatever its slot count, and its `dn_used` in bytes. How its user,
group and project are found in its bonus is in [zpl.md](zpl.md), as are quotas.

A writer that maintains the counts does this for every counted object that a commit changes:

1. If the old dnode has flag bit 1 set, subtract its old size from the entries of its old ids.
2. Unless the object is freed, add its new size to the entries of its new ids and set flag bit 1 in
   the new dnode.
3. Do the same with 1 in place of the size, with flag bit 3 in place of bit 1, for the `obj-`
   entries.
4. Remove an entry that reaches 0.

OpenZFS also sets the flags on the objects it does not count. A set flag on an object of another
bonus type means nothing.

Flag bits 1 and 3 say per object whether it has been counted, so that an object written before the
counts existed is not subtracted from them. The flags of `os_flags` say that all objects have been
counted:

- A new set has the flag of each kind of accounting the pool has enabled. Setting them for the
  object counts and the projects activates `userobj_accounting` and `project_quota` for the dataset
  ([features.md](features.md)).
- For an older set, OpenZFS rewrites every dnode, then sets the flag.
- A reader MUST NOT report a count as complete while its flag is clear.
- A set whose flags are clear and whose accounting objects do not exist is valid. A writer without
  accounting creates sets in this state, with flag bits 1 and 3 clear in every dnode.
- A writer that does not maintain a kind of count MUST NOT write to a set whose flag for it is set.
  The counts would be wrong and nothing would show it.

Source: OpenZFS `include/sys/dmu.h`, `include/sys/dmu_objset.h`, `module/zfs/dmu_objset.c`,
`module/zfs/dnode_sync.c`.

---

## Byte Order

After a block is verified and decompressed, one whose byte order is not the reader's is swapped by
the class of its pointer's type (§ Object Types). Indirect blocks, of whatever type, are arrays of
8-byte integers.

A dnode is swapped as follows:

1. A slot of type 0 is free; its other bytes have no meaning. Go to the next slot.
2. Swap `dn_datablkszsec` and `dn_bonuslen` (2 bytes each), `dn_maxblkid` and `dn_used` (8 bytes
   each). The other header fields are single bytes.
3. Swap the block pointers, and the spill pointer when flag bit 2 is set, as 8-byte integers. An
   embedded pointer is no exception.
4. When `dn_bonuslen` is not 0, swap the bonus space by the class of `dn_bonustype`.
5. Step over the interior slots.

An object set block is swapped as its meta-dnode and accounting dnodes, its intent log header as
8-byte integers, and `os_type` and `os_flags`. The MACs are not swapped.

Source: OpenZFS `module/zfs/dnode.c`, `module/zfs/dmu_objset.c`, `module/zfs/arc.c`.

---

## Checks of a Decoder

A verified checksum proves that a block is what was written, not that what was written is valid.
OpenZFS makes several of the checks below only as assertions of a debugging build, so a reader
cannot conclude from a pool that OpenZFS imports that they hold. A reader MUST make them before it
uses the value.

For an object set block:

| Check | On failure |
|---|---|
| The logical size is 1024, 2048 or 4096 | Refuse the set |
| `os_type` is the type the place calls for: 1 for the MOS, 2 for a file system | Refuse the set |
| The meta-dnode passes the dnode checks, with type 10 and a data block size of 16,384 | Refuse the set |
| An accounting dnode has type 0, or type 39 and passes the dnode checks | Treat the accounting as absent for reading; do not write to the set |

For a dnode of a type other than 0:

| Check | Why |
|---|---|
| The slot index in the block plus `dn_extra_slots` is at most 31 | It would run past the block |
| `dn_type` is 1 to 53, or an encoded type with a class below 10 | The contents have no interpretation |
| `dn_bonustype` is 0 to 53, or an encoded type with a class below 10 | The same |
| `dn_indblkshift` is 12 to 17 | Shifts and sizes are derived from it |
| `dn_nlevels` is 1 to 12 | It bounds the descent |
| `dn_nblkptr` is 1 to 3 | It places the bonus buffer |
| 64 + 128 * `dn_nblkptr`, plus 128 with a spill pointer, plus `dn_bonuslen`, is at most 512 * (`dn_extra_slots` + 1) | The parts of the tail would overlap |
| `dn_datablkszsec` is 1 to 32,768, and at most 256 unless the pool has `large_blocks` enabled. The dataset's own entry for the feature is no test: it comes with the first such block that is written | It is a divisor and a buffer size |
| The data block size is a power of two when `dn_maxblkid` is above 0 | The block arithmetic assumes it |
| `dn_maxblkid` is less than `dn_nblkptr` << (E * (`dn_nlevels` - 1)), computed without overflow | Blocks would be unreachable |

A dnode that fails is damage of that one object. A reader reports an I/O error for it and goes on
with the others. When `dn_extra_slots` is the field that fails, the rest of the block cannot be
walked either.

- Shifts by E * k reach 64 and more for valid dnodes. A reader computes them so that a shift of 64
  or above gives 0, and the capacity of the tree saturates.
- Every block pointer is checked as [block-pointers.md](block-pointers.md) says before it is
  followed, and against its place in the tree (§ The Block Tree).
- A writer makes the same checks on what it is about to write. OpenZFS checks the block pointers of
  every dnode and indirect block it writes, and halts on an invalid one.

Source: OpenZFS `include/sys/dnode.h`, `module/zfs/dnode.c`, `module/zfs/dmu_objset.c`,
`module/zfs/dbuf.c`, `module/zfs/zio.c`.

---

## Summarized By

None
