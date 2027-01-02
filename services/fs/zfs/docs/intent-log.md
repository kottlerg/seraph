# ZFS Intent Log

The per-dataset log that makes a change durable before its transaction group commits: the log's
header, its chain of blocks, its records, and the rules of claiming, replaying and writing it.

---

## Place and Purpose

Each head dataset (a file system or a volume) has at most one intent log. It records changes that
belong to transaction groups (txgs) that are not committed yet, so that a caller that asked for
durability need not wait for the commit ([transaction-groups.md](transaction-groups.md)). The log is
logical: a record names an operation and its arguments, not the blocks the operation changed, with
two exceptions (§ Write Records, § Clone-Range Record).

| Term | Meaning |
|---|---|
| Log header | 192 bytes inside the dataset's object-set block that point at the first log block |
| Log block | A block reached only from the header or from the previous log block. It is in no object |
| Chain | The log blocks in order, each holding the pointer of the next |
| Record | One logged operation, whole within one log block |
| Claim | The step of a read-write import that takes the log's blocks out of free space, before anything is allocated |
| Replay | The step of a mount that applies the log's records as ordinary changes |

- The space of a log block and of a block that only a record points at is in no space map of the
  last committed txg as allocated, when the block was allocated after that txg. Until the log is
  claimed, an allocator can hand the same space out again. A writer MUST claim every log of the pool
  before its first allocation (§ Claim).
- Without replay, the dataset shows its state at the last committed txg. Nothing in the dataset's
  objects says that newer changes are in the log; only the header does.
- A log is never required for the consistency of the pool. Dropping one loses changes that were
  reported durable and nothing else.

Source: OpenZFS `include/sys/zil.h`, `module/zfs/zil.c`, `module/zfs/spa.c`.

---

## Log Header

The header is at offset 0x200 of the object-set block, after the metadnode ([dmu.md](dmu.md)). It is
192 bytes (0xC0) of native 64-bit words, in the byte order of the object-set block.

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 8 | `zh_claim_txg` | The txg in which the log was claimed; 0 when it is not claimed |
| 0x08 | 8 | `zh_replay_seq` | The highest record sequence number already replayed; 0 when none is. Above 0: (unobserved) |
| 0x10 | 128 | `zh_log` | Block pointer of the first log block; a hole when there is no chain |
| 0x90 | 8 | `zh_claim_blk_seq` | The highest block sequence number that was claimed |
| 0x98 | 8 | `zh_flags` | Flags, below |
| 0xA0 | 8 | `zh_claim_lr_seq` | The highest record sequence number that was claimed. Valid only with flag bit 1 |
| 0xA8 | 24 | `zh_pad` | Zero |

| Bits | Field | Meaning |
|---|---|---|
| 0 | `ZIL_REPLAY_NEEDED` (0x1) | The claim found something to replay |
| 1 | `ZIL_CLAIM_LR_SEQ_VALID` (0x2) | `zh_claim_lr_seq` holds a value |
| 63:2 | | Zero |

The states a header can be in:

| `zh_log` | `zh_claim_txg` | `ZIL_REPLAY_NEEDED` | State |
|---|---|---|---|
| hole | 0 | clear | **Empty.** No chain exists. The whole header is zero |
| not a hole | 0 | clear | **Unclaimed.** The chain holds records after a crash. After a clean unmount, and after a replay that kept the first block (§ Destroying a Log), it is one allocated block without records. Only reading the chain tells which |
| not a hole | not 0 | set | **Claimed, replay pending.** `zh_replay_seq` tells how far a replay came |
| not a hole | not 0 | clear | **Claimed, nothing to replay.** The one claimed block held no record |

- In an unclaimed header only `zh_log` is meaningful; every other field is zero.
- The header is a part of the object set, so it changes only with a commit: a writer updates it in
  the object-set block of the txg being synced.

Source: OpenZFS `include/sys/zil.h`, `include/sys/dmu_objset.h`, `module/zfs/zil.c`.

---

## Log Blocks

### Block Pointers of Log Blocks

`zh_log` and the next-block pointer of each log block are ordinary 128-byte block pointers
([block-pointers.md](block-pointers.md)) with these values:

| Property | Value |
|---|---|
| Copies | One DVA |
| Logical and physical size | Equal; a multiple of 4,096 bytes, at least 4,096 |
| Compression | Off |
| Checksum algorithm | 9 (`zilog2`) in a pool of version 23 or later, 5 (`zilog`) in an older one |
| Type | 9 (`DMU_OT_INTENT_LOG`) |
| Level | 0 |
| Deduplication | Clear |
| Byte order | That of the machine that writes the log |
| Birth | The txg in which the block was allocated |
| Checksum words | Not a checksum of the contents: the block's identity, below |

The four 64-bit checksum words of a log block's pointer:

| Word | Name | Value |
|---|---|---|
| 0 | `ZIL_ZC_GUID_0` | Random, chosen once for the chain |
| 1 | `ZIL_ZC_GUID_1` | Random, chosen once for the chain |
| 2 | `ZIL_ZC_OBJSET` | The object number of the dataset in the MOS |
| 3 | `ZIL_ZC_SEQ` | The block's sequence number: 1 for the first block of a chain, and one more for each block after it |

- A pointer exists before its block is written, so it cannot hold the block's checksum. The checksum
  is in the block (§ Chain Structure); the pointer's words enter it as a key, which binds the
  contents to this chain and this place in it. Stale contents of a reused location fail it.
- A new chain MUST get new random words. A chain that reused them could be continued, after a crash,
  by blocks of the old one.
- After a commit has freed the leading blocks of a chain, `zh_log` names a later block, and its
  sequence number is above 1.
- A writer starts a chain with a block of 4,096 bytes, or larger where the allocator gives a larger
  one, and sizes each later block by the amount of data it expects. OpenZFS's own limit for a log
  block is 128 KiB, or the pool's largest block size when that is smaller. A reader accepts up to 16
  MiB ([on-disk-format.md](on-disk-format.md) § Units and Limits).

Source: OpenZFS `include/sys/zil.h`, `include/sys/dmu.h`, `include/sys/zio.h`, `module/zfs/zio.c`,
`module/zfs/zil.c`.

### Chain Structure

Each log block holds one chain structure of 184 bytes (0xB8), native:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 8 | `zc_pad` | Zero |
| 0x08 | 128 | `zc_next_blk` | Block pointer of the next log block |
| 0x88 | 8 | `zc_nused` | Bytes used in the block, as the next table says |
| 0x90 | 8 | `zc_eck.zec_magic` | 0x0210DA7AB10C7A11 |
| 0x98 | 32 | `zc_eck.zec_cksum` | The checksum of the block |

Its place and the meaning of the used count depend on the checksum algorithm of the block's pointer:

| | `zilog2` (9) | `zilog` (5) |
|---|---|---|
| Place of the structure | The first 0xB8 bytes of the block | The last 0xB8 bytes of the block |
| First record | At 0xB8 | At 0 |
| `zc_nused` | Includes the structure: from 0xB8 to the block's size | Excludes the structure: from 0 to the block's size less 0xB8 |
| End of the records | At `zc_nused` | At `zc_nused` |
| Bytes the checksum covers | `zc_nused` rounded up to a multiple of 4,096 | The whole block |
| Checksum function | `fletcher4` | `fletcher2` |

The checksum is computed over the covered bytes with the 32 bytes at `zec_cksum` holding the four
checksum words of the block's own pointer. The result then replaces them
([checksums.md](checksums.md)). To verify, a reader:

1. Reads `zec_magic`. Its value, or the byte-swapped value, gives the byte order of the block. Any
   other value fails the block.
2. For `zilog2`, takes `zc_nused` in that byte order, rounds it up to a multiple of 4,096, and fails
   the block if the result is above the block's size.
3. Puts the pointer's checksum words, in the block's byte order, in place of the stored checksum,
   computes the function over the covered bytes, and compares the result with the stored checksum.

A writer of `zilog2` need write only the covered bytes to the device. It MUST zero the bytes between
`zc_nused` and the end of the covered part. The rest of the block is undefined, and a reader MUST
NOT use it. A `zilog` block is written whole.

Source: OpenZFS `include/sys/zil.h`, `include/sys/zio_checksum.h`, `module/zfs/zio_checksum.c`,
`module/zfs/zil.c`.

### Byte Order

The byte order of a log is that of the first block's pointer: the byte-order bit of `zh_log`. A
writer that finds a kept first block of the other order frees it and starts a new chain, so a chain
has one order throughout.

- In a log of the other order the chain structure and every fixed field of a record are 64-bit
  words, and are swapped as such.
- Variable parts are not all 64-bit words. Names and data bytes are in byte order as they are; the
  attribute extension has 32-bit words (§ Attribute Extension); ACL entries have 32-bit and 16-bit
  fields (§ ACL Data).
- A reader that does not support the other byte order refuses a read-write import of a pool with an
  unclaimed or pending log of that order, since it can neither claim nor replay it.

Source: OpenZFS `module/zfs/zil.c`, `module/zfs/zfs_replay.c`, `module/zfs/zfs_byteswap.c`.

### Walking the Chain

The walk that claim, replay and destruction share. Each block and each record it reaches is handed
to the caller's step.

1. Take `zh_log` as the current pointer.
2. If the pointer is a hole, the log ends.
3. If the log is claimed and the pointer's sequence number is above `zh_claim_blk_seq`, the log
   ends.
4. Do the caller's step for the block. This comes before the block is read: the last block of a
   chain is normally allocated and never written, and a claim or a destruction has to include it.
5. If the log is claimed, this block's sequence number equals `zh_claim_blk_seq`, and the highest
   record number seen equals `zh_claim_lr_seq`, the log ends. The block is the unwritten tail.
6. Read and verify the block (§ Chain Structure). If that fails, the log ends.
7. Check the link: the four checksum words of `zc_next_blk` MUST equal those of this block's pointer
   with the sequence number one higher. The check applies also when `zc_next_blk` has no address.
   Check `zc_nused` against its range. If either fails, the log ends.
8. Take the records in order. For each one:
   - at least 0x20 bytes remain, and `lrc_reclen` is at least 0x20 and at most the bytes that
     remain; otherwise the log ends;
   - if the log is claimed and `lrc_seq` is above `zh_claim_lr_seq`, the log ends;
   - do the caller's step for the record. If it fails, the log ends.
9. Take `zc_next_blk` as the current pointer and go to step 2.

- Steps 5 and 8 use `zh_claim_lr_seq` only when `ZIL_CLAIM_LR_SEQ_VALID` is set. Without the flag
  there is no record limit.
- An unclaimed log ends wherever the chain stops being valid, and that is not an error: the block
  that fails is one that was not written, or not completely, before the crash. Nothing it holds was
  reported durable, because a writer reports durability only when every earlier block is stable
  (§ Durability).
- In a claimed log the claim already found the blocks readable. A block that fails before the limits
  are reached is damage: records that were reported durable are lost. A reader reports it.
- A next pointer with no address but the right checksum words ends a chain whose writer could not
  allocate the next block. The log is complete.

Source: OpenZFS `module/zfs/zil.c`.

---

## Log Records

### Common Header

Each record starts with 32 bytes (0x20):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 8 | `lrc_txtype` | Transaction type, and the case-insensitive flag in bit 63 |
| 0x08 | 8 | `lrc_reclen` | Length of the whole record in bytes, with this header and all padding |
| 0x10 | 8 | `lrc_txg` | The txg the operation belongs to |
| 0x18 | 8 | `lrc_seq` | The record's sequence number |

| Bits of `lrc_txtype` | Field | Meaning |
|---|---|---|
| 63 | `TX_CI` | The caller asked for names to be looked up without regard to case. Only on types that hold names. In a dataset with `casesensitivity` 1 it can be clear (§ Replaying Each Type) (unobserved) |
| 62:0 | | The transaction type |

- `lrc_reclen` is a multiple of 8. A writer pads a record with zeros to it, so a record starts at a
  multiple of 8 in its block.
- A record lies whole in one block. Only the data of a write can be divided, into several records
  (§ Write Records).
- Sequence numbers increase strictly along the chain, across blocks. They MUST be above 0. They can
  have gaps: OpenZFS numbers a record before it knows whether the record will be written.
- Records are not in order of `lrc_txg` in general, and the txgs of one log differ.
- Every fixed field in the layouts below is a native 64-bit word unless a table says otherwise. Each
  layout gives offsets from the start of the record, and the first row stands for the common header.

Source: OpenZFS `include/sys/zil.h`, `module/zfs/zil.c`.

### Transaction Types

| Type | Name | Operation | Layout | Out of order |
|---|---|---|---|---|
| 0 | `TX_COMMIT` | None. An in-memory marker, never on disk | | |
| 1 | `TX_CREATE` | Create a file, device node, FIFO or socket | § Create Records | no |
| 2 | `TX_MKDIR` | Create a directory | § Create Records | no |
| 3 | `TX_MKXATTR` | Create the extended-attribute directory of a file | § Create Records | no |
| 4 | `TX_SYMLINK` | Create a symbolic link | § Create Records | no |
| 5 | `TX_REMOVE` | Remove a name that is not a directory's | § Remove, Link and Rename Records | no |
| 6 | `TX_RMDIR` | Remove a directory | § Remove, Link and Rename Records | no |
| 7 | `TX_LINK` | Add a hard link | § Remove, Link and Rename Records | no |
| 8 | `TX_RENAME` | Rename | § Remove, Link and Rename Records | no |
| 9 | `TX_WRITE` | Write data | § Write Records | yes |
| 10 | `TX_TRUNCATE` | Truncate a file or free a range of it | § Truncate Record | yes |
| 11 | `TX_SETATTR` | Set attributes | § Set-Attributes Record | yes |
| 12 | `TX_ACL_V0` | Set an ACL, file system version below 3 | § Set-ACL Records | yes |
| 13 | `TX_ACL` | Set an ACL | § Set-ACL Records | yes |
| 14 | `TX_CREATE_ACL` | Create a file with an ACL | § Create Records | no |
| 15 | `TX_CREATE_ATTR` | Create a file with optional attributes | § Create Records | no |
| 16 | `TX_CREATE_ACL_ATTR` | Create a file with both | § Create Records | no |
| 17 | `TX_MKDIR_ACL` | Create a directory with an ACL | § Create Records | no |
| 18 | `TX_MKDIR_ATTR` | Create a directory with optional attributes | § Create Records | no |
| 19 | `TX_MKDIR_ACL_ATTR` | Create a directory with both | § Create Records | no |
| 20 | `TX_WRITE2` | Record the extent of a write whose data an earlier record points at | § Write Records | yes |
| 21 | `TX_SETSAXATTR` | Set or remove an extended attribute kept as a system attribute | § Extended-Attribute Record | yes |
| 22 | `TX_RENAME_EXCHANGE` | Exchange two names | § Remove, Link and Rename Records | no |
| 23 | `TX_RENAME_WHITEOUT` | Rename and leave a whiteout at the source name | § Remove, Link and Rename Records | no |
| 24 | `TX_CLONE_RANGE` | Make a file's range share the blocks of another | § Clone-Range Record | yes |

No observed log holds a record of the types 3, 12 to 20 and 22: (unobserved).

25 (`TX_MAX_TYPE`) is the first number that is not a type. No type exists for vdev operations or for
the release of free space.

**Out of order** means that the record can stand after records of operations that came later,
because a writer may hold it back until the file it concerns is synced (§ What a File Sync Writes).
Each such type has the object number at offset 0x20. By the time the record is replayed the object
may have been removed, so its absence is not an error. Records of one object are always in the order
of their operations, and so are, among themselves, the records of the types that are not out of
order.

Source: OpenZFS `include/sys/zil.h`, `module/zfs/zil.c`.

### Object Numbers and Names

An object number field of a record is a plain object number of the dataset's object set, with one
exception. The field that gives the number of an object to create (`lr_foid` of the create records,
`lr_wfoid` of the whiteout record) also carries the size of the object's dnode:

| Bits | Field | Meaning |
|---|---|---|
| 63:56 | | Dnode slots of 512 bytes, less 1 |
| 55:48 | | Zero |
| 47:0 | | Object number |

`TX_SYMLINK` records do not fill the slot bits: they are 0 whatever the size of the link's dnode,
and the replayed link gets one slot.

Names are byte strings that end with a NUL, which is part of the record. They are not aligned. A
name is at most 255 bytes without its NUL, or 1,023 bytes where the dataset has the `longname`
feature ([features.md](features.md)).

Source: OpenZFS `include/sys/zil.h`, `module/zfs/zfs_log.c`, `module/zfs/zfs_replay.c`.

---

## Record Layouts

### Create Records

The fixed part of `TX_CREATE`, `TX_MKDIR`, `TX_MKXATTR`, `TX_SYMLINK`, `TX_CREATE_ATTR` and
`TX_MKDIR_ATTR` is 104 bytes (0x68):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 32 | | Common header |
| 0x20 | 8 | `lr_doid` | Object of the directory that gets the name. For `TX_MKXATTR`, the file that gets the attribute directory |
| 0x28 | 8 | `lr_foid` | Object created, and its dnode slots (§ Object Numbers and Names) |
| 0x30 | 8 | `lr_mode` | Mode: file type and permission bits ([zpl.md](zpl.md)) |
| 0x38 | 8 | `lr_uid` | Owner: a numeric id, or a FUID (§ FUIDs and Domains) |
| 0x40 | 8 | `lr_gid` | Group, in the same form |
| 0x48 | 8 | `lr_gen` | Generation number of the object |
| 0x50 | 16 | `lr_crtime` | Creation time: seconds, then nanoseconds |
| 0x60 | 8 | `lr_rdev` | Device number of a device node, as the file system's device attribute holds it; otherwise 0 |
| 0x68 | | `lr_data` | Variable parts |

`TX_CREATE_ACL`, `TX_CREATE_ACL_ATTR`, `TX_MKDIR_ACL` and `TX_MKDIR_ACL_ATTR` have the same fields
to 0x67, then 40 bytes more, 144 (0x90) in all (unobserved):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x68 | 8 | `lr_aclcnt` | Number of ACL entries |
| 0x70 | 8 | `lr_domcnt` | Number of domain strings |
| 0x78 | 8 | `lr_fuidcnt` | Number of FUIDs in the FUID array |
| 0x80 | 8 | `lr_acl_bytes` | Bytes of ACL entries, without padding |
| 0x88 | 8 | `lr_acl_flags` | ACL flags (§ ACL Data) |
| 0x90 | | `lr_data` | Variable parts |

The variable parts, in this order, each present only where the row says:

| Part | Types | Length |
|---|---|---|
| Attribute extension | The `_ATTR` types | 72 bytes (§ Attribute Extension) (unobserved) |
| ACL entries | The `_ACL` types | `lr_acl_bytes` rounded up to a multiple of 8 (unobserved) |
| FUID array | The `_ACL` types | 8 bytes for each of `lr_fuidcnt` (unobserved) |
| Domain strings | All but `TX_SYMLINK` | In the `_ACL` types `lr_domcnt` strings; in the others as many as the owner and group need (§ FUIDs and Domains) (unobserved) |
| Name | All | NUL-terminated. `TX_MKXATTR` has the empty name, one NUL |
| Link target | `TX_SYMLINK` | NUL-terminated |

- OpenZFS's writer of the `_ACL` types puts 0 in `lr_acl_bytes` and no ACL entries in the record,
  also when `lr_aclcnt` is above 0. A replayer that finds fewer bytes than the count of entries
  needs MUST NOT read entries from the bytes that follow; it creates the object with the ACL its
  mode implies.
- For plain `TX_MKDIR`, OpenZFS's replay takes the name from the start of `lr_data`, also when
  domain strings stand before it. Only records with FUIDs have them, and a Linux writer produces
  none.
- `TX_SYMLINK` leaves `lr_rdev` at 0.

Source: OpenZFS `include/sys/zil.h`, `module/zfs/zfs_log.c`, `module/zfs/zfs_replay.c`.

### Attribute Extension

The optional attributes of the `_ATTR` create types and of `TX_SETATTR`. 72 bytes (0x48):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 4 | `lr_attr_masksize` | Number of 32-bit words in the bitmap: 3 |
| 0x04 | 12 | `lr_attr_bitmap` | Which attributes the record sets: three 32-bit words |
| 0x10 | 8 | `lr_attr_attrs` | Values of the attributes that are flags |
| 0x18 | 16 | `lr_attr_crtime` | Creation time: seconds, then nanoseconds. Not 0: (unobserved) |
| 0x28 | 32 | `lr_attr_scanstamp` | The anti-virus scan stamp (unobserved), or in its first 8 bytes the project id |

The first bitmap word and `lr_attr_attrs` number the attributes alike. The other two bitmap words
are zero.

| Bit | Name | Value is in |
|---|---|---|
| 0 | `XAT0_CREATETIME` | `lr_attr_crtime` |
| 1 | `XAT0_ARCHIVE` | `lr_attr_attrs` |
| 2 | `XAT0_SYSTEM` | `lr_attr_attrs` |
| 3 | `XAT0_READONLY` | `lr_attr_attrs` |
| 4 | `XAT0_HIDDEN` | `lr_attr_attrs` |
| 5 | `XAT0_NOUNLINK` | `lr_attr_attrs` |
| 6 | `XAT0_IMMUTABLE` | `lr_attr_attrs` |
| 7 | `XAT0_APPENDONLY` | `lr_attr_attrs` |
| 8 | `XAT0_NODUMP` | `lr_attr_attrs` |
| 9 | `XAT0_OPAQUE` | `lr_attr_attrs`, with the exception below |
| 10 | `XAT0_AV_QUARANTINED` | `lr_attr_attrs` |
| 11 | `XAT0_AV_MODIFIED` | `lr_attr_attrs` |
| 12 | `XAT0_AV_SCANSTAMP` | `lr_attr_scanstamp`, all 32 bytes |
| 13 | `XAT0_REPARSE` | `lr_attr_attrs` |
| 14 | `XAT0_GEN` | Not logged |
| 15 | `XAT0_OFFLINE` | `lr_attr_attrs` |
| 16 | `XAT0_SPARSE` | `lr_attr_attrs` |
| 17 | `XAT0_PROJINHERIT` | `lr_attr_attrs` |
| 18 | `XAT0_PROJID` | `lr_attr_scanstamp`, one 64-bit word |

Observed records set the bits 6, 8 and 18. Every other bit: (unobserved).

- A bitmap bit that is clear leaves the attribute as it is, whatever `lr_attr_attrs` holds. A bit
  that is set there and clear in `lr_attr_attrs` clears the attribute (unobserved).
- The bitmap can be all zero. Such a record sets no optional attribute, and a decoder MUST NOT take
  it for damage.
- `XAT0_AV_SCANSTAMP` and `XAT0_PROJID` are never set together.
- OpenZFS's writer records a set opaque attribute as bit 7 of `lr_attr_attrs` in place of bit 9,
  while its replay reads bit 9, so a replayed record clears the attribute. A writer uses bit 9.
- A replayer refuses a record whose `lr_attr_masksize` is not 3: OpenZFS writes no other value, and
  the offsets of the later fields depend on it.

What each attribute means is in [zpl.md](zpl.md).

Source: OpenZFS `include/sys/zil.h`, `include/sys/xvattr.h`, `module/zfs/zfs_log.c`,
`module/zfs/zfs_replay.c`.

### FUIDs and Domains

An owner, a group or an ACL subject that has no numeric id on the writing system is logged as a
FUID (unobserved):

| Bits | Field | Meaning |
|---|---|---|
| 63:32 | | Domain index: 1 for the first domain string of this record, and so on. 0 means no domain |
| 31:0 | | Relative identifier in the domain |

- The index refers to the record's own domain strings, not to the dataset's domain table
  ([zpl.md](zpl.md)). Replay adds the domain to the table if needed and stores the FUID with the
  table's index.
- In a record without `lr_domcnt` the number of domain strings is the number of different non-zero
  domain indexes among `lr_uid` and `lr_gid`: 0, 1 or 2.
- The FUID array of a record with an ACL has one FUID for each ACL entry whose subject needs one, in
  the order of the entries.
- A Linux writer has numeric ids only. It writes no FUID, no FUID array and no domain string. A
  reader that does not support FUIDs refuses to replay a record with a value above 0xFFFFFFFF in
  `lr_uid` or `lr_gid`, or with a `lr_fuidcnt` or `lr_domcnt` that is not 0.

Source: OpenZFS `include/sys/zfs_fuid.h`, `module/zfs/zfs_fuid.c`, `module/zfs/zfs_log.c`,
`module/zfs/zfs_replay.c`.

### ACL Data

An ACL entry in a record is not in the form the file system stores ([zpl.md](zpl.md)). It is 12
bytes (0x0C), native (unobserved):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 4 | `a_who` | Numeric id of the user or group the entry is for |
| 0x04 | 4 | `a_access_mask` | Permissions |
| 0x08 | 2 | `a_flags` | Inheritance flags and the kind of subject |
| 0x0A | 2 | `a_type` | Entry type |

An entry of type 5, 6, 7 or 8 (the object types) whose subject is a user or a named group is 44
bytes (0x2C): the 12 bytes, then a 16-byte object type and a 16-byte inherited object type. The
values of the mask, the flags and the type are those of the stored form. Entries follow each other
without padding.

`lr_acl_flags` holds the flags of the whole ACL: 1 automatic inheritance, 2 protected, 4 defaulted.

An ACL has at most 1,024 entries.

Source: OpenZFS `include/os/linux/spl/sys/acl.h`, `include/sys/zfs_acl.h`,
`module/zfs/zfs_byteswap.c`, `module/zfs/zfs_log.c`, `module/os/linux/zfs/zfs_acl.c`.

### Remove, Link and Rename Records

`TX_REMOVE` and `TX_RMDIR`:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 32 | | Common header |
| 0x20 | 8 | `lr_doid` | Object of the directory that holds the name |
| 0x28 | | `lr_data` | The name |

`TX_LINK`:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 32 | | Common header |
| 0x20 | 8 | `lr_doid` | Object of the directory that gets the name |
| 0x28 | 8 | `lr_link_obj` | Object of the file the name is for |
| 0x30 | | `lr_data` | The new name |

`TX_RENAME` and `TX_RENAME_EXCHANGE` (unobserved):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 32 | | Common header |
| 0x20 | 8 | `lr_sdoid` | Object of the source directory |
| 0x28 | 8 | `lr_tdoid` | Object of the target directory |
| 0x30 | | `lr_data` | The source name, then the target name, each with its NUL |

`TX_RENAME_WHITEOUT`:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 48 | | As `TX_RENAME`, without `lr_data` |
| 0x30 | 8 | `lr_wfoid` | Object of the whiteout, and its dnode slots |
| 0x38 | 8 | `lr_wmode` | Its mode |
| 0x40 | 8 | `lr_wuid` | Its owner |
| 0x48 | 8 | `lr_wgid` | Its group |
| 0x50 | 8 | `lr_wgen` | Its generation number |
| 0x58 | 16 | `lr_wcrtime` | Its creation time: seconds, then nanoseconds |
| 0x68 | 8 | `lr_wrdev` | Its device number |
| 0x70 | | `lr_data` | The source name, then the target name, each with its NUL |

The removed, renamed or replaced object is not named in any of these: replay finds it by the name.

Source: OpenZFS `include/sys/zil.h`, `module/zfs/zfs_log.c`, `module/zfs/zfs_replay.c`.

### Write Records

`TX_WRITE` and `TX_WRITE2` share a fixed part of 192 bytes (0xC0):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 32 | | Common header |
| 0x20 | 8 | `lr_foid` | Object of the file |
| 0x28 | 8 | `lr_offset` | Offset of the write in the file, in bytes |
| 0x30 | 8 | `lr_length` | Length of the write in bytes, above 0 |
| 0x38 | 8 | `lr_flags` | Flags, below |
| 0x40 | 128 | `lr_blkptr` | Block pointer of the data, or zero |
| 0xC0 | | `lr_data` | The data, or nothing |

| Bits | Field | Meaning |
|---|---|---|
| 63 | `LR_WRITE_MORE` | The write continues in the next record |
| 62 | `LR_WRITE_CONT` | The record continues the write of the record before it |
| 61:0 | | Zero. Older writers left other values here; a reader ignores them |

The form of a write is told by the type and the length of the record:

| Form | Type | `lrc_reclen` | Content |
|---|---|---|---|
| Inline | 9 | Above 0xC0 | `lr_data` holds the `lr_length` bytes written, padded with zeros to a multiple of 8. `lr_blkptr` is zero |
| Indirect | 9 | Exactly 0xC0 | `lr_blkptr` points at the file's data block that holds the written range, as it was after the write |
| Extent only | 20 | Exactly 0xC0 | Neither data nor pointer. An earlier indirect record's block already holds this write's data, since both changed the same block in one txg. This record gives the new end of the file (unobserved) |

- The flags are used only in inline records. Writers set no flag in the other forms.
- An indirect write lies within one block of the file: a write over several blocks gives one record
  each. The block's logical size is the file's block size, and the block's place in the file is
  `lr_offset` rounded down to a multiple of it.
- The pointer of an indirect record is an ordinary data block pointer, with the compression,
  checksum and copies of the dataset. Its birth is the record's `lrc_txg`, or a later txg when that
  one was already syncing as the block was written for the log. The pointer can be a hole when the
  data is all zeros, and then has the block's LSIZE set
  ([block-pointers.md](block-pointers.md) § Holes), and it can be embedded (unobserved).
- A record does not show whether its inline data was copied at the time of the write or read from
  the file when the log was written.

**Split writes.** An inline write that does not fit in the rest of a block can be divided into
pieces, each a whole `TX_WRITE` record of the inline form. All pieces but the last have
`LR_WRITE_MORE`, all but the first have `LR_WRITE_CONT`. Pieces have consecutive `lrc_seq` values,
the same `lrc_txg` and `lr_foid`, and contiguous ranges. They are one write: a log that ends within
them holds none of it.

Source: OpenZFS `include/sys/zil.h`, `module/zfs/zil.c`, `module/zfs/zfs_log.c`,
`module/zfs/zfs_vnops.c`.

### Truncate Record

`TX_TRUNCATE`, 56 bytes (0x38):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 32 | | Common header |
| 0x20 | 8 | `lr_foid` | Object of the file |
| 0x28 | 8 | `lr_offset` | Start of the freed range, in bytes |
| 0x30 | 8 | `lr_length` | Length of the range in bytes; 0 means to the end of the file, which then ends at `lr_offset` |

Source: OpenZFS `include/sys/zil.h`, `module/zfs/zfs_log.c`, `module/os/linux/zfs/zfs_znode_os.c`.

### Set-Attributes Record

`TX_SETATTR`, with a fixed part of 112 bytes (0x70):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 32 | | Common header |
| 0x20 | 8 | `lr_foid` | Object of the file |
| 0x28 | 8 | `lr_mask` | Which of the fields below the record sets |
| 0x30 | 8 | `lr_mode` | Mode |
| 0x38 | 8 | `lr_uid` | Owner: a numeric id, or a FUID |
| 0x40 | 8 | `lr_gid` | Group, in the same form |
| 0x48 | 8 | `lr_size` | Size of the file |
| 0x50 | 16 | `lr_atime` | Access time: seconds, then nanoseconds |
| 0x60 | 16 | `lr_mtime` | Modification time: seconds, then nanoseconds |
| 0x70 | | `lr_data` | The attribute extension if the mask has its bit, then the domain strings if the owner or the group is a FUID |

**The numbering of `lr_mask` depends on the operating system that wrote the log:**

| Meaning | Written on Linux | Written on FreeBSD and illumos (unobserved) |
|---|---|---|
| Mode | 0x1 | 0x2 |
| Owner | 0x2 | 0x4 |
| Group | 0x4 | 0x8 |
| Size | 0x8 | 0x80 |
| Access time | 0x10 (unobserved) | 0x100 |
| Modification time | 0x20 | 0x200 |
| Change time | 0x40 | 0x400 |
| Attribute extension present | 0x80000000 | 0x10000 |
| The change came through an open file. Carries no value | 0x2000 | not used |

- OpenZFS applies the numbering of the system that replays, without a check. Nothing in the log
  tells which system wrote it. Not established: a way to tell the two apart in every case. A mask of
  0x2 alone is an owner on Linux and a mode on FreeBSD.
- A writer uses the Linux numbering. A reader MUST take the Linux numbering and refuse to replay a
  mask with a bit outside the Linux column.
- A field whose mask bit is clear is not set by the record, and its content has no meaning.
- The change time is not in the record: replay sets the time of the replay.
- A change of size through this record is how OpenZFS logs a file's truncation by size;
  `TX_TRUNCATE` is for the release of a range and for an open that truncates.

Source: OpenZFS `include/sys/zil.h`, `include/os/linux/spl/sys/vnode.h`,
`include/os/freebsd/spl/sys/vnode.h`, `module/zfs/zfs_log.c`, `module/zfs/zfs_replay.c`,
`module/os/linux/zfs/zfs_vnops_os.c`; for the Linux values, `include/linux/fs.h` of the Linux
kernel.

### Set-ACL Records

`TX_ACL`, with a fixed part of 80 bytes (0x50) (unobserved):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 32 | | Common header |
| 0x20 | 8 | `lr_foid` | Object of the file |
| 0x28 | 8 | `lr_aclcnt` | Number of ACL entries |
| 0x30 | 8 | `lr_domcnt` | Number of domain strings |
| 0x38 | 8 | `lr_fuidcnt` | Number of FUIDs in the FUID array |
| 0x40 | 8 | `lr_acl_bytes` | Bytes of ACL entries, without padding |
| 0x48 | 8 | `lr_acl_flags` | ACL flags |
| 0x50 | | `lr_data` | The entries padded to a multiple of 8, the FUID array, the domain strings |

`TX_ACL_V0`, with a fixed part of 48 bytes (0x30), is written in file systems of version below 3
(unobserved):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 32 | | Common header |
| 0x20 | 8 | `lr_foid` | Object of the file |
| 0x28 | 8 | `lr_aclcnt` | Number of ACL entries |
| 0x30 | | `lr_data` | The entries, 12 bytes each |

Both replace the whole ACL. The POSIX ACLs of Linux are extended attributes and are logged as such.

Source: OpenZFS `include/sys/zil.h`, `module/zfs/zfs_log.c`, `module/zfs/zfs_replay.c`,
`module/os/linux/zfs/zpl_xattr.c`.

### Extended-Attribute Record

`TX_SETSAXATTR`, with a fixed part of 48 bytes (0x30), sets one extended attribute in the packed
list a file keeps as a system attribute ([zpl.md](zpl.md)):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 32 | | Common header |
| 0x20 | 8 | `lr_foid` | Object of the file |
| 0x28 | 8 | `lr_size` | Size of the value in bytes; 0 removes the attribute |
| 0x30 | | `lr_data` | The name with its NUL, then the value |

An attribute set to an empty value is logged like a removal. The record is allowed only while the
`zilsaxattr` feature is active for the dataset (§ The zilsaxattr Feature). Attributes kept in an
attribute directory are files, and use the records of files.

Source: OpenZFS `include/sys/zil.h`, `module/zfs/zfs_log.c`, `module/zfs/zfs_sa.c`,
`module/zfs/zfs_replay.c`.

### Clone-Range Record

`TX_CLONE_RANGE` belongs to block cloning, which is out of scope. Its fixed part is 72 bytes (0x48):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 32 | | Common header |
| 0x20 | 8 | `lr_foid` | Object of the file that gets the blocks |
| 0x28 | 8 | `lr_offset` | Start of the range in bytes, a multiple of `lr_blksz` |
| 0x30 | 8 | `lr_length` | Length of the range in bytes, above 0. Not always a multiple of `lr_blksz`: the last block can be used in part |
| 0x38 | 8 | `lr_blksz` | Block size of the source file |
| 0x40 | 8 | `lr_nbps` | Number of block pointers: `lr_length` divided by `lr_blksz`, rounded up |
| 0x48 | 128 each | `lr_bps` | The block pointers of the cloned blocks |

- The record requires a claim to add a reference to each block. A reader without block cloning MUST
  NOT claim a log that holds the type. It refuses the read-write import.
- The pool's feature state does not warn of the record. OpenZFS can write it while `block_cloning`
  ([features.md](features.md)) is enabled and not yet active, because the feature becomes active
  with the commit of the first clone, and the log can be written before that. A reader that supports
  no cloning therefore looks for the type while it checks the logs (§ Checking before a Claim).

Source: OpenZFS `include/sys/zil.h`, `module/zfs/zil.c`, `module/zfs/zfs_log.c`,
`module/zfs/zfs_vnops.c`, `module/zfs/brt.c`.

### Records of a Volume

Volumes are out of scope. Their logs are not: a read-write import claims the logs of all datasets,
volumes too. A volume's log has the same header, chain and claim, and only the types `TX_WRITE`,
`TX_TRUNCATE` and `TX_CLONE_RANGE`, all with object number 1, the volume's data. `TX_TRUNCATE` there
frees a range and changes no size. A reader that does not support volumes claims a volume's log and
leaves it pending; the pool stays valid, and the log is replayed by the first implementation that
opens the volume.

Source: OpenZFS `module/zfs/zvol.c`, `module/zfs/zil.c`.

---

## The zilsaxattr Feature

`zilsaxattr` (`org.openzfs:zilsaxattr`) is read-only compatible and recorded per dataset
([features.md](features.md) § Features Recorded per Dataset). It is active for a dataset while the
dataset's log may hold `TX_SETSAXATTR` records.

- A writer that has the feature enabled in the pool activates it for a file system in the txg that
  creates a log chain. Where a chain already exists without it, a writer activates it, and waits for
  that txg to commit, before it writes another record to the log. The feature MUST be active in a
  committed txg before a `TX_SETSAXATTR` record is on disk.
- The feature is not used for volumes.
- It is deactivated for the dataset when the chain is destroyed entirely, and not when the first
  block is kept (§ Destroying a Log).
- A reader without the feature may import the pool read-only, since it then does not touch the log.
  It refuses a read-write import while the feature is active.
- Where the pool does not have the feature enabled, a change of an extended attribute kept as a
  system attribute has no record. A writer that must report such a change durable waits for the
  commit of its txg.

Source: OpenZFS `module/zcommon/zfeature_common.c`, `module/zfs/zil.c`, `module/zfs/zfs_sa.c`.

---

## Claim

A read-write import claims the log of every head dataset of the pool, in one txg, before it
allocates any space. Claiming needs neither a mount nor an encryption key.

### Checking before a Claim

Before it changes anything, an import walks each log as a claim would (§ Walking the Chain), without
claiming. It establishes:

- that each log's blocks can be claimed (the space is free in the state being imported);
- that no device the logs need is missing. OpenZFS refuses an import with a missing log device
  unless it is told to drop the logs;
- that the importer supports what it has to claim: the byte order, and no `TX_CLONE_RANGE` record if
  it does not support block cloning.

A checksum failure, or space that is not free, ends the log and is no reason to refuse.

Source: OpenZFS `module/zfs/spa.c`, `module/zfs/zil.c`.

### The Claim of One Log

The **claim txg** is the first txg of the import: the last committed txg plus 1. All logs are
claimed in it, and nothing else allocates before they are. Snapshots, and datasets marked
inconsistent ([dsl.md](dsl.md)), are not claimed.

For each head dataset:

1. If `zh_log` is a hole, there is nothing to do.
2. If `zh_claim_txg` is not 0, the log was claimed by an earlier import whose claim was committed,
   and its blocks are allocated in the space maps. There is nothing to do, and the header stays as
   it is.
3. Otherwise walk the chain. At each block:
   - if the pointer's birth is below the claim txg, the block is already allocated in the committed
     state: do nothing;
   - if the same DVA was met before in this walk, do nothing;
   - otherwise allocate exactly the block's space in the claim txg. If any of it is not free, the
     log ends before this block.
4. At each `TX_WRITE` record whose pointer has a birth at or above the claim txg:
   - read the data block and verify its checksum. If that fails, the log ends before this record. A
     hole or an embedded pointer needs no read;
   - allocate the block's space by the rule of step 3. All DVAs of the pointer are claimed, or none;
     of a gang block, the header and each constituent ([block-pointers.md](block-pointers.md)).
5. At each `TX_CLONE_RANGE` record, with block cloning supported: if a pointer that is neither a
   hole nor embedded has a physical birth at or above the claim txg, the log ends before this
   record. Otherwise add one reference to each such block.
6. Write the header in the claim txg:

| Field | Value |
|---|---|
| `zh_claim_txg` | The claim txg |
| `zh_claim_blk_seq` | The sequence number of the last block reached in step 3, which includes an allocated block that could not be read |
| `zh_claim_lr_seq` | The sequence number of the last record accepted; 0 when there is none |
| `zh_flags` | `ZIL_CLAIM_LR_SEQ_VALID` always; `ZIL_REPLAY_NEEDED` if at least one record was accepted or more than one block was reached |

- The header change dirties the object set, so the claim txg commits it together with the
  allocations ([transaction-groups.md](transaction-groups.md)).
- The two limits protect against a log that grows later. If a device returns that was missing during
  the claim, blocks behind the claimed part can become readable. They were never allocated and MUST
  NOT be replayed or freed.
- Claimed blocks can have a birth above the claim txg, since the crashed system ran ahead of its
  last commit. Three txgs can be in progress at once, but a pool whose commits had stopped can hold
  births far above that, and an import sets no limit. After the claim, the import lets txgs commit
  up to the highest birth among the claimed blocks before it goes on. Otherwise a block pointer
  would be from the future of the pool, and a checker refuses such a pointer.

Source: OpenZFS `module/zfs/zil.c`, `module/zfs/spa.c`, `module/zfs/spa_misc.c`, `module/zfs/zio.c`,
`module/zfs/metaslab.c`.

### Dropping a Log at Import

A log is dropped, not claimed, in two cases: the importer was told to go on without the logs, or the
active uberblock is a checkpoint (`ub_checkpoint_txg` is not 0) and the log is unclaimed. In the
second case the log's blocks may have been reused since the checkpoint.

- The whole header is set to zero, in the claim txg.
- Blocks with a birth at or below the last committed txg (for a checkpoint, the checkpoint's txg)
  are allocated in the committed state, so they are freed. Later blocks were never allocated there,
  and are left alone.
- The freeing walk reaches only the blocks it can read. OpenZFS frees the first block alone when it
  was told to drop the logs, and the whole readable chain for a checkpoint. Blocks that were
  allocated in the committed state and are not freed stay allocated with nothing that refers to
  them: lost space, and no danger to other data.

Source: OpenZFS `module/zfs/zil.c`, `module/zfs/spa_misc.c`.

---

## Replay

### When

A file system's log is replayed when the file system is mounted in a pool imported read-write,
before any other change to the dataset, and after the unlinked set is processed ([zpl.md](zpl.md)).
A read-only mount in a writable pool replays too; only then does it show what was reported durable.
Until a pending log is replayed:

- no record may be written to the log, and the dataset MUST NOT be changed in any other way;
- a snapshot of the dataset can be taken, but lacks the changes the log holds (§ Snapshots, Clones
  and Rollback);
- the log's blocks stay allocated. The pool can be exported and imported again any number of times.

What the header asks for:

| Header | Action |
|---|---|
| `zh_log` a hole | None |
| `ZIL_REPLAY_NEEDED` clear | Destroy the log and keep its first block (§ Destroying a Log) |
| `ZIL_REPLAY_NEEDED` set | Replay, then destroy the log entirely |

Source: OpenZFS `module/zfs/zil.c`, `module/os/linux/zfs/zfs_vfsops.c`.

### Order and Progress

1. Wait until the changes of the mount so far (the processed unlinked set) are committed: the
   objects they free must be free when a record creates them again.
2. Walk the chain within the claimed limits. Apply the records one at a time, in the order of the
   chain.
3. Skip a record if its `lrc_seq` is at or below `zh_replay_seq` (replayed before an interruption),
   or its `lrc_txg` is below `zh_claim_txg` (committed before the crash).
4. Fail a record whose type, without `TX_CI`, is 0 or above 24.
5. Skip a record of an out-of-order type whose object does not exist.
6. Apply the record as § Replaying Each Type says, in an ordinary transaction. In the txg of that
   transaction, and atomically with it, set `zh_replay_seq` to the record's `lrc_seq`. If one
   record's change spans several txgs, set it with the last of them.
7. At the end, destroy the log (§ Destroying a Log) and wait for that txg to commit before the
   dataset is opened for other changes.

`zh_replay_seq` is what makes replay restartable. Many records are not idempotent: a create applied
twice fails. After a crash during replay, the next import finds the log claimed, leaves it, and the
next mount goes on after the last record whose change was committed.

A replayed operation writes no record. It is done without the permission checks, quota checks and
read-only checks an application's operation has, since all of them passed when the operation first
ran.

Source: OpenZFS `module/zfs/zil.c`, `module/zfs/zfs_replay.c`, `module/os/linux/zfs/zfs_vfsops.c`.

### Split Writes

Replay gathers the pieces of a split write and applies it only when the last piece has arrived:

- A record with `LR_WRITE_CONT` that does not continue the pending write (by the rules of § Write
  Records) is dropped, and so is the pending write. This is no error.
- Any record without `LR_WRITE_CONT` ends a pending write, which is dropped.
- A log that ends with a write pending drops it. It was never reported durable.
- A record with `LR_WRITE_CONT`, none pending, and a sequence number of exactly `zh_replay_seq` + 1
  starts a write of its own: an interrupted replay applied the pieces before it.
- OpenZFS applies a write that exceeds 32 MiB in parts that end at multiples of 16 MiB in the file,
  and records the last piece that lies wholly below such an end as the progress. A replayer can
  choose other limits. It MUST record as progress only pieces whose data is wholly applied, and a
  piece that is applied in part is applied again in full.

Source: OpenZFS `module/zfs/zil.c`.

### Replaying Each Type

| Type | Effect |
|---|---|
| Create types | Create the object with the number, dnode slots, generation, creation time, mode, owner, group and device number of the record, the optional attributes and the ACL if the record has them, and enter the name in the directory. The object number must be free. For a symbolic link, store the target. The number MUST be the recorded one, since later records refer to it |
| `TX_MKXATTR` | Create the attribute directory with the recorded number, and make it the attribute directory of the object `lr_doid` |
| `TX_REMOVE`, `TX_RMDIR` | Look the name up in the directory and remove it, with everything a removal does |
| `TX_LINK` | Enter the name for the object, and raise its link count |
| `TX_RENAME` | Rename. An existing target is replaced |
| `TX_RENAME_EXCHANGE` | Exchange the two entries. OpenZFS supports it on Linux alone |
| `TX_RENAME_WHITEOUT` | Rename, and create the recorded whiteout object under the source name. Linux alone |
| `TX_WRITE`, inline | Write `lr_length` bytes of `lr_data` at `lr_offset`. The file grows if the write ends past its end |
| `TX_WRITE`, indirect | Read the data block (a hole reads as zeros). If `lr_length` is below the block's logical size, write the whole block at `lr_offset` rounded down to a multiple of that size; if not, write `lr_length` bytes at `lr_offset`. Then, if the file ended before `lr_offset` + `lr_length`, that is its new size, and not the end of the block |
| `TX_WRITE2` | If the file ends before `lr_offset` + `lr_length`, set its size to that. Write no data |
| `TX_TRUNCATE` | With `lr_length` 0: set the size to `lr_offset` and free what is beyond. Otherwise free the range; if it ends past the end of the file, the size becomes the range's end. With an offset past the end of the file, set the size to `lr_offset` + `lr_length` |
| `TX_SETATTR` | Set each field the mask names, and the optional attributes; set the change time to now |
| `TX_ACL`, `TX_ACL_V0` | Replace the ACL |
| `TX_SETSAXATTR` | With `lr_size` 0: remove the name from the packed list. Otherwise set it. Set the change time to now |
| `TX_CLONE_RANGE` | If the file's block size is below `lr_blksz`, grow it to that; it must then be equal. Put the pointers in the file's range with one reference more for each block, raise the size to the range's end if it was below, and set the modification and change times to now |

- The whole block of an indirect write is written because a later `TX_WRITE2` may rely on the bytes
  of the block outside this record's range. The bytes past the recorded end MUST NOT become visible
  as file content: the size says where the file ends.
- Writes set the modification and change times to the time of the replay. OpenZFS logs no times with
  a write.
- `TX_CI` decides how the names of the record are looked up only where `casesensitivity` is 2:
  without regard to case when it is set, by exact case when it is clear. Where it is 1 they are
  always looked up without regard to case, with or without the bit, and where it is 0 by exact case
  ([zpl.md](zpl.md)). One rename is an exception where case is disregarded: when its two names
  differ in case only, the old one is found by exact case, so that the rename can change the case of
  a name. OpenZFS's file system on Linux never sets the bit.

Source: OpenZFS `module/zfs/zfs_replay.c`, `module/zfs/zfs_vnops.c`,
`module/os/linux/zfs/zfs_vnops_os.c`, `module/os/linux/zfs/zfs_znode_os.c`,
`module/os/linux/zfs/zfs_dir.c`, `module/os/linux/zfs/zpl_inode.c`.

### Errors in Replay

| Condition | Meaning | Action |
|---|---|---|
| The object of an out-of-order record does not exist | A later operation removed it | Skip the record, go on |
| A create finds its object number in use | A removal earlier in the log freed the number, and its txg is not committed | Wait for the commit, try again |
| Any other failure of a record | The same may apply | Wait for the commit, try once more |
| A record fails twice | The log or the dataset is damaged, or the record is not supported | Stop the replay and report it |
| A missing directory, or a name that is not there | The log does not fit the dataset: damage | As above |
| A log block within the claimed limits cannot be read | Damage | As above |

After it stops at an error, OpenZFS destroys the log and mounts the file system: the remaining
records are lost, with only a message. That is OpenZFS's choice and not a demand of the format. A
reader that leaves the log pending and refuses the mount keeps the records for another
implementation, and SHOULD do so when the cause is a record it does not support.

Source: OpenZFS `module/zfs/zil.c`, `module/zfs/zfs_replay.c`.

### Destroying a Log

**Entirely.** In one txg:

1. Walk the chain within the claimed limits. Free every log block. For each `TX_WRITE` record whose
   pointer is neither a hole nor embedded and has a birth at or above `zh_claim_txg`, free its
   block, once for each distinct DVA. Drop the reference the claim took for each pointer of a
   `TX_CLONE_RANGE` record that is not a hole or embedded.
2. Set the whole header to zero.
3. Deactivate `zilsaxattr` for the dataset, if it is active.

The data block of an indirect write is freed also after a successful replay, since replay wrote a
copy of the data to new space.

**Keeping the first block.** When the claim found no record, the one block of the chain is kept for
the next log. In one txg the header is set to zero, except that `zh_log` keeps the pointer with new
checksum words: new random words 0 and 1, the dataset in word 2, sequence number 1. The new random
words make sure that nothing the block held can be taken for a record. `zilsaxattr` keeps its state.

Destroying a dataset frees the blocks of its log in the same way ([dsl.md](dsl.md)).

Source: OpenZFS `module/zfs/zil.c`, `module/zfs/dsl_destroy.c`.

---

## Writing the Log

### What Each Operation Logs

An operation makes its record with its txg's number, in memory, when it changes the dataset. The
record reaches the disk only if durability is asked for before that txg commits.

| Operation | Records |
|---|---|
| Create a file, directory, or node | One create record of the matching type |
| Create a symbolic link | `TX_SYMLINK` |
| Create a file without a name | None |
| Give such a file a name | None. The link waits for the commit of its txg |
| Link, remove, rename | One record of the matching type |
| Write | `TX_WRITE`, one or more. If the write clears the set-user-id or set-group-id bit, a `TX_SETATTR` with the mode before it |
| Write through a memory mapping | `TX_WRITE` when the pages are written back. A file sync first writes back the file's dirty pages |
| Open with truncation; release a range | `TX_TRUNCATE` |
| Change size, mode, owner, group, times, or optional attributes | One `TX_SETATTR` |
| Set an ACL | `TX_ACL` or `TX_ACL_V0` |
| First extended attribute of a file, kept in a directory | `TX_MKXATTR`, then the records of files in that directory |
| Extended attribute kept as a system attribute | `TX_SETSAXATTR`, when `zilsaxattr` is enabled |
| Clone a range | `TX_CLONE_RANGE`, one or more |
| Read (access time) | None |

Nothing is logged for a file that has no name any more, or for the attribute directory and
attributes of such a file, since the file would be gone after a crash. Replay logs nothing.

Source: OpenZFS `module/zfs/zfs_log.c`, `module/zfs/zfs_vnops.c`, `module/zfs/zfs_sa.c`,
`module/os/linux/zfs/zfs_vnops_os.c`, `module/os/linux/zfs/zfs_dir.c`,
`module/os/linux/zfs/zpl_file.c`.

### What a File Sync Writes

A sync of one file puts on disk, for every txg that is not committed, oldest first:

1. Every record of the dataset that changes names: the create types, remove, link and rename types.
   They are needed whatever file is synced, since the file or a directory on its path may exist only
   through them, and since the removal of one name decides what a later create means.
2. Every record of the out-of-order types that concerns this file.

Records of the out-of-order types that concern other files may be left out. They stay in memory, and
a later sync of their file writes them, if their txg is still not committed by then. OpenZFS also
writes those of any file that is open for synchronous writes. A sync of the whole file system writes
every record.

The order the log MUST have:

- Records that change names are in the order of their operations.
- Records of one object are in the order of their operations, and after the record that creates it.
- When an object is renamed, its held-back records go before the rename. When the last link of a
  file is removed, its held-back records are discarded, since the object number may come to name
  another file.
- A record whose txg is committed need not be written. If it is written, replay skips it.

Source: OpenZFS `module/zfs/zil.c`, `module/zfs/zfs_log.c`.

### Choosing the Form of a Write

Any write can be logged inline. An indirect record saves writing the data twice, at the cost of one
more block write per data block. What OpenZFS does, by default and without separate log devices:

| Write | Form |
|---|---|
| 32,768 bytes or more | Indirect, one record for each file block. A write that is synced at once and covers less than half a block is inline |
| Smaller | Inline |
| A direct write, or a dataset with `logbias` set to `throughput` | Indirect |
| A write of a block whose data an indirect record of the same txg already has under way | `TX_WRITE2` |

For an indirect record a writer allocates and writes the file's data block before the commit, puts
the pointer in the record, and then uses that same block in the commit of the txg, as long as no
later change touched it. If the block is changed again in the same txg after its pointer went into a
record, that block MUST NOT be overwritten; the commit frees it and writes the new contents
elsewhere.

For an inline record whose data is read from the file when the log is written, the data may be newer
than the write. That is allowed, since the later write has its own record behind this one. If the
file is gone, or ends before the range, the record is left out. A piece of a split write cannot be
left out, since replay would drop the other pieces: its data is written as zeros, and the record of
the truncation or removal that follows takes them away.

Source: OpenZFS `module/zfs/zil.c`, `module/zfs/zfs_log.c`, `module/zfs/zfs_vnops.c`,
`module/zfs/dmu.c`.

### Writing the Blocks

**Starting a chain.** When `zh_log` is a hole, a writer allocates the first block in the open txg,
chooses the two random words, and sets sequence number 1. The pointer gets into the header with the
commit of that txg, and only then can the block be found. A writer MUST wait for that commit before
it relies on any block of the chain. Later syncs need no commit: this is why a kept first block is
worth having. A kept block is used as it is, with the pointer in the header.

**Each block:**

1. Fill the block with whole records, and number them.
2. Allocate the next block, in the open txg, and put its pointer in `zc_next_blk` with this block's
   checksum words and the sequence number one higher. The pointer is inside the block, so this comes
   before the block is written. If the allocation fails, the pointer is zero except for the checksum
   words.
3. Set `zc_pad`, `zc_nused` and `zec_magic`, zero the rest of the covered part, and compute the
   checksum (§ Chain Structure).
4. Write the block.

- The next block's contents on disk stay whatever they were until it is written. The commit of the
  txg in which it was allocated records the allocation in the space maps like any other.
- A log block is written once. OpenZFS never writes more records to a block it has written.
- A writer keeps, for each block of the chain, the txg in which it was allocated and the highest
  `lrc_txg` of its records. Blocks are freed by these (§ The Log and the Commit).

Source: OpenZFS `module/zfs/zil.c`, `module/zfs/zio.c`.

### Durability

A writer may report a change durable when all of these hold:

1. The header in the last committed txg points at a chain that leads to the block with the change's
   record.
2. Every earlier block of the chain that is not freed yet is written and stable.
3. Every data block that an indirect record in those blocks points at is written and stable.
4. The block with the record is written and stable.
5. The same holds for each record the change depends on (§ What a File Sync Writes).

**Stable** means that the write completed, and that a cache flush of the device was issued after the
completion and completed too. One flush per device after the last of the writes serves them all, so
the sequence for one sync is: write data blocks and log block, wait for all, flush every device
written to, wait for the flushes, report. The data blocks and the log block can be written at the
same time: a log block whose data blocks did not get to the disk fails the claim's read and ends the
log there (§ The Claim of One Log).

Alternatively the change is durable when its txg is committed.

**Failures.** If a log block or a data block cannot be allocated, written or flushed, the log is
broken at that block, and nothing behind it can be found after a crash. The writer then waits for
the commit of every txg with a record it has not made stable, and reports durability by that. It may
report no later record durable through this chain. After the commit has freed the chain's blocks, it
starts a new chain.

A dataset with `sync` set to `disabled` has no log written, and its syncs report success without
durability; with `always`, each operation is followed by a sync of all records ([dsl.md](dsl.md)).

Source: OpenZFS `module/zfs/zil.c`, `module/zfs/zfs_vnops.c`.

---

## The Log and the Commit

When a txg commits, the records of its operations are no longer needed. In the first pass of the
commit ([transaction-groups.md](transaction-groups.md)), for each dataset with a log:

1. During a replay, set `zh_replay_seq` to the highest record whose change is in this txg.
2. From the start of the chain, free each block of which all of this is true, and stop at the first
   of which it is not: the block is written and flushed, or will never be; the txg in which it was
   allocated is at or below the committing one; and the highest `lrc_txg` of its records is too.
3. Set `zh_log` to the pointer of the first block left. If none is left, set it to zero.

- Normally the last block of the chain, allocated and not written, is left, so the header points at
  it.
- The header is written with the object set in the same commit, so the freed blocks and the header
  that no longer names them become current together.
- Blocks are freed like any other block, and are not reused before the commit that frees them is
  complete ([space-maps.md](space-maps.md)).
- A commit waits for the log blocks whose next pointer was allocated in its txg to be written, so
  that the chain's allocations and links agree.
- When a dataset is unmounted or a pool exported, a writer commits every txg with a record. One
  unwritten block is then left, and the header is in the state "unclaimed" with a log that holds
  nothing. The next import claims it with no record, and the next mount keeps the block.

Source: OpenZFS `module/zfs/zil.c`, `module/zfs/dmu_objset.c`.

---

## Read-Only Import

A read-only import neither claims nor replays ([features.md](features.md) § The Import Decision).
Its datasets show the state of the last commit, without the changes only the log holds.

- A reader SHOULD report, for a dataset whose header has `ZIL_REPLAY_NEEDED`, or whose unclaimed
  chain holds a valid record, that changes are missing from what it shows.
- Blocks a log refers to are not reserved during such an import, and the importer writes nothing, so
  a later read-write import finds the log as it was.
- The features a log needs are all read-only compatible, so they never forbid a read-only import.

Source: OpenZFS `module/zfs/spa.c`, `module/os/linux/zfs/zfs_vfsops.c`,
`module/zcommon/zfeature_common.c`.

---

## Snapshots, Clones and Rollback

- A snapshot has no log. It takes over the object-set block of its dataset as the commit left it, so
  its log header can name a chain. That chain is the head's and was freed or will be freed by the
  head. A reader MUST ignore the header of a snapshot; a checker MUST NOT follow it or count its
  blocks.
- In a pool of version below 27 a snapshot requires an empty header in the dataset, and OpenZFS
  refuses one while a log is pending.
- A dataset created as a clone of a snapshot, and a dataset rolled back to one, get the snapshot's
  object-set block for their own. A writer MUST set its log header to zero in the same txg, in a new
  object-set block: the head would otherwise claim and free blocks of a log that is gone.
- A snapshot holds the changes of its txg. Changes that are only in the log are not in it. A writer
  that wants them in a snapshot replays a pending log first.

Source: OpenZFS `module/zfs/dsl_dataset.c`, `module/zfs/zil.c`.

---

## Scrub and Traversal

A walk over all blocks of a pool ([scan.md](scan.md)) includes, for a head dataset with a claimed
log, the blocks of the chain within the claimed limits, and the blocks of its `TX_WRITE` records
with a birth at or above `zh_claim_txg`. It does not follow an unclaimed log. A block that only an
unclaimed log refers to can be unwritten, so its checksum failure is no error.

For a check of the space maps, the first block of an unclaimed log is allocated if its birth is at
or below the last committed txg.

Source: OpenZFS `module/zfs/dsl_scan.c`, `module/zfs/dmu_traverse.c`, `cmd/zdb/zdb_il.c`.

---

## Encryption

Encryption is out of scope. What it changes in a log, so that a reader recognises it:

- The pointers of log blocks have the encryption bit, and carry a salt and an initialisation vector
  ([block-pointers.md](block-pointers.md)).
- Only words 0 and 1 of the chain structure's `zec_cksum` (0x98 and 0xA0) hold the checksum, reduced
  to 128 bits ([checksums.md](checksums.md)). Words 2 and 3 (0xA8 and 0xB0) hold the
  message authentication code.
- The chain structure and the common header of each record are in clear. So are `lr_blkptr` of
  `TX_WRITE` (0x40 to 0xBF), and `lr_nbps` and the pointers of `TX_CLONE_RANGE` (from 0x40). All
  other bytes of the records are encrypted.
- The clear parts are what a claim needs. A log of an encrypted dataset can be walked, claimed and
  destroyed without the key. Replay needs the key.

Source: OpenZFS `include/sys/zil.h`, `module/os/linux/zfs/zio_crypt.c`, `module/zfs/zio_checksum.c`,
`module/zfs/zio.c`.

---

## Separate Log Devices

A pool can have top-level vdevs for log blocks only, marked by `is_log` in the configuration
([labels.md](labels.md)). They are out of scope. Nothing in the log differs: a block pointer names
the vdev as for any block. A reader that does not support them recognises them in the configuration
and refuses the pool before it reads a log.

In a pool without them, log blocks are allocated from the same vdevs as all others. OpenZFS prefers
a metaslab it sets aside for the log on each vdev ([space-maps.md](space-maps.md)), and falls back
to any other. A reader MUST accept a log block at any valid address.

Source: OpenZFS `module/zfs/zio.c`, `module/zfs/spa.c`.

---

## Checks before Using a Log

The checksum of a log block shows that the block is what its writer wrote. It does not show that the
writer was sound, so a reader checks every value before it uses it. OpenZFS asserts some of these in
debug builds only, and trusts the rest.

For a block pointer, before the block is read: the checks of [block-pointers.md](block-pointers.md),
and type 9, level 0, checksum algorithm 5 or 9, compression off, equal sizes, a size that is a
multiple of 4,096 and at most 16 MiB, and a sequence number that is not 0.

For a record:

| Check | On failure |
|---|---|
| `lrc_reclen` is a multiple of 8, and within the block's used part | The log ends |
| The type without `TX_CI` is 1 to 24 | The record fails |
| `lrc_reclen` is at least the fixed part of the type; above it for a type with a name | The record fails |
| `lrc_txg` is not 0, and `lrc_seq` is above that of the record before | The record fails |
| Each name has its NUL within the record. A name is not empty (except in `TX_MKXATTR`), is not `.` or `..`, and has no `/` | The record fails |
| Counts and lengths (`lr_aclcnt`, `lr_acl_bytes`, `lr_fuidcnt`, `lr_domcnt`, `lr_attr_masksize`, `lr_nbps`) give parts that lie within the record, computed without overflow | The record fails |
| An object number is not 0 and is below 2 to the power 48. An object named as a directory is one, and an object written to is a regular file, or an attribute's file | The record fails |
| The object to create is free, with as many free slots after it as it needs in the same dnode block ([dmu.md](dmu.md)) | The record fails, after the second try |
| Dnode slots are 1 to 32 | The record fails |
| `lr_offset` + `lr_length` does not overflow and is at most the largest file size | The record fails |
| An inline write's `lr_length`, rounded up to 8, is at most `lrc_reclen` less 0xC0 | The record fails |
| An indirect write's block pointer passes the checks of [block-pointers.md](block-pointers.md), its logical size is a valid block size, and the written range lies within the block | The record fails |
| `lr_size` of `TX_SETSAXATTR` plus the name lies within the record; the value is at most 32,768 bytes, and the packed list at most 65,536 | The record fails |
| `lr_blksz` and `lr_length` are not 0, `lr_offset` is a multiple of `lr_blksz`, and `lr_nbps` is `lr_length` divided by `lr_blksz`, rounded up | The record fails |

- "The record fails" is § Errors in Replay. During a claim only the checks of the walk, and of the
  pointers in `TX_WRITE` and `TX_CLONE_RANGE` records, are needed; there a failure ends the log.
- A record that is well formed but that the reader does not support is not damage. A reader finds it
  before it changes anything, by a walk before the first record is replayed, and leaves the log
  pending.

Source: OpenZFS `module/zfs/zil.c`, `module/zfs/zfs_replay.c`, `module/zfs/zfs_vnops.c`,
`include/sys/dnode.h`, `include/sys/fs/zfs.h`.

---

## Summarized By

None
