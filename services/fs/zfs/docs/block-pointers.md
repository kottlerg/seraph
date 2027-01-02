# ZFS Block Pointers

The 128-byte block pointer: how it names, sizes, dates and protects a block, its hole, embedded and
gang forms, and the checks that come before it is followed.

---

## Layout

A block pointer is 128 bytes (`0x80`), sixteen 64-bit words in native byte order
([on-disk-format.md](on-disk-format.md)). Its words are read in the byte order of the block that
holds the pointer, which is given by the pointer to that block. Word `n` is at offset `8 * n`.

| Offset | Size | Field | Meaning |
|---|---|---|---|
| `0x00` | 16 | `blk_dva[0]` | First data virtual address (§ Data Virtual Addresses) |
| `0x10` | 16 | `blk_dva[1]` | Second DVA, zero when unused |
| `0x20` | 16 | `blk_dva[2]` | Third DVA, zero when unused; encryption parameters in an encrypted pointer |
| `0x30` | 8 | `blk_prop` | Sizes, algorithms, type, level and flags (§ Properties Word) |
| `0x38` | 8 | `blk_prop2` | Bit 63 is the rewrite flag (§ Birth Transaction Groups). Bits 62:0 are zero |
| `0x40` | 8 | `blk_pad` | Zero |
| `0x48` | 8 | `blk_birth_word[0]` | Physical birth, a txg; zero means "equal to the logical birth" |
| `0x50` | 8 | `blk_birth_word[1]` | Logical birth, a txg |
| `0x58` | 8 | `blk_fill` | Fill count (§ Fill Count) |
| `0x60` | 32 | `blk_cksum` | Four 64-bit checksum words of the stored block ([checksums.md](checksums.md)) |

The forms, told apart in this order:

1. Embedded: bit 39 of `blk_prop` is 1. The pointer holds the data itself (§ Embedded Pointers).
2. Hole: not embedded, and both words of `blk_dva[0]` are zero. The block reads as zeros (§ Holes).
3. Gang: not embedded, not a hole, and the gang bit of `blk_dva[0]` is 1. The DVA names a header
   that lists the pieces of the block (§ Gang Blocks).
4. Ordinary: anything else. Each DVA names one full copy of the stored block.

Independently of 3 and 4, the crypt bit says that the block belongs to an encrypted dataset
(§ Pointers of Encrypted Datasets).

A writer sets every bit that this document calls zero to zero. OpenZFS readers do not check them.

Source: OpenZFS `include/sys/spa.h`.

---

## Data Virtual Addresses

A DVA is 16 bytes: two 64-bit words.

First word:

| Bits | Field | Meaning |
|---|---|---|
| 63:56 | none | Zero |
| 55:32 | VDEV | The id of a top-level vdev: its index among the root vdev's children ([labels.md](labels.md)) |
| 31:24 | none | Zero. Other descriptions of the format call these eight bits GRID; nothing reads them |
| 23:0 | ASIZE | Allocated size in 512-byte units, without bias |

Second word:

| Bits | Field | Meaning |
|---|---|---|
| 63 | GANG | 1 when the DVA names a gang header |
| 62:0 | OFFSET | Offset within the top-level vdev in 512-byte units |

- The offset in bytes is `OFFSET << 9`, counted from the start of the vdev's allocatable space. On a
  single-disk vdev that space starts `0x400000` bytes (4 MiB) after the start of the device, behind
  the two front labels and the boot area ([labels.md](labels.md)), so the device byte is
  `(OFFSET << 9) + 0x400000`.
- The ASIZE of an ordinary block is the space taken from the vdev. It is at least PSIZE rounded up
  to what the vdev can allocate, and can be more (§ Allocation on a Single-Disk Vdev). In a gang DVA
  it also counts the children (§ Gang Blocks).
- A DVA with an ASIZE of 0 is not valid and names nothing. The DVAs in use come first and are
  contiguous.
- The DVAs of one pointer hold identical copies. Any one that passes the checksum is the block.
- All DVAs of a gang pointer have the gang bit set, and no DVA of any other pointer has it. A
  mixture is not valid. OpenZFS reads the property from the first DVA.

Source: OpenZFS `include/sys/spa.h`, `module/zfs/metaslab.c`, `module/zfs/zio.c`.

### Allocation on a Single-Disk Vdev

- `ashift` is the base-2 logarithm of the vdev's sector size in bytes, a key of the vdev's label
  configuration ([labels.md](labels.md)). Its range is 9 to 16 (512 bytes to 64 KiB).
- Every allocation starts on a multiple of `1 << ashift` and has a size that is a multiple of it.
  The smallest allocation is `1 << ashift`.
- A writer gives a block of PSIZE bytes an ASIZE of PSIZE rounded up to a multiple of `1 << ashift`.
  The one exception is a child of a gang block with several copies, where OpenZFS can leave the
  ASIZE of some DVAs larger (§ Children).
- When PSIZE is not a multiple of `1 << ashift`, the writer fills the rest of the last sector with
  zeros. Sectors after that one, under a larger ASIZE, are not written and hold anything. The
  checksum covers the PSIZE bytes only, and a reader MUST ignore what follows them.
- The allocated size is the ASIZE field. A reader or writer MUST NOT compute it from PSIZE: it would
  leak the rest of a larger allocation, and mirror and RAID-Z vdevs, whose geometry is out of scope,
  follow other rules.

Source: OpenZFS `module/zfs/vdev.c`, `include/sys/vdev.h`, `include/sys/vdev_impl.h`,
`module/zfs/zio.c`, `module/zfs/metaslab.c`.

---

## Properties Word

`blk_prop`, at offset `0x30`, of a pointer that is not embedded:

| Bits | Field | Meaning |
|---|---|---|
| 63 | Byte order | The byte order of the block's contents: 1 little-endian, 0 big-endian |
| 62 | Dedup | 1 when the block is in the deduplication table. Out of scope |
| 61 | Crypt | 1 when the block belongs to an encrypted dataset |
| 60:56 | Level | 0 for data; n for an indirect block n levels above the data ([dmu.md](dmu.md)) |
| 55:48 | Type | DMU object type of the object the block belongs to ([dmu.md](dmu.md) § Object Types) |
| 47:40 | Checksum | Checksum algorithm number ([checksums.md](checksums.md) § Algorithms) |
| 39 | Embedded | 0 |
| 38:32 | Compression | Compression algorithm number ([compression.md](compression.md) § Algorithms) |
| 31:16 | PSIZE | Stored size: 512-byte units, minus 1 |
| 15:0 | LSIZE | Logical size: 512-byte units, minus 1 |

- A size in bytes is `(field + 1) << 9`, so both sizes are multiples of 512 from 512 bytes to 32
  MiB. The format's limit is 16 MiB (16,777,216 bytes), a field value of 32,767. Blocks above 128
  KiB (131,072 bytes) need the feature `large_blocks` ([features.md](features.md)).
- LSIZE is the size of the block after decompression. PSIZE is the size of what the checksum covers:
  the block after compression and padding ([compression.md](compression.md) § Stored Size). It is
  the same value for every DVA. It is not the allocated size.
- PSIZE equals LSIZE when the compression is `off` (2), and is at most LSIZE otherwise. Equal sizes
  do not mean that the block is uncompressed ([compression.md](compression.md) § Stored Size).
- The byte-order bit describes the block the pointer names, never the pointer's own words. A writer
  sets it to its native order.
- The dedup bit does not change how a block is read. A writer without support for deduplication
  never sets it, and MUST NOT free a block whose pointer has it set, since the block may have other
  references.

Source: OpenZFS `include/sys/spa.h`, `include/sys/fs/zfs.h`, `module/zfs/zio.c`.

---

## Birth Transaction Groups

| Value | Read from | Meaning |
|---|---|---|
| Logical birth | Word 10 (`0x50`) | The transaction group in which the contents last changed, as the dataset sees it |
| Physical birth | Word 9 (`0x48`), or word 10 when word 9 is 0 | The transaction group in which the bytes at the DVAs were written |
| Allocation birth | The physical birth when the rewrite flag is 1, else the logical birth | The transaction group in which the dataset came to own this allocation (unobserved) |

- A writer stores word 9 as 0 whenever the two births are equal. It is always 0 in a pool without
  deduplication, block cloning, device removal and physical rewrite.
- The rewrite flag is bit 63 of word 7 (`0x38`) (unobserved).
- The logical birth decides what changed since a given transaction group. The allocation birth
  decides whether a block belongs to a snapshot or to the head dataset when it is freed
  ([dsl.md](dsl.md)). The physical birth keys anything that depends on the bytes at an address: the
  verifier of a gang header, caching, and scrub ranges.

How the two can differ:

| Cause | Logical birth | Physical birth | Rewrite flag |
|---|---|---|---|
| Ordinary write | The writing txg | Word 9 is 0 | 0 |
| Deduplicated or cloned block | The txg of the new reference | Lower: the txg of the first write | 0 |
| Block moved by device removal | Unchanged | Higher: the txg of the removal | 0 (unobserved) |
| Physical rewrite (feature `physical_rewrite`) | Unchanged | Higher: the txg of the rewrite | 1 (unobserved) |

- A physical rewrite writes a data block again with unchanged contents, to a new place and possibly
  with other compression, checksum or copies. Only level 0 pointers carry the flag. The indirect
  blocks above it are written in the ordinary way. A reader needs nothing to read such a block. A
  writer that frees blocks MUST use the allocation birth, which is why the feature is read-only
  compatible.
- When device removal moves a block that had been rewritten, OpenZFS stores the former physical
  birth as the logical birth and the transaction group of the removal as the physical birth, and
  clears the flag.
- A reader MUST NOT reject a pointer because a birth is above the transaction group of the
  uberblock. OpenZFS does not check it, since blocks that were written through the intent log can
  carry such values. Whether an intent-log block is accepted is decided by
  [intent-log.md](intent-log.md).

Source: OpenZFS `include/sys/spa.h`, `module/zfs/zio.c`, `module/zfs/dbuf.c`,
`module/zfs/spa_misc.c`, `module/zfs/dsl_dataset.c`.

---

## Fill Count

The fill count summarises what is below a pointer. A reader uses it to find the next allocated
object, the next data block or the next hole without reading the whole tree; a writer keeps it
exact.

| Pointer to | Fill count |
|---|---|
| A level 0 block of any type but dnode and object set | 1 |
| A level 0 block of dnodes | The number of allocated dnodes in it ([dmu.md](dmu.md)) |
| An indirect block | The sum of the fill counts of its pointers that are not holes |
| An object set block | The sum of the fill counts of the meta-dnode's own pointers: the number of allocated objects. The accounting objects held in the object set block itself are not counted |
| A hole | 0 |
| Embedded data | 1. It is implied, since the word holds payload |

- Two kinds of pointer do not belong to an object's tree and have the fill count 0: a pointer to an
  intent-log block ([intent-log.md](intent-log.md)) and a child pointer of a gang header. A reader
  MUST NOT expect 1 there.
- Pools of version 1 to 14 hold, in the pointer to an object set block, one more than the table
  says, for the meta object set and for every dataset. A reader accepts both values there.
- In an encrypted pointer only the low 32 bits hold the fill count; the high 32 bits hold part of
  the IV.
- Where a list of freed blocks holds block pointers, bit 0 of this word can have a meaning of its
  own ([dsl.md](dsl.md)). That use never reaches an object's tree.

Source: OpenZFS `include/sys/spa.h`, `module/zfs/dbuf.c`, `module/zfs/dmu_objset.c`,
`module/zfs/dnode.c`, `module/zfs/zio.c`, `include/sys/bpobj.h`. The value in older pools: observed.

---

## Holes

A hole stands for a block of zeros, or for a whole subtree of them, and owns no space. It is a
pointer that is not embedded and whose first DVA is entirely zero.

| Form | Contents |
|---|---|
| Hole without a birth | All 128 bytes are zero |
| Hole with a birth | LSIZE, type and level in `blk_prop`, and the logical birth; everything else is zero, the byte-order bit included |
| Hole in an intent-log record | LSIZE in `blk_prop`, everything else is zero. Only `lr_blkptr` of an indirect write has it, when the block's hole has no birth ([intent-log.md](intent-log.md) § Write Records) |

- A reader returns zeros for the whole range below the hole. The size comes from the dnode
  ([dmu.md](dmu.md) § The Dnode): the LSIZE field of an all-zero hole decodes as 512 bytes and means
  nothing.
- A logical birth of 0 in a hole means that the transaction group in which the hole came to be is
  not recorded.

When a writer stores which form. With the feature `hole_birth` ([features.md](features.md)) active,
a pointer that becomes a hole takes the second form, with the current transaction group as its
logical birth, if the pointer it replaces had a logical birth other than 0, which a former hole with
a birth has as well. This holds for a block overwritten with zeros and for one freed by truncation.
In every other case the hole is all zero: a range that was never written, and any hole while the
feature is not active.

How a hole comes to be:

1. A range is never written, or is freed.
2. A level 0 block whose contents are all zero is written while its compression is not `off`. The
   algorithm does not matter, and the number 4 (`empty`) asks for only this. With compression `off`
   OpenZFS writes the zeros as an ordinary block, and a reader MUST accept such a block.
3. Every pointer of an indirect block is a hole. The writer then clears the block to zeros, births
   included, and its own pointer becomes a hole by rule 2.

Source: OpenZFS `include/sys/spa.h`, `module/zfs/zio.c`, `module/zfs/dbuf.c`,
`module/zfs/dnode_sync.c`.

---

## Embedded Pointers

A block whose compressed form has at most 112 bytes can be stored in the pointer. Such a pointer has
no DVA, no checksum and no physical birth: the payload is protected by the checksum of the block
that holds the pointer.

Words 6 and 10 keep a fixed meaning. The other fourteen words are payload.

| Words | Offset | Payload bytes |
|---|---|---|
| 0 to 5 | `0x00` to `0x2f` | 0 to 47 |
| 6 | `0x30` | None: the properties word |
| 7 to 9 | `0x38` to `0x4f` | 48 to 71 |
| 10 | `0x50` | None: the logical birth |
| 11 to 15 | `0x58` to `0x7f` | 72 to 111 |

Within its word, payload byte `i` is the `i mod 8`-th least significant byte of the word's value,
for either byte order: the words are first read in the byte order of the block that holds the
pointer, and then taken apart from the low end. On a little-endian pool this is the order of the
bytes on disk. Unused payload bytes are zero.

The properties word of an embedded pointer:

| Bits | Field | Meaning |
|---|---|---|
| 63 | Byte order | The byte order of the decompressed contents, as in an ordinary pointer |
| 62 | Dedup | 0 |
| 61 | Crypt | 0 |
| 60:56 | Level | 0 |
| 55:48 | Type | DMU object type |
| 47:40 | Embedded type | What the payload is, from the table below |
| 39 | Embedded | 1 |
| 38:32 | Compression | Compression algorithm number of the payload |
| 31:25 | PSIZE | Payload size in bytes, minus 1 |
| 24:0 | LSIZE | Logical size in bytes, minus 1 |

These sizes are in bytes, not in 512-byte units. PSIZE is the exact length of the compressor's
output, with the prefix or header that [compression.md](compression.md) gives for the algorithm, and
without any padding.

| Embedded type | Name | Meaning |
|---|---|---|
| 0 | data | The payload is the contents of the block |
| 1 | reserved | Not used by any writer |
| 2 | redacted | The block was left out on purpose, so its contents are not in the pool (feature `redacted_datasets`). Out of scope: a reader returns an error for the range, never zeros (unobserved) |

Reading a pointer of embedded type 0:

1. Make the checks of § Checks Before Following a Pointer.
2. Collect PSIZE bytes of payload in the order above.
3. With compression `off` the payload is the contents, and PSIZE MUST equal LSIZE. Otherwise
   decompress it to exactly LSIZE bytes. A failure is damage that the checksum of the block holding
   the pointer did not show, and there is no other copy to try.
4. Swap the contents by the block's type when the byte-order bit differs from the reader's order.

A writer stores a block this way only when all of these hold:

- the feature `embedded_data` is active, which it is from the moment it is enabled
  ([features.md](features.md));
- the level is 0, and the type is neither dnode (10) nor object set (11);
- the dataset is not encrypted;
- the compressor's output, prefix included, has at most 112 bytes.

Embedding is never required. A writer that frees an embedded pointer frees nothing, and it counts an
embedded block as having neither allocated nor physical size ([dsl.md](dsl.md)).

Source: OpenZFS `include/sys/spa.h`, `module/zfs/blkptr.c`, `module/zfs/zio.c`, `module/zfs/dmu.c`.

---

## Pointers of Encrypted Datasets

Native encryption is out of scope. This section says how such a pointer is recognised and which of
its words have another use.

The crypt bit (bit 61 of `blk_prop`) is 1 in every pointer of an encrypted dataset that is neither
embedded nor a hole. What the block holds follows from its level and type; which types are encrypted
is a property of the type ([dmu.md](dmu.md) § Object Types):

| Level | Type | Contents of the block |
|---|---|---|
| 0 | Dnode (10) | Plain, except the bonus buffers that are encrypted, below |
| 0 | Intent log (9) | Plain, except parts of the records ([intent-log.md](intent-log.md) § Encryption) |
| 0 | Any other encrypted type | Ciphertext |
| 0 | Any other type | Plain, with a message authentication code (MAC) |
| Above 0 | Any | Plain, with a digest over the MACs of the pointers it holds |

| Word | Offset | Use in an encrypted level 0 pointer |
|---|---|---|
| 4 | `0x20` | The 8-byte salt, in place of the first word of `blk_dva[2]` |
| 5 | `0x28` | Bytes 0 to 7 of the 12-byte IV, in place of the second word of `blk_dva[2]` |
| 11 | `0x58` | Bits 63:32 hold bytes 8 to 11 of the IV; bits 31:0 hold the fill count |
| 12 and 13 | `0x60` | The checksum, shortened to two words ([checksums.md](checksums.md) § Blocks of Encrypted Datasets) |
| 14 and 15 | `0x70` | The 16-byte MAC |

- In a dnode block the bonus area of a dnode is ciphertext when the dnode is allocated, its
  `dn_bonustype` is an encrypted type and its `dn_bonuslen` is not 0. It is encrypted over the whole
  bonus area, up to the spill pointer if there is one, and not only over `dn_bonuslen` bytes.
  Everything else in the block is plain: the fields, the block pointers, the spill pointer and the
  other bonus areas. A reader without the key can thus walk every tree of an encrypted dataset, and
  account for its space, but not read the attributes of its files.
- An encrypted level 0 pointer has at most two DVAs, and a reader MUST NOT take `blk_dva[2]` for
  one.
- The pointers of dnode and intent-log blocks carry salt, IV and MAC as those of ciphertext do. The
  plain kinds (the last two rows of the first table) use only the last two rows of the second: the
  shortened checksum and, in words 14 and 15, the MAC or digest.
- A pointer to an object set block has the crypt bit set but keeps all four checksum words, since
  that block holds its MACs itself.
- The checksum covers the stored bytes, so a reader without the key can verify the shortened
  checksum of every block, and can read the plain kinds.
- A reader without support for encryption treats file contents and the other ciphertext as not
  readable. It meets the crypt bit only in a pool in which the feature `encryption` is active.

Source: OpenZFS `include/sys/spa.h`, `module/os/linux/zfs/zio_crypt.c`, `module/zfs/zio.c`,
`module/zfs/zio_checksum.c`.

---

## Number of Copies

A pointer has one to three DVAs. A reader takes what it finds: no count is an error, whatever the
kind of block. The counts below are the writer's policy in OpenZFS, and a writer that stores fewer
copies of metadata produces a valid pool that survives less damage.

"Metadata" means a level above 0, a type with the metadata property ([dmu.md](dmu.md) § Object
Types), or a spill block. The dataset property `copies` (1 to 3, default 1) gives the base count,
and `redundant_metadata` ([dsl.md](dsl.md)) decides where one more is added:

| `redundant_metadata` | One more copy for the block | One more copy for the header if the block is a gang block |
|---|---|---|
| `all` (default) | All metadata | All blocks, data included |
| `most` | Level 2 and above, types with the metadata property, spill blocks | The same, and level 1 |
| `some` | Types with the metadata property, except level 0 dnode blocks, directory contents (20) and system attributes (44) | Types with the metadata property |
| `none` | None | None |

- The result is at most 3, and at most 2 for an encrypted type in an encrypted dataset.
- A gang header never has fewer copies than the block.
- The meta object set uses 3 copies for every block, its object set block included, so the root
  block pointer of the uberblock has three DVAs.
- With one vdev all copies are on it. Their allocations never overlap. OpenZFS places them far apart
  when it can, which is not required.

Duties of a writer:

1. Allocate each DVA separately, with the same PSIZE.
2. Write the same bytes to every DVA. The block is complete only when every copy is written: OpenZFS
   reports the write as failed if one is not.
3. Free every DVA when it frees the block.
4. Replace a copy that failed its checksum, if at all, only with bytes that passed it, at the same
   DVA and without changing the pointer.

Source: OpenZFS `module/zfs/dmu.c`, `module/zfs/dmu_objset.c`, `module/zcommon/zfs_prop.c`,
`module/zfs/vdev_mirror.c`, `module/zfs/spa_misc.c`.

---

## Gang Blocks

When no free range is long enough for a block, a writer splits the stored bytes into pieces, and
writes a gang header that lists the pointers to them. The block's own pointer then names the header.

In the block's pointer everything but the DVAs is as for an ordinary block: LSIZE, PSIZE,
compression, checksum and type describe the whole block, and `blk_cksum` is the checksum of the
whole PSIZE bytes put together. It is not the checksum of the header.

### The Header

A header of `H` bytes:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| `0x00` | 128 x N | Child pointers | N block pointers, with `N = (H - 40) / 128` rounded down. Unused ones are all zero and follow the used ones |
| `128 * N` | 88 | Padding | Zero |
| `H - 40` | 8 | `zec_magic` | `0x0210da7ab10c7a11` |
| `H - 32` | 32 | `zec_cksum` | Checksum of the header, four 64-bit words |

| H | N | Padding at | Magic at | Checksum at |
|---|---|---|---|---|
| 512 | 3 | `0x180` | `0x1d8` | `0x1e0` |
| 4,096 | 31 | `0xf80` | `0xfd8` | `0xfe0` |

- The header's words are in the byte order that the byte-order bit of the pointer to it names.
- The checksum is the embedded kind `gang_header`, number 4: SHA-256 over all `H` bytes, in which
  the checksum field first holds the verifier. The verifier's four words are the vdev id and the
  offset in bytes of the **first** DVA of the pointer to the header, that pointer's physical birth,
  and 0. All copies of a header therefore have the same contents. The procedure is in
  [checksums.md](checksums.md) § Embedded Checksums. The checksum number in the pointer, which
  belongs to the data, is never used for the header.

Source: OpenZFS `include/sys/zio.h`, `include/sys/zio_checksum.h`, `module/zfs/zio_checksum.c`,
`module/zfs/zio.c`.

### Header Size

A header is 512 bytes, or, in a pool in which the feature `dynamic_gang_header`
(`com.klarasystems:dynamic_gang_header`) is active, possibly as large as the smallest allocation of
the vdev it is on. Nothing in the pointer says which.

1. The feature is not active: `H` is 512.
2. The feature is active: take the smallest allocation of each vdev that a DVA of the pointer names,
   which is `1 << ashift` on a single-disk vdev, and let `H` be the least of them. Read and verify
   `H` bytes.
3. If that fails and `H` is above 512, verify the first 512 bytes of the same copy as a 512-byte
   header. If that passes, `H` is 512 for this header, and its N is 3.
4. If both fail, the copy is damaged. Try the next DVA.

Until the feature objects of the MOS are read, a reader takes the feature's state from the label: it
is active if its GUID is a name in the label's `features_for_read` ([features.md](features.md)
§ Features Named in the Label). The blocks of the MOS read by then can themselves be gang blocks.

Step 3 is needed for as long as the pool exists, since headers written before the feature became
active are not rewritten.

Source: OpenZFS `module/zfs/zio.c`, `module/zfs/zio_checksum.c`, `include/sys/vdev.h`,
`module/zfs/spa_misc.c`, `module/zfs/zfeature.c`.

### Children

Each used pointer of a header names one piece of the stored bytes:

| Field | Value in a child pointer |
|---|---|
| PSIZE and LSIZE | Both the size of the piece, a multiple of 512 bytes |
| Compression | `off` (2), also when the whole block is compressed |
| Type, level | 0 and 0 |
| Checksum | The algorithm of the whole block's pointer |
| `blk_cksum` | The checksum of the piece. Each piece is verified by itself |
| Dedup, embedded | 0 |
| Crypt | 0, also when the whole block belongs to an encrypted dataset. The checksum of a piece is never shortened |
| Births | The transaction group of the write |
| DVAs | At least one, and never more than the pointer to the header has |
| Fill count | 0 |

- The pieces are in order: the first pointer names the first bytes of the block, and each later one
  continues where the last ended. The PSIZEs of the children add up to the PSIZE of the pointer to
  the header.
- The DVAs of a child can have different ASIZEs. OpenZFS gives each copy a range of its own length,
  at most that of the copy before it, and makes the piece as long as the shortest. An earlier DVA
  keeps its longer range, which is allocated, charged and freed by its ASIZE.
- A child pointer that has the gang bit set is itself a gang pointer: it names a header whose
  children add up to the child's PSIZE. Its `blk_cksum` covers that child's bytes put together.
- The checksum of the whole block, in the top pointer, decides whether the assembled bytes are
  right. OpenZFS verifies the headers, the pieces that are not gangs, and the whole, and does not
  compare the `blk_cksum` of a nested gang pointer.

Source: OpenZFS `module/zfs/zio.c`, `module/zfs/metaslab.c`.

### Reading a Gang Block

1. Make the checks of § Checks Before Following a Pointer on the pointer.
2. Read the header and verify it (§ Header Size). Swap its words if the byte order differs.
3. Take its N pointers in order. Skip a hole. Make the same checks on each of the others.
4. Check each child against the table of § Children: not embedded, compression `off`, PSIZE equal to
   LSIZE. Check that the running sum of PSIZE never passes the parent's PSIZE and ends equal to it.
5. Read each child to its place. For a child that is a gang, repeat from step 2.
6. Verify the whole against the top pointer, then decompress.

Failure cases. A header or piece that fails its checksum in one DVA is read from the next DVA. With
no good copy left the block is unreadable, and there is no other way to it. A violation of step 4
under a correct header checksum is damage and not a case to repair. The format states no limit on
nesting, so a decoder MUST bound the number of headers it reads for one block; the sum of step 4
alone does not stop a chain of headers with one child each.

Source: OpenZFS `module/zfs/zio.c`. The checks of step 4 that bound the sizes and the nesting are
stronger than OpenZFS's own, which asserts the sum in debug builds only.

### Writing a Gang Block

A writer MUST:

1. allocate the header before the pieces, at the size that the vdev allocates for 512 bytes, which
   is `1 << ashift` on a single-disk vdev and the same whatever the header's size;
2. write a header of more than 512 bytes only while the feature is active, and then of exactly the
   size that § Header Size derives. A 512-byte header is always valid;
3. set the unused pointers and the padding to zero, and the rest of the allocation too when the
   header is smaller than it;
4. set the gang bit in every DVA of the pointer, and no more child DVAs than the pointer has;
5. set the ASIZE of DVA `i` of the pointer to the allocated size of the header plus the ASIZE of DVA
   `i` of every child, nested gangs included through their own ASIZE;
6. compute the whole block's checksum as if it were not split.

The feature becomes active, in the feature object and in the label, when a writer first has the use
for a larger header. OpenZFS does this after it wrote a block with at most three children, when the
space for one of them could not be allocated directly, on a vdev that could have held a larger
header. Headers above 512 bytes follow only once the feature is active. The feature never returns to
enabled.

OpenZFS chooses the sizes so: a child takes the largest range it can get that is not longer than
what remains, and at least the remaining bytes divided by the free places in the header, rounded up
to an allocation size. This is not required of a writer.

Source: OpenZFS `module/zfs/zio.c`, `module/zfs/metaslab.c`, `include/sys/vdev.h`.

### Freeing a Gang Block

1. Read the header, and the headers of all nested gangs, before anything is freed.
2. For the header, free in each DVA the range at the DVA's offset with the size that the vdev
   allocates for 512 bytes. The ASIZE of a gang DVA is **not** the length of a range on the vdev:
   using it would free space that belongs to other blocks.
3. Free every child as a block of its own, by its own DVAs.

Claiming a block at import ([intent-log.md](intent-log.md)) marks the same ranges as allocated. The
space a dataset is charged for a block does use the ASIZE field, children included
([dsl.md](dsl.md)).

If no copy of a header can be read, the space of its children is not known. A writer MUST NOT guess
it, and leaves it allocated.

Source: OpenZFS `module/zfs/zio.c`, `module/zfs/metaslab.c`.

---

## Checks Before Following a Pointer

A block that passed its checksum can still hold a pointer with bad values. A decoder makes these
checks before it uses any other field. They are all of OpenZFS's checks; each failure makes the
pointer invalid.

For every pointer:

| Check | Bound |
|---|---|
| Type, bit 7 clear | Below 54 |
| Type, bit 7 set | The low five bits are below 10 ([dmu.md](dmu.md) § Encoded types) |
| Compression | Below 17 |
| LSIZE | At most 16 MiB. An embedded pointer's LSIZE is in bytes, and counts as 0 here when its embedded type is not 0 |

Then, for an embedded pointer, and nothing more:

| Check | Bound |
|---|---|
| Embedded type | Below 3 |
| PSIZE | At most 112 bytes |

For a hole there are no more checks. For any other pointer:

| Check | Bound |
|---|---|
| First DVA | ASIZE is not 0 |
| Checksum | Below 15 |
| PSIZE | At most 16 MiB |

Then for each DVA in use, once the pool's vdev tree is known to be right:

| Check | Bound |
|---|---|
| Vdev id | Below the number of the root vdev's children, and a child with that id exists |
| Vdev type | Not `hole`, the place-holder of a removed vdev ([labels.md](labels.md)) |
| Range | Offset plus allocated size, in bytes, is at most the vdev's `asize` ([labels.md](labels.md)). For a gang DVA the allocated size is the header's, not the ASIZE field |

- While a pool is being opened, before the configuration from the MOS confirms the vdev tree, the
  DVA checks are left out for the pointer as a whole. A DVA that names no known vdev is then a
  failed copy.
- A DVA that names a vdev which is recorded as missing skips the range check, and its read fails.
- On a read-only import OpenZFS leaves out the DVAs that fail these checks and uses the others. Only
  a pointer without a good DVA is unreadable.
- An invalid pointer is treated as a checksum failure of the block that holds it: the error is
  reported for the range below the pointer, and nothing is read. A writer MUST NOT store an invalid
  pointer, and OpenZFS checks the pointers of an indirect or dnode block before it writes the block.
- The numbers that pass these checks but have no algorithm (checksum 0 and 1; compression 0, 1 and
  4) make the read fail, since nothing can verify or decode the block. The embedded checksum kinds 3
  and 4 never stand in a pointer, and 5 and 9 only in a pointer to an intent-log block
  ([checksums.md](checksums.md)).

A reader SHOULD also make these checks, which OpenZFS does not make, and which no pool written by
OpenZFS fails:

- the offset and the ASIZE of every DVA are multiples of `1 << ashift`;
- the ASIZE of a DVA that is not a gang is at least PSIZE;
- PSIZE is at most LSIZE, and equal to it when compression is `off`;
- the level and type are those that the position in the tree calls for ([dmu.md](dmu.md));
- the gang bits of all DVAs in use agree.

Source: OpenZFS `module/zfs/zio.c`, `module/zfs/vdev_mirror.c`, `include/sys/dmu.h`,
`module/zfs/dbuf.c`. The last list is not OpenZFS's.

---

## Reading a Block

1. Make the checks above. An embedded pointer and a hole end here (§ Embedded Pointers, § Holes).
2. For a gang pointer, follow § Reading a Gang Block.
3. Otherwise choose a DVA and read PSIZE bytes at its offset.
4. Verify the checksum over the PSIZE bytes ([checksums.md](checksums.md)). On a mismatch or a read
   error take the next DVA. When none is left the block is unreadable.
5. Unless the compression is `off`, decompress to exactly LSIZE bytes
   ([compression.md](compression.md)). A failure here after a correct checksum is not repaired by
   another copy.
6. If the byte-order bit differs from the reader's order, swap the contents by the rule of the
   block's type ([dmu.md](dmu.md) § Byte Order). Checksums and decompression work on the bytes as
   stored, before the swap.

A writer goes the other way: native contents, compression, padding to PSIZE, checksum, write to
every DVA.

Source: OpenZFS `module/zfs/zio.c`, `module/zfs/vdev_mirror.c`, `module/zfs/arc.c`.

---

## Out of Scope

| Subject | How a pointer shows it |
|---|---|
| Blocks on a separate log vdev or an allocation class (special, dedup) | The vdev id alone. The pointer is an ordinary one, and the vdev's configuration says what the vdev is |
| Blocks on a removed vdev | The vdev id names a child of type `indirect` ([labels.md](labels.md)). The offset has to be mapped; feature `device_removal` |
| Mirrors, RAID-Z, dRAID, spares | The type of the vdev the id names |
| Deduplication | The dedup bit |
| Block cloning | A physical birth below the logical one in the pointer of the copy (§ Birth Transaction Groups), which deduplication also gives. Nothing in the pointer of the source. The feature `block_cloning` is active, and a block can have references that only its table records |
| Native encryption | The crypt bit |
| Redacted data | Embedded type 2 |

Source: OpenZFS `include/sys/spa.h`, `module/zfs/vdev_indirect.c`, `module/zfs/brt.c`.

---

## Summarized By

None
