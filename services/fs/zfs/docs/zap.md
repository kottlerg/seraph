# ZFS Attribute Processor Objects

The two forms of a ZAP, the object that maps keys to values: the blocks of each form, the hash that
places an entry, and the operations that keep a ZAP readable by others.

---

## The Two Forms

A ZAP is an object whose type has the swap class `ZAP` ([dmu.md](dmu.md) § Object Types). It maps
each key to a value, which is an array of integers of one size. Keys are unique.

| Form | Blocks | Holds |
|---|---|---|
| Micro | One, of a multiple of 512 bytes | Names shorter than 50 bytes, each with one 8-byte integer |
| Fat | Two or more, each of the same power of two | Any key and value within the limits below |

The first 8 bytes of every block of a ZAP, a native integer, say what the block is:

| Value | Name | Block |
|---|---|---|
| 0x8000000000000003 | `ZBT_MICRO` | The block of a micro ZAP |
| 0x8000000000000001 | `ZBT_HEADER` | Block 0 of a fat ZAP |
| 0x8000000000000000 | `ZBT_LEAF` | A leaf of a fat ZAP |
| Anything else | | In a fat ZAP, a block of the external pointer table. It has no type word: its first 8 bytes are a pointer (unobserved) |

To open a ZAP:

1. Check that the object's type has the swap class `ZAP`. If not, the object is not a ZAP.
2. Read block 0 whole. If its first word is `ZBT_MICRO`, the ZAP is micro.
3. If it is `ZBT_HEADER` and the word at 0x08 is the magic 0x00000002F52AB2AB, the ZAP is fat.
4. Anything else is damage: report an I/O error. An object without a block 0 falls under this too.

Limits:

| Quantity | Limit |
|---|---|
| Name, its terminating NUL included | 256 bytes. 1,024 in an object of type 20 (a directory) of a dataset with the feature `longname` |
| Key of 8-byte integers | 32 integers (256 bytes) |
| Size of one integer of a value | 1, 2, 4 or 8 bytes |
| Value | 8,192 bytes. It can have no integers at all |
| Entry in a fat ZAP | Must fit in one leaf with its key and value (§ Chunks) |

Source: OpenZFS `include/sys/zap_impl.h`, `include/sys/zap_leaf.h`, `include/sys/zap.h`,
`module/zfs/zap_micro.c`, `module/zfs/zap.c`.

---

## Micro ZAP

The block is a 64-byte header and then entries of 64 bytes up to its end. A block of B bytes has B /
64 - 1 entries.

Header (64 bytes):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 8 | `mz_block_type` | 0x8000000000000003 |
| 0x08 | 8 | `mz_salt` | Start value of the hash (§ The Hash). Not 0 |
| 0x10 | 8 | `mz_normflags` | Normalisation flags (§ Normalisation) |
| 0x18 | 40 | padding | Zero |

Entry (64 bytes), at 0x40 * (i + 1) for entry i:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 8 | `mze_value` | The value: one 8-byte integer, native |
| 0x08 | 4 | `mze_cd` | The collision differentiator (§ Collisions). Above 0: (unobserved) |
| 0x0C | 2 | padding | Zero |
| 0x0E | 50 | `mze_name` | The name, ended by a NUL. At most 49 bytes without it |

- An entry whose first name byte is 0 is free, whatever its other bytes. A writer that removes an
  entry zeroes all 64 bytes.
- The empty name cannot be stored in this form.
- Entries stand in any order, with free ones between them. The position means nothing. A writer may
  use any free entry.
- The hash is not stored. A reader computes it from the name where it needs it: to check `mze_cd`,
  and to iterate (§ Iteration).

To look up a name, compare it with the name of each entry that is in use. Neither the hash nor the
collision differentiator is needed for that.

### Size

A new micro ZAP is one block of 512 bytes, with room for 7 entries. When all entries are in use and
one is added, the block grows by 512 bytes, as [dmu.md](dmu.md) § Growing and Shrinking an Object
allows for an object of one block. The largest size is:

| Case | Largest block | Entries |
|---|---|---|
| Feature `large_microzap` disabled | 131,072 bytes | 2,047 |
| Feature `large_microzap` enabled | The lesser of 1,048,576 bytes and the pool's largest block | 16,383 |

OpenZFS has a tunable that lowers the second limit. The feature becomes active for a dataset when
one of its micro ZAPs first grows past 131,072 bytes ([features.md](features.md)). A reader without
the feature refuses a larger micro ZAP. A micro ZAP does not become smaller when entries are
removed.

### When it becomes fat

A micro ZAP is converted when one of these is asked of it:

- an entry is added when all are in use and the block has its largest size;
- a value that is not exactly one 8-byte integer;
- a name of 50 bytes or more without the NUL;
- a new name whose hash is shared by 127 entries. Each entry takes at most 5 chunks of a leaf, and
  128 of them would not fit in the 638 chunks of a 16,384-byte leaf, which entries of one hash
  cannot leave.

A ZAP with any flag (§ The Fat ZAP Header) is fat from its creation. A writer MAY convert at any
other time, or write a fat ZAP from the start. A fat ZAP never becomes micro again.

To convert:

1. Keep a copy of the entries. Change the block size to that of the fat ZAP. OpenZFS uses 16,384
   bytes.
2. Write the header and the first leaf of an empty fat ZAP (§ The Fat ZAP Header), with the salt
   and the normalisation flags of the micro ZAP.
3. Add each entry with its own name and value, and **with the collision differentiator it had**.

The salt and the differentiators stay so that a position saved during an iteration remains valid
(§ Iteration).

Source: OpenZFS `include/sys/zap_impl.h`, `module/zfs/zap_micro.c`, `module/zfs/zap.c`.

---

## The Hash

Every key has a 64-bit hash. Of its bits only the highest H are used, and the others are zero:

| Flag `HASH64` of the fat ZAP | H | Highest collision differentiator |
|---|---|---|
| Clear, and in every micro ZAP | 28 | 0xFFFFFFFE |
| Set | 48 | 0xFFFE |

The function is a CRC-64 by table:

1. Build a table T of 256 entries of 64 bits. T[i] starts as i. Eight times, shift it right by one
   bit, and if the bit shifted out was 1, XOR the result with 0xC96C5795D7870F42.
2. Let h be the salt of the ZAP.
3. For each byte c of the key, in order, replace h by (h >> 8) XOR T[(h XOR c) AND 0xFF].
4. Clear the lowest 64 - H bits of h. There is no final inversion.

The bytes of the key:

| Kind of key | Bytes |
|---|---|
| Name | The bytes of the name, **without the terminating NUL**. When the ZAP has normalisation flags, the bytes of the normalised name (§ Normalisation) |
| 8-byte integers (flag `UINT64_KEY`) | For each integer in order, its 8 bytes from the least significant to the most, on every machine |
| The same with flag `PRE_HASHED_KEY` | No CRC: h is the first integer of the key itself, and step 4 applies |

The salt is never 0. OpenZFS derives it from memory addresses and the object number, and sets bit 0.
A writer MAY use any value that is not 0, and SHOULD make it hard to predict, so that nobody can
choose names with equal hashes. The salt never changes during the life of a ZAP.

Values to check an implementation against, computed from the definition above:

| Input | Result |
|---|---|
| T[1] | 0xB32E4CBE03A75F6F |
| T[128] | 0xC96C5795D7870F42 |
| T[255] | 0xE0ADA17364673F59 |
| Salt 1, name `abc`, after step 3 | 0xF92AB7C6FB94C0AA |
| The same after step 4, H = 28 | 0xF92AB7C000000000 |
| The same after step 4, H = 48 | 0xF92AB7C6FB940000 |

Source: OpenZFS `module/zfs/zap_micro.c`, `module/zfs/arc.c`, `include/sys/dmu.h`.

### Collisions

Two keys can have the same hash. The **collision differentiator** (CD) tells them apart: among the
entries of a ZAP with the same hash, each CD occurs once. The pair (hash, CD) is thus a position
that names one entry, which iteration rests on.

- A new entry takes the lowest CD that no entry with its hash has. A CD above 0: (unobserved).
- An entry keeps its CD for as long as it exists. A writer MUST NOT renumber the others when one is
  removed.
- The CD is no part of the key. A lookup compares keys, not CDs.

Source: OpenZFS `module/zfs/zap_micro.c`, `module/zfs/zap_leaf.c`.

### Which bits are used

Number the bits of the hash from the highest. In a fat ZAP with a pointer table of 2^S entries, and
leaves of 2^B bytes:

| Bits, from the highest | Use |
|---|---|
| The first S | Index into the pointer table: h >> (64 - S) |
| The first P, where P is `lh_prefix_len` of the leaf and at most S | Equal to `lh_prefix` for every entry of the leaf |
| The B - 5 bits that follow the first P | Index into the leaf's hash table: (h >> (64 - P - (B - 5))) AND (2^(B - 5) - 1) |

The leaf's index starts after the leaf's own prefix, not after the S bits of the pointer table. The
two ranges overlap when P is less than S. With S or P equal to 0 the index or prefix is 0. A shift
by 64 has to be avoided there.

Example: for the hash 0xF92AB7C000000000, a pointer table of 2^10 entries has index 996. In a leaf
of 16,384 bytes (B = 14) with P = 1, the index in the leaf's hash table is the 9 bits after the
first: 484.

Source: OpenZFS `include/sys/zap_impl.h`, `module/zfs/zap.c`, `module/zfs/zap_leaf.c`.

---

## Normalisation

`mz_normflags` and `zap_normflags` say how a name is changed before it is hashed and compared. The
name is stored as it was given.

| Value | Name | Effect |
|---|---|---|
| 0x02 | `TOUPPER` | Letters are folded to upper case. Other letters than ASCII, and together with a Unicode form: (unobserved) |
| 0x10 | `CANON_DECOMP` | Canonical decomposition |
| 0x20 | `COMPAT_DECOMP` | Compatibility decomposition |
| 0x40 | `CANON_COMP` | Canonical composition |

A ZAP has at most one Unicode form, with or without `TOUPPER`:

| Value | Form |
|---|---|
| 0x00 | None: names are bytes |
| 0x10 | NFD |
| 0x50 | NFC |
| 0x20 | NFKD |
| 0x60 | NFKC |

The tables are those of Unicode 5.0, and the forms are those of Unicode Standard Annex #15. Bytes
that are not valid UTF-8 are passed through unchanged. Which ZAPs have flags is said where they are
specified ([zpl.md](zpl.md), [dsl.md](dsl.md)).

The result differs from a folding and a form applied one after the other, in these points:

- `TOUPPER` comes first, and a Unicode form works on the folded characters. So a small letter that
  only the decomposition brings out stays small: U+FB01, the ligature of f and i, becomes the small
  letters f and i with the flags 0x22.
- The folding takes one character to one character: the simple upper-case mapping of Unicode 5.0. A
  character whose full mapping has several characters, such as U+00DF, is folded by its simple
  mapping, or not at all when it has none. No language has an exception.
- With a form, folding applies to the first character of each sequence of a starter and its marks.
  Of the marks only U+0345 is folded, to U+0399, and it keeps the place among the marks that U+0345
  has. A U+0345 that comes from the decomposition of the first character stays as it is.
- With a form, a sequence that has reached 31 characters after the decomposition, and is followed by
  another mark, is ended with U+034F. The marks that follow begin a new sequence.

With flags that are not 0:

- The hash is computed from the name normalised with all the stored flags, always.
- A lookup of the **exact** name compares the stored bytes.
- A **normalised** lookup normalises both names with the stored flags and compares the results. Of
  several matches, the one with the lowest CD counts.
- A normalised lookup that respects case leaves out `TOUPPER` for the comparison, and only for that.
- Two names that are equal after normalisation have the same hash, so all matches have one hash.
- In a fat ZAP, the chains of a leaf are ordered by CD and the leaf has the flag `ENTRIES_CDSORTED`
  (§ The Leaf).

A reader that cannot normalise can still read such a ZAP: it iterates, and finds a name by comparing
every entry. It cannot compute the hash, so it MUST NOT add an entry, or remove one on the strength
of a missed lookup.

A ZAP with `UINT64_KEY` has the normalisation flags 0.

Source: OpenZFS `module/zfs/zap_micro.c`, `module/zfs/zap_leaf.c`, `include/sys/u8_textprep.h`,
`module/unicode/u8_textprep.c`.

---

## The Fat ZAP Header

All blocks of a fat ZAP have the object's data block size, a power of two of 2^B bytes, with B from
9 to 17. Block numbers below are level 0 block ids of the object. Block 0 is the header:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 8 | `zap_block_type` | 0x8000000000000001 |
| 0x08 | 8 | `zap_magic` | 0x00000002F52AB2AB |
| 0x10 | 8 | `zt_blk` | First block of the external pointer table. 0 when the table is embedded. Not 0: (unobserved) |
| 0x18 | 8 | `zt_numblks` | Blocks of the external table, a power of two. 0 when the table is embedded. Not 0: (unobserved) |
| 0x20 | 8 | `zt_shift` | S: the table has 2^S entries |
| 0x28 | 8 | `zt_nextblk` | First block of the larger table that is being built. 0 when none is. Not 0: (unobserved) |
| 0x30 | 8 | `zt_blks_copied` | Blocks of the current table already copied to the larger one. Above 0: (unobserved) |
| 0x38 | 8 | `zap_freeblk` | One above the highest block in use: the next block to allocate |
| 0x40 | 8 | `zap_num_leafs` | Number of leaves |
| 0x48 | 8 | `zap_num_entries` | Number of entries in all leaves |
| 0x50 | 8 | `zap_salt` | Start value of the hash |
| 0x58 | 8 | `zap_normflags` | Normalisation flags |
| 0x60 | 8 | `zap_flags` | Bit field, below |
| 0x68 | 2^(B - 1) - 0x68 | padding | Zero |
| 2^(B - 1) | 2^(B - 1) | embedded pointer table | 2^(B - 4) entries of 8 bytes. Unused once the table is external |

`zap_flags`:

| Bits | Field | Meaning |
|---|---|---|
| 0 | `HASH64` | 48 bits of the hash are used instead of 28 |
| 1 | `UINT64_KEY` | Keys are arrays of 8-byte integers, not names |
| 2 | `PRE_HASHED_KEY` | The first integer of the key is its hash. Only with `UINT64_KEY` |
| 63:3 | reserved | Zero |

The flags are fixed when the ZAP is created. OpenZFS sets them only for deduplication tables and the
reference tables of block cloning, which are out of scope. A reader refuses a ZAP with a flag it
does not support.

An empty fat ZAP has a header with S = B - 4 and the table embedded, `zap_freeblk` 2,
`zap_num_leafs` 1, `zap_num_entries` 0, all pointers 1, and an empty leaf with prefix length 0 in
block 1.

Source: OpenZFS `include/sys/zap_impl.h`, `include/sys/zap.h`, `module/zfs/zap.c`,
`module/zfs/ddt_zap.c`, `module/zfs/brt.c`.

---

## The Pointer Table

The pointer table is an array of 2^S native 8-byte integers, each the block number of a leaf.

| Place | When | Entry i is at |
|---|---|---|
| Embedded | `zt_numblks` is 0. S is then B - 4 | Byte 2^(B - 1) + 8 * i of block 0 |
| External | `zt_numblks` is not 0. S is then B - 3 + log2(`zt_numblks`) | Byte 8 * i from the start of block `zt_blk`. The blocks of the table are consecutive (unobserved) |

- A leaf with prefix length P is named by the 2^(S - P) consecutive entries whose index starts with
  its prefix. Entries that differ in number but not in value thus stand next to each other.
- To visit every leaf once, go through the table and skip an entry equal to the one before.
- An entry of 0 names no leaf: block 0 is the header. OpenZFS does not write one in a live ZAP. It
  reads one as "no such key", since an object that was being freed at a crash can look so.

### Growing

Every step here is (unobserved). The table doubles when a leaf has to split and its prefix length is
already S.

From embedded to external:

1. Allocate one block at `zap_freeblk` and raise `zap_freeblk` by 1.
2. Write every embedded entry twice in succession: entry i becomes entries 2i and 2i + 1.
3. Set `zt_blk` to the block, `zt_numblks` to 1, and add 1 to `zt_shift`.

From N external blocks to 2N:

1. Allocate 2N consecutive blocks at `zap_freeblk`. Set `zt_nextblk` to the first and
   `zt_blks_copied` to 0.
2. For block b of the old table, from 0 to N - 1: write each of its entries twice in succession,
   which fills the blocks 2b and 2b + 1 of the new one. Set `zt_blks_copied` to b + 1.
3. When all N are copied: free the old blocks, set `zt_blk` to `zt_nextblk` and `zt_numblks` to 2N,
   add 1 to `zt_shift`, and set `zt_nextblk` and `zt_blks_copied` to 0.

OpenZFS spreads step 2 over several operations, so a pool can hold a ZAP in the middle of it:

- While `zt_nextblk` is not 0, the old table is the valid one. A reader uses only that.
- A writer that changes entry i of the old table MUST also write entries 2i and 2i + 1 of the new
  one, copied or not.
- A writer that finds a ZAP in this state continues at `zt_blks_copied`. It MAY finish at once, and
  MAY do all steps together for a ZAP of its own.

S is at most H - 2 (26, or 46 with `HASH64`). OpenZFS refuses to grow a table that has reached this,
and the insertion fails for lack of space. It starts a doubling early, when a leaf of prefix length
S has fewer than 20 free chunks. That is its own choice.

Source: OpenZFS `module/zfs/zap.c`, `include/sys/zap_impl.h`.

---

## The Leaf

A leaf is one block of 2^B bytes: a header of 48 bytes, a hash table, and chunks of 24 bytes up to
the end.

Header (48 bytes):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 8 | `lh_block_type` | 0x8000000000000000 |
| 0x08 | 8 | padding | Zero. OpenZFS asserts it |
| 0x10 | 8 | `lh_prefix` | The first `lh_prefix_len` bits of the hash of every entry, as an integer |
| 0x18 | 4 | `lh_magic` | 0x02AB1EAF |
| 0x1C | 2 | `lh_nfree` | Number of free chunks |
| 0x1E | 2 | `lh_nentries` | Number of entries |
| 0x20 | 2 | `lh_prefix_len` | P: length of the prefix in bits. 0 in the only leaf of a ZAP |
| 0x22 | 2 | `lh_freelist` | First free chunk, or 0xFFFF |
| 0x24 | 1 | `lh_flags` | Bit 0 (`ENTRIES_CDSORTED`): every chain is ordered by CD. Other bits zero |
| 0x25 | 11 | padding | Zero |

The hash table starts at 0x30: 2^(B - 5) native 2-byte integers, each the number of the first chunk
of a chain, or 0xFFFF for an empty one. The chunks follow it at once. Chunk c is at
`0x30 + 2^(B - 4) + 24 * c`, and there are `5 * 2^(B - 7) - 2` of them:

| Leaf size | Hash table entries | First chunk at | Chunks |
|---|---|---|---|
| 512 | 16 | 0x50 | 18 |
| 1,024 | 32 | 0x70 | 38 |
| 2,048 | 64 | 0xB0 | 78 |
| 4,096 | 128 | 0x130 | 158 |
| 8,192 | 256 | 0x230 | 318 |
| 16,384 | 512 | 0x430 | 638 |
| 32,768 | 1,024 | 0x830 | 1,278 |
| 65,536 | 2,048 | 0x1030 | 2,558 |
| 131,072 | 4,096 | 0x2030 | 5,118 |

Source: OpenZFS `include/sys/zap_leaf.h`, `module/zfs/zap_leaf.c`, `module/zfs/zap.c`.

---

## Chunks

The first byte of a chunk is its type: 252 for an entry, 251 for a piece of an array, 253 for a free
chunk. Every chunk of a leaf has one of these. OpenZFS panics on another when it swaps a leaf, so a
writer MUST NOT leave one. Chunks are linked by their numbers, and 0xFFFF ends a list.

Entry (type 252, 24 bytes):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 1 | `le_type` | 252 |
| 0x01 | 1 | `le_value_intlen` | Size of each integer of the value: 1, 2, 4 or 8 |
| 0x02 | 2 | `le_next` | Next entry of the chain, or 0xFFFF |
| 0x04 | 2 | `le_name_chunk` | First array chunk of the key |
| 0x06 | 2 | `le_name_numints` | Length of the key: for a name its bytes **with the NUL**, for a `UINT64_KEY` ZAP its 8-byte integers |
| 0x08 | 2 | `le_value_chunk` | First array chunk of the value. 0xFFFF for a value of no integers |
| 0x0A | 2 | `le_value_numints` | Number of integers of the value |
| 0x0C | 4 | `le_cd` | The collision differentiator. Above 0: (unobserved) |
| 0x10 | 8 | `le_hash` | The hash of the key, with its unused low bits zero |

Array (type 251, 24 bytes):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 1 | `la_type` | 251 |
| 0x01 | 21 | `la_array` | Bytes of the key or value |
| 0x16 | 2 | `la_next` | Next chunk of the same key or value, or 0xFFFF |

Free (type 253, 24 bytes):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 1 | `lf_type` | 253 |
| 0x01 | 21 | padding | OpenZFS zeroes it when it frees the chunk, which makes the leaf compress better. A reader ignores it |
| 0x16 | 2 | `lf_next` | Next free chunk, or 0xFFFF |

The multi-byte fields of these tables are native, except the bytes of `la_array`.

### Bytes of a key or value

A key or value of n integers of size w is the n * w bytes of its integers in order, each
**big-endian**, whatever the byte order of the pool. The bytes are cut into pieces of 21, one to a
chunk. An integer can begin in one chunk and end in the next. The last chunk is filled only in part,
and its rest has no meaning.

- A name is an array of 1-byte integers with its NUL: the bytes as they are.
- The number of chunks for n * w bytes is (n * w + 20) / 21, rounded down. It is 0 for a value of no
  integers.
- An entry takes 1 chunk, those of its key, and those of its value. An entry that needs more than
  all the chunks of a leaf cannot be stored.
- A reader that wants integers wider than those stored extends them with zeros, not with a sign. One
  that wants narrower ones treats that as an error, as OpenZFS does.

Source: OpenZFS `include/sys/zap_leaf.h`, `module/zfs/zap_leaf.c`.

---

## Looking Up a Key in a Fat ZAP

1. Compute the hash h (§ The Hash).
2. Read entry h >> (64 - S) of the pointer table. If it is 0, the key does not exist.
3. Read the leaf it names, and check it (§ Checks of a Decoder). The first P bits of h equal its
   prefix.
4. Take the chain at the leaf's hash table index for h (§ Which bits are used).
5. For each entry of the chain, compare `le_hash` with h. If they are equal, compare the key: the
   same number of integers and the same bytes for an exact match, or the normalised names
   (§ Normalisation).
6. At the end of the chain, the key does not exist.

For a normalised lookup in a leaf without the flag `ENTRIES_CDSORTED`, go through the whole chain
and take the match with the lowest CD. With the flag, the first match is that one.

Source: OpenZFS `module/zfs/zap.c`, `module/zfs/zap_leaf.c`.

---

## Changing a Fat ZAP

### Adding an entry

1. Find the leaf as for a lookup. If the key is there, this is an update.
2. Compute the chunks the entry needs (§ Chunks). If that is more than a leaf has in all, refuse
   the entry. If it is more than `lh_nfree`, split the leaf (§ Splitting a leaf) and go back to
   step 1.
3. Choose the CD (§ Collisions).
4. Take the chunks from the free list, at its head, and lower `lh_nfree` by their number. Write the
   entry and the two arrays.
5. Link the entry into its chain before the first entry with a higher CD. This order is required in
   a leaf with the flag `ENTRIES_CDSORTED`, and does no harm in another.
6. Add 1 to `lh_nentries` and to `zap_num_entries`.

### Updating a value

Free the chunks of the old value, write the new one, and set `le_value_chunk`, `le_value_numints`
and `le_value_intlen`. The key, the hash, the CD and the place in the chain stay. If the leaf has
too few free chunks for the difference, split it first.

### Removing an entry

1. Take the entry out of its chain.
2. Put its chunks and those of its two arrays on the free list, each with type 253. Add their number
   to `lh_nfree`.
3. Subtract 1 from `lh_nentries` and `zap_num_entries`.
4. If the leaf is now empty, it MAY be merged (§ Merging empty leaves).

### Splitting a leaf

For a leaf of prefix length P and prefix p, in block L:

1. If P = S, double the pointer table until S > P (§ The Pointer Table).
2. Allocate a block N at `zap_freeblk`, raise `zap_freeblk` and `zap_num_leafs` by 1, and write an
   empty leaf there.
3. Set the prefix length of both to P + 1. L gets the prefix 2p, N the prefix 2p + 1.
4. Move to N every entry whose hash has a 1 in the bit after the first P, with its arrays, its CD
   and its hash. The chunks it had in L become free.
5. Rebuild the hash table and all chains of L: the longer prefix changes the index of every entry.
   In both leaves the chains are ordered by CD. Set `ENTRIES_CDSORTED` in both if the ZAP has
   normalisation flags.
6. The pointer table entries of L are 2^(S - P) in a row. Set the second half of them to N.

All entries can land on one side. The leaf that gets the new entry is then split again. Entries with
the same hash never part, so a ZAP fails to take an entry when S has reached its limit, though other
leaves have room.

An empty leaf has every hash table entry 0xFFFF and every chunk free: chunk c is linked to c + 1 and
the last to 0xFFFF, `lh_freelist` is 0, and `lh_nfree` is the number of chunks.

### Merging empty leaves

OpenZFS merges an empty leaf with its sibling, the leaf whose prefix differs in the last bit alone.
A writer MAY leave empty leaves in place, and a reader accepts them. To merge:

1. Stop if P is 0.
2. Find the sibling through the pointer table entries of its prefix. Stop if the first and the last
   of them differ, if the sibling has another prefix length, or if it has entries.
3. Keep the leaf whose prefix ends in 0. Point the entries of the other one to it.
4. Free the other block, and subtract 1 from `zap_num_leafs`.
5. In the leaf that stays, halve the prefix, rounding down, and subtract 1 from the prefix length.
6. Repeat from step 1 with the leaf that stays.
7. If the last block below `zap_freeblk` was freed, lower `zap_freeblk` to one above the highest
   block in use: a leaf, a block of the external table, or a block of a larger table that is being
   built.

The pointer table never shrinks. Blocks that are freed below `zap_freeblk` become holes of the
object, and are not used again until `zap_freeblk` falls below them. New blocks are only ever taken
at `zap_freeblk`.

Source: OpenZFS `module/zfs/zap.c`, `module/zfs/zap_leaf.c`.

---

## Iteration

Entries are visited in ascending order of (hash, CD), in both forms. This order does not depend on
the sizes of the blocks or the splits of the leaves.

To find the first entry at or after the position (h, d) in a fat ZAP:

1. Find the leaf for h through the pointer table.
2. Go through the chains of the leaf from the index of h upwards. Of the entries whose (hash, CD) is
   at least (h, d), take the lowest. All entries of a chain have to be looked at, for a chain can
   mix hashes, but once a chain has given an entry no later chain has a lower one.
3. If there is none, continue with h as the first hash after the prefix of this leaf, and d as 0. If
   that overflows, or the prefix length is 0, the iteration is at its end.

In a micro ZAP, compute the hash of every entry and sort. After an entry at (h, d) the next position
is (h, d + 1).

A position is kept outside the ZAP as one 64-bit integer, the **cursor**, with H as in § The Hash:

| Bits | Content |
|---|---|
| H - 1 to 0 | The hash, shifted right by 64 - H |
| 63 to H | The CD |

All ones means the end. With an H of 28, a cursor other than that: (unobserved). A cursor whose CD
is not valid is taken to have the CD 0. OpenZFS gives cursors of directories to user programs, and
through NFS to other machines, which bring them back later ([zpl.md](zpl.md)).

What a writer MUST keep for a saved position to stay good, so that an iteration sees each entry that
exists throughout exactly once:

- The hash and the CD of an entry never change, nor the salt.
- Conversion to the fat form keeps every CD.
- A split or merge changes no hash and no CD.

Source: OpenZFS `module/zfs/zap_micro.c`, `module/zfs/zap.c`, `module/zfs/zap_leaf.c`.

---

## Byte Order

After a block of a ZAP is verified and decompressed, a reader of the other byte order swaps it by
its first word, which is recognised in either order:

| Block | What is swapped |
|---|---|
| Micro | The three header fields, and `mze_value` and `mze_cd` of every entry |
| Header, and pointer table blocks | All of it, as 8-byte integers |
| Leaf | The header fields by their sizes, the hash table as 2-byte integers, and the chunks by their types |

The 21 bytes of an array chunk are never swapped.

Source: OpenZFS `module/zfs/zap_micro.c`, `module/zfs/zap.c`, `module/zfs/zap_leaf.c`.

---

## Checks of a Decoder

OpenZFS checks block 0 when it opens a ZAP and asserts most of the rest in debugging builds only. A
reader MUST check the following before it uses a value. A failure is damage of the ZAP: report an
I/O error for it, and do not write to it.

Micro ZAP:

| Check | Bound |
|---|---|
| Block size | A multiple of 512, at most 131,072, or 1,048,576 with `large_microzap` |
| `dn_maxblkid` of the object | 0 |
| `mz_salt` | Not 0 |
| `mze_name` of an entry in use | Has a NUL in its 50 bytes |
| Names | Not twice the same. A reader that only looks up can leave this out |

Header of a fat ZAP:

| Check | Bound |
|---|---|
| `zap_magic` | 0x00000002F52AB2AB |
| Block size | A power of two, 512 to 131,072 |
| `zap_flags` | No unknown bit. `PRE_HASHED_KEY` only with `UINT64_KEY` |
| `zap_salt` | Not 0 |
| `zt_numblks` = 0 | `zt_blk` is 0 and `zt_shift` is B - 4 |
| `zt_numblks` > 0 | A power of two. 2^`zt_shift` is `zt_numblks` * 2^(B - 3). `zt_blk` is not 0, and `zt_blk` + `zt_numblks` is at most `zap_freeblk` |
| `zt_shift` | At most H - 2 |
| `zt_nextblk` not 0, before writing | `zt_numblks` is not 0, `zt_blks_copied` is less than it, and the 2 * `zt_numblks` blocks from `zt_nextblk` do not overlap the current table |
| `zap_freeblk` | At least 2 |
| A pointer table entry | Less than `zap_freeblk`. 0 is not damage: it reads as "no such key" (§ The Pointer Table) |

Leaf:

| Check | Bound |
|---|---|
| `lh_block_type`, `lh_magic` | 0x8000000000000000, 0x02AB1EAF |
| `lh_prefix_len` | At most `zt_shift` |
| `lh_prefix` | Equal to the first `lh_prefix_len` bits of the hash that led here |
| `lh_nfree`, `lh_nentries` | At most the number of chunks |
| Any chunk number that is followed | Less than the number of chunks, or 0xFFFF as the end |
| Any chunk that is followed | Has the type its list calls for: entry, array or free |
| The length of any list | At most the number of chunks. A longer one is a loop |
| `le_value_intlen` | 1, 2, 4 or 8 |
| `le_value_numints` * `le_value_intlen` | At most 8,192 |
| `le_name_numints` | 1 to 256 for a name, or 1 to 1,024 in a directory with `longname`. 1 to 32 for `UINT64_KEY` |
| The list of a key or value | Has as many chunks as its length needs |
| The last byte of a name | NUL, and no NUL before it |
| `le_hash` | Its first `lh_prefix_len` bits are `lh_prefix`, and it belongs to the chain it was found in |

The counts `zap_num_entries` and `zap_num_leafs` are kept exact by a writer. A reader takes them as
information and does not size anything by them.

Source: OpenZFS `module/zfs/zap_micro.c`, `module/zfs/zap.c`, `module/zfs/zap_leaf.c`,
`include/sys/zap_leaf.h`.

---

## Summarized By

None
