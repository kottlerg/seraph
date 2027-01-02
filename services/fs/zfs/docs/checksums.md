# ZFS Checksums

The checksum algorithms of the format, which of them protects a block, how a result becomes the four
words of a block pointer, and how the checksums that stand inside a block are built and verified.

---

## Algorithms

A checksum is four 64-bit words, numbered 0 to 3, 32 bytes in all. The algorithm of a block is the
number in bits 47:40 of its pointer's properties word ([block-pointers.md](block-pointers.md)
§ Properties Word). The same numbers are used in the `checksum` property and in the dnode
([dmu.md](dmu.md)).

| Number | Name | Computes | A writer stores it in a pointer to | Feature |
|---|---|---|---|---|
| 0 | `inherit` | Nothing: take the value from the level above | Nothing | none |
| 1 | `on` | Nothing: take the default, `fletcher4` | Nothing | none |
| 2 | `off` | Four zero words | Data | none |
| 3 | `label` | SHA-256, embedded | Nothing | none |
| 4 | `gang_header` | SHA-256, embedded | Nothing | none |
| 5 | `zilog` | Fletcher-2, embedded | Intent-log blocks of old pools | none |
| 6 | `fletcher2` | Fletcher-2 | Data | none |
| 7 | `fletcher4` | Fletcher-4 | Data and metadata | none |
| 8 | `sha256` | SHA-256 | Data and metadata | none |
| 9 | `zilog2` | Fletcher-4, embedded | Intent-log blocks | none |
| 10 | `noparity` | Four zero words | Data | none (unobserved) |
| 11 | `sha512` | SHA-512/256 | Data and metadata | `org.illumos:sha512` |
| 12 | `skein` | Skein-512-256, keyed | Data and metadata | `org.illumos:skein` |
| 13 | `edonr` | Edon-R-512, keyed, first half | Data and metadata | `org.illumos:edonr` |
| 14 | `blake3` | BLAKE3, keyed | Data and metadata | `org.openzfs:blake3` |

- A number of 15 or more is not valid. Numbers 0 and 1 in a pointer have nothing that can verify
  them: OpenZFS lets them pass the pointer check and fails the read.
- The four features are recorded per dataset, and a writer records one in the transaction group that
  first stores a block with the algorithm ([features.md](features.md) § Features Recorded per
  Dataset).
- With `off` and `noparity` the writer stores four zero words, and the reader compares them with
  zero. A pointer with any other value fails, but the contents are not verified at all. `noparity`
  also says that a RAID-Z vdev keeps no parity for the block, which is out of scope; on a single
  disk it equals `off`.

Source: OpenZFS `include/sys/zio.h`, `module/zfs/zio_checksum.c`, `module/zfs/zio.c`,
`module/zcommon/zfs_prop.c`, `module/zcommon/zfeature_common.c`.

---

## Which Algorithm Protects a Block

A reader uses the number in the pointer, whatever the properties say: a property governs only blocks
written after it was set. This section is the writer's choice.

For a data block (level 0, a type without the metadata property, not a spill block):

1. Take the dnode's own checksum number ([dmu.md](dmu.md) § The Dnode). If it is not 0, it decides.
2. Otherwise take the dataset's effective `checksum` property: the value set on it, or the nearest
   ancestor's, or the default `on` ([dsl.md](dsl.md)).
3. `on` at either place becomes `fletcher4` (7).

The values the property can have are 1, 2, 6, 7, 8, 10, 11, 12, 13 and 14.

For a metadata block (any level above 0, a type with the metadata property, a spill block):

1. Take the dataset's effective property, with `on` as `fletcher4`. The dnode's own number is not
   used.
2. Keep it if it is one of `fletcher4`, `sha256`, `sha512`, `skein`, `edonr` or `blake3`. Any other
   (`off`, `fletcher2`, `noparity`) becomes `fletcher4`.

So metadata always has a checksum. A writer MUST NOT store a metadata block with `off`, `noparity`
or `fletcher2`. OpenZFS readers accept one.

| Blocks | Algorithm |
|---|---|
| The MOS, all levels, its object set block included | `fletcher4` |
| The object set block of a dataset | That of the dataset's metadata |
| Pieces of a gang block | That of the whole block ([block-pointers.md](block-pointers.md) § Gang Blocks) |
| Gang headers | `gang_header` |
| Intent-log blocks | `zilog2` |
| Parts of a vdev label, uberblock slots included | `label` ([labels.md](labels.md)) |

With deduplication on, the dedup property's algorithm replaces the one above for data blocks. Out of
scope.

Source: OpenZFS `module/zfs/dmu.c`, `module/zfs/dmu_objset.c`, `module/zfs/zio_checksum.c`,
`module/zfs/zio.c`, `module/zcommon/zfs_prop.c`.

---

## What Is Covered

- The checksum of a block covers the PSIZE bytes at its DVA as they are stored: after compression,
  padding and encryption, and before decompression. Bytes between PSIZE and the end of the last
  sector are not covered.
- The checksum stands in the pointer, so in another block, except for the embedded kinds (§ Embedded
  Checksums).
- PSIZE is a multiple of 512, so no algorithm here has to define a partial word.
- An embedded block pointer has no checksum of its own.

Source: OpenZFS `module/zfs/zio_checksum.c`, `module/zfs/zio.c`.

---

## Byte Order

A block is written in the byte order that bit 63 of its pointer's properties word gives; "the
block's order" below. A checksum is verified on the bytes as stored, before the contents are
swapped.

| Algorithm | How the input is read | How 32 digest bytes become words 0 to 3 |
|---|---|---|
| `fletcher2`, `zilog` | As 64-bit words in the block's order | The result is four words already |
| `fletcher4`, `zilog2` | As 32-bit words in the block's order | The result is four words already |
| `sha256`, `label`, `gang_header` | As bytes | Word `i` is bytes `8i` to `8i + 7` read as a big-endian number, whatever the block's order |
| `sha512`, `skein`, `edonr`, `blake3` | As bytes | Word `i` is bytes `8i` to `8i + 7` read in the block's order |

The words are numbers, and are stored as such in the pointer, in the byte order of the block that
holds the pointer. On a pool written in one order only, this means:

- for the last row, the 32 bytes at `0x60` of a pointer are the digest, byte for byte;
- for `sha256` on a little-endian pool, each group of eight bytes there is the digest's group
  reversed.

A reader of a pool in the other byte order swaps the pointer's words with the rest of the block that
holds it, and then compares numbers by the table.

OpenZFS cannot verify an `edonr` block in the other byte order: its routine for that case does not
use the digest it computes. The table's rule is the one that follows from what its writer stores. A
reader that applies it reads such blocks correctly.

Source: OpenZFS `module/zfs/zio_checksum.c`, `module/zcommon/zfs_fletcher.c`,
`module/zfs/sha2_zfs.c`, `module/zfs/skein_zfs.c`, `module/zfs/edonr_zfs.c`,
`module/zfs/blake3_zfs.c`.

---

## Fletcher-2

State: four unsigned 64-bit sums, A0, A1, B0 and B1, all 0 at the start. All additions are modulo 2
to the power of 64.

The input is a sequence of pairs of 64-bit words, 16 bytes a pair, each word read in the block's
order. For each pair, in order of offset:

1. Add the pair's first word to A0 and its second word to A1.
2. Add the new A0 to B0 and the new A1 to B1.

| Checksum word | Value |
|---|---|
| 0 | A0 |
| 1 | A1 |
| 2 | B0 |
| 3 | B1 |

It is thus two independent sums, one over the words at even and one over those at odd positions.

Source: OpenZFS `module/zcommon/zfs_fletcher.c`.

---

## Fletcher-4

State: four unsigned 64-bit sums, A, B, C and D, all 0 at the start. All additions are modulo 2 to
the power of 64.

The input is a sequence of 32-bit words, each read in the block's order and extended with zero bits
to 64. For each word, in order of offset:

1. Add the word to A.
2. Add the new A to B.
3. Add the new B to C.
4. Add the new C to D.

| Checksum word | Value |
|---|---|
| 0 | A |
| 1 | B |
| 2 | C |
| 3 | D |

OpenZFS has several parallel ways to compute this; all give the result of this definition.

Source: OpenZFS `module/zcommon/zfs_fletcher.c`.

---

## Hash Functions

| Algorithm | Function | Key | Digest used |
|---|---|---|---|
| `sha256` | SHA-256, FIPS 180-4 § 6.2 | none | All 32 bytes |
| `sha512` | SHA-512/256, FIPS 180-4 § 6.7, with its own initial value (§ 5.3.6.2). It is not SHA-512 cut short | none | All 32 bytes |
| `skein` | Skein-512 with a 256-bit output, in sequential mode: "The Skein Hash Function Family", version 1.3 | The pool's salt, 32 bytes, as Skein's key argument | All 32 bytes |
| `edonr` | Edon-R with a 512-bit digest | A 128-byte block made from the salt, put before the data | The first 32 of 64 bytes |
| `blake3` | BLAKE3 in keyed mode, `keyed_hash` of the BLAKE3 specification | The pool's salt, 32 bytes, as the key | The default 32 bytes of output |

- Skein's key argument is a UBI pass of type "key" before the configuration block. The configuration
  block has output length 256 and no tree parameters. No personalization, public key, key identifier
  or nonce is given.
- The key block of `edonr` is 128 bytes, one block of the function: H(salt) followed by H(H(salt)),
  where H is Edon-R-512 without a key and gives 64 bytes. The checksum is the first 32 bytes of
  H(key block followed by the data).
- The Edon-R of this table is **not** the function of the submission to NIST's SHA-3 competition. It
  has the later change that its authors published as Edon-R', which feeds each block and the former
  state into the new state. An implementation of the submission gives other digests. § Edon-R-512
  specifies the function in full.

Source: OpenZFS `module/zfs/sha2_zfs.c`, `module/zfs/skein_zfs.c`, `module/icp/algs/skein/skein.c`,
`module/zfs/edonr_zfs.c`, `module/zfs/blake3_zfs.c`; the standards named in the table.

### Edon-R-512

All arithmetic is on 64-bit words, modulo 2^64. The message, the state and the digest are taken as
words in little-endian order.

**Padding.** Append the byte 0x80, then zeros until the length is 120 modulo 128 bytes, then the
length of the message in **bits** as 8 bytes, little-endian. The result is a whole number of blocks
of 128 bytes, each 16 words D0 to D15.

**State.** 16 words P0 to P15. At the start the word Pi has the value whose bytes, from the most
significant to the least, are 0x80 + 8i, 0x80 + 8i + 1, and so on to 0x80 + 8i + 7.

**The operation X * Y** takes two lists of 8 words and gives a third, Z. Compute eight words s from
X and eight words t from Y. Each is the sum of five words, rotated left. The constant K =
0xAAAAAAAAAAAAAAAA is added to the sum for s0, and its complement 0x5555555555555555 to that for t0.
The words of Z are then exclusive-ors, added in pairs:

| i | si: sum of the words of X | Rotate by | ti: sum of the words of Y | Rotate by | Zi |
|---|---|---|---|---|---|
| 0 | 0, 1, 2, 4, 7, and K | 0 | 0, 1, 2, 5, 7, and the complement | 0 | (s0 ^ s1 ^ s4) + (t0 ^ t1 ^ t5) |
| 1 | 0, 1, 3, 4, 7 | 5 | 0, 1, 3, 4, 6 | 10 | (s0 ^ s4 ^ s7) + (t2 ^ t6 ^ t7) |
| 2 | 0, 1, 4, 6, 7 | 15 | 0, 1, 2, 3, 5 | 19 | (s1 ^ s6 ^ s7) + (t0 ^ t1 ^ t3) |
| 3 | 2, 3, 5, 6, 7 | 22 | 2, 3, 4, 6, 7 | 29 | (s2 ^ s3 ^ s4) + (t0 ^ t3 ^ t4) |
| 4 | 1, 2, 3, 5, 6 | 31 | 0, 1, 3, 4, 5 | 36 | (s0 ^ s1 ^ s7) + (t1 ^ t2 ^ t5) |
| 5 | 0, 2, 3, 4, 5 | 40 | 2, 4, 5, 6, 7 | 44 | (s3 ^ s5 ^ s6) + (t3 ^ t4 ^ t6) |
| 6 | 0, 1, 5, 6, 7 | 50 | 1, 2, 5, 6, 7 | 48 | (s2 ^ s5 ^ s6) + (t2 ^ t5 ^ t7) |
| 7 | 2, 3, 4, 5, 6 | 59 | 0, 3, 4, 6, 7 | 55 | (s2 ^ s3 ^ s5) + (t4 ^ t6 ^ t7) |

**One block.** Write L for D0 to D7, H for D8 to D15, L' and H' for the same words in reverse order,
V for P0 to P7 and W for P8 to P15. With two lists A and B, in this order:

1. A = H' * L, then B = A * H.
2. A = W * A, then B = A * B.
3. A = A * V, then B = B * A.
4. A = L' * A, then B = A * B.
5. The new V is V ^ A ^ H, and the new W is W ^ B ^ L, word by word.

**Digest.** P8 to P15 after the last block, 64 bytes. A checksum uses P8 to P11.

Source: OpenZFS `module/icp/algs/edonr/edonr.c`. Observed: with this function and the key block
above, the checksums of blocks in a pool of OpenZFS 2.4.5 are reproduced, and without step 5's
change they are not.

---

## The Salt

The salt is 32 random bytes, one for the pool, which key `skein`, `edonr` and `blake3`.

| Object | Entry key | Value |
|---|---|---|
| MOS object directory, object 1 ([dsl.md](dsl.md)) | `org.illumos:checksum_salt` | 32 integers of 1 byte |

- It is the same for all datasets and never changes. A changed salt makes every keyed checksum in
  the pool wrong.
- A writer stores it in the first transaction group it commits if the entry is absent, whether or
  not a keyed algorithm is in use. The entry needs no feature, and a pool without it is valid as
  long as no block uses a keyed algorithm.
- A writer MUST store the salt at the latest in the transaction group that holds the first block
  that depends on it.
- A reader that finds no entry has no salt, and a block with a keyed algorithm is then unreadable.
  OpenZFS makes up a new salt in that case, which fails on such a block too.
- An entry with another integer size or count is damage. OpenZFS refuses the pool when the lookup
  fails for any reason but a missing entry.
- The MOS uses `fletcher4`, so the salt can be read before anything needs it.

Source: OpenZFS `include/sys/dmu.h`, `module/zfs/spa.c`, `module/zfs/zio_checksum.c`.

---

## Embedded Checksums

Four kinds stand inside the block they protect, in a trailer of 40 bytes:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| `0x00` | 8 | `zec_magic` | `0x0210da7ab10c7a11` |
| `0x08` | 32 | `zec_cksum` | Four 64-bit checksum words |

Both fields are in the writer's byte order, and the magic tells which that is.

To tie the block to its place, a value known from outside, the verifier, stands in `zec_cksum` while
the checksum is computed. A block that is intact but belongs elsewhere, or to another time, then
fails.

| Kind | Function | Trailer at | Bytes covered | Verifier, words 0 to 3 |
|---|---|---|---|---|
| `label` (3) | SHA-256 | The last 40 bytes | The whole block | The block's offset in bytes from the start of the device; 0; 0; 0 |
| `gang_header` (4) | SHA-256 | The last 40 bytes | The whole header | Vdev id and offset in bytes of the first DVA of the pointer to the header; that pointer's physical birth; 0 |
| `zilog` (5) | Fletcher-2 | The last 40 bytes | The whole block | The four checksum words of the pointer to the block |
| `zilog2` (9) | Fletcher-4 | `0x90`, at the end of the 184-byte header that begins the block ([intent-log.md](intent-log.md)) | The bytes in use, rounded up to 4,096 | The four checksum words of the pointer to the block |

- "The whole block" is the extent that the kind's owner defines: a label part or an uberblock slot
  ([labels.md](labels.md)), a header ([block-pointers.md](block-pointers.md) § The Header), or PSIZE
  for an intent-log block.
- For `label` the offset is that of the block on the leaf vdev, the label areas included. Each of
  the four labels therefore has its own checksums.
- For the intent log, the words in the pointer are no checksum: they name the chain and the block's
  place in it. What they hold is in [intent-log.md](intent-log.md).
- For `zilog2` the bytes in use are the header's `zc_nused`, at `0x88` of the block. Bytes past the
  rounded-up value are not covered and mean nothing.

Source: OpenZFS `include/sys/zio_checksum.h`, `include/sys/zio.h`, `include/sys/zil.h`,
`module/zfs/zio_checksum.c`.

### Computing

1. Finish the contents of the block.
2. Store the magic, and the verifier in the checksum field, both in native order.
3. Compute the function over the covered bytes.
4. Store the four result words in the checksum field, in native order. For SHA-256 the words are
   formed by the table of § Byte Order.

### Verifying

1. Read the magic. If it is the constant, the block is in the reader's order. If it is the constant
   with its eight bytes reversed (`0x117a0cb17ada1002`), the block is in the other order.
2. If it is neither, the block fails. OpenZFS fails a `zilog2` block here; for the others it goes on
   in its own order and the comparison fails.
3. For `zilog2`, read `zc_nused` in the block's order and round it up to a multiple of 4,096. If
   that is more than the block's PSIZE, the block fails.
4. Keep the stored checksum. Put the verifier in its place, in the block's order.
5. Compute the function over the covered bytes, with words read in the block's order for the
   Fletcher kinds.
6. Compare the result with the stored words, read in the block's order. Put the stored words back.

A failure means, by kind:

| Kind | Meaning of a failure |
|---|---|
| `label` | This copy is not usable: take another label or another uberblock slot ([labels.md](labels.md)) |
| `gang_header` | Try 512 bytes, then the next DVA ([block-pointers.md](block-pointers.md) § Header Size) |
| `zilog`, `zilog2` | The end of the log chain in the normal case ([intent-log.md](intent-log.md)) |

Source: OpenZFS `module/zfs/zio_checksum.c`.

---

## Blocks of Encrypted Datasets

Native encryption is out of scope. When the crypt bit of a pointer is 1 and the block's type is not
object set (11), the checksum is shortened to make room for a 16-byte authentication code:

1. Compute the four words as usual, over the stored bytes.
2. For `fletcher2`, `fletcher4`, `edonr`, `zilog` and `zilog2`, replace word 0 by word 0 XOR word 2,
   and word 1 by word 1 XOR word 3. For `sha256`, `sha512`, `skein` and `blake3` leave them.
3. Store or compare words 0 and 1 only. Words 2 and 3 hold the code. A reader without the key
   ignores them.

For `off` and `noparity` words 0 and 1 are zero. For an encrypted intent-log block the same holds
for the trailer's four words: words 2 and 3 of `zec_cksum` hold the code. The verifier is used in
full, and a pointer to such a block keeps all four of its words.

Source: OpenZFS `module/zfs/zio_checksum.c`, `module/zfs/zio.c`, `module/os/linux/zfs/zio_crypt.c`.

---

## Properties of the Algorithms

OpenZFS decides by these marks where an algorithm may be used:

| Algorithm | May protect metadata | Trusted to identify equal blocks | Trusted to skip an unchanged write |
|---|---|---|---|
| `off`, `noparity`, `fletcher2` | no | no | no |
| `fletcher4` | yes | no | no |
| `sha256`, `sha512`, `skein`, `blake3` | yes | yes | yes |
| `edonr` | yes | no | yes |

The last column: a writer MAY keep the old pointer, with its births, instead of writing a data block
again, if the new block's checksum, PSIZE, LSIZE and whole properties word equal the old ones, its
algorithm is marked "yes", compression is not `off`, the number of copies is unchanged, and the
dataset is not encrypted. This is never required.

Source: OpenZFS `module/zfs/zio_checksum.c`, `module/zfs/zio.c`, `module/zfs/dmu.c`.

---

## Summarized By

None
