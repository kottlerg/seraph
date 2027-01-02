# ZFS Compression

The compression algorithms of the format, how each one's output is framed in a stored block, and the
rules by which a writer chooses, sizes and pads it and a decoder checks it.

---

## Algorithms

The algorithm of a block is the number in bits 38:32 of its pointer's properties word
([block-pointers.md](block-pointers.md) § Properties Word).

| Number | Name | In a pointer | Stored form |
|---|---|---|---|
| 0 | `inherit` | Not valid | none |
| 1 | `on` | Not valid | none |
| 2 | `off` | Valid | The block itself |
| 3 | `lzjb` | Valid | § LZJB |
| 4 | `empty` | Not valid | none |
| 5 to 13 | `gzip-1` to `gzip-9` | Valid | § Gzip |
| 14 | `zle` | Valid | § ZLE |
| 15 | `lz4` | Valid | § LZ4 |
| 16 | `zstd` | Valid | § Zstandard |

- A number of 17 or more fails the pointer check. Numbers 0, 1 and 4 pass it but have no decoder, so
  OpenZFS fails the read of such a block.
- `empty` is a request to a writer and not a format: store a hole if the block is all zero, and else
  store it with `off`.
- The nine gzip numbers differ only in the effort of the compressor. One decoder reads them all.
- `lz4` needs the feature `org.illumos:lz4_compress`, and `zstd` the feature
  `org.freebsd:zstd_compress`, which is recorded per dataset ([features.md](features.md)).
- The same numbers are used in embedded pointers, for the payload
  ([block-pointers.md](block-pointers.md) § Embedded Pointers).

Source: OpenZFS `include/sys/zio_compress.h`, `module/zfs/zio_compress.c`, `module/zfs/zio.c`,
`module/zcommon/zfeature_common.c`.

---

## Property Values

The `compression` property ([dsl.md](dsl.md)) is a 64-bit integer with two parts:

| Bits | Field | Meaning |
|---|---|---|
| 63:7 | Level | For `zstd` the level number of § Zstandard, and 0 for the default level. Otherwise 0 |
| 6:0 | Algorithm | A number of § Algorithms |

- The values that can be set are `on` (1), `off` (2), 3, 5 to 16, and 16 with a level. The name
  `gzip` is the value of `gzip-6` (10). The names `zstd-fast` and `zstd-fast-1` are one value.
- The default is `on`.
- A reader of data does not need the property. It governs only blocks written after it was set.

The algorithm of a data block (level 0, a type without the metadata property, not a spill block):

1. Take the dnode's own compression number ([dmu.md](dmu.md) § The Dnode), which has no level. If it
   is not 0, it decides.
2. Otherwise take the algorithm of the dataset's effective property.
3. `on` at either place becomes `lz4` if the feature `lz4_compress` is active, and else `lzjb`.
4. The level, for `zstd`, is that of the dataset's property, and 3 when it gives none.

All other blocks are metadata and are compressed as by `on`, whatever the property says, those of
the MOS included. In an encrypted dataset the level 0 dnode blocks and the object set block use
`empty`.

A writer MAY store any block with `off`. OpenZFS does so for blocks it writes late in the commit of
a transaction group, when it has to write a block again
([transaction-groups.md](transaction-groups.md)).

Source: OpenZFS `include/sys/zio.h`, `include/sys/zio_compress.h`, `module/zcommon/zfs_prop.c`,
`module/zfs/zio_compress.c`, `module/zfs/dmu.c`, `module/zfs/dmu_objset.c`, `module/zfs/zio.c`.

---

## Stored Size

The pointer's LSIZE is the size of the block before compression, and its PSIZE the stored size. The
compressor's output, with the prefix or header of its algorithm, begins at byte 0 of the stored
block. The bytes from its end to PSIZE are padding.

What the format requires of a compressed block that is not embedded:

- PSIZE is a multiple of 512 bytes and at most LSIZE. The two can be equal: a received stream can
  hold blocks that are compressed already, and OpenZFS rounds their size up to the smallest
  allocation of the receiving pool, LSIZE at most, and keeps the algorithm. The compression number
  alone says whether to decompress.
- The output decodes to exactly LSIZE bytes.
- The padding is covered by the checksum, so it has to be what the writer checksummed. A writer
  fills it with zeros. A reader ignores its contents.

The length of the output is not in the pointer. The framing of `lz4` and `zstd` gives it; gzip marks
its own end; `lzjb` and `zle` end when LSIZE bytes have come out.

How OpenZFS chooses, for a block of L bytes, with `a` the smallest allocation of any vdev in the
normal allocation class and `g` the greatest common divisor of those vdevs' smallest allocations.
Both are `1 << ashift` in a pool with one single-disk vdev.

1. If the block is all zero and the algorithm is not `off`, store a hole
   ([block-pointers.md](block-pointers.md) § Holes).
2. Compute the limit: L less an eighth of L (rounded down), then rounded down to a multiple of `g`.
   If that is less than `a`, the limit is 112 bytes, so that only embedding remains. For `zle` the
   limit is L less an eighth of L, with neither step.
3. Compress. If the output is longer than the limit, store the block with `off` and PSIZE equal to
   LSIZE.
4. If the output has at most 112 bytes and the block may be embedded, embed it without padding
   ([block-pointers.md](block-pointers.md) § Embedded Pointers).
5. Otherwise round the output up to `a` if it is less, and else to a multiple of `g`. If the result
   is not less than L, store the block with `off`. If it is, this is PSIZE, and the bytes after the
   output are zeros.

The limit of an eighth and the choice of `a` and `g` are policy: a reader accepts any PSIZE that
meets the requirements above.

Source: OpenZFS `module/zfs/zio.c`, `module/zfs/zio_compress.c`, `module/zfs/vdev.c`.

---

## Decoding

For every algorithm but `off`:

1. Verify the checksum over the PSIZE bytes first. Every check below is still needed: a correct
   checksum says that the block is as written, and not that it was written well, and `checksum=off`
   says nothing.
2. Give the decoder the PSIZE bytes (or an embedded pointer's payload) as its whole input and LSIZE
   bytes as its whole output. It MUST NOT read or write past either.
3. The decoder succeeds only if it produces exactly LSIZE bytes.

Any failure is an unreadable block. Another copy has the same bytes, so a failure after a correct
checksum is not repaired by one. With checksum `off` or `noparity` a reader MAY try another copy.

With `off` the stored bytes are the block, and PSIZE equals LSIZE.

Byte order: each framing below has an order of its own. None follows the byte-order bit of the
pointer, which is about the decompressed contents.

Source: OpenZFS `module/zfs/zio.c`, `module/zfs/zio_compress.c`.

---

## LZ4

| Offset | Size | Field | Meaning |
|---|---|---|---|
| `0x00` | 4 | Length | Length in bytes of the LZ4 block that follows, big-endian |
| `0x04` | Length | LZ4 block | One block in the LZ4 Block Format |

The block is the raw LZ4 Block Format (the specification "LZ4 Block Format Description" of the LZ4
project), without the LZ4 frame format's header, end mark and checksums, and without a dictionary.

Decoder checks:

- the stored size is at least 4;
- Length + 4, computed without overflow, is at most the stored size;
- the block uses exactly Length bytes of input;
- every match offset is at least 1 and points at or after the start of the output;
- the end-of-block conditions of the LZ4 Block Format hold: the last sequence has only literals, and
  the last five bytes of the output are literals;
- the output is exactly LSIZE bytes.

OpenZFS makes all of these but one: it does not reject a match offset of 0, which the LZ4 Block
Format calls invalid. A writer MUST obey the end-of-block conditions, since OpenZFS fails a block
that does not.

Source: OpenZFS `module/zfs/lz4_zfs.c`, `module/zfs/lz4.c`; LZ4 Block Format Description.

---

## Zstandard

| Offset | Size | Field | Meaning |
|---|---|---|---|
| `0x00` | 4 | Length | Length in bytes of the frame that follows, big-endian |
| `0x04` | 4 | Version and level | One big-endian 32-bit word, below |
| `0x08` | Length | Frame | One Zstandard frame without its magic number |

The version and level word, as a number:

| Bits | Field | Meaning |
|---|---|---|
| 31:24 | Level | The level number of the table below |
| 23:0 | Version | The version of the Zstandard library that wrote the block: 10000 x major + 100 x minor + patch |

| Level number | Level of the Zstandard library | Property name |
|---|---|---|
| 1 to 19 | 1 to 19 | `zstd-1` to `zstd-19`. `zstd` is 3 |
| 103 to 112 | -1 to -10 | `zstd-fast-1` to `zstd-fast-10`. `zstd-fast` is 103 |
| 113 to 121 | -20, -30, -40, -50, -60, -70, -80, -90, -100 | `zstd-fast-20` to `zstd-fast-100`, in steps of 10 |
| 122 | -500 | `zstd-fast-500` |
| 123 | -1000 | `zstd-fast-1000` |

No other level number is valid in a block. The value 255 stands for the default level inside OpenZFS
and is never stored in a header.

The frame is a Zstandard frame of RFC 8878 § 3.1.1 that starts at its Frame_Header: the four bytes
of Magic_Number are left out. The writer leaves out the content checksum and the content size as
well, and uses no dictionary. The frame header therefore has a Window_Descriptor.

### The Other Layout of the Word

Writers on big-endian machines have stored the word with the version in the first three bytes on
disk and the level in the last. The two layouts are told apart by a byte of zero, which the
version's highest byte is for every version below 6.55.36. A reader takes the big-endian number `w`
and looks for its first zero byte, beginning at the least significant:

| First zero byte of `w` | Level | Version |
|---|---|---|
| Bits 7:0 | Bits 31:24 | Bits 23:0, with their three bytes in reverse order |
| Bits 15:8 | Bits 7:0 | Bits 31:8, with their three bytes in reverse order |
| Bits 23:16 | Bits 31:24 | Bits 23:0. This is the layout above |
| Bits 31:24 | Bits 7:0 | Bits 31:8. This is the big-endian writers' layout |
| None | Not valid | none |

Only the last two layouts are known to have been written; OpenZFS handles all four. The order of the
search is part of the rule: a version whose low byte is zero matches the first row, and the level is
the same as in the third.

A writer always stores the layout of the first table, whatever its own byte order.

Decoder checks:

- the stored size is at least 8, and Length + 8, computed without overflow, is at most the stored
  size;
- the level number is one of the table's. OpenZFS fails the block otherwise. The decoder needs the
  level for nothing else, and the version for nothing at all;
- the frame decodes without error from exactly Length bytes;
- the output is exactly LSIZE bytes.

Source: OpenZFS `include/sys/zstd/zstd.h`, `module/zstd/zfs_zstd.c`, `include/sys/zio_compress.h`,
`module/zcommon/zfs_prop.c`; RFC 8878 § 3.1.1.

---

## Gzip

The stored form is one zlib stream (RFC 1950): a 2-byte header, DEFLATE data (RFC 1951), and a
4-byte big-endian Adler-32 of the decompressed bytes. It is **not** a gzip file of RFC 1952, in
spite of the name. There is no prefix, and the stream begins at byte 0.

Decoder checks:

- the zlib header is valid: method 8, window of at most 32 KiB, no preset dictionary, and a correct
  header check;
- the DEFLATE data ends with a final block inside the input;
- the Adler-32 is right;
- the output is exactly LSIZE bytes.

Bytes after the stream are padding and are ignored. The compression level in the zlib header carries
nothing.

The number in the pointer gives the level asked of the compressor, 1 for number 5 to 9 for number
13. OpenZFS can use a hardware compressor instead, so equal input does not always give equal output.

Source: OpenZFS `module/zfs/gzip.c`, `module/os/linux/spl/spl-zlib.c`,
`module/os/freebsd/spl/spl_zlib.c`; RFC 1950, RFC 1951. Observed: the container, in a pool that
OpenZFS 2.4.5 wrote on Linux.

---

## ZLE

Zero-length encoding removes runs of zero bytes and nothing else. The input is a sequence of items.
An item is a control byte `b`, with data for some values:

| `b` | Data after it | Output |
|---|---|---|
| 0 to 63 | `b + 1` bytes | Those bytes: 1 to 64 literals |
| 64 to 255 | none | `b - 63` zero bytes: 1 to 192 |

Decoding:

1. While fewer than LSIZE bytes have come out, read a control byte. If the input has ended, fail.
2. For 0 to 63: if fewer than `b + 1` bytes of input are left, or if they do not fit in the rest of
   the output, fail. Copy them.
3. For 64 to 255: if `b - 63` bytes do not fit in the rest of the output, fail. Write that many
   zeros.
4. When LSIZE bytes have come out, stop. What is left of the input is padding.

Encoding: any sequence of items that decodes to the block is valid. OpenZFS writes each run of zeros
as items of 192 and one for the rest. It ends an item of literals at 64 bytes or where the next two
bytes are both zero, so a single zero between other bytes stays a literal.

Source: OpenZFS `module/zfs/zle.c`, `module/zfs/zio_compress.c`. A comment in the first file gives
another formula for the zero runs; the table is what its code computes.

---

## LZJB

LZJB is a byte-oriented dictionary code. The input is a sequence of groups: one control byte and
then up to eight items. The bits of the control byte, from the least significant up, say what the
items are:

| Bit | Item | Output |
|---|---|---|
| 0 | One byte | That byte |
| 1 | Two bytes, a copy | Bytes that came out before, as below |

The two bytes of a copy are one big-endian 16-bit number:

| Bits | Field | Meaning |
|---|---|---|
| 15:10 | Length | Number of bytes to copy, minus 3: 3 to 66 bytes |
| 9:0 | Distance | How far back in the output the copy begins: 1 to 1,023 bytes |

Decoding:

1. While fewer than LSIZE bytes have come out: if all eight bits of the current control byte are
   used, or at the start, read a new control byte. Take its next bit.
2. For a 0 bit copy one byte from the input to the output.
3. For a 1 bit read the two bytes. Copy Length + 3 bytes from Distance bytes before the output
   position, one at a time in rising order, so that a copy may read bytes that it wrote itself. When
   the output reaches LSIZE bytes the copy ends, even if its length is not used up.
4. When LSIZE bytes have come out, stop. Unused bits of the control byte mean nothing, and what is
   left of the input is padding.

Decoder checks:

- every byte taken from the input is inside it. OpenZFS does not check this; a decoder MUST;
- Distance is at most the number of bytes that have come out. OpenZFS fails the block otherwise;
- Distance is not 0. OpenZFS's decoder accepts 0, which would copy bytes of the output that were not
  written yet. Its writer never stores it, and a decoder MUST reject it.

Encoding: any sequence of groups that decodes to the block is valid. A writer MUST NOT store a
distance of 0 and SHOULD NOT store a copy that runs past LSIZE. OpenZFS looks for copies through a
table of 1,024 recent positions, and stores the last 65 bytes of a block as literals.

Source: OpenZFS `module/zfs/lzjb.c`.

---

## Summarized By

None
