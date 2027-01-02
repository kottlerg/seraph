# ZFS Vdev Labels and Uberblocks

The structures at the fixed places of every pool member: the four labels, the configuration nvlist
and its encodings, and the uberblocks a pool is opened from.

---

## Label Positions

A leaf vdev is one member device or file. Its **usable size** is its actual size in bytes rounded
down to a multiple of 262,144 (0x40000), the size of one label. Bytes past the usable size are never
read or written.

Each leaf holds four labels of 262,144 bytes. With `P` the usable size in bytes:

| Label | Device byte offset |
|---|---|
| 0 | 0 |
| 1 | 0x40000 |
| 2 | `P` - 0x80000 |
| 3 | `P` - 0x40000 |

- All four carry the same information. A writer updates them in two groups, labels 0 and 2 and then
  labels 1 and 3, so that one group is whole at any moment;
  [transaction-groups.md](transaction-groups.md) has the order.
- Labels 2 and 3 move when the device's size changes. A reader computes their place from the size
  the device has now. After a device grew, the old places hold stale labels and the new ones hold
  nothing valid until a writer fills them (§ Writing Uberblocks).
- The smallest leaf OpenZFS opens has a usable size of 67,108,864 bytes (64 MiB). It reports a
  smaller one as too small.

Source: OpenZFS `include/sys/vdev_impl.h`, `include/sys/fs/zfs.h`, `module/zfs/vdev_label.c`,
`module/zfs/vdev.c`.

---

## The Allocatable Range

| Device bytes | Size | Use |
|---|---|---|
| 0x0 to 0x7FFFF | 524,288 | Labels 0 and 1 |
| 0x80000 to 0x3FFFFF | 3,670,016 | Boot reserve |
| 0x400000 to `P` - 0x80001 | `P` - 4,718,592 | Allocatable range |
| `P` - 0x80000 to `P` - 1 | 524,288 | Labels 2 and 3 |

- The boot reserve (3.5 MiB) is never allocated and holds nothing the pool depends on. A boot loader
  MAY be stored there. Its content is opaque to a reader, and a writer MUST leave it unchanged. The
  one exception is a RAID-Z vdev being expanded, whose leaves use it as scratch space (out of
  scope; § The Uberblock, field `ub_raidz_reflow_info`).
- An L2ARC device keeps its own header at device offset 0x400000 (out of scope).

**Mapping a DVA.** A DVA names a top-level vdev and an offset in it
([block-pointers.md](block-pointers.md)). The offset field is in 512-byte units and counts from the
start of the allocatable range. When the top-level vdev is a single disk or file:

    device byte offset = (DVA offset field * 512) + 0x400000

The same shift applies to every read or write of a leaf that is not a label access, so a mirror's
children each hold a block at that same device offset. RAID-Z and dRAID first map the vdev offset to
a child and an offset in it (out of scope), and the shift applies to that child offset.

**Size checks.** The allocatable size recorded for a top-level vdev is `asize` in its configuration
(§ Vdev Tree Keys), in bytes. For a single leaf:

- The size computed from the device, `P` - 4,718,592, MAY be larger than `asize`: the device grew
  and the pool has not taken the space. Only offsets below `asize` hold allocations. A writer that
  takes the space raises `asize` in the labels.
- It MUST NOT be smaller than `asize` rounded down to a multiple of `1 << metaslab_shift`. OpenZFS
  refuses such a device: it has shrunk below its metaslabs.
- A DVA whose end passes `asize` is damage.

Source: OpenZFS `include/sys/vdev_impl.h`, `include/sys/fs/zfs.h`, `module/zfs/vdev.c`,
`module/zfs/zio.c`, `module/zfs/vdev_raidz.c`.

---

## Label Regions

| Offset | Size | Region | Content |
|---|---|---|---|
| 0x00000 | 8,192 | Blank | Nothing. Left for a disk label or boot sector |
| 0x02000 | 8,192 | Boot environment | § The Boot Environment Block |
| 0x04000 | 114,688 | Configuration | § The Configuration Region |
| 0x20000 | 131,072 | Uberblock ring | § The Uberblock Ring |

Total size: 262,144 bytes.

- No writer of the pool writes the blank region, in any label. A writer MUST leave it unchanged and
  a reader MUST NOT interpret it. It carries no checksum.
- Every other region, and within the ring every slot, ends with the trailer of
  § The Embedded Checksum.

Source: OpenZFS `include/sys/vdev_impl.h`, `module/zfs/vdev_label.c`.

---

## The Embedded Checksum

The last 40 bytes of a checksummed region are its trailer. `S` is the size of the region in bytes:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| `S` - 0x28 | 8 | Magic | 0x0210DA7AB10C7A11, in the writer's native byte order |
| `S` - 0x20 | 32 | Checksum | Four 64-bit words, in the writer's native byte order |

The checksum is SHA-256 over the whole region, trailer included, with its digest arranged in four
64-bit words as [checksums.md](checksums.md) defines. No other algorithm is used in a label,
whatever the pool's properties are. While the sum is computed the checksum field holds the
**verifier** in place of the checksum:

| Word | Verifier value |
|---|---|
| 0 | The byte offset of the region's first byte on the device |
| 1, 2, 3 | 0 |

The offset is absolute on the leaf, not relative to the label. It includes the label's own position,
so the same content has a different checksum in each of the four labels, and a region copied to
another place does not verify.

| Region | `S` | Region's device offset |
|---|---|---|
| Boot environment | 0x2000 | label + 0x2000 |
| Configuration | 0x1C000 | label + 0x4000 |
| One uberblock slot | Slot size | label + 0x20000 + slot index * slot size |
| The whole ring, when a label is initialised | 0x20000 | label + 0x20000 |

**To compute** (a writer):

1. Fill the region up to the trailer. Bytes that carry nothing are zero.
2. Store the magic and the verifier in the trailer, in native byte order.
3. Compute SHA-256 over the `S` bytes.
4. Store the four words over the verifier, in native byte order.

**To verify** (a reader):

1. Read all `S` bytes. Read the magic in the reader's byte order.
2. If it equals 0x117A0CB17ADA1002, the magic with its bytes reversed, the region was written in the
   other byte order: note it as swapped.
3. Save the four checksum words, and store the verifier in their place. In a swapped region store
   the verifier with the bytes of each word reversed, as its writer had it.
4. Compute SHA-256 over the `S` bytes as they now are. Nothing but the trailer is changed for this,
   whatever the byte order.
5. In a swapped region, reverse the bytes of each saved word.
6. The region is valid when the four words are equal to the saved ones.

- A magic that matches in neither byte order means the region is not valid. OpenZFS makes no
  separate test of it: it computes the sum as for an unswapped region, and the comparison then
  fails.
- A region that does not verify holds nothing. The reader goes on to the next copy; it is an error
  only when no copy is left.
- A whole region is the unit of reading and writing. One sector of it cannot be checked alone.

Source: OpenZFS `include/sys/zio.h`, `module/zfs/zio_checksum.c`, `module/zfs/vdev_label.c`,
`module/zfs/sha2_zfs.c`. The algorithm: FIPS 180-4, SHA-256.

---

## The Boot Environment Block

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x0000 | 8 | Version | Content version, big-endian |
| 0x0008 | 8,144 | Payload | By the version |
| 0x1FD8 | 40 | Trailer | § The Embedded Checksum |

Total size: 8,192 bytes.

| Version | Payload |
|---|---|
| 0 | Text, ended by a NUL. It is the environment block of the GRUB boot loader. A reader treats the payload's last byte as NUL whatever it holds |
| 1 | An nvlist in the XDR encoding, stream header included (§ The XDR Encoding). The bytes after it are zero (unobserved) |

The keys of a version 1 list that OpenZFS names (unobserved). A reader MUST keep any other:

| Key | Type | Meaning |
|---|---|---|
| `version` | uint64 | Repeats the content version, 1 |
| `grub:envmap` | string | The GRUB environment |
| `freebsd:bootonce`, `illumos:bootonce`, `linux:bootonce` | string | The dataset to boot once |
| `freebsd:bootonce-used`, `illumos:bootonce-used`, `linux:bootonce-used` | See below | The boot-once dataset already used |
| `freebsd:nvstore`, `illumos:nvstore`, `linux:nvstore` | nvlist | A store of variables for the boot loader |

Not established: the type of the three `bootonce-used` keys. The pinned source names them and has no
code that reads or writes them.

A reader:

1. Takes the first copy whose checksum is valid, from any label of any leaf. All copies are written
   to be the same. OpenZFS does not look for the newest.
2. Decodes it by its version.
3. When the first word is the number 0x000002F5B007B10C in either byte order, the block is the boot
   header of an old writer, and the environment is empty. Four 8-byte words in the writer's byte
   order stand there: that number, 1, 0x80000 and 0x380000, the last two being the offset and the
   size in bytes of the boot reserve of § Label Regions.
4. For any other version, and for a version 1 payload that does not decode: when byte 0 of the block
   is zero, the environment is empty. Otherwise the block holds from byte 0 a NUL-terminated string,
   a boot-once command of older FreeBSD loaders (unobserved).

Step 3 is not in OpenZFS, which takes a little-endian boot header for a boot-once string.

A writer writes the same block to all four labels of every leaf it can write, outside any
transaction group. An encoded version 1 list MUST be smaller than 8,144 bytes. A new label gets a
block of zeros with a valid checksum, which reads as version 0 with an empty text.

The pool does not depend on this block. A reader of data ignores it, and a writer MUST preserve it
unless it was asked to change it.

Source: OpenZFS `include/sys/vdev_impl.h`, `include/sys/zfs_bootenv.h`,
`include/os/linux/zfs/sys/zfs_bootenv_os.h`, `include/os/freebsd/zfs/sys/zfs_bootenv_os.h`,
`lib/libzfsbootenv/lzbe_device.c`, `lib/libzfsbootenv/lzbe_pair.c`, `module/zfs/vdev_label.c`. The
boot header: older pools, observed.

---

## The Configuration Region

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00000 | 114,648 | Configuration | An nvlist in the XDR encoding, stream header included, then zeros |
| 0x1BFD8 | 40 | Trailer | § The Embedded Checksum |

Total size: 114,688 bytes.

- The encoded list with its stream header and terminator MUST fit in 114,648 bytes. There is no
  length field: the decoder stops at the list's terminator and ignores the bytes after it.
- OpenZFS refuses to create a pool or add a device whose list does not fit. When a list outgrows the
  region later, its commit leaves the region unwritten and continues. A writer SHOULD refuse, before
  the commit, a change that would make the list too long.
- The writer's list carries the unique-name flag (§ The nvlist Model). Pairs are found by name;
  their order carries nothing.

Source: OpenZFS `include/sys/vdev_impl.h`, `module/zfs/vdev_label.c`.

---

## The nvlist Model

An **nvlist** is an ordered list of pairs with a version and a flags word. A **pair** has a name, a
type number, an element count and a value. Two encodings exist, and a stream states which one it
uses.

| Property | Value |
|---|---|
| Version | 0. It is the only one |
| Flags, bit 0 (0x1) | Names are unique in this list |
| Flags, bit 1 (0x2) | Each combination of name and type is unique in this list |
| Flags, other bits | 0 |

- With bit 0 set, a decoder that meets a name a second time lets the later pair replace the earlier.
  With bit 1 it does so when name and type are both equal. With neither, duplicates are kept. A
  writer MUST NOT emit duplicates in a list that has a flag set.
- A name is a byte string without NUL, of at most 32,766 bytes.
- A lookup names a type too. OpenZFS treats a known key that holds another type as absent, so a
  writer MUST use the exact type each key table gives.

Every type, with its number and its **native size**, the size its value takes in the native encoding
and in the decoded-size field of the XDR encoding. `n` is the element count, `L` a string's length
without its NUL:

| Number | Type | Element count | Native size in bytes |
|---|---|---|---|
| 1 | boolean: presence alone, no value | 0 | 0 |
| 2 | byte | 1 | 1 |
| 3 | int16 | 1 | 2 |
| 4 | uint16 | 1 | 2 |
| 5 | int32 | 1 | 4 |
| 6 | uint32 | 1 | 4 |
| 7 | int64 | 1 | 8 |
| 8 | uint64 | 1 | 8 |
| 9 | string | 1 | `L` + 1 |
| 10 | byte array | `n` | `n` |
| 11 | int16 array | `n` | 2`n` |
| 12 | uint16 array | `n` | 2`n` |
| 13 | int32 array | `n` | 4`n` |
| 14 | uint32 array | `n` | 4`n` |
| 15 | int64 array | `n` | 8`n` |
| 16 | uint64 array | `n` | 8`n` |
| 17 | string array | `n` | 8`n` + the sum of (`L` + 1) over the strings |
| 18 | time: signed nanoseconds, 64 bits | 1 | 8 |
| 19 | nvlist | 1 | 24 |
| 20 | nvlist array | `n` | 32`n` |
| 21 | boolean value: 0 or 1 | 1 | 4 |
| 22 | int8 | 1 | 1 |
| 23 | uint8 | 1 | 1 |
| 24 | boolean array: each 0 or 1 | `n` | 4`n` |
| 25 | int8 array | `n` | `n` |
| 26 | uint8 array | `n` | `n` |
| 27 | double: IEEE 754, 64 bits | 1 | 8 |

Observed pools hold the types 1, 5, 7 to 10 and 19 to 21: 5, 7 and 21 in the native encoding only,
and 10 and 20 in the XDR encoding only. Every other type: (unobserved).

Number 0 is not a valid type. OpenZFS's kernel module rejects number 27, so a writer MUST NOT store
it in a pool. An array's element count MAY be 0.

Source: OpenZFS `include/sys/nvpair.h`, `module/nvpair/nvpair.c`.

### The Stream Header

Both encodings begin with the same four bytes. They occur once, at the start of the outermost list.

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x0 | 1 | Encoding | 0 native, 1 XDR |
| 0x1 | 1 | Byte order | 1 when the writer's machine was little-endian, 0 when big-endian |
| 0x2 | 2 | Reserved | 0 |

A reader refuses any other encoding value. For XDR it ignores the byte-order field, because the
encoding fixes the order. For native the field gives the byte order of everything that follows.

Source: OpenZFS `module/nvpair/nvpair.c`.

---

## The XDR Encoding

Every integer is big-endian. Every item starts at a multiple of 4 bytes from the start of the
stream. Below, `pad4(x)` is `x` rounded up to a multiple of 4 and `align8(x)` is `x` rounded up to a
multiple of 8. Padding bytes are zero.

A stream is, in order: the stream header (4 bytes), then one list. A list is:

| Order | Size | Item |
|---|---|---|
| 1 | 4 | Version, 0 |
| 2 | 4 | Flags |
| 3 | Varies | The pairs, one after the other |
| 4 | 8 | Terminator: zeros. It stands where the two size fields of a next pair would be |

A pair is:

| Order | Size | Item |
|---|---|---|
| 1 | 4 | Encoded size |
| 2 | 4 | Decoded size |
| 3 | 4 | Name length `N` in bytes, without a NUL |
| 4 | `pad4(N)` | Name, without a NUL, padded |
| 5 | 4 | Type number |
| 6 | 4 | Element count |
| 7 | Varies | Value |

### Values

"Encoded value size" is what the value adds to the encoded-size field:

| Types | Value bytes | Encoded value size |
|---|---|---|
| boolean | None | 0 |
| byte, int8, uint8 | One 4-byte integer, 0 to 0xFF: the value's 8 bits, zero-extended | 4 |
| int16, uint16 | One 4-byte integer, 0 to 0xFFFF: the value's 16 bits, zero-extended | 4 |
| int32, uint32, boolean value | One 4-byte integer | 4 |
| int64, uint64, time | One 8-byte integer, high half first | 8 |
| double | The 8 bytes of the IEEE 754 value, big-endian | 8 |
| string | Length `L` (4 bytes), then the bytes, padded to `pad4(L)` | 4 + `pad4(L)` |
| byte array | The `n` bytes packed, padded to `pad4(n)`. No count is repeated | `pad4(n)` |
| int8, uint8, int16, uint16, int32, uint32 and boolean arrays | The count `n` again (4 bytes), then each element as its scalar, 4 bytes each | 4 + 4`n` |
| int64 and uint64 arrays | The count `n` again (4 bytes), then 8 bytes each | 4 + 8`n` |
| string array | Each string as above, one after the other. No count is repeated | The sum of (4 + `pad4(L)`) |
| nvlist | One list: version, flags, pairs, terminator. No stream header | The list's size |
| nvlist array | `n` such lists, one after the other. No count is repeated | The sum of the lists' sizes |

- A negative int8 or int16 is zero-extended, not sign-extended: -1 as int16 is 0x0000FFFF. The Linux
  module rejects any value above 0xFF or 0xFFFF there.
- A byte array and a uint8 array differ: the first is packed, the second takes 4 bytes an element.
- An array of 0 elements has no value bytes at all, not even the repeated count. For the array types
  that repeat a count, the encoded size still includes the 4 bytes of that count. The encoded size
  of such a pair is thus 4 more than the bytes the pair takes.

### The Two Size Fields

    encoded size = 20 + pad4(N) + encoded value size
    decoded size = align8(16 + N + 1) + align8(native size of the value)

- The encoded size counts the whole pair, both size fields included. A list's own size, for a pair
  that holds one, is 16 (version, flags and terminator) plus the encoded sizes of its pairs.
- The decoded size is the size of the pair in the native encoding, which
  § The Native Encoding lays out. For a nested list it counts only the 24 bytes of its header, and
  for an nvlist array 32 bytes an element, never the nested pairs.
- OpenZFS ignores the encoded size when it reads, and requires the decoded size to be exact. A
  writer MUST compute both.
- A uint64 pair named `version` has the encoded size 36 and the decoded size 32.

### Decoding

1. Check the stream header. Read the version and the flags.
2. Read the two size fields. When the decoded size is 0, the list ends here.
3. Check the decoded size against its bounds. Read the name length, the name, the type and the
   element count, and check them.
4. Read the value by its type and count. Recurse for each nested list, which starts at its version
   and ends with its own terminator.
5. Check that the decoded size equals the one computed from the name and the value. Go to 2.

Checks before a value is used. Each failure makes the whole stream invalid:

| Value | Requirement |
|---|---|
| Any read | Lies inside the buffer |
| Version of every list | 0. OpenZFS tests it neither in the outermost list nor in a nested one |
| Decoded size | At least 24. At most 24 + 2`R` + `pad4(R / 4)` with the division rounded down, where `R` is the count of bytes left after the two size fields less 20, or 0 if that is negative. Equal to the computed size |
| Name and each string | The length is inside the buffer, no byte is NUL, the padding is zero |
| Type | In the table of § The nvlist Model |
| Element count | 0 for boolean, 1 for the other scalar types, for string and for nvlist. The native size it gives is at most 2,147,483,647 and fits the decoded size |
| Repeated count | Equal to the element count |
| boolean value and boolean array elements | 0 or 1 |
| byte, int8, uint8 and their counted arrays; int16, uint16 and their arrays | At most 0xFF; at most 0xFFFF |
| Nesting | OpenZFS's kernel module decodes at most 20 levels of lists inside the outermost one. A writer MUST stay within that |
| Whole stream | At most 2,147,483,647 bytes |

- The upper bound on the decoded size protects a decoder that allocates by it. A correct pair always
  meets it. A decoder that does not allocate by the field needs only the equality.
- A reader MUST walk a pair field by field and MUST NOT skip it by its encoded size, because of the
  empty arrays above.
- OpenZFS reads a repeated count without comparing it to the element count; its own writer always
  makes them equal.
- OpenZFS requires the buffer that holds the stream to be aligned to 4 bytes in memory.

Source: OpenZFS `module/nvpair/nvpair.c`, `module/os/linux/spl/spl-xdr.c`. Integer and string forms:
RFC 4506, sections 4.1 to 4.11.

---

## The Native Encoding

A native stream is, in order: the stream header (4 bytes, § The Stream Header), the version (4
bytes), the flags (4 bytes), the pairs, and 4 zero bytes as the terminator. Every integer is in the
byte order the stream header names. Nothing is padded to an alignment from the start of the stream:
the first pair starts at stream offset 12, and the alignments below count from the start of the
pair.

A pair, with `Z` the name's length with its NUL:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x0 | 4 | Size | Size of the pair in bytes: `align8(16 + Z) + align8(native size of the value)` |
| 0x4 | 2 | Name size | `Z`, signed |
| 0x6 | 2 | Reserved | Not used. A reader ignores it |
| 0x8 | 4 | Element count | As in the XDR encoding |
| 0xC | 4 | Type number | § The nvlist Model |
| 0x10 | `Z` | Name | With its NUL |
| `align8(16 + Z)` | Varies | Value | Then padding to a multiple of 8 |

The value, whose length before padding is the native size of § The nvlist Model:

| Types | Value bytes |
|---|---|
| boolean | None |
| Scalars, time, double | The value in its own width. A boolean value is a 4-byte integer |
| string | The bytes and a NUL |
| Arrays of scalars | The elements packed in their own width. No count is repeated. Boolean elements are 4 bytes each |
| string array | 8`n` zero bytes, then each string with its NUL, one after the other |
| nvlist | One 24-byte list header |
| nvlist array | 8`n` zero bytes, then `n` list headers of 24 bytes |

A list header inside a value:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 4 | Version | 0 |
| 0x04 | 4 | Flags | § The nvlist Model |
| 0x08 | 8 | Reserved | Written as 0. A reader ignores it |
| 0x10 | 4 | Reserved | A reader ignores it |
| 0x14 | 4 | Reserved | A reader ignores it |

Total size: 24 bytes.

The pairs of a nested list are not in its parent pair. They follow the whole parent pair in the
stream, and end with 4 zero bytes of their own. The version and the flags are not repeated there.
For an nvlist array the lists' pairs follow in element order, each ended by its own 4 zero bytes.
The parent list's next pair comes after the last of them.

A reader walks the stream from offset 12:

1. Read the 4-byte size. When it is 0, the current list ends; go back to the list that holds it, or
   finish.
2. Check the size: at least 24, and not above the bytes left.
3. Check the pair, then take the value.
4. For an nvlist or an nvlist array, read the nested pairs that follow the pair.
5. Go to 1.

Checks. Each failure makes the whole stream invalid:

| Value | Requirement |
|---|---|
| Name size | 1 or more. The name's last byte is its only NUL, and it lies inside the pair |
| Type and element count | As in § Decoding |
| Size | Exactly the computed size |
| string, string array | Each string has its NUL inside the pair |
| Boolean values | 0 or 1 |
| Version in a nested list header | 0 |
| Nesting | As in § Decoding |

OpenZFS reads a native stream only when its byte order is that of the running machine, and refuses
it otherwise. A reader that is to open a pool written on a machine of the other byte order MUST swap
the fields itself or treat the list as unreadable.

Source: OpenZFS `include/sys/nvpair.h`, `module/nvpair/nvpair.c`.

---

## Which Encoding Each Place Uses

| Place | Encoding OpenZFS writes |
|---|---|
| The configuration region of a label | XDR |
| The boot environment block, version 1 | XDR |
| The pool configuration object in the MOS, directory key `config` | XDR |
| The spare and L2ARC lists in the MOS, directory keys `spares` and `l2cache` | XDR |
| The FUID table of a file system | XDR |
| Extended attributes kept in a system attribute | XDR |
| The records of the pool history object | Native |

- Every one of these begins with the stream header, and OpenZFS decodes each by what the header
  says. A reader MUST do the same, and a writer SHOULD write the encoding of the table.
- The history object is thus the one place in the MOS where a reader needs the native decoder. In
  pools of version 4 to 15 its records are XDR.
- A packed nvlist object of the MOS holds its list from object offset 0. Its bonus buffer holds the
  length of the encoded list in bytes, one 64-bit word in native byte order. Object types are in
  [dmu.md](dmu.md), the directory keys in [dsl.md](dsl.md), the FUID table and system attributes in
  [zpl.md](zpl.md).

Source: OpenZFS `module/zfs/spa.c`, `module/zfs/spa_history.c`, `module/zfs/vdev_label.c`,
`module/zfs/zfs_fuid.c`, `module/zfs/zfs_sa.c`, `module/os/linux/zfs/zpl_xattr.c`. The older
encoding: older pools, observed.

---

## The Label Configuration

The configuration of a label describes the pool, the leaf that carries it, and the **one** top-level
vdev the leaf belongs to. It does not describe the other top-level vdevs. The full tree is assembled
from the labels of all members (§ Assembling a Pool), and replaced by the configuration in the MOS
once that is readable.

"Import" says what OpenZFS needs from a label to import the pool: **R** required, **C** required
when the condition in the last column holds, **O** optional. Presence, here and in § Vdev Tree Keys,
is what a writer MUST do. A reader MUST NOT refuse a label that lacks an optional key: pools of
older writers lack those that came later, `vdev_children`, `features_for_read`, `hostname`,
`errata`, `min_alloc` and `max_alloc` among them.

| Key | Type | Presence | Import | Meaning |
|---|---|---|---|---|
| `version` | uint64 | Always | R | Pool version ([features.md](features.md)) |
| `name` | string | Always | R | Pool name |
| `state` | uint64 | Always | R | § Pool States |
| `txg` | uint64 | Always | R | Transaction group whose commit wrote this label. 0 marks a label of a pool or device that never finished being created |
| `pool_guid` | uint64 | Always | R | Pool GUID. It is also the GUID of the root vdev |
| `top_guid` | uint64 | Always | R | GUID of the top-level vdev in `vdev_tree` |
| `guid` | uint64 | Always | R | GUID of the leaf that carries the label. Not 0 |
| `vdev_children` | uint64 | Always | O | Number of top-level slots in the pool, holes included. Without it missing top-level vdevs cannot be noticed from the labels |
| `hole_array` | uint64 array | When the pool has holes | C | The slot numbers that are holes. Needed when there are any |
| `vdev_tree` | nvlist | Always | R | The top-level vdev and everything below it (§ Vdev Tree Keys) |
| `features_for_read` | nvlist | Always | C | Names of active features needed to read the MOS, each a boolean without value ([features.md](features.md) § Features Named in the Label). Required at version 5000. It MAY be empty |
| `hostid` | uint64 | When the writer's host id is not 0 | O | Host id of the last writer, a 32-bit value |
| `hostname` | string | Always | C | Host name of the last writer. Needed when `hostid` is present |
| `errata` | uint64 | Always | O | Number of a known defect of older writers found in the pool, 0 for none; 1 to 4 are assigned |
| `min_alloc` | uint64 | Always | O | Smallest allocation in bytes that any data vdev can make. 0x7FFFFFFF when not computed yet |
| `max_alloc` | uint64 | Always | O | Largest of the data vdevs' smallest allocations, in bytes. 0 when not computed yet |
| `comment` | string | When the pool property is set | O | Free text |
| `compatibility` | string | When the pool property is set | O | Names of compatibility files ([features.md](features.md) § Compatibility Files) |
| `is_spare` | uint64 | 1 on a leaf that is a hot spare in use, else absent | O | |
| `is_log` | uint64 | 1 on a leaf of a log vdev, else absent | O | |
| `split_guid` | uint64 | While a mirror half is split off into a new pool | C | GUID of the pool the leaf was split from. That pool no longer owns the leaf |
| `create_txg` | uint64 | In the first label of a new device only | O | Transaction group of the creation |

- A reader ignores a key it does not know. A label is rewritten from the pool's state, not edited,
  so a writer SHOULD carry over unknown keys it read; OpenZFS does not.
- `min_alloc` and `max_alloc` are informative. A reader takes the sizes from the vdev tree.
- A label names no special or dedup role. That role is the entry `org.zfsonlinux:allocation_bias` of
  the top-level vdev's ZAP in the MOS ([space-maps.md](space-maps.md) § Per-Vdev ZAPs), so a reader
  learns it only from the open MOS.
- The spare and L2ARC devices of the pool are not in its members' labels (§ Spare and L2ARC Labels).

Source: OpenZFS `include/sys/fs/zfs.h`, `module/zfs/spa_config.c`, `module/zfs/vdev_label.c`,
`module/zfs/vdev.c`, `module/zfs/spa.c`, `lib/libzutil/zutil_import.c`.

### The Configuration in the MOS

The object under the MOS directory key `config` holds a configuration with the same keys and these
differences:

- `vdev_tree` is the root vdev with every top-level vdev as a child, in slot order.
- `top_guid`, `guid`, `is_spare` and `is_log` are absent at the top level.
- `com.delphix:has_per_vdev_zaps` (boolean) is present. Its absence means a writer that did not know
  the per-vdev ZAPs wrote last.
- `splitcfg` (nvlist) is present during a split (out of scope).
- Vdev entries also hold the keys marked "MOS" in § Vdev Tree Keys.

Source: OpenZFS `module/zfs/spa_config.c`, `module/zfs/spa.c`.

---

## Vdev Tree Keys

A vdev entry is an nvlist. Its `type` is one of:

| `type` | Position | Meaning |
|---|---|---|
| `root` | Root, MOS only | The pool |
| `disk`, `file` | Leaf | A block device; a file used as a device. Their labels are the same |
| `mirror` | Top-level | Each child holds all the data |
| `replacing`, `spare` | Interior, or top-level | A mirror formed while a device is replaced, or while a hot spare stands in |
| `raidz` | Top-level | RAID-Z (out of scope) |
| `draid` | Top-level | dRAID (out of scope) |
| `dspare` | Leaf | A spare distributed over a dRAID vdev (out of scope). It has no device and no label |
| `indirect` | Top-level | A removed data vdev. Its offsets map to other vdevs (out of scope). It has no device and no label |
| `hole` | Top-level | An empty slot, left by a removed log vdev |
| `missing` | Top-level | A slot no label was found for. A reader makes it; it is not written |

A reader refuses a tree with a type it does not know. `log` and `l2cache` are never types: a log
vdev is a `disk`, `file` or `mirror` with `is_log` set to 1.

Keys of every vdev entry:

| Key | Type | Presence | Meaning |
|---|---|---|---|
| `type` | string | Required | Above |
| `id` | uint64 | Required | Position among the parent's children, from 0. For a top-level vdev it is the slot number that DVAs name. A tree whose `id` and position differ is refused |
| `guid` | uint64 | Required | GUID, unique in the pool |
| `children` | nvlist array | Required on a vdev that is not a leaf | The children, in order |
| `create_txg` | uint64 | When not 0 | Transaction group the vdev was added in |
| `DTL` | uint64 | When the vdev has one | MOS object of the dirty time log, the transaction groups the leaf lacks ([space-maps.md](space-maps.md) § Other Space Maps). On leaves |
| `expansion_time` | uint64 | When not 0 | Time of the last growth, in seconds since 1970 |

Keys of a top-level vdev:

| Key | Type | Presence | Meaning |
|---|---|---|---|
| `ashift` | uint64 | Always | Base-2 logarithm of the sector size. 9 to 16 |
| `asize` | uint64 | Always | Allocatable size in bytes. Of a RAID-Z or dRAID vdev it is the sum over the children |
| `metaslab_shift` | uint64 | Always | Base-2 logarithm of the metaslab size in bytes ([space-maps.md](space-maps.md) § Metaslabs) |
| `metaslab_array` | uint64 | Always | MOS object that lists the metaslabs' space maps ([space-maps.md](space-maps.md) § The Metaslab Array). 0 on a vdev that was just added, until the next commits prepare it |
| `min_alloc` | uint64 | Always | Smallest allocation in bytes: `1 << ashift`, and for dRAID that times the data disks of a group |
| `is_log` | uint64 | Always | 1 for a log vdev, else 0. 1 is valid from pool version 7 |
| `non_allocating` | uint64 | 1 when set, else absent | No new allocation is made here |
| `removing` | uint64 | 1 when set, else absent | The vdev is being emptied. Never written for a log vdev |
| `com.delphix:indirect_object` | uint64 | When not 0 | MOS object of the mapping of a vdev that is removed or being removed (out of scope) |
| `com.delphix:indirect_births` | uint64 | When not 0 | MOS object of the mapping's birth times (out of scope) |
| `com.delphix:prev_indirect_vdev` | uint64 | When there is one | Slot number of the vdev removed before this one |

An absent `is_log` means 0, and an absent `min_alloc` means `1 << ashift` on a vdev that is not a
dRAID. Older writers left both out.

Keys of a leaf, all optional:

| Key | Type | Meaning |
|---|---|---|
| `path` | string | Device path on the last writer. A hint, not an identity |
| `devid` | string | Device identifier from the operating system. A hint |
| `phys_path` | string | Physical location. A hint |
| `vdev_enc_sysfs_path` | string | Enclosure slot's path. A hint |
| `fru` | string | Replaceable unit's name. A hint |
| `whole_disk` | uint64 | 1 when the pool was given the whole disk and partitioned it, 0 when not. Absent when unknown |
| `not_present` | uint64 | 1 when the device was absent at the last import |
| `is_spare` | uint64 | 1 on a hot spare in use |
| `unspare` | uint64 | 1 when a spare is to be detached after the resilver |
| `offline` | uint64 | 1 when an administrator took the device out. Do not read or write it |
| `faulted` | uint64 | 1 when the device is faulted |
| `degraded` | uint64 | 1 when the device is degraded |
| `removed` | uint64 | 1 when the device was removed |
| `aux_state` | string | Why it is faulted or degraded: `err_exceeded` or `external` |
| `resilver_txg` | uint64 | Transaction group in which the device was attached. Present until the resilver that fills the device is finished |
| `rebuild_txg` | uint64 | The same for a sequential rebuild |
| `is_hole` | uint64 | 1 on a `hole` entry |
| `orig_guid` | uint64 | The leaf's GUID before a split gave it a new one. During a split only |

- The five hint strings are also written for interior vdevs that have them.
- A fault recorded as `faulted` with `aux_state` equal to `external` was set by an administrator,
  and the device stays out of use after an import. OpenZFS ignores `faulted` with any other reason
  when it opens a pool, and tries the device again.
- A reader MUST NOT treat a leaf with `DTL`, `resilver_txg` or `rebuild_txg` as complete: some of
  its blocks are stale. Their checksums show it.
- A `hole` entry is valid from pool version 19.

Keys of RAID-Z and dRAID, for recognition only (out of scope):

| Key | Type | On | Meaning |
|---|---|---|---|
| `nparity` | uint64 | `raidz`, `draid` | Parity devices, 1 to 3. It MAY be absent from a RAID-Z vdev below pool version 3, and is then 1 |
| `raidz_expanding` | boolean | `raidz` | Present while the vdev is being expanded |
| `raidz_expand_txgs` | uint64 array | `raidz` | Transaction groups at which expansions finished, oldest first. When present, blocks of different ages have different widths |
| `draid_ndata`, `draid_nspares`, `draid_ngroups` | uint64 | `draid` | Data disks in a group, distributed spares, groups |
| `top_guid`, `spareid` | uint64 | `dspare` | The dRAID vdev it belongs to, and its index there |

Keys that only the configuration in the MOS has:

| Key | Type | On | Meaning |
|---|---|---|---|
| `com.delphix:vdev_zap_top` | uint64 | Top-level | MOS object of the top-level vdev's ZAP |
| `com.delphix:vdev_zap_leaf` | uint64 | Leaf | MOS object of the leaf's ZAP |
| `com.klarasystems:vdev_zap_root` | uint64 | `root` | MOS object of the root vdev's ZAP |
| `com.datto:resilver_defer` | boolean | Leaf | A resilver of the device waits for the running one |

Checks before use, for a top-level vdev that has a device:

- `ashift` is 9 to 16. OpenZFS tests this only when it opens a device that has no `asize` yet.
- `asize` is not 0, and when `metaslab_array` is not 0, `metaslab_shift` is at least `ashift` and
  below 64. OpenZFS does not test these; they follow from what the values mean.
- A device whose sector size is larger than `1 << ashift` cannot do the vdev's smallest writes.
  OpenZFS refuses to attach one.

Source: OpenZFS `include/sys/fs/zfs.h`, `module/zfs/vdev_label.c`, `module/zfs/vdev.c`,
`module/zfs/vdev_raidz.c`, `module/zfs/vdev_draid.c`, `module/zfs/spa.c`.

---

## Pool States

| `state` | Name | Meaning |
|---|---|---|
| 0 | Active | The pool is in use, or its host stopped without exporting it |
| 1 | Exported | The pool was exported cleanly |
| 2 | Destroyed | The pool was destroyed. Its content is still there, and OpenZFS can import it on request (unobserved) |
| 3 | Spare | The label is that of an unused hot spare |
| 4 | L2ARC | The label is that of an L2ARC device (unobserved) |

Higher numbers never reach the disk. A reader that meets one treats the label as not valid.

**Export.** The label of an exported pool is a full label. The export marks every top-level vdev
changed, so that each leaf's four labels are rewritten, with `state` 1; a destroy does the same with
`state` 2. All other keys and the uberblock keep their usual form. An export can
commit another transaction group after the one that sets the state
([transaction-groups.md](transaction-groups.md) § Exporting a Pool), so the `txg` of an exported
label can be below the newest uberblock's.

**Import for writing.** An import marks every top-level vdev changed, so the labels of all members
are rewritten with `state` 0 and the `hostid` and `hostname` of the importing host. A writer MUST do
the same. A read-only import writes nothing and leaves the state as it is.

An active state does not mean that a host is using the pool now, and only the multihost protocol
(§ Multihost Activity) can tell.

Source: OpenZFS `include/sys/fs/zfs.h`, `module/zfs/spa.c`, `module/zfs/spa_config.c`,
`lib/libzutil/zutil_import.c`.

### Host Id and Host Name

`hostid` is the 32-bit identifier of the last writing host, in a uint64. 0 and absent both mean
unknown. `hostname` is for messages only.

- The OpenZFS import command refuses a pool whose `state` is not exported and whose `hostid` differs
  from the importing host's, unless the user forces the import. It takes the host id from the MOS
  configuration, or from the label when that has none, and counts an absent one as 0.
- When OpenZFS opens a pool it has on its own list of pools, rather than by import, it refuses the
  pool if the MOS configuration's `hostid` and its own are both non-zero and differ.
- With multihost protection on, the host id decides whether the activity check is skipped
  (§ Multihost Activity).

Source: OpenZFS `module/zfs/spa.c`, `module/zfs/spa_config.c`, `cmd/zpool/zpool_main.c`.

---

## Spare and L2ARC Labels

An unused hot spare and every L2ARC device carry a short configuration:

| Key | Type | On | Meaning |
|---|---|---|---|
| `version` | uint64 | Both | Pool version |
| `state` | uint64 | Both | 3 for a spare, 4 for L2ARC |
| `guid` | uint64 | Both | The device's GUID |
| `ashift` | uint64 | L2ARC | Base-2 logarithm of its sector size |
| `path`, `devid`, `phys_path` | string | Both | Hints, when known |

- The label has no `pool_guid`, no `txg` and no `vdev_tree`. It does not say which pool the device
  serves, and a spare MAY serve several pools.
- The pool's lists are in the MOS, under the directory keys `spares` and `l2cache`. Each object is a
  packed nvlist with one key, also `spares` or `l2cache`, an nvlist array with one vdev entry per
  device: the keys of § Vdev Tree Keys without `id` and without the top-level keys. An L2ARC entry
  has `ashift` as well. The array MAY be empty. A device is matched to its entry by `guid`.
- A spare in use is a leaf below a `spare` vdev. It then carries the full label of the pool it
  serves, with `state` 0 and `is_spare` 1. It gets its short label back when it is released.
- OpenZFS accepts an auxiliary device when its label verifies, its `version` is a supported one, its
  `guid` is the one expected and `state` is present.
- The uberblock ring of such a label holds no uberblock to open a pool from. OpenZFS writes the
  pool's uberblock there once, when the device is part of the pool's creation. A reader MUST NOT
  select an uberblock from a device whose `state` is 3 or 4.
- A distributed spare of a dRAID vdev has no label.

Source: OpenZFS `module/zfs/vdev_label.c`, `module/zfs/vdev.c`, `module/zfs/spa.c`,
`module/zfs/vdev_draid.c`.

---

## Reading One Device's Configuration

1. Compute the four label offsets from the device's size. A device under 64 MiB is not a member.
2. Read the configuration region of each label. Keep those that verify and whose nvlist decodes.
3. For a device whose `state` is 3 or 4, or whose label has no `txg` or has `txg` 0, take the first
   such label in label order.
4. Otherwise take the label with the greatest `txg` that is not above the limit, and the first of
   equals in label order. The limit is the transaction group of the uberblock in use, or none when
   no uberblock is chosen yet.
5. With no label left the device has no configuration.

- A label newer than the chosen uberblock belongs to a commit that did not complete. The limit of
  step 4 is what rejects it, and the two-group write order guarantees that an older label is still
  there.
- OpenZFS's user-space scan, which finds the devices, is looser: it does not verify the checksum,
  and takes the first label that decodes, has a non-zero `guid`, a `state` of at most 4, and for
  states 0 to 2 a non-zero `txg`. It uses the result only to propose a tree. The kernel module then
  reads the labels again by the steps above. A reader SHOULD verify the checksum in every case.

Source: OpenZFS `module/zfs/vdev_label.c`, `lib/libzutil/zutil_import.c`.

---

## Assembling a Pool

From the configurations of all devices found:

1. Set aside the devices whose `state` is 3 or 4. They are matched later, by `guid`, to the lists in
   the MOS.
2. Ignore a configuration without `pool_guid`, `top_guid` or `guid`, without `txg`, or with `txg` 0.
3. Group the rest by `pool_guid`. Each group is one pool. The name does not identify a pool: two
   pools MAY have the same name.
4. In a pool, group by `top_guid`. Of each top-level vdev take the `vdev_tree` of the configuration
   with the greatest `txg`. All leaves of one top-level vdev carry the same tree, so one readable
   leaf is enough to know its siblings.
5. Of the whole pool take `vdev_children` and `hole_array` from the configuration with the greatest
   `txg`.
6. Place each top-level vdev in the slot its `id` names. Drop one whose `id` is not below
   `vdev_children`: it is a stale member.
7. Give each empty slot an entry: type `hole` when `hole_array` lists it, else type `missing`, each
   with `id` the slot number and `guid` 0.
8. Put the slots under a root vdev with `type` `root`, `id` 0 and `guid` equal to `pool_guid`.
9. Replace each leaf's device by the one whose own `guid` was found there, whatever `path` says.

OpenZFS takes `version`, `name`, `state`, `comment`, `compatibility`, `hostid` and `hostname` from
the first top-level vdev it meets, without a rule for which that is. A reader SHOULD take them from
the configuration with the greatest `txg`.

The assembled tree is a proposal. It serves to read the uberblocks and the MOS. Then:

1. The configuration object in the MOS replaces it. Only the devices' current paths are kept.
2. Each leaf is checked against the replaced tree, as below.
3. The sum of all vdev GUIDs is compared to the uberblock's (§ The GUID Sum).

**Checking a leaf.** Its configuration is read with the chosen uberblock's transaction group as the
limit. The leaf is out of use, as if the device were absent, when any of these holds:

| Condition | Meaning |
|---|---|
| No configuration | The label is damaged or is not there |
| `split_guid` is this pool's GUID | The leaf was split off into another pool |
| `pool_guid` is missing, or differs from the MOS configuration's | The leaf belongs to another pool |
| `guid`, `top_guid` or `state` is missing | The label is damaged |
| `guid` is not the entry's GUID | Another device is in this place, with the exceptions below |

Exceptions to the last row: the leaf is accepted when the label's `vdev_tree` has an `orig_guid`
equal to the entry's GUID, or when the entry is itself a top-level vdev and its GUID equals the
label's `top_guid`. The second case occurs after the other half of a mirror was detached and before
the label was rewritten. While only the assembled tree exists, OpenZFS does not compare `pool_guid`,
and accepts a leaf on two looser conditions as well: the entry's GUID equals the label's `top_guid`,
or the GUID of the entry's top-level vdev equals the label's `guid`.

The pool can be opened when each data top-level vdev has enough leaves left: one for a disk or a
mirror, and for RAID-Z and dRAID all but the parity count. OpenZFS can open a pool read-only, on
request, with data top-level vdevs missing; blocks on them are then unreadable.

Source: OpenZFS `lib/libzutil/zutil_import.c`, `module/zfs/vdev.c`, `module/zfs/vdev_label.c`,
`module/zfs/spa.c`.

### The GUID Sum

The uberblock holds the sum, modulo 2^64, of the GUIDs of **every** vdev of the pool's tree: the
root (the pool GUID), the top-level and interior vdevs, and the leaves. Log vdevs count. Holes add
the `guid` of their entry, which is 0. Spares and L2ARC devices that are not in the tree do not
count; a spare in use does.

- OpenZFS compares it after the MOS configuration is loaded, and refuses the pool when they differ:
  the configuration and the uberblock then do not belong to each other.
- The sum is over the configuration, not over the devices that are present. An absent device does
  not change it.
- A writer that adds, removes or replaces a vdev, or changes a GUID, MUST store the new sum in the
  uberblock of the same transaction group.

Source: OpenZFS `module/zfs/vdev.c`, `module/zfs/spa.c`, `module/zfs/uberblock.c`.

---

## The Uberblock Ring

The ring is 131,072 bytes, divided into slots of one size. With `A` the `ashift` of the top-level
vdev the leaf belongs to:

    slot shift = A, but at least 10 and at most 13
    slot size  = 1 << slot shift, in bytes
    slot count = 131072 >> slot shift

| `ashift` | Slot size | Slot count |
|---|---|---|
| 9, 10 | 1,024 | 128 |
| 11 | 2,048 | 64 |
| 12 | 4,096 | 32 |
| 13 to 16 | 8,192 | 16 |

Slot `i` is at label offset 0x20000 + `i` * slot size. It holds one uberblock at its offset 0,
zeros, and at its end the trailer of § The Embedded Checksum with the slot as the region.

- The slot size comes from the configuration, so a reader needs a label's `vdev_tree` before it can
  read the ring. With a wrong size no slot verifies.
- When the slot size is smaller than the device's sector size, writing one slot rewrites its
  neighbours in the same sector. This can occur only at `ashift` 14 and above. A writer MUST write
  the neighbours back unchanged.

**Slots of a transaction group.** With `m` equal to 1 when the pool's multihost protection is on and
0 when it is off:

    slot = (txg - s) mod (slot count - m)

`s` is 1 when the scratch state in `ub_raidz_reflow_info` is 1, and else 0. That state marks a
second uberblock of a transaction group that is already committed, which must not overwrite the
first.

With multihost protection on, the last slot of the ring, slot count - 1, is never used by a commit.
It holds the heartbeat (§ Multihost Activity).

**A new ring.** When a device is labelled, each ring is written as **one** region of 131,072 bytes:
an uberblock with `ub_txg` 0 at offset 0, zeros, and one trailer at the end of the ring. No single
slot of it verifies, so all slots read as empty until commits fill them. Older writers gave every
slot a trailer of its own: there an unused slot verifies, and holds either zeros or an uberblock
with the right magic and `ub_txg` 0. A reader therefore takes a slot as empty when its magic is
wrong or its `ub_txg` is 0, and never concludes from a valid checksum alone that a commit wrote it.

Source: OpenZFS `include/sys/vdev_impl.h`, `module/zfs/vdev_label.c`, `module/zfs/mmp.c`. The slots
of older writers: older pools, observed.

---

## The Uberblock

All fields are 64-bit integers in the writer's native byte order, except the block pointer, which is
made of 64-bit words in that order.

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 8 | `ub_magic` | 0x00BAB10C |
| 0x08 | 8 | `ub_version` | Pool version ([features.md](features.md)) |
| 0x10 | 8 | `ub_txg` | Transaction group this uberblock commits. Not 0 in a valid one |
| 0x18 | 8 | `ub_guid_sum` | § The GUID Sum |
| 0x20 | 8 | `ub_timestamp` | Time of writing, in seconds since 1970-01-01 UTC |
| 0x28 | 128 | `ub_rootbp` | Block pointer to the MOS's object set ([block-pointers.md](block-pointers.md)) |
| 0xA8 | 8 | `ub_software_version` | Highest pool version the writer supports: 5000 |
| 0xB0 | 8 | `ub_mmp_magic` | 0xA11CEA11 when the multihost fields are valid |
| 0xB8 | 8 | `ub_mmp_delay` | Nanoseconds. 0: multihost protection is off. Else § Multihost Activity |
| 0xC0 | 8 | `ub_mmp_config` | Multihost parameters, below |
| 0xC8 | 8 | `ub_checkpoint_txg` | 0, or the transaction group of the checkpoint, below |
| 0xD0 | 8 | `ub_raidz_reflow_info` | Progress of a RAID-Z expansion, below |

Total size: 216 bytes (0xD8). The rest of the slot up to the trailer is zero. An uberblock of an
older writer ends earlier, and the later fields then read as 0.

`ub_mmp_config`:

| Bits | Field | Meaning |
|---|---|---|
| 0 | Interval valid | Bits 31:8 hold a value |
| 1 | Sequence valid | Bits 47:32 hold a value |
| 2 | Fail intervals valid | Bits 63:48 hold a value |
| 7:3 | Reserved | 0 |
| 31:8 | Interval | Time between heartbeats, in milliseconds |
| 47:32 | Sequence | Tells apart uberblocks written in the same second. Above 1: (unobserved) |
| 63:48 | Fail intervals | Intervals without a successful heartbeat after which the writer stops using the pool. 0: it never stops. Above 0: (unobserved) |

Every observed uberblock with a value here has the three valid bits set. One with a valid bit clear:
(unobserved).

`ub_raidz_reflow_info`:

| Bits | Field | Meaning |
|---|---|---|
| 54:0 | Offset | How far the expansion has come, in 512-byte units |
| 63:55 | Scratch state | 0 the scratch area is not in use. 1 it holds valid data that the vdev's start does not. 2, 3, 4 it no longer matters, after a normal run, after an import, and during the main copy. 3 and 4: (unobserved) |

- The whole field is 0 when no expansion is running. A reader that does not support RAID-Z expansion
  MUST refuse a pool in which it is not 0.
- `ub_checkpoint_txg` is 0 in every uberblock an ordinary commit writes. It is not 0 in the copy of
  an uberblock that the MOS keeps while the pool has a checkpoint: directory key
  `com.delphix:zpool_checkpoint`, an array of 27 words of 8 bytes ([dsl.md](dsl.md)). There it
  equals the copy's `ub_txg`. When the pool is rewound to the checkpoint, that copy is written to
  the ring with `ub_txg` one above the newest and the present time, and keeps its
  `ub_checkpoint_txg`. The next commit writes 0 again. A reader opens such an uberblock as any
  other.
- The birth transaction group of `ub_rootbp` is at most `ub_txg`. It is lower when the transaction
  group changed nothing in the MOS.

**Byte order.** A reader reads the magic first. 0x00BAB10C read directly means the reader's own
order. 0x0CB1BA0000000000, the value with its 8 bytes reversed, means the other order: the reader
reverses the bytes of each of the 27 words. Any other value means the slot holds no uberblock. The
byte order of a slot's uberblock and of its trailer are the same, and it does not decide the byte
order of any block the uberblock leads to ([block-pointers.md](block-pointers.md)).

Source: OpenZFS `include/sys/uberblock_impl.h`, `module/zfs/uberblock.c`, `module/zfs/spa.c`,
`module/zfs/spa_checkpoint.c`, `module/zfs/vdev_raidz.c`.

---

## Writing Uberblocks

A commit writes one uberblock, the same bytes, to the slot of its transaction group in all four
labels of each chosen leaf. The trailers differ by position. When in a commit it is written, and the
cache flushes around it, are in [transaction-groups.md](transaction-groups.md).

Field values a writer stores:

| Field | Value |
|---|---|
| `ub_magic` | The constant |
| `ub_version` | As in the previous uberblock, unless the pool is being upgraded. A writer MUST NOT raise it on its own |
| `ub_txg` | The transaction group being committed |
| `ub_guid_sum` | The sum over the present configuration |
| `ub_timestamp` | The present time |
| `ub_rootbp` | The MOS's new block pointer, or the previous one when the MOS did not change |
| `ub_software_version` | 5000 |
| `ub_mmp_magic` | The constant, whether or not multihost protection is on |
| `ub_mmp_delay`, `ub_mmp_config` | Both 0 when multihost protection is off. Else § Multihost Activity, with sequence 0 |
| `ub_checkpoint_txg` | 0 |
| `ub_raidz_reflow_info` | 0, unless an expansion is running |

Which vdevs get it:

- When the commit also rewrites labels, every top-level vdev that has a device.
- Otherwise at least one top-level vdev. OpenZFS picks up to three, and never a log vdev, nor one
  that was added and is not prepared for allocation yet (`metaslab_array` 0). Within a picked vdev
  every leaf gets it.

So the newest uberblock is often absent from some members. A reader MUST read the rings of all
members and MUST NOT take an older uberblock on one of them as a fault.

- The commit has succeeded when at least one copy reached a device.
- When a transaction group changed nothing, its configuration included, and multihost protection is
  off, OpenZFS writes no uberblock for it. Transaction group numbers in the ring MAY thus have gaps.
- After a device grew, the writer copies the ring of label 0 to the new places of labels 2 and 3,
  slot by slot with new trailers, and zeros where a slot of label 0 holds no valid uberblock. It
  then writes the configuration regions there.

Source: OpenZFS `module/zfs/vdev_label.c`, `module/zfs/uberblock.c`, `module/zfs/spa.c`.

---

## Choosing the Uberblock

1. Read every slot of the rings in all four labels of every leaf of the assembled tree, log vdevs
   included. The leaf's own top-level `ashift` gives the slot size.
2. Drop a slot whose trailer does not verify or whose `ub_magic` is not the constant in either byte
   order. Bring the others to the reader's byte order.
3. To open an earlier state on request, drop those with `ub_txg` above the requested one.
4. Take the greatest in this order:
   1. the greater `ub_txg`;
   2. if equal, the greater `ub_timestamp`;
   3. if equal, the greater multihost sequence number. It counts as 0 when `ub_mmp_magic` is not the
      constant or the sequence-valid bit is 0.
5. Uberblocks that are equal in all three are equally good.

Then, before it is used:

| Check | On failure |
|---|---|
| There is one, and its `ub_txg` is not 0 | Refuse: no pool can be opened from these devices |
| When step 3 dropped newer ones: its `ub_raidz_reflow_info` equals that of the greatest without step 3 | Refuse the earlier state: blocks have moved since |
| The multihost activity check (§ Multihost Activity) | Refuse: another host has the pool |
| `ub_version` is 1 to 28, or 5000 | Refuse: unknown format |
| At version 5000: the configuration of the **same leaf** the uberblock was found on, read with `ub_txg` as the limit, exists and has `features_for_read` | Refuse: damaged label |
| Every name in that `features_for_read` is a supported feature | Refuse ([features.md](features.md) § The Import Decision) |
| `ub_rootbp` can be read and verifies | The state cannot be opened. An earlier uberblock MAY be tried, below |
| The GUID sum | Refuse |

- Equal `ub_txg` with different content arises when a commit was lost to some members, and its
  transaction group number was used again after the restart. The timestamp picks the later one.
- OpenZFS does not test `ub_version` or the features before it compares uberblocks, and does not
  fall back to an older one when the best is refused.
- **Going back.** The blocks of an older uberblock are kept unchanged only for a short time. Blocks
  freed in a transaction group are not used again until two more have committed
  ([transaction-groups.md](transaction-groups.md)), so OpenZFS tries, and only when asked to recover
  the pool, uberblocks down to two transaction groups below the newest, and older ones only on a
  second, explicit request. A reader MUST NOT go back without being asked to: the data written since
  is lost once the pool is written to again.
- After going back, a writer MUST make its first uberblock win against every abandoned one that is
  still in a ring: its `ub_txg` is not below the greatest of them, and its `ub_timestamp` is later
  when they are equal. Otherwise a later import would choose the abandoned state. OpenZFS, when it
  recovers a pool by itself, begins with the number of the newest abandoned uberblock.

Source: OpenZFS `module/zfs/vdev_label.c`, `module/zfs/uberblock.c`, `module/zfs/spa.c`,
`include/sys/fs/zfs.h`.

---

## Multihost Activity

A pool whose `multihost` property is on is protected against use by two hosts at once. Its host
writes an uberblock at a steady pace even when nothing changes, and a host that wants to import the
pool watches for a change first. The property is in the pool's properties object in the MOS
([dsl.md](dsl.md)); in the newest uberblock it shows as a valid `ub_mmp_magic` and a `ub_mmp_delay`
that is not 0.

**Heartbeat.** One uberblock per interval. OpenZFS's interval is 1,000 ms unless configured, and
never under 100 ms. Each is a copy of the last committed uberblock with:

| Field | Value |
|---|---|
| `ub_timestamp` | The present time |
| `ub_mmp_delay` | A measure of the time between successful writes, in nanoseconds: a longer gap than the value replaces it at once, shorter ones lower it slowly. Never 0 |
| `ub_mmp_config` | All three valid bits, the interval, the fail intervals (10 unless configured; 0, or at least 2), and the sequence. The sequence starts at 1 after a commit and in every new second, and grows by 1 with each heartbeat |

It goes to the last slot of one label, chosen at random, of one leaf, in turn among those that can
be written. An uberblock written by a commit while the protection is on has the three valid bits and
sequence 0.

**Whether a check is needed.** With the chosen uberblock and the configuration read with it, there
is no check when:

- `ub_mmp_magic` is not the constant, or `ub_mmp_delay` is 0;
- the pool's `state` is 1 (exported), and the label's `hostid` equals the reader's own, which is not
  0;
- the pool's `state` is 2 (destroyed).

OpenZFS takes `state` from the assembled configuration and `hostid` from the label of the leaf that
held the uberblock. In all other cases a check is needed. A reader whose own host id is 0 refuses
the pool.

**Watching.** The reader repeats § Choosing the Uberblock, without the checks there, about once a
second for the watch time. If the result ever differs from the first in `ub_txg`, `ub_timestamp` or
sequence, another host is using the pool: refuse. With `I` and `F` the interval and the fail
intervals of the chosen uberblock, `D` its `ub_mmp_delay`, and `T` the default time, the greater of
1 second and 20 times the reader's own configured interval, with `D` converted from nanoseconds to
milliseconds:

| Chosen uberblock | Watch time |
|---|---|
| `I` and `F` valid, `F` above 0 | 2 * `F` * `I` |
| `I` and `F` valid, `F` equal to 0 | The greater of `T` and 20 * (`I` + `D`) |
| Not both valid | The greater of `T` and 20 * (the reader's own interval + `D`) |

OpenZFS adds a random 0 to 25 percent. The factor 20 is configurable in OpenZFS.

**Claiming.** Two hosts could watch at the same time and both see nothing. Before OpenZFS writes to
the pool it claims it:

1. Choose the uberblock again. It MUST be identical to the one the import began with, and have all
   three valid bits. Otherwise refuse.
2. Ten times: take a random sequence above the uberblock's own (from 1 when its own is 65,535),
   store it in a copy of the uberblock that is otherwise unchanged, write the copy to the last slot
   of label 0 on every leaf that can be written, log vdevs excepted, and flush. Wait one interval
   `I`, choose the uberblock again, and refuse if it differs from the copy in `ub_txg`,
   `ub_timestamp` or sequence.
3. Write the original uberblock to the same slots, whether or not the claim succeeded.

A claim round counts only when enough copies were written: on each data top-level vdev one for a
disk, every leg of a mirror that the configuration does not record as offline, faulted or removed,
and one more than the parity count for RAID-Z and dRAID. Otherwise the import is refused, since
another host might not see the claim.

- A reader that only reads the pool needs the watch, not the claim.
- A writer that does not keep the heartbeat MUST NOT write to a pool whose `multihost` property is
  on. Its commits would also have to leave the last slot of each ring free.
- A heartbeat is a complete, valid uberblock and takes part in § Choosing the Uberblock as any
  other. It leads to the same MOS as the commit it copies.

Source: OpenZFS `module/zfs/mmp.c`, `module/zfs/spa.c`, `module/zfs/vdev_label.c`,
`module/zfs/uberblock.c`, `include/sys/mmp.h`, `include/sys/uberblock_impl.h`.

---

## Summarized By

None
