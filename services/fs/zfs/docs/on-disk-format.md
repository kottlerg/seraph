# The ZFS On-Disk Format

The opening document of the ZFS format specification: the reference it is written against, its
notation, the structure of a pool from a device to a file, and the index of the other documents.

---

## Reference

The specification describes the format as **OpenZFS release `zfs-2.4.5`** reads and writes it: the
tag `zfs-2.4.5` of https://github.com/openzfs/zfs, commit
`443d76f01410fe4e9365039b6950292a6a1d6119`. Every "Source: OpenZFS ..." line of these documents
names a path in that commit, every man page is the one in that commit, and "the reference release"
means this one.

The specification is written under the provenance process that
[services/fs/zfs/README.md](../README.md) § Provenance states. It is the only source for the
driver's implementers beside the public standards it cites and observed pools. It covers what the
driver's core slice reads and writes, and the registry of every feature. What belongs to another
slice ([features.md](features.md) § Status in Seraph) is located and named as out of scope where a
reader meets it: mirror, RAID-Z and dRAID geometry, the creation of snapshots and clones, the send
stream, the cryptography of native encryption, volumes, block cloning and deduplication tables.

The driver is design intent; not yet implemented. A statement about "a reader" or "a writer" is a
requirement of the format on any implementation. Where OpenZFS's own behaviour is stated, OpenZFS is
named.

---

## Notation

- **Requirement words** (MUST, SHOULD, MAY) have their RFC 2119 meaning. A writer's MUST is a
  condition for OpenZFS, or any other conforming reader, to accept the pool and lose nothing.
- **Layout tables** give each field's offset from the start of its structure, in hexadecimal, and
  its size in bytes. Bytes that no row covers, and bytes a table calls reserved or padding, are
  written as zero and ignored on reading unless the table says otherwise.
- **Bit tables** number bits from 0, the least significant, in the value after its byte order is
  resolved. A range is written high:low and is inclusive.
- **Integers** are unsigned unless a table says signed; signed ones are two's complement.
- **Structure and field names** in code spans are labels for the on-disk items. Names and constants
  are those of the format, so that they can be matched with the output of `zdb`.
- **Sources.** Each section ends with a line that names what it was established from. "Observed"
  names a pool an OpenZFS release wrote.
- **Older pools.** What is said of "older writers" and of "pools of version 1 to 15" was observed in
  the pool images that the reference release carries for its own tests, under
  `tests/zfs-tests/tests/functional/cli_root/zpool_upgrade/blockfiles/`.
- **"(unobserved)"** marks a field, a value or a rule of a layout that no observed pool has in use.
  The statement rests on the pinned source alone, until a test of the driver meets it in a pool that
  OpenZFS wrote. The marker follows what it marks. In a table it stands at the end of the row, or in
  a sentence beside the table. It covers the fixed layouts, their bit fields and their lists of
  values. Its absence from a ZAP key, a property or a vdev type says nothing.
- **"Not established"** marks a fact the sources did not settle. It is not a permission to guess: an
  implementer who needs it asks for the specification to be extended.

Source: this specification's own conventions.

---

## Byte Order

A pool is written in the byte order of the machine that writes it, and every block records which.
**Native** in these documents means the byte order of the block that holds the field.

| Item | How its byte order is known |
|---|---|
| A block reached through a block pointer | The byte-order bit of the pointer ([block-pointers.md](block-pointers.md)) |
| An uberblock | Its magic number ([labels.md](labels.md)) |
| A block that carries its own checksum (label regions, gang headers, intent-log blocks) | The magic number of its checksum trailer ([checksums.md](checksums.md)) |
| A packed nvlist | Its stream header; the XDR encoding is always big-endian ([labels.md](labels.md)) |
| An integer inside a fat ZAP's key and value chunks | Always big-endian ([zap.md](zap.md)) |

- x86-64 and riscv64 machines are little-endian, and so are the pools they write. In such a pool
  every native field is little-endian.
- A pool can hold blocks of both orders, when machines of both kinds wrote to it. A reader that
  supports the other order swaps a block by the class of its object's type ([dmu.md](dmu.md)) after
  the checksum is verified and the block is decompressed. One that does not refuses the block.

Source: OpenZFS `include/sys/spa.h`, `include/sys/uberblock_impl.h`, `module/zfs/zio_checksum.c`,
`module/zfs/arc.c`, `module/nvpair/nvpair.c`, `module/zfs/zap_leaf.c`.

---

## Units and Limits

| Quantity | Value |
|---|---|
| Unit of sizes and offsets in block pointers ("512-byte unit") | 512 bytes, whatever the device's sector size |
| Sector of a vdev | 1 << `ashift` bytes; `ashift` is a property of a top-level vdev, 9 to 16 |
| Smallest logical block that is stored | 512 bytes |
| Largest logical block without `large_blocks` | 131,072 bytes (128 KiB) |
| Largest logical block with `large_blocks` | 16,777,216 bytes (16 MiB) |
| Copies of a block one pointer can name | 3 |
| Dnode slot | 512 bytes; a dnode is 1 to 32 slots |
| Transaction group number | 64-bit; the first transaction group of a pool is 4 |

Source: OpenZFS `include/sys/spa.h`, `include/sys/fs/zfs.h`, `include/sys/dnode.h`,
`include/sys/txg.h`.

---

## Terms

| Term | Meaning |
|---|---|
| Pool | The unit of storage and of import: a tree of vdevs and everything on them |
| Vdev | A virtual device. A **leaf** is one partition, disk or file. A **top-level** vdev is a child of the root vdev and has an offset space of its own, from which blocks are allocated. On a pool of single disks, each leaf is itself a top-level vdev |
| Transaction group (txg) | The set of changes that one commit makes durable, numbered |
| Commit | The writes that take a pool from one txg to the next, ended by the uberblock |
| Uberblock | The root of the pool at one txg, held in a ring in every label |
| DVA | A data virtual address: a top-level vdev, an offset in its offset space, and an allocated size |
| Block pointer | 128 bytes that name a block's copies and hold its sizes, checksum and birth |
| Object | A numbered array of equal logical blocks, described by a dnode |
| Object set | A set of objects, described by an object-set block |
| MOS | The meta object set: the one object set that describes the pool. The uberblock points at it |
| Dataset | A named object set of the pool: a file system, a volume, or a snapshot of either |
| ZAP | An object that stores a map from keys to values |
| Hole | A block that is not stored and reads as zeros |

Source: OpenZFS `include/sys/dmu.h`, `include/sys/spa.h`, zpoolconcepts(7), zfsconcepts(7).

---

## From a Device to a File

The path of a reader, and where each step is specified:

1. Read the four labels of each member device. Verify and decode the configuration nvlist, and learn
   the pool's GUID, its vdev tree and the features the MOS needs ([labels.md](labels.md)).
2. Decide from the version and the label's features whether the MOS may be read
   ([features.md](features.md) § The Import Decision).
3. Select the active uberblock from the rings of all labels ([labels.md](labels.md)).
4. Follow its root block pointer to the MOS's object-set block. Each block is read by its pointer:
   resolve a DVA to a device offset, read, verify, decompress
   ([block-pointers.md](block-pointers.md), [checksums.md](checksums.md),
   [compression.md](compression.md)).
5. In the MOS, object 1 is the object directory, a ZAP ([dmu.md](dmu.md), [zap.md](zap.md)). It
   names the feature objects, the packed configuration and the root DSL directory
   ([dsl.md](dsl.md)).
6. Check the feature objects ([features.md](features.md)), then the vdev configuration of the MOS
   against the labels ([transaction-groups.md](transaction-groups.md)).
7. Walk from the root DSL directory by child names to a dataset. Its dataset object holds the block
   pointer of its own object set ([dsl.md](dsl.md)).
8. In a file system's object set, object 1 is the master node. It names the root directory and the
   attribute tables ([zpl.md](zpl.md)).
9. A directory is a ZAP from names to object numbers. A file is an object: its attributes are in the
   dnode's bonus area and spill block, and its data in its blocks ([zpl.md](zpl.md)).
10. When the dataset's object set holds an intent log with records newer than the last commit, they
    are replayed before the dataset is used read-write ([intent-log.md](intent-log.md)).

A writer allocates from the space maps ([space-maps.md](space-maps.md)), writes every changed block
to new space, from the leaves of the tree to its root, and makes the result current with the next
uberblock ([transaction-groups.md](transaction-groups.md)).

Source: OpenZFS `module/zfs/spa.c`, `module/zfs/dsl_pool.c`, `module/os/linux/zfs/zfs_vfsops.c`.

---

## Documents

| Document | Specifies |
|---|---|
| [labels.md](labels.md) | The label regions, the configuration nvlist and the nvlist encodings, uberblocks and their selection |
| [block-pointers.md](block-pointers.md) | The block pointer, its embedded form, DVAs, holes, gang blocks, and the checks before following one |
| [checksums.md](checksums.md) | The checksum algorithms, which one a block has, and how it is keyed and stored |
| [compression.md](compression.md) | The compression algorithms, their identifiers and the framing of a compressed block |
| [dmu.md](dmu.md) | Object sets, dnodes, object types, and the indirect tree of an object |
| [zap.md](zap.md) | The two forms of a ZAP object and its hash |
| [dsl.md](dsl.md) | The MOS object directory, DSL directories and datasets, properties, deadlists and space accounting |
| [zpl.md](zpl.md) | The objects of a file system: master node, system attributes, directories, extended attributes, ACLs, quotas |
| [space-maps.md](space-maps.md) | Metaslabs, space maps, the log space map, and the per-vdev ZAPs |
| [transaction-groups.md](transaction-groups.md) | The commit and its order of writes and flushes; creating, importing and exporting a pool |
| [intent-log.md](intent-log.md) | The intent log of a dataset: header, blocks, records, claim and replay |
| [scan.md](scan.md) | The on-disk state of a scrub, and the pool's error logs |
| [features.md](features.md) | Feature flags, the import decision, compatibility files and the feature registry |

---

## Summarized By

None
