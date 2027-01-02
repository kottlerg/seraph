# ZFS POSIX Layer Objects

The objects of a file system's object set: the master node, file attributes and where they are
stored, directories, file data, extended attributes, ACLs, accounting, and what each operation
changes.

---

## Objects and Types

A file system is an object set of type 2 ([dmu.md](dmu.md)). These object types belong to it:

| Type number | Used as | Object |
|---|---|---|
| 17 | Bonus type | Legacy attributes (§ Legacy Attribute Layout) |
| 18 | Object type | External ACL, ACL version 0 (§ External ACL Object) |
| 19 | Object type | Every file that is not a directory: regular file, symbolic link, device, FIFO, socket |
| 20 | Object type | Directory, a ZAP (§ Directories) |
| 21 | Object type | Master node, a ZAP (§ Master Node) |
| 22 | Object type | Delete queue, a ZAP (§ Delete Queue) |
| 33 | Object type | External ACL, ACL version 1 (§ External ACL Object) |
| 34 | Bonus type | The bonus type of an external ACL object of version 1; carries nothing |
| 35 | Object type | FUID table (§ FUID Table) |
| 36 | Bonus type | The packed size of the FUID table |
| 39 | Object type | Accounting ZAPs (§ Accounting) |
| 40 | Object type | Quota ZAPs (§ Quotas) |
| 44 | Bonus type | System attributes (§ System Attributes) |
| 45 | Object type | System attribute master, a ZAP |
| 46 | Object type | System attribute registry, a ZAP |
| 47 | Object type | System attribute layouts, a ZAP |

- A **file object** is an object whose bonus type is 44 or 17. Its type is 19 or 20. Every file
  object has attributes in its bonus area; no other object is a file.
- A reader that reaches an object through a directory entry, a parent number, or the delete queue
  MUST check that its bonus type is 44, or that it is 17 and the bonus length is at least 264
  (0x108). Any other object is refused as damage.
- The other ZAPs (types 21, 22, 39, 40, 45, 46 and 47) are always written with normalisation
  flags 0. Only directories carry the file system's normalisation flags (§ Names).

Source: OpenZFS `include/sys/dmu.h`, `include/sys/zfs_znode.h`,
`module/os/linux/zfs/zfs_znode_os.c`, `module/zfs/zfs_znode.c`.

---

## File System Versions

The version of a file system is the value of the master node's key `VERSION`. It is separate from
the pool version.

| Version | Adds to the one before | Smallest pool version |
|---|---|---|
| 1 | The first format: legacy attributes, ACL version 0 | 1 |
| 2 | The file type in the top bits of a directory entry's value | 1 |
| 3 | FUIDs, ACL version 1, the flags of § Flags at bit 32 and above, the normalisation, case and `utf8only` properties | 9 |
| 4 | Accounting by user and group, and quotas | 15 |
| 5 | System attributes | 24 |

- A reader MUST refuse a file system whose version is above 5, or above the highest version its pool
  version allows by the last column.
- **FUIDs are in use** when the file system version is at least 3 and the pool version is at
  least 9.
- **System attributes are in use** when the file system version is at least 5 and the pool version
  is at least 24. New file objects then have bonus type 44. Objects of bonus type 17 that an older
  version wrote stay valid beside them, so a reader of any version reads both.
- A writer that raises the version to 5 creates the system attribute master and its key `SA_ATTRS`
  in the same transaction. No other object has to change.

Source: OpenZFS `include/sys/fs/zfs.h`, `module/zcommon/zfs_comutil.c`, `include/sys/zfs_znode.h`,
`module/os/linux/zfs/zfs_vfsops.c`.

---

## Master Node

Object 1 of the object set, a ZAP of type 21 without a bonus. Each value is one 8-byte integer.

| Key | Meaning | Presence |
|---|---|---|
| `VERSION` | File system version | Always written. OpenZFS takes an absent key as 5 |
| `ROOT` | Object number of the root directory | Required |
| `DELETE_QUEUE` | Object number of the delete queue | Required |
| `SA_ATTRS` | Object number of the system attribute master ZAP | Required when system attributes are in use |
| `FUID` | Object number of the FUID table | Absent until the first domain is recorded |
| `SHARES` | Object number of the share directory | Absent unless one was created (§ Share Directory) |
| `normalization` | Unicode normalisation of names (§ Names) | Absent means 0 |
| `utf8only` | 1 when names must be valid UTF-8 | Absent means 0 |
| `casesensitivity` | 0 sensitive, 1 insensitive, 2 mixed | Absent means 0 |
| `defaultuserquota`, `defaultgroupquota`, `defaultprojectquota` | Space quota, in bytes, of an id with no entry of its own | Absent or 0 means none |
| `defaultuserobjquota`, `defaultgroupobjquota`, `defaultprojectobjquota` | The same for the number of objects | Absent or 0 means none |
| `userquota@`, `groupquota@`, `projectquota@` | Object number of the space quota ZAP (§ Quotas) | Absent until a quota is set |
| `userobjquota@`, `groupobjquota@`, `projectobjquota@` | Object number of the object quota ZAP (§ Quotas) | Absent until a quota is set |

- OpenZFS defines a further key, `FSID`, and neither reads nor writes it.
- OpenZFS also looks up the keys `acltype` (0 off, 1 POSIX, 2 NFSv4) and `xattr` (0 off, 1
  directory, 2 system attribute) here. Its writer does not create them: both are dataset properties
  ([dsl.md](dsl.md)), and the dataset property applies.
- `normalization`, `utf8only` and `casesensitivity` are fixed when the file system is created. A
  writer MUST NOT change them: the hash of every directory entry depends on them.
- A writer MUST preserve a key it does not know.

Failure cases:

1. A required key is absent, or a value is not one 8-byte integer: the file system is refused.
2. `ROOT`, `DELETE_QUEUE` or `SA_ATTRS` is 0, or names an object that is free or of the wrong type:
   the file system is refused.
3. `casesensitivity` above 2, or a `normalization` outside the table of § Names: the file system is
   refused.

### A Fresh File System

A writer creates these in one transaction group, in the object set of a new dataset:

1. The master node at object number 1, with the properties `normalization`, `utf8only`,
   `casesensitivity` and the six default quotas (OpenZFS writes them even when they are 0), and
   `VERSION`.
2. For version 5, an empty ZAP of type 45, and its key `SA_ATTRS`. The registry and the layouts are
   created in it by step 4.
3. An empty ZAP of type 22, and its key `DELETE_QUEUE`.
4. The root directory: type 20, mode 0040755 (octal), its own object number as its parent, link
   count 2, size 2, generation the number of the creating transaction group; and its key `ROOT`.

The object numbers of steps 2 to 4 are free choices. Only the master node's is fixed.

Source: OpenZFS `include/sys/zfs_znode.h`, `module/zfs/zfs_znode.c`, `module/zfs/zfs_ioctl.c`,
`module/os/linux/zfs/zfs_vfsops.c`, `module/os/linux/zfs/zfs_znode_os.c`,
`module/zcommon/zfs_prop.c`.

---

## Delete Queue

A ZAP of type 22 that lists every file object whose link count reached 0 and which is not freed yet.
It is what lets a file stay readable while it is open after its last name is gone, and what makes
the removal of a large file restartable.

| Part | Encoding |
|---|---|
| Key | The object number in lower-case hexadecimal, without a prefix or leading zeros |
| Value | The object number, one 8-byte integer |

- The entry is added in the transaction that sets the link count to 0, and removed in the one that
  frees the object. A writer MUST keep the two in step: an object with link count 0 that is not in
  the queue is space that no mount ever returns.
- A writer MUST NOT free an object that a directory entry still names.

At a mount, for each entry:

1. Read the object. If it is free or not a file object, leave the entry and continue with the next
   one.
2. Free it as § Final Removal describes, whatever its link count is.

A read-write mount does this before it replays the intent log ([intent-log.md](intent-log.md)), and
MAY do it in the background. A read-only mount leaves the queue as it is. An object in the queue has
no path: a reader does not offer it to users.

Source: OpenZFS `module/zfs/zap.c`, `module/os/linux/zfs/zfs_dir.c`,
`module/os/linux/zfs/zfs_vfsops.c`.

---

## FUID Table

When FUIDs are in use, every stored user and group id is a 64-bit FUID:

| Bits | Field | Meaning |
|---|---|---|
| 63:32 | Domain index | 0: the id is a plain POSIX id. Otherwise the index of a domain in the FUID table (unobserved) |
| 31:0 | Relative id | The POSIX id, or the id within the domain |

When FUIDs are not in use, the field holds the plain id.

The table maps domain indexes to domain names (security identifier prefixes of SMB clients). It is
an object of type 35 with data blocks of 16,384 bytes. Its bonus has type 36 and holds one native
8-byte integer: the size in bytes of the packed nvlist that starts at offset 0 of the data. Size 0
is an empty table. The nvlist is in the XDR encoding ([labels.md](labels.md)). The whole table:
(unobserved).

| Pair | Type | Meaning |
|---|---|---|
| `fuid_nvlist` | nvlist array | One element for each domain |
| `fuid_idx`, in an element | uint64 | The domain index, from 1 |
| `fuid_domain`, in an element | string | The domain name |
| `fuid_offset`, in an element | uint64 | Written as 0, ignored on reading |

- A new domain gets the index (number of domains) + 1. A writer MUST keep the indexes dense from 1,
  and MUST NOT change or remove an entry: FUIDs in any object, ACL or quota may use it.
- The table is rewritten whole, with the new size in the bonus, in the transaction that writes the
  first FUID that uses a new domain. The first domain also creates the object and the key `FUID`.
- A reader that finds an index with no entry treats the id as an unknown one, and MUST NOT map it to
  the POSIX id in its low bits.
- On Linux and FreeBSD, OpenZFS creates only FUIDs with domain index 0.

Source: OpenZFS `include/sys/zfs_fuid.h`, `module/zfs/zfs_fuid.c`.

---

## Share Directory

The key `SHARES` names a directory object in which an SMB server keeps one file for each share; the
ACL of that file is the ACL of the share. OpenZFS on FreeBSD creates it when it is first needed,
with mode 0040555 (octal) and itself as its parent. On Linux it is not created. No directory entry
names it. The files in it MUST NOT be given a second link. A reader without an SMB server ignores
the key and a writer preserves it.

Source: OpenZFS `module/os/freebsd/zfs/zfs_znode_os.c`, `module/os/linux/zfs/zfs_vfsops.c`,
`module/os/linux/zfs/zfs_vnops_os.c`.

---

## System Attributes

With system attributes (SA), the attributes of a file object are packed without names or offsets.
Each buffer holds a **layout number**; the object set's tables turn it into the list of attributes
and their sizes.

### Master, Registry and Layouts

The SA master ZAP (type 45, key `SA_ATTRS` of the master node) has up to two keys, each an 8-byte
object number:

| Key | Object | Created |
|---|---|---|
| `REGISTRY` | ZAP of type 46, attribute name to attribute word | With the first buffer written |
| `LAYOUTS` | ZAP of type 47, layout number to attribute list | With the first buffer written |

A ZAP that is named here MUST hold at least one entry. OpenZFS refuses the file system when either
is empty.

**Registry.** The key is the attribute's name. The value is one 8-byte integer:

| Bits | Field | Meaning |
|---|---|---|
| 63:40 | Unused | 0 |
| 39:24 | Length | Size of the attribute in bytes. 0: the size varies and is in the buffer's header |
| 23:16 | Byte-swap class | 0 array of 8-byte integers, 1 of 4-byte integers, 2 of 2-byte integers, 3 bytes, 4 ACL |
| 15:0 | Attribute number | The number that layouts use |

**Layouts.** The key is the layout number in decimal. The value is an array of 2-byte integers: the
attribute numbers, in the order in which their values are stored. Two layouts are not in the ZAP:

| Layout | Meaning |
|---|---|
| 0 | The legacy layout: attributes 0 to 15 in order, without a header (§ Legacy Attribute Layout). It applies only to bonus type 17. A header that says 0 in an SA buffer is read as layout 1 |
| 1 | No attributes |

Rules for the two tables:

- Attribute numbers 0 to 15 are fixed to the 16 legacy attributes of § Attribute Table. Any other
  number is per file system: a reader MUST take it from the registry by name.
- A writer that first creates the registry adds every attribute of § Attribute Table, those it does
  not use included. OpenZFS numbers the ones after 15 in the table's order, 16 to 21.
- **Numbers MUST be dense.** OpenZFS sizes its table by the number of registry entries, and gives
  the next attribute the number (registry entries) and the next layout the number (layout
  entries) + 2. A writer therefore uses exactly these numbers for a new attribute and a new layout.
  A gap makes OpenZFS reuse a number in use or go out of its table.
- Layout numbers are 2 to 1023, since the header has 10 bits for them.
- A layout is never changed or removed. An attribute's length, class and number are never changed.
  The name of an attribute the reader does not know stays registered, and a writer preserves its
  value in every buffer it rewrites.
- Before a writer stores attributes in an order that no layout lists, it adds the layout, in the
  same transaction. It MUST search the existing layouts first: 1022 different ones are all a file
  system can have.

### Attribute Table

| Name | Number | Length | Class |
|---|---|---|---|
| `ZPL_ATIME` | 0 | 16 | 0 |
| `ZPL_MTIME` | 1 | 16 | 0 |
| `ZPL_CTIME` | 2 | 16 | 0 |
| `ZPL_CRTIME` | 3 | 16 | 0 |
| `ZPL_GEN` | 4 | 8 | 0 |
| `ZPL_MODE` | 5 | 8 | 0 |
| `ZPL_SIZE` | 6 | 8 | 0 |
| `ZPL_PARENT` | 7 | 8 | 0 |
| `ZPL_LINKS` | 8 | 8 | 0 |
| `ZPL_XATTR` | 9 | 8 | 0 |
| `ZPL_RDEV` | 10 | 8 | 0 |
| `ZPL_FLAGS` | 11 | 8 | 0 |
| `ZPL_UID` | 12 | 8 | 0 |
| `ZPL_GID` | 13 | 8 | 0 |
| `ZPL_PAD` | 14 | 32 | 0 |
| `ZPL_ZNODE_ACL` | 15 | 88 | 3 |
| `ZPL_DACL_COUNT` | 16 on a fresh file system | 8 | 0 |
| `ZPL_SYMLINK` | 17 on a fresh file system | Variable | 3 |
| `ZPL_SCANSTAMP` | 18 on a fresh file system | 32 | 3 |
| `ZPL_DACL_ACES` | 19 on a fresh file system | Variable | 4 |
| `ZPL_DXATTR` | 20 on a fresh file system | Variable | 3 |
| `ZPL_PROJID` | 21 on a fresh file system | 8 | 0 |

`ZPL_PAD` and `ZPL_ZNODE_ACL` occur only in legacy objects. The meaning of each attribute is in
§ Attribute Meanings.

### Buffer Format

An SA buffer is the bonus area of an object of bonus type 44, or its spill block. Both have the same
format:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 4 | `sa_magic` | 0x2F505A. 0: no attributes were written yet |
| 0x04 | 2 | `sa_layout_info` | Layout number and header size, below |
| 0x06 | 2 x n, at least 2 | `sa_lengths` | The size in bytes of each variable-length attribute of the layout, in layout order |
| Header size | | Values | The attribute values, in layout order |

| Bits of `sa_layout_info` | Field | Meaning |
|---|---|---|
| 15:10 | Header size | In units of 8 bytes |
| 9:0 | Layout number | 0 to 1023 |

- With n variable-length attributes in the layout, the header size is 8 when n is 0 or 1, and 8 + (2
  x (n - 1) rounded up to a multiple of 8) otherwise. It MUST agree with the layout.
- Each value starts at a multiple of 8 from the start of the buffer. The gap after a value whose
  size is not a multiple of 8 is padding.
- A length is a 2-byte number, so no attribute is longer than 65,535 bytes.
- An attribute occurs at most once in an object, bonus and spill together.
- The bytes after the last value, up to the bonus length or the end of the spill block, are not
  defined and can hold remains of earlier values. In an object with a spill block OpenZFS sets the
  bonus length to the size that all attributes together would need, or to the whole bonus area if
  that is smaller, so the gap can be hundreds of bytes long.

### Reading an Attribute

1. Read the bonus area. Check that the bonus length is at least 8, or that it is 0 and the dnode has
   a spill block.
2. Check the magic. The byte-swapped value 0x5A502F00 marks a buffer of the other byte order
   (below). Any other value but 0 is damage.
3. Take the layout number and the header size. Look the layout up; an unknown one is damage. Check
   the header size against the layout by the rule above, and against the buffer's size.
4. Walk the layout from the offset (header size). For each attribute, round the offset up to 8, take
   the size from the registry or, for a variable one, the next entry of `sa_lengths`, and check that
   the value ends inside the buffer: the bonus length, or the size of the spill block.
5. If the attribute is not in the bonus and the dnode has a spill block, read the spill block
   ([dmu.md](dmu.md)) and repeat steps 2 to 4 on it. It has a header and a layout of its own.
6. If it is in neither, the object does not have the attribute. That is normal for optional ones
   (§ Attribute Meanings); for a required one it is damage.

OpenZFS does not check the sizes of step 4; a reader MUST.

**Byte order.** The general byte-swap of a bonus area or block does not touch an SA buffer
([dmu.md](dmu.md)). A reader of the other byte order swaps the magic, `sa_layout_info`, every 2-byte
slot up to the header size, and then each value by its class. The bonus and the spill block are
tested and swapped separately. Class 4 swaps an ACL entry by entry with the sizes of § ACL
Version 1.

### Placement in Bonus and Spill

The bonus capacity of a dnode is its size less 192 bytes: 320 bytes for a dnode of one slot
([dmu.md](dmu.md)). A writer places the ordered attributes as follows:

1. If the header and all values fit in the bonus capacity, all go into the bonus, and the object has
   no spill block. One that it had before is freed and its flag in the dnode cleared.
2. Otherwise the last 128 bytes of the bonus capacity belong to the spill block pointer. The bonus
   keeps the longest run of leading attributes that ends, with its header, at or before (capacity -
   128). The rest, in order, goes to the spill block with its own header and layout. The bonus
   length is at most (capacity - 128).

- The spill block is one block of 512 to 131,072 bytes, a multiple of 512. All attributes of an
  object together are at most 131,072 bytes; an operation that needs more fails.
- A reader MUST accept any split between the two buffers that keeps the rule of § The Fixed Prefix.
- To add, remove or resize an attribute, a writer builds the ordered list of all attributes of bonus
  and spill, applies the change and stores the whole list again by the steps above. A new attribute
  goes to the end. A change that keeps every size overwrites the value in place.

### The Fixed Prefix

The accounting code of OpenZFS (§ Accounting) does not use the layout. It reads five values at fixed
offsets after the header. A writer MUST therefore store every object's attributes in an order that
begins with this prefix, in the bonus:

| Offset after the header | Attribute | Read by the accounting |
|---|---|---|
| 0x00 | `ZPL_MODE` | |
| 0x08 | `ZPL_SIZE` | |
| 0x10 | `ZPL_GEN` | Yes |
| 0x18 | `ZPL_UID` | Yes |
| 0x20 | `ZPL_GID` | Yes |
| 0x28 | `ZPL_PARENT` | |
| 0x30 | `ZPL_FLAGS` | Yes |
| 0x38 | `ZPL_ATIME` | |
| 0x48 | `ZPL_MTIME` | |
| 0x58 | `ZPL_CTIME` | |
| 0x68 | `ZPL_CRTIME` | |
| 0x78 | `ZPL_LINKS` | |
| 0x80 | `ZPL_PROJID` | When the flag `ZFS_PROJID` is set |

- `ZPL_PROJID` is at 0x80 in every object whose flags have `ZFS_PROJID`. An object that has the
  attribute has the flag, and the reverse. To add a project id to an object without one, a writer
  rewrites all its attributes with `ZPL_PROJID` inserted after `ZPL_LINKS`; it does not append it.
- A reader MUST NOT rely on the prefix. It uses the layout.

After the prefix, OpenZFS writes `ZPL_RDEV` (block and character devices only), `ZPL_DACL_COUNT` and
`ZPL_DACL_ACES` when it creates an object. `ZPL_SYMLINK`, `ZPL_XATTR`, `ZPL_SCANSTAMP` and
`ZPL_DXATTR` follow when they are set. Layouts of these forms, used in the order they first occur,
are the "default" ones of a fresh file system: none exists before the root directory is written, and
the root directory's layout is number 2.

Source: OpenZFS `include/sys/sa.h`, `include/sys/sa_impl.h`, `include/sys/zfs_sa.h`,
`module/zfs/sa.c`, `module/zfs/zfs_sa.c`, `module/zfs/zfs_quota.c`,
`module/os/linux/zfs/zfs_znode_os.c`.

---

## Legacy Attribute Layout

An object of bonus type 17 holds its attributes at fixed offsets, without a header, in native byte
order. The structure is 264 bytes (0x108):

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 16 | `zp_atime` | As `ZPL_ATIME` |
| 0x10 | 16 | `zp_mtime` | As `ZPL_MTIME` |
| 0x20 | 16 | `zp_ctime` | As `ZPL_CTIME` |
| 0x30 | 16 | `zp_crtime` | As `ZPL_CRTIME` |
| 0x40 | 8 | `zp_gen` | As `ZPL_GEN` |
| 0x48 | 8 | `zp_mode` | As `ZPL_MODE` |
| 0x50 | 8 | `zp_size` | As `ZPL_SIZE` |
| 0x58 | 8 | `zp_parent` | As `ZPL_PARENT` |
| 0x60 | 8 | `zp_links` | As `ZPL_LINKS` |
| 0x68 | 8 | `zp_xattr` | As `ZPL_XATTR`; 0 means none |
| 0x70 | 8 | `zp_rdev` | As `ZPL_RDEV`; 0 for an object that is not a device |
| 0x78 | 8 | `zp_flags` | As `ZPL_FLAGS` |
| 0x80 | 8 | `zp_uid` | As `ZPL_UID` |
| 0x88 | 8 | `zp_gid` | As `ZPL_GID` |
| 0x90 | 8 | `zp_zap` | Obsolete; written as 0 |
| 0x98 | 24 | `zp_pad` | Padding |
| 0xB0 | 88 | `zp_acl` | The ACL (§ ACL in a Legacy Object) |

The bonus area after 0x108 (56 bytes in a dnode of one slot) holds one of:

- the target of a symbolic link (§ Symbolic Links);
- the 32-byte scan stamp, when the flag `ZFS_BONUS_SCANSTAMP` is set and the bonus length is at
  least 296.

A legacy object has no spill block, no project id, no `ZPL_DXATTR`. Its project id is 0.

A writer MAY convert a legacy object to bonus type 44 when it changes the object: it stores every
attribute in the order of § The Fixed Prefix, the ACL as `ZPL_DACL_COUNT` and `ZPL_DACL_ACES` in
version 1 form, a non-zero `zp_xattr` as `ZPL_XATTR`, the scan stamp as `ZPL_SCANSTAMP` with the
flag cleared, and frees the external ACL object, all in one transaction. OpenZFS does so except for
symbolic links. A writer that does not convert updates the fields in place.

Source: OpenZFS `include/sys/zfs_znode.h`, `include/sys/zfs_acl.h`, `module/zfs/zfs_sa.c`,
`module/zfs/sa.c`.

---

## Attribute Meanings

"Required" attributes are in every SA object. OpenZFS refuses an object that lacks one.

| Attribute | Presence | Value |
|---|---|---|
| `ZPL_MODE` | Required | File type and permission bits, as POSIX octal: type in 0170000, set-user-id 04000, set-group-id 02000, sticky 01000, permissions 0777 |
| `ZPL_SIZE` | Required | Regular file: length in bytes. Symbolic link: length of the target in bytes. Directory: number of entries + 2. Others: 0 |
| `ZPL_GEN` | Required | The transaction group that created the object. Never changed, and never 0: OpenZFS treats an object with generation 0 as absent |
| `ZPL_UID`, `ZPL_GID` | Required | Owner and group, as FUIDs |
| `ZPL_PARENT` | Required | Object number of the directory that holds the most recently added name. Root directory: itself. Extended attribute directory: the object it belongs to. See below |
| `ZPL_FLAGS` | Required | § Flags |
| `ZPL_ATIME` | Required | Time of the last read |
| `ZPL_MTIME` | Required | Time of the last change of the contents |
| `ZPL_CTIME` | Required | Time of the last change of contents or attributes |
| `ZPL_CRTIME` | Required | Time of creation |
| `ZPL_LINKS` | Required | Link count. Not a directory: the number of directory entries that name the object. Directory: 2 + the number of directories in it. 0: the object is in the delete queue |
| `ZPL_PROJID` | With the flag `ZFS_PROJID` | Project id, 32 bits in an 8-byte integer. Without the attribute the id is 0. 0xFFFFFFFF is invalid |
| `ZPL_RDEV` | Block and character devices | Device number, below |
| `ZPL_DACL_COUNT` | Written for every object | Number of ACL entries |
| `ZPL_DACL_ACES` | Written for every object | The ACL entries, packed (§ ACL Version 1) |
| `ZPL_XATTR` | Optional | Object number of the extended attribute directory |
| `ZPL_DXATTR` | Optional | Packed extended attributes (§ Extended Attributes) |
| `ZPL_SYMLINK` | Symbolic links | The target, without a terminating NUL |
| `ZPL_SCANSTAMP` | Optional | 32 opaque bytes of a virus scanner (unobserved). A writer preserves them |

- **Times** are two 8-byte integers: seconds since 1970-01-01 00:00:00 UTC, signed, then
  nanoseconds, 0 to 999,999,999.
- **Parent.** The value is not corrected when the name it refers to is removed while other names
  remain. For an object that is not a directory it is a hint, and may name a directory that does not
  hold the object, or a free object. For a directory it is exact: `..` of a directory is its
  `ZPL_PARENT`.
- **Device numbers.** The encoding differs by the system that wrote it, and nothing on disk tells
  which. Linux stores its kernel's device number, major << 20 | minor. FreeBSD stores major << 32 |
  minor. A value above 0xFFFFFFFF is of the second form; a smaller one is ambiguous.
- **Link count limit.** Linux refuses a new link when the count is 2,147,483,647, and reads only the
  low 32 bits. FreeBSD has no smaller limit than 64 bits.
- OpenZFS reads an object without `ZPL_DACL_COUNT` and `ZPL_DACL_ACES`, which some other writers
  produced. Its permissions are those of `ZPL_MODE`.

Source: OpenZFS `module/zfs/zfs_sa.c`, `module/zfs/zfs_znode.c`, `include/sys/zfs_project.h`,
`include/os/linux/zfs/sys/zfs_znode_impl.h`, `include/os/linux/zfs/sys/zfs_vfsops_os.h`,
`module/os/linux/zfs/zfs_znode_os.c`, `module/os/linux/zfs/zpl_inode.c`,
`module/os/freebsd/zfs/zfs_znode_os.c`, `module/os/linux/zfs/zfs_acl.c`.

---

## Flags

`ZPL_FLAGS` (`zp_flags` in a legacy object):

| Bit | Value | Name | Meaning |
|---|---|---|---|
| 0 | 0x1 | `ZFS_XATTR` | The object is an extended attribute directory or a file in one |
| 1 | 0x2 | `ZFS_INHERIT_ACE` | A directory whose ACL has entries to inherit (unobserved) |
| 2 | 0x4 | `ZFS_ACL_TRIVIAL` | The ACL says no more than the mode (§ ACL and Mode) |
| 3 | 0x8 | `ZFS_ACL_OBJ_ACE` | The ACL has an object entry (unobserved) |
| 4 | 0x10 | `ZFS_ACL_PROTECTED` | The ACL does not take inherited entries (unobserved) |
| 5 | 0x20 | `ZFS_ACL_DEFAULTED` | The ACL was set by default (unobserved) |
| 6 | 0x40 | `ZFS_ACL_AUTO_INHERIT` | The ACL was made by automatic inheritance |
| 7 | 0x80 | `ZFS_BONUS_SCANSTAMP` | A legacy object has a scan stamp after its attributes (unobserved) |
| 8 | 0x100 | `ZFS_NO_EXECS_DENIED` | No one is denied execute permission (§ ACL and Mode) |
| 32 | 0x0000000100000000 | `ZFS_READONLY` | The contents may not be written, whatever the ACL allows. Ignored on a directory (unobserved) |
| 33 | 0x0000000200000000 | `ZFS_HIDDEN` | SMB attribute (unobserved) |
| 34 | 0x0000000400000000 | `ZFS_SYSTEM` | SMB attribute (unobserved) |
| 35 | 0x0000000800000000 | `ZFS_ARCHIVE` | SMB attribute: changed since the last backup |
| 36 | 0x0000001000000000 | `ZFS_IMMUTABLE` | Contents, size, owner, group, mode, ACL and the times other than the access time may not change, and the object may not be unlinked or renamed |
| 37 | 0x0000002000000000 | `ZFS_NOUNLINK` | The object may not be unlinked or renamed. On a directory: nor may the entries in it (unobserved) |
| 38 | 0x0000004000000000 | `ZFS_APPENDONLY` | Writes only at or after the end of the file |
| 39 | 0x0000008000000000 | `ZFS_NODUMP` | A backup program should skip the object |
| 40 | 0x0000010000000000 | `ZFS_OPAQUE` | Opaque directory of a union mount (unobserved) |
| 41 | 0x0000020000000000 | `ZFS_AV_QUARANTINED` | A virus scanner quarantined the file (unobserved) |
| 42 | 0x0000040000000000 | `ZFS_AV_MODIFIED` | Changed since the last virus scan |
| 43 | 0x0000080000000000 | `ZFS_REPARSE` | SMB reparse point (unobserved) |
| 44 | 0x0000100000000000 | `ZFS_OFFLINE` | SMB attribute (unobserved) |
| 45 | 0x0000200000000000 | `ZFS_SPARSE` | SMB attribute. Cleared when the file is truncated to 0 (unobserved) |
| 46 | 0x0000400000000000 | `ZFS_PROJINHERIT` | Objects created in the directory take its project id |
| 47 | 0x0000800000000000 | `ZFS_PROJID` | The object has `ZPL_PROJID`. It does not say that the id differs from 0 |

- All other bits are written as 0 for a new object and preserved in an existing one.
- A new object has:
  - `ZFS_ARCHIVE` and `ZFS_AV_MODIFIED`, when FUIDs are in use;
  - `ZFS_PROJID`, with the attribute, when the pool feature `project_quota` is enabled and the
    object has bonus type 44;
  - `ZFS_PROJINHERIT`, when its directory has it and the object is a regular file or a directory.
    The project id of a directory with this flag is taken by a new object of any type; otherwise the
    id is 0;
  - `ZFS_XATTR`, when its directory has it;
  - the ACL flags of its ACL.
- Bits 32 and above are meaningful only when the file system version is at least 3.

Source: OpenZFS `include/sys/zfs_znode.h`, `module/os/linux/zfs/zfs_znode_os.c`,
`module/os/linux/zfs/zfs_acl.c`, `module/os/linux/zfs/zfs_vnops_os.c`.

---

## Directories

A directory is an object of type 20, a ZAP ([zap.md](zap.md)) whose keys are names and whose values
are directory entries. A value is one 8-byte integer:

| Bits | Field | Meaning |
|---|---|---|
| 63:60 | Type | The file type bits of the object's mode, shifted right by 12. 0 when the file system version is 1 |
| 59:48 | Unused | Written as 0, ignored on reading |
| 47:0 | Object | Object number. MUST NOT be 0 |

| Type | File type |
|---|---|
| 1 | FIFO |
| 2 | Character device |
| 4 | Directory |
| 6 | Block device |
| 8 | Regular file |
| 10 | Symbolic link |
| 12 | Socket (unobserved) |
| 13 | Door (Solaris) (unobserved) |
| 14 | Event port (Solaris) (unobserved) |

- The type is a copy for listing a directory without reading each object. The mode is authoritative.
  A reader that gets 0 or an unlisted type reads the object's mode.
- `.` and `..` are not stored. A reader produces them from the directory's own number and its
  `ZPL_PARENT`. A writer MUST NOT add them.
- A directory has one name, or none when it is the root, a share directory, an extended attribute
  directory or in the delete queue.
- A directory is empty when its ZAP has no entry. The test uses the ZAP, not `ZPL_SIZE`.
- The order of entries has no meaning.

### Name Length

| Case | Longest name, in bytes |
|---|---|
| Without the dataset's `longname` feature | 255 |
| With it | 1023 |

- A name has at least 1 byte and contains neither NUL nor `/`. The key has a terminating NUL, which
  these lengths do not count.
- A name of more than 255 bytes needs the feature `longname` ([features.md](features.md)). The
  writer activates it for the dataset in the transaction group that adds the first such name.
  OpenZFS adds one only when the dataset property `longname` is on.
- The entry has the same form as any other: the long name is the ZAP key, and the value is the
  8-byte integer above. Only a ZAP of type 20 may hold such a key ([zap.md](zap.md)).
- Names already stored stay readable when the property is turned off.

### Names

Three properties in the master node govern how names compare. They choose the normalisation flags of
every directory ZAP of the file system:

| `normalization` | Form | Flags |
|---|---|---|
| 0 | none | 0 |
| 0x10 | NFD | 0x10 |
| 0x20 | NFKD | 0x20 |
| 0x50 | NFC | 0x50 |
| 0x60 | NFKC | 0x60 |

| `casesensitivity` | Meaning | Added flag |
|---|---|---|
| 0 | sensitive | none |
| 1 | insensitive | 0x02, fold to upper case |
| 2 | mixed | 0x02, fold to upper case |

- The flags of a directory ZAP are the OR of the two columns. They are stored in the ZAP, and its
  hashes are computed over the normalised and folded name ([zap.md](zap.md)). The name itself is
  stored as the user gave it. A writer MUST create every directory with the file system's flags.
- With flags 0 two names match when their bytes are equal.
- With a normalisation form and case sensitivity 0, they match when their normalised forms are
  equal.
- With case sensitivity 1, they match when their normalised and folded forms are equal.
- With case sensitivity 2, both comparisons exist: a caller that asks for a case-insensitive match
  gets the one of 1, any other that of 0.
- A writer MUST refuse a name that matches one already in the directory. For mixed, names that
  differ only in case are different.
- With `utf8only` 1, a writer MUST refuse a new name that is not valid UTF-8. `utf8only` is always 1
  when a normalisation form is set.
- A reader that does not implement the normalisation can list such a directory, and MUST NOT look
  names up by hash in it or change it.

Source: OpenZFS `include/sys/zfs_znode.h`, `include/sys/u8_textprep.h`, `module/zcommon/zfs_prop.c`,
`module/zfs/zfs_ioctl.c`, `module/os/linux/zfs/zfs_dir.c`, `module/os/linux/zfs/zfs_vnops_os.c`,
`module/os/linux/zfs/zfs_vfsops.c`.

---

## Symbolic Links

The target is `ZPL_SIZE` bytes without a terminating NUL. Its place depends on the bonus type:

| Bonus type | Place |
|---|---|
| 44 | The attribute `ZPL_SYMLINK`, whose length equals `ZPL_SIZE`. It goes to the spill block when the bonus has no room |
| 17, and `zp_size` + 264 is at most the bonus length | The bonus area at offset 0x108 |
| 17, otherwise | The start of data block 0 of the object |

- A writer of a legacy link uses the bonus when 264 + length is at most 320, and sets the bonus
  length to that sum.
- OpenZFS refuses to create a target longer than its system's path limit: 4096 bytes on Linux. A
  reader checks the size against a limit of its own before it allocates memory.

Source: OpenZFS `module/zfs/zfs_sa.c`, `module/os/linux/zfs/zfs_vnops_os.c`.

---

## File Data

The contents of a regular file are the data blocks of its object (type 19), byte n of the file at
byte n of the object ([dmu.md](dmu.md)).

- `ZPL_SIZE` is the length of the file. The dnode's largest block number does not determine it, in
  either direction: a file can end in a hole, and blocks can exist past the end.
- A block that is a hole, or past the largest block number, reads as zeros up to `ZPL_SIZE`.
- **Bytes past the end.** A block is always stored whole. A writer MUST keep every stored byte at or
  after `ZPL_SIZE` zero, in the last block and in any block after it, or free the block: when the
  file is extended later, these bytes become part of it without being written.

### Block Size

All blocks of an object have the same logical size, a multiple of 512, from 512 to the largest block
the dataset allows. The dataset property `recordsize` ([dsl.md](dsl.md)) is an upper bound for new
files, not a fact about an existing one: a reader takes the size from the dnode.

- **A file of more than one block MUST have a block size that is a power of two.** OpenZFS addresses
  an object with another block size as a single block.
- The block size of an object can change only while the object has no block other than block 0.
- A new file object has block size 512 and no blocks.

How OpenZFS chooses the size when it writes up to offset E, while the file is not longer than one
block of the present size B:

1. With B at most `recordsize`, or B a power of two: the new size is the smaller of `recordsize` and
   E rounded up to 512.
2. With B above `recordsize` and not a power of two: the smaller of the next power of two above B
   and E rounded up to 512.
3. The size is never reduced: if the result is below B, B stays.

A file that fits in one block therefore has a block just large enough, and the block grows to
`recordsize` before a second one is added. Once the file is longer than one block its size is fixed.
A block larger than 131,072 bytes needs the feature `large_blocks` ([features.md](features.md)).

Growing rewrites block 0 at the new size in the same transaction as the write; the added bytes are
zero.

Source: OpenZFS `module/zfs/zfs_vnops.c`, `module/os/linux/zfs/zfs_znode_os.c`,
`module/zfs/dnode.c`, `module/zfs/dbuf.c`.

---

## Extended Attributes

An object's extended attributes are in one of two forms, or split between both. A name MUST NOT be
in both at once: a writer that stores a name in one form removes it from the other. When a name is
in both anyway, the attribute form counts.

To find an attribute: look in `ZPL_DXATTR`, when the object has it, and then in the directory of
`ZPL_XATTR`, when it has one. To list them, join the two.

### Attribute Form

`ZPL_DXATTR` holds one nvlist, packed in the XDR encoding with its stream header
([labels.md](labels.md)). Each pair is one extended attribute: the pair's name is the attribute's
name, its type is byte array (number 10), and its value is the attribute's value. Names are unique.

- OpenZFS stores a value of at most 32,768 bytes in this form, and adds no value when the packed
  nvlist before the addition is longer than 65,536 bytes. The result has to fit the attribute's
  2-byte length: at most 65,535 bytes. What does not fit goes to the directory form.
- The attribute needs an object of bonus type 44.
- A writer removes the pair to remove an attribute. An empty nvlist may remain.
- An nvlist that does not decode is damage of all attributes in it. A pair of another type is not an
  extended attribute, and a reader skips it.

### Directory Form

`ZPL_XATTR` holds the object number of a directory object (type 20) with these properties:

- mode 0041777 (octal), the owner and group of the object it belongs to, and the flag `ZFS_XATTR`;
- `ZPL_PARENT` the object it belongs to, and link count 2. It adds nothing to that object's link
  count;
- one entry for each extended attribute. The key is the name, and the entry names a regular file
  whose contents are the value. These files have the flag `ZFS_XATTR`, link count 1 and this
  directory as parent.

No directory entry names this directory. The value's length is the file's `ZPL_SIZE`, without a
limit of its own in the format. A file with the flag `ZFS_XATTR` MUST NOT be linked or renamed into
a directory without it, and the reverse. An attribute directory and the files in it have no extended
attributes of their own.

### Names

| System | Namespace | Stored name |
|---|---|---|
| Linux | user | `user.NAME`. On reading, when it is absent, `NAME` without a prefix is tried |
| Linux | trusted | `trusted.NAME` |
| Linux | security | `security.NAME` |
| Linux | POSIX ACLs, when the dataset property `acltype` is `posix` | `system.posix_acl_access`, `system.posix_acl_default` |
| FreeBSD | user | `NAME` without a prefix by default. On reading, when it is absent, `user.NAME` is tried |
| FreeBSD | system | `freebsd:system:NAME` |

- The prefixes `freebsd:`, `security.`, `system.`, `trusted.` and `user.` are reserved. An
  unprefixed name that begins with one of them, or contains `/`, MUST NOT be created from a user's
  name.
- A writer that sets a user attribute under one of the two forms of its name removes the other.
- A name that fits no row is preserved.
- The value of the two POSIX ACL attributes is the one the Linux kernel's own extended attribute
  interface uses, in little-endian order whatever the pool's: a 4-byte version, 2, then entries of 8
  bytes to the end of the value.

  | Offset in the entry | Size | Meaning |
  |---|---|---|
  | 0x00 | 2 | Who: 0x01 the file's owner, 0x02 a user, 0x04 the file's group, 0x08 a group, 0x10 the mask, 0x20 everyone else |
  | 0x02 | 2 | Permissions: 4 read, 2 write, 1 execute |
  | 0x04 | 4 | The id of the user or group. 0xFFFFFFFF for the other four kinds |

  The entries are in ascending order of the first field. An ACL has one entry for
  each of 0x01, 0x04 and 0x20, and one for 0x10 if it has any for 0x02 or 0x08.

Source: OpenZFS `module/zfs/zfs_sa.c`, `include/sys/zfs_sa.h`, `include/sys/nvpair.h`,
`module/os/linux/zfs/zpl_xattr.c`, `module/os/linux/zfs/zfs_dir.c`,
`module/os/freebsd/zfs/zfs_vnops_os.c`; for the ACL value, the Linux user interface headers
`linux/posix_acl_xattr.h` and `linux/posix_acl.h`, acl(5), and a pool of OpenZFS 2.4.5, observed.

---

## ACLs

An ACL is an ordered list of entries (ACE) with the semantics of NFSv4. Every object has one,
whatever the dataset property `acltype` says. Two entry formats exist. Objects of bonus type 44
always have version 1; a legacy object names its version.

### ACL Version 1

An entry is 8, 16 or 48 bytes. All have the same start:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 2 | `z_type` | Entry type |
| 0x02 | 2 | `z_flags` | Entry flags, which also say whom the entry is for |
| 0x04 | 4 | `z_access_mask` | Access mask |
| 0x08 | 8 | `z_fuid` | FUID of the user or group. Absent in an 8-byte entry (unobserved) |
| 0x10 | 16 | `z_object_type` | Object GUID. Only in a 48-byte entry (unobserved) |
| 0x20 | 16 | `z_inherit_type` | Inherited object GUID. Only in a 48-byte entry (unobserved) |

The size is decided in this order:

1. Type 5, 6, 7 or 8: 48 bytes.
2. Type 0 or 1, and the entry is for the owner, the owning group or everyone: 8 bytes.
3. Any other: 16 bytes.

Entries follow each other without padding. Every size is a multiple of 8.

### ACL Version 0

Every entry is 12 bytes:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 4 | `z_fuid` | Id of the user or group |
| 0x04 | 4 | `z_access_mask` | Access mask |
| 0x08 | 2 | `z_flags` | Entry flags |
| 0x0A | 2 | `z_type` | Entry type; 0 to 3 only |

### Entry Flags, Types and Masks

Whom an entry is for, from the bits 0x7040 of the flags:

| Value of (flags AND 0x7040) | For |
|---|---|
| 0x1000 | `owner@`: the file's owner |
| 0x2040 | `group@`: the file's group |
| 0x4000 | `everyone@`: all, owner and group included |
| 0x0040 | The group named by the id (unobserved) |
| 0x0000 | The user named by the id (unobserved) |

Any other value is invalid for the types 0 to 3. The id of an entry for the owner, the group or
everyone is ignored where it is present.

| Flag | Name | Meaning |
|---|---|---|
| 0x0001 | File inherit | New files in the directory take the entry |
| 0x0002 | Directory inherit | New directories in the directory take the entry |
| 0x0004 | No propagate | A new directory takes the entry without its inherit flags |
| 0x0008 | Inherit only | The entry does not apply to the directory itself |
| 0x0010 | Successful access | For audit and alarm: on success |
| 0x0020 | Failed access | For audit and alarm: on failure |
| 0x0080 | Inherited | The entry came from the parent directory |

Every flag of this table: (unobserved). 0x0004 and 0x0008 are valid only together with 0x0001 or
0x0002.

| Type | Meaning |
|---|---|
| 0 | Allow |
| 1 | Deny |
| 2 | Audit |
| 3 | Alarm |
| 4 | Allow, compound |
| 5, 6, 7, 8 | Allow, deny, audit, alarm for one object type |
| 9, 10 | Allow, deny with a callback |
| 11, 12 | The same for one object type |
| 13, 14 | Audit, alarm with a callback |
| 15, 16 | The same for one object type |

Observed pools hold the types 0 and 1. Every other type: (unobserved).

Only types 0 and 1 decide access. A type above 16 is invalid. A writer preserves entries of the
types 2 to 16.

| Mask bit | On a file | On a directory |
|---|---|---|
| 0x00000001 | Read data | List entries |
| 0x00000002 | Write data | Add a file |
| 0x00000004 | Append data | Add a directory |
| 0x00000008 | Read extended attributes | The same |
| 0x00000010 | Write extended attributes | The same |
| 0x00000020 | Execute | Search |
| 0x00000040 | | Delete a child |
| 0x00000080 | Read attributes | The same |
| 0x00000100 | Write attributes | The same |
| 0x00010000 | Delete | The same |
| 0x00020000 | Read the ACL | The same |
| 0x00040000 | Write the ACL | The same |
| 0x00080000 | Change the owner | The same |
| 0x00100000 | Synchronise | The same |

### ACL in an SA Object

`ZPL_DACL_ACES` holds the entries and `ZPL_DACL_COUNT` their number. The number is the one that
counts: a reader walks that many entries and MUST check that each ends inside the attribute. An
entry that does not is damage of the ACL. An ACL longer than an attribute can be (65,535 bytes)
cannot be stored.

### ACL in a Legacy Object

`ZPL_ZNODE_ACL` is 88 bytes:

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0x00 | 8 | `z_acl_extern_obj` | Object number of the external ACL object; 0 when the entries are in this structure. Not 0: (unobserved) |
| 0x08 | 4 | `z_acl_size` | Version 1: size of all entries in bytes. Version 0: number of entries |
| 0x0C | 2 | `z_acl_version` | 0 or 1 |
| 0x0E | 2 | `z_acl_count` | Version 1: number of entries. Version 0: ignored. OpenZFS writes the size in bytes, and older writers wrote 0 |
| 0x10 | 72 | `z_ace_data` | The entries, when they fit: six of version 0 |

### External ACL Object

An ACL of more than 72 bytes of a legacy object is in an object of its own (unobserved), at offset 0
of its data, with the size that the structure above gives:

| ACL version | Object type | Bonus type |
|---|---|---|
| 0 | 18 | 0, no bonus |
| 1 | 33 | 34, of 320 bytes, unused |

It is freed when the ACL fits in 72 bytes again, when its version changes, when the object it
belongs to is freed, and when that object is converted to bonus type 44.

### ACL and Mode

The mode and the ACL are two views of the same permissions, and a writer MUST keep them consistent,
with one exception. In a dataset whose property `acltype` is `posix`, access is decided by the mode
and the POSIX ACL attributes (§ Extended Attributes), and OpenZFS on Linux changes the mode without
the ACL when it creates an object: it makes the ACL first and then takes the caller's file mode
mask, or the parent's default POSIX ACL, out of the mode. The ACL then grants more than the mode,
with `ZFS_ACL_TRIVIAL` set. So a reader MUST take the mode, and not the ACL, whenever that flag is
set, and a checker MUST NOT report such a difference as damage.

**From ACL to mode.** The type bits and the bits 07000 stay. Each of the nine permission bits is
decided by the first entry, in order, that is not inherit-only, speaks of the class and has the mask
bit: an allow entry sets the bit, another type clears it. A bit that no entry decides is 0.

| Class | Entries that speak of it |
|---|---|
| Owner | `owner@`, `everyone@`, and an entry for the user whose id is `ZPL_UID` |
| Group | `group@`, `everyone@`, and an entry for the group whose id is `ZPL_GID` |
| Other | `everyone@` |

The mask bits are 0x1 for read, 0x2 for write, 0x20 for execute.

`ZFS_NO_EXECS_DENIED` is set when all three execute bits result as 1 and no entry for another user
or group denies execute; otherwise it is clear. A reader MAY then grant search of a directory to
anyone without reading the ACL. A writer that does not compute it clears it.

**From mode to ACL.** An object created without inherited entries has the ACL below, in this order.
Each mask is the constant OR the bits for the permissions named: read 0x1, execute 0x20, write 0x6
on a file and 0x46 on a directory. Other writers made other ACLs for the same mode: six entries,
alternately deny and allow, in pools of version 1 to 15, and write as 0x6 on a directory or 0x46 on
a file in some of version 5000. A reader evaluates what is stored and expects no particular form.

| Entry | Type | Mask | Present |
|---|---|---|---|
| `owner@` | 0 | Permissions that owner and other have and group has not | When not 0 |
| `owner@` | 1 | Permissions that the owner has not, and group or other has | When not 0 |
| `group@` | 1 | Permissions that the group has not, and other has | When not 0 |
| `owner@` | 0 | 0x1E0198 OR the owner's permissions | Always |
| `group@` | 0 | 0x120088 OR the group's permissions | Always |
| `everyone@` | 0 | 0x120088 OR the permissions of other | Always |

A file of mode 0644 thus has three entries and 24 bytes, with the masks 0x1E019F, 0x120089 and
0x120089.

**The trivial flag.** `ZFS_ACL_TRIVIAL` tells a reader that the mode alone decides access. It MUST
be set only when every entry of the ACL meets all of these:

- it is for `owner@`, `group@` or `everyone@`;
- it has none of the flags 0x1, 0x2, 0x4 and 0x8;
- its mask has no 0x10000 (delete), and 0x40 (delete a child) only together with 0x2;
- if it denies, its mask has neither 0x20000 nor 0x80;
- if it allows and is not for `owner@`, its mask has none of 0x80000, 0x40000, 0x100 and 0x10.

It is clear otherwise. A clear flag on a trivial ACL is valid: the reader then evaluates the ACL.

**Changes.**

- A change of the mode replaces the ACL by one that yields the new mode. OpenZFS drops the entries
  for `owner@`, `group@` and `everyone@`, and puts the first three rows of the table above before
  the entries that are left and the last three after them. In a directory, a dropped entry with 0x1
  or 0x2 stays as an inherit-only one. When the dataset property `aclmode` is `discard` (0), no old
  entry is left. When it is `groupmask` (2), the masks of the allow entries that are left, other
  than inherit-only ones, are reduced to those of the new `group@` entry.
- A change of the ACL recomputes `ZPL_MODE`, `ZFS_NO_EXECS_DENIED` and the ACL flags of § Flags.
- A change of owner or group recomputes the mode, except when `acltype` is `posix`, because entries
  for a named user or group can now speak of another class.

**Inheritance.** When a directory has `ZFS_INHERIT_ACE` and not `ZFS_XATTR`, an object created in
it, other than a symbolic link, starts from the directory's entries, in order:

1. Take the entries that apply. For a new directory: those with 0x2, and those with 0x1 and without
   0x4. For any other object: those with 0x1.
2. Apply the dataset property `aclinherit`, below.
3. Add the flag 0x80. On an object that is not a directory, and for an entry with 0x4, clear 0x1,
   0x2, 0x4 and 0x8. In the other entries of a directory, set 0x8 when the entry has 0x1 without
   0x2, and clear it otherwise.
4. Unless an exception below applies, add the entries of the table "From mode to ACL": the first
   three rows before the inherited entries, the last three after them.
5. Compute the mode and the flags from the result.

| `aclinherit` | Number | Effect |
|---|---|---|
| `discard` | 0 | No entry is taken |
| `noallow` | 1 | Allow entries are not taken |
| `passthrough` | 3 | Entries are taken unchanged |
| `restricted` | 4 | 0x40000 and 0x80000 are removed from the masks of allow entries |
| `passthrough-x` | 5 | As `passthrough`, but 0x20 is removed from the allow entries of an object that is not a directory and is created without any execute bit |

Step 4 is left out when the property is `passthrough` or `passthrough-x` and an entry for `owner@`,
`group@` or `everyone@` was taken by a regular file, or by a directory through 0x2. OpenZFS also
leaves it out when the property `aclmode` is `restricted` and at least one entry was taken. With
`aclmode` `groupmask`, and `aclinherit` neither `passthrough` nor `passthrough-x`, step 4 also
reduces the masks of the inherited allow entries without 0x8 to those of the new `group@` entry.

These are policies of a writer. A reader needs none of them: the stored ACL is complete.

Source: OpenZFS `include/sys/zfs_acl.h`, `include/os/linux/spl/sys/acl.h`,
`module/os/linux/zfs/zfs_acl.c`, `module/os/linux/zfs/zpl_xattr.c`,
`module/os/linux/zfs/zpl_inode.c`. The other forms of the ACL, and the ACL that differs from the
mode: older pools and a pool of OpenZFS 2.4.5, observed.

---

## Accounting

The three accounting ZAPs, their keys and values, and the flags that say whether the counts are
complete are in [dmu.md](dmu.md) § Accounting Objects. This section says what a file object gives
them.

- Every file object counts (§ Objects and Types), attribute directories and the files in them
  included. So does an object in the delete queue, until it is freed.
- The user is the FUID in `ZPL_UID`, the group the FUID in `ZPL_GID`, and the project `ZPL_PROJID`
  when the flag `ZFS_PROJID` is set, else 0. A key is made from all 64 bits of the FUID. For a
  legacy object the ids are `zp_uid` and `zp_gid`, and the project is 0.
- OpenZFS reads them at the offsets of § The Fixed Prefix. An SA buffer whose magic is 0 counts for
  user, group and project 0. Any other magic that is not right in either byte order is damage.
- The project ZAP gets an entry for project 0 as for any other.

The steps that keep the counts are in [dmu.md](dmu.md). For a file system they mean:

- A change of owner, group or project moves the whole contribution of the object, its space
  included, from the old id to the new one. The writer needs both the old and the new ids, so it
  keeps those of the last committed state until the commit.
- The space of an object is known only after its blocks are allocated. The ZAPs are therefore
  updated after the file objects of the transaction group are written, and before the object-set
  block is.
- To complete the counts of a file system whose flags are clear, a writer marks every object changed
  once, in as many transaction groups as it needs, and sets the flags after the last of them. An
  interruption does no harm: each dnode records whether its object is counted.

Source: OpenZFS `module/zfs/dmu_objset.c`, `include/sys/dmu_objset.h`, `include/sys/dmu.h`,
`include/sys/dnode.h`, `module/zfs/zfs_quota.c`, `module/zfs/zap.c`.

---

## Quotas

Up to six ZAPs of type 40, named by the keys of § Master Node, hold the quotas. Each is created when
its first quota is set, in the transaction that adds its key.

| Part | Encoding |
|---|---|
| Key | The FUID or project id in lower-case hexadecimal, without a prefix. The object quota ZAPs use no `obj-` |
| Value | The quota, one 8-byte integer: bytes, or a number of objects |

- Quotas by user and group need file system version 4. Those by project also need the feature
  `project_quota`.
- An absent key means the default quota of the master node. To remove a quota, the key is removed; 0
  is not stored.
- An id is over its quota when its count is at least the quota. A writer then refuses an operation
  that would add to the count: a write that stores data, for bytes; the creation of an object, for
  both kinds.
- Project id 0 has no quota check.
- Neither check is exact. The counts are those of the last committed transaction group, so an id can
  go past its quota by what is in progress.

Source: OpenZFS `module/zfs/zfs_quota.c`, `module/zfs/zfs_vnops.c`, `module/os/linux/zfs/zfs_acl.c`,
`module/os/linux/zfs/zfs_vfsops.c`, `include/sys/zfs_project.h`.

---

## Changes by Operation

Each list below is one transaction: all of it reaches the disk in the same transaction group, or
none. Three more things belong to every operation and are not repeated:

- the accounting of every object it changes (§ Accounting), in the same transaction group;
- a new registry, layout (§ System Attributes) or FUID table entry (§ FUID Table) that a value
  needs;
- the intent-log record, when the change has to be durable before the commit
  ([intent-log.md](intent-log.md)).

Two changes of times are named:

| Name | Sets | Flags, when FUIDs are in use |
|---|---|---|
| **Content change** | `ZPL_MTIME` and `ZPL_CTIME` to now | Sets `ZFS_ARCHIVE` and `ZFS_AV_MODIFIED` |
| **State change** | `ZPL_CTIME` to now | Sets `ZFS_ARCHIVE` |

No reader of the format depends on the two flags; they serve backup programs and virus scanners.

### Create

For a file, directory, symbolic link, device, FIFO or socket:

1. Allocate an object of type 19, or for a directory an empty ZAP of type 20 with the file system's
   normalisation flags.
2. Write its attributes: generation the current transaction group; link count 1, or 2 for a
   directory; size 0, or 2 for a directory, or the target's length for a symbolic link; parent the
   directory; all four times now; flags by § Flags; the ACL; and by type the device number or the
   target.
3. Add the directory entry.
4. Directory: size + 1, link count + 1 when the new object is a directory, content change.

A temporary file without a name is created with link count 0, and instead of steps 3 and 4 its entry
in the delete queue is added.

### Link

1. Object: link count + 1, parent the directory of the new name, state change.
2. Add the directory entry.
3. Directory: size + 1, content change.
4. When the link count was 0 (a temporary file): remove the entry from the delete queue.

Refused: a directory; an object whose flag `ZFS_XATTR` differs from the directory's; a directory
with `ZFS_PROJINHERIT` whose project id differs from the object's; any other object that is in the
delete queue.

### Unlink and Remove Directory

1. Remove the directory entry.
2. Object, when other names remain: link count - 1, state change. Its parent is not changed.
3. Object, when this was the last name, and for every directory: link count 0, and an entry in the
   delete queue. A directory goes from 2 to 0.
4. Directory: size - 1, link count - 1 when the removed object is a directory, content change.

Refused: a directory that is not empty.

The object stays complete in the delete queue while it is open. When the last user closes it, or at
the next read-write mount, it is freed (§ Final Removal). A writer MAY do both in one transaction
when the object is not open and small: the entry in the delete queue is then not made, and the
changes of § Final Removal, step 3, go into this transaction.

### Rename

1. Remove the old entry from the source directory: size - 1, link count - 1 when the moved object is
   a directory, content change.
2. When the new name exists: unlink the object it names, as above.
3. Add the new entry to the target directory: size + 1, link count + 1 when the moved object is a
   directory, content change.
4. Moved object: parent the target directory, state change, the flag `ZFS_AV_MODIFIED` set, and
   `ZFS_PROJINHERIT` set when the target directory has it. Its link count does not change.

- Within one directory the sums cancel, and the link count and size end as they were, less those of
  a replaced object.
- Refused: a directory into itself or below itself; a directory over an object of another type, and
  the reverse; a directory over one that is not empty; a difference in the flag `ZFS_XATTR`; a move
  to another directory that has `ZFS_PROJINHERIT` and a project id other than the object's.
- When both names already name the same object, nothing is changed.
- An exchange of two names makes steps 1, 3 and 4 for both objects, each taking the other's entry,
  in one transaction. A whiteout rename also creates a character device with device number 0 under
  the old name.

### Write

For each part of the written range that fits one transaction:

1. Grow block 0, when the block size changes (§ Block Size).
2. Write the data.
3. Size, when the part ends past it: the end of the part.
4. Content change.
5. Mode without the bits 06000, when any execute bit is set and the writing user may not keep them.

The new size MUST NOT be committed before the data it covers: a reader would return zeros for data
that was acknowledged.

### Truncate

To a smaller size:

1. Free every block that lies wholly at or after the new end, and set the bytes from the new end to
   the end of its block to zero.
2. Size: the new end. When it is 0, clear `ZFS_SPARSE`.
3. Content change.

OpenZFS makes step 1 in transactions of its own before step 2, since a large file can need many, and
step 3 in another one after it. A crash between them leaves the old size with zeros at the end. The
reverse order is an error: a transaction group MUST NOT hold the smaller size together with non-zero
bytes past it (§ File Data).

To a larger size: the size, the block size when the file has one block and grows past it, and a
content change. No data is written; the new range is a hole.

Freeing a range inside a file changes the blocks and makes a content change. The size stays.

### Change of Attributes

- Mode, or ACL: the mode, the ACL and the flags together (§ ACL and Mode), state change.
- Owner, group: the id, the mode where the ACL makes it differ, state change. The same ids are given
  to the extended attribute directory in this transaction, and to the files in it in later ones.
- Project id: `ZPL_PROJID` and `ZFS_PROJID` (§ The Fixed Prefix), state change, and the extended
  attribute directory as for an owner.
- Extended attribute in the attribute form: `ZPL_DXATTR`, state change.
- Extended attribute in the directory form: the directory, with `ZPL_XATTR`, when it is the first
  one; then a create, write or unlink in that directory.
- Access time: `ZPL_ATIME` alone.

### Final Removal

Frees an object of the delete queue:

1. An extended attribute directory: unlink each entry in it, one transaction each. The files go to
   the delete queue and are freed the same way.
2. A regular file: free its data blocks, in as many transactions as needed. The object stays valid
   in between.
3. In one last transaction: when the object has `ZPL_XATTR`, set that directory's link count to 0
   and add it to the delete queue; remove the object's own entry from the queue; free the external
   ACL object, if any; free the object.

- The blocks of a directory are freed only in step 3. A ZAP with some blocks missing is damage.
- A writer that cannot finish a step leaves the object in the queue, and the next read-write mount
  starts again at step 1.

Source: OpenZFS `module/os/linux/zfs/zfs_vnops_os.c`, `module/os/linux/zfs/zfs_dir.c`,
`module/os/linux/zfs/zfs_znode_os.c`, `module/os/freebsd/zfs/zfs_dir.c`, `module/zfs/zfs_vnops.c`,
`module/zfs/zfs_sa.c`.

---

## Summarized By

None
