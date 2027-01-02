# zfs

Driver for the ZFS on-disk format, compatible with pools OpenZFS writes and built without its code
(design intent; not yet implemented). One driver process serves one pool and gives each mounted
dataset an endpoint of its own, in the filesystem driver model of
[services/fs/README.md](../README.md). The design, its conditions and the slices the driver is built
in are [#1962](https://github.com/kottlerg/seraph/issues/1962)'s.

What exists in the tree is the specification of the on-disk format, under `docs/`. The driver's
decoders, write engine and process are not written.

---

## Source Layout

```
zfs/
├── README.md
└── docs/
    ├── on-disk-format.md       # Start here: reference release, notation, index, path to a file
    ├── labels.md               # Vdev labels, the configuration nvlist, uberblocks
    ├── block-pointers.md       # Block pointers, embedded and gang blocks
    ├── checksums.md            # Checksum algorithms, how they are chosen and keyed
    ├── compression.md          # Compression algorithms and their framing
    ├── dmu.md                  # Object sets, dnodes, object types, indirect trees
    ├── zap.md                  # Micro and fat ZAP objects
    ├── dsl.md                  # The MOS directory, directories, datasets, properties, deadlists
    ├── zpl.md                  # Files, directories, attributes, extended attributes, ACLs
    ├── space-maps.md           # Metaslabs, space maps, the log space map, vdev ZAPs
    ├── transaction-groups.md   # The commit: order of writes and flushes; import and export
    ├── intent-log.md           # The intent log: blocks, records, claim, replay
    ├── scan.md                 # Scrub state and the error logs
    └── features.md             # Feature flags, compatibility files, the feature registry
```

---

## Provenance

The driver is a clean-room implementation under GPL-2.0-only. The process was adopted on
[#1962](https://github.com/kottlerg/seraph/issues/1962), which states it in full; this section is
its record in the tree.

Two roles are kept apart, and no person or agent holds both:

- The **specification author** derives facts (on-disk layouts, field meanings, constants, feature
  semantics, compatibility behaviour) and writes them into `docs/` in the project's own prose and
  layout. The author may read published specifications and papers, the OpenZFS documentation and man
  pages, the MIT-licensed description at
  [mminkus/zfs-ondiskformat](https://github.com/mminkus/zfs-ondiskformat), OpenZFS source for format
  facts at the one pinned release, and pools OpenZFS wrote, observed from outside.
- The **implementer** writes the driver from `docs/`, the public standards it cites and observed
  pools. An implementer MUST NOT read or copy OpenZFS source. One who has held the specification
  author role MUST NOT implement the driver.

Rules for both:

- No file of OpenZFS, illumos, GRUB or the FreeBSD loader is ported or translated. No comment, test
  vector, figure, or prose of a man page or specification is copied. No CDDL, GPLv3 or Sun-copyright
  file enters the tree.
- A fact the code needs and `docs/` lacks is added to `docs/` by the specification author role
  before the code that uses it. An implementer does not look it up in the source.
- Each section of `docs/` names the source it was established from.
- Pool images written by OpenZFS, and the output of its `zdb` tool on them, are admissible as test
  data.
- The body of a pull request that adds driver code states that the work was written from the in-tree
  specification.

The component is named for the format it reads and writes.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/on-disk-format.md](docs/on-disk-format.md) | Reference release, notation, document index |
| [docs/labels.md](docs/labels.md) | Vdev labels and uberblocks |
| [docs/block-pointers.md](docs/block-pointers.md) | Block pointers, embedded and gang blocks |
| [docs/checksums.md](docs/checksums.md) | Checksum algorithms and their use |
| [docs/compression.md](docs/compression.md) | Compression algorithms and their framing |
| [docs/dmu.md](docs/dmu.md) | Object sets, dnodes and indirect trees |
| [docs/zap.md](docs/zap.md) | Micro and fat ZAP objects |
| [docs/dsl.md](docs/dsl.md) | Datasets, properties, deadlists, space accounting |
| [docs/zpl.md](docs/zpl.md) | Files, directories and their attributes |
| [docs/space-maps.md](docs/space-maps.md) | Metaslabs and space maps |
| [docs/transaction-groups.md](docs/transaction-groups.md) | The transaction-group commit |
| [docs/intent-log.md](docs/intent-log.md) | The intent log |
| [docs/scan.md](docs/scan.md) | Scrub state and error logs |
| [docs/features.md](docs/features.md) | Feature flags and the feature registry |
| [docs/storage.md](../../../docs/storage.md) | Storage composition, fs-driver and block contracts, failure invariants |
| [services/fs/docs/fs-driver-protocol.md](../docs/fs-driver-protocol.md) | IPC protocol between vfsd and fs drivers |

---

## Summarized By

None
