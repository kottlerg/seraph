# blockd

The block layer: it finds every disk, reads each one's partition table, and has the disk's block
server grant a partition when [vfsd](../vfsd/README.md), its one client, asks for one.

No transfer passes through blockd. A filesystem driver, and the swap service, send theirs to the
block server itself, on the partition capability that server minted
([shared/blk-server/README.md](../../shared/blk-server/README.md)), and vfsd keeps the capability
that ends each grant. blockd keeps neither, so its death costs no mount, and vfsd starts another.

---

## Source Layout

```
blockd/
├── Cargo.toml
├── README.md
├── gpt/                     # `blockd-gpt` crate: pure host-tested GPT-format parser; its
│                            # property (src/property.rs), its proof harnesses (`proofs` in
│                            # src/lib.rs, docs/testing.md § Bounded verification) and fuzz
│                            # inputs (fuzz/gpt/), the fuzz target `gpt` (docs/testing.md
│                            # § Fuzzing); xtask reads the images it builds with it
└── src/
    ├── lib.rs               # The disks found and how each stands, and what a settle waits
    │                        # for; host-tested
    ├── main.rs              # Entry, and the discovery of drivers through devmgr
    ├── read.rs              # Listing a block server's disks and reading their tables
    └── serve.rs             # The requests of vfsd
```

---

## Disks

A **block server** is a process that serves the block contract: a block driver devmgr binds, or a
**presenter**, a service that stacks a volume on a block capability it holds, which vfsd registers
with `PRESENT_DISKS`. No presenter is in the tree. One server may serve several disks
(`BLK_GET_DISK`), each of which blockd holds as a disk of its own, by a whole-disk capability of
its own.

- **Identity.** A disk is named by its server, the driver's ordinal in devmgr's `block` class or
  the identity vfsd gave a presenter, and its number there (`blockd_labels::DiskId`). devmgr gives
  an ordinal to one driver for the whole boot, so the name holds over a restart of blockd.
- **Location.** The PCI function devmgr reports for the driver (`QUERY_DEVICE_LOCATION`) and, for a
  driver that serves several disks, where the disk sits beneath it, which the driver reports
  (`ipc::blk_location`). blockd logs both for each disk.
- **State.** A disk is *reading* until its table is read, then *held*; once devmgr withdrew its
  driver it is *removed*, for the rest of the boot. A disk whose table cannot be read is held with
  no partition.

---

## Discovery

A `SETTLE` from vfsd starts a discovery, on the main thread: blockd asks devmgr about each driver it
knows and drops the disks of one that is withdrawn, then sends `QUERY_DEVICE` from the first ordinal
not yet seen until devmgr serves none. Each server found gets a thread of its own, which lists the
server's disks, at most `MAX_DISKS_PER_SERVER`, and reads each one's table, so a server that does
not answer holds up no other.

A table is read through a scratch page of the disk's own, which blockd takes from memmgr, registers
on the disk's whole-disk capability and gives back when the table is read; memmgr grants it to no
one else while the server still holds a capability on it or a mapping of it. The parser reads a copy
of each block. All the calls of one read are bounded together (`BLK_ANSWER_TIMEOUT_MS`). A server
that serves no read yet, since devmgr has not mapped the page for it or a system sleep holds the
disk, is waited for 5 s (`READ_WAIT`); the disk then stays *reading*, and its turn comes again after
the server's other disks, for as long as that lasts.

The reply to the `SETTLE` waits for the disks: all those still being read, when vfsd asks for that
at its start, or those found at most a few seconds ago. It comes within 30 s (`SETTLE_BOUND_MS`),
whatever devmgr and the servers do.

---

## Requests

vfsd holds the one capability on blockd's endpoint. The labels, their words and their refusals are
[`shared/ipc/src/blockd_labels.rs`](../../shared/ipc/src/blockd_labels.rs)'s and
[`blockd_errors.rs`](../../shared/ipc/src/blockd_errors.rs)'s, and the request gate admits each
([docs/ipc-design.md](../../docs/ipc-design.md)).

| Label | Answer |
|---|---|
| `SETTLE` | Discovers and waits as above; the count of disks |
| `GET_DISK` | One disk's identity, state, location and count of partitions |
| `GET_PARTITIONS` | Partitions of a held disk, as many as one reply carries |
| `GRANT_PARTITION` | The two capabilities of a new grant of a partition, read-only or read-write |
| `PRESENT_DISKS` | Registers a presenter |

`GRANT_PARTITION` names a range, which must be a partition of the disk's table, whole. blockd sends
the disk's server `REGISTER_PARTITION` and hands on what it answers. At most two grants wait for a
server at once and another is refused `BUSY`, so servers that do not answer leave every other
request served. When the reply does not reach vfsd, blockd retires the grant, since no one else
could.

---

## Supervision

vfsd starts blockd from the boot bundle, before the root is mounted, and from
`/system/services/blockd` after a death, within a restart budget and the retries of a failed start
([vfsd/README.md](../vfsd/README.md) § Responsibilities). blockd keeps no state a restart loses: the
next one finds the drivers through devmgr and reads the tables again.

A grant made just before a death may reach no one. Its two capabilities end with blockd, so no
process reaches the partition through it, but the server keeps its record of the grant until the
server ends. The restart budget bounds how many such records a boot can leave.

blockd declares itself on the core path at startup (`DECLARE_NO_CORE`, [procmgr IPC
Interface](../procmgr/docs/ipc-interface.md) § Label 26: `DECLARE_NO_CORE`), since a mount, and the
restarted driver of a mount below `/`, wait for its grant: the crash service reports its death and
writes no core of it.

blockd is a node of the system reserve, whichever image vfsd starts it from: swapd, which ends a
pressure episode, takes its partition through blockd at each start, so neither blockd nor its
restart may wait for memory an episode holds ([memmgr Memory
Pool](../memmgr/docs/memory-pool.md#distribution-policy) § Distribution policy, **System reserve**).

blockd parses partition tables, whose bytes a disk's maker chooses, and trusts no block server. vfsd
trusts no answer of blockd: it bounds each wait, decodes each record strictly and ends an instance
that breaks the protocol ([docs/threat-model.md](../../docs/threat-model.md) § Disk Images).

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/storage.md](../../docs/storage.md) | The storage stack, its capability chain, and how a partition takes a role |
| [docs/boot-media.md](../../docs/boot-media.md) | Why blockd is in the boot bundle |
| [docs/threat-model.md](../../docs/threat-model.md) | What a disk's bytes can reach |
| [docs/supervision.md](../../docs/supervision.md) | How a restart shape is chosen |
| [docs/limits.md](../../docs/limits.md) | Its bounds |
| [docs/testing.md](../../docs/testing.md) | The parser's fuzz target and proofs |

---

## Summarized By

[services/README.md](../README.md), [services/vfsd/README.md](../vfsd/README.md)
