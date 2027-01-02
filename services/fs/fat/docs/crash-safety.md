# fs-fat crash safety

FAT has no commit ordering. Every mutation in `services/fs/fat` is a
sequence of independent block writes, and the on-disk state between
any two of them is a legitimate FAT layout the driver will accept on
the next mount. v0.1.0 accepts these windows — there is no journal
and no boot-time fsck.

This document enumerates the windows so callers can reason about what
they may observe after an interrupted operation.

---

## Write ordering

| Operation | Per-block order | Post-crash visible states |
|---|---|---|
| `FS_WRITE` (extending) | per new cluster, taken only past the clusters the old size needs: mark it end-of-chain, then link it after the chain's last cluster (a file with no chain takes its first cluster unlinked) → in file order, the sectors from the old size (or from the offset, when lower) to the write's end: zeros up to the offset, then the data, in runs of up to a page of sectors that follow each other on the device, one device write each; at each cluster boundary the next cluster is allocated and linked (or read from the chain) before the run ending at the previous cluster is written, so that run joins the next cluster when it follows on the device, and a failed allocation or sector read leaves the pending run unwritten → directory `first_cluster` and `size` | (a) old size, nothing changed; (b) old size, new clusters past EOF holding an earlier owner's bytes, zeros, or part of the new data, in an orphan cluster (no chain before) or an orphaned chain past EOF, and data sectors below the old size possibly already rewritten; (c) new size, the gap between the old size and the offset zeroed, new data. A failed request on a live system ends the chain where it ended before and then frees the clusters it added: (a), or (b) when a write of that fails too. A request whose offset lies more than 64 KiB past the old size writes 64 KiB of zeros and no data, in the same order, and (c) is then the longer file of zeros |
| `FS_WRITE` (in-place) | data cluster sectors, in runs of up to a page of contiguous sectors, one device write each | (a) old bytes; (b) new bytes; (c) some sectors new and the rest old, in any pattern, since the device may land the sectors of the write in any order until it is flushed. A partial sector is read-modify-written: each sector holds its old bytes or its new ones, never a mix. |
| `FS_CREATE` | (none yet — first cluster allocated lazily by the first `FS_WRITE`) → directory entry | (a) no entry; (b) entry present with `first_cluster = 0`, `size = 0` |
| `FS_MKDIR` | write "."/".." in a free cluster's first sector → zero its other sectors → mark it end-of-chain → directory entry | (a) no entry; (b) orphaned cluster holding "."/".." and zeros (looks like a stray empty directory by inode); (c) entry present pointing at the new cluster. A failed sector write leaves the FAT unchanged, and a failed mark is undone, so a failed request claims no cluster, except one whose entry's last write failed with the slot unreadable from the device, or whose undo failed too, which keeps it claimed: (b) or (c) |
| `FS_REMOVE` | LFN slots → `0xE5`; 8.3 entry → `0xE5`; FAT chain → free; on a failed slot write with the 8.3 entry still live on the device: restore the LFN slots' first bytes | (a) entry present; (b) LFN run deleted, 8.3 entry present (visible only under its short alias); (c) entry deleted, chain still linked → orphan cluster chain; (d) entry deleted, chain freed |
| `FS_TRUNCATE` (to zero) | directory entry `first_cluster` and `size` → 0; FAT chain → free | (a) old entry, chain linked; (b) entry empty, old chain still linked → orphan cluster chain; (c) entry empty, chain freed. A failed free on a live system leaves (b) or a partly freed orphan chain, never the entry on freed clusters |
| `FS_RENAME` | insert dest entry → mark src LFN slots, then src 8.3 entry, `0xE5`; on a failed src write with the src 8.3 entry still live on the device: mark dst slots `0xE5` → restore src LFN slots' first bytes | (a) only src present (after an interrupted undo with its LFN run still deleted, visible only under its short alias); (b) **both** src and dst present (two names referring to the same cluster chain — readers see the file twice; with the src LFN run already deleted, src is visible only under its short alias); (c) only dst present |
| Directory growth | zero a free cluster → mark it end-of-chain → link it after the directory's last cluster | (a) directory unchanged; (b) directory unchanged, the zeroed cluster orphaned; (c) directory one zeroed cluster longer, which reads as end of directory. A failed zero write leaves the FAT unchanged, and a failed mark or link is undone, leaving (a), or (b) or (c) when a write of the undo fails too, so the chain never reaches a cluster holding an earlier owner's bytes |

An insert into a clustered directory (every directory but the FAT16
fixed root) that finds no run of free slots for the entry first grows
the directory, as the directory-growth row says: the directory entry
step of `FS_CREATE` and `FS_MKDIR` and the destination insert of
`FS_RENAME`. The growth's states come before the operation's own.

An insert writes the entry's slots one at a time. When its run of free
slots lies before the end-of-directory marker, it writes them in disk
order, the 8.3 slot last, so a failure before that slot leaves deleted
slots holding a long-name run with no 8.3 entry, which readers discard.

When the run crosses the end-of-directory marker, the insert first writes
a `0x00` marker into the slot after the run, when the directory has one
without growing, then the run's other slots in disk order, and the slot
that held the old marker last. Until that last write, every slot the
insert has written lies past the old marker, where no reader looks, or is
a deleted slot before it holding a long-name run that the old marker
follows, which readers discard; the slots of the run not yet written,
whose bytes past the old marker may be anything, stay past it too. A
crash or a failed write before the last write therefore leaves the
directory showing what it showed before, state (a) of the `FS_CREATE`
row, and the last write makes the whole entry visible at once, state (b).
A failed write leaves the cached directory as it was before that write,
but the device may have taken the write it reported failed. That matters
only for the last write: when it fails, the insert reads its slot back
from the device, past the cache, as a removal reads its 8.3 slot. A slot
that holds the new bytes took the write, so the entry is whole and the
request succeeds, state (b); one that does not leaves no entry anywhere,
state (a). A slot that cannot be read fails the request with the entry in
doubt: (a) in the cache, (a) or (b) on the device, and `FS_MKDIR` then
keeps its cluster claimed, so a remount finds its row's (b) or (c), never
an entry on a free cluster.

In either case the deleted slots that took a discarded long-name run are
no longer free, and a later insert does not reuse them.

The entry update of an extending `FS_WRITE` and of `FS_TRUNCATE` rewrites
one 8.3 slot, and a failed write of it is settled the same way, by reading
the slot back from the device. A slot that holds the new fields took the
write, and the request goes on as if the write had not failed. One that
still holds the old fields fails the request with the old entry, state (a).
A slot that holds neither, or cannot be read, fails the request with the
entry in doubt: (a) in the cache, and on the device the old entry or the new
one. An `FS_WRITE` then keeps the clusters it added claimed, so a remount
finds its row's (b) or (c), never an entry on free clusters.

The FAT mirror copies (`num_fats == 2` on the default xtask-formatted
image) are written in `0..num_fats` order. A crash between them
leaves an inconsistent FAT pair; `fsck.vfat` reports a discrepancy
but reconciles to FAT 0.

---

## Order on the device

The orders above hold on a device with a volatile write cache, whose
completed writes may land in any order until a flush
([shared/blk-server/README.md](../../../../shared/blk-server/README.md#durability)
§ Durability). fatfs knows two kinds of write (`src/cache.rs`):

* A write of the volume's **structure** (a FAT sector, a directory sector,
  `FSInfo`, a zeroed directory cluster), `PageCache::write_sector`, is
  sent only after everything written before it is durable, and is durable
  itself before the next step (`WRITE_FUA`).
* A write of **file data**, `PageCache::write_run`, may stay in the
  device's cache. The next structure write flushes it first, so an entry
  never names data that was lost; a write in place, which changes no
  structure, flushes at its end.

So every write a request made is durable before its success is answered,
and the states of the table are the only ones a loss of power leaves. A
flush that fails fails the request, with its data in the cache and on
the device or not, as for a failed data write. A slot read back from the
device to settle a failed write is read after a flush, so what it shows
is what a remount would find.

A device that offers no flush answers `NO_FLUSH`. fatfs logs that once
per mount, `block device offers no flush, a loss of power may lose
answered writes`, and writes on: the orders then hold over a crash of
the system, and over a loss of power only as far as the device lands its
writes in order. xtask has QEMU drop the guest's flushes of a disk image,
so in its boots a write made durable may still sit in the host's page
cache
([xtask/README.md § Attached devices](../../../../xtask/README.md#attached-devices)).

---

## Orphan classes

* **Orphan cluster chain**: clusters marked allocated in the FAT but
  with no directory entry pointing at them. Walking the FAT finds them;
  walking the directory tree does not. Result: lost space. Recoverable
  by `fsck.vfat` (Linux) or `chkdsk /F` (Windows). v0.1.0 does not
  schedule a boot-time fsck; orphans persist until manual repair.

* **Orphan directory entry**: an entry whose `first_cluster` points at a
  cluster the FAT has freed (or marked bad). Reading via the entry
  returns garbage from whatever was last on those sectors. Writing
  through it could corrupt unrelated data once those clusters are
  reused.

* **Duplicate entry (rename window b)**: two directory entries with the
  same `first_cluster`. Reads via either entry behave correctly until
  the chain is mutated through one of them; subsequent reads via the
  other entry see the mutation. Removing one entry frees the chain
  the other entry still references — silent data loss on the survivor.

---

## What v0.1.0 does *not* do

* No fsync wire label, since a request that wrote is answered only once
  its writes are durable (§ Order on the device).

* No journal. The write-back-cache work tracked as a follow-up Issue
  would need its own crash-safety story before it lands; write-through
  is intentionally chosen first so v0.1.0 has a simpler crash window.

* No boot-time fsck. A consistency check at mount would catch
  orphan-chain and duplicate-entry cases; the design space is
  reasonable but not in v0.1.0 scope.

---

## Tested ordering invariants

`svctest`'s `fs_write_cache_coherence_phase` confirms that
write-through means `FS_READ` after `FS_WRITE` observes the new bytes
without any explicit flush — no scenario in v0.1.0 requires a flush
between write and read for correctness within the lifetime of a
process.

`svctest`'s `fs_block_faults_phase` spawns its own fatfs on a RAM block
device that drops chosen sector writes, or lands them and reports them
failed, and fails chosen reads. It confirms that a failed `FS_WRITE`
leaves the cached sector as it was, so a later `FS_READ` returns the old
bytes, and that a dropped run write of a 4 KiB `FS_WRITE_MEMORY` leaves
every cached sector of the run as it was. It confirms that a failed
`FS_REMOVE` or `FS_RENAME` is settled by where it left the 8.3 slot
([fs-driver-protocol.md](../../docs/fs-driver-protocol.md) § Label 14
and § Label 16). A failure before the 8.3 slot's write (a dropped LFN
write) leaves the entry live, so the operation is undone, with the
entry's slots as they were on disk, without reading the device back.
When the 8.3 write itself failed, the device read decides: undone the
same way while the entry is live; taken effect when the entry is
deleted; and unsettled, with the node dropped, when the slot cannot be
read. A directory growth whose zeroing write is dropped leaves the
directory's chain and the FAT as they were, so the stale entries of the
cluster it would have taken never surface, and the next growth zeroes
that cluster before linking it. An `FS_MKDIR` whose dot-entries write is
dropped leaves its cluster free in the FAT, and the next `FS_MKDIR`
takes it. An `FS_MKDIR` whose entry write, its last, lands and is
reported failed succeeds with its cluster claimed; one whose entry write
is dropped fails and frees its cluster; and one whose dropped entry
write cannot be read back fails with its cluster still claimed. A write
past a file's end over a removed file's clusters reads zeros in its gap,
in the old last cluster and in the clusters the write takes. An `FS_WRITE`
that fails gives back the clusters it took, for a file with no chain and for
one it extends, when its data write, its link in the FAT or its entry update
is dropped; one whose entry update lands and is reported failed succeeds;
and one whose dropped entry update cannot be read back keeps its cluster
claimed. A write more than two bounds past the end answers `EXTENDED` twice,
each time with the file one bound longer and reading zeros.

The RAM block device models a volatile write cache. `fs_block_faults_phase`
confirms on it that every request that
changes the volume leaves nothing in the cache when it is answered with
success, that no structure write is made while an earlier write is still
in the cache, that a failed flush fails the request, and that a device
without the flush is served, and asked for one once.

The `fat_parse` host tests of a file's write (`file_write.rs`) confirm that
a file with a size and no chain, or with a chain shorter than its size, is
refused before a cluster is allocated.

The `fat_parse` host tests write an insert whose run crosses the
end-of-directory marker over a directory whose slots past the marker hold
live-looking entries, stopping after each of its writes in turn, and
confirm that a listing shows the directory as it was until the last write
lands and the new entry after it, never a slot past the old marker.

The other write-side phases (`fs_write_phase`, `fs_create_remove_phase`,
`fs_mkdir_phase`, `fs_rename_phase`, `fs_write_memory_phase`) are
golden-path round-trip tests; the windows above are not exercised
by deliberate crash injection at v0.1.0. That files written, renamed
and removed in one boot are so in the next, after a power-off in order,
is checked by the two-boot `fs-persist` case
([testing.md](../../../../docs/testing.md#filesystem-changes-across-a-reboot-fs-persist-case)
§ Filesystem changes across a reboot).

---

## Summarized By

[Power Management](../../../../docs/power-management.md),
[Filesystem Driver Protocol](../../docs/fs-driver-protocol.md),
[services/fs/fat/README.md](../README.md)
