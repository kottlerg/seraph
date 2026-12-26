# Peer-Writable Memory Inventory

Lists every site in the tree that reads peer-writable memory, as
[coding-standards.md](coding-standards.md) § Peer-Writable Memory defines it, and marks each as
following that section's rules or not.

---

## How sites are found

A site is a function that reads memory another party can write during the read. The search that
finds them runs over `core/kernel/src/`, `services/`, `runtime/` and `shared/`, test-only
code aside, and covers three classes:

- **Capability mappings and rings.** Every call that maps a Memory capability (`mem_map`,
  `mem_map_funded`, `SharedBuffer::attach`, a service's window or scratch-mapping type), and
  every raw read of a mapped address (`slice::from_raw_parts`, `ptr::copy_nonoverlapping`,
  `ptr::read`, `ptr::read_volatile`, a dereference of a raw pointer). For each mapping, the
  capability is followed from where it is minted or derived to the reader: the mapping is
  peer-writable when another process holds a capability with a write right on the same frames
  while the reader reads them, other than a party § Parties no read form defends against names.
- **Device-written memory.** Every DMA buffer a driver hands a device (a virtqueue's rings, a
  request's status or data buffer, an IOMMU queue, a device buffer of a filesystem cache), and
  every read of it.
- **The kernel's reads of user memory.** Every caller of the `uaccess` copies and of the
  address space's software-walk copies (`AddressSpace::copy_caller_memory`,
  `AddressSpace::copy_user_bytes`), and every read of the frames the kernel pins to copy a
  Memory object's pages through the direct map (`pin_span`, `AddressSpace::pin_source_frames`),
  which user code may write through a mapping meanwhile. `uaccess::copy_from_user` and its
  restartable form copy through assembly the compiler cannot repeat, so a caller of them is listed
  only when it reads one user range twice in one call; no caller does. A read through the direct
  map is listed under the function that calls `cpu::copy_once`, the assembly copy it makes.

A site is listed under the function that reads, with its file. A function that only writes
peer-writable memory, a device's registers (`shared/mmio`), and a thread's IPC buffer (which the
kernel writes only while that thread is in a call) are not sites.

---

## Parties no read form defends against

The rule does not count as a peer a holder of a Thread capability with `RIGHTS_THREAD_CONTROL` on
one of the reader's threads, which can write any page of the reader's address space
(`SYS_THREAD_WRITE_MEM`), nor memmgr for a page it allocated. The parties that hold such a
capability for another process are these:

- procmgr: the main-thread capability of each process it creates, for that process's life
  (`services/procmgr/src/process.rs`).
- gdbstub: the thread capabilities of its target, which procmgr's `ATTACH_PROCESS` hands it, while
  attached; it writes the target's memory with `thread_write_mem`.
- crashd: the same capabilities of a process it attaches to, while attached; it only reads.
- init, and svcmgr after it: the main-thread capabilities of memmgr, procmgr, devmgr and vfsd,
  which init hands svcmgr in its substrate rounds (`serve_substrate_rounds` in
  `services/init/src/service.rs`).
- memmgr: a writable capability to each run it allocates, which it keeps when it derives the
  caller's copy (`derive_for_caller` in `services/memmgr/src/main.rs`). It holds none to a boot
  module, a firmware table, an MMIO aperture or the pstore region, which other parties mint, so
  memory of those kinds is peer-writable to its reader whenever another process can write it.

An AddressSpace capability with `RIGHTS_AS_MAP` (memmgr's copy of each process's space, init's and
svcmgr's copies, devmgr's DMA hold space) maps pages but writes no page already mapped, so its
holder is not among these parties.

---

## Memory a device writes

[threat-model.md](threat-model.md) § Devices names a device that does not behave as its
specification states as an attacker. A device writes its DMA buffers while the driver reads them,
which is the double fetch the rule exists for, so memory a device writes is peer-writable to its
driver and the rule binds every read of it. Since a device specification, not the project, defines
such a layout, the rule admits a volatile read of a field there beside an atomic load.

---

## Sites

**Following** reads each value once by an atomic or volatile load or by a read-once copy, and
checks and uses that copy. **Not following** names the read form that breaks a rule. Every site
follows the rules.

### Capability mappings and rings

| Site | File | Status |
|---|---|---|
| `SpscReader`/`SpscWriter` capacity check (`checked_mask`) | `shared/shmem/src/lib.rs` | Following: one atomic load of the header's capacity, checked against the mapped capacity |
| `SpscReader::read` body copy | `shared/shmem/src/lib.rs` | Following: one `PeerMemory::read` of each of the copy's two segments |
| `SpscWriter::write`, `SpscWriter::used`, `SpscReader::read`, `SpscReader::is_empty`, and each end's `peer_progressed` (the header's `head` and `tail`) | `shared/shmem/src/lib.rs` | Following: one atomic load of each index; `write` and `read` bound the copy by the mapped capacity, whatever the peer stored |
| `SpscHeader::is_closed`, and each end's `peer_waiting` and `take_peer_word` (the `closed` flag and the waiter words) | `shared/shmem/src/lib.rs` | Following: one atomic load or swap, compared with 0 |
| `File::read_frame` | `runtime/ruststd/src/sys/fs/seraph.rs` | Following: one volatile read per byte into the caller's buffer |
| `compress` | `services/memmgr/src/evict.rs` | Following: one `PeerMemory::read` of each page of an evicting chunk, which a fault can map back into its process meanwhile, into memmgr's own page buffer; the compressor reads that copy |
| `read_raw` | `services/memmgr/src/evict.rs` | Following: one `PeerMemory::read` of each page into memmgr's own buffer |
| `copy_argv_chunk` | `services/procmgr/src/process.rs` | Following: one `PeerMemory::read` of each chunk into the child's pages; the strings are checked on that copy |
| `copy_cache_page`, `read_module` | `services/procmgr/src/image.rs` | Following: one `PeerMemory::read` into procmgr's own buffer |
| `copy_out` | `services/procmgr/src/trust_store.rs` | Following: one `PeerMemory::read` into procmgr's own memory |
| `read_block_sector` | `services/vfsd/src/partition.rs` | Following: one `PeerMemory::read` of the block into the caller's buffer |
| `handle_write_memory` | `services/fs/fat/src/main.rs` | Following: one `PeerMemory::read` into fatfs's own memory, from which the bytes are written |
| `open_slot` | `services/memmgr/src/disk.rs` | Following: one `PeerMemory::read` into memmgr's own buffer; the tag check and the decryption read that copy |
| `with_table` | `services/acpid/src/startup.rs` | Following: `table::copy` (`services/acpid/src/table.rs`) reads each byte of the table once, sized by the copied header's length field; the parsers read that copy |
| `with_module` | `services/devmgr/src/decls.rs` | Following: `copy_mapped` (`services/devmgr/src/tables.rs`), one `PeerMemory::read` of the module; the parsers read that copy |
| `with_mapped` | `services/devmgr/src/tables.rs` | Following: `copy_mapped`, one `PeerMemory::read` of the bytes asked for; the parsers read that copy |
| `Region::copy`, `Region::load` (the pstore region, read by `Writer::append` in `services/logd/codec/src/pstore.rs`) | `services/logd/src/pstore.rs` | Following: `Region::copy` is one `PeerMemory::read` of the ring, and `Region::load` one atomic load; `Writer::append` checks the word it loaded for a record's tag and length before it moves `tail` by that length |
| `copy_in` | `services/viewd/src/tmpfs/files.rs` | Following: one `PeerMemory::read` of the client's lent page into viewd's own memory |
| `ring_closed` (a FIFO ring's `closed` flag) | `services/viewd/src/tmpfs/pages.rs` | Following: one atomic load through `SpscHeader::is_closed`, compared with 0 |
| `copy_out` | `services/sessiond/src/statement.rs` | Following: one `PeerMemory::read` of the configuration reader's buffer; sessiond decodes that copy |

### Device-written memory

| Site | File | Status |
|---|---|---|
| `SplitVirtqueue::poll_used`, `Chains::take_used` | `services/drivers/virtio/core/src/virtqueue.rs` | Following: volatile reads of the used index and each element, once; a length is clamped to the chain's buffers |
| `RngRuntime::take_bytes` | `services/drivers/virtio/rng/src/main.rs` | Following: volatile reads, the length clamped to the request |
| `IoLayout::read_status`, `completed` | `services/drivers/virtio/blk/src/io.rs` | Following: one volatile read of the status byte |
| `EventRing::read_event` | `services/drivers/virtio/input/src/input.rs` | Following: one volatile read of each event |
| `poll_faults` | `services/drivers/iommu/riscv/src/backend.rs` | Following: volatile reads of each fault record, once |
| `poll_faults` and the queue's wait | `services/drivers/iommu/vtd/src/backend.rs` | Following: each status read is a fresh volatile read, compared at once |
| `Console::drain_rx` | `services/drivers/virtio/console/src/main.rs` | Following: one `PeerMemory::read` of the received bytes, their length clamped to the buffer |
| `reload_sector`, `copy_from_transfer` | `services/fs/fat/src/cache.rs` | Following: one `PeerMemory::read` of a sector, or of each page, into fatfs's own memory |

### The kernel's reads of user memory

| Site | File | Status |
|---|---|---|
| `read_ipc_buf`, `read_cap_handles` | `core/kernel/src/syscall/ipc.rs` | Following: `uaccess::copy_from_user` into kernel memory, once |
| `sys_entropy_contribute` | `core/kernel/src/syscall/entropy.rs` | Following: `copy_from_user_restartable` into a kernel stage, once |
| `sys_thread_write_regs` | `core/kernel/src/syscall/thread.rs` | Following: `copy_from_user_restartable` into kernel memory, once |
| `uaccess::copy_from_caller` (`sys_thread_write_mem`) | `core/kernel/src/uaccess.rs` | Following: `AddressSpace::copy_caller_memory` copies through the direct map with `cpu::copy_once`, once |
| `AddressSpace::copy_user_bytes` (`sys_thread_read_mem`, `sys_thread_write_mem`) | `core/kernel/src/mm/address_space.rs` | Following: `cpu::copy_once` through the direct map, once |
| `sys_memory_write` | `core/kernel/src/syscall/mem.rs` | Following: `cpu::copy_once` of each pinned source frame, once |
| `copy_batch` (`sys_memory_copy`) | `core/kernel/src/syscall/mem.rs` | Following: `cpu::copy_once` of the source span through the direct map, once |

---

## Not sites

- init's reads of its boot modules: no other holder has a capability to them while init reads.
- memmgr's reads of its own store's runs and of `bootstrap_from_init`'s pages.
- A process's startup information and argv and environment region
  (`runtime/ruststd/src/os/seraph.rs`): only procmgr holds a writable capability, and it holds
  the process's main-thread capability.
- `restored_argv_env` and the restore window (`services/procmgr/src/process.rs`,
  `services/procmgr/src/restore.rs`): procmgr's own scratch, and a run memmgr wrote and whose
  writable copy procmgr deleted before the read.
- `VerifiedData::bytes` (`runtime/ruststd/src/os/seraph.rs`), and viewd's `copy_run`
  (`services/viewd/src/launch/calls.rs`): procmgr derives a map-only capability and deletes its own
  before the reply.
- crashd's `Window::bytes` (`services/crashd/src/live.rs`): the object is sealed, and memmgr
  refuses a writable shared attach of it.
- `services/ubench`: its mappings are its own.

---

## Summarized By

[Threat Model](threat-model.md)
