# Core Format

The ELF core crashd writes for a process that died on a fault, and the directory it writes cores
to: the contract host `gdb` and any other reader of `/data/machine/crash` rely on. When crashd
writes a core is in [operation.md](operation.md) § Core Dump.

---

## Directory

Cores are files in `/data/machine/crash` on the root filesystem. crashd's recipe grants it that
directory as its namespace root with `LOOKUP`, `READDIR`, `STAT`, `WRITE` and `MUTATE_DIR`, and not
`READ`: a core holds the process's memory, secrets included, so reading one takes a cap to
`/data/machine/crash` that crashd does not hand out. sessiond has vfsd mint one, read-only, for a
session whose profile's `administration` is `machine`, the crash-read capability `crashd.read`,
which the session's launches grant only an entry its grants name
([docs/session-supervision.md](../../../docs/session-supervision.md) § Profiles).
The build creates the directory on every image
([rootfs/README.md](../../../rootfs/README.md)).

A core is named `<seq>-<owner>-<label>.core`:

- `<seq>` is ten decimal digits, one more than the highest sequence number of a core or a partial
  core in the directory, so the lowest is the oldest. FAT keeps no modification time crashd can
  read, so the order is the name's.
- `<owner>` is the owner of the process's origin, which logd answers on the crash report's `SEND`
  (`CRASH_ORIGIN`, [logd IPC interface](../../logd/docs/ipc-interface.md#crash-reports)): `sys`
  for the system's origin, `i` (an interactive session's class) or `s` (a server session's)
  followed by the owner id's 16 bytes as 32 lower-case hexadecimal digits, the high digit of each
  byte first, and `none` when crashd had no answer within the dump's bound.
- `<label>` is the last `/`-separated component of the process's name, the first string of its
  argv, with every byte outside `A-Z`, `a-z`, `0-9`, `_`, `.` and `-` replaced by `_`, cut to
  48 bytes, and `process` when that leaves it empty.

crashd writes a core as `<seq>-<owner>-<label>.core.part` and renames it to its name once every byte
is written, so a file named `.core` is complete. A `.part` that a dump left, cancelled or failed, is
deleted by the next dump, or by the same one when a system sleep has it write the core again
([operation.md](operation.md) § A sleep during a core), under the same number.

Two byte budgets bound what the directory holds:

| Budget | Value | When it is reached |
|---|---|---|
| Per core (`CORE_BYTES_MAX`) | 2 MiB, the head included | Page runs that do not fit are left out, and of more runs than it holds headers of some are not recorded ([Page runs](#page-runs)) |
| Directory (`CORE_DIR_BYTES_MAX`) | 64 MiB of complete cores, or less when crashd's `CORE_DIR_BYTES` setting gives less | Cores are deleted by owner until the new one fits ([Eviction](#eviction)) |

Both are constants of `services/crashd/src/dump.rs`; [operation.md](operation.md) § Bounds says
how the per-core budget follows from the dump's bound.

### Eviction

While the complete cores and the new one exceed the directory budget, crashd deletes the oldest core
of the owner holding the most bytes, counting only owners that hold a core and the new core's owner
with the new core's bytes; of two owners holding as many, the one whose newest core is the newer,
the new core being the newest of all (`core_file::store::evict`). An owner so loses a core only
while it holds more than an equal share, among the owners that hold a core, of what the budget
leaves beside the new core: each owner keeps that share to within one core. The new core comes
first: one larger than a share can push out the core of an owner that holds less than it. A core
larger than the budget on its own is not written.

The name is the only record of a core's owner that eviction reads: crashd lists the directory on
every dump and keeps nothing of it between dumps, so a crashd started over a directory another
instance filled chooses the cores that instance would have. A name crashd did not write is hostile
input: one in the older `<seq>-<label>.core` form, or whose owner field is not one of the forms
above, is filed under `none`, and its owner is used for nothing but eviction.

---

## File

A core is a 64-bit little-endian ELF file of type `ET_CORE`, machine `EM_X86_64` or `EM_RISCV`,
with no sections. Its program headers are one `PT_NOTE`, first, then one `PT_LOAD` per page run.
The file is laid out as:

1. the ELF header and the program headers;
2. the notes, padded to a page;
3. the bytes of each kept page run, in program-header order.

### Page runs

The runs are the mapped user pages of the process's address space as `SYS_THREAD_LIST_PAGES` reports
them ([core/kernel/docs/syscalls.md](../../../core/kernel/docs/syscalls.md)), listed after crashd
asks procmgr to make resident (`MAKE_RESIDENT`), from the page of the fault's instruction and of
each thread's stack pointer up, an equal share of the per-core budget each, so a chunk memmgr
evicted there is mapped again and listed, one on disk once the swap service has restored it
([memmgr Memory Pool](../../memmgr/docs/memory-pool.md#eviction) § Eviction). A chunk memmgr cannot
restore, for want of memory, is not listed, nor is a chunk on disk the swap service does not restore
within the dump's `ipc::PENDING_TRIES` pauses (about a second over the whole dump), one lost, one
on disk with no swap service registered to ask, or an evicted chunk outside those ranges. Text and
read-only data a process shares with the other instances of its binary
([procmgr](../../procmgr/README.md#image-sharing) § Image Sharing) are listed where the process
has touched them, and in those ranges, where `MAKE_RESIDENT` maps them; elsewhere they are not
present and so not listed, and a debugger reads them from the binary, whose bytes they are.
crashd reads the image's ELF header, for the auxiliary vector, through procmgr in the same way
(`ipc::read_mem_resident_bounded`). Adjacent
pages of one protection are joined into one run, and the runs are recorded in address order, each as
one `PT_LOAD`:

| Field | Value |
|---|---|
| `p_vaddr` | The run's first address |
| `p_memsz` | The run's bytes |
| `p_filesz` | `p_memsz` when the run is kept, `0` when it is left out |
| `p_flags` | `PF_R`, `PF_W`, `PF_X` as the run's protection grants |
| `p_align` | 4096 |

A process can have more runs than the per-core budget holds headers of, 37 447 at 56 bytes each with
no notes and fewer by what the notes take, or than a core can number: 65 533, since `e_phnum` is 16
bits and the `PN_XNUM` extension is not written, and crashd lists about that many from the lowest
address up. Past them it lists only the runs of the addresses the budget keeps first, each from the
address's page up. The core then records some of its runs: the ones the budget keeps first (below),
whose bytes are set aside where they fit, and the others in address order as far as the rest of the
budget holds their headers. A run past those has no `PT_LOAD`, and a debugger reports its pages
unreadable.

A run left out keeps its `PT_LOAD`, so the core still shows the mapping. A run is left out when
the kernel reports it cannot be copied (`PAGE_RUN_NO_COPY`: device memory and the like), or when
it does not fit the budget. The budget keeps the runs that hold the fault's instruction pointer,
then those holding each recorded thread's stack pointer, in thread order, then the others in
address order; each is kept whole when it fits what the budget leaves. A page of a kept run that
the kernel refuses to copy when crashd reads it, and that procmgr cannot make resident again (a
page memmgr evicted after the list), is written as zeros.

### Notes

The notes use the Linux layouts `gdb` reads: it takes a thread's state from the notes that follow
its `NT_PRSTATUS`, and the first thread as the one the process stopped in. In order:

| Note | Owner | Content |
|---|---|---|
| `NT_PRPSINFO` | `CORE` | The process's name: `pr_fname` its last path component, `pr_psargs` all of it, each cut to its field; `pr_pid` |
| `NT_AUXV` | `CORE` | `AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_ENTRY` of the image as loaded, from its ELF header read at the load bias, so `gdb` relocates the position-independent executable; absent when the header could not be read |

Then, for each recorded thread, the faulting one first:

| Note | Owner | Content |
|---|---|---|
| `NT_PRSTATUS` | `CORE` | `elf_prstatus`: the signal (the faulting thread's alone, 0 for the others), `pr_pid` the thread's id, `pr_pgrp` and `pr_sid` the process's, the general registers as `pr_reg`, and `pr_fpvalid` |
| `NT_FPREGSET` | `CORE` | The floating-point state: the `FXSAVE` image on x86-64, `f0`-`f31` and `fcsr` on riscv64; absent when the extended state could not be read |
| `NT_X86_XSTATE` (x86-64) | `LINUX` | The `XSAVE` area, with the components saved in its software-reserved `XCR0` word |
| `NT_RISCV_VECTOR` (riscv64) | `LINUX` | `vstart`, `vl`, `vtype`, `vcsr`, `vlenb`, then `v0`-`v31`; absent on a hart without the vector extension |

`pr_reg` holds the general registers of the register image `SYS_THREAD_READ_REGS` returns, in
Linux's order: on x86-64, `user_regs_struct` (`r15` first, `orig_rax` all ones, `gs_base` and the
segment selectors other than `cs` and `ss` zero, since the image lacks them); on riscv64, `pc` then
`x1`-`x31`. The extended state is the rest of the image.

The process id is the low 32 bits of the process's badge. The thread ids number the recorded
threads from 1, the faulting thread's 1, and are unique within the core only.

The signal is the one Linux delivers for the fault, which `gdb` reports the core as terminated by:

| Fault | Signal |
|---|---|
| A page fault the pager forwarded | `SIGSEGV` |
| Illegal instruction | `SIGILL` |
| Breakpoint, debug | `SIGTRAP` |
| Divide, overflow, floating point | `SIGFPE` |
| Alignment | `SIGBUS` |
| Any other exception | `SIGSEGV` |

### Live cores

A live core ([operation.md](operation.md) § Live Core) has the same file layout and notes, written
from a procmgr snapshot of the process
([procmgr IPC Interface](../../procmgr/docs/ipc-interface.md) § Snapshot object layout) rather
than from the process itself:

- Its page runs are the snapshot's runs, in address order; a snapshot of more than 37 447 is
  refused, and of fewer that the notes leave no room for, some are recorded as in a crash core. A
  run whose bytes the snapshot holds is kept as the budget allows, and a run of zero pages or of
  device memory keeps its `PT_LOAD` with `p_filesz` 0, read as zeros. A run of the image's shared
  pages, or an absent one, has no `PT_LOAD`: a debugger reads the image's pages from the binary, and
  reports an absent page unreadable. A `PT_LOAD` with no bytes would read as zeros, and `gdb`,
  finding zeros at the auxiliary vector's `AT_PHDR` rather than the binary's program headers, would
  not relocate the executable. The budget keeps first the run holding the main thread's instruction
  pointer, then those holding each recorded thread's stack pointer, in thread order.
- Its threads are the snapshot's thread records, the main thread first, at most 256: each
  `NT_PRSTATUS` carries signal 0, and its thread id is the thread's index in procmgr's attach list
  plus 1, the main thread's 1. The registers are those the capture's hold left.
- Its `NT_AUXV` comes from the image's ELF header read at the load bias the snapshot's header
  records, through the running process after the capture.

---

## Reading a Core

Copy the core off the root partition, or read it in the system with a cap to `/data/machine/crash`,
and give `gdb` the binary the process ran:

```
gdb <binary> <core>
```

The binary is the symbols-store file of the build id of the image at the path the core's `pr_psargs`
names (`symbols/manifest` lists `/system/tests/fixtures/programs/crashme <file>`); on riscv64, a
`gdb` built for x86-64 hosts needs `set architecture riscv:rv64` before it loads the binary. The
store file has the installed image's program headers, which a crash core's copy of the image's first
page holds at the auxiliary vector's `AT_PHDR`, so `gdb` relocates it by `AT_ENTRY`
([build-system.md](../../../docs/build-system.md#symbols-store) § Symbols Store). `gdb` lists every
recorded thread, the faulting one current, and its stack, registers and floating-point and vector
state.

The code is `services/crashd/core-file`, host-tested: the notes, the layout and the budget's
choice of runs, the policy, the directory's names and eviction, and the decoding of a snapshot's
runs and thread records. crashd reads the process, or the snapshot, and writes the file.

---

## Summarized By

[Fault Handling](../../../docs/fault-handling.md), [services/crashd/README.md](../README.md),
[crashd Operation](operation.md),
[services/fixtures/crashme/README.md](../../fixtures/crashme/README.md)
