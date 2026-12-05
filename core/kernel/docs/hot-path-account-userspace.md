# Userspace Hot-Path Instruction Account

Where the instructions of each gated ubench and fsbench path go, function by function and
process by process, on x86_64 and riscv64 in the release profile the benchmark cell gates.

---

## What the Account Measures

Each gated row of ubench and fsbench measures one path between two counter reads in a
benchmark program: under QEMU's icount the counter advances by one per instruction, so the
sample is the path's instruction count, whatever ran in it: the program, the kernel, the
services the path calls (memmgr, vfsd, a fatfs instance, a driver), and the firmware the kernel
calls. The benchmark cell gates the rows in the release profile
([docs/testing.md](../../../docs/testing.md) § Benchmarks).

The account is taken as the kernel paths' account is
([hot-path-account.md](hot-path-account.md)): one boot of the image at one CPU under icount,
with ubench staged as the benchmark cell stages it and a QEMU plugin counting every instruction
the guest runs. Every counted window of a gated row retires exactly its sample, and each row's
p50 lies within the gate's band of a boot of the image without debuginfo, so each table below
sums to the count the cell sees. The method, its checks and its limits are in
[xtask/README.md](../../../xtask/README.md) § `cargo xtask path-account`.

## Regenerating It

The generated block below is written by `cargo xtask path-account write` from the userspace
result files of `cargo xtask path-account trace`, one per architecture; the commands that
regenerate one are in [xtask/README.md](../../../xtask/README.md) § `cargo xtask path-account`.
The block's first table names, for each configuration, the head of the tree it was taken at,
the date, the QEMU version, and the reference it was checked against. The block, and every
figure the prose below draws from it, describe the tree at that head, not `master`'s current
one. Which PRs regenerate this account, and its regeneration at each release, are stated in
[hot-path-account.md](hot-path-account.md) § Regenerating It; a regeneration covers both
architectures. Beside ubench's and fsbench's own code, the windows run the kernel's syscall,
IPC, page-fault and scheduling paths, memmgr, vfsd, both fatfs instances, the framebuffer driver
and the IOMMU driver (the Totals table gives each image's share), so a change to any of them
can move these rows. The commands and their host time are in
[xtask/README.md](../../../xtask/README.md) § `cargo xtask path-account`.

## Reading the Tables

- **Totals** gives each path's p50 split by the image its instructions ran in: the benchmark
  program, the kernel, and each service, named as procmgr logged it when it spawned the process
  (`fatfs:/` and `fatfs:/data` are two instances of fatfs).
- An instruction in no placed image counts against the page it ran in, `<page …>`: on riscv64
  the firmware (OpenSBI, from `0x80000000`) the kernel calls through the SBI. **Totals** sums
  those pages as `other`. No x86_64 path runs outside a placed image.
- Each path's table lists its functions by their largest count in either architecture, a
  function being named as in the kernel account (§ Reading the Tables there), so `memset` and
  `memcpy` are named in the image that ran them.
- The smallest rows of each path fold into one closing row, and an empty cell means the
  function ran no instruction on that architecture.

## Where the Instructions Go

The figures are release, x86_64 / riscv64, at the head the block's first table names
(§ Regenerating It). Each heading's cut, where one is named, is an Issue
under #1531; the kernel account's list ([hot-path-account.md](hot-path-account.md)
§ Ranked Cuts) records them and says how the next cuts are ranked.

### IPC Round Trip

`ubench.ipc_rt words=0` is 2829 / 4945, 2177 / 2596 of it in the kernel. The kernel copies and
zeroes no whole `Message` on either side: its largest functions are the entries (`syscall_entry` 186
on x86_64, `trap_entry` 291 on riscv64) and the scheduler's two dispatches (`schedule_dispatch`, 137
/ 150 together). On riscv64 ubench moves the message through `compiler_builtins`' word loops
(`memcpy` 1448, `memset` 667). Each switch-in makes the incoming thread's floating-point and vector
state live (`fpu::switch_in_restore`, 18 / 32): on riscv64 it loads the F/D and V files
(`restore_fp_from` 68, `restore_v_from` 34) and each switch-out saves the dirty V file (`save_v_to`
36); x86_64's `XSAVE` and `XRSTOR` fall in the closing row. The kernel finds the receiver in the
CPU's parked-receiver table through the endpoint's slot hint for that CPU, one slot read, so its
cost does not follow the slot the endpoint holds, which the order of earlier parks sets
([hot-path-account.md](hot-path-account.md) § Context Switch and IPC).

### Page Faults

`ubench.fault_fill path=fault pages=16` is 25014 / 44624: memmgr 6364 / 6852, its free pool's slot
reads and chunk walk among it, with a `memset` of 106 / 236 clearing the words of its request buffer
past the request's count, and the kernel 18640 / 37763. The kernel's `memset`, 8213 / 24598, is
the zeroing of the 16 frames (x86_64's `rep stos` is about one iteration per 8 bytes, riscv64's
loop about one instruction per 2.6 bytes); the rest is spread over the page-table walk and install
(`level_shift`, `table_index`, `names_table`, `install_user_leaf`), the frame map's counters,
and `sys_mem_map`. `fault_scaling threads=1` runs
the same path, as does `fault_rate procs=1`, a window of 16 such faults that `program-modes
faultstorm` takes: 414623 / 740322, about 25914 / 46270 a fault with the bytes through the two
processes' pipes that start and end the window. `path=grant` adds the grant's capability
operations, 25459 / 49024. memmgr sends each reply with its next receive and reads each request in
place into one buffer
([memory-pool.md](../../../services/memmgr/docs/memory-pool.md) § Receive loop). memmgr selects
the run by one descent of its free pool's size tree, at most `2 * log2(P + 1)` deep for P free
runs ([memory-pool.md](../../../services/memmgr/docs/memory-pool.md) § Free-Pool Data
Structure), so these rows follow the depth of that tree, not how many free runs share a size.

### Shared-Memory Ring

`ubench.shmem_ring` runs in ubench alone. The ring copies each write and read as at most two
contiguous segments, so a transfer is almost all `memcpy`: the 4096-byte `wrap=no` row
(1354 / 5399) spends 1152 / 5256 in it, about 0.3 / 1.3 instructions per byte, and
`shmem_ring::transfer` is 189 / 136. `wrap=yes` splits the first write and read in two, and
every ring-full of a larger transfer: on riscv64 the splits add 24 instructions per ring-full of
copy setup (48 at 4096 bytes, 768 at 65536), and on x86_64, whose `memcpy` costs the same
instructions at any length, none. The 64- and 512-byte rows are a few hundred instructions each,
mostly the copies' setup.

### TLB Reach

`ubench.tlb_reach` runs in ubench alone, the same 5128 / 12296 at `mib=4` and `mib=256`, all but
7 / 8 of it the chase loop of `tlb_reach::case`: no fault and no kernel instruction falls in a
window, and icount models no translation cost, so the two rows differ only in host mode
([services/ubench/README.md](../../../services/ubench/README.md)).

### Pipeline

`ubench.pipeline work=0` is 22998 / 27809 per window of 64 items, 5719 / 7157 of it in the
kernel: the notifications that start and end the window and the ring's doorbell waits and wakes
(the entries, `trap_entry` and `syscall_entry`, then `pin_checked`, `schedule_dispatch` and the
syscall `dispatch`). ubench's part is the copies
through the ring (`memcpy`, 5120 / 9472), `send` and `receive`. At a larger `work` the window is
almost all `spin` (50332162 / 50331969 of 50385124 / 50390799 at 65536), and the kernel's part
grows with the window, to 35879 / 38245 at 65536.

### Console Writes

`ubench.console_write bytes=4096` is 33433762 / 149892138, all but 0.2 % in the framebuffer
driver. Its scroll moves the whole framebuffer up a text row at each line it fills, one
`memmove` of whole pixel words (28673472 / 143361728), and fills the freed row with `memset`
(820544 / 2460720 with the other fills); drawing the glyphs with plain word stores is
3459456 / 3518344.

### File Reads and Opens

A read through the inline path (`fsbench.read path=inline`) is fatfs's copy and zeroing of the reply
and the kernel's copy to and from user memory. A read through granted frames (`path=frame`) spends
12628 / 12530 in the kernel's Keccak permutation (`keccak_f1600`) per 4 KiB frame the grant names,
202048 / 200480 of 678496 / 1021713 at 64 KiB: std draws each request's 8-byte cookie through
`SYS_GETRANDOM`, fresh output with its own squeeze and ratchet
([entropy.md](entropy.md) § Draw API and consumers). `fsbench.open depth=3` is 64273 / 91806, one
such draw (12628 / 12530, the release badge `File::open` allocates) and
fatfs's long-name parsing (`LfnAccum`'s `add_lfn_entry` and `matches` and `fatfs_parse::utf8_step`,
6933 / 5950 together) among it. fatfs finds each cached page through
its page index, a binary search whose steps the slot ceiling alone sets, rather than a scan of
the slots in the order they were filled, which follows the requests served before the benchmark
([services/fs/fat/docs/storage-layout.md](../../../services/fs/fat/docs/storage-layout.md)).

The fsbench client is pinned to CPU 0 and fatfs runs at an RT level above it, so each call's
wake places fatfs with the client's CPU left out ([scheduler.md](scheduler.md) § Thread
Assignment). On one CPU no other is eligible, and the scans that find none before the wake
returns that CPU (`place_rt_wake`, `place_by_rank_and_load`, `least_loaded_cpu`) are about 65
instructions of each call. A fault's delivery to memmgr and ubench's calls to the framebuffer
driver pay the same.

## Account

<!-- path-account: begin; generated by cargo xtask path-account write -->

| Configuration | Head | Taken | QEMU | Checked against |
|---|---|---|---|---|
| x86_64 release | `9812bf10f3b2-dirty` | 2026-12-03 | QEMU emulator version 11.1.3 | 1 icount boot(s) of the image without debuginfo |
| riscv64 release | `9812bf10f3b2-dirty` | 2026-12-03 | QEMU emulator version 11.1.3 | 1 icount boot(s) of the image without debuginfo |

#### Totals

| Path | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `ubench.ipc_rt words=0 cpus=1` | all | 2829 | 4945 |
| `ubench.ipc_rt words=0 cpus=1` | ubench | 652 | 2349 |
| `ubench.ipc_rt words=0 cpus=1` | kernel | 2177 | 2596 |
| `ubench.ipc_rt words=6 cpus=1` | all | 3041 | 5377 |
| `ubench.ipc_rt words=6 cpus=1` | ubench | 753 | 2568 |
| `ubench.ipc_rt words=6 cpus=1` | kernel | 2288 | 2809 |
| `ubench.ipc_rt words=7 cpus=1` | all | 3296 | 5439 |
| `ubench.ipc_rt words=7 cpus=1` | ubench | 844 | 2557 |
| `ubench.ipc_rt words=7 cpus=1` | kernel | 2452 | 2882 |
| `ubench.ipc_rt words=64 cpus=1` | all | 6274 | 7762 |
| `ubench.ipc_rt words=64 cpus=1` | ubench | 1941 | 4096 |
| `ubench.ipc_rt words=64 cpus=1` | kernel | 4333 | 3666 |
| `ubench.fault_fill path=fault pages=16 cpus=1` | all | 25014 | 44624 |
| `ubench.fault_fill path=fault pages=16 cpus=1` | ubench | 10 | 9 |
| `ubench.fault_fill path=fault pages=16 cpus=1` | memmgr | 6364 | 6852 |
| `ubench.fault_fill path=fault pages=16 cpus=1` | kernel | 18640 | 37763 |
| `ubench.fault_fill path=grant pages=16 cpus=1` | all | 25459 | 49024 |
| `ubench.fault_fill path=grant pages=16 cpus=1` | ubench | 113 | 351 |
| `ubench.fault_fill path=grant pages=16 cpus=1` | memmgr | 3107 | 5715 |
| `ubench.fault_fill path=grant pages=16 cpus=1` | kernel | 22239 | 42958 |
| `ubench.fault_scaling threads=1 pages=16 cpus=1` | all | 25013 | 44622 |
| `ubench.fault_scaling threads=1 pages=16 cpus=1` | ubench | 10 | 8 |
| `ubench.fault_scaling threads=1 pages=16 cpus=1` | memmgr | 6364 | 6852 |
| `ubench.fault_scaling threads=1 pages=16 cpus=1` | kernel | 18639 | 37762 |
| `ubench.cow_fault threads=1 cpus=1` | all | 12429 | 17941 |
| `ubench.cow_fault threads=1 cpus=1` | ubench | 10 | 8 |
| `ubench.cow_fault threads=1 cpus=1` | memmgr | 5368 | 6555 |
| `ubench.cow_fault threads=1 cpus=1` | kernel | 7051 | 11378 |
| `ubench.shmem_ring bytes=64 wrap=no cpus=1` | all | 190 | 225 |
| `ubench.shmem_ring bytes=64 wrap=no cpus=1` | ubench | 190 | 225 |
| `ubench.shmem_ring bytes=64 wrap=yes cpus=1` | all | 190 | 249 |
| `ubench.shmem_ring bytes=64 wrap=yes cpus=1` | ubench | 190 | 249 |
| `ubench.shmem_ring bytes=512 wrap=no cpus=1` | all | 302 | 785 |
| `ubench.shmem_ring bytes=512 wrap=no cpus=1` | ubench | 302 | 785 |
| `ubench.shmem_ring bytes=512 wrap=yes cpus=1` | all | 302 | 809 |
| `ubench.shmem_ring bytes=512 wrap=yes cpus=1` | ubench | 302 | 809 |
| `ubench.shmem_ring bytes=4096 wrap=no cpus=1` | all | 1354 | 5399 |
| `ubench.shmem_ring bytes=4096 wrap=no cpus=1` | ubench | 1354 | 5399 |
| `ubench.shmem_ring bytes=4096 wrap=yes cpus=1` | all | 1354 | 5447 |
| `ubench.shmem_ring bytes=4096 wrap=yes cpus=1` | ubench | 1354 | 5447 |
| `ubench.shmem_ring bytes=65536 wrap=no cpus=1` | all | 21394 | 86219 |
| `ubench.shmem_ring bytes=65536 wrap=no cpus=1` | ubench | 21394 | 86219 |
| `ubench.shmem_ring bytes=65536 wrap=yes cpus=1` | all | 21394 | 86987 |
| `ubench.shmem_ring bytes=65536 wrap=yes cpus=1` | ubench | 21394 | 86987 |
| `ubench.pipeline work=0 cpus=1` | all | 22998 | 27809 |
| `ubench.pipeline work=0 cpus=1` | ubench | 17279 | 20652 |
| `ubench.pipeline work=0 cpus=1` | kernel | 5719 | 7157 |
| `ubench.pipeline work=1024 cpus=1` | all | 810243 | 815070 |
| `ubench.pipeline work=1024 cpus=1` | ubench | 803967 | 807340 |
| `ubench.pipeline work=1024 cpus=1` | kernel | 6276 | 7730 |
| `ubench.pipeline work=8192 cpus=1` | all | 6318052 | 6322955 |
| `ubench.pipeline work=8192 cpus=1` | ubench | 6308991 | 6312364 |
| `ubench.pipeline work=8192 cpus=1` | kernel | 9061 | 10591 |
| `ubench.pipeline work=65536 cpus=1` | all | 50385124 | 50390799 |
| `ubench.pipeline work=65536 cpus=1` | ubench | 50349182 | 50352554 |
| `ubench.pipeline work=65536 cpus=1` | /services/drivers/iommu-vtd | 63 | 0 |
| `ubench.pipeline work=65536 cpus=1` | kernel | 35879 | 38245 |
| `ubench.console_write bytes=64 cpus=1` | all | 525588 | 2347452 |
| `ubench.console_write bytes=64 cpus=1` | ubench | 999 | 3129 |
| `ubench.console_write bytes=64 cpus=1` | /services/drivers/framebuffer | 521538 | 2340121 |
| `ubench.console_write bytes=64 cpus=1` | kernel | 3051 | 4202 |
| `ubench.console_write bytes=4096 cpus=1` | all | 33433762 | 149892138 |
| `ubench.console_write bytes=4096 cpus=1` | ubench | 24750 | 59500 |
| `ubench.console_write bytes=4096 cpus=1` | /services/drivers/framebuffer | 33361072 | 149708344 |
| `ubench.console_write bytes=4096 cpus=1` | /services/drivers/iommu-riscv | 0 | 238 |
| `ubench.console_write bytes=4096 cpus=1` | kernel | 47940 | 124056 |
| `ubench.empty_window cpus=1` | all | 6 | 7 |
| `ubench.empty_window cpus=1` | ubench | 6 | 7 |
| `ubench.fault_rate procs=1 pages=16 cpus=1` | all | 414623 | 740322 |
| `ubench.fault_rate procs=1 pages=16 cpus=1` | ubench | 339 | 381 |
| `ubench.fault_rate procs=1 pages=16 cpus=1` | /tests/fixtures/programs/program-modes | 974 | 1235 |
| `ubench.fault_rate procs=1 pages=16 cpus=1` | memmgr | 98492 | 109725 |
| `ubench.fault_rate procs=1 pages=16 cpus=1` | kernel | 314818 | 628981 |
| `ubench.tlb_reach mib=4 cpus=1` | all | 5128 | 12296 |
| `ubench.tlb_reach mib=4 cpus=1` | ubench | 5128 | 12296 |
| `ubench.tlb_reach mib=256 cpus=1` | all | 5128 | 12296 |
| `ubench.tlb_reach mib=256 cpus=1` | ubench | 5128 | 12296 |
| `fsbench.read size=16 path=inline cpus=1` | all | 5862 | 11248 |
| `fsbench.read size=16 path=inline cpus=1` | /tests/fixtures/programs/fsbench | 577 | 1547 |
| `fsbench.read size=16 path=inline cpus=1` | fatfs:/ | 2343 | 6009 |
| `fsbench.read size=16 path=inline cpus=1` | fatfs:/data | 210 | 228 |
| `fsbench.read size=16 path=inline cpus=1` | kernel | 2732 | 3464 |
| `fsbench.read size=16 path=frame cpus=1` | all | 42118 | 63633 |
| `fsbench.read size=16 path=frame cpus=1` | /tests/fixtures/programs/fsbench | 11327 | 27048 |
| `fsbench.read size=16 path=frame cpus=1` | fatfs:/ | 4465 | 6295 |
| `fsbench.read size=16 path=frame cpus=1` | fatfs:/data | 0 | 1 |
| `fsbench.read size=16 path=frame cpus=1` | kernel | 26326 | 30289 |
| `fsbench.read size=1024 path=inline cpus=1` | all | 30860 | 57833 |
| `fsbench.read size=1024 path=inline cpus=1` | /tests/fixtures/programs/fsbench | 2658 | 7271 |
| `fsbench.read size=1024 path=inline cpus=1` | fatfs:/ | 11594 | 32154 |
| `fsbench.read size=1024 path=inline cpus=1` | fatfs:/data | 3674 | 3980 |
| `fsbench.read size=1024 path=inline cpus=1` | kernel | 12934 | 14428 |
| `fsbench.read size=1024 path=frame cpus=1` | all | 42118 | 63633 |
| `fsbench.read size=1024 path=frame cpus=1` | /tests/fixtures/programs/fsbench | 11327 | 27048 |
| `fsbench.read size=1024 path=frame cpus=1` | fatfs:/ | 4465 | 6295 |
| `fsbench.read size=1024 path=frame cpus=1` | fatfs:/data | 0 | 1 |
| `fsbench.read size=1024 path=frame cpus=1` | kernel | 26326 | 30289 |
| `fsbench.read size=4096 path=inline cpus=1` | all | 123320 | 231191 |
| `fsbench.read size=4096 path=inline cpus=1` | /tests/fixtures/programs/fsbench | 10512 | 28943 |
| `fsbench.read size=4096 path=inline cpus=1` | fatfs:/ | 46376 | 128616 |
| `fsbench.read size=4096 path=inline cpus=1` | fatfs:/data | 14696 | 15920 |
| `fsbench.read size=4096 path=inline cpus=1` | kernel | 51736 | 57712 |
| `fsbench.read size=4096 path=frame cpus=1` | all | 42178 | 63633 |
| `fsbench.read size=4096 path=frame cpus=1` | /tests/fixtures/programs/fsbench | 11327 | 27048 |
| `fsbench.read size=4096 path=frame cpus=1` | fatfs:/ | 4465 | 6295 |
| `fsbench.read size=4096 path=frame cpus=1` | fatfs:/data | 0 | 1 |
| `fsbench.read size=4096 path=frame cpus=1` | kernel | 26386 | 30289 |
| `fsbench.read size=16384 path=inline cpus=1` | all | 505001 | 938197 |
| `fsbench.read size=16384 path=inline cpus=1` | /tests/fixtures/programs/fsbench | 41928 | 115631 |
| `fsbench.read size=16384 path=inline cpus=1` | fatfs:/ | 195049 | 525792 |
| `fsbench.read size=16384 path=inline cpus=1` | fatfs:/data | 60519 | 65360 |
| `fsbench.read size=16384 path=inline cpus=1` | kernel | 207505 | 231414 |
| `fsbench.read size=16384 path=frame cpus=1` | all | 169327 | 255144 |
| `fsbench.read size=16384 path=frame cpus=1` | /tests/fixtures/programs/fsbench | 45188 | 108051 |
| `fsbench.read size=16384 path=frame cpus=1` | fatfs:/ | 18595 | 25897 |
| `fsbench.read size=16384 path=frame cpus=1` | fatfs:/data | 0 | 25 |
| `fsbench.read size=16384 path=frame cpus=1` | kernel | 105544 | 121171 |
| `fsbench.read size=65536 path=inline cpus=1` | all | 2192774 | 3955753 |
| `fsbench.read size=65536 path=inline cpus=1` | /tests/fixtures/programs/fsbench | 167592 | 462383 |
| `fsbench.read size=65536 path=inline cpus=1` | fatfs:/ | 934013 | 2284416 |
| `fsbench.read size=65536 path=inline cpus=1` | fatfs:/data | 262259 | 283280 |
| `fsbench.read size=65536 path=inline cpus=1` | kernel | 828910 | 925674 |
| `fsbench.read size=65536 path=frame cpus=1` | all | 678496 | 1021713 |
| `fsbench.read size=65536 path=frame cpus=1` | /tests/fixtures/programs/fsbench | 180632 | 432063 |
| `fsbench.read size=65536 path=frame cpus=1` | fatfs:/ | 75115 | 104401 |
| `fsbench.read size=65536 path=frame cpus=1` | fatfs:/data | 0 | 25 |
| `fsbench.read size=65536 path=frame cpus=1` | kernel | 422749 | 485224 |
| `fsbench.open depth=3 cpus=1` | all | 64273 | 91806 |
| `fsbench.open depth=3 cpus=1` | /tests/fixtures/programs/fsbench | 3275 | 7155 |
| `fsbench.open depth=3 cpus=1` | fatfs:/ | 22173 | 36241 |
| `fsbench.open depth=3 cpus=1` | fatfs:/data | 15 | 12 |
| `fsbench.open depth=3 cpus=1` | vfsd | 1283 | 3764 |
| `fsbench.open depth=3 cpus=1` | kernel | 37527 | 44634 |

#### `ubench.ipc_rt words=0 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | ubench | | 1448 |
| `memset` | ubench | 93 | 667 |
| `memcpy` | ubench | 347 | 10 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 291 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | |
| `kernel::syscall::dispatch` | kernel | 57 | 96 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 95 | 64 |
| `kernel::arch::current::context::switch` | kernel | 92 | 74 |
| `kernel::syscall::pin_checked` | kernel | 84 | 90 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 73 | 82 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 68 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 64 | 68 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 62 | 32 |
| `ipc::ipc_call_timeout` | ubench | 48 | 59 |
| `ubench::ipc_rt::serve` | ubench | 57 | 52 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 54 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 24 | 50 |
| `ipc::ipc_recv_timeout` | ubench | 36 | 50 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 33 | 49 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 22 | 45 |
| `kernel::syscall::dispatch_in_range` | kernel | 33 | 39 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 35 | 38 |
| `kernel::arch::current::fpu::save_v_to` | kernel | | 36 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 19 | 35 |
| `kernel::arch::current::fpu::restore_v_from` | kernel | | 34 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | 34 |
| `kernel::syscall::ipc::deliver_message` | kernel | 32 | 34 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 24 | 34 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 12 | 33 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 18 | 32 |
| `kernel::ipc::endpoint::bind_next_sender` | kernel | 17 | 32 |
| `memcpy` | kernel | 32 | 4 |
| `kernel::syscall::ipc::wake_replied` | kernel | 29 | 30 |
| `kernel::sched::schedule` | kernel | 8 | 29 |
| `kernel::sched::schedule_passing` | kernel | 8 | 29 |
| `<kernel::ipc::message::Message>::caps` | kernel | 28 | 26 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 28 | 21 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link` | kernel | 24 | 23 |
| `seraph_enter_from_user` | kernel | 24 | |
| 188 functions below 24 each |  | 1031 | 1068 |

#### `ubench.ipc_rt words=6 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | ubench | | 1592 |
| `memset` | ubench | 93 | 667 |
| `memcpy` | ubench | 397 | 14 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 291 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | |
| `compiler_builtins::mem::memcpy` | kernel | | 162 |
| `kernel::syscall::dispatch` | kernel | 57 | 96 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 95 | 64 |
| `ipc::ipc_call_timeout` | ubench | 72 | 94 |
| `kernel::arch::current::context::switch` | kernel | 92 | 74 |
| `kernel::syscall::pin_checked` | kernel | 84 | 90 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 73 | 82 |
| `memcpy` | kernel | 82 | 8 |
| `ipc::ipc_recv_timeout` | ubench | 53 | 77 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 68 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 64 | 68 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 62 | 32 |
| `ubench::ipc_rt::serve` | ubench | 58 | 53 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 56 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 24 | 50 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 33 | 49 |
| `<kernel::arch::current::trap_frame::TrapFrame>::set_msg_regs` | kernel | 46 | 46 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 23 | 46 |
| `kernel::syscall::dispatch_in_range` | kernel | 33 | 39 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 35 | 38 |
| `kernel::arch::current::fpu::save_v_to` | kernel | | 36 |
| `kernel::arch::current::fpu::restore_v_from` | kernel | | 34 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | 34 |
| `kernel::syscall::ipc::deliver_message` | kernel | 32 | 34 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 24 | 34 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 12 | 33 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 15 | 32 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 18 | 32 |
| `kernel::ipc::endpoint::bind_next_sender` | kernel | 17 | 32 |
| `ipc::ipc_reply` | ubench | 32 | 31 |
| `kernel::syscall::ipc::wake_replied` | kernel | 29 | 30 |
| `kernel::sched::schedule` | kernel | 8 | 29 |
| `kernel::sched::schedule_passing` | kernel | 8 | 29 |
| `<kernel::ipc::message::Message>::caps` | kernel | 28 | 26 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 28 | 21 |
| 189 functions below 26 each |  | 1072 | 1071 |

#### `ubench.ipc_rt words=7 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | ubench | | 1495 |
| `memset` | ubench | 93 | 667 |
| `memcpy` | ubench | 354 | 10 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 291 |
| `__copy_user_fault_start` | kernel | 228 | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | |
| `__copy_user_words` | kernel | | 180 |
| `ipc::ipc_call_timeout` | ubench | 140 | 137 |
| `kernel::syscall::dispatch` | kernel | 57 | 96 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 95 | 64 |
| `kernel::arch::current::context::switch` | kernel | 92 | 74 |
| `kernel::syscall::pin_checked` | kernel | 84 | 90 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 73 | 82 |
| `ipc::ipc_recv_timeout` | ubench | 77 | 82 |
| `ipc::ipc_reply` | ubench | 74 | 73 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 68 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 64 | 68 |
| `compiler_builtins::mem::memcpy` | kernel | | 65 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 62 | 32 |
| `ubench::ipc_rt::serve` | ubench | 58 | 53 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 56 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 24 | 50 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 33 | 49 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 23 | 46 |
| `kernel::syscall::dispatch_in_range` | kernel | 33 | 41 |
| `memcpy` | kernel | 39 | 4 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 35 | 38 |
| `kernel::arch::current::fpu::save_v_to` | kernel | | 36 |
| `kernel::arch::current::fpu::restore_v_from` | kernel | | 34 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | 34 |
| `kernel::syscall::ipc::deliver_message` | kernel | 32 | 34 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 24 | 34 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 12 | 33 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 15 | 32 |
| `__copy_user` | kernel | 12 | 32 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 18 | 32 |
| `kernel::ipc::endpoint::bind_next_sender` | kernel | 17 | 32 |
| `kernel::syscall::ipc::wake_replied` | kernel | 29 | 30 |
| `kernel::sched::schedule` | kernel | 8 | 29 |
| `kernel::sched::schedule_passing` | kernel | 8 | 29 |
| `<kernel::ipc::message::Message>::caps` | kernel | 28 | 26 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 28 | 21 |
| 193 functions below 27 each |  | 1085 | 1077 |

#### `ubench.ipc_rt words=64 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `__copy_user_fault_start` | kernel | 2052 | |
| `compiler_builtins::mem::memcpy` | ubench | | 1780 |
| `ipc::ipc_call_timeout` | ubench | 660 | 764 |
| `memset` | ubench | 93 | 667 |
| `__copy_user_block_start` | kernel | | 640 |
| `ipc::ipc_reply` | ubench | 416 | 415 |
| `memcpy` | ubench | 411 | 10 |
| `ipc::ipc_recv_timeout` | ubench | 255 | 367 |
| `compiler_builtins::mem::memcpy` | kernel | | 350 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 291 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | |
| `kernel::syscall::dispatch` | kernel | 57 | 96 |
| `memcpy` | kernel | 96 | 4 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 95 | 64 |
| `kernel::arch::current::context::switch` | kernel | 92 | 74 |
| `kernel::syscall::pin_checked` | kernel | 84 | 90 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 73 | 82 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 68 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 64 | 68 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 62 | 32 |
| `ubench::ipc_rt::serve` | ubench | 58 | 53 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 56 | 40 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 24 | 50 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 33 | 49 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 23 | 45 |
| `kernel::syscall::dispatch_in_range` | kernel | 33 | 41 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 35 | 38 |
| 213 functions below 38 each |  | 1316 | 1584 |

#### `ubench.fault_fill path=fault pages=16 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | kernel | 8213 | 24598 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::read` | memmgr | 1220 | 1260 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 640 | 784 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | 696 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 678 |
| `<kernel::mm::address_space::AddressSpace>::map_page_pooled` | kernel | 304 | 672 |
| `kernel::arch::current::paging::install_user_leaf` | kernel | | 544 |
| `memmgr_free_pool::chunk::child::<memmgr::MappedSlots>` | memmgr | 525 | 522 |
| `memmgr_free_pool::chunk::leaf::<memmgr::MappedSlots>` | memmgr | 500 | 292 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 481 | 416 |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 224 | 448 |
| `kernel::syscall::mem::sys_mem_map` | kernel | 396 | 410 |
| `kernel::syscall::pin_checked` | kernel | 231 | 405 |
| `memmgr_free_pool::chunk::missing_slots::<memmgr::MappedSlots>` | memmgr | 397 | 348 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 372 | |
| `kernel::arch::current::paging::entry` | kernel | | 361 |
| `memmgr_free_pool::chunk::set_entry::<memmgr::MappedSlots>` | memmgr | 359 | 326 |
| `boot_protocol::x86_paging::level_shift` | kernel | 345 | |
| `compiler_builtins::mem::memcpy` | memmgr | | 301 |
| `boot_protocol::x86_paging::table_index` | kernel | 297 | |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 187 | 282 |
| `memmgr_free_pool::chunk::entry::<memmgr::MappedSlots>` | memmgr | 106 | 273 |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 128 | 256 |
| `kernel::arch::current::paging::names_table` | kernel | 255 | |
| `<boot_protocol::riscv_paging::PagingMode>::levels` | kernel | | 245 |
| `kernel::arch::current::paging::root_level` | kernel | 243 | |
| `memset` | memmgr | 106 | 236 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 108 | 225 |
| `<memmgr_free_pool::arena::ArenaLayout>::slot_va` | memmgr | 207 | 225 |
| `<kernel::arch::current::paging::PageTableEntry>::new_page` | kernel | 144 | 224 |
| 473 functions below 223 each |  | 9026 | 9597 |

#### `ubench.fault_fill path=grant pages=16 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | kernel | 8213 | 24668 |
| `compiler_builtins::mem::memcpy` | memmgr | | 2439 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 970 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 640 | 784 |
| `<kernel::mm::address_space::AddressSpace>::map_page_pooled` | kernel | 304 | 672 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | 672 |
| `compiler_builtins::mem::memcpy` | kernel | | 635 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 620 | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 324 | 579 |
| `kernel::arch::current::paging::install_user_leaf` | kernel | | 544 |
| `kernel::syscall::pin_checked` | kernel | 302 | 540 |
| `memcpy` | memmgr | 495 | 28 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 481 | 416 |
| `memset` | memmgr | 199 | 474 |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 224 | 448 |
| `<kernel::cap::cspace::CSpace>::slot_mut` | kernel | 252 | 414 |
| `kernel::syscall::mem::sys_mem_map` | kernel | 396 | 410 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::read` | memmgr | 361 | 370 |
| `kernel::syscall::dispatch` | kernel | 246 | 362 |
| `kernel::arch::current::paging::entry` | kernel | | 352 |
| `boot_protocol::x86_paging::level_shift` | kernel | 336 | |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 144 | 288 |
| `boot_protocol::x86_paging::table_index` | kernel | 288 | |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 187 | 282 |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 128 | 256 |
| 532 functions below 245 each |  | 11319 | 12421 |

#### `ubench.fault_scaling threads=1 pages=16 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | kernel | 8213 | 24598 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::read` | memmgr | 1220 | 1260 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 640 | 784 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | 696 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 678 |
| `<kernel::mm::address_space::AddressSpace>::map_page_pooled` | kernel | 304 | 672 |
| `kernel::arch::current::paging::install_user_leaf` | kernel | | 544 |
| `memmgr_free_pool::chunk::child::<memmgr::MappedSlots>` | memmgr | 525 | 522 |
| `memmgr_free_pool::chunk::leaf::<memmgr::MappedSlots>` | memmgr | 500 | 292 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 481 | 416 |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 224 | 448 |
| `kernel::syscall::mem::sys_mem_map` | kernel | 396 | 410 |
| `kernel::syscall::pin_checked` | kernel | 231 | 405 |
| `memmgr_free_pool::chunk::missing_slots::<memmgr::MappedSlots>` | memmgr | 397 | 348 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 372 | |
| `kernel::arch::current::paging::entry` | kernel | | 361 |
| `memmgr_free_pool::chunk::set_entry::<memmgr::MappedSlots>` | memmgr | 359 | 326 |
| `boot_protocol::x86_paging::level_shift` | kernel | 345 | |
| `compiler_builtins::mem::memcpy` | memmgr | | 301 |
| `boot_protocol::x86_paging::table_index` | kernel | 297 | |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 187 | 282 |
| `memmgr_free_pool::chunk::entry::<memmgr::MappedSlots>` | memmgr | 106 | 273 |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 128 | 256 |
| `kernel::arch::current::paging::names_table` | kernel | 255 | |
| `<boot_protocol::riscv_paging::PagingMode>::levels` | kernel | | 245 |
| `kernel::arch::current::paging::root_level` | kernel | 243 | |
| `memset` | memmgr | 106 | 236 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 108 | 225 |
| `<memmgr_free_pool::arena::ArenaLayout>::slot_va` | memmgr | 207 | 225 |
| `<kernel::arch::current::paging::PageTableEntry>::new_page` | kernel | 144 | 224 |
| 472 functions below 223 each |  | 9025 | 9595 |

#### `ubench.cow_fault threads=1 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memmove` | kernel | | 2585 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::read` | memmgr | 1100 | 1130 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 872 |
| `memmove` | kernel | 535 | 2 |
| `compiler_builtins::mem::memcpy` | memmgr | | 519 |
| `compiler_builtins::mem::memcpy` | kernel | | 507 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 496 | |
| `kernel::syscall::pin_checked` | kernel | 288 | 495 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 180 | 349 |
| `kernel::syscall::dispatch` | kernel | 208 | 298 |
| `memmgr_free_pool::chunk::entry::<memmgr::MappedSlots>` | memmgr | 136 | 292 |
| `memset` | memmgr | 106 | 236 |
| `<memmgr_free_pool::ledger::Ledger<memmgr::MappedSlots, memmgr::MappedWords>>::back_chunk_as` | memmgr | 185 | 213 |
| `<memmgr_free_pool::arena::ArenaLayout>::slot_va` | memmgr | 184 | 200 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::replace` | memmgr | 187 | 192 |
| `memmgr_free_pool::chunk::missing_slots::<memmgr::MappedSlots>` | memmgr | 178 | 191 |
| `memmgr_free_pool::chunk::leaf::<memmgr::MappedSlots>` | memmgr | 188 | 84 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 116 | 187 |
| `kernel::syscall::dispatch_cold` | kernel | 163 | 184 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 176 | 122 |
| `memmgr_free_pool::chunk::set_entry::<memmgr::MappedSlots>` | memmgr | 174 | 176 |
| `memmgr_free_pool::chunk::child::<memmgr::MappedSlots>` | memmgr | 175 | 174 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 150 | 168 |
| `kernel::syscall::mem::sys_mem_map` | kernel | 156 | 155 |
| `<memmgr_free_pool::arena::Arena<memmgr::MappedSlots>>::get` | memmgr | 154 | 126 |
| `kernel::syscall::cap::sys_cap_info` | kernel | 106 | 143 |
| `memset` | kernel | 38 | 143 |
| `memmgr_free_pool::pool::class_of` | memmgr | 38 | 141 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | 138 |
| `kernel::arch::current::speculation::index_mask` | kernel | 131 | 138 |
| `kernel::syscall::dispatch_in_range` | kernel | 108 | 120 |
| `kernel::syscall::mem::sys_memory_split` | kernel | 88 | 118 |
| `memmgr::back_fault_span` | memmgr | 107 | 111 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 54 | 108 |
| `<memmgr_free_pool::ledger::Ledger<memmgr::MappedSlots, memmgr::MappedWords>>::ensure_slots::<memmgr::arena_grow>` | memmgr | 50 | 104 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 99 | 57 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 75 | 97 |
| `kernel::arch::current::context::switch` | kernel | 92 | 74 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 72 | 90 |
| `memcpy` | kernel | 89 | 12 |
| `<memmgr_free_pool::ledger::Ledger<memmgr::MappedSlots, memmgr::MappedWords>>::unpin_chunk` | memmgr | 70 | 89 |
| 548 functions below 89 each |  | 5977 | 6801 |

#### `ubench.shmem_ring bytes=64 wrap=no cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | ubench | | 140 |
| `ubench::shmem_ring::transfer` | ubench | 97 | 70 |
| `memcpy` | ubench | 80 | 8 |
| `bench::arch::current::cycles` | ubench | 10 | 1 |
| `<bench::counters::Counters>::read` | ubench | | 6 |
| `ubench::shmem_ring::run` | ubench | 3 | |

#### `ubench.shmem_ring bytes=64 wrap=yes cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | ubench | | 164 |
| `ubench::shmem_ring::transfer` | ubench | 97 | 70 |
| `memcpy` | ubench | 80 | 8 |
| `bench::arch::current::cycles` | ubench | 10 | 1 |
| `<bench::counters::Counters>::read` | ubench | | 6 |
| `ubench::shmem_ring::run` | ubench | 3 | |

#### `ubench.shmem_ring bytes=512 wrap=no cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | ubench | | 700 |
| `memcpy` | ubench | 192 | 8 |
| `ubench::shmem_ring::transfer` | ubench | 97 | 70 |
| `bench::arch::current::cycles` | ubench | 10 | 1 |
| `<bench::counters::Counters>::read` | ubench | | 6 |
| `ubench::shmem_ring::run` | ubench | 3 | |

#### `ubench.shmem_ring bytes=512 wrap=yes cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | ubench | | 724 |
| `memcpy` | ubench | 192 | 8 |
| `ubench::shmem_ring::transfer` | ubench | 97 | 70 |
| `bench::arch::current::cycles` | ubench | 10 | 1 |
| `<bench::counters::Counters>::read` | ubench | | 6 |
| 1 functions below 4 each |  | 3 | |

#### `ubench.shmem_ring bytes=4096 wrap=no cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | ubench | | 5240 |
| `memcpy` | ubench | 1152 | 16 |
| `ubench::shmem_ring::transfer` | ubench | 189 | 136 |
| 3 functions below 26 each |  | 13 | 7 |

#### `ubench.shmem_ring bytes=4096 wrap=yes cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | ubench | | 5288 |
| `memcpy` | ubench | 1152 | 16 |
| `ubench::shmem_ring::transfer` | ubench | 189 | 136 |
| 3 functions below 27 each |  | 13 | 7 |

#### `ubench.shmem_ring bytes=65536 wrap=no cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | ubench | | 83840 |
| `memcpy` | ubench | 18432 | 256 |
| `ubench::shmem_ring::transfer` | ubench | 2949 | 2116 |
| 3 functions below 431 each |  | 13 | 7 |

#### `ubench.shmem_ring bytes=65536 wrap=yes cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | ubench | | 84608 |
| `memcpy` | ubench | 18432 | 256 |
| `ubench::shmem_ring::transfer` | ubench | 2949 | 2116 |
| 3 functions below 434 each |  | 13 | 7 |

#### `ubench.pipeline work=0 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | ubench | | 8960 |
| `ubench::pipeline::send` | ubench | 5657 | 5844 |
| `memcpy` | ubench | 5120 | 512 |
| `ubench::pipeline::receive` | ubench | 3814 | 2846 |
| `ubench::pipeline::take_windows` | ubench | 1092 | 1028 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 970 |
| `ubench::pipeline::send_windows` | ubench | 839 | 776 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 620 | |
| `kernel::syscall::pin_checked` | kernel | 420 | 450 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 365 | 410 |
| `kernel::syscall::dispatch` | kernel | 190 | 320 |
| `ubench::pipeline::item` | ubench | 256 | 320 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 290 | 200 |
| `ubench::pipeline::spin` | ubench | 258 | 129 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 120 | 250 |
| `kernel::arch::current::context::switch` | kernel | 230 | 185 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 95 | 175 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 170 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 120 | 170 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 110 | 155 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 150 | 95 |
| `kernel::sched::schedule` | kernel | 40 | 145 |
| `kernel::ipc::notification::notification_send` | kernel | 120 | 140 |
| `kernel::syscall::dispatch_in_range` | kernel | 140 | 135 |
| 142 functions below 139 each |  | 2952 | 3424 |

#### `ubench.pipeline work=1024 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `ubench::pipeline::spin` | ubench | 786946 | 786753 |
| `compiler_builtins::mem::memcpy` | ubench | | 8960 |
| `ubench::pipeline::send` | ubench | 5657 | 5844 |
| `memcpy` | ubench | 5120 | 512 |
| 216 functions below 4075 each |  | 12520 | 13001 |

#### `ubench.pipeline work=8192 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `ubench::pipeline::spin` | ubench | 6291970 | 6291777 |
| 219 functions below 31614 each |  | 26082 | 31178 |

#### `ubench.pipeline work=65536 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `ubench::pipeline::spin` | ubench | 50332162 | 50331969 |
| 285 functions below 251953 each |  | 52962 | 58830 |

#### `ubench.console_write bytes=64 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memmove` | /services/drivers/framebuffer | | 2240025 |
| `memmove` | /services/drivers/framebuffer | 448023 | 2 |
| `<framebuffer::render::FramebufferWriter>::draw_glyph_bitmap` | /services/drivers/framebuffer | 54054 | 54987 |
| `memset` | /services/drivers/framebuffer | 12821 | 38636 |
| 352 functions below 11737 each |  | 10690 | 13802 |

#### `ubench.console_write bytes=4096 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memmove` | /services/drivers/framebuffer | | 143361600 |
| `memmove` | /services/drivers/framebuffer | 28673472 | 128 |
| `<framebuffer::render::FramebufferWriter>::draw_glyph_bitmap` | /services/drivers/framebuffer | 3459456 | 3518344 |
| `memset` | /services/drivers/framebuffer | 820544 | 2460720 |
| 394 functions below 749460 each |  | 480290 | 551346 |

#### `ubench.empty_window cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<bench::counters::Counters>::read` | ubench | | 6 |
| `bench::arch::current::cycles` | ubench | 6 | 1 |

#### `ubench.fault_rate procs=1 pages=16 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | kernel | 131941 | 394618 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::read` | memmgr | 20768 | 21604 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 12884 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 10240 | 12544 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | 11136 |
| `<kernel::mm::address_space::AddressSpace>::map_page_pooled` | kernel | 4864 | 10752 |
| `kernel::arch::current::paging::install_user_leaf` | kernel | | 8704 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 7697 | 6656 |
| `kernel::syscall::pin_checked` | kernel | 4203 | 7335 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 7316 | |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 3584 | 7168 |
| `kernel::syscall::mem::sys_mem_map` | kernel | 6476 | 6560 |
| `compiler_builtins::mem::memcpy` | kernel | | 6106 |
| `compiler_builtins::mem::memcpy` | memmgr | | 5878 |
| `kernel::arch::current::paging::entry` | kernel | | 5776 |
| `boot_protocol::x86_paging::level_shift` | kernel | 5520 | |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::replace` | memmgr | 4936 | 5278 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 2772 | 5185 |
| `memmgr_free_pool::chunk::child::<memmgr::MappedSlots>` | memmgr | 5168 | 5152 |
| `memmgr_free_pool::chunk::leaf::<memmgr::MappedSlots>` | memmgr | 5098 | 2876 |
| `boot_protocol::x86_paging::table_index` | kernel | 4752 | |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 3011 | 4512 |
| `memmgr_free_pool::chunk::set_entry::<memmgr::MappedSlots>` | memmgr | 4415 | 4167 |
| `memset` | memmgr | 1932 | 4402 |
| `kernel::syscall::dispatch` | kernel | 3018 | 4282 |
| `memmgr_free_pool::chunk::entry::<memmgr::MappedSlots>` | memmgr | 1696 | 4211 |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 2048 | 4096 |
| `memmgr_free_pool::chunk::missing_slots::<memmgr::MappedSlots>` | memmgr | 4080 | 3768 |
| `kernel::arch::current::paging::names_table` | kernel | 4078 | |
| `<boot_protocol::riscv_paging::PagingMode>::levels` | kernel | | 3920 |
| `kernel::arch::current::paging::root_level` | kernel | 3888 | |
| 628 functions below 3701 each |  | 161122 | 170752 |

#### `ubench.tlb_reach mib=4 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `ubench::tlb_reach::case` | ubench | 5121 | 12288 |
| 2 functions below 61 each |  | 7 | 8 |

#### `ubench.tlb_reach mib=256 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `ubench::tlb_reach::case` | ubench | 5121 | 12288 |
| 2 functions below 61 each |  | 7 | 8 |

#### `fsbench.read size=16 path=inline cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | fatfs:/ | 1154 | 3553 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 1643 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 759 |
| `memset` | /tests/fixtures/programs/fsbench | 87 | 434 |
| `memcpy` | fatfs:/ | 433 | 20 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 388 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 248 | |
| `memcpy` | /tests/fixtures/programs/fsbench | 199 | 8 |
| `std::os::seraph::deadline_call` | /tests/fixtures/programs/fsbench | 131 | 157 |
| `<fatfs::cache::PageCache>::lookup_cached` | fatfs:/ | 147 | 154 |
| `fatfs::service_loop` | fatfs:/ | 124 | 129 |
| `kernel::syscall::dispatch` | kernel | 78 | 128 |
| `fatfs::handle_read` | fatfs:/data | 87 | 126 |
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 96 | 124 |
| `compiler_builtins::mem::memcpy` | kernel | | 107 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 95 | 64 |
| `kernel::arch::current::context::switch` | kernel | 92 | 74 |
| `kernel::syscall::pin_checked` | kernel | 84 | 90 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 6 | 88 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 75 | 84 |
| `memcpy` | kernel | 71 | 8 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 66 | 70 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 68 |
| `ipc::serve::next_request` | fatfs:/ | 50 | 66 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 62 | 32 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 57 | 38 |
| `fatfs::fat::read_file_data` | fatfs:/data | 56 | 48 |
| 309 functions below 56 each |  | 2364 | 2788 |

#### `fsbench.read size=16 path=frame cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 10407 | 24744 |
| `crypto::keccak::keccak_f1600` | kernel | 12628 | 12530 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 1858 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 1843 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 1178 | |
| `memset` | /tests/fixtures/programs/fsbench | 175 | 871 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 769 |
| `<kernel::cap::cspace::CSpace>::slot_mut` | kernel | 456 | 690 |
| `kernel::syscall::dispatch` | kernel | 453 | 674 |
| `memset` | fatfs:/ | | 633 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 360 | 618 |
| `kernel::syscall::pin_checked` | kernel | 343 | 585 |
| `memcpy` | fatfs:/ | 452 | 16 |
| `<fatfs::session::SessionPages>::va` | fatfs:/ | 442 | 362 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 204 | 408 |
| `compiler_builtins::mem::memcpy` | kernel | | 396 |
| `<fatfs_parse::session_pool::SessionPool<fatfs::session::SessionPages>>::find` | fatfs:/ | 341 | 275 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 272 | 340 |
| `kernel::arch::current::speculation::index_mask` | kernel | 326 | 333 |
| 550 functions below 318 each |  | 14081 | 15688 |

#### `fsbench.read size=1024 path=inline cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 14470 |
| `memset` | fatfs:/ | 4616 | 14212 |
| `memcpy` | fatfs:/ | 3972 | 316 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 3696 |
| `fatfs::handle_read` | fatfs:/data | 2388 | 2784 |
| `__copy_user_fault_start` | kernel | 2052 | |
| `memset` | /tests/fixtures/programs/fsbench | 348 | 1736 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 1552 |
| `std::os::seraph::deadline_call` | /tests/fixtures/programs/fsbench | 874 | 1192 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 992 | |
| `memcpy` | /tests/fixtures/programs/fsbench | 916 | 32 |
| `ipc::reply_recv_delivery` | fatfs:/data | 794 | 784 |
| `__copy_user_block_start` | kernel | | 640 |
| `<fatfs::cache::PageCache>::lookup_cached` | fatfs:/ | 588 | 616 |
| `fatfs::service_loop` | fatfs:/ | 496 | 516 |
| `kernel::syscall::dispatch` | kernel | 312 | 512 |
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 384 | 496 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 380 | 256 |
| `kernel::arch::current::context::switch` | kernel | 368 | 296 |
| `kernel::syscall::pin_checked` | kernel | 336 | 360 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 24 | 352 |
| `compiler_builtins::mem::memcpy` | kernel | | 346 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 300 | 336 |
| 324 functions below 289 each |  | 10720 | 12333 |

#### `fsbench.read size=1024 path=frame cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 10407 | 24744 |
| `crypto::keccak::keccak_f1600` | kernel | 12628 | 12530 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 1858 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 1843 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 1178 | |
| `memset` | /tests/fixtures/programs/fsbench | 175 | 871 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 769 |
| `<kernel::cap::cspace::CSpace>::slot_mut` | kernel | 456 | 690 |
| `kernel::syscall::dispatch` | kernel | 453 | 674 |
| `memset` | fatfs:/ | | 633 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 360 | 618 |
| `kernel::syscall::pin_checked` | kernel | 343 | 585 |
| `memcpy` | fatfs:/ | 452 | 16 |
| `<fatfs::session::SessionPages>::va` | fatfs:/ | 442 | 362 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 204 | 408 |
| `compiler_builtins::mem::memcpy` | kernel | | 396 |
| `<fatfs_parse::session_pool::SessionPool<fatfs::session::SessionPages>>::find` | fatfs:/ | 341 | 275 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 272 | 340 |
| `kernel::arch::current::speculation::index_mask` | kernel | 326 | 333 |
| 550 functions below 318 each |  | 14081 | 15688 |

#### `fsbench.read size=4096 path=inline cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 57880 |
| `memset` | fatfs:/ | 18464 | 56848 |
| `memcpy` | fatfs:/ | 15888 | 1264 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 14784 |
| `fatfs::handle_read` | fatfs:/data | 9552 | 11136 |
| `__copy_user_fault_start` | kernel | 8208 | |
| `memset` | /tests/fixtures/programs/fsbench | 1392 | 6944 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 6208 |
| `std::os::seraph::deadline_call` | /tests/fixtures/programs/fsbench | 3496 | 4768 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 3968 | |
| `memcpy` | /tests/fixtures/programs/fsbench | 3664 | 128 |
| `ipc::reply_recv_delivery` | fatfs:/data | 3176 | 3136 |
| `__copy_user_block_start` | kernel | | 2560 |
| `<fatfs::cache::PageCache>::lookup_cached` | fatfs:/ | 2352 | 2464 |
| `fatfs::service_loop` | fatfs:/ | 1984 | 2064 |
| `kernel::syscall::dispatch` | kernel | 1248 | 2048 |
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 1536 | 1984 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 1520 | 1024 |
| `kernel::arch::current::context::switch` | kernel | 1472 | 1184 |
| `kernel::syscall::pin_checked` | kernel | 1344 | 1440 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 96 | 1408 |
| `compiler_builtins::mem::memcpy` | kernel | | 1384 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 1200 | 1344 |
| 324 functions below 1155 each |  | 42760 | 49191 |

#### `fsbench.read size=4096 path=frame cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 10407 | 24744 |
| `crypto::keccak::keccak_f1600` | kernel | 12628 | 12530 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 1858 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 1843 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 1178 | |
| `memset` | /tests/fixtures/programs/fsbench | 175 | 871 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 769 |
| `<kernel::cap::cspace::CSpace>::slot_mut` | kernel | 456 | 690 |
| `kernel::syscall::dispatch` | kernel | 453 | 674 |
| `memset` | fatfs:/ | | 633 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 360 | 618 |
| `kernel::syscall::pin_checked` | kernel | 343 | 585 |
| `memcpy` | fatfs:/ | 452 | 16 |
| `<fatfs::session::SessionPages>::va` | fatfs:/ | 442 | 362 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 204 | 408 |
| `compiler_builtins::mem::memcpy` | kernel | | 396 |
| `<fatfs_parse::session_pool::SessionPool<fatfs::session::SessionPages>>::find` | fatfs:/ | 341 | 275 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 272 | 340 |
| `kernel::arch::current::speculation::index_mask` | kernel | 326 | 333 |
| 550 functions below 318 each |  | 14141 | 15688 |

#### `fsbench.read size=16384 path=inline cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 231520 |
| `memset` | fatfs:/ | 73856 | 227392 |
| `memcpy` | fatfs:/ | 63552 | 5056 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 59136 |
| `fatfs::handle_read` | fatfs:/data | 38208 | 44544 |
| `__copy_user_fault_start` | kernel | 32832 | |
| `memset` | /tests/fixtures/programs/fsbench | 5568 | 27776 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 24928 |
| `std::os::seraph::deadline_call` | /tests/fixtures/programs/fsbench | 13984 | 19072 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 15872 | |
| `memcpy` | /tests/fixtures/programs/fsbench | 14656 | 512 |
| `ipc::reply_recv_delivery` | fatfs:/data | 12704 | 12544 |
| `__copy_user_block_start` | kernel | | 10240 |
| `<fatfs::cache::PageCache>::lookup_cached` | fatfs:/ | 9408 | 9856 |
| `fatfs::service_loop` | fatfs:/ | 7909 | 8256 |
| `kernel::syscall::dispatch` | kernel | 4992 | 8192 |
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 6144 | 7936 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 6108 | 4118 |
| `kernel::arch::current::context::switch` | kernel | 5888 | 4736 |
| `kernel::syscall::pin_checked` | kernel | 5376 | 5760 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 384 | 5632 |
| `compiler_builtins::mem::memcpy` | kernel | | 5536 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 4800 | 5376 |
| `fatfs::fat::chain_next` | fatfs:/ | 5184 | 4992 |
| `fatfs::fat::read_file_data` | fatfs:/data | 4880 | 4416 |
| 387 functions below 4690 each |  | 172696 | 200671 |

#### `fsbench.read size=16384 path=frame cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 41628 | 98976 |
| `crypto::keccak::keccak_f1600` | kernel | 50512 | 50120 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 7432 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 7372 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 4712 | |
| `memset` | /tests/fixtures/programs/fsbench | 700 | 3484 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 3076 |
| `<kernel::cap::cspace::CSpace>::slot_mut` | kernel | 1824 | 2760 |
| `kernel::syscall::dispatch` | kernel | 1812 | 2696 |
| `memset` | fatfs:/ | | 2532 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 1440 | 2472 |
| `kernel::syscall::pin_checked` | kernel | 1372 | 2340 |
| `memcpy` | fatfs:/ | 1808 | 64 |
| `<fatfs::session::SessionPages>::va` | fatfs:/ | 1768 | 1448 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 816 | 1632 |
| `compiler_builtins::mem::memcpy` | kernel | | 1584 |
| `<fatfs_parse::session_pool::SessionPool<fatfs::session::SessionPages>>::find` | fatfs:/ | 1364 | 1100 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 1088 | 1360 |
| `kernel::arch::current::speculation::index_mask` | kernel | 1304 | 1332 |
| 558 functions below 1275 each |  | 57179 | 63364 |

#### `fsbench.read size=65536 path=inline cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 926080 |
| `memset` | fatfs:/ | 295424 | 909568 |
| `memcpy` | fatfs:/ | 254208 | 20224 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 236544 |
| `fatfs::handle_read` | fatfs:/data | 152832 | 178176 |
| `__copy_user_fault_start` | kernel | 131328 | |
| `memset` | /tests/fixtures/programs/fsbench | 22272 | 111104 |
| `fatfs::fat::chain_next` | fatfs:/ | 103680 | 99840 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 99712 |
| `fatfs::alloc::read_fat_entry` | fatfs:/ | 36480 | 76800 |
| `std::os::seraph::deadline_call` | /tests/fixtures/programs/fsbench | 55936 | 76288 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 63488 | |
| `memcpy` | /tests/fixtures/programs/fsbench | 58624 | 2048 |
| `ipc::reply_recv_delivery` | fatfs:/data | 50816 | 50176 |
| `__copy_user_block_start` | kernel | | 40960 |
| `fatfs::fat::read_file_data` | fatfs:/data | 39536 | 39168 |
| `<fatfs::cache::PageCache>::lookup_cached` | fatfs:/ | 37632 | 39424 |
| `<fatfs::bpb::FatState>::fat_entry_location` | fatfs:/ | 30720 | 34560 |
| `fatfs::service_loop` | fatfs:/ | 31744 | 33024 |
| `kernel::syscall::dispatch` | kernel | 19968 | 32768 |
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 24576 | 31744 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 24376 | 16472 |
| `kernel::arch::current::context::switch` | kernel | 23552 | 18944 |
| `kernel::syscall::pin_checked` | kernel | 21504 | 23040 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 1536 | 22528 |
| `compiler_builtins::mem::memcpy` | kernel | | 22144 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 19200 | 21504 |
| 379 functions below 19778 each |  | 693342 | 792913 |

#### `fsbench.read size=65536 path=frame cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 166512 | 395904 |
| `crypto::keccak::keccak_f1600` | kernel | 202048 | 200480 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 29728 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 29584 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 18848 | |
| `memset` | /tests/fixtures/programs/fsbench | 2800 | 13936 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 12304 |
| `<kernel::cap::cspace::CSpace>::slot_mut` | kernel | 7296 | 11040 |
| `kernel::syscall::dispatch` | kernel | 7248 | 10784 |
| `memset` | fatfs:/ | | 10128 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 5760 | 9888 |
| `kernel::syscall::pin_checked` | kernel | 5488 | 9360 |
| `memcpy` | fatfs:/ | 7232 | 256 |
| `<fatfs::session::SessionPages>::va` | fatfs:/ | 7072 | 5792 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 3264 | 6528 |
| `compiler_builtins::mem::memcpy` | kernel | | 6336 |
| `<fatfs_parse::session_pool::SessionPool<fatfs::session::SessionPages>>::find` | fatfs:/ | 5456 | 4400 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 4352 | 5440 |
| `kernel::arch::current::speculation::index_mask` | kernel | 5216 | 5328 |
| 610 functions below 5108 each |  | 229904 | 254497 |

#### `fsbench.open depth=3 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `crypto::keccak::keccak_f1600` | kernel | 12628 | 12530 |
| `memset` | fatfs:/ | 3799 | 11243 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 8838 |
| `<fatfs_parse::LfnAccum>::add_lfn_entry` | fatfs:/ | 4176 | 3532 |
| `fatfs::dir::scan_sector_for_name` | fatfs:/ | 3332 | 3562 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 3420 |
| `compiler_builtins::mem::memcpy` | vfsd | | 2466 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 2425 |
| `<kernel::cap::cspace::CSpace>::slot_mut` | kernel | 1248 | 2092 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 1550 | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 924 | 1520 |
| `memcpy` | fatfs:/ | 1400 | 66 |
| `<fatfs_parse::LfnAccum>::matches` | fatfs:/ | 1392 | 1365 |
| `fatfs_parse::utf8_step` | fatfs:/ | 1365 | 1053 |
| `memset` | /tests/fixtures/programs/fsbench | 260 | 1299 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 543 | 1086 |
| `std::sys::alloc::seraph::alloc` | fatfs:/ | 1044 | 666 |
| `kernel::syscall::pin_checked` | kernel | 538 | 945 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 724 | 905 |
| `compiler_builtins::mem::memcpy` | kernel | | 891 |
| `kernel::syscall::dispatch` | kernel | 597 | 888 |
| `memcpy` | /tests/fixtures/programs/fsbench | 861 | 32 |
| `std::sys::fs::seraph::walk_components` | /tests/fixtures/programs/fsbench | 799 | 782 |
| `<kernel::cap::registry::CSpaceRegistry>::entry` | kernel | 595 | 768 |
| `<kernel::cap::registry::CSpaceRegistry>::slot` | kernel | 636 | 747 |
| `kernel::arch::current::speculation::index_mask` | kernel | 691 | 699 |
| `memset` | vfsd | 88 | 651 |
| `memcpy` | vfsd | 627 | 26 |
| `<kernel::cap::registry::CSpaceRegistry>::lookup` | kernel | 589 | 549 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | 543 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 524 | 372 |
| `kernel::cap::derivation::resolve_slot_mut` | kernel | 522 | 143 |
| `namespace_protocol::name::validate_name` | /tests/fixtures/programs/fsbench | 357 | 498 |
| `kernel::syscall::ipc::transfer_caps` | kernel | 438 | 485 |
| `namespace_protocol::handle_lookup::<fatfs::backend::FatfsBackend>` | fatfs:/ | 484 | 480 |
| `<fatfs::cache::PageCache>::lookup_cached` | fatfs:/ | 441 | 462 |
| 522 functions below 459 each |  | 21101 | 23777 |

<!-- path-account: end -->

---

## Summarized By

[core/kernel/README.md](../README.md), [Kernel Hot-Path Instruction Account](hot-path-account.md)
