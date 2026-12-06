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

`ubench.ipc_rt words=0` is 2907 / 5014, 2255 / 2665 of it in the kernel. The kernel copies and
zeroes no whole `Message` on either side: its largest functions are the entries (`syscall_entry` 186
on x86_64, `trap_entry` 291 on riscv64) and the scheduler's two dispatches (`schedule_dispatch`, 136
/ 154 together). On riscv64 ubench moves the message through `compiler_builtins`' word loops
(`memcpy` 1448, `memset` 667). Each switch-in makes the incoming thread's floating-point and vector
state live (`fpu::switch_in_restore`, 18 / 32): on riscv64 it loads the F/D and V files
(`restore_fp_from` 68, `restore_v_from` 34) and each switch-out saves the dirty V file (`save_v_to`
36); x86_64's `XSAVE` and `XRSTOR` fall in the closing row. The kernel finds the receiver in the
CPU's parked-receiver table through the endpoint's slot hint for that CPU, one slot read, so its
cost does not follow the slot the endpoint holds, which the order of earlier parks sets
([hot-path-account.md](hot-path-account.md) § Context Switch and IPC).

### Page Faults

`ubench.fault_fill path=fault pages=16` is 22923 / 37411: memmgr 4871 / 5303, its free pool's slot
reads and chunk walk among it, with a `memset` of 106 / 236 clearing the words of its request buffer
past the request's count, and the kernel 18042 / 32099. The kernel's `memset`, 8213 / 24598, is
the zeroing of the 16 frames (x86_64's `rep stos` is about one iteration per 8 bytes, riscv64's
loop about one instruction per 2.6 bytes); the rest is spread over the page-table walk and install
(`level_shift`, `table_index`, `names_table`, `install_user_leaf`), the frame map's counters,
and `sys_mem_map`. `fault_scaling threads=1` runs
the same path, as does `fault_rate procs=1`, a window of 16 such faults that `program-modes
faultstorm` takes: 402631 / 650010, about 25164 / 40626 a fault with the bytes through the two
processes' pipes that start and end the window. `path=grant` adds the grant's capability
operations, 27921 / 50912. memmgr sends each reply with its next receive and reads each request in
place into one buffer
([memory-pool.md](../../../services/memmgr/docs/memory-pool.md) § Receive loop). On these rows'
machine of one NUMA node memmgr selects the run by one descent of its free pool's size tree, at
most `2 * log2(P + 1)` deep for P free runs
([memory-pool.md](../../../services/memmgr/docs/memory-pool.md) § Free-Pool Data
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

`ubench.pipeline work=0` is 23573 / 28264 per window of 64 items, 6294 / 7612 of it in the
kernel: the notifications that start and end the window and the ring's doorbell waits and wakes
(the entries, `trap_entry` and `syscall_entry`, then `pin_checked`, `schedule_dispatch` and the
syscall `dispatch`). ubench's part is the copies
through the ring (`memcpy`, 5120 / 9472), `send` and `receive`. At a larger `work` the window is
almost all `spin` (50332162 / 50331969 of 50386708 / 50391763 at 65536), and the kernel's part
grows with the window, to 37463 / 39122 at 65536.

### Console Writes

`ubench.console_write bytes=4096` is 33434229 / 149893919, all but 0.2 % in the framebuffer
driver. Its scroll moves the whole framebuffer up a text row at each line it fills, one
`memmove` of whole pixel words (28673472 / 143361728), and fills the freed row with `memset`
(820544 / 2460720 with the other fills); drawing the glyphs with plain word stores is
3459456 / 3518344.

### File Reads and Opens

A read through the inline path (`fsbench.read path=inline`) is fatfs's copy and zeroing of the reply
and the kernel's copy to and from user memory. A read through granted frames (`path=frame`) spends
12628 / 12530 in the kernel's Keccak permutation (`keccak_f1600`) per 4 KiB frame the grant names,
202048 / 200480 of 693919 / 1031759 at 64 KiB: std draws each request's 8-byte cookie through
`SYS_GETRANDOM`, fresh output with its own squeeze and ratchet
([entropy.md](entropy.md) § Draw API and consumers). `fsbench.open depth=3` is 66042 / 92853, one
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
| x86_64 release | `e65fb3969018` | 2026-12-06 | QEMU emulator version 11.1.3 | 1 icount boot(s) of the image without debuginfo |
| riscv64 release | `e65fb3969018` | 2026-12-06 | QEMU emulator version 11.1.3 | 1 icount boot(s) of the image without debuginfo |

#### Totals

| Path | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `ubench.ipc_rt words=0 cpus=1` | all | 2907 | 5014 |
| `ubench.ipc_rt words=0 cpus=1` | ubench | 652 | 2349 |
| `ubench.ipc_rt words=0 cpus=1` | kernel | 2255 | 2665 |
| `ubench.ipc_rt words=6 cpus=1` | all | 3139 | 5461 |
| `ubench.ipc_rt words=6 cpus=1` | ubench | 753 | 2568 |
| `ubench.ipc_rt words=6 cpus=1` | kernel | 2386 | 2893 |
| `ubench.ipc_rt words=7 cpus=1` | all | 3394 | 5523 |
| `ubench.ipc_rt words=7 cpus=1` | ubench | 844 | 2557 |
| `ubench.ipc_rt words=7 cpus=1` | kernel | 2550 | 2966 |
| `ubench.ipc_rt words=64 cpus=1` | all | 6385 | 7831 |
| `ubench.ipc_rt words=64 cpus=1` | ubench | 1941 | 4096 |
| `ubench.ipc_rt words=64 cpus=1` | kernel | 4444 | 3735 |
| `ubench.fault_fill path=fault pages=16 cpus=1` | all | 22923 | 37411 |
| `ubench.fault_fill path=fault pages=16 cpus=1` | ubench | 10 | 9 |
| `ubench.fault_fill path=fault pages=16 cpus=1` | memmgr | 4871 | 5303 |
| `ubench.fault_fill path=fault pages=16 cpus=1` | kernel | 18042 | 32099 |
| `ubench.fault_fill path=grant pages=16 cpus=1` | all | 27921 | 50912 |
| `ubench.fault_fill path=grant pages=16 cpus=1` | ubench | 113 | 351 |
| `ubench.fault_fill path=grant pages=16 cpus=1` | memmgr | 4814 | 7386 |
| `ubench.fault_fill path=grant pages=16 cpus=1` | kernel | 22994 | 43175 |
| `ubench.fault_scaling threads=1 pages=16 cpus=1` | all | 22921 | 37415 |
| `ubench.fault_scaling threads=1 pages=16 cpus=1` | ubench | 10 | 8 |
| `ubench.fault_scaling threads=1 pages=16 cpus=1` | memmgr | 4871 | 5311 |
| `ubench.fault_scaling threads=1 pages=16 cpus=1` | kernel | 18040 | 32096 |
| `ubench.cow_fault threads=1 cpus=1` | all | 13909 | 18809 |
| `ubench.cow_fault threads=1 cpus=1` | ubench | 10 | 8 |
| `ubench.cow_fault threads=1 cpus=1` | memmgr | 6289 | 7253 |
| `ubench.cow_fault threads=1 cpus=1` | kernel | 7610 | 11548 |
| `ubench.cap_lookup threads=1 slots=distinct cpus=1` | all | 5704 | 6666 |
| `ubench.cap_lookup threads=1 slots=distinct cpus=1` | ubench | 248 | 234 |
| `ubench.cap_lookup threads=1 slots=distinct cpus=1` | kernel | 5456 | 6432 |
| `ubench.cap_lookup threads=1 slots=shared cpus=1` | all | 5704 | 6666 |
| `ubench.cap_lookup threads=1 slots=shared cpus=1` | ubench | 248 | 234 |
| `ubench.cap_lookup threads=1 slots=shared cpus=1` | kernel | 5456 | 6432 |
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
| `ubench.pipeline work=0 cpus=1` | all | 23573 | 28264 |
| `ubench.pipeline work=0 cpus=1` | ubench | 17279 | 20652 |
| `ubench.pipeline work=0 cpus=1` | kernel | 6294 | 7612 |
| `ubench.pipeline work=1024 cpus=1` | all | 810835 | 815542 |
| `ubench.pipeline work=1024 cpus=1` | ubench | 803967 | 807340 |
| `ubench.pipeline work=1024 cpus=1` | kernel | 6868 | 8202 |
| `ubench.pipeline work=8192 cpus=1` | all | 6318727 | 6323512 |
| `ubench.pipeline work=8192 cpus=1` | ubench | 6308991 | 6312364 |
| `ubench.pipeline work=8192 cpus=1` | kernel | 9736 | 11148 |
| `ubench.pipeline work=65536 cpus=1` | all | 50386708 | 50391763 |
| `ubench.pipeline work=65536 cpus=1` | ubench | 50349182 | 50352522 |
| `ubench.pipeline work=65536 cpus=1` | /services/drivers/iommu-riscv | 0 | 119 |
| `ubench.pipeline work=65536 cpus=1` | /services/drivers/iommu-vtd | 63 | 0 |
| `ubench.pipeline work=65536 cpus=1` | kernel | 37463 | 39122 |
| `ubench.console_write bytes=64 cpus=1` | all | 525650 | 2347517 |
| `ubench.console_write bytes=64 cpus=1` | ubench | 999 | 3129 |
| `ubench.console_write bytes=64 cpus=1` | /services/drivers/framebuffer | 521538 | 2340121 |
| `ubench.console_write bytes=64 cpus=1` | kernel | 3113 | 4267 |
| `ubench.console_write bytes=4096 cpus=1` | all | 33434229 | 149893919 |
| `ubench.console_write bytes=4096 cpus=1` | ubench | 24750 | 59500 |
| `ubench.console_write bytes=4096 cpus=1` | /services/drivers/framebuffer | 33361072 | 149708344 |
| `ubench.console_write bytes=4096 cpus=1` | /services/drivers/iommu-riscv | 0 | 238 |
| `ubench.console_write bytes=4096 cpus=1` | kernel | 48407 | 125837 |
| `ubench.empty_window cpus=1` | all | 6 | 7 |
| `ubench.empty_window cpus=1` | ubench | 6 | 7 |
| `ubench.fault_rate procs=1 pages=16 cpus=1` | all | 402631 | 650010 |
| `ubench.fault_rate procs=1 pages=16 cpus=1` | ubench | 426 | 599 |
| `ubench.fault_rate procs=1 pages=16 cpus=1` | /tests/fixtures/programs/program-modes | 1048 | 1417 |
| `ubench.fault_rate procs=1 pages=16 cpus=1` | memmgr | 88318 | 98775 |
| `ubench.fault_rate procs=1 pages=16 cpus=1` | kernel | 312839 | 549219 |
| `ubench.tlb_reach mib=4 cpus=1` | all | 5128 | 12296 |
| `ubench.tlb_reach mib=4 cpus=1` | ubench | 5128 | 12296 |
| `ubench.tlb_reach mib=256 cpus=1` | all | 5128 | 12296 |
| `ubench.tlb_reach mib=256 cpus=1` | ubench | 5128 | 12296 |
| `fsbench.read size=16 path=inline cpus=1` | all | 5920 | 11303 |
| `fsbench.read size=16 path=inline cpus=1` | /tests/fixtures/programs/fsbench | 577 | 1547 |
| `fsbench.read size=16 path=inline cpus=1` | fatfs:/ | 2343 | 6009 |
| `fsbench.read size=16 path=inline cpus=1` | fatfs:/data | 210 | 228 |
| `fsbench.read size=16 path=inline cpus=1` | kernel | 2790 | 3519 |
| `fsbench.read size=16 path=frame cpus=1` | all | 43087 | 64235 |
| `fsbench.read size=16 path=frame cpus=1` | /tests/fixtures/programs/fsbench | 11386 | 27168 |
| `fsbench.read size=16 path=frame cpus=1` | fatfs:/ | 4465 | 6295 |
| `fsbench.read size=16 path=frame cpus=1` | fatfs:/data | 0 | 1 |
| `fsbench.read size=16 path=frame cpus=1` | kernel | 27236 | 30771 |
| `fsbench.read size=1024 path=inline cpus=1` | all | 30984 | 57969 |
| `fsbench.read size=1024 path=inline cpus=1` | /tests/fixtures/programs/fsbench | 2658 | 7271 |
| `fsbench.read size=1024 path=inline cpus=1` | fatfs:/ | 11594 | 32154 |
| `fsbench.read size=1024 path=inline cpus=1` | fatfs:/data | 3674 | 3980 |
| `fsbench.read size=1024 path=inline cpus=1` | kernel | 13058 | 14564 |
| `fsbench.read size=1024 path=frame cpus=1` | all | 43087 | 64235 |
| `fsbench.read size=1024 path=frame cpus=1` | /tests/fixtures/programs/fsbench | 11386 | 27168 |
| `fsbench.read size=1024 path=frame cpus=1` | fatfs:/ | 4465 | 6295 |
| `fsbench.read size=1024 path=frame cpus=1` | fatfs:/data | 0 | 1 |
| `fsbench.read size=1024 path=frame cpus=1` | kernel | 27236 | 30771 |
| `fsbench.read size=4096 path=inline cpus=1` | all | 123816 | 232071 |
| `fsbench.read size=4096 path=inline cpus=1` | /tests/fixtures/programs/fsbench | 10512 | 28943 |
| `fsbench.read size=4096 path=inline cpus=1` | fatfs:/ | 46376 | 128616 |
| `fsbench.read size=4096 path=inline cpus=1` | fatfs:/data | 14696 | 15920 |
| `fsbench.read size=4096 path=inline cpus=1` | kernel | 52232 | 58592 |
| `fsbench.read size=4096 path=frame cpus=1` | all | 43087 | 64277 |
| `fsbench.read size=4096 path=frame cpus=1` | /tests/fixtures/programs/fsbench | 11386 | 27168 |
| `fsbench.read size=4096 path=frame cpus=1` | fatfs:/ | 4465 | 6295 |
| `fsbench.read size=4096 path=frame cpus=1` | fatfs:/data | 0 | 1 |
| `fsbench.read size=4096 path=frame cpus=1` | kernel | 27236 | 30813 |
| `fsbench.read size=16384 path=inline cpus=1` | all | 508717 | 941744 |
| `fsbench.read size=16384 path=inline cpus=1` | /tests/fixtures/programs/fsbench | 41928 | 115631 |
| `fsbench.read size=16384 path=inline cpus=1` | fatfs:/ | 195098 | 525792 |
| `fsbench.read size=16384 path=inline cpus=1` | fatfs:/data | 60470 | 65360 |
| `fsbench.read size=16384 path=inline cpus=1` | kernel | 211221 | 234961 |
| `fsbench.read size=16384 path=frame cpus=1` | all | 173179 | 257648 |
| `fsbench.read size=16384 path=frame cpus=1` | /tests/fixtures/programs/fsbench | 45424 | 108531 |
| `fsbench.read size=16384 path=frame cpus=1` | fatfs:/ | 18595 | 25897 |
| `fsbench.read size=16384 path=frame cpus=1` | fatfs:/data | 0 | 25 |
| `fsbench.read size=16384 path=frame cpus=1` | kernel | 109160 | 123195 |
| `fsbench.read size=65536 path=inline cpus=1` | all | 2207641 | 3969961 |
| `fsbench.read size=65536 path=inline cpus=1` | /tests/fixtures/programs/fsbench | 167592 | 462383 |
| `fsbench.read size=65536 path=inline cpus=1` | fatfs:/ | 934016 | 2284413 |
| `fsbench.read size=65536 path=inline cpus=1` | fatfs:/data | 262256 | 283283 |
| `fsbench.read size=65536 path=inline cpus=1` | kernel | 843777 | 939882 |
| `fsbench.read size=65536 path=frame cpus=1` | all | 693919 | 1031759 |
| `fsbench.read size=65536 path=frame cpus=1` | /tests/fixtures/programs/fsbench | 181576 | 433983 |
| `fsbench.read size=65536 path=frame cpus=1` | fatfs:/ | 75115 | 104401 |
| `fsbench.read size=65536 path=frame cpus=1` | fatfs:/data | 0 | 25 |
| `fsbench.read size=65536 path=frame cpus=1` | kernel | 437228 | 493350 |
| `fsbench.open depth=3 cpus=1` | all | 66042 | 92853 |
| `fsbench.open depth=3 cpus=1` | /tests/fixtures/programs/fsbench | 3360 | 7155 |
| `fsbench.open depth=3 cpus=1` | fatfs:/ | 22215 | 36256 |
| `fsbench.open depth=3 cpus=1` | fatfs:/data | 15 | 12 |
| `fsbench.open depth=3 cpus=1` | vfsd | 1283 | 3764 |
| `fsbench.open depth=3 cpus=1` | kernel | 39169 | 45666 |

#### `ubench.ipc_rt words=0 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | ubench | | 1448 |
| `memset` | ubench | 93 | 667 |
| `memcpy` | ubench | 347 | 10 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 291 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | |
| `kernel::syscall::dispatch` | kernel | 57 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 74 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 73 | 85 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 83 | 56 |
| `kernel::syscall::pin_checked` | kernel | 56 | 74 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 63 | 69 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 68 |
| `ipc::ipc_call_timeout` | ubench | 48 | 59 |
| `ubench::ipc_rt::serve` | ubench | 57 | 52 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 55 | 41 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 52 | 31 |
| `ipc::ipc_recv_timeout` | ubench | 36 | 50 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 22 | 46 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 30 | 45 |
| `kernel::syscall::dispatch_in_range` | kernel | 33 | 39 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 35 | 38 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 18 | 37 |
| `kernel::arch::current::fpu::save_v_to` | kernel | | 36 |
| `kernel::arch::current::fpu::restore_v_from` | kernel | | 34 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | 34 |
| `kernel::syscall::ipc::deliver_message` | kernel | 32 | 34 |
| `kernel::ipc::endpoint::bind_next_sender` | kernel | 17 | 33 |
| `kernel::syscall::ipc::wake_replied` | kernel | 33 | 33 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 18 | 32 |
| `memcpy` | kernel | 32 | 4 |
| `kernel::sched::schedule_passing` | kernel | 8 | 30 |
| `kernel::sched::schedule` | kernel | 8 | 29 |
| `<kernel::ipc::message::Message>::caps` | kernel | 28 | 26 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 28 | 23 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 28 | 20 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 11 | 27 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 24 | 26 |
| 213 functions below 25 each |  | 1204 | 1217 |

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
| `ipc::ipc_call_timeout` | ubench | 72 | 94 |
| `kernel::arch::current::context::switch` | kernel | 92 | 74 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 73 | 85 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 83 | 56 |
| `memcpy` | kernel | 82 | 8 |
| `ipc::ipc_recv_timeout` | ubench | 53 | 77 |
| `kernel::syscall::pin_checked` | kernel | 56 | 74 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 64 | 69 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 68 |
| `ubench::ipc_rt::serve` | ubench | 58 | 53 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 57 | 41 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 52 | 31 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 23 | 47 |
| `<kernel::arch::current::trap_frame::TrapFrame>::set_msg_regs` | kernel | 46 | 46 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 30 | 45 |
| `kernel::syscall::dispatch_in_range` | kernel | 33 | 39 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 35 | 38 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 19 | 37 |
| `kernel::arch::current::fpu::save_v_to` | kernel | | 36 |
| `kernel::arch::current::fpu::restore_v_from` | kernel | | 34 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | 34 |
| `kernel::syscall::ipc::deliver_message` | kernel | 32 | 34 |
| `kernel::ipc::endpoint::bind_next_sender` | kernel | 17 | 33 |
| `kernel::syscall::ipc::wake_replied` | kernel | 33 | 33 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 18 | 32 |
| `ipc::ipc_reply` | ubench | 32 | 31 |
| `kernel::sched::schedule_passing` | kernel | 8 | 30 |
| `kernel::sched::schedule` | kernel | 8 | 29 |
| `<kernel::ipc::message::Message>::caps` | kernel | 28 | 26 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 28 | 20 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 11 | 27 |
| 218 functions below 27 each |  | 1263 | 1258 |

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
| `kernel::arch::current::context::switch` | kernel | 92 | 74 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 73 | 85 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 83 | 56 |
| `ipc::ipc_recv_timeout` | ubench | 77 | 82 |
| `kernel::syscall::pin_checked` | kernel | 56 | 74 |
| `ipc::ipc_reply` | ubench | 74 | 73 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 64 | 69 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 68 |
| `compiler_builtins::mem::memcpy` | kernel | | 65 |
| `ubench::ipc_rt::serve` | ubench | 58 | 53 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 57 | 41 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 52 | 31 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 23 | 47 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 30 | 45 |
| `kernel::syscall::dispatch_in_range` | kernel | 33 | 41 |
| `memcpy` | kernel | 39 | 4 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 35 | 38 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 19 | 37 |
| `kernel::arch::current::fpu::save_v_to` | kernel | | 36 |
| `kernel::arch::current::fpu::restore_v_from` | kernel | | 34 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | 34 |
| `kernel::syscall::ipc::deliver_message` | kernel | 32 | 34 |
| `kernel::ipc::endpoint::bind_next_sender` | kernel | 17 | 33 |
| `kernel::syscall::ipc::wake_replied` | kernel | 33 | 33 |
| `__copy_user` | kernel | 12 | 32 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 18 | 32 |
| `kernel::sched::schedule_passing` | kernel | 8 | 30 |
| `kernel::sched::schedule` | kernel | 8 | 29 |
| `<kernel::ipc::message::Message>::caps` | kernel | 28 | 26 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 28 | 20 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 11 | 27 |
| 222 functions below 27 each |  | 1276 | 1264 |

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
| `kernel::arch::current::context::switch` | kernel | 92 | 74 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 73 | 85 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 83 | 56 |
| `kernel::syscall::pin_checked` | kernel | 56 | 74 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 63 | 69 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 68 |
| `ubench::ipc_rt::serve` | ubench | 58 | 53 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 57 | 42 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 52 | 31 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 22 | 46 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 30 | 45 |
| `kernel::syscall::dispatch_in_range` | kernel | 33 | 41 |
| 238 functions below 39 each |  | 1540 | 1763 |

#### `ubench.fault_fill path=fault pages=16 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | kernel | 8213 | 24598 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::read` | memmgr | 1024 | 1072 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 640 | 784 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 481 | 384 |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 224 | 480 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 387 |
| `memmgr_free_pool::chunk::child::<memmgr::MappedSlots>` | memmgr | 342 | 372 |
| `boot_protocol::x86_paging::level_shift` | kernel | 345 | |
| `memmgr_free_pool::chunk::missing_slots::<memmgr::MappedSlots>` | memmgr | 345 | 324 |
| `memmgr_free_pool::chunk::set_entry_from::<memmgr_free_pool::arena::OwnedSlots<memmgr::MappedSlots>>` | memmgr | 332 | 307 |
| `<kernel::mm::address_space::AddressSpace>::map_page_pooled` | kernel | 304 | |
| `kernel::syscall::mem::map_range` | kernel | 301 | 43 |
| `boot_protocol::x86_paging::table_index` | kernel | 297 | |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 186 | 281 |
| `<memmgr_free_pool::arena::ArenaLayout>::slot_va` | memmgr | 253 | 275 |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 128 | 256 |
| `kernel::arch::current::paging::names_table` | kernel | 255 | |
| `kernel::arch::current::paging::root_level` | kernel | 243 | |
| `memset` | memmgr | 106 | 236 |
| `memmgr_free_pool::chunk::leaf::<memmgr::MappedSlots>` | memmgr | 228 | 146 |
| `kernel::syscall::pin_checked` | kernel | 168 | 222 |
| `<kernel::syscall::mem::FramePins as core::ops::drop::Drop>::drop` | kernel | 211 | 177 |
| `compiler_builtins::mem::memcpy` | memmgr | | 205 |
| `<memmgr_free_pool::ledger::Ledger<memmgr::MappedSlots, memmgr::MappedWords>>::fault_shared` | memmgr | 139 | 188 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 187 | |
| 484 functions below 187 each |  | 7971 | 6674 |

#### `ubench.fault_fill path=grant pages=16 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | kernel | 8213 | 24668 |
| `compiler_builtins::mem::memcpy` | memmgr | | 2454 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 970 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::read` | memmgr | 776 | 801 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 640 | 784 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 540 | 779 |
| `<kernel::mm::address_space::AddressSpace>::map_page_pooled` | kernel | 304 | 672 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | 672 |
| `compiler_builtins::mem::memcpy` | kernel | | 635 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 620 | |
| `kernel::arch::current::paging::install_user_leaf` | kernel | | 528 |
| `memcpy` | memmgr | 495 | 28 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 481 | 416 |
| `memset` | memmgr | 199 | 474 |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 224 | 448 |
| `kernel::syscall::pin_checked` | kernel | 336 | 444 |
| `kernel::syscall::dispatch` | kernel | 246 | 383 |
| `kernel::arch::current::paging::entry` | kernel | | 352 |
| `boot_protocol::x86_paging::level_shift` | kernel | 336 | |
| `kernel::syscall::mem::map_range` | kernel | 301 | 290 |
| `boot_protocol::x86_paging::table_index` | kernel | 288 | |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 186 | 281 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 135 | 270 |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 128 | 256 |
| 631 functions below 254 each |  | 13473 | 14307 |

#### `ubench.fault_scaling threads=1 pages=16 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | kernel | 8213 | 24598 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::read` | memmgr | 1024 | 1047 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 640 | 784 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 481 | 384 |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 224 | 480 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 387 |
| `boot_protocol::x86_paging::level_shift` | kernel | 345 | |
| `memmgr_free_pool::chunk::missing_slots::<memmgr::MappedSlots>` | memmgr | 345 | 290 |
| `memmgr_free_pool::chunk::child::<memmgr::MappedSlots>` | memmgr | 342 | 322 |
| `memmgr_free_pool::chunk::set_entry_from::<memmgr_free_pool::arena::OwnedSlots<memmgr::MappedSlots>>` | memmgr | 332 | 319 |
| `<kernel::mm::address_space::AddressSpace>::map_page_pooled` | kernel | 304 | |
| `kernel::syscall::mem::map_range` | kernel | 301 | 43 |
| `boot_protocol::x86_paging::table_index` | kernel | 297 | |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 186 | 281 |
| `<memmgr_free_pool::arena::ArenaLayout>::slot_va` | memmgr | 253 | 275 |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 128 | 256 |
| `kernel::arch::current::paging::names_table` | kernel | 255 | |
| `kernel::arch::current::paging::root_level` | kernel | 243 | |
| `memset` | memmgr | 106 | 236 |
| `memmgr_free_pool::chunk::leaf::<memmgr::MappedSlots>` | memmgr | 228 | 138 |
| `kernel::syscall::pin_checked` | kernel | 168 | 222 |
| `<kernel::syscall::mem::FramePins as core::ops::drop::Drop>::drop` | kernel | 211 | 177 |
| `compiler_builtins::mem::memcpy` | memmgr | | 205 |
| `<memmgr_free_pool::arena::OwnedSlots<memmgr::MappedSlots>>::set` | memmgr | 146 | 198 |
| `<memmgr_free_pool::ledger::Ledger<memmgr::MappedSlots, memmgr::MappedWords>>::fault_shared` | memmgr | 139 | 188 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 187 | |
| 482 functions below 187 each |  | 7823 | 6585 |

#### `ubench.cow_fault threads=1 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memmove` | kernel | | 2585 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::read` | memmgr | 1321 | 1405 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 872 |
| `memmove` | kernel | 535 | 2 |
| `compiler_builtins::mem::memcpy` | kernel | | 507 |
| `compiler_builtins::mem::memcpy` | memmgr | | 499 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 496 | |
| `kernel::syscall::pin_checked` | kernel | 308 | 407 |
| `kernel::syscall::dispatch` | kernel | 208 | 319 |
| `<memmgr_free_pool::arena::ArenaLayout>::slot_va` | memmgr | 253 | 275 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 204 | 245 |
| `memset` | memmgr | 106 | 236 |
| `<memmgr_free_pool::arena::Arena<memmgr::MappedSlots>>::get` | memmgr | 226 | 140 |
| `memmgr_free_pool::chunk::entry::<memmgr::MappedSlots>` | memmgr | 136 | 224 |
| `<memmgr_free_pool::ledger::Ledger<memmgr::MappedSlots, memmgr::MappedWords>>::back_chunk_as` | memmgr | 187 | 221 |
| `memmgr_free_pool::chunk::missing_slots::<memmgr::MappedSlots>` | memmgr | 219 | 214 |
| `memmgr_free_pool::chunk::child::<memmgr::MappedSlots>` | memmgr | 186 | 192 |
| `kernel::syscall::dispatch_cold` | kernel | 163 | 184 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 150 | 178 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::replace` | memmgr | 172 | 172 |
| `memmgr_free_pool::chunk::leaf::<memmgr::MappedSlots>` | memmgr | 160 | 84 |
| `memmgr_free_pool::chunk::set_entry_from::<memmgr_free_pool::arena::Arena<memmgr::MappedSlots>>` | memmgr | 142 | 154 |
| `kernel::syscall::cap::sys_cap_info` | kernel | 143 | 142 |
| `memset` | kernel | 38 | 143 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | 138 |
| `kernel::arch::current::speculation::index_mask` | kernel | 127 | 135 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 132 | 88 |
| `<kernel::syscall::Snapshot>::read` | kernel | 121 | 132 |
| `kernel::syscall::mem::sys_mem_map` | kernel | 121 | 116 |
| `kernel::syscall::mem::sys_memory_split` | kernel | 94 | 119 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 110 | 78 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 110 | 99 |
| `kernel::syscall::dispatch_in_range` | kernel | 108 | 105 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 51 | 102 |
| `<memmgr_free_pool::ledger::Ledger<memmgr::MappedSlots, memmgr::MappedWords>>::ensure_slots::<memmgr::arena_grow>` | memmgr | 78 | 100 |
| `<memmgr_free_pool::ledger::Ledger<memmgr::MappedSlots, memmgr::MappedWords>>::region_node` | memmgr | 98 | 93 |
| `memmgr::back_fault_span` | memmgr | 82 | 95 |
| 634 functions below 94 each |  | 7324 | 8009 |

#### `ubench.cap_lookup threads=1 slots=distinct cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 1552 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 992 | |
| `kernel::syscall::cap::sys_cap_info` | kernel | 704 | 640 |
| `kernel::syscall::dispatch` | kernel | 432 | 656 |
| `kernel::syscall::pin_checked` | kernel | 448 | 592 |
| `kernel::syscall::dispatch_cold` | kernel | 368 | 432 |
| `kernel::arch::current::speculation::index_mask` | kernel | 176 | 224 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 192 | 208 |
| `kernel::syscall::dispatch_in_range` | kernel | 208 | 208 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 192 | 128 |
| `<kernel::syscall::Snapshot>::read` | kernel | 176 | 192 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 160 | 144 |
| `ubench::cap_lookup::lookup_worker` | ubench | 145 | 112 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 144 | 32 |
| `kernel::syscall::pin_slot` | kernel | 80 | 128 |
| `seraph_enter_from_user` | kernel | 128 | |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 112 | 96 |
| `syscall::arch::current::syscall4` | ubench | 96 | 112 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 48 | 96 |
| `<kernel::cap::slot_header::HeaderWord>::live` | kernel | 96 | 96 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 80 | 96 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 48 | 80 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 32 | 80 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 64 | 80 |
| `<kernel::arch::current::trap_frame::TrapFrame>::step_past_syscall` | kernel | | 64 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 48 | 64 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 64 | 48 |
| `<kernel::cap::slot_header::HeaderWord>::generation` | kernel | 48 | 32 |
| `<kernel::cap::slot_header::HeaderWord>::rights` | kernel | 48 | 16 |
| `<kernel::cap::slot_header::SlotHeader>::load` | kernel | 16 | 48 |
| `kernel::arch::nospec::mask_index` | kernel | 32 | 48 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | 48 |
| `kernel::syscall::leave_syscall` | kernel | 48 | 32 |
| 17 functions below 33 each |  | 279 | 282 |

#### `ubench.cap_lookup threads=1 slots=shared cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 1552 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 992 | |
| `kernel::syscall::cap::sys_cap_info` | kernel | 704 | 640 |
| `kernel::syscall::dispatch` | kernel | 432 | 656 |
| `kernel::syscall::pin_checked` | kernel | 448 | 592 |
| `kernel::syscall::dispatch_cold` | kernel | 368 | 432 |
| `kernel::arch::current::speculation::index_mask` | kernel | 176 | 224 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 192 | 208 |
| `kernel::syscall::dispatch_in_range` | kernel | 208 | 208 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 192 | 128 |
| `<kernel::syscall::Snapshot>::read` | kernel | 176 | 192 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 160 | 144 |
| `ubench::cap_lookup::lookup_worker` | ubench | 145 | 112 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 144 | 32 |
| `kernel::syscall::pin_slot` | kernel | 80 | 128 |
| `seraph_enter_from_user` | kernel | 128 | |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 112 | 96 |
| `syscall::arch::current::syscall4` | ubench | 96 | 112 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 48 | 96 |
| `<kernel::cap::slot_header::HeaderWord>::live` | kernel | 96 | 96 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 80 | 96 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 48 | 80 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 32 | 80 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 64 | 80 |
| `<kernel::arch::current::trap_frame::TrapFrame>::step_past_syscall` | kernel | | 64 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 48 | 64 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 64 | 48 |
| `<kernel::cap::slot_header::HeaderWord>::generation` | kernel | 48 | 32 |
| `<kernel::cap::slot_header::HeaderWord>::rights` | kernel | 48 | 16 |
| `<kernel::cap::slot_header::SlotHeader>::load` | kernel | 16 | 48 |
| `kernel::arch::nospec::mask_index` | kernel | 32 | 48 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | 48 |
| `kernel::syscall::leave_syscall` | kernel | 48 | 32 |
| 17 functions below 33 each |  | 279 | 282 |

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
| `kernel::sched::schedule_dispatch::<false>` | kernel | 365 | 425 |
| `kernel::syscall::pin_checked` | kernel | 280 | 370 |
| `kernel::syscall::dispatch` | kernel | 190 | 320 |
| `ubench::pipeline::item` | ubench | 256 | 320 |
| `ubench::pipeline::spin` | ubench | 258 | 129 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 230 | 160 |
| `kernel::arch::current::context::switch` | kernel | 230 | 185 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 95 | 185 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 170 |
| `kernel::sched::schedule` | kernel | 40 | 145 |
| 173 functions below 141 each |  | 4487 | 4919 |

#### `ubench.pipeline work=1024 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `ubench::pipeline::spin` | ubench | 786946 | 786753 |
| `compiler_builtins::mem::memcpy` | ubench | | 8960 |
| `ubench::pipeline::send` | ubench | 5657 | 5844 |
| `memcpy` | ubench | 5120 | 512 |
| 244 functions below 4077 each |  | 13112 | 13473 |

#### `ubench.pipeline work=8192 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `ubench::pipeline::spin` | ubench | 6291970 | 6291777 |
| 247 functions below 31617 each |  | 26757 | 31735 |

#### `ubench.pipeline work=65536 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `ubench::pipeline::spin` | ubench | 50332162 | 50331969 |
| 339 functions below 251958 each |  | 54546 | 59794 |

#### `ubench.console_write bytes=64 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memmove` | /services/drivers/framebuffer | | 2240025 |
| `memmove` | /services/drivers/framebuffer | 448023 | 2 |
| `<framebuffer::render::FramebufferWriter>::draw_glyph_bitmap` | /services/drivers/framebuffer | 54054 | 54987 |
| `memset` | /services/drivers/framebuffer | 12821 | 38636 |
| 373 functions below 11737 each |  | 10752 | 13867 |

#### `ubench.console_write bytes=4096 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memmove` | /services/drivers/framebuffer | | 143361600 |
| `memmove` | /services/drivers/framebuffer | 28673472 | 128 |
| `<framebuffer::render::FramebufferWriter>::draw_glyph_bitmap` | /services/drivers/framebuffer | 3459456 | 3518344 |
| `memset` | /services/drivers/framebuffer | 820544 | 2460720 |
| 419 functions below 749469 each |  | 480757 | 553127 |

#### `ubench.empty_window cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<bench::counters::Counters>::read` | ubench | | 6 |
| `bench::arch::current::cycles` | ubench | 6 | 1 |

#### `ubench.fault_rate procs=1 pages=16 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | kernel | 131941 | 396246 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::read` | memmgr | 17504 | 18745 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 10240 | 12544 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 10362 |
| `<memmgr_free_pool::arena::ArenaLayout>::slot_va` | memmgr | 7613 | 8175 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 7696 | 6144 |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 3584 | 7680 |
| `compiler_builtins::mem::memcpy` | kernel | | 6416 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 5642 | |
| `boot_protocol::x86_paging::level_shift` | kernel | 5520 | |
| `memset` | memmgr | 2230 | 5214 |
| `<kernel::mm::address_space::AddressSpace>::map_page_pooled` | kernel | 4864 | |
| `kernel::syscall::pin_checked` | kernel | 3696 | 4847 |
| `kernel::syscall::mem::map_range` | kernel | 4816 | 688 |
| `boot_protocol::x86_paging::table_index` | kernel | 4752 | |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 2976 | 4496 |
| `compiler_builtins::mem::memcpy` | memmgr | | 4382 |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 2048 | 4096 |
| `kernel::arch::current::paging::names_table` | kernel | 4073 | |
| `memmgr_free_pool::chunk::set_entry_from::<memmgr_free_pool::arena::OwnedSlots<memmgr::MappedSlots>>` | memmgr | 3994 | 3905 |
| `kernel::arch::current::paging::root_level` | kernel | 3888 | |
| `memmgr_free_pool::chunk::child::<memmgr::MappedSlots>` | memmgr | 3452 | 3768 |
| `memmgr_free_pool::chunk::missing_slots::<memmgr::MappedSlots>` | memmgr | 3524 | 3671 |
| `kernel::syscall::dispatch` | kernel | 2243 | 3447 |
| `<kernel::syscall::mem::FramePins as core::ops::drop::Drop>::drop` | kernel | 3376 | 2832 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 2808 | 3335 |
| `<memmgr_free_pool::arena::Arena<memmgr::MappedSlots>>::get` | memmgr | 3278 | 2186 |
| 736 functions below 3250 each |  | 156873 | 136831 |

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
| `kernel::arch::current::context::switch` | kernel | 92 | 74 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 75 | 89 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 6 | 88 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 83 | 56 |
| `kernel::syscall::pin_checked` | kernel | 56 | 74 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 65 | 71 |
| `memcpy` | kernel | 71 | 8 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 68 |
| `ipc::serve::next_request` | fatfs:/ | 50 | 66 |
| `fatfs::fat::read_file_data` | fatfs:/data | 56 | 48 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 56 | 40 |
| 330 functions below 56 each |  | 2526 | 2891 |

#### `fsbench.read size=16 path=frame cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 10409 | 24746 |
| `crypto::keccak::keccak_f1600` | kernel | 12628 | 12530 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 1858 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 1843 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 1178 | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 780 | 1098 |
| `memset` | /tests/fixtures/programs/fsbench | 175 | 871 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 769 |
| `kernel::syscall::dispatch` | kernel | 453 | 707 |
| `memset` | fatfs:/ | | 633 |
| `kernel::syscall::pin_checked` | kernel | 364 | 481 |
| `memcpy` | fatfs:/ | 452 | 16 |
| `<fatfs::session::SessionPages>::va` | fatfs:/ | 442 | 362 |
| `compiler_builtins::mem::memcpy` | kernel | | 396 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 195 | 390 |
| `<fatfs_parse::session_pool::SessionPool<fatfs::session::SessionPages>>::find` | fatfs:/ | 341 | 275 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 260 | 325 |
| `kernel::arch::current::speculation::index_mask` | kernel | 316 | 324 |
| 586 functions below 321 each |  | 15094 | 16611 |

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
| `kernel::arch::current::context::switch` | kernel | 368 | 296 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 300 | 356 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 24 | 352 |
| `compiler_builtins::mem::memcpy` | kernel | | 346 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 332 | 224 |
| `kernel::syscall::pin_checked` | kernel | 224 | 296 |
| 342 functions below 289 each |  | 11004 | 12545 |

#### `fsbench.read size=1024 path=frame cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 10409 | 24746 |
| `crypto::keccak::keccak_f1600` | kernel | 12628 | 12530 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 1858 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 1843 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 1178 | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 780 | 1098 |
| `memset` | /tests/fixtures/programs/fsbench | 175 | 871 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 769 |
| `kernel::syscall::dispatch` | kernel | 453 | 707 |
| `memset` | fatfs:/ | | 633 |
| `kernel::syscall::pin_checked` | kernel | 364 | 481 |
| `memcpy` | fatfs:/ | 452 | 16 |
| `<fatfs::session::SessionPages>::va` | fatfs:/ | 442 | 362 |
| `compiler_builtins::mem::memcpy` | kernel | | 396 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 195 | 390 |
| `<fatfs_parse::session_pool::SessionPool<fatfs::session::SessionPages>>::find` | fatfs:/ | 341 | 275 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 260 | 325 |
| `kernel::arch::current::speculation::index_mask` | kernel | 316 | 324 |
| 586 functions below 321 each |  | 15094 | 16611 |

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
| `kernel::arch::current::context::switch` | kernel | 1472 | 1184 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 1200 | 1424 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 96 | 1408 |
| `compiler_builtins::mem::memcpy` | kernel | | 1384 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 1328 | 896 |
| `kernel::syscall::pin_checked` | kernel | 896 | 1184 |
| 345 functions below 1160 each |  | 43896 | 50375 |

#### `fsbench.read size=4096 path=frame cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 10409 | 24746 |
| `crypto::keccak::keccak_f1600` | kernel | 12628 | 12530 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 1858 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 1843 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 1178 | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 780 | 1098 |
| `memset` | /tests/fixtures/programs/fsbench | 175 | 871 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 769 |
| `kernel::syscall::dispatch` | kernel | 453 | 707 |
| `memset` | fatfs:/ | | 633 |
| `kernel::syscall::pin_checked` | kernel | 364 | 481 |
| `memcpy` | fatfs:/ | 452 | 16 |
| `<fatfs::session::SessionPages>::va` | fatfs:/ | 442 | 362 |
| `compiler_builtins::mem::memcpy` | kernel | | 396 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 195 | 390 |
| `<fatfs_parse::session_pool::SessionPool<fatfs::session::SessionPages>>::find` | fatfs:/ | 341 | 275 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 260 | 325 |
| `kernel::arch::current::speculation::index_mask` | kernel | 316 | 324 |
| 589 functions below 321 each |  | 15094 | 16653 |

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
| `<fatfs::cache::PageCache>::lookup_cached` | fatfs:/ | 9405 | 9856 |
| `fatfs::service_loop` | fatfs:/ | 7933 | 8256 |
| `kernel::syscall::dispatch` | kernel | 4992 | 8192 |
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 6144 | 7936 |
| `kernel::arch::current::context::switch` | kernel | 5888 | 4736 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 4800 | 5696 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 384 | 5632 |
| `compiler_builtins::mem::memcpy` | kernel | | 5536 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 5340 | 3605 |
| `fatfs::fat::chain_next` | fatfs:/ | 5184 | 4992 |
| `fatfs::fat::read_file_data` | fatfs:/data | 4880 | 4416 |
| `kernel::syscall::pin_checked` | kernel | 3584 | 4736 |
| 404 functions below 4708 each |  | 178951 | 205435 |

#### `fsbench.read size=16384 path=frame cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 41636 | 98984 |
| `crypto::keccak::keccak_f1600` | kernel | 50512 | 50120 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 7432 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 7372 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 4712 | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 3120 | 4392 |
| `memset` | /tests/fixtures/programs/fsbench | 700 | 3484 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 3076 |
| `kernel::syscall::dispatch` | kernel | 1812 | 2828 |
| `memset` | fatfs:/ | | 2532 |
| `kernel::syscall::pin_checked` | kernel | 1456 | 1924 |
| `memcpy` | fatfs:/ | 1808 | 64 |
| `<fatfs::session::SessionPages>::va` | fatfs:/ | 1768 | 1448 |
| `compiler_builtins::mem::memcpy` | kernel | | 1584 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 780 | 1560 |
| `<fatfs_parse::session_pool::SessionPool<fatfs::session::SessionPages>>::find` | fatfs:/ | 1364 | 1100 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 1040 | 1300 |
| `kernel::arch::current::speculation::index_mask` | kernel | 1264 | 1296 |
| 596 functions below 1288 each |  | 61207 | 67152 |

#### `fsbench.read size=65536 path=inline cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 926080 |
| `memset` | fatfs:/ | 295424 | 909565 |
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
| `kernel::arch::current::context::switch` | kernel | 23552 | 18944 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 19200 | 22784 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 1536 | 22528 |
| `compiler_builtins::mem::memcpy` | kernel | | 22144 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 21304 | 14420 |
| 405 functions below 19849 each |  | 732785 | 830936 |

#### `fsbench.read size=65536 path=frame cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 166544 | 395936 |
| `crypto::keccak::keccak_f1600` | kernel | 202048 | 200480 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 29728 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 29584 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 18848 | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 12480 | 17568 |
| `memset` | /tests/fixtures/programs/fsbench | 2800 | 13936 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 12304 |
| `kernel::syscall::dispatch` | kernel | 7248 | 11312 |
| `memset` | fatfs:/ | | 10128 |
| `kernel::syscall::pin_checked` | kernel | 5824 | 7696 |
| `memcpy` | fatfs:/ | 7232 | 256 |
| `<fatfs::session::SessionPages>::va` | fatfs:/ | 7072 | 5792 |
| `compiler_builtins::mem::memcpy` | kernel | | 6336 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 3120 | 6240 |
| `<fatfs_parse::session_pool::SessionPool<fatfs::session::SessionPages>>::find` | fatfs:/ | 5456 | 4400 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 4160 | 5200 |
| `kernel::arch::current::speculation::index_mask` | kernel | 5056 | 5184 |
| 651 functions below 5158 each |  | 246031 | 269679 |

#### `fsbench.open depth=3 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `crypto::keccak::keccak_f1600` | kernel | 12628 | 12530 |
| `memset` | fatfs:/ | 3799 | 11243 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 8838 |
| `<fatfs_parse::LfnAccum>::add_lfn_entry` | fatfs:/ | 4176 | 3532 |
| `fatfs::dir::scan_sector_for_name` | fatfs:/ | 3332 | 3562 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 3420 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 2016 | 3101 |
| `compiler_builtins::mem::memcpy` | vfsd | | 2466 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 2425 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 1550 | |
| `memcpy` | fatfs:/ | 1400 | 66 |
| `<fatfs_parse::LfnAccum>::matches` | fatfs:/ | 1392 | 1365 |
| `fatfs_parse::utf8_step` | fatfs:/ | 1365 | 1053 |
| `memset` | /tests/fixtures/programs/fsbench | 260 | 1299 |
| `std::sys::alloc::seraph::alloc` | fatfs:/ | 1044 | 666 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 504 | 1008 |
| `kernel::syscall::dispatch` | kernel | 597 | 933 |
| `compiler_builtins::mem::memcpy` | kernel | | 891 |
| `memcpy` | /tests/fixtures/programs/fsbench | 861 | 32 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 672 | 840 |
| `std::sys::fs::seraph::walk_components` | /tests/fixtures/programs/fsbench | 799 | 782 |
| `<kernel::cap::registry::CSpaceRegistry>::entry` | kernel | 609 | 796 |
| `kernel::syscall::pin_checked` | kernel | 588 | 777 |
| `<kernel::cap::registry::CSpaceRegistry>::slot` | kernel | 645 | 763 |
| `<kernel::cap::slot::SlotLink>::set` | kernel | 714 | 721 |
| `kernel::arch::current::speculation::index_mask` | kernel | 651 | 660 |
| `memset` | vfsd | 88 | 651 |
| `memcpy` | vfsd | 627 | 26 |
| `<kernel::cap::registry::CSpaceRegistry>::lookup` | kernel | 585 | 549 |
| `kernel::cap::derivation::resolve_slot` | kernel | 513 | 130 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | 504 |
| `namespace_protocol::name::validate_name` | /tests/fixtures/programs/fsbench | 357 | 498 |
| `namespace_protocol::handle_lookup::<fatfs::backend::FatfsBackend>` | fatfs:/ | 484 | 480 |
| `kernel::syscall::ipc::transfer_caps` | kernel | 435 | 483 |
| 554 functions below 464 each |  | 23351 | 25763 |

<!-- path-account: end -->

---

## Summarized By

[core/kernel/README.md](../README.md), [Kernel Hot-Path Instruction Account](hot-path-account.md)
