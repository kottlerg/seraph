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
value (its p50, or an amortized row's mean) lies within the gate's band of a boot of the image
without debuginfo. Each table below accounts the row's p50 window, so it sums to the count the cell
sees, or for an amortized row to its p50 sample beside the mean the cell compares
([shared/bench/README.md § Amortized rows](../../../shared/bench/README.md#amortized-rows)). The
method, its checks and its limits are in [xtask/README.md](../../../xtask/README.md) § `cargo xtask
path-account`.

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

`ubench.ipc_rt words=0` is 2937 / 5050, 2285 / 2701 of it in the kernel. The kernel copies and
zeroes no whole `Message` on either side: its largest functions are the entries (`syscall_entry` 189
on x86_64, `trap_entry` 294 on riscv64) and the scheduler's two dispatches (`schedule_dispatch`, 136
/ 154 together). On riscv64 ubench moves the message through `compiler_builtins`' word loops
(`memcpy` 1448, `memset` 667). Each switch-in makes the incoming thread's floating-point and vector
state live (`fpu::switch_in_restore`, 18 / 30): on riscv64 it loads the F/D and V files
(`restore_fp_from` 68, `restore_v_from` 34) and each switch-out saves the dirty V file (`save_v_to`
36); x86_64's `XSAVE` and `XRSTOR` fall in the closing row. The kernel finds the receiver in the
CPU's parked-receiver table through the endpoint's slot hint for that CPU, one slot read, so its
cost does not follow the slot the endpoint holds, which the order of earlier parks sets
([hot-path-account.md](hot-path-account.md) § Context Switch and IPC).

### Page Faults

`ubench.fault_fill path=fault pages=16` is 23950 / 38382: memmgr 4915 / 5541, its free pool's slot
reads and chunk walk among it, with a `memset` of 106 / 236 clearing the words of its request buffer
past the request's count, and the kernel 19026 / 32830. The kernel's `memset`, 8266 / 24716, is
the zeroing of the 16 frames (x86_64's `rep stos` is about one iteration per 8 bytes, riscv64's
loop about one instruction per 2.6 bytes); the rest is spread over the page-table walk and install
(`level_shift`, `table_index`, `names_table`, `install_user_leaf`), the frame map's counters,
and `sys_mem_map`. `fault_scaling threads=1` runs
the same path, as does `fault_rate procs=1`, a window of 16 such faults that `program-modes
faultstorm` takes: 390586 / 623286, about 24412 / 38955 a fault with the bytes through the two
processes' pipes that start and end the window. `path=grant` adds the grant's capability
operations, 29141 / 46783. memmgr sends each reply with its next receive and reads each request in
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

`ubench.pipeline work=0` is 23615 / 28308 per window of 64 items, 6336 / 7656 of it in the
kernel: the notifications that start and end the window and the ring's doorbell waits and wakes
(the entries, `trap_entry` and `syscall_entry`, then `pin_checked`, `schedule_dispatch` and the
syscall `dispatch`). ubench's part is the copies
through the ring (`memcpy`, 5120 / 9472), `send` and `receive`. At a larger `work` the window is
almost all `spin` (50332162 / 50331969 of 50391256 / 50393330 at 65536), and the kernel's part
grows with the window, to 42074 / 40663 at 65536.

### Console Writes

`ubench.console_write bytes=4096` is 33437334 / 149896006, all but 0.2 % in the framebuffer
driver. Its scroll moves the whole framebuffer up a text row at each line it fills, one
`memmove` of whole pixel words (28673472 / 143361728), and fills the freed row with `memset`
(820544 / 2460720 with the other fills); drawing the glyphs with plain word stores is
3459456 / 3518344.

### File Reads and Opens

A read through the inline path (`fsbench.read path=inline`) is fatfs's copy and zeroing of the reply
and the kernel's copy to and from user memory. A read through granted frames (`path=frame`) spends
12628 / 12530 in the kernel's Keccak permutation (`keccak_f1600`) per 4 KiB frame the grant names,
202048 / 200480 of 727508 / 1066001 at 64 KiB: std draws each request's 8-byte cookie through
`SYS_GETRANDOM`, fresh output with its own squeeze and ratchet
([entropy.md](entropy.md) § Draw API and consumers). `fsbench.open depth=3` is 68687 / 96076, one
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
| x86_64 release | `fd8ea49b13c6` | 2026-12-10 | QEMU emulator version 11.1.3 | 1 icount boot(s) of the image without debuginfo |
| riscv64 release | `fd8ea49b13c6` | 2026-12-10 | QEMU emulator version 11.1.3 | 1 icount boot(s) of the image without debuginfo |

#### Totals

| Path | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `ubench.ipc_rt words=0 cpus=1` | all | 2937 | 5050 |
| `ubench.ipc_rt words=0 cpus=1` | ubench | 652 | 2349 |
| `ubench.ipc_rt words=0 cpus=1` | kernel | 2285 | 2701 |
| `ubench.ipc_rt words=6 cpus=1` | all | 3185 | 5510 |
| `ubench.ipc_rt words=6 cpus=1` | ubench | 756 | 2568 |
| `ubench.ipc_rt words=6 cpus=1` | kernel | 2429 | 2942 |
| `ubench.ipc_rt words=7 cpus=1` | all | 3438 | 5572 |
| `ubench.ipc_rt words=7 cpus=1` | ubench | 845 | 2557 |
| `ubench.ipc_rt words=7 cpus=1` | kernel | 2593 | 3015 |
| `ubench.ipc_rt words=64 cpus=1` | all | 6416 | 7866 |
| `ubench.ipc_rt words=64 cpus=1` | ubench | 1942 | 4096 |
| `ubench.ipc_rt words=64 cpus=1` | kernel | 4474 | 3770 |
| `ubench.fault_fill path=fault pages=1 cpus=1` | all | 15949 | 19645 |
| `ubench.fault_fill path=fault pages=1 cpus=1` | ubench | 9 | 11 |
| `ubench.fault_fill path=fault pages=1 cpus=1` | memmgr | 9183 | 10153 |
| `ubench.fault_fill path=fault pages=1 cpus=1` | kernel | 6757 | 9481 |
| `ubench.fault_fill path=fault pages=16 cpus=1` | all | 23950 | 38382 |
| `ubench.fault_fill path=fault pages=16 cpus=1` | ubench | 9 | 11 |
| `ubench.fault_fill path=fault pages=16 cpus=1` | memmgr | 4915 | 5541 |
| `ubench.fault_fill path=fault pages=16 cpus=1` | kernel | 19026 | 32830 |
| `ubench.fault_fill path=fault pages=32 cpus=1` | all | 42938 | 70747 |
| `ubench.fault_fill path=fault pages=32 cpus=1` | ubench | 9 | 11 |
| `ubench.fault_fill path=fault pages=32 cpus=1` | memmgr | 7099 | 7872 |
| `ubench.fault_fill path=fault pages=32 cpus=1` | kernel | 35830 | 62864 |
| `ubench.fault_fill path=grant pages=16 cpus=1` | all | 29141 | 46783 |
| `ubench.fault_fill path=grant pages=16 cpus=1` | ubench | 113 | 349 |
| `ubench.fault_fill path=grant pages=16 cpus=1` | memmgr | 5902 | 8584 |
| `ubench.fault_fill path=grant pages=16 cpus=1` | kernel | 23126 | 37850 |
| `ubench.fault_scaling threads=1 pages=16 cpus=1` | all | 23959 | 38390 |
| `ubench.fault_scaling threads=1 pages=16 cpus=1` | ubench | 15 | 15 |
| `ubench.fault_scaling threads=1 pages=16 cpus=1` | memmgr | 4915 | 5541 |
| `ubench.fault_scaling threads=1 pages=16 cpus=1` | kernel | 19029 | 32834 |
| `ubench.cow_fault threads=1 cpus=1` | all | 14560 | 19680 |
| `ubench.cow_fault threads=1 cpus=1` | ubench | 10 | 8 |
| `ubench.cow_fault threads=1 cpus=1` | memmgr | 6550 | 7710 |
| `ubench.cow_fault threads=1 cpus=1` | kernel | 8000 | 11962 |
| `ubench.cap_lookup threads=1 slots=distinct cpus=1` | all | 5768 | 6618 |
| `ubench.cap_lookup threads=1 slots=distinct cpus=1` | ubench | 248 | 234 |
| `ubench.cap_lookup threads=1 slots=distinct cpus=1` | kernel | 5520 | 6384 |
| `ubench.cap_lookup threads=1 slots=shared cpus=1` | all | 5768 | 6618 |
| `ubench.cap_lookup threads=1 slots=shared cpus=1` | ubench | 248 | 234 |
| `ubench.cap_lookup threads=1 slots=shared cpus=1` | kernel | 5520 | 6384 |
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
| `ubench.pipeline work=0 cpus=1` | all | 23615 | 28308 |
| `ubench.pipeline work=0 cpus=1` | ubench | 17279 | 20652 |
| `ubench.pipeline work=0 cpus=1` | kernel | 6336 | 7656 |
| `ubench.pipeline work=1024 cpus=1` | all | 810905 | 815594 |
| `ubench.pipeline work=1024 cpus=1` | ubench | 803967 | 807340 |
| `ubench.pipeline work=1024 cpus=1` | kernel | 6938 | 8254 |
| `ubench.pipeline work=8192 cpus=1` | all | 6318937 | 6323604 |
| `ubench.pipeline work=8192 cpus=1` | ubench | 6308991 | 6312364 |
| `ubench.pipeline work=8192 cpus=1` | kernel | 9946 | 11240 |
| `ubench.pipeline work=65536 cpus=1` | all | 50391256 | 50393330 |
| `ubench.pipeline work=65536 cpus=1` | ubench | 50349182 | 50352554 |
| `ubench.pipeline work=65536 cpus=1` | /services/drivers/iommu-riscv | 0 | 113 |
| `ubench.pipeline work=65536 cpus=1` | kernel | 42074 | 40663 |
| `ubench.console_write bytes=64 cpus=1` | all | 525726 | 2347570 |
| `ubench.console_write bytes=64 cpus=1` | ubench | 999 | 3129 |
| `ubench.console_write bytes=64 cpus=1` | /services/drivers/framebuffer | 521538 | 2340121 |
| `ubench.console_write bytes=64 cpus=1` | kernel | 3189 | 4320 |
| `ubench.console_write bytes=4096 cpus=1` | all | 33437334 | 149896006 |
| `ubench.console_write bytes=4096 cpus=1` | ubench | 24750 | 59500 |
| `ubench.console_write bytes=4096 cpus=1` | /services/drivers/framebuffer | 33361072 | 149708344 |
| `ubench.console_write bytes=4096 cpus=1` | /services/drivers/iommu-riscv | 0 | 226 |
| `ubench.console_write bytes=4096 cpus=1` | /services/drivers/iommu-vtd | 63 | 0 |
| `ubench.console_write bytes=4096 cpus=1` | kernel | 51449 | 127936 |
| `ubench.empty_window cpus=1` | all | 6 | 7 |
| `ubench.empty_window cpus=1` | ubench | 6 | 7 |
| `ubench.fault_rate procs=1 pages=16 cpus=1` | all | 390586 | 623286 |
| `ubench.fault_rate procs=1 pages=16 cpus=1` | ubench | 426 | 598 |
| `ubench.fault_rate procs=1 pages=16 cpus=1` | /tests/fixtures/programs/program-modes | 1342 | 1704 |
| `ubench.fault_rate procs=1 pages=16 cpus=1` | memmgr | 81372 | 93483 |
| `ubench.fault_rate procs=1 pages=16 cpus=1` | kernel | 307446 | 527501 |
| `ubench.tlb_reach mib=4 cpus=1` | all | 5128 | 12296 |
| `ubench.tlb_reach mib=4 cpus=1` | ubench | 5128 | 12296 |
| `ubench.tlb_reach mib=256 cpus=1` | all | 5128 | 12296 |
| `ubench.tlb_reach mib=256 cpus=1` | ubench | 5128 | 12296 |
| `fsbench.read size=16 path=inline cpus=1` | all | 6389 | 11816 |
| `fsbench.read size=16 path=inline cpus=1` | /tests/fixtures/programs/fsbench | 577 | 1547 |
| `fsbench.read size=16 path=inline cpus=1` | fatfs:/ | 2798 | 6493 |
| `fsbench.read size=16 path=inline cpus=1` | fatfs:/data | 202 | 220 |
| `fsbench.read size=16 path=inline cpus=1` | kernel | 2812 | 3556 |
| `fsbench.read size=16 path=frame cpus=1` | all | 45247 | 66406 |
| `fsbench.read size=16 path=frame cpus=1` | /tests/fixtures/programs/fsbench | 11393 | 27089 |
| `fsbench.read size=16 path=frame cpus=1` | fatfs:/ | 6372 | 8227 |
| `fsbench.read size=16 path=frame cpus=1` | fatfs:/data | 0 | 1 |
| `fsbench.read size=16 path=frame cpus=1` | kernel | 27482 | 31089 |
| `fsbench.read size=1024 path=inline cpus=1` | all | 32846 | 60107 |
| `fsbench.read size=1024 path=inline cpus=1` | /tests/fixtures/programs/fsbench | 2658 | 7271 |
| `fsbench.read size=1024 path=inline cpus=1` | fatfs:/ | 13414 | 34090 |
| `fsbench.read size=1024 path=inline cpus=1` | fatfs:/data | 3520 | 3950 |
| `fsbench.read size=1024 path=inline cpus=1` | kernel | 13254 | 14796 |
| `fsbench.read size=1024 path=frame cpus=1` | all | 45247 | 66406 |
| `fsbench.read size=1024 path=frame cpus=1` | /tests/fixtures/programs/fsbench | 11393 | 27089 |
| `fsbench.read size=1024 path=frame cpus=1` | fatfs:/ | 6372 | 8227 |
| `fsbench.read size=1024 path=frame cpus=1` | fatfs:/data | 0 | 1 |
| `fsbench.read size=1024 path=frame cpus=1` | kernel | 27482 | 31089 |
| `fsbench.read size=4096 path=inline cpus=1` | all | 131264 | 240287 |
| `fsbench.read size=4096 path=inline cpus=1` | /tests/fixtures/programs/fsbench | 10512 | 28943 |
| `fsbench.read size=4096 path=inline cpus=1` | fatfs:/ | 53656 | 136360 |
| `fsbench.read size=4096 path=inline cpus=1` | fatfs:/data | 14080 | 15800 |
| `fsbench.read size=4096 path=inline cpus=1` | kernel | 53016 | 59184 |
| `fsbench.read size=4096 path=frame cpus=1` | all | 45247 | 66406 |
| `fsbench.read size=4096 path=frame cpus=1` | /tests/fixtures/programs/fsbench | 11393 | 27089 |
| `fsbench.read size=4096 path=frame cpus=1` | fatfs:/ | 6372 | 8227 |
| `fsbench.read size=4096 path=frame cpus=1` | fatfs:/data | 0 | 1 |
| `fsbench.read size=4096 path=frame cpus=1` | kernel | 27482 | 31089 |
| `fsbench.read size=16384 path=inline cpus=1` | all | 535945 | 974232 |
| `fsbench.read size=16384 path=inline cpus=1` | /tests/fixtures/programs/fsbench | 41928 | 115631 |
| `fsbench.read size=16384 path=inline cpus=1` | fatfs:/ | 223360 | 556384 |
| `fsbench.read size=16384 path=inline cpus=1` | fatfs:/data | 58000 | 64880 |
| `fsbench.read size=16384 path=inline cpus=1` | kernel | 212657 | 237337 |
| `fsbench.read size=16384 path=frame cpus=1` | all | 181576 | 266209 |
| `fsbench.read size=16384 path=frame cpus=1` | /tests/fixtures/programs/fsbench | 45452 | 108215 |
| `fsbench.read size=16384 path=frame cpus=1` | fatfs:/ | 26196 | 33617 |
| `fsbench.read size=16384 path=frame cpus=1` | fatfs:/data | 0 | 21 |
| `fsbench.read size=16384 path=frame cpus=1` | kernel | 109928 | 124356 |
| `fsbench.read size=65536 path=inline cpus=1` | all | 2302673 | 4093688 |
| `fsbench.read size=65536 path=inline cpus=1` | /tests/fixtures/programs/fsbench | 167592 | 462383 |
| `fsbench.read size=65536 path=inline cpus=1` | fatfs:/ | 1032112 | 2400640 |
| `fsbench.read size=65536 path=inline cpus=1` | fatfs:/data | 253504 | 281360 |
| `fsbench.read size=65536 path=inline cpus=1` | kernel | 849465 | 949305 |
| `fsbench.read size=65536 path=frame cpus=1` | all | 727508 | 1066001 |
| `fsbench.read size=65536 path=frame cpus=1` | /tests/fixtures/programs/fsbench | 181688 | 432719 |
| `fsbench.read size=65536 path=frame cpus=1` | fatfs:/ | 105492 | 135257 |
| `fsbench.read size=65536 path=frame cpus=1` | fatfs:/data | 0 | 21 |
| `fsbench.read size=65536 path=frame cpus=1` | kernel | 440328 | 498004 |
| `fsbench.open depth=3 cpus=1` | all | 68687 | 96076 |
| `fsbench.open depth=3 cpus=1` | /tests/fixtures/programs/fsbench | 3354 | 7237 |
| `fsbench.open depth=3 cpus=1` | fatfs:/ | 24701 | 39257 |
| `fsbench.open depth=3 cpus=1` | fatfs:/data | 15 | 12 |
| `fsbench.open depth=3 cpus=1` | vfsd | 1283 | 3764 |
| `fsbench.open depth=3 cpus=1` | kernel | 39334 | 45806 |

#### `ubench.ipc_rt words=0 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | ubench | | 1448 |
| `memset` | ubench | 93 | 667 |
| `memcpy` | ubench | 347 | 10 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 294 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 189 | |
| `kernel::syscall::dispatch` | kernel | 57 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 74 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 73 | 85 |
| `kernel::syscall::pin_checked` | kernel | 56 | 74 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 63 | 69 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 68 |
| `ipc::ipc_call_timeout` | ubench | 48 | 59 |
| `ubench::ipc_rt::serve` | ubench | 57 | 52 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 55 | 40 |
| `ipc::ipc_recv_timeout` | ubench | 36 | 50 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 47 | 36 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 30 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 29 | 44 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 33 | 43 |
| `kernel::syscall::dispatch_in_range` | kernel | 30 | 40 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 18 | 37 |
| `kernel::sched::commit_blocked` | kernel | 31 | 37 |
| `kernel::arch::current::fpu::save_v_to` | kernel | | 36 |
| `kernel::arch::current::fpu::restore_v_from` | kernel | | 34 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | 34 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 34 | 33 |
| `kernel::syscall::ipc::deliver_message` | kernel | 32 | 34 |
| `kernel::ipc::recv_park::hint_of` | kernel | 33 | 30 |
| `kernel::syscall::ipc::wake_replied` | kernel | 33 | 33 |
| `memcpy` | kernel | 32 | 4 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 30 | 24 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 18 | 30 |
| `kernel::sched::schedule_passing` | kernel | 8 | 30 |
| `kernel::sched::schedule` | kernel | 8 | 29 |
| `<kernel::ipc::message::Message>::caps` | kernel | 28 | 26 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 28 | 23 |
| `kernel::ipc::endpoint::bind_server` | kernel | 21 | 27 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 24 | 26 |
| 217 functions below 25 each |  | 1209 | 1244 |

#### `ubench.ipc_rt words=6 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | ubench | | 1592 |
| `memset` | ubench | 93 | 667 |
| `memcpy` | ubench | 397 | 14 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 294 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 189 | |
| `compiler_builtins::mem::memcpy` | kernel | | 162 |
| `kernel::syscall::dispatch` | kernel | 57 | 96 |
| `ipc::ipc_call_timeout` | ubench | 75 | 94 |
| `kernel::arch::current::context::switch` | kernel | 92 | 74 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 73 | 85 |
| `memcpy` | kernel | 82 | 8 |
| `ipc::ipc_recv_timeout` | ubench | 53 | 77 |
| `kernel::syscall::pin_checked` | kernel | 56 | 74 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 63 | 69 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 68 |
| `ubench::ipc_rt::serve` | ubench | 58 | 53 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 57 | 40 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 47 | 36 |
| `<kernel::arch::current::trap_frame::TrapFrame>::set_msg_regs` | kernel | 46 | 46 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 30 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 29 | 44 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 33 | 43 |
| `kernel::syscall::dispatch_in_range` | kernel | 30 | 40 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 18 | 37 |
| `kernel::sched::commit_blocked` | kernel | 31 | 37 |
| `kernel::arch::current::fpu::save_v_to` | kernel | | 36 |
| `kernel::arch::current::fpu::restore_v_from` | kernel | | 34 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | 34 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 34 | 33 |
| `kernel::syscall::ipc::deliver_message` | kernel | 32 | 34 |
| `kernel::ipc::recv_park::hint_of` | kernel | 33 | 30 |
| `kernel::syscall::ipc::wake_replied` | kernel | 33 | 33 |
| `ipc::ipc_reply` | ubench | 32 | 31 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 30 | 24 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 18 | 30 |
| `kernel::sched::schedule_passing` | kernel | 8 | 30 |
| `kernel::sched::schedule` | kernel | 8 | 29 |
| `<kernel::ipc::message::Message>::caps` | kernel | 28 | 26 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 28 | 23 |
| `kernel::ipc::endpoint::bind_server` | kernel | 21 | 27 |
| 221 functions below 27 each |  | 1256 | 1276 |

#### `ubench.ipc_rt words=7 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | ubench | | 1495 |
| `memset` | ubench | 93 | 667 |
| `memcpy` | ubench | 354 | 10 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 294 |
| `__copy_user_fault_start` | kernel | 228 | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 189 | |
| `__copy_user_words` | kernel | | 180 |
| `ipc::ipc_call_timeout` | ubench | 141 | 137 |
| `kernel::syscall::dispatch` | kernel | 57 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 74 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 73 | 85 |
| `ipc::ipc_recv_timeout` | ubench | 77 | 82 |
| `kernel::syscall::pin_checked` | kernel | 56 | 74 |
| `ipc::ipc_reply` | ubench | 74 | 73 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 63 | 69 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 68 |
| `compiler_builtins::mem::memcpy` | kernel | | 65 |
| `ubench::ipc_rt::serve` | ubench | 58 | 53 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 57 | 40 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 47 | 36 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 30 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 29 | 44 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 33 | 43 |
| `kernel::syscall::dispatch_in_range` | kernel | 30 | 42 |
| `memcpy` | kernel | 39 | 4 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 18 | 37 |
| `kernel::sched::commit_blocked` | kernel | 31 | 37 |
| `kernel::arch::current::fpu::save_v_to` | kernel | | 36 |
| `kernel::arch::current::fpu::restore_v_from` | kernel | | 34 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | 34 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 34 | 33 |
| `kernel::syscall::ipc::deliver_message` | kernel | 32 | 34 |
| `kernel::ipc::recv_park::hint_of` | kernel | 33 | 30 |
| `kernel::syscall::ipc::wake_replied` | kernel | 33 | 33 |
| `__copy_user` | kernel | 12 | 32 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 30 | 24 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 18 | 30 |
| `kernel::sched::schedule_passing` | kernel | 8 | 30 |
| `kernel::sched::schedule` | kernel | 8 | 29 |
| `<kernel::ipc::message::Message>::caps` | kernel | 28 | 26 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 28 | 23 |
| `kernel::ipc::endpoint::bind_server` | kernel | 21 | 27 |
| 225 functions below 27 each |  | 1269 | 1282 |

#### `ubench.ipc_rt words=64 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `__copy_user_fault_start` | kernel | 2052 | |
| `compiler_builtins::mem::memcpy` | ubench | | 1780 |
| `ipc::ipc_call_timeout` | ubench | 661 | 764 |
| `memset` | ubench | 93 | 667 |
| `__copy_user_block_start` | kernel | | 640 |
| `ipc::ipc_reply` | ubench | 416 | 415 |
| `memcpy` | ubench | 411 | 10 |
| `ipc::ipc_recv_timeout` | ubench | 255 | 367 |
| `compiler_builtins::mem::memcpy` | kernel | | 350 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 294 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 189 | |
| `kernel::syscall::dispatch` | kernel | 57 | 96 |
| `memcpy` | kernel | 96 | 4 |
| `kernel::arch::current::context::switch` | kernel | 92 | 74 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 73 | 85 |
| `kernel::syscall::pin_checked` | kernel | 56 | 74 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 63 | 69 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 68 |
| `ubench::ipc_rt::serve` | ubench | 58 | 53 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 57 | 41 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 47 | 36 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 30 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 29 | 44 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 33 | 43 |
| `kernel::syscall::dispatch_in_range` | kernel | 30 | 42 |
| 243 functions below 39 each |  | 1603 | 1820 |

#### `ubench.fault_fill path=fault pages=1 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::read` | memmgr | 1582 | 1689 |
| `memset` | kernel | 533 | 1628 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 783 |
| `memmgr_free_pool::chunk::child::<memmgr::MappedSlots>` | memmgr | 632 | 648 |
| `compiler_builtins::mem::memcpy` | memmgr | | 539 |
| `memmgr_free_pool::chunk::missing_slots::<memmgr::MappedSlots>` | memmgr | 487 | 398 |
| `memmgr_free_pool::chunk::leaf::<memmgr::MappedSlots>` | memmgr | 456 | 292 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 441 | |
| `compiler_builtins::mem::memcpy` | kernel | | 401 |
| `kernel::syscall::pin_checked` | kernel | 280 | 370 |
| `memmgr_free_pool::chunk::set_entry_counted::<memmgr_free_pool::arena::Arena<memmgr::MappedSlots>>` | memmgr | 319 | 306 |
| `<memmgr_free_pool::arena::Arena<memmgr::MappedSlots>>::get` | memmgr | 306 | 193 |
| `kernel::syscall::dispatch` | kernel | 163 | 254 |
| `<memmgr_free_pool::arena::ArenaLayout>::slot_va` | memmgr | 230 | 250 |
| `memset` | memmgr | 106 | 236 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 192 | 232 |
| `<memmgr_free_pool::ledger::Ledger<memmgr::MappedSlots, memmgr::MappedWords>>::back_chunk_as` | memmgr | 189 | 227 |
| `memmgr_free_pool::chunk::table_height` | memmgr | 190 | 224 |
| `memmgr_free_pool::chunk::entry::<memmgr::MappedSlots>` | memmgr | 109 | 208 |
| `<memmgr_free_pool::chunk::EntryReader<memmgr::MappedSlots>>::directory` | memmgr | 192 | 174 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::replace` | memmgr | 177 | 177 |
| `kernel::syscall::dispatch_cold` | kernel | 171 | 169 |
| `memmgr::back_fault_span` | memmgr | 143 | 168 |
| `<memmgr_free_pool::chunk::EntryReader<memmgr::MappedSlots>>::leaf` | memmgr | 126 | 154 |
| `kernel::syscall::cap::sys_cap_info` | kernel | 143 | 142 |
| `kernel::syscall::mem::sys_mem_map` | kernel | 119 | 140 |
| `kernel::arch::current::speculation::index_mask` | kernel | 114 | 123 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 120 | 80 |
| `<kernel::syscall::Snapshot>::read` | kernel | 110 | 120 |
| `memmgr_free_pool::window::span_within::<<memmgr_free_pool::ledger::Ledger<memmgr::MappedSlots, memmgr::MappedWords>>::demand_window_probed::{closure#0}>` | memmgr | 118 | 120 |
| `kernel::syscall::mem::sys_memory_split` | kernel | 94 | 119 |
| `memmgr::handle_fault` | memmgr | 95 | 109 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 100 | 90 |
| `<memmgr_free_pool::ledger::Ledger<memmgr::MappedSlots, memmgr::MappedWords>>::demand_window_probed` | memmgr | 68 | 100 |
| 665 functions below 98 each |  | 7844 | 8782 |

#### `ubench.fault_fill path=fault pages=16 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | kernel | 8266 | 24716 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 640 | 784 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::read` | memmgr | 736 | 773 |
| `boot_protocol::x86_paging::level_shift` | kernel | 545 | |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 490 | |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 482 | 384 |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 224 | 480 |
| `<kernel::mm::address_space::LeafPiece>::map_page` | kernel | 416 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 391 |
| `boot_protocol::x86_paging::table_index` | kernel | 354 | |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 128 | 336 |
| `<memmgr_free_pool::chunk::EntryReader<memmgr::MappedSlots>>::leaf` | memmgr | 248 | 308 |
| `<memmgr_free_pool::arena::ArenaLayout>::slot_va` | memmgr | 253 | 275 |
| `kernel::arch::current::paging::names_table` | kernel | 268 | |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 191 | 261 |
| `kernel::arch::current::paging::user_walk_or_alloc_pooled` | kernel | 240 | |
| `memset` | memmgr | 106 | 236 |
| `kernel::mm::frame_map::lowered` | kernel | 224 | 128 |
| `kernel::mm::frame_map::raised` | kernel | 224 | 144 |
| `kernel::syscall::pin_checked` | kernel | 168 | 222 |
| `kernel::syscall::mem::map_range` | kernel | 202 | 43 |
| `<memmgr_free_pool::chunk::EntryReader<memmgr::MappedSlots>>::directory` | memmgr | 192 | 174 |
| 552 functions below 191 each |  | 9353 | 8727 |

#### `ubench.fault_fill path=fault pages=32 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | kernel | 16532 | 49432 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 1280 | 1568 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::read` | memmgr | 1052 | 1106 |
| `boot_protocol::x86_paging::level_shift` | kernel | 1081 | |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 964 | 768 |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 448 | 960 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 954 | |
| `<kernel::mm::address_space::LeafPiece>::map_page` | kernel | 832 | |
| `boot_protocol::x86_paging::table_index` | kernel | 699 | |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 256 | 672 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 587 |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 382 | 522 |
| `kernel::arch::current::paging::names_table` | kernel | 521 | |
| `kernel::arch::current::paging::user_walk_or_alloc_pooled` | kernel | 480 | |
| `<memmgr_free_pool::chunk::EntryReader<memmgr::MappedSlots>>::leaf` | memmgr | 370 | 462 |
| `kernel::mm::frame_map::lowered` | kernel | 448 | 256 |
| `kernel::mm::frame_map::raised` | kernel | 448 | 288 |
| `kernel::syscall::pin_checked` | kernel | 308 | 407 |
| `kernel::syscall::mem::map_range` | kernel | 404 | 86 |
| `<kernel::syscall::mem::FramePins as core::ops::drop::Drop>::drop` | kernel | 360 | 364 |
| 564 functions below 353 each |  | 15119 | 13269 |

#### `ubench.fault_fill path=grant pages=16 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | kernel | 8213 | 24598 |
| `compiler_builtins::mem::memcpy` | memmgr | | 2322 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::read` | memmgr | 979 | 959 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 882 |
| `memset` | memmgr | 348 | 880 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 640 | 784 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 456 | 664 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 567 | |
| `boot_protocol::x86_paging::level_shift` | kernel | 528 | |
| `memcpy` | memmgr | 495 | 24 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 482 | 384 |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 224 | 480 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 464 | |
| `<kernel::mm::address_space::LeafPiece>::map_page` | kernel | 416 | |
| `kernel::syscall::pin_checked` | kernel | 308 | 407 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::replace` | memmgr | 356 | 356 |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 128 | 336 |
| `boot_protocol::x86_paging::table_index` | kernel | 336 | |
| `compiler_builtins::mem::memcpy` | kernel | | 325 |
| `kernel::syscall::dispatch` | kernel | 201 | 318 |
| `<memmgr_free_pool::arena::ArenaLayout>::slot_va` | memmgr | 276 | 300 |
| `memmgr_free_pool::aa::insert::<memmgr_free_pool::arena::GrantLink, memmgr::MappedSlots>` | memmgr | 228 | 279 |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 191 | 261 |
| `kernel::arch::current::paging::names_table` | kernel | 240 | |
| `kernel::arch::current::paging::user_walk_or_alloc_pooled` | kernel | 240 | |
| 633 functions below 233 each |  | 12825 | 12224 |

#### `ubench.fault_scaling threads=1 pages=16 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | kernel | 8266 | 24716 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 640 | 784 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::read` | memmgr | 736 | 773 |
| `boot_protocol::x86_paging::level_shift` | kernel | 545 | |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 490 | |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 482 | 384 |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 224 | 480 |
| `<kernel::mm::address_space::LeafPiece>::map_page` | kernel | 416 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 391 |
| `boot_protocol::x86_paging::table_index` | kernel | 354 | |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 128 | 336 |
| `<memmgr_free_pool::chunk::EntryReader<memmgr::MappedSlots>>::leaf` | memmgr | 248 | 308 |
| `<memmgr_free_pool::arena::ArenaLayout>::slot_va` | memmgr | 253 | 275 |
| `kernel::arch::current::paging::names_table` | kernel | 268 | |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 191 | 261 |
| `kernel::arch::current::paging::user_walk_or_alloc_pooled` | kernel | 240 | |
| `memset` | memmgr | 106 | 236 |
| `kernel::mm::frame_map::lowered` | kernel | 224 | 128 |
| `kernel::mm::frame_map::raised` | kernel | 224 | 144 |
| `kernel::syscall::pin_checked` | kernel | 168 | 222 |
| `kernel::syscall::mem::map_range` | kernel | 202 | 43 |
| `<memmgr_free_pool::chunk::EntryReader<memmgr::MappedSlots>>::directory` | memmgr | 192 | 174 |
| 554 functions below 191 each |  | 9362 | 8735 |

#### `ubench.cow_fault threads=1 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memmove` | kernel | | 2585 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::read` | memmgr | 1306 | 1367 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 881 |
| `compiler_builtins::mem::memcpy` | memmgr | | 539 |
| `memmove` | kernel | 535 | 2 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 504 | |
| `kernel::syscall::pin_checked` | kernel | 364 | 481 |
| `compiler_builtins::mem::memcpy` | kernel | | 401 |
| `kernel::syscall::dispatch` | kernel | 187 | 291 |
| `<memmgr_free_pool::arena::ArenaLayout>::slot_va` | memmgr | 253 | 275 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 228 | 271 |
| `<memmgr_free_pool::arena::Arena<memmgr::MappedSlots>>::get` | memmgr | 236 | 146 |
| `memset` | memmgr | 106 | 236 |
| `<memmgr_free_pool::ledger::Ledger<memmgr::MappedSlots, memmgr::MappedWords>>::back_chunk_as` | memmgr | 195 | 233 |
| `memmgr_free_pool::chunk::entry::<memmgr::MappedSlots>` | memmgr | 136 | 224 |
| `memmgr_free_pool::chunk::missing_slots::<memmgr::MappedSlots>` | memmgr | 214 | 207 |
| `kernel::syscall::dispatch_cold` | kernel | 203 | 198 |
| `memmgr_free_pool::chunk::child::<memmgr::MappedSlots>` | memmgr | 188 | 192 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::replace` | memmgr | 172 | 172 |
| `memmgr::back_fault_span` | memmgr | 143 | 168 |
| `memmgr_free_pool::chunk::set_entry_counted::<memmgr_free_pool::arena::Arena<memmgr::MappedSlots>>` | memmgr | 144 | 162 |
| `kernel::syscall::mem::resolve_pages` | kernel | 134 | 160 |
| `memmgr_free_pool::chunk::leaf::<memmgr::MappedSlots>` | memmgr | 160 | 84 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 156 | 104 |
| `<kernel::syscall::Snapshot>::read` | kernel | 143 | 156 |
| `kernel::arch::current::speculation::index_mask` | kernel | 136 | 145 |
| `kernel::syscall::cap::sys_cap_info` | kernel | 143 | 142 |
| `kernel::syscall::mem::sys_mem_map` | kernel | 119 | 140 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 130 | 117 |
| `<memmgr_free_pool::ledger::Ledger<memmgr::MappedSlots, memmgr::MappedWords>>::ensure_slots::<memmgr::arena_grow>` | memmgr | 82 | 128 |
| `kernel::syscall::mem::sys_memory_split` | kernel | 94 | 119 |
| `kernel::syscall::mem::pin_span` | kernel | 112 | 116 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 57 | 114 |
| `kernel::syscall::dispatch_in_range` | kernel | 107 | 101 |
| `memmgr::handle_fault` | memmgr | 88 | 100 |
| `kernel::syscall::mem::sys_memory_copy` | kernel | 63 | 98 |
| 658 functions below 98 each |  | 7722 | 8825 |

#### `ubench.cap_lookup threads=1 slots=distinct cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 1568 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 1008 | |
| `kernel::syscall::cap::sys_cap_info` | kernel | 704 | 640 |
| `kernel::syscall::dispatch` | kernel | 384 | 592 |
| `kernel::syscall::pin_checked` | kernel | 448 | 592 |
| `kernel::syscall::dispatch_cold` | kernel | 464 | 432 |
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
| `<kernel::cap::slot::Rights>::contains` | kernel | 48 | 80 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 32 | 80 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 80 | 80 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 64 | 80 |
| `<kernel::arch::current::trap_frame::TrapFrame>::step_past_syscall` | kernel | | 64 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 48 | 64 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 64 | 48 |
| `<kernel::cap::slot_header::HeaderWord>::generation` | kernel | 48 | 32 |
| `<kernel::cap::slot_header::HeaderWord>::rights` | kernel | 48 | 16 |
| `<kernel::cap::slot_header::SlotHeader>::load` | kernel | 16 | 48 |
| `kernel::arch::nospec::mask_index` | kernel | 32 | 48 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | 48 |
| `kernel::syscall::leave_syscall` | kernel | 48 | 48 |
| 17 functions below 33 each |  | 279 | 282 |

#### `ubench.cap_lookup threads=1 slots=shared cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 1568 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 1008 | |
| `kernel::syscall::cap::sys_cap_info` | kernel | 704 | 640 |
| `kernel::syscall::dispatch` | kernel | 384 | 592 |
| `kernel::syscall::pin_checked` | kernel | 448 | 592 |
| `kernel::syscall::dispatch_cold` | kernel | 464 | 432 |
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
| `<kernel::cap::slot::Rights>::contains` | kernel | 48 | 80 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 32 | 80 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 80 | 80 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 64 | 80 |
| `<kernel::arch::current::trap_frame::TrapFrame>::step_past_syscall` | kernel | | 64 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 48 | 64 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 64 | 48 |
| `<kernel::cap::slot_header::HeaderWord>::generation` | kernel | 48 | 32 |
| `<kernel::cap::slot_header::HeaderWord>::rights` | kernel | 48 | 16 |
| `<kernel::cap::slot_header::SlotHeader>::load` | kernel | 16 | 48 |
| `kernel::arch::nospec::mask_index` | kernel | 32 | 48 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | 48 |
| `kernel::syscall::leave_syscall` | kernel | 48 | 48 |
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
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 980 |
| `ubench::pipeline::send_windows` | ubench | 839 | 776 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 630 | |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 365 | 425 |
| `kernel::syscall::pin_checked` | kernel | 280 | 370 |
| `kernel::syscall::dispatch` | kernel | 190 | 320 |
| `ubench::pipeline::item` | ubench | 256 | 320 |
| `ubench::pipeline::spin` | ubench | 258 | 129 |
| `kernel::arch::current::context::switch` | kernel | 230 | 185 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 95 | 185 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 170 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 150 | 120 |
| `kernel::sched::schedule` | kernel | 40 | 145 |
| 177 functions below 141 each |  | 4599 | 4993 |

#### `ubench.pipeline work=1024 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `ubench::pipeline::spin` | ubench | 786946 | 786753 |
| `compiler_builtins::mem::memcpy` | ubench | | 8960 |
| `ubench::pipeline::send` | ubench | 5657 | 5844 |
| `memcpy` | ubench | 5120 | 512 |
| 256 functions below 4077 each |  | 13182 | 13525 |

#### `ubench.pipeline work=8192 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `ubench::pipeline::spin` | ubench | 6291970 | 6291777 |
| 259 functions below 31618 each |  | 26967 | 31827 |

#### `ubench.pipeline work=65536 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `ubench::pipeline::spin` | ubench | 50332162 | 50331969 |
| 361 functions below 251966 each |  | 59094 | 61361 |

#### `ubench.console_write bytes=64 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memmove` | /services/drivers/framebuffer | | 2240025 |
| `memmove` | /services/drivers/framebuffer | 448023 | 2 |
| `<framebuffer::render::FramebufferWriter>::draw_glyph_bitmap` | /services/drivers/framebuffer | 54054 | 54987 |
| `memset` | /services/drivers/framebuffer | 12821 | 38636 |
| 385 functions below 11737 each |  | 10828 | 13920 |

#### `ubench.console_write bytes=4096 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memmove` | /services/drivers/framebuffer | | 143361600 |
| `memmove` | /services/drivers/framebuffer | 28673472 | 128 |
| `<framebuffer::render::FramebufferWriter>::draw_glyph_bitmap` | /services/drivers/framebuffer | 3459456 | 3518344 |
| `memset` | /services/drivers/framebuffer | 820544 | 2460720 |
| 460 functions below 749480 each |  | 483862 | 555214 |

#### `ubench.empty_window cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<bench::counters::Counters>::read` | ubench | | 6 |
| `bench::arch::current::cycles` | ubench | 6 | 1 |

#### `ubench.fault_rate procs=1 pages=16 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | kernel | 131941 | 393568 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::read` | memmgr | 13781 | 14411 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 10240 | 12544 |
| `boot_protocol::x86_paging::level_shift` | kernel | 8592 | |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 7832 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 7725 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 7712 | 6144 |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 3584 | 7680 |
| `<kernel::mm::address_space::LeafPiece>::map_page` | kernel | 6656 | |
| `boot_protocol::x86_paging::table_index` | kernel | 5520 | |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 2048 | 5376 |
| `<memmgr_free_pool::arena::ArenaLayout>::slot_va` | memmgr | 4784 | 5200 |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 3056 | 4176 |
| `<memmgr_free_pool::chunk::EntryReader<memmgr::MappedSlots>>::leaf` | memmgr | 3318 | 4082 |
| `kernel::arch::current::paging::names_table` | kernel | 4070 | |
| `kernel::syscall::pin_checked` | kernel | 2968 | 3922 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 3906 | |
| `kernel::arch::current::paging::user_walk_or_alloc_pooled` | kernel | 3841 | |
| `memset` | memmgr | 1696 | 3776 |
| `kernel::mm::frame_map::lowered` | kernel | 3584 | 2048 |
| `kernel::mm::frame_map::raised` | kernel | 3584 | 2304 |
| `compiler_builtins::mem::memcpy` | memmgr | | 3520 |
| `kernel::syscall::mem::map_range` | kernel | 3232 | 688 |
| 726 functions below 3116 each |  | 154641 | 146122 |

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
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 392 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 252 | |
| `memcpy` | /tests/fixtures/programs/fsbench | 199 | 8 |
| `std::os::seraph::deadline_call` | /tests/fixtures/programs/fsbench | 131 | 157 |
| `<fatfs::cache::PageCache>::lookup_cached` | fatfs:/ | 147 | 154 |
| `fatfs::handle_read` | fatfs:/data | 89 | 129 |
| `fatfs::service_loop` | fatfs:/ | 127 | 128 |
| `kernel::syscall::dispatch` | kernel | 76 | 128 |
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 96 | 124 |
| `compiler_builtins::mem::memcpy` | kernel | | 107 |
| `kernel::arch::current::context::switch` | kernel | 92 | 74 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 75 | 89 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 6 | 88 |
| `<fatfs::session::PageWindow>::va` | fatfs:/ | 85 | 76 |
| `<fatfs_parse::paged::PagedWords>::place::<fatfs::charge::ChargedPages>` | fatfs:/ | 77 | 69 |
| `kernel::syscall::pin_checked` | kernel | 56 | 74 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 65 | 71 |
| `memcpy` | kernel | 71 | 8 |
| `<fatfs::session::PageWindow as fatfs_parse::session_pool::PageStore>::page` | fatfs:/ | 69 | 70 |
| `<fatfs_parse::paged::PagedWords>::record::<fatfs::charge::ChargedPages>` | fatfs:/ | 21 | 69 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 68 |
| `ipc::serve::next_request` | fatfs:/ | 51 | 66 |
| 341 functions below 59 each |  | 2930 | 3258 |

#### `fsbench.read size=16 path=frame cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 10410 | 24747 |
| `crypto::keccak::keccak_f1600` | kernel | 12628 | 12530 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 1862 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 1858 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 1197 | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 780 | 1098 |
| `memset` | /tests/fixtures/programs/fsbench | 175 | 871 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 769 |
| `<fatfs::session::PageWindow>::va` | fatfs:/ | 681 | 581 |
| `kernel::syscall::dispatch` | kernel | 416 | 663 |
| `memset` | fatfs:/ | | 633 |
| `kernel::syscall::pin_checked` | kernel | 364 | 481 |
| `<fatfs::session::PageWindow as fatfs_parse::session_pool::PageStore>::page` | fatfs:/ | 454 | 452 |
| `memcpy` | fatfs:/ | 452 | 16 |
| `compiler_builtins::mem::memcpy` | kernel | | 396 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 195 | 390 |
| `<fatfs_parse::paged::PagedWords>::place::<fatfs::charge::ChargedPages>` | fatfs:/ | 377 | 299 |
| `<fatfs_parse::session_pool::SessionPool<fatfs::session::PageWindow, fatfs::charge::ChargedPages>>::find` | fatfs:/ | 352 | 352 |
| `<fatfs::session::PageWindow>::is_mapped::{closure#0}` | fatfs:/ | 337 | 308 |
| 610 functions below 332 each |  | 16429 | 18100 |

#### `fsbench.read size=1024 path=inline cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 14470 |
| `memset` | fatfs:/ | 4616 | 14212 |
| `memcpy` | fatfs:/ | 3972 | 316 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 3696 |
| `fatfs::handle_read` | fatfs:/data | 2276 | 2796 |
| `__copy_user_fault_start` | kernel | 2052 | |
| `memset` | /tests/fixtures/programs/fsbench | 348 | 1736 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 1568 |
| `std::os::seraph::deadline_call` | /tests/fixtures/programs/fsbench | 874 | 1192 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 1008 | |
| `memcpy` | /tests/fixtures/programs/fsbench | 916 | 32 |
| `ipc::reply_recv_delivery` | fatfs:/data | 792 | 784 |
| `__copy_user_block_start` | kernel | | 640 |
| `<fatfs::cache::PageCache>::lookup_cached` | fatfs:/ | 588 | 616 |
| `fatfs::service_loop` | fatfs:/ | 508 | 512 |
| `kernel::syscall::dispatch` | kernel | 304 | 512 |
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 384 | 496 |
| `kernel::arch::current::context::switch` | kernel | 368 | 296 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 300 | 356 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 24 | 352 |
| `compiler_builtins::mem::memcpy` | kernel | | 346 |
| `<fatfs::session::PageWindow>::va` | fatfs:/ | 340 | 304 |
| `<fatfs_parse::paged::PagedWords>::place::<fatfs::charge::ChargedPages>` | fatfs:/ | 308 | 276 |
| 356 functions below 300 each |  | 12868 | 14599 |

#### `fsbench.read size=1024 path=frame cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 10410 | 24747 |
| `crypto::keccak::keccak_f1600` | kernel | 12628 | 12530 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 1862 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 1858 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 1197 | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 780 | 1098 |
| `memset` | /tests/fixtures/programs/fsbench | 175 | 871 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 769 |
| `<fatfs::session::PageWindow>::va` | fatfs:/ | 681 | 581 |
| `kernel::syscall::dispatch` | kernel | 416 | 663 |
| `memset` | fatfs:/ | | 633 |
| `kernel::syscall::pin_checked` | kernel | 364 | 481 |
| `<fatfs::session::PageWindow as fatfs_parse::session_pool::PageStore>::page` | fatfs:/ | 454 | 452 |
| `memcpy` | fatfs:/ | 452 | 16 |
| `compiler_builtins::mem::memcpy` | kernel | | 396 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 195 | 390 |
| `<fatfs_parse::paged::PagedWords>::place::<fatfs::charge::ChargedPages>` | fatfs:/ | 377 | 299 |
| `<fatfs_parse::session_pool::SessionPool<fatfs::session::PageWindow, fatfs::charge::ChargedPages>>::find` | fatfs:/ | 352 | 352 |
| `<fatfs::session::PageWindow>::is_mapped::{closure#0}` | fatfs:/ | 337 | 308 |
| 610 functions below 332 each |  | 16429 | 18100 |

#### `fsbench.read size=4096 path=inline cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 57880 |
| `memset` | fatfs:/ | 18464 | 56848 |
| `memcpy` | fatfs:/ | 15888 | 1264 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 14784 |
| `fatfs::handle_read` | fatfs:/data | 9104 | 11184 |
| `__copy_user_fault_start` | kernel | 8208 | |
| `memset` | /tests/fixtures/programs/fsbench | 1392 | 6944 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 6272 |
| `std::os::seraph::deadline_call` | /tests/fixtures/programs/fsbench | 3496 | 4768 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 4032 | |
| `memcpy` | /tests/fixtures/programs/fsbench | 3664 | 128 |
| `ipc::reply_recv_delivery` | fatfs:/data | 3168 | 3136 |
| `__copy_user_block_start` | kernel | | 2560 |
| `<fatfs::cache::PageCache>::lookup_cached` | fatfs:/ | 2352 | 2464 |
| `fatfs::service_loop` | fatfs:/ | 2032 | 2048 |
| `kernel::syscall::dispatch` | kernel | 1216 | 2048 |
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 1536 | 1984 |
| `kernel::arch::current::context::switch` | kernel | 1472 | 1184 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 1200 | 1424 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 96 | 1408 |
| `compiler_builtins::mem::memcpy` | kernel | | 1384 |
| `<fatfs::session::PageWindow>::va` | fatfs:/ | 1360 | 1216 |
| `<fatfs_parse::paged::PagedWords>::place::<fatfs::charge::ChargedPages>` | fatfs:/ | 1232 | 1104 |
| 356 functions below 1201 each |  | 51352 | 58255 |

#### `fsbench.read size=4096 path=frame cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 10410 | 24747 |
| `crypto::keccak::keccak_f1600` | kernel | 12628 | 12530 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 1862 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 1858 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 1197 | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 780 | 1098 |
| `memset` | /tests/fixtures/programs/fsbench | 175 | 871 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 769 |
| `<fatfs::session::PageWindow>::va` | fatfs:/ | 681 | 581 |
| `kernel::syscall::dispatch` | kernel | 416 | 663 |
| `memset` | fatfs:/ | | 633 |
| `kernel::syscall::pin_checked` | kernel | 364 | 481 |
| `<fatfs::session::PageWindow as fatfs_parse::session_pool::PageStore>::page` | fatfs:/ | 454 | 452 |
| `memcpy` | fatfs:/ | 452 | 16 |
| `compiler_builtins::mem::memcpy` | kernel | | 396 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 195 | 390 |
| `<fatfs_parse::paged::PagedWords>::place::<fatfs::charge::ChargedPages>` | fatfs:/ | 377 | 299 |
| `<fatfs_parse::session_pool::SessionPool<fatfs::session::PageWindow, fatfs::charge::ChargedPages>>::find` | fatfs:/ | 352 | 352 |
| `<fatfs::session::PageWindow>::is_mapped::{closure#0}` | fatfs:/ | 337 | 308 |
| 610 functions below 332 each |  | 16429 | 18100 |

#### `fsbench.read size=16384 path=inline cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 231520 |
| `memset` | fatfs:/ | 73856 | 227392 |
| `memcpy` | fatfs:/ | 63552 | 5056 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 59136 |
| `fatfs::handle_read` | fatfs:/data | 36416 | 44736 |
| `__copy_user_fault_start` | kernel | 32832 | |
| `memset` | /tests/fixtures/programs/fsbench | 5568 | 27776 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 25185 |
| `std::os::seraph::deadline_call` | /tests/fixtures/programs/fsbench | 13984 | 19072 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 16128 | |
| `memcpy` | /tests/fixtures/programs/fsbench | 14656 | 512 |
| `ipc::reply_recv_delivery` | fatfs:/data | 12672 | 12544 |
| `__copy_user_block_start` | kernel | | 10240 |
| `<fatfs::cache::PageCache>::lookup_cached` | fatfs:/ | 9408 | 9856 |
| `fatfs::service_loop` | fatfs:/ | 8128 | 8192 |
| `kernel::syscall::dispatch` | kernel | 4864 | 8192 |
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 6144 | 7936 |
| `kernel::arch::current::context::switch` | kernel | 5888 | 4736 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 4800 | 5696 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 384 | 5632 |
| `compiler_builtins::mem::memcpy` | kernel | | 5536 |
| `<fatfs::session::PageWindow>::va` | fatfs:/ | 5440 | 4864 |
| `<fatfs_parse::paged::PagedWords>::place::<fatfs::charge::ChargedPages>` | fatfs:/ | 4928 | 4416 |
| 425 functions below 4871 each |  | 216297 | 246007 |

#### `fsbench.read size=16384 path=frame cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 41640 | 98988 |
| `crypto::keccak::keccak_f1600` | kernel | 50512 | 50120 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 7448 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 7432 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 4788 | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 3120 | 4392 |
| `memset` | /tests/fixtures/programs/fsbench | 700 | 3484 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 3076 |
| `<fatfs::session::PageWindow>::va` | fatfs:/ | 2724 | 2324 |
| `kernel::syscall::dispatch` | kernel | 1664 | 2652 |
| `memset` | fatfs:/ | | 2532 |
| `kernel::syscall::pin_checked` | kernel | 1456 | 1924 |
| `<fatfs::session::PageWindow as fatfs_parse::session_pool::PageStore>::page` | fatfs:/ | 1816 | 1808 |
| `memcpy` | fatfs:/ | 1808 | 64 |
| `compiler_builtins::mem::memcpy` | kernel | | 1584 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 780 | 1560 |
| `<fatfs_parse::paged::PagedWords>::place::<fatfs::charge::ChargedPages>` | fatfs:/ | 1508 | 1196 |
| `<fatfs_parse::session_pool::SessionPool<fatfs::session::PageWindow, fatfs::charge::ChargedPages>>::find` | fatfs:/ | 1408 | 1408 |
| `<fatfs::session::PageWindow>::is_mapped::{closure#0}` | fatfs:/ | 1348 | 1232 |
| 618 functions below 1331 each |  | 66304 | 72985 |

#### `fsbench.read size=65536 path=inline cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 926080 |
| `memset` | fatfs:/ | 295424 | 909568 |
| `memcpy` | fatfs:/ | 254208 | 20224 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 236544 |
| `fatfs::handle_read` | fatfs:/data | 145664 | 178944 |
| `__copy_user_fault_start` | kernel | 131328 | |
| `memset` | /tests/fixtures/programs/fsbench | 22272 | 111104 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 100740 |
| `fatfs::fat::chain_next` | fatfs:/ | 87768 | 94080 |
| `fatfs::alloc::read_fat_entry` | fatfs:/ | 36252 | 76800 |
| `std::os::seraph::deadline_call` | /tests/fixtures/programs/fsbench | 55936 | 76288 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 64512 | |
| `memcpy` | /tests/fixtures/programs/fsbench | 58624 | 2048 |
| `ipc::reply_recv_delivery` | fatfs:/data | 50688 | 50176 |
| `__copy_user_block_start` | kernel | | 40960 |
| `fatfs::fat::read_file_data` | fatfs:/data | 39280 | 39680 |
| `<fatfs::cache::PageCache>::lookup_cached` | fatfs:/ | 37632 | 39424 |
| `<fatfs::bpb::FatState>::fat_entry_location` | fatfs:/ | 30528 | 34560 |
| `fatfs::service_loop` | fatfs:/ | 32509 | 32768 |
| `kernel::syscall::dispatch` | kernel | 19456 | 32768 |
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 24576 | 31744 |
| `kernel::arch::current::context::switch` | kernel | 23552 | 18944 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 19200 | 22784 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 1536 | 22528 |
| `compiler_builtins::mem::memcpy` | kernel | | 22144 |
| `<fatfs::session::PageWindow>::va` | fatfs:/ | 21760 | 19456 |
| 428 functions below 20468 each |  | 849968 | 953332 |

#### `fsbench.read size=65536 path=frame cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<std::fs::File as alloc::io::read::Read>::read` | /tests/fixtures/programs/fsbench | 166560 | 395952 |
| `crypto::keccak::keccak_f1600` | kernel | 202048 | 200480 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 29889 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 29728 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 19152 | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 12480 | 17568 |
| `memset` | /tests/fixtures/programs/fsbench | 2800 | 13936 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 12304 |
| `<fatfs::session::PageWindow>::va` | fatfs:/ | 10896 | 9296 |
| `kernel::syscall::dispatch` | kernel | 6656 | 10608 |
| `memset` | fatfs:/ | | 10128 |
| `kernel::syscall::pin_checked` | kernel | 5824 | 7696 |
| `<fatfs::session::PageWindow as fatfs_parse::session_pool::PageStore>::page` | fatfs:/ | 7264 | 7232 |
| `memcpy` | fatfs:/ | 7232 | 256 |
| `compiler_builtins::mem::memcpy` | kernel | | 6336 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 3120 | 6240 |
| `<fatfs_parse::paged::PagedWords>::place::<fatfs::charge::ChargedPages>` | fatfs:/ | 6032 | 4784 |
| `<fatfs_parse::session_pool::SessionPool<fatfs::session::PageWindow, fatfs::charge::ChargedPages>>::find` | fatfs:/ | 5632 | 5632 |
| `<fatfs::session::PageWindow>::is_mapped::{closure#0}` | fatfs:/ | 5392 | 4928 |
| 680 functions below 5330 each |  | 266420 | 293008 |

#### `fsbench.open depth=3 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `crypto::keccak::keccak_f1600` | kernel | 12628 | 12530 |
| `memset` | fatfs:/ | 3799 | 11243 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 8958 |
| `<fatfs_parse::LfnAccum>::add_lfn_entry` | fatfs:/ | 4176 | 3532 |
| `fatfs_parse::dir_walk::scan_sector_for_name` | fatfs:/ | 3118 | 3425 |
| `compiler_builtins::mem::memcpy` | /tests/fixtures/programs/fsbench | | 3420 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 2016 | 3101 |
| `compiler_builtins::mem::memcpy` | vfsd | | 2466 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 2450 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 1575 | |
| `memcpy` | fatfs:/ | 1418 | 66 |
| `<fatfs_parse::LfnAccum>::matches` | fatfs:/ | 1392 | 1365 |
| `fatfs_parse::utf8_step` | fatfs:/ | 1365 | 1053 |
| `memset` | /tests/fixtures/programs/fsbench | 260 | 1299 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 504 | 1008 |
| `compiler_builtins::mem::memcpy` | kernel | | 891 |
| `kernel::syscall::dispatch` | kernel | 557 | 881 |
| `memcpy` | /tests/fixtures/programs/fsbench | 861 | 32 |
| `std::sys::alloc::seraph::alloc` | fatfs:/ | 852 | 546 |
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
| `<fatfs_parse::paged::PagedWords>::place::<fatfs::charge::ChargedPages>` | fatfs:/ | 507 | 460 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | 504 |
| `namespace_protocol::name::validate_name` | /tests/fixtures/programs/fsbench | 357 | 498 |
| `namespace_protocol::handle_lookup::<fatfs::backend::FatfsBackend>` | fatfs:/ | 483 | 484 |
| `kernel::syscall::ipc::transfer_caps` | kernel | 436 | 483 |
| `<fatfs::session::PageWindow>::va` | fatfs:/ | 481 | 440 |
| 580 functions below 480 each |  | 25411 | 28246 |

<!-- path-account: end -->

---

## Summarized By

[core/kernel/README.md](../README.md), [Kernel Hot-Path Instruction Account](hot-path-account.md)
