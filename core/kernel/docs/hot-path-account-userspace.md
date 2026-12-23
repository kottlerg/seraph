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
IPC, page-fault and scheduling paths, memmgr, vfsd, the root volume's fatfs, the framebuffer driver
and the IOMMU driver (the Totals table gives each image's share), so a change to any of them
can move these rows. The commands and their host time are in
[xtask/README.md](../../../xtask/README.md) § `cargo xtask path-account`.

## Reading the Tables

- **Totals** gives each path's p50 split by the image its instructions ran in: the benchmark
  program, the kernel, and each service, named as procmgr logged it when it spawned the process
  (`fatfs:/` is the instance of fatfs that serves the root volume).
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

`ubench.ipc_rt words=0` is 2943 / 5058, 2291 / 2706 of it in the kernel. The kernel copies and
zeroes no whole `Message` on either side: its largest functions are the entries (`syscall_entry` 189
on x86_64, `trap_entry` 294 on riscv64) and the scheduler's two dispatches (`schedule_dispatch`, 142
/ 160 together). On riscv64 ubench moves the message through `compiler_builtins`' word loops
(`memcpy` 1448, `memset` 667). Each switch-in makes the incoming thread's floating-point and vector
state live (`fpu::switch_in_restore`, 18 / 30): on riscv64 it loads the F/D and V files
(`restore_fp_from` 68, `restore_v_from` 34) and each switch-out saves the dirty V file (`save_v_to`
36); x86_64's `XSAVE` and `XRSTOR` fall in the closing row. The kernel finds the receiver in the
CPU's parked-receiver table through the endpoint's slot hint for that CPU, one slot read, so its
cost does not follow the slot the endpoint holds, which the order of earlier parks sets
([hot-path-account.md](hot-path-account.md) § Context Switch and IPC).

### Page Faults

`ubench.fault_fill path=fault pages=16` is 23966 / 38404: memmgr 4915 / 5541, its free pool's slot
reads and chunk walk among it, with a `memset` of 106 / 236 clearing the words of its request buffer
past the request's count, and the kernel 19042 / 32852. The kernel's `memset`, 8266 / 24716, is
the zeroing of the 16 frames (x86_64's `rep stos` is about one iteration per 8 bytes, riscv64's
loop about one instruction per 2.6 bytes); the rest is spread over the page-table walk and install
(`walk_to_4k_leaf`, `level_shift`, `table_index` and `names_table` on x86_64, `install_napot_group`
on riscv64), the frame map's counters, and `sys_mem_map`. `fault_scaling threads=1` runs
the same path, as does `fault_rate procs=1`, a window of 16 such faults that `program-modes
faultstorm` takes: 390981 / 625419, about 24436 / 39089 a fault with the bytes through the two
processes' pipes that start and end the window. `path=grant` adds the grant's capability
operations, 29132 / 46711. memmgr sends each reply with its next receive and reads each request in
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

`ubench.pipeline work=0` is 23630 / 28323 per window of 64 items, 6351 / 7671 of it in the
kernel: the notifications that start and end the window and the ring's doorbell waits and wakes
(the entries, `trap_entry` and `syscall_entry`, then `pin_checked`, `schedule_dispatch` and the
syscall `dispatch`). ubench's part is the copies
through the ring (`memcpy`, 5120 / 9472), `send` and `receive`. At a larger `work` the window is
almost all `spin` (50332162 / 50331969 of 50392985 / 50393349 at 65536), and the kernel's part
grows with the window, to 43740 / 40682 at 65536.

### Console Writes

`ubench.console_write bytes=4096` is 33435866 / 149896079, all but 0.2 % in the framebuffer
driver. Its scroll moves the whole framebuffer up a text row at each line it fills, one
`memmove` of whole pixel words (28673472 / 143361728), and fills the freed row with `memset`
(820544 / 2460720 with the other fills); drawing the glyphs with plain word stores is
3459456 / 3518344.

### File Reads and Opens

A read through the inline path (`fsbench.read path=inline`) is fatfs's copy and zeroing of the reply
and the kernel's copy to and from user memory. A read through granted frames (`path=frame`) spends
12628 / 12530 in the kernel's Keccak permutation (`keccak_f1600`) per 4 KiB frame the grant names,
202048 / 200480 of 721771 / 1060970 at 64 KiB: std draws each request's 8-byte cookie through
`SYS_GETRANDOM`, fresh output with its own squeeze and ratchet
([entropy.md](entropy.md) § Draw API and consumers). `fsbench.open depth=3` is 83360 / 114009, one
such draw (12628 / 12530, the release badge `File::open` allocates) and
fatfs's long-name parsing (`LfnAccum`'s `add_lfn_entry` and `matches` and `fatfs_parse::utf8_step`,
14275 / 12390 together) among it. fatfs finds each cached page through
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
| x86_64 release | `d6630162a047` | 2026-12-23 | QEMU emulator version 11.1.3 | 1 icount boot(s) of the image without debuginfo |
| riscv64 release | `d6630162a047` | 2026-12-23 | QEMU emulator version 11.1.3 | 1 icount boot(s) of the image without debuginfo |

#### Totals

| Path | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `ubench.ipc_rt words=0 cpus=1` | all | 2943 | 5058 |
| `ubench.ipc_rt words=0 cpus=1` | ubench | 652 | 2352 |
| `ubench.ipc_rt words=0 cpus=1` | kernel | 2291 | 2706 |
| `ubench.ipc_rt words=6 cpus=1` | all | 3191 | 5519 |
| `ubench.ipc_rt words=6 cpus=1` | ubench | 756 | 2571 |
| `ubench.ipc_rt words=6 cpus=1` | kernel | 2435 | 2948 |
| `ubench.ipc_rt words=7 cpus=1` | all | 3444 | 5581 |
| `ubench.ipc_rt words=7 cpus=1` | ubench | 845 | 2560 |
| `ubench.ipc_rt words=7 cpus=1` | kernel | 2599 | 3021 |
| `ubench.ipc_rt words=64 cpus=1` | all | 6422 | 7875 |
| `ubench.ipc_rt words=64 cpus=1` | ubench | 1942 | 4099 |
| `ubench.ipc_rt words=64 cpus=1` | kernel | 4480 | 3776 |
| `ubench.fault_fill path=fault pages=1 cpus=1` | all | 15964 | 19667 |
| `ubench.fault_fill path=fault pages=1 cpus=1` | ubench | 9 | 11 |
| `ubench.fault_fill path=fault pages=1 cpus=1` | memmgr | 9182 | 10153 |
| `ubench.fault_fill path=fault pages=1 cpus=1` | kernel | 6773 | 9503 |
| `ubench.fault_fill path=fault pages=16 cpus=1` | all | 23966 | 38404 |
| `ubench.fault_fill path=fault pages=16 cpus=1` | ubench | 9 | 11 |
| `ubench.fault_fill path=fault pages=16 cpus=1` | memmgr | 4915 | 5541 |
| `ubench.fault_fill path=fault pages=16 cpus=1` | kernel | 19042 | 32852 |
| `ubench.fault_fill path=fault pages=32 cpus=1` | all | 42954 | 70769 |
| `ubench.fault_fill path=fault pages=32 cpus=1` | ubench | 9 | 11 |
| `ubench.fault_fill path=fault pages=32 cpus=1` | memmgr | 7099 | 7872 |
| `ubench.fault_fill path=fault pages=32 cpus=1` | kernel | 35846 | 62886 |
| `ubench.fault_fill path=grant pages=16 cpus=1` | all | 29132 | 46711 |
| `ubench.fault_fill path=grant pages=16 cpus=1` | ubench | 113 | 348 |
| `ubench.fault_fill path=grant pages=16 cpus=1` | memmgr | 5877 | 8491 |
| `ubench.fault_fill path=grant pages=16 cpus=1` | kernel | 23142 | 37872 |
| `ubench.fault_scaling threads=1 pages=16 cpus=1` | all | 23975 | 38412 |
| `ubench.fault_scaling threads=1 pages=16 cpus=1` | ubench | 15 | 15 |
| `ubench.fault_scaling threads=1 pages=16 cpus=1` | memmgr | 4915 | 5541 |
| `ubench.fault_scaling threads=1 pages=16 cpus=1` | kernel | 19045 | 32856 |
| `ubench.cow_fault threads=1 cpus=1` | all | 14579 | 19708 |
| `ubench.cow_fault threads=1 cpus=1` | ubench | 10 | 8 |
| `ubench.cow_fault threads=1 cpus=1` | memmgr | 6556 | 7717 |
| `ubench.cow_fault threads=1 cpus=1` | kernel | 8013 | 11983 |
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
| `ubench.pipeline work=0 cpus=1` | all | 23630 | 28323 |
| `ubench.pipeline work=0 cpus=1` | ubench | 17279 | 20652 |
| `ubench.pipeline work=0 cpus=1` | kernel | 6351 | 7671 |
| `ubench.pipeline work=1024 cpus=1` | all | 810920 | 815609 |
| `ubench.pipeline work=1024 cpus=1` | ubench | 803967 | 807340 |
| `ubench.pipeline work=1024 cpus=1` | kernel | 6953 | 8269 |
| `ubench.pipeline work=8192 cpus=1` | all | 6318952 | 6323619 |
| `ubench.pipeline work=8192 cpus=1` | ubench | 6308991 | 6312364 |
| `ubench.pipeline work=8192 cpus=1` | kernel | 9961 | 11255 |
| `ubench.pipeline work=65536 cpus=1` | all | 50392985 | 50393349 |
| `ubench.pipeline work=65536 cpus=1` | ubench | 50349182 | 50352554 |
| `ubench.pipeline work=65536 cpus=1` | /system/services/drivers/iommu-riscv | 0 | 113 |
| `ubench.pipeline work=65536 cpus=1` | /system/services/drivers/iommu-vtd | 63 | 0 |
| `ubench.pipeline work=65536 cpus=1` | kernel | 43740 | 40682 |
| `ubench.console_write bytes=64 cpus=1` | all | 525755 | 2347599 |
| `ubench.console_write bytes=64 cpus=1` | ubench | 999 | 3129 |
| `ubench.console_write bytes=64 cpus=1` | /system/services/drivers/framebuffer | 521549 | 2340128 |
| `ubench.console_write bytes=64 cpus=1` | kernel | 3207 | 4342 |
| `ubench.console_write bytes=4096 cpus=1` | all | 33435866 | 149896079 |
| `ubench.console_write bytes=4096 cpus=1` | ubench | 24750 | 59500 |
| `ubench.console_write bytes=4096 cpus=1` | /system/services/drivers/framebuffer | 33361160 | 149708400 |
| `ubench.console_write bytes=4096 cpus=1` | /system/services/drivers/iommu-riscv | 0 | 226 |
| `ubench.console_write bytes=4096 cpus=1` | kernel | 49956 | 127953 |
| `ubench.empty_window cpus=1` | all | 6 | 7 |
| `ubench.empty_window cpus=1` | ubench | 6 | 7 |
| `ubench.fault_rate procs=1 pages=16 cpus=1` | all | 390981 | 625419 |
| `ubench.fault_rate procs=1 pages=16 cpus=1` | ubench | 433 | 605 |
| `ubench.fault_rate procs=1 pages=16 cpus=1` | /system/tests/fixtures/programs/program-modes | 1430 | 1775 |
| `ubench.fault_rate procs=1 pages=16 cpus=1` | memmgr | 81400 | 93582 |
| `ubench.fault_rate procs=1 pages=16 cpus=1` | kernel | 307718 | 529457 |
| `ubench.tlb_reach mib=4 cpus=1` | all | 5128 | 12296 |
| `ubench.tlb_reach mib=4 cpus=1` | ubench | 5128 | 12296 |
| `ubench.tlb_reach mib=256 cpus=1` | all | 5128 | 12296 |
| `ubench.tlb_reach mib=256 cpus=1` | ubench | 5128 | 12296 |
| `fsbench.read size=16 path=inline cpus=1` | all | 6378 | 11458 |
| `fsbench.read size=16 path=inline cpus=1` | /system/tests/fixtures/programs/fsbench | 580 | 1553 |
| `fsbench.read size=16 path=inline cpus=1` | fatfs:/ | 2970 | 6327 |
| `fsbench.read size=16 path=inline cpus=1` | kernel | 2828 | 3578 |
| `fsbench.read size=16 path=frame cpus=1` | all | 44880 | 66063 |
| `fsbench.read size=16 path=frame cpus=1` | /system/tests/fixtures/programs/fsbench | 11396 | 27083 |
| `fsbench.read size=16 path=frame cpus=1` | fatfs:/ | 5966 | 7847 |
| `fsbench.read size=16 path=frame cpus=1` | kernel | 27518 | 31133 |
| `fsbench.read size=1024 path=inline cpus=1` | all | 32796 | 58064 |
| `fsbench.read size=1024 path=inline cpus=1` | /system/tests/fixtures/programs/fsbench | 2664 | 7286 |
| `fsbench.read size=1024 path=inline cpus=1` | fatfs:/ | 16814 | 35894 |
| `fsbench.read size=1024 path=inline cpus=1` | kernel | 13318 | 14884 |
| `fsbench.read size=1024 path=frame cpus=1` | all | 44880 | 66063 |
| `fsbench.read size=1024 path=frame cpus=1` | /system/tests/fixtures/programs/fsbench | 11396 | 27083 |
| `fsbench.read size=1024 path=frame cpus=1` | fatfs:/ | 5966 | 7847 |
| `fsbench.read size=1024 path=frame cpus=1` | kernel | 27518 | 31133 |
| `fsbench.read size=4096 path=inline cpus=1` | all | 131058 | 232106 |
| `fsbench.read size=4096 path=inline cpus=1` | /system/tests/fixtures/programs/fsbench | 10530 | 28994 |
| `fsbench.read size=4096 path=inline cpus=1` | fatfs:/ | 67256 | 143576 |
| `fsbench.read size=4096 path=inline cpus=1` | kernel | 53272 | 59536 |
| `fsbench.read size=4096 path=frame cpus=1` | all | 44880 | 66063 |
| `fsbench.read size=4096 path=frame cpus=1` | /system/tests/fixtures/programs/fsbench | 11396 | 27083 |
| `fsbench.read size=4096 path=frame cpus=1` | fatfs:/ | 5966 | 7847 |
| `fsbench.read size=4096 path=frame cpus=1` | kernel | 27518 | 31133 |
| `fsbench.read size=16384 path=inline cpus=1` | all | 535163 | 941766 |
| `fsbench.read size=16384 path=inline cpus=1` | /system/tests/fixtures/programs/fsbench | 41994 | 115826 |
| `fsbench.read size=16384 path=inline cpus=1` | fatfs:/ | 279488 | 587216 |
| `fsbench.read size=16384 path=inline cpus=1` | kernel | 213681 | 238724 |
| `fsbench.read size=16384 path=frame cpus=1` | all | 180135 | 264920 |
| `fsbench.read size=16384 path=frame cpus=1` | /system/tests/fixtures/programs/fsbench | 45458 | 108182 |
| `fsbench.read size=16384 path=frame cpus=1` | fatfs:/ | 24605 | 32206 |
| `fsbench.read size=16384 path=frame cpus=1` | kernel | 110072 | 124532 |
| `fsbench.read size=65536 path=inline cpus=1` | all | 2299587 | 3964186 |
| `fsbench.read size=65536 path=inline cpus=1` | /system/tests/fixtures/programs/fsbench | 167850 | 463154 |
| `fsbench.read size=65536 path=inline cpus=1` | fatfs:/ | 1278176 | 2546096 |
| `fsbench.read size=65536 path=inline cpus=1` | kernel | 853561 | 954936 |
| `fsbench.read size=65536 path=frame cpus=1` | all | 721771 | 1060970 |
| `fsbench.read size=65536 path=frame cpus=1` | /system/tests/fixtures/programs/fsbench | 181706 | 432578 |
| `fsbench.read size=65536 path=frame cpus=1` | fatfs:/ | 99161 | 129646 |
| `fsbench.read size=65536 path=frame cpus=1` | kernel | 440904 | 498746 |
| `fsbench.open depth=3 cpus=1` | all | 83360 | 114009 |
| `fsbench.open depth=3 cpus=1` | /system/tests/fixtures/programs/fsbench | 4226 | 7989 |
| `fsbench.open depth=3 cpus=1` | fatfs:/ | 38697 | 56685 |
| `fsbench.open depth=3 cpus=1` | vfsd | 1506 | 3993 |
| `fsbench.open depth=3 cpus=1` | kernel | 38931 | 45342 |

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
| `kernel::sched::schedule_dispatch::<false>` | kernel | 76 | 88 |
| `kernel::syscall::pin_checked` | kernel | 56 | 74 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 66 | 72 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 68 |
| `ipc::ipc_call_timeout` | ubench | 48 | 61 |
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
| `ipc::ipc_call_timeout` | ubench | 75 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 74 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 76 | 88 |
| `memcpy` | kernel | 82 | 8 |
| `ipc::ipc_recv_timeout` | ubench | 53 | 77 |
| `kernel::syscall::pin_checked` | kernel | 56 | 74 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 66 | 72 |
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
| 221 functions below 27 each |  | 1256 | 1277 |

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
| `ipc::ipc_call_timeout` | ubench | 141 | 139 |
| `kernel::syscall::dispatch` | kernel | 57 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 74 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 76 | 88 |
| `ipc::ipc_recv_timeout` | ubench | 77 | 82 |
| `kernel::syscall::pin_checked` | kernel | 56 | 74 |
| `ipc::ipc_reply` | ubench | 74 | 73 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 66 | 72 |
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
| 225 functions below 27 each |  | 1269 | 1283 |

#### `ubench.ipc_rt words=64 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `__copy_user_fault_start` | kernel | 2052 | |
| `compiler_builtins::mem::memcpy` | ubench | | 1780 |
| `ipc::ipc_call_timeout` | ubench | 661 | 766 |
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
| `kernel::sched::schedule_dispatch::<false>` | kernel | 76 | 88 |
| `kernel::syscall::pin_checked` | kernel | 56 | 74 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 66 | 72 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 68 |
| `ubench::ipc_rt::serve` | ubench | 58 | 53 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 57 | 41 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 47 | 36 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 30 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 29 | 44 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 33 | 43 |
| `kernel::syscall::dispatch_in_range` | kernel | 30 | 42 |
| 243 functions below 39 each |  | 1603 | 1821 |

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
| 667 functions below 98 each |  | 7859 | 8804 |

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
| 554 functions below 192 each |  | 9369 | 8749 |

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
| 566 functions below 353 each |  | 15135 | 13291 |

#### `ubench.fault_fill path=grant pages=16 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | kernel | 8213 | 24598 |
| `compiler_builtins::mem::memcpy` | memmgr | | 2322 |
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::read` | memmgr | 964 | 935 |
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
| `<memmgr::MappedSlots as memmgr_free_pool::arena::SlotStore>::replace` | memmgr | 359 | 360 |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 128 | 336 |
| `boot_protocol::x86_paging::table_index` | kernel | 336 | |
| `compiler_builtins::mem::memcpy` | kernel | | 325 |
| `kernel::syscall::dispatch` | kernel | 201 | 318 |
| `<memmgr_free_pool::arena::ArenaLayout>::slot_va` | memmgr | 276 | 300 |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 191 | 261 |
| `kernel::arch::current::paging::names_table` | kernel | 240 | |
| `kernel::arch::current::paging::user_walk_or_alloc_pooled` | kernel | 240 | |
| `memmgr_free_pool::aa::insert::<memmgr_free_pool::arena::GrantLink, memmgr::MappedSlots>` | memmgr | 204 | 240 |
| 638 functions below 233 each |  | 12852 | 12211 |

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
| 556 functions below 192 each |  | 9378 | 8757 |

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
| 660 functions below 98 each |  | 7741 | 8853 |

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
| `kernel::sched::schedule_dispatch::<false>` | kernel | 380 | 440 |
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
| 256 functions below 4078 each |  | 13197 | 13540 |

#### `ubench.pipeline work=8192 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `ubench::pipeline::spin` | ubench | 6291970 | 6291777 |
| 259 functions below 31618 each |  | 26982 | 31842 |

#### `ubench.pipeline work=65536 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `ubench::pipeline::spin` | ubench | 50332162 | 50331969 |
| 376 functions below 251966 each |  | 60823 | 61380 |

#### `ubench.console_write bytes=64 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memmove` | /system/services/drivers/framebuffer | | 2240025 |
| `memmove` | /system/services/drivers/framebuffer | 448023 | 2 |
| `<framebuffer::render::FramebufferWriter>::draw_glyph_bitmap` | /system/services/drivers/framebuffer | 54054 | 54987 |
| `memset` | /system/services/drivers/framebuffer | 12821 | 38636 |
| 387 functions below 11737 each |  | 10857 | 13949 |

#### `ubench.console_write bytes=4096 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `compiler_builtins::mem::memmove` | /system/services/drivers/framebuffer | | 143361600 |
| `memmove` | /system/services/drivers/framebuffer | 28673472 | 128 |
| `<framebuffer::render::FramebufferWriter>::draw_glyph_bitmap` | /system/services/drivers/framebuffer | 3459456 | 3518344 |
| `memset` | /system/services/drivers/framebuffer | 820544 | 2460720 |
| 439 functions below 749480 each |  | 482394 | 555287 |

#### `ubench.empty_window cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<bench::counters::Counters>::read` | ubench | | 6 |
| `bench::arch::current::cycles` | ubench | 6 | 1 |

#### `ubench.fault_rate procs=1 pages=16 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | kernel | 131941 | 395126 |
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
| 730 functions below 3127 each |  | 155036 | 146697 |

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
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 1257 |
| `compiler_builtins::mem::memcpy` | /system/tests/fixtures/programs/fsbench | | 759 |
| `memset` | /system/tests/fixtures/programs/fsbench | 87 | 434 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 392 |
| `memcpy` | fatfs:/ | 344 | 18 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 252 | |
| `memcpy` | /system/tests/fixtures/programs/fsbench | 199 | 8 |
| `<fatfs::charge::ChargedPages as fs_session::page::PageStore>::page` | fatfs:/ | 174 | 129 |
| `std::os::seraph::deadline_call` | /system/tests/fixtures/programs/fsbench | 131 | 157 |
| `<fatfs::cache::PageCache>::lookup_cached` | fatfs:/ | 147 | 154 |
| `fatfs::handle_read` | fatfs:/ | 111 | 139 |
| `fatfs::serve` | fatfs:/ | 131 | 128 |
| `kernel::syscall::dispatch` | kernel | 76 | 128 |
| `<std::fs::File as alloc::io::read::Read>::read` | /system/tests/fixtures/programs/fsbench | 97 | 127 |
| `compiler_builtins::mem::memcpy` | kernel | | 107 |
| `kernel::arch::current::context::switch` | kernel | 92 | 74 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 77 | 92 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 6 | 88 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 67 | 74 |
| `kernel::syscall::pin_checked` | kernel | 56 | 74 |
| `memcpy` | kernel | 71 | 8 |
| `ipc::serve::next_request` | fatfs:/ | 50 | 70 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | 68 |
| `<fs_session::paged::PagedWords>::record::<fatfs::charge::ChargedPages>` | fatfs:/ | 63 | 60 |
| `fatfs::service_loop` | fatfs:/ | 59 | 53 |
| 347 functions below 57 each |  | 2934 | 3307 |

#### `fsbench.read size=16 path=frame cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<std::fs::File as alloc::io::read::Read>::read` | /system/tests/fixtures/programs/fsbench | 10411 | 24751 |
| `crypto::keccak::keccak_f1600` | kernel | 12628 | 12530 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 1954 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 1862 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 1197 | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 780 | 1098 |
| `memset` | /system/tests/fixtures/programs/fsbench | 175 | 871 |
| `compiler_builtins::mem::memcpy` | /system/tests/fixtures/programs/fsbench | | 769 |
| `<fatfs::charge::ChargedPages as fs_session::page::PageStore>::page` | fatfs:/ | 754 | 559 |
| `kernel::syscall::dispatch` | kernel | 416 | 663 |
| `memset` | fatfs:/ | | 651 |
| `<fs_session::pool::SessionPool<fs_session::charged::PageWindow, fatfs::charge::ChargedPages>>::word` | fatfs:/ | 523 | 476 |
| `kernel::syscall::pin_checked` | kernel | 364 | 481 |
| `memcpy` | fatfs:/ | 473 | 18 |
| `compiler_builtins::mem::memcpy` | kernel | | 396 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 195 | 390 |
| `<fs_session::pool::SessionPool<fs_session::charged::PageWindow, fatfs::charge::ChargedPages>>::find` | fatfs:/ | 385 | 363 |
| `fatfs::serve` | fatfs:/ | 334 | 324 |
| 623 functions below 330 each |  | 16245 | 17907 |

#### `fsbench.read size=1024 path=inline cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | fatfs:/ | 4616 | 14212 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 12926 |
| `compiler_builtins::mem::memcpy` | /system/tests/fixtures/programs/fsbench | | 3696 |
| `memcpy` | fatfs:/ | 3616 | 308 |
| `fatfs::handle_read` | fatfs:/ | 2364 | 2236 |
| `__copy_user_fault_start` | kernel | 2052 | |
| `memset` | /system/tests/fixtures/programs/fsbench | 348 | 1736 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 1568 |
| `std::os::seraph::deadline_call` | /system/tests/fixtures/programs/fsbench | 874 | 1192 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 1008 | |
| `memcpy` | /system/tests/fixtures/programs/fsbench | 916 | 32 |
| `ipc::reply_recv_delivery` | fatfs:/ | 890 | 900 |
| `<fatfs::charge::ChargedPages as fs_session::page::PageStore>::page` | fatfs:/ | 696 | 516 |
| `__copy_user_block_start` | kernel | | 640 |
| `<fatfs::cache::PageCache>::lookup_cached` | fatfs:/ | 588 | 616 |
| `fatfs::serve` | fatfs:/ | 524 | 512 |
| `kernel::syscall::dispatch` | kernel | 304 | 512 |
| `<std::fs::File as alloc::io::read::Read>::read` | /system/tests/fixtures/programs/fsbench | 388 | 508 |
| `kernel::arch::current::context::switch` | kernel | 368 | 296 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 308 | 368 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 24 | 352 |
| `compiler_builtins::mem::memcpy` | kernel | | 346 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 268 | 296 |
| `kernel::syscall::pin_checked` | kernel | 224 | 296 |
| 358 functions below 290 each |  | 12420 | 14000 |

#### `fsbench.read size=1024 path=frame cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<std::fs::File as alloc::io::read::Read>::read` | /system/tests/fixtures/programs/fsbench | 10411 | 24751 |
| `crypto::keccak::keccak_f1600` | kernel | 12628 | 12530 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 1954 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 1862 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 1197 | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 780 | 1098 |
| `memset` | /system/tests/fixtures/programs/fsbench | 175 | 871 |
| `compiler_builtins::mem::memcpy` | /system/tests/fixtures/programs/fsbench | | 769 |
| `<fatfs::charge::ChargedPages as fs_session::page::PageStore>::page` | fatfs:/ | 754 | 559 |
| `kernel::syscall::dispatch` | kernel | 416 | 663 |
| `memset` | fatfs:/ | | 651 |
| `<fs_session::pool::SessionPool<fs_session::charged::PageWindow, fatfs::charge::ChargedPages>>::word` | fatfs:/ | 523 | 476 |
| `kernel::syscall::pin_checked` | kernel | 364 | 481 |
| `memcpy` | fatfs:/ | 473 | 18 |
| `compiler_builtins::mem::memcpy` | kernel | | 396 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 195 | 390 |
| `<fs_session::pool::SessionPool<fs_session::charged::PageWindow, fatfs::charge::ChargedPages>>::find` | fatfs:/ | 385 | 363 |
| `fatfs::serve` | fatfs:/ | 334 | 324 |
| 623 functions below 330 each |  | 16245 | 17907 |

#### `fsbench.read size=4096 path=inline cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | fatfs:/ | 18464 | 56848 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 51704 |
| `compiler_builtins::mem::memcpy` | /system/tests/fixtures/programs/fsbench | | 14784 |
| `memcpy` | fatfs:/ | 14464 | 1232 |
| `fatfs::handle_read` | fatfs:/ | 9456 | 8944 |
| `__copy_user_fault_start` | kernel | 8208 | |
| `memset` | /system/tests/fixtures/programs/fsbench | 1392 | 6944 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 6272 |
| `std::os::seraph::deadline_call` | /system/tests/fixtures/programs/fsbench | 3496 | 4768 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 4032 | |
| `memcpy` | /system/tests/fixtures/programs/fsbench | 3664 | 128 |
| `ipc::reply_recv_delivery` | fatfs:/ | 3560 | 3600 |
| `<fatfs::charge::ChargedPages as fs_session::page::PageStore>::page` | fatfs:/ | 2784 | 2064 |
| `__copy_user_block_start` | kernel | | 2560 |
| `<fatfs::cache::PageCache>::lookup_cached` | fatfs:/ | 2352 | 2464 |
| `fatfs::serve` | fatfs:/ | 2096 | 2048 |
| `kernel::syscall::dispatch` | kernel | 1216 | 2048 |
| `<std::fs::File as alloc::io::read::Read>::read` | /system/tests/fixtures/programs/fsbench | 1552 | 2032 |
| `kernel::arch::current::context::switch` | kernel | 1472 | 1184 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 1232 | 1472 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 96 | 1408 |
| `compiler_builtins::mem::memcpy` | kernel | | 1384 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 1072 | 1184 |
| `kernel::syscall::pin_checked` | kernel | 896 | 1184 |
| 358 functions below 1160 each |  | 49554 | 55850 |

#### `fsbench.read size=4096 path=frame cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<std::fs::File as alloc::io::read::Read>::read` | /system/tests/fixtures/programs/fsbench | 10411 | 24751 |
| `crypto::keccak::keccak_f1600` | kernel | 12628 | 12530 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 1954 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 1862 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 1197 | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 780 | 1098 |
| `memset` | /system/tests/fixtures/programs/fsbench | 175 | 871 |
| `compiler_builtins::mem::memcpy` | /system/tests/fixtures/programs/fsbench | | 769 |
| `<fatfs::charge::ChargedPages as fs_session::page::PageStore>::page` | fatfs:/ | 754 | 559 |
| `kernel::syscall::dispatch` | kernel | 416 | 663 |
| `memset` | fatfs:/ | | 651 |
| `<fs_session::pool::SessionPool<fs_session::charged::PageWindow, fatfs::charge::ChargedPages>>::word` | fatfs:/ | 523 | 476 |
| `kernel::syscall::pin_checked` | kernel | 364 | 481 |
| `memcpy` | fatfs:/ | 473 | 18 |
| `compiler_builtins::mem::memcpy` | kernel | | 396 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 195 | 390 |
| `<fs_session::pool::SessionPool<fs_session::charged::PageWindow, fatfs::charge::ChargedPages>>::find` | fatfs:/ | 385 | 363 |
| `fatfs::serve` | fatfs:/ | 334 | 324 |
| 623 functions below 330 each |  | 16245 | 17907 |

#### `fsbench.read size=16384 path=inline cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | fatfs:/ | 73856 | 227392 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 206816 |
| `compiler_builtins::mem::memcpy` | /system/tests/fixtures/programs/fsbench | | 59136 |
| `memcpy` | fatfs:/ | 57856 | 4928 |
| `fatfs::handle_read` | fatfs:/ | 37920 | 35872 |
| `__copy_user_fault_start` | kernel | 32832 | |
| `memset` | /system/tests/fixtures/programs/fsbench | 5568 | 27776 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 25185 |
| `std::os::seraph::deadline_call` | /system/tests/fixtures/programs/fsbench | 13984 | 19072 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 16128 | |
| `memcpy` | /system/tests/fixtures/programs/fsbench | 14656 | 512 |
| `ipc::reply_recv_delivery` | fatfs:/ | 14240 | 14400 |
| `<fatfs::charge::ChargedPages as fs_session::page::PageStore>::page` | fatfs:/ | 11136 | 8256 |
| `__copy_user_block_start` | kernel | | 10240 |
| `<fatfs::cache::PageCache>::lookup_cached` | fatfs:/ | 9408 | 9856 |
| `fatfs::serve` | fatfs:/ | 8384 | 8192 |
| `kernel::syscall::dispatch` | kernel | 4864 | 8192 |
| `<std::fs::File as alloc::io::read::Read>::read` | /system/tests/fixtures/programs/fsbench | 6208 | 8128 |
| `kernel::arch::current::context::switch` | kernel | 5888 | 4736 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 4928 | 5888 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 384 | 5632 |
| `compiler_builtins::mem::memcpy` | kernel | | 5536 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 4288 | 4736 |
| `kernel::syscall::pin_checked` | kernel | 3584 | 4736 |
| 423 functions below 4708 each |  | 209051 | 236549 |

#### `fsbench.read size=16384 path=frame cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<std::fs::File as alloc::io::read::Read>::read` | /system/tests/fixtures/programs/fsbench | 41644 | 99004 |
| `crypto::keccak::keccak_f1600` | kernel | 50512 | 50120 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 7816 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 7448 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 4788 | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 3120 | 4392 |
| `memset` | /system/tests/fixtures/programs/fsbench | 700 | 3484 |
| `compiler_builtins::mem::memcpy` | /system/tests/fixtures/programs/fsbench | | 3076 |
| `<fatfs::charge::ChargedPages as fs_session::page::PageStore>::page` | fatfs:/ | 3016 | 2236 |
| `kernel::syscall::dispatch` | kernel | 1664 | 2652 |
| `memset` | fatfs:/ | | 2604 |
| `<fs_session::pool::SessionPool<fs_session::charged::PageWindow, fatfs::charge::ChargedPages>>::word` | fatfs:/ | 2092 | 1904 |
| `kernel::syscall::pin_checked` | kernel | 1456 | 1924 |
| `memcpy` | fatfs:/ | 1892 | 72 |
| `compiler_builtins::mem::memcpy` | kernel | | 1584 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 780 | 1560 |
| `<fs_session::pool::SessionPool<fs_session::charged::PageWindow, fatfs::charge::ChargedPages>>::find` | fatfs:/ | 1540 | 1452 |
| `fatfs::serve` | fatfs:/ | 1336 | 1296 |
| 631 functions below 1324 each |  | 65595 | 72296 |

#### `fsbench.read size=65536 path=inline cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | fatfs:/ | 295424 | 909568 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 827264 |
| `compiler_builtins::mem::memcpy` | /system/tests/fixtures/programs/fsbench | | 236544 |
| `memcpy` | fatfs:/ | 231424 | 19712 |
| `fatfs::handle_read` | fatfs:/ | 151776 | 143584 |
| `__copy_user_fault_start` | kernel | 131328 | |
| `memset` | /system/tests/fixtures/programs/fsbench | 22272 | 111104 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 100740 |
| `fatfs::fat::chain_next` | fatfs:/ | 88320 | 94080 |
| `fatfs::alloc::read_fat_entry` | fatfs:/ | 36480 | 76800 |
| `std::os::seraph::deadline_call` | /system/tests/fixtures/programs/fsbench | 55936 | 76288 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 64512 | |
| `memcpy` | /system/tests/fixtures/programs/fsbench | 58624 | 2048 |
| `ipc::reply_recv_delivery` | fatfs:/ | 56960 | 57600 |
| `<fatfs::charge::ChargedPages as fs_session::page::PageStore>::page` | fatfs:/ | 44544 | 33024 |
| `__copy_user_block_start` | kernel | | 40960 |
| `fatfs::fat::read_file_data` | fatfs:/ | 38256 | 39680 |
| `<fatfs::cache::PageCache>::lookup_cached` | fatfs:/ | 37632 | 39424 |
| `<fatfs::bpb::FatState>::fat_entry_location` | fatfs:/ | 30720 | 34560 |
| `fatfs::serve` | fatfs:/ | 33536 | 32768 |
| `kernel::syscall::dispatch` | kernel | 19456 | 32768 |
| `<std::fs::File as alloc::io::read::Read>::read` | /system/tests/fixtures/programs/fsbench | 24832 | 32512 |
| `kernel::arch::current::context::switch` | kernel | 23552 | 18944 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 19712 | 23552 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 1536 | 22528 |
| `compiler_builtins::mem::memcpy` | kernel | | 22144 |
| 423 functions below 19820 each |  | 832755 | 935990 |

#### `fsbench.read size=65536 path=frame cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `<std::fs::File as alloc::io::read::Read>::read` | /system/tests/fixtures/programs/fsbench | 166576 | 396016 |
| `crypto::keccak::keccak_f1600` | kernel | 202048 | 200480 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 31264 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 29889 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 19152 | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 12480 | 17568 |
| `memset` | /system/tests/fixtures/programs/fsbench | 2800 | 13936 |
| `compiler_builtins::mem::memcpy` | /system/tests/fixtures/programs/fsbench | | 12304 |
| `<fatfs::charge::ChargedPages as fs_session::page::PageStore>::page` | fatfs:/ | 12064 | 8944 |
| `kernel::syscall::dispatch` | kernel | 6656 | 10608 |
| `memset` | fatfs:/ | | 10416 |
| `<fs_session::pool::SessionPool<fs_session::charged::PageWindow, fatfs::charge::ChargedPages>>::word` | fatfs:/ | 8368 | 7616 |
| `kernel::syscall::pin_checked` | kernel | 5824 | 7696 |
| `memcpy` | fatfs:/ | 7568 | 288 |
| `compiler_builtins::mem::memcpy` | kernel | | 6336 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 3120 | 6240 |
| `<fs_session::pool::SessionPool<fs_session::charged::PageWindow, fatfs::charge::ChargedPages>>::find` | fatfs:/ | 6160 | 5808 |
| `fatfs::serve` | fatfs:/ | 5344 | 5184 |
| 695 functions below 5304 each |  | 263611 | 290377 |

#### `fsbench.open depth=3 cpus=1`

| Function | Image | x86_64 release | riscv64 release |
|---|---|---:|---:|
| `memset` | fatfs:/ | 5614 | 16178 |
| `crypto::keccak::keccak_f1600` | kernel | 12628 | 12530 |
| `compiler_builtins::mem::memcpy` | fatfs:/ | | 11106 |
| `<fatfs_parse::LfnAccum>::add_lfn_entry` | fatfs:/ | 9604 | 8196 |
| `fatfs_parse::dir_walk::scan_sector_for_name` | fatfs:/ | 6477 | 6991 |
| `compiler_builtins::mem::memcpy` | /system/tests/fixtures/programs/fsbench | | 3456 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 1992 | 3075 |
| `<fatfs_parse::LfnAccum>::matches` | fatfs:/ | 2571 | 2574 |
| `compiler_builtins::mem::memcpy` | vfsd | | 2484 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | 2352 |
| `fatfs_parse::utf8_step` | fatfs:/ | 2100 | 1620 |
| `memcpy` | fatfs:/ | 1661 | 102 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 1512 | |
| `<fatfs::charge::ChargedPages as fs_session::page::PageStore>::page` | fatfs:/ | 1431 | 887 |
| `memset` | /system/tests/fixtures/programs/fsbench | 260 | 1299 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 498 | 996 |
| `compiler_builtins::mem::memcpy` | kernel | | 891 |
| `memcpy` | /system/tests/fixtures/programs/fsbench | 874 | 32 |
| `std::sys::fs::seraph::walk_components` | /system/tests/fixtures/programs/fsbench | 848 | 858 |
| `kernel::syscall::dispatch` | kernel | 533 | 844 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 664 | 830 |
| `<kernel::cap::registry::CSpaceRegistry>::entry` | kernel | 609 | 796 |
| `<fatfs::cache::PageCache>::lookup_cached` | fatfs:/ | 735 | 770 |
| `<kernel::cap::registry::CSpaceRegistry>::slot` | kernel | 645 | 763 |
| `<kernel::cap::slot::SlotLink>::set` | kernel | 714 | 721 |
| `kernel::syscall::pin_checked` | kernel | 532 | 703 |
| `std::sys::alloc::seraph::alloc` | fatfs:/ | 660 | 486 |
| `memset` | vfsd | 88 | 651 |
| `kernel::arch::current::speculation::index_mask` | kernel | 638 | 647 |
| `memcpy` | vfsd | 630 | 26 |
| `namespace_protocol::walk_answer::<fatfs::backend::FatfsBackend>` | fatfs:/ | 588 | 567 |
| `<kernel::cap::registry::CSpaceRegistry>::lookup` | kernel | 585 | 549 |
| 593 functions below 570 each |  | 27669 | 30029 |

<!-- path-account: end -->

---

## Summarized By

[core/kernel/README.md](../README.md), [Kernel Hot-Path Instruction Account](hot-path-account.md)
