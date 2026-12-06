# Kernel Hot-Path Instruction Account

Where the instructions of each kernel benchmark's measured path go, function by function, on
x86_64 and riscv64 in the dev and release profiles, and the ranked cuts drawn from it.

---

## What the Account Measures

Each row of ktest's bench-only image (`--ktest-bench-only`) measures one path from user mode
back to user mode: a counter read in ktest, the syscalls, traps and switches the benchmark
makes, and the closing counter read. Under QEMU's icount the counter advances by one per
instruction, so the benchmark's sample is that path's instruction count, and the benchmark
cell gates it ([docs/testing.md](../../../docs/testing.md) § Gating).

The account boots the image at one CPU under icount with a QEMU plugin that counts every
instruction the guest runs, and attributes every instruction between each pair of counter reads
to a function. A window whose instructions differ from the sample the benchmark recorded, or a
p50 outside the gate's band of the reference boot's, fails the run, so each table below sums to
the count the benchmark cell sees for that tree and profile. The method, its checks and its
limits are in [xtask/README.md](../../../xtask/README.md) § `cargo xtask path-account`. The
ubench and fsbench rows, whose paths cross the kernel and several processes, are accounted the
same way in [hot-path-account-userspace.md](hot-path-account-userspace.md).

An x86_64 `rep` string instruction counts once per iteration under icount, in the benchmark
and in the account alike. A `memset` or `memcpy` row on x86_64 is therefore the iterations
of one `rep stos` or `rep movs` (about one per 8 bytes): hardware retires it as a few
instructions but performs the same stores. riscv64 runs `compiler_builtins`' word loops,
whose rows are instructions on hardware too.

## Regenerating It

The generated block below is written by `cargo xtask path-account write` from the result files
of `cargo xtask path-account trace`, one per architecture and profile; the commands that
regenerate one configuration are in [xtask/README.md](../../../xtask/README.md)
§ `cargo xtask path-account`. The block's first table names, for each configuration, the head
of the tree it was taken at, the date, the QEMU version, and the reference it was checked
against. The block, and every figure the prose below draws from it, describe the tree at that
head, not `master`'s current one.

This section states when both hot-path accounts are regenerated, this one and
[hot-path-account-userspace.md](hot-path-account-userspace.md). A PR regenerates an account when
it uses it: when it claims a cut measured on the account, or adds a gated row to the harness the
account covers (ktest's rows here, ubench's and fsbench's in the userspace account). Such a PR
regenerates every configuration of that account, rewrites its block, and revises the prose where
its numbers moved. Both accounts are also regenerated once per release, in the release PR
([docs/conventions.md](../../../docs/conventions.md) § Release Production, step 3). No other PR
regenerates them, a change to a path their rows run included: the benchmark cell's icount
baselines catch a moved row in that PR's CI run
([docs/testing.md](../../../docs/testing.md) § Benchmarks). Between regenerations the
per-function figures drift from `master`'s, so a PR that ranks the next cut (§ Ranked Cuts)
regenerates the account first.

## Reading the Tables

- **Totals** gives each path's p50, split into the instructions run in ktest (user mode: the
  benchmark loop, the syscall stubs and the counter reads) and in the kernel.
- Each path's table lists its functions by their largest count in any configuration. A
  function is the innermost one the instruction's line tables name, inlined frames included,
  outside `core`, `alloc` and `compiler_builtins` and outside a primitive's methods, so a
  bounds check inlined from `core` counts in the kernel function that made it. Code no line
  table covers is named by its symbol: the assembly entry stubs (`syscall_entry`,
  `trap_entry`, `seraph_enter_from_user`, `__copy_user`), and `memcpy` and `memset`.
- The smallest rows of each path, below 3 instructions or below 1/200 of the path's largest
  row, fold into one closing row.
- An empty cell means the function ran no instruction in that configuration: inlined into its
  caller, or not on that architecture's path.

## Where the Instructions Go

The figures in this section are release, x86_64 / riscv64, unless marked dev, at the head the
block's first table names (§ Regenerating It).

### The Null Syscall

The null syscall (`SYS_SYSTEM_INFO` on a cheap query) is 143 / 184 instructions, 133 / 181 in
the kernel:

| Part | x86_64 | riscv64 | Functions |
|---|---:|---:|---|
| Entry and exit stubs | 70 | 97 | `syscall_entry`, `seraph_enter_from_user`; `trap_entry` |
| Finding this CPU's thread and diagnostic record | 3 | 4 | `read_percpu_ptr` of `PerCpuData::current` and `PerCpuData::diag` |
| Dispatch and result | 38 | 51 | `dispatch`, `dispatch_in_range`, `index_mask`, `mask_index`, `finish_syscall` |
| Return-to-user work test | 4 | 3 | `leave_syscall`, `read_percpu_u32` of `PerCpuData::return_work` |
| Diagnostic stamps | 4 | 3 | `stamp_syscall_entry` |
| The handler | 11 | 15 | `sys_system_info`, `TrapFrame::arg` |
| Functions below 5 each | 3 | 8 | `syscall_nr`, `note_cpu_syscall`, `TrapFrame::set_return`; on riscv64 also `TrapFrame::step_past_syscall`, `TrapFrame::instruction_pointer` |

The current thread and this CPU's diagnostic record are each one load relative to the per-CPU
pointer ([scheduling-internals.md](scheduling-internals.md#per-cpu-current-thread) § Per-CPU
Current Thread). The return to user mode tests this CPU's return-work word with one load and one
branch, 4 / 3 instructions when no work is pending; the stopped check, the reclaim and
sole-reference drains, upcall delivery and the wake-preemption decision run only when a producer
has set their bit ([scheduling-internals.md](scheduling-internals.md#return-work) § Return Work).

### Context Switch and IPC

On x86_64, a switch to a thread without port bindings stores the TSS I/O-bitmap offset past the
segment limit and writes no bitmap byte, and a switch to a bound thread copies its 8 KiB bitmap
only when the CPU's TSS does not already hold it at its generation (`gdt::load_iopb`;
[capability-internals.md](capability-internals.md) § IoPort Bindings). Once the TSS holds the
bound bench thread's bitmap, a row that switches twice (`ktest.ipc_round_trip`,
`ktest.notification_roundtrip`, `ktest.context_switch_pair`) spends 7 instructions in
`load_iopb` and copies nothing, so x86_64's context-switch pair, 1044, is below riscv64's 1281,
which has no bitmap.

A switch-in of a user thread makes its floating-point and vector state live
([scheduler.md](scheduler.md#what-gets-saved-and-restored) § What Gets Saved and Restored). On
x86_64 a switch between two user threads saves one and loads the other, the `fpu` rows of
`ktest.context_switch_pair` 52 instructions. On riscv64 a thread that has not used F, D or V has
the registers zeroed at its switch-in when they hold another thread's state (`fpu::scrub`, 39).
`ktest.context_switch_pair` and `ktest.notification_roundtrip` pair such a thread with one that
has used them, so each round trip zeroes the registers for the one and loads the other's area
(`restore_fp_from` 34, `restore_v_from` 17): the pair's `fpu` rows are 186 instructions.

A call finds the receiver its CPU parked on the endpoint through the endpoint's slot hint for that
CPU, two bits that name one slot of the CPU's parked-receiver table, and takes it when that slot's
queue word names the endpoint; a receiver's park finds its slot the same way, and writes the hint
when it takes another ([ipc-internals.md](ipc-internals.md) § Wait Queues). Either reads one slot
whichever slot names the endpoint, so the cost does not follow the order of the CPU's earlier parks
on other endpoints, which the machine's timing decides.

An IPC message is built in place in each thread's `ipc_msg`, and a rendezvous, a reply or a
fault delivery copies only its counted data words and capability slots, so no row zeroes or
moves a whole 576-byte `Message`. A server that replies and receives in one
`SYS_IPC_REPLY_RECV` (`ktest.ipc_round_trip words=0 server=reply_recv`) serves the empty round
trip in 2211 / 2568, against 2469 / 2781 for `SYS_IPC_REPLY` and then `SYS_IPC_RECV`: one kernel
entry and exit fewer per round trip.

On riscv64 `__copy_user` copies a run whose user and kernel pointers are both 8-byte aligned
in 64-byte blocks of eight loads and eight stores, then single words, and any other run in
bytes ([arch-interface.md](arch-interface.md) § `cpu` — `arch::current::cpu`); the IPC round
trip with seven words, the one whose payload passes the register words, copies it in 180
(`__copy_user_words`). `ktest.thread_read_mem_page` copies its page through the kernel's
direct map (`AddressSpace::copy_user_bytes`), not through `__copy_user`: 5162 of its 6285 are
`compiler_builtins`' `memcpy` on riscv64, against 1056 of 1984 in x86_64's `memcpy`.

### Other Rows

- `ktest.aspace_harvest_*`: the leaf walkers take their visitors as generic parameters, so
  the per-slot visit is a direct call, or inlined, with no retpoline thunk; the walk and its
  visitors are most of the 2699 / 4023 with all 32 pages accessed and the 2027 / 3967 with
  none, at `va=congruent`; 2699 / 3071 and 2027 / 2367 at `va=offset`.
- `ktest.thread_lifecycle`: 28614 / 46665. Its two kernel entropy draws (the TCB's random
  field, and the CSpace-id epoch redraw on free) take their bytes from the CPU's squeezed block
  ([entropy.md](entropy.md) § Draw API and consumers), 334 / 286 for both; the block's refill,
  three Keccak-f[1600] permutations, falls in one iteration of 17 and so outside the p50
  window. The kernel-stack paint at creation and the depth scan at teardown are 3460 / 4408:
  the paint's `fill_words` 2051 / 2566 (`rep stosq` counts once per word under icount; riscv64
  stores a line per iteration), and the scan, which reads one word per 64-byte line of the
  untouched span ([memory-internals.md](memory-internals.md) § Kernel Stack Depth), 1409 / 1842;
  and the zeroing of new and freed memory 7097 / 21325.

## Profile

The benchmark cell gates the release profile (opt-level 2, LTO, one codegen
unit), for its ktest rows, ubench and fsbench alike, so one rule states what the cell measures:
the build that runs on hardware. Dev (opt-level 2 with debug assertions and overflow checks,
without LTO) adds 10 % to 60 % to a path on x86_64 (the counter reads alone, `ktest.empty_window`,
are 13 against 6), unevenly, so a dev count does not predict
the release count and a cut ranked on dev is mis-ranked:

| Path (x86_64) | Dev | Release | Dev / release |
|---|---:|---:|---:|
| `ktest.null_syscall_roundtrip` | 166 | 143 | 1.16 |
| `ktest.ipc_round_trip words=0` | 3953 | 2469 | 1.60 |
| `ktest.notification_roundtrip` | 3241 | 2298 | 1.41 |
| `ktest.cap_info_lookup` | 402 | 287 | 1.40 |
| `ktest.mem_map_unmap` | 2271 | 1657 | 1.37 |
| `ktest.aspace_harvest_all_accessed pages=32 va=congruent` | 2980 | 2699 | 1.10 |
| `ktest.thread_lifecycle` | 39201 | 28614 | 1.37 |
| `ktest.context_switch_pair` | 1437 | 1044 | 1.38 |
| `ktest.tlb_shootdown_unmap` | 847 | 588 | 1.44 |

Dev's excess is debug assertions (`debug_assert_kernel_entry_flags`, `read_rflags`), overflow
checks, and calls that LTO inlines in release. The accepted cost is that a
regression only dev runs (a debug assertion added to a hot path) is not gated; it costs nothing
on hardware, and the functional cells still build and boot dev. The cell's icount baselines and
the host-mode bands are taken on the release build
([docs/testing.md](../../../docs/testing.md) § Benchmarks).

## Ranked Cuts

Every cut on the list is taken or declined, so the table is a record: it gives each cut in the
order its PR merged, with the saving measured when it was taken or declined, in the unit its
figure names. The next cuts are ranked, before any is taken, on both accounts regenerated for
them (§ Regenerating It), by the instructions each removes from the gated rows of both. Each cut
is its own Issue, under #1531. A design change goes to the maintainer as a pick: #1548, #1549
and #1550 were approved before their Issues were filed, and #1695 before it was built; a local
cut needs no pick. Each reports the host-mode figure under KVM beside its counts, and a cut that
saves instructions but costs time is not taken.

| Cut | Kind | Saving (release, x86_64 / riscv64) |
|---|---|---|
| #1541: build IPC messages in place, copying only the valid words (taken: PR #1567) | local | 384 / 1570 per IPC round trip, measured |
| #1548: test the return-to-user work with one per-CPU word (taken: PR #1574) | design | 51 / 65 per null syscall, measured |
| #1549: dispatch syscalls through one masked table index (not taken: PR #1576 kept the `match`, built from one list) | design | about 50 / 30 per syscall; measured 7 / 6 per null syscall, and about 10 cycles slower on x86_64 under KVM |
| #1540: copy user memory a word at a time on riscv64 (taken: PR #1657) | local | none / 27404 on `thread_read_mem_page`, 1381 on IPC with 7 words, measured; no riscv64 KVM host or hardware for a host-mode figure |
| #1542: monomorphise the page-table leaf walker's visitor (taken: PR #1657) | local | 1585 / 1314 per harvest of 32 pages, measured; 4334 to 1239 cycles on x86_64 under KVM |
| #1550: serve small kernel entropy draws from one squeezed block (taken: PR #1656) | design | 25618 / 25185 per thread lifecycle, measured; 17479 to 14321 cycles on x86_64 under KVM |
| #1543: scan kernel stacks a line at a time, and paint them with wider stores (taken: PR #1660) | local | 4632 / 11391 per thread lifecycle, measured; 14284 to 13498 cycles on x86_64 under KVM |
| #1695: find a parked receiver's slot through a per-CPU hint in the endpoint, with no scan (taken: PR #1709) | design | 13 / 13 per IPC round trip, measured (`ubench.ipc_rt` 13 / 13 to 16); no change resolved on x86_64 under KVM, a median p50 of 3063 cycles before and after |

Not taken:

- The zeroing of memory on retype and free (most of `ktest.thread_lifecycle`'s `memset`):
  it is what keeps one owner's data from the next, and the account shows no excess in it.
- The entry and exit stubs (70 / 97 per syscall): they save and restore the full trap frame,
  which faults, upcalls and the debugger read; a syscall-only frame changes that contract for a
  saving the account does not yet bound, and is not on this list.

## Account

<!-- path-account: begin; generated by cargo xtask path-account write -->

| Configuration | Head | Taken | QEMU | Checked against |
|---|---|---|---|---|
| x86_64 dev | `78dbd8c396b9` | 2026-12-06 | QEMU emulator version 11.1.3 | 1 icount boot(s) of the image without debuginfo |
| x86_64 release | `78dbd8c396b9` | 2026-12-06 | QEMU emulator version 11.1.3 | 1 icount boot(s) of the image without debuginfo |
| riscv64 dev | `78dbd8c396b9` | 2026-12-06 | QEMU emulator version 11.1.3 | 1 icount boot(s) of the image without debuginfo |
| riscv64 release | `78dbd8c396b9` | 2026-12-06 | QEMU emulator version 11.1.3 | 1 icount boot(s) of the image without debuginfo |

#### Totals

| Path | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `ktest.null_syscall_roundtrip cpus=1` | all | 166 | 143 | 203 | 184 |
| `ktest.null_syscall_roundtrip cpus=1` | ktest | 17 | 10 | 9 | 3 |
| `ktest.null_syscall_roundtrip cpus=1` | kernel | 149 | 133 | 194 | 181 |
| `ktest.ipc_round_trip words=0 cpus=1` | all | 3953 | 2469 | 5171 | 2781 |
| `ktest.ipc_round_trip words=0 cpus=1` | ktest | 643 | 104 | 1420 | 78 |
| `ktest.ipc_round_trip words=0 cpus=1` | kernel | 3310 | 2365 | 3751 | 2703 |
| `ktest.ipc_round_trip words=1 cpus=1` | all | 4125 | 2607 | 5492 | 3160 |
| `ktest.ipc_round_trip words=1 cpus=1` | ktest | 705 | 151 | 1574 | 238 |
| `ktest.ipc_round_trip words=1 cpus=1` | kernel | 3420 | 2456 | 3918 | 2922 |
| `ktest.ipc_round_trip words=6 cpus=1` | all | 4272 | 2670 | 5643 | 3173 |
| `ktest.ipc_round_trip words=6 cpus=1` | ktest | 753 | 161 | 1620 | 228 |
| `ktest.ipc_round_trip words=6 cpus=1` | kernel | 3519 | 2509 | 4023 | 2945 |
| `ktest.ipc_round_trip words=7 cpus=1` | all | 4555 | 2953 | 5776 | 3252 |
| `ktest.ipc_round_trip words=7 cpus=1` | ktest | 911 | 280 | 1672 | 234 |
| `ktest.ipc_round_trip words=7 cpus=1` | kernel | 3644 | 2673 | 4104 | 3018 |
| `ktest.ipc_round_trip words=16 cpus=1` | all | 5176 | 3272 | 6115 | 3447 |
| `ktest.ipc_round_trip words=16 cpus=1` | ktest | 1235 | 302 | 1978 | 396 |
| `ktest.ipc_round_trip words=16 cpus=1` | kernel | 3941 | 2970 | 4137 | 3051 |
| `ktest.ipc_round_trip words=64 cpus=1` | all | 8488 | 5276 | 8473 | 5037 |
| `ktest.ipc_round_trip words=64 cpus=1` | ktest | 2963 | 722 | 3614 | 1264 |
| `ktest.ipc_round_trip words=64 cpus=1` | kernel | 5525 | 4554 | 4859 | 3773 |
| `ktest.ipc_round_trip words=0 fpu=both cpus=1` | all | 3958 | 2474 | 5359 | 2953 |
| `ktest.ipc_round_trip words=0 fpu=both cpus=1` | ktest | 648 | 109 | 1426 | 84 |
| `ktest.ipc_round_trip words=0 fpu=both cpus=1` | kernel | 3310 | 2365 | 3933 | 2869 |
| `ktest.ipc_round_trip words=0 server=reply_recv cpus=1` | all | 3630 | 2211 | 4900 | 2568 |
| `ktest.ipc_round_trip words=0 server=reply_recv cpus=1` | ktest | 639 | 101 | 1418 | 77 |
| `ktest.ipc_round_trip words=0 server=reply_recv cpus=1` | kernel | 2991 | 2110 | 3482 | 2491 |
| `ktest.ipc_round_trip words=0 aspace=same cpus=1` | all | 3616 | 2405 | 4553 | 2826 |
| `ktest.ipc_round_trip words=0 aspace=same cpus=1` | ktest | 331 | 60 | 716 | 45 |
| `ktest.ipc_round_trip words=0 aspace=same cpus=1` | kernel | 3271 | 2331 | 3825 | 2769 |
| `ktest.ipc_round_trip words=0 aspace=same cpus=1` | other | 14 | 14 | 12 | 12 |
| `ktest.ipc_round_trip words=0 aspace=cross cpus=1` | all | 3738 | 2461 | 4813 | 3028 |
| `ktest.ipc_round_trip words=0 aspace=cross cpus=1` | ktest | 331 | 60 | 716 | 45 |
| `ktest.ipc_round_trip words=0 aspace=cross cpus=1` | kernel | 3393 | 2387 | 4085 | 2971 |
| `ktest.ipc_round_trip words=0 aspace=cross cpus=1` | other | 14 | 14 | 12 | 12 |
| `ktest.ipc_round_trip words=0 iopb=none cpus=1` | all | 3687 | 2285 | | |
| `ktest.ipc_round_trip words=0 iopb=none cpus=1` | ktest | 636 | 87 | | |
| `ktest.ipc_round_trip words=0 iopb=none cpus=1` | kernel | 3051 | 2198 | | |
| `ktest.notification_roundtrip cpus=1` | all | 3241 | 2298 | 3788 | 2831 |
| `ktest.notification_roundtrip cpus=1` | ktest | 46 | 46 | 34 | 32 |
| `ktest.notification_roundtrip cpus=1` | kernel | 3195 | 2252 | 3754 | 2799 |
| `ktest.cap_create_delete cpus=1` | all | 1974 | 1507 | 2361 | 1964 |
| `ktest.cap_create_delete cpus=1` | ktest | 23 | 19 | 15 | 13 |
| `ktest.cap_create_delete cpus=1` | kernel | 1951 | 1488 | 2346 | 1951 |
| `ktest.cap_info_lookup cpus=1` | all | 402 | 287 | 451 | 400 |
| `ktest.cap_info_lookup cpus=1` | ktest | 19 | 12 | 9 | 3 |
| `ktest.cap_info_lookup cpus=1` | kernel | 383 | 275 | 442 | 397 |
| `ktest.mem_map_unmap cpus=1` | all | 2271 | 1657 | 2543 | 2101 |
| `ktest.mem_map_unmap cpus=1` | ktest | 31 | 30 | 23 | 21 |
| `ktest.mem_map_unmap cpus=1` | kernel | 2240 | 1627 | 2520 | 2080 |
| `ktest.mem_protect_pair va=congruent cpus=1` | all | 1738 | 1395 | 2047 | 1663 |
| `ktest.mem_protect_pair va=congruent cpus=1` | ktest | 30 | 31 | 23 | 21 |
| `ktest.mem_protect_pair va=congruent cpus=1` | kernel | 1708 | 1364 | 2024 | 1642 |
| `ktest.mem_protect_pair va=offset cpus=1` | all | 1738 | 1395 | 1995 | 1615 |
| `ktest.mem_protect_pair va=offset cpus=1` | ktest | 30 | 31 | 23 | 21 |
| `ktest.mem_protect_pair va=offset cpus=1` | kernel | 1708 | 1364 | 1972 | 1594 |
| `ktest.aspace_harvest_all_accessed pages=32 va=congruent cpus=1` | all | 2980 | 2699 | 4441 | 4023 |
| `ktest.aspace_harvest_all_accessed pages=32 va=congruent cpus=1` | ktest | 20 | 13 | 11 | 7 |
| `ktest.aspace_harvest_all_accessed pages=32 va=congruent cpus=1` | kernel | 2960 | 2686 | 4430 | 4016 |
| `ktest.aspace_harvest_none_accessed pages=32 va=congruent cpus=1` | all | 2308 | 2027 | 4403 | 3967 |
| `ktest.aspace_harvest_none_accessed pages=32 va=congruent cpus=1` | ktest | 20 | 13 | 11 | 7 |
| `ktest.aspace_harvest_none_accessed pages=32 va=congruent cpus=1` | kernel | 2288 | 2014 | 4392 | 3960 |
| `ktest.aspace_harvest_all_accessed pages=32 va=offset cpus=1` | all | 2980 | 2699 | 3443 | 3071 |
| `ktest.aspace_harvest_all_accessed pages=32 va=offset cpus=1` | ktest | 20 | 13 | 11 | 7 |
| `ktest.aspace_harvest_all_accessed pages=32 va=offset cpus=1` | kernel | 2960 | 2686 | 3432 | 3064 |
| `ktest.aspace_harvest_none_accessed pages=32 va=offset cpus=1` | all | 2308 | 2027 | 2739 | 2367 |
| `ktest.aspace_harvest_none_accessed pages=32 va=offset cpus=1` | ktest | 20 | 13 | 11 | 7 |
| `ktest.aspace_harvest_none_accessed pages=32 va=offset cpus=1` | kernel | 2288 | 2014 | 2728 | 2360 |
| `ktest.fault_round_trip placement=same leg=delivery cpus=1` | all | 2128 | 1339 | 3140 | 1757 |
| `ktest.fault_round_trip placement=same leg=delivery cpus=1` | ktest | 425 | 164 | 1129 | 316 |
| `ktest.fault_round_trip placement=same leg=delivery cpus=1` | kernel | 1703 | 1175 | 2011 | 1441 |
| `ktest.fault_round_trip placement=same leg=handler cpus=1` | all | 1461 | 1096 | 1614 | 1326 |
| `ktest.fault_round_trip placement=same leg=handler cpus=1` | ktest | 48 | 45 | 30 | 28 |
| `ktest.fault_round_trip placement=same leg=handler cpus=1` | kernel | 1413 | 1051 | 1584 | 1298 |
| `ktest.fault_round_trip placement=same leg=resume cpus=1` | all | 1740 | 1177 | 2150 | 1353 |
| `ktest.fault_round_trip placement=same leg=resume cpus=1` | ktest | 204 | 55 | 331 | 51 |
| `ktest.fault_round_trip placement=same leg=resume cpus=1` | kernel | 1536 | 1122 | 1819 | 1302 |
| `ktest.fault_round_trip placement=same leg=total cpus=1` | all | 5329 | 3612 | 6904 | 4436 |
| `ktest.fault_round_trip placement=same leg=total cpus=1` | ktest | 677 | 264 | 1490 | 395 |
| `ktest.fault_round_trip placement=same leg=total cpus=1` | kernel | 4652 | 3348 | 5414 | 4041 |
| `ktest.thread_lifecycle cpus=1` | all | 39201 | 28614 | 55455 | 46665 |
| `ktest.thread_lifecycle cpus=1` | ktest | 84 | 83 | 69 | 67 |
| `ktest.thread_lifecycle cpus=1` | kernel | 39117 | 28531 | 55386 | 46598 |
| `ktest.context_switch_pair cpus=1` | all | 1437 | 1044 | 1677 | 1281 |
| `ktest.context_switch_pair cpus=1` | ktest | 23 | 16 | 13 | 7 |
| `ktest.context_switch_pair cpus=1` | kernel | 1414 | 1028 | 1664 | 1274 |
| `ktest.context_switch_pair iopb=none cpus=1` | all | 1433 | 1040 | | |
| `ktest.context_switch_pair iopb=none cpus=1` | ktest | 23 | 16 | | |
| `ktest.context_switch_pair iopb=none cpus=1` | kernel | 1410 | 1024 | | |
| `ktest.context_switch_pair iopb=bound cpus=1` | all | 1437 | 1044 | | |
| `ktest.context_switch_pair iopb=bound cpus=1` | ktest | 23 | 16 | | |
| `ktest.context_switch_pair iopb=bound cpus=1` | kernel | 1414 | 1028 | | |
| `ktest.thread_read_mem_page cpus=1` | all | 2447 | 1984 | 6550 | 6285 |
| `ktest.thread_read_mem_page cpus=1` | ktest | 23 | 18 | 12 | 8 |
| `ktest.thread_read_mem_page cpus=1` | kernel | 2424 | 1966 | 6538 | 6277 |
| `ktest.event_post_recv cpus=1` | all | 769 | 610 | 909 | 753 |
| `ktest.event_post_recv cpus=1` | ktest | 26 | 26 | 18 | 16 |
| `ktest.event_post_recv cpus=1` | kernel | 743 | 584 | 891 | 737 |
| `ktest.wait_set_cycle cpus=1` | all | 4471 | 3299 | 5195 | 4210 |
| `ktest.wait_set_cycle cpus=1` | ktest | 38 | 37 | 33 | 29 |
| `ktest.wait_set_cycle cpus=1` | kernel | 4433 | 3262 | 5162 | 4181 |
| `ktest.tlb_shootdown_unmap cpus=1` | all | 847 | 588 | 922 | 771 |
| `ktest.tlb_shootdown_unmap cpus=1` | ktest | 20 | 12 | 10 | 7 |
| `ktest.tlb_shootdown_unmap cpus=1` | kernel | 827 | 576 | 912 | 764 |
| `ktest.tlb_reach pages=16 cpus=1` | all | 2063 | 2056 | 2312 | 2309 |
| `ktest.tlb_reach pages=16 cpus=1` | ktest | 2063 | 2056 | 2312 | 2309 |
| `ktest.tlb_reach pages=64 cpus=1` | all | 2063 | 2056 | 2312 | 2309 |
| `ktest.tlb_reach pages=64 cpus=1` | ktest | 2063 | 2056 | 2312 | 2309 |
| `ktest.tlb_reach pages=256 cpus=1` | all | 2063 | 2056 | 2312 | 2309 |
| `ktest.tlb_reach pages=256 cpus=1` | ktest | 2063 | 2056 | 2312 | 2309 |
| `ktest.tlb_reach pages=1024 cpus=1` | all | 2063 | 2056 | 2312 | 2309 |
| `ktest.tlb_reach pages=1024 cpus=1` | ktest | 2063 | 2056 | 2312 | 2309 |
| `ktest.tlb_reach pages=4096 cpus=1` | all | 2063 | 2056 | 2312 | 2309 |
| `ktest.tlb_reach pages=4096 cpus=1` | ktest | 2063 | 2056 | 2312 | 2309 |
| `ktest.empty_window cpus=1` | all | 13 | 6 | 7 | 1 |
| `ktest.empty_window cpus=1` | ktest | 13 | 6 | 7 | 1 |

#### `ktest.null_syscall_roundtrip cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 62 | 62 | | |
| `kernel::syscall::dispatch` | kernel | 12 | 19 | 32 | 32 |
| `kernel::syscall::sysinfo::sys_system_info` | kernel | 10 | 9 | 14 | 14 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 9 | | | |
| `kernel::syscall::dispatch_in_range` | kernel | 8 | 9 | 9 | 9 |
| `seraph_enter_from_user` | kernel | 8 | 8 | | |
| `bench::arch::current::cycles` | ktest | 7 | 6 | 1 | 1 |
| `kernel::arch::current::speculation::index_mask` | kernel | 6 | 6 | 6 | 6 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 6 | 4 | 5 | 3 |
| `<bench::counters::Counters>::read` | ktest | 6 | | 6 | |
| `kernel::syscall::leave_syscall` | kernel | 5 | 3 | 5 | 2 |
| `<kernel::arch::current::trap_frame::TrapFrame>::step_past_syscall` | kernel | | | 4 | 4 |
| `kernel::sched::this_cpu_diag` | kernel | 4 | | 3 | |
| `syscall::arch::current::syscall2` | ktest | 4 | 4 | 2 | 2 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 2 | 2 | 2 | 3 |
| 13 functions below 3 each |  | 17 | 11 | 17 | 11 |

#### `ktest.ipc_round_trip words=0 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 686 | |
| `memset` | ktest | 170 | | 428 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 291 | 291 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 226 | 146 | 254 | 170 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | 186 | | |
| `memcpy` | ktest | 160 | | 4 | |
| `<ipc::IpcMessage>::from_delivery` | ktest | 128 | | 134 | |
| `kernel::syscall::pin_checked` | kernel | 84 | 84 | 116 | 90 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 100 | 101 | 102 | 68 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 98 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 60 | 35 | 90 | 38 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 70 | 22 | 81 | 46 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 30 | 28 | 76 | 21 |
| `<ipc::IpcMessage>::stage_send` | ktest | 74 | | 70 | |
| `kernel::sched::enqueue_and_wake_at` | kernel | 39 | 38 | 69 | 32 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 65 | 54 | 55 | 41 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 53 | 58 | 34 | 35 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 30 | 37 | 55 | 55 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 40 | 24 | 50 | 50 |
| `kernel::percpu::per_cpu_ptr` | kernel | 44 | 12 | 22 | |
| `kernel::sched::mark_dispatched` | kernel | 38 | 16 | 44 | 18 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `kernel::ipc::endpoint::endpoint_recv` | kernel | 29 | 17 | 39 | 21 |
| `kernel::syscall::dispatch_in_range` | kernel | 25 | 33 | 35 | 39 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 15 | 13 | 35 | 37 |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | 37 | 31 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 36 | 28 |
| `kernel::sched::lock_for_wake` | kernel | 24 | 14 | 36 | 21 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 34 | 24 | 34 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::ipc::endpoint::bind_next_sender` | kernel | 21 | 17 | 33 | 33 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 30 | 32 |
| `memcpy` | kernel | 32 | 32 | 4 | 4 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 25 | 10 | 31 | 8 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::syscall::finish_syscall_work` | kernel | 17 | 18 | 18 | 30 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| `kernel::sched::running_thread_stopped` | kernel | 18 | 11 | 28 | 6 |
| `kernel::syscall::ipc::deposit_reply` | kernel | 28 | 15 | 27 | 15 |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 27 | 22 | 28 | 22 |
| `<kernel::ipc::recv_park::RecvQueue>::push` | kernel | 24 | 3 | 27 | 2 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 27 | | | |
| `kernel::ipc::upcall::deliver` | kernel | 14 | | 27 | 22 |
| `ipc::ipc_call_timeout` | ktest | 18 | 26 | 20 | 18 |
| 214 functions below 25 each |  | 1404 | 927 | 1342 | 909 |

#### `ktest.ipc_round_trip words=1 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 798 | 112 |
| `memset` | ktest | 170 | | 428 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 291 | 291 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 226 | 146 | 254 | 170 |
| `memcpy` | ktest | 194 | 34 | 8 | 4 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | 186 | | |
| `compiler_builtins::mem::memcpy` | kernel | | | 64 | 177 |
| `<ipc::IpcMessage>::from_delivery` | ktest | 148 | | 154 | |
| `kernel::syscall::pin_checked` | kernel | 84 | 84 | 116 | 90 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 100 | 101 | 102 | 68 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 98 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 60 | 35 | 90 | 38 |
| `<ipc::IpcMessage>::stage_send` | ktest | 82 | | 88 | |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 70 | 22 | 81 | 46 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 30 | 28 | 76 | 21 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 39 | 38 | 69 | 32 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 68 | 56 | 55 | 41 |
| `memcpy` | kernel | 33 | 67 | 4 | 8 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 53 | 58 | 34 | 35 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `ipc::ipc_reply` | ktest | 5 | 30 | 6 | 56 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 30 | 37 | 55 | 55 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 40 | 24 | 50 | 50 |
| `kernel::syscall::ipc::read_data_words` | kernel | 36 | 12 | 50 | 14 |
| `kernel::percpu::per_cpu_ptr` | kernel | 44 | 12 | 22 | |
| `kernel::sched::mark_dispatched` | kernel | 38 | 16 | 44 | 18 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `kernel::ipc::endpoint::endpoint_recv` | kernel | 29 | 17 | 39 | 21 |
| `kernel::syscall::dispatch_in_range` | kernel | 25 | 33 | 35 | 39 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 15 | 13 | 35 | 37 |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | 37 | 31 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 36 | 28 |
| `kernel::sched::lock_for_wake` | kernel | 24 | 14 | 36 | 21 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 34 | 24 | 34 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::ipc::endpoint::bind_next_sender` | kernel | 21 | 17 | 33 | 33 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 30 | 32 |
| `ipc::ipc_call_timeout` | ktest | 18 | 32 | 20 | 27 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 25 | 10 | 31 | 8 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::syscall::finish_syscall_work` | kernel | 17 | 18 | 18 | 30 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 28 | 25 | 29 | 25 |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| `kernel::sched::running_thread_stopped` | kernel | 18 | 11 | 28 | 6 |
| `kernel::syscall::ipc::deposit_reply` | kernel | 28 | 15 | 27 | 15 |
| `<kernel::ipc::recv_park::RecvQueue>::push` | kernel | 24 | 3 | 27 | 2 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 27 | | | |
| `kernel::ipc::upcall::deliver` | kernel | 14 | | 27 | 22 |
| 221 functions below 27 each |  | 1468 | 943 | 1388 | 909 |

#### `ktest.ipc_round_trip words=6 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 792 | 102 |
| `memset` | ktest | 170 | | 428 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 291 | 291 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 226 | 146 | 254 | 170 |
| `memcpy` | ktest | 204 | 44 | 8 | 4 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | 186 | | |
| `compiler_builtins::mem::memcpy` | kernel | | | 61 | 162 |
| `<ipc::IpcMessage>::from_delivery` | ktest | 148 | | 156 | |
| `<ipc::IpcMessage>::stage_send` | ktest | 120 | | 138 | |
| `kernel::syscall::ipc::read_data_words` | kernel | 92 | 12 | 120 | 14 |
| `kernel::syscall::pin_checked` | kernel | 84 | 84 | 116 | 90 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 100 | 101 | 102 | 68 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 98 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 60 | 35 | 90 | 38 |
| `memcpy` | kernel | 38 | 82 | 4 | 8 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 70 | 22 | 81 | 46 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 30 | 28 | 76 | 21 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 39 | 38 | 69 | 32 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 68 | 56 | 55 | 41 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 53 | 58 | 34 | 35 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `ipc::ipc_reply` | ktest | 5 | 30 | 6 | 56 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 30 | 37 | 55 | 55 |
| `<kernel::arch::current::trap_frame::TrapFrame>::set_msg_regs` | kernel | 52 | 46 | 52 | 46 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 40 | 24 | 50 | 50 |
| `kernel::percpu::per_cpu_ptr` | kernel | 44 | 12 | 22 | |
| `kernel::sched::mark_dispatched` | kernel | 38 | 16 | 44 | 18 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `kernel::ipc::endpoint::endpoint_recv` | kernel | 29 | 17 | 39 | 21 |
| `kernel::syscall::dispatch_in_range` | kernel | 25 | 33 | 35 | 39 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 15 | 13 | 35 | 37 |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | 37 | 31 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 36 | 28 |
| `kernel::sched::lock_for_wake` | kernel | 24 | 14 | 36 | 21 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 34 | 24 | 34 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::ipc::endpoint::bind_next_sender` | kernel | 21 | 17 | 33 | 33 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 30 | 32 |
| `ipc::ipc_call_timeout` | ktest | 18 | 32 | 20 | 27 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 25 | 10 | 31 | 8 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::syscall::finish_syscall_work` | kernel | 17 | 18 | 18 | 30 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 28 | 25 | 29 | 25 |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| `kernel::sched::running_thread_stopped` | kernel | 18 | 11 | 28 | 6 |
| `kernel::syscall::ipc::deposit_reply` | kernel | 28 | 15 | 27 | 15 |
| 223 functions below 28 each |  | 1519 | 938 | 1428 | 925 |

#### `ktest.ipc_round_trip words=7 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 686 | |
| `memset` | ktest | 170 | | 428 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 291 | 291 |
| `<ipc::IpcMessage>::from_delivery` | ktest | 256 | | 262 | |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 226 | 146 | 254 | 170 |
| `__copy_user_fault_start` | kernel | 228 | 228 | | |
| `<ipc::IpcMessage>::stage_send` | ktest | 214 | | 194 | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | 186 | | |
| `__copy_user_words` | kernel | | | 180 | 180 |
| `memcpy` | ktest | 160 | | 4 | |
| `kernel::syscall::pin_checked` | kernel | 84 | 84 | 116 | 90 |
| `ipc::ipc_call_timeout` | ktest | 18 | 106 | 20 | 91 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 100 | 101 | 102 | 68 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 98 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 60 | 35 | 90 | 38 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 70 | 22 | 81 | 46 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 30 | 28 | 76 | 21 |
| `ipc::ipc_reply` | ktest | 5 | 70 | 6 | 72 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 39 | 38 | 69 | 32 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 68 | 56 | 55 | 41 |
| `compiler_builtins::mem::memcpy` | kernel | | | 66 | 65 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 53 | 58 | 34 | 35 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 30 | 37 | 55 | 55 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 40 | 24 | 50 | 50 |
| `ipc::ipc_recv_timeout` | ktest | 14 | 47 | 15 | 31 |
| `kernel::percpu::per_cpu_ptr` | kernel | 44 | 12 | 22 | |
| `kernel::sched::mark_dispatched` | kernel | 38 | 16 | 44 | 18 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `kernel::syscall::dispatch_in_range` | kernel | 25 | 33 | 35 | 41 |
| `kernel::ipc::endpoint::endpoint_recv` | kernel | 29 | 17 | 39 | 21 |
| `memcpy` | kernel | 39 | 39 | 4 | 4 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 15 | 13 | 35 | 37 |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | 37 | 31 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 36 | 28 |
| `kernel::sched::lock_for_wake` | kernel | 24 | 14 | 36 | 21 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 34 | 24 | 34 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::ipc::endpoint::bind_next_sender` | kernel | 21 | 17 | 33 | 33 |
| `__copy_user` | kernel | 12 | 12 | 32 | 32 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 30 | 32 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 25 | 10 | 31 | 8 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::syscall::finish_syscall_work` | kernel | 17 | 18 | 18 | 30 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 28 | 25 | 29 | 25 |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| `kernel::sched::running_thread_stopped` | kernel | 18 | 11 | 28 | 6 |
| `kernel::syscall::ipc::deposit_reply` | kernel | 28 | 15 | 27 | 15 |
| 225 functions below 28 each |  | 1533 | 965 | 1449 | 946 |

#### `ktest.ipc_round_trip words=16 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 686 | |
| `__copy_user_fault_start` | kernel | 516 | 516 | | |
| `memset` | ktest | 170 | | 428 | |
| `<ipc::IpcMessage>::from_delivery` | ktest | 418 | | 424 | |
| `<ipc::IpcMessage>::stage_send` | ktest | 376 | | 338 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 291 | 291 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 226 | 146 | 254 | 170 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | 186 | | |
| `ipc::ipc_call_timeout` | ktest | 18 | 118 | 20 | 172 |
| `__copy_user_block_start` | kernel | | | 160 | 160 |
| `memcpy` | ktest | 160 | | 4 | |
| `ipc::ipc_reply` | ktest | 5 | 87 | 6 | 126 |
| `kernel::syscall::pin_checked` | kernel | 84 | 84 | 116 | 90 |
| `compiler_builtins::mem::memcpy` | kernel | | | 111 | 110 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 100 | 101 | 102 | 68 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 98 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 60 | 35 | 90 | 38 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 70 | 22 | 81 | 46 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 30 | 28 | 76 | 21 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 39 | 38 | 69 | 32 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 68 | 56 | 55 | 41 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 53 | 58 | 34 | 35 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `ipc::ipc_recv_timeout` | ktest | 14 | 40 | 15 | 58 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 30 | 37 | 55 | 55 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 40 | 24 | 50 | 50 |
| `memcpy` | kernel | 48 | 48 | 4 | 4 |
| `kernel::percpu::per_cpu_ptr` | kernel | 44 | 12 | 22 | |
| `kernel::sched::mark_dispatched` | kernel | 38 | 16 | 44 | 18 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `kernel::syscall::dispatch_in_range` | kernel | 25 | 33 | 35 | 41 |
| `kernel::ipc::endpoint::endpoint_recv` | kernel | 29 | 17 | 39 | 21 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 15 | 13 | 35 | 37 |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | 37 | 31 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 36 | 28 |
| `kernel::sched::lock_for_wake` | kernel | 24 | 14 | 36 | 21 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 34 | 24 | 34 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::ipc::endpoint::bind_next_sender` | kernel | 21 | 17 | 33 | 33 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 30 | 32 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 25 | 10 | 31 | 8 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::syscall::finish_syscall_work` | kernel | 17 | 18 | 18 | 30 |
| 232 functions below 30 each |  | 1676 | 1038 | 1619 | 1043 |

#### `ktest.ipc_round_trip words=64 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `__copy_user_fault_start` | kernel | 2052 | 2052 | | |
| `<ipc::IpcMessage>::from_delivery` | ktest | 1282 | | 1290 | |
| `<ipc::IpcMessage>::stage_send` | ktest | 1240 | | 1106 | |
| `compiler_builtins::mem::memcpy` | ktest | | | 686 | |
| `__copy_user_block_start` | kernel | | | 640 | 640 |
| `ipc::ipc_call_timeout` | ktest | 18 | 328 | 20 | 606 |
| `memset` | ktest | 170 | | 428 | |
| `ipc::ipc_reply` | ktest | 5 | 231 | 6 | 414 |
| `compiler_builtins::mem::memcpy` | kernel | | | 351 | 350 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 291 | 291 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 226 | 146 | 254 | 170 |
| `ipc::ipc_recv_timeout` | ktest | 14 | 106 | 15 | 204 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | 186 | | |
| `memcpy` | ktest | 160 | | 4 | |
| `kernel::syscall::pin_checked` | kernel | 84 | 84 | 116 | 90 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 100 | 101 | 102 | 68 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 98 | 96 |
| `memcpy` | kernel | 96 | 96 | 4 | 4 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 60 | 35 | 90 | 38 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 70 | 22 | 81 | 46 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 30 | 28 | 76 | 21 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 39 | 38 | 69 | 32 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 68 | 56 | 56 | 42 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 53 | 58 | 34 | 35 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 30 | 37 | 55 | 55 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 40 | 24 | 50 | 50 |
| `kernel::percpu::per_cpu_ptr` | kernel | 44 | 12 | 22 | |
| `kernel::sched::mark_dispatched` | kernel | 38 | 16 | 44 | 18 |
| 251 functions below 42 each |  | 2110 | 1373 | 2201 | 1521 |

#### `ktest.ipc_round_trip words=0 fpu=both cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 686 | |
| `memset` | ktest | 170 | | 428 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 291 | 291 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 226 | 146 | 254 | 170 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | 186 | | |
| `memcpy` | ktest | 160 | | 4 | |
| `<ipc::IpcMessage>::from_delivery` | ktest | 128 | | 134 | |
| `kernel::syscall::pin_checked` | kernel | 84 | 84 | 116 | 90 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 100 | 101 | 102 | 68 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 98 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 60 | 35 | 90 | 38 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 70 | 22 | 81 | 46 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 30 | 28 | 76 | 21 |
| `<ipc::IpcMessage>::stage_send` | ktest | 74 | | 70 | |
| `kernel::sched::enqueue_and_wake_at` | kernel | 39 | 38 | 69 | 32 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 68 | 68 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 65 | 54 | 55 | 41 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 53 | 58 | 34 | 35 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 30 | 37 | 55 | 55 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 40 | 24 | 50 | 50 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 44 | 34 |
| `kernel::percpu::per_cpu_ptr` | kernel | 44 | 12 | 22 | |
| `kernel::sched::mark_dispatched` | kernel | 38 | 16 | 44 | 18 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `kernel::ipc::endpoint::endpoint_recv` | kernel | 29 | 17 | 39 | 21 |
| `kernel::syscall::dispatch_in_range` | kernel | 25 | 33 | 35 | 39 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 15 | 13 | 35 | 37 |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | 37 | 31 |
| `kernel::arch::current::fpu::save_v_to` | kernel | | | 36 | 36 |
| `kernel::sched::lock_for_wake` | kernel | 24 | 14 | 36 | 21 |
| `kernel::arch::current::fpu::restore_v_from` | kernel | | | 34 | 34 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 34 | 32 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 34 | 24 | 34 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::ipc::endpoint::bind_next_sender` | kernel | 21 | 17 | 33 | 33 |
| `memcpy` | kernel | 32 | 32 | 4 | 4 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 25 | 10 | 31 | 8 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::syscall::finish_syscall_work` | kernel | 17 | 18 | 18 | 30 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| `kernel::sched::running_thread_stopped` | kernel | 18 | 11 | 28 | 6 |
| `kernel::syscall::ipc::deposit_reply` | kernel | 28 | 15 | 27 | 15 |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 27 | 22 | 28 | 22 |
| `<kernel::ipc::recv_park::RecvQueue>::push` | kernel | 24 | 3 | 27 | 2 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 27 | | | |
| `kernel::ipc::upcall::deliver` | kernel | 14 | | 27 | 22 |
| `ipc::ipc_call_timeout` | ktest | 18 | 26 | 20 | 18 |
| 219 functions below 26 each |  | 1409 | 932 | 1380 | 937 |

#### `ktest.ipc_round_trip words=0 server=reply_recv cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 686 | |
| `memset` | ktest | 170 | | 428 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 194 | 194 |
| `memcpy` | ktest | 160 | | 4 | |
| `<ipc::IpcMessage>::from_delivery` | ktest | 128 | | 134 | |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 113 | 73 | 127 | 85 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 124 | 124 | | |
| `kernel::syscall::pin_checked` | kernel | 84 | 84 | 116 | 90 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 94 | 95 | 96 | 64 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 87 | 63 | 92 | 69 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 60 | 35 | 90 | 38 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 70 | 22 | 81 | 46 |
| `<ipc::IpcMessage>::stage_send` | ktest | 74 | | 70 | |
| `kernel::syscall::dispatch` | kernel | 24 | 38 | 66 | 64 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 65 | 54 | 55 | 41 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 28 | 26 | 63 | 17 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 50 | 58 | 32 | 35 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 34 | 40 | 52 | 50 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 40 | 24 | 50 | 50 |
| `kernel::sched::wake_passing` | kernel | 24 | 15 | 46 | 18 |
| `kernel::percpu::per_cpu_ptr` | kernel | 44 | 12 | 22 | |
| `kernel::sched::mark_dispatched` | kernel | 38 | 16 | 44 | 18 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 40 | 31 |
| `kernel::ipc::endpoint::endpoint_recv` | kernel | 32 | 19 | 39 | 22 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 37 | 23 | 34 | 20 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `kernel::sched::lock_for_wake` | kernel | 24 | 12 | 36 | 22 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 20 | 15 | 35 | 34 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 34 | 34 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 17 | 17 | 34 | 14 |
| `kernel::sched::flip_passed` | kernel | 20 | 14 | 34 | 20 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `kernel::syscall::ipc::sys_ipc_reply_recv` | kernel | 34 | 30 | 31 | 27 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 34 | 24 | 34 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 14 | 13 | 32 | 33 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 33 | 33 |
| `kernel::ipc::endpoint::bind_next_sender` | kernel | 21 | 17 | 33 | 33 |
| `kernel::syscall::dispatch_in_range` | kernel | 22 | 29 | 25 | 32 |
| `memcpy` | kernel | 32 | 32 | 4 | 4 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 25 | 10 | 31 | 8 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::sched::schedule_passing` | kernel | 8 | 8 | 30 | 30 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::syscall::finish_syscall_work` | kernel | 17 | 18 | 18 | 30 |
| `kernel::sched::schedule` | kernel | 8 | 8 | 29 | 29 |
| `kernel::syscall::ipc::deposit_reply` | kernel | 26 | 16 | 29 | 18 |
| `kernel::sched::running_thread_stopped` | kernel | 18 | 11 | 28 | 6 |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 27 | 22 | 28 | 22 |
| `<kernel::ipc::recv_park::RecvQueue>::push` | kernel | 24 | 3 | 27 | 2 |
| `kernel::ipc::upcall::deliver` | kernel | 14 | | 27 | 22 |
| `ipc::ipc_call_timeout` | ktest | 18 | 26 | 20 | 18 |
| `kernel::percpu::current_scheduler` | kernel | 24 | | 19 | |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | 22 | 10 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 24 | 13 |
| 217 functions below 24 each |  | 1297 | 824 | 1248 | 842 |

#### `ktest.ipc_round_trip words=0 aspace=same cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 343 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 291 | 291 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 226 | 146 | 254 | 170 |
| `memset` | ktest | 85 | | 214 | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | 186 | | |
| `kernel::syscall::pin_checked` | kernel | 84 | 84 | 116 | 90 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 100 | 101 | 102 | 68 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 98 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 60 | 35 | 90 | 38 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 70 | 22 | 81 | 46 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `memcpy` | ktest | 80 | | 2 | |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 30 | 28 | 75 | 20 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 39 | 38 | 71 | 34 |
| `<ipc::IpcMessage>::from_delivery` | ktest | 64 | | 67 | |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 65 | 54 | 55 | 41 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 53 | 58 | 34 | 35 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 30 | 37 | 55 | 55 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 40 | 24 | 50 | 50 |
| `kernel::percpu::per_cpu_ptr` | kernel | 44 | 12 | 22 | |
| `kernel::sched::mark_dispatched` | kernel | 38 | 16 | 44 | 18 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 40 | 31 |
| `kernel::ipc::endpoint::endpoint_recv` | kernel | 29 | 17 | 39 | 21 |
| `kernel::syscall::dispatch_in_range` | kernel | 25 | 33 | 35 | 39 |
| `kernel::syscall::ipc::wake_replied` | kernel | 36 | 33 | 39 | 33 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 15 | 13 | 35 | 37 |
| `<ipc::IpcMessage>::stage_send` | ktest | 37 | | 35 | |
| `kernel::sched::lock_for_wake` | kernel | 24 | 14 | 36 | 21 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 34 | 34 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 34 | 24 | 34 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 33 | 33 |
| `kernel::ipc::endpoint::bind_next_sender` | kernel | 21 | 17 | 33 | 33 |
| `memcpy` | kernel | 32 | 32 | 4 | 4 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 27 | 10 | 31 | 10 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::syscall::finish_syscall_work` | kernel | 17 | 18 | 18 | 30 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| `kernel::sched::running_thread_stopped` | kernel | 18 | 11 | 28 | 6 |
| `kernel::syscall::ipc::deposit_reply` | kernel | 28 | 15 | 27 | 15 |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 27 | 22 | 28 | 22 |
| `<kernel::ipc::recv_park::RecvQueue>::push` | kernel | 24 | 3 | 27 | 2 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 27 | | | |
| `kernel::ipc::upcall::deliver` | kernel | 14 | | 27 | 22 |
| `<kernel::sched::run_queue::PerCpuScheduler>::finish_dequeue` | kernel | 20 | 12 | 24 | 12 |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | 22 | 10 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 24 | 13 |
| `seraph_enter_from_user` | kernel | 24 | 24 | | |
| `kernel::ipc::endpoint::endpoint_reply` | kernel | 20 | 7 | 23 | 8 |
| `ipc::ipc_reply` | ktest | 5 | 23 | 6 | 21 |
| `kernel::arch::current::gdt::load_iopb` | kernel | 22 | 7 | | |
| 209 functions below 22 each |  | 1236 | 812 | 1263 | 857 |

#### `ktest.ipc_round_trip words=0 aspace=cross cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 343 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 291 | 291 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 238 | 150 | 270 | 178 |
| `memset` | ktest | 85 | | 214 | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | 186 | | |
| `kernel::syscall::pin_checked` | kernel | 84 | 84 | 116 | 90 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 100 | 101 | 102 | 68 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 34 | 32 | 101 | 32 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 98 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 60 | 35 | 90 | 38 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 10 | 6 | 74 | 88 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 70 | 22 | 81 | 46 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `memcpy` | ktest | 80 | | 2 | |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 39 | 38 | 71 | 34 |
| `<ipc::IpcMessage>::from_delivery` | ktest | 64 | | 67 | |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 65 | 54 | 55 | 41 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 53 | 58 | 34 | 35 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 30 | 37 | 55 | 55 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 40 | 24 | 50 | 50 |
| `<kernel::cpu_mask::AtomicCpuMask>::words` | kernel | 48 | 8 | 32 | 10 |
| `kernel::percpu::per_cpu_ptr` | kernel | 44 | 12 | 22 | |
| `kernel::sched::mark_dispatched` | kernel | 38 | 16 | 44 | 18 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 40 | 31 |
| `kernel::ipc::endpoint::endpoint_recv` | kernel | 29 | 17 | 39 | 21 |
| `kernel::syscall::dispatch_in_range` | kernel | 25 | 33 | 35 | 39 |
| `kernel::syscall::ipc::wake_replied` | kernel | 36 | 33 | 39 | 33 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 15 | 13 | 35 | 37 |
| `<ipc::IpcMessage>::stage_send` | ktest | 37 | | 35 | |
| `kernel::sched::lock_for_wake` | kernel | 24 | 14 | 36 | 21 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 34 | 34 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 34 | 24 | 34 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 33 | 33 |
| `kernel::ipc::endpoint::bind_next_sender` | kernel | 21 | 17 | 33 | 33 |
| `memcpy` | kernel | 32 | 32 | 4 | 4 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 27 | 10 | 31 | 10 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::syscall::finish_syscall_work` | kernel | 17 | 18 | 18 | 30 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| `kernel::sched::running_thread_stopped` | kernel | 18 | 11 | 28 | 6 |
| `kernel::syscall::ipc::deposit_reply` | kernel | 28 | 15 | 27 | 15 |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 27 | 22 | 28 | 22 |
| `<kernel::ipc::recv_park::RecvQueue>::push` | kernel | 24 | 3 | 27 | 2 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 27 | | | |
| `kernel::ipc::upcall::deliver` | kernel | 14 | | 27 | 22 |
| `kernel::mm::tag_allocator::glue::tag_state_ptr` | kernel | | | 26 | 16 |
| `<kernel::sched::run_queue::PerCpuScheduler>::finish_dequeue` | kernel | 20 | 12 | 24 | 12 |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | 22 | 10 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 24 | 13 |
| `seraph_enter_from_user` | kernel | 24 | 24 | | |
| 226 functions below 24 each |  | 1331 | 883 | 1378 | 954 |

#### `ktest.ipc_round_trip words=0 iopb=none cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::sched::schedule_dispatch::<false>` | kernel | 246 | 159 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | 186 | | |
| `memset` | ktest | 170 | | | |
| `memcpy` | ktest | 160 | | | |
| `<ipc::IpcMessage>::from_delivery` | ktest | 128 | | | |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | | |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 88 | 88 | | |
| `kernel::syscall::pin_checked` | kernel | 84 | 84 | | |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 74 | 14 | | |
| `<ipc::IpcMessage>::stage_send` | ktest | 74 | | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 57 | 38 | | |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | | |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 47 | 52 | | |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 51 | 48 | | |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 46 | 19 | | |
| `kernel::percpu::per_cpu_ptr` | kernel | 44 | 12 | | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 40 | 24 | | |
| `kernel::ipc::endpoint::bind_next_sender` | kernel | 39 | 29 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 38 | 34 | | |
| `kernel::sched::mark_dispatched` | kernel | 38 | 16 | | |
| `kernel::sched::commit_reply_rebind_under_local_lock` | kernel | 37 | 15 | | |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 29 | 35 | | |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | | |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 34 | 26 | | |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 34 | 24 | | |
| `<kernel::ipc::message::Message>::caps` | kernel | 32 | 28 | | |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | | |
| `memcpy` | kernel | 32 | 32 | | |
| `kernel::syscall::dispatch_in_range` | kernel | 28 | 31 | | |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 17 | | |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 30 | 15 | | |
| `ipc::ipc_call_timeout` | ktest | 19 | 29 | | |
| `kernel::syscall::ipc::deposit_reply` | kernel | 28 | 15 | | |
| `kernel::arch::current::cpu::current_cpu` | kernel | 27 | 25 | | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 27 | | | |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 27 | 22 | | |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 25 | 18 | | |
| `kernel::percpu::current_scheduler` | kernel | 24 | | | |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | | |
| `seraph_enter_from_user` | kernel | 24 | 24 | | |
| `kernel::syscall::ipc::sys_ipc_reply` | kernel | 22 | 15 | | |
| `kernel::ipc::message::copy_leading` | kernel | 21 | 6 | | |
| `<kernel::ipc::WaitQueue>::push` | kernel | 20 | 9 | | |
| `kernel::ipc::endpoint::endpoint_reply` | kernel | 20 | 7 | | |
| `kernel::arch::current::speculation::index_mask` | kernel | 19 | 19 | | |
| `kernel::sched::is_fair_level` | kernel | 19 | 17 | | |
| `kernel::sched::turn::take_back` | kernel | 19 | 3 | | |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | | |
| `kernel::syscall::finish_syscall_work::{closure#1}` | kernel | 19 | 12 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::finish_dequeue` | kernel | 18 | 9 | | |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | | |
| `kernel::arch::current::gdt::load_iopb` | kernel | 18 | 6 | | |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | | |
| `kernel::sched::running_thread_stopped` | kernel | 18 | 11 | | |
| `kernel::syscall::finish_syscall_work` | kernel | 17 | 18 | | |
| `kernel::syscall::stamp_syscall_entry` | kernel | 18 | 12 | | |
| 180 functions below 18 each |  | 1086 | 725 | | |

#### `ktest.notification_roundtrip cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 388 | 388 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 246 | 159 | 273 | 187 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 248 | 248 | | |
| `kernel::syscall::pin_checked` | kernel | 168 | 168 | 232 | 180 |
| `kernel::syscall::dispatch` | kernel | 48 | 76 | 128 | 128 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 80 | 48 | 100 | 100 |
| `kernel::ipc::notification::notification_wait` | kernel | 86 | 20 | 97 | 17 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 96 | 93 | 96 | 64 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 70 | 32 | 71 | 31 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 68 | 48 | 68 | 68 |
| `kernel::ipc::notification::notification_send` | kernel | 60 | 43 | 67 | 52 |
| `kernel::syscall::dispatch_in_range` | kernel | 63 | 58 | 63 | 52 |
| `kernel::syscall::finish_syscall_work` | kernel | 34 | 36 | 36 | 60 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::sched::running_thread_stopped` | kernel | 36 | 22 | 56 | 12 |
| `kernel::syscall::ipc::sys_notification_send` | kernel | 55 | 36 | 53 | 30 |
| `kernel::ipc::upcall::deliver` | kernel | 28 | | 54 | 44 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 52 | 48 | 32 | 33 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 30 | 35 | 49 | 50 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 38 | 17 | 49 | 28 |
| `kernel::syscall::ipc::sys_notification_wait` | kernel | 48 | 33 | 46 | 31 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 30 | 16 | 45 | 21 |
| `kernel::percpu::per_cpu_ptr` | kernel | 44 | 12 | 22 | |
| `kernel::sched::mark_dispatched` | kernel | 38 | 16 | 44 | 18 |
| `<kernel::ipc::WaitQueue>::push` | kernel | 40 | 18 | 32 | 20 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 40 | 31 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 23 | 21 | 38 | 6 |
| `kernel::syscall::finish_syscall_work::{closure#1}` | kernel | 38 | 24 | 38 | 22 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 36 | | | |
| `kernel::percpu::take_return_work` | kernel | 36 | 18 | 28 | 11 |
| `<kernel::ipc::WaitQueue>::unlink` | kernel | 34 | 20 | 26 | 17 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 16 | 12 | 32 | 34 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 34 | 34 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 33 | 33 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 32 | 12 | 24 | 24 |
| `kernel::arch::current::speculation::index_mask` | kernel | 32 | 32 | 32 | 32 |
| `seraph_enter_from_user` | kernel | 32 | 32 | | |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::cap::object::release_ref` | kernel | 28 | | 28 | |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 24 | 24 | 26 | 26 |
| `<kernel::sched::run_queue::PerCpuScheduler>::finish_dequeue` | kernel | 20 | 12 | 24 | 12 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 24 | 10 | 18 | 10 |
| `kernel::cap::object::reclaim_deferred_stack` | kernel | 14 | 6 | 24 | 6 |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | 22 | 10 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 24 | 16 | 20 | 12 |
| `kernel::arch::current::gdt::load_iopb` | kernel | 22 | 7 | | |
| `kernel::ipc::upcall::deliver_at_syscall` | kernel | 22 | 10 | 16 | 12 |
| `kernel::sched::preempt_if_outranked` | kernel | 12 | 12 | 22 | 15 |
| `kernel::ipc::claim_waiter` | kernel | 2 | 2 | 21 | 4 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 12 | 9 | 20 | 12 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 20 | 4 | 8 | 12 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 20 | 20 | 12 | 12 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 16 | 16 | 20 | 20 |
| `kernel::sched::requeue_local` | kernel | 11 | 20 | 9 | 17 |
| `kernel::syscall::leave_syscall` | kernel | 20 | 12 | 18 | 8 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::NotificationCap>` | kernel | 12 | 12 | 20 | 20 |
| `<kernel::sched::run_queue::PerCpuScheduler>::idle` | kernel | 17 | 15 | 19 | 15 |
| `<kernel::arch::current::trap_frame::TrapFrame>::step_past_syscall` | kernel | | | 16 | 18 |
| `kernel::arch::current::fpu::switch_out_save` | kernel | 14 | 14 | 18 | 18 |
| `kernel::sched::idle_wake_for` | kernel | 16 | | 18 | |
| `kernel::sched::lock_for_wake` | kernel | 12 | 6 | 18 | 11 |
| 118 functions below 18 each |  | 574 | 402 | 572 | 411 |

#### `ktest.cap_create_delete cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 194 | 194 |
| `<kernel::cap::cspace::CSpace>::slot_mut` | kernel | 114 | 84 | 138 | 124 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 124 | 124 | | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 83 | 48 | 109 | 70 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 88 | 33 | 66 | 66 |
| `kernel::syscall::cap::sys_cap_delete` | kernel | 59 | 36 | 86 | 60 |
| `kernel::syscall::dispatch` | kernel | 36 | 54 | 72 | 82 |
| `kernel::cap::object::dealloc_object_one` | kernel | 60 | 34 | 74 | 40 |
| `kernel::syscall::cap::sys_cap_create_notification` | kernel | 64 | 41 | 73 | 68 |
| `kernel::cap::retype::retype_allocate` | kernel | 57 | 33 | 70 | 36 |
| `memset` | kernel | 37 | 37 | 70 | 70 |
| `kernel::syscall::dispatch_cold` | kernel | 60 | 50 | 58 | 54 |
| `kernel::syscall::pin_checked` | kernel | 42 | 13 | 58 | 45 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 44 | 44 | 55 | 55 |
| `<kernel::cap::registry::CSpaceRegistry>::entry` | kernel | 54 | 19 | 48 | 23 |
| `<kernel::cap::registry::CSpaceRegistry>::slot` | kernel | 36 | 29 | 33 | 53 |
| `kernel::cap::retype::retype_free` | kernel | 41 | 24 | 50 | 35 |
| `<kernel::cap::registry::CSpaceRegistry>::lookup` | kernel | 36 | 18 | 48 | 16 |
| `kernel::cap::derivation::unlink_node` | kernel | 37 | 23 | 42 | 45 |
| `<kernel::cap::cspace::CSpace>::pop_free_slot` | kernel | 37 | 42 | 41 | 41 |
| `<kernel::cap::cspace::CSpace>::free_slot` | kernel | 36 | 33 | 36 | 41 |
| `kernel::arch::current::speculation::index_mask` | kernel | 41 | 41 | 41 | 41 |
| `kernel::cap::derivation::reparent_children` | kernel | 28 | 21 | 40 | 32 |
| `<kernel::cap::cspace::CSpace>::insert_cap` | kernel | 30 | 3 | 33 | 4 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 22 | 33 |
| `kernel::cap::object::dealloc_object::{closure#0}` | kernel | 1 | 17 | 3 | 31 |
| `kernel::ipc::interrupt_all_waiters` | kernel | 18 | 16 | 31 | 30 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 29 | 27 | 30 | 22 |
| `kernel::sched::check_lock_hold_preemptible` | kernel | 20 | 10 | 30 | 10 |
| `kernel::syscall::dispatch_in_range` | kernel | 26 | 26 | 30 | 26 |
| `<kernel::cap::object::MemoryObject>::read_lock` | kernel | 18 | 21 | 24 | 28 |
| `<kernel::cap::slot::SlotId>::with_epoch` | kernel | 3 | 9 | 3 | 27 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 12 | 27 | 11 | 14 |
| `<kernel::cap::derivation::DerivationLock>::write_lock` | kernel | 20 | 11 | 25 | 13 |
| `kernel::cap::derivation::resolve_slot_mut` | kernel | 11 | 23 | 11 | 7 |
| `<kernel::cap::retype::FreedClear>::clear` | kernel | 19 | 22 | 17 | 19 |
| `<kernel::cap::retype::RetypeAllocator>::lock` | kernel | 14 | 15 | 20 | 22 |
| `<kernel::cap::slot::CapTag as core::cmp::PartialEq>::eq` | kernel | 22 | 9 | 16 | 7 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>::{closure#0}` | kernel | 11 | 22 | 11 | |
| `<kernel::cap::cspace::CSpace>::insert_cap_handle` | kernel | 3 | 2 | 20 | 1 |
| `kernel::cap::retype::round_to_class` | kernel | 11 | 20 | 10 | 17 |
| `kernel::syscall::cap::resolve_delete_target` | kernel | 14 | 20 | 8 | 10 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 11 | 8 | 19 | 12 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 12 | 12 | 17 | 19 |
| `<kernel::cap::object::MemoryReadGuard>::acquire` | kernel | 10 | | 18 | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::cap::retype::credit_freed` | kernel | 14 | 10 | 18 | 15 |
| `kernel::sched::sleep_wakeups_quiesce` | kernel | 6 | 3 | 17 | 4 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 17 | 9 | 17 | 17 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 16 | 8 | 14 | 9 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 16 | 15 | 10 | 9 |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `kernel::arch::current::interrupts::are_enabled` | kernel | 15 | 15 | 10 | 10 |
| `<kernel::cap::cspace::CSpace>::fill_slot` | kernel | 11 | 14 | 8 | 9 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 7 | 6 | 12 | 13 |
| `<kernel::cap::slot::CapabilitySlot>::is_on_free_list` | kernel | 9 | 1 | 12 | 1 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 12 | 8 | 11 | 10 |
| `kernel::mm::frame_map::frames_of` | kernel | 10 | 10 | 11 | 12 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 12 | 8 | 10 | 6 |
| `<kernel::cap::object::MemoryObject>::read_unlock` | kernel | 2 | 9 | 6 | 11 |
| `kernel::sched::holder_info` | kernel | 11 | 8 | 11 | 7 |
| `syscall::arch::current::syscall2` | ktest | 7 | 7 | 7 | 11 |
| 82 functions below 11 each |  | 246 | 159 | 276 | 177 |

#### `ktest.cap_info_lookup cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 62 | 62 | | |
| `kernel::syscall::pin_checked` | kernel | 42 | 11 | 58 | 45 |
| `kernel::syscall::cap::sys_cap_info` | kernel | 45 | 33 | 44 | 40 |
| `kernel::syscall::dispatch` | kernel | 18 | 27 | 36 | 41 |
| `kernel::syscall::dispatch_cold` | kernel | 32 | 27 | 29 | 27 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 20 | 12 | 25 | 25 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 17 | 8 | 17 | 17 |
| `kernel::syscall::dispatch_in_range` | kernel | 13 | 13 | 15 | 13 |
| `kernel::arch::current::speculation::index_mask` | kernel | 11 | 11 | 14 | 14 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 2 | 9 | 2 | 2 |
| `<kernel::syscall::UserFrame>::arg` | kernel | 9 | | 2 | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 9 | | | |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 8 | 3 | 6 | 6 |
| `kernel::syscall::pin_slot` | kernel | 5 | | 8 | 8 |
| `seraph_enter_from_user` | kernel | 8 | 8 | | |
| `kernel::cap::object::release_ref` | kernel | 7 | | 7 | |
| `bench::arch::current::cycles` | ktest | 7 | 6 | 1 | 1 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 6 | 6 | 6 | 4 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 5 | 5 | 5 | 6 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 6 | 4 | 5 | 3 |
| `<bench::counters::Counters>::read` | ktest | 6 | | 6 | |
| `syscall::arch::current::syscall4` | ktest | 6 | 6 | 2 | 2 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 3 | 3 | 5 | 4 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 5 | 1 | 2 | 3 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 5 | | 3 | 3 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 4 | 4 | 5 | 5 |
| `kernel::syscall::leave_syscall` | kernel | 5 | 3 | 5 | 2 |
| `<kernel::arch::current::trap_frame::TrapFrame>::step_past_syscall` | kernel | | | 4 | 4 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 4 | 3 | 2 | 2 |
| `kernel::sched::this_cpu_diag` | kernel | 4 | | 3 | |
| `<kernel::cap::slot::CapTag as core::cmp::PartialEq>::eq` | kernel | 3 | 3 | 2 | 2 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 2 | 1 | 3 | 3 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 2 | 3 | 3 | 3 |
| `kernel::arch::nospec::mask_index` | kernel | 2 | 2 | 3 | 3 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 2 | 3 |
| `kernel::cap::object::references_in` | kernel | | | 3 | |
| 17 functions below 3 each |  | 19 | 13 | 21 | 12 |

#### `ktest.mem_map_unmap cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::syscall::pin_checked` | kernel | 168 | 114 | 232 | 180 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 194 | 194 |
| `kernel::syscall::mem::sys_mem_map` | kernel | 130 | 117 | 118 | 116 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 124 | 124 | | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 80 | 48 | 100 | 100 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 98 | 90 |
| `kernel::syscall::dispatch` | kernel | 36 | 54 | 72 | 82 |
| `kernel::syscall::mem::sys_mem_unmap` | kernel | 59 | 44 | 61 | 82 |
| `kernel::arch::current::paging::read_entry` | kernel | 80 | 21 | | |
| `boot_protocol::x86_paging::table_index` | kernel | 69 | 39 | | |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 68 | 45 | 68 | 68 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 64 | 32 | 56 | 41 |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | 14 | 3 | 60 | 31 |
| `kernel::syscall::dispatch_cold` | kernel | 58 | 48 | 58 | 54 |
| `kernel::arch::current::paging::entry` | kernel | 3 | 3 | 50 | 50 |
| `<kernel::mm::address_space::AddressSpace>::map_page_pooled` | kernel | 42 | 19 | 48 | 42 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 48 | 25 | 44 | 22 |
| `kernel::arch::current::paging::table_at` | kernel | 35 | | 48 | |
| `boot_protocol::x86_paging::level_shift` | kernel | 47 | 45 | | |
| `kernel::arch::current::paging::names_table` | kernel | 22 | 45 | | |
| `kernel::mm::tlb_shootdown::shootdown_range` | kernel | 23 | 26 | 32 | 40 |
| `kernel::arch::current::paging::map_user_page_pooled` | kernel | 20 | 6 | 39 | 8 |
| `kernel::syscall::mem::map_range` | kernel | 38 | 30 | 37 | 29 |
| `kernel::arch::current::speculation::index_mask` | kernel | 36 | 37 | 35 | 36 |
| `boot_protocol::riscv_paging::vpn_index` | kernel | | | 36 | 24 |
| `kernel::arch::current::paging::install_user_leaf` | kernel | | | 35 | 35 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 34 | 22 | | |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 32 | 12 | 24 | 24 |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 24 | 23 | 30 | 27 |
| `kernel::mm::user_page_range` | kernel | 16 | 17 | 30 | 10 |
| `kernel::syscall::dispatch_in_range` | kernel | 26 | 26 | 30 | 26 |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 21 | 9 | 28 | 17 |
| `kernel::cap::object::release_ref` | kernel | 28 | 3 | 28 | 3 |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 21 | 9 | 27 | 18 |
| `kernel::arch::current::paging::translate_user_page` | kernel | 27 | 6 | 15 | 3 |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 16 | 15 | 25 | 25 |
| `<kernel::mm::address_space::AddressSpace>::unmap_page` | kernel | 21 | 3 | 24 | 4 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 24 | 24 | 24 | 16 |
| `<kernel::syscall::mem::FramePins as core::ops::drop::Drop>::drop` | kernel | 22 | 20 | 17 | 19 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 21 | 11 | 13 | 13 |
| `<boot_protocol::riscv_paging::PagingMode>::levels` | kernel | | | 4 | 20 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 6 | 20 | 10 | 2 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 12 | 12 | 20 | 17 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 20 | 4 | 8 | 12 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 6 | 6 | 20 | 16 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 16 | 16 | 20 | 20 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 18 | 9 | 9 | 5 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::arch::current::paging::descend_alloc::<kernel::arch::current::paging::map_user_page_pooled::{closure#0}>` | kernel | 14 | 6 | 18 | 6 |
| `kernel::arch::current::paging::root_level` | kernel | 10 | 18 | 2 | |
| `kernel::arch::nospec::mask_span_u64` | kernel | 16 | 16 | 18 | 12 |
| `<kernel::arch::current::paging::PageTableEntry>::new_page` | kernel | 17 | 9 | 17 | 14 |
| `core::ptr::drop_glue::<kernel::syscall::mem::FramePins>` | kernel | 6 | 4 | 15 | 17 |
| `kernel::percpu::preempt_enable` | kernel | 17 | 2 | 14 | 8 |
| `<boot_protocol::x86_paging::PagingDepth>::from_levels` | kernel | 16 | | | |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | 13 | 9 | 16 | 3 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 16 | 14 | 8 | 8 |
| `kernel::syscall::mem::map_permissions` | kernel | 16 | 16 | 8 | 8 |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `<kernel::cap::object::MemoryObject>::read_lock` | kernel | 9 | 13 | 12 | 15 |
| `<kernel::cpu_mask::MaskSource>::word_except` | kernel | 15 | 14 | 15 | 14 |
| `kernel::arch::current::paging::user_va_top` | kernel | 15 | 15 | 10 | 12 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::AddressSpaceCap>` | kernel | 7 | 5 | 14 | 13 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::MemoryCap>` | kernel | 8 | 5 | 14 | 14 |
| `kernel::percpu::preempt_disable` | kernel | 12 | 4 | 13 | 6 |
| `<boot_protocol::riscv_paging::PagingMode>::from_satp_mode` | kernel | | | 12 | |
| `<kernel::cap::slot::CapTag as core::cmp::PartialEq>::eq` | kernel | 12 | 8 | 8 | 8 |
| `<kernel::cpu_mask::AtomicCpuMask>::fill_would_be_nonempty` | kernel | 12 | 9 | 9 | 6 |
| `<kernel::cpu_mask::AtomicCpuMask>::words` | kernel | 12 | 2 | 8 | 3 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 8 | 6 | 12 | 12 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 8 | 8 | 12 | 12 |
| `kernel::arch::current::paging::direct_map_base` | kernel | 12 | 12 | 12 | 12 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 8 | 12 |
| `kernel::cap::object::references_in` | kernel | | | 12 | |
| `kernel::mm::check_user_base` | kernel | 10 | 10 | 12 | 12 |
| `kernel::mm::paging::phys_to_virt` | kernel | 12 | 12 | 12 | 12 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 12 | 8 | 10 | 6 |
| 79 functions below 12 each |  | 257 | 224 | 295 | 235 |

#### `ktest.mem_protect_pair va=congruent cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::syscall::pin_checked` | kernel | 168 | 168 | 232 | 180 |
| `kernel::syscall::mem::sys_mem_protect` | kernel | 192 | 178 | 182 | 219 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 194 | 194 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 124 | 124 | | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 80 | 48 | 100 | 100 |
| `kernel::syscall::dispatch` | kernel | 36 | 54 | 72 | 82 |
| `kernel::arch::current::paging::protect_user_page` | kernel | 31 | 16 | 81 | 30 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 68 | 48 | 68 | 68 |
| `kernel::syscall::dispatch_cold` | kernel | 56 | 46 | 58 | 54 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 48 | 48 |
| `kernel::arch::current::speculation::index_mask` | kernel | 42 | 40 | 36 | 36 |
| `<kernel::mm::address_space::AddressSpace>::protect_page` | kernel | 30 | 2 | 40 | 6 |
| `boot_protocol::x86_paging::table_index` | kernel | 40 | 30 | | |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | 28 | 6 | 40 | 20 |
| `kernel::mm::tlb_shootdown::shootdown_range` | kernel | 23 | 26 | 32 | 40 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 32 | 12 | 24 | 24 |
| `kernel::arch::current::paging::entry` | kernel | 6 | 6 | 30 | 32 |
| `kernel::arch::current::paging::table_at` | kernel | 32 | | 24 | |
| `boot_protocol::x86_paging::level_shift` | kernel | 28 | 30 | | |
| `kernel::arch::current::paging::names_table` | kernel | 20 | 30 | | |
| `kernel::mm::user_page_range` | kernel | 16 | 18 | 30 | 10 |
| `kernel::syscall::dispatch_in_range` | kernel | 26 | 26 | 30 | 26 |
| `kernel::cap::object::release_ref` | kernel | 28 | | 28 | |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 24 | 24 | 24 | 16 |
| `kernel::arch::current::encoding::protected_leaf` | kernel | | | 24 | 8 |
| `kernel::arch::current::paging::map_rights_superset` | kernel | 13 | 13 | 24 | 5 |
| `kernel::arch::current::paging::protected_leaf` | kernel | 21 | 16 | | |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 6 | 20 | 10 | 2 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 12 | 12 | 20 | 16 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 20 | 4 | 8 | 12 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 20 | 20 | 12 | 12 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 6 | 6 | 20 | 8 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 16 | 16 | 20 | 20 |
| `<kernel::arch::current::paging::PageTableEntry>::new_page` | kernel | 16 | 8 | 18 | |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | 14 | 12 | 18 | 4 |
| `boot_protocol::riscv_paging::vpn_index` | kernel | | | 18 | 12 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::arch::current::paging::try_promote_napot_64k` | kernel | | | 18 | 6 |
| `kernel::percpu::preempt_enable` | kernel | 18 | 2 | 16 | 6 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 16 | 12 | 8 | 8 |
| `kernel::arch::current::paging::try_promote_napot_64k::{closure#0}::{closure#0}` | kernel | | | 16 | 16 |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `<kernel::cpu_mask::MaskSource>::word_except` | kernel | 15 | 14 | 15 | 14 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 14 | 8 | 6 | 2 |
| `<kernel::mm::paging::LeafGrant>::admits` | kernel | 14 | 6 | | |
| `kernel::percpu::preempt_disable` | kernel | 12 | 2 | 14 | 6 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::AddressSpaceCap>` | kernel | 10 | 10 | 14 | 14 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::MemoryCap>` | kernel | 10 | 10 | 14 | 12 |
| `syscall::arch::current::syscall5` | ktest | 13 | 13 | 14 | 14 |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 10 | 12 | 12 | 12 |
| `<kernel::cap::slot::CapTag as core::cmp::PartialEq>::eq` | kernel | 12 | 4 | 8 | 8 |
| `<kernel::cpu_mask::AtomicCpuMask>::fill_would_be_nonempty` | kernel | 12 | 9 | 9 | 6 |
| `<kernel::cpu_mask::AtomicCpuMask>::words` | kernel | 12 | 2 | 8 | 3 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 8 | 4 | 12 | 12 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 8 | 8 | 12 | 12 |
| `kernel::arch::nospec::mask_span_u64` | kernel | 8 | 8 | 12 | 6 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 8 | 12 |
| `kernel::cap::object::references_in` | kernel | | | 12 | |
| `kernel::mm::check_user_base` | kernel | 10 | 10 | 12 | 12 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 12 | 8 | 10 | 6 |
| `kernel::arch::current::paging::classify_user_map` | kernel | 8 | 8 | 11 | |
| `kernel::mm::tlb_shootdown::shootdown` | kernel | 3 | 4 | 6 | 11 |
| `<kernel::cpu_mask::MaskSource>::word_except::{closure#0}` | kernel | 6 | 6 | 10 | 10 |
| `<kernel::mm::address_space::AddressSpace>::shootdown_remote` | kernel | 6 | 5 | 10 | 9 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 8 | 8 | 6 | 10 |
| `kernel::arch::current::paging::napot_congruent` | kernel | | | 6 | 10 |
| `kernel::arch::current::paging::try_promote_napot_64k::{closure#0}` | kernel | | | 10 | 10 |
| `kernel::arch::current::paging::user_leaf_grant` | kernel | 6 | 10 | | |
| `kernel::arch::current::paging::user_va_top` | kernel | 6 | 6 | 8 | 10 |
| `kernel::syscall::held_rights_mask` | kernel | 10 | 10 | 6 | 6 |
| `kernel::syscall::leave_syscall` | kernel | 10 | 6 | 10 | 4 |
| 48 functions below 10 each |  | 153 | 115 | 149 | 112 |

#### `ktest.mem_protect_pair va=offset cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::syscall::pin_checked` | kernel | 168 | 168 | 232 | 180 |
| `kernel::syscall::mem::sys_mem_protect` | kernel | 192 | 178 | 182 | 219 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 194 | 194 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 124 | 124 | | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 80 | 48 | 100 | 100 |
| `kernel::syscall::dispatch` | kernel | 36 | 54 | 72 | 82 |
| `kernel::arch::current::paging::protect_user_page` | kernel | 31 | 16 | 73 | 14 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 68 | 48 | 68 | 68 |
| `kernel::syscall::dispatch_cold` | kernel | 56 | 46 | 58 | 54 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 48 | 48 |
| `kernel::arch::current::speculation::index_mask` | kernel | 42 | 40 | 36 | 36 |
| `<kernel::mm::address_space::AddressSpace>::protect_page` | kernel | 30 | 2 | 40 | 6 |
| `boot_protocol::x86_paging::table_index` | kernel | 40 | 30 | | |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | 28 | 6 | 40 | 20 |
| `kernel::mm::tlb_shootdown::shootdown_range` | kernel | 23 | 26 | 32 | 40 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 32 | 12 | 24 | 24 |
| `kernel::arch::current::paging::entry` | kernel | 6 | 6 | 30 | 32 |
| `kernel::arch::current::paging::table_at` | kernel | 32 | | 24 | |
| `boot_protocol::x86_paging::level_shift` | kernel | 28 | 30 | | |
| `kernel::arch::current::paging::names_table` | kernel | 20 | 30 | | |
| `kernel::mm::user_page_range` | kernel | 16 | 18 | 30 | 10 |
| `kernel::syscall::dispatch_in_range` | kernel | 26 | 26 | 30 | 26 |
| `kernel::cap::object::release_ref` | kernel | 28 | | 28 | |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 24 | 24 | 24 | 16 |
| `kernel::arch::current::encoding::protected_leaf` | kernel | | | 24 | 8 |
| `kernel::arch::current::paging::map_rights_superset` | kernel | 13 | 13 | 24 | 5 |
| `kernel::arch::current::paging::protected_leaf` | kernel | 21 | 16 | | |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 6 | 20 | 10 | 2 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 12 | 12 | 20 | 16 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 20 | 4 | 8 | 12 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 20 | 20 | 12 | 12 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 6 | 6 | 20 | 8 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 16 | 16 | 20 | 20 |
| `<kernel::arch::current::paging::PageTableEntry>::new_page` | kernel | 16 | 8 | 18 | |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | 14 | 12 | 18 | 4 |
| `boot_protocol::riscv_paging::vpn_index` | kernel | | | 18 | 12 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::percpu::preempt_enable` | kernel | 18 | 2 | 16 | 6 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 16 | 12 | 8 | 8 |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `<kernel::cpu_mask::MaskSource>::word_except` | kernel | 15 | 14 | 15 | 14 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 14 | 8 | 6 | 2 |
| `<kernel::mm::paging::LeafGrant>::admits` | kernel | 14 | 6 | | |
| `kernel::percpu::preempt_disable` | kernel | 12 | 2 | 14 | 6 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::AddressSpaceCap>` | kernel | 10 | 10 | 14 | 14 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::MemoryCap>` | kernel | 10 | 10 | 14 | 12 |
| `syscall::arch::current::syscall5` | ktest | 13 | 13 | 14 | 14 |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 10 | 12 | 12 | 12 |
| `<kernel::cap::slot::CapTag as core::cmp::PartialEq>::eq` | kernel | 12 | 4 | 8 | 8 |
| `<kernel::cpu_mask::AtomicCpuMask>::fill_would_be_nonempty` | kernel | 12 | 9 | 9 | 6 |
| `<kernel::cpu_mask::AtomicCpuMask>::words` | kernel | 12 | 2 | 8 | 3 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 8 | 4 | 12 | 12 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 8 | 8 | 12 | 12 |
| `kernel::arch::nospec::mask_span_u64` | kernel | 8 | 8 | 12 | 6 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 8 | 12 |
| `kernel::cap::object::references_in` | kernel | | | 12 | |
| `kernel::mm::check_user_base` | kernel | 10 | 10 | 12 | 12 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 12 | 8 | 10 | 6 |
| `kernel::arch::current::paging::classify_user_map` | kernel | 8 | 8 | 11 | |
| `kernel::mm::tlb_shootdown::shootdown` | kernel | 3 | 4 | 6 | 11 |
| `<kernel::cpu_mask::MaskSource>::word_except::{closure#0}` | kernel | 6 | 6 | 10 | 10 |
| `<kernel::mm::address_space::AddressSpace>::shootdown_remote` | kernel | 6 | 5 | 10 | 9 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 8 | 8 | 6 | 10 |
| `kernel::arch::current::paging::napot_congruent` | kernel | | | 6 | 10 |
| `kernel::arch::current::paging::user_leaf_grant` | kernel | 6 | 10 | | |
| `kernel::arch::current::paging::user_va_top` | kernel | 6 | 6 | 8 | 10 |
| `kernel::syscall::held_rights_mask` | kernel | 10 | 10 | 6 | 6 |
| `kernel::syscall::leave_syscall` | kernel | 10 | 6 | 10 | 4 |
| 48 functions below 9 each |  | 153 | 115 | 149 | 112 |

#### `ktest.aspace_harvest_all_accessed pages=32 va=congruent cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}` | kernel | 352 | 352 | 544 | 544 |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}` | kernel | 224 | 224 | 452 | 452 |
| `kernel::arch::current::paging::walk_leaf_tables::<kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}>` | kernel | | | 427 | 341 |
| `kernel::mm::address_space::harvest_bit` | kernel | 416 | 416 | 288 | 256 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}::{closure#0}` | kernel | 64 | 64 | 352 | 384 |
| `kernel::arch::current::paging::walk_leaf_tables::<kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}>` | kernel | | | 332 | 290 |
| `kernel::arch::current::paging::walk_leaf_slots::<kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}>` | kernel | 304 | 271 | | |
| `kernel::arch::current::paging::walk_leaf_slots::<kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}>` | kernel | 303 | 270 | | |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}` | kernel | 64 | 64 | 224 | 192 |
| `boot_protocol::x86_paging::table_index` | kernel | 222 | 198 | | |
| `memset` | kernel | 85 | 85 | 214 | 214 |
| `kernel::arch::current::paging::entry_mut` | kernel | | | 192 | 192 |
| `kernel::arch::current::paging::read_user_accessed::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}` | kernel | 128 | 128 | 192 | 160 |
| `kernel::arch::current::paging::napot_group_clearable::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>` | kernel | | | 162 | 162 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `kernel::arch::current::paging::napot_group` | kernel | | | 96 | 64 |
| `kernel::arch::current::paging::napot_group_accessed::{closure#0}::{closure#0}` | kernel | | | 96 | 96 |
| `kernel::syscall::mem::sys_aspace_harvest` | kernel | 72 | 62 | 80 | 71 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 70 | 70 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 62 | 62 | | |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 60 | |
| `kernel::syscall::pin_checked` | kernel | 42 | 42 | 58 | 45 |
| `boot_protocol::x86_paging::level_shift` | kernel | 48 | | | |
| `kernel::syscall::dispatch` | kernel | 18 | 27 | 36 | 41 |
| `boot_protocol::x86_paging::next_level_boundary` | kernel | 36 | 30 | | |
| `kernel::arch::current::paging::names_table` | kernel | 30 | 34 | | |
| `kernel::arch::current::paging::table_at` | kernel | 32 | | 12 | |
| `boot_protocol::riscv_paging::next_level_boundary` | kernel | | | 30 | 30 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 20 | 12 | 25 | 25 |
| `__copy_user_words` | kernel | | | 25 | 25 |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>` | kernel | 2 | 2 | 25 | 17 |
| `kernel::syscall::dispatch_cold` | kernel | 25 | 18 | 25 | 21 |
| 81 functions below 22 each |  | 361 | 268 | 397 | 304 |

#### `ktest.aspace_harvest_none_accessed pages=32 va=congruent cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::paging::napot_group_accessed::{closure#0}::{closure#0}` | kernel | | | 1056 | 1056 |
| `kernel::arch::current::paging::napot_group_accessed::{closure#0}` | kernel | | | 448 | 448 |
| `kernel::arch::current::paging::walk_leaf_tables::<kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}>` | kernel | | | 427 | 291 |
| `kernel::arch::current::paging::walk_leaf_tables::<kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}>` | kernel | | | 332 | 290 |
| `kernel::arch::current::paging::walk_leaf_slots::<kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}>` | kernel | 304 | 271 | | |
| `kernel::arch::current::paging::walk_leaf_slots::<kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}>` | kernel | 303 | 270 | | |
| `kernel::arch::current::paging::read_user_accessed::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}` | kernel | 128 | 128 | 224 | 192 |
| `boot_protocol::x86_paging::table_index` | kernel | 222 | 198 | | |
| `memset` | kernel | 85 | 85 | 214 | 214 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}` | kernel | 64 | 64 | 192 | 160 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}::{closure#0}` | kernel | 64 | 64 | 160 | 192 |
| `kernel::arch::current::paging::entry_mut` | kernel | | | 192 | 192 |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}` | kernel | 160 | 160 | 96 | 128 |
| `kernel::mm::address_space::harvest_bit` | kernel | 160 | 160 | 96 | 64 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `kernel::arch::current::paging::napot_group` | kernel | | | 96 | 64 |
| `kernel::syscall::mem::sys_aspace_harvest` | kernel | 72 | 62 | 80 | 71 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 70 | 70 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 62 | 62 | | |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 60 | |
| `kernel::syscall::pin_checked` | kernel | 42 | 42 | 58 | 45 |
| `boot_protocol::x86_paging::level_shift` | kernel | 48 | | | |
| `kernel::syscall::dispatch` | kernel | 18 | 27 | 36 | 41 |
| `boot_protocol::x86_paging::next_level_boundary` | kernel | 36 | 30 | | |
| `kernel::arch::current::paging::names_table` | kernel | 30 | 34 | | |
| `kernel::arch::current::paging::table_at` | kernel | 32 | | 12 | |
| `boot_protocol::riscv_paging::next_level_boundary` | kernel | | | 30 | 30 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 20 | 12 | 25 | 25 |
| `__copy_user_words` | kernel | | | 25 | 25 |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>` | kernel | 2 | 2 | 25 | 17 |
| `kernel::syscall::dispatch_cold` | kernel | 25 | 18 | 25 | 21 |
| 81 functions below 22 each |  | 361 | 268 | 397 | 304 |

#### `ktest.aspace_harvest_all_accessed pages=32 va=offset cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}` | kernel | 352 | 352 | 544 | 544 |
| `kernel::arch::current::paging::walk_leaf_tables::<kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}>` | kernel | | | 427 | 291 |
| `kernel::mm::address_space::harvest_bit` | kernel | 416 | 416 | 256 | 224 |
| `kernel::arch::current::paging::walk_leaf_tables::<kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}>` | kernel | | | 332 | 290 |
| `kernel::arch::current::paging::walk_leaf_slots::<kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}>` | kernel | 304 | 271 | | |
| `kernel::arch::current::paging::walk_leaf_slots::<kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}>` | kernel | 303 | 270 | | |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}` | kernel | 224 | 224 | 160 | 192 |
| `boot_protocol::x86_paging::table_index` | kernel | 222 | 198 | | |
| `memset` | kernel | 85 | 85 | 214 | 214 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}` | kernel | 64 | 64 | 192 | 160 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}::{closure#0}` | kernel | 64 | 64 | 160 | 192 |
| `kernel::arch::current::paging::entry_mut` | kernel | | | 192 | 192 |
| `kernel::arch::current::paging::read_user_accessed::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}` | kernel | 128 | 128 | 96 | 96 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `kernel::syscall::mem::sys_aspace_harvest` | kernel | 72 | 62 | 80 | 71 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 70 | 70 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 62 | 62 | | |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 60 | |
| `kernel::syscall::pin_checked` | kernel | 42 | 42 | 58 | 45 |
| `boot_protocol::x86_paging::level_shift` | kernel | 48 | | | |
| `kernel::syscall::dispatch` | kernel | 18 | 27 | 36 | 41 |
| `boot_protocol::x86_paging::next_level_boundary` | kernel | 36 | 30 | | |
| `kernel::arch::current::paging::names_table` | kernel | 30 | 34 | | |
| `kernel::arch::current::paging::table_at` | kernel | 32 | | 12 | |
| `boot_protocol::riscv_paging::next_level_boundary` | kernel | | | 30 | 30 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 20 | 12 | 25 | 25 |
| `__copy_user_words` | kernel | | | 25 | 25 |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>` | kernel | 2 | 2 | 25 | 17 |
| `kernel::syscall::dispatch_cold` | kernel | 25 | 18 | 25 | 21 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 6 | 6 | 20 | 18 |
| `<kernel::mm::address_space::AddressSpace>::read_accessed` | kernel | 16 | 17 | 18 | 19 |
| `kernel::arch::current::paging::entry` | kernel | 6 | 6 | 18 | 18 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed` | kernel | 12 | 13 | 17 | 15 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 17 | 12 | 17 | 17 |
| 76 functions below 17 each |  | 304 | 214 | 307 | 217 |

#### `ktest.aspace_harvest_none_accessed pages=32 va=offset cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::paging::walk_leaf_tables::<kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}>` | kernel | | | 427 | 291 |
| `kernel::arch::current::paging::walk_leaf_tables::<kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}>` | kernel | | | 332 | 290 |
| `kernel::arch::current::paging::walk_leaf_slots::<kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}>` | kernel | 304 | 271 | | |
| `kernel::arch::current::paging::walk_leaf_slots::<kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}>` | kernel | 303 | 270 | | |
| `boot_protocol::x86_paging::table_index` | kernel | 222 | 198 | | |
| `memset` | kernel | 85 | 85 | 214 | 214 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}` | kernel | 64 | 64 | 192 | 160 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}::{closure#0}` | kernel | 64 | 64 | 160 | 192 |
| `kernel::arch::current::paging::entry_mut` | kernel | | | 192 | 192 |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}` | kernel | 160 | 160 | 96 | 128 |
| `kernel::arch::current::paging::read_user_accessed::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}` | kernel | 128 | 128 | 160 | 160 |
| `kernel::mm::address_space::harvest_bit` | kernel | 160 | 160 | 96 | 64 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `kernel::syscall::mem::sys_aspace_harvest` | kernel | 72 | 62 | 80 | 71 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 70 | 70 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 62 | 62 | | |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 60 | |
| `kernel::syscall::pin_checked` | kernel | 42 | 42 | 58 | 45 |
| `boot_protocol::x86_paging::level_shift` | kernel | 48 | | | |
| `kernel::syscall::dispatch` | kernel | 18 | 27 | 36 | 41 |
| `boot_protocol::x86_paging::next_level_boundary` | kernel | 36 | 30 | | |
| `kernel::arch::current::paging::names_table` | kernel | 30 | 34 | | |
| `kernel::arch::current::paging::table_at` | kernel | 32 | | 12 | |
| `boot_protocol::riscv_paging::next_level_boundary` | kernel | | | 30 | 30 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 20 | 12 | 25 | 25 |
| `__copy_user_words` | kernel | | | 25 | 25 |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>` | kernel | 2 | 2 | 25 | 17 |
| `kernel::syscall::dispatch_cold` | kernel | 25 | 18 | 25 | 21 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 6 | 6 | 20 | 18 |
| `<kernel::mm::address_space::AddressSpace>::read_accessed` | kernel | 16 | 17 | 18 | 19 |
| `kernel::arch::current::paging::entry` | kernel | 6 | 6 | 18 | 18 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed` | kernel | 12 | 13 | 17 | 15 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 17 | 12 | 17 | 17 |
| `kernel::percpu::preempt_enable` | kernel | 16 | 2 | 14 | 6 |
| `kernel::mm::user_page_range` | kernel | 8 | 7 | 15 | 4 |
| `kernel::syscall::dispatch_in_range` | kernel | 13 | 13 | 15 | 13 |
| `kernel::arch::current::speculation::index_mask` | kernel | 14 | 14 | 14 | 14 |
| `kernel::percpu::preempt_disable` | kernel | 12 | 4 | 13 | 8 |
| 71 functions below 13 each |  | 241 | 174 | 236 | 172 |

#### `ktest.fault_round_trip placement=same leg=delivery cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 764 | |
| `memset` | ktest | 85 | 85 | 214 | 214 |
| `memcpy` | ktest | 187 | | 6 | |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 113 | 73 | 127 | 85 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `compiler_builtins::mem::memcpy` | kernel | | | 94 | 91 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 70 | 22 | 81 | 46 |
| `<ipc::IpcMessage>::from_delivery` | ktest | 74 | | 77 | |
| `ipc::ipc_reply_recv` | ktest | 16 | 24 | 16 | 57 |
| `memcpy` | kernel | 56 | 56 | 6 | 6 |
| `kernel::ipc::fault::deliver_once` | kernel | 46 | 45 | 50 | 39 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 48 | 44 | 48 | 29 |
| `kernel::arch::current::context::switch` | kernel | 46 | 46 | 37 | 37 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 30 | 15 | 45 | 17 |
| `kernel::ipc::fault::dispatch` | kernel | 16 | 12 | 43 | 26 |
| `kernel::arch::current::idt::isr_page_fault` | kernel | 40 | 40 | | |
| `kernel::arch::current::paging::read_entry` | kernel | 40 | 9 | | |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 36 | 22 | 34 | 20 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 20 | 15 | 35 | 34 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 34 | 34 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 17 | 17 | 34 | 14 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 14 | 13 | 32 | 8 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::syscall::finish_syscall_work` | kernel | 17 | 18 | 18 | 30 |
| `kernel::sched::schedule` | kernel | 8 | 8 | 29 | 29 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 24 | 28 | 16 | 14 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 28 | 28 | | |
| `kernel::sched::running_thread_stopped` | kernel | 18 | 11 | 28 | 6 |
| `kernel::ipc::upcall::deliver` | kernel | 14 | | 27 | 22 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 15 | 19 | 26 | 25 |
| `kernel::ipc::message::copy_leading` | kernel | 26 | 9 | 21 | 13 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 24 | 24 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 24 | 13 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 22 | 17 |
| `kernel::ipc::fault::class_of_kind` | kernel | 22 | 15 | 8 | 12 |
| `kernel::percpu::per_cpu_ptr` | kernel | 22 | 6 | 11 | |
| `kernel::sched::mark_dispatched` | kernel | 19 | 8 | 22 | 9 |
| `kernel::arch::current::interrupts::handle_trap` | kernel | | | 20 | 20 |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | | | 20 | 10 |
| `kernel::percpu::current_scheduler` | kernel | 20 | | 16 | |
| `kernel::syscall::ipc::deliver_received` | kernel | 17 | 7 | 20 | 8 |
| `<kernel::arch::current::trap_frame::TrapFrame>::set_msg_regs` | kernel | 19 | 16 | 19 | 16 |
| `kernel::syscall::finish_syscall_work::{closure#1}` | kernel | 19 | 12 | 19 | 11 |
| `<kernel::ipc::message::Message>::caps` | kernel | 18 | 15 | 18 | 15 |
| `<kernel::ipc::message::Message>::data` | kernel | 18 | 12 | 12 | 13 |
| `kernel::arch::current::paging::user_fault_is_spurious` | kernel | | | 18 | 2 |
| `kernel::sched::lock_for_wake` | kernel | 12 | 6 | 18 | 11 |
| `ktest::bench::fault::resume_and_recv` | ktest | 18 | 13 | 15 | 14 |
| `ktest::bench::fault::serve_faults` | ktest | 18 | 17 | 15 | 18 |
| `<kernel::ipc::WaitQueue>::unlink` | kernel | 17 | 9 | 13 | 6 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 17 | 13 | 16 | 13 |
| `boot_protocol::x86_paging::table_index` | kernel | 17 | 9 | | |
| `kernel::arch::current::fpu::restore_v_from` | kernel | | | 17 | 17 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 8 | 9 | 17 | 16 |
| `kernel::arch::current::interrupts::trap_dispatch` | kernel | | | 16 | 17 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 17 | 11 | | |
| `kernel::syscall::ipc::deliver_message` | kernel | 8 | 16 | 12 | 17 |
| `<kernel::ipc::recv_park::RecvQueue>::take` | kernel | 15 | 13 | 8 | 11 |
| `kernel::arch::current::interrupts::page_fault_access` | kernel | | | 15 | 15 |
| `kernel::arch::current::paging::names_table` | kernel | 6 | 15 | | |
| `kernel::sched::link_woken_at::<0, false>` | kernel | 12 | 12 | 15 | 10 |
| `kernel::syscall::dispatch` | kernel | 8 | 8 | 15 | 15 |
| 170 functions below 15 each |  | 603 | 415 | 572 | 392 |

#### `ktest.fault_round_trip placement=same leg=handler cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::syscall::pin_checked` | kernel | 126 | 99 | 174 | 135 |
| `kernel::syscall::mem::sys_mem_map` | kernel | 130 | 117 | 118 | 116 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 60 | 36 | 75 | 75 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 62 | 62 | | |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 51 | 35 | 51 | 51 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 50 | 42 |
| `<kernel::mm::address_space::AddressSpace>::map_page_pooled` | kernel | 42 | 19 | 48 | 42 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 48 | 24 | 42 | 29 |
| `kernel::syscall::dispatch` | kernel | 18 | 27 | 36 | 41 |
| `kernel::arch::current::paging::read_entry` | kernel | 40 | 11 | | |
| `kernel::arch::current::paging::map_user_page_pooled` | kernel | 20 | 6 | 39 | 8 |
| `kernel::syscall::mem::map_range` | kernel | 38 | 30 | 37 | 29 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 36 | 19 | 33 | 16 |
| `boot_protocol::x86_paging::table_index` | kernel | 35 | 18 | | |
| `kernel::arch::current::paging::install_user_leaf` | kernel | | | 33 | 33 |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 24 | 23 | 30 | 27 |
| `kernel::syscall::dispatch_cold` | kernel | 28 | 23 | 29 | 27 |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 21 | 9 | 28 | 17 |
| `kernel::arch::current::speculation::index_mask` | kernel | 26 | 27 | 25 | 26 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 24 | 9 | 18 | 18 |
| `boot_protocol::x86_paging::level_shift` | kernel | 24 | 21 | | |
| `kernel::arch::current::paging::table_at` | kernel | 19 | | 24 | |
| `<kernel::syscall::mem::FramePins as core::ops::drop::Drop>::drop` | kernel | 22 | 20 | 17 | 19 |
| `kernel::arch::current::paging::entry` | kernel | | | 22 | 22 |
| `kernel::cap::object::release_ref` | kernel | 21 | | 21 | |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | | | 20 | 11 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 18 | 18 | 18 | 12 |
| `boot_protocol::riscv_paging::vpn_index` | kernel | | | 18 | 12 |
| `kernel::arch::current::paging::descend_alloc::<kernel::arch::current::paging::map_user_page_pooled::{closure#0}>` | kernel | 14 | 6 | 18 | 6 |
| `<kernel::arch::current::paging::PageTableEntry>::new_page` | kernel | 17 | 9 | 17 | 14 |
| `core::ptr::drop_glue::<kernel::syscall::mem::FramePins>` | kernel | 6 | 4 | 15 | 17 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 17 | 11 | | |
| `<kernel::cap::slot::Rights>::contains` | kernel | 16 | 11 | 10 | 10 |
| `kernel::syscall::mem::map_permissions` | kernel | 16 | 16 | 8 | 8 |
| `<boot_protocol::riscv_paging::PagingMode>::levels` | kernel | | | 2 | 15 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 9 | 9 | 15 | 12 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 15 | 3 | 6 | 9 |
| `<kernel::cap::object::MemoryObject>::read_lock` | kernel | 9 | 13 | 12 | 15 |
| `kernel::arch::current::paging::names_table` | kernel | 6 | 15 | | |
| `kernel::arch::current::paging::root_level` | kernel | 4 | 15 | 2 | |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 12 | 12 | 15 | 15 |
| `kernel::mm::user_page_range` | kernel | 8 | 8 | 15 | 5 |
| `kernel::syscall::dispatch_in_range` | kernel | 13 | 13 | 15 | 13 |
| `ktest::bench::fault::serve_faults` | ktest | 15 | 8 | 2 | 2 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::MemoryCap>` | kernel | 8 | 5 | 14 | 14 |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 11 | 4 | 13 | 8 |
| `<bench::stats::Samples>::record` | ktest | 10 | 13 | 13 | 13 |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 9 | 9 | 12 | 12 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 12 | 10 | 6 | 6 |
| `kernel::arch::current::paging::translate_user_page` | kernel | 12 | 3 | 8 | 2 |
| `kernel::arch::current::paging::user_va_top` | kernel | 12 | 12 | 6 | 7 |
| `kernel::arch::nospec::mask_span_u64` | kernel | 12 | 12 | 12 | 9 |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | 8 | 9 | 11 | 3 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 3 | 10 | 6 | 1 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 3 | 3 | 10 | 10 |
| `kernel::arch::current::paging::new_user_leaf` | kernel | 9 | 10 | | |
| `<kernel::cap::object::MemoryReadGuard>::acquire` | kernel | 5 | | 9 | |
| `<kernel::cap::slot::CapTag as core::cmp::PartialEq>::eq` | kernel | 9 | 5 | 6 | 6 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 6 | 4 | 9 | 9 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 9 | | | |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 6 | 6 | 9 | 9 |
| `kernel::arch::current::paging::user_walk_or_alloc_pooled` | kernel | 9 | 9 | | |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 6 | 9 |
| `kernel::cap::object::references_in` | kernel | | | 9 | |
| `kernel::percpu::preempt_enable` | kernel | 9 | 1 | 7 | 5 |
| `syscall::arch::current::syscall6` | ktest | 8 | 9 | 7 | 7 |
| `<boot_protocol::x86_paging::PagingDepth>::from_levels` | kernel | 8 | | | |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 6 | 3 | 8 | 4 |
| `seraph_enter_from_user` | kernel | 8 | 8 | | |
| 67 functions below 8 each |  | 159 | 145 | 178 | 146 |

#### `ktest.fault_round_trip placement=same leg=resume cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `memset` | ktest | 93 | | 239 | |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 113 | 73 | 127 | 85 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 96 | 96 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 58 | 58 | 60 | 40 |
| `kernel::syscall::pin_checked` | kernel | 42 | 42 | 58 | 45 |
| `kernel::syscall::ipc::reply_to_fault` | kernel | 45 | 34 | 51 | 39 |
| `kernel::arch::current::context::switch` | kernel | 46 | 46 | 37 | 37 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 30 | 20 | 45 | 21 |
| `kernel::syscall::ipc::sys_ipc_reply_recv` | kernel | 41 | 36 | 35 | 31 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 18 | 19 | 39 | 37 |
| `kernel::ipc::endpoint::endpoint_recv` | kernel | 32 | 19 | 39 | 22 |
| `kernel::arch::current::idt::isr_page_fault` | kernel | 38 | 38 | | |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `<ipc::IpcMessage>::stage_send` | ktest | 37 | | 35 | |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 23 | 27 | 34 | 32 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 34 | 34 | | |
| `kernel::sched::enqueue_and_wake_at` | kernel | 17 | 17 | 34 | 14 |
| `kernel::ipc::endpoint::bind_next_sender` | kernel | 21 | 17 | 33 | 33 |
| `kernel::syscall::ipc::wake_replied` | kernel | 29 | 24 | 33 | 27 |
| `kernel::ipc::fault::dispatch` | kernel | 18 | 17 | 32 | 31 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 31 | 30 | 20 | 20 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 13 | 12 | 29 | 6 |
| `kernel::sched::schedule` | kernel | 8 | 8 | 29 | 29 |
| `<kernel::ipc::recv_park::RecvQueue>::push` | kernel | 24 | 3 | 27 | 2 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 27 | 23 | 27 | 22 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 20 | 12 | 25 | 25 |
| `kernel::sched::link_woken_fair_tail` | kernel | 16 | 15 | 24 | 3 |
| `kernel::syscall::ipc::deposit_reply` | kernel | 19 | 11 | 24 | 13 |
| `kernel::ipc::endpoint::endpoint_reply` | kernel | 20 | 7 | 23 | 8 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 10 | 8 | 20 | 22 |
| `kernel::percpu::per_cpu_ptr` | kernel | 22 | 6 | 11 | |
| `kernel::sched::is_fair_level` | kernel | 22 | 18 | 19 | 15 |
| `kernel::sched::mark_dispatched` | kernel | 19 | 8 | 22 | 9 |
| `<kernel::ipc::WaitQueue>::push` | kernel | 20 | 9 | 16 | 9 |
| `kernel::sched::turn::take_back` | kernel | 19 | 3 | 19 | 3 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 18 | 14 |
| `kernel::ipc::endpoint::release_unreplied_caller` | kernel | 16 | 4 | 18 | 4 |
| `kernel::sched::link_woken_at::<0, true>` | kernel | 17 | 12 | 18 | 10 |
| `kernel::sched::lock_for_wake` | kernel | 12 | 6 | 18 | 11 |
| `<bench::stats::Samples>::record` | ktest | 18 | 10 | 12 | 10 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 17 | 13 | 14 | 12 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 8 | 9 | 16 | 17 |
| `kernel::arch::current::interrupts::trap_dispatch` | kernel | | | 11 | 17 |
| `kernel::syscall::dispatch` | kernel | 4 | 11 | 17 | 17 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 17 | 12 | 17 | 17 |
| `ktest::bench::fault::serve_faults` | ktest | 17 | 17 | 13 | 15 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_fair_tail` | kernel | 15 | 11 | 11 | 8 |
| `kernel::syscall::dispatch_in_range` | kernel | 10 | 10 | 11 | 15 |
| `kernel::syscall::ipc::preallocate_receive` | kernel | 6 | | 15 | 4 |
| `<kernel::ipc::recv_park::RecvParkTable>::record` | kernel | 8 | 10 | 11 | 12 |
| `<kernel::sched::run_queue::PerCpuScheduler>::finish_dequeue` | kernel | 8 | 3 | 12 | 6 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_due` | kernel | 11 | 6 | 12 | 5 |
| `kernel::sched::last_non_idle_tick` | kernel | 12 | 6 | 11 | 5 |
| `ktest::bench::fault::resume_and_recv` | ktest | 11 | 9 | 8 | 12 |
| `syscall::arch::current::syscall_ipc_reply_recv` | ktest | 6 | 12 | 6 | 12 |
| `kernel::arch::current::idt::page_fault_handler` | kernel | 10 | 8 | | |
| `kernel::ipc::fault::deliver_once` | kernel | 10 | 1 | 10 | 1 |
| `kernel::sched::place_wake_of::<true, kernel::sched::KernelWake>` | kernel | 5 | 5 | 10 | 4 |
| `kernel::sched::turn::lender_tag` | kernel | 4 | 4 | 10 | 7 |
| 144 functions below 10 each |  | 417 | 288 | 385 | 281 |

#### `ktest.fault_round_trip placement=same leg=total cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 764 | |
| `memset` | ktest | 178 | 85 | 453 | 214 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 290 | 290 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 226 | 146 | 254 | 170 |
| `kernel::syscall::pin_checked` | kernel | 168 | 141 | 232 | 180 |
| `memcpy` | ktest | 187 | | 6 | |
| `kernel::syscall::mem::sys_mem_map` | kernel | 130 | 117 | 118 | 116 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 124 | 120 | 126 | 81 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 124 | 124 | | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 80 | 48 | 100 | 100 |
| `compiler_builtins::mem::memcpy` | kernel | | | 94 | 91 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::sched::commit_blocked_under_local_lock` | kernel | 60 | 35 | 90 | 38 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 70 | 22 | 81 | 46 |
| `kernel::arch::current::paging::read_entry` | kernel | 80 | 20 | | |
| `kernel::arch::current::idt::isr_page_fault` | kernel | 78 | 78 | | |
| `<ipc::IpcMessage>::from_delivery` | ktest | 74 | | 77 | |
| `kernel::ipc::fault::dispatch` | kernel | 34 | 29 | 75 | 57 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 38 | 34 | 74 | 71 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 74 | 14 | 68 | 16 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 74 | 66 |
| `kernel::syscall::dispatch` | kernel | 30 | 46 | 68 | 73 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 44 | 52 | 69 | 66 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 67 | 68 | 42 | 40 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 34 | 34 | 68 | 28 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 68 | 47 | 68 | 68 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 63 | 45 | 61 | 42 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 27 | 25 | 61 | 14 |
| `kernel::ipc::fault::deliver_once` | kernel | 56 | 46 | 60 | 40 |
| `kernel::sched::wake_linking::<0>` | kernel | 38 | 18 | 60 | 28 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `ipc::ipc_reply_recv` | ktest | 16 | 24 | 16 | 57 |
| `memcpy` | kernel | 56 | 56 | 6 | 6 |
| `boot_protocol::x86_paging::table_index` | kernel | 52 | 27 | | |
| `kernel::syscall::ipc::reply_to_fault` | kernel | 45 | 34 | 51 | 39 |
| `ktest::bench::fault::serve_faults` | ktest | 50 | 42 | 30 | 35 |
| `<kernel::mm::address_space::AddressSpace>::map_page_pooled` | kernel | 42 | 19 | 48 | 42 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 48 | 24 | 42 | 29 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 22 | 18 | 43 | 45 |
| `kernel::percpu::per_cpu_ptr` | kernel | 44 | 12 | 22 | |
| `kernel::sched::mark_dispatched` | kernel | 38 | 16 | 44 | 18 |
| `kernel::syscall::ipc::sys_ipc_reply_recv` | kernel | 41 | 36 | 36 | 31 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 40 | 31 |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | | | 40 | 21 |
| `kernel::arch::current::paging::map_user_page_pooled` | kernel | 20 | 6 | 39 | 8 |
| `kernel::ipc::endpoint::endpoint_recv` | kernel | 32 | 19 | 39 | 22 |
| `kernel::syscall::mem::map_range` | kernel | 38 | 30 | 37 | 29 |
| `<ipc::IpcMessage>::stage_send` | ktest | 37 | | 35 | |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 36 | 19 | 33 | 16 |
| `kernel::arch::current::paging::table_at` | kernel | 19 | | 36 | |
| `kernel::sched::lock_for_wake` | kernel | 24 | 12 | 36 | 22 |
| `kernel::arch::current::speculation::index_mask` | kernel | 34 | 35 | 33 | 34 |
| `kernel::cap::object::release_ref` | kernel | 35 | | 35 | |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 34 | 26 | 30 | 25 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 34 | 34 |
| `kernel::arch::current::interrupts::trap_dispatch` | kernel | | | 27 | 34 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 34 | 22 | | |
| 321 functions below 34 each |  | 2272 | 1633 | 2367 | 1752 |

#### `ktest.thread_lifecycle cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `memset` | kernel | 7139 | 7097 | 21325 | 21325 |
| `kernel::arch::current::cpu::fill_words` | kernel | 2051 | 2051 | 2584 | 2566 |
| `<kernel::cap::cspace::CSpace>::grow` | kernel | 2280 | 1671 | 2350 | 1787 |
| `<kernel::cap::cspace::CSpace>::slot_mut` | kernel | 1460 | 948 | 1826 | 1720 |
| `kernel::stack_depth::lowest_written::<kernel::stack_depth::used_bytes::{closure#0}>` | kernel | 1774 | 964 | 1186 | 1519 |
| `kernel::stack_depth::used_bytes::{closure#0}` | kernel | 1580 | | 1538 | 316 |
| `<kernel::cap::registry::CSpaceRegistry>::entry` | kernel | 1386 | 420 | 1232 | 457 |
| `kernel::cap::derivation::resolve_slot_mut` | kernel | 966 | 721 | 1138 | 145 |
| `<kernel::cap::registry::CSpaceRegistry>::slot` | kernel | 924 | 495 | 847 | 478 |
| `<kernel::cap::registry::CSpaceRegistry>::lookup` | kernel | 758 | 594 | 906 | 529 |
| `<kernel::cap::slot::CapabilitySlot>::set_next_free` | kernel | 460 | 460 | 845 | 845 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 829 | 829 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 816 | 310 | 612 | 612 |
| `kernel::syscall::pin_checked` | kernel | 546 | 350 | 754 | 585 |
| `kernel::cap::drain::drain_batch` | kernel | 659 | 649 | 606 | 538 |
| `kernel::cap::cspace::fill_sentinel::<kernel::cap::cspace::CSpacePage, 128>` | kernel | 448 | 176 | 641 | 385 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 443 | 264 | 566 | 477 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 530 | 530 | | |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 408 | 407 | 510 | 510 |
| `kernel::cap::drain::examine` | kernel | 456 | 344 | 455 | 399 |
| `kernel::cap::drain::examine::{closure#0}` | kernel | 448 | | 224 | |
| `kernel::cap::arena::sort_list::<kernel::cap::object::ArenaPage, kernel::cap::object::free_donation_group::{closure#1}, kernel::cap::object::free_donation_group::{closure#2}, kernel::cap::object::free_donation_group::{closure#3}, kernel::cap::object::free_donation_group::{closure#0}>` | kernel | 417 | 392 | 298 | 325 |
| `kernel::arch::current::speculation::index_mask` | kernel | 359 | 359 | 359 | 359 |
| `kernel::syscall::dispatch` | kernel | 142 | 219 | 301 | 336 |
| `<kernel::cap::slot::CapTag as core::cmp::PartialEq>::eq` | kernel | 320 | 223 | 238 | 160 |
| `kernel::cap::cspace::fill_sentinel::<kernel::cap::cspace::DirPage<kernel::cap::cspace::CSpacePage>, 64>` | kernel | 224 | 88 | 320 | 194 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 318 | 302 | 312 | 228 |
| `kernel::cap::cspace::fill_sentinel::<kernel::cap::cspace::DirPage<kernel::cap::cspace::DirPage<kernel::cap::cspace::CSpacePage>>, 63>` | kernel | 256 | 90 | 315 | 191 |
| `kernel::stack_depth::lowest_written::<kernel::stack_depth::used_bytes::{closure#0}>::{closure#0}` | kernel | 241 | 308 | | |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 204 | 306 |
| `<kernel::cap::cspace::CSpace>::for_each_object_by_leaf::<kernel::cap::object::dealloc_object_one::{closure#5}, kernel::cap::object::dealloc_object_one::{closure#4}>` | kernel | 271 | 263 | 295 | 284 |
| 529 functions below 277 each |  | 11121 | 7919 | 11839 | 8260 |

#### `ktest.context_switch_pair cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::sched::schedule_dispatch::<false>` | kernel | 264 | 172 | 292 | 204 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 194 | 194 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 124 | 124 | | |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 82 | 18 | 76 | 20 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 40 | 30 | 70 | 68 |
| `kernel::syscall::dispatch` | kernel | 24 | 38 | 64 | 64 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 48 | 16 | 52 | 30 |
| `kernel::percpu::per_cpu_ptr` | kernel | 44 | 12 | 22 | |
| `kernel::sched::mark_dispatched` | kernel | 38 | 16 | 44 | 18 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 40 | 31 |
| `kernel::sched::requeue_local` | kernel | 10 | 38 | 4 | 16 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 36 | 36 | 36 | 24 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 34 | 34 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 33 | 33 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 32 | 24 | 30 | 24 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 22 | 20 | 32 | 4 |
| `kernel::syscall::dispatch_in_range` | kernel | 28 | 28 | 24 | 28 |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | 22 | 10 |
| `kernel::arch::current::gdt::load_iopb` | kernel | 22 | 7 | | |
| `<kernel::sched::Outgoing>::owned_by_another_cpu` | kernel | 20 | 20 | 12 | 6 |
| `<kernel::sched::run_queue::PerCpuScheduler>::idle` | kernel | 16 | 14 | 18 | 14 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 18 | 18 | 12 | 14 |
| `kernel::arch::current::fpu::switch_out_save` | kernel | 14 | 14 | 18 | 18 |
| `kernel::sched::idle_wake_for` | kernel | 16 | | 18 | |
| `kernel::arch::current::fpu::restore_v_from` | kernel | | | 17 | 17 |
| `<kernel::sched::run_queue::PerCpuScheduler>::requeue_at_tail` | kernel | 12 | 6 | 16 | 8 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 8 | 14 | 14 | 16 |
| `kernel::sched::run_queue::queue_of` | kernel | 16 | 16 | 10 | 10 |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::current` | kernel | 2 | 2 | 14 | 2 |
| `kernel::ipc::upcall::return_work_of` | kernel | 14 | 8 | 10 | 6 |
| `<kernel::sched::run_queue::PerCpuScheduler>::finish_dequeue` | kernel | 10 | 4 | 12 | 4 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_at` | kernel | 8 | | 12 | |
| `kernel::arch::current::gdt::current_tss` | kernel | 12 | 2 | | |
| `kernel::sched::run_queue::queues_above_rank` | kernel | 8 | 12 | 12 | 12 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 12 | 8 | 10 | 6 |
| `<kernel::sched::Outgoing>::requeue` | kernel | 10 | 10 | 10 | 8 |
| `<kernel::sync::Spinlock>::release_lock_only` | kernel | 4 | 4 | 10 | 10 |
| `__x86_indirect_thunk_r11` | kernel | 10 | 10 | | |
| `kernel::mm::stack_guard::live::flush_before_run` | kernel | 10 | 4 | 2 | 2 |
| `kernel::percpu::set_current_thread` | kernel | 10 | 2 | 8 | 2 |
| `kernel::sched::run_limit::reset_current` | kernel | 10 | 2 | 8 | 2 |
| `kernel::sched::watchdog_mark_non_idle` | kernel | 6 | 4 | 6 | 10 |
| `kernel::syscall::leave_syscall` | kernel | 10 | 6 | 10 | 4 |
| `kernel::arch::current::fpu::make_live` | kernel | | | 9 | 4 |
| `<kernel::arch::current::trap_frame::TrapFrame>::step_past_syscall` | kernel | | | 8 | 8 |
| `<kernel::sched::fpu_switch::Owner>::of::<kernel::sched::thread::ThreadControlBlock>` | kernel | 8 | 8 | 2 | 2 |
| `<kernel::sched::run_queue::PerCpuScheduler>::outranked` | kernel | 8 | | 6 | |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 6 | 6 | 6 | 8 |
| `kernel::arch::current::fpu::units_off` | kernel | | | 8 | 8 |
| `kernel::arch::current::gdt::set_rsp0` | kernel | 8 | 4 | | |
| `kernel::percpu::current_scheduler` | kernel | 8 | | 6 | |
| `kernel::percpu::fpu_owner_for` | kernel | 8 | | 4 | |
| `kernel::percpu::guard_epoch_flushed` | kernel | 8 | | 8 | 2 |
| `kernel::sched::run_queue::queue_index` | kernel | | 4 | | 8 |
| `kernel::sched::this_cpu_diag` | kernel | 8 | | 6 | |
| `syscall::arch::current::syscall2` | ktest | 8 | 8 | 4 | 4 |
| 45 functions below 8 each |  | 115 | 101 | 110 | 93 |

#### `ktest.context_switch_pair iopb=none cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::sched::schedule_dispatch::<false>` | kernel | 264 | 172 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 124 | 124 | | |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | | |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 82 | 18 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 48 | 16 | | |
| `kernel::percpu::per_cpu_ptr` | kernel | 44 | 12 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 40 | 30 | | |
| `kernel::sched::mark_dispatched` | kernel | 38 | 16 | | |
| `kernel::sched::requeue_local` | kernel | 10 | 38 | | |
| `kernel::syscall::dispatch` | kernel | 24 | 38 | | |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 36 | 36 | | |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 32 | 24 | | |
| `kernel::syscall::dispatch_in_range` | kernel | 28 | 28 | | |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | | |
| `kernel::arch::current::cpu::current_cpu` | kernel | 22 | 20 | | |
| `<kernel::sched::Outgoing>::owned_by_another_cpu` | kernel | 20 | 20 | | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 18 | 18 | | |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | | |
| `kernel::arch::current::gdt::load_iopb` | kernel | 18 | 6 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::idle` | kernel | 16 | 14 | | |
| `kernel::sched::idle_wake_for` | kernel | 16 | | | |
| `kernel::sched::run_queue::queue_of` | kernel | 16 | 16 | | |
| `kernel::sched::schedule` | kernel | 16 | 16 | | |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 8 | 14 | | |
| `kernel::arch::current::fpu::switch_out_save` | kernel | 14 | 14 | | |
| `kernel::ipc::upcall::return_work_of` | kernel | 14 | 8 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::requeue_at_tail` | kernel | 12 | 6 | | |
| `kernel::arch::current::gdt::current_tss` | kernel | 12 | 2 | | |
| `kernel::sched::run_queue::queues_above_rank` | kernel | 8 | 12 | | |
| `kernel::syscall::stamp_syscall_entry` | kernel | 12 | 8 | | |
| `<kernel::sched::Outgoing>::requeue` | kernel | 10 | 10 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::finish_dequeue` | kernel | 10 | 4 | | |
| `__x86_indirect_thunk_r11` | kernel | 10 | 10 | | |
| `kernel::mm::stack_guard::live::flush_before_run` | kernel | 10 | 4 | | |
| `kernel::percpu::set_current_thread` | kernel | 10 | 2 | | |
| `kernel::sched::run_limit::reset_current` | kernel | 10 | 2 | | |
| `kernel::syscall::leave_syscall` | kernel | 10 | 6 | | |
| `<kernel::sched::fpu_switch::Owner>::of::<kernel::sched::thread::ThreadControlBlock>` | kernel | 8 | 8 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_at` | kernel | 8 | | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::outranked` | kernel | 8 | | | |
| `kernel::arch::current::gdt::set_rsp0` | kernel | 8 | 4 | | |
| `kernel::percpu::current_scheduler` | kernel | 8 | | | |
| `kernel::percpu::fpu_owner_for` | kernel | 8 | | | |
| `kernel::percpu::guard_epoch_flushed` | kernel | 8 | | | |
| `kernel::sched::this_cpu_diag` | kernel | 8 | | | |
| `syscall::arch::current::syscall2` | ktest | 8 | 8 | | |
| `bench::arch::current::cycles` | ktest | 7 | 6 | | |
| 40 functions below 7 each |  | 126 | 112 | | |

#### `ktest.context_switch_pair iopb=bound cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::sched::schedule_dispatch::<false>` | kernel | 264 | 172 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 124 | 124 | | |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | | |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 82 | 18 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 48 | 16 | | |
| `kernel::percpu::per_cpu_ptr` | kernel | 44 | 12 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 40 | 30 | | |
| `kernel::sched::mark_dispatched` | kernel | 38 | 16 | | |
| `kernel::sched::requeue_local` | kernel | 10 | 38 | | |
| `kernel::syscall::dispatch` | kernel | 24 | 38 | | |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 36 | 36 | | |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 32 | 24 | | |
| `kernel::syscall::dispatch_in_range` | kernel | 28 | 28 | | |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | | |
| `kernel::arch::current::cpu::current_cpu` | kernel | 22 | 20 | | |
| `kernel::arch::current::gdt::load_iopb` | kernel | 22 | 7 | | |
| `<kernel::sched::Outgoing>::owned_by_another_cpu` | kernel | 20 | 20 | | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 18 | 18 | | |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::idle` | kernel | 16 | 14 | | |
| `kernel::sched::idle_wake_for` | kernel | 16 | | | |
| `kernel::sched::run_queue::queue_of` | kernel | 16 | 16 | | |
| `kernel::sched::schedule` | kernel | 16 | 16 | | |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 8 | 14 | | |
| `kernel::arch::current::fpu::switch_out_save` | kernel | 14 | 14 | | |
| `kernel::ipc::upcall::return_work_of` | kernel | 14 | 8 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::requeue_at_tail` | kernel | 12 | 6 | | |
| `kernel::arch::current::gdt::current_tss` | kernel | 12 | 2 | | |
| `kernel::sched::run_queue::queues_above_rank` | kernel | 8 | 12 | | |
| `kernel::syscall::stamp_syscall_entry` | kernel | 12 | 8 | | |
| `<kernel::sched::Outgoing>::requeue` | kernel | 10 | 10 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::finish_dequeue` | kernel | 10 | 4 | | |
| `__x86_indirect_thunk_r11` | kernel | 10 | 10 | | |
| `kernel::mm::stack_guard::live::flush_before_run` | kernel | 10 | 4 | | |
| `kernel::percpu::set_current_thread` | kernel | 10 | 2 | | |
| `kernel::sched::run_limit::reset_current` | kernel | 10 | 2 | | |
| `kernel::syscall::leave_syscall` | kernel | 10 | 6 | | |
| `<kernel::sched::fpu_switch::Owner>::of::<kernel::sched::thread::ThreadControlBlock>` | kernel | 8 | 8 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_at` | kernel | 8 | | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::outranked` | kernel | 8 | | | |
| `kernel::arch::current::gdt::set_rsp0` | kernel | 8 | 4 | | |
| `kernel::percpu::current_scheduler` | kernel | 8 | | | |
| `kernel::percpu::fpu_owner_for` | kernel | 8 | | | |
| `kernel::percpu::guard_epoch_flushed` | kernel | 8 | | | |
| `kernel::sched::this_cpu_diag` | kernel | 8 | | | |
| `syscall::arch::current::syscall2` | ktest | 8 | 8 | | |
| `bench::arch::current::cycles` | ktest | 7 | 6 | | |
| 41 functions below 7 each |  | 126 | 115 | | |

#### `ktest.thread_read_mem_page cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | kernel | | | 5166 | 5162 |
| `memcpy` | kernel | 1056 | 1056 | 4 | 4 |
| `kernel::arch::current::paging::read_entry` | kernel | 160 | 28 | | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 96 | 96 |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | | | 80 | 43 |
| `<kernel::mm::address_space::AddressSpace>::copy_caller_memory` | kernel | 70 | 38 | 72 | 61 |
| `kernel::mm::address_space::page_spans::{closure#0}` | kernel | 55 | 69 | 72 | 60 |
| `boot_protocol::x86_paging::table_index` | kernel | 68 | 36 | | |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 68 | 44 | | |
| `<kernel::mm::address_space::AddressSpace>::copy_user_bytes` | kernel | 66 | 34 | 67 | 62 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 62 | 62 | | |
| `kernel::arch::current::paging::names_table` | kernel | 24 | 60 | | |
| `kernel::arch::current::paging::translate_user_page` | kernel | 60 | 23 | 22 | 4 |
| `kernel::syscall::pin_checked` | kernel | 42 | 42 | 58 | 45 |
| `kernel::arch::current::paging::entry` | kernel | | | 56 | 52 |
| `kernel::syscall::thread::sys_thread_read_mem` | kernel | 38 | 33 | 49 | 46 |
| `kernel::arch::current::paging::table_at` | kernel | | | 48 | |
| `kernel::syscall::dispatch` | kernel | 18 | 27 | 36 | 41 |
| `boot_protocol::riscv_paging::vpn_index` | kernel | | | 36 | 24 |
| `boot_protocol::x86_paging::level_shift` | kernel | 36 | 18 | | |
| `<kernel::mm::address_space::AddressSpace>::copy_user_bytes::{closure#0}` | kernel | 32 | 6 | 7 | 5 |
| `<kernel::syscall::thread::AspacePin>::of_thread` | kernel | 30 | 26 | 32 | 24 |
| 94 functions below 32 each |  | 562 | 382 | 552 | 459 |

#### `ktest.event_post_recv cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 194 | 194 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 124 | 124 | | |
| `kernel::syscall::pin_checked` | kernel | 84 | 84 | 116 | 90 |
| `kernel::syscall::dispatch` | kernel | 24 | 38 | 64 | 64 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 40 | 24 | 50 | 50 |
| `kernel::ipc::event_queue::event_queue_post` | kernel | 40 | 22 | 50 | 40 |
| `kernel::ipc::event_queue::event_queue_recv` | kernel | 28 | | 35 | |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 34 | 24 | 34 | 34 |
| `kernel::syscall::dispatch_in_range` | kernel | 25 | 25 | 28 | 31 |
| `kernel::syscall::ipc::sys_event_recv` | kernel | 25 | 21 | 24 | 14 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 24 | 23 | 24 | 16 |
| `kernel::syscall::ipc::sys_event_post` | kernel | 19 | 15 | 17 | 13 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::ipc::event_queue::pop_entry_locked` | kernel | 17 | 13 | 18 | 13 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 14 | 17 | 8 | 7 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 16 | 6 | 12 | 12 |
| `kernel::arch::current::speculation::index_mask` | kernel | 16 | 16 | 16 | 16 |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 9 | 9 | 14 | 14 |
| `kernel::cap::object::release_ref` | kernel | 14 | | 14 | |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 6 | 4 | 12 | 12 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 12 | 8 | 10 | 6 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 9 | 9 | 9 | 11 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 6 | 3 | 10 | |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 10 | 2 | 4 | 6 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 10 | 10 | 6 | 6 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 8 | 8 | 10 | 10 |
| `kernel::ipc::event_queue::ring_step` | kernel | 10 | 9 | 5 | 6 |
| `kernel::syscall::leave_syscall` | kernel | 10 | 6 | 10 | 4 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::EventQueueCap>` | kernel | 6 | 6 | 10 | 10 |
| `<kernel::arch::current::trap_frame::TrapFrame>::step_past_syscall` | kernel | | | 8 | 8 |
| `kernel::sched::this_cpu_diag` | kernel | 8 | | 6 | |
| `bench::arch::current::cycles` | ktest | 7 | 6 | 1 | 1 |
| `<kernel::cap::slot::CapTag as core::cmp::PartialEq>::eq` | kernel | 6 | 2 | 4 | 4 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 4 | 6 |
| `kernel::cap::object::references_in` | kernel | | | 6 | |
| `<bench::counters::Counters>::read` | ktest | 6 | | 6 | |
| `ktest::bench::event::bench_event_post_recv` | ktest | | 6 | | 4 |
| `syscall::arch::current::syscall3` | ktest | 5 | 5 | 5 | 6 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 5 | 5 | 5 | 5 |
| `kernel::sched::run_limit::reset_current` | kernel | 5 | 1 | 4 | 1 |
| `syscall::arch::current::syscall2_ret3` | ktest | 4 | 5 | 4 | 4 |
| `<kernel::arch::current::trap_frame::TrapFrame>::set_ipc_return_with_badge` | kernel | 4 | 3 | 3 | 4 |
| `<kernel::syscall::UserFrame>::new` | kernel | 4 | | 2 | |
| `<kernel::syscall::UserFrame>::syscall_nr` | kernel | 4 | | 4 | |
| `kernel::arch::current::cpu::debug_assert_kernel_entry_flags` | kernel | 4 | | 4 | |
| `kernel::arch::current::speculation::hide` | kernel | 2 | 2 | 4 | 4 |
| `kernel::arch::nospec::mask_if` | kernel | 4 | 4 | | |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>::{closure#0}` | kernel | 2 | 4 | 2 | |
| `kernel::syscall::finish_syscall` | kernel | 4 | 4 | 4 | 4 |
| 17 functions below 4 each |  | 21 | 21 | 29 | 23 |

#### `ktest.wait_set_cycle cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 485 | 485 |
| `kernel::syscall::pin_checked` | kernel | 252 | 170 | 348 | 270 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 310 | 310 | | |
| `memset` | kernel | 112 | 112 | 255 | 255 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 183 | 108 | 234 | 195 |
| `kernel::ipc::wait_set::wait_set_drop::<kernel::cap::object::dealloc_object_one::{closure#8}>` | kernel | 173 | 176 | 233 | 202 |
| `<kernel::ipc::wait_set::WaitSetState>::new` | kernel | 206 | 71 | 153 | 87 |
| `kernel::syscall::dispatch` | kernel | 84 | 127 | 176 | 196 |
| `<kernel::cap::cspace::CSpace>::slot_mut` | kernel | 114 | 84 | 138 | 124 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 128 | 48 | 96 | 96 |
| `kernel::syscall::dispatch_cold` | kernel | 116 | 98 | 116 | 110 |
| `kernel::syscall::ipc::sys_wait_set_add` | kernel | 96 | 68 | 115 | 66 |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 102 | 65 | 102 | 102 |
| `kernel::syscall::ipc::sys_wait_set_remove` | kernel | 84 | 56 | 94 | 54 |
| `kernel::arch::current::speculation::index_mask` | kernel | 85 | 87 | 87 | 87 |
| `kernel::syscall::cap::sys_cap_delete` | kernel | 59 | 36 | 86 | 60 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 83 | 79 | 84 | 56 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 64 | 64 | 80 | 80 |
| `kernel::syscall::cap::sys_cap_create_wait_set` | kernel | 75 | 43 | 78 | 72 |
| `kernel::syscall::dispatch_in_range` | kernel | 65 | 67 | 76 | 66 |
| `kernel::cap::retype::retype_allocate` | kernel | 58 | 34 | 71 | 37 |
| `kernel::cap::object::dealloc_object_one` | kernel | 55 | 28 | 66 | 43 |
| `syscall_abi::wait_set_retype_bytes` | kernel | 52 | 19 | 56 | 26 |
| `<kernel::cap::registry::CSpaceRegistry>::entry` | kernel | 54 | 19 | 48 | 23 |
| `<kernel::cap::registry::CSpaceRegistry>::slot` | kernel | 36 | 29 | 33 | 53 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 49 | 52 | 28 | 26 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 30 | 26 | 50 | 28 |
| `kernel::cap::retype::retype_free` | kernel | 41 | 24 | 50 | 35 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 35 | 33 | 47 | 49 |
| `<kernel::cap::registry::CSpaceRegistry>::lookup` | kernel | 36 | 18 | 48 | 16 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 32 | 48 |
| `kernel::syscall::ipc::wait_set_source` | kernel | 48 | 30 | 44 | 23 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 45 | | | |
| `kernel::cap::derivation::unlink_node` | kernel | 37 | 23 | 42 | 45 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 43 | 8 | 21 | 21 |
| `<kernel::cap::cspace::CSpace>::pop_free_slot` | kernel | 37 | 42 | 41 | 41 |
| `<kernel::ipc::wait_set::WaitSetMember>::is_occupied` | kernel | 41 | 42 | 23 | 23 |
| `kernel::cap::object::release_ref` | kernel | 42 | | 42 | |
| `kernel::ipc::wait_set::waitset_add` | kernel | 25 | 12 | 42 | 29 |
| `<kernel::cap::cspace::CSpace>::free_slot` | kernel | 36 | 33 | 36 | 41 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 26 | 41 | 23 | 29 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 22 | 15 | 39 | 40 |
| `kernel::cap::derivation::reparent_children` | kernel | 28 | 21 | 40 | 32 |
| `seraph_enter_from_user` | kernel | 40 | 40 | | |
| `<kernel::cap::slot::CapTag as core::cmp::PartialEq>::eq` | kernel | 37 | 18 | 26 | 17 |
| `<kernel::ipc::wait_set::WaitSetState>::pop_ready::<&kernel::ipc::wait_set::next_ready_member::{closure#0}>` | kernel | 36 | 21 | 37 | 23 |
| `kernel::ipc::wait_set::waitset_remove` | kernel | 36 | 18 | 33 | 13 |
| `<kernel::ipc::wait_set::WaitSetState>::install::<kernel::ipc::wait_set::waitset_add::{closure#0}>` | kernel | 35 | 24 | 31 | 27 |
| `<kernel::cap::cspace::CSpace>::insert_cap` | kernel | 30 | 3 | 33 | 4 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>::{closure#0}` | kernel | 16 | 32 | 16 | |
| `kernel::ipc::wait_set::waitset_wait` | kernel | 26 | 4 | 32 | 4 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 31 | 23 | 19 | 19 |
| `kernel::cap::object::dealloc_object::{closure#0}` | kernel | 1 | 17 | 3 | 31 |
| `kernel::ipc::interrupt_all_waiters` | kernel | 18 | 16 | 31 | 30 |
| `kernel::sched::check_lock_hold_preemptible` | kernel | 20 | 10 | 30 | 10 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 30 | 20 | 25 | 15 |
| `<kernel::cap::object::MemoryObject>::read_lock` | kernel | 18 | 21 | 24 | 28 |
| `<kernel::cap::slot::SlotId>::with_epoch` | kernel | 3 | 9 | 3 | 27 |
| `<kernel::ipc::wait_set::WaitSetState>::push_ready` | kernel | 27 | 16 | 26 | 27 |
| `<kernel::ipc::wait_set::WaitSetState>::vacate_member` | kernel | 27 | 18 | 18 | 18 |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | 22 | 8 | 26 | |
| `kernel::cap::retype::round_to_class` | kernel | 17 | 26 | 14 | 23 |
| `<kernel::cap::derivation::DerivationLock>::write_lock` | kernel | 20 | 11 | 25 | 13 |
| `kernel::syscall::leave_syscall` | kernel | 25 | 15 | 25 | 10 |
| 127 functions below 25 each |  | 689 | 511 | 760 | 500 |

#### `ktest.tlb_shootdown_unmap cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `kernel::syscall::mem::sys_mem_unmap` | kernel | 59 | 44 | 61 | 82 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 62 | 62 | | |
| `kernel::syscall::pin_checked` | kernel | 42 | 15 | 58 | 45 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 48 | 48 |
| `kernel::syscall::dispatch` | kernel | 18 | 27 | 36 | 41 |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | 14 | 3 | 40 | 20 |
| `kernel::arch::current::paging::read_entry` | kernel | 40 | 10 | | |
| `kernel::mm::tlb_shootdown::shootdown_range` | kernel | 23 | 26 | 32 | 40 |
| `boot_protocol::x86_paging::table_index` | kernel | 34 | 21 | | |
| `kernel::arch::current::paging::names_table` | kernel | 16 | 30 | | |
| `kernel::syscall::dispatch_cold` | kernel | 30 | 25 | 29 | 27 |
| `kernel::arch::current::paging::entry` | kernel | 3 | 3 | 28 | 28 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 20 | 12 | 25 | 25 |
| `<kernel::mm::address_space::AddressSpace>::unmap_page` | kernel | 21 | 3 | 24 | 4 |
| `boot_protocol::x86_paging::level_shift` | kernel | 23 | 24 | | |
| `kernel::arch::current::paging::table_at` | kernel | 16 | | 24 | |
| `boot_protocol::riscv_paging::vpn_index` | kernel | | | 18 | 12 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 17 | 11 | | |
| `kernel::syscall::pin_checked::{closure#0}` | kernel | 17 | 10 | 17 | 17 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 16 | 8 | 14 | 12 |
| `<kernel::cpu_mask::MaskSource>::word_except` | kernel | 15 | 14 | 15 | 14 |
| `kernel::arch::current::paging::translate_user_page` | kernel | 15 | 3 | 7 | 1 |
| `kernel::mm::user_page_range` | kernel | 8 | 9 | 15 | 5 |
| `kernel::syscall::dispatch_in_range` | kernel | 13 | 13 | 15 | 13 |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 10 | 5 | 14 | 10 |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 7 | 6 | 13 | 13 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 12 | 6 | 1 | 1 |
| `<kernel::cpu_mask::AtomicCpuMask>::fill_would_be_nonempty` | kernel | 12 | 9 | 9 | 6 |
| `<kernel::cpu_mask::AtomicCpuMask>::words` | kernel | 12 | 2 | 8 | 3 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 12 | 6 | 11 | 6 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 3 | 10 | 4 | 1 |
| `<kernel::cpu_mask::MaskSource>::word_except::{closure#0}` | kernel | 6 | 6 | 10 | 10 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 3 | 3 | 10 | 6 |
| `<kernel::mm::address_space::AddressSpace>::shootdown_remote` | kernel | 6 | 5 | 10 | 9 |
| `kernel::arch::current::speculation::index_mask` | kernel | 10 | 10 | 10 | 10 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 9 | | | |
| `<boot_protocol::x86_paging::PagingDepth>::from_levels` | kernel | 8 | | | |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 8 | 3 | 6 | 6 |
| `kernel::mm::tlb_shootdown::requests` | kernel | 7 | 5 | 8 | 6 |
| `kernel::percpu::preempt_enable` | kernel | 8 | 1 | 7 | 3 |
| `seraph_enter_from_user` | kernel | 8 | 8 | | |
| `kernel::arch::current::paging::unmap_user_page` | kernel | 6 | 3 | 7 | 3 |
| `kernel::cap::object::release_ref` | kernel | 7 | 3 | 7 | 3 |
| `kernel::percpu::preempt_disable` | kernel | 6 | 2 | 7 | 3 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::AddressSpaceCap>` | kernel | 4 | | 7 | 6 |
| `bench::arch::current::cycles` | ktest | 7 | 6 | 1 | 1 |
| `syscall::arch::current::syscall4` | ktest | 7 | 6 | 3 | 6 |
| `<boot_protocol::riscv_paging::PagingMode>::from_satp_mode` | kernel | | | 6 | |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 6 | 6 | 6 | 4 |
| `kernel::arch::current::paging::direct_map_base` | kernel | 6 | 6 | 6 | 6 |
| `kernel::arch::current::paging::levels_above::{closure#0}` | kernel | 3 | 3 | | 6 |
| `kernel::arch::current::paging::root_level` | kernel | 6 | 3 | | |
| `kernel::arch::nospec::mask_span_u64` | kernel | 4 | 4 | 6 | 3 |
| `kernel::mm::check_user_base` | kernel | 5 | 5 | 6 | 6 |
| `kernel::mm::paging::phys_to_virt` | kernel | 6 | 6 | 6 | 6 |
| `kernel::mm::tlb_shootdown::shootdown` | kernel | 3 | 4 | 6 | 5 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 6 | 4 | 5 | 3 |
| `<bench::counters::Counters>::read` | ktest | 6 | | 6 | |
| `<boot_protocol::riscv_paging::PagingMode>::levels` | kernel | | | 2 | 5 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 3 | 3 | 5 | 5 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 5 | 1 | 2 | 3 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 5 | | 3 | 3 |
| `<kernel::cpu_mask::AtomicCpuMask>::fill_would_be_nonempty::{closure#0}` | kernel | 5 | 5 | 5 | 5 |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | 5 | | 5 | |
| `kernel::arch::current::cpu::current_cpu` | kernel | 1 | 1 | 5 | 2 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 4 | 4 | 5 | 5 |
| `kernel::arch::current::paging::leaf_phys` | kernel | | | 5 | 3 |
| `kernel::arch::current::paging::user_va_top` | kernel | 3 | 3 | 4 | 5 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 4 | 4 | 5 | 5 |
| `kernel::syscall::leave_syscall` | kernel | 5 | 3 | 5 | 2 |
| `<kernel::arch::current::trap_frame::TrapFrame>::step_past_syscall` | kernel | | | 4 | 4 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 4 | 4 | 2 | 2 |
| `kernel::arch::current::paging::flush_page` | kernel | 2 | 2 | 2 | 4 |
| `kernel::sched::this_cpu_diag` | kernel | 4 | | 3 | |
| 34 functions below 4 each |  | 46 | 39 | 51 | 36 |

#### `ktest.tlb_reach pages=16 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `ktest::bench::tlb::reach_case` | ktest | 768 | 768 | 1024 | 1027 |
| `ktest::bench::tlb::reach_page` | ktest | 769 | 768 | 512 | 512 |
| `ktest::bench::tlb::reach_load` | ktest | 512 | 512 | 768 | 768 |
| 2 functions below 11 each |  | 14 | 8 | 8 | 2 |

#### `ktest.tlb_reach pages=64 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `ktest::bench::tlb::reach_case` | ktest | 768 | 768 | 1024 | 1027 |
| `ktest::bench::tlb::reach_page` | ktest | 769 | 768 | 512 | 512 |
| `ktest::bench::tlb::reach_load` | ktest | 512 | 512 | 768 | 768 |
| 2 functions below 11 each |  | 14 | 8 | 8 | 2 |

#### `ktest.tlb_reach pages=256 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `ktest::bench::tlb::reach_case` | ktest | 768 | 768 | 1024 | 1027 |
| `ktest::bench::tlb::reach_page` | ktest | 769 | 768 | 512 | 512 |
| `ktest::bench::tlb::reach_load` | ktest | 512 | 512 | 768 | 768 |
| 2 functions below 11 each |  | 14 | 8 | 8 | 2 |

#### `ktest.tlb_reach pages=1024 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `ktest::bench::tlb::reach_case` | ktest | 768 | 768 | 1024 | 1027 |
| `ktest::bench::tlb::reach_page` | ktest | 769 | 768 | 512 | 512 |
| `ktest::bench::tlb::reach_load` | ktest | 512 | 512 | 768 | 768 |
| 2 functions below 11 each |  | 14 | 8 | 8 | 2 |

#### `ktest.tlb_reach pages=4096 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `ktest::bench::tlb::reach_case` | ktest | 768 | 768 | 1024 | 1027 |
| `ktest::bench::tlb::reach_page` | ktest | 769 | 768 | 512 | 512 |
| `ktest::bench::tlb::reach_load` | ktest | 512 | 512 | 768 | 768 |
| 2 functions below 11 each |  | 14 | 8 | 8 | 2 |

#### `ktest.empty_window cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `bench::arch::current::cycles` | ktest | 7 | 6 | 1 | 1 |
| `<bench::counters::Counters>::read` | ktest | 6 | | 6 | |

<!-- path-account: end -->

---

## Summarized By

[core/kernel/README.md](../README.md)
