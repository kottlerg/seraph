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
| x86_64 dev | `ccfc8a963aa9` | 2026-12-07 | QEMU emulator version 11.1.3 | 1 icount boot(s) of the image without debuginfo |
| x86_64 release | `ccfc8a963aa9` | 2026-12-07 | QEMU emulator version 11.1.3 | 1 icount boot(s) of the image without debuginfo |
| riscv64 dev | `ccfc8a963aa9` | 2026-12-07 | QEMU emulator version 11.1.3 | 1 icount boot(s) of the image without debuginfo |
| riscv64 release | `ccfc8a963aa9` | 2026-12-07 | QEMU emulator version 11.1.3 | 1 icount boot(s) of the image without debuginfo |

#### Totals

| Path | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `ktest.null_syscall_roundtrip cpus=1` | all | 178 | 146 | 182 | 183 |
| `ktest.null_syscall_roundtrip cpus=1` | ktest | 17 | 10 | 9 | 3 |
| `ktest.null_syscall_roundtrip cpus=1` | kernel | 161 | 136 | 173 | 180 |
| `ktest.ipc_round_trip words=0 cpus=1` | all | 4237 | 2539 | 5286 | 2816 |
| `ktest.ipc_round_trip words=0 cpus=1` | ktest | 643 | 104 | 1420 | 78 |
| `ktest.ipc_round_trip words=0 cpus=1` | kernel | 3594 | 2435 | 3866 | 2738 |
| `ktest.ipc_round_trip words=1 cpus=1` | all | 4408 | 2677 | 5607 | 3195 |
| `ktest.ipc_round_trip words=1 cpus=1` | ktest | 705 | 151 | 1574 | 238 |
| `ktest.ipc_round_trip words=1 cpus=1` | kernel | 3703 | 2526 | 4033 | 2957 |
| `ktest.ipc_round_trip words=6 cpus=1` | all | 4555 | 2740 | 5758 | 3208 |
| `ktest.ipc_round_trip words=6 cpus=1` | ktest | 753 | 161 | 1620 | 228 |
| `ktest.ipc_round_trip words=6 cpus=1` | kernel | 3802 | 2579 | 4138 | 2980 |
| `ktest.ipc_round_trip words=7 cpus=1` | all | 4838 | 3023 | 5891 | 3287 |
| `ktest.ipc_round_trip words=7 cpus=1` | ktest | 911 | 280 | 1672 | 234 |
| `ktest.ipc_round_trip words=7 cpus=1` | kernel | 3927 | 2743 | 4219 | 3053 |
| `ktest.ipc_round_trip words=16 cpus=1` | all | 5459 | 3342 | 6230 | 3482 |
| `ktest.ipc_round_trip words=16 cpus=1` | ktest | 1235 | 302 | 1978 | 396 |
| `ktest.ipc_round_trip words=16 cpus=1` | kernel | 4224 | 3040 | 4252 | 3086 |
| `ktest.ipc_round_trip words=64 cpus=1` | all | 8771 | 5346 | 8588 | 5072 |
| `ktest.ipc_round_trip words=64 cpus=1` | ktest | 2963 | 722 | 3614 | 1264 |
| `ktest.ipc_round_trip words=64 cpus=1` | kernel | 5808 | 4624 | 4974 | 3808 |
| `ktest.ipc_round_trip words=0 fpu=both cpus=1` | all | 4242 | 2544 | 5476 | 2988 |
| `ktest.ipc_round_trip words=0 fpu=both cpus=1` | ktest | 648 | 109 | 1426 | 84 |
| `ktest.ipc_round_trip words=0 fpu=both cpus=1` | kernel | 3594 | 2435 | 4050 | 2904 |
| `ktest.ipc_round_trip words=0 server=reply_recv cpus=1` | all | 3894 | 2274 | 5010 | 2603 |
| `ktest.ipc_round_trip words=0 server=reply_recv cpus=1` | ktest | 639 | 101 | 1418 | 77 |
| `ktest.ipc_round_trip words=0 server=reply_recv cpus=1` | kernel | 3255 | 2173 | 3592 | 2526 |
| `ktest.ipc_round_trip words=0 aspace=same cpus=1` | all | 3900 | 2475 | 4670 | 2861 |
| `ktest.ipc_round_trip words=0 aspace=same cpus=1` | ktest | 331 | 60 | 716 | 45 |
| `ktest.ipc_round_trip words=0 aspace=same cpus=1` | kernel | 3555 | 2401 | 3942 | 2804 |
| `ktest.ipc_round_trip words=0 aspace=same cpus=1` | other | 14 | 14 | 12 | 12 |
| `ktest.ipc_round_trip words=0 aspace=cross cpus=1` | all | 4022 | 2531 | 4940 | 3063 |
| `ktest.ipc_round_trip words=0 aspace=cross cpus=1` | ktest | 331 | 60 | 716 | 45 |
| `ktest.ipc_round_trip words=0 aspace=cross cpus=1` | kernel | 3677 | 2457 | 4212 | 3006 |
| `ktest.ipc_round_trip words=0 aspace=cross cpus=1` | other | 14 | 14 | 12 | 12 |
| `ktest.ipc_round_trip words=0 iopb=none cpus=1` | all | 4047 | 2450 | | |
| `ktest.ipc_round_trip words=0 iopb=none cpus=1` | ktest | 636 | 87 | | |
| `ktest.ipc_round_trip words=0 iopb=none cpus=1` | kernel | 3411 | 2363 | | |
| `ktest.notification_roundtrip cpus=1` | all | 3489 | 2382 | 3785 | 2858 |
| `ktest.notification_roundtrip cpus=1` | ktest | 46 | 46 | 34 | 32 |
| `ktest.notification_roundtrip cpus=1` | kernel | 3443 | 2336 | 3751 | 2826 |
| `ktest.cap_create_delete cpus=1` | all | 2133 | 1596 | 2447 | 2074 |
| `ktest.cap_create_delete cpus=1` | ktest | 23 | 19 | 15 | 13 |
| `ktest.cap_create_delete cpus=1` | kernel | 2110 | 1577 | 2432 | 2061 |
| `ktest.cap_info_lookup cpus=1` | all | 439 | 357 | 455 | 405 |
| `ktest.cap_info_lookup cpus=1` | ktest | 19 | 12 | 9 | 3 |
| `ktest.cap_info_lookup cpus=1` | kernel | 420 | 345 | 446 | 402 |
| `ktest.mem_map_unmap cpus=1` | all | 2559 | 1923 | 2828 | 2378 |
| `ktest.mem_map_unmap cpus=1` | ktest | 31 | 29 | 23 | 21 |
| `ktest.mem_map_unmap cpus=1` | kernel | 2528 | 1894 | 2805 | 2357 |
| `ktest.mem_protect_pair va=congruent cpus=1` | all | 1961 | 1540 | 2224 | 1783 |
| `ktest.mem_protect_pair va=congruent cpus=1` | ktest | 30 | 31 | 23 | 21 |
| `ktest.mem_protect_pair va=congruent cpus=1` | kernel | 1931 | 1509 | 2201 | 1762 |
| `ktest.mem_protect_pair va=offset cpus=1` | all | 1961 | 1540 | 2172 | 1743 |
| `ktest.mem_protect_pair va=offset cpus=1` | ktest | 30 | 31 | 23 | 21 |
| `ktest.mem_protect_pair va=offset cpus=1` | kernel | 1931 | 1509 | 2149 | 1722 |
| `ktest.aspace_harvest_all_accessed pages=32 va=congruent cpus=1` | all | 3053 | 2784 | 4455 | 4027 |
| `ktest.aspace_harvest_all_accessed pages=32 va=congruent cpus=1` | ktest | 21 | 14 | 11 | 8 |
| `ktest.aspace_harvest_all_accessed pages=32 va=congruent cpus=1` | kernel | 3032 | 2770 | 4444 | 4019 |
| `ktest.aspace_harvest_none_accessed pages=32 va=congruent cpus=1` | all | 2445 | 2176 | 4545 | 4099 |
| `ktest.aspace_harvest_none_accessed pages=32 va=congruent cpus=1` | ktest | 21 | 14 | 11 | 8 |
| `ktest.aspace_harvest_none_accessed pages=32 va=congruent cpus=1` | kernel | 2424 | 2162 | 4534 | 4091 |
| `ktest.aspace_harvest_all_accessed pages=32 va=offset cpus=1` | all | 3053 | 2784 | 3457 | 3075 |
| `ktest.aspace_harvest_all_accessed pages=32 va=offset cpus=1` | ktest | 21 | 14 | 11 | 8 |
| `ktest.aspace_harvest_all_accessed pages=32 va=offset cpus=1` | kernel | 3032 | 2770 | 3446 | 3067 |
| `ktest.aspace_harvest_none_accessed pages=32 va=offset cpus=1` | all | 2445 | 2176 | 2881 | 2499 |
| `ktest.aspace_harvest_none_accessed pages=32 va=offset cpus=1` | ktest | 21 | 14 | 11 | 8 |
| `ktest.aspace_harvest_none_accessed pages=32 va=offset cpus=1` | kernel | 2424 | 2162 | 2870 | 2491 |
| `ktest.fault_round_trip placement=same leg=delivery cpus=1` | all | 2235 | 1363 | 3174 | 1786 |
| `ktest.fault_round_trip placement=same leg=delivery cpus=1` | ktest | 425 | 164 | 1129 | 316 |
| `ktest.fault_round_trip placement=same leg=delivery cpus=1` | kernel | 1810 | 1199 | 2045 | 1470 |
| `ktest.fault_round_trip placement=same leg=handler cpus=1` | all | 1689 | 1292 | 1838 | 1557 |
| `ktest.fault_round_trip placement=same leg=handler cpus=1` | ktest | 48 | 45 | 30 | 28 |
| `ktest.fault_round_trip placement=same leg=handler cpus=1` | kernel | 1641 | 1247 | 1808 | 1529 |
| `ktest.fault_round_trip placement=same leg=resume cpus=1` | all | 1876 | 1208 | 2190 | 1356 |
| `ktest.fault_round_trip placement=same leg=resume cpus=1` | ktest | 204 | 55 | 331 | 51 |
| `ktest.fault_round_trip placement=same leg=resume cpus=1` | kernel | 1672 | 1153 | 1859 | 1305 |
| `ktest.fault_round_trip placement=same leg=total cpus=1` | all | 5800 | 3863 | 7202 | 4699 |
| `ktest.fault_round_trip placement=same leg=total cpus=1` | ktest | 677 | 264 | 1490 | 395 |
| `ktest.fault_round_trip placement=same leg=total cpus=1` | kernel | 5123 | 3599 | 5712 | 4304 |
| `ktest.thread_lifecycle cpus=1` | all | 39339 | 29461 | 56438 | 47193 |
| `ktest.thread_lifecycle cpus=1` | ktest | 84 | 84 | 69 | 67 |
| `ktest.thread_lifecycle cpus=1` | kernel | 39255 | 29377 | 56369 | 47126 |
| `ktest.context_switch_pair cpus=1` | all | 1477 | 1050 | 1643 | 1283 |
| `ktest.context_switch_pair cpus=1` | ktest | 23 | 16 | 13 | 7 |
| `ktest.context_switch_pair cpus=1` | kernel | 1454 | 1034 | 1630 | 1276 |
| `ktest.context_switch_pair iopb=none cpus=1` | all | 1473 | 1046 | | |
| `ktest.context_switch_pair iopb=none cpus=1` | ktest | 23 | 16 | | |
| `ktest.context_switch_pair iopb=none cpus=1` | kernel | 1450 | 1030 | | |
| `ktest.context_switch_pair iopb=bound cpus=1` | all | 1477 | 1050 | | |
| `ktest.context_switch_pair iopb=bound cpus=1` | ktest | 23 | 16 | | |
| `ktest.context_switch_pair iopb=bound cpus=1` | kernel | 1454 | 1034 | | |
| `ktest.thread_read_mem_page cpus=1` | all | 2516 | 2054 | 6668 | 6342 |
| `ktest.thread_read_mem_page cpus=1` | ktest | 23 | 18 | 12 | 8 |
| `ktest.thread_read_mem_page cpus=1` | kernel | 2493 | 2036 | 6656 | 6334 |
| `ktest.event_post_recv cpus=1` | all | 867 | 660 | 933 | 764 |
| `ktest.event_post_recv cpus=1` | ktest | 26 | 27 | 18 | 16 |
| `ktest.event_post_recv cpus=1` | kernel | 841 | 633 | 915 | 748 |
| `ktest.wait_set_cycle cpus=1` | all | 4895 | 3591 | 5399 | 4370 |
| `ktest.wait_set_cycle cpus=1` | ktest | 38 | 35 | 33 | 29 |
| `ktest.wait_set_cycle cpus=1` | kernel | 4857 | 3556 | 5366 | 4341 |
| `ktest.tlb_shootdown_unmap cpus=1` | all | 907 | 660 | 983 | 817 |
| `ktest.tlb_shootdown_unmap cpus=1` | ktest | 20 | 13 | 10 | 7 |
| `ktest.tlb_shootdown_unmap cpus=1` | kernel | 887 | 647 | 973 | 810 |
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
| `ktest.tlb_reach_leaf leaf=2m pages=1024 cpus=1` | all | 2063 | 2312 | 2312 | 2309 |
| `ktest.tlb_reach_leaf leaf=2m pages=1024 cpus=1` | ktest | 2063 | 2312 | 2312 | 2309 |
| `ktest.tlb_reach_leaf leaf=2m pages=4096 cpus=1` | all | 2063 | 2312 | 2312 | 2309 |
| `ktest.tlb_reach_leaf leaf=2m pages=4096 cpus=1` | ktest | 2063 | 2312 | 2312 | 2309 |
| `ktest.tlb_reach_leaf leaf=4k pages=1024 cpus=1` | all | 2319 | 2312 | 2312 | 2309 |
| `ktest.tlb_reach_leaf leaf=4k pages=1024 cpus=1` | ktest | 2319 | 2312 | 2312 | 2309 |
| `ktest.tlb_reach_leaf leaf=4k pages=4096 cpus=1` | all | 2319 | 2312 | 2312 | 2309 |
| `ktest.tlb_reach_leaf leaf=4k pages=4096 cpus=1` | ktest | 2319 | 2312 | 2312 | 2309 |
| `ktest.large_leaf_promote promote=yes cpus=1` | all | 19568 | 16954 | 17542 | 18317 |
| `ktest.large_leaf_promote promote=yes cpus=1` | ktest | 22 | 15 | 12 | 9 |
| `ktest.large_leaf_promote promote=yes cpus=1` | kernel | 19546 | 16939 | 17530 | 18308 |
| `ktest.large_leaf_promote promote=no cpus=1` | all | 10359 | 6967 | 4842 | 3663 |
| `ktest.large_leaf_promote promote=no cpus=1` | ktest | 22 | 15 | 12 | 9 |
| `ktest.large_leaf_promote promote=no cpus=1` | kernel | 10337 | 6952 | 4830 | 3654 |
| `ktest.empty_window cpus=1` | all | 13 | 6 | 7 | 1 |
| `ktest.empty_window cpus=1` | ktest | 13 | 6 | 7 | 1 |

#### `ktest.null_syscall_roundtrip cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 62 | 62 | | |
| `kernel::syscall::dispatch` | kernel | 12 | 19 | 12 | 32 |
| `kernel::syscall::sysinfo::sys_system_info` | kernel | 16 | 11 | 13 | 13 |
| `kernel::syscall::dispatch_in_range` | kernel | 11 | 10 | 9 | 9 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 9 | | | |
| `seraph_enter_from_user` | kernel | 8 | 8 | | |
| `bench::arch::current::cycles` | ktest | 7 | 6 | 1 | 1 |
| `kernel::arch::current::speculation::index_mask` | kernel | 6 | 6 | 6 | 6 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 6 | 4 | 5 | 3 |
| `<bench::counters::Counters>::read` | ktest | 6 | | 6 | |
| `kernel::syscall::leave_syscall` | kernel | 5 | 3 | 5 | 2 |
| `<kernel::arch::current::trap_frame::TrapFrame>::step_past_syscall` | kernel | | | 4 | 4 |
| `kernel::sched::this_cpu_diag` | kernel | 4 | | 3 | |
| `syscall::arch::current::syscall2` | ktest | 4 | 4 | 2 | 2 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 3 | 2 | 1 | 1 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 2 | 2 | 2 | 3 |
| 13 functions below 3 each |  | 17 | 9 | 16 | 10 |

#### `ktest.ipc_round_trip words=0 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 686 | |
| `memset` | ktest | 170 | | 428 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 291 | 291 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 256 | 146 | 254 | 170 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | 186 | | |
| `memcpy` | ktest | 160 | | 4 | |
| `<ipc::IpcMessage>::from_delivery` | ktest | 128 | | 134 | |
| `kernel::sched::commit_blocked` | kernel | 96 | 31 | 98 | 37 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 36 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 78 | 54 | 91 | 41 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 32 | 30 | 86 | 25 |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `<ipc::IpcMessage>::stage_send` | ktest | 74 | | 70 | |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 56 | 34 | 72 | 33 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 43 | 38 | 69 | 32 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 40 | 33 | 53 | 43 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 52 | 51 | 39 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 28 | 33 | 49 | 48 |
| `kernel::sched::mark_dispatched` | kernel | 44 | 16 | 48 | 18 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 45 | 28 | 30 |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 29 | 15 | 44 | 11 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `kernel::syscall::dispatch_in_range` | kernel | 29 | 40 | 39 | 39 |
| `kernel::syscall::ipc::sys_ipc_reply` | kernel | 32 | 16 | 40 | 12 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 39 | | 26 | |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | 37 | 31 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 36 | 28 |
| `kernel::sched::lock_for_wake` | kernel | 28 | 14 | 36 | 21 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::ipc::recv_park::hint_of` | kernel | 32 | 33 | 31 | 30 |
| `memcpy` | kernel | 32 | 32 | 4 | 4 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 25 | 10 | 31 | 8 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 30 | 30 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 30 | 13 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::syscall::finish_syscall_work` | kernel | 17 | 18 | 18 | 30 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 27 | 22 | 28 | 22 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 10 | 9 | 23 | 27 |
| `<kernel::syscall::UserFrame>::arg` | kernel | 27 | | 6 | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 27 | | | |
| `kernel::ipc::upcall::deliver` | kernel | 16 | | 27 | 22 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 22 | 24 | 26 | 16 |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 26 | 26 | 13 | 13 |
| `ipc::ipc_call_timeout` | ktest | 18 | 26 | 20 | 18 |
| 224 functions below 26 each |  | 1561 | 1003 | 1484 | 993 |

#### `ktest.ipc_round_trip words=1 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 798 | 112 |
| `memset` | ktest | 170 | | 428 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 291 | 291 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 256 | 146 | 254 | 170 |
| `memcpy` | ktest | 194 | 34 | 8 | 4 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | 186 | | |
| `compiler_builtins::mem::memcpy` | kernel | | | 64 | 177 |
| `<ipc::IpcMessage>::from_delivery` | ktest | 148 | | 154 | |
| `kernel::sched::commit_blocked` | kernel | 96 | 31 | 98 | 37 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 36 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 82 | 56 | 91 | 41 |
| `<ipc::IpcMessage>::stage_send` | ktest | 82 | | 88 | |
| `kernel::arch::current::cpu::current_cpu` | kernel | 32 | 30 | 86 | 25 |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 56 | 34 | 72 | 33 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 43 | 38 | 69 | 32 |
| `memcpy` | kernel | 33 | 67 | 4 | 8 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `ipc::ipc_reply` | ktest | 5 | 30 | 6 | 56 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 40 | 33 | 53 | 43 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 52 | 51 | 39 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::syscall::ipc::read_data_words` | kernel | 36 | 12 | 50 | 14 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 28 | 33 | 49 | 48 |
| `kernel::sched::mark_dispatched` | kernel | 44 | 16 | 48 | 18 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 45 | 28 | 30 |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 29 | 15 | 44 | 11 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `kernel::syscall::dispatch_in_range` | kernel | 29 | 40 | 39 | 39 |
| `kernel::syscall::ipc::sys_ipc_reply` | kernel | 32 | 16 | 40 | 12 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 39 | | 26 | |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | 37 | 31 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 36 | 28 |
| `kernel::sched::lock_for_wake` | kernel | 28 | 14 | 36 | 21 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::ipc::recv_park::hint_of` | kernel | 32 | 33 | 31 | 30 |
| `ipc::ipc_call_timeout` | ktest | 18 | 32 | 20 | 27 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 25 | 10 | 31 | 8 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 30 | 30 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 30 | 13 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::syscall::finish_syscall_work` | kernel | 17 | 18 | 18 | 30 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 28 | 25 | 29 | 25 |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| 237 functions below 28 each |  | 1751 | 1078 | 1625 | 1071 |

#### `ktest.ipc_round_trip words=6 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 792 | 102 |
| `memset` | ktest | 170 | | 428 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 291 | 291 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 256 | 146 | 254 | 170 |
| `memcpy` | ktest | 204 | 44 | 8 | 4 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | 186 | | |
| `compiler_builtins::mem::memcpy` | kernel | | | 61 | 162 |
| `<ipc::IpcMessage>::from_delivery` | ktest | 148 | | 156 | |
| `<ipc::IpcMessage>::stage_send` | ktest | 120 | | 138 | |
| `kernel::syscall::ipc::read_data_words` | kernel | 92 | 12 | 120 | 14 |
| `kernel::sched::commit_blocked` | kernel | 96 | 31 | 98 | 37 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 36 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 82 | 56 | 91 | 41 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 32 | 30 | 86 | 25 |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `memcpy` | kernel | 38 | 82 | 4 | 8 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 56 | 34 | 72 | 33 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 43 | 38 | 69 | 32 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `ipc::ipc_reply` | ktest | 5 | 30 | 6 | 56 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 40 | 33 | 53 | 43 |
| `<kernel::arch::current::trap_frame::TrapFrame>::set_msg_regs` | kernel | 52 | 46 | 52 | 46 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 52 | 51 | 39 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 28 | 33 | 49 | 48 |
| `kernel::sched::mark_dispatched` | kernel | 44 | 16 | 48 | 18 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 45 | 28 | 30 |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 29 | 15 | 44 | 11 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `kernel::syscall::dispatch_in_range` | kernel | 29 | 40 | 39 | 39 |
| `kernel::syscall::ipc::sys_ipc_reply` | kernel | 32 | 16 | 40 | 12 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 39 | | 26 | |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | 37 | 31 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 36 | 28 |
| `kernel::sched::lock_for_wake` | kernel | 28 | 14 | 36 | 21 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::ipc::recv_park::hint_of` | kernel | 32 | 33 | 31 | 30 |
| `ipc::ipc_call_timeout` | ktest | 18 | 32 | 20 | 27 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 25 | 10 | 31 | 8 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 30 | 30 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 30 | 13 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::syscall::finish_syscall_work` | kernel | 17 | 18 | 18 | 30 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 28 | 25 | 29 | 25 |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| 236 functions below 28 each |  | 1737 | 1070 | 1611 | 1063 |

#### `ktest.ipc_round_trip words=7 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 686 | |
| `memset` | ktest | 170 | | 428 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 291 | 291 |
| `<ipc::IpcMessage>::from_delivery` | ktest | 256 | | 262 | |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 256 | 146 | 254 | 170 |
| `__copy_user_fault_start` | kernel | 228 | 228 | | |
| `<ipc::IpcMessage>::stage_send` | ktest | 214 | | 194 | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | 186 | | |
| `__copy_user_words` | kernel | | | 180 | 180 |
| `memcpy` | ktest | 160 | | 4 | |
| `ipc::ipc_call_timeout` | ktest | 18 | 106 | 20 | 91 |
| `kernel::sched::commit_blocked` | kernel | 96 | 31 | 98 | 37 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 36 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 82 | 56 | 91 | 41 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 32 | 30 | 86 | 25 |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 56 | 34 | 72 | 33 |
| `ipc::ipc_reply` | ktest | 5 | 70 | 6 | 72 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 43 | 38 | 69 | 32 |
| `compiler_builtins::mem::memcpy` | kernel | | | 66 | 65 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 40 | 33 | 53 | 43 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 52 | 51 | 39 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 28 | 33 | 49 | 48 |
| `kernel::sched::mark_dispatched` | kernel | 44 | 16 | 48 | 18 |
| `ipc::ipc_recv_timeout` | ktest | 14 | 47 | 15 | 31 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 45 | 28 | 30 |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 29 | 15 | 44 | 11 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `kernel::syscall::dispatch_in_range` | kernel | 29 | 40 | 39 | 41 |
| `kernel::syscall::ipc::sys_ipc_reply` | kernel | 32 | 16 | 40 | 12 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 39 | | 26 | |
| `memcpy` | kernel | 39 | 39 | 4 | 4 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | 37 | 31 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 36 | 28 |
| `kernel::sched::lock_for_wake` | kernel | 28 | 14 | 36 | 21 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::ipc::recv_park::hint_of` | kernel | 32 | 33 | 31 | 30 |
| `__copy_user` | kernel | 12 | 12 | 32 | 32 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 25 | 10 | 31 | 8 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 30 | 30 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 30 | 13 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::syscall::finish_syscall_work` | kernel | 17 | 18 | 18 | 30 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 28 | 25 | 29 | 25 |
| 239 functions below 29 each |  | 1779 | 1097 | 1654 | 1084 |

#### `ktest.ipc_round_trip words=16 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 686 | |
| `__copy_user_fault_start` | kernel | 516 | 516 | | |
| `memset` | ktest | 170 | | 428 | |
| `<ipc::IpcMessage>::from_delivery` | ktest | 418 | | 424 | |
| `<ipc::IpcMessage>::stage_send` | ktest | 376 | | 338 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 291 | 291 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 256 | 146 | 254 | 170 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | 186 | | |
| `ipc::ipc_call_timeout` | ktest | 18 | 118 | 20 | 172 |
| `__copy_user_block_start` | kernel | | | 160 | 160 |
| `memcpy` | ktest | 160 | | 4 | |
| `ipc::ipc_reply` | ktest | 5 | 87 | 6 | 126 |
| `compiler_builtins::mem::memcpy` | kernel | | | 111 | 110 |
| `kernel::sched::commit_blocked` | kernel | 96 | 31 | 98 | 37 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 36 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 82 | 56 | 91 | 41 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 32 | 30 | 86 | 25 |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 56 | 34 | 72 | 33 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 43 | 38 | 69 | 32 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `ipc::ipc_recv_timeout` | ktest | 14 | 40 | 15 | 58 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 40 | 33 | 53 | 43 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 52 | 51 | 39 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 28 | 33 | 49 | 48 |
| `kernel::sched::mark_dispatched` | kernel | 44 | 16 | 48 | 18 |
| `memcpy` | kernel | 48 | 48 | 4 | 4 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 45 | 28 | 30 |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 29 | 15 | 44 | 11 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `kernel::syscall::dispatch_in_range` | kernel | 29 | 40 | 39 | 41 |
| `kernel::syscall::ipc::sys_ipc_reply` | kernel | 32 | 16 | 40 | 12 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 39 | | 26 | |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | 37 | 31 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 36 | 28 |
| `kernel::sched::lock_for_wake` | kernel | 28 | 14 | 36 | 21 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::ipc::recv_park::hint_of` | kernel | 32 | 33 | 31 | 30 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 25 | 10 | 31 | 8 |
| 248 functions below 31 each |  | 1948 | 1214 | 1874 | 1267 |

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
| `kernel::sched::schedule_dispatch::<false>` | kernel | 256 | 146 | 254 | 170 |
| `ipc::ipc_recv_timeout` | ktest | 14 | 106 | 15 | 204 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | 186 | | |
| `memcpy` | ktest | 160 | | 4 | |
| `kernel::sched::commit_blocked` | kernel | 96 | 31 | 98 | 37 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 36 | 96 |
| `memcpy` | kernel | 96 | 96 | 4 | 4 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 82 | 56 | 92 | 42 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 32 | 30 | 86 | 25 |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 56 | 34 | 72 | 33 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 43 | 38 | 69 | 32 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 40 | 33 | 53 | 43 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 52 | 51 | 39 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 28 | 33 | 49 | 48 |
| `kernel::sched::mark_dispatched` | kernel | 44 | 16 | 48 | 18 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 45 | 28 | 30 |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 29 | 15 | 44 | 11 |
| 263 functions below 43 each |  | 2350 | 1492 | 2361 | 1593 |

#### `ktest.ipc_round_trip words=0 fpu=both cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 686 | |
| `memset` | ktest | 170 | | 428 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 291 | 291 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 256 | 146 | 254 | 170 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | 186 | | |
| `memcpy` | ktest | 160 | | 4 | |
| `<ipc::IpcMessage>::from_delivery` | ktest | 128 | | 134 | |
| `kernel::sched::commit_blocked` | kernel | 96 | 31 | 98 | 37 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 36 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 78 | 54 | 91 | 41 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 32 | 30 | 86 | 25 |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `<ipc::IpcMessage>::stage_send` | ktest | 74 | | 70 | |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 56 | 34 | 72 | 33 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 43 | 38 | 69 | 32 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 68 | 68 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 40 | 33 | 53 | 43 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 52 | 51 | 39 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 28 | 33 | 49 | 48 |
| `kernel::sched::mark_dispatched` | kernel | 44 | 16 | 48 | 18 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 45 | 28 | 30 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 44 | 34 |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 29 | 15 | 44 | 11 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `kernel::syscall::dispatch_in_range` | kernel | 29 | 40 | 39 | 39 |
| `kernel::syscall::ipc::sys_ipc_reply` | kernel | 32 | 16 | 40 | 12 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 39 | | 26 | |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | 37 | 31 |
| `kernel::arch::current::fpu::save_v_to` | kernel | | | 36 | 36 |
| `kernel::sched::lock_for_wake` | kernel | 28 | 14 | 36 | 21 |
| `kernel::arch::current::fpu::restore_v_from` | kernel | | | 34 | 34 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 34 | 30 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::ipc::recv_park::hint_of` | kernel | 32 | 33 | 31 | 30 |
| `memcpy` | kernel | 32 | 32 | 4 | 4 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 25 | 10 | 31 | 8 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 30 | 13 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::syscall::finish_syscall_work` | kernel | 17 | 18 | 18 | 30 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 27 | 22 | 28 | 22 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 10 | 9 | 23 | 27 |
| `<kernel::syscall::UserFrame>::arg` | kernel | 27 | | 6 | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 27 | | | |
| `kernel::ipc::upcall::deliver` | kernel | 16 | | 27 | 22 |
| 232 functions below 27 each |  | 1632 | 1084 | 1583 | 1068 |

#### `ktest.ipc_round_trip words=0 server=reply_recv cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 686 | |
| `memset` | ktest | 170 | | 428 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 194 | 194 |
| `memcpy` | ktest | 160 | | 4 | |
| `<ipc::IpcMessage>::from_delivery` | ktest | 128 | | 134 | |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 128 | 73 | 127 | 85 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 124 | 124 | | |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 99 | 63 | 92 | 71 |
| `kernel::sched::commit_blocked` | kernel | 96 | 31 | 98 | 37 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 78 | 54 | 91 | 41 |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `<ipc::IpcMessage>::stage_send` | ktest | 74 | | 70 | |
| `kernel::arch::current::cpu::current_cpu` | kernel | 30 | 28 | 73 | 21 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 56 | 34 | 72 | 33 |
| `kernel::syscall::dispatch` | kernel | 24 | 38 | 24 | 64 |
| `kernel::syscall::ipc::sys_ipc_reply_recv` | kernel | 47 | 33 | 62 | 27 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 40 | 33 | 53 | 43 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 48 | 47 | 36 | 36 |
| `kernel::sched::mark_dispatched` | kernel | 44 | 16 | 48 | 18 |
| `kernel::sched::wake_passing` | kernel | 26 | 15 | 46 | 18 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 31 | 30 | 45 | 43 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 42 | 45 | 27 | 30 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 40 | 31 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 38 | 23 | 34 | 20 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 36 | | 24 | |
| `kernel::sched::lock_for_wake` | kernel | 28 | 12 | 36 | 22 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 20 | 15 | 35 | 34 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 34 | 34 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 19 | 17 | 34 | 14 |
| `kernel::sched::flip_passed` | kernel | 28 | 14 | 34 | 20 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 33 | 31 |
| `kernel::ipc::recv_park::hint_of` | kernel | 32 | 33 | 31 | 30 |
| `kernel::syscall::dispatch_in_range` | kernel | 22 | 33 | 26 | 32 |
| `memcpy` | kernel | 32 | 32 | 4 | 4 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 25 | 10 | 31 | 8 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 30 | 13 |
| `kernel::sched::schedule_passing` | kernel | 8 | 8 | 30 | 30 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::syscall::finish_syscall_work` | kernel | 17 | 18 | 18 | 30 |
| `kernel::sched::schedule` | kernel | 8 | 8 | 29 | 29 |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 27 | 22 | 28 | 22 |
| `kernel::ipc::upcall::deliver` | kernel | 16 | | 27 | 22 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 22 | 24 | 26 | 16 |
| `ipc::ipc_call_timeout` | ktest | 18 | 26 | 20 | 18 |
| 237 functions below 25 each |  | 1611 | 985 | 1526 | 1009 |

#### `ktest.ipc_round_trip words=0 aspace=same cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 343 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 291 | 291 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 256 | 146 | 254 | 170 |
| `memset` | ktest | 85 | | 214 | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | 186 | | |
| `kernel::sched::commit_blocked` | kernel | 96 | 31 | 98 | 37 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 36 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 78 | 54 | 91 | 41 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 32 | 30 | 85 | 24 |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `memcpy` | ktest | 80 | | 2 | |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 56 | 34 | 72 | 33 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 43 | 38 | 71 | 34 |
| `<ipc::IpcMessage>::from_delivery` | ktest | 64 | | 67 | |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 40 | 33 | 53 | 43 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 52 | 51 | 39 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 28 | 33 | 49 | 48 |
| `kernel::sched::mark_dispatched` | kernel | 44 | 16 | 48 | 18 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 45 | 28 | 30 |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 29 | 15 | 44 | 11 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 40 | 31 |
| `kernel::syscall::dispatch_in_range` | kernel | 29 | 40 | 39 | 39 |
| `kernel::syscall::ipc::sys_ipc_reply` | kernel | 32 | 16 | 40 | 12 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 39 | | 26 | |
| `kernel::syscall::ipc::wake_replied` | kernel | 36 | 33 | 39 | 33 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `<ipc::IpcMessage>::stage_send` | ktest | 37 | | 35 | |
| `kernel::sched::lock_for_wake` | kernel | 28 | 14 | 36 | 21 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 34 | 34 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 33 | 31 |
| `kernel::ipc::recv_park::hint_of` | kernel | 32 | 33 | 31 | 30 |
| `memcpy` | kernel | 32 | 32 | 4 | 4 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 27 | 10 | 31 | 10 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 30 | 13 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::syscall::finish_syscall_work` | kernel | 17 | 18 | 18 | 30 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 27 | 22 | 28 | 22 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 10 | 9 | 23 | 27 |
| `<kernel::syscall::UserFrame>::arg` | kernel | 27 | | 6 | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 27 | | | |
| `kernel::ipc::upcall::deliver` | kernel | 16 | | 27 | 22 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 22 | 24 | 26 | 16 |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 26 | 26 | 13 | 13 |
| `<kernel::sched::run_queue::PerCpuScheduler>::finish_dequeue` | kernel | 20 | 12 | 24 | 12 |
| `<kernel::syscall::Snapshot>::read` | kernel | 22 | 22 | 22 | 24 |
| `kernel::ipc::endpoint::endpoint_recv` | kernel | 23 | 13 | 24 | 15 |
| `kernel::percpu::per_cpu_ptr` | kernel | 24 | 8 | 18 | |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | 22 | 10 |
| `seraph_enter_from_user` | kernel | 24 | 24 | | |
| `ipc::ipc_reply` | ktest | 5 | 23 | 6 | 21 |
| 219 functions below 23 each |  | 1384 | 866 | 1390 | 923 |

#### `ktest.ipc_round_trip words=0 aspace=cross cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 343 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 291 | 291 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 268 | 150 | 270 | 178 |
| `memset` | ktest | 85 | | 214 | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | 186 | | |
| `kernel::arch::current::cpu::current_cpu` | kernel | 36 | 34 | 111 | 36 |
| `kernel::sched::commit_blocked` | kernel | 96 | 31 | 98 | 37 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 36 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 78 | 54 | 91 | 41 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 10 | 6 | 82 | 88 |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `memcpy` | ktest | 80 | | 2 | |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 56 | 34 | 72 | 33 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 43 | 38 | 71 | 34 |
| `<ipc::IpcMessage>::from_delivery` | ktest | 64 | | 67 | |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 40 | 33 | 53 | 43 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 52 | 51 | 39 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 28 | 33 | 49 | 48 |
| `<kernel::cpu_mask::AtomicCpuMask>::words` | kernel | 48 | 8 | 32 | 10 |
| `kernel::sched::mark_dispatched` | kernel | 44 | 16 | 48 | 18 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 45 | 28 | 30 |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 29 | 15 | 44 | 11 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 40 | 31 |
| `kernel::syscall::dispatch_in_range` | kernel | 29 | 40 | 39 | 39 |
| `kernel::syscall::ipc::sys_ipc_reply` | kernel | 32 | 16 | 40 | 12 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 39 | | 26 | |
| `kernel::syscall::ipc::wake_replied` | kernel | 36 | 33 | 39 | 33 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `<ipc::IpcMessage>::stage_send` | ktest | 37 | | 35 | |
| `kernel::sched::lock_for_wake` | kernel | 28 | 14 | 36 | 21 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 34 | 34 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 33 | 31 |
| `kernel::ipc::recv_park::hint_of` | kernel | 32 | 33 | 31 | 30 |
| `memcpy` | kernel | 32 | 32 | 4 | 4 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 27 | 10 | 31 | 10 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 30 | 13 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::syscall::finish_syscall_work` | kernel | 17 | 18 | 18 | 30 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 27 | 22 | 28 | 22 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 10 | 9 | 23 | 27 |
| `<kernel::syscall::UserFrame>::arg` | kernel | 27 | | 6 | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 27 | | | |
| `kernel::ipc::upcall::deliver` | kernel | 16 | | 27 | 22 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 22 | 24 | 26 | 16 |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 26 | 26 | 13 | 13 |
| `kernel::mm::tag_allocator::glue::tag_state_ptr` | kernel | | | 26 | 16 |
| `<kernel::sched::run_queue::PerCpuScheduler>::finish_dequeue` | kernel | 20 | 12 | 24 | 12 |
| `<kernel::syscall::Snapshot>::read` | kernel | 22 | 22 | 22 | 24 |
| `kernel::ipc::endpoint::endpoint_recv` | kernel | 23 | 13 | 24 | 15 |
| `kernel::percpu::per_cpu_ptr` | kernel | 24 | 8 | 18 | |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | 22 | 10 |
| `seraph_enter_from_user` | kernel | 24 | 24 | | |
| 234 functions below 24 each |  | 1437 | 923 | 1484 | 1012 |

#### `ktest.ipc_round_trip words=0 iopb=none cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::sched::schedule_dispatch::<false>` | kernel | 275 | 159 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 186 | 186 | | |
| `memset` | ktest | 170 | | | |
| `memcpy` | ktest | 160 | | | |
| `<ipc::IpcMessage>::from_delivery` | ktest | 128 | | | |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | | |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | | |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 74 | 14 | | |
| `<ipc::IpcMessage>::stage_send` | ktest | 74 | | | |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 65 | 48 | | |
| `<kernel::ipc::recv_park::RecvQueue>::claim_where::<kernel::ipc::endpoint::recv_parked_of, <kernel::ipc::recv_park::RecvQueue>::claim_parked<kernel::ipc::endpoint::recv_parked_of>::{closure#0}>` | kernel | 62 | 31 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 60 | 38 | | |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | | |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 52 | 50 | | |
| `kernel::sched::commit_reply_rebind_under_local_lock` | kernel | 51 | 15 | | |
| `kernel::sched::commit_blocked` | kernel | 48 | 18 | | |
| `kernel::percpu::per_cpu_ptr` | kernel | 46 | 14 | | |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 44 | 32 | | |
| `kernel::sched::mark_dispatched` | kernel | 44 | 16 | | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | | |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 42 | 42 | | |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 39 | | | |
| `kernel::ipc::endpoint::bind_next_sender` | kernel | 39 | 30 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 38 | 34 | | |
| `kernel::syscall::dispatch_in_range` | kernel | 29 | 38 | | |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | | |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 34 | 26 | | |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 27 | 33 | | |
| `<kernel::ipc::message::Message>::caps` | kernel | 32 | 28 | | |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | | |
| `kernel::syscall::ipc::sys_ipc_reply` | kernel | 32 | 16 | | |
| `memcpy` | kernel | 32 | 32 | | |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 31 | 18 | | |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 17 | | |
| `ipc::ipc_call_timeout` | ktest | 19 | 29 | | |
| `<kernel::syscall::UserFrame>::arg` | kernel | 27 | | | |
| `kernel::arch::current::cpu::current_cpu` | kernel | 27 | 25 | | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 27 | | | |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 27 | 22 | | |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 26 | 26 | | |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 22 | 24 | | |
| `kernel::ipc::endpoint::endpoint_recv` | kernel | 24 | 13 | | |
| `kernel::percpu::current_scheduler` | kernel | 24 | | | |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | | |
| `seraph_enter_from_user` | kernel | 24 | 24 | | |
| `<kernel::syscall::Snapshot>::read` | kernel | 22 | 22 | | |
| `kernel::ipc::message::copy_leading` | kernel | 21 | 6 | | |
| `kernel::ipc::recv_park::hint_of` | kernel | 18 | 21 | | |
| `<kernel::ipc::WaitQueue>::push` | kernel | 20 | 10 | | |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 20 | 20 | | |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 20 | 16 | | |
| `kernel::syscall::ipc::deposit_reply` | kernel | 20 | 15 | | |
| 211 functions below 20 each |  | 1390 | 939 | | |

#### `ktest.notification_roundtrip cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 388 | 388 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 274 | 159 | 273 | 187 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 248 | 248 | | |
| `kernel::syscall::pin_checked` | kernel | 160 | 112 | 168 | 148 |
| `kernel::syscall::dispatch` | kernel | 48 | 76 | 48 | 128 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 84 | 48 | 100 | 52 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_notification_wait` | kernel | 83 | 34 | 90 | 30 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `kernel::syscall::ipc::sys_notification_send` | kernel | 76 | 36 | 76 | 30 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 71 | 32 | 71 | 31 |
| `kernel::ipc::notification::notification_send` | kernel | 63 | 43 | 67 | 52 |
| `kernel::syscall::dispatch_in_range` | kernel | 48 | 63 | 52 | 53 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 38 | 17 | 61 | 28 |
| `kernel::syscall::finish_syscall_work` | kernel | 34 | 36 | 36 | 60 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::ipc::upcall::deliver` | kernel | 32 | | 54 | 44 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 44 | 48 | 52 | 32 |
| `kernel::sched::commit_blocked` | kernel | 48 | 16 | 49 | 21 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 48 | 45 | 36 | 36 |
| `<kernel::syscall::Snapshot>::read` | kernel | 44 | 44 | 44 | 48 |
| `kernel::sched::mark_dispatched` | kernel | 44 | 16 | 48 | 18 |
| `kernel::ipc::notification::notification_wait` | kernel | 42 | 20 | 37 | 17 |
| `<kernel::ipc::WaitQueue>::push` | kernel | 40 | 18 | 32 | 20 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 40 | 40 | 40 | 36 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 40 | 31 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 23 | 21 | 38 | 6 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 22 | 27 | 37 | 38 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 36 | | 24 | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 36 | | | |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 36 | 36 | 24 | 25 |
| `kernel::percpu::take_return_work` | kernel | 36 | 18 | 32 | 11 |
| `<kernel::ipc::WaitQueue>::unlink` | kernel | 34 | 20 | 26 | 17 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 34 | 34 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 33 | 31 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 32 | 12 | 24 | 24 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 30 | 24 | 32 | 26 |
| `kernel::arch::current::speculation::index_mask` | kernel | 32 | 32 | 32 | 32 |
| `seraph_enter_from_user` | kernel | 32 | 32 | | |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 28 | 28 | 24 | 24 |
| `kernel::cap::object::release_ref` | kernel | 28 | | 28 | |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| `kernel::syscall::finish_syscall_work::{closure#1}` | kernel | 26 | 24 | 26 | 22 |
| `<kernel::cap::slot_header::HeaderWord>::live` | kernel | 24 | 24 | 24 | 24 |
| `<kernel::sched::run_queue::PerCpuScheduler>::finish_dequeue` | kernel | 20 | 12 | 24 | 12 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 24 | 10 | 18 | 10 |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 24 | 24 | 12 | 12 |
| `kernel::cap::object::reclaim_deferred_stack` | kernel | 14 | 6 | 24 | 6 |
| `kernel::percpu::per_cpu_ptr` | kernel | 24 | 8 | 18 | |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | 22 | 10 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 24 | 16 | 20 | 12 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 11 | 8 | 20 | 22 |
| `kernel::arch::current::gdt::load_iopb` | kernel | 22 | 7 | | |
| `kernel::ipc::upcall::deliver_at_syscall` | kernel | 22 | 10 | 16 | 12 |
| `kernel::sched::preempt_if_outranked` | kernel | 14 | 12 | 22 | 15 |
| `kernel::sched::running_thread_stopped` | kernel | 20 | 22 | 12 | 12 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::NotificationCap>` | kernel | 14 | 12 | 22 | 20 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 12 | 9 | 20 | 12 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 20 | 4 | 16 | 8 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 8 | 12 | 20 | 20 |
| `<kernel::cap::slot_header::HeaderWord>::closing` | kernel | 20 | 4 | 8 | 8 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 16 | 8 | 20 | 20 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 16 | 16 | 20 | 20 |
| `kernel::sched::requeue_local` | kernel | 11 | 20 | 9 | 17 |
| `kernel::syscall::leave_syscall` | kernel | 20 | 12 | 18 | 8 |
| `<kernel::sched::run_queue::PerCpuScheduler>::idle` | kernel | 17 | 15 | 19 | 15 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::run_queue::PerCpuScheduler, 88>` | kernel | 19 | 8 | 7 | 8 |
| `<kernel::arch::current::trap_frame::TrapFrame>::step_past_syscall` | kernel | | | 16 | 18 |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | 13 | | 18 | |
| `kernel::arch::current::fpu::switch_out_save` | kernel | 14 | 14 | 18 | 18 |
| `kernel::sched::idle_wake_for` | kernel | 16 | | 18 | |
| `kernel::sched::lock_for_wake` | kernel | 14 | 6 | 18 | 11 |
| 122 functions below 18 each |  | 656 | 442 | 637 | 436 |

#### `ktest.cap_create_delete cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 184 | 120 | 240 | 173 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 194 | 194 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 124 | 124 | | |
| `kernel::syscall::cap::sys_cap_delete` | kernel | 66 | 39 | 88 | 65 |
| `kernel::syscall::dispatch` | kernel | 36 | 50 | 32 | 82 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 80 | 30 | 60 | 60 |
| `kernel::cap::object::dealloc_object_one` | kernel | 69 | 33 | 76 | 38 |
| `kernel::syscall::cap::sys_cap_create_notification` | kernel | 67 | 46 | 71 | 59 |
| `kernel::cap::retype::retype_allocate` | kernel | 57 | 33 | 70 | 36 |
| `memset` | kernel | 37 | 37 | 70 | 70 |
| `kernel::syscall::dispatch_cold` | kernel | 60 | 50 | 58 | 54 |
| `<kernel::cap::registry::CSpaceRegistry>::slot` | kernel | 36 | 30 | 33 | 55 |
| `<kernel::cap::registry::CSpaceRegistry>::entry` | kernel | 54 | 19 | 48 | 24 |
| `<kernel::cap::slot::SlotLink>::set` | kernel | 53 | 51 | 53 | 51 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 40 | 40 | 50 | 50 |
| `kernel::cap::retype::retype_free` | kernel | 41 | 24 | 50 | 35 |
| `<kernel::cap::registry::CSpaceRegistry>::lookup` | kernel | 36 | 18 | 48 | 16 |
| `kernel::syscall::pin_checked` | kernel | 40 | 28 | 42 | 37 |
| `<kernel::cap::slot_header::SlotHeader>::load` | kernel | 19 | 13 | 41 | 28 |
| `kernel::cap::derivation::unlink_node` | kernel | 23 | 17 | 37 | 40 |
| `kernel::cap::derivation::reparent_children` | kernel | 26 | 19 | 39 | 31 |
| `kernel::arch::current::speculation::index_mask` | kernel | 38 | 38 | 38 | 38 |
| `<kernel::cap::cspace::CSpace>::pop_free_slot` | kernel | 19 | 23 | 29 | 37 |
| `<kernel::cap::cspace::CSpace>::insert_cap` | kernel | 32 | 3 | 13 | 36 |
| `<kernel::cap::cspace::CSpace>::free_slot` | kernel | 33 | 27 | 28 | 34 |
| `<kernel::cap::cspace::CSpace>::insert_cap_slot_and_handle` | kernel | 9 | | 34 | 9 |
| `kernel::cap::object::dealloc_object::{closure#0}` | kernel | 1 | 17 | 3 | 31 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 20 | 30 |
| `kernel::ipc::interrupt_all_waiters` | kernel | 17 | 16 | 29 | 30 |
| `kernel::sched::check_lock_hold_preemptible` | kernel | 20 | 10 | 30 | 10 |
| `kernel::syscall::dispatch_in_range` | kernel | 26 | 30 | 26 | 26 |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 29 | 17 | 27 | 14 |
| `<kernel::cap::object::MemoryObject>::read_lock` | kernel | 18 | 21 | 24 | 28 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 13 | 27 | 12 | 14 |
| `<kernel::cap::derivation::DerivationLock>::write_lock` | kernel | 20 | 11 | 25 | 13 |
| `<kernel::cap::slot::SlotLink>::get` | kernel | 24 | 22 | 12 | 13 |
| `<kernel::cap::slot::SlotId>::with_epoch` | kernel | 3 | 9 | 3 | 23 |
| `kernel::cap::derivation::resolve_slot` | kernel | 11 | 23 | 12 | 8 |
| `<kernel::cap::cspace::CSpace>::fill_slot` | kernel | 10 | 7 | 22 | |
| `<kernel::cap::retype::FreedClear>::clear` | kernel | 19 | 22 | 17 | 19 |
| `<kernel::cap::retype::RetypeAllocator>::lock` | kernel | 14 | 15 | 20 | 22 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>::{closure#0}` | kernel | 10 | 20 | 10 | |
| `kernel::cap::retype::round_to_class` | kernel | 11 | 20 | 10 | 17 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 11 | 8 | 19 | 12 |
| `<kernel::cap::object::MemoryReadGuard>::acquire` | kernel | 10 | | 18 | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::arch::current::interrupts::are_enabled` | kernel | 18 | 15 | 12 | 10 |
| `kernel::cap::retype::credit_freed` | kernel | 14 | 10 | 18 | 15 |
| `<kernel::cap::slot_header::HeaderWord>::generation` | kernel | 11 | 9 | 17 | 16 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 16 | 8 | 14 | 9 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 16 | 15 | 12 | 12 |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 10 | 10 | 14 | 15 |
| `kernel::syscall::cap::resolve_delete_target` | kernel | 9 | 15 | 6 | 8 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 11 | 12 | 13 | 8 |
| `<kernel::cap::slot_header::SlotHeader>::publish` | kernel | 12 | 3 | 12 | 6 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 12 | 8 | 11 | 10 |
| `<kernel::syscall::Snapshot>::read` | kernel | 11 | 11 | 11 | 12 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 12 | 12 | 8 | 8 |
| `kernel::mm::frame_map::frames_of` | kernel | 10 | 10 | 11 | 12 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 12 | 8 | 10 | 6 |
| 112 functions below 12 each |  | 379 | 227 | 397 | 265 |

#### `ktest.cap_info_lookup cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 62 | 62 | | |
| `kernel::syscall::cap::sys_cap_info` | kernel | 45 | 44 | 44 | 40 |
| `kernel::syscall::pin_checked` | kernel | 40 | 28 | 42 | 37 |
| `kernel::syscall::dispatch` | kernel | 18 | 25 | 16 | 41 |
| `kernel::syscall::dispatch_cold` | kernel | 32 | 27 | 29 | 27 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 21 | 12 | 25 | 13 |
| `kernel::syscall::dispatch_in_range` | kernel | 13 | 15 | 13 | 13 |
| `kernel::arch::current::speculation::index_mask` | kernel | 11 | 11 | 14 | 14 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 11 | 12 | 13 | 8 |
| `<kernel::syscall::Snapshot>::read` | kernel | 11 | 11 | 11 | 12 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 10 | 10 | 10 | 9 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 2 | 9 | 2 | 2 |
| `<kernel::syscall::UserFrame>::arg` | kernel | 9 | | 2 | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 9 | | | |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 8 | 3 | 6 | 6 |
| `kernel::syscall::pin_slot` | kernel | 5 | 5 | 8 | 8 |
| `seraph_enter_from_user` | kernel | 8 | 8 | | |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 7 | 7 | 6 | 6 |
| `kernel::cap::object::release_ref` | kernel | 7 | | 7 | |
| `bench::arch::current::cycles` | ktest | 7 | 6 | 1 | 1 |
| `<kernel::cap::slot_header::HeaderWord>::live` | kernel | 6 | 6 | 6 | 6 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 6 | 5 | 6 | 6 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 6 | 4 | 5 | 3 |
| `<bench::counters::Counters>::read` | ktest | 6 | | 6 | |
| `syscall::arch::current::syscall4` | ktest | 6 | 6 | 2 | 2 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 3 | 3 | 5 | 4 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 5 | 1 | 4 | 2 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 2 | 3 | 5 | 5 |
| `<kernel::cap::slot_header::HeaderWord>::closing` | kernel | 5 | 1 | 2 | 2 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 4 | 2 | 5 | 5 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 4 | 4 | 5 | 5 |
| `kernel::syscall::leave_syscall` | kernel | 5 | 3 | 5 | 2 |
| `<kernel::arch::current::trap_frame::TrapFrame>::step_past_syscall` | kernel | | | 4 | 4 |
| `<kernel::cap::slot_header::SlotHeader>::exit` | kernel | 4 | 1 | 4 | 2 |
| `kernel::sched::this_cpu_diag` | kernel | 4 | | 3 | |
| `<kernel::cap::slot::CapabilitySlot>::object` | kernel | 1 | 1 | 3 | 1 |
| `<kernel::cap::slot_header::HeaderWord>::enterable` | kernel | 3 | | 3 | |
| `<kernel::cap::slot_header::HeaderWord>::generation` | kernel | 3 | 3 | 2 | 2 |
| `<kernel::cap::slot_header::HeaderWord>::rights` | kernel | 3 | 3 | 1 | 1 |
| `<kernel::cap::slot_header::SlotHeader>::load` | kernel | 1 | 1 | 2 | 3 |
| `<kernel::syscall::Snapshot>::pin` | kernel | 3 | 2 | 3 | 1 |
| `kernel::arch::current::interrupts::are_enabled` | kernel | 3 | | 2 | |
| `kernel::arch::nospec::mask_index` | kernel | 2 | 2 | 3 | 3 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 2 | 3 |
| 17 functions below 3 each |  | 18 | 11 | 21 | 9 |

#### `ktest.mem_map_unmap cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 194 | 194 |
| `kernel::syscall::pin_checked` | kernel | 160 | 112 | 168 | 148 |
| `kernel::syscall::mem::sys_mem_map` | kernel | 138 | 125 | 136 | 130 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 124 | 124 | | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 84 | 48 | 100 | 52 |
| `kernel::syscall::dispatch` | kernel | 36 | 50 | 32 | 82 |
| `kernel::syscall::mem::sys_mem_unmap` | kernel | 61 | 50 | 68 | 82 |
| `kernel::arch::current::paging::read_entry` | kernel | 80 | 14 | | |
| `kernel::arch::current::paging::rv_walk_or_alloc_pooled` | kernel | | | 12 | 75 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 74 | 60 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 64 | 32 | 56 | 40 |
| `boot_protocol::x86_paging::table_index` | kernel | 63 | 33 | | |
| `<kernel::mm::address_space::AddressSpace>::map_page_pooled` | kernel | 42 | 21 | 58 | 49 |
| `kernel::syscall::dispatch_cold` | kernel | 58 | 48 | 58 | 54 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 54 | 56 | | |
| `kernel::arch::current::paging::entry` | kernel | 2 | 2 | 55 | 55 |
| `kernel::syscall::mem::pin_map_span` | kernel | 38 | 35 | 53 | 40 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 44 | 48 | 52 | 32 |
| `kernel::syscall::mem::map_range` | kernel | 42 | 37 | 52 | 41 |
| `kernel::arch::current::paging::translate_user_page` | kernel | 27 | 4 | 51 | 15 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 48 | 24 | 44 | 23 |
| `<kernel::syscall::Snapshot>::read` | kernel | 44 | 44 | 44 | 48 |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | 11 | 2 | 48 | 21 |
| `kernel::arch::current::paging::table_at` | kernel | 32 | | 48 | |
| `kernel::arch::current::paging::names_table` | kernel | 24 | 43 | | |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 40 | 40 | 40 | 36 |
| `boot_protocol::x86_paging::level_shift` | kernel | 40 | 38 | | |
| `kernel::arch::current::paging::map_user_page_pooled` | kernel | 20 | 6 | 40 | 8 |
| `kernel::mm::tlb_shootdown::shootdown_range` | kernel | 23 | 26 | 32 | 40 |
| `kernel::arch::current::speculation::index_mask` | kernel | 36 | 36 | 36 | 36 |
| `kernel::arch::current::paging::install_user_leaf` | kernel | | | 35 | 35 |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 20 | 8 | 33 | 21 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 32 | 12 | 24 | 24 |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 14 | 19 | 30 | 31 |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 21 | 9 | 31 | 20 |
| `<kernel::mm::address_space::AddressSpace>::unmap_page` | kernel | 26 | 3 | 30 | 16 |
| `<kernel::syscall::mem::FramePins as core::ops::drop::Drop>::drop` | kernel | 30 | 27 | 25 | 26 |
| `kernel::mm::user_page_range` | kernel | 16 | 17 | 30 | 10 |
| `kernel::syscall::dispatch_in_range` | kernel | 26 | 30 | 26 | 26 |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 17 | 23 | 21 | 29 |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 28 | 28 | 24 | 24 |
| `kernel::cap::object::release_ref` | kernel | 28 | 2 | 28 | 2 |
| `boot_protocol::riscv_paging::vpn_index` | kernel | | | 27 | 18 |
| `<kernel::cap::slot_header::HeaderWord>::live` | kernel | 24 | 24 | 24 | 24 |
| `core::ptr::drop_glue::<kernel::syscall::mem::FramePins>` | kernel | 8 | 6 | 21 | 23 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 9 | 13 | 21 | 21 |
| `kernel::arch::current::paging::is_user_large_leaf` | kernel | 1 | 1 | 21 | 21 |
| `kernel::arch::current::paging::map_user_page_pooled::{closure#0}` | kernel | | | | 21 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 7 | 20 | 7 | 2 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 12 | 13 | 20 | 17 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 20 | 4 | 16 | 8 |
| `<kernel::cap::slot_header::HeaderWord>::closing` | kernel | 20 | 4 | 8 | 8 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 16 | 8 | 20 | 20 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 6 | 6 | 20 | 15 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 16 | 16 | 20 | 20 |
| `<boot_protocol::riscv_paging::PagingMode>::levels` | kernel | | | 4 | 19 |
| `kernel::arch::current::paging::descend_alloc::<kernel::arch::current::paging::map_user_page_pooled::{closure#0}>` | kernel | 17 | 6 | 19 | 6 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::arch::current::paging::user_walk_or_alloc_pooled` | kernel | 18 | 15 | | |
| `kernel::arch::nospec::mask_span_u64` | kernel | 16 | 16 | 18 | 12 |
| `<kernel::arch::current::paging::PageTableEntry>::new_page` | kernel | 17 | 9 | 17 | 14 |
| `kernel::percpu::preempt_enable` | kernel | 17 | 2 | 14 | 7 |
| `<boot_protocol::x86_paging::PagingDepth>::from_levels` | kernel | 16 | | | |
| `<kernel::cap::object::BatchWindows>::step` | kernel | 13 | 13 | 16 | 16 |
| `<kernel::cap::slot_header::SlotHeader>::exit` | kernel | 16 | 4 | 16 | 8 |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | 13 | 9 | 16 | 3 |
| `kernel::arch::current::paging::direct_map_base` | kernel | 12 | 12 | 16 | 12 |
| `kernel::arch::current::paging::user_va_top` | kernel | 15 | 15 | 10 | 16 |
| `kernel::syscall::mem::map_permissions` | kernel | 16 | 16 | 8 | 8 |
| `kernel::syscall::mem::promote_range` | kernel | 14 | 4 | 16 | 4 |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `<kernel::cap::object::MemoryObject>::read_lock` | kernel | 9 | 12 | 12 | 15 |
| `<kernel::cpu_mask::MaskSource>::word_except` | kernel | 15 | 14 | 15 | 14 |
| `kernel::arch::current::interrupts::are_enabled` | kernel | 15 | 3 | 10 | 2 |
| `kernel::arch::current::paging::unmap_user_page` | kernel | 5 | 3 | 15 | 12 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::MemoryCap>` | kernel | 8 | 8 | 15 | 14 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 14 | 8 | 5 | 8 |
| `kernel::mm::frame_map::lowered` | kernel | 14 | 14 | 9 | 8 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::AddressSpaceCap>` | kernel | 7 | 8 | 14 | 13 |
| 93 functions below 14 each |  | 406 | 325 | 450 | 324 |

#### `ktest.mem_protect_pair va=congruent cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::syscall::mem::sys_mem_protect` | kernel | 236 | 212 | 240 | 275 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 194 | 194 |
| `kernel::syscall::pin_checked` | kernel | 160 | 112 | 168 | 148 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 124 | 124 | | |
| `kernel::arch::current::paging::protect_user_page` | kernel | 69 | 44 | 118 | 46 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 84 | 48 | 100 | 52 |
| `kernel::syscall::dispatch` | kernel | 36 | 50 | 32 | 82 |
| `kernel::syscall::dispatch_cold` | kernel | 56 | 46 | 58 | 54 |
| `<kernel::mm::address_space::AddressSpace>::protect_page` | kernel | 42 | 5 | 54 | 7 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 44 | 48 | 52 | 32 |
| `<kernel::syscall::Snapshot>::read` | kernel | 44 | 44 | 44 | 48 |
| `kernel::arch::current::speculation::index_mask` | kernel | 42 | 40 | 36 | 36 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 40 | 40 | 40 | 36 |
| `kernel::mm::tlb_shootdown::shootdown_range` | kernel | 23 | 26 | 32 | 40 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 32 | 12 | 24 | 24 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 32 | 32 |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | 22 | 4 | 32 | 18 |
| `kernel::arch::current::paging::table_at` | kernel | 32 | | 22 | |
| `kernel::mm::user_page_range` | kernel | 16 | 18 | 30 | 10 |
| `kernel::syscall::dispatch_in_range` | kernel | 26 | 30 | 26 | 26 |
| `kernel::arch::current::paging::protected_leaf` | kernel | 29 | 16 | | |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 28 | 28 | 24 | 24 |
| `boot_protocol::x86_paging::table_index` | kernel | 28 | 12 | | |
| `kernel::cap::object::release_ref` | kernel | 28 | | 28 | |
| `kernel::arch::current::encoding::protected_leaf` | kernel | | | 26 | 8 |
| `kernel::arch::current::paging::entry` | kernel | 4 | 4 | 26 | 22 |
| `kernel::arch::current::paging::is_user_large_leaf` | kernel | 2 | 8 | 14 | 26 |
| `kernel::arch::current::paging::names_table` | kernel | 24 | 26 | | |
| `<kernel::cap::slot_header::HeaderWord>::live` | kernel | 24 | 24 | 24 | 24 |
| `kernel::percpu::preempt_enable` | kernel | 18 | 4 | 16 | 22 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 6 | 20 | 10 | 2 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 12 | 12 | 20 | 16 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 20 | 4 | 16 | 8 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 8 | 12 | 20 | 20 |
| `<kernel::cap::slot_header::HeaderWord>::closing` | kernel | 20 | 4 | 8 | 8 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 16 | 8 | 20 | 20 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 6 | 6 | 20 | 8 |
| `boot_protocol::x86_paging::level_shift` | kernel | 14 | 20 | | |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 16 | 16 | 20 | 20 |
| `<kernel::arch::current::paging::PageTableEntry>::new_page` | kernel | 16 | 8 | 18 | |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 18 | 16 | 16 | 12 |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | 12 | 12 | 18 | 4 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::arch::current::paging::map_rights_superset` | kernel | 12 | 13 | 18 | 6 |
| `kernel::arch::current::paging::try_promote_napot_64k` | kernel | | | 18 | 6 |
| `<kernel::cap::slot_header::SlotHeader>::exit` | kernel | 16 | 4 | 16 | 8 |
| `kernel::arch::current::paging::try_promote_napot_64k::{closure#0}::{closure#0}` | kernel | | | 16 | 16 |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `<kernel::cpu_mask::MaskSource>::word_except` | kernel | 15 | 14 | 15 | 14 |
| `kernel::arch::current::paging::classify_user_map` | kernel | 8 | 10 | 15 | |
| `kernel::percpu::preempt_disable` | kernel | 12 | 2 | 14 | 6 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::AddressSpaceCap>` | kernel | 10 | 10 | 14 | 14 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::MemoryCap>` | kernel | 10 | 10 | 14 | 12 |
| `syscall::arch::current::syscall5` | ktest | 13 | 13 | 14 | 14 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 8 | 12 | 8 | 4 |
| `<kernel::cap::object::BatchWindows>::step` | kernel | 10 | 12 | 10 | 8 |
| `<kernel::cap::slot::CapabilitySlot>::object` | kernel | 4 | 4 | 12 | 4 |
| `<kernel::cap::slot_header::HeaderWord>::enterable` | kernel | 12 | | 12 | |
| `<kernel::cap::slot_header::HeaderWord>::generation` | kernel | 12 | 12 | 8 | 8 |
| `<kernel::cap::slot_header::HeaderWord>::rights` | kernel | 12 | 12 | 4 | 4 |
| `<kernel::cap::slot_header::SlotHeader>::load` | kernel | 4 | 4 | 8 | 12 |
| `<kernel::cpu_mask::AtomicCpuMask>::fill_would_be_nonempty` | kernel | 12 | 9 | 9 | 6 |
| `<kernel::cpu_mask::AtomicCpuMask>::words` | kernel | 12 | 2 | 8 | 3 |
| `<kernel::syscall::Snapshot>::pin` | kernel | 12 | 8 | 12 | 4 |
| `boot_protocol::riscv_paging::vpn_index` | kernel | | | 12 | 8 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 12 | 8 | 12 | 10 |
| `kernel::arch::current::interrupts::are_enabled` | kernel | 12 | | 8 | |
| `kernel::arch::nospec::mask_span_u64` | kernel | 8 | 8 | 12 | 6 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 8 | 12 |
| `kernel::mm::check_user_base` | kernel | 10 | 10 | 12 | 12 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 12 | 8 | 10 | 6 |
| 60 functions below 11 each |  | 202 | 176 | 227 | 176 |

#### `ktest.mem_protect_pair va=offset cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::syscall::mem::sys_mem_protect` | kernel | 236 | 212 | 240 | 275 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 194 | 194 |
| `kernel::syscall::pin_checked` | kernel | 160 | 112 | 168 | 148 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 124 | 124 | | |
| `kernel::arch::current::paging::protect_user_page` | kernel | 69 | 44 | 110 | 38 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 84 | 48 | 100 | 52 |
| `kernel::syscall::dispatch` | kernel | 36 | 50 | 32 | 82 |
| `kernel::syscall::dispatch_cold` | kernel | 56 | 46 | 58 | 54 |
| `<kernel::mm::address_space::AddressSpace>::protect_page` | kernel | 42 | 5 | 54 | 7 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 44 | 48 | 52 | 32 |
| `<kernel::syscall::Snapshot>::read` | kernel | 44 | 44 | 44 | 48 |
| `kernel::arch::current::speculation::index_mask` | kernel | 42 | 40 | 36 | 36 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 40 | 40 | 40 | 36 |
| `kernel::mm::tlb_shootdown::shootdown_range` | kernel | 23 | 26 | 32 | 40 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 32 | 12 | 24 | 24 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 32 | 32 |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | 22 | 4 | 32 | 18 |
| `kernel::arch::current::paging::table_at` | kernel | 32 | | 22 | |
| `kernel::mm::user_page_range` | kernel | 16 | 18 | 30 | 10 |
| `kernel::syscall::dispatch_in_range` | kernel | 26 | 30 | 26 | 26 |
| `kernel::arch::current::paging::protected_leaf` | kernel | 29 | 16 | | |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 28 | 28 | 24 | 24 |
| `boot_protocol::x86_paging::table_index` | kernel | 28 | 12 | | |
| `kernel::cap::object::release_ref` | kernel | 28 | | 28 | |
| `kernel::arch::current::encoding::protected_leaf` | kernel | | | 26 | 8 |
| `kernel::arch::current::paging::entry` | kernel | 4 | 4 | 26 | 22 |
| `kernel::arch::current::paging::is_user_large_leaf` | kernel | 2 | 8 | 14 | 26 |
| `kernel::arch::current::paging::names_table` | kernel | 24 | 26 | | |
| `<kernel::cap::slot_header::HeaderWord>::live` | kernel | 24 | 24 | 24 | 24 |
| `kernel::percpu::preempt_enable` | kernel | 18 | 4 | 16 | 22 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 6 | 20 | 10 | 2 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 12 | 12 | 20 | 16 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 20 | 4 | 16 | 8 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 8 | 12 | 20 | 20 |
| `<kernel::cap::slot_header::HeaderWord>::closing` | kernel | 20 | 4 | 8 | 8 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 16 | 8 | 20 | 20 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 6 | 6 | 20 | 8 |
| `boot_protocol::x86_paging::level_shift` | kernel | 14 | 20 | | |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 16 | 16 | 20 | 20 |
| `<kernel::arch::current::paging::PageTableEntry>::new_page` | kernel | 16 | 8 | 18 | |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 18 | 16 | 16 | 12 |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | 12 | 12 | 18 | 4 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::arch::current::paging::map_rights_superset` | kernel | 12 | 13 | 18 | 6 |
| `<kernel::cap::slot_header::SlotHeader>::exit` | kernel | 16 | 4 | 16 | 8 |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `<kernel::cpu_mask::MaskSource>::word_except` | kernel | 15 | 14 | 15 | 14 |
| `kernel::arch::current::paging::classify_user_map` | kernel | 8 | 10 | 15 | |
| `kernel::percpu::preempt_disable` | kernel | 12 | 2 | 14 | 6 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::AddressSpaceCap>` | kernel | 10 | 10 | 14 | 14 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::MemoryCap>` | kernel | 10 | 10 | 14 | 12 |
| `syscall::arch::current::syscall5` | ktest | 13 | 13 | 14 | 14 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 8 | 12 | 8 | 4 |
| `<kernel::cap::object::BatchWindows>::step` | kernel | 10 | 12 | 10 | 8 |
| `<kernel::cap::slot::CapabilitySlot>::object` | kernel | 4 | 4 | 12 | 4 |
| `<kernel::cap::slot_header::HeaderWord>::enterable` | kernel | 12 | | 12 | |
| `<kernel::cap::slot_header::HeaderWord>::generation` | kernel | 12 | 12 | 8 | 8 |
| `<kernel::cap::slot_header::HeaderWord>::rights` | kernel | 12 | 12 | 4 | 4 |
| `<kernel::cap::slot_header::SlotHeader>::load` | kernel | 4 | 4 | 8 | 12 |
| `<kernel::cpu_mask::AtomicCpuMask>::fill_would_be_nonempty` | kernel | 12 | 9 | 9 | 6 |
| `<kernel::cpu_mask::AtomicCpuMask>::words` | kernel | 12 | 2 | 8 | 3 |
| `<kernel::syscall::Snapshot>::pin` | kernel | 12 | 8 | 12 | 4 |
| `boot_protocol::riscv_paging::vpn_index` | kernel | | | 12 | 8 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 12 | 8 | 12 | 10 |
| `kernel::arch::current::interrupts::are_enabled` | kernel | 12 | | 8 | |
| `kernel::arch::nospec::mask_span_u64` | kernel | 8 | 8 | 12 | 6 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 8 | 12 |
| `kernel::mm::check_user_base` | kernel | 10 | 10 | 12 | 12 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 12 | 8 | 10 | 6 |
| `<kernel::cpu_mask::MaskSource>::word_except::{closure#0}` | kernel | 6 | 6 | 10 | 10 |
| `<kernel::mm::address_space::AddressSpace>::shootdown_remote` | kernel | 6 | 5 | 10 | 9 |
| `kernel::arch::current::paging::entry_mut` | kernel | 6 | 4 | 10 | 8 |
| `kernel::arch::current::paging::napot_congruent` | kernel | | | 8 | 10 |
| `kernel::arch::current::paging::user_leaf_grant` | kernel | 6 | 10 | | |
| `kernel::arch::current::paging::user_va_top` | kernel | 6 | 6 | 8 | 10 |
| `kernel::syscall::held_rights_mask` | kernel | 10 | 10 | 6 | 6 |
| `kernel::syscall::leave_syscall` | kernel | 10 | 6 | 10 | 4 |
| 51 functions below 10 each |  | 152 | 129 | 155 | 109 |

#### `ktest.aspace_harvest_all_accessed pages=32 va=congruent cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::paging::walk_leaf_tables::<(), kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#1}>` | kernel | | | 458 | 375 |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}` | kernel | 224 | 224 | 452 | 422 |
| `kernel::mm::address_space::harvest_bit` | kernel | 416 | 416 | 320 | 320 |
| `kernel::arch::current::paging::walk_leaf_tables::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#1}>` | kernel | | | 393 | 340 |
| `<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}` | kernel | 288 | 288 | 384 | 384 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}::{closure#0}` | kernel | 64 | 64 | 352 | 352 |
| `kernel::arch::current::paging::walk_leaf_slots::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#1}>` | kernel | 344 | 321 | | |
| `kernel::arch::current::paging::walk_leaf_slots::<(), kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#1}>` | kernel | 340 | 312 | | |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}` | kernel | 64 | 64 | 224 | 224 |
| `boot_protocol::x86_paging::table_index` | kernel | 222 | 198 | | |
| `memset` | kernel | 85 | 85 | 214 | 214 |
| `kernel::arch::current::paging::entry_mut` | kernel | | | 192 | 192 |
| `kernel::arch::current::paging::read_user_accessed::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}` | kernel | 128 | 128 | 192 | 160 |
| `kernel::arch::current::paging::napot_group_clearable::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>` | kernel | | | 162 | 160 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `kernel::arch::current::paging::napot_group` | kernel | | | 96 | 64 |
| `kernel::arch::current::paging::napot_group_accessed::{closure#0}::{closure#0}` | kernel | | | 96 | 96 |
| `kernel::syscall::mem::sys_aspace_harvest` | kernel | 76 | 71 | 89 | 79 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 70 | 70 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 62 | 62 | | |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 60 | |
| `boot_protocol::x86_paging::level_shift` | kernel | 48 | | | |
| `kernel::syscall::pin_checked` | kernel | 40 | 28 | 42 | 37 |
| `kernel::syscall::dispatch` | kernel | 18 | 25 | 16 | 41 |
| `boot_protocol::x86_paging::next_level_boundary` | kernel | 36 | 30 | | |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>` | kernel | 9 | 9 | 35 | 25 |
| `kernel::arch::current::paging::names_table` | kernel | 30 | 34 | | |
| `kernel::arch::current::paging::table_at` | kernel | 32 | | 12 | |
| `boot_protocol::riscv_paging::next_level_boundary` | kernel | | | 30 | 30 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 21 | 12 | 25 | 13 |
| `__copy_user_words` | kernel | | | 25 | 25 |
| `kernel::syscall::dispatch_cold` | kernel | 25 | 18 | 25 | 21 |
| `kernel::arch::current::paging::entry` | kernel | 12 | 18 | 24 | 21 |
| 89 functions below 22 each |  | 399 | 307 | 440 | 335 |

#### `ktest.aspace_harvest_none_accessed pages=32 va=congruent cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::paging::napot_group_accessed::{closure#0}::{closure#0}` | kernel | | | 1536 | 1536 |
| `kernel::arch::current::paging::walk_leaf_tables::<(), kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#1}>` | kernel | | | 458 | 325 |
| `kernel::arch::current::paging::walk_leaf_tables::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#1}>` | kernel | | | 393 | 340 |
| `kernel::arch::current::paging::walk_leaf_slots::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#1}>` | kernel | 344 | 321 | | |
| `kernel::arch::current::paging::walk_leaf_slots::<(), kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#1}>` | kernel | 340 | 312 | | |
| `boot_protocol::x86_paging::table_index` | kernel | 222 | 198 | | |
| `memset` | kernel | 85 | 85 | 214 | 214 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}` | kernel | 64 | 64 | 192 | 192 |
| `kernel::arch::current::paging::entry_mut` | kernel | | | 192 | 192 |
| `kernel::arch::current::paging::read_user_accessed::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}` | kernel | 128 | 128 | 192 | 160 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}::{closure#0}` | kernel | 64 | 64 | 160 | 160 |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}` | kernel | 160 | 160 | 96 | 96 |
| `kernel::mm::address_space::harvest_bit` | kernel | 160 | 160 | 96 | 96 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `kernel::arch::current::paging::napot_group` | kernel | | | 96 | 64 |
| `kernel::syscall::mem::sys_aspace_harvest` | kernel | 76 | 71 | 89 | 79 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 70 | 70 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 62 | 62 | | |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 60 | |
| `boot_protocol::x86_paging::level_shift` | kernel | 48 | | | |
| `kernel::syscall::pin_checked` | kernel | 40 | 28 | 42 | 37 |
| `kernel::syscall::dispatch` | kernel | 18 | 25 | 16 | 41 |
| `boot_protocol::x86_paging::next_level_boundary` | kernel | 36 | 30 | | |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>` | kernel | 9 | 9 | 35 | 25 |
| `kernel::arch::current::paging::names_table` | kernel | 30 | 34 | | |
| `kernel::arch::current::paging::table_at` | kernel | 32 | | 12 | |
| `boot_protocol::riscv_paging::next_level_boundary` | kernel | | | 30 | 30 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 21 | 12 | 25 | 13 |
| `__copy_user_words` | kernel | | | 25 | 25 |
| `kernel::syscall::dispatch_cold` | kernel | 25 | 18 | 25 | 21 |
| `kernel::arch::current::paging::entry` | kernel | 12 | 18 | 24 | 21 |
| 89 functions below 22 each |  | 399 | 307 | 440 | 335 |

#### `ktest.aspace_harvest_all_accessed pages=32 va=offset cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::paging::walk_leaf_tables::<(), kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#1}>` | kernel | | | 458 | 325 |
| `kernel::mm::address_space::harvest_bit` | kernel | 416 | 416 | 288 | 288 |
| `kernel::arch::current::paging::walk_leaf_tables::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#1}>` | kernel | | | 393 | 340 |
| `<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}` | kernel | 288 | 288 | 384 | 384 |
| `kernel::arch::current::paging::walk_leaf_slots::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#1}>` | kernel | 344 | 321 | | |
| `kernel::arch::current::paging::walk_leaf_slots::<(), kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#1}>` | kernel | 340 | 312 | | |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}` | kernel | 224 | 224 | 160 | 160 |
| `boot_protocol::x86_paging::table_index` | kernel | 222 | 198 | | |
| `memset` | kernel | 85 | 85 | 214 | 214 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}` | kernel | 64 | 64 | 192 | 192 |
| `kernel::arch::current::paging::entry_mut` | kernel | | | 192 | 192 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}::{closure#0}` | kernel | 64 | 64 | 160 | 160 |
| `kernel::arch::current::paging::read_user_accessed::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}` | kernel | 128 | 128 | 96 | 96 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `kernel::syscall::mem::sys_aspace_harvest` | kernel | 76 | 71 | 89 | 79 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 70 | 70 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 62 | 62 | | |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 60 | |
| `boot_protocol::x86_paging::level_shift` | kernel | 48 | | | |
| `kernel::syscall::pin_checked` | kernel | 40 | 28 | 42 | 37 |
| `kernel::syscall::dispatch` | kernel | 18 | 25 | 16 | 41 |
| `boot_protocol::x86_paging::next_level_boundary` | kernel | 36 | 30 | | |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>` | kernel | 9 | 9 | 35 | 25 |
| `kernel::arch::current::paging::names_table` | kernel | 30 | 34 | | |
| `kernel::arch::current::paging::table_at` | kernel | 32 | | 12 | |
| `boot_protocol::riscv_paging::next_level_boundary` | kernel | | | 30 | 30 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 21 | 12 | 25 | 13 |
| `__copy_user_words` | kernel | | | 25 | 25 |
| `kernel::syscall::dispatch_cold` | kernel | 25 | 18 | 25 | 21 |
| `kernel::arch::current::paging::entry` | kernel | 12 | 18 | 24 | 21 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 6 | 6 | 20 | 19 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed` | kernel | 16 | 17 | 19 | 18 |
| `<kernel::mm::address_space::AddressSpace>::read_accessed` | kernel | 15 | 16 | 17 | 18 |
| 86 functions below 17 each |  | 362 | 268 | 384 | 280 |

#### `ktest.aspace_harvest_none_accessed pages=32 va=offset cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::paging::walk_leaf_tables::<(), kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#1}>` | kernel | | | 458 | 325 |
| `kernel::arch::current::paging::walk_leaf_tables::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#1}>` | kernel | | | 393 | 340 |
| `kernel::arch::current::paging::walk_leaf_slots::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#1}>` | kernel | 344 | 321 | | |
| `kernel::arch::current::paging::walk_leaf_slots::<(), kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#1}>` | kernel | 340 | 312 | | |
| `boot_protocol::x86_paging::table_index` | kernel | 222 | 198 | | |
| `memset` | kernel | 85 | 85 | 214 | 214 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}` | kernel | 64 | 64 | 192 | 192 |
| `kernel::arch::current::paging::entry_mut` | kernel | | | 192 | 192 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}::{closure#0}` | kernel | 64 | 64 | 160 | 160 |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}` | kernel | 160 | 160 | 96 | 96 |
| `kernel::arch::current::paging::read_user_accessed::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}` | kernel | 128 | 128 | 160 | 160 |
| `kernel::mm::address_space::harvest_bit` | kernel | 160 | 160 | 96 | 96 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `kernel::syscall::mem::sys_aspace_harvest` | kernel | 76 | 71 | 89 | 79 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 70 | 70 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 62 | 62 | | |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 60 | |
| `boot_protocol::x86_paging::level_shift` | kernel | 48 | | | |
| `kernel::syscall::pin_checked` | kernel | 40 | 28 | 42 | 37 |
| `kernel::syscall::dispatch` | kernel | 18 | 25 | 16 | 41 |
| `boot_protocol::x86_paging::next_level_boundary` | kernel | 36 | 30 | | |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>` | kernel | 9 | 9 | 35 | 25 |
| `kernel::arch::current::paging::names_table` | kernel | 30 | 34 | | |
| `kernel::arch::current::paging::table_at` | kernel | 32 | | 12 | |
| `boot_protocol::riscv_paging::next_level_boundary` | kernel | | | 30 | 30 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 21 | 12 | 25 | 13 |
| `__copy_user_words` | kernel | | | 25 | 25 |
| `kernel::syscall::dispatch_cold` | kernel | 25 | 18 | 25 | 21 |
| `kernel::arch::current::paging::entry` | kernel | 12 | 18 | 24 | 21 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 6 | 6 | 20 | 19 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed` | kernel | 16 | 17 | 19 | 18 |
| `<kernel::mm::address_space::AddressSpace>::read_accessed` | kernel | 15 | 16 | 17 | 18 |
| `kernel::percpu::preempt_enable` | kernel | 16 | 2 | 14 | 6 |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 12 | 12 | 15 | 15 |
| `kernel::arch::current::speculation::index_mask` | kernel | 14 | 15 | 14 | 14 |
| `kernel::mm::user_page_range` | kernel | 8 | 7 | 15 | 4 |
| `kernel::syscall::dispatch_in_range` | kernel | 13 | 15 | 13 | 13 |
| `kernel::arch::current::paging::is_user_large_leaf` | kernel | | | 14 | 14 |
| 80 functions below 14 each |  | 299 | 217 | 299 | 214 |

#### `ktest.fault_round_trip placement=same leg=delivery cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 764 | |
| `memset` | ktest | 85 | 85 | 214 | 214 |
| `memcpy` | ktest | 187 | | 6 | |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 128 | 73 | 127 | 85 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `compiler_builtins::mem::memcpy` | kernel | | | 94 | 91 |
| `<ipc::IpcMessage>::from_delivery` | ktest | 74 | | 77 | |
| `ipc::ipc_reply_recv` | ktest | 16 | 24 | 16 | 57 |
| `memcpy` | kernel | 56 | 56 | 6 | 6 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 40 | 33 | 53 | 43 |
| `kernel::ipc::fault::deliver_once` | kernel | 46 | 45 | 50 | 39 |
| `kernel::sched::commit_blocked` | kernel | 48 | 15 | 49 | 17 |
| `kernel::arch::current::context::switch` | kernel | 46 | 46 | 37 | 37 |
| `kernel::ipc::fault::dispatch` | kernel | 16 | 12 | 43 | 26 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::arch::current::idt::isr_page_fault` | kernel | 40 | 40 | | |
| `kernel::arch::current::paging::read_entry` | kernel | 40 | 8 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 37 | 22 | 34 | 20 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 15 | 14 | 37 | 10 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 20 | 15 | 35 | 34 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 34 | 34 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 19 | 17 | 34 | 14 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 30 | 13 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::syscall::finish_syscall_work` | kernel | 17 | 18 | 18 | 30 |
| `kernel::sched::schedule` | kernel | 8 | 8 | 29 | 29 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 28 | 25 | 21 | 19 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 28 | 28 | | |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 27 | 26 | | |
| `kernel::ipc::upcall::deliver` | kernel | 16 | | 27 | 22 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 16 | 19 | 26 | 24 |
| `kernel::ipc::message::copy_leading` | kernel | 25 | 10 | 21 | 14 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 24 | 21 | 15 | 14 |
| `kernel::arch::current::paging::user_fault_is_spurious` | kernel | 4 | | 24 | 8 |
| `kernel::ipc::fault::class_of_kind` | kernel | 24 | 15 | 8 | 12 |
| `kernel::sched::mark_dispatched` | kernel | 22 | 8 | 24 | 9 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 22 | 17 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 21 | | 14 | |
| `kernel::arch::current::interrupts::handle_trap` | kernel | | | 20 | 21 |
| `kernel::percpu::current_scheduler` | kernel | 20 | | 16 | |
| `kernel::syscall::ipc::deliver_received` | kernel | 17 | 5 | 20 | 8 |
| `<kernel::arch::current::trap_frame::TrapFrame>::set_msg_regs` | kernel | 19 | 16 | 19 | 16 |
| `<kernel::ipc::message::Message>::caps` | kernel | 18 | 15 | 18 | 15 |
| `<kernel::ipc::message::Message>::data` | kernel | 18 | 12 | 12 | 13 |
| `kernel::arch::current::idt::resolve_page_fault` | kernel | 18 | 10 | | |
| `kernel::arch::current::interrupts::trap_dispatch` | kernel | | | 16 | 18 |
| `kernel::sched::lock_for_wake` | kernel | 14 | 6 | 18 | 11 |
| `ktest::bench::fault::resume_and_recv` | ktest | 18 | 13 | 15 | 14 |
| `ktest::bench::fault::serve_faults` | ktest | 18 | 17 | 15 | 18 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 17 | 13 | 16 | 13 |
| `boot_protocol::x86_paging::table_index` | kernel | 17 | 9 | | |
| `kernel::arch::current::fpu::restore_v_from` | kernel | | | 17 | 17 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 8 | 9 | 17 | 15 |
| `kernel::syscall::ipc::deliver_message` | kernel | 8 | 16 | 12 | 17 |
| `kernel::syscall::ipc::sys_ipc_reply_recv` | kernel | 10 | | 17 | |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 16 | 16 |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | | | 16 | 7 |
| `kernel::arch::current::interrupts::page_fault_access` | kernel | | | 15 | 15 |
| `kernel::arch::current::paging::names_table` | kernel | 6 | 15 | | |
| `kernel::sched::link_woken_at::<0, false>` | kernel | 14 | 12 | 15 | 10 |
| `kernel::syscall::dispatch` | kernel | 8 | 8 | 5 | 15 |
| 177 functions below 15 each |  | 702 | 460 | 667 | 443 |

#### `ktest.fault_round_trip placement=same leg=handler cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::syscall::mem::sys_mem_map` | kernel | 138 | 125 | 136 | 130 |
| `kernel::syscall::pin_checked` | kernel | 120 | 84 | 126 | 111 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 63 | 36 | 75 | 39 |
| `kernel::arch::current::paging::rv_walk_or_alloc_pooled` | kernel | | | 12 | 75 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 62 | 62 | | |
| `<kernel::mm::address_space::AddressSpace>::map_page_pooled` | kernel | 42 | 21 | 58 | 49 |
| `kernel::syscall::mem::pin_map_span` | kernel | 38 | 35 | 53 | 40 |
| `kernel::syscall::mem::map_range` | kernel | 42 | 37 | 52 | 41 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 48 | 24 | 42 | 29 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 42 | 28 |
| `kernel::syscall::dispatch` | kernel | 18 | 25 | 16 | 41 |
| `kernel::arch::current::paging::map_user_page_pooled` | kernel | 20 | 6 | 40 | 8 |
| `kernel::arch::current::paging::read_entry` | kernel | 40 | 7 | | |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 33 | 36 | 39 | 24 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 36 | 18 | 33 | 17 |
| `<kernel::syscall::Snapshot>::read` | kernel | 33 | 33 | 33 | 36 |
| `boot_protocol::x86_paging::table_index` | kernel | 35 | 18 | | |
| `kernel::arch::current::paging::install_user_leaf` | kernel | | | 33 | 33 |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 21 | 9 | 31 | 20 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 30 | 30 | 30 | 27 |
| `<kernel::syscall::mem::FramePins as core::ops::drop::Drop>::drop` | kernel | 30 | 27 | 25 | 26 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 27 | 30 | | |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 17 | 23 | 21 | 29 |
| `kernel::syscall::dispatch_cold` | kernel | 28 | 23 | 29 | 27 |
| `kernel::arch::current::speculation::index_mask` | kernel | 26 | 26 | 26 | 26 |
| `kernel::arch::current::paging::entry` | kernel | | | 25 | 25 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 24 | 9 | 18 | 18 |
| `boot_protocol::x86_paging::level_shift` | kernel | 24 | 21 | | |
| `kernel::arch::current::paging::table_at` | kernel | 16 | | 24 | |
| `kernel::arch::current::paging::translate_user_page` | kernel | 12 | 2 | 24 | 6 |
| `core::ptr::drop_glue::<kernel::syscall::mem::FramePins>` | kernel | 8 | 6 | 21 | 23 |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 21 | 21 | 18 | 18 |
| `kernel::arch::current::paging::map_user_page_pooled::{closure#0}` | kernel | | | | 21 |
| `kernel::cap::object::release_ref` | kernel | 21 | | 21 | |
| `kernel::arch::current::paging::descend_alloc::<kernel::arch::current::paging::map_user_page_pooled::{closure#0}>` | kernel | 17 | 6 | 19 | 6 |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 6 | 9 | 15 | 18 |
| `<kernel::cap::slot_header::HeaderWord>::live` | kernel | 18 | 18 | 18 | 18 |
| `kernel::arch::current::paging::user_walk_or_alloc_pooled` | kernel | 18 | 15 | | |
| `<kernel::arch::current::paging::PageTableEntry>::new_page` | kernel | 17 | 9 | 17 | 14 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 7 | 10 | 16 | 16 |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | | | 16 | 7 |
| `kernel::syscall::mem::map_permissions` | kernel | 16 | 16 | 8 | 8 |
| `kernel::syscall::mem::promote_range` | kernel | 14 | 4 | 16 | 4 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 9 | 9 | 15 | 12 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 15 | 3 | 12 | 6 |
| `<kernel::cap::object::MemoryObject>::read_lock` | kernel | 9 | 12 | 12 | 15 |
| `<kernel::cap::slot_header::HeaderWord>::closing` | kernel | 15 | 3 | 6 | 6 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 12 | 6 | 15 | 15 |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 10 | 4 | 15 | 10 |
| `boot_protocol::riscv_paging::vpn_index` | kernel | | | 15 | 10 |
| `kernel::arch::current::paging::names_table` | kernel | 6 | 15 | | |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 12 | 12 | 15 | 15 |
| `kernel::mm::user_page_range` | kernel | 8 | 8 | 15 | 5 |
| `kernel::syscall::dispatch_in_range` | kernel | 13 | 15 | 13 | 13 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::MemoryCap>` | kernel | 8 | 8 | 15 | 14 |
| `ktest::bench::fault::serve_faults` | ktest | 15 | 8 | 2 | 2 |
| `kernel::syscall::mem::pin_map_span::{closure#0}` | kernel | 13 | 11 | 7 | 7 |
| `<bench::stats::Samples>::record` | ktest | 10 | 13 | 13 | 13 |
| `<kernel::cap::object::BatchWindows>::step` | kernel | 8 | 8 | 11 | 12 |
| `<kernel::cap::slot_header::SlotHeader>::exit` | kernel | 12 | 3 | 12 | 6 |
| `kernel::arch::current::interrupts::are_enabled` | kernel | 12 | 3 | 8 | 2 |
| `kernel::arch::current::paging::user_va_top` | kernel | 12 | 12 | 6 | 11 |
| `kernel::arch::nospec::mask_span_u64` | kernel | 12 | 12 | 12 | 9 |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | 8 | 9 | 11 | 3 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 4 | 10 | 3 | 1 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 3 | 3 | 10 | 10 |
| `kernel::arch::current::paging::new_user_leaf` | kernel | 9 | 10 | | |
| `kernel::mm::frame_map::raised` | kernel | 10 | 9 | 6 | 6 |
| `<kernel::cap::object::MemoryReadGuard>::acquire` | kernel | 5 | | 9 | |
| `<kernel::cap::slot::CapabilitySlot>::object` | kernel | 3 | 3 | 9 | 3 |
| `<kernel::cap::slot_header::HeaderWord>::enterable` | kernel | 9 | | 9 | |
| `<kernel::cap::slot_header::HeaderWord>::generation` | kernel | 9 | 9 | 6 | 6 |
| `<kernel::cap::slot_header::HeaderWord>::rights` | kernel | 9 | 9 | 3 | 3 |
| `<kernel::cap::slot_header::SlotHeader>::load` | kernel | 3 | 3 | 6 | 9 |
| `<kernel::syscall::Snapshot>::pin` | kernel | 9 | 6 | 9 | 3 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 9 | | | |
| `kernel::arch::current::paging::root_level` | kernel | 4 | 9 | 3 | |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 6 | 9 |
| `kernel::mm::frame_map::lowered` | kernel | 9 | 9 | 6 | 6 |
| `kernel::percpu::preempt_enable` | kernel | 9 | 1 | 7 | 4 |
| `syscall::arch::current::syscall6` | ktest | 8 | 9 | 7 | 7 |
| 70 functions below 9 each |  | 172 | 147 | 184 | 149 |

#### `ktest.fault_round_trip placement=same leg=resume cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `memset` | ktest | 93 | | 239 | |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 128 | 73 | 127 | 85 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 96 | 96 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 56 | 34 | 72 | 33 |
| `kernel::syscall::ipc::reply_to_fault` | kernel | 45 | 34 | 51 | 39 |
| `kernel::syscall::ipc::sys_ipc_reply_recv` | kernel | 44 | 39 | 51 | 31 |
| `kernel::sched::commit_blocked` | kernel | 48 | 16 | 49 | 20 |
| `kernel::arch::current::context::switch` | kernel | 46 | 46 | 37 | 37 |
| `kernel::syscall::pin_checked` | kernel | 40 | 28 | 42 | 37 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 18 | 19 | 39 | 37 |
| `kernel::arch::current::idt::isr_page_fault` | kernel | 38 | 38 | | |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `<ipc::IpcMessage>::stage_send` | ktest | 37 | | 35 | |
| `kernel::arch::current::cpu::current_cpu` | kernel | 14 | 13 | 34 | 8 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 34 | 34 | | |
| `kernel::sched::enqueue_and_wake_at` | kernel | 19 | 17 | 34 | 14 |
| `kernel::syscall::ipc::wake_replied` | kernel | 29 | 24 | 33 | 27 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 32 | 31 | 24 | 24 |
| `kernel::ipc::fault::dispatch` | kernel | 17 | 17 | 32 | 31 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 19 | 20 | 30 | 29 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::sched::schedule` | kernel | 8 | 8 | 29 | 29 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 27 | 23 | 27 | 22 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 27 | 27 | 18 | 17 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 21 | 12 | 25 | 13 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 24 | | 16 | |
| `kernel::sched::link_woken_fair_tail` | kernel | 16 | 15 | 24 | 3 |
| `kernel::sched::mark_dispatched` | kernel | 22 | 8 | 24 | 9 |
| `kernel::ipc::endpoint::endpoint_recv` | kernel | 18 | 13 | 22 | 16 |
| `kernel::sched::is_fair_level` | kernel | 22 | 18 | 19 | 15 |
| `kernel::ipc::recv_park::hint_of` | kernel | 21 | 21 | 20 | 20 |
| `kernel::sched::link_woken_at::<0, true>` | kernel | 19 | 12 | 18 | 10 |
| `kernel::sched::turn::take_back` | kernel | 19 | 3 | 19 | 3 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 18 | 14 |
| `kernel::sched::lock_for_wake` | kernel | 14 | 6 | 18 | 11 |
| `<bench::stats::Samples>::record` | ktest | 18 | 10 | 12 | 10 |
| `<kernel::ipc::recv_park::RecvParkTable>::publish` | kernel | 17 | 5 | 17 | 5 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 17 | 13 | 14 | 12 |
| `kernel::arch::current::interrupts::trap_dispatch` | kernel | | | 11 | 17 |
| `kernel::syscall::dispatch` | kernel | 4 | 11 | 7 | 17 |
| `ktest::bench::fault::serve_faults` | ktest | 17 | 17 | 13 | 15 |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 16 | 16 | 8 | 8 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 7 | 6 | 14 | 16 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 8 | 9 | 16 | 16 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_fair_tail` | kernel | 15 | 11 | 11 | 8 |
| `kernel::syscall::dispatch_in_range` | kernel | 12 | 10 | 12 | 15 |
| `kernel::syscall::ipc::preallocate_receive` | kernel | 10 | | 15 | 4 |
| `kernel::ipc::endpoint::release_unreplied_caller` | kernel | 14 | 4 | 14 | 4 |
| `kernel::syscall::ipc::deposit_reply` | kernel | 13 | 11 | 14 | 13 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 11 | 12 | 13 | 8 |
| `<kernel::sched::run_queue::PerCpuScheduler>::finish_dequeue` | kernel | 8 | 3 | 12 | 6 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_due` | kernel | 11 | 6 | 12 | 5 |
| `<kernel::syscall::Snapshot>::read` | kernel | 11 | 11 | 11 | 12 |
| `kernel::percpu::per_cpu_ptr` | kernel | 12 | 4 | 9 | |
| `kernel::sched::last_non_idle_tick` | kernel | 12 | 6 | 11 | 5 |
| `ktest::bench::fault::resume_and_recv` | ktest | 11 | 9 | 8 | 12 |
| `syscall::arch::current::syscall_ipc_reply_recv` | ktest | 6 | 12 | 6 | 12 |
| `<kernel::ipc::recv_park::RecvParkTable>::choose` | kernel | 11 | 4 | 9 | 3 |
| `kernel::ipc::fault::deliver_once` | kernel | 11 | 1 | 10 | 1 |
| `kernel::syscall::ipc::receive_on` | kernel | 11 | 9 | 9 | 5 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 10 | 10 | 10 | 9 |
| `kernel::arch::current::idt::page_fault_handler` | kernel | 10 | 8 | | |
| `kernel::sched::place_wake_of::<true, kernel::sched::KernelWake>` | kernel | 5 | 5 | 10 | 4 |
| `kernel::sched::turn::lender_tag` | kernel | 4 | 4 | 10 | 7 |
| 156 functions below 10 each |  | 493 | 316 | 446 | 316 |

#### `ktest.fault_round_trip placement=same leg=total cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 764 | |
| `memset` | ktest | 178 | 85 | 453 | 214 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 290 | 290 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 256 | 146 | 254 | 170 |
| `memcpy` | ktest | 187 | | 6 | |
| `kernel::syscall::pin_checked` | kernel | 160 | 112 | 168 | 148 |
| `kernel::syscall::mem::sys_mem_map` | kernel | 138 | 125 | 136 | 130 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 124 | 124 | | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 84 | 48 | 100 | 52 |
| `kernel::sched::commit_blocked` | kernel | 96 | 31 | 98 | 37 |
| `compiler_builtins::mem::memcpy` | kernel | | | 94 | 91 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::arch::current::paging::read_entry` | kernel | 80 | 15 | | |
| `kernel::arch::current::idt::isr_page_fault` | kernel | 78 | 78 | | |
| `<ipc::IpcMessage>::from_delivery` | ktest | 74 | | 77 | |
| `kernel::arch::current::paging::rv_walk_or_alloc_pooled` | kernel | | | 12 | 75 |
| `kernel::ipc::fault::dispatch` | kernel | 33 | 29 | 75 | 57 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 38 | 34 | 74 | 71 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 74 | 14 | 68 | 16 |
| `kernel::syscall::dispatch` | kernel | 30 | 44 | 28 | 73 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 56 | 34 | 72 | 33 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 29 | 27 | 71 | 18 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 38 | 34 | 68 | 28 |
| `kernel::syscall::ipc::sys_ipc_reply_recv` | kernel | 54 | 39 | 68 | 31 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 64 | 45 | 61 | 42 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 60 | 56 | 45 | 43 |
| `kernel::ipc::fault::deliver_once` | kernel | 57 | 46 | 60 | 40 |
| `kernel::sched::wake_linking::<0>` | kernel | 38 | 18 | 60 | 28 |
| `<kernel::mm::address_space::AddressSpace>::map_page_pooled` | kernel | 42 | 21 | 58 | 49 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 58 | 44 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `ipc::ipc_reply_recv` | ktest | 16 | 24 | 16 | 57 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 35 | 39 | 56 | 53 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 54 | 56 | | |
| `memcpy` | kernel | 56 | 56 | 6 | 6 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 40 | 33 | 53 | 43 |
| `kernel::syscall::mem::pin_map_span` | kernel | 38 | 35 | 53 | 40 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 44 | 48 | 52 | 32 |
| `boot_protocol::x86_paging::table_index` | kernel | 52 | 27 | | |
| `kernel::syscall::mem::map_range` | kernel | 42 | 37 | 52 | 41 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 51 | 48 | 33 | 31 |
| `kernel::syscall::ipc::reply_to_fault` | kernel | 45 | 34 | 51 | 39 |
| `ktest::bench::fault::serve_faults` | ktest | 50 | 42 | 30 | 35 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 48 | 24 | 42 | 29 |
| `<kernel::syscall::Snapshot>::read` | kernel | 44 | 44 | 44 | 48 |
| `kernel::sched::mark_dispatched` | kernel | 44 | 16 | 48 | 18 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 45 | | 30 | |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 40 | 40 | 40 | 36 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 40 | 31 |
| `kernel::arch::current::paging::map_user_page_pooled` | kernel | 20 | 6 | 40 | 8 |
| `<ipc::IpcMessage>::stage_send` | ktest | 37 | | 35 | |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 36 | 18 | 33 | 17 |
| `kernel::arch::current::paging::table_at` | kernel | 16 | | 36 | |
| `kernel::sched::lock_for_wake` | kernel | 28 | 12 | 36 | 22 |
| `kernel::syscall::dispatch_in_range` | kernel | 26 | 36 | 26 | 33 |
| 344 functions below 36 each |  | 2679 | 1854 | 2818 | 2102 |

#### `ktest.thread_lifecycle cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `memset` | kernel | 7139 | 7097 | 21365 | 21365 |
| `kernel::arch::current::cpu::fill_words` | kernel | 2051 | 2051 | 2584 | 2566 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 1883 | 1176 | 2378 | 1948 |
| `<kernel::cap::cspace::CSpace>::grow` | kernel | 2257 | 1813 | 2281 | 1828 |
| `kernel::stack_depth::lowest_written::<kernel::stack_depth::used_bytes::{closure#0}>` | kernel | 1764 | 964 | 1394 | 1519 |
| `kernel::stack_depth::used_bytes::{closure#0}` | kernel | 1556 | | 1714 | 316 |
| `<kernel::cap::registry::CSpaceRegistry>::entry` | kernel | 1386 | 420 | 1232 | 459 |
| `kernel::cap::derivation::resolve_slot` | kernel | 289 | 665 | 1143 | 203 |
| `<kernel::cap::registry::CSpaceRegistry>::slot` | kernel | 924 | 499 | 847 | 482 |
| `<kernel::cap::registry::CSpaceRegistry>::lookup` | kernel | 817 | 594 | 908 | 529 |
| `<kernel::cap::slot::SlotLink>::set` | kernel | 828 | 882 | 877 | 883 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 829 | 829 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 792 | 301 | 594 | 594 |
| `kernel::cap::drain::drain_batch` | kernel | 660 | 654 | 547 | 538 |
| `kernel::cap::cspace::fill_sentinel::<kernel::cap::cspace::CSpacePage, 128>` | kernel | 448 | 177 | 641 | 385 |
| `kernel::cap::drain::examine` | kernel | 565 | 392 | 397 | 393 |
| `kernel::syscall::pin_checked` | kernel | 520 | 364 | 546 | 481 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 530 | 530 | | |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 396 | 395 | 495 | 495 |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 492 | 351 | 421 | 218 |
| `<kernel::cap::slot_header::SlotHeader>::load` | kernel | 232 | 159 | 470 | 392 |
| `kernel::cap::arena::sort_list::<kernel::cap::object::ArenaPage, kernel::cap::object::free_donation_group::{closure#1}, kernel::cap::object::free_donation_group::{closure#2}, kernel::cap::object::free_donation_group::{closure#3}, kernel::cap::object::free_donation_group::{closure#0}>` | kernel | 417 | 392 | 298 | 325 |
| `kernel::arch::current::speculation::index_mask` | kernel | 350 | 350 | 350 | 350 |
| `kernel::syscall::dispatch` | kernel | 142 | 205 | 131 | 336 |
| `kernel::cap::cspace::fill_sentinel::<kernel::cap::cspace::DirPage<kernel::cap::cspace::CSpacePage>, 64>` | kernel | 224 | 88 | 320 | 194 |
| `kernel::cap::cspace::fill_sentinel::<kernel::cap::cspace::DirPage<kernel::cap::cspace::DirPage<kernel::cap::cspace::CSpacePage>>, 63>` | kernel | 256 | 90 | 315 | 191 |
| `kernel::stack_depth::lowest_written::<kernel::stack_depth::used_bytes::{closure#0}>::{closure#0}` | kernel | 243 | 308 | | |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 198 | 297 |
| `<kernel::cap::cspace::CSpace>::for_each_object_by_leaf::<kernel::cap::object::dealloc_object_one::{closure#5}, kernel::cap::object::dealloc_object_one::{closure#4}>` | kernel | 268 | 261 | 296 | 233 |
| 567 functions below 282 each |  | 11910 | 8283 | 12867 | 8844 |

#### `ktest.context_switch_pair cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::sched::schedule_dispatch::<false>` | kernel | 292 | 172 | 292 | 204 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 194 | 194 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 124 | 124 | | |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 82 | 18 | 76 | 20 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 40 | 30 | 70 | 68 |
| `kernel::syscall::dispatch` | kernel | 24 | 38 | 24 | 64 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 50 | 16 | 52 | 30 |
| `kernel::sched::mark_dispatched` | kernel | 44 | 16 | 48 | 18 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 40 | 31 |
| `kernel::sched::requeue_local` | kernel | 10 | 38 | 4 | 16 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 34 | 34 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 33 | 31 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 32 | 24 | 30 | 24 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 22 | 20 | 32 | 4 |
| `kernel::syscall::dispatch_in_range` | kernel | 22 | 30 | 20 | 28 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 24 | 24 | 18 | 18 |
| `kernel::percpu::per_cpu_ptr` | kernel | 24 | 8 | 18 | |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | 22 | 10 |
| `kernel::arch::current::gdt::load_iopb` | kernel | 22 | 7 | | |
| `<kernel::sched::Outgoing>::owned_by_another_cpu` | kernel | 20 | 20 | 12 | 6 |
| `<kernel::sched::run_queue::PerCpuScheduler>::idle` | kernel | 16 | 14 | 18 | 14 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 18 | | 12 | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 18 | 18 | 12 | 14 |
| `kernel::arch::current::fpu::switch_out_save` | kernel | 14 | 14 | 18 | 18 |
| `kernel::sched::idle_wake_for` | kernel | 16 | | 18 | |
| `kernel::arch::current::fpu::restore_v_from` | kernel | | | 17 | 17 |
| `<kernel::sched::run_queue::PerCpuScheduler>::requeue_at_tail` | kernel | 12 | 6 | 16 | 8 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 10 | 14 | 14 | 16 |
| `kernel::sched::run_queue::queue_of` | kernel | 16 | 12 | 10 | 10 |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::current` | kernel | 2 | 2 | 14 | 2 |
| `<kernel::sched::run_queue::PerCpuScheduler>::set_current_level` | kernel | 10 | 14 | 8 | 8 |
| `kernel::ipc::upcall::return_work_of` | kernel | 14 | 8 | 10 | 6 |
| `<kernel::sched::run_queue::PerCpuScheduler>::finish_dequeue` | kernel | 10 | 4 | 12 | 4 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_at` | kernel | 8 | | 12 | |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 12 | 12 | 6 | 6 |
| `kernel::arch::current::gdt::current_tss` | kernel | 12 | 2 | | |
| `kernel::sched::run_queue::queues_above_rank` | kernel | 8 | 12 | 12 | 12 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 12 | 8 | 10 | 6 |
| `<kernel::sched::Outgoing>::requeue` | kernel | 10 | 10 | 10 | 8 |
| `<kernel::sync::Spinlock>::release_lock_only` | kernel | 4 | 4 | 10 | 10 |
| `__x86_indirect_thunk_r11` | kernel | 10 | 10 | | |
| `kernel::percpu::set_current_thread` | kernel | 10 | 2 | 8 | 2 |
| `kernel::sched::run_limit::reset_current` | kernel | 10 | 2 | 8 | 2 |
| `kernel::sched::watchdog_mark_non_idle` | kernel | 6 | 4 | 6 | 10 |
| `kernel::syscall::leave_syscall` | kernel | 10 | 6 | 10 | 4 |
| `kernel::arch::current::fpu::make_live` | kernel | | | 9 | 4 |
| `<kernel::arch::current::trap_frame::TrapFrame>::step_past_syscall` | kernel | | | 8 | 8 |
| `<kernel::sched::fpu_switch::Owner>::of::<kernel::sched::thread::ThreadControlBlock>` | kernel | 8 | 8 | 2 | 2 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 6 | 6 | 6 | 8 |
| `kernel::arch::current::fpu::units_off` | kernel | | | 8 | 8 |
| `kernel::arch::current::gdt::set_rsp0` | kernel | 8 | 4 | | |
| `kernel::mm::stack_guard::live::flush_before_run` | kernel | 8 | 4 | 2 | 2 |
| `kernel::percpu::current_scheduler` | kernel | 8 | | 6 | |
| `kernel::percpu::fpu_owner_for` | kernel | 8 | | 4 | |
| `kernel::percpu::guard_epoch_flushed` | kernel | 8 | | 8 | 2 |
| `kernel::sched::run_queue::queue_index` | kernel | | 4 | | 8 |
| `kernel::sched::this_cpu_diag` | kernel | 8 | | 6 | |
| `syscall::arch::current::syscall2` | ktest | 8 | 8 | 4 | 4 |
| 46 functions below 8 each |  | 125 | 99 | 118 | 89 |

#### `ktest.context_switch_pair iopb=none cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::sched::schedule_dispatch::<false>` | kernel | 292 | 172 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 124 | 124 | | |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | | |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 82 | 18 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 50 | 16 | | |
| `kernel::sched::mark_dispatched` | kernel | 44 | 16 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 40 | 30 | | |
| `kernel::sched::requeue_local` | kernel | 10 | 38 | | |
| `kernel::syscall::dispatch` | kernel | 24 | 38 | | |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 32 | 24 | | |
| `kernel::syscall::dispatch_in_range` | kernel | 22 | 30 | | |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 24 | 24 | | |
| `kernel::percpu::per_cpu_ptr` | kernel | 24 | 8 | | |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | | |
| `kernel::arch::current::cpu::current_cpu` | kernel | 22 | 20 | | |
| `<kernel::sched::Outgoing>::owned_by_another_cpu` | kernel | 20 | 20 | | |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 18 | | | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 18 | 18 | | |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | | |
| `kernel::arch::current::gdt::load_iopb` | kernel | 18 | 6 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::idle` | kernel | 16 | 14 | | |
| `kernel::sched::idle_wake_for` | kernel | 16 | | | |
| `kernel::sched::run_queue::queue_of` | kernel | 16 | 12 | | |
| `kernel::sched::schedule` | kernel | 16 | 16 | | |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::set_current_level` | kernel | 10 | 14 | | |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 10 | 14 | | |
| `kernel::arch::current::fpu::switch_out_save` | kernel | 14 | 14 | | |
| `kernel::ipc::upcall::return_work_of` | kernel | 14 | 8 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::requeue_at_tail` | kernel | 12 | 6 | | |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 12 | 12 | | |
| `kernel::arch::current::gdt::current_tss` | kernel | 12 | 2 | | |
| `kernel::sched::run_queue::queues_above_rank` | kernel | 8 | 12 | | |
| `kernel::syscall::stamp_syscall_entry` | kernel | 12 | 8 | | |
| `<kernel::sched::Outgoing>::requeue` | kernel | 10 | 10 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::finish_dequeue` | kernel | 10 | 4 | | |
| `__x86_indirect_thunk_r11` | kernel | 10 | 10 | | |
| `kernel::percpu::set_current_thread` | kernel | 10 | 2 | | |
| `kernel::sched::run_limit::reset_current` | kernel | 10 | 2 | | |
| `kernel::syscall::leave_syscall` | kernel | 10 | 6 | | |
| `<kernel::sched::fpu_switch::Owner>::of::<kernel::sched::thread::ThreadControlBlock>` | kernel | 8 | 8 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_at` | kernel | 8 | | | |
| `kernel::arch::current::gdt::set_rsp0` | kernel | 8 | 4 | | |
| `kernel::mm::stack_guard::live::flush_before_run` | kernel | 8 | 4 | | |
| `kernel::percpu::current_scheduler` | kernel | 8 | | | |
| `kernel::percpu::fpu_owner_for` | kernel | 8 | | | |
| `kernel::percpu::guard_epoch_flushed` | kernel | 8 | | | |
| `kernel::sched::this_cpu_diag` | kernel | 8 | | | |
| `syscall::arch::current::syscall2` | ktest | 8 | 8 | | |
| `bench::arch::current::cycles` | ktest | 7 | 6 | | |
| 42 functions below 7 each |  | 136 | 110 | | |

#### `ktest.context_switch_pair iopb=bound cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::sched::schedule_dispatch::<false>` | kernel | 292 | 172 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 124 | 124 | | |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | | |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 82 | 18 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 50 | 16 | | |
| `kernel::sched::mark_dispatched` | kernel | 44 | 16 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 40 | 30 | | |
| `kernel::sched::requeue_local` | kernel | 10 | 38 | | |
| `kernel::syscall::dispatch` | kernel | 24 | 38 | | |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 32 | 24 | | |
| `kernel::syscall::dispatch_in_range` | kernel | 22 | 30 | | |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 24 | 24 | | |
| `kernel::percpu::per_cpu_ptr` | kernel | 24 | 8 | | |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | | |
| `kernel::arch::current::cpu::current_cpu` | kernel | 22 | 20 | | |
| `kernel::arch::current::gdt::load_iopb` | kernel | 22 | 7 | | |
| `<kernel::sched::Outgoing>::owned_by_another_cpu` | kernel | 20 | 20 | | |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 18 | | | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 18 | 18 | | |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::idle` | kernel | 16 | 14 | | |
| `kernel::sched::idle_wake_for` | kernel | 16 | | | |
| `kernel::sched::run_queue::queue_of` | kernel | 16 | 12 | | |
| `kernel::sched::schedule` | kernel | 16 | 16 | | |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::set_current_level` | kernel | 10 | 14 | | |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 10 | 14 | | |
| `kernel::arch::current::fpu::switch_out_save` | kernel | 14 | 14 | | |
| `kernel::ipc::upcall::return_work_of` | kernel | 14 | 8 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::requeue_at_tail` | kernel | 12 | 6 | | |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 12 | 12 | | |
| `kernel::arch::current::gdt::current_tss` | kernel | 12 | 2 | | |
| `kernel::sched::run_queue::queues_above_rank` | kernel | 8 | 12 | | |
| `kernel::syscall::stamp_syscall_entry` | kernel | 12 | 8 | | |
| `<kernel::sched::Outgoing>::requeue` | kernel | 10 | 10 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::finish_dequeue` | kernel | 10 | 4 | | |
| `__x86_indirect_thunk_r11` | kernel | 10 | 10 | | |
| `kernel::percpu::set_current_thread` | kernel | 10 | 2 | | |
| `kernel::sched::run_limit::reset_current` | kernel | 10 | 2 | | |
| `kernel::syscall::leave_syscall` | kernel | 10 | 6 | | |
| `<kernel::sched::fpu_switch::Owner>::of::<kernel::sched::thread::ThreadControlBlock>` | kernel | 8 | 8 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_at` | kernel | 8 | | | |
| `kernel::arch::current::gdt::set_rsp0` | kernel | 8 | 4 | | |
| `kernel::mm::stack_guard::live::flush_before_run` | kernel | 8 | 4 | | |
| `kernel::percpu::current_scheduler` | kernel | 8 | | | |
| `kernel::percpu::fpu_owner_for` | kernel | 8 | | | |
| `kernel::percpu::guard_epoch_flushed` | kernel | 8 | | | |
| `kernel::sched::this_cpu_diag` | kernel | 8 | | | |
| `syscall::arch::current::syscall2` | ktest | 8 | 8 | | |
| `bench::arch::current::cycles` | ktest | 7 | 6 | | |
| 43 functions below 7 each |  | 136 | 113 | | |

#### `ktest.thread_read_mem_page cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | kernel | | | 5166 | 5162 |
| `memcpy` | kernel | 1056 | 1056 | 4 | 4 |
| `kernel::arch::current::paging::read_entry` | kernel | 160 | 25 | | |
| `kernel::arch::current::paging::translate_user_page` | kernel | 60 | 11 | 108 | 36 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 108 | 107 | | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `<kernel::mm::address_space::AddressSpace>::copy_caller_memory` | kernel | 70 | 38 | 77 | 63 |
| `<kernel::mm::address_space::AddressSpace>::copy_user_bytes` | kernel | 63 | 35 | 72 | 59 |
| `kernel::arch::current::paging::entry` | kernel | | | 72 | 72 |
| `kernel::mm::address_space::page_spans::{closure#0}` | kernel | 59 | 72 | 62 | 57 |
| `boot_protocol::x86_paging::table_index` | kernel | 68 | 36 | | |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 64 | 64 |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | | | 64 | 28 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 62 | 62 | | |
| `kernel::arch::current::paging::names_table` | kernel | 24 | 60 | | |
| `kernel::syscall::thread::sys_thread_read_mem` | kernel | 35 | 33 | 53 | 46 |
| `kernel::arch::current::paging::table_at` | kernel | | | 48 | |
| `kernel::syscall::pin_checked` | kernel | 40 | 28 | 42 | 37 |
| `kernel::syscall::dispatch` | kernel | 18 | 25 | 16 | 41 |
| `boot_protocol::x86_paging::level_shift` | kernel | 36 | 21 | | |
| 111 functions below 33 each |  | 657 | 445 | 723 | 576 |

#### `ktest.event_post_recv cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 194 | 194 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 124 | 124 | | |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `kernel::syscall::dispatch` | kernel | 24 | 38 | 24 | 64 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::ipc::event_queue::event_queue_post` | kernel | 43 | 25 | 50 | 41 |
| `kernel::syscall::ipc::sys_event_recv` | kernel | 40 | 21 | 42 | 14 |
| `kernel::syscall::ipc::sys_event_post` | kernel | 37 | 15 | 37 | 13 |
| `kernel::syscall::dispatch_in_range` | kernel | 20 | 33 | 26 | 31 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 22 | 24 | 26 | 16 |
| `<kernel::syscall::Snapshot>::read` | kernel | 22 | 22 | 22 | 24 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 20 | 20 | 20 | 18 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::ipc::event_queue::pop_entry_locked` | kernel | 17 | 13 | 18 | 13 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 16 | 6 | 12 | 12 |
| `kernel::arch::current::speculation::index_mask` | kernel | 16 | 16 | 16 | 16 |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 14 | 14 | 12 | 12 |
| `kernel::cap::object::release_ref` | kernel | 14 | | 14 | |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 13 | 9 | 12 | 11 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 6 | 13 | 4 | 3 |
| `<kernel::cap::slot_header::HeaderWord>::live` | kernel | 12 | 12 | 12 | 12 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 12 | 8 | 10 | 6 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::EventQueueCap>` | kernel | 6 | 6 | 11 | 10 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 6 | 3 | 10 | |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 10 | 2 | 8 | 4 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 4 | 6 | 10 | 10 |
| `<kernel::cap::slot_header::HeaderWord>::closing` | kernel | 10 | 2 | 4 | 4 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 8 | 4 | 10 | 10 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 8 | 8 | 10 | 10 |
| `kernel::ipc::event_queue::ring_step` | kernel | 10 | 9 | 5 | 6 |
| `kernel::syscall::leave_syscall` | kernel | 10 | 6 | 10 | 4 |
| `<kernel::arch::current::trap_frame::TrapFrame>::step_past_syscall` | kernel | | | 8 | 8 |
| `<kernel::cap::slot_header::SlotHeader>::exit` | kernel | 8 | 2 | 8 | 4 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 8 | 7 | 6 | 6 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 5 | 5 | 8 | 8 |
| `kernel::sched::this_cpu_diag` | kernel | 8 | | 6 | |
| `bench::arch::current::cycles` | ktest | 7 | 6 | 1 | 1 |
| `ktest::bench::event::bench_event_post_recv` | ktest | | 7 | | 4 |
| `<kernel::cap::slot::CapabilitySlot>::object` | kernel | 2 | 2 | 6 | 2 |
| `<kernel::cap::slot_header::HeaderWord>::enterable` | kernel | 6 | | 6 | |
| `<kernel::cap::slot_header::HeaderWord>::generation` | kernel | 6 | 6 | 4 | 4 |
| `<kernel::cap::slot_header::HeaderWord>::rights` | kernel | 6 | 6 | 2 | 2 |
| `<kernel::cap::slot_header::SlotHeader>::load` | kernel | 2 | 2 | 4 | 6 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | 6 | | 4 | |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 2 | 2 | 6 | 6 |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | 4 | | 6 | |
| `<kernel::syscall::Snapshot>::pin` | kernel | 6 | 4 | 6 | 2 |
| `kernel::arch::current::interrupts::are_enabled` | kernel | 6 | | 4 | |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 4 | 6 |
| `kernel::ipc::event_queue::event_queue_recv` | kernel | 6 | | 6 | |
| `<bench::counters::Counters>::read` | ktest | 6 | | 6 | |
| `syscall::arch::current::syscall3` | ktest | 5 | 5 | 5 | 6 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 5 | 5 | 5 | 5 |
| `kernel::sched::run_limit::reset_current` | kernel | 5 | 1 | 4 | 1 |
| `syscall::arch::current::syscall2_ret3` | ktest | 4 | 5 | 4 | 4 |
| `<kernel::arch::current::trap_frame::TrapFrame>::set_ipc_return_with_badge` | kernel | 3 | 3 | 3 | 4 |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 4 | 4 | 2 | 2 |
| `<kernel::syscall::UserFrame>::arg` | kernel | 4 | | 4 | |
| `<kernel::syscall::UserFrame>::new` | kernel | 4 | | 2 | |
| `<kernel::syscall::UserFrame>::syscall_nr` | kernel | 4 | | 4 | |
| `kernel::arch::current::cpu::debug_assert_kernel_entry_flags` | kernel | 4 | | 4 | |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>::{closure#0}` | kernel | 2 | 4 | 2 | |
| `kernel::syscall::finish_syscall` | kernel | 4 | 4 | 4 | 4 |
| 16 functions below 4 each |  | 25 | 25 | 26 | 21 |

#### `ktest.wait_set_cycle cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 485 | 485 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 289 | 180 | 365 | 238 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 310 | 310 | | |
| `memset` | kernel | 112 | 112 | 255 | 255 |
| `kernel::syscall::pin_checked` | kernel | 240 | 168 | 252 | 222 |
| `kernel::ipc::wait_set::wait_set_drop::<kernel::cap::object::dealloc_object_one::{closure#8}>` | kernel | 177 | 179 | 233 | 207 |
| `<kernel::ipc::wait_set::WaitSetState>::new` | kernel | 206 | 72 | 153 | 87 |
| `kernel::syscall::dispatch` | kernel | 84 | 119 | 76 | 196 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 120 | 45 | 90 | 90 |
| `kernel::syscall::dispatch_cold` | kernel | 116 | 98 | 116 | 110 |
| `kernel::syscall::ipc::sys_wait_set_add` | kernel | 101 | 76 | 115 | 66 |
| `kernel::syscall::ipc::sys_wait_set_remove` | kernel | 88 | 66 | 94 | 54 |
| `kernel::syscall::cap::sys_cap_delete` | kernel | 66 | 39 | 88 | 65 |
| `kernel::arch::current::speculation::index_mask` | kernel | 82 | 84 | 84 | 84 |
| `kernel::syscall::dispatch_in_range` | kernel | 61 | 79 | 65 | 67 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 66 | 72 | 78 | 48 |
| `kernel::syscall::cap::sys_cap_create_wait_set` | kernel | 77 | 49 | 76 | 67 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 60 | 60 | 75 | 75 |
| `<kernel::syscall::Snapshot>::read` | kernel | 66 | 66 | 66 | 72 |
| `kernel::cap::object::dealloc_object_one` | kernel | 62 | 33 | 71 | 39 |
| `kernel::cap::retype::retype_allocate` | kernel | 58 | 34 | 71 | 37 |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 64 | 52 | 57 | 44 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 60 | 60 | 60 | 54 |
| `syscall_abi::wait_set_retype_bytes` | kernel | 52 | 15 | 56 | 22 |
| `<kernel::cap::registry::CSpaceRegistry>::slot` | kernel | 36 | 30 | 33 | 55 |
| `<kernel::cap::registry::CSpaceRegistry>::entry` | kernel | 54 | 19 | 48 | 24 |
| `<kernel::cap::slot::SlotLink>::set` | kernel | 53 | 51 | 53 | 51 |
| `<kernel::cap::slot_header::SlotHeader>::load` | kernel | 24 | 18 | 51 | 43 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 30 | 23 | 50 | 28 |
| `kernel::cap::retype::retype_free` | kernel | 41 | 24 | 50 | 35 |
| `<kernel::cap::registry::CSpaceRegistry>::lookup` | kernel | 36 | 18 | 48 | 16 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 33 | 48 | 30 | 29 |
| `kernel::syscall::ipc::wait_set_source` | kernel | 48 | 30 | 44 | 23 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 45 | | | |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 30 | 45 |
| `kernel::syscall::ipc::sys_wait_set_wait` | kernel | 42 | 15 | 44 | 13 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 43 | 8 | 33 | 15 |
| `<kernel::ipc::wait_set::WaitSetMember>::is_occupied` | kernel | 41 | 42 | 23 | 23 |
| `kernel::cap::object::release_ref` | kernel | 42 | | 42 | |
| `kernel::cap::derivation::unlink_node` | kernel | 23 | 17 | 37 | 40 |
| `kernel::ipc::wait_set::waitset_add` | kernel | 30 | 13 | 40 | 29 |
| `kernel::ipc::wait_set::waitset_remove` | kernel | 40 | 18 | 33 | 13 |
| `seraph_enter_from_user` | kernel | 40 | 40 | | |
| `kernel::cap::derivation::reparent_children` | kernel | 26 | 19 | 39 | 31 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 27 | 38 | 18 | 16 |
| `<kernel::cap::cspace::CSpace>::pop_free_slot` | kernel | 19 | 23 | 29 | 37 |
| `<kernel::ipc::wait_set::WaitSetState>::install::<kernel::ipc::wait_set::waitset_add::{closure#0}>` | kernel | 37 | 23 | 31 | 27 |
| `<kernel::ipc::wait_set::WaitSetState>::pop_ready::<&kernel::ipc::wait_set::next_ready_member::{closure#0}>` | kernel | 36 | 21 | 37 | 23 |
| `<kernel::cap::cspace::CSpace>::insert_cap` | kernel | 32 | 3 | 13 | 36 |
| `<kernel::cap::slot_header::HeaderWord>::live` | kernel | 36 | 36 | 36 | 36 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 36 | 34 | 27 | 27 |
| `<kernel::cap::cspace::CSpace>::free_slot` | kernel | 33 | 27 | 28 | 34 |
| `<kernel::cap::cspace::CSpace>::insert_cap_slot_and_handle` | kernel | 9 | | 34 | 10 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 24 | 23 | 32 | 34 |
| `kernel::arch::current::interrupts::are_enabled` | kernel | 33 | 15 | 22 | 10 |
| `kernel::ipc::wait_set::waitset_wait` | kernel | 29 | 4 | 32 | 4 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 13 | 19 | 31 | 31 |
| `<kernel::cap::slot_header::HeaderWord>::closing` | kernel | 31 | 6 | 13 | 12 |
| `kernel::cap::object::dealloc_object::{closure#0}` | kernel | 1 | 17 | 3 | 31 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 24 | 12 | 30 | 30 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>::{closure#0}` | kernel | 15 | 30 | 15 | |
| `kernel::ipc::interrupt_all_waiters` | kernel | 17 | 16 | 29 | 30 |
| `kernel::sched::check_lock_hold_preemptible` | kernel | 20 | 10 | 30 | 10 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 30 | 20 | 25 | 15 |
| `<kernel::cap::object::MemoryObject>::read_lock` | kernel | 18 | 21 | 24 | 28 |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | 24 | 8 | 28 | |
| `<kernel::cap::slot_header::HeaderWord>::generation` | kernel | 26 | 23 | 27 | 26 |
| `<kernel::ipc::wait_set::WaitSetState>::push_ready` | kernel | 27 | 16 | 26 | 27 |
| `<kernel::ipc::wait_set::WaitSetState>::vacate_member` | kernel | 27 | 18 | 18 | 18 |
| `kernel::cap::retype::round_to_class` | kernel | 17 | 26 | 14 | 23 |
| 150 functions below 26 each |  | 910 | 601 | 938 | 598 |

#### `ktest.tlb_shootdown_unmap cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `kernel::syscall::mem::sys_mem_unmap` | kernel | 61 | 50 | 68 | 82 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 62 | 62 | | |
| `kernel::syscall::pin_checked` | kernel | 40 | 28 | 42 | 37 |
| `kernel::syscall::dispatch` | kernel | 18 | 25 | 16 | 41 |
| `kernel::arch::current::paging::read_entry` | kernel | 40 | 7 | | |
| `kernel::mm::tlb_shootdown::shootdown_range` | kernel | 23 | 26 | 32 | 40 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 32 | 32 |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | 11 | 2 | 32 | 14 |
| `<kernel::mm::address_space::AddressSpace>::unmap_page` | kernel | 26 | 3 | 30 | 16 |
| `kernel::arch::current::paging::entry` | kernel | 2 | 2 | 30 | 30 |
| `kernel::syscall::dispatch_cold` | kernel | 30 | 25 | 29 | 27 |
| `boot_protocol::x86_paging::table_index` | kernel | 28 | 15 | | |
| `kernel::arch::current::paging::names_table` | kernel | 18 | 28 | | |
| `kernel::arch::current::paging::translate_user_page` | kernel | 15 | 2 | 27 | 9 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 27 | 26 | | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 21 | 12 | 25 | 13 |
| `kernel::arch::current::paging::table_at` | kernel | 16 | | 24 | |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 10 | 4 | 18 | 11 |
| `boot_protocol::x86_paging::level_shift` | kernel | 16 | 17 | | |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 16 | 8 | 14 | 11 |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 8 | 10 | 15 | 13 |
| `<kernel::cpu_mask::MaskSource>::word_except` | kernel | 15 | 14 | 15 | 14 |
| `kernel::arch::current::paging::unmap_user_page` | kernel | 5 | 3 | 15 | 12 |
| `kernel::mm::user_page_range` | kernel | 8 | 9 | 15 | 5 |
| `kernel::syscall::dispatch_in_range` | kernel | 13 | 15 | 13 | 13 |
| `kernel::arch::current::paging::is_user_large_leaf` | kernel | 1 | 1 | 14 | 14 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 11 | 12 | 13 | 8 |
| `<boot_protocol::riscv_paging::PagingMode>::levels` | kernel | | | 2 | 12 |
| `<kernel::cpu_mask::AtomicCpuMask>::fill_would_be_nonempty` | kernel | 12 | 9 | 9 | 6 |
| `<kernel::cpu_mask::AtomicCpuMask>::words` | kernel | 12 | 2 | 8 | 3 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 12 | 6 | 11 | 6 |
| `<kernel::syscall::Snapshot>::read` | kernel | 11 | 11 | 11 | 12 |
| `boot_protocol::riscv_paging::vpn_index` | kernel | | | 12 | 8 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 3 | 10 | 4 | 1 |
| `<kernel::cpu_mask::MaskSource>::word_except::{closure#0}` | kernel | 6 | 6 | 10 | 10 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 3 | 3 | 10 | 5 |
| `<kernel::mm::address_space::AddressSpace>::shootdown_remote` | kernel | 6 | 5 | 10 | 10 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 10 | 10 | 10 | 9 |
| `kernel::arch::current::speculation::index_mask` | kernel | 10 | 10 | 10 | 10 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 9 | | | |
| `kernel::arch::current::paging::user_leaf_table` | kernel | 9 | 8 | 9 | 4 |
| `<boot_protocol::x86_paging::PagingDepth>::from_levels` | kernel | 8 | | | |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 8 | 5 | 1 | 1 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 8 | 3 | 6 | 6 |
| `kernel::arch::current::paging::direct_map_base` | kernel | 6 | 6 | 8 | 6 |
| `kernel::arch::current::paging::root_level` | kernel | 8 | 2 | 1 | |
| `kernel::mm::tlb_shootdown::requests` | kernel | 7 | 5 | 8 | 6 |
| `kernel::percpu::preempt_enable` | kernel | 8 | 1 | 7 | 3 |
| `seraph_enter_from_user` | kernel | 8 | 8 | | |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 7 | 7 | 6 | 6 |
| `kernel::cap::object::release_ref` | kernel | 7 | 2 | 7 | 2 |
| `kernel::percpu::preempt_disable` | kernel | 7 | 1 | 7 | 3 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::AddressSpaceCap>` | kernel | 4 | 4 | 7 | 6 |
| `bench::arch::current::cycles` | ktest | 7 | 6 | 1 | 1 |
| `syscall::arch::current::syscall4` | ktest | 7 | 7 | 3 | 6 |
| `<boot_protocol::riscv_paging::PagingMode>::from_satp_mode` | kernel | | | 6 | |
| `<kernel::cap::slot_header::HeaderWord>::live` | kernel | 6 | 6 | 6 | 6 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 5 | 4 | 6 | 5 |
| `kernel::arch::current::paging::entry_mut` | kernel | 6 | 6 | 5 | 5 |
| `kernel::arch::current::paging::paging_depth` | kernel | 6 | 2 | | |
| `kernel::arch::current::paging::paging_mode` | kernel | | | 6 | 4 |
| `kernel::arch::nospec::mask_span_u64` | kernel | 4 | 4 | 6 | 3 |
| `kernel::mm::check_user_base` | kernel | 5 | 5 | 6 | 6 |
| `kernel::mm::paging::phys_to_virt` | kernel | 6 | 5 | 6 | 6 |
| `kernel::mm::tlb_shootdown::shootdown` | kernel | 3 | 3 | 6 | 6 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 6 | 4 | 5 | 3 |
| `<bench::counters::Counters>::read` | ktest | 6 | | 6 | |
| `<kernel::cap::object::BatchWindows>::step` | kernel | 5 | 5 | 5 | 4 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 3 | 4 | 5 | 5 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 5 | 1 | 4 | 2 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 2 | 3 | 5 | 5 |
| `<kernel::cap::slot_header::HeaderWord>::closing` | kernel | 5 | 1 | 2 | 2 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 4 | 2 | 5 | 5 |
| `<kernel::cpu_mask::AtomicCpuMask>::fill_would_be_nonempty::{closure#0}` | kernel | 5 | 5 | 5 | 5 |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | 5 | | 5 | |
| `kernel::arch::current::cpu::current_cpu` | kernel | 1 | 1 | 5 | 2 |
| `kernel::arch::current::paging::user_va_top` | kernel | 3 | 3 | 4 | 5 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 4 | 4 | 5 | 5 |
| `kernel::mm::frame_map::lowered` | kernel | 5 | 5 | 3 | 2 |
| `kernel::syscall::leave_syscall` | kernel | 5 | 3 | 5 | 2 |
| `<kernel::arch::current::trap_frame::TrapFrame>::step_past_syscall` | kernel | | | 4 | 4 |
| `<kernel::cap::slot_header::SlotHeader>::exit` | kernel | 4 | 1 | 4 | 2 |
| `kernel::arch::current::paging::levels_above::{closure#0}` | kernel | 2 | 4 | | 4 |
| `kernel::sched::this_cpu_diag` | kernel | 4 | | 3 | |
| 35 functions below 4 each |  | 48 | 36 | 56 | 38 |

#### `ktest.tlb_reach pages=16 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `ktest::bench::tlb::reach_case::<6979321856>` | ktest | 768 | 768 | 1024 | 1027 |
| `ktest::bench::tlb::reach_page::<6979321856>` | ktest | 769 | 769 | 512 | 512 |
| `ktest::bench::tlb::reach_load::<6979321856>` | ktest | 512 | 512 | 768 | 768 |
| 2 functions below 11 each |  | 14 | 7 | 8 | 2 |

#### `ktest.tlb_reach pages=64 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `ktest::bench::tlb::reach_case::<6979321856>` | ktest | 768 | 768 | 1024 | 1027 |
| `ktest::bench::tlb::reach_page::<6979321856>` | ktest | 769 | 769 | 512 | 512 |
| `ktest::bench::tlb::reach_load::<6979321856>` | ktest | 512 | 512 | 768 | 768 |
| 2 functions below 11 each |  | 14 | 7 | 8 | 2 |

#### `ktest.tlb_reach pages=256 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `ktest::bench::tlb::reach_case::<6979321856>` | ktest | 768 | 768 | 1024 | 1027 |
| `ktest::bench::tlb::reach_page::<6979321856>` | ktest | 769 | 769 | 512 | 512 |
| `ktest::bench::tlb::reach_load::<6979321856>` | ktest | 512 | 512 | 768 | 768 |
| 2 functions below 11 each |  | 14 | 7 | 8 | 2 |

#### `ktest.tlb_reach pages=1024 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `ktest::bench::tlb::reach_case::<6979321856>` | ktest | 768 | 768 | 1024 | 1027 |
| `ktest::bench::tlb::reach_page::<6979321856>` | ktest | 769 | 769 | 512 | 512 |
| `ktest::bench::tlb::reach_load::<6979321856>` | ktest | 512 | 512 | 768 | 768 |
| 2 functions below 11 each |  | 14 | 7 | 8 | 2 |

#### `ktest.tlb_reach pages=4096 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `ktest::bench::tlb::reach_case::<6979321856>` | ktest | 768 | 768 | 1024 | 1027 |
| `ktest::bench::tlb::reach_page::<6979321856>` | ktest | 769 | 769 | 512 | 512 |
| `ktest::bench::tlb::reach_load::<6979321856>` | ktest | 512 | 512 | 768 | 768 |
| 2 functions below 11 each |  | 14 | 7 | 8 | 2 |

#### `ktest.tlb_reach_leaf leaf=2m pages=1024 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `ktest::bench::tlb::reach_case::<7247757312>` | ktest | 768 | 768 | 1024 | 1027 |
| `ktest::bench::tlb::reach_page::<7247757312>` | ktest | 769 | 1025 | 512 | 512 |
| `ktest::bench::tlb::reach_load::<7247757312>` | ktest | 512 | 512 | 768 | 768 |
| 2 functions below 11 each |  | 14 | 7 | 8 | 2 |

#### `ktest.tlb_reach_leaf leaf=2m pages=4096 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `ktest::bench::tlb::reach_case::<7247757312>` | ktest | 768 | 768 | 1024 | 1027 |
| `ktest::bench::tlb::reach_page::<7247757312>` | ktest | 769 | 1025 | 512 | 512 |
| `ktest::bench::tlb::reach_load::<7247757312>` | ktest | 512 | 512 | 768 | 768 |
| 2 functions below 11 each |  | 14 | 7 | 8 | 2 |

#### `ktest.tlb_reach_leaf leaf=4k pages=1024 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `ktest::bench::tlb::reach_case::<7281311744>` | ktest | 768 | 768 | 1024 | 1027 |
| `ktest::bench::tlb::reach_page::<7281311744>` | ktest | 1025 | 1025 | 512 | 512 |
| `ktest::bench::tlb::reach_load::<7281311744>` | ktest | 512 | 512 | 768 | 768 |
| 2 functions below 11 each |  | 14 | 7 | 8 | 2 |

#### `ktest.tlb_reach_leaf leaf=4k pages=4096 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `ktest::bench::tlb::reach_case::<7281311744>` | ktest | 768 | 768 | 1024 | 1027 |
| `ktest::bench::tlb::reach_page::<7281311744>` | ktest | 1025 | 1025 | 512 | 512 |
| `ktest::bench::tlb::reach_load::<7281311744>` | ktest | 512 | 512 | 768 | 768 |
| 2 functions below 11 each |  | 14 | 7 | 8 | 2 |

#### `ktest.large_leaf_promote promote=yes cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::paging::large_leaf_of::<kernel::arch::current::paging::promote_user_window::{closure#1}>` | kernel | 6666 | 7946 | 6691 | 7703 |
| `kernel::arch::current::paging::leaf_phys` | kernel | | | 1539 | 3070 |
| `kernel::arch::current::paging::finish_user_promotion` | kernel | 677 | 213 | 2079 | 1029 |
| `kernel::arch::current::paging::finish_user_promotion::{closure#0}` | kernel | 1025 | 1025 | 1024 | 1024 |
| `kernel::arch::current::paging::promote_user_window::{closure#1}::{closure#0}` | kernel | 514 | 515 | 514 | 1025 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 768 | 384 | 672 | 464 |
| `<kernel::mm::address_space::AddressSpace>::map_page_pooled` | kernel | 672 | 336 | | |
| `kernel::arch::current::paging::read_entry` | kernel | 640 | 112 | | |
| `boot_protocol::x86_paging::table_index` | kernel | 586 | 305 | | |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 576 | 288 | 528 | 240 |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 101 | 149 | 531 | 534 |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 336 | 144 | 507 | 320 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 432 | 480 | | |
| `boot_protocol::x86_paging::level_shift` | kernel | 398 | 352 | | |
| `kernel::arch::current::paging::map_user_page_pooled` | kernel | 320 | 96 | | |
| `kernel::syscall::mem::map_range` | kernel | 282 | 307 | 66 | 54 |
| `kernel::arch::current::paging::table_at` | kernel | 288 | | 36 | |
| `kernel::arch::current::paging::user_walk_or_alloc_pooled` | kernel | 288 | 240 | | |
| `<kernel::arch::current::paging::PageTableEntry>::new_page` | kernel | 272 | 144 | 16 | 3 |
| `kernel::arch::current::paging::descend_alloc::<kernel::arch::current::paging::map_user_page_pooled::{closure#0}>` | kernel | 272 | 96 | | |
| `kernel::arch::current::paging::names_table` | kernel | 116 | 262 | | |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 160 | 64 | 240 | 160 |
| `<kernel::cap::object::BatchWindows>::step` | kernel | 128 | 128 | 176 | 192 |
| `kernel::arch::current::paging::translate_user_page` | kernel | 192 | 32 | | |
| `<kernel::mm::address_space::AddressSpace>::map_group_pooled` | kernel | | | 169 | 149 |
| `kernel::arch::current::paging::new_user_leaf` | kernel | 144 | 160 | | |
| `kernel::mm::frame_map::raised` | kernel | 160 | 144 | 122 | 96 |
| `<kernel::mm::address_space::AddressSpace>::promote_batch` | kernel | 125 | 142 | 141 | 158 |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 137 | 128 | 156 | 134 |
| `kernel::percpu::preempt_enable` | kernel | 152 | 17 | 16 | 6 |
| `kernel::arch::current::paging::user_va_top` | kernel | 147 | 147 | 7 | 12 |
| `kernel::arch::current::paging::root_level` | kernel | 69 | 144 | | |
| `kernel::mm::frame_map::lowered` | kernel | 144 | 144 | 96 | 96 |
| `kernel::syscall::mem::sys_mem_map` | kernel | 138 | 125 | 136 | 130 |
| `<boot_protocol::x86_paging::PagingDepth>::from_levels` | kernel | 136 | | | |
| `<kernel::syscall::mem::FramePins as core::ops::drop::Drop>::drop` | kernel | 135 | 132 | 115 | 101 |
| `kernel::arch::current::paging::install_napot_group` | kernel | | | 127 | 132 |
| `kernel::syscall::pin_checked` | kernel | 120 | 84 | 126 | 111 |
| `memset` | kernel | 53 | 53 | 118 | 118 |
| `<kernel::cap::object::BatchWindows>::step_weighted` | kernel | 92 | 108 | 1 | 1 |
| `kernel::arch::current::paging::direct_map_base` | kernel | 103 | 103 | 14 | 10 |
| `kernel::mm::paging::phys_to_virt` | kernel | 103 | 101 | 10 | 10 |
| `kernel::percpu::preempt_disable` | kernel | 101 | 34 | 12 | 6 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 100 | 52 | 5 | 8 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| 138 functions below 97 each |  | 1700 | 1518 | 1455 | 1124 |

#### `ktest.large_leaf_promote promote=no cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 768 | 384 | 672 | 464 |
| `<kernel::mm::address_space::AddressSpace>::map_page_pooled` | kernel | 672 | 336 | | |
| `kernel::arch::current::paging::read_entry` | kernel | 640 | 112 | | |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 576 | 288 | 528 | 240 |
| `boot_protocol::x86_paging::table_index` | kernel | 573 | 297 | | |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 336 | 144 | 507 | 320 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 432 | 480 | | |
| `boot_protocol::x86_paging::level_shift` | kernel | 391 | 344 | | |
| `kernel::arch::current::paging::map_user_page_pooled` | kernel | 320 | 96 | | |
| `kernel::syscall::mem::map_range` | kernel | 282 | 307 | 66 | 54 |
| `kernel::arch::current::paging::user_walk_or_alloc_pooled` | kernel | 288 | 240 | | |
| `<kernel::arch::current::paging::PageTableEntry>::new_page` | kernel | 272 | 144 | 16 | 3 |
| `kernel::arch::current::paging::descend_alloc::<kernel::arch::current::paging::map_user_page_pooled::{closure#0}>` | kernel | 272 | 96 | | |
| `kernel::arch::current::paging::table_at` | kernel | 272 | | 24 | |
| `kernel::arch::current::paging::names_table` | kernel | 108 | 253 | | |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 160 | 64 | 240 | 160 |
| `<kernel::cap::object::BatchWindows>::step` | kernel | 128 | 128 | 176 | 192 |
| `kernel::arch::current::paging::translate_user_page` | kernel | 192 | 32 | | |
| `<kernel::mm::address_space::AddressSpace>::map_group_pooled` | kernel | | | 169 | 149 |
| `kernel::arch::current::paging::new_user_leaf` | kernel | 144 | 160 | | |
| `kernel::mm::frame_map::raised` | kernel | 160 | 144 | 122 | 96 |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 137 | 128 | 156 | 134 |
| `kernel::percpu::preempt_enable` | kernel | 152 | 17 | 16 | 6 |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 99 | 147 | 15 | 18 |
| `kernel::arch::current::paging::user_va_top` | kernel | 147 | 147 | 7 | 12 |
| `kernel::arch::current::paging::root_level` | kernel | 67 | 144 | | |
| `kernel::mm::frame_map::lowered` | kernel | 144 | 144 | 96 | 96 |
| `kernel::syscall::mem::sys_mem_map` | kernel | 138 | 125 | 136 | 130 |
| `<kernel::syscall::mem::FramePins as core::ops::drop::Drop>::drop` | kernel | 135 | 132 | 115 | 101 |
| `<boot_protocol::x86_paging::PagingDepth>::from_levels` | kernel | 132 | | | |
| `kernel::arch::current::paging::install_napot_group` | kernel | | | 127 | 132 |
| `kernel::syscall::pin_checked` | kernel | 120 | 84 | 126 | 111 |
| `memset` | kernel | 53 | 53 | 118 | 118 |
| `<kernel::cap::object::BatchWindows>::step_weighted` | kernel | 92 | 108 | 1 | 1 |
| `kernel::percpu::preempt_disable` | kernel | 101 | 34 | 12 | 6 |
| `kernel::arch::current::paging::direct_map_base` | kernel | 99 | 99 | 8 | 6 |
| `kernel::mm::paging::phys_to_virt` | kernel | 99 | 98 | 6 | 6 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 98 | 50 | 4 | 7 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `kernel::arch::current::paging::entry_mut` | kernel | 80 | 96 | 11 | 9 |
| `kernel::mm::frame_map::raise` | kernel | | | 91 | |
| `<kernel::mm::address_space::AddressSpace>::promote_batch` | kernel | 46 | 47 | 57 | 79 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 63 | 36 | 75 | 39 |
| `kernel::arch::current::paging::rv_walk_or_alloc_pooled` | kernel | | | 12 | 75 |
| `kernel::arch::current::paging::levels_above::{closure#0}` | kernel | 66 | 52 | 3 | 5 |
| `kernel::arch::current::paging::classify_user_map` | kernel | 64 | 48 | | |
| `kernel::arch::current::paging::memory_type_bits` | kernel | 32 | 64 | | |
| `kernel::mm::pstore::cache_mode_in` | kernel | 64 | 64 | | |
| `kernel::mm::pstore::span` | kernel | 64 | 64 | 3 | 4 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 62 | 62 | | |
| `kernel::syscall::mem::pin_map_span` | kernel | 38 | 35 | 53 | 40 |
| `kernel::arch::current::paging::map_user_group_pooled` | kernel | | | 52 | 23 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 51 | 51 | 20 | 20 |
| 105 functions below 51 each |  | 930 | 789 | 905 | 710 |

#### `ktest.empty_window cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `bench::arch::current::cycles` | ktest | 7 | 6 | 1 | 1 |
| `<bench::counters::Counters>::read` | ktest | 6 | | 6 | |

<!-- path-account: end -->

---

## Summarized By

[core/kernel/README.md](../README.md)
