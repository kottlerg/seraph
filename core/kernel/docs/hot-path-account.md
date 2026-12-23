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

The null syscall (`SYS_SYSTEM_INFO` on a cheap query) is 145 / 184 instructions, 135 / 181 in
the kernel:

| Part | x86_64 | riscv64 | Functions |
|---|---:|---:|---|
| Entry and exit stubs | 71 | 98 | `syscall_entry`, `seraph_enter_from_user`; `trap_entry` |
| Finding this CPU's thread and diagnostic record | 3 | 3 | `read_percpu_ptr` of `PerCpuData::current` and `PerCpuData::diag` |
| Dispatch and result | 37 | 51 | `dispatch`, `dispatch_in_range`, `index_mask`, `mask_index`, `finish_syscall` |
| Return-to-user work test | 4 | 4 | `leave_syscall`, `read_percpu_u32` of `PerCpuData::return_work` |
| Diagnostic stamps | 4 | 3 | `stamp_syscall_entry` |
| The handler | 13 | 14 | `sys_system_info`, `TrapFrame::arg` |
| Functions below 5 each | 3 | 8 | `syscall_nr`, `note_cpu_syscall`, `TrapFrame::set_return`; on riscv64 also `TrapFrame::step_past_syscall`, `TrapFrame::instruction_pointer` |

The current thread and this CPU's diagnostic record are each one load relative to the per-CPU
pointer ([scheduling-internals.md](scheduling-internals.md#per-cpu-current-thread) § Per-CPU
Current Thread). The return to user mode tests this CPU's return-work word with one load and one
branch, 4 / 4 instructions when no work is pending; the stopped check, the reclaim and
sole-reference drains, upcall delivery and the wake-preemption decision run only when a producer
has set their bit ([scheduling-internals.md](scheduling-internals.md#return-work) § Return Work).

### Context Switch and IPC

On x86_64, a switch to a thread without port bindings stores the TSS I/O-bitmap offset past the
segment limit and writes no bitmap byte, and a switch to a bound thread copies its 8 KiB bitmap
only when the CPU's TSS does not already hold it at its generation (`gdt::load_iopb`;
[capability-internals.md](capability-internals.md) § IoPort Bindings). Once the TSS holds the
bound bench thread's bitmap, a row that switches twice (`ktest.ipc_round_trip`,
`ktest.notification_roundtrip`, `ktest.context_switch_pair`) spends 7 instructions in
`load_iopb` and copies nothing, so x86_64's context-switch pair, 1058, is below riscv64's 1295,
which has no bitmap.

A switch-in of a user thread makes its floating-point and vector state live
([scheduler.md](scheduler.md#what-gets-saved-and-restored) § What Gets Saved and Restored). On
x86_64 a switch between two user threads saves one and loads the other, the `fpu` rows of
`ktest.context_switch_pair` 52 instructions. On riscv64 a thread that has not used F, D or V has
the registers zeroed at its switch-in when they hold another thread's state (`fpu::scrub`, 39).
`ktest.context_switch_pair` and `ktest.notification_roundtrip` pair such a thread with one that
has used them, so each round trip zeroes the registers for the one and loads the other's area
(`restore_fp_from` 34, `restore_v_from` 17): the pair's `fpu` rows are 194 instructions.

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
trip in 2284 / 2621, against 2551 / 2837 for `SYS_IPC_REPLY` and then `SYS_IPC_RECV`: one kernel
entry and exit fewer per round trip.

On riscv64 `__copy_user` copies a run whose user and kernel pointers are both 8-byte aligned
in 64-byte blocks of eight loads and eight stores, then single words, and any other run in
bytes ([arch-interface.md](arch-interface.md) § `cpu` — `arch::current::cpu`); the IPC round
trip with seven words, the one whose payload passes the register words, copies it in 180
(`__copy_user_words`). `ktest.thread_read_mem_page` copies its page through the kernel's
direct map (`AddressSpace::copy_user_bytes`), not through `__copy_user`: 5162 of its 6346 are
`compiler_builtins`' `memcpy` on riscv64, against 1056 of 2061 in x86_64's `memcpy`.

### Other Rows

- `ktest.aspace_harvest_*`: the leaf walkers take their visitors as generic parameters, so
  the per-slot visit is a direct call, or inlined, with no retpoline thunk; the walk and its
  visitors are most of the 2791 / 4031 with all 32 pages accessed and the 2183 / 4103 with
  none, at `va=congruent`; 2791 / 3079 and 2183 / 2503 at `va=offset`.
- `ktest.thread_lifecycle`: 29494 / 47199. Its two kernel entropy draws (the TCB's random
  field, and the CSpace-id epoch redraw on free) take their bytes from the CPU's squeezed block
  ([entropy.md](entropy.md) § Draw API and consumers), 334 / 286 for both; the block's refill,
  three Keccak-f[1600] permutations, falls in one iteration of 17 and so outside the p50
  window. The kernel-stack paint at creation and the depth scan at teardown are 3460 / 4408:
  the paint's `fill_words` 2051 / 2566 (`rep stosq` counts once per word under icount; riscv64
  stores a line per iteration), and the scan, which reads one word per 64-byte line of the
  untouched span ([memory-internals.md](memory-internals.md) § Kernel Stack Depth), 1409 / 1842;
  and the zeroing of new and freed memory 7097 / 21349.
- `ktest.timer_tick`: 615 / 619, 592 / 586 in the kernel, for one tick of the timer interrupt
  taken in the benchmark's user-mode loop and the return to it. The late-tick record's check of the
  tick (`late_tick::on_tick`; [scheduler.md](scheduler.md#late-ticks) § Late Ticks) is 12 / 10. On
  x86_64 the account boots under TCG, whose APIC timer runs periodic, so the record takes its own
  read of the time in `timer_isr`, 4 of `read_tsc`'s 11; in TSC-deadline mode the re-arm shares
  that read. The other 7 are the tick's existing reads, by `current_tick` in `timer_tick` and
  `sleep_check_wakeups`, and by `klog::stall_check`'s `elapsed_us`.

## Profile

The benchmark cell gates the release profile (opt-level 2, LTO, one codegen
unit), for its ktest rows, ubench and fsbench alike, so one rule states what the cell measures:
the build that runs on hardware. Dev (opt-level 2 with debug assertions and overflow checks,
without LTO) adds 4 % to 59 % to each path of the table below on x86_64 (the counter reads alone,
`ktest.empty_window`, are 13 against 6), unevenly, so a dev count does not predict
the release count and a cut ranked on dev is mis-ranked:

| Path (x86_64) | Dev | Release | Dev / release |
|---|---:|---:|---:|
| `ktest.null_syscall_roundtrip` | 180 | 145 | 1.24 |
| `ktest.ipc_round_trip words=0` | 4050 | 2551 | 1.59 |
| `ktest.notification_roundtrip` | 3385 | 2392 | 1.42 |
| `ktest.cap_info_lookup` | 439 | 357 | 1.23 |
| `ktest.mem_map_unmap` | 2590 | 1920 | 1.35 |
| `ktest.aspace_harvest_all_accessed pages=32 va=congruent` | 2914 | 2791 | 1.04 |
| `ktest.thread_lifecycle` | 39162 | 29494 | 1.33 |
| `ktest.context_switch_pair` | 1445 | 1058 | 1.37 |
| `ktest.tlb_shootdown_unmap` | 915 | 657 | 1.39 |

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
- The entry and exit stubs (71 / 98 per syscall): they save and restore the full trap frame,
  which faults, upcalls and the debugger read; a syscall-only frame changes that contract for a
  saving the account does not yet bound, and is not on this list.

## Account

<!-- path-account: begin; generated by cargo xtask path-account write -->

| Configuration | Head | Taken | QEMU | Checked against |
|---|---|---|---|---|
| x86_64 dev | `d6630162a047` | 2026-12-23 | QEMU emulator version 11.1.3 | 1 icount boot(s) of the image without debuginfo |
| x86_64 release | `d6630162a047` | 2026-12-23 | QEMU emulator version 11.1.3 | 1 icount boot(s) of the image without debuginfo |
| riscv64 dev | `d6630162a047` | 2026-12-23 | QEMU emulator version 11.1.3 | 1 icount boot(s) of the image without debuginfo |
| riscv64 release | `d6630162a047` | 2026-12-23 | QEMU emulator version 11.1.3 | 1 icount boot(s) of the image without debuginfo |

#### Totals

| Path | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `ktest.null_syscall_roundtrip cpus=1` | all | 180 | 145 | 196 | 184 |
| `ktest.null_syscall_roundtrip cpus=1` | ktest | 17 | 10 | 9 | 3 |
| `ktest.null_syscall_roundtrip cpus=1` | kernel | 163 | 135 | 187 | 181 |
| `ktest.ipc_round_trip words=0 cpus=1` | all | 4050 | 2551 | 5292 | 2837 |
| `ktest.ipc_round_trip words=0 cpus=1` | ktest | 643 | 104 | 1420 | 78 |
| `ktest.ipc_round_trip words=0 cpus=1` | kernel | 3407 | 2447 | 3872 | 2759 |
| `ktest.ipc_round_trip words=1 cpus=1` | all | 4222 | 2689 | 5609 | 3216 |
| `ktest.ipc_round_trip words=1 cpus=1` | ktest | 705 | 151 | 1574 | 238 |
| `ktest.ipc_round_trip words=1 cpus=1` | kernel | 3517 | 2538 | 4035 | 2978 |
| `ktest.ipc_round_trip words=6 cpus=1` | all | 4369 | 2752 | 5760 | 3229 |
| `ktest.ipc_round_trip words=6 cpus=1` | ktest | 753 | 161 | 1620 | 228 |
| `ktest.ipc_round_trip words=6 cpus=1` | kernel | 3616 | 2591 | 4140 | 3001 |
| `ktest.ipc_round_trip words=7 cpus=1` | all | 4652 | 3035 | 5897 | 3308 |
| `ktest.ipc_round_trip words=7 cpus=1` | ktest | 911 | 280 | 1672 | 234 |
| `ktest.ipc_round_trip words=7 cpus=1` | kernel | 3741 | 2755 | 4225 | 3074 |
| `ktest.ipc_round_trip words=16 cpus=1` | all | 5273 | 3354 | 6236 | 3503 |
| `ktest.ipc_round_trip words=16 cpus=1` | ktest | 1235 | 302 | 1978 | 396 |
| `ktest.ipc_round_trip words=16 cpus=1` | kernel | 4038 | 3052 | 4258 | 3107 |
| `ktest.ipc_round_trip words=64 cpus=1` | all | 8585 | 5358 | 8594 | 5093 |
| `ktest.ipc_round_trip words=64 cpus=1` | ktest | 2963 | 722 | 3614 | 1264 |
| `ktest.ipc_round_trip words=64 cpus=1` | kernel | 5622 | 4636 | 4980 | 3829 |
| `ktest.ipc_round_trip words=0 fpu=both cpus=1` | all | 4055 | 2556 | 5480 | 3009 |
| `ktest.ipc_round_trip words=0 fpu=both cpus=1` | ktest | 648 | 109 | 1426 | 84 |
| `ktest.ipc_round_trip words=0 fpu=both cpus=1` | kernel | 3407 | 2447 | 4054 | 2925 |
| `ktest.ipc_round_trip words=0 server=reply_recv cpus=1` | all | 3741 | 2284 | 5007 | 2621 |
| `ktest.ipc_round_trip words=0 server=reply_recv cpus=1` | ktest | 639 | 101 | 1418 | 77 |
| `ktest.ipc_round_trip words=0 server=reply_recv cpus=1` | kernel | 3102 | 2183 | 3589 | 2544 |
| `ktest.ipc_round_trip words=0 aspace=same cpus=1` | all | 3714 | 2487 | 4675 | 2882 |
| `ktest.ipc_round_trip words=0 aspace=same cpus=1` | ktest | 331 | 60 | 716 | 45 |
| `ktest.ipc_round_trip words=0 aspace=same cpus=1` | kernel | 3369 | 2413 | 3947 | 2825 |
| `ktest.ipc_round_trip words=0 aspace=same cpus=1` | other | 14 | 14 | 12 | 12 |
| `ktest.ipc_round_trip words=0 aspace=cross cpus=1` | all | 3860 | 2553 | 4951 | 3100 |
| `ktest.ipc_round_trip words=0 aspace=cross cpus=1` | ktest | 331 | 60 | 716 | 45 |
| `ktest.ipc_round_trip words=0 aspace=cross cpus=1` | kernel | 3515 | 2479 | 4223 | 3043 |
| `ktest.ipc_round_trip words=0 aspace=cross cpus=1` | other | 14 | 14 | 12 | 12 |
| `ktest.ipc_round_trip words=0 iopb=none cpus=1` | all | 3881 | 2455 | | |
| `ktest.ipc_round_trip words=0 iopb=none cpus=1` | ktest | 636 | 87 | | |
| `ktest.ipc_round_trip words=0 iopb=none cpus=1` | kernel | 3245 | 2368 | | |
| `ktest.notification_roundtrip cpus=1` | all | 3385 | 2392 | 3873 | 2880 |
| `ktest.notification_roundtrip cpus=1` | ktest | 46 | 46 | 34 | 32 |
| `ktest.notification_roundtrip cpus=1` | kernel | 3339 | 2346 | 3839 | 2848 |
| `ktest.cap_create_delete cpus=1` | all | 2166 | 1646 | 2526 | 2110 |
| `ktest.cap_create_delete cpus=1` | ktest | 23 | 19 | 15 | 13 |
| `ktest.cap_create_delete cpus=1` | kernel | 2143 | 1627 | 2511 | 2097 |
| `ktest.cap_info_lookup cpus=1` | all | 439 | 357 | 455 | 402 |
| `ktest.cap_info_lookup cpus=1` | ktest | 19 | 12 | 9 | 3 |
| `ktest.cap_info_lookup cpus=1` | kernel | 420 | 345 | 446 | 399 |
| `ktest.mem_map_unmap cpus=1` | all | 2590 | 1920 | 2810 | 2349 |
| `ktest.mem_map_unmap cpus=1` | ktest | 31 | 30 | 23 | 21 |
| `ktest.mem_map_unmap cpus=1` | kernel | 2559 | 1890 | 2787 | 2328 |
| `ktest.mem_protect_pair va=congruent cpus=1` | all | 1912 | 1526 | 2092 | 1794 |
| `ktest.mem_protect_pair va=congruent cpus=1` | ktest | 31 | 32 | 23 | 21 |
| `ktest.mem_protect_pair va=congruent cpus=1` | kernel | 1881 | 1494 | 2069 | 1773 |
| `ktest.mem_protect_pair va=offset cpus=1` | all | 1912 | 1526 | 2036 | 1748 |
| `ktest.mem_protect_pair va=offset cpus=1` | ktest | 31 | 32 | 23 | 21 |
| `ktest.mem_protect_pair va=offset cpus=1` | kernel | 1881 | 1494 | 2013 | 1727 |
| `ktest.aspace_harvest_all_accessed pages=32 va=congruent cpus=1` | all | 2914 | 2791 | 4439 | 4031 |
| `ktest.aspace_harvest_all_accessed pages=32 va=congruent cpus=1` | ktest | 21 | 14 | 11 | 8 |
| `ktest.aspace_harvest_all_accessed pages=32 va=congruent cpus=1` | kernel | 2893 | 2777 | 4428 | 4023 |
| `ktest.aspace_harvest_none_accessed pages=32 va=congruent cpus=1` | all | 2306 | 2183 | 4529 | 4103 |
| `ktest.aspace_harvest_none_accessed pages=32 va=congruent cpus=1` | ktest | 21 | 14 | 11 | 8 |
| `ktest.aspace_harvest_none_accessed pages=32 va=congruent cpus=1` | kernel | 2285 | 2169 | 4518 | 4095 |
| `ktest.aspace_harvest_all_accessed pages=32 va=offset cpus=1` | all | 2914 | 2791 | 3441 | 3079 |
| `ktest.aspace_harvest_all_accessed pages=32 va=offset cpus=1` | ktest | 21 | 14 | 11 | 8 |
| `ktest.aspace_harvest_all_accessed pages=32 va=offset cpus=1` | kernel | 2893 | 2777 | 3430 | 3071 |
| `ktest.aspace_harvest_none_accessed pages=32 va=offset cpus=1` | all | 2306 | 2183 | 2865 | 2503 |
| `ktest.aspace_harvest_none_accessed pages=32 va=offset cpus=1` | ktest | 21 | 14 | 11 | 8 |
| `ktest.aspace_harvest_none_accessed pages=32 va=offset cpus=1` | kernel | 2285 | 2169 | 2854 | 2495 |
| `ktest.fault_round_trip placement=same leg=delivery cpus=1` | all | 2157 | 1371 | 3189 | 1795 |
| `ktest.fault_round_trip placement=same leg=delivery cpus=1` | ktest | 426 | 163 | 1129 | 316 |
| `ktest.fault_round_trip placement=same leg=delivery cpus=1` | kernel | 1731 | 1208 | 2060 | 1479 |
| `ktest.fault_round_trip placement=same leg=handler cpus=1` | all | 1707 | 1286 | 1839 | 1539 |
| `ktest.fault_round_trip placement=same leg=handler cpus=1` | ktest | 43 | 41 | 31 | 29 |
| `ktest.fault_round_trip placement=same leg=handler cpus=1` | kernel | 1664 | 1245 | 1808 | 1510 |
| `ktest.fault_round_trip placement=same leg=resume cpus=1` | all | 1590 | 1030 | 1912 | 1164 |
| `ktest.fault_round_trip placement=same leg=resume cpus=1` | ktest | 198 | 56 | 331 | 51 |
| `ktest.fault_round_trip placement=same leg=resume cpus=1` | kernel | 1392 | 974 | 1581 | 1113 |
| `ktest.fault_round_trip placement=same leg=total cpus=1` | all | 5454 | 3687 | 6940 | 4498 |
| `ktest.fault_round_trip placement=same leg=total cpus=1` | ktest | 667 | 260 | 1491 | 396 |
| `ktest.fault_round_trip placement=same leg=total cpus=1` | kernel | 4787 | 3427 | 5449 | 4102 |
| `ktest.thread_lifecycle cpus=1` | all | 39162 | 29494 | 56657 | 47199 |
| `ktest.thread_lifecycle cpus=1` | ktest | 84 | 84 | 69 | 67 |
| `ktest.thread_lifecycle cpus=1` | kernel | 39078 | 29410 | 56588 | 47132 |
| `ktest.context_switch_pair cpus=1` | all | 1445 | 1058 | 1662 | 1295 |
| `ktest.context_switch_pair cpus=1` | ktest | 23 | 16 | 13 | 7 |
| `ktest.context_switch_pair cpus=1` | kernel | 1422 | 1042 | 1649 | 1288 |
| `ktest.context_switch_pair iopb=none cpus=1` | all | 1441 | 1054 | | |
| `ktest.context_switch_pair iopb=none cpus=1` | ktest | 23 | 16 | | |
| `ktest.context_switch_pair iopb=none cpus=1` | kernel | 1418 | 1038 | | |
| `ktest.context_switch_pair iopb=bound cpus=1` | all | 1445 | 1058 | | |
| `ktest.context_switch_pair iopb=bound cpus=1` | ktest | 23 | 16 | | |
| `ktest.context_switch_pair iopb=bound cpus=1` | kernel | 1422 | 1042 | | |
| `ktest.thread_read_mem_page cpus=1` | all | 2515 | 2061 | 6679 | 6346 |
| `ktest.thread_read_mem_page cpus=1` | ktest | 23 | 18 | 12 | 8 |
| `ktest.thread_read_mem_page cpus=1` | kernel | 2492 | 2043 | 6667 | 6338 |
| `ktest.event_post_recv cpus=1` | all | 845 | 648 | 969 | 766 |
| `ktest.event_post_recv cpus=1` | ktest | 26 | 27 | 18 | 16 |
| `ktest.event_post_recv cpus=1` | kernel | 819 | 621 | 951 | 750 |
| `ktest.wait_set_cycle cpus=1` | all | 4889 | 3572 | 5396 | 4319 |
| `ktest.wait_set_cycle cpus=1` | ktest | 38 | 35 | 33 | 29 |
| `ktest.wait_set_cycle cpus=1` | kernel | 4851 | 3537 | 5363 | 4290 |
| `ktest.tlb_shootdown_unmap cpus=1` | all | 915 | 657 | 965 | 807 |
| `ktest.tlb_shootdown_unmap cpus=1` | ktest | 20 | 12 | 10 | 7 |
| `ktest.tlb_shootdown_unmap cpus=1` | kernel | 895 | 645 | 955 | 800 |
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
| `ktest.large_leaf_promote promote=yes cpus=1` | all | 19826 | 16969 | 17376 | 18178 |
| `ktest.large_leaf_promote promote=yes cpus=1` | ktest | 22 | 15 | 12 | 9 |
| `ktest.large_leaf_promote promote=yes cpus=1` | kernel | 19804 | 16954 | 17364 | 18169 |
| `ktest.large_leaf_promote promote=no cpus=1` | all | 10604 | 6982 | 4673 | 3524 |
| `ktest.large_leaf_promote promote=no cpus=1` | ktest | 22 | 15 | 12 | 9 |
| `ktest.large_leaf_promote promote=no cpus=1` | kernel | 10582 | 6967 | 4661 | 3515 |
| `ktest.timer_tick cpus=1` | all | 796 | 615 | 754 | 619 |
| `ktest.timer_tick cpus=1` | ktest | 30 | 23 | 39 | 33 |
| `ktest.timer_tick cpus=1` | kernel | 766 | 592 | 715 | 586 |
| `ktest.empty_window cpus=1` | all | 13 | 6 | 7 | 1 |
| `ktest.empty_window cpus=1` | ktest | 13 | 6 | 7 | 1 |

#### `ktest.null_syscall_roundtrip cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 98 | 98 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 63 | 63 | | |
| `kernel::syscall::dispatch` | kernel | 12 | 19 | 12 | 32 |
| `kernel::syscall::sysinfo::sys_system_info` | kernel | 16 | 11 | 20 | 13 |
| `kernel::syscall::dispatch_in_range` | kernel | 12 | 8 | 13 | 9 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 9 | | | |
| `seraph_enter_from_user` | kernel | 8 | 8 | | |
| `bench::arch::current::cycles` | ktest | 7 | 6 | 1 | 1 |
| `kernel::arch::current::speculation::index_mask` | kernel | 6 | 6 | 6 | 6 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 6 | 4 | 5 | 3 |
| `<bench::counters::Counters>::read` | ktest | 6 | | 6 | |
| `kernel::syscall::leave_syscall` | kernel | 5 | 3 | 5 | 3 |
| `<kernel::arch::current::trap_frame::TrapFrame>::step_past_syscall` | kernel | | | 4 | 4 |
| `kernel::sched::this_cpu_diag` | kernel | 4 | | 3 | |
| `syscall::arch::current::syscall2` | ktest | 4 | 4 | 2 | 2 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 3 | 2 | 1 | 1 |
| 14 functions below 3 each |  | 19 | 11 | 20 | 12 |

#### `ktest.ipc_round_trip words=0 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 686 | |
| `memset` | ktest | 170 | | 428 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 294 | 294 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 232 | 152 | 266 | 176 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 189 | 189 | | |
| `memcpy` | ktest | 160 | | 4 | |
| `<ipc::IpcMessage>::from_delivery` | ktest | 128 | | 134 | |
| `kernel::sched::commit_blocked` | kernel | 64 | 31 | 98 | 37 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 36 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 64 | 54 | 91 | 40 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 32 | 30 | 86 | 25 |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `<ipc::IpcMessage>::stage_send` | ktest | 74 | | 70 | |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 49 | 34 | 72 | 33 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 39 | 38 | 69 | 32 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 41 | 33 | 53 | 43 |
| `kernel::sched::mark_dispatched` | kernel | 46 | 18 | 52 | 22 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 51 | 51 | 39 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 26 | 33 | 49 | 48 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 45 | 28 | 30 |
| `kernel::syscall::ipc::sys_ipc_reply` | kernel | 22 | 14 | 45 | 11 |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 17 | 15 | 44 | 11 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `kernel::syscall::dispatch_in_range` | kernel | 27 | 30 | 39 | 40 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | 37 | 31 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 36 | 28 |
| `kernel::sched::lock_for_wake` | kernel | 24 | 14 | 36 | 21 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::ipc::recv_park::hint_of` | kernel | 32 | 33 | 31 | 30 |
| `memcpy` | kernel | 32 | 32 | 4 | 4 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 24 | 10 | 31 | 8 |
| `kernel::syscall::finish_syscall_work` | kernel | 14 | 18 | 17 | 31 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 30 | 30 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 30 | 13 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 27 | 22 | 28 | 22 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 9 | 9 | 23 | 27 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 27 | | | |
| `kernel::ipc::upcall::deliver` | kernel | 14 | | 27 | 22 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 22 | 24 | 26 | 16 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | | | 26 | |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 26 | 26 | 13 | 13 |
| `ipc::ipc_call_timeout` | ktest | 18 | 26 | 20 | 18 |
| 236 functions below 26 each |  | 1553 | 1016 | 1473 | 1001 |

#### `ktest.ipc_round_trip words=1 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 798 | 112 |
| `memset` | ktest | 170 | | 428 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 294 | 294 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 232 | 152 | 266 | 176 |
| `memcpy` | ktest | 194 | 34 | 8 | 4 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 189 | 189 | | |
| `compiler_builtins::mem::memcpy` | kernel | | | 64 | 177 |
| `<ipc::IpcMessage>::from_delivery` | ktest | 148 | | 154 | |
| `kernel::sched::commit_blocked` | kernel | 64 | 31 | 98 | 37 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 36 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 67 | 56 | 91 | 40 |
| `<ipc::IpcMessage>::stage_send` | ktest | 82 | | 88 | |
| `kernel::arch::current::cpu::current_cpu` | kernel | 32 | 30 | 86 | 25 |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 49 | 34 | 72 | 33 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 39 | 38 | 69 | 32 |
| `memcpy` | kernel | 33 | 67 | 4 | 8 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `ipc::ipc_reply` | ktest | 5 | 30 | 6 | 56 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 41 | 33 | 53 | 43 |
| `kernel::sched::mark_dispatched` | kernel | 46 | 18 | 52 | 22 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 51 | 51 | 39 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 26 | 33 | 49 | 48 |
| `kernel::syscall::ipc::read_data_words` | kernel | 36 | 12 | 46 | 14 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 45 | 28 | 30 |
| `kernel::syscall::ipc::sys_ipc_reply` | kernel | 22 | 14 | 45 | 11 |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 17 | 15 | 44 | 11 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `kernel::syscall::dispatch_in_range` | kernel | 27 | 30 | 39 | 40 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | 37 | 31 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 36 | 28 |
| `kernel::sched::lock_for_wake` | kernel | 24 | 14 | 36 | 21 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::ipc::recv_park::hint_of` | kernel | 32 | 33 | 31 | 30 |
| `ipc::ipc_call_timeout` | ktest | 18 | 32 | 20 | 27 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 24 | 10 | 31 | 8 |
| `kernel::syscall::finish_syscall_work` | kernel | 14 | 18 | 17 | 31 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 30 | 30 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 30 | 13 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 28 | 25 | 29 | 25 |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| 249 functions below 28 each |  | 1715 | 1091 | 1634 | 1079 |

#### `ktest.ipc_round_trip words=6 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 792 | 102 |
| `memset` | ktest | 170 | | 428 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 294 | 294 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 232 | 152 | 266 | 176 |
| `memcpy` | ktest | 204 | 44 | 8 | 4 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 189 | 189 | | |
| `compiler_builtins::mem::memcpy` | kernel | | | 61 | 162 |
| `<ipc::IpcMessage>::from_delivery` | ktest | 148 | | 156 | |
| `<ipc::IpcMessage>::stage_send` | ktest | 120 | | 138 | |
| `kernel::syscall::ipc::read_data_words` | kernel | 92 | 12 | 116 | 14 |
| `kernel::sched::commit_blocked` | kernel | 64 | 31 | 98 | 37 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 36 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 67 | 56 | 91 | 40 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 32 | 30 | 86 | 25 |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `memcpy` | kernel | 38 | 82 | 4 | 8 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 49 | 34 | 72 | 33 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 39 | 38 | 69 | 32 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `ipc::ipc_reply` | ktest | 5 | 30 | 6 | 56 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 41 | 33 | 53 | 43 |
| `<kernel::arch::current::trap_frame::TrapFrame>::set_msg_regs` | kernel | 52 | 46 | 52 | 46 |
| `kernel::sched::mark_dispatched` | kernel | 46 | 18 | 52 | 22 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 51 | 51 | 39 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 26 | 33 | 49 | 48 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 45 | 28 | 30 |
| `kernel::syscall::ipc::sys_ipc_reply` | kernel | 22 | 14 | 45 | 11 |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 17 | 15 | 44 | 11 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `kernel::syscall::dispatch_in_range` | kernel | 27 | 30 | 39 | 40 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | 37 | 31 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 36 | 28 |
| `kernel::sched::lock_for_wake` | kernel | 24 | 14 | 36 | 21 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::ipc::recv_park::hint_of` | kernel | 32 | 33 | 31 | 30 |
| `ipc::ipc_call_timeout` | ktest | 18 | 32 | 20 | 27 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 24 | 10 | 31 | 8 |
| `kernel::syscall::finish_syscall_work` | kernel | 14 | 18 | 17 | 31 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 30 | 30 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 30 | 13 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 28 | 25 | 29 | 25 |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| 248 functions below 28 each |  | 1701 | 1083 | 1620 | 1071 |

#### `ktest.ipc_round_trip words=7 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 686 | |
| `memset` | ktest | 170 | | 428 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 294 | 294 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 232 | 152 | 266 | 176 |
| `<ipc::IpcMessage>::from_delivery` | ktest | 256 | | 262 | |
| `__copy_user_fault_start` | kernel | 228 | 228 | | |
| `<ipc::IpcMessage>::stage_send` | ktest | 214 | | 194 | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 189 | 189 | | |
| `__copy_user_words` | kernel | | | 180 | 180 |
| `memcpy` | ktest | 160 | | 4 | |
| `ipc::ipc_call_timeout` | ktest | 18 | 106 | 20 | 91 |
| `kernel::sched::commit_blocked` | kernel | 64 | 31 | 98 | 37 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 36 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 67 | 56 | 91 | 40 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 32 | 30 | 86 | 25 |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 49 | 34 | 72 | 33 |
| `ipc::ipc_reply` | ktest | 5 | 70 | 6 | 72 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 39 | 38 | 69 | 32 |
| `compiler_builtins::mem::memcpy` | kernel | | | 66 | 65 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 41 | 33 | 53 | 43 |
| `kernel::sched::mark_dispatched` | kernel | 46 | 18 | 52 | 22 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 51 | 51 | 39 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 26 | 33 | 49 | 48 |
| `ipc::ipc_recv_timeout` | ktest | 14 | 47 | 15 | 31 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 45 | 28 | 30 |
| `kernel::syscall::ipc::sys_ipc_reply` | kernel | 22 | 14 | 45 | 11 |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 17 | 15 | 44 | 11 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::syscall::dispatch_in_range` | kernel | 27 | 30 | 39 | 42 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `memcpy` | kernel | 39 | 39 | 4 | 4 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | 37 | 31 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 36 | 28 |
| `kernel::sched::lock_for_wake` | kernel | 24 | 14 | 36 | 21 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::ipc::recv_park::hint_of` | kernel | 32 | 33 | 31 | 30 |
| `__copy_user` | kernel | 12 | 12 | 32 | 32 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 24 | 10 | 31 | 8 |
| `kernel::syscall::finish_syscall_work` | kernel | 14 | 18 | 17 | 31 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 30 | 30 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 30 | 13 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 28 | 25 | 29 | 25 |
| 251 functions below 29 each |  | 1743 | 1110 | 1663 | 1092 |

#### `ktest.ipc_round_trip words=16 cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 686 | |
| `__copy_user_fault_start` | kernel | 516 | 516 | | |
| `memset` | ktest | 170 | | 428 | |
| `<ipc::IpcMessage>::from_delivery` | ktest | 418 | | 424 | |
| `<ipc::IpcMessage>::stage_send` | ktest | 376 | | 338 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 294 | 294 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 232 | 152 | 266 | 176 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 189 | 189 | | |
| `ipc::ipc_call_timeout` | ktest | 18 | 118 | 20 | 172 |
| `__copy_user_block_start` | kernel | | | 160 | 160 |
| `memcpy` | ktest | 160 | | 4 | |
| `ipc::ipc_reply` | ktest | 5 | 87 | 6 | 126 |
| `compiler_builtins::mem::memcpy` | kernel | | | 111 | 110 |
| `kernel::sched::commit_blocked` | kernel | 64 | 31 | 98 | 37 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 36 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 67 | 56 | 91 | 40 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 32 | 30 | 86 | 25 |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 49 | 34 | 72 | 33 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 39 | 38 | 69 | 32 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `ipc::ipc_recv_timeout` | ktest | 14 | 40 | 15 | 58 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 41 | 33 | 53 | 43 |
| `kernel::sched::mark_dispatched` | kernel | 46 | 18 | 52 | 22 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 51 | 51 | 39 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 26 | 33 | 49 | 48 |
| `memcpy` | kernel | 48 | 48 | 4 | 4 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 45 | 28 | 30 |
| `kernel::syscall::ipc::sys_ipc_reply` | kernel | 22 | 14 | 45 | 11 |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 17 | 15 | 44 | 11 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::syscall::dispatch_in_range` | kernel | 27 | 30 | 39 | 42 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | 37 | 31 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 36 | 28 |
| `kernel::sched::lock_for_wake` | kernel | 24 | 14 | 36 | 21 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::ipc::recv_park::hint_of` | kernel | 32 | 33 | 31 | 30 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 24 | 10 | 31 | 8 |
| `kernel::syscall::finish_syscall_work` | kernel | 14 | 18 | 17 | 31 |
| 259 functions below 31 each |  | 1895 | 1209 | 1865 | 1245 |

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
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 294 | 294 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 232 | 152 | 266 | 176 |
| `ipc::ipc_recv_timeout` | ktest | 14 | 106 | 15 | 204 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 189 | 189 | | |
| `memcpy` | ktest | 160 | | 4 | |
| `kernel::sched::commit_blocked` | kernel | 64 | 31 | 98 | 37 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 36 | 96 |
| `memcpy` | kernel | 96 | 96 | 4 | 4 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 67 | 56 | 92 | 41 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 32 | 30 | 86 | 25 |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 49 | 34 | 72 | 33 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 39 | 38 | 69 | 32 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 41 | 33 | 53 | 43 |
| `kernel::sched::mark_dispatched` | kernel | 46 | 18 | 52 | 22 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 51 | 51 | 39 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 26 | 33 | 49 | 48 |
| `kernel::syscall::ipc::sys_ipc_reply` | kernel | 22 | 14 | 46 | 12 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 45 | 28 | 30 |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 17 | 15 | 44 | 11 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::syscall::dispatch_in_range` | kernel | 27 | 30 | 39 | 42 |
| 271 functions below 42 each |  | 2168 | 1428 | 2221 | 1521 |

#### `ktest.ipc_round_trip words=0 fpu=both cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 686 | |
| `memset` | ktest | 170 | | 428 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 294 | 294 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 232 | 152 | 266 | 176 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 189 | 189 | | |
| `memcpy` | ktest | 160 | | 4 | |
| `<ipc::IpcMessage>::from_delivery` | ktest | 128 | | 134 | |
| `kernel::sched::commit_blocked` | kernel | 64 | 31 | 98 | 37 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 36 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 64 | 54 | 91 | 40 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 32 | 30 | 86 | 25 |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `<ipc::IpcMessage>::stage_send` | ktest | 74 | | 70 | |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 49 | 34 | 72 | 33 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 39 | 38 | 69 | 32 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 68 | 68 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 41 | 33 | 53 | 43 |
| `kernel::sched::mark_dispatched` | kernel | 46 | 18 | 52 | 22 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 51 | 51 | 39 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 26 | 33 | 49 | 48 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 45 | 28 | 30 |
| `kernel::syscall::ipc::sys_ipc_reply` | kernel | 22 | 14 | 45 | 11 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 44 | 34 |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 17 | 15 | 44 | 11 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `kernel::syscall::dispatch_in_range` | kernel | 27 | 30 | 39 | 40 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | 37 | 31 |
| `kernel::arch::current::fpu::save_v_to` | kernel | | | 36 | 36 |
| `kernel::sched::lock_for_wake` | kernel | 24 | 14 | 36 | 21 |
| `kernel::arch::current::fpu::restore_v_from` | kernel | | | 34 | 34 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 34 | 30 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::ipc::recv_park::hint_of` | kernel | 32 | 33 | 31 | 30 |
| `memcpy` | kernel | 32 | 32 | 4 | 4 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 24 | 10 | 31 | 8 |
| `kernel::syscall::finish_syscall_work` | kernel | 14 | 18 | 17 | 31 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 30 | 13 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 27 | 22 | 28 | 22 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 9 | 9 | 23 | 27 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 27 | | | |
| `kernel::ipc::upcall::deliver` | kernel | 14 | | 27 | 22 |
| 245 functions below 27 each |  | 1624 | 1097 | 1596 | 1076 |

#### `ktest.ipc_round_trip words=0 server=reply_recv cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 686 | |
| `memset` | ktest | 170 | | 428 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 196 | 196 |
| `memcpy` | ktest | 160 | | 4 | |
| `<ipc::IpcMessage>::from_delivery` | ktest | 128 | | 134 | |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 116 | 76 | 133 | 88 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 126 | 126 | | |
| `kernel::sched::commit_blocked` | kernel | 64 | 31 | 98 | 37 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 90 | 66 | 98 | 72 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 64 | 54 | 91 | 40 |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `<ipc::IpcMessage>::stage_send` | ktest | 74 | | 70 | |
| `kernel::arch::current::cpu::current_cpu` | kernel | 30 | 28 | 73 | 21 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 49 | 34 | 72 | 33 |
| `kernel::syscall::dispatch` | kernel | 25 | 38 | 24 | 64 |
| `kernel::syscall::ipc::sys_ipc_reply_recv` | kernel | 30 | 34 | 60 | 29 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 41 | 33 | 53 | 43 |
| `kernel::sched::mark_dispatched` | kernel | 46 | 18 | 52 | 22 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 43 | 48 | 27 | 30 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 47 | 47 | 36 | 36 |
| `kernel::sched::wake_passing` | kernel | 24 | 15 | 46 | 18 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 27 | 31 | 45 | 43 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::sched::place_unpinned::<kernel::sched::KernelWake>` | kernel | 21 | 18 | 41 | 31 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 40 | 31 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 37 | 23 | 34 | 20 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `kernel::sched::lock_for_wake` | kernel | 24 | 12 | 36 | 22 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 20 | 15 | 35 | 34 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 34 | 34 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 17 | 17 | 34 | 14 |
| `kernel::sched::flip_passed` | kernel | 20 | 14 | 34 | 20 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 33 | 31 |
| `kernel::ipc::recv_park::hint_of` | kernel | 32 | 33 | 31 | 30 |
| `memcpy` | kernel | 32 | 32 | 4 | 4 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 24 | 10 | 31 | 8 |
| `kernel::syscall::finish_syscall_work` | kernel | 14 | 18 | 17 | 31 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 30 | 13 |
| `kernel::sched::schedule_passing` | kernel | 8 | 8 | 30 | 30 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::sched::schedule` | kernel | 8 | 8 | 29 | 29 |
| `kernel::syscall::dispatch_in_range` | kernel | 22 | 25 | 26 | 29 |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 27 | 22 | 28 | 22 |
| `kernel::ipc::upcall::deliver` | kernel | 14 | | 27 | 22 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 22 | 24 | 26 | 16 |
| `ipc::ipc_call_timeout` | ktest | 18 | 26 | 20 | 18 |
| 247 functions below 25 each |  | 1606 | 988 | 1532 | 1018 |

#### `ktest.ipc_round_trip words=0 aspace=same cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 343 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 294 | 294 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 232 | 152 | 266 | 176 |
| `memset` | ktest | 85 | | 214 | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 189 | 189 | | |
| `kernel::sched::commit_blocked` | kernel | 64 | 31 | 98 | 37 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 36 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 64 | 54 | 91 | 40 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 32 | 30 | 85 | 24 |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `memcpy` | ktest | 80 | | 2 | |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 49 | 34 | 72 | 33 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 39 | 38 | 71 | 34 |
| `<ipc::IpcMessage>::from_delivery` | ktest | 64 | | 67 | |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 41 | 33 | 53 | 43 |
| `kernel::sched::mark_dispatched` | kernel | 46 | 18 | 52 | 22 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 51 | 51 | 39 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 26 | 33 | 49 | 48 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 45 | 28 | 30 |
| `kernel::syscall::ipc::sys_ipc_reply` | kernel | 22 | 14 | 45 | 11 |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 17 | 15 | 44 | 11 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 40 | 31 |
| `kernel::syscall::dispatch_in_range` | kernel | 27 | 30 | 39 | 40 |
| `kernel::syscall::ipc::wake_replied` | kernel | 36 | 33 | 39 | 33 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `<ipc::IpcMessage>::stage_send` | ktest | 37 | | 35 | |
| `kernel::sched::lock_for_wake` | kernel | 24 | 14 | 36 | 21 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 34 | 34 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 33 | 31 |
| `kernel::ipc::recv_park::hint_of` | kernel | 32 | 33 | 31 | 30 |
| `memcpy` | kernel | 32 | 32 | 4 | 4 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 27 | 10 | 31 | 10 |
| `kernel::syscall::finish_syscall_work` | kernel | 14 | 18 | 17 | 31 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 30 | 13 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 27 | 22 | 28 | 22 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 9 | 9 | 23 | 27 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 27 | | | |
| `kernel::ipc::upcall::deliver` | kernel | 14 | | 27 | 22 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 22 | 24 | 26 | 16 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | | | 26 | |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 26 | 26 | 13 | 13 |
| `<kernel::sched::run_queue::PerCpuScheduler>::finish_dequeue` | kernel | 20 | 12 | 24 | 12 |
| `<kernel::syscall::Snapshot>::read` | kernel | 22 | 22 | 22 | 24 |
| `kernel::ipc::endpoint::endpoint_recv` | kernel | 23 | 13 | 24 | 15 |
| `kernel::percpu::per_cpu_ptr` | kernel | 24 | 8 | 18 | |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | 22 | 10 |
| `seraph_enter_from_user` | kernel | 24 | 24 | | |
| `ipc::ipc_reply` | ktest | 5 | 23 | 6 | 21 |
| 231 functions below 23 each |  | 1376 | 879 | 1378 | 931 |

#### `ktest.ipc_round_trip words=0 aspace=cross cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 343 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 294 | 294 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 248 | 154 | 290 | 184 |
| `memset` | ktest | 85 | | 214 | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 189 | 189 | | |
| `kernel::arch::current::cpu::current_cpu` | kernel | 36 | 34 | 113 | 36 |
| `kernel::sched::commit_blocked` | kernel | 64 | 31 | 98 | 37 |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | 36 | 96 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 64 | 54 | 91 | 40 |
| `<kernel::mm::address_space::AddressSpace>::activate` | kernel | 10 | 6 | 40 | 88 |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `memcpy` | ktest | 80 | | 2 | |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 78 | 49 | 72 | 43 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 49 | 34 | 72 | 33 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 39 | 38 | 71 | 34 |
| `<ipc::IpcMessage>::from_delivery` | ktest | 64 | | 67 | |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 41 | 33 | 53 | 43 |
| `kernel::sched::mark_dispatched` | kernel | 46 | 18 | 52 | 22 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 51 | 51 | 39 | 39 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 26 | 33 | 49 | 48 |
| `<kernel::cpu_mask::AtomicCpuMask>::words` | kernel | 48 | 8 | 32 | 10 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 45 | 45 | 28 | 30 |
| `kernel::syscall::ipc::sys_ipc_reply` | kernel | 22 | 14 | 45 | 11 |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 17 | 15 | 44 | 11 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 40 | 31 |
| `kernel::syscall::dispatch_in_range` | kernel | 27 | 30 | 39 | 40 |
| `kernel::syscall::ipc::wake_replied` | kernel | 36 | 33 | 39 | 33 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `<ipc::IpcMessage>::stage_send` | ktest | 37 | | 35 | |
| `kernel::sched::lock_for_wake` | kernel | 24 | 14 | 36 | 21 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 34 | 34 |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | 24 | 34 |
| `<kernel::ipc::message::Message>::caps` | kernel | 33 | 28 | 32 | 26 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 33 | 31 |
| `kernel::ipc::recv_park::hint_of` | kernel | 32 | 33 | 31 | 30 |
| `memcpy` | kernel | 32 | 32 | 4 | 4 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 27 | 10 | 31 | 10 |
| `kernel::syscall::finish_syscall_work` | kernel | 14 | 18 | 17 | 31 |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 18 | 19 | 20 |
| `kernel::mm::tag_allocator::glue::tag_state_ptr` | kernel | | | 30 | 16 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 30 | 13 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 29 | 10 | 24 | 11 |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 27 | 22 | 28 | 22 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 9 | 9 | 23 | 27 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 27 | | | |
| `kernel::ipc::upcall::deliver` | kernel | 14 | | 27 | 22 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 22 | 24 | 26 | 16 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | | | 26 | |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 26 | 26 | 13 | 13 |
| `<kernel::sched::run_queue::PerCpuScheduler>::finish_dequeue` | kernel | 20 | 12 | 24 | 12 |
| `<kernel::syscall::Snapshot>::read` | kernel | 22 | 22 | 22 | 24 |
| `kernel::ipc::endpoint::endpoint_recv` | kernel | 23 | 13 | 24 | 15 |
| `kernel::percpu::per_cpu_ptr` | kernel | 24 | 8 | 18 | |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | 22 | 10 |
| `seraph_enter_from_user` | kernel | 24 | 24 | | |
| 249 functions below 24 each |  | 1449 | 948 | 1506 | 1036 |

#### `ktest.ipc_round_trip words=0 iopb=none cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::sched::schedule_dispatch::<false>` | kernel | 252 | 165 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 189 | 189 | | |
| `memset` | ktest | 170 | | | |
| `memcpy` | ktest | 160 | | | |
| `<ipc::IpcMessage>::from_delivery` | ktest | 128 | | | |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | | |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | | |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 74 | 14 | | |
| `<ipc::IpcMessage>::stage_send` | ktest | 74 | | | |
| `<kernel::ipc::recv_park::RecvQueue>::claim_where::<kernel::ipc::endpoint::recv_parked_of, <kernel::ipc::recv_park::RecvQueue>::claim_parked<kernel::ipc::endpoint::recv_parked_of>::{closure#0}>` | kernel | 62 | 31 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 57 | 38 | | |
| `kernel::syscall::dispatch` | kernel | 36 | 57 | | |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 50 | 50 | | |
| `kernel::syscall::ipc::sys_ipc_call` | kernel | 50 | 48 | | |
| `kernel::percpu::per_cpu_ptr` | kernel | 46 | 14 | | |
| `kernel::sched::mark_dispatched` | kernel | 46 | 18 | | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | | |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 42 | 42 | | |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 41 | 32 | | |
| `kernel::sched::commit_reply_rebind_under_local_lock` | kernel | 41 | 15 | | |
| `kernel::ipc::endpoint::bind_next_sender` | kernel | 39 | 30 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 38 | 34 | | |
| `kernel::syscall::ipc::wake_replied` | kernel | 35 | 30 | | |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 34 | 26 | | |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 26 | 33 | | |
| `<kernel::ipc::message::Message>::caps` | kernel | 32 | 28 | | |
| `kernel::sched::commit_blocked` | kernel | 32 | 18 | | |
| `kernel::syscall::ipc::deliver_message` | kernel | 16 | 32 | | |
| `memcpy` | kernel | 32 | 32 | | |
| `<kernel::ipc::message::Message>::data` | kernel | 30 | 17 | | |
| `ipc::ipc_call_timeout` | ktest | 19 | 29 | | |
| `kernel::syscall::dispatch_in_range` | kernel | 28 | 28 | | |
| `kernel::arch::current::cpu::current_cpu` | kernel | 27 | 25 | | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 27 | | | |
| `kernel::syscall::ipc::stage_reply_payload` | kernel | 27 | 22 | | |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 26 | 26 | | |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 22 | 24 | | |
| `kernel::percpu::current_scheduler` | kernel | 24 | | | |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | | |
| `seraph_enter_from_user` | kernel | 24 | 24 | | |
| `kernel::ipc::endpoint::endpoint_recv` | kernel | 23 | 13 | | |
| `kernel::syscall::ipc::sys_ipc_recv` | kernel | 23 | 18 | | |
| `<kernel::syscall::Snapshot>::read` | kernel | 22 | 22 | | |
| `kernel::syscall::ipc::sys_ipc_reply` | kernel | 22 | 14 | | |
| `kernel::ipc::message::copy_leading` | kernel | 21 | 6 | | |
| `kernel::ipc::recv_park::hint_of` | kernel | 18 | 21 | | |
| `<kernel::ipc::WaitQueue>::push` | kernel | 20 | 10 | | |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 20 | 20 | | |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 19 | 16 | | |
| `kernel::arch::current::speculation::index_mask` | kernel | 19 | 19 | | |
| `kernel::sched::is_fair_level` | kernel | 19 | 18 | | |
| `kernel::sched::turn::take_back` | kernel | 19 | 3 | | |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | | |
| 214 functions below 19 each |  | 1323 | 911 | | |

#### `ktest.notification_roundtrip cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 392 | 392 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 252 | 165 | 285 | 193 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 252 | 252 | | |
| `kernel::syscall::pin_checked` | kernel | 160 | 112 | 168 | 148 |
| `kernel::syscall::dispatch` | kernel | 48 | 76 | 48 | 128 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 84 | 48 | 100 | 52 |
| `kernel::syscall::ipc::sys_notification_wait` | kernel | 48 | 34 | 94 | 30 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::ipc::notification::notification_wait` | kernel | 82 | 21 | 91 | 17 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 51 | 33 | 80 | 71 |
| `kernel::syscall::ipc::sys_notification_send` | kernel | 55 | 36 | 76 | 30 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 70 | 32 | 71 | 31 |
| `kernel::ipc::notification::notification_send` | kernel | 60 | 43 | 67 | 52 |
| `kernel::syscall::dispatch_in_range` | kernel | 67 | 49 | 52 | 51 |
| `kernel::syscall::finish_syscall_work` | kernel | 28 | 36 | 34 | 62 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 38 | 17 | 61 | 28 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `kernel::ipc::upcall::deliver` | kernel | 28 | | 54 | 44 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 44 | 48 | 52 | 32 |
| `kernel::sched::mark_dispatched` | kernel | 46 | 18 | 52 | 22 |
| `kernel::sched::commit_blocked` | kernel | 32 | 16 | 49 | 21 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 48 | 45 | 36 | 36 |
| `<kernel::syscall::Snapshot>::read` | kernel | 44 | 44 | 44 | 48 |
| `<kernel::ipc::WaitQueue>::push` | kernel | 40 | 18 | 32 | 20 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 40 | 40 | 40 | 36 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 40 | 31 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 23 | 21 | 38 | 6 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 22 | 27 | 37 | 38 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 37 | 29 | 35 | 28 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 36 | | | |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 36 | 36 | 24 | 25 |
| `kernel::percpu::take_return_work` | kernel | 36 | 18 | 32 | 11 |
| `<kernel::ipc::WaitQueue>::unlink` | kernel | 34 | 20 | 26 | 17 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 34 | 34 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 33 | 31 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 32 | 12 | 24 | 24 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 30 | 24 | 32 | 24 |
| `kernel::arch::current::speculation::index_mask` | kernel | 32 | 32 | 32 | 32 |
| `seraph_enter_from_user` | kernel | 32 | 32 | | |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 28 | 28 | 24 | 24 |
| `kernel::cap::object::release_ref` | kernel | 28 | | 28 | |
| `kernel::percpu::current_scheduler` | kernel | 28 | | 22 | |
| `kernel::syscall::finish_syscall_work::{closure#1}` | kernel | 24 | 24 | 26 | 22 |
| `<kernel::cap::slot_header::HeaderWord>::live` | kernel | 24 | 24 | 24 | 24 |
| `<kernel::sched::run_queue::PerCpuScheduler>::finish_dequeue` | kernel | 20 | 12 | 24 | 12 |
| `<kernel::sched::run_queue::RunQueue>::enqueue_head` | kernel | 24 | 10 | 18 | 10 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | | | 24 | |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 24 | 24 | 12 | 12 |
| `kernel::cap::object::reclaim_deferred_stack` | kernel | 14 | 6 | 24 | 6 |
| `kernel::percpu::per_cpu_ptr` | kernel | 24 | 8 | 18 | |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | 22 | 10 |
| `kernel::sched::preempt_if_outranked` | kernel | 15 | 15 | 24 | 13 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 24 | 16 | 20 | 12 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 8 | 8 | 20 | 22 |
| `kernel::arch::current::gdt::load_iopb` | kernel | 22 | 7 | | |
| `kernel::sched::running_thread_stopped` | kernel | 22 | 22 | 12 | 12 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::NotificationCap>` | kernel | 12 | 12 | 22 | 20 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 12 | 9 | 20 | 12 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 20 | 4 | 16 | 8 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 8 | 12 | 20 | 20 |
| `<kernel::cap::slot_header::HeaderWord>::closing` | kernel | 20 | 4 | 8 | 8 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 16 | 8 | 20 | 20 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 16 | 16 | 20 | 20 |
| `kernel::ipc::upcall::deliver_at_syscall` | kernel | 20 | 10 | 14 | 12 |
| `kernel::sched::requeue_local` | kernel | 11 | 20 | 9 | 17 |
| `kernel::syscall::leave_syscall` | kernel | 20 | 12 | 18 | 10 |
| `<kernel::sched::run_queue::PerCpuScheduler>::idle` | kernel | 17 | 15 | 19 | 15 |
| 135 functions below 19 each |  | 713 | 478 | 744 | 501 |

#### `ktest.cap_create_delete cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 184 | 120 | 252 | 173 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 196 | 196 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 126 | 126 | | |
| `kernel::syscall::cap::sys_cap_delete` | kernel | 63 | 39 | 88 | 65 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 80 | 30 | 60 | 60 |
| `kernel::cap::object::dealloc_object_one` | kernel | 69 | 38 | 79 | 43 |
| `kernel::syscall::dispatch` | kernel | 34 | 48 | 34 | 74 |
| `kernel::syscall::cap::sys_cap_create_notification` | kernel | 60 | 44 | 71 | 63 |
| `kernel::cap::retype::retype_allocate` | kernel | 57 | 33 | 70 | 36 |
| `memset` | kernel | 37 | 37 | 70 | 70 |
| `kernel::syscall::dispatch_cold` | kernel | 60 | 55 | 58 | 55 |
| `<kernel::cap::registry::CSpaceRegistry>::slot` | kernel | 36 | 30 | 33 | 55 |
| `<kernel::cap::registry::CSpaceRegistry>::entry` | kernel | 54 | 19 | 48 | 24 |
| `<kernel::cap::slot::SlotLink>::set` | kernel | 53 | 51 | 52 | 51 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 40 | 40 | 50 | 50 |
| `kernel::cap::retype::retype_free` | kernel | 41 | 24 | 50 | 35 |
| `<kernel::cap::slot_header::SlotHeader>::load` | kernel | 19 | 13 | 42 | 28 |
| `kernel::syscall::pin_checked` | kernel | 40 | 28 | 42 | 37 |
| `kernel::cap::derivation::unlink_node` | kernel | 23 | 17 | 26 | 40 |
| `kernel::arch::current::speculation::index_mask` | kernel | 38 | 38 | 38 | 38 |
| `kernel::cap::derivation::resolve_slot` | kernel | 11 | 23 | 38 | 8 |
| `<kernel::cap::cspace::CSpace>::pop_free_slot` | kernel | 19 | 23 | 30 | 37 |
| `<kernel::cap::cspace::CSpace>::insert_cap` | kernel | 32 | 3 | 36 | 36 |
| `<kernel::cap::registry::CSpaceRegistry>::lookup` | kernel | 36 | 18 | 26 | 16 |
| `<kernel::cap::cspace::CSpace>::free_slot` | kernel | 33 | 27 | 34 | 34 |
| `kernel::cap::derivation::reparent_children` | kernel | 26 | 19 | 27 | 31 |
| `kernel::cap::object::dealloc_object::{closure#0}` | kernel | 1 | 17 | 3 | 31 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 20 | 30 |
| `kernel::ipc::interrupt_all_waiters` | kernel | 17 | 16 | 29 | 30 |
| `kernel::ipc::wait_set::detach_dying_source` | kernel | 18 | 10 | 30 | 2 |
| `kernel::sched::check_lock_hold_preemptible` | kernel | 20 | 10 | 30 | 10 |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 29 | 17 | 28 | 14 |
| `<kernel::cap::object::MemoryObject>::read_lock` | kernel | 18 | 21 | 24 | 28 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 13 | 27 | 12 | 12 |
| `kernel::syscall::dispatch_in_range` | kernel | 26 | 26 | 26 | 26 |
| `<kernel::cap::derivation::DerivationLock>::write_lock` | kernel | 20 | 11 | 25 | 13 |
| `<kernel::cap::slot::SlotLink>::get` | kernel | 24 | 22 | 21 | 13 |
| `<kernel::cap::slot::SlotId>::with_epoch` | kernel | 3 | 9 | 3 | 23 |
| `<kernel::cap::retype::FreedClear>::clear` | kernel | 19 | 22 | 17 | 19 |
| `<kernel::cap::retype::RetypeAllocator>::lock` | kernel | 14 | 15 | 20 | 22 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 19 | 20 | 15 | 17 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>::{closure#0}` | kernel | 10 | 20 | 10 | |
| `kernel::cap::retype::round_to_class` | kernel | 11 | 20 | 10 | 17 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 11 | 8 | 19 | 12 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 10 | 10 | 19 | 19 |
| `<kernel::cap::object::MemoryReadGuard>::acquire` | kernel | 10 | | 18 | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::arch::current::interrupts::are_enabled` | kernel | 18 | 15 | 12 | 10 |
| `kernel::cap::retype::credit_freed` | kernel | 14 | 10 | 18 | 15 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 16 | 8 | 14 | 9 |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 15 | 15 | 10 | 9 |
| `kernel::syscall::cap::resolve_delete_target` | kernel | 9 | 15 | 6 | 8 |
| `<kernel::cap::slot_header::HeaderWord>::generation` | kernel | 10 | 9 | 14 | 13 |
| `kernel::syscall::cap::insert_created::<kernel::cap::slot::NotificationCap>` | kernel | 6 | 3 | 14 | 5 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 11 | 12 | 13 | 8 |
| `kernel::ipc::wait_set::member_source_lock` | kernel | 8 | 13 | 5 | 4 |
| `<kernel::cap::slot_header::SlotHeader>::publish` | kernel | 12 | 3 | 11 | 6 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 12 | 8 | 11 | 10 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 6 | 6 | 9 | 12 |
| `<kernel::syscall::Snapshot>::read` | kernel | 11 | 11 | 11 | 12 |
| `kernel::ipc::wait_set::back_pointer` | kernel | 12 | 1 | 12 | 2 |
| `kernel::mm::frame_map::frames_of` | kernel | 10 | 10 | 11 | 12 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 12 | 8 | 10 | 6 |
| 113 functions below 12 each |  | 386 | 239 | 416 | 276 |

#### `ktest.cap_info_lookup cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 98 | 98 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 63 | 63 | | |
| `kernel::syscall::cap::sys_cap_info` | kernel | 45 | 44 | 44 | 40 |
| `kernel::syscall::pin_checked` | kernel | 40 | 28 | 42 | 37 |
| `kernel::syscall::dispatch` | kernel | 17 | 24 | 17 | 37 |
| `kernel::syscall::dispatch_cold` | kernel | 32 | 29 | 29 | 27 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 21 | 12 | 25 | 13 |
| `kernel::arch::current::speculation::index_mask` | kernel | 11 | 11 | 14 | 14 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 11 | 12 | 13 | 8 |
| `kernel::syscall::dispatch_in_range` | kernel | 13 | 13 | 13 | 13 |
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
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 6 | 5 | 6 | 5 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 6 | 4 | 5 | 3 |
| `<bench::counters::Counters>::read` | ktest | 6 | | 6 | |
| `syscall::arch::current::syscall4` | ktest | 6 | 6 | 2 | 2 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 3 | 3 | 5 | 4 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 5 | 1 | 4 | 2 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 2 | 3 | 5 | 5 |
| `<kernel::cap::slot_header::HeaderWord>::closing` | kernel | 5 | 1 | 2 | 2 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 4 | 2 | 5 | 5 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 4 | 4 | 5 | 5 |
| `kernel::syscall::leave_syscall` | kernel | 5 | 3 | 5 | 3 |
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
| 16 functions below 3 each |  | 18 | 11 | 19 | 9 |

#### `ktest.mem_map_unmap cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 196 | 196 |
| `kernel::syscall::pin_checked` | kernel | 160 | 112 | 168 | 148 |
| `kernel::syscall::mem::sys_mem_map` | kernel | 121 | 119 | 145 | 140 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 126 | 126 | | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 84 | 48 | 100 | 52 |
| `kernel::arch::current::paging::read_entry` | kernel | 80 | 14 | | |
| `kernel::arch::current::paging::rv_walk_or_alloc_pooled` | kernel | | | 63 | 75 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 74 | 72 |
| `kernel::syscall::dispatch` | kernel | 34 | 48 | 34 | 74 |
| `kernel::arch::current::paging::user_walk_or_alloc_pooled` | kernel | 69 | 15 | | |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 64 | 32 | 56 | 39 |
| `boot_protocol::x86_paging::table_index` | kernel | 64 | 36 | | |
| `kernel::syscall::dispatch_cold` | kernel | 63 | 57 | 64 | 60 |
| `kernel::syscall::mem::sys_mem_unmap` | kernel | 52 | 41 | 63 | 56 |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | 20 | 2 | 57 | 21 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 54 | 57 | | |
| `kernel::arch::current::paging::entry` | kernel | 2 | 2 | 55 | 55 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 44 | 48 | 52 | 32 |
| `kernel::arch::current::paging::translate_user_page` | kernel | 27 | 4 | 51 | 15 |
| `<kernel::mm::address_space::AddressSpace>::map_page_pooled` | kernel | 29 | 28 | 49 | 49 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 48 | 26 | 44 | 22 |
| `<kernel::syscall::Snapshot>::read` | kernel | 44 | 44 | 44 | 48 |
| `kernel::arch::current::paging::table_at` | kernel | 33 | | 48 | |
| `boot_protocol::x86_paging::level_shift` | kernel | 43 | 47 | | |
| `kernel::arch::current::paging::names_table` | kernel | 27 | 43 | | |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 40 | 40 | 40 | 36 |
| `kernel::mm::tlb_shootdown::shootdown_range` | kernel | 23 | 26 | 32 | 40 |
| `kernel::arch::current::speculation::index_mask` | kernel | 35 | 36 | 36 | 36 |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 21 | 9 | 35 | 22 |
| `kernel::arch::current::paging::install_user_leaf` | kernel | | | 35 | 35 |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 29 | 27 | 34 | 31 |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 17 | 18 | 33 | 31 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 32 | 12 | 24 | 24 |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 21 | 9 | 31 | 20 |
| `<kernel::mm::address_space::AddressSpace>::unmap_page` | kernel | 26 | 6 | 30 | 30 |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 28 | 28 | 24 | 24 |
| `kernel::cap::object::release_ref` | kernel | 28 | | 28 | 2 |
| `boot_protocol::riscv_paging::vpn_index` | kernel | | | 27 | 18 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 16 | 20 | 26 | 26 |
| `kernel::syscall::dispatch_in_range` | kernel | 26 | 26 | 26 | 26 |
| `<kernel::cap::slot_header::HeaderWord>::live` | kernel | 24 | 24 | 24 | 24 |
| `kernel::syscall::mem::map_piece` | kernel | 19 | 19 | 23 | 20 |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | 15 | 10 | 22 | 4 |
| `<kernel::syscall::mem::FramePins as core::ops::drop::Drop>::drop` | kernel | 22 | 19 | 18 | 20 |
| `<boot_protocol::riscv_paging::PagingMode>::levels` | kernel | | | 4 | 21 |
| `kernel::arch::current::paging::is_user_large_leaf` | kernel | 1 | 1 | 21 | 21 |
| `kernel::arch::current::paging::map_user_page_pooled::{closure#0}` | kernel | 15 | | 21 | 21 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 12 | 12 | 20 | 17 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 20 | 4 | 16 | 8 |
| `<kernel::cap::slot_header::HeaderWord>::closing` | kernel | 20 | 4 | 8 | 8 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 16 | 8 | 20 | 20 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 6 | 6 | 20 | 20 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 16 | 16 | 20 | 20 |
| `kernel::syscall::mem::pin_map_piece` | kernel | 20 | 20 | 16 | 15 |
| `<kernel::syscall::mem::MapSpan>::new` | kernel | 19 | 16 | 14 | 14 |
| `core::ptr::drop_glue::<kernel::syscall::mem::FramePins>` | kernel | 6 | 4 | 17 | 19 |
| `<kernel::arch::current::paging::PageTableEntry>::new_page` | kernel | 18 | 9 | 17 | 14 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 5 | 18 | 3 | 2 |
| `<kernel::syscall::UserFrame>::arg` | kernel | 18 | | 4 | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::mm::user_page_range` | kernel | 16 | 17 | 11 | 11 |
| `<boot_protocol::x86_paging::PagingDepth>::from_levels` | kernel | 16 | | | |
| `<kernel::cap::slot_header::SlotHeader>::exit` | kernel | 16 | 4 | 16 | 8 |
| `kernel::arch::current::paging::direct_map_base` | kernel | 12 | 12 | 16 | 12 |
| `kernel::arch::nospec::mask_span_u64` | kernel | 16 | 16 | 12 | 12 |
| `kernel::percpu::preempt_enable` | kernel | 16 | 2 | 14 | 7 |
| `kernel::syscall::mem::map_permissions` | kernel | 15 | 16 | 8 | 8 |
| `kernel::syscall::mem::promote_range` | kernel | 14 | 4 | 16 | 4 |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `<kernel::cap::object::MemoryObject>::read_lock` | kernel | 9 | 13 | 12 | 15 |
| `<kernel::cpu_mask::MaskSource>::word_except` | kernel | 15 | 14 | 15 | 14 |
| `kernel::arch::current::interrupts::are_enabled` | kernel | 15 | 3 | 10 | 2 |
| `kernel::arch::current::paging::unmap_user_page` | kernel | 5 | 7 | 15 | 12 |
| `kernel::arch::current::paging::user_va_top` | kernel | 15 | 8 | 13 | 15 |
| `kernel::syscall::mem::map_range` | kernel | 15 | 11 | 13 | 10 |
| `kernel::mm::frame_map::lowered` | kernel | 14 | 14 | 9 | 9 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::MemoryCap>` | kernel | 6 | 6 | 14 | 14 |
| 96 functions below 14 each |  | 439 | 361 | 484 | 353 |

#### `ktest.mem_protect_pair va=congruent cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 196 | 196 |
| `kernel::syscall::mem::sys_mem_protect` | kernel | 180 | 170 | 188 | 180 |
| `kernel::syscall::pin_checked` | kernel | 160 | 112 | 168 | 148 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 126 | 126 | | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 84 | 48 | 100 | 52 |
| `kernel::syscall::dispatch` | kernel | 34 | 48 | 34 | 74 |
| `<kernel::mm::address_space::AddressSpace>::protect_page` | kernel | 32 | 36 | 66 | 71 |
| `kernel::syscall::dispatch_cold` | kernel | 60 | 54 | 64 | 60 |
| `kernel::arch::current::paging::protect_user_page` | kernel | 44 | 40 | 58 | 48 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 44 | 48 | 52 | 32 |
| `<kernel::syscall::Snapshot>::read` | kernel | 44 | 44 | 44 | 48 |
| `kernel::arch::current::speculation::index_mask` | kernel | 44 | 44 | 36 | 38 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 40 | 40 | 40 | 36 |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | 40 | 4 | 38 | 14 |
| `kernel::mm::tlb_shootdown::shootdown_range` | kernel | 23 | 26 | 32 | 40 |
| `kernel::arch::current::paging::table_at` | kernel | 34 | | 24 | |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 32 | 12 | 24 | 24 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 32 | 32 |
| `boot_protocol::x86_paging::table_index` | kernel | 30 | 18 | | |
| `kernel::arch::current::paging::names_table` | kernel | 30 | 28 | | |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 28 | 28 | 24 | 24 |
| `kernel::cap::object::release_ref` | kernel | 28 | | 28 | |
| `kernel::arch::current::encoding::protected_leaf` | kernel | | | 26 | 24 |
| `kernel::syscall::dispatch_in_range` | kernel | 26 | 26 | 26 | 26 |
| `<kernel::cap::slot_header::HeaderWord>::live` | kernel | 24 | 24 | 24 | 24 |
| `kernel::arch::current::paging::entry` | kernel | 4 | 8 | 24 | 24 |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | 18 | 6 | 22 | 2 |
| `kernel::arch::current::paging::protected_leaf` | kernel | 21 | 21 | | |
| `<kernel::arch::current::paging::PageTableEntry>::new_page` | kernel | 16 | 20 | 18 | 18 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 6 | 20 | 2 | 2 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 12 | 12 | 20 | 16 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 20 | 4 | 16 | 8 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 8 | 12 | 20 | 20 |
| `<kernel::cap::slot_header::HeaderWord>::closing` | kernel | 20 | 4 | 8 | 8 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 16 | 8 | 20 | 20 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 6 | 6 | 20 | 18 |
| `boot_protocol::x86_paging::level_shift` | kernel | 20 | 16 | | |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 16 | 16 | 20 | 20 |
| `kernel::percpu::preempt_enable` | kernel | 20 | 2 | 18 | 6 |
| `kernel::arch::current::paging::map_rights_superset` | kernel | 12 | 12 | 19 | 19 |
| `<kernel::syscall::UserFrame>::arg` | kernel | 18 | | 4 | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::arch::current::paging::try_promote_napot_64k` | kernel | | | 18 | 6 |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 16 | 16 | 16 | 12 |
| `<kernel::cap::slot_header::SlotHeader>::exit` | kernel | 16 | 4 | 16 | 8 |
| `kernel::arch::current::paging::try_promote_napot_64k::{closure#0}::{closure#0}` | kernel | | | 16 | 16 |
| `kernel::mm::user_page_range` | kernel | 16 | 16 | 10 | 10 |
| `kernel::percpu::preempt_disable` | kernel | 16 | 4 | 16 | 8 |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `<kernel::cpu_mask::MaskSource>::word_except` | kernel | 15 | 14 | 15 | 14 |
| `<kernel::mm::paging::LeafGrant>::admits` | kernel | 14 | 8 | | |
| `kernel::arch::current::paging::is_user_large_leaf` | kernel | 2 | 2 | 14 | 14 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::AddressSpaceCap>` | kernel | 10 | 10 | 14 | 14 |
| `syscall::arch::current::syscall5_continued` | ktest | 14 | 14 | 14 | 14 |
| `kernel::arch::current::paging::classify_user_map` | kernel | 8 | 8 | 13 | 6 |
| `<boot_protocol::riscv_paging::PagingMode>::levels` | kernel | | | 2 | 12 |
| `<kernel::cap::slot::CapabilitySlot>::object` | kernel | 4 | 4 | 12 | 4 |
| `<kernel::cap::slot_header::HeaderWord>::enterable` | kernel | 12 | | 12 | |
| `<kernel::cap::slot_header::HeaderWord>::generation` | kernel | 12 | 12 | 8 | 8 |
| `<kernel::cap::slot_header::HeaderWord>::rights` | kernel | 12 | 12 | 4 | 4 |
| `<kernel::cap::slot_header::SlotHeader>::load` | kernel | 4 | 4 | 8 | 12 |
| `<kernel::cpu_mask::AtomicCpuMask>::fill_would_be_nonempty` | kernel | 12 | 9 | 9 | 6 |
| `<kernel::cpu_mask::AtomicCpuMask>::words` | kernel | 12 | 2 | 8 | 3 |
| `<kernel::syscall::Snapshot>::pin` | kernel | 12 | 8 | 12 | 4 |
| `boot_protocol::riscv_paging::vpn_index` | kernel | | | 12 | 8 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 12 | 8 | 12 | 8 |
| `kernel::arch::current::interrupts::are_enabled` | kernel | 12 | | 8 | |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 8 | 12 |
| `kernel::mm::check_user_base` | kernel | 10 | 10 | 12 | 12 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::MemoryCap>` | kernel | 10 | 10 | 12 | 12 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 12 | 8 | 10 | 6 |
| `<kernel::cpu_mask::MaskSource>::word_except::{closure#0}` | kernel | 6 | 6 | 10 | 10 |
| `kernel::arch::current::paging::entry_mut` | kernel | 6 | 6 | 10 | 10 |
| `kernel::arch::current::paging::try_promote_napot_64k::{closure#0}` | kernel | | | 10 | 10 |
| `kernel::arch::current::paging::user_leaf_grant` | kernel | 6 | 10 | | |
| `kernel::syscall::held_rights_mask` | kernel | 10 | 10 | 6 | 6 |
| `kernel::syscall::leave_syscall` | kernel | 10 | 6 | 10 | 6 |
| 51 functions below 10 each |  | 157 | 146 | 180 | 147 |

#### `ktest.mem_protect_pair va=offset cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 196 | 196 |
| `kernel::syscall::mem::sys_mem_protect` | kernel | 180 | 170 | 188 | 180 |
| `kernel::syscall::pin_checked` | kernel | 160 | 112 | 168 | 148 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 126 | 126 | | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 84 | 48 | 100 | 52 |
| `kernel::syscall::dispatch` | kernel | 34 | 48 | 34 | 74 |
| `<kernel::mm::address_space::AddressSpace>::protect_page` | kernel | 32 | 36 | 66 | 71 |
| `kernel::syscall::dispatch_cold` | kernel | 60 | 54 | 64 | 60 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 44 | 48 | 52 | 32 |
| `<kernel::syscall::Snapshot>::read` | kernel | 44 | 44 | 44 | 48 |
| `kernel::arch::current::paging::protect_user_page` | kernel | 44 | 40 | 46 | 34 |
| `kernel::arch::current::speculation::index_mask` | kernel | 44 | 44 | 36 | 38 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 40 | 40 | 40 | 36 |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | 40 | 4 | 38 | 14 |
| `kernel::mm::tlb_shootdown::shootdown_range` | kernel | 23 | 26 | 32 | 40 |
| `kernel::arch::current::paging::table_at` | kernel | 34 | | 24 | |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 32 | 12 | 24 | 24 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 32 | 32 |
| `boot_protocol::x86_paging::table_index` | kernel | 30 | 18 | | |
| `kernel::arch::current::paging::names_table` | kernel | 30 | 28 | | |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 28 | 28 | 24 | 24 |
| `kernel::cap::object::release_ref` | kernel | 28 | | 28 | |
| `kernel::arch::current::encoding::protected_leaf` | kernel | | | 26 | 24 |
| `kernel::syscall::dispatch_in_range` | kernel | 26 | 26 | 26 | 26 |
| `<kernel::cap::slot_header::HeaderWord>::live` | kernel | 24 | 24 | 24 | 24 |
| `kernel::arch::current::paging::entry` | kernel | 4 | 8 | 24 | 24 |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | 18 | 6 | 22 | 2 |
| `kernel::arch::current::paging::protected_leaf` | kernel | 21 | 21 | | |
| `<kernel::arch::current::paging::PageTableEntry>::new_page` | kernel | 16 | 20 | 18 | 18 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 6 | 20 | 2 | 2 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 12 | 12 | 20 | 16 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 20 | 4 | 16 | 8 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 8 | 12 | 20 | 20 |
| `<kernel::cap::slot_header::HeaderWord>::closing` | kernel | 20 | 4 | 8 | 8 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 16 | 8 | 20 | 20 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 6 | 6 | 20 | 18 |
| `boot_protocol::x86_paging::level_shift` | kernel | 20 | 16 | | |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 16 | 16 | 20 | 20 |
| `kernel::percpu::preempt_enable` | kernel | 20 | 2 | 18 | 6 |
| `kernel::arch::current::paging::map_rights_superset` | kernel | 12 | 12 | 19 | 19 |
| `<kernel::syscall::UserFrame>::arg` | kernel | 18 | | 4 | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 16 | 16 | 16 | 12 |
| `<kernel::cap::slot_header::SlotHeader>::exit` | kernel | 16 | 4 | 16 | 8 |
| `kernel::mm::user_page_range` | kernel | 16 | 16 | 10 | 10 |
| `kernel::percpu::preempt_disable` | kernel | 16 | 4 | 16 | 8 |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `<kernel::cpu_mask::MaskSource>::word_except` | kernel | 15 | 14 | 15 | 14 |
| `<kernel::mm::paging::LeafGrant>::admits` | kernel | 14 | 8 | | |
| `kernel::arch::current::paging::is_user_large_leaf` | kernel | 2 | 2 | 14 | 14 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::AddressSpaceCap>` | kernel | 10 | 10 | 14 | 14 |
| `syscall::arch::current::syscall5_continued` | ktest | 14 | 14 | 14 | 14 |
| `kernel::arch::current::paging::classify_user_map` | kernel | 8 | 8 | 13 | 6 |
| `<boot_protocol::riscv_paging::PagingMode>::levels` | kernel | | | 2 | 12 |
| `<kernel::cap::slot::CapabilitySlot>::object` | kernel | 4 | 4 | 12 | 4 |
| `<kernel::cap::slot_header::HeaderWord>::enterable` | kernel | 12 | | 12 | |
| `<kernel::cap::slot_header::HeaderWord>::generation` | kernel | 12 | 12 | 8 | 8 |
| `<kernel::cap::slot_header::HeaderWord>::rights` | kernel | 12 | 12 | 4 | 4 |
| `<kernel::cap::slot_header::SlotHeader>::load` | kernel | 4 | 4 | 8 | 12 |
| `<kernel::cpu_mask::AtomicCpuMask>::fill_would_be_nonempty` | kernel | 12 | 9 | 9 | 6 |
| `<kernel::cpu_mask::AtomicCpuMask>::words` | kernel | 12 | 2 | 8 | 3 |
| `<kernel::syscall::Snapshot>::pin` | kernel | 12 | 8 | 12 | 4 |
| `boot_protocol::riscv_paging::vpn_index` | kernel | | | 12 | 8 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 12 | 8 | 12 | 8 |
| `kernel::arch::current::interrupts::are_enabled` | kernel | 12 | | 8 | |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 8 | 12 |
| `kernel::mm::check_user_base` | kernel | 10 | 10 | 12 | 12 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::MemoryCap>` | kernel | 10 | 10 | 12 | 12 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 12 | 8 | 10 | 6 |
| `<kernel::cpu_mask::MaskSource>::word_except::{closure#0}` | kernel | 6 | 6 | 10 | 10 |
| `kernel::arch::current::paging::entry_mut` | kernel | 6 | 6 | 10 | 10 |
| `kernel::arch::current::paging::user_leaf_grant` | kernel | 6 | 10 | | |
| `kernel::syscall::held_rights_mask` | kernel | 10 | 10 | 6 | 6 |
| `kernel::syscall::leave_syscall` | kernel | 10 | 6 | 10 | 6 |
| 51 functions below 10 each |  | 157 | 146 | 180 | 147 |

#### `ktest.aspace_harvest_all_accessed pages=32 va=congruent cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::paging::walk_leaf_tables::<(), kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#1}>` | kernel | | | 458 | 375 |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}` | kernel | 224 | 224 | 452 | 422 |
| `kernel::mm::address_space::harvest_bit` | kernel | 416 | 416 | 320 | 320 |
| `kernel::arch::current::paging::walk_leaf_tables::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#1}>` | kernel | | | 393 | 340 |
| `<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}` | kernel | 288 | 288 | 384 | 384 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}::{closure#0}` | kernel | 64 | 64 | 352 | 352 |
| `kernel::arch::current::paging::walk_leaf_slots::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#1}>` | kernel | 317 | 321 | | |
| `kernel::arch::current::paging::walk_leaf_slots::<(), kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#1}>` | kernel | 295 | 312 | | |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}` | kernel | 64 | 64 | 224 | 224 |
| `memset` | kernel | 85 | 85 | 214 | 214 |
| `boot_protocol::x86_paging::table_index` | kernel | 198 | 198 | | |
| `kernel::arch::current::paging::entry_mut` | kernel | | | 192 | 192 |
| `kernel::arch::current::paging::read_user_accessed::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}` | kernel | 128 | 128 | 192 | 160 |
| `kernel::arch::current::paging::napot_group_clearable::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>` | kernel | | | 162 | 160 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 98 | 98 |
| `kernel::arch::current::paging::napot_group` | kernel | | | 96 | 64 |
| `kernel::arch::current::paging::napot_group_accessed::{closure#0}::{closure#0}` | kernel | | | 96 | 96 |
| `kernel::syscall::mem::sys_aspace_harvest` | kernel | 76 | 71 | 83 | 79 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 70 | 70 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 63 | 63 | | |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 60 | |
| `kernel::syscall::pin_checked` | kernel | 40 | 28 | 42 | 37 |
| `kernel::syscall::dispatch` | kernel | 17 | 24 | 17 | 37 |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>` | kernel | 9 | 9 | 35 | 25 |
| `kernel::arch::current::paging::names_table` | kernel | 30 | 34 | | |
| `boot_protocol::x86_paging::next_level_boundary` | kernel | 33 | 30 | | |
| `kernel::arch::current::paging::table_at` | kernel | 32 | | 12 | |
| `boot_protocol::riscv_paging::next_level_boundary` | kernel | | | 30 | 30 |
| `kernel::syscall::dispatch_cold` | kernel | 30 | 27 | 30 | 28 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 21 | 12 | 25 | 13 |
| `__copy_user_words` | kernel | | | 25 | 25 |
| `kernel::arch::current::paging::entry` | kernel | 15 | 18 | 24 | 21 |
| 88 functions below 22 each |  | 399 | 305 | 423 | 335 |

#### `ktest.aspace_harvest_none_accessed pages=32 va=congruent cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::paging::napot_group_accessed::{closure#0}::{closure#0}` | kernel | | | 1536 | 1536 |
| `kernel::arch::current::paging::walk_leaf_tables::<(), kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#1}>` | kernel | | | 458 | 325 |
| `kernel::arch::current::paging::walk_leaf_tables::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#1}>` | kernel | | | 393 | 340 |
| `kernel::arch::current::paging::walk_leaf_slots::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#1}>` | kernel | 317 | 321 | | |
| `kernel::arch::current::paging::walk_leaf_slots::<(), kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#1}>` | kernel | 295 | 312 | | |
| `memset` | kernel | 85 | 85 | 214 | 214 |
| `boot_protocol::x86_paging::table_index` | kernel | 198 | 198 | | |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}` | kernel | 64 | 64 | 192 | 192 |
| `kernel::arch::current::paging::entry_mut` | kernel | | | 192 | 192 |
| `kernel::arch::current::paging::read_user_accessed::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}` | kernel | 128 | 128 | 192 | 160 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}::{closure#0}` | kernel | 64 | 64 | 160 | 160 |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}` | kernel | 160 | 160 | 96 | 96 |
| `kernel::mm::address_space::harvest_bit` | kernel | 160 | 160 | 96 | 96 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 98 | 98 |
| `kernel::arch::current::paging::napot_group` | kernel | | | 96 | 64 |
| `kernel::syscall::mem::sys_aspace_harvest` | kernel | 76 | 71 | 83 | 79 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 70 | 70 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 63 | 63 | | |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 60 | |
| `kernel::syscall::pin_checked` | kernel | 40 | 28 | 42 | 37 |
| `kernel::syscall::dispatch` | kernel | 17 | 24 | 17 | 37 |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>` | kernel | 9 | 9 | 35 | 25 |
| `kernel::arch::current::paging::names_table` | kernel | 30 | 34 | | |
| `boot_protocol::x86_paging::next_level_boundary` | kernel | 33 | 30 | | |
| `kernel::arch::current::paging::table_at` | kernel | 32 | | 12 | |
| `boot_protocol::riscv_paging::next_level_boundary` | kernel | | | 30 | 30 |
| `kernel::syscall::dispatch_cold` | kernel | 30 | 27 | 30 | 28 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 21 | 12 | 25 | 13 |
| `__copy_user_words` | kernel | | | 25 | 25 |
| `kernel::arch::current::paging::entry` | kernel | 15 | 18 | 24 | 21 |
| 88 functions below 22 each |  | 399 | 305 | 423 | 335 |

#### `ktest.aspace_harvest_all_accessed pages=32 va=offset cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::paging::walk_leaf_tables::<(), kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#1}>` | kernel | | | 458 | 325 |
| `kernel::mm::address_space::harvest_bit` | kernel | 416 | 416 | 288 | 288 |
| `kernel::arch::current::paging::walk_leaf_tables::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#1}>` | kernel | | | 393 | 340 |
| `<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}` | kernel | 288 | 288 | 384 | 384 |
| `kernel::arch::current::paging::walk_leaf_slots::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#1}>` | kernel | 317 | 321 | | |
| `kernel::arch::current::paging::walk_leaf_slots::<(), kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#1}>` | kernel | 295 | 312 | | |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}` | kernel | 224 | 224 | 160 | 160 |
| `memset` | kernel | 85 | 85 | 214 | 214 |
| `boot_protocol::x86_paging::table_index` | kernel | 198 | 198 | | |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}` | kernel | 64 | 64 | 192 | 192 |
| `kernel::arch::current::paging::entry_mut` | kernel | | | 192 | 192 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}::{closure#0}` | kernel | 64 | 64 | 160 | 160 |
| `kernel::arch::current::paging::read_user_accessed::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}` | kernel | 128 | 128 | 96 | 96 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 98 | 98 |
| `kernel::syscall::mem::sys_aspace_harvest` | kernel | 76 | 71 | 83 | 79 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 70 | 70 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 63 | 63 | | |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 60 | |
| `kernel::syscall::pin_checked` | kernel | 40 | 28 | 42 | 37 |
| `kernel::syscall::dispatch` | kernel | 17 | 24 | 17 | 37 |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>` | kernel | 9 | 9 | 35 | 25 |
| `kernel::arch::current::paging::names_table` | kernel | 30 | 34 | | |
| `boot_protocol::x86_paging::next_level_boundary` | kernel | 33 | 30 | | |
| `kernel::arch::current::paging::table_at` | kernel | 32 | | 12 | |
| `boot_protocol::riscv_paging::next_level_boundary` | kernel | | | 30 | 30 |
| `kernel::syscall::dispatch_cold` | kernel | 30 | 27 | 30 | 28 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 21 | 12 | 25 | 13 |
| `__copy_user_words` | kernel | | | 25 | 25 |
| `kernel::arch::current::paging::entry` | kernel | 15 | 18 | 24 | 21 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 6 | 6 | 20 | 19 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed` | kernel | 16 | 17 | 19 | 18 |
| `<kernel::mm::address_space::AddressSpace>::read_accessed` | kernel | 15 | 16 | 17 | 18 |
| 85 functions below 17 each |  | 362 | 266 | 367 | 280 |

#### `ktest.aspace_harvest_none_accessed pages=32 va=offset cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::paging::walk_leaf_tables::<(), kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#1}>` | kernel | | | 458 | 325 |
| `kernel::arch::current::paging::walk_leaf_tables::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#1}>` | kernel | | | 393 | 340 |
| `kernel::arch::current::paging::walk_leaf_slots::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::read_user_accessed<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#1}>` | kernel | 317 | 321 | | |
| `kernel::arch::current::paging::walk_leaf_slots::<(), kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}, kernel::arch::current::paging::clear_user_accessed<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#1}>` | kernel | 295 | 312 | | |
| `memset` | kernel | 85 | 85 | 214 | 214 |
| `boot_protocol::x86_paging::table_index` | kernel | 198 | 198 | | |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}` | kernel | 64 | 64 | 192 | 192 |
| `kernel::arch::current::paging::entry_mut` | kernel | | | 192 | 192 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}::{closure#0}` | kernel | 64 | 64 | 160 | 160 |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>::{closure#0}` | kernel | 160 | 160 | 96 | 96 |
| `kernel::arch::current::paging::read_user_accessed::<<kernel::mm::address_space::AddressSpace>::read_accessed::{closure#0}>::{closure#0}` | kernel | 128 | 128 | 160 | 160 |
| `kernel::mm::address_space::harvest_bit` | kernel | 160 | 160 | 96 | 96 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 98 | 98 |
| `kernel::syscall::mem::sys_aspace_harvest` | kernel | 76 | 71 | 83 | 79 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 70 | 70 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 63 | 63 | | |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 60 | |
| `kernel::syscall::pin_checked` | kernel | 40 | 28 | 42 | 37 |
| `kernel::syscall::dispatch` | kernel | 17 | 24 | 17 | 37 |
| `kernel::arch::current::paging::clear_user_accessed::<<kernel::mm::address_space::AddressSpace>::clear_accessed::{closure#0}>` | kernel | 9 | 9 | 35 | 25 |
| `kernel::arch::current::paging::names_table` | kernel | 30 | 34 | | |
| `boot_protocol::x86_paging::next_level_boundary` | kernel | 33 | 30 | | |
| `kernel::arch::current::paging::table_at` | kernel | 32 | | 12 | |
| `boot_protocol::riscv_paging::next_level_boundary` | kernel | | | 30 | 30 |
| `kernel::syscall::dispatch_cold` | kernel | 30 | 27 | 30 | 28 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 21 | 12 | 25 | 13 |
| `__copy_user_words` | kernel | | | 25 | 25 |
| `kernel::arch::current::paging::entry` | kernel | 15 | 18 | 24 | 21 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 6 | 6 | 20 | 19 |
| `<kernel::mm::address_space::AddressSpace>::clear_accessed` | kernel | 16 | 17 | 19 | 18 |
| `<kernel::mm::address_space::AddressSpace>::read_accessed` | kernel | 15 | 16 | 17 | 18 |
| `kernel::percpu::preempt_enable` | kernel | 16 | 2 | 14 | 6 |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 12 | 12 | 15 | 15 |
| `kernel::arch::current::speculation::index_mask` | kernel | 14 | 15 | 14 | 14 |
| `kernel::arch::current::paging::is_user_large_leaf` | kernel | | | 14 | 14 |
| 81 functions below 14 each |  | 320 | 237 | 310 | 231 |

#### `ktest.fault_round_trip placement=same leg=delivery cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 764 | |
| `memset` | ktest | 85 | 85 | 214 | 214 |
| `memcpy` | ktest | 187 | | 6 | |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 116 | 76 | 132 | 87 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 98 | 98 |
| `compiler_builtins::mem::memcpy` | kernel | | | 94 | 91 |
| `<ipc::IpcMessage>::from_delivery` | ktest | 74 | | 77 | |
| `ipc::ipc_reply_recv` | ktest | 16 | 24 | 16 | 57 |
| `memcpy` | kernel | 56 | 56 | 6 | 6 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 41 | 33 | 53 | 43 |
| `kernel::ipc::fault::deliver_once` | kernel | 46 | 45 | 50 | 39 |
| `kernel::sched::commit_blocked` | kernel | 32 | 15 | 49 | 17 |
| `kernel::arch::current::context::switch` | kernel | 46 | 46 | 37 | 37 |
| `kernel::ipc::fault::dispatch` | kernel | 16 | 12 | 43 | 26 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `kernel::arch::current::idt::isr_page_fault` | kernel | 40 | 40 | | |
| `kernel::arch::current::paging::read_entry` | kernel | 40 | 8 | | |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 15 | 14 | 37 | 10 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 36 | 22 | 34 | 20 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 20 | 15 | 35 | 34 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 34 | 34 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 17 | 17 | 34 | 14 |
| `kernel::syscall::finish_syscall_work` | kernel | 14 | 18 | 17 | 31 |
| `kernel::sched::run_return_work::<kernel::syscall::finish_syscall_work::{closure#0}, kernel::syscall::finish_syscall_work::{closure#1}>` | kernel | 18 | 7 | 30 | 13 |
| `kernel::sched::wake_linking::<0>` | kernel | 19 | 9 | 30 | 14 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 29 | 29 | | |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 28 | 25 | 21 | 19 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 27 | 26 | | |
| `kernel::ipc::upcall::deliver` | kernel | 14 | | 27 | 22 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 15 | 19 | 26 | 24 |
| `kernel::ipc::message::copy_leading` | kernel | 26 | 10 | 21 | 14 |
| `kernel::sched::mark_dispatched` | kernel | 23 | 9 | 26 | 11 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 24 | 21 | 15 | 14 |
| `kernel::arch::current::paging::user_fault_is_spurious` | kernel | | | 24 | 8 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 22 | 17 |
| `kernel::ipc::fault::class_of_kind` | kernel | 22 | 15 | 8 | 12 |
| `kernel::arch::current::interrupts::handle_trap` | kernel | | | 18 | 20 |
| `kernel::percpu::current_scheduler` | kernel | 20 | | 16 | |
| `kernel::syscall::ipc::deliver_received` | kernel | 17 | 7 | 20 | 8 |
| `<kernel::arch::current::trap_frame::TrapFrame>::set_msg_regs` | kernel | 19 | 16 | 19 | 16 |
| `kernel::arch::current::interrupts::trap_dispatch` | kernel | | | 17 | 19 |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | | | 19 | 7 |
| `ktest::bench::fault::serve_faults` | ktest | 19 | 16 | 15 | 18 |
| `<kernel::ipc::message::Message>::caps` | kernel | 18 | 15 | 18 | 15 |
| `<kernel::ipc::message::Message>::data` | kernel | 18 | 12 | 12 | 13 |
| `kernel::sched::lock_for_wake` | kernel | 12 | 6 | 18 | 11 |
| `ktest::bench::fault::resume_and_recv` | ktest | 18 | 13 | 15 | 14 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 17 | 13 | 16 | 13 |
| `boot_protocol::x86_paging::table_index` | kernel | 17 | 9 | | |
| `kernel::arch::current::fpu::restore_v_from` | kernel | | | 17 | 17 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 8 | 9 | 17 | 15 |
| `kernel::syscall::ipc::deliver_message` | kernel | 8 | 16 | 12 | 17 |
| `kernel::syscall::ipc::sys_ipc_reply_recv` | kernel | | 1 | 17 | |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 16 | 16 |
| `kernel::arch::current::interrupts::page_fault_access` | kernel | | | 15 | 15 |
| `kernel::arch::current::paging::names_table` | kernel | 6 | 15 | | |
| `kernel::sched::link_woken_at::<0, false>` | kernel | 12 | 12 | 15 | 10 |
| `kernel::sched::schedule_passing` | kernel | 8 | 8 | 15 | 15 |
| `kernel::syscall::dispatch` | kernel | 8 | 8 | 5 | 15 |
| `kernel::syscall::ipc::deliver_after_park` | kernel | 13 | 1 | 15 | 1 |
| 185 functions below 15 each |  | 702 | 470 | 686 | 459 |

#### `ktest.fault_round_trip placement=same leg=handler cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::syscall::mem::sys_mem_map` | kernel | 121 | 119 | 145 | 140 |
| `kernel::syscall::pin_checked` | kernel | 120 | 84 | 126 | 111 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 98 | 98 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 63 | 36 | 75 | 39 |
| `kernel::arch::current::paging::rv_walk_or_alloc_pooled` | kernel | | | 63 | 75 |
| `kernel::arch::current::paging::user_walk_or_alloc_pooled` | kernel | 69 | 15 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 63 | 63 | | |
| `<kernel::mm::address_space::AddressSpace>::map_page_pooled` | kernel | 29 | 28 | 49 | 49 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 48 | 24 | 42 | 28 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 42 | 40 |
| `kernel::arch::current::paging::read_entry` | kernel | 40 | 7 | | |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 33 | 36 | 39 | 24 |
| `kernel::syscall::dispatch` | kernel | 17 | 24 | 17 | 37 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 36 | 19 | 33 | 17 |
| `<kernel::syscall::Snapshot>::read` | kernel | 33 | 33 | 33 | 36 |
| `boot_protocol::x86_paging::table_index` | kernel | 35 | 21 | | |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 29 | 27 | 34 | 31 |
| `kernel::arch::current::paging::install_user_leaf` | kernel | | | 33 | 33 |
| `kernel::syscall::dispatch_cold` | kernel | 30 | 27 | 32 | 30 |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 21 | 9 | 31 | 20 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 27 | 31 | | |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 30 | 30 | 30 | 27 |
| `boot_protocol::x86_paging::level_shift` | kernel | 24 | 30 | | |
| `kernel::arch::current::speculation::index_mask` | kernel | 25 | 26 | 26 | 26 |
| `kernel::arch::current::paging::entry` | kernel | | | 25 | 25 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 24 | 9 | 18 | 18 |
| `kernel::arch::current::paging::table_at` | kernel | 16 | | 24 | |
| `kernel::arch::current::paging::translate_user_page` | kernel | 12 | 2 | 24 | 6 |
| `kernel::syscall::mem::map_piece` | kernel | 19 | 19 | 23 | 20 |
| `<kernel::syscall::mem::FramePins as core::ops::drop::Drop>::drop` | kernel | 22 | 19 | 18 | 20 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 14 | 17 | 21 | 21 |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 21 | 21 | 18 | 18 |
| `kernel::arch::current::paging::map_user_page_pooled::{closure#0}` | kernel | 15 | | 21 | 21 |
| `kernel::cap::object::release_ref` | kernel | 21 | | 21 | |
| `kernel::syscall::mem::pin_map_piece` | kernel | 20 | 20 | 16 | 15 |
| `<kernel::syscall::mem::MapSpan>::new` | kernel | 19 | 16 | 14 | 14 |
| `core::ptr::drop_glue::<kernel::syscall::mem::FramePins>` | kernel | 6 | 4 | 17 | 19 |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | | | 19 | 7 |
| `<kernel::arch::current::paging::PageTableEntry>::new_page` | kernel | 18 | 9 | 17 | 14 |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 9 | 9 | 18 | 18 |
| `<kernel::cap::slot_header::HeaderWord>::live` | kernel | 18 | 18 | 18 | 18 |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 11 | 4 | 17 | 10 |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | 10 | 10 | 16 | 4 |
| `kernel::syscall::mem::map_permissions` | kernel | 15 | 16 | 8 | 8 |
| `kernel::syscall::mem::promote_range` | kernel | 14 | 4 | 16 | 4 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 9 | 9 | 15 | 12 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 15 | 3 | 12 | 6 |
| `<kernel::cap::object::MemoryObject>::read_lock` | kernel | 9 | 13 | 12 | 15 |
| `<kernel::cap::slot_header::HeaderWord>::closing` | kernel | 15 | 3 | 6 | 6 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 12 | 6 | 15 | 15 |
| `boot_protocol::riscv_paging::vpn_index` | kernel | | | 15 | 10 |
| `kernel::arch::current::paging::names_table` | kernel | 6 | 15 | | |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 12 | 12 | 15 | 15 |
| `kernel::syscall::mem::map_range` | kernel | 15 | 11 | 13 | 10 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::MemoryCap>` | kernel | 6 | 6 | 14 | 14 |
| `kernel::syscall::dispatch_in_range` | kernel | 13 | 13 | 13 | 13 |
| `<bench::stats::Samples>::record` | ktest | 10 | 10 | 13 | 13 |
| `<kernel::cap::slot_header::SlotHeader>::exit` | kernel | 12 | 3 | 12 | 6 |
| `kernel::arch::current::interrupts::are_enabled` | kernel | 12 | 3 | 8 | 2 |
| `kernel::arch::current::paging::map_user_page_pooled` | kernel | 8 | 6 | 12 | 8 |
| `kernel::arch::current::paging::user_va_top` | kernel | 12 | 5 | 9 | 11 |
| `kernel::arch::nospec::mask_span_u64` | kernel | 12 | 12 | 9 | 9 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 3 | 3 | 10 | 10 |
| `kernel::arch::current::paging::descend_alloc::<kernel::arch::current::paging::map_user_page_pooled::{closure#0}>` | kernel | 9 | 4 | 10 | 4 |
| `kernel::arch::current::paging::new_user_leaf` | kernel | 9 | 10 | | |
| `ktest::bench::fault::serve_faults` | ktest | 10 | 7 | 2 | 2 |
| `<boot_protocol::riscv_paging::PagingMode>::levels` | kernel | | | 2 | 9 |
| `<kernel::cap::object::MemoryReadGuard>::acquire` | kernel | 5 | | 9 | |
| `<kernel::cap::slot::CapabilitySlot>::object` | kernel | 3 | 3 | 9 | 3 |
| `<kernel::cap::slot_header::HeaderWord>::enterable` | kernel | 9 | | 9 | |
| `<kernel::cap::slot_header::HeaderWord>::generation` | kernel | 9 | 9 | 6 | 6 |
| `<kernel::cap::slot_header::HeaderWord>::rights` | kernel | 9 | 9 | 3 | 3 |
| `<kernel::cap::slot_header::SlotHeader>::load` | kernel | 3 | 3 | 6 | 9 |
| `<kernel::syscall::Snapshot>::pin` | kernel | 9 | 6 | 9 | 3 |
| `<kernel::syscall::UserFrame>::arg` | kernel | 9 | | 2 | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 9 | | | |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 6 | 9 |
| `kernel::mm::frame_map::lowered` | kernel | 9 | 9 | 6 | 6 |
| `kernel::mm::frame_map::raised` | kernel | 9 | 9 | 6 | 6 |
| `kernel::syscall::mem::caller_cspace` | kernel | 9 | 7 | 7 | 5 |
| `syscall::arch::current::syscall6_continued` | ktest | 9 | 9 | 8 | 8 |
| 72 functions below 9 each |  | 200 | 182 | 199 | 150 |

#### `ktest.fault_round_trip placement=same leg=resume cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `memset` | ktest | 93 | | 239 | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 89 | 65 | 97 | 71 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 49 | 34 | 72 | 33 |
| `kernel::sched::commit_blocked` | kernel | 32 | 16 | 49 | 20 |
| `kernel::arch::current::context::switch` | kernel | 46 | 46 | 37 | 37 |
| `kernel::sched::wake_passing` | kernel | 24 | 15 | 46 | 19 |
| `kernel::syscall::pin_checked` | kernel | 40 | 28 | 42 | 37 |
| `kernel::syscall::ipc::sys_ipc_reply_recv` | kernel | 30 | 31 | 41 | 28 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `kernel::arch::current::idt::isr_page_fault` | kernel | 40 | 40 | | |
| `<ipc::IpcMessage>::stage_send` | ktest | 37 | | 35 | |
| `kernel::arch::current::cpu::current_cpu` | kernel | 15 | 14 | 35 | 10 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 34 | 34 | | |
| `kernel::sched::flip_passed` | kernel | 20 | 14 | 34 | 20 |
| `kernel::ipc::fault::dispatch` | kernel | 18 | 17 | 32 | 31 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 25 | 30 | 16 | 17 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 27 | 27 | 21 | 21 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 17 | 17 | 27 | 25 |
| `kernel::sched::mark_dispatched` | kernel | 23 | 9 | 26 | 11 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 21 | 12 | 25 | 13 |
| `<kernel::syscall::ipc::KernelReply as kernel::syscall::ipc::ReplyFinish>::deposit_fault` | kernel | 21 | 20 | 22 | 24 |
| `kernel::ipc::endpoint::endpoint_recv` | kernel | 18 | 10 | 22 | 18 |
| `kernel::ipc::recv_park::hint_of` | kernel | 21 | 21 | 20 | 20 |
| `kernel::ipc::endpoint::endpoint_reply` | kernel | 20 | 7 | 8 | 8 |
| `kernel::sched::turn::take_back` | kernel | 19 | 3 | 19 | 4 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 18 | 14 |
| `kernel::sched::lock_for_wake` | kernel | 12 | 6 | 18 | 11 |
| `<kernel::ipc::recv_park::RecvParkTable>::publish` | kernel | 17 | 5 | 17 | 5 |
| `kernel::sched::passes::<kernel::sched::KernelWake>` | kernel | 13 | 2 | 17 | 1 |
| `kernel::syscall::dispatch` | kernel | 4 | 11 | 7 | 17 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 8 | 9 | 16 | 16 |
| `kernel::arch::current::interrupts::trap_dispatch` | kernel | | | 10 | 16 |
| `ktest::bench::fault::serve_faults` | ktest | 16 | 16 | 13 | 15 |
| `<kernel::sched::KernelWake as kernel::sched::WakeView>::outranks_waker` | kernel | 15 | 4 | 10 | 3 |
| `kernel::sched::schedule` | kernel | 8 | 8 | 15 | 15 |
| `kernel::sched::schedule_passing` | kernel | | | 15 | 15 |
| `kernel::syscall::ipc::preallocate_receive` | kernel | 6 | | 15 | 4 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | | | 14 | |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 14 | 14 | 7 | 7 |
| `kernel::ipc::endpoint::release_unreplied_caller` | kernel | 14 | 4 | 14 | 4 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 11 | 12 | 13 | 8 |
| `<bench::stats::Samples>::record` | ktest | 13 | 12 | 12 | 10 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 5 | 5 | 11 | 12 |
| `<kernel::syscall::Snapshot>::read` | kernel | 11 | 11 | 11 | 12 |
| `kernel::percpu::per_cpu_ptr` | kernel | 12 | 4 | 9 | |
| `kernel::sched::last_non_idle_tick` | kernel | 12 | 6 | 11 | 5 |
| `kernel::syscall::dispatch_in_range` | kernel | 11 | 10 | 12 | 11 |
| `ktest::bench::fault::resume_and_recv` | ktest | 11 | 9 | 8 | 12 |
| `syscall::arch::current::syscall_ipc_reply_recv` | ktest | 6 | 12 | 6 | 12 |
| `<kernel::ipc::recv_park::RecvParkTable>::choose` | kernel | 11 | 4 | 9 | 3 |
| `kernel::sched::place_wake_of::<true, kernel::sched::KernelWake>` | kernel | 11 | 6 | 10 | 6 |
| `kernel::syscall::ipc::deposit_reply` | kernel | 11 | 7 | 6 | 6 |
| `kernel::syscall::ipc::receive_on` | kernel | 11 | 11 | 8 | 4 |
| `<kernel::sched::run_queue::PerCpuScheduler>::current` | kernel | 2 | 2 | 10 | 2 |
| `<kernel::sched::run_queue::PerCpuScheduler>::idle` | kernel | 8 | 7 | 10 | 8 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 10 | 10 | 10 | 9 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::percpu::PerCpuData, 96>` | kernel | 10 | 3 | 3 | 3 |
| `kernel::arch::current::idt::page_fault_handler` | kernel | 10 | 8 | | |
| `kernel::ipc::fault::deliver_once` | kernel | 10 | 1 | 10 | 1 |
| `kernel::percpu::this_cpu_recv_parked` | kernel | 10 | | 7 | |
| `kernel::sched::turn::lender_tag` | kernel | 4 | 3 | 10 | 6 |
| `kernel::syscall::ipc::finish_reply::<kernel::syscall::ipc::KernelReply>` | kernel | 9 | 10 | 8 | 8 |
| `kernel::syscall::ipc::reply_to_fault` | kernel | 10 | 9 | 10 | 10 |
| `<kernel::ipc::recv_park::RecvParkTable>::cpu` | kernel | 8 | 9 | 6 | 7 |
| `<kernel::sched::WakeLink as core::cmp::PartialEq>::eq` | kernel | 9 | 1 | 2 | 1 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 9 | | | |
| `kernel::arch::current::fpu::switch_out_save` | kernel | 9 | 7 | 9 | 9 |
| `kernel::arch::current::gdt::load_iopb` | kernel | 9 | 2 | | |
| `kernel::sched::idle_wake_for` | kernel | 8 | | 9 | |
| `kernel::sched::scheduler_ptr` | kernel | 6 | 2 | 9 | 5 |
| `kernel::syscall::thread::upcall_may_cancel` | kernel | 9 | 5 | 7 | 4 |
| 144 functions below 9 each |  | 398 | 253 | 358 | 244 |

#### `ktest.fault_round_trip placement=same leg=total cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | ktest | | | 764 | |
| `memset` | ktest | 178 | 85 | 453 | 214 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 293 | 293 |
| `memcpy` | ktest | 187 | | 6 | |
| `kernel::syscall::pin_checked` | kernel | 160 | 112 | 168 | 148 |
| `kernel::syscall::mem::sys_mem_map` | kernel | 121 | 119 | 145 | 140 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 116 | 76 | 133 | 88 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 126 | 126 | | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 84 | 48 | 100 | 52 |
| `kernel::sched::commit_blocked` | kernel | 64 | 31 | 98 | 37 |
| `kernel::sched::schedule_dispatch::<true>` | kernel | 90 | 66 | 98 | 72 |
| `compiler_builtins::mem::memcpy` | kernel | | | 94 | 91 |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `kernel::arch::current::idt::isr_page_fault` | kernel | 80 | 80 | | |
| `kernel::arch::current::paging::read_entry` | kernel | 80 | 15 | | |
| `<ipc::IpcMessage>::from_delivery` | ktest | 74 | | 77 | |
| `kernel::arch::current::paging::rv_walk_or_alloc_pooled` | kernel | | | 63 | 75 |
| `kernel::ipc::fault::dispatch` | kernel | 34 | 29 | 75 | 57 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 30 | 28 | 72 | 20 |
| `kernel::ipc::endpoint::park_in_slot` | kernel | 49 | 34 | 72 | 33 |
| `kernel::arch::current::paging::user_walk_or_alloc_pooled` | kernel | 69 | 15 | | |
| `kernel::syscall::dispatch` | kernel | 29 | 43 | 29 | 69 |
| `kernel::ipc::fault::deliver_once` | kernel | 56 | 46 | 60 | 40 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 58 | 56 |
| `kernel::syscall::ipc::sys_ipc_reply_recv` | kernel | 30 | 32 | 58 | 28 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 54 | 57 | | |
| `ipc::ipc_reply_recv` | ktest | 16 | 24 | 16 | 57 |
| `memcpy` | kernel | 56 | 56 | 6 | 6 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 55 | 52 | 42 | 40 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 32 | 36 | 53 | 49 |
| `kernel::ipc::endpoint::endpoint_call` | kernel | 41 | 33 | 53 | 43 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 44 | 48 | 52 | 32 |
| `boot_protocol::x86_paging::table_index` | kernel | 52 | 30 | | |
| `kernel::sched::mark_dispatched` | kernel | 46 | 18 | 52 | 22 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 49 | 51 | 31 | 31 |
| `<kernel::mm::address_space::AddressSpace>::map_page_pooled` | kernel | 29 | 28 | 49 | 49 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 48 | 24 | 42 | 28 |
| `<kernel::syscall::Snapshot>::read` | kernel | 44 | 44 | 44 | 48 |
| `kernel::sched::wake_passing` | kernel | 24 | 15 | 46 | 19 |
| `ktest::bench::fault::serve_faults` | ktest | 45 | 39 | 30 | 35 |
| `kernel::ipc::endpoint::bind_server` | kernel | 38 | 21 | 42 | 27 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 40 | 40 | 40 | 36 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 40 | 31 |
| `boot_protocol::x86_paging::level_shift` | kernel | 33 | 39 | | |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | | | 38 | 14 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 37 | 23 | 34 | 20 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 37 | 7 | 34 | 8 |
| `<ipc::IpcMessage>::stage_send` | ktest | 37 | | 35 | |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 36 | 19 | 33 | 17 |
| `kernel::arch::current::paging::table_at` | kernel | 16 | | 36 | |
| `kernel::sched::lock_for_wake` | kernel | 24 | 12 | 36 | 22 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 20 | 15 | 35 | 34 |
| `kernel::arch::current::interrupts::trap_dispatch` | kernel | | | 27 | 35 |
| `kernel::cap::object::release_ref` | kernel | 35 | | 35 | |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 29 | 27 | 34 | 31 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 34 | 34 |
| `kernel::arch::current::speculation::index_mask` | kernel | 33 | 34 | 34 | 34 |
| `kernel::sched::enqueue_and_wake_at` | kernel | 17 | 17 | 34 | 14 |
| `kernel::sched::flip_passed` | kernel | 20 | 14 | 34 | 20 |
| 350 functions below 34 each |  | 2618 | 1787 | 2759 | 2036 |

#### `ktest.thread_lifecycle cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `memset` | kernel | 7139 | 7097 | 21349 | 21349 |
| `kernel::arch::current::cpu::fill_words` | kernel | 2051 | 2051 | 2584 | 2566 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 1883 | 1176 | 2386 | 1948 |
| `<kernel::cap::cspace::CSpace>::grow` | kernel | 2257 | 1813 | 2281 | 1828 |
| `kernel::stack_depth::lowest_written::<kernel::stack_depth::used_bytes::{closure#0}>` | kernel | 1774 | 964 | 1394 | 1519 |
| `kernel::stack_depth::used_bytes::{closure#0}` | kernel | 1580 | | 1714 | 316 |
| `<kernel::cap::registry::CSpaceRegistry>::entry` | kernel | 1386 | 420 | 1232 | 459 |
| `kernel::cap::derivation::resolve_slot` | kernel | 289 | 665 | 1254 | 203 |
| `<kernel::cap::registry::CSpaceRegistry>::slot` | kernel | 924 | 499 | 847 | 482 |
| `<kernel::cap::slot::SlotLink>::set` | kernel | 828 | 882 | 884 | 883 |
| `<kernel::cap::registry::CSpaceRegistry>::lookup` | kernel | 817 | 594 | 858 | 529 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 837 | 837 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 792 | 301 | 594 | 594 |
| `kernel::cap::drain::drain_batch` | kernel | 660 | 654 | 547 | 538 |
| `kernel::cap::cspace::fill_sentinel::<kernel::cap::cspace::CSpacePage, 128>` | kernel | 448 | 177 | 641 | 385 |
| `kernel::cap::drain::examine` | kernel | 565 | 392 | 397 | 393 |
| `kernel::syscall::pin_checked` | kernel | 520 | 364 | 546 | 481 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 538 | 538 | | |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 396 | 395 | 495 | 495 |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 492 | 351 | 423 | 218 |
| `<kernel::cap::slot_header::SlotHeader>::load` | kernel | 232 | 159 | 473 | 392 |
| `kernel::cap::arena::sort_list::<kernel::cap::object::ArenaPage, kernel::cap::object::free_donation_group::{closure#1}, kernel::cap::object::free_donation_group::{closure#2}, kernel::cap::object::free_donation_group::{closure#3}, kernel::cap::object::free_donation_group::{closure#0}>` | kernel | 417 | 392 | 298 | 325 |
| `kernel::arch::current::speculation::index_mask` | kernel | 350 | 350 | 350 | 350 |
| `kernel::cap::cspace::fill_sentinel::<kernel::cap::cspace::DirPage<kernel::cap::cspace::CSpacePage>, 64>` | kernel | 224 | 88 | 320 | 194 |
| `kernel::cap::cspace::fill_sentinel::<kernel::cap::cspace::DirPage<kernel::cap::cspace::DirPage<kernel::cap::cspace::CSpacePage>>, 63>` | kernel | 256 | 90 | 315 | 191 |
| `kernel::stack_depth::lowest_written::<kernel::stack_depth::used_bytes::{closure#0}>::{closure#0}` | kernel | 241 | 308 | | |
| `kernel::syscall::dispatch` | kernel | 135 | 198 | 138 | 308 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 198 | 297 |
| `<kernel::cap::cspace::CSpace>::for_each_object_by_leaf::<kernel::cap::object::dealloc_object_one::{closure#5}, kernel::cap::object::dealloc_object_one::{closure#4}>` | kernel | 268 | 261 | 296 | 233 |
| `kernel::syscall::cap::sys_cap_create_thread` | kernel | 264 | 230 | 296 | 250 |
| `kernel::sched::schedule_dispatch::<false>` | kernel | 252 | 165 | 284 | 192 |
| 569 functions below 283 each |  | 11184 | 7920 | 12426 | 8444 |

#### `ktest.context_switch_pair cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::sched::schedule_dispatch::<false>` | kernel | 270 | 178 | 304 | 210 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 196 | 196 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 126 | 126 | | |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | 74 | 74 |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 82 | 18 | 76 | 20 |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 40 | 30 | 70 | 68 |
| `kernel::syscall::dispatch` | kernel | 24 | 38 | 24 | 64 |
| `kernel::sched::schedule` | kernel | 16 | 16 | 58 | 58 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 48 | 16 | 52 | 30 |
| `kernel::sched::mark_dispatched` | kernel | 46 | 18 | 52 | 22 |
| `kernel::arch::current::fpu::scrub` | kernel | | | 40 | 39 |
| `kernel::arch::current::fpu::set_frame_units` | kernel | | | 40 | 31 |
| `kernel::sched::requeue_local` | kernel | 10 | 38 | 4 | 16 |
| `kernel::arch::current::fpu::restore_fp_from` | kernel | | | 34 | 34 |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | 33 | 31 |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 32 | 24 | 30 | 24 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 22 | 20 | 32 | 4 |
| `kernel::syscall::dispatch_in_range` | kernel | 28 | 28 | 20 | 26 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 24 | 24 | 18 | 18 |
| `kernel::percpu::per_cpu_ptr` | kernel | 24 | 8 | 18 | |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | 22 | 10 |
| `kernel::arch::current::gdt::load_iopb` | kernel | 22 | 7 | | |
| `<kernel::sched::Outgoing>::owned_by_another_cpu` | kernel | 20 | 20 | 12 | 6 |
| `<kernel::sched::run_queue::PerCpuScheduler>::idle` | kernel | 16 | 14 | 18 | 14 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 18 | 18 | 12 | 14 |
| `kernel::arch::current::fpu::switch_out_save` | kernel | 18 | 14 | 18 | 18 |
| `kernel::sched::idle_wake_for` | kernel | 16 | | 18 | |
| `kernel::arch::current::fpu::restore_v_from` | kernel | | | 17 | 17 |
| `<kernel::sched::run_queue::PerCpuScheduler>::requeue_at_tail` | kernel | 12 | 6 | 16 | 8 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 8 | 14 | 14 | 16 |
| `kernel::sched::run_queue::queue_of` | kernel | 16 | 12 | 10 | 10 |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::current` | kernel | 2 | 2 | 14 | 2 |
| `<kernel::sched::run_queue::PerCpuScheduler>::set_current_level` | kernel | 10 | 14 | 8 | 8 |
| `kernel::ipc::upcall::return_work_of` | kernel | 14 | 8 | 10 | 6 |
| `<kernel::sched::run_queue::PerCpuScheduler>::finish_dequeue` | kernel | 10 | 4 | 12 | 4 |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_at` | kernel | 8 | | 12 | |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | | | 12 | |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 12 | 12 | 6 | 6 |
| `kernel::arch::current::gdt::current_tss` | kernel | 12 | 2 | | |
| `kernel::sched::run_queue::queues_above_rank` | kernel | 8 | 12 | 10 | 10 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 12 | 8 | 10 | 6 |
| `<kernel::sched::Outgoing>::requeue` | kernel | 10 | 10 | 10 | 8 |
| `<kernel::sync::Spinlock>::release_lock_only` | kernel | 4 | 4 | 10 | 10 |
| `__x86_indirect_thunk_r11` | kernel | 10 | 10 | | |
| `kernel::mm::stack_guard::live::flush_before_run` | kernel | 10 | 4 | 4 | 2 |
| `kernel::percpu::set_current_thread` | kernel | 10 | 2 | 8 | 2 |
| `kernel::sched::run_limit::reset_current` | kernel | 10 | 2 | 8 | 2 |
| `kernel::sched::watchdog_mark_non_idle` | kernel | 6 | 4 | 6 | 10 |
| `kernel::syscall::leave_syscall` | kernel | 10 | 6 | 10 | 6 |
| `<kernel::arch::current::trap_frame::TrapFrame>::step_past_syscall` | kernel | | | 8 | 8 |
| `<kernel::sched::fpu_switch::Owner>::of::<kernel::sched::thread::ThreadControlBlock>` | kernel | 8 | 8 | 2 | 2 |
| `<kernel::sched::run_queue::PerCpuScheduler>::outranked` | kernel | 8 | | 6 | |
| `kernel::arch::current::fpu::make_live` | kernel | | | 8 | 4 |
| `kernel::arch::current::fpu::units_off` | kernel | | | 8 | 8 |
| `kernel::arch::current::gdt::set_rsp0` | kernel | 8 | 4 | | |
| `kernel::percpu::current_scheduler` | kernel | 8 | | 6 | |
| `kernel::percpu::fpu_owner_for` | kernel | 8 | | 4 | |
| `kernel::percpu::guard_epoch_flushed` | kernel | 8 | | 8 | 2 |
| `kernel::sched::run_queue::queue_index` | kernel | | 4 | | 8 |
| `kernel::sched::this_cpu_diag` | kernel | 8 | | 6 | |
| `syscall::arch::current::syscall2` | ktest | 8 | 8 | 4 | 4 |
| 47 functions below 8 each |  | 119 | 105 | 120 | 99 |

#### `ktest.context_switch_pair iopb=none cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::sched::schedule_dispatch::<false>` | kernel | 270 | 178 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 126 | 126 | | |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | | |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 82 | 18 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 48 | 16 | | |
| `kernel::sched::mark_dispatched` | kernel | 46 | 18 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 40 | 30 | | |
| `kernel::sched::requeue_local` | kernel | 10 | 38 | | |
| `kernel::syscall::dispatch` | kernel | 24 | 38 | | |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 32 | 24 | | |
| `kernel::syscall::dispatch_in_range` | kernel | 28 | 28 | | |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 24 | 24 | | |
| `kernel::percpu::per_cpu_ptr` | kernel | 24 | 8 | | |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | | |
| `kernel::arch::current::cpu::current_cpu` | kernel | 22 | 20 | | |
| `<kernel::sched::Outgoing>::owned_by_another_cpu` | kernel | 20 | 20 | | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 18 | 18 | | |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | | |
| `kernel::arch::current::fpu::switch_out_save` | kernel | 18 | 14 | | |
| `kernel::arch::current::gdt::load_iopb` | kernel | 18 | 6 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::idle` | kernel | 16 | 14 | | |
| `kernel::sched::idle_wake_for` | kernel | 16 | | | |
| `kernel::sched::run_queue::queue_of` | kernel | 16 | 12 | | |
| `kernel::sched::schedule` | kernel | 16 | 16 | | |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::set_current_level` | kernel | 10 | 14 | | |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 8 | 14 | | |
| `kernel::ipc::upcall::return_work_of` | kernel | 14 | 8 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::requeue_at_tail` | kernel | 12 | 6 | | |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 12 | 12 | | |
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
| 40 functions below 7 each |  | 124 | 110 | | |

#### `ktest.context_switch_pair iopb=bound cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::sched::schedule_dispatch::<false>` | kernel | 270 | 178 | | |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 126 | 126 | | |
| `kernel::arch::current::context::switch` | kernel | 92 | 92 | | |
| `<kernel::sched::run_queue::RunQueue>::enqueue` | kernel | 82 | 18 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::link_body` | kernel | 48 | 16 | | |
| `kernel::sched::mark_dispatched` | kernel | 46 | 18 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::dequeue_highest` | kernel | 40 | 30 | | |
| `kernel::sched::requeue_local` | kernel | 10 | 38 | | |
| `kernel::syscall::dispatch` | kernel | 24 | 38 | | |
| `<kernel::sched::run_queue::RunQueue>::dequeue` | kernel | 32 | 24 | | |
| `kernel::syscall::dispatch_in_range` | kernel | 28 | 28 | | |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 24 | 24 | | |
| `kernel::percpu::per_cpu_ptr` | kernel | 24 | 8 | | |
| `kernel::sched::last_non_idle_tick` | kernel | 24 | 12 | | |
| `kernel::arch::current::cpu::current_cpu` | kernel | 22 | 20 | | |
| `kernel::arch::current::gdt::load_iopb` | kernel | 22 | 7 | | |
| `<kernel::sched::Outgoing>::owned_by_another_cpu` | kernel | 20 | 20 | | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 18 | | | |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 18 | 18 | | |
| `kernel::arch::current::fpu::switch_in_restore` | kernel | 16 | 18 | | |
| `kernel::arch::current::fpu::switch_out_save` | kernel | 18 | 14 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::idle` | kernel | 16 | 14 | | |
| `kernel::sched::idle_wake_for` | kernel | 16 | | | |
| `kernel::sched::run_queue::queue_of` | kernel | 16 | 12 | | |
| `kernel::sched::schedule` | kernel | 16 | 16 | | |
| `seraph_enter_from_user` | kernel | 16 | 16 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::set_current_level` | kernel | 10 | 14 | | |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 8 | 14 | | |
| `kernel::ipc::upcall::return_work_of` | kernel | 14 | 8 | | |
| `<kernel::sched::run_queue::PerCpuScheduler>::requeue_at_tail` | kernel | 12 | 6 | | |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 12 | 12 | | |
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
| 41 functions below 7 each |  | 124 | 113 | | |

#### `ktest.thread_read_mem_page cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `compiler_builtins::mem::memcpy` | kernel | | | 5166 | 5162 |
| `memcpy` | kernel | 1056 | 1056 | 4 | 4 |
| `kernel::arch::current::paging::read_entry` | kernel | 160 | 25 | | |
| `kernel::arch::current::paging::translate_user_page` | kernel | 60 | 11 | 108 | 36 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 108 | 107 | | |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 98 | 98 |
| `<kernel::mm::address_space::AddressSpace>::copy_caller_memory` | kernel | 70 | 38 | 77 | 63 |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | | | 76 | 28 |
| `<kernel::mm::address_space::AddressSpace>::copy_user_bytes` | kernel | 63 | 35 | 72 | 59 |
| `kernel::arch::current::paging::entry` | kernel | | | 72 | 72 |
| `kernel::mm::address_space::page_spans::{closure#0}` | kernel | 59 | 72 | 62 | 57 |
| `boot_protocol::x86_paging::table_index` | kernel | 68 | 36 | | |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 64 | 64 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 63 | 63 | | |
| `kernel::arch::current::paging::names_table` | kernel | 24 | 60 | | |
| `kernel::syscall::thread::sys_thread_read_mem` | kernel | 35 | 33 | 49 | 46 |
| `kernel::arch::current::paging::table_at` | kernel | | | 48 | |
| `kernel::syscall::pin_checked` | kernel | 40 | 28 | 42 | 37 |
| `kernel::syscall::dispatch` | kernel | 17 | 24 | 17 | 37 |
| `boot_protocol::x86_paging::level_shift` | kernel | 36 | 21 | | |
| 110 functions below 33 each |  | 656 | 452 | 724 | 583 |

#### `ktest.event_post_recv cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 196 | 196 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 126 | 126 | | |
| `kernel::syscall::pin_checked` | kernel | 80 | 56 | 84 | 74 |
| `kernel::syscall::dispatch` | kernel | 24 | 38 | 24 | 64 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 42 | 24 | 50 | 26 |
| `kernel::ipc::event_queue::event_queue_post` | kernel | 40 | 25 | 50 | 41 |
| `kernel::syscall::ipc::sys_event_recv` | kernel | 25 | 20 | 47 | 14 |
| `kernel::syscall::ipc::sys_event_post` | kernel | 19 | 15 | 37 | 13 |
| `kernel::ipc::event_queue::event_queue_recv` | kernel | 28 | | 35 | |
| `kernel::syscall::dispatch_in_range` | kernel | 25 | 20 | 26 | 31 |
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
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 6 | 13 | 4 | 3 |
| `<kernel::cap::slot_header::HeaderWord>::live` | kernel | 12 | 12 | 12 | 12 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 11 | 9 | 12 | 9 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 12 | 8 | 10 | 6 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::EventQueueCap>` | kernel | 6 | 6 | 11 | 10 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 6 | 3 | 10 | |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 10 | 2 | 8 | 4 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 4 | 6 | 10 | 10 |
| `<kernel::cap::slot_header::HeaderWord>::closing` | kernel | 10 | 2 | 4 | 4 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 8 | 4 | 10 | 10 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 8 | 8 | 10 | 10 |
| `kernel::ipc::event_queue::ring_step` | kernel | 10 | 9 | 5 | 6 |
| `kernel::syscall::leave_syscall` | kernel | 10 | 6 | 10 | 6 |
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
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 2 | 2 | 6 | 6 |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | | | 6 | |
| `<kernel::syscall::Snapshot>::pin` | kernel | 6 | 4 | 6 | 2 |
| `kernel::arch::current::interrupts::are_enabled` | kernel | 6 | | 4 | |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 4 | 6 |
| `<bench::counters::Counters>::read` | ktest | 6 | | 6 | |
| `syscall::arch::current::syscall3` | ktest | 5 | 5 | 5 | 6 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 5 | 5 | 5 | 5 |
| `kernel::sched::run_limit::reset_current` | kernel | 5 | 1 | 4 | 1 |
| `syscall::arch::current::syscall2_ret3` | ktest | 4 | 5 | 4 | 4 |
| `<kernel::arch::current::trap_frame::TrapFrame>::set_ipc_return_with_badge` | kernel | 4 | 3 | 3 | 4 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | | | 4 | |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 4 | 4 | 2 | 2 |
| `<kernel::syscall::UserFrame>::arg` | kernel | | | 4 | |
| `<kernel::syscall::UserFrame>::new` | kernel | 4 | | 2 | |
| `<kernel::syscall::UserFrame>::syscall_nr` | kernel | 4 | | 4 | |
| `kernel::arch::current::cpu::debug_assert_kernel_entry_flags` | kernel | 4 | | 4 | |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>::{closure#0}` | kernel | 2 | 4 | 2 | |
| `kernel::syscall::finish_syscall` | kernel | 4 | 4 | 4 | 4 |
| 16 functions below 4 each |  | 25 | 25 | 26 | 21 |

#### `ktest.wait_set_cycle cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 490 | 490 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 287 | 180 | 377 | 238 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 315 | 315 | | |
| `memset` | kernel | 112 | 112 | 255 | 255 |
| `kernel::syscall::pin_checked` | kernel | 240 | 168 | 252 | 222 |
| `<kernel::ipc::wait_set::WaitSetState>::new` | kernel | 206 | 72 | 172 | 87 |
| `kernel::ipc::wait_set::wait_set_drop` | kernel | 181 | 137 | 154 | 161 |
| `kernel::syscall::dispatch` | kernel | 80 | 115 | 80 | 180 |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 120 | 45 | 90 | 90 |
| `<kernel::ipc::wait_set::WaitSetState>::members` | kernel | 119 | 34 | 85 | 33 |
| `kernel::syscall::dispatch_cold` | kernel | 116 | 106 | 116 | 110 |
| `kernel::syscall::ipc::sys_wait_set_add` | kernel | 88 | 74 | 105 | 64 |
| `kernel::syscall::cap::sys_cap_delete` | kernel | 63 | 39 | 88 | 65 |
| `kernel::arch::current::speculation::index_mask` | kernel | 82 | 84 | 84 | 84 |
| `kernel::syscall::ipc::sys_wait_set_remove` | kernel | 75 | 62 | 82 | 48 |
| `kernel::syscall::cap::sys_cap_create_wait_set` | kernel | 74 | 49 | 81 | 67 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 66 | 72 | 78 | 48 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 60 | 60 | 75 | 75 |
| `<kernel::syscall::Snapshot>::read` | kernel | 66 | 66 | 66 | 72 |
| `kernel::cap::retype::retype_allocate` | kernel | 58 | 34 | 71 | 37 |
| `kernel::cap::object::dealloc_object_one` | kernel | 59 | 33 | 70 | 31 |
| `kernel::syscall::dispatch_in_range` | kernel | 65 | 64 | 65 | 67 |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 64 | 52 | 58 | 44 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 60 | 60 | 60 | 54 |
| `<kernel::ipc::wait_set::WaitSetMember>::is_occupied` | kernel | 41 | 58 | 39 | 23 |
| `syscall_abi::wait_set_retype_bytes` | kernel | 52 | 16 | 56 | 25 |
| `<kernel::cap::registry::CSpaceRegistry>::slot` | kernel | 36 | 30 | 33 | 55 |
| `<kernel::cap::registry::CSpaceRegistry>::entry` | kernel | 54 | 19 | 48 | 24 |
| `<kernel::cap::slot::SlotLink>::set` | kernel | 53 | 51 | 52 | 51 |
| `<kernel::cap::slot_header::SlotHeader>::load` | kernel | 24 | 18 | 52 | 43 |
| `kernel::cap::retype::retype_free` | kernel | 41 | 24 | 50 | 35 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 32 | 48 | 30 | 24 |
| `kernel::syscall::ipc::wait_set_source` | kernel | 46 | 28 | 42 | 23 |
| `kernel::arch::current::cpu::read_rflags` | kernel | 45 | | | |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>` | kernel | | | 30 | 45 |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 26 | 20 | 44 | 24 |
| `kernel::syscall::ipc::sys_wait_set_wait` | kernel | 23 | 15 | 44 | 13 |
| `kernel::cap::object::release_ref` | kernel | 42 | | 42 | |
| `kernel::cap::derivation::unlink_node` | kernel | 23 | 17 | 26 | 40 |
| `kernel::ipc::wait_set::waitset_add` | kernel | 25 | 13 | 40 | 29 |
| `seraph_enter_from_user` | kernel | 40 | 40 | | |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 27 | 38 | 18 | 16 |
| `kernel::cap::derivation::resolve_slot` | kernel | 11 | 23 | 38 | 8 |
| `<kernel::cap::cspace::CSpace>::pop_free_slot` | kernel | 19 | 23 | 30 | 37 |
| `<kernel::ipc::wait_set::WaitSetState>::pop_ready::<&kernel::ipc::wait_set::next_ready_member::{closure#0}>` | kernel | 36 | 21 | 37 | 23 |
| `<kernel::cap::cspace::CSpace>::insert_cap` | kernel | 32 | 3 | 36 | 36 |
| `<kernel::cap::registry::CSpaceRegistry>::lookup` | kernel | 36 | 18 | 26 | 16 |
| `<kernel::cap::slot_header::HeaderWord>::live` | kernel | 36 | 36 | 36 | 36 |
| `<kernel::ipc::wait_set::WaitSetState>::install::<kernel::ipc::wait_set::waitset_add::{closure#0}>` | kernel | 35 | 23 | 31 | 27 |
| `<kernel::cap::cspace::CSpace>::free_slot` | kernel | 33 | 27 | 34 | 34 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 34 | 7 | 26 | 13 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 34 | 33 | 27 | 27 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 26 | 24 | 32 | 33 |
| `kernel::arch::current::interrupts::are_enabled` | kernel | 33 | 15 | 22 | 10 |
| `kernel::ipc::wait_set::waitset_wait` | kernel | 26 | 4 | 32 | 4 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 13 | 19 | 31 | 31 |
| `<kernel::cap::slot_header::HeaderWord>::closing` | kernel | 31 | 6 | 13 | 12 |
| `<kernel::ipc::wait_set::WaitSetState>::vacate_member` | kernel | 31 | 18 | 24 | 18 |
| `kernel::cap::derivation::reparent_children` | kernel | 26 | 19 | 27 | 31 |
| `kernel::cap::object::dealloc_object::{closure#0}` | kernel | 1 | 17 | 3 | 31 |
| `kernel::ipc::wait_set::waitset_remove` | kernel | 26 | 18 | 31 | 13 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 24 | 12 | 30 | 30 |
| `kernel::cap::cspace::load_at::<kernel::cap::cspace::CSpacePage>::{closure#0}` | kernel | 15 | 30 | 15 | |
| `kernel::ipc::interrupt_all_waiters` | kernel | 17 | 16 | 29 | 30 |
| `kernel::sched::check_lock_hold_preemptible` | kernel | 20 | 10 | 30 | 10 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 30 | 20 | 25 | 15 |
| `<kernel::cap::object::MemoryObject>::read_lock` | kernel | 18 | 21 | 24 | 28 |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | 22 | 8 | 28 | |
| `<kernel::cap::slot_header::HeaderWord>::generation` | kernel | 26 | 23 | 27 | 26 |
| `<kernel::ipc::wait_set::WaitSetState>::push_ready` | kernel | 27 | 16 | 26 | 27 |
| `kernel::cap::retype::round_to_class` | kernel | 17 | 26 | 14 | 23 |
| 147 functions below 26 each |  | 868 | 568 | 912 | 598 |

#### `ktest.tlb_shootdown_unmap cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 98 | 98 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 63 | 63 | | |
| `kernel::syscall::mem::sys_mem_unmap` | kernel | 52 | 41 | 63 | 56 |
| `kernel::syscall::pin_checked` | kernel | 40 | 28 | 42 | 37 |
| `kernel::arch::current::paging::read_entry` | kernel | 40 | 7 | | |
| `kernel::mm::tlb_shootdown::shootdown_range` | kernel | 23 | 26 | 32 | 40 |
| `kernel::arch::current::paging::descend_existing::<kernel::mm::paging::phys_to_virt>` | kernel | 20 | 2 | 38 | 14 |
| `kernel::syscall::dispatch` | kernel | 17 | 24 | 17 | 37 |
| `kernel::syscall::dispatch_cold` | kernel | 33 | 30 | 32 | 30 |
| `boot_protocol::riscv_paging::level_shift` | kernel | | | 32 | 32 |
| `<kernel::mm::address_space::AddressSpace>::unmap_page` | kernel | 26 | 6 | 30 | 30 |
| `kernel::arch::current::paging::entry` | kernel | 2 | 2 | 30 | 30 |
| `boot_protocol::x86_paging::table_index` | kernel | 29 | 15 | | |
| `kernel::arch::current::paging::names_table` | kernel | 21 | 28 | | |
| `kernel::arch::current::paging::translate_user_page` | kernel | 15 | 2 | 27 | 9 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 27 | 26 | | |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 21 | 12 | 25 | 13 |
| `kernel::arch::current::paging::table_at` | kernel | 17 | | 24 | |
| `boot_protocol::x86_paging::level_shift` | kernel | 19 | 17 | | |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 10 | 5 | 18 | 12 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 16 | 8 | 14 | 11 |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 8 | 9 | 15 | 13 |
| `<kernel::cpu_mask::MaskSource>::word_except` | kernel | 15 | 14 | 15 | 14 |
| `kernel::arch::current::paging::unmap_user_page` | kernel | 5 | 7 | 15 | 12 |
| `kernel::arch::current::paging::is_user_large_leaf` | kernel | 1 | 1 | 14 | 14 |
| `<kernel::cap::slot_header::SlotHeader>::enter` | kernel | 11 | 12 | 13 | 8 |
| `kernel::syscall::dispatch_in_range` | kernel | 13 | 13 | 13 | 13 |
| `<boot_protocol::riscv_paging::PagingMode>::levels` | kernel | | | 2 | 12 |
| `<kernel::cpu_mask::AtomicCpuMask>::fill_would_be_nonempty` | kernel | 12 | 9 | 9 | 6 |
| `<kernel::cpu_mask::AtomicCpuMask>::words` | kernel | 12 | 2 | 8 | 3 |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 12 | 7 | 11 | 5 |
| `<kernel::syscall::Snapshot>::read` | kernel | 11 | 11 | 11 | 12 |
| `boot_protocol::riscv_paging::vpn_index` | kernel | | | 12 | 8 |
| `<kernel::arch::current::trap_frame::TrapFrame>::arg` | kernel | 3 | 10 | 1 | 1 |
| `<kernel::cpu_mask::MaskSource>::word_except::{closure#0}` | kernel | 6 | 6 | 10 | 10 |
| `<kernel::mm::address_space::AddressSpace>::pt_lock` | kernel | 3 | 3 | 10 | 10 |
| `<kernel::mm::address_space::AddressSpace>::shootdown_remote` | kernel | 6 | 6 | 10 | 10 |
| `<kernel::syscall::Snapshot>::into_pinned` | kernel | 10 | 10 | 10 | 9 |
| `kernel::arch::current::speculation::index_mask` | kernel | 10 | 10 | 10 | 10 |
| `<kernel::syscall::UserFrame>::arg` | kernel | 9 | | 2 | |
| `kernel::arch::current::cpu::read_rflags` | kernel | 9 | | | |
| `kernel::arch::current::paging::user_leaf_table` | kernel | 8 | 9 | 9 | 4 |
| `kernel::mm::user_page_range` | kernel | 8 | 9 | 5 | 5 |
| `<boot_protocol::x86_paging::PagingDepth>::from_levels` | kernel | 8 | | | |
| `<kernel::cap::cspace::CSpace>::leaf_ptr` | kernel | 8 | 3 | 6 | 6 |
| `kernel::arch::current::paging::direct_map_base` | kernel | 6 | 6 | 8 | 6 |
| `kernel::arch::current::paging::root_level` | kernel | 8 | 3 | 1 | |
| `kernel::mm::tlb_shootdown::requests` | kernel | 7 | 5 | 8 | 6 |
| `kernel::percpu::preempt_enable` | kernel | 8 | 1 | 7 | 3 |
| `seraph_enter_from_user` | kernel | 8 | 8 | | |
| `<kernel::cap::slot_header::HeaderWord>::tag` | kernel | 7 | 7 | 6 | 6 |
| `kernel::cap::object::release_ref` | kernel | 7 | | 7 | 2 |
| `kernel::percpu::preempt_disable` | kernel | 7 | 2 | 7 | 4 |
| `bench::arch::current::cycles` | ktest | 7 | 6 | 1 | 1 |
| `syscall::arch::current::syscall4_continued` | ktest | 7 | 6 | 3 | 6 |
| `<boot_protocol::riscv_paging::PagingMode>::from_satp_mode` | kernel | | | 6 | |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 6 | 5 | 1 | 1 |
| `<kernel::cap::slot_header::HeaderWord>::live` | kernel | 6 | 6 | 6 | 6 |
| `<kernel::syscall::PinnedCap as core::ops::drop::Drop>::drop` | kernel | 5 | | 6 | |
| `kernel::arch::current::paging::entry_mut` | kernel | 6 | 6 | 5 | 5 |
| `kernel::arch::current::paging::paging_depth` | kernel | 6 | 2 | | |
| `kernel::arch::current::paging::paging_mode` | kernel | | | 6 | 4 |
| `kernel::mm::check_user_base` | kernel | 5 | 5 | 6 | 6 |
| `kernel::mm::paging::phys_to_virt` | kernel | 6 | 5 | 6 | 6 |
| `kernel::mm::tlb_shootdown::shootdown` | kernel | 3 | 3 | 6 | 6 |
| `kernel::syscall::lookup_cap::<kernel::cap::slot::AddressSpaceCap>` | kernel | 4 | 4 | 6 | 6 |
| `kernel::syscall::stamp_syscall_entry` | kernel | 6 | 4 | 5 | 3 |
| `<bench::counters::Counters>::read` | ktest | 6 | | 6 | |
| `<kernel::cap::object::KernelObjectHeader>::dec_ref_in` | kernel | 3 | 3 | 5 | 5 |
| `<kernel::cap::object::KernelObjectHeader>::inc_ref` | kernel | 5 | 1 | 4 | 2 |
| `<kernel::cap::slot::Rights>::contains` | kernel | 2 | 3 | 5 | 5 |
| `<kernel::cap::slot_header::HeaderWord>::closing` | kernel | 5 | 1 | 2 | 2 |
| `<kernel::cap::slot_header::SlotHeader>::try_enter` | kernel | 4 | 2 | 5 | 5 |
| `<kernel::cpu_mask::AtomicCpuMask>::fill_would_be_nonempty::{closure#0}` | kernel | 5 | 5 | 5 | 5 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 1 | 1 | 5 | 2 |
| `kernel::arch::current::cpu::read_percpu_ptr::<kernel::sched::thread::ThreadControlBlock, 104>` | kernel | 5 | 4 | 5 | 4 |
| `kernel::arch::nospec::select_ptr::<kernel::cap::cspace::CSpacePage>` | kernel | 4 | 4 | 5 | 5 |
| `kernel::mm::frame_map::lowered` | kernel | 5 | 5 | 3 | 3 |
| `kernel::syscall::leave_syscall` | kernel | 5 | 3 | 5 | 3 |
| `<kernel::arch::current::trap_frame::TrapFrame>::step_past_syscall` | kernel | | | 4 | 4 |
| `<kernel::cap::slot_header::SlotHeader>::exit` | kernel | 4 | 1 | 4 | 2 |
| `kernel::arch::current::paging::levels_above::{closure#0}` | kernel | | 4 | | 4 |
| `kernel::arch::current::paging::user_va_top` | kernel | 3 | 3 | 4 | 4 |
| `kernel::arch::nospec::mask_span_u64` | kernel | 4 | 4 | 3 | 3 |
| `kernel::mm::tag_allocator::glue::tagging_enabled` | kernel | 2 | 2 | 3 | 4 |
| `kernel::sched::this_cpu_diag` | kernel | 4 | | 3 | |
| 32 functions below 4 each |  | 44 | 34 | 49 | 34 |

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
| `kernel::arch::current::paging::user_walk_or_alloc_pooled` | kernel | 1104 | 240 | | |
| `kernel::arch::current::paging::finish_user_promotion::{closure#0}` | kernel | 1025 | 1025 | 1024 | 1024 |
| `kernel::arch::current::paging::promote_user_window::{closure#1}::{closure#0}` | kernel | 514 | 515 | 514 | 1025 |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 768 | 384 | 672 | 448 |
| `kernel::arch::current::paging::read_entry` | kernel | 640 | 112 | | |
| `boot_protocol::x86_paging::table_index` | kernel | 588 | 353 | | |
| `<kernel::mm::address_space::LeafPiece>::map_page` | kernel | 576 | 416 | | |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 576 | 289 | 528 | 240 |
| `boot_protocol::x86_paging::level_shift` | kernel | 452 | 544 | | |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 149 | 149 | 531 | 534 |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 336 | 144 | 507 | 320 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 432 | 464 | | |
| `kernel::arch::current::paging::table_at` | kernel | 306 | | 36 | |
| `<kernel::arch::current::paging::PageTableEntry>::new_page` | kernel | 288 | 144 | 16 | 3 |
| `kernel::arch::current::paging::names_table` | kernel | 122 | 262 | | |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 161 | 64 | 240 | 160 |
| `kernel::arch::current::paging::map_user_page_pooled::{closure#0}` | kernel | 240 | | | |
| `kernel::syscall::mem::map_range` | kernel | 207 | 202 | 54 | 43 |
| `kernel::arch::current::paging::translate_user_page` | kernel | 192 | 32 | | |
| `<kernel::mm::address_space::AddressSpace>::map_group_pooled` | kernel | | | 169 | 151 |
| `kernel::arch::current::paging::new_user_leaf` | kernel | 144 | 160 | | |
| `<kernel::mm::address_space::AddressSpace>::promote_batch` | kernel | 125 | 142 | 141 | 158 |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 120 | 102 | 154 | 136 |
| `kernel::mm::paging::phys_to_virt` | kernel | 103 | 149 | 10 | 10 |
| `kernel::arch::current::paging::user_va_top` | kernel | 147 | 147 | 10 | 12 |
| `kernel::syscall::mem::sys_mem_map` | kernel | 125 | 119 | 145 | 140 |
| `kernel::arch::current::paging::map_user_page_pooled` | kernel | 96 | 144 | | |
| `kernel::mm::frame_map::lowered` | kernel | 144 | 144 | 96 | 96 |
| `kernel::mm::frame_map::raised` | kernel | 144 | 144 | 122 | 96 |
| `<boot_protocol::x86_paging::PagingDepth>::from_levels` | kernel | 136 | | | |
| `kernel::arch::current::paging::install_napot_group` | kernel | | | 127 | 132 |
| `kernel::arch::current::paging::descend_alloc::<kernel::arch::current::paging::map_user_page_pooled::{closure#0}>` | kernel | 128 | 64 | | |
| `kernel::syscall::pin_checked` | kernel | 120 | 84 | 126 | 111 |
| `memset` | kernel | 53 | 53 | 118 | 118 |
| `kernel::arch::current::paging::classify_user_map` | kernel | 96 | 112 | | |
| `<kernel::cap::slot::Rights>::contains` | kernel | 103 | 106 | 16 | 16 |
| `kernel::arch::current::paging::direct_map_base` | kernel | 103 | 103 | 14 | 10 |
| 148 functions below 99 each |  | 1920 | 1698 | 1697 | 1393 |

#### `ktest.large_leaf_promote promote=no cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::paging::user_walk_or_alloc_pooled` | kernel | 1104 | 240 | | |
| `<kernel::mm::frame_map::FrameMap>::counter` | kernel | 768 | 384 | 672 | 448 |
| `kernel::arch::current::paging::read_entry` | kernel | 640 | 112 | | |
| `<kernel::mm::address_space::LeafPiece>::map_page` | kernel | 576 | 416 | | |
| `<kernel::mm::frame_map::FrameMap>::slot` | kernel | 576 | 289 | 528 | 240 |
| `boot_protocol::x86_paging::table_index` | kernel | 574 | 345 | | |
| `boot_protocol::x86_paging::level_shift` | kernel | 442 | 536 | | |
| `<kernel::mm::frame_map::FrameMap>::raise` | kernel | 336 | 144 | 507 | 320 |
| `kernel::arch::current::paging::walk_to_4k_leaf::<kernel::mm::paging::phys_to_virt>` | kernel | 432 | 464 | | |
| `kernel::arch::current::paging::table_at` | kernel | 289 | | 24 | |
| `<kernel::arch::current::paging::PageTableEntry>::new_page` | kernel | 288 | 144 | 16 | 3 |
| `kernel::arch::current::paging::names_table` | kernel | 111 | 253 | | |
| `<kernel::mm::frame_map::FrameMap>::lower` | kernel | 161 | 64 | 240 | 160 |
| `kernel::arch::current::paging::map_user_page_pooled::{closure#0}` | kernel | 240 | | | |
| `kernel::syscall::mem::map_range` | kernel | 207 | 202 | 54 | 43 |
| `kernel::arch::current::paging::translate_user_page` | kernel | 192 | 32 | | |
| `<kernel::mm::address_space::AddressSpace>::map_group_pooled` | kernel | | | 169 | 151 |
| `kernel::arch::current::paging::new_user_leaf` | kernel | 144 | 160 | | |
| `<kernel::syscall::mem::FramePins>::pin` | kernel | 120 | 102 | 154 | 136 |
| `<kernel::arch::current::paging::PageTableEntry>::phys_addr` | kernel | 147 | 147 | 15 | 18 |
| `kernel::arch::current::paging::user_va_top` | kernel | 147 | 147 | 10 | 12 |
| `kernel::mm::paging::phys_to_virt` | kernel | 99 | 146 | 6 | 6 |
| `kernel::syscall::mem::sys_mem_map` | kernel | 125 | 119 | 145 | 140 |
| `kernel::arch::current::paging::map_user_page_pooled` | kernel | 96 | 144 | | |
| `kernel::mm::frame_map::lowered` | kernel | 144 | 144 | 96 | 96 |
| `kernel::mm::frame_map::raised` | kernel | 144 | 144 | 122 | 96 |
| `<boot_protocol::x86_paging::PagingDepth>::from_levels` | kernel | 132 | | | |
| `kernel::arch::current::paging::install_napot_group` | kernel | | | 127 | 132 |
| `kernel::arch::current::paging::descend_alloc::<kernel::arch::current::paging::map_user_page_pooled::{closure#0}>` | kernel | 128 | 64 | | |
| `kernel::syscall::pin_checked` | kernel | 120 | 84 | 126 | 111 |
| `memset` | kernel | 53 | 53 | 118 | 118 |
| `kernel::arch::current::paging::classify_user_map` | kernel | 96 | 112 | | |
| `<kernel::cap::slot::Rights>::contains` | kernel | 103 | 106 | 16 | 16 |
| `kernel::arch::current::paging::direct_map_base` | kernel | 99 | 99 | 8 | 6 |
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 98 | 98 |
| `<kernel::syscall::mem::FramePins as core::ops::drop::Drop>::drop` | kernel | 97 | 94 | 93 | 95 |
| `<kernel::arch::current::paging::PageTableEntry>::is_present` | kernel | 96 | 50 | 4 | 7 |
| `kernel::arch::current::paging::entry_mut` | kernel | 96 | 96 | 11 | 9 |
| `kernel::mm::frame_map::raise` | kernel | | | 91 | |
| `<boot_protocol::x86_paging::PagingDepth>::levels` | kernel | | 81 | | |
| `kernel::mm::pstore::cache_mode_in` | kernel | 80 | 80 | | |
| `<kernel::mm::address_space::AddressSpace>::promote_batch` | kernel | 46 | 47 | 57 | 79 |
| `<kernel::cap::cspace::CSpace>::slot` | kernel | 63 | 36 | 75 | 39 |
| `kernel::arch::current::paging::rv_walk_or_alloc_pooled` | kernel | | | 12 | 75 |
| `kernel::arch::current::paging::levels_above::{closure#0}` | kernel | 64 | 68 | 3 | 5 |
| `kernel::arch::current::paging::root_level` | kernel | 67 | 48 | | |
| `kernel::arch::current::paging::memory_type_bits` | kernel | 32 | 64 | | |
| `kernel::mm::pstore::span` | kernel | 64 | 64 | 3 | 4 |
| `kernel::arch::current::syscall::syscall_entry` | kernel | 63 | 63 | | |
| 114 functions below 53 each |  | 1003 | 795 | 1073 | 861 |

#### `ktest.timer_tick cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `kernel::arch::current::interrupts::entry::trap_entry` | kernel | | | 97 | 97 |
| `kernel::sched::timer_tick` | kernel | 67 | 30 | 85 | 29 |
| `kernel::arch::current::idt::common_irq_trampoline` | kernel | 79 | 79 | | |
| `kernel::arch::current::encoding::ticks_to_us` | kernel | | | 51 | 50 |
| `kernel::arch::current::timer::us_at` | kernel | 37 | 38 | 27 | 22 |
| `kernel::arch::current::interrupts::trap_dispatch` | kernel | | | 25 | 36 |
| `kernel::sched::watchdog_tick_and_check` | kernel | 35 | 36 | 34 | 32 |
| `kernel::entropy::vmgenid::read_at` | kernel | 17 | 32 | | |
| `ktest::bench::timer::window` | ktest | 17 | 17 | 31 | 32 |
| `kernel::sched::all_idle_tick::<kernel::sched::watchdog_tick_and_check::{closure#0}, kernel::sched::watchdog_tick_and_check::{closure#1}>` | kernel | 31 | 30 | 21 | 26 |
| `kernel::sched::owed_wake_scan` | kernel | 15 | 3 | 21 | 31 |
| `kernel::arch::current::timer::tick_at` | kernel | 26 | 26 | 19 | 20 |
| `kernel::entropy::vmgenid::poll_log` | kernel | 25 | 9 | 14 | 3 |
| `kernel::arch::current::idt::irq_dispatch` | kernel | 15 | 24 | | |
| `<kernel::sched::expiry_carry::CarryQueue<kernel::sched::CarriedTcb>>::retry_round::<kernel::sched::retry_carried::{closure#0}>` | kernel | 19 | | 22 | |
| `kernel::sched::ticks_for_ms` | kernel | 19 | 14 | 22 | 18 |
| `kernel::klog::tick` | kernel | 17 | 7 | 21 | 7 |
| `kernel::entropy::vmgenid::split` | kernel | 20 | | | |
| `kernel::entropy::vmgenid::read_at::{closure#0}` | kernel | 19 | 12 | | |
| `kernel::sched::sleep_list_for` | kernel | 17 | 4 | 14 | 7 |
| `kernel::entropy::jitter::sample` | kernel | 9 | 10 | 15 | 16 |
| `kernel::sched::scheduler_ptr` | kernel | 15 | 1 | 13 | 2 |
| `<kernel::sync::Spinlock>::wait_ticket` | kernel | 12 | 12 | 9 | 13 |
| `kernel::arch::current::ioapic::check_stuck_entries` | kernel | 13 | 8 | | |
| `kernel::arch::current::ioapic::vector_row` | kernel | 13 | 7 | | |
| `kernel::entropy::jitter::acc_for` | kernel | 11 | 3 | 12 | 6 |
| `kernel::sched::late_tick::on_tick` | kernel | 12 | 12 | 10 | 10 |
| `kernel::arch::current::cpu::restore_interrupts` | kernel | 7 | 7 | 11 | 10 |
| `kernel::arch::current::interrupts::handle_trap` | kernel | | | 11 | 11 |
| `kernel::arch::current::timer::read_tsc` | kernel | 11 | 11 | | |
| `kernel::arch::current::timer::timer_isr` | kernel | 11 | 5 | | |
| `kernel::sched::is_fair_level` | kernel | 11 | 10 | 8 | 6 |
| `kernel::sched::sweep_window` | kernel | 10 | 11 | 7 | 7 |
| `kernel::sched::turn::charge_tick` | kernel | 8 | 8 | 10 | 11 |
| `<kernel::sched::run_queue::PerCpuScheduler>::tick_outcome` | kernel | 7 | 10 | 7 | 10 |
| `kernel::arch::current::cpu::current_cpu` | kernel | 9 | 2 | 5 | 2 |
| `kernel::arch::current::cpu::save_and_disable_interrupts` | kernel | 9 | 9 | 6 | 4 |
| `kernel::sched::sleep_check_wakeups` | kernel | 6 | 8 | 5 | 4 |
| `kernel::sched::this_cpu_diag` | kernel | 8 | | 6 | |
| `kernel::sched::try_pull_balance` | kernel | 7 | 7 | 8 | 6 |
| `seraph_enter_from_user` | kernel | 8 | 8 | | |
| `<kernel::klog::ring::Ring<2048>>::newest_seq` | kernel | 3 | 3 | 7 | 7 |
| `<kernel::sched::run_queue::PerCpuScheduler>::waiting_rt` | kernel | 3 | 3 | 5 | 7 |
| `kernel::sched::affinity_moves` | kernel | 2 | 7 | 3 | 7 |
| `<bench::counters::Counters>::read` | ktest | 6 | | 7 | |
| `bench::arch::current::cycles` | ktest | 7 | 6 | 1 | 1 |
| `<kernel::sched::run_queue::PerCpuScheduler>::current` | kernel | 2 | 2 | 3 | 6 |
| `<kernel::sync::Spinlock>::lock_raw` | kernel | | | 6 | |
| `<kernel::sync::Spinlock>::take_ticket` | kernel | 6 | 6 | 3 | 3 |
| `kernel::klog::load_cursor` | kernel | 6 | 6 | 6 | 6 |
| `kernel::sched::current_marked_to_leave` | kernel | 3 | 3 | 6 | 4 |
| `kernel::sched::marked_to_leave` | kernel | 6 | 5 | 6 | 5 |
| `<kernel::klog::ring::Cursor>::seen` | kernel | 5 | 5 | 1 | 1 |
| `<kernel::sync::Spinlock>::unlock_raw` | kernel | 3 | 3 | 5 | 5 |
| `kernel::arch::current::idt::publish_user_frame` | kernel | 5 | 3 | | |
| `kernel::arch::current::timer::handle_tick` | kernel | | | 5 | 4 |
| `kernel::arch::current::entropy::read_cycle_counter` | kernel | 1 | 4 | 1 | 1 |
| `kernel::arch::current::idt::irq_dispatch::{closure#0}` | kernel | 4 | 2 | | |
| `kernel::arch::current::interrupts::apic_write` | kernel | 4 | 3 | | |
| `kernel::arch::current::timer::read_time` | kernel | | | 4 | 4 |
| `kernel::percpu::current_scheduler` | kernel | 4 | | 2 | |
| `<kernel::cap::sole_reference::SoleReferenceTable>::work_pending` | kernel | 2 | 2 | 3 | 3 |
| `<kernel::klog::ring::Cursor>::stalled` | kernel | 3 | 3 | 3 | 3 |
| `<kernel::sched::CarriedTcb as core::cmp::PartialEq>::eq` | kernel | 1 | 3 | | |
| `kernel::arch::current::idt::isr_timer` | kernel | 3 | 3 | | |
| `kernel::arch::current::interrupts::handle_trap::{closure#0}` | kernel | | | 3 | 3 |
| `kernel::arch::current::platform::lapic_base` | kernel | 3 | 3 | | |
| `kernel::sched::cpu_has_no_work` | kernel | 3 | | 3 | |
| `kernel::sched::retry_carried` | kernel | 2 | | 3 | |
| `kernel::sched::run_limit::tick` | kernel | 3 | 3 | 2 | 2 |
| `kernel::sched::turn::charged` | kernel | 3 | 3 | 1 | 1 |
| 24 functions below 3 each |  | 31 | 24 | 18 | 18 |

#### `ktest.empty_window cpus=1`

| Function | Image | x86_64 dev | x86_64 release | riscv64 dev | riscv64 release |
|---|---|---:|---:|---:|---:|
| `bench::arch::current::cycles` | ktest | 7 | 6 | 1 | 1 |
| `<bench::counters::Counters>::read` | ktest | 6 | | 6 | |

<!-- path-account: end -->

---

## Summarized By

[core/kernel/README.md](../README.md)
