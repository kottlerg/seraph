# ktest — Seraph kernel test binary

ktest is a `no_std` binary that runs as the kernel's "init" process for the
purpose of end-to-end kernel testing. It receives the same initial capability
set that real init would, exercises every kernel syscall, and reports results
to the serial console before exiting.

On completion ktest emits the cross-harness marker
`[ktest] ALL TESTS PASSED` (or `[ktest] SOME TESTS FAILED`) per
[docs/testing.md](../../docs/testing.md). `cargo xtask run --runs`, which CI boots it with,
passes the boot on that pass marker and on no other line.

ktest holds the root `KernelLog` capability and is the kernel log's reader: it attaches at its start
and writes the kernel's records, in the kernel's own line form, before each line of its own and in
its waits ([core/kernel/docs/kernel-log.md](../kernel/docs/kernel-log.md) § Readers).

---

## Activating ktest

Re-compose the bootloader bundle with ktest as the `init` entry:

```
cargo xtask mkdisk --harness ktest
cargo xtask run
```

Restore the default-init harness with `cargo xtask mkdisk
--harness init` (or any subsequent full `cargo xtask build`, which
records the init harness; a `--component` build leaves the recorded
harness unchanged). Every pack, `mkdisk`'s included, composes the
recorded harness's bundle; see
[`xtask/README.md`](../../xtask/README.md) § `cargo xtask mkdisk`.

## Source Layout

```
core/ktest/
├── Cargo.toml              # Workspace member; no_std binary
├── clippy.toml             # Clippy settings; frame threshold of the 16 KiB stacks
├── README.md
└── src/
    ├── main.rs             # _start, InitInfo intake, TestContext, run_test!, tier dispatch,
    │                       # summary, shutdown
    ├── cmdline.rs          # Compile-time configuration (KtestConfig::DEFAULT, BENCH, SELECTED)
    ├── cspace_geometry.rs  # Mirrors of the kernel's CSpace directory geometry
    ├── serial.rs           # Direct serial output
    ├── framebuffer.rs      # Direct framebuffer output
    ├── frame_pool.rs       # Memory capability pool for tests that map memory
    ├── init_info.rs        # The InitInfo capability-descriptor array, for initial-cap lookups
    ├── spawn.rs            # Child-thread spawn helpers, argument blocks, exit probes,
    │                       # code-stub install
    ├── cpu_sample.rs       # The CPUs a per-CPU case checks past 16 CPUs
    ├── page_view.rs        # A space's page mappings and frame tags, read through a thread of it
    ├── upcall.rs           # Upcall handlers: one that resumes, one that holds a thread suspended
    ├── program_space.rs    # An address space whose threads run syscall programs
    ├── tally.rs            # Failure tallies and receive-guard diagnostics for stress cells
    ├── latency.rs          # Interrupt-latency rig: a call probed by TLB shootdowns from
    │                       # another CPU
    ├── klog.rs             # The kernel log reader: attach, drain, write
    ├── zero_loop.rs        # The zeroing loop the SYS_MEMORY_ZERO interruption cases share
    ├── alias_span.rs       # The aliased span the SYS_MEM_UNMAP interruption cases share
    ├── arch/               # Arch-dispatch surface (see Test structure)
    │   ├── mod.rs          # Selects the active arch module by target_arch
    │   ├── x86_64/         # x86-64 entry points, constants, I/O ports, COM1 serial,
    │   │                   # ACPI S5 shutdown, register probes, and arch-only tests
    │   └── riscv64/        # RISC-V entry points, constants, MMIO serial, SBI SRST
    │                       # shutdown, register probes, and arch-only tests
    ├── unit/               # Tier 1: per-syscall isolation tests, one file per surface
    ├── integration/        # Tier 2: cross-subsystem scenarios, one file per scenario
    ├── stress/             # Tier S: stress tests, one file per race or resource invariant
    └── bench/              # Tier 3: cycle-count benchmarks, one file per surface
```

## Test structure

Tests are organised across five tiers (unit, integration, stress, benchmark, and exact counts
under icount). The first four run on every boot by default, the last in the benchmark image
([§ Tier I](#tier-i--archrun_icount)). Each of the first four lives in its own
source directory and follows a one-file rule (one file per surface, scenario, or
race or resource invariant, as Source Layout lists per tier), except its
architecture-only tests, which live under `src/arch/<arch>/` (see below).

`src/arch/` is ktest's arch-dispatch surface: one module per architecture,
selected by `target_arch` in `src/arch/mod.rs`, each exposing the same
entry points, constants, and modules, and no `#[cfg(target_arch)]` appears
elsewhere in ktest. Tier 1 reaches the tests behind it through
`crate::arch::run_unit`, Tier 2 through `crate::arch::run_integration`, and Tier I, whose cases
are all architecture-only, through `crate::arch::run_icount`;
arch-neutral tests take the vector of a not-present user store from
`crate::arch::PAGE_FAULT_STORE_VECTOR` and that of an illegal-instruction
fault from `crate::arch::ILLEGAL_INSTRUCTION_VECTOR`, raise the latter through
`crate::arch::illegal_instruction`, and take the register file's size and
instruction-pointer offset from `crate::arch::TRAP_FRAME_BYTES` and
`crate::arch::IP_OFFSET` (the `abi/syscall` `REGS_<ARCH>_SIZE` and
`REGS_<ARCH>_IP_OFFSET` constants). A cell that binds an I/O port runs only
where `crate::arch::HAS_IO_PORTS` holds. The register-file probes of the FPU
and callee-saved-register tests are `crate::arch::fpu` and
`crate::arch::callee_saved`, the machine-code stubs of `unit::retype`,
`unit::locked_windows`, `integration::aspace_exit_notification`, `integration::aspace_hold`,
`integration::memory_zero_held`, `stress::hold_wake_race`, `stress::mutual_hold`, and of
`bench::ipc`'s `aspace=` cases, `crate::arch::code_stub`, and the harness's UART, I/O
port seed and shutdown `crate::arch::serial`, `init_io_ports` and `shutdown`. The benchmarks'
cycle counter is `bench::Counters` ([shared/bench](../../shared/bench/README.md)).

A test that cannot reach its subject in a boot logs `<name> SKIP (<reason>)` and counts
as a pass. A SKIP is left for what a boot's configuration decides: a CPU count below a cell's
minimum, or a device or capability the boot does not hand ktest. What an architecture decides
is not a skip: a test that runs on one architecture only is registered only there, from that
architecture's `run_unit` or `run_integration` or behind the `crate::arch` constant that
decides it (`stress::msg_inject_delete_race` behind `MSG_INJECTABLE`), so elsewhere it neither
runs nor counts; a case of a test so decided is gated by the constant inside the test, without a
SKIP line (`integration::arena_reclaim`'s case 5 behind `HAS_IO_PORTS`).

CI's functional ktest boots, the `ktest` cells' own boot and the burn-in's ktest boots, run at 4
CPUs on a launch that hands ktest every device and capability a test gates on, and fail on a SKIP
line ([docs/testing.md § Gating](../../docs/testing.md#gating)): there a SKIP is a defect, and a
CPU minimum above 4 fails CI. The `bench` cell's boots of the bench-only image carry no such
check, and its one-CPU boots log the SKIP lines of benchmarks that need more CPUs. A local boot at
fewer CPUs keeps its skips.

### Tier 1 — `src/unit/`

Per-syscall isolation tests. Every kernel syscall except `SYS_ASPACE_EXIT`, the fault-handler
binding syscalls (`SYS_THREAD_SET_FAULT_HANDLER` and `SYS_THREAD_GET_FAULT_HANDLER`),
`SYS_THREAD_POST_UPCALL`, the thread-memory syscalls (`SYS_THREAD_READ_MEM` and
`SYS_THREAD_WRITE_MEM`), the core-dump enumeration syscall (`SYS_THREAD_LIST_PAGES`), and the
run-limit syscall (`SYS_THREAD_SET_RUN_LIMIT`) has at least one positive-path test and the most
important negative paths (wrong rights, invalid arguments, wrong object state). Those are
exercised in Tier 2, by `aspace_exit_notification.rs`, by `fault_pager_roundtrip.rs`,
`fault_resume_modifies_pc.rs`, `fault_handler_declines_kills.rs`, `fault_forward.rs`,
`fault_redirect.rs`, `fault_handler_rebind.rs`, `fault_class_bindings.rs`, and
`fault_exception_redirect.rs`, by `thread_upcall.rs`, by `thread_memory.rs`, by
`thread_list_pages.rs`, and by `run_limit.rs`, respectively. Files are grouped by kernel
subsystem, mirroring the kernel's own source layout.

| File | Syscalls / behaviour exercised |
|---|---|
| `cap.rs` | `SYS_CAP_CREATE` (an endpoint or notification anchored or not) and `SYS_CAP_CREATE_THREAD`, `SYS_CAP_DERIVE` (a copy into the same `CSpace` or another, with attenuated rights or a badge), `SYS_CAP_MOVE`, `SYS_ENDPOINT_BADGE` (the badge read back, and the refusals: no Receive, another endpoint, a non-endpoint cap, a deleted handle), `SYS_ENDPOINT_IDENTIFY` (a match through badged, derived and copied caps, and through a key carrying Identify alone; no match for another endpoint or a non-endpoint cap; the refusals: a key without Identify, Receive and Grant included, a key whose `RIGHTS_ALL` derive, badged derive or copy does not regain it, a non-endpoint key, a deleted handle), `SYS_CAP_REVOKE`, `SYS_CAP_DELETE`, `CSpace` teardown, and the bounds of handle resolution (`lookup_bounds`); `create_untaken_argument_err`: each argument a type does not take (an anchor for an event queue, wait set, address space or `CSpace`, a size for an endpoint or notification, observers for anything but an event queue) is `InvalidArgument`, as is an uncreatable type, with no object, slot or debit; `derive_untaken_range_err`: a range on a type with none, or an offset without a length, is `InvalidArgument` and takes no slot |
| `cap_batches.rs` | The derivation-lock batches of `SYS_CAP_REVOKE`, `SYS_CAP_DELETE`'s reparent, `SYS_CAP_MOVE` and a dying `CSpace`'s drain, each over a child list of 16,384 copies: a TLB shootdown of the calling CPU, issued from another CPU while the call runs, is acknowledged before the call returns and within a bound, on the latency rig of `src/latency.rs` that the page-pool latency cases of `retype.rs` share ([core/kernel/docs/capability-internals.md § Global Derivation Lock](../kernel/docs/capability-internals.md#global-derivation-lock)) |
| `teardown_windows.rs` | The interrupt windows of the teardowns an owner sizes, each made by a `SYS_CAP_DELETE` on the latency rig and judged by a bracket around its stretch (reads of state its first and last steps change, so only a shootdown acknowledged between them counts): the dealloc cascade of a `CSpace` holding the last capabilities to 4,096 endpoints, a dying `CSpace`'s release pass over 16,384 copies, a thread's release of 4,098 death-observer nodes, an address space's frame-map release over 256 leaf tables, a dead `Mmio` object's withdrawal of 1,026 mappings, and the death posts of the rig's worker's own `SYS_THREAD_EXIT` to 4,098 observers ([core/kernel/docs/capability-internals.md § Teardown](../kernel/docs/capability-internals.md#teardown)); after a call inside which no probe was acknowledged, the cascade, the observer release, the withdrawal and the death posts grow the next call's fixture until it outlasts the probe's delay, up to 131,072 endpoints, 262,146 nodes or observers and 8,194 mappings (`src/latency.rs`, `attempt_growing`); and, for the observer release and the death posts, a call whose first probe inside the stretch is held for longer than the whole call, as a host that keeps the probe's CPU off would, is judged inconclusive rather than failed (`src/latency.rs`, `Bracket`), the held call made again on a growing fixture until a probe was issued inside its stretch, and the case failed when none was within the attempt budget (`attempt_held`) |
| `locked_windows.rs` | The interrupt windows of the walks and wake-all drains that hold a lock, each made on the latency rig: the drains of 512 waiters parked on a deleted notification, event queue and wait set and on an endpoint whose last receive-right slot goes (its receivers and its callers), judged by a bracket around the first and the last waiter's wake (each waiter's `THREAD_PLACEMENT_REMOTE_WAKES`), the stop of 1,024 threads bound to a dying `CSpace`, judged by a bracket around the newest and the oldest thread's `Exited` state, and `SYS_ASPACE_HOLD` over a space of 1,024 threads, judged by the call's first half ([core/kernel/docs/scheduling-internals.md § Lock Hierarchy](../kernel/docs/scheduling-internals.md#lock-hierarchy)); `src/arch/x86_64/ioport_withdraw_windows.rs` adds the withdrawal of a freed `IoPort` object bound to 1,024 threads. These three registry walks last about a millisecond or less on KVM and their fixtures cannot grow, so a call is conclusive only when the host runs the probe's CPU while it is under way, beside the worker's or in a turn inside the stop's bracket or the hold's and the withdrawal's first half: a host that runs the two CPUs in turn mostly ends a call inside one turn of the worker's CPU. With no call acknowledged within the attempt budget, the hold and the withdrawal fail with no conclusive call; the stop's bracket also counts an unacknowledged call whose first probe in the stretch returned within the end margin, so it can fail sooner with no probe acknowledged. Only a probe acknowledged inside a call passes it (`src/latency.rs`, `ATTEMPT_BUDGET_US`) |
| `aspace_hold.rs` | `SYS_ASPACE_HOLD` and `SYS_ASPACE_RELEASE` on spaces holding no thread: a non-address-space cap, the null handle and a stale handle are `InvalidCapability`; a cap with every right but `Hold` (`RIGHTS_AS_DELEGATE`) is `InsufficientRights` for both calls; a cap derived with `Hold` alone holds and releases; a derive and a copy of a cap without `Hold`, through `RIGHTS_ALL`, carry no `Hold` and are refused; release of an unheld space and hold of a held one are `InvalidState`, and the pair repeats; deleting a held, empty space succeeds and returns its memory |
| `dispatch.rs` | Syscall dispatch: the hot numbers (`SYS_IPC_REPLY` aside) and the cold numbers beside them, the last number below `SYSCALL_NR_BOUND` among them, reach their handlers, `SYS_SYSTEM_INFO(KernelVersion)` reaches its own, and a number at or past the bound (the bound, the next number, one whose low 32 bits name a syscall, the sign bit, `u64::MAX`) returns `UnknownSyscall` |
| `cap_info.rs` | `SYS_CAP_INFO` (tag, rights, sole reference, type-specific fields); the `InitInfo` RAM Memory descriptors against their caps; the `Phys` gate on the physical base |
| `sole_reference.rs` | `SYS_CAP_BIND_SOLE_REFERENCE`: one post per binding, at the fall to one reference or at the object's death, for a bind on a sole reference, a bind racing a delete, two bindings and bindings past one drain pass's budget; the leftovers of a pass reaching their queue through a busy CPU's tick, and while the CPU that left them stays in the kernel (an attempt whose observer's CPU took no timer tick in its window, by that CPU's late-tick record, is inconclusive), its pools donated from a Memory of their own that funds one of its whole size again after each; no post for a copy moved into another `CSpace`; a queue that outlives its capabilities; an exhausted observer pool; argument errors |
| `pstore.rs` | The persistent-store region the kernel hands init (`InitInfo.pstore_memory_cap`): its cap is a Memory cap of `PSTORE_REGION_BYTES` carrying exactly Map and Write, its mapping holds this boot's header, and a record written after the header reads back; the record the previous boot left is logged for the `pstore` case of `cargo xtask test`; a boot with no region logs that and passes |
| `retype.rs` | Retype primitive: pool donation (`SYS_POOL_DONATE`) and donation spill, `CSpace` growth, into the indirect directory region included, PT walk budget, kernel PT pool, and the page-pool latency cases: a TLB shootdown of a CPU deleting a pool of ten thousand donations, or seeding one large donation, is acknowledged within a bound while the call runs; and the machine-code stubs the address-space stop cases run, each written through a data mapping and then mapped executable, with `SYS_SYSTEM_INFO(InstructionCacheSyncs)` rising across that map (the instruction-fetch synchronisation of [docs/memory-model.md § Instruction-Fetch Coherence](../../docs/memory-model.md#instruction-fetch-coherence), which QEMU does not need to pass) |
| `mm.rs` | `SYS_MEM_MAP/UNMAP/PROTECT`, `SYS_MEMORY_SPLIT`, `SYS_MEMORY_MERGE`; `SYS_ASPACE_HARVEST`: the bitmap of a range reports exactly the pages touched since the last harvest (an unmapped page reads 0), a cap without `Map`, an unaligned or kernel-half range, and a count of 0 or past `MAX_HARVEST_PAGES` are refused, a bitmap the copy-out cannot write clears no accessed bit, and a kernel copy (`SYS_GETRANDOM`) into a page whose accessed bit a harvest cleared succeeds and sets it again; 64 KiB NAPOT groups: 16 pages of a 64 KiB-aligned physical run mapped at a 64 KiB-aligned VA read, on riscv64, a touch of one page as a touch of the group (on x86-64 as that page alone), a harvest span that cuts the group reads the group and clears none of its members, and each page reaches its own frame through a mapping that never forms a group; a partial unmap, a protect of one page and a remap of one page to another frame each demote the group, leaving every other page on its frame, and mapping, protecting or remapping it back re-forms it; a group forms when its pages are mapped one per call, and when a whole-group map finds one of them already mapped, and a whole-group map with no page-table frame left fails with `OutOfMemory`, leaving no page mapped and no frame counted; the frame map counts a group's pages as 16 leaves, 15 after a partial unmap, and 0 after the address space's teardown |
| `large_leaf.rs` | 2 MiB large leaves ([core/kernel/docs/memory-internals.md § Large Leaves](../kernel/docs/memory-internals.md#large-leaves)), seen through `SYS_ASPACE_HARVEST`, which reads a large leaf's one accessed bit for each of its pages: the 512 pages of a 2 MiB-aligned run mapped in order at a 2 MiB-aligned VA, by one call or by 32 calls of 16 pages, become one large leaf whose pages each translate to their own frame, and a mapping of the same frames one page off the congruence stays 4 KiB and reads the same bytes; a window with a hole, a page of other rights, frames one page off the congruence or, on x86-64, execute rights stays 4 KiB; a partial unmap, a protect of one page and a remap of one page each make it 4 KiB leaves again, leaving every other page on its frame, and mapping, protecting or remapping it back promotes it again; a harvest span that cuts the window reads the window and clears nothing, and with `HARVEST_SPLIT` a warm leaf is split so the next harvest reads each page's own bit while a cold one stays whole, and an unknown flag bit is refused with `InvalidArgument`, clearing nothing; the frame map counts the window's frames as 512 leaves, 511 after a partial unmap, none after an unmap of the whole window, and the address space's teardown releases them all; a thread on another CPU writes and reads back the window while it is split and promoted again, taking no fault and reading back every word it wrote |
| `memory_zero.rs` | `SYS_MEMORY_ZERO`: one call of a range that crosses 16-page batches returns 0, reads zero across it and leaves every page around it intact; a cap with Map alone or Write alone, a zero count, a range past the cap's end or overflowing, a range below the retype cursor and a deleted handle are refused, and a refused call zeroes nothing; on the latency rig, a TLB shootdown of the calling CPU issued while an 8,192-page zero runs is acknowledged before the call returns, the next call's zero grown up to 32,768 pages after a call inside which no probe was acknowledged (`src/latency.rs`, `attempt_growing`) ([core/kernel/docs/syscalls.md § `SYS_MEMORY_ZERO` (79)](../kernel/docs/syscalls.md#sys_memory_zero-79)) |
| `creation_windows.rs` | The interrupt windows of `SYS_CAP_CREATE` of an event queue, made on the latency rig of `src/latency.rs`: a TLB shootdown of the calling CPU, issued while a creation of a queue of 131,072 entries and 32,768 observer nodes runs, is acknowledged before it returns; after a call inside which no probe was acknowledged, the next call's queue grows until it outlasts the probe's delay, up to `EVENT_QUEUE_MAX_CAPACITY` entries (`src/latency.rs`, `attempt_growing`) ([core/kernel/docs/syscalls.md](../kernel/docs/syscalls.md)) |
| `mapping_windows.rs` | The interrupt windows of the mapping syscalls, each made on the latency rig of `src/latency.rs` over a span of an address space ktest never runs in: a TLB shootdown of the calling CPU, issued while the call runs, is acknowledged before it returns for `SYS_MEM_MAP`, `SYS_MEM_UNMAP` with flags 0 and with `MEM_UNMAP_RECLAIM_PTS`, and `SYS_MEM_PROTECT` of an 8,192-page Memory piece, mapped for the unmaps and the reprotect; after a call inside which no probe was acknowledged, the next call's span is grown up to 32,768 pages (`src/latency.rs`, `attempt_growing`) ([core/kernel/docs/memory-internals.md § Interrupt Windows of the Mapping Syscalls](../kernel/docs/memory-internals.md#interrupt-windows-of-the-mapping-syscalls)) |
| `memory_write.rs` | `SYS_MEMORY_WRITE`: one call of a range that crosses 16-page batches returns 0, holds the source's pages in order and leaves every page around it intact; a source mapped only in part fails the one call with `InvalidAddress` at its first unmapped page, whether that lies inside a batch, at a batch's start or first, with the pages before it written (the entry that wrote them ends at that page as a continuation, and the next is refused there); a cap with Map alone or Write alone, a zero count, a range past the cap's end or overflowing, a range below the retype cursor, a deleted handle, and a source not page-aligned, below the user floor, crossing the user top or in the kernel half are refused, and a refused call writes nothing; a source page of device memory (the probe device's Mmio page) is refused as the first page, and after a normal page fails the call with `InvalidAddress`, the normal page written; a source that is the destination's own mapping leaves it unchanged at the same pages, shifts it down from one page above, and carries the first page up from one page below ([core/kernel/docs/syscalls.md § `SYS_MEMORY_WRITE` (83)](../kernel/docs/syscalls.md#sys_memory_write-83)) |
| `memory_copy.rs` | `SYS_MEMORY_COPY`: one call of a range that crosses 16-page batches returns 0, holds the source's pages in order and leaves every page around it intact; a destination without Write or without Map, and a source without Map, are refused, while a source with Map alone and a destination with Map and Write alone are enough, and a refused call copies nothing; a zero count, a range past either cap's end or overflowing, a range below either side's retype cursor, a deleted handle on either side, and two ranges that share a page are refused, and a refused call copies nothing; pages a retype used and freed read through the copy as through a read-only mapping of the source cap; two ranges of one object that do not overlap are copied ([core/kernel/docs/syscalls.md § `SYS_MEMORY_COPY` (84)](../kernel/docs/syscalls.md#sys_memory_copy-84)) |
| `klog.rs` | `SYS_KERNEL_LOG_READ` / `SYS_KERNEL_LOG_BIND` refusals, fault lines as records, the bound notification's signal, binding replacement and clearing, the stall fallback and the record of the attach after it |
| `entropy.rs` | `SYS_GETRANDOM`, including an unmapped or read-only buffer refused with `InvalidAddress` and an over-maximum length refused with `InvalidArgument`; `SYS_ENTROPY_CONTRIBUTE` (`entropy_contribute_then_draw`, `entropy_contribute_cap_refusals`, `entropy_contribute_arg_refusals`) |
| `notification.rs` | `SYS_NOTIFICATION_SEND`, `SYS_NOTIFICATION_WAIT` (blocking and `notification_wait_timeout`) |
| `event.rs` | `SYS_EVENT_POST`, `SYS_EVENT_RECV` (blocking, `try_recv`, timeout) |
| `wait_set.rs` | `SYS_WAIT_SET_ADD/REMOVE/WAIT`, including two threads waiting on one set at once, each arrival on a member waking one of them, a member that takes several arrivals holding one ready-ring entry so another member's still reaches a waiter, a member's backlog served in turn while another member keeps taking arrivals, work a woken waiter leaves returned by a later wait, and a ready-ring entry skipped once its call's timeout empties the send queue, as [docs/ipc-design.md § Waiting on Multiple Sources](../../docs/ipc-design.md#waiting-on-multiple-sources) defines |
| `ipc.rs` | `SYS_IPC_CALL`, `SYS_IPC_REPLY`, `SYS_IPC_RECV`, `SYS_IPC_REPLY_RECV`, and the IPC buffer of `SYS_CAP_CREATE_THREAD` |
| `thread.rs` | `SYS_THREAD_WRITE_REGS` on a thread that has not started (`thread_configure`), `SYS_THREAD_START/YIELD/EXIT/READ_REGS/SET_PRIORITY/SET_AFFINITY/SLEEP` and `SYS_CAP_BIND_DEATH`; a priority change of a parked and of an exited thread (`set_priority_parked_and_exited`), of the caller (`set_priority_lowers_the_caller`), and of a thread running or queued on another CPU, which changes what that CPU runs (`set_priority_changes_the_order_on_another_cpu`); `read_regs_windows`: a register read copies the window its offset and length name; a thread starting itself is `InvalidArgument`; a start is refused until the registers were written, and the thread starts with the last file written (`rewrite_before_start`); the reserved badge word of `SYS_THREAD_SET_FAULT_HANDLER`; `SYS_CAP_DERIVE` over part of a priority band (`derive_band_enforced`, `derive_band_after_slot_reuse`, `derive_band_full_cspace`); the `SYS_CAP_CREATE_THREAD` priority arguments |
| `fpu.rs` | FPU / SIMD / V extended-state isolation across preemption and cross-CPU migration, a round trip back to the CPU that last held the state included; the initial state a new thread starts with |
| `hw.rs` | `SYS_MMIO_MAP`, `SYS_CAP_DERIVE` over a range of an `Mmio` or `Interrupt` cap (`mmio_derive_range`: a child over part of an aperture maps only its pages, a part of a part is derived in turn, the source keeps the whole range, and an unaligned or outside range, or a range of a Memory cap, is refused; `irq_derive_range`: a child over part of a range of ids and a part of that, the source keeping the whole, and a range outside it refused, a dropped high half included), `SYS_IRQ_REGISTER/ACK`, `SYS_IRQ_ROUTE` (`irq_route_holds_the_line`: a route through a cap without `RIGHTS_IRQ_MINT` or a range cap is refused, `irq_register` on a line not routed returns `InvalidState` and in another mode than the route's `InvalidArgument`, a second route through the same cap or another holder in the same mode succeeds and one in another mode is refused, the route outlives the last binding while a holder remains, and once neither a holder nor a binding remains the line routes in another mode), `SYS_IRQ_REMAP` (`irq_remap_refusals`: on riscv64 the switch and the remapping selectors of `SYS_CAP_INFO` return `NotSupported`; on x86-64 the switch is refused without `RIGHTS_IRQ_MINT`, for an unknown setting and while a line is routed (`InvalidState`), a routed line has no remapping entry with remapping off, and the handle count covers at least one CPU's device vectors; remapping is never turned on), `SYS_IRQ_MSG_ALLOC` (the mint and its refusals, the message selectors of `SYS_CAP_INFO`, one mode-0 binding of a message-signaled cap, mints until the CPUs' delivery slots, not the kernel's table, run out (a wired line then cannot route either), and a target freed for reuse by its last cap's delete and by a revoke of its authority; every free slot of every CPU minted and bound to one Notification, each with a message of its own, the bindings keeping the Notification once its cap is deleted until a revoke deletes each target's cap, after which as many targets mint again, each with its own message, and a mint that finds the `CSpace`'s pool spent returns `OutOfMemory` until a pool donation refills it), and a binding's reference on its Notification (once the Notification's caps are deleted, the binding keeps it and its funding Memory cap is not sole until the Interrupt cap goes) (`SYS_IOPORT_BIND`, range derivation of an `IoPort` cap and `SYS_SBI_CALL` are under `src/arch/<arch>/`) |
| `sysinfo.rs` | `SYS_SYSTEM_INFO`, including each `StackHighWater` class, the `LiveCSpaceCount` id count across a `CSpace` create and delete, the `InstructionCacheSyncs` count ktest's entry reads before it maps anything, which the Phase-9 sync of ktest's own image makes non-zero, and each `SpeculationControls` view: defined bits only on x86-64, `NotSupported` on riscv64, `InvalidArgument` for an unknown view; `endpoint_retype_bytes_funds_one_endpoint`: `EndpointRetypeBytes` is 72 bytes and two bits per CPU, and a grant of whole pages funds as many endpoints as its size class fits and no more; `smt_sibling_range`: each CPU's `SmtSibling` below `CpuCount`, `InvalidArgument` at `CpuCount` and at `u64::MAX`; `idle_halts_rise_across_a_sleep`: pinned to CPU 0, `IdleHalts` counts a halt within 50 sleeps of 2 ms, each verified by `ElapsedUs`, logging the sleeps a pass took when more than one; `idle_halts_mark_per_thread_and_cpu`: a new thread's first `IdleHalts` call returns `InvalidState` and its second a count, and with two CPUs or more a call after a move to another CPU returns `InvalidState`; `fair_ticks_count_a_spin`: a fair child pinned to CPU 0 reads at least one `FairTicks` tick within 5 spins of 20 ms, each read no more than the milliseconds between its two calls and one; `fair_ticks_mark_per_thread_and_cpu`: `FairTicks` returns `InvalidState` for a new thread's first call and a call after a move, as `IdleHalts` does; `late_ticks_words`: pinned to CPU 0, `LateTicks` `NEXT` reaches 0, after which `SPAN` is `InvalidState`, a word past `LOST` is `InvalidArgument`, and each record read is a tick period or more late with a host part no larger than its lateness; `late_ticks_mark_per_thread_and_cpu`: `LateTicks` returns `InvalidState` for a new thread's first call and a call after a move, as `IdleHalts` does; `sched_stages_words`: `SchedStages` refuses every word, the arm included, from a kernel built without its `sched-stages` feature, and from one built with it answers the arm with 0 and each stage and count word after it, with no more register switches closed than switches committed, and refuses the words past the arm; the three NUMA selectors (`NodeCount`, `CpuNode`, `NodeDistance`) are covered by `integration/numa_topology.rs` |
| `crypto.rs` | Shared `crypto` crate known-answer tests (SHA-512, Ed25519 verify, ChaCha20-Poly1305, Keccak-f[1600] and SHAKE, ML-DSA-65 verify) run on-target (not a syscall surface) |
| `init_layout.rs` | Kernel init-bootstrap ASLR draws: the `InitInfo` VA, init stack, and PIE image base lie in their windows |
| `boot_device.rs` | `InitInfo.boot_device` carries the boot ESP's GPT descriptor and its controller's PCI location, both flagged present and in range (not a syscall surface; runs with the boot handover tests) |
| `boot_reclaim.rs` | Every reclaimable Memory cap over a bootloader reclaim range (page-table frames, `BootInfo`, descriptor arrays, bundle non-module pages, AP trampoline) reads as zero through `SYS_MEM_MAP`, a single-page cap among them, and so does every frame-pool frame of drained RAM (not a syscall surface; runs first) |
| `numa_topology.rs` | The NUMA topology (`NodeCount`, `CpuNode`, `NodeDistance`, `CAP_INFO_MEMORY_NODE`): `NodeCount` is at least 1 and at most `MAX_NUMA_NODES`; every CPU's `CpuNode` is below it and `CpuNode` refuses `CpuCount`; `NodeDistance` is 10 from each node to itself, above 10 between two, and refused at `NodeCount`; every RAM Memory cap ktest holds reports a node below the count, the kernel having cut its RAM at every node boundary; a frame-pool page split from the first RAM cap reports that cap's node. It logs `numa nodes=N cpu_nodes=C ram_nodes=R remote=D` (`D` the distance from node 0 to node 1, 0 on one node), which a multi-node boot requires so the firmware's tables are seen to have reached the kernel |

Adding a new syscall means adding a section in the appropriate file here.

Architecture-only Tier 1 tests live under `src/arch/<arch>/` and run through
`crate::arch::run_unit`. On x86-64, `src/arch/x86_64/configure_wrapped_stack.rs` checks that
`thread_configure` refuses a stack top the entry alignment wraps below zero, and
`src/arch/x86_64/user_half_top.rs` that `mem_map` refuses the top user page
(`0x7FFF_FFFF_F000` at 4-level paging, `0xFF_FFFF_FFFF_F000` at 5-level) with
`InvalidAddress` and maps the page below it. Each architecture's
`ioport_syscalls.rs` holds its `SYS_IOPORT_BIND` and `IoPort` range-derivation tests (on x86-64 a
bind of ktest's wide `IoPort` cap; a child over one port of it and a part of that child's range, a
range outside refused and a range of a Memory cap refused; and a bind whose thread's `CSpace` is
deleted first, which returns the binding table with the `CSpace`'s pages and leaves the thread
refusing a bind; on RISC-V a bind returns `NotSupported`), and its `sbi_call.rs` its
`SYS_SBI_CALL` tests: the call reaches the SBI firmware on RISC-V, where the firmware's value comes
back in the secondary return register (a probe of SRST reads non-zero, one of an unimplemented
extension reads 0, and the `marchid` and `mimpid` reads succeed), and returns `NotSupported` on
x86-64. On x86-64, `src/arch/x86_64/ioport_withdraw_cost.rs` binds 8 threads, the rebuilds one batch
of the registry walk makes, through as many copies of ktest's wide `IoPort` cap as a thread's table
records and checks that deleting one copy costs at most 8 times deleting a copy bound to 8 threads
that keep no other binding: the withdrawal's rebuild of a bitmap does not grow with the kept
bindings' ports
([§ IoPort Bindings](../kernel/docs/capability-internals.md#ioport-bindings) in
core/kernel/docs/capability-internals.md).
`src/arch/riscv64/fp_refusal.rs` checks that an F/D instruction the hart refuses while the
thread's F/D and V units are on (`fadd.d` with a reserved rounding mode) kills the thread with the
illegal-instruction cause, rather than being taken as the first-use trap and re-executed
for ever.

### Tier 2 — `src/integration/`

Cross-subsystem scenario tests that exercise realistic multi-syscall workflows, listed in
`integration/mod.rs` dispatch order.
These catch bugs that unit tests miss — e.g. capability rights surviving an IPC
transfer, a suspended thread's state after a register write and resume, wait set ordering under
concurrent notification and queue events.

| File | Scenario |
|---|---|
| `thread_lifecycle.rs` | Full thread lifecycle: create → pin → configure and start → read\_regs while blocked → suspend by upcall, which cancels the wait → redirect with write\_regs → reply → exit |
| `thread_upcall.rs` | Asynchronous upcalls, as [docs/fault-handling.md § Asynchronous Upcalls](../../docs/fault-handling.md#asynchronous-upcalls) defines, in ten cases: a post to a thread not started or with no upcall handler is refused (`InvalidState`); a yielding thread takes the upcall at a syscall's return with its badge, cookie, point and instruction pointer, and resumes; a post during a delivery is delivered after the reply (a second is `QueueFull`); a syscall-point upcall stays pending on a thread that makes no syscall (`QueueFull`, read pending through `CAP_INFO_THREAD_UPCALL`); an `UPCALL_ANY_INSTRUCTION` upcall reaches a spinning thread at an interrupt's return and redirects it; a notification wait and a sleep return `Interrupted` and take the upcall; an upcall waits for a held page fault; a call queued, awaiting its reply, or entered with an upcall pending reads in a call and is not cut short, the upcall arriving at its return; a thread a post reaches while it spins has its next blocking wait refused; and a cap without `UPCALL`, an `UPCALL`-only cap's any-instruction post, and an undefined flag are refused |
| `death_notification_late_bind.rs` | A death observer bound after the thread already died still receives the retained exit reason |
| `aspace_fault_notification_late_bind.rs` | An address-space terminal-end observer bound after a thread in that space already faulted still receives the retained fault reason, which `CAP_INFO_ASPACE_END` reads back (not ended before the fault) as soon as the thread reads `Exited`; with 2+ CPUs, 16 rounds, each with a fresh space, pin the controller and the faulting thread to different CPUs and poll the thread's state without sleeping (bounded by elapsed time), and the thread carries 32 death observers whose posts follow its `Exited` commit, so a kernel that recorded the space's fault only after those posts would read the space as not ended |
| `aspace_fault_notification_once.rs` | An address space posts its terminal-end observers once: with one observer bound, two threads of a fresh space fault, the second only once the first reads `Exited`, and, with 3+ CPUs, in 8 further rounds with the controller on CPU 0 and the threads pinned to CPUs 1 and 2 and started back to back; after the threads and the space are deleted (a thread's deletion waits until it runs on no CPU, which a faulting thread leaves only after its posts), the queue holds exactly one entry, carrying the reason `CAP_INFO_ASPACE_END` read back, the first fault's |
| `aspace_exit_notification.rs` | `SYS_ASPACE_EXIT` from one thread of a fresh space, with code `0` and with code `7`, ends the space as a terminal fault does: the thread reads `Exited` with the encoded code, `CAP_INFO_ASPACE_END` reads the space ended with that reason (`0` included), a spinning thread of the space still runs, a third thread's later terminal fault leaves the reason as it was, and once the threads are deleted the space's observer and the exiting thread's observer each hold exactly one entry with the reason; an observer bound after the end receives it at once, once |
| `aspace_hold.rs` | `SYS_ASPACE_HOLD` and `SYS_ASPACE_RELEASE` on a fresh space whose threads run syscall programs (`src/program_space.rs`) and are told running from stopped by a counter: the hold stops a thread, which reads `THREAD_REGS_STOPPED` and whose start is `InvalidArgument`, and the release runs it again, over repeated rounds; a thread created and started during the hold runs at the release; a reply to a parked call, a fault resumed, and a call timeout that expires, each during the hold, take effect only after the release, the parked caller and fault-blocked thread reading `THREAD_REGS_SYSCALL` and `THREAD_REGS_FAULT` and refusing a register write once stopped; an exception whose handler declines it or goes away during the hold exits the thread at once with the fault's reason while the space's other thread stays stopped; a thread's hold of its own space is `InvalidArgument`; deleting the last cap of a held space kills its thread |
| `death_observer_outlives_queue_caps.rs` | An event queue bound as a thread's death observer and one bound as its address space's terminal-end observer stay allocated after their last caps are deleted and through the thread's terminal fault, which posts to both, and are freed when the thread and the address space are torn down (each binding holds a reference on its queue) |
| `cap_transfer.rs` | Cap rights flow through an IPC endpoint round-trip |
| `cap_transfer_large.rs` | IPC transfer of a cap with a multi-batch child list, both directions |
| `wait_concurrency.rs` | Wait set with concurrent notification + queue sources |
| `memory_lifecycle.rs` | Pool-frame map → protect → unmap, with the mapping state read (`src/page_view.rs`) after the map and after the unmap |
| `multi_caller_ipc_fifo.rs` | Three IPC callers at increasing priority levels, started one at a time, each once the one before reads as blocked in `SYS_IPC_CALL`, verify FIFO send-queue ordering: the labels come back 1, 2, 3 ([docs/ipc-design.md § Endpoints](../../docs/ipc-design.md#endpoints)) |
| `park_interrupted_upcall.rs` | A thread parked in a notification wait (untimed or timed), an `event_recv`, an `ipc_recv`, a wait-set wait or a `thread_sleep` and posted an upcall returns `Interrupted`, never a stale wake deposit |
| `reply_binding_displaced.rs` | A server that receives again without replying releases the caller its earlier receive bound, as [docs/ipc-design.md § The Call/Reply Model](../../docs/ipc-design.md#the-callreply-model) defines: a released `ipc_call` returns `Interrupted` and the released caller then parks on a notification, which a signal wakes; a released fault-blocked thread, still alive before the later receive, is killed with the fault exit reason; the later receive's caller gets its reply |
| `destroyed_source_interrupts.rs` | Every waiter parked on a notification (two untimed or two timed), an event queue (two), or a wait set (two) destroyed under it returns `Interrupted`, never a fabricated success, as [docs/ipc-design.md § Notifications](../../docs/ipc-design.md#notifications), [§ Event Queues](../../docs/ipc-design.md#event-queues), and [§ Waiting on Multiple Sources](../../docs/ipc-design.md#waiting-on-multiple-sources) define |
| `endpoint_no_receiver.rs` | Once no capability with an endpoint's Receive right is left, nothing waits on the endpoint for a receiver, as [docs/ipc-design.md § Endpoints](../../docs/ipc-design.md#endpoints) defines: a call queued when the last one is deleted returns `NoReceiver` and the next call fails at once with it; a call still waits while the only one sits in another `CSpace`, and that `CSpace`'s teardown releases it with `NoReceiver`; two receivers parked on copies stay parked through the copies' revoke, which leaves the controller's capability, and its delete releases both with `NoReceiver`; a fault delivered to the endpoint, queued when its last Receive-right capability goes or after, is unhandled and the faulting thread exits with the fault's exit reason |
| `queued_waiters_fifo.rs` | Two threads waiting on one notification or event queue are woken in arrival order, as [docs/ipc-design.md § Notifications](../../docs/ipc-design.md#notifications) and [§ Event Queues](../../docs/ipc-design.md#event-queues) define: each delivery wakes the longest waiter only, and a queued waiter whose timed wait expires (at the head or the tail) leaves the other waiting for the next delivery |
| `cap_delegation_chain.rs` | Multi-level rights attenuation and cascaded revocation |
| `varstore_isolation.rs` | Whether the running system can change and delete `SecurityFloor`, the variable the bootloader writes with the boot-chain lock's attributes: through a boot `Mmio` aperture that covers a base where the architecture's `varstore` module says the firmware variable store's flash may lie (which the bootloader hands on only where a firmware table names a window there, as the `varstore` case's test-only `MCFG` does) (QEMU `virt`'s second pflash unit; on x86-64 the bottom of OVMF's flash below 4 GiB), child threads program the record's data to 0 and delete the record, as the firmware's flash driver writes, then write it anew after the last record when both reached the flash, each attempt logged as reached, unchanged, other or faulted with its cause; it logs one verdict, `writable`, `refused` or `unreachable` (no aperture reaches into the window at any base), and fails on any other result, an aperture that reaches into a window without covering it included. The `varstore` xtask case judges the verdict against the result measured on the firmware it boots ([docs/boot-media.md § Firmware Variable Store](../../docs/boot-media.md#firmware-variable-store); [docs/testing.md](../../docs/testing.md#variable-store-isolation-varstore-case) § Variable-store isolation) |
| `tlb_coherency.rs` | Map/unmap cycles across CPUs to exercise TLB shootdown, then the same with `mem_unmap_reclaim` |
| `retype_reclaim.rs` | Auto-reclaim invariant for every retypable kernel object |
| `cspace_nested_teardown.rs` | Deleting the root of a 256-deep chain of nested `CSpace`s, each held only by its predecessor's slot, reclaims every one in bounded kernel stack ([core/kernel/docs/capability-internals.md § Teardown](../kernel/docs/capability-internals.md#teardown)) |
| `mem_map_retyped_refused.rs` | `mem_map` refuses, with `InvalidArgument`, the pages a Memory cap has retyped into a `CSpace`, and maps the page past its retype cursor ([docs/capability-model.md § Typed Memory](../../docs/capability-model.md#typed-memory)) |
| `freed_object_bytes_zeroed.rs` | A dead Thread's and `CSpace`'s bytes read zero through the Memory cap they were retyped from, once the retype cursor rolls back over them or the drain reset leaves them above it; only the allocator's free-list header of a freed page run survives ([core/kernel/docs/cross-boundary-disclosure.md](../kernel/docs/cross-boundary-disclosure.md) § Kernel state in donated memory) |
| `retype_over_mapped_refused.rs` | A retype from a Memory cap whose page some address space maps fails with `OutOfMemory` and leaves the cap's ledger and retype cursor as they were; the refusal follows the frame through a split and a merge, and lifts once the page is unmapped or the address space mapping it is destroyed; a reclaiming span unmap of 17 physically discontiguous pages releases every frame, past the kernel's 16-run release batch ([docs/capability-model.md § Typed Memory](../../docs/capability-model.md#typed-memory)) |
| `mmio_revoke_unmaps.rs` | Revoking an `Mmio` cap unmaps, with TLB shootdown, the mapping made through its descendant while a reader on another CPU uses it; the reader's next load faults ([docs/capability-model.md § Mmio](../../docs/capability-model.md#mmio)) |
| `mmio_spill_withdrawn.rs` | An `Mmio` capability mapped at 12 distinct places of one address space (past its object's 4 inline mapping records, into two chained spill chunks), one of them twice, has every place unmapped when it is deleted ([core/kernel/docs/capability-internals.md § Mmio Mappings](../kernel/docs/capability-internals.md#mmio-mappings)) |
| `range_copy_lineage.rs` | A range-capability lineage root (an `IoPort` split on x86-64, an `Mmio` split on riscv64) takes 129 live copies, derived from it or from a copy, and deleting the root keeps the lineage usable ([core/kernel/docs/capability-internals.md § Copies and Lineages](../kernel/docs/capability-internals.md#copies-and-lineages)); a copy into a `CSpace` whose pool cannot back both its body and its slot fails with `OutOfMemory` until a pool donation, and a copy moved out of that `CSpace` outlives it: the dead `CSpace` returns its donations at once but for the arena page holding the copy's body, which returns when the copy is deleted ([§ Body Arena](../kernel/docs/capability-internals.md#body-arena)) |
| `arena_reclaim.rs` | A `CSpace` whose own pool donation holds a Memory tail its arena funded (the tail split by a thread bound to it, then donated to it), and a pair of `CSpace`s funding each other's donated tails, are reclaimed when they die: every donation comes back while the tails live, and every page, the kept arena pages included, is back in the Memory capability once the tails go; a `CSpace` with free slots but a spent growth budget refuses an `Mmio` copy with `OutOfMemory` until the top-up `syscall_abi::cspace_topup_pages` computes; a donation recorded on a record page, with at least two kept arena pages holding bodies moved out of the dead `CSpace`, comes back cut around them and is whole once they go, as does, on x86-64, a donation two of whose kept pages were carved from a freed port-binding table's pages ([core/kernel/docs/capability-internals.md § Body Arena](../kernel/docs/capability-internals.md#body-arena)) |
| `irq_shared_line.rs` | Each scenario routes the UART's interrupt line through a route-holding copy; then two derivations of the line (the stand-in device: setting its transmit-empty interrupt enable raises the line), bound to two notifications, are each signalled by one raise; the line stays masked until both acknowledge, an acknowledgement through an unbound derivation changes nothing, deleting an owing derivation unmasks the line for the other, and a rebind keeps one binding; the line holds 64 bindings and refuses a 65th with `QuotaExceeded`, and deleting the only cap of the one notification all 64 name removes no binding (a further copy is still refused), while once the 64 are rebound to a fresh notification and all acknowledge, a raise signals it; last, the line's route records the trigger and polarity mode (level-triggered, active-high), a first binding passing it binds, a binding or a rebind of another mode is refused with `InvalidArgument` and binds nothing (with the first acknowledged, a raise signals it alone), a second binding of the same mode binds and signals both, both are signalled again at the unmask while the line is held asserted across their acknowledgements (which an edge-triggered line would not), once the bindings are gone the holder keeps the route and its mode (a route in another mode is refused), once the holder goes a new route takes another mode, and a mode with a bit outside `IRQ_MODE_MASK` is refused ([core/kernel/docs/syscalls.md § `SYS_IRQ_REGISTER`](../kernel/docs/syscalls.md#sys_irq_register-30)) |
| `priority_preemption.rs` | A runnable RT-class thread runs ahead of a CPU-bound spinner at the highest fair level on its CPU within a wall-clock budget, which does not resolve the preemption at the wake from a slice expiry (host-tested instead, and checked by `rt_wake_preempt.rs`) ([core/kernel/docs/scheduler.md § Scheduling Classes](../kernel/docs/scheduler.md#scheduling-classes)) |
| `rt_wake_preempt.rs` | A self-wake of a level-26 waiter by a level-22 waker pinned to the same CPU runs the waiter before the waker's `notification_send` returns; a level-26 waiter woken from CPU 0 onto CPU 1, which a level-22 spinner keeps busy, runs within 2 ms over 200 wakes, at the median up to 16 CPUs (`UNSCALED_CPUS`), and past them at the minimum of the rounds whose wake came within 3 ms of the waiter's previous run and found the waiter blocked, as the round before's wake did (in phase with the spinner's slice), logging `rt_wake_preempt: wake-to-run min_us=.. median_us=.. p99_us=.. worst_us=.. in_phase=..` and, past 16 CPUs, `rt_wake_preempt: in-phase wake-to-run min_us=` ([core/kernel/docs/scheduler.md § Wake Preemption](../kernel/docs/scheduler.md#wake-preemption)) (≥ 2 CPUs) |
| `memory_zero_preempt.rs` | A level-22 thread on CPU 1 running the zeroing loop (`src/zero_loop.rs`: write a pattern to each 16-page batch of 8,192 pages, zero all of them in one `SYS_MEMORY_ZERO`), while a thread on CPU 0 wakes a level-26 waiter pinned to CPU 1 once a call after the loop's first is under way, ends the entry of the call the wake lands in as a continuation at a batch boundary, and the waiter runs before the zeroer is back in user mode, finding a zeroed prefix of whole batches short of the piece and the rest intact; the call then returns 0 with the whole piece zeroed; with the waiter at the zeroer's own level, the expiry of the zeroer's slice ends the entry the same way; the wake finds the thread inside a call however long the host holds the waking CPU, and an attempt whose wake landed in the call's last batch, or found the thread in user mode, is made again, up to 16 attempts, and a run with no conclusive attempt fails ([core/kernel/docs/syscalls.md § `SYS_MEMORY_ZERO` (79)](../kernel/docs/syscalls.md#sys_memory_zero-79)) (≥ 2 CPUs) |
| `memory_zero_held.rs` | A hold of an address space ends a long `SYS_MEMORY_ZERO` of a thread of it at the call's next batch as a continuation and holds the thread there, at the syscall instruction with the call's arguments advanced past the pages zeroed, the zeroed prefix and the rest intact; the release completes the call. An attempt whose call ended before the hold landed is made again, up to 16 times ([core/kernel/docs/syscalls.md § Continued Syscalls](../kernel/docs/syscalls.md#continued-syscalls)) (≥ 2 CPUs) |
| `mem_unmap_preempt.rs` | A `SYS_MEM_UNMAP` of an aliased span (`src/alias_span.rs`) by a level-22 thread on CPU 1: a peer at its level on that CPU, woken once the call is under way, runs while the call is part done (the span's first page cleared and its last still mapped, read through a thread of the space) within a bound of four slices and a margin, scaled past 16 CPUs; an inconclusive attempt is made again with the span doubled, and after every attempt the whole span is unmapped ([core/kernel/docs/syscalls.md § Continued Syscalls](../kernel/docs/syscalls.md#continued-syscalls)) (≥ 2 CPUs and `SchedControl`) |
| `mapping_call_delivery.rs` | A run-limit fault and a syscall-point upcall delivered to a thread on CPU 1 inside a `SYS_MEM_UNMAP` of an aliased span (`src/alias_span.rs`), its span grown as in `mem_unmap_preempt.rs` until a delivery lands at a continuation: the held thread's registers name the rest of the span past a 2 MiB boundary and its instruction pointer the syscall instruction, a resume reply makes the rest of the call, which returns success, and no frame of the piece is left mapped ([docs/fault-handling.md § Delivery points](../../docs/fault-handling.md#delivery-points)) |
| `rt_wake_placement.rs` | A level-24 worker whose preferred CPU, CPU 1, runs a yielding level-24 spinner is woken 16 times from the harness at level 30 on CPU 0, while CPU 2 runs a floor-level spinner and CPU 3 a level-24 one, every busy CPU reading the same load: no wake lands on CPU 0 or CPU 3, and at least half leave CPU 1, an RT wake going to a CPU where it runs at once ([core/kernel/docs/scheduler.md § Thread Assignment](../kernel/docs/scheduler.md#thread-assignment)); logs `rt_wake_placement placed=..` (≥ 4 CPUs and `SchedControl`) |
| `fair_share_progress.rs` | A thread at the lowest fair level runs beside a CPU-bound one at the highest fair level on its CPU within a wall-clock budget, which strict priority across the fair levels would not let it ([core/kernel/docs/scheduler.md § Scheduling Classes](../kernel/docs/scheduler.md#scheduling-classes)) |
| `fair_wake_behind_callers.rs` | A fair sleeper woken at the tail of its CPU's fair queue runs within two turns of the queue it is linked behind while seven fair callers keep a fair server at logd's level busy with `SYS_IPC_REPLY_RECV`, the bound of a thread at the tail ([core/kernel/docs/scheduler.md § Run Queue Structure](../kernel/docs/scheduler.md#run-queue-structure), "The due point"): with the server and the sleeper pinned to CPU 0 and the callers to the others, every round of the sleeper spans at most its sleep, a tick, two slices of the server and a tick, and a tick at either end for its own runs (50 ticks budget); with every thread unpinned, every round of a sleeper pinned to CPU 0 spans at most its sleep, a tick, two turns of each other thread and a tick, and a tick at either end (190 ticks budget), as § Service Call Latency's reverse direction states ([core/kernel/docs/scheduler.md § Service Call Latency](../kernel/docs/scheduler.md#service-call-latency)); the ticks are the fair ticks of CPU 0 the sleeper reads with `SYS_SYSTEM_INFO(FairTicks)` after each round, the kernel's own unit for the bound, and CPU 0's tick is the one that wakes a sleeper that slept on CPU 0, so a host that stops CPU 0 stops the wake and the count together; an unpinned sleeper's whole run is judged against its rounds' budgets in milliseconds (needs `SchedControl` and 2 CPUs) |
| `pulled_server_keeps_pass.rs` | A fair server answering calls from a fair caller pinned to the last CPU, where an RT worker it signals spins 4 ms per call while two fair spinners wait and every other CPU runs one: nine in ten of 40 calls return within 5 ms of the end of that work, which the worker records, so a busy CPU that pulls the server keeps its pass and does not make it wait out its running spinner's slice; the server's pulls are logged ([core/kernel/docs/scheduler.md § Load Balancing](../kernel/docs/scheduler.md#load-balancing)) (needs `SchedControl` and 2 to 16 CPUs) |
| `handoff_pair_progress.rs` | A fair thread started on CPU 0 beside a fair server and caller pinned there, which call and reply in a loop with `SYS_IPC_REPLY_RECV` and have made 1,000 round trips, takes its turn and posts its bit within a wall-clock budget, with the pair making more round trips after the thread ran: the pair runs on one turn moved between its threads by the call and back by the reply, so passing each other at the front of the CPU's queue does not hold it for good ([core/kernel/docs/scheduler.md § Service Call Latency](../kernel/docs/scheduler.md#service-call-latency)) (needs `SchedControl`) |
| `pinned_reply_passes.rs` | A fair caller pinned to the last CPU, beside a CPU-bound spinner at fair level 20 pinned there, calls a fair server pinned to CPU 0 back to back for 300 ms: nine in ten calls return within 5 ms, a quarter of the spinner's slice, so the reply passes the caller on its own CPU rather than leaving it behind the spinner, and at 16 CPUs or fewer at least one call misses that bound, so the caller's turn ran out and sent it behind the spinner rather than a pass refilling it; the spinner's share of its solo steps is logged, not judged ([core/kernel/docs/scheduler.md § Service Call Latency](../kernel/docs/scheduler.md#service-call-latency)) (needs ≥ 2 CPUs and `SchedControl`) |
| `direct_switch_order.rs` | A waker that blocks in the same syscall switches straight to the fair thread its wake passed only when that thread, linked in the front segment, would run next, and the CPU runs its threads in the order the link and the selection give ([core/kernel/docs/scheduler.md § Thread Assignment](../kernel/docs/scheduler.md#thread-assignment)): the harness pins itself to CPU 0 and starts each case's threads pinned to CPU 1, where they stamp a shared sequence counter. A fair caller's call to a parked fair server with a fair thread queued at the tail behind it has the server receive before that thread runs again; a fair server that answers its caller with a plain `SYS_IPC_REPLY`, passing it into the front segment, and then calls a second parked fair server has the caller return before the second server receives; an RT caller's call to a parked fair server with an RT thread of its level queued behind it has that thread run before the server receives; and a fair caller's call to a fair server pinned to CPU 0 has the server receive on CPU 0. Every case's threads finish (needs ≥ 2 CPUs and `SchedControl`) |
| `idle_pull_starved_ready.rs` | An unpinned fair thread queued behind an RT thread spinning on the last CPU with no syscall runs within a wall-clock budget while the other CPUs idle, over 8 rounds of a fresh thread each: an idle CPU pulls it, though one queued thread is below the balancer's imbalance threshold ([core/kernel/docs/scheduler.md § Load Balancing](../kernel/docs/scheduler.md#load-balancing)) (≥ 2 CPUs) |
| `rt_push_waiting.rs` | An unpinned RT thread at level 24 queued behind a level-28 thread spinning with no syscall on CPU 1 runs within a wall-clock budget while fair threads spin on CPUs 0, 2 and 3, so no CPU idles, over 8 rounds of a fresh thread each: CPU 1's tick pushes it to a CPU running a fair thread ([core/kernel/docs/scheduler.md § Load Balancing](../kernel/docs/scheduler.md#load-balancing), "RT push"); logs the slowest round's time from unpin to run (needs 4 CPUs and `SchedControl`) |
| `smt_siblings.rs` | Pinned to each CPU in turn, the test reads the core key the CPU reports in user mode (`crate::arch::core_key`: on x86-64 from CPUID leaf 1FH or 0BH, on riscv64 the CPU index), and requires each `SmtSibling` ring to be exactly its key group in ascending index order, wrapping; logs `smt cores=.. threads_per_core=.. on .. CPUs` |
| `busy_cpu_placement.rs` | A floor-level worker on the last CPU, whose load floor-level spinners pinned there keep past the imbalance threshold, parks and is woken 32 times, each wake placed by least load, while a yielding spinner keeps CPU 0 busy with nothing queued: no wake lands on CPU 0, whose linked idle thread counts in its load ([core/kernel/docs/scheduler.md § Load Balancing](../kernel/docs/scheduler.md#load-balancing)), and, when a core holds neither CPU 0 nor the last CPU, none lands beside them (§ SMT Awareness); logs `busy_cpu_placement placed=..` (≥ 3 CPUs) |
| `async_wake_placement.rs` | A fair worker whose preferred CPU, the last CPU, runs the harness parks on a notification and is woken 16 times by the harness's `notification_send` from that CPU, a wake with no pass, while the other CPUs idle: each wake that lands off the last CPU counts one wake move, which a pull may follow, or no wake move and a pull, and at least half land off it by a wake move, a fair wake leaving a busy preferred CPU for an idle one ([core/kernel/docs/scheduler.md § Thread Assignment](../kernel/docs/scheduler.md#thread-assignment)); in a 17th round the harness holds the last CPU until an idle CPU pulls the worker queued there before its park, and the CPU the worker sees itself pulled to is off the last CPU with a pull counted; the CPU that round wakes on, which a second pull can change, is logged ([core/kernel/docs/scheduler.md § Load Balancing](../kernel/docs/scheduler.md#load-balancing)); logs `async_wake_placement placed=.. pulled=..` (≥ 2 CPUs) |
| `numa_wake_placement.rs` | On a boot of 3 CPUs or more in which some CPU shares its node with another (skips otherwise), a worker whose preferred CPU P runs the harness at its RT level parks on a notification and is woken 16 times by the harness's send from P, while every other CPU idles, so that they tie on load, rank and busy siblings and differ only by node: for a fair worker and an RT worker below the harness's level, at least half the wakes land on a CPU of P's node other than P ([core/kernel/docs/scheduler.md § NUMA Awareness](../kernel/docs/scheduler.md#numa-awareness)). P is chosen so that a node-blind scan's first idle CPU lies on another node; it logs `numa_wake_placement fair nodes=N home_node=H other_node=O discriminates=D` and the same for `rt`, `D` false on a layout where no such P exists, as on one node, where every CPU is of P's node and the case tests only that the wake leaves its busy preferred CPU for an idle one; the node term is tested on the two-node ktest boot (`--cpus 4 --numa-nodes 2 --mem 1024`) |
| `thread_placement.rs` | `SYS_CAP_INFO` `CAP_INFO_THREAD_PLACEMENT` refuses a non-Thread cap and an unknown view past `THREAD_PLACEMENT_FRONT_STEALS` (`InvalidArgument`) and reads the calling thread's CPU below the CPU count; a child pinned to CPU 1 parked in an `ipc_call` and replied to by the harness on CPU 0 counts one remote wake, no wake move and no pull, at most one idle wake, and reads CPU 1 ([core/kernel/docs/scheduler.md § Placement Counters](../kernel/docs/scheduler.md#placement-counters)) (remote-wake check needs ≥ 2 CPUs) |
| `sync_ipc_placement.rs` | A call that finds its server parked places a fair server the caller does not outrank on the caller's CPU K whatever K queues (the pass), and an RT server there when K queues no thread but its idle thread and the server does not outrank the caller, or outranks it but last received through `SYS_IPC_REPLY_RECV` and the caller has no hard affinity, and leaves it to the other rules otherwise ([core/kernel/docs/scheduler.md § Thread Assignment](../kernel/docs/scheduler.md#thread-assignment)): the harness on CPU 0 starts a caller pinned to K = 2 and an unpinned server last run on CPU 1 (on K in one case), and over 8 round trips per case the server reads its own `CAP_INFO_THREAD_PLACEMENT` counts around each receive. Every round whose wake reached the rule is judged: it is placed on K and runs there (unless pulled) for two fair threads, including one with a fair spinner pinned to K queued behind the caller, for two RT threads of one level, and for an RT server that replies with `SYS_IPC_REPLY_RECV` to a fair caller that clears its affinity on K right before each call (from its second round, its first receive being a plain one); it is not placed on K with an RT pair and a fair spinner pinned to K queued behind the caller, with an RT server that replies to a fair caller with `SYS_IPC_REPLY`, or with an RT server that replies with `SYS_IPC_REPLY_RECV` to a fair caller pinned to K, whether the server parks on CPU 1 or on K. No round of those cases runs on K unless a pull moved the server there, and a case the rule allows fails with no round counted (needs ≥ 3 CPUs and `SchedControl`) |
| `reply_recv_placement.rs` | `SYS_IPC_REPLY_RECV` wakes its fair caller after its receive has decided, onto the server's CPU when the receive parks and into the front of that CPU's fair queue when it binds a queued caller ([core/kernel/docs/scheduler.md § Service Call Latency](../kernel/docs/scheduler.md#service-call-latency)): the harness on CPU 0 starts a server pinned to CPU 1 (P) that serves a fair caller C with `ipc_reply_recv`, and over 8 calls per case C sleeps a tick on its case's CPU, for a fresh turn, and reads its own `CAP_INFO_THREAD_PLACEMENT` counts around each call. When the reply-and-receive parks (C last ran on CPU 2), every round whose wake reached the synchronous wake rule is placed on P and runs there unless pulled. When it binds a second caller pinned to CPU 2 that queued while the server held C's request (C last ran on P), no round reaches the rule and every round runs on P unless pulled; a round whose wake linked C off P is excluded when its call returned late enough in C's turn that the turn can have run out, and fails otherwise. In the runs-on case, which is the binds case with C pinned to P, the server returns from its reply-and-receive before C returns from its call in every round whose receive bound the queued caller, and C returns on P; a round whose receive parked, the second caller not yet queued, which the server's own remote-wake count (`THREAD_PLACEMENT_REMOTE_WAKES`) shows moved across it, is excluded. A case fails with no round counted (needs ≥ 3 CPUs and `SchedControl`) |
| `fault_reply_placement.rs` | A fault resume answered by `SYS_IPC_REPLY_RECV` whose receive parks wakes the faulter through the synchronous wake rule, unless the faulter's turn ran out while a fair handler served the fault on it, and a fault delivery from an unpinned faulter admits a handler that outranks it onto the faulter's CPU ([core/kernel/docs/scheduler.md § Service Call Latency](../kernel/docs/scheduler.md#service-call-latency)): a fair faulter, pinned to CPU 2 before each store, where it sleeps a tick for a fresh turn, and then unpinned, faults on an unmapped scratch page 8 times per case after one warm-up, and a handler on CPU 1 maps a frame and resumes it with `ipc_reply_recv`. With the handler pinned to CPU 1 at the fair level or at an RT level, each resume raises the faulter's wake count by one and the faulter runs on CPU 1 unless pulled when its local placements rose, in at least half the counted rounds, a fair round with no wake counted being left out when its span from the sleep can have run the turn out; with an RT handler unpinned after its first park, each delivery raises the handler's wake count by one, and in at least half the rounds the handler's local placements rose and its receive returned on CPU 2, with the faulter's resume on the handler's CPU unless pulled; with a fair handler that runs through twice the turn's ticks of its CPU's timer, counted with `SYS_SYSTEM_INFO(FairTicks)`, before each reply, no resume raises the faulter's wake count, a round whose hold reached its time cap short of those ticks being left out (needs ≥ 3 CPUs and `SchedControl`) |
| `rt_reply_pull.rs` | A plain `SYS_IPC_REPLY` from an RT server that then runs on wakes its fair, unpinned caller into the front segment of the server's CPU's fair queue, and an idle CPU pulls it within the idle pull's bound while the server works on ([core/kernel/docs/scheduler.md § Thread Assignment](../kernel/docs/scheduler.md#thread-assignment) and § Load Balancing): the harness on CPU 0 starts an RT server pinned to CPU 1 that replies plain and spins 200 ms per call, and a fair caller starting each of 4 calls from CPU 2 with its affinity cleared. In every round the caller returns while the server still spins, and its `CAP_INFO_THREAD_PLACEMENT` pull count rose (needs ≥ 3 CPUs and `SchedControl`) |
| `affinity_lent_turn_latency.rs` | A hard-affinity change moving a thread off the CPU it runs on takes effect within one time slice even while it is a fair server running on turns its callers lent it ([core/kernel/docs/syscalls.md § `SYS_THREAD_SET_AFFINITY`](../kernel/docs/syscalls.md) and [core/kernel/docs/scheduler.md § Timer-Driven Preemption](../kernel/docs/scheduler.md#timer-driven-preemption)): the harness on CPU 0 runs a fair server pinned to CPU 1 that serves a backlog from two fair callers on CPU 2 through `SYS_IPC_REPLY_RECV` and never parks, then moves it to CPU 0 and back twice, each move taking at most 20 ms, twice the one-slice bound of the server's level, scaled past 16 CPUs (§ Tier S) (needs ≥ 3 CPUs and `SchedControl`) |
| `ipc_receiver_order.rs` | A call takes the receiver its CPU's four-slot parked-receiver table records for the endpoint when that CPU queues no thread but its idle thread, otherwise the longest-waiting queued receiver, else one parked in another CPU's slot, those of the caller's NUMA node first, and never fails for a full table or a missing record ([core/kernel/docs/ipc-internals.md § Wait Queues](../kernel/docs/ipc-internals.md#wait-queues)): the harness on CPU 0 waits for one caller report per phase and checks the receiver id each reply recorded. `pinned_pool`: one pinned receiver per CPU 0 to 3 on one endpoint, four calls from each of CPUs 3, 2, 1 and 0 reach that CPU's receiver, which replies on it, and no receiver counts a remote wake. `unpinned_pool`: receivers parked from CPUs 2, 1 and 2 are reached from CPUs 1, 2 and 3 in the order U1, U2 (the first park from CPU 2, in its slot), U3 (the queue head). `fifo_fallback`: four calls from CPU 2 reach its receiver, one from CPU 0, with no record and an empty queue, the receiver in CPU 1's slot, and a call from CPU 2 while its receiver holds a reply reaches CPU 1's. `full_table`: with CPU 3's table filled by four other endpoints, a call from CPU 3 reaches the evicted receiver at the queue head, never a refusal, then the receiver in CPU 1's slot. `stress`: a receiver parked on CPU 1 is removed by thread deletion, endpoint destruction or an expired timed receive (3 rounds each), and a call from CPU 1 then reaches the receiver parked on CPU 2. `near_node`: where CPU 3 alone of CPUs 0 and 3 shares CPU 2's NUMA node (`--numa-nodes 2` on x86_64; on riscv64 the boot hart's place moves the CPUs between nodes from boot to boot), a call from CPU 2 reaches a receiver on CPU 3 before one parked earlier on CPU 0, then, CPU 3's gone, CPU 0's; on any other layout, one node included, both calls reach CPU 0's, first in index order (needs 4 CPUs and `SchedControl`) |
| `shared_memory_two_aspaces.rs` | One Memory cap mapped into two `AddressSpace` caps; a store through ktest's mapping reads back through a thread of the new address space |
| `cap_move_into_fresh_cspace_then_ipc.rs` | `cap_move` an endpoint into a child cspace; the child IPC-calls through its local slot; parent receives via a sibling cap |
| `cross_cspace_revoke_no_alias.rs` | A cross-`CSpace` `cap_revoke` does not let a recipient's stale handle alias a recycled slot (#349) |
| `cap_generation_stale_handle.rs` | A same-`CSpace` stale cap handle fails closed after its slot is freed and recycled (#349) |
| `cap_generation_wide.rs` | A slot recycled 256 times keeps the handle from 256 recycles earlier stale; a handle with an altered high half, a call transferring the stale handle, and a cap-bearing call or reply with no IPC buffer are refused (#637) |
| `fpu_survives_ipc_call.rs` | The FPU register file survives a raw `SYS_IPC_CALL` round-trip across CPU migration |
| `fault_kills_thread.rs` | A genuine userspace page fault kills the thread |
| `child_stack_guard.rs` | A frame larger than a child's `ChildStack` and its guard together faults in the guard (the `lowuser` targets' inline stack probes) instead of storing below it |
| `fault_pager_roundtrip.rs` | A userspace pager resolves a page fault and resumes the thread |
| `fault_resume_modifies_pc.rs` | A fault handler edits the fault-blocked thread's registers and resumes it at a new instruction pointer |
| `fault_handler_declines_kills.rs` | A fault handler replying `FAULT_REPLY_KILL` terminates the faulting thread as an unhandled fault |
| `fault_forward.rs` | A virtual-memory handler replying `FAULT_REPLY_FORWARD` hands the fault to the thread's exception handler, as [docs/fault-handling.md § Reply](../../docs/fault-handling.md#reply) defines: the same message, the exception binding's badge, and the forwarder's word as data word 4, the thread still fault-blocked with its registers readable until that handler resumes it; with no exception handler bound the forward kills as a decline, and a forward of an exception delivery is a decline; a forward of a `SYS_GETRANDOM` copy's fault is a decline that fails the syscall with `InvalidAddress`, the exception handler receiving nothing; and a rebind of the exception class while the forwarded delivery waits there delivers it again under the new binding, the forwarder's word still data word 4 |
| `fault_redirect.rs` | A fault handler replying `FAULT_REPLY_REDIRECT` hands the fault to the endpoint its reply names, as [docs/fault-handling.md § Reply](../../docs/fault-handling.md#reply) defines: the same message, the named cap's badge (a cap with no rights), and the redirector's word as data word 4, the thread still fault-blocked with its registers readable until the target backs the page and resumes it; a redirected `SYS_GETRANDOM` copy's fault is held by the target and its resume restarts the syscall, which succeeds; a redirect naming a Notification cap fails the reply with `InvalidCapability` and kills as an unhandled fault; the target's `FAULT_REPLY_FORWARD` reaches the exception handler with the target's word; and a rebind of the virtual-memory class while the redirected delivery waits at the target delivers it again under the new binding with four data words |
| `fault_class_bindings.rs` | A thread's fault handler is bound per fault class, as [docs/fault-handling.md § Fault-Handler Binding](../../docs/fault-handling.md#fault-handler-binding) defines: a page fault and an illegal instruction reach their own classes' endpoints with their badges; an unbind of one class leaves the other bound, read back by `SYS_THREAD_GET_FAULT_HANDLER`, and the unbound class's fault is unhandled; a rebind of one class leaves a held fault of the other to its reply; a thread its creator makes in the creator's own address space starts with its bindings, one made in another address space with none, and the bindings are the new thread's own; refused masks and class arguments fail with `InvalidArgument`, and the query refuses a Thread cap without `CONTROL` (`InsufficientRights`) and a stale handle (`InvalidCapability`) |
| `fault_handler_rebind.rs` | A binding change while a fault is in flight cancels the delivery, as [docs/fault-handling.md § Delivery, Resume, and Kill](../../docs/fault-handling.md#delivery-resume-and-kill) defines: a clear kills the faulter whether its fault was received or still queued (a wait set confirms the queued message), and fails a queued kernel copy's `SYS_GETRANDOM` with `InvalidAddress`; a rebind, of a received or a queued fault, delivers the fault again to the new endpoint with its badge, the old handler's late reply finding no pending reply; and a rebind to the same endpoint and badge cancels nothing |
| `fault_syscall_buffer.rs` | A restartable syscall's copy to (`SYS_GETRANDOM`, `SYS_THREAD_READ_REGS`, `SYS_THREAD_READ_MEM`) or from (`SYS_THREAD_WRITE_REGS`, `SYS_THREAD_WRITE_MEM`, `SYS_MEMORY_WRITE`) an unbacked buffer faults to the caller's handler with the first unmapped byte (a straddling span names its second page), the copy's access, the present bit where the architecture reports it, and the frame's instruction pointer, and the syscall re-executes on resume (a resumed `SYS_MEMORY_WRITE` leaves its frame holding the backed page); a two-page `SYS_MEMORY_WRITE` whose source's second page is unbacked faults there with the frame at the syscall instruction, its offset and count advanced past the first page (a continuation), and on resume completes with both pages written; a declined fault (unmapped or read-only page) fails the call with `InvalidAddress` and the caller lives (a declined `SYS_MEMORY_WRITE` leaves its frame unwritten); declined `SYS_THREAD_READ_REGS` and `SYS_THREAD_WRITE_REGS` copies laid to fault in every part of riscv64's `copy_user` a register frame reaches (its first access, each word of a 64-byte block, its word loop after the blocks, and each unaligned start), and declined `SYS_THREAD_READ_MEM` and `SYS_THREAD_WRITE_MEM` copies through the direct map whose first or second page is unmapped, name the first unmapped byte exactly; a handler-written instruction pointer stands on a decline and on a resume, as [docs/fault-handling.md § Kernel Copies](../../docs/fault-handling.md#kernel-copies) defines |
| `user_span.rs` | Every syscall that copies user memory (`SYS_GETRANDOM`, `SYS_ENTROPY_CONTRIBUTE`, `SYS_KERNEL_LOG_READ`, `SYS_ASPACE_HARVEST`'s bitmap, `SYS_THREAD_READ_REGS`, `SYS_THREAD_WRITE_REGS`, `SYS_THREAD_LIST_PAGES`, both sides of `SYS_THREAD_READ_MEM` and `SYS_THREAD_WRITE_MEM`, `SYS_MEMORY_WRITE`, and the IPC buffer of `SYS_CAP_CREATE_THREAD`), refuses with `InvalidAddress` a buffer below `USER_VA_FLOOR`, across it, across the top of the user half, at the top, in the kernel half, and one that wraps past the end of the address space; the caller has a fault handler bound, which receives no fault: the buffer is refused before any copy ([core/kernel/docs/syscalls.md § Memory Syscalls](../kernel/docs/syscalls.md#memory-syscalls)) |
| `return_work.rs` | The work a thread owes at a return to user mode is done before it is back in user mode, produced on its own CPU or another: upcalls, syscall-point and any-instruction, delivered; a delete of a thread's only capability stopping it for good; a sole-reference post arriving from a CPU that never idles; queued `CSpace` reclaim run by a busy CPU; and a thread that deletes its own `CSpace`'s last capability never returning from that syscall (cases needing a second CPU skip on one) |
| `fault_exception_redirect.rs` | A non-page-fault CPU exception is redirected to a bound fault handler, which resumes the thread at a new instruction pointer |
| `thread_memory.rs` | Debugger memory access through a Thread capability, as [docs/fault-handling.md § Debugging](../../docs/fault-handling.md#debugging) defines: against a never-started thread of a fresh address space, a read straddling two pages returns what ktest stored through its own mapping of them and a `MAX_THREAD_MEM_COPY` write lands there; a write reaching an unmapped page changes nothing (`InvalidAddress`), and an unmapped page, a kernel-half address, a length of 0 or past `MAX_THREAD_MEM_COPY`, an undefined flag, and a cap without `CONTROL` are refused; a text page refuses a write without `THREAD_MEM_TEXT` (`InsufficientRights`), takes one with it, and a text page ktest also maps refuses it (`InvalidState`); a page mapped writable, then mapped again through a Map-only derived cap, refuses a `mem_protect` to writable or executable through the full-rights cap of its frame and a text write (`InsufficientRights`), while the text page, mapped through an RX derived cap, still takes the text write; `SYS_SYSTEM_INFO(InstructionCacheSyncs)` rises across an executable `mem_map`, a `mem_protect` to executable (of a read-only page and of a page executable already), the text write, and a data write; a device page (an `Mmio` page from a copy of one ktest holds) is refused (`InvalidAddress`), and still refused after a `mem_protect` of it, which to writable or executable is itself refused (`InsufficientRights`), skipped when the boot hands ktest no `Mmio`; once the address space is deleted the thread is refused (`InvalidState`); a thread of ktest's own address space reads and writes a ktest static |
| `thread_list_pages.rs` | Page enumeration through a Thread capability (`SYS_THREAD_LIST_PAGES`, as [core/kernel/docs/syscalls.md](../kernel/docs/syscalls.md) defines): against a never-started thread of a fresh address space mapping two writable pages, a read-only page after them, an executable page and, with an `Mmio`, a device page, the listing continued from each call's resume address holds exactly those runs in address order, the device page marked `PAGE_RUN_NO_COPY`; the same listing made one run a call joins to the same runs; a call at the top of the user half returns no run; a run count of 0 or past `MAX_PAGE_RUNS`, an unaligned or past-the-top start, a null or kernel-half buffer, and a cap without `CONTROL` are refused, and so is the thread once its space is deleted |
| `thread_ext_regs.rs` | Extended-register reads through a Thread capability, the part of the `SYS_THREAD_READ_REGS` image past the frame ([core/kernel/docs/syscalls.md](../kernel/docs/syscalls.md)): a child that loaded a distinct value into each FP / SIMD / vector register and spins is refused while running (`InvalidState`); once an upcall suspends it, each value sits at the offset the abi publishes for it, the image read in windows equals it read in chunks, an offset at or past the end returns no byte and the image's size, and a length of 0 or past `MAX_THREAD_MEM_COPY` and a cap without `OBSERVE` are refused |
| `device_buffer.rs` | `SYS_THREAD_READ_MEM`, `SYS_THREAD_WRITE_MEM`, `SYS_THREAD_LIST_PAGES`, `SYS_THREAD_READ_REGS` and `SYS_KERNEL_LOG_READ` each refuse a buffer laid on the probe device's page, mapped through a writable derived `Mmio` cap, with `InvalidAddress`, and `SYS_THREAD_WRITE_MEM` leaves its target unwritten ([docs/fault-handling.md § Kernel Copies](../../docs/fault-handling.md#kernel-copies)) (skips with no probe `Mmio` cap) |
| `run_limit.rs` | The run limit (`SYS_THREAD_SET_RUN_LIMIT`, as [core/kernel/docs/scheduler.md § Run Limit](../kernel/docs/scheduler.md#run-limit) defines): a child that spins in user mode under a limit of 50 ticks takes `FAULT_EXC_RUN_LIMIT` at its handler after at least 50 ticks; one that yields every iteration, and one blocked in a receive for three limits, run unfaulted; one that loops over a non-blocking syscall is faulted; a limit set back to 0 never fires; a resumed child runs a full limit again before its next fault; the syscall refuses a thread cap without Control and a call without a `SchedControl` cap; a limited child pinned beside a spinning rival at the floor priority, whose one-tick quantum switches it out on the tick that reaches the limit, is still ended with `EXIT_RUN_LIMIT`. |
| `fault_debug.rs` | A software breakpoint (`int3`, or a 4-byte `ebreak`) under a bound exception handler arrives as `FAULT_EXC_BREAKPOINT` with the architecture's reported instruction pointer (past `int3`, at `ebreak`), the register read reports the hold `THREAD_REGS_FAULT`, both while the delivery waits queued for the handler's receive, whose write is refused `InvalidState`, and once the handler holds it, and the handler resumes the thread past it, as [docs/fault-handling.md § Debugging](../../docs/fault-handling.md#debugging) defines |
| `fault_exception_no_handler_kills.rs` | A non-page-fault CPU exception with no handler bound is terminal |
| `aspace_harvest_no_fault.rs` | A child bound to the harness as its fault handler stores to, loads from, makes a `SYS_GETRANDOM` copy into, and receives IPC data words into pages whose accessed bits `SYS_ASPACE_HARVEST` cleared; no fault reaches the handler (on riscv64 the kernel sets the bit in its fault path), every call succeeds, and the next harvest reports exactly the pages touched, as [core/kernel/docs/memory-internals.md § Accessed Bits](../kernel/docs/memory-internals.md#accessed-bits) defines |
| `irq_preserves_user_regs.rs` | A ring-3 thread's callee-saved registers survive a timer preemption through the frame-authoritative IRQ path |
| `tlb_widen_retry.rs` | A permission widen that elides its TLB shootdown still lets a remote CPU's stale-TLB write complete through the spurious-fault retry, both a user-mode store and the kernel's `SYS_GETRANDOM` copy (the copy-region retry) |
| `write_regs_blocked_syscall.rs` | A thread blocked in `notification_wait`, `ipc_recv`, or `thread_sleep` has its registers read from another CPU, where a register write is refused (`InvalidState`); an upcall then cancels the block and holds it, and the frame's instruction pointer and second-argument register are rewritten; on resume the syscall's `Interrupted` return continues at the new instruction pointer with the edited argument intact, every round, as the raw-pointer frame model of [core/kernel/docs/arch-interface.md § `trap_frame`](../kernel/docs/arch-interface.md#trap_frame--archcurrenttrap_frame) preserves, with the redirected child's stack one call chain deep across the rounds (≥ 2 CPUs) |
| `read_regs_blocked_syscall.rs` | The registers of a thread blocked in a syscall read, as [core/kernel/docs/syscalls.md § `SYS_THREAD_READ_REGS`](../kernel/docs/syscalls.md#sys_thread_read_regs-39) defines: a client in an `ipc_call` a server holds unanswered and a receiver in an `ipc_recv` no one calls each read whole with the hold `THREAD_REGS_SYSCALL`, the frame's syscall-number register naming the blocking syscall, its stack pointer in the child's stack and its TLS-base word (`fs_base` on x86-64, `tp` on riscv64) the base the child was configured with, the same twice; their extended state reads, and a register write of them is refused (`InvalidState`) and changes nothing |
| `user_mode_controls.rs` | On every CPU up to 16, and past that on a sample of the BSP, the first APs and CPUs spread to the last (`src/cpu_sample.rs`), a user-mode thread reads the cycle counter the kernel grants (`RDTSC`, `csrr cycle`) and each instruction a control the kernel denies traps at that instruction, whatever the firmware left: on x86-64 `RDPMC` and `CLI` raise `#GP(0)` and `RDPKRU`, `TESTUI` and `ENCODEKEY128` raise `#UD`; on riscv64 reads of `time`, `instret`, `hpmcounter3` and `ssp` and the cache-block operations `cbo.zero`, `cbo.clean`, `cbo.flush` and `cbo.inval` raise an illegal-instruction exception. On x86-64 the thread also checks the state of the controls the kernel sets: `RDTSCP` and `RDPID` read 0, `CPUID` executes, `RDSSPQ` reads no shadow-stack pointer, and a misaligned load with `RFLAGS.AC` set completes. The controls are listed in [core/kernel/docs/cross-boundary-disclosure.md § User-mode hardware controls](../kernel/docs/cross-boundary-disclosure.md#user-mode-hardware-controls) |
| `pmu.rs` | Where the CPU has counters (riscv64 with Sscofpmf), the `SYS_PMU_*` syscalls refuse an unpinned caller, more than eight events, an unknown or repeated event, a bad mode word, a capability without `Configure` or of another type, and a bind flag past 1; an event the info mask names configures and one it does not is refused `NotSupported`; a child never bound faults at its counter read (`#GP(0)` on x86-64, an illegal instruction on riscv64); a bound thread reads `Cycles` and `Instructions` and both advance across a counted loop; once the counters are released, a bound child's read faults the same way; and, from two CPUs, unbinding a child that reads in a loop on another CPU makes its next read fault. Where it has none (x86-64 under TCG), the same refusals hold with `NotSupported` once a call reaches the counters, a configure, a release and a bind are refused `NotSupported`, and a child's counter read still faults |
| `idle_past_watchdog_threshold.rs` | Every CPU idles past the all-idle softlockup threshold (ktest's only thread sleeps 4 s) and the kernel prints no `=== WATCHDOG` dump, since an idle system is not a stall ([core/kernel/docs/scheduling-internals.md § Softlockup Watchdog](../kernel/docs/scheduling-internals.md#softlockup-watchdog)); the failure is the kernel's dump, which `run --runs` and CI count as a failed boot |

Architecture-only Tier 2 scenarios live under `src/arch/<arch>/` and run through
`crate::arch::run_integration`. On x86-64, `src/arch/x86_64/syscall_rflags_hardening.rs` checks that
a user-set DF and TF, and a GS base reloaded from the user selector, do not reach the kernel across
a SYSCALL, and that a syscall made with AC set completes its user copy and returns with AC still set
(in debug builds that syscall also trips the kernel's `debug_assert_kernel_entry_flags` if entry
left AC set in ring 0); `src/arch/x86_64/page_fault_present_bit.rs` checks that a fault handler's
`#PF` message carries `FAULT_ACCESS_PRESENT` for a store to a read-only user page and never for a
load from any 2 MiB slot of the kernel image window, every one of which is delivered;
`src/arch/x86_64/umip.rs` checks that, on a CPU reporting UMIP, a ring-3 `SIDT` or `SGDT` raises
`#GP` instead of returning a kernel address; `src/arch/x86_64/ioport_revoke.rs` checks that revoking
an `IoPort` cap withdraws the port access bound through its descendant from a reader on another CPU,
whose next port read raises `#GP`. `src/arch/x86_64/ioport_switch.rs` checks that a thread's port
permissions follow it across CPUs and context switches: a bind made while the thread runs on
another CPU, a withdrawal made while it is switched out, and an unbound thread and a differently
bound one each denied the port on a CPU whose TSS holds a bound thread's bitmap.
`src/arch/x86_64/trap_redelivery.rs` checks that a fault-handler rebind redelivers a single-step
`#DB`, a trap whose saved instruction pointer is past the stepped instruction, from the kernel: the
second endpoint's message names the same instruction pointer, and the thread, its TF cleared,
resumes into a recovery routine. `src/arch/x86_64/single_step.rs` checks that a handler that resumes
a thread from `int3` with the trap flag set receives one `FAULT_EXC_DEBUG` per instruction of a
`mov`, a `syscall`, and a `nop`, each naming the next instruction (the stepped `syscall` stepping as
one), as [docs/fault-handling.md § Debugging](../../docs/fault-handling.md#debugging) defines.
`src/arch/x86_64/speculation_controls.rs` checks that the transient-execution controls the kernel
selected are the ones [core/kernel/docs/transient-execution.md §
Controls](../kernel/docs/transient-execution.md#controls) states for the inputs it reports, and that
on every CPU, the case pinned there in turn, the controls in effect equal the selection; it logs the
inputs, the selection, and the controls in effect on every CPU (or on the first that differs).
`src/arch/x86_64/irq_level_no_false_recovery.rs` checks that a level-triggered line held asserted
across six stuck-entry check periods, acknowledged at each delivery, is delivered at every unmask,
and that neither that storm nor the idle line after it logs an I/O APIC stuck-entry recovery
([core/kernel/src/arch/x86_64/ioapic.rs](../kernel/src/arch/x86_64/ioapic.rs) module doc § Stuck
entries). On RISC-V, `src/arch/riscv64/sbi_gating.rs` checks that `SYS_SBI_CALL` refuses, through a
cap holding every right, the SBI extensions outside the kernel floor (TIME, HSM, PMU, SUSP, DBCN and
CPPC), a function of an admitted extension outside it (SRST function 1, Base function 7) and a
reserved reset type, and refuses an admitted call the cap lacks the right for, and
`src/arch/riscv64/single_step.rs` checks that a handler steps a thread of a fresh address space
through a stub written there, one
instruction at a time, by planting `c.ebreak` at the successor `riscv_step` computes (with
`SYS_THREAD_WRITE_MEM` and `THREAD_MEM_TEXT`): each step's `FAULT_EXC_BREAKPOINT` names the stub's
next instruction across a fall-through, a taken and a not-taken branch, `jal`, `c.addi`, a not-taken
`c.beqz`, `c.j`, `auipc` and `jalr`, and the stub reads back as written, as [docs/fault-handling.md
§ Debugging](../../docs/fault-handling.md#debugging) defines.

### Tier S — `src/stress/`

Stress and torture tests that exercise race conditions, resource exhaustion, deep
capability trees, and concurrent operations. They run on every boot under
`KtestConfig::DEFAULT` (`run_stress: true`); see [Compile-time options](#compile-time-options)
to turn the tier off. SMP-dependent cells self-skip (logging `SKIP`) below their CPU minimum;
the rows below state it for the cells that pin their participants to CPUs.

Order matches `stress/mod.rs` dispatch order.

Concurrency knobs ramp worker-pool cells (`NUM_WORKERS`, `NUM_CHILDREN`, `NUM_SENDERS`,
`NUM_CALLERS`) toward the `u64` notification-bitmask ceiling of 64 workers, and iteration counts
5-10× higher than a trivial smoke-test would need. Race cells use a fixed set of a few participants
and scale through their iteration knob (`CYCLES`, `ITERATIONS`) instead. The point is that one ktest
boot exercises enough contention to surface latent races, rather than needing tens of repeat runs to
flake-mine. The `u64` width caps per-test workers at 64; lifting that would require re-encoding the
per-worker bookkeeping from a bitmask to an atomic-counter ledger. The `MAX_STRESS_THREADS = 64` cap
in `stress/mod.rs` mirrors that ceiling (64 × 32 KiB of child-stack BSS, each stack with its guard,
= 2 MiB) for cells drawing on the shared `STRESS_STACKS`. Three cells carry their own stacks
instead: `sleep_list_wide` holds 256 sleepers, past the sleep list's former 128-entry capacity,
counts them with atomic counters, and carries its own 256 × 4 KiB child stacks, each above its
16 KiB guard; `lifecycle_storm` and `sleep_shootdown` run one thread per CPU, up to 128 CPUs, on
guarded stacks of their own.

Each cell makes the attempt counts below in full at every CPU count, the boundary runs of
[docs/testing.md § Coverage tiers](../../docs/testing.md#coverage-tiers) included: a cell's
anti-vacuous checks need an outcome to occur at least once, and fewer attempts at a wide count
leave it less likely to occur. The cell that rotates its pinned children over the CPUs
(`cap_delete_reply_wake`) spreads a count below the CPU
count across the whole CPU range (`stress::rotation_slot`). `concurrent_ipc` logs the cycles it
has done at most every 10 s, so a long run of it at a wide CPU count is not silent.

A boot past 16 CPUs (`UNSCALED_CPUS`) runs on a host with fewer cores than CPUs, where every
cross-CPU handoff waits for a host core, so the wall-clock bounds and budgets listed here, each of
whose expiry fails a test, apply through `scaled_bound` (`src/main.rs`), or through `scaled_polls`
for a `u32` count of 1 ms polls: as written up to 16 CPUs, so the tight budgets the CI widths check
are unchanged, and multiplied past it by the oversubscription factor the width implies (CPUs / 16),
by which each cross-CPU handoff slows, so the bound still separates a slow step from a stuck or
wrong one. They are the report bound of `tally::await_report` and `tally::await_all` and the exit
polls of `spawn::PeerWatch::finish`; the round bounds of `configure_start_race`,
`thread_cap_delete_under_use`, `copy_source_delete`, `anchored_create_pinned`,
`affinity_swap_handoff`, `hold_wake_race` and `cancel_contended_source`, and the exit polls of
`thread_cap_delete_under_use`, `copy_source_delete` and `anchored_create_pinned`; the progress bound
of `affinity_park_handoff`; the pinned-CPU report wait of `priority_dealloc_race`; the approach
and result bounds of `upcall_park_race`; the limit of a wait judged by `cpu_watch` and the bound on
its watchers' answers; the entry bound of `timed_wait_reuse`; the
acknowledgement bounds of `waiter_claimed_delete`; the acknowledgement and exit bounds of
`waiter_source_delete`; the program waits of `program_space::ProgramSpace` and the suspension polls
of `upcall::Suspender`; write bound of `msg_inject_delete_race`, waiter-entry bound of
`timed_wait_source_delete` and lateness bound of `timed_expiry_contended`; the preemption budget of
`integration::priority_preemption`; the move bound and polls of
`integration::affinity_lent_turn_latency`; the acknowledgement wait of
`integration::rt_wake_preempt`, whose latency bound applies as written at every width, to the median
up to 16 CPUs and to the minimum of the rounds in phase with the spinner's slice past them, since
the slice wait it tells a wake apart from does not grow with the width and a host stall delays the
median of a wide boot; the progress budget of `integration::fair_share_progress`; the progress
budget of `integration::handoff_pair_progress`; the call bound and the polls of
`integration::pinned_reply_passes`; the pull budget and the exit polls of
`integration::idle_pull_starved_ready`; the push budget and the exit polls of
`integration::rt_push_waiting`; the park and report polls of `integration::busy_cpu_placement`,
`integration::rt_wake_placement` and `integration::async_wake_placement`; the pull budget of
`integration::async_wake_placement`; the run limit of `integration::fair_wake_behind_callers`; the
expiry and report bounds of `integration::queued_waiters_fifo`; the observation window and finish
wait of `integration::irq_preserves_user_regs`; the delivery waits of
`integration::irq_shared_line`; the delivery wait of `integration::irq_level_no_false_recovery`; the
blocked polls of `integration::multi_caller_ipc_fifo` and `integration::thread_lifecycle`; the park
polls of `integration::park_interrupted_upcall`; the first-batch wait of
`integration::memory_zero_held`; the start and peer bounds of `integration::mem_unmap_preempt`; the
delivery, upcall and start waits of `integration::mapping_call_delivery`; the progress polls and
waits of `integration::return_work`; the report wait of `integration::thread_ext_regs`; the block
and redirect polls of `integration::write_regs_blocked_syscall`; the read polls of
`integration::read_regs_blocked_syscall`; the report bounds of
`integration::cross_cspace_revoke_no_alias`, `integration::reply_binding_displaced`,
`integration::destroyed_source_interrupts`, `integration::fault_syscall_buffer`,
`integration::user_span`, `wait_set::shared_set_waiters` and
`wait_set::stale_endpoint_entry_skipped`; the report bounds, the still-waiting window, the
receivers' settle and the fault-exit polls of `integration::endpoint_no_receiver`; the post waits of
`event::recv_timeout_payload_zero_wins` and `event::recv_timeout_payload_nonzero_wins`; the exit,
event and memory polls of `integration::fault_kills_thread`,
`integration::fault_exception_no_handler_kills`, `integration::fault_handler_declines_kills`,
`integration::aspace_fault_notification_late_bind`, `integration::aspace_fault_notification_once`,
`integration::aspace_exit_notification`, `integration::aspace_hold`,
`integration::death_notification_late_bind`, `integration::death_observer_outlives_queue_caps`,
`integration::reply_binding_displaced`, `integration::syscall_rflags_hardening`,
`integration::page_fault_present_bit`, `integration::mmio_revoke_unmaps`,
`integration::ioport_revoke`, `integration::umip_descriptor_reads_fault`,
`integration::user_mode_controls`, `cap::cspace_self_delete_stops_caller` and
`retype::aspace_self_delete_stops_caller`; the teardown polls of
`mm::memory_split_after_cspace_teardown`; the probe-wait bound and the worker's readiness, call and
exit bounds of `retype::pool_seeding_takes_interrupts`, `retype::cspace_teardown_takes_interrupts`,
`retype::aspace_teardown_takes_interrupts`, the four `cap_batches` cases, the eight
`teardown_windows` cases, the eight `locked_windows` cases, the four `mapping_windows` cases and
`creation_windows::creation_takes_interrupts`; the sentinel and waiter exit polls of the five
`locked_windows` drain cases; the phase polls, the child's spin bound and the cleanup exit wait of
`integration::tlb_widen_retry` (the cleanup wait only gives up, and is stretched so its `cap_delete`
does not race a still-running pinned child); the migration polls of
`thread::affinity_migrate_running`, the report wait of `thread::affinity_migrate_ready_queued` and
`thread::rewrite_before_start`, the block polls of `thread::read_regs_windows`, the exit and report
waits of `integration::fault_handler_rebind`, the exit and recovery waits of
`integration::fault_class_bindings` and `integration::fault_forward`, the exit and report waits of
`integration::fault_redirect`, the report wait of `integration::trap_redelivery`, the progress waits
and report wait of `integration::thread_upcall`, the report waits of `integration::fault_debug` and
`integration::single_step`, the convergence polls of `thread::load_balancer_redistributes_skewed`,
the death-entry waits of `thread::bind_death_nodes_come_from_the_queue`; the exit and come-up
polls of `configure_start_race`, the controller polls of `sleep_list_wide`, the first-fault and
death polls of `fault_bind_race`, and the delivery probe, keeper wait, delete and exit polls of
`irq_route_delete_race`, and the delivery probe and the write, park and exit polls of
`msg_inject_delete_race`; the report waits of the timed-wait IPC cells
(`ipc::recv_try_once_takes_queued_caller`, whose try-once retries are scaled too,
`ipc::recv_try_once_keeps_reply_binding` and `ipc::call_timeout_late_reply_refused`, whose call
attempts and server receive and go waits are scaled too); and the receive bound of
`ipc::watched_recv_ends_at_peer_death`. Every other bound applies as written.

The boundary runs measure the scaling rather than assume it: they save their logs, and
`cargo xtask ktest-timing` reports each cell's wall time between its start line and its `PASS` or
`FAIL` line, the ratio of its 128-CPU time to its 16-CPU time on each architecture against the
width factor (8), and each width's times against a checked-in baseline of that width
([docs/testing.md § Coverage tiers](../../docs/testing.md#coverage-tiers), Timing report). A
cell whose time grows faster than the width shows there before it outlives a budget; the report
flags it and blocks nothing until its threshold is made a gate.

A controller waits for a child to reach a state by a notification bit the child sends on reaching
it. For a state inside a blocking call (`ipc_call`, `ipc_recv`, a notification wait) or at an exit,
the child sends just before the call or the exit, and a cell that needs the call entered closes the
rest of that window by an observable effect (the server's receive of the call) or a bounded probe
(`spawn::is_exited`); elsewhere a wake or call that beats the park is consumed by it. Children run
below the harness's priority and so run on the harness's CPU only while the harness blocks: these
waits block, bounded (through `tally::await_report` or `tally::await_all`), rather than spin or
sleep a fixed time. Three kinds of controller wait block unbounded instead, so a child that never
reports surfaces as the run's timeout or a kernel watchdog dump: the completion waits of worker
pools and racing pairs, whose workload may run long (`concurrent_map_unmap`, `concurrent_ipc`,
`concurrent_notification`, `concurrent_event_producers`, `cap_revoke_under_use`,
`retype_concurrent`, `load_balance_handoff_steal`, `event_try_recv_post_race`); the per-round
acknowledgements of `idle_wake_race`, whose untimed `notification_wait` is the path under test;
and the liveness gate `cap_delete_reply_wake` (its woke wait), where a lost wake is the defect: the
watchdog's owed-wake detector reports it when the stranded thread matches one of its rules, and the
run's timeout otherwise, since an idle system is not a stall to the all-idle detector.

| File | Scenario | Knobs |
|---|---|---|
| `cap_tree_deep.rs` | 8-level derivation chain with cascading revocation | `CHAIN_DEPTH=8`, `PASSES=500` |
| `cspace_recycle.rs` | Repeated `CSpace` create+delete; `memory_base` ends with the retypable bytes it began with and `SYS_SYSTEM_INFO(LiveCSpaceCount)` with the id count (every teardown returns its pages and its id) | `ITERATIONS=10_000` |
| `cspace_registry_arena.rs` | More than 4096 one-page `CSpace`s live at once (the RAM-sized registry arena), then all deleted, with every page back in `memory_base`; logs the bytes needed and available, and skip-passes when `memory_base` cannot cover them | `LIVE=4097` |
| `copy_source_delete.rs` | Free an endpoint through its last capability — a delete of its original cap, then a revoke of the original that removes the caller's derived copy followed by the original's delete — while a caller on another CPU loops `SYS_CAP_DERIVE` (a copy into its own `CSpace`, a derive, and a badged derive) through that handle, deleting each new capability at once, each free aimed in turn at one of the three calls; every call returns `Ok` (its new capability then deletes cleanly, as a no-op when the revoke already cleared it) or `InvalidCapability` once the handle is gone, the caller sees every round's handle go, each call returns `Ok` in some round, and some free is issued while the caller is inside a call (the call's source pin keeps the object live for its reference increment; the kernel's debug assertions are the tripwires for an increment landing on a freed object) (≥ 2 CPUs) | `CYCLES=300` per phase, `ROUND_WAIT_US=200_000` |
| `anchored_create_pinned.rs` | Create endpoints and notifications anchored under an endpoint while a revoke of it runs more than two batches with it pinned: each round the controller creates `BALLAST` objects under a fresh anchor, which the revoke frees batch by batch with the anchor pinned and the derivation lock free, lets a creator on another CPU loop anchored creates under it (deleting each new capability at once), and revokes it; every create returns `Ok` or `InvalidState` (the anchor pinned), both occur, and the Memory capability's available bytes and the `CSpace`'s used slots end as they began, so no refused create leaves an object, a debit or a slot. A create meets the pin only when the host runs the creator inside the revoke: after the fixed rounds, while no create has been refused, more rounds run on, up to `MAX_EXTRA_ROUNDS`; the log counts them and the rounds whose revoke had a whole create inside it, and a failure logs what the CPUs did (`cpu_watch.rs`) (≥ 2 CPUs) | `ROUNDS=64` fixed rounds, `MAX_EXTRA_ROUNDS=1000`, `BALLAST=600`, `ROUND_WAIT_US=200_000`, `EXIT_POLLS=2000` |
| `wait_set_member_teardown.rs` | Delete a wait set and its only member on two CPUs at once, over `ROUNDS` rounds rotating the source's kind (endpoint, notification, event queue) and mode: in one a controller deletes the set while a peer deletes the source, in the other (notification and event queue) the peer signals the source in a loop while the controller deletes the set, then the source; every delete returns `Ok`, every signal `Ok` (or `QueueFull` for a queue), every round completes, and the Memory capability's available bytes and the `CSpace`'s used slots end as they began, so neither a source nor a set leaks (≥ 2 CPUs) | `ROUNDS=192`, `ROUND_WAIT_US=200_000`, `EXIT_POLLS=2000` |
| `event_queue_fill_drain.rs` | Fill/drain cycles on a capacity-8 queue (ring buffer wrap-around) | `CAPACITY=8`, `CYCLES=2000` |
| `idle_wake_race.rs` | Worker pinned to CPU 1 parks in `notification_wait`; `ITERATIONS` notification round trips from CPU 0 exercise the cross-CPU idle-wake / wake-IPI path (≥ 2 CPUs) | `ITERATIONS=50_000` |
| `thread_churn.rs` | Rapid thread create/destroy cycles (TCB and CSpace cleanup) | `ITERATIONS=1000` |
| `cap_delete_running.rs` | Delete capabilities while child threads actively spin | `NUM_CHILDREN=16` |
| `cap_delete_reply_wake.rs` | `cap_delete` of a server a client is `BlockedOnReply` on must wake that client (#351, the dealloc deferred reply-wake liveness invariant) (≥ 2 CPUs) | `CYCLES=2000` |
| `priority_dealloc_race.rs` | Race `sys_thread_set_priority` against `cap_delete(Thread)` and affinity-driven migration (covers the Scheduling-group discipline: the thread's `sched_lock`, then its resident CPU's lock) | `NUM_WORKERS=16`, `CYCLES=200` |
| `configure_start_race.rs` | Reconfigure an already-configured `Created` thread on one CPU while another starts it, the two calls released together with a delay that sweeps both orders; the start returns `Ok`, the configure `Ok` or `InvalidState`, the thread exits voluntarily, and exactly one entry ran, with its own argument on its own stack: the reconfigured entry after `Ok`, the original after `InvalidState` (the configure's `Created` check and frame rebuild hold the target's `sched_lock`, which the start's commit takes); both outcomes must occur. A host that runs one side's CPU late lets one outcome win every fixed round: after them, while an outcome is missing, held rounds run on, up to `MAX_EXTRA_ROUNDS`, in which the side that must lead publishes that it is entering its call and the other makes its own call once it sees that publish (the controller's start for a missing `Ok`, the helper's configure for a missing `InvalidState`); the log counts the held rounds run (≥ 2 CPUs; an unlocked check fails only when the start's commit lands inside configure's window between its check and its writes, running the old frame after an `Ok` or, if the dispatch overlaps the writes, a torn one, so the cell is a tripwire for it) | `CYCLES=200` fixed rounds, `MAX_EXTRA_ROUNDS=1000` |
| `sleep_list_wide.rs` | Hold 192 long sleepers listed, past the sleep list's former 128-entry capacity; with them listed, 64 threads each take eight short staggered sleeps, every one returning `Ok`, and a timed notification wait and a timed event receive each report their timeout only after most of it has elapsed; no long sleeper wakes before it is deleted | `HOLDERS=192`, `WAKERS=64`, `ROUNDS=8` |
| `cpu_watch.rs` | What the host and the kernel each did with CPUs 0 to 2, for the cells that need to tell them apart: a waiting thread per CPU that, asked, reads the CPU's idle halts, fair ticks and late ticks ([core/kernel/docs/scheduler.md § Late Ticks](../kernel/docs/scheduler.md#late-ticks)). `upcall_park_race` judges its waits by it: a wait past its bound is charged the ticks (idle halts and fair ticks) that the CPUs it depends on, the controller's among them, have taken since a mark at most `MARK_AGE_US` older than its round, goes on while that is within the bound, and fails past it or `HOLD_LIMIT_US` after its start; it and `anchored_create_pinned` log the readings when they fail. Its own case checks that a wait nothing ends runs out, that one that has ended does not, and what a wait is charged on a CPU that ran, on one that was held, and on one that ran only before the wait | `MARK_AGE_US=200_000`, `HOLD_LIMIT_US=60_000_000`, `SELF_BOUND_US=50_000` |
| `upcall_park_race.rs` | Post an upcall to a peer entering a notification wait, an event receive, or a sleep; each returns its genuine result or `Interrupted`, and every kind sees a post end a park. An upcall also ends a park whose wake the kernel lost, so every `UNPOSTED_EVERY`th fixed round has none, and only the genuine waker ends its park, with the genuine result. A post lands on a committed park only when the peer's CPU runs from its announcement into its park within the controller's spin: after a kind's fixed rounds, while no post has ended one of its parks, held rounds run on, up to `MAX_EXTRA_ROUNDS`, in which the controller sleeps `HOLD_MS` after the announcement before its post (a sleep peer then sleeping `HELD_SLEEP_MS`); each kind's log counts the held rounds run. The bounds on the peer's announcement and its result count the time by the ticks that the peer's CPU and the controller's have taken (`cpu_watch.rs`), so a wake the kernel loses fails the case and a CPU the host does not run does not. A phase whose setup or races fail logs the handshake, what the CPUs did since the case began, and whether the peer moved later (≥ 2 CPUs) | `CYCLES=150` fixed rounds, `UNPOSTED_EVERY=10`, `SLEEP_MS=2`, `MAX_EXTRA_ROUNDS=1000`, `HOLD_MS=1`, `HELD_SLEEP_MS=50` |
| `fault_bind_race.rs` | Rebind a thread faulting in a loop between two handler endpoints, bind it to a transient endpoint whose caps are then deleted and rebind away from it (dropping that endpoint's last reference while a fault may be delivering or queued there), and unbind it, all from another CPU while each handler replies `RESUME`; every fault message carries the badge of the cap bound to the endpoint that receives it, both handlers serve faults, and each round's faulter dies with a fault exit reason ([docs/fault-handling.md § Fault-Handler Binding](../../docs/fault-handling.md#fault-handler-binding); ≥ 3 CPUs) | `CYCLES=100`, `REBINDS=64` |
| `irq_route_delete_race.rs` | Each round, route the UART's interrupt line (the stand-in device: setting its transmit-empty interrupt enable raises the line) through a fresh copy of it, bind that copy to a fresh notification and unmask the line (`SYS_IRQ_ACK`), and have a thread on CPU 1 delete the copy, which frees the binding, on every other round after first rebinding the copy to a spare notification; each round's delete releases the line, so the next round's route takes the next CPU; then, in binding rounds, route the line through one of two copies, bind them to a keeper and a victim notification and have the thread on CPU 1 delete the victim's Interrupt cap, after which the keeper must still be served. About half the rounds of each kind are streamed: CPU 0 unmasks and raises the line over and over while the thread changes the binding after a varying delay, having deleted the notification's only cap so the change frees it. The rest are held: the thread on CPU 1 raises once, waits a delay, shared by the CPUs, that the rounds fit to where their changes meet deliveries, and makes its change, while CPU 0 sleeps on a notification the thread signals when done and does not unmask until then (an unmask waits for a delivery's mask on x86-64 and would keep the change from meeting it); a late round shortens the delay only from a CPU whose rounds have more often met or come early, since rounds delivered on CPU 1 always come late. In observed held rounds (three in four notification rounds, every binding round) the thread keeps the notification through the change and takes its bits just before and just after it: a bit only after means the raise's delivery read the binding while the change ran, and the round armed the race; the other held rounds delete the notification's cap first, so the change frees it. A probe first requires a raise to signal a bound notification; the kernel survives every round, every rebind succeeds, and after each binding round's delete a raise signals the keeper and not the victim: a walk that still reaches the removed binding, linked ahead of the keeper's, finds its notification and link cleared and stops short of the keeper, and a bit on the victim means a delivery the delete did not wait out, or a removed binding that still named the victim. A held round arms only when CPU 1 and the delivering CPU run at once, and no guest action holds a delivery in flight, so a host running fewer of the guest's CPUs at a time than it has (the burn-in's two 4-CPU guests on four cores) arms few rounds or none: the case requires nothing of the host, and no count of armed rounds. It logs each kind's armed, late, early and overlapped rounds in one fixed line (`stress::irq_route_delete_race: armed_<kind>=...`), which shows on a host that runs the CPUs at once that the case still races. The check that a change waits out a delivery in flight is the kernel's host tests of changes against a running delivery (`core/kernel/src/irq.rs`), which hold a delivery in flight through the kernel's own delivery steps and fail when the change returns first (a binding's removal and a rebind wait out in-flight deliveries before the binding's object or the replaced notification is freed; ≥ 2 CPUs). On x86-64 every delivery and every unmask is a read-modify-write of the line's I/O APIC redirection entry, so the case's time follows the cost of that access: ktest's launch keeps KVM's I/O APIC, and a launch that emulates it in QEMU's process, as interrupt remapping needs under KVM, runs the case several times as long ([xtask/README.md](../../xtask/README.md#attached-devices) § Attached devices) | `CYCLES=600`, `BINDING_CYCLES=300`, `MAX_RAISES=20_000`, `CPU_SLOTS=16` |
| `msg_inject_delete_race.rs` | riscv64 only (registered only where `crate::arch::MSG_INJECTABLE` holds: on x86-64 a CPU raises a device vector only from ring 0, and the `core/kernel/src/irq.rs` host interleaving tests cover the race): each round, on CPU 0, mint a message-signaled target, bind it to a fresh notification, and require one write of its identity to its hart's IMSIC file, mapped at a scratch VA through a copy of the file's boot `Mmio` aperture cap, to signal it; then have a thread on CPU 1 write the identity in a loop while CPU 0 deletes the target's only capability; mints take the CPUs in turn, so the deliveries run on every CPU; no signal may reach the notification once the delete has returned and the injector has written into the freed identity, the kernel survives every round, and in some round a write completes while the delete runs (a target's free waits out the delivery in flight on its CPU before its object goes; ≥ 2 CPUs). A write completes during a delete only when the injector's CPU runs across it: after the fixed rounds, while none armed the race, held rounds run on, up to `MAX_EXTRA_ROUNDS`, in which the controller deletes at once, with no delay, after watching the injector make two more writes (bounded by `HELD_WRITE_WAIT_US`); the log counts the held rounds run | `CYCLES=200` fixed rounds, `TRAILING_WRITES=16`, `MAX_EXTRA_ROUNDS=1000` |
| `waiter_claimed_delete.rs` | Delete a parked waiter's only Thread capability while a sender's delivery is claiming its park, then delete the source, a notification and then an event queue; every wait returns the delivery, every delivery succeeds, deliveries are consumed, and some delete lands on a waiter inside a wait. A fixed round's delivery reaches the waiter only when the sender's CPU runs before the delete: after a phase's fixed rounds, while no delivery was consumed, held rounds run on, up to `MAX_EXTRA_ROUNDS`, in which the controller deletes the waiter only once it has consumed a delivery in the round (≥ 3 CPUs) | `CYCLES=1000` fixed rounds per phase (two phases), `MAX_EXTRA_ROUNDS=1000` |
| `waiter_source_delete.rs` | Race an upcall posted to a parked waiter (notification, event queue, wait set, endpoint receive), or the delete of its last Thread capability (those four, an endpoint call with no receiver, and a served call), against the delete of the last capability to the source it is parked on, so both reach the source through the waiter's park binding while its teardown claims it; every wait returns `Interrupted`, `NoReceiver`, `InvalidCapability` or, served, the server's reply, every post `Ok` or `InvalidState` and every Thread delete `Ok`, the race arms in each phase, and a served phase has at least `MIN_PARKED` server receives parked on a deleted endpoint. After a phase's fixed rounds, while those are unmet, held rounds run on, up to `MAX_EXTRA_ROUNDS`, logged per phase (≥ 3 CPUs; the served-call phase needs 4 and is skipped below it) | `CYCLES=200` fixed rounds per phase (ten phases), `MIN_PARKED=4`, `MAX_EXTRA_ROUNDS=1000`, `HOLD_MS=1` |
| `cancel_contended_source.rs` | Cancel, by a posted upcall, the wait of a waiter parked on a notification nothing sends to, while two hammers on other CPUs call `notification_try_wait` on it in a tight loop; each round requires both hammers to advance and the waiter to return `Interrupted`, bounded by `ROUND_WAIT_US`, which pins the cancel's liveness in the lock's ticket queue (needs ≥ 4 CPUs) | `ROUNDS=512` |
| `hold_wake_race.rs` | Hold and release a child's address space while an event post wakes its parked receive, sweeping the post across both walks, every `HELD_EVERY`th round posting only once the hold has returned; the child parks again every round, every receive succeeds and the queue ends empty, so no wake is lost to a hold or delivered twice (≥ 3 CPUs) | `ROUNDS=1000`, `HELD_EVERY=8` |
| `mutual_hold.rs` | Two threads, each in its own address space on its own CPU, hold and release each other's space back to back; both finish, every hold returns success or `Interrupted`, the release after an interrupted hold returns `InvalidState`, and across the rounds some hold is interrupted. After the fixed rounds, while none has been, more rounds run, up to `MAX_EXTRA_ROUNDS`, with a swept delay between the two starts, logged (≥ 2 CPUs) | `ROUNDS=16` fixed rounds, `PAIRS=15` |
| `reply_caller_delete.rs` | A server replies to its bound caller (a reply carrying a capability, a reply with a data word, or a `FAULT_REPLY_RESUME` fault reply, rotating) while another CPU deletes the caller's last Thread capability, in rotating orders: race rounds sweep the delete across the reply's claim of `reply_tcb` with independently varied delays, reply-first rounds delete after the reply returned, and delete-first rounds reply after the delete returned; every reply returns `Ok` or `InvalidCapability`, every reply-first reply `Ok` and every delete-first reply `InvalidCapability`, a transferred capability leaves the server exactly on `Ok`, and a returning call carries the reply and only after an `Ok` reply; the race rounds' split is logged, and a one-sided race (TCG timing) is a logged note, not a failure (≥ 3 CPUs; a read of the caller before the claim, which a freed caller would expose, is caught by the kernel's debug tripwires) | `CYCLES=1200` (half race rounds) |
| `reply_pair_delete.rs` | Delete a reply-blocked client's last Thread capability on one CPU while another deletes the last one of the server holding its call unanswered, swept across each other, so the client's teardown cancels its call while the server's frees the server; both deletes return `Ok` in bounded time and a call that returns returns `Interrupted`. The window it guards (the client's turn hand-back after its claim of `reply_tcb`, a few instructions with interrupts masked) opens only when the client's CPU stalls, so the cell cannot fail on a kernel that hands the turn back late; the hand-back's assertion of the server's `magic` is its tripwire (≥ 4 CPUs; the controller on CPU 0, the server on CPU 1, the client on CPU 2, the killer on CPU 3) | `ROUNDS=512` |
| `recv_thread_delete_call.rs` | Delete the last Thread capability of a server parked in its receive (`parked`: a call swept across the teardown from before the receive queue is left to after the endpoint has no receiver; `served`: a server answering a looping caller) and then the controller's endpoint capability; every call returns, with `Ok`, `Interrupted` or `NoReceiver`, in bounded time, and the `parked` sweep returns some calls before the endpoint loses its receiver and some after (≥ 3 CPUs; the controller on CPU 0, the server on CPU 1, the caller on CPU 2) | `ROUNDS_PARKED=1024`, `ROUNDS_SERVED=256` |
| `thread_cap_delete_under_use.rs` | Free a thread through its last capability — a delete of its only cap, then a revoke of the original that removes the caller's derived copy followed by the original's delete — while a caller on another CPU loops `SYS_THREAD_SET_AFFINITY`, `SYS_THREAD_SET_FAULT_HANDLER` (bind and unbind), and either `SYS_THREAD_POST_UPCALL` with `SYS_THREAD_READ_REGS` or, on a thread never started, `SYS_THREAD_WRITE_REGS` through that handle, each free aimed in turn at one of the six calls; every call returns its accepted result (`Ok`, its state refusal, or `InvalidCapability` once the handle is gone), the caller sees every round's handle go, the post, the register read and the register write each return `Ok` in some round, and some free is issued while the caller is inside a call (the syscall's pin keeps the target live; the kernel's debug assertions are the tripwires for a call touching the freed TCB) (≥ 3 CPUs) | `CYCLES=200` per phase, `ROUND_WAIT_US=200_000` |
| `lifecycle_storm.rs` | The thread lifecycle syscalls driven from every CPU at once, so a lifecycle path that takes every CPU's scheduler lock serialises the CPUs and the cell's wall time grows with the CPU count (the ktest-timing report measures it): one spinning, yielding worker pinned to each CPU and one controller pinned to the next, which runs 16 rounds of an upcall that suspends the worker, received on the controller's own endpoint, a `SYS_THREAD_READ_REGS` of it, and the reply that resumes it, each of which must succeed, and every 4th round deletes the worker's last Thread capability while it runs and starts a fresh pinned worker; the cell fails naming the controller's CPU, step and error code (needs ≥ 2 CPUs and `SchedControl`; two threads per CPU on stacks of its own, up to 128 CPUs) | `ROUNDS=16` |
| `sleep_shootdown.rs` | One sleeper pinned to each CPU takes 200 sleeps of 1 ms while an unpinned driver thread maps a page of the harness's address space, writes a word to it and unmaps it, over and over until every sleeper is done, so each unmap shoots down the CPUs running the address space; before the per-CPU sleep lists the sleepers convoyed on one global sleep-list lock with interrupts off, the shootdowns waited on them, and at 128 CPUs the IPI watchdog fired (Issue #2211); with the IPI ladder measuring each pass of its wait, such a convoy shows as the longest sleep and the slowest unmap the cell logs and as its wall time, not as a failure. Every sleep must return `Ok`, every map and unmap must succeed, and every thread must be done within a bound scaled from 60 s; no timing is asserted, and the cell logs the sleepers, its wall time, the longest sleep, the slowest unmap and the unmaps made, which the boundary runs' saved boot logs carry; the ktest-timing report carries the cell's wall time. Stacks, guards and the page's tables are set up before the first thread starts, and the cell's last unmap reclaims the tables, so later cells' mappings find the address space's page-table budget as before; the threads wait for the release by yielding, and the harness waits for them in 1 ms sleeps, since it outranks them (any CPU count; one thread per CPU and the driver on stacks of its own, up to 128 CPUs) | `ROUNDS=200`, `WAIT_US=60_000_000` |
| `timed_wait_source_delete.rs` | Destroy a notification or event queue around a timed waiter's deadlines; each wait ends in a timeout, `Interrupted`, or `InvalidCapability`, and some destroy lands on a parked waiter (some wait returns `Interrupted`). A destroy lands on a parked waiter only when the waiter's CPU has run it into a wait by then: after the fixed cycles, while no wait returned `Interrupted`, held cycles run on, up to `MAX_EXTRA_ROUNDS`, in which the controller destroys the source at once, with no sleep or spin, once the waiter has published that it is entering another timed wait (bounded by `HELD_ENTRY_WAIT_US`); the log counts the held cycles run (≥ 2 CPUs) | `CYCLES=200` fixed cycles, `WAIT_MS=1`, `MAX_EXTRA_ROUNDS=1000` |
| `timed_waiter_thread_delete.rs` | Delete a timed waiter's last Thread cap around its deadlines (plain sleep, notification, event queue) (≥ 2 CPUs) | `CYCLES=192`, `WAIT_MS=1` |
| `timed_wait_reuse.rs` | A timed wait claimed by a delivery at its deadline, followed by an untimed wait on the same source: the untimed wait never returns a timeout; for each source the late rounds must end in both deliveries and timeouts, which needs the controller's delay to start as the waiter enters its timed wait: after the fixed rounds, while either source lacks either, held rounds run on, up to `MAX_EXTRA_ROUNDS`, late rounds whose delay is measured from the waiter's own clock stamp of its entry rather than from when the controller saw it; the log counts the held rounds run (≥ 2 CPUs) | `CYCLES=400` fixed rounds, `WAIT_MS=1`, `MAX_EXTRA_ROUNDS=1000` |
| `timed_expiry_contended.rs` | A timed notification wait whose notification's lock the other CPUs keep busy returns its timeout within a bound ([core/kernel/docs/thread-lifecycle-and-sleep.md § Sleep List Invariants](../kernel/docs/thread-lifecycle-and-sleep.md#sleep-list-invariants), invariant 6): the controller on CPU 0 makes timed waits on a notification nothing sends to, while hammers pinned to every other CPU, up to 15, loop on `SYS_NOTIFICATION_WAIT` with `WAIT_TRY_ONCE` on it; each wait must return its timeout within 1 s of `WAIT_MS`, scaled past 16 CPUs (§ Tier S), which the sleep timer's waited retry of its longest-carried expiry bounds; the log gives the largest and mean lateness (≥ 3 CPUs) | `ROUNDS=500`, `WAIT_MS=2`, hammers stop after 4 bounds |
| `double_enqueue_storm.rs` | Run-queue double-link guard regression (#244): wake + priority + affinity churn, then wake racing `cap_delete(Thread)` | `NUM_WORKERS=32`, `CYCLES=600` |
| `affinity_swap_handoff.rs` | Swap the affinities of pairs of workers that each own one CPU of their pair and report their CPU and yield in a loop, so both CPUs of a pair hand their outgoing thread to the other in `schedule()`'s cross-affinity requeue at once; every round must see every worker on its new CPU (#529, the dispatch wait for an unpublished `next` closing into a cycle) (≥ 2 CPUs) | `MAX_PAIRS=8`, `ROUNDS=400` |
| `affinity_park_handoff.rs` | A worker moves its own hard affinity between two CPUs and parks at once in a notification wait, while a waker on a third CPU sends it after a delay the rounds sweep, so the wake, routed by the new affinity, links the worker on the CPU it names while it is still `current` on the CPU it parks on; in the first phase that CPU idles, in the second a spinner below the worker yields in a loop on each of the two CPUs, so the claiming CPU dequeues the worker while the parking CPU's `schedule()` decides. Every affinity change and wait returns `Ok`, both children finish each phase, neither going its progress bound (`STALL_SLICES`) without a round, and in each phase some wait returns on the CPU its round named (#1221, `schedule()` requeueing a `current` another CPU's dispatch has claimed; the kernel's debug assertions, `commit_blocked`'s "parking while linked" and the run queue's double-link guard, are the tripwires) (≥ 3 CPUs) | `CYCLES=16_000` per phase (two phases) |
| `event_try_recv_post_race.rs` | A non-blocking `SYS_EVENT_RECV` try-once racing a concurrent `event_post` must never leave the poller wakeable (#352) (≥ 2 CPUs) | `CYCLES=1024` |
| `load_balance_handoff_steal.rs` | Arm the load-balancer mid-handoff steal (#314/#293): unpinned IPC clients vs servers pinned round-robin over the lower half of the CPUs expose `pull_unpinned_ready` stealing a `context_saved == 0` thread; asserts the balancer pulled a client (`THREAD_PLACEMENT_PULLS`, ≤ 32 CPUs) and no pull took a thread from a front segment its scan skips (`THREAD_PLACEMENT_FRONT_STEALS` stays 0) (≥ 2 CPUs) | `NUM_PAIRS=16`, `ITERS=16000` |
| `concurrent_notification.rs` | Multiple threads sending distinct bits to one notification simultaneously | `NUM_SENDERS=64`, `SEND_ITERATIONS=5000` |
| `concurrent_ipc.rs` | Multiple callers racing on one endpoint (send-queue safety) | `NUM_CALLERS=64`, `CYCLES=200` |
| `cap_revoke_under_use.rs` | Revoke root while child threads actively send on derived caps | `NUM_CHILDREN=64` |
| `concurrent_map_unmap.rs` | Multiple threads mapping/unmapping distinct VAs in the same address space | `NUM_CHILDREN=16`, `MAP_ITERATIONS=1000` |
| `retype_concurrent.rs` | Multiple workers retyping concurrently against one Memory-backed allocator | `NUM_WORKERS=64`, `ITERS_PER_WORKER=1000` |
| `fpu_migration_churn.rs` | 100 cycles of FPU-owner thread migration across CPUs; validates the switch-out save and switch-in load under churn (≥ 2 CPUs) | `CYCLES=100` |
| `concurrent_event_producers.rs` | Multiple producers post concurrently to one event queue; consumer verifies every producer's full sequence | `NUM_PRODUCERS=4`, `MESSAGES_PER_PRODUCER=64` |
| `aspace_harvest_race.rs` | Four workers, pinned to CPU `w % cpus`, store to and load back four scratch pages each while the harness harvests all sixteen; no worker faults or reads back another value, every harvest's count equals its bitmap's popcount, and the bitmaps together report every page | `WORKERS=4`, `HARVESTS=500` |
| `stack_depth.rs` | Runs last in Tier S: reads `SYS_SYSTEM_INFO(StackHighWater)` for the idle stacks, the thread kernel stacks, and the handoff stack and logs each depth beside its stack size; a report, failing only on an overflow: a class reading full, or the handoff stack's base mark gone | none |

### Tier 3 — `src/bench/`

Cycle-accurate benchmarks, read through [shared/bench](../../shared/bench/README.md)'s
`Counters`: `rdtsc` on x86-64, `csrr cycle` on RISC-V. Each kernel surface measured has its own
file under `bench/` (a file may hold several benchmarks), mirroring `unit/`'s one-file-per-surface
rule (`bench/{null,ipc,notification,cap,mm,fault,thread,event,wait_set,tlb,timer}.rs`), and the
counter read's own cost has `bench/counter.rs`. `bench::run_all` pins the harness thread to CPU 0
for the tier, which the TLB benchmarks' workers leave to it, and hands each benchmark the one
sample buffer of `MAX_ITERS` (4096) samples: a benchmark runs `bench_iters` iterations, cut to
that, and records one sample per measured operation (`timer_tick`, a threshold row, one per tick it
times).

Each benchmark logs one result line, `bench ktest.<name> ...`, in the form
[shared/bench/README.md § Result line](../../shared/bench/README.md#result-line) specifies,
streamed whole to serial and the framebuffer after ktest's prefix; none produces a PASS/FAIL
verdict. A benchmark that cannot run, or records no sample, logs
`bench <name> SKIP (<reason>)` in place of its line, one whose line would break a
rule of the form logs `bench <name> FAIL (<rule>)`, and one whose measured operation fails
partway logs `bench <name> FAIL (<reason>)` in place of a line of the samples taken, so every
benchmark leaves one of the three. When the harness thread does not move to CPU 0, the tier logs
`bench SKIP (the harness thread did not move to CPU 0)` and runs no benchmark. Every line
of samples taken on CPU 0 ends with the extra `idle_halts`, the halts of CPU 0 over the
benchmark's measured loop
([shared/bench/README.md § Idle halts](../../shared/bench/README.md#idle-halts)).

| Benchmark | What it measures |
|---|---|
| `null_syscall_roundtrip` | Kernel entry/exit baseline (`SYS_SYSTEM_INFO`) |
| `ipc_round_trip` | Synchronous IPC call + reply, one line per message size, variant `words=`: `0` (an empty message), `1`, `6` (the most the message registers carry), `7` (one word more, which travels in the IPC buffer page), `16` and `64` (`MSG_DATA_WORDS_MAX`, the largest message), the request and the reply each carrying that many data words, and a further line `words=0 fpu=both`, the empty message with each side writing and reading one vector register per round trip (ktest is otherwise soft-float, so the other lines never reach the FPU path). Four more lines, variant `words=0 placement=`, measure where the kernel runs a call's recipient ([core/kernel/docs/scheduler.md § Thread Assignment](../kernel/docs/scheduler.md#thread-assignment)): the harness thread on CPU 0 calls a server child pinned to CPU 0 (`same`), pinned to CPU 1 (`apart`), or started on CPU 1 and unpinned after one untimed call (`unpinned`), and three callers pinned to CPUs 1 to 3 call one unpinned server at once, each timing its own calls (`fan_in`); they need two CPUs, `fan_in` four, and log a SKIP line below that. A `words=` or `aspace=` case that does not complete every round trip logs `bench ipc_round_trip FAIL (<case>: <k> of <n> round trips completed)`: the harness's receive, which has no timeout, is ended by a watch on the caller's death (`spawn::PeerWatch`) when the caller dies before its last call. A failed `words=` case ends the `words=` cases, each later one logging a SKIP line; each placement case runs on its own endpoint and children, so one that fails logs its own SKIP line and the next still runs. Every line but `fan_in`'s and `iopb=none`'s, whose round trips run between children while the harness thread waits, carries the extras `harness_cpu` and `child_cpu`, the CPUs of the harness thread and of its child at the end of the timed region, `child_cpu_start`, the child's at its start (`THREAD_PLACEMENT_CPU`), and `remote_wakes`, `idle_wakes`, `wake_moves` and `pulls`, how much the two threads' placement counters grew over it, summed ([core/kernel/docs/scheduler.md § Placement Counters](../kernel/docs/scheduler.md#placement-counters)): round trips that stayed on one CPU read no remote wake. Three more lines, `words=0 server=reply_recv`, `words=0 placement=unpinned server=reply_recv` and `words=0 placement=fan_in server=reply_recv`, run the empty message against a server that loops `ipc_reply_recv` ([core/kernel/docs/syscalls.md § `SYS_IPC_REPLY_RECV`](../kernel/docs/syscalls.md#sys_ipc_reply_recv-77)) instead of `ipc_recv` and `ipc_reply`: each sample of the first is one reply-and-receive, and the other two measure where the kernel wakes the replied caller. A failed read leaves the extras out. The `fan_in` line carries `callers`, the number of callers, and `server_cpu`, the server's CPU once every caller has finished. Two more lines, variant `words=0 aspace=`, isolate the address-space switch: the harness serves empty calls from a caller pinned to CPU 0 beside it that runs the machine-code stub `crate::arch::code_stub::syscall_repeat` in ktest's own address space (`same`) or in one of its own (`cross`), so each round trip of `cross` switches address space twice and the two lines differ by those switches alone. A last line, `words=0 iopb=none` (x86-64 alone; riscv64 has no I/O ports), runs the empty message between two children pinned to CPU 0, the caller timing its own calls while the harness waits, so no thread of a round trip holds an I/O port binding, where the harness thread of every other line holds ktest's. The caller runs at the harness thread's level and the server at the floor, as in `words=0 placement=same`, since a reply wakes a caller that outranks its server by preempting the server ([core/kernel/docs/scheduler.md § Wake Preemption](../kernel/docs/scheduler.md#wake-preemption)) and one at the server's level only once the server blocks again, a round trip of other instructions: the `placement=same` line minus this one is what the I/O permission bitmap adds to a round trip ([core/kernel/docs/capability-internals.md § IoPort Bindings](../kernel/docs/capability-internals.md#ioport-bindings)). It needs the `SchedControl` cap, and logs a SKIP line without it. The two `aspace=` lines carry the extras of the `placement=` lines |
| `notification_roundtrip` | Notification ping-pong between two threads on one CPU, per-iteration: the pong child is pinned to the harness thread's CPU at more than one CPU, since a notification's wake places an unpinned fair thread whose preferred CPU runs another on an idle CPU ([core/kernel/docs/scheduler.md](../kernel/docs/scheduler.md) § Thread Assignment). Extras as `ipc_round_trip`'s |
| `notification_cross_cpu` | `notification_roundtrip` with the pong child pinned to CPU 1 and the harness thread on CPU 0, so each half of a round trip wakes a thread parked on an idle CPU ([core/kernel/docs/scheduler.md](../kernel/docs/scheduler.md) § Idle Thread). Skipped at one CPU, so no measurement of it gates |
| `cap_create_delete` | `cap_create_notification` + `cap_delete` cycle |
| `cap_info_lookup` | `cap_info(CAP_INFO_TAG_RIGHTS)` on a held cap: one handle resolution and pin, against the `null_syscall_roundtrip` baseline |
| `mem_map_unmap` | `mem_map` + `mem_unmap` cycle, the page at the VA whose bits 15:12 equal its frame's, where a riscv64 map runs the Svnapot promotion check |
| `mem_protect_pair` | `mem_protect(READ)` + `mem_protect(WRITABLE)` round trip, variant `va=`: `congruent`, the page at the VA whose bits 15:12 equal its frame's, where a riscv64 protect runs the Svnapot promotion check, and `offset`, one page above it, where it does not |
| `aspace_harvest_all_accessed` | One `SYS_ASPACE_HARVEST` call over `pages=32` pages that a same-rights `mem_protect`, outside the timed region, leaves accessed. The pages map the pool's first 32 frames, one run from a 64 KiB-aligned physical address, variant `va=`: `congruent`, from a 64 KiB-aligned VA, where they form two riscv64 Svnapot groups, and `offset`, one page above it, where they form none |
| `aspace_harvest_none_accessed` | One `SYS_ASPACE_HARVEST` call over `pages=32` pages nothing touches between calls, variant `va=` as `aspace_harvest_all_accessed`'s |
| `fault_round_trip` | A page fault delivered to a userspace handler and resumed ([docs/fault-handling.md](../../docs/fault-handling.md) § Mechanism Overview): a child bound to the harness thread as its `FAULT_CLASS_VM` handler stores once to each of up to 1024 unmapped scratch pages, and the harness maps one pool frame at the faulting page and resumes it with `ipc_reply_recv`, so it is parked in its receive when the next fault arrives. No unmap or leaf-table allocation falls in a sample. With the child pinned to CPU 0 beside the harness, variant `placement=same`, four lines, variant `leg=`, time the legs of each round trip: `delivery` (the child's read before its store to the harness's read when its receive returns), `handler` (that read to the harness's read after its map), `resume` (that read to the child's read once its store has run) and `total` (the child's two reads). With the child pinned to CPU 1, `placement=apart`, one line, `leg=total`, both its reads the child's own; it needs two CPUs and logs a SKIP line below that. The legs share the sample buffer, so the benchmark runs at most 1024 iterations. Extras as `ipc_round_trip`'s |
| `thread_lifecycle` | Full thread create → start → exit → cleanup, at most 100 iterations |
| `context_switch_pair` | One parent `thread_yield` of a parent/child ping-pong on CPU 0: two switches. Extras `tlb_elided` and `tlb_performed`: the tagged-TLB flush counters since boot. A kernel built with its `sched-stages` feature (`cargo xtask build --sched-stages`) adds `stage_lock`, `stage_pick`, `stage_release`, `stage_flip`, `stage_iopb`, `stage_guard`, `stage_aspace`, `stage_fpu` and `stage_switch`, each stage's mean cycles over the switches CPU 0 made in the measured loop ([core/kernel/docs/scheduler.md § Stage Breakdown](../kernel/docs/scheduler.md#stage-breakdown)); the stamps add their own cycles to every switch, so such a line is no measure of a plain kernel's switch. Two more lines, variant `iopb=` (x86-64 alone; riscv64 has no I/O ports), run the ping-pong between two children pinned to CPU 0 with the harness waiting, so no switch is into the harness thread and its I/O port bindings: neither child holds a binding (`none`), or the timing child holds ktest's widest `IoPort` cap (`bound`) |
| `thread_read_mem_page` | `SYS_THREAD_READ_MEM` of one whole page through a never-started thread of ktest's own address space, cycling over 16 resident pages |
| `event_post_recv` | `event_post` + `event_recv` on a pre-created queue |
| `wait_set_cycle` | Wait set create → add → wait → remove → delete, at most 100 iterations |
| `tlb_shootdown_unmap` | `mem_unmap` cost when ktest's aspace is `current` on every CPU (spinners pinned per CPU). Extra `workers`: the spinners that ran |
| `tlb_shootdown_concurrent` | Every pinned worker is a concurrent `mem_map` + `mem_unmap` initiator, the iterations shared among them; one line per operation, variant `op=map` (a fresh map) and `op=unmap`. Extra `workers`: the initiators that ran |
| `tlb_reach` | Load latency as the pages touched grow past what the TLBs hold, variant `pages=`: `16`, `64`, `256`, `1024` and `4096`. One pool frame is mapped at every page of the case, so every load reads one word that stays in the data cache and only the translation's cost grows with `pages=`. Each sample is 256 dependent loads, the extra `accesses`, each 509 pages on from the last modulo the count, after one untimed pass over every page: the cycles of one access are a column over `accesses`. Under icount every case counts the same instructions; the line measures the TLB in host mode |
| `tlb_reach_leaf` | `tlb_reach`'s loads over 4096 frames of a 2 MiB-aligned run mapped in order at a 2 MiB-aligned VA, so each load reads its own frame, variant `leaf=`: `2m`, the run's first 4096 frames, where each 2 MiB window is one large leaf ([core/kernel/docs/memory-internals.md § Large Leaves](../kernel/docs/memory-internals.md#large-leaves)), and `4k`, as many from its second frame, one page off the 2 MiB congruence, where every page is a 4 KiB leaf; and `pages=`: `1024` and `4096`. Both read frames of the same run at the same offsets in the same order, so only the translations' size differs. Extras `accesses`, as `tlb_reach`'s, and `windows`, the 2 MiB windows of the mapping that read as one large leaf: two `SYS_ASPACE_HARVEST` calls over a window's first half both read the whole half only from a large leaf. Under icount both variants count the same instructions; the line measures the TLB in host mode |
| `large_leaf_promote` | One `SYS_MEM_MAP` of the last 16 pages of a 2 MiB-aligned window whose other pages map a 2 MiB-aligned run in order, with `tlb_shootdown_unmap`'s spinners pinned on every other CPU, variant `promote=`: `yes`, the rest of the window mapped, so the call makes it one large leaf, and `no`, its first page left unmapped, so the call's check stops there; the difference is one promotion, its invalidation on every CPU included. An untimed unmap of the 16 pages follows each sample, which demotes the leaf under `yes`. Extras `workers`, the spinners that ran, and `promoted`, 1 when an untimed completion before the loop made the window one large leaf |
| `timer_tick` | One tick of the periodic timer taken from user mode: the entry, the timer interrupt's handler and the scheduler tick ([core/kernel/docs/scheduler.md § Timer-Driven Preemption](../kernel/docs/scheduler.md#timer-driven-preemption)), and the return. The harness, at a fair level for this row alone, times windows back to back, each a spin of 16 steps between two counter reads, and keeps those past a threshold of twice the shortest of 1024 calibration windows in which CPU 0's count of fair ticks (`SYS_SYSTEM_INFO(FairTicks)`) went up by one, the windows a tick fell in, until 128 ticks: a threshold row ([shared/bench/README.md § Threshold rows](../../shared/bench/README.md#threshold-rows)), whose extra `threshold` is that threshold. Each sample holds the spin and its reads too, which the shortest window, half the threshold, measures |
| `empty_window` | Two counter reads with nothing between them: the offset every other line includes ([docs/testing.md § Benchmarks](../../docs/testing.md#benchmarks-bench-cell)) |

### Tier I — `arch::run_icount`

Cases that hold a count exact under QEMU's icount, where a one-CPU count of a window is the
instructions its CPU retired
([docs/testing.md § Benchmarks](../../docs/testing.md#benchmarks-bench-cell)).
The benchmark image (`KtestConfig::BENCH`) runs the tier after Tier 3, so that no benchmark's
count depends on it, and CI boots that image only under icount, in the `bench` cell: a case that
fails is a `FAIL` line and fails the boot. A focused build that selects a case runs it too
([§ Test selection](#test-selection)), for a boot under `cargo xtask run --icount`; no boot without
icount meets its margin. Each case is architecture-only, registered by that architecture's
`run_icount`, since its windows are written in the architecture's assembly.

| File | Case |
|---|---|
| `arch/riscv64/pmu_exact.rs` | `icount::pmu_exact`: on CPU 0, a user-mode `Instructions` counter, bound to the harness thread, read around two assembly windows whose every user-mode instruction is written out: a loop of 100000 iterations then 1000 `SYS_SYSTEM_INFO` calls with no other user thread on the CPU (`solo`), and a wake of a bound child parked on CPU 0 that runs a loop of 100000 iterations and wakes the harness thread back (`switch`). At one CPU each count lies within one instruction per `ecall` and per read of the window's instructions, which excludes the kernel's instructions (at least 62 per `ecall`) and includes the child's; at more than one, where the vCPUs share icount's clock, each is held from below only. Each window logs `icount::pmu_exact <window> window count=<n> low=<n> high=<n>` ([core/kernel/docs/perfmon.md § Testing](../kernel/docs/perfmon.md#testing)). x86-64 registers none: QEMU's TCG gives it no counters |

## Test infrastructure

Defined in `src/main.rs` (the `spawn::` items in `src/spawn.rs`, the `tally::` items in
`src/tally.rs`):

- `TestResult` — `Result<(), &'static str>` — no heap, no allocation.
- `run_test!(name, body)` — macro that logs the test name, runs `body`,
  records PASS or FAIL (with reason), and never panics; in a focused build it skips a test the
  selection does not select ([§ Test selection](#test-selection)). `body` runs in a
  frame of its own (`run_isolated`, never inlined), so the stack a tier
  needs is that of its deepest test, not one `run_all` frame holding the
  locals of every test it registers.
- `TestContext` — thin struct carrying `aspace_cap`, `cspace_cap`, `thread_cap` (ktest's own Thread
  cap, through which a test pins or reprioritises the harness thread), the IPC buffer pointer
  `ipc_buf`, `memory_base` (first RAM Memory cap), `sbi_control_cap` (zero on x86-64),
  `sched_control_cap` (the root `SchedControl`), `entropy_control_cap` (the root `EntropyControl`),
  `pmu_control_cap` (the root `PmuControl`), and `init_info_va` (the `InitInfo` page's VA). Passed
  by reference to every test function. A test reaches a cap through the handle its mint returned, or
  a boot cap through its `InitInfo` descriptor (`unit::hw::boot_caps`), never through a scan of slot
  indices: an index carries generation 0, so it names only a slot never recycled.
- `PASS_COUNT` / `FAIL_COUNT` — atomic counters updated by `run_test!`.
- `log(msg)` / `log_u64(prefix, value)` / `log_args(format_args!(…))` —
  heap-free logging utilities; `log_args` composes a line with `core::fmt` in
  a stack `Line` of 128 bytes, cut at a character boundary. Each line opens
  with the console prefix every line takes, `[    S.uuuuuu] INFO   [ktest] `
  (`console_prefix::Prefix`), at info as every line of a test harness is, so
  no message names ktest.
- `UNSCALED_CPUS` / `scaled_bound(base)` / `scaled_polls(base)` — the
  widest CPU count at which ktest's wall-clock bounds and budgets apply as
  written, and a failing bound (a `u32` poll count, for
  `scaled_polls`) stretched past it by the width's oversubscription factor
  (see [Tier S](#tier-s--srcstress)).
- `spawn::new_child(ctx)` / `spawn::new_child_with_buffer(ctx, ipc_buffer)` /
  `spawn::new_child_at(ctx, sched_cap, priority, ipc_buffer)` / `configure_and_start(child, …)` /
  `configure_and_start_pinned(child, …)` — child-thread spawn helpers wrapping the cspace + thread +
  configure + start sequence each spawning test would otherwise repeat; `new_child` creates the
  thread at the floor priority with no IPC buffer, `new_child_with_buffer` with one, and
  `new_child_at` at `priority` under `sched_cap`'s band. The `configure_and_start` helpers (and
  `configure_and_start_thread`, for a thread in a `CSpace` several threads
  share) are `unsafe fn`: the caller states that the stack it passes runs no
  other live thread.
- `spawn::SpawnedChild` — the guard `new_child` returns: it owns the child's
  Thread and `CSpace` caps, and its drop deletes whichever the test has not
  (through `delete_thread` / `delete_cspace`), so a test that fails early
  leaves no child running.
- `ChildStack` / `IpcPage` — a child's static 16 KiB stack and page-aligned
  IPC buffer page. A `ChildStack` is a `GuardedStack`: the
  `STACK_GUARD_PAGES` pages below the stack are its guard, which
  `ChildStack::top` unmaps on the stack's first use, so an overflow faults.
  `top` and `top_at` are `unsafe`: their pointer is `addr_of!` of a static
  stack, and no code forms a reference to one, which the guard's unmap needs.
  Each is declared per test (or, for most stress cells, taken from
  the shared `stress::STRESS_STACKS`) and handed to one thread at a time (the
  rule in their rustdoc). `ChildStack::top_at(addr_of!(STACKS), i)` and
  `IpcPage::addr_at(addr_of_mut!(PAGES), i)` take element `i` of a `static
  mut` array of them, failing for an index past its end (`elem_ptr` and
  `elem_ptr_mut` do the same for any array). `ChildStack::used_bytes` reads
  how deep a stack's deleted threads went, for a cell whose stack only its own
  child used.
- `spawn::redirect_to_entry(regs, entry)` — points a register file read
  from a suspended or fault-blocked child at an `extern "C"` entry, with the stack pointer
  aligned for the entry ABI, for the `thread_write_regs` redirect tests.
  `spawn::redirect_to_entry_at(regs, entry, stack_top)` starts the entry at
  the top of the child's stack instead, abandoning the frames it was suspended in:
  a cell that redirects one child round after round uses it, since each
  redirect on the suspended stack pointer leaves a call chain behind, and
  enough rounds overflow the `ChildStack` into its guard. Both
  fail, leaving the register file unchanged, when it is too short to hold
  the registers they write; `spawn::reg_word(regs, at)` and
  `spawn::set_reg_word(regs, at, value)` read and write one 8-byte register
  word the same way.
- `SCRATCH_LOW_BASE` and the crate docs' § Scratch VAs — the VA bands tests
  map, unmap, and reprotect pages of ktest's own address space in, which hold
  none of ktest's own memory; the SAFETY comments of those calls cite them.
- `spawn::ArgBlock` / `spawn::child_args` — per-test static argument
  entries a child receives by address. A child's single `u64` argument
  holds one capability handle, which fills the word; anything more goes
  through an `ArgBlock`. A narrower packing truncates the handle's
  generation.
- `spawn::is_exited(thread)` / `spawn::wait_until_exited(thread, max_polls)` /
  `spawn::wait_memory_baseline(memory, baseline, max_polls)` — probe once
  whether a thread's `CAP_INFO_THREAD_STATE` reports `Exited`, poll it until
  it does, or poll a Memory cap's available bytes until they return to a
  baseline; the way a test observes a deferred (off-CPU) reclaim completing.
- `spawn::wait_until_in_syscall(thread, nr, max_polls)` — polls a thread's registers until they
  read as those of a thread blocked in the syscall numbered `nr`.
- `page_view` (`src/page_view.rs`) — `page_prot`, `is_mapped`, `tag_frame`, `frame_tag` and
  `SpaceView`: whether a page is mapped, with what protection and which frame it shows, read
  through a thread of the space.
- `upcall::UpcallHandler` / `upcall::Suspender` (`src/upcall.rs`) — upcall receivers: the first
  resumes every thread it serves; the second leaves the upcall queued, holding the thread with
  its registers readable and writable until the test answers it.
- `program_space::ProgramSpace` (`src/program_space.rs`) — a fresh address space whose threads
  run syscall programs, told running from stopped by a counter, for the address-space hold cases.
- `spawn::PeerWatch::start(ctx, peer, cap, cpu)` / `finish()` — a watch on a
  peer thread's death that deletes `cap`, a capability of ktest's own
  `CSpace`, when the peer dies: a watcher thread blocks on an event queue
  the death is bound to. Given an endpoint's only Receive-right capability,
  it ends a receive with no timeout whose only caller is the peer, with
  `NoReceiver`, once the peer dies, before its last call or after it.
  From a successful `start` the watch owns `cap`; `finish` (or the drop)
  wakes the watcher, waits for its exit and reaps it. One watch runs at a
  time.
- `tally::BadTally` — a count of the results a stress cell's children
  recorded as bad, with one of the last such result words; a child cannot
  return a `TestResult`, so the cell's report `check`s each tally (logging
  the count and that result word under the cell's name) once the rounds are
  over. `tally::log_error(label, error)` logs a syscall error word,
  `tally::log_cell_u64(cell, suffix, value)` logs a value under a cell's
  name (`suffix` starts with the separating space),
  `tally::await_report(done, acc, mask, err)` waits, bounded, for a child's
  report bits on `done` (a child that never reports fails the cell with
  `err`), and `tally::await_all(done, acc, mask, err)` waits the same way for every
  bit of `mask` (one per child).

## Compile-time options

The boot protocol carries no kernel command line
([core/boot/README.md](../boot/README.md) § What the Bootloader Does Not Do); ktest's runtime
knobs live in `KtestConfig::DEFAULT` in [`src/cmdline.rs`](src/cmdline.rs) and are baked in at
compile time. A build with the `bench-only` cargo feature, which
`cargo xtask build --ktest-bench-only` sets, bakes in `KtestConfig::BENCH` instead: `DEFAULT`
with Tier 3 alone of the first four tiers, at 4096 iterations per benchmark, for a run whose result
lines are compared, then Tier I. A
build with a selection, which `cargo xtask build --ktest-only` makes, bakes in
`KtestConfig::SELECTED` ([§ Test selection](#test-selection)).
To flip them, edit the constant, rebuild ktest
(`cargo xtask build --component ktest`), then re-compose the bundle
(`cargo xtask mkdisk --harness ktest`, per [§ Activating ktest](#activating-ktest))
before `cargo xtask run`; a single-component build does not re-compose the bundle (per
[xtask/README.md](../../xtask/README.md) § `cargo xtask mkdisk`), so whatever
bundle was last composed (the previous ktest binary, or default init after a full build) boots
until it is re-composed.

| Field | Values | Default | Description |
|---|---|---|---|
| `shutdown_policy` | `Always`, `Pass`, `Never` | `Always` | When to shut down the system after tests complete |
| `timeout_secs` | `u32` | `0` | Seconds to wait before shutdown (allows reading output) |
| `run_unit` | `bool` | `true` | Run Tier 1 (`src/unit/`) |
| `run_integration` | `bool` | `true` | Run Tier 2 (`src/integration/`) |
| `run_stress` | `bool` | `true` | Run Tier S (`src/stress/`) |
| `run_bench` | `bool` | `true` | Run Tier 3 (`src/bench/`) |
| `run_icount` | `bool` | `false` | Run Tier I (`arch::run_icount`) after Tier 3; `true` in `KtestConfig::BENCH` and `KtestConfig::SELECTED` |
| `selection` | `Option<&str>` | `None` | The test-name prefixes of a focused build, set only through the build environment ([§ Test selection](#test-selection)) |
| `bench_iters` | `u32` | `8` | Number of iterations per benchmark, cut to `MAX_ITERS` (4096, [`src/bench/mod.rs`](src/bench/mod.rs)): a functional boot's Tier 3 is a smoke run that no check compares; `KtestConfig::BENCH` sets `MAX_ITERS` |

The defaults are picked for CI: every tier but Tier I runs, the VM exits cleanly
on completion, and no human-watch grace period is added. To keep QEMU
open after a local interactive run, set `shutdown_policy:
ShutdownPolicy::Never` and rebuild and re-compose as above.

### Shutdown

`ShutdownPolicy::Always` shuts down regardless of test outcome.
`ShutdownPolicy::Pass` shuts down only if all tests passed; otherwise the harness thread
exits (`thread_exit`) and the system idles. `ShutdownPolicy::Never` exits the harness thread
after printing results, leaving the system idle with QEMU open. A shutdown attempt that cannot
be issued falls through to `thread_exit`: on x86-64 when the FADT, `PM1a_CNT_BLK`, the DSDT's
`\_S5_`, or the port bind is missing; on RISC-V when there is no `SbiControl` cap. One issued
but not completed halts the harness thread in a spin instead (the `PM1a` write on x86-64, the
SRST call on RISC-V), so no partial output follows it.

On x86-64 shutdown uses ACPI S5 (parsed from FADT/DSDT in userspace).
On RISC-V shutdown uses SBI SRST via the `SYS_SBI_CALL` syscall.

### Tier selection

Each tier has its own flag (`run_unit`, `run_integration`, `run_stress`,
`run_bench`, `run_icount`), all but `run_icount` `true` by default, so every tier but Tier I
runs. Clearing flags before recompiling is how a run of fewer tiers is produced; a run of named
tests is a focused build ([§ Test selection](#test-selection)).

### Test selection

`cargo xtask build --ktest-only <prefix>[,<prefix>...]`
([xtask/README.md](../../xtask/README.md#cargo-xtask-build) § `cargo xtask build`) builds a
ktest that runs only the tests whose names start with one of the prefixes, so a race in one test
is chased by repeating a boot of a few seconds (`cargo xtask run --runs N --ktest-only-ok`)
rather than a boot of every tier. `--ktest-only stress::waiter_` selects every Tier S cell whose
name starts `stress::waiter_`, and `--ktest-only stress::mutual_hold` that one cell. A test run
alone is a meaningful run: each test reaps what it creates, and the frame-pool check after every
test (`frame_pool::check_slots`, [§ Test infrastructure](#test-infrastructure)) holds it to that.

- The build passes the prefixes to ktest's compile in the environment variable
  `SERAPH_KTEST_ONLY`, which `KtestConfig::SELECTED` reads; `cargo xtask build` clears the
  variable for every other build, so a full build cannot be focused by the caller's environment.
- `run_test!` and `run_integration_test!` skip a test the selection does not select, with no
  log line and no count, so `passed=` and `failed=` count the selected tests alone. Tier 3 does
  not run: a benchmark is not a named test. Tier I runs, so `--ktest-only icount::` selects its
  cases.
- ktest logs `selection <prefixes>` before Tier 1. A selection that matches no test logs
  `selection matched no test` and ends the run `[ktest] SOME TESTS FAILED`, so a mistyped
  prefix cannot pass.
- A focused run that passes ends `[ktest] SELECTED TESTS PASSED`, never
  `[ktest] ALL TESTS PASSED` ([docs/testing.md](../../docs/testing.md#reporting-marker)
  § Reporting marker), so no focused boot can pass as a full one.
- The build records the selection in `sysroot/.ktest-selection`, and a build of the full ktest
  removes it; each pack copies the selection of the ktest it packs into the image's own record,
  `sysroot/.image-harness`. `cargo xtask run --runs` reads only the image's record, so a later
  build that does not repack changes nothing it decides: it refuses an image of a focused ktest
  without `--ktest-only-ok`, with which it passes on the focused marker. CI builds one
  selection, the x86_64 debug ktest cell's boot on the monitored idle wait
  ([docs/testing.md](../../docs/testing.md#idle-wait-ktest-cell) § Idle wait (ktest cell)).

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/testing.md](../../docs/testing.md) | Tier taxonomy, the `[ktest]` marker, sysroot layout, and gating |
| [docs/build-system.md](../../docs/build-system.md) | Toolchain, the sysroot, and the `cargo xtask` commands that build and boot ktest |
| [xtask/README.md](../../xtask/README.md) | `mkdisk --harness` harness selection and the bundle every pack composes |
| [docs/bootstrap.md](../../docs/bootstrap.md) | The kernel's init handover ktest receives in place of init |
| [core/boot/README.md](../boot/README.md) | Boot protocol that loads ktest as init; no kernel command line |
| [abi/init-protocol/README.md](../../abi/init-protocol/README.md) | `InitInfo`: the page and initial capability set ktest reads at `_start` |
| [core/kernel/docs/syscalls.md](../kernel/docs/syscalls.md) | The syscall surface Tier 1 exercises, with each call's errors |
| [core/kernel/docs/thread-lifecycle-and-sleep.md](../kernel/docs/thread-lifecycle-and-sleep.md) | The park, cancel and teardown semantics the sleep, upcall and delete stress cells race |
| [docs/ipc-design.md](../../docs/ipc-design.md) | IPC semantics the IPC tests and cells exercise |
| [docs/fault-handling.md](../../docs/fault-handling.md) | The pager protocol the fault integration tests drive, and asynchronous upcalls |
| [core/kernel/docs/kernel-log.md](../kernel/docs/kernel-log.md) | The kernel log ring and the reader protocol ktest follows (§ Readers) |
| [docs/console-model.md](../../docs/console-model.md) | ktest's direct serial and framebuffer output across boot |
| [docs/coding-standards.md](../../docs/coding-standards.md) | Formatting, naming, safety, and testing rules |

---

## Summarized By

[System Bootstrap](../../docs/bootstrap.md), [Build System](../../docs/build-system.md),
[Testing](../../docs/testing.md), [xtask/README.md](../../xtask/README.md)
