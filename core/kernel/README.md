# Kernel

This directory contains the Seraph microkernel. It handles four core responsibilities:
IPC, scheduling, memory management, and capabilities — along with the minimal
supporting mechanism they require (traps, timers, syscall entry, platform resource
validation). Everything else runs in userspace. See
[docs/architecture.md](../../docs/architecture.md) for the design philosophy behind
this boundary.

---

## Source Layout

```
core/kernel/
├── Cargo.toml                  # Workspace member; no_std crate
├── vendor/
│   └── intel-affected-processor-list/ # Intel's affected-processor list, vendored verbatim
├── linker/
│   ├── x86_64.ld               # Linker script for x86-64
│   └── riscv64.ld              # Linker script for RISC-V
├── src/
│   ├── main.rs                 # kernel_entry() — arch-neutral init sequence
│   ├── ap_start.rs             # Starting an application processor, at boot and after a stop
│   ├── ap_step.rs              # The bring-up step the AP being started last reached
│   ├── bounded_wait.rs         # Clock-bounded busy waits with a spin-count fallback
│   ├── clock.rs                # Monotonic clock: a counter plus an offset; host-tested
│   ├── console.rs              # Early console: serial and framebuffer output
│   ├── cpu_mask.rs             # Sets of logical CPU indices, as wide as the boot's CPU count
│   ├── cpu_online.rs           # The set of CPUs that run the kernel and answer interrupts
│   ├── cpu_stop.rs             # Stopping an application processor and starting it again
│   ├── framebuffer.rs          # Framebuffer text renderer
│   ├── irq.rs                  # IRQ routing: wired-line table (sized at boot), delivery gates
│   ├── numa.rs                 # NUMA topology: checked BootInfo.numa copy, node readers
│   ├── percpu.rs               # Per-CPU private state
│   ├── perfmon.rs              # User performance counters: per-CPU description, configure, bind
│   ├── platform.rs             # kernel_mmio cache (Phase 2), Phase 6 MMIO-aperture validation
│   ├── stack_depth.rs          # Kernel stack paint and deepest-use report (StackHighWater)
│   ├── sync.rs                 # Kernel synchronisation primitives
│   ├── system_sleep.rs         # One sleep of the machine: the request, the attempt, the wake
│   ├── topology.rs             # SMT sibling topology: per-CPU core keys and sibling rings
│   ├── uaccess.rs              # Fault-recoverable user-memory copies
│   ├── validate.rs             # Phase 0 boot-info validation
│   ├── host/                   # Host tests: the arch layer's stand-ins, CPU-step explorer
│   ├── arch/                   # Architecture-specific implementations
│   │   ├── mod.rs              # Re-exports the active arch module; declares `nospec`
│   │   ├── nospec.rs           # Arch-neutral speculation-safe bounds (masks, pointer select)
│   │   ├── x86_64/             # x86-64 implementation
│   │   │   ├── mod.rs
│   │   │   ├── paging.rs       # Page table management (PML5/PML4/PDPT/PD/PT, depth from CR4.LA57)
│   │   │   ├── context.rs      # Thread context save/restore, context switch
│   │   │   ├── trap_frame.rs   # Trap/syscall frame: user register snapshot
│   │   │   ├── interrupts.rs   # Phase 5 interrupt init, local APIC (xAPIC/x2APIC), IPIs
│   │   │   ├── idt.rs          # IDT, ISR stubs, exception and IRQ handlers
│   │   │   ├── ioapic.rs       # I/O APIC driver
│   │   │   ├── machine_check.rs # Machine checks: enable and report; host-tested
│   │   │   ├── timer.rs        # TSC-deadline / periodic-APIC timer for preemption
│   │   │   ├── timer_rate.rs   # TSC rate source order and arithmetic, APIC timer rate; host-tested
│   │   │   ├── syscall.rs      # SYSCALL/SYSRET entry glue
│   │   │   ├── cpu.rs          # CPUID, CR4/MSRs, SMEP/SMAP/PCID, baseline gate, per-CPU GS base
│   │   │   ├── gdt.rs          # Global Descriptor Table and TSS
│   │   │   ├── fpu.rs          # Extended-state (x87/SSE/AVX) control
│   │   │   ├── ap_trampoline.rs # AP SIPI startup trampoline
│   │   │   ├── platform.rs     # Bootloader-discovered hardware accessors
│   │   │   ├── pmu.rs          # Intel and AMD performance counters: describe, configure, grant
│   │   │   ├── console.rs      # Early serial (COM1 16550, I/O-port) output
│   │   │   ├── entropy.rs      # Hardware RNG (RDSEED/RDRAND) + cycle counter
│   │   │   ├── speculation.rs  # Bound mask (cmp/sbb), opaque identity, enumeration, controls
│   │   │   ├── mitigation.rs   # Transient-execution controls: selection, MSRs, thunks; host-tested
│   │   │   ├── shadow_stack.rs # CET supervisor shadow stacks: decision, tokens, pages, enable
│   │   │   ├── sleep.rs        # Sleep registers, the capability over them, the sleep's entry
│   │   │   └── vulnerability.rs # Transient-execution table (CPUID, ARCH_CAPABILITIES); host-tested
│   │   └── riscv64/            # RISC-V implementation
│   │       ├── mod.rs
│   │       ├── aia.rs          # APLIC (MSI delivery mode) and IMSIC interrupt files
│   │       ├── aia_encoding.rs # AIA bounds, source modes, MSI targets, EID rows, IPIs; host-tested
│   │       ├── paging.rs       # Page table management (mode-parameterized)
│   │       ├── context.rs      # Thread context save/restore, context switch
│   │       ├── trap_frame.rs   # Trap frame: user register snapshot
│   │       ├── interrupts.rs   # stvec, trap handler, IPI and device-interrupt dispatch
│   │       ├── idt.rs          # IDT stub
│   │       ├── sbi.rs          # Generic SBI ecall forwarding
│   │       ├── timer.rs        # Sstc (stimecmp) timer for preemption
│   │       ├── syscall.rs      # No-op syscall init; interrupts.rs trap_entry calls the dispatcher
│   │       ├── cpu.rs          # Baseline gate, ASID probe, tp per-hart pointer, user copy
│   │       ├── encoding.rs     # F/D/V, page/tick math, PTE permissions; host-tested
│   │       ├── gdt.rs          # GDT stub
│   │       ├── fpu.rs          # Extended-state (F/D/V) control
│   │       ├── ap_trampoline.rs # AP startup trampoline (SBI HSM hart_start)
│   │       ├── platform.rs     # Bootloader-discovered hardware accessors
│   │       ├── pmu.rs          # SBI PMU counters: describe, configure, grant
│   │       ├── console.rs      # Early serial (ns16550 MMIO UART) output
│   │       ├── entropy.rs      # Zkr seed CSR hardware RNG; cycle counter for jitter
│   │       ├── shadow_stack.rs # Zicfiss supervisor shadow stacks: decision, pages, enable
│   │       ├── sleep.rs        # SBI System Suspend: probe, right, the sleep's entry
│   │       └── speculation.rs  # Bound mask (sltu/neg), opaque identity, no-op enumeration
│   ├── mm/                     # Memory management subsystem
│   │   ├── mod.rs
│   │   ├── buddy.rs            # Physical frame allocator (buddy algorithm)
│   │   ├── direct_map.rs       # Lock-free edits of single direct-map pages; the 2 MiB split
│   │   ├── frame_map.rs        # Per-frame user-mapping counts (the retype/map boundary)
│   │   ├── icache.rs           # Instruction-fetch sync for user code written through data paths
│   │   ├── page_table/         # The page-table algorithm, over an entry format
│   │   │   ├── mod.rs          # The walk, the entry format's contract, the tables' operations
│   │   │   ├── edit.rs         # The one path that changes a live user space's tables
│   │   │   └── tree.rs         # Host tests' page-table tree
│   │   ├── paging.rs           # Phase 3 kernel page tables and the direct physical map
│   │   ├── address_space.rs    # Virtual address space objects and lifecycle
│   │   ├── init.rs             # Boot memory-map parsing; seeds the buddy allocator
│   │   ├── init_reloc.rs       # Phase 9 PIE init fix-ups: RELATIVE relocation + RELRO sealing
│   │   ├── kernel_pt_pool.rs   # Cap-backed pool for intermediate PT frames
│   │   ├── stack_guard.rs      # Kernel-stack guard pages: direct-map holes, leaf-table reserve
│   │   ├── tag_allocator.rs    # PCID/ASID tag allocation
│   │   ├── tlb_shootdown.rs    # Cross-CPU TLB shootdown protocol (per-CPU request slots)
│   │   └── user_span.rs        # Checked user spans, which every copy of user memory takes
│   ├── cap/                    # Capability subsystem
│   │   ├── mod.rs
│   │   ├── arena.rs            # CSpace body arena: chunk carving, span cuts
│   │   ├── cspace.rs           # CSpace: slot storage, lookup, growth
│   │   ├── slot.rs             # Capability slot representation and rights
│   │   ├── slot_header.rs      # A slot's header word: its fields and the lookups' read section
│   │   ├── free_slots.rs       # A CSpace's free slots and the permits to fill them
│   │   ├── freed_ref.rs        # The reference a freed slot held, marked when it carried Receive
│   │   ├── derivation.rs       # Derivation tree, revocation algorithm
│   │   ├── drain.rs            # CSpace teardown drain: splices dying slots out of the tree
│   │   ├── ioport_bindings.rs  # Per-thread I/O-port binding table, the threads an object binds
│   │   ├── mmio_mappings.rs    # The mappings an Mmio object records
│   │   ├── unfinished.rs       # Revokes that have not ended, what derives pay towards them
│   │   ├── owed/               # What a freed capability owes, and the count an answer waits for
│   │   │   ├── mod.rs          # A hold's batch, its settling, the count of releases under way
│   │   │   └── model.rs        # Host test: the paths that free capabilities, at every interleaving
│   │   ├── hosted.rs           # Teardowns a delete left in the middle: their list and owners
│   │   ├── object/             # Kernel objects
│   │   │   ├── mod.rs          # Object headers and wrappers, page pools, releases
│   │   │   └── teardown.rs     # The steps of a teardown, who polls it, where its state lies
│   │   ├── reaper.rs           # Queue and loop of the thread that tears down what is left to it
│   │   ├── registry.rs         # RAM-sized CSpaceId registry arena (id → CSpace, epoch, free list)
│   │   ├── retype.rs           # Memory-cap retype allocator (object carving)
│   │   ├── sole_reference.rs   # Sole-reference observers: the flagged count's table and drain
│   │   ├── sub_range.rs        # The part of a range capability a derive gives the child
│   │   └── transfer.rs         # Capability move in one hold (SYS_CAP_MOVE, IPC transfer)
│   ├── entropy/                # Entropy subsystem and per-CPU CSPRNG
│   │   ├── mod.rs              # Storage alloc, seeding, draw API (fill_bytes)
│   │   ├── sponge.rs           # Forward-secure duplex PRNG
│   │   ├── pool.rs             # Central multi-source entropy pool
│   │   ├── cpurng.rs           # Per-CPU CSPRNG (acts on the reseed policy)
│   │   ├── reseed_policy.rs    # Pure reseed decision function (host-tested)
│   │   ├── jitter.rs           # Per-CPU interrupt-time jitter accumulator
│   │   ├── vmgenid.rs          # VM Generation ID snapshot-resume detector
│   │   ├── health.rs           # NIST SP 800-90B health tests (RCT/APT)
│   │   └── selftest.rs         # Boot-time power-on self-test
│   ├── ipc/                    # IPC subsystem
│   │   ├── mod.rs              # Shared waiter queue (WaitQueue), claims, timed-park arming
│   │   ├── endpoint.rs         # Endpoint object: send/recv queues, call/recv/reply rendezvous
│   │   ├── notification.rs     # Notification object: atomic bitmask
│   │   ├── event_queue.rs      # Event queue: ring buffer
│   │   ├── fault.rs            # Fault redirection to a thread's fault handler
│   │   ├── message.rs          # IPC message type: label, data words, cap slots
│   │   ├── recv_park/          # Endpoint receive queue, per-CPU parked-receiver table, its model
│   │   ├── source.rs           # The header of every object a thread waits at: lock, waiters, set
│   │   ├── upcall.rs           # Asynchronous upcalls: post, mask, delivery points
│   │   └── wait_set.rs         # Wait set: multi-source aggregation
│   ├── klog/                   # Kernel log
│   │   ├── mod.rs              # Kernel log: records for a userspace reader, flushes
│   │   └── ring.rs             # The log's ring of atomic words and the reader cursor
│   ├── sched/                  # Scheduler
│   │   ├── mod.rs              # Public API: init, schedule, timer_tick, wake protocol
│   │   ├── deadline_heap.rs    # Intrusive deadline heap: the sleep list's storage
│   │   ├── fair.rs             # Steps of the fair class: links, the tick, the selection
│   │   ├── fair_model/         # The fair class as one model, and its host tests
│   │   ├── turn.rs             # Lent turns: the turn a call moves to its server
│   │   ├── thread.rs           # Thread control block (TCB) definition
│   │   ├── split_registry.rs   # A registry's list and lock per CPU, and its walks
│   │   ├── thread_registry.rs  # Live-thread registry: teardown stops, watchdog walks
│   │   ├── thread_slot.rs      # Thread retype slot size, from the boot CPU's save area
│   │   ├── stages.rs           # Stage breakdown of schedule(), the sched-stages feature
│   │   ├── wait_protocol/      # The wait protocol as one model, and its host tests
│   │   └── run_queue.rs        # Per-CPU run queues and priority levels
│   └── syscall/                # Syscall dispatch
│       ├── mod.rs              # Dispatch; yield/exit/sleep, death-notification binding
│       ├── cap.rs              # Capability syscall implementations
│       ├── create.rs           # SYS_CAP_CREATE and SYS_POOL_DONATE
│       ├── entropy.rs          # SYS_GETRANDOM, SYS_ENTROPY_CONTRIBUTE
│       ├── hw.rs               # MMIO, IRQ, and I/O-port syscalls
│       ├── ipc.rs              # IPC syscall implementations
│       ├── klog.rs             # SYS_KERNEL_LOG_READ and SYS_KERNEL_LOG_BIND
│       ├── long_call.rs        # When a caller-sized call stops between two batches
│       ├── mem.rs              # Memory syscall implementations
│       ├── pmu.rs              # SYS_PMU_CONFIGURE, SYS_PMU_BIND
│       ├── sbi.rs              # SYS_SBI_CALL (riscv64)
│       ├── sleep.rs            # SYS_SYSTEM_SLEEP: the order of its checks
│       ├── sysinfo.rs          # SYS_SYSTEM_INFO
│       └── thread.rs           # Thread lifecycle and control syscalls
└── docs/
    ├── arch-interface.md       # Architecture abstraction layer and dispatch surface
    ├── initialization.md       # Boot-to-init sequence, phase by phase
    ├── cpu-stop.md             # Stopping an application processor and starting it again
    ├── syscalls.md             # Syscall ABI and complete syscall table
    ├── hot-path-account.md     # Instructions of each benchmarked path by function; ranked cuts
    ├── hot-path-account-userspace.md # The same account of the ubench and fsbench paths
    ├── transient-execution.md  # x86-64 transient-execution table: classes, sources, rules
    ├── return-address-integrity.md # Kernel shadow stacks: threat model, options, direction
    ├── cross-boundary-disclosure.md # Kernel-pointer leak audit of outputs
    ├── memory-internals.md     # Memory subsystem implementation details
    ├── capability-internals.md # Capability subsystem implementation details
    ├── entropy.md              # Entropy subsystem, CSPRNG, health tests, draw API
    ├── kernel-log.md           # Kernel log: ring, print classes, reader protocol, flushes
    ├── perfmon.md              # Kernel Performance Counters: per-CPU state, counters, the grant
    ├── ipc-internals.md        # IPC subsystem implementation details
    ├── scheduler.md            # Scheduler internals and algorithms
    ├── scheduling-internals.md # SMP locking, wake protocol, IPI taxonomy, BSP boot transient
    ├── sched-ipc-redesign.md   # Design rationale: per-TCB sched_lock SMP hotpath redesign (#292)
    ├── thread-lifecycle-and-sleep.md # Lifecycle syscalls, sleep list, dealloc drain protocol
    └── wait-protocol.md        # How a wait begins and ends: states, events, guarantees, model
```

---

## Module Responsibilities

### `arch/`

All architecture-specific code. Each subdirectory implements the dispatch surface defined
in [`docs/arch-interface.md`](docs/arch-interface.md). No code outside `arch/` contains
`#[cfg(target_arch)]` guards. The active architecture module is selected at build time
and re-exported from `arch/mod.rs` as a unified interface. On x86-64,
`arch/x86_64/vulnerability.rs` derives at boot the CPU's exposure to each transient-execution
class and logs it, and `arch/x86_64/mitigation.rs` selects and applies the entry and exit
controls it calls for; see [`docs/transient-execution.md`](docs/transient-execution.md).
Hardware shadow stacks protect the kernel's return addresses where the hardware has them and,
on x86-64, no selected transient-execution control rewrites a return:
CET SHSTK on x86-64 (`arch/x86_64/shadow_stack.rs`) and Zicfiss on riscv64
(`arch/riscv64/shadow_stack.rs`); see
[`docs/return-address-integrity.md`](docs/return-address-integrity.md).

### `mm/`

Physical frame allocation, the kernel's own page tables and direct map, virtual address space
objects, the kernel page-table pool, hardware address-space tags, and TLB management. The buddy
allocator (`buddy.rs`) is the boot-time foundation: it seeds the kernel's fixed reserves and is
drained into userspace Memory capabilities at the Phase 7 handoff, after which kernel objects are
carved from those capabilities by retype (`cap/retype.rs`). The `address_space` module manages
per-process virtual address space objects. `user_span.rs` is the checked span of user memory that
every user copy takes. The frame map table (`frame_map.rs`) counts the user mappings of every frame
of RAM so a retype never carves a mapped page. `icache.rs` makes code written through a data path
visible to instruction fetch on every CPU before it can run. See
[`docs/memory-internals.md`](docs/memory-internals.md).

### `cap/`

The capability subsystem. `cspace.rs` implements per-process capability spaces. `slot.rs` defines
the in-memory representation of a capability slot and its rights bitmask. `derivation.rs` maintains
the global derivation tree used for revocation. `drain.rs` is the teardown drain that takes a dying
`CSpace`'s slots out of the derivation tree (see
[`docs/capability-internals.md`](docs/capability-internals.md) § Teardown Drain).
`sole_reference.rs` finds the observers bound to an object whose count falls to one reference and
posts them (§ Sole-Reference Observers of the same document). `object/mod.rs` defines the kernel
object headers and wrappers, the page pools that back address-space page tables and CSpace slot
pages, the CSpace body arena that funds the objects a memory split or a range derive creates (its
pure logic in `arena.rs`), and their allocation and release, including the withdrawal of the MMIO
mappings an Mmio object records; `object/teardown.rs` implements the steps of a teardown, whose
order is the crate `kernel-teardown`'s ([`core/kernel/teardown`](teardown/README.md)); `hosted.rs`
holds the teardowns a delete left in the middle, for its thread or the reaper to go on with, and
`reaper.rs` is that thread's queue and loop; `ioport_bindings.rs` records each thread's I/O-port
bindings and withdraws those made through a freed IoPort object; `mmio_mappings.rs` records the
mappings made through an Mmio object; `unfinished.rs` lists the revokes that have not ended, which
every derive pays towards; `owed/` settles what a freed capability owes and counts it for the
revokes that wait; `registry.rs` is the RAM-sized arena that maps each `CSpaceId` to its live CSpace
and epoch; `retype.rs` is the allocator that carves kernel objects out of Memory-cap backing;
`sub_range.rs` is the part of a range capability `SYS_CAP_DERIVE` gives the child; `transfer.rs`
moves a capability, with its derived children, to another slot — the mechanism behind `SYS_CAP_MOVE`
and IPC capability transfer. See [`docs/capability-internals.md`](docs/capability-internals.md).

### `entropy/`

The kernel entropy subsystem: a multi-source pool feeding per-CPU forward-secure
CSPRNGs, with hardware-source health gating, an interrupt-time jitter source, a
kernel-internal draw API, and a boot-time power-on self-test. Kernel consumers
call `fill_bytes` for fresh output and `next_u32` for identifiers, served from a
per-CPU buffered block; userspace draws from the same generators through
`SYS_GETRANDOM`, and a holder of an `EntropyControl` capability contributes bytes through
`SYS_ENTROPY_CONTRIBUTE`. See [`docs/entropy.md`](docs/entropy.md).

### `ipc/`

IPC kernel objects: endpoints for synchronous call/reply, notifications for coalescing async
notification, event queues for ordered async notification, and wait sets for
multiplexed waiting. Notifications, event queues, wait sets and an endpoint's callers queue their
blocked waiters through `ipc::WaitQueue` in `mod.rs`, which also holds the shared waiter claims and
timed-park arming. An endpoint's receivers queue through `RecvQueue` in `recv_park/`, a
`WaitQueue` beside the receivers published without the endpoint's lock in the CPUs'
parked-receiver tables, from which a call on the receiver's CPU claims it without the lock.
`endpoint.rs` also ends the receives of an endpoint when a capability with its Receive right that a
receive was made through leaves its slot or is sent in a call.
See [`docs/ipc-internals.md`](docs/ipc-internals.md).

### `cpu_stop`, `cpu_online`, `ap_start` and `system_sleep`

An application processor is started at boot, and can be stopped and started again: the start, the
set of CPUs that are online, and the stop. A sleep of the machine stops every one of them, and the
boot CPU wakes through the same start. See [`docs/cpu-stop.md`](docs/cpu-stop.md).

### `klog/`

The kernel log appends the kernel's address-free lines as records while a userspace reader
holding a `KernelLog` capability is attached, and writes them directly otherwise. A failure path
flushes the records no reader has read first. See [`docs/kernel-log.md`](docs/kernel-log.md).

### `perfmon`

The user performance counters a `PmuControl` capability governs: each CPU describes its counters
at bring-up, `SYS_PMU_CONFIGURE` programs the calling CPU's counters, and `SYS_PMU_BIND` decides
which threads read them from user mode. The architecture halves are `arch/*/pmu.rs`, the syscalls
are in `syscall/pmu.rs`. See [`docs/perfmon.md`](docs/perfmon.md), Kernel Performance Counters.

### `sched/`

The preemptive, priority-based, SMP-aware scheduler, with a strict-priority (RT) class
over the top levels and a weighted fair class below it. Per-CPU run queues, thread
control blocks, and context switch coordination live here. See
[`docs/scheduler.md`](docs/scheduler.md) for the scheduling algorithm,
[`docs/scheduling-internals.md`](docs/scheduling-internals.md) for the SMP
locking invariants, wake protocol, IPI taxonomy, and BSP boot transient,
[`docs/wait-protocol.md`](docs/wait-protocol.md) for how a thread's wait begins and
ends (one event ends it, and leaves one result) and the model the wait code is held to,
[`docs/sched-ipc-redesign.md`](docs/sched-ipc-redesign.md) for the rationale
behind the per-TCB scheduler lock on the SMP hot path,
and [`docs/thread-lifecycle-and-sleep.md`](docs/thread-lifecycle-and-sleep.md)
for the lifecycle-syscall, sleep-list, and `dealloc_object(Thread)` drain
protocol.

### `syscall/`

The syscall dispatch layer. The architecture entry stub (`syscall_entry` in
`arch/x86_64/syscall.rs`; on riscv64 the `stvec` trap vector `trap_entry` in
`arch/riscv64/interrupts.rs`, for a U-mode `ecall`) calls `syscall::dispatch`, which
matches the syscall number to the subsystem handler.
See [`docs/syscalls.md`](docs/syscalls.md). The audit classifying
every cross-boundary output (syscall, IPC, fault, exit) for kernel-virtual-address
disclosure is in [`docs/cross-boundary-disclosure.md`](docs/cross-boundary-disclosure.md);
it records the accepted residual of the x86-64 descriptor-table registers on a CPU without
UMIP. Where the instructions of the syscall, IPC and context-switch paths go, function by
function, and the ranked cuts drawn from that are in
[`docs/hot-path-account.md`](docs/hot-path-account.md); the same account of the userspace
benchmarks' paths, which cross the kernel and several processes, is in
[`docs/hot-path-account-userspace.md`](docs/hot-path-account-userspace.md).

---

## Build Structure

The kernel is a `no_std` Rust crate. It is a member of the Seraph Cargo workspace
and is compiled with a custom target specification for each architecture:

| Architecture | Target triple |
|---|---|
| x86-64 | `x86_64-seraph-none` |
| RISC-V | `riscv64imac-seraph-none` |

Custom target JSON files live in `xtask/targets/`. They specify the code model, a
static-PIE relocation model, and soft-float codegen (no SSE/AVX/MMX in the kernel on
x86-64). See [docs/build-system.md](../../docs/build-system.md) § Custom Targets for the
toolchain and target configuration.

`cargo xtask build` passes the linker script of the active target from `linker/` to the
link, and `src/main.rs` includes it with `include_bytes!` so a change to it relinks the
image (see
[build-system.md § Custom Targets](../../docs/build-system.md#custom-targets)). Linker
scripts link the static-PIE image at `KERNEL_VBASE`, the zero-bias higher-half origin of the layout
described in [docs/memory-model.md](../../docs/memory-model.md); the bootloader chooses the
KASLR load bias and applies the `RELATIVE` relocations before handoff (see
[core/boot/docs/elf-loading.md](../boot/docs/elf-loading.md#elf-validation)).

---

## Module Initialization Order

Modules have initialization dependencies that must be respected. The sequence is
documented in detail in [`docs/initialization.md`](docs/initialization.md). The
high-level dependency order:

```
boot info validation
    └─► early console (arch)
        └─► kernel page tables (arch + mm)
            └─► buddy allocator (mm)
                └─► typed-memory cap surface (cap)
                    └─► arch hardware init (arch)
                        └─► platform resource validation
                            └─► capability system (cap)
                                └─► scheduler (sched)
                                    └─► SMP bringup (arch + sched)
                                        └─► init thread (cap, mm, sched)
```

Phase 9 creates init's AddressSpace and Thread from the `init_image` segments in `BootInfo`
and hands init the root CSpace built in Phase 7. The kernel parses no ELF headers: the
bootloader locates init's segments and `.rela.dyn` table, and the kernel only applies its
`RELATIVE` relocations (`mm/init_reloc.rs`).

Each arrow means "requires the item above to be complete". Nothing in this chain is
reversible; a phase failure halts the boot except where the phase's failure mode in
[initialization.md](docs/initialization.md) states otherwise.

---

## Entry Point

The kernel entry point is `kernel_entry()` in `src/main.rs`. Its calling convention
and the CPU state guaranteed at entry are specified in
[`core/boot/docs/kernel-handoff.md`](../boot/docs/kernel-handoff.md); the
`BootInfo` layout is owned by the
[`abi/boot-protocol/`](../../abi/boot-protocol/) crate.

The entry point is `#[unsafe(no_mangle)] pub extern "C"` and marked `-> !`. It receives a
single argument: a `*const BootInfo` holding the structure's physical address, passed in
`rdi` (x86-64) or `a0` (RISC-V) per the boot protocol.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/architecture.md](../../docs/architecture.md) | System-wide design philosophy |
| [docs/memory-model.md](../../docs/memory-model.md) | Virtual address space layout, paging |
| [docs/ipc-design.md](../../docs/ipc-design.md) | IPC semantics and message format |
| [docs/capability-model.md](../../docs/capability-model.md) | Capability types, rights, revocation |
| [abi/boot-protocol/](../../abi/boot-protocol/) | `BootInfo` structure, `BOOT_PROTOCOL_VERSION` |
| [core/boot/docs/kernel-handoff.md](../boot/docs/kernel-handoff.md) | CPU state and register contents at kernel entry |
| [docs/build-system.md](../../docs/build-system.md) | Toolchain, custom kernel target specifications |
| [docs/coding-standards.md](../../docs/coding-standards.md) | Formatting, naming, safety rules |

---

## Summarized By

None
