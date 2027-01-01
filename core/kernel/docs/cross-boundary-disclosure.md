# Kernel Cross-Boundary Disclosure Inventory

Enumerates every value the kernel emits across the user/kernel boundary and
classifies it toward the goal that no kernel virtual address or kernel pointer
escapes to userspace — a prerequisite for kernel address-space layout
randomization (KASLR). Accepted residual: the x86-64
descriptor-table registers on a CPU without UMIP (§ Surface inventory).

---

## Threat model

KASLR randomizes the kernel's virtual base. A single kernel virtual address (VA),
kernel pointer, or value derived from one that reaches userspace defeats base
randomization. This inventory audits the kernel's complete output surface and
records, per surface, why it carries no kernel VA or, for an accepted residual, what it
leaks. It is the
standing reference the coding-standards rule "Cross-Boundary Data Hygiene"
([docs/coding-standards.md](../../../docs/coding-standards.md)) requires every new
cross-boundary output to be added to.

Scope is the *kernel-virtual-address* leak. Physical-address disclosure is a
distinct, narrower concern handled in "Physical-address surfaces" below.

## Classification

Each surface is classified as one of:

- **(a) kernel VA / pointer** — a kernel virtual address, kernel pointer, or value
  derived from one. A leak. **None found** among emitted values; the one hardware surface
  of this class, the descriptor-table registers on an x86-64 CPU without UMIP, is listed
  below, and kernel state kept in donated memory is a separate surface, below.
- **(b) userspace VA** — an address in the caller's own (or a delegate's) address
  space. The caller already owns it; not a disclosure.
- **(c) opaque / randomized** — a kernel-minted identifier that is unguessable
  (drawn from the entropy root) or a non-pointer registry index. Reveals no kernel
  layout.
- **(d) fixed-by-contract** — an enum discriminant, constant, count, or
  firmware-originated value defined by the ABI.
- **(e) physical address** — a physical address exposed by ABI contract, gated by a
  capability the caller holds and, for the surfaces a process can reach, by the Memory
  `Phys` right. Not a kernel VA. See "Physical-address surfaces".

## Surface inventory

Every syscall returns `Result<u64, SyscallError>` marshalled into a single return
register (`rax` on x86-64, `a0` on RISC-V) by `TrapFrame::set_return`; multi-value
returns (IPC, the notification / event-queue / wait-set waits, the badges
`SYS_THREAD_GET_FAULT_HANDLER` and `SYS_ENDPOINT_BADGE`
read) use the `set_ipc_*` family. No handler returns a raw pointer: the
return type is uniformly integer, and the only address-valued returns are physical
(class **e**). The dispatch table is `syscall::dispatch`; the full numbered table
is in [core/kernel/docs/syscalls.md](syscalls.md).

| Surface | Anchor (stable identifier) | Class |
|---|---|---|
| Syscall return convention; no raw-pointer return path | `syscall::dispatch`, `TrapFrame::set_return` | b/c/d |
| `SYS_CAP_INFO` tag/rights (rights half is type-scoped, interpreted via the tag in the high half), thread-state, TLB / cspace / memory / address-space page-table budget counts, memory has-retype flag | `cap::sys_cap_info` | c/d |
| `CAP_INFO_MEMORY_PHYS_BASE` → `MemoryObject::base`, to a holder of `MemRights::PHYS` (the queried cap's, or a credential's in arg2) | `cap::sys_cap_info`, `cap::object::MemoryObject` | **e** |
| `CAP_INFO_MEMORY_MAPPINGS` → summed user-mapping counts of the frames in a window of a Memory region | `cap::sys_cap_info`, `mm::frame_map::mappings_in` | d |
| `CAP_INFO_SOLE_REFERENCE` → whether the queried slot is the only reference to its object (a boolean of `KernelObjectHeader::ref_count`) | `cap::sys_cap_info`, `cap::object::KernelObjectHeader` | d |
| `CAP_INFO_ASPACE_END` → an address space's retained end: `0` while it has not ended, else `ASPACE_ENDED` ORed with the first end's reason (a fault's `EXIT_FAULT_BASE` + vector or cause, or `EXIT_RUN_LIMIT` for a run-limit fault, or a `SYS_ASPACE_EXIT` code) | `cap::sys_cap_info`, `AddressSpace::retained_end` | d |
| `CAP_INFO_IRQ_MSG_ADDRESS` → a message-signaled Interrupt cap's message address: an interrupt controller's message window (the x86-64 local APIC range at `0xFEE00000`, in the compatibility format naming the target CPU's APIC id or, with interrupt remapping on, the remappable format naming the target's remapping handle; or a riscv64 IMSIC file), never RAM; a wired Interrupt cap answers `InvalidArgument` | `cap::sys_cap_info` | d |
| `CAP_INFO_IRQ_MSG_DATA` → a message-signaled Interrupt cap's message data: a vector, the subhandle `0` with interrupt remapping on, or an interrupt identity; a wired Interrupt cap answers `InvalidArgument` | `cap::sys_cap_info` | d |
| `CAP_INFO_IRQ_REMAP_ENTRY` → the remapping entry a routed line or a message-signaled target needs with interrupt remapping on: its handle (derived from the target CPU's index and vector), the vector, and the target CPU's APIC id, all firmware-originated or fixed by the handle formula; x86-64 only | `cap::sys_cap_info`, `irq::remap_entry` | d |
| `CAP_INFO_IRQ_REMAP_HANDLES` → the count of remapping handles the boot's CPUs use (`min(cpu_count, 302) * 217`); x86-64 only | `cap::sys_cap_info`, `arch::x86_64::interrupts::remap_handles` | d |
| `CAP_INFO_THREAD_UPCALL` → a thread's upcall flags (`THREAD_UPCALL_PENDING`, `THREAD_UPCALL_IN_CALL`: blocked in a call's park), to any holder of the Thread cap, as thread-state is | `cap::sys_cap_info`, `ipc::upcall::info` | d |
| `CAP_INFO_MEMORY_NODE` → the NUMA node every byte of a Memory region lies in, or `MEMORY_NODE_NONE` when no one node holds it, answered from the region's physical span, to any holder of the Memory cap | `cap::sys_cap_info`, `numa::range_node` | d |
| `CAP_INFO_THREAD_PLACEMENT` → a thread's CPU index (`resident_cpu`) or one of six 32-bit counts of how it was placed (wakes onto another CPU than the waker's, of those the wakes of an idle CPU, wakes off its preferred CPU, load-balancer pulls and RT pushes, synchronous wakes that reached the synchronous wake rule, of those the ones it placed on the waker's CPU), to any holder of the Thread cap, as thread-state is | `cap::sys_cap_info`, `sched::placement_view` | d |
| `SYS_SYSTEM_INFO` (kernel and boot-protocol versions, cpu count, page size, elapsed µs, current cpu, user-half top) | `sysinfo::sys_system_info` | c/d |
| `SYS_SYSTEM_INFO(StackHighWater)` → the deepest use, in bytes, of the idle, thread, or handoff kernel stacks; readable by any process with no capability, and the thread class is a system-wide maximum over every freed thread, other processes' included | `sysinfo::sys_system_info`, `stack_depth::high_water` | d |
| `SYS_SYSTEM_INFO(ThreadRetypeBytes)` → the bytes one Thread retype debits: the guard page, the kernel stack, the TCB page, the extended-state save area, and with shadow stacks on a shadow-stack page, whose page count the boot CPU's XSAVE size (CPUID leaf 0xD) or `vlenb` sets; a page-granular count that names no kernel address, readable by any process with no capability | `sysinfo::sys_system_info`, `sched::thread_slot::thread_slot_bytes` | d |
| `SYS_SYSTEM_INFO(LiveCSpaceCount)` → the number of `CSpace` registry ids in use system-wide, every process's `CSpace`s included; a count that names no id, epoch, or kernel address, readable by any process with no capability | `sysinfo::sys_system_info`, `cap::live_cspace_count` | d |
| `SYS_SYSTEM_INFO(InstructionCacheSyncs)` → the number of instruction-fetch synchronisations since boot, counted per call, every process's executable maps, protects to executable, and thread-memory writes included; a count that names no address, readable by any process with no capability | `sysinfo::sys_system_info`, `mm::icache::sync_count` | d |
| `SYS_SYSTEM_INFO(SpeculationControls)` → the transient-execution selection's inputs (the classes the boot CPU's vulnerability table gives kernel action, its predictor behaviours, whether SMT is on, and the control bits its CPUID and `IA32_ARCH_CAPABILITIES` enumerate), the controls selected from them, and the controls in effect on the calling CPU; facts of the CPU model, its microcode, the kernel's build and its fixed selection rule, the same for every caller, which name no address or secret, readable by any process with no capability; x86-64 only | `sysinfo::sys_system_info`, `arch::x86_64::mitigation::info` | d |
| `SYS_SYSTEM_INFO(SmtSibling)` → the next CPU of a CPU's core in ascending index order, wrapping; a fact of the machine's topology, the same for every caller, which names no address or secret, readable by any process with no capability; on riscv64 every hart is its own core | `sysinfo::sys_system_info`, `topology::sibling_after` | d |
| `SYS_SYSTEM_INFO(NodeCount)`, `SYS_SYSTEM_INFO(CpuNode)` and `SYS_SYSTEM_INFO(NodeDistance)` → the number of NUMA nodes, the node of a CPU, and the distance between two nodes (the firmware's, or 10 and 20 when it gave none); facts of the machine's topology, the same for every caller, which name no address or secret, readable by any process with no capability | `sysinfo::sys_system_info`, `sysinfo::numa_info` | d |
| `SYS_SYSTEM_INFO(IdleHalts)` → the times the idle thread of the CPU the call runs on has halted it since the calling thread's previous `IdleHalts` call on that CPU: one per stretch with no thread to run, and one per interrupt or wake that ends a halt (`hlt`, `wfi` or the monitored wait of [scheduler.md](scheduler.md) § Idle Thread) and leaves the CPU idle (a monitored wait that returns with neither is the same halt taken again), the timer interrupts of an idle CPU included: one up to a tick after it goes idle, which stops its tick, then one at each time its timer has work, at least one per 500 ms ([scheduler.md](scheduler.md) § The Stopped Tick). So the count between two of the thread's own calls is the CPU's idle stretches, their timer interrupts, and the other interrupts and wakes that found it idle, not its idle time; the first call of a thread, and a call after its previous one ran on another CPU, return `InvalidState` and only mark the CPU and its count in the thread's TCB, which every thread's creation leaves unmarked, so no count reaches back before the thread's first call on that CPU and no history since boot is readable; it takes no argument, but a thread pinned to any online CPU (`SYS_THREAD_SET_AFFINITY` on its own thread) learns that count of that CPU between two of its own calls; a per-CPU diagnostic that names no address, object, or random value, depends on no timer, and is readable by any process with no capability, so the timer gating of cross-domain isolation (#1086) does not cover it | `sysinfo::sys_system_info`, `sched::idle_halts_since_mark` | d |
| `SYS_SYSTEM_INFO(FairTicks)` → the ticks of the timer of the CPU the call runs on that found a fair thread other than its idle thread running there (its fair clock, [scheduler.md](scheduler.md) § Run Queue Structure) since the calling thread's previous `FairTicks` call on that CPU; the first call of a thread, and a call after its previous one ran on another CPU, return `InvalidState` and only mark the CPU and its clock in the thread's TCB, which every thread's creation leaves unmarked, so no count reaches back before the thread's first call on that CPU and no history since boot is readable; it takes no argument, but a thread pinned to any online CPU learns how many of that CPU's ticks between two of its own calls found a fair thread running, itself included, rather than a strict-priority thread or the idle thread. `ElapsedUs` and `IdleHalts` already give such a thread the time between its calls and whether the CPU went idle in it, and so, when no halt is counted, that some thread held the CPU for all of it but the time the CPU was stopped ([cpu-stop.md](cpu-stop.md)), by a system sleep or, in a debug kernel, by a `CpuStop` call: a stop counts no halt, and neither count tells it; a count of halts is not idle time (the `IdleHalts` row), so they do not say how long other threads held a CPU that idled. This count says so for the fair class: at the 1 ms tick's granularity, for how many ticks a fair thread held the CPU, whether or not the CPU idled, and, over a stretch without a halt or a stop, for how many a strict-priority thread did, as one count that names no thread, process, or level; a per-CPU diagnostic that names no address, object, or random value, depends on no timer, and is readable by any process with no capability, so the timer gating of cross-domain isolation (#1086) does not cover it | `sysinfo::sys_system_info`, `sched::fair_ticks_since_mark` | d |
| `SYS_SYSTEM_INFO(LateTicks)` → one word of the late-tick record of the CPU the call runs on, read through the calling thread's cursor on that CPU: `LATE_TICKS_NEXT` the deadline of the next record, in µs on the `ElapsedUs` clock (0 when none follows); `LATE_TICKS_SPAN` that record's lateness and the host's part of it, in µs, each saturating at `i32::MAX`; `LATE_TICKS_LOST` a count of the records the ring of 32 overwrote before the cursor reached them. A record is a tick of that CPU's timer that entered 1 ms or more past its deadline, or whose place a dispatch on an idle CPU took that late, and holds those three values alone: no address, kernel or user, no object, capability, badge or identifier, and no random value; the PC the tick interrupted and the PC this CPU's last return to user mode resumed at are compared in the tick and reach the record only as which of three ways the host part was taken (all of the lateness, none, or the part after the idle loop halted) ([scheduler.md](scheduler.md) § Late Ticks). The caller's one argument, the word, is matched by value and indexes nothing; the slot comes from the kernel's own cursor masked to the ring. The first call of a thread on a CPU, and a call after its cursor was set on another CPU, return `InvalidState` and only set the cursor at that CPU's next record, so no record reaches back before the thread's first call there and no history since boot is readable; it answers for no other CPU, but a thread pinned to any online CPU learns, over the stretch after its first call there: (1) that a tick of that CPU came 1 ms or more late, when, and by how many µs, including ticks that fell while other threads held the CPU or it idled, which its own clock cannot see; (2) the host's share of that lateness, the host's scheduling of the vCPU or, on bare metal, firmware time, which is the platform's and no boundary's asset; (3) the guest's share, all the lateness the kernel cannot prove was the host's: that kernel work on that CPU kept interrupts masked for 1 ms or more and for how long, a span the kernel's masked-span discipline excludes and whose length can depend on the size of work another process asked for, never on its content or on who asked, or a hold by the host, which the word does not tell from it (a hold that ended in kernel mode outside the idle halt or at the PC the CPU last resumed at, the part of one before the idle loop halted, or one that a dispatch on an idle CPU recorded in the tick's place); (4) for a tick the host held while another process ran, one bit about that process: whether it was in user mode having retired an instruction since its last return to user mode, or not, sampled at moments the host chooses and the caller does not, so a sparse, unaimed sample of another process's user or kernel mode, coarser than the co-resident microarchitectural channels the system accepts until cross-domain isolation (#1086) and beside `FairTicks`, which already tells at every tick whether a fair or a strict-priority thread held the CPU; (5) when the CPU went idle inside a late tick's window, to the µs, where `IdleHalts` tells only that it went idle; (6) for a late tick of an idle CPU whose tick is stopped, the time its timer was armed for ([scheduler.md](scheduler.md) § The Stopped Tick): the earliest sleep deadline of the threads that sleep on that CPU, other processes' included, to the tick, the next check of a level-triggered interrupt line, the time the kernel log's reader stalls, or none of these but the longest idle interval. The value names neither its source nor a thread, but a sleep deadline is a whole number of ticks on the `ElapsedUs` clock and the others in general are not, so a reader can mostly tell a sleep deadline from the rest. Readable by any process with no capability. Its values have `ElapsedUs`'s resolution and time events of other threads on the CPU, so it is a timing source: the timer gating of cross-domain isolation (#1086) must gate or coarsen this kind together with `ElapsedUs` | `sysinfo::sys_system_info`, `sched::late_tick::query` | d |
| `SYS_SYSTEM_INFO(EndpointRetypeBytes)` → the bytes one Endpoint retype debits: the wrapper, the endpoint state, and two bits of slot hints for each CPU of the boot, so a function of the CPU count `CpuCount` already answers; a count that names no kernel address, readable by any process with no capability | `sysinfo::sys_system_info`, `ipc::endpoint::retype_bytes` | d |
| `SYS_SYSTEM_INFO(SchedStages)` → in a kernel built with the `sched-stages` feature alone, a word of the `schedule()` stage breakdown: a stage's cycles summed over the context switches the collecting CPU made since the last reset, every process's switches included, or the count of those switches; or the reset, which zeroes them and makes the calling CPU the collecting one. Cycle sums and counts that name no address or kernel value, readable by any process with no capability; a timing aid of a measurement build, which no other build answers ([scheduler.md](scheduler.md#stage-breakdown) § Stage Breakdown) | `sysinfo::sys_system_info`, `sched::stages::query` | d |
| `SYS_SYSTEM_INFO(CpuStop)` → 0 once the named CPU has stopped or is online again, or an error that says whether it is stopped or another stop or start is under way; a result that names no address, in a debug kernel alone, to a holder of a `SchedControl` capability over every settable level | `sysinfo::sys_system_info`, `cpu_stop::stop`, `cpu_stop::restart` | d |
| `SYS_SYSTEM_INFO(WokeAtUs)` → the value, in µs on the `ElapsedUs` clock, at which that clock went on after the last system sleep, 0 when the machine has not slept since boot; the same for every caller, readable with no capability. It holds no address, object, identifier or random value, and the length of the sleep is not in it. A process that ran across the wake can work out the same from the wall time and `ElapsedUs`, read on both sides of it; one started since learns from it that the machine slept and when | `sysinfo::sys_system_info`, `timer::woke_at_us` | d |
| `SYS_ASPACE_HARVEST` → a bitmap of the user pages of a range whose leaf has its accessed bit set, and their count, to a holder of `AsRights::MAP`; one bit per page, no address, frame, or other page-table field | `mem::sys_aspace_harvest`, `AddressSpace::read_accessed` | d |
| `SYS_MEMORY_ZERO` → 0 once the call has zeroed the whole range of the caller's Memory region, or an error from an entry that zeroed nothing; a result that names no address, to a holder of Map and Write on the region, which the call writes only with zeros and only at or above its retype cursor | `mem::sys_memory_zero` | d |
| `SYS_MEMORY_WRITE` → 0 once the call has written the whole range of the caller's Memory region, or an error from an entry that wrote nothing, as at a source page that faulted or is not normal memory; a result that names no address, to a holder of Map and Write on the region, which the call writes only with bytes of pages its own address space maps readable and only at or above its retype cursor | `mem::sys_memory_write` | d |
| `SYS_MEMORY_COPY` → 0 once the call has copied the whole range into the caller's destination Memory region, or an error from an entry that copied nothing; a result that names no address, to a holder of Map and Write on the destination and Map on the source. Per page, the call reads a subset of what a read-only mapping of the source capability shows at that instant: the pages at or above the source's retype cursor, none once a revoke or a split takes them from the capability, and none at or above the top of RAM; it writes only at or above the destination's retype cursor, as a writable mapping could | `mem::sys_memory_copy` | d |
| `SYS_THREAD_READ_REGS` → bytes of one image of the target thread, its user `TrapFrame` and then its extended-state save area (the XSAVE standard-format area on x86-64, the F and V registers and their CSRs on riscv64), which thread creation sets to the initial state (constants: zeros, and on x86-64 the x87 control word and `MXCSR`) and only the thread's own switch-outs write, read from a stopped or blocked thread, and with the read the image's size and the state the thread was held in (stopped, fault-blocked, or blocked in a syscall); `SYS_THREAD_WRITE_REGS` → status only. The read is for a holder of `OBSERVE` on the thread; the held state is a fact of the thread's own scheduling, no address or kernel value | `thread::sys_thread_read_regs`, `thread::sys_thread_write_regs`, `sched::thread_slot::image_window`, `TrapFrame::sanitize_for_user_resume` | b/d |
| `SYS_THREAD_READ_MEM` → bytes of the target thread's address space, read only through a 4 KiB user leaf of normal memory below `user_va_top`, so only memory a user mapping exposes (no kernel-half address, page table, or device register), to a holder of `CONTROL` on the thread; no kernel value enters the copy, and the count returned is the caller's `len`. `SYS_THREAD_WRITE_MEM` returns 0 | `thread::sys_thread_read_mem`, `AddressSpace::copy_user_bytes` | d |
| `SYS_THREAD_LIST_PAGES` → runs of the target thread's address space's present 4 KiB user pages (on riscv64, NAPOT members as single pages) below `user_va_top`, each as its first address, page count, and the read, write and execute bits its leaf grants, with `PAGE_RUN_NO_COPY` for device memory or a frame at or above the top of RAM, and a resume address, to a holder of `CONTROL` on the thread; no frame address or other page-table field. A holder of `CONTROL` can already probe each page with `SYS_THREAD_READ_MEM` | `thread::sys_thread_list_pages`, `AddressSpace::list_pages`, `address_space::page_run_prot` | d |
| `SYS_GETRANDOM` → random bytes into a user buffer + byte count | `entropy::sys_getrandom` | d |
| `SYS_THREAD_GET_FAULT_HANDLER` → whether a fault class of a thread the caller holds `CONTROL` on is bound (`0` or `1`), and the bound badge (a derivation badge of a cap a binder held, or of one derived from it); no endpoint, capability, or kernel address | `thread::sys_thread_get_fault_handler` | c/d |
| `SYS_ENDPOINT_BADGE` → the badge of an Endpoint cap the caller holds, to a caller that holds `RECEIVE` on the same endpoint (a derivation badge the endpoint's server or a minter it trusts chose); no capability or kernel address | `cap::sys_endpoint_badge` | c |
| `SYS_ENDPOINT_IDENTIFY` → whether a cap the caller holds names the endpoint of a cap it holds with `IDENTIFY` (`0` or `1`), a cap of another type answering as one on another endpoint does; no badge, rights word, capability, or kernel address | `cap::sys_endpoint_identify` | d |
| `SYS_SBI_CALL` → a status (`SBI_CALL_DONE` or `SBI_CALL_FIRMWARE_ERROR`) and the firmware's `sbiret.value` on success or `sbiret.error` on a firmware error (RISC-V; args caller-supplied) | `sbi::sys_sbi_call` | d |
| `SYS_SYSTEM_SLEEP` → 0 or an error; to a holder of the authority the error says whether the platform can sleep, whether a bound line is on another CPU, whether any line's binding owes an acknowledgement or a CPU did not stop (one bit for the system, no line, holder or CPU named), and whether another caller's sleep is under way; on x86-64, to a holder of an `IoPort` capability with `Use` or an `Mmio` capability with `Map` and `Write` that does not cover the sleep control register, whether the platform can sleep; to any other caller only that its operand or capability was refused | `sleep::sys_system_sleep` | c |
| Memory split and merge, create, and derive handlers → opaque cap handles | `mem::sys_memory_split`, `mem::sys_memory_merge`, `create::sys_cap_create`, `cap::sys_cap_create_thread`, `cap::sys_cap_derive` | c |
| IPC `Message` label / badge / data[] / cap_slots[] | `ipc::message::Message`, `ipc::{read_ipc_buf, write_ipc_buf, read_data_words, deliver_data_words, write_cap_results}` | b/c |
| Fault message `kind` / `d1` / `d2` / `ip` (user VA or hardware code) + label / badge, and, on a forwarded fault, data word 4 (the forwarding handler's reason word) | `ipc::fault::FaultInfo`, `ipc::fault::deliver_once`, `redirect_user_page_fault`, `redirect_user_exception`, `fault_info_for`, `syscall::deliver_copy_fault` | b/d |
| Upcall message (`FAULT_KIND_UPCALL`) → the poster's cookie, the delivery point, and the thread's user instruction pointer, to the receiver of the thread's upcall binding; no kernel address, and nothing identifying the poster | `ipc::upcall::deliver`, `ipc::fault::FaultInfo` | b/d |
| `SYS_CAP_INFO(CAP_INFO_PMU_COUNTERS)` → the calling CPU's user counter count, counter width and supported-event mask; `SYS_PMU_CONFIGURE` → read handles (counter indices or CSR offsets); facts of the CPU model and the kernel's fixed layout, which name no address or secret, to the holder of a `PmuControl` cap with `Configure` | `cap::sys_cap_info`, `syscall::pmu`, `perfmon::{info, configure}` | d |
| `SYS_KERNEL_LOG_READ` → kernel log records: sequence numbers, times, levels and the text of the address-free (R) and userspace-fault (U) lines, to the holder of a `KernelLog` cap with `Read` | `klog::ring::Ring::copy_out`, `syscall::klog::sys_kernel_log_read` | b/d |
| Exit / death reason encoding + death entry `(reason, correlator)` | `syscall::encode_exit_code`, `EXIT_*` constants, `sched::post_one_death_event` | c/d |
| Thread ID (random CSPRNG correlator for every thread but init, whose ID is the fixed value 1; no `tid → TCB` table; never returned as data) | `sched::alloc_thread_id` | c/d |
| `CSpaceId` (registry index, returned to userspace only as the text of kernel log records); capability badges (caller-chosen) | `cap::alloc_cspace_id`, `cap::slot::CapabilitySlot::badge` | c |
| Boot-time `InitInfo` handover — kernel writes a read-only struct into init's mapped region | `init_protocol::InitInfo`, `init_protocol::CapDescriptor` | b/c/d/e |
| x86-64 descriptor-table registers read at CPL 3 (`SGDT`, `SIDT`, `SLDT`, `SMSW`, `STR`): `#GP` where `CR4.UMIP` is set; the IDTR and GDTR bases on a CPU without UMIP | `cpu::enable_smep_smap`, `idt::IDT`, `gdt::GDT`, `gdt::AP_GDT_PTR` | d / **a** without UMIP |

Notes on the non-obvious entries:

- **IPC `cap_slots[]`** carry cap *handles* (CSpace-local index + per-slot
  generation), never pointers: the sender's own full handles inbound
  (copied from its IPC buffer's cap block by `ipc::read_cap_handles`,
  generation-validated by `ipc::prevalidate_transfer_slots` before any
  move), and freshly
  re-derived destination handles outbound. Both directions expose only
  values the owning process already holds or is being granted; see
  [syscalls.md](syscalls.md) § Capability Handles.
- **IPC `data[]` and `cap_slots[]` past the counts.** A message is built and read in place in a
  TCB's `ipc_msg`, and no path zeroes it, so its arrays keep words of earlier messages past
  `data_count` and `cap_count`. `Message` keeps the counts and arrays private, and its
  accessors (`Message::data`, `Message::caps`), the only view of them, return exactly the
  counted words, so no copy (`Message::copy_from`) or delivery reaches a word past them. A
  receive that binds no sender after skipping a dead one empties the receiver's message. A
  receive reads its message only when an event delivered one
  ([ipc-internals.md](ipc-internals.md) § Wait Results).
- **Fault messages** carry, for `FAULT_KIND_VM`, the user faulting address in `d1`
  (`CR2` on x86-64, `stval` on RISC-V), access flags in `d2`, and the user instruction
  pointer from the `TrapFrame` in `ip`; for `FAULT_KIND_EXCEPTION`, a normalized
  exception code in `d1` and an architecture code (x86-64 error code, RISC-V `stval`)
  in `d2`; for `FAULT_KIND_UPCALL`, the cookie its poster chose in `d1` and the delivery
  point in `d2`, a user word and a constant
  ([docs/fault-handling.md](../../../docs/fault-handling.md) § Fault Message).
  On x86-64, `FAULT_ACCESS_PRESENT` in `d2` copies the hardware `#PF` P bit only when
  `CR2` is a user-half address (`page_fault_handler`): the kernel half is mapped
  supervisor-only in every user address space, so for a kernel-half `CR2` the bit would
  let a process bound as its own fault handler probe whether a kernel VA is mapped, and
  it is reported clear there. RISC-V never sets the bit. The fault of a restartable
  syscall's user copy (`syscall::deliver_copy_fault`) carries the same words: the user
  faulting address, the access of the copy, the bit from a walk of the caller's own
  tables (`copy_fault_present`, x86-64 only), and the syscall instruction as `ip`. A
  fault a virtual-memory handler forwarded (`FAULT_REPLY_FORWARD`) carries the same words
  and, as data word 4, the word that handler's reply sent, a user value the kernel copies
  uninterpreted; a fault redirected (`FAULT_REPLY_REDIRECT`) carries the redirector's word the
  same way. No other word carries a kernel VA or a value derived from one. The
  forwarded/readable `TrapFrame` holds only user-mode register state (no kernel stack pointer,
  kernel return address, or `CR3`/`satp`); the write path re-validates through
  `sanitize_for_user_resume`. `sys_thread_read_regs` pins the Thread it resolves through
  `lookup_cap` for the call, so a sibling's concurrent delete or revoke of the last Thread
  capability cannot free the thread slab while `sched::with_held_frame` snapshots its trap frame:
  the snapshot `copy_to_user_restartable` returns is the target's user register state.
- **Descriptor-table registers** are a hardware output, not a value the kernel emits:
  with `CR4.UMIP` clear, `SIDT` and `SGDT` execute at CPL 3 and return the IDTR and GDTR.
  The IDT and the BSP's GDT are statics in the kernel image, so on any CPU `SIDT`, and
  `SGDT` on the BSP, recover the KASLR image slide; an AP's GDT is a slot of the per-AP slab
  `gdt::init_ap_storage` allocates, a direct-map address, so `SGDT` on an AP recovers the
  randomized direct-map base. One unprivileged instruction reveals either. The kernel sets
  `CR4.UMIP` on every CPU whose CPUID reports it (`cpu::enable_smep_smap`, BSP and APs,
  before the first ring-3 entry), and the five reads then raise `#GP`, delivered or killed
  on as any user exception. UMIP is opportunistic
  ([docs/platform-requirements.md](../../../docs/platform-requirements.md) § x86-64
  Classification), so on a CPU without it the disclosure remains (class **a**): an accepted
  residual of the platform floor, not a defect of the kernel's outputs. `SLDT` and `STR`
  return selectors and `SMSW` the low CR0 bits, none of them an address. RISC-V has no
  user-readable descriptor-table register.
- **Thread IDs** are random per `sched::alloc_thread_id`, except init's, which is the
  fixed value 1 (class **d**) (issue #248;
  [scheduling-internals.md](scheduling-internals.md) § Cross-CPU TCB Ownership) — a
  monotonic id would leak thread creation counts/rates wherever logged. They are diagnostic
  correlators only, and cross the boundary as data only as the text of kernel log records
  (§ Kernel console diagnostics), never as a syscall's value.
- **`SYS_SBI_CALL`** forwards caller-supplied arguments to M-mode firmware and
  returns the firmware result; neither the arguments the kernel forwards nor the
  value it returns is kernel-derived.
- **`InitInfo` handover** is the boot-time kernel→init struct written into a
  read-only region the kernel maps at a per-boot user VA (`InitLayout::init_info_va`,
  drawn by `mm::address_space::choose_init_layout` from `INIT_INFO_WINDOW`, with
  `DEFAULT_INIT_INFO_VA` as the unseeded fallback) and passes to init in its first
  argument register (class **b**, a userspace address; see
  [docs/userspace-memory-model.md](../../../docs/userspace-memory-model.md) § Bootstrap
  Cross-Boundary VAs). Its `*_cap` / `*_base`
  fields are CSpace slot indices (**c**); versions, counts, and byte-size
  accounting facts including `kernel_reserved_bytes` are quantities, not
  addresses (**d**); the only addresses it carries are physical — each
  `CapDescriptor::aux0` for a Memory/Mmio cap and `InitFramebufferInfo::physical_base`
  (**e**, see "Physical-address surfaces"). `InitInfo.boot_device` (the boot ESP's partition
  number, block extent and GUID, and its controller's PCI location) is firmware-reported
  identification of the boot disk, copied from `BootInfo`: quantities and identifiers (**d**), no
  address. No field is a kernel VA.
- **`CAP_INFO_MEMORY_MAPPINGS`** returns a count (**d**). It is the number of user page-table
  leaves, in any address space, that name a frame of the queried window of a Memory region. It
  carries no address, and the kernel answers only through a Memory capability the caller holds, for
  a window of at most 512 pages inside its region. What it discloses beyond the caller's own
  mappings is how many leaves other holders of the same frames map, a coarse activity signal about
  those holders. A server that hands pages out needs exactly that signal: it reuses a page only once
  a client's mapping of it is gone.
- **`CAP_INFO_SOLE_REFERENCE`** returns one bit (**d**): whether any reference to the queried
  object exists besides the caller's slot. It carries no address and no count, needs no right
  beyond holding the slot, and answers only for an object the caller already holds. What it
  discloses is whether some other holder, or a kernel-internal owner, still references that
  object: for a Memory cap, whether another process can still reach the frames; for an endpoint
  or notification, whether any other party still holds it. memmgr needs exactly that answer
  before it reuses a frame. It reveals neither which process holds the other reference nor how
  many there are.
- **`CAP_INFO_ASPACE_END`** returns an exit-reason value fixed by ABI contract (**d**): `0`, or
  `ASPACE_ENDED` ORed with the reason of the first terminal end of the queried address space, the
  architectural fault vector or cause (`EXIT_FAULT_BASE` plus it) of a thread's terminal fault,
  `EXIT_RUN_LIMIT` for a run-limit fault, or the code of a thread's `SYS_ASPACE_EXIT`. It carries no
  address, and it is the value a `SYS_CAP_BIND_DEATH` observer of that space already
  receives, so it discloses nothing a holder of the address-space capability could not learn by
  binding one.
- **`CAP_INFO_THREAD_PLACEMENT`** returns a CPU index or a count (**d**). It carries no address, and
  the kernel answers only through a Thread capability the caller holds, the one through which it
  already reads the thread's state (`CAP_INFO_THREAD_STATE`). What it discloses beyond that is how
  often the thread was woken from another CPU and moved between CPUs, a coarse signal of its traffic
  with other threads. ktest's round-trip benchmarks need exactly that signal, to tell whether their
  two threads shared a CPU. The two counts of the synchronous wake rule add how often the thread
  was woken by a synchronous call, a fault delivery, or the reply of a `SYS_IPC_REPLY_RECV` to a
  `SYS_IPC_CALL` caller or a fault-blocked thread when its receive parked, and how often it then
  ran on the waker's CPU: a rate of the thread's own synchronous
  traffic, with no waker's identity and no address. ktest's `sync_ipc_placement` and
  `reply_recv_placement` read them to judge each wake the rule decided.

- **`CAP_INFO_MEMORY_NODE`** returns a node number or `MEMORY_NODE_NONE` (**d**). It carries no
  address, and the kernel answers only through a Memory capability the caller holds, from the
  region's physical span. What it discloses is a few bits of placement: which NUMA node the region
  lies in, or that no one node holds it. Placement-aware code needs exactly that to keep a
  consumer's memory near its CPU, and the node count and each CPU's node are the same for every
  caller (`SYS_SYSTEM_INFO`'s `NodeCount`, `CpuNode` and `NodeDistance`).

## Physical-address surfaces

Two kernel surfaces emit real addresses. Both are **physical**, not kernel virtual, and
the one a process can reach answers only a holder of the Memory `Phys` right
(`MemRights::PHYS`; [docs/capability-model.md](../../../docs/capability-model.md#memory)
§ Memory):

- `CAP_INFO_MEMORY_PHYS_BASE` (`cap::sys_cap_info`) returns `MemoryObject::base`, the
  physical base of a Memory object the caller holds a capability to, when that capability
  carries `Phys` or the caller presents, in argument 2, a Memory capability of its own that
  does ([syscalls.md](syscalls.md) § `SYS_CAP_INFO` (36)); any other caller gets
  `InsufficientRights`. A process that holds any `Phys` cap can therefore read the
  physical base of every Memory cap it holds, those other processes send it included.
- The `InitInfo` handover publishes physical bases for the resources it hands init:
  `CapDescriptor::aux0` (Memory / Mmio physical base) and
  `InitFramebufferInfo::physical_base`. Each describes a resource init receives a
  capability to, and init alone reads the handover.

No kernel console line that reaches the framebuffer or the kernel log carries a physical
address: the lines that print one are serial-only (§ Kernel console diagnostics).

Who holds `Phys`, and why:

- **The kernel's boot caps, init, and memmgr.** The kernel mints `Phys` on every boot RAM
  cap (usable RAM, boot modules, init's segments, `InitInfo` pages and stack, reclaimed
  boot scratch; `MemRights::BOOT_RAM`), so init reads its arena's base and memmgr, which
  receives those caps, tracks its runs' contiguity. Firmware-table caps (ACPI, RSDP, DTB)
  carry no `Phys`; their bases are already in `InitInfo`. init hands no other process a
  `Phys` cap: the boot-module copies it gives procmgr, devmgr, and vfsd drop the right.
- **devmgr and the IOMMU drivers.** memmgr strips `Phys` from every grant except to a
  process registered phys-class, and procmgr registers a child phys-class only when an
  un-badged or phys-class creator asks for it (`CREATE_PHYS_ACCESS`,
  [services/procmgr/docs/ipc-interface.md](../../../services/procmgr/docs/ipc-interface.md)
  § Label 1): init does so for devmgr, and devmgr for the IOMMU driver. devmgr reads the
  base of a driver's frames to map them for an unconfined device, whose device address is
  the physical address by necessity, and for a confined one to record the base with the
  mapping, which a restarted IOMMU driver installs again from it (`iommu_labels::MAP_HELD`)
  although the driver may have revoked the cap since; devmgr puts it in no log line and in no
  reply. The IOMMU driver reads the bases of its own table
  pages and of every frame it maps for a device, since the units are programmed with
  physical addresses.
  Each presents a `Phys` page of its own as the credential for a driver's cap, which
  lacks the right
  ([docs/device-management.md](../../../docs/device-management.md#physical-addresses)
  § Physical Addresses).
- **procmgr, transiently.** procmgr allocates a child's memory against the child's memmgr
  account, so while it builds devmgr or an IOMMU driver it holds those children's `Phys`
  grants, and at init's reap it holds init's reclaimable boot caps until it donates them
  to memmgr. procmgr's own grants lack `Phys`: init mints procmgr's memmgr badge with
  `PROCESS_AUTHORITY` as its one right, and memmgr refuses a bootstrap whose procmgr badge
  carries any other.

Every other process, every device driver included, holds no `Phys` cap: its grants lack
the right, and memmgr's grant reply names its runs by opaque region ids
([services/memmgr/docs/ipc-interface.md](../../../services/memmgr/docs/ipc-interface.md)
§ Label 1). The one address of its own memory such a process is told is the device
address devmgr's `DMA_MAP` returns for an unconfined device
([docs/device-management.md](../../../docs/device-management.md#dma-authorisation)
§ DMA Authorisation), which is the frames' physical address because no IOMMU stands
between the device and memory. A compromised driver therefore cannot learn the physical
layout of its memory to aim a device at, except for the frames it lends an unconfined
device, which that device reaches anyway.

A physical address does not reveal the kernel's randomized virtual base, and each is
gated behind a capability the caller already holds, so none defeats KASLR. They
are fixed-by-contract disclosures, not leaks.

**Resolved for the KASLR work ([#252](https://github.com/kottlerg/seraph/issues/252)):**
KASLR draws the direct-map base from the boot-entropy source at 1 GiB granularity
(≈17–26 bits on x86-64 / Sv48 / Sv57, ≈8 bits on a near-full Sv39 half; see
[docs/memory-model.md](../../../docs/memory-model.md) § Virtual Address Space Layout),
independently of any physical address. A leaked physical address therefore does **not**
reveal the phys→virt offset — recovering the direct-map base from a physical address
would require also knowing that page's virtual address, which these surfaces do not
disclose. So `CAP_INFO_MEMORY_PHYS_BASE` remains a fixed-by-contract
disclosure, not a KASLR leak. (`kernel_physical_base` is likewise a physical value and
unaffected; the kernel scrubs the *virtual* KASLR bases — `kernel_virtual_base`,
`direct_map_base` — from the donated `BootInfo` page after consuming them; see
[initialization.md](initialization.md) § Phase 5.)

## Kernel state in donated memory

The surfaces above are values the kernel emits. A distinct surface is kernel
state the kernel keeps in memory retyped from a user-held Memory capability:
every object the retype dispatch carves there — wrapper pages, capability slot
pages (each slot holds an object pointer) and the directory pages that index
them (each a page of leaf or directory-page pointers), page tables, page-pool record pages (each
record holds a raw `KernelObjectHeader` pointer to its donation's ancestor;
see [capability-internals.md](capability-internals.md) § Page Pools), thread
slabs (the kernel stack with its saved kernel pointers and return addresses,
the TCB, the extended-state save area, and with shadow stacks on a shadow-stack page), and the
sub-page bodies of endpoints, notifications, wait sets, and event queues (which hold TCB and
source-object pointers) — plus the retype allocator's free-list links (offsets
into the region, not addresses). The donating capability cannot map what it
has retyped away while the object lives (after its death, see the clear at the end of this
section): `SYS_MEM_MAP` refuses a range below its retype bump cursor
([docs/capability-model.md § Typed Memory](../../../docs/capability-model.md#typed-memory)).
Nor can a retype carve a page any address space maps: the kernel counts the
user mappings of every frame of RAM and refuses a retype over a mapped page
([memory-internals.md](memory-internals.md) § Frame Map Table), so no kernel
object state in donated memory sits behind a live user mapping, whichever order
the map and the retype came in. A `CSpace`'s pool pages also hold its body
arena ([capability-internals.md](capability-internals.md) § Body Arena): the
bodies of memory-split tails and derived range capabilities (Memory, Mmio, Interrupt,
IoPort and SchedControl objects, with lineage and ancestor pointers, and an Mmio
object's address-space and an IoPort object's thread pointers), the arena page headers
(their owner and list pointers, and the Memory object of a kept page), the
free-chunk links (kernel virtual addresses), and x86-64 port-binding tables
(object addresses and bitmap-part pointers). They are pool pages retyped from the donating
capability like the slot pages, so the same two rules keep them from every user
mapping.

Memory the bootloader used is a related surface, whether it is donated
through `reclaim_ranges` or returned by the memory map as usable and drained
at Phase 7. The kernel zeroes both before init runs, so neither bootloader
scratch nor firmware leftovers reach userspace with their contents intact
(boot modules, firmware tables, and init's image reach it by design). Phase 7 zeroes every drained
extent it mints to userspace (`cap::drain_and_install_seed`). That covers the UEFI
stack the bootloader ran on, `EfiBootServicesData` holding the slid kernel image
addresses and the KASLR locals at handoff. Phase 9 zeroes every `reclaim_ranges`
entry right before init is enqueued (`cap::scrub_reclaim_ranges`). That covers the
transient page-table frames, whose populated entry indices encode the slid kernel
VA; the `BootInfo` page, the descriptor arrays, the CPU-id pages, and the NUMA pages; and the
bundle's non-module pages ([initialization.md](initialization.md) § Phase 7 and § Phase 9). The AP
trampoline page, whose parameter block carries the AP entry point and idle-stack VAs, stays the
kernel's for the whole run, and no capability covers it ([cpu-stop.md](cpu-stop.md) § The restart).
Two earlier scrubs remain as defence in depth: Phase 5 clears the seed and the
two KASLR bases from the `BootInfo` page once consumed, and the bootloader
clears its own copies of the entropy words. Init's segment allocations are
zeroed whole by the bootloader before the image is copied in
([core/boot/docs/elf-loading.md](../../boot/docs/elf-loading.md) § Init ELF
Loading).

The persistent-store region is the one range no scrub covers, by design: it exists to carry
bytes from one boot to the next. Across a warm reset that keeps RAM, the bootloader asks for
the same pages and Phase 7 keeps their contents (`mm::pstore::init_header`), so the holder
of `InitInfo.pstore_memory_cap`, init and whoever it passes the capability to, reads what the
previous boot's holder wrote there. The kernel writes only the region's header (magic,
version, boot count), and zeroes the whole region when the bootloader flags it fresh or the
header is not this kernel's. No kernel address or kernel state reaches the region
([boot-flow.md](../../boot/docs/boot-flow.md) § Persistent store).

In a normally-composed boot that holder is logd, which svcmgr hands a copy of the capability
([services/logd/docs/sinks.md](../../../services/logd/docs/sinks.md) § Persistent store). logd keeps
there a ring of the records it retains, the kernel's records among them, and the next boot's logd
installs them in its history, so every holder of `logd.query` or `logd.follow` in that boot reads
the previous boot's lines as it reads its own, and a session's `logd.read` those its read scope
shows ([services/logd/docs/ipc-interface.md](../../../services/logd/docs/ipc-interface.md)
§ Session readers). The ring holds nothing a holder of those names could not read in the boot that
wrote it. After an orderly power-off or reset logd has cleared it; after
any other end the ring's lines stay in the region until the next boot's logd has read them and
opened the ring afresh, which zeroes it.

From Phase 3 to the Phase 7 drain, the buddy allocator also keeps kernel state in
free RAM: the first 16 bytes of every free block hold its free-list header, the
physical address of the next free block and the block's order
([memory-internals.md](memory-internals.md) § Buddy Allocator). No header reaches
a user-visible page. Only free blocks carry a header (a merge clears the header
of every buddy it absorbs), `BuddyAllocator::alloc` zeroes the header bytes of
every block it hands out, and the pre-drain blocks that reach userspace are zeroed
whole before they are mapped: init's `InitInfo` block at Phase 7, when it is
reserved and before the drain and the descriptors are written into it, and its
stack pages at Phase 9. The drain hands its extents out with their headers in place, and Phase 7
zeroes all of them, the seed reserve included, before minting any, as above, so
the Memory caps userspace retypes and maps start from zeroed RAM.

A dead kernel object's bytes go back to the Memory object it was retyped from, and the cursor can
then move below them: when the freed bytes sit at the top of the retyped span, the retype bump
cursor rolls back over them, and when the last retyped byte returns, the region resets to virgin.
Either way the bytes lie at or above the cursor, where `SYS_MEM_MAP` lets the holder of the Memory
capability map them. The kernel therefore zeroes every byte a free returns before it rejoins the
retype allocator: `cap::retype::retype_free` zeroes what it frees, and the callers of
`retype_free_runs` (every byte) and `retype_free_cleared` (every byte past the first page) zero it
before the call with `clear_freed`, at most 16 pages a step
([memory-internals.md](memory-internals.md) § Kernel Object Memory). So no dead object's state
reaches the holder: not a thread slab's kernel stack, with its saved kernel pointers and return
addresses, nor the pointers of another object this section lists. The only kernel-written bytes left
in free space are the retype allocator's free-list links above, offsets and page counts within the
region. Across processes, a frame reclaimed from a process can hold what the process wrote, and
memmgr zeroes every run before it hands the run to another process, as a grant or as a demand
fault's backing ([services/memmgr/docs/memory-pool.md](../../../services/memmgr/docs/memory-pool.md)
§ Frame contents), so it does not reach the next owner.

## Kernel console diagnostics

The kernel's print macros (`core/kernel/src/console.rs`) and the register-dump, watchdog, and
`KERNEL EXCEPTION` paths format values that can be kernel pointers or physical addresses (`{:p}`,
`{:#x}`). Two of the outputs these lines reach are userspace-readable: the framebuffer, which a
`kprintln!` or `kprintln_direct!` line written to the console mirrors to and whose memory userspace
can read back, and the kernel log, whose records a holder of a `KernelLog` capability reads as data
with `SYS_KERNEL_LOG_READ` ([kernel-log.md](kernel-log.md)). In a normally-composed boot that holder
is init-logd and then logd, which keeps each record in the kernel's slot of its history, so every
holder of `logd.query` or `logd.follow` reads the records as well, and a session's `logd.read` whose
read scope shows the system's origin ([services/logd/README.md](../../../services/logd/README.md)).
Only the serial-only class ([docs/console-model.md](../../../docs/console-model.md) § Ownership
across the boot lifecycle) is not userspace-readable. A line becomes a record only through
`kprintln!` and `kprintln_fault!` ([kernel-log.md](kernel-log.md) § Print classes); the serial-only
sinks never make one. The `USERSPACE FAULT` dumps (`kprintln_fault!`), which reach the kernel log's
reader while one is attached and otherwise the serial port only, print the faulting thread's *own*
user registers, not kernel addresses, and on x86-64 an error code whose present bit is cleared for a
page fault at or above the user half's top, as the fault message's is (§ Surface inventory, the
fault message); the raw error code of such a fault is on no line they print. The `fault unhandled`
line ahead of one prints only the thread id and the fault handler's own decline-reason word, or the
kernel's own cause. Every kernel VA outside the low-VA identity mappings (the boot-stack mapping
and, while an application processor starts, the AP trampoline page, whose VAs equal their physical
addresses) lies in one of the two regions KASLR randomizes (the image or the direct map; see
[docs/memory-model.md](../../../docs/memory-model.md) § Virtual Address Space Layout), so
kernel-pointer console output is governed by the serial-only rule below; it must not be routed to
any userspace-reachable IPC or log channel.

**KASLR values and physical addresses are serial-only.** The randomized kernel image base,
direct-map base, and slide, and any kernel virtual address derived from them (an image VA or a
direct-map VA), are secrets whose disclosure defeats KASLR. The framebuffer the console mirrors to
is written by the kernel directly (not as a driver client), but its *memory* is later handed to the
userspace framebuffer driver ([docs/console-model.md](../../../docs/console-model.md) § The
framebuffer driver as sole userspace framebuffer owner), which can read the pixels back, and a
`kprintln!` or `kprintln_fault!` line is a record the kernel log's reader receives — so a KASLR
value printed through either becomes userspace-recoverable. These values, and every physical address
a line carries, must be emitted **only** via the serial-only sinks (`kprintln_serial!` /
`console::print_serial`; on the panic, NMI and SBI SSE paths the lock-bypassing
`console::panic_write_fmt` and `kprintln_nmi!` / `console::nmi_write_fmt`), never `kprintln!`,
`kprintln_fault!` or `kprintln_direct!`, and never through any IPC channel or the kernel log. The
physical addresses the kernel prints (the Phase 2 memory map, the device-tree refusals, the MMIO
aperture refusals, the retype free-list corruption reports, the frame map's underflow report, the
I/O APIC report, the VM generation ID's address and the address in a machine-check bank) are printed
this way. The panic handler's backtrace and the x86-64 NMI backtrace print their kernel addresses
through those two sinks, and so does the panic handler's message line: a panic or assertion message
that formats a kernel pointer (the run-queue link and use-after-free checks print a TCB address, and
the reference-count checks an object address) reaches only `console::panic_write_fmt`, and each such
format carries the `clippy::pointer_format` expectation that
[docs/coding-standards.md](../../../docs/coding-standards.md) § Cross-Boundary Data Hygiene
requires. The Phase-1 KASLR report prints address-free status lines (one for the image, one
for the direct map) via `kprintln!` and the slide/bases only via `kprintln_serial!`; the Phase-9
init-thread report prints the thread id and priority on one `kprintln!` line and init's kernel stack
top (a direct-map VA) on a separate `kprintln_serial!` line; the watchdog dump's lock-wait line
prints the lock kind via `kprintln_direct!` and the lock word's address (an image VA for a static
lock, revealing the slide, or a direct-map VA for a slab-resident one) only via `kprintln_serial!`,
and the rest of the watchdog dump (the per-CPU snapshot, the sleep list, the registry walk and its
blocking-object decode) names threads by id and objects by kind, printing no pointer; the
bootloader's console (which also mirrors to the framebuffer) prints only the opaque `kaslr_flags`.
Paths that end in `fatal`, which halts only the faulting CPU (so on SMP the rest of the system,
userspace included, keeps running), print an address-free header via `kprintln_direct!` and every
value that can be a kernel VA via `kprintln_serial!`: the x86-64 `KERNEL EXCEPTION` dump (`rip`,
`cr2`, the register file, and, with `CR4.CET` set, the CET registers serial-only; the vector, error
code, `cs`, and `rflags` on the console), the machine-check banks printed before it for an `#MC`
(serial-only through `kprintln_nmi!`, since a machine check can interrupt the holder of the
console's lock), the riscv64 `kernel stack overflow` dump (`sepc`, `stval`, `sp`, and `floor`
serial-only; the CPU on the console), the riscv64 `KERNEL EXCEPTION` dump (`sepc`, `stval`, `satp`,
and the register file serial-only; `scause` and `sstatus` on the console), the riscv64
unknown-interrupt path (`sepc` serial-only), and the riscv64 `ecall return: sepc in the kernel
range` path (`sepc`, `ra`, `sp`, and `a7` serial-only).

## User-mode hardware controls

Some of what user code can execute and read is decided not by a syscall but by control registers
and MSRs/CSRs: a counter, a key register, an identifier the CPU returns, an instruction set that
reaches state the kernel does not switch. The boot CPU starts from the firmware's values and each
secondary CPU from its reset or firmware state, so a control the kernel leaves alone can grant user
code something the kernel never decided, and differ between CPUs of one machine. The kernel
therefore programs every control below on every CPU, the boot CPU and each secondary CPU at its
bring-up, and denies what it does not use. A control the CPU does not implement is skipped: the
write is gated on the feature's enumeration, or the field is read-only zero, or the bit clears to
the value it holds. `integration::user_mode_controls`
([core/ktest/README.md](../../ktest/README.md) Tier 2) checks every control a user-mode thread can
observe on every checked CPU.

| Control | Value the kernel programs | Where | Why |
|---|---|---|---|
| x86-64 `CR4.TSD` | clear | `cpu::enable_smep_smap` | Ring 3 reads the timestamp counter (`RDTSC`, `RDTSCP`), the userspace cycle counter ([docs/capability-model.md](../../../docs/capability-model.md) § Microarchitectural Isolation) |
| x86-64 `CR4.PCE` | clear at bring-up; set while a thread `SYS_PMU_BIND` granted runs on a CPU with a user configuration, clear for every other | `cpu::enable_smep_smap`, `perfmon` | `RDPMC` raises `#GP` for a thread without the grant and on a CPU with no configuration; a granted thread reads every counter `RDPMC` names (the fixed counters, the kernel's reserved counter and, on AMD, the Data Fabric and L3 counters, not only the configured ones), which count every process's work and the kernel's on that CPU, a channel the `PmuControl` holder opens ([perfmon.md](perfmon.md)) |
| x86-64 `CR4.UMIP` | set where CPUID reports it | `cpu::enable_smep_smap` | `SGDT`, `SIDT`, `SLDT`, `SMSW`, `STR` raise `#GP` (§ Surface inventory) |
| x86-64 `CR4.FSGSBASE` | clear | `cpu::enable_smep_smap` | Ring 3 changes its GS base only through a selector, so a user GS base is never a kernel-half address, which the paranoid entry relies on |
| x86-64 `CR4.VME`, `CR4.PVI` | clear | `cpu::enable_smep_smap` | No virtual interrupts: a ring-3 `CLI` or `STI` under `IOPL` 0 raises `#GP` |
| x86-64 `CR4.KL` | clear | `cpu::enable_smep_smap` | Key Locker instructions raise `#UD`; the kernel neither loads nor switches the wrapping key |
| x86-64 `CR4.PKE` | clear | `cpu::enable_smep_smap` | `RDPKRU`, `WRPKRU` raise `#UD` and bits \[62:59\] of a user leaf are ignored; `PKRU` is not in the XCR0 set the switch saves |
| x86-64 `CR4.PKS` | clear | `cpu::enable_smep_smap` | Supervisor keys are the kernel's to assign; the firmware's `IA32_PKRS` would govern the kernel's own key-0 pages |
| x86-64 `CR4.UINTR` | clear | `cpu::enable_smep_smap` | User-interrupt instructions raise `#UD`; their state is not switched |
| x86-64 `CR4.OSFXSR`, `OSXMMEXCPT`, `OSXSAVE`; `XCR0` | set; written whole with x87, SSE and AVX | `fpu::enable_xsave` | The v3 extended state, which the XSAVE switch saves and restores exactly |
| x86-64 `CR0.MP`, `CR0.NE` | set | `fpu::enable_xsave` | x87 errors arrive as `#MF` (`CR0.TS` is never set) |
| x86-64 `CR0.EM`, `CR0.AM` | clear | `fpu::enable_xsave` | x87 and SSE execute; `RFLAGS.AC` does not enable alignment checking at CPL 3 |
| x86-64 `EFER.LMSLE`, `EFER.UAIE` | clear | `syscall::init` | No 64-bit segment-limit checks and no ignored upper address bits on ring-3 accesses |
| x86-64 `IA32_TSC_AUX` | 0 where CPUID reports `RDTSCP` or `RDPID` | `cpu::set_user_msr_controls` | `RDTSCP` and `RDPID` return 0, the same on every CPU, and nothing the firmware stored |
| x86-64 CPUID faulting (`MSR_MISC_FEATURES_ENABLES` bits 0 and 1; AMD `HWCR.CpuidUserDis`) | off where the CPU has it | `cpu::set_user_msr_controls` | Ring 3 executes `CPUID` (Rust's runtime feature detection does); bit 1 also denies ring-3 `MONITOR`/`MWAIT` |
| x86-64 `IA32_U_CET` | 0 where CPUID reports CET | `cpu::set_user_msr_controls` | Ring 3 runs with no shadow stack and no indirect-branch tracking while `CR4.CET` is set for the kernel's own shadow stacks |
| x86-64 user `RFLAGS.IOPL` | 0: a new user frame starts with it clear and a written frame has it cleared; ring 3 cannot raise it | `TrapFrame`, `TrapFrame::sanitize_for_user_resume` | Port I/O only through the I/O bitmap an `IoPort` capability fills |
| x86-64 `CR3` linear-address masking (`LAM_U48`, `LAM_U57`) | clear: `CR3` is written whole, the root, the PCID and the no-flush bit | `paging::activate`, `paging::activate_tagged`, `context::switch_and_enter_user` | User pointers are not masked |
| riscv64 `scounteren` | written whole with `CY`; with the CPU's configured counters' bits added while a thread `SYS_PMU_BIND` granted runs on a CPU with a user configuration | `interrupts::set_user_counters`, `perfmon` | U-mode reads `cycle`; `time`, `instret` and every `hpmcounter` raise an illegal-instruction exception for a thread without the grant; a granted thread reads the configured counters, as for `CR4.PCE`; a hart offers counters only where its `sie.LCOFIE` probe shows Sscofpmf with the overflow interrupt delegated, since without its mode filter a user reader would count kernel execution |
| riscv64 `senvcfg` | written whole with 0, read back, and the boot halts where it did not take | `cpu::disable_unswitched_user_state` | No U-mode cache-block operation (`CBZE`, `CBCFE`, `CBIE`; `cbo.inval` would discard dirty data and expose what memory held below it), pointer masking (`PMM`), landing pads (`LPE`), shadow stack (`SSE`, which also keeps `ssp` from U-mode) or `FIOM` |
| riscv64 `sstateen0` | written whole with 0, read back, and the boot halts where it did not take | `cpu::disable_unswitched_user_state` | No U-mode state the switch does not save ([docs/platform-requirements.md](../../../docs/platform-requirements.md) § riscv64 Classification) |
| riscv64 user `sstatus` | `SPIE` alone on a first entry and on a written frame; otherwise the value the trap saved | `context::return_to_user`, `TrapFrame::sanitize_for_user_resume` | U-mode cannot choose `SPP`, `SUM`, `MXR`, `FS` or `VS` |

M-mode controls are the firmware's and S-mode cannot write them: `mcounteren` and `menvcfg`
bound what `scounteren` and `senvcfg` can grant, and `mseccfg.USEED` decides whether U-mode
reads the Zkr `seed` CSR, which the kernel does not grant and cannot deny.

## Maintaining this inventory

When a syscall, IPC field, fault message field, exit reason, or `cap_info` /
`system_info` selector is added or changed, classify its output here in the same
change, per the "Cross-Boundary Data Hygiene" rule in
[docs/coding-standards.md](../../../docs/coding-standards.md). When the kernel programs
a user-mode control, or a CPU feature the kernel admits adds one, list it in § User-mode
hardware controls in the same change. A kernel-minted
identifier observed across the boundary is drawn from the entropy root
(`entropy::next_u32` / `entropy::fill_bytes`); see [entropy.md](entropy.md).

---

## Summarized By

[core/kernel/README.md](../README.md), [Capability Subsystem Internals](capability-internals.md),
[Kernel Initialization Sequence](initialization.md), [Kernel Log](kernel-log.md),
[Return-Address Integrity](return-address-integrity.md),
[SMP Scheduling and Locking Invariants](scheduling-internals.md),
[core/ktest/README.md](../../ktest/README.md),
[Capability Model](../../../docs/capability-model.md),
[Console Model](../../../docs/console-model.md),
[Device Management](../../../docs/device-management.md),
[Platform Requirements](../../../docs/platform-requirements.md),
[Testing](../../../docs/testing.md), [Threat Model](../../../docs/threat-model.md)
