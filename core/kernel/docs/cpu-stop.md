# Stopping and Restarting a CPU

How the kernel stops an application processor and starts it again, and how the boot CPU goes through
a sleep of the machine. The sleep entry stops every application processor and starts each again
([docs/power-management.md](../../../docs/power-management.md) § What the kernel restores). The code
is `core/kernel/src/cpu_stop.rs` (the protocol),
`core/kernel/src/cpu_online.rs` (the set of CPUs that are online) and `core/kernel/src/ap_start.rs`
(the start, at boot and after a stop). `core/kernel/src/system_sleep.rs` is the sleep.

---

## Implementation Status

The stop and the restart are implemented. Their callers are the sleep entry (§ The Boot CPU's Wake)
and the test entry of a kernel built with debug assertions (§ The test entry). The sleep and the
boot CPU's wake are implemented on both architectures.

---

## The online set

The online set (`cpu_online`, one bit per CPU) holds the CPUs that run the kernel and answer an
interrupt. The boot CPU is in it from Phase 4. An application processor enters it at the end of its
start and leaves it at the end of its stop, by its own hand, so the set never names a CPU that
cannot answer. The boot CPU leaves it only around the entry to a sleep, when no other CPU is in it.
The kernel also counts the CPUs of the boot that are not in the set, so while none is stopped a
reader (`is_online`) loads the count alone: placement asks at every wake.

`CPU_COUNT` stays the count of the CPUs the boot started, stopped ones included: it bounds every
CPU index and sizes every per-CPU table. Code that waits for another CPU, or gives it work, asks
the online set, or, for the sweep, the stop request (§ The stop) that the CPU keeps while it is
stopped:

| Reader | What it does with a stopped CPU |
|---|---|
| A TLB shootdown | Takes it out of the request ([memory-internals.md](memory-internals.md) § SMP TLB Shootdown) |
| Every choice of a CPU for a thread (`takes_threads`) | Passes over it ([scheduler.md](scheduler.md) § Affinity) |
| The busy pull's choice of a CPU to take a thread from (`victim_load`) | Counts it as a CPU without load ([scheduler.md](scheduler.md) § Load Balancing) |
| The choice of a CPU for an interrupt (`irq::next_target_cpu`) | Passes over it |
| The all-idle softlockup sweep | Counts it as a CPU without work ([scheduling-internals.md](scheduling-internals.md) § Softlockup Watchdog) |

---

## The stop

One stop or start runs at a time. One word (`cpu_stop::WORD`) holds the phase and the CPU of the
operation under way, and is its lock: a second one is refused, not queued.

1. **Request.** The requester, on another CPU, sets the target's stop request, a bit of the target's
   `non_empty` word above every run queue's, under the target's run-queue lock, and wakes the target
   ([scheduler.md](scheduler.md) § Run Queue Structure). The request outranks every thread, so the
   running thread leaves the CPU at its next return to user mode, and every dispatch takes the idle
   thread, whatever is queued. The dispatch and the wake preemption need no test of their own for
   it.
2. **Commit.** The idle loop finds the request where it looks for work. There every thread's state
   is saved, no address space but the kernel's is loaded, and no lock is held. The CPU commits once
   the pass has done its idle duties ([scheduler.md](scheduler.md) § Idle Thread), unless it holds
   something only it does: an interrupt's signal it has still to finish
   ([wait-protocol.md](wait-protocol.md) § An Event in an Interrupt), or a watchdog dump it is to
   continue; or unless the kernel log's reader is owed a signal. Then it runs on, and tests again on
   a later pass.
3. **Quiet.** With interrupts disabled from here on, the CPU stops its timer, disarms its hardlockup
   detector, clears its heartbeat and its late-tick state, and leaves the idle-CPU set. A tick
   already accepted is not taken before the halt.
4. **Offline.** The CPU leaves the online set, then answers every shootdown request that names it
   with a flush of its whole TLB. A request published later does not wait for it. It then flushes
   its branch predictions, which the next start must not take
   ([transient-execution.md](transient-execution.md) § Branch target injection).
5. **Halt.** On x86-64 the CPU writes its caches back (`wbinvd`): the machine may sleep once every
   application processor has stopped, and the boot CPU's own write-back reaches no cache that is
   private to another CPU. On riscv64 the firmware that stops the hart sees to it. The CPU then
   reports that it left and halts: `hlt` with interrupts disabled on x86-64, SBI
   HSM `hart_stop` on riscv64. The requester waits for the report, and on riscv64 also until the
   firmware gives the hart as stopped, since it refuses to start one that is not.

From the moment it leaves the online set to its halt, the CPU touches only its idle stack, its
per-CPU storage, the shootdown requests and the kernel image, none of which is ever unmapped or
freed.

The requester waits with preemption disabled and interrupts enabled, so it answers shootdowns. It
waits at most `STOP_BUDGET_US` (10 s) for the commit, then withdraws the request, and the CPU runs
on; and as long again for the halt of a CPU that committed. The budget is that of a start
(`AP_ONLINE_BUDGET_US`): it covers a host that runs far more vCPUs than it has cores.

---

## The threads of a stopped CPU

Nothing is moved off a CPU that stops. The threads it queues, a hard-affinity thread among them, and
one linked there by a wake that chose the CPU before its stop, stay in its run queues until it
starts again; its first dispatch then takes the highest of them, as any dispatch does. A thread may
wait so whatever its level, an RT thread too. The wait is bounded by the time the CPU stays stopped,
and whoever stops a CPU bounds that: the kernel holds no timer for it. No placement gives a stopped
CPU a thread that may run elsewhere, but a wake of a thread pinned to it does.

The same holds for a thread that waits with a deadline (a sleep, or a timed wait of any kind). Its
deadline is on the sleep list of the CPU it parked on, whose ticks alone expire it
([thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § Timed-Wake Delay). While that CPU
is stopped the deadline passes unseen, whatever the thread's affinity, and the thread wakes at the
CPU's first ticks after its start. A wake by what it waits for reaches it meanwhile, as any wake
does.

An evacuation was rejected. A sleep stops every application processor, so it would pile every thread
on the boot CPU, lose where each ran, and be undone by the load balancer after the wake, to move
threads that run nowhere meanwhile.

---

## The restart

`cpu_stop::restart` ends the stop request, so that the CPU's first dispatch finds its threads, and
starts the CPU as the boot does ([initialization.md](initialization.md) § Phase 8): the same startup
page, the same start request (INIT and SIPI on x86-64, `hart_start` on riscv64), and the same entry,
`kernel_entry_ap`, which sets up every piece of the CPU's state from nothing. What differs:

- **The startup page.** The kernel keeps the page for the whole run, and no capability covers it. It
  is mapped at its physical address, writable and executable, only while a start runs, and unmapped
  once the CPU is online ([docs/memory-model.md](../../../docs/memory-model.md) § W^X Enforcement).
- **What an application processor does once.** A restart prints no line, takes no entropy self-test
  sample and records no core key: the CPU keeps its generator and its place in the topology.
- **State that names a thread.** The owner of the CPU's vector registers and, on x86-64, of its I/O
  permission bitmap is cleared, since the registers are lost; every thread's own state was saved
  when it left the CPU. A user configuration of the CPU's performance counters does not survive the
  stop ([perfmon.md](perfmon.md) § Per-CPU state).
- **Translations and instructions.** The CPU flushes its whole TLB, global entries included, after
  it enters the online set, and on riscv64 executes a `fence.i`, since it took no shootdown and no
  remote fence while it was stopped.
- **Interrupts.** The CPU then delivers each interrupt source it serves once (§ Interrupts).

---

## Interrupts

A stopped CPU keeps the interrupt sources that were routed to it: message targets, and a wired line
only when the boot CPU had no room for it, since every other line goes there
([docs/power-management.md](../../../docs/power-management.md) § An event that arrives before the
sleep). One that a device raises meanwhile is lost, or stays accepted at a controller that waits for
its acknowledgement, and the kernel cannot tell which. So a CPU that starts again signals the
receivers of every source it serves once, wired lines and message targets alike (`irq::redeliver`),
as a delivery of each would, before it enters its idle loop. A line is masked by it until its
receivers acknowledge. On x86-64 an I/O APIC entry whose delivery was accepted and never served
still waits for an EOI, which the CPU's own local APIC cannot give, since the start cleared the
vector from it; the CPU gives it at the I/O APIC, before it signals (`ioapic::release_lost`). A
receiver can therefore be signalled when its device raised nothing, which the interrupt contract
allows ([docs/device-management.md](../../../docs/device-management.md) § Interrupt Delivery).

A source that is routed while the CPU is stopped goes to another CPU.

---

## Failure

- **The CPU does not reach its idle loop in time.** The request is withdrawn, and the CPU runs on.
- **The firmware refuses the halt** (riscv64). The CPU enters the online set again, flushes its TLB,
  starts its timer and its detector, and runs on; the requester is told.
- **The CPU committed and does not halt.** Fatal, naming the CPU: it may have left the online set,
  so the kernel can neither count on it nor start it.
- **The CPU does not start again.** Fatal, as at boot. The threads in its run queues, and what waits
  for them, would wait for ever.

---

## The Boot CPU's Wake

The boot CPU is the last to stop and the first to start in a sleep. `SYS_SYSTEM_SLEEP`
([syscalls.md](syscalls.md) § `SYS_SYSTEM_SLEEP` (85)) sets the stop request of the boot CPU, from
whichever CPU its caller runs on, and the boot CPU makes the sleep from its idle loop, where an
application processor would commit its stop (`system_sleep::attempt`):

1. It stops each application processor (§ The stop). Each stop is an operation of its own, and
   between two of them a debug kernel's test entry (§ The test entry), called on a processor not yet
   stopped, can start one that is. The boot CPU therefore looks at the online set after the last
   stop, and gives the sleep up with `Interrupted` when a processor is in it. With none in it no
   thread is left that could start one. Then it stops its own timer and hardlockup detector.
2. It takes every interrupt that is pending, and silences itself again as step 1 did: a tick
   accepted before its timer stopped is taken here, and arms the timer again. It then checks that no
   bound line owes an acknowledgement, that no bound line is routed to another CPU, and that it has
   no interrupt's signal still to finish
   ([docs/power-management.md](../../../docs/power-management.md) § An event that arrives before the
   sleep). Interrupts stay disabled from the check to the entry.
3. It maps the startup page and writes its own start parameters to it, leaves the online set as in
   step 4 of a stop, keeps the value of the monotonic clock, and enters the sleep. The firmware is
   given the startup page as the place to resume at.

Whatever refuses, each step before it is undone and the caller gets the error. An application
processor that does not start again is fatal, as after any stop (§ Failure).

**The caller** stays runnable and yields until the sleep has ended, so a sleep holds no object of
the caller's process and the caller can be killed at any time. One sleep runs at a time. Its result
waits for its caller, and until the caller has read it, or its thread is freed, every other call is
refused with `InvalidState`. A caller that is kept from running therefore keeps every later sleep
out: one whose address space is held (`SYS_ASPACE_HOLD`), or one that has exited while a capability
keeps its Thread object. Either takes a capability over the caller, and costs a sleep and nothing
else.

**The wake** goes through the startup page to `kernel_entry_ap` on the boot CPU's idle stack, so
nothing of the boot CPU's registers or stack is saved. Three steps are the wake's alone:
`restore_first` continues the monotonic clock and brings the serial console up again,
`restore_interrupts` brings the interrupt controllers up and programs every routed line again,
masked, and `finish_wake` starts each application processor and gives the caller its result. The
boot CPU signals the receivers of its own lines and message targets before it starts the others
(§ Interrupts), each of which does the same for its own.

What the boot CPU sets for itself in its boot phases, and `kernel_entry_ap` sets at its wake, is the
same but for these:

| The boot CPU at boot | At its wake | Difference |
|---|---|---|
| Phases 1 and 5 fill the static GDT and TSS (`gdt::load_boot_segments`, `gdt::init`), with the interrupt stacks of the kernel image | `gdt::init_ap`, which for the boot CPU fills the same static GDT and TSS with the same interrupt stacks | x86-64 only. `invalidate_all_iopbs` takes the boot CPU's TSS to be the static one |
| The bits the kernel sets and clears in the `CR4` the firmware left | The startup page loads `CR4` with the paging bits alone, then the same bits are set | x86-64 only. At a wake the firmware's `CR4` is its own again, its paging depth included, so the page takes nothing from it |
| `verify_baseline` sets `CR0.WP` and checks the CPU's features; `enable_nx` sets `EFER.NXE` | The startup page sets both bits | x86-64 only. The features are the boot's |
| `select_mitigations`, then `apply_mitigations_this_cpu` | `apply_mitigations_this_cpu` | The selection is kept |
| The handoff stack, its floor and, with shadow stacks on, its shadow stack (`prepare_boot_cpu`) | The idle stack, its floor and its shadow stack (`prepare_ap`) | The boot CPU runs its idle thread at a sleep, so the stack's content is dead, as an application processor's is |
| `percpu::init_bsp` stores the TSS pointer | `percpu::init_ap` clears the owner of the vector registers | The registers are lost |
| `interrupts::init` and `init_bsp_local`: the CPU's trap entry, vector state, counter grants, machine checks and own interrupt controller; then the machine's I/O APICs or APLIC domains, their storage and their probe | `interrupts::init_ap` for the CPU's own state, `restore_interrupts` for the machine's | The storage and the probe's result are kept |
| `fpu::report_save_area` reads the vector register length (riscv64) or the save area's size (x86-64) | riscv64 checks the length against the boot's | The size is kept |
| `timer::init` finds the rate of the clock and starts it at 0 | `timer::init_ap`, after `restore_first` continued the clock | The rate is kept |
| Phase 5 checks the paging extensions, picks the idle wait, sizes the tag pool, seeds the entropy pool and samples its self-test; the topology records the core | Nothing | The results are kept (§ The restart) |

The trap vector or IDT, the memory types (x86-64), the user state enables (riscv64), the performance
counters, the system call entry (x86-64), the timer's arming, the hardlockup detector and the tagged
TLB are set by the same function in both.

---

## The test entry

`SYS_SYSTEM_INFO(CpuStop)` stops or starts one application processor
([syscalls.md](syscalls.md) § `SYS_SYSTEM_INFO` (43)). Only a kernel built with debug assertions
answers it, for a caller whose `SchedControl` capability covers every settable level, since the
threads a stopped CPU queues wait whatever their level. It is the only path that leaves one CPU
stopped while threads run on others. A start it makes while the boot CPU stops the others for a
sleep ends that sleep with `Interrupted` (§ The Boot CPU's Wake). ktest is its one user
(`core/ktest/src/integration/cpu_stop_restart.rs`).

---

## Summarized By

[core/kernel/README.md](../README.md), [Kernel Initialization Sequence](initialization.md), [Memory
Subsystem Internals](memory-internals.md), [Kernel Performance Counters](perfmon.md), [Scheduler
Internals](scheduler.md), [SMP Scheduling and Locking Invariants](scheduling-internals.md), [Syscall
Interface Specification](syscalls.md), [Transient Execution](transient-execution.md), [Wait
Protocol](wait-protocol.md), [Device Management](../../../docs/device-management.md), [Memory
Model](../../../docs/memory-model.md), [Power Management](../../../docs/power-management.md)
