# Stopping and Restarting a CPU

How the kernel stops an application processor and starts it again. The sleep entry needs both for
every application processor ([docs/power-management.md](../../../docs/power-management.md) § What
the kernel restores). The code is `core/kernel/src/cpu_stop.rs` (the protocol),
`core/kernel/src/cpu_online.rs` (the set of CPUs that are online) and `core/kernel/src/ap_start.rs`
(the start, at boot and after a stop).

---

## Implementation Status

The stop and the restart are implemented. Their one caller is the test entry of a kernel built with
debug assertions (§ The test entry); a release kernel stops no CPU. Design intent; not yet
implemented: the callers of the sleep entry,
[#1933](https://github.com/kottlerg/seraph/issues/1933) and
[#1934](https://github.com/kottlerg/seraph/issues/1934).

---

## The online set

The online set (`cpu_online`, one bit per CPU) holds the CPUs that run the kernel and answer an
interrupt. The boot CPU is in it from Phase 4. An application processor enters it at the end of its
start and leaves it at the end of its stop, by its own hand, so the set never names a CPU that
cannot answer. The boot CPU is never stopped. The kernel also counts the CPUs of the boot that are
not in the set, so while none is stopped a reader (`is_online`) loads the count alone: placement
asks at every wake.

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
   detector, clears its heartbeat and its late-tick state, and leaves the idle-CPU set.
4. **Offline.** The CPU leaves the online set, then answers every shootdown request that names it
   with a flush of its whole TLB. A request published later does not wait for it. It then flushes
   its branch predictions, which the next start must not take
   ([transient-execution.md](transient-execution.md) § Branch target injection).
5. **Halt.** The CPU reports that it left and halts: `hlt` with interrupts disabled on x86-64, SBI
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

## The test entry

`SYS_SYSTEM_INFO(CpuStop)` stops or starts one application processor
([syscalls.md](syscalls.md) § `SYS_SYSTEM_INFO` (43)). Only a kernel built with debug assertions
answers it, for a caller whose `SchedControl` capability covers every settable level, since the
threads a stopped CPU queues wait whatever their level. It is the only path that leaves one CPU
stopped while others run. ktest is its one user (`core/ktest/src/integration/cpu_stop_restart.rs`).

---

## Summarized By

[core/kernel/README.md](../README.md), [Kernel Initialization Sequence](initialization.md), [Memory
Subsystem Internals](memory-internals.md), [Kernel Performance Counters](perfmon.md), [Scheduler
Internals](scheduler.md), [SMP Scheduling and Locking Invariants](scheduling-internals.md), [Syscall
Interface Specification](syscalls.md), [Transient Execution](transient-execution.md), [Wait
Protocol](wait-protocol.md), [Device Management](../../../docs/device-management.md), [Memory
Model](../../../docs/memory-model.md), [Power Management](../../../docs/power-management.md)
