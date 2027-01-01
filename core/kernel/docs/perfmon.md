# Kernel Performance Counters

The kernel's side of the user performance counters a `PmuControl` capability governs
([docs/capability-model.md](../../../docs/capability-model.md) § `PmuControl`): each CPU
describes its counters at bring-up, `SYS_PMU_CONFIGURE` programs the calling CPU's user counters,
and `SYS_PMU_BIND` decides which threads read them directly from user mode. The calls' contracts
are in [syscalls.md](syscalls.md) § Performance Counter Syscalls; this document specifies the
mechanism behind them (`core/kernel/src/perfmon.rs`, the architecture halves
`arch/x86_64/pmu.rs` and `arch/riscv64/pmu.rs`, and the host-tested decode and encodings of
[shared/pmu](../../../shared/pmu/README.md)).

---

## Per-CPU state

Each CPU's `PerCpuData::pmu` (`perfmon::CpuPmu`) holds the word `armed`, 1 while the CPU has a
user configuration, what its counters offer (`pmu::Info`: the user counters, their width, the
events they count), the grant in effect on the CPU, and the architecture's state (which counters
the current configuration holds, and on x86-64 each event's encoding). Only the owning CPU reads
or writes it, with interrupts disabled: at bring-up, in a dispatch, at a return to user mode, and
in `SYS_PMU_CONFIGURE`. No lock guards it.

The description is taken on each CPU, by that CPU, at its bring-up (`perfmon::init_this_cpu`:
the boot CPU in Phase 5, each AP in its entry; [initialization.md](initialization.md)), because a
hybrid part's core types differ in what they count. Bring-up leaves every user counter stopped
at zero, no user configuration and no grant in effect. A CPU that starts after a stop
([cpu-stop.md](cpu-stop.md) § The restart) is brought up in the same way, and so is the boot CPU
after a system sleep, so a configuration survives neither. A riscv64 hart on which `sie.LCOFIE`
reads back zero describes no counters (below). The boot CPU logs the description,
`pmu: counters=<n> width=<bits> events=<mask>`, or `pmu: no counters`.

---

## Counters

The user counters are the general-purpose counters a configuration takes, from the lowest up,
one per event. One counter of each CPU is the kernel's and no configuration takes it:

| Architecture | User counters | Kernel's counter | Read handle |
|---|---|---|---|
| x86-64, Intel (CPUID 0AH) | Every general-purpose counter, up to eight | Fixed counter 1 where the CPU has two fixed counters, else the highest general-purpose counter | The `RDPMC` index |
| x86-64, AMD family 17h and later | The core counters below the kernel's, at most six | The highest core counter | The `RDPMC` index |
| riscv64 (SBI PMU extension) | The programmable hardware counters (`hpmcounter3` and up) but the kernel's | The programmable counter of the highest CSR | The CSR's offset from `cycle` |

The layouts are `pmu::intel::Layout`, `pmu::amd::Perfmon::user` and `reserved`, and
`pmu::riscv::Layout`. The kernel's counter is the hardlockup detector's (§ The kernel counter).

On x86-64 an event select names the event, its unit mask, the mode's `USR` and `OS` bits and `EN`,
never `INT`, `ANY`, `INV`, `EDGE` or a counter mask; the user counters' enables in the global
control (`IA32_PERF_GLOBAL_CTRL` on Intel version 2 and later, `PerfCntrGlobalCtl` on AMD with
PerfMonV2) are set at bring-up and left set. On riscv64 the firmware owns the selectors
(`mhpmevent`): a counter is claimed with `sbi_pmu_counter_config_matching`, over the free user
counters with the mode's inhibit flags alone, started at zero with `sbi_pmu_counter_start`, and
released with `sbi_pmu_counter_stop` and its reset flag. The events a hart counts are probed once at
bring-up, by claiming and releasing a counter for each. Every user counter is released before that:
the firmware keeps the boot hart's claims over a system sleep, and the kernel's record of them
starts empty. A hart offers counters only when it has Sscofpmf: without it the SBI PMU extension
cannot filter a counter by privilege mode (OpenSBI accepts and ignores the inhibit flags), so a user
reader's counts would include the kernel's execution, a disclosure channel. Each hart probes this
itself first (`arch::riscv64::pmu::probe_sscofpmf`): it sets `sie.LCOFIE`, the overflow interrupt's
enable, reads `sie` back and clears the bit. The bit holds only on a hart with Sscofpmf whose
firmware delegates that interrupt to S-mode; a hart where it reads back zero, including one whose
firmware has Sscofpmf but keeps the interrupt, reports no counters. Harts that differ report
different descriptions, each its own through `SYS_CAP_INFO` (`CAP_INFO_PMU_COUNTERS`) on that CPU.
The delegated overflow interrupt is also what the kernel's reserved counter needs. On a hart with
Smcntrpmf, OpenSBI answers `Cycles` or `Instructions` with the fixed `cycle` or `instret` counter
when no offered counter counts it, after writing the request's inhibit flags into that counter's
`mcyclecfg` or `minstretcfg`. Such an answer is no claim (`pmu::riscv::claimed_index`): the claim
flags never clear or start a counter, so the fixed counter's value is untouched, and its filter is
written back at once to the one bring-up gives it, counting every mode but M-mode (`reset_fixed`).

A configuration replaces the CPU's previous one, whoever made it: its counters are stopped at
zero (released, on riscv64) before the new events are programmed. A configuration of no events
releases the CPU's user counters. A configuration that fails leaves the previous one in place on
x86-64, where every select is computed before any counter is touched; on riscv64 a counter that
no claim takes is found only while claiming, so the CPU is then left with no configuration.

---

## The kernel counter

The kernel's counter of each CPU drives that CPU's hardlockup detector
([scheduling-internals.md](scheduling-internals.md) § Softlockup Watchdog, detector 4), armed at
the CPU's bring-up after its description, once its timer runs (`perfmon::arm_this_cpu`,
`arch::current::pmu::arm_hardlockup`). On riscv64 the
hart claims the counter for `Cycles` with every mode but S-mode inhibited, so it counts the
kernel's cycles alone, and starts it a period short of its overflow, the period being
`hardlockup::PERIOD_SECONDS` of cycles at the rate the first hart to arm measures. Its overflow
raises the local counter overflow interrupt, which the hart then registers as the SBI Supervisor
Software Events (SSE) local PMU overflow event (`arch::riscv64::sse`): the registration moves the
interrupt's delegation from S-mode to the firmware, which delivers the event to the kernel's
handler on the hart's own SSE stack, whatever `sstatus.SIE` holds. The handler starts the counter
a period short of its overflow again.

On x86-64 the CPU programs the counter for unhalted core cycles in every mode: Intel's fixed
counter 1 with its `OS`, `USR` and `PMI` bits, or the general-purpose counter's event select for
event 3CH, and AMD's event select for event 76H, with `INT` set, the one select of the kernel's
that sets it (`pmu::intel::kernel_counter`, `pmu::amd::kernel_counter`, building a
`pmu::x86::KernelCounter`). It starts the counter a period short of its overflow, the period being
`hardlockup::PERIOD_SECONDS` at the TSC rate. The period is kept below the counter's top bit, so
the top bit of a running count is set until the overflow clears it, and, on Intel without
full-width writes (`IA32_PERF_CAPABILITIES.FW_WRITE`, read where CPUID.1:ECX.PDCM is set), below
2^31, since a write to a general-purpose counter keeps 32 bits, sign-extended; with them the count
is written through `IA32_A_PMCx`. A period the counter cannot hold is cut to the largest it can,
so the detector checks more often. The counter's enable is added to the global control where the
PMU has one, and the local APIC's performance-counter entry (`APIC_LVT_PERF`), masked until then,
is set to NMI delivery last. The NMI handler (`idt::nmi_handler`) finds the overflow in
`IA32_PERF_GLOBAL_STATUS` on Intel version 2 and later, else in the clear top bit of the count,
and re-arms the counter: the count restarted, the status bit cleared, the entry, which each
delivery masks, unmasked again. No user configuration touches the kernel's counter or its enable,
so a configuration leaves the detector armed.

On a riscv64 hart whose detector is armed, `SYS_PMU_CONFIGURE` releases the kernel counter before
it programs the user counters, then claims it for `Cycles` again and restarts it, a new period. A
claim refused there disarms the detector on that hart: the event is unregistered, which gives the
interrupt's delegation back to S-mode, and the boot log reads
`hardlockup: cpuN disarmed reason=counter-claim`. The release is for QEMU, which counts each event
on one counter alone, the first claimed for it (`target/riscv/tcg/pmu.c`,
`riscv_pmu_update_event_map`): a kernel counter holding `Cycles` would leave a user `Cycles`
counter reading zero. On hardware every counter counts the event it is claimed for and the order
changes nothing. Under QEMU the kernel counter therefore counts nothing while a configuration on
its hart counts `Cycles`, and the detector is blind on that hart until the configuration is
released.

---

## The grant

User mode reads the counters directly: `RDPMC` on x86-64, `csrr hpmcounterN` on riscv64. A
thread reads them only while it holds the grant, its `ThreadControlBlock::pmu_reader` flag, which
`SYS_PMU_BIND` sets and clears, and runs on a CPU with a user configuration: a CPU with none
grants no thread, so there a bound thread's read faults as an unbound one's. The grant is written
to the CPU as:

- x86-64: `CR4.PCE`, all-or-nothing, set for a reader and clear otherwise; a reader can `RDPMC`
  every counter `RDPMC` names, not only the configured ones. `cpu::enable_smep_smap` clears it
  with the other denied user controls on every CPU, so each starts from no grant.
- riscv64: `scounteren`, `interrupts::USER_COUNTERS` (`cycle` alone) for every thread, with the
  bits of the CPU's configured counters added for a reader.

An unbound read raises the CPU's fault (`#GP(0)` on x86-64, an illegal-instruction exception on
riscv64), which the kernel delivers as the thread's fault.

The grant in effect on a CPU follows the user thread that runs there. `CpuPmu` records which
grant is in effect, and a CPU writes the control only when the grant it applies differs:

- **Dispatch.** `sched::mark_dispatched`, which marks a thread `Running` on its CPU under the
  thread's `sched_lock`, tests the CPU's `armed` word (`perfmon::armed`, one GS- or
  `tp`-relative load). On a CPU with no user configuration, where no grant is in effect, the
  dispatch does nothing more: one per-CPU load and a not-taken branch. On a configured CPU it
  applies a user thread's flag (`perfmon::switch_in`, out of line), and a kernel thread leaves
  the grant as it is, since it never runs user code.
- **Bind.** `SYS_PMU_BIND` stores the flag under the target's `sched_lock`, and when the target
  is `Running` posts the return-work bit `PMU_GRANT` to its CPU in the same critical section,
  then prods that CPU (`sched::prod_remote_cpu`) after the unlock when it is not the caller's.
  The CPU's next return to user mode takes the bit and applies its running thread's flag
  (`perfmon::sync_grant`; [scheduling-internals.md](scheduling-internals.md) § Return Work).
  A dispatch before the store is followed by the post to its CPU, and one after it reads the new
  flag, so no interleaving leaves a running thread on a stale grant past that return.
  On a CPU with no user configuration the return applies no grant.
- **Configure.** `SYS_PMU_CONFIGURE` sets the `armed` word to whether the CPU holds a
  configuration after the call, and writes the caller's grant again, the flag applied only when it
  does, whether the call succeeded or not: on riscv64 the reader's bits are the configured
  counters', and a failed configuration there leaves none. A release therefore ends the grant in
  effect, and a configuration by a bound caller starts it.

A grant therefore holds, on a configured CPU, before the caller's next instruction when the
caller binds itself, from the target's first return to user mode after the prod reaches its CPU
when the target runs elsewhere, and from its next dispatch otherwise; and from the configuration
of the CPU a bound thread runs on. Revoking the `PmuControl` capability does not unbind: a binding
ends by `SYS_PMU_BIND` off or by the thread's exit.

---

## What a value means

A counter counts all work on its CPU in the configuration's mode, not one thread's: the kernel
neither saves nor restores counts across a switch. A value is valid while its reader stays on the
CPU that configured it, which is why `SYS_PMU_CONFIGURE` refuses a caller whose hard affinity
does not name the CPU it runs on. The cross-thread exposure this opens is classified in
[cross-boundary-disclosure.md](cross-boundary-disclosure.md): it is granted, by a capability,
to the measuring thread alone.

---

## Testing

- **Host tests** (`cargo xtask test`): `shared/pmu` decodes CPUID leaves 0AH, 1AH, 80000001H and
  80000022H, the SBI counter descriptions, the event tables per vendor and core type, the event
  selects and SBI flags per mode, the layouts, and the register packing; the kernel checks the
  `PerCpuData` layout, and the hardlockup detector's decision, period and cycle rate
  (`sched::hardlockup`).
- **ktest** `integration::pmu`: where the CPU has counters (riscv64 in CI, where QEMU's Sscofpmf
  gives the harts counters), the argument and capability refusals, every event the CPU reports and
  no other, an unbound read's fault, a bound thread's counted reads, a bound read's fault once the
  counters are released, and the revoke of a thread spinning alone on another CPU; where it has
  none (x86-64 in CI's boots under QEMU's TCG), the same refusals with `NotSupported` once a call
  reaches the counters, a configure, a release and a bind refused `NotSupported`, and an unbound
  read's fault.
- **ktest** `icount::pmu_exact` (Tier I, the benchmark image's boots under icount in CI's `bench`
  cell; [core/ktest/README.md § Tier I](../../ktest/README.md#tier-i--srcicountrs)): on riscv64,
  a bound `Instructions` counter in user mode read around two assembly windows whose user-mode
  instructions are written out, one alone on the CPU and one across a switch to a bound child on
  the same CPU. At one CPU each count lies within one instruction per `ecall` and per read of the
  window's instructions: the margin excludes kernel-mode instructions, at least 62 per `ecall`,
  and the count includes the child's, as § What a value means defines it, so a kernel that counted
  kernel mode, or that stopped, reset or kept the counter per thread across a switch, fails it.
  x86-64 has no such test: QEMU's TCG, where CI counts under icount, gives it no counters.

**Under QEMU.** Without icount, QEMU counts a riscv64 hart's `Cycles` and `Instructions` events,
on the fixed `cycle` and `instret` counters and on a programmable counter configured for either,
in the host's time-stamp-counter ticks while the hart is in a counted mode, not per cycle or per
instruction. A value is then the host time the hart spent in those modes, including time the host
did not run its vCPU, and it grows with the host's load. Under icount (`cargo xtask run
--icount`) both events advance one per instruction. A test that counts under TCG, as
`integration::pmu` and svctest's `pmu_authority` phase do in CI, therefore bounds a count from
below only; one that counts under icount at one CPU, as `icount::pmu_exact` does, bounds it from
both sides.

---

## Summarized By

[core/kernel/README.md](../README.md), [Syscall Interface Specification](syscalls.md),
[Capability Model](../../../docs/capability-model.md),
[shared/pmu/README.md](../../../shared/pmu/README.md)
