# Power Management

The system sleep design: the kernel's sleep entry and its authority, the monotonic clock across a
sleep, what a device, its driver and its clients see, what wakes the machine, and what each
architecture's test proves.

---

## Implementation Status

Implemented on both architectures: a client that holds pwrmgr's suspend right asks for a sleep, the
machine sleeps and wakes, and its devices come back. No recipe of the product seeds that right, so
only the test recipes' processes ask
([services/pwrmgr/README.md](../services/pwrmgr/README.md) § Suspend). The launch of a machine that
can sleep is `cargo xtask run --suspend` ([build-system.md](build-system.md) § QEMU and Firmware).

§ Evidence records what QEMU does, as measured with a throwaway EFI program that enters the sleep
state itself.

---

## Scope

This document is authoritative for the system sleep states: ACPI S3 (suspend to RAM) on x86-64 and
the SBI System Suspend extension (SUSP) on riscv64, both called a sleep here. It does not cover
hibernation (S4), per-device runtime power states, idle states or frequency scaling, none of which
exists. S5, reset and the power button's shutdown are pwrmgr's and acpid's
([services/pwrmgr/README.md](../services/pwrmgr/README.md),
[services/acpid/README.md](../services/acpid/README.md)). Each wire form and each bound's constant
is owned by its component's documents.

---

## Overview

A sleep keeps memory powered and loses everything else: every CPU's registers, the interrupt
controllers, the IOMMU's registers and every device's state. The kernel saves and restores what it
owns, the CPUs and the interrupt controllers. devmgr restores the PCI configuration and starts the
drivers again. A sleep runs in this order:

1. pwrmgr takes a `SUSPEND` request (§ Authority), waits on logd's flush barrier, and asks devmgr
   to suspend the devices.
2. devmgr withdraws or suspends every driver (§ Before the sleep).
3. pwrmgr has acpid prepare: it runs `\_PTS(3)` where the tables define it, arms the wake events
   and answers with the firmware's sleep type. pwrmgr then makes the kernel's sleep call. One
   process makes it on both architectures.
4. The kernel stops every other CPU, makes the last check for a wake event (§ An event that arrives
   before the sleep) and enters the sleep.
5. On the wake the kernel restores the CPUs and the interrupt controllers, with every line masked,
   and the call returns. pwrmgr has acpid return the hardware to ACPI mode, where the platform has
   that mode, clear the wake status and run `\_WAK(3)`.
6. pwrmgr asks devmgr to resume the devices (§ After the wake). Each process that holds a wall-time
   offset finds by itself that the machine slept, and reads the clock again (§ The Monotonic Clock).

A step before the sleep that fails, and a sleep the kernel refuses, abort: the steps already taken
are undone in the reverse order, and the request is answered with the reason.

---

## The Sleep Entry

### The call

The kernel enters the sleep state, by one system call that both architectures share,
`SYS_SYSTEM_SLEEP`. It returns 0 after a wake, or an error when the machine did not sleep. Its
arguments are:

| Argument | x86-64 | riscv64 |
|---|---|---|
| The authority | an `IoPort` capability with the `Use` right over the sleep control register, or, where that register is in memory, an `Mmio` capability that maps and writes it | an `SbiControl` capability with the `Suspend` right |
| The operand | `SLP_TYPa` and `SLP_TYPb`, the values the firmware's `\_S3_` object gives | none, 0: the kernel names SUSP's one standard sleep type, suspend to RAM, itself |

No argument is an address, a register or a register's value apart from those. The kernel takes the
addresses of the sleep registers (`PM1a_CNT_BLK` and `PM1b_CNT_BLK`, or `SLEEP_CONTROL_REG` and
`SLEEP_STATUS_REG`) and of the Firmware ACPI Control Structure (FACS) from the boot handover, where
the bootloader puts them from the FADT (`BootInfo.sleep`), so the kernel parses no ACPI table; it
takes the record whole or drops it, and then the machine has no sleep
([initialization.md](../core/kernel/docs/initialization.md) § Phase 6). The PM1 registers are those
of the FADT's 32-bit fields, which devmgr's capabilities cover and acpid writes for S5, so firmware
that fills only the `X_` fields has neither S5 nor S3 through PM1. It writes the resume
address itself, its own startup page, into the FACS just before the entry, or passes it to SUSP,
and clears it from the FACS on the wake and on a refusal. No capability is ever minted over the
FACS or the startup page.

**The wake status** exists on x86-64 alone, and is cleared by whoever holds its register. On
hardware-reduced ACPI it is a bit of `SLEEP_STATUS_REG`, which the handover names, and the kernel
clears it just before the entry. On fixed hardware it is a bit of the PM1 event block, which the
handover does not name: acpid clears it with the other status bits before it arms the wake events
(§ An event that arrives before the sleep), and again after the wake (§ Wake Sources).

The authority is judged at the call and not held through the sleep, since a caller that waits
holding an object could not be killed. A revoke that returns while the operation is under way does
not cancel it.

### Why a call of its own

Neither existing path can carry a sleep. A userspace write of the sleep register, which is how
acpid enters S5 ([services/acpid/README.md](../services/acpid/README.md) § Power requests), loses
every CPU's state with no code to restore it, since only the kernel can save it and stop the other
CPUs, and a port write enters no kernel code that could. `SYS_SBI_CALL` forwards what its caller
names, and what a SUSP caller names is the address at which the hart resumes in S-mode with
translation off; the kernel therefore rejects SUSP there
([capability-model.md](capability-model.md) § SbiControl), and keeps rejecting it. Serving SUSP in
that call with the kernel's own address substituted would make a forwarding call that does not
forward, on one architecture only. The resume path is needed whichever way the entry is reached, so
the call is the smaller part of what a sleep adds to the kernel.

The cost to the trusted base is the call, the handover's fields and their parsing in the
bootloader, the resume path of each architecture, and the startup page kept for the whole run.

### Authority

- **x86-64.** The capability over the sleep register is the authority, because its holder can
  already end the machine by writing that register. acpid holds it, and pwrmgr holds the derivation
  it calls with, which it has today for its power-off on a core service's death
  ([services/acpid/README.md](../services/acpid/README.md) § Power requests, `QUERY_SLEEP`). devmgr
  keeps the capability over all ports and memory both are carved from. No other process holds it.
  The call gives a holder nothing beyond a sleep that ends.
- **riscv64.** The `Suspend` right takes a reserved bit of the `SbiControl` rights and authorises
  only this call: `SYS_SBI_CALL` forwards no function under it. devmgr's `QUERY_SHUTDOWN_DEVICE`
  derives it for pwrmgr beside the Reset right, from the `SbiControl` capability devmgr keeps, so
  those two processes hold it.
- **The request.** pwrmgr accepts `SUSPEND` from a badge that carries its suspend right, a right
  apart from the shutdown right. A holder can make the machine unavailable until something wakes
  it, and no more. No recipe but the ones that need it seeds it.

### What the kernel restores

Every CPU but the boot CPU is stopped before the entry and started again after the wake by the path
that starts it at boot (HSM on riscv64), so one list of per-CPU state serves both. The threads
queued on a stopped CPU stay there and run on after its start, so a CPU that does not start again
is fatal: they would wait for ever
([core/kernel/docs/cpu-stop.md](../core/kernel/docs/cpu-stop.md)). The boot CPU
sleeps from its idle loop and wakes through the same path, so the kernel saves nothing of its
registers and restores its state from the same list, and:

- the interrupt controllers. The kernel changes no line's mask or CPU for the sleep (§ An event
  that arrives before the sleep), so a line its holder left acknowledged is enabled through it and
  can wake the machine; the timer's interrupt is turned off, so nothing in the kernel does. After
  the wake each wired line is routed as before but masked, with every binding owing an
  acknowledgement, and each receiver is signalled once: the state a delivery leaves
  ([device-management.md](device-management.md) § Interrupt Delivery). A line is unmasked by its
  holders' `SYS_IRQ_ACK` as after any delivery, so the sleep adds no call for it, and a holder that
  knows nothing of the sleep gets its line back by its ordinary loop, where one that was not
  signalled would wait on a masked line for ever. A message target's receiver is signalled too,
  since a message the sleep lost leaves no trace. The signal says nothing of the device: a kept
  driver, and acpid, neither act on it nor acknowledge before their `RESUME` or pwrmgr's word. On
  x86-64 a line's entry names an interrupt remapping entry, which means nothing until the IOMMU
  driver has turned remapping on again; no holder acknowledges a line before that (§ After the
  wake);
- each CPU's record of which thread owns its vector registers, which is cleared, since the
  registers are lost; every thread's state is saved to memory before the CPU stops;
- the serial console. The kernel's framebuffer console is turned off at the first wake and stays
  off, on both architectures, since its BAR and its display mode are lost (§ The display) and the
  kernel cannot tell a machine that kept them.

---

## The Monotonic Clock

The monotonic clock stops across a sleep: the first reading after a wake continues from the last
one before it. Suspended time is measured by nothing but the RTC. No clock that includes it exists
until a consumer needs one.

- **The rule.** The kernel records its clock just before the entry and, on the wake, sets one
  offset so that the clock continues from that value. The offset is applied where the clock is read
  and where a deadline is written to the timer, and nowhere else. It reads the counter afresh and
  assumes nothing about it, since the counter restarts on some machines and runs on across the
  sleep on others (§ Evidence). The boot CPU sets it as the first step of its wake
  ([arch-interface.md](../core/kernel/docs/arch-interface.md) § `timer`).
- **Why.** Every bound in userspace is an interval on this clock. If suspended time counted, every
  one of them would expire at the first instruction after a wake, before the devices they wait on
  are back. The consumers are the threads' sleep deadlines and the kernel's own heartbeats; the
  call bounds of the log client (`LOG_CALL_TIMEOUT_MS`) and of logd's sinks (`SINK_OPEN_BOUND_MS`);
  svcmgr's kill deadlines and its memory retry (`MEMORY_RETRY_MS`); the restart budgets' window
  (`RESTART_WINDOW_NS`) of svcmgr, vfsd and devmgr; oomd's windows; and every settle and reply
  bound of devmgr, the ones below included.
- **The wall clock.** timed computes the wall time from an RTC reading and the monotonic clock, so
  its offset is void after a wake, and so are the copies logd and logdisk keep. The kernel says
  where its clock stood still: `SYS_SYSTEM_INFO(WokeAtUs)` is the clock's value at which it went on
  after the last sleep ([syscalls.md](../core/kernel/docs/syscalls.md)), and an offset read at or
  before it is void. Each holder asks the kernel before it uses its offset, so nobody has to be told
  of a sleep, and none misses one by dying or by starting late. At the first request after a wake
  timed reads the RTC again, and waits for its driver to be resumed, for at most a minute; meanwhile
  and past that it answers that it has no wall clock, never a time it knows to be wrong
  ([services/timed/README.md](../services/timed/README.md)). logd and logdisk ask timed again when
  they have a line to show, and keep the offset of each stretch between two sleeps for the lines of
  that stretch ([sinks.md](../services/logd/docs/sinks.md) § Wall time). The time read after a wake
  is as exact as the RTC, one second on x86-64.

---

## Devices

### The rule

A wake resets every device, so every driver has to set its device up from nothing, which is what
starting it does. A sleep therefore uses the withdrawal and the restart devmgr already has for a
driver that died
([services/devmgr/docs/responsibilities.md](../services/devmgr/docs/responsibilities.md) § Driver
Restart): devmgr withdraws the driver before the sleep and starts it again on the same record after
it. Such a driver needs no code for a sleep, and its first start after the sleep is charged to no
budget. Three kinds of driver cannot be restarted so, and are **kept**, by a field of their
declaration:

- a `block` driver, because vfsd takes its loss as the disk's removal and tears down every mount on
  it, swapd as the loss of the swap partition, and the root disk's as fatal
  ([storage.md](storage.md) § Failure and Revocation Invariants). Every other driver's file is also
  read through it;
- the `tpm` driver, which serves the `hwrng` class, because the TPM must be told of the sleep
  (`TPM2_Shutdown(STATE)`) for its PCRs to outlive it;
- an `rtc` driver, because the alarm that wakes the machine is its device's, and its interrupt line
  has to be bound and enabled across the sleep.

The declaration of any other class that asks to be kept is refused
([driver-binding.md](driver-binding.md) § Declaration Bounds).

A kept driver answers two verbs of devmgr's, `SUSPEND` and `RESUME`, on a control endpoint of its
own, to which devmgr alone holds a sender. A thread that does nothing else receives on it at all
times, so the driver takes `SUSPEND` while its service loop is busy with a request: `virtio-blk`
serves one at a time, and gives one up only after 50 s.

- **`SUSPEND`** lets no further request reach the device, waits at most 10 s for the one in flight,
  leaves the device quiet and every interrupt line acknowledged, and replies; past the 10 s it
  refuses. From then on the driver acknowledges no line, so one whose line devmgr may share unbinds
  it: every delivery on a line leaves each binding owing an acknowledgement, and another disk on it,
  suspended later, still interrupts (§ An event that arrives before the sleep). `virtio-blk` does
  so; the `rtc` drivers' lines are their devices' alone, and the `tpm` driver has none. A client's
  request for the device waits. The `tpm` and `rtc` drivers hold it at a gate that their service
  loop passes before it touches the device. `virtio-blk` passes the verb to its service loop, which
  takes the device down between two requests, after a flush of the writes it completed (a flush that
  fails or takes more than 10 s refuses the sleep), leaves its filesystem and swap clients' requests
  in their queues, and goes on answering its service endpoint, on which vfsd bounds its wait ([its
  README](../services/drivers/virtio/blk/README.md) § System Sleep).
- **`RESUME`** sets the device up from nothing and serves again. After a `SUSPEND` that was refused
  it only serves, unless the refused request left the device down, which it then sets up too, and
  without a `SUSPEND` before it, it does nothing and succeeds, so devmgr can send it whatever became
  of the `SUSPEND`.

### Before the sleep

The service that drives the sleep asks devmgr for the device phase one step at a time (§ Failure
after the wake says why), with `SLEEP_STEP`, `WAKE_STEP` and `ABORT_STEP` on devmgr's registry
endpoint (`shared/ipc/src/devmgr_labels.rs`), a step being one driver withdrawn, suspended or
resumed, the configuration, or one attempt at the IOMMU. Only a badge with `SLEEP_AUTHORITY` may,
and the badge that took the first step owns the phase: devmgr refuses the steps of any other, and
every step out of order. From the first step to the last answer devmgr starts no driver and runs no
hotplug job. It stops polling the slots before it saves the configuration, and finds what happened
to them once the phase is over.

The first step is refused, with nothing changed, on a machine devmgr could not bring back: a driver
that is not kept and that devmgr could not start again from the drivers directory, a configuration
window it cannot map whole, or an IOMMU that routes the interrupts and whose driver has failed.

devmgr works in this order:

1. Every driver that is not kept is withdrawn, its class's watchers signalled as at a death.
2. The `tpm` driver is sent `SUSPEND`, then the `rtc` driver, then the `block` drivers. The disks
   come last because the other two can hold pages that are swapped out. The `rtc` driver's
   `SUSPEND` carries the delay after which the machine is to wake, if the request has one, and the
   driver sets the alarm that long from then. An alarm that passes before the entry refuses it (§
   An event that arrives before the sleep).
3. devmgr saves each PCI function's configuration and turns bus mastering off on every function and
   bridge, reading each back. A RISC-V IOMMU that is itself a PCI function keeps it, with the
   bridges above it: it reads its tables by DMA. Any other function that reads back on aborts the
   sleep, but for one of the chipset's own whose bit is hard-wired on (the host bridge, an LPC
   bridge), which devmgr lets through and logs. A device states its own class, so the class alone
   does not decide: the function has base class 06 and a type-0 header, is on a root bus, with no
   bridge above it, has no driver bound, and is not confined by the IOMMU.

The IOMMU driver is sent nothing. Its units go on translating until the sleep takes them. The answer
to the last step says whether an `rtc` driver set an alarm whose line can wake the machine.

No kept driver is suspended, and no configuration saved, while a driver is still being withdrawn
([devmgr's responsibilities.md](../services/devmgr/docs/responsibilities.md#withdrawal)
§ Withdrawal), whether for the sleep or since a death before it: a holder of a copy of its device's
capabilities could set the device going again. A withdrawal ends within its step unless the driver
derived much. The next step then waits for it at most 10 s (`WITHDRAWAL_WAIT`), and is refused past
them (`STILL_MASTER`), which aborts the sleep.

devmgr waits at most 15 s for a kept driver's reply to `SUSPEND`. A refusal or a missed bound aborts
the sleep. No kept driver is ever withdrawn for it, so the root and the swap disk need no exception.

An owner that goes away cannot leave the machine without its drivers. devmgr waits at most 60 s for
the next step, and then ends the phase itself: with the abort while a function may still master the
bus, and with the steps after the wake once none may, since the machine may have slept. Those steps
are as safe on a machine that did not: every function's bus mastering is off, and the new IOMMU
instance adopts units that still translate and remap interrupts, so no interrupt loses its route,
and turns off any other translation it finds on. The clock stands during the sleep, so the time
asleep does not count.

### After the wake

The order is fixed, and the later steps depend on the earlier ones:

1. **Configuration.** devmgr turns bus mastering off on every function and bridge, whatever the
   firmware left there, then restores each function's saved configuration except Bus Master Enable,
   its message-signaled interrupts included, and compares the bus with what it saved. The rule of
   § Before the sleep step 3 decides again on a function whose bit stays on: one it does not let
   through is withdrawn, or never bound. A device that is gone is only noted, and its driver
   withdrawn as a removed one's at the end of step 2, when a unit can block it again. A device that
   is new is noted too, for step 4: its driver's file is on a disk that does not serve yet, and no
   unit translates for it.
2. **The IOMMU.** devmgr starts a new IOMMU driver instance from the image copy it keeps and
   replays its records into it, as [device-management.md](device-management.md) § IOMMU Driver
   Restart describes, except that the instance adopts no unit that lost its registers; it takes the
   replay until its `COMMIT` all the same. Where the unit is itself a PCI function, on riscv64,
   devmgr first turns on its bus mastering and that of the bridges above it. The instance turns a
   unit's translation off if it finds it on, builds, and turns translation and interrupt remapping
   on. Every other function's bus mastering is off throughout, which is what makes that safe. After
   the commit devmgr turns the bridges' bus mastering back on as it was saved, which a driver's bind
   never does, and the old instance is destroyed and its hold released. Without an IOMMU, only the
   bridges are left to do. When devmgr has to fail closed instead (§ DMA until the IOMMU is back),
   it restores the bridges once it has withdrawn every confined device, since no commit will come
   and a function that ran unconfined needs them. The exception is a machine that ran with interrupt
   remapping on, as x86-64 does where the firmware offers it. Every line and message there names a
   remapping entry, so without its IOMMU driver no interrupt has a valid route, the root disk's
   included, and the machine cannot go on: devmgr answers that the phase failed, and pwrmgr powers
   the machine off itself, with an abrupt end.
3. **The kept drivers.** For each `block` driver, then `tpm` and `rtc`, devmgr turns on the
   function's bus mastering and sends `RESUME`.
4. **The rest.** devmgr answers pwrmgr that the devices are back, and then starts drivers as it does
   at boot, from their files, which the disks now serve: the withdrawn ones and any kept driver that
   failed its `RESUME` and may be restarted. pwrmgr waits for none of them, since reading a file
   takes as long as the disk needs, and their clients wait for them as after a crash. Each start
   turns bus mastering on at the point a bind does. A new device behind a hotplug slot is added as a
   card pushed in at any other time is, when devmgr compares each slot's port with what it drove
   before the sleep. One elsewhere is logged and not used until the next boot: its registers need an
   address, and only a slot has room of its own to give one from.

pwrmgr tells acpid once devmgr has answered, and acpid acknowledges its event line only then; until
then the line is masked, and an event waits at its source (§ Wake Sources says what becomes of a
press).

### DMA until the IOMMU is back

After a wake no unit translates, so a function that masters the bus reaches all of memory. No
function does so before step 2 has ended, because bus mastering is off on every function from
before the sleep, and on every bridge: the reset clears it, step 1 clears it again, the bridges get
it back only at the end of step 2, after the commit or once devmgr has failed closed, and a
function only in steps 3 and 4. The RISC-V IOMMU's own function, and the bridges above it, have it
from the start of step 2, since the unit needs it to translate; what else sits below those bridges
is held by its own bit. A function of the chipset's own that § Before the sleep lets through has it
throughout, as it had before the sleep. This order holds under both values of `dma-confinement`:

- A function that was confined before the sleep is confined again before its bus mastering is on,
  or it is refused. It is never given unconfined DMA because its unit failed to come back, under
  `opportunistic` either. If the IOMMU driver cannot be started within its restart budget, devmgr
  fails closed as it does at any other time, which withdraws every confined device, or ends the
  machine where interrupts depend on the IOMMU (§ After the wake).
- A function that ran unconfined before the sleep, which `required` never allows, runs unconfined
  after it. For it step 2 protects nothing, and it is as exposed as it was before.

What the order does not cover is stated in [threat-model.md](threat-model.md) § System Sleep: DMA
the firmware itself starts, and a device that masters the bus with the bit clear.

### Failure after the wake

Nothing can be aborted once the machine has slept. devmgr sends each `RESUME` once and waits at
most 60 s, longer than the 50 s after which `virtio-blk` itself gives a request up, so that a slow
disk is not taken for a dead one. A kept driver that refuses or misses that bound is treated as one
that died: devmgr kills and withdraws it, and what follows is what follows its death at any other
time, except that a restart waits for step 4.

- **The root disk.** Its driver is not restarted, since its loss is fatal. vfsd logs `FATAL: root
  filesystem lost` and exits, and svcmgr shuts the system down through pwrmgr as after any failure
  of a critical service. devmgr answers the step that the root disk is lost, and no step follows it:
  it resumes the kept drivers left itself, and starts none of the withdrawn ones. What was in memory
  and not yet written is lost, as at a power failure. A retry was rejected: the driver's state is
  unknown, and vfsd, the file servers and swapd hold capabilities on that one instance.
- **The swap disk.** swapd marks the partition lost, and a process that touches a page held there
  is killed ([services/swapd/docs/operation.md](../services/swapd/docs/operation.md) § Disk
  Failure). When the swap partition is on the root disk, the case above applies.
- **Another disk.** Its mounts are torn down, and its driver is restarted under the ordinary
  policy.
- **The TPM and the RTC.** Their drivers are restarted under the ordinary policy.

Where a failure after the wake ends the machine, a write that a file server has answered is not
lost. fatfs answers a write only once the disk has completed it, and `virtio-blk` runs its device
without a volatile write cache
([services/fs/fat/docs/crash-safety.md](../services/fs/fat/docs/crash-safety.md) § What v0.1.0 does
*not* do), so a sleep has nothing to write out first. A `block` driver that uses such a cache has
to flush it in its `SUSPEND`.

The shutdown must not depend on the disk that failed. The processes on this path (procmgr, memmgr,
svcmgr, vfsd, devmgr, the IOMMU and `block` drivers, acpid, pwrmgr) hold no page that can be swapped
out. pwrmgr is also the last resort. It asks
devmgr for the device phase one step at a time (§ Before the sleep), and devmgr answers each with
whether another follows. No driver but the IOMMU's is started in a step, and that one from the copy
devmgr keeps in memory. A step waits for one driver at most, for no longer than the 60 s of a
`RESUME`, after the at most 10 s a withdrawal may hold it (§ Before the sleep), and reads no file,
so the number of drivers does not enter pwrmgr's bound: it waits at most 180 s for one step, three
times that, and takes devmgr for hung past it. Then pwrmgr aborts before the sleep. After the wake
it powers the machine off itself, with an abrupt end, and so it does when a step of the abort is not
answered within the same bound or finds no route for the interrupts: the devices are held, and
nobody else brings them back. devmgr's own end of the phase, 60 s after its last answer (§ Before
the sleep), covers an owner that went away and no more. It runs on the thread that takes the steps,
so a devmgr that hangs in a step, or that died, never reaches it, and a phase that failed for want
of an interrupt route has no end. The power-off needs no driver: it is the one pwrmgr holds for the
death of a core service.

That 60 s also bounds the time from devmgr's last step before the sleep to the kernel's call, during
which acpid runs the firmware's `\_PTS`: past it devmgr would bring the devices back under a machine
about to sleep. pwrmgr makes the call only within 45 s of that step's answer, and otherwise undoes
the sleep.

### Abort

On an abort before the sleep devmgr restores the bus mastering it turned off, sends `RESUME` to
each kept driver it had sent `SUSPEND`, the one that refused or missed its bound included, and
starts the withdrawn drivers again. The IOMMU was never touched. A kept driver that misses the
bound of that `RESUME` is treated as in § Failure after the wake.

### What a client sees

- **A kept driver's client** that bounds no call to it sees nothing but a delay: its call waits
  until the driver serves again, whether the machine slept or the phase was aborted. swapd is one,
  so from the `SUSPEND` of the swap disk's driver to its `RESUME` no page is written to disk, and a
  process that touches a page on disk waits until the page is read after that `RESUME`. timed is
  another, of the `rtc` driver: it reads the clock on a thread of its own, so a held read holds
  timed's own clients for a minute at most (`CLOCK_WAIT`), and it reads the clock again after one,
  since the time then says nothing of when it was read. vfsd and blockd bound their own calls to a
  `block` driver (`BLK_ANSWER_TIMEOUT_MS`, 60 s), and `virtio-blk` answers them throughout the
  phase, so the bound tells a failed driver from a held one: a partition is registered and retired
  as ever, and a read of a partition table is answered that the disk serves no transfer yet.
- **entropyd** bounds each read of an `hwrng` driver (`READ_TIMEOUT_MS`, 2 s), so that one that
  never answers keeps it from no other. A read that the `tpm` driver holds ends at that bound and
  gives nothing, as one of a failed driver does, and the next pass asks again
  ([services/entropyd/README.md](../services/entropyd/README.md)).
- **The swap partition of a held disk that was not read yet** is an exception too. blockd
  trusts no `block` driver, and one can say without end that it is held, so blockd has no request of
  vfsd wait for the disk more than a few seconds (`READ_WAIT`, `STEP_WAIT`) and goes on trying to
  read it. A `GET_SWAP_PARTITION` for a partition of the disk fails until the wake, and one sent
  once blockd has read the disk after it finds the partition. A `MOUNT` waits the device phase out
  before it looks for its partition, or is refused `BUSY` when every other thread of vfsd's service
  endpoint waits too.
- **A filesystem driver** waits for its disk without a bound, and answers nothing meanwhile. vfsd
  bounds its calls to one, asks devmgr when a bound has passed whether a device phase is open
  (`devmgr_labels::QUERY_DEVICE_PHASE`, on a SEND of its own that carries `PHASE_QUERY`), and then
  waits the phase out and sends the request again with its whole bound
  ([shared/held-disk](../shared/held-disk/README.md)). A lookup, a listing, a mount and an unmount
  so see a delay alone. A change to a directory cannot be sent twice: one that the driver had
  already taken when the phase began fails, its outcome not known, when the phase keeps its answer
  back past vfsd's 10 s. When many requests wait at once, vfsd answers some that they are to be sent
  again, to keep a thread for the requests that need no disk
  ([namespace-composition.md](../services/vfsd/docs/namespace-composition.md#a-held-disk) § A held
  disk).
- **A service that bounds its own calls to a server of files** follows the same rule, on a SEND of
  its own: procmgr's reads of a binary or an app
  ([services/procmgr/docs/ipc-interface.md](../services/procmgr/docs/ipc-interface.md) § Requests
  that wait on a sender's server), svcmgr's file operations
  ([services/svcmgr/docs/restart-protocol.md](../services/svcmgr/docs/restart-protocol.md) § Launch
  retry), sessiond's waits on files and on what reads them
  ([services/sessiond/README.md](../services/sessiond/README.md)), each session's view service
  ([services/viewd/docs/view.md](../services/viewd/docs/view.md) § A held disk), and crashd's
  writing of a core ([services/crashd/docs/operation.md](../services/crashd/docs/operation.md) § A
  sleep during a core). What they do for a client so takes as much longer as the phase lasts. One
  that cannot be asked twice is not repeated.
- **A program** that opens, reads or lists files waits, as `std::fs` has no bound of its own, and
  one that sets a call deadline has its call fail at it, `TimedOut`, whatever holds the disk
  ([runtime/ruststd/README.md](../runtime/ruststd/README.md) § Call deadline).
- **Any other driver's client** sees a restart, and recovers by the class watch as it does from a
  crash ([services/devmgr/docs/responsibilities.md](../services/devmgr/docs/responsibilities.md) §
  Clients). Input that arrives during the sleep's device phases is lost.

### The display

The standard VGA device wakes with its display mode off. Its memory keeps its contents, but nothing
in the tree can set the mode, which firmware does at boot, so on x86-64 the display stays dark
after a wake until a driver that sets the mode exists. The mode set belongs in that driver's start,
which the restart then repeats. The serial console works.

---

## Wake Sources

Both architectures have the same three wake sources. What differs is how a machine provides one,
and that follows from its ACPI hardware model, not from its instruction set: a machine with the
fixed hardware registers (every x86-64 PC) reports the button and the alarm through the PM1 event
block and devices through GPEs; a hardware-reduced one (every riscv64 machine with ACPI, and some
x86-64 ones) reports each through an interrupt line.

| Source | Fixed ACPI hardware | Hardware-reduced ACPI | Armed by |
|---|---|---|---|
| Power button | the fixed power-button event (`PWRBTN_EN`) | the control-method button (`PNP0C0C`), whose event the Generic Event Device (`ACPI0013`) signals on an interrupt its `_CRS` names | acpid |
| Clock alarm | the RTC's alarm, which reaches the wake logic as the fixed RTC event (`RTC_EN`) | the RTC's alarm interrupt line | the RTC's driver sets the alarm and keeps its line enabled; acpid enables the fixed event |
| Device events | each GPE a device's `_PRW` names for S3 | each interrupt of the Generic Event Device that its `_CRS` marks wake-capable | acpid |

On riscv64 the firmware's suspend state decides which interrupts bring the hart back, and SUSP has
no call that lists them or arms one. Seraph's interface to it is therefore the interrupt itself: a
source is armed when its line is enabled at the interrupt controller, and enabled for the hart that
sleeps, as the machine enters SUSP. ACPI's wake-capable mark on an interrupt descriptor is the
firmware's statement that its suspend state honours it, and a line without the mark counts as no
wake source, the RTC's included. A device no firmware table describes, as the RTC of QEMU's `virt`,
comes from the machine's platform description table ([driver-binding.md](driver-binding.md) §
Platform Description Tables), whose interrupt entry carries the same mark. On fixed hardware the
RTC's alarm reaches the wake logic without its line, so the mark is the FADT's: its flags say
whether the machine has the fixed hardware (`HW_REDUCED_ACPI` clear) and whether the alarm is its
fixed RTC event (`FIX_RTC` clear), which by the specification wakes the machine from S3. A machine
that describes its devices by a device tree alone states it with the `wakeup-source` property;
Seraph takes no device but the PCI host bridge from a device tree today, so its wake sources come
with its devices, whenever those are read, and by the same rule.

**An event device acpid cannot serve.** devmgr gives acpid only the interrupts it reads from the
tables itself, and evaluates no AML. A Generic Event Device whose `_HID`, `_CID` or `_CRS` is a
control method therefore gives no interrupt: acpid logs a warning that names it, and its button and
its device events neither reach pwrmgr nor wake the machine.

**When the firmware offers less.** acpid and the RTC's driver each answer with what they armed.
pwrmgr refuses a request that asks for a delay when no alarm was set, or when acpid refuses the
alarm since it holds no event of the fixed hardware the alarm needs, and a request without one
when neither a button nor a device event was armed, on both architectures: a machine that nothing
can wake is not put to sleep. The kernel arms no timer of its own as a substitute.

**A wake press is a wake.** A press that wakes the machine is still there after it, as the button's
status on fixed hardware and as a pending interrupt on hardware-reduced ACPI, and would read as a
press to shut down. On the wake acpid clears the wake status and the button's status and returns
the hardware to ACPI mode before it enables the button again. pwrmgr drops every press that acpid
reports from the wake until 1 s after acpid has acknowledged its event line, the last step of the
wake. That covers the wake press on both kinds of hardware, and a press made while the devices were
coming back, which is delivered at that acknowledgement. A later press shuts the machine down, as
at any other time; one made in that second is lost, and the person presses again. A press during
the device phase before the sleep aborts the sleep.

### An event that arrives before the sleep

An event that fires between the decision to sleep and the entry must end the sleep. The hardware
cannot be relied on for it: ACPI has the machine wake at once when an enabled event's status is
already set, but on QEMU the machine sleeps, and stays asleep (§ Evidence). The rule has three
parts:

1. **Before acpid prepares.** A button press that acpid takes before it is asked to prepare is
   pending in its event queue. acpid refuses to prepare while an event is pending there, or when it
   finds one it had not yet taken. On fixed hardware it disables the events, reads and clears their
   status as it does before S5, and refuses if an enabled event had fired. On both kinds of
   hardware it then takes the notification of its line (the SCI, or the Generic Event Device's)
   once more, and if there was one it handles it as at any other time, by `_EVT` on
   hardware-reduced ACPI, and refuses. pwrmgr treats a press it receives during the device phase as
   an abort.
2. **From the arming on.** acpid enables the wake events before it takes that last notification.
   When there was none, it has nothing to acknowledge, and from then on acpid neither clears a
   status nor acknowledges the line until pwrmgr tells it that the call has returned. In particular
   it does not acknowledge the line to arm it: an acknowledgement clears the debt of a delivery
   whether or not its receiver has seen it, which would erase an event that came a moment before.
   The RTC's driver follows the same rule from its `SUSPEND` to its `RESUME`: it takes and
   acknowledges what its line had before it sets the alarm, and acknowledges nothing after. An
   event from then on raises the line, and the delivery leaves it owing an acknowledgement. An
   alarm that passes before the entry is covered so too: it raises the RTC's own line, although it
   leaves no trace in the PM1 status (§ Evidence).
3. **The kernel checks last.** It stops the other CPUs, saves its state, takes what is pending on
   the boot CPU, turns interrupts off, and refuses the entry, with `Interrupted`, while a binding of
   any line owes an acknowledgement, or while the boot CPU has yet to finish telling a notification
   of an interrupt (`core/kernel/docs/wait-protocol.md` § An Event in an Interrupt). It is the state
   the kernel already keeps for each line, so the check adds no argument and no knowledge of ACPI
   events to the kernel, and it covers every wake source that is an interrupt, on both
   architectures. A masked line could not report a wake in any case.

**Every wired line is delivered to the boot CPU**, from the moment it is routed, where a message
takes the next CPU in turn. The last check sees only what reaches the CPU that
stays, and on riscv64 only an interrupt that reaches the sleeping hart wakes it. A line cannot be
moved at the sleep instead: with interrupt remapping on, its entry names a handle computed from its
CPU, whose remapping entry only devmgr has written (`core/kernel/src/irq.rs` § Routes), so a moved
line would be blocked. A line for which the boot CPU has no free slot takes another CPU's, and the
kernel refuses a sleep, with `NotSupported`, while such a line has a binding. The cost is that the
boot CPU takes every wired interrupt. Those are the slow ones, since a PCI device uses messages
where it can, and messages go on being spread.

What remains is the time between that check and the entry, with interrupts off. ACPI hardware covers
it by waking at once, and SUSP by returning at once, since the interrupt is still pending when the
hart waits. On QEMU's x86-64 machine an event in that interval is lost. The kernel therefore looks
once more on x86-64, as the last step before the write that enters the sleep: it refuses, with
`Interrupted`, while the local APIC holds an accepted device interrupt that was not served (its
IRR). That leaves a few instructions uncovered. riscv64 needs no such look.

---

## What the Tests Prove

**The kernel alone.** ktest sleeps on both architectures, with no driver, no devmgr and no pwrmgr:
the caller arms the RTC's alarm on a line of its own and calls from the last CPU and from the boot
CPU. It checks that every CPU runs threads and takes ticks after the wake, that the vector registers
and the clock went on, and that a wired line comes back masked, signalled once, and delivers again
only after its acknowledgement ([core/ktest/README.md](../core/ktest/README.md)). On x86-64 it also
asks for a sleep type that QEMU ignores, and checks that the call is refused with every CPU running.
It proves the kernel's part of the two items below, and no more. Its launch passes `--suspend`;
without it the machine offers no `\_S3_` and no SUSP, and the case skips.

**The system.** Two phases of svctest ask pwrmgr for a sleep with a delay, on both architectures. In
`system_sleep` the RTC's alarm wakes the machine, every driver serves again, files load, and pages
that were on the swap disk read back ([testing.md](testing.md) § System sleep). In
`system_sleep_abort` the alarm passes before the kernel's call, which is refused, and every device
resumes ([testing.md](testing.md) § Refused sleep). The `shutdown` case adds a devmgr that never
answers after the wake, on both, and on x86-64 the button: a press that aborts, one that wakes and
one that shuts down ([testing.md](testing.md) § Power button and § Failed wake). What a sleep in a
test proves differs, because of what QEMU's machines do:

- **x86-64: a real loss of state.** QEMU resets every CPU and every device, so a test proves the
  resume of the CPUs, the interrupt controllers, the IOMMU, the PCI configuration, the drivers and
  the clock. It proves nothing about real firmware or real devices. It boots the default OVMF
  build, not the Secure Boot one (§ Evidence).
- **riscv64: the kernel's path and the wake.** OpenSBI's test device powers nothing down. A test
  proves the call, the stop and restart of every hart, the restore of the hart's own state, which
  SUSP does lose, the wake by a device's interrupt through the APLIC and IMSIC, and the order of
  the device phases; it cannot show that a device or the IOMMU was restored, since none lost its
  state. It needs the device tree node `/chosen/opensbi-config` with `system-suspend-test`, which
  `--suspend` passes with `-dtb` ([build-system.md](build-system.md) § QEMU and Firmware).

**What QEMU leaves untested on riscv64.** These are limits of the test, not of the design:

- **The power button.** QEMU's `virt` machine for riscv64 has none: it handles no
  `system_powerdown`, its ACPI tables describe no button and no Generic Event Device, and it has no
  GPIO controller to hang a key on. The power-button case is x86-64's alone for that reason. Closing
  the gap takes a change to QEMU that gives the machine what its Arm `virt` counterpart has, a
  Generic Event Device or a GPIO key that `system_powerdown` drives. No other riscv64 machine model
  was examined. Until then acpid's handling of the control-method button is held by host tests over
  tables that describe one, and a boot shows only that pwrmgr's watch starts and that acpid answers
  it with no event to wait for.
- **The loss of device state.** It takes an OpenSBI suspend device that resets the machine's
  devices, which `virt` has no hardware for.

---

## Evidence

Measured in December 2026 on QEMU 9.0.2, 10.2.1 and 11.1.3, and where a failure had to be placed
also on 9.2.1 and 10.1.0, with a throwaway EFI program that enters the sleep state, resumes at its
own page and reports. x86-64 runs had 2 CPUs, q35, `intel-iommu`, standard VGA and OVMF (edk2
202608); riscv64 runs had 2 harts under TCG, EDK2 on OpenSBI v1.4 and v1.8. A row that names ktest
was read from ktest's boot on the QEMU it names.

### x86-64

| Question | Result |
|---|---|
| Does S3 complete? | Under KVM, on 9.0.2, 10.2.1 and 11.1.3. Under TCG, on 9.2.1, 10.1.0, 10.2.1 and 11.1.3. Under TCG on 9.0.2 it fails, with a general protection fault inside the firmware's return to the waking vector |
| The default of `ICH9-LPC.disable_s3` | 0, S3 offered, on every version. With 1 the DSDT holds no `\_S3_` object (ktest's scan of it, on 11.2.0) |
| A sleep type with no state behind it | The write of type 4 with `SLP_EN` is ignored and the machine runs on (ktest under KVM, on 11.2.0) |
| Does the wake reset the CPUs and devices? | Yes. Command and the BARs of all 7 PCI functions read 0, and the PM1 enable and control registers read 0, so ACPI mode is lost |
| The IOMMU | Reset, in the same runs: translation and interrupt remapping were on before the sleep and off after it, and both table pointers read 0 |
| The time-stamp counter | Restarts near 0 under KVM; runs on under TCG. A restarted CPU's counter agrees with the boot CPU's |
| TSC-deadline mode with xtask's CPU model | Offered under KVM, not under TCG |
| The framebuffer | Its memory is intact once the BAR is restored; the display mode is off |
| A wake by QMP `system_wakeup` | Leaves the wake status and the power button's status set |
| QMP `system_powerdown` during the sleep | Does not wake the machine |
| A button press latched just before the entry | Lost, on 9.0.2 under KVM and on 10.2.1 and 11.1.3 under both: the machine was still asleep 8 s later |
| An RTC alarm that passes before the entry | The RTC event's status stays clear while the machine is awake, and the machine was still asleep 8 s later, in the same runs. The RTC's own interrupt line, IRQ 8, is raised (read on 10.2.1 and 11.1.3) |
| An RTC alarm that passes during the sleep | Wakes the machine |
| The Secure Boot (SMM) OVMF | Wakes, but **changes one page of usable memory**, 0x80b000: the firmware writes it on every reset, and this build's memory map gives it to the system, where the default build reserves it |

A `secureboot` launch is therefore no sleep host. The guest cannot see that from the memory map,
which is what is wrong, so the launch tells it: every x86-64 launch without `--suspend` has the
tables offer no S3, and xtask refuses `--suspend` on the Secure Boot firmware
([build-system.md](build-system.md) § QEMU and Firmware).

### riscv64

| Question | Result |
|---|---|
| Is SUSP reachable through EDK2 on OpenSBI? | On 9.0.2, 10.2.1 and 11.1.3, with the device tree node above. Without it SUSP is absent |
| Does the suspend test power anything down? | No. PCI configuration and memory were unchanged, and so was the framebuffer on 10.2.1 and 11.1.3 (on 9.0.2 the firmware gave the program none) |
| The `time` CSR | Runs on |
| Does the RTC's alarm wake the hart? | Yes, on 9.0.2, 10.2.1 and 11.1.3: the goldfish RTC's line (APLIC source 11), delivered as a message to the hart's IMSIC, ended the sleep when the alarm passed, 8.0 s after the entry. An alarm that passed first ended it as soon as OpenSBI's test waited, after its fixed 5 s |
| Does another device's interrupt? | Yes, in the same runs: a byte received by the serial port (source 10) |
| With no interrupt enabled | The hart stays asleep. QMP `system_wakeup` is unsupported on `virt` |
| SUSP while another hart runs | Refused (`SBI_ERR_DENIED`) |
| The hart's state after the resume | `satp`, `sie` and `sscratch` read 0; the other hart starts again through HSM |

### Not verified

- Any real machine, and hardware-reduced ACPI sleep, which QEMU's q35 does not have.
- A TPM across S3, a wake by a GPE, and any wake through a Generic Event Device.
- Which interrupts the suspend state of a real riscv64 machine honours.
- The version and the change that repaired S3 under TCG between 9.0.2 and 9.2.1.
- That the Secure Boot build skips the reservation because its first stage is 32-bit; that is read
  from the firmware's source, not shown by a run.

---

## Summarized By

[README.md](../README.md), [Architecture Abstraction Layer](../core/kernel/docs/arch-interface.md),
[Capability Model](capability-model.md), [Device Management](device-management.md),
[Threat Model](threat-model.md),
[memmgr Memory Pool](../services/memmgr/docs/memory-pool.md),
[services/pwrmgr/README.md](../services/pwrmgr/README.md),
[swapd Operation](../services/swapd/docs/operation.md)
