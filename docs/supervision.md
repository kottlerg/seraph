# Supervision

System-wide model of who supervises which userspace service, which services restart and how, and
what the death of a service that cannot restart does to the system.

---

## Scope

This document is authoritative for:

- The supervision hierarchy: which process observes each service's death and decides what follows
  it.
- The late-launch rule: which services init launches and which svcmgr launches.
- The core set, the services that never restart, and system death.
- The fatal services, the rules a fatal service's inputs follow, and the drivers whose inputs follow
  the same rules.
- What a service or driver does when its setup fails, and what follows.
- The restart shapes, and which service uses which.
- The authority a supervisor holds to restart what it supervises.

The supervision of sessions, the processes a user starts through an interface, is specified in
[Session Supervision](session-supervision.md). Each supervisor's own mechanism (svcmgr's death
detection, decision tree, spawn primitives and recipe storage; devmgr's driver withdrawal;
procmgr's reaping) is specified in that component's documents, linked below. The recipe keys
(`restart`, `critical`, `shutdown_actuator`) are specified in
[`.svc` Service Definitions](../services/svcmgr/docs/service-definitions.md).

---

## Supervision Hierarchy

A supervisor observes a process's death and applies a policy to it: restart the process, continue
without it, or power the system off. Observing a death is not supervising it: procmgr observes the
death of every process it created, and reaps each one
([Process Lifecycle § Process Death](process-lifecycle.md#process-death)), but decides no restart
and no shutdown.

```
init            launches the bootstrap substrate, endows svcmgr, exits; supervises nothing, and
                halts the boot on a child's death during its bootstrap rounds (§ Core Set and
                System Death)
svcmgr          supervises devmgr and vfsd and every service it launches from a recipe (logd,
   │            timed, pwrmgr, crashd, ...), and records memmgr and procmgr
   ├── devmgr   observes each driver's death, withdraws a dead driver, restarts a served one
   ├── vfsd     observes each fs driver's death, restarts the driver of a mount below /
   └── sessiond supervises each session's leader and services, and the configuration reader
pwrmgr          observes the core set (svcmgr, memmgr, procmgr); powers the system off on a
                death of any of them
```

| Supervisor | Supervises | Observes death through | On death |
|---|---|---|---|
| svcmgr | devmgr, vfsd (endowed by init) | two death observers: one on the main thread, through the thread cap each endowment round delivers, and one on the address space, which the first terminal end of any thread, a fault or an exit, posts, through the process handle init endows, on which procmgr binds it on svcmgr's behalf | the service's recipe decides; both are `restart = never`, `critical = yes`, so its death powers the system off |
| svcmgr | memmgr, procmgr (endowed by init), as their records alone | none of its own: it binds their observers on the core-death queue for pwrmgr (§ Observing the Core Set), and reads their liveness through the thread cap and the Control-only address-space cap init endows | none: pwrmgr powers the system off |
| svcmgr | each service it launches, a `restart = never` one included | two death observers, bound before `START_PROCESS`: one on the main thread, through the thread cap procmgr's create reply returns, and one on the address space, which procmgr binds on the process handle (`BIND_DEATH_OBSERVER`) with a `POST` copy of a svcmgr death queue | the recipe's `restart` policy and budget, then `critical` ([Restart Protocol § Decision tree](../services/svcmgr/docs/restart-protocol.md#decision-tree)) |
| devmgr | drivers it spawns | a death observer bound on each driver's main thread, and one procmgr binds on its address space (`BIND_DEATH_OBSERVER`), which the first terminal end of any of its threads, a fault or an exit, posts | the driver is withdrawn and its DMA hold released once its device is quiesced, and a served driver that died of a fault or a kill is restarted ([devmgr responsibilities](../services/devmgr/docs/responsibilities.md#driver-restart)); the IOMMU driver is restarted beneath its units, and devmgr fails closed only when its death is an exit of its own, its restart budget is spent, or devmgr lacks what a restart needs ([devmgr responsibilities](../services/devmgr/docs/responsibilities.md#relationship-to-drivers); [Device Management § IOMMU Driver Restart](device-management.md#iommu-driver-restart)) |
| vfsd | fs drivers it spawns | a death queue per mount, bound on no thread, to whose relay (`CREATE_DEATH_RELAY`) procmgr posts the driver's end, whoever ends it, a terminal fault in any of its threads included | the driver of a mount below `/` is restarted on the same partition, within a per-mount budget, and once the budget is spent the mount is torn down and its path falls through to the root filesystem, or, for `/data/owners`, stays an empty directory; the root mount's driver's death ends vfsd, so the system shuts down ([Storage § Failure and Revocation Invariants](storage.md#failure-and-revocation-invariants); [vfsd namespace composition § Driver restart](../services/vfsd/docs/namespace-composition.md#driver-restart)) |
| sessiond | each session's leader and, through containment, every process the leader starts; each session's services; the configuration reader | procmgr's observation (`OBSERVE`) of the handle each create on the session-creator capability, or on the tree creator `TRUST_EXTEND` mints on it ([Session Supervision](session-supervision.md) § The machine scope), returns: the leader's and the view service's, and the configuration reader's | the session ends: procmgr destroys what is left of the leader's subtree, and sessiond restarts a server session within its profile's limit ([Session Supervision](session-supervision.md#sessiond)); a session service's death ends its session after the profile's grace; the configuration reader's death refuses the input it was reading ([Session Supervision](session-supervision.md#the-configuration-reader)) |
| pwrmgr | svcmgr, memmgr, procmgr | the core-death queue svcmgr binds their deaths to (§ Observing the Core Set) | power-off |

A `restart = never` service that svcmgr launches, rather than binds, is observed as every service
it launches: svcmgr logs its death, its clean exit included, with the line a restartable service's
death takes, and never restarts it
([Restart Protocol](../services/svcmgr/docs/restart-protocol.md#supervision-hierarchy)
§ Supervision hierarchy).

svcmgr binds both observers for every supervised service, so the policy above applies to the death
of any thread. A terminal fault or an exit in a thread other than the main thread of a service
(crashd, logd, devmgr and vfsd run worker threads) drives procmgr's teardown of the whole process.
That teardown revokes svcmgr's thread cap, and its stop of the main thread posts no death
([Process Lifecycle § Exit reason](process-lifecycle.md#exit-reason)), but the end is the address
space's first terminal end, so the address-space observer posts it. The end of a critical
service's worker thread therefore reaches the critical shutdown path, and of a restartable
service's its restart policy. A main-thread fault or exit that is the space's first terminal end
posts twice; svcmgr routes the first and drops the second ([Restart Protocol § Death
detection](../services/svcmgr/docs/restart-protocol.md#death-detection)).

devmgr also has procmgr bind an observer on each driver's address space ([procmgr IPC
Interface](../services/procmgr/docs/ipc-interface.md) § Label 25: `BIND_DEATH_OBSERVER`), so a
terminal fault or an exit in a driver's worker thread, which drives the same teardown, still reaches
devmgr, which withdraws the driver.

---

## Late-Launch Rule

init launches only the bootstrap substrate, the services that must run before svcmgr can read a
recipe: memmgr and procmgr, by raw syscalls; devmgr and vfsd, from boot modules through procmgr; and
svcmgr, from the root filesystem through procmgr. devmgr and vfsd start the drivers carried as boot
modules: those the root mount needs, which are part of the bootstrap closure ([Boot
Media](boot-media.md) § The Bootstrap Closure); devmgr starts the console's `serial` and
`framebuffer` drivers from the root filesystem. Every other top-level service MUST be
first-launched by svcmgr from its recipe, never by init, so that one recipe defines its first launch
and its restart, and the authority it receives is what that recipe grants. A new service adds a
recipe under `/system/config/svcmgr/services/`, not an init stage. The stage-by-stage bring-up is
specified in [Process Lifecycle § Userspace Boot Order](process-lifecycle.md#userspace-boot-order)
and [init Bootstrap Stages](../services/init/docs/bootstrap.md).

The rule governs top-level services. sessiond creates a session's own services (the view service)
and the configuration reader through its session-creator capability, or for a session with the
machine scope the tree creator `TRUST_EXTEND` mints on it, with no svcmgr recipe: a session's
profile names its services, each lives and dies with its session, and the reader lives for one read.
sessiond supervises each, and its authority is what sessiond's create gives it ([Session
Supervision](session-supervision.md) § A session's services, § The configuration reader).

---

## Core Set and System Death

memmgr, procmgr and svcmgr are the core set. None of them restarts, and the death of any of them is
system death: the system powers off, except for a death init sees before svcmgr's handover, which is
init's logged halt (below).

- **memmgr** holds every RAM frame and is the pager of nearly every process
  ([Fault Handling § Default System Pager](fault-handling.md#default-system-pager)).
- **procmgr** holds every process's kernel objects, death bindings, memmgr badge and DMA hold
  ([services/procmgr/README.md](../services/procmgr/README.md) § Process table and death queues).
- **svcmgr** holds the restart recipes and the persistent endpoint sources (§ Restart Authority).

None of the three can be rebuilt without the state it holds, and a restart that loses that state
leaves orphaned, unreapable processes and leaked frames. A fault in a core service is evidence that
its state is already corrupt. The cost is no availability across a core fault: the core's
correctness bounds the system's uptime. The policy stays in userspace: the kernel has no notion of
a critical thread.

The death of a core member belongs to the shutdown actuator, pwrmgr, alone, which powers the system
off on it at once (§ Observing the Core Set). svcmgr binds the death observers of the whole core
set on one event queue, the core-death queue: those of its own main thread and address space, and
those of memmgr's and procmgr's, through the thread cap and the Control-only address-space cap init
endows for each (§ Supervision Hierarchy). Each member posts the death of its main thread and the
first terminal end of any of its threads, so a terminal fault or an exit in another of their threads
(such as procmgr's reaper or request workers) is the service's death and powers the system off.
svcmgr routes no core death: the path of one is the kernel, the queue, pwrmgr, and the platform. The
recipes of memmgr and procmgr are `restart = never`, `critical = yes`, and a death of either that
svcmgr's resync finds is marked and left to pwrmgr ([Restart Protocol § Decision
tree](../services/svcmgr/docs/restart-protocol.md#decision-tree)).

A wedged memmgr is system death too. memmgr is the only pager, so a memmgr that is alive and serves
nothing hangs every process that faults, with no exit. memmgr waits on no service, so a wedge of it
is a thread that runs without end, in a loop with no exit or a deadlock of its spin locks, and at
memmgr's priority no lower level runs on that CPU, so no thread can be relied on to see it. The
kernel sees it: every memmgr thread runs under a run limit of 5000 timer ticks, 5 s of running with
no blocking syscall or yield between
([core/kernel/docs/scheduler.md § Run Limit](../core/kernel/docs/scheduler.md#run-limit)), set
before each thread's loop starts
([services/memmgr/docs/memory-pool.md §
Concurrency](../services/memmgr/docs/memory-pool.md#concurrency)). A thread that passes it takes a
run-limit fault, which no handler resolves, and its end is memmgr's death, which powers the system
off as any other. memmgr's stretches between two blocking syscalls are each bounded, and stay well
under the limit ([limits.md § memmgr](limits.md#memmgr)). The cost is a false positive: a
memmgr thread that spins for 5 s on a lock whose holder's vCPU the host stalls that long is
faulted, and the system powers off.

devmgr and vfsd are `restart = never`, `critical = yes`, and are not in the core set; neither
restarts, by design (§ Fatal Services). The death of either, of its main thread or of any worker
thread, is system death through the same graceful shutdown, by its recipe, not by membership of the
core set (§ Supervision Hierarchy). svcmgr calls both before its reconciliation records them, and
checks the liveness of each before each step that calls it and after each call that fails. A devmgr
death it finds is recorded at reconciliation and routed then. svcmgr reads its recipes through vfsd,
so a vfsd death before reconciliation leaves it no recipe and no shutdown actuator: it routes the
death as system death, which with no actuator is the logged degraded state ([Restart Protocol §
Death detection](../services/svcmgr/docs/restart-protocol.md#death-detection)). A server that dies
after the check, while svcmgr's next call to it waits unreceived, fails that call: svcmgr and init
hold no capability with the Receive right on the server's endpoints, so once the server's process is
torn down none is left, and the kernel releases the call with `NoReceiver` ([IPC Design §
Endpoints](ipc-design.md#endpoints)); the liveness check after the failed call routes the death.

The root filesystem's driver and the driver of the disk under it never restart, and the root is not
remounted in a running system ([Boot Media](boot-media.md) § Bootstrap-Only Boot Copies). The loss
of either is system death through vfsd: the death of the root mount's driver, or the loss of its
disk (devmgr withdraws the disk when its driver dies or the device is removed), ends vfsd, whose
death svcmgr routes to the graceful shutdown above ([Storage § Failure and Revocation
Invariants](storage.md#failure-and-revocation-invariants)). The inputs of every filesystem driver
that can serve the root therefore follow the four rules of a fatal service
(§ Filesystem Drivers That Can Serve the Root), and so do those of every block driver that can serve
the root's disk (§ Block Drivers That Can Serve the Root's Disk).

Both drivers are nodes of the system reserve, so a pressure episode does not end the system through
them, and every process a reserve service's restart reads its binary through is a reserve node:
devmgr creates the disk's driver in the reserve and vfsd the root mount's driver, which keeps what
its clients make it store on a sub-node outside the reserve ([memmgr Memory
Pool](../services/memmgr/docs/memory-pool.md) § Distribution policy, **System reserve**). A
restart's walk to its binary takes no new memory of that driver, since the first start walked the
same path on the driver's service endpoint, which keeps a node while its entry exists, so a reserve
service's restart depends on no memory outside the reserve. It still depends on two things of that
driver. The first is free capability slots: while memory is critical the driver refuses a request on
a session's endpoint that would leave fewer than reading one binary takes, so no session spends
them, but the other system services, whose opens come in on the same service endpoint, can, within
that endpoint's share ([Resource Limits](limits.md) § fs-fat). A read refused so is a binary not
read, which the launch retry makes again (§ Restart Authority). The second is the page cache, which
other clients' reads can fill with their own files' pages. No client holds a page of it, so the read
takes one back and is only slower; it is refused only when the driver holds no page it can reuse.
The restart waits first for procmgr to have reclaimed the last instance, which the same retry
outlasts ([Restart
Protocol](../services/svcmgr/docs/restart-protocol.md#decision-tree)). A first launch has no such
walk behind it: while memory is critical, the driver refuses the walk of a path no live endpoint has
reached by a walk, create or rename, when it takes a new page (`walk error=out-of-memory`), and
neither the launch retry nor the memory wait takes a first launch so refused, so a reserve service
svcmgr first launches then is given up, logged `launch failed: <name>` ([Restart Protocol § Decision
tree](../services/svcmgr/docs/restart-protocol.md#decision-tree)).

The path from a core or critical death to power-off MUST NOT depend on the service that died.
`cargo xtask test shutdown` kills memmgr, procmgr (a request worker, and its reaper thread),
svcmgr, devmgr, vfsd and logd (until svcmgr's restart budget for it is spent), one boot each, by a
terminal fault made from outside the guest, wedges memmgr in a loop with no exit and in a deadlock
of its ledger lock, and checks that the system powers off, after a wedge no sooner than its run
limit allows, on both architectures ([Testing § Core death](testing.md#core-death-shutdown-case)).
It kills devmgr and vfsd once svcmgr has reconciled its recipes, and logd from the stub's first
attach to it, which can fall before logd asks svcmgr for its bootstrap round. svcmgr does not wait
for good on a service that dies after its start and before that request: its wait for the request
ends at the death, which it routes by the service's restart policy, on the first launch and on a
restart alike, and it goes on with its reconciliation or its supervision ([Restart Protocol § Death
detection](../services/svcmgr/docs/restart-protocol.md#death-detection)). For a core death the path
holds the requirement by construction. pwrmgr is pinned: svcmgr creates the shutdown actuator with
`CREATE_PINNED`, so no page of it is demand-paged on memmgr or evicted by it ([Fault Handling §
Default System Pager](fault-handling.md#default-system-pager)). Its power-off on an entry of the
core-death queue allocates nothing and logs nothing, and the one service it calls is logd's flush
barrier, for at most logd's stall bound of 1 s, whose failure or silence only ends that wait ([logd
IPC interface § Flush barrier](../services/logd/docs/ipc-interface.md#flush-barrier)). The power-off
itself is on riscv64 the SBI SRST call, on x86-64 a write of the S5 sleep type from pwrmgr itself to
the register acpid's `SLEEP` writes, `PM1a_CNT` or, on a hardware-reduced platform,
`SLEEP_CONTROL_REG`, which acpid hands it at its start with the `SLP_TYPa`
(`acpid_labels::QUERY_SLEEP`); a port is bound to pwrmgr's main thread then, and a memory register's
page mapped, so the write takes no fault. An allocation guard that fails every allocation of the
thread running the power-off makes the property checkable: an allocation there ends pwrmgr and no
power-off follows, which the test above detects, since it kills memmgr and procmgr once pwrmgr has
logged `core-death power-off armed`. No QEMU machine boots the system on a hardware-reduced x86-64
platform, and no route kills a core member on real hardware, since no core service carries a hook
that could make it die; there the write is covered by host tests and the boot by a hardware
procedure ([testing.md § Hardware-reduced power-off](testing.md#hardware-reduced-power-off)). On
x86-64 that power-off runs no `\_PTS(5)`. A requested shutdown, and the death of a critical service
outside the core set, still take svcmgr's graceful shutdown through pwrmgr and acpid's `SLEEP(5)`,
with `\_PTS`, whose path depends on no dead pager. Until pwrmgr holds its power-off (while acpid has
not yet answered it at pwrmgr's start, or on a platform with neither register), a core death takes
pwrmgr's ordinary shutdown, the path a `SHUTDOWN` request takes; and on a power-off that does not
take effect pwrmgr logs the death and takes that path too.

Before svcmgr's handover no supervisor runs, and init is the one process placed to see a death: it
serves the bootstrap rounds of memmgr, procmgr, devmgr, vfsd and svcmgr, and reads the child's main
thread while it waits for each request ([init Bootstrap Stages § A death during the
bootstrap](../services/init/docs/bootstrap.md#a-death-during-the-bootstrap)). A death init sees
there is system death, and before the handover system death is a logged halt, not a power-off:
init logs `FATAL: <service> died in bootstrap, exit reason 0x<reason>`, serves
nothing more and its main thread exits, and the system stays up, halted, until an operator or a
watchdog acts. No power-off is reachable there on x86-64: S5 needs the `\_S5_` sleep value, which
only acpid evaluates, and acpid is a driver launched after the handover. One halt on both
architectures keeps the window to the rule every other bootstrap failure of init follows. The
halted system keeps the FATAL line on the serial console, which init-logd writes until real-logd
takes over, and a test boot fails at that line, which the `FATAL:` marker of the run's fail
pattern matches, rather than at its deadline. init reads only the child whose request it waits for:
a core death outside that wait, memmgr's or procmgr's after its own rounds, is not seen, and init's
next call that reaches the dead service waits for good (#1185), so the boot hangs with no line.

---

## Fatal Services

memmgr, procmgr, svcmgr, devmgr and vfsd are the fatal services: none of them restarts, and the
death of any of them is system death (§ Core Set and System Death). devmgr and vfsd are outside the
core set, and are fatal by design for the reason its members are: each holds state that a fresh
instance cannot rebuild, and authority from init that svcmgr cannot mint (§ Restart Authority).

- devmgr holds the per-device capabilities it delegates to each driver and the release token of
  each driver's DMA hold, and keeps quarantined, on the driver's record, the frames a device that
  could not be quiesced may still reach ([Device Management §
  DMA-Safe Teardown](device-management.md#dma-safe-teardown)). A fresh devmgr would hold none of
  them, and a frame whose hold ended with devmgr could return to the pool while a device can still
  write it.
- vfsd holds every mount: the root mount, which is not remounted in a running system, and for each
  fs driver the two halves of its service endpoint, the receive half and the clients' half, the
  grant capability of the partition it registered for the mount, and the mount's restart budget; it
  mints the mount's capabilities its clients hold from the clients' half.

The system's availability rests on what reaches a fatal service, not on a restart: an input that
panics, hangs or exhausts a fatal service is a denial of service of the whole system. The inputs of
a fatal service therefore follow the four rules below, and a parser whose input no fatal service
should take runs in a restartable process: the enumeration of USB devices, whose descriptors a
device on a hot-pluggable bus chooses, is design intent of that shape (#1985), and devmgr parses no
USB descriptor.

A process is less-trusted to a fatal service when it is not a fatal service: every driver and fs
driver, every service svcmgr launches, and every program. The fatal services trust one another as
each trusts itself, so the rules bind no call from one to another. Less-trusted input is what a
less-trusted process chooses (a request, a reply, the capabilities either carries, and memory it
lends or can still write) and the blocks of a disk, which the storage writer chooses ([Threat Model
§ Disk Images](threat-model.md#disk-images)).

1. **Decoders.** Every decoder of less-trusted input in a fatal service, the code that turns the
   input's words or bytes into the values the service acts on, MUST carry a property, a fuzz target
   that drives it, and proof harnesses, laid out as [Testing § Fuzzing](testing.md#fuzzing) and
   [§ Bounded verification](testing.md#bounded-verification) describe.
2. **Waits.** Every wait of a fatal service on a less-trusted server MUST be bounded in time, a
   server whose endpoint or file capability a client supplied included: a call carries a timeout,
   a wait for the server's reply or signal ends at a deadline, and the service's retries of it end
   within a bound. The service handles an expired wait as the server's failure, and the waiting
   thread goes on to its other work. The receive on a fatal service's own endpoints, which any
   client's request ends, is no such wait.
3. **Per-client resources.** Every resource a fatal service holds or creates on a less-trusted
   client's behalf (a capability slot, heap, a table entry, a frame, a pending operation) MUST be
   bounded so that no client exhausts it for the service or for its other clients: by a bound
   counted against the client its badge identifies
   ([Capability Model § Badges](capability-model.md#badges)), beneath a total the service can hold.
   The service refuses a request past either bound with an error to its client, and serves its
   other clients as before.
4. **Replies.** A fatal service MUST decode a reply from a less-trusted server, its label, its data
   words and its count of capabilities, under rule 1 before it acts on any part of it. It handles a
   reply the decoder refuses as the server's failure, as it does an expired wait.

[Threat Model § IPC Handlers](threat-model.md#ipc-handlers) lists the code that meets each rule. A
call or a per-client resource of a fatal service that this list does not cover breaks the rule.

### Filesystem Drivers That Can Serve the Root

The driver of the root filesystem is no fatal service, and the fatal services treat it as
less-trusted, but it never restarts and its death ends vfsd, which is system death (§ Core Set and
System Death). An input that panics, hangs or exhausts it is the same denial of service of the whole
system, so the four rules above bind the inputs of every filesystem driver that can serve the root.

A filesystem driver can serve the root when a boot bundle can carry it as the root filesystem's
driver, since vfsd starts the root mount's driver from the bundle alone
([Boot Media § The Bootstrap Closure](boot-media.md#the-bootstrap-closure)). That is `fatfs` alone
today. Design intent adds the driver of a root on a storage pool (#2012) and any later driver whose
declaration lets vfsd choose it for the root (#884). The rules bind the driver's binary, not the
mount, so an instance that serves another mount follows them too.

Less-trusted to such a driver is every process but the fatal services: each holder of a capability
on its endpoints, the block driver, or a block service above it, that its transfers reach, and logd,
which takes its log messages. The blocks of its volume are less-trusted input as well, whoever
serves them.

1. **Decoders.** Rule 1 binds the decoder of each structure the driver reads from its volume, of
   each request it serves, and of each reply it takes.
2. **Waits.** Rule 2 binds every block request, every wait for the block driver to make a region
   ready, every log message, and any call or wait on a client. The driver answers the request whose
   wait expired with an error and serves the next. An expired transfer can still reach the buffer it
   named, so the driver uses that buffer for nothing else until the transfer can no longer do so.
3. **Per-client resources.** Rule 3 binds what the driver holds for a client's sessions, opens, lent
   pages and nodes: their records, their capability slots, and every kernel object made for them.
   The endpoint a request came in on identifies the client: vfsd makes one for each of its sessions,
   and the driver's service endpoint, which the services outside a session share, is one more
   client. A node capability's badge identifies none, since it names the node and its rights alone.
   A page charged to a budget node the client names is bounded by that node's max; what the driver
   pays itself needs a count against the client's endpoint, beneath a total.
4. **Replies.** Rule 4 binds the replies of the block driver or block service, logd's answer to a
   log message, and the reply of any client the driver calls.

The proof harnesses rule 1 requires have a review point for the decoders of filesystem drivers. If
writing and keeping the proofs materially slows development, the requirement of proof harnesses is
dropped for these decoders, here and in [Testing § Fuzzing](testing.md#fuzzing), Parser rule; the
property and the fuzz target stay required. Until then the requirement holds. #149 records when the
review is held, and its outcome.

[Threat Model § Disk Images](threat-model.md#disk-images) lists the code of `fatfs` that meets each
rule, and the rules `fatfs` does not meet.

### Block Drivers That Can Serve the Root's Disk

The driver of the root filesystem's disk is no fatal service either, and the fatal services treat it
as less-trusted, but it never restarts and its death ends vfsd, which is system death (§ Core Set
and System Death). The four rules above therefore bind the inputs of every block driver that can
serve the root's disk.

A block driver can serve the root's disk when a boot bundle can carry it as the driver of the root
filesystem's disk, since devmgr starts that driver from the bundle, before the root is mounted
([Boot Media § The Bootstrap Closure](boot-media.md#the-bootstrap-closure)). That is `virtio-blk`
alone today. Design intent adds the drivers of the other disks a root can lie on (#1978), and any
block service stacked on such a driver that the root filesystem's transfers pass through. The rules
bind the driver's binary, not the disk, so an instance that serves another disk follows them too.

A service that no transfer of the root passes through, and that restarts, is not in the set. The
block-layer service is design intent of that shape (#1957): it finds the disks and has their
partitions granted, and a filesystem driver's transfers go to the block driver without it. It is a
less-trusted client of the block driver.

Less-trusted to such a driver is every process but the fatal services: each holder of a capability
on its endpoints, logd, which takes its log messages, and, for a stacked block service, the block
server below it. The device of a driver that holds one is less-trusted as well: what the device
writes into memory, and what its registers read.

1. **Decoders.** Rule 1 binds the decoder of each request the driver serves, of what the request's
   words and capabilities name (a region, a run of blocks, a partition's range, lent memory), of
   each value it takes from the device, and of each reply it takes.
2. **Waits.** Rule 2 binds every request to the device, every wait for one of its registers to
   change, a reset's among them, every log message, and any call or wait on a client. For a stacked
   block service it binds every request to the block server below, and every wait for that server to
   make a region ready. A request whose wait expired can still reach the memory it named. A driver
   that holds the device therefore ends the device's access before it answers the request with an
   error, and when it cannot, it ends itself without answering. A driver that has reset its device
   so may answer every later transfer with an error. A stacked block service holds no device to
   reset: it goes on to its other requests, uses that memory for nothing else, and answers the
   expired request with an error only once the transfer can no longer reach the memory. Until then
   the root filesystem's driver is not held, since rule 2 bounds its own wait for the answer.
3. **Per-client resources.** Rule 3 binds what the driver holds for a client's partition grants and
   registered regions: their records, their capability slots, the kernel objects made for them, and
   the device's mappings. It binds the driver's turns too, since a client whose waiting requests are
   always served first hangs every other. The holder of one partition grant is one client, and the
   holder of a whole-disk capability another.
4. **Replies.** Rule 4 binds logd's answer to a log message, the reply of any client the driver
   calls, and, for a stacked block service, the replies of the block server below it.

[Threat Model § Devices](threat-model.md#devices) lists the code of `virtio-blk` that meets each
rule, and the rules `virtio-blk` does not meet.

---

## Setup Failure

A setup failure (a capability a process needs not delivered, an object it needs not created) never
waits for a change: nothing repairs it, and a thread that waits by yielding in a loop in the RT
class (levels 21–30) holds its CPU from every lower level ([Scheduler § Scheduling
Classes](../core/kernel/docs/scheduler.md#scheduling-classes)), so on a one-CPU machine nothing
below it runs again, logd included. virtio-rng and virtio-input, and a VirtIO driver whose ring or
buffer cannot be mapped for its device (`virtio_core::dma::map_or_exit`), log the reason and end the
whole process with the voluntary exit code `EXIT_SETUP_FAILED` (`0x0F11`) through
`ipc::setup_failure::exit`, which is `SYS_ASPACE_EXIT` from whichever thread fails, so a thread
already started ends with the rest. devmgr, vfsd, sessiond, fatfs, virtio-blk and the IOMMU drivers,
whose lines a log sender thread sends, log the reason and end with the same code through
`std::process::exit`, which drains the sender first; so do cmos-rtc, goldfish-rtc and tpm from the
start of their power thread on, which starts their sender. The line comes first, at the level [logd
IPC interface § Levels](../services/logd/docs/ipc-interface.md#levels) gives a fatal line, since the
exit cannot log. A process that ends is one its supervisor can act on, and its end releases its
endpoints' last Receive right, so a call to it fails `NoReceiver` instead of waiting unreceived (§
Core Set and System Death). init's own setup failures end in its logged halt, and svcmgr's by a
fault (a privileged halt instruction from user mode, `halt_loop` in `services/svcmgr/src/main.rs`),
which comes before it starts its log sender, so the line is sent first.

The code is voluntary, so a supervisor restarts the process for it only where its policy restarts
a clean exit: devmgr restarts no driver that exited ([devmgr § Driver
Restart](../services/devmgr/docs/responsibilities.md#driver-restart)), apart from an IOMMU driver
that fails its setup in a restart or after a sleep (below), and svcmgr restarts no voluntary exit
of a `restart = never` or `restart = on_failure` service, but restarts a `restart = always` one,
into the same failure, until its restart budget is spent, and then routes it as a permanent death
([Restart Protocol § Decision
tree](../services/svcmgr/docs/restart-protocol.md#decision-tree)). What follows the exit depends on
who observes the process:

- **A driver**: devmgr takes the death from its death queues, withdraws the device and leaves it
  without a driver, logged, as it does any driver that dies before its batch settles, and does not
  restart it.
- **An IOMMU driver**: devmgr sees that the instance did not report ready, and does not read its
  exit code. At boot it starts no other and withdraws no device: DMA runs unconfined, or, where the
  boot-time policy requires confinement, every DMA-capable device is refused. In a restart, or
  after a sleep, the next attempt follows within the restart budget
  ([device-management.md](device-management.md#iommu-driver-restart) § IOMMU Driver Restart).
- **devmgr**: every setup failure of devmgr comes before its registry serves, so before the
  handover, and no supervisor reads it. A failure before its bootstrap rounds end is a death init
  sees, which init logs as `FATAL: devmgr died in bootstrap, exit reason 0xf11` before its logged
  halt (§ Core Set and System Death). After its rounds, init reads devmgr no more, and the first
  call that reaches devmgr's registry is init's own request of the block class for vfsd, before
  vfsd starts: it fails, init logs `vfsd: devmgr refused the block class SEND` and destroys vfsd
  unstarted, and its `GET_SYSTEM_ROOT_CAP` to vfsd then fails, which init logs as
  `FATAL: GET_SYSTEM_ROOT_CAP from vfsd failed` before the same halt
  ([init Bootstrap Stages](../services/init/docs/bootstrap.md)). After the handover devmgr runs no
  setup path: its death then, of any cause, is svcmgr's to route, and devmgr's recipe
  (`restart = never`, `critical = yes`) makes it system death through the graceful shutdown,
  whatever its exit code.
- **vfsd**: every setup failure of vfsd comes before it serves init, so before the handover. init's
  `GET_SYSTEM_ROOT_CAP` fails `NoReceiver`, and init logs the FATAL line above and halts.
- **init** has no supervisor. Its own setup failure in the Handover stage, svcmgr's bootstrap
  endpoint not created or svcmgr's create failed, is the logged halt of § Core Set and System
  Death: init logs the reason at the emergency level and its main thread exits, while init-logd
  keeps writing the serial console. An address-space exit would end nothing more.

---

## Restart Shapes

A supervised service outside the core set restarts in one of two shapes, chosen by what its clients'
capabilities name, or its recipe states why its loss is critical.

- **Persistent endpoint.** The endpoint's holder keeps the endpoint's original for the system's life
  and gives each instance a fresh RECV derived from it. Clients' SENDs are derived from the same
  original, so they survive the death and reach the next instance with no re-resolution. It fits a
  service whose badges carry the caller's identity or authority and name no state held in the dead
  instance.
- **Revoke and re-resolve.** The supervisor keeps the dead instance's endpoint original and revokes
  it, which invalidates every capability derived from it
  ([Capability Model § Revocation](capability-model.md#revocation)), so a client's stale capability
  fails closed. It starts a fresh instance, and clients resolve the service again through the
  supervisor. It fits a stateful session service, whose badges name server-side state (an open node,
  a driver session) that a fresh instance cannot honour.
- **No restart.** The fatal services: the core set, devmgr and vfsd (§ Fatal Services).

| Service | Supervisor | Shape |
|---|---|---|
| memmgr, procmgr, svcmgr | none restarts them | no restart: core set |
| devmgr, vfsd | svcmgr | no restart: `critical = yes`, fatal services outside the core set (§ Fatal Services) |
| timed, pwrmgr | svcmgr | persistent endpoint, held by svcmgr |
| logd | svcmgr | persistent endpoint (the master log endpoint), held by svcmgr ([Restart Protocol § Supervision hierarchy](../services/svcmgr/docs/restart-protocol.md#supervision-hierarchy)) |
| crashd | svcmgr | persistent endpoint (procmgr's crash endpoint), held by procmgr, which declines faults while no crash service is registered and hands the endpoint to the restarted crashd when it registers ([crashd Operation § Startup](../services/crashd/docs/operation.md#startup)) |
| drivers | devmgr | revoke and re-resolve, at the class's next ordinal, within a per-record budget ([devmgr responsibilities](../services/devmgr/docs/responsibilities.md#driver-restart); [restart-budget](../shared/restart-budget/README.md)); a driver's create procmgr refuses with an error a later create can outlive, a start's or a restart's, is retried within a bound of its own, the budget charged nothing ([devmgr responsibilities](../services/devmgr/docs/responsibilities.md#create-retry)); the IOMMU driver restarts beneath its units, not by revoke and re-resolve ([Device Management § IOMMU Driver Restart](device-management.md#iommu-driver-restart)); the driver of the root filesystem's disk never restarts (§ Core Set and System Death) |
| server sessions | sessiond | either shape, by the profile's `endpoint_restart`: persistent endpoint (`keep`, the default), sessiond holding each endpoint the profile declares across its sessions and handing each session's leader a fresh RECV; or revoke and re-resolve (`revoke`), sessiond revoking the originals at each end of the profile's session, making fresh ones for the next, and each client resolving the endpoint again on the resolver it holds; in both, the originals are revoked when the profile's restart limit is spent ([Session Supervision § Per-session endpoints](session-supervision.md#per-session-endpoints)) |
| fs drivers | vfsd | revoke and re-resolve, at the same mount path, within a per-mount budget ([vfsd namespace composition § Driver restart](../services/vfsd/docs/namespace-composition.md#driver-restart); [restart-budget](../shared/restart-budget/README.md)); the root filesystem's driver never restarts (§ Core Set and System Death) |

A launch svcmgr makes, a first launch or a restart, whose create failed because the service's
binary was not read, the file server having stalled or failed the read, is made again within a bound
of its own, the restart budget charged nothing, and a first launch that seeds a name of a provider
waiting so is held until that provider has launched or its retries are given up ([Restart Protocol §
Launch retry](../services/svcmgr/docs/restart-protocol.md#launch-retry)). A stall of the root
filesystem shorter than the bound so costs no service its launch.

---

## Restart Authority

A supervisor holds, for the system's life, what a restart of each service it supervises needs, so
that no restart depends on the dead instance or on a process that has exited. No supervisor holds
process-creation authority: every restart creates the new instance through procmgr
([Architecture Overview § Userspace Services](architecture.md#userspace-services)).

svcmgr holds:

- each launched service's recipe, recorded at reconciliation, and the universal root capability it
  walks the recipe's binary path from on every launch
  ([Restart Protocol § Recipe storage](../services/svcmgr/docs/restart-protocol.md#recipe-storage));
- the original of each provider's service endpoint, and of sessiond's shutdown endpoint, which it
  creates on the provider's first launch, or, for a provider a seed cycle seeds ahead of its launch,
  before the reconciliation launches any recipe, deleting them when that first launch is given up
  ([svcmgr Service Definitions §
  Reconciliation](../services/svcmgr/docs/service-definitions.md#reconciliation));
- the master log endpoint source and a source on procmgr's endpoint, from which it mints each logd
  instance's caps and each `debug_authority` service's debug authority, and the `EntropyControl`
  source, from which it derives the `entropy_authority` service's copy, and, while a recipe it keeps
  sets `pmu_authority`, the `PmuControl` source, from which it derives that service's copy (it
  deletes the source once the recipes are read when none sets the key)
  ([svcmgr IPC Interface](../services/svcmgr/docs/ipc-interface.md) § Handover endowment);
- the devmgr registry source and the published names, from which it re-resolves a restarted
  service's seeds;
- a death observer on each supervised service's main thread.

svcmgr holds no authority to recreate the substrate init launched. memmgr and procmgr were built by
init's raw syscalls from boot modules, and devmgr and vfsd received firmware authority and tokened
capabilities from init that svcmgr cannot mint ([init Bootstrap
Stages](../services/init/docs/bootstrap.md#per-stage-authority-transfers)), which is one reason
neither restarts (§ Fatal Services).

devmgr holds the per-device capabilities it delegates to each driver and the release token of each
driver's DMA hold, the IOMMU driver's included
([Device Management § DMA-Safe Teardown](device-management.md#dma-safe-teardown)).
vfsd keeps the two halves of each fs driver's service endpoint, from one of which it mints the
mount's caps, the grant cap of the partition it registered for the instance, which cuts the
instance off, and the mount's restart budget; it starts each restarted driver from its installed
path on the root filesystem, through vfsd's own system-root cap (vfsd
[namespace composition § Driver restart](../services/vfsd/docs/namespace-composition.md#driver-restart)).

---

## Observing the Core Set

The mechanism uses existing kernel surfaces.

svcmgr creates one event queue at startup, the core-death queue, with room for an entry from each
observer, and binds six death observers on it, two for each member of the core set: one on its own
main thread (`SYS_CAP_BIND_DEATH`, through `ProcessInfo.self_thread_cap`) and one on its
own address space (the same call, through `ProcessInfo.self_aspace_cap`), which the
first terminal end of any svcmgr thread posts to; and the same two on memmgr and on procmgr,
through the thread cap and the Control-only address-space cap init endows for each in its
`SUBSTRATE` round, before svcmgr's reconciliation. Each binding carries its member's correlator
(`ipc::pwrmgr_labels::CORE_DEATH_SVCMGR`, `CORE_DEATH_MEMMGR`, `CORE_DEATH_PROCMGR`), the
address-space one with `ipc::pwrmgr_labels::CORE_DEATH_ADDRESS_SPACE` ORed in, so an entry says
which end it is. svcmgr keeps
the queue's original and delivers a derivation carrying only the receive right to the shutdown
actuator, pwrmgr, in the bootstrap round of each of its launches
([`shutdown_actuator`](../services/svcmgr/docs/service-definitions.md#shutdown_actuator)). pwrmgr's
main thread, which serves no request, waits on that queue beside the notification of a failed wake,
in one wait set, while threads of their own serve its endpoint; an entry on it is a core death, and
pwrmgr powers the platform off at once (§ Core Set and System Death;
[services/pwrmgr/README.md](../services/pwrmgr/README.md#responsibilities)). A queue svcmgr cannot
create, an observer it cannot bind, or a wait set pwrmgr cannot make, is logged at error level, and
the deaths it would carry then go unobserved; svcmgr keeps the queue when one of its binds holds.

svcmgr binds the observers because every bind needs Control on the observed object ([Syscall
Interface Specification](../core/kernel/docs/syscalls.md) § `SYS_CAP_BIND_DEATH` (47)), and Control
on a thread carries writes to its registers and to the memory of its address space ([Capability
Model § Thread](capability-model.md#thread)): a capability pwrmgr could bind with would give pwrmgr
all of that member's authority. The receive right gives pwrmgr only the death entries.

The bindings are on the members' own threads and address spaces, so they survive every pwrmgr
restart, and each pwrmgr instance receives a fresh derivation of the same queue. An entry posted
while pwrmgr is down waits in the queue, but with a core member dead nothing restarts pwrmgr: a
pwrmgr that is down when a core member dies leaves that death unobserved.

---

## Design Intent

Each item below is specified above or in the document it names, and is not yet implemented:

- procmgr tears down the processes a dead pager other than memmgr served: #229.
- The enumeration of USB devices runs in a restartable process, and devmgr parses no USB
  descriptor: #1985.
- `fatfs` meets the four rules in full, where [Threat Model § Disk
  Images](threat-model.md#disk-images) lists a gap: #2880.
- A driver other than `fatfs` serves the root: #884 and #2012.
- `virtio-blk` meets the four rules in full, where [Threat Model § Devices](threat-model.md#devices)
  lists a gap: #2900 and #2901.
- A block driver other than `virtio-blk` serves the root's disk: #1978. The block-layer service runs
  between the block drivers and vfsd: #1957.

---

## Summarized By

[Architecture Overview](architecture.md), [Boot Media](boot-media.md),
[Process Lifecycle](process-lifecycle.md),
[Session Supervision](session-supervision.md), [Threat Model](threat-model.md),
[services/drivers/README.md](../services/drivers/README.md),
[Driver Model](../services/drivers/docs/driver-model.md),
[services/fs/README.md](../services/fs/README.md),
[Adding a Filesystem](../services/fs/docs/adding-a-filesystem.md),
[services/procmgr/README.md](../services/procmgr/README.md),
[services/pwrmgr/README.md](../services/pwrmgr/README.md),
[services/svcmgr/README.md](../services/svcmgr/README.md),
[Restart Protocol](../services/svcmgr/docs/restart-protocol.md)
