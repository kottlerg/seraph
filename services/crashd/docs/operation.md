# crashd Operation

How crashd registers as the crash service, handles each fault, holds a fault declined for want of
memory, writes a core of a process its policy names, writes a live core of a running process on
request, bounds that handling, and what it cannot report.

---

## Startup

1. crashd declares itself undebuggable to procmgr (`DECLARE_NO_DEBUG`), so no debug-authority
   holder stops it and its own threads are not bound to the endpoint it receives on.
2. Its bootstrap round delivers five caps: the `RECV` on its live-core endpoint, which its recipe's
   `provides = crashd.core:client+live-core:grant` has svcmgr create ([Live Core](#live-core)); the
   three seeds of its recipe's `seed = logd.flush memmgr.hold devmgr.phase`, a
   `LOG_FLUSH_AUTHORITY`-badged `SEND` on logd's master log endpoint that carries logd's flush
   barrier and no other authority ([logd IPC
   interface](../../logd/docs/ipc-interface.md#flush-barrier) § Flush barrier), which step 6 of
   [Per Fault](#per-fault) waits on, and a `HOLD_AUTHORITY`-badged `SEND` on memmgr's endpoint that
   carries the registration of the [Hold](#hold) and nothing else past what every process may ask,
   and a `PHASE_QUERY`-badged `SEND` on devmgr's registry, which answers only whether a system
   sleep holds the disks ([Bounds](#bounds)); and a `DEBUG_AUTHORITY`-badged `SEND|GRANT` on
   procmgr, which its recipe's `debug_authority = yes` has svcmgr mint ([`.svc` Service
   Definitions](../../svcmgr/docs/service-definitions.md) § `provides`, § `seed`, §
   `debug_authority`). Without the authority it reports nothing and exits; without the endpoint it
   logs a warning and writes no live core; without the first seed it declines each fault without
   waiting for the log, without the second it holds none, and without the third a sleep longer than
   a core's bound cuts the core off.
3. It reads its core-dump policy from the `CORE_DUMP` entry of its environment and logs it
   ([Core Dump](#core-dump)), the core directory's budget from `CORE_DIR_BYTES`, a number of bytes
   at most `CORE_DIR_BYTES_MAX`, logging a warning when it cuts one to that or one does not parse,
   which then gives `CORE_DIR_BYTES_MAX` ([core-format.md](core-format.md) § Directory), and its
   stall from `CRASHD_OOM_STALL_MS` ([Hold](#hold)).
4. It sends `REGISTER_CRASH_SERVICE` with a copy of its own procmgr cap, and receives a `RECV` cap
   on procmgr's crash endpoint, which every process procmgr creates has its exception class bound
   to ([procmgr IPC Interface](../../procmgr/docs/ipc-interface.md) § Crash Endpoint and Debug
   Authority).
5. With a stall set, it makes its hold endpoints and wait set, registers with memmgr and touches its
   stack and heap ([Hold](#hold)), and logs `fault hold on, deadline_ms=<stall>`. It logs `reporting
   crashes` and receives faults, and live-core requests, one at a time from a wait set of its
   endpoints.

When crashd dies, procmgr declines the faults on the endpoint until a respawned crashd registers.
What becomes of the faults it held is in [Hold](#hold).

---

## Per Fault

The fault message carries the badge the faulting thread's exception class is bound under, the
fault's kind and words, and the instruction pointer. The badge names the thread: the process badge
names its main thread (or a thread that never registered, which kept its spawner's binding or, when
that was a debugger's, was bound back under the process badge at its refused registration), and a
thread crash badge the registered thread procmgr bound under it
([procmgr IPC Interface](../../procmgr/docs/ipc-interface.md) § Crash Endpoint and Debug
Authority). crashd:

1. sends `ATTACH_PROCESS` for the badge, which returns the Thread caps of the process's threads
   from the first, its main thread, then each registered one, at most four a reply; the image's
   load bias and text bounds; the process badge; and the index of the thread the badge names;
2. takes the named thread's cap, from that reply, or from a second attach whose page starts at the
   index when the index lies past the first page, and reads its registers. The read succeeds for a
   thread that is not running, and crashd takes the thread as the faulting one when it reads as held
   at a fault (`THREAD_REGS_FAULT`) and its instruction pointer is the message's; the check catches
   a thread that never registered, whose spawner's badge named another thread. The block's `thread`
   is then `main` or `spawned`, and the block carries the registers and the stack walk; otherwise it
   is `unidentified`. Another thread of the process blocked on a fault at the same instruction,
   whose fault some other handler holds, is not taken for the faulting one: its badge is not the
   message's;
3. reads the bytes at the instruction pointer through the same cap, since every thread of the
   process shares its address space, and asks procmgr, through its debug authority, for the crash
   report's `SEND` on the process's log source
   ([procmgr IPC Interface](../../procmgr/docs/ipc-interface.md) § Label 63: `CRASH_REPORTER`),
   under the report's bound;
4. takes a token of logd's flush barrier, a mark of the logd instance that serves
   (`ipc::log_flush::mark`), then logs the block ([block-format.md](block-format.md)) on that
   `SEND`, so logd keeps it in the crash report's slot under the process's origin, stopping at the
   first line logd does not take within the report's bound ([Bounds](#bounds)), which includes a
   line logd refuses because the process has ended meanwhile, by another thread's exit; the lines
   from that one on follow the decline (step 9). Without the `SEND` the lines go on crashd's own log
   cap;
5. when its policy names the process ([Core Dump](#core-dump)), asks logd for the owner of the
   crash report's origin on the `SEND` (`CRASH_ORIGIN`), which names the core
   ([core-format.md](core-format.md) § Directory), writes the core, and logs the dump's line;
6. waits on logd's flush barrier until logd has written the lines it took before the wait to the
   sinks that hold the log, within what is left of the report's 2 s bound ([Bounds](#bounds)),
   asking again after each retry hint (`ipc::log_flush::wait`); logd answers at once when no sink
   holds the log or the one that does is stalled
   ([logd IPC interface](../../logd/docs/ipc-interface.md#flush-barrier) § Flush barrier);
7. declines the fault with the block's id as the decline reason, which the kernel prints on its
   `fault unhandled` line. It declines whatever step 6 ended on: flushed, refused, not answered,
   or out of time;
8. waits until procmgr no longer lists the process (`LIST_PROCESSES`, asked every 2 ms,
   `TEARDOWN_POLL`), for at most 1 s (`TEARDOWN_BOUND`), before it logs anything more. procmgr
   unlists a process only once it has stopped its threads, so once the process is unlisted none of
   them runs. When the attach failed and the fault's badge is a thread's crash badge, which names no
   listed process, crashd waits instead until the logd instance of step 4 has ended, asking for its
   token every 20 ms (`OWED_POLL`) within the same 1 s: the process matters to the log only when it
   is logd;
9. finishes the block, on its own log cap, under `[crashd]`: it sends the lines logd did not take in
   step 4, from the first on, or the whole block again when the token of step 4 is gone or was not
   got, since the logd instance that took its lines has ended, and waits on the flush barrier until
   they are written ([block-format.md](block-format.md#delivery) § Delivery), within 5 s, or 10 s
   for a block sent again (`OWED_BOUND`, `AGAIN_BOUND`, [Bounds](#bounds)). It then deletes the
   `SEND`. The process has died by then, and logd retires the crash report's slot at the death,
   after which it refuses a line on the `SEND` (`CRASH_REPORT_ENDED`) ([logd IPC
   interface](../../logd/docs/ipc-interface.md) § Crash reports), so these lines are kept outside
   the flagged slot.

The block's lines logd takes in step 4 and the dump's line are logged before the decline, so the
kernel's diagnostic of the kill does not land among them on the serial console; the lines of step 9
follow it. logd answers a log call once it holds the line and writes it later, and the lines it
holds unwritten die with it; the wait of step 6 lets the block of a fault of logd's own, which the
decline ends, reach the serial console even when no logd follows, and step 9 sends the block again
to the one that does. The decline ends only the faulting thread: after a fault of another thread of
logd's, its owner thread goes on answering until procmgr tears the process down, and after a fault
of the owner no thread answers, so the block's calls end at their bound (step 6). The wait of step 8
keeps crashd's next lines, the next fault's block and the lines of step 9, from that dying instance.
A log call made while no instance receives waits on the endpoint, which svcmgr's master-log source
keeps a Receive right on, until logd's next instance takes it, within the caller's bound: the next
fault's own 2 s, or the 10 s of a block sent again (`AGAIN_BOUND`), so a block across a logd restart
within them reaches the log whole.

A fault of a restartable syscall's user copy never reaches crashd: its pager's forward is a decline
([docs/fault-handling.md](../../../docs/fault-handling.md) § Reply), so the syscall fails and the
process, which lives on, leaves no report.

A page fault memmgr declines for want of memory is held first, when crashd's stall is set, and
reaches these steps when its hold ends with the fault forwarded ([Hold](#hold)).

---

## Hold

`CRASHD_OOM_STALL_MS` in crashd's environment, a decimal number of milliseconds, sets the stall: how
long crashd holds a page fault memmgr would decline for want of memory before the fault goes on as
memmgr's decline would have sent it. No entry, or `0`, holds none, and crashd registers nothing with
memmgr. A value that is not decimal digits is logged as a warning and holds none; one past 600 000
ms (`STALL_MAX_MS`, ten minutes) is clamped to it, logged. The shipped recipe sets 10 000 ms, and
svctest's test recipe sets 5000 ms ([docs/testing.md](../../../docs/testing.md) § Crash reports).

**The stall and oomd's ladder.** oomd stops one candidate once the level has read `CRITICAL` for its
grace (2000 ms), and another each cooldown (5000 ms) while it still reads `CRITICAL`
([services/oomd/docs/operation.md](../../oomd/docs/operation.md) § Ladder). The shipped stall is
longer than the grace and the cooldown together, so a fault held from the level's rise outlasts
oomd's first two acts, at 2000 ms and 7000 ms, and the 3000 ms after the second in which its stopped
candidate's memory comes back; a fault held later in the episode outlasts the act that falls due
next. When the stops within the stall give back too little to lift the level, the act that does
falls after the stall: the hold times out, and the fault goes on. The stall is not sized to the
ladder, whose length is the number of candidates oomd stops before the one whose memory lifts the
level, and which no fixed bound covers; it bounds how long a thread waits on the policy, and a stop
that frees memory within it resumes the thread rather than ending it.

With a stall set, crashd makes an endpoint, the hold endpoint, and registers it with memmgr
(`HOLD_REGISTER`, [memmgr IPC Interface](../../memmgr/docs/ipc-interface.md) § Label 41) through its
`memmgr.hold` seed. memmgr then redirects to it (`FAULT_REPLY_REDIRECT`,
[docs/fault-handling.md](../../../docs/fault-handling.md) § Reply) each page fault it would decline
for want of memory, in place of the forward to the thread's exception handler: decline code 7 (no
free page can back it), 11 (a commit overrun: no free frame for a committed page), 6 (the metadata
arena cannot grow) or 8 (the region's chunk table cannot record the run) ([memmgr IPC
Interface](../../memmgr/docs/ipc-interface.md) § Kernel-origin fault message). Code 10, a budget
node's max, is the process's own limit, and memmgr forwards it as every other decline. Data word 4
of a redirected fault is memmgr's: the code, and memmgr's identity of the process
(`ipc::memmgr_labels::HoldFault`). memmgr alone holds a `SEND` on the hold endpoint, given in the
registration and kept nowhere else by crashd, and the kernel alone sends the fault label, so nothing
a process does puts a fault or a word of its own there. A fault on procmgr's crash endpoint is
reported and declined whatever its reason word says, since the word is as well one the process's own
page-fault handler forwarded it with.

The faults held are therefore of every process memmgr serves but crashd, whose own faults memmgr
redirects none of: those of a process with no exception handler and of a debugged one, and those of
a kernel copy too. memmgr's own faults never reach memmgr. With no registration (the seed was not
delivered, memmgr refused it, the endpoints or the wait set could not be made, or the runtime has no
pressure registration), crashd logs `fault hold off: <why>` as a warning and runs with no hold.

crashd also makes 17 slot endpoints at start (`SLOTS_MADE`), each the queue of one held fault, to
hold 16 faults (`SLOTS`), and a wait set of procmgr's crash endpoint, the live-core endpoint, the
hold endpoint and the Notification on which the runtime receives memmgr's pressure-level changes and
draw-room openings. It waits on the wait set with a timeout of the time the next hold ends, and
receives without blocking from the endpoint the wait set names. It reads memmgr's level and draw
room when the Notification has signalled since its last read, and again for each fault that reaches
the hold endpoint and each held commit overrun that reaches its slot, since memmgr signals the draw
room's opening and not its closing. The draw room's read carries, in the same reply, whether memmgr
evicts for a committed draw found short since the room last opened (`QUERY_PRESSURE` `data[2]`),
which crashd takes as so while memmgr does not answer. It takes the level as `CRITICAL`, and the
draw room as short, while memmgr does not answer. Every receive it makes, from the crash endpoint,
the live-core endpoint, the hold endpoint and the slots' endpoints, goes through one receive guard
([docs/ipc-design.md](../../../docs/ipc-design.md) § Receive-Failure Policy): a receive that fails
leaves its message queued and the wait set names the source again at once, so a failure that keeps
repeating ends crashd with `EXIT_RECV_WEDGE` for svcmgr's restart, and one on a slot's endpoint
leaves that hold as it was.

**What a fault waits for.** A fault of code 6 or 8 waits on the level: its memory is short while the
level reads `CRITICAL`. A commit overrun waits on memmgr's draw room, the free frames a fault on a
committed page may take ([memmgr Memory Pool](../../memmgr/docs/memory-pool.md#commit) § Commit,
Overcommit): its memory is short while the draw room is closed (`QUERY_PRESSURE` `data[1]` 0), and
the room opens once it holds a demand chunk's 64 KiB, the most one committed draw takes, which
memmgr signals. Write-out to swap brings the draw room back while the level stays `CRITICAL`, so a
commit overrun waits on the draw room and not on the level. A fault of code 7 waits on either, its
memory short while both are: the code is a demand page no free page outside `promised` and the
growth floor can back, which the level tracks, or the restore of an evicted chunk the free frames do
not cover while swap slots are registered, which the evictions that free frames admit while the
level stays `CRITICAL` ([memmgr Memory Pool](../../memmgr/docs/memory-pool.md#eviction) § Eviction,
Restore headroom), and an open draw room has room for a chunk's restore. The decline code does not
tell the two apart.

**A fault's arrival.** A fault that reaches the hold endpoint:

- while its memory is short, with a slot for it, is redirected to that slot's endpoint, with the
  slot as its reason word. crashd logs `fault held: <short>, process=<identity> addr=<addr>
  reason=<code> deadline_ms=<time to the deadline>`, `<short>` being `memory critical` for the
  level, `no commit draw room` for the draw room, and `memory critical and no commit draw room` for
  either, and `<identity>` memmgr's identity of the process, which is not the badge a report names
  it by. The thread stays fault-blocked, and its fault reaches that endpoint when the thread next
  runs, to wait there queued; no thread of crashd waits on it, so crashd goes on receiving and
  reporting other faults. The endpoint is in crashd's wait set from the redirect until the fault
  arrives;
- while its memory is short, with no slot for it ([below](#hold)), is forwarded at once, logged
  `fault not held: no free hold slot` as a warning;
- with its memory there, the level having fallen below `CRITICAL`, or the draw room having opened,
  between memmgr's decline and crashd's receive, is resumed at once (`FAULT_REPLY_RESUME`), logged
  `fault resumed at once: <back>`, `<back>` being `memory no longer critical` for the level, `commit
  draw room open` for the draw room, and `memory no longer critical or commit draw room open` for
  either; while crashd remembers 16 resumes ([below](#hold)), it takes a slot instead and is resumed
  after the repeat's 20 ms, with no line;
- while crashd remembers a resume of its page, is a repeat, as [below](#hold).

**The slots' share.** The slots are shared by process, by memmgr's identity, which no process
chooses. While two or more slots are free, a fault takes one. A fault that takes the last of the 17
ends another hold in the same turn, the newest of the process that holds the most, so the next fault
again finds a slot: crashd forwards that hold's fault as at its deadline, logged `fault hold cut:
slot needed` as a warning. A process that fills the slots therefore loses a hold of its own to the
fault of any other, and one fault of each of 16 processes is held whatever another process does.
Only while each held fault is of a process of its own, and the arriving one of yet another, is there
no slot for it. The share is among processes and not among their owners: 16 processes of one owner,
each with a fault held, take every slot.

**Resume.** When the memory a held fault waits for is there, crashd receives each such held fault
that has arrived from its endpoint without blocking and resumes it, logging `fault resumed: <back>`,
with the time it was held as `held_ms`; the thread retries its access, which faults into memmgr
again. A fault that has not arrived yet stays held, and is resumed when it arrives. memmgr evicts
for a commit overrun until the draw room next opens, and another draw can close the room again
before crashd reads it, which would leave the held fault waiting on a room nothing opens. So after
each read, every held commit overrun that has arrived while the room reads short and memmgr not
evicting is re-asked: crashd resumes it, logging `fault re-asked: no commit draw room without
eviction`, and its thread faults into memmgr again, which backs it or declines it again and evicts.
Each is re-asked at once, since one memmgr backs leaves nothing to read the room again for the
others. A fault of code 7 is not re-asked: memmgr's decline of it starts no such eviction.

**Repeats.** crashd remembers each fault it resumed, by its process and faulting page, until that
fault's hold deadline, in 16 entries; with none free, the process with the most entries loses the
one that expires first. A fault of the same process and page before then repeats it, and is held to
that deadline at most, so the holds of one page total at most the stall. A repeat of a fault of code
7 that finds the draw room open waits on the level alone: the open room did not back it, so it is a
demand page the level governs. One that finds the room short goes on waiting on either, since
another draw can have taken the room before memmgr read it for the restore. Only the first hold of a
page for want of memory is logged. With its memory there when it arrives, a repeat is resumed after
20 ms (`RETRY_MS`): a fault memmgr goes on declining while its memory reads as there costs crashd at
most 50 resumes a second, until the deadline. A first fault that arrives while all 16 entries are
taken is resumed no sooner than that either, since its resume forgets another page, whose repeat is
then a first fault: with more pages faulting in turn than crashd remembers, the bound of 50 resumes
a second holds for each held fault, while a page forgotten starts a new stall.

**The end of the stall.** When a hold's deadline passes first, crashd receives that fault, forwards
it (`FAULT_REPLY_FORWARD`) with memmgr's code, and logs `fault hold timed out` as a warning. The
kernel then does what it does for memmgr's own decline
([docs/fault-handling.md](../../../docs/fault-handling.md) § Reply):

- a thread whose exception class is bound to the crash endpoint, as procmgr binds every process's,
  has its fault arrive there, with the code as its reason word, and crashd reports and declines it
  as [Per Fault](#per-fault) does;
- a thread whose exception class a debugger or the process bound has it arrive at that handler,
  which decides;
- a kernel copy's fault goes to no exception handler: the syscall fails with `InvalidAddress`, and
  the thread lives.

A receive that finds nothing after the fault arrived frees the slot with no answer, logged `fault
withdrawn`: the fault left the endpoint while held, when the process was destroyed, or the thread's
page-fault class was rebound, which delivers the fault again under the new binding
([docs/fault-handling.md](../../../docs/fault-handling.md) § Delivery, Resume, and Kill). A fault
that has not arrived when its deadline passes (its thread was destroyed before it ran) is logged
`fault not delivered to its hold` as a warning, and crashd replaces the slot's endpoint with a new
one, so a slot's endpoint only ever queues the fault crashd holds there. Should that fault reach the
old endpoint later, its delivery holds the endpoint's last reference, and the fault is released
unhandled, its thread killed with no report
([docs/fault-handling.md](../../../docs/fault-handling.md) § Liveness, rule 1). A slot whose new
endpoint cannot be made is retired, logged, and holds no fault again until crashd restarts.

**crashd's own death.** memmgr's registration ends when procmgr reports crashd's death to it
(`PROCESS_DIED`), and memmgr then forwards each such decline, as with no hold, until a respawned
crashd registers. The faults crashd held, and those memmgr redirects between the death and the
report of it, reach endpoints no one receives on: they are released unhandled with the endpoints,
their threads killed with no report, and a kernel copy's syscall fails with `InvalidAddress`
([docs/fault-handling.md](../../../docs/fault-handling.md) § Liveness, rule 3). memmgr has no way to
learn of the missing receiver in that window.

**While memory is critical.** crashd runs inside memmgr's system reserve: its recipe's
`reserve = yes` has svcmgr create it with a reserve budget node
([`.svc` Service Definitions](../../svcmgr/docs/service-definitions.md) § `reserve`), so a page
it touches for the first time while the level reads `CRITICAL` is backed from the reserve, which
the processes outside it cannot take
([services/memmgr/docs/memory-pool.md](../../memmgr/docs/memory-pool.md) § Distribution policy).
Only a reserve that is itself spent declines such a page, and crashd, undebuggable and with no
handler of its own faults, then dies of it. Its held faults are then released unhandled, as a
decline would end them, with no report
([docs/fault-handling.md](../../../docs/fault-handling.md) § Liveness, rule 3), and procmgr
declines new faults until the respawned crashd registers. The reserve is shared with the core
services, so crashd draws on it as little as it can: with a stall set, crashd touches
64 KiB of its heap at start (`HEAP_TOUCH_BYTES`), which the allocator reuses for a report's
buffers, and 32 KiB of its thread's stack (`STACK_TOUCH_BYTES`); its log
writes format on the stack. A report allocates its block's lines, its stack scan (at most 8 KiB),
its registers, the bytes at the instruction pointer and its frames, all within that heap. While the
level reads `CRITICAL`, while memmgr's draw room is short, and while it holds a fault, it writes no
core, since a core's buffers and the file system's writes need pages a report does not, and a fault
of the file system's threads that memmgr declines for want of them would wait on crashd, which
serves nothing while it dumps, past its stall: the dump's line is `not written: memory is short`
([Core Dump](#core-dump)). A report that needs a page past those takes it from the reserve.

---

## Core Dump

`CORE_DUMP` in crashd's environment, which its recipe's `env` key sets, names the processes crashd
writes a core of. `no`, the recipe's value, or no entry, writes none. Otherwise the value is a
comma-separated list of names, each matched against a process's name, the first string of its argv,
or that name's last path component, so `crashme` names a process started as
`/system/tests/fixtures/programs/crashme`. A process with an empty name is never named. crashd logs
the setting at startup, `core dumps off` or `core dumps for <list>`; a list holding an empty name is
logged as a warning and writes no core. The svctest sets other than `crash-endpoint` stage a recipe
that names `crashme` ([docs/testing.md](../../../docs/testing.md) § Crash reports).

A dump follows the lines of the block logd took within the report's bound (step 4 of
[Per Fault](#per-fault)) when the report attached and read the process within its bound, its
`status` `complete`, and the policy is not off. Its steps, in order, each under the dump's bound
([Bounds](#bounds)):

1. It reads the process's name from `LIST_PROCESSES`, and ends, with no line, when the policy
   does not name it.
2. It writes no core while memory is short, when crashd runs with a stall and holds a fault, or
   memmgr's level reads `CRITICAL` or its draw room is short, read as the report ends
   ([Hold](#hold)).
3. It writes no core of a process that declared itself on the core path (`DECLARE_NO_CORE`, which
   the attach reply's flags word reports): vfsd, the FAT driver, the block driver, blockd, devmgr
   and the IOMMU driver, through which the core would be written, and logd, which the outcome line
   below and every process's log output wait on while step 4 holds the process, so the dump never
   waits on the process that died ([procmgr IPC Interface](../../procmgr/docs/ipc-interface.md) §
   Label 26: `DECLARE_NO_CORE`).
4. It has procmgr hold the process's address space (`HOLD_FAULTED`,
   [procmgr IPC Interface](../../procmgr/docs/ipc-interface.md) § Label 64: `HOLD_FAULTED`), so none
   of its threads executes a user instruction, one that never registered included, then attaches
   the process again, page by page, and reads the registers and extended state of each listed thread
   (`SYS_THREAD_READ_REGS`), the faulting thread first, at most 256 threads (`CORE_THREADS_MAX`); a
   thread past them is held and not recorded. When the faulting thread is not listed (one that never
   registered), it writes no core, nor when procmgr refuses the hold.
5. It asks procmgr to make resident (`MAKE_RESIDENT`) the range from the page of the fault's
   instruction and of each thread's stack pointer up, an equal share of the per-core budget each, so
   memmgr restores each chunk it evicted there, the ones the layout keeps first (a chunk on disk the
   swap service restores, crashd pausing and asking again after each pending reply, at most
   `ipc::PENDING_TRIES` pauses, about a second, over the dump's steps 5 to 7), then
   lists the address space's pages (`SYS_THREAD_LIST_PAGES`), reads the image's ELF header at the
   load bias for the core's `NT_AUXV`, and lays the core out within the per-core budget.
6. It deletes the `.part` files earlier dumps left, and cores by owner until the new one fits
   the directory budget, as the directory's names alone say ([core-format.md](core-format.md)
   § Eviction).
7. It writes the core under its `.part` name, reading the pages through the faulting thread's
   cap, and renames it. A page the read finds not present, one memmgr evicted since the list, is
   made resident through procmgr and read again, under the dump's bound of step 5: its pauses count
   against the same `ipc::PENDING_TRIES`, and once the dump's deadline has passed no page is asked
   for (`ipc::read_mem_resident_bounded`).

Steps 5 to 7 are taken again when the device phase of a system sleep cut them off
([A sleep during a core](#a-sleep-during-a-core)).

The hold stays: the decline that follows ends the process, whose faulting thread alone leaves the
hold, to its end ([docs/process-lifecycle.md](../../../docs/process-lifecycle.md) § Stop, Capture
and Dump Holds). The core's names, budgets and contents are in [core-format.md](core-format.md).

After the lines of the block logd took within the report's bound, and before the decline and the
block's lines that follow it (step 9 of [Per Fault](#per-fault)), crashd logs one line of the
dump's outcome, carrying the block's `id`, a written core at notice and one not written as a
warning:

```
core id=<id> written /data/machine/crash/<name> size=<size>
core id=<id> not written: <reason>
```

A process the policy does not name gets no line.

---

## Live Core

A holder of the `crashd.core` name asks crashd for an ELF core of a process that keeps running
(`LIVE_CORE`, [`shared/ipc/src/crashd_labels.rs`](../../../shared/ipc/src/crashd_labels.rs)).
svcmgr publishes the name seed-only, as a `:grant` entry, badged `LIVE_CORE_AUTHORITY`: a live
core copies the process's memory, and the request moves the account the capture is charged to. The
request names the process in a name block, matched as `CORE_DUMP` matches a name
([Core Dump](#core-dump)), and carries as `caps[0]` the requester's own memmgr `SEND`, the
account. `CORE_DUMP` does not apply: the authority is the policy. crashd serves one request at a
time, between faults, and deletes every cap the request carried before it replies.

Its steps, in order, under the dump's bound ([Bounds](#bounds)):

1. Its request gate ([IPC Design](../../../docs/ipc-design.md) § Request Contract) refuses every
   request `crashd_labels::TABLE` does not admit: another label, a badge without the authority, a
   request without its one cap, or one of fewer than 2 or more than 9 words. It then refuses an
   empty or too long name, words that are not exactly the name's, or a `caps[0]` that is not an
   endpoint `SEND` (`INVALID_ARGUMENT`), and any request while memory is short, as for a crash core,
   or while memmgr's level reads `CRITICAL` (`MEMORY_CRITICAL`).
2. It finds the first live process, in badge order, that the name names (`LIST_PROCESSES`), or
   replies `NOT_FOUND`.
3. It attaches the process (`ATTACH_PROCESS`), asking for no thread from an index past every
   list, so procmgr derives no thread cap, and sending no debugger watch, so the attach leaves
   nothing held in procmgr or in crashd. A process that declared itself on the core path
   (`DECLARE_NO_CORE`) before the request gets no core: crashd replies `NO_CORE` at once, sends
   no snapshot and charges nothing to the account, the declaration being one-way. Every other
   answer of the attach, a refusal or a failed call, leaves the reply to step 4, whose refusal
   procmgr gives as it would without this step; a request past its bound is `TIMED_OUT`.
4. It asks procmgr, through its debug authority, for a snapshot of the process charged to the
   account ([procmgr IPC Interface](../../procmgr/docs/ipc-interface.md) § Label 33: `SNAPSHOT`).
   procmgr holds the process for the capture alone and records each thread's registers as the
   hold left them; crashd stops no thread and copies none of the process's pages itself. A refusal
   is replied `SNAPSHOT_REFUSED`, with procmgr's label in `data[0]`, and `NOT_FOUND` when the
   process ended first.
5. It attaches the object's layout pages read-only, at most `LAYOUT_PAGES_MAX` of them, and checks
   the layout. The server behind the account can hand crashd an object it sealed itself, so no
   number in the layout sizes what crashd takes: more runs than the per-core budget has program
   headers for, and notes past that budget, are refused before the memory for them is asked for, and
   memory the heap refuses ends the request `NOT_WRITTEN`.
6. It attaches the process (`ATTACH_PROCESS`) again to read its declarations as they stand after
   the capture, so a declaration the process made before the capture's hold is always seen, one
   made since step 3 among them. A process that declared itself on the core path
   (`DECLARE_NO_CORE`) gets no core: crashd replies `NO_CORE`. A process that ended before the
   attach gets `NOT_FOUND`, its declarations unknown.
   One that declared itself undebuggable since the capture is refused as at step 4,
   `SNAPSHOT_REFUSED` with procmgr's `NOT_ATTACHABLE` in `data[0]`, and any other refusal of the
   attach, with its label, the same way; a failed call is `NOT_WRITTEN`.
   Through the process's main thread crashd then reads the image's ELF header at the load bias the
   snapshot's header records, for the core's `NT_AUXV` (`ipc::read_mem_resident_bounded`); a
   read that fails, the process having ended since the attach among the causes, leaves the core
   without `NT_AUXV`, as it leaves a crash core.
7. It lays the core out within the per-core budget from the snapshot's runs and thread records
   ([core-format.md](core-format.md) § Live cores), takes the core's owner as a crash core's (the
   crash report's `SEND` and `CRASH_ORIGIN`, step 5 of [Per Fault](#per-fault)), writing no
   line on that `SEND`, deletes the `.part` files and cores by owner as step 6 of
   [Core Dump](#core-dump) does, and writes the core under its `.part` name
   from the object's pages, a window of 64 pages (`WINDOW_PAGES`) attached at a time, and renames
   it. The deleting and the writing are done again when the device phase of a system sleep cut them
   off ([A sleep during a core](#a-sleep-during-a-core)).
8. It releases the object (`OBJECT_RELEASE`). Every path after a snapshot was taken releases it
   before the reply, a refusal and a request past its bound included, under a bound of the release's
   own (`RELEASE_BOUND`), so no live core leaves the capture charged to the account. The handle is a
   capability of the server behind the account, which need not be memmgr: one that does not answer
   within the bound keeps the capture charged to its own account, and crashd deletes the handle and
   goes on.

crashd replies `SUCCESS` with `data[0]` the process badge, `data[1]` the core's sequence number,
`data[2]` its bytes, and `data[3]` `LIVE_CORE_COMPLETE` when the snapshot holds every page it
listed. A core it could not write is `NOT_WRITTEN`, a `.part` file then perhaps remaining until
the next core, and a request that passed its bound `TIMED_OUT`
([`shared/ipc/src/crashd_errors.rs`](../../../shared/ipc/src/crashd_errors.rs)). It logs one line
of the outcome:

```
live core of <name> badge=<badge> written /data/machine/crash/<file> size=<size>[, incomplete]
live core of <name> not written: <reason>
```

The capture's pages are the requester's. crashd's own cost is the layout and the window, attached
in its address space, which count against its budget node's max while attached
([memmgr IPC Interface](../../memmgr/docs/ipc-interface.md) § Label 28: `ATTACH_OBJECT`).

---

## Bounds

Handling one fault, its reading and its block's logging, runs under a call deadline 2 s ahead
(`FAULT_BOUND`; `std::os::seraph::with_call_deadline`,
[runtime/ruststd/README.md](../../../runtime/ruststd/README.md) § Call deadline), and so does the
wait for the log before the decline (step 6 of [Per Fault](#per-fault)), with what is left of the
same deadline, after a dump when one ran: one deadline over the block and the wait. The attach
request can wait on procmgr, and procmgr can be waiting on the faulting process (an fs driver
serving a `CREATE_FROM_FILE` read); a log write is refused while a sink that holds the log has not
written enough of crashd's earlier lines, and is sent again after logd's retry hint ([logd IPC
interface](../../logd/docs/ipc-interface.md#hold-window) § Hold window) when the hint ends before
the deadline, and otherwise handed back to crashd, uncounted (`std::os::seraph::log::emit_line`), as
is at once a line refused because the process has ended (`CRASH_REPORT_ENDED`), which stops the
block's logging there with the deadline not yet passed; the wait for the log lasts until the sink
holding the log has written the block, or that sink stalls (`SINK_STALL_MS`). A fault of logd's
owner thread leaves logd unable to answer the wait: it ends at the deadline, the fault is declined,
and the block goes whole to logd's next instance (step 9). Every call of the step carries the time
left as its `SYS_IPC_CALL` timeout, so the kernel ends the one waiting at the deadline
(`WouldBlock`): crashd's own requests, the attach and the stack walk's resident requests
(`ipc::ipc_call_within`, `ipc::ResidentBound`), and the runtime's, the log writes among them. None
is sent once the deadline has passed. The deadline bounds only calls: a page fault of crashd's own,
a page fault on its pager included, is not cut, so the bound cannot end crashd. When the deadline
passes, crashd declines the fault at once, with no dump, marking the block `status=timeout` when an
attach was the call it ended. Either way the lines of the block from the first logd did not take on,
or the whole block when logd has ended, follow the decline and the wait for the teardown (step 9),
when nothing waits on the faulting thread any more; a report whose logging stopped before the
deadline passed still writes its core, and the dump's line goes before them. The deadline ends with
the step, so nothing of one fault's bound reaches the next fault's handling. The teardown wait (step
8 of [Per Fault](#per-fault)) runs under a call deadline of its own, 1 s (`TEARDOWN_BOUND`), so a
procmgr that does not reap, or a logd that was not the process declined, holds crashd for at most
that; its calls carry the time left as the report's do. The stack scan reads at most 8 KiB
(`STACK_SCAN_BYTES`); a stack page it asks procmgr to make resident waits on the swap service for at
most `ipc::PENDING_TRIES` pauses, about a second, over the whole scan, and none is asked for once
the deadline has passed. The log lines crashd writes about the holds of one turn of its loop
([Hold](#hold)) run under one deadline of the same 2 s, after the replies of that turn, so a write
that waits on a stuck driver, or on a service whose own fault crashd holds, does not stop crashd
serving faults and ending holds.

**While a fault is held.** The held fault can be a thread's of a service crashd calls itself,
procmgr or logd, whose answer then waits for that hold's end, which crashd makes. So every call
crashd makes to one of them while it holds a fault has a bound, and a hold ends at most the calls of
one turn of the loop past its deadline, memmgr alone being asked without one, since crashd never
holds a fault of memmgr's and memmgr waits on no thread it serves. The calls of one turn are:

- the lines about its holds, to logd: 2 s for the turn's;
- one fault's report, to procmgr and logd: 2 s for the report, with the wait for the log, 1
  s for the teardown wait, 5 s to finish the block, or 10 s when no answer shows that the logd
  instance that took its first lines serves, and 2 s for the count of what is left, as below;
- the dump's part of that report, when `CORE_DUMP` names processes: 2 s to read the process's name
  from procmgr (`FAULT_BOUND`; no core is written while a fault is held, [Hold](#hold), so none of a
  dump's other calls is made), and 2 s for the dump's line;
- one live-core request, refused with no call made ([Live Core](#live-core)).

A hold's deadline is therefore passed by at most 16 s while that logd instance answers, or 21 s when
no answer shows that it serves: it ended with the report's lines, gave no mark before them, or does
not answer. A fault that memmgr redirects while crashd writes a core or a live core waits on the
hold endpoint until that ends, at most the dump's bound, 60 s, from the end of the last device phase
that overlapped it, and for a live core the release's 10 s, before its hold begins, since the choice
to write was made with nothing held.

Finishing the block after the decline has one deadline for all its calls. It is 5 s (`OWED_BOUND`),
as long as the log library waits for one message to be taken (`LOG_CALL_TIMEOUT_MS`,
[shared/log](../../../shared/log/README.md)), while the logd instance that took the block's first
lines serves, and 10 s (`AGAIN_BOUND`), from the same start, while no answer shows that it does and
once the block is sent again: logd's restart comes out of it first. A line logd refuses there past
crashd's window is sent again after the retry hint, which logd clamps to `SINK_STALL_MS`, 1 s, while
the deadline has room, and a line whose call failed is sent again every 20 ms (`OWED_POLL`), each
until the deadline. A sink that holds crashd stops holding it once its current write is older than
`SINK_STALL_MS` ([logd IPC interface](../../logd/docs/ipc-interface.md#hold-window) § Hold window),
so with logd answering, every line is taken unless the sink holding crashd writes the lines slower
than that. With every line taken, crashd waits until logd answers a flush `FLUSHED`. What is left at
the deadline is not sent or waited for: crashd counts it on a line of its own, `report id=<id> cut:
<n> lines not logged, <m> not known to be written`, under a deadline of 2 s, and serves the next
fault. The block then reads incomplete, unless logd still writes the `<m>` lines it holds
([block-format.md](block-format.md#delivery) § Delivery).

So one fault, without a core, holds crashd from the next for at most 10 s of calls: 2 s for its
report, 1 s for the teardown wait, 5 s to finish the block, and 2 s for the count of what is left;
and for at most 15 s when no answer shows that the logd instance that took the report's first lines
serves, one that does not answer among them. The next faults wait on
crashd's endpoints meanwhile, each with its thread held at it, and none is lost.

A dump runs under a call deadline of its own, 60 s (`DUMP_BOUND`), after the report's and outside
it, and so does a live core ([Live Core](#live-core)), which delays the faults that arrive
meanwhile by at most that bound and, for the release of its snapshot, 10 s more (`RELEASE_BOUND`).
The bound does not count the device phase of a system sleep ([A sleep during a
core](#a-sleep-during-a-core)). Its calls, the attach, the process list, the resident requests, and
the runtime's file-system calls, each carry the time left, and the one it waits in ends at the
deadline: crashd's own end `WouldBlock`, and the runtime's file calls fail `TimedOut`. crashd then
starts no further request, writes no core, logs `not written: timed out`, and declines. What the
dump leaves: a request the driver had received before the deadline may still be carried out (a
write lands, a file is created); the core file's close, as it is dropped, is not sent past the
deadline: the runtime keeps the open and sends its close at crashd's next file open or at its exit
([runtime/ruststd](../../../runtime/ruststd/README.md) § Call deadline), and until then that open
stays in crashd's session with the driver, its records charged to crashd's own node ([fs driver
protocol](../../fs/docs/fs-driver-protocol.md) § Label 23: `FS_SESSION`); the `.part` file stays,
and the next dump deletes it (step 6 of [Core Dump](#core-dump)); and the process stays held until
the decline ends it. With no sleep, the dump holds it for no longer than its bound, so the bound is
the most a dump delays the process's teardown and crashd's next fault, which crashd then handles
with no deadline left set. It covers a core of the per-core budget, 2 MiB (`CORE_BYTES_MAX`), at
half the slowest rate measured writing through the FAT driver, about 75 KB/s on a riscv64 debug
build under QEMU, where each 4 KiB write allocates a cluster: the 0.9 MiB core of crashme's
`worker` mode took 8 s to 12 s on debug builds of both architectures.

### A sleep during a core

While the device phase of a system sleep lasts, no filesystem driver can write its disk
([docs/power-management.md](../../../docs/power-management.md) § Devices), and a core's file calls
wait or fail. When the file part of a core fails, crashd asks devmgr whether a phase overlapped it
(`devmgr.phase`, [shared/held-disk](../../../shared/held-disk/README.md)). If one did, crashd waits
for its end and writes the core again from the first byte, with the whole `DUMP_BOUND` counted from
that end; if none did, or devmgr does not answer within 5 s, the core is given up. Any failure
counts, since crashd does not tell apart what a held disk made fail.

Only the file is written again. The process stays held as it was, its threads' registers are read
once, and a live core's snapshot is taken once and released once, last. The core keeps its sequence
number, so a later attempt deletes the `.part` file of the one before and writes the same names; and
when the directory already holds the complete core of that number and size, the rename was carried
out with its answer lost, and the core is written.

What bounds the attempts: a phase makes a core be written again once at most (`held_disk::judge`),
devmgr bounds the length of each phase, only a holder of `SLEEP_AUTHORITY` opens one, and an attempt
lasts at most `DUMP_BOUND`. So the process stays held, and the faults that arrive meanwhile wait,
until at most `DUMP_BOUND` after the end of the last phase that overlapped the core. Nothing that
ends a phase waits for crashd without a bound of its own: a driver that faults during a phase meets
devmgr's bounds on a driver's answer, and a devmgr that faults answers no question, so crashd gives
the core up after 5 s and serves that fault.

---

## Limits

- **Threads that never registered.** A thread the runtime spawns registers itself with procmgr
  before it runs its code ([runtime/ruststd/README.md](../../../runtime/ruststd/README.md) § Thread
  registration). A thread that did not (procmgr refused it at the per-process bound, for its own
  heap or for a page of the process's account, or the call failed, or the process does not use the
  runtime's spawn) is not in the attach list, and its faults carry its spawner's badge, or the
  process badge when procmgr refused it for one of those three while it carried a debugger's binding
  and bound it back under that badge. crashd cannot read its registers, so its block carries
  `thread=unidentified`, the fault, the image placement, and the bytes at the instruction pointer,
  and no registers and no stack walk. When its spawner was a registered thread that has since exited
  and been dropped from the registry, the spawner's crash badge names no thread any more: the attach
  is refused, and the block is `status=unattached`, with the fault message's fields alone.
- **Uncovered processes.** init, memmgr, and procmgr are not created by procmgr. The debug port's
  virtio-console driver, which the GDB stub waits on, and crashd declare themselves undebuggable at
  startup, as svctest and the GDB stub, debug-authority holders, do in a boot that stages them;
  before the declaration, a fault of one of them reaches crashd and is declined once the bound
  passes. The serial and framebuffer drivers, through which logd writes the log lines, are covered:
  crashd's log lines reach them through logd's sink writers, so no thread crashd waits on waits on
  either driver for longer than logd's `SINK_STALL_MS`. A fault of any of these takes the outcome it
  has with no handler bound; the kernel's `fault unhandled` and `USERSPACE FAULT` lines are its only
  report.
- **Pinned processes' page faults.** A process created `CREATE_PINNED`, or whose pager binding
  failed, has no virtual-memory handler: its page faults kill it with no forward and no report. Its
  exceptions are reported.
- **Debugged threads.** A debugger that binds a thread's exception class takes its faults; crashd
  sees none of them.
- **Cores.** A process whose faulting thread never registered gets no core, and a core records at
  most 256 threads ([Core Dump](#core-dump)). A file write the dump's bound ends after the FAT
  driver received it leaves its page frame mapped in crashd until crashd exits, since the driver may
  still be copying from it; one the bound ends before then returns the frame (`write_memory_chunks`
  in [`runtime/ruststd/src/sys/fs/seraph.rs`](../../../runtime/ruststd/src/sys/fs/seraph.rs)). An
  abandoned dump costs at most one page so.

The reports persist through logd's disk sink, logdisk
([services/logdisk/README.md](../../../services/logdisk/README.md)). Their persistence through a
network sink (#1499), and holding a crashed process stopped for a debugger, are design intent; not
yet implemented
([docs/fault-handling.md](../../../docs/fault-handling.md) § Crash Reports).

---

## Summarized By

[Fault Handling](../../../docs/fault-handling.md),
[Supervision](../../../docs/supervision.md), [Testing](../../../docs/testing.md),
[services/crashd/README.md](../README.md),
[procmgr IPC Interface](../../procmgr/docs/ipc-interface.md)
