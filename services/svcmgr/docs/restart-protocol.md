# Restart Protocol

Crash detection via thread death notifications, restart sequencing,
shared spawn primitives, and criticality handling.

---

## Death detection

svcmgr binds two death observers for every supervised service instance, both
on its death EventQueues and both with the instance's `DeathTag` as the
correlator, `(instance << 32) | slot` ([`svc-defs`](../svc-defs/src/death_tag.rs)):
the slot is the service's table index, and the instance is `0` for the first
and one more for each restart. One observer is on the main thread
(`SYS_CAP_BIND_DEATH`): when that thread exits, cleanly via
`SYS_THREAD_EXIT` or on an unhandled fault, the kernel posts the death entry
`(exit_reason, correlator)` to its queue (per
[syscalls.md](../../../core/kernel/docs/syscalls.md)). The other is on the
address space, and the first terminal end of any of its threads, a fault or an exit, posts it.
procmgr's teardown of the process stops the main thread without a post and
revokes svcmgr's thread cap, so the address-space observer is the one that
reports a fault of another thread. svcmgr binds the address-space observer
as follows:

- For a service svcmgr launches or restarts, procmgr binds it:
  `BIND_DEATH_OBSERVER` (procmgr label 25) on the process handle, with a `POST`
  copy of a svcmgr death queue. Both binds happen before `START_PROCESS`.
- For memmgr and procmgr, which init creates by raw syscalls, svcmgr binds
  neither observer on its death queues. At its start it binds both, with
  `SYS_CAP_BIND_DEATH`, on the
  core-death queue the shutdown actuator receives on ([Supervision § Observing
  the Core Set](../../../docs/supervision.md#observing-the-core-set)), through
  the thread cap and the Control-only address-space cap the handover endowment
  delivers. The entry keeps both (`ServiceEntry.thread_cap`,
  `ServiceEntry.aspace_cap`) for the liveness reads of a resync and of the
  check made before each call into procmgr, the stop thread's included, and a
  non-zero `aspace_cap`, which no other entry holds, marks the entry as a core
  member's, whose death `route_death` leaves to pwrmgr (§ Decision tree).
- For devmgr and vfsd, which init creates through procmgr, svcmgr sends
  `BIND_DEATH_OBSERVER` on the process handle the handover endowment delivers,
  which the entry keeps (`ServiceEntry.process_handle`).

A bind takes one death-observer node from its queue's pool, fixed when the
queue is created, so svcmgr keeps a growable set of queues: a bind tries the
newest queue first, then the older ones, and only when every queue is out of
nodes creates a further queue, funded from svcmgr's own memory, with twice
the last pool (4 nodes first, below the two each of a boot's supervised and
adopted services take, a dozen services or more, so every boot grows the set; up to
`EVENT_QUEUE_MAX_CAPACITY`). A
further queue is one contiguous grant from memmgr; when memmgr refuses it,
svcmgr retries at half the pool, down to the first pool's size. A bind that
still fails fails the launch or restart. An adoption records the service all
the same, so a death no observer reports is found by a resync (§ Death
detection).

The WaitSet holds the service endpoint (badge 0), every death queue (badge 1), the Notification
memmgr signals on a change of its pressure level (badge 2; § Decision tree, the memory wait), and
the Notification the log sink signals at each step of its start (badge 3; § Log sink start and
emergency print), whose console writers' bit releases the serial clients ([service-definitions.md §
Serial clients](service-definitions.md#serial-clients)). svcmgr's death-queue set (`DeathSet`, the
[`shared/death-set`](../../../shared/death-set/README.md) crate, sized by
[`src/death_queues.rs`](../src/death_queues.rs)) owns it: it starts with room for four members (one
queue beside the endpoint and the two Notifications, the memory-pressure one and the log sink's open
one), and when the queues fill it, svcmgr creates one with twice the members, up to
`WAIT_SET_MAX_MEMBERS` (1024), moves every member across, and deletes the old one; the event loop
waits on whichever is current, and every boot widens it once its queues pass the first. The kernel
queues a member that is already ready when it is added, so the move loses no pending request or
death post. A deleted sub-page wait set's bytes return to the runtime's pooled object-slab page; a
page-sized set's (32 members or more) dedicated grant returns to memmgr through
`std::os::seraph::object_slab_release`. Up to 1021 queues hold more nodes than svcmgr's `CSpace` has
slots. On wakeup svcmgr drains every queue and routes each payload to its `ServiceEntry` via the
correlator, then dispatches through [`restart::handle_death`](../src/restart.rs). The service table
grows on the heap and never reuses a slot, so a slot names one service for svcmgr's lifetime.
`route_death` routes a post only when the slot is active and the tag's instance is the slot's
current one. The exit reason it routes, for a post and for a death svcmgr's own caps show alike (the
resync below, and the shutdown actuator's death found before the shutdown call), is the one procmgr
gives the process, asked through the service's process handle (`procmgr_labels::QUERY_PROCESS`,
while memmgr and procmgr are active and alive), since a post of the main thread's own
`sys_thread_exit` carries the process's reason only when it is the process's first end
([process-lifecycle.md](../../../docs/process-lifecycle.md#exit-reason)); the post's or the caps'
own reason stands when procmgr does not answer `EXITED`, while memmgr or procmgr is down, and for a
service svcmgr holds no process handle of. Any other post is dropped: a late post of an instance
already routed, and the second of the two posts a main-thread fault or exit makes when it is the
address space's first terminal end.

Each death queue has a fixed tuning capacity (`DEATHS_EQ_CAPACITY`, 64),
not one sized from the service count. The kernel drops a post to a full
queue, so a drain that takes a full queue's worth of events or more from one
queue resyncs: it routes a death for every active service whose main thread the kernel reports
exited (the kernel's reason), whose thread cap no longer resolves (`EXIT_KILLED`: procmgr's teardown
revokes it), or whose endowed address space has a retained terminal end
(`CAP_INFO_ASPACE_END`), each with the reason procmgr gives the process, as above, when svcmgr
holds its process handle. A dropped post leaves a full queue of events behind it for that
drain or the next, so the resync runs after the drop.

A worker-thread fault of a service procmgr created shows in svcmgr's caps only once procmgr's
teardown revokes the thread cap, which can follow the resync. So the resync then asks procmgr
about each such service its caps show alive, through its process handle
(`procmgr_labels::QUERY_PROCESS`): procmgr reads the space's retained terminal end and answers
`EXITED` with it before it reaps the process. The query runs only while memmgr and procmgr are
active and alive, since it blocks until procmgr answers.

Reconciliation records a devmgr that died before its bind, or a vfsd that died after the recipe
scan, with the thread cap init endowed, and a resync right after reconciliation routes its death
(`EXIT_KILLED` for a revoked cap).

A child that dies after `START_PROCESS` and before its bootstrap request sends none, so svcmgr does
not wait for a request without bound. Its wait for each of a child's requests
([`serve_boot_slots`](../src/definitions/launch.rs), through `ipc::bootstrap::serve_round_until`) is
a receive bounded at `ipc::bootstrap::WATCH_POLL_MS` (50 ms), and after each one that expires, or
takes the request of another child, whose SEND on the endpoint outlives its rounds and which is
answered `NO_CHILD`, svcmgr reads the child's main thread through its own thread cap, as a resync
does (the kernel's reason for an exited thread, `EXIT_KILLED` for a revoked cap); a round that fails
is read the same way. The child of a stop
([IPC interface](ipc-interface.md#stop-authority) § Stop authority) reads as alive there until
procmgr has torn it down, so svcmgr also asks the stop thread's board whether it stopped the child,
and takes a stop as a death with `EXIT_KILLED`. A dead child ends the serve: svcmgr releases the
caps of the rounds it did not serve and routes the death at once through `restart::handle_death`,
under the instance's tag, as any other death:

- On the first launch the service is recorded as launched, and its provided names published, as
  for a child that took its rounds, since the endpoint outlives the instance; its death is routed
  before reconciliation launches the next recipe, so a dead log sink is restarted before svcmgr's
  next lines. Until procmgr reports init reaped, each restart of it is served the first launch's
  round, with the `HANDOVER_PULL` SEND unless init-logd has exited, since init-logd may still wait
  for the handover (§ Supervision hierarchy). An unrecoverable outcome starts the graceful shutdown
  once reconciliation ends, when the shutdown actuator is recorded; while the serial
  clients wait to launch, it starts then when the actuator is already recorded, and otherwise once
  they have launched
  ([service-definitions.md § Serial clients](service-definitions.md#serial-clients)). svcmgr logs
  a death on the first launch at once (`<name> died in bootstrap`), the log sink's
  included: no instance of the log sink has taken the
  handover then, so init-logd still receives the line.
- On a restart the dead new instance is a death of its own, decided by the same steps
  (§ Decision tree), its restart charged to the same budget, which bounds the repeats.

The posts the dead instance's observers make arrive later and are dropped, its instance already
routed. A child that is alive and sends no request, one a debugger holds stopped among them, is
waited for, `WATCH_POLL_MS` at a time, only until the deadline over its rounds
(`round_deadline_ns`), and is then destroyed and routed as a death with `EXIT_KILLED` (§ Shared
spawn primitives).

svcmgr calls vfsd and devmgr before reconciliation records them. vfsd serves svcmgr's namespace
root: before the handover svcmgr reads the device class files and walks the drivers and platform
tables directories through it, and at the handover it reads the recipe directory. devmgr mints each
device class and takes `SET_DRIVERS_DIR` before the handover, through the endowed devmgr-registry
source. A call to a dead server fails: svcmgr's capabilities to its endpoints carry no Receive
right, and init keeps none, so once the server's process is torn down no capability with the Receive
right is left and the kernel fails the call, queued or new, with `NoReceiver`. So svcmgr reads a
server's liveness from its substrate registration before each step that calls it and after every
call to it that fails ([`src/endowed_servers.rs`](../src/endowed_servers.rs)): the state of the
endowed thread cap (`EXIT_KILLED` for a revoked one), then, while memmgr and procmgr show alive,
`QUERY_PROCESS` on the endowed process handle, which reports a worker-thread fault procmgr has not
yet torn down. A dead server ends the step. A dead devmgr is then recorded by reconciliation, and
the resync after it routes its death, as above. A dead vfsd found at the handover, before or during
the recipe read, is system death with no recipe to supervise by: svcmgr records and launches
nothing, releases every substrate registration (each such service runs on unsupervised, logged), and
takes the graceful shutdown path, which, with no shutdown actuator recorded, logs the degraded state
(§ Decision tree). A server that dies after a check, while svcmgr's next call to it waits
unreceived, fails that call the same way, and the check after the failed call finds the death.

Exit reason encoding (owned by
[process-lifecycle.md](../../../docs/process-lifecycle.md#exit-reason)), and
how the `on_failure` policy classes each range:

| Value | Meaning | `on_failure` |
|---|---|---|
| `0` (`EXIT_VOLUNTARY`) | Voluntary, clean | not a failure |
| `1 ..= 0x0FFF` | Voluntary, exit code | not a failure |
| `0x1000 ..= 0x1FFF` (`EXIT_FAULT_BASE + vector`, or `EXIT_RUN_LIMIT`) | Fault | failure |
| `0x2000` (`EXIT_KILLED`) | Killed | failure |

A stop svcmgr makes for a stop-authority holder
([ipc-interface.md § Label 5](ipc-interface.md#label-5-stop_candidate)) is not posted by the kernel,
since procmgr's teardown stops a process's threads without a post: svcmgr's stop thread, which
destroyed the instance through procmgr, posts the death itself to svcmgr's first death queue as
`EXIT_KILLED`, under the instance's tag. The main thread routes it as any post, with the reason
procmgr gives the destroyed process, `EXIT_KILLED` unless the process had ended first, so it takes
this decision tree as a crash does. A full queue drops the post, and the resync after the drain that
empties the queue finds the instance dead, as it does for a kernel post dropped so.

---

## Decision tree

[`restart::handle_death`](../src/restart.rs) returns a
[`DeathOutcome`](../src/restart.rs) the dispatch loop routes. Restart is
decided **solely** by the restart policy + budget; `system_critical`
(`critical = yes|no`) is consulted only once a service ends up
permanently down. The two concerns are orthogonal — `restart` owns
*whether/when to respawn*, `critical` owns *can the system survive its
permanent loss* (per [service-definitions.md](service-definitions.md#critical)).

A core member's death is not decided here. The observers of memmgr and procmgr are on the
core-death queue, whose entries the shutdown actuator acts on, so svcmgr's death queues carry none
of their posts, and only a resync finds such a death (§ Death detection): `route_death` then marks
the entry inactive and returns, with no line, no restart decision and no graceful shutdown, each of
which could wait on the dead member; pwrmgr powers the system off ([Supervision § Core Set and
System Death](../../../docs/supervision.md#core-set-and-system-death)).

1. **`should_restart(svc, exit_reason)`** evaluates the restart policy:
   * `POLICY_NEVER` → no restart.
   * `POLICY_ON_FAILURE` → restart iff `exit_reason >= EXIT_FAULT_BASE`
     (a fault or `EXIT_KILLED`; voluntary codes do not restart; per
     [service-definitions.md](service-definitions.md#restart)).
   * `POLICY_ALWAYS` → restart unconditionally.
   * A missing restart source (an empty `vfs_path`) reports
     `restart <name>: no vfs_path` and returns false.
   * The windowed restart budget (`restart_budget::RestartBudget`) is
     charged here: at most `RESTART_BURST` (3) restarts within one
     `RESTART_WINDOW_NS` (60 s) window, the window opening at the first
     restart after the previous one has passed. A spent window reports
     `restart budget spent: <name>`, at alert for a `critical = yes`
     service and at warn otherwise, and returns false
     (`permanent_death_outcome` then logs the outcome); a service that
     crashes less often than the budget allows restarts every time.
     The log sink's budget is charged at `svcmgr_defs::budget_clock`'s time, which
     leaves out the time its restarts waited (§ Hung log sink, Counting).
2. **Restart not permitted** → mark service inactive; route to
   `permanent_death_outcome`:
   * `system_critical` (`critical = yes`, per
     [service-definitions.md](service-definitions.md#critical)) → log
     `critical service unrecoverable: <name>` at alert, return `Unrecoverable`.
   * Otherwise (`critical = no`) → log `service down: <name>`, at info
     when the restart policy wanted no restart and at critical when it
     wanted one svcmgr could not make, return `Degraded`.
3. **Restart permitted** → call `restart_process`:
   * If `process_handle != 0`, send `procmgr_labels::DESTROY_PROCESS`, after whose reply no thread
     of the previous instance runs. Every service procmgr created has a handle, including devmgr and
     vfsd, whose handles init endows; memmgr and procmgr, which init creates by raw syscalls, have
     `process_handle == 0`.
   * Delete the dead instance's `thread_cap` and `aspace_cap`, svcmgr's
     references to the exited thread and its address space.
   * Wait for the previous instance's end on the entry's `end_queue`, as below (the release of the
     last instance).
   * Make the new instance's end queue, of one entry. A refusal of its memory fails the create as
     svcmgr's `CSpace` headroom refused does, with no process made.
   * Spawn a fresh instance via `create_from_file`, the core of the
     shared primitive [`walk_and_create_from_file`](#shared-spawn-primitives)
     (VFS path), replaying the recipe's `argv` / `env` from the stored
     [`RestartRecipe`](../src/service.rs).
   * Have procmgr post the new instance's end to that queue (`procmgr_labels::OBSERVE`), the entry's
     `end_queue` from here on. It comes before every other step on the child, so the teardown that
     follows a failure of one is waited for.
   * Re-apply the per-service namespace policy **and `cwd`** via
     [`apply_namespace_policy`](#shared-spawn-primitives).
   * Bind both death observers of the new instance (`bind_death_observers`)
     under the same slot and the next instance, so subsequent crashes route
     back to the same entry and a late post of the dead instance is dropped.
   * Start the child via [`start_process`](#shared-spawn-primitives)
     (`START_PROCESS`).
   * Serve the restart bootstrap rounds, re-resolving the recipe's
     `seed` names from the discovery registry in declaration order,
     each wait for a request watched for the new instance's death
     (§ Death detection).
   * On success: increment `restart_count` (a lifetime count for the
     restart log line), return `Restarted`.
   * When the new instance dies during its rounds: increment
     `restart_count`, and decide its death from step 1 with its exit
     reason. The entry names the dead instance, which the next restart
     releases as above.
   * On failure: any failure after `CREATE_FROM_FILE` destroys the new
     child via `DESTROY_PROCESS`, as first launch does; then route
     through `permanent_death_outcome`. The entry keeps the failed child's
     `end_queue`, so an attempt that follows waits for its teardown as for
     any instance's. A failed child has none when procmgr did not take the queue for it, or when its
     create reply never named it to svcmgr (below): the next attempt does not wait for it. A create
     procmgr refuses with `OUT_OF_MEMORY` is decided first, as below (the memory wait), and one
     whose binary was not read, or whose last instance is not released, waits to be made again (§
     Launch retry). A create whose reply caps never reach svcmgr needs no destroy: when the reply's
     cap transfer into
     svcmgr's CSpace fails, svcmgr receives `IPC_REPLY_TRANSFER_FAILED`
     with no process handle, and procmgr destroys the child it created
     (see the [procmgr IPC interface](../../procmgr/docs/ipc-interface.md)
     § Label 1), on first launch and on restart alike.

**The release of the last instance.** procmgr tears a destroyed process down after its reply to the
destroy, and posts the process's end once memmgr has reclaimed what the process and every process
below it held ([procmgr IPC interface](../../procmgr/docs/ipc-interface.md) § Label 8). Until that
post the previous instance's memory, devices and interrupts are not back, and a receive it was
parked in still stands on the service's endpoint, where a request it took would be lost. So svcmgr
makes no create, for a restart or a retry of one, before the post; the one exception is a failed
child that has no queue (step 3, On failure), which never ran. It waits for the post up to
`RELEASE_BOUND_MS` (500 ms, [docs/limits.md](../../../docs/limits.md)), its main thread serving
nothing else meanwhile. Past the bound the create fails at the step `release` with nothing made
(`CreateStep::Release`), and the service waits in the launch retry, the log sink in its memory wait;
each attempt there waits for the post again, up to the same bound. A teardown is as long as what the
instance held and as those procmgr runs before it
([docs/threat-model.md](../../../docs/threat-model.md) § IPC Handlers), so the retries, not the
wait, are what outlives a long one. A service that stays unreleased through all of them ends
permanently down. svcmgr releases the `end_queue` with the post, or when no instance follows. One
svcmgr could not make for devmgr or vfsd at registration is logged and leaves that service's first
restart with no wait; an instance svcmgr creates whose queue cannot be bound is a failed launch, as
one whose observers cannot be.

**The memory wait.** memmgr refuses a request from a budget node outside the system reserve that
would leave fewer free pages than the growth floor ([memmgr Memory Pool §
Allocation](../../memmgr/docs/memory-pool.md#allocation)). Its pressure level reads `CRITICAL` at
or below that floor and leaves it only once the free pool clears it by a hysteresis band
([§ Memory pressure](../../memmgr/docs/memory-pool.md#memory-pressure)), so a restart whose create
needs more than the margin of free pages above the floor has its create refused with
`OUT_OF_MEMORY`, at `CRITICAL` (as when oomd stops a service that is not the one holding the
memory) or below it. The level reads `CRITICAL` through the band above the floor too, where a
create smaller than the margin is admitted, so `CRITICAL` is no proof that a retry is refused.
Only memory coming free ends such a refusal, and memmgr signals a change of level but not memory
coming free otherwise. The
wait is one state machine, `svcmgr_defs::memory_wait` (host-tested over every transition), which
`restart.rs` and the main loop drive:

| State | Event | Next state |
|---|---|---|
| decided (step 1 charged the death's restart to the budget) | create refused for want of memory (procmgr's `OUT_OF_MEMORY`, the walk to the binary refused so, or svcmgr's own `CSpace` headroom or end queue refused), the service outside the reserve and not the log sink, svcmgr holding the pressure Notification | waiting |
| decided, a reserve service other than the log sink | the walk to its binary refused for want of memory, svcmgr holding the Notification | waiting |
| decided, the log sink | its create refused or failed in any way, with or without the Notification | waiting (the log sink's wait) |
| decided | any other create failure, procmgr's `OUT_OF_MEMORY` or svcmgr's headroom or end queue refused for a reserve service other than the log sink, or no Notification | down |
| waiting | a signal (a change of level) read below `CRITICAL` | retry (on a signal) |
| waiting | a signal read at `CRITICAL` | waiting |
| waiting, level read, or the log sink waiting | the retry deadline, armed `MEMORY_RETRY_MS` (1 s) ahead and moved by no other event, passes, whatever woke the main loop | retry (timed, counted only when the level reads below `CRITICAL`, and always for the log sink; with the level unread, of the log sink alone); the next deadline armed |
| waiting, the log sink not waiting | the level reads unread (memmgr did not answer) | waiting; deadline cleared, no timer |
| retry | the new instance runs | restarted |
| retry | the new instance dies during its bootstrap | a new death: step 1, charged |
| retry | create refused for want of memory as the entry above admits it for the service | waiting, a counted retry counted; down once the counted retries reach `MEMORY_RETRY_LIMIT` (60) |
| retry, the log sink | create refused or failed in any way | waiting, a timed retry counted; down once the timed retries reach `LOG_SINK_RETRY_LIMIT` (10) |
| retry | any other failure | down |

- **A walk refused for memory.** The root filesystem's driver is a reserve node, but it charges the
  nodes of its node table to a sub-node of its own outside the reserve ([memmgr Memory
  Pool](../../memmgr/docs/memory-pool.md) § Distribution policy, **System reserve**), so at
  `CRITICAL` it refuses the walk of a path no live endpoint has reached by a walk, create or rename
  when that needs a new page (`walk error=out-of-memory`). That refusal does not show the reserve
  spent, so every service waits on it, a reserve service included, as a service outside the reserve
  waits on procmgr's `OUT_OF_MEMORY`; procmgr's `OUT_OF_MEMORY` for a reserve service's account
  still puts it down, since only a spent reserve refuses that account, and so does svcmgr's headroom
  or end queue refused ([README.md](../README.md) § CSpace headroom), svcmgr's own account being in
  the reserve. A restart's walk is warm: the service's first start walked its binary on the driver's
  service endpoint, which keeps the node of an entry it reached while the entry exists, one it
  created or renamed into place included. oomd's restart, the one that ends an episode, therefore
  takes nothing outside the reserve, and the wait on a refused walk covers a path the first start
  did not reach, as a service's first start at `CRITICAL` may meet
  ([docs/supervision.md](../../../docs/supervision.md) § Core Set and System Death).
- **Waiting.** The entry is inactive, holds no instance, and records the death's exit reason and
  its timed retries (`ServiceEntry::memory_wait`); `handle_death` returns `WaitingForMemory`, on
  which the caller does nothing more, `critical = yes` or not. svcmgr logs `restart of <name>
  waits for memory`. svcmgr records memmgr's level after each refusal for want of memory and on
  each wake. While a restart waits and a level has been read, `CRITICAL` included, a retry deadline
  `MEMORY_RETRY_MS` ahead is armed once and kept (`MemoryWaits::poll_timer`): the main loop waits at
  most the time left to it and retries once it has passed, whatever woke it, so no stream of
  requests on svcmgr's endpoint holds a timed retry off. The timer runs at `CRITICAL` too, since
  the free pool moves inside the band with no signal. Otherwise (no restart waits, or memmgr did
  not answer) the deadline is cleared and the wait has no timeout, so svcmgr makes no idle
  wake-up.
- **Retry.** Every waiting service is retried on the wake that makes a retry due: its create is made
  again (`restart::retry_memory_wait`), charging the budget nothing, since the budget bounds deaths
  and step 1 charged this one; a retry on a signal is logged `restart of <name> retried:
  memory level fell` at debug. Retries on signals are bounded by the changes of level, and timed
  retries made below `CRITICAL` by `MEMORY_RETRY_LIMIT`, about a minute there with memory still
  short, after which svcmgr logs `restart of <name> given up`. A timed retry at `CRITICAL` is not
  counted: an episode oomd has yet to end spends none of the limit. A retry's refusal for want of
  memory logs nothing, so a wait that holds at `CRITICAL` adds no line per timed retry; the wait's
  own lines (`waits for memory`, `given up`, `service restarted`) report it.
- **The log sink's wait.** The log sink's permanent loss leaves the system with no log and, the
  sink being `critical = yes`, shuts it down, so one refused create, a sample of a reserve drawn
  for a moment or of a call that timed out, does not decide it. The log sink waits on any failure
  of its create, with or without the Notification, and its retry deadline runs whatever the level
  reads; a timed retry made with the level unread retries the log sink alone. Every timed retry of
  its wait is counted, at `CRITICAL` too, since a system with no log must not wait on an episode
  with no end, and it goes down once they reach `LOG_SINK_RETRY_LIMIT`, about 10 s. Its wait writes
  no line while no receiver exists: once a next instance runs, svcmgr writes the death's held lines
  (§ Supervision hierarchy), then
  `restart of logd waited <n> timed retries, first_failure=<failure> <cause>` and
  `service restarted`, `<failure>` naming the failure of the create that entered the wait:
  `out-of-memory` for procmgr's refusal for want of memory, a walk, svcmgr's headroom or the end
  queue refused so, `not-read` for a create whose binary was not read and `not-released` for one not
  made because the last instance was not torn down (§ Launch retry), `other` for any other.
  `<cause>` is that create's `svcmgr_defs::memory_wait::CreateCause`, `step=<step> elapsed_ms=<ms>`:
  `<step>` is `walk error=<error>` for the walk to the binary (`<error>` `io`, `timed-out`,
  `out-of-memory` or `failed`), `create label=0x<label>` for procmgr's error label, `call
  error=<code>` for the create call's transport error, `headroom` for svcmgr's `CSpace` headroom or
  the end queue refused, `release` for the last instance not torn down in time, `prepare` for a step
  of svcmgr's before the walk and `start` for a step after the create, and `<ms>` is the time from
  the create's start to the failure, which tells a bound that ran out (`FALLTHROUGH_TIMEOUT_MS` and
  procmgr's `FILE_CAP_CALL_TIMEOUT_MS`, 10 s each) from a failure answered at once. The restart
  writes no line of a failed step, from the walk to the bootstrap round, while no receiver exists (§
  Supervision hierarchy), so this line is where its cause is read. When the wait ends down, svcmgr
  writes them at once, with `restart of logd
  given up: create failed` and the waited line counting the last refused retry, on the serial driver
  itself unless svcmgr knows init-logd serves (§ Log sink start and emergency print). An instance a
  retry makes that dies during its bootstrap is a new death, charged to the budget; a wait it enters
  carries the timed retries and that failure on, so the log sink's whole wait stays within the
  limit, and its held lines name the death the wait restarted and count the instances that died
  since.
- **Down.** `permanent_death_outcome`: `critical` decides the rest, an `Unrecoverable` outcome
  starting the graceful shutdown. For the log sink it first writes the held lines, on the serial
  driver itself unless svcmgr knows init-logd serves (§ Log sink start and emergency print).

svcmgr waits on its own Notification (`std::os::seraph::memory_pressure_notification`, which the
std runtime registers for every process) in its main wait set (badge 2), and takes its bits before
it reads the level, so a change after the read signals again. A wake is a signal only when its bits
hold `MEMORY_PRESSURE_BIT` (`Wake::signal`): one carrying only `COMMIT_DRAW_ROOM_BIT`, an
opening of memmgr's draw room, is left to the timer, since no hysteresis band spaces the openings,
and a draw room that a waiting create's partial grants close and its teardown reopens would
otherwise retry it at once, uncounted, at each opening.

A waiting service is not running wherever svcmgr reports a service's state: a stop of it is refused
`NO_CANDIDATE`, `LIST_CANDIDATES` and `LIST_STOP_SOURCES` leave it out, no death post routes to its
inactive entry, and the shutdown path finds a waiting actuator down. Its provided endpoint outlives
the wait, as it outlives any instance: a client's call on it waits, unreceived, until the next
instance receives it, and waits for good if the service ends permanently down, as a call on any
service that is down does.

`route_death` reacts to `Unrecoverable` by calling `initiate_graceful_shutdown`, which derives a
SEND from the service endpoint of the shutdown actuator, the service whose recipe declares
[`shutdown_actuator`](service-definitions.md#shutdown_actuator), stamped with the badge of the
provides entry it names, and issues `pwrmgr_labels::SHUTDOWN` through it. An actuator whose entry is
active but whose current instance the kernel shows dead has its own death routed first, so it
restarts or ends down before svcmgr calls it. Edge case: with no actuator recorded, or the actuator
not running (its entry inactive, its own permanent death included), graceful shutdown is impossible;
svcmgr logs the degraded state and returns without calling (see
[service-definitions.md](service-definitions.md#critical)). The reply says that the machine still
runs, so svcmgr waits for it at most `SHUTDOWN_ANSWER_TIMEOUT_MS` (90 s, twice what the actuator's
own steps may take). Before it sends the request, svcmgr gives its log sender up to `PRINT_BOUND_MS`
to send the lines it still holds (`std::os::seraph::log::flush`), since the machine goes down
without svcmgr's exit. A refusal, a reply the protocol does not allow and an expired wait are each
logged, and svcmgr goes on supervising. An expired call leaves the request with the actuator, which
may still power the machine off.

---

## Launch retry

A file server that stalls or fails a read (slow hardware, error recovery, a loaded host) fails a
create that a later one can outlive, so svcmgr makes again a launch whose create failed because the
service's binary was not read, a first launch or a restart, within a bound of its own. It does the
same for a restart whose last instance procmgr had not torn down in time
(`CreateFailure::NotReleased`, § Decision tree, the release of the last instance): the teardown ends
on its own, and only its length is unknown. The bound, the delays and the hold of a launch behind
its provider are `svcmgr_defs::launch_retry`, host-tested; `restart.rs`, `definitions/reconcile.rs`
and the main loop drive them.

A create's binary was not read (`CreateFailure::NotRead`, the class `CreateCause::failure` gives)
when:

- the walk to the binary from svcmgr's root answered an I/O error or did not answer in time
  (`std::io::ErrorKind::Other` or `TimedOut`): vfsd answers `IoError` for a lookup that falls
  through to the root filesystem and has not returned within `FALLTHROUGH_TIMEOUT_MS` (10 s)
  ([vfsd namespace composition § NS_LOOKUP
  composition](../../vfsd/docs/namespace-composition.md#ns_lookup-composition)), as a file server
  does for a read it failed, and the std runtime maps that error, and an error label it does not
  know, to `Other`;
- procmgr refused the create with `IO_ERROR`, its read of the file having failed
  ([procmgr IPC interface](../../procmgr/docs/ipc-interface.md) § Label 1).

svcmgr bounds its own part of a file operation, since past vfsd the filesystem driver of the path's
partition serves it, which svcmgr does not trust: the calls of one operation end within
`FILE_OP_BOUND_MS` (20 s) in all, and one the bound ends fails with `TimedOut`. A create's walk is
made once, since these retries make the whole create again. An operation no retry follows, the walk
to a drivers directory or a configuration file, a configuration directory's listing, and the walk to
a service's subtree, working directory or state directory, is made again while it fails with either
error of the walk above, up to 3 times in all (`FILE_OP_TRIES`), so a driver that never answers
holds the main loop for 60 s per operation at most (`svcmgr_defs::file_ops`). A configuration file's
walk is made again together with procmgr's verified read of it, which procmgr bounds (31 s for the
largest) and whose failed read is `Other` too, so the two hold it for about 155 s per file at most.

The device phase of a system sleep, during which no filesystem driver answers what needs its disk,
counts against neither the bound nor the tries
([docs/power-management.md](../../../docs/power-management.md#what-a-client-sees) § What a client
sees). When an operation fails with either error of the walk, svcmgr asks devmgr whether a phase
overlapped it, on a SEND with `PHASE_QUERY` alone that it derives at its start from its own
registry source, waits an open phase out, and makes the operation again with its whole bound
(`svcmgr_defs::file_ops::through_phases`, [shared/held-disk](../../../shared/held-disk/README.md)).
svcmgr's main loop serves nothing meanwhile, as in any file operation; pwrmgr asks svcmgr for
nothing that ends a phase, and devmgr answers without svcmgr. procmgr waits a phase out by itself
in the create and the verified read.

The same answers come from a failure no retry outlives, a corrupt directory entry or a device gone.
Such a launch is retried within the bound all the same and given up at its end, about a minute
later, named; devmgr's create retry makes the same trade
([devmgr responsibilities § Create retry](../../devmgr/docs/responsibilities.md#create-retry)).

**The retries.** A launch refused so is made again after 1 s, and each later retry after twice the
delay before it: `LAUNCH_RETRY_LIMIT` (6) retries, at 1, 2, 4, 8, 16 and 32 s, 63 s of delay in
all. Each refusal is logged `<name>: binary not read, retry=<n> limit=6 delay=<ms> ms` at warn and
each retry `<name>: launch retried, retry=<n> limit=6` at debug. A launch refused after its last
retry is given up with `<name>: binary not read after 6 retries` at warn. For a restart whose last
instance is not released both lines read `last instance not torn down` for `binary not read`. The
restart budget is charged nothing: it bounds deaths, and a restart's death was charged when step 1
decided it. The main loop waits at most the time left to the earliest retry and makes every retry
due once it has passed, whatever woke it, as the memory wait's deadline is kept, so no stream of
requests on svcmgr's endpoint holds a retry off; with none waiting the timer is off.

**A first launch** keeps the service-table slot and death tag its first attempt reserved, inactive,
and every retry launches into them. A first launch given up is logged `launch failed: <name>` at
error, as any failed launch, its slot left inactive. `cargo xtask run` reads that line for a test
harness the image boots as a failed boot
([xtask/README.md § `cargo xtask run`](../../../xtask/README.md#cargo-xtask-run)), so its words
change only with that check. Retries run from the main loop, after the
reconciliation, which launches every other recipe meanwhile.

**A consumer of a waiting provider is held.** A provider whose first launch waits to be retried has
published none of its names, beyond those a seed cycle reserved for its seeds, and a consumer
resolves its seeds once, at its launch ([service-definitions.md §
Reconciliation](service-definitions.md#reconciliation)), so a consumer launched meanwhile would hold
nothing in that seed's slot for the life of its instance. A first launch a seed of which names a
name provided by a launch before it in launch order that waits, to be retried or held itself, is
held, logged `<name>: launch held, provider=<provider>`, and is made once no launch before it holds
it: its provider has launched, or the provider's retries are given up and the seed is unresolved, as
the seed of any provider whose launch failed is. Only launches before it in launch order hold a
launch, so a cycle of seeds holds nothing for good. The log sink declares no seed, but its round
resolves the `timed` publication at its first launch (`svcmgr_defs::LOG_SINK_RESOLVES`), so a launch
providing `timed` holds it as a seed's provider does. While the shutdown actuator's first launch
waits, to be retried or held, a graceful shutdown is held, logged `graceful shutdown held until the
shutdown actuator launches`, and started once it no longer waits, as a shutdown is held while the
serial clients wait ([service-definitions.md § Serial
clients](service-definitions.md#serial-clients)).

**A waiting first launch keeps what it launches with.** Its slot holds no recipe until it lands, so
svcmgr reads the first launches that wait, to be retried or held, beside the recipes: while the log
sink's waits, the serial clients' wait counts a log sink that will run
([service-definitions.md § Serial clients](service-definitions.md#serial-clients)), and while that
of a recipe that sets `pmu_authority` waits, svcmgr keeps the `PmuControl` source
([service-definitions.md § `pmu_authority`](service-definitions.md#pmu_authority)). While that
of a provider a seed cycle seeds ahead of its launch waits, svcmgr keeps the endpoints it created
for the provider and the names reserved on them, so the calls made through them wait; once that
first launch lands the provider's entry holds the endpoints, as any provider's, and once it is given
up, by the end of its retries or any other failure, svcmgr removes the names and deletes the
endpoints' sources, so those calls fail with `NoReceiver` ([service-definitions.md §
Reconciliation](service-definitions.md#reconciliation)).

**A restart** refused so, the death decided by step 1, waits in the launch retry
(`ServiceEntry::launch_retry`, the death's exit reason kept): `handle_death` returns
`WaitingForRetry`, on which the caller does nothing more, `critical = yes` or not, and the service
is not running, as a service in the memory wait is not. A retry (`restart::retry_launch`) ends
it:

| Retry's outcome | Next state |
|---|---|
| the new instance runs | restarted, `service restarted: <name>` |
| the new instance dies during its bootstrap | a new death: step 1, charged |
| create refused, the binary not read, or not made, the last instance not released | the next retry; down once the retries are given up |
| create refused for want of memory | the memory wait, as a decided restart's refusal (§ Decision tree) |
| any other failure | down |

Down is `permanent_death_outcome`, whose `critical` flag decides the rest. The log sink's restart
does not enter the launch retry: its memory wait takes any failure of its create (§ Decision
tree). A retry of the memory wait refused because the binary was not read ends the service down,
as any other failure of that retry does, so a restart moves from the launch retry to the memory
wait and never back, and its retries stay within both bounds. Its last instance is released by then:
only a create that was made is refused for want of memory.


---

## Shared spawn primitives

First-launch ([`definitions::launch`](../src/definitions/launch.rs))
and restart ([`restart::create_process`](../src/restart.rs)) share
the procmgr-side primitives below so a service's spawn shape is
identical across both code paths:

* [`mint_child_creator`](../src/restart.rs) — allocate a fresh
  bootstrap badge + badged SEND on svcmgr's `bootstrap_ep`.
* [`walk_and_create_from_file`](../src/restart.rs) — walk svcmgr's
  universal `root_dir_cap` for the binary path, then call
  `procmgr_labels::CREATE_FROM_FILE`, naming the binary by that path for
  procmgr's verification, with argv / env blobs in an argv/env Memory
  cap (`std::os::seraph::process::ArgvEnvCap`). Both paths build the
  blobs from the recipe: launch from the parsed `Definition`, restart
  from the stored [`RestartRecipe`](../src/service.rs). Before minting
  any cap the primitive fails (logged) when it cannot build
  that cap: blobs past the argv/env region, a backstop behind the
  parser's `TooLarge` rejection, or a run memmgr will not fund; on
  restart that failure fails the attempt and is routed through
  `permanent_death_outcome`. The restart calls its core,
  `create_from_file`, which writes no line of a refusal for want of
  memory: the restart logs that itself, once per create it decides and
  not on each timed retry of a memory wait (§ Decision tree). For the
  log sink's restart no step writes the line of its failure, from the
  walk to the binary to `START_PROCESS` and the bootstrap round (each
  takes the restart's `FailureLine`); the cause rides the waited line
  instead (§ Decision tree).
* [`configure_namespace_caps`](../src/restart.rs) — walk the optional
  `cwd` from svcmgr's universal root, then install the namespace cap and
  the `cwd` cap on the child via `procmgr_labels::CONFIGURE_NAMESPACE`.
  Each path resolves the namespace cap itself and feeds it in: launch
  from the parsed `Definition` (`definitions::launch`'s
  `configure_namespace`), restart through
  [`apply_namespace_policy`](../src/restart.rs), which resolves it for
  `NS_POLICY_UNIVERSAL` / `_SUBTREE` from the `ServiceEntry` and takes
  `cwd` from the `RestartRecipe`. Both paths install `cwd` identically,
  and neither sends `CONFIGURE_NAMESPACE` for a `namespace = none`
  service.
* [`start_process`](../src/restart.rs) — `procmgr_labels::START_PROCESS`.
* [`serve_boot_slots`](../src/definitions/launch.rs) — serve the child's bootstrap rounds on
  svcmgr's main thread. They end at one deadline over every round, counted from
  `START_PROCESS` (`svcmgr_defs::boot_round::round_deadline_ns`): the log sink's kill deadline
  (§ Hung log sink), and for every other service `BOOTSTRAP_ROUND_BOUND_MS` (12000 ms), the
  same measured value as `SINK_STEP_BOUND_MS` (docs/limits.md). A child that dies before its
  request ends them at once (§ Death detection). A live child whose request was not received by the
  deadline is logged at warn, `<name> hung in bootstrap, after=<ms> ms`, and routed as a death
  during its bootstrap with `EXIT_KILLED` (§ Decision tree): the routing's release
  (`release_instance`) destroys it, and its restart is charged to the budget as any death's. A
  service that keeps hanging so holds svcmgr's main thread for one bound per round until its
  budget ends it down, at most `2 x RESTART_BURST - 1` (5) rounds by the arithmetic of § Hung log
  sink, Counting, and `RESTART_BURST` (3) when its first restart opens the window, while none of
  its restarts waits to be made again: such a wait runs on its window.

The launch path is documented in [service-definitions.md](service-definitions.md#reconciliation).
The `.svc` recipe is the single source of truth for both paths: the fixed fields are recorded on
`ServiceEntry` and the argv / env / cwd / seed, the log-sink, debug-authority, stop-authority,
entropy-authority, PMU-authority, `oom_stop`, `reserve`, `private_image` and `session_creator`
flags, the `stop_source` class, and the scheduling fields on the parallel `RestartRecipe`, so a
restart reproduces the first-launch spawn shape byte-for-byte, except the log-sink round, whose
history-pull SEND is absent on a restart once procmgr reports init reaped (per
[service-definitions.md](service-definitions.md#log_sink)). The binary path is re-walked on every
spawn, so a binary update on disk is picked up by the next restart without code changes.

---

## Recipe storage

svcmgr records the parsed `.svc` recipe across two index-aligned heap
tables at reconciliation time. The recipe-derived fields live on
`ServiceEntry` (which also carries the runtime state `restart_count`,
`restart_budget`, `active`, `bootstrap_badge`, and `provided_endpoint`), each
string at its own length:

| Field | Source |
|---|---|
| `name` | `<name>.svc` filename |
| `vfs_path` | `binary = ...` |
| `restart_policy` | `restart = never \| on_failure \| always` |
| `system_critical` | `critical = yes \| no` |
| `ns_policy_kind` / `ns_subtree_path` / `ns_subtree_rights` | `namespace = ...` |
| `thread_cap` | endowment thread cap (bind-only) or `Launched.thread_cap` (svcmgr-launched) |
| `process_handle` | `Launched.process_handle` for svcmgr-launched; the endowed process handle for devmgr and vfsd; `0` for memmgr and procmgr (see DESTROY_PROCESS above) |
| `aspace_cap` | the endowed Control-only address-space cap for memmgr and procmgr; `0` otherwise |
| `end_queue` | the queue procmgr posts the running instance's end to, bound at the launch, at each restart, and at registration for devmgr and vfsd; `0` for memmgr and procmgr |
| `instance` | the death-tag instance: `0` for the first, one more per restart |
| `launched` | `true` when svcmgr launched the service from its recipe, `false` for a service init started; read by the stop eligibility rule ([service-definitions.md § `oom_stop`](service-definitions.md#oom_stop)) |
| `node_handle` | for an `oom_stop = yes` service, the node handle to the running instance's budget node, the create reply's cap after the thread and before any session creator (`CREATE_NODE_HANDLE`); `0` otherwise. Released with the instance's other caps when it dies, and replaced at each restart |

The launch surfaces svcmgr replays beyond that record (the argv / env / cwd / seed, plus the
log-sink, debug-authority, stop-authority, entropy-authority, PMU-authority, `oom_stop`, `reserve`,
`private_image` and `session_creator` flags, the `stop_source` class and the scheduling fields) are
held in a parallel [`RestartRecipe`](../src/service.rs) table (`ServiceTable.recipes`),
index-aligned with `services` by slot:

| Field | Source |
|---|---|
| `argv` | `argv = ...` |
| `env` | `env = ...` |
| `cwd` | `cwd = ...` |
| `seed` | `seed = ...` |
| `log_sink` | `log_sink = ...` |
| `debug_authority` | `debug_authority = ...` |
| `stop_authority` | `stop_authority = ...` |
| `entropy_authority` | `entropy_authority = ...`; cleared on every declaration after the first in launch order |
| `pmu_authority` | `pmu_authority = ...`; cleared on every declaration after the first in launch order |
| `oom_stop` | `oom_stop = ...` |
| `reserve` | `reserve = ...` |
| `private_image` | `private_image = ...` |
| `session_creator` | `session_creator = ...` |
| `stop_source` | `stop_source = ...` (`None` = unset); svcmgr lists a running source by it (`LIST_STOP_SOURCES`) |
| `priority` | `priority = ...` (`0` = unset) |
| `sched_max` | `sched_max = ...` (`0` = unset) |

`restart_process` replays every field on every respawn — argv/env, the
scheduling fields and the create flags `reserve`, `oom_stop`, `stop_source` and
`private_image` ask for (`CREATE_RESERVE`, `CREATE_NODE_HANDLE`, `CREATE_CONTAIN`,
`CREATE_PRIVATE_IMAGE`) into
`CREATE_FROM_FILE`, cwd
through `apply_namespace_policy`, seeds re-resolved from the discovery
registry, a fresh `DEBUG_AUTHORITY` and `STOP_AUTHORITY` cap, `EntropyControl` copy and
`PmuControl` copy after them,
and `log_sink` selecting the log-sink round — so a restarted child comes
back with the same surfaces first launch gave it, the log-sink round's
history-pull SEND aside.

---

## Supervision hierarchy

The supervision hierarchy, the core set, and the restart shapes are specified in
[Supervision](../../../docs/supervision.md); this section states svcmgr's part of them. svcmgr
supervises top-level services only. The drivers devmgr spawns and the filesystem drivers vfsd
spawns are not in its table, and none of them flows through the handover endowment
([Supervision § Supervision Hierarchy](../../../docs/supervision.md#supervision-hierarchy)).

The table below lists the services svcmgr currently binds or launches
(per the shipped and staged `.svc` files). A `restart = never` service
svcmgr launches (`svctest`, `ubench`) is supervised as any
other: its two death observers are bound before it runs, and it holds a
`ServiceEntry` ([service-definitions.md](service-definitions.md#reconciliation)).
Its death, a clean exit included, is routed by `restart::handle_death`,
whose first act is to log `service died: <name>` and its `exit_reason`,
before the restart decision, which for `POLICY_NEVER` is no restart: the
entry is marked inactive, its dead instance released, and the system
continues degraded. A test harness's death, before its pass marker or
after it, is thus on the boot log. The line goes to whichever logger
serves the log endpoint, as every svcmgr line does: real logd once it has
taken the handover, and init-logd before then; either writes it to the
serial console.

`svctest` and `crasher` are test-tier fixtures: their recipes
live in `/system/config/svcmgr/tests/` (svcmgr does not read it) and are staged
into `/system/config/svcmgr/services/` only for test boots — `crasher` is
co-staged with `svctest` (per [testing.md](../../../docs/testing.md#gating)).
Every recipe in `/system/config/svcmgr/tests/` is `critical = no` and staged
only by the test command that uses it. `crasher` and `stopsrc` are
`restart = always`; `crasher-boot`, `crasher-worker`, `crashd`, `memhog`,
`oomd`, `reserve-creator` and `sessiond` are `restart = on_failure`; the
others (`svctest`, `ubench`, `crasher-once`, `debug-echo`,
`device-sleep`, `gdb-target`, `hotplug-check`, `hotplug-check-disk`, `reboot`,
`suspend-alarm` and `suspend-press`) are `restart = never`. The services outside `tests/`
ship in `/system/config/svcmgr/services/` and load on every boot, except
that the functional harness boots drop `terminal` (per
[testing.md](../../../docs/testing.md#one-shutdown-invoking-harness-per-boot)
§ One shutdown-invoking harness per boot, Test isolation).

| Service | Source | Restart | Critical |
|---|---|---|---|
| `svctest` | svcmgr-launched (test-tier, staged) | `never` | `no` |
| `crasher` | svcmgr-launched (test-tier, staged) | `always` | `no` |
| `memmgr` | init-endowed (bind only) | `never` | `yes` |
| `procmgr` | init-endowed (bind only) | `never` | `yes` |
| `devmgr` | init-endowed (bind only) | `never` | `yes` |
| `vfsd` | init-endowed (bind only) | `never` | `yes` |
| `logd` | svcmgr-launched (log sink) | `on_failure` | `yes` |
| `timed` | svcmgr-launched (provider) | `on_failure` | `no` |
| `pwrmgr` | svcmgr-launched (provider) | `on_failure` | `no` |
| `crashd` | svcmgr-launched | `on_failure` | `no` |
| `sessiond` | svcmgr-launched (stop source) | `on_failure` | `no` |
| `terminal` | svcmgr-launched | `on_failure` | `no` |
| `acpid` | svcmgr-launched (provider) | `on_failure` | `no` |
| `oomd` | svcmgr-launched (stop-authority holder) | `on_failure` | `no` |
| `entropyd` | svcmgr-launched (entropy-authority holder) | `on_failure` | `no` |

memmgr and procmgr are in the core set and never restart; devmgr and vfsd
are not, and are fatal services that do not restart by design
([Supervision § Fatal Services](../../../docs/supervision.md#fatal-services)).
svcmgr holds none of the authority init created them with, so it could not
respawn any of the four
([Supervision § Restart Authority](../../../docs/supervision.md#restart-authority)).

`timed`, `pwrmgr`, and `logd` restart on a persistent endpoint
([Supervision § Restart Shapes](../../../docs/supervision.md#restart-shapes)).
`timed` and `pwrmgr` hold no
unique source cap — each re-acquires its authority on (re)start by
querying devmgr (`QUERY_DEVICE` on the rtc class SEND for timed, per
[timed/README.md](../../timed/README.md); `QUERY_SHUTDOWN_DEVICE` on RISC-V for
pwrmgr, per
[pwrmgr/README.md](../../pwrmgr/README.md)), and svcmgr re-serves a fresh
RECV on the persistent service endpoint so cached client caps survive the
restart. `logd` is the log sink: svcmgr holds the master-log endpoint
source for the system's life and mints each (re)launched logd a fresh RECV
on that persistent endpoint, so log senders' caps survive the restart (per
[service-definitions.md](service-definitions.md#log_sink)). A logd
restarted while procmgr does not report init reaped (`QUERY_INIT_REAP`, or the query fails) is
minted the first launch's round, since init-logd may still serve the endpoint: the round carries
the `HANDOVER_PULL` SEND, unless init-logd has exited, which revokes svcmgr's source of it;
a reaped answer also tells svcmgr that init-logd no longer serves (§ Log sink start
and emergency print). Any later restarted logd
skips the history pull, serves a fresh table
(which holds no sender's display name: logd refuses a sender's next message with `NAME_UNKNOWN`, and
the sender registers its name again and resends, so its lines render under
its name), and registers its death queue with procmgr, whose
`REGISTER_DEATH_EQ` takes it in place of the dead instance's
([procmgr IPC Interface](../../procmgr/docs/ipc-interface.md)
§ `REGISTER_DEATH_EQ`), so slot eviction resumes. svcmgr's death handler
writes none of a logd death's lines before the respawn: with no logd
receiving, each would wait in svcmgr's log sender's queue
([README § Log sender](../README.md#log-sender)), which gives nothing back, so svcmgr could not
print it when no instance follows. For the same reason the restart
writes no line of a step that fails, from the walk to the bootstrap round; the cause of the create
that enters the log sink's memory wait rides that wait's line (§ Decision tree). It holds them
until a receiver takes them (`SinkHeld`), with one line counting the instances that died during
their bootstrap before the new one and the restart's own lines last, and writes them once: when
the new instance has been served its bootstrap round and init-logd is certain to serve the endpoint
beside it (an instance with a handover source started while svcmgr knows init-logd serves,
`SinkStart::receives_before_gate`, § Log sink start and emergency print), it logs them at once;
for any other instance, which may have no receiver before its gate (kind `restart`, or one started
once an earlier instance may have released init-logd), it logs them when it reads the gate bit,
unless it printed them on the serial driver first,
at the report of a gate still closed, at the instance's kill (§ Hung log sink), or at the
instance's death with the lines still owed, so they are never written twice. Either way its log
sender's queue has room for all of them when it logs them (§ Log sink start and emergency print, the
gate's lines and the lines init-logd takes). When no
instance follows (the policy or the budget refuses the restart, or its
restart's memory wait ends down, § Decision tree), svcmgr writes them at once: it logs them while
init-logd is certain to serve the endpoint, and otherwise, with no receiver certain, prints them on
the serial driver itself (§ Log sink start and emergency print).
While that wait holds, svcmgr writes none of them. Before it writes
them it tells its log client that the receiver restarted
(`std::os::seraph::log::receiver_restarted`): a line its log sender sent while no instance
received left its later calls at the short bound `LOG_CALL_UNANSWERED_TIMEOUT_MS`, which a new
instance's answer can outlast, and a call that ends after its message was taken sends that line
twice. The one line
written before the respawn is a first launch's death before its bootstrap
request (§ Death detection), which init-logd, still serving the endpoint,
receives. A line about another service that svcmgr logs while no logd receives waits in the queue
and reaches the next instance under the time it was logged. procmgr's lines wait in its log sender's
queue alike ([procmgr § Log sender](../../procmgr/README.md#log-sender)), so
the stop and the teardown of the old instance and the create of the new one
wait on none of them. svctest's
`logd_restart` phase kills logd and checks both
([services/svctest/README.md](../../svctest/README.md)).

svcmgr's own death is not routed here, nor memmgr's or procmgr's: they
are the core set, and pwrmgr observes their deaths on the core-death queue
and powers the system off
([Supervision § Observing the Core Set](../../../docs/supervision.md#observing-the-core-set)).

---

## Log sink start and emergency print

Each log-sink instance signals the steps of its start on the Notification svcmgr gives it in slot 7
of its round ([service-definitions.md § `log_sink`](service-definitions.md#log_sink)), one bit each
(`logd_codec::sink_open`): `OWNER_STARTED` once its owner thread has started, `CONSOLE_WRITERS_OPEN`
once its console writers are open, and `GATE_OPEN` once its owner's gate is open and it receives on
the log endpoint ([logd handover protocol](../../logd/docs/handover-protocol.md#startup-ordering) §
Startup ordering). svcmgr reads them in its main loop (badge 3) and keeps one record of the running
instance's start (`svcmgr_defs::sink_watch::SinkStart`): its kind, the time of its `START_PROCESS`,
of its served bootstrap round, and of each bit's first read. The kind is `launch` for the first
launch, `handover-restart` for a restart before procmgr has reported init reaped (init-logd may
still serve the endpoint, and the round is the first launch's, § Supervision hierarchy), and
`restart` for one after it, which has no handover source. Before each start svcmgr clears the
Notification, so a bit the last instance sent is not read as the next one's; a console writers' bit
cleared so still releases the serial clients ([service-definitions.md § Serial
clients](service-definitions.md#serial-clients)). The record is dropped when the instance's death is
routed or it is killed (§ Hung log sink).

**What svcmgr knows of init-logd** (`svcmgr_defs::sink_watch::InitLogd`). init-logd serves the log
endpoint until an acknowledged `HANDOVER_RELEASE`, on which it exits, and procmgr reports init
reaped only some time after that exit (docs/process-lifecycle.md § Init reap), so procmgr's answer
cannot tell svcmgr that init-logd has stopped receiving. Only an instance with a handover source
sends the release, and it signals `OWNER_STARTED` before its first handover call ([logd handover
protocol](../../logd/docs/handover-protocol.md#startup-ordering) § Startup ordering). svcmgr
therefore keeps one fact, `serves` until such an instance may have released init-logd and `may be
released` from then on, for the rest of the boot. It folds each record it drops into the fact
(`InitLogd::after`): before the drop it reads the Notification once more, before the next start
clears it, so a bit the instance sent since the last read counts, and an instance with a handover
source known to have reached `owner` makes the fact `may be released`. With no Notification to read
the steps from, a served round does. init-logd can also end with no step bit svcmgr reads: by its
own death, or by the release of an instance whose step source svcmgr could not mint. So while the
fact is `serves`, svcmgr asks procmgr (`QUERY_INIT_REAP`) before it starts a log-sink instance and
before it writes a dead log sink's lines, and a reaped answer makes the fact `may be released`
(`InitLogd::after_reap`). Each record keeps the fact as it stood at the instance's start, and svcmgr
logs a line about the log sink's death or hang while an instance has not opened its gate only when
that start had init-logd certain beside it: an instance with a handover source started while the
fact was `serves` (`SinkStart::receives_before_gate`). The fact errs on the side of a print: after
an instance died inside its handover before init-logd acknowledged the release, init-logd still
serves while svcmgr prints, and the print can land beside init-logd's lines, as it can after a kill
at `owner` (§ Hung log sink, step 4).

On the gate bit svcmgr logs, at info,
`log sink open: <name> kind=<kind> round=<t> owner=<t> writers=<t> gate=<t>`, each `<t>` the time
from `START_PROCESS` to the step (`41 ms`), `-` for a step whose bit it did not read. A time is
when svcmgr read the bit, so the bits sent between two reads share one; a first launch's bits are
read after the reconciliation's other launches, so its times are upper bounds.

**A slow log sink.** An instance of kind `restart` is the log endpoint's only possible receiver:
until its gate opens nothing takes svcmgr's lines, so svcmgr holds the death's lines until it reads
the gate bit (§ Supervision hierarchy). It serves its other events meanwhile. A
line it logs meanwhile, of any other matter, waits in its log sender's queue ([README § Log
sender](../README.md#log-sender)) and is taken before the held lines, each stamped with the time it
was logged. No log call holds svcmgr's main loop, whatever a log sink does, so none delays the
report or the kill, but for the room svcmgr makes in a full queue for the lines init-logd takes
(below). svcmgr's other calls keep their own bounds: the create of a restart procmgr's,
the file operations of a launch `FILE_OP_BOUND_MS` a try, a sleep's device phase not counted
(§ Launch retry), a `SHUTDOWN`
`SHUTDOWN_ANSWER_TIMEOUT_MS`. The bootstrap round of another service's instance holds svcmgr's main
thread for up to `BOOTSTRAP_ROUND_BOUND_MS` (§ Shared spawn primitives), by which, as by those
bounds, the report and the kill can come later than their deadlines. svcmgr watches its gate
(`SinkStart::poll`): its main loop's wait is bounded by the time left, beside the memory wait's
timer and the serial clients' wait. When `SINK_OPEN_BOUND_MS` (8000 ms) have passed since the
instance's round, svcmgr reads the Notification once more, so a bit the instance sent while svcmgr
was busy counts, and when the gate is still closed it prints `log sink not open: <name>
reached=<step> bound=8000 ms` at error, `<step>` the last step it read (`round`, `owner` or
`writers`), then the held lines of the death the instance restarted, which are then written. It
reports once per instance and leaves the instance running until its kill deadline (§ Hung log sink);
at a gate that opens before the report svcmgr logs the held lines and the open line, and at one that
opens after it the open line alone. An instance of kind `launch` or `handover-restart` is not
reported: init-logd receives until its handover ends, and the serial clients' wait bounds its open
([service-definitions.md § Serial clients](service-definitions.md#serial-clients)). One started once
init-logd may have been released holds the held lines to its gate as one of kind `restart` does, and
prints them at its kill or at its death before its gate. When svcmgr holds no open Notification, it
reads no gate and the kill ends at the round (§ Hung log sink), so every instance that holds the
held lines to its gate is reported, of any kind, and the report prints them; its `<step>` is then
`round`, the last step svcmgr can read, not the step the instance stopped at.

**The gate's lines.** The held lines and the open line are the last of what svcmgr's log sender
queues while no log sink receives, and the queue (`log::SENDER_BYTES`, 16 KiB) drops the newest line
when it is full, so without a check the lines about the log sink's own death would be the ones lost.
svcmgr therefore logs them only when the queue has room for all of them, `GATE_LINES_MAX` lines of
the largest size (`std::os::seraph::log::queue_takes`, `log_gate_lines` in `main.rs`), so either all
of them are queued or none is. The sender only takes lines off the queue, and svcmgr's stop thread,
the other thread that logs, logs each line in a turn the main thread holds from its look at the room
to its last line (`log_turn.rs`), so the room it saw is still there when it logs. With no room they
stay owed, and svcmgr asks again every `GATE_LINES_RETRY_MS` (100 ms) while the gate is open and
lines are owed; an instance that dies meanwhile has them printed, as one that dies before its gate
does.

**The lines init-logd takes.** The lines svcmgr logs while init-logd serves (the held lines of an
instance `SinkStart::receives_before_gate` names, a hang's and the down lines) wait for no gate, so
when the queue has no room for `GATE_LINES_MAX` lines, svcmgr first has its log sender send what it
holds (`log_with_room` in `restart.rs`), for `PRINT_BOUND_MS` at most, the time a print of the lines
takes at most. What init-logd has not taken by then is dropped and counted, so the lines about the
log sink's death fit. That wait is on init-logd, never on logd, and only at a full queue.

**A dead log sink.** When the log sink ends permanently down (§ Decision tree), before
`route_death` starts any graceful shutdown, svcmgr writes the death's held lines, the line that says
why (`not restarted by policy: <name>`, `restart <name>: no vfs_path`,
`restart budget spent: <name>`, or `restart of <name> given up: create failed` when its memory wait
ends down), and the last line: `critical service unrecoverable: <name>`, at alert, for a
`critical = yes` sink, `service down: <name>` otherwise, each at the level the written path logs it.
While svcmgr knows init-logd serves the log endpoint (`serves`, above, procmgr asked once more),
init-logd is the UART's
only userspace writer
([console model](../../../docs/console-model.md#ownership-across-the-boot-lifecycle) § Ownership
across the boot lifecycle): svcmgr logs the lines, which init-logd takes. Otherwise no receiver is
certain, and svcmgr prints them. The lines' words come from one source (`svcmgr_defs::held_lines`),
from which svcmgr also logs them for every other service.

**The print** (`emergency.rs`; its bytes and calls are `svcmgr_defs::emergency`'s). svcmgr
resolves the serial class's first live driver as logd does: a SEND derived from the
`devmgr.class.serial` publication, then `QUERY_DEVICE` from ordinal 0. It writes each line above
debug as logd's serial sink writes a line of svcmgr's in its default fields,
`[<sec>.<usfrac>] <LEVEL> [svcmgr] <message>\r\n`, stamped with the time since boot, in
`SERIAL_WRITE_BYTES` calls of at most 512 bytes, then a zero-length `SERIAL_WRITE_SENT` barrier,
so the bytes are on the wire before a power-off. Each call, the query included, is bounded by
`PRINT_CALL_MS` (1000 ms), and the whole print by `PRINT_BOUND_MS` (2000 ms): a call is given
what is left of the print's bound when that is less (`svcmgr_defs::emergency::call_bound_ms`). The
print stops at the first call that fails or once its bound is spent, logs nothing, and deletes both
SENDs, so svcmgr holds no driver cap between prints. A boot with no serial driver prints nothing;
the down lines of a kill at `owner` whose destroy is not made or not answered are then logged
instead (§ Hung log sink, step 4).

## Hung log sink

svcmgr kills a log-sink instance whose start stops advancing, of every kind, before init's reap and
after it, so that the restart protocol brings up one that serves. The steps are those of the record
above: the instance's `START_PROCESS`, its served bootstrap round, and svcmgr's first read of each
bit. Its kill deadline (`SinkStart::kill_deadline_ns`) is the earlier of the last step plus
`SINK_STEP_BOUND_MS` (12000 ms) and `START_PROCESS` plus `SINK_START_CAP_MS` (13000 ms), so a
start that keeps advancing is killed only at the cap. The step bound is twice the worst step
measured on a healthy start, and the cap is set by the restart budget (below); both are
docs/limits.md rows. The main loop's wait is bounded by the time left to the deadline, as to the
report. When svcmgr holds no open Notification (it could not make one or add it to its wait set),
it reads none of an instance's steps, and a healthy start would not advance past its round: the kill
then bounds the round alone (`SinkStart::without_steps`). What svcmgr reports of such an instance
is then exactly this: a hang before its bootstrap request, killed at the deadline and written with
the step `created`; the report at `SINK_OPEN_BOUND_MS` after the round, made for every instance
that holds the held lines to its gate (§ Log sink start and emergency print), which says only that
svcmgr read no gate; and its death, routed as any death. A hang after the round is neither reported
nor killed: with no step to read, svcmgr cannot tell it from a healthy start.

**The bootstrap round.** While svcmgr serves an instance's bootstrap round, its main thread waits
for the instance's request. The round of a log-sink instance ends at the kill deadline
(`ipc::bootstrap::serve_round_until`), for the first launch (`serve_boot_slots`) and for a
restart (`restart_process`); every other service's rounds end at `BOOTSTRAP_ROUND_BOUND_MS` from
its `START_PROCESS` (§ Shared spawn primitives). logd makes its bootstrap
request before any call to another service
([logd handover protocol](../../logd/docs/handover-protocol.md#startup-ordering) § Startup
ordering), so the round waits on its runtime start alone. An instance that hangs before the request
is killed at the deadline as below, its hang written with the step `created`.

**The kill.** At the deadline svcmgr reads the Notification once more, so a step the instance made
while svcmgr was busy counts and moves the deadline. When none did:

1. svcmgr writes `log sink hung: <name> reached=<step> after=<ms> ms` at error, `<step>` the last
   step it read and `<ms>` the time since `START_PROCESS`, unless its report already named the
   step, then the held lines the instance still owes (§ Supervision hierarchy). It writes first,
   since the destroy takes the instance's retained lines with it. How it writes them follows the
   UART's writer (`svcmgr_defs::sink_watch::kill_lines`):
   - An instance init-logd was certain to serve beside (`SinkStart::receives_before_gate`, § Log
     sink start and emergency print) killed at `created` or `round` has not begun its handover,
     so init-logd serves the log endpoint and is the UART's only userspace writer: svcmgr logs the
     lines, and init-logd takes them at once from svcmgr's log sender.
   - Such an instance killed at `owner` may be inside its handover, with init-logd released or
     not: a log call could go to an endpoint no one drains, and a print could land beside
     init-logd's lines. svcmgr writes nothing at the kill; the hang goes with the held lines of
     the death svcmgr routes (steps 2 and 3), or with the down lines (step 4).
   - Otherwise svcmgr prints them on the serial driver (§ Log sink start and emergency print): an
     instance of kind `restart` has no init-logd beside it, one started once init-logd may have
     been released has none certain, and one at `writers` follows init-logd's acknowledged
     release, or the end of its handover attempts with none, after which init-logd still serves
     and the print can land beside its lines (step 4).
2. When the instance's death is already posted, svcmgr routes it as any death, its held lines
   starting with the hang as in step 3, with no destroy time. Otherwise, while
   memmgr and procmgr are alive as far as svcmgr knows, it sends `DESTROY_PROCESS` on the
   instance's process handle, bounded by `SINK_DESTROY_BOUND_MS` (2000 ms)
   (`svcmgr_defs::sink_watch::Destroy`).
3. **Answered:** svcmgr routes the death as `EXIT_KILLED` through the decision tree (§ Decision
   tree), charged to the restart budget as any death. The death's held lines start with the hang,
   `log sink hung: <name> reached=<step> after=<ms> ms destroy=<ms> ms`, the last field the
   destroy's time. After a kill at `owner` they are the hang's only write, and the killed
   instance makes what svcmgr knows of init-logd `may be released`, so they are held to the next
   instance's gate or printed, never logged to an endpoint no one may drain. When a restarted
   instance is in turn killed in its bootstrap round, its hang adds a line of its own, after the
   line counting the deaths during bootstrap, and never replaces the routed instance's
   (`svcmgr_defs::held_lines::Hangs`).
4. **Unanswered, refused, or not made:** the log sink ends down at once, with the reason
   `restart of <name> given up: destroy unanswered` (or `destroy refused`) at warn after the
   hang line, and the down lines of § Log sink start and emergency print. svcmgr makes no further
   call to procmgr on that path, since the next instance's create is a call to the same procmgr: it
   writes the lines as it wrote the hang, logged or printed, and prints them after a kill at
   `owner` (`sink_watch::not_destroyed_lines`), without the `QUERY_INIT_REAP` query. Lines are
   logged only when init-logd was certain to serve beside the instance, which then takes them.
   After a kill at `owner` the instance's own handover may
   have released init-logd, so a log call could go to an endpoint no one drains, and these are the
   last lines before a critical sink's shutdown. When the print reaches no serial driver (the
   class or the driver is not resolved within its bound, so no write call is made), svcmgr logs
   the lines instead, for init-logd to write when
   it still serves; a print that made a write call, whole or cut short, is not followed by a log
   (`svcmgr_defs::emergency::log_unprinted`). The print lands inside init-logd's last lines only
   when init-logd still serves: when the hang lies inside the handover, when the instance reached
   `writers` after its handover attempts ended with no acknowledgement, or when an earlier instance
   reached `owner` (with no Notification to read, had its round served) and died before init-logd
   acknowledged its release (§ Log sink start and emergency print)
   ([console model](../../../docs/console-model.md#ownership-across-the-boot-lifecycle) § Ownership
   across the boot lifecycle).
   A `critical = yes` sink then starts the graceful shutdown.

**Counting.** A kill is a death, and the protocol gains no rule for it. From one hung instance's
`START_PROCESS` to the next's a kill takes at most the cap, one whole write of its lines
(`PRINT_BOUND_MS`: the report's print, which can run past the cap, or the kill's, which is made only
when the report was not), the destroy's bound, the wait for the killed instance's release
(`RELEASE_BOUND_MS`), and the next create (2000 ms, the measured worst rounded up): 19.5 s. A line
svcmgr logs adds nothing to it, since its log sender makes the call; the room svcmgr makes for a
kill's logged lines (§ Log sink start and emergency print) takes the place of a print and has its
bound. A bootstrap round of another service's instance does: svcmgr's main thread serves it for up
to `BOOTSTRAP_ROUND_BOUND_MS` (12000 ms), and the watch's deadlines pass unread meanwhile. The 19.5
s and the counts below hold while no other service hangs before its bootstrap request; each one that
does delays the log sink's kills by at most its own rounds before its budget ends it down, `2 x
RESTART_BURST - 1` (5) rounds by the same arithmetic, 60 s and their creates, and only while it
hangs. A file operation of svcmgr's that a filesystem driver does not answer delays them too, by up
to 60 s each, and by the length of a system sleep's device phase that overlaps it (§ Launch retry);
the counts hold while every driver answers. A restart whose
attempt fails, its teardown outlasting `RELEASE_BOUND_MS` among the causes, waits in the memory wait
and adds nothing to the window: the log sink's budget is charged at a clock that stands still from
the first failed attempt until the one that starts an instance (`svcmgr_defs::budget_clock`), since
an instance that does not run shows nothing of whether the next one hangs. `RESTART_BURST` (3) such
kills fit in one `RESTART_WINDOW` (60 s), which a host test asserts
(`sink_watch::restart_burst_kills_fit_in_one_restart_window`), so a window a kill opens is spent at
the fourth death. The window opens at the first restart after the last one passed, so a window the
restarts before the hang opened can take one kill and pass before the next: a hang that persists
ends the log sink down within `2 x RESTART_BURST - 1` (5) kills, 97.5 s from the first hung
instance's `START_PROCESS`, whatever the budget held when it began, as a host test asserts
(`sink_watch::a_hang_that_persists_ends_down_within_twice_the_burst_less_one_kills`), plus at most
`LOG_SINK_RETRY_LIMIT` timed retries, and their attempts, for each restart that waits.

**Not covered.** An owner that wedges after its gate opened sends svcmgr no signal; its senders
fall to their `LOG_CALL_UNANSWERED_TIMEOUT_MS` bound (docs/limits.md), svcmgr's log sender among
them, while its main thread goes on.

---

## Summarized By

[Console Model](../../../docs/console-model.md),
[Process Lifecycle](../../../docs/process-lifecycle.md),
[Supervision](../../../docs/supervision.md),
[services/fixtures/service-modes/README.md](../../fixtures/service-modes/README.md),
[services/logd/README.md](../../logd/README.md),
[logd handover protocol](../../logd/docs/handover-protocol.md),
[logd IPC interface](../../logd/docs/ipc-interface.md),
[services/pwrmgr/README.md](../../pwrmgr/README.md), [services/svcmgr/README.md](../README.md),
[svcmgr IPC Interface](ipc-interface.md), [`.svc` Service Definitions](service-definitions.md)
