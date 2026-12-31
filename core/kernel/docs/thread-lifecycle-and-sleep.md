# Thread Lifecycle and Sleep List Invariants

This document specifies the cross-cutting invariants for thread lifecycle transitions
(`sys_thread_start`, `sys_exit` / `sys_aspace_exit`,
`dealloc_object(Thread)`, and the address-space hold, `sys_aspace_hold` / `sys_aspace_release`), the
per-CPU sleep lists (`SleepList`: one deadline heap and one lock per CPU), and the timer that ends a
timed wait in `sleep_check_wakeups`.

---

## Document Boundary

This document is a sibling of [scheduling-internals.md](scheduling-internals.md) and binds the
same authority for the surfaces below; cross-cutting concurrency rules established there (lock
hierarchy, cross-CPU TCB ownership, wake protocol) MUST hold here.

Cross-cutting concerns owned by [scheduling-internals.md](scheduling-internals.md) — lock hierarchy,
the global wake protocol, IPI taxonomy, BSP boot transient, atomic-ordering invariants, the
IPC-blocking field group of TCB ownership — are NOT restated here. Where this document references
them it links back; where this document adds rules they MUST be consistent with the parent
invariants.

| Doc | Owns |
|---|---|
| [scheduling-internals.md](scheduling-internals.md) | Lock hierarchy, cross-CPU TCB ownership table, wake protocol, BSP boot transient, IPI taxonomy, atomic ordering pairings. |
| **This document** | Sleep-list invariants, storage, and per-CPU servicing model (including how the timer ends a timed wait); `sys_thread_start` / `sys_exit` / `sys_aspace_exit` state-machine table and the `Exited` commit that ends the thread's wait (`commit_exited`); the upcall cancel-and-wake protocol (`abandon_wait`); the address-space hold and release protocol (`hold_space`, `release_space`); `dealloc_object(Thread)` cross-CPU drain protocol; the `BlockedOnReply` reply-slot protocol (every writer of `reply_tcb`). |
| [scheduler.md](scheduler.md) | Scheduling algorithm (priority, FIFO, slice, affinity, idle role). |
| [ipc-internals.md](ipc-internals.md) | IPC primitive object layouts and syscall paths. |
| [wait-protocol.md](wait-protocol.md) | The states of a waiting thread, the events that end a wait, the guarantees of both, and the model the wait code is held to. |

---

## Surface

In scope (this document is the authoritative reference consulted before any change that
touches these):

- `core/kernel/src/sched/mod.rs` — `SleepList`, `arm_sleep_deadline`, `sleep_list_add`,
  `sleep_list_remove`, `sleep_check_wakeups`, `sleep_deadline_after_ms`, `commit_wait`,
  `end_blocked`, `abandon_wait`, `bind_queued_caller`,
  `commit_start`, `with_held_frame`, `post_death_notification`, `commit_exited`, `commit_resident`,
  `exit_current`, `wait_until_off_cpu` (drain steps 8-9),
  `stop_bound_batch`, `select_target_cpu_excluding`, `prod_remote_cpu`, `pin_thread_aspace`.
- `core/kernel/src/sched/wait_word.rs` — `WaitWord`, the word each event exchanges to end a wait.
- `core/kernel/src/sched/deadline_heap.rs` — `DeadlineHeap`, `DeadlineNode`, the sleep list's
  storage.
- `core/kernel/src/sched/sleep_home.rs` — the Kani model of which list an entry is on (Sleep List
  Invariant 1).
- `core/kernel/src/sched/turn.rs` — `rebind_reply`, `claim_as_caller`, `reclaim_turn`: the accesses
  of `reply_tcb` that move a caller's turn.
- `core/kernel/src/sched/hold.rs` — `HoldState`, `HoldMark`, the hold decisions, `hold_space`,
  `release_space` (§ Address-Space Hold), and the hold diverts they drive in `enqueue_and_wake` and
  `schedule()`'s requeue (`core/kernel/src/sched/mod.rs`).
- `core/kernel/src/syscall/mem.rs` — `sys_aspace_hold`, `sys_aspace_release`.
- `core/kernel/src/sched/thread.rs` — `ThreadState`, `IpcThreadState`, `WaitResult`, TCB.
- `core/kernel/src/syscall/{thread,mod}.rs` — `sys_thread_start`, `sys_thread_read_regs`,
  `sys_thread_write_regs`, `sys_thread_read_mem`, `sys_thread_write_mem`, `sys_thread_set_priority`,
  `sys_thread_set_affinity`, `sys_exit`, `sys_aspace_exit`, `sys_thread_sleep`,
  `upcall_may_cancel`, and the self-teardown epilogue of `syscall::dispatch`.
- `core/kernel/src/ipc/upcall.rs` — `post`, which ends the target's wait and wakes it (§ Upcall
  Cancel-and-Wake Protocol).
- `core/kernel/src/ipc/fault.rs` — `publish_bindings`, which ends the wait of a delivery whose
  binding changed.
- `core/kernel/src/syscall/ipc.rs` — `sys_ipc_call`, `sys_ipc_recv`, `sys_notification_wait`,
  `sys_event_recv`, `sys_wait_set_wait`, `sys_ipc_reply`, `sys_ipc_reply_recv`, `deposit_reply`,
  `reply_to_call`, `finish_reply`.
- `core/kernel/src/ipc/mod.rs` — `WaitQueue`, `wait_at`, `finish_wait`, `leave_queue`,
  `arm_timed_park` (invariant 8), `cancel_timed_entry` (invariant 7).
- `core/kernel/src/ipc/{notification,event_queue,wait_set}.rs` — the events at those objects.
- `core/kernel/src/ipc/endpoint.rs` — `endpoint_call`, `endpoint_recv`, `endpoint_try_recv`,
  `endpoint_reply`, `end_call`, `take_caller_back` (every access of `reply_tcb` that is not in
  `turn.rs`).
- `core/kernel/src/cap/object/mod.rs` — `stop_thread` and `free_thread` (the two halves of a
  `Thread`'s teardown), `end_dying_waits`, `defer_self_teardown` (§ Self-teardown).
- The fault handlers in `core/kernel/src/arch/{x86_64/idt.rs,riscv64/interrupts.rs}` that drive
  thread-fault exits (fault → `Exited` transition).

---

## Sleep List Invariants

Each CPU owns one sleep list (`SleepList`, one cache-line-aligned element per CPU of the
`SLEEP_LISTS` per-CPU slab): a min-heap of tick deadlines (`sched::deadline_heap`) threaded through
the waiting TCBs' `sleep_node` fields, so it holds one entry per thread and preallocates nothing,
with its own leaf lock. A TCB is on a list after `sleep_list_add` linked its node with a non-zero
`sleep_deadline`, on the list of the CPU its `sleep_cpu` names (invariant 1). Each CPU's timer tick
pops its own list's expired minimum entries under that list's lock, at most `SLEEP_WAKE_BATCH` (64)
of them. In the same hold it ends the wait of each popped thread by the exchange of the thread's
wait word ([wait-protocol.md](wait-protocol.md)), whatever the thread waits for: a plain sleep, an
endpoint call or receive, a wait-set wait, a notification wait or an event-queue receive. It then
drops the lock and wakes them. It takes no lock of the object a thread waits at: the thread stays
linked there, and leaves the queue itself when it runs (invariant 6). Entries past the batch stay
listed, expired, and the CPU's next ticks pop them, earliest first. So a tick masks interrupts for
at most `SLEEP_WAKE_BATCH` timeouts, whatever the number of deadlines callers set to expire together
and however busy the objects are. What a timed wake waits for, from its deadline to the timer's
wake, is stated once, in § Timed-Wake Delay below.

The lists are per CPU so that no sleep, wake or timeout serialises every CPU on one lock: the common
case, a thread that sleeps and times out on its own CPU, touches only that CPU's lines, and an event
that ends a timed wait on another CPU takes the one list lock its `sleep_cpu` names, contended only
by the events that end the waits of that CPU's sleepers. Each list records its earliest key
(`SleepList::earliest`, written under its lock after every change), which its CPU's tick reads
without the lock, skipping the pop while it is ahead of the current tick. Deadlines stay on the one
global clock (`current_tick`), every running tick has the same rate, and a CPU whose tick is stopped
arms its timer for the tick its list's earliest key falls in ([scheduler.md](scheduler.md) § The
Stopped Tick), so a deadline is resolved by the timer interrupts of its list's CPU at the resolution
of a single list. The pop costs one heap operation per
expired entry, not a scan of every entry.

**Invariants the sleep list MUST hold:**

1. **An entry is on the list its `sleep_cpu` names, and every operation on it takes that list's
   lock.** The thread records the CPU it runs on in its TCB's `sleep_cpu` before it stores its
   deadline (`arm_sleep_deadline`, both Relaxed), and it does both before anything can end the wait
   and remove the entry (invariant 8), so an event that finds the deadline finds the CPU with it:
   `sleep_list_add`, every `sleep_list_remove` and the pop lock that one list (`home_list`). The
   thread is not preemptible between its stores and its add, so the add locks its own CPU's list;
   were it moved in between, the add would lock the list its `sleep_cpu` names, still the one every
   remover locks. A thread's `sleep_cpu` changes only at its next timed wait, after its previous
   entry left its list. Until its first one it is `NO_SLEEP_CPU`, and a `sleep_list_remove` then
   returns with no lock taken. The `sleep_home` Kani model checks, over every interleaving of wait,
   migration, add, remove and pop on two CPUs, that a linked node is on its `sleep_cpu`'s list with
   a non-zero deadline.

   **A sleep-list lock is leaf-only.** Per
   [scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy) rule 3: at
   most one is held, and nothing is taken under it. An event at an object nests it inside the
   object's lock, and an event from outside inside the thread's `sched_lock`. The timer drops it
   before it takes a thread's `sched_lock`.

2. **A listed TCB has begun a timed wait.** Its `ipc_state` is `None` (plain sleep), or the state of
   a wait at an object with a non-null `blocked_on_object`, once its commit has written them; the
   timer can end the wait before that. A timed `SYS_IPC_CALL` keeps one entry while it is queued and
   while it awaits its reply. No fault delivery has a deadline.

3. **An entry and its deadline go together.** `sleep_deadline` is set by the thread before
   `sleep_list_add`, which keys the TCB's node with it. It is cleared only under the lock of its
   `sleep_cpu`'s list, together with the entry: by the timer's pop, or by `sleep_list_remove`, which
   unlinks the TCB's node if linked and returns whether the deadline was still non-zero.
   `sleep_list_add` refuses (`SleepAddError::Cancelled`) a TCB whose deadline is already 0 under the
   lock, whose wait an event has then ended, and never lists a TCB twice (its one node; a second add
   re-keys it, debug-asserted). So no entry outlives its wait, and one `sleep_list_remove` leaves
   none behind. `sleep_deadline_after_ms` never yields 0.

4. **There is no capacity.** Each entry is the waiting TCB's own node, so `sleep_list_add` lists
   every wait that no event has ended: a sleep never fails for room, and a timed wait never
   times out before its deadline.

5. **Each CPU times out its own list.** Every CPU's `timer_tick` calls `sleep_check_wakeups` on its
   own list, before it takes its scheduler lock. A CPU stuck in an interrupt-disabled critical
   section, or halted, delays the timeouts of the entries on its own list. Another CPU's tick takes
   some locks with a blocking acquisition, and while the stuck or halted CPU holds one of them that
   tick spins on it, with interrupts masked, and stops: every timeout and wake that CPU's tick owes
   waits, not only the one that needs the lock. Those locks are the CPU's own sleep-list lock (the
   pop); the `sched_lock` of a caller that timed out at its server, to take it back; a woken
   thread's `sched_lock` and the run-queue lock of the CPU the wake links it on, which can be any
   CPU (`enqueue_and_wake`); the CPU's own run-queue lock and its running thread's `sched_lock` (the
   tick's accounting); the kernel log's binding lock, its reader's notification lock and the lock of
   a wait set holding that notification, with the woken reader's locks above
   (`klog::signal_pending`); the log's lock and the console's (the log's stall check, when it finds
   a stall); and, when the tick reschedules, the run-queue locks and the tag pool's lock
   `schedule()` takes. The lock of an object that threads wait at is not among them for any timeout.

6. **The timer ends a wait by the thread's word, under the list's lock.** A CPU's tick pops the
   entries of its list whose deadline has passed, up to its batch, under its list's lock. For each
   it exchanges the thread's wait word (`WaitWord::end` with `Ender::Timer`), and then clears the
   `sleep_deadline` with a Release `swap` (debug-asserted non-zero and equal to the node's key,
   invariant 3). The exchange decides:
   - It ended the wait: no other event had, and none does after. The timer leaves
     `WaitResult::TimedOut`, and keeps the TCB in its list's batch (`SleepList::batch`, reached only
     by its own CPU's non-reentrant timer path). It wakes the thread after the unlock, in deadline
     order. The thread's system call returns what its timeout returns: `WouldBlock`, or for
     `SYS_NOTIFICATION_WAIT` success with no bits, or for `SYS_THREAD_SLEEP` success.
   - An event had ended the wait: that event owes the result and the wake, and the timer touches the
     thread no more. The event removes the entry under this lock before it wakes the thread
     (invariant 7), so the TCB is live in this hold, and the entry is never one of an earlier wait.

   A thread that a server has as its caller is taken back from it before the wake, under the
   caller's own `sched_lock` ([§ BlockedOnReply Edge](#blockedonreply-edge--symmetry-rules), actor
   4). A thread that is still linked in a queue leaves it itself, in `ipc::finish_wait`, unless an
   event at the object or the end of the object took it off first.

7. **Every event that ends a wait removes the entry before its wake.** After its exchange and before
   its `enqueue_and_wake`, the event calls `ipc::cancel_timed_entry`: a load of `sleep_deadline`
   with Acquire, and `sleep_list_remove` when it is not zero. A deadline of 0 means no entry: the
   wait had none, or the timer has popped it and is done with the TCB, whose clear the load pairs
   with. The thread cannot begin another wait before the wake, so the removal never takes the entry
   of a later wait. An event at the object does this in the hold of the object's lock
   (`WaitQueue::end_wait_of`), an event from outside in the hold of the thread's `sched_lock`
   (`sched::abandon_wait`, the commit of `Exited`), a server at the end of a call with no lock
   (`ipc::endpoint::end_call`), and the thread itself at a commit that ends the wait
   (`sched::commit_wait`).

8. **A timed wait is listed before its commit.** The thread begins the wait (`thread::begin_wait`),
   then arms its deadline and lists itself (`ipc::arm_timed_park`), then commits
   (`sched::commit_wait`). At a notification, an event queue, a wait set or an endpoint's queue it
   does all three in the hold of the object's lock that links it (`ipc::wait_at`), so no event at
   the object comes between. In a call that found a receiver, and in a receive that waits in its
   CPU's slot, no lock keeps the events out: an event can end the wait once the thread's name is
   published, and the timer can end it once the thread is listed. An event that comes between the
   deadline's store and the add clears the deadline, and the add then refuses. In every order the
   commit finds a wait that is over and does not block, or blocks for the wake that is owed
   ([wait-protocol.md](wait-protocol.md)).

9. **The owed wake keeps the TCB allocated, and nothing else is needed.** The timer's exchange
   leaves the wake owed in the word, and the wake settles it, so the free of the thread waits for it
   (Drain Protocol, step 10). That is within the tick that popped the entry. The timer holds no
   pointer to the object the thread waits at.

### Timed-Wake Delay

The delay from a timed wait's deadline to the timer's wake of it is the sum of the terms below. `c`
is the CPU whose list holds the entry (the thread's `sleep_cpu`). The wake then runs as any
cross-CPU wake does, within the terms of [scheduler.md § Wake
Preemption](scheduler.md#wake-preemption), "Latency bound". The terms are stated here only; other
documents cite this subsection.

| Term | CPU | Bound |
|---|---|---|
| The thread's own path from its deadline to its listing, when the listing comes later: a syscall takes its deadline before it reaches the object and lists the entry when it has begun the wait (`arm_timed_park`, behind its ticket on the object's lock) | The thread's | Its path from the deadline to the add, the lock's holders ahead of its ticket among it ([scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy)); none when the entry is listed before the deadline |
| The rounding of the later of the deadline and the listing to the CPU's next tick | `c` | One tick; less when `c`'s tick is stopped, its timer being armed for the start of the deadline's tick ([scheduler.md § The Stopped Tick](scheduler.md#the-stopped-tick)) |
| The CPU's interval with interrupts masked, which holds its tick off, and the tick's work before the pop (`timer_tick`: the watchdog dump's one registry batch, the kernel log reader's signal) | `c` | That interval ([scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy) and the length of the syscall the CPU is in), and the fixed work of one tick |
| The holders of the list's lock ahead of the pop: a thread's add, the remove of an event that ends a wait, the watchdog's sleep-list dump | `c` | One hold per CPU waiting before it: a heap operation, or the dump's walk of at most its limit of entries |
| The full batches of due entries ahead: a tick pops at most `SLEEP_WAKE_BATCH` (64) entries, earliest deadline first, and leaves the rest listed | `c` | One tick for each full 64 due entries keyed at or before the deadline, bounded only by how many are due |
| The entries of its own batch: the pop of all of them, then the wakes of those ahead of it | `c` | 64 heap operations and exchanges in one hold, and 63 wakes, each with one hold of the thread's `sched_lock` more when a server had it |

The bounds hold while `c` runs. A CPU that is stopped ([cpu-stop.md](cpu-stop.md) § The threads of a
stopped CPU) takes no tick, so an entry on its list waits for its restart as well.

A thread that was linked at an object leaves its queue when it runs, behind one ticket on the
object's lock, before its system call returns. That is part of its return, as the wait for any lock
in a system call is, and delays no other thread's timeout.

---

## Lifecycle State Machine

This table is the authoritative per-transition rule set for the lifecycle syscalls. It refines the
[ThreadState Transitions](scheduling-internals.md#threadstate-transitions) table in
`scheduling-internals.md` by binding each `sys_thread_*` syscall to the canonical helper / lock(s)
the handler uses for the target's `state` write.

| Syscall | Source state | Destination state | Performing CPU | Canonical state-write helper |
|---|---|---|---|---|
| `sys_cap_create_thread` | (uninit) | `Created` | calling CPU | none — TCB not yet visible to schedulers; written in-place during construction. |
| `sys_thread_write_regs` (first frame) | `Created` | `Created` | calling CPU | does NOT touch `state`; writes the first register frame below the kernel stack top, `trap_frame` and the TLS base in `saved_state`, inside `sched::with_held_frame` under the target's `sched_lock` alone (a thread that never ran is `current` on no CPU, *Residence* R0 of scheduling-internals.md), so a concurrent `sys_thread_start`'s commit (which takes that lock) lands wholly before (the write is refused) or after it. |
| `sys_thread_start` | `Created` | `Ready` | calling CPU | `commit_start(target)`: under the target's `sched_lock` alone, refuses a target that is not `Created` or whose registers were never written (`trap_frame` null), and otherwise commits `Ready`, advancing the TCB's `start_seq`. A `Created` thread is on no run queue, `current` on no CPU, saved (`context_saved == 1`) and owed no wake, so nothing is waited for, and of several concurrent starts one succeeds. Then `enqueue_ready_thread(target_cpu, start_seq)`; it (not `enqueue_and_wake`) is used because the gated wake would coalesce an already-`Ready` thread and silently drop the link (see [scheduling-internals.md § ThreadState Transitions](scheduling-internals.md#threadstate-transitions)). The commit and the link are separate lock holds, so the link is made only if the thread is still `Ready` at the commit's `start_seq`: a hold of its space between them supersedes the start (`ReadyLink::Superseded`), which links nothing and returns success. The link refuses an `Exited` target (`ReadyLink::Exited`), and the syscall then returns `InvalidArgument`. |
| `sys_thread_set_priority` | `*` | `*` (priority changed) | calling CPU | Does NOT touch `state`. Under the target's `sched_lock`, then the scheduler lock of its `resident_cpu` (none for a `Created` thread), writes `priority`, moves a queued target to its new level's queue, and cuts the slice and the turn of one `current` on no CPU, or posts `percpu::return_work::LEVEL` to the CPU that has it `current`; then prods the CPU after the unlock when the target was queued or `current`. An `Exited` target is left alone. The target is pinned for the call ([scheduling-internals.md § Cross-CPU TCB Ownership](scheduling-internals.md#cross-cpu-tcb-ownership), "Priority change"). |
| `sys_thread_set_affinity` | `*` | `*` | calling CPU | Does NOT touch `state`; writes `cpu_affinity` under the target's `sched_lock`, held across the `state` read and the action. When the new affinity names a CPU other than the target's `resident_cpu`, the `state` read picks the action: a `Ready` target is migrated at once (`migrate_ready_thread`, which takes both scheduler locks and declines if the thread is no longer linked on its source); a `Running` target's CPU is prodded after the unlock (`prod_remote_cpu`), and its next `schedule()` routes the thread cross-CPU; a `Blocked`, `Stopped` or `Created` target observes the affinity on its next enqueue. Clearing affinity (`AFFINITY_ANY`) migrates nothing. The target is pinned for the call (its capability pin), so a concurrent delete of its last capability frees it only after the call ([syscalls.md § `SYS_THREAD_SET_AFFINITY`](syscalls.md#sys_thread_set_affinity-38)). |
| `sys_thread_read_regs` | `Stopped`, or `Blocked` (any IPC state) | unchanged | calling CPU | `sched::with_held_frame` (a read): under the target's `sched_lock`, the target, `Stopped` or `Blocked`, must be `current` on no CPU with its save published; a `Stopped` target not yet settled is refused (`InvalidState`) and a `Blocked` one still switching out is waited for (outside every lock, interrupts enabled, preemption disabled; spin site `regs:settle`). The same hold decides the state reported with the frame (stopped, in a fault or an upcall delivery, held by its handler or queued for its receive, or blocked in a syscall; a target an address-space hold stopped inside a delivery or a syscall is reported as that delivery or syscall, by its `in_fault_delivery` and `syscall_nr`). The frame is snapshotted under the lock and copied to the caller's buffer after it. A `Blocked` target's frame changes only once the target runs again, which dispatch, taking the same lock, cannot do during the snapshot: no event that ends its wait writes a register of it (a reply is staged in `ipc_msg`, any other result in `wait_result` or `fault_outcome`). No scheduler-state mutation. |
| `sys_thread_write_regs` (fault-blocked) | `Blocked` (`BlockedOnFault`) | unchanged | calling CPU | Copies and validates the user `TrapFrame`, then writes it through `sched::with_held_frame` (a write: as for `sys_thread_read_regs`, but a `Blocked` target only when fault-blocked, since the return of any other blocking syscall still writes the frame, and no `Stopped` target, which resumes its delivery or syscall at the release of its address space), so the fault-blocked target is off every CPU with its save published for the write. |
| `sys_thread_read_mem`, `sys_thread_write_mem` | any but `Exited` | unchanged | calling CPU | Does NOT touch `state`. `sched::pin_thread_aspace` reads `state` and `address_space` under the target's `sched_lock` and, the target not `Exited`, takes a reference on its address space (`inc_ref_if_live`, refused once the space's teardown has begun), then drops the lock; the copy runs under the space's `pt_lock` with no TCB lock held. An `Exited` target, or one with no address space, is refused with `InvalidState`. |
| `sys_exit` (self) | `*` | `Exited` | running CPU = current CPU | `exit_current(self, reason)` (the `Exited` commit with the exit reason in the same hold of the thread's `sched_lock` and its CPU's `scheduler.lock`), then `post_death_notification`, then `schedule(Requeue::IfRunnable)`. An exiting thread is linked on no run queue, and every linker and `schedule()`'s requeue refuse `Exited` under the thread's `sched_lock` ([scheduling-internals.md § `ThreadState` Transitions](scheduling-internals.md#threadstate-transitions), *Own exit*). |
| `sys_aspace_exit` (self) | `*` | `Exited` | running CPU = current CPU | `record_aspace_end` (the address space's terminal end, first end wins, under its `death_lock`, which also snapshots its observers when this end is the space's first), `exit_current(self, encode_exit_code(code))`, `post_death_notification`, `post_aspace_death_notification` to the snapshotted observers, then `schedule(Requeue::IfRunnable)`. A refusal means the thread was already torn down: an object-teardown stop recorded `EXIT_KILLED`, or a `dealloc_object(Thread)` committed `Exited`; the post still carries this path's own reason. |
| arch fault handler (page fault, GP fault, etc.) | `*` | `Exited` | trapping CPU = current CPU | As for `sys_exit`, with reason `EXIT_FAULT_BASE + vector` (x86-64) or `EXIT_FAULT_BASE + cause` (riscv64), plus the address space's end record (`record_aspace_end`, which also snapshots its observers when the fault is the space's first end, so a later end posts none) before `exit_current`, so a reader that sees the thread `Exited` reads the space's end too, and a `post_aspace_death_notification` to the snapshotted observers after `post_death_notification`, before `schedule(Requeue::IfRunnable)`. Not on x86-64 `#DF`, `#MC`, or a hardware NMI that finds no watchdog backtrace request pending: those halt the trapping CPU whatever ring they interrupt and commit no transition. |
| `sched::run_limit::terminate` (unhandled run-limit fault) | `*` | `Exited` | trapping CPU = current CPU | As for the arch fault handler row, with reason `EXIT_RUN_LIMIT` (`EXIT_FAULT_BASE + 0x100`), which names no vector or cause. |
| `dealloc_object(Thread)` (caller ≠ tcb) | `*` | `Exited` | calling CPU (refcount → 0) | `commit_exited(tcb, None)`: under `(*tcb).sched_lock` (outer) ends the wait of a `Blocked` thread by its word, then under its `resident_cpu`'s scheduler.lock writes `state = Exited` and removes the run-queue link from that CPU's queue, releases both, and takes the thread off the queue of an object it waited at. After that: unconditionally spins until `resident_cpu`'s `sched.current` is not `tcb`, then unconditionally on `tcb.context_saved == 1`, then (a caller stopped by another teardown in the first spin gives the object to the reaper instead, which makes the whole protocol again) until the thread's wait word says that nothing names it, then the release of the client bound to its reply slot, fault-handler release, registry unlink, and free. See Drain Protocol below. |
| `dealloc_object(Thread)` (caller == tcb, self-teardown) | `Running` | `Exited` | calling CPU = running CPU | A thread deleting the last capability to its own `Thread` object cannot run the post-release scan (its CPU's `current == tcb` never clears from within the spin). Marks Exited + drains run queues only, gives the object to the reaper, and returns; the syscall epilogue reschedules and the reaper completes the free. See [Self-teardown](#self-teardown-the-caller-is-the-freed-thread) below. |
| teardown of a `CSpace` or an `AddressSpace` — bound-thread stop (`stop_bound_batch`) | `*` | `Exited` | calling CPU (object refcount → 0) | For every registered thread bound to the dying object: the `Exited` commit with `EXIT_KILLED` recorded in the same hold (`commit_exited`), which ends the wait of a `Blocked` thread as the row above says (a commit refused because the thread exited on its own meanwhile writes neither, and that thread still posts its own reason — no death walk posts `EXIT_KILLED`; an observer bound after the stop receives it through the bind); each running CPU is prodded inside the registry walk, under the registry lock, and the caller spins until no other CPU has a bound thread as `current` (and, for an `AddressSpace`, until `active_cpus` is empty). The thread is stopped, not freed: its object waits for its own last cap. If the caller's own thread is stopped — bound here, or by a concurrent teardown — it does not wait: the teardown pauses, the caller's syscall ends at that pause, and the reaper goes on with the teardown. See [scheduling-internals.md § Thread Registry](scheduling-internals.md#thread-registry). |
| `sys_aspace_hold` | `Ready` | `Stopped` | calling CPU | `hold_space`'s registry walk: under the thread's `sched_lock`, then its resident CPU's scheduler lock, the `Stopped` commit with the run-queue drain (`stop_ready_resident`). A `Running` or `Blocked` thread is only marked `Pending` under its `sched_lock`; its state is not written. See § Address-Space Hold. |
| hold divert (a wake, or `schedule()`'s requeue, of a thread marked `Pending`) | `Blocked`, `Running` | `Stopped` | waking CPU, or running CPU | `enqueue_and_wake`'s `Blocked` arm (under the thread's `sched_lock`, clearing the mark and settling the wake the thread was owed), or `schedule()`'s outgoing requeue (under `current.sched_lock`); neither links the thread. The wake that ends an exception's delivery unhandled links it instead. See § Address-Space Hold. |
| `sys_thread_start` (held space) | `Created` | `Stopped` | calling CPU | `commit_start`, which returns `StartCommit::Deferred`; nothing is linked and the syscall returns 0. See § Address-Space Hold. |
| `sys_aspace_release` | `Stopped` | `Ready` | calling CPU | `release_space`'s registry walk: under the thread's `sched_lock`, then its resident CPU's scheduler lock (`start_resident`), the `Ready` commit once `start_ready_to_link` holds, advancing `start_seq`, then `enqueue_ready_thread` at that `start_seq` after the unlock, as for `sys_thread_start`. A `Pending` mark is cleared. See § Address-Space Hold. |

**Why one CPU's lock suffices in `dealloc_object(Thread)`:**

`resident_cpu` is in the Scheduling field group serialised by `(*tcb).sched_lock`:
`enqueue_and_wake` and `enqueue_ready_thread` retarget it under `sched_lock` with the target
run-queue lock inner, and `schedule()`'s dispatch flip writes it under `next.sched_lock`. The commit
holds `sched_lock` outer and reads `resident_cpu` under it, so no retarget can move the TCB between
the read and the acquisition of that CPU's scheduler.lock. The run-queue link of a thread is on
`resident_cpu`'s queue only, and the one CPU that can return it to user mode is `resident_cpu` or a
CPU in its switch-out window, which `context_saved` covers ("Residence" in
[scheduling-internals.md § ThreadState Transitions](scheduling-internals.md#threadstate-transitions)).
The commit therefore locks that one scheduler.lock, writes `Exited`, and removes the
link from that CPU's queue; the `Exited` state under the lock prevents a re-enqueue, and the removal
clears the prior link. A `Created` thread has no residence and takes no CPU lock. A link found off
`resident_cpu`'s queue breaks the invariant: debug builds panic, and release builds fall back to
`commit_all_locks`, which takes every CPU's scheduler.lock in ascending order (preventing ABBA per
[scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy) rule 4), writes
`Exited`, and iterates `remove_from_queue` over every CPU.

Cost is two lock acquisitions per Thread dealloc, the thread's `sched_lock` and one CPU's
scheduler.lock, however large `cpu_count` (up to 8192 at the `MAX_CPUS` ceiling) is.

---

## `dealloc_object(Thread)` Drain Protocol

The teardown sequence binds the following ordered steps. Each step's preconditions and locks are
stated explicitly. Steps 1-7 are `commit_exited(tcb, None)`; the object-teardown kill makes the same
commit under a registry list lock.

```
1. Acquire (*tcb).sched_lock (outermost). If tcb is already Exited (its own
   exit, a kill, or the self arm's mark), write nothing: that commit did steps
   2-7.
2. If tcb is Blocked, end its wait by the exchange of its wait word
   (sched::end_blocked with Ender::Wakeless: no wake is owed, and a linked
   thread is marked as leaving its queue), remove its sleep-list entry, and take
   a caller back from its server (ipc::endpoint::take_caller_back). A wait that
   an event has ended is left to that event, whose wake settles on Exited. A
   tcb that is not Blocked but has begun a wait ends it itself: its commit finds
   it Exited (sched::commit_wait).
3. Read tcb.resident_cpu under the held sched_lock and acquire that CPU's
   scheduler.lock (a Created tcb has no residence and takes no CPU lock). Write
   tcb.state = Exited and clear its hold mark. No wait commits after this write.
4. Read tcb.priority (written only under the held sched_lock); then
   scheduler_for(resident_cpu).remove_from_queue(tcb, prio), the only queue
   that can link tcb.
5. Post STOPPED to resident_cpu's return-work word if its `current` is tcb, for
   its next syscall return.
6. Release resident_cpu's scheduler.lock, then (*tcb).sched_lock. No in-region
   `current` snapshot is required: the post-release gate (step 8) reads
   resident_cpu's `current` unconditionally, so reclamation does not depend on
   an in-region `running_on` reading (which names at most one CPU and can be
   stale the instant the lock drops).
7. If step 2 ended a wait in a queue, take tcb off it under the object's lock
   (ipc::leave_queue). The mark keeps the object allocated: its end waits until
   no queue of it links a thread (wait-protocol.md § Guarantees).
8. `current` gate (UNCONDITIONAL): read cpu = tcb.resident_cpu once under
   (*tcb).sched_lock (an Exited tcb's stays put); while
   `scheduler_for(cpu).current() == tcb`, spin, the read confirmed under that
   CPU's scheduler.lock. Proceed only when cpu's `current` is not tcb. tcb is
   `Exited` and unlinked from its run queue (steps 3-4), so no CPU can
   re-install it afterwards. Each turn of the spin also reads the caller's own
   state: a caller stopped meanwhile leaves the protocol here (see The caller
   is itself stopped, below).
9. Spin on tcb.context_saved.load(Acquire) == 1 (UNCONDITIONAL — see invariant 5).
   Steps 8-9 run with `preempt_disable` and interrupts enabled
   (`save_and_disable_interrupts` → `enable`); the local CPU MUST be
   able to service incoming flush / TLB-shootdown IPIs during the
   spin or it deadlocks against a peer CPU sending an IPI to it
   (observed locally and on CI). Preemption is disabled so a timer
   tick mid-spin cannot reschedule the dealloc caller off this CPU.
10. Wait until nothing names tcb for a wait (wait_until_unnamed). tcb is Exited
    and off every CPU, so it begins no wait. A tcb whose wait was over before
    step 2, by its deadline, its own commit or an event, can still be linked in
    a queue: mark it as leaving (WaitWord::leave) and take it off under the
    object's lock (ipc::leave_queue), unless somebody else has. Then spin,
    preempt-disabled with interrupts enabled (spin site dealloc:wake-owed),
    until the word reads 0 (Acquire). It then has no wake owed, is on no queue
    and in no CPU's slot, and no server has it. Every store of 0, and of the
    last bit, is the last touch of tcb by who makes it: the wake of an Exited
    tcb settles after it released tcb's sched_lock, who takes it off a queue
    says so after the unlink, and a server lets go of it last. Its deadline is
    then 0 too, since each event that ends a wait removes the entry before its
    wake (Sleep List Invariant 7), and tcb's own commit does in its hold.
11. Release the client bound to tcb's reply slot (release_bound_client):
    `swap` tcb.reply_tcb to null (AcqRel). When it named a client, end that
    client's wait by the word (ipc::endpoint::end_call), give back what is left
    of its turn, leave its result (Interrupted, or for a fault-blocked client
    fault_outcome = Kill), and wake it. When another event had ended the
    client's wait, end_call lets go of the client instead and nothing is woken.
    The client's state and binding are written only by the enqueue_and_wake,
    under the CLIENT's own sched_lock, never under the server's locks (a write of
    state = Ready under them was the #284 residual).
    The claim follows the gates (steps 8-10) because only there can no binding
    be published on tcb any more: tcb runs nowhere, is on no receive queue and
    in no slot, and no call that ended its receive has still to bind its caller.
    Step 10 is what waits for that call: a call that takes a receiver from its
    own CPU's slot takes no lock, but owes the receiver its wake until it has
    bound itself. Every binding published before is visible: a call publishes
    reply_tcb before the wake whose settling step 10 Acquire-loads, and tcb's own
    receive before the register save step 9 Acquire-loads.
    The wake's target CPU is computed here, after the gates, by
    select_target_cpu_excluding(bound, Some(this_cpu)) — excluding THIS dealloc
    CPU, which spins in this protocol's gates (steps 8-10), not in schedule(),
    and so cannot dispatch a client linked onto it (#351). So the placement
    reflects the client's state at link time, not two unbounded gate-spins
    earlier (#289).
12. Release tcb's fault-handler bindings, one per fault class: for each
    class, atomically swap tcb.fault_handlers[class] to null and dec_ref the
    prior EndpointObject, if any; if its refcount reaches 0, push the orphaned
    endpoint header onto the dealloc cascade stack (`CascadeStack`, step 18's
    mechanism) rather than tearing it down there.
    Then, for each node of the death_observers chain, return it to its queue's
    pool under that queue's lock and release the EventQueue reference it held
    (`release_observer_batch`, one batch a step of the teardown, between
    `stop_thread` and `free_thread`), queueing a queue whose count reaches 0 on
    the dealloc cascade, which holds any number of them. Between two batches the
    rest of the chain is on the thread again (`release_thread_observers`), so a
    teardown that is left there and begun again at step 1, which finds the
    thread Exited, goes on with it. The TCB is read without its lock: tcb is off
    every CPU (steps 8-9), so its death walk is over or never runs, and its
    refcount is 0, so no binder can pin it to link a node. Then swap tcb.fault_redirect to null and
    release the endpoint it held, if any, as a binding's is released: a
    FAULT_REPLY_REDIRECT reply stores it before it settles its wake, so only
    after step 10 is it final.
13. (x86_64 only) Release IOPB if bound.
14. Unregister tcb from the live-thread registry.
15. Poison: tcb.magic = 0; tcb.priority = 0xFF.
16. drop_in_place(tcb).
17. Close the slot's guard page and, when present, its shadow-stack page
    (`mm::stack_guard::close`): map them back into the direct map read-write
    before the slot returns to its Memory capability. On riscv64, whose harts
    may cache the not-present entry, the close flushes this hart's
    translation alone (`flush_kernel_page`), with no shootdown and nothing to
    wait for; another hart that kept the entry is covered as
    memory-internals.md § Kernel Stack Guards states. x86-64 caches no
    not-present entry. Both flush the shadow-stack page's entry on this CPU
    alone, and then advance the guard epoch (memory-internals.md
    § Shadow-Stack Pages).
18. retype_free + ancestor dec_ref + cascade (the dealloc cascade stack,
    `CascadeStack`, that the teardown drains; step 12's orphaned endpoint
    and event queues, if any, are torn down from it after `free_thread`).
```

### Self-teardown (the caller is the freed thread)

Steps 8-9 assume the dealloc caller is a *different* thread than `tcb`: the `current`-anywhere scan
waits for whichever CPU runs `tcb` to switch away. When the caller **is** `tcb` — a thread that
deletes the last capability to its own `Thread` object via `SYS_CAP_REVOKE` (`SYS_CAP_DELETE`
refuses a self thread-cap delete with `InvalidState` before the dec-ref) — the running CPU's
`current == tcb` can never clear from within the scan (the spin holds preemption disabled, so the
thread never reschedules). Running steps 8-18 inline would wedge that CPU (#341).

`stop_thread` detects this case
(`tcb == percpu::current_thread()`) and splits the protocol:

- **Inline, on the dying thread:** steps 1-7 only, via `commit_exited(tcb)` (mark Exited + drain the
  run-queue link; a running thread waits at nothing). The object then goes to the reaper
  (`defer_self_teardown`; [capability-internals.md](capability-internals.md#reaper) § Reaper) and
  the teardown goes on without touching the UAF gate or `retype_free`.
- **Reschedule:** the syscall epilogue (`syscall::dispatch`) observes the `Exited` state — probed
  without a lock and confirmed under this CPU's scheduler lock, before its sole-reference pass and
  again after it, since the pass's own waits can let a concurrent teardown stop the thread — and
  calls `schedule(Requeue::IfRunnable)` + `halt_loop()`, so the dead thread never returns to
  user-mode. `schedule()` refuses to re-enqueue an `Exited` thread (invariant 2), and the switch
  publishes `tcb.context_saved = 1`.
- **Off-CPU completion:** the reaper takes the object and tears it down again. It is not
  `tcb`, so the self check is false and the full protocol (steps 1-18) runs: the commit of steps 1-7
  finds `Exited` already set and writes nothing, and steps 8 and 9 wait until the dying thread has
  left its CPU, when the reaper reaches them before its reschedule on another CPU. Any server-side
  reply-bound client (step 11) is woken here.

### The caller is itself stopped

Two threads on two CPUs can each delete the last capability to the other. Each commits the other
`Exited` in steps 1-7 and then waits in step 8 for it to leave its CPU, which neither does while it
spins with preemption disabled. `wait_until_off_cpu` therefore reads the running thread's own state
on every turn of step 8 (`running_thread_stopped`) and returns `false` once a teardown on another
CPU has stopped it. `stop_thread` then gives the object to the reaper (`cap::reaper::hand_over`),
having done steps 1-7 only, and the stopped caller leaves its CPU as in the self-teardown above. The
reaper, which no capability names, is never stopped: it makes the protocol from step 1, whose commit
finds `Exited` set and writes nothing. Step 9 has no such check: the CPU that publishes the save is
within its switch and waits for no thread.

`CSpace` and `AddressSpace` objects whose teardown found the running thread itself stopped (see
[scheduling-internals.md § Thread Registry](scheduling-internals.md#thread-registry)) go to the
reaper the same way, which runs their arms again.

The reaper also receives every `Thread`, `CSpace` and `AddressSpace` whose last reference went by
the free of a sent capability, a move, a syscall pin or a mapping record
([capability-internals.md](capability-internals.md#reaper) § Reaper), which may be the object of a
thread still running or one bound to such a thread. It stops that thread as step 1 and the
bound-thread walk do for any other. No capability names the reaper and it is bound to no object, so
it never finds itself in the self net. A `Thread` left `current` on a CPU that `fatal` halted, or a
`CSpace` or `AddressSpace` with such a thread bound, never completes its teardown, and the reaper
then spins forever while the machine halts (invariant 3 below;
[scheduling-internals.md](scheduling-internals.md#thread-registry) § Thread Registry).

**Invariants the drain protocol MUST hold:**

1. **Lock order.** The thread's `sched_lock`, then one CPU's scheduler.lock, so no peer drain can
   form an ABBA cycle; the release-build fallback `commit_all_locks` takes every CPU's lock in
   ascending order (the canonical cross-CPU scheduler-lock acquisition order,
   [scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy) rule 4).

2. **Step 3 (`state = Exited`) commits under the thread's `sched_lock` and its resident CPU's
   lock.** No `schedule()` on any CPU can subsequently observe this TCB as `Ready` or `Running` for
   purposes of re-enqueue — the protection in `schedule()` reads `state` while holding its CPU's
   scheduler.lock and refuses to re-enqueue if `state ∈ {Exited, Stopped}`. `enqueue_and_wake`
   performs the same check before enqueueing (see [scheduling-internals.md § Lock
   Hierarchy](scheduling-internals.md#lock-hierarchy) rule 9).

3. **Step 8's `current` wait is bounded, unless the thread is `current` on a halted CPU.**
   A TCB is `current` on at most one CPU at a time. That CPU is mid-`schedule()`; once it sets
   `current = next_tcb` (which happens *before* the arch switch on both arches — `release_lock_only`
   runs in Rust before `switch()`), the inner spin exits. After it switches away no CPU can
   re-install tcb (it is `Exited` and unlinked from its run queue), so the next read is clean and
   the loop terminates. The one exception is a CPU that `fatal` halted, for example on a kernel
   fault, an IPI-watchdog Phase-D timeout, or an x86-64 hardware NMI, `#DF` or `#MC` from either
   ring: it never runs `schedule()` again, so the thread it interrupted stays `current`
   there and the wait for that thread never ends. The wait does not rely on an in-region
   `running_on` snapshot, which names at most one CPU and may be stale once the lock drops. This
   bound holds only when the dealloc caller is a *different* thread than `tcb`: the running CPU
   reaches `schedule()` and switches away, or its thread waits in this step for the caller in turn,
   and the caller, which that thread has stopped, leaves the step
   ([The caller is itself stopped](#the-caller-is-itself-stopped)). When the caller *is* `tcb`
   (self-teardown), it never reaches `schedule()` from within the spin, so steps 8-18 are skipped
   inline and deferred off-CPU instead — see
   [Self-teardown](#self-teardown-the-caller-is-the-freed-thread).

4. **No `fpu_owner` sweep is needed.** `fpu_owner` is compared, never dereferenced, so a slot
   that still names this TCB after its free is harmless: a TCB later built at the same address
   starts with `fpu_cpu` naming no CPU, so no switch-in takes the registers for its state
   ([scheduler.md](scheduler.md) § What Gets Saved and Restored). `switch_out_save` runs after the
   thread is already requeued or committed to its next state and before the `context_saved`
   Release that the switch publishes after it, so by the time steps 8 and 9 above have
   completed — the thread has switched out on every CPU and `context_saved == 1` — its state is
   saved. Steps 8-9's
   interrupt-enabled-while-spinning discipline is still required to prevent the spin from
   deadlocking against a peer CPU's TLB-shootdown IPI; without it, two CPUs in mutual TLB shootdown
   would deadlock.

5. **Step 9's `context_saved` spin is the load-bearing UAF gate, and is unconditional.** On both
   arches, `schedule()` calls `set_running(sched, next)` and `release_lock_only(sched.lock)`
   *before* `switch()` saves the dying thread's registers into `tcb.saved_state`. A peer CPU
   acquiring the same lock at any moment after the release can therefore observe
   `sched.current = idle` while `switch()` is still mid-save into `tcb.saved_state`. Freeing the
   TCB at that point lets the next allocation reuse the memory; `switch()` then corrupts the new
   allocation, producing hangs (`stress::thread_churn`, `bench thread_lifecycle`) or worse. Step 9
   closes the window:
   `context_saved` is cleared by `schedule()` *before* the save and written `1` (Release) by
   `switch()` *after* the save; spinning on the Acquire load until it observes `1` guarantees the
   save has fully published (the `context_saved` protocol of
   [scheduling-internals.md](scheduling-internals.md#cross-cpu-tcb-ownership) § Cross-CPU TCB
   Ownership). It is unconditional and runs after step 8's `current`-anywhere scan:
   that scan guarantees no CPU still names tcb as `current`, but a CPU that has just switched *away*
   may still be mid-save into `tcb.saved_state` (the save trails the `current = next` store and the
   lock release), and step 9 is what waits for that save. New TCBs initialise `context_saved = 1`,
   so the wait is bounded for threads that never ran.

6. **Step 7 and step 10 take a thread off its queue under the object's lock, and only who marked it
   does.** The object is reached through the thread's binding, read under its `sched_lock` while the
   word still says that a queue links it. The object stays allocated for that: its end waits until
   no queue of it links a thread. One exchange sets the mark (`WaitWord::end` in step 2,
   `WaitWord::leave` in step 10), so the event at the object that meets the thread meanwhile leaves
   it alone.

7. **A dying thread is off its server's reply slot before it is freed.** Step 2, or the event that
   ended the wait, takes it back under its own `sched_lock` by `compare_exchange(self, null)`
   (`turn::claim_as_caller`), or the server that has it in hand lets go of it. Step 10 waits for
   either. Without that, a later `endpoint_reply` on the still-live server would read a freed TCB.
   The wait of a fault-blocked thread (`BlockedOnFault`) is the same.

8. **Step 12 fault-handler binding release.** A thread that *holds* a fault-handler binding
   (independent of whether it is itself fault-blocked) owns one `inc_ref` on the EndpointObject of
   each fault class it is bound for (`fault_handlers`). The drain swaps each class's field to null
   and dec_refs; if an endpoint's refcount reaches 0 it is pushed onto the dealloc cascade stack
   (`CascadeStack`, step 18), not freed by a nested `dealloc_object` call — the stack exists
   precisely to keep the cascade non-recursive. Step 10 has taken a queued faulter off the
   endpoint's send queue before the endpoint can be torn down.

9. **Step 15's poison precedes step 16's drop.** `magic = 0` and `priority = 0xFF` are the
   use-after-free traps — any later code that reads these fields and dereferences will fail loudly
   via the `debug_assert!((*tcb).magic == TCB_MAGIC, ...)` checks in the scheduler. Step 16 calls
   `drop_in_place(tcb)` on the in-place body; `ThreadControlBlock` has no Drop today, so this is a
   no-op kept for future fields whose drop semantics matter.

---

## BlockedOnReply Edge — Symmetry Rules

The `BlockedOnReply` state is structurally different from the other `BlockedOn*` states: no queue
and no lock of an object holds the client. What names it is the server TCB itself, in
`(*server).reply_tcb: AtomicPtr<ThreadControlBlock>`. The `BlockedOnFault` state (fault redirection)
reuses this same slot and discipline — the faulter waits exactly as a caller and the handler is the
"server" — so every actor below applies to fault delivery as well, distinguished only by where the
result goes.

Two atomics decide such a wait, and they decide different things. The client's **wait word** decides
which event ended the wait ([wait-protocol.md](wait-protocol.md)): the winner of its exchange alone
owes the client its result and its wake. The server's **`reply_tcb`** decides who takes the client
off the server: the server, which then has the client in hand, or the client's side, which took it
back. The word's `BOUND` bit stays set until one of the two has done so, and nobody frees the
client, and the client begins no other wait, before that. These are the actors that write the slot:

1. **Caller in `endpoint_call`** — publishes itself in the `reply_tcb` of the server whose receive
   it ended, in `bind_server` (`turn::lend_and_take_turn` first, then a Release `store` into an
   empty slot), under `ep.lock` when the call took the server under it, and under no lock on the
   local take of a receiver from the call's own CPU's slot: the end of the receive's wait, not a
   lock, makes the server the call's alone, and the wake it is owed keeps it allocated. Actor 8
   released any earlier binding when the server entered that receive; a debug assertion checks that
   the slot is null. The call begins its wait (`Named::ByServer`) before the store and commits it
   after. A commit that finds the wait not to go on rolls nothing back by hand: the caller has
   ended it by its own word and takes itself back (actor 5).
2. **Server in `endpoint_recv` or `endpoint_try_recv`** — takes a queued `BlockedOnSend` caller
   under `ep.lock`, in `sched::bind_queued_caller`, in one hold of the caller's `sched_lock`: it
   moves the word from linked to bound (`WaitWord::bind_linked`), takes the caller off the queue,
   writes its `(ipc_state, blocked_on_object)` pair as the reply wait's, and publishes it by
   `swap(caller, AcqRel)` (`turn::rebind_reply`). The wait is the same one and goes on. The swap
   returns the binding it displaced: null for `endpoint_recv`, which released any earlier binding at
   entry (actor 8); for a try-once, which releases nothing until it finds a caller, the unreplied
   caller, which the receive releases as actor 8 does once `ep.lock` drops. When the queued
   caller's wait is over, the word refuses, nothing is published, and the receive goes on to the
   next queued sender. See invariant 4 (#289).
3. **Server in `endpoint_reply`** — loads `reply_tcb` (Acquire), takes the caller off by
   `compare_exchange(caller, null, AcqRel, Acquire)` with no lock held, and then ends its wait by
   the word (`end_call`). When the CAS loses, the caller's side has taken it back, and the reply
   finds no caller. When the word says that the wait is over, the server lets the caller go
   (`let_caller_go`: its turn back, its `blocked_on_object` null under its `sched_lock`, then
   `WaitWord::unbind`, the last touch), and the reply finds no caller. `deposit_reply` (called by
   `sys_ipc_reply` and `sys_ipc_reply_recv`) makes both steps before it reads the caller or
   validates the reply: the owed wake then keeps the caller's TCB live.
4. **Event from outside that ended the client's wait** — the timer, a change of the fault handler
   the client's fault is with (`ipc::fault::publish_bindings`), or the end of the client. An upcall
   ends no call. Having won the client's word, it takes the client back in `take_caller_back`, under
   the client's per-TCB `sched_lock` — not a per-CPU scheduler.lock and not `ep.lock`: while the
   word is bound and `blocked_on_object` is not null, it moves the client's turn back and then runs
   `compare_exchange(client, null, AcqRel, Acquire)` (`turn::claim_as_caller`), its last touch of
   the server. On a win it unbinds the client. On a loss the server has the client in hand and lets
   it go itself. The server is alive for this: a server that lets a client go nulls its
   `blocked_on_object` under this same `sched_lock` before it can be freed, and one that ended the
   wait itself cleared `BOUND` with it (the CLOSURE LEMMA of [scheduling-internals.md § Cross-CPU
   TCB Ownership](scheduling-internals.md#cross-cpu-tcb-ownership)).
5. **The client itself** — takes itself back by the same path, at a commit that ends its wait
   (`sched::commit_wait`), or in `ipc::finish_wait` when it runs and the word is still bound. There
   it waits for a server that has it in hand to let it go (spin site `wait:let-go`), which the
   server does with no lock of its own to wait for but the client's `sched_lock`.
6. **Server dealloc via `dealloc_object(Thread)`** — after the `Exited` commit and the gates, when
   no binding can be published on the server any more (Drain Protocol step 11), takes the client off
   by `swap(null, AcqRel)`, ends its wait by the word, leaves the result and calls
   `enqueue_and_wake` for it. A call returns `Interrupted`; a fault-blocked client (destruction of
   the handler thread) gets `fault_outcome = Kill` so the faulter runs its kill path on resume.
   Without this, a client blocked on a dying server/handler would remain blocked indefinitely.
7. **Server on the `SYS_IPC_REPLY` failure path** — writes nothing of its own: a payload,
   capability, or destination failure is detected after actor 3 has ended the wait, so
   `deposit_reply` deposits a synthetic `IPC_REPLY_TRANSFER_FAILED` reply (`reply_to_call`) and
   wakes the caller (`finish_reply`). With no caller bound nothing is woken.
8. **Server at receive entry via `release_unreplied_caller`** — `endpoint_recv` first runs
   `swap(null, AcqRel)` with no lock held. A non-null result is a caller bound by an earlier
   receive the server never replied to. The server ends its wait by the word, leaves it
   `Interrupted` (or `Kill` for a faulter), removes a timed call's sleep-list entry, and wakes
   it (`release_displaced_caller`), so the binding is never overwritten
   (the contract of [ipc-design.md](../../../docs/ipc-design.md) § The Call/Reply Model). A
   try-once receive (`endpoint_try_recv`) skips this entry swap, so one that finds no caller
   leaves the binding; its rebind (actor 2) displaces the binding instead.

**Symmetry rule:** every actor that takes a client off the reply slot MUST do it by an atomic
read-modify-write that observes the bound client (never an unconditional store), so that one of the
two sides has it and the other learns so. Actors 3, 4 and 5 use
`compare_exchange(client, null, ...)`. Actors 2, 6 and 8 use `swap`: only the slot-owning server
performs them, or its dealloc when it runs no more, and no publisher can install a different caller
meanwhile (`endpoint_call` binds only a server whose receive it ended, and the swaps run on the
server itself outside such a wait), so a non-null result is as exclusive as a won CAS. The publish
store of actor 1 is a plain store: it writes only an empty slot, because a server waits in a receive
only through `endpoint_recv`, whose actor 8 runs first. The single `fault_outcome` writer is
whichever event won the client's word, so a fault's resume-vs-kill disposition is never decided by
two racing actors.

**Invariants on the BlockedOnReply protocol:**

1. The client's `blocked_on_object` is the server TCB pointer (NOT an endpoint or other source).
2. The server is the lifetime owner of the reply slot. No event from outside can acquire `ep.lock`
   for it: it does not know which endpoint the reply is for, since the server may have moved on to a
   different endpoint. So every access of the slot after its publish is an atomic read-modify-write,
   and none relies on that lock.
3. **Server-death-while-client-blocked-on-reply** is handled by actor 6 above: the client's syscall
   returns `Interrupted` rather than dereferencing the freed server. The end of the wait and the
   wake run after the gates with no lock held, since `enqueue_and_wake` itself acquires a
   scheduler.lock.
4. **Client-death-during-the-`endpoint_recv`-rebind** must not leave a dangling `reply_tcb` (#289).
   The commit of `Exited` finds the server through the client's word and its `blocked_on_object`, so
   the word, the pair and `reply_tcb` change together, in one hold of the client's `sched_lock`
   (`sched::bind_queued_caller`), which that commit takes too. The commit comes before the rebind,
   and the rebind finds the wait over and publishes nothing, or after it, and it takes the client
   back. In both orders the free of the client waits until its word is not bound (Drain Protocol
   step 10).

---

## Atomic Ordering for Sleep List and Lifecycle

This section lists ordering invariants specific to the sleep-list + lifecycle surface. Atomic
invariants common with the global wake protocol (`non_empty`, `context_saved`,
`BOOT_TRANSIENT_ACTIVE`) are NOT restated; see
[scheduling-internals.md § Atomic Ordering Invariants](scheduling-internals.md#atomic-ordering-invariants).

| Atomic / field | Set ordering | Read ordering | Pairing rationale |
|---|---|---|---|
| `tcb.sleep_cpu` (`AtomicU32`) | Relaxed store of the thread's CPU by the thread itself (`arm_sleep_deadline`), immediately before its store of `sleep_deadline`, at each wait that arms a deadline | Relaxed loads by every operation on the entry, to pick the list to lock (`home_list`): the thread's add, the remove by an event that ends the wait; Relaxed by the owed-wake detector (diagnostic) | Program order puts the store before the deadline's and before the listing. A remover either Acquire-loads a non-zero deadline of a wait it ended by the word after the thread published itself, or takes the list's lock after the add, so it reads this store too and locks the list the entry is on (Sleep List Invariant 1). It changes only at the thread's next timed wait, after its entry left its list. |
| `tcb.sleep_deadline` (`AtomicU64`) | Relaxed store of the deadline by the thread (`arm_sleep_deadline`, after its `sleep_cpu`) before `sleep_list_add`, in the wait it has begun and not committed (Sleep List Invariant 8); `swap` of 0 only under the lock of the list its `sleep_cpu` names (the timer pop's Release `swap`, `sleep_list_remove`'s Relaxed `swap`) | Relaxed loads under its list's lock (pop, add, remove — the load-bearing observations); Acquire load by the event that has ended the wait and not yet woken the thread (`ipc::cancel_timed_entry`, Sleep List Invariant 7); Relaxed loads by the softlockup watchdog (diagnostic) under a try-locked list lock (sleep-list dump) or the thread's try-locked `sched_lock` (owed-wake scan, registry dump) | The list's lock orders every load-bearing access; the atomic type makes the event's precheck, which races the pop's clear, well defined. The pop's Release clear is its last touch of a TCB whose wait it did not end, and pairs with that Acquire, so the event wakes the thread, and lets it be freed, only after it. A precheck that reads a non-zero value takes the list's lock. |
| `tcb.wait` (`WaitWord`, `AtomicU32`) | Each write of the thread's wait word, by its operations alone (`sched::wait_word`) | Each load of it | Stated with the protocol, in [wait-protocol.md](wait-protocol.md) § Memory Ordering of the Word. |
| `tcb.state` (enum, plain field) | non-atomic store under the TCB's own `(*tcb).sched_lock`, except `sched::enter`'s boot dispatch of init, which holds no lock (no other thread exists yet, and the idle APs reach CPU 0's scheduler only through the load balancer, which never touches init's `state`): alone in `commit_wait`, `commit_start`, `enqueue_and_wake`, `enqueue_ready_thread`, and `schedule()`'s requeue and dispatch flips; held outer of one CPU's scheduler.lock in `commit_resident` (behind `commit_exited`, which `dealloc_object(Thread)` and the bound-thread stop run, and `exit_current`) and in the hold's and release's commits (`stop_ready_resident`, `start_resident`), and of every CPU's in their fallbacks `commit_all_locks` and `stop_ready_all_locks` | under `(*tcb).sched_lock` (dispatch flip, commits, wakes); `schedule()`'s dequeue skip-loop confirms `Stopped`/`Exited` under a CPU's run-queue lock; the unlocked reads are the exceptions [scheduling-internals.md § Cross-CPU TCB Ownership](scheduling-internals.md#cross-cpu-tcb-ownership) lists | The state field is in the Scheduling field group per [scheduling-internals.md § Cross-CPU TCB Ownership](scheduling-internals.md#cross-cpu-tcb-ownership). `(*tcb).sched_lock` serializes every store after boot. The additional hold of the resident CPU's scheduler lock on the `Stopped`/`Exited` writes of a thread a run queue may link is what makes those states visible to that CPU's run-queue-locked skip check; a hold's diverts and a deferred start write `Stopped` on a thread no queue links, under `sched_lock` alone. |
| `tcb.priority` (`AtomicU8`) | Store by `sys_thread_set_priority` (`sched::set_priority`) under `(*tcb).sched_lock`: SeqCst for a thread with a residence, also under its `resident_cpu`'s run-queue lock and before the cut's read of its turn (`sched::fair::change_level`), and Relaxed for a `Created` one, which has lent no turn; written before the thread is published by `sys_cap_create_thread`, and with the `0xFF` poison of the Thread dealloc | Relaxed loads, apart from the SeqCst one of `turn::give_ticks`, without the lock, after it writes the turn it gives back. Under the TCB's own `(*tcb).sched_lock`: every read that links or unlinks the thread or records its level at a dispatch (`commit_resident`, `migrate_ready_thread`, `enqueue_and_wake`, `enqueue_ready_thread`, `schedule()`'s requeue arm, deferred-dispatch re-link, dispatch flip and same-thread re-mark, `sched::wake_passing`'s reservation). Without it: `sched::enter`'s boot dispatch of init; the return-work step that applies the running thread's changed level (`sched::fair::apply_level`); and, as hints, `select_target_cpu`'s synchronous and RT rules, the turn's moves (`turn::lend_turn_out`, `turn::lend_and_take_turn`, `turn::take_turn`) and the reply wake's rank test (`wake_replied`) | `(*tcb).sched_lock` is the serializer. A read that races a store without the lock is one of three kinds: `apply_level` runs again, since the store is followed by a post of `percpu::return_work::LEVEL`; `give_ticks` misses the store only when the change's cut, whose accesses of the turn are SeqCst too, finds the turn given back; and a hint only misjudges one placement or one turn's length, which the cut bounds ([scheduler.md](scheduler.md#changing-a-threads-priority) § Changing a Thread's Priority). `timer_tick` and `PerCpuScheduler::outranked` do not read the field: they take the running thread's level from `PerCpuScheduler::current_level` and its `outranking` mask. `schedule()`'s dequeue takes the level of `next` from the run-queue index, not from this field, before it holds `next.sched_lock`. |
| `tcb.reply_tcb` (`AtomicPtr<TCB>`) | Release on the `endpoint_call` publish store (`bind_server`), under ep.lock or, on the local take of a slot-parked receiver, no lock (into an empty slot: `release_unreplied_caller` cleared it at receive entry); AcqRel on the receive's rebind `swap(caller)` under ep.lock and the caller's `sched_lock`; AcqRel on `compare_exchange(caller, null)` by `endpoint_reply` (no lock) and by the caller's side (`turn::claim_as_caller`, under the caller's `sched_lock`); AcqRel on the `swap(null)` of `release_unreplied_caller` and of the server's dealloc (no lock, Drain Protocol step 11) | Acquire on `endpoint_reply`'s pre-CAS load (no lock), which `sys_ipc_reply` runs before it reads the caller; Relaxed on the softlockup watchdog's diagnostic load (its registry dump) | Every taker uses an atomic read-modify-write that observes the bound client. The `compare_exchange` clears the slot only when it still names the taker's expected TCB, so it cannot clear a third unrelated client's binding; the `swap` is safe because only the slot-owning server performs it, or its dealloc, while no publisher can install a different caller (per the Symmetry rule). `endpoint_call`'s publish is a plain store into a slot actor 8 emptied at receive entry, so it never overwrites a binding (debug-asserted); the rebind's swap takes the binding it displaces. The Release publish pairs with each taker's Acquire, which so finds the client's word bound. |

---

## `sys_thread_sleep` and the Plain-Sleep Path

`sys_thread_sleep` is the simplest sleeper: it waits at no object, only for the timer. Sequence:

```
1. If ms == 0 return Ok(0); deadline = sleep_deadline_after_ms(ms) (never 0).
2. begin_wait(tcb, Named::Nowhere): the word says that the wait is live and that
   nothing links the thread.
3. arm_timed_park(tcb, deadline): sleep_cpu = this CPU, sleep_deadline =
   deadline, then sleep_list_add on this CPU's list.
4. commit_wait(tcb, None, null): state = Blocked under sched_lock, unless the
   thread has been marked Exited or a pending upcall ends the sleep.
5. schedule(Requeue::IfRunnable).
6. finish_wait(tcb): Ok(0) when the timer ended the wait, else Interrupted.
```

**Invariants:**

1. The sleep is a wait as every other, that nothing names but the sleep list. The timer ends it by
   the word (Sleep List Invariant 6), and so do an upcall (`sched::abandon_wait`) and the end of the
   thread (`commit_exited`), of which one wins.
2. A sleeper that an upcall woke returns `Interrupted` instead of reporting the truncated sleep as
   success. One whose deadline came first returns success, with the upcall delivered at that return.

---

## Upcall Cancel-and-Wake Protocol

A post (`SYS_THREAD_POST_UPCALL`, `ipc::upcall::post`) ends the wait of a thread blocked in an
interruptible syscall and wakes it, so its syscall returns `Interrupted` and the upcall is delivered
at that return
([fault-handling.md § Asynchronous Upcalls](../../../docs/fault-handling.md#asynchronous-upcalls)).
A call (`SYS_IPC_CALL`) is atomic with respect to upcalls: whether it is queued on the endpoint or
awaits its reply, the upcall stays pending and is delivered at the call's own return.

**Which waits an upcall ends.** One predicate, `syscall::thread::upcall_may_cancel(tcb, ipc)`, read
under the thread's `sched_lock`, decides both for the post, which finds a thread blocked, and for
the commit of a wait after the post (Commit side below). It admits the wait `ipc` only when every
row holds:

| Condition | Read | Otherwise the upcall stays pending until |
|---|---|---|
| An upcall is pending | `upcall_pending` | (nothing to deliver) |
| The thread is in no fault or upcall delivery | `in_fault_delivery` | the delivery resolves |
| The wait is not a call's: neither `BlockedOnSend` nor `BlockedOnReply` | the wait's `IpcThreadState` | the call returns |

A fault sender waits as `BlockedOnSend` too, inside a delivery, which the second row already
refuses. Every other wait (`SYS_IPC_RECV`, a notification or wait-set wait, a sleep) is ended by an
upcall that the first two rows admit.

**Protocol (`ipc::upcall::post`):**

1. **Post.** In one hold of the target's `sched_lock`:
   - refuse a `Created` or `Exited` target, or one with no `FAULT_CLASS_UPCALL` binding
     (`InvalidState`), and one with an upcall pending (`QueueFull`);
   - otherwise write `upcall_cookie` and `upcall_any_instruction`, then set `upcall_pending`;
   - for a `Running` target, post `UPCALL_ANY` (with `UPCALL_ANY_INSTRUCTION`) or
     `UPCALL_SYSCALL` to its `resident_cpu`'s return-work word (`percpu::post_return_work_to`). A
     target not `Running` gets the bit from its dispatch (`sched::mark_dispatched`);
   - when `upcall_may_cancel` admits the target's wait, end it (`sched::abandon_wait`): the exchange
     of the word of a `Blocked` thread, the removal of its sleep-list entry, and the result
     `Interrupted`. A wait that another event has ended is left to that event, which owes the wake.
2. **Wake.** When the post ended the wait, it drops the lock, takes the thread off the queue
   that links it (`ipc::leave_queue`), and makes the wake (`Abandoned::wake`). The resumed syscall
   returns `Interrupted`, and `finish_syscall` delivers the upcall
   (`ipc::upcall::deliver_at_syscall`).
3. **Prod.** When it ended no wait and `UPCALL_ANY_INSTRUCTION` is set, the post prods the
   `resident_cpu` it read in step 1, if the target was `Running` there and that is not this CPU
   (`prod_remote_cpu`); no CPU is scanned. The forced interrupt's
   return to user mode delivers the upcall (`ipc::upcall::deliver_at_interrupt`) because the
   `UPCALL_ANY` bit is set ([scheduling-internals.md](scheduling-internals.md#return-work)
   § Return Work, rule 5). A thread blocked in a call is current on no CPU, and is
   not prodded.

**Call side.** A call commits its wait with an upcall pending (Commit side), and neither the post
nor the receive that takes the call from the queue ends it. The call ends as any call does: the
server's reply, a failure the kernel returns (`Interrupted` when the server is destroyed), or the
call's timeout (`WouldBlock`). `finish_syscall` then delivers the upcall at the call's return, its
frame holding the call's result, so the thread resumes from its handler after the call with the
result intact. A server that received the request therefore always finds its caller awaiting the
reply, unless an exit or the timeout ended the call.

**Delivery side.** The take at a delivery point (`ipc::upcall::take`) requires the thread
`Running`, read with `upcall_pending` under its `sched_lock`. A thread whose end another CPU has
committed but which has not yet left its CPU passes delivery points that must not take the upcall,
which stays pending.

**Commit side.** `sched::commit_wait` asks `upcall_may_cancel` in the hold in which it writes the
wait's binding. When the predicate admits the wait, the thread ends the wait by its own word
(`Ender::Itself`), leaves itself `Interrupted` and stays `Running`: its `schedule()` is a requeue,
`ipc::finish_wait` takes it off the queue that links it, and the syscall returns `Interrupted`.
When an event has ended the wait first and still owes the wake, the thread blocks for that wake
instead, and the upcall waits for the syscall's return with what the event left.

**Observation.** `SYS_CAP_INFO`'s `CAP_INFO_THREAD_UPCALL` reads `upcall_pending` and whether the
thread is `Blocked` in a call's wait, in one hold of its `sched_lock`
([syscalls.md](syscalls.md) § `SYS_CAP_INFO`). A thread read in a call with an upcall pending runs
no user instruction before the upcall is delivered, so an all-stop that counts it stopped at once
is sound.

**Invariants:**

1. **No missed block.** The post's write of `upcall_pending` and the commit of a wait both run under
   the target's `sched_lock`, so they are ordered one way or the other.
   - The commit first: the post finds the target `Blocked` and ends the wait, unless an event has
     ended it, whose wake returns the target from its syscall to take the upcall there.
   - The write first: the commit sees the pending upcall and ends the wait, unless an event has
     ended it.

   Either way a wait the predicate admits ends with an `Interrupted` return or a genuine wake, and
   the thread reaches its syscall delivery point. A wait the predicate refuses ends at its own
   return, the call's or the delivery's, which is a delivery point too.
2. **One predicate.** The post and the commit decide by `upcall_may_cancel` on the wait's state
   under the same lock, so a wait the commit lets through with an upcall pending is one the post
   leaves as well.
3. **A call is atomic with respect to upcalls.** No part of a call's wait is ended for an upcall, so
   an upcall never separates a call from its reply: the reply reaches the caller, and the upcall is
   delivered after it. The thread runs no user instruction between the post and the call's return.
4. **A delivery's wait is never ended for an upcall.** A fault or upcall delivery sets
   `in_fault_delivery` under the thread's `sched_lock` before its wait commits. The post and the
   commit both read it in that lock's hold. The upcall stays pending until the delivery resolves,
   and the first delivery point after it takes the upcall.
5. **One wake per wait.** The post that won the exchange of the word owes the wake and makes it, and
   `dealloc_object(Thread)` does not free the thread before that wake has settled.

---

## Address-Space Hold

`SYS_ASPACE_HOLD` and `SYS_ASPACE_RELEASE` ([syscalls.md](syscalls.md) § `SYS_ASPACE_HOLD` (71)
and § `SYS_ASPACE_RELEASE` (72)) stop every thread of an address space without ending any
wait, and start it again. `core/kernel/src/sched/hold.rs` holds the states and the decisions as
pure functions; this section states the protocol that applies them and its invariants. A host test
drives a model of the decisions through every interleaving of hold, release, wake, requeue, park,
dispatch, start and exit events up to a bound and checks the invariants below (`sched::hold`'s
tests); ktest checks them on the kernel (`integration::aspace_hold`).

**State.** Each address space carries `AddressSpace::hold`, an atomic byte:
`Free → Holding → Held → Releasing → Free`. The moves `Free → Holding` and `Held → Releasing` are
compare-and-swaps, and the hold or release that made one stores the next state, so one call owns
the space's hold state at a time. Each thread carries a `HoldMark` in the Scheduling field group,
written under its `sched_lock`: `None`, or `Pending`, the hold found it `Running` or `Blocked`. A
thread the hold has stopped is `Stopped` with no mark; only a hold makes a thread `Stopped`, and
only the release or the thread's end ends it.

**Hold** (`hold_space`):

1. Compare-and-swap the space `Free → Holding`; on failure return `InvalidState`.
2. Walk the thread registry (`thread_registry::for_each`: one CPU's list after another, the list's
   lock held and interrupts disabled on this CPU for one batch at a time, with an interrupt window
   between batches). For each thread whose `address_space` is the space, under its `sched_lock`: a
   `Ready` thread is committed `Stopped` under the scheduler lock of the CPU it resides on, its
   run-queue link removed from that CPU's queue (a CPU whose dispatch already dequeued it finds it
   `Stopped` at the dispatch flip and does not run it); a `Running` or `Blocked` thread is marked
   `Pending`; a `Created`, `Stopped` or `Exited` one is left alone.
3. Wait, preemption disabled and interrupts enabled (spin site `hold:settle`), until a registry walk
   finds every thread of the space off every CPU with its save published: under the thread's
   `sched_lock`, the CPU it resides on does not name it `current`, read under that CPU's scheduler
   lock, and its `context_saved` is set ([scheduling-internals.md](scheduling-internals.md)
   § `ThreadState` Transitions, "Residence", R3). A pass that finds a thread unsettled
   first reads the caller under its `sched_lock`: a caller `Exited` or marked `Pending` abandons
   the hold.
4. Store `Held` and return 0. An abandoned hold stores `Releasing`, runs the release walk below,
   stores `Free`, and the caller leaves its CPU and returns `Interrupted`.

**Diverts.** A `Pending` thread's next passage toward `Ready` commits `Stopped` instead and clears
its mark, linking it on no run queue:

- the `Blocked` arm of `enqueue_and_wake`, through which every `Blocked → Ready` wake passes
  ([scheduling-internals.md](scheduling-internals.md) § ThreadState Transitions). The waker has
  deposited the outcome in the TCB before the call, as every waker does
  ([wait-protocol.md](wait-protocol.md)), and the syscall reads it when the
  thread next runs, so nothing depends on the park's kind. The arm settles the wake the
  thread was owed, as the link arm does. A thread woken while still `current` in
  its voluntary-block window leaves its CPU through the `schedule()` its park ends in, whose
  requeue skips a `Stopped` thread;
- `schedule()`'s requeue of a runnable outgoing `current` (a tick's deschedule, a slice expiry, a
  preemption, a yield, a refused park), decided before the cross-CPU affinity branch, so it links
  the thread nowhere.

A `Pending` thread that parks keeps its mark: a park is no passage toward `Ready`.

**Containment under a hold.** One wake is let through (`hold::park_end`, `ParkEnd::Exits`): the
one that ends the delivery of an exception-class fault with the fault unhandled (the outcome is a
kill, a decline, a refused redirect, or no receiver). The wake clears the mark and links the thread
as outside a hold, so the thread exits at once, the hold notwithstanding, and executes no user
instruction. A debugger can so end a process it holds, and the end is recorded and posted while the
rest stays stopped. No other delivery passes: a `CLASS_VM` one may be the fault of a restartable
syscall's copy, which returns to user mode, and an upcall's always resumes.

**Starts.** The start commit (`commit_start`) decides by `hold::start_decision`: a thread that is
not `Created` is refused (`InvalidArgument`); a `Created` thread of a `Holding` or `Held` space is
committed `Stopped` (`StartCommit::Deferred`), and the syscall returns 0 without linking it;
otherwise the commit is the usual one. A start during `Releasing` is not deferred, since the
release walk may already have passed the thread. Every `Exited` commit clears the mark, so an end
is final.

**Release** (`release_space`):

1. Compare-and-swap the space `Held → Releasing`; on failure return `InvalidState`.
2. Walk the thread registry. For each thread of the space, under its `sched_lock`: a `Stopped` one
   is, when settled (`start_ready_to_link`: `current` on no CPU, its save published, no wake
   owed), committed `Ready` under its resident CPU's scheduler lock with its `start_seq` advanced,
   then linked after the unlock by `enqueue_ready_thread` at that `start_seq`, as
   `sys_thread_start` links a thread; one not yet settled is left for another pass.
   A `Pending` mark is cleared, so the wake that ends the park links the thread as usual.
3. While a pass left a thread unsettled, wait with interrupts enabled (spin site
   `release:settle`) and walk again. Then store `Free` and return 0.

**Invariants.**

1. **Containment.** While the space is `Holding` or `Held`, no thread of it becomes `Ready` or
   `current`, except that a thread `Running` when the walk visits it runs until it next leaves its
   CPU, and that a thread whose exception-class fault delivery ends unhandled exits at once (above).
   Once the hold returns, no thread of the space but such an exiting one is `current`, and none
   becomes so before the release: the walk stopped every `Ready` thread and marked every `Running`
   or `Blocked` one under its `sched_lock`, the diverts link no other marked thread, and every start
   is deferred.
2. **No wait ended.** The hold leaves no result and unlinks no waiter. The outcome
   a wake deposits during the hold is the one the thread's syscall returns after the release.
3. **Exact release.** The release starts exactly the `Stopped` threads, which only the hold, a
   divert or a deferred start made so; a `Pending` thread whose wake has not come stays parked,
   unmarked.
4. **Single owner.** A hold of a space not `Free` and a release of a space not `Held` are
   refused, and only the call that moved the hold state stores the next one.
5. **Terminal.** An `Exited` commit wins over every mark, and the release starts no `Exited`
   thread.
6. **Deferred starts.** A thread started during the hold runs only after the release.
7. **Deadlines.** A timed park whose deadline passes during the hold is woken by the timer and
   diverted; its syscall returns its expiry result (`WouldBlock` for a timed call) after the
   release.

**Progress.** The hold's wait needs each marked running thread to reach its next reschedule,
which its CPU's next tick brings within the latency [syscalls.md](syscalls.md) § `SYS_ASPACE_HOLD`
(71), Latency, states, and each thread switching out to publish its save. A holder that is killed
or marked would be waited for by its killer or its own holder, so it abandons: two threads holding
each other's spaces mark each other `Pending`, and at least one of them abandons. The release's wait
is the tail of a switch out (`context_saved`) or of a wake already owed (`WaitWord::is_owed`),
which no other thread's progress gates.

**Lock order.** The registry lock, then a thread's `sched_lock`, then the scheduler lock of the CPU
it resides on, as the teardown walk takes them, in the walks and in the hold's wait alike
([scheduling-internals.md](scheduling-internals.md) § Lock Hierarchy, rules 3 and 4). A `Ready`
thread found linked off that CPU, a broken residence invariant that debug builds panic on, is
stopped under every CPU's scheduler lock in ascending order instead (`stop_ready_all_locks`). No
step of the hold or the release holds two CPU locks otherwise, and none scans the CPUs.

---

## Summarized By

[core/kernel/README.md](../README.md),
[Capability Subsystem Internals](capability-internals.md),
[Kernel Initialization Sequence](initialization.md), [IPC Subsystem Internals](ipc-internals.md),
[SMP Scheduler/IPC Hotpath Redesign — per-TCB `sched_lock` (authoritative serializer)](sched-ipc-redesign.md),
[Scheduler Internals](scheduler.md),
[SMP Scheduling and Locking Invariants](scheduling-internals.md),
[Syscall Interface Specification](syscalls.md),
[core/ktest/README.md](../../ktest/README.md),
[Capability Model](../../../docs/capability-model.md),
[Fault Handling](../../../docs/fault-handling.md),
[Process Lifecycle](../../../docs/process-lifecycle.md)
