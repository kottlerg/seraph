# Thread Lifecycle and Sleep List Invariants

This document specifies the cross-cutting invariants for thread lifecycle transitions
(`sys_thread_start` (first start and resume), `sys_thread_stop`, `sys_exit` / `sys_aspace_exit`,
`dealloc_object(Thread)`, and the address-space hold, `sys_aspace_hold` / `sys_aspace_release`), the
per-CPU sleep lists (`SleepList`: one deadline heap and one lock per CPU), and the timer-driven
wakeup arbitration in `sleep_check_wakeups`.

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
| **This document** | Sleep-list invariants, storage, and per-CPU servicing model (including the bounded expiry of a timed park and its TCB pin); `sys_thread_start` / `sys_thread_stop` / `sys_exit` / `sys_aspace_exit` state-machine table and the stop protocol (`commit_cancelling_park`); the upcall cancel-and-wake protocol (`cancel_for_upcall`); the address-space hold and release protocol (`hold_space`, `release_space`); `dealloc_object(Thread)` cross-CPU drain protocol; the `BlockedOnReply` reply-slot claim protocol (every publisher and claimant of `reply_tcb`). |
| [scheduler.md](scheduler.md) | Scheduling algorithm (priority, FIFO, slice, affinity, idle role). |
| [ipc-internals.md](ipc-internals.md) | IPC primitive object layouts and syscall paths. |

---

## Surface

In scope (this document is the authoritative reference consulted before any change that
touches these):

- `core/kernel/src/sched/mod.rs` — `SleepList`, `arm_sleep_deadline`, `sleep_list_add`,
  `sleep_list_remove`, `sleep_check_wakeups`, `retry_carried`, `carry_expiry`,
  `expiry_pins_wait`, `sleep_deadline_after_ms`, `commit_cancelling_park`,
  `commit_start`, `with_held_frame`, `post_death_notification`, `commit_state`, `commit_resident`,
  `exit_current`, `wait_until_off_cpu` (drain steps 8-9),
  `stop_threads_bound_to`, `select_target_cpu_excluding`, `prod_remote_cpu`, `pin_thread_aspace`.
- `core/kernel/src/sched/deadline_heap.rs` — `DeadlineHeap`, `DeadlineNode`, the sleep list's
  storage.
- `core/kernel/src/sched/expiry_carry.rs` — `CarryQueue`, `CarryLink`, a CPU's queue of
  carried expiries (Sleep List Invariant 6).
- `core/kernel/src/sched/sleep_home.rs` — the carry word (`CarryWord`, `carry_join`) and the
  Kani models of the list and carry protocols (Sleep List Invariants 1 and 6).
- `core/kernel/src/sched/hold.rs` — `HoldState`, `HoldMark`, the hold decisions, `hold_space`,
  `release_space` (§ Address-Space Hold), and the hold diverts they drive in `enqueue_and_wake` and
  `schedule()`'s requeue (`core/kernel/src/sched/mod.rs`).
- `core/kernel/src/syscall/mem.rs` — `sys_aspace_hold`, `sys_aspace_release`.
- `core/kernel/src/sched/thread.rs` — `ThreadState`, `IpcThreadState`, TCB.
- `core/kernel/src/syscall/{thread,mod}.rs` — `sys_thread_configure`, `sys_thread_start` (and its
  suspended commit, `commit_suspended_start`), `sys_thread_stop`, `sys_thread_read_regs`,
  `sys_thread_write_regs`, `sys_thread_read_mem`, `sys_thread_write_mem`,
  `sys_thread_set_priority`, `sys_thread_set_affinity`, `sys_exit`,
  `sys_aspace_exit`, `sys_thread_sleep`, `cancel_ipc_block`, `cancel_for_upcall`,
  `cancel_for_timeout`, and the self-teardown epilogue of `syscall::dispatch`.
- `core/kernel/src/ipc/upcall.rs` — `post`, the post's cancel and wake (§ Upcall Cancel-and-Wake
  Protocol).
- `core/kernel/src/syscall/ipc.rs` — `sys_ipc_call`, `sys_ipc_recv`, `sys_notification_wait`,
  `sys_event_recv`, `sys_wait_set_wait`, `sys_ipc_reply`, `sys_ipc_reply_recv`, `deposit_reply`,
  `reply_to_call`, `finish_reply`.
- `core/kernel/src/ipc/mod.rs` — `WaitQueue`, `arm_timed_park` (called by `notification_wait`,
  `event_queue_recv`, `waitset_wait`, `endpoint_recv`, and `endpoint_call`),
  `cancel_timed_entry` (invariant 7), and the waiter claims that drop a sleep-list entry:
  `claim_waiter` (called by `notification_send`, `event_queue_post`, `waitset_notify`,
  `waitset_add`, the timer's timed-wait arms, and `interrupt_all_waiters`) and
  `interrupt_all_waiters` (called by the Notification dealloc arm, `event_queue_drop`, and
  `wait_set_drop`).
- `core/kernel/src/ipc/{notification,event_queue,wait_set}.rs` — the claimers that call them.
- `core/kernel/src/ipc/endpoint.rs` — `endpoint_call`, `endpoint_recv`, `endpoint_try_recv`,
  `endpoint_reply` (`reply_tcb` publish and claim).
- `core/kernel/src/cap/object.rs` — `dealloc_thread` (the `ObjectType::Thread` arm of
  `dealloc_object_one`), `push_deferred_reclaim`, `drain_deferred_reclaim` (§ Self-teardown), the
  sleep-list removal in the Notification, EventQueue and Endpoint arms' queue drains of
  `dealloc_object_one` (no timer wait: no expiry snapshot holds a source pointer, invariant 9).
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
of them, releases the lock, and resolves each popped entry: at the pop for a plain sleep
(`sys_thread_sleep`, which has no source), and through the park cancel (`cancel_for_timeout`) for
every timed IPC park (an endpoint call or receive, a wait-set wait, a notification wait, an
event-queue receive). Entries past the batch stay listed, expired, and the CPU's next ticks pop
them, earliest first. A timed IPC park whose source stays busy is carried to a later tick of the CPU
whose carry queue holds the thread: the one that popped it, or another CPU whose queue already held
the thread (invariant 6). Each tick, before its pop, retries at most `CARRY_RETRIES_PER_TICK` (64)
of that CPU's carried expiries, one of them, the one carried longest, through its source lock's
ticket queue. So a tick masks interrupts for at most `2 * SLEEP_WAKE_BATCH` expiries and one wait in
a source lock's ticket queue, whatever the number of deadlines callers set to expire together and
however many expiries are carried, and carried expiries take no part of the batch. What a timed wake
waits for, from its deadline to the timer's wake, is stated once, in § Timed-Wake Delay below.

The lists are per CPU so that no sleep, wake or expiry serialises every CPU on one lock: the common
case, a thread that sleeps and expires on its own CPU, touches only that CPU's lines, and a remote
claim of a timed waiter takes the one list lock its `sleep_cpu` names, contended only by the
claimers of that CPU's sleepers. Each list records its earliest key (`SleepList::earliest`, written
under its lock after every change), which its CPU's tick reads without the lock, skipping the pop
while it is ahead of the current tick. Deadlines stay on the one global clock (`current_tick`), and
every CPU ticks at the same rate, so a deadline is resolved by the ticks of its list's CPU at the
resolution of a single list. The pop costs one heap operation per expired entry,
not a scan of every entry.

**Invariants the sleep list MUST hold:**

1. **An entry is on the list its `sleep_cpu` names, and every operation on it takes that list's
   lock.** The parker records the CPU it runs on in its TCB's `sleep_cpu` before it stores its
   deadline (`arm_sleep_deadline`, both Relaxed), so every edge that carries the deadline to a
   claimer (the source lock, the park commit's `sched_lock`, the Release publish of `reply_tcb` or
   of a slot-parked receiver's record, invariant 8) carries the CPU with it: `sleep_list_add`,
   every `sleep_list_remove`, the reply rebind (invariant 6) and the pop all lock that one list
   (`home_list`). The parker is not preemptible between its stores and its add, so the add locks
   its own CPU's list; were it moved in between, the add would lock the list its `sleep_cpu` names,
   still the one every remover locks. A thread's `sleep_cpu` changes only at its next park, after
   its previous entry left its list. The `sleep_home` Kani model checks, over every interleaving of
   park, migration, add, remove, rebind and pop on two CPUs, that a linked node is on its
   `sleep_cpu`'s list with a non-zero deadline.

   **A sleep-list lock is leaf-only.** Per
   [scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy) rule 3: at
   most one is held, and nothing is taken under it. Wake direction is `source.lock → sleep-list
   lock`, and `cancel_ipc_block` nests it inside the target's `sched_lock`; timer direction
   releases its list's lock before any source lock — sequential, not nested.

2. **A listed TCB is a `Blocked` sleeper or timed waiter.** Its `ipc_state` is `None` (plain sleep)
   or `BlockedOnNotification` / `BlockedOnEventQueue` / `BlockedOnSend` / `BlockedOnRecv` /
   `BlockedOnReply` / `BlockedOnWaitSet` with a non-null `blocked_on_object` (debug-asserted at
   the pop). A timed `SYS_IPC_CALL` keeps one entry across its send park and its reply park; no
   fault park is ever timed. Its `state` may already be `Exited` (a `dealloc_object(Thread)` that
   has not yet reached its removal, drain step 11); the claim's `enqueue_and_wake` then aborts.

3. **An entry and its deadline go together.** `sleep_deadline` is set by the parker before
   `sleep_list_add`, which keys the TCB's node with it. Once added it is cleared only under the lock
   of its `sleep_cpu`'s list, together with the entry: by the timer pop, or by `sleep_list_remove`,
   which unlinks the TCB's node if linked and returns whether the deadline was still non-zero. The
   one other clear is the parker's own rollback of a deadline it never listed: `sys_thread_sleep`
   after a refused park commit (no lock). `sleep_list_add` refuses (`SleepAddError::Cancelled`) a
   TCB whose deadline is already 0 under the lock — a cancellation landed between the park commit
   and the add — and never lists a TCB twice (its one node; a second add re-keys it,
   debug-asserted). So no entry outlives its park, and one `sleep_list_remove` leaves none behind.
   `sleep_deadline_after_ms` never yields 0.

4. **There is no capacity.** Each entry is the waiting TCB's own node, so `sleep_list_add` lists
   every park it does not refuse as cancelled: a sleep never fails for room, and a timed wait never
   times out before its deadline.

5. **Each CPU expires its own list and retries its own carry queue.** Every CPU's `timer_tick`
   calls `sleep_check_wakeups` on its own list, before it takes its scheduler lock. A CPU stuck in
   an interrupt-disabled critical section, or halted, delays the expiry of the entries on its own
   list and the retries of the threads in its own carry queue, which can hold a park another CPU
   popped and merged there (invariant 6). Another CPU's tick takes some locks with a blocking
   acquisition, and while the stuck or halted CPU holds one of them that tick spins on it, with
   interrupts masked, and stops: every expiry, retry and wake that CPU's tick owes waits, not only
   the one that needs the lock. Those locks are the CPU's own sleep-list lock (the pop); an expired
   thread's `sched_lock` (the cancel's holds, and each try of `ipc::lock_bound_source_bounded`);
   the source lock of the carried expiry the retry round waits for (`ipc::lock_bound_source`); a
   woken thread's `sched_lock` and the run-queue lock of the CPU the wake links it on, which can be
   any CPU (`enqueue_and_wake`); the CPU's own run-queue lock and its running thread's
   `sched_lock` (the tick's accounting); the kernel log's binding lock, its reader's notification
   lock and the lock of a wait set holding that notification, with the woken reader's locks above
   (`klog::tick`), and, on the bootstrap CPU, the log's lock and the console's (its stall check);
   and, when the tick reschedules, the run-queue locks and the tag pool's lock `schedule()` takes.
   A source lock the stuck CPU holds otherwise fails only the tries on that source, so the parks on
   it stay carried, the one a retry round waits for stopping its CPU's tick as above.

6. **Snapshot-then-claim arbitration.** A CPU's tick retries its carried expiries (below), then pops
   the entries of its list whose deadline has passed, up to its batch, under its list's lock,
   appending each entry's snapshot `(tcb, ipc_state, park_seq)` to its list's batch
   (`SleepList::batch`) and clearing its `sleep_deadline` with a `swap` (debug-asserted non-zero and
   equal to the node's key, invariant 3); it releases the lock, then resolves the batch in order. A
   list's batch and carry queue are reached only by its own CPU's non-reentrant timer path. Two
   CPUs' batches can hold one thread at once (a claimer takes the thread after one CPU's pop, and
   the thread parks again and is popped on another CPU), so no batch or queue state but the carry
   link lives in the TCB. A snapshot holds no source pointer, so a thread's carried park and a later
   popped one never touch each other:
   - `None` (plain sleep): claimed at the pop — `wake_in_flight = 1` under the list's lock — since
     no other waker competes, and woken in the same tick.
   - `BlockedOnNotification` / `BlockedOnEventQueue` / `BlockedOnSend` / `BlockedOnRecv` /
     `BlockedOnReply` / `BlockedOnWaitSet`: expire the park through
     `syscall::thread::cancel_for_timeout`, the park cancel a stop or an upcall makes, with the
     snapshot as its gate. It never uses the pop-time `blocked_on_object`: it re-reads the binding
     under the TCB's `sched_lock` and reaches the source (the notification's, event queue's,
     endpoint's or wait set's lock, or the server's `reply_tcb`) through that re-read, as a stop
     does. A notification, event-queue, receive or wait-set park is claimed only while `ipc_state`
     and `park_seq` equal the snapshot (the generation check rejects a later wait of the same thread
     on the same source, whose commit advanced `park_seq`); a call is claimed while it is in the
     send or reply park of the snapshot's call episode (`thread::call_episode`: a park commit
     advances `park_seq` to the next even value, the reply rebind sets its low bit), since its one
     entry bounds both parks. That rebind is the one write of a listed park's binding that does not
     follow the entry's removal, so `commit_reply_rebind_under_local_lock` writes a listed caller's
     `(ipc_state, blocked_on_object)` under its `sleep_cpu`'s list lock, nested in the caller's
     `sched_lock`, and the pop's snapshot never races it; a caller whose deadline reads 0 (Acquire,
     against the pop's Release clear) is unlisted or already snapshotted. A call whose send park the
     receive rebinds to its reply park between the cancel's first hold and its source lock loses the
     send arm and is claimed by a second pass on the reply arm. A won claim stamps the park
     `PARK_DISPOSITION_TIMED_OUT` and sets `wake_in_flight` in the claim's hold; the timer then
     wakes the thread, whose syscall consumes the stamp (`consume_park_cancel`, or the call's own
     disposition read) and returns what its timeout returns: `WouldBlock`, or for
     `SYS_NOTIFICATION_WAIT` success with no bits.
   - any other binding: never claimed and never dereferenced (invariant 2 makes it unreachable).

   The tick holds interrupts disabled, and the cancel's source lock is taken under the TCB's
   `sched_lock`, against the lock order. A syscall-context cancel takes a ticket on it and waits for
   its turn with the `sched_lock` released (`ipc::lock_bound_source`). The tick must not queue
   behind a source's holders for every expiry it resolves, so the timer's cancel of a popped expiry
   only try-locks it (`ipc::lock_bound_source_bounded`, `ExpiryLock::Tries`), and a try-lock fails
   whenever any ticket on the source is outstanding. Such a cancel tries at most
   `TIMER_SOURCE_TRIES` (8) times. The cancel's second pass, after a send park's rebind to its reply
   park, claims only a reply park, which takes no source lock, so one expiry reaches a source once
   per tick. When every try meets a busy source it claims nothing (`CancelOutcome::Contended`), and
   the expiry is carried, still popped and pinned (invariant 9), in the carry queue of the CPU that
   popped it (`SleepList::carry`, `sched::expiry_carry`), a FIFO linked through the TCB's
   `expiry_carry`, so it has no capacity to fill, or merged into another CPU's queue that already
   holds the thread (below). A queue keeps the order in which its threads were linked. Each tick,
   before its pop, runs one retry round over at most `CARRY_RETRIES_PER_TICK` (64) of its carried
   expiries (`CarryQueue::retry_round`). The round's first retry, of the queue's head, the thread
   linked longest, cancels through `ipc::lock_bound_source` (`ExpiryLock::Ticket`), as a stop
   does: it waits in the source lock's ticket queue, behind at most one hold per other CPU, and
   never ends `Contended`, so the head leaves the queue in that tick. The round then retries at
   most 63 others with the tries, going on from where the last round's tries stopped, and puts one
   still contended back in its place. So a thread is resolved within `k + 1` ticks of its queue's
   CPU after it was linked there, `k` being the threads linked ahead of it then, and tried within
   `ceil(n / 63)` of those ticks of its last try, `n` being the queue's length; a park whose source
   is free is resolved at its first try. The round runs before the pop, so the tick waits with no
   lock and no plain sleeper's `wake_in_flight` claim held, and no holder of a source lock waits
   for anything the waiting tick holds
   ([scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy), rule 7).

   The TCB has one carry link, and two CPUs can carry one thread (each popped one of its parks), so
   its carry word (`expiry_carry.word`, `sleep_home::CarryWord`) arbitrates the link: a queued bit,
   and the carried park's snapshot (its `ipc_state` code and `park_seq`). A carry CASes the word
   (`sleep_home::carry_join`): a word not queued is claimed with this expiry's snapshot, and the TCB
   is linked into this CPU's queue, which then holds the pin: at its tail after a pop, back in its
   place after a retry; a queued word, on this CPU's
   queue or another's, is merged, keeping the later park (`park_seq` by wrapping comparison), and
   this expiry's pin is dropped, the TCB staying pinned by the queued one. The earlier park is no
   longer the thread's (a thread is in one park at a time), so its retry could only lose. A retry
   unlinks the TCB from its queue and then takes the word's snapshot and clears the word in one
   `swap` (AcqRel), so a merge made before the swap is retried, and a carry after it claims the link
   anew; the Release of that swap orders the queue's last write of the link before the next
   claimer's. The `sleep_home` Kani model checks, on two CPUs over every interleaving of pop,
   claim, carry, merge, retry and re-park, that the TCB is in at most one queue, that the live park
   is never dropped while popped, and that the pin count equals the expiries held.
   A carried park is not listed again: a popped park stays unlisted until it is resolved, so the
   claimers' lock-free read of a 0 deadline and the reply rebind's rule above still hold. A retry
   that finds the binding moved loses, and the park's claimant owns the episode. One tick's work is
   so bounded whatever userspace does to a source: 64 retries, one of them a ticket wait. The queue
   is one FIFO per CPU for every source, so the bound of a carried park is linear in the parks
   carried ahead of it on its CPU, which a holder of many threads with timed parks on sources it
   keeps busy can raise; a park whose source is free is still resolved at its first try, within
   `ceil(n / 63)` ticks, and carried parks take no part of the batch.

7. **Every waiter claim removes the entry under the source lock.** A notification or event queue
   keeps its blocked threads in a FIFO (`WaitQueue`, as a wait set does), and a waiter is
   claimed by removing it from that queue under the source lock. `notification_send`,
   `event_queue_post`, the Notification and EventQueue dealloc wakes (through `claim_waiter` and
   `interrupt_all_waiters`), and `cancel_ipc_block` (inline) call `sleep_list_remove` in the same
   source-lock critical section as that removal; the timer pops the entry before its own claim. So
   an entry bound to a source exists only while that source still queues the TCB. A deadline of 0
   read under the source lock means no entry (the parker arms under that lock, and every removal
   clears both together), so the wakers skip the remove for an untimed wait.
   The endpoint and wait-set parks follow the same rule through `ipc::cancel_timed_entry`, called
   by every claim of such a park right after the claim and before its wake: `waitset_notify` and
   `waitset_add` (through `claim_waiter`), `endpoint_call`'s claim of a receiver (a dequeue, or a
   claim of its parked-receiver slot's record, with or without the lock), a receive's
   reply rebind refused for a stopped or dying caller, the release of a displaced or unreplied
   caller, `endpoint_reply`'s `reply_tcb` claim, `rollback_uncommitted_call`, the endpoint
   dealloc drains, the thread dealloc's detach of a bound caller, and every arm of `cancel_park`.
   A call's claim by the reply binding holds no source lock, so a rendezvous call arms its entry
   differently (invariant 8).

8. **A timed park arms its sleep-list entry in the source-lock critical section that queues and
   commits it.** `notification_wait`, `event_queue_recv`, `waitset_wait`, `endpoint_recv`, and
   `endpoint_call`'s send-queue path take the deadline and call `arm_timed_park` after a committed
   park, before releasing the source lock, so no waker can claim the TCB before its entry exists,
   and the syscall never locks the source again once the caller is claimable (the syscall drops its
   capability pin before it parks, so a later lock could reach a source freed by a concurrent
   last-cap delete). An entry armed after a claim would outlive the wait it timed, against
   invariant 3, and stay listed into the TCB's next unrelated wait. `endpoint_call`'s rendezvous
   path parks the caller on the server's `reply_tcb`, which a stop of the caller can claim without
   the endpoint lock, so it stores the
   deadline before it publishes `reply_tcb` (the Release carries it to every claimant, which clears
   it with its claim) and calls `sleep_list_add` after the commit, in the bind: still under the
   endpoint lock when the call took the server under it, and under no lock on the local claim of a
   receiver parked in the call's own CPU's slot;
   a claim that landed in between cleared the deadline, the add refuses (`Cancelled`, invariant 3),
   and the claim owns the episode. `endpoint_recv`'s park in its CPU's parked-receiver table holds
   no source lock either and arms the same way: it stores the deadline before it publishes its
   record, whose claim clears it, and calls `sleep_list_add` after the commit
   ([ipc-internals.md](ipc-internals.md) § Wait Queues).

9. **A TCB outlives every expiry that popped it; a source needs no such wait.** A snapshot holds the
   TCB's pointer, with no reference, possibly across ticks (invariant 6). The pop of a timed IPC
   park increments the TCB's `expiry_pins` under its list's lock, before its Release clear of the
   deadline, and the expiry decrements it (Release) after its last access to the TCB, whichever tick
   resolves it, or, for a carried expiry that a later carried park of the same thread replaces, at
   the merge (invariant 6). A TCB that two CPUs popped holds a pin for each. The pin also keeps
   allocated the TCB's `expiry_carry`, which holds a carried expiry's snapshot and queue link. A
   plain sleeper takes no pin: its `wake_in_flight` claim at the pop holds the dealloc at its
   wake-in-flight gate until the same tick's wake. The Thread dealloc arm, after its entry removal
   and IPC unlink (drain step 11), calls `expiry_pins_wait` before the free: it reads the count with
   Acquire (a pin the pop took before the removal is visible, the removal having read the deadline
   or taken the lock after it, and a 0 orders the last expiry's accesses before the free), and while
   it is non-zero spins (interrupts enabled, preemption disabled; spin site `dealloc:expiry-pins`).
   No later pop can pin the thread, since its entry is gone and it never parks again. A source needs
   no wait: the expiry reaches it only through the binding, re-read under the TCB's `sched_lock`,
   which names a source not yet freed (the source's teardown wakes each queued waiter, clearing its
   binding, before the free; `ipc::lock_bound_source`), so the Notification and EventQueue deallocs
   free once their drain is done and the lock is taken once more, which waits out every ticket a
   syscall-context canceller took on it while a binding still named it
   (`ipc::wait_out_bound_tickets`).

### Timed-Wake Delay

The delay from a timed park's deadline to the timer's wake of it is the sum of the terms below.
`c` is the CPU whose list holds the entry (the thread's `sleep_cpu`), and `q` the CPU whose carry
queue holds the thread once its park is carried (invariant 6). The wake then runs as any cross-CPU
wake does, within the terms of [scheduler.md § Wake Preemption](scheduler.md#wake-preemption),
"Latency bound". The terms are stated here only; other documents cite this subsection.

| Term | CPU | Bound |
|---|---|---|
| The parker's own path from its deadline to its listing, when the listing comes later: a syscall takes its deadline before it reaches the source and lists the entry once it has parked (`arm_timed_park` behind its ticket on the source lock, or `sleep_list_add` in a rendezvous call's bind) | The parker's | Its path from the deadline to the add, the source lock's holders ahead of its ticket among it ([scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy)); none when the entry is listed before the deadline |
| The rounding of the later of the deadline and the listing to the CPU's next tick | `c` | One tick |
| The CPU's interval with interrupts masked, which holds its tick off, and the tick's work before the pop (`timer_tick`: the watchdog dump's one registry batch, the kernel log reader's signal) | `c` | That interval ([scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy) and the length of the syscall the CPU is in), and the fixed work of one tick |
| The holders of the list's lock ahead of the pop: a parker's add, a claimer's or canceller's remove, a reply rebind, the watchdog's sleep-list dump | `c` | One hold per CPU waiting before it: a heap operation, a binding write, or the dump's walk of at most its limit of entries |
| The full batches of due entries ahead: a tick pops at most `SLEEP_WAKE_BATCH` (64) entries, earliest deadline first, and leaves the rest listed | `c` | One tick for each full 64 due entries keyed at or before the deadline, bounded only by how many are due |
| The retry round the tick runs before its pop, then the entries ahead of this one in the batch | `c` | At most `CARRY_RETRIES_PER_TICK` (64) retries, one of them a wait in its source lock's ticket queue behind at most one hold per other CPU, and 63 resolves, each the claim below and a wake |
| The expiry's claim: a plain sleep is claimed at the pop; a timed IPC park is cancelled through the thread's `sched_lock` and at most `TIMER_SOURCE_TRIES` (8) try-locks of its source, a call's reply park through its server's `reply_tcb` with no try-lock | `c` | The `sched_lock` holds (Lock Hierarchy) and 8 try-locks; the claim of a popped park never waits on a source lock |
| The carry, when every try met a busy source: the thread is linked at the tail of the CPU's carry queue, or, when another CPU's queue already holds it (an earlier park of the thread carried there), the park is merged into that queue, which then retries it | `c` | One compare-exchange of the carry word, repeated only after another CPU's merge or retry |
| The retries: the queue's CPU tries the thread within `ceil(n / 63)` of its ticks of its link or its last try, `n` being the queue's length, a try being the claim above, and a try that meets a busy source on every try-lock puts the park back in its place; once the thread is the queue's head, the next round's first retry claims it through the source lock's ticket queue (`ipc::lock_bound_source`), behind at most one hold per other CPU; each tick with that CPU's masked interval, tick work and the retries ahead of the thread | `q` | Within `k + 1` ticks of `q` after the link, `k` being the threads linked ahead of it then, so linear in the parks carried ahead of it, which a holder of many timed parks on sources it keeps busy can raise; a park whose source is free resolves at its first try, within `ceil(n / 63)` ticks |

A plain sleep, and a timed IPC park claimed in the tick that pops it, wait for the first seven
terms, the first on the parker's CPU and the rest on `c`. A carried park adds the last two, on the
CPU whose queue holds the thread: `c`, unless the carry merged the park into another CPU's queue.

---

## Lifecycle State Machine

This table is the authoritative per-transition rule set for the lifecycle syscalls. It refines the
[ThreadState Transitions](scheduling-internals.md#threadstate-transitions) table in
`scheduling-internals.md` by binding each `sys_thread_*` syscall to the canonical helper / lock(s)
the handler uses for the target's `state` write.

| Syscall | Source state | Destination state | Performing CPU | Canonical state-write helper |
|---|---|---|---|---|
| `sys_cap_create_thread` | (uninit) | `Created` | calling CPU | none — TCB not yet visible to schedulers; written in-place during construction. |
| `sys_thread_configure` | `Created` | `Created` | calling CPU | does NOT touch `state`; mutates the initial frame, `trap_frame` and `saved_state.fs_base`. Target MUST be `Created`, decided under its `sched_lock` and held across the writes, so a concurrent `sys_thread_start`'s commit (which takes that lock) lands wholly before (configure is refused) or after them. |
| `sys_thread_start` (first start) | `Created` | `Ready` | calling CPU | Refused for the caller itself (`InvalidArgument`). `commit_start(target, caller)`: a settle loop that, while the target is `Created` or `Stopped`, waits until it is `current` on no CPU (reading its `resident_cpu`'s `current` and `context_saved` only, and prodding the CPU still running it), its save is published (`context_saved == 1`; a never-dispatched `Created` thread is `current` nowhere and saved, so this passes at once) and no wake is owed, then commits `Ready`, advancing the TCB's `start_seq`, only if the thread's `sched_lock` and its resident CPU's scheduler lock still show all three (`start_ready_to_link`), and otherwise takes another pass — a concurrent start and stop can run, park, and stop it again between a pass and the commit. Each pass ends the start when the target is no longer `Created`/`Stopped` (`InvalidArgument`), and a pass that must wait ends it when the caller itself has been stopped (read under the caller's `sched_lock`; the caller deschedules in place, as a self-stop does, and sees `Interrupted` on restart), so the loop never waits on a running thread or blocks its caller's stop. Then `enqueue_ready_thread(target_cpu, start_seq)`. Neither the commit nor the link overwrites an `Exited` mark a concurrent `dealloc_object(Thread)` committed; the handler's capability pin keeps the TCB live between the two lock holds and across the settle loop. `enqueue_ready_thread` (not `enqueue_and_wake`) is used because the gated wake would coalesce an already-`Ready` thread and silently drop the link (see [scheduling-internals.md § ThreadState Transitions](scheduling-internals.md#threadstate-transitions)). The syscall's state precheck runs without a lock, so the commit re-checks the state under the locks: it refuses a target that is no longer `Created` or `Stopped` (`StateCommit::RefusedState` — a concurrent start resumed it, and it may since have parked, so a `Ready` overwrite would put a thread still on a wait queue on a run queue too) or that is `Exited` (`StateCommit::RefusedExited` — an object teardown or an exit on another CPU ended it), and the link refuses an `Exited` target (`ReadyLink::Exited`); the syscall then returns `InvalidArgument` and nothing is linked. Between two stops, at most one start commits: each commit advances `start_seq`, and a later start commits only after a stop has made the thread `Stopped` again. The commit and the link are separate lock holds, so the link is made only if the thread is still `Ready` at the commit's `start_seq`: a stop between them (and any restart, which links the thread itself) supersedes the start (`ReadyLink::Superseded`), which links nothing and returns success — it took effect and was stopped. |
| `sys_thread_start` (suspended start, `THREAD_START_SUSPENDED`) | `Created` | `Stopped` | calling CPU | `commit_suspended_start(target)`: under the target's `sched_lock` alone, writes `Stopped` only if the target is `Created` and configured (`trap_frame` non-null), and otherwise returns `InvalidArgument`; refused for the caller itself, which is never `Created`. No CPU lock, queue drain, or settle wait: a `Created` thread is on no run queue, `current` on no CPU, saved (`context_saved == 1`), and owed no wake, so the `Stopped` it leaves is settled at once for `sys_thread_read_regs`, `sys_thread_write_regs`, and the resume row below. `start_seq` does not advance (no link follows). `sys_thread_configure`, every start commit, and the teardown commits take the same lock, so a racing one lands wholly before or after it: a start or teardown before it leaves the target other than `Created`, and this commit is refused; one after it sees `Stopped` (a configure is refused, a plain start resumes the thread, a teardown ends it). |
| `sys_thread_start` (resume from stop) | `Stopped` | `Ready` | calling CPU | Same as first-start, but the settle loop's drain is load-bearing here: a thread stopped while Running may still be `current`/executing on a remote CPU, and a waker that claimed its stopped park may still owe it a wake. The loop waits for both while the target is still `Stopped` (a state `schedule()`'s requeue denylist rejects, so the owning CPU deschedules it without re-linking), and only then commits `Ready` and force-links it — otherwise `enqueue_ready_thread` would dispatch a still-live thread on a second CPU (the cross-CPU double-dispatch of #314/#293), or the late wake would link a later park (see [`sys_thread_stop` Cross-CPU Stop Protocol](#sys_thread_stop-cross-cpu-stop-protocol), invariant 4). The kernel uses `sys_thread_start` for both first-start and resume; this overload is intentional and `Stopped → Ready` is a permitted transition. |
| `sys_thread_stop` (running self) | `Running` | `Stopped` | calling CPU = running CPU | `commit_cancelling_park(target, Stopped, None)`, then `schedule(Requeue::IfRunnable)` immediately yields. `schedule()`'s requeue arm never re-enqueues a `Stopped` current thread. |
| `sys_thread_stop` (running remote) | `Running` | `Stopped` | calling CPU ≠ running CPU | `commit_cancelling_park(target, Stopped, None)` returns `StateCommit::Committed(Some(run_cpu))`; the syscall handler then calls `prod_remote_cpu(run_cpu)` (sends a wakeup IPI whose trap snapshots the target's registers; the remote CPU drops the `Stopped` target at its next `schedule()`: the `schedule(Requeue::Preempted)` its next `timer_tick` performs with preemption enabled on a marked thread (or a slice-expiry `schedule(Requeue::Always)`), a `schedule(Requeue::Preempted)` at a return to user mode when a thread queued on that CPU outranks the target, or the target's own park or yield) and bounded-spins until `sched_remote.current != target_tcb` and the target's `context_saved` is set (`current` moves off the target before `switch()` publishes its save), or the target is no longer `Stopped` (an object teardown committed `Exited` over it; a start cannot commit while the target is `current` anywhere). A drain pass that must wait reads the stopper's own state under its `sched_lock`; a stopper that is itself `Stopped` (a peer stopping its stopper) or `Exited` deschedules in place and, when restarted, re-enters the drain only if its capability slot still names the target with Control rights, otherwise returning at once ([Cross-CPU Stop Protocol](#sys_thread_stop-cross-cpu-stop-protocol) step 4), so two threads stopping each other both end `Stopped`. The drain is what gives `sys_thread_read_regs` a fresh `trap_frame`: a drained call returns only once the target has left its CPU through a trap, so the snapshot is never the stale one from the target's previous kernel entry ([Cross-CPU Stop Protocol](#sys_thread_stop-cross-cpu-stop-protocol) invariant 1 states where this does not hold). A target that is inside its own exit when the stop commits is not refused: its exit's `exit_current` then commits `Exited` over the `Stopped` mark, under the target's `sched_lock` and its own CPU's lock (only an `Exited` target refuses it), the drain ends on that state, and a later start returns `InvalidArgument`. |
| `sys_thread_stop` (Ready, on a run queue) | `Ready` | `Stopped` | calling CPU | `commit_cancelling_park(target, Stopped, None)`, whose commit (`commit_resident`) removes the entry from its resident CPU's run queue inside the locked region; the `schedule()` skip-loop is only defence-in-depth. A target `current` on no CPU at the commit may still be finishing its switch out on the CPU it just left: the call waits (`await_stopped_save`, interrupts enabled; spin site `stop:save`) until its `context_saved` is set or a teardown commits `Exited`. |
| `sys_thread_stop` (Blocked) | `Blocked` | `Stopped` | calling CPU | `commit_cancelling_park(target, Stopped, None)`: `cancel_ipc_block(target)` (once the binding still matches, takes the source IPC lock matching `tcb.ipc_state` in its ticket queue through `ipc::lock_bound_source`, and unlinks the waiter), then the commit, made again by a new pass after an interrupt window while the target's `park_seq` changed (see [`sys_thread_stop` Cross-CPU Stop Protocol](#sys_thread_stop-cross-cpu-stop-protocol)). A target that parks after an unlocked `Running` or `Ready` read takes this row too. A target `current` on no CPU at the commit may still be finishing its switch out on the CPU it just left: the call waits (`await_stopped_save`, interrupts enabled; spin site `stop:save`) until its `context_saved` is set or a teardown commits `Exited`. |
| `sys_thread_stop` (Created or Exited or Stopped) | `*` | `*` | calling CPU | n/a — returns `InvalidState`. No state write. The exception is a `Stopped` thread an address-space hold stopped (marked `Stopped`): the stop's commit rewrites `Stopped` and clears the mark, returning 0, so the release leaves the thread stopped (§ Address-Space Hold). An `Exited` target observed only at the locked commit (the thread died between the unlocked precheck and the commit) is refused there with the same `InvalidState`. |
| `sys_thread_set_priority` | `*` | `*` (priority changed) | calling CPU | Holds `(*tcb).sched_lock` across the `state` read and the `(*tcb).priority` write, and — when the target is `Ready` — relocates the queue entry via `sched::relocate_ready_priority`: lock the `scheduler.lock` of the thread's `resident_cpu`, the one queue that can link it, and move the entry with `PerCpuScheduler::relink` (O(1) locks); a thread linked nowhere is left for its pending link, and a link off that CPU breaks the residence invariant, which debug builds panic on and release builds repair under every CPU's lock (`relocate_all_locks`). The move lands the entry at the new priority on the same scheduler without the queues reading empty in between. The held `sched_lock` serialises with `dealloc_object(Thread)`, `migrate_ready_thread`, and `commit_state`. After the unlock it prods the CPU the entry was re-linked on (`prod_remote_cpu`), as for any link on another CPU ([scheduling-internals.md § Wake Protocol Invariants](scheduling-internals.md#wake-protocol-invariants)). |
| `sys_thread_set_affinity` | `*` | `*` | calling CPU | Does NOT touch `state`; writes `cpu_affinity` under the target's `sched_lock`, held across the `state` read and the action. When the new affinity names a CPU other than the target's `resident_cpu`, the `state` read picks the action: a `Ready` target is migrated at once (`migrate_ready_thread`, which takes both scheduler locks and declines if the thread is no longer linked on its source); a `Running` target's CPU is prodded after the unlock (`prod_remote_cpu`), and its next `schedule()` routes the thread cross-CPU; a `Blocked`, `Stopped` or `Created` target observes the affinity on its next enqueue. Clearing affinity (`AFFINITY_ANY`) migrates nothing. The target is pinned for the call (its capability pin), so a concurrent delete of its last capability frees it only after the call ([syscalls.md § `SYS_THREAD_SET_AFFINITY`](syscalls.md#sys_thread_set_affinity-38)). |
| `sys_thread_read_regs` | `Stopped`, or `Blocked` (any IPC state) | unchanged | calling CPU | `sched::with_held_frame` (a read): under the target's `sched_lock`, the target, `Stopped` or `Blocked`, must be `current` on no CPU with its save published; a `Stopped` target not yet settled is refused (`InvalidState`) and a `Blocked` one still switching out is waited for (outside every lock, interrupts enabled, preemption disabled; spin site `regs:settle`). The same hold decides the state reported with the frame (stopped, in a fault or an upcall delivery, held by its handler or queued for its receive, or blocked in a syscall; a target an address-space hold stopped inside a delivery or a syscall is reported as that delivery or syscall, by its `in_fault_delivery` and `syscall_nr`). The frame is snapshotted under the lock and copied to the caller's buffer after it. A `Blocked` target's frame changes only once the target runs again, which dispatch, taking the same lock, cannot do during the snapshot: no waker or canceller writes a register of it (a reply is staged in `ipc_msg`, a cancel or stop stamps a disposition). No scheduler-state mutation. `sys_thread_read_ext_regs` holds its target the same way. |
| `sys_thread_write_regs` | `Stopped`, or `Blocked` (`BlockedOnFault`) | unchanged | calling CPU | Copies and validates the user `TrapFrame`, then writes it through `sched::with_held_frame` (a write: as for `sys_thread_read_regs`, but a `Blocked` target only when fault-blocked, since the return of any other blocking syscall still writes the frame, and no target an address-space hold stopped, which resumes its delivery or syscall at the release), so the target, `Stopped` or fault-blocked, is off every CPU with its save published for the write. |
| `sys_thread_read_mem`, `sys_thread_write_mem` | any but `Exited` | unchanged | calling CPU | Does NOT touch `state`. `sched::pin_thread_aspace` reads `state` and `address_space` under the target's `sched_lock` and, the target not `Exited`, takes a reference on its address space (`inc_ref_if_live`, refused once the space's teardown has begun), then drops the lock; the copy runs under the space's `pt_lock` with no TCB lock held. An `Exited` target, or one with no address space, is refused with `InvalidState`. |
| `sys_exit` (self) | `*` | `Exited` | running CPU = current CPU | `exit_current(self, reason)` (the `Exited` commit with the exit reason in the same hold of the thread's `sched_lock` and its CPU's `scheduler.lock`), then `post_death_notification`, then `schedule(Requeue::IfRunnable)`. An exiting thread is linked on no run queue, and every linker and `schedule()`'s requeue refuse `Exited` under the thread's `sched_lock` ([scheduling-internals.md § `ThreadState` Transitions](scheduling-internals.md#threadstate-transitions), *Own exit*). |
| `sys_aspace_exit` (self) | `*` | `Exited` | running CPU = current CPU | `record_aspace_end` (the address space's terminal end, first end wins, under its `death_lock`, which also snapshots its observers when this end is the space's first), `exit_current(self, encode_exit_code(code))`, `post_death_notification`, `post_aspace_death_notification` to the snapshotted observers, then `schedule(Requeue::IfRunnable)`. A refusal means the thread was already torn down: an object-teardown stop recorded `EXIT_KILLED`, or a `dealloc_object(Thread)` committed `Exited`; the post still carries this path's own reason. |
| arch fault handler (page fault, GP fault, etc.) | `*` | `Exited` | trapping CPU = current CPU | As for `sys_exit`, with reason `EXIT_FAULT_BASE + vector` (x86-64) or `EXIT_FAULT_BASE + cause` (riscv64), plus the address space's end record (`record_aspace_end`, which also snapshots its observers when the fault is the space's first end, so a later end posts none) before `exit_current`, so a reader that sees the thread `Exited` reads the space's end too, and a `post_aspace_death_notification` to the snapshotted observers after `post_death_notification`, before `schedule(Requeue::IfRunnable)`. Not on x86-64 `#DF`, `#MC`, or a hardware NMI that finds no watchdog backtrace request pending: those halt the trapping CPU whatever ring they interrupt and commit no transition. |
| `sched::run_limit::terminate` (unhandled run-limit fault) | `*` | `Exited` | trapping CPU = current CPU | As for the arch fault handler row, with reason `EXIT_RUN_LIMIT` (`EXIT_FAULT_BASE + 0x100`), which names no vector or cause. |
| `dealloc_object(Thread)` (caller ≠ tcb) | `*` | `Exited` | calling CPU (refcount → 0) | `commit_cancelling_park(tcb, Exited, None)`: cancels any park under its source's lock first, so the thread leaves every wait queue before the mark, then under `(*tcb).sched_lock` (outer) and its `resident_cpu`'s scheduler.lock writes `state = Exited` unless a park was made since (then, after an interrupt window, it cancels that one too), removes the run-queue link from that CPU's queue, releases both. After release: unconditionally spins until `resident_cpu`'s `sched.current` is not `tcb`, then unconditionally on `tcb.context_saved == 1`, then the server-side reply claim and the reply-bound client wake, sleep-list removal, source-IPC unlink, fault-handler release, wake-in-flight gate and expiry-pin wait, registry unlink, and free. See Drain Protocol below. |
| `dealloc_object(Thread)` (caller == tcb, self-teardown) | `Running` | `Exited` | calling CPU = running CPU | A thread deleting the last capability to its own `Thread` object cannot run the post-release scan (its CPU's `current == tcb` never clears from within the spin). Marks Exited + drains run queues only, queues the object on this CPU's deferred-reclaim stack, and returns; the syscall epilogue reschedules and the free completes off-CPU. See [Self-teardown](#self-teardown-the-caller-is-the-freed-thread) below. |
| `dealloc_object(CSpaceObj)` / `dealloc_object(AddressSpace)` — bound-thread stop (`stop_threads_bound_to`) | `*` | `Exited` | calling CPU (object refcount → 0) | For every registered thread bound to the dying object: the park-cancelling commit of `Exited` with `EXIT_KILLED` — `cancel_ipc_block` if `Blocked`, then the `Exited` commit with `EXIT_KILLED` recorded in the same hold, one pass per registry walk (`commit_cancelling_park_once`): a pass refused because `park_seq` changed leaves the thread to a new walk after the registry lock's release and an interrupt window (a commit refused because the thread exited on its own meanwhile writes neither, and that thread still posts its own reason — no death walk posts `EXIT_KILLED`; an observer bound after the stop receives it through the bind); each running CPU is prodded inside the registry walk, under the registry lock, and the caller spins until no other CPU has a bound thread as `current` (and, for an `AddressSpace`, until `active_cpus` is empty). The thread is stopped, not freed: its object waits for its own last cap. If the caller's own thread is stopped — bound here, or by a concurrent teardown — nothing is freed: the object goes onto this CPU's deferred-reclaim stack (as in the self-teardown row) and the epilogue schedules the thread away. See [scheduling-internals.md § Thread Registry](scheduling-internals.md#thread-registry). |
| `sys_aspace_hold` | `Ready` | `Stopped` (marked `Stopped`) | calling CPU | `hold_space`'s registry walk: under the thread's `sched_lock`, then its resident CPU's scheduler lock, the `Stopped` commit with the run-queue drain (`stop_ready_resident`). A `Running` or `Blocked` thread is only marked `Pending` under its `sched_lock`; its state is not written. See § Address-Space Hold. |
| hold divert (a wake, or `schedule()`'s requeue, of a thread marked `Pending`) | `Blocked`, `Running` | `Stopped` (marked `Stopped`) | waking CPU, or running CPU | `enqueue_and_wake`'s `Blocked` arm (under the thread's `sched_lock`, clearing the park's binding and releasing `wake_in_flight`), or `schedule()`'s outgoing requeue (under `current.sched_lock`); neither links the thread. See § Address-Space Hold. |
| `sys_thread_start` (held space) | `Created`, `Stopped` | `Stopped` (marked `Stopped`) | calling CPU | `commit_start`, whose commit returns `StateCommit::Deferred` once the target is settled; nothing is linked and the syscall returns 0. A target marked `Stopped` is refused (`InvalidArgument`). See § Address-Space Hold. |
| `sys_aspace_release` | `Stopped` (marked `Stopped`) | `Ready` | calling CPU | `release_space`'s registry walk: under the thread's `sched_lock`, then its resident CPU's scheduler lock (`start_resident`), the `Ready` commit once `start_ready_to_link` holds, advancing `start_seq` and clearing the mark, then `enqueue_ready_thread` at that `start_seq` after the unlock, as for `sys_thread_start`. A `Pending` mark is cleared. See § Address-Space Hold. |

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
stated explicitly.

```
1. Snapshot (state, park_seq) under (*tcb).sched_lock and release it. If the
   snapshot is Blocked, cancel the park (cancel_ipc_block, as sys_thread_stop's
   cancel does, § `sys_thread_stop` Cross-CPU Stop Protocol): under the
   source's lock, reached through ipc::lock_bound_source, unlink tcb from the
   source's wait or waiter queue and retire its binding, or, for a
   BlockedOnReply / BlockedOnFault park, claim the server's reply_tcb, or, for
   a plain sleep, remove its sleep-list entry; a park a waker claimed first
   is left to that waker, whose wake aborts on Exited.
   Steps 1-7 are commit_cancelling_park(tcb, Exited, None), the commit a stop
   makes too. The object-teardown kill makes one pass of them per registry
   walk (commit_cancelling_park_once, under THREAD_REGISTRY_LOCK) and leaves a
   thread whose pass step 3 refuses to its next walk.
2. Acquire (*tcb).sched_lock (outermost), then read tcb.resident_cpu under it and acquire
   that CPU's scheduler.lock (a Created tcb has no residence and takes no CPU lock).
3. If tcb is already Exited (its own exit, a kill, or the self arm's mark),
   write nothing: that commit did steps 3-5. If park_seq differs from the
   snapshot, tcb parked again after it: release every lock, open an interrupt
   window (cap::object::interrupt_window), and go back to step 1, which
   cancels that park too. Otherwise write tcb.state = Exited and
   clear its hold mark. The Exited tcb is on no wait queue, so no waker can
   dequeue it after this write, and a park commit refuses it.
4. Read tcb.priority INSIDE the hold (serialised against
   sys_thread_set_priority's priority write by (*tcb).sched_lock, held outer
   here and the lock that writer takes, not by the CPU lock); then
   scheduler_for(resident_cpu).remove_from_queue(tcb, prio), the only queue
   that can link tcb.
5. post_stopped(tcb, Exited) to resident_cpu if its `current` is tcb, for its
   next syscall return.
6. No in-region `current` snapshot is required: the post-release gate (step 8)
   reads resident_cpu's `current` unconditionally, so reclamation does not
   depend on an in-region `running_on` reading (which names at most one CPU
   and can be stale the instant the lock drops).
7. Release resident_cpu's scheduler.lock, then (*tcb).sched_lock.
8. `current` gate (UNCONDITIONAL): read cpu = tcb.resident_cpu once under
   (*tcb).sched_lock (an Exited tcb's stays put); while
   `scheduler_for(cpu).current() == tcb`, spin, the read confirmed under that
   CPU's scheduler.lock. Proceed only when cpu's `current` is not tcb. tcb is
   `Exited` and unlinked from its run queue (steps 3-4), so no CPU can
   re-install it afterwards.
9. Spin on tcb.context_saved.load(Acquire) == 1 (UNCONDITIONAL — see invariant 5).
   Steps 8-9 run with `preempt_disable` and interrupts enabled
   (`save_and_disable_interrupts` → `enable`); the local CPU MUST be
   able to service incoming flush / TLB-shootdown IPIs during the
   spin or it deadlocks against a peer CPU sending an IPI to it
   (observed locally and on CI). Preemption is disabled so a timer
   tick mid-spin cannot reschedule the dealloc caller off this CPU.
10. Server-side reply claim, then its wake. If (*tcb).reply_tcb is non-null,
    compare_exchange(bound, null, AcqRel, Acquire) to claim the binding, then
    set (*bound).wake_in_flight = 1 (pinning the client until the wake), then
    DEPOSIT only the resume disposition (park_disposition = INTERRUPTED for a
    syscall caller, or fault_outcome = Kill plus the episode stamp for a
    fault-blocked client). The client stays BLOCKED: its state/ipc_state are
    written only by the enqueue_and_wake below, under the CLIENT's own
    sched_lock, never under the server's locks (pre-setting state = Ready
    under them was the #284 residual: a concurrent dealloc(client) marking
    the client Exited under its sched_lock raced the unsynchronised Ready
    write). The claim follows the gates (steps 8-9) because only there can no
    binding be published on tcb any more: tcb is on no receive queue (step 3)
    and runs nowhere, so neither a caller's take nor tcb's own receive (the
    endpoint_recv rebind of a queued caller) binds a caller after it. Every
    binding published before is visible: a caller's take publishes reply_tcb
    under the source's lock and before its wake, and step 1 or 2 took either
    that lock after the take or tcb's sched_lock after the wake; tcb's own
    receive publishes it before the register save step 9 Acquire-loads.
    A claimed client's blocked_on_object is then nulled under the client's
    sched_lock, the target CPU recomputed via
    select_target_cpu_excluding(bound, Some(this_cpu)) — excluding THIS
    dealloc CPU, which spins in this protocol's gates (steps 8-9 and 14), not
    in schedule(), and so cannot dispatch a client linked onto it (#351) —
    and enqueue_and_wake(bound, target) called. Computing the target here,
    after the gates, also closes the double-enqueue straddle: the placement
    reflects the client's state at link time, not two unbounded gate-spins
    earlier (#289).
11. sleep_list_remove(tcb) — tcb is Exited and off every CPU, so no add can
    follow, and a timer pop that won the race still holds the full binding
    (Sleep List Invariant 6). Then retire what is left of tcb's IPC binding:
    step 1 cancelled every park it could claim, so what can remain is the
    binding of a park a waker claimed before the Exited write and has not yet
    woken. Snapshot tcb's (ipc_state, blocked_on_object) under tcb's
    sched_lock and release it. A source
    binding is reached only through ipc::lock_bound_source: it re-takes tcb's
    sched_lock, re-reads the binding, and, while it still names the source,
    takes a ticket on the source's lock under it; a ticket not served at once
    is waited for with the sched_lock released, and the sched_lock is then
    taken under the source lock and the binding read again. A binding
    observed under the sched_lock names a source not yet freed, and the
    ticket taken in that hold keeps it allocated until the ticket is served
    (the liveness lemma of scheduling-internals.md § Lock Hierarchy, rule 7),
    even when a waker
    that claimed tcb before its Exited mark has yet to land its wake, or a
    concurrent last-cap delete is tearing the source down. Holding both
    locks, unlink_dying_waiter unlinks tcb from the source's wait or waiter
    queue (a no-op, as the waker dequeued it) and blocked_on_object is
    nulled inside the same hold. A binding that no longer matches was
    retired by its claimant, and nothing is touched. Branches:
      - BlockedOnSend / BlockedOnRecv: ep.lock; WaitQueue::remove.
      - BlockedOnNotification: sig.lock; remove tcb from the waiter queue.
      - BlockedOnEventQueue: eq.lock; remove tcb from the waiter queue.
      - BlockedOnWaitSet: ws.lock; remove tcb from the waiter queue.
      - BlockedOnReply: blocked_on_object is the *server* TCB; mirror
                        cancel_ipc_block — under tcb's own sched_lock,
                        re-read blocked_on_object == server (the #317
                        closure lemma pins the server alive), then
                        compare_exchange (*server).reply_tcb from tcb to
                        null with AcqRel / Acquire so the server's next
                        endpoint_reply finds no caller and returns None; on
                        a win clear tcb.wake_in_flight (no reply wake will
                        fire).
      - BlockedOnFault: blocked_on_object is the *handler* (server) TCB;
                        identical to BlockedOnReply — compare_exchange
                        (*handler).reply_tcb from tcb to null so a later
                        fault reply does not target this freed faulter. The
                        faulter never resumes, so no fault_outcome is recorded.
      - None: no source-side cleanup needed.
12. Clear tcb.blocked_on_object = null under tcb's sched_lock: the abort arm
    of a wake that claimed tcb before its Exited mark writes the same pair
    under that lock.
13. Release tcb's fault-handler bindings, one per fault class: for each
    class, atomically swap tcb.fault_handlers[class] to null and dec_ref the
    prior EndpointObject, if any; if its refcount reaches 0, push the orphaned
    endpoint header onto the dealloc cascade stack (`CascadeStack`, step 20's
    mechanism) rather than recursing into dealloc_object.
    Done after the step-11 unlink so the endpoint dealloc cannot observe this
    thread still on its send queue. Then take the death_observers chain and,
    for each node, return it to its queue's pool under that queue's lock and
    release the EventQueue reference it held (`release_death_observers`),
    queueing a queue whose count reaches 0 on the dealloc cascade, which holds
    any number of them. The TCB is
    read without its lock: tcb is off every CPU (steps 8-9), so its death walk
    is over or never runs, and its refcount is 0, so no binder can pin it to
    link a node.
14. Wake-in-flight gate (#160): spin, preempt-disabled with interrupts
    enabled, until tcb.wake_in_flight == 0 — a waker that claimed tcb (under a
    source lock, a call's local claim of a receiver in its CPU's slot under no
    lock, or the timer at its pop) set it before its enqueue_and_wake,
    which, on the Exited tcb, clears it after releasing tcb's sched_lock, as
    its last touch of the TCB. Then swap tcb.fault_redirect to null and release
    the endpoint it held, if any, as step 13 releases a binding's: a
    FAULT_REPLY_REDIRECT reply stores it before the wake that clears
    wake_in_flight, so only after the gate is it final. Then
    expiry_pins_wait(tcb): a timer expiry that popped one of tcb's timed
    parks keeps its pointer, pinned, until it resolves, possibly ticks later
    (Sleep List Invariant 9).
15. (x86_64 only) Release IOPB if bound.
16. Unregister tcb from the live-thread registry.
17. Poison: tcb.magic = 0; tcb.priority = 0xFF.
18. drop_in_place(tcb).
19. Close the slot's guard page and, when present, its shadow-stack page
    (`mm::stack_guard::close`): map them back into the direct map read-write
    before the slot returns to its Memory capability. On riscv64, whose harts
    may cache the not-present entry, the close flushes this hart's
    translation alone (`flush_kernel_page`), with no shootdown and nothing to
    wait for; another hart that kept the entry is covered as
    memory-internals.md § Kernel Stack Guards states. x86-64 caches no
    not-present entry and flushes only the shadow-stack page's read-only
    entry, on this CPU alone. riscv64 flushes a shadow-stack page on every
    CPU, by a shootdown the close waits for (memory-internals.md
    § Shadow-Stack Pages).
20. retype_free + ancestor dec_ref + cascade (the dealloc cascade stack,
    `CascadeStack`, that dealloc_object drains; step 13's orphaned endpoint
    and event queues, if any, are torn down from it after this arm returns).
```

### Self-teardown (the caller is the freed thread)

Steps 8-9 assume the dealloc caller is a *different* thread than `tcb`: the
`current`-anywhere scan waits for whichever CPU runs `tcb` to switch away. When
the caller **is** `tcb` — a thread that deletes the last capability to its own
`Thread` object via `SYS_CAP_REVOKE` (`SYS_CAP_DELETE` refuses a self thread-cap delete with
`InvalidState` before the dec-ref), or whose own object a syscall pin's release or a batched move
queued for deferred reclaim (`cap::object::release_ref`) — the running CPU's
`current == tcb` can never clear from within the scan (the spin holds preemption
disabled, so the thread never reschedules). Running steps 8-20 inline would wedge
that CPU (#341).

`dealloc_thread` detects this case
(`tcb == percpu::current_thread()`) and splits the protocol:

- **Inline, on the dying thread:** steps 1-4 only, via
  `commit_state(tcb, Exited)` (mark Exited + drain the run-queue link).
  The object header is then pushed onto this CPU's deferred-reclaim stack
  (`PerCpuScheduler::deferred_reclaim_head`) and `dealloc_object` returns without
  touching the UAF gate or `retype_free`.
- **Reschedule:** the syscall epilogue (`syscall::dispatch`) observes the
  `Exited` state — probed without a lock and confirmed under this CPU's
  scheduler lock, before its deferred-reclaim drain and again after it, since
  the drain's own waits can let a concurrent teardown stop the thread — and
  calls `schedule(Requeue::IfRunnable)` + `halt_loop()`, so the dead thread never returns
  to user-mode. `schedule()` refuses to re-enqueue an `Exited` thread
  (invariant 2), and the switch publishes `tcb.context_saved = 1`.
- **Off-CPU completion:** `drain_deferred_reclaim` — called from the syscall
  epilogue of the *next* live thread on this CPU, and from the idle loop — pops
  the object and re-enters `dealloc_object`. The thread is now off-CPU, so the
  self check is false and the full protocol (steps 1-20) runs: the commit of
  steps 1-7 finds `Exited` already set and writes nothing, step 8's scan finds no CPU
  running `tcb` on the first pass and step 9's `context_saved` gate is already
  satisfied. Any server-side reply-bound client (steps 10/11) is woken here.

The same stack carries `CSpace` and `AddressSpace` objects whose teardown
found the running thread itself stopped (see
[scheduling-internals.md § Thread Registry](scheduling-internals.md#thread-registry)); the drain
re-enters their arms the same way.

The stack also receives `Thread`, `CSpace`, and `AddressSpace` objects whose last reference a
syscall pin or a batched capability move dropped (`cap::object::release_ref`), pushed from a live
thread that may itself be the queued thread or bound to the queued object, and an `AddressSpace`
whose last reference an Mmio object's mapping record held, released by that object's teardown
(`MmioObject::withdraw_mappings`) from a syscall or from the idle thread's own drain. The drain runs
only from a live thread's syscall return or the idle thread, so it is never one of the
self-teardown's dead threads; a draining thread that is the queued `Thread` (or bound to a queued
object) is caught by the arm's self net, which marks it `Exited`, re-queues the object, and returns,
so the drain never re-enters the wedge it exists to avoid. A queued `Thread` left `current` on a CPU
that `fatal` halted, or a queued `CSpace` or `AddressSpace` with such a thread bound, is the
exception: its teardown never completes, so the drain spins forever on the CPU that runs it
(invariant 3 below; [scheduling-internals.md](scheduling-internals.md#thread-registry) § Thread
Registry).

**Invariants the drain protocol MUST hold:**

1. **Lock order.** The thread's `sched_lock`, then one CPU's scheduler.lock, so no peer drain can
   form an ABBA cycle; the release-build fallback `commit_all_locks` takes every CPU's lock in
   ascending order (the canonical cross-CPU scheduler-lock acquisition order,
   [scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy) rule 4).

2. **Step 3 (state = Exited) commits under the thread's `sched_lock` and its resident CPU's lock.**
   No `schedule()` on any CPU can subsequently
   observe this TCB as `Ready` or `Running` for purposes of re-enqueue — the protection in
   `schedule()` reads `state` while holding its CPU's scheduler.lock and refuses to re-enqueue if
   `state ∈ {Exited, Stopped}`. `enqueue_and_wake` performs the same check before enqueueing (see
   [scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy) rule 9).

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
   reaches `schedule()` and switches away. When the caller *is* `tcb` (self-teardown), it never
   reaches `schedule()` from within the spin, so steps 8-20 are skipped inline and deferred
   off-CPU instead — see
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

6. **Step 11's source-IPC unlink MUST acquire the source's lock for every lock-guarded variant**
   (`ep.lock`, `sig.lock`, `eq.lock`, `ws.lock`); the `BlockedOnReply` / `BlockedOnFault` arms
   instead hold the dying client's `sched_lock` across the `blocked_on_object` re-read and the
   `reply_tcb` CAS, exactly as `cancel_ipc_block` does. This is the
   symmetry rule with `cancel_ipc_block`: both clear IPC-blocking field-group writes from a
   non-owning CPU and MUST hold the matching source lock.

7. **Step 11 BlockedOnReply / BlockedOnFault.** The client's (or faulter's) `blocked_on_object` is
   the *server* / *handler* TCB pointer (the lifetime owner of `reply_tcb`). The dealloc'd thread
   must claim its own slot via `compare_exchange(self, null, AcqRel, Acquire)` before freeing —
   otherwise a later `endpoint_reply` / fault reply on the still-live server would load the freed
   pointer and UAF on the message-copy write. `BlockedOnFault` is handled identically (it reuses
   `reply_tcb`). Every claim outside `ep.lock` MUST use compare_exchange (never an unconditional
   store) so a concurrent cancel cannot lose a peer client's binding; the one exception is the
   slot-owning server's `swap(null)` claim at `SYS_IPC_RECV` entry (actor 8), per the Symmetry
   rule in
   [BlockedOnReply Edge — Symmetry Rules](#blockedonreply-edge--symmetry-rules).

8. **Step 13 fault-handler binding release.** A thread that *holds* a fault-handler binding
   (independent of whether it is itself fault-blocked) owns one `inc_ref` on the EndpointObject of
   each fault class it is bound for (`fault_handlers`). The drain swaps each class's field to null
   and dec_refs; if an endpoint's refcount reaches 0 it is pushed onto the dealloc cascade stack
   (`CascadeStack`, step 20), not freed by a nested `dealloc_object` call — the stack exists
   precisely to keep the cascade non-recursive. Ordering after step 11 ensures a queued faulter is
   off the endpoint's send queue before the endpoint can be torn down.

9. **Step 17's poison precedes step 18's drop.** `magic = 0` and `priority = 0xFF` are the
   use-after-free traps — any later code that reads these fields and dereferences will fail loudly
   via the `debug_assert!((*tcb).magic == TCB_MAGIC, ...)` checks in the scheduler. Step 18 calls
   `drop_in_place(tcb)` on the in-place body; `ThreadControlBlock` has no Drop today, so this is a
   no-op kept for future fields whose drop semantics matter.

---

## BlockedOnReply Edge — Symmetry Rules

The `BlockedOnReply` state is structurally different from the other `BlockedOn*` states: there is no
dedicated source lock. The "source" is the server TCB itself, and the slot the client is registered
into is `(*server).reply_tcb: AtomicPtr<ThreadControlBlock>`. The `BlockedOnFault` state (fault
redirection) reuses this same slot and discipline — the faulter is parked exactly as a caller and
the handler is the "server" — so every actor below applies to fault delivery as well, distinguished
only by `ipc_state` at the wake site. The following actors can mutate this slot from different lock
domains:

1. **Caller in `endpoint_call`** — sets the claimed server's `reply_tcb = caller` in
   `bind_server` by a Release `store` into an empty slot, under `ep.lock` when the call dequeued the
   server or claimed its parked-receiver slot record under that lock, and under no lock on the local
   claim of a receiver parked in the call's own CPU's slot: the claim, not a lock, makes the server
   the call's alone, and the Release publish orders the binding (actor 8 released any earlier
   binding when the server entered the receive that parked it; the store debug-asserts the slot is
   null). If the caller's park commit is refused (a concurrent stop or exit, or a coalesced wake),
   `rollback_uncommitted_call` rolls the binding back in the same bind, under `ep.lock` or no lock
   as the bind holds — `compare_exchange(caller, null)` on `reply_tcb`; on a win it stamps a stopped
   deposit (INTERRUPTED, or REDELIVER for a faulter: `stamp_stopped_deposit`) and clears
   `wake_in_flight`.
2. **Server in `endpoint_recv` or `endpoint_try_recv`** — dequeues a `BlockedOnSend` caller under
   `ep.lock` and rebinds it in `commit_reply_rebind_under_local_lock` (the caller's per-TCB
   `sched_lock`), mirroring `endpoint_call`'s `commit_blocked_under_local_lock`: inside that hold
   it publishes `reply_tcb = caller` by `swap(caller, AcqRel)` and commits the caller's
   `BlockedOnSend → BlockedOnReply` (`ipc_state` + `blocked_on_object`) transition. The swap
   returns the binding it displaced: null for `endpoint_recv`, which released any earlier binding
   at entry (actor 8); for a try-once, which releases nothing until it finds a caller, the
   unreplied caller, whose episode the swap claimed and which the receive releases as actor 8 does
   once `ep.lock` drops. If the caller died or stopped concurrently the commit refuses and
   publishes nothing: the send-queue dequeue already claimed the episode, so the receive stamps a
   stopped deposit (INTERRUPTED, or REDELIVER for a faulter: `stamp_stopped_deposit`), clears
   `wake_in_flight`, and skips to
   the next queued sender, leaving the server's binding as it was. See invariant 4 (#289).
3. **Server in `endpoint_reply`** — loads `reply_tcb` (Acquire), then claims it by
   `compare_exchange(caller, null, AcqRel, Acquire)` with no lock held; on a lost race it returns
   `None` and the winning claimant owns the wake. `deposit_reply` (called by `sys_ipc_reply` and
   `sys_ipc_reply_recv`) makes this claim before it reads the caller or validates the reply: the
   won claim keeps the caller's TCB live (its
   `wake_in_flight` pin waits for this reply's wake, and the caller's `dealloc_object(Thread)` waits
   for that pin).
4. **Client cancel via `cancel_ipc_block`** — `compare_exchange(this_client, null, AcqRel, Acquire)`
   under the client's per-TCB `sched_lock` — not a per-CPU scheduler.lock and not `ep.lock`. The
   lock is held across a re-read of the client's `blocked_on_object` and the CAS; a dying server
   nulls a claimed client's `blocked_on_object` under that same `sched_lock` before it is freed, so
   observing `blocked_on_object == server` under the lock pins the server alive for the CAS (the
   CLOSURE LEMMA of
   [scheduling-internals.md § Cross-CPU TCB Ownership](scheduling-internals.md#cross-cpu-tcb-ownership)).
   On a CAS win the cancel clears the client's `(ipc_state, blocked_on_object)` binding in the same
   `sched_lock` hold: the server's `reply_tcb` is now null, so its dealloc (actor 6) no longer
   reaches this client, and a binding left naming the server would let a second canceller, or the
   client's own `dealloc_object(Thread)`, pass the re-read after the server is freed (see
   [scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy) rule 7).
5. **Client dealloc via `dealloc_object(Thread)`** —
   `compare_exchange(this_client, null, AcqRel, Acquire)` in `cancel_ipc_block`'s BlockedOnReply
   branch, which its park-cancelling `Exited` commit runs (Drain Protocol step 1), and again in
   the BlockedOnReply branch of the source-IPC unlink walk (step 11), which finds the binding
   already retired unless a claimant won it first.
6. **Server dealloc via `dealloc_object(Thread)`** — after the `Exited` commit and the off-CPU
   gates, when no binding can be published on the server any more (Drain Protocol step 10), reads
   `(*server).reply_tcb`; if non-null, `compare_exchange(bound, null, AcqRel, Acquire)` to claim the
   binding, then prepares the bound client for wake and calls `enqueue_and_wake` for it. For a
   `BlockedOnReply` client it stamps the park episode `INTERRUPTED` (per the episode table in
   [ipc-internals.md](ipc-internals.md#park-dispositions-and-episodes)); for a `BlockedOnFault`
   client (destruction of the handler thread) it instead records
   `fault_outcome = Kill` (read on entry to the branch, before `ipc_state` is cleared) so the
   faulter runs its kill path on resume. Without this, a client blocked on a dying server/handler
   would remain blocked indefinitely with a dangling `blocked_on_object` pointer to freed memory.
7. **Server on the `SYS_IPC_REPLY` failure path** — makes no claim of its own: a payload,
   capability, or destination failure is detected after actor 3's claim, so `deposit_reply`
   deposits a synthetic `IPC_REPLY_TRANSFER_FAILED` reply under that claim
   (`reply_to_call`) and wakes the caller (`finish_reply`). With no caller bound the claim returns
   `None` and nothing is woken.
8. **Server at receive entry via `release_unreplied_caller`** — `endpoint_recv` first runs
   `swap(null, AcqRel)` with no lock held. A non-null result is a caller bound by an earlier
   receive the server never replied to; the swap is its episode claim: it stamps a cancelled
   deposit (INTERRUPTED, or KILL for a faulter), removes a timed call's sleep-list entry, and wakes
   it with `enqueue_and_wake` (`release_displaced_caller`), so the binding is never overwritten
   (the contract of [ipc-design.md](../../../docs/ipc-design.md) § The Call/Reply Model). A
   try-once receive (`endpoint_try_recv`) skips this entry swap, so one that finds no caller
   leaves the binding; its rebind (actor 2) displaces the binding instead.
10. **The sleep-list timer via `cancel_for_timeout`** — a timed call's expiry in its reply park
    takes actor 4's path: the same `blocked_on_object` re-read and `compare_exchange(this_client,
    null)` under the client's `sched_lock`, gated on the popped park's `park_seq` and no fault
    delivery; on a win it stamps `TIMED_OUT` and keeps the binding's `wake_in_flight` for the
    timer's wake (Sleep List Invariant 6).
9. **Fault-handler binder via `ipc::fault::claim_fault_park`** — for a `BlockedOnFault` client
   only: a `SYS_THREAD_SET_FAULT_HANDLER` or `SYS_THREAD_INHERIT_FAULT_HANDLER` that changes the
   binding of the class of a thread's in-flight delivery (`apply_bindings`, then
   `redeliver_in_flight`) runs `compare_exchange(this_client, null, AcqRel, Acquire)` under
   the client's per-TCB `sched_lock`, behind the same `blocked_on_object` re-read as actor 4 (the
   CLOSURE LEMMA pins the server alive for the CAS). On a win it records
   `fault_outcome = Redeliver`, clears the client's binding in the same hold, as actor 4 does, and
   wakes it with `enqueue_and_wake` through the `wake_in_flight` pin the binding set (see
   [docs/fault-handling.md](../../../docs/fault-handling.md) § Delivery, Resume, and Kill).

**Symmetry rule:** every actor that may invalidate a client's place in the reply slot MUST claim it
by an atomic read-modify-write that observes the bound client (never an unconditional store) so
concurrent actors can determine whether they got there first. Actors 3 through 6, actors 9 and 10,
and the commit-failure rollback of actor 1 use `compare_exchange(this_client, null, ...)`. Actor 8
and actor 2's rebind use `swap`: only the slot-owning server performs them, while it is in
`SYS_IPC_RECV`, and no publisher can install a different caller meanwhile (`endpoint_call` binds
only a server it claimed from a receive queue or a parked-receiver slot, and the receive runs only
on the server itself), so a non-null result is as exclusive a claim as a won CAS. The publish store
of actor 1 is a plain store, not a claim: it writes only an empty slot, because a server reaches a
receive queue or a slot only through `endpoint_recv`, whose actor 8 runs first. The single
`fault_outcome` writer is whichever actor wins this claim, so a fault's resume-vs-kill disposition
is never decided by two racing actors.

**Invariants on the BlockedOnReply protocol:**

1. The client's `blocked_on_object` is the server TCB pointer (NOT an endpoint or other source).
2. The server is the lifetime owner of the reply slot. As long as the server is alive,
   the receive's rebind publishes the slot under `ep.lock`, and `endpoint_call` under `ep.lock`
   too, save on the local claim of a receiver parked in the call's own CPU's slot, which takes no
   lock: the claim, not the lock, gives the call the server alone. `endpoint_call`'s
   commit-failure rollback is itself a `compare_exchange(caller, null)` claim, taken in the bind
   that published, under `ep.lock` or under no lock on the local claim, and a refused rebind
   publishes nothing; every other claim (`endpoint_reply`, cancel,
   the timer's expiry, dealloc, and the receive-entry `swap(null)`) is taken outside it.
   `endpoint_reply` takes no lock and claims by CAS; cancel, the timer's expiry, and dealloc paths
   claim by it because they cannot acquire `ep.lock` (they don't know which endpoint this reply is
   for; the server may have moved on to a different endpoint between the original `call` and the
   cancel).
3. **Server-death-while-client-blocked-on-reply** is handled by actor 6 above: the dying server
   walks its `reply_tcb`, claims the bound client via compare_exchange, and wakes it with
   `Interrupted` so the client's syscall returns rather than dereferencing the freed server. The
   claim and wake run after the off-CPU gates with no lock held, since `enqueue_and_wake`
   itself acquires a scheduler.lock.
4. **Client-death-during-the-`endpoint_recv`-rebind** must not leave a dangling `reply_tcb` (#289).
   Client dealloc (actor 5) finds and clears the binding using the client's
   `(ipc_state, blocked_on_object)` pair; that pair is therefore published consistently with
   `reply_tcb`. `endpoint_call` already does this under the caller's per-TCB `sched_lock`
   (`commit_blocked_under_local_lock`); the `endpoint_recv` rebind (actor 2) MUST do the same via
   `commit_reply_rebind_under_local_lock` so the publication serialises with
   `dealloc_object(Thread)`'s `Exited` mark (and `dealloc` reads `ipc_state` *after*
   that mark). Otherwise a caller dying mid-rebind lets dealloc read a stale `BlockedOnSend` state,
   take the `BlockedOnSend` unlink arm, and never clear the server's `reply_tcb` — a dangling
   binding that a later `endpoint_reply` fires against the freed-or-reused slot: use-after-free if
   freed (`core/kernel/src/syscall/ipc.rs` magic assert), double-enqueue if reused-and-queued (the
   slot is woken twice — closed structurally by the `queued_on` single-link tag at the enqueue
   chokepoint; see
   [scheduling-internals.md § ThreadState Transitions](scheduling-internals.md#threadstate-transitions)
   (Enqueue-chokepoint enforcement)), or TCB-field corruption if reused-and-running (the residual
   #284 `#GP` / corrupt `iopb`). The rebind publishes `reply_tcb` inside that commit's hold, so a
   failed commit publishes nothing, and the receive retires the dead sender's episode and skips it.

---

## Atomic Ordering for Sleep List and Lifecycle

This section lists ordering invariants specific to the sleep-list + lifecycle surface. Atomic
invariants common with the global wake protocol (`non_empty`, `context_saved`,
`BOOT_TRANSIENT_ACTIVE`) are NOT restated; see
[scheduling-internals.md § Atomic Ordering Invariants](scheduling-internals.md#atomic-ordering-invariants).

| Atomic / field | Set ordering | Read ordering | Pairing rationale |
|---|---|---|---|
| `tcb.sleep_cpu` (`AtomicU32`) | Relaxed store of the parker's CPU by the parker itself (`arm_sleep_deadline`), immediately before its store of `sleep_deadline`, at each park that arms a deadline | Relaxed loads by every operation on the entry, to pick the list to lock (`home_list`): the parker's add, a claimer's or canceller's remove, the reply rebind, the timer pop's carry; Relaxed by the owed-wake detector (diagnostic) | Program order puts the store before the deadline's, so every edge that orders a remover after the deadline store (Sleep List Invariant 8) orders it after this one, and the remover locks the list the entry is on (Sleep List Invariant 1). It changes only at the thread's next park, after its entry left its list. |
| `tcb.sleep_deadline` (`AtomicU64`) | Relaxed store of the deadline by the parker (`arm_sleep_deadline`, after its `sleep_cpu`) before `sleep_list_add` (plain sleep: before the park commit; timed IPC wait: under the source lock; a receive parked in its CPU's parked-receiver slot: under no lock, before it publishes the record, whose claim clears it; a rendezvous `SYS_IPC_CALL`: in its bind, under ep.lock or, on the local claim of a slot-parked receiver, no lock, before its Release publish of the server's `reply_tcb`, which carries it to every claimant of that binding, Sleep List Invariant 8); `swap` of 0 only under the lock of the list its `sleep_cpu` names (the timer pop's Release `swap`, `sleep_list_remove`'s Relaxed `swap`), except a parker's own rollback of a deadline it never listed | Relaxed loads under its list's lock (pop, add, remove — the load-bearing observations); Acquire loads under the source lock or the caller's `sched_lock` (`ipc::cancel_timed_entry` and the reply rebind's check, Sleep List Invariants 6 and 7), so a 0 the pop stored orders the pop's binding snapshot before the reader's writes to the binding; Relaxed loads by the softlockup watchdog (diagnostic) under a try-locked list lock (sleep-list dump) or the thread's try-locked `sched_lock` (owed-wake scan, registry dump) | The locks order every load-bearing access; the atomic type makes the prechecks, which race the pop's clear, well defined, and the pop's Release clear pairs with their Acquire. A precheck that reads a stale non-zero value calls a `sleep_list_remove` that finds nothing. |
| `tcb.park_seq` (`AtomicU32`) | Relaxed write under `(*tcb).sched_lock` by every commit that publishes a `Blocked` binding: `commit_blocked_under_local_lock` advances it to the next even value, `commit_reply_rebind_under_local_lock` sets its low bit, so the send and reply parks of one call share a `call_episode` (Sleep List Invariant 6); the IPC parks commit under their source lock too | Relaxed loads: under `(*tcb).sched_lock` (`commit_cancelling_park`'s snapshot, the commit's re-read inside its lock hold, and `cancel_ipc_block`'s source-arm claim gate in all five source arms, `ipc::lock_bound_source`, Lock Hierarchy rule 7 of scheduling-internals.md, and a fault-handler binder's snapshot and queued-arm claim gate, `ipc::fault::redeliver_in_flight`); under its list's lock (the timer pop's snapshot, while the popped park is still committed) | Each reader holds a lock that orders it against the writes it compares: `sched_lock` for the stop protocol (`commit_cancelling_park`, and `cancel_ipc_block`'s entry snapshot and its source-arm gate, which re-reads the binding under `sched_lock` before it takes its ticket on the source lock, and again under both locks when that ticket was not served at once), and for the timer's expiry, whose `cancel_for_timeout` re-reads it under `sched_lock` the same way before it compares it with the pop's snapshot (Sleep List Invariant 6). |
| `tcb.expiry_pins` (`AtomicU32`) | Relaxed `fetch_add` under its list's lock by the pop of a timed IPC park, before its Release clear of `sleep_deadline`; Release `fetch_sub` by the expiry after its last access to the TCB, in whichever tick resolves it, or by the carry that merges into a queued thread's carry word | Acquire loads by `expiry_pins_wait` (the Thread dealloc, after its entry removal) | The pop's increment precedes its Release clear of the deadline under the lock, and the dealloc's removal reads that deadline or takes that lock after the pop, so the dealloc sees every pin taken before the removal; the Release/Acquire pair orders the expiry's last access to the TCB before the free (Sleep List Invariant 9). |
| `tcb.expiry_carry.word` (`AtomicU64`) | AcqRel `compare_exchange` by a CPU's carry (`carry_expiry`: a claim of the link with the snapshot, or a merge keeping the later park); AcqRel `swap` to idle by the retry that unlinked the TCB from its queue (`retry_carried`) | Acquire load before the carry's exchange; the retry's `swap` | A claim's Acquire orders the previous queue's last write of the link (before its retry's Release swap) before this queue's writes, so one link is written by one queue at a time; a merge's Release publishes its snapshot to the retry's Acquire swap, so a merge before the swap is the park retried (Sleep List Invariant 6). |
| `tcb.expiry_carry.next` (plain field) | The timer path of the CPU whose carry claimed the word (`CarryQueue::push_back`, `pop_front`) | The same path | Only the claimer of the word writes the link, until its retry's swap releases it; that path is non-reentrant on one CPU, and a queued TCB holds an expiry pin, whose Release drop follows the path's last access, so the TCB is not freed under it (Sleep List Invariant 9). |
| `tcb.state` (enum, plain field) | non-atomic store under the TCB's own `(*tcb).sched_lock`, except `sched::enter`'s boot dispatch of init, which holds no lock (no other thread exists yet, and the idle APs reach CPU 0's scheduler only through the load balancer, which never touches init's `state`): alone in `commit_blocked_under_local_lock`, `commit_suspended_start`, `enqueue_and_wake`, `enqueue_ready_thread`, and `schedule()`'s requeue and dispatch flips; held outer of one CPU's scheduler.lock in `commit_resident` (behind `commit_state`, `commit_start`, `commit_cancelling_park`, the commit `dealloc_object(Thread)` runs, and `exit_current`), and of every CPU's in its fallback `commit_all_locks` | under `(*tcb).sched_lock` (dispatch flip, commits, wakes); `schedule()`'s dequeue skip-loop confirms `Stopped`/`Exited` under a CPU's run-queue lock, and `sys_thread_stop`'s drain spin under the target's `sched_lock`; unlocked non-atomic loads that race the stores: the lifecycle syscalls' prechecks (`sys_thread_start`, `sys_thread_stop`), each re-decided under the commit; the other unlocked reads are the exceptions [scheduling-internals.md § Cross-CPU TCB Ownership](scheduling-internals.md#cross-cpu-tcb-ownership) lists | The state field is in the Scheduling field group per [scheduling-internals.md § Cross-CPU TCB Ownership](scheduling-internals.md#cross-cpu-tcb-ownership). `(*tcb).sched_lock` serializes every store after boot. The additional hold of the resident CPU's scheduler lock on the `Stopped`/`Exited` writes of a thread a run queue may link (every one but `commit_suspended_start`'s, whose `Created` target no queue links and which takes no CPU lock) is what makes those states visible to that CPU's run-queue-locked skip check. |
| `tcb.priority` (u8, plain field) | non-atomic store by `sys_thread_set_priority` under `(*tcb).sched_lock` | non-atomic loads, each under the TCB's own `(*tcb).sched_lock`: `commit_state` (sched_lock held outer of its resident-CPU hold) and the `commit_resident` body behind it, which `commit_cancelling_park` runs for `dealloc_object(Thread)`, `migrate_ready_thread`, `enqueue_and_wake`, `enqueue_ready_thread`, `schedule()`'s requeue arm, `schedule()`'s deferred-dispatch re-link and dispatch flip (under `next.sched_lock`), its same-thread re-mark (under `current.sched_lock`), and the wake preemption's re-record of a stale level (`sched::preempt_outranked`, under the running thread's), the last three recording the running level in `PerCpuScheduler::current_level`, and `sched::wake_passing`'s reservation of a passed thread, whose read the direct switch to it records as the dispatch's first level (`PerCpuScheduler::record_direct_pass`, under the CPU's run-queue lock), which the dispatch flip replaces; `sched::enter`'s boot dispatch of init reads it holding no lock (no other thread exists yet); `select_target_cpu`'s synchronous and RT rules read it without the lock as placement hints ([scheduling-internals.md § Cross-CPU TCB Ownership](scheduling-internals.md#cross-cpu-tcb-ownership)), and so do the turn's moves (`turn::lend_turn_out`, `turn::lend_and_take_turn`, `turn::take_turn`) and the reply wake's rank test (`wake_replied`), the running thread's own level and a pinned caller's, which a level changed meanwhile only makes stale until the tick cuts the turn to it (`turn::cut_to_level`) | `(*tcb).sched_lock` is the serializer: every writer and every functional reader of this field after boot holds it, save the placement and turn hints, which `enqueue_and_wake` re-reads under it for the link; the softlockup watchdog's dump reads it under that lock too, try-locked. `timer_tick` and the wake preemption's `PerCpuScheduler::outranked` do not read it: they take the running thread's level from `PerCpuScheduler::current_level` and its `outranking` mask. A priority change of a `Running` thread marks the level its CPU recorded stale under this lock, and that CPU re-records it from this field, under this lock, at its first return to user mode with a thread queued (`sched::preempt_outranked`), or at the thread's next dispatch; its class, its rank and, from the first tick after, its slice follow that record ([scheduler.md](scheduler.md#wake-preemption) § Wake Preemption). `schedule()`'s dequeue and validation of `next`, before it takes `next.sched_lock`, deliberately does NOT read `(*next).priority` (it would race the store); it dispatches by run-queue index, which `dequeue_highest` already validated. After the store, `sys_thread_set_priority` relocates the Ready TCB's queue entry to the new priority (`relocate_ready_priority`, under the run-queue lock); the brief link-at-old / `priority`-new window inside the `sched_lock` region is benign because consumers dispatch by queue index, not by this field. |
| `tcb.reply_tcb` (`AtomicPtr<TCB>`) | Release on the `endpoint_call` publish store (`bind_server`), under ep.lock or, on the local claim of a slot-parked receiver, no lock (into an empty slot: `release_unreplied_caller` cleared it at receive entry); AcqRel on the receive's rebind `swap(caller)` under ep.lock and the caller's `sched_lock`; AcqRel on `compare_exchange` from `endpoint_call`'s commit-failure rollback (under ep.lock, or no lock on the local claim) and from `endpoint_reply`, cancel, the timer's expiry (`cancel_for_timeout`), the fault-handler binder's claim (`claim_fault_park`), client-dealloc, and server-dealloc paths (no ep.lock); AcqRel on the `swap(null)` of `release_unreplied_caller` (no lock) | Acquire on `endpoint_reply`'s pre-CAS load (no lock), which `sys_ipc_reply` runs before it reads the caller; Acquire on the server-dealloc load after its off-CPU gates, under no lock (Drain Protocol step 10); Relaxed on the softlockup watchdog's diagnostic load (`watchdog_read_blocked_on`) | Every claim is an atomic read-modify-write that observes the bound client. The `compare_exchange` clears the slot only when it still references the claimant's expected TCB, so two concurrent claimants cannot clear a third unrelated client's binding; the `swap` is safe because only the slot-owning server performs it, while no publisher can install a different caller at its `SYS_IPC_RECV` entry (per the Symmetry rule). `endpoint_call`'s publish is a plain store, not a claim, into a slot actor 8 emptied at receive entry, so it never overwrites a binding (debug-asserted); the rebind's swap claims the binding it displaces. The Release publish pairs with each claimant's Acquire. |

---

## `sys_thread_sleep` and the Plain-Sleep Path

`sys_thread_sleep` is the simplest sleeper: no IPC source, only the timer. Sequence:

```
1. If ms == 0 return Ok(0); deadline = sleep_deadline_after_ms(ms) (never 0).
2. open_park_episode(tcb); arm_sleep_deadline(tcb, deadline): sleep_cpu = this
   CPU, then sleep_deadline = deadline.
3. commit_blocked_under_local_lock(tcb, None, null): state = Blocked under
   sched_lock (a refusal rolls back the deadline and returns: RefusedWake →
   Ok(0), RefusedStop → deschedule, then Interrupted).
4. sleep_list_add(tcb), on this CPU's list: Ok, or Cancelled (a canceller already cleared the
   deadline and stamped the park; proceed to schedule).
5. schedule(Requeue::IfRunnable).
6. On resume: the syscall consumes the park disposition (Ok(0) on a timer
   wake, Interrupted on a cancel).
```

Step 6's disposition is the park episode's, per
[ipc-internals.md](ipc-internals.md#park-dispositions-and-episodes) § Park Dispositions and
Episodes.

**Invariants:**

1. `ipc_state == None` is the discriminator that selects the plain-sleep arm in
   `sleep_check_wakeups`. The plain arm claims at the pop because no IPC source is competing.
2. The plain sleep needs no source-lock arbitration. The timer and `cancel_ipc_block` arbitrate on
   the deadline under the lock of its `sleep_cpu`'s list: the pop
   clears it with the entry, and `sleep_list_remove` clears it and returns whether it was still
   non-zero, so exactly one of them takes the episode.
3. The cancel path: `sys_thread_stop` (or an object-teardown stop) on a sleeper runs
   `cancel_ipc_block`, which, while it holds the target's `sched_lock` and sees `Blocked` with
   `ipc_state == None`, calls `sleep_list_remove`. A `true` return is the episode claim: the cancel
   stamps the park `INTERRUPTED`, so the restarted sleeper returns `Interrupted` instead of
   reporting the truncated sleep as success. It covers the window between step 3 and step 4: the
   entry is not listed yet, the remove clears the deadline, and step 4's add refuses with
   `Cancelled`, so no entry is left behind for a thread the stop has cancelled. Holding
   `sched_lock` keeps the park from
   changing under the remove, so a cancel never claims a later park. A `false` return means another
   claimant took the episode first, and the restarted sleeper returns what that claimant deposited:
   the timer's pop (its wake aborted by `enqueue_and_wake` if the stop commits first) deposits
   nothing, so the sleeper returns `Ok`, honest for a deadline that elapsed; a concurrent canceller
   stamped `INTERRUPTED`. A stop that wins against the park commit (`ParkCommit::RefusedStop`) makes
   `sys_thread_sleep` deschedule in place and return `Interrupted` directly.

---

## `sys_thread_stop` Cross-CPU Stop Protocol

`sys_thread_stop` MUST commit the target's `Stopped` state under the target's `sched_lock` and its
resident CPU's scheduler.lock so a concurrent `schedule()` on the remote CPU cannot read
`state != Stopped` and re-enqueue the target: no other CPU's queue can link it ("Residence" in
[scheduling-internals.md § ThreadState Transitions](scheduling-internals.md#threadstate-transitions)).
The handler then drains the target.

**Protocol (`core/kernel/src/syscall/thread.rs::sys_thread_stop`):**

1. Resolve the target Thread cap; reject `Created`, `Exited`, `Stopped` (an unlocked read) with
   `InvalidState`.
2. `commit_cancelling_park(target, Stopped, None)` makes passes of the sub-steps below, with an
   interrupt window between two passes:
   1. Snapshot `(state, park_seq)` under the target's `sched_lock`.
   2. If the snapshot is `Blocked`, call `cancel_ipc_block(target)` — reaches the source matching
      `tcb.ipc_state` through `ipc::lock_bound_source` (a ticket on the source lock taken under the
      target's `sched_lock` and waited for with that lock released,
      [scheduling-internals.md](scheduling-internals.md#lock-hierarchy) rule 7), unlinks a source
      waiter only while its binding and `park_seq` still equal the values `cancel_ipc_block`
      snapshotted under `sched_lock` on entry (a park entered after that snapshot is left for the
      next pass; one entered between sub-step 1 and it is cancelled in this pass, and the commit's
      `park_seq` mismatch refuses the commit; the reply and fault arms gate on a `blocked_on_object`
      re-read under `sched_lock` instead, so they may cancel a later park on the same server in this
      pass, which the mismatch then leaves to the next pass), and on the claim win stamps the park
      episode `INTERRUPTED` (fault and upcall deliveries: `fault_outcome = Redeliver`; see
      [ipc-internals.md](ipc-internals.md#park-dispositions-and-episodes) § Park Dispositions and
      Episodes) so the restarted thread's resume reports the cancellation, or makes the delivery
      again.
   3. The commit (`commit_resident`): acquire the target's `sched_lock`, then the scheduler.lock of
      its `resident_cpu` read under it; if `park_seq` still equals the snapshot, write `state =
      Stopped`, remove the run-queue link from that CPU's queue, and snapshot `running_on`
      (`resident_cpu`, if its `sched.current == target_tcb`); release both locks. A link found off
      `resident_cpu`'s queue breaks the residence invariant: debug builds panic and release builds
      redo the commit under every CPU's lock in ascending order (`commit_all_locks`). A changed
      `park_seq` means the target parked, or was rebound, after the snapshot (a park this pass's
      cancel may or may not have claimed), so nothing is written and the pass is refused. The next
      pass follows an interrupt window (`cap::object::interrupt_window`, preemption disabled), since
      the target can be woken, run and park again inside every pass for as long as userspace
      arranges it; in the window this CPU takes its interrupts and the target may run, park, exit or
      be stopped by another CPU, so the next pass reads it again under its `sched_lock` and the
      commit's locks, and the stopper's pin on the target (the `PinnedCap` its capability lookup
      holds) keeps the TCB allocated. The next pass cancels that park, finds it already cancelled,
      or finds a waker's claim and commits over it (see below). The commit returns `StateCommit`:
      `Committed(running_on)` on a write, or `RefusedExited` when the target exited after step 1's
      unlocked check (refused under the `sched_lock`, before any CPU lock is taken);
      `commit_stopped` surfaces the refusal as `InvalidState` (table row `sys_thread_stop (Created
      or Exited or Stopped)`).

   So `Stopped` is never written over a live park: every park the commit lands on was cancelled by
   this stop or a concurrent one, or already claimed by a waker, so a stop never leaves a `Stopped`
   thread registered as a source's waiter or on the sleep list. The object-teardown stop
   (`stop_threads_bound_to`) commits `Exited` through the same passes, made one per thread per
   registry walk, since no window opens under `THREAD_REGISTRY_LOCK`: a thread whose pass was
   refused is passed again by a new walk after the lock's release and a window. A park that a waker
   claimed first (removed from the queue, `wake_in_flight = 1`) is not cancelled; the stop commits
   over it and the waker's later `enqueue_and_wake` aborts on `Stopped`, clearing the park binding
   it owns and leaving the deposit for the resume (invariant 4). Until that wake lands the `Stopped`
   thread still carries the binding; `dealloc_object(Thread)` waits out the pin before it frees the
   thread, and its drain step 11, which may read the binding first, reaches the source only through
   `ipc::lock_bound_source`, under which a binding still observed proves the source not yet freed
   (the waker's own guarantee keeps the source live until its wake clears the binding).
3. **Self-stop fast path.** If the target is the calling thread, call
   `schedule(Requeue::IfRunnable)` immediately. `schedule()`'s requeue arm never re-enqueues a
   `Stopped` current thread.
4. **Cross-CPU drain.** If `running_on = Some(run_cpu)` and `run_cpu != current_cpu`:
   - `prod_remote_cpu(run_cpu)` — sends a wakeup IPI. Its handler posts the CPU's `PREEMPT`
     return-work bit and deschedules nothing
     ([scheduling-internals.md § IPI Taxonomy](scheduling-internals.md#ipi-taxonomy)): the trap it
     forces snapshots the target's user registers into its `TrapFrame` and returns to user mode, and
     the remote CPU drops the `Stopped` target at its next `schedule()`: the
     `schedule(Requeue::Preempted)` its next `timer_tick` with preemption enabled performs on a
     marked thread whatever its slice or turn, or the `schedule(Requeue::Always)` of a slice expiry
     (a window that disables preemption leaves both to the first later tick), the
     `schedule(Requeue::Preempted)` of a return to user mode at which a thread queued on that CPU
     outranks the target
     ([scheduler.md § Wake Preemption](scheduler.md#wake-preemption)), or the target's own park or
     yield, whose trap leaves the snapshot `sys_thread_read_regs` reads once the drain below
     completes.
   - Bounded spin until `sched_remote.current != target_tcb` and the target's `context_saved` is
     set, **or** the target is no longer `Stopped`. The remote CPU's `schedule()` declines to
     requeue the `Stopped` target (requeue denylist) and switches to either the next ready thread or
     its idle TCB; `current` moves off the target before `switch()` publishes its save, so the spin
     waits for both and exits once that switch completes. The state re-check (read under the
     target's `sched_lock`, with `sched_remote.lock` taken inside it for `current`) covers the other
     exits: the target's own exit (`exit_current`), or an object teardown (`stop_threads_bound_to`,
     `dealloc_object`), can commit `Exited` over the target while it is still `current` there, and
     the drain bails so it does not wait on a thread that never runs again. A start cannot move the
     target off `Stopped` meanwhile: its commit requires the target to be `current` on no CPU.
   - Each pass that must wait also reads the stopper's own `state` under its `sched_lock`, which
     every `Stopped`/`Exited` commit holds. A stopper that has itself been stopped (a peer holding
     its Control cap stopping it back, or an object teardown) leaves the spin envelope and calls
     `schedule(Requeue::IfRunnable)`: this preempt-disabled window suppresses the timer's
     reschedule that would otherwise deschedule it, and the syscall epilogue reschedules only an
     `Exited` thread. When it is restarted it re-resolves its target through its own capability slot
     (nothing pins the slot across the park) and re-enters the drain only if the slot still names
     the target with Control rights, returning once the target has left its CPU; otherwise the
     caller no longer holds that capability in the slot (deleted, moved, or revoked) and the call
     returns at once, whether or not a target still reachable through another capability has left
     its CPU. Two threads stopping each other concurrently therefore both end `Stopped`, restartable
     by a third, instead of both spinning forever.
5. **Save wait.** Otherwise, if `running_on` is `None` and the target is not the caller, wait
   with interrupts enabled and preemption disabled until the target's `context_saved` is set
   or it is no longer `Stopped` (`await_stopped_save`; spin site `stop:save`): a target that left
   its CPU just before the commit may still be finishing its switch out there.

**Invariants:**

1. The drain spin in step 4 is the correctness requirement: it returns only once the remote CPU has
   descheduled the target through a trap, which is what gives `sys_thread_read_regs` a fresh
   `trap_frame`. The wakeup IPI contributes no descheduling (its handler only posts `PREEMPT`); it
   exits the `hlt` or monitored wait of an idle CPU and forces one register snapshot. A stopper
   restarted after its in-place park upholds this only through the slot it re-resolves: when that
   slot no longer names the target, the call returns without the drain. `sys_thread_read_regs` and
   `sys_thread_write_regs` do not rely on the drain: they act only on a thread that is `current` on
   no CPU with its save published and is `Stopped` (not by an address-space hold, for the write) or
   `Blocked` (fault-blocked only, for the write), under its `sched_lock` (`sched::with_held_frame`);
   a `Stopped` thread still on a CPU is refused with `InvalidState`, and a `Blocked` one still
   switching out is waited for.
2. For Ready targets on a remote run queue, no IPI and no drain are needed; the commit
   unlinks the TCB from its resident CPU's run queue, and the `schedule()` skip-loop is only
   defence-in-depth. Any target `current` on no CPU at the commit, `Ready` or `Blocked`, may
   still be finishing its switch out on the CPU it just left; step 5 waits for its save, so the
   call never returns with the save unpublished.
3. The bounded spin in step 4 holds NO lock across iterations; each iteration takes the target's
   `sched_lock` and, inside it, `sched_remote.lock` to read `current`, and reads the target's
   `state` under the `sched_lock` (coherent because every `state` write holds it), then releases
   both, and reads the target's `context_saved` with
   Acquire, lock-free. The syscall enters with interrupts disabled, so the spin
   runs under `preempt_disable` with interrupts re-enabled (`save_and_disable_interrupts` →
   `enable`, restored afterwards) — the discipline of drain-protocol steps 8-9: spinning with
   interrupts disabled would block an inbound TLB-shootdown IPI targeted at this CPU and deadlock
   it. The spin terminates as soon as the remote deschedules the target and publishes its save, or
   an object teardown commits `Exited` over it (a start cannot commit while the target is `current`
   anywhere). A target left `current` on a CPU that `fatal` halted is never descheduled, so the
   drain ends only once a teardown commits `Exited` over it (a restarted stopper whose slot no
   longer names the target returns without re-entering the drain, per invariant 1), and that
   teardown's drain scan never ends ([invariant 3](#dealloc_objectthread-drain-protocol)).
4. **A restart waits out an owed wake.** A waker that claimed the stopped park may still be between
   its claim and its `enqueue_and_wake`. Each pass of `sys_thread_start`'s settle loop
   (`commit_start`) reads `wake_in_flight` under the target's `sched_lock` (ordered after
   the claim, whose source lock the stop's cancel or the thread's own park rollback took before
   committing or descheduling) and, while it is set, waits rather than commits (preemption
   disabled, interrupts enabled; spin site `start:settle`). The pin a reply
   binding sets at bind counts the same way: whichever actor wins the binding's claim either wakes
   the thread or, tearing the binding down, clears the pin (the reply-slot actors above; a binding
   is never overwritten, so one always wins). A `Stopped` thread that is off every CPU and on no
   queue cannot be claimed again, so the late wake always lands on `Stopped` and aborts — unless a
   concurrent start restarts it first, lets it park and be claimed, and a stop commits `Stopped`
   over that claim before this start commits (or stops it while it still runs). The commit
   therefore re-reads the pin, and that the thread is `current` nowhere with its save published,
   under its locks and, if either fails, refuses and takes another pass; a pass that finds the
   thread no longer `Stopped` ends the start, so the loop never waits on a pin a running thread's
   new park holds (a reply binding, say). Without the gate the
   restarted thread could run, park again, and be linked `Ready` by that wake while still queued on
   its new source.

---

## Upcall Cancel-and-Wake Protocol

A post (`SYS_THREAD_POST_UPCALL`, `ipc::upcall::post`) cancels the block of a thread blocked in an
interruptible syscall and wakes it, so its syscall returns `Interrupted` and the upcall is delivered
at that return
([fault-handling.md § Asynchronous Upcalls](../../../docs/fault-handling.md#asynchronous-upcalls)).
A call (`SYS_IPC_CALL`) is atomic with respect to upcalls: in either of its parks, queued on the
endpoint or awaiting its reply, the upcall stays pending and is delivered at the call's own return.
The cancel reuses the stop's (`cancel_ipc_block`, § `sys_thread_stop` Cross-CPU Stop Protocol
sub-step 2.2). A stop's cancel leaves the claimed park to the `Stopped` commit and the later start.
An upcall's cancel instead makes the wake the claim owes, and leaves the thread runnable.

**Which parks an upcall ends.** One predicate, `syscall::thread::upcall_may_cancel(tcb, ipc)`,
read under the thread's `sched_lock`, decides both an upcall's cancel of a committed park and the
refusal of a park being committed (Park side below). It admits the park `ipc` only when every row
holds:

| Condition | Read | Otherwise the upcall stays pending until |
|---|---|---|
| An upcall is pending | `upcall_pending` | (nothing to deliver) |
| The thread does not mask upcalls | `upcall_masked` | the thread unmasks (`SYS_THREAD_SET_UPCALL_MASK`) |
| The thread is in no fault or upcall delivery | `in_fault_delivery` | the delivery resolves |
| The park is not a call's: neither `BlockedOnSend` nor `BlockedOnReply` | the park's `IpcThreadState` | the call returns |

A fault sender parks `BlockedOnSend` too, inside a delivery, which the third row already refuses.
Every other park (`SYS_IPC_RECV`, a notification or wait-set wait, a sleep) is ended by an
upcall that the first three rows admit.

**Protocol (`ipc::upcall::post`, `syscall::thread::cancel_for_upcall`):**

1. **Post.** Under the target's `sched_lock`:
   - refuse a `Created` or `Exited` target, or one with no `FAULT_CLASS_UPCALL` binding
     (`InvalidState`), and one with an upcall pending (`QueueFull`);
   - otherwise write `upcall_cookie` and `upcall_any_instruction`, then set `upcall_pending`;
   - read `upcall_masked`, and read `state` and `resident_cpu`;
   - for a `Running`, unmasked target, post `UPCALL_ANY` (with `UPCALL_ANY_INSTRUCTION`) or
     `UPCALL_SYSCALL` to `resident_cpu`'s return-work word (`percpu::post_return_work_to`). A
     target not `Running` gets the bit from its dispatch (`sched::mark_dispatched`).

   A masked target ends the post here.
2. **Cancel.** `cancel_for_upcall(target)` runs `cancel_ipc_block`'s cancel once, with two
   differences.
   - Its snapshot hold refuses the cancel unless the target is `Blocked` and `upcall_may_cancel`
     admits the snapshotted park. A plain sleeper's claim, the `sleep_list_remove` in that hold, is
     made only when neither refuses.
   - Every arm whose claim it wins stamps the episode `INTERRUPTED` and clears the park binding, as
     for a stop, and also sets `wake_in_flight = 1` inside the claim's `sched_lock` hold. The call
     arms, the `BlockedOnFault` arm and a fault sender's `BlockedOnSend` arm are never reached,
     since the snapshot refuses their parks; the `BlockedOnReply` arm also refuses an upcall's
     claim in its own hold.

   It returns whether it won a claim. One pass is the whole cancel: a thread stays `Blocked`
   under a new `park_seq` only through a call's send-to-reply rebind
   (`commit_reply_rebind_under_local_lock`), whose parks the upcall leaves in both states, and
   every other park the thread commits with the upcall pending is refused (Park side). A pass that
   loses its claim lost it to a waker or a concurrent cancel, which owns the wake.
3. **Wake.** On a won claim, `enqueue_and_wake(target, select_target_cpu(target))`
   makes the thread `Ready` and clears `wake_in_flight`. The resumed syscall consumes the
   `INTERRUPTED` stamp and returns `Interrupted`, and `finish_syscall` delivers the upcall
   (`ipc::upcall::deliver_at_syscall`).
4. **Prod.** With no claim won and `UPCALL_ANY_INSTRUCTION` set, the post prods the
   `resident_cpu` it read under the target's `sched_lock` in step 1, if the target was `Running`
   there and that is not this CPU (`prod_remote_cpu`); no CPU is scanned. The forced interrupt's
   return to user mode delivers the upcall (`ipc::upcall::deliver_at_interrupt`) because the
   `UPCALL_ANY` bit is set ([scheduling-internals.md](scheduling-internals.md#return-work)
   § Return Work, rule 5). A thread blocked in a call is current on no CPU, and is
   not prodded.

**Call side.** A call's send park and reply park both commit with an upcall pending (Park side),
and neither the post's cancel nor the rebind between them ends either for it. The call ends as any
call does: the server's reply, a failure the kernel returns, the call's timeout (`WouldBlock`), or
a stop's cancel (`Interrupted`; `SYS_THREAD_STOP` cancels a call in either park, as
§ `sys_thread_stop` Cross-CPU Stop Protocol says). `finish_syscall` then delivers the upcall at
the call's return, its frame holding the call's result, so the thread resumes from its handler
after the call with the result intact. A server that received the request therefore always finds
its caller awaiting the reply, unless a stop, an exit or the timeout ended the call.

**Delivery side.** The take at a delivery point (`ipc::upcall::take`) requires the thread
`Running`, read with `upcall_pending` under its `sched_lock`. A thread whose stop has committed but
which has not yet left its CPU passes delivery points (a syscall return, the stop's own prod) that
must not take the upcall: a delivery there would park only for the stop to cancel it and the start
to make it again. So the upcall stays pending until the thread is started.

**Park side.** `commit_blocked_under_local_lock` refuses a park with `ParkCommit::RefusedStop` when
`upcall_may_cancel` admits the park it commits: an upcall pending, no mask set, no fault or upcall
delivery in progress, and a park that is not a call's. The thread stays `Running`. Every caller's
rollback treats the refusal as a stop's: it unregisters the waiter and stamps the episode
`INTERRUPTED`, and the thread's `schedule()` is a requeue. The syscall then returns `Interrupted`. A
call's park commits, and the upcall waits for the call's return. So does a receive's park whose slot
record a claimant won before the refusal (core/kernel/docs/ipc-internals.md § Wait Queues, Commit
after publish): the claimant may not have deposited yet, so the receiver commits again with
`commit_blocked_claimed`, which skips the upcall test, the claimant's wake ends the park, and the
upcall waits for the receive's return.

**Observation.** `SYS_CAP_INFO`'s `CAP_INFO_THREAD_UPCALL` reads `upcall_pending`,
`upcall_masked`, and whether the thread is `Blocked` in a call's park, in one hold of its
`sched_lock` ([syscalls.md](syscalls.md) § `SYS_CAP_INFO`). A thread read in a call with an
upcall pending and not masked runs no user instruction before the upcall is delivered, so an
all-stop that counts it stopped at once is sound.

**Invariants:**

1. **No missed block.** The post's write of `upcall_pending` and the park commit both run under the
   target's `sched_lock`, so they are ordered one way or the other.
   - The commit first: the cancel's later snapshot finds the target `Blocked`, unless a waker moved
     it first, in which case it returns from its syscall and takes the upcall there.
   - The write first: the commit sees the pending upcall and refuses the park, unless a claimant
     already owns a receive's park, whose wake then ends it.

   Either way a park the predicate admits ends with an `Interrupted` return or a genuine wake, and
   the thread reaches its syscall delivery point. A park the predicate refuses ends at its own
   return, the call's or the delivery's, which is a delivery point too.
2. **One predicate.** The cancel's snapshot and the park commit decide by `upcall_may_cancel` on the
   park's state under the same lock, so a park the commit lets through with an upcall pending is one
   the cancel leaves as well, and one cancel pass is the whole post (step 2). The one park committed
   past the predicate, a receive's that a claimant won first, already has its wake owed: a cancel
   that reaches it loses the episode to that claimant.
3. **A call is atomic with respect to upcalls.** Neither of a call's parks is refused or cancelled
   for an upcall, so an upcall never separates a call from its reply: the reply reaches the caller,
   and the upcall is delivered after it. The thread runs no user instruction between the post and
   the call's return.
4. **Fault parks are never cancelled.** A fault or upcall delivery sets `in_fault_delivery` under
   the thread's `sched_lock` before its park commits. The cancel's snapshot and the park commit both
   read it in that lock's hold. The upcall stays pending until the delivery resolves, and the first
   delivery point after it takes the upcall.
5. **A mask keeps its blocks.** The thread writes `upcall_masked` only for itself, under its
   `sched_lock` (`SYS_THREAD_SET_UPCALL_MASK`), and never while it is blocked. The cancel's snapshot
   and the park commit read it under that lock. An arm that claims after the snapshot claims only
   the snapshotted park: the source arms gate on `park_seq`, and the `BlockedOnReply` arm refuses an
   upcall's claim. So a block entered masked is never cancelled for an upcall.
6. **One wake per won claim.** A claim is exclusive (each arm's claim is the one a stop's cancel
   takes), and the poster that won it makes the wake. `wake_in_flight`, set inside the claim's hold,
   keeps `dealloc_object(Thread)` from freeing the thread before the wake. It also makes a restart
   wait for the wake (§ `sys_thread_stop` invariant 4). A stop that commits `Stopped` over the
   claimed park before the wake lands makes the wake abort on `Stopped`, leaving the `INTERRUPTED`
   stamp for the restart, as for any waker.

---

## Address-Space Hold

`SYS_ASPACE_HOLD` and `SYS_ASPACE_RELEASE` ([syscalls.md](syscalls.md) § `SYS_ASPACE_HOLD` (71)
and § `SYS_ASPACE_RELEASE` (72)) stop and restart every thread of an address space without
cancelling any park. `core/kernel/src/sched/hold.rs` holds the states and the decisions as pure
functions; this section states the protocol that applies them and its invariants. A host test drives
a model of the decisions through every interleaving of hold, release, wake, requeue, start, stop and
exit events up to a bound and checks the invariants below (`sched::hold`'s tests); ktest checks
them on the kernel (`integration::aspace_hold`).

**State.** Each address space carries `AddressSpace::hold`, an atomic byte:
`Free → Holding → Held → Releasing → Free`. The moves `Free → Holding` and `Held → Releasing` are
compare-and-swaps, and the hold or release that made one stores the next state, so one call owns
the space's hold state at a time. Each thread carries a `HoldMark` in the Scheduling field group,
written under its `sched_lock`: `None`; `Pending`, the hold found it `Running` or `Blocked`;
`Stopped`, the hold stopped it and the release starts it.

**Hold** (`hold_space`):

1. Compare-and-swap the space `Free → Holding`; on failure return `InvalidState`.
2. Walk the thread registry (`thread_registry::for_each`: its lock held, interrupts disabled on
   this CPU, one batch at a time, with an interrupt window between batches). For each thread whose
   `address_space` is the space, under its `sched_lock`: a `Ready` thread is committed `Stopped` and
   marked `Stopped` under the scheduler lock of the CPU it resides on, its run-queue link removed
   from that CPU's queue, as a
   `sys_thread_stop` commit drains it (a CPU whose dispatch already dequeued it finds it `Stopped`
   at the dispatch flip and does not run it); a `Running` or `Blocked` thread is marked `Pending`; a
   `Created`, `Stopped` or `Exited` one is left alone.
3. Wait, preemption disabled and interrupts enabled (spin site `hold:settle`), until a registry walk
   finds every thread of the space off every CPU with its save published: under the thread's
   `sched_lock`, the CPU it resides on does not name it `current`, read under that CPU's scheduler
   lock, and its `context_saved` is set ([scheduling-internals.md](scheduling-internals.md)
   § `ThreadState` Transitions, "Residence", R3). A pass that finds a thread unsettled
   first reads the caller under its `sched_lock`: a caller `Stopped`, `Exited` or marked
   `Pending` abandons the hold.
4. Store `Held` and return 0. An abandoned hold stores `Releasing`, runs the release walk below,
   stores `Free`, and the caller leaves its CPU and returns `Interrupted`.

**Diverts.** A `Pending` thread's next passage toward `Ready` commits `Stopped` instead and moves
its mark to `Stopped`, linking it on no run queue:

- the `Blocked` arm of `enqueue_and_wake`, through which every `Blocked → Ready` wake passes
  ([scheduling-internals.md](scheduling-internals.md) § ThreadState Transitions). The waker has
  deposited the outcome in the TCB before the call, as every waker does
  ([sched-ipc-redesign.md](sched-ipc-redesign.md) § 2.1), and the syscall reads it when the
  thread next runs, so nothing depends on the park's kind. The arm clears the park's binding and
  releases the `wake_in_flight` pin, as the link arm does. A thread woken while still `current` in
  its voluntary-block window leaves its CPU through the `schedule()` its park ends in, whose
  requeue skips a `Stopped` thread;
- `schedule()`'s requeue of a runnable outgoing `current` (a tick's deschedule, a slice expiry, a
  preemption, a yield, a refused park), decided before the cross-CPU affinity branch, so it links
  the thread nowhere.

A `Pending` thread that parks keeps its mark: a park is no passage toward `Ready`.

**Starts.** The start commit (`commit_resident` with `start`) decides by
`hold::start_decision`: a thread marked `Stopped` is refused (`InvalidArgument`), since to its
starter it is running; a `Created` or `Stopped` thread of a `Holding` or `Held` space is committed
`Stopped` and marked `Stopped` (`StateCommit::Deferred`), once it is settled as for any start, and
the syscall returns 0 without linking it; otherwise the commit is the usual one. A start during
`Releasing` is not deferred, since the release walk may already have passed the thread. A suspended
start commits `Stopped` with no mark. Every `Stopped` or `Exited` commit of the `commit_resident`
path (`sys_thread_stop`, an exit, a teardown) clears the mark, so a stop during the hold leaves the
thread stopped after the release, and an end is final.

**Release** (`release_space`):

1. Compare-and-swap the space `Held → Releasing`; on failure return `InvalidState`.
2. Walk the thread registry. For each thread of the space, under its `sched_lock`: one marked
   `Stopped` is, when settled (`start_ready_to_link`: `current` on no CPU, its save published, no
   wake owed), committed `Ready` under its resident CPU's scheduler lock with its `start_seq`
   advanced and its mark cleared, then linked after the unlock by `enqueue_ready_thread` at that
   `start_seq`, as `sys_thread_start` links a thread; one not yet settled is left for another pass.
   A `Pending` mark is cleared, so the wake that ends the park links the thread as usual.
3. While a pass left a thread unsettled, wait with interrupts enabled (spin site
   `release:settle`) and walk again. Then store `Free` and return 0.

**Invariants.**

1. **Containment.** While the space is `Holding` or `Held`, no thread of it becomes `Ready` or
   `current`, except that a thread `Running` when the walk visits it runs until it next leaves its
   CPU. Once the hold returns, no thread of the space is `current`, and none becomes so before
   the release: the walk stopped every `Ready` thread and marked every `Running` or `Blocked` one
   under its `sched_lock`, the diverts link no marked thread, and every start is deferred.
2. **No park cancelled.** The hold writes no park disposition and unlinks no waiter. The outcome
   a wake deposits during the hold is the one the thread's syscall returns after the release.
3. **Exact release.** The release starts exactly the threads marked `Stopped`. A thread a
   `sys_thread_stop` stopped, before the hold or during it, stays `Stopped`; a `Pending` thread
   whose wake has not come stays parked, unmarked.
4. **Single owner.** A hold of a space not `Free` and a release of a space not `Held` are
   refused, and only the call that moved the hold state stores the next one.
5. **Terminal.** An `Exited` commit wins over every mark, and the release starts no `Exited`
   thread.
6. **Deferred starts.** A thread started during the hold runs only after the release.
7. **Deadlines.** A timed park whose deadline passes during the hold is woken by the timer and
   diverted; its syscall returns its expiry result (`WouldBlock` for a timed call) after the
   release.

**Progress.** The hold's wait needs each marked running thread to reach its next reschedule,
which its CPU's next tick brings within the latency [syscalls.md](syscalls.md) § `SYS_THREAD_STOP`
(20) states, and each thread switching out to publish its save. A holder that is stopped, killed or
marked would be waited for by its own stopper or holder, so it abandons: two threads holding each
other's spaces mark each other `Pending`, and at least one of them abandons. The release's wait is
the tail of a switch out (`context_saved`) or of a wake already claimed (`wake_in_flight`), which
no other thread's progress gates.

**Lock order.** The registry lock, then a thread's `sched_lock`, then the scheduler lock of the CPU
it resides on, as the teardown walk takes them, in the walks and in the hold's wait alike
([scheduling-internals.md](scheduling-internals.md) § Lock Hierarchy, rules 3 and 4). A stop that
finds the thread linked off that CPU, a broken residence invariant that debug builds panic on,
takes every CPU's scheduler lock in ascending order instead (`stop_ready_all_locks`). No step of
the hold or the release holds two CPU locks otherwise, and none scans the CPUs.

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


