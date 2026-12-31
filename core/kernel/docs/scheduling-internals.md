# SMP Scheduling and Locking Invariants

This document specifies the cross-cutting SMP invariants the kernel's scheduler and IPC subsystems
MUST hold: lock hierarchy, cross-CPU TCB ownership, wake protocol, atomic ordering, BSP boot
transient, and IPI taxonomy. It is the authoritative reference consulted before any change that
touches concurrency in `core/kernel/src/sched/`, `core/kernel/src/ipc/`,
`core/kernel/src/percpu.rs`, or the syscall paths that block or wake threads.

---

## Document Boundary

This document is sibling to four kernel-internal docs and supersedes the cross-cutting
concurrency claims any of them makes:

| Doc | Owns |
|---|---|
| [scheduler.md](scheduler.md) | Scheduling algorithm: priority levels, the strict-priority (RT) and fair classes, FIFO-within-run-queue, time-slice policy, SMT topology preference, hard/soft affinity, idle-thread role, preemption decisions. |
| [ipc-internals.md](ipc-internals.md) | IPC primitive object layouts, syscall paths (call/reply/recv/send/wait/post), message copy mechanism, recipient wake via `enqueue_and_wake` and the direct switch to a passed thread. |
| [thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) | Per-CPU sleep-list storage and servicing model, the bounded expiry of a timed park and its TCB pin, lifecycle-syscall state-machine table, `dealloc_object(Thread)` cross-CPU drain protocol, the `BlockedOnReply` reply-slot claim protocol (every publisher and claimant of `reply_tcb`). |
| [wait-protocol.md](wait-protocol.md) | The states of a waiting thread, the events that end a wait, the guarantees of both, and the model the wait code is held to. |
| **This document** | Lock hierarchy, cross-CPU TCB ownership, wake protocol invariants, BSP boot transient, IPI taxonomy, atomic ordering invariants, ThreadState transition table, process-death and parked-thread protocol. |

Where a sibling doc currently states a cross-cutting concurrency rule, this document is
authoritative; the sibling MUST be updated to summarize and link here rather than restate.

---

## Subsystem Surface

In scope:

- `core/kernel/src/sched/{mod,run_queue,thread,thread_registry}.rs`
- `core/kernel/src/percpu.rs`
- `core/kernel/src/ipc/{mod,endpoint,notification,event_queue,wait_set}.rs`
- `core/kernel/src/syscall/{thread,ipc}.rs`
- `core/kernel/src/syscall/mod.rs` (`sys_thread_sleep`)
- `core/kernel/src/cap/object/mod.rs` (the teardown of the IPC objects, and `stop_thread` and
  `free_thread` for a Thread)
- `core/kernel/src/arch/{x86_64,riscv64}/{interrupts,timer,context,cpu}.rs`
- `core/kernel/src/arch/x86_64/{gdt,ap_trampoline}.rs` (per-CPU storage and AP start; riscv64 uses
  `tp` and SBI HSM in `core/kernel/src/arch/riscv64/ap_trampoline.rs`)

---

## Lock Hierarchy

The following ordering MUST be observed everywhere in the kernel. Acquiring locks in reverse, or
skipping levels, risks deadlock.

```
   a CPU's thread-registry list lock         (outermost; at most one held; live-thread
        │                                    list — the object-teardown walk takes
        │                                    source, sleep-list, sched, and run-queue
        │                                    locks under it, never the derivation
        │                                    lock; see § Thread Registry)
        ▼
       source IPC lock                derivation tree lock
   (sig.lock | ep.lock |    (outer)   (cap revocation;
    eq.lock | ws.lock)                 see capability-internals.md)
        │         │
        │         └─────► a CPU's sleep-list lock (leaf; at most one held: alone,
        │                                    under a source lock, under one
        │                                    TCB's sched_lock
        │                                    (cancel_ipc_block's plain-sleep
        │                                    cancel); either
        │                                    nesting may itself sit under
        │                                    a registry list lock in
        │                                    the object-teardown walk — never
        │                                    over any other lock)
        ▼
   (*tcb).sched_lock                         (per-TCB Scheduling-group serializer)
        │
        ▼
   per-CPU scheduler.lock                    (inner; run-queue list structure only)
```

**Acquisition rules (MUST):**

1. **The source IPC lock is outermost on the IPC-blocking path; `(*tcb).sched_lock` sits beneath it
   and above the per-CPU scheduler.lock.** Every IPC syscall handler (`sys_ipc_call`,
   `sys_notification_wait`, `sys_event_recv`, `sys_wait_set_wait`, etc.) acquires the relevant
   source lock (`sig.lock` | `ep.lock` | `eq.lock` | `ws.lock`) first; the park-commit then acquires
   the parking thread's `(*tcb).sched_lock` (via `commit_blocked_under_local_lock`), and the
   run-queue link acquires the per-CPU scheduler.lock under that. `(*tcb).sched_lock` is the single
   authoritative serializer of the TCB's Scheduling field group (`{state, ipc_state,
   resident_cpu, blocked_on_object, wake_pending, park_seq, start_seq}`), keyed on the TCB pointer
   rather than on whichever CPU's queue currently links it. The per-CPU scheduler.lock no longer
   guards any TCB's `state`; it guards only that CPU's run-queue list structure (head/tail/
   `non_empty`/load, and each linked TCB's `run_queue_next` link, `queued_on` tag and `fair`
   bookkeeping, which a neighbour's link and `schedule()`'s dequeue write without that TCB's
   `sched_lock`; a CPU never writes the `fair` bookkeeping of a TCB another CPU links, its
   `current` included). See § Cross-CPU TCB Ownership.

2. **At most one source IPC lock at a time.** A code path holding `sig.lock` MUST NOT acquire
   `ep.lock`, `eq.lock`, or `ws.lock`. The exceptions are `waitset_notify`, `waitset_add`,
   `waitset_remove`, and `detach_dying_source`, each acquiring `ws.lock` under a source lock (the
   source notifying, registering with, leaving, or, in its teardown, detaching from the wait set;
   `waitset_add` and `waitset_remove` take the source lock themselves) as the inner lock — order
   `source.lock → ws.lock` only. The one path that reaches a source lock from `ws.lock`,
   `wait_set_drop`, takes only a ticket on it there and waits for a queued ticket with `ws.lock`
   released (rule 7).

3. **A sleep-list lock is leaf-only.** Each CPU's sleep list has its own lock, and an operation on
   a thread's entry takes the lock of the list its `sleep_cpu` names
   ([thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § Sleep List Invariants,
   invariant 1). It MAY be acquired from inside any source IPC lock or a TCB's `sched_lock`. At
   most one is held, nothing is taken under it, and it MUST NOT contain calls that re-enter IPC or
   scheduler code while held.

   **A registry list lock orders before every IPC-source lock, sleep-list lock, `sched_lock`, and
   run-queue lock, and is never taken under any of them; at most one registry list lock is held at a
   time.** The live-thread registry (`core/kernel/src/sched/thread_registry.rs`) is one list per
   CPU, each under its own lock; a thread is linked at construction and unlinked at dealloc with its
   list's registry lock held alone. The object-teardown walk (`stop_bound_batch`) holds the
   registry lock while cancelling IPC blocks (`cancel_ipc_block`: the target's `sched_lock`, with
   its sleep-list lock nested for a plain sleeper, then the source lock, waited for in its ticket
   queue with no `sched_lock` held and then held with the target's `sched_lock` under it (rule 7),
   with its sleep-list lock nested for a timed waiter) and writing `Exited` under its `sched_lock`
   and its resident CPU's lock, and the walk that frees the port-binding tables of a dying
   `CSpace`'s threads (`cap::ioport_bindings::free_tables_batch`) holds it while it takes `LINKS`
   (below) and each thread's `sched_lock` to detach its table, so the registry lock sits above all
   of those in the hierarchy — the only edges it adds, and ones no path traverses in reverse. It
   must not be held while waiting for another CPU to make progress (a CPU spinning on it inside
   `register` cannot deschedule): the teardown walk marks under the lock and waits after releasing
   it. A walk (`thread_registry::for_each`) goes through the lists in CPU order and takes each
   list's lock at least once, an empty list included; it holds one list's lock, interrupts-off on
   the walking CPU, for one batch at a time: it visits threads until it has spent
   `REGISTRY_BATCH_COST` (64), a thread it passes costing 1 and one it acts on 8 (a park's cancel
   and a commit, or a hold's stop or a release's start, each under the thread's `sched_lock` and its
   resident CPU's lock), then releases the lock, opens an interrupt window (`interrupt_window`), and
   takes a list's lock again. So no hold grows with the number of live threads, and creation and
   deletion of threads on that one CPU's list wait for at most one batch. The walk resumes from a
   cursor that stays attached to the registry across the gap: an unregister of the thread the cursor
   names moves it to the next one, and a thread registered meanwhile is linked at the head of its
   CPU's list, behind any cursor on that list. A walk therefore visits once each thread registered
   for its whole span, never one after its unregister, and may miss only one registered after it
   began, which no caller owes a visit (§ Thread Registry); and on each list it takes at most as
   many steps as that list held when the walk came to it, so a list corrupted into a cycle is
   detected (fatal) rather than walked forever. The softlockup watchdog walks the registry via
   `try_walk_batch` (a non-blocking `try_lock`, so a contended or CPU-died lock degrades to a
   deferred or cut-short section rather than a hang), one batch per call on a cursor of its own
   (`TryWalk`) that stays attached to the registry between calls: its owed-wake scan and its dump
   each walk one batch per timer tick, or, for the dump of a CPU that idles, one per pass of its
   idle loop (the dump from an overflow handler walks its batches back to back, try-locking the lock
   again with no window), so the timer interrupt holds the lock for one batch whatever the number of
   live threads; under it the walk only try-locks each walked thread's `sched_lock` and, under that,
   the lock of the source the thread is bound to; the one lock it waits for under the registry lock
   is the console's `CONSOLE_LOCK` (`kprintln_direct!`, which under it first writes the unread
   kernel log records, reading the ring without its lock), a leaf no holder keeps across another
   acquisition, so that wait is on no CPU that needs the registry (§ Softlockup Watchdog). See §
   Thread Registry.

4. **Per-TCB-then-cross-CPU acquisition rule.** A path mutating a TCB's Scheduling field group MUST
   acquire `(*tcb).sched_lock` FIRST (outermost among the scheduler locks), THEN any per-CPU
   scheduler.lock(s); when two or more per-CPU scheduler.locks are needed simultaneously, they MUST
   be taken in ascending-CPU order. Live production sites: `sys_thread_set_affinity` active
   migration (`(*tcb).sched_lock`, then `sched::migrate_ready_thread` takes the two CPU locks
   ascending), `pull_unpinned_ready` (the periodic load balancer and the RT push; the two CPU locks
   try-acquired ascending, then the candidate's `sched_lock` try-acquired, the inverse order made
   deadlock-free by try-locking every acquisition; see [scheduler.md § Load
   Balancing](scheduler.md#load-balancing); it shares only the inner `relocate_ready_thread` with
   `migrate_ready_thread`; rule 5 states the exemption), the lifecycle commits
   (`sched::commit_resident`, behind `commit_exited`, `commit_cancelling_park` and `exit_current`:
   `(*tcb).sched_lock`, then the single scheduler.lock of the thread's `resident_cpu`, none for a
   `Created` thread, § ThreadState Transitions, *Residence*; its fallback `commit_all_locks`, for a
   thread linked off that CPU, then every CPU's lock in ascending order), the address-space hold's
   stop and release's start (`stop_ready_resident`, `start_resident`: `(*tcb).sched_lock` then the
   scheduler.lock of the thread's `resident_cpu`; the stop's fallback `stop_ready_all_locks`, for a
   thread linked off that CPU, then every CPU's lock in ascending order), and
   `sys_thread_set_priority` (`sched::set_priority`: `(*tcb).sched_lock`, then the scheduler.lock of
   the thread's `resident_cpu`, none for a `Created` thread). A path MUST NEVER hold two different
   TCBs' `sched_lock`s at once — `schedule()`'s outgoing-then-incoming flip releases
   `current.sched_lock` before acquiring `next.sched_lock`.

5. **`enqueue_and_wake` / `enqueue_ready_thread` acquire `(*tcb).sched_lock` then the target CPU's
   scheduler.lock.** They MAY be called WITH the source IPC lock still held OR after releasing it,
   because `source → (*tcb).sched_lock → run-queue lock` is exactly the hierarchy — there is no
   `source.lock → scheduler.lock` edge to violate. The wake-one wakers (`notification_send`,
   `event_queue_post`, `waitset_notify`, and `endpoint_call`'s server-wake branch) dequeue the head
   waiter, deposit the payload and set `wake_in_flight` under the source lock, RELEASE the source
   lock, then call `enqueue_and_wake` — releasing first bounds source-lock hold-time
   (`waitset_notify` and `waitset_add`'s ready-at-add wake release `ws.lock` while the notifying or
   registering source's lock stays held as its outer lock, which rule 2 orders). `endpoint_reply`
   takes no source lock: its exclusive claim is the `reply_tcb` `compare_exchange(client, null)`,
   the caller's `wake_in_flight` was set when `endpoint_call` published the binding or the receive's
   send-queue dequeue (`bind_next_sender`) claimed the caller, and `deposit_reply` stamps the
   disposition once `endpoint_reply` has won the CAS, and `sys_ipc_reply`, or `sys_ipc_reply_recv`
   after its receive, calls `enqueue_and_wake`. Between a claim (a source-lock claim: waiter
   dequeued, payload deposited, `wake_in_flight = 1`; or a waking `reply_tcb` claim: the
   `endpoint_reply` or dying-server dealloc `compare_exchange` (the former also serving the
   `SYS_IPC_REPLY` failure path), the receive-entry swap that releases an unreplied caller or the
   try-once receive's release of a displaced one (`release_displaced_caller`), a fault-handler
   binding change's `compare_exchange` in `ipc::fault::claim_fault_park`, which stamps REDELIVER and
   keeps the pin the binding set, or a timed call's expiry, the `BlockedOnReply` arm of
   `cancel_for_timeout` under the client's `sched_lock`, which stamps TIMED_OUT and keeps the pin
   the binding set for the timer's `enqueue_and_wake`) and the waker's `enqueue_and_wake`, the wake
   is half-complete and owned exclusively by the in-flight waker: code executing *as the claimed
   thread* in that window (it is still live, mid-park) has exactly one legal continuation — fall
   through to `schedule()`. Consuming the deposited payload and returning to user mode is forbidden;
   it strands the waker's run-queue link (#352). The other `reply_tcb` claims — a teardown's cancel,
   dying-client dealloc, and commit-failure rollback `compare_exchange` — wake no one. The
   teardown's cancel and the rollback claim stamp a stopped disposition (INTERRUPTED, or REDELIVER
   for a faulter: `stamp_abandoned_deposit`) and clear `wake_in_flight`; the dying-client claim only
   clears `wake_in_flight` (deposits per the
   [ipc-internals.md](ipc-internals.md#park-dispositions-and-episodes) episode table; the
   `BlockedOnReply` symmetry rules' [actors
   1-10](thread-lifecycle-and-sleep.md#blockedonreply-edge--symmetry-rules) enumerate every
   claimant). A timed notification or event-queue wait arms its sleep-list entry inside the
   source-lock critical section that commits its park (`arm_timed_park`), before any waker can claim
   it. The multi-waiter drains — the endpoint's send/recv drain (`release_waiters`), its interrupt
   drain (`wake_ended`) and the Notification, EventQueue, and WaitSet destroy wakes
   (`interrupt_waiters_batch`) — instead HOLD the source lock across each waiter's pop, claim and
   `enqueue_and_wake` (sound precisely because the order is canonical, and `wake_in_flight = 1` per
   waiter blocks a racing `dealloc(waiter)` unlink from freeing a TCB mid-wake), for one batch of
   `DRAIN_BATCH_WAITERS` (16) waiters at a time: between batches the lock is released, the CPU takes
   its pending interrupts (in `interrupt_window` within an endpoint drain; between two steps of a
   teardown), and the lock is taken again. The waiters not yet released stay queued and unclaimed
   across the gap, so a canceller, a timed park's expiry, or the waiter's own dealloc claims one by
   its usual removal under the lock and the drain never meets it again, and each released waiter is
   woken in the hold that popped it. No thread joins a draining queue (a dying source leaves no
   reference to park through, and an endpoint with no Receive-right capability left refuses a call
   or a receive under `ep.lock`), so the queues only shrink and the drain ends, at the source's
   destruction or its last receiver's release. The interrupt drain, which runs while receivers can
   still join, visits each CPU's slot once and then stops at the first queued receiver of the round
   it read after that or a later one ([ipc-internals.md](ipc-internals.md) § Wait Queues), so what
   joins meanwhile does not prolong it. `enqueue_and_wake` dispatches its wakeup IPI only after BOTH
   the run-queue lock and `(*tcb).sched_lock` are released (never IPI under `sched_lock`).
   `pull_unpinned_ready` and the softlockup watchdog's per-CPU snapshot (`watchdog_snapshot_cpu`)
   are the two sites that take `(*tcb).sched_lock` via `try_lock_raw` while already holding a
   run-queue lock — the inverse of the canonical order; the `try` backs off on contention (a
   canonical holder makes it fail), so both are deadlock-free. For the pull, the source CPU's
   run-queue lock pins the candidate so the pointer cannot be freed under it; for the snapshot, the
   CPU's lock pins its `current` (§ Cross-CPU TCB Ownership, step 8). The pull's two run-queue locks
   are themselves `try_lock_raw` (ascending order retained): a pull or a push runs from a CPU's tick
   with interrupts disabled, and blocking there lets several CPUs queue on one CPU's lock — the FIFO
   ticket convoy that livelocked the guest system-wide under vCPU oversubscription (#375).

6. **Derivation tree lock is ordered after IPC object locks.** `SYS_CAP_REVOKE` MUST NOT acquire IPC
   object locks while holding the derivation tree write lock — see
   [capability-internals.md](capability-internals.md) for the deferred-cleanup pattern.

7. **`cancel_ipc_block` MUST reach the source matching `tcb.ipc_state` only through the binding,
   re-read under `(*tcb).sched_lock`.** It first snapshots `(state, ipc_state, blocked_on_object,
   park_seq)` under `(*tcb).sched_lock` (the authoritative serializer; a bare read would race
   `enqueue_and_wake` / `commit_blocked` and observe a torn binding) and returns early if the thread
   is no longer `Blocked` — a concurrent waker won, so there is nothing to cancel; a plain sleeper
   (`ipc_state == None`) is cancelled there, under `sched_lock`, through `sleep_list_remove` (a
   sleep-list lock is a leaf). A source arm then calls `ipc::lock_bound_source`: under a fresh
   `sched_lock` hold it re-reads the binding and, only while `ipc_state`, `blocked_on_object`, and
   `park_seq` still match the snapshot, takes a ticket on the source lock (`Spinlock::take_ticket`,
   which never waits). A ticket served at once leaves both locks held. Otherwise it releases the
   `sched_lock` with interrupts still masked, waits for its turn on the source lock with no other
   lock held, takes the `sched_lock` under it in the canonical order, and re-reads the binding with
   `park_seq` again. Nothing so waits for a source lock while holding a `sched_lock`, so a holder of
   the source lock that needs this thread's `sched_lock` (a drain's or a waker's `enqueue_and_wake`)
   finds it free and finishes; and the canceller makes no retry: its wait is its place in the source
   lock's FIFO queue, at most one ticket ahead of it per other CPU, each one hold of the source
   lock, whose own rules bound it (one batch of a drain, rule 9; a message copy; one post). A
   binding that no longer matches, at either read, means the snapshotted park was claimed or ended,
   and the arm touches nothing. **Liveness lemma:** a binding observed under the waiter's
   `sched_lock` names a source that is not yet freed, for as long as that lock is held, and a ticket
   taken on the source's lock in that hold keeps it allocated until its holder releases the lock:
   each source's dealloc, after its drain has nulled every binding to it, takes its lock once more
   before the free (`ipc::wait_out_bound_tickets`), and that ticket, later than every ticket taken
   while a binding still named the source, is served only after them. A source's teardown claims
   each queued waiter in its drain, and the drain's `enqueue_and_wake` nulls the binding under the
   waiter's `sched_lock` before the source is freed (rule 9). A waker that claimed the waiter and
   released the source lock before its `enqueue_and_wake` keeps the source alive until that wake
   nulls the binding: a syscall waker through its pin (rule 10), the sleep timer through the TCB pin
   and the binding re-read of `cancel_for_timeout`, `waitset_notify` through the notifying source's
   lock that the wait set's teardown must take, and a canceller or a dying thread's drain through
   the `sched_lock` it holds across its claim and its binding clear, and the receive's refused reply
   rebind through the same hold (rule 8), device IRQ delivery to a notification through the
   reference its binding holds, which a binding change gives up only after waiting out the CPU's
   delivery gate (`irq::DeliveryGate`), fault delivery to an endpoint through the reference
   `fault_dispatch` pins on it until before its park (rule 10), and the death post to an event queue
   through the observer binding's own reference, which only the owner's teardown releases
   ([capability-internals.md](capability-internals.md#kernel-object-reference-counting) § Kernel
   Object Reference Counting). Holding both locks, the arm unlinks the thread from the source's
   waiter queue (or its endpoint wait queue); every other read or write of that queue requires the
   same source lock. A source claim takes only the snapshotted park: the re-read refuses a park the
   thread entered after a waker claimed the snapshotted one (every park commit changes `park_seq`
   under `sched_lock`), which the retried commit's next pass cancels. A won source claim clears the
   binding inside the same `sched_lock` hold, so no later reader (a second canceller, the thread's
   own drain) passes its re-read once the source no longer queues the thread. After a lost claim the
   party that won clears it: a waker in `enqueue_and_wake` (the source's dealloc drain wakes through
   it too), a concurrent cancel in its claim hold; a fault-handler binder that claims a queued fault
   delivery (`ipc::fault::claim_fault_park`, through `lock_bound_source` gated on `park_seq`) clears
   it in its claim hold too, before its own wake; for a dying thread its own
   `dealloc_object(Thread)` drain reaches the source through `lock_bound_source` the same way and
   retires `blocked_on_object` inside that hold, at step 10 of [thread-lifecycle-and-sleep.md §
   `dealloc_object(Thread)` Drain
   Protocol](thread-lifecycle-and-sleep.md#dealloc_objectthread-drain-protocol) (the freed TCB's
   `ipc_state` is never read again). The teardowns of an Endpoint, Notification, EventQueue,
   WaitSet, and Thread follow the same source-lock rule. The timer's
   expiry of a timed IPC park (`cancel_for_timeout`) runs this arm code under the same locks, gated
   on the popped park's `park_seq`, with the source lock tried at most `TIMER_SOURCE_TRIES` times
   (`ipc::lock_bound_source_bounded`); a park whose source stays busy is carried and retried at a
   later tick, and each tick's first retry of its carried parks, of the one carried longest, waits
   in the source lock's ticket queue (`ipc::lock_bound_source`), as a teardown does. **What bounds
   the masked time, per caller.** Every caller runs the arm with interrupts masked, and its one wait
   is for the source lock. A syscall-context or dealloc-context caller (the object-teardown stop,
   the `dealloc_object(Thread)` commit and its step-10 unlink, the upcall post's single cancel, a
   fault-handler binder's queued-arm claim) waits in the source lock's ticket queue: at most one
   hold ahead of it per other CPU. The park-cancelling commit around the arm
   (`sched::commit_cancelling_park`) masks interrupts for one pass, and a pass the thread's new park
   refused is made again only after an interrupt window, in which the thread may park, run, exit or
   be torn down, so the next pass reads everything again under the thread's `sched_lock` and the
   commit's locks. The object-teardown walk holds a registry list lock, under which no window opens,
   so it makes one pass per thread and a new walk, after the lock's release and a window, for a
   thread a refused pass left (§ Thread Registry). The upcall post makes one pass and repeats none.
   The sleep-list timer runs in interrupt context on every CPU each tick: its tries wait behind no
   holder, and its one ticket wait a tick, made before its pop with no lock and no claim held, adds
   at most one hold of that source lock per other CPU, each as long as the longest hold of that
   source kind (a notification send, an event-queue post, an endpoint call's or receive's bind, a
   wait-set notify, each with its wake, or one batch of a drain, rule 9), and the two `sched_lock`
   holds. No holder of a source lock waits, while it holds it, for another CPU's progress beyond a
   lock ordered after the source (the thread's `sched_lock`, a run-queue lock, a sleep-list lock, a
   wait set's lock), a receive record's pinning claim or tentative publish, which its CPU makes with
   interrupts masked and ends without a source lock (rule 12), or its own local APIC's dispatch of a
   wakeup IPI; so a holder ahead of the timer's ticket needs nothing the masked tick holds. **Locks
   held at the ticket wait.** The `dealloc_object(Thread)` commit and step-10 unlink
   (`dealloc_object` is never called with a lock held), the upcall post (`SYS_THREAD_POST_UPCALL`),
   and a fault-handler binder's `ipc::fault::redeliver_in_flight` hold no lock while they wait for
   their ticket; the object-teardown walk holds a registry list lock alone (rule 3). No path waits
   for a registry list lock while it holds a source lock: a list's lock is taken by thread creation
   (`sys_cap_create_thread`'s registration and its rollback) and its free
   (`dealloc_object(Thread)`'s unregistration), and by the registry walks of the object teardown,
   the address-space hold (`sched::hold`), and the free of a dying `CSpace`'s
   port-binding tables (`cap::ioport_bindings::free_tables_batch`), each of which runs with no lock
   held; the watchdog's walks only try-lock it. So the ticket wait adds no edge to a cycle: every
   holder ahead of the ticket runs to its release without needing a lock the waiter holds. **The
   `BlockedOnReply`/`BlockedOnFault` reply binding takes no source lock: its `server.reply_tcb` CAS
   dereferences the *server* TCB, which a concurrent `dealloc_object(Thread)` on the server could
   free (#317).** That CAS is instead performed under the *client's* `(*tcb).sched_lock`, gated by a
   `(*tcb).blocked_on_object == server` re-read — by `cancel_ipc_block`, by
   `ipc::fault::claim_fault_park` (a fault-handler binding change, actor 9), and by the two
   `dealloc_object(Thread)` client-side reply/fault arms alike (actors 4–5 of
   [thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md#blockedonreply-edge--symmetry-rules)).
   `dealloc_object(Thread)` on the *server* (actor 6) nulls a claimed client's `blocked_on_object`
   under that same client `sched_lock` strictly before `retype_free`. By the CLOSURE LEMMA (§
   Cross-CPU TCB Ownership, Reply slot) observing `blocked_on == server` under the client lock
   proves the server is not yet freed, so the CAS dereferences live memory; the source arms'
   liveness lemma above is the same argument for a source. A canceller's won CAS leaves the server's
   `reply_tcb` null, so `dealloc_object(Thread)` on the server no longer reaches this client:
   `cancel_ipc_block` therefore clears the client's binding inside the same `sched_lock` hold as its
   CAS win, before a second canceller can re-read it (the lemma's second premise, in the Reply slot
   row). Each reply-arm site holds exactly one TCB's `sched_lock` and runs a wait-free CAS on the
   other TCB, preserving the never-two-`sched_lock`s rule.

   `wait_set_drop` reaches each member's source from `ws.lock`, which orders after the source lock
   (rule 2), by the same shape: under `ws.lock` it takes a ticket on the source lock, a ticket
   served at once holding both; otherwise it releases `ws.lock` with interrupts still masked,
   waits for its turn with no other lock held, so a holder ahead that wants `ws.lock` (a
   signaller's `waitset_notify`, the source's own `detach_dying_source`) finishes, takes `ws.lock`
   under the source lock, and reads the member again. The member it read under `ws.lock` names a
   source not yet freed, and its ticket keeps the source allocated: the source's teardown removes
   the member under `ws.lock` after that ticket, and waits out the tickets on its lock before the
   free (`ipc::wait_out_bound_tickets`)
   ([ipc-internals.md](ipc-internals.md) § Wait Set Add/Remove, Member Lifetime).

8. **Blocking commit MUST go through `commit_blocked_under_local_lock`.** A primitive that parks the
   calling thread (`notification_wait`, `event_queue_recv`, `endpoint_call`, `endpoint_recv`,
   `waitset_wait`, `sys_thread_sleep`) MUST commit the `Running → Blocked` transition via
   `crate::sched::commit_blocked_under_local_lock(tcb, ipc_state, blocked_on)`. The helper acquires
   `(*tcb).sched_lock` (NOT the CPU lock), reads `state`, and writes `Blocked` only if `state ∈
   {Running, Ready}` AND `wake_pending` is clear, returning `ParkCommit::Committed`. It refuses to
   park in two cases: `ParkCommit::RefusedCancel`, when a concurrent `Exited` commit already won
   (then `schedule()` drains the thread), or when a pending upcall may end the park
   (`upcall_may_cancel`: outside a fault or upcall delivery, for a park that is not a call's; the
   thread stays `Running`, and `schedule()` requeues it; a receive whose slot record a claimant won
   first commits again through `commit_blocked_claimed`, which skips that test, and waits for the
   claimant's wake; [thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § Upcall
   Cancel-and-Wake Protocol), and `ParkCommit::RefusedWake`, when `wake_pending` is set (a waker
   raced ahead, found the thread still live, coalesced its link, and recorded the wake under
   `sched_lock`; the helper consumes the flag and leaves the thread `Running`, and `schedule()`
   requeues the runnable thread so it resumes and consumes the already-deposited payload). On either
   refusal the caller MUST roll back the source-side waiter registration. A `RefusedCancel` rollback
   of a registration published under the source lock stamps the park episode cancelled (no waker saw
   the registration, so the rollback owns the episode); a receive's slot record, published without a
   lock, is the rollback's to stamp only once its withdrawal wins, and a lost withdrawal leaves the
   episode with the claimant, the caller stamping nothing. A `RefusedWake` rollback MUST NOT clobber
   the deposited `wakeup_value`/`ipc_msg`. `endpoint_call` treats both refusals as a cancelled call
   and stamps the episode either way (see [sched-ipc-redesign.md](sched-ipc-redesign.md) §2.1).
   `sys_thread_sleep` returns `Ok(0)` on `RefusedWake` without calling `schedule()`, and on
   `RefusedCancel` deschedules and returns `Interrupted` directly without stamping. A committed park
   changes `park_seq` (the commit advances it to the next even value; the reply rebind sets its low
   bit, so one `SYS_IPC_CALL`'s send and reply parks share a `call_episode`), so a teardown that
   read the thread before the park (`commit_cancelling_park`) finds the generation changed, cancels
   the new park, and retries. `commit_reply_rebind_under_local_lock` is the sibling for the
   receive's (`bind_next_sender`, from `endpoint_recv` and `endpoint_try_recv`) `BlockedOnSend →
   BlockedOnReply`/`BlockedOnFault` rebind of an already-`Blocked` send-queue-dequeued caller: under
   `(*tcb).sched_lock` it publishes `server.reply_tcb` by an AcqRel `swap` and writes
   `ipc_state`/`blocked_on_object` (serialising the reply-binding publication with dealloc's
   `Exited` mark), returning the binding it displaced. It returns a refusal if an exit already won,
   in which case it publishes nothing, removes a timed call's sleep-list entry, and retires the
   sender's stale `BlockedOnSend` binding inside that same `sched_lock` hold (the dequeued sender is
   on no queue the endpoint's teardown would reach, so a binding left behind would let the sender's
   own drain pass rule 7's re-read against a freed endpoint); the receive stamps the cancelled
   deposit. Direct writes to `(*tcb).state = Blocked` from outside `sched_lock` are forbidden — they
   race the lifecycle `Exited` write and silently clobber it. Lock order: source IPC lock (outer,
   held by the IPC primitive) → `(*tcb).sched_lock` (inner, acquired by the commit helper). After a
   successful commit, a caller whose source-side registration stands MUST reach `schedule()` before
   returning to user mode or attempting another commit: the wake deposited against the park is
   consumed only by a run-queue dequeue inside `schedule()`, and any other exit leaks the waker's
   link (`queued_on` tripwires in `commit_blocked_under_local_lock` and `PerCpuScheduler::enqueue`
   enforce this in debug builds; #352). A committed park is never un-committed: the sleep list has
   no capacity to refuse a timed park, so no parker withdraws one ([thread-lifecycle-and-sleep.md §
   Sleep List Invariants](thread-lifecycle-and-sleep.md#sleep-list-invariants), invariant 4).
   Non-blocking polls MUST NOT use the park path at all: `SYS_EVENT_RECV`'s `u64::MAX` try-once mode
   is `event_queue_try_recv`, a single dequeue attempt under `eq.lock` that takes no TCB and cannot
   register a waiter. For `sys_ipc_call`/fault park episodes, every deposit additionally carries a
   reply-disposition stamp consumed by the resume; see [ipc-internals.md](ipc-internals.md) § Park
   Dispositions and Episodes.

9. **Wake commit MUST go through `enqueue_and_wake`.** Wake primitives MUST NOT write `(*tcb).state
   = Ready`, `ipc_state = None`, or `blocked_on_object = null` themselves under the source IPC lock;
   they snapshot the wakeup payload (`wakeup_value`) under the source lock and delegate the state
   writes to `enqueue_and_wake`, which performs them under `(*tcb).sched_lock` → the target CPU's
   run-queue lock. The function reads `state` under `sched_lock` first and classifies: a
   `Blocked`/`Created` target is linked (`state=Ready`/`ipc_state=None`/`blocked_on_object=null`
   written, then enqueued), but for a thread an address-space hold marked `Pending` (the hold divert
   row of § ThreadState Transitions); a `Running`/`Ready`/`Stopped`/`Exited` target is *coalesced*
   (not linked). `Running` additionally records `wake_pending` (the wake-before-park net rule 8
   consumes); `Ready` is an already-linked same-event duplicate; `Stopped`/`Exited` mean a
   concurrent address-space hold or `dealloc_object(Thread)` already won (preventing UAF / a
   re-introduced run-queue entry over a being-freed TCB). Every exit path clears the target's
   `wake_in_flight` so a waiting `dealloc_object(Thread)` can proceed. This rule applies equally to
   dealloc-time wake walks (an Endpoint teardown's send/recv heads (`release_waiters_batch`), and
   the waiter queues of `notification_drop`, `event_queue_drop` and `wait_set_drop`
   (`interrupt_waiters_batch`)).
   The DELIBERATE-placement sibling `enqueue_ready_thread` skips the wake gate's state
   classification: it links a thread already `Ready`, but only one still `Ready` at the `start_seq`
   its caller's commit advanced (otherwise it links nothing and reports the commit superseded, or
   the thread `Exited`); it is used only where the caller owns the `→Ready` transition and has
   established the thread is not live on any CPU (`sys_thread_start` and the address-space release),
   since routing those through the gated `enqueue_and_wake` would coalesce their `Ready` target and
   strand it. The reserving sibling `wake_passing` (§ Wake Protocol Invariants, "The direct switch")
   shares `enqueue_and_wake`'s classification and makes the same writes under the same `sched_lock`,
   with the link left to the waker's `schedule_passing`.

10. **Pin before park: a syscall MUST drop every capability pin it holds before it parks.** A
    handler that resolves a handle holds a reference on the object it names for as long as it uses
    it (`syscall::PinnedCap`; the syscall pin of [capability-internals.md § Kernel Object Reference
    Counting](capability-internals.md#kernel-object-reference-counting)), released by the pin's
    drop, which frees the object if it was the last reference (`cap::object::release_ref`). A thread
    killed while parked never resumes to run that drop, so a pin held across a park would keep its
    object alive for good. A blocking handler (`sys_ipc_call`, `sys_ipc_recv`,
    `sys_notification_wait`, `sys_event_recv`, `sys_wait_set_wait`) therefore drops its pin after
    its park commit and source unlock and before `schedule()`: the park's binding then keeps the
    thread reachable, and a drop that frees the source runs its teardown drain, which claims this
    thread as it would any parked waiter (the wake-before-schedule case of rule 5). `sys_ipc_call`
    releases its pin with `PinnedCap::release`, the decrement alone, and runs a last reference's
    teardown after it settles a reservation by link (§ Wake Protocol Invariants, "The direct
    switch"). The drop runs with no lock held, the precondition of `release_ref`. Bounded spins that
    run preempt-disabled and never park (`with_held_frame`, and `ipc::fault::redeliver_in_flight`,
    the fault-handler binder's wait for an opened delivery to commit its park) hold their pin across
    the spin.

11. **The IRQ routing lock (`irq::ROUTING`) is taken with no IPC source, `sched_lock`, run-queue, or
    sleep-list lock held, and never in interrupt context.** It serialises every IRQ binding change
    (`irq::register`, `irq::unregister`, `irq::free_message`) and every `SYS_IRQ_ACK`
    acknowledgement (`irq::ack`). Under it the controller's leaf lock (`IOAPIC_LOCK` on x86-64; the
    riscv64 APLIC accesses take none) may be taken, never the reverse. A binding change spins under
    it, interrupts disabled, until the device-IRQ delivery running on the CPU that delivers the
    source it changed finishes (`irq:route-drain`, the wait on that CPU's `irq::DeliveryGate`), and
    those deliveries take a notification's source lock, under it, as the send needs them, a wait
    set's lock (`waitset_notify`) and a timed waiter's sleep-list lock (`claim_waiter`), and the
    scheduler locks, and on x86-64 `IOAPIC_LOCK`, once at the line's mask and once at its EOI
    (`interrupts::mask`, `interrupts::acknowledge`), each released before the next lock is taken
    (the x86-64 stuck-entry check in the gate takes `IOAPIC_LOCK` alone); holding any of them while
    taking the routing lock would deadlock against that wait. The wait stays bounded with
    `IOAPIC_LOCK` among them: it is a leaf ticket lock that every holder takes with interrupts
    disabled across a fixed run of register accesses, and no waiter holds it while it waits
    (`irq.rs`, `Hardware::wait_out`).

12. **The parked-receiver tables add three waits, and no lock.** A removal of a parked receiver
    (`RecvQueue::remove`: a teardown, an upcall or a timed receive's expiry through `cancel_park`,
    and the Thread dealloc unlink), holding the endpoint's `ep.lock` and the receiver's
    `sched_lock`, spins on a record a call on the receiver's CPU is claiming without the lock (the
    pinning state, [ipc-internals.md](ipc-internals.md) § Wait Queues) until the claimant empties
    the slot. The claimant's window is two stores with interrupts masked, holding no lock and
    calling nothing, so the spin is bounded by a constant and no lock the spinner holds is one the
    claimant needs. A holder of the endpoint's `ep.lock` that scans the tables (a call that found no
    receiver on its own CPU, `release_waiters`, `cut_receives`) spins on a tentative record,
    which its receiver has published and not yet settled. The receiver, on its own CPU with
    interrupts masked, makes a few loads (the endpoint's `send_nonempty` and `receivers`, its
    capability's slot header) and one store to settle it; it holds no lock, takes none and calls
    nothing that waits, so that spin is bounded by a constant too, and no code that could wait may
    stand between the publish and the settle. The endpoint's `release_waiters` drain, holding no
    lock, waits for each CPU moving one of the endpoint's receivers from its table to the receive
    queue (a transit) to publish; that CPU takes one lock, the evicted endpoint's ticket `ep.lock`,
    holding no other, with interrupts masked, so the wait is bounded by at most the boot's CPU count
    less one hold sections of that lock and the evicting CPU's link and publish, and is acyclic,
    since no holder of an endpoint lock waits on a transit. No other path waits on a slot's record.

**Per-CPU scheduler fields (`core/kernel/src/sched/run_queue.rs`).** Every CPU reaches every
`PerCpuScheduler` through a shared reference (`sched::scheduler_for`); none is reached through a
`&mut` another CPU could alias. Its `lock` owns the run queues (the head/tail lists of each RT
level, of the fair queue, and of the idle level), which are its one non-atomic state and are touched
only by the methods whose contract is that the caller holds that lock (`enqueue`, `enqueue_at_head`,
`dequeue_highest`, `remove_from_queue`, `relink`, `find_runnable`; the single-threaded boot link and
dispatch of init are the exception the Scheduling row of § Cross-CPU TCB Ownership names). `current`
is atomic: written by `init` on the boot CPU before any CPU schedules, and by `sched::enter` for CPU
0 without `lock` (its boot dispatch of init, before CPU 0 first schedules), then only by its own
CPU, under `lock`, and read by any CPU under `lock` or as a lock-free snapshot that a later check
re-decides or another edge (`context_saved`) orders. `idle` is written once by `init` before the CPU
schedules. `current_level`, the level `current` runs at, is written only by its own CPU with
interrupts masked: written at each dispatch (first under `lock` by the dispatch that takes the
thread, `dequeue_highest` or the direct switch to a passed thread, before `schedule()` names it
`current`; then `schedule()`'s dispatch flip under the incoming thread's `sched_lock`, its
same-thread re-mark under the running thread's, the idle level when it switches to idle, and
`sched::enter`'s boot dispatch of init), and, with no lock, at a return to user mode that applies a
change of the running thread's priority (`sched::fair::apply_level`, § Return Work). It is read by
its `timer_tick`, which bounds the slice by the level the CPU recorded, by a link at the tail of its
fair queue on any CPU, under `lock`, for the due point ([scheduler.md](scheduler.md) § Run Queue
Structure), and, as a placement hint, by an RT wake's placement on any CPU
(`PerCpuScheduler::ranks`, § Target CPU selection, "The RT rule"). `current_ran`, the fair ticks
`current` has run ([scheduler.md](scheduler.md) § Run Queue Structure, "The count of ticks run"), is
owned by `lock`: the CPU's dispatch and tick write it under it, and a link that keeps the running
thread's count reads it under it. `outranking`, the `non_empty` bits of the queues above
`current_level`'s, is written with it by the same CPU at every record but the dispatch's first under
`lock`, which leaves it as it was until the flip; it is read by `outranked`, by its own CPU at its
returns to user mode ([scheduler.md](scheduler.md) § Wake Preemption) and between two batches of a
`SYS_MEMORY_ZERO`, a `SYS_MEMORY_WRITE` or a `SYS_MEMORY_COPY`, and by the CPU that links a thread
on it or moves a queued thread's level there (`link`, `relink`), under its `lock` (§ Return Work).
`saved_lock_flags` is the interrupt word an all-CPU-locks holder parks while it holds that CPU's
lock (`lock_saving_flags`, `unlock_saved_flags`). `tick_backlog`, the backlog episode the CPU's
previous tick found, `idle_push_cursor` and `rt_push_cursor`, where the scans of its two pushes
start, and `balance_cursor`, where a busy CPU's empty-queue scan starts
([scheduler.md](scheduler.md) § Load Balancing), are written and read only by their
own CPU's `timer_tick`, after `sched::init` sets the cursors at boot; `in_idle_set`, whether the CPU
is in the idle-CPU set, only by its `timer_tick` and its idle loop. `wake_cursor`, where the
placement scans of the wakes a CPU makes start, is written and read only by the placements of wakes
made on that CPU. The CPU's idle wake word, which sits in its own per-CPU slab
(`sched::IDLE_WAKES_PTR`, read through `sched::idle_wake_for`) beside the scheduler rather than in
it, is owned by no lock: its idle thread sets and clears its flag, and any CPU's `wake_idle_cpu`
clears it, each with a read-modify-write (§ Wake Protocol Invariants, invariant 4).
`backlog_episode`, the CPU's backlog episode, is owned by `lock`: written only by `link` and
`remove_from_queue`, and read only by the CPU's own `timer_tick`, all under it. `non_empty`, `load`,
`backlog_episode`, `tick_backlog`, `in_idle_set` and the scan cursors are atomics with
their own orderings (§ Atomic Ordering Invariants). The words of the idle-CPU set
(`sched::IDLE_CPUS_PTR`) are owned by no lock: each CPU sets and clears its own bit, and any CPU's
tick reads them.

**Lock primitive.** All locks above except the derivation tree lock are `crate::sync::Spinlock`
(IRQ-disabling, first come first served); the derivation tree lock is a bare spin lock (below), and
the two leaf locks of the reaper's work are `crate::sync::BargingLock` (IRQ-disabling, with no
queue; below). Hold-time MUST be bounded (target ~10 µs on x86_64); a registry walk's hold is one
batch (rule 3) and a multi-waiter drain's one batch of wakes (rule 5); no page-table walks, buddy
allocations, IPC syscalls, or other long-latency operations under any spinlock.

**Direct map split lock.** The lock of `mm::direct_map`'s table reserve, a `crate::sync::Spinlock`,
serialises the reserve's free list and the splits of the direct map's 2 MiB leaves that draw from it
([memory-internals.md](memory-internals.md) § Kernel Stack Guards). It is a leaf taken alone: thread
creation and the boot take it with no other lock held and acquire nothing under it. Its hold is one
push at boot, or one split: the re-read of the chunk's directory entry and the 512 entries of the
leaf table that replaces it, a bounded table fill the no-page-table-walk rule above excepts for this
lock alone. A chunk is split at most once in a boot, so a creation takes the lock only for a chunk
that no earlier edit split, and a deletion never takes it.

It does not serialise the entries of the kernel stacks' guard pages and of the shadow-stack pages.
Each is written without a lock by the page's owner alone, and the retype allocator's lock hands the
page from one owner to the next
([memory-internals.md](memory-internals.md) § Kernel Stack Guards, § Shadow-Stack Pages). No edit
sends a TLB shootdown: thread creation, and the slab's reclaim when it ends a shadow stack, advance
the guard epoch after the edit, and other CPUs can keep a stale translation until they compare their
record with it.

**Port-binding lock.** `LINKS` of `cap::ioport_bindings`, a `crate::sync::Spinlock`, is held over
every change of the bindings between threads and `IoPort` objects, so that each side names only what
is live ([capability-internals.md](capability-internals.md) § IoPort Bindings). It orders after a
registry list lock and before a thread's `sched_lock`, under which only the pool lock of a table's
pages is taken with it; no source, derivation or run-queue lock is held at the same time. A bind,
one thread's withdrawal and the free of one table each hold it once, for at most one bitmap rebuild
(8 KiB written twice) or the 252 objects of one table.

**Mapping-record lock.** The lock of an `Mmio` object's mapping records (`cap::mmio_mappings`), a
`crate::sync::Spinlock`, is a leaf taken alone, for one look over the object's four records.

**Reaper queue lock.** The lock of `cap::reaper`'s queue, a `crate::sync::BargingLock`, is a leaf
taken alone: a hand-over takes it with no other lock held, for one push, and signals the reaper's
bell, a notification with its own `sig.lock`, after it has released it; the reaper takes it for one
pop.

**Unfinished-delete lock.** The lock of `cap::hosted`'s list, a `crate::sync::BargingLock`, is a
leaf taken alone, for one change of the list. Only a delete that gives up its CPU before its
teardown is over, the undo of a create whose thread was stopped, the end of a thread that owes such
a delete, and the reaper take it ([capability-internals.md](capability-internals.md) § Unfinished
Deletes, "What a delete waits for here").

Both serve the whole machine and are held for a few instructions, so neither has a queue. A
`Spinlock` passes to the CPU that has waited longest; on a machine whose virtual CPUs outnumber the
host's, that CPU may not be running, and each one behind it waits for its turn on the host as well.

**Sleep operation lock.** The lock of the one sleep under way (`system_sleep`'s `OPERATION`, a
`crate::sync::Locked`), is a leaf taken alone: a caller of `SYS_SYSTEM_SLEEP`, the boot CPU's idle
loop and a thread's teardown each hold it for one step of the operation's state, with no other lock
held.

**Bare spin locks (MUST).** The derivation tree lock (`cap::derivation::DERIVATION_LOCK`), the
per-`MemoryObject` reader-writer lock, the per-`MemoryObject` retype-allocator lock, the `CSpace`
and `AddressSpace` wrapper pool locks (`cap::object::PagePool::lock`), the `CSpace` body-arena page
locks (`cap::object::ArenaPage::lock`), and the kernel page-table pool lock (`mm::kernel_pt_pool`)
are CAS spin locks that do not mask interrupts themselves. A holder is never descheduled, because no
context that takes one can be descheduled: syscall context, where interrupts are already masked; a
preempt-disabled window; the reaper, which masks interrupts as a syscall does and gives up its CPU
only at an interrupt window, where it holds no lock (§ Reaper Thread); and the idle thread's
sole-reference pass (`sole_reference::drain` from `idle_thread_entry`), whose release of a queue can
free an object, and which runs with interrupts and preemption enabled and is sound only because the
idle thread's time slice is permanently zero, so `timer_tick` returns before `schedule()` for it.
Kernel-mode preemption exists only at a slice-expiry or marked-thread tick with preemption enabled
(a wake preemption is decided only at a return to user mode; [scheduler.md § Kernel-Mode Preemption
Points](scheduler.md#kernel-mode-preemption-points)), and every kernel window that enables
interrupts — shootdown ack-waits, the teardown gates, the Thread dealloc's expiry-pin wait
(`expiry_pins_wait`), the contended `pt_lock` path, the register-access wait (`with_held_frame`),
the idle-stack depth sample (`stack_depth::idle_used_bytes`), the page-pool seeding and teardown
windows between batches, the dealloc cascade's windows between two teardowns, a dying `CSpace`'s
windows in its release pass, its arena-page pass and its kept-page sort and release, the windows of
a death-observer chain's release, of an address space's frame release, of an `Mmio` object's
mapping withdrawal and of an `IoPort` object's binding withdrawal, the windows of an exiting
thread's death posts, the windows between the 2 MiB pieces of `SYS_MEM_MAP`, `SYS_MEM_UNMAP`,
`SYS_MEM_PROTECT` and `SYS_MMIO_MAP`, the windows between a registry walk's batches
(`thread_registry::for_each`) and between a multi-waiter drain's batches (`ipc::drain_in_batches`,
`ipc::endpoint::release_waiters`), the windows between the batches of a `SYS_MEMORY_ZERO`, a
`SYS_MEMORY_WRITE` or a `SYS_MEMORY_COPY` (`syscall::long_call`), the windows between the batches of
retype's free clear (`FreedClear` in `cap/retype.rs`), the windows between the batches of an
event-queue creation's ring and observer pool (`zero_event_queue_ring`), and the windows between the
teardown drain's derivation-lock holds and those of a revoke that waits for other CPUs' releases
(`Releases::wait` in `cap/owed/mod.rs`; all are `interrupt_window` of `cap/object/mod.rs`) — runs
preempt-disabled and returns to the saved interrupt state through `restore_interrupts`, which writes
that state whatever the current one; the contract is stated in
[arch-interface.md](arch-interface.md). A window that left interrupts enabled behind it would make
the rest of the syscall preemptible, and a lock taken there could be descheduled mid-hold. A holder
MUST NOT park, and MUST NOT wait for another CPU to reach the scheduler while holding one of them.
`check_lock_hold_preemptible` enforces the rule at every acquisition of these locks: an acquisition
with interrupts and preemption both enabled by any thread other than the idle thread is reported
once per lock kind, a debug build halts, and the idle exemption asserts the zero slice it rests on.
Their order, outermost first: the `MemoryObject` write lock(s) of a split or merge (two in pointer
order) → `DERIVATION_LOCK`; and the SEED `MemoryObject` read lock taken by a retype allocation or
free → that object's retype-allocator lock. A `SYS_MEMORY_COPY` batch holds the read locks of its
source's and its destination's `MemoryObject` together, taken in the same pointer order as a merge's
two write locks, and one lock when both are the same object; a reader waits only for a writer that
holds the lock, never for one that waits, so the pair could close a cycle only with a merge that
holds the lower object's write lock and waits for the higher one's, which the order rules out. None
of these locks, the `CSpace` lock and the pool locks included, is taken inside `DERIVATION_LOCK`:
every other tree edit waits for its holder, so a hold queues behind no other CPU
([capability-internals.md § Global Derivation
Lock](capability-internals.md#global-derivation-lock)). The `CSpace` lock is taken for growth and
for a lookup of a busy slot, with no other lock held but in one case: each batch of
`SYS_MEMORY_ZERO`, `SYS_MEMORY_WRITE` and `SYS_MEMORY_COPY` looks its handle, or both its handles,
up a second time under the read lock of the `MemoryObject` it touches, or of both (`store_batch` and
`copy_batch` in `syscall/mem.rs`), so the order is `MemoryObject` read lock(s) → `CSpace` lock, and
a holder of the `CSpace` lock takes no `MemoryObject` lock. A slot's read section
([capability-internals.md § Lockless Lookup](capability-internals.md#lockless-lookup)) is innermost
of all: a lookup enters it with interrupts masked, takes nothing inside it and leaves after a
bounded few operations; a free waits on it under `DERIVATION_LOCK`, and a lookup of a busy slot
under the `CSpace` lock. The pool locks are innermost among the locks: the wrapper pool locks inside
the `CSpace` lock for leaf growth, inside `pt_lock` for pooled page-table frames, alone on the
`SYS_POOL_DONATE` path, inside a split's `MemoryObject` write lock, or alone, for a `CSpace` body
arena's chunks, inside an arena page's lock (itself a pool-kind lock, taken alone) when a chunk free
pushes to the owner's list, and inside a thread's `sched_lock` for its port-binding table's pages;
the kernel page-table pool lock inside `pt_lock` on the kernel-direct page-table path. A CPU wedged
on one of these locks shows no heartbeat and no protocol spin site; the softlockup watchdog's
lock-wait breadcrumb names the lock (§ Softlockup Watchdog).

---

## ThreadState Transitions

Thread lifecycle is `Created → Ready ↔ Running ↔ Blocked → Exited`, with `Stopped` as the state an
address-space hold puts a thread in, entered from `Created`, `Running`, `Ready` or `Blocked` and
left for `Ready` by the address-space release, or for `Exited` by a teardown.

The transition table below pins every ThreadState write to a syscall/event, the CPU performing the
write, and the canonical helper / locks held. Deviations from this table are bugs.

| From | To | Trigger | Performing CPU | Locks / canonical helper |
|---|---|---|---|---|
| (uninit) | `Created` | `sys_cap_create_thread` | calling CPU | none (TCB not yet visible) |
| (uninit) | `Ready` | Phase 9 construction of init's TCB (`kernel_entry_post_rebase`) | BSP | none (single-threaded boot; TCB not yet visible) |
| `Ready` | `Running` | `sched::enter` dispatching init | BSP | none (single-threaded boot: no other thread exists yet, and the idle APs reach CPU 0's queue only through the load balancer, which runs from `timer_tick` and so not before `sched::enter` ends the BSP boot transient (§ BSP Boot Transient), after its dequeue of init) |
| `Created` | `Ready` | `sys_thread_start` (first start) | calling CPU | `commit_start` (under the thread's `sched_lock` alone, *Residence* R0; commits `Ready` only from a `Created` thread whose registers were written, advancing `start_seq`) then `enqueue_ready_thread(target_cpu, start_seq)` (deliberate placer — NOT the gated `enqueue_and_wake`, which would coalesce a `Ready` target; it links only if the thread is still `Ready` at that `start_seq`) |
| `Ready` | `Running` | `schedule()` selecting next | running CPU | `next.sched_lock` (the incoming dispatch flip; serialises with a concurrent `enqueue_and_wake(next)` which then coalesces) |
| `Running` | `Ready` | `schedule(Requeue::Always)` (yield, preempt) | running CPU | `current.sched_lock` (outer) → running CPU's scheduler.lock (inner); if `cpu_affinity` excludes the running CPU the requeue is linked directly on the target CPU under `current.sched_lock` + the target run-queue lock after dropping the local lock (inlined, not via `enqueue_and_wake`, to avoid re-acquiring `current.sched_lock`) |
| `Ready` (on CPU A) | `Ready` (on CPU B) | `sys_thread_set_affinity` (active migration) | calling CPU | `(*tcb).sched_lock` (outer, held by the syscall across its affinity write), then `migrate_ready_thread(tcb, A, B)` takes both scheduler.locks in ascending-CPU order (inner); the move runs through `relocate_ready_thread` |
| `Ready` (on CPU A) | `Ready` (on CPU B) | the busy pull, the idle push, or the RT push (scheduler.md § Load Balancing) | the busy pull: the pulling CPU (B) at its tick; each push: the source CPU (A) at its tick | `pull_unpinned_ready(A, B, rule)`: both scheduler.locks try-locked in ascending-CPU order, the move's rule re-decided under them (the busy pull on both loads, the idle push on A's backlog or load and B having no work, the RT push on A's waiting RT queues and B's ranks), then the candidate's `sched_lock` try-locked (the inverse order, backing off on contention); the move runs through `relocate_ready_thread` |
| `Running` | `Blocked` | IPC blocking entry (`endpoint_call`, `endpoint_recv` (`BlockedOnRecv`), `notification_wait`, `event_queue_recv`, `waitset_wait`) | running CPU | `commit_blocked_under_local_lock(tcb, ipc, blocked_on)` (acquires `(*tcb).sched_lock`); on a refusal (`ParkCommit::RefusedCancel`: an exit won, or a pending upcall may end the park, which a call's never is; `ParkCommit::RefusedWake`: `wake_pending` forced a refuse-to-park) the IPC primitive rolls back its waiter registration — a `RefusedCancel` rollback of a registration published under the source lock stamps the episode cancelled (a receive's slot record, published without a lock, only once its withdrawal wins; a lost withdrawal leaves the episode to the claimant), a `RefusedWake` rollback leaves the deposited payload, and `endpoint_call` stamps the call cancelled on either refusal (Lock Hierarchy rule 8). the receive's dequeued sender rebinds via `commit_reply_rebind_under_local_lock` instead |
| `Running` | `Blocked` | `sys_thread_sleep` plain sleep | running CPU | `commit_blocked_under_local_lock(tcb, None, null)`, then `sleep_list_add` (see [thread-lifecycle-and-sleep.md § `sys_thread_sleep` and the Plain-Sleep Path](thread-lifecycle-and-sleep.md#sys_thread_sleep-and-the-plain-sleep-path)) |
| `Blocked` | `Ready` | IPC wake (`notification_send`, `event_queue_post`, `endpoint_reply`, `endpoint_call` server-wake, `waitset_notify`, and the release of an unreplied or displaced caller, `release_unreplied_caller` / `release_displaced_caller`, per [ipc-design.md](../../../docs/ipc-design.md) § The Call/Reply Model) | wake-issuing CPU | source IPC lock to snapshot wakeup payload, *released*, then `enqueue_and_wake(target_cpu)`; `endpoint_reply` takes no source lock: the `reply_tcb` CAS is the claim, then stamp and `enqueue_and_wake(target_cpu)`; `release_unreplied_caller` takes none either: the `reply_tcb` `swap(null)` is the claim (the try-once receive's rebind `swap` claims a displaced caller), then the INTERRUPTED stamp and `enqueue_and_wake(target_cpu)` |
| `Blocked` | `Ready` | fault-handler binding change of the in-flight delivery's class while that delivery is in flight (`sys_thread_set_fault_handler` → `apply_bindings` → `ipc::fault::redeliver_in_flight`, per [fault-handling.md](../../../docs/fault-handling.md) § Delivery, Resume, and Kill) | calling CPU | `(*tcb).sched_lock` to read the delivery of that class (`delivery_in_flight`) and the park binding; then the claim `cancel_ipc_block` takes for the park: for a queued delivery the send-queue unlink under the endpoint's lock, taken in its ticket queue with `sched_lock` then under it (`ipc::lock_bound_source` gated on `park_seq`, Lock Hierarchy rule 7), for a received one the handler's `reply_tcb` CAS under `sched_lock` behind a `blocked_on_object` re-read; a won claim stamps `FAULT_OUTCOME_REDELIVER` and clears the binding inside the hold, then `enqueue_and_wake(target_cpu)` through the `wake_in_flight` pin (the reply binding's, or one the send-queue claim sets) |
| `Blocked` | `Ready` | a posted upcall (`ipc::upcall::post`, per [fault-handling.md](../../../docs/fault-handling.md) § Asynchronous Upcalls) on a thread that is in no fault or upcall delivery, and is blocked in no call | posting CPU | `cancel_for_upcall`: the claim `cancel_ipc_block` takes for the park, under the same locks, with `wake_in_flight = 1` set inside the claim's `sched_lock` hold; then `enqueue_and_wake(select_target_cpu(tcb))`, once ([thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § Upcall Cancel-and-Wake Protocol) |
| `Blocked` | `Ready` | timeout from sleep list | the CPU whose list holds the entry (its `sleep_cpu`), at its tick, or, for a park carried there, the CPU whose carry queue holds the thread, at its tick ([thread-lifecycle-and-sleep.md § Sleep List Invariants](thread-lifecycle-and-sleep.md#sleep-list-invariants), invariant 6) | that list's lock to pop expired entries (released first; a plain sleeper is claimed at the pop); every timed IPC park (`SYS_IPC_CALL`, `SYS_IPC_RECV`, `SYS_IPC_REPLY_RECV`, `SYS_WAIT_SET_WAIT`, `SYS_NOTIFICATION_WAIT`, `SYS_EVENT_RECV`) then expires through `cancel_for_timeout` (the claim `cancel_ipc_block` takes, gated on the popped park, stamping TIMED_OUT, `wake_in_flight = 1` set inside the claim's hold); then `enqueue_and_wake(target_cpu)` |
| `Blocked` | `Blocked` (binding cleared) | `cancel_ipc_block` (called from the object-teardown stop or `dealloc_object(Thread)` on a blocked target) | calling CPU | `(*tcb).sched_lock` to snapshot `(state, ipc_state, blocked_on_object, park_seq)` and re-verify `Blocked` (cancelling a plain sleep through `sleep_list_remove` under it; released first), then, for a source park, `sched_lock` again and, once the binding still matches the snapshot, the source IPC lock matching `tcb.ipc_state`, its ticket taken under `sched_lock` and waited for with `sched_lock` released, then `sched_lock` under it and the binding read again (`ipc::lock_bound_source`, Lock Hierarchy rule 7) to unlink the waiter and, if this cancel claimed the park, clear the binding inside the same hold (the reply and fault arms clear it inside the `sched_lock` hold of their `reply_tcb` CAS win; a lost claim's winner owns the episode and retires the binding, as Lock Hierarchy rule 7 lists; it may already have let the thread park again, on the same source or another of the same kind, and the caller's commit is refused on the changed `park_seq`, its next pass cancelling the new park); the caller's commit then writes `Stopped` or `Exited` |
| `Running` | `Blocked` (`BlockedOnFault`) | fault redirection — `ipc::fault::fault_dispatch`, or `ipc::fault::copy_fault_dispatch` for a restartable syscall's user-copy fault, delivering a kernel-unresolvable fault to the thread's bound handler endpoint | running CPU (arch fault handler, or the syscall dispatcher's `syscall::deliver_copy_fault` for a user-copy fault) | `endpoint_call(ep, tcb, BlockedOnFault)`, the fault message built in `tcb`'s `ipc_msg`: with a handler waiting it commits `commit_blocked_under_local_lock(tcb, BlockedOnFault, handler)`; otherwise it commits `BlockedOnSend` (`in_fault_delivery` set), and a later receive rebinds it to `BlockedOnFault` via `commit_reply_rebind_under_local_lock`; kernel-synthesized, the faulter takes the caller role in the endpoint call/reply machinery (see [fault-handling.md](../../../docs/fault-handling.md#mechanism-overview)) |
| `Blocked` (`BlockedOnFault`) | `Ready` | fault reply (`sys_ipc_reply`), cancellation (handler-thread destruction in `dealloc_object(Thread)`, via `server_reply_wake`; the endpoint's drain (`release_waiters`) when no Receive-right capability is left, which records `NoReceiver`; the handler's next `SYS_IPC_RECV`, via `release_unreplied_caller`; each records `Kill`), or a fault-handler binding change (`ipc::fault::claim_fault_park`, which records `Redeliver`; the binding-change `Blocked` → `Ready` row above gives its locks) | wake-issuing CPU | the wake-claim winner records `fault_outcome` (`Resume`, `Declined` for a `FAULT_REPLY_KILL` reply, `Forwarded` for a `FAULT_REPLY_FORWARD` reply to a virtual-memory delivery, `Redirected` or `RedirectRefused` for a `FAULT_REPLY_REDIRECT` reply, `Kill`, `Redeliver`, or `NoReceiver` (`FAULT_OUTCOME_NO_RECEIVER` = 8, a handler endpoint with no Receive-right capability left)) then `enqueue_and_wake(target_cpu)` (`cancel_ipc_block` records `Redeliver` without a wake — the teardown commit that follows leaves the faulter `Exited` — and the `dealloc_object(Thread)` unlink of a dying faulter records nothing); the faulter resumes inside `fault_dispatch` or `copy_fault_dispatch` (re-executing its faulting instruction or syscall, delivering the fault again under the binding current then on `Redeliver`, delivering it to the endpoint `fault_redirect` holds on `Redirected`, delivering it through the exception class on `Forwarded` (`copy_fault_dispatch` takes `Forwarded` as a decline), or taking the unhandled outcome: the kill path, or a copy fault's `InvalidAddress`; `NoReceiver` is also the unhandled outcome, and `deliver_once` returns it at once, without parking, for a delivery to an endpoint with none left, or `Redeliver` when a binding change cancelled that delivery first (`fault_rebound`)) rather than returning a syscall value (see [fault-handling.md](../../../docs/fault-handling.md#delivery-resume-and-kill)) |
| `*` | `Exited` | `sys_exit` / `sys_aspace_exit` (self) or fault handler | running CPU | `exit_current(reason)` (on the dying CPU; the exit reason and `Exited` are written in one hold of the thread's `sched_lock` and its CPU's `scheduler.lock`, refused if already `Exited`; the case `resident_cpu ==` this CPU of *Residence* below), then `schedule(Requeue::IfRunnable)` |
| `*` | `Exited` | object teardown (`stop_bound_batch`) | calling CPU | under its list's registry lock: one pass of the park-cancelling commit (`commit_cancelling_park_once(Exited)`) with `EXIT_KILLED` (cancelling a `Blocked` target's park first); a pass refused because the target parked again inside it is made again by a later walk, after the registry lock is released and the teardown has paused; waits for marked threads after releasing the registry lock (§ Thread Registry) |
| `*` | `Exited` | `dealloc_object(Thread)` (refcount → 0) | calling CPU | `commit_cancelling_park(Exited)` with no exit reason: `cancel_ipc_block` first (the thread leaves any wait queue before the mark), then the commit under its `sched_lock` and its resident CPU's lock, refused while `park_seq` differs from the snapshot and made again by a new pass after an interrupt window, which writes `Exited` and removes the thread from that CPU's queue; then waits unconditionally for `sched.current != tcb` on its resident CPU *and* `tcb.context_saved == 1` (*Residence*, R3) (see Cross-CPU TCB Ownership) before freeing |
| `Exited` | `*` | any lifecycle write (`sys_thread_start`, a second exit) | calling CPU | refused: the `Exited` commit (`commit_exited`, `exit_current`, `commit_cancelling_park`) returns `ExitCommit::Refused` before it takes any CPU lock; `commit_start` returns `StartCommit::Refused`, and `enqueue_ready_thread` returns `ReadyLink::Exited` when the target is `Exited` under the thread's `sched_lock` — `Exited` is terminal. A `sys_thread_start` that races an object teardown (§ Thread Registry) or an exit returns `InvalidArgument` and does not revive the thread (see [thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md#lifecycle-state-machine)). |
| `Ready` | `Stopped` | `sys_aspace_hold` on a `Ready` thread of the held space | calling CPU | registry walk (its list's registry lock), the thread's `sched_lock`, then its resident CPU's scheduler.lock (*Residence*): the `Stopped` commit, the hold mark set, and `remove_from_queue` on that CPU (`stop_ready_resident`; for a link off that CPU, the same under every CPU's lock, `stop_ready_all_locks`; [thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § Address-Space Hold) |
| `Blocked` | `Stopped` | a wake of a thread an address-space hold marked `Pending` | wake-issuing CPU | `enqueue_and_wake`'s `Blocked` arm under the woken thread's `sched_lock`: commits `Stopped` and clears the mark instead of linking, clears the park binding, and releases `wake_in_flight`; the waker's deposit is already in the TCB. The wake that ends an exception-class delivery unhandled links the thread instead ([thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § Address-Space Hold) |
| `Running` | `Stopped` | `schedule()`'s requeue of a runnable `current` an address-space hold marked `Pending` | running CPU | `current.sched_lock`: commits `Stopped` and clears the mark instead of requeuing, before the cross-CPU affinity branch, so nothing is linked |
| `Created` | `Stopped` | `sys_thread_start` of a thread of a held address space | calling CPU | `commit_start`: under the thread's `sched_lock` alone, writes `Stopped` (`StartCommit::Deferred`) and links nothing |
| `Stopped` | `Ready` | `sys_aspace_release` of a thread the hold stopped | calling CPU | registry walk, the thread's `sched_lock`, then its resident CPU's scheduler.lock (`start_resident`): the `Ready` commit once `start_ready_to_link` holds (*Residence* R3), advancing `start_seq`, then `enqueue_ready_thread(target_cpu, start_seq)` after the unlock |

All `Running→Blocked` parks MUST route through `commit_blocked_under_local_lock` (or
`commit_reply_rebind_under_local_lock` for the receive's rebind); all `Blocked→Ready` *wakes* MUST
route through `enqueue_and_wake`, whose `Blocked` arm commits `Stopped` instead for a thread an
address-space hold marked (the hold divert row above). The deliberate `→Ready` *placements* that the
caller owns (the thread is provably not live) route through `enqueue_ready_thread` instead —
currently `sys_thread_start` and the address-space release (`release_space`). Both the lifecycle
commit and `enqueue_ready_thread` refuse an `Exited` target (the terminal row above), so a placement
that raced a teardown cannot link a dead thread. The link also requires the thread to be still
`Ready` at the `start_seq` its commit advanced: a hold of its space between the commit and the link
supersedes the start, which then links nothing, so a thread is never linked twice or linked after it
ran and parked. Direct `(*tcb).state` writes from an IPC primitive — under the source lock or
otherwise — are forbidden; they race the lifecycle commits and silently clobber `Stopped` or
`Exited`. No IPC primitive un-commits a park (rule 8).

**Voluntary-block window — `schedule()` never requeues a `Blocked` `current` (issue #299).** Between
a thread committing `Blocked` (`commit_blocked_under_local_lock` writes `Blocked` under
`(*tcb).sched_lock`, then releases it) and reaching its own `schedule(Requeue::IfRunnable)`,
interrupt-enabled windows open: fault delivery releases its endpoint pin there, after the park
commit (`ipc::fault::deliver_once`, the pin-before-park rule of capability-internals.md § Kernel
Object Reference Counting), and a release that frees the endpoint runs the dealloc cascade, which
takes the CPU's pending interrupts between every two teardowns and inside its arms' walks
(capability-internals.md § Teardown). Three invariants carry the window. Every interrupt-enabled
window is preempt-disabled (§ Lock Hierarchy), so a timer tick taken in it returns before
`schedule(Requeue::Always)` (`sched::tick_switches`) and a wake IPI only posts `PREEMPT` for a later
return; the parking thread is never switched out before its own `schedule()`. The outgoing-requeue
guard excludes a `Blocked` `current` regardless of the caller's `Requeue`, so a path into
`schedule()` from the window would still not requeue it: re-marking the parking thread `Ready` and
enqueuing it would race the pending `enqueue_and_wake` (which links the same TCB on its `Blocked →
Ready` wake) into a `queued_on` double-enqueue — in debug the `#244` enqueue tripwire panics under
`scheduler.lock`, wedging that CPU. `cur_state` is read under `current.sched_lock` (held from the
top of `schedule()`), so the `Blocked` observation is authoritative, not the racy `state` read a
`timer_tick`-side guard would require. A wake that lands in the window, the freed endpoint's
send-queue drain on this CPU or another CPU's reply or cancellation, deposits the resume (the
resume-DEPOSIT model, Wake Protocol Invariants): the save-window pin links the thread on this CPU,
the guard skips it as linked, and its own `schedule()` dequeues it, or, under hard affinity, another
CPU claims it, as the next paragraph says. The
`a_window_between_a_park_commit_and_its_schedule_leaves_one_link` host test drives each order of the
wake and the tick.

**Hard-affinity wake in the voluntary-block window — `schedule()` never requeues a claimed
`current` (issue #1221).** The save-window pin (§ Wake Protocol Invariants, Target CPU selection)
links a thread woken inside its window on the CPU it is parking on, which alone dequeues it. Hard
affinity overrides the pin: `sys_thread_set_affinity` on a `Running` thread only flags its CPU A
for a reschedule, so a thread that names CPU B and parks before A's next `schedule()` is linked on
B by its wake while it is still `current` on A. B's `schedule()` then claims it: its
`dequeue_highest` unlinks it (`Ready`, `queued_on == -1`), and its dispatch flip marks it `Running`
and waits for A's register save, or its deferred dispatch links it back on B (step 3.5 of
§ Cross-CPU TCB Ownership). A's outgoing-requeue guard skips a `current` another CPU owns
(`Outgoing::owned_by_another_cpu`): one that is `Ready` and unlinked, or `Running` with a
`resident_cpu` naming another CPU (each `Ready → Running` flip of `schedule()` and each
`next == current` re-mark writes `resident_cpu` with the dispatching CPU under the thread's
`sched_lock`, init's first dispatch by `sched::enter` on CPU 0 finds it 0 from construction, and
nothing else writes it while the thread is `Running`). A's own idle thread is the exception to the
first: by the idle-runs-`Ready` invariant, its CPU's dispatch skips the flip, so it runs `Ready`
and unlinked once that dispatch has dequeued it, and no other CPU dispatches it (its hard affinity
names its CPU, and no wake or pull moves it). The guard therefore reads A's idle thread as A's own
and requeues it, so a CPU that left its idle thread for another thread keeps it linked and counted
in its load (scheduler.md § Load Balancing); the invariant is stated at the dispatch flip and at the
guard, which change together. Both reads are under `current.sched_lock`,
which the flip also holds, so the claim is authoritative. A requeue of the claimed thread would
link it on B a second time: B then runs it while it is linked, its next park trips the
`commit_blocked` tripwire ("parking while linked"), and in a release build B dispatches it again
while it runs. A then switches away from the thread, publishing the save B waits for. The
`affinity_park_handoff` stress cell drives this window.

**Sleep-list coordination (issue #117).** When a wake source (`notification_send`,
`event_queue_post`, `cancel_ipc_block`, a source's dealloc wake, or any other claimer of a timed
endpoint or wait-set park) claims a waiter that was registered with a timeout, it MUST drop the
sleep-list entry in the same source-lock critical section, through `sleep_list_remove`
(`ipc::cancel_timed_entry` for an endpoint or wait-set park), which clears `sleep_deadline` together
with the entry under the lock of its `sleep_cpu`'s list; the timer pop clears it the same way. A
deadline cleared while its entry stays listed would read as expired (`0 <= now`) and let the timer
claim a wake concurrently with the IPC source — both then call `enqueue_and_wake`, producing a
double-enqueue and an intrusive-list self-cycle (`tail.next = Some(tail)`). The full rule set is
[thread-lifecycle-and-sleep.md § Sleep List
Invariants](thread-lifecycle-and-sleep.md#sleep-list-invariants).

**Stopped/Exited drain (issue #117).** Every `Stopped`/`Exited` commit — `commit_resident`, the body
behind `commit_exited`, `commit_cancelling_park` and `exit_current`, and the held-space stop
`stop_ready_resident` — MUST also remove the thread's run-queue link, `remove_from_queue(tcb,
priority)`, inside the same hold — leaving the stale `Ready` entry for the dispatch-side skip loop
to drain (the previous design) is unsound: a subsequent Stopped→Ready transition followed by
`enqueue_and_wake` could race the drain and produce two list entries for the same TCB.
`commit_resident` and the held-space stop remove it from the queue of `resident_cpu`, whose lock
they hold and which is the only queue that can link the thread (*Residence* below, R1); their
fallbacks `commit_all_locks` and `stop_ready_all_locks` walk every CPU's queue under every CPU's
lock. The skip loop in `schedule()` (`core/kernel/src/sched/mod.rs`, the `dequeue_highest`
Stopped/Exited skip) remains as defence-in-depth and as the drain mechanism for legitimate paths
that bypass those bodies (none currently; `dealloc_object(Thread)` commits `Exited` through
`commit_cancelling_park`). The priority snapshot reads `(*tcb).priority` under `(*tcb).sched_lock`
and the CPU lock or locks the commit holds; `(*tcb).sched_lock` is the serializer, and
`sys_thread_set_priority` writes `(*tcb).priority` under it too, so every writer of the Scheduling
field group holds that per-TCB lock.

**Residence.** Every lifecycle commit — `commit_resident`, the one body behind `commit_exited`,
`commit_cancelling_park` and `exit_current` — takes the thread's `sched_lock`, then the scheduler
lock of the one CPU the thread resides on, `resident_cpu` read under that `sched_lock`, and no other
CPU lock; the commit of a `Created` thread takes its `sched_lock` alone. The address-space hold's
stop and release's start (`stop_ready_resident`, `start_resident`) and a priority change
(`set_priority`) take the same CPU lock, under the `sched_lock` their registry walk or syscall
holds. A hold of every CPU's lock would cost O(CPUs) per commit and stop every scheduler for its
sweep, and concurrent commits would queue on CPU 0's lock, the first in the ascending order. The
narrow hold rests on four invariants of `resident_cpu`, which is written only under the thread's
`sched_lock`:

-  **R0 (never run).** A `Created` thread is linked on no run queue and `current` on no CPU: every
  link writes `Ready` in its hold, and nothing writes `Created` again. Its `resident_cpu` (`0` from
  creation) names no residence.
-  **R1 (link).** While the thread is linked (`queued_on >= 0`), the queue is `resident_cpu`'s.
  Every link writes `resident_cpu` with the linking CPU in the same `sched_lock` hold (a wake, the
  placement of `enqueue_ready_thread`, a relocation, `schedule()`'s requeues and its deferred
  dispatch's hand-back), and under a held `sched_lock` the only change of linkage is a dispatch by
  `resident_cpu`, which unlinks the thread and makes it `current` there in one hold of that CPU's
  lock.
-  **R2 (current).** A CPU whose `current` is the thread is `resident_cpu`, or a CPU in the thread's
  switch-out window: the thread committed a park, or `schedule()`'s cross-affinity requeue linked it
  on another CPU, and the CPU runs it only on into `schedule()`'s switch away from it, which links
  it nowhere (the requeue denylist, `already_queued`, `Outgoing::owned_by_another_cpu`) and never
  returns it to user mode. `context_saved` is `0` for the whole window. The dispatch flip and the
  `next == current` re-mark write `resident_cpu` with the dispatching CPU, which debug builds assert
  it already names.
-  **R3 (off-CPU test).** Under the `sched_lock`, `resident_cpu`'s `current` not naming the thread,
  read under that CPU's lock, and `context_saved == 1` (Acquire) together mean the thread is
  `current` on no CPU. A `1 → 0` write of `context_saved` is made by the thread itself while it runs
  on `resident_cpu` outside `schedule()` (an IPC park's pre-clear, rolled back to `1` only when the
  park did not commit), or under the `sched_lock` (the park commit, `schedule()`'s two clears). So a
  thread not `current` on `resident_cpu` cannot clear its own flag, and in a window the flag stays
  `0` until that CPU's `switch()`, which publishes `1` after the CPU stops naming the thread
  `current`.

A `Stopped` or `Exited` commit therefore finds any link of the thread on `resident_cpu`'s queue
(R1), and its `current` read of that CPU names the one CPU that can return the thread to user mode
(R2), the one CPU an `Exited` commit posts `STOPPED` to; a CPU in a window needs neither, and a wait
for it reads `context_saved`. The waits of `with_held_frame`, `wait_until_off_cpu`, the release's
start and the hold's settle check (`held_settled`, one R3 test per thread of the space in a registry
walk) read `resident_cpu` and `context_saved` only (R3). A thread's own exit (`sys_exit`,
`sys_aspace_exit`, a terminal fault, the run-limit end) is the case `resident_cpu ==` this CPU: a
thread running on the CPU where it is `current`, outside `schedule()` and outside its
voluntary-block window, is linked on no run queue, since a dispatch unlinked it and only that CPU's
`schedule()` or a wake inside the window links it again; `exit_current` asserts, in debug builds,
that its commit found the thread `current` on this CPU.

A link that `resident_cpu`'s queue does not hold (`queued_on >= 0` while the removal from that queue
fails) breaks R1. The commit reads both under its locks, so it detects the break exactly: debug
builds panic, and release builds release the locks and commit under the thread's `sched_lock` and
every CPU's lock instead (`commit_all_locks`, taken in ascending order), whose drain finds the link
wherever it is and whose `current` scan and `STOPPED` posts cover every CPU. The hold's stop detects
the same break the same way, and its release-build fallback (`stop_ready_all_locks`) takes every
CPU's lock in ascending order and finds the link wherever it is. A priority change that finds such a
link panics in debug builds, and in release builds changes nothing, so the thread's level goes on
naming the queue that links it. The two fallbacks, reachable only on a broken R1, are the only holds
of every CPU's lock left to the lifecycle paths.

The `state` of a linked thread is written only under the lock of the CPU whose queue links it: a
wake, a requeue, a dispatch flip and a park commit write `state` only of an unlinked thread, and a
lifecycle commit holds `resident_cpu`'s lock (R1). The dispatch-side skip loop reads it so, under
its own CPU's lock. Any other reader of `state` or `exit_reason` takes the thread's `sched_lock`
(`CAP_INFO_THREAD_STATE`, `running_thread_stopped`'s confirm, `scan_bound_current`, which try-locks
it under the CPU lock it holds), or is one of the lock-free reads, sound because `Exited` is
monotone, that § Cross-CPU TCB Ownership lists. Once `Exited`, the thread is never linked again:
every linker refuses `Exited`. The decisions the commit and the waits make under these locks are the
`const fn`s of `core/kernel/src/sched/residence.rs`, host-tested, and its Kani model checks R0 to
R3, that an `Exited` thread runs on no CPU its `STOPPED` post missed, and that a freed thread is
`current`, linked and reserved nowhere, after every step of a three-CPU model of the protocol.

**Sweeps kept.** Two paths still read every CPU, one lock at a time, and neither holds two CPU
locks. `scan_bound_current`, phase 2 of `stop_bound_batch` (§ Thread Registry), must find a
bound thread `current` on any CPU that phase 1 did not commit (one that exited on its own, or was
bound after the walk): a question about every CPU or every thread. A registry walk would cost O(live
threads) per pass and hold each list's registry lock in turn, which serialises creation and deletion
of threads on that one CPU's list; the sweep holds each CPU lock for one pointer compare and a
try-locked `state` read, stops no scheduler, and runs once per address-space or `CSpace` teardown,
not per thread. `watchdog_dump` (§ Softlockup Watchdog) try-locks each CPU for a diagnostic
snapshot, which no userspace call drives.

**Priority change.** `sys_thread_set_priority` (`sched::set_priority`) holds `(*tcb).sched_lock`
across its read of `state` and `resident_cpu` and everything it does, so it is serialised against
every link, move, dispatch flip and lifecycle commit of the thread; an `Exited` thread is left
alone. `priority` is an `AtomicU8`, stored under that lock, since a CPU's return to user mode and a
wake's placement read it without the lock. A `Created` thread takes no other lock. For any other,
`sched::fair::change_level` runs under the `scheduler.lock` of its `resident_cpu` and no other
(*Residence*), and distinguishes, by `queued_on` and the off-CPU test R3:

- *Linked* (`queued_on >= 0`): under the held `sched_lock` the link is on that CPU's queue (R1), and
  nothing links the thread or moves it. `PerCpuScheduler::relink` moves it to the tail of the new
  level's queue, setting that queue's `non_empty` bit before it clears the old one's and leaving the
  load and the backlog episode as they are, so no reader without the lock sees the CPU's queues
  empty, or its backlog broken, between the two. The CPU is prodded after the unlock
  (`prod_remote_cpu`), as for any change to another CPU's run queues (§ Wake Protocol Invariants).
- *Linked nowhere, and `current` on no CPU*: a blocked or `Stopped` thread, or a `Ready` one in a
  window below. The new level is written, and the link or the dispatch flip that follows reads it
  under the `sched_lock`: neither `enqueue_and_wake` nor `enqueue_ready_thread` takes a level from
  its caller.
- *`current` on that CPU, or in its switch-out window*: the level is written and `LEVEL` posted to
  the CPU under both locks, then the CPU is prodded (§ Return Work). A link such a thread has is
  moved as above.

The slice and the turn of a thread `current` on no CPU are cut in the same hold
(`sched::turn::cut_to_level`): its `sched_lock` keeps every dispatch, and so every tick, from it.
For the third case the CPU cuts them itself: its tick writes the slice under its own lock alone,
also in the window between a park's commit and the switch away. [scheduler.md](scheduler.md) §
Changing a Thread's Priority states what a thread that leaves the CPU first keeps.

The "Ready ⇒ linked on exactly one queue" invariant has a transient
exception during any window where a caller publishes `state = Ready` on
a TCB but the matching link primitive has not yet acquired the
destination scheduler's lock. The known sites are:

- `schedule()`'s cross-CPU outgoing branch
  (`core/kernel/src/sched/mod.rs`), which writes `state = Ready` under
  `current.sched_lock`, releases the local run-queue lock, and only then
  links `current` directly on the destination CPU's queue (under the
  still-held `current.sched_lock` + the destination run-queue lock).
- `sys_thread_start` (`core/kernel/src/syscall/thread.rs`), which calls `commit_start(target)` to
  commit the state transition and then a separate `enqueue_ready_thread(target_cpu, start_seq)` to
  commit the queue link, made only while that commit is still current.
- `release_space` (`core/kernel/src/sched/hold.rs`), whose release walk commits a
  thread `Ready` under its `sched_lock` and its resident CPU's lock and links it with
  `enqueue_ready_thread(target_cpu, start_seq)` after the unlock, as
  `sys_thread_start` does.

(`dealloc_object(Thread)`'s server-side reply wake is no longer such a
site: it leaves the bound client `Blocked` and routes the deferred wake
through the gated `enqueue_and_wake`, which writes the client's
Scheduling-group fields under the *client's* own `sched_lock` and aborts
the link if a concurrent `dealloc(client)` already marked it `Exited` —
so no `Ready`-with-no-link window is published for that path.)

A running idle thread is outside the invariant altogether: it runs `Ready` and unlinked (the
idle-runs-`Ready` invariant, "Hard-affinity wake in the voluntary-block window" under
§ `ThreadState` Transitions), and after boot no path but its own CPU's `schedule()` writes its
state or links it.

`migrate_ready_thread` (`core/kernel/src/sched/mod.rs`) is the other
known consumer of this transient. Its caller, `sys_thread_set_affinity`, holds
`(*tcb).sched_lock` (outer) across its affinity write and the call; it acquires
both run-queue locks (ascending), reads `state` authoritatively under
`sched_lock`, and proceeds only if `state == Ready` AND
`remove_from_queue(src_cpu)` succeeds — the on-`src` remove is the sole
"located on src" arbiter (the earlier `resident_cpu == src_cpu` heuristic
was dropped). During the transient, `tcb` is Ready-but-unlinked, so the
`remove_from_queue` returns `false`; `migrate_ready_thread` returns `false`
and leaves the pending link to place the TCB. The next caller of
`migrate_ready_thread` (or the load balancer) re-runs the migration if still
warranted.

`migrate_ready_thread` and the load balancer's `pull_unpinned_ready` both funnel their
validate-then-move through one primitive, `relocate_ready_thread`, which reads `(state == Ready &&
context_saved == 1 && cpu_affinity permits dst_cpu)` entirely under the caller-held
`(*tcb).sched_lock` (the caller owns the three-lock lifecycle (`sched_lock` plus both run-queue
locks) and the post-move IPI). The affinity gate closes a load-balancer affinity violation:
`pull_unpinned_ready`'s `find_runnable` predicate reads `cpu_affinity` *advisorily* under the
run-queue lock, so a concurrent `sys_thread_set_affinity` pinning the candidate away from `dst_cpu`
between the predicate and the move was previously honoured nowhere — the puller would relocate a
freshly-pinned thread to a forbidden CPU. Re-reading affinity under `sched_lock` closes that race,
because `sys_thread_set_affinity` writes `cpu_affinity` under the same `sched_lock`: a re-pin
committed before the re-check refuses the move, and one committed after it finds the thread on
`dst_cpu` and migrates it from there. A thread dequeued for dispatch before a re-pin runs once on
the CPU that dequeued it and is corrected by the `schedule()` cross-affinity arm when it is next
requeued; the balancer never pulls a pinned thread (eventual consistency, not instant re-homing —
#116). The primitive takes the caller-located `priority` (the level `find_runnable` / `migrate`
found the candidate at).

**The RT push** ([scheduler.md § Load Balancing](scheduler.md#load-balancing), "RT push") is a
pull that the source CPU makes, `pull_unpinned_ready(this CPU, target, PullRule::Waiting)` from its
own `timer_tick` with no lock held, so it keeps every invariant of the pull above, and adds none
of its own to a thread's lifecycle:

1. **Lock order.** It takes the two run-queue locks try-acquired in ascending-CPU order, then the
   thread's `sched_lock` try-acquired (Lock Hierarchy rule 4; rule 5's exemption), and holds none
   of them across the target's choice. Every acquisition is a try, so the push waits on no CPU
   and a contended one defers it to the CPU's next tick.
2. **What it moves.** Under both locks the pick is the highest thread of the push window, the
   source's waiting RT queues (`waiting_rt`) above the target's effective rank, that is unpinned and
   has `context_saved == 1`, and `relocate_ready_thread` moves it only after it reads again, under
   its `sched_lock`, `Ready`, `context_saved == 1` and an affinity that admits the target. So the
   push never moves a thread that is running or mid-handoff (step 11), one that a concurrent
   `sys_thread_set_affinity` pinned, or one whose level a concurrent `sys_thread_set_priority` moved
   out of the window (the move holds the source's lock).
3. **What a concurrent wake, block or dispatch observes.** The moved thread is `Ready` and linked
   throughout: unlinked from the source and linked on the target under both run-queue locks and its
   `sched_lock`, with `resident_cpu` set to the target, so a wake of it (which takes its
   `sched_lock` first) finds it `Ready` and coalesces, before or after the move, and no CPU's
   dispatch can take it between the unlink and the link. The thread is not running, so it cannot
   block during the push, and the source cannot dispatch it either, since the push runs inside the
   source's tick. Another CPU's pull, a hold, a teardown, or a priority change that takes the thread
   off the source's waiting queues before the push holds the source's lock leaves the pick to find
   another thread of the window or none (`NothingPullable`, or an empty window and `RuleFailed`). A
   dispatch on the target raises its level unseen by the push's scan when the scan's lock-free
   `ranks` read falls before its dequeue, which records the level of the thread it takes under the
   target's lock (`dequeue_highest`). A link on the target after the scan raises its queued rank the
   same way, and a raise of the target's running thread raises its level where its next return to
   user mode records it (`sched::fair::apply_level`). When the link, or the record of the level,
   comes before the push's re-check, the re-check reads it under the target's lock and refuses
   (`RuleFailed`), which costs a tick. A link of a higher thread on the target after the re-check,
   which the target's next dispatch takes ahead of the moved thread, and a record of a raise that
   comes after it, are ones the re-check cannot see: the thread then waits on the target, whose
   ticks' waiting test finds it and whose pushes move it on from the target's own cursor, within the
   push's bound again (one tick up to 129 CPUs, ceil((n - 1) / 128) ticks above; [scheduler.md §
   Load Balancing](scheduler.md#load-balancing), "RT push"). The pull's wake of the target, the wake
   IPI to a CPU running a thread, whose idle wake flag is clear (§ Wake Protocol Invariants,
   invariant 4), makes the target's next return to user mode decide the preemption under its lock.
4. **Lock-free reads.** The waiting test reads the source's own `non_empty` and `outranking` under
   its lock with interrupts masked. Only that CPU records its level in `outranking`, so the test is
   exact. The target's choice reads other CPUs' `ranks`, `current_load` and, on a tie, their
   siblings' `has_no_work` and then their NUMA nodes (`numa::cpu_node`, fixed at boot), the first
   three Relaxed and advisory (§ Lock-free readers of a CPU's run queues), and the source's own
   `rt_push_cursor`. Every decision those reads feed is made again under the locks, save the
   target's running level, whose staleness costs the push's bound again (item 3).

The host tests `a_thread_a_push_moves_behind_a_racing_dispatch_waits_on_for_that_cpus_push`
(`sched::run_queue`) model item 3's race, and `sched::rt_push_tests` the target choice and the
scan window.

Note that the re-enqueue does not re-route via `select_target_cpu`, so a
concurrent narrowing `sys_thread_set_affinity` that lands between this
syscall and the next dispatch may leave the TCB transiently linked on a
scheduler its `cpu_affinity` now forbids. `schedule()`'s outgoing
cross-CPU branch heals this once the thread next runs and is requeued (the
load balancer never pulls a pinned thread; the dispatch-side skip loop in
`schedule()` (`core/kernel/src/sched/mod.rs`) does not consult affinity, so
the re-route happens via the outgoing branch's affinity recheck rather than
at dispatch). This is the same eventual-
consistency window as for any other `enqueue_and_wake` racing
`sys_thread_set_affinity`; see issue #116.

**Enqueue-chokepoint enforcement (issues #244, #289).** Every run-queue
insertion — `enqueue_and_wake`, `enqueue_ready_thread` (`sys_thread_start` and the address-space
release), `schedule()`'s outgoing requeue, `schedule()`'s deferred-dispatch re-link
(`PerCpuScheduler::enqueue_handed_back`, under `next.sched_lock`, where the thread stood), and
`relocate_ready_thread`'s destination link (`migrate_ready_thread` and the load balancer's
`pull_unpinned_ready`) — funnels through `PerCpuScheduler::enqueue` (the deferred re-link through
`enqueue_handed_back`; a wake and the destination link through `enqueue_woken`, which links a pass,
or a pulled thread that keeps its pass, into the front segment, a wake through its two forms:
`enqueue_at_fair_tail` for a fair thread at the tail, `enqueue_woken_off_fair_tail` for every other
link). That chokepoint refuses a double-link via the per-TCB `queued_on` tag: the priority level
the TCB is currently linked at (the level its linker passed, which names its run queue), or
`-1` when unlinked, written only under the owning
`scheduler.lock` (set on link, cleared in `dequeue_highest` /
`remove_from_queue`). If `queued_on >= 0` the TCB is already linked on *some*
CPU's run queue, and re-linking would self-cycle the intrusive list
(`tail.next = Some(tail)`, the `head=tail=tcb` corruption #244 reported). The tag
is global: unlike the earlier `run_queue_next.is_some() || is_tail` check it also
catches a TCB that is the sole element of a *different* priority queue or
*another CPU's* queue — the residual gap #289 hit, where a stale reply binding
woke an already-queued slot from a second `enqueue_and_wake`. Debug builds panic
(naming the prior link via the debug-only `last_enqueue` breadcrumb); release
builds skip the redundant link so the "Ready ⇒ linked on exactly one queue"
invariant holds by construction rather than corrupting. The skip is lossless: the
target TCB is already `Ready` and linked, so it is dispatched and consumes its
wakeup payload from where it is already queued. The guard precedes
`increment_load`, so a skipped link leaves the load counter exact. The legitimate
Ready-on-entry callers (the cross-CPU outgoing branch, `sys_thread_start`) reach
`PerCpuScheduler::enqueue` with the TCB *unlinked* (it was just `current`, or
`Created`/`Stopped`), so the guard never fires on them. This makes the invariant
self-enforcing at the single insertion chokepoint, closing the double-link class
(#22/#116/#117/#122/#142/#144/#244/#289) against any residual racing path.

---

## Cross-CPU TCB Ownership

The TCB is owned in pieces. Different field groups have different lock disciplines. Cross-CPU access
to any field MUST hold the lock specified for that field's group. Documented exceptions — the reads
of `state` that hold no `sched_lock`: `running_thread_stopped` (`core/kernel/src/sched/mod.rs`)
probes the running thread's own `state` with a volatile read that decides only whether to confirm —
a positive probe is confirmed under the thread's `sched_lock`, which every `Exited` writer holds;
and the object-teardown walk (`mark_bound_batch` under its list's registry lock) reads `state` to
skip threads already `Exited` (`scan_bound_current` reads it under the bound thread's `sched_lock`,
try-locked under the remote CPU's `scheduler.lock`). Those reads are sound only because `Exited` is
monotone (§ ThreadState Transitions): a positive `Exited` read is final, and a negative read is
re-decided under the commit's locks (`commit_cancelling_park`: the thread's `sched_lock`, then its
resident CPU's lock), which refuses if the thread exited meanwhile. A field without that
monotonicity MUST NOT be read this way. `CAP_INFO_THREAD_STATE` is a diagnostic snapshot that
decides nothing in the kernel. `sys_thread_start` and `sys_thread_write_regs` do not precheck: each
decides under the target's `sched_lock`. `select_target_cpu` reads `cpu_affinity` without
`sched_lock`; the link re-reads it under the lock (the `cpu_affinity` enforcement invariant below).
Its synchronous rule reads `priority`, of the woken thread and of the waker running on its own CPU,
and its RT rule the woken thread's, without `sched_lock`, as placement hints (the synchronous rule
reads the woken thread's `serves_reply_recv` and the waker's `cpu_affinity` so too, the Reply
prediction row below): a read that races a priority change misjudges one placement, which the rules
after it and the idle push bound (§ Wake Protocol Invariants, "Target CPU selection"), and
`enqueue_and_wake` links the thread at the `priority` it reads under the lock.

| Field group | Fields | Owning lock | Cross-CPU access rule |
|---|---|---|---|
| **Scheduling** | `state`, `ipc_state`, `resident_cpu`, `blocked_on_object`, `wake_pending`, `park_seq`, `start_seq` (plus `priority`, an `AtomicU8` that `SYS_THREAD_SET_PRIORITY` stores under this lock and that a placement and the thread's own CPU, at a return to user mode, read without it, `cpu_affinity`, `park_started_clock`, the park-commit clock stamp (`timer::clock_now`) the softlockup watchdog's detectors read under the same lock as a diagnostic, and `placement`, the placement counters, whose four link and pull counters and its front-steal counter every writer increments under this lock, whose two synchronous wake rule counters `place_wake` increments by a `Relaxed` atomic add without it, and all of which `SYS_CAP_INFO` reads without it ([scheduler.md](scheduler.md#placement-counters) § Placement Counters); `slice_remaining` is written only by the running CPU's `timer_tick` under that CPU's `scheduler.lock`, by the thread's own call and receive (`turn::lend_turn_out`, `turn::keep_own_turn`) in syscall context with interrupts masked, by that CPU's return to user mode that applies a changed level (`turn::cut_to_level`), and by the priority change itself, under this lock, only while the thread is `current` on no CPU; `lent_turn`, an `AtomicU64`, is written with no lock (`sched::turn`): by another CPU with an atomic read-modify-write only, each move of ticks out of a server's word a compare-and-swap that holds only while the word carries the caller's tag, the fetch-and of a bind that lends the ticks on to a call the server makes, which keeps the tag, the swap of a bind that replaces a call still unanswered, or the compare-and-swap of a level's cut, which keeps the tag (`turn::cut_to_level`), and by the thread's own call and receive with a store too, of a word that holds no caller's turn, while the thread is not published where a bind on another CPU finds it ([scheduler.md](scheduler.md#time-slice-policy) § Time Slice Policy)) | `(*tcb).sched_lock` — the single authoritative serializer, keyed on the TCB pointer (NOT positional). The same lock owns the group regardless of which CPU's run queue currently links the TCB, or whether it is linked at all. | Cross-CPU writers MUST acquire `(*tcb).sched_lock`. The per-CPU `scheduler.lock` owns the run-queue list structure (each linked TCB's intrusive `run_queue_next` link and `queued_on` tag, and head/tail/`non_empty`/load): every write after boot holds it, a TCB's own link and unlink hold its `sched_lock` outside it, and a neighbour's link and `schedule()`'s dequeue hold only the CPU lock (Phase 9's link of init and `sched::enter`'s dequeue of it hold neither: no other thread exists yet, and the idle APs reach CPU 0's queue only through the load balancer, which runs from `timer_tick` and so not before `sched::enter` ends the BSP boot transient (§ BSP Boot Transient), after its dequeue of init); it no longer owns `state`. `wake_pending` is part of this group and is a plain `bool` accessed only under `sched_lock` (the lock-serialized wake-before-park refuse-to-park flag); so is `start_seq`, a plain `u32`, the start generation that a commit to `Ready` by `sys_thread_start` or the release advances and its link checks. `dispatched`, an `AtomicBool`, is stored true only by the thread's first dispatch, `mark_dispatched` under `sched_lock` (or, for init, `sched::enter` before any other thread exists), is never cleared, and is read Relaxed without the lock by placement as a hint (§ Target CPU selection). `park_seq`, the park-binding generation, is an `AtomicU32`: every write holds `sched_lock`, and its Relaxed readers hold `sched_lock` (the park-cancelling commit, `cancel_ipc_block`'s source-arm claim gate, `ipc::lock_bound_source`, rule 7, and a fault-handler binder's snapshot and queued-arm claim gate in `ipc::fault::redeliver_in_flight`), or its sleep list's lock (the timer pop) — see [thread-lifecycle-and-sleep.md § Atomic Ordering for Sleep List and Lifecycle](thread-lifecycle-and-sleep.md#atomic-ordering-for-sleep-list-and-lifecycle). |
| **IPC blocking** | `ipc_state`, `blocked_on_object` (committed under `sched_lock`; arbitrated under the source lock), `ipc_msg`, `ipc_wait_next`, `ipc_wait_prev`, `ipc_wait_queue`, `recv_park_slot`, `recv_round`, `wakeup_value`, `wakeup_tag`, `in_fault_delivery`, `fault_delivery_class`, `fault_rebound` | For the `(ipc_state, blocked_on_object)` pair, both `(*tcb).sched_lock` (the commit / clear in `commit_blocked_under_local_lock` / `commit_reply_rebind_under_local_lock` / `enqueue_and_wake` / `cancel_ipc_block`'s snapshot and claimed clear / `ipc::fault::claim_fault_park`'s claimed clear (`stamp_redeliver`) / the `dealloc_object(Thread)` drain's snapshot and clear, steps 10-11) AND the source IPC lock matching `ipc_state` (the waiter-queue arbitration). An endpoint receiver's parked-receiver slot pointer `recv_park_slot` is written by the receiver itself before it publishes a record and by a push onto the receive queue under `ep.lock`, and read by a removal under `ep.lock` and the receiver's `sched_lock`, which the binding read orders after the receiver's write. The remaining fields are owned by the source IPC lock alone (the queue links `ipc_wait_next` / `ipc_wait_prev`, the queue tag `ipc_wait_queue`, an endpoint receiver's `recv_round`, `wakeup_value`, `wakeup_tag`) or by the claim on the thread's park: `ipc_msg` by the thread itself while it runs outside a park (it stages the message it sends and reads the one it received there), by the source lock while the thread is queued, by the dequeue claim (the dequeuer's `wake_in_flight` pin, until its `enqueue_and_wake`) for a dequeued receiver's message copy and capability-transfer results, and by the won `reply_tcb` claim once it is bound for reply; `in_fault_delivery`, written only by the thread itself outside any park and under its `sched_lock` (set by `fault_dispatch` with the binding read that opens a delivery, before its fault park commits, cleared after that park resumes), is read from another CPU under that `sched_lock` (a fault-handler binder's in-flight check, `ipc::fault::delivery_in_flight`, and the register read's hold, `sched::with_held_frame`) or by the holder of that park's claim (the `ep.lock` dequeue, a won `reply_tcb` CAS or swap, a won send-queue unlink, the endpoint dealloc drain's detach), which the commit and the claim order after the write; `fault_delivery_class`, the class of the delivery `in_fault_delivery` marks, is written with it under the same `sched_lock` and read under that lock, by the binder's in-flight check, or by the holder of that park's won `reply_tcb` claim (`sys_ipc_reply`, which honours a `FAULT_REPLY_FORWARD` only on a virtual-memory delivery), which the commit and the claim order after the write; `fault_rebound`, which marks the delivery `in_fault_delivery` marks as cancelled by a binding change, is written under the same `sched_lock` (cleared by the binding read that opens a delivery, set by the binder's `ipc::fault::publish_bindings` when it changes the binding of the class in flight) and read under it by the thread's own close of a delivery that ended without a park (`ipc::fault::close_unparked_delivery`). | A cross-CPU writer of the `(ipc_state, blocked_on_object)` pair MUST hold `sched_lock`; a writer of the source's waiter queue, a TCB's queue links or tag, or the wakeup payload MUST hold the matching source lock, and so MUST a reader from another CPU of the queue, the links, or the payload; a writer of `ipc_msg` other than the thread itself running outside a park MUST hold that thread's park claim, and a reader of `in_fault_delivery` or `fault_delivery_class` on another thread MUST hold that claim or that thread's `sched_lock`. The `ipc_wait_queue` tag is the exception for reads: a holder of any source lock may read it to test membership in that lock's own queue, even while the TCB is linked on another source's queue (only holders of that lock write the tag to that queue's address; `cancel_ipc_block`, the Thread dealloc unlink, and the softlockup watchdog's blocking-object decode rely on this). The source lock may be held outside `sched_lock` (the park commits, the destroy-drain wakes); under `sched_lock` it is never waited for, only try-locked or ticketed: `cancel_ipc_block`, `ipc::fault::claim_fault_park`'s queued arm, and the Thread dealloc unlink take a ticket on it under `sched_lock` and wait for that ticket with `sched_lock` released (`ipc::lock_bound_source`, Lock Hierarchy rule 7), the sleep-list timer's expiry try-locks it (`ipc::lock_bound_source_bounded`), and so does the softlockup watchdog's blocking-object decode (`watchdog_read_blocked_on`), on the same liveness argument, except each tick's first retry of its carried parks, which takes a ticket as those cancellers do. |
| **Upcall** | `upcall_pending`, `upcall_cookie`, `upcall_any_instruction` | `(*tcb).sched_lock`: the post (`ipc::upcall::post`) writes the cookie, the flag, and `upcall_pending` under the target's lock; the thread's own take at a delivery point clears `upcall_pending` and reads the cookie under its lock. | The poster runs on any CPU and pins the target through its cap lookup. The cancel's snapshot (`cancel_for_upcall`) and the park commit (`commit_blocked_under_local_lock`) read `upcall_pending` and `in_fault_delivery` under the target's lock, which orders a post against a park ([thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § Upcall Cancel-and-Wake Protocol). The fields are atomics only for the thread's lock-free check at each delivery point, which decides nothing: the take re-reads them under the lock. |
| **Run limit** | `run_limit`, `run_count`, `run_limit_pending` | None for the tick: the timer tick of the CPU the thread is current on adds to `run_count`, sets it to zero on reaching the limit and sets `run_limit_pending`, under that CPU's `scheduler.lock` and not the thread's. `(*tcb).sched_lock` for the set (`SYS_THREAD_SET_RUN_LIMIT`, `sched::run_limit::set`), which writes all three, and for the thread's own take of the pending fault at its return to user mode, which clears `run_limit_pending` while the thread is `Running` and reads `run_limit`. None for the switch's read of `run_limit_pending` (`sched::run_limit::follow_to_cpu`), which posts `RUN_LIMIT` on the CPU switching to the thread: it follows the Acquire of the thread's `context_saved`, which orders after it every tick of the CPU the thread last ran on. The thread alone sets `run_count` to zero at a reset point's entry and at its fault's resume. | Every field is an atomic accessed `Relaxed`. The tick's add is a `fetch_add`, so a concurrent set's zero is never lost; a set racing a tick may leave the count off by that tick, and a fault the tick marks pending after a set to 0 is dropped by the take, which reads the limit under the lock the set wrote it under. The tick publishes the pending flag before its Release post of `RUN_LIMIT`, which the return's Acquire take orders before its read (§ Return Work, rule 1) ([scheduler.md](scheduler.md#run-limit) § Run Limit). |
| **Counter-read grant** | `pmu_reader` | `(*tcb).sched_lock` for the store (`SYS_PMU_BIND`, `perfmon::bind`) and for the dispatch's read on a CPU with a user configuration (`sched::mark_dispatched`, `perfmon::switch_in`; the dispatch first tests the CPU's `armed` word, `perfmon::armed`, which only that CPU writes). None for the read at a return to user mode that took `PMU_GRANT` (`perfmon::sync_grant`), by the thread itself on its own CPU. | An `AtomicBool` accessed `Relaxed`. The bind's store precedes its Release post of `PMU_GRANT`, which the return's Acquire take orders before its read (§ Return Work, rules 1 and 8); a dispatch reads it under the lock the store was made under. |
| **Reply slot** | `reply_tcb` | `AtomicPtr<ThreadControlBlock>`; lock-free with `Acquire`/`Release` ordering, and `compare_exchange` for cancel. | `endpoint_call` sets it in `bind_server` (and its commit-fail teardown, `rollback_uncommitted_call`, clears it): under `ep.lock` when the call took the server from the receive queue or claimed its slot record under that lock, and under no lock on the local claim of a receiver parked in the call's own CPU's slot, the claim, not a lock, making the server the call's alone and the Release publish ordering the binding ([ipc-internals.md](ipc-internals.md) § Wait Queues); the receive's rebind (`bind_next_sender`) publishes it by an AcqRel `swap` inside the caller's `sched_lock` hold, with a refused rebind publishing nothing; `endpoint_reply` takes no lock and claims it by `compare_exchange(client, null)` for every `SYS_IPC_REPLY`, before the reply reads the caller (a payload, capability, or destination failure after the claim deposits the `IPC_REPLY_TRANSFER_FAILED` reply through `reply_to_call`); `release_unreplied_caller` (the receive entry, releasing a caller an earlier receive bound and the server never replied to) claims it by `swap(null)` (see [ipc-internals.md § Park Dispositions and Episodes](ipc-internals.md#park-dispositions-and-episodes)); cancel/dealloc paths on a remote CPU use `compare_exchange(client, null)` so they never clobber a different client's binding. `reply_tcb` is the one TCB field with no single owning lock — multiple lock domains write it (`endpoint_call` under `ep.lock`, or under no lock on the local claim; the receive's rebind swap under the caller's `sched_lock`; the `endpoint_reply` CAS, which serves every `SYS_IPC_REPLY` (the fault reply and the failure path included), and the `release_unreplied_caller` swap under no lock; the `cancel_ipc_block` and `cancel_for_timeout` `BlockedOnReply`/`BlockedOnFault` CAS, the `ipc::fault::claim_fault_park` CAS of a fault-handler binding change, and the `dealloc_object(Thread)` dying-client arms under the client's `sched_lock`; the `dealloc_object(Thread)` dying-server reply-bound CAS, which runs after the off-CPU gates under no lock), which is why it is atomic. The fault redirection (`BlockedOnFault`) reuses this slot identically: `fault_dispatch` parks the faulter exactly as a caller, so every CAS claimant arbitrates over the same slot. **The binding must be published consistently with the `(ipc_state, blocked_on_object)` pair `dealloc_object(Thread)` uses to find and clear it (#289):** `endpoint_call` commits that pair under `(*tcb).sched_lock` via `commit_blocked_under_local_lock`; the `BlockedOnSend → BlockedOnReply` rebind in the receive (`bind_next_sender`) does the same via `commit_reply_rebind_under_local_lock`, serialising with dealloc's `Exited` mark on the shared per-TCB `sched_lock` (dealloc takes `sched_lock` outer before its resident CPU's scheduler lock). If the caller was stopped or died concurrently the rebind is refused and publishes nothing: inside the same hold it removes a timed call's sleep-list entry and retires the sender's stale `BlockedOnSend` binding, and the receive, whose send-queue dequeue claimed the episode, stamps the abandoned deposit (INTERRUPTED, or REDELIVER for a faulter) and clears `wake_in_flight` before skipping that sender — without the shared hold, dealloc reads a stale `BlockedOnSend` state, takes the wrong unlink arm, and leaves a dangling `reply_tcb` that fires against the freed/reused slot (#289 use-after-free / double-enqueue; #284 TCB-field corruption). **Stop-path UAF (#317) — CLOSURE LEMMA:** the client-side `reply_tcb` CAS (`cancel_ipc_block`, `cancel_for_timeout`, `ipc::fault::claim_fault_park`, and `dealloc_object(Thread)`'s own `BlockedOnReply`/`BlockedOnFault` client arms) dereferences the *server*, which `dealloc_object(Thread)` on the server may concurrently `retype_free`. The CAS therefore runs under the *client's* `(*tcb).sched_lock` gated by a `blocked_on_object == server` re-read, and `dealloc_object(Thread)` on the server nulls a claimed client's `blocked_on_object` under that same client `sched_lock` *strictly before* `retype_free` (and before clearing the client's `wake_in_flight`, so an Exited client cannot be freed first). Hence observing `blocked_on == server` under the client lock witnesses the server is not yet freed, and the CAS dereferences live memory. The lemma covers a client-side claimant up to its own CAS and no further: once that CAS wins, the server's `dealloc_object(Thread)` finds `reply_tcb` empty and frees the server without taking the client's `sched_lock`. So a client-side claimant dereferences the server only inside the hold in which it re-read the binding, and only up to its CAS, which is its last access to the server: it hands the caller's lent turn back (`sched::turn::reclaim_turn`, which debug-asserts the server's `magic`) before the CAS, never after it. That needs a second premise: a claimant that empties the server's `reply_tcb` leaves no binding naming the server that a withdrawer could still pass its re-read on once the server is freed. `cancel_ipc_block`, `cancel_for_timeout` and `claim_fault_park` clear the binding inside their CAS hold; the server-side claimants (`endpoint_reply`, `release_unreplied_caller`, `release_displaced_caller`) clear it in their own `enqueue_and_wake`, while the server is still running its syscall and so cannot be freed; the `dealloc_object(Thread)` dying-client arms clear it in a later hold, which is sound because the client is already `Exited` and no canceller passes its `Blocked` re-check; and `endpoint_call`'s commit-fail rollback empties a slot whose binding was never committed (a refused rebind publishes none); the symmetric `endpoint_reply → client` deref stays pinned by the client's `wake_in_flight` as before. No new atomic — `reply_tcb`'s `Release`-publish / `AcqRel`-CAS / `Acquire`-load pairing is unchanged; this is a lock-scope tightening of the existing rules. `sleep_check_wakeups` claims a timed call's reply park through `cancel_for_timeout`, whose `BlockedOnReply` arm makes the same client-`sched_lock`-held re-read + CAS as `cancel_ipc_block`; no fault park is ever timed. |
| **Context save/restore** | `saved_state`, `kernel_stack_top`, `trap_frame`, `context_saved` | Owning-CPU's scheduler.lock for the dequeue-side `saved_state` read; each entry from user mode at which the thread can be descheduled points `trap_frame` at the frame it built (see [arch-interface.md](arch-interface.md) § `trap_frame`); another CPU reads or writes the `trap_frame` contents only through `sched::with_held_frame` (the register syscalls), under the target's `sched_lock`, while the target is `current` on no CPU with `context_saved == 1`: a read admits a `Stopped` target, or a `Blocked` one in any IPC state, and a write a `Created` target, whose first register file it stores, or a fault-blocked one; the running CPU writes `saved_state` during `context::switch` (no lock; write is serialised with the next reader by `context_saved` Acquire/Release). | A remote CPU dequeueing this TCB MUST spin-wait on `context_saved` (Acquire load) before reading any other context field. |
| **Extended-state liveness** | `extended.fpu_cpu` (the CPU whose registers last held the thread's state, `NO_CPU` at creation), `extended.in_use` (riscv64 only: the thread has executed an F/D/V instruction) | The CPU the thread runs on, with interrupts disabled: `fpu::switch_in_restore` and the riscv64 first-use trap (`fpu::first_use_trap`) write `fpu_cpu` when they load the area, and the first-use trap sets `in_use`. | The next CPU to switch the thread in reads both after its Acquire of `context_saved`; no other CPU reads or writes them. ([scheduler.md](scheduler.md) § What Gets Saved and Restored) |
| **Address-space / capability** | `address_space`, `cspace` (with its registry identity `cspace_id`, `cspace_epoch`), `iopb` | `address_space` and `cspace` are set once at create-time / configure-time and treated as read-only after `sys_thread_start`; `iopb` (the pointer and the port-binding table it heads, bitmap and records) is owned by `(*tcb).sched_lock`. | No cross-CPU write of `address_space` or `cspace` is permitted; reads of them need no lock. `sys_ioport_bind` allocates and installs `iopb` under the lock, from the thread's own `CSpace` pool, while the thread is not `Exited`, and edits its table under the target's `sched_lock`; that `CSpace`'s teardown, when it comes before the thread's, frees the table under the lock (`ioport_bindings::free_tables_batch`); an `IoPort` teardown's withdrawal rebuilds it under that lock, from any CPU; each change of the table's records is made under `LINKS` too, taken first; `schedule()`'s dispatch flip loads a non-idle `next`'s bitmap into the CPU's TSS under `next`'s `sched_lock` (a copy only when the TSS does not hold the bitmap's generation; for a null `iopb`, the out-of-limit offset and no byte), and the `#GP` lazy reload loads the running thread's under its own; `dealloc_object(Thread)` detaches and frees it under that lock once the thread is off every CPU and no capability names it ([capability-internals.md](capability-internals.md) § IoPort Bindings). |
| **Identity** | `thread_id`, `magic`, `is_user`, `extended` (the save-area pointer), `guard_epoch` (the kernel-stack guard's stamp, which every switch-in compares, and `sched::enter` before init's first run; [memory-internals.md](memory-internals.md) § Kernel Stack Guards) | Immutable after construction (`magic` until the `dealloc_object(Thread)` poison). `thread_id` is a random correlator (`alloc_thread_id` draws from the CSPRNG, #248; init's boot thread is the fixed correlator 1), not a monotonic counter; it is diagnostic only (no `tid → TCB` lookup; see [cross-boundary-disclosure.md](cross-boundary-disclosure.md#surface-inventory)). | Read freely. |
| **IPC buffer** | `ipc_buffer` | Set at the thread's creation (`sys_cap_create_thread`) and never after; logically owned by the thread itself. | The thread reads it under no lock from its own kernel-mode syscall path; other CPUs MUST NOT read it. |
| **Death observers** | `death_observers`, `exit_reason`, `sleep_cpu`, `sleep_deadline`, `sleep_node`, `expiry_pins`, `expiry_carry` | The thread's own `sched_lock` for the `death_observers` chain head (`SYS_CAP_BIND_DEATH` pushes a node under it, taking the node's reference on its `EventQueueObject` in the same hold; `post_death_notification` reads the head under it and walks the chain after, whose links behind the head never change; `dealloc_object(Thread)` takes the chain without it at drain step 14, returning each node to its queue's pool and releasing each observer's reference, since the thread is then off every CPU and unpinnable, so no other path reaches the fields); for `exit_reason`, the hold of the `Exited` commit (`commit_resident`, behind `exit_current` and `commit_cancelling_park`: the thread's `sched_lock` and its resident CPU's `scheduler.lock`, or every CPU's in the fallback `commit_all_locks`), every one of which holds the thread's `sched_lock`; for `sleep_cpu` (an `AtomicU32`), the parker's own store before its deadline's, which every remover reads to pick the list it locks; for `sleep_deadline` (an `AtomicU64`), the owner's `tcb.sleep_deadline` row in [thread-lifecycle-and-sleep.md § Atomic Ordering for Sleep List and Lifecycle](thread-lifecycle-and-sleep.md#atomic-ordering-for-sleep-list-and-lifecycle): the lock of its `sleep_cpu`'s list for every load-bearing read and every clear except a parker's own rollback of a deadline it never listed, the parker's own store before its park commit for a plain sleep, and the source IPC lock for a timed wait's arming store (a lock-free park, a slot-parked receive's or a rendezvous call's, stores it before its publish instead) and the wakers' prechecks ([thread-lifecycle-and-sleep.md § Sleep List Invariants](thread-lifecycle-and-sleep.md#sleep-list-invariants)); for `sleep_node`, that list's lock, under which `sleep_list_add`, `sleep_list_remove`, and the timer pop link and unlink it; for `expiry_pins` (an `AtomicU32`), the pop of a timed IPC park, which takes a pin under its list's lock, and the expiry that resolves the park, which drops it; `expiry_pins_wait` in the Thread dealloc spins until it reads 0; for `expiry_carry`, the timer path of a CPU that carries one of the thread's expiries (`sleep_check_wakeups`), non-reentrant, which reaches it only while it holds one of the thread's expiry pins: its atomic word decides which CPU's carry queue owns the link, as the owner's `tcb.expiry_carry` rows state. | Cross-CPU writes follow the per-field rule above. A reader of `exit_reason` holds the thread's `sched_lock` (`CAP_INFO_THREAD_STATE` and `SYS_CAP_BIND_DEATH`). |
| **Spurious-resume tripwire** (debug builds only) | `park_episode`, `deposit_episode` (`AtomicU32`) | None: lock-free counters. `park_episode` is bumped (Relaxed) by the thread itself when it opens a call or fault park episode (`open_call_episode` in `syscall/ipc.rs`, `ipc::fault::fault_dispatch`), before the park makes it claimable; `deposit_episode` is stamped (Relaxed) to `park_episode` by the episode's exclusive claim winner (`stamp_park_deposit`, `stamp_deposit_episode`), before that winner's Release of the disposition or fault outcome. | Read only by the resumed thread itself, after its Acquire of the disposition or fault outcome, in a `debug_assert!` that the two are equal (the #352-class spurious-resume tripwire); no other path reads them and no control flow depends on them. |
| **Idle-halt mark** | `idle_halts_mark_cpu`, `idle_halts_mark` | The thread itself: written only by its own `SYS_SYSTEM_INFO(IdleHalts)` call (`sched::idle_halts_since_mark`), Relaxed, and set unmarked (`NO_IDLE_HALTS_MARK`) by every TCB construction: the Thread retype, the idle threads' and init's. | Read and written only by that call, on the CPU the thread runs on; no other CPU and no other path reads them. |
| **Fair-tick mark** | `fair_ticks_mark_cpu`, `fair_ticks_mark` | The thread itself: written only by its own `SYS_SYSTEM_INFO(FairTicks)` call (`sched::fair_ticks_since_mark`), Relaxed, and set unmarked (`NO_FAIR_TICKS_MARK`) by every TCB construction: the Thread retype, the idle threads' and init's. | Read and written only by that call, on the CPU the thread runs on; no other CPU and no other path reads them. |
| **Late-tick cursor** | `late_ticks` (`LateTickCursor`: `cpu`, `next`, `current`, `lost`) | The thread itself: written only by its own `SYS_SYSTEM_INFO(LateTicks)` call (`sched::late_tick::query`), Relaxed, and set to name no CPU (`NO_CURSOR`) by every TCB construction: the Thread retype, the idle threads' and init's. | Read and written only by that call, on the CPU the thread runs on, with interrupts masked; no other CPU and no other path reads them. |
| **Reply prediction** | `serves_reply_recv` | The thread itself: written only by its own receive (`receive_on`), Relaxed, before the receive can link it on a recv queue or publish it in its CPU's parked-receiver slot, and cleared by every TCB construction. | Read Relaxed without a lock by `select_target_cpu`'s synchronous rule, on the wake of a call that claimed the thread, which orders the write before the read: a call or a fault delivery that dequeued it from that queue under `ep.lock`, whose release after the link it acquired, or one that claimed its slot record, whose AcqRel compare-and-swap reads the record's SeqCst publish whether or not it holds `ep.lock`; and only with an unpinned waker; a placement hint (§ Wake Protocol Invariants, "Target CPU selection"). |
| **Registry** | `registry_cpu` (written once, at construction) and `registry` (its `next` and `prev` links) | The lock of `registry_cpu`'s list (§ Thread Registry): spliced in at construction and out at dealloc under it. | Every registry walk (the softlockup watchdog's, the object-teardown, hold, release and `IoPort` walks) reads the links only under that lock. |

**`sched_lock` (`core/kernel/src/sched/thread.rs`).** A per-TCB IRQ-disabling ticket `Spinlock` (the
same `crate::sync::Spinlock` as every other lock here), keyed on the TCB pointer. It is not an
atomic, but it is the serializer the entire Scheduling field group depends on; the per-TCB keying is
what collapses the positional-ownership race class — two CPUs can no longer select two different
locks for one TCB. Lock order: source IPC lock → `(*tcb).sched_lock` → per-CPU `scheduler.lock`. A
path MUST NEVER hold two different TCBs' `sched_lock`s simultaneously.

**Magic-cookie discipline.** `magic == TCB_MAGIC` MUST be read on every dereference of a TCB pointer
that crossed a CPU boundary or came from an intrusive list (run queue, IPC wait queue, sleep list,
death observer). The run-queue ops `enqueue` / `dequeue_highest` in
`core/kernel/src/sched/run_queue.rs` already do this; the same pattern applies anywhere a stale
pointer might be observed.

**`cpu_affinity` enforcement invariant.** A thread with `cpu_affinity = X` (X ≠ `AFFINITY_ANY`) MUST
NOT be linked on CPU Y's run queue, nor dispatched out of `schedule()` on CPU Y, for any Y ≠ X. The
enforcement points are:

- `select_target_cpu` + `enqueue_and_wake` (`core/kernel/src/sched/mod.rs`) honour `cpu_affinity` on
  every placement. `select_target_cpu` reads it without the thread's `sched_lock`; the link, in
  `enqueue_and_wake` and in `enqueue_ready_thread` (`sys_thread_start`), re-reads it under that lock
  and links on its CPU when it names one (`link_cpu`). A `sys_thread_set_affinity` between the
  choice and the link finds the thread not linked, so moves nothing, and the link honours it.
- `migrate_ready_thread` is the active-relocation primitive.
- `schedule()`'s outgoing-thread re-enqueue branch (`core/kernel/src/sched/mod.rs`, the `cross_cpu`
  arm) routes the requeue cross-CPU when the *outgoing* thread's affinity no longer permits the
  current CPU (affinity policy: [scheduler.md](scheduler.md#affinity)).

The dispatch-side skip loop in `schedule()` (`core/kernel/src/sched/mod.rs`, the `dequeue_highest`
Stopped/Exited skip) only filters `Stopped` / `Exited` — it does **NOT** consult `cpu_affinity` on
the *incoming* dequeued thread. A `cpu_affinity` write that lands between an `enqueue_and_wake` and
the matching `migrate_ready_thread` is therefore a window in which `schedule()` on the source CPU
can still dispatch the target locally in violation of the new affinity. `sys_thread_set_affinity`
holds the target's `sched_lock`, as the Scheduling row requires, across its write-read-and-act
sequence; `lock_raw` disables interrupts, so no local timer-driven `schedule()` runs inside it, and
a remote `schedule()` that dequeued the target before the write blocks at its dispatch flip (same
lock) and then runs it once on the source CPU, after which the outgoing-thread re-enqueue routes it
to `X`. See issue #116.

Userspace that pins a thread to one CPU then re-pins it to another (the
`affinity_migrate_ready_queued` ktest pattern) has an analogous *inter-syscall* race window that no
kernel guard closes: the target is legitimately Ready and on the source CPU's queue with a matching
`cpu_affinity` for that CPU, so a timer-driven `schedule()` between the two syscalls correctly
dispatches it locally. Tests that publish state derived from the running CPU MUST encode that state
in a non-zero form (e.g. `1u64 << cpu` rather than `cpu`) so wake primitives never reject the wake
on a stale-CPU run; otherwise a stale dispatch silently swallows the wake and the parent's wait
parks indefinitely. See issue #116.

**`context_saved` protocol (`core/kernel/src/sched/thread.rs`).** This is the load-bearing cross-CPU
synchronisation for context-switch correctness on RVWMO *and* the publication barrier protecting TCB
lifetime against `dealloc_object(Thread)`:

```
Outgoing CPU (in schedule()):
  1. context_saved.store(0, Relaxed)               // before unlock
  2. set_running(sched, next)                      // sched.current = PerCpuData::current = next
  3. sched.lock.release_lock_only()                // remote dequeue / dealloc can now observe
  3.5. if out is idle or null:
         while next.context_saved.load(Acquire) == 0 { spin_loop() }  // LOCKLESS
       else if next.context_saved.load(Acquire) == 0:                 // under next.sched_lock
         enqueue_handed_back(next): re-link it Ready (below);          // no wait
           next = idle
  4. arch::current::context::switch(&out.saved_state, &in.saved_state)
  5. context_saved.store(1, Release)               // after switch completes

Remote dequeue (after dequeue_highest returns this TCB), under step 3.5's rule:
  6. while context_saved.load(Acquire) == 0 { spin_loop() }   // out idle or null; else defer
  7. // saved_state is now safe to read on this CPU

dealloc_object(Thread) (after the Exited commit releases its locks):
  8. cpu = tcb.resident_cpu (read once under tcb.sched_lock; an Exited thread's stays put)
     while cpu.current == tcb { spin_loop() }, confirmed under cpu's sched.lock  // unconditional
  9. while context_saved.load(Acquire) == 0 { spin_loop() }    // unconditional
 10. // safe to free TCB body and kernel stack

Cross-CPU relocators (pull_unpinned_ready for the load balancer, migrate_ready_thread for
sys_thread_set_affinity), picking a Ready candidate:
 11. relocate a Ready candidate cross-CPU ONLY if context_saved.load(Acquire) == 1
     // a Ready-but-cs==0 candidate is mid-handoff (woken-while-current, still live on src); skip it
 12. // cs==1 ⇒ candidate has switched out and is current nowhere — safe to remove from src,
     // link on dst
```

Step 3.5 is the outgoing CPU's cross-CPU dispatch barrier: when this CPU is about to switch INTO
`next`, it must observe `next.context_saved == 1` from the CPU that previously ran `next`. Step 3.5
MUST run with the local `sched.lock` already released (step 3). Holding the lock across the spin
re-introduces issue #144's cross-CPU deadlock: a peer CPU's cross-CPU link (an `enqueue_and_wake`,
or its outgoing-branch re-enqueue, which links inline) targets this CPU's lock; if this CPU is
spinning on `next.context_saved` under the lock while waiting on the peer to publish, the peer
cannot reach its
own `switch()` and the cycle never breaks. Step 3.5 runs lockless on both arches.

Step 3.5 waits only when the outgoing thread is the idle thread (or absent, at the first dispatch).
A non-idle outgoing thread is itself unpublished until this CPU's step 5, and the cross-affinity arm
links a still-`current` thread (`context_saved == 0`) on another CPU's queue, so two CPUs that each
hand their outgoing thread to the other and dispatch the one handed over would each wait for a
publication only the other's `switch()` makes, forever, with interrupts masked (#529). Instead, a
CPU with a non-idle outgoing thread reads `next.context_saved` under `next.sched_lock` at the
dispatch flip; on `0` it leaves `next` `Ready`, re-links it on its own queue, where it stood
(`PerCpuScheduler::enqueue_handed_back`) and switches to idle. That is the head of its run queue, so
it keeps the round-robin turn it was dequeued in, or, for a `next` taken from the tail of the fair
queue, the first place there with the due point it had. A `next` whose level changed since the claim
links at the tail of its new level's queue instead, as the change moves a queued thread
([scheduler.md](scheduler.md) § Run Queue Structure). A displacement request that names it is
cleared with the claim (§ Wake Protocol Invariants). Idle's next pass of its loop (after its
sole-reference pass) finds the link in its masked `has_runnable` check and calls `schedule()`, which
dispatches the highest queued thread, through the wait: `next` when nothing ahead of it has arrived
meanwhile (a thread of higher priority, or, for a `next` that was not passed and is not due, a pass
into the front segment, or, for one linked at the tail of a new level, a thread queued ahead of it
there). No CPU waits on an idle thread's publication (an idle thread runs only on its own CPU), so
every wait in step 3.5 is for a CPU whose outgoing thread is non-idle, which does not wait, and
every wait ends. A `1` read at the flip stays `1` until `next` runs again: `next` is dequeued and
`current` nowhere, and only the CPU it is `current` on clears it.

The Release in step 5 pairs with the Acquire in step 6 (cross-CPU dequeue), the Acquire in step 3.5
(outgoing-CPU dispatch barrier), the Acquire in step 9 (TCB free), and the Acquire in step 11
(load-balance relocation), and the Acquire loads of the register-access gate (`with_held_frame`) and
of the release's settle check. Step 8 is the prerequisite: it reads the thread's `resident_cpu`
once, under its `sched_lock` (no writer of it runs for an `Exited` thread), and will not let the
free proceed while that CPU still names `tcb` as `current`, confirming a clear read under that CPU's
lock. A CPU other than the resident one that still names `tcb` is in the thread's switch-out window,
with `context_saved == 0` until its switch away (§ ThreadState Transitions, *Residence*, R2 and R3),
so step 9 waits for it, and no CPU makes an `Exited` thread `current` again. Step 9 also closes the
residual window step 8 cannot see: the lock release at step 3 lets a peer observe `sched.current =
next` (set at step 2) *while step 4 is still writing into `tcb.saved_state`* — a CPU that has just
switched *away* passes step 8 but its register save may still be in flight, and freeing the TCB
there lets the next allocation reuse the memory while `switch()` corrupts it. Step 9 is
unconditional; new TCBs initialise `context_saved = 1`, so the wait is bounded for threads that
never ran. The full drain protocol is specified in
[thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § `dealloc_object(Thread)` Drain
Protocol.

The same drain (step 8's `current` read of the resident CPU, under its lock, + the `cs == 1` spin of
step 9) is repeated by the address-space release (`release_space`) before it starts a `Stopped`
thread (`start_ready_to_link`). A thread that `schedule()`'s requeue diverted to `Stopped` may still
be `current` on its CPU, so the release commits `Ready` and force-links it (`enqueue_ready_thread`)
only once it is `current` on no CPU, saved (`cs == 1`) and owed no wake, checked under the thread's
`sched_lock` and its resident CPU's lock. Without the drain the thread could be force-linked on a
second CPU while still live on the first — the same cross-CPU double-dispatch class as #314/#293.
The release is specified in [thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) §
Address-Space Hold.

**Step 11 — load-balancer liveness gate (issue #314/#293).** A thread can legitimately be `Ready`
and linked on a run queue while it is *still `current`/live* on a CPU: the **wake-before-deschedule
transient**. A thread that commits `Blocked` (e.g. an `ipc_call` that registers a reply binding)
clears `context_saved = 0` and then, before it reaches its own `schedule()` to switch away, a fast
waker (e.g. the server's `ipc_reply`) runs `enqueue_and_wake`, observes `Blocked`, and links it
`Ready` on its `resident_cpu` (the CPU it is still running on, pinned because `cs == 0`; a
hard affinity naming another CPU links it there instead, § ThreadState Transitions). The
thread is now `Ready` + linked + `cs == 0` while `sched.current` on that CPU still names it. This is
harmless on its own — the owning CPU's `schedule()` re-dispatches it (the `next == current` re-mark)
or deschedules it. But a **cross-CPU relocator must NOT touch it**: `pull_unpinned_ready` (load
balancer) and `migrate_ready_thread` (`sys_thread_set_affinity`) would remove it
from the source queue and re-link it on another CPU, which then dispatches it — marking the thread
`Running` on two CPUs at once (the cross-CPU double-dispatch behind #314's torn context /
double-enqueue and #293's release-mode lost wake). Therefore both relocators gate their pick on
`context_saved == 1` (step 11). `cs == 1` is published only by `switch()` *after* the rsp/sp swap
(step 5), so a `Ready`+linked thread observed at `cs == 1` has provably switched out and is
`current` on no CPU. The gate is race-stable: the relocator reads `cs` under the source run-queue
lock it holds across the remove, and a `Ready`+queued thread cannot transition `cs` `1 → 0` without
first being dispatched (which needs that same lock). The complementary invariant — every park commit
clears `cs = 0` (folded into `commit_blocked_under_local_lock`, on top of the IPC primitives'
pre-clears) — guarantees the gate excludes *every* woken-while-current thread, not just the IPC
ones. The owning CPU's local dispatch path (`dequeue_highest`) MUST NOT adopt this gate: it is the
only path that can advance a mid-handoff thread back to `cs == 1`, so gating it would make such a
thread permanently un-dispatchable.

**`context_saved = 1` and `popfq` ordering inside `context::switch` (issue #117).** Step 5 above
hides a finer-grained ordering invariant inside the `switch()` asm itself. Both the
`context_saved = 1` publication AND the `popfq` that restores `next.saved_state.rflags` (which may
set `IF = 1`) MUST happen AFTER `mov rsp, [rsi + 8]` (the rsp swap to the next thread's kstack), not
before it. Doing either earlier opens this window:
1. `popfq` before the rsp swap re-enables interrupts while this CPU is still executing on the
   OUTGOING thread's kstack. A trap taken in that window pushes its iretq frame onto the outgoing
   kstack.
2. Publishing `current.context_saved = 1` before the rsp swap satisfies step 6's Acquire spin for
   any peer CPU that just dequeued `current`. That peer's own `switch()` then executes its own rsp
   swap onto the SAME outgoing kstack, and any push/pop the peer does collides with the iretq frame
   from (1). The collision overwrites the trap return address, so `iretq` on this CPU returns to a
   wild RIP (typically `0` because the corruption zeroes the slot). The `stress::concurrent_ipc`
   ktest surfaces this as a kernel `#PF` at `rip = 0, cr2 = 0, err = 0x10` at ~0.2 % per run on
   x86_64 TCG with the racy ordering. Keeping both the publication and `popfq` below the rsp swap
   closes the window.

**RISC-V analogue inside `arch::riscv64::context::switch` (issue #133).** The same invariant holds:
`*save_flag = 1` (the `context_saved` Release publication) MUST happen AFTER `ld sp, 0(a1)` (the sp
swap to next's kstack). Window (a) — interrupts re-enabled while still on the outgoing kstack — does
NOT apply on RISC-V because `switch()` does not restore `sstatus` and `SIE` stays masked across the
swap, so no trap iretq frame is in flight. Window (b) IS present and structurally identical to
x86_64: a peer hart that observes `context_saved == 1` and dequeues `current` will pass step 6's
Acquire spin, read `saved_state.sp` (still the OUTGOING sp because this hart has saved but not yet
swapped), and execute its own sp restore onto the same outgoing kstack. Any push/pop the peer does
then races this hart's continued use of the kstack until the `ld sp` retires. The symptom is less
visible than the x86 iretq-frame case (no trap return address to corrupt) but the shared-kstack
hazard is the same. Keeping the publication below the sp swap closes the window.

**RISC-V stack floor at the sp swap.** The S-mode trap entry checks the frame it pushes against
the hart's `PerCpuData::kernel_stack_floor`, the base of the stack it runs on
([memory-internals.md](memory-internals.md) § Kernel Stack Guards), so the floor MUST name the
stack `sp` is on whenever a trap can be taken. `switch()` loads `next.saved_state.stack_floor`
before `ld sp, 0(a1)` and stores it to the per-CPU floor immediately after: a fault on the load is
taken while sp and floor still name the outgoing stack, and the store, to the per-CPU slab, which
is never a guard, cannot fault. A floor written earlier, in Rust before the call, would leave a
window where a fault taken on the outgoing stack is compared against the incoming stack's floor
and reported as an overflow instead of as itself. x86-64 checks no floor.

**x86-64 shadow stack at the switch.** With shadow stacks on
([return-address-integrity.md](return-address-integrity.md) § x86-64 Mechanism), `switch()`
records the outgoing thread's restore-token address in `current.saved_state.ssp`, moves the
shadow-stack pointer to next's shadow stack (`rstorssp` on `next.saved_state.ssp`), leaves the
outgoing stack's restore token (`saveprevssp`) and loads `IA32_PL0_SSP` with next's
supervisor token, all before the rsp swap and so before the `context_saved = 1`
publication: a peer CPU that resumes the outgoing thread after the publication finds its
restore token in place. `switch()` then resumes next by `ret` instead of `jmp`, so the shadow
stack checks the resume address. A switch from a thread to itself (the idle-to-idle
fallback of step 3.5) leaves the shadow stack as it is, since no restore token lies below its
shadow-stack pointer.

**RISC-V shadow stack at the switch.** With shadow stacks on
([return-address-integrity.md](return-address-integrity.md) § riscv64 Mechanism), `switch()` pushes
its return address to the outgoing thread's shadow stack, records `ssp` in
`current.saved_state.ssp`, loads `next.saved_state.ssp`, and checks `next.saved_state.ra` against
the word there before it returns to it. Nothing pushes to the outgoing shadow stack after the
`context_saved = 1` publication, which follows both moves: a peer hart may run the thread, and push
to that stack, from then on, and an SSE event taken there would otherwise write it too.

Per-arch step ordering: both arches follow the textbook sequence above literally —
`sched.lock.release_lock_only()` (step 3) runs in Rust before the lockless `next.context_saved`
Acquire spin (step 3.5), which precedes `arch::current::context::switch` (step 4);
`context_saved.store(1, Release)` (step 5) lives inside the asm at the tail of step 4. Issue #144
collapsed an earlier RISC-V variant that inlined the `now_serving` lock-release advance into the asm
tail (effective sequence 1 → 2 → 4-save → 4-load → 5 → 3): that ordering forced the step 3.5 spin to
run under the local sched.lock and re-introduced the cross-CPU deadlock cycle described above.
Releasing the lock in Rust on both arches keeps step 3.5 lockless and the deadlock geometry closed.

**First-dispatch trampoline runs interrupts-masked (issue #160).** A newly created thread's initial
`saved_state` (`arch::*::context::new_state`) is restored by the first `switch()` into it. For a
**user** thread the restore target is `user_thread_trampoline`, which runs in ring 0, does the work
an interrupt's return owes (§ Return Work) and calls `return_to_user`; the user thread becomes
interruptible only at the `iretq`/`sret`, which loads the user RFLAGS/`sstatus` (IF/SPIE = 1, set by
`init_user`) from the `TrapFrame`. The kernel-side trampoline itself MUST run with interrupts
masked. The invariant: **`new_state` initialises the saved interrupt-enable bit to 0 for user
threads** (`ThreadKind::User`, the `arch::ThreadKind` argument its callers pass: `rflags = 0x002` on
x86_64; RISC-V leaves `sstatus` untouched so `SIE` stays masked across the swap). If the trampoline
runs with IF = 1, a timer can preempt it deep on the kstack between the `switch()` `popfq` and the
`iretq`; the preempted thread is re-enqueued and later resumed through the scheduler, and the
convoluted resume corrupts a kernel return address, faulting at `RIP = 0` (`#PF`, `cs = 0x8`). **An
idle thread takes the other arm** (`ThreadKind::Idle`) — it has no trampoline and never `iretq`s to
user, so `new_state` keeps IF = 1 for it (`rflags = 0x200`) so the idle loop can wake from `hlt` or
`mwait`; RISC-V idle instead calls `interrupts::enable()` in its entry. The reaper
(`ThreadKind::Kernel`) has no trampoline either and starts masked, as it runs (§ Reaper Thread).
This mirrors the #117 invariant (interrupts must not be live on a kstack a thread does not
exclusively own) but on the *first-run* path rather than the steady-state switch.

---

## Per-CPU Current Thread

Each CPU names the thread it runs in two places. Its scheduler's `current`
(`PerCpuScheduler::current`) is the one other CPUs read: the teardown scan of § Cross-CPU TCB
Ownership, the address-space hold and release, the watchdogs. Its `PerCpuData::current` is the one
the CPU's own code reads: `percpu::current_thread` is one load relative to the per-CPU pointer, at
`gs:[104]` on x86-64 and `104(tp)` on riscv64 (`PERCPU_CURRENT_OFFSET`). `syscall::current_tcb`, the
lock-holder stamps (`holder_info`), `running_thread_stopped`, and the self-teardown checks of
`stop_thread`, `defer_self_teardown` and `mark_bound_batch` read it.

Rules:

1. Only the CPU itself writes its `PerCpuData::current`, and always beside its scheduler's
   `current`. After boot the one writer is `sched::set_running`, which stores the scheduler's
   `current` and then `PerCpuData::current` with interrupts disabled: under the CPU's
   `scheduler.lock` at `schedule()`'s dispatch and at its fall back to the idle thread, and at
   `sched::enter`'s dispatch of init, after it disables interrupts. `sched::init` writes both
   for each CPU's idle thread (`percpu::init_current_thread`): an AP's before the AP runs kernel
   code, and the boot CPU's while its `timer_tick` returns at the boot gate (§ BSP Boot
   Transient). No code of the CPU that reads either runs between the two stores, so both name the
   same thread whenever the CPU's own code reads either.
2. The stores precede `release_lock_only` and `switch()`, as the `context_saved` protocol of
   § Cross-CPU TCB Ownership requires of the scheduler's `current`. The rest of `schedule()`, which
   runs on the outgoing thread's stack after them, reads neither.
3. The read needs no guard against preemption. A thread preempted after the load and resumed on
   another CPU still holds its own TCB, and its next read on that CPU finds itself, since the
   resuming CPU's dispatch stored it before switching to it.
4. The field is an `AtomicPtr` accessed `Relaxed`: its CPU is its only reader and writer, and
   program order orders those accesses. A cross-CPU reader reads the scheduler's `current`
   instead, under the rules that field carries.

The same per-CPU pointer reaches the CPU's other own state in one load: `PerCpuData::this`
(`percpu::this_cpu`, offset 96) is the address of the CPU's own entry, through which the
preemption count, the stack floor, the guard epoch and the flush counters are reached;
`PerCpuData::scheduler` (offset 88) is its scheduler; and `PerCpuData::diag` (offset 112) is its
`CpuDiag` breadcrumb record (`sched::this_cpu_diag`). `percpu::init_storage` writes all three
before any CPU installs its per-CPU pointer. A read of another CPU's entry indexes the slab
(`percpu::per_cpu_ptr`, `sched::scheduler_for`, `sched::cpu_diag`).

## Return Work

Every return to user mode owes some work only now and then: the stopped check of a thread a commit
marked `Exited`, the sole-reference pass, the delivery of a pending run-limit fault, the delivery of
a pending upcall, the application of a changed counter-read grant, and the wake preemption. Each
CPU's `PerCpuData::return_work` word holds one bit per kind (`percpu::return_work`), and a return
tests the bits it handles with one load, relative to the per-CPU pointer (`gs:[120]` on x86-64,
`120(tp)` on riscv64, `PERCPU_RETURN_WORK_OFFSET`), and one branch. Only a set bit takes the
return's out-of-line path, which clears the bits it handles with an Acquire `fetch_and`
(`percpu::take_return_work`) and then runs every check of that return in full, each deciding from
its own state as it did before the word existed. A bit says only that a check may find work.

| Bit | Producer | CPU it posts |
|---|---|---|
| `STOPPED` | `commit_resident` committing `Exited` (behind `commit_exited`, `commit_cancelling_park`, and `exit_current` for the thread's own exit), for a thread `current` on its resident CPU, and its fallback `commit_all_locks`, for a thread `current` on any CPU; a continued call (a `SYS_MEMORY_ZERO`, `SYS_MEMORY_WRITE` or `SYS_MEMORY_COPY`, a mapping call, or a `SYS_CAP_DELETE`) with its caller marked to leave its CPU (`syscall::long_call::stops_after_batch`, below) | the resident CPU, found under its lock (`exit_current`: its own CPU), or for the fallback each CPU found under every CPU lock; its own |
| `SOLE_REF` | a decrement that marks the sole-reference table or fires its observers (`KernelObjectHeader::dec_ref`), a drain pass that leaves work, and the timer tick of a CPU that runs a thread while the table has work (`sched::timer_tick`) | its own |
| `UPCALL_SYSCALL`, `UPCALL_ANY` | `ipc::upcall::post` for a `Running` target; `schedule()`'s dispatch of a thread with an upcall pending | the target's `resident_cpu`; the dispatching CPU |
| `RUN_LIMIT` | the timer tick that brings its current thread's run-limit count to the limit (`sched::run_limit::tick`); `schedule()`'s switch to a thread with a run-limit fault pending, after its `context_saved` Acquire (`sched::run_limit::follow_to_cpu`; [scheduler.md](scheduler.md#run-limit) § Run Limit) | its own; the switching CPU |
| `PMU_GRANT` | `SYS_PMU_BIND` of a `Running` thread, under its `sched_lock` (`perfmon::bind`; [perfmon.md](perfmon.md) § The grant) | the target's `resident_cpu`, its own included |
| `LEVEL` | `SYS_THREAD_SET_PRIORITY` of a thread `current` on its resident CPU or in that CPU's switch-out window, under its `sched_lock` and the CPU's lock (`sched::set_priority`) | the target's `resident_cpu`, its own included |
| `PREEMPT` | a run-queue link, or a priority change's move (`relink`), that leaves a queued thread outranking the running one; a displacement request of a home pass, of a pull that keeps a pass, or of a tick that finds a tail thread due or a passed one waiting past the running thread's quantum (`request_displacement`); a tick that expires the running thread's slice in a preemption-disabled window with a thread queued in its run queue or a higher one, for a fair thread any fair thread (`owe_expired_slice`); a selection of the running thread again that leaves its request or owed slice standing (`fair::settle_reselected`); the wake IPI's handler; a preemption, displacement or owed slice the boot transient or a preemption-disabled window declined | the linked CPU; the CPU running the thread; the IPI's target; its own |

The return points and the bits they handle:

- A syscall's return (`syscall::finish_syscall`): every bit (`AT_SYSCALL`). Its out-of-line path
  runs the stopped check, the sole-reference pass, the stopped check again, the counter-read grant,
  the running thread's changed priority (`sched::apply_changed_level`), the delivery of a pending
  run-limit fault, the syscall delivery point, and the preemption decision, which a taken `STOPPED`
  precedes with a reschedule of a live caller marked to leave its CPU (`sched::leave_if_marked`). A
  restarted syscall is no delivery point, so the run-limit and upcall bits it took are posted again
  for the re-execution's return. A continued one is: its frame names the syscall instruction and the
  rest of the call ([syscalls.md](syscalls.md) § Continued Syscalls), so a handler that resumes the
  thread resumes the call.
- The return from an interrupt taken in user mode (`sched::interrupt_return_work`): `SOLE_REF`,
  `RUN_LIMIT`, `UPCALL_ANY`, `PMU_GRANT`, `LEVEL` and `PREEMPT` (`AT_INTERRUPT`): the counter-read
  grant, the running thread's changed priority, the sole-reference pass, the delivery of a pending
  run-limit fault, the interrupt delivery point and the preemption decision. `STOPPED` and
  `UPCALL_SYSCALL` stay set for the thread's next syscall.
- The return from an exception taken in user mode (`sched::exception_return_work`): `PMU_GRANT`,
  `LEVEL` and `PREEMPT` (`AT_EXCEPTION`): the counter-read grant, the running thread's changed
  priority and the preemption decision, and the interrupt return's work after a reschedule.
- A user thread's first entry to user mode (`sched::user_thread_trampoline`): the interrupt return's
  bits and checks, with the frame its first registers were written to. A thread can be posted an
  upcall, or change its priority, between its start and its first dispatch, whose dispatch posts the
  bit like any other's.

Eight syscalls read the word before their return: `SYS_MEMORY_ZERO`, `SYS_MEMORY_WRITE` and
`SYS_MEMORY_COPY`, whose length the caller chooses, `SYS_MEM_MAP`, `SYS_MEM_UNMAP`,
`SYS_MEM_PROTECT` and `SYS_MMIO_MAP`, whose pages it names, and `SYS_CAP_DELETE`, whose work grows
with what others attached to the object, make the one-load test between two of their batches (for a
mapping call, its 2 MiB pieces; for a delete, the steps of a teardown and the batches of its wakes),
after an interrupt window, and end the entry as a continuation ([syscalls.md](syscalls.md) §
Continued Syscalls), when `STOPPED`, `UPCALL_SYSCALL`, `UPCALL_ANY`, `RUN_LIMIT` or `LEVEL` is set,
or when `PREEMPT` is set and `PerCpuScheduler::outranked`, `PerCpuScheduler::owes_displacement` or
`PerCpuScheduler::slice_owed` holds, the tests the preemption decision makes (a queued thread
outranks the caller, a displacement request names it, or it owes a slice that expired in a window;
[scheduler.md](scheduler.md) § Wake Preemption, § Kernel-Mode Preemption Points): a riscv64
shootdown IPI posts `PREEMPT` too, and ends no call (`syscall::long_call::stops_after_batch`;
[syscalls.md](syscalls.md) § `SYS_MEMORY_ZERO` (79), § `SYS_MEMORY_WRITE` (83), § `SYS_MEMORY_COPY`
(84), § Continued Syscalls). They also end it when the caller is marked to leave its CPU
(`sched::current_leaves_cpu`, the test the tick makes: `Stopped`, held, or moved by its hard
affinity), which posts no bit, and then post `STOPPED` themselves, whatever else ends the call, so
the syscall's return reschedules the caller (`sched::leave_if_marked`) and the exit, hold or move
completes there rather than at the caller's next tick. They clear nothing, so the syscall's return
that follows takes the bits and runs their checks.

Rules:

1. A producer makes its work visible, then sets the bit with a Release `fetch_or`
   (`percpu::post_return_work`, `percpu::post_return_work_to`); the take is an Acquire
   `fetch_and`, so a check after a take that saw the bit sees the work. The one-load test is a
   plain load of the aligned word: a bit it misses was set after it, and stays for a later return,
   as a state probe that lagged the store did before.
2. Only the CPU itself clears its bits, and only at a return to user mode, before the checks; a bit
   set after the take stays for the next return. A check that leaves its work (a pass the budget
   cut, a declined preemption) posts its bit again, and the path does not loop on it, so one return
   does one round of each check. An interrupt taken inside a check (the sole-reference pass can run
   a dealloc cascade, which opens interrupt windows) posts its bits after the take, so they too stay
   for the next return. A syscall's return whose stopped check schedules the thread away posts again
   the `SOLE_REF` bit it took: the pass did not run for the stopped thread, so the CPU's next return
   owes it.
3. A reschedule inside the path can land the thread on another CPU. The path then takes that CPU's
   bits and runs again while one is set (`sched::run_return_work`). The kinds that belong to the
   thread rather than to a CPU follow it there: the dispatch posts a pending upcall, the switch to
   the thread a pending run-limit fault, and an `Exited` thread is never dispatched again.
4.  An `Exited` commit posts `STOPPED` under the thread's `sched_lock` and its resident CPU's lock,
   by the commit that found the thread `current` there, to that CPU (a store's post and
   `exit_current`'s are its own CPU's, for its own caller). That is the one CPU that can return the
   thread to user mode: a CPU that claimed it in its voluntary-block window, or that it left by a
   cross-affinity requeue, has it `current` only until its own switch away,
   which never returns to user mode (§ ThreadState Transitions, *Residence*, R2), and no CPU makes
   an `Exited` thread `current` again. The fallback of a commit that found the thread linked off its
   resident CPU (`commit_all_locks`) posts under every CPU lock to every CPU that has it `current`.
5. An upcall's post and the dispatch flip both hold the target's `sched_lock`. The post finds the
   thread `Running`, and posts the CPU the dispatch wrote in `resident_cpu` under that lock, or
   finds it not `Running`, and the later dispatch reads the pending upcall under the lock: the
   dispatch flip, or the `next == current` re-mark of a thread re-selected while still `current`
   (`sched::mark_dispatched`). A post to a `Running` thread that leaves the CPU before the return
   leaves a bit the next thread's return clears in vain, and the thread's own dispatch posts again.
6. A link, and a priority change's move between one CPU's queues (`PerCpuScheduler::relink`),
   posts `PREEMPT` when it leaves `non_empty & outranking` nonzero, under the linked CPU's
   `scheduler.lock`. For a link the CPU makes itself that test is exact. A link another CPU makes
   can read `outranking` before a dispatch on the linked CPU rewrites it, since the dispatch stores
   `outranking` with the level at its flip, without that lock; every such link is followed by a wake
   IPI, or, when it cleared the CPU's idle wake flag, precedes the idle loop's dispatch (§ Wake
   Protocol Invariants, invariant 4), and the IPI's handler posts `PREEMPT` on arrival, so the
   return after it takes the full decision with the link visible, as the IPI's return did when the
   test ran at every return.
7. A sole-reference mark posts its own CPU's bit, a pass that leaves work posts the bit of the CPU
   that made it, and the timer tick of each CPU that runs a thread posts its own bit while the
   table has work. Every mark and every leftover is therefore drained by a later return or the idle
   loop of the CPU that made it, or by the next return to user mode of any CPU whose tick posted its
   bit meanwhile: within a tick while any CPU runs user code, and before the CPU that made the mark
   halts; when every CPU is in the kernel across a tick, at the first such return or idle pass after
   it, the bound capability-internals.md § Sole-Reference Observers states.
8. A bind's store of the reader flag and its post both hold the target's `sched_lock`, as an
   upcall's post does (rule 5): the bind finds the thread `Running` and posts the CPU in
   `resident_cpu`, or finds it not `Running`, and the later dispatch (`sched::mark_dispatched`,
   the flip and the re-mark alike), on a CPU whose `armed` word (`perfmon::armed`) is set,
   reads the new flag under the lock and applies it (`perfmon::switch_in`). The grant belongs to
   the thread, not the CPU, so the bit does not follow a reschedule: the dispatch on the new CPU
   applies the flag. A bit left for a thread that has since left the CPU applies the next thread's
   own flag, which changes nothing.

---

## Wake Protocol Invariants

Producer side (`enqueue_and_wake`, `core/kernel/src/sched/mod.rs`):

```
1. Acquire (*tcb).sched_lock (the Scheduling-group serializer; outer).
2. Read tcb.state under sched_lock and classify:
   - Running  → set wake_pending = true; clear wake_in_flight; release
                sched_lock; RETURN (coalesce; the wake-before-park net —
                commit_blocked refuses to park and the resume path delivers
                the already-deposited payload).
   - Ready    → ipc_state = None, blocked_on_object = null; clear
                wake_in_flight; release sched_lock; RETURN (coalesce; already
                linked, a same-event duplicate — do NOT set wake_pending).
   - Stopped  → as Ready (a hold stopped it; linking would run
                a held thread; the binding of a claimed park whose
                cancel lost the claim is this wake's to clear).
   - Exited   → ipc_state = None, blocked_on_object = null; release
                sched_lock; clear wake_in_flight; RETURN (a concurrent
                dealloc won; linking would re-introduce a freed TCB).
   - Blocked/Created → fall through to the link path.
   Only the Exited arm clears wake_in_flight after releasing sched_lock: the
   pin alone holds retype_free there, so its clear is the waker's last touch
   of the TCB, and an Exited thread is never claimed again. On every other
   arm the clear precedes the release, because once the lock drops the
   thread can park again and a later claim re-pin it, which a delayed clear
   would erase; no such thread can be freed before an Exited commit takes
   the lock.
3. Acquire target scheduler.lock UNDER sched_lock (inner).
4. Set tcb.state = Ready, ipc_state = None, blocked_on_object = null,
   wake_pending = false; read priority under the held sched_lock (so a
   concurrent sys_thread_set_priority, which writes it under the same lock,
   serialises against the link).
5. Enqueue tcb in target's run queue for its priority; the enqueue reports
   whether it created the link (false = the release-mode single-link skip).
   (Inside enqueue: non_empty.fetch_or(1 << queue_index(prio), Release);
   queued_on = prio.)
5a. iff the link was created: resident_cpu = target_cpu. resident_cpu is
   retargeted only by the writer that actually created the link, under the
   same sched_lock → run-queue lock pair, so on a release skip the field
   keeps naming the surviving link's CPU (#359) and the resident_cpu-keyed
   consumers (select_target_cpu's save-window pinning and sticky routing,
   the load balancer) stay coherent with the queue that actually holds the
   thread.
6. Clear wake_in_flight (so a waiting dealloc_object(Thread) may proceed).
7. Release target scheduler.lock (inner), then (*tcb).sched_lock (outer).
8. iff target_cpu is another CPU: wake_idle_cpu(target_cpu)  →  clears the
   target's idle wake flag, or sends the wakeup IPI when the flag was clear
   (invariant 4). NEVER under sched_lock. A link on the waker's own CPU
   wakes no CPU: the thread runs at this CPU's next schedule().
```

The producer-side `state`/`ipc_state`/`blocked_on_object` writes belong to `enqueue_and_wake`
(performed under `sched_lock`; the link path also holds the run-queue lock) — wake primitives MUST
NOT do them under the source IPC lock. The live/not-live classification at step 2 is the "enqueue
requires not-live" gate; it is mutually exclusive with `schedule()`'s `Ready→Running` dispatch flip
and `commit_blocked`'s `Running→Blocked` commit because all three contend for the same per-TCB
`sched_lock`. See Lock Hierarchy rules 8 and 9.

**The direct switch.** A pass made by a waker that blocks in the same syscall on the CPU k it
runs on (`WakeHint::Sync`, `WakeLink::Front` on k: a call that binds a parked receiver, and a
`SYS_IPC_REPLY_RECV` whose receive parks) is reserved for the waker's dispatch instead of linked
(`sched::wake_passing`, then `sched::schedule_passing`, `core/kernel/src/sched/mod.rs`). The two
paths, the link with `schedule()` and the direct switch, run the CPU's threads in the same order.

- **The reservation.** `wake_passing` runs producer steps 1 and 2. When the CPU `locked_link_cpu`
  reads under `sched_lock` is k and the level it reads there is fair (`links_front_here`: the
  link would be in k's front segment), it makes step 4's writes, counts the wake's move
  (`count_wake_move`; a wake on the waker's own CPU makes no remote or idle count), sets
  `resident_cpu` to k, and releases `sched_lock` with the `wake_in_flight` pin still held. It
  takes no run-queue lock and links nothing, so no load count rises. Any other wake is
  `enqueue_and_wake_at`'s. The caller makes the reservation before it drops its pin on the
  source, so the binding is cleared under that pin as the link path clears it, and passes it to
  `schedule_passing` before any return to user mode, with interrupts disabled throughout: no
  interrupt window opens between the two. The call's pin release between them is a decrement
  alone (`cap::object::LastRef::release`); when it drops the endpoint's last reference, whose
  teardown opens interrupt windows (`dealloc_object`), the call settles the reservation by link
  first (`sched::link_passed_now`, the selection's fallback link), then runs the teardown, then
  yields by `schedule()`, the link path's order (`syscall::ipc::finish_call`, host-tested).
  `SYS_IPC_REPLY_RECV` drops its pin before its wake.
- **The selection.** `schedule_passing` is `schedule()` with `Requeue::IfRunnable`. Under k's
  run-queue lock, after the outgoing requeue and before each dequeue of the skip loop, it reads
  `PerCpuScheduler::pass_runs_next`: no RT queue is non-empty, the fair queue holds no pass and
  no thread that gave way and is due, and no thread at its tail is due ([scheduler.md](scheduler.md)
  § Run Queue Structure, "The due point"). That is exactly when a pass linked at that point would be
  the thread dequeued next; the host test of `run_queue` checks it against the link and the dequeue
  over every queue state of up to three steps. When it holds, the selection takes the reserved
  thread with no link and no dequeue, and leaves the load count, `non_empty` and the ends of the
  queue's parts as the link and the dequeue would, but that a thread which gave way and is due
  counts as a pass only from a link. When it fails, the selection is the link path's, and the
  reserved thread is linked as a wake made then links it (`link_passed`) after the selection
  releases its locks and before the selected thread's flip; on the `next == current` path, before
  the caller's interrupt state is restored. A link made after the dequeue rather than before it
  gives the same order, the head link of a deferred dispatch included (host-tested).
- **The flip.** The dispatch flip of a reserved thread takes its `sched_lock` and dispatches it when
  it is still `Ready` and `links_front_here` still holds; one whose registers a non-idle outgoing
  thread may not wait for is handed back to the head of k's fair queue, or, its level changed since
  the reservation, to the tail of its new level's (`PerCpuScheduler::enqueue_handed_back`), as the
  deferred dispatch hands back a dequeued thread. A thread that a priority or affinity write, a hold
  or an exit has reached since the reservation is linked as a wake made then links it
  (`link_passed_held`: the front segment on k, the tail of its level's queue on the CPU its affinity
  names, or nowhere for a `Stopped` or `Exited` thread), and k then claims its idle thread before
  that `sched_lock` is released, as the flip claims it for a dequeued thread it refuses. The thread
  is never `Ready` on no queue once its `sched_lock` is released, and idle's own `schedule()` finds
  what is queued at once. A re-selection is not made in idle's place: it could select the outgoing
  thread, whose `next == current` path this `schedule()` has left.
- **The window.** Between the reservation and the flip the thread is `Ready` and on no queue.
  `sys_thread_set_priority` and `sys_thread_set_affinity` write their fields under its `sched_lock`,
  find it on no queue (`change_level`, `migrate_ready_thread`), and leave it to the reader under
  that lock that comes next, the flip or `link_passed`. An address-space hold commits `Stopped`
  under `sched_lock` and the resident CPU's lock, which the flip and the link read. A dealloc waits
  on the pin. The pin is released once the thread is current or linked, under its `sched_lock`; for
  an `Exited` thread, after the unlock, as step 2's Exited arm releases it.
- **The lock order.** The reservation takes the woken thread's `sched_lock` alone. The selection
  holds the outgoing thread's `sched_lock` and k's run-queue lock and takes no other
  `sched_lock` (rule 4), so it reads no field of the reserved thread but through the queue
  predicate. The flip and the fallback link take the reserved thread's `sched_lock` with no lock
  held, then one run-queue lock under it, the order of rule 1.
- **Reschedules, return work and the turn.** A reschedule a wake posts on k is an RT thread
  linked there, which the predicate reads under k's run-queue lock; one posted after the selection
  preempts the reserved thread at its return to user mode, as it preempts a linked pass after its
  dequeue. Return work runs at the dispatched thread's return to user mode on both paths, and
  neither runs it before the switch. The reserved thread runs on the turn its caller lent, as a
  front-segment pass does: neither the reservation nor the switch starts a turn.

**The home pass.** A reply's wake of a fair caller whose hard affinity names a CPU b other than the
waker's CPU k, with a hint other than `WakeHint::None`, targets b with `WakeLink::Home`
(`select_reply_target`, from `wake_replied` and `wake_replied_passing`, the reply to a fault
included). `enqueue_and_wake_at` links it through `wake_linking`'s home copy, which runs producer
steps 1 to 5 as a tail wake does: `link_woken` links it last of the passes in b's front segment
(`WakeTarget::link_on` keeps the home link only on b, so a hard affinity read under `sched_lock`
that names a third CPU links it at the tail there, through `link_woken_fair_tail`, and
`enqueue_woken_off_fair_tail` links a level read as RT at the tail), starts no turn, and, under b's
run-queue lock and only when the link was made at a fair level, records b's displacement request
(`PerCpuScheduler::request_displacement`): the thread b's `current` names, unless that is b's idle
thread, with `PREEMPT` posted Release after it. A caller that is itself b's `current`, the reply
having come inside its block window, is linked at the head of b's fair queue instead
(`enqueue_woken_off_fair_tail`), where b's `schedule()` re-selects it, and no request is made, since
the thread it would name is the caller. The wake IPI follows as for any remote link. A request made
before it still stands then (`fair::settle_reselected`). `set_running` clears the request under b's
lock, before it names a new `current`, so a request names b's running thread or none. A deferred
dispatch (step 3.5 of § Cross-CPU TCB Ownership) hands back a thread b's `schedule()` made current
(`PerCpuScheduler::enqueue_handed_back`), and names idle in its place, under one hold of b's lock:
the thread returns to where it stood, or, its level changed since the claim, to the tail of its new
level's queue, and a request made in the window between the claim and the hand-back, which named
that thread, is cleared with the claim. The caller passed home in the window so waits behind the
thread only when that was itself passed or is due (host-tested). b's return to user mode takes the
request (`displace` swapped to null, after the Acquire take of the return-work word) when no queued
thread outranks the running one, and displaces that thread with `schedule(Requeue::Displaced)` only
when the request names it and its recorded level is fair ([scheduler.md](scheduler.md) § Wake
Preemption). A hold, an exit or an affinity change of the displaced thread is handled by
`schedule()`'s outgoing requeue as for any requeue: `Requeue::Displaced` links only a thread that
requeue would link, on this CPU in the front segment behind the passes there
(`PerCpuScheduler::enqueue_displaced`), and a move its affinity makes at the tail of the CPU it
names. A request the caller's link found b idle for is not made: the idle loop dispatches the
caller.

### Target CPU selection (`select_target_cpu`)

A plain wake resolves `enqueue_and_wake`'s `target_cpu` via `select_target_cpu(tcb)`; a call, a
reply and a fault delivery resolve a `WakeTarget`, a CPU and the end of its queue to link at
(`WakeLink::Tail`, `WakeLink::Front`, or `WakeLink::Home` for a reply), via `select_wake_target(tcb,
exclude, hint)` (`select_reply_target` for a reply), and link it with `enqueue_and_wake_at`.
`place_wake` decides both. The selection policy is, in priority order: (1) hard affinity
(`cpu_affinity != AFFINITY_ANY`), at the tail of that CPU unless the pass below takes it there, (P)
the pass, (2) save-window pinning to `resident_cpu` while `context_saved == 0` (closes the cross-CPU
`schedule()` spin against the source CPU's in-flight save), (3) for a `WakeHint::Sync` wake, the
waker's CPU, under the guard below, then, for a woken thread at an RT level, the RT rule below,
which places it on its preferred CPU when it runs there at once and otherwise on the CPU of the
lowest rank, (4) sticky `resident_cpu` when its load is 0 (it idles), or when the `min_load` of the
waker CPU's scan window is not 0 (no CPU of the window idles) and its load is within
`LOAD_BALANCE_IMBALANCE_THRESHOLD` of it (`keeps_preferred`), and (5) the least-loaded CPU of that
window, an idle one whenever one is, a tie going to the CPU with the fewest busy SMT siblings, then
to a CPU of the NUMA node of `resident_cpu`, then the first read (`least_loaded_cpu`;
[scheduler.md](scheduler.md) § SMT Awareness, § NUMA Awareness). A thread never dispatched
(`ThreadControlBlock::dispatched` clear) reads no node, its `resident_cpu` being the 0 it was
created with, by whatever path it starts. The window is every CPU in index order in a boot of up to
`CPU_SCAN_WINDOW` (128) CPUs, so a tie goes to the lowest index there, and 128 CPUs from the waker
CPU's `wake_cursor` in a larger boot, which each scan moves past its window (`sched::wake_window`;
[scheduler.md](scheduler.md) § Load Balancing, "Scan windows"). Hard affinity overrides the pin, so
an in-window wake of a thread whose affinity names another CPU links it there while it is still
`current` on the CPU it parks on; that CPU's `schedule()` leaves it to the CPU that claims it (§
ThreadState Transitions, "Hard-affinity wake in the voluntary-block window"). The
`LOAD_BALANCE_IMBALANCE_THRESHOLD` knob is shared with `try_pull_balance`, a busy CPU's pull
([scheduler.md](scheduler.md) § Load Balancing), so the wake-side stickiness and the busy-CPU pull's
imbalance test agree on what counts as "real" load asymmetry while every CPU of the window is busy.
While one idles, rule 4 keeps a busy preferred CPU for no thread: the thread goes to an idle CPU,
where it runs at once, rather than queued behind a running thread until that CPU's idle push
(`try_push_to_idle`) moves it a tick or more later ([scheduler.md](scheduler.md) § Thread
Assignment). That push still moves a thread the stickiness left queued behind a running one while no
CPU idled, once that backlog has stood for a tick without a break and a CPU idles.

**The pass (rule P).** A wake of a fair thread (`sched::is_fair_level` of its `priority`) with a
hint other than `WakeHint::None` passes the thread when it does not outrank the waker and the
waker's CPU k is eligible (`passes`: below `CPU_COUNT` and not the excluded CPU): the target is k
with `WakeLink::Front`, ahead of the save-window pin and every later rule. A thread whose hard
affinity names k passes too; one whose affinity names another CPU goes there at the tail, unless the
wake is a reply that passes it home there (§ Wake Protocol Invariants, "The home pass").
`enqueue_and_wake_at` links a `Front` target last of the passes in the front segment of k's fair
queue (`PerCpuScheduler::enqueue_woken`, `QueueEnd::Pass`; [scheduler.md](scheduler.md) § Run Queue
Structure), behind the threads passed there before it and ahead of every thread that gave way and is
not due, or is linked at the tail, when the CPU it links on is still k (`WakeTarget::link_on`: a
hard affinity read under `sched_lock` that sends it elsewhere links it at the tail there) and the
level it reads under `sched_lock` is still fair. On a `Sync` wake the waker blocks in the same
syscall, so k dispatches the thread next unless RT work is queued there; on a `WakerRuns` wake the
server runs on, and k dispatches the thread when the server blocks, yields or expires; a `Sync` pass
on the waker's CPU is reserved for the waker's dispatch and switched to directly when it would be
dispatched next (§ Wake Protocol Invariants, "The direct switch"). A `Sync` pass counts as a
synchronous wake placed on the waker's CPU (`SyncDecision::WakersCpu`). The pass ignores the
save-window pin: a thread still saving on its previous CPU is linked on k, whose dispatch waits on
the save as any dispatch does, rather than at the tail of its previous CPU behind that CPU's running
thread. It reads only the waker's CPU index and the two ranks, so a passed wake reads no queue. Only
a wake whose waker the scheduler knows runs a call, a reply or a fault delivery passes; every other
wake passes `WakeHint::None` and links at the tail. The bound the pass gives, and the turn it runs
on, are [scheduler.md](scheduler.md) § Service Call Latency's.

**The synchronous wake (rule 3).** A wake passes `WakeHint::Sync` only when its waker is the
thread running on this CPU, its park committed in the same syscall, and its `schedule()` follows
before any return to user mode: the call rendezvous (`sys_ipc_call` after `endpoint_call`) and
the fault delivery (`ipc::fault`'s `deliver_once`), each when `CallRendezvous::Bound` carries
`hint: Sync`, which `endpoint_call` sets only on `ParkCommit::Committed`, and the reply of a
`SYS_IPC_REPLY_RECV` whose receive parked (`sys_ipc_reply_recv`'s deferred wake, when
`receive_on` returns `Received::Parked`, which `endpoint_recv` reports only for a committed park).
A refused park of a call passes `WakeHint::None`: its waker runs on, and a recipient left queued
behind it would wait out its slice while another CPU idles. Under `Sync`, a woken thread the pass
did not take, an RT thread whenever k is eligible, is placed on k when k is eligible and the guard
holds:

- **k queues no thread but its idle thread** (`PerCpuScheduler::has_queued_thread` is false). An
  RT recipient is not placed ahead of a lower RT or fair thread queued on k: that thread would
  wait behind it while the recipient's own CPU idles, and one pinned to k has no pull
  to bound the wait.
-  **The woken thread does not outrank the waker** (`run_queue::outranks` on the two `priority`
  values: one run queue above the other), **or its latest receive was a `SYS_IPC_REPLY_RECV`'s and
  the waker can leave k** (the waker's `cpu_affinity` `AFFINITY_ANY`,
  `WakerMobility` through `WakeView::waker_can_move`, read only when the woken thread outranks the
  waker; then `serves_reply_recv`, read only when, in addition, the waker can move). A fair waker's
  reply wake returns it to k, by its affinity or its sticky `resident_cpu`; a recipient that
  outranks it and serves a backlog without parking would hold it off past any slice, since slice
  expiry never hands the CPU to a lower RT level or from an RT thread to a fair one
  ([scheduler.md](scheduler.md) § Time Slice Policy). An RT waker's plain reply wake goes by rank
  (the RT rule, below): it leaves k when the recipient runs there at the waker's level or above. At
  or below the waker, the recipient is preempted by the reply wake or shares k with the waker within
  one slice; at the waker's level, a recipient serving a backlog without parking holds a fair
  waker's `SYS_IPC_REPLY` wake that long, sends an RT waker's to another CPU, and holds an unpinned
  caller's `SYS_IPC_REPLY_RECV` wake only while it runs on (below). That is why the second branch
  admits a recipient that outranks the waker: a `SYS_IPC_REPLY_RECV` wakes its caller after its
  receive, with `Sync` when the receive parks, onto k with the server gone, and with `WakerRuns`
  when it runs on, which `wake_replied` places with k excluded when the server outranks an RT caller
  (below), and which passes a fair caller behind the server, as it would on any CPU the server ran
  on. A waker that cannot leave k is not admitted: one with hard affinity, which rule 1 returns to
  k ahead of any exclusion, so that it would wait behind a recipient serving a backlog there. When
  the recipient outranks such a waker, the other rules place it with k excluded, as
  `select_target_cpu_excluding` excludes a CPU, the RT rule's preferred pick included, so the
  recipient's preferred CPU being k (where it last ran beside an unpinned caller) does not return it
  there. A thread in a fault delivery is a waker like any other: its handler's reply wakes it as a
  caller's, a `SYS_IPC_REPLY_RECV`'s after its receive, and only a refused `FAULT_REPLY_REDIRECT`
  wakes it inside the reply, with `WakeHint::None`, as a failed transfer wakes a caller
  (`finish_reply`). The waker's `cpu_affinity` is read without a lock,
  as a placement hint, as the woken
  thread's is; an affinity change racing the call misjudges one placement, which the pull bounds.
  The bit is the recipient's own prediction of how it replies, written by the thread itself
  (`receive_on`, Relaxed) before its receive can link it on the recv queue or publish it in its
  CPU's parked-receiver slot: true from `sys_ipc_reply_recv`, false from `sys_ipc_recv`. The call
  that wakes it claimed it, which orders the write before the guard's Relaxed read: a dequeue under
  `ep.lock`, whose release after the link the dequeue acquired, or a claim of its slot record, an
  AcqRel compare-and-swap that reads the record's SeqCst publish, with or without `ep.lock`. A
  recipient that received through `SYS_IPC_REPLY_RECV` and answers with `SYS_IPC_REPLY` after all
  wakes that caller as any plain reply does, with `WakerRuns`: a fair caller is passed on k, an RT
  caller it outranks goes to the other rules with k excluded, and any other RT caller by the RT rule
  ([scheduler.md](scheduler.md) § Thread Assignment). On the `Sync` wake of a `SYS_IPC_REPLY_RECV`
  whose receive parked, the woken thread is the caller and the bit its own latest receive's; the
  waker, parked in a receive, awaits no reply wake that the woken thread could hold off on k, so the
  bit decides nothing the rank check protects there.

**The waker that runs on.** A reply after which the server runs on passes `WakeHint::WakerRuns`: a
`SYS_IPC_REPLY`, the reply of a `SYS_IPC_REPLY_RECV` whose receive did not park (it bound a queued
caller, a try-once found none, its park was refused, or it failed), each of them to a fault-blocked
thread as to a caller. Its CPU k is busy whatever its load reads. A reply whose caller's turn ran
out during the request passes `WakeHint::None` instead (`turn::Returned::RanOut`), so the caller
goes to the tail with a fresh turn ([scheduler.md](scheduler.md) § Time Slice Policy). A fair caller
is passed on k (rule P), whatever the server's class, and runs when the server blocks, or, when the
server is fair, once it has run its quantum ([scheduler.md](scheduler.md) § Timer-Driven
Preemption): it waits in the front segment. While a fair server serves its backlog on the turns of
the callers that queued it, only a push to an idle CPU reads the segment; while an RT server runs on
k, every pull reads it ([scheduler.md](scheduler.md) § Load Balancing), so an RT server that serves
a backlog holds a passed caller no longer than the load balancer leaves it there. When the server
outranks an RT caller, `wake_replied` places the wake with k excluded (`reply_wake_exclusion`,
`select_target_cpu_excluding`): every rule after rule 1 leaves k out, since the server keeps k past
any slice the caller could wait for and an RT caller is placed to run at once, and only a caller
pinned to k lands there. The RT rule skips k as a preferred pick: an RT caller goes to its preferred
CPU when that is another where it runs at once, and to the CPU of the lowest rank otherwise. A fair
caller reaches rule 4 on such a wake only off k (its affinity naming another CPU), so rule 4 needs
no exception for it. For a server that does not outrank an RT caller, rules 1 and 2, and the RT
rule's scan, may still place the caller on k. When one does, `wake_replied` reports it and the
server yields to the caller (`schedule(Requeue::Always)`, at the tail of its level) before it
returns to user mode, after delivering a bound message or before returning an error; a refused park
yields through its own `schedule()` ([ipc-internals.md](ipc-internals.md) § Reply-and-Receive Path).
A caller placed there would otherwise wait behind the server until the server parks or its slice
ends. A passed caller has no yield: the server runs on, and the caller runs when it blocks, ahead of
the fair threads linked at the tail, unless k's tick pushes it to an idle CPU first. Every other
wake passes `WakeHint::None`.

When the guard holds, the woken thread is the thread k's `schedule()` dispatches when the waker
blocks, and `enqueue_and_wake` to k sends no IPI (it skips self-wakes). Between the link and that
`schedule()` the woken thread may outrank the running waker, but k returns to user mode only
after the `schedule()` (scheduler.md § Wake Preemption's invariant holds). When the guard fails,
the RT rule, for a thread at an RT level, and rules 4 and 5 place the wake as for `None`, save
that the RT rule ranks k by its queued threads and can leave k out (below).

The guard reads k's `non_empty` Relaxed, holding no lock: it only decides, and every link k made
itself precedes the read in program order (the reader is k, in syscall or fault context with
interrupts masked). A remote wake that links a thread on k between the guard and the link leaves
the woken thread queued behind it when that thread is of its run queue or above; that is the
placement any wake makes whose load read a CPU stopped idling after (rule 4 makes it too while no
CPU of the window idles: a CPU one queued thread ahead of a busy one is within the threshold), and
the same bound clears it: the woken thread is unpinned (a pinned one returned at
rule 1) and saved (a mid-save one returned at rule 2), so k's tick pushes it to an idle CPU within
the idle push's bound of [scheduler.md](scheduler.md) § Load Balancing. The two `priority` reads are
placement hints taken without `sched_lock` (§ Cross-CPU TCB Ownership); `enqueue_and_wake`
re-reads the woken thread's under the lock for the link.

**The RT rule (between rules 3 and 4).** A woken thread whose `priority` is an RT level
(`RT_PRIORITY_MIN` or above) is placed by rank (`place_rt_wake`). A level's rank is the index of
its run queue (`run_queue::level_rank`): the idle level 0, every fair level 1, the RT levels above
in level order. A CPU's ranks (`PerCpuScheduler::ranks`, `run_queue::CpuRanks`) are its
`current_level`'s rank and the rank of its highest non-empty queue other than the idle queue, and
its effective rank is the higher. The thread runs at once on a CPU whose effective rank its level's
rank exceeds ([scheduler.md](scheduler.md) § Wake Preemption). Among the eligible CPUs (the
affinity mask, less the excluded CPU), the rule returns:

- its `resident_cpu` when the thread runs there at once, except on a `WakeHint::WakerRuns` wake
  whose waker's CPU k it is;
- otherwise the CPU of the lowest effective rank in the waker CPU's scan window (rule 5's), a tie
  going to the lower `current_load`, then to the fewest busy SMT siblings, then to a CPU of
  `resident_cpu`'s NUMA node, then to the first read (`least_loaded_cpu` over the key of rank and
  load).

It returns nothing only when no CPU is eligible, or when the only eligible CPU is the waker's CPU k
that a `Sync` wake leaves out of the scan, and rules 4 and 5 then decide as for a fair wake.
A thread placed behind a thread of its own level shares the CPU within a slice; one placed behind a
higher level waits for it to block, which the rule chooses only when every eligible CPU of the
window runs or queues its level or above; in a boot above 128 CPUs, a CPU outside the window
that runs a lower level then takes it through the RT push of the CPU it waits on
([scheduler.md](scheduler.md) § Load Balancing, "RT push").

A `Sync` wake reaches the rule only when the guard failed. k's `current_level` still names the
waker, whose park has committed, so the rule ranks k by its queued threads alone
(`CpuRanks::queued`). When the guard failed because the woken thread outranks the waker (k queued a
thread, or the thread's latest receive was a plain one), the lowest-rank scan leaves k out, so the
rule does not place on k a thread the guard kept off it; the first branch still returns k when it is
the thread's preferred CPU and the thread runs there at once, as rule 4 returns a fair thread's
idle preferred CPU, except for a waker that cannot leave k, for which every rule leaves k out
(above). On a `WakerRuns` wake the server runs on, so k ranks by the server's recorded level, and a
caller the scan places on k still has `wake_replied`'s yield (above).

The rule reads every eligible CPU's `current_level` and `non_empty` Relaxed, holding no lock (§
Lock-free readers of a CPU's run queues). The sample is a hint that no locked step re-reads: a
dispatch, a link or a dequeue on a CPU after the read, or a priority change of its running thread
(whose level the CPU records at its next return to user mode), makes it stale. A stale sample places
the thread on a CPU where it waits behind a thread it does not outrank, as rule 4 can, or on a CPU
of a higher rank than another it could have had; the wait is what [scheduler.md](scheduler.md) §
Wake Preemption's latency bound names as its residual.

`select_target_cpu_excluding(tcb, exclude)` is the same policy with one CPU
removed from the save-window-pin / synchronous / RT / sticky / min-load branches (hard affinity
still wins, and the excluded CPU is returned only as a single-CPU fallback).
`dealloc_object(Thread)`'s deferred reply-wake calls it with
`exclude = Some(dealloc_cpu)`: the dealloc CPU is wedged in a preempt-disabled
UAF gate, **not** in `schedule()`, so the save-window pin's deadlock-avoidance
rationale does not apply to it — pinning a `context_saved == 0` woken client
there strands it on a CPU that cannot re-enter the scheduler until the dealloc
returns, which it cannot do while that client is the only runnable thread
(#351). The target is also recomputed at the *wake* site rather than snapshotted
inside the `Exited` commit's hold: snapshotting two unbounded gate-spins before
the link let the client's state drift, widening the double-enqueue straddle
(#289). A peer dispatches the `cs == 0` client safely because the consumer-side
`schedule()` waits on the `context_saved` Acquire publication barrier before the
register switch. The drain-protocol step that issues this wake is specified in
[thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § `dealloc_object(Thread)` Drain
Protocol.

Consumer side (`idle_thread_entry`, `core/kernel/src/sched/mod.rs`):

```
0. sole_reference::drain()                         // interrupts enabled
   while sole_reference::work_pending()
         && !has_runnable() { sole_reference::drain() }  // unmasked; a hint only
1. Mask interrupts;
   duties_done = !dispatches_thread();             // a stop request (cpu-stop.md) is no thread
   if duties_done { idle_duties() }                // scheduler.md § Idle Thread
1a. if monitored: idle_wake.begin_poll()           // swap(POLLING, AcqRel)
2. has_work = current_scheduler().has_runnable()   // non_empty.load(Acquire)
3. if has_work {
       if monitored: idle_wake.end_poll()          // swap(0, AcqRel)
       if duties_done && stop_requested()
             && !holds_against_stop() { stop_this_cpu() }  // returns only if the halt is refused;
                                                 // on the boot CPU it makes the asked sleep
       enable interrupts;
       schedule(Requeue::Always);                  // pick up the work
       continue;
   }
3a. if !duties_done                                // another CPU took the thread since step 1
       || sole_reference::work_pending() || a watchdog dump is owed here {
       if monitored: idle_wake.end_poll();
       enable interrupts; continue;
   }
3b. enter the idle-CPU set, if not in it          // a hint (scheduler.md § Load Balancing)
4. note_idle_halt()                                // this CPU's idle-halt count
5. if monitored {
       wait_on_word(word, POLLING)   // x86: monitor; re-read; sti;mwait
                                     // riscv: lr.w (re-read); wrs.nto; csrsi SIE
       idle_wake.end_poll()          // swap(0, AcqRel)
   } else {
       halt_until_interrupt()        // x86: sti;hlt   riscv: wfi (atomic)
   }
```

`monitored` is `arch::current::cpu::idle_wait_available()`, chosen once at boot
([scheduler.md](scheduler.md) § Idle Thread). Step 5's wait re-reads the word after it arms the
monitor (on riscv64 the `lr.w` is both), and waits only while the flag is still set; it
returns with interrupts enabled, after a store to the word's line, an interrupt, or a spurious
wake.

Step 4 counts the halt, a monitored wait or `hlt`/`wfi`, in the CPU's own diagnostic record
before it is taken, so a thread whose wake ends it, and which the CPU runs next, reads the halt in
the count
(`SYS_SYSTEM_INFO(IdleHalts)`, [syscalls.md](syscalls.md) § `SYS_SYSTEM_INFO`). The idle thread
is its one writer, a Relaxed load and store, and a syscall on the same CPU its one reader.

Consumer side at a return to user mode (`sched::preempt_if_outranked`,
`core/kernel/src/sched/mod.rs`; [scheduler.md](scheduler.md) § Wake Preemption):

```
1. Interrupts are masked: the end of a syscall, or of an interrupt or exception
   taken from user mode.
2. outranked = percpu.scheduler.outranked()    // non_empty & outranking: Relaxed
3. if outranked: schedule(Requeue::Preempted)   // decides again under the run-queue lock
```

This consumer relies on invariant 1 as the idle loop does, for producer steps 1 to 5a and 6 to
8: a remote link's `non_empty` bit is visible before the wake IPI reaches the CPU, and the IPI's
interrupt, taken in user mode or held pending across a masked window to the next return to user
mode, ends at this check, which then reads the bit. A miss before the IPI is re-decided at the
IPI's own return to user mode. The load is Relaxed: it only decides whether to enter
`schedule()`, which reads the queues under their lock, and a link the CPU made itself precedes it
in program order.

**Invariants the protocol MUST satisfy:**

1. **The link's `non_empty` publication MUST precede the wake IPI, and the IPI MUST NOT reach
   the target before it.** The enqueue's `non_empty` Release `fetch_or` (producer step 5) is
   made under the target's run-queue lock, and the IPI (producer step 8) is sent after both
   unlocks; the consumer's `has_runnable` Acquire (consumer step 2) pairs with that Release. The
   IPI send orders the sender's earlier memory accesses ahead of the interrupt it raises: on
   x86-64, `apic_send_icr` fences before an x2APIC ICR write (`x2apic_wrmsr_fence`; the MSR
   write is not serializing), and an xAPIC ICR store is ordered after earlier stores by x86 store
   ordering; on riscv64, `aia::send_ipi` issues `fence rw, o` before its store to the target's
   IMSIC file, a device write that RVWMO does not order after the sender's memory accesses
   without a fence. On the target, `aia::claim` issues `fence io, r` after it claims the IPI, so
   the claim, which reads the pending bit and clears it, precedes the reads that look for what the
   IPI announces.

2. **The consumer MUST mask interrupts before checking `has_work`, and MUST unmask only to enter
   `schedule()` or at the atomic wait instruction.** This closes the window between observing
   "no work" and waiting: every wait is preceded by a fresh masked check.

3. **The atomic wait MUST be issued under the same masked region**: `sti;hlt` or `sti;mwait`
   (x86-64, where `STI`'s one-instruction shadow makes the pair atomic) or `wfi` or `wrs.nto`
   (riscv64, which stall while an interrupt is pending whatever `sstatus.SIE` says, then
   `csrsi sstatus, SIE`), such that an IPI arriving between step 3 and the wait is observed at
   the wait and ends it immediately.
   `core/kernel/src/arch/{x86_64,riscv64}/cpu.rs::halt_until_interrupt` and `::wait_on_word` are
   responsible for this guarantee.

4. **`wake_idle_cpu` MUST skip the IPI only when its own read-modify-write cleared a set idle
   wake flag.** Predicating the IPI on any other "is idle" hint is a missed-wakeup race: the
   producer can observe `running` while the target CPU has just halted in `hlt`/`wfi`, and the
   producer's enqueue sits unobserved until the next interrupt. The flag closes that race because
   the idle thread's set, the waker's clear and the idle thread's clear are read-modify-writes of
   one word (`IdleWake`, `core/kernel/src/sched/idle_wake.rs`), so each reads the one before it
   in the word's modification order:
   - The waker's clear (`fetch_and(!POLLING, Release)`) follows its link (invariant 1's
     `non_empty` Release). When it reads the flag set, the idle thread's set
     (`swap(POLLING, AcqRel)`) came before it, so the idle thread is between steps 1a and 5's
     clear: its check (step 2) either saw the link, and it dispatches it, or came before the
     clear, and then the re-read after the arm sees the clear and skips the wait, or the clear
     lands after the arm and ends the wait. The idle thread's next clear or set
     (`swap(.., AcqRel)`) reads the waker's clear, whose Release orders the link before the
     next check.
   - When the waker reads the flag clear, the idle thread is outside the window, and the waker
     sends the IPI as on a CPU without the monitored wait; invariants 1 to 3 then hold as for
     `hlt`. A Relaxed load of the flag before the `fetch_and` only spares a running CPU's line
     the write: a stale clear reading costs an IPI, never a lost wake.
   - The idle thread clears the flag before it runs anything but its loop (step 3, and after
     the wait), so a waker that skips the IPI never relies on a CPU that has gone on to run a
     thread, whose wake preemption needs the IPI (§ Return Work).

   The flag is set only inside the idle loop's window: nothing switches away between steps 1a
   and the clear. The idle thread clears the flag itself before it calls `schedule()`; an
   interrupt that ends the wait is taken in kernel mode, where the timer tick with the idle
   thread current takes its zero-slice return (`tick_outcome(0)` is `TickOutcome::Idle`) and
   moves no thread, and the return work (`irq_dispatch`,
   `trap_dispatch`) runs only on a return to user mode. `schedule()` debug-asserts on entry
   that its CPU's flag is clear. The orderings are checked by the host test of
   `sched::idle_wake`, which enumerates every interleaving of the idle loop and one waker,
   an interrupt that ends the wait and a waker racing step 3's clear among them, and finds a
   lost wake in each known wrong order (no re-read after the arm, a waker that skips the IPI on a
   plain read, a clear after the dispatch). Without the monitored wait, the IPI is sent for
   every cross-CPU wake (skipping only self-wakes); spurious IPIs to running targets cost only a
   trap entry.

**Why one notification suffices.** `non_empty` (per-CPU `AtomicU32`, one bit per run queue) is the
only notification the idle loop reads, and the dispatcher indexes the queues by it. Every path that
links a thread on another CPU's run queue sets its queue's bit under that CPU's run-queue lock and
then wakes the CPU (`wake_idle_cpu`: the idle wake flag's clear, or the wake IPI):
`enqueue_and_wake`, `enqueue_ready_thread`, `schedule()`'s cross-affinity requeue, and
`sys_thread_set_affinity`'s `migrate_ready_thread` and `sys_thread_set_priority`'s move between one
CPU's queues, whose callers prod the CPU (`prod_remote_cpu`) after the unlock. A path that links a
thread on its own CPU (`schedule()`'s requeue of the outgoing thread and its deferred-dispatch
re-link, the wake preemption's requeue of the preempted thread at the head of its own queue
(`Requeue::Preempted`), the load balancer's pull, which moves a thread onto the pulling CPU from its
`timer_tick`, and Phase 9's link of init on the boot CPU) needs no IPI: the link precedes that CPU's
next masked check in program order, or, made in an interrupt taken during the halt, ends the halt
itself. In the masked check (consumer step 2), a load that misses a remote link was made before the
link was visible, so the IPI that invariant 1 orders after the link arrives after the mask, is held
pending, and ends the atomic halt, or, with the monitored wait, the waker's clear of the flag is
seen by the re-read after the arm or ends the wait (invariant 4); a load after it sees the bit. A
wake that finds no work (a thread pulled away before the check, `sys_thread_set_priority`'s prod of
a CPU that its target left, or `sys_thread_set_affinity`'s prod of a CPU running its target, which
observes the change at its next `schedule()` entry) costs one pass of the loop, which re-checks and
waits. The idle wake flag carries no work of its own: it only tells a waker that the CPU will check
`non_empty` again before it runs anything, so `non_empty` stays the one notification of work.

---

## BSP Boot Transient

The window during which the BSP is live but SMP state is not yet steady. Begins at
`sched::init_storage` (Phase 4), ends at `sched::enter` (Phase 9).

**Phase boundaries:**

| Phase | Boundary | What changes |
|---|---|---|
| 4 | `init_storage` returns | `CPU_COUNT`, `SCHEDULERS_PTR`, `IDLE_TCBS_PTR` published. |
| 5 | `arch::current::timer::init` returns | BSP timer armed; timer ISR can fire. |
| 7 | Phase 7 returns | Capability system live. |
| 8 | `sched::init` returns | Idle TCBs constructed; per-CPU `current` set. |
| 9 | Init enqueued | Run queue non-empty; first scheduler decision possible. |
| 9 | `sched::enter` | Transient ends; init starts running. |

**Invariants:**

1. `init_storage` MUST run before the timer is armed. The timer ISR reads `SCHEDULERS_PTR`; an
   unarmed-storage tick dereferences `null`.

2. An AP's `current`, its scheduler's and its `PerCpuData`'s, MUST be non-null before the AP
   enables interrupts: `sched::init` sets both to its idle TCB before any AP starts
   (§ Per-CPU Current Thread). The boot CPU enables interrupts at Phase 5 (`timer::init`), and
   `sched::init` names its idle thread at Phase 8, so both may be null on it in between: its
   `timer_tick` returns at the `BOOT_TRANSIENT_ACTIVE` gate (invariant 4), and no other handler
   reads the current thread for an entry from kernel mode.

3. Idle threads run with `slice_remaining = 0`; `timer_tick` treats this as "do not preempt".

4. `BOOT_TRANSIENT_ACTIVE: AtomicBool` is the gate `timer_tick` consults. Set true in
   `init_storage`, cleared (Release) in `sched::enter` after its dequeue of init and immediately
   before `first_entry_to_user`. Every CPU's `timer_tick`, an AP's included, loads it (Acquire)
   first and returns before it touches any scheduler state, so no CPU's load balancer runs before
   the clear. That is what keeps the idle APs off CPU 0's run queue while it holds init without
   the lock (Phase 9's link of init and `sched::enter`'s dequeue). The implicit
   `slice_remaining == 0` short-circuit is retained as a backstop.

5. The APs' bring-up does not depend on the transient, though their ticks return at the gate
   (invariant 4) until it ends. They come up in Phase 8 (after `sched::init` initialises the idle
   TCBs (slab allocated in Phase 4) and before Phase 9 begins) via `kernel_entry_ap`; by the time
   an AP arms its own timer, all SMP-related state is live. Phase 8 bring-up is specified in
   [initialization.md](initialization.md#phase-8-scheduler-and-smp-bringup).

---

## IPI Taxonomy

The kernel sends two IPI kinds on both arches, TLB shootdown and wakeup; x86-64 additionally sends
INIT/SIPI to start APs and a vector-2 NMI backtrace request from the IPI watchdog (§ IPI Watchdog
Ladder) and from the softlockup watchdog's heartbeat cross-checks (§ Softlockup Watchdog). Each has
a defined purpose and correctness role.

### x86_64

`core/kernel/src/arch/x86_64/interrupts.rs`:

| Vector | Constant | Purpose | Handler | Correctness role |
|---|---|---|---|---|
| 250 | `IPI_VECTOR_TLB_SHOOTDOWN` | TLB invalidation cascade | Flushes per-CPU TLB entries staged by the issuer. | Required for rewrites that could strand a dangerous stale entry — unmap, permission narrowing, or frame replacement — where the stale entry would alias a freed/reused frame or grant revoked rights. Fresh maps and permission widenings skip the IPI and rely instead on the page-fault handler's spurious-fault retry (the live PTE already permits the access). See [memory-internals.md](memory-internals.md#smp-tlb-shootdown). |
| 251 | `IPI_VECTOR_WAKEUP` | Wake target CPU from `hlt`, or reach a running CPU's return to user mode | EOI, and posts its own CPU's `PREEMPT` return-work bit; it deschedules nothing itself, and `irq_dispatch`'s return to user mode then takes the full preemption decision (§ Return Work). | Required for the wake protocol (§ Wake Protocol Invariants, invariant 4): sent for every cross-CPU wake unless the waker's clear of the target's idle wake flag ended the target's monitored wait. The handler deschedules nothing; the IPI's value is the trap entry itself, which exits `hlt` or `mwait` and re-enters the idle loop's check, or, taken in user mode, ends at the return work's preemption decision (§ Wake Protocol Invariants, consumer side at a return to user mode). |

### riscv64

`core/kernel/src/arch/riscv64/interrupts.rs`:

The riscv64 build uses one message for both TLB shootdown and wakeup: a store of identity 1
(`IPI_EID`) to the target hart's supervisor-level IMSIC file (`aia::send_ipi`, module doc
§ Interprocessor interrupts of [aia.rs](../src/arch/riscv64/aia.rs)). The store reaches the one
file it names, takes no lock and enters no firmware, so sends by different harts do not wait on
one another. The target takes a supervisor external interrupt, whose claim returns the IPI ahead
of any device's identity, since a file ranks the lowest identity highest; no routed line or
message target is ever given it. The handler (`handle_ipi`) does the work of both kinds: it scans
the per-CPU TLB shootdown request slots and services any whose pending mask names this hart (a
wakeup-only IPI finds no slot naming it), and posts its own hart's `PREEMPT` return-work bit,
exactly mirroring the x86_64 wakeup-vector handler, and `trap_dispatch` runs the return work for a
trap taken from U-mode (§ Return Work). The request-slot protocol is specified in
[memory-internals.md](memory-internals.md#smp-tlb-shootdown). The fences of the send and of the
claim make the request slot or run-queue link an IPI announces visible to the handler that takes
it (§ Wake Protocol Invariants, invariant 1). IPIs sent before the target's claim share its one
pending bit, so one pass of the handler serves them all.

The SBI IPI extension is not used: the reference firmware (OpenSBI) takes a lock the whole machine
shares on every call, which 128 harts sending at once wait on. What stays on firmware is a hart's
start (HSM) and the remote instruction fence (RFENCE, `sync_instruction_fetch`).

The same correctness rules apply: shootdown is required for TLB coherence; wakeup is required for
the wake protocol.

There is no FPU flush IPI on either arch. Both save on switch-out (`fpu::switch_out_save`: x86-64
XSAVE, RISC-V `sstatus.FS/VS` dirty tracking) and load on switch-in unless the registers still
hold the thread's state ([scheduler.md](scheduler.md) § What Gets Saved and Restored). The save
runs after the outgoing thread is already requeued `Ready` or committed `Blocked` and the
scheduler locks are dropped, so being on a run queue does not imply it has happened; what orders
it is the `context_saved` Release the switch publishes after it. By the time another CPU switches
the thread in (after its Acquire of `context_saved`, § Cross-CPU TCB Ownership), the canonical
extended-state contents are in its TCB area — no cross-CPU coordination beyond that edge is
required.

### Future IPIs (out of scope)

Process-stop ("kill process across all CPUs") and scheduler-quiesce IPIs are not in the current
kernel. If added, they MUST be documented in this section before landing. (Tagged-TLB invalidation
does not add an IPI: it reuses the existing TLB-shootdown IPI, whose request slot now carries the
target PCID/ASID — see [memory-internals.md](memory-internals.md).)

---

## IPI Watchdog Ladder

Every synchronous-IPI ack wait MUST route through `arch::current::interrupts::wait_for_ack` (file:
`core/kernel/src/arch/x86_64/interrupts.rs`, mirrored in
`core/kernel/src/arch/riscv64/interrupts.rs`). The helper bounds the time the wait spends
listening for the acks, read through `timer::elapsed_us` (the TSC on x86-64, the `time` CSR on
riscv64), and escalates through four phases keyed off that listened time:

| Phase | Window | Action |
|---|---|---|
| A | 0 – 250 ms | Spin with `core::hint::spin_loop()` while `cond()` reports unacked. |
| B | 250 – 750 ms | Call `ctx.resend()` once at the boundary, then continue spinning. Recovers from a dropped IPI under emulators with non-deterministic LAPIC delivery. |
| C | 750 ms – 5 s | x86-64: request a backtrace from that CPU (`request_nmi_backtrace(target_cpu)`: increment the per-CPU request count returned by `nmi_backtrace_request(target_cpu)` and send a vector-2 NMI to that CPU); the target's dedicated NMI handler dumps its `TrapFrame` to serial so the eventual Phase-D panic is diagnosable. RISC-V: emit a single logged warning (no S-mode NMI surface; Phase C degrades to a warn). |
| D | > 5 s | Print `target_cpu`, `op_name`, the listened time (`waited=`) and the wall time since the start of the wait (`wall=`) to serial, then `crate::fatal`. |

The listened time is a `bounded_wait::PassClock`'s: each pass of the wait's loop adds its own
duration, capped at `ACK_PASS_BOUND_US` (1 ms). The wait runs with interrupts enabled, so a
handler nested in a pass, or a host's deschedule of the waiter's vCPU, lengthens that pass by
time in which the waiter did not look at its acks; the cap counts at most 1 ms of it, while a
pass of the loop itself, a nested timer tick included, takes microseconds and counts whole. With
no pass over the cap the listened time is the wall time. The phases are the pure decision
`bounded_wait::AckLadder`, which takes at most one action per pass, in phase order, so Phases B
and C have acted before Phase D. A pass whose clock reading makes an action due checks `cond()`
again before acting, so an ack that landed during a long pass ends the wait instead.

Time the wait spends outside its passes (wall time less listened time) is reported once per wait,
when it reaches `ACK_STALL_REPORT_US` (250 ms, the Phase-B step), by a warning that carries the
listened time, the wall time and the longest pass. A wait whose every pass is held off past the
cap reaches Phase D only after `ACK_NEVER_ACKED_US` / `ACK_PASS_BOUND_US` (5000) passes, so the
ladder bounds no wall time: a wait that lasts longer than `ACK_NEVER_ACKED_US` plus
`ACK_STALL_REPORT_US` (5.25 s) of wall time has either reached Phase D or reported its stall.
What lengthens the passes lies outside the ladder, which names it by the stall report and the
wall time of its Phase-D line.

Before the timer is calibrated `elapsed_us` gives no reading, and the ladder runs on a time
estimated from the spin count (at most `MAX_SPINS_PER_UNIT` spins per microsecond, as
`bounded_wait::WaitTimer` estimates), which never overstates the true time and advances only by
the wait's own spins, so a clock-less wait is bounded and never escalates early. A wait that
started without a reading stays on the estimate.

`wait_for_ack` MUST be called with preemption disabled and `IF=1` / `sstatus.SIE=1` — the same
envelope `mm::tlb_shootdown::shootdown` establishes. The `cond` closure MUST be side-effect-free
beyond the atomic loads needed to inspect pending state (it runs many times per spin).

For broadcast IPIs (TLB shootdown), `target_cpu` names the lowest-numbered CPU in the requested
target mask; this drives the diagnostic dump and panic message but does not constrain the ack
predicate, which checks the full pending mask. The `resend` closure SHOULD re-fire only to CPUs
whose bit is still set, not the full original mask.

### `wait_icr_idle` discipline

`wait_icr_idle` (x86-64 only; in xAPIC mode polls the LAPIC ICR delivery-status bit, and in x2APIC
mode returns at once because the ICR MSR has no such bit) is **not** a `wait_for_ack` consumer — it
spins on a hardware register that clears within microseconds on a healthy LAPIC. The spin is
bounded in wall-clock time, 1 s by `timer::elapsed_us` (`ICR_IDLE_BUDGET_US`, through
`bounded_wait::spin_until`), far beyond any architectural timing; exhaustion indicates a
hardware-level fault (stuck APIC, emulator bug) and calls `crate::fatal` immediately. Its callers
call it for its side effect only; the return type is `()`. `apic_send_icr` calls it before every
xAPIC send, inside the window in which it disables interrupts and writes `ICR_HIGH` then `ICR_LOW`:
`ICR_LOW` sends to whatever `ICR_HIGH` holds, so an interrupt handler that sent its own IPI inside
that window would redirect the interrupted send. `send_init_ipi` and `send_sipi` also call it after
their sends, so each step of the INIT-SIPI sequence is accepted before the next.

### `nmi_stub` / `nmi_handler`

The x86-64 IDT registers a dedicated stub at vector 2 (IST=2 per the NMI ABI) that builds the
canonical `TrapFrame`, switches to the kernel GS base when the user base is active (decided from the
sign bit of `IA32_GS_BASE`, not the saved CS, since an NMI can arrive between a ring-3 entry and its
`swapgs`), and calls a returning handler; on return it disables interrupts, swaps back if it
swapped, then writes back and `iretq`s. Two sources raise an NMI: a watchdog backtrace request,
and the overflow of the hardlockup detector's counter, whose local APIC performance-counter entry
delivers as an NMI (§ Softlockup Watchdog, detector 4). NMIs coalesce (one is latched while the
handler runs; further ones are lost, Intel SDM Vol. 3A § 6.7.1), so each NMI checks every source
(`pmu::nmi_sources`, whose decision is the host-tested `pmu::nmi_plan`):
- **A backtrace request** is taken from the per-CPU request count returned by
  `nmi_backtrace_request(cpu)`, one per NMI (a decrement that refuses at 0). Every sender
  requests through `request_nmi_backtrace(cpu)` (the IPI ladder's Phase C, and the softlockup
  watchdog's `dump_remote_frame`), which increments the count before it sends. The handler dumps
  the saved frame to serial and adds one to the global count of printed backtraces
  (`NMI_BACKTRACES_PRINTED`).
- **The counter's overflow**, on a CPU whose detector is armed, is read from the counter itself:
  its bit of `IA32_PERF_GLOBAL_STATUS` on an Intel PMU of version 2 or later, else the clear top
  bit of its count, exact since the period stays below that bit. The handler runs
  `hardlockup::on_overflow` on the interrupted context (kernel mode a CPL 0 `CS`, interrupts
  masked a clear `RFLAGS.IF`), then re-arms the counter (`pmu::rearm_hardlockup`): it restarts
  the count, clears the status bit, and unmasks the entry, which each delivery masks.
- **Both found**: both are handled, and the CPU's record adds one credit. Each source raised one
  edge, and an edge that lands while another NMI waits is lost into it, so an NMI that serves both
  consumed at least one of the two edges and owes at most one NMI. That NMI can be the one latched
  behind this one, or arrive at any later instruction: a request is counted before its IPI is
  sent, and the SDM bounds no IPI's delivery in time (the x2APIC ICR reports none), so the credit
  has no time window. The credit is a count from the latch rule: it never exceeds the NMIs not yet
  planned (the request edges in flight, an NMI latched, and one taken that has not read its
  sources) plus the edges the hardware lost.
- **No source** and a credit: one credit is spent and the NMI serves nothing.
- **No source** and no credit (a hardware NMI): tail-call `common_exception_handler`, which never
  returns; the stub's `iretq` tail is dead code in that case.

The stub's `iretq` resumes the interrupted code after the first four.

Several initiators can ping one target in the same window (each names the lowest-numbered CPU in its
requested target mask), so a count, not a flag, keeps a later ping from reading as a hardware NMI
once an earlier ping's NMI has taken its request. `apic_send_icr` fences before the x2APIC ICR
write, which is not serializing, so the increment is visible to the target before the NMI arrives.
The count errs toward the ping: a hardware NMI that arrives while a request is pending takes it and
is dumped and resumed, and the ping NMI that follows then finds none and halts the CPU, so the
hardware NMI still ends in `fatal`, one NMI late and on the ping's frame, unless a concurrent ping
is dropped meanwhile, in which case the latched ping takes the remaining request and the hardware
NMI is dumped and resumed; a ping NMI the CPU drops leaves a request that the next NMI, of either
kind, takes. A hardware NMI that coalesces with an overflow is lost the same way. The credit errs
the same way: where a request's edge and the overflow's coalesced into one NMI, none is owed, and
an unspent credit spares one later NMI that carries no source.

The frame lines go out through `kprintln_nmi!`, which takes the console lock by swap rather than
waiting for it, so they can interleave with another CPU's output. `dump_remote_frame` keeps the
softlockup watchdog's report apart from them: it reads `NMI_BACKTRACES_PRINTED`, requests the
backtrace, and spins until the count moves or 1 s passes (`REMOTE_FRAME_BUDGET_US`, through
`bounded_wait::spin_until`), before its caller prints anything. Another sender's backtrace finishing
in that window also ends the wait; each frame's first line names its CPU. The IPI ladder's Phase C
does not wait: its ack wait goes on spinning, and its report is the Phase-D panic.

NMI is not APIC-EOI'd; the handler does not call `acknowledge()`.

## Atomic Ordering Invariants

Pairing table for every load-bearing atomic in the scheduling and IPC paths. "Load-bearing" means
the ordering choice is required for correctness; relaxations would introduce a race.

| Atomic | Location | Set ordering | Read ordering | Pairing rationale |
|---|---|---|---|---|
| `non_empty` (per PerCpuScheduler) | `core/kernel/src/sched/run_queue.rs` (decl in `PerCpuScheduler`; writes in `enqueue` and `enqueue_at_head` (their shared `link`), `dequeue_highest`, `remove_from_queue`, `relink`, and, for the stop request's bit, `request_stop` and `end_stop_request`; read in `has_runnable`, `backlog`, `stop_requested` and `outranked`) | Release on `link.fetch_or`, `request_stop.fetch_or`, `end_stop_request.fetch_and`, `dequeue_highest.fetch_and`, `remove_from_queue.fetch_and`, and `relink`'s `fetch_or` of the new queue's bit before its `fetch_and` of the old one's | Acquire on `has_runnable.load` and `backlog.load`; Relaxed on `outranked`'s load | Release publishes the queue-mutation stores, `backlog_episode` among them; the lockless idle-loop Acquire is the only synchronisation edge with cross-CPU enqueues on RVWMO, and `backlog`'s Acquire orders its read of `backlog_episode` after the link whose bit it saw. `outranked`'s load only decides whether to enter `schedule()`, which reads the queues under their lock; its freshness is invariant 1's (§ Wake Protocol Invariants). |
| `IdleWake` word (per CPU, `AtomicU32`, alone in its cache line of the `IDLE_WAKES` slab) | `core/kernel/src/sched/idle_wake.rs` (decl); `core/kernel/src/sched/mod.rs` (slab `IDLE_WAKES_PTR`, read through `idle_wake_for`); set by `begin_poll` and cleared by `end_poll` in `idle_thread_entry`, cleared by `wake` in `wake_idle_cpu`; watched by `arch::current::cpu::wait_on_word` | AcqRel `swap(POLLING)` (`begin_poll`) and `swap(0)` (`end_poll`), by the CPU's idle thread; Release `fetch_and(!POLLING)` (`wake`), by any CPU | Relaxed load in `wake` before its `fetch_and` (a filter only); Relaxed re-read in `wait_on_word` after the arm (on riscv64 the `lr.w`); `debug_assert` Relaxed load in `schedule()` | Every write is a read-modify-write of the one word, so each reads its predecessor in the word's modification order: a waker whose `fetch_and` reads the flag set sends no IPI, and its Release, read by the idle thread's next `swap` (Acquire), orders its link's `non_empty` publication before the check that follows. The re-read after the arm only decides whether to wait; a clear it misses ends the wait. § Wake Protocol Invariants, invariant 4. |
| `queued_on` (per TCB, `AtomicI16`) | `core/kernel/src/sched/thread.rs` (decl); writes in `PerCpuScheduler::enqueue` and `enqueue_at_head` (their shared `link`; set to priority), `relink` (set to the new priority, the link staying on its CPU), `dequeue_highest` / `remove_from_queue` (set to `-1`); read in the double-link guard of that shared `link`, `schedule()`'s `already_queued` requeue guard, and the `commit_blocked_under_local_lock` debug tripwire | Relaxed `store` | Relaxed `load` | The global single-link tag (#244/#289). Every load-bearing access — set, clear, and the guard reads — is performed under the owning `scheduler.lock` (the `schedule()` guard read under the current CPU's run-queue lock), which supplies all required ordering; the atomic type exists only so a cross-CPU `enqueue_and_wake` guard read of a TCB linked on *another* CPU is well-defined, not for lock-free synchronisation. A `>= 0` value means linked, on the run queue of that level, on the CPU that set it. The `commit_blocked` tripwire reads it Relaxed under `(*tcb).sched_lock` with no run-queue lock — sound because every `-1 → >= 0` writer either classifies the target not-live under that same `sched_lock` (`enqueue_and_wake`, `enqueue_ready_thread` via its not-live caller contract) or runs as / while holding the same lock as the parking thread itself (`schedule()`'s requeue arms and its deferred-dispatch re-link, `relocate_ready_thread`), all excluded while the thread executes its own park commit. (The softlockup-watchdog dump also reads the field, under the walked thread's `sched_lock`; diagnostic-only, not load-bearing.) |
| `context_saved` (per TCB) | `core/kernel/src/sched/thread.rs` (decl) | Release store of `1` inside `context::switch`, after the rsp/sp swap onto the incoming thread's kstack; **Relaxed clears to `0`** at the park commits (`commit_blocked_under_local_lock` and the IPC pre-clears) and `schedule()`'s switch-away / cross-affinity arms, each performed while the thread is `current` on the storing CPU; **Relaxed restores to `1`** by the IPC primitives when they do not park (payload harvested before parking, or a refused commit's rollback), while the thread is still `current` on the storing CPU | Acquire on the remote-dequeue spin-loop and in `schedule()`'s dispatch-flip read that defers an unpublished `next` when the outgoing thread is not idle (step 3.5); **also Acquire** in the load-balancer liveness gate (`pull_unpinned_ready` / `migrate_ready_thread`, step 11) and the address-space hold's settle check and release (`held_settled`, `start_ready_to_link`) and the register-access gate (`with_held_frame`) | Closes the partial-`SavedState`-visibility race on RVWMO, and (step 11) gates cross-CPU relocation/resume on a committed save — `cs == 1` ⇒ switched out and `current` nowhere; see [Cross-CPU TCB Ownership](#cross-cpu-tcb-ownership) (steps 5/6/9/11) for the full sequence. The Relaxed `0`-clears are sufficient: every consumer reaches the cleared value transitively through a lock release/acquire chain (the waker/relocator hold `sched_lock` and the run-queue lock), the same argument the pre-existing IPC pre-clears rely on. |
| `trap_frame` (per TCB, `AtomicPtr<TrapFrame>`) | `core/kernel/src/sched/thread.rs` (decl) | Relaxed `store` by `SYS_THREAD_WRITE_REGS` on a `Created` thread (under the target's `sched_lock`) and `sched::enter`, then by the running thread itself at each user-mode entry that can deschedule it (`publish_user_frame`, the syscall dispatcher) and around a fault block (`redirect_user_fault` stores the live frame and restores the prior pointer, on both arches; `syscall::deliver_copy_fault` republishes the syscall frame before a restartable syscall's copy fault blocks) | Relaxed `load` in `with_held_frame` under the target's `sched_lock`, after its `context_saved` Acquire; in `commit_start` under the target's `sched_lock`, which refuses a thread whose registers were never written (the pointer is never reset to null once set); the running thread's own loads | The register syscalls read the pointer only once the target is off every CPU with its save published: the store precedes the switch-out's `context_saved` Release, which their Acquire pairs with, so Relaxed suffices. See [arch-interface.md](arch-interface.md) § `trap_frame`. |
| `wake_in_flight` (per TCB) | `core/kernel/src/sched/thread.rs` (decl) | Release `store(1)` by a claimer: under the wait object's lock (notification, endpoint, event queue, wait set), save an endpoint call's local claim of a receiver parked in its own CPU's slot, which stores it under no lock inside the claim's pinning window (`RecvParkTable::take_local`, interrupts masked; a removal under the endpoint's lock waits that window out), under its sleep list's lock at the timer pop of a plain sleeper, by `endpoint_call` before it publishes a reply binding and by the receive's send-queue dequeue (`bind_next_sender`), by a server's `dealloc_object(Thread)` claiming a reply- or fault-bound client, and by an upcall's cancel (`cancel_for_upcall`) or a timer expiry (`cancel_for_timeout`) inside the `sched_lock` hold of the claim it won, which, for a plain sleeper, is the `sleep_list_remove` under `sched_lock` (on the `BlockedOnReply` arm it keeps the store the reply binding made). Release `store(0)` by `enqueue_and_wake` (under `sched_lock` on every arm but `Exited`; after releasing it on `Exited`) and by the path whose `reply_tcb` CAS tears down a binding no wake will follow | Acquire spin in the `dealloc_object(Thread)` wake-in-flight gate (drain step 12) before a dying server looks for its bound client and before `retype_free`; Relaxed loads by the address-space release (`start_ready_to_link`) under the thread's `sched_lock` and its resident CPU's lock | The gate's Acquire pairs with the clear's Release, so every access the waker made to the TCB precedes the free; on an `Exited` thread the clear is the waker's last touch. Every other arm clears under `sched_lock`, because once the lock drops the thread can park again and a later claim re-pin it, which a delayed clear would erase. The release's Relaxed loads decide whether the thread is settled, under its locks. See [thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § `dealloc_object(Thread)` Drain Protocol. |
| `reply_tcb` (per TCB, `AtomicPtr`) | `core/kernel/src/sched/thread.rs` (decl) | Release `store` by `endpoint_call` (`bind_server`), under `ep.lock` or, on the local claim of a slot-parked receiver, no lock; AcqRel `swap` by the receive's rebind (`commit_reply_rebind_under_local_lock`); AcqRel `compare_exchange` / `swap` by every claimant | Acquire `load` | Claimants and lock domains in § Cross-CPU TCB Ownership (Reply slot). |
| `bits` (Notification) | `core/kernel/src/ipc/notification.rs` (decl; ops in `notification_send` / `notification_wait`) | Relaxed `fetch_or` in `notification_send`, Relaxed `swap` in `notification_wait` and `notification_send` slow path | (same — paired with the SeqCst fences below) | The Dekker fence pair below provides the cross-side ordering; the bits ops themselves are Relaxed because no other field needs to be synchronised relative to them. |
| `link.observed` (Notification) + `bits` Dekker pair | `core/kernel/src/ipc/notification.rs` (decl) | Relaxed store in `notification_wait` and in `Source::announce` (`core/kernel/src/ipc/source.rs`, called by `waitset_add`), Relaxed load in `notification_send` | (same) | Paired SeqCst fences in `notification_send` (between `bits.fetch_or` and `link.observed.load`) and `notification_wait` (between `link.observed.store` and `bits.swap`) form the Dekker pattern: either `notification_send` observes `link.observed == 1` and falls through to the slow path lock acquisition, or `notification_wait`'s swap observes the OR'd bits and returns without parking. `waitset_add` is the third party to the same pattern: it stores `link.observed = 1` and runs a SeqCst fence before it reads `bits` (`Source::is_ready`), all under `sig.lock`, so either that read observes a concurrent send's bits and queues the member, or the send observes `link.observed == 1`, waits on `sig.lock` until the registration is complete, and calls `waitset_notify` ([ipc-internals.md](ipc-internals.md) § Wait Set Add/Remove). The fences are the only ordering edge; weakening to plain `Acquire`/`Release` is **insufficient** because the read-and-write sites span two distinct atomics. |
| `send_nonempty` (per Endpoint, `AtomicU32`) | `core/kernel/src/ipc/endpoint.rs` (decl); `SeqCst` `store` in `EndpointState::refresh_send_ready` (called under `ep.lock` at every send-queue mutation); Acquire `load` in `Source::is_ready` and in `endpoint_recv`'s choice of a lock-free park; `SeqCst` `load` in `endpoint_recv`'s park after its publish | `SeqCst` `store` under `ep.lock` | Acquire `load` (lockless) in the wait-set self-heal and before a park; `SeqCst` `load` (lockless) after a park's publish | Atomic shadow of send-queue non-emptiness. The wait-set level-readiness self-heal reads it *without* `ep.lock` (taking `ep.lock` there would invert the `ep.lock → ws.lock` order `waitset_notify` uses and deadlock); the store's release pairs with that Acquire so a queued sender that no wait-set ring entry names is never missed on RVWMO (#285-adjacent). The store and the park's load after its publish are two of the four `SeqCst` accesses of the lock-free park's rendezvous with a queuing call, whose single total order keeps a caller and a receiver from both missing each other ([ipc-internals.md](ipc-internals.md) § Wait Queues, Ordering). |
| `count` (per EventQueue, `AtomicU32`) | `core/kernel/src/ipc/event_queue.rs` (decl); Release `fetch_add` in `event_queue_post` and Release `fetch_sub` in `pop_entry_locked` (called by `event_queue_recv` and `event_queue_try_recv`), both under `eq.lock`; Acquire `load` in `Source::is_ready` | Release `fetch_add`/`fetch_sub` under `eq.lock` | Acquire `load` (lockless) | Current ring occupancy. Same discipline and rationale as `send_nonempty`: the wait-set self-heal Acquire-loads it without `eq.lock` (which it cannot take — it would invert `eq.lock → ws.lock`), and the Release stores publish the level so a non-empty queue is never missed by the lockless `Source::is_ready` reader on RVWMO. Mirrors `NotificationState::bits`. (In-`lock` occupancy checks in `event_queue_post`/`recv` read it Relaxed — the lock orders those.) |
| `ipc_wait_queue` (per TCB, `AtomicPtr<WaitQueue>`) | `core/kernel/src/sched/thread.rs` (decl); written in `ipc::WaitQueue::push` and its unlink; read in `WaitQueue::contains` | Relaxed `store` of the queue address (push) or null (unlink), under the lock of the source whose queue links the TCB | Relaxed `load` under any source lock, as a membership test of that lock's own queue | No pairing needed: a load that decides an outcome holds source lock L and compares the tag only with L's queue address, which only L's holders store, so L orders every store that matters to it; a store made under another lock never equals L's address. The atomic type only makes those cross-lock reads well-defined. |
| Parked-receiver table slots (per CPU, `PerCpuData::recv_parked`: each slot's `queue`, `receiver` and `stamp`, and the table's `last_stamp`), and each endpoint's slot hints | `core/kernel/src/ipc/recv_park/mod.rs` | The owning CPU, interrupts masked: Relaxed stores of `queue` and `receiver`, then a `SeqCst` store of `stamp` in the tentative state (the publish), after a `SeqCst` read-modify-write of its two hint bits, and a Release store of the live stamp, or of 0, that settles it; its `compare_exchange` of a live stamp to the transit state (an eviction), a Release store of a linked transit's taken state under the evicted endpoint's lock, and a Release store of 0 ending a local claim's pin. Any CPU: an AcqRel `compare_exchange` of a live stamp to 0 (a claim, a withdrawal) or to the pinning state (the owning CPU's local claim), and of an untaken transit to the taken state under the lock of the endpoint it names | Acquire loads of `stamp` before the `queue` and `receiver` words (a removal, the local claim, a park's choice); `SeqCst` loads of `stamp` and of the hints in a call's or the drain's scan and in the drain's wait for a transit | A claim's AcqRel `compare_exchange` of the stamp it read is the only act on the words read: it fails once the slot holds another record, and its acquire pairs with the publish's release, so the winner sees the record's words. The publish, the hint's update, the scans' loads of stamp and hints, the park's loads of `send_nonempty`, of `receivers` and of its capability's slot header (`SlotHeader::load_rendezvous`), `refresh_send_ready`'s store, the `receivers` decrement, and the fence with which `interrupt_receives` follows the free's change of that header are `SeqCst`: their single total order is the lock-free park's rendezvous with a queuing call, with the drain, and with the free of its capability ([ipc-internals.md](ipc-internals.md) § Wait Queues, Ordering), which the host model in `ipc/recv_park/model.rs` checks under store buffering. The Release end of a pin pairs with a removal's Acquire load, so a removal that waited out the pin sees `wake_in_flight`. The drain's wait for a transit reads the stamp alone: the publish that ends the transit is ordered after the evicting CPU's release of the evicted endpoint's lock, and the `queue` word is not. |
| `BOOT_TRANSIENT_ACTIVE` | `core/kernel/src/sched/mod.rs` (decl) | Release on `init_storage` (set true) and `sched::enter` (set false) | Acquire on every `timer_tick` entry | Single-writer (BSP). The Release/Acquire pair gates `timer_tick` against firing during Phase 4–9 when the run queue and scheduler state have not yet stabilised. |
| `load` (per `PerCpuScheduler`, `AtomicU32`) | `core/kernel/src/sched/run_queue.rs` (decl in `PerCpuScheduler`; ops `increment_load` / `decrement_load` / `current_load`) | Relaxed `fetch_add` / `fetch_sub` in `increment_load` / `decrement_load` | Relaxed on `current_load` | Advisory: `select_target_cpu` and the periodic load balancer consult this; transient inconsistency does not violate correctness. A lock-free read can see `schedule()`'s momentary count of a requeue of the running thread before its dequeue, so the balancer's pull re-decides its rule on both CPUs' loads under their two run-queue locks, where every change has completed ([scheduler.md § Load Balancing](scheduler.md#load-balancing)). The counter MUST track queue occupancy: every `enqueue` increments, every `dequeue_highest` / `remove_from_queue` decrements, the idle thread's link on the idle queue (by the idle loop's `schedule(Requeue::Always)`) and its dequeue included, so a CPU that left its idle thread for another counts it until it next runs it. |
| `tick_backlog` (per `PerCpuScheduler`, `AtomicU32`) | `core/kernel/src/sched/run_queue.rs` (decl in `PerCpuScheduler`; ops `confirm_backlog`, called from `idle_push_due`, and `forget_backlog`, called from `try_push_to_idle`) | Relaxed `store`, by the owning CPU's `timer_tick` only | Relaxed `load`, by the owning CPU's `timer_tick` only | Single-CPU state: one CPU writes and reads it, so no ordering edge is needed. |
| `backlog_episode` (per `PerCpuScheduler`, `AtomicU32`) | `core/kernel/src/sched/run_queue.rs` (decl in `PerCpuScheduler`; written in `link` and `remove_from_queue`; read in `backlog`, by `confirm_backlog`) | Relaxed `load` and `store`, under `lock`: in `link`, when the queues held no thread but the idle thread (an even count two on, an odd one up to the even count before it), and in `remove_from_queue`, when its removal leaves no thread but the idle thread queued (the count one lower, odd) | Relaxed `load` in `backlog`, under `lock` | Every access holds `lock`, so the reader has the exact episode and the lock is the ordering edge. The count wraps: a stale match needs 2^31 backlogs between two ticks, and would cost one push, which the bound already allows. |
| `rt_push_cursor` (per `PerCpuScheduler`, `AtomicUsize`) | `core/kernel/src/sched/run_queue.rs` (decl in `PerCpuScheduler`; ops `rt_push_cursor` / `set_rt_push_cursor`, called from `try_push_waiting_rt`) | Relaxed `store`, by `sched::init` at boot, then by the owning CPU's `timer_tick` only | Relaxed `load`, by the owning CPU's `timer_tick` only | Single-CPU state: one CPU writes and reads it, so no ordering edge is needed; it only orders the RT push's scan, which the push revalidates under the run-queue locks. |
| `idle_push_cursor` (per `PerCpuScheduler`, `AtomicUsize`) | `core/kernel/src/sched/run_queue.rs` (decl in `PerCpuScheduler`; ops `idle_push_cursor` / `set_idle_push_cursor`, called from `try_push_to_idle`) | Relaxed `store`, by `sched::init` at boot, then by the owning CPU's `timer_tick` only | Relaxed `load`, by the owning CPU's `timer_tick` only | Single-CPU state: one CPU writes and reads it, so no ordering edge is needed; it only orders the push's scan of the idle-CPU set, which the push revalidates under the run-queue locks. |
| `in_idle_set` (per `PerCpuScheduler`, `AtomicBool`) | `core/kernel/src/sched/run_queue.rs` (decl in `PerCpuScheduler`; ops `joins_idle_set`, called from the idle loop, and `leaves_idle_set`, called from `running_tick_duties` and `quiesce_for_stop`) | Relaxed `store`, by the owning CPU only, interrupts masked | Relaxed `load`, by the owning CPU only | Single-CPU state: it mirrors the CPU's own bit of the idle-CPU set, so the CPU writes the shared word only on a change. |
| Idle-CPU set words (`sched::idle_cpus::IdleCpus`, `AtomicU64` per 64 CPUs) | `core/kernel/src/sched/idle_cpus.rs`; storage at `IDLE_CPUS_PTR` | Relaxed `fetch_or` of its own bit by a CPU's idle loop, after its masked checks and before its halt; Relaxed `fetch_and` of it by that CPU's `timer_tick` that finds a thread running, and by its stop (`quiesce_for_stop`) | Relaxed `load`, by any CPU's `timer_tick` with a backlog to push | A hint: it names CPUs worth reading. The push reads `has_no_work` before it picks a CPU and again under both run-queue locks, and the wake of the thread it links rests on invariants 1 to 4 of § Wake Protocol Invariants, never on the bit, so no ordering edge is needed. A bit read early or late costs a push one tick ([scheduler.md § Load Balancing](scheduler.md#load-balancing)). |
| Count of the CPUs not in the online set (`cpu_online::OFFLINE`, `AtomicU32`) | `core/kernel/src/cpu_online.rs` | Relaxed `fetch_add` (`leave`) before the CPU clears its bit; Release `fetch_sub` (`enter`) after it sets it | Acquire `load` (`is_online`) | A CPU that sees the bit clear sees the count above 0; one that sees 0 sees what every CPU wrote before it entered, since the updates are read-modify-writes. |
| Online set words (`cpu_online`, `AtomicU64` per 64 CPUs) | `core/kernel/src/cpu_online.rs` | Release `fetch_or` (`enter`) and Release `fetch_and` (`leave`) of its own bit by the CPU, each followed by a `SeqCst` fence | Acquire `load` (`is_online`); in `release_offline`, after a `SeqCst` fence | Two store-buffering pairs with a shootdown initiator, which writes its request before its fence: of the initiator and a leaving CPU at least one sees the other, and so of the initiator and an entering one ([memory-internals.md](memory-internals.md) § SMP TLB Shootdown). |
| `cpu_stop::WORD` (`AtomicU64`: phase and CPU) | `core/kernel/src/cpu_stop.rs` | AcqRel `compare_exchange` by the requester (begin, withdraw) and by the stopping CPU (commit); Release `store` by the stopping CPU (its report) and by the requester (end) | Acquire `load` in the requester's wait | The commit and the withdrawal exclude each other, since both exchange from the requested phase. The report's Release publishes the CPU's leave of the online set and its last flush. |
| `balance_cursor` (per `PerCpuScheduler`, `AtomicUsize`) | `core/kernel/src/sched/run_queue.rs` (decl in `PerCpuScheduler`; ops `balance_cursor` / `set_balance_cursor`, called from `try_pull_balance`) | Relaxed `store`, by `sched::init` at boot, then by the owning CPU's `timer_tick` only | Relaxed `load`, by the owning CPU's `timer_tick` only | Single-CPU state: one CPU writes and reads it, so no ordering edge is needed; it only orders a busy CPU's empty-queue scan, whose pull revalidates under the run-queue locks. |
| `wake_cursor` (per `PerCpuScheduler`, `AtomicUsize`) | `core/kernel/src/sched/run_queue.rs` (decl in `PerCpuScheduler`; ops `wake_cursor` / `set_wake_cursor`, called through `WakeView` from `place_by_rank_and_load` and `place_rt_wake`) | Relaxed `store`, by `sched::init` at boot, then by a wake's placement on the owning CPU | Relaxed `load`, by a wake's placement on the owning CPU | Single-CPU state: one CPU writes and reads it, so no ordering edge is needed. A wake an interrupt makes on the CPU can fall between another placement's load and store there, and either store leaves a valid cursor: any value is a valid start, taken modulo the CPU count, and it only decides which CPUs a placement reads, whose lock-free reads are advisory with it as without it. |
| `park_disposition` (per TCB, `AtomicU8`) | `core/kernel/src/sched/thread.rs` (decl; ops `open_park_episode`, `stamp_park_deposit`, `consume_park_interrupted`, `consume_park_cancel`; `consume_call_disposition` in `core/kernel/src/syscall/ipc.rs`) | Release `store` of `NONE` by `open_park_episode` (directly or via `open_call_episode`) before the thread becomes claimable; Release `store` of the disposition by the wake-claim winner in `stamp_park_deposit` (directly or via `stamp_cancelled_deposit`) | Acquire `load` on resume in `consume_park_interrupted` / `consume_park_cancel` / `consume_call_disposition` | The claim winner's Release orders its deposit (`ipc_msg`, `wakeup_value`) before the stamp, so a resuming thread whose Acquire load observes the stamp also observes the deposit; see [ipc-internals.md § Park Dispositions and Episodes](ipc-internals.md#park-dispositions-and-episodes) for the episode protocol. |
| `fault_handlers` (per TCB, one per fault class) | `core/kernel/src/sched/thread.rs` (decl) | AcqRel `swap` in `ipc::fault::publish_bindings` (`sys_thread_set_fault_handler`: bind/rebind/unbind of each selected class) under the target's `sched_lock`, the new thread's construction (the creator's bindings, before the thread is visible), and the `dealloc_object(Thread)` release of every class | Acquire `load` in `ipc::fault::fault_dispatch` (`pin_binding`, the faulting class) under the faulting thread's own `sched_lock`, with `inc_ref` of the loaded endpoint in the same hold, and in `ipc::fault::InheritedBindings::of` (a creator's bindings, for a new thread) and `sys_thread_get_fault_handler` under the thread's `sched_lock`; lock-free in the `has_handler` pre-check, which decides nothing | The binder holds the thread's `CONTROL` cap and runs on another CPU than the target. Binder and dispatcher serialise on the target's `sched_lock`: the dispatcher's single load under it sees one binding whole, and its `inc_ref` lands while that binding's reference still holds the endpoint, because the binder releases the previous object (`release_ref`) only after it unlocks, exactly once per rebind (the binder's `lookup_cap` pins the target Thread and the new endpoint for the call; [capability-internals.md](capability-internals.md#kernel-object-reference-counting) § Kernel Object Reference Counting). A null load means no handler: the fault is unhandled (the kill, or, for a restartable syscall's user copy, `InvalidAddress`; [docs/fault-handling.md](../../../docs/fault-handling.md) § Reply). The `dealloc_object(Thread)` release runs once the thread is off every CPU and no binder can pin it, so it races neither side. |
| `DeliveryGate::seq` (per CPU), `IrqRoute::bindings`, the `LineMasks` words, and `IrqBinding::next`, `IrqBinding::notification` and `IrqBinding::holder` (per IRQ line and binding) | `core/kernel/src/irq.rs` (decl) | `seq`: written only by its own CPU, with interrupts disabled: SeqCst `fetch_add` in `DeliveryGate::enter` (`deliver`, from `dispatch_device_irq`; and on x86-64 `within_own_gate`, from the stuck-entry check `ioapic::check_stuck_entries`) before the slot entry is read, Release `fetch_add` in `DeliveryGate::exit` after the delivery's last access to a binding, a notification, and a woken waiter. `bindings` and `next`: SeqCst `store` in `link_line` (a new binding, linked at the head after its own fields) and in `unbind_line` (the unlink), under the routing lock. `notification`: SeqCst `store` in `link_line`, `bind_message`, and `renotify` (a rebind), under the routing lock. After the wait, `unregister` stores null to `notification` and `next` with Relaxed, under the lock: the binding is unlinked or its slot unbound, and no delivery that could read it is running. `holder` (the object whose counted reference the binding holds), `IrqBinding::bit`, `IrqRoute::mode` (the mode the line's route recorded), `IrqRoute::target` (the packed CPU and slot a routed line is delivered to) and `IrqRoute::holders` (the route holders) are read and written only under the lock, Relaxed. `InterruptObject::route_held` is stored `true` Relaxed by `irq::route` under the lock and loaded Relaxed in the Interrupt teardown (`cap/object/mod.rs`) after the object's last reference is gone. `bound`: SeqCst `fetch_or` in `take` and `fetch_and` in `unbind_begin`, under the lock; `owing`: SeqCst `fetch_or` in `LineMasks::deliver` (interrupt context) and `take`, `fetch_and` in `ack` and `unbind_settle`, under the lock | `seq`: SeqCst `load`, then an Acquire `load` spin while it is odd and unchanged (`DeliveryGate::wait_out`, spin site `irq:route-drain`), on the CPU that delivers the source a change just unlinked a binding from, unbound a message target of, replaced a binding's notification on, released the slot of, or linked a first binding to, before the change releases the routing lock. `bound`: SeqCst `load` in `deliver_line` after the gate's entry. `bindings`, `next`, `notification`: SeqCst `load` in `deliver_line`'s walk and in `deliver` for a bound message target | A Dekker pair: the gate's entry precedes the slot-entry, mask, list, and notification loads, and a change's SeqCst slot-entry store, unlink, bound-bit clear, or notification store precedes its gate load, all SeqCst. A delivery that read a binding or a notification before a change removed it is therefore ordered before that write, so it either reads the new state and touches nothing removed, or its odd count is seen by the change, which waits for the Release exit before releasing the lock. An unbind clears its owing bit only after that wait, so a delivery that read the old bound mask cannot leave the removed bit owing. A line's first binding is linked before its gate load, so a delivery that read the empty list entered first and is waited for, and its mask, which precedes its exit, reaches the controller before the receiver's first acknowledgement can unmask the line. A bound binding holds a counted reference on its Notification's object, so a `NotificationState` outlives every binding that names it, and the Notification teardown touches no route. The exit orders every access the delivery made to the `IrqBinding` before the Interrupt teardown frees its object, and to the `NotificationState` before a rebind or an unbind gives up the reference the binding held ([ipc-internals.md](ipc-internals.md) § Device IRQ delivery). |
| `GUARD_EPOCH` (the kernel-stack guard epoch) | `core/kernel/src/mm/stack_guard.rs` (decl; advanced in `hole` and, with shadow stacks on, in `close`; read in `flush_before_run` and `flush_if_behind`) | AcqRel `fetch_add` in `hole` and `close`, after the edit, which takes no lock | Acquire `load` in `flush_before_run` (every `schedule()` switch-in and `sched::enter`), before the CPU's whole-TLB flush, whose record is the epoch loaded then; and in `flush_if_behind` (with shadow stacks on: each timer tick that finds a thread running, each pass of the idle loop before it waits, and on riscv64 an S-mode store access fault) | The edit is published before the epoch it is stamped with; a CPU whose Acquire load reads an epoch at or past a thread's stamp therefore flushes after that thread's edit is visible and drops its stale guard translation. Each advance is an RMW on one chain, so every earlier hole is covered too. The same flush drops a stale not-present entry for any page a guard fill (`close`) made present again before the thread's hole, since that fill's edit precedes the advance of the hole: `close` runs before the slab's free, and the retype allocator's lock (Release at its unlock, Acquire at the next owner's lock) hands the page to the creator whose `hole` advances the epoch; a page reused as the thread's kernel stack is such a page, which is why the flush is the whole TLB rather than the guard page alone. A CPU whose record equals the epoch keeps no translation of a page as a shadow stack after the `close` that ended it, which is what lets riscv64 retry a store access fault on a CPU that is behind and halt on one that is not. A Relaxed advance or read, or a record of an epoch read after the flush, would let a CPU record an epoch whose edit it did not flush. |
| `TABLE_BASE`, `TABLE_LINES`, and `GATES` (the IRQ routing table and the delivery gates) | `core/kernel/src/irq.rs` (decl) | Release `store` of the gate slab's base, then of the table's base, then of its line count, once in `init_table` (Phase 5, BSP) | Acquire `load` of the line count, then of the table's base, in `route_of` (`dispatch_device_irq`); Acquire `load` of the gate slab's base in `gate` (`dispatch_device_irq`, and a change's wait) | Publication: a reader of a nonzero line count sees the base and the zero-filled table stored before it, and a reader of a non-null gate base the zero-filled gates. No source is routed or minted before `init_table`, so a delivery before it finds no gate, delivers nothing, and is acknowledged. |
| `VECTOR_ROWS` and `EID_ROWS`, and the `SlotEntry` words of their rows (per-CPU slot to source: x86-64 device vectors, riscv64 IMSIC identities) | `core/kernel/src/arch/x86_64/ioapic.rs`, `core/kernel/src/arch/riscv64/aia.rs` (decl); `SlotEntry` in `core/kernel/src/irq.rs` | `VECTOR_ROWS`: Release `store` of the slab base once in `init_vector_storage`, and `EID_ROWS` once in `init_eid_storage` (both from `init_ap_percpu_storage`, Phase 4, BSP, before any source is routed). Entries: SeqCst `store` (`SlotEntry::store`) under the IRQ routing lock, on the row of the CPU the source is routed or minted to: `Line` when a line is routed to the slot and `Unbound` when a message target is minted on it (`ioapic::assign_vector`, `aia::take_identity`), `Bound` by `irq::bind_message`, `Unbound` by `irq::unbind_message`, and `Free` when the slot is released (`ioapic::release_vector`, `aia::release_identity`); the x86-64 row's `cursor` is read and written only under that lock, Relaxed, and its `level_lines` written under that lock by `ioapic::route` and `ioapic::unroute`, Relaxed; its `check_countdown` is read and written only by the row's CPU's timer interrupt, Relaxed | `VECTOR_ROWS`, `EID_ROWS`: Acquire `load` in `vector_row`, `eid_row`. Entries: SeqCst `load` in `irq::deliver` after the CPU's gate entry, on the current CPU's row, reached through `ioapic::slot_for_vector` (`idt::irq_dispatch`) or `aia::claim` (`dispatch_external`), interrupt context, and in `ioapic::check_stuck_entries` inside the gate, which also loads the row's `level_lines` Relaxed before it; SeqCst `load` under the routing lock by its holder | Publication: the entry is stored before the controller is programmed to deliver the source to the slot (an x86-64 redirection entry, an APLIC target), or before the message target's capability is returned to its minter, so a delivery on the slot reads the source it was assigned; a clearing store pairs with the CPU's gate (the `DeliveryGate::seq` row). A delivery latched before a release reads `Free` and signals nothing, unless the slot was taken again before it was serviced, when it reaches the new owner as one spurious delivery. On a level-triggered x86-64 line a delivery latched before a release also leaves the entry's Remote IRR set until its EOI. The release's mask writes the entry from its kept low dword, whose Remote IRR bit is zero, which clears the bit on an I/O APIC that lists it read/write (the ICH9); on one that makes it read-only (the 82093AA) it stays set when the line is routed again before that delivery's EOI, and `ioapic::route` EOIs the pin before programming the line again. A stale `level_lines` read only runs or skips one check: the check judges only the slots it reads inside the gate. |
| `KEPT_ENTRIES` and `KEPT_ENTRY_COUNT`, and the `KeptEntry` words of their table (each GSI's kept x86-64 I/O APIC redirection-entry low dword, `low`, and the stuck-entry check's `marks`) | `core/kernel/src/arch/x86_64/ioapic.rs` (decl) | Relaxed `store` of `KEPT_ENTRY_COUNT`, then Release `store` of the table's base to `KEPT_ENTRIES`, once in `init_entry_storage` (Phase 5, BSP, before any GSI is routed). Words: Relaxed `store` of `low` by `ioapic::route`, and of `marks` by `ioapic::route` and the stuck-entry check (`check_line`), under `IOAPIC_LOCK` | Acquire `load` of `KEPT_ENTRIES`, then Relaxed `load` of `KEPT_ENTRY_COUNT`, in `kept_entries`. Words: Relaxed `load` of `low` by `ioapic::mask`, `ioapic::unmask` and `ioapic::unroute` (`write_kept`) and the check, and of `marks` by `ioapic::route` and the check, under `IOAPIC_LOCK` | The base's Release publishes the count stored before it and the zero-filled table. Every access to a word holds `IOAPIC_LOCK`, which orders it with the redirection-entry writes it goes with, so a mask or an unmask writes the word the last route kept. |
| `fault_badges` (per TCB, one per fault class) | `core/kernel/src/sched/thread.rs` (decl) | Relaxed `swap` in `ipc::fault::publish_bindings`, in the same `sched_lock` hold as the class's `fault_handlers` swap; the hold compares both old values with the new ones and, on a change, reads whether a delivery of that class is in flight (`ipc::fault::delivery_in_flight`) | Relaxed `load` in `fault_dispatch` (`pin_binding`), `ipc::fault::InheritedBindings::of`, and `sys_thread_get_fault_handler`, in the same `sched_lock` hold as the class's `fault_handlers` load | Published with the class's `fault_handlers` entry as one unit: the lock orders the pair, so a faulter reads the badge bound with the endpoint it pins. The value is the derivation badge of the bound Endpoint cap, not a binder-chosen word ([docs/fault-handling.md](../../../docs/fault-handling.md#security) § Security). |
| `receivers` (per Endpoint, `AtomicU32`) | `core/kernel/src/ipc/endpoint.rs` (decl); `EndpointState::note_receiver_filled` and `note_receiver_released` (from the slot hooks `note_slot_filled` / `note_slot_released`); `EndpointState::has_receiver` | `AcqRel` `fetch_add`; `SeqCst` `fetch_sub` | Acquire `load` in `has_receiver`, under `ep.lock` in `endpoint_call`, `endpoint_recv` and `endpoint_try_recv`, and in `end_receives` and the interrupt drain; `SeqCst` `load` in `park_in_slot`, after a receiver's lock-free publish | Count of capability slots naming the endpoint with the Receive right. A call or receive reads it under `ep.lock` and fails with `NoReceiver` at zero; the release whose decrement made it zero then has `ep.lock` taken and the queues drained, by its own thread or by the reaper, so a call either sees zero or queues before that drain, which releases it. A receive reads its own capability's slot header before the count, and the free closes that header with Release after the decrement, so a receive whose capability was the last reads zero. A receiver published without the lock and that drain meet through the `SeqCst` pair ([ipc-internals.md](ipc-internals.md) § Wait Queues, Ordering). |
| `fault_outcome` (per TCB) | `core/kernel/src/sched/thread.rs` (decl) | Release to `Pending` by `pin_binding` (in `fault_dispatch`'s `deliver_once`) under the thread's `sched_lock`, with the binding read that opens each delivery, or by `open_redirect` under the same lock for a redirected delivery; Release to `Resume`/`Declined`/`Forwarded`/`Redirected`/`RedirectRefused`/`Kill`/`Redeliver`/`NoReceiver` by the single wake-claim winner — `sys_ipc_reply` (genuine reply: `Resume`, or `Declined` or, for a `FAULT_REPLY_FORWARD` of a virtual-memory delivery, `Forwarded`, or for a `FAULT_REPLY_REDIRECT` `Redirected` or `RedirectRefused`, with the reply's word in `ipc_msg`), `dealloc_object(Thread)`'s dying-server arm (handler-thread destruction), the endpoint's send-queue drain (`release_waiters`: `NoReceiver`, through `stamp_no_receiver_deposit`), `release_unreplied_caller` and `release_displaced_caller` (a receive's release of a caller it bound earlier: `Kill`, through `stamp_cancelled_deposit`), `cancel_ipc_block` and the `endpoint_call` (including `rollback_uncommitted_call`) and `endpoint_recv` refused-park teardowns (a teardown: `Redeliver`, through `stamp_abandoned_deposit`), and `ipc::fault::claim_fault_park` (a fault-handler binding change, `redeliver_in_flight`: `Redeliver`); the claim is a `reply_tcb` CAS or `swap(null)`, or a send-queue unlink; a dying faulter's own `dealloc_object(Thread)` unlink records none (it never resumes) | Acquire `load` in `fault_dispatch` after `schedule()` returns; Acquire `load` in `ipc::fault::delivery_in_flight`, under the thread's `sched_lock` (a binder's in-flight check, which reads `Pending` as a delivery not yet given a disposition) | The disposition is written only by whoever wins the `reply_tcb` CAS (or, on the send queue, the unlink), so resume-vs-kill is unambiguous; the faulter reads it on resume. `Redeliver` makes the delivery again under the binding current then, `Forwarded` makes it again through the exception class, a decline for a kernel copy's fault, and `Redirected` makes it again to the endpoint in `fault_redirect`; any other value than `Resume` is treated as `Kill` (`Declined` reports the handler's reason), defensively covering a spurious wake that leaves `Pending`. |
| `fault_redirect` (per TCB) | `core/kernel/src/sched/thread.rs` (decl) | Release `swap` from null to the endpoint, with the reference it owns, in `sys_ipc_reply`'s `stage_redirect`, by the winner of the delivery's reply claim, before the `enqueue_and_wake` that records `Redirected`; AcqRel `swap` to null in `dealloc_object(Thread)`, after its wake-in-flight gate, which releases a reference no delivery took | Acquire `swap` to null in `fault_dispatch` (`take_redirect`) after `schedule()` returns on `Redirected`, which hands the reference to the next delivery | Single owner at a time: the claim winner writes it while the faulter is parked and the claim owns it; the faulter takes it once that wake resumes it, and a delivery is in flight only after its pass took the field, so a reply finds it null. The teardown's swap follows the gate, so a reply that won the claim of a dying faulter has stored it by then. |
| `upcall_pending` (per TCB) | `core/kernel/src/sched/thread.rs` (decl) | Release `store` of `true` in `ipc::upcall::post` under the target's `sched_lock`, after the Relaxed stores of `upcall_cookie` and `upcall_any_instruction`; Relaxed `store` of `false` in the take (`ipc::upcall::take`) under the thread's own `sched_lock` | Acquire `load` lock-free in the take's pre-check, which decides nothing; Relaxed `load` under `sched_lock` in the take, the post's pending check, `cancel_for_upcall`'s snapshot, and `commit_blocked_under_local_lock` | Every decision reads it under `sched_lock`, which orders it with the cookie and flag; the Acquire pre-check only lets a delivery point skip the lock when nothing is pending, and a post it misses is taken at the next delivery point, or refuses the next park. |
| `LOAD_BALANCE_TICK` | `core/kernel/src/sched/mod.rs` (decl, balancer) | Relaxed on `fetch_add` (sole writer is the loaded-path victim selection in `try_pull_balance`) | Relaxed on the same `fetch_add` (consumes the previous value) | Advisory random-victim seed; correctness does not depend on ordering — a stale value just biases victim selection slightly. |
| `CPU_COUNT` | `core/kernel/src/sched/mod.rs` (decl) | Relaxed on store (`init_storage`) | Relaxed on every read | Single-writer at boot; the SCHEDULERS_PTR Release publishes the storage; readers establish happens-before via the pointer load, not via CPU_COUNT itself. |
| `SCHEDULERS_PTR`, `IDLE_TCBS_PTR`, `IDLE_STACK_TOPS_PTR`, `LAST_NON_IDLE_TICK_PTR`, `IDLE_WAKES_PTR`, `IDLE_CPUS_PTR`, `AP_TSS_PTR`, `AP_GDT_PTR`, `AP_IST_STACKS_PTR`, `PER_CPU_PTR`, `CPU_APIC_IDS_PTR` | per-`AtomicPtr` declaration sites | Release on `store` in `init_storage` (including `percpu::init_storage`) and per-arch initialisers | Acquire on `load` in `scheduler_ptr`, `idle_wake_for`, `idle_cpu_set`, `idle_tcb_ptr`, `per_cpu_ptr`, `apic_id_for`, AP startup helpers | Publishes the zeroed and constructed slab to every CPU; the Acquire establishes happens-before with the storage construction. |
| `CORE_SLOTS_PTR`, `SIBLING_RING_PTR` | `core/kernel/src/topology.rs` (decl) | Release `store` in `topology::init_storage` (`CORE_SLOTS_PTR`) and in `topology::build_sibling_rings` (`SIBLING_RING_PTR`, Phase 8, once every AP is online) | Acquire `load` in `record_this_cpu`, `build_sibling_rings`, `sibling_after`, `busy_siblings` | Publishes the slab; for `SIBLING_RING_PTR`, every link written before the publication. A null `SIBLING_RING_PTR` reads as no siblings. |

**Rules:**
- The per-TCB `sched_lock` (a `crate::sync::Spinlock`, not an atomic; see § Cross-CPU TCB Ownership)
  is the serializer the Scheduling-group fields above rely on:
  `state`/`ipc_state`/`blocked_on_object`/`resident_cpu`/`wake_pending` are plain (non-atomic)
  fields written under it, and `queued_on`'s atomicity exists only for a well-defined cross-CPU
  guard read — not for lock-free synchronisation. It is listed here for cross-reference only. The
  load-bearing reads of `state` outside `sched_lock` are the exceptions § Cross-CPU TCB Ownership
  enumerates, each sound only because `Exited` is monotone. One is the probe in
  `running_thread_stopped` (the syscall epilogue's work path and the object-teardown spins), a
  volatile read that only decides whether to take
  this CPU's `scheduler.lock` and confirm, never the outcome itself. A lagging probe delays
  detection by one spin iteration, or until the thread next enters the kernel; a same-CPU write is
  always observed.
- Any new atomic in the scheduling or IPC path MUST be added to this table with its pairing
  rationale before merge; those of the sleep-list and lifecycle surface (`sleep_deadline`,
  `park_seq`, `expiry_pins`) are tabulated in
  [thread-lifecycle-and-sleep.md § Atomic Ordering for Sleep List and Lifecycle](thread-lifecycle-and-sleep.md#atomic-ordering-for-sleep-list-and-lifecycle),
  which this table defers to.
- Any change from Release/Acquire to Relaxed (or the inverse) MUST be justified against this table;
  "looks fine on x86" is not justification — the riscv64 build is RVWMO and is the binding test.
- SeqCst is permitted only where a Dekker-style fence pair is the proven pattern; new SeqCst uses
  MUST cite the proof.

### Lock-free readers of a CPU's run queues

A CPU's run queues, its `non_empty` mask and its `backlog_episode` are written only under its
`scheduler.lock`, by four writers: `link` (behind `enqueue` and `enqueue_at_head`),
`dequeue_highest`, `remove_from_queue` and `relink`. (`queued_on`, which the same writers set,
is ordered by the lock alone, as its row above says, and no reader below reads it.) These readers
take no lock:

- `has_runnable` (Acquire): the owning CPU's idle loop, as a hint before it masks interrupts and
  as the masked check before it halts.
- `backlog` (Relaxed loads of the mask and the episode): the owning CPU's tick, under its lock, so
  no sample but an exact read.
- `outranked` (Relaxed): the owning CPU alone, with interrupts masked, at a return to user mode
  and between two batches of a `SYS_MEMORY_ZERO`, a `SYS_MEMORY_WRITE` or a `SYS_MEMORY_COPY`
  (`syscall::long_call::stops_after_batch`, after an interrupt window, when `PREEMPT` is set).
- `owe_expired_slice` (Relaxed): the owning CPU's tick alone, with interrupts masked and no lock,
  when a slice expires in a preemption-disabled window; a thread linked after the read is found at
  the next expiry.
- `has_queued_thread` (Relaxed), through `has_no_work`: the softlockup watchdog's idle sample
  (`sched::cpu_has_no_work`, a window per BSP tick), the SMT core spread, and the idle push's choice
  of a target, which it reads again under the target's lock. `has_queued_thread` alone: the owning
  CPU's tick, before each push.
- `ranks` (Relaxed, with `current_level`): an RT wake's placement on any CPU (§ Wake Protocol
  Invariants, "The RT rule"), and the RT push's choice of a target (§ ThreadState Transitions,
  "The RT push").
- `displacement_requested`, `takes_displacement` and `owes_displacement` (Relaxed, with
  `current_level`): the owning CPU alone, with interrupts masked, at a return to user mode and
  between two batches of a direct-map store, after the Acquire take of a `PREEMPT` the request's
  Release post published it with (§ Wake Protocol Invariants, "The home pass"). The request is no
  queue state: it is written under `scheduler.lock` by a home link, the tick and `schedule()`, and
  the take is a swap.

Four invariants make their samples sound:

1. **Publication.** A writer whose read-modify-write of `non_empty` changes a bit (`link`
   setting one, `relink`, and `dequeue_highest` or `remove_from_queue` clearing the bit of the
   queue they leave empty) makes it Release, after its stores to the queues and, in `link` and
   `remove_from_queue`, to the episode, so an Acquire reader that reads the value such a write made
   sees those stores. The Relaxed readers learn the bits alone and read nothing behind them.
2. **No false empty.** A bit for a queue holding a thread other than the idle thread is cleared
   only by `dequeue_highest` or `remove_from_queue` taking that queue's last thread. `relink`,
   which moves a thread between the CPU's queues, sets the destination's bit before it clears the
   source's; both are read-modify-writes of one atomic by one CPU, so every value of the mask, in
   its modification order, names at least one queue while the thread stays queued. A sample that
   reads no queued-thread bit therefore read a value written while no thread but the idle thread
   was queued.
3. **Episodes.** The episode changes only at `link` into queues holding no thread but the idle
   thread (an even count two on, an odd one back to the even count before it) and at a
   `remove_from_queue` that leaves no such thread queued (the count one lower, odd). `backlog`, read
   under `lock` while such a thread is queued, reads an even count. Two equal reads are thus one
   backlog that the CPU's dispatch did not run dry between them
   ([scheduler.md § Load Balancing](scheduler.md#load-balancing)).
4. **What a sample decides.** The readers that gate on queued work act on a sample only where a
   later step closes it. The idle loop's masked check is closed by program order for the CPU's own
   links and, for a link on another CPU, by the wake IPI that invariant 1 of § Wake Protocol
   Invariants orders after it, or by the idle wake flag's clear (invariant 4); `outranked` is closed
   the same way, the IPI's own return to user mode reading again, and `schedule()` decides under the
   lock; the idle push re-reads its target's `has_no_work` and its own load under both CPUs' locks.
   A stale sample costs them a halt the IPI ends, a return to user mode the IPI's return re-decides,
   a futile lock round, or one of the idle push's attempts, never a lost thread. The `outranked`
   sample of `SYS_MEMORY_ZERO`, `SYS_MEMORY_WRITE` and `SYS_MEMORY_COPY` between batches decides
   only whether the entry ends as a continuation: a link it misses is read again after the wake IPI,
   taken in the next window, at the next batch's test, or at the syscall's own return, which runs
   the full decision, so a miss costs at most a batch; a false hit, a stale level, ends the entry
   early, and the next entry makes the rest of the call. `has_no_work`'s consumers act on one sample
   with no locked step after it: a missed thread makes the watchdog count the tick idle and restart
   its stall clock (§ Softlockup Watchdog states the cost), and makes the core spread count the
   sibling idle ([scheduler.md § SMT Awareness](scheduler.md#smt-awareness)). `ranks`' consumer acts
   on one sample too: a missed thread, or a level the CPU has since left, places an RT wake behind a
   thread it does not outrank (§ Wake Protocol Invariants, "The RT rule"). The RT push's consumer
   re-reads the target's ranks under its lock, so a stale sample costs it a futile lock round, save
   a running level the target records after its lock release, which costs the push's bound again (§
   ThreadState Transitions, "The RT push"). Invariant 2 keeps `relink` from making any reader miss a
   thread that stays queued.

A new writer of a CPU's run queues MUST keep all four: in particular, it moves a queued thread
with `relink`, never by an unlink and a re-link, which can show the queues empty to a reader
between the two. The host tests `a_relink_never_shows_a_lock_free_reader_the_queues_empty` and
`a_relink_moves_the_thread_to_the_new_level_and_keeps_its_episode` (`sched::run_queue`) cover
invariant 2 and the episode half of invariant 3 for `relink`.

---

## Process-Death and Parked-Thread Protocol

The kernel does not auto-cascade IPC unblock on process exit. The contract:

1. **`procmgr` is the authoritative driver** of process-death cleanup. When a process dies,
   `procmgr` revokes the process's capabilities; the kernel's revocation path (see
   [capability-internals.md](capability-internals.md)) drives the unblock cascade for objects whose
   last reference is dropped. The process-death sequence is specified in
   [process-lifecycle.md](../../../docs/process-lifecycle.md#process-death).

2. **Kernel-side unblock sites that DO exist:**
   - `event_queue_drop` (`core/kernel/src/ipc/event_queue.rs`): when the EQ refcount hits zero, any
     parked consumer is woken with its park stamped INTERRUPTED, so its `sys_event_recv` returns
     `Interrupted`.
   - `wait_set_drop` (`core/kernel/src/ipc/wait_set.rs`): detaches every member from its source
     under both locks, clearing the back-pointer, then wakes every thread blocked on the wait set
     itself, stamped INTERRUPTED.
     See [ipc-internals.md](ipc-internals.md) § Wait Set Add/Remove.
   - `endpoint_drop` (`core/kernel/src/ipc/endpoint.rs`, called by the Endpoint
     teardown): under `ep.lock`, a batch at a time (rule 5), releases every queued sender and every
     parked receiver as `release_waiters` does. Callers and receivers are stamped NO_RECEIVER, a
     queued fault sender `FAULT_OUTCOME_NO_RECEIVER`.
   - Notification teardown (`notification_drop`, `core/kernel/src/ipc/notification.rs`): under the
     notification lock, a batch at a time (rule 5), claims and wakes every queued waiter, stamped
     INTERRUPTED.
   - Thread teardown, dying server (`stop_thread`, `core/kernel/src/cap/object/mod.rs`): claims the
     bound reply client by `reply_tcb` `compare_exchange`, deposits INTERRUPTED (KILL for a
     fault-blocked client), and wakes it after the off-CPU and wake-in-flight gates, holding no
     lock; see
     [thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § `dealloc_object(Thread)` Drain
     Protocol.

   These dispositions are listed in [ipc-internals.md](ipc-internals.md) § Park Dispositions and
   Episodes.

3. **A wait-set member holds no reference on its source.** `core/kernel/src/ipc/wait_set.rs`
   holds raw `source_ptr`s into endpoint/notification/EQ objects, and a source's back-pointer names
   its set, but neither keeps the other allocated. Whichever is torn down first detaches the member
   under both locks: the source's teardown through `detach_dying_source` before its free, the
   set's through `wait_set_drop` (Lock Hierarchy rules 2 and 7). An occupied member read under
   `ws.lock` therefore names a source not yet freed, so `waitset_wait`'s readiness reads cannot
   dereference a dangling `source_ptr`. The protocol is in [ipc-internals.md](ipc-internals.md)
   § Wait Set Add/Remove (Member Lifetime).

4. **Thread death observers fire from the dying thread's exit path** (`post_death_notification`,
   `core/kernel/src/sched/mod.rs`). Each observer is a node of the observing queue's pool, holding
   the queue's `EventQueueObject*`, a `u64` correlator, and its chain link; the kernel posts the
   two-word entry `(exit_reason, correlator)` to each node's queue. This mechanism is the
   procmgr/svcmgr-facing API; it does not interact with the parked-thread protocol above.
   `SYS_CAP_BIND_DEATH` and `post_death_notification` serialise on the target thread's `sched_lock`:
   the bind links an observer node, drawn from the observing queue's pool, while the thread is live,
   and the death path reads the chain head under the lock before walking it and posting. A bind that
   arrives *after* the thread has exited reads the retained `exit_reason` (written before the
   `Exited` commit) and posts it to the new observer immediately, so a supervisor that binds after
   the thread was started never loses the death (#106 Window 2). When a post wakes a blocked
   observer, `post_death_notification` / `post_aspace_death_notification` route the wake through
   `select_target_cpu` + `enqueue_and_wake` — the same save-window-pinned producer path as every
   other waker (§ Target CPU selection). The walk (`post_death_walk`) takes the CPU's pending
   interrupts between batches of `OBSERVER_BATCH_NODES` nodes, as every interrupt-enabled window
   does, with preemption disabled, so the `Exited` thread stays `current` on its CPU until its
   `schedule()`, and the teardown that takes the chain, which waits until the thread runs on no CPU,
   cannot run before the walk ends. An interrupt there finds an `Exited` `current`: a timer tick
   writes its slice and runs the balancer but does not schedule (`sched::tick_switches`), a wake
   links another thread on a run queue and posts `PREEMPT`, a shootdown flushes, and an interrupt
   taken in kernel mode returns with no return work, so none switches the thread out or queues it. A
   death post that enqueued on the *dying* thread's CPU instead would bypass the `context_saved ==
   0` pin and land an observer still mid-block on a foreign CPU, whose `schedule()` then spins on
   the observer's in-flight register save; if the observer is concurrently mid-block on its own CPU
   the save never publishes and both CPUs deadlock (#289). The observer binding and posted payload
   are specified in [syscalls.md](syscalls.md#sys_cap_bind_death-47).

---

## Reaper Thread

The reaper is the one kernel thread besides the idle threads (`sched/reaper_thread.rs`). It runs the
loop of `cap::reaper::run`: tear down each object that was handed to it, take each delete that its
thread left in the middle on by a step between two of its own, with a sole-reference pass after
each, and wait when there is neither. Which objects those are, and what bounds the queue, is
[capability-internals.md](capability-internals.md#reaper) § Reaper.

- **To the scheduler it is a fair thread.** It has level 10, the middle of the fair range, at which
  a service is spawned by default, and no affinity, so placement, the load balancer and the idle
  push move it as they move a service, a wake places it by the same rules, and its slice and turn
  are charged as theirs. Every "is this the idle thread" test compares with the CPU's idle TCB,
  which it is not.
- **It is bound to nothing.** Its `address_space`, `cspace`, extended state, `iopb` and trap frame
  are null, as an idle thread's are, so `schedule()` loads the kernel root for it and clears the
  outgoing space's `active_cpus` bit as it does for idle: the reaper never holds a dying space's
  root, and no object's teardown stops it. No capability names it, so nothing holds it, changes its
  priority or affinity, or cancels its park.
- **It never returns to user mode.** Its context is an `arch::ThreadKind::Kernel`, which starts and
  stays with interrupts masked, as a syscall runs. What a return to user mode does for another
  thread it does itself: at the end of each interrupt window (`cap::object::interrupt_window`) it
  gives up its CPU to a queued thread that outranks it or that is owed the CPU for an expired slice
  (`reaper_thread::yield_if_outranked`, which makes the preemption decision of a return), and it may
  resume on another CPU. It opens a window after each step of a teardown, so a thread waits behind
  the reaper for one step at most ([capability-internals.md](capability-internals.md#teardown) §
  Teardown). With preemption disabled the window only takes the pending interrupts, which keeps a
  stretch that must stay on its CPU whole.
- **Progress.** As a fair thread it waits behind RT threads. Queued behind one that keeps its CPU,
  it is moved by the balancer as any fair thread is ([scheduler.md](scheduler.md) § Load Balancing):
  that CPU's tick pushes it to an idle CPU within a few ticks. It waits for as long as RT threads
  keep its CPU and every other CPU runs a thread at each of its ticks, a state only a holder of RT
  priority authority can make.

Its TCB is a static, and its kernel stack, with its shadow stack, is allocated in Phase 4 with the
idle threads'. Phase 9 queues it on the boot CPU before init, which outranks it
([initialization.md](initialization.md)). It is on the thread registry for the watchdog's dump,
which prints it as thread 0. It is counted by no field of `SYS_SYSTEM_INFO`.

---

## Off-Stack Scratch for Ceiling-Sized Arrays

Kernel scratch whose length is a compile-time ceiling (`MAX_CPUS`) MUST NOT be
allocated as a stack-local array in either context below. It MUST live off-stack
via one of the two idioms in the table.

- **Timer-ISR-reachable paths.** `sleep_check_wakeups` is inlined into
  `timer_tick`, which runs in the timer ISR (`isr_timer`, IST=0) on the kernel
  stack of whatever thread the tick interrupted. A ceiling-sized frame there
  overruns that borrowed stack; the sleep pop keeps its expired batch in its
  CPU's `SleepList::batch` instead, sized by `SLEEP_WAKE_BATCH`, not by a ceiling, and the
  expiries it carries to later ticks are linked through their own TCBs (`sched::expiry_carry`).
- **All-CPU-locks lifecycle paths.** The fallbacks for a thread linked off its resident CPU:
  `commit_all_locks` (the lifecycle commits') and `stop_ready_all_locks` (the address-space hold's
  stop, `sched/hold.rs`) each save one interrupt-flag word per CPU across the all-CPU-locks region
  (Lock Hierarchy rule 4). A `[u64; MAX_CPUS]` frame on the caller's syscall stack scales with the
  CPU ceiling — 64 KiB at `MAX_CPUS = 8192`.

The failure mode is silent and not size-checked by the compiler: the oversized
frame clobbers a saved return-address chain and the next `ret` faults with
`#PF rip=0` (reproduced for the timer-ISR case at ~5 % on x86_64 TCG-SMP;
PR #167).

| Off-stack idiom | Use when | Why no extra synchronisation | Site |
|---|---|---|---|
| CPU0-owned `static mut` singleton | The path runs in exactly one non-reentrant context — a CPU0-gated ISR path behind an interrupt gate (IF=0). | The path is non-reentrant, so the single buffer needs no lock. | No ceiling-sized site today; `OWED_WAKE_LAST` (`core/kernel/src/sched/mod.rs`), the owed-wake detector's fixed eight-entry persistence set, uses the idiom. |
| Per-CPU field on `PerCpuScheduler`, written under that CPU's own `scheduler.lock` | Several CPUs run the path serially and each needs its own slot. | Each slot is written only by the holder of that CPU's `scheduler.lock`; the all-CPU-locks region serialises every writer of a given slot, so the field needs no ordering beyond Relaxed (it is an `AtomicU64` only so the shared reference every CPU holds can reach it). | `saved_lock_flags` (`core/kernel/src/sched/run_queue.rs`) — per-CPU flag word for all three all-CPU-locks sites above (issue #168). |

Outside the two contexts above, no ceiling-sized stack array remains either: CPU
sets are `AtomicCpuMask` views over storage held with their object, as wide as
the boot's CPU count (`core/kernel/src/cpu_mask.rs`), and none is held by value
on a stack; `mark_bound_batch` (`core/kernel/src/sched/mod.rs`) prods each CPU
it finds running a bound thread inside its registry walk instead of collecting
a set.

---

## Softlockup Watchdog

Permanent kernel feature: a suite of wedge detectors sharing one once-per-boot dump latch
(`WATCHDOG_FIRED`, claimed via `watchdog_claim_dump`) and one dump body (`watchdog_dump(reason)`).
The first detector to trip wins; one dump per boot keeps the serial log readable, prevents a dump
storm when many CPUs observe the same stall, and the first dump is the uncontaminated evidence. The
dump is callable from any CPU in interrupt context. Every field it prints is read under the lock
that owns it or is atomic, and every such lock is only try-locked, so a wedged holder cannot
deadlock the dump (a contended lock prints as held and its fields are skipped), though every line it
prints still takes the console lock (`kprintln_direct!`) except in the hardlockup detector's dump (4
below), which prints through `kprintln_nmi!`: each CPU's `current` under that CPU's `scheduler.lock`
(which keeps the thread allocated, § Cross-CPU TCB Ownership step 8) and the thread's own
`sched_lock`; the sleep-list entries' ids and deadlines, each CPU's list in turn under its
try-locked lock (a leaf, so nothing is taken under it; a list whose lock is held is skipped; the
threads' states are printed by the registry walk), copied there and printed after the unlock; the
walked threads under the registry walk's `try_walk_batch` and each thread's `sched_lock`, copied
there and printed after that `sched_lock` is released (still under the registry lock); and a
`Blocked` thread's blocking source under that `sched_lock` (whose observed binding keeps the source
allocated, the argument of `ipc::lock_bound_source`) and the source's own lock. The owed-wake
detector (2 below) reads the walked threads' `sched_lock`-owned fields under each thread's
try-locked `sched_lock`, skipping a thread whose lock is held for that scan. The dump names threads
by id and prints no kernel pointer through `kprintln_direct!`, as [cross-boundary-disclosure.md §
Kernel console diagnostics](cross-boundary-disclosure.md#kernel-console-diagnostics) requires.

The registry walk is the one part of the dump whose length its callers choose, the number of live
threads, so the dump walks it one batch at a time (`try_walk_batch`, `REGISTRY_BATCH_COST`, a
printed thread costing `VISIT_ACTED_COST`, so at most 8 threads a batch): the tick whose detector
fired prints the header, the CPUs, the sleep list and the first batch, and the same CPU prints the
next at each later tick that finds a thread running, or at each pass of its idle loop, which does
not halt while the dump is owed (`watchdog_dump_resume`), the dump keeping its print turn until `===
END WATCHDOG ===`. A registry contended for `WATCHDOG_DUMP_CONTENDED_TICKS` (64) tick periods on end
cuts the walk short and ends the dump. From an overflow handler (4 below) the walk runs to its end
at once: that CPU is already hard-locked with interrupts masked, and when every CPU is, no later
tick comes.

Four detectors feed the latch:

**1. All-idle softlockup (BSP, every tick).** Detects CPUs that do not dispatch work that is
running or ready: every CPU stalled in kernel mode, the failure class userspace cannot observe,
because no userspace runs when every CPU is wedged, and ready work no CPU takes. An idle system,
whose every CPU runs its idle thread with nothing queued, is not a stall, however long it waits
and whatever it waits on (a deadline, a device interrupt, or a message).

`schedule()` stamps this CPU's last-non-idle-tick slot (`watchdog_mark_non_idle`; the per-CPU slab
`LAST_NON_IDLE_TICK_PTR` names) whenever it dispatches a non-idle thread; `timer_tick` additionally
stamps it when a tick that decides a reschedule (a slice expiry, or a fair thread's preemption for
RT) finds preemption disabled and must suppress the dispatch — a non-idle `current` taking timer
ticks inside a shootdown ack-wait is live, and without this stamp a map/unmap storm whose ack-waits
cover every CPU's slice expiries starves all stamps and false-fires the detector (the dump's serial
output then stalls the acks it misdiagnosed). The BSP `timer_tick` increments a global tick counter
and, on every tick, reads one window of the detector's sweep of the CPUs (`sweep_window`: at most
`CPU_SCAN_WINDOW`, 128, CPUs from the sweep's cursor, so a sweep of n CPUs takes ceil(n / 128)
ticks and a boot of up to 128 CPUs reads every CPU at every tick). For each CPU of the window it
samples whether the CPU has work: whether its `current` is its idle thread and no run queue but
the idle queue links a thread (`PerCpuScheduler::has_no_work`). A CPU asked to stop, or stopped
([cpu-stop.md](cpu-stop.md)), counts as one without work, by the stop request in its run-queue word:
the threads it queues wait for its start, not for a dispatch it missed. A sweep that finds every
CPU idle records the tick it ends at (`WATCHDOG_LAST_IDLE_TICK`, printed in the dump's header). The
detector fires at the end of a sweep when the system has not been seen idle for
`WATCHDOG_THRESHOLD_SECONDS` (3 s, converted to ticks at `ticks_per_second()`) and every CPU's
last non-idle dispatch, read by that sweep, is that old (`all_idle_tick`, which is host-tested).
The sample is recorded before the decision, so the stall clock restarts at the last idle sweep: a
thread that slept the threshold since the last dispatch, woken by a CPU's
`sleep_check_wakeups` at the same tick just before the check, has not waited undispatched at all.

The sweep bounds the BSP tick's cost: at most 128 CPUs' samples and 128 dispatch stamps per tick,
whatever the CPU count. Each window's reads stop at the first CPU that settles the sweep's answer
(a CPU with work, a recent stamp), and the later windows of that sweep skip them, so a busy system
reads about one CPU per tick. The stamps are read only while the system has not been seen idle for
the threshold, so the sweep under way when the stall clock reaches the threshold, some of whose
windows were read before it did, does not fire. Work left undispatched is
therefore reported at most 3 * ceil(n / 128) ticks after one walk of every CPU per tick would
report it: the last idle sweep can end up to a sweep after the CPU's work appeared, the sweep under
way when the clock reaches the threshold does not fire, and the next sweep fires at its end. In a
boot of up to 128 CPUs, where every tick is a whole sweep, the detector decides at every tick as
that walk would; at the 8192-CPU ceiling, with the 1 ms tick, the bound is 192 ms beside the 3 s
threshold.

The sample takes no lock: it reads each scheduler's `current`, `idle`, and `non_empty` atomics
Relaxed and dereferences no TCB, so a wedged scheduler-lock holder cannot stall the BSP tick and
the sample never contends a CPU's lock. It is therefore not one snapshot across the CPUs (only every
CPU's scheduler lock, taken on every BSP tick, would make it one), and above 128 CPUs a sweep reads
its CPUs over several ticks. Its windows are these:

- *False negatives.* A sample that misses a ready thread in transit (in a window § ThreadState
  Transitions lists between a `Ready` commit and its link; between two run queues during a migration
  or an idle push; or between `schedule()`'s dequeue and its `current` store, a dispatch that
  stamps) reads the system idle and restarts the clock, so a stall is reported only once a whole
  threshold passes with no such sample; a thread left on a run queue stays visible to every sample.
  A lost wake that leaves every thread blocked reads as an idle system: it is the owed-wake
  detector's (2 below) when one of its rules matches, and is reported by neither otherwise. A thread
  whose state is `Ready` but which no run queue links (a broken enqueue) reads the same way. A CPU
  wedged on its idle thread (inside a sole-reference pass) with nothing queued anywhere is reported
  only once work becomes ready and waits the threshold undispatched. Above 128 CPUs a sweep reads
  its windows at different ticks, so work that moves, between them, from a CPU the sweep has not yet
  read to one it has (an idle push, a migration) is missed the same way, by that sweep only.
- *False positives.* A non-idle `current` that takes no stamping tick for the threshold
  (interrupts masked that long) reads as stalled, and so does ready work whose CPU the host does
  not run for the threshold (an oversubscribed guest's descheduled vCPU). Above 128 CPUs a sweep
  reads each CPU's stamp at its window's tick, so a stall that ends within the sweep that read it is
  still reported once that sweep ends; it had lasted the threshold.

**2. Owed-wake detector (BSP, every `DETECTOR_SCAN_INTERVAL_MS`, 0.5 s).** Detects a single
`Blocked` thread whose wake is provably owed but never arrived — the lost-wakeup wedge signature
(#375), which the all-idle check never reports: while other threads run some CPU still
dispatches, and a system whose every thread is blocked is idle to it. A pass begins on
the cadence tick and walks the live-thread registry one batch per BSP tick (`try_walk_batch`; a
contended batch is tried again at the next tick) until the registry's end, where it decides, so the
timer interrupt reads one batch whatever the number of live threads. It reads each thread's fields
under its `sched_lock`, try-locked (a thread whose lock is held is skipped for that pass), with no
IPC-object dereference. Three rules: an expired `sleep_deadline` more than the 8 s grace window
(`WEDGE_GRACE_SECONDS`, unscaled; rules 2 and 3 also require the park to be older than it) below
the pop horizon of the list its `sleep_cpu` names (`SleepList::pop_horizon`: the tick of that
CPU's last pop that took every due entry, else the smallest deadline its batch left), not the
current tick, since a healthy sleeper is claimed, and its deadline cleared, by the first tick of
its list's CPU whose batch reaches it, and a due entry
behind full batches is still listed and owed nothing yet; `wake_in_flight` stuck set (a waker
claimed the thread but its `enqueue_and_wake` never completed — normally microseconds); and
`wake_pending` observed while `Blocked` (a coalesced wake survived the park commit that must consume
it). The `wake_in_flight` rule exempts `BlockedOnReply` and `BlockedOnFault`: those states hold the
flag from block entry until the reply as the dealloc gate (#160), so it is steady-state there rather
than an in-flight wake — a client parked in a long blocking RPC (a console read held by its server
until input arrives) must not fire the rule. The deadline rule is debounced by its grace window; the
other two must persist across two consecutive passes (`OWED_WAKE_LAST`, keyed by TCB pointer) so a
legitimately mid-wake observation cannot false-positive.
Indefinite waits (endpoint recv loops, reply waits) match no rule. Each park commit stamps
`park_started_clock` with the raw clock (`timer::clock_now`), which the age checks and the dump
convert to a tick (`timer::tick_at`), so a park pays no division.

**3. Timer-heartbeat cross-checks.** Every CPU stamps its `CpuDiag.tick_heartbeat` (its record in
the per-CPU `CPU_DIAG` slab) with `timer::current_tick()` on each `timer_tick` entry (`current_tick`
derives from a globally consistent counter on both arches — TSC / `time` CSR — so cross-CPU age
comparison is sound). Each AP compares the BSP's stamp against its own (`bsp_stall_check`): a BSP
wedged interrupts-off stops every BSP-hosted detector and the expiry of its own sleep list at once,
while the other CPUs keep expiring theirs, so the AP-side check is the only detector that can name
that state (#375). Symmetrically the BSP scans AP stamps (`ap_silence_check`) and fires on an AP
silent past the grace window. Each of its scans, one per `DETECTOR_SCAN_INTERVAL_MS`, reads one
window of a sweep of the APs (`sweep_window`, at most 128 APs), so in a boot of n CPUs a silent AP
is named at most ceil((n - 1) / 128) scans, ceil((n - 1) / 128) * 0.5 s, after its grace runs out:
one scan up to 129 CPUs, as a scan of every AP would, and 32 s at the 8192-CPU ceiling, where the
grace is 512 s. Both checks defer to an in-flight TLB shootdown, as below. A stamp of 0 is a CPU
that has not ticked yet, which no check names; a CPU that stops sets its own back to 0
([cpu-stop.md](cpu-stop.md) § The stop).

The observer's report would show only its own state, so before it prints, once it holds the latch,
it has the silent CPU print its own frame (`arch::current::interrupts::dump_remote_frame`). On
x86-64 that is an NMI backtrace request (§ `nmi_stub` / `nmi_handler`),
which a CPU wedged with interrupts masked still takes: its `rip` names where it is wedged. The
observer waits up to 1 s for the frame, so the frame's lines come before its own, which end with
`own_frame=true` when the frame was printed in time and `own_frame=false` otherwise. On RISC-V
there is no S-mode NMI, and a hart wedged with `sstatus.SIE` clear takes no supervisor interrupt,
so the report is the observer's alone and its line ends with `own_frame=false`.
`cargo xtask test wedge` wedges an idle AP, then the BSP, with interrupts masked on both
architectures and checks this report (see
[testing.md § Interrupts-off wedge](../../../docs/testing.md#interrupts-off-wedge-wedge-case)).

The heartbeat checks measure staleness in wall time, so their grace scales
with CPU count (`heartbeat_stall_ticks`, stepping at multiples of 128 CPUs:
<256 CPUs → 8 s, 256–383 → 16 s, 384–511 → 24 s, 512–639 → 32 s, and so on:
8 s × ⌊`cpu_count` / 128⌋, at least 8 s, up to 512 s at the 8192-CPU
ceiling). The 8 s base is sized above the slowest legitimate single-syscall
CPU occupancy observed (a debug-build aperture-mapping syscall held the BSP
just past 2 s on a slow TCG CI runner), and the CPU-count scaling covers
oversubscribed wide guests, where vCPUs legitimately starve of timer service
for seconds (the #376 512-vCPU runs saw a healthy BSP 2 s stale at ~7%
aggregate tick delivery). A real wedge exceeds any finite threshold — the
grace costs only detection latency. The owed-wake rules deliberately do not
scale: rule 1's pop-before-scan ordering and rules 2–3's two-scan persistence
ride the BSP's own cadence, which self-stretches under starvation.

Attaching GDB to a live guest (xtask `--debug-listen`) freezes every vCPU
while guest-visible time keeps advancing, so on resume the heartbeat checks
read the stop window as staleness and fire once, and so does the hardlockup
detector of a CPU whose overflow lands in a masked stretch before its next
tick. A dump immediately after a debugger detach is that artifact, not a wedge.

**4. Hardlockup detector (every CPU, its own counter's overflow).** Detects a CPU wedged in kernel
mode with interrupts masked when no other CPU is left to observe it: the all-CPU wedge, in which no
heartbeat check runs anywhere. It needs no observer, so it also names each CPU of the wedge. Each
CPU's kernel counter ([perfmon.md](perfmon.md) § The kernel counter) counts cycles (on riscv64
kernel-mode cycles, on x86-64 the unhalted cycles of every mode) and overflows after
`hardlockup::PERIOD_SECONDS`, 2 s, of them, or sooner where the counter cannot hold that period,
and its overflow interrupts the CPU whatever its interrupt-enable state: on riscv64 the SBI
Supervisor Software Events (SSE) local PMU overflow event, which the firmware delivers to
`arch::riscv64::sse`'s entry on a stack of the hart's own, a kernel stack above a guard page with
its record in the per-CPU `SSE_HARTS` slab, whatever `sstatus.SIE` holds; on x86-64 an NMI, which
the local APIC's performance-counter entry delivers and `RFLAGS.IF` does not mask, taken on the
NMI stack (§ `nmi_stub` / `nmi_handler`), with the counter's record in the per-CPU
`HARDLOCKUP` slab (`HardlockupWatch`). The handler re-arms the counter on every overflow and calls
`hardlockup::on_overflow`, which fires (`hardlockup::fires`, host-tested) when the interrupted
context ran in kernel mode with interrupts masked and the CPU's own `tick_heartbeat` is older than
twice `heartbeat_stall_ticks`, the heartbeat checks' grace (`hardlockup::stall_ticks`). A CPU with
interrupts enabled takes its timer and stamps its heartbeat, so an idle or a busy healthy CPU never
fires, whatever its counter counts, and a fire needs a masked stretch of at least twice the grace.
The period sets only when the check runs: a wedge is reported within one period after its two
graces run out.

The second grace orders the detectors. A CPU wedged while another CPU still ticks is the heartbeat
checks' to report, and they do within one sweep of their grace running out (at most
ceil((n - 1) / 128) * 0.5 s, less than the grace at every CPU count); the hardlockup detector of
the wedged CPU fires a grace after that, the same allowance for a starved observer as the grace
itself gives, finds the latch claimed, and adds the CPU's own frame and its `hardlocked` line
after their report. It is the first to report only a wedge no CPU observes: the all-CPU wedge, or
an AP wedged together with the BSP, whose `ap_silence_check` is the only check that reads an AP's
heartbeat.

A CPU that fires prints its own frame (the interrupted pc and registers) and
`watchdog: cpuN hardlocked (last=… now=…)`, once per CPU (`CpuDiag::hardlockup_reported`); the first
detector of the boot to claim the latch then runs the dump. The handler can interrupt any kernel
code with interrupts masked, a lock holder included, the console's and the kernel log's among them,
so it takes no lock it waits for: every line goes through `kprintln_nmi!`, which writes past a held
console lock, and the dump switches its own lines to it (`DUMP_FROM_NMI`). Every watchdog report
takes one print turn (`hardlockup::PrintTurn`, a wait of at most 5 s each), so no two reports' lines
interleave, although a detector's lines write past the console lock and the CPUs of an all-CPU wedge
overflow together: the all-idle, owed-wake and heartbeat checks take it with the latch
(`watchdog_claim_report`) and hold it through their whole report, a dump's registry walk, which goes
on at the later ticks of the CPU that began it, until its last line, `=== END WATCHDOG ===`, and
each detector takes it for its own lines. The turn records its holder, so a detector that interrupts
its own CPU's report prints at once instead of waiting on itself. An observer that holds the turn
while it waits for a wedged x86-64 CPU's frame waits on no turn: the CPU prints that frame from the
NMI before its own overflow check. Under its turn, before its frame, a CPU that fires flushes the
kernel log's unprinted records through the same writer ([kernel-log.md](kernel-log.md) § Flush), so
the console shows what the kernel logged before the wedge (`hardlockup::report`, whose order is
host-tested). It defers to an in-flight TLB shootdown, as the other detectors do.

Each CPU arms at every start, once its timer runs, and disarms as it stops
([cpu-stop.md](cpu-stop.md) § The stop) (`perfmon::arm_this_cpu`, `perfmon::disarm_this_cpu`,
`arch::current::pmu::arm_hardlockup`, `disarm_hardlockup`), and the boot log names the outcome:
`hardlockup: armed period=N cycles` from the boot CPU, or `hardlockup: not armed reason=R` (an AP
prints `hardlockup: cpuK not armed reason=R`, and only when it fails on a boot whose boot CPU armed,
since a boot CPU's reason of the platform is every CPU's). The reasons of the platform are
`no-sscofpmf` (no counter overflow interrupt), `no-sbi-pmu`, `no-sse` and `no-counter` (no kernel's
counter the detector can program: on x86-64 QEMU's TCG, and a KVM guest without a virtual PMU); any
other names the step the firmware refused, or on x86-64 `no-cycle-rate` (no TSC rate) or
`no-storage` (no `HARDLOCKUP` record). The riscv64 period is measured once, on the first hart that
arms, from `cycle` against `time` over 1 ms; the x86-64 period is taken at the TSC rate. Detection
is opportunistic: SBI SSE and Sscofpmf are optional, and so is an x86-64 PMU
([platform-requirements.md](../../../docs/platform-requirements.md)), and a CPU that cannot arm
leaves the all-CPU wedge to the next row of **Does NOT catch** below.

Under QEMU's TCG without icount the riscv64 detector's checks do not come at its period, and it
fires no earlier than on hardware. QEMU (the lines are 11.1.4's, CI's) counts the cycle event in
host time-stamp-counter ticks (`target/riscv/tcg/csr.c:1281-1307`,
`riscv_pmu_ctr_get_fixed_counters_val` reads `cpu_get_host_ticks()`) but schedules the overflow as
if the counter ran at the 10 MHz timebase (`target/riscv/tcg/pmu.c:284-295`,
`pmu_icount_ticks_to_ns`, which `riscv_pmu_setup_timer` at 429-477 uses), so by that reading a
period measured at a few GHz overflows some 600 s after it is armed rather than 2 s; the wedge
case's spin boots run under icount for that reason. A hart halted in `wfi` does not follow that
reading: the wedge case's halt boots leave one, and in CI it takes its checks within about a period,
so its detector reports it after the heartbeat check's report. That order rests on
`hardlockup::stall_ticks` alone, never on when the overflow comes. Under icount at `shift=0` (`cargo
xtask run --icount`) the counter and its overflow agree, since both count instructions, and on
hardware they are one: the mismatch is the emulator's. The wedge case's spin boots run at `shift=3`,
where the overflow comes after eight times the period's count, which delays the check and leaves its
verdict as it is. It moves only the time of the check, never its verdict, which reads the
interrupted mode, the interrupt mask and the CPU's own heartbeat at the moment the check runs: a
late check sees a wedge that is still there late, and a CPU that recovered, or never stalled,
unmasked or with a fresh heartbeat, as it is. QEMU also counts each event on one counter alone, the
first claimed for it (`target/riscv/tcg/pmu.c:297-339`, `riscv_pmu_update_event_map`), so a user
configuration (`SYS_PMU_CONFIGURE`) releases the kernel counter before it claims its own and claims
the kernel counter again after ([perfmon.md](perfmon.md) § The kernel counter): under QEMU the
detector is blind on a CPU while a configuration there counts cycles.

Tripwires outside the latch: the two `wake_pending` clears in `schedule()`
(the same-thread re-mark and the dispatch flip) print a single-shot line
(`WAKE_PENDING_CLEAR_TRIPPED`) if the flag was live when cleared — the only
sanctioned consumer of a coalesced wake is `commit_blocked_under_local_lock`
(§ Wake Protocol Invariants), so a live clear at either site is a lost wake
named at its exact destruction point.

Each per-CPU dump line carries a **spin-site breadcrumb**: a wedged CPU that never returned to the
scheduler is stuck in a protocol-spin, and the breadcrumb (`spin_site_enter`/`spin_site_exit`, set
around each gate) names which one — `dealloc:not-current`, `dealloc:context-saved`,
`dealloc:wake-in-flight`, `dealloc:as-active`, `dealloc:expiry-pins`, `irq:route-drain` (an IRQ
change's wait for the device-IRQ delivery running on the CPU that delivers the source it changed,
the wait on that CPU's `irq::DeliveryGate`: `irq::register`, `irq::unregister`, and
`irq::free_message`), `schedule:context-saved`, `regs:settle` (the register syscalls' wait for a
`Blocked` thread to finish switching out, `with_held_frame`), `fault:rebind` (a fault-handler
binding change's wait for a delivery opened under the old binding to commit its park,
`ipc::fault::redeliver_in_flight`), `hold:settle` (an address-space hold's wait for the space's
threads to leave their CPUs, `hold_space`), or `release:settle` (a release's wait for a thread it
starts to settle, `release_space`). The `dealloc_object(Thread)` gates carried no overlong-duration
warning of their own, so a wedge there showed only an opaque `current = Exited` in `SYS_CAP_DELETE`
(#351); the breadcrumb makes it explicit. The `schedule()` context-saved dispatch barrier reports
both ways: the breadcrumb names it in cross-CPU dumps, and its own single-shot warning fires after
100 ms of spinning (`CS_SPIN_WARN_US`, time-based so it is meaningful under TCG's variable
instruction rate).

Each per-CPU dump line also carries a **lock-wait breadcrumb**: a CPU spinning for one of the bare
spin locks of § Lock Hierarchy (the derivation lock, a `MemoryObject` read or write lock, a
retype-allocator lock, a wrapper pool lock, or the kernel page-table pool lock) records the lock
kind and the address of its state word once its first acquisition attempt fails
(`lock_wait_enter`/`lock_wait_exit`; the uncontended path stores nothing), and the dump prints the
kind and address. It does not read the state word: a breadcrumb gone stale between the dump's loads
can name storage since recycled to another object. The dump reads another CPU's breadcrumb racily:
it takes the kind before and after the word and prints only when both agree and the word is
non-zero, so a wait exited between the loads is skipped. These locks spin with interrupts masked,
inside a preempt-disabled window, or on the idle thread inside a sole-reference pass, so without the
breadcrumb a CPU wedged on one is indistinguishable from a silent or idle one. The dump also prints
the derivation lock's state word and the CPU stamped as its write holder
(`DerivationLock::debug_snapshot`), so a held lock with no spinning holder is visible as a leaked or
wedged hold. Under each per-CPU line the dump also prints the last syscall entered on that CPU, from
the dispatcher's per-CPU stamp (`note_cpu_syscall`); the syscall line reads no TCB or frame.

The dump then walks the live-thread registry (§ Thread Registry) and prints every registered thread
that is neither `Running` nor `Exited`. For a `Blocked` thread it shows the
`wake_pending`/`wake_in_flight` flags and a decode of `blocked_on_object`: whether the blocking
object still queues the thread as a waiter
(`queued`, from the thread's own wait-queue tag compared with the object's queue address, read
without a lock and without dereferencing the object; or `reply_is_self`)
or holds data while the thread is no longer queued (`count > 0`) — distinguishing a wake that was
never issued from one deposited but never linked. For a `Ready`/`Stopped`/`Created` thread it shows
`context_saved`/`queued_on`/affinity/`resident_cpu` — why a runnable thread is neither dispatched
by its wedged owner CPU nor stolen by an idle one (e.g. the save-window pin holds a
`context_saved == 0` thread on its owner). The per-CPU `current` dump shows only each CPU's
running/idle thread, so both victim shapes — a `Blocked` waiter on an IPC object, or a `Ready`
thread stranded in a wedged CPU's run queue — were invisible before this enumeration (#351).

**Cost:** per tick per CPU, one `current_tick()` read plus one Relaxed
heartbeat store (APs add one Relaxed load + compare for the BSP check); one
Relaxed counter increment per BSP tick and two early-exit loops over one sweep
window of at most `CPU_SCAN_WINDOW` (128) CPUs (the idle sample, which stops at
the first CPU with work, and, once the system has not been seen idle for the
threshold, the dispatch-stamp scan, which stops at the first CPU with a recent
dispatch); the AP-stamp sweep, one window of at most 128 APs per scan, runs only
on the 0.5 s cadence, and the registry scan, which that cadence starts, walks one
batch per BSP tick until the pass ends; one plain stamp store per park commit;
three Relaxed stores per syscall (the dispatcher's `syscall_nr` stamp on the
running TCB at entry and exit, which
feeds the lock-holder line, and its per-CPU `note_cpu_syscall` stamp at
entry, which feeds the per-CPU dump line); on a CPU whose hardlockup detector
is armed, one overflow handler, with its counter's re-arm, per 2 s of the
CPU's kernel-mode cycles on riscv64, with a release and claim of the kernel
counter per `SYS_PMU_CONFIGURE`, and per 2 s of its unhalted cycles in every
mode on x86-64, where a configure leaves the kernel counter alone. Zero dump overhead when healthy.

**Catches:** all-CPUs-idle with work queued (a lost reschedule: a thread
linked on a run queue no CPU dispatches); every CPU stalled with a non-idle
`current`; cross-CPU `context_saved` deadlock; a single thread
wedged `Blocked` while the system stays busy (owed-wake rules); a BSP or AP
wedged interrupts-off while at least one other CPU still ticks (heartbeat
cross-checks); every CPU wedged interrupts-off at once, on CPUs whose hardlockup detector is armed
(each CPU's own counter overflow).

**Does NOT catch:** every CPU wedged interrupts-off simultaneously on CPUs whose
hardlockup detector is not armed: an x86-64 CPU without a PMU the detector can
program (under QEMU's TCG every CPU), and a riscv64 hart without Sscofpmf or SBI
SSE (no heartbeat check runs anywhere — the all-idle detector is also dead
because its counter stops). A CPU wedged in a halt with interrupts masked, on
hardware whose cycle counter stops while the CPU halts (every x86-64 CPU, whose
kernel's counter counts unhalted cycles), counts no cycles, so its detector
never overflows; only the heartbeat checks of a CPU that still ticks report it,
and a halt of every CPU at once is not caught. A `Blocked` thread whose waker
genuinely never claimed it (no deadline, no `wake_in_flight`, no `wake_pending`)
is indistinguishable from a legitimate indefinite wait by TCB scalars alone and
is also not flagged; when every thread is so blocked, the system is idle to the
all-idle detector, whose remaining windows are listed under it above.

**Defers to an in-flight TLB shootdown:** a synchronous shootdown holds every
participating CPU (initiator preempt-disabled in `wait_for_ack`; peers spinning
in `pt_lock` or their own shootdown) until all remote CPUs ack. Under heavy
oversubscription that round-trip can exceed the threshold while still making
progress, so the all-idle detector, both heartbeat cross-checks and the hardlockup detector skip
firing
while `tlb_shootdown::any_pending()` reports any per-CPU request slot with
CPUs still to ack. The shootdown's own escalation ladder (§ IPI Watchdog
Ladder: at 0.75 s of listened time an NMI backtrace on x86-64 or a single logged
warning on RISC-V, `crate::fatal` at 5 s in arch `wait_for_ack`) is the authoritative detector
for a genuinely stuck IPI. A non-shootdown stall is decided again once the
pending slots drain: by the all-idle detector at the end of its next sweep (the
next tick up to 128 CPUs), and by the AP-silence check when its sweep next reads
the silent AP. The detection bounds stated above count no tick or scan that a
pending shootdown defers.

**Why kernel-side:** when every CPU is in kernel mode, no userspace monitor gets dispatched. The
dump reads per-CPU scheduler state without blocking on a scheduler, sleep-list or registry lock a
stalled CPU may hold (its output still takes the console lock).

**Bounded-spin diagnostics elsewhere:** the protocol-required spins (the `context_saved` Acquire
spin in `schedule()`, which also reports a spin-site breadcrumb as above; the waits of
`stop_bound_batch` and `wait_until_aspace_inactive`; and the hold's and release's settle spins)
carry single-shot overlong-duration warnings. These are not the watchdog; they fire only when the
spin overruns and identify the stuck participants. Zero overhead in healthy paths.

---

## Thread Registry

`core/kernel/src/sched/thread_registry.rs` holds every live non-idle TCB on one of a set of
intrusive doubly-linked lists, one per CPU, threaded through each TCB's `registry` links. A TCB is
on the list of the CPU that created it, which its `registry_cpu` names for its whole life, and each
list has a lock of its own (*the registry lock*, below, is the lock of the one list at hand; Lock
Hierarchy rule 3), so creates on different CPUs, and deletes of threads created on different CPUs,
do not wait for one another here. The set is the generic, host-tested `SplitRegistry` of
`core/kernel/src/sched/split_registry.rs`, over the `RegistryList` and its walk cursors of
`core/kernel/src/sched/registry_list.rs`. It serves four readers: the softlockup watchdog, which
enumerates `Blocked` waiters that the per-CPU `current` dump cannot reach; object teardown, which
finds every thread bound to a dying `CSpace` or `AddressSpace`; the address-space hold and release,
which find every thread of the held space
([thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § Address-Space Hold); and the
teardown of a `CSpace` again, which frees its threads' port-binding tables before the pool that
funded them goes ([capability-internals.md](capability-internals.md) § IoPort Bindings).

**Membership.** `register` splices a TCB onto the head of its list; `unregister` removes it.
A thread is registered in `sys_cap_create_thread` as soon as its TCB is
constructed — before its capability is inserted, because the TCB already names
its `CSpace` and `AddressSpace` and a teardown of either must find it (the
rollback arm unregisters before freeing the TCB) — and on init's bootstrap
thread. It is unregistered by its teardown (`free_thread`) strictly before
the TCB is poisoned/freed: a walk dereferences a node only under
its list's lock, and keeps no pointer to one across a release of it but
its cursor, which the unregister moves on, so unlinking before the free
guarantees no walk observes a dangling node. Idle TCBs are deliberately not registered — they are
never `Blocked`, bound to no object, and already shown by the per-CPU `current` dump.

**Walk.** A walk takes the lists in CPU order and holds one list's lock at a time. It spends
`REGISTRY_BATCH_COST` (64) before it lets go of a lock and opens a window: a thread it passes costs
1, one its visit acts on, under that thread's `sched_lock` and at most its resident CPU's lock,
costs 8, and taking a list costs 1. It resumes from a cursor, a `Cursor` attached under the lock to
the list it stands in, which `unregister` moves off a thread it unlinks and `register` never passes
(a new thread goes onto its list's head, behind every cursor there). A walk therefore visits once
each thread registered for its whole span, never one after its unregister, and it may miss one
registered after it began. It takes the lock of every list, an empty one too, so a thread it misses
was registered after the walk let go of that list's lock, and its creator, which registers under
that lock before it looks again at what it created the thread into, then sees everything the walker
wrote before the walk. Every caller is complete by that: a thread bound to a dying object after
phase 1 is sent back to phase 1 by phase 2 (below), a thread created into a held space has its start
deferred (the space is `Holding` before the walk), and one created into a dying `CSpace` fails its
creation's revalidation. A walk's steps on a list are bounded by the list's length when the walk
came to it, so a list corrupted into a cycle is detected when a walk outruns it. `for_each` blocks
on each list's lock, opens an interrupt window between batches, and visits every node: teardown must
not skip a thread, and a cycle halts the kernel (`fatal`), since a thread it cannot reach could
still be running on the object being freed. `try_walk_batch` walks one batch per call, taking a lock
with a non-blocking `try_lock` (it runs in the watchdog's interrupt context), on a cursor
(`TryWalk`) of its caller's that stays attached to its list between calls, as `for_each`'s does
across its windows: the owed-wake scan and the dump each own one; the scan calls once per timer
tick, and the dump once per tick or idle-loop pass, until the walk ends. If the lock is contended (a
register, unregister or other walk in flight on that list) before the call has moved on, the call
reports it and the caller tries again at its next call; the dump cuts its walk short once the lock
has been contended for `WATCHDOG_DUMP_CONTENDED_TICKS` (64) tick periods on end, so a CPU that died
holding a list's lock ends it rather than keeping it forever, since the watchdog must never block,
and a cycle ends its walk of that list.

**Object teardown (`stop_bound_batch`).** Deleting the last capability to a `CSpace` or
`AddressSpace` must not free storage a bound thread is still using, so the teardown of either type
first stops every thread bound to it, a step of the teardown a call. Phase 1 (`mark_bound_batch`)
walks the registry under its lock, one batch a call — a TCB a batch is given cannot be unregistered,
and so cannot be freed, until the batch ends — and for each bound thread not already `Exited`:
cancels its IPC block if `Blocked` and writes `Exited` under its `sched_lock` and its resident
CPU's lock (draining its run-queue link), in one pass of the park-cancelling commit
(`commit_cancelling_park_once`, a pass of `commit_cancelling_park`), with `EXIT_KILLED` recorded as
its retained exit reason in the same hold (the commit posts no death event — an observer bound
afterwards receives the retained reason through the bind; a commit refused because the thread exited
on its own meanwhile writes neither, so the thread keeps its own reason; a thread stopped mid-exit,
whose own exit commit then loses, still posts its own reason — only the retained value says killed),
and records the CPU it was running on, and `mark_bound_batch` prods that CPU at once, inside the
walk: one IPI per bound running thread, sent under the registry lock with interrupts off, inside its
batch (`wake_idle_cpu` takes no lock and waits on no remote CPU). The teardown keeps the walk's
place (`StopWalk`) in its state. A pass whose commit is refused, because the thread was woken, ran
and parked again inside it, leaves that thread for another walk: no window may open under the
registry lock, so the walk that met a refusal ends with a batch left, and a later step begins a new
walk, until a walk meets no such refusal. No TCB pointer is kept across a release of the lock. Each
walk finds the bound threads again through the registry, so a thread a later walk reaches is
registered, and so allocated, for its visit, and one freed meanwhile was committed `Exited` by its
own `dealloc_object(Thread)` before it was unregistered; a thread the refused pass left is not
`Exited`, so the next walk passes it again. Phase 2, in the step whose batch ends a walk, then spins
— interrupts enabled, preemption disabled, as the dealloc UAF gate does — until no CPU other than
the caller's has a bound thread as `current`. A bound thread found `current` but not `Exited` was
bound after the walk (a `sys_cap_create_thread` whose unlocked cap lookup raced the object's last
delete); the step then ends with work left, and a later one returns to phase 1 for it. The spin has
no bound and warns once after 100 ms. It never ends while a bound thread is `current` on a CPU that
`fatal` halted, which never schedules again. `wait_until_aspace_inactive` (below) likewise never
ends while a CPU that `fatal` halted still has the address space's `active_cpus` bit set, halted
between the `current` hand-off and `schedule()`'s address-space switch.

*The caller is itself stopped.* `stop_bound_batch` returns `false`, and does not wait, when the
running thread has been marked `Exited`: it was bound to the object (it deleted the last capability
to its own `CSpace` or `AddressSpace`, directly or through a teardown cascade), or a concurrent
teardown on another CPU stopped it while it waited — two teardowns each bound to the other's object
would otherwise spin on each other forever, both preempt-disabled, so every iteration of the phase-2
spin re-reads the running thread's own state. The teardown then pauses, the stopped caller's syscall
ends at the pause, the caller is scheduled away, and the reaper, which is bound to no object, goes
on with the teardown and waits until the bound threads, all `Exited` by then, are off their CPUs.
One left `current` on a CPU that `fatal` halted never leaves it, and the reaper then spins forever;
the machine is halting.

*AddressSpace root free.* `current` changing hands is not enough for an
`AddressSpace`: the CPU switching away loads another root (the incoming
space's or the kernel's) and only then clears its `active_cpus` bit, after the
hand-off and outside the locks (`schedule()`'s address-space switch). The
teardown of an `AddressSpace` therefore also spins in `wait_until_aspace_inactive`
(breadcrumb `dealloc:as-active`) until `active_cpus` is empty before freeing
the root page table; nothing can set a bit anew, because every bound thread is
`Exited` and off every run queue and the dispatch flip aborts on an `Exited`
candidate before the switch. This spin bails the same way as phase 2 if the
running thread is stopped meanwhile.

Stopped threads are dead but not freed — each Thread object lives until its own last capability
goes, and `dealloc_object(Thread)` then runs its full drain protocol on an already-`Exited` thread
that is off-CPU, except one left `current` on a CPU that `fatal` halted, whose drain never completes
(invariant 3 of [thread-lifecycle-and-sleep.md § `dealloc_object(Thread)` Drain
Protocol](thread-lifecycle-and-sleep.md#dealloc_objectthread-drain-protocol)). The off-CPU wait
itself is the shared `wait_until_off_cpu`, which bails as phase 2 does. The unlocked cap lookup in
`sys_cap_create_thread` is not a window either: after `register`, the syscall looks both
capabilities up again and requires the same objects. A teardown that ran between the first lookup
and the registration removed the last capability to its object, so the second lookup fails and the
create rolls back; a teardown that starts after the registration finds the thread in the walk.
`sys_thread_start` is not a window: its commit refuses a target that is not `Created` under the
target's `sched_lock`, and its link refuses an `Exited` one (§ ThreadState Transitions), so a thread
the walk stopped cannot be revived and linked behind the `current`-only phase-2 scan.

**Not a scheduling structure.** The registry is never read on any hot path; it
adds one lock acquire at thread create/destroy and a walk per `CSpace` or
`AddressSpace` teardown.

---

## Summarized By

[core/kernel/README.md](../README.md),
[Architecture Abstraction Layer](arch-interface.md),
[Capability Subsystem Internals](capability-internals.md),
[Stopping and Restarting a CPU](cpu-stop.md),
[Kernel Cross-Boundary Disclosure Inventory](cross-boundary-disclosure.md),
[Kernel Initialization Sequence](initialization.md),
[IPC Subsystem Internals](ipc-internals.md),
[SMP Scheduler/IPC Hotpath Redesign — per-TCB `sched_lock` (authoritative serializer)](sched-ipc-redesign.md),
[Scheduler Internals](scheduler.md), [Syscall Interface Specification](syscalls.md),
[Thread Lifecycle and Sleep List Invariants](thread-lifecycle-and-sleep.md),
[Coding Standards](../../../docs/coding-standards.md),
[Fault Handling](../../../docs/fault-handling.md)

