# IPC Subsystem Internals

This document covers the implementation of the IPC subsystem. IPC semantics —
the call/reply model, notifications, event queues, wait sets, and capability transfer —
are specified in [docs/ipc-design.md](../../../docs/ipc-design.md). This document
describes how those semantics are implemented in the kernel. How a wait at any of these objects
begins and ends, and what MUST hold of it, is specified in [wait-protocol.md](wait-protocol.md).

The IPC subsystem comprises four kernel object types:

1. **Endpoint** — synchronous call/reply rendezvous point
2. **Notification** — coalescing asynchronous bitmask notification
3. **EventQueue** — ordered asynchronous ring buffer
4. **WaitSet** — multi-source aggregation for multiplexed waiting

---

## Endpoint (`core/kernel/src/ipc/endpoint.rs`)

### Object Structure

```rust
#[repr(C)]
pub struct EndpointState
{
    /// The lock, which serialises every non-atomic field that changes after
    /// construction (the two queues, the call/recv rendezvous, and the
    /// wait-set link), and in `waiters` the send queue: the threads waiting
    /// to send (callers blocked in SYS_IPC_CALL), FIFO.
    header: SourceHeader,

    /// 1 iff the send queue is non-empty: the atomic shadow the wait-set readiness
    /// check reads without the lock.
    send_nonempty: AtomicU32,

    /// Number of capability slots, in every CSpace, that name this endpoint
    /// with the Receive right. A call or receive reads it under `lock` and
    /// fails with NoReceiver at zero.
    receivers: AtomicU32,

    /// Threads waiting to receive (servers blocked in SYS_IPC_RECV): a
    /// WaitQueue in arrival order, beside the receivers published in the
    /// CPUs' parked-receiver tables (§ Wait Queues).
    recv: RecvQueue,

    /// Registration with a wait set, if any: the back-pointer and this
    /// endpoint's member index in that set.
    link: WaitSetLink,

    /// The round of the interrupt drains, raised by each under `lock`; a
    /// receiver joining `recv` is recorded with the round it finds, and the
    /// receive of a queued receiver of an earlier round has ended.
    recv_round: u32,
}
```

The endpoint's retype slot holds the 32-byte `EndpointObject` wrapper, the 48-byte state, and then
the endpoint's slot hints, two bits for each CPU of the boot (§ Wait Queues), so its retype debit is
80 bytes and a byte for every four CPUs (`ipc::endpoint::retype_bytes`), fixed for a boot and
reported by `SYS_SYSTEM_INFO` as `EndpointRetypeBytes`: the 128-byte bin up to 192 CPUs, the
512-byte bin up to 1728, and whole pages above. `repr(C)` fixes the state's order, which
`ipc/endpoint.rs` asserts: the fields a call or a receive touches (the header, `send_nonempty`,
`receivers`, and the receive queue) take bytes 32 to 63 of the slot's first 64-byte cache line, and
the wait-set link, which a call reads only when it queues, and `recv_round`, which a call reads only
when a receiver is queued and a receive only when it queues, end the state at byte 79. Every CPU's
hint is at byte 80 or later, outside that line. `SYS_CAP_CREATE` zeroes the hints.

`receivers` is raised when a slot with the Receive right on the endpoint is filled and lowered when
one is freed or buried or its dying CSpace releases it (`note_receiver_filled` and
`note_receiver_released`, called from the generic slot hooks `note_slot_filled` and
`note_slot_released` that a slot's fill and free call; see
[capability-internals.md](capability-internals.md)). Increments are `AcqRel`, decrements `SeqCst`,
the read (`has_receiver`) `Acquire`. Zero is final: a slot with the Receive right is filled only
from another one (a derive or move) or at creation, so once none is left no thread can receive on
the endpoint again. A fault-handler binding holds a reference to the endpoint, not a capability
slot, and is not counted; a wait-set membership holds neither. The endpoint keeps no state field:
the pseudo-code below tests the queues directly (a waiting receiver is a non-empty receive queue, a
waiting sender a non-empty send queue).

### Wait Queues

Every blocked thread is linked into its object's queue through intrusive link fields in the TCB,
used only while the thread is blocked on an IPC object (a blocked thread waits on one object, so
one set of links suffices). No separate allocation. Threads are served in arrival order, except an
endpoint's receivers (below).

- Every IPC source keeps `ipc::WaitQueue`s (an endpoint two, its header's `waiters`, the send queue,
  and `recv`; a notification, event queue, or wait set one, `header.waiters`): a circular doubly
  linked list through `tcb.ipc_wait_next` and `tcb.ipc_wait_prev` storing only its tail (the head is
  the tail's successor), so it is pointer-sized. Each queued TCB's `ipc_wait_queue` tag names the
  queue, so push, pop, removal of any waiter, and the membership test are O(1) and touch only the
  TCBs they link or unlink.
- An endpoint's `recv` queue is a `RecvQueue` (`ipc/recv_park/mod.rs`): a `WaitQueue` of the
  receivers parked under the endpoint's lock, beside the receivers published without it in the
  CPUs' parked-receiver tables, `PerCpuData::recv_parked`.

**Receiver order.** Callers on an endpoint's send queue are bound in arrival order. A call from a
CPU that queues no thread but its idle thread first claims the receiver its own CPU's table holds
for the endpoint, without the endpoint's lock. Any other call, and one that finds no such receiver,
takes the lock, then the longest-waiting queued receiver (the newest, while the front of the queue
holds receivers whose receives an interrupt drain has ended, below), else a receiver published in a
CPU's table, scanning the CPUs in index order; on a machine of more than one NUMA node the CPUs of
the caller's node are scanned first, in index order, then every other CPU, so a call goes to a
receiver on its own node whenever one is published there (`RecvQueue::claim_parked_near`). Each CPU
is scanned once either way, and on one node the locked path adds only the test of the node count. A
call that finds no receiver queues as a sender, and the receiver that binds it is whichever comes to
the endpoint first, of any node. A CPU's table holds at most one receiver of an endpoint, the first
to park on it from that CPU; a later receiver of the endpoint parking from the same CPU joins the
queue. The occupancy condition is the one under which the synchronous wake rule runs an RT receiver
on the caller's CPU, a fair one being passed there whatever the CPU queues (scheduling-internals.md
[§ Target CPU selection](scheduling-internals.md#target-cpu-selection-select_target_cpu)), so a
receiver parked on the caller's CPU, or one hard-pinned there, is woken there with no wake IPI. A
fault delivery takes its handler through the same call path, and a receive binds callers in arrival
order. Receivers are not served in a fixed order among themselves: a receiver in a table can wait
while queued receivers serve, which delays no caller, since a call finds a receiver whenever one is
parked.

**Parked-receiver table.** Each CPU's table holds `RECV_PARK_SLOTS` (4) slots of three atomic words:
a receive queue's address, the receiver, and the record's stamp, a count of the CPU's parks whose
top four bits mark the record's state. A receive that finds no caller queued and the endpoint still
receivable parks in its CPU's table, with interrupts masked and no lock held (§ Receive Path, step
3), in the slot its hint names when that slot names its queue and is empty; else on the queue, under
the lock, when that slot holds a record (another receiver of the endpoint from this CPU); else in an
empty slot; else in the slot recorded longest ago, whose receiver it first evicts to that receiver's
endpoint's queue. It writes the queue and receiver words, then publishes the stamp, tentative, and
settles it once it has read whether it may wait (Ordering below). The TCB keeps its slot's address
in `recv_park_slot`, which a push onto the queue clears.

A record is claimed by a compare-and-swap of its stamp: by the call that takes the receiver, by the
receiver's own withdrawal, or under the endpoint's lock by the `release_waiters` drain and by a
removal (a teardown, an upcall or a timed receive's expiry through `cancel_park`, and the Thread
dealloc unlink), all through `RecvQueue`. The winner owns the receiver's park episode. A reader acts
on the words it read only through a claim of the stamp it read, which fails once the slot holds
another record, so a slot reused for another endpoint, or a receiver that parked again or whose TCB
was freed and reused, is never claimed for the record read. A record is in one of five states:

- **tentative** (`PARK_TENTATIVE`): published, its receiver reading whether it may wait. No claim
  takes it: a holder of the endpoint's lock that meets one in its scan spins until it settles, live
  or empty. The spin is bounded as the pinning spin below is: the receiver runs with interrupts
  masked, takes no lock and makes a few loads and one store before it settles the record;
- **live**: a count alone, claimable by any of the above, which empties the slot;
- **pinning** (`PARK_PINNING`): a call on the owning CPU won it without the lock and is pinning the
  receiver for its wake;
- **in transit** (`PARK_TRANSIT`): the owning CPU is moving the receiver to its endpoint's queue;
- **taken** (`PARK_TRANSIT | PARK_TAKEN`): a transit whose receiver the endpoint's side owns: a
  holder of the endpoint's lock took it, or the owning CPU linked it to the queue.

**The local claim.** A call claims the receiver in its own CPU's slot by a compare-and-swap of the
live stamp to the pinning one, stores the receiver's `wake_in_flight`, and empties the slot with a
Release store (`RecvParkTable::take_local`): three accesses and no call between them, with
interrupts masked, which a debug build checks, and no lock held. A removal holding the endpoint's
lock and the receiver's `sched_lock` that meets the pinning record spins until the slot empties,
then loses the claim and sees the pin, on which the dealloc's gate then waits. That spin and the one
on a tentative record are the waits under an endpoint lock the tables add; it lasts at most the
claimant's two stores.

**Eviction.** The owning CPU, with interrupts masked, puts the oldest record in transit by a
compare-and-swap (a claim that empties the slot first leaves it an empty slot), takes the evicted
endpoint's lock, links the receiver at the tail of that queue, with the endpoint's round (Interrupt
drain below), unless a holder of the lock took the record, marks a record it linked taken, releases
the lock, and publishes its own receiver into the slot, which ends the transit. The endpoint's send
queue is empty when the eviction links the receiver, which a debug build checks
(`RecvQueue::link_evicted`): a call that queued after the receiver's publish took the record in its
scan, and one queued before it made the receiver retract its record (Ordering below). A record a
holder of the lock took is not linked, and the calls that found no receiver after that take may be
queued when the evicting CPU takes the lock. A holder of the evicted endpoint's lock that meets an
untaken transit (a call's scan, a removal, the drain) takes it by a compare-and-swap to the taken
state and owns the episode; no holder of an endpoint lock waits on a transit. The one wait on a
transit is the release drain's, after its last release of the endpoint's lock
(`RecvQueue::wait_transits`): an evicting CPU reaches the endpoint until its publish, so the drain
waits for that before the endpoint's dealloc frees it. It decides on the stamp alone: it waits while
the slot each CPU's hint names holds the transit it first read there, whatever queue that transit
names, since the publish's `SeqCst` stamp store orders the evicting CPU's release of the lock before
the free, and the queue word, which the publish writes before the stamp, orders nothing. The wait is
bounded: the transit runs with interrupts masked, so it is never preempted, and it takes one lock,
the evicted endpoint's ticket lock, holding no other, so it waits at most for the hold sections of
the other CPUs queued before it (at most the boot's CPU count less one), none of which waits on a
transit.

**Ordering.** A receiver's lock-free park and a call that finds no receiver meet as two stores and
two loads: the receiver publishes its stamp, then loads `send_nonempty`, the endpoint's `receivers`
and its own capability's slot header (`NamedCap::held`: in its slot, used and not barred,
[capability-internals.md](capability-internals.md) § Receives Through a Capability), and settles the
stamp; the caller links itself on the send queue, stores `send_nonempty`, then scans the tables
again. These accesses, the stores of the slot hints and the drain's decrement of `receivers` are
`SeqCst`, so the single total order of `SeqCst` operations puts one side's load after the other
side's store: the receiver sees the queued caller and retracts its record to take the locked path,
or the caller's scan meets the record, waits while it is tentative, and claims the receiver and
unlinks itself. No claim takes a tentative record, so a retraction cannot lose, and no call takes a
receiver that is about to retract. The release drain meets a late publish the same way: it
decrements `receivers` before it scans, and the receiver loads the count after its publish and
retracts. The free of any capability that a receive came through, and the bar a call sets on one it
carries, meet it the same way: each changes the slot's header by a read-modify-write, the interrupt
drain that follows it issues a `SeqCst` fence before it reads the hints and the slots, and the
receiver's load of the header is `SeqCst`. A receiver the drain's scan misses therefore reads its
capability as gone, or holds another. A receive that takes the endpoint's lock reads its
capability's header again under it (`receive_refused`) before it binds a caller or joins the queue:
a hold that comes before the drain's first leaves the receiver where the drain finds it, and a later
one reads the free. The free takes no endpoint lock, so such a hold can also meet it half done. The
free lowers `receivers`, then closes the header with Release, and the receive loads the header, then
the count (`Refusal::of`): a load that reads the capability gone acquires that close, so the count
it reads next is the one the free lowered. A receive whose capability was the last therefore returns
`NoReceiver`, and `Interrupted` only while another was left. A burial
([capability-internals.md](capability-internals.md#unfinished-revokes) § Unfinished Revokes) makes
the same two writes in the same order, and the drain follows from whichever CPU frees the slot. The
model in `ipc/recv_park/model.rs` runs every interleaving of a park, an eviction, a local and a
locked call, a removal, the free of a receiver's capability with its interrupt drain, two such
drains at once, and the last receiver's drain and dealloc, over the slots' real claim words, under
x86-64's store buffering, and checks that each episode is claimed once and only for its endpoint,
that no queued caller and parked receiver are left apart and no waiter is left on a drained
endpoint, that no receive made through a freed capability takes a call or stays parked once the
free's drain has returned, that such a drain loses no other receiver, that no receive made through
the last capability is refused with `Interrupted`, that no claimed receiver is linked to a queue,
that a removal that loses to a local claim returns only after the pin, that no step touches a freed
endpoint, and that no path waits on a transit holding a lock; each weakened variant of the protocol
breaks one of these.

**Commit after publish.** A receiver publishes and settles its record before its park commits, so a
call can claim it, copy its message and wake it first; the wake coalesces, and the commit refuses
with `RefusedWake`, which the receive reads as its delivery. On a commit refused for a teardown or
an upcall the receiver withdraws its record and owns the refusal, stamping INTERRUPTED. When the
withdrawal loses, a claimant owns the episode and may not have deposited yet, so the receiver stamps
nothing, as a call's rollback leaves a won binding alone (`rollback_uncommitted_call`), and resumes
only at the claimant's wake: it commits again with the upcall ignored (`commit_blocked_claimed`), as
a call's park commits, and the upcall is delivered at the receive's return. An exit that wins that
commit too leaves the receiver to its `schedule()`'s drain, which waits out the claimant's pin; a
locked claimant sets the pin in the hold of the endpoint's lock that won the record, so the receiver
passes through that lock first, and the one claim that takes no lock is a local call's, which
finished on the receiver's CPU before it resumed. A timed receive stores its deadline before the
publish and joins the sleep list after its commit; the add refuses when a claim has cleared the
deadline.

**Slot hints.** An endpoint keeps, for each CPU of the boot, two bits naming the slot that CPU's
table last took for its receive queue: CPU `c`'s are bits `2 * (c % 4)` and up of byte `c / 4` of
the hints that follow the endpoint's state in its retype slot (§ Object Structure), sized from the
boot's CPU count (docs/coding-standards.md § CPU-Count Width). Each table learns its CPU once, at
the CPU's per-CPU init (`RecvParkTable::bind`). A park points its CPU's hint at the slot it
publishes into, before the publish, when the hint names another, so a CPU's slot that holds a
record for the queue is always the one its hint names. The hints are atomic bytes; a CPU writes
only its own two bits, by a `SeqCst` read-modify-write. A slot naming the queue that the hint does
not name (one left by an endpoint freed at the same address) holds no record for it, and a hint
whose slot holds another endpoint's record fails the queue-word check. A zero hint is a slot index
like any other, so a new endpoint needs no state for none. A table not yet bound, the all-zero
value the per-CPU slab holds before its init, takes no park and finds no record. The local claim
loads one hint and one slot, whatever the CPU's index and whichever slot holds the endpoint, so its
cost follows only whether the CPU's table holds a receiver of the endpoint. The locked path's scan
loads one hint and one slot per CPU of the boot, and runs only when no receiver is queued. A table
with no record for the endpoint leaves the call to the queue and the other CPUs' tables: no call is
refused for want of a slot.

**What the free of a Receive capability owes.** The free of a slot hands on its object's reference
as a `FreedRef` (`cap/freed_ref.rs`), whose pointer's low bits say whether a receive may wait that
came through the capability, whether the slot was the endpoint's last with the Receive right, and
whether the capability had been sent, so a freed capability that owes nothing costs one test of the
bits, and the endpoint is not read. What it owes is paid once `DERIVATION_LOCK` is dropped and
before the reference is released, which keeps the endpoint to the drain's end: the end of the
receives by the two parts of the interrupt drain (below), of which a revoke on another CPU waits for
the first and the reaper can finish the second, and then the release of every waiter, by the delete
a batch a step ([capability-internals.md](capability-internals.md#unfinished-deletes) § Unfinished
Deletes), or by the reaper, to which `release_freed` gives the endpoint (`end_receives`). A dying
CSpace's release of its slots owes the second alone, for the last capability. An interrupt window
precedes each drain, so a syscall that runs many masks interrupts for one batch of one drain at a
time. One free takes the count to zero, and it is the one that has every waiter released:

- a delete of a capability of the `CSpace`'s own releases them itself (below), and gives its CPU up
  between two batches when a thread is to run there;
- any other free (a delete of one that had been sent, a revoke, a move) ends the receives that came
  through it, if any, and gives an endpoint that still has a waiter to the reaper with the slot's
  reference ([capability-internals.md](capability-internals.md) § Reaper). None of those waiters can
  be served meanwhile, since no receiver is left.

**Release when no receiver is left.** `release_waiters` releases the waiters of both queues,
`DRAIN_BATCH_WAITERS` (16) per hold of `ep.lock` (`ipc::drain_in_batches`), with an interrupt window
between batches; a waiter not yet released stays queued and unclaimed across the gap. For each it
dequeues a queued caller, or claims a parked receiver (one published in a CPU's table, live or in an
untaken transit, until a scan of the tables finds none, then a queued one, so that while a CPU's
first receiver stays in its slot the receivers that queued behind it from that CPU follow it),
stamps it `PARK_DISPOSITION_NO_RECEIVER` (a queued fault delivery `FAULT_OUTCOME_NO_RECEIVER`),
removes a timed park's sleep-list entry, sets `wake_in_flight`, wakes it with `enqueue_and_wake`,
and republishes `send_nonempty`. The Endpoint's dealloc runs the same drain. A call or receive that
reads zero under `ep.lock` queues nothing, so the drain that follows the decrement to zero finds
every earlier waiter: no waiter joins once the count is zero (a receiver that publishes after the
drain's scan loads the count after its publish and retracts), so it returns with both queues and the
tables empty of the endpoint's receivers. Once it holds no lock, the drain waits out every transit
in the slots the endpoint's hints name (above), so the endpoint's dealloc frees nothing an evicting
CPU still reaches.

**Interrupt drain.** A capability that a receive came through and that leaves its slot by a delete,
a revoke or a move ends every receive that waits on the endpoint
([docs/ipc-design.md](../../../docs/ipc-design.md) § Endpoints), by this drain: once for a run of
such capabilities on one endpoint that one batch of a revoke freed, whatever other capabilities lie
between them (`DrainRun`). An IPC call that carries such a capability runs the drain in its caller's
thread before it sends, while the capability is barred and still in its slot
(`end_carried_receives`), so the transfer of its message frees one that owes none. A dying CSpace
runs none: every thread bound to it is stopped before its slots are released, so no receive through
one of its capabilities is left.

The drain has two parts, each in batches as `release_waiters` runs, and stamps each receiver
`PARK_DISPOSITION_INTERRUPTED`, or `PARK_DISPOSITION_NO_RECEIVER` when no Receive capability on the
endpoint is left, as a receive that begins then fails:

1. The **cut** (`cut_receives`, `RecvQueue::next_cut`) ends the receives. It visits each CPU's slot
   once, claims a live record or one in an untaken transit and wakes its receiver, then raises the
   endpoint's `recv_round`. That ends every queued receive at once: each push onto the queue writes
   the round it finds in the TCB, rounds never fall along the queue, and a call takes no receiver of
   an earlier round than the endpoint's. The order is what makes the cut complete: an eviction moves
   a receiver from a slot to the queue's tail with the round it finds, and one that did so before
   the cut visited its slot has an older round, since the round rises only after the last visit. The
   cut takes a time that grows with the CPUs and not with the receivers.
2. The **wake** (`wake_ended`, `RecvQueue::take_ended`) takes the receivers at the queue's head
   whose round is older than the one it read when it began, a batch at a time, and tells whether it
   left one. The first receiver of that round or a later one ends it: a receiver that receives again
   meanwhile joins behind it and is not ended twice, and receivers that keep joining do not prolong
   it. Who makes the batches after the first depends on the call, since the endpoint's holders
   choose how many wait. A delete makes one a step, with that round kept from one to the next. A
   revoke, a move, a transfer and a call that sends the capability wake one batch, for all the
   endpoints whose receives they ended in one entry together, and give each endpoint that has more
   to the reaper (`wake_or_leave`; [capability-internals.md](capability-internals.md#reaper) §
   Reaper). The reaper begins with the round of the moment it takes the endpoint, so it wakes the
   receivers of every cut made before the hand-over. The rounds are compared modulo 2^32, so a
   queued receiver may not trail by half of that however long the reaper is kept from running: once
   the first in the queue trails by 65,536 (`FAR_ROUNDS`), each cut has one receiver woken even when
   the batch is used up.

Between the two the ended receivers are the front of the queue. A call that comes then takes the
newest queued receiver, unless that one's receive has ended too, so it finds one that may take it,
or that there is none, in one step. A cancel, an expiry or a stop removes an ended receiver as any
other. A path that frees such a capability holds a revoke back only for its cuts, and wakes after
([capability-internals.md](capability-internals.md#what-a-leaving-capability-owes) § What a Leaving
Capability Owes).

Two drains of one endpoint interleave freely, each wake stopping at its own round; what one takes
the other need not. The drain leaves the send queue alone and waits for no transit, since nothing is
freed after it: the endpoint's dealloc waits for them.

### Call Path (Sender)

`SYS_IPC_CALL` execution on the sender's thread:

```
1. Resolve endpoint_cap → verify Send rights
2. Stage the message in current_tcb.ipc_msg, in place: the label and the
   badge, the data words, read from the sender's message registers in its
   saved frame (data_count <= MSG_REGS_DATA_MAX) or its IPC buffer page
   (above), and the cap handles; pre-validate the cap slots, and, when a
   receive came through a Receive capability among them, return NoReceiver
   if receivers == 0, then end the receives made through those capabilities
   (end_carried_receives; § Wait Queues, Interrupt drain), open the park
   episode (open_call_episode);
   a non-zero timeout_ms (arg 2's high half) gives the call's deadline
3. With interrupts masked and no lock held, when receivers != 0 and this CPU
   queues no thread but its idle thread: claim the receiver this CPU's
   parked-receiver table holds for the endpoint (the local claim, which pins
   it: § Wait Queues); on a win, recv_tcb is that receiver, and the call
   continues at b with no endpoint lock, skipping d
   Otherwise acquire endpoint lock; if receivers == 0, release it and return
   NoReceiver (endpoint_call returns CallRendezvous::NoReceiver before
   touching the caller or either queue)
4. if a receiver is queued or published in a table:
   // Fast path: receiver is already waiting
   a. recv_tcb = the head of the recv queue (dequeued), else a receiver
      published for the endpoint in a CPU's table, the CPUs scanned in index
      order, those of the caller's NUMA node first on a machine of more than
      one node (claim_slot_receiver; claimed, live or in an untaken transit:
      § Wait Queues); the claim owns its receive, so a timed receive's
      sleep-list entry is removed (cancel_timed_entry)
   b. Pin current_tcb for its eventual reply wake (wake_in_flight = 1),
      store a timed call's sleep_deadline, publish the caller binding (the
      server's reply capability): recv_tcb.reply_tcb = current_tcb (Release
      store into an empty slot; the server's receive released any earlier
      binding), then claim recv_tcb for its wake (recv_tcb.wake_in_flight = 1)
   c. commit_blocked_under_local_lock(current_tcb, BlockedOnReply or
      BlockedOnFault, recv_tcb); on a refusal, roll the binding back
      (rollback_uncommitted_call, which clears the deadline on its win); on
      a commit of a timed call, sleep_list_add, which refuses when a claim
      of the binding since the publish already cleared the deadline
      (thread-lifecycle-and-sleep.md § Sleep List Invariants, invariant 8)
   d. Release endpoint lock
   e. Copy the staged message into recv_tcb.ipc_msg (copy_message), which
      the dequeue claim (recv_tcb's wake_in_flight pin) owns until the wake:
      the label, the badge, the counts, and the counted data words and
      handles (the receiver writes the words to its own message registers or
      page when it resumes)
   f. Transfer capability slots in the caller's context, replacing the
      handles in recv_tcb.ipc_msg with the delivered ones (deliver_call_caps;
      a refusal delivers zero caps; see capability-internals.md)
   g. Wake recv_tcb on its selected CPU: a pass after a committed park
      with wake_passing, which reserves it on this CPU instead of linking
      it; any other wake with enqueue_and_wake
   h. Release the endpoint pin and call the scheduler whether the park
      committed or was refused (a refused park that left the thread
      runnable is requeued), in finish_call's order: the release is the
      decrement alone (PinnedCap::release); with a reservation and a
      release that was not the endpoint's last, schedule_passing, which
      switches to recv_tcb directly when it would be dispatched next and
      links it otherwise; with a reservation and the last release, the
      link of recv_tcb (link_passed_now), then the endpoint's teardown,
      then schedule(), so no interrupt window opens over an unsettled
      reservation; without one, the teardown if the release was last,
      then schedule() (scheduling-internals.md § Wake Protocol
      Invariants, "The direct switch"); then return through the
      disposition

5. else (no receiver yet):
   // Slow path, all under the endpoint lock until step e
   a. Leave the message staged in current_tcb.ipc_msg, which the endpoint
      lock owns from the append, for the receive that binds the caller
   b. Append current_tcb to the endpoint's send queue (send_nonempty = 1,
      SeqCst), then scan the tables again: a receiver published meanwhile is
      claimed, current_tcb is unlinked from the send queue, and the call
      continues at 4b (§ Wait Queues, Ordering)
   c. commit_blocked_under_local_lock(current_tcb, BlockedOnSend, ep);
      on a refusal, unlink current_tcb from the send queue and stamp the
      call cancelled (INTERRUPTED, or REDELIVER for a fault delivery); on a
      commit of a timed call, arm its sleep-list entry (arm_timed_park),
      which then bounds the reply park too
   d. If the park committed, notify the endpoint's wait set (waitset_notify),
      for every call queued, not only the first
      (§ Wait Set, Readiness Notification)
   e. Release endpoint lock
   f. Call the scheduler whether the park committed or was refused (a
      refused park that left the thread runnable is requeued), then
      return through the disposition
```

**Message copy:** The label, counts, and badge travel in saved register state
(message format per
[docs/ipc-design.md § Message Format](../../../docs/ipc-design.md#message-format)).
In the kernel a message is built and read in place in a TCB's `ipc_msg`: the sender stages it in
its own, a rendezvous copies only its valid part (header, counts, and the counted data words and
handles: `Message::copy_from`) into the receiver's, and a reply is read straight into the
caller's. No path builds a `Message` on the stack or copies one whole; the words past the counts
are left from earlier messages, and `Message`'s accessors, the only view of its arrays, expose
none of them.
The data-word count selects the data words' transport. At most `MSG_REGS_DATA_MAX` words
travel in the message registers: `read_data_words` copies them from the sender's saved frame
(`UserFrame::msg_regs`) into the message's data words, a read that cannot fault, and
`deliver_data_words` writes exactly the delivered count into the receiver's saved frame
(`UserFrame::set_msg_regs`), so the registers past it keep the receiver's values and no word
of another message reaches them. More words travel through the per-thread IPC buffer pages:
the kernel reads them from the sender's registered page and writes them into the receiver's.
When `cap_count` > 0 the kernel reads the handles from the sender's cap block, and when it
delivers a cap it writes the cap-transfer result block into the receiver's page
(`write_cap_results`, which skips a delivery of no cap; the count register carries the
delivered cap count, `syscall_abi::ipc_delivered_counts`). The error surface is read-side
only, per [syscalls.md § IPC Buffer](syscalls.md#ipc-buffer): a sender
(or replier) of a longer message or of caps with no registered page fails with
`InvalidArgument`, and a sender page unmapped at copy time surfaces the copy fault
(`InvalidAddress`), while delivery-side writes are best-effort — an unregistered or unmapped
receiver page silently drops a longer message's data words and the cap results; the drop fails
no syscall on either side. Nothing is allocated on the path.

### Receive Path (Server)

`SYS_IPC_RECV` execution on the server's thread:

```
1. Resolve endpoint_cap → verify Receive rights and mark the slot used, in
   its read section (capability-internals.md § Receives Through a
   Capability), and pre-allocate the worst-case cap-slot headroom in the
   server's CSpace (a failure returns here and leaves any earlier binding in
   place); open the park episode
2. Release an unreplied caller (release_unreplied_caller, no lock held):
   swap current_tcb.reply_tcb to null; if it held a caller bound by an
   earlier receive the server never replied to, stamp that caller's call
   cancelled (INTERRUPTED, or KILL for a fault-blocked caller) and
   enqueue_and_wake it. The binding published below therefore never
   overwrites another.
3. When receivers != 0 and send_nonempty is 0, park in this CPU's
   parked-receiver table, with interrupts masked and no lock held (§ Wait
   Queues): choose a slot (a choice of the queue continues below), evict
   its record if it holds another endpoint's, store context_saved = 0 and a
   timed receive's sleep_deadline, publish the record as tentative, then load
   send_nonempty, receivers and the header of endpoint_cap's slot (SeqCst);
   if a caller is queued, no receiver is left, or the slot no longer holds
   the capability, used and not barred, retract the record and continue
   below. Otherwise settle
   it live and commit_blocked_under_local_lock(current_tcb, BlockedOnRecv,
   ep): on a commit, a bounded receive's sleep_list_add, and
   RecvMiss::NoSender; on a refusal, the withdrawal (a won one stamps
   INTERRUPTED for a RefusedCancel; a lost one leaves the claimant's
   deposit), and RecvMiss::ParkRefused; then step 5d
   Otherwise acquire endpoint lock and read the header of endpoint_cap's
   slot, then receivers, in that order (§ Wait Queues, Ordering); if
   receivers == 0, release the lock and return NoReceiver
   (RecvMiss::NoReceiver); if the slot no longer holds the capability, used
   and not barred, release it and return Interrupted (RecvMiss::Interrupted)
4. if the send queue is non-empty (bind_next_sender):
   // Fast path: a sender is waiting
   a. sender_tcb = head of the send queue (dequeued); copy its staged
      message into current_tcb.ipc_msg (copy_message, as in the Call Path)
      and keep its CSpace identity (cspace_id, cspace_epoch)
   b. if the send queue is now empty: send_nonempty = 0
   c. Claim sender_tcb for the reply wake (wake_in_flight = 1)
   d. commit_reply_rebind_under_local_lock(sender_tcb, BlockedOnReply or
      BlockedOnFault, current_tcb): under sender_tcb's sched_lock, publish
      the caller binding (the server's reply capability) by
      current_tcb.reply_tcb.swap(sender_tcb), the server taking the
      sender's turn with it (turn::rebind_reply), and commit the transition; a
      timed call keeps its sleep-list entry, which bounds the reply park
      too. If the sender exited meanwhile, nothing is
      published: the commit removes a timed call's entry, and the receive,
      whose dequeue claimed the episode, stamps the sender cancelled,
      clears its wake_in_flight, and retries from a with the next sender;
      with none left, it empties current_tcb.ipc_msg, so no word of the
      skipped sender's message stays in the server
   e. Release endpoint lock. From here sender_tcb is not read: once the
      binding is published, a timed call's expiry, or a teardown can
      claim it and wake the sender, which can exit and be freed
   f. Deliver the message copied in a from current_tcb.ipc_msg
      (label/counts plus the data words read at call time) into the
      server's trap frame (its message registers within
      MSG_REGS_DATA_MAX words) or IPC buffer page (above), and
      transfer capability slots from the CSpace the identity copied in a
      names
   g. Return to server with message (no blocking)

5. else (no sender yet):
   // Slow path, all under the endpoint lock until step c
   a. Append current_tcb to the endpoint's recv queue, recording recv_round
      in it
   b. commit_blocked_under_local_lock(current_tcb, BlockedOnRecv, ep); on a
      refusal, unlink current_tcb from the recv queue, and stamp INTERRUPTED
     if the refusal was a teardown or a pending upcall (RefusedCancel); on a
      commit of a bounded receive, arm its sleep-list entry (arm_timed_park).
      endpoint_recv reports a commit as RecvMiss::NoSender and a refusal as
      RecvMiss::ParkRefused
   c. Release endpoint lock
   d. Call the scheduler whether the park committed or was refused (a
      refused park that left the thread runnable is requeued), then
      return through the disposition (consume_park_cancel: TIMED_OUT
      returns WouldBlock, INTERRUPTED returns Interrupted, NO_RECEIVER
      returns NoReceiver)
```

**Try-once receive** (`timeout_ms == WAIT_TRY_ONCE`, `endpoint_try_recv`). Step 1 runs as above;
step 2 does not. Under the endpoint lock the receive runs step 4 (`bind_next_sender`), and when no
live sender is queued it returns `WouldBlock` without parking, leaving `reply_tcb` as it was, so a
reply the server still owes reaches its caller. When it binds a sender, the rebind's swap returns
the binding it displaced, a caller of an earlier unreplied receive whose episode the swap claimed,
and the receive releases it as step 2 would (`release_displaced_caller`) once the endpoint lock is
released.

### Reply Path

`SYS_IPC_REPLY` execution on the server's thread:

```
1. Claim the binding before anything reads the caller (endpoint_reply):
   load current_tcb.reply_tcb (Acquire) and CAS it from the loaded caller
   to null (the reply capability is this caller binding, a per-thread field
   outside the CSpace). The won claim keeps caller_tcb live: its
   wake_in_flight pin, set when its park published the binding, waits for
   this reply's wake, and the caller's dealloc_object(Thread) waits for
   that pin. On the win, remove a timed call's sleep-list entry
   (cancel_timed_entry). A null binding or a lost CAS (a concurrent
   canceller, or the timer's expiry, owns the caller's wake) means no
   caller: still read the data words and pre-validate the reply cap slots,
   return the first error they raise, else InvalidCapability
2. If caller_tcb is BlockedOnFault (a fault reply, `reply_to_fault`,
   whose caps the kernel ignores but a REDIRECT reply's one): record
   RESUME, DECLINED for a FAULT_REPLY_KILL label, FORWARDED for a
   FAULT_REPLY_FORWARD label when caller_tcb's delivery is of the VM class
   (DECLINED otherwise), or, for a FAULT_REPLY_REDIRECT label, REDIRECTED
   once `stage_redirect` has taken a reference on the Endpoint the reply's
   one cap names into caller_tcb.fault_redirect (REDIRECT_REFUSED, with
   the reply returning the error, when it names none), in
   caller_tcb.fault_outcome; for DECLINED, FORWARDED, or REDIRECTED,
   deposit the label and data word 0 (the decline reason or the redirect
   word, when sent and readable, by `deposit_reply_word`, from MR0 within
   MSG_REGS_DATA_MAX words), with the named
   cap's badge for REDIRECTED, in caller_tcb's ipc_msg; stamp the episode,
   and go to step 6, a REDIRECT_REFUSED reply with its error
3. Stage the reply in caller_tcb.ipc_msg, which the won claim owns: its
   label, its data words and its cap handles; pre-validate the reply cap
   slots; on a failure, deposit the IPC_REPLY_TRANSFER_FAILED reply
   instead, stamp REPLY, and go to step 6 with the error (`reply_to_call`)
4. Transfer reply capability slots into the caller's CSpace (resolved
   through the registry from caller_tcb's cspace_id/epoch), which the
   transfer grows when it has too few free slots; if the transfer fails,
   the growth included, deposit the IPC_REPLY_TRANSFER_FAILED reply
   instead, stamp REPLY, and go to step 6 with the error
5. Replace the handles in caller_tcb.ipc_msg with the cap results (the
   label and count for the caller's return registers and the data words
   for it to write to its own message registers or IPC buffer page when it
   resumes are already there) and stamp REPLY
6. Move caller_tcb's turn back out of the server's word (return_turn),
   once, whatever steps 2 to 5 did (finish_reply); with an error from
   them, wake caller_tcb as step 7 does with WakeHint::None and return the
   error to the server
7. select_reply_target(caller_tcb, exclude, hint), which makes the home pass
   for a fair caller pinned to another CPU unless the hint is WakeHint::None,
   and enqueue_and_wake_at on the target it returns; return to the server
```

`sys_ipc_reply` runs steps 1 to 6 as `deposit_reply`, then step 7 with `WakeHint::WakerRuns`, for
a fault reply as for any other: the server runs on, and the caller, or the faulter, gets back what
is left of its turn. A reply whose caller's turn ran out during the
request wakes it with `WakeHint::None`, to the tail with a fresh turn
([scheduling-internals.md](scheduling-internals.md) § Target CPU selection, "The waker that runs
on").

### Reply-and-Receive Path

`SYS_IPC_REPLY_RECV` execution on the server's thread
([syscalls.md](syscalls.md) § `SYS_IPC_REPLY_RECV` (77)):

```
1. Resolve endpoint_cap → verify Receive rights, and pre-allocate the
   receive's cap-slot headroom, as Receive Path step 1 (preallocate_receive);
   a failure returns here, replies nothing, and leaves the binding
2. Reply Path steps 1 to 6 (deposit_reply): a failure returns here without
   receiving, its pending caller already given its turn back and woken
   with the IPC_REPLY_TRANSFER_FAILED reply, or a faulter whose REDIRECT
   reply was refused with the unhandled outcome. On success the claimed
   caller, a SYS_IPC_CALL caller or a faulter alike, stays pinned by the
   won claim, its deposit stamped and its turn given back, and its wake is
   owed
3. Open the park episode and receive, as Receive Path steps 3 to 5
   (receive_on). Step 2 of the Receive Path is not run: the binding was
   consumed in step 2. The receive reports a bound sender (step 4), a
   committed park, or a refused park (endpoint_recv's RecvMiss::ParkRefused),
   or fails; drop the endpoint pin
4. Wake the owed caller (wake_replied): with WakeHint::Sync after a
   committed park, through wake_passing when the wake is a pass
   (wake_replied_passing), the server then blocking in this syscall's
   schedule_passing, which switches to a caller passed on this CPU
   directly when it would be dispatched next;
   with WakeHint::WakerRuns otherwise, the server running on: a fair caller
   is passed, whatever the server's class, linked in the front segment of
   this CPU's fair queue to run when the server blocks or, being fair, has
   run its quantum (a fair caller pinned
   to another CPU is passed home there under either hint, its CPU displacing
   the fair thread it runs: scheduling-internals.md § Wake Protocol
   Invariants, "The home pass"), and this CPU is left
   out when the server outranks an RT caller (reply_wake_exclusion;
   scheduling-internals.md § Target CPU selection). A caller whose turn ran
   out during the request is woken with WakeHint::None. The caller's and the
   server's levels are read before the wake, after which the caller may
   run and exit elsewhere
5. Deliver as SYS_IPC_RECV does: a bound message at once (Receive Path
   step 4f), a park's message through schedule() and the disposition
   (step 5d), which also requeues a refused park's server at the tail of
   its level
6. When step 4's WakerRuns wake placed the caller at the tail of this CPU's
   queue and the server does not outrank it (run_queue::outranks; an RT
   caller in practice), yield before the return to user mode, after a
   bound delivery or before an error:
   schedule(Requeue::Always) puts the server at the tail of its level,
   behind the caller
```

Between steps 2 and 4 the caller is pinned and parked `BlockedOnReply`: its `wake_in_flight` pin
holds off its `dealloc_object(Thread)`, whose wait spins without a lock, so the receive's endpoint
lock and `sched_lock` holds cannot deadlock against it, and no canceller can claim it, the
`reply_tcb` CAS having cleared the binding.

### Park Dispositions and Episodes

Every park is an **episode**. The TCB carries `park_disposition`
(`NONE`/`REPLY`/`INTERRUPTED`/`TIMED_OUT`/`NO_RECEIVER`, `TIMED_OUT` stamped only by the
sleep-list timer's expiry of a timed IPC park, `NO_RECEIVER` (= 4) only by the
endpoint's drain); debug builds add
`park_episode`/`deposit_episode` counters for the call/fault protocol's
tripwire. A `sys_ipc_call` episode has exactly one deposit (fail-closed,
below); the non-call parking surfaces (`sys_notification_wait`,
`sys_event_recv`, `sys_ipc_recv`, `sys_wait_set_wait`, `sys_thread_sleep`)
use the disposition only as a cancellation channel (fail-open, below).

**Episode start (ownership window).** Every parking syscall resets `park_disposition = NONE`
*before* its source-side registration publishes any claimable state (`reply_tcb`, a wait-queue link
— an endpoint queue or a source's waiter queue — or the Blocked commit for a plain sleep) —
`sys_ipc_call` via `open_call_episode` (which also bumps `park_episode`), the non-call surfaces via
`open_park_episode` (no bump: their genuine wakers deliberately do not stamp, so the open/stamp
counter pairing holds only for call/fault episodes). Until that publication the parking thread
exclusively owns its wake fields, so the reset cannot race a deposit. Each fault delivery
(`deliver_once` in `ipc::fault`) bumps the episode the same way, after its `fault_outcome =
Pending` reset, which `pin_binding` makes under the thread's `sched_lock` with the binding read
that opens the delivery.

**Claim-then-stamp rule.** A site may stamp the episode only after winning
the episode's exclusive wake claim. Per the DEPOSIT model
([scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy) rule 8 /
[sched-ipc-redesign.md](sched-ipc-redesign.md) § 2.1) every call/fault-episode deposit carries
a disposition, while the non-call surfaces stamp only on cancellation (below);
the resume remains deposit-read, never re-check. Stamps are Release-ordered after
the payload write; the resume's Acquire load orders the payload reads after
it. The wake chain (stamp → `enqueue_and_wake`'s `sched_lock`/run-queue
Release → dispatch Acquire → resume) carries the stamp; for the
wake-before-park refusal, `wake_pending` is written and consumed under the
same `(*tcb).sched_lock`, which carries it to the refusing parker (see
[scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy) rule 8).

| Deposit site | Exclusive claim | Stamp |
|---|---|---|
| `deposit_reply` normal arm (`SYS_IPC_REPLY`, `SYS_IPC_REPLY_RECV`) | `reply_tcb` CAS won in `endpoint_reply` | episode + REPLY (after cap-result writes) |
| `deposit_reply` payload, cap-validation, or cap-transfer refusal arm (`reply_to_call`) | same CAS | episode + REPLY (the synthetic `IPC_REPLY_TRANSFER_FAILED` message, with no reply staged; the server receives the error) |
| `deposit_reply` fault arm (`reply_to_fault`) | same CAS | episode only (`fault_outcome` carries RESUME, DECLINED, FORWARDED, REDIRECTED, or REDIRECT_REFUSED; a DECLINED, FORWARDED, or REDIRECTED reply's label and word go to `ipc_msg`) |
| `release_unreplied_caller` (`SYS_IPC_RECV` entry, a caller bound by an earlier unreplied receive) | `reply_tcb.swap(null)` non-null | episode + INTERRUPTED (faulter: episode + KILL) |
| `release_displaced_caller` after a try-once receive's rebind (`endpoint_try_recv`, a caller bound by an earlier unreplied receive) | the rebind's `reply_tcb.swap(sender)` returning non-null | episode + INTERRUPTED (faulter: episode + KILL) |
| `cancel_for_timeout` (the sleep-list timer's expiry of a timed `SYS_IPC_CALL`, `SYS_IPC_RECV`, `SYS_IPC_REPLY_RECV`, `SYS_WAIT_SET_WAIT`, `SYS_NOTIFICATION_WAIT`, or `SYS_EVENT_RECV` park): the `cancel_ipc_block` BlockedOnSend, BlockedOnReply, BlockedOnRecv, WaitSet, Notification, and EventQueue arms, never a fault park; the source lock is tried at most `TIMER_SOURCE_TRIES` times per tick, and a park whose source stays busy is carried and retried at a later tick, each tick's first retry waiting in the source lock's ticket queue | the claim of the same arm, gated on the popped park (`ipc_state` and `park_seq` unchanged; for a call, the same `call_episode` in its send or reply park) | episode + TIMED_OUT, with `wake_in_flight = 1` set in the claim's hold (kept, on the BlockedOnReply arm) for the timer's own `enqueue_and_wake`; the woken syscall returns `WouldBlock`, or for `SYS_NOTIFICATION_WAIT` success with no bits ([thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § Sleep List Invariants, invariant 6) |
| `cancel_ipc_block` BlockedOnReply / BlockedOnFault arms | `reply_tcb` CAS | episode + INTERRUPTED / episode + REDELIVER |
| `ipc::fault::claim_fault_park` (a fault-handler binding change, `redeliver_in_flight`), received arm | `reply_tcb` CAS under the faulter's `sched_lock` behind a `blocked_on_object` re-read | episode only (`fault_outcome` carries REDELIVER) |
| `ipc::fault::claim_fault_park`, queued arm | send-queue unlink of the snapshotted park (`park_seq` equal to the binder's snapshot) under `ep.lock` | episode only (`fault_outcome` carries REDELIVER) |
| `cancel_ipc_block` BlockedOnSend arm | send-queue unlink of the snapshotted park (`park_seq` equal to the cancel's snapshot) under `ep.lock` (a lost unlink hands the episode to the racing rebind chain, to the endpoint's drain, or to a concurrent cancel that already claimed it; or the thread's own `dealloc_object(Thread)` unlinked it, unstamped, as it dies) | episode + INTERRUPTED (faulter: episode + REDELIVER) |
| `dealloc_object(Thread)` reply-bound wake | `reply_tcb` CAS after the off-CPU and wake-in-flight gates, under no lock | episode + INTERRUPTED (faulter: episode + KILL) |
| `endpoint_call` rendezvous commit-fail teardown | teardown `reply_tcb` CAS win | episode + INTERRUPTED / REDELIVER |
| `endpoint_call` send-queue commit-fail teardown | `ep.lock` held continuously from link to unlink | episode + INTERRUPTED / REDELIVER |
| `bind_next_sender` refused-rebind teardown (`endpoint_recv`, `endpoint_try_recv`) | the send-queue dequeue under `ep.lock`; the refused rebind published nothing (stamped before the wake-in-flight release — a dying caller's dealloc may free the TCB after it) | episode + INTERRUPTED / REDELIVER |
| `dealloc_object(Thread)` dying-client detach arms | `reply_tcb` CAS | **no stamp** — the claimed thread is the one being freed; it never resumes |
| `cancel_ipc_block` BlockedOnRecv arm | recv-queue unlink of the snapshotted park (`park_seq` equal to the cancel's snapshot) under `ep.lock` (a lost unlink means one of: a caller already deposited into `ipc_msg` (its delivery stands); a drain of the endpoint stamped the park `NO_RECEIVER` or `INTERRUPTED`; a concurrent cancel already claimed it; or the thread's own `dealloc_object(Thread)` unlinked it, unstamped, as it dies) | INTERRUPTED |
| `cancel_ipc_block` BlockedOnNotification / EventQueue / WaitSet arms | removal of the snapshotted park (`park_seq` equal to the cancel's snapshot) from the source's waiter queue under the source lock (every genuine waker claims under the same lock) | INTERRUPTED |
| `cancel_ipc_block` plain-sleep cleanup | `sleep_list_remove` returning `true` under the target's `sched_lock` (the deadline was still pending; the timer pop clears it under the same sleep-list lock, its `sleep_cpu`'s, and a commit→add window cancel makes the later add refuse) | INTERRUPTED |
| `cancel_for_upcall` (a posted upcall, `ipc::upcall::post`): the `cancel_ipc_block` arms but BlockedOnFault, BlockedOnSend and BlockedOnReply (a fault sender's or a call's park), which its snapshot refuses, as does a delivering thread | the claim of the same arm; the BlockedOnReply arm also refuses an upcall's claim in its own hold | episode + INTERRUPTED, with `wake_in_flight = 1` set in the claim's hold for the poster's own `enqueue_and_wake`; the woken syscall returns `Interrupted` ([thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § Upcall Cancel-and-Wake Protocol) |
| `dealloc_object(Notification)` wake of every waiter (`interrupt_waiters_batch`) | removal from the waiter queue under `sig.lock` | INTERRUPTED |
| `event_queue_drop` (`dealloc_object(EventQueue)`) wake of every waiter | removal from the waiter queue under `eq.lock` | INTERRUPTED |
| `wait_set_drop` (`dealloc_object(WaitSet)`) wake of every waiter | removal from the waiter queue under `ws.lock` | INTERRUPTED |
| the endpoint's send-queue drain (`release_waiters` and its batches, run, when the last capability with the Receive right left its slot, by the delete of a capability of the `CSpace`'s own, by the teardown of a `CSpace` that held it, and by the reaper otherwise, and by `dealloc_object(Endpoint)`) | dequeue under `ep.lock`, one batch per hold | episode + NO_RECEIVER (faulter: episode, `fault_outcome` = `FAULT_OUTCOME_NO_RECEIVER` (8)) |
| the endpoint's recv-queue drain (`release_waiters`) | dequeue under `ep.lock`, one batch per hold | NO_RECEIVER |
| the endpoint's interrupt drain (`cut_receives` and `wake_ended`, run when a capability that a receive came through left its slot, and by `end_carried_receives` before a call sends one) | the slot record's claim, or the dequeue, under `ep.lock`, one batch per hold | INTERRUPTED |
| park-helper refused-commit rollbacks (`notification_wait`, `event_queue_recv`, `waitset_wait`, `endpoint_recv`'s recv-queue park) | source lock held continuously from publish to rollback — no waker ever saw the queued entry | INTERRUPTED on `ParkCommit::RefusedCancel` only; a `RefusedWake` rollback must leave the coalesced deposit deliverable |
| `endpoint_recv`'s slot-park refused-commit rollback (`park_in_slot`, whose record is published without a lock) | the won withdrawal of its slot record; a lost withdrawal leaves the episode with the claimant: after a `RefusedCancel` the server commits again through `commit_blocked_claimed` for the claimant's wake, and after a `RefusedWake` the claimant's wake has already coalesced and the resume reads its deposit | INTERRUPTED on `ParkCommit::RefusedCancel` only, and only after a won withdrawal; a `RefusedWake` rollback must leave the coalesced deposit deliverable |

**Resume (call/fault episodes — fail-closed).** `sys_ipc_call` consumes the
disposition: REPLY reads `ipc_msg`; INTERRUPTED returns `Interrupted`,
TIMED_OUT returns `WouldBlock`, and NO_RECEIVER returns `NoReceiver`, none touching `ipc_msg`;
NONE is a protocol violation: debug builds assert (naming tid/park-episode/deposit-episode — the
#352-class spurious-resume tripwire, also checked in `fault_dispatch`'s
resume), release builds fail closed with
`Interrupted` rather than surfacing stale `ipc_msg` bytes as a success.
`fault_dispatch`'s resume fails closed the same way: REDELIVER makes the delivery again under the
binding current then, FORWARDED makes it again through the exception class (a decline for a
kernel copy's fault), REDIRECTED makes it again to the endpoint in `fault_redirect`, and any other
`fault_outcome` than RESUME, a PENDING left by an unstamped wake included, is the unhandled outcome
(`FAULT_OUTCOME_NO_RECEIVER` takes the declined cause of a forwarded fault, else
`KillCause::NoReceiver`): it kills the thread, or, for the fault of a restartable syscall's user
copy (`copy_fault_dispatch`), fails that syscall with `InvalidAddress`, or, for an upcall
delivery, drops the upcall and resumes the thread (the `fault_outcome` row of
[scheduling-internals.md § Atomic Ordering Invariants](scheduling-internals.md#atomic-ordering-invariants)).

**Resume (non-call parks — fail-open).** Each non-call parking syscall
consumes the disposition before reading its wake deposit, via
`consume_park_interrupted`, or `consume_park_cancel` for the parks the timer
expires as a cancel (`sys_ipc_recv`, `sys_wait_set_wait`, `sys_notification_wait`,
`sys_event_recv`): INTERRUPTED returns `Interrupted`, TIMED_OUT `WouldBlock` (for
`sys_notification_wait`, success with no bits), and, for `sys_ipc_recv`, NO_RECEIVER `NoReceiver`,
without reading
`wakeup_value`/`ipc_msg` (it clears the per-surface leftovers instead);
NONE proceeds on the normal deposit-read path. Fail-open is required, not a
convenience: genuine wakers for these surfaces do not stamp, because a
coalesced wake-before-park deposit (`ParkCommit::RefusedWake`) has no
claimable episode to stamp, and a recv whose cancel lost the unlink race to a
concurrent `endpoint_call` must still publish the already-deposited message —
its caller is parked `BlockedOnReply` on it and would otherwise be stranded.
A fail-closed consume here would turn every unstamped genuine wake into a
lost wakeup. The cancellation claims are exclusive against all genuine wakers
(same source lock / sleep-list lock), so INTERRUPTED-stamped episodes are
exactly the cancelled ones, and TIMED_OUT-stamped ones exactly the expired
ones. The pre-#363 trap-frame `Interrupted` pokes are gone: every resume
rewrites the return registers, so a poke never survived — the disposition is
the only cancellation channel.

### Waking the Recipient

Every call rendezvous and every reply wakes the recipient through
`enqueue_and_wake_at` on the CPU `select_wake_target` chooses
(`select_reply_target` for a reply), after the
bind, outside any endpoint lock (call), or the `reply_tcb` claim is won (reply, which
takes no endpoint lock); the run queue decides when it runs. A call rendezvous
whose caller's park committed, and a `SYS_IPC_REPLY_RECV` whose receive parked,
wake a pass through `wake_passing` instead, which reserves a pass on the waker's CPU
for the waker's `schedule_passing`: that switches to the recipient directly
when a pass linked there would be dispatched next, and links it otherwise
([scheduling-internals.md](scheduling-internals.md) § Wake Protocol Invariants,
"The direct switch"). A call rendezvous whose caller's park committed
(`CallRendezvous::Bound` with `hint: WakeHint::Sync`) asks for the caller's
CPU, which the placement grants a fair receiver the caller does not
outrank whatever that CPU queues (the pass), and an RT receiver when that
CPU queues no thread but its idle thread and the receiver does not outrank
the caller, or outranks it but last
received through `SYS_IPC_REPLY_RECV` and the caller has no hard affinity
([scheduling-internals.md](scheduling-internals.md) § Target CPU selection); a
refused park passes `WakeHint::None`. A `SYS_IPC_REPLY` wakes its caller with
`WakeHint::WakerRuns`, and a `SYS_IPC_REPLY_RECV` wakes its replied caller after its receive, with
`WakeHint::Sync` when the receive parked and `WakeHint::WakerRuns` otherwise (§ Reply-and-Receive
Path); a reply whose caller's turn ran out during the request passes `WakeHint::None`. The
placement is `select_wake_target`'s, which returns a CPU and the end of its queue to link at. A
fault delivery to a parked
handler wakes it the same way. A receive first wakes any caller it releases from an
earlier unreplied binding (its call returns `Interrupted`, a faulter is
killed, or, on its restartable syscall's user copy, has that syscall fail with
`InvalidAddress`, and a caller blocked in an upcall delivery has the upcall
dropped and resumes; § Receive Path step 2). Beyond that, a receive that finds a waiting
sender wakes no thread: the server continues and the sender stays parked
awaiting the reply (`BlockedOnReply`, or `BlockedOnFault` for a fault sender). The call path then
parks the caller through `schedule`; the reply path returns to the server.

---

## Notification (`core/kernel/src/ipc/notification.rs`)

### Object Structure

```rust
#[repr(C)]
pub struct NotificationState
{
    /// The lock and the waiter queue. `header.lock` serialises every non-atomic
    /// field that changes after construction: the waiter queue, the slow-path
    /// send/wait, and the wait-set link. `header.waiters` holds the threads
    /// waiting in SYS_NOTIFICATION_WAIT, in arrival order (a WaitQueue: a
    /// circular FIFO through each TCB's ipc_wait_next and ipc_wait_prev storing
    /// only its tail; see § Wait Queues; scheduling-internals.md
    /// § Lock Hierarchy).
    pub header: SourceHeader,

    /// Atomic bitmask: set bits represent pending events.
    pub bits: AtomicU64,

    /// Registration with a wait set, if any. Its `observed` byte is the
    /// lock-free fast-path flag: non-zero iff a waiter or wait set is
    /// registered. Read with a SeqCst fence in the notification_send fast path;
    /// the Dekker pair is documented in scheduling-internals.md § Atomic
    /// Ordering Invariants.
    pub link: WaitSetLink,
}
```

### Send Path

`SYS_NOTIFICATION_SEND`:

```
1. bits.fetch_or(bits_arg, Ordering::Relaxed)
2. SeqCst fence (Dekker pair with notification_wait)
3. if link.observed == 0: return None     // lock-free fast path
4. Acquire sig.lock
5. if waiters is non-empty:
   a. delivered = bits.swap(0, Ordering::Relaxed)
   b. if delivered == 0: release sig.lock; return None
      (between steps 1 and 4 our bits were claimed, by a newly arriving
       notification_wait that found them pending and returned without
       blocking, or by a concurrent send's step a; the queued waiters
       were already waiting and none is touched, else one receives
       wakeup_value=0 — a spurious wake, since 0-bit sends are rejected
       before step 1)
   c. tcb = waiters.pop() (the longest-waiting thread);
      link.observed = (waiters non-empty || link names a wait set)
   d. claim_waiter(tcb, delivered): wake_in_flight = 1,
      tcb.wakeup_value = delivered, and if tcb.sleep_deadline != 0
      sleep_list_remove(tcb) (clears the deadline with the entry)
   e. Release sig.lock
   f. enqueue_and_wake(tcb, target_cpu)        // outside the lock
6. else if link names a wait set ws: waitset_notify(ws); release; return None
7. else: release; return None                  // observer disappeared
```

Steps 1-3 (the OR, the SeqCst fence, and the `link.observed` load) are the only
operations on the hot path when no waiter or wait set is registered.
Setting an already-set bit is idempotent — this is the defined coalescing
behaviour (per [docs/ipc-design.md § Notifications](../../../docs/ipc-design.md#notifications)).

**Device IRQ delivery.** A source `SYS_IRQ_REGISTER` bound to notifications reaches the send path
from interrupt context (`irq::dispatch_device_irq`), with no capability and no reference of its
own: it reads the entry of the delivery slot the interrupt arrived through (`irq::SlotEntry`, in
the executing CPU's row of x86-64 device vectors or riscv64 IMSIC identities), then walks a wired
line's bindings, or reads a message-signaled target's one binding, and signals each bound
notification. A bound binding holds a reference on its notification's object, taken by
`SYS_IRQ_REGISTER` and given up only by the change that takes the notification from the binding (a
rebind to another notification, or the binding's removal when its Interrupt object is freed). A
notification a binding names is therefore never freed, and the Notification teardown
(`notification_drop`) makes no IRQ change: deleting a notification's capabilities
leaves its bindings in place until their Interrupt objects rebind or are freed.

Every delivery runs under its CPU's delivery gate (`irq::DeliveryGate`, one per CPU): a count the
delivery raises to odd before its first read of the slot's entry and drops to even after its last
access to a binding, a state, and the waiter it woke (step f above). On x86-64 the CPU's
stuck-entry check of its level-triggered lines enters the gate too
([`core/kernel/src/arch/x86_64/ioapic.rs`](../src/arch/x86_64/ioapic.rs) module doc § Stuck
entries), and a change waits it out as it does a delivery. A source is delivered only
through its slot, on the slot's CPU. Every binding change runs under the routing lock, and a change
that removes a binding from a slot or a line, or a notification from a binding, makes the removal
with a `SeqCst` store and then waits out that CPU's gate before it releases the lock (spin site
`irq:route-drain`): when the gate's count is odd it waits until the count changes. Only then is the
binding's object freed or the notification's reference dropped, outside the lock. In the single
total order of the `SeqCst` operations, a delivery whose raise precedes the change's store is seen
odd by the wait, which lasts until its drop (a `Release` the wait's `Acquire` load pairs with), and
a delivery whose raise follows the store reads the changed state. No delivery on any CPU, then,
reaches a binding no slot or line links or a notification no binding names. A line's release also
clears its slot's entry and waits out its CPU, so no delivery that read the line from that slot
outlives it; a line's first binding waits out its CPU once linked, since an interrupt latched for
the slot's previous owner can find the line with no binding and mask it, and the wait lands that
mask before the receiver's first `SYS_IRQ_ACK` can unmask it. The wait is bounded at one delivery:
a later delivery on that CPU began after the store, the waiter holds the routing lock with
interrupts disabled, so it is in no delivery itself, and a delivery takes no routing lock.

### Wait Path

`SYS_NOTIFICATION_WAIT`:

```
1. Open the park episode; acquire sig.lock; context_saved = 0
2. waiters.push(current_tcb) (the tail); link.observed = 1
3. SeqCst fence (Dekker pair with notification_send)
4. acquired = bits.swap(0, Ordering::Relaxed)
5. if acquired != 0:
   // Bits were set; undo the registration and return without blocking
   waiters.remove(current_tcb); recompute link.observed; context_saved = 1
   Release sig.lock;
   tf.set_ipc_return(primary = 0, secondary = acquired); return Ok(0)
6. commit_blocked_under_local_lock(tcb, BlockedOnNotification, sig)
   (a refusal dequeues the caller again, under the same sig.lock hold);
   on a committed timed wait, arm_timed_park(tcb, deadline): set
   sleep_deadline and sleep_list_add, still under sig.lock (the list has
   no capacity to refuse it; thread-lifecycle-and-sleep.md § Sleep List
   Invariants, invariant 4)
7. Release sig.lock
8. Block current thread; return when woken
9. On wakeup (consume_park_cancel): if the park is INTERRUPTED (an upcall,
   or the notification destroyed under the waiter), return
   Interrupted; if it is TIMED_OUT (the timer's cancel_for_timeout), return
   Ok with no bits. Otherwise the sender has already performed bits.swap(0)
   and stored the result in current_tcb.wakeup_value;
   tf.set_ipc_return(primary = 0, secondary = wakeup_value); return Ok(0)
```

A try-once wait (`timeout_ms == WAIT_TRY_ONCE`, `notification_try_wait`) takes
`bits.swap(0)` under `sig.lock` and returns the bits, or `WouldBlock` when they were
0; it opens no park episode and joins neither the waiter queue nor the sleep list,
so no waker or canceller can reach it.

The acquired bitmask is delivered in the secondary return register
(rdx / a1), matching `SYS_EVENT_RECV`'s register layout, per
[syscalls.md § `SYS_NOTIFICATION_WAIT`](syscalls.md#sys_notification_wait-4). An in-band
encoding via the dispatcher's `cast_signed()` of the primary would alias
bit-63-set bitmasks with negative-Err codes.

---

## Event Queue (`core/kernel/src/ipc/event_queue.rs`)

### Object Structure

```rust
/// One entry: the two words SYS_EVENT_POST takes and SYS_EVENT_RECV returns.
pub struct EventEntry
{
    pub payload: u64,
    pub tag: u64,
}

#[repr(C)]
pub struct EventQueueState
{
    /// The lock and the waiter queue. `header.lock` serialises every
    /// non-atomic field that changes after construction: the ring contents,
    /// `write_idx`, `read_idx`, the waiters, the wait-set link, and the
    /// observer free list. `header.waiters` holds the receivers blocked in
    /// SYS_EVENT_RECV, in arrival order.
    pub header: SourceHeader,

    /// Ring body, inline after this struct in the retype slot (set at
    /// construction).
    pub ring: *mut EventEntry,

    /// Capacity of the ring (fixed at creation).
    pub capacity: u32,

    /// Entry count: atomic so the wait-set readiness check reads it without
    /// the lock; every mutation is under `lock`.
    pub count: AtomicU32,

    /// Write index (producer position, modulo capacity + 1).
    pub write_idx: u32,

    /// Read index (consumer position, modulo capacity + 1).
    pub read_idx: u32,

    /// Free observer nodes (the pool inline after the ring) and the
    /// pool's size, fixed at creation.
    pub observer_free: *mut DeathObserver,
    pub observer_count: u32,

    /// Registration with a wait set, if any: the back-pointer and this queue's
    /// member index in that set.
    pub link: WaitSetLink,
}
```

When the user requests capacity N, the kernel reserves a ring buffer of N+1
two-word entries laid out **inline within the same retype slot** that holds the
`EventQueueState` (layout: `cap::retype::event_queue_raw_bytes` and
`EVENT_QUEUE_RING_OFFSET`; see
[memory-internals.md § Kernel Object Memory](memory-internals.md#kernel-object-memory-capretypers)).
Full and empty are detected from `count` (also the lockless wait-set readiness
witness), not from the gap between `write_idx` and `read_idx`. Both indices
advance modulo N+1, so every slot is written in rotation, but at most N slots
are occupied at any time (the extra slot is never needed for full/empty
detection) and the user observes exactly N usable slots. The ring is reclaimed
wholesale with the wrapper on `dealloc_object(EventQueue)`.

The queue's observer nodes follow the ring in the same slot
(`cap::retype::event_queue_observer_offset`), as many as the `observers` argument of
`SYS_CAP_CREATE` asks for, all on `observer_free` at creation. The creation zeroes the ring and
builds the pool with an
interrupt window after each 64 KiB of stores (`EVENT_QUEUE_INIT_BATCH_BYTES`), before the queue is
reachable, so no creation masks interrupts for longer than a retype free clear's batch. A thread or
address-space bind takes one under `eq.lock` alone (`event_queue_take_observer`) before it takes the
owner's lock, links it into the owner's chain, and takes a checked reference on the queue
(`try_inc_ref`); the owner's teardown returns the node under `eq.lock`
(`event_queue_return_observer`) and only then drops that reference. A sole-reference bind takes its
node the same way before it links it into the sole-reference table under the table's lock, and the
drain that posts it returns it after that lock is released ([capability-internals.md §
Sole-Reference Observers](capability-internals.md#sole-reference-observers)). `eq.lock` is therefore
never held with a thread's `sched_lock`, an address space's `death_lock`, or the table's lock, and a
queue whose count reaches zero has every node back on its free list. A node's `next` and
`correlator` are bare fields owned by the lock of the list that holds the node: the queue's `lock`
while it is free, the owner thread's `sched_lock` or the owner address space's `death_lock` while it
is bound to an owner, the sole-reference table's `lock` while it is on a table chain (the bare-field
exception of [coding-standards.md § Concurrency](../../../docs/coding-standards.md#concurrency)); a
death walk reads a bound node's links without the lock, after reading the chain head under it,
because a linked node's links never change until the owner's teardown takes the chain. `eq` is fixed
at creation.

### Post Path

`SYS_EVENT_POST`:

```
1. Acquire eq.lock
2. if waiters is non-empty:
   // Deliver directly to the longest-waiting receiver, bypassing the ring
   a. tcb = waiters.pop()
   b. claim_waiter(tcb, entry.payload): wake_in_flight = 1,
      tcb.wakeup_value = entry.payload, and if tcb.sleep_deadline != 0
      sleep_list_remove(tcb) (clears the deadline with the entry);
      tcb.wakeup_tag = entry.tag
   c. Release eq.lock; return the woken tcb (ring untouched)
   d. Syscall handler: select_target_cpu + enqueue_and_wake(tcb)
3. if count >= capacity:
   Release eq.lock; return QueueFull
4. ring[write_idx] = entry; write_idx = (write_idx + 1) % (capacity + 1)
5. count += 1 (Release); if a wait set is registered, waitset_notify (on
   every entry rung, not only the 0 -> 1 transition)
6. Release eq.lock
```

The ring has `capacity + 1` slots internally; full and empty are detected from
`count`, not the index gap, and the user observes exactly N usable slots as
requested. `count` tracks occupancy and doubles as the lockless wait-set
level-readiness witness.

### Recv Path

`SYS_EVENT_RECV` branches on arg1 (`timeout_ms`) before anything can park:

```
1. if timeout_ms == u64::MAX:
   // Non-blocking try-once: a pure peek (event_queue_try_recv).
   // Acquire eq.lock; pop the ring head if count > 0, else release and
   // return WouldBlock. Never queues the caller; the caller is never
   // wakeable and never enters the scheduler.
2. Acquire eq.lock (event_queue_recv)
3. if count > 0:
   a. entry = ring[read_idx]; read_idx = (read_idx + 1) % (capacity + 1)
   b. count -= 1 (Release)
   c. Release eq.lock; return entry
4. else, still under eq.lock:
   // Queue the caller at the tail of eq.waiters
   a. context_saved = 0; waiters.push(current_tcb)
   b. commit_blocked_under_local_lock(tcb, BlockedOnEventQueue)
      (eq.lock outer -> sched_lock inner; a refusal dequeues the caller)
   c. if committed and timeout_ms in 1..=MAX-1: arm_timed_park(tcb,
      deadline): set sleep_deadline and sleep_list_add, still under eq.lock
   d. Release eq.lock
5. schedule(); on resume:
   if the park is INTERRUPTED -> return Interrupted (an upcall, or the
                                 queue destroyed under the waiter),
   else if the park is TIMED_OUT -> return WouldBlock,
   else                       -> return the entry from wakeup_value and
                                 wakeup_tag
```

The try-once mode never takes the park path, per
[scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy) rule 8.

The park disposition `PARK_DISPOSITION_TIMED_OUT` is the out-of-band timeout marker — required
because event-queue entry words may be any `u64` (including 0), so an in-band sentinel on
`wakeup_value` is unavailable. The timer's `cancel_for_timeout` stamps it when it wins against
`event_queue_post`, and the resuming syscall consumes it with `consume_park_cancel` (protocol per
[thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md#sleep-list-invariants)).

Lock order: `eq.lock → sleep-list lock` (the post, the timed-recv arm, and the cancel and destroy
claims), per
[scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy) rule 3.
A sleep-list lock is released before `eq.lock` is taken on the timer
path — sequential, not nested, so no cycle.

---

## Wait Set (`core/kernel/src/ipc/wait_set.rs`)

### Object Structure

```rust
/// Largest member capacity a wait set may be created with (the ABI's).
pub const WAIT_SET_MAX_MEMBERS: usize = 1024;

#[repr(C)]
pub struct WaitSetState
{
    /// The lock, which serialises every field that changes after construction
    /// (the members, `member_count`, the ready ring, `ready_head`,
    /// `ready_tail`, and the waiters) and is inner to every source's lock
    /// (see § Lock Ordering); and in `waiters` the threads blocked in
    /// SYS_WAIT_SET_WAIT, in arrival order. A WaitQueue, so its claims share
    /// the source code.
    header: SourceHeader,

    /// Registered members, `capacity` slots inline after this struct. A slot
    /// whose `source_ptr` is null is vacant. SYS_WAIT_SET_ADD returns
    /// InvalidArgument when every slot is occupied.
    members: *mut WaitSetMember,

    /// Ring buffer of pending member indices, `capacity + 1` slots inline
    /// after the members. One slot stays empty to tell full from empty, so it
    /// holds at most `capacity` entries; each names a distinct member.
    ready_ring: *mut u16,

    /// Member capacity, fixed at creation; occupied member slots.
    capacity: u16,
    member_count: u16,

    ready_head: u16,
    ready_tail: u16,
}

struct WaitSetMember
{
    /// The source's header, which its state struct (`EndpointState` /
    /// `NotificationState` / `EventQueueState`) starts with. Null when vacant.
    source_ptr: *mut SourceHeader,

    /// Where the source's link and level lie; meaningful only when
    /// `source_ptr` is non-null.
    shape: SourceShape,

    /// Whether `ready_ring` holds an entry for this member (at most one).
    queued: bool,

    /// Opaque badge returned to the caller when this source is ready.
    badge: u64,
}

/// The first field of every object a thread waits on.
#[repr(C)]
pub struct SourceHeader
{
    pub lock: Spinlock,
    pub waiters: WaitQueue,
}

/// A source's registration with the wait set it is a member of, if any.
#[repr(C, packed(4))]
pub struct WaitSetLink
{
    set: *mut WaitSetState,     // null when in no wait set
    member: u16,
    pub observed: AtomicU8,     // a waiter or a wait set is registered
}

/// Offsets of a type's WaitSetLink and level from its header, and the level's
/// width (AtomicU32 or AtomicU64).
pub struct SourceShape
{
    link: u8,
    level: u8,
    width: LevelWidth,
}
```

`SourceHeader`, `WaitSetLink`, and `SourceShape` are defined in `ipc/source.rs`. The three source
types each have a `level`, a counter or bitmask that is non-zero while the object is ready (the
endpoint's `send_nonempty`, the notification's `bits`, the event queue's `count`); each type's
`WaitSource` implementation names its shape. Every `WaitSetLink` has an `observed` byte, and only
`notification_send` reads it.

Folding vacancy into a null `source_ptr`, and placing `queued` in the padding after
`shape`, keeps each `WaitSetMember` at 24 B, the per-member debit of
`wait_set_retype_bytes`; `wait_set.rs` asserts the member and state
sizes at compile time, and `cap/retype.rs` pins the layout to the ABI formula.

The member array and the ready ring are sized by the capacity the creator passes to
`SYS_CAP_CREATE` as its `size` (`1..=WAIT_SET_MAX_MEMBERS`, 1024) and live inline after the
state in the set's retype slot, because the kernel runs no heap (see § Kernel Object Memory in
[memory-internals.md](memory-internals.md#kernel-object-memory-capretypers)): a
wait set's membership storage is part of the object carved at creation, and
`waitset_notify`, under the source object lock, touches only the member it is given and
allocates nothing. A full wait set
refuses `SYS_WAIT_SET_ADD` with `InvalidArgument`, per
[syscalls.md § `SYS_WAIT_SET_ADD`](syscalls.md#sys_wait_set_add-26).

### Readiness Notification

Each of the three source types holds a `WaitSetLink`, its registration with a wait set: a pointer
back to the `WaitSetState` and the member index. On every arrival of work on the object (a call
queued on an endpoint, a send to a notification that wakes no direct waiter, an entry rung
on an event queue), not only on the one that makes it ready, it calls into the wait set, so
that each arrival queues the member and wakes one of the threads waiting on the set:

```
waitset_notify(wait_set, member_idx):
    Acquire wait_set.lock
    if members[member_idx] is occupied and not queued:
        ready_ring.push(member_idx)
        members[member_idx].queued = true
    if waiters is non-empty:
        tcb = waiters.pop()            // the longest-waiting thread
        claim_waiter(tcb, members[member_idx].badge)
        Release lock
        enqueue_and_wake(tcb)
    else:
        Release lock
```

A member holds at most one ring entry, however many arrivals it takes, so the ring never
holds more entries than the set has members and never fills, and a member that keeps
receiving work cannot crowd another member's entry out of it. An arrival that wakes a
thread queues the member too, so work that the woken thread does not take stays visible to
later waits. A member a wait returns keeps its entry, queued again behind the others
(§ Wait Path step 2c). § Wait Set Readiness Model states the states and invariants these
rules keep.

### Wait Path

`SYS_WAIT_SET_WAIT`:

```
1. Acquire lock
2. while ready_ring is non-empty:
   a. member_idx = ready_ring.pop()
   b. if members[member_idx] is vacant, or its source is not
      ready (Source::is_ready) right now: members[member_idx].queued = false; skip it
   c. ready_ring.push(member_idx) (queued stays set: the member is queued
      again behind the others); Release lock; return members[member_idx].badge
3. Level-readiness self-heal (the ring is now empty): for each member, if
   Source::is_ready(source) right now, queue it (ready_ring.push, queued =
   true), Release lock, and return its badge.
4. else, still under the lock (a try-once instead releases the lock and
   returns WouldBlock):
   a. context_saved = 0; waiters.push(current_tcb) (the tail, behind any
      threads already waiting)
   b. commit_blocked_under_local_lock(current_tcb, BlockedOnWaitSet, ws);
      on a refusal, remove current_tcb from waiters, and stamp INTERRUPTED
      if the refusal was a teardown or a pending upcall (RefusedCancel); on a
      commit of a bounded wait, arm its sleep-list entry (arm_timed_park)
   c. Release lock
   d. Call the scheduler whether the park committed or was refused (a
      refused park that left the thread runnable is requeued), then return
      Interrupted if the park is INTERRUPTED (an upcall, or the wait set
      destroyed under the waiter), WouldBlock if it is TIMED_OUT (the
      timer's expiry, which removed it from waiters under the lock), else
      wakeup_value
```

A try-once wait (`timeout_ms == WAIT_TRY_ONCE`, `waitset_try_wait`) runs steps 1 to 3
and never parks, so it joins neither `waiters` nor the sleep list.

**What a returned badge means.** A ring entry is a hint that the member became
ready, not a reservation of what made it ready: the queued sender that pushed an
endpoint's entry can be destroyed, or its timed call can expire, before the waiter
runs, which leaves the send queue empty, and a direct `SYS_NOTIFICATION_WAIT` can drain the
bits that pushed a notification's. Step 2b therefore re-checks the source as it
pops the entry, with the same lockless reads as step 3, and skips an entry whose
readiness lapsed. An entry is pushed only after its source's readiness signal is
stored, and the push and the pop both hold the wait set's lock, so the re-check
never drops a live edge. A returned badge names a source that was ready when the wait
returned (step 2 or 3), or when its readiness woke the waiter. That readiness can
still lapse before the caller's own receive on the source, for the same reasons,
so that receive can find nothing to take.

**Several waiters.** Any number of threads may wait on one set, queued in arrival
order on `waiters`. Each `waitset_notify` wakes the head and leaves the rest
parked, and the set's destruction wakes them all. A thread parks only after steps 2
and 3 found nothing ready under the lock, so no member's readiness is stranded
while a thread waits: every readiness after that point reaches `waitset_notify`.
The badge a wake deposits reserves nothing. A member handed to one thread, by a wake or
by a wait's return, stays queued while its source is ready, so any thread that enters
the wait before the first one receives can be returned the same member by step 2 (or,
should its entry be missing, step 3) and take what made it ready; the first thread's
receive then finds nothing. A thread that shares a set with others therefore receives
with the source's try-once mode (`WAIT_TRY_ONCE` on `SYS_IPC_RECV`,
`SYS_NOTIFICATION_WAIT`, or `SYS_EVENT_RECV`) and returns to the set on `WouldBlock`, or
accepts that its blocking receive waits for the source's next arrival.

A wake hands one arrival to one thread, and the set does not wake another for it. If the
woken thread does not take the work (it is stopped or destroyed after the wake, or it
receives from another source first), the work stays queued: the next thread to enter the
wait is returned it, and so is the thread the next arrival on any member wakes. A pool
whose every other thread is parked therefore leaves that work untaken until a thread
enters the wait or another arrival wakes one; § Wait Set Readiness Model states this as
property P1.

**Why step 3 exists, and its memory-ordering requirement.** Every arrival of work
on a member queues it (§ Readiness Notification), a member leaves the ring only when a
wait finds it drained at the head (step 2b), and a member ready when it is added is
queued at the add (§ Wait Set Add/Remove), so a ready member always has an entry
(invariant I2 of § Wait Set Readiness Model). The self-heal of step 3 is the backstop
behind that bookkeeping: before a thread parks, a ready member that no entry names is returned and
queued rather than left beside the parked thread. Run only when the ring is empty, it
costs one walk over the members per park.

Steps 2b and 3 read source readiness **without taking the source lock**: taking
it here would acquire `source.lock` while holding `ws.lock`, inverting the
`source.lock → ws.lock` order `waitset_notify` uses (it runs under the source
lock and acquires `ws.lock`) and deadlocking (rule 2 of
[scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy)).
Because the read is lockless, each source's readiness signal is an atomic that
they read with `Acquire`. `EventQueueState::count` and
`EndpointState::send_nonempty` MUST be mutated with `Release` or stronger under the
source lock (`send_nonempty` with `SeqCst`, one of the accesses of the lock-free
receive park's rendezvous, § Wait Queues), and the `Acquire` load pairs with those
stores. Without that pairing, a weak-memory
target (riscv64) can observe a stale not-ready and strand a queued sender or event
that no ring entry names (lost wakeup). `NotificationState::bits` is the
exception. `notification_send` sets it with a lock-free `Relaxed` `fetch_or` that
the SeqCst Dekker fence pair orders against `notification_wait`, so their
`Acquire` load of `bits` has no `Release` partner (`bits` carries no dependent
payload). The readiness signals are: `NotificationState::bits`
(`AtomicU64`), `EventQueueState::count` (`AtomicU32`), and
`EndpointState::send_nonempty` (`AtomicU32`, a shadow of the send queue being non-empty,
republished under `ep.lock` at every send-queue mutation); their pairings are tabulated in
[scheduling-internals.md](scheduling-internals.md#atomic-ordering-invariants) § Atomic Ordering
Invariants.

### Wait Set Add/Remove

`SYS_WAIT_SET_ADD` and `SYS_WAIT_SET_REMOVE` only resolve the set and source capabilities (the
source through `wait_set_source`) and call `waitset_add` and `waitset_remove`, which are the same
for all three source types and take the source object's lock themselves.

`waitset_add` holds the source's lock across the whole registration. Under it, it refuses a source
already in a wait set; stores `link.observed = 1` and runs a SeqCst fence; takes the wait set lock
(inner) and fills the first vacant `WaitSetMember` slot; and sets the link on the source, or, when
the set is full, recomputes `observed` from the source's waiters. A member holds no reference on its
source, and the back-pointer none on the set (§ Member Lifetime below). Holding the source lock
makes the registration atomic from the source's side for every path that raises the level under that
lock. A notification's bits rise outside it (§ Send Path step 1), so the fence pairs with the send's
(§ Send Path step 2): a send that overlaps the add either has its bits seen by the add's readiness
check, or reads `link.observed == 1`, waits on the lock until the registration is complete, and
reaches `waitset_notify`. No readiness notification is therefore lost. If the source is already
ready at add time, `waitset_add` queues the member and wakes the longest-waiting thread, if any,
immediately.

`waitset_remove` takes both the source object lock and, inside it, the wait set lock, removes the
member and its ring entry, if it has one (so a member later added at the same index starts with
none), and clears the back-pointer. The lock pairing prevents a concurrent notification from
referencing a removed member. Both handlers resolve the source and the set capabilities through
`syscall::pin_slot` and `lookup_cap`, which pin both objects for the call (see
[capability-internals.md § Storage: Hybrid Radix Directory](capability-internals.md#storage-hybrid-radix-directory)),
so neither teardown runs while the locks are held.

#### Member Lifetime

A member holds no reference on its source, and a source's back-pointer none on its set: each
object lives as long as its own capabilities and pins, and the set does not keep a source, or the
Memory capability that funds it, allocated. Whichever of the two is torn down first detaches the
member, under the source's lock and then the set's, the canonical order:

- **The source first.** The source's teardown (`wait_set::detach_dying_source`), before the
  source's free and in the first hold of the source's lock that its waiter drain takes, takes the
  set's lock under it when the back-pointer names a set, removes the member with its ring entry, and
  clears the back-pointer. A free takes the source's lock no extra time for the detach. The member's
  slot takes a new add. `notification_drop` does so after `klog::forget_notification`.
- **The set first.** `wait_set_drop` walks the members under the set's lock. For each occupied
  member it takes a ticket on the source's lock (`Spinlock::take_ticket`, which never waits). A
  ticket served at once holds both locks, and the member is removed and the back-pointer cleared.
  A ticket queued behind another holder is waited for with the set's lock released, so a holder
  ahead that wants it (a signaller's `waitset_notify`, the source's own detach) finishes; the set's
  lock is then taken again under the source's lock, and the member is removed if it still names
  the source, the source's own detach having removed it otherwise. The walk releases the set's lock
  and opens an interrupt window after each batch of 16 members.

Two invariants follow. **An occupied member, read under the set's lock, names a source not yet
freed**: the source's arm removes it under that lock before the free, and the ticket the set's
walk takes under that lock precedes the removal, so the source's free, which first waits out
every ticket on its lock (`ipc::wait_out_bound_tickets`), waits for it. The lockless readiness
reads of `waitset_wait` and `waitset_try_wait`, made under the set's lock, rely on it. **A
back-pointer, read under the source's lock, names a set not yet freed**: the set's walk clears it
under that lock before the set's free, and a source's detach that read it holds its turn on the
set's lock before the walk passes its member, so the set's free, which waits out the tickets on
its own lock, waits for it. A member and its back-pointer change together, under both locks.

A member is the endpoint's, not the capability's it was added through: sending, moving or deleting
that capability leaves the member in place. The set then reports a caller queued since, and a waiter
takes no call by it, since it receives through a capability of its own.

A waiter needs no readiness for a freed source: a member no capability reaches could never be
consumed, since a waiter receives from the source through its own capability, which the source's
teardown found gone. A set and a source in one dealloc cascade are torn down one after the other,
and each finds the member as the other left it. An exhaustive host model of the two teardowns
beside a signaller, a waiter, an add and a remove, on any CPUs and on one cascade,
checks both invariants and the absence of a deadlock (`ipc::wait_set_member_model`).

Every waiter parked on the dropped wait set is woken with its park stamped
INTERRUPTED (§ Park Dispositions and Episodes), so its `SYS_WAIT_SET_WAIT`
returns `Interrupted`.

### Multiple Ready Sources

If multiple members become ready before `SYS_WAIT_SET_WAIT` is called, `ready_ring`
buffers their member indices in the order they were queued, one entry per member
(§ Readiness Notification), so it holds every ready member and never fills. A member a
wait returns is queued again at the tail while its source stays ready (§ Wait Path step
2c), so subsequent `SYS_WAIT_SET_WAIT` calls return the ready members in turn without
blocking, and a member whose arrivals keep landing does not hold back another member's
backlog, per [syscalls.md § `SYS_WAIT_SET_WAIT`](syscalls.md#sys_wait_set_wait-28). An
entry whose source is no longer ready is skipped and dropped (§ Wait Path step 2b); the
member's next arrival queues it again.

### Wait Set Readiness Model

A member's source has a level, `ready(m)`: a queued call, a posted entry, or pending
bits. The level rises just before the source calls `waitset_notify`, and it falls when a
thread receives from the source, which the set does not observe. Every rise reaches
`waitset_notify`. An endpoint's send queue grows only in `endpoint_call`, which
kernel-synthesized fault messages also go through. An event queue's count rises only in
`event_queue_post`. Both raise the level under the source's lock. A notification's bits
rise only in `notification_send`, by a lock-free `fetch_or` before it takes the lock, and
it notifies the set on every send that no direct waiter takes. A send skips the lock, and
the notify, only when it reads `link.observed` as 0 after its SeqCst fence.
`waitset_add` stores `link.observed = 1` and runs a SeqCst fence before it reads `bits`, the add
half of that Dekker pair (§ Wait Set Add/Remove). A
send that overlaps the add is therefore either seen by the add's readiness check or takes
the slow path, which waits on the lock until the registration is complete.
A post or call handed straight to a blocked receiver, and bits a direct waiter takes,
leave the level where it was. The set's own state, under `ws.lock`, is the ring of
queued members and the FIFO queue of parked threads.

**Member states.**

- **Vacant**: the slot holds no source.
- **Idle**: occupied, with no ring entry (`queued` clear).
- **Queued**: occupied, with exactly one ring entry (`queued` set). The source may be
  ready, a live entry, or drained, a stale entry dropped when it reaches the head.

A member handed to a thread, by a wake or by a wait's return, is Queued. It stays
Queued while its source is ready, and becomes Idle when a later wait finds it drained
at the head.

**Transitions**, each under `ws.lock`, as `WaitSetState`'s methods implement them:

| Event | Transition | Method |
|---|---|---|
| add | Vacant to Idle; to Queued at the tail if the source is ready at the add, then the longest-parked thread, if any, is woken with the member's badge | `install` |
| arrival | Idle to Queued at the tail; a Queued member keeps its place; then the longest-parked thread, if any, is woken with the member's badge | `on_arrival` |
| wait, step 2 | the head entry is popped; a ready member is Queued again at the tail and returned; a drained one becomes Idle and the next entry is popped | `pop_ready` |
| wait, step 3 | with the ring empty, the first ready Idle member is Queued at the tail and returned | `next_ready` |
| park | with no member returned by steps 2 and 3, the thread joins the tail of `waiters` | `waitset_wait` |
| remove | any state to Vacant, the member's entry leaving the ring | `remove_member` |
| source freed | any state to Vacant, the member's entry leaving the ring, before the source's free | `detach_dying_source` |
| destroy | every member to Vacant, then every parked thread is woken with `Interrupted` | `wait_set_drop` |
| drain | outside the set: the level falls, and the member's state is unchanged | none |

**Invariants.**

- **I1, one entry:** a member is Queued exactly when the ring holds its index, once. The
  ring names occupied members only, so it holds at most `member_count` entries, within
  its `capacity`, and a push always fits.
- **I2, coverage:** a member whose source is ready is Queued, except between the level's
  rise and the `waitset_notify` of the same arrival. A member is queued by every arrival,
  and it leaves the ring only when a wait finds it drained.
- **I3, bounded turns:** a ready Queued member is returned by one of the next `L`
  successful waits, where `L` is the ring's length, at most `member_count`. Each
  successful wait returns the head entry and queues it behind the rest, or drops a
  drained head. An arrival never moves a Queued member, and a newly queued member joins
  behind it.
- **I4, no lost wake:** a thread parks only when steps 2 and 3, under `ws.lock`, found
  no ready member. Every later arrival takes `ws.lock` and wakes the longest-parked
  thread, so while threads are parked each arrival wakes exactly one of them, in arrival
  order. Arrivals beyond the number parked leave the member Queued for the next wait.
  With the whole pool parked, no work waits.

**Properties of the contract** (`SYS_WAIT_SET_WAIT` states both):

- **P1, a wake hands one arrival to one thread.** The set wakes no other thread for that
  arrival. If the woken thread does not take the work (it is stopped or destroyed after
  the wake, or receives from another source first), the work stays Queued (I2). The next
  thread to enter the wait is returned it, and so is the thread the next arrival on any
  member wakes. A pool whose other threads are all parked leaves the work untaken until
  one of those events, so a pool that can lose a woken thread runs a thread that keeps
  waiting, or re-arms the pool when it loses one.
- **P2, a badge reserves nothing.** A member handed to one thread stays Queued while its
  source is ready, so another thread's wait can be returned the same member before the
  first thread receives, through the ring (step 2) and not only through the self-heal
  (step 3). One of the two then finds nothing to take.

The host test `generated_sequences_keep_the_readiness_invariants` in `wait_set.rs`
drives these methods through generated sequences of arrivals, waits, takes, abandoned
handouts, removes and adds, over capacities of 1 to 6 members and pools of 1 to 4
threads. It checks I1 to I4 after every step.

---

## Per-CPU Considerations

### Lock Ordering

The lock hierarchy that applies to IPC primitives, the cross-CPU TCB ownership
rules, and the wake-protocol invariants are specified in
[scheduling-internals.md](scheduling-internals.md). That document is
authoritative for all cross-cutting concurrency rules touched by IPC.

The capability-revocation deferred-cleanup pattern remains specified in
[capability-internals.md](capability-internals.md).

The per-CPU parked-receiver tables (§ Wait Queues) add no lock: their slots and the endpoints' slot
hints are atomics, claimed by compare-and-swap. They add three waits, each bounded and on a path
that holds no lock the waited-for CPU needs: a removal's spin, under the endpoint lock and the
receiver's `sched_lock`, on a local claim's pinning record, which lasts two stores with interrupts
masked; a locked call's or a drain's spin, under the endpoint lock, on a tentative record, which
lasts a few loads and a store with interrupts masked; and the release drain's wait, holding no lock,
for an evicting CPU's transit, which lasts at most one acquisition of the evicted endpoint's ticket
lock and the hold sections queued before it (scheduling-internals.md § Lock Hierarchy).

### Cross-CPU Wakeup

The wake protocol — producer-side enqueue, IPI delivery, consumer-side atomic check-and-halt — is
specified in [scheduling-internals.md § Wake Protocol
Invariants](scheduling-internals.md#wake-protocol-invariants). The wake-one primitives invoke
`enqueue_and_wake` after releasing their source IPC lock; `waitset_notify` and `waitset_add`'s
ready-at-add wake release `ws.lock` but wake while the notifying or registering source's lock is
still held. The multi-waiter drains — the endpoint drains (`release_waiters` and `wake_ended`) and
the Notification, EventQueue, and WaitSet destroy wakes (`interrupt_waiters_batch`) — hold the
source lock for one batch of `DRAIN_BATCH_WAITERS` (16) waiters at a time, and the CPU takes its
pending interrupts between batches: in an interrupt window within an endpoint drain, and between two
steps of a teardown. All are per rule 5 of [scheduling-internals.md § Lock
Hierarchy](scheduling-internals.md#lock-hierarchy).

### Lock-Free Notification Fast Path

Notification delivery (OR bits) avoids acquiring `lock` when no observer is
registered. `notification_send` performs a `Relaxed` `fetch_or`, the SeqCst Dekker
fence, and a `Relaxed` load of `link.observed`. It takes `lock` only when
`link.observed` is non-zero (a waiter or a wait set is registered). The no-observer
send path is therefore one atomic read-modify-write, one fence, and one load
(§ Send Path steps 1-3).

---

## IPC Scheduling Interaction

The IPC paths interact with the scheduler through its park and wake primitives:
`commit_blocked_under_local_lock` to park, `commit_reply_rebind_under_local_lock` to rebind an
already parked sender to its reply, `select_target_cpu` and `enqueue_and_wake` to wake, `schedule`
to switch away, and `sleep_list_add` and `sleep_list_remove` for timed waits (see § Waking the
Recipient). The IPC paths also use the `sched::thread` park-episode helpers `open_park_episode`,
`stamp_park_deposit`, `stamp_cancelled_deposit`, `consume_park_interrupted` and
`consume_park_cancel` (see § Park Dispositions and Episodes). The dependency is not one-way: the
scheduler's timer path `sleep_check_wakeups` expires every timed IPC park through
`syscall::thread::cancel_for_timeout`, which locks the source the park is bound to, and
`post_one_death_event` posts death payloads through `event_queue_post`.

The scheduler's preemption timer does not interrupt the IPC fast path. Syscall entry
masks interrupts, and every IPC object lock is an IRQ-disabling
`crate::sync::Spinlock`, so the endpoint-lock critical section that performs the
send/receive runs with interrupts disabled. A timer interrupt that arrives
meanwhile stays pending for the rest of that critical section. Syscall context
re-enables interrupts only in preempt-disabled windows, or when the CPU returns to
userspace or switches to the next thread, so the tick never preempts the IPC path;
kernel-mode preemption exists only at a tick that decides a reschedule with preemption enabled
([scheduler.md § Kernel-Mode Preemption Points](scheduler.md#kernel-mode-preemption-points); see
the "Lock primitive" and "Bare spin locks" paragraphs of
[scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy)).

---

## Summarized By

[core/kernel/README.md](../README.md), [Capability Subsystem Internals](capability-internals.md),
[Kernel Hot-Path Instruction Account](hot-path-account.md), [Scheduler Internals](scheduler.md),
[SMP Scheduling and Locking Invariants](scheduling-internals.md),
[Syscall Interface Specification](syscalls.md),
[Thread Lifecycle and Sleep List Invariants](thread-lifecycle-and-sleep.md),
[Coding Standards](../../../docs/coding-standards.md), [IPC Design](../../../docs/ipc-design.md)

