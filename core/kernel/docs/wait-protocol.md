# Wait Protocol

How a thread waits in the kernel and how a wait ends: the states, the events and the guarantees,
the rules they rest on, and the host tests that hold the kernel's code to them.

---

## Document Boundary

This document owns what a wait is and what MUST hold of it. How the code keeps it, lock by lock,
is owned elsewhere:

| Doc | Owns |
|---|---|
| **This document** | The states of a waiting thread, the events that end a wait, the word of the thread that decides between them, the guarantees, the rules with what each prevents, the model and its tie to the code. |
| [scheduling-internals.md](scheduling-internals.md) | The lock order, the owner of each thread field, the producer and consumer steps of a wake, the memory orderings. |
| [thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) | The sleep lists and their timer, the thread teardown's steps, the end of a wait for a reply, the hold of an address space. |
| [ipc-internals.md](ipc-internals.md) | The objects, their queues, the syscall paths, and the result each end of a wait leaves. |

---

## States

A thread is in one of six states of the protocol. A thread not yet started is outside it.

| State | Meaning |
|---|---|
| Ready | It can run. A CPU's run queue links it, or the CPU about to switch to it holds it. |
| Running | A CPU runs it. |
| Blocked | It waits. |
| Stopped | An address-space hold keeps it from running. It waits for nothing. |
| Exited | It never runs again. |
| Freed | Its control block is gone. |

A blocked thread waits in one of three ways. A deadline can bound each of them, but not the wait of
a *delivery*, in which a fault or an upcall of the thread is handed to its handler as a call.

| Wait | What holds the thread for its event |
|---|---|
| A sleep | Its CPU's sleep list, alone |
| At an object | One queue of the object: a notification's, an event queue's or a wait set's waiters, an endpoint's callers or its receivers (the queue or a CPU's parked-receiver slot) |
| For a reply, of a call or of a delivery | The reply slot of the server bound to it |

Beside its state a thread carries:

- **The wait word** (`wait`). It says whether the thread's wait is live, whether an event that ended
  it still owes the thread a wake, and what still names the thread for it (§ The Wait Word).
- **The saved mark** (`context_saved`). No other CPU runs the thread before its registers are
  saved.

---

## Events

A wait begins in two steps: under the object's lock the thread finds nothing to take and is linked
to the queue, and under its own lock it is marked blocked, unless its wait is over by then, an
upcall that may end this wait is pending, or it is exited. A thread that is not blocked runs on and
leaves the queue itself. A receive can also begin with no lock of the endpoint, in a slot of its
CPU, and a call that finds a receiver is bound to it without being queued.

These events end a wait. Each does so by one exchange of the thread's wait word (§ The Wait Word),
which one of them makes for each wait. That one leaves the result and makes the thread ready.

| Event | Ends | Result |
|---|---|---|
| A send, a post, a member of the set that becomes ready | A wait at that object | What was sent |
| A call | A server's receive | The call |
| A receive | Nothing: the caller goes on to wait for the reply, in the same call | |
| A reply, a fault reply | The wait for it | The reply |
| The deadline | Any wait it bounds | Timed out; a sleep is over |
| An upcall | Any wait but a call's or a delivery's | Interrupted |
| A change of the thread's handler for the class of the delivery | The wait of the delivery | None: the delivery is made again |
| The thread's death | Its own wait | None is read |
| The death of the server, or its next receive without a reply | The wait for its reply | Interrupted; a delivery is unhandled |
| The end of a receive capability that a receive was made through, while the endpoint has another | Every receive that waits at the endpoint | Interrupted |
| The death of the object, or of an endpoint's last receive right | Every wait in its queues | Interrupted, or that no receiver is left; a delivery is unhandled |

A receive capability ends for this when it is deleted, revoked, moved or sent. What becomes of a
thread whose delivery is unhandled is in [docs/fault-handling.md](../../../docs/fault-handling.md)
§ Delivery, Resume, and Kill.

A hold of the thread's address space ends no wait. The event that ends the wait of a held thread
leaves its result as for any other, and makes the thread stopped in place of ready until the
release. One thread goes on in spite of a hold: the one whose exception-class fault ends unhandled
is made ready, and runs only to exit
([thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § Address-Space Hold).

A thread whose wait is over can begin the next one at once, on any object. No event that is still on
its way to the old wait ends the new one (§ No Number of the Wait).

---

## The Wait Word

One atomic word of the thread says whether its wait is live (`WaitWord`, `sched/wait_word.rs`). It
holds a phase (idle, waiting, ended), the state of the queue link (none, linked, leaving), and
whether a server has the thread as its caller. Every event ends a wait by one compare-and-exchange
of the word, from waiting to ended. The one that makes it leaves the result and wakes the thread.

- **An event at the object** makes the exchange under the object's lock, and takes the thread off
  the queue in the same hold. A server that receives a queued caller binds it in the hold that takes
  it off the queue. A call makes the wake it owes, of the server it bound or of the thread whose
  wait at its endpoint's wait set it ended, once its own wait is committed and the object's lock let
  go. A call that takes a receiver from its CPU's slot holds no lock: it first marks the record in
  the slot as in its hand, and the record leaves the slot after the exchange. When a receiver is
  itself about to leave the slot, the record goes back into it, and the receiver takes it out: the
  end of the endpoint finds it there and waits for it.
- **An event from outside** (the deadline, an upcall, a change of fault handler, the thread's death)
  makes the exchange with no lock of the object. The timer makes it under its sleep list's lock, in
  the hold that takes the deadline off the list, and clears the thread's deadline after it, as its
  last touch when the wait was over. Any other makes it under the thread's own lock, and for a
  blocked thread marks the link as leaving in the same exchange, then takes the thread off the queue
  with no other lock held. After a timeout the thread does so itself, before it takes its result, or
  whoever ends the thread does it. The thread's death ends the wait and marks the thread exited in
  one hold.
- **A reply.** An event from outside takes the caller off its server's reply slot, under the
  caller's lock, and finds the server by the name the caller has for it. When the server has the
  caller in hand already, it finds the word changed. It takes its name off the caller under that
  lock and then lets the caller go, and the caller goes on only then. The turn a caller lent goes
  back in the step that unbinds the server.
- **The commit.** A thread that is linked reads the word under its own lock before it blocks. Idle:
  its wait is over and its wake has come, so it runs on. Ended: it blocks, and the wake it is owed
  makes it ready, unless it has exited: then it does not block, and the event that ended its wait
  sets the phase to idle as its last touch (`TouchLast`). Waiting, with an exit pending or an upcall
  that may end this wait: it makes the exchange itself and runs on, and leaves the queue before it
  takes its result. An upcall ends no call and no delivery (`UpcallSparesCalls`), so these block
  with it pending. A change of the thread's fault handler is a mark it reads there as well, and when
  it names a wait before it commits it; one that comes once the wait has begun ends it at once in
  the thread's place, with no wake owed, so that the old handler's reply is not taken. No pending
  wake is recorded beside the word.

### No Number of the Wait

The word does not say which of the thread's waits it is about, and no claimant can take one for
another. A claimant reaches the thread by a name that is gone before the thread waits again: the
queue link, the entry of the sleep list, the record in a CPU's slot, the server's reply slot and the
mark of the word that follows it. It makes its exchange in the hold in which it finds the thread
(`ClaimInHold`), and the two that hold no lock at it, a call at a slot and a server, are waited for
(`AwaitRecord`, `AwaitServer`). The model numbers the waits, and fails when an exchange ends another
wait than its claimant found. For each claimant it has a scene in which the wait ends another
way in between and the thread waits again at the same object, and one in which it does at another.

### Waits That Are Over

A queue can hold threads whose wait is over: after a timeout, and after a wait that the thread ended
itself, until it runs. An event that meets one takes it off (`ipc/pass.rs`):

- One hold looks at a fixed number of them (`PAST_PER_HOLD`). The event then lets the lock go, takes
  interrupts, and goes on.
- An event at a member of a wait set takes the member's lock again for each further hold, and reads
  the member's link to the set again. It holds no reference on the set, and the end of the set takes
  the link away under that lock. With no link the event is over: the end of the set ends its waits.
- Before it goes on, the event is at the object: the bits, the entry or the ready member are there
  to take, or the caller or the server is linked and waits. A thread that comes to wait takes that
  and is not linked.
- A call or a receive that goes on past them is linked and runs. In each hold it goes on only while
  its own wait is live, and a partner it finds there takes it in that hold, as if it had been found
  at once. It commits its wait when it has met every thread that was there.
- So the event has only the threads to look at that were in the queue when it came
  (`StopAtLater`). It ends after at most that many, whatever others add behind them. A poll ends in
  the same way, and leaves nothing.
- The object's end takes threads off in the same bounded holds. None comes to wait at an object
  that ends.

A held thread whose wait timed out runs no step, so it stays linked until an event at the object or
the object's end takes it off, or until the release. It costs either of them one place in one hold.

**The rounds.** An object counts rounds. An event that goes on after its first hold raises the
count, and a thread notes the count when it is linked. A thread is linked at the end of the queue,
so the event stops at the first one that was linked in its round. The count may wrap. An event that
raises it has taken a full hold of threads off the front, or has met there threads that are about to
leave, so a thread stays linked for no more rounds than there are threads before it. That is far
below half the range of the count, within which the difference of two rounds tells which is older.
The end of a receive capability's receives raises a count of its own, and can leave its threads to
the reaper: it looks at the first of them itself only once that one is 65,536 rounds old
([ipc-internals.md](ipc-internals.md) § Wait Queues, Interrupt drain), which adds as many rounds to
the bound.

**The slots come before the rounds.** A receiver is not linked where it came when an eviction moves
it from a CPU's slot to the end of the receive queue: it then has the count of the move. So an event
that has to meet every receiver there is looks at the slots of all CPUs before it raises the count.
The end of a receive capability's receives does so. A call that finds no live receiver in its
first hold links its caller and then looks at the slots, in that hold, and takes a receiver it finds
there, in transit or not. When it finds none, no slot holds one that waits, and none comes: a
receiver that enters a slot later reads that a caller is queued, and leaves the slot again. So an
eviction never links a receiver beside a queued caller, and each receiver the call has yet to
meet has an older count.

**A full event queue.** A post that finds no room cannot leave its entry first. It goes past the
waits that are over without it: a thread it meets that waits takes the oldest entry, and the post
takes the room. A thread or a poll that comes between two holds takes an entry itself, which makes
room too, and with the queue empty the next thread waits. So the post looks for room at the start of
each hold after the first. Once its entry is there it starts again (`StartAgain`), with every thread
that waits by then, and one that comes later finds the entry. It starts again once at most. It fails
as full only once it has met every thread that was there when it came.

### An Event in an Interrupt

The signal of an interrupt line cannot take interrupts between two holds, and neither can that of
the kernel log's reader, which the timer's interrupt or the idle loop makes under the lock of the
log's binding ([kernel-log.md](kernel-log.md) § Reader notification). Each makes one hold. When that
leaves more to go past, it puts the notification on a list of its CPU, and the CPU finishes the
event in the same bounded holds, with interrupts taken between them: at the end of an interrupt
window of a long call, unless the call has preemption disabled there, before it runs user code, or
in the idle loop (`ipc/interrupt_signals.rs`). A call that has preemption disabled is within one
bounded step of its work, which another CPU may be waiting for
([capability-internals.md](capability-internals.md) § What a Leaving Capability Owes), and how many
threads a finish goes past is the clients' choice, so the finish is left to a later window or the
return.

- **Listed once.** A mark in the notification says that a CPU has it listed. It is written under the
  notification's lock: set by the hold that lists it, and cleared by the hold that finds nothing
  left to go past. A second interrupt that finds the mark, on whatever CPU, sends its bits, makes
  its own hold, and when that leaves more, marks that a signal has come again. The CPU that has the
  notification listed then makes another pass for it. An event of a thread does not look at the
  mark, and goes past the waits itself.
- **One finish at a time.** A finish is one pass over the CPU's list. The windows it opens end in no
  other finish: a CPU is in at most one, wherever it was called from, so neither the stack nor the
  holds nest.
- **An end whatever the devices do.** One finish takes the notifications that were on the list when
  it began, and makes one pass over each, to the round that one had when its turn came
  (`FinishOneRound`). A notification that an interrupt lists meanwhile, be it one this finish is
  through with, goes to the end of the list and waits for the next finish, and one that was
  signalled again since its turn came stays marked and goes there too. So two lines that list their
  notifications in turn do not hold the CPU either. The CPU goes on with its thread, and the next
  finish is at the next of the points above, at the latest after its next timer tick, or at once
  when the CPU is idle. Nothing else bounds a finish: a message-signalled target is never masked,
  and a wired line opens again as soon as its driver acknowledges, which another CPU can do at once.
- **The reference.** The list holds one, taken where the interrupt line still has its own, or under
  the lock of the log's binding, which the notification's free takes before it frees the state. The
  binding has no reference. When the last one is gone by then, the notification is not listed: its
  end takes the threads off and leaves the set. When the list's is the last to go, the object goes
  to the reaper, so nothing is freed in the interrupt or by the thread it came upon.
- **A CPU that stops or sleeps.** A CPU does not stop with an object on its list. The boot CPU,
  which makes the entry to the system's sleep from its idle loop ([cpu-stop.md](cpu-stop.md) § The
  Boot CPU's Wake), does not begin one with an object on its list. It refuses the entry when an
  interrupt taken meanwhile has left it one, which it reads after it has masked interrupts for the
  last time. The caller may ask again, and the idle loop has finished the list by then.
- **The idle loop** reads the list again after it masks interrupts and before it halts. It does not
  halt with an object listed, since no tick need come to a halted CPU (`HaltClear`): it takes
  interrupts and finishes again. The sole-reference drain holds an idle CPU in the same way when its
  budget leaves work.
- **How long a waiter behind such waits can wait.** Until the CPU has done what the interrupt came
  upon, and then for the holds before it. With interrupts that keep coming, up to a tick longer. The
  kernel takes interrupts in three places: in the idle loop, in an interrupt window, and while it
  waits for another CPU, where it may hold a lock. So every call that works in batches has a point
  between two of them, and a wait for another CPU, or a step with preemption disabled, ends at the
  next window or at the return to user code.

So a signal that is left needs nothing of what it came through. The log can be bound to another
notification before the signal is finished, and the one it was sent to still has every waiter met
and its set told. That a signal of the log is owed, and not yet sent, is a flag that any CPU's next
tick, or its idle loop before it halts, takes up. A CPU neither halts nor stops with the flag set,
and the boot CPU begins no sleep with it set. A flag set while the other CPUs stop does not keep the
system from its sleep, after which the CPU ticks again.

### The Pin

The phase `ended` keeps the thread from being freed (`AwaitWake`), so the event that ended the wait
sets it to idle once something else does.

- A thread that has not ended: in the hold of the thread's lock that links it in a run queue, makes
  it the running thread, or finds it running or stopped (`IdleInHold`). At a direct switch this is
  the hold of the switch, or of the link in its place, not the one before that reserves the thread
  (`PinToSwitch`).
- A thread that has ended: after that hold, as the last touch of it (`TouchLast`).

The event leaves the state of the link as it is (`KeepMarks`). The exchange of whoever ends the
thread owes no wake, and sets the phase to idle at once.

### Waits for Another CPU

Five steps of the protocol wait for another CPU. The first four each wait for one stretch of its
kernel code with no switch in it, so neither a low nor a lent priority draws it out:

| Who waits | For | At most |
|---|---|---|
| A caller whose wait an event from outside ended, or who ends that caller | The server that has it in hand | From the server's step that empties its reply slot to its last touch of the caller's word: two holds of the caller's own lock |
| Who takes a receiver out of a CPU's slot | The call that has its record in hand | From the call's mark in the record to the step after its exchange of the receiver's word |
| The end of an object | A thread that is leaving a queue of it | From the thread's mark to its unlink: one turn at the object's lock, which it waits for in the lock's order |
| Whoever frees a thread | The event that ended the thread's wait | From its exchange to its last touch at the wake. A server that answers and receives in one call first links its receive, and goes past the calls that were over when it came |
| An event whose hold meets as many threads that are leaving as one hold looks at | The first of them | As the end of an object, for one of them. It makes a hold after a hold, with interrupts taken between them |

The first three stretches are with interrupts masked. The fourth takes interrupts only between two
holds that go past waits that are over, and finishes no other CPU's or interrupt's event there.

An event that goes on past waits that are over is not switched away from either: a thread behind
them waits for it. This includes a receive or a call from its link on.

### Memory Ordering of the Word

| Access | Ordering | Pairs with |
|---|---|---|
| The thread begins a wait, before anything names it | Store, Relaxed | The release that publishes the name: of the object's lock, the sleep list's lock, the thread's own lock, or the exchange that fills a CPU's slot |
| An event ends the wait | Compare-and-exchange, AcqRel | The other exchanges of the word |
| A server lets go a caller whose wait is over, or an event takes the caller back from it | Read-modify-write, Release | The Acquire load of the caller, or of whoever ends it, that waits for the server |
| A thread is marked as leaving | Compare-and-exchange, AcqRel, from linked | The exchange that would unlink it |
| A thread whose wait is over is unlinked | Read-modify-write, Release, after the last write to its links | The Acquire load of the thread before its next wait, or of whoever frees it |
| An event sets the phase to idle, with a mark in the word | Read-modify-write, Release | The Acquire load of whoever frees the thread |
| The same, with no mark in the word | Store, Release | The same |
| The commit reads the word | Load, Relaxed | The thread's own lock, which the wake takes |
| A thread takes back a wait that nothing names any more, and that no event has ended | Store, Relaxed | Nothing: the thread alone reads it before it begins its next wait |

Why this is enough, on both architectures:

- **One word decides.** Two events that end one wait, an unlink against a mark of leaving, and a
  server against an event from outside are each two read-modify-writes of one word. These have one
  order on x86-64 and on riscv64 whatever the ordering of the accesses round them, so exactly one
  finds the word as it needs it. No fence is part of that argument.
- **The result does not travel by the word.** The winner writes it and then takes the thread's own
  lock for the wake. The thread reads it after it was made ready under that lock.
- **A last touch is a release, and who waits for it reads with acquire.** On x86-64 every store is a
  release and every load an acquire. On riscv64 the release is a `fence rw, w` before the store or
  the `.rl` of the atomic instruction, and the acquire a `fence r, rw` after the load, so all that
  the last touch follows is done before the thread is freed or waits again.
- **The commit may read an old word.** If it misses an exchange, the wake of that exchange has yet
  to take the thread's lock, and finds the thread blocked. If that wake came first, the lock shows
  the commit the idle phase.
- **The plain store meets no other writer.** With the phase ended and no mark in the word, no event
  finds a live wait to end, no queue, slot or server has the thread, and the thread itself writes
  the word only when it begins its next wait. It cannot yet: the store is in the hold that lets it
  run on, or the thread has ended. An exchange that fails writes no other value. With a mark in the
  word its holder may write at any time, and a store would undo that (`KeepMarks`).

One argument is over several locations. A receiver writes the hint and the stamp of its CPU's slot
and then reads whether a caller is queued (`send_nonempty`), whether the endpoint has a receive
capability left (`receivers`), and the header of its own. A call, or the end of such a capability,
writes one of these and then reads the hints and the slots. These accesses stay sequentially
consistent, as [ipc-internals.md](ipc-internals.md) § Wait Queues states under "Ordering", with the
model they have (`ipc/recv_park/model.rs`). A receiver's move from its slot to the receive queue
needs none of this: it is made under the endpoint's lock.

---

## Guarantees

- **One end.** One event ends a wait. No wake comes for a wait that is over.
- **One result.** The thread is told one result, by the event that ended its wait, and none of
  another wait.
- **No lost wake.** No thread waits for what has already come. This holds across a cancelled wait
  too: an event that comes between a cancel and the next wait is found by that wait.
- **No stale link.** A queue links only threads that wait there and threads whose wait there is over
  and that have not gone on since. A run queue links only threads that are ready and run nowhere.
- **One CPU.** One CPU at a time runs a thread, and only from saved registers. None runs a thread
  that is held, but to end it after an unhandled exception.
- **Nothing freed is reached.** While a thread or an object is freed, no CPU still has a step to
  take on it, and nothing names it.
- **Every step ends.** No CPU waits in the kernel for what does not come, tries a busy lock again
  and again with interrupts masked, or puts a deadline off for as long as another CPU keeps a lock
  busy. No hold of a lock grows with the waits that are over.
- **What an end may do.** An upcall ends no call, the cancel of a delivery ends no thread, and a
  teardown leaves no thread it woke behind its own waits. A caller goes on only once its server has
  given back the turn it lent.

---

## Rules

The guarantees rest on the rules below. The model breaks a guarantee without each of them (`Rule`,
`core/kernel/src/sched/wait_protocol/model/mod.rs`). These rules keep past defects from coming back
(their scenes are in `defects.rs` beside it):

| Rule | Without it | Defects |
|---|---|---|
| `PriorityUnderLock`: a change of priority moves the thread under the thread's lock | A run queue links a thread that runs | #122 |
| `DeferUnsaved`: a CPU that has not yet saved the thread it leaves waits for no other CPU's save | Two CPUs wait for each other | #144, #529 |
| `AwaitSave`: a thread runs only once its registers are saved | A CPU loads registers that are not saved | #293, #314 |
| `BindInHold`: a server binds a queued caller in the hold that takes it off the queue | It binds a caller that has been freed since | #289 |
| `LeaveBlocked`: a schedule requeues no thread that waits | A wait goes on running, linked to its queue | #299 |
| `LeaveOwned`: a schedule requeues no thread another CPU has | Two CPUs run one thread | #1221 |
| `UnbindServer`: a server that finds its caller's wait over, a dying one too, takes its name off the caller before it lets the caller go | The event that ended the wait reaches the freed server | #317 |
| `ReleaseAfterHold`: a release is refused until the hold has seen the thread leave its CPU | The hold returns while the thread may run, or waits for ever | #333 |
| `BinderFirst`: a dying server looks for its caller only after the last call that ended its receive has bound one | A caller waits for the reply of a freed thread | none filed |
| `WakeElsewhere`: a teardown wakes a caller on another CPU than its own | The caller waits behind the teardown | #351 |
| `PollIsNoWait`: a poll never waits | A later post makes a running thread ready | #352 |
| `CancelTells`: a cancel leaves a result | The thread goes on with none | #363 |
| `SpareLeaving`: a thread that is about to leave its queue is left to do so, and the object's end waits for it | It takes the lock of a freed object | #501 |
| `ClaimBeforeUse`: a reply uses the caller only after it has ended the caller's wait | It reads a freed thread | #513 |
| `FaultPinsEndpoint`: a fault's delivery holds a reference on its handler's endpoint | It uses a freed endpoint | #538 |
| `UpcallSparesCalls`: an upcall ends no call | A call the server has taken is cut off | #1383 |
| `FaultMadeAgain`: a fault whose wait is cancelled is delivered again | The cancel ends the thread | #1886 |
| `CancelBeforeExit`: the wait of a dying thread ends in the hold that marks it exited | An event ends the wait of an exited thread | #2021 |
| `EvictedIsClaimable`: a receiver moved from a CPU's slot to the endpoint's queue can be claimed all along | A call queues beside a server that waits | #2205 |
| `WaitInTurn`: who takes a thread off its queue waits its turn for the object's lock | It tries a busy lock without end | #2221 |
| `TimerTakesNoLock`: a timer ends a wait with no lock of the object | The timeout is put off for as long as the lock is busy | #2231 |

#333 and #1886 were defects of a system call that stopped one thread, whose place the hold of an
address space has taken. Their rules keep the hold and a change of handler from the same defects.

The end of a wait by the word needs these rules too, and the ready ring of a wait set the last two
(their scenes are in `rules.rs` beside it):

| Rule | Without it |
|---|---|
| `QuitBeforeNext`: a thread leaves the queue of a wait that is over before it goes on | It waits again while the old queue links it |
| `OutsiderQuits`: an event from outside, but a timeout, takes the thread off its queue itself | A thread that was told its result is still linked |
| `ClaimInHold`: an event ends a wait in the hold in which it finds the thread | It ends the thread's next wait |
| `AwaitRecord`: a receiver leaves a CPU's slot only once no call has its record in hand | The call ends the thread's next wait |
| `AwaitServer`: a caller goes on only once no server has it in hand | The server reaches a freed caller, or ends the caller's next wait |
| `AwaitWake`: whoever frees a thread waits for the wake that the event which ended its wait still owes it | The event reaches a freed thread |
| `IdleInHold`: an event sets the phase of a thread that has not ended to idle in the hold that lets it run on, not later | It sets the word to idle in the thread's next wait, which no event then ends |
| `KeepMarks`: an event that sets the phase to idle leaves the state of the link | A thread goes on while a queue links it |
| `PinToSwitch`: a thread reserved for a direct switch keeps its phase until the switch, or the link in its place | The switch goes to a freed thread |
| `TouchLast`: an event sets the phase of a thread that has ended to idle after it let the thread's lock go | It lets go the lock of a freed thread |
| `StayOn`: a CPU is taken from a thread only between two of its calls, or at the switch of a wait it has committed, when it owes no other thread a step | Another CPU waits for a thread that does not run |
| `RereadSet`: an event that goes past waits in a wait set reads the member's link to the set again in each hold | It reaches a freed set |
| `PastInTurns`: one hold takes a fixed number of threads off | A hold grows with the waits that are over |
| `OfferFirst`: an event is at the object before it goes past waits that are over | A thread that came meanwhile waits for what is there |
| `StopAtLater`: an event goes past no wait that was linked after it came | It lasts for as long as others link waits that end |
| `FullGoesPast`: a post that finds no room goes past the waits that are over before it fails | It fails with a thread waiting for an entry |
| `StartAgain`: a post that finds room only in a later hold starts again with every thread that waits by then | A thread that came while the queue was empty waits for the entry |
| `FinishEvent`: a CPU with an object on its list makes a finish before it runs user code or halts | A thread waits for the bit that is there |
| `UnlistInHold`: an object leaves the CPU's list in the hold that finds nothing left to go past | An interrupt that comes between the two is lost |
| `StopClear`: a CPU does not stop with an object on its list | A thread waits for the bit that is there |
| `FinishOneRound`: a finish goes no further with an object for an interrupt that came since that object's turn | The finish lasts for as long as interrupts come |
| `HaltClear`: an idle CPU does not halt with an object on its list | A thread waits for the bit that is there |
| `QueueMember`: an event at a member of a wait set queues the member on the set's ready ring, whether a thread waits there or not | A thread waits at the set beside a ready member |
| `KeepEntry`: a wait that takes a member's badge leaves the member its entry on the ring | The next wait at the set waits beside the member, which is still ready |

### Defects the model does not hold as a rule

| Defect | Reason |
|---|---|
| #133, #147 | The register save itself, in assembly. The model takes a save for one step. |
| #207 | A report under which no defect was found. |
| #285 | A test's own assertion was wrong, not the kernel. |
| #296 | The same defect as #293. |
| #341 | Two capabilities that named one object, which the model's objects cannot express. |
| #1133 | A lost wake that was never reproduced, and whose cause was not found, so there is no rule to take away. The guarantee it reports broken, that no wake is lost across a cancel and the next wait, is checked in every scene. |

---

## The Model

`core/kernel/src/sched/wait_protocol/model/` states the protocol as a machine, in the kernel's host
tests. One step is what one CPU does under one hold of a lock, or by one atomic operation. Where
the kernel picks by a policy (which waiter, which CPU, which queued thread), a step has every
outcome the protocol allows, so no guarantee rests on a policy. A *scene* is up to four threads on
up to three CPUs, each with up to three acts, and the ticks of each CPU's timer. The search visits
every state the scene can reach, checks the guarantees in each, and when nothing can go on, checks
that no thread waits for what has come. The timer of a CPU can also take it from the thread it runs,
but only between two calls of the thread, or at the switch of a wait it has committed, when it owes
no other thread a step. The kernel takes a CPU from a thread only at the return to user mode, to
which a long call goes back between two of its batches. The second place is what `LeaveBlocked`
needs to be tested.

A change to the protocol is made in the model too. A step added to one and not to the other fails
the test below.

### The kernel's code against the model

The host tests run the kernel's own wait code: the objects, the run queues, the scheduler, the
sleep lists and the teardowns. Each CPU of a scene is a host thread, and `core/kernel/src/host/`
decides at each lock and each atomic operation which one goes on (`explore.rs`). A small scene is
run in every order that differs in the outcome of a lock or an atomic; a large one in a fixed set of
drawn orders.

`the_kernel_follows_the_model` (`scenes.rs`) compares the two whenever no CPU holds a lock. It reads
the threads, the CPUs and the objects from the kernel's structures (`View`, `conform.rs`), and the
model MUST have a state that looks the same and that the CPUs which ran can reach. A step of the
kernel that the model lacks fails there. The test also fails when the model has a kind of step that
no run of the kernel took.

### What the tests do not cover

- **Memory ordering.** The model and the runs are sequentially consistent. The orderings of the word
  are argued in § Memory Ordering of the Word, the others in
  [scheduling-internals.md](scheduling-internals.md) § Atomic Ordering Invariants, and the two
  store-buffer cases have models of their own (`ipc/recv_park/model.rs`, `sched/idle_wake.rs`).
- **The register switch.** Its assembly is a stand-in. A thread's residence on a CPU has a model of
  its own (`sched/residence.rs`).
- **What only the model runs.** Faults, a change of their handler, holds and releases, priority
  changes, the move of a receiver out of a CPU's slot, polls, a CPU that keeps a lock busy, a
  device's interrupt, a post to a full event queue and a CPU that stops are steps of the model that
  no scene takes in the kernel's code. A stop ends no wait: the threads queued on the CPU and the
  deadlines of its timer stay until it starts again, and no other thread waits for it
  ([cpu-stop.md](cpu-stop.md) § The threads of a stopped CPU).
- **What neither runs.** The end of a receive capability while the endpoint has another, the
  delivery of an upcall, a change of a thread's fault handler before the thread has committed the
  wait of the delivery, and the replies to a fault that forward, redirect or decline it. The first
  has its place in the model of the slots and the receive queue (`ipc/recv_park/model.rs`). The
  third is tested on the kernel's code, one order at a time (`ipc/fault.rs`). The others are left to
  ktest.
- **How a lent turn moves, a member's add, remove and teardown, and the hold of several threads.**
  They have models of their own (`sched/turn.rs`, `ipc/wait_set_member_model.rs`, `sched/hold.rs`).
  The turns of the ready ring among many members are the host tests' of `ipc/wait_set.rs`.
- **An interrupt's list.** The model holds one notification, so a CPU's list has at most one object
  there, and it finishes the event at the latest of the points of § An Event in an Interrupt, before
  the CPU runs user code. That a finish ends while signals of several notifications come in its
  windows, that a signal which comes during a pass gets a pass of its own, the list's reference, and
  that a signal outlives the log's binding are tested on the kernel's code
  (`ipc/interrupt_signals.rs`); ktest runs the last of these in the timer's interrupt
  (`stress::log_signal_rebind`). That a finish starts no other, and the refusal of the system's
  sleep, have no test.
- **The count of the rounds.** Its wrap has tests of its own (`ipc/pass.rs`). The model takes the
  threads that an event has still to meet as a set, and one of them in each hold, as the kernel's
  host tests do (`PAST_PER_HOLD`). ktest runs the kernel's own bound with more such threads than
  three holds go past (`stress::timed_out_waiters_passed`).
- **Larger scenes.** A defect that needs a fifth thread or a fourth CPU is outside the search.

---

## Summarized By

[core/kernel/README.md](../README.md)
