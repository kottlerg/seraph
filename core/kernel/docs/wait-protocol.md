# Wait Protocol

How a thread waits in the kernel and how a wait ends: the states, the events and the guarantees,
the rules they rest on, and the host tests that hold the kernel's code to them.

---

## Document Boundary

This document owns what a wait is and what MUST hold of it. How the code keeps it, lock by lock,
is owned elsewhere:

| Doc | Owns |
|---|---|
| **This document** | The states of a waiting thread, the events that end a wait, the guarantees, the rules with the defects each prevents, the model and its tie to the code. |
| [scheduling-internals.md](scheduling-internals.md) | The lock order, the owner of each thread field, the producer and consumer steps of a wake, the memory orderings. |
| [thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) | The sleep lists and their timer, the thread teardown's steps, the claim of a reply, the cancel an upcall makes, the hold of an address space. |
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

- **The number of its wait** (`park_seq`). No two of its waits share one, but a call keeps its own
  when a server receives it, so its deadline spans both of its waits. An event that looked at the
  thread earlier compares the number before it ends the wait.
- **The pending wake** (`wake_pending`). A wake that finds the thread running leaves it, and the
  thread's next wait is refused.
- **The waker's pin** (`wake_in_flight`) and **the timers' pins** (`expiry_pins`). An event that has
  taken the thread and has still to wake it, and a timer that has taken its deadline and has still
  to finish, keep it from being freed.
- **The saved mark** (`context_saved`). No other CPU runs the thread before its registers are
  saved.

---

## Events

A wait begins in two steps: under the object's lock the thread finds nothing to take and is linked
to the queue, and under its own lock it is marked blocked, unless a wake is pending, an upcall that
may end this wait is pending, or it is exited. A refused thread undoes the link itself. A receive
can also begin with no lock of the endpoint, in a slot of its CPU, and a call that finds a receiver
is bound to it without being queued.

These events end a wait. Each first *claims* it, by taking the thread out of what holds it, and the
one that does leaves the result and makes the thread ready.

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

A thread whose wait is over can begin the next one at once, on any object. An event that is still
on its way to the old wait MUST find by the wait's number that it is over.

---

## Guarantees

- **One end.** One event ends a wait. No wake comes for a wait that is over.
- **One result.** The thread is told one result, by the event that ended its wait, and none of
  another wait.
- **No lost wake.** No thread waits for what has already come. This holds across a cancelled wait
  too: an event that comes between a cancel and the next wait is found by that wait.
- **No stale link.** A queue holds only threads that wait there, a run queue only threads that are
  ready and run nowhere.
- **One CPU.** One CPU at a time runs a thread, and only from saved registers. None runs a thread
  that is held, but to end it after an unhandled exception.
- **Nothing freed is reached.** While a thread or an object is freed, no CPU still has a step to
  take on it, and nothing names it.
- **Every step ends.** No CPU waits in the kernel for what does not come, tries a busy lock again
  and again with interrupts masked, or puts a deadline off for as long as another CPU keeps a lock
  busy.
- **What an end may do.** An upcall ends no call, the cancel of a delivery ends no thread, and a
  teardown leaves no thread it woke behind its own waits. A caller goes on only once its server has
  given back the turn it lent.

---

## Rules

The guarantees rest on the rules below. Each is the fix of the defects beside it, and the model
breaks a guarantee without it (`Rule`, `core/kernel/src/sched/wait_protocol/model/mod.rs`; the
scenes are in `defects.rs` beside it).

| Rule | Without it | Defects |
|---|---|---|
| `PriorityUnderLock`: a change of priority moves the thread under the thread's lock | A run queue links a thread that runs | #122 |
| `DeferUnsaved`: a CPU that has not yet saved the thread it leaves waits for no other CPU's save | Two CPUs wait for each other | #144, #529 |
| `AwaitSave`: a thread runs only once its registers are saved | A CPU loads registers that are not saved | #293, #314 |
| `RebindUnderLock`: a received caller is bound to its server under the caller's lock, while it still waits | A dying caller's teardown waits for a pin no one drops | #289 |
| `LeaveBlocked`: a schedule requeues no thread that waits | A wait goes on running, linked to its queue | #299 |
| `LeaveOwned`: a schedule requeues no thread another CPU has | Two CPUs run one thread | #1221 |
| `UnbindServer`: a dying server is taken out of its caller's binding before it is freed | The caller's timeout reaches the freed server | #317 |
| `ReleaseAfterHold`: a release is refused until the hold has seen the thread leave its CPU | The hold returns while the thread may run, or waits for ever | #333 |
| `BinderFirst`: a dying server looks for its caller only after the last call that claimed it has bound one | A caller waits for the reply of a freed thread | none filed |
| `WakeElsewhere`: a teardown wakes a caller on another CPU than its own | The caller waits behind the teardown | #351 |
| `PollIsNoWait`: a poll never waits | A later post makes a running thread ready | #352 |
| `CancelTells`: a cancel leaves a result | The thread goes on with none | #363 |
| `TicketPinsSource`: an event from outside takes its ticket on the object's lock before it lets the thread go, and the object is freed after its last ticket | The event takes the lock of a freed object | #501 |
| `WakeUnderMember`: an event at a member of a wait set wakes the set's thread before it lets go the member's lock, which the set's end takes | An event from outside takes the lock of a freed set | none filed; the ticket of #501 counts on it |
| `ClaimBeforeUse`: a reply uses the caller only after it has claimed it | It reads a freed thread | #513 |
| `FaultPinsEndpoint`: a fault's delivery holds a reference on its handler's endpoint | It uses a freed endpoint | #538 |
| `UpcallSparesCalls`: an upcall ends no call | A call the server has taken is cut off | #1383 |
| `FaultMadeAgain`: a fault whose wait is cancelled is delivered again | The cancel ends the thread | #1886 |
| `CancelBeforeExit`: a dying thread leaves its queue before it is marked exited | An event claims an exited thread | #2021 |
| `EvictedIsClaimable`: a receiver moved from a CPU's slot to the endpoint's queue can be claimed all along | A call queues beside a server that waits | #2205 |
| `WaitInTurn`: an event from outside waits its turn for the object's lock | It tries a busy lock without end | #2221 |
| `CarryInTurn`: a timer that found the lock busy waits its turn at its next tick | The timeout is put off without end | #2231 |

#333 and #1886 were defects of a system call that stopped one thread, whose place the hold of an
address space has taken. Their rules keep the hold and a change of handler from the same defects.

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
outcome the protocol allows, so no guarantee rests on a policy. A *scene* is up to three threads on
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

- **Memory ordering.** The model and the runs are sequentially consistent. The orderings are argued
  in [scheduling-internals.md](scheduling-internals.md) § Atomic Ordering Invariants, and the two
  store-buffer cases have models of their own (`ipc/recv_park/model.rs`, `sched/idle_wake.rs`).
- **The register switch.** Its assembly is a stand-in. A thread's residence on a CPU has a model of
  its own (`sched/residence.rs`).
- **What only the model runs.** Faults, a change of their handler, holds and releases, priority
  changes, the move of a receiver out of a CPU's slot, polls and a CPU that keeps a lock busy are
  steps of the model that no scene takes in the kernel's code.
- **What neither runs.** The end of a receive capability while the endpoint has another, the
  delivery of an upcall, and the replies to a fault that forward, redirect or decline it.
- **How a lent turn moves, the ready ring, the carry queue and the hold of several threads.** They
  have models of their own (`sched/turn.rs`, `ipc/wait_set_member_model.rs`,
  `sched/expiry_carry.rs`, `sched/hold.rs`).
- **Larger scenes.** A defect that needs a fourth thread or CPU is outside the search.

---

## Design Intent

*Design intent; not yet implemented.* This section states the design that is to replace the claim
of § Events (#2762). The states, the events and the results stay as they are above, and so do the
guarantees but one: a queue may also hold a thread whose wait is over, until that thread goes on.

One atomic word of the thread says whether its wait is live. It holds the number of the wait, a
phase (idle, waiting, ended) and the state of the queue link (none, linked, leaving). Every event
ends a wait by one compare-and-exchange of the word, from waiting to ended. The one that makes it
leaves the result and wakes the thread.

- **An event at the object** makes the exchange under the object's lock, and takes the thread off
  the queue in the same hold. A server that receives a queued caller binds it in the hold that takes
  it off the queue.
- **An event from outside** (the deadline, an upcall, a change of fault handler, the thread's death)
  makes the exchange with no lock of the object. The timer makes it under its sleep list's lock.
  Any other then takes the thread off the queue, with no other lock held. After a timeout the
  thread does so itself, before it takes its result, or whoever ends the thread does it.
- **A reply.** An event from outside takes the caller off its server's reply slot. When the server
  has the caller in hand already, it finds the word changed and lets the caller go, and the caller
  goes on only then. The turn a caller lent goes back in the step that unbinds the server.

A queue can so hold threads whose wait is over. An event that meets one takes it off:

- One hold takes a fixed number of them off. The event then lets the lock go, takes interrupts, and
  goes on.
- An event at a member of a wait set takes the member's lock again for each further hold, and reads
  the member's link to the set again. It holds no reference on the set, and the end of the set takes
  the link away under that lock. With no link the event is over: the end of the set ends its waits.
- Before it goes on, the event is at the object: the bits, the entry or the ready member are there
  to take, or the caller or the server is linked and waits. A thread that comes to wait takes that
  and is not linked.
- So the event has only the threads to look at that were in the queue when it came. It ends after
  at most that many, whatever others add behind them. A poll ends in the same way, and leaves
  nothing.
- The object's end takes threads off in the same bounded holds. None comes to wait at an object
  that ends.

A held thread whose wait timed out runs no step, so it stays linked until an event at the object or
the object's end takes it off, or until the release. It costs either of them one place in one hold.

**The pin.** The phase `ended` takes the place of `wake_in_flight`: it keeps the thread from being
freed (`AwaitWake`), so the event that ended the wait sets it to idle once something else does.

- A thread that has not ended: in the hold of the thread's lock that links it in a run queue, makes
  it the running thread, or finds it running or stopped (`IdleInHold`). At a direct switch this is
  the hold of the switch, or of the link in its place, not the one before that reserves the thread
  (`PinToSwitch`).
- A thread that has ended: after that hold, as the last touch of it (`TouchLast`).

The event leaves the state of the link as it is. The exchange of whoever ends the thread owes no
wake, and sets the phase to idle at once.

**The waits that remain.** Three steps wait for another CPU. Each waits for one stretch of its
kernel code with no switch in it, so neither a low nor a lent priority draws it out:

| Who waits | For | At most |
|---|---|---|
| A caller whose wait an event from outside ended, or who ends that caller | The server that has it in hand | From the server's step that empties its reply slot to its exchange of the caller's word: two holds of the caller's own lock |
| The end of an object | A thread that is leaving a queue of it | From the thread's mark to its unlink: one turn at the object's lock, which it waits for in the lock's order |
| Whoever frees a thread | The event that ended the thread's wait | From its exchange to its last touch at the wake. A server that answers and receives in one call first links its receive, and goes past the calls that were over when it came |

The first two stretches are with interrupts masked. The third takes interrupts only between two
holds that go past waits that are over.

An event that goes on past waits that are over is not switched away from either: a thread behind
them waits for it. This includes a receive or a call from its link on.

The model holds this design too (`Claims::ByWord`, `model/word.rs`). `design.rs` runs every scene
of the conformance test and of the past defects under both protocols, with scenes in which waits
that are over stand in the way. Each guarantee holds, and the threads are told the same under both.

Of the rules of § Rules, five fall away, and their scenes keep every guarantee without them:

| Rule | Why it falls away |
|---|---|
| `RebindUnderLock` | A server binds the caller in the hold that takes it off the queue |
| `TicketPinsSource`, `WaitInTurn`, `CarryInTurn` | No event from outside takes the object's lock to end a wait |
| `WakeUnderMember` | No event from outside reaches the object of a wait that is over through the thread, but one the thread is still linked to |

Every other rule there stays, and breaks a guarantee under the design too when it is taken away. One
takes another form. `CancelBeforeExit`: the wait of a dying thread is ended before the thread is
marked exited. After a timeout the thread can still be linked then, until whoever ends it takes it
off.

Beside them the design needs these rules, and each breaks a guarantee when it is taken away:

| Rule | Without it |
|---|---|
| `QuitBeforeNext`: a thread leaves the queue of a wait that is over before it goes on | It waits again while the old queue links it |
| `OutsiderQuits`: an event from outside, but a timeout, takes the thread off its queue itself | A thread that was told its result is still linked |
| `SpareLeaving`: a thread that is about to leave its queue is left to do so, and the object's end waits for it | It takes the lock of a freed object |
| `AwaitServer`: a caller goes on only once no server has it in hand | The server reaches a freed caller |
| `AwaitWake`: whoever frees a thread waits for the wake that the event which ended its wait owes it | The event reaches a freed thread |
| `IdleInHold`: an event sets the phase of a thread that has not ended to idle in the hold that lets it run on, not later | It sets the word to idle in the thread's next wait, which no event then ends |
| `PinToSwitch`: a thread reserved for a direct switch keeps its phase until the switch, or the link in its place | The switch goes to a freed thread |
| `TouchLast`: an event sets the phase of a thread that has ended to idle after it let the thread's lock go | It lets go the lock of a freed thread |
| `StayOn`: a CPU is taken from a thread only between two of its calls, or at the switch of a wait it has committed, when it owes no other thread a step | Another CPU waits for a thread that does not run |
| `RereadSet`: an event that goes past waits in a wait set reads the member's link to the set again in each hold | It reaches a freed set |
| `PastInTurns`: one hold takes a fixed number of threads off | A hold grows with the waits that are over |
| `OfferFirst`: an event is at the object before it goes past waits that are over | A thread that came meanwhile waits for what is there |

The model takes one thread off in a hold, the least a bound can be. It does not hold the memory
orderings of the word: they are to be named here with the code.

---

## Summarized By

[core/kernel/README.md](../README.md)
