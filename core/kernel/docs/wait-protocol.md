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
  teardown leaves no thread it woke behind its own waits.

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
that no thread waits for what has come.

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
- **Lent turns, the ready ring, the carry queue and the hold of several threads.** They have models
  of their own (`sched/turn.rs`, `ipc/wait_set_member_model.rs`, `sched/expiry_carry.rs`,
  `sched/hold.rs`).
- **A stopped CPU.** No scene stops one. A stop ends no wait: the threads queued on the CPU and the
  deadlines its timer would find stay until it starts again ([cpu-stop.md](cpu-stop.md) § The
  threads of a stopped CPU).
- **Larger scenes.** A defect that needs a fourth thread or CPU is outside the search.

---

## Summarized By

[core/kernel/README.md](../README.md)
