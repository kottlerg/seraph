# shared/cap-reaper

A thread that ends the capabilities a server's clients can derive from, for `std` services.

---

## Overview

A client derives what it likes from a capability a server gave it. The server's revoke of that
capability frees what one `SYS_CAP_REVOKE` covers and returns `Interrupted` while descendants are
left ([Syscalls](../../core/kernel/docs/syscalls.md) § `SYS_CAP_REVOKE`), so how long the capability
takes to end is the client's choice. A server's thread that serves other clients therefore makes
no such revoke to its end itself. It withdraws the client's authority in its own tables, which takes
a bounded time, and hands the capabilities to a `Reaper`.

`Reaper::start` starts the reaper's one thread, for the process's life, with a function `finish` of
the server's. `Reaper::start_signalled` also takes one the thread runs after each report is there to
take, for a server whose thread sleeps until then. Each returns once the thread holds the stack it
runs on ([ruststd § Backed thread stacks](../../runtime/ruststd/README.md#backed-thread-stacks)): a
reaper gives memory back, so it takes none when it first runs, which can be when memory is short,
and the server's charge does not grow by a stack at some later time. The wait covers the thread's
registration with procmgr. The server's threads share the `Reaper`:

| Call | When |
|---|---|
| `promise` | Before the server makes the capability. Reserves room for its end, and is refused when the heap cannot grow, so what is made can always be ended. |
| `withdraw` | The capability was not made after all, or needs no end: the server deleted it itself, or keeps it and its descendants are gone. |
| `hand` | The capability is to end. Neither fails nor allocates. |
| `begin` | The capability is to end, and a client rarely derived much from it. Gives the end its first turn on the calling thread, and hands over what that turn left. |
| `take_done` | The server asks what has ended since. |

A `Reap` is the end of up to `N` capabilities in their order, each deleted (`End::Delete`: what the
client derived from its own copy stays the client's), revoked and then deleted (`End::Revoke`), or
revoked and kept (`End::Descendants`). A server derives nothing for another client from a
capability it keeps until that end is finished, since the revoke would take it too. The thread
carries an end on until its capabilities have ended or a call returns `Interrupted`, and an
unfinished end goes behind the others. A client that derived a large tree so puts one turn ahead of
another client's end, not the tree. Any number of ends are under way at once.

`finish` runs on the reaper's thread when the last capability of an end has ended. It is told what
the end was of, and whether every call succeeded: when one failed (`Incomplete`), what was derived
from its capability may be left. It does what must follow the end, such as giving an object's memory
back, and returns a report for `take_done`, or `None`. An end counts against the promised room until
`finish` returned `None` for it or its report is taken, so a server that bounds what it promises one
client bounds what the reaper owes that client. Every other end waits while `finish` runs, so it
waits for no client. No lock is held across a capability syscall, a heap allocation or `finish`, so
a thread that must go on while memory is short may hand over an end.

The order of the calls, the queue's room and turns, the levels, and the thread itself are
host-tested, with functions in place of the capability syscalls and of the placement at a level.

---

## The level

How many calls an end takes is a client's choice, and a thread of the strict-priority class runs
before every thread of a lower level on its CPU ([scheduler.md § Scheduling
Classes](../../core/kernel/docs/scheduler.md#scheduling-classes)). A server that made those calls at
such a level would keep every thread below it off the only CPU of a one-CPU machine for as long as a
client chose. So one rule holds for every service above the fair class: the few calls a request
makes itself are bounded, and it makes the rest at `ipc::sched_policy::RELEASE_PRIORITY` (20), the
top of the fair class. This crate keeps the rule for its consumers, and procmgr, with threads of its
own, for the capabilities of ended processes ([README.md](../../services/procmgr/README.md) §
Process Ends). memmgr keeps it through procmgr. Its one receive thread for each CPU serves every
page fault there, so it is never lowered: a call that tears down an ended process's record is one
bounded batch at memmgr's own level. Before the next, procmgr goes down to `RELEASE_PRIORITY`, and
yields there after each 20 ms of such calls, the slice of that level.

**Where the thread runs.** In a server whose level is no higher than `RELEASE_PRIORITY` the thread
stays at the server's level. In any other it makes the capability syscalls of each turn at
`RELEASE_PRIORITY`, and is back at the server's level before it takes the queue's lock, runs
`finish`, or signals a report: a thread of the server's that waited for any of these would otherwise
wait for whatever keeps a fair thread from the CPU. The code's structure holds it to that.
`release.rs` is the only module that lowers the thread, for one call of `Release::turn`, which is
given one end and the two syscalls; the queue is private to `reaper.rs`, and `finish` and the signal
are never passed to it.

**When a level is refused.** The kernel refuses one only for the thread's capability, the server's
`SchedControl` capability or its band ([syscalls.md](../../core/kernel/docs/syscalls.md) §
`SYS_THREAD_SET_PRIORITY`), none of which changes by itself, so a refusal is logged once and not
asked for again. The thread first asks for the level it already has, and is never lowered unless
that was granted, so a lowered thread can come back up. Refused then, or on the way down, it makes
its calls at the server's level. Refused on the way up, which takes a server that gave up its
`SchedControl` capability in between, it goes on in the fair class for everything: its ends still
finish, and under load the server's threads can wait for it.

**What a thread below the server waits for.** One of the strict-priority class waits for the call
the reaper is in, one `SYS_CAP_REVOKE` of at most 256 capabilities, and then goes first. One of the
fair class shares the CPU with the reaper, so it waits for the rest of the reaper's slice. That is
at most 20 timer ticks, the quantum of `RELEASE_PRIORITY`, and mostly at most 10: the raise that
ends each turn cuts what is left of the slice to the quantum of a strict-priority level
([syscalls.md](../../core/kernel/docs/syscalls.md) § `SYS_THREAD_SET_PRIORITY`). The few
instructions at the server's level between two turns can take the tick that ends a slice, which then
starts another.

**What a client's end waits for.** One thread serves the queue, and each end ahead has one turn
before the next, so an end behind `k` others makes its first call after `k` turns, and each later
one after a turn of every other end then queued. A turn has one call that is cut short, at most, and
before it at most two calls for each capability of the end. How large a tree is does not count, only
how many ends its owner has queued, which the server bounds by what it promises one client. The
reaper's CPU time for those calls is its share of the fair class: against threads that never block,
of levels that sum to `L` on its CPU, about 10 parts in `10 + L`, its slice cut as above, once the
strict-priority class leaves the CPU. While services keep every CPU, no end is finished, and what
the client had stays charged to it.

---

## Source Layout

```
shared/cap-reaper/
├── Cargo.toml
├── README.md
└── src/
    ├── lib.rs                  # Crate root: the modules and their exports
    ├── reap.rs                 # Reap, End, Incomplete: the end of a few capabilities, over turns
    ├── queue.rs                # ReapQueue: the promised room, the turns, the reports
    └── reaper.rs               # Reaper: the thread, and what a server calls
```

---

## Consumers

| Consumer | Ends |
|---|---|
| [`services/devmgr`](../../services/devmgr/README.md) | The copies of the capabilities of a withdrawn driver's device, and the endpoints of drivers and of settle batches, each begun by the control thread |
| [`services/drivers/virtio/blk`](../../services/drivers/virtio/blk/README.md) | The capabilities of ended regions and the endpoints of retired partition grants |
| [`services/fs/session`](../../services/fs/session/README.md) | For each filesystem driver and the view service: the capabilities on lent pages and the liveness capabilities of ended sessions, each begun by the thread that ends it while its request or sweep has calls left |
| [`services/logd`](../../services/logd/README.md) | The copies of the subscription tokens of an ended session's readers |
| [`services/sessiond`](../../services/sessiond/README.md) | The parents of a session's capabilities, its view service's endpoints, and the endpoints of server profiles, each begun by the thread that ends it |
| [`services/viewd`](../../services/viewd/README.md) | Through `services/fs/session`'s reaper: the objects of sockets and FIFOs, and the badges of jobs and launch views |
| [`services/vfsd`](../../services/vfsd/README.md) | The two halves of each endpoint made for a filesystem driver: its service endpoint and each session's; and each capability of a request that vfsd relayed to a driver which did not answer |

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/threat-model.md](../../docs/threat-model.md) | § IPC Handlers: what one client can take of a service's time |
| [docs/capability-model.md](../../docs/capability-model.md) | Derivation and revocation |

---

## Summarized By

None
