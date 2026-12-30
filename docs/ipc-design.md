# IPC Design

All communication between processes goes through the kernel's IPC mechanism.

---

## Overview

Two processes that do not share an IPC capability cannot communicate.

- **Synchronous calls** for structured request/reply between services.
- **Asynchronous primitives** for event delivery: notifications (coalescing
  bitmask) and event queues (ordered ring).

---

## Synchronous IPC

### Endpoints

An endpoint is a kernel object through which synchronous IPC occurs. It is created with
`SYS_CAP_CREATE` — by the server itself or, commonly, by init or a parent on its
behalf — and referenced by capability. Holding a send capability to an endpoint allows
a process to call the server; only the process holding the receive capability can accept
calls on it.

Endpoints are rendezvous points: they buffer no messages, only queues of blocked callers
(served in arrival order) and blocked receivers.

An endpoint counts the capabilities that carry its Receive right, in every CSpace; a wait-set
membership and a fault-handler binding are not among them. Receive is derived only from a capability
that has it, so once the count reaches zero no thread can receive on the endpoint again, and nothing
waits on it for a receiver: every caller in its send queue returns `NoReceiver`, as does every
thread parked in a receive on it, and every later call fails at once with `NoReceiver`. A call a
server has already received is not affected: it ends by the reply, or by the server thread's
teardown with `Interrupted`. A Receive-right capability that no thread uses still counts, so a
supervisor that holds the source of a persistent endpoint keeps its callers waiting across a restart
of the server, while an endpoint whose only Receive-right capabilities die with the server fails its
callers when they do.

A receive ends with the capability it was made through. When a capability that a receive was made
through leaves its slot (it is deleted, revoked, or moved, by `SYS_CAP_MOVE` or in a message) and
others are left, every receive waiting on the endpoint returns `Interrupted`, whichever capability
it was made through: a receiver whose own capability went is refused when it receives again, and one
that still holds the right receives again and waits as before. Queued callers stay queued. A receive
that has read its capability and does not wait yet ends the same way, so once the delete, revoke or
move has returned, no receive made through that capability takes a call. A holder of the Receive
right can so make the endpoint's other receivers receive again, which adds nothing to its authority:
it could take their calls. The teardown of a CSpace interrupts no receive, since every thread bound
to that CSpace is stopped first: none is left that receives through its capabilities. Nor does a
capability that no receive was made through since it was made or last sent: a server that is sent
one passes it on or deletes it at the same cost whether one thread waits on the endpoint or a
thousand.

A call that carries a capability a receive was made through ends the receives before it sends, in
the caller's thread, so the server that takes the message ends none. A revoke, a move and such a
call end the receives before they return, but each entry of one wakes a bounded number of the
threads that waited, and the kernel's reaper wakes the others, soon after
([ipc-internals.md](../core/kernel/docs/ipc-internals.md) § Wait Queues), so none of the three takes
longer the more threads the endpoint's other holders keep waiting. A receive made through the
capability after that, by another thread of the caller, and before the server takes the message
keeps the message's capabilities with the caller: the message arrives without them. When the last
capability with the Receive right is one that came in a message, or was derived from one that did,
its delete returns before the endpoint's queued callers have their `NoReceiver`: the kernel's reaper
wakes them ([capability-model.md](capability-model.md) § Auto-reclaim). A server that receives
through a capability a client sent it does pay for the end of the endpoint's receives when it
deletes the capability, the client's among them, so a server receives only on endpoints whose
receivers it trusts.

### The Call/Reply Model

Synchronous IPC follows a strict call/reply pattern:

1. **Caller** invokes `call(endpoint_cap, message)` and blocks.
2. **Server** invokes `recv(endpoint_cap)`, which returns the message and binds the caller
   to the receiving thread as its single pending reply (an implicit, single-use **reply
   capability** held in the thread, outside its CSpace).
3. **Server** processes the request and invokes `reply(message)`; the kernel delivers it to
   the bound caller and clears the binding.
4. **Caller** is unblocked and receives the reply.

The reply capability is valid for exactly one use; it cannot be stored, delegated,
or reused.

A server loop may join steps 3 and 2 of its next request: `reply_recv(endpoint_cap, message)`
replies to the bound caller and then receives on the endpoint, in one syscall. The caller's wake
waits for that receive, so the kernel places it knowing whether the server blocks (it parked) or
runs on (it took a queued call) ([syscalls.md §
`SYS_IPC_REPLY_RECV`](../core/kernel/docs/syscalls.md#sys_ipc_reply_recv-77);
[scheduler.md](../core/kernel/docs/scheduler.md) § Thread Assignment). Seraph's server loops join
them through `ipc::serve` ([shared/ipc/README.md](../shared/ipc/README.md) § Serving): a handler
whose turn ends with its reply leaves the reply for the loop's next receive to send this way, and a
handler with work after its reply, or a loop with work before its next receive, sends it first. A
loop that is its endpoint's one receiving thread sends it with a receive that does not wait, holding
any call that receive binds for its next turn, so no RT caller's reply waits behind work. That send
places the caller's wake as a plain reply does: an RT caller the server outranks goes to another
CPU, and a fair caller of an RT server is passed onto the server's CPU, and runs when the server
parks, or on an idle CPU that the server's CPU's tick pushes it to, within the idle push's bound of
2 + floor((q + f) / c) + w ticks ([scheduler.md](../core/kernel/docs/scheduler.md) § Load
Balancing). A thread of a
multi-threaded server sends it alone, so a waiting call stays queued for the next free thread
(§ Multi-threaded servers), and so does a loop that waits in a wait set over its endpoint and other
sources, before each wait, so a waiting call is taken when the set reports the endpoint, in turn
with the set's other sources. A thread that stops receiving, to exit or to park while another
receiver takes its endpoint, sends its last reply alone, so no receive binds a call it would not
serve.

A server that needs to delegate work may make a downstream call before replying: the pending reply
stays bound to the receiving thread until that thread replies, and the downstream call does not
touch that binding. A delegating server therefore replies before it next receives. A receive
that passes its capability and headroom checks while a reply is still pending first releases the
pending caller, so a binding is never overwritten: a thread blocked in `call` returns
`Interrupted`, and a fault-blocked thread is killed, as for any fault episode its handler's side
cancels, unless it is blocked in an upcall delivery, which drops the upcall and resumes the thread
([fault-handling.md](fault-handling.md#asynchronous-upcalls)), or on the fault of a restartable
syscall's user copy, which fails that syscall with `InvalidAddress`
([fault-handling.md](fault-handling.md#kernel-copies)). A receive refused by those checks
leaves the binding in place, and so does a try-once receive that finds no caller, so the reply
is still owed; a try-once receive that finds a caller releases the pending one as it binds the
new one (the mechanism is in
[ipc-internals.md](../core/kernel/docs/ipc-internals.md#receive-path-server)).

A call may carry a timeout, which bounds its wait for a receiver and its wait for the reply
together. A call that times out after a server received it ends that server's binding: the
server's later reply fails with `InvalidCapability`, and the request may already have been acted
on ([syscalls.md § `SYS_IPC_CALL`](../core/kernel/docs/syscalls.md#sys_ipc_call-0)).

### Message Format

A message consists of:

- **Label** — one word. Interpreted by the receiver as a message type or opcode.
  The kernel does not inspect or validate the label of an ordinary call or reply; it
  interprets the reply label to a fault-blocked thread (see
  [Fault Handling](fault-handling.md) § Reply) and reserves `IPC_REPLY_TRANSFER_FAILED`
  for its own synthetic reply.
- **Data words** — up to `MSG_DATA_WORDS_MAX` words carrying the message payload.
- **Capability slots** — up to `MSG_CAP_SLOTS_MAX` capability references.
  The transfer is all-or-nothing at commit: either every capability moves
  with the message (the sender loses access), or none does. What the sender
  derived from one moves with it and costs the receiver nothing (see
  [capability-internals.md](../core/kernel/docs/capability-internals.md) § Move).
  A refused transfer — a source slot gone stale or repeated within the
  message, a capability whose object already holds its
  ceiling of 2^30 references, a sender's or receiver's CSpace already torn down,
  or a receiving CSpace (the server's on a call, the caller's on a reply) that cannot supply the
  destination slots — never delivers a partial set. On the call/receive
  direction a refusal detectable up front rejects the sender before blocking;
  one that arises after the sender blocked does not block delivery: the message
  arrives with zero capabilities and the sender keeps its own, without learning
  of the refusal. On the reply direction the replying server receives the error
  and the waiting caller resumes with the `IPC_REPLY_TRANSFER_FAILED` label, zero
  data words, and zero capabilities in place of the reply.

**Data-word transport:** The data-word count selects the transport, all or nothing. A
message of at most `MSG_REGS_DATA_MAX` (6) data words carries them all in six **message
registers**, in both directions: the kernel reads them from the sender's saved registers and
writes them to the receiver's, touching neither thread's memory. The registers are named per
architecture in [syscalls.md](../core/kernel/docs/syscalls.md) § Calling Convention. A longer
message travels through a per-thread **IPC buffer page**, whose address the thread's creator names
in `SYS_CAP_CREATE_THREAD` and which holds for the thread's life: the kernel reads from the sender's
page and writes to the receiver's page directly — no arbitrary user pointer dereference, no heap
allocation — and its message registers are ignored. The error surface of a missing or unmapped page,
on the sending and the delivery side, is specified in [syscalls.md](../core/kernel/docs/syscalls.md)
§ IPC Buffer. The IPC buffer page also carries the capability handles, in a cap block after the data
words: the sender writes the full handles of the caps it transfers there (one `u64` handle per word
from `MSG_CAP_HANDLES_WORD`), and the kernel writes the delivered destination handles to the same
words of the receiver's page, after the delivered count at word `MSG_DATA_WORDS_MAX`, only when it
delivers a capability. A message that transfers caps therefore needs a buffer page, as one of more
than `MSG_REGS_DATA_MAX` data words does, and a capless message within the register limit needs
none. Message labels, counts, and badges travel in registers: the delivered data-word count and cap
count share one register, so a receiver learns that no cap arrived without reading the page.

For bulk data, pass a shared memory capability instead.

### Large Data Transfers

Messages are intentionally small (at most `MSG_DATA_WORDS_MAX` data words). For large
payloads — bulk data, file contents, frame buffers — the correct approach is to pass a
shared memory capability rather than embedding data in the message.

The sender maps a region, writes data, and passes a capability to the receiver. No
kernel copy occurs. The capability controls access rights (read-only, read-write).

### Multi-threaded servers

Several threads of a server MAY receive on one endpoint: the endpoint queues them as blocked
receivers, and each caller is bound to the thread that received it (§ The Call/Reply Model). The
threads of such a server follow these rules. `shared/recv-pool` provides a pool that keeps them
for std services ([shared/recv-pool/README.md](../shared/recv-pool/README.md)); a `no_std`
server keeps them in its own code.

- Each thread MUST make every IPC syscall on its own IPC buffer page, the one named at its creation
  (§ Message Format). A page two threads share holds whichever message the
  kernel wrote to it last.
- A received message is copied out of the page as the receive returns (`IpcMessage`), so a thread
  MAY make a nested call on its own page while it serves the request. Words read from the page
  itself after a nested call are the nested reply's, not the request's.
- A thread MUST reply, or deliberately leave the caller unanswered, before it receives again: a
  receive while a reply is pending releases the pending caller (§ The Call/Reply Model). A reply
  sent with the receive (`reply_recv`) is made before it.
- A thread with work after a reply MUST send that reply alone, with no receive (an
  `ipc::serve::Reply` built with `Reply::pooled` makes its `flush` do so): a receive that does
  not wait finds a call only when every other thread is busy, and binds that waiting call to this
  thread for as long as its work lasts, when the next free thread would have taken it from the
  queue; a call the work needs served cannot then be served (§ The Call/Reply Model).
- A thread MUST NOT hold a lock across a nested call whose callee can call back into the server,
  directly or through other services: the call back is received by another thread, which may need
  the lock while its holder waits on the callee. A lock held across a call to a service that never
  calls the server is a departure from
  [coding-standards.md](coding-standards.md#concurrency) § Concurrency, which the code states with
  its reason.

---

## Asynchronous Primitives

Two primitives handle non-blocking event delivery:

### Notifications

A notification is a kernel object containing a single machine word used as a bitmask. Each
bit represents a distinct event type, defined by the service using the notification.

**Delivery:** The sender ORs one or more bits into the notification word. This is O(1) and
never blocks. If receivers are already waiting, the send then claims every pending bit and wakes
the one that has waited longest with them. If none is waiting, the bits accumulate until a
receiver next waits. The OR and the claim are not one atomic step: between them, a receiver that
begins waiting can find the bits pending and take them without blocking, or a concurrent send can
claim them, and a send whose bits were taken this way wakes no queued waiter.

**Coalescing:** Setting an already-set bit is idempotent.

**Receipt:** The receiver waits on the notification object and receives the full bitmask,
which is atomically cleared on read. The receiver then inspects each set bit and
acts accordingly. Several threads may wait on one notification; they queue in arrival order and
each send that claims pending bits wakes one of them. Destroying the notification wakes every
waiter with `Interrupted`. See
[syscalls.md § `SYS_NOTIFICATION_WAIT`](../core/kernel/docs/syscalls.md#sys_notification_wait-4).

Notifications are appropriate for: hardware interrupt delivery, timer expiry, IPC endpoint
readiness, DMA completion, and any event where what matters is that something happened,
not how many times or in what order.

### Event Queues

An event queue is a fixed-capacity ring buffer. Each entry carries two words, a payload and a
tag; a death notification carries the exit reason and the observer's correlator. The capacity is
chosen at creation time and does not change, and so is the queue's pool of observer nodes,
one per thread or address space that may bind the queue as its death observer.

**Delivery:** The sender appends an entry to the ring. If the ring is full, the send
returns an error — it is the sender's responsibility to handle backpressure. Delivery
is otherwise O(1) and non-blocking.

**Ordering:** Entries are delivered to the receiver in the order they were posted.
Events are not coalesced. "Process A exited, then process B exited" is preserved
as two distinct entries in order.

**Receipt:** The receiver waits on the queue and receives the next available entry.
If multiple entries are available, subsequent receives return them in order without
blocking. Blocked receivers queue in arrival order, and each posted entry goes to the one that
has waited longest. Destroying the queue wakes every waiter with `Interrupted`. See
[syscalls.md § `SYS_EVENT_RECV`](../core/kernel/docs/syscalls.md#sys_event_recv-6).

Event queues are appropriate for: process lifecycle events (exit, notification delivery),
anything where ordering or count of events matters, and cases where coalescing would
cause correctness problems.

---

## Waiting on Multiple Sources

A **wait set** aggregates any combination of endpoints, notifications, and event queues, up to the
member capacity its creator chose and paid for. A thread waits on the set and is woken when any
member becomes ready; the result identifies a source that was ready when the wait returned, or when
its readiness woke the waiter. That readiness can lapse before the thread's receive on the source (a
queued sender's call timed out, say), so the receive can find nothing. Several threads may wait on
one set, as a pool of workers sharing its sources: they queue in arrival order, and each arrival of
work on a member (a queued call, a posted entry, a send) wakes the one that has waited longest, so a
burst of arrivals wakes as many waiters. Ready sources are returned in turn, so one that keeps
receiving work does not hold back another. A returned source reserves nothing for the thread it was
returned to, so another thread of the pool can take what made it ready, and that thread's receive
finds nothing. A wake hands one arrival to one thread: if that thread does not take the work, it
stays ready on the set for the next wait, and no parked thread is woken for it. Destroying the set
wakes every waiter with `Interrupted`. Membership is the source's, not that of the capability it was
added through: a source stays a member when that capability is deleted or sent away, until it is
removed or freed. See [syscalls.md §
`SYS_WAIT_SET_WAIT`](../core/kernel/docs/syscalls.md#sys_wait_set_wait-28).

---

## Capability Semantics in IPC

IPC capabilities carry four rights — Send (call the endpoint), Receive (accept calls), Grant (pass
capabilities in messages), and Identify (recognize another capability on the same endpoint) — with
scoping rules defined in
[capability-model.md#ipc-endpoint](capability-model.md#ipc-endpoint).
Capabilities passed in IPC messages are moved, not copied; see
[capability-model.md#transfer](capability-model.md#transfer).

---

## Fault Delivery

Under the fault-handler protocol ([Fault Handling](fault-handling.md)), a userspace thread fault the
kernel cannot resolve is delivered to the thread's bound fault-handler endpoint as a
kernel-originated synchronous message, suspending the thread until the handler replies — resuming
it, or, on `FAULT_REPLY_KILL`, killing it (failing the syscall with `InvalidAddress` when a
restartable syscall's user copy faulted), or, on a virtual-memory handler's
`FAULT_REPLY_FORWARD`, delivering it to the thread's exception handler (a forward of a kernel
copy's fault is a decline, failing the syscall with `InvalidAddress`), or, on
`FAULT_REPLY_REDIRECT`, delivering it to the endpoint the reply names — or the binding is severed
and the fault is unhandled in the same way. A fault delivered to an endpoint with no Receive-right
capability left ([§ Endpoints](#endpoints)) is unhandled at once, and so is one queued there when
the last such capability goes. A change of the binding of the fault's class before a reply claims
the fault cancels the delivery, and the fault is delivered again under the binding current then,
unhandled when none is bound. This reuses the
call/reply machinery above — the suspended thread occupies the caller's role and the handler
services it with the ordinary receive/reply cycle. See [Fault Handling](fault-handling.md).

---

## Request Contract

Every server checks each request it receives against one constant table before any handler runs,
through one generic gate in `shared/ipc` (`ipc::gate`). A request the table does not admit is
refused by the gate with one reply, and no handler sees it.
[shared/ipc/README.md](../shared/ipc/README.md) § Serving lists each server's table, and the
receives that have none and why, test stand-ins among them.

### Gate table

Each protocol's table lives in the crate that owns the protocol, beside its label constants. A row
names one operation for one badge kind:

| Field | Meaning |
|---|---|
| `op` | The protocol's operation, a value of its operation enum, which the handler matches exhaustively |
| `opcode`, `mask` | A label is the row's when `label & mask == opcode`; the label's bits outside `mask` are packed fields (a length, a level, a count), which the operation's typed decoder reads |
| `kind` | The one badge kind the row admits |
| `rights` | What the badge's rights field must hold: every bit of a non-empty mask, any bit, or nothing |
| `words` | The least and the most data words the request carries |
| `caps` | The least and the most capabilities the request carries |

A label served to badges of two kinds has a row for each, since a rights field means what its kind
says. The table has no version column: no request carries a version word.

### Badge decode

The gate reads a badge's kind and rights through the layout its table names. A verb-gated endpoint's
badge uses the shared badge type of `shared/ipc`
([#2113](https://github.com/kottlerg/seraph/issues/2113)): an identity, a rights field and a kind. A
namespace endpoint's badge keeps the namespace layout, whose node, open and session forms, told
apart by its kind flags, are its kinds: a node badge's rights field is its bits 40 to 63, an open
badge's its bits 40 to 47, and a session badge has none; the kind flags and the identifier bits are
never read as rights ([shared/namespace-protocol/README.md](../shared/namespace-protocol/README.md)
§ Badge shape). An un-badged capability's badge, 0, has no rights; it is kind 0 on a verb-gated
endpoint, and on a namespace endpoint, whose kind 0 is a node capability, a service kind of its own
(`namespace_protocol::driver::SERVICE`). On init-logd's two endpoints it is a kind of its own too
(`ipc::init_log::UNBADGED`): no label of the master log endpoint is served on it, since init-logd
keeps each sender's lines under its badge, and the handover endpoint's two labels are served on it
alone
([handover-protocol.md](../services/logd/docs/handover-protocol.md) § Answers before the release).

### Admission

The gate refuses a request on the first of these that holds, in this order:

1. No row's `opcode` matches the label (unknown label).
2. Rows match the label, but none is for the badge's kind (wrong kind).
3. The badge's rights field does not satisfy the row's `rights` (missing right).
4. The data-word count is outside the row's `words`.
5. The capability count is outside the row's `caps`.

A request none of these refuses is admitted: the gate returns a typed admitted request carrying the
row's `op`, the whole label, the badge's identity, kind and rights, the data words, whose count is
within the row's bounds, and the delivered capabilities. The handler takes only that type. The
decision is a pure function of the table, the label, the badge, the word count and the capability
count; the receive, the reply and the deletion wrap it.

### Refusal reply

A refused request is answered with the label `REQUEST_REFUSED` (`u64::MAX - 2`), no capabilities,
and data word 0 holding the reason: 1 for an unknown label, 2 for a wrong kind, 3 for a missing
right, 4 for the word count and 5 for the capability count, in the order of § Admission. A
protocol's own error codes answer only the refusals a handler makes on a request's content.

Labels with bits 48 to 63 all set are reserved for labels every protocol shares: the kernel's
`IPC_REPLY_TRANSFER_FAILED` (`u64::MAX`) and `FAULT_LABEL` (`u64::MAX - 1`) (§ Message Format,
§ Fault Delivery), and `REQUEST_REFUSED`. No request label and no label a reply packs fields into
sets them all, so a refusal never reads as a packed reply. A client compares a reply's whole label
with `REQUEST_REFUSED` before it decodes a packed status.

### Capability deletion

When the gate refuses a request, it deletes every capability the request delivered before it
replies. When it admits one, the handler owns the delivered capabilities and deletes each one it
does not keep before its reply or its next receive. A request carrying more capabilities than its
row's `caps` allows is refused, and its capabilities deleted, so no client fills a server's CSpace
through requests the server does not serve.

### Fault endpoints

An endpoint that receives fault messages has a `FAULT_LABEL` row in its table for each badge kind
a fault reaches it with: the kind of each binding of a thread's faults to it, inherited bindings
included, and the kind of each capability a handler's `FAULT_REPLY_REDIRECT` names to it
([fault-handling.md](fault-handling.md) § Fault Message). Each row has the kernel's shape: the data
words of a fault message (four, or five for a forward or a redirect) and no capabilities. Only the
kernel sends a fault message, but any holder of a capability to an endpoint can bind its own
threads' faults to it ([fault-handling.md](fault-handling.md) § Security), so an endpoint that
serves no fault can still receive one, which its gate refuses. The gate answers a `FAULT_LABEL`
message it refuses with `FAULT_REPLY_KILL`, not `REQUEST_REFUSED`: the kernel reads every
reply label to a fault-blocked thread it does not define as `FAULT_REPLY_RESUME`
([fault-handling.md](fault-handling.md) § Reply), which would deliver the fault again.

---

## Interface Versions

The rules are [conventions.md](conventions.md) § ABI / wire-protocol versions: a released label
keeps its request shape, reply shape and meaning, and from v1.0.0 a change adds a label and retires
the old one only at a release whose notes announce it; every binary declares the release it was
built for in its `.note.seraph.release` note, and procmgr refuses to create a process from a binary
that declares a release newer than the image's or older than `MIN_SERVED_RELEASE`. This section
applies them to each kind of IPC peer.

A version is a value the sender states, so it decides compatibility and never authority: the gate
keeps a server safe from every request, whatever release sent it. No request carries a version
word and no badge carries a version: a badge has no field for one, and every copy of a badge keeps
the value of its first mint ([capability-model.md](capability-model.md) § Badges), so a
transferred capability would carry its first holder's version. A retired label is an unknown label
to the gate, so the gate's refusal is that label's version check, made at use. The check at create
refuses a whole binary of a release the image does not serve before it runs.

| Peer | Mechanism | Reason |
|---|---|---|
| A badged service | Released labels keep their meaning; the client's release is checked at create | The client is a binary procmgr created, and the service serves every label of every release from `MIN_SERVED_RELEASE` to the image's |
| A namespace capability minted by an fs server | The same; a node badge carries no version | The holder of a node capability is a binary procmgr created, whichever capability it reached it through |
| A capability transferred between clients | Not applicable | What moves is a capability: its server serves every label of the served releases, and the receiver's release was checked when it was created |
| A spawn-time endowment | Not applicable to its capabilities, as above; `PROCESS_ABI_VERSION` for the `ProcessInfo` page | `ProcessInfo` is a handover structure with one writer and one reader, checked at the child's startup; a breaking change to it raises `MIN_SERVED_RELEASE` from v1.0.0, so the check at create refuses a binary that reads another layout before it runs |
| A kernel-originated fault message | Fault kinds keep their meaning; the handler's release is checked at create | The kernel is part of the image; a fault kind is added only with an outcome that is safe for a handler that does not know it, a kill |
| A bootstrap round | Round kinds keep their meaning; both binaries' releases are checked at create | The creator and the child may be binaries of different releases: the creator sends only round kinds every served release knows, and the child refuses a kind it does not know |

A sender toward a binary it did not build sends only labels and round kinds that every release from
`MIN_SERVED_RELEASE` to the image's serves. A retired label surfaces at use for a binary inside the
served releases, and only to a binary that sends it.

### Reconciliation with the release plans

- **One SDK per image before v1.0.0** (D45 of
  [#682](https://github.com/kottlerg/seraph/issues/682)). `MIN_SERVED_RELEASE` is the image's
  release and a newer release is refused, so the check at create admits on image N exactly the
  binaries the SDK of release N builds, and an unsupported pair is refused at create, not served
  with a misread request. Labels MAY change in place before v1.0.0 because no binary of another
  release runs. A development image between releases carries the last release's number, since the
  version changes only in the release PR ([conventions.md](conventions.md) § Release Production),
  so it is not an image a release's SDK targets.
- **One version per snapshot** (D54 of [#683](https://github.com/kottlerg/seraph/issues/683)). A
  snapshot's packages are built with the snapshot's SDK, so each declares the image's release, and
  a whole-system upgrade moves the image and the packages together. A mixed state, a rollback to a
  previous boot environment under newer packages or an interrupted upgrade, is refused at create.
  System services change only with a boot environment, so the server side of every badged service
  is the image's.
- **Breaking changes after v1.0.0** (D75 of [#687](https://github.com/kottlerg/seraph/issues/687)).
  A breaking change to a label adds a label instead of bumping a constant; the old label is served
  until a release that announces its retirement with its migration, and `MIN_SERVED_RELEASE` rises
  only at a release whose notes announce it. A handover structure keeps its version constant,
  bumped at each breaking change, and a breaking change to `ProcessInfo`, which a binary built apart
  from the image reads, raises `MIN_SERVED_RELEASE` at that release.

---

## Receive-Failure Policy

`SYS_IPC_RECV` grows the receiver's CSpace to `MSG_CAP_SLOTS_MAX` free slots before parking.
Every CSpace keeps that many free slots back from general allocations (the IPC receive reserve,
[capability-model.md](capability-model.md) § Address-space and CSpace growth budgets), so the
pre-park check succeeds even when the receiver's general slots are exhausted: those
allocations fail first, with `OutOfMemory`, and receives keep delivering caps into the reserve.
The check takes nothing for the receive: a slot a sibling thread sharing the CSpace consumes in
between can still fail the transfer after the sender is committed, and the message is then
delivered with zero capabilities, per [§ Message Format](#message-format). Once received caps
have spent the reserve and the pool cannot grow, a receive fails *before* blocking. That
failure is not transient — an unguarded `loop { ipc_recv }` retries at syscall rate,
indefinitely.

Two mechanisms make the condition diagnosable:

- **Kernel diagnostic.** The kernel emits a rate-limited console line (logged at power-of-two
  occurrence counts) naming the receiving thread and the cause — the directory's structural
  ceiling versus refillable slot-page-pool depletion, mirroring the `QuotaExceeded` /
  `OutOfMemory` error split in [capability-model.md](capability-model.md). This is the only
  signal a process with no log channel (memmgr) can produce before it dies.
- **Userspace policy.** Blocking receive loops MUST route every receive outcome through
  `ipc::recv_guard::RecvGuard`: bounded exponential backoff between failed receives, a diagnostic
  hook at the first failure of a streak, and process death with `EXIT_RECV_WEDGE`
  (`SYS_ASPACE_EXIT`, from whichever thread's loop wedged) once a streak of identical failures
  proves the condition persistent. A loop that receives through `ipc::serve::next_request`, with
  its reply, routes the outcomes it returns the same way: they are the receive's alone, since a
  failure of the reply itself is never returned as one. A blocking notification-wait loop may
  route its waits through it too, as the VirtIO drivers' interrupt-service loop,
  `virtio_core::isr::serve_interrupts`, does, so
  `EXIT_RECV_WEDGE` also ends a driver whose interrupt wait wedged. `Interrupted` receives are
  exempt: an upcall that cancels a receive returns one, as does another Receive capability that a
  receive was made through and that leaves its slot or is sent in a call
  ([§ Endpoints](#endpoints)), so they neither extend nor reset the streak, and the loop receives
  again. Non-blocking drain loops (`event_try_recv`) do not use the guard, nor do
  loops over the other try-once or bounded waits (`ipc_try_recv`, `ipc_recv_timeout`,
  `notification_try_wait`, `wait_set_wait_timeout`, and the rest), for which `WouldBlock` is an
  expected outcome, not a failure.

A wedged service supervised by svcmgr under `restart = always` is relaunched with a fresh
CSpace — bounded self-recovery. Unsupervised processes die loudly instead of spinning.

The voluntary exit-code space is flat and has no central registry: ruststd reserves
`0x0F01..=0x0F02` for startup-infrastructure failures; `EXIT_RECV_WEDGE` (`0x0F10`) starts the
shared/ipc policy block, and `EXIT_SETUP_FAILED` (`0x0F11`), the exit of a service or driver whose
setup failed ([Supervision § Setup Failure](supervision.md#setup-failure)), follows it.

---

## Kernel Role

The kernel delivers messages, manages endpoint queuing and the waiters of notifications, event
queues, and wait sets, and transfers capability references all-or-nothing with messages (see
§ Message Format). It has no opinion on message content, service protocols, or what capabilities
mean to the receiving process.

The kernel does not provide:
- Service discovery — endpoint capabilities are delegated by init or a parent
- Protocol versioning or negotiation
- Broadcast or multicast — one sender, one receiver per endpoint call

---

## Summarized By

[core/kernel/README.md](../core/kernel/README.md),
[Capability Subsystem Internals](../core/kernel/docs/capability-internals.md),
[IPC Subsystem Internals](../core/kernel/docs/ipc-internals.md),
[SMP Scheduling and Locking Invariants](../core/kernel/docs/scheduling-internals.md),
[Syscall Interface Specification](../core/kernel/docs/syscalls.md),
[Thread Lifecycle and Sleep List Invariants](../core/kernel/docs/thread-lifecycle-and-sleep.md),
[core/ktest/README.md](../core/ktest/README.md), [Architecture Overview](architecture.md),
[Capability Model](capability-model.md), [Fault Handling](fault-handling.md),
[Threat Model](threat-model.md),
[services/fixtures/program-modes/README.md](../services/fixtures/program-modes/README.md),
[logd IPC interface](../services/logd/docs/ipc-interface.md),
[procmgr IPC Interface](../services/procmgr/docs/ipc-interface.md),
[shared/ipc/README.md](../shared/ipc/README.md),
[shared/namespace-protocol/README.md](../shared/namespace-protocol/README.md),
[shared/recv-pool/README.md](../shared/recv-pool/README.md)
