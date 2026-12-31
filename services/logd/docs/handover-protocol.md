# logd handover protocol

Wire format for the one-shot init-logd → real-logd state transfer.

svcmgr launches and supervises real-logd, minting its bootstrap caps
from the reserved log-sink sources init endows (see
[`services/svcmgr/docs/service-definitions.md`](../../svcmgr/docs/service-definitions.md)).
On its **first launch**, real-logd holds a single-use SEND cap on
init-logd's handover endpoint (bootstrap `cap[1]`, unbadged) and calls
`log_labels::HANDOVER_PULL` repeatedly on it. The handover endpoint is the
handover's alone: init creates it beside the master log endpoint, and only
init and svcmgr, which mints real-logd's SEND from the source init endows,
hold a capability on it. On the master log endpoint the two handover labels
are unknown labels (§ Answers before the release), so no log sender can
pull the drain or end init-logd, and neither can procmgr or svcmgr through
the unbadged SENDs they mint the badged ones from.
Init-logd's receive loop,
on seeing the label, replies one chunk at a time until its captured
state is drained (`DONE`). Real-logd then issues
`log_labels::HANDOVER_RELEASE`; init-logd breaks its loop and calls
`sys_thread_exit` on an acknowledged release — **not** on the drain's
`DONE`. Real-logd's existing badged SEND caps held by every other sender
remain valid because the kernel endpoint object is unchanged across the
transition.

Termination is deliberately decoupled from the data drain. The drain is a
multi-chunk lockstep, and any one of its calls can fail or run out of its
bound. If `DONE` were the exit
trigger, such a loss would leave init-logd running forever, which blocks
procmgr's reap of init's memory caps and breaks the all-RAM-accounted identity.
Gating exit on the retried `HANDOVER_RELEASE` instead means a dropped data
chunk costs at most some unrecovered history.

Init-logd serves the senders again whenever real-logd's calls stop
([§ Waiting for real-logd](#waiting-for-real-logd)), so a
sender can register or change its display name after init-logd has sent
that sender's slot. Each sender registers its name once, at startup; a name
lost there would reach real-logd only when real-logd refuses the sender's next
line for it and the sender registers again
([`ipc-interface.md`](ipc-interface.md) § `stream_labels::STREAM_REGISTER_NAME`),
which costs that sender two calls. Init-logd therefore sends such a slot again (see
[Deferred releases](#deferred-releases)).

On a logd **restart** (per
[Restart Protocol](../../svcmgr/docs/restart-protocol.md#supervision-hierarchy))
svcmgr asks procmgr `QUERY_INIT_REAP`. While procmgr does not report init reaped (which
follows init-logd's exit), or the query fails, the restart's round is the first launch's,
`cap[1]` included, and the restarted logd pulls init-logd's history and releases it as the first
launch would have; the pull continues init-logd's drain where a dead instance left it, so history
that instance already pulled is not resent. Init-logd revokes every capability on the handover
endpoint as it exits, svcmgr's source among them, so a restart between its exit and the reap mints
no SEND, and `cap[1]` is 0. Once procmgr reports init reaped, svcmgr mints `cap[1] = 0` and deletes
its source: there is no handover source. A restarted logd
minted `cap[1] = 0` skips the pull entirely (guarded on a non-zero
`cap[1]`) and serves a fresh table on the same endpoint object — svcmgr holds the master-log source
for the system's life, so the restarted logd's RECV re-attaches to the
object every sender already targets (see
[`service-definitions.md` § `log_sink`](../../svcmgr/docs/service-definitions.md#log_sink)).
In-flight history from the prior instance is not recoverable. The senders'
display names are not carried over either, and the restarted logd numbers
the instances of each name afresh ([sinks.md](sinks.md) § Display names),
but each sender keeps its own name: the
restarted logd refuses a sender's first message that says the sender has a name
(`SENDER_NAMED`) with `NAME_UNKNOWN`, the sender registers the name again and
resends the message, so every line, the first after the restart included, renders
under the sender's name ([`ipc-interface.md`](ipc-interface.md)
§ `stream_labels::STREAM_REGISTER_NAME`).

## Startup ordering

logd makes its bootstrap request to svcmgr before any other call, its `DECLARE_NO_CORE` to procmgr
included. svcmgr's main thread waits for that request, until the instance's kill deadline
([svcmgr restart protocol](../../svcmgr/docs/restart-protocol.md#hung-log-sink) § Hung log sink),
so the wait depends on logd's runtime start alone, never on another service's answer.

logd creates its death-notification `EventQueue` and registers it with procmgr
(`REGISTER_DEATH_EQ`) before it issues the first `HANDOVER_PULL`. The handover ends with
init-logd exiting, which lets procmgr reap init; that reap logs, and until logd's owner thread
starts receiving the master log endpoint has no reader. Registering first, while init-logd still
serves the endpoint and procmgr is not yet reaping init, keeps logd from blocking on procmgr in
that window. procmgr's log sender makes its log calls, so its threads answer whether or not the log
endpoint is read; but a procmgr that could not start one
([services/procmgr/README.md](../../procmgr/README.md) § Log sender) makes them on the threads that
serve requests, and each would wait on the unread endpoint until the call's bound. For the same
reason logd spawns its owner thread before the pull, behind a gate: the thread's start waits on
procmgr's thread registration, and the spawn returns once it has started
([`ipc-interface.md`](ipc-interface.md) § Owner thread). After the release, logd has
no further procmgr dependency before it opens the gate, so its owner drains the reap's log line
(see [`main.rs`](../src/main.rs)).

Until init-logd acknowledges the release, it writes each line it forwards to the UART directly, byte
by byte, and logd's serial writes go through the serial driver to the same UART; the two share no
lock, so a line of each written at once interleaves byte by byte, and a reader of the serial stream
sees neither line whole. logd therefore writes nothing to the serial driver of its own before the
release. It resolves the serial and framebuffer drivers through devmgr first, before it creates
its death queue, writing nothing: a halt on a later start step writes its `FATAL` line, and the
panic sink its output, only to a resolved serial driver, and its first write after the release
then does not call devmgr while the log endpoint has no reader. A driver devmgr does not serve by
then is resolved later on its class watch, and the history holds the lines meanwhile
([`ipc-interface.md`](ipc-interface.md) § Output sinks). The devmgr calls of this resolution,
each class watch's registration and each driver's query, take at most `DRIVER_RESOLVE_MS`
(1000 ms) together, so the gate, which svcmgr's kill deadline bounds, waits on no devmgr answer
longer, and a slow driver pass neither has a healthy logd killed nor makes a console driver
mandatory. A call left unanswered within it logd makes again once its gate is open, without a
bound, since devmgr's own log lines no longer wait on logd then: it registers the class watch it
could not, adds it to its wait set, resolves the driver from ordinal 0, and logs
`<sink> driver resolved after the gate, start bound 1000 ms`. The history holds the lines
meanwhile, and the sink writes them to the driver resolved. It also retains each line it self-logs
in the history, under the reserved badge `LOG_BADGE_LOGD` in a slot named `logd`, and its writers
open, and write those lines in order with the time each was logged, once init-logd acknowledges
the release (`handover::transfer` returns). The history's bounds apply to them as to any entry.
Init-logd writes its last line,
`handover complete; init-logd thread exiting`, before it acknowledges the release, and nothing
after it. Two writes are not held: logd's panic sink, and a `FATAL` line on the way to a halt,
which writes the retained lines first. A restarted logd with no handover source (`cap[1] = 0`,
minted once init is reaped) opens its writers at once.
When no release reaches init-logd (§ Failure modes), logd opens its writers when the attempts
end, and its serial writes can then interleave with init-logd's.

logd signals the Notification svcmgr gives it in `cap[7]` at three steps: `OWNER_STARTED` after it
spawns its owner thread, `CONSOLE_WRITERS_OPEN` once its writers are open, on each of these paths,
and `GATE_OPEN` once it opens the gate, then deletes the cap. svcmgr launches the services that
write the console through the serial driver, the terminal among them, only on the writers signal,
so none of them writes the UART while init-logd still does
([svcmgr service definitions](../../svcmgr/docs/service-definitions.md#serial-clients) § Serial
clients). A signal never blocks, so logd waits on svcmgr at no step.

## Call shape

* Request: `IpcMessage::new(HANDOVER_PULL)`. Empty payload, no caps.
* Reply: `label = MORE (0)` for every intermediate chunk;
  `label = DONE (1)` on the terminal data chunk. `DONE` means only
  "no more data" — it does **not** terminate init-logd.
* Release: `IpcMessage::new(HANDOVER_RELEASE)`. Empty payload, no caps.
  Reply: `label = RELEASE_ACK (0)` — init-logd exits its thread
  once it has sent this reply — or `label = RELEASE_PENDING (1)`, by which init-logd defers
  the release and keeps serving (see
  [Deferred releases](#deferred-releases)).
  Real-logd retries a release whose call fails, for up to
  `RELEASE_RETRY_BUDGET_US` (1 s) of wall-clock time, until one is delivered
  (see [Termination](#termination)).
* Every handover call, pull and release, is bounded by `HANDOVER_CALL_TIMEOUT_MS` (1000 ms),
  the wait for a receiver and for the reply together.
* A pull or a release on the master log endpoint, on a badged SEND, or with a data word or a
  capability, is refused by init-logd's request gate (§ Answers before the release), whose reply is
  neither a chunk's status nor a release's.

Bits 16-25 of the reply label (`ipc::stream_labels::length_bits`) carry the
inline byte length on `SLOT`, `LINE`, `RECORD`, and `COUNT` chunk kinds, and bits
26-29 the entry's level on `LINE` and `RECORD`, matching the stream-protocol
convention
([`ipc-interface.md`](ipc-interface.md) § Levels). Real-logd masks the
bottom 16 bits to extract the status code.

## Waiting for real-logd

Init-logd's one thread waits on a wait set of three members: the master log endpoint, the handover
endpoint, and the kernel log's notification. The wait set gives each ready member its turn
([kernel IPC internals](../../../core/kernel/docs/ipc-internals.md)), and init-logd tries the
handover endpoint before each wait on the set, so real-logd's first call waits for at most the turn
in hand, one sender's message or one read of the kernel log, however many senders wait on the master
endpoint, and what that turn writes to the console is bounded ([§ Console budget](#console-budget)).

After each handover call it answers, init-logd receives on the handover endpoint alone, until the
next call or for `HANDOVER_HOLD_MS` (500 ms). No call of the drain after the first therefore waits
for a sender at all; the senders' messages wait in the master endpoint's queue meanwhile, and
real-logd takes them once its gate opens. When no call comes within the hold, real-logd has died in
the drain, or waits in it on a service that waits on a log call of its own; init-logd then serves
its wait set again, which ends such a wait, and the next handover call starts the hold again.

real-logd waits, during the drain, on memmgr alone, for the memory of its slot table and its
history, and memmgr makes no log call. It registers with procmgr and starts its owner thread before
the first pull (§ Startup ordering). No healthy handover therefore runs into the hold's end, which
bounds what a change to either could cost: one hold for each call real-logd makes to such a
service, within the kill deadline svcmgr gives the instance.

## Console budget

Init-logd writes each byte to a polled UART on the thread that takes every sender's messages, so the
bytes one message makes it write are every other sender's wait. A sender chooses them: a message of
512 newlines would be 512 prefixed lines. Three rules bound them, each in bytes, so what they leave
out depends on what a sender sends and never on the load of the host
([`console.rs`](../../init/sender-table/src/console.rs), host-tested):

- An empty line is neither written nor recorded.
- The text lines of one message take at most `MESSAGE_CONSOLE_BYTES` of the console, room for a full
  message of the longest lines with every byte escaped. The lines past it are left off the console
  and stay in the history, so real-logd serves them, and init-logd counts them in a `WARN` line of
  its own once the sender's budget allows (`badge=<badge>: <n> lines left off the console, past its
  bounds`), and those no such line has counted in one before its last line.
- A sender may write `BURST_BYTES` (16 KiB) ahead of a refill of one byte each `US_PER_BYTE` (174
  µs, two byte times at 115200 baud). Init-logd refuses a line message of a sender past it with
  `WINDOW_FULL`, consumes nothing of it, and gives in `data[0]` the milliseconds after which to send
  it again, as logd does to a sender past its hold window ([ipc-interface.md](ipc-interface.md) §
  Hold window). A name registered past it is taken, and its line left off and counted as above.
  A new sender that finds the slot table full evicts another sender's slot, and an eviction forgives
  no debt: a sender with no slot owes the most any evicted sender still owes.

The times below were measured on debug builds at 4 CPUs under QEMU, whose UART takes a byte as soon
as the guest writes it and keeps no baud rate. The flood is the
[initflood](../../fixtures/service-modes/README.md#initflood) fixture's sixteen threads, and the
drain is from logd's `started; pulling init-logd handover state` to its `handover complete`.

| Measured | x86_64 under KVM | riscv64 under TCG |
|---|---|---|
| A 512-byte message of control characters, 2096 console bytes | 66 to 74 ms | 7 to 13 ms |
| A 512-byte message of blank lines | about 1 ms | under 8 ms |
| The drain with no flood | 8 ms (22 slots, 115 entries) | 35 ms (22 slots, 109 entries) |
| The drain beside the flood | 6 ms (31 slots, 182 entries) | 128 ms (31 slots, 66 entries) |

A UART that keeps 115200 baud takes 87 µs a byte, so by computation the first of these messages
takes it 0.18 s, which real-logd's first call waits for at most once.

Each control character of a line is written as `\xNN`, as on logd's own console
([sinks.md](sinks.md)). The kernel log is read once, at most 4096 bytes, between two turns of the
wait set.

## Answers before the release

Until it acknowledges the release, init-logd receives on the master log endpoint, so every client of
logd's interface can reach it: a sink that subscribes at its start, a flush before an early
power-off. It checks each request through the request gate
([IPC Design](../../../docs/ipc-design.md) § Request Contract) against `ipc::init_log::TABLE`
before it reads it. The table holds logd's rows on the master endpoint (`log_labels::TABLE`,
[ipc-interface.md](ipc-interface.md) § Request gate). It reads badge 0 as a kind
of its own, which no row admits, so no label is served on an unbadged SEND. The handover endpoint
has a table of its own (`ipc::init_log::HANDOVER_TABLE`), of the two handover labels alone, each on
an unbadged SEND, with no data word and no capability. A request logd would refuse is so refused
here with the same reply, `REQUEST_REFUSED` with the reason in `data[0]` and its capabilities
deleted, `GET_LOG_CAP` as an unknown label, and only a sender logd makes a slot for gets one from
init-logd, which the handover passes on: a stream label on the session minter's badge makes none.

init-logd serves the stream labels and real-logd's handover, and answers every other request the
gate admits with the reply its protocol reads as a refusal, or, for the flush barrier and the crash
origin, with the answer that holds, never with an empty reply that reads as success
(`logd_codec::handover::unserved_reply`, host-tested):

| Label | init-logd's answer |
|---|---|
| `QUERY_SLOTS`, `QUERY_HISTORY`, `QUERY_ORIGIN`, `QUERY_SLOT_IDENTITY`, `LOG_SUBSCRIBE`, `SINK_LIST`, `SINK_SET` | `QUERY_STALE` |
| `LOG_FLUSH` | `FLUSH_INVALID` for a request logd would refuse so, otherwise `FLUSHED` (token 0 for a new flush, the token asked again otherwise) before real-logd's first `HANDOVER_PULL` or `HANDOVER_RELEASE`, and `FLUSH_PENDING` (token 0, which asks the client for a new flush, and a 10 ms retry hint) from then on |
| `CRASH_ORIGIN` | the system's origin (`CrashOrigin::System`): every sender init-logd receives from is on the master log endpoint |
| `OPEN_SESSION`, `RESET_SESSIONS` | `SESSION_NOT_SERVED`, on which the session minter asks again |

`QUERY_STALE` is the answer a follower already reads as the end of the logd instance it reached
([ipc-interface.md](ipc-interface.md) § Subscriptions): it subscribes again, and reaches logd once
the handover is done. `FLUSHED` holds for init-logd before the drain begins: it writes each line it
takes to the UART, or leaves it off past its bounds ([§ Console budget](#console-budget)), before it
answers its sender, and holds no persistent store. So `FLUSHED` says that no line waits to be
written, not that each line reached the console. Once the drain has
begun, real-logd may have opened its sinks and its persistent store, which only it clears at an
orderly end or reopens at a resume, so init-logd defers every flush to it: the client asks again
after the hint, for a new flush, until real-logd's owner thread takes the call and marks the token
itself. init-logd keeps no capability a
message moves, a `LOG_SUBSCRIBE`'s signal among them: it deletes each, so a sender that asks again
does not fill init's CSpace and the receive reserve init-logd receives into.

## Chunk kinds

`word(0)` of each reply identifies the chunk kind. Six kinds:

### `HEADER` (1)

Always the first reply chunk. Lets real-logd size its receiving
state up front.

| Word | Meaning |
|---|---|
| 0 | `HEADER` |
| 1 | total history-entry count ever pushed, text lines and records (monotonic; exceeds the entries the history still holds once it has dropped any) |
| 2 | active sender-slot count (non-zero badges in init-logd's slot table) |

No inline bytes. No transferred caps.

### `SLOT` (2)

One entry from init-logd's per-sender slot table. Sent once per
non-zero slot, in slot-index order, and again for each slot whose name
changed after the slot pass began (see
[Deferred releases](#deferred-releases)).

| Word | Meaning |
|---|---|
| 0 | `SLOT` |
| 1 | sender badge (kernel-delivered identity on every IPC) |
| 2 | display-name length in bytes |
| 3 | the instance number init-logd gave the name ([sinks.md](sinks.md) § Display names), at most `u32::MAX` |
| 4..  | name bytes (packed via `IpcMessage::builder.bytes(4, ...)`, offset 32 in `data_bytes`) |

Bits 16-25 of the reply label (`ipc::stream_labels::length_bits`) carry the
name length again, as on every chunk. Real-logd installs each slot into its own
hash-keyed badge table via
[`SlotTable::install_from_handover`](../slot-table/src/lib.rs), under the
number init-logd gave it, and raises its own count of the name to that
number, so it never gives the number again; installing a badge again
replaces its name and number. Word 2 is the peer's claim: real-logd
takes at most the bytes the message carries, whatever length it
declares, and skips a `SLOT` chunk that carries no name word (an empty
name).

### `LINE` (3)

One completed log line from init-logd's bounded history, a buffer of 32 KiB
(`HISTORY_BYTES`) that packs its entries, text lines and records, by length.
Entries are sent in the order they were taken, oldest first, each a `LINE` or a
`RECORD` chunk as its kind says, and leave the history as they are sent.
Entries taken while the drain runs are sent after the ones before them,
including by a further drain after a deferred release.

An entry that does not fit drops entries until it does, each the oldest of the
sender that then holds the most bytes, the new entry's own counted to its
sender ([`BootHistory`](../codec/src/history.rs), host-tested). A sender
therefore loses a line only while it holds the most of the history: one that
floods it drops its own lines, and a sender whose entries take at most an even
share of the history, among the senders it holds and less one entry of the
longest kind, loses none, whatever the others send. The kernel is one of those
senders. The history counts the bytes of as many senders as the slot table
holds, and of the kernel; the senders past them count as one together. An entry
dropped before it is sent is skipped, and no chunk says so.

| Word | Meaning |
|---|---|
| 0 | `LINE` |
| 1 | sender badge at receipt time |
| 2 | the line's stamp in microseconds since boot: its receipt time less the age its message carried ([ipc-interface.md](ipc-interface.md) § `stream_labels::STREAM_BYTES`) |
| 3 | line byte length |
| 4..  | line bytes (packed via `.bytes(4, ...)`, offset 32 in `data_bytes`) |

No trailing `\n`. The line is the buffered content between two
`\n`-terminated `STREAM_BYTES` flushes, unmodified. The line's level
rides the reply label's level field (bits 26-29, a
`ipc::stream_labels::LEVEL_*` code plus one; a label without one reads as info).
As for `SLOT`, real-logd takes at most the bytes the message carries,
whatever length word 3 declares. Real-logd stores it, with its level, via
[`SlotTable::install_history_line`](../slot-table/src/lib.rs); the slot is
created lazily if no `SLOT` entry preceded it (a history entry may
outlive its registering sender's slot in init-logd's small
`MAX_SENDERS` table).

### `RECORD` (4)

One log record from the same history
([`ipc-interface.md`](ipc-interface.md) § `stream_labels::STREAM_RECORD`),
in one order with the `LINE` chunks.

| Word | Meaning |
|---|---|
| 0 | `RECORD` |
| 1 | sender badge at receipt time |
| 2 | the record's stamp in microseconds since boot, as for `LINE` |
| 3 | record byte length |
| 4..  | the record's payload as it arrived (packed via `.bytes(4, ...)`, offset 32 in `data_bytes`) |

A record is at most `RECORD_MAX_BYTES` (480) bytes, which the 60 data words
after word 3 hold whole. The level rides the reply label as on `LINE`, and
real-logd takes at most the bytes the message carries, as for `LINE`. It
stores a record that `ipc::log_record` decodes, with its level and field
table, via [`SlotTable::install_history_record`](../slot-table/src/lib.rs), creating
the slot as for `LINE`, and skips one that does not decode.

### `COUNT` (5)

The count of one name init-logd numbered: the number the name's last
instance took. A `SLOT` chunk carries only the numbers of the slots
init-logd still holds; the counts carry those of the senders it evicted
and of the names it renamed away from, so real-logd's next number of a
name follows every number init-logd gave it. Sent once per counted name,
in the order init-logd first counted each, after the history entries
(see [Deferred releases](#deferred-releases)).

| Word | Meaning |
|---|---|
| 0 | `COUNT` |
| 1 | the number the name's last instance took, at most `u32::MAX` |
| 2 | name length in bytes |
| 3..  | the name's bytes as init-logd stores it (packed via `.bytes(3, ...)`, offset 24 in `data_bytes`) |

Real-logd raises its count of the name to the number
([`SlotTable::observe_count`](../slot-table/src/lib.rs)), never lowers it,
so the order of the `SLOT` and `COUNT` chunks, and a count received twice,
change nothing. It takes at most the bytes the message carries, as for
`SLOT`, and skips a `COUNT` chunk that carries no name word.

### `OVERFLOW` (6)

init-logd's overflow counter: the number it gave last to a name first
seen once its table of counted names was full (`NAME_COUNTERS`, 256), 0
before it gave one. It follows the last `COUNT` chunk.

| Word | Meaning |
|---|---|
| 0 | `OVERFLOW` |
| 1 | the number, at most `u32::MAX` |

Real-logd raises its own overflow counter to it
([`SlotTable::observe_overflow`](../slot-table/src/lib.rs)). No inline bytes.

## Deferred releases

Init-logd sends the header, then every occupied slot, then the history
lines, then the count of every name it numbered and its overflow counter
(the count pass). It sends the count pass again before each `DONE`, so
the drain after a deferred release carries every count that rose since
the last one. A `STREAM_REGISTER_NAME` that changes a slot's stored name after
the header was sent may land behind the slot pass, so init-logd records
the slot and sends it again as a further `SLOT` chunk ahead of the
remaining history entries and before `DONE`. A name change it takes
after `DONE` and before `HANDOVER_RELEASE` is caught at the release:
init-logd answers `RELEASE_PENDING`, keeps serving, and real-logd pulls
again (receiving the recorded `SLOT` chunks, any history entries pushed
since, the count pass, and `DONE`) before it repeats the release.

When the hold after its `DONE` runs out before the release comes ([§ Waiting for
real-logd](#waiting-for-real-logd)), init-logd takes the senders' lines again, and a line it takes
there is written to the console and pushed to the history after the drain has caught up, so no
chunk of that drain carries it. The release is deferred for it the same way: while the history holds
an entry (`BootHistory::unsent`), init-logd answers `RELEASE_PENDING`, and the further drain sends
the entry before its `DONE`. Every line init-logd takes before the release it acknowledges is
therefore in the history real-logd serves, except an entry init-logd drops before the drain sends it
(§ `LINE`), an entry whose chunk a failed pull carried (§ Failure modes), and the lines of a release
the bound below forces.

Init-logd defers at most `MAX_RELEASE_DEFERRALS` (8) releases, for names and entries together, and
acknowledges the next one whatever is pending, so a sender that keeps renaming itself or logging
cannot hold the handover open however late real-logd's calls come; real-logd makes at most
`MAX_RELEASE_DEFERRALS + 1` pull-and-release rounds. An acknowledgement the bound forces with
entries unsent leaves their lines on the console and in no history, and init-logd writes a `WARN`
line counting them before its last line (`handover: <n> history entries not sent, the release
acknowledged after 8 deferrals`).

## Termination

After the count pass's `OVERFLOW` chunk, init-logd replies `DONE` with no data words. `DONE`
transfers no exit semantics; init-logd keeps serving. Real-logd, on seeing `DONE`, returns from its
drain and issues `HANDOVER_RELEASE`, retrying a call that fails for up to `RELEASE_RETRY_BUDGET_US`
(1 s) of wall-clock time until one is delivered (both steps run in
[`handover::transfer`](../src/handover.rs)). The budget is time, not an attempt count, so load that
slows each attempt does not shorten the window. On `RELEASE_ACK` init-logd writes its last line,
replies, takes both endpoints out of its wait set, revokes every capability on the handover
endpoint, and exits; on `RELEASE_PENDING` real-logd drains again and repeats the release, as the
previous section describes. A call that runs out of `HANDOVER_CALL_TIMEOUT_MS` ends the drain as a
failed call does. A restarted logd whose SEND svcmgr minted before init-logd's exit finds it
revoked: its pull fails at once, and its release for the retry budget, and the transfer ends with
nothing pulled. One svcmgr starts after that exit and before procmgr's reap is given no SEND, and
serves at once. A release that runs out may have been taken, and init-logd may have answered it,
acknowledged or deferred, after the expiry, so real-logd does not take it as unreached: it drains
again, and releases again if init-logd answers any call of that drain. An init-logd that exited on
the release answers none, and its pull fails at once, which ends the transfer
([`run_rounds`](../codec/src/handover.rs)).

In-flight `STREAM_BYTES` and `STREAM_RECORD` sends from other processes queue at the kernel
endpoint and are drained by real-logd once it enters its main receive
loop.

## Kernel log

init-logd is the kernel log's first reader ([docs/console-model.md](../../../docs/console-model.md)
item 3), and its history holds the kernel's lines under `LOG_BADGE_KERNEL` (3), which the drain
sends as any slot's lines. The first `HANDOVER_PULL` ends that reading: before init-logd builds the
first chunk it acknowledges what it has written with an empty read, and unbinds its notification; it
reads no more, so real-logd's call does not wait for lines the kernel holds, which real-logd writes
itself. A release with no pull before it (a pull the kernel dropped) ends the reading the same way.
The history the drain sends therefore holds every kernel line init-logd wrote, and no line is
written twice.

The records the kernel appends from then on wait in its ring. Once it holds the drained table,
real-logd names the kernel's slot `kernel` and, through the `KernelLog` cap in its bootstrap slot
5 ([README](../README.md) § Bootstrap caps), binds a notification of its own and reads from the
record after the last one acknowledged (`from_seq` 0), so it writes exactly the records
init-logd left. When the release takes longer than `KLOG_STALL_MS` after the first of them was
appended, the kernel detaches the reader and writes its lines directly until real-logd's first
read attaches it again; the records of that wait are written then, each stamped with its own
time. A restarted logd reads the same way with no handover: the dead instance's binding was
cleared when its notification was freed, and the new one's bind replaces any binding left.

## Failure modes

| Symptom | Cause | Recovery |
|---|---|---|
| `HANDOVER_PULL` IPC returns error mid-drain | The call was dropped, or an invalid `log_ep_handover_send` | The drain returns; logd still issues `HANDOVER_RELEASE`. Init-logd defers it while its history holds entries the drain has not sent ([Deferred releases](#deferred-releases)), so real-logd pulls again and the drain goes on where it stopped; the chunk the failed call carried, when init-logd built it, is lost. When the deferrals run out first, the names of slots not yet sent reach real-logd when each sender's next message is refused for its name and the sender registers again ([`ipc-interface.md`](ipc-interface.md) § `stream_labels::STREAM_REGISTER_NAME`). |
| `HANDOVER_RELEASE` never delivered (logd never launches, or every instance dies before its release and svcmgr restarts none after the last) | No init-logd→logd channel exists | init-logd keeps serving and procmgr never reaps init; init's memory caps stay held until shutdown — a benign hold, not a wedge. procmgr does not force-stop init-logd (see [procmgr IPC interface](../../procmgr/docs/ipc-interface.md) § `INIT_TEARDOWN_DONE`). |
| `HANDOVER_RELEASE` retries exhausted (`send_release` retries for `RELEASE_RETRY_BUDGET_US` (1 s), no attempt delivered, the last failing other than by running out) | init-logd unreachable on the handover SEND for every attempt | `send_release` returns without an ack and logd deletes `cap[1]` regardless; init-logd keeps serving and procmgr never reaps init, so init's memory caps stay held until shutdown (the same benign hold as the row above, unless a restart of logd releases it). |
| Handover call runs out (`HANDOVER_CALL_TIMEOUT_MS`) | init-logd did not answer within the bound: the host did not run it, or its console did not take its bytes | The drain ends as on a failed call, and logd still issues the release, whose attempts are bounded the same way. A release that runs out (the first attempt's bound spends `RELEASE_RETRY_BUDGET_US`) may have been taken and answered after the expiry, so logd drains again and, when init-logd answers that drain, releases again, within the `MAX_RELEASE_DEFERRALS + 1` rounds. An init-logd that exited on a release it answered late fails the next pull at once; logd then serves what it pulled. |
| Handover call fails at once, its SEND revoked | init-logd exited after svcmgr minted the SEND, before procmgr's reap: an earlier instance of logd released it and died | The drain ends with nothing pulled, the release fails until `RELEASE_RETRY_BUDGET_US` (1 s) is spent, and logd serves a fresh table. |
| svcmgr's source on the handover endpoint is revoked | svcmgr starts a logd after init-logd's exit, before procmgr's reap | `cap[1]` is 0, and logd serves a fresh table at once. |
| No handover call for `HANDOVER_HOLD_MS` (500 ms) after one | real-logd died in the drain, or waits on another service | init-logd serves the senders again; the next call, a restarted logd's among them, goes on with the drain. |
| `HANDOVER_RELEASE` deferred `MAX_RELEASE_DEFERRALS` (8) times | Senders kept registering or changing names, or logging between each `DONE` and the release, through every round | Init-logd acknowledges the next release whatever is pending and exits; a name first registered in that last window reaches real-logd when the sender's next message is refused for it and the sender registers again, and a name changed there reaches it only if its sender registers again. A line taken in that last window is on the console and in no history, and init-logd's `WARN` line before its last line counts such lines. |
| Reply with unknown `word(0)` kind | Wire-format drift; one side built against an out-of-sync `logd-codec` or `shared/ipc` revision | Real-logd skips the chunk and continues. A bounded iteration cap (`MAX_ITERS`) in `pull_all` guarantees termination on a malformed reply stream. |
| `SLOT`, `LINE`, `RECORD`, or `COUNT` length word larger than the carried payload | A malformed or hostile reply | Real-logd takes the bytes the message carries and ignores the excess; the declared length cannot overflow its bounds arithmetic. |
| `SLOT`, `COUNT`, or `OVERFLOW` number word past `u32::MAX` | A malformed or hostile reply; no encoder writes one | Real-logd skips the chunk and continues, so no number is cut short to one a later instance would take again. |
| `RECORD` payload that does not decode as a record | A malformed or hostile reply | Real-logd skips the chunk and continues. |
| real-logd does not read the kernel log (no `KernelLog` cap in slot 5, or its notification, binding, or reader thread could not be had) | svcmgr held no `KernelLog` source, or logd ran out of a resource | logd logs one line saying so. The records init-logd left stall after `KLOG_STALL_MS`, the kernel writes its lines directly from then on, as with no reader, and a restarted logd that reads attaches again. |

## Reference

The wire contract — the reply, chunk-kind, and release-status codes, init-logd's answers
before the release,
`MAX_RELEASE_DEFERRALS`, `RELEASE_RETRY_BUDGET_US`, `HANDOVER_CALL_TIMEOUT_MS`, the sender's chunk
encoders, captured history, and record of names to send again and of deferred releases, and the
receiver's chunk decoder — is defined once, in
[`services/logd/codec/src/handover.rs`](../codec/src/handover.rs), with the
history in [`history.rs`](../codec/src/history.rs) beside it
([`logd-codec`](../codec/README.md), host-tested). Both ends build against it:
[`services/init/src/logging.rs`](../../init/src/logging.rs) (sender
side) and [`services/logd/src/handover.rs`](../src/handover.rs)
(receiver side).

---

## Summarized By

[System Bootstrap](../../../docs/bootstrap.md), [Console Model](../../../docs/console-model.md),
[services/init/README.md](../../init/README.md),
[init Bootstrap Stages](../../init/docs/bootstrap.md), [services/logd/README.md](../README.md),
[services/logd/codec/README.md](../codec/README.md), [logd IPC interface](ipc-interface.md),
[services/procmgr/README.md](../../procmgr/README.md),
[procmgr IPC Interface](../../procmgr/docs/ipc-interface.md),
[`.svc` Service Definitions](../../svcmgr/docs/service-definitions.md)
