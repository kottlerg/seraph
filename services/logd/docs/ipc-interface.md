# logd IPC interface

logd is the receive-side of the master log endpoint. It does not
publish a separate service endpoint; every userspace sender already
holds a badged SEND cap on the log endpoint (seeded by procmgr at
spawn time, per [`docs/process-lifecycle.md`](../../../docs/process-lifecycle.md)
§ ProcessInfo / InitInfo Handover Discipline, or installed by init for
itself / procmgr-self, per
[`services/init/docs/bootstrap.md`](../../init/docs/bootstrap.md) § Raw
bootstrap). The labels documented below are the ones logd's owner
thread dispatches on (§ Owner thread).

logd additionally calls procmgr's
[`procmgr_labels::REGISTER_DEATH_EQ`](../../procmgr/docs/ipc-interface.md)
and `REGISTER_END_QUEUE` once each during its own startup; see that document for the wire
format. Each session's log endpoint, which logd serves beside the master one, is described in
§ Session minter and § Session endpoints.

## Bootstrap caps

svcmgr launches and supervises real-logd, minting its bootstrap round —
rounds for its nine positional slots, the last `done = true`, of which only the present
caps ride, named by a presence word (an absent slot reads as `0`) — from the reserved
log-sink sources init endows it, the `devmgr.class.*` publications, the `timed` publication and a
Notification of its own (see
[`services/svcmgr/docs/service-definitions.md`](../../svcmgr/docs/service-definitions.md)).
The shape mirrors the README's "Bootstrap caps" table:

| Index | Cap |
|---|---|
| 0 | `RECV` on the master log endpoint |
| 1 | `SEND` on init-logd's handover endpoint (single-use; carries the `HANDOVER_PULL` history drain, then the terminal `HANDOVER_RELEASE` (a failed call retried for up to `RELEASE_RETRY_BUDGET_US` (1 s); a release init-logd defers is repeated after a further drain; if no attempt is delivered init-logd keeps serving), then `cap_delete` whatever the outcome; see [`handover-protocol.md`](handover-protocol.md)). Absent on a restart once init-logd has exited, which revokes the capability svcmgr mints it from — no init-logd remains to pull from, so logd skips the history pull; present on a restart before that |
| 2 | badged `SEND\|GRANT` on procmgr's service endpoint carrying `DEATH_EQ_AUTHORITY` |
| 3 | the `serial` class `SEND`, derived from the `devmgr.class.serial` publication (resolves the serial driver via `QUERY_DEVICE`) |
| 4 | the `framebuffer` class `SEND`, derived from the `devmgr.class.framebuffer` publication (resolves the framebuffer driver via `QUERY_DEVICE`) |
| 5 | a `KernelLog` cap carrying `Read`, derived with `RIGHTS_KLOG_READ` from the `KernelLog` source svcmgr holds (reads the kernel's console lines; [`handover-protocol.md`](handover-protocol.md) § Kernel log); absent when svcmgr holds none |
| 6 | the `timed` `SEND`, derived from the `timed` publication (reads the wall clock; [`sinks.md`](sinks.md) § Wall time); absent when no recipe provides `timed` |
| 7 | a signal-only copy of svcmgr's log-sink open Notification (signalled with one `logd_codec::sink_open` bit per step of logd's start: `OWNER_STARTED`, `CONSOLE_WRITERS_OPEN` and `GATE_OPEN`; [`handover-protocol.md`](handover-protocol.md) § Startup ordering); absent when svcmgr has none |
| 8 | a `Memory` cap carrying Map and Write over the persistent-store region, derived with `RIGHTS_MEM_MAP_RW` from the persistent-store source init endows svcmgr (logd keeps its ring there; [`sinks.md`](sinks.md) § Persistent store); absent when the boot has no region |

Every (re)launch mints `cap[0]` fresh from svcmgr's persistent master-log
source, so a restarted logd re-attaches its RECV to the same endpoint
object every sender already targets. Only `cap[1]` differs across the two
paths: present on the first launch, and on a restart while procmgr does not report init reaped
(one-shot history pull from init-logd);
absent on a later restart (history pull skipped, fresh table served), per svcmgr's
[`restart-protocol.md`](../../svcmgr/docs/restart-protocol.md#supervision-hierarchy)
§ Supervision hierarchy.

logd keeps `cap[0]`, the procmgr `cap[2]` (retained after `REGISTER_DEATH_EQ`), and the class SENDs
`cap[3]` and `cap[4]` for its lifetime, using `cap[3]` to register a `WATCH_CLASS` watch and resolve
the serial driver's write endpoint and, when a framebuffer driver is present, `cap[4]` the
framebuffer driver's, on its main thread, which resolves a driver again only when devmgr signals
that class's watch; `cap[1]` is deleted after the handover release. logd keeps `cap[5]` for its
lifetime and reads the kernel log through it. A helper thread calls `timed_labels::GET_WALL_TIME`
through `cap[6]`, again a minute after each `WALL_CLOCK_UNAVAILABLE` and at most
`WALL_CLOCK_RETRIES` (10) times, and does so again after each system sleep ([`sinks.md`](sinks.md) §
Wall time), so logd keeps it for its lifetime. logd signals `cap[7]` at each step of its start:
`OWNER_STARTED` once its owner thread has started, `CONSOLE_WRITERS_OPEN` once its console writers
are open (after the handover, or at once on a restart with no handover source), and `GATE_OPEN` once
its owner's gate is open. It deletes the cap after `GATE_OPEN`. logd maps the region of `cap[8]` at
its start and keeps the mapping and the cap for its lifetime.

## Endpoint

| Cap holder | Right | Purpose |
|---|---|---|
| logd's owner thread | `RECV` | receives on the endpoint, the only thread that does (§ Owner thread) |
| every userspace sender | `SEND` (badged) | `STREAM_BYTES`, `STREAM_RECORD`, `STREAM_REGISTER_NAME` |
| a service that seeds `logd.query` | `SEND|GRANT` badged with the query right (`LOG_QUERY_AUTHORITY`) | `QUERY_SLOTS`, `QUERY_HISTORY`, `QUERY_ORIGIN`, `QUERY_SLOT_IDENTITY` (§ Queries), `LOG_SUBSCRIBE` from the `SUBSCRIBERS_MAX` pool (§ Subscriptions) |
| a service that seeds `logd.follow` (an external sink) | `SEND|GRANT` badged with the follow right (`LOG_FOLLOW_AUTHORITY`) | `QUERY_SLOTS`, `QUERY_HISTORY`, `QUERY_ORIGIN`, `QUERY_SLOT_IDENTITY`, `LOG_SUBSCRIBE` from the `SINK_SUBSCRIBERS_MAX` pool |
| a service that seeds `logd.control` | `SEND` badged with the control right (`LOG_CONTROL_AUTHORITY`) | `SINK_LIST`, `SINK_SET` (§ Sink control) |
| a service that seeds `logd.flush` | `SEND` badged with the flush right (`LOG_FLUSH_AUTHORITY`) | `LOG_FLUSH` (§ Flush barrier) |
| a service that seeds `logd.sessions` (sessiond) or `logd.sessions.test` (svctest) | `SEND|GRANT` badged `SESSION_MINTER_BADGE` or `SESSION_MINTER_TEST_BADGE` | `OPEN_SESSION`, `RESET_SESSIONS` (§ Session minter) |
| a holder of the debug authority, through procmgr's `CRASH_REPORTER` for a process of the system's origin | `SEND` badged `log_labels::crash_report_badge(process badge)` | `STREAM_BYTES`, `STREAM_RECORD`, `STREAM_REGISTER_NAME`, `CRASH_ORIGIN` (§ Crash reports) |

### Badge kinds

The endpoint's badges use the kind and rights layout
([docs/capability-model.md](../../../docs/capability-model.md) § Kind and rights pattern):
identity bits 0 to 47, rights bits 48 to 59, kind bits 60 to 63. logd serves a label only on a badge
of the label's kind that carries the label's rights, which its request gate decides
(§ Request gate).

| Kind | Code | Rights | Served |
|---|---|---|---|
| client | 0 | query (0, `LOG_QUERY_AUTHORITY`), flush (1, `LOG_FLUSH_AUTHORITY`), control (2, `LOG_CONTROL_AUTHORITY`), follow (3, `LOG_FOLLOW_AUTHORITY`) | the labels below |
| session minter | 1 | none | `OPEN_SESSION`, `RESET_SESSIONS` on the master endpoint (§ Session minter); `END_SESSION` on a session's endpoint (§ Session endpoints) |
| session service | 2 | none | the stream labels, on a session's endpoint only (§ Session endpoints) |
| session reader | 3 | none | `QUERY_SLOTS`, `QUERY_HISTORY`, `QUERY_ORIGIN`, `QUERY_SLOT_IDENTITY` and `LOG_SUBSCRIBE`, on a session's endpoint only, through its read scope (§ Session readers) |
| crash report | 4 | none | the stream labels and `CRASH_ORIGIN`, on the master endpoint and on a session's endpoint (§ Crash reports) |

| Label | Served on |
|---|---|
| `STREAM_BYTES`, `STREAM_RECORD`, `STREAM_REGISTER_NAME` | any client badge, whatever its rights, and a crash report's badge |
| `CRASH_ORIGIN` | a crash report's badge |
| `QUERY_SLOTS`, `QUERY_HISTORY`, `QUERY_ORIGIN`, `QUERY_SLOT_IDENTITY`, `LOG_SUBSCRIBE` | a client badge with the query or the follow right |
| `SINK_LIST`, `SINK_SET` | a client badge with the control right |
| `LOG_FLUSH` | a client badge with the flush right |

- A process badge procmgr draws is a client badge with no rights over 48 bits of identity
  ([`log_badges`](../../../shared/ipc/src/log_badges.rs)), and `LOG_BADGE_INIT` and
  `LOG_BADGE_PROCMGR` carry no rights, so every sender serves the stream labels and no other.
- svcmgr mints each authority name from its master-log source over identity 0 with
  `log_labels::authority_badge(right)`, and publishes it seed-only: `logd.query`, `logd.flush`,
  `logd.control`, `logd.follow`.
- The session minters are `log_labels::SESSION_MINTER_BADGE` and `SESSION_MINTER_TEST_BADGE`, the
  session-minter kind over identities 0 and 1. svcmgr mints them from its master-log source and
  publishes them seed-only, their seeds keeping `GRANT`, as `logd.sessions`, which sessiond's
  recipes seed, and `logd.sessions.test`, which svctest's seeds. logd serves only the minter labels
  on them.

### Request gate

logd's owner thread serves every request on the master log endpoint through the request gate ([IPC
Design](../../../docs/ipc-design.md) § Request Contract), which checks the label, the badge's kind,
its rights, the data word count and the capability count against `log_labels::TABLE` before any
handler reads the request; the session thread serves the sessions' endpoints through
`log_labels::SESSION_TABLE` (§ Session endpoints), and the owner its own threads' calls through a
table of theirs (§ Owner thread). A refused request is answered `REQUEST_REFUSED` with the reason in
`data[0]`, its capabilities deleted, and changes nothing: a stream label on a badge of another kind
makes no slot. No request carries a version word.

| Label | Data words | Capabilities |
|---|---|---|
| `STREAM_BYTES`, `STREAM_RECORD`, `STREAM_REGISTER_NAME` | any count | none |
| `QUERY_SLOTS` | 3 | none |
| `QUERY_HISTORY` | 5 | none |
| `QUERY_ORIGIN`, `QUERY_SLOT_IDENTITY` | 1 | none |
| `LOG_SUBSCRIBE` | none | the signal; none is refused `QUERY_INVALID` |
| `SINK_LIST` | 1 | none |
| `SINK_SET` | 1 to 35: the lengths, a name of `SINK_NAME_MAX` bytes and settings of `SETTINGS_TEXT_MAX` | none |
| `LOG_FLUSH` | 2 | none |
| `CRASH_ORIGIN` | none | none |
| `OPEN_SESSION` | 4 to 27 | the receive side; none is refused `SESSION_INVALID` |
| `RESET_SESSIONS`, `END_SESSION` | none | none |

## Labels accepted

### `stream_labels::STREAM_BYTES` (10)

Per-line byte stream. Sender packs the chunk byte length into bits
16-25 of the label (`stream_labels::length_bits`), the chunk's log level into
bits 26-29 (§ Levels), once it has registered a display name, bit 30
(`SENDER_NAMED`, § `stream_labels::STREAM_REGISTER_NAME`), and in bits 31-47
the message's age (`stream_labels::age_bits`): the time from its emit to its
send in units of 1024 µs, rounded down and saturating at `AGE_MAX_US` (about
134 s), nonzero only for a message its sender queued before it sent it
(shared/log's held lines and log sender). Bits 48-63 are zero, so no stream
label reaches the request gate's shared labels (`ipc::gate::SHARED_LABELS`).
logd stamps the line a message completes with the time it receives the
message less that age. The sender sets the age at each call of the message, so the age leaves out
only its own rounding, less than 1024 µs, and the time that call waits for logd to receive the
message, which the call's bound limits. A line queued for no longer than `AGE_MAX_US` is so stamped
with the time it was emitted, late by less than 1024 µs plus that wait, and never early.
Inline bytes arrive in the IPC message's data words, packed at word 0. logd
appends the bytes to the slot keyed by the kernel-delivered
`msg.badge`; every `\n` flushes the slot's partial buffer as one
line, retained in logd's history as the slot's entry with
its level and time. Each sink whose level shows the entry renders it in the sink's own format,
by default the console format `[sec.usfrac] LEVEL  [name] <line>\r\n` (§ Levels;
[sinks.md](sinks.md) § Settings), when its writer reaches it, and writes it to its driver: the
serial driver (`SERIAL_WRITE_BYTES`), and the framebuffer driver (`FB_WRITE_BYTES`) when one is
present (§ Output sinks).

logd's history holds the completed entries of every slot, text lines and records, within
the history's byte bound (256 KiB to 2 MiB with the machine's RAM) together, and at most the
per-slot bound (82 to 256 entries with the byte bound) of one slot
(§ History; [`lib.rs`](../slot-table/src/lib.rs)). `log_labels::QUERY_HISTORY` reads it (§ Queries).

Lines exceeding `LINE_BUF_SIZE` (256 bytes) flush without a
trailing `\n` to keep the per-line attribution visible. Senders
that have not yet called `STREAM_REGISTER_NAME` render as `[?]`.

Reply: `label = 0` (success), empty payload, or `NAME_UNKNOWN` (2) for a
message carrying `SENDER_NAMED` from a sender whose name logd does not hold, of
which nothing is consumed (§ `stream_labels::STREAM_REGISTER_NAME`), or
`WINDOW_FULL` (3) with a retry hint in `data[0]` for a message past the
sender's window, of which nothing is consumed either (§ Hold window), or
`CRASH_REPORT_ENDED` (5) for a crash report's message logd drops because the
process or its session has ended (§ Crash reports). Sender unblocks.

#### Levels

A log line carries one of the eight RFC 5424 severities, from least to most
verbose: emergency, alert, critical, error, warn (RFC 5424's warning), notice,
info (informational), debug. The `ipc::stream_labels::LEVEL_*` codes are the
severities, 0 (`LEVEL_EMERGENCY`) to 7 (`LEVEL_DEBUG`). The level rides bits
26-29 of every `STREAM_BYTES` and `STREAM_RECORD` label
(`ipc::stream_labels::LEVEL_SHIFT`, `LEVEL_MASK`) as the severity plus one
(`level_bits`). A field of 0 means no level was given and, like the unassigned
fields 9 to 15, reads as info (`ipc::stream_labels::level_of`), so a sender
that sets no level logs at info.

- **Sender.** `seraph::log!("fmt", args…)` logs at info; a leading
  `emergency:`, `alert:`, `critical:`, `error:`, `warn:`, `notice:`,
  `info:`, or `debug:` sets the level (`seraph::log!(warn: "fmt", args…)`).
  Each call site states the level the rule below gives its line, in a message worded as
  [coding-standards.md](../../../docs/coding-standards.md#log-messages)
  § Log Messages requires. std's panic, allocation-error,
  and precondition output, sent through the same cap, is at error. Bytes a
  sender writes with `log::write_bytes` carry the level it passes. A record
  (§ `stream_labels::STREAM_RECORD`) carries its level the same way.
- **Choosing a level.** A call site states the level its line deserves, so
  a default boot shows lifecycle and failures and `SERAPH_LOG=debug` adds
  the detail a developer needs:
  - emergency: the system cannot go on;
  - alert: an operator must act now (the memory reserve reached, a critical
    service out of its restart budget);
  - critical: a component lost, with the system degrading around it;
  - error: a failure the component does not recover from, or a request it
    fails that an operator must see (a service that cannot start, a driver
    that cannot bring its device up, a lost invariant before a panic);
  - warn: an anomaly the component recovers from or degrades around (a
    retry, a fallback, a dropped or malformed request it rejects, a
    resource limit reached);
  - notice: a significant normal event, shown once (a service restarted, an
    oomd kill, a crash report written);
  - info: lifecycle a default boot shows once per event (start, ready, a
    device or mount found, shutdown), and every line of a test harness
    (svctest, usertest, and the programs and fixtures they run: phase
    results and the terminal `ALL TESTS PASSED` / `SOME TESTS FAILED`
    markers);
  - debug: per-request, per-device-probe, per-step, or per-message detail
    useful while developing the component.

  A line that an xtask check or a CI `run --runs` pattern matches stays
  at info, whatever the list above gives it, unless the check changes with
  it: a line below info is not sent in a default boot, and the tag of
  another level, ahead of `[name] `, breaks a match anchored before the
  name. A line a document says a
  component logs, or tells its reader to read, stays at info too unless
  the document changes with it: procmgr's `spawn image bias=0x… (<argv0>)` line,
  from which `run --gdb` and `symbolize --bias` take a process's load bias
  ([xtask/README.md](../../../xtask/README.md#cargo-xtask-symbolize)), is
  one. A line whose text contains
  `FATAL:`, which CI's fail pattern matches, keeps its text at any level.
  svcmgr's report of a file of its configuration directories, or of a
  directory's index, that it did not apply stays at warn and names the path,
  and svcmgr names such a path at warn or above in no other line:
  `run --runs` fails a boot on a `[svcmgr]` line at warn or above that names
  one ([service-definitions.md](../../svcmgr/docs/service-definitions.md)
  § Reconciliation).
  A line given a level from emergency to warn drops a leading `error:`,
  `warning:`, or `FAILED` from its text, since the tag replaces it, unless a
  check matches the word.
- **Filter.** A std process sends only lines at or less verbose than its
  level, which std's `_start` reads once from the process's `SERAPH_LOG`
  environment entry (one of the eight keywords `emergency`, `alert`,
  `critical`, `error`, `warn`, `notice`, `info`, or `debug`; absent or any
  other value: info). A line above that level is neither formatted
  nor sent, so it costs no IPC; a record is filtered as a line is. A
  service svcmgr launches sets the entry with the `.svc`
  `env` key ([`.svc` Service Definitions](../../svcmgr/docs/service-definitions.md)
  § `argv` / `env`), a spawner with `Command::env`. The services init
  spawns (procmgr, devmgr, vfsd, and svcmgr) take their level from the
  boot bundle's log-level configuration, `/system/config/init/log-levels.conf` (installed from
  `services/init/log-levels.conf`), which init reads at boot and passes to each as its `SERAPH_LOG`
  entry ([init bootstrap](../../init/docs/bootstrap.md) § Log levels); svcmgr only binds the
  services init spawns, so an `env` key in their `.svc` recipes reaches nothing. A driver devmgr
  spawns and a fatfs instance vfsd spawns inherit their spawner's level. init-logd does not
  filter: it writes every line it receives. logd retains every line it receives, and each of its
  sinks shows those at or above the sink's own level, serial's info by default (§ Output sinks;
  [sinks.md](sinks.md) § Settings). An error line is sent at every level.
- **Line level.** The stream carries bytes, not lines, so a receiver gives a
  line the level of the message that carried its first byte; later chunks
  of the same line do not change it. A line split at `LINE_BUF_SIZE` keeps
  that level for each part. Two threads of one process share the process's
  badge and slot, so lines they interleave mix as their bytes do.
- **Rendering.** Both init-logd and logd render a line as
  `[sec.usfrac] LEVEL  [name] <line>`, logd in a sink's default console fields
  ([sinks.md](sinks.md) § The console format), each writing the prefix's fields with the
  functions of `logd_codec::prefix`: the stamp, its seconds right-aligned to five columns, a space,
  the level's tag padded with spaces to six columns and a space, then `[name] `. The tags are
  `EMERG`, `ALERT`, `CRIT`, `ERROR`, `WARN`, `NOTICE`, `INFO`, and `DEBUG`
  (`logd_codec::level::tag`), so the names of lines at different levels and times line
  up: `[    6.000457] WARN   [svcmgr] <line>`. A line's name and text stay
  together, so a pattern that starts at `[name] ` (`[svctest] ALL TESTS
  PASSED`, the `reclaim:` line below) matches at every level.
- **History.** Each history entry keeps its level, init-logd's across the
  handover ([`handover-protocol.md`](handover-protocol.md) § `LINE`,
  § `RECORD`).

### `stream_labels::STREAM_RECORD` (15)

One log record per message: a message text and a list of fields, each a key
and a value, delimited by lengths rather than by text, so no value or
message byte can read as a key. Bits 16-25 of the label carry the record's
byte length, bits 26-29 its level (§ Levels) and bits 31-47 its age, which
dates the record as it dates a line (§ `stream_labels::STREAM_BYTES`); the record's bytes are
packed into the data words from word 0. `ipc::log_record` defines the
layout and its encoder and decoder:

| Part | Bytes |
|---|---|
| message length | 2, little-endian |
| message | as many as its length |
| each field: key length | 1 |
| key | as many as its length, `[a-z0-9_]`, 1 to `KEY_MAX_LEN` (32) |
| value length | 2, little-endian |
| value | as many as its length, any bytes |

A record is at most `RECORD_MAX_BYTES` (480) bytes, and its parts fill it
exactly. A key may repeat; a reader sees each occurrence, in order.

- **Sender.** `seraph::log!(warn: "fmt", args…; key = value, …)` sends one
  record (the macro's documentation in `runtime/ruststd/src/os/seraph.rs`,
  through `log::emit_record`): the format string and
  its positional arguments make the message, and each value is formatted with
  `Display`. Keys are checked against the alphabet at compile time. A record
  that would be longer than the limit is cut at the sender: a message or
  value that does not fit is cut on a character boundary, a field that has
  no room for its key and lengths is dropped, and once anything is cut or
  dropped every later field is dropped too, so the fields that arrive are a
  prefix of those the sender wrote.
- **Receivers.** Both init-logd and logd accept the label. A record is
  complete in its message: the receiver renders it as one line at once and
  leaves the slot's partial text line (§ `stream_labels::STREAM_BYTES`)
  pending, then retains it in the history (§ History).
- **Rendering.** `[sec.usfrac] LEVEL  [name] <message> key=value …`, the
  prefix and tag as for a text line (§ Levels). The message is written as a
  text line's bytes are, except that a newline is written `\n`, so a record
  stays on one line. A value is written bare when it is a non-empty run of
  UTF-8 characters, none of them whitespace, a control character, `=`, or
  `"`; any other value is written in double quotes, with `\"`, `\\`, `\n`,
  `\r`, and `\t` escaped, and `\xNN` for each byte of any other control
  character and each byte of an invalid UTF-8 sequence. A record with no
  fields renders as a text line of its message at its level does. A rendered body is
  at most `RENDERED_MAX_BYTES` (1920) bytes. `logd_codec::record` renders a
  record, and its `fields` reads the text after the message back to the same
  keys and value bytes. The message is the sender's own text, as a text line
  is, so a reader that needs the fields takes them from after the message
  it expects.
- **Reply.** `label = RECORD_ACCEPTED` (0) for a record rendered and
  retained, `RECORD_REJECTED` (1) for a payload that is longer than a record
  or than the message, or that `ipc::log_record` does not decode (a length
  that overruns the payload, a key outside the alphabet, bytes left over):
  such a payload is neither rendered nor retained. logd answers
  `NAME_UNKNOWN` (2) to a record that decodes and carries `SENDER_NAMED`
  (bit 30) from a sender whose name it does not hold, and neither renders nor
  retains it (§ `stream_labels::STREAM_REGISTER_NAME`), and `WINDOW_FULL` (3),
  with a retry hint in `data[0]`, to a record past the sender's window, which it
  neither renders nor retains (§ Hold window), and `CRASH_REPORT_ENDED` (5) to a
  crash report's record it drops because the process or its session has ended
  (§ Crash reports). Otherwise the payload is empty.
  Sender unblocks.

### `stream_labels::STREAM_REGISTER_NAME` (11)

Register or update the display name for the sender identified by
`msg.badge`. Inline bytes carry the name; bits 16-25 of the label
(`stream_labels::length_bits`) carry the name length. Long names truncate at `MAX_NAME_LEN`
(48 bytes).

Two senders may register one name. logd numbers each instance of a name
as its slot registers it, and the console shows the first instance as
`[name]` and the n-th as `[name#n]` ([sinks.md](sinks.md) § Display
names); `QUERY_SLOTS` returns the number. logd stores each
`#` of the name, and each byte of it outside printable US-ASCII (32 to 126), as `_`
([sinks.md](sinks.md) § Display names), so a label's `#` is always its
number's and no name drives a reader's terminal. A registration of the
name the slot holds changes nothing; one of another name takes that
name's next number and counts in the slot's name generation.

Reply: `label = 0`. Sender unblocks. A sender of a session's origin (§ Session endpoints)
that registers a name a sender of the system's origin registered in this instance is answered
`NAME_REFUSED` (4) and keeps the name it had ([sinks.md](sinks.md) § Session origin).

The name `crash-report` (`log_labels::CRASH_REPORT_NAME`) belongs to the crash reports' slots,
which logd names itself (§ Crash reports): a sender that registers it is stored as `crash-report_`
(`logd_codec::instance::CRASH_REPORT_NAME_TAKEN`), and a crash report's own registration is
answered `NAME_REFUSED` and changes nothing.

The name `kernel` belongs to the kernel's slot (`LOG_BADGE_KERNEL`, 3;
[`handover-protocol.md`](handover-protocol.md) § Kernel log): a sender that registers it is stored
as `kernel_` (`logd_codec::kernel::stored_name`), as init-logd stores it. `QUERY_SLOTS` and
`QUERY_HISTORY` return the kernel's slot like any sender's, and no eviction takes it.

A sender registers its name once, at startup, but logd's table can lose it: a
restarted logd serves a fresh table ([`handover-protocol.md`](handover-protocol.md),
the restart paragraph), and a name the handover does not deliver never reaches it
([`handover-protocol.md`](handover-protocol.md) § Failure modes). The sender
therefore keeps its name and states that it has one, and logd asks for it again:

- **Sender.** `shared/log` keeps the first `SLOT_NAME_MAX` (48) bytes of the name
  a process registers on its own log cap (`std::os::seraph::log::register_name`)
  and sets `SENDER_NAMED` (bit 30 of the label) on every `STREAM_BYTES` and
  `STREAM_RECORD` it sends on that cap from then on.
- **logd.** A `STREAM_BYTES` or `STREAM_RECORD` that carries `SENDER_NAMED`, from a
  badge whose live slot holds no name, or that has no live slot and is not among the
  recent evictions (§ Wait-set), is answered `NAME_UNKNOWN` (2), and logd consumes
  none of it: no byte joins the partial line, nothing is rendered or retained. A
  record that does not decode is answered `RECORD_REJECTED` first, and an evicted
  sender's message is dropped and answered as without the bit (§ Wait-set). logd
  never answers `NAME_UNKNOWN` to a message without the bit.
- **Recovery.** On `NAME_UNKNOWN` the sender sends `STREAM_REGISTER_NAME` with its
  kept name, then the refused message once more with the bit clear, which logd
  accepts whatever its table holds. The message is refused at most once, so it costs
  at most three calls, the two after the first only when logd answered, all within
  the sender's one bound on a message ([shared/log](../../../shared/log/README.md) § Bounds), and it
  is rendered under the name the registration restored. A registration that fails
  leaves that one message rendered as `[?]`; the sender's next message is refused
  and tries again.

Every line of a named sender, its first after a logd restart included, is thus
rendered under its name. A sender that sends nothing after the restart has no slot
in the new table until it does, so its death writes no `reclaim:` line
(§ Death-notification cascade); a sender whose registration after a refusal failed
has a slot without a name until its next message, and a `reclaim:` line for it
reads `name=?`. A restarted logd numbers the names registered again in its own table, from 1.
init-logd, the first receiver, ignores
the bit and answers no message `NAME_UNKNOWN`.
A sender that registered no name, or that calls the wire helpers with another
cap, sends no bit and is never refused.

### `log_labels::HANDOVER_PULL` (13)

One-shot init-logd → real-logd state transfer. Documented in
[`handover-protocol.md`](handover-protocol.md). real-logd is the caller,
not a handler: its request gate has no row for this label, and refuses it as
unknown. init-logd alone serves the label, on its handover endpoint, by that
endpoint's table (`ipc::init_log::HANDOVER_TABLE`).

### `log_labels::GET_LOG_CAP` (12) — legacy

Legacy discovery label. Reserved in the label table for backward
compatibility but no caller in the current codebase issues it
(every spawn receives a pre-installed badged SEND cap in
`ProcessInfo.log_send_cap`, per
[`docs/process-lifecycle.md`](../../../docs/process-lifecycle.md) § ProcessInfo / InitInfo
Handover Discipline). Neither logd's request gate nor init-logd's has a row for
it, so each refuses it as unknown, with no capability in the reply.

## History

The stored form `log_labels::QUERY_HISTORY` reads (§ Queries). Each entry of logd's history
([`lib.rs`](../slot-table/src/lib.rs) `HistoryEntry`, kept by its `seq` in `History`) holds:

| Field | Content |
|---|---|
| `seq` | logd-wide arrival sequence: one counter across every slot, taken when the entry is retained, so a larger `seq` is a later entry whatever its sender; entries installed from the handover take theirs in install order, oldest first |
| `badge` | the sender's badge |
| `us` | the stamp, microseconds since boot. A sender's line is stamped with its receipt time less the age the sender's label carried (§ `stream_labels::STREAM_BYTES`), so at most `AGE_MAX_US` before the receipt and never after it; a kernel line with its own time ([sinks.md](sinks.md) § The kernel's lines); an `ORIGIN_PREVIOUS` entry carries the previous boot's clock (§ `log_labels::QUERY_HISTORY`). Stamps need not rise with `seq` ([sinks.md](sinks.md) § The record) |
| `level` | an `ipc::stream_labels::LEVEL_*` code (§ Levels) |
| `kind` | `Text`, a `STREAM_BYTES` line, or `Record`, a `STREAM_RECORD` record with its field table |
| `bytes` | a text line's bytes without its newline (at most `LINE_BUF_SIZE`, 256), or a record's payload as it arrived (at most `RECORD_MAX_BYTES`, 480) |
| `owner` | the owner the entry is retained under (`logd_codec::origin::OwnerKey`): the origin class and the owner of its slot, fixed when the entry is retained, so it outlasts its session's origin. A slot of the system's origin, the kernel's, logd's own and every slot the handover installs among them, is the system's (`sys`); a slot of a session's origin takes its session's class (interactive or server) and owner id; an `ORIGIN_PREVIOUS` entry takes the class and owner its persistent store record carries, or no origin (`-`) when the record carries none ([sinks.md](sinks.md) § The ring) |
| `session` | the session reference of its slot when retained (§ `log_labels::QUERY_SLOTS` (16)): 0 for the system's origin and for an entry of no origin; an `ORIGIN_PREVIOUS` entry of a session's class takes its previous origin's (§ `log_labels::QUERY_ORIGIN` (22)) |

A `Record` entry's field table is a span (start and length into `bytes`) for
its message and a key span and a value span for each field, in the sender's
order, so a reader selects by a key's value without parsing text. init-logd's
ring (`logd_codec::history`) stores the same level, kind, and bytes per entry,
with the sender's badge, and the handover carries each entry in a `LINE` or
`RECORD` chunk ([`handover-protocol.md`](handover-protocol.md)); logd builds
a record's field table again when it installs the chunk.

The history is also the journal the sinks write from (§ Output sinks). It holds every live and
retired slot's entries within a byte bound fixed when logd starts: the machine's RAM over 2048
(`RAM_PER_HISTORY_BYTE`), within `HISTORY_BYTES_MIN` (256 KiB) and `HISTORY_BYTES_MAX` (2 MiB), the
RAM read from memmgr's `QUERY_POOL_STATUS` and the floor when memmgr does not answer
(`Bounds::for_ram`). Each entry is charged its bytes, its field table, and its key and value in the
history map, and counted by its `owner`, and within an owner by its `session`. Retaining an entry
past the bound drops entries until the new one fits, each chosen from one order of the sessions
(`History::victim`):

1. the owners, by the bytes their entries are charged, most first, the system's counted at its
   bytes less its reserve, a quarter of the bound (`SYSTEM_RESERVED_DIVISOR`), any other owner
   taken before the system's at equal bytes, and among the others the owner of the newest entry
   first;
2. within each owner, its sessions by the bytes their entries are charged, most first, the lower
   reference at equal bytes; a previous boot's entries of the owner form one session of it, under
   its previous origin's reference;
3. the entry dropped is the oldest entry no `hold` sink (serial by default) shows and has not
   written of the first session in that order holding one, so an entry a `hold` sink still owes
   goes only once none other is left ([sinks.md](sinks.md) § Pace); when a `hold` sink keeps every
   entry, it is the oldest entry of the first session's badge with the most entries.

An owner that fills the history so drops its own entries, those of its busiest session first, and
never another owner's while it holds more, unless a `hold` sink still owes every entry it holds; the
system's entries are dropped so only while the system holds more than its reserve, and more past it
than any session's owner holds, or while a `hold` sink still owes every entry of the owners ranked
before it, so a session logging without pause cannot push the system's diagnostics out while the
`hold` sinks keep pace. A slot keeps at most its last entries, one for each
`HISTORY_BYTES_PER_SLOT_ENTRY` (8 KiB) of the byte bound and at least `PER_SLOT_HISTORY_MIN` (82,
`crash_report::MAX_LINES`), a further entry dropping its own oldest entry no `hold` sink shows and
has not written, else its oldest, so one sender logging without pause does not push a quieter or a
dead sender's last lines out alone, and a sender's lines below every `hold` sink's level, which no
window paces, do not push out its own lines a sink has still to write. The kernel's slot and logd's
own are the exception: no window paces them (§ Hold window), so a further entry of theirs drops
their oldest entry no `hold` sink shows and has not written, and keeps the others, which the byte
bound alone then limits. The per-slot bound is never below the longest crash block
([services/crashd/docs/block-format.md](../../crashd/docs/block-format.md)), so a block is held
whole, within the byte bound, in the crash report's slot (§ Crash reports) and in crashd's own,
where the lines after a decline go and which logd cannot tell from another sender's. An entry
dropped before a sink reached it is counted as that sink's drop. The bound holds whatever the number
of senders, so a logd restarted while memory is critical, to which every live sender is new, holds
no more history than any other ([README](../README.md) § Role, Reserve service).

### Retired slots

An evicted slot (§ Death-notification cascade, § Death-queue resync) leaves the badge table and
joins logd's retired slots, a set of at most `RETIRED_SLOTS` (64)
([`lib.rs`](../slot-table/src/lib.rs)). Retiring one into a full set drops another, with its
entries, of the owner that holds the most of them, the slot just retired counted: the system's count
is taken less a reserve of a quarter of the set, and at equal counts any other owner gives way
before the system, and the retired slot's owner before another. So a session whose processes end one
after another drops its own retired slots, not the system's or another owner's. Of that owner's
slots it drops the oldest with no entry a `hold` sink shows and has not written, else its oldest,
whose unwritten entries count as that sink's drops ([sinks.md](sinks.md) § Drops). A retired slot
keeps its badge, its display name, its entries, and how it was evicted: by a death, with the death
entry's exit reason, or by a resync. A badge retired again replaces its older retired slot and its
entries, so a badge appears at most once among them. procmgr may hand a dead process's badge to a
new one, so a live slot and a retired slot can share a badge, unless the badge is among logd's most
recent evictions (§ Wait-set).

## Queries

Four labels read the badge table, the retired slots, the session origins, the slots' app identities
and the history. They are served only on a client badge carrying `log_labels::LOG_QUERY_AUTHORITY`
or `log_labels::LOG_FOLLOW_AUTHORITY` (§ Badge kinds): svcmgr mints a `SEND|GRANT` on the master log
endpoint with each badge from its master-log source and publishes them seed-only as `logd.query` and
`logd.follow` ([`.svc` Service Definitions](../../svcmgr/docs/service-definitions.md) § `seed`), so
only a recipe that seeds a name holds it. The two differ only in the pool a subscription on them
draws from (§ Subscriptions). No sender's badge carries a right: a process badge procmgr draws is 48
bits of identity, below every rights bit ([`log_badges`](../../../shared/ipc/src/log_badges.rs)),
and `LOG_BADGE_INIT` and `LOG_BADGE_PROCMGR` carry none. The request gate refuses a query on any
other badge.

The owner thread answers a query, a subscription (§ Subscriptions) and a sink
control request (§ Sink control) from the table, the history and the sinks' state
it owns, as it serves the stream labels (§ Owner thread), and calls no other
service to answer it, so none of them waits on another service (§ Death-queue
resync gives the wait a call to procmgr would risk). The wire format is
defined in `ipc::log_query` and `ipc::log_control`.
The reply's label carries the status in bits 0-15, the reply's entry count in
bits 16-31, and in bit 32 whether more entries follow this page, but on a request the gate refuses
(§ Request gate), whose reply `ipc::log_query` reads as the status `QUERY_NOT_ADMITTED`:

| Status | Value | Meaning |
|---|---|---|
| `QUERY_OK` | 0 | the page follows |
| `QUERY_DENIED` | 1 | the request arrived on the endpoint of a session logd no longer serves (§ Session readers, § Crash reports) |
| `QUERY_INVALID` | 3 | a request word holds a value the label does not define, or a `LOG_SUBSCRIBE` carries no signal logd can use |
| `QUERY_STALE` | 4 | an ascending walk names another logd instance's epoch (§ Subscriptions), a `QUERY_ORIGIN` names an origin logd no longer keeps, a `QUERY_SLOT_IDENTITY` names a serial no live or retired slot holds, or init-logd answered, before the handover |
| `QUERY_FULL` | 5 | the subscription pool the badge draws from is full |
| `QUERY_NO_SINK` | 6 | `SINK_SET` names no sink logd has |

`logd.query` and `logd.follow` carry `GRANT`, so any holder can move logd any
capability with any label. The request gate deletes every capability of a request
it refuses, and the owner those of a request it serves but refuses, so logd keeps none but an
accepted subscription's signal and an opened session's receive side, and no sender
can fill its capability space.

A refused query's reply carries no entries. A page is a snapshot of the moment
logd answers it; a caller walks the pages by resuming after the last entry it
read, so an entry added or dropped between two pages shifts no other entry's
place. A walk of several pages is not a snapshot, and a client assumes only
this across its pages:

- `QUERY_SLOTS` reads each (badge, state) pair at most once, each page above
  the last pair read. A slot retired between two pages is read twice, live and
  then retired, only when the earlier page ended at its badge below its new
  retired entry: on its live entry, or, when a resync retires it, on the
  death-retired entry of an earlier holder of the badge, which the retire
  replaces, so the walk reads two retired entries for that badge. Otherwise a
  slot retired after the walk has passed its badge is read once, as live, and
  one retired before the walk reaches its badge once, as retired. A slot
  created below the walk's cursor, or a retired slot dropped before the walk
  reaches it, is missed.
- `QUERY_HISTORY` reads each entry at most once, since `seq` is unique and the
  walk moves one way only; a retire keeps an entry's `seq`. Newest first, an
  entry retained after the walk began is newer than every entry it read and is
  missed, as is one the history drops before the walk reaches it. Oldest first,
  an entry retained after the walk began is read when the walk reaches it, and
  one the history drops before the walk reaches it is missed, which an
  unfiltered walk sees as a gap in `seq`, since `seq` is dense.

A client that needs one consistent view walks again once the state it waits
for is reached.

init-logd, which holds the endpoint's RECV until the handover, serves no query:
it refuses an authorised one `QUERY_STALE`, as an instance the caller does not
follow ([handover-protocol.md](handover-protocol.md) § Answers before the
release). A caller that runs before logd has taken the endpoint asks again.

### `log_labels::QUERY_SLOTS` (16)

The badge table and the retired slots, in ascending order of badge and then
state, so a live slot comes before a retired one with the same badge, and then
the previous slots, which hold the entries installed from the previous boot's
persistent store ([sinks.md](sinks.md) § Persistent store), in ascending order
of slot serial: their badges are the previous boot's, and several can share
one. A previous slot is listed while it holds an entry.

| Request word | Content |
|---|---|
| `data[0]` | 0 to start the walk, 1 to resume after the entry in `data[1]` and `data[2]`; any other value: `QUERY_INVALID` |
| `data[1]` | the badge of the last entry read; for a previous slot (`data[2]` = `SLOT_PREVIOUS`), its slot serial |
| `data[2]` | the state of the last entry read |

The reply carries up to `SLOTS_PAGE` (5) entries of `SLOT_ENTRY_WORDS` (11) data
words each, from `data[0]`:

| Word | Content |
|---|---|
| 0 | badge: the sender's badge; for a sender on a session's endpoint, the badge's identity, its process badge, whatever the kind, but a crash report's whole badge (§ Session endpoints, § Crash reports) |
| 1 | state in bits 0-7 (`SLOT_LIVE` 0, `SLOT_EVICTED_DEATH` 1, `SLOT_EVICTED_RESYNC` 2, `SLOT_PREVIOUS` 3), the name's length in bits 8-15, in bit 16 whether the slot is a service of its session (its badge of the session-service kind), in bit 17 whether it is a previous slot of no origin (`unowned`: its entries came from a persistent store record that carries none, [sinks.md](sinks.md) § The ring), in bit 18 whether it is a crash report's slot (`crash_report`: its badge of the crash-report kind, § Crash reports), bits 19-31 0, and in bits 32-63 the instance number of the name: 1 for the first instance, `n` for the n-th, which the console shows as `name#n` ([sinks.md](sinks.md) § Display names), 0 for a slot that registered none |
| 2 | exit reason of the death that evicted the slot; 0 for any other state |
| 3-8 | the display name, `MAX_NAME_LEN` (48) bytes little-endian, zero-padded; empty for a slot that registered none |
| 9 | the slot serial: logd numbers each slot it creates from 1, never reusing a number within an instance, and a history entry names its slot by it |
| 10 | in bits 0-31 the name generation: the changes of the slot's name and its instance number, a count from 0 that stops at `u32::MAX`, where the slot keeps its last name; in bits 32-63 the session reference of the slot's origin, which `QUERY_ORIGIN` reads: from 1, one per session logd opened and one per owner of a session's class among the previous slots (their previous origin), never reused within an instance; 0 for the system's origin and for a previous slot of the system's or of no origin ([sinks.md](sinks.md) § Session origin) |

### `log_labels::QUERY_HISTORY` (17)

History entries, newest first or oldest first: those of every live and retired
slot, or of one badge (its live slot and its retired slot), at every level or at
a level and the more severe.

| Request word | Content |
|---|---|
| `data[0]` | bit 0: one badge's entries only; bit 1: newest first, resume before the `seq` in `data[2]`; bit 2: oldest first, from the `seq` in `data[2]`, that entry included; bit 3: only entries at the level in `data[3]` or more severe; bits 1 and 2 both set, or any other bit set: `QUERY_INVALID` |
| `data[1]` | the badge, with bit 0 of `data[0]` |
| `data[2]` | with bit 1, the `seq` of the last entry read; with bit 2, the first `seq` to read (0: from the oldest), which a reader sets to the `seq` after the last one it read |
| `data[3]` | with bit 3, the least severe level returned, an `ipc::stream_labels::LEVEL_*` code; past 7: `QUERY_INVALID` |
| `data[4]` | with bit 2, the instance epoch the reader follows (§ Subscriptions): another instance's is refused `QUERY_STALE`, and 0 asks no check |

With neither bit 1 nor bit 2 the walk starts at the newest entry. The badge of bit 0 never
matches a `previous` entry: that entry's badge is the previous boot's, which can name another
sender in this one. A filtered walk
serves an interactive reader, which counts no gap; a reader that counts the
entries it missed walks unfiltered.

The reply carries as many whole entries as fit its 64 data words, from
`data[0]`, each word-aligned:

| Words | Content |
|---|---|
| 0 | `seq` (§ History) |
| 1 | `us` |
| 2 | the slot serial of the sender's slot (§ `log_labels::QUERY_SLOTS` (16)), whose row carries its badge |
| 3 | level in bits 0-7 (`ipc::stream_labels::LEVEL_*`), kind in bits 8-11 (`ENTRY_TEXT` 0, `ENTRY_RECORD` 1), origin in bits 12-15 (`ORIGIN_LIVE` 0, retained by this logd instance; `ORIGIN_RELAYED` 1, installed from init-logd's handover; `ORIGIN_PREVIOUS` 2, installed from the previous boot's persistent store, its `us` that boot's clock), the byte length in bits 16-31, the slot's name generation when the entry was retained in bits 32-63 |
| 4 on | the entry's bytes (§ History), zero-padded to a word |

Every entry fits one reply: the longest, a `RECORD_MAX_BYTES` (480) record,
takes 4 + 60 words. A record's bytes are its `STREAM_RECORD` payload, which
`ipc::log_record::Record::decode` reads back to its message and fields.

### `log_labels::QUERY_ORIGIN` (22)

The session origin a `QUERY_SLOTS` entry's session reference names ([sinks.md](sinks.md) § Session
origin). logd keeps an origin while its session is open and, after its end, while a live or retired
slot of it remains. A previous slot of a session's class names a previous origin instead: the class
and owner its entries were retained under in the previous boot, which logd makes, ended, when it
installs the first entry of that owner from the persistent store, and keeps with its previous slots
(`SlotTable::previous_origin`). A previous origin has no session: it carries no id and no profile
name.

| Request word | Content |
|---|---|
| `data[0]` | the session reference, 1 to `u32::MAX`; 0, the system's origin, or a larger value: `QUERY_INVALID` |

The reply is `QUERY_OK` with one entry, or `QUERY_STALE` for a reference logd keeps no origin of:

| Word | Content |
|---|---|
| 0 | the class in bits 0-7 (0 interactive, 1 server), the profile name's length in bits 8-15, in bit 16 whether the session ended, in bit 17 whether the origin is a previous origin, with bit 16 set, a length of 0, and word 3 0; bits 18-63 0 |
| 1-2 | the owner's id, 16 bytes little-endian |
| 3 | logd's id of the session, as `OPEN_SESSION` replied it; 0 for a previous origin |
| 4 on | the profile name, up to `PROFILE_NAME_MAX` (64) bytes, zero-padded to a word; none for a previous origin |

### `log_labels::QUERY_SLOT_IDENTITY` (23)

The app identity of a live or retired slot, named by the slot serial its `QUERY_SLOTS` entry carries
([sinks.md](sinks.md) § Sender identity). It is served on the badges `QUERY_SLOTS` is and under the
same scope: a session's reader is answered `QUERY_STALE` for a slot its read scope does not show (§
Session readers), any other client for no slot logd holds. The owner answers from the slot, and
queues the slot's ask when the queue was full when the slot was made and has room now, answering it
pending; it calls no other service.

| Request word | Content |
|---|---|
| `data[0]` | the slot serial; 0, which no slot has: `QUERY_INVALID` |

The reply is `QUERY_OK` with one entry, or `QUERY_STALE` for a serial no live or retired slot the
caller's scope shows holds, a previous slot's among them:

| Word | Content |
|---|---|
| 0 | the state in bits 0-7: `SLOT_IDENTITY_PENDING` (0), logd is asking procmgr; `SLOT_IDENTITY_UNKNOWN` (1), no answer names the slot; `SLOT_IDENTITY_NONE` (2), the sender was not created from an app or is no process; `SLOT_IDENTITY_RECORDED` (3), the identity follows. For a recorded identity, procmgr's identity flags in bits 8-15 (`procmgr_labels::IDENTITY_FLAGS`, `IDENTITY_RECORDED` among them) |
| 1-5 | recorded only: the scope the sender's tree gave the app's root and the root's label (`procmgr_labels::RootScope`, `ROOT_SCOPE_WORDS` (5) words) |
| 6 on | recorded only: the app's identifier and the entry's name, each a name block (a length word, then its bytes zero-padded to a word), at most `CREATE_APP_IDENTIFIER_MAX` (255) and `CREATE_APP_ENTRY_MAX` (64) bytes |

An entry other than recorded is the one word. The pin and the seal hash procmgr records are not
carried: a reader tells apps apart by identifier and scope, and the reply stays within one message.

## Subscriptions

### `log_labels::LOG_SUBSCRIBE` (19)

A subscriber is signalled each time logd retains an entry, and reads the new
entries itself with an oldest-first `QUERY_HISTORY` walk from the `seq` after
the last one it read. The request moves one capability to logd:

| Request | Content |
|---|---|
| capability 0 | the signal: a capability, with the notify right, to a Notification of the subscriber's |

The subscriber moves a copy and keeps its own capability to the Notification.
Every holder of a name shares its one badge, so a subscriber is not told apart
by its badge, and the death cascade cannot end its subscription; the token the
reply carries ends it (below).

logd serves it on a badge with `LOG_QUERY_AUTHORITY` or `LOG_FOLLOW_AUTHORITY`,
and on a session's reader badge (§ Session readers), and answers
`QUERY_INVALID` for a request with no capability or a signal that is
not a Notification or lacks the notify right, and `QUERY_FULL` when the badge's
pool has no free subscription or a session's readers hold their quota. A refused request
leaves logd holding none of its capabilities. Subscriptions come from three pools, kept apart
by the badge of the SEND the request arrives on, each a
[docs/limits.md](../../../docs/limits.md) row:

| Pool | Badge | Subscriptions |
|---|---|---|
| whole-history followers | `LOG_QUERY_AUTHORITY` (`logd.query`) | `SUBSCRIBERS_MAX` (8), indices 0 to 7 |
| external sinks | `LOG_FOLLOW_AUTHORITY` (`logd.follow`), which only a recipe seeds | `SINK_SUBSCRIBERS_MAX` (4), indices 8 to 11 |
| session readers | `log_labels::READER_BADGE` on a session's endpoint (`logd.read`) | `READER_SUBSCRIBERS_MAX` (2048), indices 12 on, of which one session holds at most `SESSION_SUBSCRIBERS_QUOTA` (2) |

so whole-history followers cannot take an external sink's place, and no session's readers take
another pool's, nor more than their session's quota of their own: a reader past its quota is
refused `QUERY_FULL`. Every holder of `logd.query`, and every holder of `logd.follow`, carries
that name's one badge, so its pool is its holder's quota; both are made at start. The session
readers' pool holds every open session's quota (`SESSION_SUBSCRIBERS_QUOTA` × `LOG_SESSIONS_MAX`)
and starts empty: it grows by chunks, the first of 16 indices and each later one doubling it, when
a reader within its quota finds no free index, and a chunk stays for logd's life
([sinks.md](sinks.md) § Subscriptions). A session's subscriptions end with it (§ Session
readers). The `QUERY_OK` reply carries no entries, and one capability:

| Reply | Content |
|---|---|
| capability 0 | the token: a capability, with no rights, to the subscription index's Notification, which logd made with the index's pool and nobody signals or waits on; deleting it ends the subscription (below) |
| `data[0]` | the subscription's index |
| `data[1]` | the instance epoch: the monotonic time, in microseconds since boot, this logd started; never 0, and no other instance shares it |
| `data[2]` | the `seq` of the oldest entry the history holds, or `data[3]` when it holds none |
| `data[3]` | the `seq` the next entry retained takes |

logd's owner signals every subscriber's Notification, bit 0, after it retains
an entry; a session reader's only when its session's read scope shows an entry
retained since the owner last signalled, so an entry hidden from a reader wakes
it no more than it shows it (§ Session readers). The signals coalesce: a subscriber reads
everything after its cursor on each wake. A `STREAM_BYTES` message that
completes no line retains no entry and signals no one.

**The subscriber's end.** logd makes one token Notification per subscription
index with the index's pool, the `logd.query` and `logd.follow` pools' at start
and a session readers' chunk's when the session thread makes the chunk, so the
owner makes no object to answer, and keeps its own capability to each. For a
subscription it derives the subscriber's copy, then
binds a sole-reference observer
(`SYS_CAP_BIND_SOLE_REFERENCE`,
[core/kernel/docs/capability-internals.md](../../../core/kernel/docs/capability-internals.md)
§ Sole-Reference Observers) on its own, posting to an event queue of logd's
that its main thread's wait set holds (§ Wait-set), the correlator naming the
subscription's index and a generation the index counts. When the subscriber
deletes its token, or dies and its capabilities go, the token falls to logd's
one reference: the kernel posts on the deleting CPU's next drain, at the latest
after its next timer tick, and logd's main thread wakes, ends the subscription,
deletes its signal and frees the index, whose token the next subscription there
takes; the index of an ended session's reader is free once logd's revoke of the
token's copies has ended too (§ Session readers). Until then the subscription
counts against its pool and its session's quota, so a subscription asked for at
once may be refused `QUERY_FULL`; a subscriber that kept its own
capability to the signal sees the end when that capability is the Notification's one reference
(`SYS_CAP_INFO`'s `CAP_INFO_SOLE_REFERENCE`). A subscriber ends its subscription by deleting its
token, and a reply that does not reach it deletes the copy and ends the subscription the same way.
logd makes the token, rather than taking one from the subscriber, so no other
reference to it exists: a capability a subscriber moved could share its object
with the signal or with another subscription's token, which would hold logd at
two references and the subscription past its subscriber. The token, not the
signal's Notification, is observed because a wait on the Notification is a
reference the kernel counts, so the Notification does not fall to one reference
while its subscriber waits on it.

**logd's end.** The subscriber can bind a sole-reference observer of its own on
its token: when logd dies, or ends the subscription, the token falls to the
subscriber's reference, and the post tells the subscriber to subscribe again.
The epoch then tells it whether the instance changed, and the `seq` numbering
with it. An oldest-first `QUERY_HISTORY` walk carrying the epoch it subscribed
on is refused `QUERY_STALE` by another instance, so a reader that follows by
`seq` cannot read a new instance's entries as the old one's.

A follower thus wakes only for entries and for those two ends: idle, it makes
no call and takes no wake-up, and neither side polls.

## Sink control

Two labels read and change logd's device sinks (§ Output sinks) and their
settings ([sinks.md](sinks.md) § Settings). They are served only on a badge
carrying `log_labels::LOG_CONTROL_AUTHORITY` (§ Badge kinds), a right svcmgr
mints on a SEND, without `GRANT`, from its master-log source and publishes
seed-only as `logd.control`. The wire format is defined in `ipc::log_control`.

### `log_labels::SINK_LIST` (20)

One sink per request, by its index from 0, in `data[0]`. The reply carries one entry, with bit 32 of
its label set when another sink follows, or none past the last sink:

| Reply word | Content |
|---|---|
| 0 | the state in bits 0-7 (`SINK_SERVED` 0, its driver resolved and answering; `SINK_UNSERVED` 1, no driver of its class resolved; `SINK_STALLED` 2, its current write older than the stall bound), the name's length in bits 8-15, the settings' length in bits 16-31 |
| 1 | the cursor: the `seq` of the next entry the sink considers |
| 2 | the entries the sink owed and dropped since logd started |
| 3 on | the name (`serial`, `framebuffer`, `pstore`), at most `SINK_NAME_MAX` (16) bytes, zero-padded to a word, then the settings in the recipe's syntax, every key the sink takes with its value (all of them for serial and the framebuffer, `level` and `relayed` for pstore), at most `SETTINGS_TEXT_MAX` (256) bytes |

### `log_labels::SINK_SET` (21)

| Request word | Content |
|---|---|
| `data[0]` | the name's length in bits 0-15, the settings string's length in bits 16-31; bits 32-63 0 |
| `data[1]` on | the sink's name, zero-padded to a word, then the settings string |

The string is a list of `key=value` items in the recipe's syntax, applied over
the sink's current settings by the parser that reads the recipe, so a key it
does not name keeps its value. A name no sink has is refused `QUERY_NO_SINK`; a
string that is not UTF-8 or does not parse is refused `QUERY_INVALID` and
changes nothing. A string that parses becomes the sink's settings at once: the
writers and the kernel log reader are woken, since the sink
may now show or hold differently, and logd records the change in its own
notice line, `<sink>: settings set to <string>`, which the sinks show as any
other entry.

## Session minter

A session minter opens a log endpoint for each session with logd. logd serves its two labels on the
master endpoint, on a badge of the session-minter kind (§ Badge kinds) whose identity names a
minter: 0 sessiond, 1 svctest's test minter; another identity is refused `SESSION_UNAUTHORIZED` (4).
A minter's sessions are its own: no minter ends another's. The wire format is `ipc::log_labels`'s
`minter_message` and `decode_minter`. The reply's label is the status, `SESSION_OK` (0) on success.
Before the handover init-logd answers both labels `SESSION_NOT_SERVED` (5), on which the minter asks
again ([`handover-protocol.md`](handover-protocol.md) § Answers before the release).

- **`OPEN_SESSION` (24).** `caps[0]`, its one capability, the endpoint's receive side; `data[0]` the
  class (0 interactive, 1 server) in bits 0-7 and the profile name's length in bits 8-15, the
  session's read scope in bits 16, 17 and 24-31 (below), `data[1]` and `data[2]` the owner's id, the
  profile name from `data[3]`, of sessiond's name form and at most `PROFILE_NAME_MAX` (64) bytes,
  and the read scope's owners from `data[11]`, two words each. The read scope (`log_labels::Scope`,
  § Session readers) shows the system's origin's entries when bit 16 is set, every entry when bit 17
  is, and the entries of the owners whose count, at most `LOG_SCOPE_OWNERS_MAX` (8), bits 24-31
  hold. logd joins the receive side to its session wait set and serves the endpoint from then on
  (§ Session endpoints), and replies `data[0]` the session's id (`SessionId`: slot in bits 0-15,
  generation in bits 16-47). Refused `SESSION_INVALID` (1) for no cap, a cap that is not an
  endpoint's receive side, a malformed word, a bit of `data[0]` it does not define, or more owners
  than eight or than the request's words carry, `SESSION_FULL` (2) while logd serves
  `LOG_SESSIONS_MAX` (1024) sessions, the most its session wait set holds, and `SESSION_NO_MEMORY`
  (3) when the receive side does not join it; a refused request's caps are deleted. logd mints
  nothing on the endpoint, so it is handed no SEND, and its memory for the session is its own,
  charged to no node of the session: `LOG_SESSIONS_MAX` bounds the records
  and `LOG_SCOPE_OWNERS_MAX` the scope each holds ([docs/limits.md](../../../docs/limits.md) § init
  and logd).
- **`RESET_SESSIONS` (25).** No word and no cap. Ends every session of the calling minter, as
  `END_SESSION` ends one but without its drain, and replies `data[0]` the sessions ended: a
  restarted minter's first request, since the sessions an earlier instance opened are not its own.
  To sessiond's minter the reply carries `caps[0]`, a receive copy of logd's end queue: an
  `EventQueue` of one entry that logd registers on itself with procmgr at its start
  (`REGISTER_END_QUEUE`), to which procmgr posts once when logd ends. sessiond waits on it, and on
  its post sends `RESET_SESSIONS` to the next logd and opens each of its sessions again there
  ([services/sessiond/README.md](../../sessiond/README.md) § Session log endpoints), so the
  sessions' endpoints, which sessiond holds, are served across a restart of logd, and the lines
  queued on them while no logd ran are served by the next, apart from those of the session whose
  `END_SESSION` was in flight.

The session's minter keeps the endpoint's original and the parent of every SEND on it; logd's
receive side descends from the original, so the parent's revoke at the session's end ends every
process's capability on the endpoint and leaves logd's.

## Session endpoints

logd serves the sessions' endpoints on one session thread, which waits on a `WaitSet` of up to
`LOG_SESSIONS_MAX` members, one per session's receive side, made at logd's start and again when the
owner ended it (below). The thread checks each message against the request gate's
`log_labels::SESSION_TABLE`:

| Label | Served on |
|---|---|
| `STREAM_BYTES`, `STREAM_RECORD`, `STREAM_REGISTER_NAME` | a client badge with no rights, which procmgr mints for each of the session's processes, a badge of the session-service kind, which it mints for the session's view service, or a crash report's badge, which it mints for a holder of the debug authority (§ Crash reports) |
| `CRASH_ORIGIN` (27) | a crash report's badge (§ Crash reports) |
| `END_SESSION` (26) | `log_labels::END_BADGE`, the session-minter kind over identity 0, which the minter mints on the endpoint's original |
| `QUERY_SLOTS`, `QUERY_HISTORY`, `QUERY_ORIGIN`, `QUERY_SLOT_IDENTITY`, `LOG_SUBSCRIBE` | `log_labels::READER_BADGE`, the session-reader kind over identity 0, which the minter mints on the session's `SEND|GRANT` parent (§ Session readers) |

A refused message is answered with the gate's refusal and its caps deleted. The thread hands each
admitted stream message to the owner, which alone holds logd's state, by a call with a lent buffer
(`internal::SESSION_LINE`, § Owner thread), and the owner serves it as a sender of the session's
origin under the badge's identity, a crash report's under its whole badge, exactly as it serves the
master endpoint's stream labels: the
window, the name refusal (`NAME_REFUSED`) and the history are the same. The thread replies to the
sender with the owner's answer. A message of a session that ended meanwhile is dropped and answered
as an evicted sender's (§ Wait-set).

`END_SESSION` takes no word and no cap. The minter sends it after it revoked the parent of the
session's SENDs, or began a revoke that takes more than one call
([services/sessiond/README.md](../../sessiond/README.md) § Ends), and ended the session's processes,
so by the endpoint's order every line queued before it has been served: the owner then takes the
receive side out of the wait set, deletes the session's caps, and replies `SESSION_OK`; the origin
stays while a live or retired slot of it remains (`QUERY_ORIGIN`). A SEND the minter's revoke has
not reached yet is dead once the minter has deleted its own receive side too. A cap whose receive
side the session thread may still be waiting on is deleted only once the thread has left it: the
thread names the slot it serves, and the owner, which clears the slot's receive side first, defers
the delete of the one the thread is at to its next call.

A minter ends each session it opened with `END_SESSION` or `RESET_SESSIONS`. Revoking the receive
side ends no session by itself: the session holds its place among the `LOG_SESSIONS_MAX`, its origin
not ended, until logd meets the loss. It does when a call queued on the endpoint has the wait set
report it, whose receive then fails with `InvalidCapability`, and the thread has the owner end the
session without that drain; when the set is made again; or at the minter's own end. Neither thread
can take such a receive side out of the wait set, which would report the endpoint for as long as a
call is queued on it. So when a removal fails the owner deletes the set, which takes every member
out and wakes the thread, and the thread makes the next set and lends it to the owner
(`internal::SESSION_RENEW`), which adds each open session's receive side to it and ends a session
whose receive side cannot join. Meanwhile an `OPEN_SESSION` is served, its receive side joining the
next set, and the calls queued on the other sessions' endpoints wait: the next set reports them. A
set the thread cannot make for want of memory it tries again after `RENEW_BACKOFF_MS` (100 ms). The
wait's other failures follow [docs/ipc-design.md](../../../docs/ipc-design.md) § Receive-Failure
Policy.

The revoke withdraws the session's SENDs, not the calls made on them before it. The kernel takes a
caller off an endpoint's send queue only when the endpoint's last receive side goes
([docs/ipc-design.md](../../../docs/ipc-design.md) § Endpoints), and logd keeps the receive side
until `END_SESSION`. So a stream message queued before the revoke keeps its place in the
endpoint's order and is served before `END_SESSION` as any other: answered `0`, `NAME_UNKNOWN`
or `NAME_REFUSED`, or refused `WINDOW_FULL` (§ Hold window) or, a crash report's whose process has
ended, `CRASH_REPORT_ENDED` (§ Crash reports), with nothing consumed, and its sender
receives the answer. A call on a revoked SEND fails at once in the kernel and never reaches logd,
so a line refused `WINDOW_FULL` and sent again after the revoke is not delivered, as no line sent
after the revoke is. logd so takes no line sent on a SEND after its revoke.

## Session readers

A session's processes read the log through its endpoint, not through `logd.query`: the minter
derives `log_labels::READER_BADGE`, the session-reader kind over identity 0, on the session's
`SEND|GRANT` parent, and sessiond hands that SEND to the session's view service as the named
capability `logd.read`, which the view service passes to each app whose grant names it
([services/sessiond/README.md](../../sessiond/README.md) § Session log endpoints).
It descends from the parent, so the parent's revoke at the session's end ends it with the
session's other SENDs.

logd answers a reader through the read scope the minter gave in `OPEN_SESSION`
(`log_labels::Scope`), which it keeps with the session and which only the minter sets. The
session is the one whose endpoint the request arrives on, so no reader names a scope or picks
another session's; a request of a session logd holds no scope for, or one that ended meanwhile,
is refused `QUERY_DENIED`. A scope shows an entry by the owner its sender's slot retains it
under: the system's origin, for every service and every sender outside a session, when the scope
shows the system; a session's owner when the scope names that owner; any entry when the scope
shows all. sessiond builds the scope from the profile's `log_scope` key
([services/sessiond/docs/configuration.md](../../sessiond/docs/configuration.md) § Image
profiles):

| `log_scope` | Read scope |
|---|---|
| `own` (the default) | the session's own owner |
| `own+system` | the session's own owner and the system's origin |
| `all` | every entry |
| `sessions <profile>...` | the owners of the named profiles, which include the session's own only when its profile is named |

The session thread hands each admitted reader request to the owner by a call with a lent buffer
(`internal::SESSION_READ`, § Owner thread), and the owner answers it with the request forms of
§ Queries and § Subscriptions, through the scope:

- `QUERY_SLOTS` lists only the slots, live and retired, whose owner the scope shows, and pages
  over them alone.
- `QUERY_HISTORY` carries only the entries the scope shows, in either order, and its cursor
  steps past hidden entries without naming them.
- `QUERY_ORIGIN` of a session reference whose owner the scope does not show, and
  `QUERY_SLOT_IDENTITY` of a slot it does not show, answer `QUERY_STALE`, as for one logd no
  longer holds, so a reader does not learn that a hidden session or sender exists.
- `LOG_SUBSCRIBE` draws from the session readers' pool (§ Subscriptions), at most
  `SESSION_SUBSCRIBERS_QUOTA` (2) of a session at a time, and its subscriber is signalled only
  for an entry the scope shows. When the pool has no free index for a reader within its quota,
  the owner answers the call `internal::READ_GROW` with the pool's next chunk, which the session
  thread makes (its token Notifications and its event queue, which joins the main thread's wait
  set, § Wait-set), lends the owner in `internal::GROWN`, and calls again, so the owner makes no
  object. A chunk that cannot be made refuses the request `QUERY_FULL`.
- A session's end ends its readers' subscriptions: after `END_SESSION`, and after
  `RESET_SESSIONS`, the token reaper (§ Owner thread) revokes the subscriber's copies of each token
  an ended session's reader holds, so the token falls to logd's reference and its binding's post
  ends the subscription (§ Subscriptions). Its index is free once the revoke has ended too. The
  reply to either request does not wait for that. The subscriber's own binding on the token
  posts too, as when logd ends a subscription ([sinks.md](sinks.md) § Subscriptions), and logd
  serves no request of its reader any more.

A reader badge serves no other label: the request gate refuses every label but those five on it, a
stream label with `WrongKind`, and the refused message makes no slot. A process or service badge
of the session serves none of the reader labels.

## Crash reports

A crash report is what a holder of a process's debug authority writes about the process, crashd's
crash block among them ([services/crashd/docs/block-format.md](../../crashd/docs/block-format.md)).
Its lines are kept under the process's own origin, so the readers that see the process's lines see
its crash report, and in a slot apart from the process's, so no line a process writes reads as its
crash report:

- **The sender.** procmgr's `CRASH_REPORTER`
  ([services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) § Label 63:
  `CRASH_REPORTER`) derives, on the process's log source (the session's endpoint for a process of
  a session, the master endpoint for any other), a `SEND` badged
  `log_labels::crash_report_badge(process badge)`: the crash-report kind (4) with no rights over
  the process badge's identity. A process holds only its badged `SEND`, from which no other badge
  is derived, so no process mints one. procmgr, svcmgr and a session endpoint's minter hold
  un-badged `SEND`s and are trusted not to mint the kind for another sender.
- **The slot.** logd keys the slot by the whole badge, on a session's endpoint too, where the
  process's slot is keyed by the identity, so the two never share a slot. logd names the slot
  `crash-report` (`log_labels::CRASH_REPORT_NAME`) when it makes it, numbered as any name's
  instances are ([sinks.md](sinks.md) § Display names), and the label carries the session's prefix
  as any slot of its origin does. No other slot shows under the name
  (§ `stream_labels::STREAM_REGISTER_NAME` (11)), a crash report keeps it whatever it registers, and
  logd never answers a crash report `NAME_UNKNOWN`, since its slot always holds the name.
  init-logd names and numbers the slot the same way, and the handover carries the number, so the
  label stays the same across it; a handover's other name for the badge installs nothing.
- **The flag.** `QUERY_SLOTS` marks the slot a crash report's (bit 18 of word 1, `crash_report`),
  and its word 0 is the whole badge. A reader that trusts a crash block trusts it only from a
  flagged slot: the block was written by a holder of the debug authority through procmgr, about the
  process the badge's identity names.
- **The history.** The slot keeps a whole crash block, as every slot does (§ History).
- **The eviction.** A death of the process evicts the crash report's slot with the process's, when
  it is live (§ Death-notification cascade), and a resync evicts it with its process (§ Death-queue
  resync). From then on logd refuses a `STREAM_BYTES` or `STREAM_RECORD` on the crash report's badge
  `CRASH_REPORT_ENDED` (5) and consumes nothing of it, where it answers any other evicted sender's
  as consumed (§ Wait-set): the crash report's sender outlives the process, so it logs that line and
  the rest of its block elsewhere ([crashd operation](../../crashd/docs/operation.md#per-fault) §
  Per Fault). A crash report whose first line comes after its process's death makes a slot that the
  next resync evicts, at the latest the one the slots made since the last call for (§ Death-queue
  resync).

### `log_labels::CRASH_ORIGIN` (27)

The origin a crash report's lines are kept under, asked on a crash report's badge alone, on either
endpoint: the system's on the master endpoint, the session's class and owner on a session's
endpoint. It tells the holder the owner whose readers see the crash report.

The request carries no data word and no cap. The reply is `QUERY_OK` with one entry:

| Word | Content |
|---|---|
| 0 | 0 for the system's origin; for a session's origin, 1 more than the class's code (1 interactive, 2 server) |
| 1-2 | the session's owner's id, 16 bytes little-endian; 0 for the system's origin |

The request gate of each endpoint refuses it on a badge of another kind, and a request of a session
that ended meanwhile is refused `QUERY_DENIED`. `ipc::log_query::crash_origin` reads the reply.

## Owner thread

logd serves the master log endpoint from one thread, the owner, which alone holds logd's state: the
badge table, the retired slots, the recently evicted badges (§ Wait-set), the history, each sink's
cursor and settings, the subscriptions (§ Subscriptions), the death drain's count, and the kernel
log's read cursor. It holds them with no lock. Every other thread of logd's reaches the state only
by a call to the owner on logd's own endpoint (`services/logd/src/internal.rs`), on a copy of the
SEND procmgr seeded logd with: the call carries logd's own process badge, which no other sender's
SEND carries, and the owner serves a message under that badge as one of these calls and any other as
a client's request, and checks each against its own gate table (`internal::TABLE`), which a client's
label has no row in. The owner receives on its own IPC buffer page and keeps
[IPC Design](../../../docs/ipc-design.md) § Multi-threaded servers: it drains the death queue
(§ Wait-set) before a client's request, serves the message, and replies with its next receive.

- **Why one owner.** A server thread that waits mid-request on a lock of its own process is woken
  at the tail of a CPU's fair queue, outside the bound a call to a service keeps
  ([core/kernel/docs/scheduler.md](../../../core/kernel/docs/scheduler.md) § Service Call
  Latency). The owner waits on nothing but its receive, the token reaper's queue's lock, the
  runtime heap's lock and the heap's memmgr calls (No call out, below), so a call to logd blocks
  only in IPC but for those. A
  pool of receive workers that share one state lock does not: measured with four such workers
  under the mixed load of svctest's `fair_load` phase (seven threads spinning and seven calling
  logd, 4 vCPUs, x86_64, three boots), the lock was taken 560k to 750k times a second, almost all
  by the workers, for about 0.4 µs each, a quarter of the wall time:

  | Thread | Holds/s | Hold time/s | Longest hold | Longest wait | Waits over 1 ms (3 s) |
  |---|---|---|---|---|---|
  | receive worker | 560k-750k | 226-264 ms | 15.2 ms | 363 ms | 215-246 |
  | serial writer | 260-480 | under 0.5 ms | 32 µs | 217 ms | 24-28 |
  | kernel log reader, main | under 250 | under 0.3 ms | 19 µs | 1.6 ms | under 2 |

  In each of the 830 worker waits over 1 ms, the hold released just before the waiter took the
  lock was under 1 ms: the long waits are the parked waiter's own wake at the tail while running
  workers took the lock again. Holds over 1 ms, a worker that lost its CPU holding the lock, were
  the smaller effect (47, the longest 15.2 ms). The probe's logd calls under that load took a
  median of 20 to 22 ms. Under the same load the owner receives a call within about 10 µs of its
  send and serves it in about 10 µs, and the median stays at 20 ms: the wait is the probe's own
  wake after the reply, which links a caller pinned off the owner's CPU at the tail of its CPU's
  fair queue. The lock serialises such a pool already, so one owner costs it only its parallel IPC
  copies.
- **No call out.** The owner's IPC on its endpoint is the receive and the reply. Everything else it
  does is a non-blocking syscall (a notification send, a non-blocking receive on the death and
  subscriptions queues, a kernel log read, the derive, bind and delete of a subscription) or the
  runtime heap's work. It calls no thread of logd's and waits on no notification. It takes two
  locks. One is the token reaper's queue's, as a session's reader subscribes and as such a
  subscription ends, which no thread holds across a syscall on a capability or a heap allocation
  ([shared/cap-reaper/README.md](../../../shared/cap-reaper/README.md)). The other is the heap's, as
  it allocates a retained line's bytes or the reaper's room and frees an evicted entry's, and the
  heap's growth and its return of pages call memmgr under that lock
  ([runtime/ruststd/README.md](../../../runtime/ruststd/README.md)). memmgr logs nothing and calls
  no logd thread, so every chain of calls among logd's threads ends at the owner or at memmgr, and
  none can deadlock. logd's other threads take the heap lock only to start, in a death-queue resync
  (its helper thread, the helper's list of live processes and the channel that returns it, §
  Death-queue resync), and on the session thread while it makes a chunk of the session readers'
  subscription pool or deletes one it could not complete (§ Session readers), or makes the session
  wait set again (§ Session endpoints), when it takes the object slab's lock too, so outside those
  the owner is its only taker. A resync's holder, or the session thread, that waits for a CPU while
  it holds the heap's lock, and the token reaper while it holds its queue's, are the request path's
  only waits on another thread. A debug build asserts that the owner makes none of the calls of
  logd's own threads.
- **Start.** logd spawns the owner and the sinks' writers before the handover pull, while
  init-logd still serves the endpoint. The main thread owns the state until
  the release is acknowledged, then hands it to the owner, which receives from then on (the gate,
  [handover-protocol.md](handover-protocol.md) § Startup ordering). A spawned thread's start waits
  on procmgr's thread registration
  ([runtime/ruststd/README.md](../../../runtime/ruststd/README.md) § Thread registration): spawned
  after the pull, the owner could be waiting on procmgr while procmgr waits on the unread log
  endpoint to log its reap of init. The kernel log reader is spawned after the pull: a plain spawn
  does not wait for the new thread's start, so the main thread goes on to open the gate, and the
  reader's registration completes once the owner serves procmgr's log calls. The writers and the
  reader wait on their notifications until the gate, and the calls to the owner start only then.
- **The session thread** calls the owner for each stream message and each `END_SESSION` a
  session's endpoint carries, and for a wait set it made again (§ Session endpoints), on a lent
  buffer of its own, and waits on nothing else of logd's. It makes that set, and each chunk of the
  session readers' subscription pool on the reader request that finds the pool full (§ Session
  readers), with the runtime's object slab, whose growth calls memmgr.
- **The token reaper** revokes the copies of an ended session's subscription tokens
  (`Reaper`, [shared/cap-reaper/README.md](../../../shared/cap-reaper/README.md)). A subscriber
  derives as many copies of its token as its capability space holds, so the revoke's time is its
  choice, and the owner, which every sender waits on, makes no revoke itself. The owner promises
  room for the revoke when a session's reader subscribes, refusing the subscription `QUERY_FULL`
  when the heap cannot grow; hands the token over at the session's end; and takes the reports,
  each of which frees an index for the next subscription, when a session's reader next subscribes.
  The reaper calls no thread of logd's. logd starts it beside the session thread, before the
  handover pull; when it cannot be started, no session's reader can subscribe.
- **The asker thread** asks procmgr each sender slot's app identity ([sinks.md](sinks.md)
  § Sender identity). The owner queues an ask as it makes a slot, at most `IDENTITY_ASKS` (64),
  and signals the asker's notification, a non-blocking syscall. On the signal the asker calls the
  owner to take the queued asks, calls procmgr's `QUERY_SENDER_IDENTITY` for each on logd's SEND
  carrying `DEATH_EQ_AUTHORITY`, and calls the owner with each answer, which the owner stores on
  the slot. The owner neither calls the asker nor waits on procmgr, so procmgr's own log calls,
  which the owner serves, never wait on an ask. logd spawns the asker beside the session thread,
  before the handover pull; with no such SEND, or when its notification or its thread cannot be
  made, no slot is asked about and each reads unknown. A stop of the asker by a debugger interrupts
  its wait, which it makes again. A wait that fails otherwise ends it: it tells the owner so, and
  the slots it had not answered, and those made after, read unknown.
- **Lent buffers.** A writer lends the owner a buffer for each of its calls: the owner copies the
  entry at the writer's cursor, the walk back before an emergency entry and the sink's settings
  into it, and the writer renders and writes the entry outside the owner (§ Output sinks). The
  writer uses the buffer only between its calls and the owner only during one, so neither waits
  for the other.
- **Output.** The owner retains the lines a message completes in the history (§ History), wakes
  each writer it last told there was nothing to write, signals the subscribers, and replies. It
  waits on no sink: a log call returns once its lines are retained, whatever the drivers do
  (§ Output sinks). A message the sender's window does not admit is refused `WINDOW_FULL` before
  anything of it is consumed (§ Hold window).
- **Order.** A line takes its `seq` (§ History) as the owner retains it, and each sink writes the
  history in `seq` order (§ Output sinks), so every driver writes the lines in the order the owner
  served their messages. The owner serves one message at a time, to its end, in the order it
  receives them, so the lines of one sender thread keep their order. A log call is bounded
  ([shared/log/README.md](../../../shared/log/README.md)); one that times out before the owner
  receives it is not delivered, and one that times out after is served whole before the sender's
  next. Two threads of one process share a slot (§ Levels).

## Output sinks

logd writes the history to two output drivers, the serial driver and, when one is resolved, the
framebuffer driver. Each is a sink with a cursor, the `seq` of the next entry it writes, and a
writer thread that writes from the history at its own pace (`services/logd/src/main.rs` `Sink`;
the contract is [sinks.md](sinks.md) § Sinks). Each sink's settings, its level, format, pace,
backlog, `relayed` and colour, come from logd's recipe over the defaults of
[sinks.md](sinks.md) § Device sinks, a `SINK_SET` (§ Sink control) changes them while logd
runs, and they live in logd's state (`LogdState::settings`,
[sinks.md](sinks.md) § Settings); a sink writes the entries at or above its level and passes the
others. Neither the owner nor any other thread of logd's but the sink's writer
waits on a driver: a driver that is slow, stopped by a debugger, or dead costs logd its own
writer, and the entries the history drops before the writer reaches them.

- **Writer.** The writer asks the owner for its next step: the owner copies the entry at the
  writer's cursor into the writer's lent buffer (§ Owner thread), the writer renders and writes
  it, then reports it written, and the owner moves the cursor past it. Told there is nothing to
  write, the writer waits on a notification of its own, which the owner signals on the next
  retention. The history counts, for each sink, the entries the sink shows that it evicted before
  the writer reached them, and the writer reports them as dropped. The writers are spawned beside
  the owner, before the handover pull, and write once init-logd has acknowledged the release (at
  once on a restart). A sink whose writer cannot be spawned is absent: it writes nothing and holds
  nobody, and logd logs the failure at warn.
- **Serial: `hold` by default, at info.** The serial sink writes an entry's chunks as plain writes,
  then one zero-length write with `serial_labels::SERIAL_WRITE_SENT`, a barrier the driver answers
  once every byte before it has left the UART ([serial
  driver](../../drivers/serial/README.md#label-1-serial_write_bytes) § Label 1), and moves its
  cursor only then, so an entry counts as written when it is on the wire. A step the driver answers
  `STALLED` (its `TX_STALL_MS`, 1000 ms, without progress) is made again for the bytes the answer's
  count says the driver did not take, and the cursor does not move; a call that fails, as every call
  to a driver devmgr has withdrawn does, writes the entry again from its first chunk to the next
  driver resolved. Any other refusal gives the entry up, counted. A `hold` sink, serial by default,
  holds senders (§ Hold window), a flush (§ Flush barrier) and the kernel reader while it is
  *holding*: its level is not `off`, its class SEND was delivered, its writer runs, devmgr serves a
  driver of its class, and its current write is not older than `SINK_STALL_MS` (1000 ms,
  [docs/limits.md](../../../docs/limits.md) § init and logd). It holds them only for the entries it
  shows. A sink that is stalled, unserved, absent or `off` holds nobody, so no driver is required: a
  stopped driver holds senders for `SINK_STALL_MS` once.
- **Framebuffer: `skip` by default, at critical.** The framebuffer sink holds nobody. When its
  driver comes up behind, its cursor starts `backlog` (64 by default) entries before the newest,
  and the entries it passes that it shows are counted as dropped. Before an emergency entry it
  writes the entries at info or more severe before it that it did not show, at most `backlog` of
  them ([sinks.md](sinks.md) § Device sinks), and it draws its level tag in the level's colour
  (`FB_SET_ATTRS`, [sinks.md](sinks.md) § Colour).
- **Drops.** The serial sink writes the count of a gap as one notice-level logd line,
  `serial: <n> lines dropped`, ahead of the next entry. The framebuffer sink retains its count as
  a notice line of logd's in the history, `framebuffer: <n> lines dropped`, so the serial console
  and the history carry it too; while that notice is still ahead of its cursor, a further count is
  added to it ([sinks.md](sinks.md) § Drops).
- **Relayed entries.** The entries of init-logd's handover table (§ History) were written to the
  serial console by init-logd already: the serial sink passes them (`relayed=no`), its cursor
  starting at the table's next `seq`, and the framebuffer (`relayed=yes`) writes those it shows.
- **Kernel reader.** The kernel log reader has the owner read the kernel's log ring and retain
  each record, and before the next read, which acknowledges the last, waits on its notification
  until every holding `hold` sink's cursor, serial's by default, has passed the read's last
  entry, so the kernel's ring does not run ahead of the serial console.
- **Panic sink.** logd's own panic and allocation-failure output goes to the serial driver
  directly, outside the history and the owner, each call bounded by `SINK_STALL_MS`.

## Hold window

A sender may hold at most `HOLD_WINDOW` (16) entries that a `hold` sink, serial by default, shows
and has not written, twice that for a message at `error` or more severe; with two `hold` sinks, the
larger of the two counts. While a `hold` sink is holding (§ Output sinks), a `STREAM_BYTES` or
`STREAM_RECORD` message whose completed lines would take its sender past its window is refused
`stream_labels::WINDOW_FULL` (3), with `data[0]` a retry hint in milliseconds: the entries past the
window times the slowest holding writer's last time per entry, clamped to 1 ms and `SINK_STALL_MS`.
Nothing of a refused message is consumed. A sender whose window is empty is never refused, and
neither are the kernel's records nor logd's own lines. The refusal allocates nothing, logs nothing
and calls nothing, so a sender that resends at once costs logd a receive and a reply. The log
library sleeps the hint and sends the message again while its bound on the message has room, and
drops it, counted, past that; a process that has set `set_no_wait` (procmgr, and init as it
hands over) drops it at once
([shared/log/README.md](../../../shared/log/README.md)). A line sent through
`std::os::seraph::log::emit_line` is handed back to its sender instead, uncounted, for the sender to
send again: crashd's report blocks reach the history whole so, short of a line crashd sends after
the decline that logd does not take within that call's bound
([crashd block format](../../crashd/docs/block-format.md#delivery) § Delivery). The window is a
pace, not a capacity: the history's bounds (§ History) do not depend on it.

## Flush barrier

A log call returns once logd has retained its line, before any sink writes it (§ Hold window). So
a process whose next act makes the log unwritable, by stopping or resetting the machine or by
ending logd, first waits on `log_labels::LOG_FLUSH` (18) until the lines logd has taken are on
the console, for at most a bound of its own, and goes on with the act when the wait ends, however
it ends: flushed, timed out, refused or failed. The flush only orders the act after the console;
it never keeps the act from happening. `ipc::log_flush::wait` holds a client's steps, and every
holder calls it. A flush waits on the `hold` sinks that are holding, the serial sink by default
([sinks.md](sinks.md) § Device sinks), and on no `skip` sink, the framebuffer's default.

Each holder of the barrier's authority holds it for one such act:

| Holder | The act it waits before | The lines the wait keeps |
|---|---|---|
| pwrmgr | every sleep, power-off and reset it acts on but the power-off after devices that do not come back from a sleep, when the console can be down, and its power-off on a core service's death ([pwrmgr](../../pwrmgr/README.md)) | the lines logged before the request or the death, a test's pass marker and crash reports among them |
| acpid | on x86-64, its write of the sleep or reset register (`SLEEP`, `RESET`; [acpid](../../acpid/README.md) § Power requests) | its own line naming the write, which it logs after pwrmgr's flush and right before the write |
| crashd | its decline of a fault, and its next fault ([crashd operation](../../crashd/docs/operation.md) § Per Fault) | the fault's report, since the decline can end logd itself; its tokens also tell crashd whether the instance that took the report's lines still serves |
| svctest | its `logd_sinks` phase's framebuffer cases, and that phase's stop of the serial driver, which stalls the serial sink ([svctest](../../svctest/README.md)); its `logd_flush` phase tests the barrier itself; its `logd_flood` phase's probe lines, each sent only once the probe holds fewer than `HOLD_WINDOW` lines unwritten (§ Hold window) | the lines of the phases before, the windows the boot's whole-lines checks read among them; for the probe, the room in its window, counted only from a `FLUSHED` answer given while every `hold` sink was served (`SINK_LIST`), since one given while no sink holds says nothing of a window |

The label is served only on a badge carrying `log_labels::LOG_FLUSH_AUTHORITY` (§ Badge kinds).
svcmgr mints a SEND on the master log endpoint with that badge from its master-log source and
publishes it seed-only as `logd.flush`
([`.svc` Service Definitions](../../svcmgr/docs/service-definitions.md) § `seed`). The recipes of
the holders above seed it, and no other. The request gate refuses the label on any other badge,
`logd.query`'s included, and a query on `logd.flush`.

The owner answers at once and waits on nothing. It reads the `hold` sinks' cursors, the history's
next `seq` and the writers' state, and calls no service. A flush
does not wait inside logd: the caller asks again. The wire format is defined in `ipc::log_flush`.

| Request word | Content |
|---|---|
| `data[0]` | flags: bit 0 (`AGAIN`) set to ask again for the token in `data[1]`, clear for a new flush; bit 1 (`ORDERLY`) set for a flush before an orderly end of the system; bit 2 (`RESUME`) set for one after an orderly end that did not happen; any other bit, or both `ORDERLY` and `RESUME`, set: `FLUSH_INVALID` |
| `data[1]` | the token of an earlier answer, with `AGAIN`; 0 otherwise |

The reply's label is its status:

| Status | Value | Reply words |
|---|---|---|
| `FLUSHED` | 0 | `data[0]`: the token |
| `FLUSH_PENDING` | 1 | `data[0]`: the token; `data[1]`: the retry hint, in milliseconds |
| `FLUSH_GONE` | 2 | none: the token asked again for is an earlier logd instance's |
| `FLUSH_INVALID` | 4 | none: `data[0]` sets a bit other than `AGAIN`, `ORDERLY` and `RESUME`, or both of the last two; or the token asked again for is one no instance has given |

- **Token.** A new flush's token marks the end of the log as logd holds it when it answers: the
  `seq` the next retained entry takes (§ History), counted from the instance's **base**, the uptime
  in microseconds at which it started, at least 1. A client never reads the token. It hands it back
  unchanged when it asks again.
- **Whose token.** A token holds only for the logd instance that gave it, since the lines it marked
  went with the instance that held them, and an instance tells its own from every other's by the
  number alone (`logd_codec::flush::judge`). One below its base is an earlier instance's: it answers
  `FLUSH_GONE`, for the lines before that token are lost unless they were written, and the flush's
  `ORDERLY` or `RESUME` was asked of the ended instance alone. One above the newest it could give is
  no instance's: `FLUSH_INVALID`. Every token lies below the uptime at which it is given, so below
  the base of every later instance: a new flush whose token would not, which takes more than one
  entry retained for each microsecond since the instance started, is answered `FLUSH_PENDING` with
  token 0 until the uptime has passed it. The uptime never goes back and stands still across a
  system sleep, during which no instance starts or answers.
- **An instance that ends within a wait.** On `FLUSH_GONE` `ipc::log_flush::wait` asks the instance
  that serves for a new flush of the same kind, within the same bound, so an orderly end or a resume
  reaches it, and returns to its caller that an instance was lost: `FLUSHED` from then on says
  nothing of the lines the ended one took. pwrmgr and acpid go on with their act either way. crashd
  takes a token before a report's first line and asks for it again after the decline, and sends the
  whole report again when it is gone ([crashd's block
  format](../../crashd/docs/block-format.md#delivery) § Delivery).
- **Before the handover** init-logd answers an authorised flush `FLUSHED`, a new one with token 0,
  which is below every instance's base: it writes each line it takes to the UART, or leaves it off
  past its bounds, before it answers ([handover-protocol.md](handover-protocol.md) § Answers before
  the release). Once real-logd has begun to drain it, init-logd answers `FLUSH_PENDING` with token
  0, which no instance gives as a token, and a client asks again with a new flush.
- **Flushed.** The log is flushed for a token once the cursor of every holding `hold` sink, serial's
  by default, is at or past it: every entry before it that the sink shows written, or given up
  (§ Output sinks). A sink that holds nobody (stalled, unserved, absent or `off`)
  is not waited for, so with none holding the log is flushed at once. So no driver is required,
  and one that does not answer holds a flush for `SINK_STALL_MS` at most. Written means sent: the
  serial writer ends each entry with its `SERIAL_WRITE_SENT` barrier. A sink whose driver has just
  resumed after a stall holds nobody until its write in flight returns, so a flush in that moment
  is answered `FLUSHED` at once.
- **Retry hint.** A pending answer's hint is the expected time of the unwritten entries up to the
  token: their count times the slowest holding writer's last time per entry, rounded up to whole
  milliseconds, clamped to 1 ms and `SINK_STALL_MS`. A client sleeps it, then asks again with the
  token. Its own bound on the whole wait is its own. pwrmgr uses a log call's bound
  (`log::LOG_CALL_TIMEOUT_MS`) before a requested power-off or reset, and `SINK_STALL_MS` before
  its core-death power-off; acpid a log call's bound before its register write; crashd what is
  left of a fault's 2 s bound before the decline, and 5 s or 10 s after it
  ([crashd operation](../../crashd/docs/operation.md#bounds) § Bounds).
- **Coverage.** A flush covers every entry retained before it: senders' lines, logd's own lines and
  the kernel's. A line whose message is still being served when the flush is answered is not
  covered, nor is one refused `WINDOW_FULL` and not yet sent again, nor one sent after. Such a
  line races the power-off however the barrier is built.
- **Orderly end.** A request with `ORDERLY` (`ipc::log_flush::Flush::OrderlyEnd`) also clears logd's
  persistent store before it is answered, so the next boot shows no line of a boot that ended as it
  was asked to ([sinks.md](sinks.md) § Persistent store, The orderly end); logd clears it on the
  first such request after its start or after a `RESUME`, and writes nothing more of the boot to it
  until a `RESUME` reopens it, so a request asked again finds it cleared and an orderly end after a
  resume clears it again. pwrmgr sets the flag before the power-off or reset a `SHUTDOWN` without
  `SHUTDOWN_AFTER_FAILURE`, a `REBOOT` request or the power button orders, and acpid before a
  write that pwrmgr's request marks orderly (`acpid_labels::END_ORDERLY`); pwrmgr's
  power-off on a core service's death or for a `SHUTDOWN` after a failure (svcmgr's graceful
  shutdown), and every other holder's flush, set none, so the ring keeps the lines that led to them.
- **Resume.** A request with `RESUME` (`ipc::log_flush::Flush::Resume`) says that the orderly end
  did not happen: the power-off or reset returned. logd reopens its persistent store and writes the
  entries its history holds to it again before it answers, so a failure that follows is kept for
  the next boot; a store no orderly end cleared is left as it is. pwrmgr sets it when a power-off or
  reset it marked orderly returns.

### Lines lost by decision

A log call returns once its line is retained, before any sink writes it. Two losses follow, and
both are decisions, not defects:

- **Kernel panic.** A kernel panic stops every CPU with logd's unwritten entries in its memory. The
  kernel's own panic output goes to the console directly, but the senders' last lines are lost: at
  worst every sender's window, `HOLD_WINDOW` (16) entries each, twice that for those at `error`
  or more severe, and all the entries the serial sink was behind when it last stalled. The
  persistent-store sink keeps them across the warm reset that follows, when the platform keeps
  RAM: the next boot shows them ([sinks.md](sinks.md) § Persistent store).
- **logd's own death.** The entries logd holds unwritten die with it. When no next instance follows,
  svcmgr's own lines about the death are not lost: svcmgr logs them while it knows init-logd serves
  the log endpoint, and otherwise prints them on the serial driver itself (svcmgr restart protocol,
  [§ Log sink start and emergency
  print](../../svcmgr/docs/restart-protocol.md#log-sink-start-and-emergency-print)), while the
  entries the dead instance held stay lost. A restarted logd starts with a history of its own. The
  processes that end logd, or the machine, wait on the flush barrier first (§ Flush barrier): pwrmgr
  before a power-off or reset, acpid before the register write that enacts one, crashd before it
  declines a fault, a fault of logd's own included. A fault of logd's owner thread leaves logd
  unable to answer the flush, and a stalled sink holds none, so crashd's wait can end with the
  report's lines unwritten: crashd sends the whole report again to the next instance. The decline
  ends the faulting thread only, and after a fault of another thread the owner answers on until
  procmgr tears the instance down, so the lines any sender sends in that gap die with it too.
  crashd, which made the decline, sends none: it logs nothing more until procmgr no longer lists the
  instance ([crashd operation](../../crashd/docs/operation.md) § Per Fault), and its next lines wait
  on the endpoint for the next instance.

## Wait-set

logd's main thread waits on a `WaitSet` of up to 13 members (`WS_MEMBERS`):

| Badge | Source | Purpose |
|---|---|---|
| `WS_BADGE_DEATH` (1) | RECV on logd's death-notification `EventQueue` | drained on the wake |
| `WS_BADGE_RESYNC` (2) | logd's resync `Notification` | bit `RESYNC_WALK_DONE` (1): the resync helper thread's walk has ended; bit `RESYNC_REQUESTED` (2): the owner asks for a resync (§ Death-queue resync) |
| `WS_BADGE_WATCHES` (3, 4) | the serial and the framebuffer class watch `Notification`s, each when devmgr registered it, at start or, for one devmgr did not answer within `DRIVER_RESOLVE_MS`, once the gate is open ([handover protocol](handover-protocol.md#startup-ordering) § Startup ordering) | the class's driver changed; the sink's driver is resolved again (§ Output sinks) |
| `WS_BADGE_SUBSCRIPTIONS` (5) | RECV on the `EventQueue` of the `logd.query` and `logd.follow` pools, of `SUBSCRIBERS_MAX + SINK_SUBSCRIBERS_MAX` (12) entries and observer nodes, when logd could make it | drained on the wake: each post whose correlator names a subscription's index and current generation ends it (§ Subscriptions) |
| `WS_BADGE_SUBSCRIPTIONS` + n (6 to 13) | RECV on the `EventQueue` of chunk n of the session readers' pool, of as many entries and observer nodes as the chunk has indices, from when the session thread makes it (§ Session readers) | drained as the queue above |

logd serves on without the first of those queues, and then refuses every `LOG_SUBSCRIBE` on
`logd.query` and `logd.follow` `QUERY_FULL`.

The owner drains the death queue before it serves a client's request, and when the main thread finds
the queue ready and calls it to, so deaths no request follows are drained too. Each take from the
queue is made, with its eviction, by the owner (§ Owner thread).

The owner can still serve a request after its sender's eviction: the request was sent before the
sender's death, and the owner took the death before it received the request; a resync's eviction
can fall in the same place. logd keeps the badges of its
last `EVICTED_BADGES` (128) evictions, by a death or a resync, whether or not the badge had a slot
([`lib.rs`](../slot-table/src/lib.rs)). A `STREAM_BYTES`, `STREAM_RECORD` or
`STREAM_REGISTER_NAME` whose badge has no live slot and is among them is the evicted sender's, and
logd drops it and replies as for one it consumed, rather than give the badge a live slot again; it
refuses a crash report's `STREAM_BYTES` or `STREAM_RECORD` `CRASH_REPORT_ENDED` instead (§ Crash
reports).
procmgr draws process badges at random, so a new process takes one of those badges only by chance.
Past those evictions, a message on a dead process's log capability, which another process can hold
after the death, gives the badge a live slot again, which a resync evicts (§ Death-queue resync).

## Death-notification cascade

procmgr, not the kernel, is the source of logd's death events. Every
process spawned by procmgr is bound to death observers on procmgr's own
death queues only (correlator = the full process badge, for procmgr's
auto-reap path). logd's death `EventQueue` has no death-observer nodes and
nothing binds it: once logd's
[`REGISTER_DEATH_EQ`](../../procmgr/docs/ipc-interface.md) has stored it in
procmgr's `LOGD_DEATH_EQ` static, every teardown procmgr runs (after a death event, its death
resync, or a destroy, for each process of the subtree or the job it destroys) posts the death entry
`(exit_reason, process badge)` to it. A process torn down before the registration posts nothing. A
restarted logd's registration replaces the dead instance's queue, so its fresh table hears every
death after it.

logd's drain consumes each event as that death entry (`syscall::DeathEvent`,
the full `u64` badge in the correlator word) and evicts the slot of exactly
that badge from the hash-keyed badge table, and the live slot of its crash report (§ Crash
reports), so a death evicts only the dead sender's slots. Idempotent on already-evicted badges.

When a death event evicts a slot, logd logs one line on the serial console,
tagged `[logd]`:

```
reclaim: badge=<badge> exit_reason=0x<reason> name=<name>
```

The line is a record (§ `stream_labels::STREAM_RECORD`) with the message
`reclaim:` and the fields `badge`, `exit_reason`, and `name`, which logd
renders on its own line as a received record is rendered. The badge is
decimal, the exit reason lower-case hex (the death entry's `exit_reason`),
and the name is the slot's registered display name (`STREAM_REGISTER_NAME`)
without its instance number, which the badge stands in for, `?` for a slot that
registered none. A name the renderer does not write bare,
one holding a space or `=` among them, is quoted and escaped, so a name such
as `x exit_reason=0x0` stays inside its value and cannot add a field:
`name="x exit_reason=0x0"`. A reader takes the fields with
`logd_codec::record::fields`. A badge with no slot logs nothing. The evicted slot
is retired (§ Retired slots), so `QUERY_SLOTS` reports it evicted with the same
exit reason, and svctest's `logd_death_forward` phase checks the forward that
way. The line names a crashed process: a crash report block carries the process
badge, and a reader finds the process's log name in this line for that badge
([services/crashd/docs/block-format.md](../../crashd/docs/block-format.md)
§ Symbolizing), as `cargo xtask run --crash-reports` does.
`logd_codec::reclaim` formats it.

## Death-queue resync

logd's death `EventQueue` has a fixed tuning capacity (`DEATH_EQ_CAPACITY`,
128), not one sized from any process count. procmgr drops a post the full
queue refuses, which would leave that sender's slot unevicted. The owner counts the
takes since one last found the queue empty; when they reach a full
queue's worth, as one drain from a full queue would take, the drain may have
followed such a drop (a dropped post leaves a full queue of events behind it for
that drain or the next), so it asks the main thread for a resync
(`RESYNC_REQUESTED`), counts again from zero, and the main thread starts it.

The owner asks for one too each time it has made `RESYNC_SLOTS` (128) slots since it last asked so
(`SlotTable::resync_due`), so the slots that messages on dead processes' capabilities make
(§ Wait-set) stay within that count and those made while a walk runs. A resync runs as follows:

1. The owner, at the main thread's call, snapshots the badges of its child
   slots: every badge at or above `log_badges::LOG_BADGE_FIRST_CHILD` with no
   kind or rights bit (`badge & !IDENTITY_MASK == 0`), which only procmgr-spawned children carry,
   and the crash-report badge over such a badge's identity (§ Crash reports), whose slot goes with
   its process (`logd_codec::resync::resync_key`). A `LOG_QUERY_AUTHORITY` badge (§ Queries)
   that sent a stream label has a slot but is no candidate.
2. A helper thread walks procmgr's live badges with
   [`QUERY_LIVE_PROCESSES`](../../procmgr/docs/ipc-interface.md) through the
   `DEATH_EQ_AUTHORITY` cap, page by page, checking that each page ascends past
   the cursor, sends the list back over a channel, and signals the resync
   notification.
3. On that wake the main thread lends the owner the list, and the owner evicts
   every snapshot slot whose process badge the walk did not list, logging
   `reclaim (resync): badge=<badge> name=<name>` for each (a record with the
   message `reclaim (resync):` and the death drain's fields but `exit_reason`).
   A slot created after the snapshot is no candidate, so a sender that starts
   during the walk keeps its slot. A failed walk evicts nothing. The owner drains
   the death queue before it evicts, so a death posted by then is taken as one.
   procmgr posts a death after its teardown, once the process is out of its
   table: a slot the resync evicted first, the process's or its crash
   report's, takes the later death's exit reason, and logd logs the
   `reclaim:` line beside the resync's.

One walk runs at a time. A request for a resync while one is in flight marks
another due, and it starts as soon as the current walk ends, so the deaths
dropped during a walk are covered by the next one.

Neither the owner nor the main thread calls procmgr after startup. procmgr's log
sender makes its log calls, so its other threads wait on no logd; but a procmgr
that could not start one
([services/procmgr/README.md](../../procmgr/README.md) § Log sender) makes each
call on the thread that logs, which waits, up to the call's bound, until the
owner receives. An owner's call to procmgr at the same moment would leave each
blocked on the other. The main thread, which
runs the resync, calls only the owner and devmgr, whose log calls the owner
serves meanwhile. The owner calls no thread of logd's and no service but memmgr,
and waits on another thread of logd's only for the runtime heap's lock, whose
holders call only memmgr, and the lock of the token reaper's queue, whose holders
call nobody (§ Owner thread, No call out). The walk therefore runs
on the helper thread, and the owner keeps receiving procmgr's log calls throughout;
procmgr answers the walk whether or not it logs meanwhile. The one call the main
thread makes, `REGISTER_DEATH_EQ`, and the
thread registrations of the owner and the writers precede the handover pull,
before procmgr has a reason to log to real-logd (see
[handover-protocol.md](handover-protocol.md) § Startup ordering); the kernel log
reader's registration follows it, and no thread waits for it (§ Owner thread).

---

## Summarized By

[apps/log/README.md](../../../apps/log/README.md),
[runtime/ruststd/README.md](../../../runtime/ruststd/README.md),
[Crash Block Format](../../crashd/docs/block-format.md),
[services/logd/README.md](../README.md),
[services/logd/codec/README.md](../codec/README.md),
[`.svc` Service Definitions](../../svcmgr/docs/service-definitions.md),
[services/svctest/README.md](../../svctest/README.md),
[shared/log/README.md](../../../shared/log/README.md)
