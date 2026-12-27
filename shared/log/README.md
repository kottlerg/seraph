# shared/log

System log primitives for Seraph userspace. Five parts: no-allocation wire-format helpers
(`write_bytes`, `write_args`, `write_record`, `register_name`) over the labels in
`ipc::stream_labels`, with the caller supplying its badged SEND cap, IPC buffer, and the line's
level, and `build_record`, which stages a log record (`ipc::log_record`); a process-global cache
(`install_badged_cap`, `ensure_badged_cap`) for the pre-installed badged log cap, beside which
`register_name` keeps the name the process registers on that cap, so its stream messages there
carry `ipc::stream_labels::SENDER_NAMED` and a log call sends the name again, then resends its
message once, when the receiver answers `NAME_UNKNOWN`, as a restarted logd does, and keeps no name
the receiver refuses (`NAME_REFUSED`)
([logd IPC interface](../../services/logd/docs/ipc-interface.md)
§ `stream_labels::STREAM_REGISTER_NAME`); the queue of a thread's held lines and that of the
process's log sender, both below; and the
process-global level filter (`set_max_level`, `max_level`, `enabled`, `parse_level`,
`LEVEL_ENV_KEY`), with `level_entry`, which writes the `SERAPH_LOG` entry `parse_level` reads back
(`LEVEL_ENTRY_MAX` bytes at most). In a std process the installer of both is std's `_start`, which
installs the cap procmgr seeds in `ProcessInfo.log_send_cap` and the level the process's
`SERAPH_LOG` environment entry names. init, which is `no_std`, installs its main thread's cap itself
(`services/init/src/logging.rs`, `set_ipc_logging`) and sends each line through `write_bytes`, with
no filter level, call deadline, hold source or log sender installed; it calls `set_no_wait` just
before `HANDOVER_COMPLETE`, from which on it waits for no log receiver. init also writes the
`SERAPH_LOG` entries of the services it spawns with `level_entry`
([init bootstrap](../../services/init/docs/bootstrap.md) § Log levels); std's
`std::os::seraph::log::inherited_level_entry` writes a process's own with it. `emit` is
the entry point the std overlay's `seraph::log!` macro reaches through
`std::os::seraph::log::__emit_at`, and drops a line more verbose than the filter's level;
`emit_record` is the entry point of its form with fields, through
`std::os::seraph::log::__emit_record`, and drops a record as `emit` drops a line. The levels, the
filter, and the wire encodings are specified in
[logd IPC interface](../../services/logd/docs/ipc-interface.md) § Levels and
§ `stream_labels::STREAM_RECORD`. Every wait on the receiver is bounded (§ Bounds), and every reply
is judged before it is believed (§ Replies).
A message logd refuses `stream_labels::WINDOW_FULL` (the sender holds its window of entries the
serial sink has not written; [logd IPC interface](../../services/logd/docs/ipc-interface.md)
§ Hold window) carries a retry hint in `data[0]`: the library sleeps the hint and sends the message
again within the message's bound, and drops it, counted, past that. A process that called
`std::os::seraph::log::set_no_wait()` (procmgr does, and init, § Bounds) drops it at once. The count
is written as one `notice` line, `log: <n> lines dropped`, on a later log call. A text message lost
while logd holds the start of its line, from an earlier message of the process, cuts that line, and
so does one without its newline whose call fails, which logd may hold: the library
ends the line with a lone newline before the process's next text, and does not send that text while
the newline is not taken, so no text joins the cut line. The message that cut the line continues it
when the log sender sends it again. A message whose call fails, one the
receiver leaves unanswered for its bound among them, is not counted: the receiver may have taken it.
The count and the cut line are the installed cap's stream's: a message sent on another cap is
neither counted nor preceded by either.
`emit_line`, which std exposes as
`std::os::seraph::log::emit_line(level, line) -> bool`, sends one line, cut to one message, at a
level, under the same bounds and resend as `emit`, and returns whether the line is settled: true
when logd took it, or when nothing was to be sent (no log cap installed, or the level filtered
out); false when its call failed, which may have landed, or when logd refused it `WINDOW_FULL` and
the library did not send it again within its bound or the deadline, or refused it
`CRASH_REPORT_ENDED`, as it does every line on a crash report's `SEND` once the report's process
has ended ([logd IPC interface](../../services/logd/docs/ipc-interface.md) § Crash reports). A line
refused is handed
back to the caller uncounted, no part of the drop count, for a sender that owes a run of lines whole
and sends it again: crashd, the one caller, for its report blocks
([crashd operation](../../services/crashd/docs/operation.md) § Bounds). It is sent at once, past a
thread's held lines and the process's log sender, neither of which could tell it whether logd
took the line. `emit_line_on(cap, ipc_buf, level, line) -> bool` is `emit_line` on a given log
`SEND` in place of the process's own cap, with the same bounds and the same meaning of its result;
std exposes it as `std::os::seraph::log::emit_line_on(cap, level, line) -> bool`, with which crashd
sends a report block on the `SEND` procmgr mints for the crash report, so the call deadline std
installs in its copy of the library bounds it.
A thread may hold its lines (`HeldQueue`): while it does, a message it logs on the process's
installed log cap is queued, at most `HELD_BYTES` bytes of them, and sent in order when its
outermost hold ends (`release_held`), all within one bound; those left at its end are dropped and
counted. The thread counts its holds, and marks a queued message, in a
small `HoldState` it keeps where every log call reads it at no cost, so a log call reads the queue
only while the thread holds its lines, and the end of a hold that queued nothing sends nothing. A
message that does not fit is dropped and counted as a
refused one is. A panic's message (`write_bytes_once`) is never queued: the queue goes before it.
std's `_start` installs the source of the calling thread's queue (`install_hold_source`), and
`std::os::seraph::log::hold` takes a hold. A hold serves the rule that a server makes no log call
while it holds a lock its request path needs
([runtime/ruststd/README.md](../../runtime/ruststd/README.md) § Held log lines).
A process may have its log sender send its lines (`SenderQueue`, `install_sender`): from then on a
message any of its threads logs on the installed log cap is queued, at most `SENDER_BYTES` bytes,
and a held thread's queue joins it when its hold ends; the sender sends them one at a time
(`send_next`), so no thread of the process waits on the receiver. A message whose call the receiver
leaves unanswered is kept and sent again every `SENDER_RETRY_MS` until a call is answered, so the
lines logged while the receiver is down wait in the queue. A panic, an exit and
`std::os::seraph::log::flush` (`flush_sender`) give the sender `LOG_CALL_TIMEOUT_MS` to send what
it holds, less under a nearer call deadline, and send the rest themselves within as long again, the
lines left then dropped and counted; once the first time has run
out, each later wait of the process for its sender takes `LOG_CALL_UNANSWERED_TIMEOUT_MS` until a
call is answered, so a panic, whose message is several log messages, waits out a silent receiver
once.
Every queued message, held or the sender's, keeps the time it was emitted and goes out
with its age in its label (`ipc::stream_labels::age_bits`), so the receiver stamps it with that
time. std's `std::os::seraph::log::send_from_thread` starts the sender and installs its source.
`queue_takes` says whether the queue has room for a number of further messages, for a process that
keeps lines of its own until none of them would be dropped (svcmgr's about logd's death).
`receiver_restarted`, which std exposes as `std::os::seraph::log::receiver_restarted`, returns
the process to its whole patience when it knows a new receiver has started in place of one that
stopped receiving: svcmgr calls it once it has restarted logd, before it writes the lines it held
for logd's death, since the short bound can end a call of its log sender's whose message the new
logd then takes, which sends that line twice
([Restart Protocol](../../services/svcmgr/docs/restart-protocol.md) § Supervision hierarchy). The
crate's consumers are std; svctest, whose `log_client` phase drives the wire helpers against an
endpoint of its own that never answers; init, for its main thread's lines and `level_entry`; and the
host-tested `init-log-levels` crate, for `parse_level`.

`no_std`; builds inside std's dependency graph through the `rustc-dep-of-std` feature.

### Bounds

One log message, at most 512 bytes of text or one record, waits on the receiver for
`LOG_CALL_TIMEOUT_MS` (5 s) in all: the drop notice, the line end and the registration sent before
it, every time it is sent again, and every sleep between share that span
([docs/limits.md](../../docs/limits.md) § Shared IPC and protocol crates). No call is made once the
span or the calling thread's call deadline has passed; std's `_start` installs the source of that
deadline (`install_time_left`,
[runtime/ruststd/README.md](../../runtime/ruststd/README.md) § Call deadline).

Across its messages, a process has a patience of the same 5 s with a receiver that does not answer.
A call without a valid answer takes the time it waited off it, and no call waits longer than what is
left, down to `LOG_CALL_UNANSWERED_TIMEOUT_MS` (10 ms). So a receiver that stops answering costs a
process 5 s, however its messages and its threads split them, and then 10 ms a line. An answer
restores the patience, however late it came, so a receiver slowed by load loses no line; so does
`receiver_restarted`. A call that began before a restore takes nothing off what it restored.

A call whose thread's call deadline was to end no later than the patience and the message's span
takes nothing off either: the deadline is the caller's own limit, so its end says nothing of the
receiver. A step under a short deadline therefore leaves the next step the time its own deadline
gives it, and a silent receiver costs a process, beside the 5 s, what its callers' deadlines allow:
a caller whose deadlines never exceed the patience waits each of them out.

A process whose progress goes before its log lines calls `set_no_wait`: procmgr at its start,
and init, whose main thread must exit to be reaped, just before `HANDOVER_COMPLETE`. It
never sleeps on the window, and every call takes its wait off the patience, answered or not, and one
its thread's call deadline cut too. An answer within `LOG_CALL_PROMPT_MS` (1 s) gives that second
back; a later one gives nothing back. So whatever the receiver answers, and to whichever thread, the
process's calls, one after another, wait 5 s in all, a second more for each prompt answer, and 10 ms
a call.

**What a receiver can still cost.** A receiver that answers every call just inside the bound, or
refuses every message `WINDOW_FULL` for ever, cannot be told from an honest one under load. It costs
a process up to 5 s a message. A process that called `set_no_wait` can still wait up to 5 s in one
call, but on average, past the first 5 s, about 1 s a call. A caller that
holds a lock while it logs holds it as long, once for each message, which is why a server whose
requests need the lock holds its lines or has its log sender send them, and why svcmgr, whose main
thread serves its deaths, client requests and timers, has its log sender send its lines
([svcmgr § Log sender](../../services/svcmgr/README.md#log-sender)).

### Replies

The receiver is not trusted by every process that logs. A reply is taken only when it is one the
message sent can have, by its label, its words and no capability
(`ipc::stream_labels::StreamAnswer`). Any other reply is a failed call, and each capability it
delivered is deleted, so no receiver fills a sender's `CSpace`. A message the receiver's request
gate refuses is dropped and counted, since it would be refused again.

---

## Source Layout

```
shared/log/
├── Cargo.toml
├── README.md
└── src/
    └── lib.rs                  # Wire helpers, badged-cap cache, level filter, emit entry points
```

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/console-model.md](../../docs/console-model.md) | Console and log output ownership across boot |
| [docs/process-lifecycle.md](../../docs/process-lifecycle.md) | `ProcessInfo` handover that seeds the log cap |
| [services/logd/README.md](../../services/logd/README.md) | Log daemon that receives this crate's stream |
| [services/logd/docs/ipc-interface.md](../../services/logd/docs/ipc-interface.md) | The `STREAM_BYTES` and `STREAM_RECORD` wire formats, levels, and filter |

---

## Summarized By

None
