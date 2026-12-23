# log

The interactive client of logd's history and sinks, in the manner of `journalctl` or a network
device's `show logging`: it shows, filters and follows the history in logd's console format, and
lists and sets logd's sinks. It is the executable of the base app `seraph.log`, which a session
finds as `/commands/log`; its crate is `log-cli`, since `shared/log` holds the package name `log`.

---

## Usage

```
log [--level <level>] [--sender <name|name#n|0xbadge>] [-n <count>] [-f]
log senders
log sinks
log sink <name> <key> <value>
```

- `log` writes the history, oldest first, newest last.
- `--level <level>` shows only entries at that level or more severe, one of the eight keywords of
  a service's log level (`emergency` to `debug`).
- `--sender` shows only one sender's entries: `name` every instance of a display name, `name#n`
  its n-th instance (`name#1` the one the console shows as `[name]`), `0x<hex>` every slot of a
  badge, live or retired, but not a previous boot's, which is selected by name. A stored display
  name holds no `#`, so the `#` is always the instance's
  ([services/logd/docs/sinks.md](../../services/logd/docs/sinks.md) § Display names).
  A sender no slot matches is reported on stderr, and the history shown is empty.
- `-n <count>` shows only the last `count` entries that pass the filters.
- `-f` follows: after the history, `log` writes each entry logd retains, until it is killed.
- `log senders` writes one line per slot logd keeps, live and retired, and the previous boot's
  its persistent store holds, in slot serial order: its label as a line shows it (`[name#n]`,
  `[profile:name#n]` for a session's sender), its badge in hex, `live`, `retired` or `previous`,
  and the app identity logd learned of procmgr for it
  ([sinks.md](../../services/logd/docs/sinks.md) § Sender identity): the app's identifier, the
  entry's name, the scope the sender's tree gave the app's root (`system`, `machine`, `owner`, or
  `none`) and the root's label, last since it may hold spaces; `none` for a sender not created
  from an app, `pending` while logd still asks procmgr, and `-` for one logd could not learn. A
  slot logd drops between the reads, and a previous boot's, shows `-`. An agent, whose program is
  unsealed and whose identity is its creator's, shows `agent of` before it
  ([docs/signing.md](../../docs/signing.md) § Showing scope). The identifier, the entry's name and
  the label are a signer's text: a backslash, a double quote and every character outside
  printable ASCII are written `\u{..}`, as the shell writes them.
- `log sinks` writes one line per device sink: its name, its state (`served`, `unserved`,
  `stalled`), its cursor, the entries it dropped, and its settings in the recipe's syntax.
- `log sink <name> <key> <value>` sets one key of a sink's settings, any key of the recipe syntax
  ([sinks.md](../../services/logd/docs/sinks.md) § Settings), for the life of the logd instance;
  logd's parser judges the value. A key or value holding `,` or `=`, which would set another
  key, is refused before it is sent.
- `-h` or `--help` writes the usage.

---

## Authorities

`log` finds its two authorities by name, with `std::os::seraph::bootstrap_cap("logd.read")` and
`bootstrap_cap("logd.control")`, the named capabilities its entry asks for, either absent
([sinks.md](../../services/logd/docs/sinks.md) § Authority to read and steer). `log_cli::authority`
picks the one a command runs on: the read capability for showing and following, the control
authority for `log sinks` and `log sink`; `log senders` runs on the read capability. A command whose
authority is absent writes `log: no logd.read authority` or `log: no logd.control authority` on
stderr, or `log: no log authority` when both are, and exits `1`. A process whose launch grants
neither named capability holds neither.

---

## Output

Each entry is one line in logd's console format, in the default fields and the uptime, as serial
writes it, through `logd_codec::console`
([sinks.md](../../services/logd/docs/sinks.md) § The console format); a record is rendered by
`logd_codec::record::render`. No colour is written and no field of `log`'s own: a sink's settings
do not change what `log` writes. A line ends with `\n`.

`log` names each entry's sender by its slot serial, as an external sink does: it reads `QUERY_SLOTS`
at start, again for a serial it has not seen or whose name generation is below the entry's, and
writes a serial logd no longer holds as the unnamed sender `[?]`
([sinks.md](../../services/logd/docs/sinks.md) § External sinks). A slot of a session's origin
carries the session's profile, which `log` reads with `QUERY_ORIGIN` once per session reference, so
its lines show `[profile:name]` as serial's do, and `[?:name]` for an origin logd no longer keeps
([sinks.md](../../services/logd/docs/sinks.md) § Session origin). `-n` walks the history newest
first and stops once it holds the count; without `-n` the walk is oldest first. Without `-f`, and
for `log senders`, `log` subscribes before it reads, so a logd that restarts during the read ends it
with `logd restarted` rather than mixing the new instance's answers in; with no free subscription it
says so on stderr and reads unchecked.

| Exit | Meaning |
|---|---|
| `0` | the command ran |
| `1` | an authority is absent, or logd refused the request or could not be called; stderr says which |
| `2` | a command line `log` does not take; stderr gives the usage |

---

## Follow

`-f` subscribes before it reads the history
([services/logd/docs/ipc-interface.md](../../services/logd/docs/ipc-interface.md) § Subscriptions):
it makes a Notification, moves logd a copy with the notify right (`LOG_SUBSCRIBE`), and binds a
sole-reference observer on the token the reply carries, posting to an event queue of its own; a wait
set holds the two. It writes the history before the reply's next `seq`, then on each signal reads
oldest first from its cursor with the instance epoch. When the token falls to its own reference, a
read is refused `QUERY_STALE`, or a call is interrupted, which logd's death mid-call does, logd has
ended or restarted, at whatever point of the follow: `log` subscribes again, and for a new instance
writes `log: logd restarted` on stderr and goes on from that instance's oldest entry with its slots
read afresh; for the same instance it goes on after the last line it wrote. It reads the slots once
subscribed, so they are the subscribed instance's, and a page whose senders read the table again is
written only once the page's request, asked again with the epoch, confirms the instance has not
ended, since `QUERY_SLOTS` carries no epoch. Idle, it makes no call. A follow takes one of logd's
session readers' subscriptions, at most `SESSION_SUBSCRIBERS_QUOTA` per session
([docs/limits.md](../../docs/limits.md)); a session's spent quota, or a pool logd cannot grow, is
reported as `log: logd has no free subscription`.

---

## Source Layout

```
apps/log/
├── Cargo.toml            # Crate log-cli, the executable of seraph.log
├── README.md
├── src/
│   ├── lib.rs            # Command line, sender selector, history walks, rendering,
│   │                     # sender and sink lines (host-tested)
│   └── main.rs           # The named capabilities, the IPC calls, the follow loop
└── tester/
    ├── Cargo.toml        # Crate log-tester
    └── src/
        └── main.rs       # Drives /commands/log, reads its session's origin; see § Tester
```

---

## Tester

The `log-tester` crate installs at `/system/tests/programs/log`, per the [per-program tester
protocol](../../docs/testing.md#per-program-tester-protocol). The tester's entry asks
`logd.read` and `logd.control` ([apps/usertest/README.md](../usertest/README.md)
§ Named capabilities), which it finds by name (exit `4` if not). It registers the name
`log-tester`, logs a warning, an informational line and a line of control characters, and
launches `/commands/log` in its job, which gets both authorities by its grant:

| Check | On failure |
|---|---|
| `logd.read` and `logd.control` are both found by name | Prints `[log-tester] FAIL …`; exits `4` |
| `log --sender log-tester -n 5` exits `0` with at most five lines, among them both of the tester's in the console format, labelled `[usertest:log-tester]` | exits `10` or `11` |
| `log --level warn --sender log-tester -n 5` shows the warning and not the informational line | exits `12` |
| `log --sender log-tester -n 5` shows the control line with ESC, DEL, BEL and U+009B each as `\xNN` and no raw ESC | exits `13` |
| `log sinks` lists `serial` with its `level` | exits `23` (`20`, `21`: `SINK_LIST` names no serial level) |
| `log sink serial level <l>` exits `0` and `SINK_LIST` reports the level | exits `25` |
| `log -f -n 1 --sender log-tester` shows a line, then the line the tester logs after it | exits `40` or `41` |
| `QUERY_SLOTS` lists usertest's live slot with a session reference, not a service | exits `51` or `52` (`50`: `QUERY_SLOTS` refused) |
| A slot of that session is marked a service, the view service's | exits `53` |
| The tester's own slot, `log-tester`, is a live slot of that session, not a service | exits `54` |
| `QUERY_ORIGIN` of the session reads the server class, the profile `usertest`, and not ended | exits `56` (`55`: `QUERY_ORIGIN` refused or empty) |
| `QUERY_SLOTS` on `logd.read` lists no slot of the system's origin, which the session's `own` read scope hides, and lists the tester's own | exits `57` or `58` |
| `log senders` lists the tester's live slot, `[usertest:log-tester]`, with the app `test.seraph.usertest`, the entry `log` and the `system` scope, read again while it is `pending`, for up to 2 s | exits `60` |

The level set is `warn`, or `error` when serial is at `warn`. The tester sets serial's level back
to the one `SINK_LIST` reported before, with its own `SINK_SET`, before it judges either run, since
serial does not show the informational lines usertest forwards while it is above `info`; a failed
`SINK_SET` exits `22`. A failed spawn, read or wait panics through `expect`, and the panic's
non-zero exit is the verdict. When every check passes it prints `[log-tester] PASS` and exits `0`.

The four checks before the last read, on the tester's own `logd.read`, the origin of the session
the tester runs in, the usertest session, which usertest, leading it as an app, holds no named
capability to read: the session's lines carry its origin, and its view service's slot is told apart
from its other processes' ([services/logd/docs/sinks.md](../../services/logd/docs/sinks.md) §
Session origin).

A command given one authority only is the host test
`tests::each_command_runs_on_its_own_authority_by_name` of `log-cli`, and one given neither is
checked by the hello tester ([apps/hello/README.md](../hello/README.md) § Tester).

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [services/logd/docs/sinks.md](../../services/logd/docs/sinks.md) | The console format, the sinks' settings, external sinks, the authorities |
| [services/logd/docs/ipc-interface.md](../../services/logd/docs/ipc-interface.md) | `QUERY_SLOTS`, `QUERY_HISTORY`, `QUERY_ORIGIN`, `QUERY_SLOT_IDENTITY`, `LOG_SUBSCRIBE`, `SINK_LIST`, `SINK_SET` |
| [docs/testing.md](../../docs/testing.md) | Per-program tester protocol, `usertest` harness |

---

## Summarized By

[logd Sinks](../../services/logd/docs/sinks.md)
