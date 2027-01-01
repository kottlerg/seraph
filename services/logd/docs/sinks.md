# logd Sinks

Design of logd's sinks: the record logd keeps, the sink contract that every output of the log
follows, the per-sink settings, the console and RFC 5424 formats, and the interface through which
a program reads, follows and steers the log.

---

## Implementation status

Built: the eight severities and their console tags, the console prefix `[sec.usfrac] LEVEL  [name] `
that both receivers write, its seconds right-aligned to five columns, the kernel's records read and
written as `[kernel]` lines, each device sink's settings from logd's recipe (§ Settings) with the
console format's field list, its wall-clock display and the framebuffer's coloured tag, the boot
wall offset read from timed (§ Wall time), the rfc5424 format with its timestamp, the history as the
journal the sinks write from, the serial and framebuffer outputs as two sinks with a cursor and a
writer thread each, the hold window and its `WINDOW_FULL` refusal, the serial sink's `hold` pace
(its writes of an entry as plain chunks and then a zero-length `SERIAL_WRITE_SENT` barrier, its
cursor moving once the entry is sent) and the framebuffer's `skip` pace, the drop lines,
`LOG_FLUSH` over the `hold` sinks' cursors, whose token names the instance, the record's slot
serial, name generation and `live` and `relayed` origins, the reads, subscriptions and sink
control of § Queries, follow and control, and the `logd.query`, `logd.follow` and `logd.control`
names ([ipc-interface.md](ipc-interface.md) § Levels, § Output sinks, § Hold window, § Flush
barrier, § Queries, § Subscriptions, § Sink control), the disk sink, an external sink of
§ External sinks, as the service logdisk ([services/logdisk/README.md](../../logdisk/README.md)),
and the persistent-store sink, its ring, the previous boot's entries and the orderly end
(§ Persistent store), and the session origin: each session's log endpoint, the origin a slot takes
from the endpoint it sends on, the label `[profile:name]` of a session's sender in every view, its
name refusal, and `QUERY_ORIGIN` (§ Session origin), the escape of a message's control characters
(§ The console format), and each sender's app identity, `QUERY_SLOT_IDENTITY` and `log senders`
(§ Sender identity).

Everything else this document states is design intent, not yet implemented, unless a sentence names
it as built. Each section names the Issue that builds it. Until an Issue lands,
[ipc-interface.md](ipc-interface.md) and [handover-protocol.md](handover-protocol.md) describe what
logd does, and where they and this document differ on current behaviour, they hold.

---

## Standards

logd adopts the parts of RFC 5424 (The Syslog Protocol) that fit the system, so that a network sink
sends records in the standard form and external logging tools receive them as they are:

- **Severities.** The level scale is RFC 5424's eight severities, 0 (emergency) to 7 (debug)
  (built; [ipc-interface.md](ipc-interface.md) § Levels).
- **Record.** The record logd keeps carries what RFC 5424's fields need (§ The record), and a sink
  that emits RFC 5424 maps it field by field (§ The rfc5424 format).
- **Not adopted.** The protocol by which a process logs to logd is the project's own
  (`STREAM_BYTES`, `STREAM_RECORD`). The project defines no structured-data element of its own,
  so it needs no IANA enterprise number. The console format is the project's own (§ The console
  format): RFC 5424 is a wire format between a syslog sender and a receiver and says nothing about
  storage or a console, and its priority value, version and structured data serve no reader of a
  console.

These points of RFC 5424 bind a sink that emits it:

- §6: `<PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG`, each header field
  that has no value written as the nil value `-`; APP-NAME is 1 to 48 printable US-ASCII
  characters.
- §6.4: a MSG encoded in UTF-8 MUST start with the byte order mark (`EF BB BF`).
- §6.2.3 and A.6: TIMESTAMP is RFC 3339, nil only when the sender cannot obtain the time.
- §7.1: an originator not synchronised to a reliable external time source SHOULD write the
  registered `timeQuality` element.
- §5.1: every implementation MUST support the TLS transport (RFC 5425); UDP (RFC 5426) is a SHOULD.
- §6.1: a receiver MUST accept 480 octets and SHOULD accept 2048.

---

## The record

*Built (#1494; the instance number of § Display names, #1492; the `previous` origin, #1498).*

logd's history entry is the record. Every sink renders from it, and the query interface returns it
(§ Queries, follow and control).

| Field | Content |
|---|---|
| `seq` | logd-wide sequence, dense: one counter across every slot, taken when the entry is retained |
| `us` | the monotonic time its message was emitted, microseconds since boot: the time logd received it less the age its label carries ([ipc-interface.md](ipc-interface.md) § `stream_labels::STREAM_BYTES`), so a line its sender queued is stamped before entries retained ahead of it. The stamp is the sender's claim within a bound: at most `AGE_MAX_US` (about 134 s) before the receipt, never after it; a kernel record's own time |
| `badge` | the sender's badge |
| `slot` | the slot serial of the sender's slot (below) |
| `level` | the severity, 0 to 7 ([ipc-interface.md](ipc-interface.md) § Levels) |
| `kind` | `Text` or `Record`, with a record's field table ([ipc-interface.md](ipc-interface.md) § History) |
| `bytes` | the line's bytes or the record's payload |
| `origin` | `live` (retained by this logd instance), `relayed` (installed from init-logd's handover), or `previous` (installed from the previous boot's persistent-store ring, § Persistent store) |
| `owner` | the owner the entry is retained under, fixed then: the system's, or its slot's session's class and owner id, or none for a `previous` entry whose record carries none (§ Session origin). The history's byte bound drops by it ([ipc-interface.md](ipc-interface.md) § History); a reader outside logd reaches it through the entry's slot: the slot's session reference and `QUERY_ORIGIN`, the system's for reference 0, none for a slot marked `unowned` |

- **Slot serial.** logd gives every slot it creates a 64-bit serial, counting up from 1 over the
  life of the logd instance and never reused within it. An entry names its sender by it, not by its
  badge alone: a live and a retired slot can share a badge
  ([ipc-interface.md](ipc-interface.md) § Retired slots), and a reader that lags behind the history
  must name an entry whose slot has since been retired. A serial names one slot for the life of the
  instance, but the slot's name can change after a reader reads it: a sender can register its name
  after its first lines, or update it.
  A retired slot that is dropped takes its entries with it, so every entry in the history has its
  slot, and its name, at the moment it is read.
- **Name.** An entry carries no name. A device sink renders the name of the entry's slot, with the
  instance number of § Display names, at the moment it renders. An external sink renders a name
  at least as new as the one the slot had when the entry was retained, or the unnamed sender `?`
  when the slot is no longer in the table (§ External sinks).
- **Name generation.** logd counts each change of a slot's name and its instance number, a 32-bit
  count from 0 that only rises, and an entry carries its slot's count at the moment the entry was
  retained, so a reader that keeps a slot's name knows when the name it keeps is older than the
  entry it renders. A registration of the name the slot holds changes nothing and is not counted.
  The count never wraps: logd answers a registration from a slot whose count is at `u32::MAX` as
  it answers any other, but leaves the slot's name, number and count as they are, so the slot keeps
  its last name for the rest of its life.
- **Time.** `us` is monotonic. Wall time is `us` plus the wall offset of its time (§ Wall time),
  applied when a sink renders, so a record needs no wall clock to be kept.
- **Order.** The history holds entries in receipt order, the order of `seq`, not in stamp order: a
  queued line's `us` can be earlier than that of entries retained before it. Every sink, query and
  handover reads in `seq` order, and a reader that needs the earliest or latest stamp among entries
  compares their `us` rather than taking their position.
- **Origin.** A `relayed` entry was written to the console by init-logd before the handover; a
  `previous` entry's `us` is the previous boot's clock and is never read as this boot's.

---

## Severities

*Built ([ipc-interface.md](ipc-interface.md) § Levels), but for the placement of every call site,
which #1491 makes.*

The eight RFC 5424 severities are the level scale; [ipc-interface.md](ipc-interface.md) § Levels
owns the scale, its keywords, its wire encoding and the rule for choosing a level. The project's
earlier five levels map onto them as follows:

| Earlier level | Severity |
|---|---|
| `error` | error (3), or critical, alert or emergency where the placement rule names the event |
| `warn` | warning (4), or the same three where the rule names the event |
| `info` | informational (6), or notice (5) for a significant normal event shown once |
| `debug` | debug (7) |
| `trace` | removed; a line that was `trace` is `debug` or is removed |

The placement rule for the four severities the earlier scale did not have:

- emergency: the system cannot go on;
- alert: an operator must act now (the memory reserve reached, a critical service out of its restart
  budget);
- critical: a component lost, the system degrading around it;
- notice: a significant normal event, shown once (a service restarted, an oomd kill, a crash report
  written).

The kernel's records carry a severity too: the level the kernel's print site states, placed by
the rule above ([core/kernel/docs/kernel-log.md](../../../core/kernel/docs/kernel-log.md)
§ Print classes). The sinks write it as they write any sender's level.

---

## Sinks

*Built: the cursor and order, the `hold` and `skip` paces and the hold window, the drops, the
serial and framebuffer device sinks' writers, serial's answers to `STALLED` and to a failed call,
`LOG_FLUSH` ([ipc-interface.md](ipc-interface.md) § Output sinks, § Hold window, § Flush
barrier), and each device sink's settings, the `off` level, the framebuffer's level and its
emergency walk (#1493), and `SINK_LIST`, `SINK_SET`, the severity filter and subscriptions
(#1494), the disk sink, an external sink (#1496), and the persistent-store sink (#1498). Design
intent: the network sink (#1499).*

A sink is one output of the log. Every sink, inside logd or outside it, follows one contract: it
reads the history in `seq` order through a cursor, shows the entries at or above its level, renders
each in its format, and writes it to its output.

| Property | Meaning |
|---|---|
| name | `serial`, `framebuffer`, `pstore` for the device sinks; an external sink is named by its own recipe |
| output | the driver a device sink writes to, or what an external sink's process writes to |
| `level` | the least severe level the sink shows; an entry more verbose than it is skipped, uncounted |
| `format` | `console` with a field list, or `rfc5424` |
| `pace` | `hold` (the sink's progress holds senders back) or `skip` (it never does, and loses entries when it falls behind) |
| `backlog` | for a `skip` sink: how many entries before the newest its cursor starts at when it attaches or its driver comes up, when it is further behind than that |
| `relayed` | whether the sink shows `relayed` entries |
| cursor | the `seq` of the last entry the sink has written or skipped |
| drop count | the entries the history evicted before the sink reached them |

### Cursor and order

- The owner thread retains an entry and replies; it renders, writes and waits for nothing. A sink's
  writer asks the owner for the next entry above its cursor, which the owner copies out of the
  history, with its slot's name, into a buffer the writer lends it; the writer renders it outside
  the owner and writes it.
- Every sink writes in `seq` order. Lines of different senders therefore reach every output in
  one order, the order the history holds them in.
- A sink whose cursor's next `seq` is no longer in the history counts the missing entries as
  dropped and goes on from the oldest entry still held. `seq` is dense, so a missing `seq` is always
  an evicted entry.

### Pace

- A sink is `hold` or `skip`. Serial is `hold`; the framebuffer, pstore and every external sink
  are `skip`.
- Each sender slot counts its entries that a served, unstalled `hold` sink has not written. A
  message that would take the count past `HOLD_WINDOW` (16) is refused with `WINDOW_FULL`, and
  nothing of it is consumed. A slot with nothing unwritten always accepts, so a message that
  completes more lines than the window holds is taken from an empty window. Messages at error or
  more severe have headroom to twice `HOLD_WINDOW`. The reply carries a retry hint, and the sender's
  library sleeps it and sends the message again within its call's bound
  ([shared/log](../../../shared/log/README.md)).
- A `hold` sink is stalled while it is unserved (no driver resolved), or while its writer's current
  write is older than `SINK_STALL_MS`; a stalled sink counts toward no window, so a stopped driver
  holds no sender.
- Past the history's byte bound ([ipc-interface.md](ipc-interface.md) § History), the history evicts
  an entry a `hold` sink shows and has not written only when no other is left. The per-slot bound
  drops a slot's own oldest entry no `hold` sink shows and has not written, else its oldest, so a
  sender's lines below every `hold` sink's level, which no window paces, do not push out its own
  lines a sink has still to write; the kernel's slot and logd's own, which no window paces at all,
  keep the entries a `hold` sink shows and has not written. The per-slot bound is at least
  `crash_report::MAX_LINES` entries, so a crash block is held whole in any slot
  ([ipc-interface.md](ipc-interface.md) § History). A full set of retired slots drops one with its
  entries, those a `hold` sink still owes counted as dropped; it takes a slot with none owed first,
  among the slots of the owner that holds the most of them ([ipc-interface.md](ipc-interface.md) §
  Retired slots).
- A `skip` sink holds no sender and keeps no entry: what the history evicts before it is read is
  counted as dropped.
- A crash-report block reaches the history of a logd instance whole and in order, except a line that
  instance does not take within crashd's bounds, which crashd counts on a line of its own; when the
  instance ends before the block's delivery does, crashd sends the whole block again to the next
  ([crashd block format](../../crashd/docs/block-format.md#delivery) § Delivery). A `hold` sink that
  shows notice writes every line of the block the history took unless it stalls, and a `skip` sink
  writes the lines the history still holds when its cursor reaches them; each counts a line it lost
  so as a drop.
- A sink whose level is `off` takes part in none of the above, whatever its pace: it counts toward
  no window, keeps no entry from eviction, is never stalled, and neither `LOG_FLUSH` nor the kernel
  reader waits on it. Its cursor follows the newest entry and it counts no drops, so when `SINK_SET`
  turns it on its cursor starts after the entry newest then, as a `skip` sink with no backlog does,
  and passes nothing of the time it was off. The framebuffer's emergency walk (§ Device sinks) still
  reaches entries from that time, since it looks back from the emergency entry for context.

### Drops

A sink that dropped entries reports the count in one line of logd's, at notice:

```
[   12.000031] NOTICE [logd] serial: 37 lines dropped
```

- A `hold` sink writes the line to its own output before the next entry it writes. The line is
  the sink's own output: it is not retained, not written to another sink, and not counted in any
  window. The count stays owed until the driver has taken the line whole.
- A `skip` sink retains the line in the journal as an entry of logd's, so every sink and the
  history carry the count, before it looks for its next entry. A sink keeps at most one such entry
  ahead of its cursor: a drop before the sink reaches it adds to its count, and the count of one
  evicted before the sink reached it, or that the sink's driver did not take, goes into the next.
- A report the driver did not take is made again only after the sink has taken another entry, or
  once another driver is served, so a driver that refuses every write is not sent reports without
  end. One lost with its driver's endpoint is written first to the next driver.

The cursor and its counts are `logd_slot_table::cursor`, host-tested.

`SINK_LIST` reports each device sink's drop count. An external sink writes its own
drop line to its own output in its own format.

### Device sinks

Device sinks run inside logd, each with its own writer thread, the only logd thread that calls its
driver. A device sink whose writer cannot be spawned is absent: it writes nothing and holds
nobody, and the failure is logged at warn.

| Sink | Level | Format | Pace | Backlog | Relayed | Previous | Colour |
|---|---|---|---|---|---|---|---|
| `serial` | info | console | `hold` | none | no | yes | no |
| `framebuffer` | critical | console | `skip` | 64 | yes | no | yes |
| `pstore` | debug | records | `skip` | none | yes | no | no |

- **serial.** The authoritative console and the channel CI reads. As a `hold` sink it has no
  backlog: its cursor starts before logd's oldest entry and moves only as it writes, so a driver
  that comes up late or restarts is written every entry of its absence the history still holds, and
  the evicted ones are counted as dropped. It skips `relayed` entries, which init-logd wrote to the
  UART itself, and shows `previous` entries (§ Persistent store).
- **serial's "written" means sent** (built, #1497). The serial driver answers a plain
  `SERIAL_WRITE_BYTES` once the bytes are in its transmit ring, and a write with the flag
  `SERIAL_WRITE_SENT` (label bit 32) once they, and every byte written before them, have left the
  UART; a zero-length write with the flag is a barrier for every write before it. logd's serial sink
  writes a line's chunks as plain writes and then that barrier (built, #1703). The virtio-console
  driver answers every write once the device has taken it, and ignores the flag. The `hold` pace,
  the `SINK_STALL_MS` bound on a write, the kernel reader's acknowledgement (§ The kernel's lines)
  and the pass marker and crash reports being on serial before power-off all rest on serial's cursor
  passing an entry only once its bytes are on the wire.
- **A `STALLED` answer.** The driver answers a write that waited on a transmitter making no
  progress `STALLED` after its `TX_STALL_MS` (1000 ms), the same answer whichever wait stalled.
  The writer writes an entry in two steps whose `STALLED` answers each mean one thing (built,
  #1703). A `STALLED` answer does not move serial's cursor: the sink is stalled (§ Pace)
  and the writer repeats the step that stalled until it is answered without `STALLED`, each attempt
  bounded by the driver's stall bound.
  1. Each chunk of the entry as a plain write. `STALLED` here carries the count of the chunk's
     bytes the driver took (`data[0]`): none with the transmit interrupt, where the chunk was not
     appended to the ring, and, without it, the bytes the driver wrote byte by byte before the one
     the UART did not take. The writer writes the rest of that chunk again and goes on from it,
     never the bytes the driver took, so no byte shows twice. A count past the bytes sent is a
     protocol error, and the entry is given up, counted.
  2. A zero-length write with the flag. `STALLED` here means the entry's bytes are in the ring
     and not yet sent, so the writer writes the barrier again.

  A call that fails, the driver's endpoint withdrawn
  ([serial driver](../../drivers/serial/README.md) § Endpoint), is not a `STALLED` answer: the
  bytes the dead driver accepted died with its ring, so the sink is unserved and the writer writes
  the entry again from its first chunk on the next driver it resolves. The cursor passes the entry
  only once the barrier is answered without `STALLED` by the driver that accepted every chunk of
  it, so it never passes an entry unsent.
- **`LOG_FLUSH`** waits for the cursor of every `hold` sink, serial's by default, which
  passes an entry only once it is sent, and needs no barrier of its own. It reports the log flushed
  once each `hold` sink's cursor has passed the newest entry at the call, or that sink is stalled,
  unserved or `off`, as the kernel reader's acknowledgement does; with no `hold` sink it reports
  flushed at once.
- **framebuffer.** For the person at the screen. Its level is critical, so a healthy boot shows no
  log line on it. When an emergency entry reaches it, the sink first writes the last `backlog`
  entries at info or more severe that precede the emergency entry in the history and that it has not
  written (a `relayed` entry only when the sink shows those, never a `previous` one), then the
  emergency entry, so the screen of a dead machine carries its context. The backlog is a walk back
  through the history, not a buffer of the sink's own. On a (re)attach, its cursor starts `backlog`
  entries before the newest, `relayed` ones included, when it is further behind than that.
- **pstore.** A ring of records in RAM that a warm reset keeps, written by the owner thread as it
  retains each entry, with no writer thread and no driver (§ Persistent store). Its `PSTORE` entry
  takes `level` and `relayed` alone.

The panic sink stays outside this contract: logd's own panic and allocation-failure output goes to
the serial driver directly, when one is resolved, outside the history and with no lock taken.

No device sink is required. Each one writes only while devmgr serves its driver's class and its
`level` is not `off` (§ Settings), and nothing in logd waits on a sink that is neither: a boot
without a UART or a screen, or one whose recipe turns serial or the framebuffer off, logs to the
sinks it has, and with no `hold` sink no sender is ever held.

### External sinks

*Built (#1496): the disk sink, logdisk ([services/logdisk/README.md](../../logdisk/README.md)).
Design intent: the network sink (#1499).*

An external sink is a process that follows the history through the query interface
(§ Queries, follow and control) with the `logd.follow` authority its recipe seeds, which also
serves every read of `logd.query`. It is always `skip`.
logd knows nothing of it but its subscription; logd stays without a namespace, a file system, a
network stack or a TLS stack.

An external sink:

1. subscribes (`LOG_SUBSCRIBE`) and records the instance epoch and the oldest `seq` the reply names;
2. reads the history ascending from the `seq` after its cursor, unfiltered, page by page, and
   applies its own level itself: the walk is unfiltered so that every missing `seq` between two
   entries it reads is an evicted entry, which it counts as dropped;
3. names each entry, and learns its badge, from its slot serial, reading `QUERY_SLOTS` for a serial
   it has not seen or whose kept name generation is below the entry's; a serial no longer in the
   table is rendered as the unnamed sender `?`, with no badge; for a slot of a session's origin it
   reads the profile with `QUERY_ORIGIN` once per session reference and renders `[profile:name]`,
   `[?:name]` for an origin logd no longer keeps (§ Session origin); the same read gives the
   entry's owner for the `origin` field, `sys` for reference 0, `-` for a slot marked `unowned`,
   and `?` for an origin logd no longer keeps or a serial no longer in the table;
4. renders each entry in its format and writes it;
5. waits on its Notification and its event queue together (§ Subscriptions), and on a signal goes
   back to 2.

A reply `QUERY_STALE`, or a post on its event queue that says logd's reference has gone, means the
logd instance it followed is gone: it subscribes again, counts the entries it cannot account for as
an unknown gap, and starts from the new instance's oldest entry. Before logd's handover, init-logd
refuses a subscription `QUERY_STALE` too ([handover-protocol.md](handover-protocol.md) § Answers
before the release), so a sink that starts then subscribes again, after a pause that keeps it from
spinning against init-logd's one thread, until logd serves.

An external sink takes its settings from an entry of its own recipe in the syntax of § Settings,
`LOGD_SINK_<NAME>` with its own name, without the keys it cannot take (`pace` and `backlog`, and
`colour` for an output with none), and names its drop lines with that name: the disk sink's entry
is `LOGD_SINK_DISK`, and its drop line `disk: <n> lines dropped`.

---

## Settings

*Built (#1493): the `SERIAL` and `FRAMEBUFFER` entries with every key, and `LOGD_HOSTNAME`.
Built (#1494): `SINK_SET`. Built (#1498): the `PSTORE` entry, with the keys `level` and
`relayed`.*

Each device sink's settings come from one `env` entry of logd's recipe
(`rootfs/system/config/svcmgr/services/logd.svc`), so they are set per distribution, signed as
configuration, and replayed on every restart. logd reads no file.

```
LOGD_SINK_<NAME>=<key>=<value>,<key>=<value>,...
```

`<NAME>` is the sink's name in upper case: `SERIAL`, `FRAMEBUFFER`, `PSTORE`. An external sink
reads its entry from its own recipe (§ External sinks): `DISK` from logdisk's.

| Key | Values | Meaning |
|---|---|---|
| `level` | one of the eight keywords, or `off` | least severe level shown; `off` shows none |
| `format` | `console`, `rfc5424` | the output format |
| `fields` | a `:`-separated list of `time`, `host`, `level`, `name`, `procid`, `origin`, `msg` | the console format's fields, in the order given |
| `time` | `uptime`, `wall` | what the console format's `time` field shows (default `uptime`) |
| `pace` | `hold`, `skip` | § Pace |
| `backlog` | 0 to 256 | § Device sinks |
| `relayed` | `yes`, `no` | whether `relayed` entries are shown |
| `previous` | `yes`, `no` | whether `previous` entries are shown (default `yes` on serial, `no` on the framebuffer; pstore takes no such key) |
| `colour` | `yes`, `no` | the level tag's colour (§ Colour); the framebuffer only |
| `facility` | 0 to 23 | the rfc5424 format's facility (default 3, daemon) |

- `,` separates keys, so the field list uses `:`.
- A key absent keeps its default (§ Device sinks). An entry that does not parse, or a key or value
  it does not know, keeps the defaults for that sink and is self-logged at warning.
- `LOGD_HOSTNAME=<name>` sets the host name the `host` field and the rfc5424 HOSTNAME show; absent,
  they show the nil value `-`.
- Quiet mode is a sink's level, and `level=off` turns a sink off: it writes nothing, holds no
  sender and stalls nothing, and `SINK_SET` can turn it on again.
- Two levels decide whether a line reaches a sink. The sender's level
  ([ipc-interface.md](ipc-interface.md) § Levels, Filter; at info unless the log-level
  configuration sets another, [init bootstrap](../../init/docs/bootstrap.md) § Log levels) is the
  only thing that stops a line from being sent. A sink's level only selects among the lines logd
  retains, and the history keeps every retained line whatever the sinks show. So a service's debug
  lines reach serial when both are at debug: the service's in the log-level configuration, serial's
  as `LOGD_SINK_SERIAL=level=debug` in logd's recipe; a query of the history (`QUERY_HISTORY`)
  reads them with the sender's level alone.
- Before the handover, init-logd writes the UART and reads no recipe: the sender's level alone
  filters what it writes, but for the lines past its bounds
  ([handover-protocol.md](handover-protocol.md) § Console budget) ([init
  bootstrap](../../init/docs/bootstrap.md) § Bootstrap). logd's serial level applies from the
  handover on, and serial does not show the `relayed` entries init-logd wrote.
- The settings live in logd's state, one `SinkSettings` per device sink (`LogdState::settings`,
  held by the owner thread), the defaults with the recipe's entry applied at start. A sink's writer
  reads them at each entry it takes, so a change there applies from the next entry on; `SINK_SET`
  changes them there, through the same parser.
- `SINK_SET` (§ Queries, follow and control) changes a setting for the life of the logd instance; a
  restarted logd starts from its recipe again.
- The parser is one host-tested type in `logd-codec`, `SinkSettings::parse_over` in
  `logd_codec::settings`, which `SINK_SET` uses too; `SinkKind::defaults` holds the defaults of
  § Device sinks.

An external sink's settings are its own recipe's, in the same keys.

---

## The console format

*Built: the prefix with the tag padded to six, the seconds' alignment, the field list, the
wall-clock display and the colour (#1493), and the instance numbers (#1492).*

The default console line, the same on serial and the framebuffer:

```
[    0.259459] INFO   [init] memmgr started
[    6.308457] WARN   [svcmgr] crasher-boot died in bootstrap, exit reason 0x2000
[    6.401120] ERROR  [vfsd#2] mount of /data/owners failed
[  104.553210] CRIT   [kernel] page fault in kernel mode at 0xffff800000123456
```

- **Fields.** The default is `time:level:name:msg`: `[sec.usfrac]`, the level tag, `[name]`, the
  message. `host` shows the host name and `procid` the sender's badge in hex, `?` when an external
  sink cannot resolve the entry's slot (§ External sinks). `origin` shows the owner the entry was
  retained under (§ Session origin): `sys` for the system's origin, `int:` or `srv:` and the owner
  id in 32 lower-case hex digits for an interactive or a server session's, `-` for a `previous`
  entry whose record carries no origin, and `?` when an external sink cannot resolve the entry's
  slot or its origin. The fields are
  separated by one space, and the tag is padded to six columns, so every line's name starts in one
  column while the seconds are below 100000.
- **Time.** Uptime: the seconds right-aligned to five columns, as Linux's `dmesg` writes them, wider
  past 99999 s; six digits of microseconds. With `time=wall`, an RFC 3339 UTC time with microseconds
  in brackets, `[2026-11-25T09:01:11.123456Z]`, once the wall offset of its time is known, and
  uptime before it and for a time past 9999-12-31, which RFC 3339's four-digit year cannot show. A
  `previous` entry always shows its own uptime.
- **Level.** Every line shows its level, informational included: `EMERG`, `ALERT`, `CRIT`, `ERROR`,
  `WARN`, `NOTICE`, `INFO`, `DEBUG` (`logd_codec::level::tag`).
- **Name.** `[name]` for a sender's first instance, `[name#n]` for its n-th, `[?]` for a sender that
  registered none (§ Display names); a sender of a session's origin shows its session's profile name
  first, `[profile:name]`, and `[profile:?]` before it registers a name (§ Session origin).
- **Message.** A text line's bytes, or a record rendered as `message key=value ...` on one line
  ([ipc-interface.md](ipc-interface.md) § `stream_labels::STREAM_RECORD`). A text line longer than
  `LINE_BUF_SIZE` is retained as several entries, so each part is its own line with the full prefix
  and its level. Each control character of the message is written as `\xNN`, two lowercase hex
  digits: C0 (0x00 to 0x1f, tab, carriage return, line feed and ESC among them), DEL (0x7f), and a
  C1 control (U+0080 to U+009F) as each of its two UTF-8 bytes, so no line can move a reader's
  cursor, clear its screen or start a terminal's control sequence. A byte that is not part of a
  UTF-8 character, a lone 0x80 to 0x9f byte among them, is written as `\xNN` too, and every other
  character as it is. The sender's name is written in its stored form, printable ASCII alone (§
  Display names), and the other fields hold no byte of a sender's. Serial, the framebuffer, logdisk
  and `log` share the one writer (`logd_codec::console`), and init-logd writes each sender's text
  line and record, each kernel line and each line of its own on serial before the handover through
  its `write_message` and `write_record`, so a line written before real-logd serves is escaped the
  same way.
- **Kernel lines** take the same shape, with the name `kernel` and the record's severity.
- **Patterns.** Every pattern xtask or CI matches on a console line changes with the format, in the
  same PR as the line it matches.

### Colour

Serial carries no colour: it is captured to files and matched by CI. On the framebuffer, with
`colour=yes`, only the level tag is coloured, in the terminal's 16-colour palette
([shared/ansi](../../../shared/ansi/README.md) `ANSI_RGB`): emergency and alert bright white on a
red background, critical and error red, warning yellow, notice bright cyan, debug bright black,
each of these on the default background, and informational in the default colours (bright white
on black). The bytes are otherwise those serial shows.

The framebuffer driver's colour is one global state that the terminal shares
([services/drivers/framebuffer/README.md](../../drivers/framebuffer/README.md) § Label 2:
`FB_SET_ATTRS`). The sink sets the tag's colours, writes the tag, and sets the driver's default
colours back before the rest of the line, so a colour the terminal had set is reset by a log line
until the terminal next sets one. Per-client colour state arrives with the display broker
([#153](https://github.com/kottlerg/seraph/issues/153)). At the framebuffer's default level a log
line reaches the screen rarely.

### Display names

*Built (#1492).*

- logd numbers each instance of a display name when its slot registers the name, counting up per
  name over the life of the logd instance; the first shows as `[name]`, the n-th as `[name#n]`. A
  `#` in a registered name, and each byte of it outside printable US-ASCII (32 to 126), is stored,
  and so shown, as `_` (`logd_codec::instance::stored_name`), and the name is counted in that
  stored form: a label's `#` is always its number's, no label equals another's, and no name can end
  its line, move a reader's cursor or start a terminal's control sequence, wherever it is shown. A
  slot that registers the name it holds keeps its number; one that registers another name takes
  that name's next number.
- init-logd numbers the same way, and the handover carries each slot's number and init-logd's
  counts ([handover-protocol.md](handover-protocol.md) § `COUNT` (5)), so logd continues
  init-logd's numbering. One host-tested type, `logd_codec::instance::NameCounters`, holds the rule
  for both.
- The counter table holds `NAME_COUNTERS` (256) names; a name first seen once it is full draws from
  one overflow counter shared by every such name, from 2, so it is numbered from its first instance
  and its numbers never repeat. A count stops at `u32::MAX`, which every later instance of the name
  then shows.
- `QUERY_SLOTS` returns each slot's number ([ipc-interface.md](ipc-interface.md)
  § `log_labels::QUERY_SLOTS` (16)), so a reader tells one instance from another.
- The rfc5424 format's APP-NAME is the label without its number, a session's sender's with its
  session's profile (§ The rfc5424 format).
- A restarted logd numbers afresh; its restart line marks the boundary.

## Session origin

*Built (#2159).*

Every line carries its sender's origin, which logd takes from the endpoint the sender's capability
names, not from anything the sender writes:

- **The system's origin.** A sender on the master log endpoint: init, the services svcmgr
  launches, and every process procmgr gives a SEND on it. Its lines render as they always have,
  `[name]`.
- **A session's origin.** A sender on a session's log endpoint, which sessiond opens on logd's
  session minter for each session (`OPEN_SESSION`, [ipc-interface.md](ipc-interface.md)
  § Session minter) and states as the log source of the session's view service and leader, from
  which procmgr mints each of the session's processes' capabilities
  ([process-lifecycle.md](../../../docs/process-lifecycle.md) § Tree Attributes). The origin holds
  the session's class (interactive, or a server session no one logged in to), its owner's id, its
  profile name and logd's id of the session. A sender of the session's view service holds a badge
  of the session-service kind, and `QUERY_SLOTS` marks its slot a service of the session.
- **The label.** A line of a session's origin renders as `[profile:name]`, the session's profile
  name, a `:`, and the instance of the sender's name (§ Display names), or `[profile:?]` while the
  sender has registered none. Every label of a session's origin carries the prefix, so a session's
  program cannot render as a system service, whatever name it registers. Both formats show
  the label: the rfc5424 APP-NAME is the label without its number. Every view shows it: logd's own
  sinks, and a reader of the history, an external sink or `log`, which reads the profile with
  `QUERY_ORIGIN` once per session reference and shows `[?:name]` for an origin logd no longer keeps
  (§ External sinks).
- **The name refusal.** A sender of a session's origin that registers a name a sender of the
  system's origin registered in this logd instance is refused (`NAME_REFUSED`,
  [ipc-interface.md](ipc-interface.md) § `stream_labels::STREAM_REGISTER_NAME` (11)) and keeps the
  name it had. logd keeps the system's names up to `NAME_COUNTERS` (256), as many as it numbers.
- **A slot's origin** is the one of the endpoint its first message arrived on, keyed by its badge's
  identity (a crash report's by its whole badge, § Crash reports), and a message of its badge from
  another origin is dropped. A session's origin outlives the session while a slot of it is live or
  retired, so the lines a session left keep their label after its end. `QUERY_SLOTS` gives each
  slot's session reference, 0 for the system's origin, and `QUERY_ORIGIN` reads the origin a
  reference names ([ipc-interface.md](ipc-interface.md) § `log_labels::QUERY_ORIGIN` (22)).
- **The owner.** Each entry is retained under its slot's owner: the system's, or its session's class
  and owner id, fixed when the entry is retained, so it outlasts the session's origin. The history
  counts its bytes by owner and drops the entries of the owner that holds the most first
  ([ipc-interface.md](ipc-interface.md) § History); the persistent store keeps it with each record
  (§ The ring), and the console format's `origin` field shows it (§ The console format).
- **The previous boot.** The persistent store keeps each record's origin class and owner id, not
  its profile name or session, so a `previous` entry renders under its sender's name alone, and its
  owner in the `origin` field. A previous slot of a session's class names a previous origin,
  which `QUERY_ORIGIN` answers with the class and owner and no profile; a record of the layout
  before owners carries none, and its previous slot is of no origin (§ The next boot).

## Crash reports

*Built (#2161).*

A crash report about a process, crashd's crash block among them, is written on a `SEND` procmgr
mints for a holder of the debug authority on the process's log source (`CRASH_REPORTER`), badged
with logd's crash-report kind over the process's identity:

- **Its origin** is the process's: the system's for a process outside a session, the session's for
  one of a session, so the readers whose scope shows the process's lines show its crash report, and
  no other reader does.
- **Its slot** is apart from the process's, named `crash-report` by logd and numbered as any name's
  instances (§ Display names), and a session's crash report renders as `[profile:crash-report]`.
  No other sender registers the name, and the crash report registers no other.
- **Its flag.** `QUERY_SLOTS` marks the slot a crash report's, so a reader tells a block a holder of
  the debug authority wrote from a block-shaped line the process wrote itself, which lands in the
  process's own slot.
- **Its owner.** `CRASH_ORIGIN` on the crash report's `SEND` answers the origin's class and owner,
  so its holder files what it keeps of the crash under the owner whose readers see the report.

[ipc-interface.md](ipc-interface.md) § Crash reports specifies the slot, the flag, its eviction
and `CRASH_ORIGIN`.

## Sender identity

*Built (#2159).*

logd learns, for each sender slot it makes, which app the sender was created from, so a reader can
tell a session's program from another that took the same name. The identity is the app's
identifier and entry, the scope the sender's tree gave the app's root and the root's label, and
procmgr's identity flags ([docs/application-model.md](../../../docs/application-model.md)
§ Identity). Console lines do not carry it: a reader asks for it by slot, and `log senders` lists it
([apps/log/README.md](../../../apps/log/README.md)).

- **The ask.** When the owner thread makes a slot for a badge that names a process, it queues an ask
  of the badge, the slot's serial and the moment, in microseconds since boot, and signals the asker
  thread. The moment is taken while the owner serves the sender's first message, so the sender is
  blocked in its call to logd and is the process that holds the badge then. The asker takes the
  queued asks, calls procmgr's `QUERY_SENDER_IDENTITY` for each on logd's SEND carrying
  `DEATH_EQ_AUTHORITY`, and hands each answer back to the owner, which stores it on the slot, live
  or retired, that still waits on that ask ([ipc-interface.md](ipc-interface.md) § Owner thread).
  The owner never calls procmgr itself, since procmgr logs to logd.
- **The answer.** procmgr answers for the process whose life spans the moment, live or among the
  last `RECENT_IDENTITIES` (64) ended processes created from an app, so a sender that ends right
  after its first line is still answered, and a later process that draws the same badge is never
  taken for it ([services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md)
  § Label 61: `QUERY_SENDER_IDENTITY`).
- **The states.** `QUERY_SLOT_IDENTITY` reads a slot's identity by its serial
  ([ipc-interface.md](ipc-interface.md) § `log_labels::QUERY_SLOT_IDENTITY` (23)): pending while
  the asker has not answered; recorded, with the identity; none for a sender not created from an
  app, or a badge that names no process (the kernel's and logd's own lines); and unknown, a miss,
  for a slot no answer names. A miss is its own state, never another app's identity: procmgr no
  longer knew the process (it ended and left the ring before the asker asked), the ask failed or
  its record found no memory, the slot came from another logd instance and its sender has sent
  nothing to this one, or the queue was full when the slot was made.
- **The bound.** The owner's queue holds `IDENTITY_ASKS` (64) asks. A slot made while it is full
  is unknown until a `QUERY_SLOT_IDENTITY` of it queues the ask, its moment the one taken when the
  slot was made, and reads pending from then; the owner never waits for room. Each slot holds its
  state, and a recorded identity holds one allocation of at most `STORED_IDENTITY_MAX_BYTES` (351)
  bytes, freed with the slot ([docs/limits.md](../../../docs/limits.md) § init and logd).
- **A restart.** A restarted logd makes a fresh slot table
  ([handover-protocol.md](handover-protocol.md)) and asks again for each slot it makes, so a sender
  that ended before the restart has no slot in the new instance. A slot the handover installed is
  asked about once its sender sends to the new instance.
- **The previous boot.** A `previous` slot has no identity to read (§ Persistent store).

---

## The rfc5424 format

*Built for a device sink (#1493). Design intent: the network sink (#1499).*

A sink in the `rfc5424` format writes each entry as one RFC 5424 message:

| Field | Value |
|---|---|
| PRI | facility × 8 + severity; the facility is 0 (kernel) for the kernel's entries, the sink's `facility` for every other |
| VERSION | `1` |
| TIMESTAMP | `us` plus the wall offset of its time, RFC 3339 UTC with microseconds; `-` while no offset is known, for a time past 9999-12-31 and for a `previous` entry |
| HOSTNAME | `LOGD_HOSTNAME` (or the external sink's own setting), `-` when unset |
| APP-NAME | the sender's label without the instance number: its display name, `profile:name` for a sender of a session's origin, `profile:?` for one that registered no name and `?:name` for one whose origin logd no longer keeps (§ Session origin); each byte outside printable US-ASCII (33 to 126) written `_`, at most 48 bytes; `-` for an unnamed sender of the system's origin |
| PROCID | the badge in lower-case hex; it tells instances of one name apart; `-` when the sink cannot resolve the entry's slot (§ External sinks) |
| MSGID | `-` |
| STRUCTURED-DATA | `[timeQuality tzKnown="1" isSynced="0"]` beside a TIMESTAMP while the offset comes from an unsynchronised clock, `-` beside a `-` TIMESTAMP and once the clock is synchronised |
| MSG | the byte order mark, then the message as the console format writes it, each control character and each byte that is not part of a UTF-8 character `\xNN` (§ The console format), so MSG is valid UTF-8 and drives no terminal that shows it |

timed sets its offset once, from the RTC, and synchronises to no external source
([services/timed/README.md](../../timed/README.md)), so every message with a TIMESTAMP carries
`timeQuality` today (`logd_codec::rfc5424::TIME_QUALITY`). A
message longer than the transport carries is cut at a character boundary of MSG.

The format carries no origin class and no owner id (§ Session origin): RFC 5424 has no header
field for them, and a structured-data element of the project's own needs an IANA enterprise number
for its SD-ID (RFC 5424 §6.3.2, §7.2.2), which the project does not have (§ Standards). A message
of a session's origin names its session's profile in APP-NAME, and a reader that needs the owner
reads the console format, whose `origin` field shows it; logdisk's default format is the console
format with that field ([logdisk](../../logdisk/README.md) § Configuration).

---

## Wall time

*Built (#1493) for logd's device sinks, and (#1496) for the disk sink (§ External sinks).*

- svcmgr's `log_sink` round carries in slot 6 the SEND of the `timed` publication, absent when no
  recipe provides `timed` ([service-definitions.md](../../svcmgr/docs/service-definitions.md) §
  `log_sink`).
- A helper thread of logd calls `timed_labels::GET_WALL_TIME`, with no bound, and stores the
  wall offset, the wall time less the uptime of the same instant (`read_wall_clock`). timed answers
  from memory once it serves, which it does within about a minute of its start, and answers
  `WALL_CLOCK_UNAVAILABLE` while devmgr has not served the RTC's driver
  ([services/timed/README.md](../../timed/README.md)). So logd asks again after that answer, a
  minute later and at most 10 times (`WALL_CLOCK_RETRIES`), counted anew after each sleep. timed's
  own log calls are served by logd's owner thread, which waits on no call of logd's, so the call
  cannot deadlock. Neither the owner thread nor the main thread calls timed.
- On the answer, logd logs one notice line giving the wall time and the uptime it corresponds to,
  so every uptime in a capture converts, up to the next sleep, after which another gives the new
  pair:
  `[    3.201440] NOTICE [logd] wall clock 2026-11-25T09:01:11Z at uptime 3.201440`.
  The first `WALL_CLOCK_UNAVAILABLE` is logged at notice (`wall clock unavailable`), and the
  offset stays unknown until a later ask has the time; a failed call leaves it unknown and logs at
  warning. With no slot 6, the offset stays unknown and nothing is logged.
- Until the offset is known, a sink that shows wall time shows uptime (console) or `-` (rfc5424).
  A restarted logd reads the offset again.
- The uptime stands while the machine sleeps, so each sleep voids the offset for the entries after
  it ([docs/power-management.md](../../../docs/power-management.md) § The Monotonic Clock). Before
  it takes the wall time of a line, a sink reads `SYS_SYSTEM_INFO(WokeAtUs)`, the uptime of the last
  wake. At the first line after a wake the helper thread asks timed again, as at start, its notice
  line included; it keeps the SEND for that. Each stretch of uptime between two sleeps has the
  offset that was read in it (`logd_codec::wall::WallClock`, which keeps the last 8): an entry from
  before a sleep keeps its time, and one from after it shows uptime or `-` until the new offset is
  known. logd does not see a sleep that another follows before any line is rendered: the entries
  between the two keep the offset from before the first.
- An external sink reads the offset from timed itself, through a `timed` seed of its own recipe,
  after each sleep too, and bounds the call when it writes nothing before the answer, as logdisk
  does (30 s).

---

## The kernel's lines

*Built: the reader and its acknowledgement by the `hold` sinks' cursors.*

logd's kernel log reader retains each kernel record as an entry of the kernel's slot
(`LOG_BADGE_KERNEL`), and the sinks write it as any entry
([handover-protocol.md](handover-protocol.md) § Kernel log). It acknowledges a record on its next
read only once every `hold` sink's cursor (serial's by default) has passed the record's entry, or
that sink is stalled, unserved or `off`, so a record the kernel's flush before a failure report
writes is one no sink took ([docs/console-model.md](../../../docs/console-model.md) item 4); with
no `hold` sink it acknowledges each record on its next read. The reader is a thread of its own and
waits on no sink's progress for a sender.

---

## Persistent store

*Built (#1498).*

The persistent-store sink keeps the end of the boot's log in RAM that a warm reset leaves as it
was, so the lines retained before a kernel panic, a hang or a reset no service ordered are shown
after the next boot. It is a sink of its own, configured by its own entry (§ Settings), and changes
nothing that serial or the framebuffer write.

### The region

The bootloader reserves the persistent-store region, `PSTORE_REGION_BYTES` (64 KiB) of RAM at
the same physical base on every boot, and the kernel keeps its first page, a header holding the
count of boots ([core/boot/docs/boot-flow.md](../../../core/boot/docs/boot-flow.md) § Persistent
store). logd receives a capability to the whole region, mapped write-through, as its bootstrap
slot 8 ([README](../README.md) § Bootstrap caps), maps it for its life, and keeps its ring in the
rest of it, from byte 4096 (`logd_codec::pstore::RING_OFFSET`). A boot with no region gives logd
no capability, and logd has no pstore sink: nothing is written and nothing is shown, and the
other sinks are as they are. A region logd cannot map, or whose kernel header it cannot read, is
said in one line of logd's at warning, with the same outcome.

What the firmware does to the region decides what reaches the next boot. The platform
requirements ask that a warm reset keep RAM
([docs/platform-requirements.md](../../../docs/platform-requirements.md)), and QEMU's does. Firmware
that scrubs RAM at a reset, a memory test, or firmware that places its own data in the region
leaves it with no ring the reader accepts, or with records that fail their checks; firmware that
cannot give the same pages again, or has no variable storage for their base, gives a fresh or no
region. A power cycle loses the
region's contents. In each case the next boot shows less, or nothing, of the previous one: it never
reads a byte it has not checked.

### The ring

Every word below is little-endian. The ring's header is 64 bytes:

| Offset | Bytes | Field |
|---|---|---|
| 0 | 8 | magic, `SRPSRING` (`RING_MAGIC`) |
| 8 | 8 | layout version, 2 (`RING_VERSION`), the upper 4 bytes zero; a ring of version 1 (`RING_VERSION_NO_ORIGIN`), the layout before owners, is read, not written (§ The next boot) |
| 16 | 8 | boot: the kernel's count of boots when the ring was opened |
| 24 | 8 | `tail`: the position of the oldest record |
| 32 | 8 | `head`: the position after the newest record |
| 40 | 24 | reserved, zero |

The data area follows, the rest of the ring to a multiple of 8 bytes: 61 376 bytes in the 64 KiB
region. `tail` and `head` are positions that only grow, each a multiple of 8, `head` at most the
data area's length past `tail`; a record's offset in the data area is its position modulo that
length, so a record may wrap the area's end. Each record is an 80-byte header, the sender's name and
the entry's bytes, padded with zeros to a multiple of 8:

| Offset | Bytes | Field |
|---|---|---|
| 0 | 4 | tag, `PSRC` (`RECORD_TAG`) |
| 4 | 2 | length: the header, the name and the bytes, unpadded |
| 6 | 1 | the name's length, 0 to `MAX_NAME_LEN` (48) |
| 7 | 1 | level, 0 to 7 |
| 8 | 4 | CRC-32C of the record's bytes but these four |
| 12 | 1 | kind: text line or record (`ipc::log_query::ENTRY_TEXT`, `ENTRY_RECORD`) |
| 13 | 1 | origin: `live` or `relayed` (§ The record) |
| 14 | 2 | zero |
| 16 | 8 | the record's own position |
| 24 | 8 | `seq` in the logd instance that wrote it |
| 32 | 8 | `us`, the writing boot's clock |
| 40 | 8 | the sender's badge in the writing boot |
| 48 | 4 | the name's instance number (§ Display names) |
| 52 | 4 | zero |
| 56 | 1 | origin class of the owner the entry was retained under (`logd_codec::origin::OriginClass`): 0 none, 1 the system's, 2 interactive, 3 server |
| 57 | 7 | zero |
| 64 | 16 | the owner's id; zero for the system's origin and for none |

A record holds the entry, not a rendered line, so each sink of the next boot renders it in its own
format. The longest is 608 bytes (`RECORD_BYTES_MAX`): the header, a 48-byte name and a 480-byte
record payload. The data area holds some 400 lines of 60 characters from senders with short names.
A record of a version 1 ring has the header's first 56 bytes alone
(`RECORD_HEADER_BYTES_NO_ORIGIN`), and carries no origin.

### Writing

- **What it writes.** Every entry at or above its `level`, `relayed` entries when it shows those
  (§ Settings), never a `previous` one, in `seq` order. The entry, its sender's name and instance
  number at that moment, and its badge make the record.
- **When.** The owner thread writes each entry to the ring as the step that retained it ends,
  before the step's reply leaves. A sender whose log call returned has its line in the region,
  whatever the boot does next. The sink has no writer thread and no driver, holds no sender, and
  neither `LOG_FLUSH` nor the kernel reader waits on it; its cost is one record's copy and CRC per
  entry, in the step that retains it.
- **Order of stores.** An append moves `tail` past the oldest records until the new one fits and
  stores it, writes the record, and only then stores `head` over it, with a fence between the
  steps; every store is a 64-bit volatile store to the write-through mapping. A reset at any store
  leaves every record between `tail` and `head` whole: the one being written is past `head`. Opening
  a ring clears its magic, zeroes the data area, writes an empty header under this boot's count,
  then the magic, each step fenced, so a reset while it opens leaves no ring or an empty one.
- **Drops.** An entry the journal evicted before the step that would write it, and one no record
  holds, are counted in the sink's drop count, which `SINK_LIST` reports; the sink writes no drop
  line.
- **A restarted logd.** logd reads the ring at its start against the kernel's count of this boot.
  A ring this boot opened, written by an earlier logd instance, is appended to when it is of this
  layout and every byte of it between `tail` and `head` reads as a record, from the first entry
  after the handover's, and opened afresh otherwise; its records are not shown again.

### The orderly end

An end of the boot that a service orders clears the ring, so the next boot shows nothing of a boot
that ended as it was asked to. The service asks with the flag `ORDERLY` on its last `LOG_FLUSH`
([ipc-interface.md](ipc-interface.md) § Flush barrier): pwrmgr before the power-off or reset a
`SHUTDOWN` (without `SHUTDOWN_AFTER_FAILURE`) or `REBOOT` request or the power button orders, and on
x86-64 acpid, which pwrmgr asks to end the machine, before its write of the sleep or reset register
for such an end. logd clears the ring on the first such flush after its start or after a resume, and
writes nothing more of the boot to it until a resume reopens it. When the power-off or reset returns
and the platform runs on, pwrmgr flushes once more with the flag `RESUME`: logd reopens the ring
under this boot's count and writes to it again every entry its history still holds, from the oldest,
so a failure that follows is kept for the next boot; an orderly end after the resume clears the ring
again. pwrmgr's power-off on a core service's death is no orderly end, nor is the `SHUTDOWN`
svcmgr's graceful shutdown asks for after a `critical` service's unrecoverable death, which carries
`SHUTDOWN_AFTER_FAILURE`: each flush carries no flag, and the ring keeps the lines that led to the
death.

### The next boot

logd reads a copy of the ring at its start, before its sinks open. The input is RAM a crash, the
firmware or a stray write may have changed, so the reader checks every header field, and each
record's tag, its lengths, its position, its CRC, its zero fields and its padding; it skips 8 bytes
past any record that fails, and counts what it skipped. Its contract is
`logd_codec::property::pstore_holds`, which the fuzz target `pstore` and the reader's proofs drive
([docs/testing.md](../../../docs/testing.md) § Bounded verification).

- **A ring of an earlier boot.** logd installs its records in its history as `previous` entries,
  between two notices of its own, and then opens the ring afresh. A ring with no record, which an
  orderly end leaves, shows nothing. A ring of version 1, which the boot before an upgrade leaves,
  is read the same, each of its entries of no origin.
- **No ring, or another layout.** A region the kernel zeroed (`PSTORE_FRESH`) holds no ring and
  shows nothing. A header with the magic whose version is neither 2 nor 1, or a version 1 ring
  that names this boot, which no logd of this layout opened, is said in one notice,
  `previous boot: ring header invalid`, and the ring is opened afresh.
- **Bytes that held no record.** Their count is said in a notice before the entries,
  `previous boot: <n> bytes unreadable`, a record payload that does not decode among them.

For each distinct badge, name, instance number and owner among the records, logd creates one
previous slot: a slot with a new slot serial, that name and instance number, the previous boot's
badge, the state `SLOT_PREVIOUS` and name generation 0. A slot whose owner is of a session's class
carries the session reference of its owner's previous origin, one per owner
([ipc-interface.md](ipc-interface.md) § `log_labels::QUERY_ORIGIN` (22)); one of the system's origin
carries 0, and one of no origin carries 0 and is marked `unowned`. Each `previous` entry carries the
serial of its slot, so every sink, external ones through `QUERY_SLOTS` (§ Queries, follow and
control), names it as it names any entry, and the rfc5424 PROCID, the previous boot's badge, tells
that boot's instances of one name apart. Previous slots are kept beside the retired slots, outside
their `RETIRED_SLOTS` bound and their one-slot-per-badge rule ([ipc-interface.md](ipc-interface.md)
§ Retired slots). Their entries take no per-slot bound, since the ring holds the end of the previous
boot and one sender may fill it, and are bounded by the history's byte bound. A previous slot is
listed while it holds an entry. A `previous` entry's `us` is the previous boot's clock and is never
read as this boot's.

Serial shows the `previous` entries at its level, which no console of this boot has shown,
between the two notices; the framebuffer and the pstore sink pass them:

```
[    1.204417] NOTICE [logd] previous boot: 23 lines follow
[  104.553210] CRIT   [kernel] page fault in kernel mode at 0xffff800000123456
[    1.204630] NOTICE [logd] previous boot: end
```

A ring of a boot before the last says how many boots ago, `previous boot: 23 lines follow,
boots_ago=3`, and one that names a boot after this one's count says `boots_ago=unknown`.

The sink closes the loss [ipc-interface.md](ipc-interface.md) § Lines lost by decision states for
a kernel panic: the entries retained but not yet written to serial, or to any sink, when the
kernel panics reach the next boot. Its history holds them, for `log` and the external sinks, and
its serial console shows them when it has one.

---

## Queries, follow and control

*Built (#1494; [ipc-interface.md](ipc-interface.md) § Queries, § Subscriptions, § Sink control;
the instance number in `QUERY_SLOTS` rows, #1492; the previous slots, #1498; `QUERY_SLOT_IDENTITY`,
#2159).*

All of these are answered by the owner thread from logd's state, with no call
out, as the queries are today.

All of these are served on SENDs that may carry `GRANT`, so any holder can move logd any
capability with any label. The request gate deletes the capabilities of a request it refuses, and
the owner thread those of a request it serves but an accepted `LOG_SUBSCRIBE`'s signal and an opened
session's receive side, so no sender can fill logd's capability space.

### Reads

- `QUERY_HISTORY` gains two request flags in `data[0]`: bit 2, an ascending walk from the `seq` in
  `data[2]`, that entry included (0: from the oldest entry), so a reader asks for the `seq` after
  the last one it read; bit 3, a severity filter, `data[3]` the least severe level
  returned. With bit 2, `data[4]` carries the instance epoch the caller follows; logd answers
  `QUERY_STALE` (4) when it is not its own, and 0 asks no check.
- An entry in the reply carries its slot serial in word 2, in place of the badge, which the slot's
  `QUERY_SLOTS` row carries, so an entry keeps its four header words and the longest still fits one
  reply; the origin is in bits 12-15 of its kind field (bits 8-11 the kind), and the name generation
  in bits 32-63 of word 3.
- `QUERY_SLOTS` rows carry the instance number in bits 32-63 of word 1, the slot serial in a tenth
  word and the name generation in an eleventh, so `SLOTS_PAGE` is 5.
- `QUERY_SLOTS` lists the previous slots (§ Persistent store), state `SLOT_PREVIOUS` (3), after
  every live and retired slot, in ascending slot serial, since several can share a badge. A resume
  whose `data[2]` is `SLOT_PREVIOUS` takes `data[1]` as the slot serial of the last previous slot
  read, not its badge, and goes on from the next serial.
- A `QUERY_HISTORY` badge filter never matches a `previous` entry: its badge is the previous boot's,
  which can name another sender in this one.
- The severity filter serves interactive reads, which count no gap; a reader that counts gaps walks
  unfiltered (§ External sinks).

### Subscriptions

- `LOG_SUBSCRIBE` moves one capability to logd over a `logd.query` or `logd.follow` SEND, which
  svcmgr mints with `GRANT` for it, or a session's `logd.read`, which sessiond mints with `GRANT`:
  a signal capability of a Notification the subscriber made. logd checks its type and rights and
  deletes what it does not keep, since any holder of the name can move it any capability. The
  reply moves the subscriber a token, a capability with no rights to a Notification logd made
  for the subscription's index, which nobody signals or waits on. logd makes the token so
  that no other reference to it exists: one the subscriber chose could share its object with the
  signal or another subscription's token, and hold the subscription past its subscriber.
- Subscriptions come from three pools, each a [docs/limits.md](../../../docs/limits.md) row, kept
  apart by the badge of the SEND they arrive on: `SUBSCRIBERS_MAX` (8) for `logd.query`,
  `SINK_SUBSCRIBERS_MAX` (4) for `logd.follow` (`LOG_FOLLOW_AUTHORITY`), which only a recipe seeds,
  so whole-history followers cannot take an external sink's place, and `READER_SUBSCRIBERS_MAX`
  (2048) for the sessions' readers (§ Authority to read and steer), of which one session holds at
  most `SESSION_SUBSCRIBERS_QUOTA` (2), so no session's followers take another's. Each pool is
  bounded by its holders' quotas: every holder of `logd.query`, and every holder of
  `logd.follow`, carries that name's one badge, so each of those pools is one holder's quota, and
  the readers' pool is every open session's (`SESSION_SUBSCRIBERS_QUOTA` × `LOG_SESSIONS_MAX`).
  A full pool, or a session's spent quota, refuses one more with `QUERY_FULL`.
- **The pools' growth.** logd makes the `logd.query` and `logd.follow` pools at start. Made up
  front, the readers' pool would cost every boot about 240 KiB of token Notifications and observer
  nodes for a bound a few sessions approach, so it starts empty and grows by chunks: the first of
  `READER_CHUNK_FIRST` (16) indices, each later one doubling the pool, `READER_CHUNKS` (8) of
  them at the bound. Each chunk is its indices' token Notifications and an event queue of as many
  observer nodes, a member of the main thread's wait set, and stays for logd's life. A reader's
  `LOG_SUBSCRIBE` reaches the owner through the session thread (§ Authority to read and steer);
  when it finds no free index within its session's quota, the owner names the next chunk, the
  session thread makes it and lends it to the owner, and the owner installs it and takes the
  subscription, so the owner makes no object. A reader within its quota is refused when logd
  cannot make the chunk, and `QUERY_FULL` while the pool's bound is reached briefly: an ended
  session's subscriptions keep their indices until logd has revoked their tokens' copies and the
  main thread has drained their posts, at the latest after the freeing CPU's next timer tick
  (below), so once the open sessions' subscriptions and the held ones of ended sessions together
  hold every index, however few sessions are open, the pool holds no free one until one of those
  has ended
  ([ipc-interface.md](ipc-interface.md) § Session readers;
  [docs/limits.md](../../../docs/limits.md), the `READER_SUBSCRIBERS_MAX` row).
- **A session's end.** When a session ends, logd revokes the subscriber's copies of the token of
  each subscription its readers hold, so the subscription ends as on a subscriber's own end (below)
  and its index is free for the open sessions; the subscriber's binding posts as on logd's end
  (below). Without that, a subscriber that outlived its session would hold an index the pool's
  bound counts for an open session's quota. The subscriber chooses how many copies it derives from
  its token, and so how long the revoke takes, so the owner hands it to logd's token reaper
  ([ipc-interface.md](ipc-interface.md) § Owner thread), and the session's end is answered without
  waiting for it. The index takes no subscription until the reaper reports the revoke's end, even
  when the subscriber's own deletes ended its subscription before: the revoke would take the next
  subscriber's copy too.
- **The answer to a subscription.** The reply carries
  the subscription's index, the instance epoch (the monotonic time logd started, which no other
  instance shares), the oldest `seq` held and the `seq` the next entry takes.
- logd signals every subscriber's Notification when it retains an entry, a session reader's only
  when its session's read scope shows the entry. The signals coalesce: a subscriber reads
  everything after its cursor on each wake.
- **A subscriber's end.** logd binds a sole-reference observer (`SYS_CAP_BIND_SOLE_REFERENCE`,
  [docs/capability-model.md](../../../docs/capability-model.md)) on its own capability to the token,
  posting to an event queue of logd's that its wait-set holds, the correlator naming the
  subscription's index and a generation. When the subscriber dies its slots go, the token falls to
  logd's one reference, and logd ends the subscription and deletes the signal, keeping the token for
  the index's next subscription. The token, not the Notification, is observed because the
  subscriber's wait on the Notification is a reference the kernel counts, so the Notification does
  not fall to one while the subscriber waits on it. Every holder of
  a name shares that name's one badge (`log_labels::LOG_QUERY_AUTHORITY`, `LOG_FOLLOW_AUTHORITY`),
  so a subscriber cannot be told apart by its badge, and the death cascade cannot end it. A
  subscriber ends its own subscription the same way, by deleting its token; logd ends it on the
  post, which the kernel makes within a timer tick of the deletion, and its main thread's wake, and
  until then the subscription counts against its pool and its session's quota. A reply that does
  not reach the subscriber deletes its copy and ends the subscription the same way.
  No label ends a subscription: logd cannot compare a capability a caller presents with the token
  it holds, so a label could not tie an end to its subscriber, and any holder of the name could end
  any subscription by its index.
- **logd's end.** The subscriber binds a sole-reference observer on its copy of the token, posting
  to its own event queue. When logd dies, or ends the subscription, the token falls to the
  subscriber's reference and the post tells the subscriber to subscribe again (§ External sinks).
  The epoch then tells it whether the instance changed and its cursor's `seq` numbering with it.
- A follower therefore wakes only for entries and for those two ends: idle, it makes no call and
  takes no wake-up, 0 a minute, and neither side polls.

### Control

- `SINK_LIST` returns, per device sink, its name, its settings, its cursor, its drop count and its
  state (served, unserved, stalled).
- `SINK_SET` carries a sink's name and a settings string in the recipe's syntax (§ Settings), parsed
  by the same type; a string that does not parse is refused and changes nothing.
- Both are served only on a client badge carrying the control right, `LOG_CONTROL_AUTHORITY`, which
  svcmgr mints and publishes seed-only as `logd.control`; the request gate refuses them on any
  other badge.

---

## Authority to read and steer

*Built (#1494, `apps/log` #1495, and the sessions' read scopes #2160).*

- `logd.query` (reads and subscriptions of the whole history), `logd.follow` (the same, from the
  external sinks' pool of subscriptions) and `logd.control` (sink control) are seed-only names
  svcmgr mints. Only a recipe that seeds a name holds it, and a holder passes it on explicitly.
- `logd.read` is a session's own read capability: sessiond mints it on the session's log endpoint
  and its view service grants it, by the image's grants, to the apps a session launches. logd
  answers it through the session's read scope, which the profile's `log_scope` sets and only
  sessiond gives logd, so a session's program reads its own owner's entries, and the system's or
  other owners' only as its profile allows, never by what it asks
  ([ipc-interface.md](ipc-interface.md) § Session readers).
- `apps/log` is the interactive client, in the manner of `journalctl` or a network device's
  `show logging`: it shows, filters and follows the history in the console format and lists and sets
  the sinks. It takes `logd.read` and `logd.control` from its named capabilities, either absent
  ([apps/log/README.md](../../../apps/log/README.md)).
- A program a user runs has no recipe. The authorities reach it as named capabilities: its app's
  entry asks for each by name, and the session's view service grants the ask when the image's
  grants name it for the app
  ([services/viewd/docs/launch.md](../../viewd/docs/launch.md#named-capabilities) § Named
  capabilities). A session's view service holds `logd.read` always, and `logd.query` and
  `logd.control` only as a test profile's seeds; the terminal, sessiond, the shell and usermgr
  name none of them.

---

## What later sinks need

Each later sink is built against the interface above and changes none of it.

| Sink | Needs | Provided by |
|---|---|---|
| Disk (#1496, built) | every entry in `seq` order from its start, `relayed` and `previous` included; the gaps it could not read; each entry's sender name after the sender died; to learn of a logd restart; wall time for its timestamps | the ascending unfiltered walk from `seq` 0, the oldest, the dense `seq`, the slot serial and `QUERY_SLOTS`, the token and the epoch, its own `timed` seed |
| Network syslog (#1499, #1500) | the RFC 5424 fields of each entry; the facility, severity and host name; APP-NAME and PROCID per instance; TLS | the record and § The rfc5424 format; its own recipe's settings; the TLS stack in its own process (#1500), none in logd |
| pstore (#1498, built) | each entry as a record at memory speed; a way to bring the previous boot's entries back | a device sink inside logd; the `previous` origin |
| Serial transmit (#1497, built) | nothing from logd's interface; for the serial sink, a write answered once its bytes have left the UART (§ Device sinks), while a plain write is answered once its bytes are in the transmit ring | the serial driver's `SERIAL_WRITE_SENT` flag (label bit 32) on `SERIAL_WRITE_BYTES`, which logd's serial sink ends each line with as a zero-length barrier (#1703, built), so `LOG_FLUSH` waits for the `hold` sinks' cursors alone |

---

## Summarized By

[apps/log/README.md](../../../apps/log/README.md),
[services/logd/README.md](../README.md), [logd IPC interface](ipc-interface.md),
[services/logdisk/README.md](../../logdisk/README.md)
