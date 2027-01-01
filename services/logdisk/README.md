# logdisk

logd's disk sink: a service that follows logd's journal and appends it to numbered files on the
root file system, rotated by size, so the log outlives a reboot.

---

## Role

logdisk is an external sink ([services/logd/docs/sinks.md](../logd/docs/sinks.md) § External
sinks): a process of its own that reads logd's history through the query interface with the
`logd.follow` authority its recipe seeds, so logd gains no namespace, no file system and no
change to its interface for it. No sink is mandatory: an image without logdisk's recipe keeps its
log in logd's history and logd's own sinks alone, as before.

At start logdisk subscribes on `logd.follow`, writes its start line, `disk: started`, and walks the
history from its oldest entry, `relayed` and `previous` ones included, so the files begin with the
previous boot's tail from logd's persistent store and then what logd still holds of this boot. It
renders each entry it shows in its format and appends it to the newest file, then waits on its
subscription's signal and reads on from where it stopped. The walk is unfiltered, so every `seq`
missing between two entries it reads is an entry the history evicted before logdisk reached it;
logdisk counts them, and the entries before its start that logd no longer holds, and writes the
count as one drop line, `disk: <n> lines dropped`, before the next entry of this boot it writes
([sinks.md](../logd/docs/sinks.md) § Drops), so a `previous` entry never follows it directly. An
entry below its level, or a `relayed` or `previous` one its settings do not show, is skipped,
uncounted. A line of a session's sender carries the session's profile in its label in both formats,
`[profile:name]` and the rfc5424 APP-NAME, as logd's own sinks write it; logdisk reads the profile
with `QUERY_ORIGIN` once per session reference, and writes `[?:name]` for an origin logd no longer
keeps ([sinks.md](../logd/docs/sinks.md) § Session origin). A console line's `origin` field, in the
default field list, shows the owner its entry was retained under, read the same way: `sys`, the
session's class and owner id, `-` for a `previous` entry of no origin, or `?` for an origin logd no
longer keeps. An rfc5424 line carries no owner ([sinks.md](../logd/docs/sinks.md) § The rfc5424
format).

A subscription refused `QUERY_STALE` or interrupted is made again after a 10 ms pause: before
logd's handover, init-logd refuses it so ([handover-protocol.md](../logd/docs/handover-protocol.md)
§ Answers before the release), and logdisk follows logd from its oldest entry once logd serves.
When the logd instance it follows ends (its subscription's token falls, or a read is refused
`QUERY_STALE` or interrupted), logdisk subscribes to the next one, writes
`disk: logd restarted; the lines it held unread are lost, uncounted`, and reads the new instance
from its oldest entry with that instance's slot table.

A restart of logdisk itself, by svcmgr under its recipe's `restart = on_failure`, begins a new
file and writes logd's history again from its oldest entry: the files then hold a second time the
entries the dead instance wrote that logd still holds. No cursor is kept across a restart, since a
cursor file names no boot and would double the writes.

A write that fails is logged at warning once, where a run of failures starts, since the warning is
itself a line logdisk is woken to write; the lines of the page that failed are counted as dropped,
though a write that failed partway may have put some of them in the file, and the next page goes to
a new file, numbered one more, so the line the failure may have cut stays the last of its file.
Beyond the warnings of its start (a setting refused), a wall clock unread and its own failures,
logdisk logs nothing.

svcmgr starts logdisk from `rootfs/system/config/svcmgr/services/logdisk.svc`, which seeds
`logd.follow` and `timed` and grants `/data/machine/log` alone, without `READ`
([`.svc` Service Definitions](../svcmgr/docs/service-definitions.md) § `seed`, § `namespace`).

---

## Files

logdisk writes in the root of the namespace its recipe grants, so the recipe alone chooses where
the log is kept. The shipped recipe grants `/data/machine/log`, a directory of the root partition
the build creates empty, as it does crashd's `/data/machine/crash`
([docs/build-system.md](../../docs/build-system.md) § Build Output: the Sysroot). The root partition
is the mount vfsd must have; `/data/owners` is not used, since the data partition may be absent or
torn down, and svctest unmounts it.

- The files are `1.log`, `2.log` and on, in decimal with no leading zero. A file of any other name
  is left alone. The suffix is read in any case. fatfs keeps a name with the case it was created
  with ([storage-layout.md](../fs/fat/docs/storage-layout.md)), but another FAT writer, such as a
  host that wrote to the partition, may store `1.log` as the upper-case short name `1.LOG`. FAT
  names match without regard to case, so that file is the sink's file 1: taking it for any other
  name would have a start append to it, or a rotation keep it past the count.
- Each start of logdisk, at a boot or a restart, begins a new file, numbered one more than the
  highest the directory holds. It never appends to a file an earlier start wrote: its namespace
  grants no `READ`, so it cannot tell whether that file ends in a whole line, and a writer killed
  within a write, or a power-off, may have cut it.
- A line that would take the file past `LOGDISK_FILE_BYTES` goes to a new file numbered one more;
  a line longer than that has a file to itself. A write that fails sends the next page to a new
  file too. A file holds whole lines, but for a last line a kill, a power-off or a failed write
  cut.
- A file of the console format starts with the line `# logdisk layout 2` (`LAYOUT_LINE`), which
  names the layout of the lines after it: layout 2 is the console format whose field list can name
  `origin`. A file that starts with no such line holds lines of layout 1, written before the field
  existed. A file of the rfc5424 format starts with no such line, since a collector reads each of
  its lines as a syslog message alone. The line counts towards the file's size, and a line that
  would take a new file past `LOGDISK_FILE_BYTES` after it still has that file to itself.
- A new file takes its number only once it exists. Once it does, every file numbered at or below the
  newest less `LOGDISK_FILES` is deleted, before the layout line is written, so on a full partition
  the deletion frees the space the line takes. A start whose layout line cannot be written does not
  fail: its first page goes to a new file, as after any failed write. No file is renamed, so the
  numbers kept are consecutive whenever logdisk stops.
- The FAT driver writes through to the device on every write
  ([services/fs/fat/docs/crash-safety.md](../fs/fat/docs/crash-safety.md)), so a line is on disk
  once its write is answered.

The files are plain text, one entry a line, in the format the settings choose; a host reads them
from the image's root partition.

---

## Settings

Each setting is an `env` entry of logdisk's recipe, signed as configuration and replayed on every
restart.

| Entry | Values | Default | Meaning |
|---|---|---|---|
| `LOGD_SINK_DISK` | logd's sink settings syntax ([sinks.md](../logd/docs/sinks.md) § Settings), the keys `level`, `format`, `fields`, `time`, `relayed`, `previous` and `facility` | `level=debug,format=console,fields=time:host:level:name:procid:origin:msg,time=wall,relayed=yes,previous=yes,facility=3` | the lines shown and their format; `pace`, `backlog` and `colour` are refused, since an external sink is always `skip`, starts from the oldest entry, and writes no colour |
| `LOGDISK_FILES` | 2 to 64 | 4 | the files kept, the one written included |
| `LOGDISK_FILE_BYTES` | 4096 to 16 777 216 | 1 048 576 | the size a file is rotated at |
| `LOGD_HOSTNAME` | a host name, as logd reads its own | none | the `host` field |

An entry that does not parse, or is out of its bounds, is logged at warning and its default kept.
The bounds are in [docs/limits.md](../../docs/limits.md) § Other services. A recipe that asks for
more than its partition holds has its writes fail, which logdisk counts as dropped lines.

The wall time a line shows is the uptime of its entry plus the wall offset of its time, which
logdisk reads at start through its `timed` seed, as logd does, and again after each system sleep,
before it reads the next entries ([sinks.md](../logd/docs/sinks.md) § Wall time). It waits at most
30 s for an answer, since it writes no line meanwhile; an entry from before a sleep keeps its own
time. Without the seed, while timed knows no wall time, or when the answer does not come in that
time (logged at warning), a console line shows its uptime and an rfc5424 line `-`. logd's notice of
the wall clock, once timed answers logd, is itself a line of the file, and the wall time and uptime
it names convert every other uptime between the same two sleeps to the second. A `previous` entry
takes no wall time, whatever `time` is: a console line shows the previous boot's uptime and an
rfc5424 line `-`.

---

## Source Layout

```
logdisk/
├── Cargo.toml
├── README.md
└── src/
    ├── lib.rs     # Settings, rotation, the files, rendering, drop accounting (host-tested)
    └── main.rs    # Bootstrap, the wall clock, the follow loop
```

The subscription, the slot table and the ascending walk are `shared/log-follow`'s
([shared/log-follow/README.md](../../shared/log-follow/README.md)), which `apps/log` follows the
log with too. Every decision on what a line holds and where it goes is `src/lib.rs`'s: the settings'
parse, the rotation's bounds, the files' numbering, rotation and deletion, each entry's rendering,
and the drop count, from the walk's gaps and from a failed write.

---

## Testing

The host tests of `src/lib.rs` cover the settings and the rotation's bounds, the files' names, the
rotation at the size bound with the deletion of the oldest files, a new start's new file beside a
torn one, a failed write's next page in a new file with no number skipped, a start and a rotation
on a full partition, the walk against
`shared/log-follow`'s fake logd with every gap reported once before the next line, a page read again
or lost to a failed write, the `relayed` and `previous` settings, a `previous` entry's lack of wall
time, the layout line at the head of each new console-format file and none in rfc5424, and the
rendering in each format.

svctest's `logdisk` phase runs logdisk under its test recipe
(`rootfs/system/config/svcmgr/tests/logdisk.svc`, files of 32 KiB, 64 kept): it logs numbered lines
and requires them in the files in the order logged, each file opening with its layout line, the
files within their bound and rotated at it, and, after it kills logdisk, the restarted one's start
line in a new file with the old file kept ([services/svctest/README.md](../svctest/README.md)).

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [services/logd/docs/sinks.md](../logd/docs/sinks.md) | § External sinks, § Settings, § Drops, § Wall time, § The console format, § The rfc5424 format |
| [services/logd/docs/ipc-interface.md](../logd/docs/ipc-interface.md) | § Queries, § Subscriptions |
| [services/svcmgr/docs/service-definitions.md](../svcmgr/docs/service-definitions.md) | `seed`, `namespace`, `env`, `restart` |
| [services/fs/fat/docs/crash-safety.md](../fs/fat/docs/crash-safety.md) | Write-through |
| [docs/limits.md](../../docs/limits.md) | § Other services |

---

## Summarized By

None
