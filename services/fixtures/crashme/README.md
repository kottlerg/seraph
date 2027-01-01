# crashme

Test fixture that dies on a fault on purpose, for the crash report its death leaves in the system
log.

---

## Role

svctest drives the fixture through the `crashd_faults`, `crashd_cores`, `crashd_live_core`,
`crashd_oom_hold`, `crashd_hold_share` and `crashd_hold_forged` phases (§ Driven By), through its
`crash_endpoint` phase, in the `vm`, `exception`, `registry-main`, `registry-worker`, and
`debugger-tag` modes, through its `oom_policy` phase, in the `oom-touch` mode with 1024 pages, and,
through the [`leader`](../leader/README.md) fixture of an operator session it opens, in the
`oom-hold` mode, and through its `crash_origin` phase in the `vm` mode as a program it creates from
the install path, as many times as the core budget takes, in the `vm` and `forge` modes in an
operator session, and in the `oom-hold` mode as an app it creates, and through its
`crash_report_badges` phase in the `live` mode, as a child it kills, and through its
`vfsd_held_disk` phase in the `exception-on-line` mode, whose core crashd writes while the device
phase of a sleep holds the disks
([services/svctest/README.md § Fixtures](../../svctest/README.md#fixtures)). The fixture installs at
`/system/tests/fixtures/programs/crashme`. In sessions it runs as the fixtures set's app
`test.seraph.crashme` (entry `crashme`, executable `bin/crashme`, job path
`/apps/test.seraph.crashme/bin/crashme`); outside them svctest creates it as a program from the
install path.

| Mode | Fault |
|---|---|
| `vm` | A write to the null page: a page fault memmgr cannot back, which it forwards to the crash endpoint |
| `exception` | An illegal instruction (`ud2` on x86-64, `unimp` on riscv64) |
| `exception-on-line` | As `exception`, once a line arrives on stdin, for which it waits after it printed `ready` |
| `worker` | The illegal instruction on a spawned thread, listed past the first page of an attach (after four parked threads), while a sibling is held blocked on a fault at the same instruction: the main thread binds the sibling's exception class to its own endpoint, and a holder thread receives that fault and never answers it |
| `registry-main` | The illegal instruction on the main thread, with two parked threads registered and a detached one exited |
| `registry-worker` | The illegal instruction on a spawned thread, after its registered sibling was joined |
| `debugger-tag` | None: in steps svctest sets up as its debugger, each let go by a line on stdin, it checks that a thread it spawns while its main thread carries a debugger's binding, with no debugger watched, is bound back to the crash endpoint under a crash badge and its upcall class unbound at its registration, then that its `DECLARE_NO_DEBUG`, with a debugger attached and watched, unbinds the debugger's exception and upcall bindings of its main thread; it prints one line per step and exits 0 when both hold |
| `oom-touch <pages>` | A write to each page of a demand region of `<pages>` pages it registered before, in turn, made on its second line of stdin while the `oom-fill` mode or the `memhog` fixture keeps memory critical: the writes spend whatever free pages lie above the growth floor (the system reserve and, while pages are swapped, the restore headroom), and memmgr declines the first past them for want of memory, which the crash service holds. It prints `ready region=<address>` after the first line, the region's first address, and `touched held_ms=<ms>`, its longest write, and exits 0 when the writes complete; it dies of the fault when the hold times out |
| `oom-crowd <threads> <pages>` | As `oom-touch`, with `<threads>` threads that each write an equal part of the region at once, so the crash service holds a fault of each; it prints `crowd done` and exits 0 when every write completes, and dies of the first fault whose hold ends with it declined |
| `oom-handle <pages>` | As `oom-touch`, with the main thread's exception class bound to an endpoint of the process's own, as a debugger's is; its handler thread prints `handled reason=<code> held_ms=<ms>`, memmgr's decline code and how long the write took to reach it, keeps its pages until a third line of stdin, and exits 0 when the fault is a page fault in the region |
| `oom-copy <pages>` | None: as `oom-touch`, with the kernel writing each page (`SYS_GETRANDOM`), so the fault is a kernel copy's; it prints `copy refused err=<error> held_ms=<ms>` at the first call refused, keeps its pages until a third line of stdin, and exits 0 when the error is `InvalidAddress` |
| `oom-forge <code>` | A write to an address nothing backs, its page-fault class bound to a handler of the process's own that forwards the fault with `<code>`, one of memmgr's decline codes for want of memory, though memmgr never saw it; it declares itself on the core path first (`DECLARE_NO_CORE`) and prints `ready region=<address>` |
| `oom-fill <ms>` | None: through [`mem-fill`](../../../shared/mem-fill/README.md), shared with the `memhog` fixture, it commits what memmgr can still promise a process outside the system reserve, through its heap and then by one-page grants, until nothing is left and the pressure level has read `CRITICAL` for 500 ms, prints `full`, keeps taking what other processes free for `<ms>` milliseconds, and exits 0, which gives it all back |
| `oom-hold <pages>` | None: it touches `<pages>` pages of heap, prints `holding <pages>`, and waits to be destroyed: a job of an operator session, which oomd stops before any service ([docs/session-supervision.md](../../../docs/session-supervision.md)) |
| `registry-declare` | None: with a registered thread parked, it sends `DECLARE_NO_DEBUG` and checks that the thread's crash binding, under a badge other than the main thread's, is unbound with the main thread's; it prints `registry-declare: PASS` and exits 0 when so |
| `live` | None: it parks two registered threads, fills 4096 bytes of its heap with a known word, prints `ready mark=<address>`, and waits for a line on stdin while the crash service writes a live core of it; it then checks that its threads are still parked and the bytes still hold the word, prints `live: PASS` or `live: FAIL`, and exits 0 when both hold |
| `live-no-core` | None: it declares itself on the core path (`DECLARE_NO_CORE`), prints `ready`, waits for a line on stdin, and exits 0; it exits 1 when procmgr refuses the declaration |
| `live-declare` | None: it prints `ready`, waits for a line on stdin, then declares itself on the core path (`DECLARE_NO_CORE`) and prints `declared` once procmgr took it, waits for another line, and exits 0; it exits 1 when procmgr refuses the declaration |
| `declare` | None: it sends `DECLARE_NO_DEBUG`, then `DECLARE_NO_CORE`, prints `declare: no-debug=<label> no-core=<label>`, the label of each reply in hex, and exits 0: a job of a session whose profile allows the opt-out is answered `SUCCESS`, one of a profile with `debug_opt_out = no` `UNAUTHORIZED` ([services/sessiond/docs/configuration.md](../../sessiond/docs/configuration.md)) |
| `forge <id>` | None: it writes, on its own log cap, a complete crash block of id `<id>` (hexadecimal) about a process of badge 0, through the same line builder the crash service uses ([services/crashd/docs/block-format.md](../../crashd/docs/block-format.md)), prints `forged whole` and exits 0 when logd took every line, and prints `forged cut` and exits 1 otherwise: logd keeps the lines as the fixture's own, never in a crash report's slot |

In each faulting mode the fixture registers the log name `crashme` and logs a line first, so logd's
`reclaim:` line at its death names it, and prints `faulting (<mode>)` to stdout. It reaches the
fault two calls deep, so the report's stack walk has frames to find. The threads it spawns
register with procmgr ([runtime/ruststd/README.md](../../../runtime/ruststd/README.md) § Thread
registration), so the crash service reads a spawned thread's fault as it reads the main thread's.
The `oom-` modes register the log name `crashme-oom` instead, so the crash-report check, which
reads the `crashme` blocks, does not take the block of a fault that timed out, was cut or was forged
for one of them. None of `oom-fill`, `oom-touch`, `oom-crowd`, `oom-handle` and `oom-copy` allocates
or touches a new stack page between the filler's `full` and its exit, but the pages it is told to
reach, since a fault of its own would be held too.

---

## Driven By

The phases live in `services/svctest/src/phases/crashd.rs`,
`services/svctest/src/phases/crashd_hold.rs` and `services/svctest/src/phases/crash_origin.rs`. The
staged crash service's recipe, `rootfs/system/config/svcmgr/tests/crashd.svc`, sets `CORE_DUMP` to
`crashme` ([docs/testing.md](../../../docs/testing.md) § Gating), so each faulting death leaves an
ELF core ([services/crashd/docs/core-format.md](../../crashd/docs/core-format.md)), and
`CORE_DIR_BYTES` to 4 MiB, which the `crash_origin` phase's faults fill past one owner's share. The
report blocks themselves are checked host-side, in the boot's serial log, by `cargo xtask run
--crash-reports` ([docs/testing.md](../../../docs/testing.md) § Crash reports), which ties each
block to `crashme` through the badge logd's `reclaim:` line names.

### `crashd_faults`

For each of `vm`, `exception`, and `worker`, in that order, it spawns
`/system/tests/fixtures/programs/crashme <mode>` with a piped stdout, reads stdout to EOF, and
waits. It asserts:

- stdout contains `faulting (<mode>)`;
- the exit is not a success;
- the exit reason is in the fault range, `0x1000` up to but not including `0x2000`;
- exactly one core ending `-crashme.core` is new in `/data/machine/crash` since before the spawn;
  the phase records its name for `crashd_cores`.

It then runs `registry-declare` and asserts that the exit is a success and stdout contains
`registry-declare: PASS`.

### `crashd_cores`

It asserts that `crashd_faults` recorded at least one core, then reads each recorded core with a
reader of its own, not crashd's code, and asserts that it is:

- a 64-bit little-endian ELF file of type `ET_CORE` and of this machine, with a `PT_NOTE`;
- carrying a first `NT_PRSTATUS` whose signal is `SIGSEGV` for `vm` and `SIGILL` for the others;
- with an instruction pointer inside a `PT_LOAD` whose bytes the core holds, and, in the
  `exception` and `worker` modes, the illegal instruction (`ud2` on x86-64, `unimp` on riscv64)
  at those bytes;
- with a stack pointer inside a `PT_LOAD` whose bytes the core holds;
- and, for `worker`, with more than one `NT_PRSTATUS`.

### `crashd_live_core`

It asserts that svctest holds the `crashd.core` bootstrap capability, checks a spawn's charge, then
asks the crash service for live cores
([services/crashd/docs/operation.md](../../crashd/docs/operation.md) § Live Core). Each request
carries an account: for `crashme live`, a copy of svctest's own memmgr account; for the others, an
endpoint of the phase's own, served on a thread of svctest's, that refuses each call with memmgr's
`LIMIT` or forwards it, its words and caps, on svctest's memmgr endpoint, so procmgr's frames are
charged to svctest as on a copy of its account.

For the spawn: on a thread of the strict-priority class pinned to the highest CPU, while a thread
at the same level spins on each other CPU, the phase spawns `crashme live-no-core` with piped stdin
and stdout, which starts std's death bridge, a fair-class thread that can then first run only on
the phase's CPU once the phase blocks; svctest's charge read as soon as the spawn returns equals the
charge read once the fixture printed `ready`, so the bridge's pages were charged before the spawn
returned ([runtime/ruststd/README.md](../../../runtime/ruststd/README.md) § Runtime threads).

For `crashme live`: the fixture prints `ready mark=0x<address>` (otherwise it panics); the
`LIVE_CORE` reply is `SUCCESS`; after the phase writes `check` to the fixture's stdin, the
fixture exits with a success and prints `live: PASS`, so it ran on unchanged; exactly one core is
new in `/data/machine/crash`, its name starting with the reply's sequence number and its length
equal to the reply's byte count; and the core is an `ET_CORE` of this machine holding at least three
`NT_PRSTATUS` notes, each of signal 0, each stack pointer inside a written `PT_LOAD`, the main
thread's instruction pointer, in the binary's text, inside no `PT_LOAD` (so a debugger reads the
text from the binary), and every 8-byte word of the 4096 marked bytes inside a written `PT_LOAD` and
equal to the mark word `0x4c49_5645_434f_5245`.

For `crashme live-no-core`: the fixture prints `ready`; the `LIVE_CORE` reply is `NO_CORE` on an
account that cannot fund a snapshot, an endpoint of the phase's own that refuses every call, and
nothing called that account, so no snapshot was asked for; after the phase writes `exit` to its
stdin the fixture exits with a success; and no core is new in `/data/machine/crash`.

For `crashme live` on an account that forwards the snapshot's first frame request and refuses each
later one: the `LIVE_CORE` reply is `SNAPSHOT_REFUSED`; the account forwarded a call and refused
one, so procmgr failed the capture after it took frames; svctest's charge after the reply equals its
charge before the request, so the refused capture's frames went back to the account; the fixture
then prints `live: PASS`; and no core is new in `/data/machine/crash`.

For `crashme live-declare`: the fixture prints `ready`; at the account's first call, the snapshot's
first frame request, the account's thread writes `declare` to the fixture's stdin and reads its
`declared`, procmgr taking the declaration on another of its workers, then forwards every call. The
crash service's check before the snapshot read no declaration, and its check after the capture reads
this one: the `LIVE_CORE` reply is `NO_CORE`; the account forwarded calls and refused none, so the
snapshot was taken; svctest's charge after the reply equals its charge before the request, so the
crash service released the refused snapshot; after the phase writes `exit` the fixture exits with a
success; and no core is new in `/data/machine/crash`.

### `crashd_oom_hold`

It runs after the swap phases and checks the crash service's hold of a fault memmgr has no memory
for ([services/crashd/docs/operation.md](../../crashd/docs/operation.md) § Hold). The stall it uses
is the one the staged crash service's recipe sets, read from the recipe. In each of three cases it
starts the fixtures that reach memory, each with 4096 pages, waits for their `ready`, touches 16 KiB
of its own stack so its window faults no new stack page, starts `oom-fill <ms>` and waits for
`full`, and tells the fixtures to go. A fixture still running 30 s after it was waited on, and the
stall more in the other two cases, is killed and the phase panics.

- Resume: the filler keeps memory critical for 1000 ms after `full`. It asserts that the filler
  exits with a success, that `oom-touch` exits with a success, and that its line is `touched
  held_ms=<ms>` with at least 500 ms.
- Timeout, reported: the filler keeps memory critical until `oom-touch` has ended, and the phase
  then kills it, since an oomd stop that frees memory ends the hold it finds and the fixture's next
  access is held anew. It asserts that the filler was still running then; that `oom-touch` died of a
  fault, its exit reason in the fault range, at least the stall after it was told to write, and that
  a crash report names an address of its region; and that no core is new in `/data/machine/crash`,
  since memory was still critical. `oom-touch` has the fill to itself, since another fixture's exit
  frees memory.
- Timeout, no report: the filler keeps memory critical until the crash service has logged that the
  holds of `oom-handle` and `oom-copy` timed out. The phase then kills it, and tells the two, which
  keep their pages until then so that neither's exit ends the other's hold, to exit. It asserts that
  the filler was still running when both had timed out; that `oom-handle` exits with a success,
  having received the fault at least the stall after its write with one of memmgr's codes for want
  of memory; and that `oom-copy` exits with a success, its call having failed with `InvalidAddress`
  no sooner.

### `crashd_hold_share`

It checks that one process does not take the slots of the hold another needs. It starts `oom-crowd`
with a thread for each of the 16 slots (`oom_hold::SLOTS`) and `oom-touch`, 4096 pages each, then
`oom-fill 3000`, and tells the crowd to go. Once logd's history holds a `fault held: ` line of the
crash service for an address of each thread's part of the region, it tells `oom-touch` to go. It
asserts that `oom-touch` exits with a success; that a `fault held: ` line names an address of its
region; and that a `fault hold cut: slot needed` line names one of the crowd's, whose process died
of a fault. A stop oomd makes can free memory before every slot is held at once, or resume the crowd
as `oom-touch` faults: such an attempt is made again, at most five in all.

### `crashd_hold_forged`

For each of the codes 6, 7, 8 and 11 it runs `oom-forge <code>`, with memory to spare, and asserts
that the fixture died of a fault, that a crash report names the address it wrote, and that no `fault
held: ` line does.

---

## Source Layout

```
crashme/
├── Cargo.toml
├── README.md
├── src/
│   ├── main.rs            # The modes
│   ├── oom.rs             # The `oom-` modes
│   └── arch/
│       ├── mod.rs         # Architecture-dispatch surface
│       ├── x86_64/
│       │   └── mod.rs     # `ud2`; the `forge` block's architecture
│       └── riscv64/
│           └── mod.rs     # `unimp`; the `forge` block's architecture
```

---

## Relevant Design Documents

| Document | Covers |
|---|---|
| [services/crashd/README.md](../../crashd/README.md) | The crash service the fixture's deaths are reported by |
| [services/crashd/docs/core-format.md](../../crashd/docs/core-format.md) | The core the phases check |
| [services/crashd/docs/operation.md](../../crashd/docs/operation.md) | § Hold: the hold the `oom-` modes drive; § Live Core: the live cores the phases ask for |
| [docs/fault-handling.md](../../../docs/fault-handling.md) | § Crash Reports, § Reply |
| [docs/testing.md](../../../docs/testing.md) | § Gating, § Crash reports |

---

## Summarized By

None