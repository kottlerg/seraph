# Crash Block Format

The format of the block crashd logs for each faulting process: the contract the host-side
symbolizer and `cargo xtask run --crash-reports` read.

---

## Lines

A crash report is one block of lines in the system log, every line of it logged at notice. crashd
sends them on the crash report's `SEND` procmgr mints from the faulting process's log source
([operation.md](operation.md) § Per Fault), so logd keeps them in the crash report's slot, under the
process's origin, flagged `crash_report` and named `crash-report` ([logd IPC
interface](../../logd/docs/ipc-interface.md#crash-reports) § Crash reports), and prefixes each with
that name, so on the serial console a line reads `[<seconds>] NOTICE [crash-report] <line>`, or
`[<profile>:crash-report]` for a process of a session, with `#<n>` after the name from its second
instance on ([logd sinks](../../logd/docs/sinks.md) § Display names). Without that
`SEND` crashd sends them on its own log cap, under `[crashd]`. A reader finds a line by its tag
wherever it starts on a log line, whatever its level and prefix.

The console text proves no origin: any process may log a line shaped as a block's, under its own
prefix, and its text may carry any bracket after that prefix. What proves a block was written by a
holder of the debug authority through procmgr is the slot logd keeps it in, flagged `crash_report`
in a `QUERY_SLOTS` row, which only the crash report's `SEND` writes. logd keeps a crash report's
slot at least `crash_report::MAX_LINES` entries long, the longest block, so its history holds whole
the lines crashd sends within the report's bound ([logd IPC
interface](../../logd/docs/ipc-interface.md#history) § History); the lines that follow the decline
go on crashd's own log cap, under `[crashd]`, outside the flagged slot (§ Delivery). Three kinds
of line make a block, each carrying the block's `id`, sixteen lowercase hexadecimal digits:

```
CRASH-BEGIN id=<id> version=<version>
CRASH id=<id> <key>=<value>
CRASH-END id=<id> lines=<count>
```

- The begin marker opens the block and names the format's `version`, today `1`. A change that
  renames or removes a field or changes a value's encoding bumps it; a new field, or a new value of
  a field that names one of a set (`arch`, `thread`, `status`, `kind`, `access`, `exception`,
  `walk`), does not; `thread=spawned` was added so. A reader skips a key it does not know, and
  reads a value it does not know of such a field as follows:

  | Field | A value the reader does not know |
  |---|---|
  | `arch` | requires no `reg.<name>` lines, since the reader cannot name them |
  | `thread` | a thread whose block carries no registers or walk, as `unidentified` |
  | `status` | requires only the fault message's fields, as `unattached` |
  | `kind` | requires neither `vm`'s fields nor `exception`'s |
  | `access`, `exception`, `walk` | is only required to be present |
- Each field line carries one field. A reader keys the line to the open block whose `id` it
  carries, so the lines of two blocks, and lines of other senders, may interleave.
- The end marker closes the block; `count` is the number of field lines. A block whose end marker
  is missing, or whose count is not the number of field lines read, is incomplete. A field line
  that repeats one already read, key and value alike, is read once: crashd writes a line again
  when the call of its first write failed, which may have landed ([Delivery](#delivery)).

The `id` is drawn from the kernel's entropy per block (from the time since crashd started when the
draw fails, which still tells a boot's blocks apart). crashd also gives it as the reason of the
decline that ends the thread, so the kernel's `fault unhandled: tid=<n> handler declined,
reason=<id>` line on the serial console belongs to the block with that `id`.

---

## Delivery

crashd sends a block's lines to logd in order, one log line each, and logd keeps them in its history
in the order it takes them, among other senders' lines ([logd IPC
interface](../../logd/docs/ipc-interface.md#history) § History). Within a report's bound crashd
stops at the first line logd does not take: one logd refused past crashd's window with less of the
bound left than the wait for room, one logd refused because the process had ended meanwhile, or one
whose call failed. That line and the rest follow the decline ([operation.md](operation.md) §
Bounds), and the dump's line, when a dump runs, comes before them. logd so takes every line of a
block, in order, the end marker after every field line it counts, unless it does not take the lines
after the decline within the bound they share, the last case below; a line whose failed call had
landed arrives twice and is read once. The lines after the decline go on crashd's own log cap: the
process has died by then, and logd retires the crash report's slot at the death, after which it
refuses a line on the `SEND` ([logd IPC interface](../../logd/docs/ipc-interface.md) § Crash
reports). A reader takes such a block from the flagged slot and crashd's own by its `id`.

A sink gets of that what logd's sink contract gives it ([logd sinks](../../logd/docs/sinks.md#pace)
§ Pace). A `hold` sink that shows notice, serial by default, writes every line of the block, unless
it stalls, when the history may drop lines it has not written, which the sink counts on its drop
line. A `skip` sink writes the lines the history still holds when its cursor reaches them and counts
the others. No sink is required: a block is delivered to the sinks configured, whichever they are.

A block lacks a line, and so reads incomplete, in these cases alone: a sink dropped it, counted as
above; logd's instance died holding it unwritten ([logd IPC
interface](../../logd/docs/ipc-interface.md#lines-lost-by-decision) § Lines lost by decision);
crashd died before sending it; or logd did not take the lines crashd sends after the decline within
the bound they share ([operation.md](operation.md) § Bounds): crashd stops at the first line logd
has not taken by then, and counts it and those after it on a line of its own, `report id=<id> cut:
<n> lines not logged`. A line whose call logd left unanswered is counted there too, though logd may
have taken it.

---

## Fields

In the order crashd writes them. Hexadecimal words are `0x` and sixteen digits; a key a reader does
not know is skipped.

| Key | Value | Present |
|---|---|---|
| `badge` | The process badge, decimal: the key logd's `reclaim: badge=<badge> exit_reason=<reason> name=<log name>` line names the process by at its death. Taken from the attach reply; a block whose attach failed carries the fault message's badge, which for a registered thread is its crash badge and names no `reclaim:` line | always |
| `arch` | `x86_64` or `riscv64` | always |
| `thread` | `main`, the process's main thread; `spawned`, a thread the runtime spawned and registered with procmgr, each block carrying its registers; or `unidentified`, a thread crashd could not read, one that never registered ([operation.md](operation.md) § Per Fault, § Limits) | always |
| `status` | `complete`; `unattached`, the attach failed: procmgr refused it (the process had exited, or declared itself undebuggable) or the call failed; or `timeout`, the report's call deadline ended the attach ([operation.md](operation.md) § Bounds) | always |
| `kind` | `vm`, a page fault the pager forwarded; or `exception` | always |
| `access` | `read`, `write`, or `fetch` | `vm` |
| `addr` | The faulting address, hexadecimal | `vm` |
| `pager_reason` | The pager's decline reason, hexadecimal ([memmgr's table](../../memmgr/docs/ipc-interface.md#kernel-origin-fault-message-fault_label)) | `vm`, when the pager sent one |
| `exception` | The normalized class: `illegal-instruction`, `breakpoint`, `debug`, `divide`, `overflow`, `bound-range`, `alignment`, `access`, `protection`, `fp`, `run-limit` (raised by the kernel, `aux` `0`), or `unknown` | `exception` |
| `aux` | The architecture's auxiliary code: the x86-64 error code, or the riscv64 `stval`, hexadecimal | `exception` |
| `ip` | The faulting instruction pointer from the fault message, hexadecimal | always |
| `load_bias` | The bias the loader added to every ELF address of the image, hexadecimal | `complete` |
| `text` | The biased bounds of the image's executable segments, `0x<start>-0x<end>`, the end exclusive | `complete` |
| `reg.<name>` | One line per register of the register file, hexadecimal: on x86-64 `rax` to `r15`, `rip`, `rflags`, `rsp`, `cs`, `ss`, `fs_base`; on riscv64 `ra` to `t6` by ABI name, then `sepc`, `scause`, `stval`, `sstatus` | `complete`, and `main` or `spawned` |
| `code` | The bytes at `ip`, up to sixteen, two hexadecimal digits each; fewer at the end of a page whose successor is not present | when `ip`'s page is present |
| `walk` | `scan`: the frames are the stack scan below | `complete`, and `main` or `spawned` |
| `frame.<n>` | Frame `n`, hexadecimal, from `0`: `frame.0` is `ip`, and each later frame an aligned stack word, read from the stack pointer up, that lies inside `text`; at most 32 | `complete`, and `main` or `spawned` |

---

## Stack Walk

Userspace is built without frame pointers, so the walk is a scan: crashd reads up to 8 KiB of the
stack from the stack pointer up, stopping at the first page that is not present and that procmgr
cannot make resident (a page of a chunk memmgr evicted is restored through `MAKE_RESIDENT` and read
again, and one of a chunk on disk once the swap service has restored it, the walk asking again after
a pause while procmgr replies the chunk pending, for about a second at most; [memmgr Memory
Pool](../../memmgr/docs/memory-pool.md#eviction) § Eviction), and keeps each
aligned word that lies inside the image's text, in stack order. A frame past `frame.0` is a
candidate return address: a word a returned call left behind, or a function pointer held on the
stack, is one too. A walk by frame pointers, for a build that keeps them, is design intent; not yet
implemented.

---

## Symbolizing

An address `a` in `text` is the ELF address `a - load_bias` of the image the process ran. The block
names the process by its badge only: the image is found through logd's `reclaim:` line for that
badge, whose name is the log name the process registered
([logd IPC interface](../../logd/docs/ipc-interface.md) § Death-notification cascade).

The emitter and the parser are `shared/crash-report`
([shared/crash-report/README.md](../../../shared/crash-report/README.md)), which crashd and xtask
share.

---

## Summarized By

[Testing](../../../docs/testing.md), [services/crashd/README.md](../README.md),
[shared/crash-report/README.md](../../../shared/crash-report/README.md),
[xtask/README.md](../../../xtask/README.md)
