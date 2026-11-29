# shared/klog-expect

The matcher by which a kernel log reader recognises the kill records of user faults it caused on
purpose.

---

## Source Layout

```
klog-expect/
├── Cargo.toml
├── README.md
└── src/
    └── lib.rs              # Matcher, Action, X86_64_LINES, RISCV64_LINES
```

`no_std`, no allocation; its one dependency is `syscall-abi`, for the log record type. Pure
logic, host-tested by `cargo xtask test`.

---

## Surface

| Item | Purpose |
|---|---|
| `Matcher::new(addr, lines)` | A matcher for the kill records of faults at `addr`, each `lines` log records long. |
| `Matcher::feed(record)` | Feed one log record (`syscall_abi::KernelLogRecord`); the `Action` says whether the reader writes it, holds it, counts the group it completes, or writes the held lines first. |
| `Matcher::finish()` | End a run of feeds; true when lines are held, which the reader then writes. |
| `Matcher::holding()` | Whether a group is open. |
| `X86_64_LINES`, `RISCV64_LINES` | The lines of one kill record on each architecture: 7 and 11. |

## Scope

A user fault whose delivery was cancelled before a reply (by a stop of the faulter, or the handler
thread's destruction or later receive) is killed, and the kernel writes its record as consecutive
log records: the `fault unhandled` line naming the cancelled delivery, the
`USERSPACE FAULT` line of the same thread, and the indented register dump, whose first line names
the faulting address ([docs/fault-handling.md](../../docs/fault-handling.md) § Delivery, Resume,
and Kill; [core/kernel/docs/kernel-log.md](../../core/kernel/docs/kernel-log.md) § Print classes).
A log record carries a sequence number, a time, a severity and flags beside its text, and no
thread or origin, so the matcher takes the sequence and the truncation flag from the record and the
cause, the thread id and the address from the text. It fails open: a group is counted only when
every line has that shape, in sequence, with one thread id, the armed address and exactly the
architecture's line count, and any other group is written whole.

Consumer: ktest's kernel log drain (`core/ktest/src/klog.rs`), for
`stress::stop_fault_sender` ([core/ktest/README.md](../../core/ktest/README.md)).

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [core/kernel/docs/kernel-log.md](../../core/kernel/docs/kernel-log.md) | § Readers: the reader protocol, and ktest's expected kill records |
| [docs/fault-handling.md](../../docs/fault-handling.md) | § Delivery, Resume, and Kill: the kill and its diagnostic |

---

## Summarized By

None
