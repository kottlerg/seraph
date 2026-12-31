# shared/crash-report

The crash block's emitter, its delivery and its parser, and the stack scan crashd's report walks
with.

---

## Source Layout

```
crash-report/
├── Cargo.toml
├── README.md
└── src/
    ├── lib.rs              # Report and its emitter; Arch, Thread, Status, Fault, Image
    ├── deliver.rs          # deliver, await_end: the end of a report's delivery to the log
    ├── parse.rs            # parse, Block, Defect
    ├── walk.rs             # scan: the stack walk's candidate return addresses
    └── tests.rs            # Host tests
```

`no_std` with `alloc`. Pure logic, host-tested by `cargo xtask test`.

---

## Surface

| Item | Purpose |
|---|---|
| `Report` | One report as crashd fills it; `Report::emit` hands each line of its block to a sink, the end marker counting the field lines. |
| `BlockLines` | A block's lines and how many the log has taken: `send_until_refused` sends them until the first the log does not take, and `owed` returns that one and the rest, which crashd sends after the decline. |
| `deliver::deliver` | Finishes a block's delivery through a `deliver::Log`: the lines owed, or the whole block again when the log instance that took its lines has ended, until one instance has taken and written them, within `Bounds`; what is left is `Undelivered`. |
| `deliver::await_end` | Waits, within a bound, until the log instance that gave a mark has ended, before a report that cannot tell whose fault it declined sends anything more. |
| `parse(log)` | Every block in a log, by its begin marker, each a `Block`; a field line joins the open block whose id it carries, a repeated line counts once, and copies of a block join into one, defective when they differ. |
| `Block` | One block read back: `get`, `hex`, `frames`, `is_complete`, and `check`, which returns the first `Defect` against the fields the block's kind, thread, and status require; `check_cut` does so for a block crashd gave up partway, which lacks its last lines alone. |
| `UNCHECKED_TAG` | What svctest's log line of a report it did not check holds before the block's id; xtask's check accepts that block without its last lines. |
| `walk::scan` | The aligned stack words inside the image's text, in stack order, up to a limit. |
| `Arch::register_names` | The register file's word names per architecture, asserted at compile time against the register-file sizes `abi/syscall` publishes. |

The format is [services/crashd/docs/block-format.md](../../services/crashd/docs/block-format.md);
this crate implements it on both sides, so crashd, which emits it, and xtask's `run --crash-reports`
and `symbolize --log`, which read it, cannot drift apart.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [services/crashd/docs/block-format.md](../../services/crashd/docs/block-format.md) | The block's lines, fields, and stack walk |
| [services/crashd/README.md](../../services/crashd/README.md) | The service that emits the blocks |

---

## Summarized By

None
