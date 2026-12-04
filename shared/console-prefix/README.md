# shared/console-prefix

The prefix of a console line in the system log's shape, `[sec.usfrac] LEVEL  [name] `, defined
once for every writer and reader of it.

---

## Source Layout

```
console-prefix/
├── Cargo.toml
├── README.md
└── src/
    └── lib.rs              # stamp, level tags, padded writers, Prefix
```

`no_std`, no allocation, no dependencies.

---

## Surface

| Item | Purpose |
|---|---|
| `SECONDS_WIDTH`, `STAMP_MAX`, `NO_STAMP` | The stamp's seconds column width, the longest stamp, and the dashes a line without a time carries in its place |
| `TAG_WIDTH`, `TAGS`, `tag` | The level tags, indexed by RFC 5424 severity, and the column they are padded to; a code past the eight reads as `INFO` |
| `KERNEL_NAME` | The name the kernel's lines carry, written directly or relayed from the kernel log |
| `write_stamp`, `write_tag`, `pad_tag`, `write_decimal` | Byte writers of the fields, for a writer without `core::fmt` |
| `Prefix` | The whole prefix through `core::fmt::Display` |

## Consumers

| Consumer | Use |
|---|---|
| [`services/logd/codec`](../../services/logd/codec/README.md) | The prefix init-logd and logd write before each console line, and init's main thread before init-logd is spawned |
| [`core/kernel`](../../core/kernel/README.md) | The prefix of every line the kernel writes itself (`console.rs`) |
| [`core/ktest`](../../core/ktest/README.md) | The prefix of each line ktest writes: its own, and each kernel log record it renders |
| [`xtask`](../../xtask/README.md) | The level tags its boot-log readers parse |

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [services/logd/docs/sinks.md](../../services/logd/docs/sinks.md) | The console format |
| [docs/coding-standards.md](../../docs/coding-standards.md) | § Log Messages: the shape of a kernel line |

---

## Summarized By

[shared/README.md](../README.md)
