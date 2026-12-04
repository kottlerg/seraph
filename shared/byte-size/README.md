# shared/byte-size

A byte count in the form a size takes in a log message: the largest binary unit that gives a whole
number, the byte for a count that is not a whole multiple of 1 KiB, defined once for every log line
that prints a size ([docs/coding-standards.md](../../docs/coding-standards.md) § Log Messages).

---

## Source Layout

```
byte-size/
├── Cargo.toml
├── README.md
└── src/
    └── lib.rs              # ByteSize and its Display
```

`no_std`, no allocation, no dependencies.

---

## Surface

| Item | Purpose |
|---|---|
| `ByteSize(u64)` | A byte count; its `Display` writes `<value> <unit>`, the unit the largest of `B`, `KiB`, `MiB`, `GiB`, `TiB`, `PiB` and `EiB` that gives a whole value |

## Consumers

Every crate that logs a size: the kernel, the bootloader, and the services and drivers whose lines
print one.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/coding-standards.md](../../docs/coding-standards.md) | § Log Messages: the form of a value |

---

## Summarized By

[shared/README.md](../README.md)
