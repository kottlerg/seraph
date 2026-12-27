# shared/unnamed-files

The bounded scan of a configuration directory's listing for the files its signed index does not
name, shared by the services that read such a directory by its index
([docs/signing.md](../../docs/signing.md) § Configuration).

---

## Source Layout

```
unnamed-files/
├── Cargo.toml
├── README.md
└── src/
    └── lib.rs              # scan, Unnamed, MAX_DIR_ENTRIES, UNNAMED_KEPT
```

`std`, no dependency. Host-tested (`cargo xtask test`).

---

## Contract

The filesystem driver that serves the directory gives the listing, and its reader does not trust it.
`scan(entries, named)` reads at most `MAX_DIR_ENTRIES` (4096) entries, keeps the first
`UNNAMED_KEPT` (16) for which `named` is false, and counts the rest of those, an entry with an
invalid name among them; `Unnamed` says whether it stopped with entries unread. An error of the
listing ends the scan. So a driver that names entries without end chooses neither what the reader
holds nor how many lines it logs.

How long the entries take to come is not bounded here: the caller runs the scan under one deadline
over all its calls (`std::os::seraph::with_call_deadline`). The caller also logs the report.

---

## Consumers

| Consumer | Directories |
|---|---|
| [`services/svcmgr`](../../services/svcmgr/README.md) | The service definitions and the device class files (`src/config.rs`) |
| [`services/sessiond`](../../services/sessiond/README.md) | The image profiles and the image grants (`src/profiles.rs`) |

---

## Summarized By

[`.svc` Service Definitions](../../services/svcmgr/docs/service-definitions.md)
