# shared/blk-server

The server side of the block contract: the decisions every block server makes on its clients'
requests, whether it drives a device or serves a volume from other block capabilities.

---

## Source Layout

```
blk-server/
├── Cargo.toml
├── README.md
└── src/
    ├── lib.rs              # The crate's surface
    ├── geometry.rs         # Block size and capacity, and the length bound of one transfer
    ├── grants.rs           # Partition grants, what a badge reaches, and a grant's retirement
    ├── jobs.rs             # The queue of the thread that maps and unmaps the regions
    ├── outcome.rs          # How a request on the storage ended, and the reply code it gives
    ├── regions.rs          # Registered regions: identifiers, badges, states, bounds, spans
    └── sweep.rs            # The event queues the regions' liveness bindings post to
```

`no_std` with `alloc`. It makes no syscall and holds no capability: a server keeps its own beside
each grant and region, and the crate hands them back when one ends. Host-tested
(`cargo xtask test`).

---

## Consumers

| Consumer | What it serves |
|---|---|
| [`services/drivers/virtio/blk`](../../services/drivers/virtio/blk/README.md) | A VirtIO block device, its regions mapped for the device through devmgr |

---

## Summarized By

None
