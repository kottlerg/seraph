# shared/restart-budget

The windowed restart budget a supervisor keeps for each process or mount it restarts, and the delays
on which it makes a failed start again.

---

## Source Layout

```
restart-budget/
├── Cargo.toml
├── README.md
└── src/
    └── lib.rs              # RestartBudget, RESTART_BURST, RESTART_WINDOW_NS, start_retry_delay_ms
```

`no_std`, no allocation, no dependency. Host-tested (`cargo xtask test`).

---

## Budget

A supervised process may restart `RESTART_BURST` (3) times within one `RESTART_WINDOW_NS`
(60 s) window of monotonic time. `RestartBudget::try_charge(now_ns)` charges one restart and
returns `false`, charging nothing, once the open window's burst is spent. The window opens at the
first restart after the previous window has passed, so a process that crashes rarely restarts
every time, however long the boot, while one that crash-loops is stopped after a burst.

The budget bounds deaths. A start that fails, its binary not read or its create refused, is charged
nothing and made again on `start_retry_delay_ms`: `START_RETRY_LIMIT` (6) retries, 1, 2, 4, 8, 16
and 32 s after the failure before each. vfsd starts blockd on it. svcmgr and devmgr keep the same
delays with the causes each retries ([launch
retry](../../services/svcmgr/docs/restart-protocol.md#launch-retry), [create
retry](../../services/devmgr/docs/responsibilities.md#create-retry)).

---

## Consumers

| Consumer | Budget kept per |
|---|---|
| [`services/svcmgr`](../../services/svcmgr/README.md) | Service ([restart protocol](../../services/svcmgr/docs/restart-protocol.md)) |
| [`services/devmgr`](../../services/devmgr/README.md) | Device record whose driver devmgr restarts ([responsibilities](../../services/devmgr/docs/responsibilities.md)); PCI hotplug slot acpid asks an add of, each add that records a function charged ([hotplug](../../services/devmgr/docs/hotplug.md)) |
| [`services/vfsd`](../../services/vfsd/README.md) | Mount below `/` whose fs driver vfsd restarts, in the synthetic-root tree (crate `vfsd-root-backend`), fresh at each `MOUNT` ([driver restart](../../services/vfsd/docs/namespace-composition.md#driver-restart)); blockd, one budget ([block layer](../../docs/storage.md#block-layer)) |
| [`xtask`](../../xtask/README.md) | None: the `shutdown` case reads `RESTART_BURST` to kill logd once per restart svcmgr's budget allows, and once more |

---

## Summarized By

[Storage](../../docs/storage.md),
[Supervision](../../docs/supervision.md),
[devmgr Responsibilities and Capabilities](../../services/devmgr/docs/responsibilities.md),
[services/svcmgr/README.md](../../services/svcmgr/README.md),
[Synthetic Root and Namespace Composition](../../services/vfsd/docs/namespace-composition.md)
