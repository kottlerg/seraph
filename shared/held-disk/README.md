# shared/held-disk

How a client that bounds its wait on a server of files tells a disk that a system sleep holds from a
server that does not answer.

---

## Source Layout

```
held-disk/
├── Cargo.toml
├── README.md
└── src/
    └── lib.rs              # Phase, judge, expired, Waiter, Asking, send, POLL, ANSWER_TIMEOUT_MS
```

`no_std`, no allocation, no syscall: the client asks devmgr, waits and sends. Host-tested
(`cargo xtask test`).

---

## The rule

A `block` driver is kept through the device phase of a sleep and serves no transfer meanwhile, and a
filesystem driver waits for it without a bound
([docs/power-management.md](../../docs/power-management.md#what-a-client-sees) § What a client
sees). A client whose bound on such a server passes cannot tell from the silence which of the two it
met, and does not take the server's word. devmgr runs the phase, so the client asks devmgr, by
`devmgr_labels::QUERY_DEVICE_PHASE` on a SEND that carries `PHASE_QUERY`, and only once a bound has
passed.

The server has its whole bound from the later of the request's start and the end of the last phase
(`judge`):

- While a phase is open the client waits, and asks again every `POLL` (100 ms).
- When a phase ended during the wait, the request is made again, with its whole bound from that end.
- Otherwise the server is given up. So it is when devmgr does not answer within `ANSWER_TIMEOUT_MS`
  (5 s).

A phase that ended no more than `POLL` after the wait began counts as over before it: the client
counts the end back from each answer, and it moves by a few milliseconds.

`expired` carries the rule out for one wait, on what the client gives it (`Waiter`): its clock, its
question to devmgr, its pause, and whether the thread may wait a phase out at all. `Asking` lets the
threads of one client share a question. `send` makes a request until it is answered or given up, and
tells each attempt whether an earlier one may have been carried out with its answer lost; what a
second sending means is the client's to say.

---

## Consumers

| Consumer | Waits |
|---|---|
| [`services/vfsd`](../../services/vfsd/README.md) | Its waits on filesystem drivers ([namespace-composition.md](../../services/vfsd/docs/namespace-composition.md#a-held-disk) § A held disk) |

---

## Summarized By

[Power Management](../../docs/power-management.md),
[Synthetic Root and Namespace Composition](../../services/vfsd/docs/namespace-composition.md)
