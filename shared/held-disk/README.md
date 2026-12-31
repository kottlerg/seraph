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
    ├── lib.rs              # Phase, judge, expired, Waiter, Asking, send, POLL, ANSWER_TIMEOUT_MS
    └── sleeps.rs           # Sleeps, a client's questions to devmgr, and Wait, one request's wait
```

The rule in `lib.rs` allocates nothing and makes no call; `sleeps.rs` asks devmgr and waits, through
`std`. Both are host-tested (`cargo xtask test`).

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

A phase that ended no more than `POLL` after the wait began counts as over before it, unless the
client was told in the wait that it was open: the client counts the end back from each answer, and
it moves by a few milliseconds.

`expired` carries the rule out for one wait, on what the client gives it (`Waiter`): its clock, its
question to devmgr, its pause, and whether the thread may wait a phase out at all. `Asking` lets the
threads of one client share a question. A request answered `Held`, of which nothing was done, goes
through `held_off` instead: with no phase open any more it is sent again after `POLL`, until its
bound ends. `send` makes a request until it is answered or given up, and tells each attempt whether
an earlier one may have been carried out with its answer lost; what a second sending means is the
client's to say.

`Sleeps` is a client's question on its `PHASE_QUERY` SEND, asked once for all the threads that wait
at a time; `is_open` says from the last answer, no older than `FRESH` (500 ms), whether one of them
waits a phase out now. `Wait` is the wait of a request that no other waits behind: `left` is the
time left, `goes_on` waits an open phase out and counts the bound again, `held_off` does it after a
`Held`, and `run` makes the request's calls under the time left and makes them again after a failure
that a phase overlapped. Only what may be done twice goes through `run`, and nothing inside calls
the same `Wait`, which would leave `run` no phase to make the calls again for. A client given no
SEND passes 0, and its servers are given up at their bounds.

---

## Consumers

| Consumer | Waits |
|---|---|
| [`services/vfsd`](../../services/vfsd/README.md) | Its waits on filesystem drivers ([namespace-composition.md](../../services/vfsd/docs/namespace-composition.md#a-held-disk) § A held disk) |
| [`services/procmgr`](../../services/procmgr/README.md) | Its reads of a binary, a seal or a file of an app on a sender's or its own file |
| [`services/svcmgr`](../../services/svcmgr/README.md) | Its file operations: the walks to a binary, a configuration file and a service's directories ([restart-protocol.md](../../services/svcmgr/docs/restart-protocol.md) § Launch retry) |
| [`services/sessiond`](../../services/sessiond/README.md) | Its reads of a session's files, its walks to the session's directories, and its calls to the view service that reads them ([README.md](../../services/sessiond/README.md) § A held disk) |
| [`services/viewd`](../../services/viewd/README.md) | Its walks, forwards and reads of the stores ([view.md](../../services/viewd/docs/view.md) § A held disk) |
| [`services/crashd`](../../services/crashd/README.md) | A core's file ([operation.md](../../services/crashd/docs/operation.md) § A sleep during a core) |

---

## Summarized By

[Power Management](../../docs/power-management.md),
[crashd Operation](../../services/crashd/docs/operation.md),
[procmgr IPC Interface](../../services/procmgr/docs/ipc-interface.md),
[services/sessiond/README.md](../../services/sessiond/README.md),
[Restart Protocol](../../services/svcmgr/docs/restart-protocol.md),
[Synthetic Root and Namespace Composition](../../services/vfsd/docs/namespace-composition.md),
[viewd View](../../services/viewd/docs/view.md)
