# shared/recv-pool

Worker-pool receive helper for multi-threaded std services.

---

## Overview

A service that serves one endpoint from several threads builds a `RecvPool` from the endpoint's
RECV capability, the endpoint's gate table, a `RecvGuard` diagnostic hook, and a handler. `spawn` starts named worker threads
behind a start gate and returns once each worker it started has started running its code, whatever
another thread's `spawn` on the same pool does; `open` lets them receive, and `serve_on_current`
opens the gate and makes the calling thread one more worker. A worker whose thread has no IPC
buffer page exits its thread, the process and the other workers going on; it cannot log, since a
line is sent on that page, so `spawn` returns its `SpawnError`, and the hook, whose `Fatal`
stage means the process exits, is not told. Each worker
receives on its own IPC buffer page, under a `RecvGuard`
([IPC Design](../../docs/ipc-design.md) § Receive-Failure Policy), and passes each message through
the request gate on that table ([IPC Design](../../docs/ipc-design.md) § Request Contract). It
answers a refused request itself, and calls the handler with an admitted one
(`ipc::gate::Admitted`), its `IpcBuf`, and its `ipc::serve::Reply`, built with `Reply::pooled`: a
handler whose turn ends with its reply leaves it there, and the worker sends it with its next
receive in one `SYS_IPC_REPLY_RECV` ([shared/ipc/README.md](../ipc/README.md) § Serving); a
handler with work after its reply sends it first with `Reply::flush`, which from a pool worker's
slot sends it alone, so a call waiting on the endpoint stays queued for the next free worker.

`log_recv_failure` is the default `RecvGuard` diagnostic hook of a std service, for a pool or
any other blocking receive loop: it logs the first failure of a streak at warn and the fatal one at
error, in the words every service uses for them. After the fatal line it ends the process itself
with `EXIT_RECV_WEDGE`, through `std::process::exit`, so a process with a log sender
([runtime/ruststd/README.md](../../runtime/ruststd/README.md) § Log sender) sends its queued lines
first. The line and the exit share one call deadline of `log::LOG_CALL_TIMEOUT_MS` (5 s), and the
exit waits for the sender no longer than that constant: a wedged or absent logd delays the end by at
most that bound, and the lines unsent by then are lost. logd itself uses no `log_recv_failure` and
starts no log sender: its own hook writes to the serial console, and the guard then ends it at once.

`IpcBuf` is the calling thread's registered IPC buffer page, obtained only through
`IpcBuf::current()` and neither `Send` nor `Sync`, so a handler can reach no page but its own
thread's. The rules a server's threads follow, whether or not they use this crate, are
[IPC Design](../../docs/ipc-design.md) § Multi-threaded servers.

The gate exists because a spawned thread's start in the runtime can wait on procmgr
([runtime/ruststd/README.md](../../runtime/ruststd/README.md) § Thread registration). A service
procmgr may be waiting on spawns its workers while something else still serves its endpoint, and
opens the gate when it takes the endpoint over.

The crate spawns `std` threads and reads each thread's page through `std::os::seraph`, so its
contents compile only for seraph and no host test reaches them; svctest's `recv_pool` phase
exercises it. It depends on `shared/ipc`, `shared/log` and `shared/syscall`.

---

## Source Layout

```
shared/recv-pool/
├── Cargo.toml
├── README.md
└── src/
    └── lib.rs                  # IpcBuf, RecvPool: workers, start gate, gated receive loop
```

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/ipc-design.md](../../docs/ipc-design.md) | The request contract, multi-threaded servers, the call/reply binding, and the receive-failure policy |
| [services/procmgr/README.md](../../services/procmgr/README.md) | procmgr's request workers (§ Concurrency) |

---

## Summarized By

None
