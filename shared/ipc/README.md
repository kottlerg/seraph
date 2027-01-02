# shared/ipc

Shared IPC helpers for Seraph userspace: the stack-owned `IpcMessage` snapshot type, the `ipc_call`
/ `ipc_recv` / `ipc_reply` / `ipc_reply_recv` wrappers, with the bounded and try-once forms
`ipc_call_timeout`, `ipc_recv_timeout`, and `ipc_try_recv`, and `ipc_call_within`, a call bounded by
the time left to a deadline (`call_timeout`; `WouldBlock` without a call once none is left;
[runtime/ruststd/README.md](../../runtime/ruststd/README.md) § Call deadline), that keep the
kernel's per-thread IPC buffer as scratch at the syscall boundary, the generic bootstrap protocol,
the `RecvGuard` receive-failure policy for blocking receive loops, the `serve` reply slot that
sends a server's reply with its next receive and the request gate that checks each request against
its protocol's table (§ Serving), the per-service IPC label and
error-code modules, the shared policy tables (`sched_policy`, `published_names`, `log_badges`), the
`keysym` codes and event packing, the `memmgr_bootstrap`, `device_info_kind`, and
`procmgr_process_state` constants, the `vfsd_bootstrap` layout of init's round 1 to vfsd, the create
requests' argv/env header codec (`procmgr_labels::ArgvEnvHeader`), the crate-level limits and masks
(`MAX_PATH_LEN`), the svcmgr name limit and codec (`svcmgr_labels::NAME_MAX`, `pack_name`,
`unpack_name`), reply-shape decoders (`memmgr_grant_layout`, and the filesystem drivers' two read
replies, `fs_labels::read_reply` and `fs_labels::read_memory_reply`), the driver-side `DMA_MAP` and
`DMA_UNMAP` calls (`dma_map`, `dma_unmap`), the retry of a request procmgr or sessiond refuses
`BUSY` (`procmgr_busy::call`; [procmgr IPC interface](../../services/procmgr/docs/ipc-interface.md)
§ Requests that wait on a sender's server, [sessiond IPC
interface](../../services/sessiond/docs/ipc-interface.md) § Requests in flight) and of one devmgr
refuses so (`devmgr_busy`; [devmgr responsibilities](../../services/devmgr/docs/responsibilities.md)
§ Registry Workers), the wait set of endpoints that vfsd and a filesystem driver replace once a
member's capability is revoked (`wait_set::WaitSet`), and the log record codec (`log_record`: the
`STREAM_RECORD` payload's encoder `RecordWriter`, decoder `Record`, limits, and key alphabet; [logd
IPC interface](../../services/logd/docs/ipc-interface.md) § `stream_labels::STREAM_RECORD`).

`no_std`; builds inside std's dependency graph through the `rustc-dep-of-std` feature.

The decoders of a received message read input another process sent, and their contract is one
property, `property::ipc_holds`, which the fuzz target `ipc` drives, a unit test replays on every
checked-in input under `fuzz/ipc/`, and the `proofs` module of each decoder's file proves the
decoders' checks to their bounds ([docs/testing.md](../../docs/testing.md) § Fuzzing, § Bounded
verification). The property is split by server: `property/<server>.rs` checks everything that server
and its clients read or gate, and holds the tests that the checked-in seeds reach its decoders, so a
change to one server's protocols edits its label file and that file. `property/mod.rs` holds the
read of an input and the checks of what the protocols share, the request gate's decision among them
(`property::request_gate_holds`), which each gated protocol's `proofs` module proves on its own
table. The syscall wrappers take their verdicts from pure decoders in the same property: a bootstrap
round and request, and the reply checks of `devmgr_client`, `devmgr_dma_client` and
`procmgr_debug_client`. The retry's rewrite of a `BUSY` refusal's returned caps into the request it
sends again is in it too (`property::procmgr::busy_reply_holds`).

---

## Source Layout

```
shared/ipc/
├── Cargo.toml
├── README.md
├── fuzz/ipc/seeds/          # Checked-in inputs of the fuzz target ipc
└── src/
    ├── lib.rs                  # IpcMessage, call/recv/reply wrappers, modules
    ├── bootstrap.rs            # Creator-to-child bootstrap rounds; slot and named-round codecs
    ├── log_control.rs          # Wire format of logd's SINK_LIST and SINK_SET labels
    ├── log_query.rs            # Wire format of logd's QUERY_SLOTS and QUERY_HISTORY labels
    ├── log_record.rs           # Log record codec: RecordWriter, Record, key alphabet
    ├── recv_guard.rs           # RecvGuard backoff and EXIT_RECV_WEDGE policy
    ├── setup_failure.rs        # EXIT_SETUP_FAILED and the exit of a failed setup
    ├── serve.rs                # Reply slot and next_request: a reply sent with the next receive
    ├── gate.rs                 # Request gate: Table, Row, gate, Admitted, the refusal reply
    ├── reply.rs                # Reply gate: take, Fault, a less-trusted server's reply taken whole
    ├── badge.rs                # Kind and rights badge layout: Badge, Kind, Rights
    ├── <protocol>_labels.rs    # One file per label module (procmgr_labels.rs, ...)
    ├── <protocol>_errors.rs    # One file per error-code module (procmgr_errors.rs, ...)
    ├── sched_policy.rs ...     # One file per table module: sched_policy, published_names,
    │                           #   log_badges, keysym, memmgr_bootstrap, device_info_kind,
    │                           #   procmgr_process_state
    ├── memmgr_capture.rs       # CAPTURE_CHUNKS wire format: Descriptor, Region, Chunk
    ├── vfsd_bootstrap.rs       # Data-word layout of init's round 1 to vfsd: the boot device record
    ├── procmgr_snapshot.rs     # Layout of the memory object procmgr's SNAPSHOT and
    │                           #   CHECKPOINT reply with
    ├── property/               # The decoders' contract as one property (test, kani and
    │   │                       #   fuzzing builds only)
    │   ├── mod.rs              # ipc_holds, the read of an input, the shared checks, the replay
    │   └── <server>.rs         # One file per server: the checks of its protocols, seed tests
    ├── devmgr_client.rs        # report_driver_ready, query_device, watch_class,
    │                           #   refresh_device, ...
    ├── devmgr_dma_client.rs    # dma_map, dma_unmap, dma_faults
    ├── devmgr_busy.rs          # a request devmgr refuses BUSY, sent again after a pause
    ├── procmgr_busy.rs         # call: a request procmgr or sessiond refuses BUSY, sent again
    │                           #   with its caps
    ├── blk_location.rs         # SubLocation: a disk's place among those of one block driver, in
    │                           #   words and in text
    ├── wait_set.rs             # WaitSet: a wait set of endpoints, and when it must be replaced
    └── memmgr_grant.rs         # memmgr_grant_layout reply decoder
```

A label, error or table module is declared in `lib.rs` as `pub mod <name>;` and lives in
`src/<name>.rs`; the three client files are private modules whose items `lib.rs` re-exports at
the crate root. A change to one protocol's labels edits its own file.

---

## Serving

A server loop holds one `serve::Reply` per receiving thread and receives with
`serve::next_request(ep, &mut reply, ipc_buf)`. A handler whose turn ends with its reply leaves it
with `Reply::set`, and the next `next_request` sends it with the receive in one `SYS_IPC_REPLY_RECV`
([IPC Design](../../docs/ipc-design.md) § The Call/Reply Model); with the slot empty, `next_request`
is `ipc_recv`. `serve::next_request_timeout` takes the receive's bound in milliseconds as well, for
a loop whose receive waits a bounded time, and reads the request into the loop's own `IpcMessage` in
place (`IpcMessage::read_delivery`), so the loop copies no whole message; `next_request` waits
without a bound and returns the request. A handler with work after its reply (an IPC call, a
syscall), and a loop with work before its next receive, set the reply and send it first with
`Reply::flush(ep, ipc_buf)`, so no RT caller's reply waits behind work; a thread that stops
receiving on its endpoint, to exit or to park while another receiver takes the endpoint, sends its
last reply alone with `Reply::send_last`, so that no receive binds a call the thread would not
serve, and answers a call an earlier `flush` bound with the refusal its argument picks for that call
(for a parking thread, its answer while it does not serve), deleting that call's caps. The slot is
then empty, and a thread back from its park goes on with `next_request` on it. `flush` sends it with
a receive that does not wait (`SYS_IPC_REPLY_RECV` at `WAIT_TRY_ONCE`), not alone, from the slot of
a loop that is its endpoint's one receiving thread (`Reply::new`). The kernel places that send's
reply wake as it places a plain reply's: an RT caller the server outranks goes to another CPU, and a
fair caller is passed onto the server's CPU, where it runs when the server parks (a fair caller
pinned to another CPU is passed home there, displacing the fair thread that CPU runs), or on an idle
CPU that the server's CPU's tick pushes it to, within the idle push's bound of
2 + floor((q + f) / c) + w ticks
([scheduler.md](../../core/kernel/docs/scheduler.md) § Thread Assignment and § Load Balancing). What
the receive adds is the waiting call it binds: that call is held in the `Reply`, and the next
`next_request` or `next_request_timeout` returns it with no syscall, so it is served once the loop's
work is done, as the loop's one thread would have served it from the endpoint's queue. A thread that
shares its endpoint with other receiving threads (a receive pool,
[shared/recv-pool](../recv-pool/README.md)) builds its slot with `Reply::pooled`, whose `flush`
sends the reply alone: there a receive that does not wait finds a call only when every other thread
is busy, and would tie that waiting call to this thread's work, for as long as that work lasts,
instead of leaving it to the next free thread. A loop that blocks in a wait set over its endpoint
and other sources builds its slot with `Reply::in_wait_set`, whose `flush` sends the reply alone
too, and flushes before each wait, since no reply rides the set's wait: a receive there would bind a
call the set's next wake does not report, and serve it ahead of the set's other sources. A
`next_request` on that slot still sends a set reply with its receive, for a loop that receives on
its endpoint alone when it has no set. The caller's wake is placed as after the other send. A loop
that uses the reply's outcome reads `Reply::undelivered` after the send that carried it, `flush` or
the next receive: it is true when the reply did not reach its caller (the caller is gone, or its
`CSpace` could not take the reply's caps), until the next send, so the loop can undo what the reply
reported.

`next_request` returns the receive's errors, those of `ipc_recv`, for the loop's `RecvGuard`
([IPC Design](../../docs/ipc-design.md) § Receive-Failure Policy). The kernel reports the receive's
capability and headroom refusals before the reply, the reply's errors without receiving, and the
wait's after the reply, and the first two share codes, so on one of those `next_request` sends the
reply again alone: a refused receive keeps its caller bound, and that send makes the reply, while a
failed reply consumed the binding, that send fails with nothing to answer, and the receive is made
alone. No reply is lost or sent twice, and a reply's failure is never returned as a receive
failure. The state machine is host-tested over a stand-in for the three syscalls.

A client that does not trust its server passes each reply to `reply::take` with the count of data
words and capabilities the protocol's success reply carries and the codes it refuses with, or, when
the reply carries a count and that many items of a fixed size, to `reply::take_items`. A protocol
none of whose replies carries a capability and whose decoder reads its words passes the reply
through `reply::capless` first. The reply is taken whole, or read as the server's refusal or as
malformed with every capability it delivered deleted, as [Supervision](../../docs/supervision.md)
§ Fatal Services requires of a fatal service.

A server whose protocol states a gate table passes each request it receives to `gate::gate` before
any handler, as [IPC Design](../../docs/ipc-design.md) § Request Contract specifies. The table, a
`gate::Table` of `gate::Row`s, lives in the protocol's label module, which asserts at build time
that every label it defines has a row (`Table::serves_labels`); `Table::new` fails the build on
rows that contradict one another or claim a shared label. The gate returns a `gate::Admitted`
request, the only form in which a handler reads it, or a `gate::Refused` one whose capabilities it
has deleted and whose `reply` the loop sends: `REQUEST_REFUSED` with the reason, or
`FAULT_REPLY_KILL` for a fault message. A protocol whose labels a stop source serves takes its rows
from `stop_labels::rows`. The requests served this way are:

- sessiond's, a table for each kind of its endpoints (`sessiond_labels::SERVICE_TABLE`,
  `SHUTDOWN_TABLE`, `STOP_TABLE`, `RESOLVE_TABLE`);
- a creator's on the endpoint it serves its child's bootstrap rounds on (`bootstrap::TABLE`);
- svcmgr's on its service endpoint and on its stop endpoint (`svcmgr_labels::TABLE`,
  `STOP_TABLE`), pwrmgr's (`pwrmgr_labels::TABLE`) and
  timed's (`timed_labels::TABLE`);
- crashd's on its live-core endpoint (`crashd_labels::TABLE`), and the faults it receives
  (`FAULT_TABLE`);
- a debugger's, the faults of the threads it binds (`procmgr_labels::DEBUGGER_TABLE`);
- the `stopsrc`, `memhog` and `crasher` test fixtures' (`stopsrc_labels::TABLE`,
  `memhog_labels::TABLE`, `restart_probe_labels::TABLE`), and the `leader` fixture's (a table of its
  own);
- memmgr's, on its one endpoint (`memmgr_labels::TABLE`), a fault message included;
- the view service's on its request, jobs and namespace endpoints (`viewd_labels::TABLE`), and on
  its tmpfs and apps endpoints (`namespace_protocol::driver::TABLE`);
- procmgr's (`procmgr_labels::TABLE`), and the faults of its crash endpoint while no crash service
  is registered (`CRASH_TABLE`);
- logd's on the master log endpoint and its sessions' endpoints (`log_labels::TABLE`,
  `SESSION_TABLE`), and init-logd's on the master endpoint before the handover
  (`init_log::TABLE`) and on its handover endpoint (`HANDOVER_TABLE`);
- vfsd's on its service endpoint (`vfsd_labels::TABLE`), and on its namespace endpoint and its
  sessions' endpoints (`namespace_protocol::driver::TABLE`);
- a filesystem driver's on its service endpoint and its per-session endpoints
  (`namespace_protocol::driver::TABLE`);
- the faults memmgr redirects to swapd (`swapd_labels::TABLE`);
- devmgr's on its registry, its drivers' query endpoints and its DMA endpoint
  (`devmgr_labels::REGISTRY_TABLE`, `DRIVER_TABLE`, `devmgr_dma_labels::TABLE`);
- blockd's on its service endpoint (`blockd_labels::TABLE`);
- acpid's on its service endpoint (`acpid_labels::TABLE`);
- an IOMMU driver's on its service endpoint (`iommu_labels::TABLE`);
- the other device drivers', each on its service endpoint: the serial and virtio-console drivers'
  (`serial_labels::TABLE`, and `RECEIVE_TABLE` on the receive side each makes), the framebuffer
  driver's (`fb_labels::TABLE`), the virtio-input driver's (`input_labels::TABLE`), the RTC drivers'
  (`rtc_labels::TABLE`), the virtio-rng and TPM drivers' (`hwrng_protocol::TABLE`), virtio-blk's
  (`blk_labels::TABLE`, on its grant endpoints too, and `virtio_blk::OWN_TABLE` for the calls its
  own sweeper and devmgr threads make), and the `test-fault` and `test-dma` fixtures'
  (`test_fault_labels::TABLE`, `test_dma_labels::TABLE`);
- the four kept drivers', virtio-blk's, the TPM's and the RTCs', on the control endpoint devmgr
  takes them through a sleep with (`driver_power_labels::TABLE`).

A receive that serves no protocol has no table. devmgr answers every call queued on a dead IOMMU
driver's endpoint with one status, and reads none of them (`drain` in
`services/devmgr/src/iommu.rs`). The other receives with no table are in test programs and in
`ubench`, whose server answers a benchmark's calls. Most take a fault message or a label the test
defines. Some stand in for a file server or a memory account, and answer labels of those protocols:
the component under test is their only caller, the badges are the test's own, and the test checks or
withholds each answer itself. svctest's ramdisk stands in for a whole block driver and serves by
`blk_labels::TABLE`.

---

## Wire Stability

The per-service label modules (`procmgr_labels`, `vfsd_labels`, `ns_labels`, `fs_labels`, and the
rest) define inter-process wire formats. They change under the rules of docs/conventions.md
§ [ABI / wire-protocol versions](../../docs/conventions.md#abi--wire-protocol-versions), which
[docs/ipc-design.md](../../docs/ipc-design.md) § Interface Versions applies to each kind of IPC
peer: a released label keeps its request shape, reply shape and meaning, no request carries a
version word, and procmgr checks the release each binary declares when it creates the process
(`RELEASE_NOT_SERVED`).

No label module has a version constant. The gate checks a request's label, badge and counts against
the table of the running image, so a request of another shape is refused (`gate::REQUEST_REFUSED`),
and no server compares a version. A `devmgr_labels::QUERY_DEVICE_INFO` reply carries the version of
its payload's layout, which the driver compares with that payload's constant before it reads it.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/ipc-design.md](../../docs/ipc-design.md) | Message format, call/reply model, request contract, interface versions, receive-failure policy |
| [docs/process-lifecycle.md](../../docs/process-lifecycle.md) | Creator-to-child bootstrap and `ProcessInfo` handover |
| [docs/conventions.md](../../docs/conventions.md) | Interface-version rules for wire protocols (§ ABI / wire-protocol versions) |
| [shared/namespace-protocol/README.md](../namespace-protocol/README.md) | `NS_*` wire format carried under `ns_labels` |

---

## Summarized By

None
