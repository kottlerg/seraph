# program-modes

svctest's shared program-role fixture: the processes svctest's phases, and ubench's `fault_rate`,
spawn in the program role whose checks need no image of their own, and the program of the test
sets' apps, which runs under an app's identity (§ app). One binary serves every mode,
chosen by the first argument, with the mode's own arguments after it. It installs at
`/system/tests/fixtures/programs/program-modes`, whose `programs` path component gives it the
program signing role ([docs/signing.md](../../../docs/signing.md)); see
[docs/testing.md](../../../docs/testing.md#sysroot-layout) for where test fixtures install.

Each mode is a module under `src/` named for it (`src/<mode>.rs`); `src/main.rs` dispatches on the
first argument.

| Mode | Argv | svctest phase |
|---|---|---|
| [`app`](#app) | `program-modes app <operation> ...` | `procmgr_app_create`, `procmgr_image_sharing`, `procmgr_interrupt`, `procmgr_jobs` |
| [job leader](#job-leader) | `program-modes`, with no argument | `procmgr_app_create`, `procmgr_concurrent_spawn`, `procmgr_image_sharing`, `procmgr_interrupt`, `procmgr_jobs` |
| [`capexhaust`](#capexhaust) | `program-modes capexhaust` | `recv_wedge`, `console_whole_lines` |
| [`deadline`](#deadline) | `program-modes deadline`; `program-modes deadline idle` for its idle child | `deadline` |
| [`demandpaged`](#demandpaged) | `program-modes demandpaged [oor\|ptdrain\|teardown\|seqfill up\|seqfill down\|sparse\|streams]` | `demand_paging`, `demand_paging_segfault`, `demand_paging_pinned`, `demand_paging_pt_drain`, `demand_paging_teardown`, `demand_window_ascending`, `demand_window_descending`, `demand_window_sparse`, `demand_window_streams` |
| [`faultstorm`](#faultstorm) | `program-modes faultstorm <cpu> <chunks> <threads> <touch\|verify> [packed\|paired]` | `demand_fault_concurrent`; also ubench's `fault_rate` |
| [`heldpanic`](#heldpanic) | `program-modes heldpanic` | `log_hold` |
| [`narrow`](#narrow) | `program-modes narrow` | `procmgr_program_narrowing` |
| [`pipefault`](#pipefault) | `program-modes pipefault` | `pipe_fault_eof` |
| [`pipestress`](#pipestress) | `program-modes pipestress <token>`; `program-modes pipestress sink` | `pipestress` |
| [`relrofault`](#relrofault) | `program-modes relrofault` | `relro_write`, `console_whole_lines` |
| [`senderpanic`](#senderpanic) | `program-modes senderpanic` | `log_sender` |
| [`stackoverflow`](#stackoverflow) | `program-modes stackoverflow` | `stack_overflow` |
| [`threadchurn`](#threadchurn) | `program-modes threadchurn` | `threadchurn` |
| [`threadstack`](#threadstack) | `program-modes threadstack <mode>` | `threadstack` |
| [`view`](#view) | `program-modes view <check> ...` | none; usertest's launch cases (`apps/usertest/src/launch.rs`) |

No argument: the binary is the job leader (§ job leader). Unknown mode: with a first argument that
names no mode above, it prints `program-modes: no mode <argument>` on stderr, the argument in Rust's
debug form (`Some("x")`), and exits with code 2 (`src/main.rs`).

---

## app

The program of the test sets' apps (services/svctest/fixtures, `svctest_fixtures::apps`): xtask
packs this binary as each test app's program, so a child svctest creates from an app's entry through
procmgr's `CREATE_FROM_APP` runs it, with the app role alone as its signature policy
([services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) § Label 39:
`CREATE_FROM_APP`). It checks what procmgr recorded of it and creates from apps itself, as a
process of an app. Source: `src/app.rs`.

---

### Operations

The second argument names the operation:

| Argv after `program-modes app` | What it does |
|---|---|
| `identity <identifier> <entry> <exec> [own \| agent \| <interpreter> <interpreter entry>]` | Asks procmgr for its own identity on its own procmgr cap (`QUERY_IDENTITY`, § Label 40) and checks the record names the app and entry given; with `own`, that it is flagged as a program of its creator's app; with `agent`, that it is flagged an agent (`CREATE_UNSEALED`, § Label 62) and its `ProcessInfo` names no seal path and `<exec>` as the path its creator walked (`ProcessInfo::agent_exec`); with an interpreter, that the entry is flagged interpreted and the interpreter's record names the interpreter and its entry; without one, that it has no interpreter's record. Then checks its `ProcessInfo` names its executable (`ProcessInfo::exec_name`) as the seal path `<exec>` of the interpreter given, or else of the app given |
| `create <pin> <seal hash> <identifier> <entry> <code> [argv]` | Calls its creator for the store directory to create from (label 9, the answer's one cap), creates the entry of the app the pin and seal hash (128 hex digits each) and the identifier name, and checks procmgr answers `code`; on `0` (`SUCCESS`) it checks the reply carries one cap, the launcher handle, launches the child into its own job through the job badge its granted table holds as `viewd.job` (`LAUNCH_VIEW` granting no path, [services/viewd/docs/launch.md](../../viewd/docs/launch.md)), starts the child on it with `argv` after its `program-modes`, waits up to 60 s for its exit, destroys it, and checks it exited 0 |
| `own <path> <code> [argv]` | The same for the program at `path` of its own app (`CREATE_APP_OWN_PROGRAM`), from a copy of its bundle, the view service's tree of its own app in its launch view, once its creator answers its call of label 11, which it answers once it has had procmgr's seal cache refilled with other apps' seals; the child runs under this process's own launch view, which the view service installs on it (`INHERIT_VIEW` on its `viewd.job`, in place of `LAUNCH_VIEW`) |
| `inherit <path> [argv]` | Creates the program at `path` of its own app (`CREATE_APP_OWN_PROGRAM`) from the store directory its creator answers, has the view service install its own view for the child (`INHERIT_VIEW` on its `viewd.job`, answered `SUCCESS`), passes the child's launcher handle to its creator in one call (label 10), and returns without starting it |
| `inherit-refused <pin> <seal hash> <identifier> <entry>` | Creates that entry from the store directory its creator answers, sends `INHERIT_VIEW` of it on its `viewd.job`, checks the view service answers `NOT_INHERITABLE`, and destroys the child |
| `launch <pin> <seal hash> <identifier> <entry> <code> [argv]` | Creates that entry from the store directory its creator answers and sends `LAUNCH_VIEW` of it, granting no path, on its `viewd.job`, and checks the view service answers `code`; on `0` it starts the child with `argv` after its `program-modes`, waits for its exit and checks it exited 0, and otherwise destroys it |
| `granted <name> <file>` | Finds the entry `name` in its own granted table (`process_abi::ProcessInfo::granted_cap`), which its creator never held, checks the view service answers it, refusing `NOT_ADMITTED` the `LAUNCH_VIEW` of an endpoint of its own, which is no launcher handle, and looks `file` up in its bundle |
| `spin` | Computes without a syscall until it is ended, with no upcall class bound, so an `INTERRUPT` applies its default (§ Label 43: `INTERRUPT`) |
| `job <cause> <code>` | Binds its main thread's upcall class to an endpoint a handler thread of its own receives on, and calls its creator over its creator endpoint (label 1), the creator interrupting it during the call; once the interrupt's upcall reaches the handler, which resumes the thread, it takes its queued events (`TAKE_EVENTS`, § Label 47), checks the upcall's code is the first, and passes them to its creator in a call (label 2, the words of the `TAKE_EVENTS` reply), twice; then it ends as `EXIT_AS` states `cause` and `code` (§ Label 48) |
| `host` | Relays its creator's procmgr requests as a member of its job, launching each child its creates make into the job through its `viewd.job` (§ job leader): it passes its creator a SEND with GRANT on an endpoint of its own in a call (label 10), and relays what arrives there until ordered to exit |
| `first <path> <pin> <seal hash> <identifier> <entry>` | The first process of a job the session's leader created: calls its creator for two store directories (label 9), of its own app and of the app the rest names, creates the program at `path` of its own app and the entry the rest names, each running `spin`, has the view service install a view on each through its `viewd.job`, its own on the program of its own app (`INHERIT_VIEW`) and a new one, granting no path, on the other entry (`LAUNCH_VIEW`), and starts it, passes both launcher handles to its creator in a call (label 7), and exits once its creator answers its next call (label 8) |
| `scratch <pin> <seal hash> <identifier> <entry>` | The first process of a job usertest starts: calls its creator for one store directory (label 9), writes `/scratch/shared` and `/scratch/d/keep` in its job's own `/scratch` and binds the socket `sock` there (`FS_BIND`), creates the entry with `scratch-member` as its operation, launches it on its `viewd.job` with the working directory `/scratch/d` (`LAUNCH_VIEW`, answered `SUCCESS`), passes its creator a cap on `/scratch/d` in a call (label 12), which the creator answers `SUCCESS`, starts it, answers its one call on the socket with the word it sent plus one (waiting up to 30 s), and waits for its exit 0 |
| `wedged <pin> <seal hash> <identifier> <entry>` | The first process of a job usertest starts, whose launch granted `/volumes/wedged`, a volume whose server holds the forwards it receives unanswered: calls its creator for two store directories (label 9), walks to `/volumes/wedged/a` on one thread, and on another creates the entry and sends `LAUNCH_VIEW` of it on its `viewd.job` naming `/volumes/wedged` with the working directory `/volumes/wedged/b`, then destroys the child unstarted; once its creator answers a call (label 13) that the server holds both forwards, checks a walk to `/volumes/wedged/c` under a call deadline of 1 s fails `ResourceBusy` and a second such `LAUNCH_VIEW` is answered `CWD_BUSY`, each within 5 s, walks to `/volumes/wedged/d` with no deadline on another thread, which std sends again until a held forward ends and the server then answers not found, spawns itself on another thread with `std::process::Command` running `view pwd:/apps/<identifier>` in that working directory, whose walk the held one keeps from being admitted, and calls its creator again (label 14), which answers once its own checks ran and the server answered the held forwards, with `NotFound`; checks the first walk fails not found, the first `LAUNCH_VIEW` is answered `CWD_ABSENT`, and the spawned child exits 0, std having sent its refused `INHERIT_VIEW` again until the held walk ended |
| `wedged-walks <pin> <seal hash> <identifier> <entry>` | The first process of a job as `wedged`'s: calls its creator for two store directories (label 9), walks to `/volumes/wedged/a` and to `/volumes/wedged/b`, each on a thread of its own, and once its creator answers a call (label 13) that the server holds both, checks a `LAUNCH_VIEW` of the entry naming `/volumes/wedged` with the working directory `/volumes/wedged/c` is answered `CWD_BUSY` within 5 s, and destroys the child unstarted; calls its creator again (label 14), which answers once the held walks are to be answered, and checks both answer not found |
| `scratch-member` | The child of `scratch`: reads `/scratch/shared` back, writes `here` in its working directory `/scratch/d` and reads it back at `/scratch/d/here`, removes it, finds `viewd.job` in its granted table, which its creator never held for it, and connects to `scratch/sock` (`FS_CONNECT`) and calls it with the word 41, expecting 42 |
| `text shared \| private` | Writes a page of its own text back to itself through its own `Thread` cap (`THREAD_MEM_TEXT`): the write must be refused `InvalidState` with `shared`, its text being the shared image's, and made with `private`; otherwise it exits with code 8 |

Every cap a create sends is deleted after it, whatever the outcome. A launcher handle installs no
namespace: the process runs with the view the session's view service launches it with, its app's
tree as its bundle and its job badge as the granted entry `viewd.job`
([services/viewd/docs/launch.md](../../viewd/docs/launch.md)); `create` launches every child it
creates through that badge (`LAUNCH_VIEW`), `own` and `first` have the view service install the
creator's own view on a program of their own app through it (`INHERIT_VIEW`), and `first` launches
its other child through `LAUNCH_VIEW`.

| Exit | When |
|---|---|
| `0` | Every check held |
| `3` | The arguments name no operation or do not parse |
| `4` | The recorded identity, or the executable `ProcessInfo` names, is not the one the arguments name |
| `5` | procmgr answered a create other than the code given, or a create's success reply carried other than one cap (`first`: a create it makes was refused) |
| `6` | The created child exited with a nonzero reason or did not exit within 60 s |
| `7` | A call to procmgr, to the view service or to its creator, or a lookup failed, no creator endpoint was given (`create`, `own`, `first`, `inherit`, `inherit-refused`, `launch`, `scratch`, `wedged`, `wedged-walks`), its creator answered other than the store directories asked for, building the argv cap or a copy of a cap failed, the `text` operation could not read its text page, or procmgr refused `QUERY_IDENTITY`, `START_PROCESS`, `QUERY_PROCESS` or `DESTROY_PROCESS` |
| `8` | A `text` write of its own text was answered other than its sharing expects |
| `9` | The `job` operation's upcall did not arrive within 10 s, or its code is not the first event `TAKE_EVENTS` took |
| `10` | Its view lacks what the operation needs, or the view service refused it: no `viewd.job` in its granted table (`create`, `own`, `first`, `inherit`, `inherit-refused`, `launch`, `scratch`, `scratch-member`, `wedged`, `wedged-walks`), the view service answered `INHERIT_VIEW` or `LAUNCH_VIEW` other than the operation expects, a file of `/scratch` or the socket not as `scratch` and `scratch-member` expect, no entry of the name given (`granted`), no bundle, or the bundle holds no file of the name given; the view service refused a child's launch, or answered the `granted` operation's launch other than `NOT_ADMITTED` |
| `11` | `host`: no creator endpoint, no `viewd.job`, or its endpoint or the call that passes it failed |
| `12` | `host`: a receive on its endpoint failed |

Each exit other than `0`, `11` and `12` follows a line on stderr that starts `program-modes app:`;
`11` and `12` follow one that starts `program-modes relay:`.

---

### Driven By

svctest's `procmgr_app_create` phase (`services/svctest/src/phases/app_create.rs`) creates the test
apps' entries through the host of a `job-leader` session (§ job leader) and has their children run
`identity`, `create`, `own` and `granted`: a hidden entry created by a child of its own app and
refused to a child of another, a program of a child's own app started and a path its seal does not
list or lists as data refused, and an agent of the agents app run with `identity ... agent`
(`services/svctest/src/phases/app_agents.rs`). The `procmgr_interrupt` phase starts `spin` and `job`
children through the host, and the `procmgr_jobs` phase has the session's leader create two jobs
whose first processes run `first`. The `procmgr_image_sharing` phase creates two `text` children of
one entry, one with `CREATE_PRIVATE_IMAGE`, each writing its own text. usertest's `scratch: a job's
processes share its /scratch` case (`apps/usertest/src/inherit.rs`) starts a child running
`scratch`.

---

### Relevant Design Documents

| Document | Content |
|---|---|
| [docs/application-model.md](../../../docs/application-model.md) | Apps, entries and the identity procmgr records |
| [services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) | `CREATE_FROM_APP` and `QUERY_IDENTITY` |
| [services/viewd/docs/launch.md](../../viewd/docs/launch.md) | `JOB_BADGE`, `LAUNCH_VIEW` and the job badge a launch view grants |
| [services/svctest/README.md](../../svctest/README.md) | The phases that create the apps |

---

## job leader
Run with no argument, the binary is the leader of the services layer's `job-leader` session
(`rootfs/system/config/sessiond/tests/job-leader.profile`), whose leader is the fixtures set's
hidden entry `test.seraph.hidden` `secret`: the relay through which svctest makes procmgr requests
as a process of a session, so that the children they create start, launched by the session's view
service (docs/testing.md § Harnesses in sessions). Source: `src/relay.rs`.

It looks its view's `/runtime` up with `LOOKUP`, `MUTATE_DIR` and `STAT`, the last for the socket's
cap to carry, since a bind whose cap would carry no right is refused
([fs-driver-protocol.md](../../fs/docs/fs-driver-protocol.md) § Label 27), binds the socket
`job-leader` there (`FS_BIND`), and serves what svctest sends through the SEND `FS_CONNECT` on
`/runtime/job-leader` gives, which svctest reaches through the session's view root (sessiond's
`HOLD_ROOTS`). The `app` mode's `host` operation relays in the same way, from the endpoint it
passes its creator. Each request is one of:

| Label | What the relay does |
|---|---|
| `0x1_0001` (`RELAY_LAUNCH`) | Launches the launcher handle the request carries, its one cap, into its job (`LAUNCH_VIEW` granting no path), and answers the view service's code |
| `0x1_0002` (`RELAY_EXIT`) | Answers `0` and exits 0 |
| `0x1_0004` (`RELAY_INHERIT`) | The host alone: installs its own launch view on the child of the launcher handle the request carries, its one cap (`INHERIT_VIEW` on its `viewd.job`), and answers the view service's code; the leader, whose badge names no launch view, answers `0x1_0003` (`RELAY_FAILED`) |
| any other | Sends it to procmgr on its own procmgr cap, with the words and caps it carries, and answers procmgr's reply, its caps included. When the request is a `CREATE_FROM_APP` that procmgr answers `SUCCESS` with one cap, it first launches the child: a launch the view service refuses destroys the child and is answered `0x1_0000` (`LAUNCH_REFUSED`), the view service's code in `data[0]` (`u64::MAX` when no launch was sent). A request it cannot send is answered `0x1_0003` (`RELAY_FAILED`) |

The leader launches each child into a new job of the view service's, whose badge it takes from its
resolver (`viewd.resolver`, `JOB_BADGE` with an empty ceiling): sessiond marks the leader a job
root, so each create it relays starts a procmgr job too, of which the child is the first process.
The host launches each child through the job badge its own launch view grants it (`viewd.job`),
into its job, of which the child is a member.

| Exit | When |
|---|---|
| `0` | Ordered to exit |
| `11` | No `viewd.resolver`, or the lookup of `/runtime` or the bind failed |
| `12` | A receive on the socket's endpoint failed |

Each exit other than `0` follows a line on stderr that starts `program-modes relay:`.

---

## capexhaust

Exhausts the process's own `CSpace` general slots, spends its IPC receive reserve on memmgr grants,
checks memmgr's undo of a grant and a sub-node whose replies fail, and then runs a guarded blocking
receive loop. The `recv_wedge` phase of [`svctest`](../../svctest/README.md)
(`services/svctest/src/phases/recv_guard.rs`) spawns `program-modes capexhaust`, waits for it to
exit, and checks that it died with `EXIT_RECV_WEDGE`. It is not a general-purpose program. Source:
`src/capexhaust.rs`.

---

### Behavior

The fixture runs these steps in order:

1. **Endpoint.** It creates a private endpoint from its object slab. If that fails, it logs
   `cap_create_endpoint failed` and exits with code 1.
2. **Exhaustion.** It derives `RIGHTS_EP_SEND` caps from the endpoint until `cap_derive`
   fails, and panics unless that failure is `OutOfMemory`. The fixture donates nothing to its
   `CSpace`'s slot-page pool, so the loop ends at pool exhaustion with only the IPC receive
   reserve (`CSPACE_IPC_RECV_RESERVE` slots) still free (see
   [docs/capability-model.md](../../../docs/capability-model.md#address-space-and-cspace-growth-budgets)).
3. **Reserve.** It sends one-page `REQUEST_MEMORY_CAPS` calls until one is refused. The
   cap-bearing replies land in the IPC receive reserve until it is spent, so at least one
   grant lands and no more than `CSPACE_IPC_RECV_RESERVE` do; the fixture panics otherwise.
   Nothing between the derive loop and this one allocates, so no heap growth takes reserved
   slots first.
4. **Failed-reply undo.** It reads its own charge (`QUERY_MEMORY_USAGE` `data[0]`), and
   memmgr's pool `free_bytes` and the used slots of memmgr's own `CSpace`
   (`QUERY_POOL_STATUS` `data[3]` and `data[19]`), sends eight one-page
   `REQUEST_MEMORY_CAPS` calls and eight `CREATE_SUB_NODE` calls, and reads all three again.
   With its reserve spent, the `CSpace` cannot take a cap-bearing reply, so every reply MUST
   carry the `IPC_REPLY_TRANSFER_FAILED` label (see
   [docs/ipc-design.md](../../../docs/ipc-design.md#message-format)), and memmgr MUST undo each
   request ([memory-pool.md](../../memmgr/docs/memory-pool.md#receive-loop) § Receive loop):
   the grant's frames go back to the pool uncharged and its caps are deleted, and the
   sub-node's handle state is dropped and its handle cap deleted, so the two readings MUST
   match. `free_bytes` and memmgr's slots are system-wide, so another process that allocates
   or dies in the window (`crasher` shares the `svctest` boot, per
   [docs/testing.md](../../../docs/testing.md#gating)) can move them, and a first touch of a
   stack page can move the charge. The fixture therefore retries the window up to
   `ROLLBACK_WINDOW_TRIES` (8) times and panics if no window matches. If a query fails, it
   exits with code 1.
5. **Wedged receive.** It enters a blocking `ipc_recv` loop on the endpoint, routing every
   outcome through `ipc::recv_guard::RecvGuard` as services do. With its reserve spent and no
   headroom for the kernel's `MSG_CAP_SLOTS_MAX` pre-allocate, every receive fails before
   blocking, so the
   guard escalates and the process exits with `EXIT_RECV_WEDGE`, per
   [docs/ipc-design.md](../../../docs/ipc-design.md#receive-failure-policy).

---

### Log Lines

The fixture registers the log name `capexhaust` and logs these lines:

| Line | When |
|---|---|
| `cap_create_endpoint failed` | Endpoint creation failed, before the exit with code 1 |
| `general slots exhausted after <n> derives` | The reserve loop has ended (logged after it, so the log cannot take reserved slots) |
| `<n> grants landed in the IPC receive reserve` | The reserve loop has ended |
| `REQUEST_MEMORY_CAPS unexpected reply label <l>` | memmgr answered a grant with neither a grant nor a failed transfer, before the exit with code 1 |
| `REQUEST_MEMORY_CAPS call failed, err=<e>` | A grant call failed, before the exit with code 1 |
| `CREATE_SUB_NODE unexpected reply label <l>` | memmgr answered a sub-node request with other than a failed transfer, before the exit with code 1 |
| `CREATE_SUB_NODE call failed, err=<e>` | A sub-node call failed, before the exit with code 1 |
| `QUERY_MEMORY_USAGE failed` | A query of the fixture's charge failed, before the exit with code 1 |
| `QUERY_POOL_STATUS failed` | A pool query failed, before the exit with code 1 |
| `undo window moved, retrying: attempt=<i> charge=<a>-><b> free=<a>-><b> memmgr_slots=<a>-><b>` | The fixture's charge, the pool's `free_bytes` or memmgr's used `CSpace` slots differ across one window |
| `failed-reply undo verified` | A window's readings match |
| `ipc_recv failing, err=<e>` | `RecvGuard` reports the first failure of a streak |
| `ipc_recv wedged, err=<e>` | `RecvGuard` reports the fatal failure, before the exit |

The `ipc_recv failing` line also shows that logging still works from a fully exhausted
`CSpace`: log messages and their replies carry no caps.

`svctest`'s `recv_wedge` phase asserts only the exit code. The `OutOfMemory`, reserve, and
undo checks above are the fixture's own panics, which exit with a fault code instead of
`EXIT_RECV_WEDGE` and so fail the phase.

---

### Relevant Design Documents

| Document | Content |
|---|---|
| [docs/testing.md](../../../docs/testing.md) | Where test fixtures install and how `svctest` and `crasher` are staged |
| [docs/ipc-design.md](../../../docs/ipc-design.md) | Reply-side transfer failure and the receive-failure policy (`RecvGuard`, `EXIT_RECV_WEDGE`) |
| [docs/capability-model.md](../../../docs/capability-model.md) | `CSpace` slot-page pool, its exhaustion, and the IPC receive reserve |
| [memmgr IPC Interface](../../memmgr/docs/ipc-interface.md) | `REQUEST_MEMORY_CAPS` and `QUERY_POOL_STATUS` |
| [shared/ipc/README.md](../../../shared/ipc/README.md) | The `recv_guard` module the fixture uses |

---

## deadline

Deadlines: a supervisor bounds a worker's computation by a deadline and cancels it with an
asynchronous upcall, and a call deadline bounds the calls of a thread that waits on a server that
never answers. Source: `src/deadline.rs`.

---

### Cancellation Under Test

The worker is a `std` thread that publishes its own Thread capability
(`std::os::seraph::thread::current_thread_cap`) and then spins in a computation that makes no
syscall and never ends. The supervisor, the main thread:

1. binds the worker's upcall class (`FAULT_CLASS_UPCALL`) to an endpoint it creates;
2. lets the worker compute past the deadline, then posts it an upcall with `UPCALL_ANY_INSTRUCTION`,
   which reaches a thread that makes no syscall at an interrupt's return ([fault-handling.md §
   Asynchronous Upcalls](../../../docs/fault-handling.md#asynchronous-upcalls));
3. receives the upcall (`FAULT_KIND_UPCALL`, its cookie, the interrupt delivery point), rewrites
   the worker's instruction and stack pointers to enter the cancellation routine, and replies to
   resume it;
4. waits for the routine to mark the computation cancelled, checks that the worker computes no
   further, and prints `PASS`.

The cancellation routine ends the worker thread with `SYS_THREAD_EXIT`.

---

### Call Deadline Under Test

The main thread then makes an endpoint nobody receives on, so a call on it waits until its
timeout ends it, and bounds calls on it with a call deadline (`std::os::seraph::with_call_deadline`,
[runtime/ruststd/README.md](../../../runtime/ruststd/README.md)):

1. a runtime call (`std::os::seraph::namespace_lookup_file`) under a deadline 100 ms ahead, inside
   which a later deadline is nested, fails `io::ErrorKind::TimedOut` after 50 ms or more and
   under 5 s: the earlier deadline holds, and the call waits for it and no longer;
2. no deadline is left once the scope returns (`std::os::seraph::call_time_left` is `None`);
3. a call of the fixture's own (`ipc::ipc_call_within` with the time left) ends `WouldBlock`
   within the same window;
4. a runtime call under a deadline already passed fails `TimedOut` without waiting, and so does
   `Child::kill` of a child the fixture spawned idle (`program-modes deadline idle`), which it then
   kills and waits for outside the deadline;
5. a spawn of the idle child given one bootstrap cap (`CommandExt::bootstrap_caps`, a copy of
   the endpoint), which it never asks for, under a deadline 2 s ahead fails `TimedOut` after 1 s
   or more and under 5 s, and the cap it did not deliver is deleted
   ([runtime/ruststd/README.md](../../../runtime/ruststd/README.md) § Bootstrap caps).

Before either part, the fixture checks that it holds no creator endpoint: svctest spawns it with no
bootstrap caps.

The fixture handles Seraph capabilities directly. It prints `PASS` and exits cleanly when every
step holds; a failed step panics it, a non-clean exit.

---

### Driven By

The `deadline` phase of svctest (`services/svctest/src/phases/deadline.rs`) spawns
`program-modes deadline` once, with stdout piped and no bootstrap caps, reads its stdout
to the end, and waits for it. It asserts:

- a stdout line, trimmed, is `PASS`; otherwise the phase logs the stdout and panics with
  `deadline: PASS marker missing`;
- the exit status is a success; otherwise it panics with `deadline: exited non-clean` and the exit
  code.

---

### Relevant Design Documents

| Document | Content |
|---|---|
| [docs/testing.md](../../../docs/testing.md) | Where test fixtures install and how `svctest` stages them |
| [docs/fault-handling.md](../../../docs/fault-handling.md) | Asynchronous upcalls |
| [runtime/ruststd/README.md](../../../runtime/ruststd/README.md) | Call deadlines and bootstrap caps |
| [services/svctest/README.md](../../svctest/README.md) | The harness that runs the `deadline` phase |

---

## demandpaged

Exercises the demand-paging pager surface. The [`svctest`](../../svctest/README.md) pager phases
spawn `program-modes demandpaged`. It prints no marker lines and reports through its exit status,
which the spawning phase checks. Source: `src/demandpaged.rs`.

---

### Modes

Demand paging is the system-wide default: procmgr binds memmgr as the pager of each process it
creates unless the creator opts out with `CREATE_PINNED`
([fault-handling.md](../../../docs/fault-handling.md#demand-paging-and-the-default-system-pager)).
memmgr backs faults inside a region the process registered and kills the thread on any other fault
([memmgr IPC Interface](../../memmgr/docs/ipc-interface.md)). The mode is selected by the
arguments after the mode name: any argument equal to `oor` selects the out-of-region mode, any
equal to `ptdrain` the page-table drain mode, any equal to `teardown` the teardown mode, any equal
to `seqfill` a sequential fill, descending when an argument equals `down`, any equal to `sparse`
the sparse mode, and any equal to `streams` the streams mode.

The window modes (`seqfill`, `sparse`, `streams`) check memmgr's demand fault window ([memmgr Memory
Pool § Demand faults](../../memmgr/docs/memory-pool.md#demand-faults)). Each registers a region of
1024 pages and counts the stores memmgr backed pages for from the process's own charge
(`QUERY_MEMORY_USAGE`), read after each store: a store whose charge rose is a fault, and the
charge's rise over the mode is the pages backed. Their bounds take a chunk as 16 pages, the largest
window as 32 pages (`WINDOW_MAX`) and the isolated faults before a region turns sparse as 8, the
limits memmgr's policy keeps ([docs/limits.md](../../../docs/limits.md) § memmgr).

| Mode | Behaviour | Exit status |
|---|---|---|
| default | `register_demand_paged(4)` reserves four pages and registers them read-write with the pager; the program writes a per-(page, byte) pattern across all four, then reads it back | `0` on a full match; `2` if registration fails; `3` on a mismatch |
| `oor` | `reserve_pages(1)` reserves one page ([page reservations](../../../docs/userspace-memory-model.md#page-reservations)) that is never registered; the program writes to it | Expected to be killed; `0` if the write survives, so the harness's must-be-killed assertion fails; `2` if the reservation fails |
| `ptdrain` | `register_demand_paged(1024)` registers a region holding a whole 2 MiB block that nothing has mapped, so its first touch needs a fresh page table. The program then maps one page of a `REQUEST_MEMORY_CAPS` frame in each 2 MiB block of a second reservation, with no funding, until `mem_map` returns `OutOfMemory` and the address space's page-table pool (`CAP_INFO_ASPACE_PT_BUDGET`) is empty. It then writes a pattern to the block's first page and reads it back, so the pager must fund the pool itself ([memmgr Memory Pool § Client page-table funding](../../memmgr/docs/memory-pool.md#client-page-table-funding)) | `0` on a full match; `2` if a reservation or the registration fails; `3` on a mismatch; `4` if the frame request or a drain mapping fails for a reason other than an empty pool; `5` if the drain does not empty the pool; killed if the pager declines the fault |
| `teardown` | `register_demand_paged(4)` registers a region, and the program fills and reads it back as the default mode does, then tears it down with `unregister_demand_paged`, which unregisters it with the pager and releases the reservation. It then registers four pages again, which the lowest-address first-fit reservation places on the same VA, so the pager accepts the registration only if the teardown removed the first one, and fills, reads back and tears down the second region the same way | `0` when both rounds pass; `2` if a registration fails; `3` on a mismatch; `4` if a teardown gets no answer from the pager; `5` if the second region lands at another VA |
| `seqfill up`, `seqfill down` | Stores into the first word of each of 520 pages of the region in address order, ascending from its first page or descending from its last, then reads them back; logs `seqfill <up\|down>: <n> faults, <m> pages backed for 520` | `0` when every store reads back, the faults are at most 33 (a flat 16-page window's) and the pages backed at most 551 (the stretch and a 32-page window less one); `2` if registration fails; `3` on a mismatch; `4` if a charge query fails; `5` on more faults; `6` on more pages backed |
| `sparse` | Stores into page 7 of every other chunk of the region, 32 stores none of which has a backed neighbour, then reads them back; logs `sparse: <m> pages backed for 32 touches` | `0` when every store reads back and the pages backed are at most 160 (the stores and 8 whole chunks); `2` if registration fails; `3` on a mismatch; `4` if a charge query fails; `5` on more pages backed |
| `streams` | Four threads, released together, each store into every page of their own quarter of the region in address order; one lock holds each store and the charge read after it, so a rise is that store's alone while the four streams interleave page by page. Then every page is read back; logs `streams: <n> faults for 4 streams of 256 pages` | `0` when every store reads back and the faults are at most 64 (a flat 16-page window's); `2` if registration or a thread's spawn fails; `3` on a mismatch; `4` if a charge query fails; `5` on more faults |

---

### Harness Phases

| Phase | Spawn | Expected outcome |
|---|---|---|
| `demand_paging` | Default mode | Clean exit; memmgr's all-RAM-accounted identity still holds |
| `demand_paging_segfault` | `oor` argument | Killed with an exit reason at or above `EXIT_FAULT_BASE` |
| `demand_paging_pinned` | Default mode, `pinned(true)` | Killed with an exit reason at or above `EXIT_FAULT_BASE`, since no pager is bound; the RAM identity still holds |
| `demand_paging_pt_drain` | `ptdrain` argument | Clean exit; the RAM identity still holds |
| `demand_paging_teardown` | `teardown` argument | Clean exit; the RAM identity still holds |
| `demand_window_ascending` | `seqfill up` arguments | Clean exit; the RAM identity still holds |
| `demand_window_descending` | `seqfill down` arguments | Clean exit; the RAM identity still holds |
| `demand_window_sparse` | `sparse` argument | Clean exit; the RAM identity still holds |
| `demand_window_streams` | `streams` argument | Clean exit; the RAM identity still holds |

---

### Relevant Design Documents

| Document | Content |
|---|---|
| [docs/testing.md](../../../docs/testing.md) | Harness model and the sysroot layout of test fixtures |
| [docs/fault-handling.md](../../../docs/fault-handling.md) | Default system pager and the pinned opt-out |
| [docs/userspace-memory-model.md](../../../docs/userspace-memory-model.md) | Page-reservation surface |
| [memmgr IPC Interface](../../memmgr/docs/ipc-interface.md) | `REGISTER_REGION` and the fault arm |

---

## faultstorm

Demand faults on fresh chunks of a region of the process's own, taken by one or more threads at
once in rounds its spawner starts. Its spawner drives it over its stdin and stdout, so several of
them, one per CPU, fault at once: svctest's `demand_fault_concurrent` phase checks that memmgr's
accounts survive that, and [ubench](../../ubench/README.md)'s `fault_rate` times it. It prints
nothing but its protocol's bytes and reports a failure through its exit status. Source:
`src/faultstorm.rs`.

---

### Arguments and Protocol

`program-modes faultstorm <cpu> <chunks> <threads> <touch|verify> [packed|paired]`. The main thread
pins itself to CPU `<cpu>`, and helper thread t to CPU `<cpu>` + t, each modulo the CPUs online.
Each thread owns `<chunks>` chunks, a chunk being `DEMAND_CHUNK_PAGES` (16) pages, in its own
slice of one demand region (`register_demand_paged`) the process registers, thread t's slice the
t-th. The layout places a thread's chunks in its slice. `packed`, the default, makes them
consecutive, so memmgr's window grows along them and one fault backs several
([memmgr Memory Pool § Demand faults](../../memmgr/docs/memory-pool.md#demand-faults)). `paired`
places them in pairs with a chunk left out after each pair, a slice of 3 chunks per pair: the first
of a pair has no backed neighbour and the second only the first's 16 pages below it, so each store
is one fault that backs its own chunk, and the region never turns sparse. That holds for at most 8
threads, since memmgr turns a region sparse after 8 faults in a row with no backed neighbour
(`SPARSE_SCORE`), and up to one per thread come in a row: `paired` with more threads exits 2, as
an argument that does not parse does. Once registered the process writes `r`, then serves one byte
of stdin at a time:

| Byte | Action | Answer |
|---|---|---|
| `g` | A round: every thread, released together, makes the first store into each chunk of its slice, which is the chunk's fault | `d`, once every thread finished |
| `t` | A round as for `g`, timed: the main thread reads the kernel's elapsed microseconds (`SystemInfoType::ElapsedUs`), one clock for every CPU, right after it reads the byte and again once every thread finished | `d`, then the two reads, start then end, each 8 bytes little-endian, in one write |
| `n` | Tears the region down (`unregister_demand_paged`) and registers a fresh one of the same size, so the next round faults chunks no earlier round backed | `r` |
| `x` | Exits with status 0, the process dying with the region and the pages backed in it | none |

In `touch` a round makes one store per chunk, the fault alone. In `verify` each thread also reads
every page of a chunk it just backed, which must read zero but for the tag its first store left,
then tags each page with its slice, chunk, page, round and the main thread's CPU; once every thread
finished, the main thread reads every tag of the region back before it answers.

---

### Exit Status

| Status | Meaning |
|---|---|
| `0` | `x` received |
| `2` | An argument is missing or does not parse |
| `3` | A thread could not be pinned to its CPU, or the CPU count could not be read |
| `4` | A region could not be registered |
| `5` | A region could not be torn down |
| `6` | `verify`: a page of a freshly backed chunk did not read zero |
| `7` | `verify`: a tag did not read back after the round |
| `8` | stdin carried a byte the protocol does not define, or ended |
| `9` | An answer could not be written to stdout |
| `10` | A helper thread could not be spawned |
| `11` | `t`: the kernel's elapsed clock could not be read |

---

### Driven By

| Consumer | Spawn | Expected outcome |
|---|---|---|
| svctest `demand_fault_concurrent` | One process per CPU, at least 2 and at most 8, each with 2 threads and 16 chunks per thread, in `verify`; 4 rounds, each after the first on a fresh region, started on all processes at once, then `x` | Every process answers each byte and exits 0; once all are gone, memmgr's all-RAM-accounted identity holds, no page of the pool is in no account beyond the phase's baseline, and nothing stays charged below svctest's node |
| ubench `fault_rate` | k processes, process i on CPU i, each with 1 thread and 16 chunks, in `touch`; a calibration, then 2 untimed and 16 timed rounds, each on a fresh region and started with `t` | Every process answers each byte and exits 0 |

---

### Relevant Design Documents

| Document | Content |
|---|---|
| [docs/fault-handling.md](../../../docs/fault-handling.md) | Default system pager |
| [memmgr Memory Pool](../../memmgr/docs/memory-pool.md) | Demand faults and the receive loop that serves them |
| [memmgr IPC Interface](../../memmgr/docs/ipc-interface.md) | `REGISTER_REGION`, `UNREGISTER_REGION` and the fault arm |
| [services/ubench/README.md](../../ubench/README.md) | `fault_rate` |

---

## heldpanic

A panic under a hold of the thread's log lines
([runtime/ruststd/README.md](../../../runtime/ruststd/README.md) § Held log lines). The mode
takes `std::os::seraph::log::hold()`, logs `heldpanic: held line 0` to `heldpanic: held line 2`,
which the hold queues, and then panics with `heldpanic: panic under the hold` while the hold is
still taken. The panic path sends the thread's queue first and then the panic's message, so the
three lines reach logd in order and before the panic line. The process then dies with the panic.
Source: `src/heldpanic.rs`.

### Driven By

svctest's `log_hold` phase (`services/svctest/src/phases/log_client.rs`) spawns the mode and
waits for it to exit. The exit must not be clean. The phase then reads logd's history and checks
that the three lines are there in order, and that the panic line comes after them.

---

## narrow

Checks the creator policy of the program signing role: a program may start programs only
([docs/signing.md](../../../docs/signing.md) § Signature Policy in procmgr), so its start of a
service image must be refused. Source: `src/narrow.rs`.

---

### Behaviour

The mode takes no further argument.

| Output | Exit |
|---|---|
| `refused: <error>` when starting `/system/tests/fixtures/service-modes` fails `PermissionDenied` | `0` |
| `starting /system/tests/fixtures/service-modes: <error>, not PermissionDenied` when the start fails another way | `3` |
| `started the service /system/tests/fixtures/service-modes` when the start succeeds; the mode kills the started process first | `4` |

`/system/tests/fixtures/service-modes` is a service-role image
([docs/signing.md](../../../docs/signing.md) § Signature Policy in procmgr).

---

### Driven By

The `procmgr_program_narrowing` phase of svctest (`services/svctest/src/phases/procmgr.rs`) runs
`program-modes narrow`; the exit `0` is the check that starting a service image is refused.

---

### Relevant Design Documents

| Document | Content |
|---|---|
| [docs/signing.md](../../../docs/signing.md) | Signing roles and the creator policy `narrow` checks |
| [services/svctest/README.md](../../svctest/README.md) | The harness that runs the phase |
| [services/procmgr/README.md](../../procmgr/README.md) | The process creation the phase drives |

---

## pipefault

The pipe death-bridge regression test's fixture. It writes a known prefix to a piped stdout, then
faults on purpose before its stdio pipes are closed, so the parent can see EOF only through the
spawner-side death bridge. `svctest`'s `pipe_fault_eof` phase spawns `program-modes pipefault`.
Source: `src/pipefault.rs`.

---

### Behavior

1. Writes `prefix\n` to stdout and flushes it.
2. Stores a byte, with a volatile write, to the top page under `USER_VA_FLOOR` (64 KiB), which
   no address space maps ([docs/memory-model.md § Userspace
   Layout](../../../docs/memory-model.md#userspace-layout)): a store the language defines, whose
   one effect is a store page fault. The fault kills the process inside `main`, so the
   [ruststd](../../../runtime/ruststd/README.md) `_start` never reaches `close_all`, and the
   child's side of the pipe never sets the ring's `closed` flag.

The program prints nothing else and returns no exit code of its own; its exit reason is the
kernel's fault reason for that store page fault (`EXIT_FAULT_BASE` plus the page-fault vector, 14,
on x86-64, or the store page fault cause, 15, on RISC-V; the `EXIT_FAULT_BASE` range in
[docs/process-lifecycle.md § Exit reason](../../../docs/process-lifecycle.md#exit-reason)).

The `pipe_fault_eof` phase in
[`services/svctest/src/phases/pipes.rs`](../../svctest/src/phases/pipes.rs) spawns
it with `Stdio::piped()` stdout and checks four things: `read_to_end` returns data that starts
with `prefix\n` and then reaches EOF without hanging; the `ExitStatus` code is the store page
fault's; procmgr's `QUERY_PROCESS` reports the process `EXITED`; and procmgr's exit reason matches
the one the spawner saw.

---

### Relevant Design Documents

| Document | Content |
|---|---|
| [docs/testing.md](../../../docs/testing.md) | How harnesses and the fixtures they spawn are staged |
| [docs/process-lifecycle.md](../../../docs/process-lifecycle.md) | Process death and the exit-reason ranges |
| [runtime/ruststd/README.md](../../../runtime/ruststd/README.md) | The std backend that supplies `_start`, stdio pipes, and `Command::spawn` |

---

## pipestress

Pipe fixture in two forms. By default it is the spawn-exit-drain stress fixture for the pipe
EOF-drain regression test: it writes one stdout line and exits at once, so the gap between the write
and process death is as short as the runtime allows, the window in which a parent draining the pipe
races the pipe's peer-death signal. Its `sink` argument makes it the reader of the doorbell trial.
It is plain std Rust and uses no Seraph capabilities. Source: `src/pipestress.rs`.

---

### Fixture Output

The fixture prints exactly one line, built from its argument after the mode name (empty when
absent), and exits `0`:

```
pipestress: <token> ok
```

Given `sink` as that argument, it prints `pipestress: sink ready`, reads its stdin to EOF,
then prints the bytes it read and the pipe notification sends and waits its thread made meanwhile
(`std::os::seraph::pipe`, [runtime/ruststd/README.md](../../../runtime/ruststd/README.md) § Pipes),
and exits `0`:

```
pipestress: sink <bytes> bytes <sends> sends <waits> waits
```

---

### Driven By

The `pipestress` phase of svctest (`services/svctest/src/phases/pipestress.rs`) spawns a fresh
child, `/system/tests/svctest pipestress-spawner`, with a piped stdout, so the slot bound measures
that process's own growth. It logs each line the child prints with a `pipestress-spawner:` prefix,
waits for it, and asserts that it exited successfully; otherwise it panics with
`pipestress: spawner exited non-zero`, the exit code, and the captured stdout. The child prints
`pipestress: FAIL <reason>` and the captured output of the failing trial, then exits `1`, on the
first failed check below, which it makes in this order:

- Spawn-drain loop: `ITERATIONS` (250) trials, each spawning
  `program-modes pipestress` with the iteration index as its argument and a piped stdout,
  reading stdout to EOF, and waiting for the child. A trial fails when the child exits non-zero or
  when the captured output lacks the line `pipestress: <index> ok`; a missing line means the reader
  saw EOF with bytes still in the pipe.
- CSpace-slot growth bound: each trial creates and destroys several kernel objects in the
  spawner's own process (the regression guard for ruststd's pooled object-slab recycling, see
  [docs/userspace-memory-model.md](../../../docs/userspace-memory-model.md)). The spawner reads the
  populated slot count with `cap_info(self_cspace, CAP_INFO_CSPACE_USED)`, takes a baseline after
  `WARMUP` (10) trials, and samples a peak every 50 trials and once after the last. Growth from
  baseline to peak above `SLOT_SLACK` (8) fails the run.
- Doorbell trial: it spawns the fixture's `sink` argument with piped stdin and stdout, waits for its
  `pipestress: sink ready` line, makes `DOORBELL_WRITES` (10000) writes of `DOORBELL_WRITE_BYTES`
  (16) bytes into its stdin, reads its own counters, closes the stdin, and reads the sink's report.
  The trial fails when the sink does not report ready, exits non-zero, or has no well-formed
  report, when it read other than every byte written, or when either end sent more notifications
  than the other announced waits, since a pipe end rings its peer only for a wait the peer
  announced ([shared/shmem/README.md](../../../shared/shmem/README.md) § Doorbell protocol). It
  logs the time from the first write to the sink's report, the throughput, and both ends' sends and
  waits.

After the child exits successfully the phase returns, and svctest's runner logs
`phase=pipestress passed`.

---

### Relevant Design Documents

| Document | Content |
|---|---|
| [docs/testing.md](../../../docs/testing.md) | Sysroot layout and harness gating |
| [docs/userspace-memory-model.md](../../../docs/userspace-memory-model.md) | memmgr grants and ruststd's pooled object-slab recycling |
| [services/svctest/README.md](../../svctest/README.md) | The service that runs the phase |

---

## relrofault

The `PT_GNU_RELRO` enforcement test's fixture: it writes into its own `.data.rel.ro` and is
expected to fault. [`svctest`](../../svctest/README.md)'s `relro_write` phase spawns
`program-modes relrofault`. Source: `src/relrofault.rs`.

---

### Behavior

`MESSAGE` is an immutable `&'static str` static. Its initializer carries a relocated pointer,
so the linker places it in `.data.rel.ro`, inside the image's `PT_GNU_RELRO` region, which the
loader maps read-only once relocations are applied (see
[docs/userspace-memory-model.md](../../../docs/userspace-memory-model.md#image-placement)).
`main` keeps the static live with `std::hint::black_box`, logs
`relrofault: writing to <address>`, and performs a volatile 64-bit write of `0xDEAD` to the
static's address.

The write is expected to fault, so nothing after it runs. If it does not fault, the fixture
logs `relrofault: write succeeded` and returns from `main`, exiting
cleanly.

The `relro_write` phase in
[`services/svctest/src/phases/process_faults.rs`](../../svctest/src/phases/process_faults.rs)
waits for the child and fails on a clean exit. It also fails unless the exit reason falls in
the fault range `EXIT_FAULT_BASE..EXIT_KILLED` (`0x1000..0x2000`), as defined in
[docs/process-lifecycle.md](../../../docs/process-lifecycle.md#exit-reason).

---

### Relevant Design Documents

| Document | Content |
|---|---|
| [docs/userspace-memory-model.md](../../../docs/userspace-memory-model.md) | Image placement, relocation, and RELRO sealing |
| [docs/process-lifecycle.md](../../../docs/process-lifecycle.md) | Exit-reason ranges the harness checks |
| [docs/fault-handling.md](../../../docs/fault-handling.md) | How a userspace fault is handled or ends the thread |
| [docs/testing.md](../../../docs/testing.md) | How harnesses and fixtures are staged |

---

## senderpanic

A panic in a process whose log sender sends its lines
([runtime/ruststd/README.md](../../../runtime/ruststd/README.md) § Held log lines). The mode
starts the sender with `std::os::seraph::log::send_from_thread()`, logs `senderpanic: line 0` to
`senderpanic: line 23`, which the sender's queue takes, takes `std::os::seraph::log::hold()`, logs
`senderpanic: line 24` to `senderpanic: line 26` under it, and panics with `senderpanic: panic
after the sender's lines`. The panic path moves the held lines to the sender's queue, gives the
sender a log call's bound to send it, and sends what is left itself before the panic's message, so
the 27 lines reach logd once each, in order, and before the panic line. Source:
`src/senderpanic.rs`.

### Driven By

svctest's `log_sender` phase (`services/svctest/src/phases/log_client.rs`) spawns the mode and
waits for it to exit. The exit must not be clean. The phase then reads logd's history and checks
that the 27 lines are there once each, in order, and that the panic line comes after them.

---

## stackoverflow

Test of the main-thread stack guard. [`svctest`](../../svctest/README.md)'s `stack_overflow`
phase (`services/svctest/src/phases/process_faults.rs`) spawns `program-modes stackoverflow` and
waits for it to die. The mode is pure `std` with no Seraph cap awareness and prints nothing.
Source: `src/stackoverflow.rs`.

`overflow` (called from `main`) recurses without bound, and each of its frames holds a
page-sized local buffer, so the stack pointer descends at least one page per call. The stack
descends through its committed pages and then through the demand-growth range below them, which
memmgr backs on first touch; once that range is exhausted, the next write lands in the
unregistered guard below it, per
[docs/userspace-memory-model.md § Bootstrap Cross-Boundary VAs](../../../docs/userspace-memory-model.md#bootstrap-cross-boundary-vas).
procmgr binds memmgr as the process's pager, per
[docs/fault-handling.md § Default System Pager](../../../docs/fault-handling.md#default-system-pager),
so the fault is delivered to memmgr. The guard lies outside every registered region, so
memmgr declines it with `FAULT_REPLY_FORWARD`, per
[memmgr IPC Interface § Kernel-origin fault message](../../memmgr/docs/ipc-interface.md#kernel-origin-fault-message-fault_label);
the crash service reports it and declines it in turn, or, with none staged, procmgr declines it,
and the kernel kills the thread as an unhandled fault with a fault exit reason
(`EXIT_FAULT_BASE + <fault code>`), per
[docs/fault-handling.md § Delivery, Resume, and Kill](../../../docs/fault-handling.md#delivery-resume-and-kill),
[docs/fault-handling.md § Reply](../../../docs/fault-handling.md#reply), and
[docs/process-lifecycle.md § Exit reason](../../../docs/process-lifecycle.md#exit-reason).

---

### What the Harness Checks

The `stack_overflow` phase passes when all of the following hold:

- The child does not exit cleanly.
- Its exit code lies in `EXIT_FAULT_BASE..EXIT_KILLED`, the fault range.
- procmgr's `QUERY_PROCESS` on the child reports `EXITED`, with the same exit reason the
  spawner saw.



---

### Relevant Design Documents

| Document | Content |
|---|---|
| [docs/testing.md](../../../docs/testing.md) | Harness model and where test fixtures install |
| [docs/userspace-memory-model.md](../../../docs/userspace-memory-model.md) | Main-thread stack placement, its demand-growth range, and the guard below it |
| [docs/fault-handling.md](../../../docs/fault-handling.md) | Pager fault delivery, `FAULT_REPLY_FORWARD` and `FAULT_REPLY_KILL`, and the fault exit reason |
| [services/memmgr/docs/ipc-interface.md](../../memmgr/docs/ipc-interface.md) | memmgr's fault reply: `FAULT_REPLY_FORWARD` for an address outside every registered region |
| [docs/process-lifecycle.md](../../../docs/process-lifecycle.md) | Exit-reason ranges and process death |

---

## threadchurn

Thread-churn reclaim test for the CSpace-slot leak regression (#240) and the memmgr-pool footprint
regression (#274). It spawns and joins, then spawns and detaches, batches of `std` threads, and
asserts that neither its populated CSpace-slot count nor memmgr's free pool drifts across the churn.
The threading is plain `std`, and only the sampling reaches Seraph surfaces. Source:
`src/threadchurn.rs`.

---

### Fixture Run

The fixture samples two quantities: its populated slot count, read with
`cap_info(self_cspace, CAP_INFO_CSPACE_USED)`, and memmgr's free-pool size, read with
`std::os::seraph::memmgr_pool_free_bytes()`, which wraps memmgr's
[`QUERY_POOL_STATUS`](../../memmgr/docs/ipc-interface.md#label-6-query_pool_status)
free-bytes word and returns `None` when memmgr is unreachable. It runs in three phases:

1. **Warm-up.** Eight spawn-and-join iterations bring the reaper's first death queue, the
   pooled object slabs, and the page-table budget to steady state. A held burst follows:
   `HELD_BURST` (128) detached threads each wait on one barrier until all are spawned, so all
   are bound at once, past the reaper's first 71-node death queue and past 64 slots. The
   fixture does not fund its `CSpace` first: the burst's caps outgrow the `CSpace` procmgr
   seeds, so a spawn is refused unless thread spawn tops the `CSpace` up itself
   ([runtime/ruststd/README.md](../../../runtime/ruststd/README.md) § CSpace slot headroom).
   Once released, a 100 ms sleep and 16 spawn-and-join iterations reap them, and the slot
   count must be within `BURST_SLACK` (8) of its value before the burst. Then the baseline
   slot count and free pool are sampled.
2. **Join churn.** `JOIN_CHURN` (600) spawn-and-join iterations, logging a progress line every
   25, then a slot sample.
3. **Detach churn.** `DETACH_BATCH` (128) threads are spawned and their handles dropped at once,
   a 100 ms sleep lets them die, and `REAP_CHURN` (50) spawn-and-join iterations drive the
   reaper sweeps that reclaim them. A 50 ms sleep and 16 more iterations drain stragglers, then
   the slot count and free pool are sampled again.

Flat results depend on ruststd returning each reclaimed thread's slab to memmgr mid-life and
recycling pooled object-slab bytes in place, per the
[memory allocation contract](../../../docs/userspace-memory-model.md#memory-allocation-contract).

The fixture then checks three bounds:

| Bound | Constant | Fails when |
|---|---|---|
| Held-burst growth | `BURST_SLACK` (8) | The slot count after the held burst is reaped exceeds its value before the burst by more than 8 (the second death queue and its slab, and the heap's growth for the slot table) |
| Slot growth | `SLACK` (4) | The larger of the two post-churn slot samples exceeds the baseline by more than 4 |
| Pool drop | `POOL_SLACK_BYTES` (1 MiB) | The final free pool is more than 1 MiB below the baseline; skipped when either sample is `None` |

A per-spawn slot leak grows the slot count by a few slots per spawn, and a per-spawn slab leak
drops the free pool by several pages per spawn, so either trips its bound. `JOIN_CHURN` also
runs past the roughly 250 spawns at which an unbounded memmgr tracking-anchor footprint
live-locks memmgr (#274), so that regression shows as a hang; the progress lines keep a hang
distinguishable from slow progress.

---

### Fixture Output

The fixture prints exactly one stdout line on a completed run and exits `0` on pass, `1` on a
failed bound or a refused burst:

| Line | When |
|---|---|
| `threadchurn: PASS slot growth <g> within slack 4` | Every bound held |
| `threadchurn: FAIL held-burst spawn <n> refused` | The held burst's `n`th spawn failed; no bound is checked |
| `threadchurn: FAIL held-burst slot growth <g> exceeds 8` | The held-burst bound failed; the later bounds are not checked |
| `threadchurn: FAIL slot growth <g> exceeds slack 4` | The held-burst bound held and the slot bound failed; the pool bound is not checked |
| `threadchurn: FAIL pool free dropped <d> exceeds slack 1048576` | The slot bound held and the pool bound failed |

It also logs through `log!` under the `[threadchurn]` name: the held burst's slot counts, the
baseline, a `join-churn progress <n>/600` line every 25 iterations, the post-churn samples, the
measured pool drop when the pool bound is checked, and a `PASS` or `FAIL` line (a refused
held-burst spawn logs its count, the slot count and the headroom). A failed `cap_info` call or a
panicked worker panics the fixture, so it exits non-zero with no stdout marker.

---

### Driven By

The `threadchurn` phase of svctest (`services/svctest/src/phases/threadchurn.rs`) runs
`program-modes threadchurn` twice: demand-paged, the system default, and then pinned
(`std::os::seraph::process::CommandExt::pinned`), with no pager. In the pinned run each thread's
stack is mapped at spawn from a memmgr grant
([runtime/ruststd/README.md](../../../runtime/ruststd/README.md) § Spawned-thread stacks), so a
stack that a join or the reaper does not return trips the pool bound. For each run it spawns the
fixture with a piped stdout, reads stdout to EOF, and waits for the child. It asserts, in this
order, and a run's panic message names it with ` (pinned)` for the pinned run:

- no stdout line contains `threadchurn: FAIL`; otherwise it panics with `threadchurn: fixture
  reported FAIL`;
- some stdout line contains `threadchurn: PASS`; otherwise it panics with `threadchurn: fixture PASS
  marker missing`;
- the child's exit status is a success; otherwise it panics with `threadchurn: fixture exited
  non-zero` and the exit code.

A failed spawn, read, or wait panics the phase as well. After both runs the phase returns, and
svctest's runner logs `phase=threadchurn passed`.

---

### Relevant Design Documents

| Document | Content |
|---|---|
| [docs/testing.md](../../../docs/testing.md) | Sysroot layout and harness gating |
| [docs/userspace-memory-model.md](../../../docs/userspace-memory-model.md) | memmgr grants, mid-life release, and ruststd's pooled object-slab recycling |
| [memmgr IPC Interface](../../memmgr/docs/ipc-interface.md) | `QUERY_POOL_STATUS` and `RELEASE_MEMORY_CAPS` wire shapes |
| [Syscall Interface Specification](../../../core/kernel/docs/syscalls.md) | `SYS_CAP_INFO` field reads |
| [services/svctest/README.md](../../svctest/README.md) | The service that runs the phase |

---

## threadstack

Test of the guarded stack that a spawned thread gets, demand-paged or, in a process with no pager,
mapped at spawn, and of the demand growth of the main thread's stack. Source:
`src/threadstack.rs`.

---

### Stack Under Test

Every process procmgr creates is demand-paged by default
([Fault Handling § Default System Pager](../../../docs/fault-handling.md#default-system-pager)),
so the fixture needs no opt-in: each thread it spawns gets the stack that
[ruststd § Spawned-thread stacks](../../../runtime/ruststd/README.md#spawned-thread-stacks)
specifies, a demand-paged region above an unregistered guard of four pages
(`process_abi::STACK_GUARD_PAGES`) that `join` frees through
memmgr's
[`UNREGISTER_REGION`](../../memmgr/docs/ipc-interface.md#label-9-unregister_region).
Its main thread's stack is the 8 pages the loader commits (the fixture declares no stack note)
above a demand-growth range that reaches 512 pages, with an unregistered guard of at least four
pages below it, as
[docs/userspace-memory-model.md § Bootstrap Cross-Boundary VAs](../../../docs/userspace-memory-model.md#bootstrap-cross-boundary-vas)
specifies.

The `threadstack` phase also spawns the fixture pinned
(`std::os::seraph::process::CommandExt::pinned`), with no pager. Each thread it spawns then gets the
eager stack that the same section specifies: the pages the spawn asks for, mapped at spawn, above an
unmapped guard of the same four pages, all of which `join` returns. The `guard`, `bigframe`,
and `eager-grow` workers and `eager-bigframe`'s big-frame worker ask for 16 pages
(`EAGER_STACK_PAGES`, std's default minimum); a demand-paged process raises that to its 512-page
demand stack, and a pinned one maps exactly those 16 pages. `eager-bigframe`'s parked worker asks
for `PARKED_STACK_PAGES` (28), which the pinned run maps whole.

In `grow`, `nested-grow`, `eager-grow`, and `guard`, the worker thread recurses through `recurse`,
and each level fills and sums a 4096-byte stack buffer, so the stack grows by about one page per
level. The recursive call goes through a `black_box`'d function pointer so the optimiser cannot
fold the recursion into a loop. `main-grow` and `main-guard` run the same recursion on the main
thread. `bigframe` and `eager-bigframe` use one oversized frame instead, and `splitframe` and
`span` a descent to the bottom of the stack, as § Modes describes.

---

### Modes

The mode is the first of `main-guard`, `main-grow`, `guard`, `eager-bigframe`, `eager-grow`,
`bigframe`, `splitframe`, `span`, and `nested-grow` that an argument after the mode name equals;
otherwise it is `grow`. A worker spawn that std refuses fails every mode's verdict: the workers of
`guard`, `bigframe`, `eager-grow`, and `eager-bigframe` print `spawn failed: <error>` and exit with
code 4, and any other refused spawn panics, which aborts the process before it prints `PASS` or
`about to overflow`.

| Mode | Behavior | Stdout and exit |
|---|---|---|
| `grow` | A worker recurses `GROW_DEPTH` (200) levels, inside the default 2 MiB usable stack, and is joined | `grow checksum <n>`, then `PASS`; exits `ExitCode::SUCCESS`. A panicked worker prints `grow worker panicked` and exits with code 3 |
| `nested-grow` | A worker spawns a second worker, which recurses `GROW_DEPTH` (200) levels and is joined by the first, which is joined in turn. The second worker's creation gives it the first worker's bindings ([Fault Handling § Inheritance at thread creation](../../../docs/fault-handling.md#inheritance-at-thread-creation)), so the mode runs the inheritance from a spawned thread; both workers and the main thread carry the same pager binding, so a pass shows the second worker's demand stack is served, not which thread's binding it inherited | `nested-grow checksum <n>`, then `PASS`; exits `ExitCode::SUCCESS`. A panicked worker prints `nested-grow worker panicked` and exits with code 3 |
| `guard` | The main thread prints and flushes `about to overflow`, then a worker recurses without bound into the guard | No clean exit: the guard fault is terminal and procmgr tears down the whole process. If `join` returns, prints `SURVIVED (BUG)` and exits `ExitCode::SUCCESS` so the phase fails |
| `main-grow` | The main thread recurses `GROW_DEPTH` (200) levels, 25 times its 8 committed pages and inside its 512-page stack | `main-grow checksum <n>`, then `PASS`; exits `ExitCode::SUCCESS` |
| `main-guard` | The main thread prints and flushes `about to overflow`, then recurses without bound through its demand-growth range into the guard below it | No clean exit: the guard fault is terminal and procmgr tears down the whole process. If the recursion returns, prints `SURVIVED (BUG)` and exits `ExitCode::SUCCESS` so the phase fails |
| `bigframe` | The main thread registers a demand region of `BELOW_GUARD_PAGES` (12) pages, the 64 KiB demand alignment less the 4-page guard (both read from their sources, `process_layout::DEMAND_REGION_ALIGN` and `process_abi::STACK_GUARD_PAGES`), and writes each of its pages. std places a demand region, and a guarded stack's usable base above its guard, at 64 KiB-aligned addresses, so the arena places the stack of the worker spawned next with its 4-page guard directly above that region. The worker checks that adjacency, then prints and flushes `about to overflow` and calls a function with one frame of 519 pages (the 512-page default usable stack, its 4-page guard, and 3 pages), writing only the frame's lowest byte, which lies past the guard, in the mapped region. Only the stack probes that [ruststd § Spawned-thread stacks](../../../runtime/ruststd/README.md#spawned-thread-stacks) describes reach the guard | No clean exit: the probe faults on the guard and procmgr tears down the whole process. If `join` returns, prints `SURVIVED (BUG)` and exits `ExitCode::SUCCESS` so the phase fails. A guard not directly above the region prints `layout: guard at <va>, mapped region ends at <va>`, and a refused registration `layout: register_demand_paged failed: <error>`; either exits with code 5, which fails the phase |
| `splitframe` | The same region and worker as `bigframe`; the worker checks the adjacency first, and takes its usable base as the page boundary above its first frame less 512 pages, and descends its stack in written frames, of a page and then of 256 bytes, until its frame lies within 1024 bytes of that base. A dry run makes the descent, writes 64 bytes below it, and returns, which shows that the descent and the overflow's first write lie in the usable stack. The worker then prints and flushes `about to overflow` and descends again to call `split_frame`, a 6128-byte frame that saves its return address and calls `page_leaf`, a leaf with 4080 bytes of locals that writes only its lowest byte. On riscv64 the frame is allocated as 2032 bytes and then 4096 unprobed, so the leaf's byte lies about 10 KiB below the save with nothing written between them ([docs/build-system.md § Custom Targets](../../../docs/build-system.md#custom-targets)): past a guard of two pages or fewer, on the mapped region below the guard | As `bigframe`. A dry run that faults, which a misjudged base causes, prints no `about to overflow`, and the phase fails |
| `span` | As `splitframe`, but the overflow is two stores 14312 bytes apart with nothing written between them, the std target's bound on the distance between two consecutive stack stores, which `process_abi::STACK_GUARD_PAGES` covers: past a guard of three pages or fewer, on the mapped region below the guard | As `splitframe` |
| `eager-grow` | For a pinned run. A worker recurses `EAGER_GROW_DEPTH` (10) levels, about 41 KiB, inside its 16-page eager stack, and is joined | `eager-grow checksum <n>`, then `PASS`; exits `ExitCode::SUCCESS`. A panicked worker prints `eager-grow worker panicked` and exits with code 3 |
| `eager-bigframe` | For a pinned run, which has no pager to register a region with. As `bigframe`, but with no region: the main thread reserves one 64 KiB chunk of VA, spawns a worker asking for `PARKED_STACK_PAGES` (28: the chunk and `BELOW_GUARD_PAGES`) of stack, which sends its stack top on a channel and then blocks on another, and then the big-frame worker, asking for 16 pages. std places an eager stack of a chunk or more with its usable base 64 KiB-aligned above its guard ([docs/userspace-memory-model.md § Page Reservations](../../../docs/userspace-memory-model.md#page-reservations)), so the parked stack's top lies one guard below a 64 KiB boundary and the big-frame worker's guard begins there. The chunk reserved first leaves a free run of 12 pages below the parked worker's guard, where the arena places its one-page IPC buffer, so nothing lies between the two stacks. The worker checks that adjacency, then prints and flushes `about to overflow` and calls a function with one frame of 23 pages (the 16-page eager stack, its 4-page guard, and 3 pages), writing only the frame's lowest byte, which lies past the guard, near the top of the parked worker's mapped eager stack. An eager stack is mapped whole at spawn. A stack with no unmapped guard below it, over mapped memory, lets the frame return | As `bigframe`. A guard not directly above the parked stack prints `layout: guard at <va>, mapped region ends at <va>`, a refused reservation `layout: reserve_pages failed: <error>`, and a parked worker that reports no top `layout: the parked worker reported no stack top`; each exits with code 5, which fails the phase |

A terminal fault on a worker thread brings down the whole process because procmgr observes the
address space's death, as
[Capability Model § "Kill process" pattern](../../../docs/capability-model.md#kill-process-pattern)
describes.

---

### Driven By

The `threadstack` phase of svctest (`services/svctest/src/phases/threadstack.rs`) runs
`program-modes threadstack` demand-paged in the modes `grow`, `guard`, `bigframe`,
`splitframe`, `span`, `nested-grow`, `main-grow`, and `main-guard`, then pinned
(`CommandExt::pinned`, no pager) in `eager-grow`, `guard`, and `eager-bigframe`, in that order. For
each run it passes the mode as the second argument, pipes stdout, reads it to the end, and waits
for the exit status. A pinned run's panic message names its mode with ` (pinned)`. Each run asserts:

- `grow`, `nested-grow`, `main-grow`, and `eager-grow`: no stdout line is `SURVIVED (BUG)`
  (otherwise it panics with `unexpectedly reported SURVIVED`); some line is `PASS` (otherwise
  `PASS marker missing`); the exit is a success (otherwise `exited non-clean`).
- `guard`, `bigframe`, `splitframe`, `span`, `main-guard`, and `eager-bigframe`: no stdout line is
  `SURVIVED (BUG)` (otherwise `guard did not fault`); some line contains `about to overflow`
  (otherwise `fixture never reached the overflow point`); the exit is not a success (otherwise
  `overflow exited cleanly`); the exit code is at least `EXIT_FAULT_BASE` (`0x1000`), the base of
  the Fault range in
  [Process Lifecycle § Exit reason](../../../docs/process-lifecycle.md#exit-reason) (otherwise
  `death reason is not a fault class`), so a Fault or Killed reason passes. Before these, no
  stdout line starts with `layout:` (otherwise `no mapped memory directly below the guard`),
  which only `bigframe`, `splitframe`, `span` and `eager-bigframe` print.

After the eleven runs the phase returns, and svctest's runner logs `phase=threadstack passed`.

---

### Relevant Design Documents

| Document | Content |
|---|---|
| [docs/testing.md](../../../docs/testing.md) | Sysroot layout and harness gating |
| [docs/build-system.md](../../../docs/build-system.md) | The std targets' inline stack probes, and the span between two stack stores they leave on riscv64 |
| [docs/fault-handling.md](../../../docs/fault-handling.md) | Demand paging as the system default; memmgr as the pager; the fatal fault of a process with no pager |
| [docs/userspace-memory-model.md](../../../docs/userspace-memory-model.md) | The main-thread stack's committed pages, demand-growth range, and guard |
| [docs/capability-model.md](../../../docs/capability-model.md) | Address-space death observers and process teardown on a terminal fault |
| [docs/process-lifecycle.md](../../../docs/process-lifecycle.md) | Exit-reason ranges, including `EXIT_FAULT_BASE` |
| [runtime/ruststd/README.md](../../../runtime/ruststd/README.md) | Spawned-thread stack geometry, demand and eager, and release at `join`; the main-thread growth range `_start` registers |
| [memmgr IPC Interface](../../memmgr/docs/ipc-interface.md) | `UNREGISTER_REGION`, which frees a joined thread's guarded stack |

---

## view

The program of the programs set's launch apps (`test.seraph.asks.*`, `xtask/src/apps/test_sets.rs`
`REQUESTERS`, and the apps any caller may launch, `test.seraph.nested` and
`test.seraph.nested.files`), which usertest launches through the view service's `LAUNCH_VIEW`
([services/viewd/docs/ipc-interface.md](../../viewd/docs/ipc-interface.md) § `LAUNCH_VIEW`). The
child runs with the launch view the service installed, and checks that view. Source: `src/view.rs`.

---

### Checks

Each argument after `program-modes view` is one check:

| Argument | What it checks |
|---|---|
| `lists:<dir>:<n1>,<n2>,...` | `read_dir(<dir>)` succeeds and lists exactly the names given, in any order; an empty list after the second colon is an empty directory. `<dir>` may be `/` |
| `absent:<path>` | `metadata(<path>)` fails |
| `notfound:<path>` | `metadata(<path>)` fails with `NotFound`, the error of a lookup the namespace answers not found, not of a refusal |
| `unreadable:<file>` | `read(<file>)` fails, at its open or at a read: the view service answers `IO_ERROR` to the open of a file whose store copy is not as long as its seal's line, and to the read of a block whose hash is not its line's ([services/viewd/docs/apps.md](../../viewd/docs/apps.md) § Block checks) |
| `writable:<dir>` | A file `<dir>/launch-probe` is created, takes 16 bytes, reads them back equal, and is removed |
| `readonly:<dir>` | `read_dir(<dir>)` succeeds and creating `<dir>/launch-probe` fails with `PermissionDenied`, or with `Unsupported` where the directory's server serves no create, as the view service's own directories |
| `same:<a>:<b>` | `<a>` and `<b>` list the same names, and when `<a>/launch-probe` can be created, it reads back equal at `<b>/launch-probe` and is removed: one directory at two names |
| `cwd:<dir>` | `<dir>/launch-probe` is created and reads back equal at `launch-probe`, a path relative to the working directory, then is removed |
| `here:<dir>` | `read_dir(<dir>)` lists at least one name, and `metadata(<name>)` of each, a path relative to the working directory, succeeds: the working directory is `<dir>`, for one that takes no file |
| `reads:<file>` | `read(<file>)` succeeds and returns at least one byte |
| `opens:<n>` | The last check: `File::open` of this process's own program (`std::env::current_exe`) succeeds `<n>` times with every file kept open, a refused open asked again for 5 s; the process then exits 0 by the exit syscall, closing none, as a killed client does |
| `env:<key>=<value>` | `std::env::var(<key>)` is `<value>`; `env:<key>`, with no `=`, that `<key>` is not set |
| `late:<key>=<value>` | `std::env::var(<key>)` under a call deadline that has passed (`std::os::seraph::with_call_deadline`) is not set, and after it is `<value>`: the compatibility values an access cannot learn, a later one sets; the first check to read the environment |
| `exe:<path>` | `std::env::current_exe()` is `<path>` |
| `pwd:<path>` | `std::env::current_dir()` is `<path>` |
| `clock:<name>` | The process holds a capability named `<name>` (`std::os::seraph::bootstrap_cap`) and `std::time::SystemTime::now` reads past the Unix epoch |
| `unregistered:<name>` | The process holds no service registry (`std::os::seraph::registry::registry_cap` is 0), and `std::os::seraph::registry::lookup(<name>)` finds nothing: a process in a session's tree ([abi/process-abi/README.md](../../../abi/process-abi/README.md) § ProcessInfo) |
| `spawn:<outcome>:<cwd>:<path>` | `std::process::Command::new(<path>)` with the arguments that follow up to a lone `;` or the last argument, in the working directory `<cwd>` (`-` names none, so the spawner's own passes), run to its exit: `ok` when the child exits 0, `both` when two such spawns, started at once from two threads, each exit 0, or `notfound`, `denied`, `unsupported` or `invalid` when the spawn fails with `NotFound`, `PermissionDenied`, `Unsupported` or `InvalidInput`. The child's arguments are not checks of this run; a `program-modes view` child runs its own |
| `descriptor:<path>:<file>` | `std::process::id()` is not 0, and two children of `<path>`, spawned with the arguments `view report:3`, a node cap of `<file>` as descriptor 3 (`CommandExt::descriptor`) and a piped standard output, each exit 0 having written the line `report:3` writes, with the number `Child::id` returns, this process's number as its parent's, and `<file>`'s length and hash; the two numbers differ ([runtime/ruststd/README.md](../../../runtime/ruststd/README.md) § Process numbers, § Descriptors) |
| `report:<n>` | `read("/dev/fd/<n>")` succeeds, and one line is written on `/dev/stdout`, opened as a file: `std::process::id()`, `std::os::seraph::process::parent_id()`, the byte count, and the bytes' FNV-1a hash in 16 hex digits, separated by spaces |

It runs every check and writes one line on stderr for each that fails, `program-modes view:
<check>: <reason>`.

| Exit | When |
|---|---|
| `0` | Every check held |
| `3` | No check was given, or a check names no kind or does not parse |
| `4` | A check did not hold |

---

### Driven By

usertest's launch and spawn checks (`apps/usertest/src/launch.rs`, `src/spawn.rs`), which create
each launch app's entry with its checks as the arguments, have the view service install the child's
launch view, and start it; and usertest's spawn of this file with a `descriptor` check, the file's
route ([apps/usertest/README.md](../../../apps/usertest/README.md)
§ Launch views, § Spawns).

---

## Summarized By

None
