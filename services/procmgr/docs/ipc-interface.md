# procmgr IPC Interface

IPC interface specification for procmgr: message labels, capability transfer
semantics, and error conditions for process lifecycle operations.

---

## Endpoint

procmgr listens on a single IPC endpoint. Init holds the Send-side capability
and passes it (or a derived copy) to any service that needs to create processes.
procmgr holds the Receive-side capability.

---

## Messages

All requests use `SYS_IPC_CALL` (synchronous call/reply). The low 16 bits of the message label
(`label & 0xFFFF`) select the operation; the create labels carry further fields in the upper bits.
Data words and capability slots carry arguments. The reply label is `procmgr_errors::SUCCESS` (0) or
an error code. Label numbers, error codes, and query states are defined in
[`procmgr_labels`](../../../shared/ipc/src/procmgr_labels.rs),
[`procmgr_errors`](../../../shared/ipc/src/procmgr_errors.rs), and
[`procmgr_process_state`](../../../shared/ipc/src/procmgr_process_state.rs). `START_PROCESS`,
`DESTROY_PROCESS`, `QUERY_PROCESS`, `CONFIGURE_PIPE`, `CONFIGURE_NAMESPACE`, `CONFIGURE_CREATOR`,
`BIND_DEATH_OBSERVER`, `LIST_CHILDREN`, `DESTROY_CHILD` and `CHECKPOINT` are sent on a **process
handle** (the badged endpoint a create call returns), and `RELEASE_HOLD` on a **release token** (the
third cap a `CREATE_DMA_HOLD` create returns); procmgr identifies the target process by the badge
`ipc_recv` delivers. A process handle is badged with a badge of kind
`procmgr_labels::PROCESS_HANDLE` (kind 1, no rights) whose identity is the child's process badge,
which tells it from the child's own procmgr cap (`ProcessInfo.procmgr_endpoint_cap`), badged with
the process badge alone (kind 0). procmgr serves a label on a handle under that identity, so a
handle names its child to every label.

procmgr's **request gate** decides every request against one table, `procmgr_labels::TABLE`, before
procmgr reads any of it ([docs/ipc-design.md](../../../docs/ipc-design.md) § Request Contract). A
row of the table serves one label on badges of one kind, with the right it needs, if any, and the
data words and caps of the label's layout. The gate refuses a request no row admits with
`ipc::gate::REQUEST_REFUSED`, the reason in its data word 0 (§ Refusal reply there), and deletes the
caps the request carried. It refuses, in this order, an unknown label: an unassigned one, or a label
other than the four creates with a bit set above its low 16; then a badge of a kind no row serves
the label on; a badge without the label's right; and a number of data words or of caps outside the
label's. A section below states the badge, the words and the caps of its label, and its error codes
are procmgr's answers to a request the gate admitted.

A label that names its sender is served on the process's own procmgr cap (kind 0) alone, so only the
process itself sends it: `DECLARE_NO_DEBUG`, `DECLARE_NO_CORE`, `REGISTER_THREAD`,
`REGISTER_END_QUEUE`, `READ_VERIFIED`, `READ_APP_FILE`, `QUIESCE`, `QUERY_ROOT`, `STOP_SELF`,
`TAKE_EVENTS` and `EXIT_AS` among them. `CONFIGURE_NAMESPACE`, `CONFIGURE_CREATOR`,
`BIND_DEATH_OBSERVER` and `CHECKPOINT` are served on a process handle alone, and the other labels of
a process handle on a launcher handle too, under a right (below). A release token is served
`RELEASE_HOLD` alone, and `RELEASE_HOLD` is served on no other badge (§ Label 3). `CREATE_PROCESS`
and `CREATE_FROM_FILE` are served on the process's own cap, a process handle, a session creator and
a tree creator; `CREATE_FROM_APP` on those but the process handle (§ Session creator, § Tree
creator); and `CREATE_UNSEALED` on the process's own cap alone. `QUERY_IDENTITY` is served on the
process's own cap, a process handle and a launcher handle (§ Label 40). `MINT_VIEW_INSTALLER`,
`CONFIGURE_TREE` and `TRUST_EXTEND` are served on a session creator alone, `INSTALL_VIEW` on a view
installer alone, and `LIST_JOBS` and `DESTROY_JOB` on a job root alone (§ Label 49, § Label 50, §
Label 51, § Label 57, § Jobs).

A **launcher handle**, the one handle a `CREATE_FROM_APP` reply carries (§ Label 39), is badged with
a badge of kind `procmgr_labels::LAUNCHER_HANDLE` (kind 3) whose identity is the child's process
badge and whose rights are some of the eleven of `procmgr_labels::LAUNCHER_RIGHTS`, below. The
request gate serves a launcher each label of the table below whose right it carries, and no other. A
launcher names its child to each label it is served as a process handle does, and a section below
that names the process handle as a label's sender names a launcher carrying the label's right too.
No right of a launcher reaches the child's namespace, its memory or its debugging
([docs/application-model.md](../../../docs/application-model.md) § Launching).

| Right | Bit | Label it is served |
|---|---|---|
| `LAUNCHER_RIGHT_START` | 0 | `START_PROCESS` (§ Label 2): no data word or two, no cap |
| `LAUNCHER_RIGHT_DESTROY` | 1 | `DESTROY_PROCESS` (§ Label 8): no data word, no cap |
| `LAUNCHER_RIGHT_QUERY` | 2 | `QUERY_PROCESS` (§ Label 9): no data word, no cap; and `QUERY_IDENTITY` (§ Label 40) |
| `LAUNCHER_RIGHT_CONFIGURE_PIPE` | 3 | `CONFIGURE_PIPE` (§ Label 11), before the start: two data words, three caps |
| `LAUNCHER_RIGHT_OBSERVE` | 4 | `OBSERVE` (§ Label 44): one or two data words, one cap |
| `LAUNCHER_RIGHT_LIST_CHILDREN` | 5 | `LIST_CHILDREN` (§ Label 27): one or two data words, no cap |
| `LAUNCHER_RIGHT_DESTROY_CHILD` | 6 | `DESTROY_CHILD` (§ Label 28): one data word, no cap |
| `LAUNCHER_RIGHT_STOP` | 7 | `STOP` (§ Label 41): no data word, no cap |
| `LAUNCHER_RIGHT_CONTINUE` | 8 | `CONTINUE` (§ Label 42): no data word, no cap |
| `LAUNCHER_RIGHT_INTERRUPT` | 9 | `INTERRUPT` (§ Label 43): two data words, no cap |
| `LAUNCHER_RIGHT_NARROW` | 10 | `NARROW` (§ Label 45): two data words, no cap |

A **job-control handle**, which `NARROW` makes from a launcher handle (§ Label 45), is badged with a
badge of kind `procmgr_labels::JOB_CONTROL_HANDLE` (kind 4) whose identity is the child's process
badge and whose rights are some of the four of `procmgr_labels::JOB_CONTROL_RIGHTS`, below. Each
right stands for the launcher right of its name (`procmgr_labels::launcher_rights_for`), so a
job-control handle carries no authority its launcher did not, and it is a handle a launcher can
give a job-control client without its start, query or narrowing, and without its destroy but for
an interrupt's. The interrupt right, of either kind, carries the stop and the destroy that
`INTERRUPT`'s defaults make of a process whose main thread cannot take the upcall (§ Label 43), so
a handle that keeps it without `STOP` or `DESTROY` can still stop or end its process so. The request
gate serves it the label of each right it carries, and no other.

| Right | Bit | Label it is served |
|---|---|---|
| `JOB_RIGHT_STOP` | 0 | `STOP` (§ Label 41): no data word, no cap |
| `JOB_RIGHT_CONTINUE` | 1 | `CONTINUE` (§ Label 42): no data word, no cap |
| `JOB_RIGHT_INTERRUPT` | 2 | `INTERRUPT` (§ Label 43): two data words, no cap |
| `JOB_RIGHT_OBSERVE` | 3 | `OBSERVE` (§ Label 44): one or two data words, one cap |

A process handle is served `STOP`, `CONTINUE`, `INTERRUPT` and `OBSERVE` too, with the same
data words and caps, and a badge of any other kind none of them. They add no authority class to the
process handle: its holder can already destroy the process, which ends what a stop only pauses and
what an interrupt only asks for. So svcmgr, which holds its services' process handles, could stop
one; it does not, and its liveness reads (`QUERY_PROCESS`) see a stopped service as live, while its
calls into one wait out their bounds. `STOP_SELF`, `TAKE_EVENTS` and `EXIT_AS` (§ Label 46,
§ Label 47, § Label 48) are served on the sender's own procmgr cap (kind 0) alone.

A process, launcher or job-control handle whose identity is the badge of a live job's first process
names that job, and `STOP`, `CONTINUE`, `INTERRUPT`, `OBSERVE` and `DESTROY_PROCESS` on it act
on the whole job, under the right each already needs (§ Jobs). Every other label on it names the
first process alone, as on any handle.

Labels 14–18 are specified in § `REGISTER_DEATH_EQ`, § `REGISTER_INIT_TEARDOWN`, §
`INIT_TEARDOWN_DONE`, § `QUERY_INIT_REAP`, and § `QUERY_LIVE_PROCESSES` below, labels 19–24 and 26
in § Crash Endpoint and Debug Authority, label 25 in § Label 25: `BIND_DEATH_OBSERVER`, labels 27–29
in § Process Tree, label 30 in § Label 30: `MAKE_RESIDENT`, label 31 in § Label 31: `READ_VERIFIED`,
label 38 in § Label 38: `READ_APP_FILE`, label 39 in § Label 39: `CREATE_FROM_APP`, label 40 in §
Label 40: `QUERY_IDENTITY`, labels 41–44 and 46–48 in § Label 41: `STOP`, § Label 42: `CONTINUE`, §
Label 43: `INTERRUPT`, § Label 44: `OBSERVE`, § Label 46: `STOP_SELF`, § Label 47: `TAKE_EVENTS` and
§ Label 48: `EXIT_AS`, labels 49 and 50 in § Label 49: `MINT_VIEW_INSTALLER` and § Label 50:
`INSTALL_VIEW`, label 51 in § Label 51: `CONFIGURE_TREE`, labels 52 and 53 in § Label 52:
`LIST_JOBS` and § Label 53: `DESTROY_JOB`, labels 54–58 in § Label 54: `OPEN_INDEX`, § Label 55:
`READ_MEMBER`, § Label 56: `CLOSE_INDEX`, § Label 57: `TRUST_EXTEND` and § Label 58:
`RELEASE_TREE_CREATOR`, label 59 in § Label 59: `QUERY_ROOT`, label 60 in § Label 60: `READ_INDEX`,
label 61 in § Label 61: `QUERY_SENDER_IDENTITY`, label 62 in § Label 62: `CREATE_UNSEALED`,
label 63 in § Label 63: `CRASH_REPORTER`, label 64 in § Label 64: `HOLD_FAULTED`,
label 45 in § Label 45: `NARROW`, label 32 in § Label 32: `MAKE_PRIVATE`, label 33 in § Label 33:
`SNAPSHOT`, label 34 in § Label 34: `QUIESCE`, label 35 in § Label 35: `CHECKPOINT`, and label 36 in
§ Label 36: `QUERY_RESIDENCY`. Labels 4–7 and 10 are unassigned, and the request gate refuses them
as any other unknown label.

Memory-cap allocation is owned by memmgr, not procmgr, per
[docs/process-lifecycle.md](../../../docs/process-lifecycle.md)
§ Authority Boundaries Between memmgr and procmgr.
See
[`services/memmgr/docs/ipc-interface.md`](../../memmgr/docs/ipc-interface.md)
for `REQUEST_MEMORY_CAPS` and related labels.

### Session creator

A **session creator** is badged with a badge of kind `procmgr_labels::SESSION_CREATOR` (kind 6)
whose identity is the process badge of the process it was made for and whose rights are some of the
four of `procmgr_labels::SESSION_CREATOR_RIGHTS`, below. A create reply carries one, a `SEND|GRANT`
with every right, as its last cap when the create's label sets `CREATE_SESSION_CREATOR`
(**Session-creator flag**, § Label 1), which procmgr honours only from a fatal service, svcmgr among
them. svcmgr asks for it for each service whose recipe sets `session_creator = yes` and delivers it
in the service's bootstrap rounds
([services/svcmgr/docs/service-definitions.md](../../svcmgr/docs/service-definitions.md) §
`session_creator`); sessiond's recipes set it, and sessiond creates each session's leader on it, or
on the tree creator `TRUST_EXTEND` mints on it (§ Tree creator).

procmgr serves a create on a session creator under its identity, as the create of the process it
names: the creator, its band ceiling, its node and its recorded identity are that process's. The
request gate serves the kind `CREATE_PROCESS`, `CREATE_FROM_FILE` and `CREATE_FROM_APP` with no
right, each with the words and caps it takes on the process's own cap, and the labels of the rights
below, and no other. A `CREATE_FROM_APP` on a session creator that carries
`SESSION_RIGHT_HIDDEN_ENTRY` may start an app's hidden entry, whatever the identity the process it
names has (§ Label 39, step 6); a create on it may not ask for another session creator, since the
process it names is not a fatal service.

| Right | Bit | What it is for |
|---|---|---|
| `SESSION_RIGHT_VIEW_INSTALLER` | 0 | `MINT_VIEW_INSTALLER` (§ Label 49): no data word, one cap |
| `SESSION_RIGHT_HIDDEN_ENTRY` | 1 | `CREATE_FROM_APP` of an app's hidden entry (§ Label 39, step 6) |
| `SESSION_RIGHT_CONFIGURE_TREE` | 2 | `CONFIGURE_TREE` (§ Label 51) of a process created on it: one or two data words, one or two caps |
| `SESSION_RIGHT_TRUST_EXTEND` | 3 | `TRUST_EXTEND` (§ Label 57): building the anchor set of the process tree it creates and minting its tree creator: one data word, two caps |

### Verified-index handle

A **verified-index handle** is badged with a badge of kind `procmgr_labels::VERIFIED_INDEX` (kind 8)
with no rights, whose identity names the handle's record in procmgr, never a process. An
`OPEN_INDEX` reply (§ Label 54) carries one, a `SEND`, to the process that opened it. The record
holds the statement's verified index, kept mapped in procmgr in frames on the opener's account, the
statement's directory, the pins of the roots the handle admits and the counts of trust files the
handle allows ([docs/signing.md](../../../docs/signing.md) § Scopes). A process reads a member
through the handle by sending a copy of it as `caps[0]` of `READ_MEMBER` (§ Label 55) on its
own procmgr cap, and reads the index itself the same way with `READ_INDEX` (§ Label 60): the index
names the statement's members and their digests, which no holder of a handle is denied, so any
holder may read it. A holder of a session creator carrying `SESSION_RIGHT_TRUST_EXTEND` builds an
anchor set through it with `TRUST_EXTEND` (§ Label 57).

The request gate serves the kind `CLOSE_INDEX` (§ Label 56), with no right, and no other label. A
process holds at most `procmgr_labels::INDEX_HANDLES_PER_PROCESS` (2) handles at once. A handle ends
at `CLOSE_INDEX` or at the end of the process that opened it, and its index's frames return to the
opener's account.

### Tree creator

A **tree creator** is badged with a badge of kind `procmgr_labels::TREE_CREATOR` (kind 9) whose
identity names its record in procmgr: the anchor set it binds and the process that holds the session
creator it was minted on. A `TRUST_EXTEND` reply (§ Label 57) carries one, a `SEND|GRANT`, with the
rights of that session creator less `SESSION_RIGHT_TRUST_EXTEND`
(`procmgr_labels::TREE_CREATOR_RIGHTS` at most). Of them a create reads `SESSION_RIGHT_HIDDEN_ENTRY`
alone. A process holds at most `procmgr_labels::TREE_CREATORS_PER_PROCESS` (1024) tree creators at
once, as many as vfsd serves sessions: procmgr keeps a record of about a hundred bytes for each and
for its set on its own heap, apart from the set's roots, which the session pays for. A
`TRUST_EXTEND` past that is refused `LIMIT`.

procmgr serves a create on a tree creator as a create on that session creator (§ Session creator),
and records each child it creates with the set. The request gate serves the kind `CREATE_PROCESS`,
`CREATE_FROM_FILE`, `CREATE_FROM_APP` and `RELEASE_TREE_CREATOR` (§ Label 58), each with no right,
and no other label. `TRUST_EXTEND` is served on a session creator alone, so a tree creator never
mints or widens a set. Every child of a process recorded with the set takes the same set, and no
process changes its set.

A tree creator ends at `RELEASE_TREE_CREATOR` or at the end of the process that holds the session
creator it was minted on. The set is freed when the tree creator and the last process recorded with
it have ended; its frames return to memmgr, which releases their charge to the budget node they were
charged to.

### Image Verification

Both create labels load a signed object (an ELF image followed by its trailer,
[docs/signing.md](../../../docs/signing.md) § Signed Object Format) and name it, and procmgr
creates the child only from an object that verifies under that name
([docs/signing.md](../../../docs/signing.md) § Verifier Discipline, § Signature Policy in procmgr).

- **Length and name.** Data word 0 is the object's exact length in bytes, nonzero, since a Memory
  cap covers whole pages and the trailer is found from the object's end. After every other data
  word (the argv/env header and the memory max, each when its flag is set) comes the name block,
  at word `procmgr_labels::create_name_word(label)`: the name's length in bytes, 1 to
  `procmgr_labels::CREATE_NAME_MAX` (256), then its bytes packed little-endian, eight to a word
  (`procmgr_labels::with_create_name` writes it). The name is in the canonical form of
  [docs/signing.md](../../../docs/signing.md) § Signed Attributes: an install path for a file, a
  bundle entry name for a boot module. A request without a name block, with a name that is not
  canonical, or with a zero length is refused with `INVALID_ARGUMENT` before procmgr acquires
  anything for the child.
- **One copy.** Once the child is registered with memmgr and its argv and env are copied, procmgr
  reads the object once, `[0, length)`, into frames it requests on the child's memmgr account
  and maps only in its own address space: a Memory cap's pages whole (`CREATE_PROCESS`), or a
  file's lent pages one `FS_READ_MEMORY` at a time (`CREATE_FROM_FILE`). The cap's holder and
  the file's server can still write their pages; they cannot write the copy. The child's budget
  therefore bounds an object's size, and its node must have room for the copy beside the child's
  own pages while it is created.
- **Verify, then parse.** procmgr verifies the copy against the trust store the bootloader handed
  it, expecting the requested name, this build's architecture, and a role in the creator's
  signature policy, and parses and loads only the body the verifier returned. A refusal replies
  `SIGNATURE_REFUSED` (18) and logs one warning naming the name and the verifier's reason; the
  create releases everything it took, as any failed create does. A child takes its creator's
  policy, narrowed to programs when its own object's role set holds program. A create on a session
  creator (a tree creator's create counts as its session creator's) loads only images signed in
  the service, driver or app role, the creator's set intersected with those three: a program-role
  image is refused `SIGNATURE_REFUSED` for sessiond and for every process of every session.
- **Served release.** procmgr then validates the verified body as an executable for this machine
  (`INVALID_ELF` otherwise) and reads the release it declares in its `.note.seraph.release` note
  with `elf::check_release`
  ([abi/process-abi/README.md](../../../abi/process-abi/README.md) § Release note): a body with no
  note, one whose note does not decode, or one declaring a release newer than the image's
  (`process_abi::RELEASE`) or older than the oldest it serves (`process_abi::MIN_SERVED_RELEASE`)
  is refused with `RELEASE_NOT_SERVED` (24) before any address space is built, and procmgr logs
  one warning naming the name, the cause and the releases the image serves. The loader takes only
  a body that passed this check (`process::ServedBody`), so every create, whatever its label,
  makes it once.
- **Release.** The copy's frames return to memmgr (`RELEASE_MEMORY_CAPS`) once the segments are
  copied into the child's own frames, or into its binary's image object
  ([README.md](../README.md#image-sharing) § Image Sharing), whether the create succeeds or fails.

### Requests that wait on a sender's server

Ten labels make calls on a server their sender chose: `CREATE_FROM_FILE`, `READ_VERIFIED` and
`CREATE_UNSEALED` on the file cap's server (§ Label 13, **Read session**; § Label 62),
`READ_APP_FILE` and `CREATE_FROM_APP` on the app's directory and the caps its walks return
(§ Label 38, § Label 39), `SNAPSHOT` and
`CHECKPOINT` on the account the sender presents, any endpoint it holds, and the object handle the
account's grant returns (§ Label 33, § Label 35), and `OPEN_INDEX`, `READ_MEMBER` and
`TRUST_EXTEND` on a statement's directory, which the opener of the verified-index handle chose,
and the caps its walks return (§ Label 54, § Label 55, § Label 57). Each such call is bounded in
time, but a server that never answers holds the request worker for the whole bound, so procmgr
bounds these requests per client and per process tree as well
([docs/supervision.md](../../../docs/supervision.md) § Fatal Services, rule 3):

- **The bound.** procmgr counts the requests of the ten labels in flight
  (`process_table::client_waits`): one per sender badge, and `WAITS_MAX` (3, one fewer than
  `RECV_WORKERS`) in all, so one request worker never waits on such a server, whatever the
  servers do. A process's own requests of the ten labels are therefore served one at a time. A
  `CHECKPOINT`, sent on a process handle, is counted under the process the handle names, so a
  controller's checkpoints of one process are served one at a time. A `SNAPSHOT` is counted under
  the badge it came on, the debug authority's, which svcmgr mints over identity 0 for every holder
  (§ Crash Endpoint and Debug Authority): the holders' snapshots, crashd's live cores and
  svctest's among them, are one sender's, served one at a time and together holding one place at
  most.
- **The fatal services' place.** Of the `WAITS_MAX` places, the other senders hold `OTHERS_MAX`
  (2) at most; the last is kept for the fatal services
  ([docs/supervision.md](../../../docs/supervision.md) § Fatal Services): the senders procmgr
  recorded as fatal at their create (`ProcessEntry::fatal`, § Label 1, **Fatal flag**), and badge
  0, init's and svcmgr's un-badged cap. So no number of other senders holds a fatal service off: the
  total refuses one only while another fatal service's request is in flight. The fatal services
  share the place, and badge 0 is one sender for init and svcmgr; they trust one another, and each
  of their requests ends within its bounds. A sender outside the set, a system-reserve driver or
  service among them, is one of the other senders.
- **One place per tree.** Of the other senders' places, the senders of one process tree hold one at
  most. A tree is a process that a fatal service creates, or that a create on a session creator or
  a tree creator makes (§ Session creator, § Tree creator), with every process it and its
  descendants create: procmgr gives such a process a tree id of its own (`jobs::TreePlace::id`,
  drawn from a counter never reused in a boot and never on the wire), and every other create gives
  the child its creator's. A session is two trees, its leader's, with everything the leader and its
  descendants create, and its view service's, so a session can hold two places. Each service svcmgr
  starts, each driver devmgr starts and each filesystem driver vfsd starts is one, with everything
  it creates. A badge that names no process, the debug authority's
  that carries every `SNAPSHOT`, is one tree of its own. The cost is by design: the requests of the
  ten labels of one tree are served one at a time, one refused `BUSY` while another sender of its
  tree has one in flight, even with a place free, so a session's jobs that spawn at once take
  turns, each resent after `ipc::procmgr_busy`'s pause.
- **Order.** A tree whose request is refused for want of a free place is queued, one entry per tree,
  in the order of its first refusal, and the free places are kept for the queued trees, oldest
  first: a request of a tree is admitted only while the free places outnumber the trees queued
  before its own, or all the queued trees when its own is not queued. Each request of a queued tree
  refused again keeps its entry; an entry no sender of its tree has asked on for `WAITER_EXPIRY_MS`
  (256 ms, 16 times `PAUSE_MAX_MS`) is dropped, so a tree that stopped asking (its deadline passed,
  or it ended) keeps no place from the others, and a sender held off the CPU past it loses its
  tree's order, never its admission: it is queued again, last. The queue holds one entry per tree,
  and trees are bounded by the process table, since only a create by a fatal service or on a session
  creator makes one; a service svcmgr restarts is a new process with a new tree, and the old tree's
  entry expires. So a request of a tree that holds no place, whose senders go on asking, is admitted
  after at most one request of each tree queued before its own, beside the fatal services' requests,
  and at once while fewer than `OTHERS_MAX` other trees hold a place, fewer than `WAITS_MAX`
  requests are in flight in all, and no tree is queued. Each request holds its place for a bounded
  time: the file read's deadline for a file create or a verified read (below),
  `APP_REQUEST_DEADLINE_MS` for an app's read or create (§ Label 38) and for an index's open, a
  member's read or a trust extension (§ Label 54, § Label 55, § Label 57), and the bounds of § Label
  33 and § Label 35 for a capture.
- **The file read's deadline.** The file read of a `CREATE_FROM_FILE`, a `READ_VERIFIED` or a
  `CREATE_UNSEALED` is given `FILE_REQUEST_DEADLINE_MS` (30 s) in all from its admission, each call
  on the file cap's server what remains of it, at most `FILE_CAP_CALL_TIMEOUT_MS`; past it the
  request fails with `IO_ERROR`, so a server that answers each read just within its call bound holds
  the place no longer. A fatal service's is given 40 ms more (`FATAL_READ_PAGE_MS`) for each page of
  the length the file cap's server stated, so its creates and reads at boot gain no failure on a
  loaded machine; its place is its own, and it holds one worker. The length is the server's word, so
  at most 4096 pages count (`FATAL_READ_PAGES_MAX`), and no file read holds a worker longer than 194
  s (`FATAL_READ_DEADLINE_MAX_MS`).
- **A system sleep.** While the device phase of a sleep lasts, a healthy filesystem driver answers
  nothing that needs its disk
  ([docs/power-management.md](../../../docs/power-management.md#what-a-client-sees) § What a client
  sees), so neither `FILE_CAP_CALL_TIMEOUT_MS` nor the deadline of a file read or an app's request
  counts it. When one of them ends a call, procmgr asks devmgr whether a phase overlapped it, on the
  `PHASE_QUERY` SEND of its bootstrap, waits an open phase out, and makes the call again, its bound
  and the deadline counted from the phase's end (`process_table::app_read::call_through_phases`,
  [shared/held-disk](../../../shared/held-disk/README.md)). The calls only read, and a session or an
  open whose reply the driver could not deliver is ended by the driver, so each may be made twice. A
  lookup that vfsd answers `Held` is made again after the phase too, and, when devmgr answers that
  none is open, every 100 ms until its bound ends. The device phase says nothing of an account's
  server, so the bounds of a capture stand.

  procmgr calls devmgr nowhere else, and this call cannot keep a phase open. It is made only once a
  bound has passed, one question for all of procmgr's threads, for 5 s at most
  (`held_disk::ANSWER_TIMEOUT_MS`); past it procmgr takes no phase to be open and gives the file
  server up. The worker that asks, and one that waits a phase out, serves a request that holds one
  of the `WAITS_MAX` places, so a worker stays free, as while a server does not answer. What devmgr
  asks of procmgr during a phase is a driver's end and the release of its memory, which take no
  place; a driver's create, which does, is made once the phase is over. devmgr answers the question
  from a record on a worker it keeps free of waiting requests, with no call of its own.
- **Admission.** A request is admitted after its own checks, so a malformed or unauthorised one
  still gets its own refusal code, and before procmgr acts on any cap it carries. It stays counted
  until its handler is done with the sender's servers: every request but a capture leaves the count
  before its reply, and a `SNAPSHOT` or a `CHECKPOINT` after it, since a reply procmgr cannot
  deliver releases the object on its handle, a cap of the account's server (§ Label 33).
- **`BUSY`.** A request past a bound, its sender's own, its tree's, the total, or the other senders'
  places or their order, is
  refused `procmgr_errors::BUSY` (29), and nothing is done for it. The refusal is
  the one reply of procmgr's that disposes of the caps a request delivered by returning them: it
  carries back exactly the caps the request delivered, in the order the request carried them, never
  a derived or substituted one, and no data word, so procmgr keeps nothing of the request. A refusal
  the sender cannot take (its `CSpace` cannot hold the caps, or it is gone) leaves the caps with
  procmgr, which deletes them; the sender's call then fails. Every other refusal of these labels,
  the request gate's `REQUEST_REFUSED` among them, deletes the caps as § Capability Transfer says.
- **The callers.** Every caller sends these labels through `ipc::procmgr_busy::call`, which sends
  the request again with the caps the refusal carried back, after a pause of `PAUSE_FIRST_MS` (1 ms)
  doubling to at most `PAUSE_MAX_MS` (16 ms), until procmgr answers otherwise or the caller's
  deadline passes. Its pause stays far within `WAITER_EXPIRY_MS`, so a caller that goes on asking
  keeps its tree's place in the order (above); a caller's deadline that passes first fails its
  request (`TimedOut`). A refusal that
  carries back another number of caps than the request sent fails the call (`InvalidState`), and the
  helper deletes the caps it carried. std's spawn, `read_verified` and `checkpoint::take`, init,
  svcmgr, vfsd, sessiond and crashd call through it
  ([runtime/ruststd/README.md](../../../runtime/ruststd/README.md)).

svctest's `procmgr_concurrent_spawn` phase holds one of its own file creates on a stalled server;
while it is held, svctest's further file creates and verified reads are refused `BUSY`, each
refusal carrying back the request's caps and leaving procmgr no copy, and so are those of a child of
svctest, another sender of svctest's tree. A create svctest sends through the leader of a
`job-leader` session, counted as the session's, a sender of another tree, is admitted and held
too, so two trees fill the other senders' places, and the reserve-creator
fixture, a system-reserve sender of a third tree that is not a fatal service, is refused `BUSY`:
the kept place is the fatal services' alone. The host tests of `process_table::client_waits` show
a fatal service admitted beside full places, the queued trees taking freed places oldest first, and,
over every sequence of a model's requests and leaves, each request admitted within the bound of
**Order** above. Once the stalls end, svctest's own requests are admitted again.

svctest's `procmgr_capture_bound` phase holds a `SNAPSHOT` of a quiesced child, sent on its debug
authority, and a `CHECKPOINT` on the child's process handle, each on an account svctest serves that
leaves procmgr's `REQUEST_MEMORY_CAPS` unanswered. While they are held, a second `SNAPSHOT` on the
authority and a second `CHECKPOINT` on the handle are refused `BUSY` by their senders' bound, and
svctest's own file create by its tree's place, which the `CHECKPOINT`, counted under svctest's
child, holds, each refusal carrying back the request's caps and leaving procmgr no copy (the other
senders' places are shown by `procmgr_concurrent_spawn`, above); std's `checkpoint::take` of the
child, refused meanwhile, is admitted and captures the child once the held `CHECKPOINT` fails on its
account's refusal.

### Label 1: `CREATE_PROCESS`

Create a new process from a signed object in a Memory cap, a boot module's. The process is
created in a **suspended** state — the thread is not started. Between create and
`START_PROCESS` the caller configures the child through the returned process
handle (`CONFIGURE_PIPE`, `CONFIGURE_NAMESPACE`, `CONFIGURE_CREATOR`).

**Request:**

| Field | Value |
|---|---|
| label bits `[0..16]` | 1 |
| label bits `[16..38]` | Create flags and scheduling fields (see **Pinned flag**, **Death relay**, **Containment**, **Private image**, **Restore**, **Scheduling fields**, **argv and env**, **Physical-address flag**, and **Memory max and reserve** below) |
| label bits 38, 39 | Reserved, zero: `CREATE_FROM_APP`'s own flags there (§ Label 39) |
| label bit 40 | `CREATE_FATAL` (**Fatal flag** below) |
| label bit 41 | `CREATE_SESSION_CREATOR` (**Session-creator flag** below) |
| label bit 42 | `CREATE_CREATOR_NAMED` (**Named-creator flag** below) |
| label bits `[43..64]` | Reserved, zero |
| data[0] | The object's exact length in bytes, at byte 0 of cap[0], 1 to `procmgr_labels::READ_VERIFIED_IMAGE_MAX` (16 MiB) (§ Image Verification) |
| data[1..5] | When `CREATE_ARGV_ENV` is set: the `ArgvEnvHeader`, `args_bytes`, `args_count`, `env_bytes`, `env_count`, one `u64` each |
| data[1], or data[5] with `CREATE_ARGV_ENV` | When `CREATE_MEMORY_MAX` is set: the child's memory max in pages (**Memory max and reserve** below) |
| the words after them | The name block: the name the object is signed under (§ Image Verification) |
| cap[0] | Memory capability holding the signed object |
| cap[1] | Optional creator endpoint, copied into the child's `ProcessInfo.creator_endpoint_cap`, its `creator_rounds` `CREATOR_ROUNDS_OWN`, or `CREATOR_ROUNDS_NAMED` with `CREATE_CREATOR_NAMED`; the other way to give a child one is `CONFIGURE_CREATOR` (Label 37), and a child takes one of the two |
| the cap before the argv/env cap or the checkpoint's object handle, or before the relay without either, or last without any | When `CREATE_CHARGE_NODE` is set: the node handle the child is charged to (**Memory max and reserve** below) |
| next-to-last cap, or last without a relay | When `CREATE_ARGV_ENV` is set: Memory cap holding the argv and env blobs; when `CREATE_RESTORE` is set: the checkpoint's object handle (**Restore** below) |
| last cap | When `CREATE_DEATH_RELAY` is set: POST-only `EventQueue` cap (**Death relay** below) |

procmgr maps the module's Memory cap read-only, copies the object out and verifies it
(§ Image Verification), parses the verified ELF, creates the child's address space,
CSpace, and thread, maps LOAD segments, and populates the `ProcessInfo`
handover page, with the child's argv and env in the pages after it (see
**argv and env** below). procmgr deletes its copies of cap[0], cap[1], and
the argv/env cap whether creation succeeds or fails, and the charge node's handle when memmgr did
not take it (**Memory max and reserve** below), and deletes any cap the
layout does not name; the death-relay cap it keeps or deletes as **Death
relay** below says. A
failed creation releases everything procmgr acquired for the child, including
the child's memmgr record: procmgr sends memmgr `PROCESS_DIED` for it, so the
pages already allocated to the child return to memmgr's pool.

**Reply (success):**

| Field | Value |
|---|---|
| label | 0 (success) |
| data[0] | The max in pages the child's budget node took, `u64::MAX` for none (**Memory max and reserve** below) |
| cap[0] | Process handle (a SEND on procmgr's endpoint badged `procmgr_labels::PROCESS_HANDLE` over the child's process badge; § Messages) |
| cap[1] | Child `Thread` capability (Control, Observe, and Upcall rights, `RIGHTS_THREAD`) |
| cap[2] | With `CREATE_DMA_HOLD` only: the release token (a SEND on procmgr's endpoint badged `procmgr_labels::RELEASE_TOKEN` over the child's process badge; **DMA hold flag** below) |
| the cap after them | With `CREATE_NODE_HANDLE` only: a node handle to the child's budget node (**Memory max and reserve** below) |
| last cap | With `CREATE_SESSION_CREATOR` only: a session creator over the child (**Session-creator flag** below) |

The process handle is a badged endpoint capability. The caller uses it for the
per-process operations — the badge identifies the process without a forgeable
PID. The `Thread` cap allows the caller to bind death notifications or
stop/configure the thread.

The reply's cap transfer is all-or-nothing
([docs/ipc-design.md](../../../docs/ipc-design.md#message-format) § Message Format). When the
caller's `CSpace` cannot take every cap (or the caller is gone), the caller
resumes with `IPC_REPLY_TRANSFER_FAILED` and no caps. procmgr then deletes the
caps and destroys the suspended child as `DESTROY_PROCESS` does, since no one
holds a handle to it.

**Reply (error):**

| Field | Value |
|---|---|
| label | Nonzero error code |

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 1 | `INVALID_ELF` | The verified body's ELF validation or relocation failed (the TLS block's checks aside, see `OUT_OF_MEMORY`), or the image has more than `LOAD_SEGMENTS_MAX` (64) `PT_LOAD` segments or takes more than `IMAGE_PAGES_MAX` (16,384) pages in memory ([docs/limits.md](../../../docs/limits.md) § 2.4 Userspace Compile-Time Constants), or two of its segments touch one page, or one is both writable and executable |
| 2 | `OUT_OF_MEMORY` | procmgr's own `CSpace` is short of its headroom and its top-up was refused ([README.md](../README.md) § CSpace headroom), or memory-cap, kernel-object, heap or badge allocation failed, the copy of the object among them, for a reason other than a max (`LIMIT`), the main thread's TLS block could not be built, the stack or IPC-buffer pages could not be mapped, the pager of a child that attaches a shared image or is restored could not be bound (**Pinned flag** below), or, with `CREATE_DMA_HOLD`, the room for the child's held reclaim or the derivation of its release token (the child, never started, is destroyed and its pages returned) |
| 7 | `INVALID_ARGUMENT` | cap[0] is null, the length is zero, past `READ_VERIFIED_IMAGE_MAX` or past the cap's pages, no name block or a name not in the canonical form (§ Image Verification), `CREATE_DEATH_RELAY`, `CREATE_ARGV_ENV`, `CREATE_CHARGE_NODE` or `CREATE_RESTORE` set without a cap of its own that is not null (**Death relay** below), reserved label bits below 48 (38, 39, `[43..48]`) set (the request gate refuses one from 48 up as an unknown label, § Messages), `CREATE_CREATOR_NAMED` without a creator endpoint or with `CREATE_RESTORE` (**Named-creator flag** below), the scheduling fields violate the resolution rules below (band above the creator's ceiling, or priority above the resolved band), the argv and env violate the rules of **argv and env** below, `CREATE_PHYS_ACCESS` comes from a creator that is not phys-class (**Physical-address flag** below), or the request's badge names no live process or one a destroy has begun on (§ Process Tree), as when the creator's destroy begins before the child is recorded or before procmgr's reply delivers it, or a destroy marked the child itself (`DESTROY_CHILD`, or a destroy of a subtree it is in) before procmgr's reply delivered it (§ Process Tree), `CREATE_MEMORY_MAX` comes without its data word, or `CREATE_RESERVE` comes from a creator outside the system reserve or with `CREATE_CHARGE_NODE` (**Memory max and reserve** below), `CREATE_FATAL` comes from a creator other than the un-badged one (**Fatal flag** below), `CREATE_SESSION_CREATOR` comes from a creator that is not a fatal service or with `CREATE_DMA_HOLD` (**Session-creator flag** below), `CREATE_DMA_HOLD` comes from a creator that is not a fatal service (**DMA hold flag** below), `CREATE_RESTORE` comes with `CREATE_ARGV_ENV`, `CREATE_PINNED`, `CREATE_PHYS_ACCESS` or `CREATE_DMA_HOLD`, or memmgr takes its handle for no object handle (**Restore** below) |
| 11 | `MAP_FAILED` | The module cap, a copy frame or a segment could not be mapped |
| 12 | `INSUFFICIENT_RIGHTS` | The module cap lacks the map right, or a rights derivation failed during segment load |
| 13 | `UNAUTHORIZED` | With `CREATE_RESTORE`: the checkpoint declares its process undebuggable or on the core path, and the creator is of a tree marked no-opt-out (§ Label 51) |
| 14 | `ARGV_ENV_STILL_MAPPED` | A copy window of the argv and env would not unmap; the caller withholds its argv/env run (**argv and env** below) |
| 18 | `SIGNATURE_REFUSED` | The object does not verify under the name, in a role of the creator's signature policy, for this architecture (§ Image Verification) |
| 21 | `LIMIT` | The max of the child's budget node or of an ancestor refused a charge procmgr made on the child's account (`memmgr_errors::LIMIT`): a kernel-object slab, a page, the argv and env copy, the copy of the object or a shared attachment, against the node's `CREATE_MEMORY_MAX`, the node a `CREATE_CHARGE_NODE` handle names, or the creator's own node (**Memory max and reserve**, § Label 1); or the child's node would go under a node already `memmgr_labels::MAX_NODE_DEPTH` deep (memmgr's `REGISTER_PROCESS` refused with `LIMIT`); the child is not created and its pages are returned |
| 23 | `NOT_RESTORABLE` | With `CREATE_RESTORE`: the object carries no checkpoint mark, or is not a complete checkpoint of the verified body (**Restore** below) |
| 24 | `RELEASE_NOT_SERVED` | The verified body declares no release this image serves: it has no release note, its note does not decode, or it declares a release newer than the image's or older than `MIN_SERVED_RELEASE` (§ Image Verification) |

**argv and env.** The label's bit 29 (`CREATE_ARGV_ENV`, in the window shared with
`CREATE_FROM_FILE`) marks a request that carries the child's argv and env in a Memory cap the caller
sizes and funds: one run holding the argv blob at byte 0 and the env blob directly after it, each a
concatenation of NUL-terminated UTF-8 strings (env entries `KEY=VALUE`), with the
`ipc::procmgr_labels::ArgvEnvHeader` of the two blobs' byte lengths and string counts in four data
words. The cap is the last one before the death relay (**Death relay** below), or the last cap
without one, so the creator endpoint stays at cap[1]. Without the flag the child gets no argv and no
env, and the request carries neither the header nor the cap. procmgr refuses the request with
`INVALID_ARGUMENT`, before it acquires anything for the child, when the flag is set without a cap of
its own, a header word was not delivered, the cap is not a Memory cap, the blobs reach past the cap
or together exceed `process_abi::ARGV_ENV_MAX_BYTES`, or a blob's count is more than its bytes (so a
count on an empty blob is refused). Otherwise, once it has registered the child with memmgr and
before it creates anything else, procmgr copies the blobs into fresh pages on the child's account,
through two windows of `ARGV_ENV_COPY_WINDOW_PAGES` (64) pages re-mapped for each chunk, so its own
page-table cost per create stays that of two 256 KiB spans whatever the blobs' size. That copy also
refuses the create with `INVALID_ARGUMENT` when the caller's cap cannot be mapped (it lacks the map
right, or the kernel refuses its pages for a reason other than procmgr's memory), and when, on the
copy, a blob's NULs disagree with its count or a nonempty blob does not end in a NUL; a caller that
rewrites its pages meanwhile changes only the copy that is checked. A shortfall of procmgr's or the
child's memory replies `OUT_OF_MEMORY`, and a refusal by the max of the child's node `LIMIT`. Should
procmgr fail to unmap a copy window, which may then still map the caller's pages read-only and the
child's writable, it replies `ARGV_ENV_STILL_MAPPED` (14), keeps the window's VA reserved, and
withholds the child's memmgr record (sends no `PROCESS_DIED` for it); the caller MUST then withhold
its run too (not return it to memmgr), so memmgr re-grants no frame procmgr may still map.
`ArgvEnvCap::settle` does so. procmgr maps the copy read-only directly after the child's
`ProcessInfo` page, where `ProcessInfo`'s `args_offset` and `env_offset` locate it
([abi/process-abi/README.md](../../../abi/process-abi/README.md) § argv / env region), funding the
child's page tables for a region past one last-level table's span (512 pages) from the child's
account. procmgr deletes its copy of the cap before it replies, so the caller can return the run to
memmgr as soon as the call returns. `std::os::seraph::process::ArgvEnvCap` builds the cap and the
header for a std-built sender.

**Pinned flag.** Demand paging is the default: at finalize procmgr binds every child's main thread
fault handler to memmgr (the system pager) via `SYS_THREAD_SET_FAULT_HANDLER`, for the
virtual-memory class (`FAULT_CLASS_VM`; the exception class is bound to the crash endpoint, as §
Crash Endpoint and Debug Authority says, and the upcall class stays unbound), delegates the child
`AddressSpace` to memmgr via `memmgr_labels::DELEGATE_ASPACE`, and then sets
`ProcessInfo.pager_endpoint_cap` (the child's badged memmgr cap, whose derivation badge the kernel
stamps on each fault) and `pager_badge` (that badge), which tell the runtime the process is
demand-paged; each thread the runtime spawns starts with its spawner's bindings, this one among them
(`SYS_CAP_CREATE_THREAD`). The child then backs reserved regions lazily via
`std::os::seraph::register_demand_paged`. The label's bit 16 (`CREATE_PINNED`, in the `[16..31]`
window shared with `CREATE_FROM_FILE`) opts out: the child is left eager-mapped with no pager. Set
it only for a process that cannot depend on the fault path — a DMA driver, or the shutdown actuator,
which svcmgr creates pinned. init, memmgr, and procmgr are pre-pager and never routed through this
path, so they are pinned by construction. See
[docs/fault-handling.md](../../../docs/fault-handling.md). The binding is best-effort: a failure
degrades to "no pager" (faults kill), never blocking creation, except for a child that attaches a
shared image or is restored (**Restore** below), which procmgr refuses with `OUT_OF_MEMORY`, since
only a fault memmgr serves maps its attached image pages or its restored regions. procmgr writes
`pager_endpoint_cap` and `pager_badge` only after the delegation and the main thread's binding have
both taken effect, so the page never names a pager the child does not have; a child whose binding
failed, or whose page procmgr could not map to advertise it, reads zero and keeps its memory eager.

**Death relay.** The label's bit 17 (`CREATE_DEATH_RELAY`, in the window shared with
`CREATE_FROM_FILE`) marks a request whose last cap is a POST-only `EventQueue` cap, the relay. It is
the last cap, so the creator-endpoint slot stays at cap[1], and a cap of its own, as the argv/env
cap is: a request needs one cap past cap[0] for each of `CREATE_DEATH_RELAY`, `CREATE_ARGV_ENV`,
`CREATE_CHARGE_NODE` and `CREATE_RESTORE` it sets. procmgr refuses with `INVALID_ARGUMENT` one that
sets more of them than its caps can supply, before it acquires anything for the child. A cap of 0
for a flag it sets, which names no capability and which the kernel never delivers, is refused the
same way. A request whose cap transfer the kernel refused, a cap revoked before it among them,
arrives with no cap, and the count refuses it. procmgr keeps the relay in
the child's entry for the child's life and posts the child's end to it once, as `(reason, 0)`,
whoever ends the child: at the reap of a child that exited or took a terminal fault in any of its
threads, the exit reason or the fault class procmgr reaped it by, and at the teardown of a destroyed
child, a subtree's or a containment's included (§ Process Tree), the reason § Label 9 states for a
destroyed process, `EXIT_KILLED` unless the child had exited or faulted already. Each is the reason
`QUERY_PROCESS` then reports. procmgr posts after the teardown and memmgr's reclaim, then deletes
its copy. The post is procmgr's, not a kernel binding: one party posts, once, whatever number of the
child's threads exit or fault before the teardown, and the relay takes none of its queue's observer
nodes. The relay reports the ends of its creator's own children only: when the creator ends and the
child is re-parented, procmgr deletes the relay unposted. A failed creation deletes it unposted, one
a destroy marked included: until procmgr's reply delivers the child's handle, the create owns the
child's entry, and a destroy that marks the child leaves it to the create, which is then refused
with `INVALID_ARGUMENT` (§ Process Tree).

**Containment.** The label's bit 35 (`CREATE_CONTAIN`, in the window shared with
`CREATE_FROM_FILE`) creates the child contained: when it ends, by an exit, a fault or a destroy,
procmgr destroys what is left of its subtree instead of re-parenting its children (§ Process Tree).

**Private image.** The label's bit 36 (`CREATE_PRIVATE_IMAGE`, shared with `CREATE_FROM_FILE`)
loads every segment of the child's image into frames of its own. Without it, a demand-paged child
attaches the segments of its image that are not writable, its text and read-only data, shared
from its binary's image object, and only its writable segments are its own
([README.md](../README.md#image-sharing) § Image Sharing); a pinned child shares nothing either
way. A key-holding service asks for it, since text it shares lets the other processes that map it
observe, by cache timing, which of its code runs. std sets it with `CommandExt::private_image`,
and svcmgr for a recipe that sets `private_image = yes`. On a session creator (§ Session creator)
the bit also sets the child's private-image tree attribute: every process created below the child,
whatever its own label asks, is loaded private and carries the attribute in turn, so a session
whose profile sets `private_image` shares no text with another instance of its images
(docs/process-lifecycle.md § Tree Attributes). sessiond sets it on the leader of such a session.
Off a session creator the bit holds for the child alone.

**Restore.** The label's bit 37 (`CREATE_RESTORE`, shared with `CREATE_FROM_FILE`) creates the child
as a restore of a checkpoint ([docs/checkpoint-restore.md](../../../docs/checkpoint-restore.md) §
Restore creation): the request carries the checkpoint's object handle as a cap of its own, in the
argv/env cap's place, and no argv or env, since the child takes its checkpoint's. procmgr reads the
object with memmgr's `OBJECT_READ` on its own memmgr cap, the handle presented as a cap
([services/memmgr/docs/ipc-interface.md](../../memmgr/docs/ipc-interface.md) § Label 35), and
refuses the create `NOT_RESTORABLE` (23), having created nothing, unless memmgr reports the object
marked as a checkpoint, the verified body's SHA-512 and length are the checkpoint's, and its layout
is a complete checkpoint's whose executable runs lie in the image's executable segments and whose
demand regions and attachments of the zero object are none of them executable. It then loads the
image at the checkpoint's load bias and its bootstrap surfaces at the checkpoint's addresses, gives
the child the checkpoint's argv and env and the bytes of its writable segments, stack and TLS block,
private when the checkpoint declares its image private, applies its declarations, having memmgr mark
a child declared undebuggable no-lend first as Label 21 does (a failed mark failing the create with
`OUT_OF_MEMORY`), and sets `ProcessInfo.restore_sp` to its restore stack pointer. Once the child
exists it makes every region of the checkpoint again on the child's memmgr record and backs each
page the checkpoint holds bytes of (`REGISTER_REGION`, `ATTACH_OBJECT` of the zero object,
`FILL_REGION` on a copy of the child's memmgr SEND), charged to the child; a refusal there destroys
the child and fails the create: with `LIMIT` when the max of the child's node or of an ancestor
refused it, with `NOT_RESTORABLE` when memmgr refuses a fill as malformed or backs fewer pages than
it names, and with `OUT_OF_MEMORY` for any other. procmgr deletes its copy of the handle on every
path. A request that sets the flag with `CREATE_ARGV_ENV`, `CREATE_PINNED`, `CREATE_PHYS_ACCESS` or
`CREATE_DMA_HOLD` is refused `INVALID_ARGUMENT` before any resource is acquired, as is one whose
handle memmgr takes for no object handle.

**DMA hold flag.** The label's bit 28 (`CREATE_DMA_HOLD`, in the window shared with
`CREATE_FROM_FILE`) holds back the child's memory reclaim. Once the child has been started, its
teardown, however it comes (its death, a death resync, or `DESTROY_PROCESS`), revokes and deletes
its kernel objects as for any child but does not send memmgr `PROCESS_DIED`: procmgr parks the
child's memmgr record until the creator sends `RELEASE_HOLD` (§ Label 3) on the child's release
token, and until then memmgr keeps the child's frames on that record, out of its free pool. Set it
for a driver whose device may DMA into its frames after it dies: the creator releases the hold once
it has confirmed the device's DMA stopped, and never when it cannot, which leaves the frames
quarantined for the rest of the boot
([docs/device-management.md](../../../docs/device-management.md#dma-safe-teardown) § DMA-Safe
Teardown). procmgr honours it only from a fatal service or the un-badged creator (**Fatal flag**
below), and from any other creator replies `INVALID_ARGUMENT` before any resource is acquired: a
hold keeps the child's memory and its record past the creator's own end, and only a fatal service's
end is the system's. devmgr, the one creator with devices to give a driver, is a fatal service. The
release token is the create reply's cap[2], a SEND badged with a badge of kind
`procmgr_labels::RELEASE_TOKEN` (kind 2, no rights) whose identity is the child's process badge;
procmgr mints it only here, so only the creator, or a process the creator hands it to, can release
the hold. The request gate serves the token no label but `RELEASE_HOLD` (§ Messages). A child
destroyed before `START_PROCESS` never ran, so it touched no device, and its teardown sends
`PROCESS_DIED` at once. procmgr reserves the room the child's parked record takes before it replies
to the create, so no teardown frees a held child's pages for want of a record; when it cannot, or
cannot derive the token, the create fails with `OUT_OF_MEMORY`.

**Physical-address flag.** The label's bit 30 (`CREATE_PHYS_ACCESS`, in the window shared with
`CREATE_FROM_FILE`) creates the child phys-class: procmgr registers it with memmgr with
`REGISTER_PHYS_CLASS`, so memmgr's grants to it keep `RIGHTS_MEM_PHYS` and the child can read
the physical bases of the Memory caps it holds
([services/memmgr/docs/ipc-interface.md](../../memmgr/docs/ipc-interface.md) § Label 3).
procmgr honours `CREATE_PHYS_ACCESS` only from a creator that is
phys-class itself: an un-badged one (badge 0: init, or svcmgr's mint source) or one whose memmgr
badge carries `memmgr_labels::PHYS_CLASS`; from any other it replies
`INVALID_ARGUMENT` before any resource is acquired. init sets it for devmgr and devmgr for the
IOMMU driver, the processes
[docs/device-management.md](../../../docs/device-management.md#dma-authorisation) § DMA
Authorisation names; every other process, every device driver included, is created without it.

**Memory max and reserve.** procmgr registers each child with memmgr under a budget node
([services/memmgr/docs/memory-pool.md](../../memmgr/docs/memory-pool.md#distribution-policy)
§ Distribution policy; [services/memmgr/docs/ipc-interface.md](../../memmgr/docs/ipc-interface.md)
§ Label 3), to which memmgr charges every page the child holds: the pages procmgr allocates on the
child's account while it creates it, and the child's own grants, demand chunks and page-table
donations. The creator is the process the request's badge names, and the child's node sits under
the creator's node, so a max on the creator's node bounds its children too. A child of the
un-badged creator (badge 0: init, or svcmgr's mint source) is a top-level node. procmgr refuses a
request whose badge names no live process (a reaped process's own cap or handle) with
`INVALID_ARGUMENT` before any resource is acquired: its child would sit under no creator's node.

The label's bit 31 (`CREATE_MEMORY_MAX`) carries a max in pages in the data word after the fixed
ones: data[1] of either create label, four words later with `CREATE_ARGV_ENV`. A request that sets
it without delivering that word is refused with `INVALID_ARGUMENT` before any resource is acquired.
procmgr passes the max to memmgr, which clamps it to what the creator's node and every ancestor have
left, and the reply's data[0] carries the max the node took. Without the flag, or with a max of
`u64::MAX`, the node has no max of its own, only its ancestors and the system reserve limit it, and
data[0] is `u64::MAX`. A max too small for the pages procmgr allocates on the child's account fails
the create with `LIMIT` (21), as does a max of the node's ancestors (the creator's node, or the node
a `CREATE_CHARGE_NODE` handle names), so a creator tells its own bound from the system's shortage,
which replies `OUT_OF_MEMORY`. The child's node goes under that node, and a budget chain is at most
`memmgr_labels::MAX_NODE_DEPTH` (256) nodes deep: a create whose node would go under a node that
deep fails with `LIMIT` too. That bounds a chain of creators only while each child is charged to its
creator's node: a child charged to a node handle can sit no deeper than its creator, so a chain of
creators has no bound, and no walk of the process tree may take this one for its own
([services/memmgr/docs/memory-pool.md](../../memmgr/docs/memory-pool.md#distribution-policy) §
Distribution policy). Once the child runs, a grant past the max fails with `memmgr_errors::LIMIT`,
and a demand fault past it is declined with code 10, which the kernel forwards to the faulting
thread's exception handler
([services/memmgr/docs/ipc-interface.md](../../memmgr/docs/ipc-interface.md) § Kernel-origin fault
message).

procmgr's own state for a child is charged to procmgr's node, not to the child's: its process-table
entry (856 bytes), 6 to 14 capability slots in procmgr's `CSpace` (72 bytes each), two observer
nodes (40 bytes each), up to `OBSERVERS_MAX` (8) observers bound by `OBSERVE` (a capability slot and
24 bytes each), for a child created from an app, its identity record (at most 894 bytes) and, for
the first process of a job, the job's record (144 bytes) and up to 8 observers of the job (§ Jobs),
about 1.2 to 4.5 KiB with the growth of their containers, and 96 bytes for each of the first
`REGISTERED_THREADS_FREE` (16) threads it registers, the rest being paid for by its node (Label 22).
Every page of the child itself, at least 55, is charged to the child's node, so that state is at
most 2.8% of what the child's node already pays, and it goes with the child
([services/memmgr/docs/memory-pool.md](../../memmgr/docs/memory-pool.md) § Distribution policy,
Server-side charges).

The label's bit 32 (`CREATE_RESERVE`) makes the child's node a system-reserve node, which may take
the free pages memmgr keeps in reserve. procmgr honours it only from a creator whose own node is a
reserve node, and from any other replies `INVALID_ARGUMENT` before any resource is acquired, as for
`CREATE_PHYS_ACCESS`; it refuses the flag with `CREATE_CHARGE_NODE` in the same way, from any
creator, since the child's node would sit under the handle's node, whose reserve membership
procmgr does not know: a sub-node is outside the reserve unless its creator asked for it
(`SUB_NODE_RESERVE`, [memory-pool.md](../../memmgr/docs/memory-pool.md) § Distribution policy,
System reserve). A child of the
un-badged creator that is not charged to a node handle is a reserve node with or without the flag,
so init's children are, and procmgr records each child's membership for the check on its own
creates. procmgr trusts the un-badged creator as it does for `CREATE_PHYS_ACCESS`: svcmgr never
creates on its mint source, and a create there would make a top-level reserve node with no max,
which is what svcmgr's own node is. svctest's test phases set both flags, `CREATE_RESERVE` only to
see procmgr refuse it; in the default image no process has a max of its own, and no default
per-process max exists. svcmgr sets
`CREATE_RESERVE` for a service whose recipe sets `reserve = yes`, oomd's, sessiond's, crashd's,
logd's, swapd's, pwrmgr's and acpid's in the default image, and starts every other service outside
the reserve ([services/svcmgr/docs/service-definitions.md](../../svcmgr/docs/service-definitions.md)
§ `reserve`). devmgr, a reserve node, sets it for each driver of the `block` device class and for
the IOMMU driver, the storage path swapd calls
([docs/driver-binding.md](../../../docs/driver-binding.md) § Driver Declarations). vfsd, a reserve
node too, sets it for the root mount's filesystem driver and for blockd
([memory-pool.md](../../memmgr/docs/memory-pool.md) § Distribution policy, System reserve).

The label's bit 33 (`CREATE_NODE_HANDLE`) asks for a node handle to the child's budget node, the
reply's last cap. procmgr registers the child with memmgr's `REGISTER_NODE_HANDLE` and passes on
the handle memmgr returns; without the flag it asks for none, and deletes any handle a reply
carries unasked. The handle lets the creator set the child's max while it runs, make sub-nodes
under it, read its usage, set the floor and the weight that steer eviction from it, and register
for its limit event
([services/memmgr/docs/ipc-interface.md](../../memmgr/docs/ipc-interface.md) § Node Handles). Its
handle state belongs to the child's memmgr record, so the handle is refused once the child is
gone, and a failed create, which deletes every cap procmgr holds for the child, leaves none
behind. The child itself receives no handle to its own node.

The label's bit 34 (`CREATE_CHARGE_NODE`) charges the child to the node of a node handle the
creator holds: the request carries a copy of the handle as a cap of its own, after any extra caps
and directly before the argv/env cap or the restore's object handle (**Restore** below), and before
the relay, and the child's node is made under the handle's node in
place of the creator's, clamped as above to what that node and every ancestor have left. The
child's node is outside the reserve: procmgr refuses `CREATE_RESERVE` with the flag, and a charged
child of the un-badged creator is no reserve node. A
charge-only handle is not accepted: memmgr refuses `REGISTER_PROCESS` under it and procmgr
replies `OUT_OF_MEMORY`. Two children charged to one sub-node share its budget. procmgr passes the
handle to memmgr with `REGISTER_CHARGE_NODE`
([services/memmgr/docs/ipc-interface.md](../../memmgr/docs/ipc-interface.md) § Label 3), which
refuses a cap that is no live node handle, and procmgr then fails the create as it does for any
refused registration. procmgr deletes its copy on every path: memmgr
takes it with the registration, and a request refused before it is deleted with the request's other
caps. A message carries at most `MSG_CAP_SLOTS_MAX` (4) caps, so a create that sets the flag
carries at most two of the creator endpoint, the argv/env cap and the relay.

**Fatal flag.** The label's bit 40 (`CREATE_FATAL`, shared with `CREATE_FROM_FILE`) records the
child as a fatal service, a member of the set [docs/supervision.md](../../../docs/supervision.md)
§ Fatal Services defines. The record has four effects: the child takes the place § Requests that
wait on a sender's server keeps for the fatal services (**The fatal services' place**); its file
creates and verified reads are given a longer deadline (**The file read's deadline**); each child it
creates roots a process tree of its own (**One place per tree**); and it may set the
**Session-creator flag** below. procmgr honours the flag only from the un-badged creator, and from
any other, a fatal service among them, replies `INVALID_ARGUMENT` before any resource is acquired:
the standing is the child's own, and its children take none of it. init sets it on the fatal
services it creates; svcmgr never creates on its un-badged cap. `CREATE_FROM_APP` refuses the
bit (§ Label 39), and these labels refuse bits 38 and 39, which are `CREATE_FROM_APP`'s own flags,
so no bit means two things across the create labels.

**Session-creator flag.** The label's bit 41 (`CREATE_SESSION_CREATOR`, shared with
`CREATE_FROM_FILE`) asks for a session creator over the child (§ Session creator): the reply carries
it as its last cap, a `SEND|GRANT` with every right of the kind. procmgr honours it only from a
fatal service (**Fatal flag** above) or the un-badged creator, the whole set that can mint the kind:
init, and devmgr, vfsd and svcmgr, which init creates with `CREATE_FATAL`. From any other creator,
the holder of a session creator among them, procmgr replies `INVALID_ARGUMENT` before any resource
is acquired. The set is acceptable because each member is already in the system's trusted base:
devmgr, vfsd and svcmgr are fatal services, whose death is system death
([docs/supervision.md](../../../docs/supervision.md) § Fatal Services), init creates them, and each
already holds authority over processes beyond a session creator's. Of those, svcmgr alone sets the
flag, on the create of a recipe that asks for it, which it sends on its own badged cap, so the child
sits under svcmgr's node and band like the rest of svcmgr's services. It refuses the flag with
`CREATE_DMA_HOLD` the same way: the reply would carry five caps, past `MSG_CAP_SLOTS_MAX` (4). When
the kind cannot be minted (procmgr's `CSpace` short of a slot), the create fails with
`OUT_OF_MEMORY` and the child is destroyed. `CREATE_FROM_APP` refuses the bit (§ Label 39).

**Named-creator flag.** The label's bit 42 (`CREATE_CREATOR_NAMED`, shared with `CREATE_FROM_FILE`
and `CREATE_FROM_APP`) says the creator endpoint the request carries serves named rounds: procmgr
writes the child's `creator_rounds` `CREATOR_ROUNDS_NAMED` in place of `CREATOR_ROUNDS_OWN`, so
its runtime takes them before `main` ([abi/process-abi](../../../abi/process-abi/README.md)), as
`CONFIGURE_CREATOR` naming that protocol would (§ Label 37), in the create itself. A creator that
holds no process handle, the launcher handle's holder of § Label 39, has no other way to name the
protocol. procmgr refuses the bit with `INVALID_ARGUMENT` before any resource is acquired on a
create that carries no creator endpoint, where it names nothing, and with `CREATE_RESTORE`, whose
child takes no rounds (`procmgr_process_table::creator::create_rounds`). std's spawn sets it when
it passes descriptors ([runtime/ruststd](../../../runtime/ruststd/README.md) § Descriptors).

**Scheduling fields.** Bits `[18..23]` (`CREATE_PRIORITY`) and `[23..28]`
(`CREATE_BAND_MAX`) of the label window — shared by `CREATE_PROCESS` and
`CREATE_FROM_FILE` — carry the child's scheduling placement; bits 38, 39 and `[43..64]`
remain reserved and MUST be zero, which keeps a future field addition provably
additive: procmgr refuses bits 38, 39 and `[43..48]` with `INVALID_ARGUMENT`, and
its request gate bits `[48..64]` with `REQUEST_REFUSED`, as an unknown label
(§ Messages). Resolution, against the **creator's band ceiling** (badge 0 = init,
ceiling `sched_policy::PROCMGR_PRIORITY` (27), so no band procmgr mints reaches
`MEMMGR_PRIORITY` (28), which only memmgr's receive threads run at after init's
reap; a badged caller's ceiling is its own minted `band_max`; a badge that names no
live process is refused, as **Memory max and reserve** above says):

| Field | 0 (unspecified) | Nonzero |
|---|---|---|
| `CREATE_BAND_MAX` | copy of the creator's band | `[1, band_max]`; must be ≤ the creator's ceiling |
| `CREATE_PRIORITY` | `DEFAULT_SPAWN_PRIORITY` clamped to the band | must be ≤ the resolved `band_max` (so the child's own band always covers its starting level) |

Violations reply `INVALID_ARGUMENT` before any resource is acquired. On success procmgr creates the
child's initial thread at the resolved priority (via its own baseline `SchedControl`), mints the
child's band into `ProcessInfo.sched_control_cap`, the baseline's levels up to `band_max` as a range
capability in the child's `CSpace` (`SYS_CAP_DERIVE`), which no ceiling lets reach the baseline's
top, and records the resolved priority in `ProcessInfo.initial_priority` so the runtime spawns
further threads at the same level by default, unless
`std::os::seraph::thread::BuilderExt::spawn_at_priority` places one elsewhere in the band.

### Label 2: `START_PROCESS`

Start a previously created (suspended) process. The caller must have
completed any `CONFIGURE_PIPE` and `CONFIGURE_NAMESPACE` calls before calling
this operation. procmgr copies the namespace caps installed by
`CONFIGURE_NAMESPACE` into the child's CSpace and `ProcessInfo`, configures the
thread, and starts it.

A process `CREATE_FROM_APP` or `CREATE_UNSEALED` made (§ Label 39, § Label 62) starts only once a
view installer committed its view (§ Label 50): until then procmgr refuses the start `VIEW_PENDING`,
and nothing changes, so the start may be sent again after the commit. At the start procmgr copies
the committed view into the child's CSpace: the root and cwd caps as `system_root_cap` and
`current_dir_cap`, the bundle as `bundle_cap`, each a `SEND|GRANT`, and the granted table as
`ProcessInfo.granted`, each cap with the rights it was granted with
([abi/process-abi](../../../abi/process-abi/README.md)). A granted entry whose capability its holder
revoked since the install is left out of the table, the rest kept in order, as the revoke would have
taken it from the child after the start: sessiond's copy of a server-session endpoint whose server
closed between the leader's create and its start is one. The copies are made all or none, and
procmgr deletes its own afterwards. A view with no cap copies nothing.

**Request:**

| Field | Value |
|---|---|
| endpoint | Process handle (badged endpoint from the create reply's cap[0]), or a launcher handle carrying `LAUNCHER_RIGHT_START` (§ Messages) |
| label | 2 |
| data[0], data[1] | Optional, both or neither: the number the creator gives the child, then its own number, each fitting a `u32` |

The process is identified by the badge embedded in the endpoint capability.

**Numbers.** With the two words procmgr writes them into the child's `ProcessInfo` as `number` and
`parent_number` at the start ([abi/process-abi](../../../abi/process-abi/README.md)); without them
both stay 0. They are the creator's word, its own numbering of the children it starts
([runtime/ruststd](../../../runtime/ruststd/README.md) § Process numbers), and grant nothing:
procmgr checks only their form, none or two words, each fitting a `u32`
(`procmgr_labels::start_numbers`), validates nothing else about them, and keeps them nowhere but the
child's `ProcessInfo` page; no label reads them back. The request gate refuses more than two words,
and procmgr refuses one word, or a word past `u32::MAX`, with `INVALID_ARGUMENT` before the start,
which changes nothing.

**Reply (success):**

| Field | Value |
|---|---|
| label | 0 (success) |

**Reply (error):**

| Field | Value |
|---|---|
| label | Nonzero error code |

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY` | Installing the namespace caps, the view's caps, the log cap or the numbers in the child failed; or, in a stopped job (§ Jobs), procmgr's `CSpace` refused the copy of the space's cap the hold names, and nothing changed |
| 3 | `THREAD_CONFIGURE_FAILED` | `thread_configure_with_tls` failed |
| 4 | `INVALID_BADGE` | No live process carries the given badge, or a destroy has marked it |
| 5 | `ALREADY_STARTED` | Process was already started |
| 6 | `THREAD_START_FAILED` | `thread_start` failed with an error other than `Interrupted`, which procmgr retries |
| 7 | `INVALID_ARGUMENT` | The data words are not none or two numbers that each fit a `u32` (**Numbers** above) |
| 20 | `SPACE_HELD` | The process's job is stopped (§ Jobs), and the kernel refused the hold of its space, as for `STOP` (§ Label 41); nothing was started and nothing changed, so the start may be sent again |
| 30 | `VIEW_PENDING` | `CREATE_FROM_APP` or `CREATE_UNSEALED` made the process, and no view installer has committed its view (§ Label 50) |
| 35 | `LOG_SOURCE_UNSET` | The process was created on a session creator or a tree creator, and its `CONFIGURE_TREE` has not committed a log source (§ Label 51); nothing was started |

### Label 3: `RELEASE_HOLD`

Release the held memory reclaim of a torn-down child created with
`CREATE_DMA_HOLD` (§ Label 1, **DMA hold flag**). Sent on the child's release
token, the create reply's cap[2], with no data words or caps. procmgr marks the held record
released; a teardown thread then sends memmgr `PROCESS_DIED` for the child's memmgr badge, deletes
procmgr's copy of the child's badged memmgr SEND, and drops the record, so memmgr returns the
child's frames to its free pool. The reply does not wait for that.

The request gate serves the label on a badge of kind `procmgr_labels::RELEASE_TOKEN` alone, and
procmgr looks the child up by its identity. It refuses any other sender carrying the child's badge,
its process handle and the child's own procmgr cap included, however the child granted a copy onward
before it died, and the hold stays. Like every badge-gated label, the token can be minted by a
holder of an un-badged SEND on procmgr's endpoint, which only init and svcmgr hold (§
`REGISTER_INIT_TEARDOWN`).

procmgr takes the release once the child is stopped for good, which the reply to a `DESTROY_PROCESS`
of it follows (§ Label 8), so a creator that destroys the child and then releases its hold is never
refused, whether or not procmgr had reaped the child already. The child's kernel objects may not be
released by then: procmgr sends the `PROCESS_DIED` after them ([README.md](../README.md) § Process
Ends), so memmgr takes no frame back that the child's page tables still name. A release of a child
that still runs, that was never started or never held, or whose hold was released already changes
nothing. procmgr never hands a held record's badge to a new child.

**Reply:**

| Field | Value |
|---|---|
| label | 0 (success): the held reclaim is released; or a nonzero error code |

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_BADGE` | procmgr holds no reclaim for the token's child, or the child is not stopped |


### Label 8: `DESTROY_PROCESS`

Destroy a process together with every process below it (§ Process Tree). Sent on the process handle
with no data words or caps. On a handle that names a job, every process of the job is destroyed
instead, as `DESTROY_JOB` destroys it (§ Jobs, § Label 53). procmgr marks the subtree first, in
one hold of its table lock, and from then on refuses a create from any process of it, then stops the
process the handle names, and replies. The rest follows the reply, on threads of its own
([README.md](../README.md) § Process Ends): procmgr stops every process below it, and tears each
process of the subtree down after those below it. A teardown removes the process entry, revokes and
deletes the process's `Thread`, `CSpace`, `AddressSpace`, `ProcessInfo` Memory cap, and TLS Memory
cap, deletes any namespace caps never consumed by `START_PROCESS`, sends memmgr `PROCESS_DIED` for
its memmgr badge, unless it was created with `CREATE_DMA_HOLD` and started, whose reclaim waits for
`RELEASE_HOLD` (§ Label 3), and posts its end to its death relay (§ Label 1, **Death relay**), its
end queue (§ Label 29) and its observers (§ Label 44). A process that has already ended, by an exit
of its main thread, or by a terminal fault or a `sys_aspace_exit` of any of its threads, and that
procmgr has not reaped yet, is marked as its reap marks it instead, in the same hold of the table
lock, with the reason it ended with: its children are re-parented, or destroyed when it was created
contained, as at its reap (§ Process Tree), so whether the destroy or the reaper comes first changes
nothing.

**Reply:** label 0 (success), always. An unknown or already-destroyed badge is a no-op, answered the
same way. At the reply, on a handle that names one process:

- No thread of the named process runs, and none runs again, also when another destroy, its exit or
  the reaper ended it first.
- Every process below it is marked, and none of them starts or creates another. They are stopped
  soon after the reply. A process waits for the stops of its own tree marked before it, and for one
  stop of each other tree that has any, each at most one hold of a process and the end of one change
  of its holds in flight. It is queued behind no teardown, but a stop can wait for one syscall, or
  one batch of a long one, of a teardown's release that holds the CPU ([README.md](../README.md) §
  Process Ends, What a stop waits for). `QUERY_PROCESS` can answer `ALIVE` for one meanwhile.
- What the subtree held may not be back: its memory, its capabilities, and a receive one of its
  threads was parked in, which stays on its endpoint and can take a message that no one then
  answers, until the process's teardown. The named process's end is posted once memmgr has reclaimed
  the whole subtree, apart from a reclaim held for `RELEASE_HOLD` and a child whose create is
  unanswered (§ Process Tree). A caller that needs those back binds an observer (§ Label 44) before
  the destroy and waits for its post. A teardown takes as long as what the process held makes it,
  and waits for at most one teardown of each other tree of its kind (a session's, or one outside
  every session) and for those of its own tree marked before it, and its release runs in the fair
  class, below the services' levels ([README.md](../README.md) § Process Ends), so the wait has no
  bound procmgr can state.

### Label 9: `QUERY_PROCESS`

Query a process's state without blocking on a death event. Sent on the process
handle with no data words or caps.

**Reply:**

| Field | Value |
|---|---|
| label | 0 (success) |
| data[0] | State: 0 `ALIVE`, 1 `CREATED` (not yet started), 2 `UNKNOWN` (no entry; reaped or destroyed more than `RECENT_EXIT_RETENTION_NS` ago, dropped early under heap exhaustion, or never valid), 3 `EXITED` |
| data[1] | Kernel-encoded exit reason when `data[0]` is `EXITED`; 0 otherwise |

A live entry any of whose threads ended its address space (its recorded end), or whose main thread
the kernel reports as exited, answers `EXITED` before procmgr reaps it, with the end's reason, the
process's first end by a fault or a `sys_aspace_exit` whichever thread made it, or else, when the
space has not ended, the main thread's. The first such answer fixes the reason: later answers repeat
it, and procmgr tears the process down with it, so a worker's end of the address space after a
main-thread `sys_thread_exit` this answer reported changes nothing. Without an earlier answer,
procmgr reaps with the same reading, made at the reap, whichever death post arrives first. Either
way the relay, the end queue, logd and this answer agree. After the reap, or after a
`DESTROY_PROCESS` teardown, the badge answers `EXITED` for `RECENT_EXIT_RETENTION_NS` (30 s) of
monotonic time, however many other processes die in the window, while procmgr's heap can hold their
records, and `UNKNOWN` after that. Retention is best-effort: when the heap cannot hold a new record,
the oldest record makes room (or, with none held, the new one is dropped), so such a badge can
answer `UNKNOWN` early. A destroyed process's reason is the one a live entry would have answered,
else `EXIT_KILLED`.

### Label 11: `CONFIGURE_PIPE`

Install one direction's shmem-backed stdio pipe on a created, not yet started
child. Sent on the process handle.

**Request:**

| Field | Value |
|---|---|
| label | 11 |
| data[0] | Direction: 0 `PIPE_DIR_STDIN`, 1 `PIPE_DIR_STDOUT`, 2 `PIPE_DIR_STDERR` |
| data[1] | Ring byte capacity (informational; the spawner has already initialised the `SpscHeader`) |
| cap[0] | Memory capability for the shmem ring page |
| cap[1] | Data-available notification capability |
| cap[2] | Space-available notification capability |

procmgr copies each cap into the child's CSpace and writes the slots into the
direction's `<dir>_memory_cap`, `<dir>_data_notification_cap`, and
`<dir>_space_notification_cap` fields of the child's `ProcessInfo`, then deletes
its own copies. It deletes every cap the request carried on success and on every failure. Every
check precedes the copies, and a copy that fails revokes the copies already made, so a refused call
installs nothing in the child. A spawner calls this once per piped direction. A second call for a
direction already configured is refused, since procmgr cannot remove the earlier triple from the
child's CSpace.

**Error codes:** 2 `OUT_OF_MEMORY` (mapping or `cap_copy` failed), 4
`INVALID_BADGE`, 5 `ALREADY_STARTED`, 7 `INVALID_ARGUMENT` (a null cap, an unknown direction, or a
direction already configured).

### Label 12: `CONFIGURE_NAMESPACE`

Install the namespace caps a created, not yet started child receives. Sent on
the process handle. procmgr holds no namespace cap of its own. This call is the
only path that installs `ProcessInfo.system_root_cap` and
`ProcessInfo.current_dir_cap` in a child `CREATE_PROCESS` or `CREATE_FROM_FILE`
made, and without it both stay zero there. A child `CREATE_FROM_APP` or
`CREATE_UNSEALED` made has no process handle to send it on, and takes both from
its committed view at the start (§ Label 2, § Label 50).

**Request:**

| Field | Value |
|---|---|
| label | 12 |
| cap[0] | Root namespace cap for the child (mandatory) |
| cap[1] | Current-directory cap for the child (optional; absent leaves `current_dir_cap` zero) |

procmgr stores the caps, deletes any previously installed pair, and copies them into the child's
CSpace at `START_PROCESS`, each with the `SEND` and `GRANT` rights it carries. The grant right is
what a create in the anchor directory needs: the create carries the process's filesystem session
cap, which the kernel moves only through a cap with `GRANT`
([services/fs/docs/fs-driver-protocol.md](../../fs/docs/fs-driver-protocol.md#label-13-fs_create) §
Label 13). A `SEND`-only copy would withhold nothing a lookup does not hand back, since every cap a
lookup through the anchor returns carries `SEND_GRANT`. It does not validate cap shape. The call
moves the caps out of the caller's CSpace, and procmgr consumes them on success and failure alike,
so a caller that keeps its own root or current-directory cap derives a copy and sends that.

**Error codes:** 4 `INVALID_BADGE`, 5 `ALREADY_STARTED`, 7 `INVALID_ARGUMENT` (a null cap[0]).

### Label 37: `CONFIGURE_CREATOR`

Install a creator endpoint on a created, not yet started child whose create carried none. Sent
on the process handle. A child takes its creator endpoint one of two ways, which exclude each
other: the create's cap[1], or this request, which a creator sends when its create has no room
for that cap (sessiond's leader create carries four tail caps).

**Request:**

| Field | Value |
|---|---|
| label | 37 |
| data[0] | The rounds protocol the creator serves on the endpoint: 0 `CREATOR_ROUNDS_OWN` (the child's code takes its rounds) or 1 `CREATOR_ROUNDS_NAMED` (the runtime takes named rounds before `main`; [abi/process-abi](../../../abi/process-abi/README.md)) |
| cap[0] | An endpoint capability with the `SEND` right |

procmgr copies the cap into the child's CSpace with the rights it carries, through an
intermediate of its own, so the child's copy descends from the cap the creator sent and a revoke of
that cap's ancestors reaches it. It writes the slot to `ProcessInfo.creator_endpoint_cap` and
the protocol to `creator_rounds`. It deletes every cap the request carried, on success and on
every failure. Every check precedes the copy, so a refused call installs nothing.

**Error codes:** 2 `OUT_OF_MEMORY` (mapping or `cap_copy` failed), 4 `INVALID_BADGE`, 5
`ALREADY_STARTED`, 7 `INVALID_ARGUMENT` (a cap that is not an endpoint SEND, an unknown protocol,
`CREATOR_ROUNDS_NAMED` for a child `CREATE_RESTORE` made, which resumes past the startup that takes
the named rounds, or a child that already holds a creator endpoint, from its create or an earlier
call).

### Label 13: `CREATE_FROM_FILE`

Create a suspended process from an ELF binary the caller has already resolved: the caller walks its
own namespace cap to the binary node and transfers the resulting file cap. procmgr opens it
(`FS_OPEN`) in a session of its own with the file's server (**Read session**), copies the signed
object out with `FS_READ_MEMORY` against its own open and verifies it (§ Image Verification), and
never holds a namespace cap of its own. Loading, the **Pinned flag**,
the **Death relay**, **Containment**, **Private image**, **Restore**, **Memory max and reserve**,
the **Fatal flag**, the **Session-creator flag**, the **Scheduling fields**, and **argv and env**
are as for `CREATE_PROCESS`.

**Request:**

| Field | Value |
|---|---|
| label bits `[0..16]` | 13 |
| label bits `[16..38]` | As for `CREATE_PROCESS` |
| label bits 38, 39 | Reserved, zero, as for `CREATE_PROCESS` |
| label bit 40 | `CREATE_FATAL`, as for `CREATE_PROCESS` (**Fatal flag**, § Label 1) |
| label bit 41 | `CREATE_SESSION_CREATOR`, as for `CREATE_PROCESS` (**Session-creator flag**, § Label 1) |
| label bit 42 | `CREATE_CREATOR_NAMED`, as for `CREATE_PROCESS` (**Named-creator flag**, § Label 1) |
| label bits `[43..64]` | Reserved, zero |
| data[0] | `file_size` in bytes, from the caller's `NS_LOOKUP` size hint: the signed object's length, 1 to `procmgr_labels::READ_VERIFIED_IMAGE_MAX` (16 MiB) (§ Image Verification) |
| data[1..5] | When `CREATE_ARGV_ENV` is set: the `ArgvEnvHeader`, as for `CREATE_PROCESS` |
| data[1], or data[5] with `CREATE_ARGV_ENV` | When `CREATE_MEMORY_MAX` is set: the child's memory max in pages, as for `CREATE_PROCESS` |
| the words after them | The name block: the file's install path (§ Image Verification) |
| cap[0] | File cap for the binary, with Grant, as a node cap has it (`SEND_GRANT`): the read session's `FS_SESSION` and `FS_OPEN` move a cap on it (**Read session**), so a cap without Grant fails the create with `IO_ERROR` |
| cap[1] | Optional creator endpoint, copied into the child's `ProcessInfo.creator_endpoint_cap`, its `creator_rounds` as for `CREATE_PROCESS` |
| the cap before the argv/env cap or the checkpoint's object handle, or before the relay without either, or last without any | When `CREATE_CHARGE_NODE` is set: the charge node's handle, as for `CREATE_PROCESS` |
| next-to-last cap, or last without a relay | When `CREATE_ARGV_ENV` is set: the argv/env Memory cap; when `CREATE_RESTORE` is set: the checkpoint's object handle; as for `CREATE_PROCESS` |
| last cap | When `CREATE_DEATH_RELAY` is set: the death-relay cap, as for `CREATE_PROCESS` |

procmgr deletes the file cap once it has opened it, `FS_CLOSE`s and deletes its open and ends its
read session once the object is copied, whether the copy succeeds or fails, and deletes its copies
of the creator endpoint, the argv/env cap and the charge node's handle memmgr did not take, and any
cap the layout does not name; a request refused before the open deletes the file cap unopened. The
death-relay cap is kept or deleted as for `CREATE_PROCESS` (§ Label 1, **Death relay**), the file
cap standing in for cap[0].

**Read session.** A file server records each open, and the page the opener holds, in a session
charged to the opener's client ([fs-driver-protocol.md](../../fs/docs/fs-driver-protocol.md) § Label
23), and procmgr starts one on the file cap for each read and ends it after the read. It makes a
sub-node of the account the copy is granted on (`CREATE_SUB_NODE` on that account's memmgr SEND: the
child's for a create), with a max of `READ_SESSION_MAX_PAGES` (2 pages,
`process-table/src/fs_reads.rs`), in the system reserve (`SUB_NODE_RESERVE`) when the account's node
is a reserve node, a child created with `CREATE_RESERVE` or a reserve sender of `READ_VERIFIED`, so
the create of a reserve service is backed from the reserve while memory is critical, as its own
pages are, and outside it otherwise. The server's side of such a read takes no memory outside the
reserve either: the root mount's file server is a reserve node, and the walk to a binary a first
start reached takes no new page of it
([memory-pool.md](../../memmgr/docs/memory-pool.md) § Distribution policy, **System reserve**). It
sends a charge-only handle to it (`NODE_CHARGE_HANDLE`) in `FS_SESSION`, and opens the file with the
session cap. Once the copy is done it deletes the session's liveness cap and then `FS_CLOSE`s the
open, the session's last, so the server ends the session before it replies (fs-driver-protocol.md §
Label 3) and the charge is back on the account before procmgr answers the request; it then releases
the sub-node (`NODE_RELEASE`) and deletes its handle, which ends the session at the server's next
sweep when the close did not reach it. The max is what one read costs on every file server: one page
records the session, its one open and the lent page procmgr holds, and the lent page itself is the
second. procmgr holds one lent page at a time: it unmaps the page, deletes its cap and has the reply
of `FS_RELEASE_MEMORY` before it asks for the next, and by that reply the server has given the page
back or keeps it as the one the session's next read lends. A page a release did not give back stays
charged, and the next read is refused at the max. procmgr sets the max because the node is not its
own but the creator's, charged per read; it bounds what a server procmgr does not trust can charge
the account for a read, and so what one read can take of the reserve, at most 16 pages (a build-time
assertion). A max refusal of the session, the open or a read (`fs_errors::LIMIT`) fails the create
with `LIMIT`; a want of memory (`fs_errors::OUT_OF_MEMORY`: the session's page refused outside the
reserve while memory is critical, or the server's own memory refused) fails it with `OUT_OF_MEMORY`,
as a refusal of the copy's own pages would, so svcmgr's memory wait holds a restart it refuses
outside the reserve
([services/svcmgr/docs/restart-protocol.md](../../svcmgr/docs/restart-protocol.md) § Decision tree,
**The memory wait**). The fat driver answers a reserve account's read `OUT_OF_MEMORY` only for
memory of the reserve ([storage-layout.md](../../fs/fat/docs/storage-layout.md) § Components). A
refusal of the sub-node or its handle fails the create as a refusal of the copy does. The file cap's
server is the caller's to choose, so procmgr bounds each call it makes on the file cap and on its
open (`FS_SESSION`, `FS_OPEN`, `FS_READ_MEMORY`, `FS_RELEASE_MEMORY`, `FS_CLOSE`) at
`FILE_CAP_CALL_TIMEOUT_MS` (10 s): an `FS_SESSION`, an `FS_OPEN` or a read the server has not
answered by then fails the create with `IO_ERROR`, as a refused one does (so does a read that passes
its deadline, § Requests that wait on a sender's server), and an unanswered release or close is
given up as a failed one is. procmgr makes no further read of the file once one has failed or gone
unanswered, so a server that stops answering costs the create one such wait on its reads. The create
is one of the requests that wait on a sender's server, admitted after `CREATE_PROCESS`'s checks or
refused `BUSY` with its caps (§ Requests that wait on a sender's server).

**Reply (success):** as for `CREATE_PROCESS` (data[0] the max the child's
budget node took, cap[0] process handle, cap[1] child `Thread` cap, and, with
`CREATE_DMA_HOLD`, cap[2] the release token),
including the destruction of a child whose reply caps cannot be delivered. A
failed creation releases what procmgr acquired for the child, its memmgr record
included, as for `CREATE_PROCESS`.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 1 | `INVALID_ELF` | The verified body's ELF validation or relocation failed (the TLS block's checks aside, see `OUT_OF_MEMORY`), or the image has more than `LOAD_SEGMENTS_MAX` (64) `PT_LOAD` segments or takes more than `IMAGE_PAGES_MAX` (16,384) pages in memory ([docs/limits.md](../../../docs/limits.md) § 2.4 Userspace Compile-Time Constants), or two of its segments touch one page, or one is both writable and executable |
| 2 | `OUT_OF_MEMORY` | procmgr's own `CSpace` is short of its headroom and its top-up was refused ([README.md](../README.md) § CSpace headroom), or memory-cap, kernel-object, heap or badge allocation failed, the copy of the object among them, for a reason other than a max (`LIMIT`), the main thread's TLS block could not be built (an oversized or overaligned `PT_TLS`, or a mapping), the stack or IPC-buffer pages could not be mapped, the pager of a child that attaches a shared image or is restored could not be bound (§ Label 1, **Pinned flag**), the file's server refused the read session, its open or a read for want of memory, the session's page or its own (`fs_errors::OUT_OF_MEMORY`, **Read session**), or, with `CREATE_DMA_HOLD`, the room for the child's held reclaim or the derivation of its release token (the child, never started, is destroyed and its pages returned) |
| 7 | `INVALID_ARGUMENT` | cap[0] is null, `file_size` zero or past `READ_VERIFIED_IMAGE_MAX`, no name block or a name not in the canonical form (§ Image Verification), `CREATE_DEATH_RELAY`, `CREATE_ARGV_ENV`, `CREATE_CHARGE_NODE` or `CREATE_RESTORE` set without a cap of its own that is not null, reserved label bits below 48 (38, 39, `[43..48]`) set (the request gate refuses one from 48 up as an unknown label, § Messages), `CREATE_CREATOR_NAMED` without a creator endpoint or with `CREATE_RESTORE` (Label 1's **Named-creator flag**), `CREATE_PHYS_ACCESS` from a creator that is not phys-class (Label 1's **Physical-address flag**), a badge that names no live process or one a destroy has begun on before the reply delivers the child, a destroy that marked the child itself before the reply delivered it (§ Process Tree), `CREATE_MEMORY_MAX` without its data word, or `CREATE_RESERVE` from a creator outside the system reserve or with `CREATE_CHARGE_NODE` (Label 1's **Memory max and reserve**), `CREATE_FATAL` from a creator other than the un-badged one (Label 1's **Fatal flag**), `CREATE_SESSION_CREATOR` from a creator that is not a fatal service or with `CREATE_DMA_HOLD` (Label 1's **Session-creator flag**), `CREATE_DMA_HOLD` from a creator that is not a fatal service (Label 1's **DMA hold flag**), the scheduling fields violate the resolution rules (band above the creator's ceiling, or priority above the resolved band), or the argv and env violate the rules of **argv and env** (§ Label 1), `CREATE_RESTORE` comes with `CREATE_ARGV_ENV`, `CREATE_PINNED`, `CREATE_PHYS_ACCESS` or `CREATE_DMA_HOLD`, or memmgr takes its handle for no object handle (**Restore**, § Label 1) |
| 10 | `IO_ERROR` | The `FS_SESSION` or the `FS_OPEN` of the file cap failed, for a reason other than a max (`LIMIT`) or a want of memory (`OUT_OF_MEMORY`), or went unanswered for `FILE_CAP_CALL_TIMEOUT_MS`, or the whole read passed its deadline (`FILE_REQUEST_DEADLINE_MS`, 30 s from admission, and more for a fatal service; § Requests that wait on a sender's server, **The file read's deadline**), or the object's bytes did not all arrive: an `FS_READ_MEMORY` against procmgr's open failed for such another reason, went unanswered for that long or returned zero bytes before `file_size`, its cache page could not be mapped, or its reply named a range past that page |
| 11 | `MAP_FAILED` | A copy frame or a segment could not be mapped |
| 12 | `INSUFFICIENT_RIGHTS` | Rights derivation failed during segment load |
| 13 | `UNAUTHORIZED` | With `CREATE_RESTORE`: as for `CREATE_PROCESS` (§ Label 1) |
| 14 | `ARGV_ENV_STILL_MAPPED` | As for `CREATE_PROCESS` (§ Label 1, **argv and env**) |
| 18 | `SIGNATURE_REFUSED` | As for `CREATE_PROCESS` (§ Image Verification) |
| 21 | `LIMIT` | As for `CREATE_PROCESS` (§ Label 1), or the max of the read session's node or of an ancestor's refused the session, the open or a read (**Read session**) |
| 23 | `NOT_RESTORABLE` | With `CREATE_RESTORE`: the object carries no checkpoint mark, or is not a complete checkpoint of the verified body (**Restore**, § Label 1) |
| 24 | `RELEASE_NOT_SERVED` | As for `CREATE_PROCESS` (§ Image Verification) |
| 29 | `BUSY` | The sender has a request that waits on a server it chose in flight, or `WAITS_MAX` such requests are in flight, or, for a sender other than the fatal services, `OTHERS_MAX` such requests of the other senders, or one of its process tree's, or no more free places than the trees refused before its own; the reply carries back the request's caps (§ Requests that wait on a sender's server) |

### Label 25: `BIND_DEATH_OBSERVER`

Bind the caller's event queue as a terminal-end death observer on the address space of the child a
process handle names, so the creator sees the first terminal fault or exit in any of the child's
threads, not only in the main thread its `Thread` cap observes. procmgr keeps the address space's
`Control` right, which binding such an observer needs
([docs/capability-model.md](../../../docs/capability-model.md#address-space) § Address Space), and
makes the bind on the creator's behalf. A creator may send it any number of times while the child
lives, before or after `START_PROCESS`, each with its own queue and correlator. devmgr uses it for
each driver it spawns, and svcmgr for each service it launches or restarts and for devmgr and vfsd,
whose process handles init endows.

**Request:**

| Field | Value |
|---|---|
| sent on | the child's process handle |
| data[0] | correlator: the word every post of this observer carries beside the exit reason |
| cap[0] | a cap on the observing `EventQueue` carrying `POST` |

procmgr binds the queue with `cap_bind_death` and deletes its copy of the cap on every
outcome. Once bound, the first terminal end of any thread of the child, a fault or a
`sys_aspace_exit`, posts the death entry `(exit reason, correlator)` to the queue, once: a later end
posts nothing ([syscalls.md](../../../core/kernel/docs/syscalls.md) § `SYS_CAP_BIND_DEATH`
(47)). A child that has already ended posts its retained reason at once, so a bind that follows the
end loses nothing. The binding takes one death-observer node of the queue's pool until the child's
address space is torn down (none when the bind follows the end). Only a terminal end posts:
`sys_thread_exit` posts only to the exiting thread's observers, and a teardown (`DESTROY_PROCESS`,
or procmgr's reap) posts to neither
([docs/process-lifecycle.md](../../../docs/process-lifecycle.md#exit-reason) § Exit reason). A fault
or `sys_aspace_exit` of the main thread that is its address space's first terminal end posts both to
this observer and to the main thread's observers; a later one posts only to the main thread's
observers.

**Reply:** label 0 (success), or an error code.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY` | The queue has no free death-observer node |
| 4 | `INVALID_BADGE` | The handle names no live process: it was torn down, or never created |
| 7 | `INVALID_ARGUMENT` | cap[0] is not an `EventQueue` cap carrying `POST` |


---

## Process Tree

procmgr records each process's **parent**: the process whose request created it, named by the
badge of the procmgr cap the create came on (the creator's own cap or the creator's handle on
it), or none for a child of the un-badged creator (init, or svcmgr's mint source). A create
reserves its child's badge with the creator recorded beside it, and the child's entry takes the
parent from that reservation when it is recorded. Every recorded parent names a live process. The
parent link is the session model's process tree
([docs/session-supervision.md](../../../docs/session-supervision.md#procmgr-mechanism)
§ procmgr Mechanism): a supervisor that destroys a process destroys everything it started.

- **Re-parenting.** When a process ends, by an exit or a terminal fault, each of its children, and
  each create it has in progress, takes the dead process's parent as its parent, which by the
  invariant is its nearest live ancestor, or none. A re-parented child loses its death relay
  (§ Label 1, **Death relay**). A child's memmgr budget node stays where it was made, so its pages
  still count in every ancestor's subtree usage.
- **Containment.** When a process created with `CREATE_CONTAIN` ends, by an exit, a fault or a
  destroy, procmgr destroys what is left of its subtree instead of re-parenting its children, as
  it does when the process's new parent is itself being destroyed. Re-parenting therefore never
  moves a process out of the subtree of a live contained ancestor.
- **Subtree destroy.** `DESTROY_PROCESS` (§ Label 8) and `DESTROY_CHILD` (§ Label 28) mark the
  process and every process below it, and every create one of them has in progress, in one hold of
  procmgr's table lock; each marked process is then stopped, and torn down after those below it (§
  Label 8). From the mark on, procmgr refuses a create from a marked process with
  `INVALID_ARGUMENT`, as from a badge that names no live process, and a marked create's child is
  destroyed when it is built, its create refused the same way, so no process escapes the destroy by
  creating a child during it. A child built but whose create procmgr has not answered yet is its
  create's until the reply delivers its handle: procmgr makes that reply under its table lock, so a
  destroy marks the child either before it, when the create is refused the same way and the child
  destroyed without posting to the creator's relay, or after it, when the child is torn down as any
  other. `LIST_CHILDREN` lists no marked process, and `START_PROCESS` refuses one with
  `INVALID_BADGE`. Each destroyed process posts its end to its relay and end queue. A destroy of a
  process that has already ended, before procmgr reaped it, marks it as that end's reap (§ Label 8).

### Label 27: `LIST_CHILDREN`

| Field | Meaning |
|---|---|
| label | `procmgr_labels::LIST_CHILDREN` (27) |
| sent on | the process's handle, or its launcher handle carrying `LAUNCHER_RIGHT_LIST_CHILDREN` |
| `data[0]` | `0` to start the walk, `1` to resume after the badge in `data[1]` |
| `data[1]` | The cursor badge when `data[0]` is `1` |
| caps | None |

Reply `SUCCESS` with `data[0]` = the page's count, then, for each child of the process above the
cursor in ascending badge order, `LIST_CHILDREN_WORDS_PER_ENTRY` (11) words: a `LIST_PROCESSES`
entry (its badge and its name, § Label 23), then the pages charged to its memmgr budget node and
every node below it (`procmgr_labels::pack_child_entry`, `unpack_child_entry`). A child is a
process whose parent the process is, by creation or by re-parenting, and no destroy has marked. A
page holds at most `LIST_CHILDREN_PAGE` (`(MSG_DATA_WORDS_MAX - 1) / 11` = 5) entries; a page
shorter than that ends the walk, as for `LIST_PROCESSES`. procmgr reads each child's subtree pages
after it releases its table lock, as `data[2]` of a memmgr `QUERY_MEMORY_USAGE` over a copy of
the memmgr SEND it holds for the child, which carries the child's memmgr badge
([memmgr IPC Interface](../../memmgr/docs/ipc-interface.md)); a child memmgr no longer knows, or a
failed query, reports `0`. Refusals: `INVALID_BADGE` when the handle names no live process;
`INVALID_ARGUMENT` for a `data[0]` other than 0 or 1.

### Label 28: `DESTROY_CHILD`

| Field | Meaning |
|---|---|
| label | `procmgr_labels::DESTROY_CHILD` (28) |
| sent on | the parent's handle, or its launcher handle carrying `LAUNCHER_RIGHT_DESTROY_CHILD` |
| `data[0]` | The badge of one child of the process, as `LIST_CHILDREN` lists it |
| caps | None |

Destroy the named child together with every process below it, as `DESTROY_PROCESS` destroys a
process (§ Label 8), a child that has already ended included. The check that the badge names a child
and the mark of its subtree are one hold of the table lock, so a re-parenting cannot move the child
out from under the check. The handle is the authority: its holder may already destroy the parent
with every process below it, and the badge only names one of its children. Replies `SUCCESS` as
`DESTROY_PROCESS` does, with the child stopped and the rest of its subtree marked; `INVALID_BADGE`
when `data[0]` names no live child of the process, a grandchild or a child that has a mark already
among them. A child already marked is stopped before that reply too, so a caller refused because its
child had ended knows that no thread of it runs.

### Label 29: `REGISTER_END_QUEUE`

| Field | Meaning |
|---|---|
| label | `procmgr_labels::REGISTER_END_QUEUE` (29) |
| caller's cap badge | The sender's own process badge (its `ProcessInfo.procmgr_endpoint_cap`) (§ Messages) |
| `data[0]` | The correlator every post to the queue carries |
| cap[0] | A cap on an `EventQueue` carrying `POST`, the end queue |

The sender registers an end queue on itself. procmgr posts the process's end to it once, as the
entry `(reason, correlator)`, with the reason and at the point it posts to a death relay (§ Label 1,
**Death relay**): the exit reason or fault class at the reap, or the destroyed process's reason
after a destroy, whoever caused it. procmgr learns of every end, since it reaps each process through
its own death observers and makes each destroy, so the holder of the queue's receive right learns of
the end whoever caused it. A process registers one queue for its life: procmgr refuses a second with
`END_QUEUE_PRESENT`, so no process replaces the queue another holder watches its end through.
procmgr does not check the cap's type or rights: a cap that is no `POST` cap on an event queue is
kept as the queue, and the post to it fails. procmgr deletes the queue of a refused request, and its
copy of the queue once it has posted. Replies `SUCCESS`; `INVALID_ARGUMENT` for a null cap[0];
`INVALID_BADGE` when the badge names no live process; `END_QUEUE_PRESENT` (19) when the process
registered a queue before. Telling another holder of one's own end confers no authority over
anything.

---

## Capability Transfer

Capability transfer uses the IPC message's cap slot array (up to 4 caps per
message). On `CREATE_PROCESS`, the caller's Memory cap is moved into procmgr's
CSpace atomically with the message delivery (as is the argv/env Memory cap of
either create label), per
[docs/ipc-design.md](../../../docs/ipc-design.md#capability-semantics-in-ipc)
§ Capability Semantics in IPC.
procmgr consumes the cap during
process creation and does not return it.

Every cap a request transfers lands in procmgr's CSpace, whether or not the request's layout names
it. The request gate refuses a request with a cap past its label's layout, or with one on a label
that names none, and deletes the caps of every request it refuses (§ Messages). procmgr deletes the
caps a create carries that its flags name no place for (§ Label 1), and every cap of a request it
refuses itself, a refused `REGISTER_THREAD`'s thread cap among them, except the init-reap refusals
of an un-badged sender that keep caps init may still be running on (§ `REGISTER_INIT_TEARDOWN`), and
the `BUSY` refusal, which carries the caps back (§ Requests that wait on a sender's server). A
padded or refused request from any badged sender therefore cannot grow procmgr's CSpace. Replies to
the calls procmgr makes on a caller-supplied file cap are treated the same way: procmgr deletes
every reply cap it does not use.

On the reply to a create of a signed object (`CREATE_PROCESS`, `CREATE_FROM_FILE`), procmgr
transfers a badged process handle endpoint (for subsequent per-process operations), a derived copy
of the child's `Thread` capability (Control, Observe, and Upcall rights, `RIGHTS_THREAD`), and, for
a `CREATE_DMA_HOLD` child, its release token to the caller. On a `CREATE_FROM_APP` reply it
transfers the child's launcher handle alone, with the node handle a `CREATE_NODE_HANDLE` child
takes, and no capability of the child's threads (§ Label 39). procmgr retains the original caps for
process lifecycle management, and hands out no cap on the child's address space: a creator observes
the child's end through its death relay (§ Label 1, **Death relay**), and, on a process handle, its
first terminal end through `BIND_DEATH_OBSERVER` (§ Label 25), which a launcher is not served.

---

## REGISTER_DEATH_EQ — install logd's death queue

Wire format:

| Field | Meaning |
|---|---|
| label | `procmgr_labels::REGISTER_DEATH_EQ` (14) |
| caller's cap badge | A client badge (kind 0) carrying `procmgr_labels::DEATH_EQ_AUTHORITY` (right 0); svcmgr mints this badged `SEND\|GRANT` cap for real-logd on each launch, from the badge-0 `SEND\|GRANT` procmgr source init hands it at the handover (see the [svcmgr IPC interface](../../svcmgr/docs/ipc-interface.md)) |
| `caps[0]` | `EventQueue` cap with `POST` right; it needs no death-observer nodes, since nothing binds it |

Procmgr stores the cap in
[`process::LOGD_DEATH_EQ`](../src/process.rs), in place of the cap an earlier registration
stored, which it deletes. From that moment onward,
every teardown of a process procmgr runs (`teardown_entry`), whatever ended it, posts the two-word
death entry `(exit_reason, process badge)` to it with `SYS_EVENT_POST`, the full `u64` badge in the
correlator word (`syscall::DeathEvent`), after the process's objects are torn down. procmgr, not the
kernel, is the source of logd's death events: a worker thread's terminal fault or `sys_aspace_exit`
that tears down its process reaches logd too, and `DESTROY_PROCESS` posts the reason the
process ended with when it ended before the destroy (§ Label 9), else
`EXIT_KILLED`. A process torn down
before the registration posts nothing. A post the full queue refuses
(`QueueFull`) is dropped, as the kernel drops a post to a full queue; logd's
full-drain resync recovers it.

Reply: `procmgr_errors::SUCCESS` once stored, `INVALID_ARGUMENT` if `caps[0]` is null. Each
registration replaces the last, so a restarted logd's queue takes every death after its
registration, and the dead instance's queue no more. The authority admits no other registrant: a
badge is set once, so only a holder of an un-badged source on procmgr's endpoint can mint it
([docs/capability-model.md](../../../docs/capability-model.md) § Kernel guarantees), and svcmgr
mints it for each logd launch alone. A forward holds the queue's lock across its post, and a
registration swaps the cap under the same lock, so no post reaches a cap the registration then
deletes ([README](../README.md) § Concurrency). procmgr writes no log line serving the request: logd
waits on the reply before its owner thread takes the log endpoint. procmgr deletes the cap of a
refused request.

logd derives a `POST`-only copy from its `RECV+POST` event queue
before sending — the kernel's cap-transfer moves the sent cap into
procmgr's CSpace (per
[docs/capability-model.md](../../../docs/capability-model.md#transfer) § Transfer),
so logd must retain `RECV` on its own copy to
keep `wait_set_add` and `event_try_recv` working.

---

## QUERY_LIVE_PROCESSES — list live process badges

Wire format:

| Field | Meaning |
|---|---|
| label | `procmgr_labels::QUERY_LIVE_PROCESSES` (18) |
| caller's cap badge | A client badge carrying `procmgr_labels::DEATH_EQ_AUTHORITY`, as for `REGISTER_DEATH_EQ`; a badge names a process handle, so the list is not public |
| `data[0]` | `0` to start the walk, `1` to resume after the badge in `data[1]` |
| `data[1]` | The cursor badge when `data[0]` is `1` |
| caps | None |

Reply `SUCCESS` with `data[0]` = the page's count and `data[1..=count]` = the badges of live
processes above the cursor, ascending, at most `LIVE_PROCESSES_PAGE` (`MSG_DATA_WORDS_MAX - 1` =
63). A page shorter than that ends the walk; a full page is followed by a call resuming after its
last badge. A process is live until a teardown thread takes its entry, after its stop
([README.md](../README.md) § Process Ends), so one the walk no longer lists runs no thread. Its
kernel objects and its memory may not be back yet: its end is posted once they are (§ Label 44). A
process that stays live across the whole walk is listed exactly once, whatever spawns and deaths
happen between pages. `INVALID_ARGUMENT` for a `data[0]` other than 0 or 1.

Real-logd walks it to resync its slots after its death queue may have dropped a
post (see [logd IPC interface](../../logd/docs/ipc-interface.md) § Death-queue
resync), from a helper thread rather than its main thread.

---

## REGISTER_INIT_TEARDOWN — init reap handoff

Wire format:

| Field | Meaning |
|---|---|
| label | `procmgr_labels::REGISTER_INIT_TEARDOWN` (15) |
| `data[0]` | `1` on the first round (carrying kernel-object caps); `0` on subsequent donation rounds |
| `caps[0..]` | Round 1: 4 kernel-object caps (`AddressSpace`, `CSpace`, main `Thread`, init-logd `Thread`) — MOVED out of init's CSpace via IPC cap-transfer. Subsequent rounds: 1-4 reclaimable Memory caps per round (every reclaimable Memory cap init solely owns; the set is in [docs/process-lifecycle.md](../../../docs/process-lifecycle.md#init-reap) § Init reap). |

**Sender.** Labels 15 and 16 are accepted only on an un-badged cap. The request gate admits them on
a badge of kind 0 with no right, which it cannot tell from an un-badged cap, and procmgr then
refuses a sender whose badge is not 0 (`init_reap`). Init holds an un-badged cap; the only other
badge-0 holder is svcmgr, whose `procmgr_death_auth_source` is a mint source for real-logd's
`DEATH_EQ_AUTHORITY` cap and a debug-authority holder's `DEBUG_AUTHORITY` cap (see the [svcmgr IPC
interface](../../svcmgr/docs/ipc-interface.md)), a trusted minter. Every other process holds only
SENDs on procmgr badged with a process badge (or a badge svcmgr mints from its source), so none of
them can stage a handoff or hand procmgr caps to forward to memmgr's `DONATE_MEMORY_CAPS`. The
handoff is one-shot: once the reap has run, every further round and `INIT_TEARDOWN_DONE` is refused.
The check is badge 0 rather than a right
([docs/capability-model.md](../../../docs/capability-model.md) § Kind and rights pattern) because
the handoff's sender is init itself, which holds procmgr's un-badged endpoint from before any badge
is minted; a right would only add a badged cap for init to derive and for svcmgr's mint source to be
able to forge.

On the first round procmgr stores the kernel-object caps and binds a death
observer from its death queues (§ Process table and death queues of the
[README](../README.md#process-table-and-death-queues)) on both init threads
under the same correlator:
`deaths.bind_thread(main_thread, procmgr_labels::INIT_REAP_CORRELATOR)`
and the same call on `logd_thread`, expecting two deaths; the reap runs on the
second death. Either bind failing rejects the round with `INVALID_ARGUMENT`.
Subsequent rounds append to the donation Memory cap list. `INIT_TEARDOWN_DONE`
(label 16, no caps, no data words) closes the stream and arms the state machine.

Reply: `procmgr_errors::SUCCESS` on accept; `UNAUTHORIZED` from a sender badged as a process;
`INVALID_ARGUMENT` when a first round arrives while a handoff is open or after the reap, a first
round carries other than 4 caps, either death-EQ bind fails, or a donation round arrives before the
first round or after the reap. procmgr deletes the caps of a badged sender's round, of a round the
request gate refuses, which is not one of init's (more than one data word, none, or no cap), and of
any round refused after the reap. The caps of an un-badged round procmgr itself refuses before the
reap stay in procmgr's CSpace: they may be init's live `AddressSpace` or Memory caps, which procmgr
cannot delete while init's threads run on them or its address space maps them.

## INIT_TEARDOWN_DONE — end-of-stream notification

Wire format:

| Field | Meaning |
|---|---|
| label | `procmgr_labels::INIT_TEARDOWN_DONE` (16) |
| caps | none |

Procmgr replies `SUCCESS` then arms the state machine, `UNAUTHORIZED` from a sender badged as a
process, or `INVALID_ARGUMENT` when no handoff is open (none yet, or the reap ran) or the state
machine is already armed. Init proceeds to `sys_thread_exit` immediately (per
[services/init/docs/bootstrap.md](../../init/docs/bootstrap.md#handover) § Handover). Each death-EQ
event with `INIT_REAP_CORRELATOR` (reserved `u64::MAX`, which no 48-bit process badge equals) calls
[`init_reap::run_reap`](../src/init_reap.rs), which counts the death and, on the second, executes
the teardown (Threads → AddressSpace → DONATE_MEMORY_CAPS → revoke and delete procmgr's CSpace
capability, the last reference to init's CSpace, whose teardown releases the caps init still holds →
log), whether or not `INIT_TEARDOWN_DONE` has armed the reap: a threadless init can send no further
round. init-logd normally exits last, once real-logd's `HANDOVER_RELEASE` releases it; procmgr never
force-stops it. If the handover never completes, init-logd serves on and init's caps stay held until
shutdown — a benign hold, not a wedge (see the [logd handover
protocol](../../logd/docs/handover-protocol.md) § Failure modes). The system-scope reap model is in
[docs/process-lifecycle.md](../../../docs/process-lifecycle.md) § Init reap.

## QUERY_INIT_REAP — init reap outcome

Wire format:

| Field | Meaning |
|---|---|
| label | `procmgr_labels::QUERY_INIT_REAP` (17) |
| caps | none |

Accepted on any process's own procmgr cap (kind 0), badged or not: it returns two words and changes
no state. Reply `SUCCESS` with:

| Field | Meaning |
|---|---|
| `data[0]` | `1` once the reap has run, `0` before |
| `data[1]` | The release probe's outcome: `INIT_REAP_PROBE_UNCHECKED` (0) before the reap, or when procmgr could not place the probe; `INIT_REAP_PROBE_RELEASED` (1) once init's CSpace is freed; `INIT_REAP_PROBE_HELD` (2) while it is not freed yet, which a later query can find released |

The probe is an Endpoint procmgr retypes from a one-page memmgr grant and moves into init's CSpace
through its CSpace capability after the donation step and before the revoke and delete. Freeing
init's CSpace releases the endpoint, whose bytes return to the grant, and nothing else retypes from
or returns bytes to the grant. Init sent procmgr the capability, so the kernel's reaper frees the
CSpace some time after the delete has returned
([capability-internals.md](../../../core/kernel/docs/capability-internals.md#reaper) § Reaper),
later the busier the machine is. The reap therefore does not wait for it. procmgr reads the grant's
`available_bytes` before the move, and again on every pass of its reaper, before it serves any
request, this one included, and after every teardown, until the value rose. It then reports
`RELEASED` and returns the page to memmgr (`RELEASE_MEMORY_CAPS`), whether or not anybody asks;
until then it reports `HELD` and keeps the page, which the endpoint still backs. How long `HELD` may
last is the caller's to bound: svctest's `init_cspace_released` phase polls for `RELEASED` for up to
30 s.

Three callers read it. svctest reads both words: its `init_cspace_released` phase waits for
`RELEASED`, and so does each phase that takes memmgr's deferred total as a baseline. ubench waits
for `data[0] = 1` and an outcome other than `HELD` before its first benchmark. svcmgr calls it on
every restart of the log sink and relies on `data[0] = 1` being reported only after the reap has
run, which procmgr runs only once both init threads, init-logd among them, have exited; until then
svcmgr mints the restarted logd the handover SEND, which it can until init-logd exits.

---

## Crash Endpoint and Debug Authority

procmgr creates one **crash endpoint** at startup, before any process, and holds it for its life. At
finalize it binds every child's main-thread exception class (`FAULT_CLASS_EXCEPTION`) to a SEND on
it badged with the child's process badge, whether or not the child is pinned; the kernel starts each
thread the child creates in its own address space with its creator's binding
(`SYS_CAP_CREATE_THREAD`), and procmgr binds each thread that registers (Label 22)
again under a **crash badge** of the thread's own, so a fault message's badge names the faulting
thread: the process badge its main thread, or a thread that never registered and kept its spawner's
binding; a crash badge, a badge of kind `procmgr_labels::THREAD_CRASH_BINDING` (kind 1, no rights)
over a count from 1 that wraps to 1 past 2^48 - 1, the registered thread procmgr bound under it.
memmgr forwards each page fault it cannot back to the same class (`FAULT_REPLY_FORWARD`), so the
endpoint receives every fault that would kill a procmgr-created process that has not declared itself
undebuggable (Label 21), except a page fault of a child created `CREATE_PINNED` or whose pager
binding failed, which no pager forwards ([docs/fault-handling.md](../../../docs/fault-handling.md) §
Crash Reports). A fault of a restartable syscall's user copy, which the process survives, does not
reach it either: the forward of one is a decline. A failure to create the endpoint, or to bind a
child, is logged and leaves the class unbound; it never fails a creation.

While no crash service is registered, a procmgr thread of its own, the **decliner**, receives on
the endpoint and declines each fault with `FAULT_REPLY_KILL`, carrying the forwarder's reason for a
forwarded page fault (data word 4) and no reason for an exception: the fault takes the outcome it
has with no handler bound, and the kernel's decline line for a forwarded fault is the one the
pager's own decline printed. The decliner shares nothing with procmgr's request workers but the
handover's notifications, so a receive on the endpoint never waits behind a request.

Labels 19–21, 23, 24, 30, 32, 33 and 36 are the **debug authority**, label 22 the **thread
registry** it reads, and label 26 the **core-path declaration** its `ATTACH_PROCESS` reply reports.
`REGISTER_CRASH_SERVICE`, `ATTACH_PROCESS`, `LIST_PROCESSES`, `DETACH_PROCESS`, `MAKE_RESIDENT`,
`MAKE_PRIVATE`, `SNAPSHOT` and `QUERY_RESIDENCY` are served only on a client badge carrying
`procmgr_labels::DEBUG_AUTHORITY` (right 1), as `CRASH_REPORTER` (§ Label 63: `CRASH_REPORTER`) and
`HOLD_FAULTED` (§ Label 64: `HOLD_FAULTED`) are, which svcmgr mints, from the un-badged procmgr
source init endows it, for a service whose definition sets `debug_authority = yes` ([`.svc` Service
Definitions](../../svcmgr/docs/service-definitions.md)); no other path mints it, so an image that
stages no such service has no attach path. The crash service
([services/crashd/README.md](../../crashd/README.md)) and the GDB stub
([services/gdbstub/README.md](../../gdbstub/README.md)) are its consumers.

### Label 19: `REGISTER_CRASH_SERVICE`

| Field | Meaning |
|---|---|
| label | `procmgr_labels::REGISTER_CRASH_SERVICE` (19) |
| caller's cap badge | A client badge (kind 0) carrying `DEBUG_AUTHORITY` |
| `caps[0]` | A copy of the service's own cap on procmgr's endpoint (its `ProcessInfo.procmgr_endpoint_cap`, any rights), whose badge names its process |

procmgr parks the decliner, keeps a cap of the service's main thread, derived from its own of that
thread, and replies `SUCCESS` with one cap, `RECV` on the crash endpoint. The service is a process,
and its end is what gives the endpoint back, so the request names the process and not a thread:
procmgr cannot ask the kernel whose thread a Thread cap names, and one that outlived the service
would keep the endpoint from the decliner. The debug authority's own badge names no process. The
park sends nothing on the endpoint: the request worker serving the registration signals the
decliner, which looks for the signal between two receives, each of at most `PARK_CHECK_MS` (100 ms),
so it holds no fault when it parks, and signals back. The worker so waits on procmgr's own thread
alone, for a bounded time, whatever an earlier crash service does, and holds no lock meanwhile, so
the other workers go on serving; a second registration made then is refused. The service then
receives every fault on the endpoint, those already queued included. procmgr checks the kept cap on
every pass of its reaper, which the service's own death wakes, before it serves any request, after
the teardown of a `DESTROY_PROCESS`, which posts no death ([README](../README.md) § Concurrency),
and at the end of the registration itself: once the cap is gone (procmgr's teardown of the service
revokes every cap derived from its main thread) or its thread has exited, procmgr wakes the
decliner, which revokes the service's `RECV` cap, deletes the kept cap and then receives again,
declining the faults already queued. The revoke takes as long as the copies the service made of the
cap, so no request waits for it but a new registration, `RELEASE_WAIT` (1 s) at most. The revoke
ends every receive waiting on the endpoint
([docs/ipc-design.md](../../../docs/ipc-design.md) § Endpoints), so a thread that outlives the
service takes no fault after it. Replies: `INVALID_ARGUMENT` for a `caps[0]` that is not on
procmgr's endpoint, or when procmgr has no crash endpoint; `INVALID_BADGE` when `caps[0]` names no
live process; `CRASH_SERVICE_PRESENT` while a registered service lives, another registration is
being made, or the caps of the last service are not released after that wait; `OUT_OF_MEMORY` when a
cap cannot be derived. `caps[0]` is deleted whatever the outcome. A `SUCCESS` reply that cannot
deliver the `RECV` cap (the caller's `CSpace` cannot take it, or the caller is gone) registers
nothing: procmgr wakes the decliner, which releases both caps, as at the take-back. svctest's
`crash_endpoint` phase drives the registration, the refusals of a second one, of a Thread cap and of
a process that has ended, the handover, the take-back, which ends the receive a thread still waits
in under the cap, and a registration after it.

### Label 20: `ATTACH_PROCESS`

| Field | Meaning |
|---|---|
| label | `procmgr_labels::ATTACH_PROCESS` (20) |
| caller's cap badge | A client badge (kind 0) carrying `DEBUG_AUTHORITY` |
| `data[0]` | The target: its process badge, or a thread's crash badge as a fault message on the crash endpoint carries it |
| `data[1]` | The index of the first thread to return |
| `caps[0]` | Optional: the **debugger watch**, a Thread cap of the caller's own main thread, of any rights |

Reply `SUCCESS` with:

| Field | Meaning |
|---|---|
| `data[0]` | The number of threads in the target's list: its main thread, then each thread it registered (Label 22) that procmgr still holds |
| `data[1]` | The image's load bias |
| `data[2]`, `data[3]` | The biased start and end (exclusive) of the image's executable segments; both `0` for an image with none |
| `data[4]` | The address of the target's `ProcessInfo` page |
| `data[5]` | The target's process badge (`ATTACH_WORD_PROCESS_BADGE`) |
| `data[6]` | The list index of the thread `data[0]` names (`ATTACH_WORD_NAMED_THREAD`): `0`, the main thread, for a process badge; the registered thread bound under a crash badge; `ATTACH_NO_THREAD` (`u64::MAX`) when that thread is no longer listed |
| `data[7]` | The target's declarations and placement (`ATTACH_WORD_FLAGS`): `ATTACH_FLAG_NO_CORE` (bit 0) once it sent `DECLARE_NO_CORE` (Label 26); `ATTACH_FLAG_RESERVE` (bit 1) when its budget node is a system-reserve node (Label 1, **Memory max and reserve**); other bits `0` |
| caps | The Thread caps of threads `data[1]..`, each with `OBSERVE`, `CONTROL`, and `UPCALL`, at most `ATTACH_THREADS_PAGE` (`MSG_CAP_SLOTS_MAX`, 4); none past the count |

The list is the main thread at index 0, then the registered threads in registration order. Before it
replies, procmgr drops from the target's registry each thread that has exited or whose cap the
runtime revoked (its reclaim of a joined or reaped thread does), so no thread that exited before the
request is listed; a thread blocked on a fault has not exited and stays listed. A thread whose cap
the runtime revokes between that sweep and the derivation of the reply's caps is swept out and the
page derived again, in at most four derivations in all. The list can change between two calls of a
paged walk, as threads register and exit; the named thread's index is the one in the reply that
carries it, and a caller that needs that thread's cap from a later page reads `data[6]` of that
page's reply too.

The caps are derivations of procmgr's own, and end with it, as does whatever the caller derives from
the caps of registered threads: a cap of the main thread ends with procmgr's teardown of the target,
one of a registered thread with that, with the target's declaration (Label 21), with the runtime's
reclaim of the thread, or once the thread has exited and a sweep of the registry has dropped it. A
thread whose cap an attach derived is **lent** from before that derive. A sweep that finds it gone
takes it off the list and retires it: procmgr's retire thread then revokes its copies, however many
the caller made, one `SYS_CAP_REVOKE` at a time in turn with other processes' retired threads
([README.md](../README.md) § Process Ends), so the request that swept it, and every other one, is
served without waiting for them. The caller can find such a cap live for a while after the thread
left the list. Until its copies have ended the thread counts against its own process's registry
(Label 22). No attach lists it again, and no capture, restore or lookup by its crash badge finds it.

A debugger that binds a listed thread's exception or upcall class MUST bind it under a badge of kind
`procmgr_labels::DEBUGGER_BINDING` (kind 2, no rights) over an identity of its choice: **a
debugger's binding**, by which procmgr tells a debugger's binding from its own crash bindings (the
process badge `data[5]` returns, kind 0, and the crash badges, kind `THREAD_CRASH_BINDING`) and from
a handler the target bound itself (§ Label 22, § Label 24).

A debugger that rebinds the target's threads sends the watch with its first request. When the attach
succeeds, procmgr keeps the watch as the target's debugger, replacing, and deleting, the one an
earlier attach left; a watch that is not a Thread cap, or that a refused attach carried, is deleted.
procmgr holds the watch before it sends the reply, so a debugger that binds the target's threads and
dies as soon as it has its reply is found gone by the next check below. An attach whose reply cannot
deliver its caps (the caller's `CSpace` cannot take them, or the caller is gone) has not succeeded:
procmgr deletes the caps derived for it and the watch, and keeps the earlier one. procmgr reads the
watched thread's state on every pass of its reaper, which a process's death wakes, before it serves
any request, and after every teardown: once the thread has exited, or its cap went with its
process's teardown, procmgr logs `debugger gone; crash bindings restored` and restores the target's
crash bindings as `DETACH_PROCESS` does (Label 24). So a debugger that dies attached leaves no
thread of its target bound to an endpoint no one receives on: a fault the target takes meanwhile
waits there, and the restore delivers it again to the crash endpoint
([docs/fault-handling.md](../../../docs/fault-handling.md) § Delivery, Resume, and Kill, Rebind),
and an upcall the debugger posted is dropped and its thread resumes. A thread the target spawned
while the debugger's binding was on its spawner copies that binding: when it registers after the
restore, procmgr binds it back then, and when its registration is refused at the registry's bound,
for procmgr's heap or for a page of its process's account, at the refusal, under the process badge
(§ Label 22). A thread whose registration never reached procmgr, its cap derivation or its IPC
buffer having failed, the kernel having cancelled its call before procmgr received it, or its
runtime having stopped registering after a `NOT_ATTACHABLE` refusal, keeps the binding it copied,
which procmgr cannot reach. The target's `DECLARE_NO_DEBUG` deletes the watch (§ Label 21). The
restore cannot undo the dead debugger's own changes to the target, a breakpoint it planted among
them. procmgr only reads the watched thread's state, which takes no right.

`data[5]` to `data[7]`, the crash-badge form of `data[0]`, and the watch extend the reply and the
target's domain without changing what an earlier request means: a request that carries no cap is
answered as before, a request naming a process badge means what it meant, and a caller that reads
only `data[0]` to `data[4]` and pages from index 0 sees the main thread first, as before, with the
registered threads after it. Refusals, in order: `INVALID_BADGE` when no live process carries the
badge, or no registered thread of a live process the crash badge, which covers init, memmgr, and
procmgr, none of which procmgr created, or when the target's create has not been answered yet, since
a create that is then refused releases the child on a request worker, which must not wait for what a
debugger derived; `NOT_ATTACHABLE` when the target declared itself undebuggable (Label 21);
`OUT_OF_MEMORY` when the cap of a thread still listed cannot be derived, or threads keep going
through four derivations of the page, the caps already derived for the reply then deleted. After
`NOT_ATTACHABLE`, `SPACE_HELD` when the request carries a watch and a dump holds the target (§ Label
64: `HOLD_FAULTED`): the debugger would take the fault the dump waits on. The refusal order is
`process_table::attach_target`, then `ProcessEntry::takes_debugger`.

### Label 21: `DECLARE_NO_DEBUG`

| Field | Meaning |
|---|---|
| label | `procmgr_labels::DECLARE_NO_DEBUG` (21) |
| caller's cap badge | The sender's own process badge (its `ProcessInfo.procmgr_endpoint_cap`) (§ Messages) |
| caps | None |

The sender declares itself undebuggable. procmgr first has memmgr mark it no-lend
(`memmgr_labels::MARK_NO_LEND`, asked again from where each reply stopped until one says the walk is
done), after the table lock is released, so memmgr lends none of its chunks to a committed draw and
none stays lent: memmgr declines the restore of a lent chunk with code 11, which would end the crash
service, or hold a process it waits on ([memmgr Memory
Pool](../../memmgr/docs/memory-pool.md#eviction) § Eviction, Lent chunks). A mark that fails fails
the declaration, with nothing unbound; a process created while memmgr was unwired, which has no
memmgr record, takes no mark. Then procmgr marks it; deletes the debugger watch an attach left
(Label 20), so no debugger's death binds it back; unbinds the exception class of its main thread and
of every thread it registered (Label 22) wherever procmgr bound it (under the process badge or a
crash badge) or a debugger did (under a debugger's binding, Label 20), and the upcall class wherever
a debugger bound it, leaving a handler the process bound itself; releases the registered threads;
and refuses `ATTACH_PROCESS` and `REGISTER_THREAD` on it from the mark on. A debugger attached at
the declaration loses its bindings on the threads procmgr holds, the watch, and the registered
threads' caps its attach was given with all it derived from them, which procmgr revokes.

Each lent thread (Label 20) is revoked first, then unbound, then its cap deleted, so no debugger is
left a cap to bind it again with; the others need no revoke; and the main thread is unbound last.
How many capabilities the revokes end is the debugger's choice, so one request makes at most
`process_table::retire::DECLARE_REVOKES` (16) `SYS_CAP_REVOKE` calls, at most 4096 capabilities, on
its own worker and with no lock held, and replies `DECLARE_MORE` when a lent thread is left. The
process is declared and refuses attaches from the first request on; the sender asks again until the
reply is another, as `ipc::declare_no_debug` does, and the next request goes on where the last
stopped. That ends: no debugger is given another cap, and while a revoke has not ended each derive
in the system first ends two of the capabilities a revoke is to end
([Syscalls](../../../core/kernel/docs/syscalls.md) § `SYS_CAP_REVOKE`). At `SUCCESS` no copy that
procmgr handed out, or that was derived from one, is left. What the declarer gave away itself stays:
a cap of its thread it sent elsewhere, and, below the cap of a thread no attach listed, what the
declarer derived before it registered the thread.

The main thread's cap it was given keeps its rights, since procmgr cannot revoke it without revoking
the creator's: such a debugger can still stop that thread and bind its classes, and nothing binds
back what it binds after the declaration. A process sends it before it spawns a thread: a thread
spawned before that copies its spawner's binding, and the declaration reaches it only once it is
registered. One whose registration reaches procmgr after the declaration is unbound then (Label 22).
One procmgr does not hold at the declaration, its runtime having sent no registration, or its
registration having been refused at the registry's bound, for procmgr's heap or for a page of its
process's account, keeps a binding: the one it copied, or procmgr's under the process badge when
that was a debugger's (Label 22). The senders are the processes a stop of which would hold a
debug-authority holder, which waits on them for its own progress: the debug port's virtio-console
driver, through which the GDB stub reaches its host for every packet, and every debug-authority
holder, so none attaches to itself. logd does not declare: every log call to it is bounded, so a
holder that stops it waits on its own log output for at most that bound. Nor do the serial and
framebuffer drivers: no thread of logd's but a sink's own writer waits on either for longer than
`SINK_STALL_MS` ([logd IPC interface](../../logd/docs/ipc-interface.md#output-sinks) § Output
sinks). Replies `SUCCESS`; `DECLARE_MORE`, which is no failure; `UNAUTHORIZED` from a process of a
tree marked no-opt-out (§ Label 51), checked before anything is marked; `INVALID_BADGE` when the
badge names no live process, or when memmgr holds no record of the sender, as for a process being
torn down, or when it ended between two requests; or `OUT_OF_MEMORY` when the call to memmgr failed.
Either failure of a first request makes no declaration: the sender stays debuggable. crashd ignores
the reply, which leaves it bound after a failure, never lendable: its budget node is in the system
reserve, whose chunks memmgr never evicts.

Any process may declare itself, on its own cap alone: the badge names the sender, and the process
handle its creator holds is of kind `procmgr_labels::PROCESS_HANDLE`, on which procmgr refuses the
request (§ Messages), so a declaration affects the declarer and no other process, apart from
another process's thread the declarer registered (Label 22), whose crash or debugger binding is
unbound with the declarer's own since procmgr tells a binding by its badge alone; and it removes no
authority a debug-authority holder needs over another. It is one-way: nothing makes a declared
process debuggable again for its life. No restore of another process's crash bindings (Label 24)
binds a thread of a declared process back to the crash endpoint, whichever registry lists it,
unless that registry's process registered it as its own, as procmgr can take it to be (Label 22). A
process that holds a cap of a declared process's thread, as its creator holds the main thread's, can
still register that thread in its own registry (Label 22), and so list it to a debugger attached to
that process, which gains on it the `CONTROL` the cap's holder already has.
Until it declares, a process is bound and attachable like any other: a fault of one of those
drivers between its creation and its declaration, which each sends before its bootstrap, reaches
the crash service, whose log output then waits on the faulting process until the crash service's
bound ([crashd Operation](../../crashd/docs/operation.md) § Bounds) declines the fault.

### Label 22: `REGISTER_THREAD`

| Field | Meaning |
|---|---|
| label | `procmgr_labels::REGISTER_THREAD` (22) |
| caller's cap badge | The sender's own process badge (its `ProcessInfo.procmgr_endpoint_cap`) (§ Messages) |
| `caps[0]` | A Thread cap with `OBSERVE`, `CONTROL`, and `UPCALL` (`RIGHTS_THREAD`) |

The sender hands procmgr a cap of one of its threads, which procmgr keeps in the process's registry
until the thread exits, the cap is revoked, or the process is torn down; `ATTACH_PROCESS` lists it.
The runtime sends it from each thread it spawns, before the thread runs its code, with a copy of the
thread's own cap ([runtime/ruststd/README.md](../../../runtime/ruststd/README.md) § Thread
registration). When the thread's exception class is bound under the sender's process badge or under
a crash badge, a badge of kind `THREAD_CRASH_BINDING`, as a thread that copied its spawner's
bindings is (whether or not that spawner is still registered), procmgr binds it again under a fresh
crash badge. So it does when the class is bound under a debugger's binding (Label 20) while the
process has no debugger watch: the thread copied a debugger's binding from its spawner, and that
debugger has since detached or died; procmgr then also unbinds the upcall class a debugger bound on
it. A debugger's binding while a watch is held, a binding of another handler, or none, is left, and
the thread is then listed without a crash badge. procmgr reads the binding's badge, which
`SYS_THREAD_GET_FAULT_HANDLER` returns, not its endpoint, so it tells its own binding and a
debugger's by the badge alone: a debugger binds under `DEBUGGER_BINDING` (Label 20), and a handler a
process binds on its own threads under a badge of neither kind, or procmgr takes it for a debugger's
or its own.

Before it adds the thread, procmgr drops from the registry the threads that have exited or whose cap
was revoked, when the registry has reached the count its last sweep set (64 at first, then twice
what the sweep kept, at least 64), all that the pages below cover, or the bound, whichever is least,
and at least half as many registrations as it holds, refused ones included, came since the last
sweep. A sweep therefore comes after at least half as many requests as threads it reads, so the
sweeps cost at most two thread-state reads per request on average, and threads that are gone hold
the bound, or the room the pages cover, for at most half as many requests as the registry holds.

A sweep deletes procmgr's cap of a gone thread that no attach has listed, and nothing else: a copy
the process derived below that cap stays, with the exited thread's object, whose memory the process
gave the kernel for it, so procmgr pays for neither. A gone thread that is lent (Label 20) is
retired, and keeps its place in the count, against the bound and against the pages, until the retire
thread has ended its copies. So a debugger that grows trees below the caps of a process's threads
can bring that process to the bound, where its next threads run unregistered, sooner while services
keep the CPU from the retire thread. No process a debugger did not attach to is affected, and
nothing else waits for the retire thread.

The registry holds at most `procmgr_labels::REGISTERED_THREADS_MAX` (16384) threads per process
([docs/limits.md](../../../docs/limits.md) § Shared IPC and protocol crates); past it a thread runs
unregistered, so no spawn fails for the bound. The process pays for what procmgr holds for its
threads: procmgr holds the first `procmgr_labels::REGISTERED_THREADS_FREE` (16) at its own expense,
and past them takes one page on the process's account for every
`procmgr_labels::REGISTERED_THREADS_PER_PAGE` (32), whose 128 bytes a thread cover the capability
slot and the entry a thread takes. A registration that needs a page asks memmgr for it, and is
refused with `LIMIT` when the max of the process's budget node or of an ancestor refuses it. procmgr
keeps each page unmapped, whatever threads end meanwhile, until the process is torn down, so a
process pays for the most threads its registry has held at once. A thread refused at the bound, for
such a page, for procmgr's heap, or while procmgr's own `CSpace` is short of its headroom, that
carries a debugger's binding, a watched debugger's included, is bound back to the crash endpoint
under the process badge at the refusal, with a debugger's upcall binding unbound, since no attach
lists an unregistered thread and no restore reaches it. procmgr does not compare a registration
against the threads it holds: a thread registered twice takes two entries, both counting toward the
bound, and the runtime registers each thread once: it does not repeat a call that failed, since the
kernel can cancel a call with `Interrupted` after procmgr received it and carried it out, so the
runtime cannot tell such a thread registered or not
([runtime/ruststd/README.md](../../../runtime/ruststd/README.md) § Thread registration).

procmgr does not check that the thread runs in the sender's address space, which no kernel query
gives: a sender can register only a thread it holds `CONTROL` on, which already lets it read and
change that thread. It records with each thread whose it is, as the binding shows before procmgr
rebinds it, and a restore binds the thread back by that record alone (Label 24). The sender's own,
as far as procmgr can tell: its process badge, a debugger's binding, a crash badge no live registry
lists, or a crash badge its own registry lists on a thread recorded as its own, so the record
carries through a thread that copied a binding procmgr gave. Another live process's: that process's
badge, which procmgr leaves on the thread (that process's main thread, or a thread that copied it
and has not registered yet), and under which no restore binds it, since any process can bind a
thread of its own under that badge value on an endpoint of its own (Label 24). Unknown: a crash
badge another live registry lists, or the sender's lists on a thread not recorded as its own,
another handler's badge, or none. A thread bound under a crash badge is rebound into the sender's
registry whoever listed it: its faults then reach the crash service under a crash badge the sender's
process holds, and are reported against the sender's image; the other process's `DECLARE_NO_DEBUG`
still unbinds it while that process's registry holds it, since the declaration unbinds any crash
badge (Label 21), and no restore of the sender's binds it back unless it is recorded as the sender's
own. One bound under a debugger's binding while the sender has no debugger watch is rebound into the
sender's registry too, whichever process's debugger bound it, since procmgr cannot tell; the
sender's declaration (Label 21) and restore (Label 24) likewise treat a debugger's binding on such a
thread as one on the sender's own, and procmgr records the thread as the sender's, as it does one
under a crash badge no live registry lists, so a restore of the sender's binds it back to the crash
endpoint even once its own process has declared itself undebuggable (Label 21). Such a cap comes
from the other process itself, from a debug-authority holder's attach, or, for the other process's
main thread alone, from its creation (`CREATE_PROCESS` and `CREATE_FROM_FILE` give the creator that
cap), whose binding is its process badge, which procmgr does not rebind and records as that
process's, none once that process has declared itself undebuggable, a debugger's binding while a
debugger attached to that process holds it, a crash badge another registry put on it, or any binding
the cap's holder sets with its `CONTROL`. So no process gains this over a spawned thread it was not
given. No restore of the creator's binds a declared child's main thread back (Label 24) unless one
of the creator's registrations of it recorded it as the creator's own, since procmgr records each
registration by the binding it then shows: the creator's process badge, a debugger's binding, a
crash badge no live registry lists, or a crash badge the creator's registry lists on a thread
recorded as its own. The creator can bring the first two of these about itself before it registers
the thread, by binding it to its own procmgr cap, or under a debugger's binding. That gives it
nothing over the thread its `CONTROL` does not already give, since that cap lets it bind the
thread's exception class to a handler of its own. A restore of the creator's leaves the child's main
thread unbound when the creator's registration found it under the child's badge and a debugger then
bound it (Label 24).

Replies `SUCCESS`; refusals, in order: `INVALID_BADGE` when the badge names no live process;
`NOT_ATTACHABLE` when the process declared itself undebuggable (Label 21), after procmgr unbinds the
thread as the declaration unbinds the declarer's threads, and on which the runtime sends no further
registration; `INVALID_ARGUMENT` for a cap[0] that is no Thread cap carrying `RIGHTS_THREAD`;
`THREAD_LIMIT` at the bound, after any sweep due; `OUT_OF_MEMORY` when procmgr's own `CSpace` is
short of its headroom and its top-up was refused ([README.md](../README.md) § CSpace headroom), or
when procmgr's heap cannot hold the entry or memmgr refuses the page it needs; `LIMIT` when memmgr
refuses that page at the max of the process's budget node or of an ancestor. A refused request's
caps are deleted.

### Label 23: `LIST_PROCESSES`

| Field | Meaning |
|---|---|
| label | `procmgr_labels::LIST_PROCESSES` (23) |
| caller's cap badge | A client badge (kind 0) carrying `DEBUG_AUTHORITY` |
| `data[0]` | `0` to start the walk, `1` to resume after the badge in `data[1]` |
| `data[1]` | The cursor badge when `data[0]` is `1` |
| caps | None |

Reply `SUCCESS` with `data[0]` = the page's count, then, for each live process above the cursor in
ascending badge order, `LIST_PROCESSES_WORDS_PER_ENTRY` (10) words: its process badge, its name's
length in bytes, and the name in eight words, little-endian and zero-padded
(`procmgr_labels::pack_list_entry`, `unpack_list_entry`). A page holds at most `LIST_PROCESSES_PAGE`
(`(MSG_DATA_WORDS_MAX - 1) / 10` = 6) entries; a page shorter than that ends the walk, and a full
page is followed by a call resuming after its last badge. A process that stays live across the whole
walk is listed exactly once, as for `QUERY_LIVE_PROCESSES`; a cursor whose process died resumes at
the next badge above it. A process that ended stays listed until procmgr has stopped its threads, as
there, though every request on its badge is already refused.

A process's name is the first string of the argv its creator passed (`CREATE_ARGV_ENV`), up to
its NUL, truncated to `svcmgr_labels::NAME_MAX` (64) bytes, or empty for a process created
without argv. For a service it is the first word of its recipe's `argv`; devmgr, vfsd and svcmgr,
which init creates, carry their service name. procmgr records it at
creation and never changes it. It is a label the creator chose, not an identity: two processes can
share one, and a debugger that looks a process up by name takes the first match in badge order.
The walk lists every live process procmgr created, those that declared themselves undebuggable
(Label 21) among them, which then refuse the attach. Refusals: `INVALID_ARGUMENT` for a `data[0]`
other than 0 or 1. The GDB stub walks it to find the process its host names
([services/gdbstub/README.md](../../gdbstub/README.md)).

### Label 24: `DETACH_PROCESS`

| Field | Meaning |
|---|---|
| label | `procmgr_labels::DETACH_PROCESS` (24) |
| caller's cap badge | A client badge (kind 0) carrying `DEBUG_AUTHORITY` |
| `data[0]` | The target's process badge |
| caps | None |

procmgr hands the target's crash bindings back after a debugger's attach. It binds the main thread
to the crash endpoint again under the process badge when its exception class is bound under a
debugger's binding (Label 20), is unbound, or is bound by procmgr under another badge. A registered
thread (Label 22) it restores by whose thread it recorded at the registration
(`process_table::ProcessTable::restore_action`):

- The target's own, by the main thread's rule: when its class is bound under a debugger's binding,
  is unbound, or is bound by procmgr under a badge other than the thread's crash badge, it binds
  again under that crash badge, minting one for a thread that has none (one that registered while
  the debugger's binding was on it, which a registration leaves).
- Any other, another process's left under that process's badge at the registration among them:
  never bound to the crash endpoint, and a debugger's binding on it is unbound. procmgr reads a
  binding's badge, not its endpoint, and any process can bind a thread of its own under any badge
  value on an endpoint of its own, so no restore binds a thread under a badge its registration
  showed, which would report that thread's faults against the process the badge names
  ([docs/fault-handling.md](../../../docs/fault-handling.md) § Security). Such a thread may be a
  declared process's, one that a third registry rebound before the target registered it among
  them, so no restore binds a thread procmgr did not record as the target's own back for a declared
  process. Another process's thread that procmgr left under that process's badge, as the target's
  registration of its child's main thread leaves it, and whose binding a debugger then replaced, is
  therefore left unbound, and its faults are unhandled from then on.

A thread bound to any other handler is left: one the target bound itself, or another process's
thread bound under that process's own badge. Since procmgr tells whose a thread is by its binding at
the registration, another process's thread that then carried the target's process badge, a
debugger's binding, or a crash badge no live registry lists, directly or through the target's own
earlier record of it, is restored as the target's own (Label 22). procmgr also unbinds each listed
thread's upcall class that is bound under a debugger's binding, and deletes the debugger watch the
attach left (Label 20). A thread whose bind fails keeps the binding it has, as does each thread that
needs a fresh crash badge when procmgr's heap cannot hold them, which procmgr logs; a failure to
bind the main thread is logged. procmgr rebinds over the debugger's binding, so no thread it binds
back is unbound meanwhile, and a fault in flight under the debugger's binding is delivered again to
the crash endpoint; on a thread whose debugger's binding it unbinds instead, such a fault is
unhandled; an upcall pending under the debugger's binding is dropped and its thread resumes (§
Delivery, Resume, and Kill, Rebind, and § Asynchronous Upcalls, in
[docs/fault-handling.md](../../../docs/fault-handling.md)). A debugger holds no SEND on the crash
endpoint, so it cannot restore those bindings itself: it writes back the text it changed and resumes
the threads it held, then sends this, and then unbinds any other class it bound. procmgr restores
the bindings the same way, unasked, when the watched debugger thread has exited. A declared process
(Label 21) is never bound back: the declaration deleted its watch, and this request refuses it.

procmgr restores its own crash bindings, not what the attach found: a handler the target bound on
a thread's exception class itself, which the debugger's bind replaced, is not bound back. The main
thread, and a registered thread recorded as the target's own (Label 22), the target having bound
its handler after the registration, are bound to the crash endpoint instead, and their faults reach
it from then on. A registered thread that carried the target's handler when the target registered it
is recorded unknown, so the debugger's binding on it is unbound, and its faults are unhandled from
then on (§ Reply in [docs/fault-handling.md](../../../docs/fault-handling.md)). procmgr binds no
other class, so the target's own handler of another class the debugger bound over is not bound back
either.

Replies `SUCCESS`; refusals, in order: `INVALID_BADGE` when no live process carries the badge (a
thread's crash badge names no process here); `NOT_ATTACHABLE` when the target declared itself
undebuggable (Label 21). The refusal order is `process_table::detach_target`. svctest's
`crash_endpoint` phase drives a `LIST_PROCESSES` walk to a process it attached to, this request's
restore of a registered thread whose exception and upcall classes it rebound, and the same restore
once an attach's watch thread exits.

### Label 26: `DECLARE_NO_CORE`

| Field | Meaning |
|---|---|
| label | `procmgr_labels::DECLARE_NO_CORE` (26) |
| caller's cap badge | The sender's own process badge (its `ProcessInfo.procmgr_endpoint_cap`) (§ Messages) |
| caps | None |

The sender declares itself on the **core path**, the processes a core dump waits on: the crash
service writes a core to `/data/machine/crash` through vfsd, the filesystem driver of the root
partition, the block driver beneath it, blockd, whose grant of the partition the filesystem's
mount waits for, devmgr, whose `DMA_MAP` of the filesystem driver's transfer
buffers the mount waits for, and the IOMMU driver devmgr installs those mappings through, and logs
the dump's outcome through logd, which every process's log output waits on too ([crashd
Operation](../../crashd/docs/operation.md) § Core Dump). A dump stops every thread of its process
but the faulting one, so a core of one of them would wait on the process it describes. procmgr marks
the sender, and every `ATTACH_PROCESS` reply for it from then on carries `ATTACH_FLAG_NO_CORE` in
`data[7]` (Label 20); the crash service writes no core of a process whose reply carries it, and
still reports the fault in the log. The mark changes nothing else: the process stays attachable and
bound to the crash endpoint. It is one-way for the process's life. A repeat is answered as the
first. Replies `SUCCESS`, `UNAUTHORIZED` from a process of a tree marked no-opt-out (§ Label 51), or
`INVALID_BADGE` when the badge names no live process.

The duty falls on every process a dump can wait on: vfsd, each filesystem driver, each block driver,
blockd, devmgr, and each IOMMU driver, which each send the declaration at startup, before they serve
a request, and logd, which sends it before it spawns a thread. A new storage or IOMMU driver sends
it too, as the driver-authoring rules require ([Driver Model](../../drivers/docs/driver-model.md) §
Adding a Driver). A process that faults before its declaration reaches procmgr is dumped like any
other, and its dump's wait on it ends at the crash service's dump bound ([crashd
Operation](../../crashd/docs/operation.md) § Bounds), as does the wait of a dump that blocks on a
process that never declared. A process can declare itself only, so the declaration removes no core
of another process. Its mark leaves out a core of the declarer alone, which holds nothing of another
process.

### Label 30: `MAKE_RESIDENT`

| Field | Meaning |
|---|---|
| label | `procmgr_labels::MAKE_RESIDENT` (30) |
| caller's cap badge | A client badge (kind 0) carrying `DEBUG_AUTHORITY` |
| `data[0]` | The target's process badge |
| `data[1]` | The first address of the range |
| `data[2]` | The range's length in bytes, nonzero |
| caps | None |

`SYS_THREAD_READ_MEM` fails with `InvalidAddress` on a page that is not present and does not ask the
pager ([core/kernel/docs/syscalls.md](../../../core/kernel/docs/syscalls.md) §
`SYS_THREAD_READ_MEM`), and memmgr evicts cold pages of a demand-paged process into its compressed
store under memory pressure
([services/memmgr/docs/memory-pool.md](../../memmgr/docs/memory-pool.md#eviction) § Eviction). A
debugger that gets that failure on a page asks for its range here and retries: procmgr finds the
target under the table lock and, after it, sends memmgr its `MAKE_RESIDENT` with the target's memmgr
badge ([services/memmgr/docs/ipc-interface.md](../../memmgr/docs/ipc-interface.md) § Label 21).
memmgr restores the evicted chunks the range meets and maps an attachment's page with no copy of its
own to its origin, read-only, a bounded number per request; a page of an ordinary region no fault
has backed stays not present, so the retry fails again on it. A chunk on disk memmgr asks the swap
service to restore, and replies pending at it; a lost chunk, or one on disk with no swap service to
ask, it passes over, and the retry fails on its pages too
([services/memmgr/docs/memory-pool.md](../../memmgr/docs/memory-pool.md#disk-tier) § Disk tier). A
process that declared itself undebuggable (Label 21) is served too: the request reads and writes
nothing of the target, and only does what the target's own next touch of the pages would.

Replies `SUCCESS` with `data[0]` the address memmgr stopped at, memmgr's reply word: the range's end
when the whole range is done, else the address the caller asks again from, with the rest of the
range; `data[1]`, memmgr's word 1: `memmgr_labels::RESIDENT_PENDING` when that address is a
chunk on disk the swap service was asked to restore, else `0`; and `data[2]`, memmgr's word 2,
where its walk stopped. `ipc::make_resident` asks until it is done, pausing
`ipc::PENDING_PAUSE_MS` (2 ms) before each request after a pending reply; after
`ipc::PENDING_TRIES` (500) pauses in all, about a second, it asks on from `data[2]` with no pause,
the chunks on disk it passes over staying not present, and returns `false`. Refusals, in order:
`INVALID_BADGE` when no live process carries the badge; then memmgr's: `INVALID_ARGUMENT` for a zero
length or a range past the address space, and `OUT_OF_MEMORY` when memmgr could not restore a chunk
of the range or the call to it failed. svctest's `memmgr_swap` phase reads a page of an evicted
chunk this way.

### Label 31: `READ_VERIFIED`

Read a signed data file for the sender and give it the verified body read-only
([docs/signing.md](../../../docs/signing.md) § Verifier Discipline): the request a process makes
before it parses a file it reads from the root filesystem as trusted input. Its client is
`std::os::seraph::read_verified`.

| Field | Meaning |
|---|---|
| label | `procmgr_labels::READ_VERIFIED` (31) |
| caller's cap | The sender's own procmgr cap (`ProcessInfo.procmgr_endpoint_cap`) |
| `data[0]` | The file's length in bytes, from the caller's `NS_LOOKUP` size hint: 1 to the role's bound: `procmgr_labels::READ_VERIFIED_MAX` (64 KiB) for every role but driver, `procmgr_labels::READ_VERIFIED_IMAGE_MAX` (16 MiB) for a driver image |
| `data[1]` | The role word (`procmgr_labels::READ_VERIFIED_ROLE_WORD`), the one role the copy must verify in, its number in docs/signing.md § Signed Attributes: `READ_VERIFIED_DATA` (7), `READ_VERIFIED_CONFIGURATION` (8), `READ_VERIFIED_DRIVER` (5), `READ_VERIFIED_MACHINE_CONFIGURATION` (11), `READ_VERIFIED_OWNER_TRUST` (12) or `READ_VERIFIED_BOOT_CONFIGURATION` (13). App (10) is not one: an app's seal is verified when procmgr creates from the app, against the roots its creator's process tree admits, which this request does not carry ([docs/signing.md](../../../docs/signing.md) § Verifier Discipline) |
| from `data[2]` | The name block (`procmgr_labels::READ_VERIFIED_NAME_WORD`): the install path the file must be signed under, in the canonical form of § Image Verification |
| cap[0] | File cap for the file, with Grant, as for `CREATE_FROM_FILE` (§ Label 13) |

procmgr serves it as follows:

1. **Checks.** `procmgr_labels::ReadVerifiedRequest::decode` reads the length, the role word and
   the name block. A request with a null cap[0], a length of zero or past its role's bound, a role
   word other than the six (the app role's among them), or no name block or a name that is not a
   canonical install path is refused with `INVALID_ARGUMENT` before procmgr opens the file. A
   request in the driver role from a sender whose signature policy does not load drivers is refused
   with `UNAUTHORIZED` before any read, and one whose badge names no live process with
   `INVALID_BADGE`. Each of these refusals deletes the cap.
2. **The account.** Under the table lock procmgr derives a copy of the sender's memmgr SEND from its
   table entry, so the copy is charged to the sender: its budget bounds it, and a teardown of the
   sender that deletes the entry's slot meanwhile cannot hand the request another cap. A sender
   procmgr registered with no memmgr SEND is refused with `OUT_OF_MEMORY`.
3. **Admission.** The read is one of the requests that wait on a sender's server: admitted here,
   or refused `BUSY` with its cap (§ Requests that wait on a sender's server).
4. **One copy.** With no lock held, procmgr opens the file (`FS_OPEN`) in a read session charged to
   the sender's account (§ Label 13, **Read session**), reads it once, `[0,
   length)`, one `FS_READ_MEMORY` at a time, into one run of frames it requests on the sender's
   account (`REQUIRE_CONTIGUOUS`) and maps in its own address space alone, and closes it, as
   `CREATE_FROM_FILE` reads an image (§ Label 13, its bounds on every call on the file cap
   included). The file cap is deleted on every path.
5. **Verify.** procmgr verifies the copy against the trust store in the one role the request
   names, under the requested name, for this build's architecture. A refusal
   replies `SIGNATURE_REFUSED` and logs one warning naming the name and the verifier's reason, as
   an image's does; the run returns to the sender's account.
6. **Hand over.** procmgr derives a Memory cap on the run carrying `RIGHTS_MEM_MAP` alone, unmaps
   the run from its own address space and deletes its own cap, so no process but memmgr holds a cap
   that can write it, and replies with the derived cap. A reply the sender cannot take (it is gone,
   or its `CSpace` is full) leaves the cap with procmgr, which deletes it and releases the run to
   the sender's account.

**Reply (success):** `data[0]` the verified body's length, the body being the run's first `data[0]`
bytes; `data[1]` the run's region id on the sender's account; `data[2]` its pages; `data[3..11]` the
body's SHA-512, the digest the verification checked, as eight little-endian `u64` words
(`procmgr_labels::READ_VERIFIED_DIGEST_WORD` = 3, `READ_VERIFIED_DIGEST_WORDS` = 8);
`data[11..19]` the pin of the root the copy verified under (`objsig::enrol::pin` of the anchor's
key), laid out as the digest is (`READ_VERIFIED_PIN_WORD` = 11), which a reader that admits roots
by pin compares with its own; `procmgr_labels::ReadVerifiedReply` encodes and decodes the 19 words
(`READ_VERIFIED_REPLY_WORDS`); cap[0] the map-only Memory cap. The sender maps it read-only and
parses only the body. A file read this way is never code to its reader: only a create runs a driver
image, and verifies it again. When it is done it unmaps the run, deletes the cap and names the
region to memmgr's `RELEASE_MEMORY_CAPS` on its own memmgr cap; its death releases the run with its
record.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY` | The run could not be had on the sender's account for a reason other than a max (`LIMIT`), the file's server refused the read session, its open or a read for want of memory (§ Label 13, **Read session**), the sender has no memmgr SEND, or the map-only cap could not be derived |
| 4 | `INVALID_BADGE` | No live process carries the badge |
| 7 | `INVALID_ARGUMENT` | A null cap[0], a length of zero or past the role's bound, a role word other than the six, or no name block or a name not in the canonical form |
| 10 | `IO_ERROR` | As for `CREATE_FROM_FILE` (§ Label 13) |
| 11 | `MAP_FAILED` | The run could not be mapped in procmgr, or its mapping would not come down |
| 13 | `UNAUTHORIZED` | The role is the driver role and the sender's signature policy does not load drivers |
| 18 | `SIGNATURE_REFUSED` | The copy does not verify in the requested role under the name |
| 21 | `LIMIT` | The max of the sender's budget node or of an ancestor refused the run (`memmgr_errors::LIMIT`), or the read session, its open or a read (§ Label 13, **Read session**) |
| 29 | `BUSY` | As for `CREATE_FROM_FILE` (§ Label 13) |

svctest's `procmgr_read_verified` phase reads its data-role fixture back and checks the copy's
charge, that the read session's charge has left the sender's subtree when the reply arrives, and
that the pin the reply carries is the build's root's, which the build writes beside the fixture;
and the refusal of the fixture under another name or in the configuration or
machine-configuration role, of a copy with a flipped byte, of an unsigned file, of a length past
the bound and of a zero length.

### Label 38: `READ_APP_FILE`

Read a file an app's seal lists for the sender and give it the file read-only, checked against its
line ([docs/application-model.md](../../../docs/application-model.md) § Stores and sets): the read
of an app's data or program a launcher or a shell makes, with no process created. The request names
the app as a set's row does, by the pin of the root its seal chains to and its seal hash, and
passes the app's directory in its store.

| Field | Meaning |
|---|---|
| label | `procmgr_labels::READ_APP_FILE` (38) |
| caller's cap | The sender's own procmgr cap (`ProcessInfo.procmgr_endpoint_cap`) |
| `data[0..8]` | The pin of the root the seal must chain to (`objsig::enrol::pin`), eight little-endian `u64` words (`procmgr_labels::READ_APP_FILE_PIN_WORD` = 0, `APP_DIGEST_WORDS` = 8) |
| `data[8..16]` | The seal hash, the SHA-512 of the seal's body, laid out as the pin is (`READ_APP_FILE_HASH_WORD` = 8) |
| from `data[16]` | The name block (`READ_APP_FILE_PATH_WORD`): the file's seal path, 1 to `READ_APP_FILE_PATH_MAX` (255) bytes in the form `objsig::app::ident::is_path` admits |
| cap[0] | The app's directory in its store, which procmgr walks with lookup and read rights alone |

`procmgr_labels::ReadAppFileRequest` encodes and decodes the request, 18 to 49 words
(`READ_APP_FILE_MIN_WORDS`, `READ_APP_FILE_MAX_WORDS`). The request carries no identifier: the
seal states it, and the pin and the seal hash bind the seal.

procmgr serves it as follows:

1. **Gate.** The request gate (§ Messages) admits the label on a client badge (kind 0), with any
   rights, 18 to 49 data words and exactly one cap, before any other check.
2. **Checks.** `ReadAppFileRequest::decode` reads the pin, the seal hash and the name block; no
   name block, or a path `is_path` refuses, is refused with `INVALID_ARGUMENT`. A sender whose
   signature policy does not hold the app role is refused with `UNAUTHORIZED`, one whose badge
   names no live process with `INVALID_BADGE`, and the account is taken as for `READ_VERIFIED`
   (§ Label 31, step 2).
3. **Admission.** The read is one of the requests that wait on a sender's server: admitted here,
   or refused `BUSY` with its cap (§ Requests that wait on a sender's server).
4. **Deadline.** Every call the read makes on the directory, and on each cap its walks return, is
   bounded by what remains of the request's deadline (`APP_REQUEST_DEADLINE_MS`, 30 s from its
   start) and by `FILE_CAP_CALL_TIMEOUT_MS` (10 s); one that fails or goes unanswered fails the
   request with `IO_ERROR`, and one the deadline leaves no time for is not made.
5. **The seal.** procmgr looks for the seal's verified root in its seal cache under (seal hash, pin,
   usage), the usage being the one the sender's anchors (the boot store and the sender's set) give
   the pin's root (`objsig::root_usage`). On a miss it walks the directory to `seal` (in a store
   directory, or in the view service's tree of the app, which serves the seal's own files checked
   against the seal, [services/viewd/docs/apps.md](../../viewd/docs/apps.md) § Seal files), reads it
   once into frames on the sender's account as `READ_VERIFIED` reads a file (§ Label 31, step 3),
   and refuses an object of zero bytes or past `process_table::app_read::SEAL_OBJECT_MAX` (about 160
   KiB) with `SIGNATURE_REFUSED`. A body whose SHA-512 is not the seal hash is refused with
   `SEAL_MISMATCH`, before any record is read. procmgr then verifies the object in the app role
   under the pin ([docs/signing.md](../../../docs/signing.md) § Signature Policy in procmgr) under
   each identifier the trailer's records name in the app role over that body
   (`process_table::app_read::seal_identifiers`), against the boot store and the sender's set, until
   one admits it; none admits it: `SIGNATURE_REFUSED`, one warning logged per identifier tried. The
   directory's server chooses the trailer it returns, and the view service serves it unchecked, so
   procmgr verifies a trailer's records only on this seal-cache miss, under the pin, the seal hash
   and the identifier, and there a trailer with no record that passes refuses the read. The verified
   root goes into the cache under that triple, replacing the least recently used of its
   `SEAL_CACHE_LEN` (8) entries. A cached root is reused only for a reader whose anchors give the
   pin's root the usage it verified under ([docs/signing.md](../../../docs/signing.md) § Scopes),
   and neither the boot store nor a set changes while procmgr runs, so it needs no second
   verification.
6. **The line.** procmgr finds the path's line in the root, or in the sub-listing whose range holds
   it: `seal.<i>`, read once from the directory and checked against the root's reference
   (`objsig::app::Listing::open`). A sub-listing that differs from its reference is refused with
   `FILE_MISMATCH`, and a path the seal does not list with `NOT_IN_SEAL`. A line of zero bytes,
   which has no frame to hand over, or longer than `READ_VERIFIED_IMAGE_MAX` (16 MiB) is refused
   with `INVALID_ARGUMENT` before the file is read.
7. **The file.** procmgr walks the directory to the path, reads the file once, `[0, length)`, into
   one run of frames on the sender's account as `READ_VERIFIED` does, and checks it against the
   line's length and SHA-512. A file the directory lacks, whose size its lookup reports as other
   than the line's length, or whose bytes differ from the line is refused with `FILE_MISMATCH`.
   The directory cap is deleted on every path, and every cap a walk's reply carries past the
   node's.
8. **Hand over.** As `READ_VERIFIED` hands its run over (§ Label 31, step 5).

**Reply (success):** `procmgr_labels::ReadVerifiedReply`, as `READ_VERIFIED`'s (§ Label 31): the
file's length, the run's region id and pages, the line's SHA-512 and the request's pin; cap[0] the
map-only Memory cap. The sender maps it, reads it and releases it as a `READ_VERIFIED` reader does.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY` | As for `READ_VERIFIED` (§ Label 31), or procmgr's heap could not hold a copy of the seal's root |
| 4 | `INVALID_BADGE` | No live process carries the badge |
| 7 | `INVALID_ARGUMENT` | No name block, a path not in the seal-path form, or a line of zero bytes or longer than `READ_VERIFIED_IMAGE_MAX` |
| 10 | `IO_ERROR` | A call on the directory or a cap its walks return failed, was refused for a reason other than an absent name or a name that is no directory where the path walks on (`FILE_MISMATCH`), went unanswered within its bound, or the deadline left it no time; or a reply was malformed |
| 11 | `MAP_FAILED` | As for `READ_VERIFIED` |
| 13 | `UNAUTHORIZED` | The sender's signature policy does not hold the app role |
| 18 | `SIGNATURE_REFUSED` | The tree's set no longer reads as one set, which a set `TRUST_EXTEND` built always does |
| 18 | `SIGNATURE_REFUSED` | The seal object is empty or past `SEAL_OBJECT_MAX`, does not split into a body and a trailer, does not verify in the app role under the pin and an identifier its records name, or its root does not parse |
| 21 | `LIMIT` | As for `READ_VERIFIED` |
| 25 | `SEAL_MISMATCH` | The seal's body's SHA-512 is not the seal hash |
| 26 | `FILE_MISMATCH` | The directory lacks the file, the seal or a sub-listing the seal names (or a component of its path is not a directory), or the file differs from its line in length or SHA-512, or a sub-listing from its reference |
| 27 | `NOT_IN_SEAL` | The seal lists no line at the path |
| 29 | `BUSY` | As for `CREATE_FROM_FILE` (§ Label 13) |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request (step 1) |

svctest's `procmgr_app_read` phase finds each app of the fixtures set by its row, reads a program
file of one back as the store holds it, and is refused a name its seal does not list; reads each
refusal fixture's executable, refused as its defect says (a changed, missing or longer file, or a
sub-listing that differs from its reference, `FILE_MISMATCH`; a wrong seal hash `SEAL_MISMATCH`;
a wrong pin, a line of another role or a key outside its prefix `SIGNATURE_REFUSED`), the other
fixtures' read back; and reads the manifest of every app whose seal verifies, more seals than the
cache holds, twice over.

### Label 39: `CREATE_FROM_APP`

Create a suspended process from an entry of an app
([docs/application-model.md](../../../docs/application-model.md) § Identity, § Launching), named as
a set's row names the app, by the pin of the root its seal chains to, its identifier and its seal
hash, together with the entry's name, and passed as the app's directory in its store. procmgr reads
the seal and the entry's executable from that directory, verified, on the child's account, or loads
the executable's body it retained from an earlier create (step 8), loads the
executable as `CREATE_FROM_FILE` loads a verified body, and records the app's identity on the child
(§ Label 40). A process created from an app may instead name a program of its own app by its seal
path (**Own program**).

**Request:**

| Field | Value |
|---|---|
| label bits `[0..16]` | 39 |
| label bits `[16..38]` | As for `CREATE_PROCESS`, save that `procmgr_labels::CREATE_APP_REFUSED`'s flags, `CREATE_PINNED`, `CREATE_DMA_HOLD`, `CREATE_PHYS_ACCESS`, `CREATE_RESERVE` and `CREATE_RESTORE`, are refused: an app is demand-paged, holds no device memory, sits outside the system reserve and is not restored. `CREATE_PRIVATE_IMAGE` keeps the child's text out of the image its entry's other instances share, and has the executable read from its file (step 8) |
| label bit 38 | `CREATE_APP_INTERPRETER`: the entry is interpreted, and cap[1] is its interpreter's app directory |
| label bit 39 | `CREATE_APP_OWN_PROGRAM`: the app block names a program of the creator's own app (**Own program**) |
| label bits 40, 41 and `[43..64]` | Reserved, zero (`CREATE_APP_RESERVED_MASK`), bits 40 and 41, the other create labels' `CREATE_FATAL` and `CREATE_SESSION_CREATOR`, among them |
| label bit 42 | `CREATE_CREATOR_NAMED`, as for `CREATE_PROCESS` (**Named-creator flag**, § Label 1) |
| data[0..4] | When `CREATE_ARGV_ENV` is set: the `ArgvEnvHeader`, as for `CREATE_PROCESS` |
| data[0], or data[4] with `CREATE_ARGV_ENV` | When `CREATE_MEMORY_MAX` is set: the child's memory max in pages, as for `CREATE_PROCESS` |
| the words after them (`procmgr_labels::create_app_word`) | The app block (`procmgr_labels::AppTarget`). For an entry: the pin of the root the seal must chain to (`objsig::enrol::pin`) and the seal hash, the SHA-512 of the seal's body, each in eight little-endian `u64` words as `READ_APP_FILE` lays them (§ Label 38); then a name block holding the app's identifier, 1 to `CREATE_APP_IDENTIFIER_MAX` (255) bytes; then one holding the entry's name, 1 to `CREATE_APP_ENTRY_MAX` (64) bytes. With `CREATE_APP_OWN_PROGRAM`: one name block holding the program's seal path, 1 to `CREATE_APP_PATH_MAX` (255) bytes |
| cap[0] | The app's directory in its store, which procmgr walks with lookup and read rights alone |
| cap[1] | With `CREATE_APP_INTERPRETER`: the interpreter's app directory, walked as cap[0] is |
| the caps after them | As the caps after cap[0] of `CREATE_FROM_FILE` (§ Label 13): the optional creator endpoint, then the charge node's handle, the argv/env Memory cap and the death-relay cap when their flags are set |

`procmgr_labels::with_app_target` appends the app block to a request, and
`procmgr_labels::AppTarget::decode` reads it: 2 to 63 data words (`CREATE_FROM_APP_MIN_WORDS`,
`CREATE_FROM_APP_MAX_WORDS`) and 1 to 4 caps. The request carries no length word: the seal's line
gives the executable's length. The limits are the seal format's
([docs/signing.md](../../../docs/signing.md) § Seals and Sets; `objsig::app::ident`).

procmgr serves it as follows:

1. **Gate.** The request gate (§ Messages) admits the label on a client badge (kind 0), on a session
   creator (kind 6; § Session creator) and on a tree creator (kind 9; § Tree creator), with any
   rights, 2 to 63 data words and 1 to 4 caps, before any other check; it refuses a label with any
   of bits 48 to 63 set as an unknown one.
2. **Checks.** A refused label bit, a reserved one below 48 (the request gate refuses one from 48
   up, § Messages), or caps that do not match the flags, is refused
   with `INVALID_ARGUMENT`. `AppTarget::decode` reads the app block; a block that does not
   decode, an identifier, entry name or path not in the seal format's form
   (`objsig::app::ident`), or `CREATE_APP_INTERPRETER` with `CREATE_APP_OWN_PROGRAM`, is
   refused with `INVALID_ARGUMENT`. The creator, the scheduling fields, the memory max, the
   argv and env and `CREATE_CREATOR_NAMED` are checked as for `CREATE_PROCESS` (§ Label 1). A
   creator whose signature policy does not hold the app role is refused with `UNAUTHORIZED`,
   and so is a request for its own program from a creator with no recorded identity.
3. **Admission, and the deadline.** The create is one of the requests that wait on a sender's
   server: admitted after the checks above, or refused `BUSY` with its caps (§ Requests that wait
   on a sender's server). Every call it makes on a directory, and on each cap its walks return, is
   bounded by the request's deadline as `READ_APP_FILE`'s are (§ Label 38, step 4).
4. **The child.** procmgr registers the child with memmgr and builds it as for `CREATE_PROCESS`;
   every read below is made into frames on the child's account, as `CREATE_FROM_FILE` reads its
   object.
5. **The seal.** procmgr takes the seal's verified root from its seal cache under (seal hash, pin,
   usage), the usage the child's anchors (the boot store and the set the child takes) give the pin's
   root, when the cached root's identifier is the request's; a cached root of another identifier is
   refused with `SIGNATURE_REFUSED`. On a miss it reads the directory's `seal` once, as
   `READ_APP_FILE` does (§ Label 38, step 5), from a store directory or the view service's tree of
   the app alike, and verifies the trailer's records only there: a body whose SHA-512 is not the
   seal hash is refused with `SEAL_MISMATCH`, and an object that does not verify in the app role,
   against the boot store and the child's set, under the pin and the request's identifier alone with
   `SIGNATURE_REFUSED`; the verified root goes into the cache.
6. **The entry.** The seal's entry of the request's name, else `NOT_IN_SEAL`. A hidden entry is
   refused with `UNAUTHORIZED` unless the creator's recorded identity is the app's, the same root
   pin and identifier, or the request came on a session creator carrying
   `SESSION_RIGHT_HIDDEN_ENTRY` (§ Session creator). A request whose `CREATE_APP_INTERPRETER` flag
   disagrees with whether the entry is interpreted is refused with `INTERPRETER_REFUSED`.
7. **The interpreter.** For an interpreted entry, procmgr reads the seal in the interpreter's
   directory (cap[1]) and takes its hash, and verifies it under the root pin and identifier the
   entry's interpreter triple names, the cache serving it as in step 5. The seal must verify under
   them and hold an entry of the triple's name marked `interpreter` and itself uninterpreted:
   otherwise `INTERPRETER_REFUSED`. The child runs that entry's executable, read from the
   interpreter's directory.
8. **The executable.** procmgr finds the executable's line as `READ_APP_FILE` finds a line
   (§ Label 38, step 6). A line in a role other than program is refused with `NOT_IN_SEAL`, and a
   line of zero bytes or longer than `READ_VERIFIED_IMAGE_MAX` (16 MiB) with `INVALID_ARGUMENT`.
   It walks to the file and refuses one that is absent or not of the line's length with
   `FILE_MISMATCH`. When it retains a body of the line's SHA-512 and length from an earlier create
   ([README.md](../README.md#image-sharing) § Image Sharing, Retained bodies) and the child's image
   is not private, it takes that body and neither opens nor reads the file, so a file whose bytes
   changed at the same length is not noticed and the body the line names runs. Otherwise it reads
   the file once and checks it against the line as `READ_APP_FILE` does (§ Label 38, step 7); a file
   that differs is refused with `FILE_MISMATCH`. The read is into frames on the child's account,
   and a retained body's are not, so a create refused `LIMIT` for the read's frames under a tight
   max can succeed once the body is retained. The directory caps are deleted once the executable is
   found or read, on every path.
9. **Load.** The executable carries no signature of its own: its line in the verified seal stands
   for one. procmgr checks the release it declares (`RELEASE_NOT_SERVED`, § Image Verification),
   gives the child its creator's policy narrowed to the app role
   (`process_table::sign_policy::app_child_roles`), and loads it as `CREATE_FROM_FILE` does, its
   read-only segments shared with the other instances of the same executable, which the line's
   SHA-512 and length name, unless `CREATE_PRIVATE_IMAGE` is set. The child's `ProcessInfo` names
   the executable it runs (`ProcessInfo::exec_name`;
   [abi/process-abi/README.md](../../../abi/process-abi/README.md) § ProcessInfo): the identifier of
   the app whose seal lists it, the interpreter's for an interpreted entry, and its seal path there.
   procmgr records the identity on the child's entry before it replies (§ Label 40), so no request
   reads the child before it is recorded.

**Own program.** With `CREATE_APP_OWN_PROGRAM`, procmgr takes the root pin, identifier and seal hash
from the creator's recorded identity, finds the seal as in step 5, and reads the program at the
path's line as in step 8, cap[0] being the creator's app directory. The child's identity is the
creator's app and entry, flagged `IDENTITY_OWN_PROGRAM`, with no interpreter: the program is the
app's own code, run under its identity. Its `ProcessInfo` names the program as the creator's app's,
at the request's path.

procmgr deletes every cap a refused request carried; of an admitted one, the directories once the
executable is found or read, and the rest as for `CREATE_FROM_FILE` (§ Label 13).

**Reply (success):** data[0] as for `CREATE_FROM_FILE`, the max the child's budget node took;
cap[0] the child's launcher handle, with every right of `procmgr_labels::LAUNCHER_RIGHTS`
(§ Messages); and cap[1] the child's node handle, only with `CREATE_NODE_HANDLE`. No process handle
and no capability of the child's threads reaches the creator, so the creator starts, queries, pipes
and destroys the child, and cannot replace its namespace, read or write its memory or registers,
or debug it: the identity procmgr records (§ Label 40), the hidden-entry rule (step 6) and **Own
program** hold for the code procmgr loaded. No label a launcher is served installs a namespace: the
child's view is installed by a view installer over a root its parent chain reaches (§ Label 50), and
`START_PROCESS` refuses the child `VIEW_PENDING` until that view is committed (§ Label 2;
[docs/process-lifecycle.md](../../../docs/process-lifecycle.md) § Creation from an App). The
creator endpoint the create carries, when it carries one, is the child's way to its creator.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY` | As for `CREATE_FROM_FILE`, or procmgr's heap could not hold the child's identity or a copy of a seal's root |
| 4 | `INVALID_BADGE` | The tree creator the create came on had ended when procmgr read the request (§ Tree creator) |
| 7 | `INVALID_ARGUMENT` | Step 2's checks, `CREATE_FROM_FILE`'s that apply, a badge that names no live process or one a destroy has begun on before the reply delivers the child among them, a tree creator that ends during the create, or an executable's line of zero bytes or longer than `READ_VERIFIED_IMAGE_MAX` |
| 10 | `IO_ERROR` | As for `READ_APP_FILE` (§ Label 38) |
| 13 | `UNAUTHORIZED` | The creator's signature policy does not hold the app role; a hidden entry from a creator whose identity is not the app's, on no session creator carrying `SESSION_RIGHT_HIDDEN_ENTRY`; an own program from a creator with no recorded identity |
| 18 | `SIGNATURE_REFUSED` | The app's seal does not verify in the app role under the pin and the request's identifier, a cached root names another identifier, or the object is empty or past `SEAL_OBJECT_MAX` |
| 21 | `LIMIT` | As for `READ_APP_FILE`, or as for `CREATE_PROCESS` |
| 24 | `RELEASE_NOT_SERVED` | As for `CREATE_PROCESS` (§ Image Verification) |
| 25 | `SEAL_MISMATCH` | The seal's body's SHA-512 is not the seal hash |
| 26 | `FILE_MISMATCH` | As for `READ_APP_FILE`, for a seal, a sub-listing or the executable |
| 27 | `NOT_IN_SEAL` | The seal holds no entry of the name, or the executable's line is absent or not of the program role |
| 28 | `INTERPRETER_REFUSED` | The interpreter flag disagrees with the entry, or the interpreter's seal does not verify under the entry's triple or holds no entry of its name marked `interpreter` and uninterpreted |
| 29 | `BUSY` | As for `CREATE_FROM_FILE` (§ Label 13) |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request (step 1) |

`CREATE_FROM_FILE`'s other codes (`INVALID_ELF`, `MAP_FAILED`, `INSUFFICIENT_RIGHTS`,
`ARGV_ENV_STILL_MAPPED`) apply as they do there.

svctest's `procmgr_app_create` phase creates apps of the test set from their entries, checks that
each reply carries the launcher handle alone, reads each child's identity on it and has the child
read it on its own cap, an interpreted entry's with its interpreter's, and the executable its
`ProcessInfo` names, an interpreted entry's its interpreter's and an own program's its path; is
refused `CONFIGURE_NAMESPACE`, `CHECKPOINT`, `CONFIGURE_CREATOR`, `BIND_DEATH_OBSERVER` and the
debug labels on a launcher, `START_PROCESS` and `DESTROY_PROCESS` on a launcher narrowed to query, a
`NARROW` past the sender's rights or to another kind, and a `NARROW` on its own procmgr cap; is
refused an interpreted entry sent without its interpreter and an interpreter sent for an entry that
names none; has a child start a program of its own app, and is refused one from svctest, which has
no identity, and a path its seal does not list or lists as data; has a hidden entry started by a
process of its app, and through a session creator (sessiond's, which starts it as a session's
leader), and refused from svctest and from a process of another app; is refused the session-creator
flag on `CREATE_FROM_APP`, and from svctest's badged creator on the other create labels; and creates
each refusal fixture, answered as its defect says, and every app whose seal verifies, more seals
than the cache holds, twice over. Each app child it starts is created through a session's leader,
whose view service launches it, and a child that creates apps launches its own children through the
job badge in its granted table; the phase's view refusal and its granted-table child are § Label
50's. Its `procmgr_image_sharing` phase runs an app's child created with `CREATE_PRIVATE_IMAGE` and
one created without, each of which writes a page of its own text through its own `Thread` cap: the
shared one's write is refused, since its text is the image object's, and the private one's is made
([services/svctest/README.md](../../svctest/README.md)).

### Label 40: `QUERY_IDENTITY`

Read the identity procmgr recorded on a process created from an app (§ Label 39): the sender's own,
sent on its own procmgr cap, or its child's, sent on the child's process handle or on its launcher
handle carrying `LAUNCHER_RIGHT_QUERY`.

| Field | Meaning |
|---|---|
| label | `procmgr_labels::QUERY_IDENTITY` (40) |
| caller's cap | The sender's own procmgr cap, a process handle, or a launcher handle carrying `LAUNCHER_RIGHT_QUERY` |
| `data[0]` | The record: `IDENTITY_OF_APP` (0) the app's, `IDENTITY_OF_INTERPRETER` (1) the interpreter's of an interpreted entry |

The request gate (§ Messages) admits it on a client badge (kind 0), a
process handle, or a launcher handle carrying `LAUNCHER_RIGHT_QUERY`, with exactly one data word and
no cap, and refuses any other with `ipc::gate::REQUEST_REFUSED`.

**Reply (success):** `procmgr_labels::IdentityAnswer` in the data words. A process with no such
record (one not created from an app, the un-badged creator among them, or the interpreter of an
entry that is not interpreted) answers one word, zero. A record answers the flags word, then the
root scope of the record's root (`procmgr_labels::RootScope`, `ROOT_SCOPE_WORDS` (5) words, as
§ Label 59 answers it for the process's tree), then the pin, the seal hash and the identifier's and
the entry's name blocks, laid out as `CREATE_FROM_APP`'s app block is, at most
`IDENTITY_REPLY_MAX_WORDS` (64) words: a record of the longest identifier and entry fills all 64
data words of a message (`MSG_DATA_WORDS_MAX`), so the reply has no room for another field. procmgr
reads the scope from the boot store and the process's tree's anchor set as it answers, holding the
set for the answer. The flags are `IDENTITY_RECORDED` (bit
0), set on every record; `IDENTITY_INTERPRETED` (bit 1), the entry is interpreted, so selector 1
answers a record; `IDENTITY_OWN_PROGRAM` (bit 2), the process runs a program of its creator's
app under the creator's identity; and `IDENTITY_AGENT` (bit 3), the process is an agent of its
creator's app, running an executable no signature names (§ Label 62), under the creator's app
and entry with no interpreter. The interpreter's record names the interpreter's root pin, the
hash of the seal procmgr verified, its identifier and its entry, and its flags are
`IDENTITY_RECORDED` alone.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_BADGE` | No live process carries the badge |
| 7 | `INVALID_ARGUMENT` | An unknown selector |
| 18 | `SIGNATURE_REFUSED` | The process's tree's set no longer reads as one set, which a set `TRUST_EXTEND` built always does |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request |

### Label 45: `NARROW`

Make a narrower handle of the process a launcher handle names: the only way to a handle with fewer
rights.

| Field | Meaning |
|---|---|
| label | `procmgr_labels::NARROW` (45) |
| caller's cap | A launcher handle carrying `LAUNCHER_RIGHT_NARROW` |
| `data[0]` | The kind of the handle asked for: `procmgr_labels::LAUNCHER_HANDLE` (3) or `procmgr_labels::JOB_CONTROL_HANDLE` (4) |
| `data[1]` | Its rights, in that kind's bits (§ Messages) |
| caps | None |

The request gate (§ Messages) admits it on a launcher handle carrying `LAUNCHER_RIGHT_NARROW`, with
exactly two data words and no cap, and refuses any other, on a badge of any kind, with
`ipc::gate::REQUEST_REFUSED`. `procmgr_labels::NarrowRequest::decode` reads the words, and
`process_table::narrowed_badge` decides the request under the table lock: the kind must be one
procmgr narrows to (`procmgr_labels::narrowed_rights`) and the rights within the ones that kind
defines, else `INVALID_ARGUMENT`; the launcher rights the asked handle stands for
(`procmgr_labels::launcher_rights_for`: a launcher's own, a job-control handle's of their names)
must be within the sender's, else `UNAUTHORIZED`, so no handle is wider than the one it is made
from, equal rights and no right being within them; and the sender must name a live process no
destroy has marked, or a live job (§ Jobs), else `INVALID_BADGE`. A handle that names a job is
narrowed also once the job's first process has ended or is marked, so a success is no proof that the
process lives.

**Reply (success):** cap[0] a SEND on procmgr's endpoint, with the grant right, badged with the kind
and the rights asked for over the sender's identity: a handle of the same process. procmgr keeps
nothing for it, so a handle outlives its process as the handle it came from does, every request on
it then answered as for a process that has gone.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY` | The handle could not be derived |
| 4 | `INVALID_BADGE` | The sender names no live process, or one a destroy has marked, and no live job |
| 7 | `INVALID_ARGUMENT` | A kind procmgr does not narrow to, or a right that kind does not define |
| 13 | `UNAUTHORIZED` | A right the asked handle stands for that the sender lacks |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request |

### Label 41: `STOP`

Stop the process a handle names: procmgr holds its address space (`SYS_ASPACE_HOLD`), so none of its
threads executes a user instruction until a `CONTINUE`, and a call one of them has in flight is not
cancelled: it completes, and returns to its thread after the `CONTINUE`
([docs/process-lifecycle.md](../../../docs/process-lifecycle.md) § Stop, Capture and Dump Holds). On
a handle that names a job, it stops every process of the job (§ Jobs).

| Field | Meaning |
|---|---|
| label | `procmgr_labels::STOP` (41) |
| caller's cap | A launcher handle carrying `LAUNCHER_RIGHT_STOP`, a job-control handle carrying `JOB_RIGHT_STOP`, or a process handle |
| data | None |
| caps | None |

The request gate (§ Messages) admits it on those handles with no data word and no cap, and refuses
any other, on a badge of any kind, with `ipc::gate::REQUEST_REFUSED`. procmgr makes the stop as the
transition table of docs/process-lifecycle.md § Stop, Capture and Dump Holds says: a process a
capture or a dump holds is stopped with no hold of its own, the capture's end then keeping the hold;
a process already stopped is left as it is. The kernel call is made with no lock held, and procmgr's
calls on one process are made one at a time.

**Reply (success):** `SUCCESS`, once the space is held. A stop that took effect is posted to the
process's observers that asked for stops and continues (§ Label 44) as a stop with
`OBSERVE_CAUSE_REQUESTED`, before the reply; a stop of a stopped process posts nothing.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY` | procmgr's `CSpace` refused the copy of the space's cap the hold names, or, for a job, its heap the list of members; nothing changed, but for a job as § Jobs says |
| 4 | `INVALID_BADGE` | The handle names no live process, one a destroy has marked, or one that ended during the stop |
| 20 | `SPACE_HELD` | A hold procmgr did not take holds the space, or the hold was interrupted; nothing changed, but for a job as § Jobs says |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request |

Only procmgr's own cap of a space carries `RIGHTS_AS_HOLD`, so no other holder takes a hold, and
`SPACE_HELD` is the answer to a kernel refusal procmgr does not expect. svctest's
`procmgr_job_control` phase stops a child whose call to it is in flight, answers the call while the
child is stopped, and requires the child to run only after the `CONTINUE`, with the reply; a
second stop to post nothing; a holder of a copy of the child's own space cap to be refused both a
hold and a release of the stopped space; and a destroy of a stopped child to end it.

### Label 42: `CONTINUE`

Continue a stopped process: procmgr ends the stop and releases its hold of the space
(`SYS_ASPACE_RELEASE`), unless a capture or a dump holds the space, whose end then releases it. On a
handle that names a job, it continues every process of the job (§ Jobs).

| Field | Meaning |
|---|---|
| label | `procmgr_labels::CONTINUE` (42) |
| caller's cap | A launcher handle carrying `LAUNCHER_RIGHT_CONTINUE`, a job-control handle carrying `JOB_RIGHT_CONTINUE`, or a process handle |
| data | None |
| caps | None |

The request gate admits it as `STOP` (§ Label 41). A `CONTINUE` ends a stop whatever its cause, a
`STOP_SELF`'s too, and never a capture's or a dump's hold.

**Reply (success):** `SUCCESS`. A continue that took effect is posted to the process's observers
that asked for stops and continues (§ Label 44) as a continue with `OBSERVE_CAUSE_REQUESTED`,
before the reply; a continue of a process not stopped posts nothing. A release the kernel refuses,
of a space whose teardown began, commits as made: the continue is answered `SUCCESS` and posted.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY` | procmgr's `CSpace` refused the copy of the space's cap the release names, or, for a job, its heap the list of members; the process stays stopped (for a job, § Jobs) |
| 4 | `INVALID_BADGE` | The handle names no live process, one a destroy has marked, or one that ended during the continue |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request |

### Label 43: `INTERRUPT`

Interrupt the process a handle names: procmgr queues an opaque code on the process's event queue
(§ Label 47) and posts it to the process's main thread as an upcall the kernel delivers at any
instruction (`SYS_THREAD_POST_UPCALL` with `UPCALL_ANY_INSTRUCTION`), so a handler the process
bound to its upcall class takes it, a compute-bound thread included
([docs/fault-handling.md](../../../docs/fault-handling.md) § Asynchronous Upcalls). When the thread
cannot take it, procmgr applies the default the request names. On a handle that names a job, it
interrupts every process of the job (§ Jobs).

| Field | Meaning |
|---|---|
| label | `procmgr_labels::INTERRUPT` (43) |
| caller's cap | A launcher handle carrying `LAUNCHER_RIGHT_INTERRUPT`, a job-control handle carrying `JOB_RIGHT_INTERRUPT`, or a process handle |
| `data[0]` | The code, below 2^32 |
| `data[1]` | The default (`procmgr_labels::InterruptDefault`): 0 none, 1 stop, 2 destroy |
| caps | None |

The request gate admits it on those handles with two data words and no cap, and
`procmgr_labels::InterruptRequest::decode` reads them. Under the table lock procmgr queues the code
and posts the upcall, so the thread cap it names stays procmgr's while the post is made. The kernel
answers a post to a thread with no upcall class bound, not yet started or exited `InvalidState`, and
procmgr then applies the default after the lock: none does nothing more; stop stops the process as
`STOP` does (§ Label 41), the stop's cause the interrupt; destroy destroys it as `DESTROY_PROCESS`
does (§ Label 8), its end the interrupt's. A post the kernel answers `QueueFull`, an upcall already
pending, leaves the code queued for the handler to take. The upcall of a stopped process is posted
as any other: the kernel delivers it at a return to user mode, which no thread of a held space
makes, so the handler takes it after the `CONTINUE` and the stop's hold is not bypassed
([docs/process-lifecycle.md](../../../docs/process-lifecycle.md) § Stop, Capture and Dump Holds). A
call the thread has in flight is not cancelled by it: the upcall is delivered once the call returns.

**Reply (success):** `SUCCESS`, `data[0]` `INTERRUPT_POSTED` (0) when the upcall was posted or
one was pending, or `INTERRUPT_DEFAULT_APPLIED` (1) when the default was applied. A stop the stop
default made is posted to the process's observers that asked for stops and continues (§ Label 44)
as a stop with `OBSERVE_CAUSE_INTERRUPTED` and the code, before the reply; a stop default of a
stopped process leaves it as it is and posts nothing. The end the destroy default made is posted as
an end with `OBSERVE_CAUSE_INTERRUPTED` and the code, its exit reason `EXIT_KILLED`. The reply says
of the process what a `DESTROY_PROCESS` reply says (§ Label 8), its teardown to follow; on a handle
that names a job it says what a `DESTROY_JOB` reply says (§ Label 53).

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY` | The stop default: as for `STOP`; or, for a job, procmgr's heap refused the list of its members |
| 4 | `INVALID_BADGE` | The handle names no live process, or one a destroy has marked, or a job with no member left to interrupt |
| 7 | `INVALID_ARGUMENT` | `data[0]` is 2^32 or more, or `data[1]` names no default |
| 20 | `SPACE_HELD` | The stop default: as for `STOP` |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request |

svctest's `procmgr_interrupt` phase interrupts a compute-bound app with no handler under each
default, and an app whose handler is bound while it is stopped in a call to svctest, requiring the
upcall only after the `CONTINUE`; its `procmgr_job_control` phase interrupts an unstarted child on
its process handle, whose destroy default ends it.

### Label 44: `OBSERVE`

Bind an observer of the process a handle names, or of the job a handle naming a job names (§ Jobs):
an event queue procmgr posts the process's end to, or the job's, and its stops and continues when
the observer asks for them.

| Field | Meaning |
|---|---|
| label | `procmgr_labels::OBSERVE` (44) |
| caller's cap | A launcher handle carrying `LAUNCHER_RIGHT_OBSERVE`, a job-control handle carrying `JOB_RIGHT_OBSERVE`, or a process handle |
| `data[0]` | The observer's correlator, the tag of every event posted to it |
| `data[1]` | Optional flags (`procmgr_labels::ObserveRequest`): `OBSERVE_TRANSITIONS` (bit 0) asks for each stop and continue beside the end; absent or 0, the end alone; any other bit is refused |
| `caps[0]` | An event queue cap carrying `RIGHTS_EQ_POST`, which procmgr keeps |

The request gate admits it on those handles with one or two data words and one cap. A process takes
at most `process_table::observers::OBSERVERS_MAX` (8) observers, each a capability slot and 24
bytes of procmgr's, charged to procmgr's node (§ Label 1). procmgr posts each event an observer
takes to it, a `procmgr_labels::ObserverEvent` in the payload word (`ObserverEvent::payload`) and
the correlator in the tag word, and drops a post a full queue refuses, as the kernel drops a death
post:

| Bits | Field | Values |
|---|---|---|
| 0..32 | code | An end's exit reason, truncated to 32 bits; the interrupt's code for `OBSERVE_CAUSE_INTERRUPTED`; the stated code of a stated end; 0 for any other stop and a continue |
| 32..40 | event | `OBSERVE_EVENT_END` (1), `OBSERVE_EVENT_STOP` (2), `OBSERVE_EVENT_CONTINUE` (3) |
| 40..48 | cause | `OBSERVE_CAUSE_EXITED` (1) and `OBSERVE_CAUSE_DESTROYED` (2) of an end, `OBSERVE_CAUSE_INTERRUPTED` (3) of an end or a stop an `INTERRUPT`'s default made, `OBSERVE_CAUSE_REQUESTED` (4) of a stop or a continue, `OBSERVE_CAUSE_SELF` (5) of a `STOP_SELF`, `OBSERVE_CAUSE_JOB_ENDED` (6) of a job's end (§ Jobs) |
| 48 | stated | `OBSERVE_STATED`: an end the process stated by `EXIT_AS` (§ Label 48), with the cause and code it stated |
| 49..64 | | Zero |

An end the process came to itself, by an exit or a fault, whether procmgr reaps it or a destroy
finds it ended, is posted `OBSERVE_CAUSE_EXITED` with its exit reason; a destroy of a running or
stopped process `OBSERVE_CAUSE_DESTROYED` with `EXIT_KILLED` (`0x2000`), and one an `INTERRUPT`'s
destroy default made `OBSERVE_CAUSE_INTERRUPTED` with the interrupt's code. Each observer is posted
the events in the order of the process's transitions, the end last: procmgr takes the observers out
with the process's entry, posts the end, and deletes their queue caps.

An observer is posted one end in its life, since the end takes it out of the record that holds it:
a process's observer the process's end, and a job's observer the job's end
(`OBSERVE_CAUSE_JOB_ENDED`) once its last member ended, and none of its members' ends. An observer
bound without `OBSERVE_TRANSITIONS` is posted that end and nothing else, one entry in its life, so a
queue that holds an entry free for each such observer bound to it never refuses its end, whatever
the process or the job stopped and continued before. An observer bound with it is posted each stop
and continue too, and its holder sizes or drains its queue for them: a post the full queue refuses
is dropped, the end's among them.

**Reply (success):** `SUCCESS`.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY` | procmgr's heap refused the observer |
| 4 | `INVALID_BADGE` | The handle names no live process, or one a destroy has marked |
| 7 | `INVALID_ARGUMENT` | `caps[0]` is no event queue cap carrying `RIGHTS_EQ_POST`, or `data[1]` sets a bit other than `OBSERVE_TRANSITIONS` |
| 21 | `LIMIT` | The process, or the job, has `OBSERVERS_MAX` observers already |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request |

The cap of a refused request is deleted. svctest's `procmgr_job_control` phase binds observers
on a process handle up to the bound, requires the next refused `LIMIT` and an endpoint or a queue
cap without POST `INVALID_ARGUMENT`, and checks every event above with its cause and code; its
`procmgr_app_create` phase binds one on a job-control handle.

### Label 46: `STOP_SELF`

Stop the sender itself, as `STOP` stops a process (§ Label 41).

| Field | Meaning |
|---|---|
| label | `procmgr_labels::STOP_SELF` (46) |
| caller's cap | The sender's own procmgr cap (kind 0) |
| data | None |
| caps | None |

The request gate admits it on a badge of kind 0 with no data word and no cap, and refuses it on a
handle, which would stop the process the handle names rather than the sender. procmgr holds the
sender's space while the sender waits in this call, then replies: the reply reaches the sender
after a `CONTINUE` on a handle of it. The stop is posted to the sender's observers that asked for
stops and continues (§ Label 44) with `OBSERVE_CAUSE_SELF`; a `CONTINUE` ends it as any stop.

**Reply (success):** `SUCCESS`, received once the sender is continued.

**Error codes:** `INVALID_BADGE`, `SPACE_HELD` and `OUT_OF_MEMORY` as for `STOP`, and
`ipc::gate::REQUEST_REFUSED` from the request gate.

### Label 47: `TAKE_EVENTS`

Take the sender's queued events: the codes `INTERRUPT` (§ Label 43) queued on its process's event
queue since the last take, which a handler reads after its upcall, since an upcall a pending one
refused carries no code of its own.

| Field | Meaning |
|---|---|
| label | `procmgr_labels::TAKE_EVENTS` (47) |
| caller's cap | The sender's own procmgr cap (kind 0) |
| data | None |
| caps | None |

The request gate admits it on a badge of kind 0 with no data word and no cap. The queue
(`process_table::events`) holds at most `procmgr_labels::EVENTS_MAX` (16) codes in the process's
entry; an `INTERRUPT` past that drops the oldest code and counts the drop, the count saturating.
The queue is part of the entry, so it takes no allocation of its own and no request is refused for
its sake (§ Label 1, the per-process state).

**Reply (success):** `SUCCESS`, `data[0]` the count of codes dropped since the last take, then the
queued codes, oldest first, one per data word (`procmgr_labels::TakenEvents`); the queue and the
count are empty after it.

**Error codes:** `INVALID_BADGE` when the badge names no live process, or one a destroy has
marked; `ipc::gate::REQUEST_REFUSED` from the request gate.

### Label 48: `EXIT_AS`

End the sender as the cause and code it states. A runtime that stands in for another process (an
interpreter, a compatibility layer) ends as that process would have, so that observers see the end
it stands for rather than an exit of the runtime.

| Field | Meaning |
|---|---|
| label | `procmgr_labels::EXIT_AS` (48) |
| caller's cap | The sender's own procmgr cap (kind 0) |
| `data[0]` | The cause: `OBSERVE_CAUSE_EXITED` (1), `OBSERVE_CAUSE_DESTROYED` (2) or `OBSERVE_CAUSE_INTERRUPTED` (3) |
| `data[1]` | The code, below 2^32 |
| caps | None |

The request gate admits it on a badge of kind 0 with two data words and no cap, and
`procmgr_labels::ExitAsRequest::decode` reads them. procmgr ends the sender as its exit ends it
([docs/process-lifecycle.md](../../../docs/process-lifecycle.md) § Process Death): its children take
its parent, or are destroyed when it was created contained, and its exit is recorded for
`QUERY_PROCESS`. A sender whose end came first, by an exit or a fault procmgr has not reaped yet,
keeps that end. Its observers (§ Label 44) are posted an end with the stated cause and code, marked
`OBSERVE_STATED`. Its death relay, its end queue, logd and `QUERY_PROCESS` carry the exit reason
`ExitAsRequest::exit_reason` gives: the code when the cause is `OBSERVE_CAUSE_EXITED` and the
code is a voluntary exit's (below `EXIT_FAULT_BASE`), `EXIT_KILLED` otherwise, so no process states
a fault there.

**Reply:** none reaches the sender, which has ended by then.

**Error codes:** `INVALID_ARGUMENT` for an unknown cause or a code of 2^32 or more;
`INVALID_BADGE` when the badge names no live process, or one a destroy has marked;
`ipc::gate::REQUEST_REFUSED` from the request gate.

### Label 49: `MINT_VIEW_INSTALLER`

Mint a view installer over a root process: the authority to install the view of each process
`CREATE_FROM_APP` or `CREATE_UNSEALED` made at or below that root (§ Label 50). A session's holder
of a session creator mints one over the session's leader, so the views of the session's app
processes come from it and from no parent of theirs
([docs/namespace-model.md](../../../docs/namespace-model.md)).

| Field | Meaning |
|---|---|
| label | `procmgr_labels::MINT_VIEW_INSTALLER` (49) |
| caller's cap | A session creator carrying `SESSION_RIGHT_VIEW_INSTALLER` (§ Session creator) |
| data words | None |
| cap[0] | A handle naming the root that carries the authority to destroy it: a process handle, or a launcher handle carrying `LAUNCHER_RIGHT_DESTROY` |

The request gate admits it on a session creator with the right, no data word and one cap. procmgr
deletes cap[0] whatever the outcome. Destroy authority is the bound: an installer adds no authority
over the root's subtree that the root's destroyer did not hold, since a destroy ends what a view
could only shape.

**Reply (success):** cap[0] the installer, a `SEND|GRANT` with the Identify right
(`RIGHTS_EP_IDENTIFY`), by which its holder tells a handle on procmgr's endpoint from any other cap
before it calls it (`SYS_ENDPOINT_IDENTIFY`), badged with a badge of kind
`procmgr_labels::VIEW_INSTALLER` (kind 5, no rights) whose identity is the root's process badge. An
installer is served `INSTALL_VIEW` alone; the request gate refuses any other label on it with
`ipc::gate::REQUEST_REFUSED`. It stays valid while its root lives: once the root has ended, its
rounds are refused `INVALID_BADGE`.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY` | The installer's derive failed |
| 4 | `INVALID_BADGE` | The root names no live process, or one a destroy has begun on |
| 7 | `INVALID_ARGUMENT` | cap[0] is no handle on procmgr's endpoint |
| 13 | `UNAUTHORIZED` | cap[0] is a launcher handle without `LAUNCHER_RIGHT_DESTROY`, a job-control handle, or a handle of any other kind |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request: no session creator, no `SESSION_RIGHT_VIEW_INSTALLER`, a data word, or not one cap |

### Label 50: `INSTALL_VIEW`

Install the view of a process `CREATE_FROM_APP` or `CREATE_UNSEALED` made, before it starts, in
rounds: an `OPEN` that stages its root, cwd and bundle directories, `GRANTS` rounds that stage its
granted table, and a `COMMIT` that seals the view, after which `START_PROCESS` starts it (§ Label
2). An `ABORT` drops an open install. procmgr holds the staged caps on the child's entry until the
start copies them into the child, or until the child's destroy deletes them.

| Field | Meaning |
|---|---|
| label | `procmgr_labels::INSTALL_VIEW` (50) |
| caller's cap | A view installer (§ Label 49) |
| cap[0] | A handle naming the child: a process, launcher or job-control handle, with any rights |
| `data[0]` | The round: `INSTALL_OPEN` (1), `INSTALL_GRANTS` (2), `INSTALL_COMMIT` (3) or `INSTALL_ABORT` (4) |

| Round | Data words after `data[0]` | Caps after cap[0] |
|---|---|---|
| `INSTALL_OPEN` | `data[1]`: flags, `VIEW_ROOT` (bit 0), `VIEW_CWD` (bit 1), `VIEW_BUNDLE` (bit 2) | One per flag set, in that order: the root directory, the current directory, the app's bundle directory |
| `INSTALL_GRANTS` | A named round as `ipc::bootstrap::pack_named` packs it | 1 to 3, the caps the names name, each staged in the granted table under its name |
| `INSTALL_COMMIT`, `INSTALL_ABORT` | None | None |

The request gate admits it on a view installer with 1 to 26 data words and 1 to 4 caps, and
`procmgr_labels::InstallRound::decode` reads the round. A name follows the rule of every named cap
(`ipc::bootstrap::valid_name`, at most 64 bytes). A child's table holds at most
`process_abi::GRANTED_MAX` (16) entries, each name distinct, and one root's installers hold at most
`INSTALLS_OPEN_MAX` (4) installs open at once ([docs/limits.md](../../../docs/limits.md)).

Only an installer of the root whose installer opened an install continues it; an install whose
opener's root has ended is left to the next `OPEN`, which drops its caps. procmgr deletes cap[0]
whatever the outcome. A round that succeeds moves its caps to the staged view; a refused round
changes nothing, and procmgr deletes its caps. The child's destroy before its start deletes its
staged caps and gives the opener's root back its open install.

**Reply:** the label alone, `SUCCESS` or the code of the first check that refused the round.

**Error codes**, in the order procmgr checks them:

| Code | Name | Meaning |
|---|---|---|
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request: no view installer, or a data word or cap count out of bounds |
| 7 | `INVALID_ARGUMENT` | The round's layout does not hold (an unknown round, flags past `VIEW_FLAGS`, a cap count other than the flags', a named round `unpack_named` refuses, a word or cap on `COMMIT` or `ABORT`, a cap of 0, which names no capability and which neither a builder writes nor the kernel delivers), or cap[0] is no process, launcher or job-control handle on procmgr's endpoint |
| 4 | `INVALID_BADGE` | The installer's root, or the child, names no live process, or one a destroy has begun on |
| 5 | `ALREADY_STARTED` | The child has started |
| 13 | `UNAUTHORIZED` | Neither `CREATE_FROM_APP` nor `CREATE_UNSEALED` made the child, or it is neither the installer's root nor below it in the process tree |
| 31 | `COMMITTED` | The child's view is committed |
| 13 | `UNAUTHORIZED` | An installer of another live root opened the child's install |
| 7 | `INVALID_ARGUMENT` | An `OPEN` with an install open, another round with none, or a granted name the table or the round already holds |
| 21 | `LIMIT` | An `OPEN` past `INSTALLS_OPEN_MAX` open installs of the root, or grants past `GRANTED_MAX` |
| 2 | `OUT_OF_MEMORY` | procmgr's heap could not hold a new view |

svctest's `procmgr_app_create` phase is refused a start before the commit `VIEW_PENDING`, and runs a
child that finds the job badge its launch view grants in its granted table by name, calls it, and
reads a file of its app's bundle through `bundle_cap`
([services/svctest/README.md](../../svctest/README.md)). The installer's refusals, of a round on a
started child, one after the commit, one for a child outside the installer's tree, a table past
`GRANTED_MAX`, and `MINT_VIEW_INSTALLER` over a launcher without `LAUNCHER_RIGHT_DESTROY` or over a
job-control handle, are host tests of procmgr's process table (`process-table/src/view.rs`): the
view service, the one installer of a boot, makes none of them.

### Label 51: `CONFIGURE_TREE`

Configure the tree attributes of a process created on a session creator, before it starts, in
rounds: each round stages one attribute, and a `TREE_COMMIT` round applies what the rounds staged
(docs/process-lifecycle.md § Tree Attributes). Four attributes are configured so: the job-root
mark, under which a process is a job root, each create of which starts a job (§ Jobs); the
no-opt-out mark, which every process later created below the marked one inherits at its insert,
under which procmgr refuses the process `DECLARE_NO_DEBUG` (§ Label 21) and `DECLARE_NO_CORE`
(§ Label 26) `UNAUTHORIZED`, and refuses a create from it that restores a checkpoint carrying
either declaration; the unsealed mark, inherited the same way, under which a process of the tree
that is no job root may create agents (§ Label 62); and the log source, the endpoint the process's
`log_send_cap` and those of the processes created below it name.

A process created on a session creator or a tree creator gets no `log_send_cap` at its create:
procmgr refuses its start (§ Label 2) `LOG_SOURCE_UNSET` until a commit has applied a log source,
and installs its `log_send_cap` at the start, minted from that source over the process's badge,
as it installs the system root (`ProcessInfo` is patched before the thread runs). The source is
`LOG_SOURCE_SYSTEM` (0), the master log endpoint every process outside a session logs to, or a
session's log endpoint, `LOG_SOURCE_SESSION` (1) for a client badge or `LOG_SOURCE_SERVICE` (2)
for a badge of logd's session-service kind, so logd shows the process as a service of the session
([services/logd/docs/ipc-interface.md](../../logd/docs/ipc-interface.md) § Session endpoints).
procmgr keeps the session endpoint's SEND in the process's entry, one capability slot, deleted at
its teardown; a process it creates takes a copy of its creator's source at the create and its
`log_send_cap` a client badge minted from it, so the whole tree below a session's leader logs to
the session's endpoint, and the revoke of the SEND's parent, which the endpoint's maker holds, ends
every one of them.

| Field | Meaning |
|---|---|
| label | `procmgr_labels::CONFIGURE_TREE` (51) |
| caller's cap | A session creator carrying `SESSION_RIGHT_CONFIGURE_TREE` (§ Session creator) |
| cap[0] | A handle naming the process: a process, launcher or job-control handle, with any rights |
| cap[1] | With `TREE_LOG_SOURCE` and a session source: an un-badged SEND on the session's log endpoint, which procmgr keeps |
| `data[0]` | The round: `TREE_JOB_ROOT` (1) stages the job-root mark, `TREE_NO_OPT_OUT` (3) the no-opt-out mark, `TREE_UNSEALED` (5) the unsealed mark, `TREE_LOG_SOURCE` (4) the log source, `TREE_COMMIT` (2) applies what is staged |
| `data[1]` | With `TREE_LOG_SOURCE`: the source, `LOG_SOURCE_SYSTEM` (0) with no cap[1], or `LOG_SOURCE_SESSION` (1) or `LOG_SOURCE_SERVICE` (2) with cap[1] |

The request gate admits it on a session creator with the right, one or two data words and one or two
caps, and `procmgr_labels::TreeRound::decode` reads the round: one word and one cap, or, for
`TREE_LOG_SOURCE`, two words with one cap for the system's source and two for a session's. It
refuses a round one of whose caps is 0, which names no capability and which the kernel never
delivers (a transfer moves every cap of a message or none), so procmgr stages no log source that
names nothing. procmgr deletes cap[0] whatever the outcome, and cap[1] on a refusal. The holder
configures only a process its own session creator created: the process's parent is the holder, the
process badge the creator's identity names, and the create was made on the creator. A start ends the
configuration, and no round follows it. Since procmgr refuses the start `LOG_SOURCE_UNSET` until a
commit applied a log source, and a commit applies all that is staged, a start drops no staged round,
and a refused start leaves the staged rounds to be committed.

**Reply (success):** `SUCCESS`. A commit that applies the job-root mark carries cap[0], the
process's job root (§ Job root), minted under procmgr's table lock before the commit applies, so a
failed mint leaves the configuration uncommitted. Any other round, and a commit with nothing
staged, carries no cap.

**Error codes**, in the order procmgr checks them:

| Code | Name | Meaning |
|---|---|---|
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request: no session creator, no `SESSION_RIGHT_CONFIGURE_TREE`, or not one or two data words and one or two caps |
| 7 | `INVALID_ARGUMENT` | `data[0]` is no round, the words and caps are not the round's, a cap of it is null, or cap[0] is no process, launcher or job-control handle on procmgr's endpoint |
| 4 | `INVALID_BADGE` | The process is not live, or a destroy has begun on it |
| 13 | `UNAUTHORIZED` | The holder's session creator did not create the process |
| 5 | `ALREADY_STARTED` | The process has started |
| 31 | `COMMITTED` | The configuration is committed |
| 7 | `INVALID_ARGUMENT` | A `TREE_JOB_ROOT`, `TREE_NO_OPT_OUT`, `TREE_UNSEALED` or `TREE_LOG_SOURCE` round with its attribute staged already |
| 2 | `OUT_OF_MEMORY` | The commit's mint of the job root failed |

sessiond marks each session's leader a job root after its create and keeps the job root in the
session, marks it no-opt-out when its profile sets `debug_opt_out = no` and unsealed when it
sets `unsealed = yes` ([services/sessiond/README.md](../../sessiond/README.md)), and states the log
source of each session's leader and view service, the session's log endpoint, and of its
configuration reader, the system's; svctest's `sessiond_operator` phase shows a job of such a
session refused both declarations. The refusals of a round on a started leader (`ALREADY_STARTED`),
one after the commit (`COMMITTED`), the mark staged twice (`INVALID_ARGUMENT`) and a round on a
process its creator did not create (`UNAUTHORIZED`) are host tests of procmgr's process table
(`process-table/src/jobs.rs`): sessiond, the one holder of a session creator, makes none of them.

### Job root

A **job root** is badged with a badge of kind `procmgr_labels::JOB_ROOT` (kind 7) whose identity is
the badge of the process `CONFIGURE_TREE` marked and whose rights are some of the two of
`procmgr_labels::JOB_ROOT_RIGHTS`, below. A `CONFIGURE_TREE` commit that applies the mark replies
one, a `SEND|GRANT` with both rights, to the marker alone; no other request mints one. The request
gate serves the kind the label of each right it carries, and no other. It names the jobs whose first
process the root created while the root lives: once the root has ended, its jobs keep no root, and a
request on it is refused `INVALID_BADGE`, whatever process later takes the badge.

| Right | Bit | Label it is served |
|---|---|---|
| `JOB_ROOT_RIGHT_LIST` | 0 | `LIST_JOBS` (§ Label 52): one or two data words, no cap |
| `JOB_ROOT_RIGHT_DESTROY` | 1 | `DESTROY_JOB` (§ Label 53): one data word, no cap |

### Jobs

procmgr keeps a job id on every process, `0` for none. A create from a job root starts a job: the
child takes a fresh id and is the job's **first process**. Every other create takes its creator's
id, and a re-parenting changes no id, so a job stays whole when its first process ends. Ids come
from a counter of procmgr's, never reused in a boot, and no label carries one: a job is reached
through a handle that names it, a job root's listing key, or nothing.

procmgr keeps one record of a job while a process of the job lives or a create of one is in
progress: 144 bytes and up to `OBSERVERS_MAX` (8) observers, charged to procmgr's node as the
entry of a process is (§ Label 1). A job has at least one live process, so there are at most as
many records as processes. While the record lives, no new process takes its first process's badge,
so that badge names the job alone.

A process, launcher or job-control handle whose identity is that badge **names the job**. A
process's own procmgr cap (kind 0) names the process alone, so a first process's `STOP_SELF` or
exit acts on itself. On a handle that names a job, each label below acts on the job, under the
right it needs on that handle; every other label names the first process, and is refused
`INVALID_BADGE` once that process has ended, as on any handle:

- `STOP` and `CONTINUE` (§ Label 41, § Label 42) record the job's state and then act on each
  member no destroy has marked, as on one process, each member's observers posted as for that
  verb; the job's observers that asked for them (§ Label 44) are posted one stop or continue,
  cause `OBSERVE_CAUSE_REQUESTED`, when the verb changed the job's state. A verb on a job waits for
  the one before it on the same job to end, so each member ends a verb in the state the job's last
  verb set. A member the verb failed on (`SPACE_HELD`, `OUT_OF_MEMORY`) leaves the others to be
  acted on, and the reply is the first such code: the job's state is recorded and that member's is
  not made, so the same verb sent again acts on it. A member started while its job is stopped starts
  held: `START_PROCESS` holds its space, as `STOP` holds it, before its thread starts, and answers
  the hold's refusal with nothing started (§ Label 2). Such a start is a verb on the job too, so the
  job's next verb waits for it and acts on the started member.
- `INTERRUPT` (§ Label 43) is made on each member no destroy has marked, as on one process; the
  reply is `INTERRUPT_DEFAULT_APPLIED` when a member's default applied, else `INTERRUPT_POSTED`. A
  member whose stop default failed leaves the others to be interrupted, and the reply is the first
  such code; with no member left to interrupt it is `INVALID_BADGE`.
- `OBSERVE` (§ Label 44) binds an observer of the job, of which the job takes at most
  `OBSERVERS_MAX` (8): it is posted the job's end, an end with cause `OBSERVE_CAUSE_JOB_ENDED` (6)
  and code 0, after the end of its last process, and each stop and continue of the job before it
  when it asked for them.
- `DESTROY_PROCESS` (§ Label 8) destroys the job as `DESTROY_JOB` does (§ Label 53).
- `NARROW` (§ Label 45) makes a narrower handle that names the job too, also once the first process
  has ended.

A member that ends while a verb on its job acts, or that a destroy marks meanwhile, is passed over
and makes no refusal. Each verb on a job holds procmgr's
table lock for its plan and for each member's own transition, never across a member's kernel call.

### Label 52: `LIST_JOBS`

| Field | Meaning |
|---|---|
| label | `procmgr_labels::LIST_JOBS` (52) |
| caller's cap | A job root carrying `JOB_ROOT_RIGHT_LIST` (§ Job root) |
| `data[0]` | `0` to start the listing, `1` to resume after the key in `data[1]` |
| `data[1]` | The cursor key when `data[0]` is `1` |
| caps | none |

Reply `SUCCESS` with `data[0]` = the page's count, then, for each job whose first process the root
created and of which a process lives, above the cursor in ascending key order,
`LIST_JOBS_WORDS_PER_ENTRY` (11) words, laid out as a `LIST_CHILDREN` entry (§ Label 27): the job's
key, the name of its first process (kept after that process ends), and the job's pages
(`procmgr_labels::pack_job_entry`, `unpack_job_entry`). A page holds at most `LIST_JOBS_PAGE` (5)
entries; a page shorter than that ends the listing.

A listing's first page draws a fresh key for every job of the root: a nonzero value below 2^47,
unique among the keys of every live job, from `syscall::random_u64`, the source of procmgr's other
unguessable values, which adds no kernel surface. A key of an earlier listing, or of another root,
thereby names none of the root's jobs, and a key names no job id and no badge. A job a create
starts between two pages of a listing carries no key of it and is absent from that listing.

A job's pages are the subtree pages of its top members, the members whose parent is no member:
every member is one of them or below exactly one of them, so the sum counts each member once, with
the nodes its children and its sessions hold. procmgr reads each as `LIST_CHILDREN` reads a child's,
one member at a time after it releases its table lock; a member that has ended meanwhile, or a
failed query, counts `0`.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY` | The key draw failed, gave no fresh key in 8 draws, or procmgr's heap refused the listing or the list of a job's top members |
| 4 | `INVALID_BADGE` | The root is no live job root |
| 7 | `INVALID_ARGUMENT` | `data[0]` is other than 0 or 1, or the words are not its layout |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request |

### Label 53: `DESTROY_JOB`

| Field | Meaning |
|---|---|
| label | `procmgr_labels::DESTROY_JOB` (53) |
| caller's cap | A job root carrying `JOB_ROOT_RIGHT_DESTROY` (§ Job root) |
| `data[0]` | A key of the root's latest listing (§ Label 52) |
| caps | none |

procmgr destroys every process of the job the key names, each with every process below it as
`DESTROY_PROCESS` destroys it (§ Process Tree, **Subtree destroy**). It marks them all, and every
create of the job in progress, whatever its creator, in one hold of its table lock, so no member
adds another during the destroy, and a create whose creator exited while it was in flight does not
outlive it. A member that had already ended is marked as its reap marks it instead (§ Label 8).

The reply follows the marks alone: a job has as many members as its processes made, so procmgr stops
them and tears them down after the reply, as it does the processes below a destroyed one, in the
bound § Label 8 states. From the reply on no member starts or creates a process, and each runs until
its stop. The job's observers are posted its end after its last process's.

**Reply (success):** `SUCCESS`.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_BADGE` | The root is no live job root |
| 7 | `INVALID_ARGUMENT` | No live job of the root carries the key: a job that has ended, a key of an earlier listing, or one the root never gave |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request |

svctest's `procmgr_jobs` phase reaches `LIST_JOBS` and `DESTROY_JOB` through sessiond's stop
endpoint, on the jobs of a session's leader, which sessiond marks a job root: it lists the two jobs
(`LIST_CANDIDATES`), stops and continues one through the launcher of its first process before and
after that process's exit, and checks that the verb reaches every member of that job and no other
process; ends it with `STOP_CANDIDATE`, which sessiond serves with `DESTROY_JOB`, its observer
posted `OBSERVE_CAUSE_JOB_ENDED`; and is answered `NO_CANDIDATE` for the ended job's key and a key
of an earlier listing, each of which every session's job root refused to sessiond's `DESTROY_JOB`
([services/svctest/README.md](../../svctest/README.md)).

### Label 54: `OPEN_INDEX`

Open a verified-index handle on a machine's provisioning statement: procmgr reads the statement's
`index` once, verifies it, and keeps it for the reads that name members of the statement
([docs/signing.md](../../../docs/signing.md) § Scopes).

| Field | Meaning |
|---|---|
| label | `procmgr_labels::OPEN_INDEX` (54) |
| caller's cap | The sender's own procmgr cap (kind 0), with any rights |
| `data[0]` | The most trust files the machine's `trust/` directory may hold: 0 to `procmgr_labels::TRUST_COUNT_MAX` (16) |
| `data[1]` | The most trust files an owner's trust directory may hold: 0 to `TRUST_COUNT_MAX` |
| `data[2]` | Bits 0 to 7, the number of pins: 0 to `procmgr_labels::INDEX_ADMIT_MAX` (4), at least 1 without the flag; bit 8, `procmgr_labels::INDEX_ADMIT_LOCAL`, which admits the machine's local root, the boot store's anchor marked `MACHINE_LOCAL`; every other bit 0 |
| `data[3..]` | That many pins, the roots the statement may be signed under, eight words each, each word's bytes in little-endian order; no word after them (3 to 35 words in all, `procmgr_labels::OpenIndexRequest`) |
| cap[0] | The statement's directory; procmgr deletes it whatever the outcome, but a `BUSY` refusal, which returns every cap |

procmgr serves it as follows:

1. **Checks.** `OpenIndexRequest::decode` reads the words. A request whose words it does not hold is
   refused with `INVALID_ARGUMENT`, and one from a sender that holds
   `procmgr_labels::INDEX_HANDLES_PER_PROCESS` (2) handles with `LIMIT`. A sender with no live
   process entry is refused with `INVALID_BADGE`, and one with no memmgr SEND with
   `OUT_OF_MEMORY`. Each of these refusals deletes every cap the request carried.
2. **Admission.** The read is one of the requests that wait on a sender's server: admitted here, or
   refused `BUSY` with its caps (§ Requests that wait on a sender's server).
3. **One copy.** procmgr reads the directory's `index` once, 1 to
   `procmgr_labels::STATEMENT_INDEX_MAX` (64 KiB) bytes, into one run of frames on the sender's
   account, as `READ_VERIFIED` reads a file (§ Label 31, step 4).
4. **Verify.** The admitted roots are the pins, then, with `INDEX_ADMIT_LOCAL`, the pin of the
   anchor of procmgr's boot store that carries `MACHINE_LOCAL` when the pins do not name it
   (`process_table::trust_sets::admitted_roots`); with no such anchor the flag admits nothing.
   procmgr verifies the copy in the machine-configuration role under `/data/machine/config/index`,
   refuses it unless the root that verified it is one of the admitted roots, and parses it as a
   statement index (`objsig::Statement`).
5. **Record.** procmgr keeps the run mapped in its own address space, records the handle, and
   replies with it.

**Reply (success):** `data[0]` the index's `sequence`; `data[1..9]` the pin of the root that
verified it, laid out as a pin is in § Label 31 (`procmgr_labels::OpenIndexReply`, 9 words,
`OPEN_INDEX_REPLY_WORDS`); cap[0] the handle, a `SEND` of kind `VERIFIED_INDEX` (§ Verified-index
handle).

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY` | procmgr's own `CSpace` is short of its headroom and its top-up was refused ([README.md](../README.md) § CSpace headroom), the sender has no memmgr SEND, the run or the handle could not be had, or the handle could not be minted |
| 4 | `INVALID_BADGE` | No live process carries the badge |
| 7 | `INVALID_ARGUMENT` | Words an `OpenIndexRequest` does not hold, or an index of no bytes or past `STATEMENT_INDEX_MAX` |
| 10 | `IO_ERROR` | As for `CREATE_FROM_FILE` (§ Label 13) |
| 18 | `SIGNATURE_REFUSED` | The index does not verify, or does not parse |
| 21 | `LIMIT` | The sender holds `INDEX_HANDLES_PER_PROCESS` handles, or the max of its budget node or of an ancestor refused the run |
| 26 | `FILE_MISMATCH` | The directory holds no `index` file |
| 29 | `BUSY` | As for `CREATE_FROM_FILE` (§ Label 13) |
| 32 | `NOT_ADMITTED` | The root that verified the index is none of the admitted roots |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request: not a client badge, a word count outside 3 to 35, or not one cap |

### Label 55: `READ_MEMBER`

Read a member file of a statement through a verified-index handle and give the sender the verified
body read-only: the member is named by a line of the handle's index, and its file verifies as the
line says ([docs/signing.md](../../../docs/signing.md) § Scopes).

| Field | Meaning |
|---|---|
| label | `procmgr_labels::READ_MEMBER` (55) |
| caller's cap | The sender's own procmgr cap (kind 0), with any rights |
| `data[0..]` | The name block (§ Image Verification): the member's name, relative to the statement's directory, 1 to `procmgr_labels::READ_MEMBER_NAME_MAX` (256) bytes (`procmgr_labels::ReadMemberRequest`, 2 to 33 words) |
| cap[0] | A copy of the handle the sender derived; procmgr deletes it whatever the outcome, but a `BUSY` refusal |

procmgr serves it as follows:

1. **Checks.** `ReadMemberRequest::decode` reads the name block. A request with no name block or a
   name past the bound, or whose cap is no handle on procmgr's endpoint, is refused with
   `INVALID_ARGUMENT`, and a handle of another kind or one closed with `INVALID_BADGE`. A sender
   with no memmgr SEND is refused with `OUT_OF_MEMORY`.
2. **Admission.** As for `OPEN_INDEX`, step 2.
3. **The line.** procmgr finds the name's line in the handle's index; a name the index does not hold
   is refused with `NOT_IN_INDEX`, with nothing read.
4. **One copy.** procmgr opens the file under the statement's directory and reads it once into one
   run of frames on the sender's account, as `READ_VERIFIED` does (§ Label 31, step 4), up to
   `READ_VERIFIED_IMAGE_MAX`.
5. **Verify.** procmgr verifies the copy in the machine-configuration role under
   `/data/machine/config/<name>`, refuses it unless the root that verified it is one of the
   handle's pins, and checks that the body's SHA-512 is the line's.
6. **Hand over.** As for `READ_VERIFIED` (§ Label 31, step 6).

**Reply (success):** as for `READ_VERIFIED` (§ Label 31): the 19 words of
`procmgr_labels::ReadVerifiedReply` and cap[0] the map-only Memory cap.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY` | As for `READ_VERIFIED` (§ Label 31) |
| 4 | `INVALID_BADGE` | No live process carries the badge, or the handle is of another kind or closed |
| 7 | `INVALID_ARGUMENT` | No name block, a name past `READ_MEMBER_NAME_MAX`, a name that is not a path relative to the directory, a cap that is no handle on procmgr's endpoint, or a file of no bytes or past `READ_VERIFIED_IMAGE_MAX` |
| 10 | `IO_ERROR` | As for `CREATE_FROM_FILE` (§ Label 13) |
| 11 | `MAP_FAILED` | As for `READ_VERIFIED` (§ Label 31) |
| 18 | `SIGNATURE_REFUSED` | The file does not verify |
| 21 | `LIMIT` | As for `READ_VERIFIED` (§ Label 31) |
| 26 | `FILE_MISMATCH` | The file's body is not the line's |
| 29 | `BUSY` | As for `CREATE_FROM_FILE` (§ Label 13) |
| 32 | `NOT_ADMITTED` | The root that verified the file is none of the handle's pins |
| 33 | `NOT_IN_INDEX` | The index holds no line of the name |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request: not a client badge, a word count outside 2 to 33, or not one cap |

### Label 56: `CLOSE_INDEX`

Close a verified-index handle: its index's frames go back to its opener's account, and procmgr
deletes its caps on the statement's directory and on the account.

| Field | Meaning |
|---|---|
| label | `procmgr_labels::CLOSE_INDEX` (56) |
| caller's cap | The handle (§ Verified-index handle) |
| data words | None |
| caps | None |

**Reply (success):** no data word, no cap.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_BADGE` | The handle is already closed |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request: a data word or a cap |

### Label 57: `TRUST_EXTEND`

Build the anchor set of a process tree from the trust files of a statement's trust directories, and
mint the tree creator of the tree ([docs/signing.md](../../../docs/signing.md) § Scopes).

| Field | Meaning |
|---|---|
| label | `procmgr_labels::TRUST_EXTEND` (57) |
| caller's cap | A session creator carrying `SESSION_RIGHT_TRUST_EXTEND` (§ Session creator) |
| `data[0]` | The statement's trust directories, a mask of `procmgr_labels::TRUST_DIR_MACHINE` (bit 0, the machine's `trust/` directory, read under the handle's `machine-config.trust` count): non-zero, no bit outside the mask (`procmgr_labels::trust_dirs`) |
| cap[0] | A copy of a verified-index handle; procmgr deletes it whatever the outcome, but a `BUSY` refusal |
| cap[1] | A charge-only handle to the budget node the set is charged to (`memmgr_labels::NODE_CHARGE_ONLY`); it goes to memmgr with the set's grant, or procmgr deletes it |

procmgr serves it as follows:

1. **Checks.** A `data[0]` that `trust_dirs` does not take, or a cap[0] that is no handle on
   procmgr's endpoint, is refused with `INVALID_ARGUMENT`, and a handle of another kind or one
   closed with `INVALID_BADGE`. The session creator's holder with
   `procmgr_labels::TREE_CREATORS_PER_PROCESS` (1024) tree creators is refused with `LIMIT`, and
   one with no memmgr SEND with `OUT_OF_MEMORY`.
2. **Admission.** As for `OPEN_INDEX`, step 2.
3. **The trust files.** procmgr reads each trust file of each named directory through the handle as
   `READ_MEMBER` does (§ Label 55), and takes the root each holds (`objsig::parse_trust_file`). A
   directory of more trust files than the handle's count for it is refused with `LIMIT`, and so is
   a set of more than `objsig::SET_MAX` (16) roots.
4. **The set.** procmgr sorts the roots by key id and builds the set (`objsig::AnchorSet`). A trust
   file that is no root of the app role, a file under a subdirectory of `trust/`, two roots of one
   key id, or a root whose key id is a boot-store root's under another key is refused with
   `TRUST_REFUSED`, with no set built.
5. **The grant.** procmgr keeps the roots in one run of frames charged to the node of cap[1]
   (`REQUEST_MEMORY_CAPS` with `REQUEST_CHARGE_NODE`), mapped in its own address space. A set of
   no root takes no run, and procmgr deletes cap[1].
6. **Record.** procmgr records the set and the tree creator, whose rights are the session creator's
   less `SESSION_RIGHT_TRUST_EXTEND`, and replies with it.

**Reply (success):** `data[0]` the number of roots in the set; cap[0] the tree creator, a
`SEND|GRANT` of kind `TREE_CREATOR` (§ Tree creator).

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY` | procmgr's own `CSpace` is short of its headroom and its top-up was refused ([README.md](../README.md) § CSpace headroom), the holder has no memmgr SEND, or a run, a record or a cap could not be had |
| 4 | `INVALID_BADGE` | The handle is of another kind or closed, or the holder of the session creator no longer lives |
| 7 | `INVALID_ARGUMENT` | A `data[0]` `trust_dirs` does not take, a cap that is no handle on procmgr's endpoint, or a node handle memmgr refuses |
| 10 | `IO_ERROR` | As for `CREATE_FROM_FILE` (§ Label 13) |
| 11 | `MAP_FAILED` | The set's run could not be mapped in procmgr |
| 18 | `SIGNATURE_REFUSED` | A member read's code, as for `READ_MEMBER` (§ Label 55) |
| 21 | `LIMIT` | The session creator's holder holds `TREE_CREATORS_PER_PROCESS` tree creators, a directory past its count, a set past `objsig::SET_MAX` roots, or memmgr refused the grant at the max of the node or of an ancestor |
| 26 | `FILE_MISMATCH` | A member read's code, as for `READ_MEMBER` |
| 29 | `BUSY` | As for `CREATE_FROM_FILE` (§ Label 13) |
| 32 | `NOT_ADMITTED` | A member read's code, as for `READ_MEMBER` |
| 33 | `NOT_IN_INDEX` | A member read's code, as for `READ_MEMBER` |
| 34 | `TRUST_REFUSED` | A trust file is no root of the app role, or its root shares a boot-store root's key id under another key (§ step 4) |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request: no session creator, no `SESSION_RIGHT_TRUST_EXTEND`, or not one data word and two caps; the kind a tree creator is, a wrong kind |

### Label 58: `RELEASE_TREE_CREATOR`

End a tree creator. The set it binds lives on while a process recorded with it does (§ Tree
creator).

| Field | Meaning |
|---|---|
| label | `procmgr_labels::RELEASE_TREE_CREATOR` (58) |
| caller's cap | The tree creator (§ Tree creator) |
| data words | None |
| caps | None |

**Reply (success):** no data word, no cap. If the tree creator was the last holder of its set,
procmgr returns the set's frames to memmgr.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_BADGE` | The tree creator has already ended |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request: a data word or a cap |

### Label 59: `QUERY_ROOT`

Read the scope the sender's own process tree gives a root, and the root's label
([docs/signing.md](../../../docs/signing.md) § Scopes). A view service asks it of the root of each
row its sets list, and composes no row of a root its tree does not trust
([services/viewd/docs/view.md](../../viewd/docs/view.md) § Composition).

| Field | Meaning |
|---|---|
| label | `procmgr_labels::QUERY_ROOT` (59) |
| caller's cap | The sender's own procmgr cap |
| `data[0..8]` | The root's pin (`procmgr_labels::QueryRootRequest`) |
| caps | None |

The request gate (§ Messages) admits it on a client badge (kind 0) with
exactly `QUERY_ROOT_WORDS` (8) data words and no cap, and refuses any other with
`ipc::gate::REQUEST_REFUSED`. procmgr then refuses a sender whose signature policy does not hold the
app role with `UNAUTHORIZED`, as for `READ_APP_FILE` (§ Label 38), and answers from the boot store
and the anchor set of the sender's own tree, which it holds for the answer. It reads no other tree's
set, so the answer does not differ by whether another tree holds the root. Its work is bounded by
`objsig::SET_MAX` (16): it reads the set's roots once, as `objsig::AnchorSet` takes them, then looks
the pin up in the boot store and in the set, with no allocation and no call to another server.

**Reply (success):** `procmgr_labels::RootScope` in `ROOT_SCOPE_WORDS` (5) data words: `data[0]`
the scope, `TRUST_SCOPE_SYSTEM` (1) for a root of the boot store, whatever else holds it,
`TRUST_SCOPE_MACHINE` (2) for a root of the tree's anchor set, from a trust file of the machine's
statement (§ Label 57), or zero for a root neither holds and for one the boot store revokes,
under which nothing is verified; `data[1..5]` the root's label, at most
`ROOT_LABEL_MAX` (32) bytes, NUL-padded, empty for no scope. No tree's set holds an owner's root, so
no reply names `TRUST_SCOPE_OWNER` (4).

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_BADGE` | No live process carries the badge |
| 13 | `UNAUTHORIZED` | The sender's signature policy does not hold the app role |
| 18 | `SIGNATURE_REFUSED` | The sender's tree's set no longer reads as one set, which a set `TRUST_EXTEND` built always does |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request: another badge kind, not eight data words, or a cap |

### Label 60: `READ_INDEX`

Read the index of a statement through a verified-index handle and give the sender its verified body
read-only ([docs/signing.md](../../../docs/signing.md) § Scopes). A reader of the statement learns
its members from it, then reads each with `READ_MEMBER` (§ Label 55).

| Field | Meaning |
|---|---|
| label | `procmgr_labels::READ_INDEX` (60) |
| caller's cap | The sender's own procmgr cap (kind 0), with any rights |
| data words | None |
| cap[0] | A copy of the handle the sender derived; procmgr deletes it whatever the outcome |

procmgr serves it as follows:

1. **Checks.** A request whose cap is no handle on procmgr's endpoint is refused with
   `INVALID_ARGUMENT`, and a handle of another kind or one closed with `INVALID_BADGE`. A sender
   with no memmgr SEND is refused with `OUT_OF_MEMORY`.
2. **One copy.** procmgr asks the sender's account for one run of frames of the body's length, at
   most `procmgr_labels::STATEMENT_INDEX_MAX` (64 KiB) as the handle's open read it, and copies the
   body of the index, verified at the open and kept mapped since, into it under the table lock. It
   reads no file and calls no server the sender chose, so it is not among the requests that wait on
   one (§ Requests that wait on a sender's server).
3. **Hand over.** As for `READ_VERIFIED` (§ Label 31, step 6).

**Reply (success):** as for `READ_VERIFIED` (§ Label 31): the 19 words of
`procmgr_labels::ReadVerifiedReply`, the body's SHA-512 as the index's verified signature states it
and the pin of the root that verified the index, and cap[0] the map-only Memory cap.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY` | As for `READ_VERIFIED` (§ Label 31) |
| 4 | `INVALID_BADGE` | No live process carries the badge, or the handle is of another kind or closed, before or during the copy |
| 7 | `INVALID_ARGUMENT` | A cap that is no handle on procmgr's endpoint |
| 11 | `MAP_FAILED` | As for `READ_VERIFIED` (§ Label 31) |
| 18 | `SIGNATURE_REFUSED` | The kept index no longer splits into a body and a trailer, which a verified one always does |
| 21 | `LIMIT` | As for `READ_VERIFIED` (§ Label 31) |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request: not a client badge, a data word, or not one cap |

### Label 61: `QUERY_SENDER_IDENTITY`

Read which app the process that held a badge at a given moment was created from. logd asks it of
each sender slot it makes, the moment being the slot's creation, and shows the answer to the
readers of its slots ([services/logd/docs/sinks.md](../../logd/docs/sinks.md) § Sender identity).

| Field | Meaning |
|---|---|
| label | `procmgr_labels::QUERY_SENDER_IDENTITY` (61) |
| caller's cap badge | A client badge (kind 0) carrying `DEATH_EQ_AUTHORITY`, which logd alone holds |
| `data[0]` | The process badge asked about (`procmgr_labels::SenderIdentityRequest`) |
| `data[1]` | The moment, in microseconds since boot |
| caps | None |

The request gate (§ Messages) admits it on a client badge carrying
`DEATH_EQ_AUTHORITY` with exactly `SENDER_IDENTITY_WORDS` (2) data words and no cap, and refuses
any other with `ipc::gate::REQUEST_REFUSED`. The right already shows its holder every process's
badge and end (§ `REGISTER_DEATH_EQ`, § `QUERY_LIVE_PROCESSES`), and this answer names only the app
a badge's process was created from, so it reaches no process and no capability.

procmgr answers from the process whose life spans the moment: created at or before it and not ended
by it. It looks first at the live process of the badge, then at the identities of the last
`procmgr_labels::RECENT_IDENTITIES` (64) ended processes created from an app, which it keeps in a
ring for this label (`process_table::EndedIdentities`), the oldest giving way to the next end. A
process badge is drawn at random and may be drawn again once its process has ended, so the window,
not the badge alone, names the process. procmgr stamps each process's creation when it inserts its
entry and its end once it has stopped the process's threads, after which no call of the
process's is sent, each in microseconds since boot. It answers under one hold of the table lock,
reads no anchor set and allocates nothing.

**Reply (success):** `procmgr_labels::IdentityAnswer` of `IDENTITY_OF_APP` for that process, laid
out as for `QUERY_IDENTITY` (§ Label 40): one word, zero, for a process not created from an app, or
the record with its root's scope and label. The scope and the label are those the process's tree
gave the root when the process was created, which hold for its whole life, so a live and an ended
process are answered alike.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_BADGE` | No process procmgr knows of held the badge at the moment: one created after it, one ended before it, or an ended one the ring no longer keeps |
| 7 | `INVALID_ARGUMENT` | The answer does not encode, which a recorded identity always does |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request: another badge kind, no `DEATH_EQ_AUTHORITY`, not two data words, or a cap |

### Label 62: `CREATE_UNSEALED`

Create a suspended process from an executable no signature names: an agent of its creator
([docs/signing.md](../../../docs/signing.md) § Code with no signer;
[docs/application-model.md](../../../docs/application-model.md) § Unsealed agents). The creator
walks its own namespace to the file and passes the file cap, as for `CREATE_FROM_FILE` (§ Label 13);
procmgr reads it once and loads it with no signature check, and records the creator's app on the
child, flagged an agent (§ Label 40). It is the one create whose body no verified object names, and
procmgr admits it only from a creator its rule admits (step 3).

**Request:**

| Field | Value |
|---|---|
| label bits `[0..16]` | 62 |
| label bits `[16..38]` | As for `CREATE_FROM_APP` (§ Label 39): `procmgr_labels::CREATE_APP_REFUSED`'s flags are refused. The child is loaded private whatever `CREATE_PRIVATE_IMAGE` says |
| label bit 42 | `CREATE_CREATOR_NAMED`, as for `CREATE_PROCESS` (**Named-creator flag**, § Label 1) |
| label bits `[38..42]` and `[43..64]` | Reserved, zero (`CREATE_UNSEALED_RESERVED_MASK`) |
| data[0] | The file's size in bytes, 1 to `READ_VERIFIED_IMAGE_MAX` (16 MiB) |
| data[1..5] | When `CREATE_ARGV_ENV` is set: the `ArgvEnvHeader`, as for `CREATE_PROCESS` |
| data[1], or data[5] with `CREATE_ARGV_ENV` | When `CREATE_MEMORY_MAX` is set: the child's memory max in pages, as for `CREATE_PROCESS` |
| the words after them | A name block holding the path the creator walked to the file, 1 to `CREATE_UNSEALED_PATH_MAX` (255) bytes (`procmgr_labels::unsealed_path`) |
| cap[0] | The file cap, as `CREATE_FROM_FILE`'s cap[0] (**Read session**, § Label 13) |
| the caps after it | As the caps after cap[0] of `CREATE_FROM_FILE`: the optional creator endpoint, then the charge node's handle, the argv/env Memory cap and the death-relay cap when their flags are set |

`procmgr_labels::with_unsealed_path` appends the path to a request: 3 to 39 data words
(`CREATE_UNSEALED_MIN_WORDS`, `CREATE_UNSEALED_MAX_WORDS`) and 1 to 4 caps.

procmgr serves it as follows:

1. **Gate.** The request gate (§ Messages) admits the label on a client badge (kind 0) alone, with
   any rights, 3 to 39 data words and 1 to 4 caps, before any other check.
2. **Checks.** A refused label bit, a reserved one below 48 (the request gate refuses one from 48
   up, § Messages), or caps that do not match the flags, is refused
   with `INVALID_ARGUMENT`, and so is a path that does not decode or a size of no bytes or past
   `READ_VERIFIED_IMAGE_MAX`. The creator, the scheduling fields, the memory max and
   `CREATE_CREATOR_NAMED` are checked as for `CREATE_PROCESS` (§ Label 1), and a creator whose
   signature policy does not hold the app role is refused with `UNAUTHORIZED`.
3. **The rule.** procmgr reads the creator's entry once, under its table lock
   (`process_table::ProcessTable::agent_identity`): the creator's tree carries the unsealed mark
   (§ Label 51), the creator is no job root, so a session's leader never creates an agent, and its
   recorded identity came from an entry whose seal carries `runs-unsealed` or is an agent's.
   Otherwise, and for a creator with no recorded identity, the create is refused with
   `UNAUTHORIZED`. A program of an app (**Own program**, § Label 39) creates no agent: the
   attribute is its entry's, and the program is no entry. The argv and env are then checked as for
   `CREATE_PROCESS`.
4. **Admission, and the deadline.** As for `CREATE_FROM_FILE` (§ Requests that wait on a sender's
   server): admitted, or refused `BUSY` with its caps; the file's read is bounded by the
   request's deadline.
5. **The child and the read.** procmgr registers the child with memmgr and builds it as for
   `CREATE_PROCESS`, and reads the file once into frames on the child's account, as
   `CREATE_FROM_FILE` reads its object, closing it and deleting its cap on every path.
6. **Load.** No signature is checked. procmgr checks the body as every body is checked (a valid
   executable for this machine whose release this image serves; `INVALID_ELF`,
   `RELEASE_NOT_SERVED`, § Image Verification), plans its load through `elf::plan`, which every
   create runs ([shared/elf/README.md](../../../shared/elf/README.md)), gives the child its
   creator's policy narrowed to the app role (`process_table::sign_policy::app_child_roles`), and
   loads it private: an image no signature names shares no frame with another process and enters
   no image cache. The child's `ProcessInfo` names the path the creator walked, with no identifier
   (`ProcessInfo::agent_exec`; [abi/process-abi/README.md](../../../abi/process-abi/README.md)
   § ProcessInfo). procmgr records the creator's app and entry on the child's entry, flagged
   `IDENTITY_AGENT`, with no interpreter, before it replies (§ Label 40). The agent may create
   agents in turn.

**Reply (success):** as for `CREATE_FROM_APP` (§ Label 39): data[0] the max the child's budget
node took; cap[0] the child's launcher handle, with every right of
`procmgr_labels::LAUNCHER_RIGHTS`; and cap[1] the child's node handle, only with
`CREATE_NODE_HANDLE`. No process handle and no capability of the child's threads reaches the
creator, and the child starts only once a view installer has committed its view (§ Label 2).

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY` | As for `CREATE_FROM_FILE`, or procmgr's heap could not hold the child's identity |
| 7 | `INVALID_ARGUMENT` | Step 2's checks, or the argv and env |
| 13 | `UNAUTHORIZED` | The creator's signature policy does not hold the app role, or the rule of step 3 does not admit it |
| 29 | `BUSY` | As for `CREATE_FROM_FILE` (§ Label 13) |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request (step 1) |

`CREATE_FROM_FILE`'s other codes (`IO_ERROR`, `INVALID_ELF`, `RELEASE_NOT_SERVED`, `LIMIT`,
`MAP_FAILED`, `INSUFFICIENT_RIGHTS`, `ARGV_ENV_STILL_MAPPED`) apply as they do there.

svctest's `procmgr_app_create` phase has a process of a fixture entry carrying `runs-unsealed`, run
in a job of a session whose profile sets `unsealed = yes`, create an agent from a file, reads the
agent's identity on its launcher (the creator's app, flagged `IDENTITY_AGENT`), has the view service
refuse the process's launch of it `NOT_ADMITTED` and a process of another app's `INHERIT_VIEW` of it
`NOT_INHERITABLE`, and answer the creator's `INHERIT_VIEW` `SUCCESS`, starts it, and has the agent
read the path its `ProcessInfo` names; it is refused the create from an entry without the attribute,
from the session's leader, whose entry carries it, from the same entry in a session whose profile
leaves its tree unmarked, from svctest, which has no identity, on a launcher handle, and for a size
of no bytes or past the bound ([services/svctest/README.md](../../svctest/README.md)). procmgr's
table tests show the rule's other cases: an unmarked tree, a program of an app, and an agent
creating an agent (`process_table`). usertest's session, whose profile sets `unsealed = yes`,
creates agents through ruststd's `Command` from the runner's tester, the shell and the runner, and
is refused one from an entry without the attribute `PermissionDenied`
([apps/usertest/README.md](../../../apps/usertest/README.md) § Testers, § Spawns).

### Label 32: `MAKE_PRIVATE`

| Field | Meaning |
|---|---|
| label | `procmgr_labels::MAKE_PRIVATE` (32) |
| caller's cap badge | A client badge (kind 0) carrying `DEBUG_AUTHORITY` |
| `data[0]` | The target's process badge |
| `data[1]` | The first address of the range |
| `data[2]` | The range's length in bytes, nonzero |
| caps | None |

A text write of `SYS_THREAD_WRITE_MEM` fails with `InvalidState` on a read-only page whose frame
another leaf maps too or carries the shared-text mark
([docs/fault-handling.md](../../../docs/fault-handling.md) § Debugging), as every page of an
executable memory-object attachment that still maps its object's frame does: memmgr maps those
frames with the mark, so a process cannot patch text others map
([services/memmgr/docs/memory-pool.md](../../memmgr/docs/memory-pool.md#memory-objects) § Memory
objects). A debugger that gets that failure asks for the page's range here and writes again: procmgr
finds the target under the table lock and, after it, sends memmgr its `MAKE_PRIVATE` with the
target's memmgr badge ([services/memmgr/docs/ipc-interface.md](../../memmgr/docs/ipc-interface.md) §
Label 30), which gives each such page of the range a copy of its own, a bounded number per request;
the write then patches the target alone. A page outside every attachment, or with a copy already, is
passed over.

Replies `SUCCESS` with `data[0]` the address memmgr stopped at, memmgr's reply word: the range's end
when the whole range is done, else the address the caller asks again from, with the rest of the
range. `ipc::make_private` asks until it is done. Refusals, in order: `INVALID_BADGE` when no live
process carries the badge; `NOT_ATTACHABLE` for a process that declared itself undebuggable (Label
21), whose memory no debugger may write, so a copy would only cost it pages; then memmgr's:
`INVALID_ARGUMENT` for a zero length or a range past the address space, and `OUT_OF_MEMORY` when
memmgr could not make a copy or the call to it failed. svctest's `memmgr_memory_object_text` phase
makes a child's executable attachment private this way before it writes a breakpoint into it, and
checks the refusals without the authority and for svctest itself.

### Label 33: `SNAPSHOT`

| Field | Meaning |
|---|---|
| label | `procmgr_labels::SNAPSHOT` (33) |
| caller's cap badge | A client badge (kind 0) carrying `DEBUG_AUTHORITY` |
| `data[0]` | The target's process badge |
| `caps[0]` | A memmgr SEND the sender presents, its own or one handed to it (crashd forwards its live-core requester's, services/crashd/docs/operation.md § Live Core), the **account**: procmgr requests the snapshot's frames on it and seals them through it. procmgr deletes the account once it has replied; a `BUSY` refusal carries it back instead (§ Requests that wait on a sender's server) |

A debugger or a core writer that needs a consistent copy of a live process's memory asks for one
here. procmgr finds the target under the table lock and derives copies of its `AddressSpace` cap and
its main thread's cap there, so a teardown meanwhile leaves caps that name the same objects or that
the kernel refuses, and takes the handle its registry keeps of each thread it registered (Label 22)
and that has not exited: a capture takes no slot of procmgr's `CSpace` for a registered thread, and
the kernel refuses the handle of one the registry deletes meanwhile. It reads there too the target's
reference to its image object, when procmgr shares one with it
([README.md](../README.md#image-sharing) § Image Sharing), and after the table lock takes, under the
image cache's lock, a copy of the object's handle and the key of the binary's body: every request to
memmgr below names the image with it (`CAPTURE_IMAGE`). A teardown that dropped the reference
meanwhile leaves a capture that names no image, memmgr then writing the pages the target attaches of
it as those of any other object. After the locks:

1. procmgr asks memmgr to count the pages of the target's regions it would write that no mapping
   shows, over the whole user half, and to post each of its chunks on disk to the swap service
   ([services/memmgr/docs/ipc-interface.md](../../memmgr/docs/ipc-interface.md) § Label 31:
   `CAPTURE_CHUNKS`, `CAPTURE_COUNT`), and asks again after each pause of `CAPTURE_PAUSE_MS` (10 ms)
   while chunks on disk remain and the wait for the swap service lasts (below). It counts the pages
   the space maps (`SYS_THREAD_LIST_PAGES`) and requests frames on the account for them and the
   pages memmgr counted.
2. It holds the target's address space (`SYS_ASPACE_HOLD`,
   [core/kernel/docs/syscalls.md](../../../core/kernel/docs/syscalls.md) § `SYS_ASPACE_HOLD` (71)):
   no thread of the target runs in user mode until the release, whether it registered with procmgr
   (Label 22) or not. Under the hold it has memmgr describe every region of the target and write
   what it holds of each into the first data frames (`CAPTURE_CHUNKS`), from wherever memmgr holds
   each chunk in that turn, carrying caps derived from its grants and requesting more frames on the
   account when memmgr needs them. memmgr reads a chunk it holds once, from one place, so an
   eviction of the target's chunks meanwhile cannot take a chunk's content out of the capture. A
   chunk on disk memmgr posts to the swap service: procmgr asks for it again, with what follows it,
   after each pause of `CAPTURE_PAUSE_MS` until the swap service has restored it or the wait is
   over. It then lists the pages again and copies every listed page outside the regions, but those
   of `PAGE_RUN_NO_COPY` runs, with `SYS_THREAD_READ_MEM` into a buffer of 16 pages of its own
   memory, and from there into the next data frames (`SYS_MEMORY_WRITE`), in address order.
3. Still under the hold it sizes and writes the layout (§ Snapshot object layout). It asks the size
   of the register image of each thread it holds a cap to, the main thread and then each registered
   one, requests frames for the layout on the account, and writes the regions, the runs, and each
   thread's state into them, one register image in its heap at a time: the image and its state word
   (`SYS_THREAD_READ_REGS`). The header, which holds the target's image load bias as
   `ATTACH_PROCESS` reports it (Label 20), goes last. A thread that has exited or not started, or
   whose cap was revoked, has no record. A thread that runs under the hold is on its way, in the
   kernel, to the end its fault's handler gave it by declining the fault, or belongs to another
   address space, which its registration does not exclude (Label 22). The main thread's running, and
   a space whose end is recorded (`CAP_INFO_ASPACE_END`), mean that the target ends, and the capture
   fails `INVALID_BADGE`. A registered thread that runs is asked again after a pause of
   `CAPTURE_PAUSE_MS`, at most `THREAD_SETTLE_PAUSES` (10) in one capture, and has no record if it
   still runs then (`process_table::snapshot::unread_thread`). procmgr checks the space's end once
   more, and then releases the space, unless a stop or a dump needs it held.
4. It returns to the account each data grant the capture did not use, and seals the layout's grants
   and then the data grants into one memory object
   ([services/memmgr/docs/ipc-interface.md](../../memmgr/docs/ipc-interface.md) § Label 27:
   `SEAL_OBJECT`).

One capture waits for the swap service at most `CAPTURE_SWAP_WAIT_MS` (30 s) in all, and ends the
wait before the hold, and again the wait under it, once `CAPTURE_STALL_PAUSES` (100) pauses in a row
restore no chunk (`process_table::snapshot::SwapWait`). The chunks still on disk under the hold then
are absent.

The account is a cap the sender presents, and procmgr cannot tell that it names memmgr: each call on
it (`REQUEST_MEMORY_CAPS`, `RELEASE_MEMORY_CAPS`, `SEAL_OBJECT`, `OBJECT_RELEASE`) waits at most
`ACCOUNT_CALL_TIMEOUT_MS` (10 s), and a server behind it that does not answer fails the capture, and
releases a held target, once the bound passes. The calls of one capture wait `ACCOUNT_WAIT_MS` (30
s) in all, so a server that grants a page a call just within the bound holds the worker and the
target no longer; once that is spent no call is made, and a grant procmgr had yet to return stays
charged to the account. The first failure of any step fails the capture: procmgr releases the hold
and returns every grant it took to the account, and then logs a failure it replies `OUT_OF_MEMORY`
for, naming the step that failed and memmgr's refusal label or the call's error where there is one.
Under the hold procmgr calls only memmgr, on its own endpoint and on the account, waits on the swap
service no longer than the bounds above, and writes no log line, so a held target that serves
procmgr or the swap service, logd among them, cannot stall the capture.

The capture has two authorities over the target's user half. memmgr's ledger holds every page of a
region the target registered or attached, mapped or not, so memmgr describes each such page, and
procmgr copies none of them from the space. The kernel's page table holds every page outside the
regions: grants, shared memory and device memory, which no pager backs and which the space maps
whenever it holds them, so the listing finds each. A frame the target maps itself into a region's
range is outside the region's contract, and the capture takes the region's pages as memmgr holds
them.

The copy is one point in time for every page only the target writes. A page another process maps
writable too, or a device writes, is copied as it stands when the copy reads it: the snapshot holds
it at one point in time only when every space that writes it is held too. A page whose content the
capture could not take is absent (§ Snapshot object layout).

Every frame of the object is granted on the account, so the snapshot is charged in full to the
account, as a seal leaves its frames charged to the sealer
([services/memmgr/docs/memory-pool.md](../../memmgr/docs/memory-pool.md#memory-objects) § Memory
objects), and the target's usage does not change. procmgr's own cost is bounded whatever the target
and the account do ([docs/supervision.md](../../../docs/supervision.md#fatal-services) § Fatal
Services): the layout's regions and runs on its heap, at most `ENTRIES_MAX` (131,072) together, 4
MiB, runs that continue one another being joined as they are found; one thread's register image; the
list of the registered threads; the copy's buffer; and a capability for each grant, at most one
seal's. It maps none of the account's frames.

Replies `SUCCESS` with `caps[0]` the object's handle, which `ATTACH_OBJECT` and `OBJECT_RELEASE`
take; `data[0]` the object's pages; and `data[1]` `procmgr_snapshot::SNAPSHOT_COMPLETE` (1) when no
run of the layout is absent, else `0`. A reply procmgr cannot deliver releases the object, by a call
that waits at most what the capture's calls on the account left of `ACCOUNT_WAIT_MS`; once that is
spent procmgr deletes the handle alone. Refusals, in order: `INVALID_ARGUMENT` for a null `caps[0]`;
`INVALID_BADGE` when no live process carries the badge, or the target ended during the capture;
`NOT_ATTACHABLE` for a process that declared itself undebuggable (Label 21); `BUSY` (29), once the
checks above pass and before any call on the account, past the bound on the requests that wait on a
sender's server, the reply carrying back the request's caps (§ Requests that wait on a sender's
server); `SPACE_HELD` (20) when another capture of the target holds its space, or the hold was
interrupted, when nothing was captured and the sender may ask again (a stop does not refuse a
capture: the capture of a stopped process shares the stop's hold and leaves it stopped,
[docs/process-lifecycle.md](../../../docs/process-lifecycle.md) § Stop, Capture and Dump Holds);
`LIMIT` (21) when the max of the account's budget node or of an ancestor refused its frames, or the
target's regions and runs are more than `ENTRIES_MAX`; and `OUT_OF_MEMORY` when the account refused
a request otherwise, failed a call or did not answer within the bound, granted more pages than were
asked for or a cap whose size is not the pages its reply names, or the object would take more than
`SEAL_OBJECT_MAX_GRANTS` (63) grants, or when procmgr's heap refused the capture's own memory.
svctest's `procmgr_snapshot` phase snapshots a child whose writer thread never registered, requires
a capture whose account is a Notification to reply `OUT_OF_MEMORY` and procmgr to log its failed
step, and checks the refusals without the authority, without an account, and for an exited child. It
then has a child pass it a copy of the child's own address-space cap, and requires that the copy
carries no `RIGHTS_AS_HOLD` and that its holds and releases, before and during a `SNAPSHOT` of the
child, are refused: only procmgr holds a child's space, so no delegate of the child can hold the
space first and turn a capture into `SPACE_HELD`, nor release the capture's hold. Last, it captures
a child that registered a running thread of another process, and requires a complete object that
records the child's own threads alone.

### Label 34: `QUIESCE`

| Field | Meaning |
|---|---|
| label | `procmgr_labels::QUIESCE` (34) |
| caller's cap | The process's own procmgr cap (§ Messages) |
| `data[0]` | To enter the point, the **restore stack pointer**, nonzero; to end it, 0 |
| `caps[0]` | To enter the point, a Notification cap with `RIGHTS_NTF_NOTIFY`, which procmgr keeps for the point; to end it, none |

A process enters its quiesce point here, and leaves it
([docs/checkpoint-restore.md](../../../docs/checkpoint-restore.md#quiesce-point) § Quiesce point);
its runtime sends both (`std::os::seraph::checkpoint::quiesce`,
[runtime/ruststd/README.md](../../../runtime/ruststd/README.md#checkpoint) § Checkpoint). With a
stack pointer and a Notification, procmgr records the point in the sender's entry under the table
lock, holding the Notification in its own `CSpace`, and numbers it among every point it has
recorded, so a checkpoint that found the point tells it from a later one (§ Label 35). With neither,
it ends the sender's point, when it is at one, and deletes the point's Notification. A process's
teardown ends its point too, and so does a failed delivery of the reply that recorded it, whose
sender is no longer waiting at it.

Replies `SUCCESS`. Refusals, in order: `INVALID_ARGUMENT` when the request carries only one of the
stack pointer and the Notification, or `caps[0]` is not a Notification cap with
`RIGHTS_NTF_NOTIFY`; `INVALID_BADGE` when the sender's process is gone; `NOT_RESTORABLE` (23) for a
process no restore can reproduce: one procmgr did not create demand-paged (`CREATE_PINNED`, or a
pager binding that did not take), or created phys-class (`CREATE_PHYS_ACCESS`) or with a DMA hold
(`CREATE_DMA_HOLD`); and `INVALID_ARGUMENT` when the sender is at a point already. procmgr deletes
the Notification of a refused request.

### Label 35: `CHECKPOINT`

| Field | Meaning |
|---|---|
| label | `procmgr_labels::CHECKPOINT` (35) |
| caller's cap | A process handle (§ Messages), which names the process |
| `caps[0]` | The **account**, a memmgr SEND as `SNAPSHOT` takes one (§ Label 33). procmgr deletes the account once it has replied; a `BUSY` refusal carries it back instead (§ Requests that wait on a sender's server) |

The process's controller, a holder of its process handle, takes a checkpoint of it at its quiesce
point here ([docs/checkpoint-restore.md](../../../docs/checkpoint-restore.md#checkpoint)
§ Checkpoint); the runtime's call is `std::os::seraph::checkpoint::take`. procmgr finds the
process's point under the table lock, derives the caps of the capture and reads the process's image
there as `SNAPSHOT` does, and captures it as `SNAPSHOT` does (§ Label 33, steps 1 to 4), with two
differences. Under the hold, at once after it takes, procmgr checks under the table lock that the
point it found is still recorded, derives a Notify-only copy of the point's Notification, and reads
the process's `ProcessInfo` page through its main thread (`SYS_THREAD_READ_MEM`) for the bootstrap
words of the checkpoint section. The layout carries that section and the header's
`SNAPSHOT_CHECKPOINT` flag (§ Snapshot object layout). A process that ended its point before the
hold may have written its memory since, and the checkpoint is refused; one that ends it after the
hold began was held in its `QUIESCE` call and wrote nothing. The process's consent replaces the
debug authority, so a process that declared itself undebuggable (Label 21) can be checkpointed.

Replies as `SNAPSHOT` does. Once a complete capture's reply is delivered, procmgr signals its copy
of the Notification (bit 1), which tells the process that its controller holds a checkpoint of the
point; any other outcome signals nothing and leaves the process at its point, for the controller to
take again. The copy is deleted on every path. Before it replies to a complete capture, procmgr has
memmgr mark the object a checkpoint (`MARK_CHECKPOINT`,
[services/memmgr/docs/ipc-interface.md](../../memmgr/docs/ipc-interface.md) § Label 37), on its own
memmgr endpoint with SEND copies of the object handle and of the account; memmgr marks it only when
the account is a SEND on memmgr's endpoint whose badge names the process record that sealed the
object. A refused mark releases the object and refuses the checkpoint `NOT_RESTORABLE` (23),
signalling nothing; an incomplete capture is not marked. Refusals, in order: `INVALID_ARGUMENT` for
a null `caps[0]`; `INVALID_BADGE` when no live process carries the badge, or the process ended
during the capture; `NOT_QUIESCED` (22) when the process is at no quiesce point, or left the one
procmgr found before the hold; `BUSY`, counted under the process the handle names, `SPACE_HELD`,
`LIMIT` and `OUT_OF_MEMORY` as for `SNAPSHOT`; and `NOT_RESTORABLE` when memmgr refuses the mark.
svctest's `procmgr_checkpoint` phase checkpoints a quiesced child and reads the section back, and
checks the refusals of a child at no point, after its point ended and after a point that timed out,
without an account, on a cap that is no process handle, and of a pinned child's `QUIESCE`.

### Label 36: `QUERY_RESIDENCY`

| Field | Meaning |
|---|---|
| label | `procmgr_labels::QUERY_RESIDENCY` (36) |
| caller's cap badge | A client badge (kind 0) carrying `DEBUG_AUTHORITY` |
| `data[0]` | The target's process badge |
| `data[1]` | The first address of the range, page-aligned |
| `data[2]` | The range's length in bytes, a nonzero multiple of the page size |
| `data[3]` | Optional: a NUMA node `n` as `n + 1`, whose resident pages the reply's `data[10]` counts; 0 or absent for none. procmgr passes it on unchanged |
| caps | None |

A debugger or a test that must know where a process's pages are asks here how a range of them lies
across memmgr's residency states: resident, being evicted, held raw or compressed, being written to
a swap slot, on disk, lost, holding no data, or in no region
([services/memmgr/docs/memory-pool.md](../../memmgr/docs/memory-pool.md#eviction) § Eviction).
procmgr finds the target under the table lock and, after it, sends memmgr its `QUERY_RESIDENCY` with
the target's memmgr badge
([services/memmgr/docs/ipc-interface.md](../../memmgr/docs/ipc-interface.md) § Label 39), which
counts the range's pages by state, a bounded part of the range per request, and changes nothing. A
process that declared itself undebuggable (Label 21) is refused: the counts read its layout and
which of its pages went cold, which it withheld from every debugger.

Replies `SUCCESS` with memmgr's reply words unchanged: `data[0]` the address memmgr stopped at, the
range's end when the whole range is counted, else the address the caller asks again from, with the
rest of the range; `data[1]` to `data[9]` the pages from the range's start to there in each state,
as memmgr's § Label 39 lists them (`memmgr_labels::RESIDENCY_*`); and `data[10]` the resident ones
on the node `data[3]` names. The node word reads no more than the rest: the same debug authority,
and the frames of the target's own resident pages. Each request's part is counted at one instant; a
range counted over several requests is not counted at one instant. Refusals, in order:
`INVALID_BADGE` when no live process carries the badge; `NOT_ATTACHABLE` for a process that declared
itself undebuggable; then memmgr's: `INVALID_ARGUMENT` for an address or a length off a page, a zero
length, a range past the address space, or a node at or past the kernel's node count; and
`OUT_OF_MEMORY` when the call to memmgr failed. svctest's `memmgr_swap_raw` phase counts the pages
of its fixture's main region on disk this way, and checks the refusals without the authority and for
an exited process.

### Snapshot object layout

The object's first `layout_pages` pages are the layout, its next `data_pages` pages the captured
bytes; any page past both is padding. The layout is a header at byte 0, then `region_count` region
entries from byte 152, then `run_count` run entries, each entry 32 bytes, both lists in ascending
address order and at most `ENTRIES_MAX` (131,072) entries together, more of which a reader refuses,
then `thread_count` thread records, `thread_bytes` long together, then, in a checkpoint's layout
(`SNAPSHOT_CHECKPOINT`), the checkpoint section. Every field is a little-endian `u64`, the image's
hash and a thread record's state bytes aside.
[`shared/ipc/src/procmgr_snapshot.rs`](../../../shared/ipc/src/procmgr_snapshot.rs) defines the
constants and the encoder and decoder procmgr and a reader share.

| Header word | Content |
|---|---|
| 0 | `MAGIC`, the bytes `SRPHSNAP` |
| 1 | `LAYOUT_VERSION`, `4`; a reader refuses any other |
| 2 | flags: bit 0 `SNAPSHOT_COMPLETE`, as in the reply's `data[1]`; bit 1 `SNAPSHOT_IMAGE`, the header names the target's image; bit 2 `SNAPSHOT_CHECKPOINT`, the layout is a checkpoint's (§ Label 35) and ends with the checkpoint section |
| 3 | `layout_pages`: pages of the layout, at least 1 |
| 4 | `data_pages`: data pages the runs use, from object page `layout_pages` |
| 5 | `region_count`: region entries after the header |
| 6 | `run_count`: run entries after the regions |
| 7 | with `SNAPSHOT_IMAGE`, the length of the image's signed body, else 0 |
| 8 to 15 | with `SNAPSHOT_IMAGE`, the body's SHA-512, its 64 bytes in order, else zero |
| 16 | the load bias: what the loader added to every ELF address of the target's image, as `ATTACH_PROCESS` reports it (Label 20), with or without `SNAPSHOT_IMAGE` |
| 17 | `thread_count`: thread records after the runs |
| 18 | `thread_bytes`: bytes of the thread records together |

A region entry is one region the target registered (`REGISTER_REGION`) or attached
(`ATTACH_OBJECT`), by the arguments a restore replays to make it again
([services/memmgr/docs/ipc-interface.md](../../memmgr/docs/ipc-interface.md) § Label 31):

| Region word | Content |
|---|---|
| 0 | the region's base, page-aligned |
| 1 | its pages, at least 1 |
| 2 | its `MAP_*` protection in bits 0 to 7; its class in bits 8 to 11: `REGION_DEMAND` (0), `REGION_IMAGE` (1, an attachment of the image the header names), `REGION_ZERO` (2, of the zero object), `REGION_OBJECT` (3, of another object); bit 16 `REGION_COMMIT`, bit 17 `REGION_NO_EVICT`, bit 18 `REGION_PRIVATE` (an `ATTACH_PRIVATE` attachment) |
| 3 | an attachment's object page at its base; 0 for a demand region |

| Run word | Content |
|---|---|
| 0 | the run's first address in the captured space, page-aligned |
| 1 | its pages, at least 1 |
| 2 | flags: the `PAGE_RUN_*` protection bits of `SYS_THREAD_LIST_PAGES`, and at most one of bit 8 `RUN_ABSENT`, bit 9 `RUN_ZERO` and bit 10 `RUN_IMAGE` |
| 3 | for a run with bytes, the object page holding its first page; for a `RUN_IMAGE` run, the image object's page holding its first page; its other pages following in either; else `NO_OBJECT_PAGE` (`u64::MAX`) |

Every page of the target's user half is either covered by exactly one run, or outside its content:
in no region and not mapped, so that a read of it faults. Each page of a region is in one run of
that region, which never reaches past it, with the region's write and execute bits and
`PAGE_RUN_READ`; a page outside the regions that the listing shows is in one run with its listed
protection. A run's pages are one of five forms:

- **Bytes**: the object holds them. A page of a region memmgr wrote: the target's own page, or an
  attachment's own copy of a page, or the page of an attached object other than the image and the
  zero object. Outside the regions, a listed page whose copy succeeded.
- **Zero** (`RUN_ZERO`): every byte is zero. A page of a demand region no fault backed, or of a
  zero-object attachment with no copy of its own.
- **Image** (`RUN_IMAGE`): the page of the image object the header names, at the run's object page,
  which the target attaches and has no copy of its own of. The image object is sealed, so its pages
  are the bytes of the binary the header names whatever the target did; a page the target wrote is a
  copy of its own, and bytes. A reader that has the binary of that SHA-512 and length, in the layout
  procmgr's image sharing seals it ([README.md](../README.md#image-sharing) § Image Sharing), reads
  the page there. A reader without it, such as crashd writing a core, lists none of the run's pages,
  which a debugger then reads from the binary
  ([services/crashd/docs/core-format.md](../../crashd/docs/core-format.md) § Live cores).
- **No copy** (`PAGE_RUN_NO_COPY`): device memory `SYS_THREAD_READ_MEM` refuses, outside the
  regions. It has no bytes and is not absent.
- **Absent** (`RUN_ABSENT`): the target's pages whose content the object does not hold.

A page is absent for one of these reasons, and for no other:

- its chunk was on disk, and the swap service did not restore it within the capture's wait: none
  is registered with a want Notification, it did not answer, or it is the held target or waits on
  it;
- its chunk was lost, its swap slot's bytes having failed authentication;
- its chunk's stored bytes failed to decode, or memmgr could not map the chunk's frames or store
  runs to read them;
- it is a page of a region of a class procmgr does not know, a page memmgr described no form of,
  or a page of an attachment of another object that memmgr did not write;
- it is a listed page outside the regions whose copy failed.

The capture is complete, `SNAPSHOT_COMPLETE` set, when no run is absent. Adjacent runs of one
region, or both outside every region, with the same flags whose pages follow one another in the
object or in the image, or which have none, are one run.

A thread record is one thread's state as the capture read it under the hold (§ Label 33: `SNAPSHOT`,
step 2), the records in ascending index order. Each is a 32-byte head, then the general registers,
then the extended state, each padded with zeros to a multiple of 8 bytes:

| Thread word | Content |
|---|---|
| 0 | the thread's index in the `ATTACH_PROCESS` list as the capture took it: 0 for the main thread, then each registered thread; a thread with no record leaves its index out |
| 1 | the state word `SYS_THREAD_READ_REGS` returned (`THREAD_REGS_*`) |
| 2 | the bytes of the general registers, the head of the register image `SYS_THREAD_READ_REGS` reads: `REGS_X86_64_SIZE` or `REGS_RISCV64_SIZE` |
| 3 | the bytes of the extended state, the rest of that image |

The checkpoint section, `CHECKPOINT_BYTES` (168) long, holds what a restore of the process needs
beside its pages and regions
([docs/checkpoint-restore.md](../../../docs/checkpoint-restore.md#checkpoint) § Checkpoint):

| Checkpoint word | Content |
|---|---|
| 0 | the restore stack pointer the process gave at its point (§ Label 34) |
| 1 | the address of the process's `ProcessInfo` page |
| 2 | the main thread's IPC buffer, as `ProcessInfo` names it |
| 3 | the top of the main thread's stack, where it started |
| 4 | the main thread's TLS base; 0 without a TLS block |
| 5 to 7 | the argv blob's offset from the `ProcessInfo` page, its bytes and its entries, as `ProcessInfo` names them |
| 8 to 10 | the env blob's offset, bytes and entries, likewise |
| 11 | declarations: bit 0 `CHECKPOINT_NO_DEBUG` (Label 21), bit 1 `CHECKPOINT_NO_CORE` (Label 26), bit 2 `CHECKPOINT_PRIVATE_IMAGE`, procmgr sharing no image object with the process; a reader refuses any other bit |
| 12 | the length of the process's verified image body, whether or not procmgr shares an image object with it |
| 13 to 20 | the body's SHA-512, its 64 bytes in order |

### Label 63: `CRASH_REPORTER`

Mint the `SEND` a crash report about a process is written on: its lines are kept under the
process's own origin, in a slot logd keeps apart from the process's and flags as a crash report's
([services/logd/docs/ipc-interface.md](../../logd/docs/ipc-interface.md) § Crash reports).

| Field | Meaning |
|---|---|
| label | `procmgr_labels::CRASH_REPORTER` (63) |
| caller's cap badge | A client badge (kind 0) carrying `DEBUG_AUTHORITY` |
| `data[0]` | The process badge of the target, or the crash badge of a registered thread of it (Label 22) |
| caps | None |

The request gate (§ Messages) admits it on a client badge carrying
`DEBUG_AUTHORITY` with exactly one data word and no cap, and refuses any other with
`ipc::gate::REQUEST_REFUSED`. Under one hold of the table lock procmgr finds the target
(`process_table::crash_reporter_target`) and derives, on the target's log source, a `SEND` badged
`ipc::log_labels::crash_report_badge(process badge)`: logd's crash-report kind with no rights over
the process badge's identity. The log source is the one the process's tree committed (§ Label 51),
a `SEND` on its session's log endpoint, for a process of a session, and the master log endpoint for
any other. A `SEND` on a session's endpoint descends from the session's log source, so the
session's end, which revokes that source's parent, ends it with the session's other `SEND`s.

A process that declared itself undebuggable (Label 21) is served too. The `SEND` is write-only into
the process's own origin: it reads nothing of the process, reaches none of its memory, threads or
capabilities, and logd serves on it only the stream labels and `CRASH_ORIGIN`, which names the
origin's class and owner. What a crash report says of such a process comes from what its holder may
read, which the declaration still bounds.

**Reply (success):** no data word; `caps[0]` the `SEND`. procmgr keeps no copy and no record of
it, so a second request for the same target mints another `SEND` of the same badge, which logd
keys to the same slot.

**Error codes:**

| Code | Name | Meaning |
|---|---|---|
| 4 | `INVALID_BADGE` | No live process carries the badge, or a registered thread of one |
| 2 | `OUT_OF_MEMORY` | The derivation failed |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request: another badge kind, no `DEBUG_AUTHORITY`, not one data word, or a cap |

### Label 64: `HOLD_FAULTED`

Hold the address space of a process one of whose threads is held at a fault, for its core dump:
from the reply on, no thread of the process executes a user instruction and each reads
(`SYS_THREAD_READ_REGS`), whatever the fault's handler then replies. Its consumer is the crash
service's dump ([services/crashd/docs/operation.md](../../crashd/docs/operation.md) § Core Dump).

| Field | Meaning |
|---|---|
| label | `procmgr_labels::HOLD_FAULTED` (64) |
| caller's cap badge | A client badge (kind 0) carrying `DEBUG_AUTHORITY` |
| `data[0]` | The faulted thread, as `ATTACH_PROCESS` names one: the process badge for the process's main thread, or a registered thread's crash badge (Label 22) |
| `caps[0]` | The dumper's own Thread cap, with `OBSERVE`: the dump's **watch** |

The request gate (§ Messages) admits it on a client badge carrying `DEBUG_AUTHORITY` with exactly
one data word and one cap. procmgr begins the dump as the transition table of
[docs/process-lifecycle.md](../../../docs/process-lifecycle.md) § Stop, Capture and Dump Holds says:
the dump of a process a stop or a capture holds rides that hold. With the space held it then checks
that the named thread reads held at a fault (`THREAD_REGS_FAULT`) and that no debugger is attached
(`process_table::ProcessEntry::has_debugger`), and ends the dump again and refuses the request when
one does not hold.

No request ends the dump. The dumper holds the fault, and declining it ends the process, whose
faulting thread leaves the hold for its end; the teardown then takes the dump. procmgr checks the
watch as it checks a debugger's (Label 20, on every pass of its reaper, before it serves any
request, and after every teardown). It ends the dump, so the process runs again, in two cases
(`process_table::holds::dump_is_over`): the watched thread is destroyed while the named thread's
fault still stands, which another handler then holds and answers; and the named thread is gone while
the held process's address space has not ended, since a registered thread can run in another
process's space (Label 22), and its declined fault ends that process. While the dump stands an
`ATTACH_PROCESS` that carries a debugger's watch is refused (Label 20). procmgr only reads the
watched thread's state, which takes no right.

**Reply (success):** `SUCCESS`, no data word and no cap, once the space is held.

**Error codes**, the watch of a refused request deleted:

| Code | Name | Meaning |
|---|---|---|
| 2 | `OUT_OF_MEMORY` | procmgr's `CSpace` refused the copy of the space's cap the hold names |
| 4 | `INVALID_BADGE` | No live process carries the badge, or a registered thread of one, or the process ended during the request |
| 7 | `INVALID_ARGUMENT` | `caps[0]` is no Thread cap, the named thread is held at no fault, or a debugger is attached |
| 15 | `NOT_ATTACHABLE` | The process declared itself undebuggable (Label 21) |
| 20 | `SPACE_HELD` | A dump holds the process already, a hold procmgr did not take does, or the hold was interrupted |
| `u64::MAX - 2` | `ipc::gate::REQUEST_REFUSED` | The request gate refused the request |

svctest's `crash_endpoint` phase holds a child whose main thread's fault it received, and requires
every listed thread to read, a second dump and a debugger's attach to be refused, and the attach to
be admitted once the watch is destroyed. It holds a process for the dump of a thread it registered
that runs in another process, and requires it to run on once the declined fault ended the other. It
requires a request that names a thread at no fault, or
a process a debugger is attached to, to be refused and to leave no hold, and a child it declines the
fault of under a dump to die of that fault.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/ipc-design.md](../../../docs/ipc-design.md) | IPC message format, cap transfer protocol |
| [docs/process-lifecycle.md](../../../docs/process-lifecycle.md) | System-scope creation order; procmgr's role and authority boundary with memmgr |
| [abi/process-abi](../../../abi/process-abi/README.md) | ProcessInfo handover struct |
| [abi/syscall](../../../abi/syscall/README.md) | Syscall numbers and register conventions |
| [services/memmgr/docs/ipc-interface.md](../../memmgr/docs/ipc-interface.md) | Memory-cap allocation IPC |

---

## Summarized By

[Kernel Cross-Boundary Disclosure
Inventory](../../../core/kernel/docs/cross-boundary-disclosure.md), [Scheduler
Internals](../../../core/kernel/docs/scheduler.md), [Capability
Model](../../../docs/capability-model.md), [Device
Management](../../../docs/device-management.md), [Fault
Handling](../../../docs/fault-handling.md), [Namespace
Model](../../../docs/namespace-model.md), [Process
Lifecycle](../../../docs/process-lifecycle.md), [Session
Supervision](../../../docs/session-supervision.md),
[runtime/ruststd/README.md](../../../runtime/ruststd/README.md), [crashd
Operation](../../crashd/docs/operation.md), [devmgr Responsibilities and
Capabilities](../../devmgr/docs/responsibilities.md), [Driver
Model](../../drivers/docs/driver-model.md),
[services/drivers/virtio/console/README.md](../../drivers/virtio/console/README.md),
[services/gdbstub/README.md](../../gdbstub/README.md), [init Bootstrap
Stages](../../init/docs/bootstrap.md),
[services/logd/README.md](../../logd/README.md), [logd IPC
interface](../../logd/docs/ipc-interface.md), [memmgr IPC
Interface](../../memmgr/docs/ipc-interface.md),
[services/procmgr/README.md](../README.md), [Restart
Protocol](../../svcmgr/docs/restart-protocol.md), [`.svc` Service
Definitions](../../svcmgr/docs/service-definitions.md), [Synthetic Root and
Namespace Composition](../../vfsd/docs/namespace-composition.md)



