# sessiond IPC Interface

IPC interface specification for sessiond: the operator labels an interface registers itself and
opens sessions with, the label pwrmgr ends every session with before the machine goes down, the
stop labels a stop-authority holder lists and stops a session's programs with, and the label a
client session resolves a server's endpoint with. The label values, the
reply codes and their documentation are `shared/ipc/src/sessiond_labels.rs`; the stop labels are
`shared/ipc/src/stop_labels.rs`, shared with every stop source.

---

## Endpoints

sessiond serves five endpoints, and a sixth when it holds its identity key, each with a gate table
of its own:

- **The service endpoint**, the one its recipe's operator and console entries are on, served by
  sessiond's service threads. svcmgr publishes two SENDs on it, each of the client kind, and seeds
  each only to the recipes that name it: `sessiond.operator`, badged `OPERATOR_AUTHORITY` (right 0)
  with `SEND|GRANT` (the recipe's `:grant` entry) and `REMOTE_AUTHORITY` (right 3), an interface
  that is not the local console; `sessiond.console`, badged `OPERATOR_AUTHORITY` and
  `CONSOLE_AUTHORITY` (right 2) with `SEND|GRANT`, the local console's, the terminal's seed.
  sessiond's test recipe also provides the public `sessiond.deny`, a client-kind SEND carrying no
  right.
- **The shutdown endpoint**, which svcmgr creates for the recipe's `sessiond.shutdown` entry and
  holds the original of for sessiond's life, as it does the service endpoint's, and serves sessiond
  its RECV in the last bootstrap slot; the shutdown thread is its one receiver. Its one published
  SEND is `sessiond.shutdown`, of the client kind, badged `SHUTDOWN_AUTHORITY` (right 1), pwrmgr's
  seed, so no holder of an operator SEND can queue a request on it, and however many wait on the
  service endpoint, none is ahead of a shutdown ([README.md](../README.md) § Service threads).
  In a services-layer image svctest's recipe seeds the SEND too.
- **The stop endpoint**, which svcmgr creates for sessiond's `stop_endpoint = yes` and holds the
  original of for sessiond's life, and serves sessiond its RECV after the seeds; the stop thread is
  its one receiver. svcmgr publishes no name on it: its only SENDs are those of the stop kind
  (`stop_labels::STOP_BADGE`) svcmgr's `LIST_STOP_SOURCES` hands a stop-authority holder
  ([svcmgr IPC Interface](../../svcmgr/docs/ipc-interface.md) § Label 7). The stop thread takes no
  lock but that of sessiond's tables, which no thread holds across a call, and that of the
  configuration reader, which the read holds only to set or clear the running reader, so a request
  on the service endpoint, however slow, does not hold up a stop.
- **The view round endpoint**, which sessiond creates at start and the view round thread, its one
  receiver, serves. Its only SENDs are those sessiond derives for each session's view service, of
  the client kind with no right and the session's bootstrap identity, which procmgr installs as the
  view service's creator endpoint (`CONFIGURE_CREATOR`, protocol `CREATOR_ROUNDS_NAMED`); sessiond
  revokes each once the view service's `INIT` is answered or has failed. The view service's one
  request, gated by `ipc::bootstrap::TABLE`, is answered with a copy at receive, send and grant
  rights of each of its four endpoints, the request endpoint (`viewd_labels::REQUEST_NAME`), the
  namespace endpoint (`viewd_labels::NAMESPACE_NAME`), the tmpfs endpoint
  (`viewd_labels::TMPFS_NAME`) and the apps endpoint (`viewd_labels::APPS_NAME`), its one round,
  marked `DONE`; a request whose badge names no round owed is answered `bootstrap_errors::NO_CHILD`.
- **The reader round endpoint**, which sessiond creates at start and the thread that makes a read
  receives on, through a wait set of its own with the reader's death queue
  ([docs/session-supervision.md](../../../docs/session-supervision.md#the-configuration-reader)
  § The configuration reader). Its only SEND of a read is the one sessiond derives for that run's
  reader, of the client kind with no right and the run's identity, which procmgr installs as the
  reader's creator endpoint (`CONFIGURE_CREATOR`, protocol `CREATOR_ROUNDS_NAMED`); sessiond
  revokes and deletes it when the run ends. The reader's one request, gated by
  `ipc::bootstrap::TABLE`, is answered with a copy of the verified-index handle
  (`READER_INDEX_NAME`) and the record buffer's cap with map and write rights
  (`READER_RECORDS_NAME`), its one round, marked `DONE`; a request of another identity, or after the
  round, is answered `bootstrap_errors::NO_CHILD`.
- **The resolve endpoint**, which sessiond creates at start when it holds the key it draws clients'
  identities under, and the resolve thread, its one receiver, serves. Its only SENDs are the
  resolvers sessiond derives for a client session of a server whose profile sets
  `endpoint_restart = revoke`, one for each such `uses` entry, in place of a SEND on the server's
  endpoint: of the client kind, its one right the entry's index in the profile's `uses` and its
  identity the session's bootstrap identity, held in the session's entry and copied into its
  leader's granted table under the endpoint's `<profile>:<endpoint>` name. sessiond revokes each
  at the session's end. § Label 13 states the one request.

On the service endpoint, the `GRANT` lets an
interface move its end queue, relay and stdio caps to sessiond, and so lets it send any cap:
sessiond checks the type and rights of each cap a request carries (`cap_info`) before it keeps or
forwards one, replies `INVALID_ARGUMENT` to a cap that fails, and deletes every cap it does not
keep. The service, shutdown and stop endpoints persist across sessiond's restarts, so a SEND that is
held reaches the next instance.

sessiond checks every request against its endpoint's gate table, `sessiond_labels::SERVICE_TABLE` on
the service endpoint, `SHUTDOWN_TABLE` on the shutdown endpoint, `STOP_TABLE` on the stop endpoint,
`ipc::bootstrap::TABLE` on the view round and reader round endpoints and `RESOLVE_TABLE` on the
resolve endpoint, before any handler runs, through the request gate of `shared/ipc` ([IPC
Design](../../../docs/ipc-design.md) § Request Contract). Each row admits one label on one badge
kind with the data words and caps below; the gate refuses any other request with `REQUEST_REFUSED`
and its reason in `data[0]`, deletes its caps, and changes nothing, so a gate refusal at any step of
§ Opening a session leaves the session as it was. A label of one endpoint sent on another is refused
as a label that endpoint does not serve. The reply codes of each label below answer the refusals
sessiond makes on a request's content.

| Endpoint | Label | Badge | Data words | Caps |
|---|---|---|---|---|
| Service | `REGISTER_INTERFACE` (1) | Client kind with `OPERATOR_AUTHORITY` (right 0) | 1 | 1 |
| Service | `OPEN_SESSION` (2) | Client kind with `OPERATOR_AUTHORITY` | 3 to `OPEN_WORDS_MAX` (10) | 1 |
| Service | `SESSION_STDIO` (3) | Client kind with `OPERATOR_AUTHORITY` | 4 | 0 to 3 |
| Service | `START_SESSION` (4) | Client kind with `OPERATOR_AUTHORITY` | 2 | 0 |
| Shutdown | `END_SESSIONS` (7) | Client kind with `SHUTDOWN_AUTHORITY` (right 1) | 0 | 0 |
| Shutdown | `RESUME_SESSIONS` (8) | Client kind with `SHUTDOWN_AUTHORITY` | 0 | 0 |
| Service | `HOLD_ROOTS` (9) | Client kind with `OPERATOR_AUTHORITY` | 2 | 0 |
| Service | `READ_STATEMENT` (10) | Client kind with `OPERATOR_AUTHORITY` | 1 | 0 |
| Stop | `STOP_CANDIDATE` (5) | The stop kind (`stop_labels::STOP_AUTHORITY`) | 1 | 0 |
| Stop | `LIST_CANDIDATES` (6) | The stop kind | 1 | 0 |
| View round, reader round | `ipc::bootstrap::REQUEST` (1) | Client kind, no right | 0 | 0 |
| Resolve | `RESOLVE_ENDPOINT` (13) | Client kind, any right | 0 | 0 |

`SESSION_STDIO` admits fewer than its three caps because the kernel delivers a request whose cap
transfer failed after the sender was committed with none ([IPC Design](../../../docs/ipc-design.md)
§ Receive-Failure Policy); sessiond refuses it with `INVALID_ARGUMENT` and ends the session, as it
does a cap of the wrong type. Every cap an admitted request carries that sessiond does not keep or
move is deleted, whatever the reply but `BUSY`, which carries them back (§ Requests in flight).

---

## Names

- **Nonce.** An interface names itself by a nonzero random value it draws and registers. The nonce
  names it among the interfaces registered on the same badge: a request on another badge names no
  interface by it and is answered `UNKNOWN_INTERFACE`, while a holder of the same badge who learns
  it acts as that interface. A new sessiond instance knows no nonce, and answers `UNKNOWN_INTERFACE`
  until the interface registers again.
- **Share.** sessiond counts what an interface takes against its badge: its interfaces
  (`INTERFACES_PER_BADGE`), their sessions (`SESSIONS_PER_BADGE`), and its requests that wait on
  another process, one at a time (§ Requests in flight). Every holder of one published name holds
  one badge, so they share one count.
- **Key.** A session is named by its key, to its interface and to a stop-authority holder alike: a
  value with bit 63 set, a generation and the session's table slot. A job is named, to a
  stop-authority holder, by the key procmgr's `LIST_JOBS` gave it, nonzero and below 2^47, so never
  with bit 63 set. The configuration reader, while one runs, is named by a key with bit 63 set and
  the low 32 bits all ones, the slot of no session, its generation drawn at sessiond's start and
  moved on by each run. A key names one candidate and no other across sessiond's instances: each
  instance starts its slots' generations at a random draw of its own, so a session key an earlier
  instance handed out names a session of a later one with a probability of about 2^-31, and procmgr
  draws every job's key afresh at each listing, unique among its live jobs, so a job key of an
  earlier listing names a job of a later one with a probability of about 2^-47 a job.

---

## Requests in flight

`OPEN_SESSION`, `SESSION_STDIO`, `START_SESSION` and `READ_STATEMENT` may wait on another process,
so sessiond serves `IN_FLIGHT` (2) of them at once: one a badge, and one of the two kept for a badge
that carries `CONSOLE_AUTHORITY`. One that finds no place is answered `BUSY` before anything is done
for it, and the reply carries back every capability the request delivered, in the request's order.
The interface sends it again with them after a pause, through `ipc::procmgr_busy::call`: the value
and the shape are those of procmgr's `BUSY`. The other labels of the service endpoint wait on no
other process, and no other label is answered `BUSY`.

---

## Opening a session

An interface registers once per sessiond instance, then opens each session in three steps, all on
its operator SEND (`sessiond.operator`, or `sessiond.console` for the local console):

1. `OPEN_SESSION` with its nonce, the name of the image profile it opens, and a POST cap on an event
   queue of its own, the leader's death relay. sessiond makes the session's budget nodes, opens the
   session's vfsd endpoint and mints its root of vfsd's tree at `/` on it ([vfsd IPC
   Interface](../../vfsd/docs/vfs-ipc-interface.md) § Session minter), starts the session's view
   service and composes its view (`INIT`, [viewd IPC Interface](../../viewd/docs/ipc-interface.md)),
   then creates the leader the profile names, suspended: an app's entry, which sessiond resolves on
   the view service (`RESOLVE_APP`), creates through procmgr's `CREATE_FROM_APP` and installs the
   view of (`INSTALL_VIEW`), its root being its view, with sessiond's named entries, the resolver
   and the session's server-session endpoint capabilities as its granted table. sessiond then marks
   the leader a job root with procmgr's `CONFIGURE_TREE`, keeping the job root, mints a view
   installer over the leader and hands it to the view service (`ADOPT_LEADER`, bounded by
   `ADOPT_TIMEOUT_MS`, a system sleep's device phase not counted, [README](../README.md) § A held
   disk), with the profile's name as the session's instance and a copy of the leader's
   launcher handle narrowed to `LAUNCHER_RIGHT_QUERY`, and replies the key.
2. `SESSION_STDIO` once per stream (stdin, stdout, stderr), with the key, the direction, the ring
   capacity and the ring's three caps, which sessiond installs on the leader with procmgr's
   `CONFIGURE_PIPE` ([procmgr IPC Interface](../../procmgr/docs/ipc-interface.md)).
3. `START_SESSION` with the key: sessiond starts the leader, whose view it installed at its create.

The relay reports the leader's end: procmgr posts it once, after it has torn the leader down, with
the leader's exit reason, its fault, or `EXIT_KILLED` for a destroy. sessiond ends the session
once it takes the leader's death from its own death queue, which procmgr posts with no order
against the relay, so after the relay is read `STOP_CANDIDATE` of the key can still reply
`SUCCESS` and the session can still count toward `SESSIONS_PER_BADGE`. No ring
is mapped by a leader before step 2, so after a refusal at step 1 no leader holds one. A refusal at
step 2 other than `UNKNOWN_INTERFACE`, `NO_SESSION`, `BUSY` and the gate's `REQUEST_REFUSED`,
and a refusal at step 3 other than those four, ends the session, and its relay is posted. ruststd's
`std::os::seraph::process::SessionStdio` makes the three pipes and the relay, hands over their
caps, and returns each ring to memmgr once the relay has been read, or at once after a refusal at
step 1 ([runtime/ruststd/README.md](../../../runtime/ruststd/README.md)).

---

## Label 1: `REGISTER_INTERFACE`

| Field | Value |
|---|---|
| `data[0]` | The interface's nonce, nonzero |
| `caps[0]` | A RECV cap on the end queue the interface registered on itself with procmgr's `REGISTER_END_QUEUE`; kept on success |

sessiond adds the queue to its wait set, and ends every session of the interface when the queue
receives an entry, the interface's end, whatever ended it, or when it finds the queue's capability
revoked. A badge that carries `CONSOLE_AUTHORITY`
registers a local console, whose opens may take the slots kept for local-console logins
(Label 2). The interface's id, under which image policy binds it profiles
(`sessiond_labels::interface_id`), is `console` for a badge carrying `CONSOLE_AUTHORITY` and
`remote` for one carrying `REMOTE_AUTHORITY`; a badge carrying both or neither registers an
interface with no id, every open of which is refused `PROFILE_REFUSED`.

In a services-layer image, whose recipe gives sessiond the argument `hold`
(`sessiond_labels::HOLD_ARG`), a registration under `sessiond_labels::HOLD_NONCE` holds the
service thread that took it, holding no lock, until one entry arrives on the queue it carries,
then goes on as any other; svctest shows the stop endpoint answering while one is held, and the
shutdown endpoint while every service thread is. Without the argument the nonce is an ordinary one.

| Reply | When |
|---|---|
| `SUCCESS` (0) | Registered |
| `INVALID_ARGUMENT` (5) | A zero nonce, a nonce already registered on the badge, a cap that is not an EventQueue with `RECV`, a queue the wait set refuses, or an interface whose end queue held an entry already, so that it ended before the registration was answered |
| `TABLE_FULL` (4) | The badge has `INTERFACES_PER_BADGE` interfaces, or no slot of the `INTERFACE_MAX` is free to it: a badge without `CONSOLE_AUTHORITY` takes a slot only while the free slots after it cover the `CONSOLE_INTERFACES` slots kept for local consoles that no console interface holds |

---

## Label 2: `OPEN_SESSION`

| Field | Value |
|---|---|
| `data[0]` | The interface's nonce |
| `data[1]` | The profile's name's length, 1 to `NAME_MAX` (64) |
| `data[2..]` | The name, packed eight bytes a word, little-endian, the last word zero-padded: exactly as many words as the length needs (`sessiond_labels::pack_open`) |
| `caps[0]` | A POST cap on the interface's relay queue; moved to procmgr with the leader's create, or deleted |

| Reply | When |
|---|---|
| `SUCCESS` (0) | The leader is created, suspended; `data[0]` is the session's key, and `data[1]` the profile opened: `OPENED_ASKED` (0) the one named, `OPENED_RECOVERY` (1) the interface's recovery console, opened in its place (below) |
| `UNKNOWN_INTERFACE` (2) | No interface of the badge holds the nonce |
| `INVALID_ARGUMENT` (5) | A cap that is not an EventQueue with `POST`, or a name block other than the one `pack_open` makes |
| `PROFILE_REFUSED` (9) | sessiond holds no profile of the name that image policy binds to the interface's id and that starts on an open (`start = open`): a name no profile file carries, a profile sessiond refused at start, a boot profile, or one bound to no interface or to another; logged |
| `NOT_READY` (10) | A profile the opened one `requires` has no started session yet, the opened one being the named profile while the owner storage it uses is present, and otherwise the recovery console opened in its place (below); the interface asks again after its retry wait |
| `OWNERS_ABSENT` (11) | The profile uses owner storage, as every profile but one with `persist = none` does, and vfsd's last report finds no mount at `/data/owners` while image policy names the interface no recovery console, or vfsd answers the owner's root `NO_MOUNT` (`OWNER_ROOT`), or a loss of it is read while the session is opened; the interface asks again after its retry wait |
| `MEMORY_CRITICAL` (3) | memmgr's pressure level reads `CRITICAL`; the interface waits for it to change and asks again |
| `BUSY` (29) | No place for the request (§ Requests in flight) |
| `TABLE_FULL` (4) | The badge's interfaces hold `SESSIONS_PER_BADGE` sessions, or no slot is free to it and the table did not grow: an interface without `CONSOLE_AUTHORITY` takes a slot only while the free slots after it cover the `CONSOLE_RESERVE` slots kept for local consoles that no console session holds, and the table grows on demand unless the heap cannot hold the larger table |
| `SHUTTING_DOWN` (8) | `END_SESSIONS` was received and no `RESUME_SESSIONS` after it: sessiond opens no session until the power-off or reset is found not to have taken effect; also when the shutdown step or the interface's end ended the session while it was being opened |
| `CREATE_FAILED` (6) | A budget node or the leader was not made, vfsd refused the session's endpoint, its root or its owner's root, the view service was not made, refused a `NAMED_CAPS`, or did not answer its `NAMED_CAPS` and `INIT` within `INIT_TIMEOUT_MS`, the view service refused the leader's `RESOLVE_APP`, or the walk to its app tree `/apps/<identifier>` on the leader's view root, or did not answer either within `RESOLVE_TIMEOUT_MS`, procmgr refused the leader's view install (`MINT_VIEW_INSTALLER`, `INSTALL_VIEW`), procmgr refused to mark the leader a job root, procmgr refused the view installer over the leader, or the view service refused its `ADOPT_LEADER` or did not answer it within `ADOPT_TIMEOUT_MS`; `data[0]` is memmgr's, vfsd's, the view service's or procmgr's error, or 0 for a step of sessiond's own (a derivation, the leader's or the view service's observation, the view service's start, the funding of sessiond's `CSpace`), and for a refused or unanswered walk to the leader's app tree |

On every refusal no leader exists: the relay is carried back by `BUSY`, and otherwise deleted, or
posted when a leader was made and destroyed again because its death could not be watched.

While vfsd's last report finds no mount at `/data/owners`, an open of a profile that uses owner
storage, whatever it requires, opens instead the interface's recovery console, the profile image
policy's `recovery.<id>` line names for the interface's id, and the reply carries `OPENED_RECOVERY`
(sessiond logs the substitution). The session is of that profile in every respect: its leader, its
budget, its owner, whose storage its view service keeps in memory. An interface presents it as the
recovery console, never as the profile it named
([docs/session-supervision.md](../../../docs/session-supervision.md#session-end) § Session end, Loss
of owners' storage). A recovery console whose own `requires` have no started session is answered
`NOT_READY`.

---

## Label 3: `SESSION_STDIO`

| Field | Value |
|---|---|
| `data[0]` | The interface's nonce |
| `data[1]` | The session's key |
| `data[2]` | The direction: `PIPE_DIR_STDIN` (0), `PIPE_DIR_STDOUT` (1) or `PIPE_DIR_STDERR` (2) |
| `data[3]` | The ring capacity in bytes |
| `caps[0..3]` | The ring's memory cap, its data notification and its space notification; moved to procmgr, carried back by `BUSY`, or deleted |

| Reply | When |
|---|---|
| `SUCCESS` (0) | Installed |
| `BUSY` (29) | No place for the request (§ Requests in flight) |
| `UNKNOWN_INTERFACE` (2) | No interface of the badge holds the nonce |
| `NO_SESSION` (7) | The key names no session of the interface that has not started, or one hung up since its open, which never starts |
| `INVALID_ARGUMENT` (5) | A direction past `PIPE_DIR_STDERR`, or a cap missing or of the wrong type or rights (a Memory cap with `MAP\|WRITE`, two Notifications with `NOTIFY\|WAIT`); the session is ended |
| `CREATE_FAILED` (6) | procmgr refused `CONFIGURE_PIPE`; `data[0]` is its error, or 0 for a failed call; the session is ended |

---

## Label 4: `START_SESSION`

| Field | Value |
|---|---|
| `data[0]` | The interface's nonce |
| `data[1]` | The session's key |

sessiond sends the leader `START_PROCESS` alone: its view was installed at its create
(`OPEN_SESSION`).

| Reply | When |
|---|---|
| `SUCCESS` (0) | The leader runs; the session is a candidate |
| `BUSY` (29) | No place for the request (§ Requests in flight) |
| `UNKNOWN_INTERFACE` (2) | No interface of the badge holds the nonce |
| `NO_SESSION` (7) | The key names no session of the interface that has not started, or one hung up since its open, which never starts |
| `CREATE_FAILED` (6) | procmgr refused a step; `data[0]` is its error, or 0 for a failed call or copy; the session is ended |

---

## Label 5: `STOP_CANDIDATE`

On a stop-kind badge, as [svcmgr IPC Interface](../../svcmgr/docs/ipc-interface.md)
§ Label 5 specifies the label for every source. `data[0]` is the key:

- A session's key, of a started session: sessiond destroys the leader, procmgr destroys every
  process below it and posts the relay, and sessiond releases the session's nodes. `SUCCESS`. The
  stop is charged to a boot profile's restarts as any other end.
- A job's key: sessiond sends procmgr's `DESTROY_JOB` with the key on each started session's job
  root until one destroys the job; procmgr's keys are unique among its live jobs, so no other root
  takes it. `SUCCESS`; `UNAVAILABLE` (3) when procmgr refuses otherwise than for a key no job of
  that root carries or a root that has ended.
- The configuration reader's key, which names one run of it: sessiond destroys the reader, and the
  read refuses the statement. `SUCCESS`, after which the run is a candidate no longer;
  `UNAVAILABLE` (3) when procmgr does not answer the destroy.
- Any other value, a session not started, a key no session's job carries, or a run of the
  configuration reader that has ended or was stopped: `NO_CANDIDATE` (2).

---

## Label 6: `LIST_CANDIDATES`

On a stop-kind badge, as [svcmgr IPC Interface](../../svcmgr/docs/ipc-interface.md) § Label 6
specifies the label for every source, a badge of another kind refused as for Label 5. The walk
visits the configuration reader first while one runs, then each started session in slot order, the
session first, then each job its leader started, in the key order of procmgr's `LIST_JOBS` on the
session's job root:

| Candidate | Key | Rank | Pages | Name |
|---|---|---|---|---|
| The configuration reader | Its run's key, bit 63 set and the low 32 bits all ones, which no session's key is | `RANK_JOB` (0) | Its node's subtree pages | `sessiond-reader` |
| A session | Its key | `rank_session(r)` (`2^32 + r`), `r` the rank image policy gives its profile, 0 (`RANK_SESSION`) for none | Its node's subtree pages (memmgr's `NODE_QUERY_USAGE`) | `session <slot>` |
| A job | Its key in procmgr's listing, nonzero and below 2^47 | `rank_job(r)` (`r`), of its session's profile, 0 (`RANK_JOB`) for none | Its pages (procmgr's `LIST_JOBS`) | procmgr's name of the job's first process, or `job` when it has none |

The cursor names the last entry the walk placed, by its session's slot and its job's key, and a page
holds the entries after it in the walk's order: it starts at the session the cursor names and asks
procmgr for that session's jobs after the one it names, so a whole listing asks for each job once. A
reply's next cursor is greater than the one asked. A session that takes a slot the walk has passed
is listed from the next listing on, and one in a slot past the `LISTED_SLOTS` (2^17 - 1) a cursor
can name is not listed. The first page (cursor 0) starts a `LIST_JOBS` listing on every started
session's job root, which draws each job's key afresh, so a key of an earlier listing names no job;
a later page resumes each session's listing without a draw, so the keys of the listing's earlier
pages still name their jobs, and a job started after its first page is listed from the next listing
on. A session not started is not listed. The reply is `UNAVAILABLE` (3) when memmgr or procmgr does
not answer.

---

## Label 7: `END_SESSIONS`

No data word and no cap, on the shutdown endpoint, from the holder of `sessiond.shutdown` (pwrmgr),
before logd's flush on a power-off or reset. sessiond stops opening sessions, so every later
`OPEN_SESSION` is refused `SHUTTING_DOWN` and no session is restarted, then ends every session it
holds. A session not started is ended at once. To each started session's leader it posts
`TERMINATE_CODE` through procmgr's `INTERRUPT`, which destroys a leader that takes no upcall, and
waits for the sessions to end up to the longest shutdown grace of their profiles, counted from the
step's start (`sessiond_config::policy::shutdown_grace_ms`: `hangup_grace`, clamped to image
policy's `shutdown_grace_max` and to `SHUTDOWN_GRACE_CEILING_MS` less
`policy::SHUTDOWN_DESTROY_MARGIN_MS`, the time kept for the destroys and the reply); then it ends
every session left. To end a session it destroys the leader, procmgr destroys every process below it
and posts the relay, and sessiond destroys the session's view service, revokes every capability of
the view service's endpoints, of the session's vfsd endpoint and of its copies on server sessions'
endpoints, and releases the session's nodes; a server profile that will not restart has its declared
endpoints revoked too.
A session another thread is opening is ended by that thread when it finds the session gone. pwrmgr
waits for the reply at most `SHUTDOWN_GRACE_CEILING_MS` and goes on with the shutdown whatever the
answer ([services/pwrmgr/README.md](../../pwrmgr/README.md)).

| Reply | When |
|---|---|
| `SUCCESS` (0) | Every session is ended; `data[0]` is the number ended |

---

## Label 8: `RESUME_SESSIONS`

No data word and no cap, on the shutdown endpoint, from the holder of `sessiond.shutdown` (pwrmgr),
when the power-off or reset that `END_SESSIONS` came before returned and the platform runs on.
sessiond admits `OPEN_SESSION` again, so the interfaces open their logins anew; the sessions
`END_SESSIONS` ended stay ended. The shutdown thread takes it once it has answered an `END_SESSIONS`
still in hand. pwrmgr waits for the reply at most `SHUTDOWN_GRACE_CEILING_MS`.

| Reply | When |
|---|---|
| `SUCCESS` (0) | Opens are admitted again |

---

## Label 9: `HOLD_ROOTS`

A test hook of the services layer. Under `sessiond_labels::HOLD_ARG`, sessiond answers with copies
of the vfsd roots, the view's root and the resolver of one session of the calling interface, derived
from its own, so the revokes that end the session's endpoints end them too; svctest shows a
capability of an ended session dead with them. Without the argument every request is refused
`INVALID_ARGUMENT`.

| Field | Value |
|---|---|
| `data[0]` | The interface's nonce |
| `data[1]` | The session's key |

| Reply | When |
|---|---|
| `SUCCESS` (0) | Copies, in order, of the session's vfsd root, its owner root, the root of its view and its resolver, each when sessiond holds it; a session that uses owner storage holds all four, and one whose profile has `persist = none` holds no owner root |
| `UNKNOWN_INTERFACE` (2) | No interface of the badge holds the nonce |
| `NO_SESSION` (7) | The key names no live session of the interface with a vfsd root |
| `INVALID_ARGUMENT` (5) | sessiond runs without `HOLD_ARG` |

---

## Label 10: `READ_STATEMENT`

A test hook of the services layer. Under `sessiond_labels::HOLD_ARG`, where sessiond makes no read
of its own at boot, one read of the machine's provisioning statement is made as the boot read is
([docs/session-supervision.md](../../../docs/session-supervision.md#the-configuration-reader) § The
configuration reader), and sessiond answers with its outcome. The first read sessiond accepts
applies the statement's machine profiles; a later one judges the statement and applies nothing.
sessiond runs the read on a thread of its own, since it receives on its reader's rounds endpoint
while the service thread holds the pending reply. Without the argument every request is refused
`INVALID_ARGUMENT`.

| Field | Value |
|---|---|
| `data[0]` | The mode: `READ_PLAIN` (0), a read as the boot read makes it; `READ_FAULT` (1), the crash fixture `/system/tests/fixtures/service-modes fault`, a service that faults at once with a NULL write, created in the reader's place with the reader's node, rounds and deadline, which dies of a fault before it writes a record; `READ_AS_REFUSE` (2), the statement judged as image policy admitting no statement judges it; `READ_HANG` (3), the hang fixture `/system/tests/fixtures/service-modes hang` created in the reader's place, which writes no record and never exits, so the read holds its service thread until the reader is stopped or its deadline passes |

| Reply | When |
|---|---|
| `SUCCESS` (0) | The statement was read: `data[0]` its `sequence`, `data[1]` the machine profiles taken, `data[2]` those refused, each logged, and `data[3]` 1 when this read applied the statement, else 0 |
| `STATEMENT_REFUSED` (12) | The statement was refused as a whole, logged: `data[0]` the cause and `data[1]` its code. Causes: `REFUSED_POLICY` (1), image policy admits no statement; `REFUSED_INDEX` (2), procmgr refused the statement's index, or none is at `/data/machine/config`, the code procmgr's; `REFUSED_SEQUENCE` (3), the index's `sequence` is below the one sessiond recorded or one a session of this boot was started on, or the record is damaged; `REFUSED_READER` (4), the reader crashed, exited other than 0, was interrupted or destroyed (a stop by oomd included), or outlived its deadline; `REFUSED_RECORDS` (5), the reader's records did not decode; `REFUSED_UNMADE` (6), sessiond could not make the reader, its node, its buffer or its rounds. The code is procmgr's for `REFUSED_INDEX`, the index's `sequence` for `REFUSED_SEQUENCE`, the `procmgr_labels::ObserverEvent` word of the reader's end for `REFUSED_READER` (its cause and code, as procmgr posted them; 0 only for its deadline), the failed call's code for `REFUSED_UNMADE`, and 0 otherwise |
| `BUSY` (29) | No place for the request (§ Requests in flight) |
| `INVALID_ARGUMENT` (5) | sessiond runs without `HOLD_ARG`, or `data[0]` names no mode |

---

## Label 13: `RESOLVE_ENDPOINT`

A client session's request, on a resolver its leader holds (§ Endpoints, the resolve endpoint), for
a SEND on the endpoint of a server whose profile sets `endpoint_restart = revoke`. Such a server's
originals are ended at each end of its session that a restart follows, and fresh ones take their
place, so a SEND a client took before the restart dies and the client resolves again. It dies when
the end reaches it, before the server's next session starts unless more was derived from the
original than one `SYS_CAP_REVOKE` covers ([README](../README.md) § Ends), and a call on it before
that waits for a receiver the endpoint no longer has, until the end reaches it. A client that must
not wait bounds its calls, and resolves again when one fails or passes its bound. sessiond hands out
a copy of the session's resolved parent for the `uses` entry the badge's right names, making the
parent from the current original, with an identity drawn for the session after the server's last
restart, when it holds none made from that original. The parent is revoked at the client's end and
at the server's next renewal, and the copy with it.

No data word and no cap.

| Reply | When |
|---|---|
| `SUCCESS` (0) | One cap: a `SEND|GRANT` on the endpoint, badged with the client kind, the rights of the session's `uses` entry and the identity drawn for it |
| `NO_SESSION` (7) | The badge names no live session, or a `uses` entry the session holds no resolver for |
| `ENDPOINT_CLOSED` (13) | The server's profile is closed: its restarts are spent or the shutdown step dropped its start; no SEND on it is handed out again in this instance's life |
| `CREATE_FAILED` (6) | The parent was not made, or the endpoint is not made, which the server's next session makes again |
| `INVALID_ARGUMENT` (5) | The badge carries other than one right |

---

## Summarized By

[services/sessiond/README.md](../README.md)
