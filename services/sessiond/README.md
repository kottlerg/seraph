# sessiond

The supervisor of operator sessions: it starts each session as the image profile it is of names, at
boot or for the interface that opens it, holds the leader's handle, ends the session when the leader
or the interface ends, and offers oomd the stop of a session's programs before any service.

---

## Role

A session is the set of processes started for one use of the system through one interface, its
leader and every process the leader starts
([docs/session-supervision.md](../../docs/session-supervision.md) § Sessions). sessiond holds the
kill authority over them, so no interface holds a process handle: the terminal, the one interface
of the default image, opens its session through sessiond and keeps only the leader's standard
streams and the relay its end is posted to.

svcmgr starts sessiond from `rootfs/system/config/svcmgr/services/sessiond.svc`:

| Key | Value | Why |
|---|---|---|
| `argv` | `sessiond` | Each session's leader is the one its image profile names; no recipe and no interface chooses it |
| `restart` | `on_failure` | A restart ends every session; each interface opens a new one |
| `critical` | `no` | Without sessiond the system runs with no operator session |
| `namespace` | `universal` | sessiond reads its configuration through it |
| `seed` | `vfsd.sessions logd.sessions timed devmgr.phase` | The session-minter capabilities of vfsd and logd, seed-only names svcmgr publishes, each with `GRANT`; sessiond opens every session's vfsd endpoint on the first and its log endpoint on the second (§ Session log endpoints); and timed's endpoint, which sessiond gives each session's leader and view service by name, for every process the view service installs; and a SEND on devmgr's registry that carries `PHASE_QUERY` alone, on which sessiond, and each session's view service on a copy of it, asks whether a system sleep holds the disks (§ A held disk) |
| `provides` | `sessiond.operator:client+operator+remote:grant` | The operator authority of an interface that is not the local console, a `SEND\|GRANT` seeded only to the interfaces whose recipes name it: it opens the profiles image policy binds to `remote` |
| | `sessiond.console:client+operator+console:grant` | The operator authority of the local console, the terminal's seed: it opens the profiles image policy binds to `console`, and its opens may take the slots reserved for local-console logins |
| | `sessiond.shutdown:client+shutdown` | The shutdown step, `END_SESSIONS`, and `RESUME_SESSIONS` after an act that did not take effect, seeded to pwrmgr. svcmgr makes its SEND on sessiond's shutdown endpoint, which it creates beside the service endpoint the other entries are on (§ Service threads) |
| `stop_source` | `program` | svcmgr lists sessiond to oomd as the source of the program class, and creates it contained |
| `stop_endpoint` | `yes` | svcmgr creates sessiond a stop endpoint apart from its service endpoint, and hands a stop-authority holder its SEND on that one |
| `reserve` | `yes` | sessiond lists and stops while the pool outside the system reserve is spent |
| `session_creator` | `yes` | svcmgr delivers sessiond a session creator, a `SEND\|GRANT` on procmgr of the session-creator kind over sessiond's own process, in the slot after its seeds; sessiond creates every leader and view service on it, or on a session's tree creator, which `TRUST_EXTEND` on it mints, when the session has one, and logs `no session creator` and exits without it |

At start sessiond reads, through procmgr's verified read in the configuration role, the image
profiles under `/system/config/profiles/`, image policy, `/system/config/sessiond/policy.conf`, its
grants ceiling, `/system/config/sessiond/machine.grants`, and the image grants under
`/system/config/grants/`, whose formats [docs/configuration.md](docs/configuration.md) gives. For a
profile it took, it keeps the SHA-512 of the image grants body it accepted, and its sessions' `INIT`
names the profile and that digest to the session's view service (`VIEW_GRANTS`), which reads the
file again, takes it only at that digest, and applies it at each launch
([services/viewd/docs/launch.md](../viewd/docs/launch.md#the-rules) § The rules). When image policy
admits a statement whose sections name `grants` and the grants ceiling decoded, it keeps the
ceiling's SHA-512 too, and the `INIT` of each session holding the machine scope names it
(`VIEW_MACHINE_GRANTS`): the view service reads the statement's machine grants of the profile and
takes them under the ceiling at that digest; sessiond decodes no machine grant. A file procmgr or
its decoder refuses is logged naming its path and changes nothing; so is a profile image policy
refuses, one the set of profiles refuses (a `requires` naming no boot profile, or a cycle), and a
profile that names no set to create its leader from. Image policy that cannot be read is logged and
taken as empty: no interface opens a profile, every rank is 0, and the shutdown grace is clamped to
`SHUTDOWN_GRACE_CEILING_MS` less `SHUTDOWN_DESTROY_MARGIN_MS` alone. A thread of sessiond's own then
starts each profile with `start = boot` in start order, each after the profiles it `requires`, with
no interface, no relay and no standard streams; a session of such a profile with a `restart_limit`
is started again `restart_backoff` after each end, a stop included, until the limit is spent, and
once memory is no longer critical. One session slot is reserved for each such profile while it has
no live session and may start again, so its restart finds a slot when the table cannot grow: any
other open takes a slot only while the free slots after it cover the reserve's unused part, and a
profile whose restarts are spent, or whose restart the shutdown step dropped, keeps none. A start
that finds no slot on a table that cannot grow is charged to the profile's restarts as an end is,
and comes again after `restart_backoff` while one is left. A start, at boot or a restart, that finds
a profile it `requires` with no started session waits, spending no restart, until that profile's
session has started. An interface opens a profile by name: `OPEN_SESSION` is refused
`PROFILE_REFUSED` when image policy binds no open profile of that name to the interface's id
(`console` for the `sessiond.console` seed, `remote` for `sessiond.operator`), and `NOT_READY` while
a profile it `requires` has no started session. A profile that uses owner storage, opened while no
mount is at `/data/owners`, is answered, whatever its requirements, with a session of the
interface's recovery console, the profile image policy's `recovery.<id>` line names, and the reply's
`data[1]` says so (`OPENED_RECOVERY`); sessiond logs `session <slot> of profile <recovery> opened as
the recovery console in place of <profile>`, and each start `session <slot> of profile <name>
started`.

The test recipe `rootfs/system/config/svcmgr/tests/sessiond.svc`, which `mkdisk --svctest` and
`mkdisk --ubench` stage over this one with the services layer's profiles and image policy from
`rootfs/system/config/sessiond/tests/` (xtask/src/svctest_stage.rs), gives `argv[1]` `hold`, the
test hooks: sessiond holds a `REGISTER_INTERFACE` under `sessiond_labels::HOLD_NONCE` until the end
queue it carries is posted, so svctest can show the stop endpoint answering while a request is held,
and the shutdown endpoint while every service thread is; every leader's granted table carries a
Notification and an `EventQueue` of sessiond's, under `HOLD_NOTIFICATION_NAME` and
`HOLD_QUEUE_NAME`; and `HOLD_ROOTS` gives svctest copies of a session's vfsd roots, its view's root
and its resolver, so it can show them dead once the session has ended. A profile of the services
layer is led by the hidden entry `leader` of the test app `test.seraph.leader` of the services
layer's fixtures set, whose executable is the leader fixture
([services/fixtures/leader/README.md](../fixtures/leader/README.md)), but for these: the `machine-*`
image profiles name `test.seraph.machine leader`, the same executable in an app of the machine
statement's trust; `job-leader` and `job-leader-sealed` name `test.seraph.hidden secret`;
`app-server` names `test.seraph.server server`; and `other-hidden` names an entry its app does not
hold, so its open is refused.

For each session sessiond makes three budget nodes with memmgr's `CREATE_SUB_NODE`, outside the
system reserve: the session's node under its own, capped at the profile's `memory_max`, and under it
the services node, capped at `services_share`, and the jobs node, capped at the rest
(`sessiond_config::launch::budget`). It then opens the session's vfsd endpoint and starts its view
service (below), and once the view is composed creates the leader on the session's tree creator, or
on the session creator when the session has none (§ the machine scope below), from the row of the
session's sets that names the profile's leader app (`CREATE_FROM_APP`, below). It is created
suspended, contained, charged to the jobs node, at priority 5 with a band ceiling of 5, with the
interface's queue as its death relay when an interface opened it, and from a private image of its
program when the profile sets `private_image` (`CREATE_PRIVATE_IMAGE`, which procmgr records on the
leader's tree, so every process of the session is loaded from a private image). It marks the leader
a job root with procmgr's `CONFIGURE_TREE` on the same session creator, with the no-opt-out mark
when the profile sets `debug_opt_out = no`, so procmgr refuses `DECLARE_NO_DEBUG` and
`DECLARE_NO_CORE` to every process of the session, and the unsealed mark when it sets
`unsealed = yes`, so a process of the session below its leader whose app entry's seal carries
`runs-unsealed` may create agents (`CREATE_UNSEALED`), and keeps the job root the commit returns in
the session; a leader the mark refuses is destroyed and the open refused. The interface then hands
over the leader's three pipes, which sessiond installs with procmgr's `CONFIGURE_PIPE`, and asks
sessiond to start the session: sessiond starts the leader, whose view was installed at its create. A
session started at boot is started at once. The wire exchange is
[docs/ipc-interface.md](docs/ipc-interface.md)'s.

Each session has a vfsd endpoint of its own, which sessiond opens on vfsd's session minter, its
`vfsd.sessions` seed, once its budget nodes are made
([services/vfsd/docs/vfs-ipc-interface.md](../vfsd/docs/vfs-ipc-interface.md) § Session minter;
[docs/session-supervision.md](../../docs/session-supervision.md) § Per-session endpoints). sessiond
creates the endpoint and keeps its original, derives from it a `SEND|GRANT` parent it keeps, and
hands vfsd the receive side, a `SEND|GRANT` derived from the parent, and a charge-only handle to the
session's services node, to which vfsd charges the session's record (`OPEN_SESSION`). It then has
vfsd mint the session's root of its tree at `/` on the endpoint (`PATH_ROOT`), which the view
service takes as its namespace root and no leader receives. For a profile whose `administration` is
`machine` it has vfsd mint, the same way, a root of `/data/machine/crash` at
`LOOKUP|READDIR|STAT|READ`, the crash-read capability, gives a copy of it to the view service before
`INIT` as the named capability `crashd.read`, and deletes its own; a launch grants it an entry only
under a grant that names it ([services/viewd/docs/launch.md](../viewd/docs/launch.md) § Named
capabilities), and a root vfsd refuses is logged and the session opens without it
([docs/configuration.md](docs/configuration.md) § Image profiles).
For a profile that uses owner storage it
also has vfsd mint the root of the profile's owner's directory under `/data/owners` on the endpoint
(`OWNER_ROOT`), which vfsd makes on the owner's first session; sessiond holds that root, which marks
the session as one that holds owner storage, and gives it to no process. For each space granted to
the profile of such a session, it also has vfsd mint the root of the space owner's directory on the
endpoint (`OWNER_ROOT`) at the grant's rights, `LOOKUP|READDIR|STAT|READ` for a grant of `:read` and
every right otherwise; it gives a copy of each root to the session's view service before `INIT`,
deletes its own, and each root ends with the session's vfsd session. A root vfsd refuses is logged
and the session opens without that space; a session of a profile with `persist = none` holds no
space, and spaces are fixed when a session opens ([docs/configuration.md](docs/configuration.md) §
Spaces). vfsd's `NO_MOUNT` there refuses the open `OWNERS_ABSENT`, as does a loss of the mount that
sessiond reads after the root is minted and before the session's entry holds it, since the loss's
hangup may have passed the entry. On `NO_MOUNT` sessiond reads vfsd's state of the mount at once:
when it shows the mount gone or a loss since, a boot start refused so is held for the mount's
return, its restart not charged; when it shows the mount there, as while its driver restarts, the
end is charged to the profile's restarts. Every capability vfsd mints for the session descends from
the parent, so the revoke of the parent at the session's end kills each of them wherever it went.
sessiond opens no session that uses owner
storage, as every profile but one with `persist = none` does, while no mount is at `/data/owners`:
it watches the mount on a Notification of its own (`WATCH_OWNERS`), reads vfsd's state of it
(`OWNERS_STATE`) at start and at each notice, opens the interface's recovery console in place of
such an open, or refuses it `OWNERS_ABSENT` when image policy names the interface none, and holds
such a boot start until vfsd reports the mount there again. When vfsd reports the mount lost,
sessiond hangs up every session that holds owner storage: it posts `HANGUP_CODE` to the leader
through procmgr's `INTERRUPT`, and ends the session once its profile's `hangup_grace` has passed.
A boot profile's session ended so, or ended while no mount is there, is not charged to its
restarts: its restart waits for the mount's return, and sessiond logs `profile <name> restarts once
/data/owners is mounted again, uncharged (<n> restarts left)`.

Where image policy admits provisioning statements (its `machine-config` line,
[docs/configuration.md](docs/configuration.md) § Image policy), each session whose profile's
`trust` rule names the machine scope (§ Image profiles of that document) first opens
the statement under `/data/machine/config` with procmgr's `OPEN_INDEX`, naming the pins the line
admits and, under `admit local`, the machine's local root, and builds the session's
process tree's anchor set from its machine trust directory with `TRUST_EXTEND`, charged to the
session's node (`src/trust.rs`); the tree creator its reply carries is the creator of the session's
view service and leader, and sessiond releases it at the session's end. It holds the statement open
until the view service answers `INIT`, at most `INDEX_HANDLES_PER_PROCESS` (2) opens at once, a
third waiting for one to close. It refuses a statement whose index's `sequence` is below the floor
it records or below the mark, the highest `sequence` a session of this boot was started on, which
the open raises ([docs/signing.md](../../docs/signing.md) § Scopes, The statement's `sequence`). A
session whose rule excludes the machine scope opens no statement. A refused statement or
`TRUST_EXTEND` is logged, and the session runs on the session creator with the image's sets alone
([docs/session-supervision.md](../../docs/session-supervision.md) § The machine scope).

Where image policy admits provisioning statements, sessiond also reads the statement's machine
profiles, `profiles/<name>.profile`, through its configuration reader, the service-role binary
`/system/services/sessiond-reader` (`reader/`;
[docs/session-supervision.md](../../docs/session-supervision.md) § The configuration reader). The
read runs on a thread of its own at boot, after the image's boot profiles start, and not at all
under the services layer's `HOLD_ARG`, where `READ_STATEMENT` makes it; one reader runs at a time
(`src/statement.rs`). sessiond creates the reader on the session creator, suspended and contained,
in a budget node of `READER_PAGES_MAX` (1024) pages under its own, with a buffer of
`record::BUFFER_SIZE` (25 pages) charged to that node. The reader's named rounds give it a copy of
the index handle sessiond opened (`READER_INDEX_NAME`; `src/trust.rs` refuses an index below the
sequence floor or the mark) and the buffer's capability with map and write rights
(`READER_RECORDS_NAME`). It reads the index and each file under `profiles/` with the suffix
`.profile`, in index order, decodes each as an image profile's file is decoded, writes it as a
fixed-form record, does the same for the statement's `spaces.conf` when the index names it, one
record a space, and exits 0 once the header is written. A crash, another exit code,
`READER_DEADLINE_MS` (10000) past (§ A held disk), or a stop by oomd (the reader is a stop
candidate at the job rank, listed first, under a key that names that one run,
`sessiond_table::reader_key`) destroys the reader and refuses the statement, logged. Only after the
reader's exit of 0 does sessiond revoke every capability derived from its allocation, to the
revoke's end, map the buffer read-only, copy it once into its own memory and decode the records
under the parser rule (`record::decode`), so no writer lives at decode. It then judges each machine
profile as an image profile is judged and within image policy's ceiling
([docs/configuration.md](docs/configuration.md) § Machine profiles). The first accepted read of a
sessiond's start applies the machine profiles: it enters their restarts in the tables, makes their
endpoints, records the statement as loaded and its machine trust, writes the statement's `sequence`
as the floor when it is above it, and starts each boot profile among them; a later read judges and
replies and applies nothing. The floor is [docs/owner-registry.md](docs/owner-registry.md) § The
sequence record's.

Each session has a view service of its own ([services/viewd/README.md](../viewd/README.md);
[docs/session-supervision.md](../../docs/session-supervision.md) § A session's services), which
sessiond creates on the session's tree creator, or on the session creator for a session without the
machine scope, once the session's vfsd root is minted, contained, in the session's services node and
from `/system/services/viewd` (`src/view.rs`). sessiond creates its four endpoints, the request
endpoint, the namespace endpoint, the tmpfs endpoint and the apps endpoint, and keeps their
originals; gives it a copy of each at receive, send and grant rights, and a copy of its
`devmgr.phase` SEND when it holds one (§ A held disk), by name in named rounds of at most
`MSG_CAP_SLOTS_MAX` (4) capabilities each, the last marked `DONE`;
installs the session's vfsd root as its namespace root; and starts it. The rounds are served on an
endpoint of its own, the view round endpoint, by a thread of its own, since the opening thread holds
its caller's reply and a receive of its own would release that caller. Before it sends `INIT`,
sessiond makes the session-scratch node under the jobs node, with a max of
`sessiond_config::launch::scratch_quota` of the jobs node's (`src/scratch.rs`), which it releases
with the session's other nodes. The opening thread first hands the view service a copy of the
floor's capabilities it holds (`timed`), then of each test seed the profile's `seeds` names, and
then the session's log read capability `logd.read` (§ Session log endpoints), and, for a profile
whose `administration` is `machine`, the crash-read capability `crashd.read` (above), each under its
name, in `NAMED_CAPS` requests, which its launches grant ([viewd Launch
Views](../viewd/docs/launch.md#named-capabilities) § Named capabilities), and a copy of each space
root (above) in `SPACES` requests (`src/view.rs`), then sends `INIT`, with the profile's sets and
view flags, charge-only handles of the session-scratch node and the jobs node, and a copy of the
owner root, or, for a profile with `persist = none`, no owner root and `VIEW_OWNER_IN_MEMORY`, and,
when the session holds the machine scope, `VIEW_MACHINE_SET` with a copy of the statement's
verified-index handle, and with the grants ceiling's digest
`VIEW_MACHINE_GRANTS`, its calls together bounded by `INIT_TIMEOUT_MS` from the view service's
start: the root its answer carries is the leader's namespace root, and a SEND with Grant on the
request endpoint, badged as a resolver (`LEADER_RESOLVER_BADGE`, carrying `RESOLVER_RIGHT_JOBS`), is
the leader's `viewd.resolver`. A view service not made or not answering refuses the open
`CREATE_FAILED`, and is destroyed. sessiond observes it under the session's bootstrap identity,
which no session key is, so its death queue tells its end from the leader's; its end hangs up the
session.

The leader is created once the view is composed, from the view's own answer. sessiond sends the view
service `RESOLVE_APP` with the profile's identifier and entry on the resolver, bounded by
`RESOLVE_TIMEOUT_MS`; the answer is the app block of the row of the session's sets that names the
app, with its store directory and, for an interpreted entry, its interpreter's, which go to the
create alone, since procmgr checks what it reads of them. sessiond creates the leader from it with
`CREATE_FROM_APP` on the session's tree creator or the session creator, whose rights take a hidden
entry (`HIDDEN_ENTRY`), with no argv, since procmgr records its entry on it (`QUERY_IDENTITY`) and
an interpreted entry's create carries four caps without one, and at once installs its view: it mints
a view installer over the leader (`MINT_VIEW_INSTALLER`), installs the view's root, the app's tree
the view serves as `/apps/<identifier>` as its bundle, walked to on that root within
`RESOLVE_TIMEOUT_MS`, and its granted table (`INSTALL_VIEW`, below), commits the view and deletes
the installer. A leader not resolved, not made or whose view is not installed refuses the open
`CREATE_FAILED`, and no leader is left.

Once the leader is made, sessiond mints a view installer over it on its session creator
(`MINT_VIEW_INSTALLER`) and hands it to the view service (`ADOPT_LEADER`), bounded by
`ADOPT_TIMEOUT_MS`, which installs the view of each child the leader's jobs launch (`LAUNCH_VIEW`,
[viewd Launch Views](../viewd/docs/launch.md)); a session whose view service does not adopt it ends.
The request names the session's instance, the profile's name, which keys the containers of the
session's apps, and always carries a copy of the leader's launcher handle that sessiond narrows to
`LAUNCHER_RIGHT_QUERY` alone (procmgr's `NARROW`), on which the view service reads procmgr's record
of the leader's app to serve its own storage ([viewd IPC Interface](../viewd/docs/ipc-interface.md)
§ Label 6). The leader's own view stays sessiond's install, since the leader is created before the
view service holds an installer.

The leader's granted table holds, in order, sessiond's named entries (`timed`'s endpoint under
`process_abi::TIMED_NAME` when sessiond holds it, and under the services layer's `HOLD_ARG` a
Notification and an `EventQueue`), the session's resolver (`viewd_labels::RESOLVER_NAME`) and a copy
of each capability the session holds on a server-session endpoint (§ Server endpoints), each a copy
derived from sessiond's original, at most `process_abi::GRANTED_MAX` (16) in all. A profile's
`endpoints` and `uses` together are at most `LEADER_GRANTS_MAX` (12), the table less the
`LEADER_GRANTS_RESERVED` (4) that sessiond's own entries and the resolver take, which the load
refuses past, and `src/named.rs` asserts that those entries fit the reserve. The leader holds no
creator endpoint after its create.

A session ends when its leader ends, when its interface ends, when a stop-authority holder stops it,
or when pwrmgr ends every session before a power-off or reset (`END_SESSIONS`, through its
`sessiond.shutdown` seed, within `SHUTDOWN_GRACE_CEILING_MS`): from then on sessiond opens and
restarts no session, until pwrmgr finds the power-off or reset did not take effect
(`RESUME_SESSIONS`). The shutdown step posts `TERMINATE_CODE` to each started leader through
procmgr's `INTERRUPT`, which destroys a leader that takes no upcall, waits for the sessions to end
up to the longest shutdown grace of their profiles from the step's start (`hangup_grace`, clamped to
image policy's `shutdown_grace_max` and to the ceiling less `SHUTDOWN_DESTROY_MARGIN_MS`, the time
kept for the destroys and the answer), and then ends every session left. sessiond observes the
leader's end through procmgr's `OBSERVE`, which posts it to a death queue with the session's key as
the correlator, and no stop or continue of the leader, since the request asks for none. It observes
the interface's end through the end queue the interface registered on itself with procmgr and handed
sessiond the receive right of. At the end it destroys the leader, which procmgr does with every
process below it and then posts the leader's end to the relay, destroys the view service and ends
its four endpoints' originals, releases the session-scratch node, ends the parent of the session's
vfsd capabilities (§ Ends), and releases the session's nodes. The end thread then tells vfsd of
the session's end (`END_SESSION`), which can wait on the session's open files, and deletes the
endpoint's original, so no other thread waits on vfsd at a session's end. sessiond's own death ends
every session, since svcmgr creates it contained.

sessiond is the stop source of the program class
([docs/session-supervision.md](../../docs/session-supervision.md) § Stop Sources). Through the
stop-kind SEND svcmgr hands a stop-authority holder, on sessiond's stop endpoint, it lists each
started session, ranked `rank_session(r)` (`2^32 + r`), with its node's subtree pages, and each job
a session's leader started, ranked `rank_job(r)` (`r`), under the key and with the pages procmgr's
`LIST_JOBS` reports on the session's job root, `r` being the rank image policy gives the session's
profile (0 when it gives none). It stops a session by destroying its leader, an end charged to a
boot profile's restarts as any other is, and a
job with `DESTROY_JOB` on the job root of the session whose listing gave its key. It opens no
session while memmgr's pressure level reads `CRITICAL`: a session opened then would be a fresh
candidate oomd stops before any service, so an interface that reopened its stopped session would
undo the stop.

Four service threads (§ Service threads) wait on one wait set over the service endpoint, the death
queues, the owners Notification and each interface's end queue, each bounded by the earliest armed
hangup deadline, and each sends its reply before it waits again. The end thread receives on the
queue of sessions whose vfsd end is owed, which holds one entry for each session vfsd holds open at
most (`vfsd_labels::MAX_SESSIONS`); the log end thread on the queue of sessions whose logd end is
owed, of `log_labels::LOG_SESSIONS_MAX` entries, and the log restart thread on logd's end queue (§
Session log endpoints). The view round thread is the view round endpoint's one receiver, and answers
each view service's round at once from the rounds the opening threads owe. The resolve thread is the
resolve endpoint's one receiver, and answers each client's `RESOLVE_ENDPOINT` (§ Server endpoints).
The main thread is the stop thread, the stop endpoint's one receiver, and the shutdown thread is the
shutdown endpoint's one receiver (§ Service threads). The reaper's thread ends what the others left
of a capability others derive from (§ Ends). A boot thread starts the boot profiles and
then their restarts as each falls due, and each start that waits for a profile it requires once that
profile's session has started. The session table grows on demand, by storage made outside its lock,
with at most `SESSIONS_PER_BADGE` sessions an operator badge, `CONSOLE_RESERVE` slots kept for the
local console and one slot kept for each restarting profile without a live session; the interface
table holds `INTERFACE_MAX`, at most `INTERFACES_PER_BADGE` of a badge's, with `CONSOLE_INTERFACES`
kept for the local console (docs/limits.md). No thread holds the tables' lock across a call, and the
stop thread takes no other lock but the configuration reader's, which the read holds only to set or
clear the running reader, and the reaper's, held across no call and no heap allocation, and calls
only procmgr and memmgr, so a request on the service endpoint, however slow, delays a stop by at
most one section under each lock. Each session's entry keeps its
capabilities for the session's life, so sessiond holds its CSpace above a low-water mark of free
slots (`src/headroom.rs`, docs/limits.md) and makes no session, and no resolved parent of one, whose
top-up memmgr refuses. The list and stop paths allocate nothing, and the stack they use is touched
at start, so sessiond answers oomd while memory is critical. `src/main.rs` states these rules in
full.

Each profile sessiond takes is given its owner, derived from the pin of the root that verified the
profile's file and the profile's name
([docs/filesystem-layout.md](../../docs/filesystem-layout.md) § Owners), and sessiond logs it, the
owners of several profiles to a line (`image profile owners: <profile>=<owner>, ...`, each line
within logd's 256-byte line), so a service of many profiles spends few of the entries logd keeps of
one sender on them. At
start it reads the owner registry, which the `owners/` crate decodes, and logs each damaged record;
an absent registry is one with no owner. When it applies a provisioning statement it finds or makes
the owner of each machine profile and each space in the registry (`src/machine.rs`,
`src/spaces.rs`). The registry's format and rules are
[docs/owner-registry.md](docs/owner-registry.md)'s.

---

## Service threads

Any holder of an operator SEND may send as many requests as it has threads, and a request may wait
on another process for as long as that process takes. So sessiond counts what such a holder takes
against the badge its requests carry, whatever nonces it registered: its interfaces, their sessions,
and the requests of its own sessiond serves at once. svcmgr publishes a name over one badge, so
every holder of one name shares one count, and the holders of two names never do.

- **Counted requests.** `OPEN_SESSION`, `SESSION_STDIO`, `START_SESSION` and
  `READ_STATEMENT` each may wait on procmgr, memmgr, vfsd, logd, a filesystem driver or a view
  service. Each holds one of `IN_FLIGHT` (2) places while it is served, one place a badge, and one
  of the two is kept for a badge with the console right. A request that finds no place is answered
  `BUSY` at once, with its capabilities, and its interface sends it again
  (`ipc::procmgr_busy::call`).
- **The rest.** `REGISTER_INTERFACE` and `HOLD_ROOTS` call no other process, so they are not
  counted. Under `HOLD_ARG` a registration under `HOLD_NONCE` holds its thread, a hook no other
  image has.
- **What is left.** Counted requests hold two of the four service threads at most, however many are
  sent. Of the other two, one may sit in the power-off call of a profile whose `on_exit` is
  `shutdown`, and one takes the deaths and ends.
- **The shutdown.** Nothing bounds the threads a holder of an operator SEND calls from, and a
  request on the service endpoint waits for one answer for each that called before it. So
  `END_SESSIONS` and `RESUME_SESSIONS` come on the shutdown endpoint, on which no operator SEND
  exists, and the shutdown thread, its one receiver, serves them. From its receive to its reply that
  thread waits on nothing a service thread holds across a call to another process: it takes the
  tables' lock, the reaper's and the log sender's queue lock alone, which no thread holds across a
  call, and never the owners' lock, which a service thread holds across `OWNERS_STATE` to vfsd, nor
  the death set's or the configuration reader's. It calls only procmgr and memmgr, which never call
  sessiond, and waits for the sessions' ends only up to their grace, and for the log sender only
  `SHUTDOWN_LOG_MS`. When every service thread is held, none takes the ends of the sessions'
  leaders; the step then waits its whole grace and ends each session itself. `RESUME_SESSIONS` waits
  for an `END_SESSIONS` in hand, which pwrmgr sends first and gives up after
  `SHUTDOWN_GRACE_CEILING_MS`.
- **A revoked end queue.** An interface can revoke the end queue it registered, which the kernel
  then leaves in the wait set, ready while the interface posts to it. A service thread it wakes
  finds no interface for it, or a later interface of the slot whose queue is empty, and replaces the
  wait set by one without it (`DeathSet::drop_strays`), trying again after `STRAY_RETRY_MS` when
  memory is short; a replacement that finds a registered queue revoked ends that interface, as the
  queue's post would.
- **Logging.** sessiond starts its log sender first, so none of its threads waits on logd to log a
  line. A session's making logs the steps it has done, under the session's slot: its vfsd endpoint,
  its log endpoint, its view service, its leader made, and its leader observed and adopted. Its
  calls to memmgr, procmgr, vfsd and logd carry no timeout, so when one never returns the making
  stops with no line of the next step, in one of the calls that lead to it; its calls to the view
  service are bounded (§ A held disk). `END_SESSIONS` gives the sender `SHUTDOWN_LOG_MS` to send
  what it holds before it answers.
- **Receive failures.** Every thread that receives, on the wait set or on an endpoint, takes a
  failed receive through `ipc::recv_guard::RecvGuard`, which logs it, backs off, and ends sessiond
  when the failures persist
  ([docs/ipc-design.md](../../docs/ipc-design.md) § Receive-Failure Policy).

---

## A held disk

While the device phase of a system sleep lasts, no filesystem driver answers what needs its disk
([docs/power-management.md](../../docs/power-management.md#what-a-client-sees) § What a client
sees). sessiond's bounds on what such a driver can hold, the files it reads and writes itself
(`STATE_TIMEOUT_MS`), the configuration reader's run (`READER_DEADLINE_MS`), a session's view
service (`INIT_TIMEOUT_MS`, `RESOLVE_TIMEOUT_MS`, `ADOPT_TIMEOUT_MS`) and procmgr's `BUSY`
(`PROCMGR_BUSY_WAIT_MS`), count only time without such a phase. When one passes, sessiond asks
devmgr on `devmgr.phase` whether a phase overlapped the wait, waits an open one out, and goes on
with the whole bound from its end; with no phase the bound stands (`src/sleeps.rs`,
[shared/held-disk](../../shared/held-disk/README.md)).

What is asked again is only what may be done twice: a read, a walk, a write of the same bytes over
the same file, a `RESOLVE_APP`. An `ADOPT_LEADER` is sent again with a new installer, and
`ALREADY_ADOPTED` then means that the first was carried out. A view service whose `INIT` was not
answered is destroyed and another is started, since the leader's root goes with the lost answer. The
reader runs on. A `PATH_ROOT` or an `OWNER_ROOT` vfsd refuses `BUSY`, to keep a thread free in the
phase, is sent again every 100 ms until vfsd admits it or still refuses it `ROOT_BUSY_WAIT_MS`
(30000) after it was first sent, counted as the bounds above, when the open fails (`src/vfsd.rs`):
only devmgr's word extends the wait, never vfsd's answer alone. The reader's round and its end are
watched during a phase too (`sessiond_table::waits`), so a stop or a crash of it ends its run at
once. No wait here keeps a phase open: pwrmgr asks sessiond for nothing during one, and a shutdown
has a thread of its own.

---

## Ends

A session's processes, its view service and the servers they reach derive what they like from the
capabilities sessiond gives them, so how long a revoke takes that ends all of it is their choice
([docs/threat-model.md](../../docs/threat-model.md) § IPC Handlers). sessiond makes no such revoke
to its end on a thread that answers a request, a stop or a shutdown, opens or restarts sessions, or
calls vfsd or logd. It ends through `src/ends.rs` each original and each parent others derive from:
the parents of a session's vfsd, log and server endpoints, its resolvers, its view service's
endpoints, the originals and spares of a server profile, and the SEND of each named round. The
thread that ends one makes one `SYS_CAP_REVOKE`, whose cover the kernel bounds
([core/kernel/docs/syscalls.md](../../core/kernel/docs/syscalls.md) § `SYS_CAP_REVOKE`), and
deletes the capability when that left nothing below it. Otherwise it leaves the rest to the
reaper's thread ([`shared/cap-reaper`](../../shared/cap-reaper/README.md)), which gives each
unfinished end one such call in turn. Room for each end is promised before its capability is made,
so an end allocates nothing. The configuration reader's buffer is not ended so: no copy of it may be
left when sessiond maps it, and the thread of the read, which serves nobody, makes that revoke to
its end.

What an end leaves to the reaper lives until its turn. A process that kept a capability of an ended
session or a renewed endpoint so may still use it for that time, and its calls fail once the reaper
reaches it, or earlier where the server has been told of the end. No session opened and no endpoint
resolved after the end is given a capability of it: a renewal and a close take the original out of
the profile's table first, and a resolved parent is kept with the original it was made from.

---

## Session log endpoints

Each session has a log endpoint of its own, on which logd serves its processes' lines as lines of
the session's origin: its class, interactive for a session an interface opened and server for a
boot session, its owner and its profile name
([services/logd/docs/sinks.md](../logd/docs/sinks.md) § Session origin). sessiond opens it on logd's
session minter, its `logd.sessions` seed, once the session's budget nodes are made and before its
view service and leader are created (`OPEN_SESSION`,
[services/logd/docs/ipc-interface.md](../logd/docs/ipc-interface.md) § Session minter): it creates
the endpoint and keeps its original, derives from it a `SEND|GRANT` parent it keeps, and hands logd
the receive side alone. A refused open fails the session's open (`CREATE_FAILED`), logd's code
logged. The open carries the session's read scope, which sessiond resolves from the profile's
`log_scope`: its own owner, the system's origin, every entry, or the owners of the profiles
`sessions` names, which it reads from the profiles it has loaded and logs a name it holds none of
([services/sessiond/docs/configuration.md](docs/configuration.md) § Image profiles). sessiond
derives from the parent a `SEND|GRANT` badged `log_labels::READER_BADGE` and hands it the view
service before `INIT` as the named capability `logd.read`, and
logd answers the session's reads on it through that scope
([services/logd/docs/ipc-interface.md](../logd/docs/ipc-interface.md) § Session readers); it
descends from the parent, so the parent's revoke at the session's end ends it. For the view service
and the leader, before
each starts, it gives procmgr a SEND derived from the parent as their log source
(`CONFIGURE_TREE`'s `TREE_LOG_SOURCE`,
[services/procmgr/docs/ipc-interface.md](../procmgr/docs/ipc-interface.md) § Label 51), the view
service's of the session-service kind and the leader's a client's, so every process of the session
logs to the session's endpoint under its own badge; the configuration reader, which no session
owns, logs as the system. A session's lines thus carry an origin its processes cannot forge, and
no name a system service registered.

At a session's end, on whichever thread ends it, sessiond ends the parent, and with it every
process's capability on the endpoint (§ Ends), and posts the original to its end queue, with no call
and no lock but the reaper's, held across no syscall and no heap allocation. The log end thread
receives it, sends `END_SESSION` on the original under the minter's end badge, which logd answers
after every line queued before it, and deletes the original. sessiond keeps each session it opened
on logd, ending ones included, until logd answers its end.

logd's end does not end the sessions' endpoints, which sessiond holds. logd's first
`RESET_SESSIONS`, at sessiond's start, replies a receive copy of logd's end queue, to which
procmgr posts once when logd ends. The log restart thread waits on it, and on its post sends
`RESET_SESSIONS` to the next logd until one answers, keeps the new end queue, and opens every
session it keeps again, each with its read scope, logging how many of them the next logd took
(`logd ended: <opened> of <kept> sessions opened again`), while it holds the sessions' lock, so no
open or end of a session passes it. The lines the session's processes sent while no logd ran wait
on the endpoint and are served by the next logd. The session whose `END_SESSION` is in flight is
the exception, and is not counted in `<kept>`: whether the logd that ended took that
`END_SESSION` is not known, and a next logd that opened the session after it had would keep it
with nothing to end it. The restart thread opens it on no next logd and answers its
`END_SESSION` itself, receiving on the endpoint and dropping the lines queued before it that the
logd that ended had not received. A session the next logd refuses is logged and kept unserved
until a later logd takes it: its processes' lines wait out their senders' bounds unserved, and its
end sends no `END_SESSION`.

---

## Server endpoints

A server profile declares the endpoints its sessions serve in `endpoints`, each with the rights a
client's badge on it may carry, and a profile names each endpoint its sessions are clients of in
`uses`, with the rights their badges carry, within the declared ones
([docs/configuration.md](docs/configuration.md)). An endpoint serves only sessions of its server's
own owner; image policy's `clients.<profile>` admits the profiles it names, of other owners, as
clients of `<profile>`'s endpoints, and so does the server profile's own `clients` list, in the
image's profile or a provisioning statement's machine profile: the set of profiles refuses, logged,
a profile one of whose uses no taken server admitting it declares
([docs/session-supervision.md](../../docs/session-supervision.md) § Per-session endpoints).

At start sessiond creates each endpoint a taken profile declares and holds its original for the
profile, across the profile's sessions and their restarts. When it opens a session, before the
leader starts, it derives for the session's entry a receive-only parent on each endpoint the profile
declares, and a `SEND|GRANT` parent on each endpoint the profile uses, badged with the client kind,
the rights the `uses` entry names and an identity sessiond draws for that session and endpoint
(`ipc::badge`). The leader receives a copy of each in its granted table, after sessiond's entries
and its resolver: the receive side under `:<endpoint>`, the SEND under `<profile>:<endpoint>`
(`src/endpoints.rs`). An identity is a keyed permutation of a counter over 48 bits
(`sessiond_table::identity`), whose key sessiond draws from the kernel's random source at start: no
identity repeats within an instance, none is 0, and two servers cannot link the identities of one
client without the key. When the key cannot be drawn sessiond makes no endpoint and logs it, and a
parent it cannot derive is logged and left out of the granted table. A profile's `endpoints` and
`uses` together are at most `sessiond_config::endpoints::LEADER_GRANTS_MAX` (12), the granted
table's `GRANTED_MAX` (16) less `LEADER_GRANTS_RESERVED` (4), which the load of the profile refuses
past.

At a session's end sessiond ends each parent its entry holds (§ Ends), which removes the leader's
copy and every capability derived from it, wherever it went: a copy of a client's SEND that the
client gave its server dies with the client's session. When a server profile will not start again,
its restarts spent, or its session ended or its due or held start dropped once the shutdown step has
begun, sessiond closes the profile: it marks it closed, then ends the originals, and with them every
client's SEND, and gives no session opened after a capability on them; a client's parent derived
while the close runs is ended by the thread that derived it once it finds the mark. A client opened
before the close whose copy of that SEND cannot be derived receives the rest of its granted table
without it.

A server's restart keeps the originals, so its clients' SENDs reach its next session, when its
profile's `endpoint_restart` is `keep`, the default. When it is `revoke`, each end of the server's
session that a restart follows renews the profile's endpoints: sessiond replaces each original by
its spare, an endpoint it made while it made the profile's session, then ends the old one (§ Ends),
so every SEND a client held fails closed and the stop thread, which may run the renewal, creates
nothing, and the next session receives its receive sides from the new originals. A client session of
such an endpoint holds no SEND on it at its open: the leader's granted table carries, under
`<profile>:<endpoint>`, a resolver, a SEND on sessiond's resolve endpoint badged with the session's
bootstrap identity and the `uses` entry's index, on which `RESOLVE_ENDPOINT` hands it a SEND on the
current original, with an identity drawn for the session after the server's last restart, made anew
when the original is another than the one the entry's parent was made from (`src/resolve.rs`;
[docs/ipc-interface.md](docs/ipc-interface.md) § Label 13). The resolver and the SEND it hands out
are revoked at the client's end.

A server session's view holds only what its leader's entry asks and its grants give: sessiond's
`INIT` of its view service carries `viewd_labels::VIEW_SERVER`, under which the view service
composes the leader's entry before the leader runs and withholds each ask the grants leave to
consent ([services/viewd/docs/view.md](../viewd/docs/view.md)).

---

## Source Layout

```
sessiond/
├── Cargo.toml
├── README.md
├── config/                # The decoders of the image's inputs and the records (host-tested)
│   ├── Cargo.toml
│   ├── fuzz/
│   │   ├── sessiond-config/seeds/   # The fuzz target's checked-in inputs
│   │   └── sessiond-records/seeds/  # The records target's checked-in inputs
│   └── src/
│       ├── lib.rs         # FILE_MAX, Error, the formats' alphabet
│       ├── value.rs       # The value forms: name, list, decimal, size, time, yes or no
│       ├── profile.rs     # The profile decoder: Profile, its line step and its end check
│       ├── policy.rs      # Image policy decoder: check_profile, grace, machine-config, ceiling
│       ├── grants.rs      # The grants decoder of grants files and the ceiling: Grants, a line step
│       ├── endpoints.rs   # The endpoints and uses fields: rights, declared and used entries
│       ├── set.rs         # The rules over the set of profiles, the boot profiles' start order
│       ├── launch.rs      # A session's budget nodes and its leader's create options
│       ├── record.rs      # The fixed-form records of machine profiles and spaces
│       ├── spaces.rs      # The spaces decoder: the image's and a statement's spaces file
│       └── property/      # The decoders' properties (test, kani and fuzzing builds only)
│           ├── mod.rs     # The decoders' property
│           └── records.rs # The records codec's property, sessiond_records_holds
├── docs/
│   ├── configuration.md   # The formats of image profiles, image policy, image grants and spaces
│   ├── ipc-interface.md   # The service and stop labels, the open sequence, the replies
│   └── owner-registry.md  # Owners' keys, the owner registry's format, its checksum, its rules
├── owners/                # Owner identifiers and the owner registry (host-tested, fuzzed, proved)
│   ├── Cargo.toml
│   ├── fuzz/
│   │   └── sessiond-owners/   # The fuzz target's checked-in inputs
│   └── src/
│       ├── lib.rs         # Owner identifiers, labels, keys, the record's encoder and decoder
│       ├── property.rs    # The property the fuzz target and the replay test drive
│       ├── registry.rs    # The registry's walk and its rules
│       └── sequence.rs    # The sequence record's format, the floor and the mark
├── reader/                # The configuration reader: a short-lived service-role process
│   ├── Cargo.toml
│   └── src/
│       └── main.rs        # The statement's profiles, read through the index handle, as records
├── src/
│   ├── main.rs            # Startup, the threads and their locks, the dispatch of each endpoint
│   ├── owners.rs          # The report of the profiles' owners and the owner registry at start
│   ├── calls.rs           # The calls to procmgr and memmgr, on the calling thread's IPC buffer
│   ├── deadline.rs        # The hangup deadlines and the service threads' wait bound
│   ├── endpoints.rs       # Server-session endpoints: their originals, each session's parents
│   ├── ends.rs            # The end of a capability others derive from: one revoke, then the reaper
│   ├── headroom.rs        # sessiond's CSpace held above its low-water mark of free slots
│   ├── logd.rs            # logd's session minter: each session's log endpoint, its end, restarts
│   ├── machine.rs         # The machine profiles: the records judged and their owners found or made
│   ├── named.rs           # Each leader's named entries; the view services' floor and test seeds
│   ├── spaces.rs          # The spaces: the image's file and the statement's records judged, owners
│   ├── profiles.rs        # The read of the profiles, image policy and grants at start
│   ├── resolve.rs         # The resolve thread: RESOLVE_ENDPOINT on revoke-shaped endpoints
│   ├── scratch.rs         # The session-scratch node under the jobs node, its charge handles
│   ├── service.rs         # The sessions' open, boot and restart paths, shutdown, deaths, owners
│   ├── state.rs           # The machine state: the registry and the sequence record
│   ├── statement.rs       # The configuration reader's run: its node, buffer, rounds and deadline
│   ├── stop.rs            # The list and stop paths of the stop thread, the reader as a candidate
│   ├── trust.rs           # The machine scope: the statement's open, TRUST_EXTEND, the bounds
│   ├── vfsd.rs            # The session minter: each session's endpoint and root, its end, owners
│   ├── sleeps.rs          # The bounds over a system sleep's device phase
│   └── view.rs            # Each session's view service: endpoints, round, INIT, RESOLVE_APP, end
└── table/                 # Slot tables, candidate keys, the paging of the list (host-tested)
    ├── Cargo.toml
    └── src/
        ├── lib.rs         # Candidate keys, bootstrap identities, the list's paging, session names
        ├── held.rs        # A session's parents on server-session endpoints, its named entries
        ├── identity.rs    # Clients' badge identities: a keyed permutation of a counter
        ├── slots/         # The growing slot table, with pins and retired entries
        ├── tables.rs      # The session and interface tables, quota, reserve, owners
        └── waits.rs       # The waits that go on over a system sleep's device phase
```

---

## Capabilities

| Slot | Cap |
|---|---|
| `caps[0]` | The service endpoint's RECV, which svcmgr delivers to the provider |
| `caps[1]` | `vfsd.sessions`, vfsd's session-minter SEND |
| `caps[2]` | `logd.sessions`, logd's session-minter `SEND\|GRANT` |
| `caps[3]` | `timed`, timed's service endpoint SEND, which sessiond gives each session's leader and view service under `process_abi::TIMED_NAME`; absent when svcmgr did not resolve it |
| `caps[4]` | `devmgr.phase`, a SEND on devmgr's registry that carries `PHASE_QUERY` alone, on which sessiond asks whether a system sleep holds the disks (§ A held disk), and of which it gives each view service a copy (`viewd_labels::PHASE_NAME`); absent when svcmgr did not resolve it, and a server is then given up at its bound |
| `caps[5]` | The session creator, a `SEND\|GRANT` on procmgr of the session-creator kind over sessiond's own process, which svcmgr serves after the seeds (`session_creator = yes`); sessiond creates every leader and view service on it, or on the session's tree creator `TRUST_EXTEND` on it mints |
| `caps[6]` | The stop endpoint's RECV, which svcmgr serves after the session creator (`stop_endpoint = yes`) |
| `caps[7]` | The shutdown endpoint's RECV, which svcmgr serves after the stop endpoint's, for the recipe's `sessiond.shutdown` entry |

In the usertest image, whose recipe (`tests/usertest/sessiond.svc`, `argv` `test-seeds`) seeds
sessiond the four test seeds of `sessiond_labels::TEST_SEEDS` (`pwrmgr.shutdown`, `pwrmgr.deny`,
`logd.query` and `logd.control`) after `devmgr.phase`, the table grows by four: the test seeds are
`caps[5]` to `caps[8]`, the session creator `caps[9]`, the stop endpoint `caps[10]` and the shutdown
endpoint `caps[11]`. A profile's `seeds` key hands the session's view service the test seeds it
names, by name, for its launches to grant, and the leader none; its `on_exit = shutdown` has
sessiond call pwrmgr `SHUTDOWN` with `pwrmgr.shutdown` when the leader exits
([configuration.md](docs/configuration.md) § Image profiles).

sessiond requests its slots at start (the eight above, twelve in the usertest image), opens every
session's vfsd endpoint on vfsd's minter and its log endpoint on logd's. It logs an error and exits
when an endpoint, a minter or the session creator is missing, when vfsd refuses the start of its
side of the minter (`RESET_SESSIONS`, `WATCH_OWNERS`), when logd refuses its `RESET_SESSIONS`, or
when its end queue for logd's sessions cannot be made. While init-logd answers `RESET_SESSIONS`,
before logd's handover (`SESSION_NOT_SERVED`), sessiond logs once that it waits and asks again
every 100 ms. A `RESET_SESSIONS` reply that carries no end queue is logged, and sessiond then
outlives no logd restart with its sessions' log endpoints served. It starts without `timed`'s
endpoint, logs a warning, and its sessions then have no wall clock.

memmgr's endpoint, procmgr's, the log endpoint and the namespace root come in through
`ProcessInfo`, so they are not part of the bootstrap round.

---

## Testing

`table/`'s host tests cover the slot tables, their generations and growth, the pins that hold a
retired entry until its last user is done (from many threads at once), the quotas of a badge over
its nonces, a nonce on another badge, the places of the requests in flight, the console's part of
each, the claim of a session hung up before its start and the restart reserve, the keys of sessions
and jobs, the paging of the candidate list, the session names, and a session's held capabilities on
server-session endpoints, the served ones first, and a resolved parent refused on an original it was
not made from, and the hangup deadlines armed, found and expired;
the restarts a server's close waits for; the identities of clients' badges, nonzero, never repeated
and none past 48 bits; and owner storage: vfsd's reports read as a loss or a return, the starts held
while it is absent, and the hangup's grace. `config/`'s host tests cover each key of a profile and
of image policy, its default and its refusals, the rules that span keys (a server's `clients` and
`endpoint_restart` among them), the boot profile an interface lists or a recovery line names, the
recovery console that uses owner storage, the clamp of the shutdown grace, each refusal of image
grants and the grant of an entry, the rules over the set of profiles (a `uses` entry served by no
admitting server among them) and the start order, the budget split and the leader's create options;
the crate is `no_std` with no allocation, its property is fuzzed by the `sessiond-config` target and
proved by the Kani harnesses of each module's `proofs`; the records codec of machine profiles
(`record.rs`) meets the parser rule with the property `sessiond_records_holds`
(`src/property/records.rs`), which reads each byte of a header and a record by the layout of
[docs/configuration.md](docs/configuration.md) § Machine profiles apart from the decoder, the replay
of the seeds under `config/fuzz/sessiond-records/seeds/` on every `cargo xtask test`, the
`sessiond-records` fuzz target (`xtask/fuzz/targets`) and the Kani harnesses of `record.rs`'s
`proofs` ([docs/testing.md](../../docs/testing.md#fuzzing) § Fuzzing, § Bounded verification).
xtask's host tests decode every profile and image policy the repository ships as sessiond does.
svctest's `sessiond_profiles` phase reads from sessiond's log that it refused the services layer's
four profiles validation refuses and started `required` at boot before `dependent`, which requires
it, that it found the owner registry the image holds (the build's, of four records and one damaged
record, in an image with the test statement, and none in any other), and that it found the owner of
`operator`, which svctest derives itself. svctest's `sessiond_operator` phase drives sessiond as an
interface, through its `sessiond.operator` seed, and as a stop-authority holder: the opens image
policy refuses, a boot server's session stopped, restarted after its backoff and, its one restart
spent, stopped for good, `dependent`'s restart waiting for the session of `required`, stopped before
it, to start again, the opt-out refused to a job of a `debug_opt_out = no` session, a text write
that succeeds on the leader and a job of a `private_image` session and is refused on an operator
session's, which also shows the private profile's rank in the stop list, each endpoint's gate
refusals, an open under an unregistered nonce, the stop endpoint answering while a registration is
held, 20 sessions at once, a session that runs the [`leader`](../fixtures/leader/README.md) fixture
as its leader, lists its job and has it stopped, then exits, a session stopped whole, a leader that
finds sessiond's two test capabilities and its resolver by name in its granted table, a session's
vfsd root that serves vfsd's tree, its owner root that serves its owner's directory, and its view,
whose root lists what the profile gives it and answers an entry it does not hold not found, and
whose two endpoints each refuse the other's requests, all dead, with a node reached through the
first, once the session has ended, a session of three sets whose view lists a shared command name
only under its qualified names and logs the clash and a second root, a session whose root lists no
`programs` and whose resolver answers `RESOLVE_APP`, a job that reaches its session's jobs-node max
and dies while the view service serves on, and a boot server's declared endpoint serving two clients
under badges of distinct identities, none to an operator session, revoked at a client's end and
closed at the server's last (§ Server endpoints). Its `sessiond_operator` phase also shows an
app-led server's endpoint kept across a stop of its session, its client's call answered with the
same identity, a client admitted by the server's own `clients`, and sessiond's refusals of a client
nothing admits, at load, and of a leader that names an entry its app does not hold. Its `oom_policy`
phase opens a session whose leader runs a job larger than the `stopsrc` fixture's, and checks that
oomd stops that job first, then `stopsrc`'s, then the session, then `memhog`
([services/svctest/README.md](../svctest/README.md)). Its unmount phases show sessiond, once
`/data/owners` is unmounted or torn down, hanging up a session opened before the unmount and
answering an open of the operator profile with the recovery console, its reply saying so, and
opening the operator profile again once the partition is mounted. They also show a boot server that
keeps owner storage restarted once the partition is mounted again, the restart lost with the mount
not charged to its limit. Its `sessiond_restart` phase kills sessiond and shows the next instance
holding none of the older sessions, starting the boot servers again, and answering a new client of a
server under a new identity. The `storage-roles` case's boot without the data partition shows the
terminal's session opened as the recovery console. `cargo xtask test terminal` drives the terminal's
session end to end, and the `shutdown` case's reboot and power-button boots show the shutdown step
([xtask/README.md](../../xtask/README.md)).

`owners/`'s host tests, the replay of its checked-in fuzz inputs, the fuzz target `sessiond-owners`
and its Kani proofs cover the owner registry's and the sequence record's formats and rules
([docs/owner-registry.md](docs/owner-registry.md) § Testing). svctest's `machine_config` phase
drives the configuration reader through `READ_STATEMENT`
([services/svctest/README.md](../svctest/README.md)).

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/ipc-interface.md](docs/ipc-interface.md) | The labels, the open sequence, the replies |
| [docs/configuration.md](docs/configuration.md) | The formats of image profiles, image policy and image grants, which `config/` decodes |
| [docs/owner-registry.md](docs/owner-registry.md) | Owners' keys, the owner registry's format and rules |
| [docs/filesystem-layout.md](../../docs/filesystem-layout.md) | § Owners: owners and their identifiers |
| [docs/session-supervision.md](../../docs/session-supervision.md) | Sessions, sessiond, attribution, stop sources |
| [services/vfsd/docs/vfs-ipc-interface.md](../vfsd/docs/vfs-ipc-interface.md) | § Session minter: `OPEN_SESSION`, `PATH_ROOT`, `END_SESSION`, the owners watch |
| [services/procmgr/docs/ipc-interface.md](../procmgr/docs/ipc-interface.md) | `CREATE_PROCESS`, `CREATE_FROM_APP`, `MINT_VIEW_INSTALLER`, `INSTALL_VIEW`, `CONFIGURE_PIPE`, `CONFIGURE_NAMESPACE`, `CONFIGURE_TREE`, `LIST_JOBS`, `DESTROY_JOB`, `REGISTER_END_QUEUE` |
| [services/viewd/docs/ipc-interface.md](../viewd/docs/ipc-interface.md) | `INIT`, `RESOLVE_APP` |
| [services/memmgr/docs/ipc-interface.md](../memmgr/docs/ipc-interface.md) | § Node Handles |
| [services/svcmgr/docs/service-definitions.md](../svcmgr/docs/service-definitions.md) | `provides`, `stop_source`, `stop_endpoint`, `reserve` |
| [services/oomd/docs/operation.md](../oomd/docs/operation.md) | The stop sources and the order oomd stops in |

---

## Summarized By

[Session Supervision](../../docs/session-supervision.md)
