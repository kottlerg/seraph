# Session Supervision

System-wide model of a session: the profile it is started from, the process that holds stop
authority over its programs, the services and endpoints made for it alone, how its memory is split
and attributed, how it ends, and how oomd finds and orders what it may stop.

---

## Scope

This document is authoritative for:

- What a session, its profile, its leader and its jobs are, and the interactive and server presets.
- sessiond: what it supervises, what it must meet to carry every session, the interfaces that are
  its clients and the profiles each may open, and the configuration reader.
- A session's services and the endpoints servers keep for it alone.
- How a session ends: its leader's end, a hangup, a stop, the shutdown step, and sessiond's death.
- What procmgr records and guarantees so that a supervisor stops a process together with every
  process it started, and that procmgr keeps no record of a session.
- How a session's memory is split between its services and its jobs, and attributed.
- Stop sources: how oomd learns of them and of their class, what each serves, the rank encoding,
  and the order in which oomd stops.

Elsewhere:

- Apps, grants, the asks and the server preset as an app meets it are
  [Application Model](application-model.md)'s.
- The session and launch views are [Namespace Model](namespace-model.md)'s, and the names they hold
  and owners are [Filesystem Layout](filesystem-layout.md)'s.
- Jobs, job ids and job control are [Process Lifecycle](process-lifecycle.md)'s.
- The supervision of services is [Supervision](supervision.md)'s.
- Each component's own mechanism (procmgr's and sessiond's labels and their wire format, the
  profile and image-policy grammar, svcmgr's recipe keys, memmgr's budget nodes, oomd's ladder) is
  specified in that component's documents once built. Accounts as owners, and the authority model
  of people, are [#152](https://github.com/kottlerg/seraph/issues/152)'s (v0.5.0).

---

## Implementation Status

§ Today states the system as built. Elsewhere, what the code builds today is stated as fact (the
procmgr mechanism of § procmgr Mechanism but the tree attributes of its last item other than the
job-root mark, the no-opt-out mark, the anchor set, the private-image attribute and the log
source, the machine
scope of § The machine scope, the attribution to a session's
nodes, the profiles and image policy sessiond reads, the sessions it starts as they name, each
session's view service, the stop sources, oomd's order, the test profile, the configuration
reader, machine profiles and their owners, and the reader as a stop candidate), and the parts below
state design intent, not yet implemented, each under the Issue that builds it; the PR that builds a
part removes its row.

| Part | Issue |
|---|---|
| Server sessions: an app or a hidden entry as a server's leader, revoke-and-re-resolve of its declared endpoints, the slots reserved for its restarts, and those restarts held uncharged while owners' storage is lost (§ Sessions, § sessiond, § Per-session endpoints, § Session end) | #2157 |
| An app sender's identity in its lines' origin (§ Per-session endpoints) | #2159 |
| Every leader an app (§ Sessions) | #2151 |
| The hangup on an interface's death, its grace and detach (§ Session end) | #1235 (v0.3.0) |
| Accounts as owners (§ Profiles and Interfaces) | #2170 (v0.5.0) |
| Desktop sessions (§ Profiles and Interfaces) | #1239 (v0.6.0) |

---

## Today

The system runs with image profiles and image policy, each image profile's owner derived and the
root of its directory under `/data/owners` held for each session that uses owner storage (every
profile but one with `persist = none`) by sessiond and its view service, and the terminal is the
only interface through which a person starts a program:

- sessiond reads the image profiles and image policy at start and starts each session as its profile
  names it ([services/sessiond/README.md](../services/sessiond/README.md)). The default image holds
  two profiles: `console`, which image policy binds to the console and whose leader is the entry
  `shell` of the base app `seraph.shell`, under the image set, and `recovery`, the console's
  recovery console, led by the same entry, with `persist = none` (§ Session end). The terminal opens
  a session of it through its `sessiond.console` seed, and sessiond creates the leader on its
  session-creator capability, or on the tree creator it mints for a session with the machine scope
  (§ The machine scope), contained and charged to the session's jobs node. The leader's root is its
  session's view (below). The terminal holds no process handle and no namespace; svcmgr supervises
  it (`restart = on_failure`), and when the leader ends it opens a new session
  ([services/terminal/README.md](../services/terminal/README.md)).
- Each session has a vfsd endpoint of its own, which sessiond opens on vfsd's session minter, and
  a program leader receives by name (`vfsd.root`) the session's root of vfsd's tree, minted on
  that endpoint, while an app leader receives none, its root being its view, installed at its
  create; sessiond holds the root of the profile's owner's directory under `/data/owners`, which
  vfsd makes on the owner's first session; the session's end revokes every capability vfsd minted
  for it (§ Per-session endpoints). Each session has a log endpoint of its own too, which sessiond
  opens on logd's session minter and from which procmgr mints the log capability of every process
  of the session, so logd gives each of their lines the session's origin; the session's end revokes
  every one of them. A profile with `persist = none` keeps its owner's storage in
  its view service's memory, and sessiond asks vfsd for no owner root for it; every other profile
  uses owner storage, so sessiond opens none of their sessions while no mount is at `/data/owners`,
  opening the interface's recovery console in their place when image policy names one, and the
  loss of that mount hangs up every session that holds owner storage (§ Session end).
- Each session has a view service, which sessiond creates in the session's services node before
  the leader and initialises with the session's vfsd root, its owner's root when the session uses
  owner storage (for a profile with `persist = none`, `VIEW_OWNER_IN_MEMORY` and no owner root),
  charge-only handles of the session-scratch node and the jobs node, the profile's sets and its view
  settings ([services/viewd/README.md](../services/viewd/README.md)). It composes the session view,
  `/apps`, `/commands`, `/files` and `/settings`, its in-memory `/temp`, `/runtime` and the leader's
  `/scratch`, `/volumes`, a read-only `/programs` for a leader that is a program, and a read-only
  `/system` when the profile sets `view_system`; sessiond installs the view's root as the leader's
  before the start, and the leader receives the view service's resolver by name (`viewd.resolver`),
  which carries the right to start jobs, to read and refuse the launches they refer to it, and to
  mint a volume placer, which places a root under `/volumes`. The view service's death hangs up its
  session (§ Session end).
- Where image policy admits provisioning statements, each session's process tree whose profile's
  `trust` rule names the machine scope is given the machine roots of the statement under
  `/data/machine/config/`, and its view service composes the machine set after the profile's sets
  (§ The machine scope).
- The shell launches each command in a job of the session it starts on its view service's
  resolver, through std `Command` with the job's badge, and holds the child's launcher handle
  ([programs/shell/README.md](../programs/shell/README.md)).
- An interface's death ends its sessions at once (§ Session end). pwrmgr's shutdown step posts
  the terminate code to every session's leader and waits up to the grace of its profile.
-  sessiond is the one stop source of the program class in the default image, and serves oomd's list
  and stop on its stop endpoint, apart from its service endpoint. oomd, the holder of svcmgr's stop
  authority, stops a session's job, then a whole session, before any service that opted in, when
  memory stays critical ([services/oomd/README.md](../services/oomd/README.md)). The `stopsrc` test
  fixture is a second source of the class, staged in the svctest boot ([service-modes §
  stopsrc](../services/fixtures/service-modes/README.md#stopsrc)).

---

## Sessions

A session is the set of processes started from one profile: its leader, every process the leader
starts, transitively, and the services sessiond starts for it (§ A session's services). The leader
is the session's first process, which sessiond creates as the profile names it: an app's entry
([Application Model](application-model.md) § Launching), or, until the base programs are apps
(#2151), a program by path. A job is a process the leader creates together with every process
created below it: each carries the job id the leader's create drew, and procmgr keeps the job whole
under that id after its first process exits ([Process Lifecycle](process-lifecycle.md) § Jobs and
Job Control).

There is one kind of session. What differs between sessions is their profile, and a profile is of
one of two presets:

- **Interactive.** A person meets the session at an interface: a service through which a person
  reaches the system and which asks sessiond to open the session (the terminal; later a seat's PTY,
  a remote login service, a graphical greeter). The interface hands over the leader's standard
  streams, and its jobs' asks beyond their ceilings are referred to the leader
  ([Application Model](application-model.md) § Grants). The console and desktop profiles are
  interactive.
- **Server.** No person and no interface: sessiond starts the session at boot, after the sessions
  it `requires`, and restarts it within the profile's limit. Its leader may be a hidden entry, its
  grants come from the image or a provisioning statement alone, and it serves the endpoints its
  profile declares (§ Per-session endpoints; [Application Model](application-model.md) § Server
  preset).

A session is a supervision unit, not a system-wide name. No kernel object and no procmgr record
represents it, no process can ask which session it belongs to, and no identifier of a session
confers authority. It exists as sessiond's record: its profile and owner, the leader's handle, its
budget nodes, the originals of the endpoints made for it, its services' handles, and the caps an
interface handed over. procmgr keeps attributes of the leader's process tree (§ procmgr Mechanism),
none of which names the session.

The coordination of a session's members (a foreground job, stopping and continuing a job,
interrupting it) is procmgr's job control: verbs on the handles procmgr issues for a process or a
job, held by whoever started it, with no POSIX name below the language runtimes ([Process
Lifecycle](process-lifecycle.md) § Jobs and Job Control). The stop, the continue, the interrupt and
the observation of a process, and the verbs on a job, are built. A member cannot leave its job, and
a handle reaches only the processes it names.

---

## Profiles

A profile is a signed statement of what a session runs: its leader, its sets and the scopes its
`trust` admits, its view settings, its memory (`memory_max` and `services_share`, § Attribution),
its restart limit and backoff, its grace before a hung-up or terminated session ends
(`hangup_grace`), the endpoints it serves and uses, whether it starts at boot, the sessions it
`requires`, whether its owner's storage persists (`persist`), and whether its processes may run
unsealed code or opt out of debug and core. The formats of image profiles and image policy, their
keys, values, defaults and refusals, are
[services/sessiond/docs/configuration.md](../services/sessiond/docs/configuration.md)'s, which is
the authority for them, on `shared/svc-grammar`'s line grammar; each field's meaning is sessiond's
([services/sessiond/README.md](../services/sessiond/README.md)).

- **Sources.** Image profiles live under `/system/config/profiles/`, signed with the image in the
  configuration role under the directory's signed index. Machine profiles come from a provisioning
  statement, through the configuration reader alone (§ The configuration reader). sessiond refuses
  an image profile signed in any other role.
- **Image policy**, `/system/config/sessiond/policy.conf`, read alone and signed with the image in
  the configuration role, binds each interface to the profiles it may open (`interface.<id>` lines),
  names each interface's recovery console (`recovery.<id>` lines, § Session end), gives each
  profile its rank `r` (§ Stop Sources), clamps the shutdown grace
  (`shutdown_grace_max`), and sets the ceiling of what a provisioning statement may configure, or
  refuses every statement (`refuse`).
- **Validation at load.** sessiond refuses a profile that starts at boot and that image policy binds
  to an interface or names a recovery console, a recovery console that uses owner storage, one with
  a restart limit without a backoff or a backoff without a limit, one whose `services_share` is not
  below a finite `memory_max`, a machine profile named as an image profile, and one carrying a field
  sessiond lacks the authority to honour. A refused profile is logged and starts no session; no
  other profile is affected. Every session has a view service (§ A session's services), so sessiond
  also refuses a profile with no finite `memory_max` with `services_share` below it.
- **Owners.** Every session has an owner, which holds every persistent byte the session writes
  ([Filesystem Layout](filesystem-layout.md) § Owners). An image profile's owner is derived from the
  profile, so the console needs no stored state; a machine profile's is recorded in sessiond's owner
  registry. `owner` is never a profile field.
- **Spaces.** A space is storage with an owner of its own ([Filesystem Layout](filesystem-layout.md)
  § Owners), recorded in the same registry and granted to profiles by name, each grant for read and
  write or for read alone. The image defines spaces in `/system/config/sessiond/spaces.conf`,
  optional and read alone, signed with the image in the configuration role; a provisioning statement
  defines them in its `spaces.conf`, when image policy's `machine-config.sections` names
  `spaces`, and a space of a name the image defines is refused. For each space granted to the
  profile of a session that uses owner storage, sessiond asks vfsd for the space owner's directory
  at the grant's rights and hands the root to the session's view service before `INIT`; a session
  with `persist = none` holds none, and spaces are fixed when a session opens
  ([sessiond configuration](../services/sessiond/docs/configuration.md) § Spaces). A statement's
  space granted to an image profile gives the provisioner storage it controls in that session's
  view, and nothing else.
- **The image's profiles.** The console profile, led by the shell for the terminal; the recovery
  console, a profile with `persist = none` led by the shell, which sessiond opens for the terminal
  in place of the console profile while `/data/owners` is absent (§ Session end); and, in images
  that hold test features only, the test profile, in test images, led by usertest, and the services
  layer's profiles, in services-layer images, led by the `leader` fixture
  ([Testing](testing.md#harnesses-in-sessions) § Harnesses in sessions).
- **Trust.** A profile's `trust` rule names the trust scopes its launches accept
  ([Signing](signing.md) § Showing scope): all three in an interactive profile by default, system
  and machine in a server profile. The rule names the system scope always: the boot store verifies
  every process of every tree, so no tree is built without it, and a rule that left it out could
  be enforced by the view service alone. sessiond gives a session's tree the machine scope only
  when the rule names it (§ The machine scope), and the session's view service composes no app
  whose root the tree does not hold, so such an app is absent from `/apps` and `/commands` and is
  not launched.

---

## sessiond

sessiond is a system service svcmgr launches from its recipe. It supervises every session: it
starts each from its profile, creates its leader and its services, holds their handles, observes
their ends, and ends the session. Kill authority over a session's programs, and the path from a
profile to the authority its processes receive, stay in sessiond and out of every interface.

-  **Recipe.** `restart = on_failure`, `critical = no`, `reserve = yes`, `stop_source = program` and
  `stop_endpoint = yes` (§ Stop Sources; [`.svc` Service Definitions §
  `stop_source`](../services/svcmgr/docs/service-definitions.md#stop_source)). `reserve` and
  `stop_source` are core roles, so svcmgr never offers sessiond to oomd. A reserve service, it
  touches what it uses at start and allocates nothing on its list and stop paths, so it answers oomd
  while the free pool is spent. svcmgr creates every `stop_source` service contained (§ Stop
  Sources): sessiond's death ends every session, and no session outlives its supervisor. A recipe
  key has svcmgr give sessiond's procmgr SEND the session-creator capability (§ procmgr Mechanism).
- **Requirements.** sessiond carries every session on the machine and is not a fatal service, so
  its availability is every session's:
  - its tables grow on demand, with a quota per interface in place of a global cap, and slots
    reserved for local-console logins and server restarts, so no interface fills it and the
    console and the servers always start; a console is an interface whose badge carries the
    console right, the terminal's `sessiond.console` seed;
  - several threads receive on a wait set, and a leader's bootstrap rounds are served from the
    wait set under a deadline, never by a thread that blocks on the leader;
  - oomd's list and stop arrive on a stop endpoint apart from sessiond's service endpoint, received
    by one thread that waits on nothing but sessiond's own tables, so a slow request never delays
    an oomd stop; sessiond forwards no request and parses nothing on that path;
  - it decodes its image inputs (profiles, image policy, image grants) under the parser rule, and
    no machine input: a provisioning statement reaches it only as the configuration reader's
    fixed-form records (§ The configuration reader).
- **Opening a session.** An interface asks sessiond to open a session of a profile and hands it
  the caps the leader's standard streams take (the terminal's pipe caps; later a PTY's subordinate
  end, or a compositor's client caps) and a POST cap on an event queue of the interface's own.
  sessiond opens only a profile image policy binds to that interface or, in such a profile's place
  while no mount is at `/data/owners`, the interface's recovery console (§ Session end), and
  refuses and logs any other open. It opens no session while memmgr's pressure level reads
  `CRITICAL`: a session opened then is a fresh candidate oomd stops before any service, so an
  interface that reopened its stopped session would undo the stop. The interface waits for the
  level to change and asks again. The exchange and its wire format are
  [sessiond IPC Interface](../services/sessiond/docs/ipc-interface.md)'s.
- **Who may open.** Opening a session is itself an authority: a seed-only name sessiond provides,
  which svcmgr seeds only to the interfaces whose recipes name it, the terminal in the default
  image. The local console's name, `sessiond.console`, carries the console right besides, and
  only its opens take the slots reserved for local-console logins. Which profiles an interface
  may open is image policy's, never the interface's request.
- **Starting a session.** For an opened session, or a server profile at boot, sessiond makes the
  session's budget nodes (§ Attribution), finds or records its owner, creates the endpoints the
  session is served on (§ Per-session endpoints), starts its services (§ A session's services), and
  creates the leader through the session-creator capability, or the session's tree creator when it
  has one (§ The machine scope): contained, charged to the jobs node, marked a job root, keeping the
  job-root capability the mark returns, with the interface's queue as its death relay. It observes
  the leader's end through procmgr's observation of the handle the create returns, delivers the
  leader's named capabilities, a program leader's in its bootstrap rounds and an app leader's in the
  granted table of its view's install at its create, and starts it.
  A session starts only after the sessions and services its profile `requires`. sessiond hands a
  session no capability that svcmgr publishes seed-only, its own seeds included (the
  session-creator capability, vfsd's and logd's session-minter capabilities). The one exception is
  a test image's ([Testing](testing.md) § Test-image exception): sessiond's usertest-image recipe,
  and no other recipe of sessiond's, is seeded `pwrmgr.shutdown`, `pwrmgr.deny`, `logd.query` and
  `logd.control`. The test profile's `on_exit = shutdown` has sessiond itself invoke
  `pwrmgr.shutdown` when the leader exits, and sessiond honours the key only while it holds that
  seed, otherwise refusing the profile at load and logging the refusal; the profile's `seeds` key
  names the test seeds (`pwrmgr.deny`, `logd.query`, `logd.control`) that sessiond takes from its
  own seeds and hands the session's view service, which grants each to a launch whose grant
  names it ([services/viewd/docs/launch.md](../services/viewd/docs/launch.md#named-capabilities)
  § Named capabilities), and a program leader as named capabilities in its bootstrap rounds; an
  app leader holds none itself. The leader never holds `pwrmgr.shutdown`.
- **Restart.** A server session that ends, by its leader's end or an oomd stop, is started again as
  a new session of its profile under the profile's restart limit and backoff. The originals of its
  declared endpoints are held for the profile, not the session (§ Per-session endpoints), so its
  clients' capabilities outlive the restart. An oomd stop of a session is charged to that limit, so
  a stopped server does not return at once to the memory it was stopped for; only the wait for the
  pressure level to fall below `CRITICAL` before the restart is free.

---

## A session's services

sessiond creates a session's own services through the session-creator capability, or the session's
tree creator when it has one (§ The machine scope), from the profile, with no svcmgr recipe
([Supervision](supervision.md) § Late-Launch Rule). Each runs in the session's services node, with
the session's log source:

- **The view service.** One per session, created before the leader on the four endpoints
  sessiond makes for it (§ Per-session endpoints), which it takes by name in one named round, and
  initialised by sessiond's `INIT` ([services/viewd/README.md](../services/viewd/README.md)). It
  holds the session's in-memory trees, `/temp`, `/runtime`, the leader's `/scratch` and each job's,
  and the owner storage of a `persist = none` profile, which `INIT` asks for with
  `VIEW_OWNER_IN_MEMORY`; each is charged to a node of the session (§ Attribution) and ends with the
  view service, a job's with its job. It composes the
  session namespace from the owner's storage, the session's vfsd roots, its spaces and the sets the
  profile lists, and installs the view of each child the leader's jobs launch, through the view
  installer sessiond hands it (`ADOPT_LEADER`) once the leader is made ([Namespace
  Model](namespace-model.md) § Views;
  [services/viewd/docs/launch.md](../services/viewd/docs/launch.md)). sessiond installs the root
  `INIT` replies as the leader's: a program leader's through procmgr's `CONFIGURE_NAMESPACE` at the
  session's start; an app leader's at its create, which follows `INIT`. sessiond resolves the
  profile's app and entry on the view service (`RESOLVE_APP`), creates the leader from the answer
  through `CREATE_FROM_APP`, and installs its view through a view installer it mints over the leader
  (`INSTALL_VIEW`): the root, the app's tree the view serves as `/apps/<identifier>` as its bundle,
  and by name sessiond's named capabilities and the view service's resolver. sessiond observes the
  view service's handle; its death hangs up the session, which ends after the profile's
  `hangup_grace`, and it is never restarted alone.

When the session ends, sessiond destroys its services with the leader's tree.

---

## Per-session endpoints

Every server that mints capabilities a session's processes hold serves the session on an endpoint
made for that session, so that the session's end revokes every capability minted for it, wherever
the capability went ([Capability Model](capability-model.md) § Per-session endpoint pattern). The
creator of a session's endpoint keeps its original for the session's life and revokes it at the
session's end; no revoke waits on the server the endpoint reaches.

| Server | Endpoint created by | What it mints on it |
|---|---|---|
| vfsd | sessiond, over vfsd's seed-only session-minter capability; vfsd charges its records for the session to a charge-only handle of the session's services node | every node capability the session's walks reach in vfsd's root: the owner's directory, the stores the profile's sets name, each space granted to the owner, and what the operator option exposes |
| Each fs driver the session's walks reach | vfsd, the first time a walk of the session reaches the driver; at the driver's restart vfsd revokes it, so every capability minted on it fails closed, and creates a fresh one for the new driver | every node, open and filesystem-session capability for the session |
| logd | sessiond, over logd's seed-only session-minter capability, with the owner, the profile's name and the origin class; a restarted logd, which serves a fresh table, is handed each live session's receive side and record again, so the endpoint and every log capability minted from it persist | nothing: procmgr mints each of the session's processes' log capability from the session's source (§ procmgr Mechanism) |
| A server session's declared endpoints | sessiond, from the profile's `endpoints`, one for the profile, at sessiond's start | a SEND for each client session whose profile names the endpoint in `uses` and which image policy admits, badged with the client kind, the rights the `uses` entry names and an identity sessiond draws for that (client, endpoint) pair, never reused within a boot ([services/sessiond/README.md](../services/sessiond/README.md) § Server endpoints) |
| The view service | sessiond, the view service's four endpoints apart: the namespace endpoint, the request endpoint, the tmpfs endpoint and the apps endpoint; the view service creates its jobs endpoint itself, beneath its copy of the request endpoint | on the namespace endpoint, every node capability of the session namespace and every view's root; on the tmpfs endpoint, every node, open and filesystem-session capability of the session's in-memory trees, and every capability handed out on their sockets' and FIFOs' kernel objects, which the view service creates beneath its copy of it; on the apps endpoint, every node, open and session capability of the view's app trees, read-only; on the request endpoint, the leader's job badges, each a SEND on it (the view service holds RECV, SEND and GRANT on it), and every launch view's job badge, minted on the jobs endpoint, which the view service creates beneath its copy of it; sessiond mints the leader's SEND with Grant on it, which resolves command names, starts jobs and answers their referrals, the Grant carrying the leader's signal |

- **Server sessions.** sessiond holds a declared endpoint's original for the server's profile,
  across the profile's sessions, and hands each session's leader the receive side at its start, so
  a restarted server keeps its endpoints; a profile that asks for revoke-and-re-resolve has the
  original revoked at each restart and fresh SENDs issued, and the original is revoked when the
  profile's restart limit is spent or sessiond is told to stop the profile. By
  default an endpoint serves only sessions of its server's owner; a client of another owner is
  admitted only by the image or a provisioning statement, within image policy's ceiling. A
  client's SEND is revoked at the client's end, and two servers cannot correlate one client.
- **At the session's end** sessiond revokes the originals it holds and tells vfsd and logd; vfsd
  revokes the fs-driver endpoints it created for the session; logd drains the session's endpoint
  before sessiond destroys it.

---

## The machine scope

When image policy admits provisioning statements (`machine-config = admit`,
[services/sessiond/docs/configuration.md](../services/sessiond/docs/configuration.md) § Image
policy), sessiond gives each session's process tree the machine scope as the session opens
([Signing](signing.md) § Scopes). It opens the statement under `/data/machine/config/` with
procmgr's `OPEN_INDEX`, naming the admitted pins, whether `local` admits the machine's local root,
and image policy's two counts, and asks
`TRUST_EXTEND` on its session creator for the tree's anchor set from the statement's machine trust
directory, passing a copy of the verified-index handle and a charge-only handle to the session's
node, to which the set is charged. sessiond creates the session's view service and its leader, a
program or an app, on the tree creator `TRUST_EXTEND` replies, so each process of the tree verifies
apps against the boot store with the set; the other session-creator requests (`CONFIGURE_TREE`, the
view installer) stay on the session creator. It keeps the tree creator for the session's life and
releases it (`RELEASE_TREE_CREATOR`) at the session's end. A session whose profile's `trust` rule
excludes the machine scope (§ Profiles) is given no machine directory: sessiond opens no statement
for it, asks no `TRUST_EXTEND` and passes its view service no machine set, so its tree holds no
machine root and reads nothing of the statement.

sessiond passes the view service the handle in `INIT`, with the highest machine-set `sequence` a
view service has reported this boot, and closes the handle once `INIT` is answered. The view
service reads the machine set through the handle, refuses and logs a set below that mark,
composing none of its apps, and replies the `sequence` it accepted, to which sessiond raises the
mark ([services/viewd/docs/view.md](../services/viewd/docs/view.md)); sessiond compares a number and
parses no trust material. A process holds at most `INDEX_HANDLES_PER_PROCESS` (2) verified-index
handles ([limits.md](limits.md)), so a session's open holds one of two permits from `OPEN_INDEX` to
`INIT`'s reply, and a third open waits for one. A statement procmgr refuses, or a refused
`TRUST_EXTEND`, is logged, and the session runs on the boot store alone: its creates are made on the
session creator and its view composes no machine set.

---

## The configuration reader

A provisioning statement is signed in the machine-configuration role, off the machine or by its
local signer (#1416), and sessiond never decodes it. A short-lived configuration reader does
(`services/sessiond/reader`, installed as `/system/services/sessiond-reader`): a service-role
process sessiond creates through the session-creator capability, suspended and contained, one at a
time (a lock serializes reads), in a budget node with a fixed max, under a deadline after which
sessiond destroys it, and listed to oomd as a candidate. It reads only through procmgr's
verified-index handle and returns fixed-form records, which sessiond decodes under the parser rule.
Its crash, its refusal or its deadline refuses that input, which is logged, and no session that does
not depend on the statement is affected. The image's console profile starts before any reader runs:
sessiond's read at boot runs on a thread of its own after the image's boot profiles start, and not
at all under the services-layer hold, so the console never waits for it.

**Lifecycle and budget.** sessiond makes a node of `READER_PAGES_MAX` (1024) pages under its own
and creates the reader on the session-creator capability, charged to that node ([Limits](limits.md)
states how the bound is sized). sessiond opens the statement's verified index (`OPEN_INDEX`) and
allocates the record buffer, `BUFFER_SIZE` bytes (25 pages: a header page, one page for each of up
to `PROFILES_MAX` (16) profiles and one for each of up to `SPACES_MAX` (8) spaces), charged to the
reader's node. It hands the reader two caps on two
named rounds of a round endpoint of the reader's run: a copy of the verified-index handle
(`READER_INDEX_NAME`) and the buffer's cap with map and write rights (`READER_RECORDS_NAME`). The
reader exits 0 once its header is written; any other exit, a crash, the deadline
`READER_DEADLINE_MS` (10000 ms) or oomd's stop refuses the statement, logged. On every outcome
sessiond deletes its buffer cap and releases the reader's node.

**Caps and output.** The reader reads the index (procmgr's `READ_INDEX`), then each file the index
lists under `profiles/` with the suffix `.profile`, in index order, up to `PROFILES_MAX`, through
`READ_MEMBER` of the same handle. It decodes each by every rule an image profile's file is decoded
by and writes it as one fixed-form record of 4096 bytes (`sessiond_config::record`); a file that
does not decode, or that no record holds, is logged and skipped. It reads the statement's
`spaces.conf` only when the index names it, decodes it as the image's spaces file is decoded, and
writes each space as a record of its own, after the profiles' pages; a file that does not decode is
logged and gives no space. The header, with the counts of both, is written last.

**No writer at decode.** The buffer's writable cap is held only by the reader, whose CSpace dies
with it. sessiond keeps the allocation cap, revokes every cap derived from it
(`cap_revoke_all`) once it has observed the reader's exit of 0, maps the buffer read-only only
then, and copies it once into its own memory before it decodes, so no process can write what
sessiond reads and a reader that is killed mid-write leaves no header to accept.

**Judging and applying.** sessiond decodes the copy under the parser rule
(`sessiond_config::record::decode`), then judges each profile as an image profile is judged, and by
image policy's ceiling: `machine-config.sections` must name `profiles`, every key the record sets
must be among `machine-config.profile-fields`, and a name an image profile has is refused. A profile
refused is logged and left out, and the statement's other profiles are taken. The statement's space
records are judged only when `machine-config.sections` names `spaces`: a grant must name an image or
machine profile taken, a space whose name the image's spaces file defines is refused and logged,
since the image keeps the name, and a grant that names no profile taken or a profile granted
`SPACES_MAX` spaces already, or a space left with none, is refused and logged ([sessiond
configuration](../services/sessiond/docs/configuration.md) § Spaces). The first accepted read of a
sessiond start applies: sessiond enters the machine profiles' restarts in its tables, makes their
endpoints, records the statement as loaded and the machine trust, then starts each boot profile
among them. A later read judges and replies and applies nothing; it can still attach a registry
record for a name not yet recorded (**Owners** below).

**Owners.** At a read, sessiond finds each machine profile's owner in the owner registry by its key
(machine profile, its name, origin machine, the statement's verifying pin), and each space's by its
key (space, its name, its origin, image or machine, and the pin of the root that verified its
file), or attaches one with a new random identifier and writes it to the registry file, after the
records the file holds. With a
damaged record in the registry, every new key is refused and that profile with it; a recorded key
still finds its owner ([sessiond Owner Registry](../services/sessiond/docs/owner-registry.md)).

**The sequence floor.** sessiond records the highest statement `sequence` it has applied in
`/data/machine/state/sessiond/statement` (a 32-byte record with a checksum, written in place),
and every `OPEN_INDEX` it makes, the reader's and each session's machine scope, compares the
reply's `sequence` with it: an index below it is refused as no machine configuration and logged.
After an apply, the statement's `sequence` is written when above the floor. An absent record is no
floor, a machine's first statement; a damaged one refuses every statement until the statement's
writer, off the machine, rewrites or removes it with the statement ([signing.md](signing.md)
§ Scopes). sessiond compares a number procmgr verified and parses no
trust material; its recipes set `state = yes`, so svcmgr makes the directory.

**oomd.** The reader is a candidate on sessiond's stop endpoint while it runs, listed first at
`RANK_JOB` under its own key (§ Stop Sources). oomd's stop of it destroys the reader, and the read,
which ends on the reader's observed end, refuses the statement.

**The services-layer hook.** Under the services-layer hold, `READ_STATEMENT` on sessiond's service
endpoint makes one read on request, and only then: sessiond refuses it `INVALID_ARGUMENT` in any
other image. Its mode word chooses a plain read, one with sessiond's crash fixture in the reader's
place, or one judged as image policy admitting no statement; the reply carries the `sequence`, the
profiles taken and refused and whether the read applied, or the cause of the refusal. sessiond runs
the read on a thread of its own, since the read receives on its rounds endpoint and the service
thread holds the hook's pending reply.

The statement's machine grants, files `grants/<profile>.grants`, are not the reader's: the view
service of each session that opens the statement reads its profile's through the verified-index
handle and applies them within image policy's grants ceiling
([Application Model](application-model.md) § Grants).

---

## Session end

A session ends when its leader ends (an exit, a fault, a stop), when sessiond is told to stop it,
when its view service dies, or after a hangup or a terminate and the profile's `hangup_grace`. The
leader is contained, so procmgr destroys what is left of its subtree; sessiond destroys the
session's services, revokes the endpoints it holds for the session (a server profile's declared
endpoints, held for the profile, excepted: § sessiond, **Restart**), drops its record and releases
the session's nodes. The leader's death relay reports the leader's end to the interface once
(§ procmgr Mechanism). sessiond ends the session once it takes the leader's death from its own
death queue, which procmgr posts with no order against the relay, so the session can still count
toward the interface's session quota after the relay is read. The interface opens a new session if
it wants one; the terminal does.

- **Hangup.** The loss of the interface a session was opened through is a hangup of that session:
  sessiond posts the hangup code to the leader through procmgr's `INTERRUPT` and ends the session
  after the profile's `hangup_grace`, unless the profile allows `detach`, when the session waits to
  be attached again (#1235, v0.3.0). Each interface supervises only its own sessions: its death
  hangs up those sessions and touches no other. An interface registers an end queue on itself with
  procmgr (§ procmgr Mechanism) and hands sessiond only that queue's receive right. procmgr posts
  the interface's end to it whatever ends it: an exit, a fault, or a destroy, svcmgr's stop of an
  opted-in service included, which a death observer bound on the interface's own threads would not
  see, since a teardown posts no death event
  ([Process Lifecycle § Exit reason](process-lifecycle.md#exit-reason)). So no session outlives its
  interface past its grace, and an interface can be a supervised, restartable service: the
  terminal's recipe sets `restart = on_failure`.
- **Loss of owners' storage.** When vfsd reports that `/data/owners` was torn down, sessiond hangs
  up every session that holds owner storage, ends it after its `hangup_grace`, holds server restarts
  uncharged to their limits, and starts no profile that uses owner storage until vfsd reports the
  partition mounted again. While no mount is at `/data/owners`, from boot or after such a loss, it
  answers an interface's open of a profile that uses owner storage with a session of the interface's
  recovery console, the profile with `persist = none` that image policy names for it
  (`recovery.<id>`), and its reply says so, so the interface never presents that session as the
  profile it asked for; an interface for which image policy names no recovery console is refused
  `OWNERS_ABSENT` and asks again after its retry wait. A session whose open spans the loss is
  refused, and a boot start refused so waits for the mount, its restart not charged; one refused
  while vfsd counts the mount there but cannot serve it, as while its driver restarts, is charged as
  any other failed start. sessiond never polls vfsd's mount state: it reads it at each notice, and
  when vfsd refuses an owner's root for want of the mount ([Filesystem Layout](filesystem-layout.md)
  § Owners).
- **Shutdown.** Before logd's flush on pwrmgr's shutdown, reboot and power button, pwrmgr asks
  sessiond to end every session (`END_SESSIONS`, through the `sessiond.shutdown` seed, which only
  pwrmgr's recipe names) and waits for the answer at most `SHUTDOWN_GRACE_CEILING_MS`
  ([services/pwrmgr/README.md](../services/pwrmgr/README.md)). From then on sessiond opens no
  session, until pwrmgr finds that the power-off or reset returned and the machine runs on and asks
  it to open sessions again (`RESUME_SESSIONS`). It posts the terminate code to every session and
  waits for their ends from the step's start, at most the profile's `hangup_grace` clamped to image
  policy's `shutdown_grace_max` and to `SHUTDOWN_GRACE_CEILING_MS` less
  `SHUTDOWN_DESTROY_MARGIN_MS`, and then ends each session still running, its leader and its view
  service destroyed, so the ends of up to about 100 sessions and its answer fall within pwrmgr's
  bound ([Limits](limits.md), `SHUTDOWN_DESTROY_MARGIN_MS`).
- **sessiond's death.** procmgr destroys every session with it, servers and clients alike. The
  teardown of sessiond's CSpace revokes nothing ([Capability Model](capability-model.md)
  § Revocation), so the restarted sessiond's first request over each session-minter capability
  resets that server: vfsd and logd drop the receive sides and records of every session an earlier
  instance made, and vfsd revokes every fs-driver endpoint it created for one, so no capability
  minted for a lost session is served once sessiond is back. Each interface receives its leader's
  end through the relay and opens a new session once svcmgr has restarted sessiond; the restarted
  sessiond starts the server sessions its profiles name again, and a new client session reaches
  their endpoints with fresh SENDs. Every session is lost; that is the cost of keeping no process
  past the supervisor that can stop it. When sessiond stays down (its recipe is `restart =
  on_failure`, `critical = no`, so svcmgr's spent restart budget leaves the system running without
  it), no reset comes: vfsd's, the fs drivers' and logd's per-session records, and any capability
  minted for a session that escaped to a process outside every session, last until the next boot
  ([threat-model.md](threat-model.md) § Sessions and Apps, Gaps).

---

## procmgr Mechanism

What procmgr records and guarantees. The labels and their wire format are
[procmgr's IPC Interface § Process Tree](../services/procmgr/docs/ipc-interface.md#process-tree)'s.

- **Parent link.** procmgr records each process's parent: the process whose request created it,
  or none for a child of the un-badged creator (init, or svcmgr's mint source).
- **Re-parenting.** When a process ends, each of its live children takes the dead process's
  nearest live ancestor as its parent, or none when no ancestor lives. A child's budget node stays
  where it was made, so its pages still count in every ancestor's subtree usage.
- **Containment.** A create flag marks the child contained: when it ends, procmgr destroys what is
  left of its subtree instead of re-parenting its children. Re-parenting therefore never moves a
  process out of the subtree of a live contained ancestor.
- **Subtree destroy.** `DESTROY_PROCESS` destroys the process together with every process below
  it. Once a destroy begins, procmgr refuses a create from any process of that subtree, so none
  escapes it by starting a child during the teardown. A supervisor stopping a service or a program
  thereby stops everything it started. A destroy of a process that has already ended, before
  procmgr reaped it, is that end's reap, so its children are re-parented whichever comes first.
- **Children.** On a process handle, procmgr lists the process's children, each with its badge,
  its name and the pages of its subtree, and destroys one child, named by its badge, with its
  subtree. procmgr reads a child's subtree pages from memmgr with `QUERY_MEMORY_USAGE` over the
  memmgr SEND it holds for that child, which carries the child's memmgr badge, so memmgr needs no
  new label. The handle is the authority: its holder may already destroy the process with every
  process below it, and the badge only names one of its children. A job-root capability, which
  `CONFIGURE_TREE` returns for a job root, lists the jobs below the root and destroys one, named by
  a key of the listing ([Process Lifecycle](process-lifecycle.md) § Jobs and Job Control).
- **End post.** procmgr keeps the death relay a create request carries (`CREATE_DEATH_RELAY`) for
  the child's life and posts the child's end to it once, whoever ends the child: a terminal fault in
  any thread as the fault class, and an exit as the exit reason, at the reap; a destroy, a
  containment's included, as `EXIT_KILLED` after the teardown, or as the exit or fault a process
  that ended before its destroy was reaped took. procmgr posts it rather than binding the relay to
  the child's address space, so the post is one whatever number of the child's threads end, and a
  re-parent can take the relay away. A creator thereby learns of a destroy it did not make (the
  shell, waiting on a job sessiond stopped), and an interface whose queue is a leader's relay learns
  that its session ended. procmgr deletes its copy of the relay once it has posted, and when the
  child is re-parented. A create procmgr refuses posts nothing, one a destroy reached between the
  child's insert and procmgr's reply included: until that reply delivers the child, the create, not
  the destroy, tears the child down, and procmgr deletes the relay unposted.
- **End queue.** A process may register one end queue on itself, through the procmgr SEND it
  holds, which names it. procmgr posts the process's end to it once, as to a death relay: the
  fault class or the exit reason at the reap, or the destroyed process's reason after a destroy.
  procmgr learns of every end, since it reaps each process through its own observer and makes each
  destroy, so the holder of the queue's receive right learns of the end whoever caused it. Telling
  another holder of one's own end confers no authority over anything.
- **No session record.** procmgr keeps no session: no session object, identifier or member list.
  What a session needs of procmgr is carried as attributes of the leader's process tree, each set by
  sessiond through its session-creator capability, or the tree creator minted on it (§ The machine
  scope), at the create or through `CONFIGURE_TREE` before the leader starts: the job-root mark,
  which is the leader's alone and makes each process it creates the first of a new job, and,
  inherited by every process the leader starts, the anchor set, the session mark that withholds
  memmgr's full pool-status right, the private-image attribute, the unsealed flag, and the log
  source from which procmgr mints each descendant's log capability ([Process
  Lifecycle](process-lifecycle.md) § Tree Attributes). No attribute names the session.

---

## Attribution

sessiond makes each session's budget node with `CREATE_SUB_NODE` under its own node and holds the
node's handle ([memmgr IPC Interface § Node
Handles](../services/memmgr/docs/ipc-interface.md#node-handles)). Under it, it makes two nodes: the
services node, whose max is the profile's `services_share`, and the jobs node, whose max is
`memory_max` less that share. The session's services, and every server's records for the session
(vfsd's, the fs drivers', logd's), are charged to the services node; the leader is charged to the
jobs node with `CREATE_CHARGE_NODE`, and every job within it. Under the jobs node sessiond makes the
session-scratch node, whose max is the session-scratch quota, a quarter of the jobs node's max
(`sessiond_config::launch::scratch_quota`); the view service charges `/temp`, `/runtime` and
in-memory owner storage to it, and the leader's `/scratch` to the jobs node, through charge-only
handles `INIT` carries, and each job's `/scratch` to the node the leader charges the job to, through
the charge-only handle its `JOB_BADGE` carries. A job at the jobs node's max therefore leaves the
session's services running, and a full `/temp` leaves the jobs three quarters of their node.

Every process of the session is charged within the session node's subtree, so a program's pages
count in its job, its session and sessiond, and never in an interface's subtree: svcmgr's stop list
never names an interface for a program's memory, and never names sessiond, which holds core roles.
sessiond makes every session node without `SUB_NODE_RESERVE`, and a node under one outside the
reserve cannot be a reserve node, so no process of a session takes the pages memmgr keeps in
reserve ([services/memmgr/docs/memory-pool.md](../services/memmgr/docs/memory-pool.md)
§ Distribution policy, **System reserve**).

A session's usage is its node's subtree pages, which sessiond reads with `NODE_QUERY_USAGE`; a
job's is the subtree pages procmgr's child list reports. State a server holds on a session's behalf
and charges to no node of the session (an interface's buffers, a compositor's surfaces) is charged
to the session's services node once a server charges per-client state to its client (#1100).

---

## Stop Sources

A stop source is a service that holds kill authority over a set of processes and offers oomd the
stop of them. svcmgr is the source of the service class, through the stop authority it already
serves. Every other source is a service whose recipe sets `stop_source = <class>`; `program` is
the one class, and sessiond its one source.

- **Discovery.** oomd asks svcmgr for the sources, on its stop authority. For each running service
  whose recipe sets the key, svcmgr returns a SEND derived from the original of that service's
  endpoint, which it holds for the service's life
  ([Supervision § Restart Authority](supervision.md#restart-authority)), badged with the stop
  kind, and the class the recipe names. oomd keeps no source between acts: it asks for the list
  at each act, so a source that started, restarted or ended since is found as it is, and deletes
  the SENDs it received once the act is done. The endpoint persists across the source's restarts,
  so a SEND that is still held reaches the next instance. A message carries at most
  `MSG_CAP_SLOTS_MAX` caps, so the list is paged. A source whose stop path must not queue behind
  its other callers names a stop endpoint of its own in its recipe (`stop_endpoint = yes`): svcmgr
  creates that endpoint too, holds its original for the service's life, serves each instance its
  receive side after the seeds, and hands oomd a SEND on it instead; no name is published on it.
  sessiond does, and receives it on a thread of its own.
- **Class.** A source's class is read from its recipe, never from the source: a source that
  declared its own class could claim the service class and delay its own stop. The key is a core
  role, and svcmgr creates every `stop_source` service contained (§ procmgr Mechanism), so no
  process a source started outlives it and each instance starts with no candidate. A source is
  reached on its service endpoint, so the `.svc` parser rejects the key on a recipe without
  `provides`; on one with a bare `provides` entry, whose unbadged SEND any holder could badge with
  the stop kind; and with `restart = never`, since svcmgr lists only a source it supervises.
- **Protocol.** Every source serves the same two labels, from one shared label module: a paged list
  of its candidates, each with a key, a rank, a name and the pages of its subtree; and the stop of
  one candidate, named by its key. A key names one candidate and no other across the source's
  instances, since the endpoint persists across its restarts and a stopper can hold a listed key
  past one: each instance draws its keys from a value of its own, so a key an earlier instance
  handed out names a candidate of a later one with a probability of at most about 2^-31; the stop of
  a candidate that is gone is refused and changes nothing. The source stops through the handles it
  holds, and oomd holds no process handle. svcmgr serves the shared labels for the service class, a
  service's key naming its table slot and instance.
- **sessiond's candidates.** Each job, with the pages of its processes; each session, with its
  node's subtree pages; and the configuration reader while it runs. sessiond lists a session's jobs
  and stops one through the leader's job-root capability ([Process Lifecycle](process-lifecycle.md)
  § Jobs and Job Control, **Jobs below a root**). The stop of a job destroys every process of the
  job, and the job's starter sees the job end through its observation. The stop of a session
  destroys the leader, which ends the session. The reader is a candidate while it runs, ranked
  `RANK_JOB` and listed first.
- **Rank encoding.** A job of a session ranks `r` and the session `2^32 + r`, where `r < 2^32` is
  the rank image policy gives the session's profile, so no session ranks below any job
  (`stop_labels::rank_job`, `rank_session`). A profile image policy gives no rank has `r` 0: its
  jobs rank `RANK_JOB` (0) and its sessions `RANK_SESSION` (`2^32`).
- **Order.** oomd stops one candidate per cooldown, as #1098 sets: the program class before the
  service class, and within a class the lowest rank first, then the most subtree pages, ties to the
  earlier source and then the earlier entry. A rank orders candidates within the class its source
  has, never across classes, so every job goes before every session, and both before the service
  class's services. Programs are stoppable by default; services stay opt-in under svcmgr's rule.
  oomd bounds each call to a source and passes over a source that does not answer, so a wedged
  source does not stall the ladder.
- **Growth.** A new kind of session is a new profile and changes no other component. A
  new source is one recipe key, and changes no oomd code.

---

## Profiles and Interfaces

| Profile | Preset | Interface | Leader | Issue |
|---|---|---|---|---|
| Console | interactive | terminal | the shell, the entry `shell` of the base app `seraph.shell` | none |
| Recovery console | interactive | terminal, in place of the console while `/data/owners` is absent | the shell, as the console's | none |
| Test profile, test images only | interactive, with no interface | none: sessiond starts it | usertest | none |
| Server | server | none | an app, possibly a hidden entry | #2157 |
| Sessions over a PTY | interactive | one interface per seat or console, each with its own sessions | shell | #1235 (v0.3.0) |
| Remote login | interactive | rshd | shell | #1236 (v0.4.0) |
| Accounts' sessions | interactive | a seat, rshd or greeter | shell or desktop shell | #2170, #1238 (v0.5.0) |
| Desktop | interactive | greeter | desktop shell | #1239 (v0.6.0) |

- **Console.** The terminal opens the console profile, which image policy binds to it, with its
  pipe caps; the session's programs are stoppable before any service. The terminal holds no process
  handle, and needs no namespace of its own.
- **Sessions over a PTY.** Design intent (#1235): the standard streams are a PTY's subordinate end,
  from the session's PTY service; each interface opens its own sessions, which share no process and
  no budget node with another interface's.
- **Remote login.** Design intent (#1236): rshd is a client only. It holds no process handle, and
  its death hangs up only its own sessions. Which profiles a remote peer may open is image policy's.
- **Accounts.** Design intent (#2170, #1238): an account is an owner; a person authenticates at an
  interface, and the session runs with that account as its owner, the account's sessions sharing a
  budget node.
- **Desktop.** Design intent (#1239): the greeter is the interface. It opens a session whose leader
  is the desktop shell, handing over the compositor's client caps for that session; the programs
  the desktop shell starts are the session's jobs. The compositor is a display broker and holds no
  process handle.

---

## Alternatives Not Taken

- **The launching interface as supervisor.** Kill authority and the path to a session's authority
  would sit in network-facing and display-facing processes, and a graphical session has no trusted
  launcher: the compositor is a broker and the desktop shell is inside the session.
- **The shell or leader as supervisor.** A user can replace it, so oomd could not trust its list.
- **A per-user manager as holder.** No person stands behind a server session.
- **svcmgr supervising sessions.** Profile-driven creation and the derivation of a session's
  authority would enter the core set, which cannot restart.
- **A session record in procmgr.** A session identifier would be a name a process could learn and
  a service could key authority on; tree attributes give procmgr what it enforces and name nothing.
- **Server sessions as svcmgr services.** A server would run outside every session: no owner, no
  view and no per-session revocation.
- **Revocation by subtree in each server.** Each server would keep revoked-subtree records of its
  own; one endpoint per session revokes every capability minted for it with one kernel revoke.
- **A stop through a budget node, or a process handle held by oomd.** Either couples memory control
  to kill authority (#1097, #1098).
- **A kill by class or name, or a kernel session object.** Ambient authority (#150).
- **Coordination endpoints held by a session's members.** Membership would be the holding of a cap,
  which a member can drop; a job id that no re-parenting changes keeps a job whole.
- **Orphans left unparented, or every end destroying its subtree.** The first puts orphans beyond
  every supervisor; the second ends a helper a program starts to outlive itself. Re-parenting, with
  containment where a supervisor needs it, keeps both.

---

## Open Questions

None. An interface returns a ring page whose peer it did not create once the leader's death relay
has been read, since procmgr posts the relay only after it has torn the leader down, or at once
when sessiond refused the open, as ruststd's `std::os::seraph::process::SessionStdio` does
([runtime/ruststd/README.md](../runtime/ruststd/README.md)).

---

## Summarized By

[Application Model](application-model.md), [Filesystem Layout](filesystem-layout.md),
[Supervision](supervision.md)
