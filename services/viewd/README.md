# viewd

The view service: one per session, it composes the session namespace from the session's sets, the
owner's storage and the session's vfsd root, serves it on its namespace endpoint, keeps the
session's in-memory trees (its tmpfs backend), serves each app of the view read-only from its store,
every block checked against the app's seal (its app trees), and resolves a command name to the app
that exports it.

---

## Role

sessiond creates one view service for each session, in the session's services node and before the
session's leader, with the session's vfsd root as its namespace root
([Session Supervision](../../docs/session-supervision.md) § A session's services). It serves four
endpoints, apart, which sessiond makes for it and whose originals sessiond keeps, and a fifth, the
jobs endpoint, which it creates beneath its copy of the request endpoint, so the session's end
revokes every capability minted on them
([Session Supervision](../../docs/session-supervision.md) § Per-session endpoints):

- **The request endpoint.** sessiond's `INIT` names the session's sets, the profile's view flags,
  the charge-only handles of the session-scratch node and the jobs node, the owner root, and, where
  image policy admits the machine's provisioning statement and the profile's `trust` rule names the
  machine scope, a verified-index handle on it, and the profile's name,
  the digest of its image grants sessiond took and, beside the handle, the digest of image policy's
  grants ceiling sessiond took; the view service reads and takes those grants, the statement's
  machine grants of the profile through the handle ([docs/launch.md](docs/launch.md#the-rules) § The
  rules), makes its in-memory trees, reads and composes the sets, the machine set last, each row
  only under a root the session's process tree holds (procmgr's `QUERY_ROOT`), and answers with the
  leader's root, a node cap on the root of the view, which sessiond installs as the leader's
  namespace root. Before `INIT`, sessiond's
  `NAMED_CAPS` hands it the session's named capabilities, which a launch grants a child whose entry
  asks for one under an ask the rules grant ([docs/launch.md](docs/launch.md#named-capabilities) §
  Named capabilities), and `SPACES` the roots of the session's spaces, each under the space's name,
  which it serves at `/spaces/<name>` ([docs/view.md](docs/view.md) § Spaces). A launcher's
  `RESOLVE_COMMAND` resolves a name of `/commands` to the block `CREATE_FROM_APP` takes and the
  app's store directory, and `RESOLVE_APP` an app's identifier and an entry's name or executable to
  the same answer, which sessiond takes for the leader; on a job badge, each resolves only within
  the view the badge names, answered with the view service's own trees of the apps
  ([docs/ipc-interface.md](docs/ipc-interface.md)). The leader starts jobs on it (`JOB_BADGE`), and
  a job badge (the leader's, minted on this endpoint, whose main thread serves sessiond and the
  leader alone; each launch view's, minted on the jobs endpoint the view service creates at `INIT`
  beneath its copy of this endpoint, served by its own threads) composes and installs the launch
  view of a child `CREATE_FROM_APP` made (`LAUNCH_VIEW`), or installs its own launch view on a
  same-app child of its holder (`INHERIT_VIEW`), with the view installer over the leader sessiond
  hands over (`ADOPT_LEADER`); a launch naming a path beyond its job's ceiling, or one only an ask
  the rules leave to consent covers, is referred to the leader instead, which reads and refuses the
  referrals (`REFERRALS`), and its launcher reads the end on its job badge (`TICKET`)
  ([docs/launch.md](docs/launch.md)). The leader mints a volume placer on it (`VOLUME_PLACER`), a
  badge that only places a root under the session's `/volumes` (`ADD_VOLUME`)
  ([docs/view.md](docs/view.md) § Volumes).
- **The namespace endpoint.** Every node cap of the view, and of each launch view, is minted on it,
  and a walk that reaches an entry held in another server is forwarded there
  ([docs/view.md](docs/view.md)).
- **The tmpfs endpoint.** The session's in-memory trees, `/temp`, `/runtime`, the leader's
  `/scratch` and each job's, and the owner storage of a `persist = none` profile, served as a
  filesystem driver serves its namespace endpoint, each charged to a node of the session, with the
  sockets and FIFOs made in them ([docs/tmpfs.md](docs/tmpfs.md)).
- **The apps endpoint.** The view's app trees, `/apps/<identifier>`: each app's files as its seal
  lists them and the seal's own files, served read-only from its store directory once procmgr has
  verified the seal, every block a client reads checked against the seal first (a file's block by
  its path in the hash tree the store keeps beside the file, a seal file whole), but for a seal
  object's trailer, with an open's record and the pages lent on it charged to its client
  ([docs/apps.md](docs/apps.md)).

Every request on the request, jobs and namespace endpoints passes the request gate on one table,
`ipc::viewd_labels::TABLE`; a request whose operation the endpoint does not serve is refused as of
the wrong kind. Every request on the tmpfs and apps endpoints passes the request gate on the
fs-driver protocol's table, `namespace_protocol::driver::TABLE`.

The view holds `/apps`, `/commands`, `/files`, `/settings`, `/temp`, `/runtime`, `/volumes`, the
roots placed in the session, `/spaces`, the session's spaces, and `/scratch`, and the leader's
`/self` and the container and groups its entry declares. The composition rules, the tree, its
storage mapping and the forwarded walks are [docs/view.md](docs/view.md)'s; the jobs, the launch
views composed from the view, their install, the referrals and their lifetimes are
[docs/launch.md](docs/launch.md)'s; the in-memory trees, their charging and their bounds are
[docs/tmpfs.md](docs/tmpfs.md)'s; the app trees, their block checks and their bounds are
[docs/apps.md](docs/apps.md)'s.

---

## Source Layout

```
viewd/
├── Cargo.toml
├── README.md
├── apps/                  # The app trees, their block checks, the read-only decision (host-tested)
│   ├── Cargo.toml
│   ├── fuzz/viewd-apps/seeds/ # The fuzz target's seeds, replayed by a host test
│   ├── tests/index_memory.rs # An index the heap cannot hold is refused, whichever allocation fails
│   └── src/
│       ├── lib.rs         # The re-exports, the seeds' replay
│       ├── admit.rs       # wait_admitted: a request to procmgr waits out its BUSY
│       ├── cache.rs       # FileCache: the store's files held open for every client's reads
│       ├── check.rs       # FileCheck, Walk, Checked: a block by its path to a line's root
│       ├── index.rs       # Index, FileLine: an app's tree from its seal's lines
│       ├── node.rs        # AppNode: an app and a node of its tree in a node id
│       ├── property.rs    # The fuzz target's property
│       └── serve.rs       # action: which requests the trees serve, and on which cap
├── compose/               # The composition of a session's sets and its storage paths (host-tested)
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs         # Composer, View, the notices, the qualified names, the storage paths
│       ├── forwards/      # The admission of the calls a job's requests make to other servers
│       ├── jobs/          # Table: the jobs and launch views, each job's share of them, their ends
│       ├── launch/        # Holdings: a job's ceiling, a launch's grant, a server's view
│       ├── named/         # The session's named capabilities, which of them a launch grants
│       ├── referral/      # The tickets of the launches referred to the leader, their ends
│       ├── resolve.rs     # What a resolve answers from: the view, an executable's entry
│       ├── rules/         # The session's rules over a launched entry's asks
│       ├── spaces/        # The roots SPACES hands over, each under its space's name
│       └── tests.rs       # The composition rules and the storage mapping
├── docs/
│   ├── apps.md            # The app trees, their block checks, charging, bounds and requests
│   ├── ipc-interface.md   # The endpoints, the request labels, the namespace labels
│   ├── launch.md          # Jobs, launch views, their grant, referrals, install, tree and lifetimes
│   ├── tmpfs.md           # The in-memory trees, their charging, bounds and requests
│   └── view.md            # The composition, the tree, the storage mapping, forwarded walks,
│                          # the volumes, the spaces
├── src/
│   ├── apps/              # The apps backend: the apps endpoint's loop and handlers
│   │   ├── mod.rs         # Apps, its start, the loop, the gate, the dispatch, the undo of a reply
│   │   ├── backend.rs     # The NS_* labels over the trees
│   │   ├── files.rs       # FS_SESSION, FS_OPEN, FS_READ, FS_READ_MEMORY: the block checks
│   │   └── trees.rs       # The seal verified by procmgr, read from the store, the trees held
│   ├── launch/            # Jobs and launch views: JOB_BADGE, LAUNCH_VIEW, ADOPT_LEADER,
│   │   │                  # REFERRALS, TICKET, INHERIT_VIEW, the ends
│   │   ├── mod.rs         # Launches, the badges, the launch, the referrals, the event drain
│   │   └── calls.rs       # QUERY_IDENTITY, the manifest's READ_APP_FILE, INSTALL_VIEW, OBSERVE
│   ├── main.rs            # Startup, the request endpoint's loop, INIT, the namespace/jobs threads
│   ├── machine.rs         # The machine set and machine grants read through the statement's handle
│   ├── resolve.rs         # RESOLVE_COMMAND, RESOLVE_APP: the seal read and checked, the reply
│   ├── sets.rs            # The sets read through procmgr's verified read, the notices logged
│   ├── tmpfs/             # The tmpfs backend: the tmpfs endpoint's loop and handlers
│   │   ├── mod.rs         # Tmpfs, its start, the loop, the gate, the dispatch, the undo of a reply
│   │   ├── backend.rs     # The NS_* labels over the trees
│   │   ├── entries.rs     # FS_SESSION, FS_OPEN, FS_CREATE, FS_MKDIR, FS_REMOVE, FS_RENAME
│   │   ├── files.rs       # FS_READ, FS_WRITE, FS_WRITE_MEMORY, FS_TRUNCATE, FS_READ_MEMORY
│   │   ├── pages.rs       # The charged pages, the trees, their ids and bounds, the objects made
│   │   └── rendezvous.rs  # FS_BIND, FS_CONNECT, FS_MKFIFO, FS_OPEN_FIFO_READ, FS_OPEN_FIFO_WRITE
│   ├── tree.rs            # The namespace backend of every view, the forwarded entries' caps
│   ├── volumes.rs         # VOLUME_PLACER, ADD_VOLUME: the placer and the roots placed
│   ├── bound.rs           # The bound on a request's waits for servers of files, over a sleep
│   └── walk.rs            # The bounded walks to forwarded directories, made when absent
└── tmpfs/                 # The trees of the tmpfs backend (host-tested)
    ├── Cargo.toml
    └── src/
        ├── lib.rs         # NodeRef, Bounds, Error, Kind, the Source of pages and objects
        ├── data.rs        # A file's data pages and its map of them
        ├── generations.rs # What an id's ended trees leave its next one: each slot's generation
        ├── node.rs        # The node records and their slots
        ├── test_source.rs # The host tests' page source
        ├── tree.rs        # Tree: the directory, file and rendezvous operations
        └── window.rs      # The sizes of the windows the sessions of an endpoint map in
```

---

## Capabilities

| Name | Cap |
|---|---|
| `viewd.request` | The request endpoint's RECV, SEND and GRANT, from sessiond's named rounds: the leader's job badges are minted on it |
| `viewd.namespace` | The namespace endpoint, received on and minted from, from sessiond's named rounds |
| `viewd.tmpfs` | The tmpfs endpoint, received on and minted from, from sessiond's named rounds |
| `viewd.apps` | The apps endpoint, received on and minted from, from sessiond's named rounds |
| `viewd.phase` | A SEND on devmgr's registry that carries `PHASE_QUERY` alone, from sessiond's named rounds when sessiond holds one: the view service asks on it whether a system sleep holds the disks ([docs/view.md](docs/view.md) § A held disk) |
| (namespace root) | The session's vfsd root: the sets and the stores are walked from it |
| (`INIT` cap[0]) | A charge-only handle to the session-scratch node: `/temp`, `/runtime`, in-memory owner storage, the sessions' indexes |
| (`INIT` cap[1]) | A charge-only handle to the jobs node: the leader's `/scratch` |
| (`JOB_BADGE` cap[0]) | A charge-only handle to the node the leader charges a job to: the job's `/scratch`, held until the job ends |
| (`NAMED_CAPS` caps) | The session's named capabilities, each under its name, kept for the session's life: a launch grants copies of them, and every install carries the floor's (`timed`) |
| (`INIT` cap[2]) | The owner root, when the session holds owner storage on disk: `/files`, `/settings`, the containers and the groups |
| (`ADOPT_LEADER` cap[0]) | The view installer over the leader: every launch view is installed through it |
| (`ADOPT_LEADER` cap[1]) | The leader's launcher handle with `LAUNCHER_RIGHT_QUERY` alone: the leader's app is read on it once, and it is deleted |
| (`REFERRALS` cap[0]) | The leader's signal, a Notification capability with the notify right alone: sent when a referral is queued, kept for the session's life |
| (`TICKET` cap[0]) | A launcher's signal, a Notification capability with the notify right alone: sent and deleted when its ticket ends |
| (`SPACES` caps) | The roots of the session's spaces, each under its space's name, kept for the session's life: `/spaces/<name>` is forwarded to the `files/` directory of each |
| (`ADD_VOLUME` cap[0]) | A volume's root, an endpoint capability with Send and Grant: `/volumes/<name>` is forwarded to it, kept for the session's life |

---

## Testing

`compose/` is host-tested: the composition rules (a row of a root the session's tree does not trust
takes no part, each root asked about once, the first root owns an identifier, a second seal hash
refuses it, a shared command is listed only under qualified names, the bounds) and the storage
mapping of `/settings/<identifier>`, a container and a group under the root pin and the instance,
and a launch's holdings (a job's ceiling, a launch's grant in its order of refusals, `/`, read-only
asks, `/tmp`, the trees passed down a job, the own storage its entry declares, the working
directory's refusals, the session's table of groups and its bound, the entries a launch beyond the
ceiling refers, and a server's session view, which withholds a consent-only ask and holds a granted
volume once placed), the rules (the defaults, a grant as its identity's ceiling, the image and
machine grants each taken only at the digest sessiond accepted, a machine grant applied only within
the ceiling's line of its app's root's scope and never to an owner root's app), and the referral
tickets (the quota, the timeout seen without a thread, the ends, the release of a ticket and of its
signal on every path). `tmpfs/` is host-tested: a tree's operations, its bounds, its refusals that
change nothing, and a random walk of operations against a model, with Kani proofs of the page map
and the node references. `apps/` is host-tested: a tree built from a seal's lines and its refusals,
each block checked by its path to its line's root and a file of one block by its hash, a changed,
short or long file and a damaged, missing or short tree file refused, and the decision that refuses
every change, with a property over a request and a tree, its fuzz target's seeds replayed, and Kani
proofs that a block is handed over only after its path checks to the root, that every change is
refused, and that a node id reads back. The request decoders and the gate tables are
`shared/ipc/src/viewd_labels.rs`'s and `shared/namespace-protocol/src/driver.rs`'s, with their
properties, the fuzz targets' seeds, the replay tests and Kani proofs
([shared/ipc/README.md](../../shared/ipc/README.md),
[shared/namespace-protocol/README.md](../../shared/namespace-protocol/README.md)). A boot exercises
the service through sessiond, which creates it for every session; svctest's sessiond phase walks a
session's `/temp`, `/runtime` and `/scratch`, and usertest, the leader of the test profile's
session, keeps files apart in them and binds, connects and pipes through `/runtime`, reads the
library app's files under `/apps`, and finds the file each broken copy of it breaks refused or
absent ([apps/usertest/README.md](../../apps/usertest/README.md) § Session view); it then launches
each of the programs set's launch apps through a job badge, whose child checks what its launch view
lists, absent and read-only, its `/self`, its declared storage, a passed tree and its working
directory, finds each refusal a boot can reach, and, as the leader, refuses a referred launch, lets
a second time out and fills a job's ticket quota (§ Launch views); svctest's sessiond phase finds
the leader's `/self`, container and group in the session view.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/ipc-interface.md](docs/ipc-interface.md) | The endpoints, the labels, the replies |
| [docs/view.md](docs/view.md) | The composition, the tree, the storage mapping, forwarded walks |
| [docs/launch.md](docs/launch.md) | Jobs, launch views, their grant, referrals, install, tree and lifetimes |
| [docs/tmpfs.md](docs/tmpfs.md) | The in-memory trees, their charging, bounds and requests |
| [docs/apps.md](docs/apps.md) | The app trees, their block checks, charging, bounds and requests |
| [services/fs/docs/fs-driver-protocol.md](../fs/docs/fs-driver-protocol.md) | The labels the tmpfs and apps endpoints serve |
| [docs/namespace-model.md](../../docs/namespace-model.md) | § Views: the view rules; § Cross-server entries: forwarded entries |
| [docs/filesystem-layout.md](../../docs/filesystem-layout.md) | § Session view: the names of the session namespace and their storage; § Launch view |
| [docs/application-model.md](../../docs/application-model.md) | § Stores and sets, § Identity: sets, rows and roots; § Asks and declarations, § Launching |
| [docs/session-supervision.md](../../docs/session-supervision.md) | § A session's services: the view service's creation and death |
| [services/procmgr/docs/ipc-interface.md](../procmgr/docs/ipc-interface.md) | `READ_VERIFIED`, `READ_APP_FILE`, `CREATE_FROM_APP`, `QUERY_IDENTITY`, `INSTALL_VIEW`, `OBSERVE` |
| [docs/signing.md](../../docs/signing.md) | § Seals and Sets, § Verifier Discipline: the lines a file is checked against |

---

## Summarized By

[services/README.md](../README.md)
