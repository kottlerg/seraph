# viewd

The view service: one per session, it composes the session namespace from the session's sets, the
owner's storage and the session's vfsd root, serves it on its namespace endpoint, keeps the
session's in-memory trees (its tmpfs backend), and resolves a command name to the app that exports
it.

---

## Role

sessiond creates one view service for each session, in the session's services node and before the
session's leader, with the session's vfsd root as its namespace root
([Session Supervision](../../docs/session-supervision.md) § A session's services). It serves three
endpoints, apart, which sessiond makes for it and whose originals sessiond keeps, so the session's
end revokes every capability minted on them
([Session Supervision](../../docs/session-supervision.md) § Per-session endpoints):

- **The request endpoint.** sessiond's `INIT` names the session's sets, the profile's view flags,
  the charge-only handles of the session-scratch node and the jobs node, and the owner root; the
  view service makes its in-memory trees, reads and composes the sets and answers with the leader's
  root, a node cap on the root of the view, which sessiond installs as the leader's namespace root.
  A launcher's `RESOLVE_COMMAND` resolves a name of `/commands` to the block `CREATE_FROM_APP`
  takes and the app's store directory, and `RESOLVE_APP` an app's identifier and an entry's name
  to the same answer, which sessiond takes for an app leader
  ([docs/ipc-interface.md](docs/ipc-interface.md)).
- **The namespace endpoint.** Every node cap of the view is minted on it, and a walk that reaches
  an entry held in another server is forwarded there ([docs/view.md](docs/view.md)).
- **The tmpfs endpoint.** The session's in-memory trees, `/temp`, `/runtime`, `/scratch` and the
  owner storage of a `persist = none` profile, served as a filesystem driver serves its namespace
  endpoint, each charged to a node of the session, with the sockets and FIFOs made in them
  ([docs/tmpfs.md](docs/tmpfs.md)).

Every request on the request and namespace endpoints passes the request gate on one table,
`ipc::viewd_labels::TABLE`; a request whose operation the other endpoint serves is refused as of
the wrong kind. Every request on the tmpfs endpoint passes the request gate on the fs-driver
protocol's table, `namespace_protocol::driver::TABLE`.

The view holds `/apps`, `/commands`, `/files`, `/settings`, `/temp`, `/runtime` and `/scratch`,
with `/system` and `/programs` read-only for the profiles that set the operator option. The
composition rules, the tree, its storage mapping and the forwarded walks are
[docs/view.md](docs/view.md)'s; the in-memory trees, their charging and their bounds are
[docs/tmpfs.md](docs/tmpfs.md)'s.

---

## Source Layout

```
viewd/
├── Cargo.toml
├── README.md
├── compose/               # The composition of a session's sets and its storage paths (host-tested)
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs         # Composer, View, the notices, the qualified names, the storage paths
│       └── tests.rs       # The composition rules and the storage mapping
├── docs/
│   ├── ipc-interface.md   # The endpoints, INIT, RESOLVE_COMMAND, RESOLVE_APP, the namespace labels
│   ├── tmpfs.md           # The in-memory trees, their charging, bounds and requests
│   └── view.md            # The composition, the tree, the storage mapping, forwarded walks
├── src/
│   ├── main.rs            # Startup, the request endpoint's loop, INIT, the namespace threads
│   ├── resolve.rs         # RESOLVE_COMMAND, RESOLVE_APP: the seal read and checked, the reply
│   ├── sets.rs            # The sets read through procmgr's verified read, the notices logged
│   ├── tmpfs/             # The tmpfs backend: the tmpfs endpoint's loop and handlers
│   │   ├── mod.rs         # Tmpfs, its start, the loop, the gate, the dispatch, the undo of a reply
│   │   ├── backend.rs     # The NS_* labels over the trees
│   │   ├── entries.rs     # FS_SESSION, FS_OPEN, FS_CREATE, FS_MKDIR, FS_REMOVE, FS_RENAME
│   │   ├── files.rs       # FS_READ, FS_WRITE, FS_WRITE_MEMORY, FS_TRUNCATE, FS_READ_MEMORY
│   │   ├── pages.rs       # The charged pages, the trees, their ids and bounds, the objects made
│   │   └── rendezvous.rs  # FS_BIND, FS_CONNECT, FS_MKFIFO, FS_OPEN_FIFO_READ, FS_OPEN_FIFO_WRITE
│   ├── tree.rs            # The namespace backend, the forwarded entries' caps, the namespace loop
│   └── walk.rs            # The bounded walks to forwarded directories, made when absent
└── tmpfs/                 # The trees of the tmpfs backend (host-tested)
    ├── Cargo.toml
    └── src/
        ├── lib.rs         # NodeRef, Bounds, Error, Kind, the Source of pages and objects
        ├── data.rs        # A file's data pages and its map of them
        ├── node.rs        # The node records and their slots
        ├── test_source.rs # The host tests' page source
        └── tree.rs        # Tree: the directory, file and rendezvous operations, the held copies
```

---

## Capabilities

| Name | Cap |
|---|---|
| `viewd.request` | The request endpoint's RECV, from sessiond's named rounds |
| `viewd.namespace` | The namespace endpoint, received on and minted from, from sessiond's named rounds |
| `viewd.tmpfs` | The tmpfs endpoint, received on and minted from, from sessiond's named rounds |
| (namespace root) | The session's vfsd root: the sets, the stores, `/system` and `/programs` are walked from it |
| (`INIT` cap[0]) | A charge-only handle to the session-scratch node: `/temp`, `/runtime`, in-memory owner storage |
| (`INIT` cap[1]) | A charge-only handle to the jobs node: `/scratch` |
| (`INIT` cap[2]) | The owner root, when the session holds owner storage on disk: `/files` and `/settings` |

---

## Testing

`compose/` is host-tested: the composition rules (the first root owns an identifier, a second seal
hash refuses it, a shared command is listed only under qualified names, the bounds) and the storage
mapping of `/settings/<identifier>`. `tmpfs/` is host-tested: a tree's operations, its bounds,
its refusals that change nothing, and a random walk of operations against a model, with Kani proofs
of the page map and the node references. The request decoders and the gate tables are
`shared/ipc/src/viewd_labels.rs`'s and `shared/namespace-protocol/src/driver.rs`'s, with their
properties, the fuzz targets' seeds, the replay tests and Kani proofs
([shared/ipc/README.md](../../shared/ipc/README.md),
[shared/namespace-protocol/README.md](../../shared/namespace-protocol/README.md)). A boot exercises
the service through sessiond, which creates it for every session; svctest's sessiond phase walks a
session's `/temp`, `/runtime` and `/scratch`, and usertest, the leader of the test profile's
session, keeps files apart in them and binds, connects and pipes through `/runtime`
([programs/usertest/README.md](../../programs/usertest/README.md) § Session view).

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/ipc-interface.md](docs/ipc-interface.md) | The endpoints, the labels, the replies |
| [docs/view.md](docs/view.md) | The composition, the tree, the storage mapping, forwarded walks |
| [docs/tmpfs.md](docs/tmpfs.md) | The in-memory trees, their charging, bounds and requests |
| [services/fs/docs/fs-driver-protocol.md](../fs/docs/fs-driver-protocol.md) | The labels the tmpfs endpoint serves |
| [docs/namespace-model.md](../../docs/namespace-model.md) | § Views: the view rules; § Cross-server entries: forwarded entries |
| [docs/filesystem-layout.md](../../docs/filesystem-layout.md) | § Session view: the names of the session namespace and their storage |
| [docs/application-model.md](../../docs/application-model.md) | § Stores and sets, § Identity: sets, rows and roots |
| [docs/session-supervision.md](../../docs/session-supervision.md) | § A session's services: the view service's creation and death |
| [services/procmgr/docs/ipc-interface.md](../procmgr/docs/ipc-interface.md) | `READ_VERIFIED`, `CREATE_FROM_APP` |

---

## Summarized By

[services/README.md](../README.md)
