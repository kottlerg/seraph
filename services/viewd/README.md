# viewd

The view service: one per session, it composes the session namespace from the session's sets, the
owner's storage and the session's vfsd root, serves it on its namespace endpoint, and resolves a
command name to the app that exports it.

---

## Role

sessiond creates one view service for each session, in the session's services node and before the
session's leader, with the session's vfsd root as its namespace root
([Session Supervision](../../docs/session-supervision.md) § A session's services). It serves two
endpoints, apart, which sessiond makes for it and whose originals sessiond keeps, so the session's
end revokes every capability minted on them
([Session Supervision](../../docs/session-supervision.md) § Per-session endpoints):

- **The request endpoint.** sessiond's `INIT` names the session's sets, the profile's view flags
  and the owner root; the view service reads and composes the sets and answers with the leader's
  root, a node cap on the root of the view, which sessiond installs as the leader's namespace root.
  A launcher's `RESOLVE_COMMAND` resolves a name of `/commands` to the block `CREATE_FROM_APP`
  takes and the app's store directory, and `RESOLVE_APP` an app's identifier and an entry's name
  to the same answer, which sessiond takes for an app leader
  ([docs/ipc-interface.md](docs/ipc-interface.md)).
- **The namespace endpoint.** Every node cap of the view is minted on it, and a walk that reaches
  an entry held in another server is forwarded there ([docs/view.md](docs/view.md)).

Every request on either endpoint passes the request gate on one table,
`ipc::viewd_labels::TABLE`; a request whose operation the other endpoint serves is refused as of
the wrong kind.

The view holds `/apps`, `/commands`, `/files` and `/settings`, with `/system` and `/programs`
read-only for the profiles that set the operator option. The composition rules, the tree, its
storage mapping and the forwarded walks are [docs/view.md](docs/view.md)'s.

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
│   └── view.md            # The composition, the tree, the storage mapping, forwarded walks
└── src/
    ├── main.rs            # Startup, the request endpoint's loop, INIT, the namespace threads
    ├── resolve.rs         # RESOLVE_COMMAND, RESOLVE_APP: the seal read and checked, the reply
    ├── sets.rs            # The sets read through procmgr's verified read, the notices logged
    ├── tree.rs            # The namespace backend, the forwarded entries' caps, the namespace loop
    └── walk.rs            # The bounded walks to forwarded directories, made when absent
```

---

## Capabilities

| Name | Cap |
|---|---|
| `viewd.request` | The request endpoint's RECV, from sessiond's named rounds |
| `viewd.namespace` | The namespace endpoint, received on and minted from, from sessiond's named rounds |
| (namespace root) | The session's vfsd root: the sets, the stores, `/system` and `/programs` are walked from it |
| (`INIT` cap[0]) | The owner root, when the session holds owner storage: `/files` and `/settings` |

---

## Testing

`compose/` is host-tested: the composition rules (the first root owns an identifier, a second seal
hash refuses it, a shared command is listed only under qualified names, the bounds) and the storage
mapping of `/settings/<identifier>`. The request decoders and the gate table are
`shared/ipc/src/viewd_labels.rs`'s, with their property, the fuzz target's seeds, the replay test
and Kani proofs ([shared/ipc/README.md](../../shared/ipc/README.md)). A boot exercises the service
through sessiond, which creates it for every session.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/ipc-interface.md](docs/ipc-interface.md) | The endpoints, the labels, the replies |
| [docs/view.md](docs/view.md) | The composition, the tree, the storage mapping, forwarded walks |
| [docs/namespace-model.md](../../docs/namespace-model.md) | § Views: the view rules; § Cross-server entries: forwarded entries |
| [docs/filesystem-layout.md](../../docs/filesystem-layout.md) | § Session view: the names of the session namespace and their storage |
| [docs/application-model.md](../../docs/application-model.md) | § Stores and sets, § Identity: sets, rows and roots |
| [docs/session-supervision.md](../../docs/session-supervision.md) | § A session's services: the view service's creation and death |
| [services/procmgr/docs/ipc-interface.md](../procmgr/docs/ipc-interface.md) | `READ_VERIFIED`, `CREATE_FROM_APP` |

---

## Summarized By

[services/README.md](../README.md)
