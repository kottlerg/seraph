# viewd IPC Interface

IPC interface specification for the view service: its four endpoints, sessiond's `INIT`, a
launcher's `RESOLVE_COMMAND` and `RESOLVE_APP`, the namespace labels its node caps serve, and the
fs-driver labels of its tmpfs and apps endpoints. The label values, the request decoders and the
gate table are `shared/ipc/src/viewd_labels.rs`; the reply codes are
`shared/ipc/src/viewd_errors.rs`.

---

## Endpoints

sessiond creates the four endpoints for each session's view service, keeps their originals for
the session's life, and serves the view service a cap on each in its named rounds:

- **The request endpoint**, `viewd.request`, a RECV, whose one receiver is the view service's main
  thread. sessiond holds a SEND badged `SESSIOND_BADGE` (kind 1) for `INIT`; a launcher holds one
  badged `RESOLVER_BADGE` (kind 2) for `RESOLVE_COMMAND` and `RESOLVE_APP`, and sessiond one for
  an app leader's `RESOLVE_APP`.
- **The namespace endpoint**, `viewd.namespace`, from which the view service mints every node cap
  of the view (namespace-protocol's badge: the node in bits 0 to 39, the rights from bit 40, of kind
  0) and on which its namespace threads receive.
- **The tmpfs endpoint**, `viewd.tmpfs`, from which the view service mints the node, open and
  session caps of its in-memory trees and on which its tmpfs thread receives
  ([docs/tmpfs.md](tmpfs.md)).
- **The apps endpoint**, `viewd.apps`, from which the view service mints the node, open and
  session caps of the view's app trees, `/apps/<identifier>`, and on which its apps thread
  receives ([apps.md](apps.md)).

The request and namespace endpoints check each request against one table, `viewd_labels::TABLE`,
before a handler sees it; a refusal is `ipc::gate::REQUEST_REFUSED` with the refusal's code in
`data[0]`. The table's node rows serve kind 0, `INIT`'s kind 1 and `RESOLVE_COMMAND`'s and
`RESOLVE_APP`'s kind 2, so a request on a badge of the wrong kind is refused `WrongKind` by the
gate. A request the gate admits on the endpoint that does not serve its operation
(`ViewOp::endpoint`), such as a namespace label sent on the request endpoint by the endpoint's
unbadged original, is refused `WrongKind` the same way.

| Row | Kind | Data words | Caps |
|---|---|---|---|
| `NS_LOOKUP` (path length in bits 16 to 31) | 0 | 1 to 64 | 0 |
| `NS_STAT` | 0 | 0 | 0 |
| `NS_READDIR` | 0 | 1 | 0 |
| `NS_FORWARD` (path length in bits 16 to 31) | 0 | 1 to 64 | 0 |
| `INIT` (1) | 1 | 2 to `INIT_MAX_WORDS` | 2 to 4 |
| `RESOLVE_COMMAND` (2) | 2 | 2 to `RESOLVE_MAX_WORDS` | 0 |
| `RESOLVE_APP` (3) | 2 | 4 to `RESOLVE_APP_MAX_WORDS` | 0 |

The tmpfs endpoint checks each request against the fs-driver protocol's table,
`namespace_protocol::driver::TABLE`, and answers a refusal `REQUEST_REFUSED` the same way
([shared/namespace-protocol/README.md](../../../shared/namespace-protocol/README.md) § Driver
request table). It serves the `NS_*` and `FS_*` labels of
[services/fs/docs/fs-driver-protocol.md](../../fs/docs/fs-driver-protocol.md) on node and open
caps, apart from `FS_MOUNT` and `FS_UNMOUNT`: no copy of the endpoint is unbadged, so a request
the table admits on the un-badged kind is refused `UNKNOWN_OPCODE`.

The apps endpoint checks each request against the same table, `namespace_protocol::driver::TABLE`,
and answers a refusal `REQUEST_REFUSED` the same way; its requests are in [apps.md](apps.md).

---

## Label 1: `INIT`

Compose the session's view and mint the leader's root. Served once: a second `INIT` after one that
succeeded is refused `ALREADY_INIT`; one that failed leaves the view service uninitialised.

| Word | Content |
|---|---|
| `data[0]` | The view flags: `VIEW_SYSTEM` (bit 0) adds a read-only `/system`, `VIEW_PROGRAMS` (bit 1) a read-only `/programs`, `VIEW_OWNER_IN_MEMORY` (bit 2) keeps the owner storage in memory, in the view's owner tree, `VIEW_MACHINE_SET` (bit 3) carries the machine set |
| `data[1]` | The number of sets, at most `SETS_MAX` (4) |
| `data[2]` | With `VIEW_MACHINE_SET` only: the machine-set mark, the highest machine-set `sequence` a view service reported this boot |
| next words | One name block per set, in the profile's order: a word holding the path's length, 1 to `SET_PATH_MAX` (64) bytes, then the path's bytes, zero-padded to a whole word |
| `caps[0]` | A charge-only handle to the session-scratch node, which `/temp`, `/runtime` and in-memory owner storage are charged to |
| `caps[1]` | A charge-only handle to the jobs node, which `/scratch` is charged to |
| `caps[2]` | The owner root, when the session holds owner storage on disk; none otherwise, and none with `VIEW_OWNER_IN_MEMORY` |
| last cap | With `VIEW_MACHINE_SET` only: a verified-index handle on the machine's provisioning statement (procmgr's `OPEN_INDEX`), after the owner root when there is one |

Each path is a set's install path: absolute, ending `.set`. The view service reads each set
through procmgr's `READ_VERIFIED` in the configuration role under that path, and each of its
sub-listings, checked against its reference's length and SHA-512, at the set's path followed by
`.<index>` ([docs/view.md](view.md) § Composition). With `VIEW_MACHINE_SET`, it then reads the
statement's `apps.set` and its sub-listings through the handle (procmgr's `READ_MEMBER`), and
composes the set after the profile's sets unless its `sequence` is below the mark; a machine set
refused, below the mark or one that cannot be read, does not verify or does not parse, is logged and
fails nothing ([docs/view.md](view.md) § Composition).

Reply `SUCCESS`: `data[0]` the apps `/apps` lists, `data[1]` the names `/commands` lists, `data[2]`
the set rows the composition refused, each logged; `data[3]` the machine set's `sequence` the view
accepted: the set's own when it composed it, the mark when it refused it, and 0 with no
`VIEW_MACHINE_SET`; `caps[0]` the leader's root, a SEND|GRANT node
cap on the root of the view with every namespace right but `ADMIN`. The view service keeps the
charge handles and the owner root for its life, and deletes the verified-index handle once it
has composed the view.

| Code | Meaning |
|---|---|
| `INVALID_ARGUMENT` | A flag outside `VIEW_FLAGS`, an owner root with `VIEW_OWNER_IN_MEMORY`, fewer than two caps, `VIEW_MACHINE_SET` without a handle or a fourth cap without it, `VIEW_MACHINE_SET` without `data[2]`, more than `SETS_MAX` sets, a name block that does not read, a word after the last block, or a path that is not a set's install path |
| `ALREADY_INIT` | The view is composed already |
| `SET_REFUSED` | A set, or one of its sub-listings, cannot be read, does not verify or does not parse; logged |
| `OUT_OF_MEMORY` | The in-memory trees cannot be made, their thread started, or the leader's root or the in-memory owner root minted |

A refused `INIT`'s caps are deleted.

---

## Label 2: `RESOLVE_COMMAND`

Resolve a name of `/commands` to its app and entry, for a launcher to create it with
`CREATE_FROM_APP` ([services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md)
§ Label 39).

| Word | Content |
|---|---|
| `data[0]` | The name's length, 1 to `COMMAND_NAME_MAX` (255, `namespace_protocol::MAX_NAME_LEN`) bytes |
| `data[1]` on | The name's bytes, zero-padded to a whole word |

The view service reads the app's seal from its store directory, checks that the SHA-512 of the
seal's body is the seal hash of the app's row, and takes the entry the command names from it.

Reply `SUCCESS`:

| Part | Content |
|---|---|
| `data[0]` | `RESOLVED_INTERPRETED` (bit 0) when the entry is interpreted |
| `data[1]` on | The app block `CREATE_FROM_APP` takes for an entry: the root pin, the seal hash, the identifier and the entry's name |
| `caps[0]` | The app's store directory, read-only |
| `caps[1]` | When the entry is interpreted, the interpreter's store directory, read-only |

The reply carries no interpreter's block. procmgr reads the interpreter's root pin, identifier and
entry from the app's seal and verifies them itself, so a block the view service sent would be
checked against the seal and add nothing; and with the app's block, a second block would not fit a
message's 64 data words at the longest identifiers and entry names. The interpreter's directory is
the view service's to give, since it is the store directory of the app of the session's sets that
the seal's interpreter names, under that root.

| Code | Meaning |
|---|---|
| `INVALID_ARGUMENT` | The name's block does not read |
| `NOT_INIT` | No `INIT` has composed the view |
| `NOT_FOUND` | `/commands` holds no such name; the entry's interpreter is no app of the view under the seal's root; or a store directory is absent |
| `SEAL_MISMATCH` | The seal's body's SHA-512 is not the row's seal hash, the seal does not parse, or it holds no entry of the command's name |
| `IO_ERROR` | The seal cannot be read, a walk to a store directory fails or does not answer in time, or the app block does not encode |

---

## Label 3: `RESOLVE_APP`

Resolve an entry of an app of the view, named by the app's identifier and the entry's name, for
its creator to create it with `CREATE_FROM_APP`. sessiond resolves an app leader's entry with it
before it creates the leader.

| Word | Content |
|---|---|
| `data[0]` | The identifier's length, 1 to `CREATE_APP_IDENTIFIER_MAX` (255) bytes |
| `data[1]` on | The identifier's bytes, zero-padded to a whole word |
| Then | The entry name's length, 1 to `CREATE_APP_ENTRY_MAX` (64) bytes, then its bytes, zero-padded to a whole word; no word after them |

The view service finds the app among the apps of the view, so an identifier the composition refused
is not found, reads its seal as for `RESOLVE_COMMAND` and takes the named entry from it. A hidden
entry is answered as any other: the answer grants no create, which procmgr decides on the creator's
rights ([services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) § Label 39).

Reply `SUCCESS` as `RESOLVE_COMMAND`'s.

| Code | Meaning |
|---|---|
| `INVALID_ARGUMENT` | A name block does not read, or a word follows the entry's |
| `NOT_INIT` | No `INIT` has composed the view |
| `NOT_FOUND` | The view holds no app of the identifier; its seal holds no entry of the name; the entry's interpreter is no app of the view under the seal's root; or a store directory is absent |
| `SEAL_MISMATCH` | The seal's body's SHA-512 is not the row's seal hash, or the seal does not parse |
| `IO_ERROR` | As for `RESOLVE_COMMAND` |

---

## Namespace labels

Each node cap serves `NS_LOOKUP`, `NS_STAT`, `NS_READDIR` and `NS_FORWARD` through
`namespace_protocol::dispatch_request_or_forward`
([shared/namespace-protocol/README.md](../../../shared/namespace-protocol/README.md)). A walk that
reaches a forwarded entry is forwarded to the server that holds its tree, and its reply is that
server's; the tree and its forwarding are [docs/view.md](view.md)'s. The view's own nodes serve no
file label: a command's file is a name, not a program.

---

## Summarized By

[services/viewd/README.md](../README.md)
