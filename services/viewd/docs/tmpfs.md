# viewd tmpfs Backend

The view service's in-memory trees: `/temp`, `/runtime`, `/scratch`, and the owner storage of a
session whose profile keeps none (`persist = none`). They are served on the tmpfs endpoint as a
filesystem driver serves its namespace endpoint, charged to nodes of the session, and gone with the
view service at the session's end. The trees are the host-tested `viewd-tmpfs` crate
(`services/viewd/tmpfs/`); the endpoint, the sessions and the pages are `src/tmpfs/`.

---

## Trees

| Tree | Id | View entry | Charged to | Bounds |
|---|---|---|---|---|
| The session scratch | 1 | `/temp` | the session-scratch node | `TREE_NODES` nodes; the session-scratch node's max |
| The rendezvous tree | 2 | `/runtime` | the session-scratch node | `TREE_NODES` nodes; the session-scratch node's max |
| The leader's job scratch | 3 | `/scratch` | the jobs node | `TREE_NODES` nodes, `SCRATCH_PAGES` pages; the jobs node's max |
| The owner tree | 4 | `/files`, `/settings` | the session-scratch node | `TREE_NODES` nodes; the session-scratch node's max |

`TREE_NODES` is 4096 nodes a tree, its root and its held copies included, and `SCRATCH_PAGES` 4096
pages (16 MiB), the record, index and data pages of `/scratch` together (`src/tmpfs/pages.rs`;
[docs/limits.md](../../../docs/limits.md) § Other services). The owner tree is made only for a
session whose `INIT` sets `VIEW_OWNER_IN_MEMORY`, with its `files` directory made; the view
forwards `/files` and `/settings` to it as it forwards them to an owner root on disk
([view.md](view.md) § The tree), and `/settings` makes its directories in it when first walked.

`/runtime` is a tree of its own beside `/temp`, not a directory under it, so nothing a client
does in `/temp` reaches it. A file made in one tree is absent from every other.

The rules a tree keeps (`services/viewd/tmpfs/src/lib.rs`):

- **Names.** An entry's name is one `namespace_protocol::validate_name` takes, at most
  `NAME_MAX` bytes; a directory holds a name at most once.
- **Ids.** A node is named by its tree (bits 32 to 39 of its node id), its slot (bits 0 to 15) and
  the slot's generation (bits 16 to 31). A removed node's slot takes the next generation, so a cap
  on it names nothing, and a slot whose generation is spent is never used again.
- **Bounds.** A create past the node bound is refused `NO_SPACE`, a page past the page bound or
  past its store's window `NO_SPACE`, and a page the node's max refuses `LIMIT`. A refused write
  or truncate leaves the file's bytes and size as they were.
- **Files.** A file reads as the bytes written to it, and as zeros where no write reached below
  its size; no page is held past its end. A file holds at most `FILE_PAGES_MAX` pages.
- **Rename.** An entry is renamed within its directory, onto a name the directory does not hold.

---

## Charging

Every page a tree holds, its node records, its index pages and its file data, is a one-page grant
from memmgr charged to the tree's node through a charge-only handle (`REQUEST_CHARGE_NODE`,
`fs_session::charged::request_page`); the view service's own node pays for none of it. `INIT`
carries the two handles ([ipc-interface.md](ipc-interface.md) § Label 1: `INIT`):

- **The session-scratch node**, which sessiond makes under the session's jobs node with a max of
  the session-scratch quota, a quarter of the jobs node's max
  ([Session Supervision](../../../docs/session-supervision.md) § A session's memory). `/temp`,
  `/runtime` and the owner tree are charged to it, and the index of the tmpfs sessions too.
- **The jobs node**, to which the leader's job is charged: `/scratch` is the leader's, so it is
  charged where the leader's own memory is.

A tree page past a node's max is refused, and the request that needed it answers `LIMIT`, changing
nothing. Each tree store maps its pages into a window of the view service's address space,
`TREE_WINDOW_PAGES` (1 GiB): one for the trees charged to the session-scratch node, one for
`/scratch`. A node whose max is above its window, or unset, is bound by the window instead, and a
tree page past it answers `NO_SPACE`, as a tree's own bounds do
([docs/limits.md](../../../docs/limits.md) § Other services). A page memmgr refuses for want of
memory answers `OUT_OF_MEMORY` (fs-driver-protocol.md § Refusals: memory, bounds, and failures). The
tmpfs sessions and their opens are charged to each client's own node, through the charge-only handle
its `FS_SESSION` carries, as every filesystem driver charges them
([services/fs/session/README.md](../../fs/session/README.md)).

Each grant the view service holds takes a slot of its `CSpace`, so the tmpfs thread holds the
`CSpace` 64 slots above its use before it takes a page, and tops it up by 256 slots from the view
service's own node when it is short (`CSPACE_LOW_WATER`, `CSPACE_TOPUP_SLOTS`).

The trees end with the view service: its death returns every grant, and the session's end
destroys the session-scratch node with the session's other nodes.

---

## Requests

The tmpfs endpoint, `viewd.tmpfs`, is the third of the view service's endpoints
([ipc-interface.md](ipc-interface.md) § Endpoints). Every node, open and session cap of the trees
is minted on it; sessiond keeps its original, so the session's end revokes them all. The view's
`/temp`, `/runtime` and `/scratch` are forwarded entries whose caps are the roots of their trees,
minted with `LOOKUP`, `READDIR`, `STAT`, `READ`, `WRITE` and `MUTATE_DIR` ([view.md](view.md)
§ Forwarded walks).

Every request passes the request gate on `namespace_protocol::driver::TABLE` before a handler sees
it, and a refusal answers `REQUEST_REFUSED` with its code. The labels and their replies are the
fs-driver protocol's
([services/fs/docs/fs-driver-protocol.md](../../fs/docs/fs-driver-protocol.md)):

- **Node caps.** `NS_LOOKUP`, `NS_STAT`, `NS_READDIR` through
  `namespace_protocol::dispatch_request`; `FS_SESSION`, `FS_OPEN`, `FS_CREATE` with its open
  flags, `FS_MKDIR`, `FS_REMOVE`, `FS_RENAME`, `FS_READ`, `FS_WRITE`, `FS_WRITE_MEMORY` and
  `FS_TRUNCATE`. A file's cap carries at most `STAT`, `READ`, `WRITE` and `EXEC`.
- **Open caps.** `FS_READ`, `FS_WRITE`, `FS_WRITE_MEMORY`, `FS_TRUNCATE`, `FS_READ_MEMORY`,
  `FS_RELEASE_MEMORY` and `FS_CLOSE`.
- **The un-badged kind.** `FS_MOUNT` and `FS_UNMOUNT` answer `UNKNOWN_OPCODE`: the tmpfs
  endpoint is no vfsd mount, and no copy of it is un-badged.

A removal closes every open of the removed file, and its held copies go back to its tree.

- **`FS_WRITE_MEMORY`.** The client's page is mapped read-only through a map-only copy of its
  cap, its bytes read once into the view service's heap (docs/coding-standards.md § Peer-Writable
  Memory), and unmapped before the tree is written; the page's cap goes back in every reply.
- **`FS_READ_MEMORY`.** The reply's page is a copy of the file's page, taken from the tree's
  node and counted in its bounds, held on the open under the request's cookie until
  `FS_RELEASE_MEMORY`, the open's close or the session's end. A later write or truncate of the
  file never changes a page a client has mapped, and a removed file's held copies outlive it only
  until they are released. An open holds at most 16 copies (`HOLDS_PER_OPEN`); one more is
  refused `TOO_MANY_OPEN`.
- **An undelivered reply.** A reply that hands over an open, a session or a held copy and is not
  delivered is undone: the open closed, the session ended, the copy released.

---

## Threads and locks

One thread receives on the tmpfs endpoint, so the trees see one request at a time. The trees and
the tmpfs sessions each sit under a lock, taken sessions first: a released held copy goes back to
its tree with the sessions locked (`fs_session::Driver::release_backing`), so no handler takes
the sessions' lock while it holds the trees'. A namespace thread's walk to an in-memory tree is a
forwarded call to the tmpfs endpoint, never a lock it shares with the tmpfs thread.

---

## Summarized By

[services/viewd/README.md](../README.md)
