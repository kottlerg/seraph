# viewd tmpfs Backend

The view service's in-memory trees: `/temp`, `/runtime`, the leader's `/scratch` and each job's, and
the owner storage of a session whose profile keeps none (`persist = none`). They are served on the
tmpfs endpoint as a filesystem driver serves its namespace endpoint, charged to nodes of the
session, and gone with the view service at the session's end, a job's tree with its job. The trees
are the host-tested `viewd-tmpfs` crate (`services/viewd/tmpfs/`); the endpoint, the sessions and
the pages are `src/tmpfs/`.

---

## Trees

| Tree | Id | View entry | Charged to | Bounds |
|---|---|---|---|---|
| The session scratch | 1 | `/temp` | the session-scratch node | `TREE_NODES` nodes; the session-scratch node's max |
| The rendezvous tree | 2 | `/runtime` | the session-scratch node | `TREE_NODES` nodes; the session-scratch node's max |
| The leader's job scratch | 3 | `/scratch` | the jobs node | `TREE_NODES` nodes, `SCRATCH_PAGES` pages; the jobs node's max |
| The owner tree | 4 | `/files`, `/settings` | the session-scratch node | `TREE_NODES` nodes; the session-scratch node's max |
| A job's scratch | 5 to 22, one a job | a launch view's `/scratch` | the job's node | `TREE_NODES` nodes, `SCRATCH_PAGES` pages; the job's node's max |

`TREE_NODES` is 4096 nodes a tree, its root included, and `SCRATCH_PAGES` 4096
pages (16 MiB), the record, index, data and object pages of a `/scratch` together
(`src/tmpfs/pages.rs`; [docs/limits.md](../../../docs/limits.md) § Other services). A job's tree
lives as its job does (§ A job's scratch). The owner tree
is made only for a session whose `INIT` sets `VIEW_OWNER_IN_MEMORY`, with its `files` directory
made; the view
forwards `/files` and `/settings` to it as it forwards them to an owner root on disk
([view.md](view.md) § The tree), and `/settings` makes its directories in it when first walked.

`/runtime` is a tree of its own beside `/temp`, not a directory under it, so nothing a client
does in `/temp` reaches it. A file made in one tree is absent from every other.

The rules a tree keeps (`services/viewd/tmpfs/src/lib.rs`):

- **Names.** An entry's name is one `namespace_protocol::validate_name` takes, at most
  `NAME_MAX` bytes; a directory holds a name at most once.
- **Ids.** A node is named by its tree (bits 32 to 39 of its node id), its slot (bits 0 to 15) and
  the slot's generation (bits 16 to 31). A removed node's slot takes the next generation, so a cap
  on it names nothing, and a slot whose generation is spent is never used again. A tree that takes
  the id of an ended tree starts each slot at the generation after the last one the ended tree's
  slot took (`Tree::end`, `Source::first_generation`), so a cap on a node of the ended tree names
  nothing in the later one. It passes over each slot an ended tree spent and keeps no record for it,
  so its record pages are those of its own nodes. A record links others by their places in the
  record array, not by their slots.
- **Bounds.** A create past the node bound is refused `NO_SPACE`, a page past the page bound or
  past its store's window `NO_SPACE`, and a page the node's max refuses `LIMIT`. A refused write
  or truncate leaves the file's bytes and size as they were.
- **Files.** A file reads as the bytes written to it, and as zeros where no write reached below
  its size; no page is held past its end. A file holds at most `FILE_PAGES_MAX` pages.
- **Rename.** An entry is renamed within its directory, onto a name the directory does not hold.
- **Kinds.** A tree holds directories, files, sockets and FIFOs. A socket or a FIFO holds no
  bytes: its record keeps the object its kernel objects are (§ Sockets and FIFOs), whose pages,
  one for a socket and two for a FIFO, the tree counts against its page bound until the object
  ends. A refused make or renewal takes no page.

---

## Charging

Every page a tree holds, its node records, its index pages, its file data and its sockets' and
FIFOs' pages, is a one-page grant
from memmgr charged to the tree's node through a charge-only handle (`REQUEST_CHARGE_NODE`,
`fs_session::charged::request_page`); the view service's own node pays for none of it. `INIT`
carries the two handles ([ipc-interface.md](ipc-interface.md) § Label 1: `INIT`):

- **The session-scratch node**, which sessiond makes under the session's jobs node with a max of
  the session-scratch quota, a quarter of the jobs node's max
  ([Session Supervision](../../../docs/session-supervision.md) § A session's memory). `/temp`,
  `/runtime` and the owner tree are charged to it, and the index of the tmpfs sessions too.
- **The jobs node**, to which the leader's job is charged: the session view's `/scratch` is the
  leader's, so it is charged where the leader's own memory is.

A job's `/scratch` is charged to the node whose charge-only handle the leader's `JOB_BADGE` carried
([ipc-interface.md](ipc-interface.md) § Label 4: `JOB_BADGE`), the node the leader charges the
job to; the view service holds the handle until the job's end and then deletes it.

A tree page past a node's max is refused, and the request that needed it answers `LIMIT`, changing
nothing. Each tree store maps its pages into a window of the view service's address space,
`TREE_WINDOW_PAGES` (1 GiB): one for the trees charged to the session-scratch node, one for the
leader's `/scratch`; and one of `SCRATCH_PAGES` for each job tree id, reserved when a job first
takes the id and kept for the view service's life. A node whose max is above its window, or unset,
is bound by the window instead, and a tree page past it answers `NO_SPACE`, as a tree's own bounds
do ([docs/limits.md](../../../docs/limits.md) § Other services). The ring page of an ended FIFO that
an end still maps is no page of the tree's or the window's, and the node's max alone bounds it (§
Sockets and FIFOs, The end of an object). A page memmgr refuses for want of memory answers
`OUT_OF_MEMORY` (fs-driver-protocol.md § Refusals: memory, bounds, and failures). The tmpfs sessions
and their opens are charged to each client's own node, through the charge-only handle its
`FS_SESSION` carries, as every filesystem driver charges them
([services/fs/session/README.md](../../fs/session/README.md)). What the view service holds itself
for them, their capability slots and liveness objects, it bounds for the tmpfs endpoint and the apps
endpoint apart, as two clients of `fs_session::tally`: each may hold at most as many slots as its
window below has pages, and a quarter as many sessions, and past that `FS_SESSION`, `FS_OPEN` and
`FS_READ_MEMORY` are refused `TOO_MANY_OPEN` there while the other endpoint is served. It does not
tell the clients of one endpoint apart.

The sessions' pages and the pages lent to them map into a window of the view service's address
space, one for the tmpfs endpoint and one for the apps endpoint, each of as many pages as the jobs
node's max, which the view service asks memmgr at `INIT`, and at most `SESSION_WINDOW_PAGES_MAX`
(16 GiB) (`viewd_tmpfs::session_pages`). The session's clients are charged beneath that node, so a
client's own node refuses it before it fills the window every client's sessions share. The index of
the sessions has a window beside it that the index of a full one fits
(`viewd_tmpfs::index_pages`). The index takes at most two 4-byte heads for a session or an open,
three while it grows, against the 64 or 128 bytes its client's node pays for the record. An index
page the session-scratch node refuses leaves the index as it is, its chains longer, and
refuses nobody but a session made before the index has its first page.

Each grant the view service holds takes a slot of its `CSpace`, so the tmpfs thread holds the
`CSpace` 64 slots above its use before it takes a page, and tops it up by 256 slots from the view
service's own node when it is short (`CSPACE_LOW_WATER`, `CSPACE_TOPUP_SLOTS`).

The trees end with the view service: its death returns every grant, and the session's end
destroys the session-scratch node with the session's other nodes. A job's tree ends earlier, with
its job (§ A job's scratch).

---

## Requests

The tmpfs endpoint, `viewd.tmpfs`, is the third of the view service's endpoints
([ipc-interface.md](ipc-interface.md) § Endpoints). Every node, open and session cap of the trees
is minted on it; sessiond keeps its original, so the session's end revokes them all. The view's
`/temp`, `/runtime` and `/scratch` are forwarded entries whose caps are the roots of their trees,
a launch view's `/scratch` its job's,
minted with `LOOKUP`, `READDIR`, `STAT`, `READ`, `WRITE` and `MUTATE_DIR` ([view.md](view.md)
§ Forwarded walks).

Every request passes the request gate on `namespace_protocol::driver::TABLE` before a handler sees
it, and a refusal answers `REQUEST_REFUSED` with its code. The labels and their replies are the
fs-driver protocol's
([services/fs/docs/fs-driver-protocol.md](../../fs/docs/fs-driver-protocol.md)):

- **Node caps.** `NS_LOOKUP`, `NS_STAT`, `NS_READDIR` through
  `namespace_protocol::dispatch_request`; `FS_SESSION`, `FS_OPEN`, `FS_CREATE` with its open
  flags, `FS_MKDIR`, `FS_REMOVE`, `FS_RENAME`, `FS_READ`, `FS_WRITE`, `FS_WRITE_MEMORY` and
  `FS_TRUNCATE`; `FS_BIND`, `FS_CONNECT`, `FS_MKFIFO`, `FS_OPEN_FIFO_READ` and
  `FS_OPEN_FIFO_WRITE` (§ Sockets and FIFOs). A file's cap carries at most `STAT`, `READ`,
  `WRITE` and `EXEC`, a socket's `STAT` and `WRITE`, and a FIFO's `STAT`, `READ` and `WRITE`.
- **Open caps.** `NS_STAT` of the open's file, `FS_READ`, `FS_WRITE`, `FS_WRITE_MEMORY`,
  `FS_TRUNCATE`, `FS_READ_MEMORY`, `FS_RELEASE_MEMORY` and `FS_CLOSE`.
- **The un-badged kind.** `FS_MOUNT`, `FS_UNMOUNT`, `FS_ADD_SESSION_ENDPOINT` and
  `FS_END_SESSION_ENDPOINT` answer `UNKNOWN_OPCODE`: the tmpfs endpoint is no vfsd mount, and no
  cap on it handed out of the view service is un-badged. The one un-badged SEND is the donation-end
  thread's, whose wake call the gate refuses (§ Threads and locks).

A removal closes every open of the removed file, and the pages lent on them go back; a
removed socket or FIFO takes its kernel objects with it (§ Sockets and FIFOs).

- **`FS_WRITE_MEMORY`.** The client's page is mapped read-only through a map-only copy of its
  cap, its bytes read once into the view service's heap (docs/coding-standards.md § Peer-Writable
  Memory), and unmapped before the tree is written; the page's cap goes back in every reply.
- **An append.** The trees' lock is held from the read of the file's size to the write, so the
  payload lands at the file's end whatever other requests are served.
- **`FS_READ_MEMORY`.** The reply lends a page of its own holding a copy of the file's page, as
  every driver of the protocol does ([fs-driver-protocol.md](../../fs/docs/fs-driver-protocol.md)
  § Label 7; `fs_session::request::lend_page`). It is charged to the client's node, through
  the charge-only handle of the open's session, and counts in no bound of the tree, so a client with
  `READ` alone takes nothing from the tree's node, its pages or its slots. The view service keeps no
  page past its release: each goes back to memmgr.
- **An undelivered reply.** A reply that hands over an open, a session, a page or a new socket and
  is not delivered is undone: the open closed, the session ended, the page released, the socket
  removed.

---

## Sockets and FIFOs

`/runtime` is where a session's programs meet, though every tree holds sockets and FIFOs alike.
The labels are the fs-driver protocol's
([fs-driver-protocol.md](../../fs/docs/fs-driver-protocol.md) § Sockets and FIFOs), served by
`src/tmpfs/rendezvous.rs`; the objects are made and ended by the tree's page store
(`src/tmpfs/pages.rs`), through the `viewd_tmpfs::Source` trait, so their pages are charged to
the tree's node as its other pages are.

- **A socket** is an endpoint the view service retypes from a page granted to it, created anchored
  beneath a cap of the socket's own, which is derived from the view service's copy of the tmpfs
  endpoint (§ The session's end, below). The page's own cap is deleted once the endpoint is made:
  the endpoint keeps the page, and the page's region id gives it back. `FS_BIND` hands the binder
  the only receive cap on it; each `FS_CONNECT` hands out a send cap badged with the socket's next
  connection number, which its record keeps and never repeats. The view service keeps the socket's
  own cap, whose revoke ends the binder's cap and every connection's, and a send cap to derive the
  connections' from.
- **A socket without its binder.** Once the binder has died or deleted its receive cap, no
  receiver is left, so a call that waits on a connection, and every later one, returns
  `NoReceiver` ([ipc-design.md](../../../docs/ipc-design.md) § Endpoints). The name stands until it
  is removed, and `FS_CONNECT` on it still answers.
- **A FIFO** is one pipe: a ring page, mapped in the view service's tree window, whose SPSC header
  the view service writes when it makes the pipe, and the `data` and `space` notifications, retyped
  from a second page and created anchored as a socket's endpoint is, beneath a cap of the FIFO's
  own, whose revoke ends every cap handed out on either. Each open hands out the ring page, the
  notification its end waits on and the one it rings.
- **A spent pipe.** An open reads the ring header's `closed` flag, which an end sets when it
  closes, once, through an atomic load it only compares with zero, since the ends write that page
  too (docs/coding-standards.md § Peer-Writable Memory). A set flag makes the FIFO a new pipe
  before the open answers, and the spent one is ended.
- **The end of an object.** Removing the node, or renewing its pipe, revokes every cap handed out on
  its objects, deletes them and gives their pages back, so a removed name reaches nobody. A holder
  derives what it likes from such a cap, so the thread that ends the object makes at most
  `fs_session::ends::FIRST_CALLS` calls a request, or an ended tree, for them
  ([services/fs/session/README.md](../../fs/session/README.md#ends) § Ends), and the view service's
  reaper ends the rest and gives those pages back after it. Its places are promised before the
  objects are made, and a node it has no place for is refused `OUT_OF_MEMORY`. A FIFO's ring page
  goes back to memmgr with them, as a lent page does, though an end may still map it: revoking a cap
  leaves its holder's mapping, so an end never faults on its ring, and memmgr keeps the page out of
  its pool, charged to the tree's node, until no address space maps it
  ([memory-pool.md](../../memmgr/docs/memory-pool.md#reclamation) § Reclamation). The view service
  keeps no page, capability or record of an ended object, so what ends keep mapped adds no work to a
  later request, and the end of a job's tree leaves nothing for another to give back.
- **The session's end.** The view service creates a socket's endpoint and a FIFO's notifications
  beneath its copy of the tmpfs endpoint, which sessiond derives from the original it keeps
  ([capability-model.md](../../../docs/capability-model.md) § Object Creation). At the session's
  end sessiond revokes that original, which ends every cap handed out on the objects, wherever it
  went, and the objects with them: a caller blocked on a socket returns `NoReceiver`, as its
  endpoint has no receive cap left, and a thread waiting on a FIFO's notification returns
  `Interrupted`. A wait-set membership holds no reference on its source, so an object a holder
  keeps in a wait set is freed with the others and leaves the set
  ([ipc-internals.md](../../../core/kernel/docs/ipc-internals.md) § Wait Set Add/Remove). A ring
  page is a grant taken through a charge-only handle, so memmgr revokes every copy handed out of
  it at the view service's death, and the page joins the free pool once no address space maps it;
  a mapping an end made earlier stays until the end unmaps it
  ([memmgr's IPC interface](../../memmgr/docs/ipc-interface.md)).

---

## A job's scratch

Each job the view service holds has a `/scratch` of its own, which every launch view of the job
forwards its `/scratch` to, read and write ([launch.md](launch.md) § The launch view's tree):

- **Its start.** A `JOB_BADGE` makes the job's tree, its root included, on a job tree id no
  job holds, before it records the job; a refused `JOB_BADGE` ends the tree it made and deletes
  the handle. A `JOB_BADGE` that finds no usable id is refused `LIMIT`. There are
  `JOBS_MAX` + 2 ids: one for each job held, one for a `JOB_BADGE` whose job is not yet
  recorded, and one for a job whose record is freed and whose tree the drain thread is ending.
- **Its end.** At the job's end ([launch.md](launch.md) § Lifetimes) the view service ends the job's
  badges, with at most `FIRST_CALLS` calls and the rest on its reaper, then, with the tmpfs sessions
  locked, closes every open of the tree's nodes in every session, the pages lent on them given back,
  and ends the tree: its sockets' and FIFOs' objects ended, its pages given back, and the generation
  each slot takes next kept for the id's next tree (§ Trees, Ids). It then deletes the job's charge
  handle and drops the cap the view held for the job's `/scratch`. A request on a node of the tree
  is refused from then on, `INVALID_BADGE` on an `FS_*` label and `NotFound` on an `NS_*` label, in
  every process that holds a cap on one, and a walk to the `/scratch` of a view of the job finds it
  absent.
- **Its id.** A job tree id is reused by later jobs. Each id keeps the next generation of each slot
  an ended tree of it took (`viewd_tmpfs::Generations`), two bytes a slot in the view service's
  heap, charged to the session's services node: at most `viewd_tmpfs::NODES_MAX` (65535) slots,
  128 KiB an id, since a tree holds `TREE_NODES` nodes at once but never takes again a slot whose
  generations it spent. An id with fewer than `TREE_NODES` slots left unspent, or whose generations
  could not be kept, is not used again, so a job that holds an id can hold `TREE_NODES` nodes.

---

## Threads and locks

One more thread waits for memmgr's donation-end signal
([memmgr's IPC interface](../../memmgr/docs/ipc-interface.md) § Label 34), which the view service
registers for once at `INIT`, for the tmpfs and the apps endpoint together, since memmgr keeps one
registration a process (`fs_session::donation`, `main.rs`). At a signal it marks a sweep on both
endpoints, then wakes each with a call. The endpoint's thread takes its mark after its turn's reply
and ends every session whose client holds no copy of its liveness cap any more, so a client that is
gone gives back what it held here without another client's `FS_SESSION`. Without the registration,
logged, those sessions end at the endpoint's next sweep on `FS_SESSION`
([fs-driver-protocol.md](../../fs/docs/fs-driver-protocol.md) § Label 23). The marks come before the
wakes, so a signal reaches both; the next signal waits for the wakes, up to one request of the apps
endpoint ([apps.md](apps.md) § Threads and locks).

A third is the reaper (`fs_session::ends`), one for the tmpfs, the apps endpoint and the badges of
jobs and launch views, which `INIT` starts before them, its stack held from its start: it ends what
a client derived from a capability of theirs past the calls the thread that ends the capability
makes itself, one `SYS_CAP_REVOKE` of each such capability in turn, with none of the locks below
held.

One thread receives on the tmpfs endpoint, so the trees see one request at a time; the view
service's request thread makes a job's tree on a `JOB_BADGE`, and the launch drain thread ends it at
the job's end, each with the trees locked. The tmpfs sessions, the lent pages among them, and the
trees each sit under a lock. A read copies the file's page into the page it lends with the sessions
locked, and a job tree's end holds the sessions' lock from the close of the tree's opens to the end
of the tree, so the order is sessions, then the trees, and no handler takes the sessions' lock while
it holds another. A cap on a socket's or a FIFO's object is derived with the trees locked, in the
step that reads the object, so the end of a job's tree either ends it with the object or has ended
the object before the request reads it. A namespace thread's walk to an in-memory tree is a
forwarded call to the tmpfs endpoint, never a lock it shares with the tmpfs thread.

---

## Summarized By

[services/viewd/README.md](../README.md)
