# viewd App Trees

The view service's `/apps/<identifier>`: each app of the view a read-only tree of the files its seal
lists, served from the app's directory in its store on the apps endpoint, as a filesystem driver
serves its namespace endpoint. Every byte a client reads has been checked against the seal's line
for its file first ([docs/signing.md](../../../docs/signing.md) § Principles). The trees,
their block checks and the decision of which requests they serve are the host-tested `viewd-apps`
crate (`services/viewd/apps/`); the endpoint, the store reads, the sessions and the pages are
`src/apps/`.

---

## Trees

An app's tree is its seal's lines: a directory for each directory a line's path names, a file for
each line, of the line's length. Nothing else in the app's store directory is in it: the seal, its
sub-listings and any file no line names are absent from the tree, whatever the store holds.

At a tree's first reach, by any request on a node of it, the view service has procmgr verify the
seal: a `READ_APP_FILE` of the app's directory under the row's pin and seal hash for the path
`seal`, a name no seal a store holds lists (`objsig::app::store::is_reserved`). procmgr looks a path
up in the seal only once the directory's seal verifies in the app role under the pin and its body's
SHA-512 is the seal hash
([services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) § `READ_APP_FILE`,
steps 5 and 6), so its `NOT_IN_SEAL` answers that the seal verified, with no file read; any refusal
before the lookup leaves the app with no tree. The verification is kept for the view's life. The
view service then reads `seal` and its sub-listings from the store itself, checks the body's SHA-512
against the seal hash, the identifier the seal states against the row's, and each sub-listing
against its reference (`objsig::app::Listing::open`), so the lines it builds the tree from are those
procmgr verified, and builds the tree (`viewd_apps::Index`).

A tree refuses a seal that lists more than `LINES_MAX` (1024) lines, or whose directories and
files make more than `NODES_MAX` (4096) nodes, a seal whose paths put a file where a directory is,
and a name the namespace protocol does not carry. A refused tree is logged, and every request on
its app answers as for an app with no tree: `IO_ERROR` for an `FS_*` label, `NsError::IoError`
for an `NS_*` one. The last `TREES_HELD` (4) trees reached are held; another is built again from
the store when reached, to the same node numbers, since a tree is a function of its lines.

A node's id names its app, by its index in the view, and its node in the app's tree
(`viewd_apps::AppNode`, 24 bits of node), so a node cap of one app reaches no other's tree. The
view's `/apps/<identifier>` entry is a forwarded entry whose cap is the root of the app's tree,
minted on the apps endpoint with `LOOKUP`, `READDIR`, `STAT`, `READ` and `EXEC`
([view.md](view.md) § Forwarded walks), without a call: the seal is read at the tree's first
request, not at the walk.

---

## Block checks

A seal's line commits a data file of more than one block (`objsig::app::tree::BLOCK_LEN`, 4096
bytes) to its hash tree's root, and every other file to its SHA-512, and every file to its length
([docs/signing.md](../../../docs/signing.md) § Seals and Sets). The store holds no node of any
tree, so no block can be checked without the leaves of every block: the first check of a file reads
it whole.

- **`FS_OPEN`.** The view service opens the store's file, refuses one whose size is not the line's
  length, and reads it once, block by block, into a buffer of its own heap. It computes each
  block's leaf, salted with the line's SHA-512, keeps it, and checks the whole: the root over the
  leaves for a line that carries one, the SHA-512 of the bytes otherwise, and that the file ends
  where the line does (`viewd_apps::FileCheck`). A file that does not check is refused
  `IO_ERROR` and logged, and the open is not made.
- **`FS_READ` and `FS_READ_MEMORY` on an open cap.** Each block a read covers is read again from the
  store into a buffer of the view service's and handed over only once its leaf is the one the open
  kept (`viewd_apps::check_block` and `leaf_check`, whose `Checked` block is the only form a read
  hands over). `FS_READ` copies the checked bytes into its reply; `FS_READ_MEMORY` copies the
  checked block into a page only the view service has mapped, unmaps it, and only then hands the
  client a map-only cap on it. A block that does not check answers `IO_ERROR`, logged, and nothing
  of it is handed over. A file the store changes after its open is refused at its next read of a
  changed block.
- **`FS_READ` on a node cap.** A node cap names no open, so no leaves are kept for it: each such
  read checks the whole file as `FS_OPEN` does, keeping only the blocks its range covers, and
  costs a read of the whole file, at most `APP_FILE_MAX`
  ([docs/limits.md](../../../docs/limits.md) § Other services).

A client never maps a page the store's server can write, and never reads a byte that has not been
checked against the seal after the view service read it.

---

## Charging

An open's leaves are kept in pages of 64 leaves, one page for each 256 KiB of the file, and each
page an `FS_READ_MEMORY` hands over is a page of its own: both are one-page grants from memmgr
charged through the charge-only handle the open's session carries (`REQUEST_CHARGE_NODE`,
`fs_session::charged::request_page`; `fs_session::sessions::Sessions::charge_handle`), so the
client that opens a file pays for its leaves and its pages, as it pays for its session's records.
A page past the client's node's max answers `LIMIT`, and one memmgr refuses for want of memory
`OUT_OF_MEMORY`. The index of the sessions is charged to the session-scratch node, as the tmpfs
sessions' index is ([tmpfs.md](tmpfs.md) § Charging). The view service maps the leaf pages, and a
read's page while it fills it, into a window of its address space, `LEAF_WINDOW_PAGES` (2^16
pages); a page past it answers `TOO_MANY_OPEN`.

The bounds of the opens are the view service's ([docs/limits.md](../../../docs/limits.md) § Other
services): `OPENS_MAX` (256) opens of every session at once, `APP_FILE_MAX` (1 GiB, whose leaves
fill 4096 pages) the longest file an open or a node cap's read takes, and `HOLDS_PER_OPEN` (16)
pages one open hands over at once; past each the request is refused `TOO_MANY_OPEN`.

An open's leaf pages go back when the open ends: at `FS_CLOSE`, at its session's end, or when the
view service finds that a session sweep ended it. A handed-over page goes back at
`FS_RELEASE_MEMORY`, the open's close or the session's end
(`fs_session::Driver::release_backing`). Each grant the view service holds takes a slot of its
`CSpace`, so the apps thread holds the `CSpace` headroom the tmpfs thread holds before it takes a
page ([tmpfs.md](tmpfs.md) § Charging).

---

## Requests

The apps endpoint, `viewd.apps`, is the fourth of the view service's endpoints
([ipc-interface.md](ipc-interface.md) § Endpoints). Every node, open and session cap of the trees
is minted on it; sessiond keeps its original, so the session's end revokes them all.

Every request passes the request gate on `namespace_protocol::driver::TABLE` before a handler sees
it, and a refusal answers `REQUEST_REFUSED` with its code. Then `viewd_apps::action` decides,
from the label and the kind of cap alone, which handler serves it:

- **Node caps.** `NS_LOOKUP`, `NS_STAT`, `NS_READDIR` through
  `namespace_protocol::dispatch_request`; `FS_SESSION`, `FS_OPEN` and `FS_READ`. A file's cap
  carries at most `STAT`, `READ` and `EXEC`, a directory's `LOOKUP`, `READDIR`, `STAT`, `READ`
  and `EXEC`.
- **Open caps.** `FS_READ`, `FS_READ_MEMORY`, `FS_RELEASE_MEMORY` and `FS_CLOSE`.
- **Changes.** `FS_CREATE`, `FS_MKDIR`, `FS_REMOVE`, `FS_RENAME`, `FS_WRITE`, `FS_WRITE_MEMORY`
  and `FS_TRUNCATE`, on any cap, are refused `PERMISSION_DENIED` and change nothing; an
  `FS_WRITE_MEMORY` source page goes back in the reply, every other cap the request carries is
  deleted.
- **The un-badged kind.** `FS_MOUNT` and `FS_UNMOUNT` answer `UNKNOWN_OPCODE`: the apps endpoint
  is no vfsd mount, and no copy of it is un-badged.

An `FS_READ_MEMORY` at or past the file's end answers with no byte and no cap. A reply that hands
over an open, a session or a page and is not delivered is undone: the open closed, the session
ended, the page released.

---

## Threads and locks

One thread receives on the apps endpoint, so the trees see one request at a time, and an app's
store read never holds a walk of the view or a request on the tmpfs endpoint. The namespace threads
only mint the roots of the trees, which reads no lock. The sessions, the trees and opens, and the
handed-over pages each sit under a lock, taken sessions first: a released handed-over page goes back
with the sessions locked (`fs_session::Driver::release_backing`), and the ended opens are dropped
with the sessions locked, so no handler takes the sessions' lock while it holds another.

---

## Summarized By

[services/viewd/README.md](../README.md)
