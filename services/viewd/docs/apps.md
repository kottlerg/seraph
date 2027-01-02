# viewd App Trees

The view service's `/apps/<identifier>`: each app of the view a read-only tree of the files its seal
lists and of the seal itself, served from the app's directory in its store on the apps endpoint, as
a filesystem driver serves its namespace endpoint. Every byte a client reads has been checked
against the seal first ([docs/signing.md](../../../docs/signing.md) § Principles): a file's against
its line, the seal's body against the row's seal hash, a sub-listing against the root's reference
to it. The one exception is the seal's trailer, the signatures over its body, which only a verifier
can judge (§ Seal files). The trees,
their block checks and the decision of which requests they serve are the host-tested `viewd-apps`
crate (`services/viewd/apps/`); the endpoint, the store reads, the sessions and the pages are
`src/apps/`.

---

## Trees

An app's tree is its seal's lines and the seal: a directory for each directory a line's path names,
a file for each line, of the line's length, and in the app's directory the seal's own files,
`seal` and `seal.<i>` for each of its sub-listings, at the names the store keeps them under, which
no line can take (`objsig::app::store::is_reserved`; § Seal files). Nothing else in the app's store
directory is in it: the tree files and any file no line names are absent from the tree, whatever
the store holds.

At a tree's first reach, by any request on a node of it, the view service has procmgr verify the
seal: a `READ_APP_FILE` of the app's directory under the row's pin and seal hash for the path
`seal`, a name no seal a store holds lists (`objsig::app::store::is_reserved`). procmgr looks a
path up in the seal only once the directory's seal verifies in the app role under the pin and its
body's SHA-512 is the seal hash
([services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) § `READ_APP_FILE`,
steps 5 and 6), so its `NOT_IN_SEAL` answers that the seal verified, with no file read; any refusal
before the lookup leaves the app with no tree. The request is one procmgr bounds among those that
wait on a sender's server, made by the view service's own process tree, so procmgr refuses it
`BUSY` while that tree has no free place
([services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) § Requests that wait
on a sender's server). The view service then sends it again after `ipc::procmgr_busy`'s pause, for
`PROCMGR_BUSY_WAIT_MS` (5 s) at most from the first attempt (`viewd_apps::wait_admitted`); a `BUSY`
past it leaves the app with no tree for that request, logged with `BUSY` as the cause, and the next
request on the app tries again. procmgr's own read of an app from the tree makes the verification
at the tree's first reach while its request holds one of the places, and bounds its call on the
tree at `FILE_CAP_CALL_TIMEOUT_MS` (10 s), so the view service answers every request on a tree, the
verification and its wait included, within `REQUEST_DEADLINE_MS` (8 s), the device phase of a
system sleep not counted (§ Threads and locks). The verification is kept for the view's life. The
view service then reads `seal` and its sub-listings from the store itself, checks the body's
SHA-512 against the seal hash, the identifier the seal states against the row's, and each
sub-listing against its reference (`objsig::app::Listing::open`), so the lines it builds the tree
from are those procmgr verified, and builds the tree (`viewd_apps::Index`). It refuses a seal
object longer than `objsig::app::SEAL_OBJECT_MAX` (about 160 KiB), which no verifier admits, and a
sub-listing longer than `objsig::app::LISTING_MAX` (64 KiB), before it reads them; the resolve
labels' read of a seal is bounded the same way (`SEAL_MISMATCH`).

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

A seal's line commits a file of more than one block (`objsig::app::tree::BLOCK_LEN`, 4096 bytes)
to its hash tree's root, and a file of one block or none to its SHA-512, and every file to its
length ([docs/signing.md](../../../docs/signing.md) § Seals and Sets). The nodes of the tree below
its top lie in the file's tree file, `seal.tree/<root>` in the app's store directory, a name no
seal lists (`objsig::app::store`, `objsig::app::tree::stored`), so a block is checked by its
path alone. A tree file is trusted for nothing: the store's server, or a writer of the store, can
change it as it can change the file. Every node is read into a buffer of the view service's,
hashed there, and compared with the hash its parent holds, or for the top node with the line's
root over it, before it is used, and a node that does not check refuses whatever needs it
(`viewd_apps::FileCheck`).

- **`FS_OPEN`.** The view service opens the store's file and refuses one whose size is not the
  line's length. For a file with a tree it opens the tree file, refuses one that is missing or not
  as long as the line's tree gives (a page for each node), and checks its top node against the
  line's root; it reads no block of the file. It does so at each `FS_OPEN`, whatever files are
  held (§ Files held). A refusal answers `IO_ERROR`, logged, and the open is not made. The open's
  cost does not grow with the file's length.
- **`FS_READ` and `FS_READ_MEMORY`**, on an open cap or, for `FS_READ`, a node cap. The view
  service reads the file it holds for the node, or opens it as an `FS_OPEN` does (§ Files held).
  Each block a read covers is read from the store into a buffer of the view service's; the nodes of
  its path not kept are read, checked and kept, from the top down; and the block is handed over only
  once its leaf is the one its level-0 node holds (`FileCheck::block`, whose `Checked` block is the
  only form a read hands over). A file of one block is handed over once its bytes hash to the line's
  SHA-512. `FS_READ` copies the checked bytes into its reply; `FS_READ_MEMORY` copies the checked
  block into a zeroed page no client can reach yet, and only then hands the client a map-only cap
  on it. The view service's own mapping of the page stays in the sessions' window until the page
  goes back (§ Charging), and it writes the page no more while a client can see it. A block or a
  node that does not check answers `IO_ERROR`, logged, and nothing of the block is handed over. A
  file or a tree file the store changes after the open is refused at the next read that meets a
  changed block or reads a changed node. A read at or past the file's end reads nothing from the
  store.

A client never maps a page the store's server can write, and never reads a byte that has not been
checked against the seal after the view service read it, but for a seal object's trailer
(§ Seal files).

---

## Files held

An open is its session's record alone, which names the node: it holds no file of the store. The
files behind the reads are the view service's, the last `FILES_HELD` (16) opened or read, by the
node they are served at, whichever client asked (`viewd_apps::FileCache`). A held file is the
store's file and its tree file, open at the store's server, and the nodes of the last block's path.

- **A file held.** Its read opens nothing and takes no memory but the page `FS_READ_MEMORY` lends.
  It proves nothing about a byte: each read checks the blocks it hands over as § Block checks says,
  against the nodes it checked before.
- **A file not held.** The read opens it, with the checks of an `FS_OPEN` on its length and its
  tree's top node, and it takes the place of the file used longest ago, which is closed within the
  request and its deadline. A miss therefore costs an
  opening beside the read ([docs/limits.md](../../../docs/limits.md) § Other services gives the
  measured cost). When memory for it is short the read answers `OUT_OF_MEMORY`, or
  `TOO_MANY_OPEN` when the store's server has no place for it, and the open stays good for the
  next.
- **A call on the store that fails.** A file held from before its server restarted answers no read,
  so when a call on a held file fails, the read opens the file again and is made once more, within
  the same request and its deadline. A file whose blocks or nodes do not check, or whose read fails
  otherwise, is not read again in that request; it is held no longer, so the next request opens it.
- **What an open does not keep.** An open pins no file of the store. When the store removes or
  replaces one after the `FS_OPEN`, the open's reads fail with `IO_ERROR` once the file is not held,
  or its server answers for it no longer, unless the file there then is the line's.

A client that reads more than `FILES_HELD` files in turn makes the other clients' reads open theirs
again, and so slows them. It refuses them nothing: no count bounds the opens or the files read.

---

## Seal files

An app's directory serves the seal's own files, `seal` and `seal.<i>` (`viewd_apps::SealFile`), so
that a client holding only the app's tree can have procmgr create from it: procmgr reads the seal
from the directory a create names, and a line in a sub-listing from that sub-listing
([services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) § `READ_APP_FILE`).
They have no line and no hash tree. The seal's body is committed by its SHA-512, the row's seal
hash, and a sub-listing by the length and SHA-512 the root's reference gives, each over the whole
file, so the view service checks them whole:

- **`FS_OPEN`.** The view service opens the store's file and refuses one whose size is not the
  file's length in the tree (the seal object's when the tree was built, a sub-listing's
  reference's), `IO_ERROR`, logged. It takes no page.
- **`FS_READ` and `FS_READ_MEMORY`**, on an open cap or, for `FS_READ`, a node cap. Each read
  reads the whole file into a buffer on the view service's heap, checks it
  (`viewd_apps::SealFile::check`), copies out what the read asked for, as an app file's read does,
  and frees the buffer before it replies. A seal object is checked by its body's SHA-512 against the
  row's seal hash and a sub-listing by its length and SHA-512 against its reference. A file that
  does not check answers `IO_ERROR`, logged, and nothing of it is handed over.

A seal object's trailer is served unchecked, whatever procmgr has verified: its records and
signatures mean nothing until a verifier checks them against the body, and the view service, which
is no verifier, cannot judge them. The store's server chooses the trailer each read returns, so a
reader holds its records as unchecked, and they mean something only to a verifier that checks those
same bytes, and only for the record that passes. procmgr verifies a trailer's records only on a
seal-cache miss, under the pin, the seal hash and the identifier, so there a trailer with no record
that passes refuses the create. A cached root, which only a verification under the same pin and seal
hash put there, is reused without verifying the trailer's records; procmgr's interface states what
else of the seal object it reads and checks on a hit
([services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) § `READ_APP_FILE`).
No trailer makes procmgr admit a seal the pin does not sign. Each read checks the file it reads, so
a store that changes between two reads of a file changes at most the trailer; the bytes of the body
and of a sub-listing are fixed by their hashes.

---

## Charging

An open costs its client the record `fs_session` keeps for it, and a read the page `FS_READ_MEMORY`
lends: a one-page grant from memmgr charged through the charge-only handle the open's session
carries (`REQUEST_CHARGE_NODE`, `fs_session::charged::request_page`). A page past the client's
node's max answers `LIMIT`, and one memmgr refuses for want of memory `OUT_OF_MEMORY`. The index of
the sessions is charged to the session-scratch node, as the tmpfs sessions' index is
([tmpfs.md](tmpfs.md) § Charging). A lent page stays mapped in the sessions' window, which is sized
as the tmpfs endpoint's is ([tmpfs.md](tmpfs.md) § Charging), for as long as the session holds it.

What the reads share is the view service's own, and its bound is fixed whatever the clients hold:
the files held (§ Files held), each two opens at most at the store's server and the nodes of one
path, one a level of the file's tree, at most `objsig::app::tree::MAX_NODE_LEVELS` (9) of
`BLOCK_LEN` bytes for a file of any length, three for a file of 1 GiB, none for a file of one block;
and three buffers of a block, taken at the start. The memory of a held file's nodes stays with its
place, so the next file held there takes only what a deeper tree needs.

A seal file is not held: the whole file a read of it checks is in a buffer on the view service's
heap, at most `objsig::app::SEAL_OBJECT_MAX` (about 160 KiB), for that request alone, and one
request is served at a time (§ Threads and locks).

The max of a client's own node, which pays for the record of each open, bounds its opens, and the
slots the view service holds for the sessions of the apps endpoint are bounded for all its clients
together ([tmpfs.md](tmpfs.md)); either refuses an open. One open is lent
`fs_session::lent::PAGES_PER_OPEN` (16) pages at once, past which a read is refused `TOO_MANY_OPEN`
([docs/limits.md](../../../docs/limits.md)).

A lent page goes back at `FS_RELEASE_MEMORY`, the open's close or the session's end, and an open's
record at the open's close or the session's end. Each grant the view service holds takes a slot of
its `CSpace`, so the apps thread holds the `CSpace` headroom the tmpfs thread holds before it takes
a page ([tmpfs.md](tmpfs.md) § Charging).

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
- **Open caps.** `NS_STAT` of the open's file, `FS_READ`, `FS_READ_MEMORY`, `FS_RELEASE_MEMORY` and
  `FS_CLOSE`.
- **Changes.** `FS_CREATE`, `FS_MKDIR`, `FS_REMOVE`, `FS_RENAME`, `FS_WRITE`, `FS_WRITE_MEMORY`
  and `FS_TRUNCATE`; the labels of the un-badged kind below, since the apps endpoint is no vfsd
  mount; and the socket and FIFO operations, `FS_BIND`, `FS_CONNECT`, `FS_MKFIFO`,
  `FS_OPEN_FIFO_READ` and `FS_OPEN_FIFO_WRITE`, which no app tree has a node for. None changes
  anything. The gate refuses, `REQUEST_REFUSED`, each that a cap's kind or rights do not admit: an
  app cap carries neither `WRITE` nor `MUTATE_DIR`, and the gate admits a mount label only on the
  un-badged SEND, which no client holds. `viewd_apps::action` refuses each the gate admits,
  `FS_OPEN_FIFO_READ` on a node cap that carries `READ` among them, `PERMISSION_DENIED`, whatever
  rights the cap carries: an `FS_WRITE_MEMORY` source page goes back in the reply, every other cap
  the request carries is deleted.
- **The un-badged SEND.** The gate admits only `FS_MOUNT`, `FS_UNMOUNT`, `FS_ADD_SESSION_ENDPOINT`
  and `FS_END_SESSION_ENDPOINT` on it, and refuses every other request on it `REQUEST_REFUSED`,
  the donation-end thread's wake call, the one made on it, among them.

An `FS_READ_MEMORY` at or past the file's end answers with no byte and no cap. A reply that hands
over an open, a session or a page and is not delivered is undone: the open closed, the session
ended, the page released.

---

## Threads and locks

One thread receives on the apps endpoint, so the trees see one request at a time, and an app's
store read never holds a walk of the view or a request on the tmpfs endpoint. That thread serves
nothing while a seal's verification waits out procmgr's `BUSY` (§ Trees): every request on the apps
endpoint waits behind it, up to `PROCMGR_BUSY_WAIT_MS`, or until a system sleep's device phase that
overlapped the wait is over, after which the verification is asked for again. The wait is no
guarantee of admission. When both of procmgr's places for the senders other than the fatal services
are held by requests that wait on this endpoint, the request the reach serves among them, neither
ends while the thread waits, so the verification cannot be admitted: the wait ends at its bound,
not earlier, and the app has no tree for that request.

After a turn's reply the thread sweeps the sessions when a donation has ended, as the tmpfs thread
does, on the mark the same donation-end thread leaves ([tmpfs.md](tmpfs.md) § Threads and locks).

The store's file server is another process, which can take a request and never answer it. So every
request on the apps endpoint has one deadline, `REQUEST_DEADLINE_MS` (8 s) from its receipt: each
call it makes, on the store or on procmgr, is given what remains of it
(`std::os::seraph::with_call_deadline`), and one it ends fails that request with `IO_ERROR`, logged,
and gives the thread to the next, on an app of another store as on the same. The deadline does not
count a system sleep's device phase: a read of the store that one held is made again after it
([view.md](view.md) § A held disk). A client that goes on
asking for an app on such a store holds the thread for that time at each request, and the others'
requests wait behind it. The deadline ends before the caller's own bound on its call, 10 s for
procmgr and for a walk of the view, so the caller is there for the answer.

A request's reads of the store have a bound that does not grow with the file's length. Its own
are two blocks and the nodes of their paths, one a level, once more when a held file is opened
again, with an opening's top node (§ Files held); or the whole of a seal file, at most
`objsig::app::SEAL_OBJECT_MAX`. Before them, a request on an app whose tree is not held builds the
tree (§ Trees): it reads the whole seal object and each of its sub-listings, at most
`objsig::app::MAX_LISTINGS` of `objsig::app::LISTING_MAX` bytes, until the lines pass `LINES_MAX`,
and at the app's first reach it first waits for procmgr's verification of the seal, which reads the
seal itself. The request's deadline bounds them all in time
([docs/limits.md](../../../docs/limits.md) § Other services gives the measured cost of an open and
a read of a file whose tree is held). The namespace threads only mint the roots of the trees, which
reads no lock. The sessions, the lent pages among them, and the trees each sit under a lock, and no
handler takes one while it holds the other. The files held are the apps thread's own.

---

## Summarized By

[services/viewd/README.md](../README.md)
