# viewd View

How the view service composes a session's view from its sets and storage, the tree it serves, where
each entry lies in storage, and how a walk crosses into the servers that hold it. The launch views
it composes from this view for the processes a session launches are [launch.md](launch.md)'s.

---

## Composition

`INIT` names the session's sets in the profile's order ([ipc-interface.md](ipc-interface.md)
§ Label 1). The view service reads each through procmgr's verified read in the configuration role,
with its sub-listings, and takes its rows in order, set by set (`viewd_compose::Composer`); a row
names an identifier, the pin of the root its seal chains to, its seal hash and the commands it
exports ([Application Model](../../../docs/application-model.md) § Stores and sets).

- **Trusted roots only.** Before it takes a row, the view service asks procmgr the scope the
  session's process tree gives the row's root (`QUERY_ROOT`,
  [services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) § Label 59), once
  for each root, and refuses and logs a row of a root the tree does not hold, which takes no part in
  the rules below: a later row of its identifier under a trusted root takes it. The tree holds the
  boot store's roots and the machine roots sessiond gave it, so an app of a scope the profile's
  `trust` rule excludes ([Signing and Chain of Trust](../../../docs/signing.md) § Showing scope) is
  absent from `/apps` and `/commands` and is not resolved. A refused row counts as one in
  `INIT`'s reply.
- **The first root owns an identifier.** The first row that names an identifier gives it its root.
  A later row naming it under another root is refused and logged, and the first root keeps it.
- **One identity, one seal.** A later row naming the identifier under its root with another seal
  hash refuses the identifier, which is absent from the view, and is logged; no other root takes
  it.
- **One app per identity.** Rows naming the identifier under its root with the same seal hash are
  one app, served from the store of the first set that named it.
- **Commands.** Each command of a kept app is listed at its name in `/commands`. A name two or more
  apps export is listed only at `<identifier>:<command>` for each, and logged; `:` is in neither an
  identifier's nor a command's alphabet, so no qualified name equals a plain one. A qualified name
  longer than a name's 255 bytes is absent and logged.
- **Bounds.** At most `APPS_MAX` (256) apps and `COMMANDS_MAX` (1024) names; a row or a name past
  either is refused and logged.

A set's store is its install path less `.set` (`/system/config/apps.set`, the image set, is the one
exception: its store is `/system/apps`), and an app's store directory is the store's directory named
by the seal hash's 128 lowercase hex digits.

The machine set, when `INIT` carries it (`VIEW_MACHINE_SET`), is composed after the profile's sets,
under the same rules, so an identifier an image set names keeps the image set's root. The view
service reads the provisioning statement's `apps.set`, and each sub-listing at `apps.set.<index>`,
through the verified-index handle `INIT` carries, with procmgr's `READ_MEMBER`, which verifies each
in the machine-configuration role under a root image policy admits and checks it against the
statement's index ([Signing and Chain of Trust](../../../docs/signing.md) § Scopes). sessiond passes
no handle on a statement older than one a session of this boot ran on, so the view service compares
no `sequence`. It refuses the set when the set or a sub-listing cannot be read, does not verify or
does not parse; a refused machine set is logged, composes none of its rows, and fails nothing, so
the session runs on its other sets. Its install path, as its notices name it, is
`/data/machine/config/apps.set`, and its store `/data/machine/apps`. Its apps verify against the
boot store with the machine roots of the session's process tree ([Session
Supervision](../../../docs/session-supervision.md) § The machine scope), and its rows, like any
set's, are composed only under a root the tree holds.

---

## The tree

| Entry | Node | Rights at most | Source |
|---|---|---|---|
| `/` | the view's root | every right but `ADMIN` | the view |
| `/apps` | the view's | read-only | the apps of the view, by identifier |
| `/apps/<identifier>` | forwarded | read-only (`LOOKUP`, `READDIR`, `STAT`, `READ`, `EXEC`) | the app's tree, the files its seal lists and the seal's own, served from its store directory with every byte checked against the seal but a seal object's trailer ([apps.md](apps.md)) |
| `/commands` | the view's | `LOOKUP`, `READDIR`, `STAT` | the names of the view |
| `/commands/<name>` | the view's file, empty | `STAT` | the name; `RESOLVE_COMMAND` resolves it |
| `/files` | forwarded | read and write (`LOOKUP`, `READDIR`, `STAT`, `READ`, `WRITE`, `MUTATE_DIR`) | `files/` of the owner root: the owner's directory on disk, or the owner tree in memory with `VIEW_OWNER_IN_MEMORY` |
| `/settings` | the view's | read and write | `common`, then the apps of the view |
| `/settings/common` | forwarded | read and write | `settings/common/` of the owner root |
| `/settings/<identifier>` | forwarded | read and write | `settings/<root pin>/<identifier>/` of the owner root, the root pin the app's |
| `/containers` | the view's | read and write | the container of the view's own app, when its entry declares `storage` |
| `/containers/<own identifier>` | forwarded | read and write | `containers/<root pin>/<identifier>/<instance>/` of the owner root, holding `state` and `cache` |
| `/groups` | the view's | read and write | the groups the view's own app names, when its entry declares `storage` |
| `/groups/<group>` | forwarded | read and write | `groups/<root pin>/<group>/` of the owner root, the root pin the app's |
| `/temp` | forwarded | read and write | the session scratch, a tree of the tmpfs backend ([tmpfs.md](tmpfs.md)) |
| `/runtime` | forwarded | read and write | the rendezvous tree, a tree of the tmpfs backend beside `/temp` |
| `/volumes` | the view's | read and write | the session's volumes, in the order they were placed |
| `/volumes/<name>` | forwarded | read and write | the root placed at the name (§ Volumes) |
| `/spaces` | the view's | read and write | the session's spaces, in the order `SPACES` named them |
| `/spaces/<name>` | forwarded | read and write at most, and the root's own | `files/` of the root `SPACES` handed over for the name (§ Spaces) |
| `/scratch` | forwarded | read and write | the leader's job scratch, a tree of the tmpfs backend; a launch view's is its job's ([tmpfs.md](tmpfs.md) § A job's scratch) |
| `/self` | the view's | read and write | the view's own app's entries at a second name |
| `/self/bundle`, `/self/settings`, `/self/state`, `/self/cache` | forwarded | as at their session paths | `/apps/<own identifier>`, `/settings/<own identifier>`, and `/containers/<own identifier>/state` and `/cache`, on the same caps |

The root lists `apps`, `commands`, then `files` and `settings` when the session holds owner storage,
on disk or in memory, then `containers` and `groups` when the leader's entry declares `storage`,
then `temp`, `runtime`, `volumes`, listed
whether or not a volume is placed, then `spaces` when the session holds at least one space, and
`scratch`, then `self`. An entry the view
does not hold is absent: not listed, and a lookup of it answers `NotFound`. No entry hides behind a
right, so every directory lists exactly what it holds. A `/settings` directory, a container with
its `state` and `cache`, and a group are made in the owner's storage, each component of its path,
when a walk first reaches it and it is absent.

**A server's session view.** With `INIT`'s `VIEW_SERVER`, which sessiond sets for a session of a
`preset = server` profile, the session view holds only what its leader's entry is given. At
`ADOPT_LEADER` the view service composes the leader's holdings as a launch with `LAUNCH_ASKS`
composes a child's, the whole session standing as launcher and as ceiling
(`viewd_compose::launch::server_view`; [launch.md](launch.md) § The grant), and keeps the part the
session's rules grant: a part only an ask on consent covers, which a launch would refer to the
leader, is withheld, since no person is there to consent ([launch.md](launch.md#the-rules) § The
rules). The root then lists, in the order above, only what the holdings hold and the leader's
entry declares, as a launch view's does ([launch.md](launch.md) § The launch view's tree), and
any other entry is absent: `/apps`, read-only, lists the leader's own app, its interpreter's and
those its entry's `views` names, unless the entry is granted `apps`, and `/scratch` is held; a
granted `volume:<name>` holds the volume once it is placed. Before `ADOPT_LEADER` the view holds
only `/apps`, read-only and listing every app, which sessiond walks to the leader's bundle before
the leader runs, so no process of the session reaches more than the leader's entry is given.

**The leader's own app.** A view's own app is the app its process runs: a launch view's, the
launched child's ([launch.md](launch.md) § The launch view's tree), and the session view's, the
leader's, which the view service reads on the launcher copy `ADOPT_LEADER` carries, from procmgr's
record and the entry's manifest, as a launch reads a child's ([ipc-interface.md](ipc-interface.md)
§ Label 6). An entry that declares `settings` holds `/self/settings`; one that declares `storage`
holds `/self/state`, `/self/cache`, the app's container alone in `/containers` and the groups
its app names in `/groups`. A session without owner storage holds none of the declared ones.
`/self` names another tree in each process, so no launch names a path under it
([launch.md](launch.md) § The launch).

**Keys.** Each part of an app's own storage lies under the root pin of the app, so two apps of one
identifier under two roots never share it: `settings/<root pin>/<identifier>/`, `containers/<root
pin>/<identifier>/<instance>/` and `groups/<root pin>/<group>/`, the pin in lower-case hex
(`viewd_compose::settings_path`, `container_path`, `group_path`). The instance is the session's
profile's name, which sessiond sends in `ADOPT_LEADER`: one owner's sessions of two profiles hold
two containers of an app, and its sessions of one profile, one after another or at once, hold the
same one. Renaming a profile leaves its containers under the old name, unreached until a profile of
that name runs again; nothing moves or frees them. Two profiles of one name cannot reach one owner's
containers apart from being the same profile: an image profile's owner is derived from the root pin
that verified it and its name, and a profile's name is its file's stem, so one image holds one
profile of a name; a machine profile's owner is recorded in the owner registry under its name,
and sessiond refuses a machine profile
named as an image profile ([docs/filesystem-layout.md](../../../docs/filesystem-layout.md) § Owners,
[docs/session-supervision.md](../../../docs/session-supervision.md) § Profiles).

**Groups.** A group is shared by the apps of one root pin that name it, each holding it by an entry
that declares `storage`, and only its own app's groups: a view's `/groups/<group>` names one tree.
The view service keeps one table of the groups its session's views hold, each by its root pin and
name (`viewd_compose::launch::Groups`), at most `GROUPS_HELD_MAX` (256); an entry is never freed,
and a launch or an adopt whose app's groups do not fit is refused `LIMIT`.

A walk narrows each step's rights by its parent's, so each of the view's own directories carries
the rights of its entries at most. The view's own nodes serve walks, stats and listings alone (the
request gate refuses every other label), so the rights past those reach nothing on them.

The view's own nodes are numbered: the root 0, `/apps` 1, `/commands` 2, `/settings` 3,
`/containers` 4, `/groups` 5, `/self` 6, `/volumes` 7, `/spaces` 8, and the name at index `j` of
`/commands` `0x1000 + j`. A
node id holds the node in its low 16 bits and, above them, the serial of the view it is of: 0 for
the session view, and a launch view's own otherwise ([launch.md](launch.md) § The launch view's
tree).

---

## Forwarded walks

A forwarded entry is a node cap another server minted
([Namespace Model](../../../docs/namespace-model.md) § Cross-server entries): a walk that reaches it
is forwarded to that cap with the rest of its path, at the rights composed for the entry, and its
reply is the holding server's.

- **Walked to when first reached.** The view service walks to an entry's directory the first time a
  walk reaches it, from the session's vfsd root or the owner root, with no lock held, and keeps the
  cap for the view's life. Two walks that reach an entry at once may both walk to it; the first cap
  kept stands and the other is deleted.
- **Bounded.** The walk to an entry and the forwards of one request end within 10 s together
  (`CALL_TIMEOUT_MS`), however many calls they make: a server that does not answer in it, or answers
  each of many calls late, answers the walk `IoError`.
- **Re-resolved.** A forward that fails with `InvalidCapability` or `NoReceiver`, its server
  restarted or gone, drops the entry's cap and walks again once, walking to the entry anew from the
  same root; the vfsd root and the owner root are caps on the session's vfsd endpoint, which vfsd
  re-resolves across a driver's restart. A tmpfs tree's root is minted anew on the tmpfs endpoint,
  which lives as long as the view service, and an app tree's root on the apps endpoint likewise. A
  directory absent on that walk answers `NotFound`; a
  second stale forward answers `IoError`.
- **No cap reused under a forward.** A forward holds the entry's cap for its call, so a cap dropped
  as stale meanwhile is deleted only once no forward holds it, and its slot is never reused under a
  call that still names it.

The view service holds at most one cap per forwarded entry: `5 × APPS_MAX + GROUPS_HELD_MAX + 5 +
JOB_TREES + VOLUMES_MAX + SPACES_MAX` caps for a session at its bounds (an app's tree, settings,
container, `state` and `cache`; each group; the five entries that are the session's alone, `/files`,
`/settings/common`, `/temp`, `/runtime` and the leader's `/scratch`; each job's `/scratch`, one for
each job tree id ([tmpfs.md](tmpfs.md) § A job's scratch); and each volume's and each space's root).

---

## Volumes

`/volumes` holds the roots placed in the session: a removable medium's root and an unlocked volume's
root reach a session's view this way alone. The leader mints a volume placer on its resolver
(`VOLUME_PLACER`, [ipc-interface.md](ipc-interface.md) § Label 9), a badge that carries
`ADD_VOLUME` and nothing else, and hands it to the program that mounts a medium or unlocks a volume.
`ADD_VOLUME` ([ipc-interface.md](ipc-interface.md) § Label 10) places a root at `/volumes/<name>`,
the name one component of the entry-name form, which the server that minted the root derived (from
a medium's location or a statement line's path, never from an on-disk label). A session holds at
most `VOLUMES_MAX` (16) volumes, and a name once.

- **Held for the session's life.** The view service keeps each root from its placement until the
  session ends, in a table of its own (`tree::Viewd`), each at the index its placement took. No
  request removes a volume or replaces its root: until a request that does exists, a medium taken
  out or a volume locked leaves its name in `/volumes`.
- **A dead root.** A volume is not walked to, so a forward to a root whose server is gone is not
  re-resolved: it fails as stale, is tried once more on the same root, and answers `IoError`. A root
  whose endpoint is gone costs each walk that reaches it two calls that fail at once; one whose
  server lives and does not answer costs `CALL_TIMEOUT_MS` (10 s), then `IoError`, as every
  forward's.
- **The root is the placer's word.** The view service checks that the root is an endpoint
  capability with Send and Grant, and does not check which server's endpoint it is. It could
  recognise its own, which it receives on (`SYS_ENDPOINT_BADGE`), or one it holds a key for
  (`SYS_ENDPOINT_IDENTIFY`), and name no other. A root on its own namespace endpoint is served by
  its other namespace thread, and a walk through it that needs more threads than the view service
  has waits out `CALL_TIMEOUT_MS` and answers `IoError`. `ADD_VOLUME` does not refuse such a root,
  since a walk can come back to the view service through another server too, where no such check
  sees it; the deadline ends every such walk. Only the leader mints a placer, and it hands one only
  to a program it trusts with the session's media.

The session view holds every volume read-write. A launch view holds the volumes its grant names,
each by its `volume:<name>` ask or `namespace`, `namespace:read` read-only, and lists `/volumes`
only when its grant holds one or the whole namespace ([launch.md](launch.md) § The grant).

---

## Spaces

`/spaces` holds the session's spaces: storage with an owner of its own
([Filesystem Layout](../../../docs/filesystem-layout.md) § Owners), granted to the session's profile
by name. sessiond hands the view service one root for each space, an endpoint capability with Send
and Grant on the space owner's directory, in `SPACES` requests before `INIT`
([ipc-interface.md](ipc-interface.md) § Label 13), each named by the space's name, one component of
the entry-name form. A session holds at most `SPACES_MAX` (8) spaces, and a name once: a request
that names one twice, names a bad name, passes the bound or sends a cap that is not a node root is
refused whole. Once `INIT` has composed the view a `SPACES` is refused, so a session's spaces are
fixed when it is opened.

- **Placement.** Each root is held in a table of its own (`viewd_compose::spaces`) at the index its
  request gave it, in the order the requests named them, for the session's life.
- **Listing.** The session view's root lists `spaces` only when the session holds at least one
  space; `/spaces` lists each space by its name. A space the session does not hold is not listed,
  and a lookup of it answers `NotFound`.
- **Forwarding.** A walk below `/spaces/<name>` is forwarded, as § Forwarded walks says, to the
  `files/` directory of the root: the space's storage is the owner directory's `files/`, and its
  other entries (the `settings/` that vfsd makes in every owner directory) are not reached.
- **Rights.** `SPACES` carries no access: the entry is forwarded at read and write at most, and a
  root vfsd made read-only (`LOOKUP`, `READDIR`, `STAT`, `READ`) bounds every walk through it, so
  a space granted read alone is never writable from the view.
- **Held by a launch view.** The session view holds every space read-write. A launch view holds a
  space by its `space:<name>` ask, or by `namespace`, `namespace:read` read-only, and lists
  `/spaces` only when it holds one ([launch.md](launch.md) § The grant). A launch's referral names
  each space by a bit (`REFERRED_SPACES_SHIFT` plus its index, [ipc-interface.md](ipc-interface.md)
  § Label 7).

---

## Threads

The main thread is the request endpoint's one receiver, and serves sessiond and the leader alone:
the leader's resolver and its job badges are minted on that endpoint. Every launch view's job badge
is minted on the jobs endpoint, which the view service makes at `INIT` and on which three threads
(`JOB_THREADS`) receive; they serve `LAUNCH_VIEW`, `INHERIT_VIEW`, `TICKET`, `RESOLVE_COMMAND` and
`RESOLVE_APP`, the operations a job badge admits, and refuse any other as of the wrong kind. The
kernel gives a call's reply only to the thread that received it, so no request is handed to another
thread: a job's request holds a jobs thread, never the leader's. Each of these four threads holds at
most one install open over the leader's root at once, which procmgr's `INSTALLS_OPEN_MAX` (4)
admits, as a compile-time assertion holds.

Once `INIT` has composed the view, four threads (`NAMESPACE_THREADS`) receive on the namespace
endpoint. A walk forwarded to an entry, or walking to it, waits on the entry's server for up to
`CALL_TIMEOUT_MS` as a whole (§ Forwarded walks), so a server that does not answer holds each
thread that calls it so long. A launch view's call is made only once it is admitted
(`viewd_compose::forwards`): while its job has fewer than two such calls in flight
(`FORWARDS_PER_JOB`), and the launch views together fewer than three, the threads less the leader's
share (`LEADER_SHARE`, 1). Otherwise the walk is answered `Busy` at once and makes no call: nothing
was done, and its client sends it again, as std does with the pauses and the bound of a launch
refused `CWD_BUSY` (below). While a sleep's device phase is open (§ A held disk) the answer is
`Held`, and `CWD_HELD` for a launch. Every forwarded entry's calls are counted but the tmpfs
trees', whose thread serves from memory and calls no server a client reaches; the session view's
are not counted, and neither is the walk of the leader's launch to its child's working directory,
made in the child's launch view before its job has a process (`Launches::counts`). A call that read
its launch view just before the job ended is counted as any other of the job's. So one namespace
thread is always free of the launch views' calls and serves the leader's walks, and one job's
wedged server holds at most two threads.

A jobs thread waits on a server only in the walk to a child's working directory: the kernel confirms
that the launcher's handle is procmgr's before any call on it, the manifest and the seal are read
from the session's own stores, and a resolve reads the app's seal from the session's own store and
answers with the view service's own trees of the apps. A walk to a working directory outside the
tmpfs trees (`/temp`, `/tmp`, `/runtime`, `/scratch`) is made only once it is admitted too
(`LaunchWalks`): while its job has no other in flight (`WALKS_PER_JOB`, 1) and the jobs threads
fewer than two, the threads less one (`LAUNCH_WALKS_MAX`); otherwise the launch is refused
`CWD_BUSY` at once. Whether the walk would be admitted is checked once the request decodes and its
badge resolves, before procmgr is called, so a launch refused this way costs a jobs thread one short
request; it is therefore answered `CWD_BUSY` before any refusal or referral that needs procmgr or
the composition, which it meets when sent again once a walk ends. The admission when the walk starts
decides for a launch that reaches it. So one jobs thread always serves the requests that wait on no
server, whatever the jobs whose walks are held. procmgr serves the view service's manifest reads and
seal verifications one at a time ([launch.md](launch.md) § The launch, step 3), so a jobs thread's
read yields: it is held back, not sent, while the main thread's read or a verification waits
(`viewd_apps::Precedence`). What is promised is the leader's: its requests and its walks never wait
on a job's server, nor at procmgr behind more than the jobs' reads already in flight. Another job's
launch is promised a thread, not a working directory: while two jobs' walks wait, or one of its own
job's, a launch that names a working directory outside the tmpfs trees is refused `CWD_BUSY` until
one ends, within `CALL_TIMEOUT_MS` of its start: the walk has one deadline over all its calls, so a
server that answers each just in time holds the thread no longer than one that answers none. The
leader's launch walks to its child's working directory under the same bound. `CWD_BUSY` asks the
launcher to send the request again, for `BUSY_WAIT_MS` (20 s) at most
([ipc-interface.md](ipc-interface.md) § Label 5: `LAUNCH_VIEW`), which std does with a pause
doubling from 2 ms to 64 ms; a freed place goes to whichever launch asks first, not to the one that
waited longest, so a launch can still be refused at the end of the wait, and std then fails the
spawn `ResourceBusy`. The walk to the working directory is made in the child's launch view, so past
its admission among the jobs threads' walks it is a call of the launch views' too: one the namespace
threads answer `Busy`, while the job's two calls or the launch views' three are held, refuses the
launch `CWD_BUSY` as well.

### A held disk

While the device phase of a system sleep lasts, no filesystem driver answers what needs its disk
([docs/power-management.md](../../../docs/power-management.md#what-a-client-sees) § What a client
sees). Each bound of the view service on a server of files (`CALL_TIMEOUT_MS`, the apps thread's
`REQUEST_DEADLINE_MS`, `ADOPT_DEADLINE_MS`) counts only time without such a phase: when one passes,
the view service asks devmgr on the SEND sessiond gives it as `viewd.phase`, waits an open phase
out, and makes the request again with the whole bound from the phase's end
([shared/held-disk](../../../shared/held-disk/README.md)). It gives the server up when no phase
overlapped the wait. A lookup answered `Held` is sent again after the phase, or, with none open any
more, every 100 ms until the bound ends. Only what may be done twice goes through a bound: a lookup,
a creation that a lookup follows, a read (`src/bound.rs`).

No thread is kept free of these waits: nothing that ends a phase needs a view, so what a view
answers from memory may wait with the rest. A request that is not admitted meanwhile is answered
`Held` or `CWD_HELD` once a thread that waits has heard from devmgr that a phase is open, which is
at the latest `CALL_TIMEOUT_MS` after the wait began and so before a client's `BUSY_WAIT_MS` ends.

### Other threads

One more thread drains the ends of launched processes and jobs procmgr posts ([launch.md](launch.md)
§ Lifetimes). The view is read-only after `INIT` apart from the forwarded entries' caps, whose table
is one lock, the volumes, which are another, the jobs and launch views, which are a third, the
launch views' calls in flight, which are a fourth, and the jobs threads' walks in flight, which are
a fifth; each is held for a lookup or a change, never across a call, and never with the volumes'
lock, the calls' lock or the walks' lock. One more thread receives on the tmpfs endpoint, under the
tmpfs backend's own locks ([tmpfs.md](tmpfs.md) § Threads and locks), and one on the apps endpoint,
under the apps backend's ([apps.md](apps.md) § Threads and locks); a namespace thread's walk to an
in-memory tree or an app tree is a call to it, never a lock it shares. A last thread waits for
memmgr's donation-end signal and wakes those two ([tmpfs.md](tmpfs.md) § Threads and locks).



---

## Summarized By

[services/viewd/README.md](../README.md)
