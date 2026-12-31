# viewd IPC Interface

IPC interface specification for the view service: its five endpoints, sessiond's `INIT` and
`ADOPT_LEADER`, a launcher's `RESOLVE_COMMAND` and `RESOLVE_APP`, on the leader's resolver or a job
badge, the leader's `JOB_BADGE`, `REFERRALS` and `VOLUME_PLACER`, a job badge's `LAUNCH_VIEW`,
`INHERIT_VIEW` and `TICKET`, a volume placer's `ADD_VOLUME`, the namespace labels its node caps
serve, and the fs-driver labels of its tmpfs and apps endpoints. The label values, the request
decoders and the gate table are `shared/ipc/src/viewd_labels.rs`; the reply codes are
`shared/ipc/src/viewd_errors.rs`.

---

## Endpoints

sessiond creates the four endpoints for each session's view service, keeps their originals for
the session's life, and serves the view service a cap on each in its named rounds, with a copy of
its SEND to ask devmgr for a sleep's device phase, `viewd.phase` ([view.md](view.md) § A held disk):

- **The request endpoint**, `viewd.request`, whose one receiver is the view service's main thread,
  which serves sessiond and the leader alone; the view service holds RECV, SEND and GRANT on it, and
  mints the leader's job badges on it. sessiond holds a SEND badged `SESSIOND_BADGE` (kind 1) for
  `NAMED_CAPS`, `SPACES`, `INIT` and `ADOPT_LEADER`; the leader holds one with Grant, badged
  `LEADER_RESOLVER_BADGE` (kind 2 with `RESOLVER_RIGHT_JOBS`), its `viewd.resolver`, for
  `RESOLVE_COMMAND`, `RESOLVE_APP`, `JOB_BADGE`, `REFERRALS` and `VOLUME_PLACER`, and sessiond a
  copy of it for the leader's `RESOLVE_APP`; a job badge (kind 3) serves `LAUNCH_VIEW`, `TICKET`,
  `INHERIT_VIEW`, and `RESOLVE_COMMAND` and `RESOLVE_APP` within the view it names, and a volume
  placer (kind 4, `VOLUME_PLACER_BADGE`) `ADD_VOLUME` alone.
- **The jobs endpoint**, which the view service creates at `INIT` beneath its copy of the request
  endpoint and sessiond never holds, so sessiond's revoke of the request endpoint's original at the
  session's end frees it and every badge minted on it; on it `JOB_THREADS` (3) threads receive and
  every launch view's job badge (kind 3) is minted. It serves `LAUNCH_VIEW`, `INHERIT_VIEW`,
  `TICKET`, `RESOLVE_COMMAND` and `RESOLVE_APP`; any other operation sent on it is refused
  `WrongKind` ([view.md](view.md) § Threads, [launch.md](launch.md) § Jobs and badges).
- **The namespace endpoint**, `viewd.namespace`, from which the view service mints every node cap
  of the view (namespace-protocol's badge: the node in bits 0 to 39, the rights from bit 40, of kind
  0) and on which its namespace threads receive.
- **The tmpfs endpoint**, `viewd.tmpfs`, from which the view service mints the node, open and
  session caps of its in-memory trees and on which its tmpfs thread receives
  ([docs/tmpfs.md](tmpfs.md)).
- **The apps endpoint**, `viewd.apps`, from which the view service mints the node, open and
  session caps of the view's app trees, `/apps/<identifier>`, and on which its apps thread
  receives ([apps.md](apps.md)).

The request, jobs and namespace endpoints check each request against one table,
`viewd_labels::TABLE`, before a handler sees it; a refusal is `ipc::gate::REQUEST_REFUSED` with the
refusal's code in `data[0]`. The table's node rows serve kind 0, `INIT`'s, `ADOPT_LEADER`'s and
`NAMED_CAPS`' and `SPACES`' kind 1, `RESOLVE_COMMAND`'s, `RESOLVE_APP`'s, `JOB_BADGE`'s,
`REFERRALS`' and `VOLUME_PLACER`'s kind 2, `LAUNCH_VIEW`'s, `TICKET`'s and `INHERIT_VIEW`'s kind 3,
a second row of each of `RESOLVE_COMMAND` and `RESOLVE_APP` kind 3, and `ADD_VOLUME`'s kind 4, so a
request on a badge of the wrong kind is refused `WrongKind` by the gate, and a `JOB_BADGE`, a
`REFERRALS` or a `VOLUME_PLACER` on a resolver without `RESOLVER_RIGHT_JOBS`, a `LAUNCH_VIEW`, a
`TICKET`, an `INHERIT_VIEW`, a `RESOLVE_COMMAND` or a `RESOLVE_APP` on a job badge without
`JOB_RIGHT_LAUNCH`, or an `ADD_VOLUME` on a kind-4 badge without `VOLUME_RIGHT_ADD`, is refused
`MissingRights`. A request the gate admits on the endpoint that does not serve its operation
(`ViewOp::served_on`), such as a namespace label sent on the request endpoint by the endpoint's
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
| `JOB_BADGE` (4) | 2, `RESOLVER_RIGHT_JOBS` | 1 to `PATHS_MAX_WORDS` | 1 |
| `LAUNCH_VIEW` (5) | 3, `JOB_RIGHT_LAUNCH` | 1 to `PATHS_MAX_WORDS` | 1 |
| `ADOPT_LEADER` (6) | 1 | 2 to `ADOPT_MAX_WORDS` | 2 |
| `REFERRALS` (7) | 2, `RESOLVER_RIGHT_JOBS` | 2 | 0 or 1 |
| `TICKET` (8) | 3, `JOB_RIGHT_LAUNCH` | 1 | 0 or 1 |
| `VOLUME_PLACER` (9) | 2, `RESOLVER_RIGHT_JOBS` | 0 | 0 |
| `ADD_VOLUME` (10) | 4, `VOLUME_RIGHT_ADD` | 2 to `ADD_VOLUME_MAX_WORDS` | 1 |
| `INHERIT_VIEW` (11) | 3, `JOB_RIGHT_LAUNCH` | 1 to `PATHS_MAX_WORDS` | 1 |
| `RESOLVE_COMMAND` (2) | 3, `JOB_RIGHT_LAUNCH` | 2 to `RESOLVE_MAX_WORDS` | 0 |
| `RESOLVE_APP` (3) | 3, `JOB_RIGHT_LAUNCH` | 4 to `RESOLVE_APP_MAX_WORDS` | 0 |
| `NAMED_CAPS` (12) | 1 | 2 to `bootstrap::NAMED_ROUND_WORDS` | 1 to 4 |
| `SPACES` (13) | 1 | 2 to `bootstrap::NAMED_ROUND_WORDS` | 1 to 4 |

The tmpfs endpoint checks each request against the fs-driver protocol's table,
`namespace_protocol::driver::TABLE`, and answers a refusal `REQUEST_REFUSED` the same way
([shared/namespace-protocol/README.md](../../../shared/namespace-protocol/README.md) § Request
gate). It serves the `NS_*` and `FS_*` labels of
[services/fs/docs/fs-driver-protocol.md](../../fs/docs/fs-driver-protocol.md) on node and open
caps, apart from the labels of a filesystem driver's service cap (`FS_MOUNT`, `FS_UNMOUNT`,
`FS_ADD_SESSION_ENDPOINT`, `FS_END_SESSION_ENDPOINT`): no unbadged cap on the endpoint leaves the
view service, and a request the table admits on the un-badged kind is refused `UNKNOWN_OPCODE`.

The apps endpoint checks each request against the same table, `namespace_protocol::driver::TABLE`,
and answers a refusal `REQUEST_REFUSED` the same way; its requests are in [apps.md](apps.md).

---

## Label 1: `INIT`

Compose the session's view and mint the leader's root. Served once: a second `INIT` after one that
succeeded is refused `ALREADY_INIT`; one that failed leaves the view service uninitialised.

| Word | Content |
|---|---|
| `data[0]` | The view flags: `VIEW_OWNER_IN_MEMORY` (bit 2) keeps the owner storage in memory, in the view's owner tree, `VIEW_MACHINE_SET` (bit 3) carries the machine set, `VIEW_GRANTS` (bit 4) names the session's image grants, `VIEW_MACHINE_GRANTS` (bit 5), only with `VIEW_MACHINE_SET`, names the session's machine grants, `VIEW_SERVER` (bit 6) marks the session a server's, whose view holds only what its leader's entry is given ([view.md](view.md) § The tree) |
| `data[1]` | The number of sets, at most `SETS_MAX` (4) |
| next words | One name block per set, in the profile's order: a word holding the path's length, 1 to `SET_PATH_MAX` (64) bytes, then the path's bytes, zero-padded to a whole word |
| next words | With `VIEW_GRANTS` or `VIEW_MACHINE_GRANTS` only: a name block of the session's profile's name, 1 to `PROFILE_NAME_MAX` (64) bytes |
| next words | With `VIEW_GRANTS` only: `GRANTS_DIGEST_WORDS` (8) words, the SHA-512 of the body of the profile's image grants that sessiond accepted under the grants directory's index |
| next words | With `VIEW_MACHINE_GRANTS` only: `GRANTS_DIGEST_WORDS` (8) words, the SHA-512 of the body of image policy's grants ceiling that sessiond accepted |
| `caps[0]` | A charge-only handle to the session-scratch node, which `/temp`, `/runtime` and in-memory owner storage are charged to |
| `caps[1]` | A charge-only handle to the jobs node, which `/scratch` is charged to |
| `caps[2]` | The owner root, when the session holds owner storage on disk; none otherwise, and none with `VIEW_OWNER_IN_MEMORY` |
| last cap | With `VIEW_MACHINE_SET` only: a verified-index handle on the machine's provisioning statement (procmgr's `OPEN_INDEX`), after the owner root when there is one |

Each path is a set's install path: absolute, ending `.set`. The view service reads each set through
procmgr's `READ_VERIFIED` in the configuration role under that path, and each of its sub-listings,
checked against its reference's length and SHA-512, at the set's path followed by `.<index>`
([docs/view.md](view.md) § Composition). With `VIEW_MACHINE_SET`, it then reads the statement's
`apps.set` and its sub-listings through the handle (procmgr's `READ_MEMBER`), and composes the set
after the profile's sets; a machine set refused, one that cannot be read, does not verify or does
not parse, is logged and fails nothing ([docs/view.md](view.md) § Composition).

With `VIEW_GRANTS`, the view service reads `/system/config/grants/<profile>.grants` through
procmgr's `READ_VERIFIED` in the configuration role, and takes it for the session's launches only
when its body's SHA-512 is the one `INIT` names and it decodes; a file refused so, or a name that is
no label, is logged and fails nothing, and the session's launches apply its machine grants within
the ceiling, when it took them, and otherwise the default rules alone
([launch.md](launch.md#the-rules) § The rules). The view service trusts sessiond for the name and
the digest alone: the file is read, verified and decoded here.

With `VIEW_MACHINE_GRANTS`, the view service reads the statement's `grants/<profile>.grants`
through the handle (procmgr's `READ_MEMBER`) and `/system/config/sessiond/machine.grants` through
procmgr's `READ_VERIFIED` in the configuration role, and takes them for the session's launches only
when the ceiling's body's SHA-512 is the one `INIT` names and both decode; a statement that holds no
such file grants nothing, and one refused so, or a name that is no label, is logged and fails
nothing, and the session's launches apply its image grants alone. As for the image grants, the
view service trusts sessiond for the name and the digest alone.

At its longest, every set path and the profile's name at their bounds with both digests, `INIT` is a
word short of a message: `INIT_MAX_WORDS` is 63, `MSG_DATA_WORDS_MAX` 64. A block a later change
adds goes in a request of its own before `INIT`, as `NAMED_CAPS` does, or takes its words from a
smaller bound.

Reply `SUCCESS`: `data[0]` the apps `/apps` lists, `data[1]` the names `/commands` lists, `data[2]`
the set rows the composition refused, those of a root the session's process tree does not hold among
them (procmgr's `QUERY_ROOT`, [docs/view.md](view.md) § Composition), each logged; `caps[0]` the
leader's root, a SEND|GRANT node cap on the root of the view with every namespace right but `ADMIN`.
The view service keeps the charge handles and the owner root for its life, and deletes the
verified-index handle once it has composed the view.

| Code | Meaning |
|---|---|
| `INVALID_ARGUMENT` | A flag outside `VIEW_FLAGS`, an owner root with `VIEW_OWNER_IN_MEMORY`, fewer than two caps, `VIEW_MACHINE_SET` without a handle or a fourth cap without it, more than `SETS_MAX` sets, a name block that does not read, `VIEW_GRANTS` or `VIEW_MACHINE_GRANTS` without the profile's name block and its digest, `VIEW_MACHINE_GRANTS` without `VIEW_MACHINE_SET`, a word after the last block or the digests, or a path that is not a set's install path |
| `ALREADY_INIT` | The view is composed already |
| `SET_REFUSED` | A set, or one of its sub-listings, cannot be read, does not verify or does not parse; logged |
| `OUT_OF_MEMORY` | The in-memory trees cannot be made, their thread or the reaper's started, or the leader's root or the in-memory owner root minted |
| `IO_ERROR` | memmgr does not state the max of the jobs node, which sizes the windows of the sessions ([tmpfs.md](tmpfs.md) § Charging) |

A refused `INIT`'s caps are deleted.

---

## Label 12: `NAMED_CAPS`

Hand the view service named capabilities for its launches to grant ([launch.md](launch.md) § Named
capabilities). Sent by sessiond on its `SESSIOND_BADGE` before `INIT`, once for each window of up
to `MSG_CAP_SLOTS_MAX` (4) of them, as many times as the session's capabilities need; after
`INIT` succeeded it is refused `ALREADY_INIT`, so `INIT` completes the table and no launch sees
part of it. The words are a named round's (`ipc::bootstrap::pack_named`): each cap is named by a
name block, in the caps' order.

| Word | Content |
|---|---|
| `data[0]` | The names' lengths, one byte each, in the caps' order |
| `data[1]` on | The names' bytes, one after the other, zero-padded to a whole word |
| `caps[0]` to `caps[3]` | The capabilities, `caps[i]` named by the `i`-th name |

Reply `SUCCESS` with no word and no cap: the view service holds each capability under its name for
the session's life, and copies it into each launch that grants it.

| Code | Meaning |
|---|---|
| `INVALID_ARGUMENT` | A cap of 0, words that do not read as a named round of the caps, a name that is neither a named capability's `<service>.<name>` (`app_manifest::forms::is_capability`) nor one of the floor's (`process_abi::FLOOR_NAMES`: `timed`), or a name an earlier cap of this request or an earlier `NAMED_CAPS` carried |
| `LIMIT` | The view service would then hold more than `NAMED_MAX` (16, `process_abi::GRANTED_MAX`) named capabilities |
| `ALREADY_INIT` | The view is composed already |
| `OUT_OF_MEMORY` | The table's memory could not be had |

A refused `NAMED_CAPS`'s caps are deleted, and the table is as it was before it.

---

## Label 13: `SPACES`

Hand the view service the session's spaces ([view.md](view.md) § Spaces). Sent by sessiond on its
`SESSIOND_BADGE` before `INIT`, once for each window of up to `MSG_CAP_SLOTS_MAX` (4) roots, as many
times as the session's spaces need; after `INIT` succeeded it is refused `ALREADY_INIT`, so a
session's spaces are fixed when it is composed. The words are a named round's, as `NAMED_CAPS`'
(`viewd_labels::decode_spaces`, `spaces_message`): each cap is a space's root, named by the space's
name, in the caps' order. SPACES carries no access: each root is held at its own rights.

| Word | Content |
|---|---|
| `data[0]` | The names' lengths, one byte each, in the caps' order |
| `data[1]` on | The names' bytes, one after the other, zero-padded to a whole word |
| `caps[0]` to `caps[3]` | The roots, `caps[i]` the root of the space named by the `i`-th name |

Reply `SUCCESS` with no word and no cap: the view service holds each root under its name for the
session's life and serves it at `/spaces/<name>`.

| Code | Meaning |
|---|---|
| `INVALID_ARGUMENT` | A cap of 0, words that do not read as a named round of the caps, a name that is not of the entry-name form (`objsig::app::ident::is_entry_name`), a cap that is not an endpoint capability with Send and Grant (a node root), or a name an earlier cap of this request or an earlier `SPACES` carried |
| `LIMIT` | The view service would then hold more than `SPACES_MAX` (8) spaces |
| `ALREADY_INIT` | The view is composed already |
| `OUT_OF_MEMORY` | The table's memory could not be had |

A refused `SPACES`' roots are deleted, and the table is as it was before it.
---

## Label 2: `RESOLVE_COMMAND`

Resolve a name of `/commands` to its app and entry, for a launcher to create it with
`CREATE_FROM_APP` ([services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) §
Label 39). On the leader's resolver it resolves in the session view, a server session's as its view
holds `/commands` once `ADOPT_LEADER` composed it ([view.md](view.md) § The tree); on a job badge,
in the view the badge names (§ Resolving on a job badge).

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
| `STALE_JOB` | On a job badge: the badge's job or launch view has ended |
| `OUT_OF_MEMORY` | On a job badge: the root of a tree of an app could not be minted |

On a job badge, `NOT_FOUND` also answers a view that holds no `/commands`.

### Resolving on a job badge

A launched process holds no resolver: its `viewd.job` resolves `RESOLVE_COMMAND` and `RESOLVE_APP`,
so it can create a command or an app its view holds and launch it into its job (`LAUNCH_VIEW`). The
resolve is answered from the view the badge names, the session view for the leader's badge, whether
or not the job's first process was launched, since a resolve launches nothing: a name resolves only
when that view holds `/commands`, and an app only when its `/apps` lists it; anything else is
answered `NOT_FOUND`, as an app the session does not hold.

The answer carries the view service's own read-only tree of the app, the root of its
`/apps/<identifier>` on the apps endpoint ([apps.md](apps.md)), in place of the store directory, and
the tree of the interpreter for an interpreted entry, which `CREATE_FROM_APP` walks as it walks a
store directory ([services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) §
Label 39). A job's process is so given only trees that hold the files the verified seal commits,
never a store directory or a node of the session's storage. The tree of a command's app is answered
whether or not the view's `/apps` lists the app, since holding `/commands` is what lets a process
run the session's commands, and the interpreter's tree whether or not it lists the interpreter's
app, since an interpreted entry is created only with it. Either tree, as one the view's `/apps`
lists, lets its holder create any entry of the app that is not hidden, and launch it within its own
view: a job badge so reaches the apps of the commands its view holds and the interpreters of the
entries it resolves, besides the apps its `/apps` lists.

---

## Label 3: `RESOLVE_APP`

Resolve an entry of an app of the view, named by the app's identifier and the entry's name or the
path of the executable it runs, for its creator to create it with `CREATE_FROM_APP`. sessiond
resolves the leader's entry with it before it creates the leader. On the leader's resolver it
resolves in the session view, a server session's within the apps its `/apps` lists once
`ADOPT_LEADER` composed it; on a job badge, in the view the badge names, as `RESOLVE_COMMAND`
does (§ Resolving on a job badge).

| Word | Content |
|---|---|
| `data[0]` | The identifier's length, 1 to `CREATE_APP_IDENTIFIER_MAX` (255) bytes, in bits 0 to 31; `RESOLVE_BY_EXEC` (bit 32) names the entry by its executable |
| `data[1]` on | The identifier's bytes, zero-padded to a whole word |
| Then | The entry name's length, 1 to `CREATE_APP_ENTRY_MAX` (64) bytes, or with `RESOLVE_BY_EXEC` the executable's path, 1 to `RESOLVE_EXEC_MAX` (255) bytes, then its bytes, zero-padded to a whole word; no word after them. The blocks together fit the message (`RESOLVE_APP_MAX_WORDS`, 64) |

The view service finds the app among the apps of the view, so an identifier the composition refused
is not found, and reads its seal as for `RESOLVE_COMMAND`. It takes the named entry from the seal,
or with `RESOLVE_BY_EXEC` the one entry whose executable, its seal line's path relative to the
app's tree, is the path: the seal names its entries by name alone, so two entries may run one
executable, and such a path is refused `EXEC_AMBIGUOUS` rather than answered with either. A hidden
entry is answered as any other: the answer grants no create, which procmgr decides on the creator's
rights ([services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) § Label 39).

Reply `SUCCESS` as `RESOLVE_COMMAND`'s.

| Code | Meaning |
|---|---|
| `INVALID_ARGUMENT` | A name block does not read, a bit of `data[0]` beside the length and `RESOLVE_BY_EXEC` is set, or a word follows the entry's |
| `NOT_INIT` | No `INIT` has composed the view |
| `NOT_FOUND` | The view holds no app of the identifier; its seal holds no entry of the name, or none that runs the executable; the entry's interpreter is no app of the view under the seal's root; or a store directory is absent |
| `EXEC_AMBIGUOUS` | With `RESOLVE_BY_EXEC`: two or more entries of the seal run the executable |
| `SEAL_MISMATCH` | The seal's body's SHA-512 is not the row's seal hash, or the seal does not parse |
| `IO_ERROR` | As for `RESOLVE_COMMAND` |
| `STALE_JOB`, `OUT_OF_MEMORY` | On a job badge, as for `RESOLVE_COMMAND` |

---

## Label 4: `JOB_BADGE`

Start a job: the leader names its ceiling, the entries of its view a launch into the job may
grant, and takes the job's badge, with which it launches the job's first process
([docs/launch.md](launch.md)).

| Word | Content |
|---|---|
| `data[0]` | The count of paths, 0 to `PATHS_MAX` (9) |
| `data[1]` on | One name block per path: its length, 1 to `SESSION_PATH_MAX` (267) bytes, then its bytes, zero-padded to a whole word; no word after the last. The blocks together fit the message (`PATHS_MAX_WORDS`) |
| `cap[0]` | A charge-only handle of the memory node the leader charges the job to (`NODE_CHARGE_HANDLE`), which the job's `/scratch` is charged to; the view service holds it until the job ends and deletes it then, and deletes it at once on a refusal |

A path is `/`, the whole view, or one of the root entries a launch grants: `/apps`, `/commands`,
`/files`, `/settings/common`, `/temp` and `/runtime`, or a volume, `/volumes/<name>`, or a space,
`/spaces/<name>` (`/volumes` and `/spaces` alone are none). Each must be held by the leader's view,
a volume by its placement and a space by `SPACES`. An app's tree and an app's own storage are no
part of a ceiling: a tree passes down a job whatever its ceiling, and own storage is held by
declaration.

Reply `SUCCESS` with no word and cap[0] the job badge: a SEND on the request endpoint of kind `JOB`
(3) carrying `JOB_RIGHT_LAUNCH` and `JOB_RIGHT_LEADER`, whose identity names the job and the
leader's view. It is a copy of an original the view service keeps and revokes when the job ends;
what a holder derived past what one call ends goes with the view service's reaper
([launch.md](launch.md) § Lifetimes). The job's `/scratch`, an empty tree charged through `cap[0]`,
is made before the reply and ended with the job ([tmpfs.md](tmpfs.md) § A job's scratch).

| Code | Meaning |
|---|---|
| `INVALID_ARGUMENT` | The paths do not decode, a path names no root entry a launch grants, or memmgr refuses `cap[0]` as a node handle |
| `NOT_INIT` | No `INIT` has composed the view |
| `NOT_IN_VIEW` | The leader's view does not hold a path, a volume the session has not placed or a space it does not hold among them |
| `LIMIT` | The view service holds `JOBS_MAX` (16) jobs, the places its ended jobs left taken leave no share of `PROCESSES_PER_JOB` (96) for one more ([launch.md](launch.md) § Bounds), the session has spent its job serials, or no job tree id is free |
| `IO_ERROR` | The call to memmgr for the `/scratch` root's page failed |
| `OUT_OF_MEMORY` | The badge could not be minted, the reaper has no room for its end, or the node gave no page for the `/scratch` root |

---

## Label 5: `LAUNCH_VIEW`

Compose and install the view of a child that `CREATE_FROM_APP` made and that has not started,
granting it the entries the launcher names ([docs/launch.md](launch.md)). Sent on a job badge:
the leader's, which launches the job's first process once, or the one a launch view's process
holds as `viewd.job`, which launches into the same job.

| Word | Content |
|---|---|
| `data[0]` | The count of paths, 0 to `PATHS_MAX` (9), as `JOB_BADGE`'s; with `LAUNCH_CWD` (bit 32) set, a working directory follows the paths; with `LAUNCH_ASKS` (bit 33) set, the launched entry's own path asks are granted beside the paths |
| `data[1]` on | One name block per path, as `JOB_BADGE`'s; then, with `LAUNCH_CWD`, the working directory's name block, 1 to `CWD_PATH_MAX` (496) bytes |
| cap[0] | The child's launcher handle, with the Send right, carrying `LAUNCHER_RIGHT_QUERY`, `LAUNCHER_RIGHT_OBSERVE` and `LAUNCHER_RIGHT_NARROW`; the view service deletes it on every path |

The view service has the kernel confirm that the launcher handle is on procmgr's endpoint
(`SYS_ENDPOINT_IDENTIFY` with its installer), so no call on the handle waits on a server the caller
chose. It narrows the handle (`NARROW`) to a job-control handle of its own, carrying
`JOB_RIGHT_OBSERVE` alone, which a revoke by the caller does not reach, and names the child by it in
every round of an install and in `OBSERVE`, so it can always end an install it opened. On it procmgr
confirms that the child is one `CREATE_FROM_APP` or `CREATE_UNSEALED` made in the leader's tree that
has not started (an `INSTALL_VIEW` open that stages nothing, then its abort). The view service asks
procmgr for the identity the child was created with (`QUERY_IDENTITY`), maps it to an app of the
view, reads the app's manifest under the recorded seal (`READ_APP_FILE`) and checks it against the
seal, and composes the grant: each root entry held by the launcher's view, asked by the launched
entry under an ask the rules grant, and within the job's ceiling, a launch naming one beyond the
ceiling, or one only an ask the rules leave to consent covers, being referred to the leader instead
(§ Label 7), and an ask the rules withhold counting as not asked ([docs/launch.md](launch.md) § The
rules); with `LAUNCH_ASKS`, each part of the namespace the entry's own path asks name (`files`,
`commands`, `home`, `temp`, `runtime`, `namespace`, `namespace:read`, `volume:<name>`,
`space:<name>`) that the launcher's view holds, granted or referred as a named path of it is, and
none the launcher's view does not hold, which is left out of the view rather than refused, beside
the named paths, whose checks and refusals stand ([docs/launch.md](launch.md) § The grant); each
`/apps/<identifier>` the launcher's view holds, passed down the job; and the app's own storage its
entry declares, which a path may name only as the child's own. It walks the working directory, when
the launch names one, in the child's composed view. It installs the view on the child through the
view installer sessiond handed it (`INSTALL_VIEW`): the launch view's root, the app's tree as the
bundle, the working directory, a copy of each floor entry its named table holds (`timed`), before
what the launch grants, and a job badge naming the new view, minted on the jobs endpoint and without
`JOB_RIGHT_LEADER`, as the granted entry `viewd.job`; and it observes the child, or for a job's
first process its job, so the view, and at the job's end its badges, are freed.

Reply `SUCCESS` with no word and no cap: the view is installed, and the child may start.

Reply `PENDING` with `data[0]` the ticket and no cap when every path passes the checks above and
some lie beyond the job's ceiling or are covered only by an ask the rules leave to consent, or, with
`LAUNCH_ASKS`, a part an ask places is: the launch is
referred to the leader, nothing is installed and nothing of the caller's is kept, and the child
stays unstarted. `TICKET` on the same badge reads the referral's end (§ Label 8;
[docs/launch.md](launch.md) § Referrals).

| Code | Meaning |
|---|---|
| `INVALID_ARGUMENT` | The paths do not decode, a path names no entry a launch grants, or the working directory does not decode, is not absolute, or holds an empty, `.` or `..` component |
| `CWD_REFUSED` | The working directory lies under `/self`, or, on the leader's badge, under `/scratch`, the leader's and not the job's |
| `NOT_INIT` | No `INIT` has composed the view |
| `NOT_ADOPTED` | sessiond has not handed the view service its installer (`ADOPT_LEADER`) |
| `STALE_JOB` | The badge's job or launch view has ended |
| `JOB_LAUNCHED` | The leader's badge, of a job whose first process was launched |
| `NOT_ADMITTED` | The launcher handle is not on procmgr's endpoint, was revoked, or lacks the Send right, `LAUNCHER_RIGHT_QUERY`, `LAUNCHER_RIGHT_OBSERVE` or `LAUNCHER_RIGHT_NARROW`, procmgr does not confirm it as a child `CREATE_FROM_APP` or `CREATE_UNSEALED` made in the leader's tree that has not started and whose view no install holds or committed, procmgr recorded no app identity for the child or records it as an agent (`IDENTITY_AGENT`), whose record names its creator's entry and which runs only under its creator's view (`INHERIT_VIEW`), or no set row of the session maps the app or its interpreter |
| `MANIFEST_REFUSED` | The app's seal in its store does not split or its hash is not the set row's, the manifest's read was refused, or it does not decode, disagrees with the seal, or states no such entry |
| `LEADER_ONLY` | The entry's `callers` is `leader` and the badge lacks `JOB_RIGHT_LEADER` |
| `NOT_IN_VIEW` | The launcher's view does not hold a path, an `/apps/<identifier>` or a volume among them |
| `NOT_DECLARED` | A path names `/settings/<identifier>` or `/containers/<identifier>` that is not the launched app's own storage its entry declares, or the session holds no owner storage |
| `NOT_ASKED` | No ask of the launched entry covers a path the launch names, or only an ask the rules withhold does |
| `REFERRALS_FULL` | A path, or with `LAUNCH_ASKS` a part an ask places, lies beyond the job's ceiling or is covered only by an ask on consent while the job holds `REFERRALS_PER_JOB` (4) tickets, or the session has spent its ticket serials |
| `CWD_ABSENT` | The child's composed view does not hold the working directory |
| `CWD_BUSY` | The walk to a working directory outside the tmpfs trees is not admitted while other walks wait on servers (`WALKS_PER_JOB` 1 a job, `LAUNCH_WALKS_MAX` 2 in all), checked once the request decodes and its badge resolves, before any refusal or referral that needs procmgr or the composition (a path naming no entry a launch grants among them), which a request sent again once a walk ends then meets; or, once the launch reaches the walk, the walk is not admitted among the launch views' forwarded calls (`FORWARDS_PER_JOB` 2 a job, `LAUNCH_FORWARDS_MAX` 3 in all); nothing was installed, and the request may be sent again on the same launcher handle until one ends, for `viewd_labels::BUSY_WAIT_MS` (20 s) at most, by when a walk a stalled server holds has ended. Not `LIMIT`, which stays until the launcher or its job frees something |
| `CWD_HELD` | As `CWD_BUSY`, while a system sleep holds the disks that the walks in flight wait for ([view.md](view.md) § A held disk): the request may be sent again the same way, and `viewd_labels::BUSY_WAIT_MS` counts from the last such answer |
| `LIMIT` | The job holds its `PROCESSES_PER_JOB` (96) places, one for each of its processes and each observer whose end the view service has not received, no view serial is left for it ([launch.md](launch.md) § Bounds), or the groups of the launched app do not fit the session's `GROUPS_HELD_MAX` (256) |
| `INSTALL_REFUSED` | procmgr refused a round of the install or the observer; the install is aborted |
| `IO_ERROR` | A call to procmgr or a read failed, or the walk to the working directory failed |
| `OUT_OF_MEMORY` | A badge, a node cap or a copy could not be made, the reaper has no room for the badge's end, or the event queue was not made |

---

## Label 6: `ADOPT_LEADER`

Hand the view service the view installer over the session's leader, once: the authority with which
`LAUNCH_VIEW` installs the views of the leader's descendants, with the session's instance and
the means to read the leader's app. sessiond mints the installer on its session creator
(`MINT_VIEW_INSTALLER`) once the leader is made, and sends it on its SEND.

| Word | Content |
|---|---|
| `data[0]` on | The instance: one name block, its length, 1 to `INSTANCE_MAX` (64) bytes, then its bytes; the profile's name ([view.md](view.md) § The tree) |
| cap[0] | The view installer (`procmgr_labels::VIEW_INSTALLER`) |
| cap[1] | The leader's launcher handle, narrowed to `LAUNCHER_RIGHT_QUERY` alone |

A request with any other cap count is refused by the gate. The kernel first confirms that both caps
are on procmgr's endpoint (`SYS_ENDPOINT_IDENTIFY`): cap[0], which procmgr mints with the right to
be the key of that question, against the procmgr capability procmgr gave the view service at its
creation, then cap[1] against cap[0]. So no call waits on a server the sender chose, and the record
is procmgr's. On cap[1] the view service then reads procmgr's record of the leader's app
(`QUERY_IDENTITY`), never sessiond's word, maps it to an app of the view as a launch does, and reads
the entry's manifest under the recorded seal: the session view then serves the leader its app's own
storage as its entry declares it ([view.md](view.md) § The tree). With `INIT`'s `VIEW_SERVER`, the
view service also composes here the holdings the server's session view holds from then on, the
leader's entry's asks granted by the session's rules within the whole session
([view.md](view.md) § The tree).

The view service answers within `ADOPT_DEADLINE_MS` (50 s) of the start of its answer, or of the
end of a system sleep's device phase that overlapped it ([view.md](view.md) § A held disk): each
call it makes is bounded by what remains of it, and a call the deadline ends fails the request
(`NOT_ADMITTED` for the query of procmgr's record, `IO_ERROR` otherwise). sessiond waits
`ADOPT_TIMEOUT_MS` (60 s), above it, counted the same way; when a phase outlasted that wait,
sessiond sends the request again with a new installer, and `ALREADY_ADOPTED` then answers that the
first one was carried out.

Reply `SUCCESS` with no word and no cap. cap[1] is deleted on every path.

| Code | Meaning |
|---|---|
| `INVALID_ARGUMENT` | The instance does not decode or is not of the entry-name form; the installer is deleted |
| `NOT_INIT` | No `INIT` has composed the view; the installer is deleted |
| `ALREADY_ADOPTED` | An installer was adopted already; the installer is deleted |
| `NOT_ADMITTED` | A cap is not on procmgr's endpoint, or cap[0] cannot be the key; procmgr recorded no app identity for the leader, or no set row of the session maps it; the installer is deleted |
| `MANIFEST_REFUSED` | As for `LAUNCH_VIEW`; the installer is deleted |
| `LIMIT` | The groups of the leader's app do not fit the session's `GROUPS_HELD_MAX` (256); the installer is deleted |
| `IO_ERROR` | A call to procmgr or a read failed or ran past the deadline; the installer is deleted |

---

## Label 7: `REFERRALS`

Read and refuse the launches referred to the leader, and hand over the leader's signal
([docs/launch.md](launch.md) § Referrals). Sent on the leader's `viewd.resolver`.

| Word | Content |
|---|---|
| `data[0]` | The verb: `REFERRAL_NEXT` (0), `REFERRAL_REFUSE` (1) or `REFERRAL_WATCH` (2) |
| `data[1]` | For `REFERRAL_NEXT`, a ticket, 0 for the first; for `REFERRAL_REFUSE`, the ticket refused; for `REFERRAL_WATCH`, 0 |
| cap[0] | For `REFERRAL_WATCH` alone, and needed by it: the leader's signal, a capability with the notify right alone to a Notification of the leader's |

Before the verb is answered, every pending ticket past its timeout ends timed out.

- `REFERRAL_NEXT` replies `SUCCESS` with the first pending ticket after `data[1]`, in ticket
  order (`ReferralAnswer`): `data[0]` the ticket, `data[1]` and `data[2]` the entries referred
  read-write and read-only, as masks of the `REFERRED_*` bits (`/apps` bit 0, `/commands` bit 1,
  `/files` bit 2, `/settings/common` bit 3, `/temp` bit 6, `/runtime` bit 7, bits 4 and 5 unused,
  `/` bit 8, and the session's volume at index `i`, in the
  order the volumes were placed, bit `REFERRED_VOLUMES_SHIFT` (32) plus `i`, and `/spaces/<name>` at
  index `i` of the session's spaces, in the order `SPACES` named them, bit `REFERRED_SPACES_SHIFT`
  (16) plus `i`, `SPACES_MAX` bits in `REFERRED_SPACES`, within `REFERRED_ALL`), then the launched
  app's identifier and its entry's name, one name block each.
- `REFERRAL_REFUSE` ends the ticket refused and sends its launcher's signal, if one is kept; reply
  `SUCCESS` with no word.
- `REFERRAL_WATCH` keeps the signal for the session's life, in place of an earlier one, which is
  deleted; the view service sends it bit 0 (`REFERRAL_SIGNALLED`) each time it queues a referral,
  and at once when one is pending. Reply `SUCCESS` with no word.

| Code | Meaning |
|---|---|
| `INVALID_ARGUMENT` | The verb is unknown, `data[1]` of `REFERRAL_WATCH` is not 0, a cap is sent with `REFERRAL_NEXT` or `REFERRAL_REFUSE` or none with `REFERRAL_WATCH`, or the signal is not a Notification capability with the notify right alone; any cap is deleted |
| `NOT_INIT` | No `INIT` has composed the view; any cap is deleted |
| `NOT_FOUND` | `REFERRAL_NEXT` found no pending ticket after `data[1]`, or the ticket `REFERRAL_REFUSE` names is not pending |

---

## Label 8: `TICKET`

Read the end of a referred launch ([docs/launch.md](launch.md) § Referrals). Sent on a job badge of
the job and the view whose `LAUNCH_VIEW` was referred: the leader's, or a launch view's
`viewd.job`.

| Word | Content |
|---|---|
| `data[0]` | The ticket the `LAUNCH_VIEW` answered `PENDING` with |
| cap[0] | Optional: the launcher's signal, a capability with the notify right alone to a Notification of the launcher's |

Reply `PENDING` with no word while the ticket is pending: the view service keeps the signal, in
place of an earlier one, which is deleted, and sends it bit 0 (`REFERRAL_SIGNALLED`) when the
ticket ends. Reply `REFERRAL_REFUSED` or `REFERRAL_TIMED_OUT` with no word once it has ended: the
answer releases the ticket, so a second `TICKET` of it answers `NOT_FOUND`. The view service
deletes the signal on every path but a pending ticket's.

| Code | Meaning |
|---|---|
| `INVALID_ARGUMENT` | The signal is not a Notification capability with the notify right alone |
| `NOT_INIT` | No `INIT` has composed the view |
| `STALE_JOB` | The badge's job or launch view has ended, which released its tickets |
| `NOT_FOUND` | The badge's job and view hold no such ticket |

---

## Label 9: `VOLUME_PLACER`

Mint a volume placer, the one authority that places a root under the session's `/volumes`
([docs/view.md](view.md) § Volumes). Sent on the leader's `viewd.resolver`, with no word and no
cap. The leader hands the placer on to the program that mounts a medium or unlocks a volume.

Reply `SUCCESS` with cap[0] the placer: a SEND with Grant on the request endpoint, badged
`VOLUME_PLACER_BADGE` (kind 4, `VOLUME_RIGHT_ADD` alone, identity 0). It carries `ADD_VOLUME`
alone: the gate refuses every other label sent on it `WrongKind`. A placer is never revoked: it
places roots for the session's life.

| Code | Meaning |
|---|---|
| `NOT_INIT` | No `INIT` has composed the view |
| `OUT_OF_MEMORY` | The placer could not be minted |

---

## Label 10: `ADD_VOLUME`

Place a root at `/volumes/<name>` in the session view ([docs/view.md](view.md) § Volumes). Sent
on a volume placer.

| Word | Content |
|---|---|
| `data[0]` | The name's length, 1 to `VOLUME_NAME_MAX` (64) |
| `data[1..]` | The name's bytes, packed, the bytes past it zero; no word after them |
| cap[0] | The root: a node cap the server that minted it derived the name for, a SEND with Grant on an endpoint |

The name is one path component of the entry-name form (`objsig::app::ident::is_entry_name`), the
form of the `volume:<name>` ask, so an empty name, `.`, `..` and a name holding a separator are
refused. The view service holds the root for the session's life at the index the placement takes,
the session's next, and serves `/volumes/<name>` by forwarding to it.

Reply `SUCCESS` with no word and no cap. The view service keeps the root on `SUCCESS` and deletes
it on every other path.

| Code | Meaning |
|---|---|
| `INVALID_ARGUMENT` | The name does not decode, a word follows it, it is not of the entry-name form, or the root is not an endpoint capability with Send and Grant |
| `NOT_INIT` | No `INIT` has composed the view |
| `ALREADY_PLACED` | The session holds a volume of that name |
| `LIMIT` | The session holds `VOLUMES_MAX` (16) volumes |

---

## Label 11: `INHERIT_VIEW`

Install the launch view a job badge names on a same-app child of its holder that has not started:
a child `CREATE_FROM_APP` made of a program of the app's own seal (`CREATE_APP_OWN_PROGRAM`), or
an agent `CREATE_UNSEALED` made by a process of the app ([docs/launch.md](launch.md) § Same-app
children). Sent on the job badge a launch view's
process holds as `viewd.job`; the leader's badge names the session view, under which no child
runs.

| Word | Content |
|---|---|
| `data[0]` | 0, or `LAUNCH_CWD` (bit 32) alone when a working directory follows |
| `data[1]` on | With `LAUNCH_CWD`, the working directory's name block, 1 to `CWD_PATH_MAX` (496) bytes |
| cap[0] | The child's launcher handle, as for `LAUNCH_VIEW`; the view service deletes it on every path |

The view service confirms and narrows the launcher handle as for `LAUNCH_VIEW`, then asks procmgr
for the child's identity (`QUERY_IDENTITY`): the child is admitted only when procmgr records it
as a program of its creator's own app (`IDENTITY_OWN_PROGRAM`) or as an agent of its creator
(`IDENTITY_AGENT`), and the app the record names, mapped by a set row of the session, is the
badge's view's own. It reads no manifest and composes nothing:
the child runs under the badge's view. It walks the working directory, when the request names one,
in that view, and installs the view on the child as `LAUNCH_VIEW` does, with a copy of each floor
entry its named table holds (`timed`) and a job badge naming the same view as `viewd.job`, and
observes the child, so the view lives while any process it is installed on runs.

Reply `SUCCESS` with no word and no cap: the view is installed, and the child may start.

| Code | Meaning |
|---|---|
| `INVALID_ARGUMENT` | `data[0]` sets a bit but `LAUNCH_CWD`, or the working directory does not decode, is not absolute, or holds an empty, `.` or `..` component |
| `CWD_REFUSED` | The working directory lies under `/self` |
| `NOT_INIT` | No `INIT` has composed the view |
| `NOT_ADOPTED` | sessiond has not handed the view service its installer (`ADOPT_LEADER`) |
| `NOT_INHERITABLE` | The badge is the leader's, or procmgr records no app identity for the child, or one that is neither a program of the badge's view's own app nor an agent of a process of it |
| `STALE_JOB` | The badge's job or launch view has ended |
| `NOT_ADMITTED` | As for `LAUNCH_VIEW`, for the launcher handle |
| `CWD_ABSENT` | The view does not hold the working directory |
| `CWD_BUSY` | As for `LAUNCH_VIEW`: the walk to a working directory outside the tmpfs trees is not admitted while other walks wait on servers (`WALKS_PER_JOB` 1 a job, `LAUNCH_WALKS_MAX` 2 in all), checked once the request decodes and its badge resolves, before any refusal that needs procmgr, which a request sent again once a walk ends then meets; or, once the launch reaches the walk, the walk is not admitted among the launch views' forwarded calls (`FORWARDS_PER_JOB` 2 a job, `LAUNCH_FORWARDS_MAX` 3 in all); nothing was installed, and the request may be sent again on the same launcher handle until one ends, for `viewd_labels::BUSY_WAIT_MS` (20 s) at most, by when a walk a stalled server holds has ended. Not `LIMIT`, which stays until the launcher or its job frees something |
| `CWD_HELD` | As `CWD_BUSY`, while a system sleep holds the disks that the walks in flight wait for ([view.md](view.md) § A held disk): the request may be sent again the same way, and `viewd_labels::BUSY_WAIT_MS` counts from the last such answer |
| `LIMIT` | The job holds its `PROCESSES_PER_JOB` (96) places, as for `LAUNCH_VIEW` |
| `INSTALL_REFUSED` | procmgr refused a round of the install or the observer; the install is aborted |
| `IO_ERROR` | A call to procmgr failed, or the walk to the working directory failed |
| `OUT_OF_MEMORY` | A badge, a node cap or a copy could not be made, or the event queue was not made |

---

## Namespace labels

Each node cap serves `NS_LOOKUP`, `NS_STAT`, `NS_READDIR` and `NS_FORWARD` through
`namespace_protocol::dispatch_request_or_forward`
([shared/namespace-protocol/README.md](../../../shared/namespace-protocol/README.md)). A walk that
reaches a forwarded entry is forwarded to the server that holds its tree, and its reply is that
server's; the tree and its forwarding are [docs/view.md](view.md)'s, and a launch view's
[docs/launch.md](launch.md)'s. The view's own nodes serve no
file label: a command's file is a name, not a program.

---

## Summarized By

[services/viewd/README.md](../README.md)
