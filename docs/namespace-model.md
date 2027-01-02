# Namespace Model

The namespace is a graph of capabilities. Holding a node capability *is* the
authority to interact with that node and the entries reachable through it.
There is no system-wide path, no ambient lookup, and no identity-based
override.

---

## Principles

- The capability *is* the namespace. A directory capability conveys access
  to that directory's subtree and nothing else.
- No process-global filesystem authority exists. A process given zero
  namespace capabilities has no namespace access. A process given several
  holds them independently.
- No surface for enumeration outside what was granted. Operations on a
  capability MUST NOT reveal entries, parents, mounts, or metadata not
  reachable through that capability.
- Walking is monotonically attenuating. A capability obtained by walking
  from a parent capability MUST NOT carry rights that exceed the parent's.
- Authority is delivered, not discovered. Every namespace capability a
  process holds arrived via the delivery at its creation, by its spawner
  or, for a process created from an app in a session, by the session's
  view service (see [Initial Capability Delivery](#initial-capability-delivery)
  and [Views](#views)), or via IPC from another process that already held it.

---

## Node Capabilities

A **node capability** is a badged send capability on a namespace
server's endpoint. The badge packs a server-private node identifier and
a namespace rights mask (layout in
[shared/namespace-protocol/README.md](../shared/namespace-protocol/README.md)
§ Badge shape; see [Namespace Rights](#namespace-rights)). See
[capability-model.md](capability-model.md) §"Badges" for the
kernel-side derivation and set-once semantics that govern these caps.

A node capability is one of four kinds, distinguished only by the rights
the server permits and the operations the server accepts on the
addressed node:

- **Directory capability** — references a directory node. Operations:
  `NS_LOOKUP`, `NS_READDIR`, `NS_STAT`, and the `MUTATE_DIR`-gated
  `FS_CREATE`, `FS_REMOVE`, `FS_MKDIR`, `FS_RENAME`, and, on a server
  that keeps sockets and FIFOs, `FS_BIND` and `FS_MKFIFO`.
- **File capability** — references a file node. Operations: `NS_STAT`,
  `FS_OPEN`, and the stateless file labels `FS_READ`, `FS_WRITE`,
  `FS_WRITE_MEMORY`, and `FS_TRUNCATE`; the request gate checks each
  request label against the caller's namespace rights
  (`namespace_protocol::driver::TABLE`). `FS_OPEN` mints an **open
  capability**, a cap of its own kind on the same server that names one open of the file and carries
  the file cap's rights; the open's `FS_READ_MEMORY`, `FS_RELEASE_MEMORY`, and `FS_CLOSE` go to it,
  and it takes the stateless file labels and `NS_STAT` as the file cap does
  ([services/fs/docs/fs-driver-protocol.md](../services/fs/docs/fs-driver-protocol.md) § Label 18).
  A write names an offset or the file's end, where the server appends it within the one request.
- **Socket and FIFO capabilities** — reference a rendezvous node, which
  only a server that keeps one in memory has (the view service's tmpfs
  trees). Operations: `NS_STAT`, and `FS_CONNECT` on a socket,
  `FS_OPEN_FIFO_READ` and `FS_OPEN_FIFO_WRITE` on a FIFO, which hand out
  caps on the node's kernel objects
  ([services/fs/docs/fs-driver-protocol.md](../services/fs/docs/fs-driver-protocol.md)
  § Sockets and FIFOs).
- Every kind also takes `NS_FORWARD`, which walks a path from the node
  within a bound on its rights, or with no path re-mints the node at
  fewer rights ([shared/namespace-protocol/README.md](../shared/namespace-protocol/README.md)
  § `NS_FORWARD`).
- **Session capability** — minted by `FS_SESSION`, which any node
  capability of a filesystem driver takes: names one session, whose
  opens' records live in pages charged to a memory node of its client.
  It carries no request of its own; every `FS_OPEN` carries a copy
  ([services/fs/docs/fs-driver-protocol.md](../services/fs/docs/fs-driver-protocol.md)
  § Label 23).

The kernel layer holds no notion of "directory" or "file." Type
distinctions are server-private and surface to clients via the
kind word of the `NS_LOOKUP`, `NS_FORWARD`, `NS_STAT`, and `NS_READDIR`
replies.

### Derivation root

Every node capability the system ever issues derives from a server's
**namespace endpoint capability**: the un-badged endpoint capability the
server receives on, or the un-badged SEND copy of it that a composing
server holds to mint caps across a mount (see
[Cross-server entries](#cross-server-entries)). A server that serves
per-session endpoints (§ Revocation) also issues node
capabilities on each of them, and each per-session endpoint is a
derivation root of its own, whose original, or the two capabilities it
split the original into, the endpoint's creator holds.
The namespace tree therefore lives in server state, not in the kernel's
derivation graph.

### Revocation

`cap_revoke` on a server's namespace endpoint capability revokes every
node capability that server has issued on it, and revoking a
per-session endpoint's original revokes every capability issued on that
endpoint; tearing a server down revokes its namespace endpoint and the
original of each of its per-session endpoints. This is the
"kill the server" hammer. A creator that serves other clients too keeps in
the original's place a receive capability and the SEND every issued
capability derives from, neither derived from the other: revoking the first
stops the server at once, whatever clients derived from what they hold, and
the second is revoked on a thread that serves no client
([namespace-composition.md](../services/vfsd/docs/namespace-composition.md#revocation)
§ Revocation).

`cap_revoke` on a single derived node capability invalidates only that
capability's derivation descendants; the target capability itself is
preserved (see [docs/capability-model.md](capability-model.md)
§Revocation). Node capabilities derived elsewhere in the namespace tree
remain valid until their holders close them or the server is killed.

A system namespace server (vfsd, every filesystem driver, and a
session's view service) MUST serve each session on an endpoint made for
that session, and MUST mint every capability it issues for the session
(node, open and filesystem-session capabilities) on that endpoint. The
endpoint's creator keeps its original, or the two capabilities in its
place, for the session's life and revokes it at the session's end, which
revokes every capability minted for the session, wherever it went
([capability-model.md](capability-model.md) § Per-session endpoint
pattern; [session-supervision.md](session-supervision.md) § Per-session
endpoints). Implementation status: vfsd serves sessions on such endpoints
([vfs-ipc-interface.md](../services/vfsd/docs/vfs-ipc-interface.md)
§ Session minter), and sessiond creates one at each session's start
([services/sessiond/README.md](../services/sessiond/README.md)). fatfs serves
each session on an endpoint vfsd makes for that session and driver, and
mints the session's capabilities on it
([namespace-composition.md](../services/vfsd/docs/namespace-composition.md)
§ Per-session driver endpoints); a capability reached through the system
root, outside any session, is minted on the driver's service endpoint and
lives until the driver's teardown. The view service serves each
session on four endpoints sessiond makes for it: it mints every node
capability of the session's views on its namespace endpoint, apart from
those of its in-memory trees, which it mints on its tmpfs endpoint, beneath
whose copy it also creates their sockets' and FIFOs' kernel objects, and
those of its app trees, which it mints on its apps endpoint
([apps.md](../services/viewd/docs/apps.md)), and sessiond revokes the
originals at the session's end
([services/viewd/README.md](../services/viewd/README.md)).

Revocation of one subtree within an endpoint requires server-side
bookkeeping (revocation epochs in the badge, or per-server
revoked-subtree tracking). A server MAY implement it; the protocol
contract does not require it.

---

## Namespace Rights

Namespace rights are a 24-bit mask packed into the high bits of the
node-capability badge. They are distinct from the kernel's
[capability rights](capability-model.md#rights-and-attenuation), which
govern the cap-as-send-capability layer (`SEND`, `MAP`, etc.). Every
node capability is a `SEND` cap from the kernel's perspective; namespace
rights are only inspected by the server.

Bit assignments and their gated operations are specified in
[shared/namespace-protocol/README.md](../shared/namespace-protocol/README.md)
§ Rights.

Servers MUST reject any operation requiring a rights bit that is not
set in the caller's badge. Servers MUST NOT promote rights at any
operation; rights can only narrow.

Any holder can narrow its own capability: an `NS_FORWARD` with no path
re-mints the addressed node carrying the rights its badge and the request
have in common, and refuses them empty
([shared/namespace-protocol/README.md](../shared/namespace-protocol/README.md)
§ `NS_FORWARD`). The new capability carries no right the held one lacks.

---

## Per-Entry Rights and Visibility

Each entry in a directory's storage carries two namespace-rights masks
in addition to the child's target (a local `node_id`, a peer namespace
endpoint, or another server's capability; see
[Cross-server entries](#cross-server-entries)) and `kind`:

- `max_rights` — the ceiling on rights any child capability minted for
  this entry MAY carry. Independent of the parent directory's rights.
- `visible_requires` — the rights the caller's directory capability
  MUST hold for this entry to be visible at lookup or readdir.

On `NS_LOOKUP`, the returned child rights equal
`parent_rights ∩ entry.max_rights ∩ caller_requested_rights`; entries
failing the `visible_requires` check appear as `NsError::NotFound` (the caller
MUST NOT be able to distinguish "hidden" from "absent"). The
namespace-protocol crate executes this uniformly for every backend; see
[`shared/namespace-protocol/README.md`](../shared/namespace-protocol/README.md)
§`NS_LOOKUP` for the wire-level dispatch.

`NS_READDIR` applies the same visibility filter: entries hidden from
this caller are skipped without contributing to the entry index, and
hidden entries do not appear in enumeration.

This composition is what gives the namespace its security properties:

- A read-only file inside a writable directory is expressed by setting
  the entry's `max_rights` accordingly, not by per-file owner overrides.
- A directory invisible to unprivileged callers is expressed by setting
  `visible_requires` to require a rights bit (e.g., `ADMIN`) the
  unprivileged caller does not hold. Such an entry does not appear in
  readdir, and lookup returns `NsError::NotFound`.
- Higher rights to a node are obtainable only from a separately
  delivered capability, minted at the source by a holder of the higher
  rights. The two capabilities name the same node with different
  rights; possessing the lesser tells the holder nothing about the
  greater's existence.

Some entries of the system tree are protected by vfsd itself (design intent; not yet implemented,
[#1997](https://github.com/kottlerg/seraph/issues/1997)). A table compiled into vfsd sets
`visible_requires` on each protected path to a rights bit of its own, which only the path's
designated holders carry, whatever the filesystem that stores the entry says of it. The first is
`/system/services`. The table takes precedence over every mask a filesystem supplies, which can
narrow a protected entry further and never open it ([storage.md](storage.md) § Protected Paths).

---

## Walking

Path resolution is client-side. A client holding a directory capability
walks a multi-component name by sending its components in `NS_LOOKUP`
requests, each against the capability the previous one returned. A server
walks as many of a request's components as it owns, with the checks a
request per component would apply at each, and returns the capability of
the last one it walked and the number it consumed; the walk stops at a
mount, whose server takes the rest, and goes on through a forwarded entry
in the server that holds the entry's tree, within the same request. The client continues from that
capability with the remaining components and drops intermediate
capabilities as it advances. The wire form is
[shared/namespace-protocol/README.md](../shared/namespace-protocol/README.md) § `NS_LOOKUP`.

There is no `..` operation. Walking up requires a separately held
capability for the parent. There is no kernel-level "absolute path";
a leading `/` in a string path is stripped and the walk begins at
whatever directory capability the client has chosen as its root.

Servers reject `.`, `..`, and names containing `/` or NUL per
[shared/namespace-protocol/README.md](../shared/namespace-protocol/README.md) § Names.

### Current working directory

Relative-path resolution anchors at a process's *current directory
capability* — a badged SEND on some namespace endpoint addressing
a directory node. The cwd cap is independent of the root cap and
need not be related to it; a process can hold a root cap addressing
`/` and a cwd cap addressing some restricted subtree, or vice versa,
or neither, or only one. There is no kernel mechanism that ties
them.

Spawners install the child's initial cwd cap via the same wire that
delivers the root cap (`procmgr_labels::CONFIGURE_NAMESPACE`, `caps[1]`;
see [procmgr IPC Interface](../services/procmgr/docs/ipc-interface.md#label-12-configure_namespace)
§ Label 12). A child without a delivered cwd cap holds no cwd cap;
relative-path resolution fails until the child obtains one (typically
by walking its root cap to a directory). The convention in std is
that `File::open` resolves a leading-`/` path against the root cap
and any other path against the cwd cap, but this is a userspace
convention — the namespace protocol interprets no path string beyond the
`/`-separated components of an `NS_LOOKUP` request.
The std bindings are specified in
[runtime/ruststd/README.md](../runtime/ruststd/README.md). For a process
created from an app in a session, the view service installs the working
directory under the rule of [Views](#views) § Working directory.

---

## Naming

Names are single components; the encoding, length, forbidden-byte and
reserved-name rules, and how backend-specific restrictions surface, are
specified in
[shared/namespace-protocol/README.md](../shared/namespace-protocol/README.md)
§ Names. Case sensitivity is backend-defined.

---

## Backends and Composition

A namespace server is any process that implements the `NamespaceBackend`
trait and serves a namespace endpoint. The protocol crate
([shared/namespace-protocol/README.md](../shared/namespace-protocol/README.md))
owns the request table that gates every request (`driver::TABLE`), the
`NS_*` dispatch (`dispatch_request`), name validation, rights
composition, visibility filtering, and capability minting; each backend
runs its own receive loop and owns only its storage layer.

This isolates the security-relevant code in a single place. Adding a
new filesystem driver is an exercise in implementing
`NamespaceBackend`; it does not re-implement namespace semantics or
access checks.

### Cross-server entries

A directory entry's stored target is one of:

- a backend-internal `node_id` — `NS_LOOKUP` mints a fresh node cap on
  this server, or
- another server's namespace endpoint (a mount point) — `NS_LOOKUP`
  mints a fresh node cap on *that* server, with rights intersected per
  the per-entry policy. Minting afresh — rather than copying a stored
  cap — is what carries attenuation across the mount boundary: a node
  cap's rights live in its badge, and the kernel forbids re-badging an
  already-badged capability, so a stored cross-server cap could only be
  copied at its original rights, laundering authority (see
  [docs/capability-model.md](capability-model.md) § Badges). The
  composing server therefore stores the peer's unbadged endpoint and
  badges each crossing lookup's result itself, or
- a capability another server minted (a forwarded entry) — the walk
  stops at the entry with its composed rights and the server sends the
  components after it, none when it ends the path, to that capability in
  one `NS_FORWARD`, which walks them as a capability of those rights
  would. The reply's capability is the other server's, minted by it at
  those rights within its own capability's, so the walk reaches what a
  walk through a local directory with the entry's ceiling and visibility
  would, and an entry hidden from the caller stays hidden. A view is
  composed of forwarded entries, so its server serves names without
  serving their contents ([Views](#views);
  [shared/namespace-protocol/README.md](../shared/namespace-protocol/README.md)
  § Forwarded entries).

This is how mounting works: there is no runtime mount-resolution table.
A "mount" is a directory entry whose stored target is the mounted
filesystem server's namespace endpoint. The composing server holds those
endpoints at boot or from runtime mount events; lookups crossing the
mount point mint cross-server capabilities and subsequent operations
go directly to the owning backend with no proxy hop. A composing server
MAY instead relay a lookup to a peer through a held badged cap (vfsd's
root-mount fall-through; see
[services/vfsd/docs/namespace-composition.md](../services/vfsd/docs/namespace-composition.md)).
The relay MUST bound the peer's walk by the caller's rights, as an
`NS_FORWARD` whose bound is the caller's badge rights (within the
request's own bound, for a relayed `NS_FORWARD`), so the peer walks as
the caller's capability would: walking stays monotonically attenuating,
and an entry hidden from the caller stays hidden, however wide the held
cap.

A "view" — for example, a per-process sandbox root — is a directory
constructed in any backend (typically a small in-memory backend) whose
entries are capabilities chosen by the view's constructor.
[Sandboxing](#sandboxing) is the application of this primitive, and a
session's views ([Views](#views)) are its application to every process
of a session.

---

## Initial Capability Delivery

A process that needs namespace access receives one or more node
capabilities at process bootstrap. The spawner supplies them through
procmgr's `CONFIGURE_NAMESPACE` call between create and start; procmgr
copies them into the child's CSpace at `START_PROCESS` and records their
slots in `ProcessInfo.system_root_cap` and `ProcessInfo.current_dir_cap`
(see [procmgr IPC Interface](../services/procmgr/docs/ipc-interface.md#label-12-configure_namespace)
§ Label 12 and [process-lifecycle.md](process-lifecycle.md) § ProcessInfo /
InitInfo Handover Discipline).

A child created from an app in a session receives its root, its working directory, its own app tree
in `ProcessInfo`'s `bundle` slot and a table of the capabilities granted to it by name from the
session's view service, through the view installer sessiond hands it (`INSTALL_VIEW`), never from
its spawner: the handle its launcher holds carries no `CONFIGURE_NAMESPACE` ([Views](#views)). A
session's app leader is the exception: sessiond, its spawner, creates it before the view service
holds the installer and installs the view the view service composed for it, through an installer it
mints over the leader and deletes after the commit ([Session Supervision](session-supervision.md) §
A session's services). procmgr's view installer, the view service's install of each launched child's
view and `ProcessInfo`'s `bundle_cap` and granted table are implemented ([procmgr IPC
Interface](../services/procmgr/docs/ipc-interface.md) § Label 50;
[services/viewd/docs/launch.md](../services/viewd/docs/launch.md)).

A process that is delivered no namespace capability has no namespace
access. The runtime library (`std`) treats this as the absence of
filesystem support and returns `Unsupported` from `std::fs` operations (see
[runtime/ruststd/README.md](../runtime/ruststd/README.md)).

There is no ambient namespace endpoint, no global lookup service, and
no `ProcessInfo` field carrying a default fs capability. Namespace
authority is positively granted, never inherited.

---

## Sandboxing

A sandboxed child process is constructed by delivering a capability
that is not the system root. The capability MAY be:

- a directory in the spawner's own subtree, derived with attenuated
  rights;
- the root of a synthetic directory composed by the spawner with
  cap entries pointing wherever the spawner chose;
- no capability: the spawner skips `CONFIGURE_NAMESPACE`, and the child has no namespace
  access at all.

There is no chroot syscall, no mount namespace, no per-process mount
table, and no permission-check syscall. The capability delivered *is*
the sandbox boundary.

Outside a session's launches, the spawner is the cap-distribution authority: it delivers the child's
root capability at process-creation time, and absent delivery the child has no namespace access. A
process created from an app in a session is the exception: the session's view service installs its
view, never its spawner, and procmgr refuses to start it before that view is committed, so a parent
never holds what its child was granted. A session's app leader is the exception: sessiond, which
creates it before the view service holds the installer, installs its view and keeps the originals of
what it grants it, its own named entries and the session's resolver ([Session
Supervision](session-supervision.md) § A session's services; [Views](#views); procmgr's refusal, its
view installer and the view service's install are implemented). Procmgr holds no namespace cap of
its own. For the wire mechanism see [`services/procmgr/README.md`](../services/procmgr/README.md);
for the std bindings see [`runtime/ruststd/README.md`](../runtime/ruststd/README.md).

---

## Views

Implementation status: the view service, the session view, the view rules as the session view meets
them and the forwarded entry (§ Cross-server entries) are built
([services/viewd/README.md](../services/viewd/README.md)), as is sessiond's install of the root the
view service's `INIT` replies as the leader's (§ The leader's root below). Launch views are built
([services/viewd/docs/launch.md](../services/viewd/docs/launch.md)), with the trees passed down a
job, `/self`, the declarations, each job's own `/scratch` and the view service's working-directory
rule, one under `/scratch` passed only within the job; the same-app child under its creator's
view is built (`INHERIT_VIEW`), as is the runtime's canonicalisation of one under `/self`
([runtime/ruststd/README.md](../runtime/ruststd/README.md) § Working directory). Designation stays
design intent for [#153](https://github.com/kottlerg/seraph/issues/153) (v0.6.0).

Each session's namespace is composed by its view service, a namespace server sessiond starts for
the session ([session-supervision.md](session-supervision.md) § A session's services). The names a
session namespace holds and where each lies in storage are
[filesystem-layout.md](filesystem-layout.md)'s, and which entries a launch is granted are
[application-model.md](application-model.md)'s.

### The view rules

- **One session namespace.** The view service composes one namespace for its session. An interactive
  session's leader's view is that namespace, less the containers of apps other than the leader's
  own; a server session's leader's view is composed as a launch view is, from the profile's grants
  within the grant ceiling ([application-model.md](application-model.md) § Server preset). Every
  other process's view is the session namespace restricted by that process's grants: its manifest's
  declarations, its asks, the person's designation and the profile's rules
  ([application-model.md](application-model.md) § Asks and declarations, § Grants). A view is never
  wider than the session namespace, and a launch view never wider than the leader's.
- **Absent, not hidden.** An entry a view is not granted is absent from it: not in it, not listed,
  and not a stub. A lookup of it answers not found, never a refusal, so nothing beyond a grant can
  be enumerated.
- **One name per thing.** Every entry a view holds lies at its path in the session namespace and
  names the same tree there as in every other view that holds it. The only names one process holds
  that another does not see the same are `/self`, whose entries are aliases the view service places
  (the same nodes at a second name, not symbolic links), and `/scratch`, the process's job's, with
  the compatibility paths [filesystem-layout.md](filesystem-layout.md) § Principles lists.
- **One sandbox.** Terminal and graphical programs differ in their input and output only: every
  process of a session runs in a view these rules compose.

### Composition

- **Forwarded entries.** The view service holds the session's storage as capabilities other servers
  minted on the session's endpoints (§ Revocation): the owner's directory, the stores, the spaces.
  Each entry that lies in another server is a forwarded entry (§ Cross-server entries), so a walk
  that reaches it goes to the server that holds the tree, and later operations go there directly.
  A forward is bounded by a call timeout. A forward that fails with `InvalidCapability` or
  `NoReceiver` re-walks the held ancestor's path through the session's vfsd root and replaces the
  entry's capability; an absent mount answers absent.
- **The leader's root.** sessiond hands the view service the session's storage, its sets and the
  profile's view settings (`INIT`); the view service composes the session namespace and answers its
  root, which sessiond installs as the leader's at its create. The leader is created after `INIT`,
  from the answer to sessiond's `RESOLVE_APP` of its app and entry, and its view is installed at its
  create through a view installer sessiond mints over it (`INSTALL_VIEW`): the root, the app's own
  tree in the `bundle` slot, and by name sessiond's named capabilities, the view service's resolver,
  which carries the right to start jobs, and a copy of each capability the session holds on a
  server-session endpoint. sessiond then mints a view installer over the made leader and hands it,
  with the leader's launcher handle narrowed to `LAUNCHER_RIGHT_QUERY`, to the view service
  (`ADOPT_LEADER`); a session whose view service does not adopt it ends.
- **A launch view.** For each child launched from an app, the view service composes the child's
  view and installs it through the view installer it adopted from sessiond (`INSTALL_VIEW`): the
  root, the app's own tree in the `bundle` slot, the working directory the launch names, its job
  badge by name (`viewd.job`), by name a copy of each of the floor's named capabilities the
  session's view holds (`process_abi::FLOOR_NAMES`: `timed`), whatever the entry asks, and by name a
  copy of each named capability its entry asks for that the launch's rules grant and the session's
  view holds
  ([services/viewd/docs/launch.md](../services/viewd/docs/launch.md#named-capabilities) § Named
  capabilities); what the `pty` and `designated` asks would grant is design intent, not yet
  implemented.
  procmgr refuses to start such a child before the view is committed, and refuses an install outside
  the installer's tree or after the start. The child's parent never holds what the child was
  granted.
- **By path, never by capability.** The view service composes every entry it grants from its own
  session namespace, by path. A launcher names granted entries as session paths, and each is
  accepted only when it is present in the launcher's view; the view service never composes an entry
  from a capability a caller hands it.
- **Trees passed down a job.** Only `/apps/<identifier>` trees pass from a parent to a child, named
  by their session paths like every other entry: a passed tree is accepted only when the launcher's
  view holds it, and refused otherwise, and the child receives the view service's own node of that
  identifier's app in the session's sets, never a node the launcher hands over. One equal to a tree
  the child already holds (its own, its interpreter's, or one its manifest's `views` names) is the
  same node, and merged. `/commands` is always composed by the view service, and `/temp` and
  `/runtime` never pass across an app boundary: the view service composes them for the child from
  the child's own asks.
- **Same-app children.** A same-app child and an unsealed agent run under their creator's view,
  which the view service installs with the floor's named capabilities and the job badge
  (`INHERIT_VIEW`); the leader's own badge cannot ask for one.

### Working directory

A working directory passes to a child when its path is present in the child's view; otherwise the
spawn fails with a stated error, and the working directory is never silently replaced. One
under `/scratch` passes only to a child in the same job. The runtime canonicalises one under
`/self` to its name in the session namespace (`/apps/…`, `/settings/…`, `/containers/…`) before
the spawn, so it never names another tree in the child, and the view service refuses a working
directory under `/self`.

### Designation

Design intent for [#153](https://github.com/kottlerg/seraph/issues/153) (v0.6.0), which builds
designation. A designated item appears in the child's view at its
own path, each ancestor directory up to the root present and listing only the designated items
below it and other granted entries, with the rights the manifest declares and never above the
leader's. A working directory passes when it is a designated item's ancestor.

---

## Policy is Configuration

The namespace mechanism is policy-free. Whether a system is restrictive
or permissive is a function of how capabilities are distributed at
spawn time, not of the underlying mechanism. A configuration in which
every process receives the system root capability with full rights is
valid; a configuration in which every process receives a tightly
attenuated subview is equally valid; mixed configurations are valid.

This makes the mechanism agnostic to:

- **No-identity systems** — a single root capability is distributed
  per spawner policy. No user notion exists.
- **Single-user systems** — the operator's process holds the system
  root. Other processes hold attenuations.
- **Sessions** — each session's view service composes every process's
  view from the session's profile, its owner's storage and the grants of
  the launch, and installs it ([Views](#views); the session view and launch views are
  built, as [services/viewd/docs/launch.md](../services/viewd/docs/launch.md) states). An owner, and
  from v0.5.0 an authenticated account, becomes the policy-layer mapping
  from a session to the storage its views hold.

---

## Summarized By

[Application Model](application-model.md), [Capability Model](capability-model.md),
[Filesystem Layout](filesystem-layout.md), [Storage](storage.md),
[runtime/ruststd/README.md](../runtime/ruststd/README.md),
[services/procmgr/README.md](../services/procmgr/README.md),
[`.svc` Service Definitions](../services/svcmgr/docs/service-definitions.md),
[Synthetic Root and Namespace Composition](../services/vfsd/docs/namespace-composition.md),
[shared/namespace-protocol/README.md](../shared/namespace-protocol/README.md)
