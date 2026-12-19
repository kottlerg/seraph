# Filesystem Layout

The names of Seraph's tree: the machine's tree of `/system`, `/data/machine` and `/data/owners`,
the owners every persistent byte of a session belongs to, the names of a session's namespace, and
the compatibility mapping that ported programs read.

---

## Scope

This document is authoritative for:

- The machine's tree: what lives under `/system`, `/data/machine` and `/data/owners`, and who
  writes each.
- Owners: their identifiers, the owner directory's layout, spaces, and what the tree does while
  owners' storage is absent.
- The names of the session namespace, the tree each names, and where each lies in storage.
- The names a launch view holds that no other view holds.
- The compatibility mapping: the variables a language runtime sets and the compatibility paths it
  resolves.

Elsewhere:

- The session and launch views as a mechanism (absent entries, forwarded entries, the trees passed
  down a job, the working directory) are [Namespace Model](namespace-model.md)'s.
- Which entries an app holds, by its declarations, its asks and its grants, are
  [Application Model](application-model.md)'s.
- How vfsd composes its root and mounts the partitions is [Storage](storage.md)'s, and the image's
  staging is [Build System](build-system.md)'s.

---

## Implementation Status

§ Today states the tree as built. Every other section states design intent, not yet implemented;
the table names the Issue that builds each part, and the PR that builds it removes its row.

| Part | Issue |
|---|---|
| `/programs` removed (§ Today, § Session view) | #2151 |
| `/unattended` (§ Owners, § Session view) | #2171 (v0.5.0) |
| Accounts as owners (§ Owners) | #2170 (v0.5.0) |
| An owner's `trust/`, store and set (§ Owners) | #2172 (v0.5.0) |
| Designated items at their own paths (§ Launch view) | #153 (v0.6.0) |
| The split `/home` and libc's compatibility paths (§ Compatibility mapping) | #2177 (v0.7.0) |
| `/usr/share/<x>` and `/etc/<x>` from apps that declare `provides-compat` (§ Compatibility mapping) | #2180 (v0.7.0) |
| A boot environment as one dataset (§ The machine's tree) | #2012 (v0.2.10) |

---

## Today

The root filesystem holds `/system`, with `kernel` (the kernel and the bootloader), `services`
(with `drivers/` and `fs/`), `apps` (the image store, the base apps the image packs from its
programs), `config` (with the image set, `apps.set`, of the base apps) and `tests`, `/programs`,
and `/data/machine`, as the image
stages them ([Build System](build-system.md) § Build Output: the Sysroot). vfsd mounts the ESP at
`/esp` and the boot disk's `SERAPH_DATA` partition at `/data/owners`, each best-effort, and
`/data/owners` is an empty directory, never the root filesystem's, when the partition is absent
([Storage](storage.md) § GPT Role-GUID Discovery). Logs are written under `/data/machine/log`,
cores under `/data/machine/crash`, and a service whose recipe sets `state = yes` keeps its state
in `/data/machine/state/<service>/`. A provisioning statement, where a machine has one, lies in
`/data/machine/config/`, and the machine store its machine set names in `/data/machine/apps/`; an
image that holds the test features carries the test statement there, with the machine set signed as
an image set at `/data/machine/apps.set`, which a services-layer profile names (§ The machine's
tree). A session's leader's root is its session view (§ Session view),
which its view service composes: `/apps`, `/commands`, `/files` and `/settings`, `/temp`,
`/runtime`, `/volumes`, which holds the roots placed in the session, and the leader's `/scratch`, a
read-only `/programs` while the leader is a program,
and a read-only `/system` for a profile that sets `view_system`
([Session Supervision](session-supervision.md) § Today); an app leader's holds its own `/self`,
and its container and groups as its entry declares. `/temp`, `/runtime` and `/scratch` are
trees in the view service's memory, charged to the session's nodes, as is the owner storage of a
profile with `persist = none` (§ Owners;
[services/viewd/docs/tmpfs.md](../services/viewd/docs/tmpfs.md)). `/apps/<identifier>` is the app's
tree, the files its seal lists and the seal's own, which the view service serves read-only from the
app's store directory, every byte a reader reads checked against the seal first, but for a seal
object's trailer ([services/viewd/docs/apps.md](../services/viewd/docs/apps.md)). sessiond derives
each image profile's owner and reads the owner registry at start, which no owner is recorded in yet.
vfsd makes each such owner's directory, with `files/` and `settings/`, on the owner's first session,
and sessiond holds its root and gives a copy to the session's view service, never to the leader (§
Owners). A launch view (§ Launch view) is composed for each child a leader's jobs launch, with
`/apps`, the entries granted, `/self`, the app's own settings, container and groups as its entry
declares, the `/apps` trees its launcher passes, the working directory the launch names, `/tmp` as
`/temp` at a second name, and its job's own `/scratch`, ended with the job; no app exists outside
the test sets of a services-layer or test image ([Testing](testing.md) § Sysroot layout). ruststd
sets the compatibility variables in a process that runs in a job's view, one whose granted table
names `viewd.job`, and not in an app leader (§ Compatibility mapping).

| Today | Moves to | Issue |
|---|---|---|
| `/programs` | the base programs as apps, found through `/commands` | #2151 |

---

## Principles

- **No inherited hierarchy.** The tree follows no FHS. Each top-level name has one writer and one
  lifetime, and a ported program's expected paths are compatibility names (§ Compatibility
  mapping).
- **One image, one tree.** Everything one image release defines lives under `/system`, so a boot
  environment is one dataset, and only the updater writes it.
- **Machine state apart from owners' storage.** Machine state lives on the root partition, mounted
  whenever the system runs, and never shares a filesystem without quotas with owners' storage.
  vfsd never serves a `/data/owners` path from the root filesystem.
- **Every persistent byte of a session belongs to an owner** (§ Owners).
- **One name per thing in a session.** Every entry any view of a session holds lies at one path of
  the session namespace and names the same tree in every view that holds it. `/tmp` is a second name
  of `/temp` that lies at no session-namespace path and names the same node in every view that
  holds it (§ Launch view). The only names one process holds and another does not see the same are
  `/self` and `/scratch` (§ Launch view), and `/usr/share/<x>` and `/etc/<x>`, which hold the tree
  of the app an entry's `views` names, so two entries' views can hold different trees there (#2180,
  v0.7.0; § Compatibility mapping).
- **A name grants nothing.** A path names a node within a view; the capability the view holds is
  the authority ([Namespace Model](namespace-model.md) § Principles).

---

## The machine's tree

vfsd's root, which no session's view holds whole:

| Path | Holds | Written by |
|---|---|---|
| `/system/kernel/` | the kernel and the bootloader | the updater |
| `/system/services/` | the services, with `drivers/` and `fs/`, and the terminal | the updater |
| `/system/config/` | the image's configuration: service recipes, device classes, platform tables, the bundle lists, the storage statement (`vfsd/`), session profiles (`profiles/`), image grants (`grants/`), image policy (`sessiond/policy.conf`), and the image set (`apps.set`) | the updater |
| `/system/apps/` | the image store, apps by seal hash | the updater |
| `/system/tests/` | the harnesses, testers and fixtures, and, in an image that holds test features (a services-layer image or a test image), the test sets of its layer and the layers below, with their stores ([Testing](testing.md#harnesses-in-sessions) § Harnesses in sessions) | the updater |
| `/data/machine/config/` | the provisioning statement: its index, `trust/`, machine profiles and grants, and the machine set (`apps.set`) | written off the machine, or (design intent, [#1416](https://github.com/kottlerg/seraph/issues/1416)) on it by its local signer, signed in the machine-configuration role |
| `/data/machine/apps/` | the machine store | the updater |
| `/data/machine/apps.set` | in an image that holds test features, the test statement's machine set signed as an image set, which a services-layer profile names ([Testing](testing.md#harnesses-in-sessions) § Harnesses in sessions) | the updater |
| `/data/machine/state/<service>/` | a service's state, the directory its recipe's `state` field names | that service |
| `/data/machine/state/sessiond/` | `owners`, the owner registry, and `statement`, the record of the highest provisioning-statement `sequence` applied (§ Owners; [Session Supervision](session-supervision.md) § The configuration reader) | sessiond, whose recipes set `state = yes` |
| `/data/machine/log/` | persisted log records | logdisk |
| `/data/machine/crash/` | cores (crash blocks go to the system log through logd) | crashd |
| `/data/owners/` | the data partition: one directory per owner (§ Owners) | vfsd, sessiond's sessions |
| `/esp` | the ESP, derived state ([Boot Media](boot-media.md)) | the image's tools |

- Until the updater exists (#2176, v0.9.0), the image's tree is written when the image is built,
  and changes only with the image.
- A boot environment is `/system` as one dataset, selected at boot (#2012, v0.2.10).
- `/data/machine` lives on the root partition, so logs, cores and service state remain when the
  data partition is absent or full.

---

## Owners

An owner is the holder of persistent storage. Every byte a session writes to persistent storage
belongs to its session's owner, and an owner holds nothing outside its directory.

- **Identifier.** An owner is named by a 128-bit identifier, written as 32 lower-case hexadecimal
  digits. An image profile's owner is derived: the first 128 bits of SHA-512 over the domain tag
  `seraph/owner/v1` NUL-padded to 16 bytes, the 64-byte pin of the root that verified the image's
  profile, the profile name's length as one byte, and the name, so it needs no stored state and
  the console never depends on `/data`. Every other owner's identifier is drawn at random when its
  record is made.
- **The registry.** Machine-profile owners and space owners are recorded in sessiond's owner
  registry under `/data/machine/state/sessiond/`: identifier, kind, label and source, in
  fixed-size records each with a checksum, whose format and rules are
  [sessiond Owner Registry](../services/sessiond/docs/owner-registry.md)'s. A record that fails to
  decode refuses its owner's sessions and no other owner's. No record holds an image profile's
  owner: one that does is refused for its key, and no new owner is drawn as one. `owner` is never a
  profile field. Machine-profile owners and space owners are found and recorded.
- **Accounts** are owners from v0.5.0 (#2170).

**The owner directory**, `/data/owners/<owner id>/`:

| Path | Holds |
|---|---|
| `files/` | the owner's files |
| `settings/<root pin>/<identifier>/` | an app's own settings |
| `settings/common/` | ported tools' dotfiles and XDG configuration |
| `containers/<root pin>/<identifier>/<instance>/` | an app's container for one instance, with `state/` and `cache/` |
| `groups/<root pin>/<group name>/` | a group's shared storage |
| `trust/` | the owner's trust roots, one file per root under a signed index (#2172, v0.5.0) |
| `apps/` and `apps.set` | the owner store, by seal hash, and the owner's set (#2172, v0.5.0) |
| `unattended/` | an account's delegation to its linger sessions, with `files/`, `settings/`, `containers/`, `groups/` and `crash/` (#2171, v0.5.0) |

- vfsd creates an owner's directory, with `files/` and `settings/`, when `OWNER_ROOT` first asks
  for it, on the owner's first session;
  the view service creates `containers/` and `groups/` entries on first use.
- **Spaces.** A space is storage with an owner of its own, defined by the image's spaces file,
  `/system/config/sessiond/spaces.conf`, or a provisioning statement's `spaces.conf`, and granted
  to profiles by name, each grant for read and write or for read alone
  ([sessiond configuration](../services/sessiond/docs/configuration.md) § Spaces). A space's
  storage is `files/` of its owner's directory, and vfsd makes the owner directory as for any
  owner, so it also makes the space owner's `settings/`, which nothing uses. A session of a
  profile that uses owner storage reaches each space granted to its profile at `/spaces/<name>`,
  fixed when the session opens, and a session of a `persist = none` profile holds none. A name
  the image defines is the image's: a statement's space of that name is refused.
- **Loss of owners' storage.** When `/data/owners` is absent at boot, or torn down while the system
  runs, vfsd leaves the node empty, and sessiond hangs up every session that holds owner storage,
  ends it after its grace, and starts no profile that uses owner storage until the partition
  returns, opening an interface's recovery console in its place ([Storage](storage.md)).
- **The recovery console.** A profile with `persist = none` keeps its owner's storage in memory,
  ending with the session. The image's recovery console is such a profile, which sessiond opens for
  the terminal in place of the console profile while `/data/owners` is absent
  ([Session Supervision](session-supervision.md#session-end) § Session end).

---

## Session view

The session namespace is the tree a session's view service composes. An interactive session's
leader's view is the session namespace, less the containers of apps other than the leader's own; a
server session's leader's view is composed as a launch view is
([Application Model](application-model.md) § Server preset); every other view of the session is a
restriction of it, never wider than the leader's, and an entry a view does not hold
is absent from it: not listed, and a lookup of it answers not found
([Namespace Model](namespace-model.md) § Views, design intent there).

| Name | Tree | In storage, or source |
|---|---|---|
| `/apps/<identifier>/` | an app's read-only tree, served from its store, every block checked against its seal, a library's as every app's ([Application Model](application-model.md) § Apps); the leader's `/apps` holds every app of the session's sets that the profile's `trust` admits, whatever its entries present, in the profile's order | the store, by seal hash |
| `/commands` | the command-name index of the session's sets | composed by the view service |
| `/files` | the owner's files | `files/` |
| `/settings/<identifier>/` | an app's own settings | `settings/<root pin>/<identifier>/` |
| `/settings/common/` | ported tools' dotfiles and XDG configuration | `settings/common/` |
| `/containers/<identifier>/state/`, `/cache/` | an app's container for the session's instance | `containers/<root pin>/<identifier>/<instance>/` |
| `/groups/<group name>/` | a group's shared storage, held by each process of an app of the root pin that names the group whose entry declares `storage`, and by no other | `groups/<root pin>/<group name>/` |
| `/scratch` | the job's scratch, its own for each job | memory, charged to the job's node |
| `/temp` | the session's scratch | memory, charged to the session-scratch node under the jobs node |
| `/runtime` | rendezvous nodes: sockets and FIFOs; its own tree, beside `/temp` | memory, charged to the session-scratch node |
| `/volumes/<name>` | a removable medium's or an unlocked volume's root, placed in the session | the root vfsd minted |
| `/spaces/<name>` | a space granted to the session's profile, at its grant's rights, listed, with `/spaces` itself, only to a session that holds one | `files/` of the space owner's directory |
| `/unattended` | the account's linger delegation; no session holds it before v0.5.0 (#2171) | `unattended/` |
| `/self/` | the process's own entries at a second name (§ Launch view) | the same nodes |

- **Storage mapping.** Within a session an identifier names one app and the profile fixes the
  instance, so neither the root pin nor the instance is in a session path; the view service maps
  each path to storage with the root pin the session's sets give the identifier.
- **`common`** is never an identifier: an identifier has at least two components
  ([Application Model](application-model.md) § Apps).
- **`/tmp`** is only a compatibility alias of `/temp` (§ Launch view).
- **`/volumes/<name>`.** `<name>` is one path component, derived by the server that minted the
  root from a medium's location or a statement line's path, never from an on-disk label. The root
  is placed by `ADD_VOLUME` on a volume placer the leader mints, and held for the session's life
  ([services/viewd/docs/view.md](../services/viewd/docs/view.md) § Volumes).
- **The operator option.** A profile may add a read-only view of `/system`; the services layer's
  profiles add it. Until the base programs are apps (#2151), a profile whose
  leader is not an app also adds a read-only view of `/programs`, and both views end then.

---

## Launch view

A launch view is the session namespace restricted by one launch's grants, and is never wider than
the leader's view. The view service composes each of its entries from the session namespace by
path, never from a capability the launcher hands it; only `/apps/<identifier>` trees pass down a
job, and the working directory passes only when its path is in the child's view
([Namespace Model](namespace-model.md) § Views, design intent there). Which entries it holds is
[Application Model](application-model.md)'s (§ Asks and declarations, § Base environment); each lies
at its session path. Two kinds of name are a process's own:

- **`/self/`**: `bundle` (the process's own app tree, the same node as `/apps/<own id>`), and,
  as its manifest declares, `settings` (`/settings/<own id>`), `state` and `cache`
  (`/containers/<own id>/state` and `/cache`). They are the same nodes at a second name, which
  the view service places, not symbolic links.
- **`/scratch`**: its job's.

`/tmp` is the same node as `/temp`, held by an entry whose manifest's `compat` declares `tmp` and
that holds `/temp`. A designated item appears at its own path, each ancestor directory up to the
root present and listing only the designated items and other granted entries below it (design
intent for #153, v0.6.0).

---

## Compatibility mapping

In a process that runs in a job's view (one whose granted table names `viewd.job`; an app leader's
names none), a language runtime sets each variable only when it is absent, from what the process's
view holds ([runtime/ruststd/README.md](../runtime/ruststd/README.md) § Compatibility variables):

| Variable | Value |
|---|---|
| `PATH` | `/commands` |
| `TMPDIR` | `/scratch` |
| `HOME` | `/files` for a process that holds `/files`; else `/self/state`; else `/scratch` |
| `XDG_RUNTIME_DIR` | `/runtime`, for a process that holds it |
| `XDG_CONFIG_HOME` | `/settings/common` for a process that holds it; else `/self/settings` when the manifest declares `settings`; else `/self/state/config`; else `/scratch/config` |
| `XDG_DATA_HOME` | `/self/state`; else `/scratch` |
| `XDG_CACHE_HOME` | `/self/cache`; else `/scratch` |
| `PKG_CONFIG_PATH`, `CMAKE_PREFIX_PATH`, `CPATH`, `LIBRARY_PATH` | for each `/apps/<identifier>` tree the process holds other than its own, `:`-joined: its `/lib/pkgconfig`, the tree itself, its `/include` and its `/lib`, in that order of the variables; unset when it holds none |

The "else" values apply to an entry with no container (`/scratch`) or no settings declaration. At a
spawn across an app boundary each variable that still holds the value the spawner's view gives is
dropped, so the child computes its own from its own view.

libc's compatibility work (design intent for #2177, v0.7.0) adds:

- **The split `/home`.** A name under `/home` that begins with `.` resolves into
  `/settings/common`, for an entry granted `home` or `namespace`, and any other into `/files`, for
  one granted `files` or `namespace`. `HOME` moves to `/home`, and the XDG variables are left
  unset for a process that holds `/settings/common`, so their defaults lie under `HOME`.
- **Paths a ported program expects**, for an entry whose manifest declares them: `/dev/*`,
  `/proc/self/*`, `/etc/passwd` and `/etc/group` generated from the delivered identity,
  `/bin/<x>` and `/usr/bin` resolved to `/commands` entries, and `/usr/share/<x>` and
  `/etc/<x>` from the app an entry's `views` names, when that app's manifest declares
  `provides-compat` (#2180).

---

## Summarized By

None
