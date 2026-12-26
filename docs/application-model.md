# Application Model

How software is packaged, identified, launched and granted authority on Seraph: the app as a sealed
directory with a manifest and entries, its identity, the stores and sets that admit it, the one
sandbox every app runs in, and grants as ceilings.

---

## Scope

This document is authoritative for:

- What an app, an entry, a store and a set are, and what an app's identity is.
- The manifest: what it may request, and what it may never carry.
- The asks and declarations, the default rule a console and a desktop profile apply to each ask,
  and the base environment every launched entry receives.
- How a process is created from an app in a session, and the identities a process runs under.
- Grants: their key, their sources, their ceilings, and the referral of an ask beyond a job's
  ceiling.
- Which apps and commands a session can find.
- What an app receives in a session of the server preset.
- What installing and updating an app are, and whose they are.

Elsewhere:

- The tree an app runs in and the names it holds there are
  [Filesystem Layout](filesystem-layout.md)'s.
- The view mechanism (the session and launch views, absent entries, forwarded entries, the working
  directory) is [Namespace Model](namespace-model.md)'s.
- The formats of the seal, the set and the certificates, the roles, the identifier's name form, and
  the trust scopes and where their roots are held are [Signing and Chain of Trust](signing.md)'s.
- Sessions, their profiles and sessiond are [Session Supervision](session-supervision.md)'s.
- Process creation, jobs and job control are [Process Lifecycle](process-lifecycle.md)'s, and their
  wire format is [procmgr's IPC Interface](../services/procmgr/docs/ipc-interface.md)'s.

---

## Implementation Status

§ Today states the system as built. Every other section states design intent, not yet implemented;
the table names the Issue that builds each part, and the PR that builds it removes its row.

| Part | Issue |
|---|---|
| Consent on the attention screen (§ Grants) | #2166 (v0.3.0) |
| The `pty` ask (§ Asks and declarations) | #150 (v0.3.0) |
| Owner scope, owner stores and sets (§ Stores and sets) | #2172 (v0.5.0) |
| Owner grants in the account record (§ Grants) | #2170 (v0.5.0) |
| Machine grants made on the attention screen (§ Grants) | #2173 (v0.5.0) |
| Designation: the `designated` ask, designated items at their own paths, and the working directory as a designated item's ancestor (§ Asks and declarations) | #153 (v0.6.0) |
| Desktop sessions and the desktop defaults (§ Asks and declarations) | #1239 (v0.6.0) |
| `provides-compat` (§ The manifest) | #2180 (v0.7.0) |
| Installing and updating apps on the running system (§ Installing and updating) | #2176 (v0.9.0) |

---

## Today

The system's own programs are ELF files the build installs under `sysroot/programs/`, unsigned, as
the input of the pack, which no image holds. The image packs the base apps from them:
`seraph.shell`, `seraph.log`, `seraph.hello`, the runner `seraph.run`, and `seraph.commands`,
whose entries are the commands (`cat`, `ls` and the rest), each entry's executable the body of its
program (xtask/src/apps/base.rs). The console and recovery profiles are led by the entry `shell` of
`seraph.shell`, under the image set, and their image grants give each base entry the namespace ask
it makes, and the runner `files`; the shell launches a bare name as `/commands/<name>`, an `/apps`
path and a file on a job it starts, refuses an entry that presents `display`, and lists the commands
with their apps' identities ([apps/shell/README.md](../apps/shell/README.md)). The shell's entry and
the runner's carry `runs-unsealed`, and no shipped profile flags its tree, so a file is refused in
every shipped session (§ Unsealed agents). Every leader of a session is an app, and
no process of a session is created from a program-role image. A program spawned by path outside a
session is created from its file through ruststd's `Command`, and procmgr verifies the file under
the install path its creator names, in the roles its creator's policy admits ([Signing and Chain of
Trust](signing.md) § Signature Policy in procmgr). A child receives the namespace its creator
delivers ([Namespace Model](namespace-model.md) § Sandboxing).
`shared/objsig` parses and encodes the seal and the set and computes a file's hash tree ([Signing
and Chain of Trust](signing.md) § Seals and Sets), and
[`shared/app-manifest`](../shared/app-manifest/README.md) decodes a manifest and checks it against
its seal (§ The manifest). xtask's packer writes every image's store, `/system/apps/`, and its set,
`/system/config/apps.set`, holding the base apps the build installs every program of, and none in a
services-layer image, which holds no program, and the test sets
of the test apps in a services-layer image or a test image ([testing.md](testing.md) § Sysroot
layout), refusing an app whose manifest does not decode or disagrees with its seal; the one
exception is a test-set path no shipped app takes, through which the image builder seals the test
app whose manifest disagrees on purpose, so that the view service's refusal of it at its launch is
tested ([xtask/README.md](../xtask/README.md)). Each session's view service reads the sets its
profile lists, the image set unless the profile names others, and,
where image policy admits a provisioning statement and the profile's `trust` rule names the machine
scope, the machine set through the statement's verified-index handle sessiond passes it, opened on
no statement older than one this boot ran on (§ Stores and sets), and composes
the session's `/apps` and `/commands` from them, such a session's process tree verifying the
machine set's apps against the boot store with the machine roots ([Signing and Chain of
Trust](signing.md) § Scopes) (§ Discovery;
[services/viewd/README.md](../services/viewd/README.md)), and serves each app's tree under
`/apps/<identifier>` read-only from the app's store directory, once procmgr has verified the seal,
every byte a reader reads checked against the seal first, but for a seal object's trailer
([services/viewd/docs/apps.md](../services/viewd/docs/apps.md)). procmgr reads a file an app's seal
lists, for a process whose signature policy holds the app role, through `READ_APP_FILE`: it verifies
the seal in the app role under the root pin and seal hash the reader passes, and checks the file
against its line ([procmgr IPC Interface](../services/procmgr/docs/ipc-interface.md) § Label 38:
`READ_APP_FILE`). procmgr creates a process from an app's entry, for such a creator, through
`CREATE_FROM_APP`: it verifies the seal in the app role under the root pin, identifier and seal hash
the creator passes, runs an interpreted entry's interpreter after verifying its seal under the
triple the entry names, checks the executable against its line, and records the identity, the entry
and the seal hash on the process, which `QUERY_IDENTITY` answers to the process and its creator,
with the scope the process's tree gives its root and the root's label, read from trust material as
it answers ([Signing and Chain of Trust](signing.md) § Showing scope); a
hidden entry starts only for a creator of the app's own identity, or on the session-creator
capability with its hidden-entry right (§ Session creator), and a process of an app may start any
program of its own seal (§ Label 39: `CREATE_FROM_APP`, § Label 40: `QUERY_IDENTITY`). Its reply is
a launcher handle alone, which starts, queries, pipes, observes, stops, continues, interrupts and
ends the child and reaches neither its namespace, its memory nor its threads, and narrows to a
job-control handle that only observes, stops, continues and interrupts it, an interrupt's default
stopping or ending a child whose main thread cannot take the upcall (§ Messages, § Label 41: `STOP`,
§ Label 43: `INTERRUPT`, § Label 44: `OBSERVE`, § Label 45: `NARROW`), so the recorded identity and
both rules hold for the code procmgr loaded; the child starts only once a view installer, minted on
the session-creator capability over a root its parent chain reaches, has committed its view (§ Label
49: `MINT_VIEW_INSTALLER`, § Label 50: `INSTALL_VIEW`). svctest creates the test apps so, through
the leader of a session of its own whose view service launches each child, and usertest launches its
test apps through a job badge. Once sessiond has made a session's leader, it mints a view installer
over it and hands
it to the session's view service (`ADOPT_LEADER`), which installs the view of each child the
leader's jobs launch (`LAUNCH_VIEW`): it reads the child's identity and its manifest under the
recorded seal, composes the view from the session view by path, within the job's ceiling and the
launcher's view, and grants each named ask of the entry's manifest that the default rules, or the
image grants of the session's profile, grant (§ Asks and declarations, § Grants). It grants a
named-capability ask a copy of the capability when the rules grant the ask and sessiond handed the
session's view that capability before `INIT` (the test seeds a profile's `seeds` names), and refers
none ([services/viewd/docs/launch.md](../services/viewd/docs/launch.md#named-capabilities) § Named
capabilities). A launch naming
an entry beyond the job's ceiling, or one an ask the rules leave to consent covers, installs
nothing: the view service answers it with a ticket and refers it to the leader, which reads and
refuses its referrals, and the launcher reads the end, refused or timed out, a job holding a quota
of tickets ([services/viewd/docs/launch.md](../services/viewd/docs/launch.md) § Referrals). A volume
reaches the session view at `/volumes/<name>` only through a volume placer the leader mints, a badge
that places a root and does nothing else, and a launch holds it by its `volume:<name>` ask, granted
within the job's ceiling, or by a whole-namespace grant
([services/viewd/docs/view.md](../services/viewd/docs/view.md) § Volumes). A space reaches it at
`/spaces/<name>` only from sessiond, before `INIT`, and a launch holds it by its `space:<name>` ask
or by a whole-namespace grant
([services/viewd/docs/view.md](../services/viewd/docs/view.md) § Spaces). An entry not granted is
absent. The child holds its app's own storage as its entry declares it (§ Asks and declarations),
`/self`, its job's `/scratch`, the `/apps` trees its launcher passes from its own view, and the
working directory the launch names when its view holds it, one under `/scratch` only from within the
job. A launched child receives a job badge as `viewd.job` to launch into its job, and to install its
own view on a same-app child (`INHERIT_VIEW`), a program of its own app's seal, which then runs
under that view; the view lives while any process it is installed on runs, and the view of a job's
first process until the job ends
([services/viewd/docs/launch.md](../services/viewd/docs/launch.md)). An app's process spawns through
ruststd's `Command` by where the path lies: a program of its own seal as a same-app child under its
view, another app's entry or a command resolved and launched on its job badge with the entry's own
asks granted from what its view holds, and any other path as its own agent under its view, which
procmgr refuses unless the entry carries `runs-unsealed` in a tree flagged unsealed (§ Unsealed
agents); ruststd names the
child's working directory, one under `/self` by its session name, and sets the compatibility
variables ([runtime/ruststd/README.md](../runtime/ruststd/README.md) § Spawning, § Compatibility
variables; [Filesystem Layout](filesystem-layout.md) § Compatibility mapping). A leader, which holds
no job badge of its own, names to the spawn the badge of a job it started, on which the spawn
launches an app's entry or a command, a program of the leader's own app among them, as a job's
process's spawn does, and for any other path the runner, the command `run`, which runs the file as
its agent (`CommandExt::job_badge`). An app leader holds its own storage, `/self` and
groups in the session view, which the view service reads from procmgr's record of the leader
([services/viewd/docs/view.md](../services/viewd/docs/view.md) § The tree).

---

## Principles

- **Every program a session runs is an app.** No process of a session creates from a file in the
  program role. Code with no signer runs as an agent of the app that starts it
  (§ Unsealed agents).
- **Identity comes from trust material.** An app's identity is (root pin, identifier), which
  procmgr records from the seal it verified. Grants, containers, settings, consent and log origin
  key on that record, never on a path, a file name, or a name a launcher used.
- **The manifest requests; it never grants.** Installing an app grants nothing. A grant is a
  separate approval: a profile's rule, an image or machine grant, or a person's consent
  (§ Grants).
- **One sandbox.** Every app runs in a view composed for it, whatever it presents. Terminal and
  graphical programs differ in their input and output only, and no process of a session runs
  unconfined.
- **A parent never holds what its child was granted.** The session's view service installs a
  launched child's view, and the capabilities granted to the child reach it without passing its
  parent. A session's app leader is the exception: sessiond, which creates it before the view
  service holds the installer, installs its view and holds the originals of what it grants it
  ([Session Supervision](session-supervision.md) § A session's services).
- **Discovery by construction.** A session finds only the apps its sets name and its profile's
  `trust` admits, and an entry a view does not hold is absent from it, so nothing beyond the
  grant can be enumerated.
- **Grants are ceilings.** A grant bounds what an entry may receive. An ask beyond the ceiling is
  referred or refused, never granted silently.

---

## Apps

An app is a directory in a store (§ Stores and sets) that holds the app's files, its seal and its
manifest (§ The manifest).

**The seal** is the app's signed listing, signed in the app role. Its signed root names the app's
identifier, its version, its `library` mark, its groups, its entry table, and one line per file: the
file's relative path, its role (program or data), its length and SHA-512, and, for a file over one
page, the root of a hash tree over its 4 KiB blocks. An app whose lines exceed one verified read
lists sub-listings by SHA-512. A file the seal does not name is not the app's. The formats are
[Signing and Chain of Trust](signing.md)'s § Seals and Sets.

**The identifier** is a name of at least two dot-separated components of lower-case ASCII, which
lies under every identifier prefix of the chain that signed the seal; its name form is
[Signing and Chain of Trust](signing.md)'s. An identifier of one component is refused at parse, so
no identifier equals a fixed name of one component.

**Entries.** An entry is a named way to run the app. Each names its executable, a program-role
file of the seal, and carries these attributes:

- `presents`: how the entry meets a person, `terminal`, `display` or `none`.
- `hidden`: the entry is in no listing, and only a process of the app's own identity, or
  sessiond starting a server profile's leader, may start it.
- `callers`: who may launch the entry; `leader`, the default, admits the session's leader
  alone.
- `runs-unsealed`: the entry may create unsealed agents (§ Unsealed agents).
- `interpreter`: other apps' scripts may name the entry as their interpreter.

An interpreted entry names its interpreter as (root pin, identifier, entry).

**Libraries.** An app marked `library` is an app like any other: it is in a session's `/apps` and
its tree is served as every app's is. The mark is used for presentation only.

**Groups.** A group is a name of at most 255 bytes that lies under the longest non-empty
identifier prefix of the chain that signed the seal. The apps of one root pin that name a group
share that group's storage (`/groups/<group name>`,
[Filesystem Layout](filesystem-layout.md) § Session view). A process holds the groups of its own app
when its entry declares `storage`, the group's shared persistent storage beside its container, and
never another app's groups.

---

## Identity

An app's identity is (root pin, identifier): the pin of the root its seal's chain ends in, and the
identifier its seal names. Two apps of one identifier under different roots are different apps.
Within one session an identifier names one app: the view service refuses a second root for an
identifier the session already holds (§ Discovery).

procmgr creates a process from an app's entry only when the seal verifies in the app role against
a record that chains to the expected root, and the identifier and seal hash equal what the creator
passes from the session's set. It records the identity and the entry on the process, and every
key the system holds for an app reads that record:

- An interpreted entry runs its interpreter's executable, recorded as the script's app's identity
  via the interpreter.
- An unsealed agent is recorded as an agent of its creator's identity (§ Unsealed agents).
- An identity shown to a person carries its root's scope and label, taken from trust material,
  never from the app's own text, which procmgr's identity reply carries
  ([Signing and Chain of Trust](signing.md) § Showing scope; the places that show it are design
  intent there).

---

## Stores and sets

**A store** is a directory of apps by seal hash. The image store is `/system/apps/`, the machine
store `/data/machine/apps/` ([Filesystem Layout](filesystem-layout.md)), and an owner's store comes
with owner scope (#2172). An app's directory in a store is named by its seal hash in 128 lower-case
hex digits, and holds the files its seal lists at their paths, the manifest among them at
`manifest`, the signed seal at `seal`, and the seal's sub-listings at `seal.0` onwards, the 0-based
position of each one's reference in the seal's root in decimal; and in the directory `seal.tree`
the tree file of each file over one page, the nodes of its hash tree, named by the tree root in hex
([Signing and Chain of Trust](signing.md) § Seals and Sets, Tree file). A store holds no seal with a
line whose path's first component is one of those names, compared with letters folded to lower case
(`objsig::app::store::is_reserved`), so no file of an app stands in for its seal or a tree file, and
no tree file is a file of the app: the seal's parser accepts such a line, and the store's writer
refuses it, as xtask's packer does. A set's sub-listings
lie beside it, at its name followed by `.0` onwards in the same way. The view service serves an
app's tree from its own store directory by seal hash, never from a directory a caller named, and
checks every block, and every node of its tree file, against the seal after a copy into memory it
alone maps. It serves the seal's own files too, each checked whole: the seal object's body against
the seal hash and a sub-listing against its root reference. The seal object's trailer is not
checked, whatever procmgr has verified: the store's server chooses the trailer each read returns,
so its records mean something only to a verifier that checks those same bytes, and only for the
record that passes.

**A set** is a signed listing that maps each identifier to one (root pin, seal hash) with the
app's listing: the command names of its unhidden `terminal` and `none` entries, and whether it
has a `display` entry. A set carries a `sequence`, which orders its releases, kept for each set
apart. A machine set is as fresh as the provisioning statement that holds it: sessiond refuses a
statement whose index's `sequence` is below one it applied or one a session of this boot ran on
([signing.md](signing.md) § Scopes). An owner's set below the highest accepted for that owner is
refused by its own (#2172). The image set is
`/system/config/apps.set`. The machine set is the `apps.set` of the provisioning statement under
`/data/machine/config/`, read through the verification of the statement's index.

A set binds an identifier to one release. procmgr holds no set: it creates from an app only when
the app's seal matches the root pin and seal hash its creator passes, and records them.
The launch view's check (§ Launching) compares the recorded root pin, identifier and seal hash
with the session's set row, so neither an older signed release nor an app no set admits gets a
view under a current app's identity.

**Scopes.** Every root an app chains to belongs to one trust scope, given by where the root is
held: system, a root of the boot store (built into the bootloader, or enrolled in firmware storage),
trusted for the roles its usage holds; machine, a root in the `trust/` directory of the machine's
provisioning statement, which a root image policy admits signed; and owner, a root in an owner's
`trust/` directory (#2172). A machine or an owner root counts for the app role alone, and only in
the process trees given it: each process tree verifies apps against the boot store together with
an anchor set that procmgr builds when the tree's first process is created, which every child
inherits and no later request widens. [Signing and Chain of Trust](signing.md) § Scopes is
authoritative for the scopes, where their roots are held and the anchor set. A profile's `trust`
rule names the scopes a session's launches accept (§ Discovery).

---

## The manifest

An app's manifest names, for each entry, what the entry requests. It is signer-chosen text, and its
consumers (the view service and sessiond) decode it only from a body procmgr returns under the seal
it verified. procmgr decodes no manifest.

- **Fields.** Of the app: `groups` (§ Identity) and `provides-compat` (the compatibility paths
  the app provides, `share/<x>` and `etc/<x>`, [Filesystem Layout](filesystem-layout.md)
  § Compatibility mapping). Per entry: `exec` (its executable), `presents` (`terminal`,
  `display` or `none`), `callers` (`leader` or `any`), `hidden`, `interpreter`, `asks`
  (§ Asks and declarations), `storage` and `settings` (declarations), `views` (the other apps
  whose trees the entry holds) and `compat` (the compatibility names it expects). Their grammar,
  bounds and defaults are [`shared/app-manifest`](../shared/app-manifest/README.md)'s, whose
  decoder refuses every other key.
- **Fields to come** (design intent): `handles` and `defaults`, the media types an entry opens
  and asks to open by default, with designation (#153, v0.6.0); `serves` and `requires`, the
  endpoints an entry serves and calls, with an app's server endpoints. Until their consumers
  define them, the decoder refuses each as an unknown key.
- **Agreement with the seal.** Every entry's `exec`, `presents`, `hidden`, `callers` and
  `interpreter`, and the app's `groups`, MUST equal what the seal states; a manifest that
  disagrees is refused.
- **What it never carries.** A path in anyone's storage, a device class, an oom rank or priority,
  an account, or a grant: each is refused at decode.

---

## Asks and declarations

**Declarations** name the app's own storage, keyed by its identity, which only its own processes
ever hold; no rule refuses them, and they are not asks:

- `storage`: the app's container for the session's instance, `/containers/<own id>/state` and
  `/cache`, at `/self/state` and `/self/cache` too, and the app's groups (§ Apps). The instance
  is the session's profile's name, so an app has one container per profile of an owner
  ([services/viewd/docs/view.md](../services/viewd/docs/view.md) § The tree).
- `settings`: the app's own settings, `/settings/<own id>`, at `/self/settings` too.

**Asks** name entries of the session namespace
([Filesystem Layout](filesystem-layout.md) § Session view), and named capabilities, that an entry
wants. Each is granted
by a rule (§ Grants); the defaults are the rules a console profile and a desktop profile apply when
they name none of their own:

| Ask | Holds | Console default | Desktop default |
|---|---|---|---|
| `designated` | the designated items, at their own paths | granted | granted |
| `files` | `/files` | on consent | on consent |
| `namespace` | the leader's view, read-write, less other apps' settings and containers and `/unattended` | on consent | on consent |
| `namespace:read` | the same, read-only | on consent | on consent |
| `home` | `/settings/common`, and the half of the split `/home` whose names begin with `.` | on consent | on consent |
| `commands` | `/commands` | granted | granted |
| `temp` | `/temp`, and `/tmp` for an entry whose `compat` declares `tmp` | granted | granted |
| `runtime` | `/runtime` | granted | granted |
| `pty` | a pseudo-terminal pair of the session's PTY service | granted | granted |
| `volume:<name>` | `/volumes/<name>` | on consent | on consent |
| `space:<name>` | `/spaces/<name>` | on consent | on consent |
| `<service>.<name>` | the named capability `<name>` of the service `<service>` | on consent | on consent |

- On consent, an ask for a part of the namespace is referred to the leader (§ Grants); a named
  capability on consent is left out of the launch and logged, since a referral names paths,
  volumes and spaces alone, so only a grant reaches one. The asks that reach the owner's
  persistent data wait for consent in both kinds of session: running a command does not consent to
  handing it the owner's files. The image's own programs receive them from image grants that name
  their identities and entries (§ Grants). Asks that reach only the session's scratch, its
  rendezvous tree, its command index or a PTY are granted in both. A volume, a space and a named
  capability each reach beyond those, so each waits for consent too.
- A named-capability ask, `<service>.<name>`, names a capability of svcmgr's registry
  (`logd.query`, `pwrmgr.deny`); an ask under `devmgr.` is refused at decode, since a device
  class is never the manifest's to ask for. A launch grants it from the named capabilities sessiond
  hands the session's view service
  ([services/viewd/docs/launch.md](../services/viewd/docs/launch.md#named-capabilities) § Named
  capabilities).
- The view service applies the rules at `LAUNCH_VIEW`, within the launching job's ceiling, which
  the leader sets when it starts the job
  ([services/viewd/docs/launch.md](../services/viewd/docs/launch.md) § The grant, § The rules). No
  profile names rules of its own: every profile applies the defaults, and its image grants over them
  for the identities they name (§ Grants).
- `namespace` reaches neither other apps' settings nor `/unattended` until the security review
  of #2181 decides; other apps' containers it never reaches.
- **Designation** (design intent for #153, v0.6.0): a designated item is a file or directory a
  person chose for one launch, by a path on the command line, the trusted file chooser, a drag, or
  open-with. It lies under an entry the leader holds, appears in the child's view at its own path,
  and carries the rights the manifest declares, never above the leader's.
- The split `/home` is libc's compatibility work (#2177, v0.7.0); until it is built, `home` holds
  `/settings/common` alone.

---

## Base environment

Every launched entry holds, whatever it asks:

- its own app's tree, `/apps/<own id>`, at `/self/bundle` too; for an interpreted entry its
  interpreter's tree; and the trees of the apps its `views` names;
- its job's `/scratch`;
- its declarations (§ Asks and declarations);
- its standard streams, and the working directory its launcher passed when that path is in its
  view;
- the universal floor every process receives
  ([abi/process-abi/README.md](../abi/process-abi/README.md)), with the wall clock as the named
  capability `timed` in place of the service registry.

Nothing else: `/files`, `/settings/common`, `/commands`, `/temp`, `/runtime`, a volume and a
space each come only by an ask. An entry's language runtime sets the compatibility variables from
what its view holds ([Filesystem Layout](filesystem-layout.md) § Compatibility mapping).

---

## Launching

A process is created from an app inside a job of its session:

1. **Resolution.** A launcher names an entry: a command name, which the view service resolves
   through `/commands` to the app's directory and the fixed form (root pin, identifier, seal hash,
   entry, interpreter triple), or an entry of an app under `/apps`.
2. **Creation.** procmgr creates the process from the entry (§ Identity) and returns the launcher a
   handle that starts, ends, observes and controls the process, and reaches neither its namespace
   nor its memory.
3. **The launch view.** The view service composes the child's view: it refuses a child whose
   recorded root pin, identifier and seal hash differ from the one row the session's sets agree on
   for that identifier (§ Discovery), and a `callers = leader` entry launched by a job; reads the
   manifest under the seal procmgr recorded; grants the asks the rules grant within the job's
   ceiling, refers to the leader those beyond it and those the rules leave to consent, and withholds
   those the rules withhold (§ Grants); and installs the view and the granted capabilities in the
   child.
4. **Start.** The launcher starts the child.

- **Jobs.** The leader starts each job with a job badge whose ceiling is what the job was granted.
  A job's processes share its `/scratch` and its job id, which no re-parenting changes; the job's
  scratch and records are freed when its last process ends.
- **Same-app children.** A process starts a program of its own seal as a same-app child, which runs
  under its creator's view. A process of the app's own identity may start any program-role file of
  its seal, a hidden entry's among them. The leader never starts a same-app child, since one would
  run under the leader's whole view: it runs a program of its own app as a job, which gets a launch
  view.
- **Another app's entry.** A process in a job launches another app's entry through the job badge,
  so the child gets that app's launch view, built from what the job holds, never its parent's.
- **Shares.** No job holds the leader: the leader's requests reach threads of the view service no
  job's badge reaches, and a job's walks to servers outside the view service are bounded per job
  and in all, so one job whose server does not answer holds only its own share of the threads and
  the leader still launches ([services/viewd/docs/view.md](../services/viewd/docs/view.md)
  § Threads).

The launch view itself, the trees passed down a job, and the working directory's rule are
[Namespace Model](namespace-model.md)'s (§ Views, design intent there).

---

## Unsealed agents

Code with no signer (a build script, a program a person just compiled) runs as an agent of the app
that starts it ([Signing and Chain of Trust](signing.md) § Code with no signer). This section is
built: procmgr's create of an agent, its record and sessiond's flag of a tree
([services/procmgr/docs/ipc-interface.md](../services/procmgr/docs/ipc-interface.md) § Label 62:
`CREATE_UNSEALED`), an agent's start under its creator's view (`INHERIT_VIEW`), its executable path
(ruststd's `current_exe`), and the runner `seraph.run`
([runtime/ruststd/README.md](../runtime/ruststd/README.md) § Spawning,
[apps/run/README.md](../apps/run/README.md)). The rule:

- Only an entry whose seal carries `runs-unsealed`, in a process tree its profile's
  `unsealed = yes` flags, or an agent of one, creates an agent; both are off by default.
- An agent is recorded as an agent of its creator's identity. It has no container and no grant of
  its own: it runs under its creator's view (`INHERIT_VIEW`; the view service refuses its
  `LAUNCH_VIEW`), so it holds exactly what that view holds, the creator's container and `/self`
  names included, and nothing more.
- A leader never creates an agent. A leader's spawn of a file on a job badge launches the image's
  runner, the entry `run` of `seraph.run`, as that job, and the runner creates the agent,
  which holds the runner's grants, not the leader's.

---

## Grants

**A grant** is (profile or owner) × identity × entry × a ceiling. It is made once and held across
updates of the app, since an update keeps the identity. An update whose asks exceed the ceiling
is not granted the excess: the excess is logged, and stays pending until an approval raises the
ceiling.

**Sources.**

- A profile's rules, with the defaults of § Asks and declarations.
- Image grants, under `/system/config/grants/`, signed with the image.
- Machine grants, from a provisioning statement under `/data/machine/config/`, within image
  policy's ceiling; one beyond it is refused and logged.
- Owner grants (#2170, v0.5.0).
- A person's consent on the attention screen (#2166, v0.3.0).

**Where a grant is kept.**

- Image grants are kept in the signed image configuration, `/system/config/grants/`, and change
  only with the image. Their format is sessiond's
  ([sessiond Configuration Formats](../services/sessiond/docs/configuration.md#image-grants)
  § Image grants). sessiond takes a profile's file under the directory's signed index and passes
  its digest to the view service of each of the profile's sessions, which reads the file again and
  applies it only at that digest; one it does not take leaves the session with its machine grants
  within the ceiling, when it took them, and otherwise with the defaults alone.
  A grant line is its identity's ceiling: the asks it names are granted, with each ask one of them
  covers (`namespace` covers `namespace:read`, `files`, `home`, `commands`, `temp`, `runtime`,
  every `volume:<name>` and every `space:<name>`), and every other ask the defaults leave to
  consent is withheld, logged, never referred
  ([services/viewd/docs/launch.md](../services/viewd/docs/launch.md) § The rules).
- Image policy bounds machine grants: its `machine-config` lines name the sections and the profile
  fields a provisioning statement may set, and its grants ceiling,
  `/system/config/sessiond/machine.grants`, the most a machine grant may give an identifier and
  entry in each trust scope: a `grant` line bounds the apps of the system scope's roots, a
  `machine-grant` line those of the machine scope's
  ([sessiond Configuration Formats](../services/sessiond/docs/configuration.md#image-policy)
  § Image policy). sessiond decodes them and logs a refusal. The sections and profile fields bound
  the machine profiles a statement sets, and the ceiling its machine grants.
- Machine grants are kept in the machine's configuration under `/data/machine/config/`: from a
  provisioning statement, a file `grants/<profile>.grants` in the image grants format under the
  statement's index, when image policy's `machine-config.sections` names `grants`; and from
  on-box administration on the attention screen (#2173, v0.5.0). sessiond passes the digest of the
  ceiling it took to the view service of each session whose `trust` names the machine scope, the
  sessions that open the statement; the view service reads its profile's machine grants through the
  statement's verified-index handle, as it reads the machine set, decodes them with the image
  grants decoder, and takes the ceiling only at that digest. A machine line names an app by
  identifier: it applies to an app only where the ceiling's line of the scope the session's tree
  gives the app's root admits it, never to an owner root's app, and each of its asks beyond that
  line is logged and not granted. An identifier does not say which root seals it, since an anchor
  carries no prefix ([Signing](signing.md) § Certificate Format): this closes a provisioner's
  sealing its own app under an image app's identifier on a machine root and composing it in a
  session that lacks the image's app, where a machine grant meant for the image's app would
  otherwise reach it. An entry's grant is its image line, under the root that verified the image
  grants, joined with its machine line within the ceiling.
- Owner grants are kept in usermgr's account record, approved on the attention screen while the
  owner is logged in, and apply to the account's sessions (#2170, v0.5.0).
- A consent given on the attention screen (#2166, v0.3.0) answers the one ask it was shown for.
  Nothing records it: until owner grants (#2170) a consent holds for that launch alone, and how
  approvals are batched and remembered is #683's (v0.9.0).

**A session with no person** runs its leader with profile ∩ (image grants ∪ (machine grants ∩
image policy's ceiling for the scope of its root)) for the leader's verified identity.

**Referral.** In a session with a person, an ask a rule or a grant grants is granted within the
launching job's ceiling, and referred to the leader beyond it; an ask the rules leave to consent is
referred within the ceiling too. The leader's rule is the stricter of the child's
and that of every identity on the job's creation path, so a refusal a job's own app holds is never
turned into consent by a child it starts. The view service never refuses a referred ask itself:
the ask ends with the leader's verdict, its timeout, or the full ticket quota of its job. Until the
attention screen (#2166, v0.3.0), the leader refuses every referral, and a profile's `on-consent`
rule grants nothing.

---

## Discovery

A session's sets are the image set, the machine set, and from owner scope an owner's sets
(#2172), as its profile lists them, in the profile's order:

- `/apps` lists every app of the session's sets that the profile's `trust` admits, whatever its
  entries present, and `/commands` the command names of their unhidden `terminal` and `none`
  entries ([Filesystem Layout](filesystem-layout.md) § Session view).
- A command name two sets export is refused at its plain name, listed under both qualified names,
  and logged. A second root for one identifier is refused and logged.
- Two sets that give one identity, (root pin, identifier), different seal hashes name two releases
  of one app, and the session refuses that identity and logs it, whatever the profile's order: the
  app is absent from `/apps` and `/commands`, and the view service composes no launch view for
  it. A set binds an identifier to one release (§ Stores and sets), and no order of sets chooses
  between releases, so a set that names an older release never runs it under the app's identity.
  Sets that give one identity the same seal hash name one app.
- `trust = system machine owner` names the scopes a session accepts: all three by default in an
  interactive profile, system and machine in a server profile, and always the system scope, which
  verifies every process of every tree. sessiond gives the leader's process tree only the named
  scopes' roots, and the view service, which asks procmgr the scope its tree gives each row's root
  (`QUERY_ROOT`), composes no row of a root the tree does not hold: it leaves that scope's apps out
  of `/apps` and `/commands` and resolves no launch of one.
- An app no set of the session names, or whose scope `trust` excludes, is absent from `/apps` and
  `/commands`: not listed, and a lookup of it answers not found.

---

## Server preset

A session of a server profile runs a server: it starts at boot, with no person at an interface. As
an app runs in it:

- Its leader is an app, and may be a hidden entry, which sessiond starts through its
  session-creator capability, or the session's tree creator minted on it
  ([Session Supervision](session-supervision.md) § The machine scope).
- The leader's view is the session namespace restricted by the profile ∩ the grant ceiling,
  composed as a launch view is; an entry outside it is absent.
- Its grants come from the image or a provisioning statement alone (§ Grants), and `trust`
  defaults to system and machine.
- The endpoints it serves and its clients are its profile's
  ([Session Supervision](session-supervision.md)).

A session of an interactive profile has a person at an interface: its leader's view is the
session namespace less the containers of apps other than its own
([Filesystem Layout](filesystem-layout.md) § Session view), and its jobs' asks beyond their
ceilings are referred to the leader.

---

## Installing and updating

Installing an app unpacks it into a store and changes a set; it grants nothing. A package is the
transport of one app (#683, v0.9.0).

- The image store and the image set are written when the image is built, by xtask's packer, and
  change only with the image.
- The machine store and the machine set arrive with a provisioning statement signed off the
  machine or, design intent ([#1416](https://github.com/kottlerg/seraph/issues/1416), v0.5.0), on
  it by its local signer ([signing.md](signing.md) § Configuration, Local signer).
- On the running system, the updater is the one writer of stores and sets (#2176, v0.9.0): it
  installs apps into the machine's store and into owners' stores for their owners, and has the
  sets it replaces signed. procmgr stays the only verifier of signatures, and the system itself is
  updated as boot environments ([Filesystem Layout](filesystem-layout.md) § The machine's tree).

---

## Summarized By

[Signing and Chain of Trust](signing.md)
