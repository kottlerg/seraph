# viewd Launch Views

How the view service starts a session's jobs, composes the view of each process a job launches from
the session's view, installs it, refers a launch beyond its job's ceiling or on consent to the
leader, and frees each. The labels are [ipc-interface.md](ipc-interface.md)'s § Label 4 to § Label 8
and § Label 11, and a job badge's resolves of § Label 2 and § Label 3; the session view these views
are taken from is [view.md](view.md)'s; the model is the [Application
Model](../../../docs/application-model.md)'s § Launching and the [Filesystem
Layout](../../../docs/filesystem-layout.md)'s § Launch view.

---

## Jobs and badges

The leader's `viewd.resolver` carries `RESOLVER_RIGHT_JOBS`. With it the leader starts a job
(`JOB_BADGE`), naming the job's ceiling as session paths, each held by its own view
(`viewd_compose::launch::ceiling`), and takes the job's badge: a SEND on the request endpoint of
kind `JOB` with `JOB_RIGHT_LAUNCH` and `JOB_RIGHT_LEADER`, whose identity is the job's serial
above the serial of the launcher's view, 0 for the leader's. The request carries a charge-only
handle of the node the leader charges the job to, and the view service makes the job's `/scratch`
on it before it records the job ([tmpfs.md](tmpfs.md) § A job's scratch).

A job badge launches into its job (`LAUNCH_VIEW`). The leader's launches the job's first process,
once: a second launch on it is refused `JOB_LAUNCHED`, so no two procmgr jobs share one of the
view service's. Each launched process is granted a job badge of its own as `viewd.job`, carrying
`JOB_RIGHT_LAUNCH` alone and naming its job and its launch view, with which it launches into the
same job from its own view. A job badge also resolves a command or an app of the view it names
(`RESOLVE_COMMAND`, `RESOLVE_APP`), answered with the view service's own trees of the apps, so a
launched process creates what it launches without a resolver
([ipc-interface.md](ipc-interface.md) § Resolving on a job badge). The leader's badges are minted
on the request endpoint, whose one receiver serves sessiond and the leader alone, and a launch
view's on the jobs endpoint, which threads of their own serve, so no job's request holds the
leader's thread ([view.md](view.md) § Threads).

Every badge the view service hands out is a copy of an original it keeps: one per job, the leader's,
and one per launch view. Freeing a job or a view takes it out of the table, so no badge names it any
more, and ends its original with every copy (§ Lifetimes). The session's end revokes them all: the
leader's are minted on the request endpoint, whose original sessiond keeps, and the jobs endpoint is
created beneath the view service's copy of it ([ipc-interface.md](ipc-interface.md)).

---

## The launch

`LAUNCH_VIEW` carries the child's launcher handle, made by `CREATE_FROM_APP` and not started, the
session paths of the entries to grant, whether to grant the launched entry's own path asks too
(`LAUNCH_ASKS`), and the child's working directory, if any. The view service, in order:

1. **Checks the child.** The kernel confirms that the launcher handle is on procmgr's endpoint,
   which the installer carries the Identify right to ask (`SYS_ENDPOINT_IDENTIFY`), so no call on
   the handle waits on a server the caller chose. The view service then has procmgr narrow it
   (`NARROW`) to a job-control handle carrying `JOB_RIGHT_OBSERVE` alone, by which every round of an
   install and the observer name the child. The launcher can revoke the handle it sent and not this
   one, so an install the view service opens is always one it can abort, and none stays open against
   the session's `INSTALLS_OPEN_MAX`. On this handle, and on the installer, procmgr confirms that
   the child is one its `CREATE_FROM_APP` or `CREATE_UNSEALED` made in the leader's tree that has
   not started: an `INSTALL_VIEW` open that stages nothing, then its abort. Any other cap, a
   launcher handle without the Send right, `LAUNCHER_RIGHT_NARROW` or `LAUNCHER_RIGHT_OBSERVE`, and
   a child whose view an install holds or committed, is refused `NOT_ADMITTED`.
2. **Reads the identity.** procmgr's `QUERY_IDENTITY` names the app and the entry the child was
   created from, by root pin, seal hash and identifier, and its interpreter for an interpreted
   entry. A set row of the session must map each, so the child is an app of the view; a child
   procmgr recorded no identity for, and an agent (`IDENTITY_AGENT`, § Same-app children), are
   refused `NOT_ADMITTED`.
3. **Reads the manifest.** The app's `manifest` is read through procmgr's `READ_APP_FILE` under the
   recorded pin and seal hash, so its bytes are those the verified seal commits, then decoded and
   checked against the app's seal, read from its store, whose hash must be the set row's
   (`app_manifest::agree`). procmgr refuses the read `BUSY` while the view service's process tree
   has no free place among the requests that wait on a sender's server
   ([services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) § Requests that
   wait on a sender's server); the view service sends it again after `ipc::procmgr_busy`'s pause,
   for `PROCMGR_BUSY_WAIT_MS` (5 s) at most from the first attempt, or, for a leader's adoption,
   until `ADOPT_DEADLINE_MS` ends it when that comes first (`viewd_apps::wait_admitted`), and sends
   it again for as long once a system sleep's device phase that overlapped the wait is over. The
   thread serves nothing meanwhile. procmgr serves these requests of the view service one at a
   time, so a jobs thread's read yields to the others: it is held back, as if refused `BUSY`, while
   the main thread's read or a seal's verification waits (`viewd_apps::Precedence`). The places the
   read waits for can be held by requests that wait on this view service, so the wait is bounded,
   not a promise of admission. A `BUSY` still standing then, a seal that does not match, or a
   manifest that does not read, decode or agree, or that states no such entry, is refused
   `MANIFEST_REFUSED` and logged, a `BUSY` with that cause. An entry whose `callers` is `leader` is
   launched only on a badge carrying `JOB_RIGHT_LEADER`.
4. **Composes the grant** (§ The grant), and holds the app's groups when its entry declares
   `storage` (§ The launch view's tree). A launch naming a path beyond the job's ceiling, or one
   covered only by an ask on consent (§ The rules), ends here: it is referred to the leader and
   answered `PENDING` with a ticket, and nothing is installed (§ Referrals).
5. **Walks the working directory** a launch names in the child's composed view, from its root: a
   path the view does not hold is refused `CWD_ABSENT`. The path is session-shaped, absolute and of
   plain components; one holding an empty, `.` or `..` component is refused `INVALID_ARGUMENT`, and
   one under `/self`, which names another tree in each process, `CWD_REFUSED`, both before anything
   else is read. One under `/scratch` on the leader's badge is refused `CWD_REFUSED` too: the
   leader's `/scratch` is not the job's, so the path names another tree in the child. On a launch
   view's badge, as in an `INHERIT_VIEW`, the launcher is in the job and the path passes. A launch
   that names none gives the child none. A path outside the tmpfs trees on a launch view's badge is
   walked only once the jobs threads admit the walk, and is refused `CWD_BUSY` otherwise, or
   `CWD_HELD` while a system sleep holds the disks ([view.md](view.md) § A held disk), the launcher
   sending it again ([view.md](view.md) § Threads); whether it would be admitted is checked before
   step 1, once the request decodes and its badge resolves, so such a launch is answered so after
   the refusals of its decoding and its badge, and before any refusal or referral of the steps
   above.
6. **Installs the view** through the view installer sessiond handed over with `ADOPT_LEADER`
   (`INSTALL_VIEW`): the launch view's root, the tree of the child's own app as its bundle, the
   working directory, its job badge as `viewd.job`, and a copy of each named capability the launch
   grants (§ Named capabilities), each under its name. Before the commit it observes the child
   (`OBSERVE`), so no committed view goes unfreed. A refused round or observer aborts the install,
   frees the view and answers `INSTALL_REFUSED`.

The launcher then starts the child, which runs in its launch view alone.

---

## Same-app children

A process starts a program of its own app's seal as a same-app child (`CREATE_APP_OWN_PROGRAM`), and
an unsealed agent (`CREATE_UNSEALED`), each of which runs under its creator's view: `INHERIT_VIEW`
on the creator's `viewd.job` installs the badge's launch view on it. The view service checks the
child as a launch does (§ The launch, step 1), and admits it only when procmgr's record of it
(`QUERY_IDENTITY`) is flagged `IDENTITY_OWN_PROGRAM` or `IDENTITY_AGENT` and names, through a set
row of the session, the view's own app; any other child is refused `NOT_INHERITABLE`. One predicate
over that record decides it. A launch refuses an agent `NOT_ADMITTED`: its record names its
creator's app and entry, so a launch would grant it that entry's asks as its own. The leader's badge
names the session view, and is refused `NOT_INHERITABLE` too: a leader runs a program of its own app
as a job, which gets a launch view.

Nothing is composed: no manifest is read, and the child holds what the view holds, and of the named
capabilities only a copy of each floor entry the session's view holds (`process_abi::FLOOR_NAMES`)
and its job badge: an asked one reaches a process only through a launch of its own entry
(§ Named capabilities), and a same-app child is granted none of its creator's. The working
directory, when the request names one, is walked in the view as a launch's is (§ The launch,
step 5), and the view is installed as a launch installs it (step 6), with a job badge naming the
same view, so the child may launch, and start same-app children of its own, from it.

---

## The grant

A path the launch names is one of three kinds. `/` or a root entry of § Jobs and badges' list is
granted when, checked in this order:

- it names an entry a launch grants, or the launch is refused `INVALID_ARGUMENT`;
- the launcher's view holds it, or `NOT_IN_VIEW`;
- an ask of the launched entry that the launch's rules do not withhold (§ The rules) covers it, or
  `NOT_ASKED`: an entry's own ask (`files`, `commands`, `home` for `/settings/common`, `temp`,
  `runtime`, `volume:<name>` for `/volumes/<name>`, `space:<name>` for `/spaces/<name>`)
  read-write, `namespace` every entry read-write, `namespace:read` every entry read-only;
- an ask the rules grant covers it and the job's ceiling holds it, or it is referred to the leader
  (§ Referrals).

Each entry is granted at the narrowest of the launcher's access, the ask's and the ceiling's, and
`/` grants every entry the launcher holds within the ceiling. An entry beyond the ceiling is
referred at the narrower of the launcher's access and the ask's, and `/` beyond it refers the whole
namespace and every entry the launcher holds. A volume is held by its placement index: a ceiling and
a grant hold each of the session's volumes apart, `/` all of them, and a referral names each by
its bit (`REFERRED_VOLUMES_SHIFT` plus its index, [ipc-interface.md](ipc-interface.md) § Label 7). A
space is held likewise by its index in the order `SPACES` named them, a referral naming it by
`REFERRED_SPACES_SHIFT` plus its index.
A refusal of any path the launch names comes before its referral, so a referred launch is one the
leader's consent alone would let through. A path an ask on consent alone covers is referred, within
the ceiling or beyond it. `/tmp` is held when
`/temp` is granted and the entry's `compat` declares `tmp`. Every launch view holds its job's
`/scratch`, read and write, which no ask names and no grant withholds.

A launch with `LAUNCH_ASKS` grants, beside the paths it names, each part of the namespace that an
ask of the launched entry names: `files`, `commands`, `home`, `temp`, `runtime` and `volume:<name>`
and `space:<name>` their entries, `namespace` the whole namespace read-write and `namespace:read`
read-only (`viewd_compose::launch::Grants`). A launcher that does not read the launched app's
manifest so gives the child the view its entry asks for, as far as the launcher's own view reaches.
Each part the launcher's view holds is placed as a named path of it is: under an ask the rules
grant, within the ceiling at the narrowest of the three accesses, beyond it referred to the leader;
under an ask on consent, referred. A part the launcher's view does not hold, a part only an ask the
rules withhold names, a volume the session has not placed and a space it does not hold, is left out
of the grant: neither refused nor granted from anywhere else, so the flag never widens a launch past
its launcher's view. The named paths keep every check above, and a refusal of one refuses the launch
whatever the asks would grant; with the asks, a named path adds only what it names beyond them,
which the holdings take at the wider of the two accesses. Asks for no part of the namespace
(`designated`, `pty`, a named capability) grant nothing here; a launch grants a named capability
apart, with the flag or without it (§ Named capabilities).

`/apps/<identifier>` passes that app's tree down the job, read-only, whatever the ceiling, when the
launcher's view holds it, or the launch is refused `NOT_IN_VIEW`: the child's `/apps` then lists
it beside its own apps. The view service serves its own node for it; it never takes a node from the
caller, so a tree passes only as the session's verified one.

`/settings/<identifier>` and `/containers/<identifier>` name an app's own storage, which no grant
gives: the launched entry holds its own by declaring it (§ The launch view's tree). A path of it is
accepted only as the child's own that its entry declares, and is otherwise refused `NOT_DECLARED`,
another app's storage and a declaration the manifest does not make alike.

### The rules

Each ask a launch weighs is under one of three rules (`viewd_compose::rules`): granted, on consent,
or withheld, in that order of strictness. The defaults grant `designated`, `commands`, `temp`,
`runtime` and `pty`, and leave every other ask to consent
([docs/application-model.md](../../../docs/application-model.md#asks-and-declarations) § Asks and
declarations). The launched app's identity has a grant when a line of the session's image grants
names its identifier and entry under the root pin that verified the file, or a line of the session's
machine grants names them and the grants ceiling's line of the scope the session's tree gives the
app's root admits them (a system or a machine root; never an owner root). Its grant is the asks of
its image line joined with the asks its machine line and the ceiling's line both hold: each ask of
the machine line the ceiling's line names or covers, and each ask of the ceiling's line the machine
line covers. The grant is that identity's ceiling: the asks it names are granted, with each ask one
of them covers, and every other ask the defaults leave to consent is withheld. An ask covers another
when it holds every part of the namespace the other names at the other's access or wider (§ The
grant), so the covered ask grants nothing the covering one does not: `namespace` covers
`namespace:read`, `files`, `home`, `commands`, `temp`, `runtime`, every `volume:<name>` and every
`space:<name>`, and no other ask covers another. A launcher granted `namespace` so passes a child's
`namespace:read` down the fold below; a machine line's `files` under a ceiling line's `namespace` is
granted, and a machine line's `namespace` under a ceiling line's `files` grants `files` alone. The
view service logs each ask of the entry's manifest so withheld, and never refers one: a named path
only a withheld ask covers is refused `NOT_ASKED`. It logs each ask of the entry's machine line that
the ceiling's line neither names nor covers, which is not granted. The view service keeps the scope
procmgr gave each root while it composed the view (`QUERY_ROOT`), by which a launch finds its app's.

A launch takes, ask by ask, the stricter of the child's rules and the rules its launcher's launch
view keeps, so no child turns a refusal of an identity on its job's creation path into consent. Each
launch view keeps the fold of its own: the stricter of its child's rules and its launcher's
view's, one set of rules per view whatever the path's length. A launch on the leader's badge takes
the child's own rules, and a same-app child (`INHERIT_VIEW`) runs under its view's.

The image grants are those of the session's profile that sessiond took: `INIT` names the profile
and the SHA-512 of the body sessiond accepted under the grants directory's index (`VIEW_GRANTS`,
[ipc-interface.md](ipc-interface.md) § Label 1). The view service reads
`/system/config/grants/<profile>.grants` through procmgr's verified read in the configuration
role, takes it only when its body has that digest and it decodes, under the root pin, and logs
either outcome; a session whose image grants are not taken applies its machine grants within the
ceiling, when it took them, and otherwise the defaults alone, which grant nothing the defaults do
not.

The machine grants are those of the session's profile in the machine's provisioning statement,
under image policy's grants ceiling
([sessiond Configuration Formats](../../sessiond/docs/configuration.md#machine-grants) § Machine
grants): `INIT` names the profile and the SHA-512 of the ceiling's body sessiond accepted
(`VIEW_MACHINE_GRANTS`), only beside the statement's verified-index handle. The view service reads
`grants/<profile>.grants` through the handle (procmgr's `READ_MEMBER`) and
`/system/config/sessiond/machine.grants` through procmgr's verified read in the configuration
role, takes them only when the ceiling's body has that digest and both decode, and logs either
outcome and each machine line the ceiling bounds in neither scope; a statement that holds no file
for the profile grants nothing, and a session whose machine grants are not taken applies its image
grants alone.

### Named capabilities

A named capability is a capability of a service under a `<service>.<name>` name, as svcmgr's
registry names them (`logd.query`, `pwrmgr.deny`), which an entry asks for by that name
([docs/application-model.md](../../../docs/application-model.md#asks-and-declarations) § Asks and
declarations). The session's view holds those sessiond hands it before `INIT` (`NAMED_CAPS`,
[ipc-interface.md](ipc-interface.md) § Label 12), each under its name: the floor's capabilities
sessiond holds (`timed`, `process_abi::FLOOR_NAMES`), the test seeds its profile's `seeds` names
([services/sessiond/docs/configuration.md](../../sessiond/docs/configuration.md)), then the
session's read capability `logd.read`, and, for a profile whose `administration` is `machine`, the
crash-read capability `crashd.read`.
The table is complete once `INIT` is answered, and no launch sees it before that.

A launch grants the child a copy of each named capability its entry asks for that the launch's rules
grant (§ The rules) and the session's view holds (`viewd_compose::named`), at every right the view's
original carries, in the child's granted table, where `std::os::seraph::bootstrap_cap` finds it by
name. A named capability is no part of the namespace, so neither the job's ceiling nor the
launcher's view bounds it, and `LAUNCH_ASKS` does not speak of it; the grant of the launched
identity is its authority, and the fold of the rules along the job's creation path keeps a nested
launch from granting one its launcher's identity is not granted. The defaults leave every named
capability to consent, so a launch grants one only under a grant that names it: a line of the
session's image grants, or of its machine grants within the ceiling. An ask the rules leave to
consent or withhold, and one the view does not hold, is left out and logged with the child's
identifier, entry and name: neither refused nor referred, since a referral names paths, volumes and
spaces alone. Every install, a launch's or a same-app child's (`INHERIT_VIEW`), first carries a copy
of each floor entry the table holds (`timed`), whatever the entry asks: no manifest can ask a floor
name, which is not of the capability form. A launch grants `GRANTED_PER_LAUNCH` (15) at most, the
child's granted table less the job badge's entry and the floor entries held; each ask past them is
left out the same way.

---

## Referrals

A launch whose paths pass every check of § The grant, some lying beyond the job's ceiling or covered
only by an ask on consent, is referred to the leader (`viewd_compose::referral`). The view service
records a ticket, answers the `LAUNCH_VIEW` `PENDING` with it, and keeps nothing else of the launch:
no view is made, the launcher handle is deleted as on every path, and the child stays unstarted, for
its launcher to destroy. The ticket holds its serial, the job and the view of the badge the launch
came on, the entries referred at the access § The grant gives them, and the launched app's
identifier and entry. A serial is a session's 64-bit counter from 1, never reused.

The ticket is pending until the leader refuses it (`REFERRALS` `REFERRAL_REFUSE`) or its
timeout, `REFERRAL_TIMEOUT_MS` after it was made, passes; it ends refused or timed out, and stays
until its launcher reads the end (`TICKET`), which releases it, or its view or its job ends. The
view service never refuses a referred launch itself, and a job holding `REFERRALS_PER_JOB` tickets,
pending or ended and unread, has its next referred launch refused `REFERRALS_FULL`, so no job fills
the leader's queue. No referral is granted: granting one is the attention screen's
([#2166](https://github.com/kottlerg/seraph/issues/2166)), and until it the leader refuses every
referral.

No thread keeps time. Each `LAUNCH_VIEW` that refers, `REFERRALS` and `TICKET` first ends every
pending ticket past its deadline, read from the view service's monotonic clock, so a timeout is
seen at the next of them.

### How a launcher and the leader wait

Each side waits on a Notification of its own and hands the view service a signal on it: a
capability with the notify right alone, which the view service checks with `cap_info` and refuses
`INVALID_ARGUMENT` otherwise.

- **The launcher**, after `PENDING`, sends `TICKET` with its signal, which answers `PENDING` and
  is kept; it waits on its Notification for `REFERRAL_TIMEOUT_MS` at most
  (`notification_wait_timeout`), then sends `TICKET` again, which answers the end: the view
  service sends the signal bit 0 (`REFERRAL_SIGNALLED`) when the leader refuses the ticket, and a
  timeout the launcher waits out is seen by that `TICKET`.
- **The leader** hands over its signal once with `REFERRAL_WATCH`, which the view service keeps for
  the session's life and sends bit 0 each time it queues a referral, and at once when one is
  pending; the leader then reads the pending tickets with `REFERRAL_NEXT`, in ticket order.

The view service only sends a signal, a syscall that does not block, and a signal whose
Notification is gone fails it, which changes nothing, so no capability a caller hands over can stall
it. A ticket's signal is deleted when the ticket ends (sent first), when its launcher's next
`TICKET` hands over another, and when its view or job ends (unsent); the leader's when a later
`REFERRAL_WATCH` replaces it, and with the view service's own capabilities when the session ends.

A `LAUNCH_VIEW` that waited for the leader's answer is not possible: the kernel saves no reply
capability for a later answer, so a waiting launch would hold the thread that received it, one of
the three that serve every job's requests ([view.md](view.md) § Threads), for as long as the leader
takes, under the attention screen a person. Polling `TICKET` or `REFERRAL_NEXT` was not taken
either: at a person's timescale a poll costs a call on each side every interval and adds half an
interval to each answer, and the system's other waits on a server's event take a Notification
instead, as logd's followers and a driver's binding do.

---

## The launch view's tree

A launch view is served on the namespace endpoint beside the session view, from the same records:
its nodes are those of the session view at the same paths, under the view's serial
([view.md](view.md) § The tree).

- **Only what is granted.** Its root lists, in the session view's order, `apps` and each entry
  granted or declared, then `scratch`, `tmp` and `self`. An entry it does not hold is absent: not
  listed, and a lookup of it answers `NotFound`.
- **Read-only where granted so.** An entry granted read-only carries the read-only rights at most.
- **`/apps`.** It lists every app of the view when `/apps` is granted, and otherwise the child's
  own app, its interpreter, the apps its entry's `views` names that the view holds, and the trees
  the launch passed.
- **`/settings`.** It lists `common` when granted, and the app's own identifier when its entry
  declares `settings`.
- **`/containers`.** It lists the app's own container, with its `state` and `cache`, when its
  entry declares `storage`: the container of the session's instance ([view.md](view.md) § The tree).
- **`/groups`.** It lists the groups the app names when its entry declares `storage`, and no other
  app's.
- **`/self`.** It lists `bundle`, the app's tree, then `settings`, `state` and `cache` as the
  entry declares them: the same nodes as `/apps/<own id>`, `/settings/<own id>` and
  `/containers/<own id>/state` and `/cache`.
- **`/volumes`.** It is held when the grant holds a volume, by `volume:<name>`, or the whole
  namespace, and lists the volumes granted in the session view's order: a whole-namespace grant
  holds every volume the session places, and lists `/volumes` empty until one is placed. It is
  absent otherwise.
- **`/spaces`.** It is held when the grant holds a space, by `space:<name>`, or the whole
  namespace, and lists the spaces granted in the session view's order, each at the access its grant
  holds ([view.md](view.md) § Spaces). It is absent otherwise.
- **`/tmp`.** It is `/temp` at a second name.
- **`/scratch`.** It is its job's, shared by every process of the job, empty when the job starts
  and ended with the job ([tmpfs.md](tmpfs.md) § A job's scratch). Once the job's tree has ended, a
  view of the job left holds no `/scratch`.

The declarations hold only in a session with owner storage; a session without it holds no
`/settings`, `/containers` or `/groups` in any view.

A node cap of a freed view names nothing: the serial of a view a process was given is never reused
in a session (§ Bounds), and a lookup on it answers `NotFound`.

---

## Lifetimes

procmgr posts the end of each launched process, and of each job, to one event queue, which a
thread of the view service drains. Each observer is posted its end alone, which carries its view's
serial, and an end for a serial no live view holds frees no view, as the end the observer of a
launch refused after its bind posts: the serial of a view whose observer was, or may have been,
bound is never reused.

- the first process of a job is observed through its job, as procmgr binds an observer on a handle
  that names a job's first process to the job, so its view lives until the job ends;
- any other launched process is observed itself, and so is a same-app child, through its own job
  when it is a job's first process; a same-app child's observer is tagged as one
  (`viewd_compose::jobs::Place::correlator`), so every end posted to it, its job's included, is that
  child's end alone, and only the observer of a view's own first process frees a job;
- a view counts the processes it is installed on (`viewd_compose::jobs`): a view other than a job's
  first process's is freed by the end of its last, so it outlives its launcher while a same-app
  child runs under it. The end that frees a view takes it out of the table in the same hold of the
  lock, so an `INHERIT_VIEW` meanwhile is counted before the end, and keeps the view, or finds none
  and is refused `STALE_JOB`. A same-app child whose install failed before its observer could
  be bound (procmgr refused `OBSERVE`, the kernel refused the call before delivering it
  (`ipc::call_may_have_reached`), or the call was never made) leaves the count at once; one whose
  `OBSERVE` call failed after it may have reached procmgr counts as observed, since procmgr may
  have bound it, and holds its place until its end or its view's job's end;
- a job's end frees the job and every view in it, then ends the job's `/scratch`
  ([tmpfs.md](tmpfs.md) § A job's scratch).

A freed job's or view's tickets are released, their signals deleted unsent. Each freed job's and
view's badge original is ended with every copy. A holder derives what it likes from its badge, so
the thread that frees a job, with its views, or one view makes at most
`fs_session::ends::FIRST_CALLS` calls for that
([services/fs/session/README.md](../../fs/session/README.md#ends) § Ends), and the view service's
reaper ends the rest; a copy it has not reached names no job and no view, whose serials are never
reused, so a request on one is refused `STALE_JOB`. The reaper's room is promised before an original
is made, and a `JOB_BADGE` or `LAUNCH_VIEW` it has none for is refused `OUT_OF_MEMORY`; an
`INHERIT_VIEW` makes a copy of an original already promised for. The jobs and views sit under one
lock, held for a lookup or a change, never across a call, and never with the volumes' lock
([view.md](view.md) § Threads).

---

## Bounds

| Bound | Value | Past it |
|---|---|---|
| `JOBS_MAX` | 16 jobs held at once | `JOB_BADGE` refused `LIMIT` |
| Job tree ids | `JOBS_MAX` + 2, each reused until its generations are spent ([tmpfs.md](tmpfs.md) § A job's scratch) | `JOB_BADGE` refused `LIMIT` |
| `PROCESSES_PER_JOB` | 96 places a job holds at once, each a process launched or a same-app child under one of its launch views, or an observer whose view was freed first; so at most 97 launch views | `LAUNCH_VIEW` and `INHERIT_VIEW` of that job refused `LIMIT` |
| `GROUPS_HELD_MAX` | 256 groups in the session's table, never freed ([view.md](view.md) § The tree) | `LAUNCH_VIEW` and `ADOPT_LEADER` refused `LIMIT` |
| `NAMED_MAX` | 16 named capabilities the session's view holds, `process_abi::GRANTED_MAX` (§ Named capabilities) | `NAMED_CAPS` refused `LIMIT` |
| `GRANTED_PER_LAUNCH` | 15 named capabilities a launch grants, `GRANTED_MAX` less the job badge's entry, counting the floor entries held, which every install carries first | each further ask left out and logged |
| Serials | 2^24 - 1 jobs and launch views each per session; `VIEWS_GUARANTEED`, 65536 launch views for each job, whatever the others launch | refused `LIMIT` |
| `REFERRALS_PER_JOB` | 4 tickets a job holds at once, pending or ended and unread; 64 a session (`JOBS_MAX` jobs) | `LAUNCH_VIEW` refused `REFERRALS_FULL` |
| `REFERRAL_TIMEOUT_MS` | 5000 ms a ticket stays pending | the ticket ends timed out |
| Ticket serials | 2^64 - 1 per session | `LAUNCH_VIEW` refused `REFERRALS_FULL` |
| `EVENTS` | 2048 event queue entries, and as many places: a share of `PROCESSES_PER_JOB` for each job held, and the places jobs that ended left taken | `JOB_BADGE` refused `LIMIT` when no whole share is left |
| `FORWARDS_PER_JOB` | 2 calls a job's launch views make through forwarded entries at once ([view.md](view.md) § Threads) | the walk answered `Busy`, sent again for `BUSY_WAIT_MS` (20 s) at most, or `Held` while a system sleep holds the disks |
| Launch views' calls | 3 at once, `NAMESPACE_THREADS` (4) less `LEADER_SHARE` (1) | the walk answered `Busy`, sent again for `BUSY_WAIT_MS` (20 s) at most, or `Held` while a system sleep holds the disks |
| Working-directory walks outside the tmpfs trees | 1 a job and 2 in all at once, `JOB_THREADS` (3) less one ([view.md](view.md) § Threads) | `LAUNCH_VIEW` and `INHERIT_VIEW` refused `CWD_BUSY`, sent again for `BUSY_WAIT_MS` (20 s) at most, or `CWD_HELD` while a system sleep holds the disks |

A job whose first process was never launched is never observed, and holds its place until the
session ends. The view service binds each observer with no flags, so procmgr posts it its end
alone, one entry in its life
([services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) § Label 44). An
observer holds a place of its job from before its install until its end is received, whether its
view lives or not, so the queue holds an entry for each observer held and never drops an end. An
observer whose view is freed first, as a launch's refused after its bind, holds its place until its
end; a same-app child's that outlives its view's job leaves the place taken when the job ends, and
its end gives it back. One whose `OBSERVE` call failed after it may have reached procmgr counts as
bound, since no call tells whether procmgr bound it, and holds its place until the session ends when
procmgr did not.

The places are shared by job (`viewd_compose::jobs`): a job at its share is refused alone, and a
job starts only while a whole share is left for it beside those of the jobs held and the places
ended jobs left, so no job's processes refuse another job a launch, the leader's first launch of
the next job among them. A `JOB_BADGE` is refused `LIMIT` while the places ended jobs left leave no
whole share, and no end is lost.

A launch takes its view's serial when its view is made. One refused before the child's observer was
bound gives it back: the install commits only after the bind, so no process was given a capability
that names the view, and no end names it. A job past `VIEWS_GUARANTEED` launches takes a serial only
while more than that many for each of `JOBS_MAX` jobs are left, so a job that launches without end
is refused at last, and leaves the leader and the other jobs theirs.

---

## Summarized By

[services/viewd/README.md](../README.md), [viewd IPC Interface](ipc-interface.md)
