# viewd Launch Views

How the view service starts a session's jobs, composes the view of each process a job launches from
the session's view, installs it, and frees it. The labels are [ipc-interface.md](ipc-interface.md)'s
§ Label 4 to § Label 6 and § Label 11; the session view these views are taken from is
[view.md](view.md)'s; the model is the [Application Model](../../../docs/application-model.md)'s
§ Launching and the [Filesystem Layout](../../../docs/filesystem-layout.md)'s § Launch view.

---

## Jobs and badges

The leader's `viewd.resolver` carries `RESOLVER_RIGHT_JOBS`. With it the leader starts a job
(`JOB_BADGE`), naming the job's ceiling as session paths, each held by its own view
(`viewd_compose::launch::ceiling`), and takes the job's badge: a SEND on the request endpoint of
kind `JOB` with `JOB_RIGHT_LAUNCH` and `JOB_RIGHT_LEADER`, whose identity is the job's serial
above the serial of the launcher's view, 0 for the leader's.

A job badge launches into its job (`LAUNCH_VIEW`). The leader's launches the job's first process,
once: a second launch on it is refused `JOB_LAUNCHED`, so no two procmgr jobs share one of the
view service's. Each launched process is granted a job badge of its own as `viewd.job`, carrying
`JOB_RIGHT_LAUNCH` alone and naming its job and its launch view, with which it launches into the
same job from its own view.

Every badge the view service hands out is a copy of an original it keeps: one per job, the
leader's, and one per launch view. Freeing a job or a view revokes its original, so no copy
outlives what it names (§ Lifetimes).

---

## The launch

`LAUNCH_VIEW` carries the child's launcher handle, made by `CREATE_FROM_APP` and not started, the
session paths of the entries to grant, and the child's working directory, if any. The view service,
in order:

1. **Checks the child.** The launcher handle must carry the Send and Grant rights, since the
   view service moves a cap through it to observe the child, and a handle without them is refused
   `NOT_ADMITTED`. On the installer, procmgr confirms that the launcher handle names a
   child its `CREATE_FROM_APP` made in the leader's tree that has not started: an `INSTALL_VIEW`
   open that stages nothing, then its abort. Any other cap, and a child whose view an install holds
   or committed, is refused `NOT_ADMITTED`, so every later call on the handle reaches procmgr,
   and none waits on a server the caller chose.
2. **Reads the identity.** procmgr's `QUERY_IDENTITY` names the app and the entry the child was
   created from, by root pin, seal hash and identifier, and its interpreter for an interpreted
   entry. A set row of the session must map each, so the child is an app of the view; a child
   procmgr recorded no identity for is refused `NOT_ADMITTED`.
3. **Reads the manifest.** The app's `manifest` is read through procmgr's `READ_APP_FILE` under
   the recorded pin and seal hash, so its bytes are those the verified seal commits, then decoded
   and checked against the app's seal, read from its store, whose hash must be the set row's
   (`app_manifest::agree`). A seal that does not match, or a manifest that does not read, decode
   or agree, or that states no such entry, is refused `MANIFEST_REFUSED` and logged. An entry
   whose `callers` is `leader` is launched only on a badge carrying `JOB_RIGHT_LEADER`.
4. **Composes the grant** (§ The grant), and holds the app's groups when its entry declares
   `storage` (§ The launch view's tree).
5. **Walks the working directory** a launch names in the child's composed view, from its root: a
   path the view does not hold is refused `CWD_ABSENT`. The path is session-shaped, absolute and of
   plain components; one holding an empty, `.` or `..` component is refused `INVALID_ARGUMENT`,
   and one under `/self`, which names another tree in each process, `CWD_REFUSED`, both before
   anything else is read. A launch that names none gives the child none.
6. **Installs the view** through the view installer sessiond handed over with `ADOPT_LEADER`
   (`INSTALL_VIEW`): the launch view's root, the tree of the child's own app as its bundle, the
   working directory, and its job badge as `viewd.job`. Before the commit it observes the child
   (`OBSERVE`), so no committed view goes unfreed. A refused round or observer aborts the install,
   frees the view and answers `INSTALL_REFUSED`.

The launcher then starts the child, which runs in its launch view alone.

---

## Same-app children

A process starts a program of its own app's seal as a same-app child (`CREATE_APP_OWN_PROGRAM`),
which runs under its creator's view: `INHERIT_VIEW` on the creator's `viewd.job` installs the
badge's launch view on it. The view service checks the child as a launch does (§ The launch,
step 1), and admits it only when procmgr's record of it (`QUERY_IDENTITY`) is flagged
`IDENTITY_OWN_PROGRAM` and names, through a set row of the session, the view's own app; any other
child is refused `NOT_INHERITABLE`. One predicate over that record decides it, the place an
unsealed agent's admission joins ([#2158](https://github.com/kottlerg/seraph/issues/2158)). The
leader's badge names the session view, and is refused `NOT_INHERITABLE` too: a leader runs a
program of its own app as a job, which gets a launch view.

Nothing is composed: no manifest is read, and the child holds what the view holds. The working
directory, when the request names one, is walked in the view as a launch's is (§ The launch,
step 5), and the view is installed as a launch installs it (step 6), with a job badge naming the
same view, so the child may launch, and start same-app children of its own, from it.

---

## The grant

A path the launch names is one of three kinds. `/` or a root entry of § Jobs and badges' list is
granted when, checked in this order:

- it names an entry a launch grants, or the launch is refused `INVALID_ARGUMENT`;
- the launcher's view holds it, or `NOT_IN_VIEW`;
- an ask of the launched entry covers it, or `NOT_ASKED`: an entry's own ask (`files`,
  `commands`, `home` for `/settings/common`, `temp`, `runtime`) read-write, `namespace`
  every entry read-write, `namespace:read` every entry read-only;
- the job's ceiling holds it, or `BEYOND_CEILING`.

Each entry is granted at the narrowest of the launcher's access, the ask's and the ceiling's, and
`/` grants every entry the launcher holds within the ceiling. Until the session's default rules
exist ([#2155](https://github.com/kottlerg/seraph/issues/2155)), every named ask within the
ceiling is granted: no rule withholds one and none is referred. `/tmp` is held when `/temp` is
granted and the entry's `compat` declares `tmp`. A launch view holds no `/scratch`.

`/apps/<identifier>` passes that app's tree down the job, read-only, whatever the ceiling, when the
launcher's view holds it, or the launch is refused `NOT_IN_VIEW`: the child's `/apps` then lists
it beside its own apps. The view service serves its own node for it; it never takes a node from the
caller, so a tree passes only as the session's verified one.

`/settings/<identifier>` and `/containers/<identifier>` name an app's own storage, which no grant
gives: the launched entry holds its own by declaring it (§ The launch view's tree). A path of it is
accepted only as the child's own that its entry declares, and is otherwise refused `NOT_DECLARED`,
another app's storage and a declaration the manifest does not make alike.

---

## The launch view's tree

A launch view is served on the namespace endpoint beside the session view, from the same records:
its nodes are those of the session view at the same paths, under the view's serial
([view.md](view.md) § The tree).

- **Only what is granted.** Its root lists, in the session view's order, `apps` and each entry
  granted or declared, then `tmp`, then `self`. An entry it does not hold is absent: not listed, and
  a lookup of it answers `NotFound`.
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
- **`/tmp`.** It is `/temp` at a second name.

The declarations hold only in a session with owner storage; a session without it holds no
`/settings`, `/containers` or `/groups` in any view.

A node cap of a freed view names nothing: its serial is never reused in a session, and a lookup on
it answers `NotFound`.

---

## Lifetimes

procmgr posts the end of each launched process, and of each job, to one event queue, which a
thread of the view service drains. Each observer's posts carry its view's serial, and an end for a
serial no live view holds frees nothing, as the end the observer of a launch refused after its
bind posts: a serial is never reused.

- the first process of a job is observed through its job, as procmgr binds an observer on a handle
  that names a job's first process to the job, so its view lives until the job ends;
- any other launched process is observed itself, and so is a same-app child, through its own job
  when it is a job's first process; a same-app child's observer is tagged as one
  (`viewd_compose::launch::correlator`), so every end posted to it, its job's included, is that
  child's end alone, and only the observer of a view's own first process frees a job;
- a view counts the processes it is installed on (`viewd_compose::launch::Lifetime`): a view other
  than a job's first process's is freed by the end of its last, so it outlives its launcher while
  a same-app child runs under it. A same-app child whose install failed before its observer could
  be bound (procmgr refused `OBSERVE`, or the call was never made) leaves the count at once; one
  whose `OBSERVE` call failed counts as observed, since procmgr may have bound it, and holds its
  place until its end or its view's job's end;
- a job's end frees the job and every view in it.

Each freed job's and view's badge original is revoked, then deleted. The jobs and views sit under
one lock, held for a lookup or a change and never across a call.

---

## Bounds

| Bound | Value | Past it |
|---|---|---|
| `JOBS_MAX` | 16 jobs held at once | `JOB_BADGE` refused `LIMIT` |
| `LAUNCH_VIEWS_MAX` | 64 launch views held at once | `LAUNCH_VIEW` refused `LIMIT` |
| `PROCESSES_MAX` | 96 processes observed at once, each launched or same-app child under a launch view | `LAUNCH_VIEW` and `INHERIT_VIEW` refused `LIMIT` |
| `GROUPS_HELD_MAX` | 256 groups in the session's table, never freed ([view.md](view.md) § The tree) | `LAUNCH_VIEW` and `ADOPT_LEADER` refused `LIMIT` |
| Serials | 2^24 - 1 jobs and launch views each per session | refused `LIMIT` |
| Event queue | 256 entries | a post the full queue refuses is dropped |

A job whose first process was never launched is never observed, and holds its place until the
session ends. The event queue holds twice the ends of the processes observed and the jobs held,
but procmgr posts each observed process's stops and continues to it too, which no bound holds: a
queue they fill drops the end posted next. A view whose process's end is dropped then holds its
place until its job ends, and a job whose end is dropped holds its place, with its views, until the
session ends ([docs/threat-model.md](../../../docs/threat-model.md) § Sessions and Apps, Gaps).

---

## Summarized By

[services/viewd/README.md](../README.md), [viewd IPC Interface](ipc-interface.md)
