# usertest

Programs-surface test orchestrator. Checks the per-program tester binaries of its app under
`/self/bundle/testers/` against the testers its plan file names, launches each, and reports a
pass/fail verdict from the child's exit status, per the harness model in
[docs/testing.md](../../docs/testing.md).

usertest is the hidden entry `usertest` (executable `bin/usertest`) of the app
`test.seraph.usertest` in the programs layer's test set
(`/system/tests/apps/programs/usertest.set`), and leads the test profile's session as an app
(`leader = app test.seraph.usertest usertest` in
`rootfs/system/config/sessiond/usertest/usertest.profile`), which sessiond starts at boot in the
usertest image (`cargo xtask mkdisk --usertest`). Its view holds no `/system` and no `/programs`;
`/self/bundle` is its app's tree. It reads its plan file, the app's data file `usertest.conf`, at
`/self/bundle/usertest.conf` (source `rootfs/system/tests/usertest.conf`, installed at
`/system/tests/usertest.conf`, from which the pack copies it into the app), prints its marker and
exits; sessiond, on the profile's `on_exit = shutdown`, then powers the system off with its own
`pwrmgr.shutdown` seed, which usertest never holds.

Each tester runs with its stdout and stderr piped. `usertest` forwards every line of both to the
boot log as `[<tester>:out]` or `[<tester>:err]`, and drains the two streams at once, each on a
thread of its own, so a tester may write any amount to either while the other is open. It waits
for the tester's exit status and the end of both streams within the run's bound (§ Testers).

---

## Testers

The plan file's key `TESTERS` names the testers the image holds, entries joined by `;`
(`rootfs/system/tests/usertest.conf`); a new tester is added to it. The list is written
by hand rather than derived from the build, so a build or a staging that drops or renames a tester
fails the run instead of shrinking it. Before any tester starts, `usertest` compares the files under
`/self/bundle/testers` with the list: each tester named and absent, and each present and unnamed,
is a FAIL line of its own (`<tester>: FAIL, not in /self/bundle/testers`,
`<tester>: FAIL, not named in TESTERS`), and an unnamed one is not run. An empty or missing list
and a tester named twice fail the run before any tester starts.

Each installed tester `/system/tests/programs/<name>` is a hidden entry `<name>` of
`test.seraph.usertest`, which only the leader may launch, with the executable `testers/<name>`.
usertest launches it with `Command::job_badge` on a job of its own whose ceiling is `/` (`JOB_BADGE`
on its `viewd.resolver`), by the path `/apps/test.seraph.usertest/testers/<name>`, and deletes the
badge after the run. The tester's entry asks `commands`, through which it launches its subject,
and what its subject's entry asks, so the rules folded along the job pass the subject its grant;
the test profile's image grants (`rootfs/system/config/sessiond/usertest/usertest.grants`) grant
each tester entry exactly its consent asks. The runner's tester, `run`, creates agents as the runner
does, so its entry also carries `runs-unsealed`, and declares `storage`, so its agent is shown to
hold its creator's container ([apps/run/README.md](../run/README.md) § Tester); the test profile
sets `unsealed = yes` for it, for the shell's tester's agent, and for the agent cases of § Spawns.

The key `TESTER_BOUND_MS` bounds each tester's run, from its spawn to its exit and the end of both
its output streams. A tester still running at the bound is killed and reported as
`<tester>: FAIL, no exit within <ms> ms`, and the testers after it run. A tester that exits while a
process it started holds its output open fails at the bound too, with nothing to kill. After a kill,
the run waits five seconds more for the tester's end and its streams' close, and goes on without
them, the reason naming what stayed open. The bound detects a hung tester and does not judge a
tester's speed, so it is sized from the time the CI cells' budgets leave a hang, not from a tester's
pass. It is 20000 ms: six times the slowest tester's pass on a loaded host (cp, 3.3 s on riscv64
debug at a host load of about 10). A missing, zero or non-numeric bound fails the run before any
tester starts.

The key `TESTER_RUN_BOUND_MS` bounds the whole run of the testers, from the first tester's
spawn. Each tester's bound is the lesser of `TESTER_BOUND_MS` and the time the whole run has left,
and a tester not started when the whole run's bound passes is a FAIL line of its own
(`<tester>: FAIL, not started: the run's bound of <ms> ms passed`). So hung testers hold a boot at
most the whole run's bound and one drain, however many testers the image holds. It is 75000 ms:
three times the whole run of 21 testers on a loaded host (24.4 s on riscv64 debug, the slowest
canonical cell, at a host load of about 10), which the 22nd, the runner's tester, lengthens by one
agent's run, so a passing run does not reach it. With the drain the
testers hold a boot at most 80 s, below the 100 s added bound the CI cells' budgets are derived with
([docs/build-system.md](../../docs/build-system.md) § Continuous Integration), so every FAIL line
reaches the log before the cell's budget ends the boot; a change to either bound or the drain that
takes it past 100 s re-derives those budgets. A missing, zero or non-numeric whole-run bound fails
the run before any tester starts.

---

## Named capabilities

usertest, an app leader, receives no named capability for its testers and holds no
`pwrmgr.shutdown`. The test profile's `seeds` key names the capabilities the session's view service
grants to launches. A tester receives the named capabilities its entry asks for that the image
grants grant it, and finds each by name with `std::os::seraph::bootstrap_cap`
([docs/testing.md](../../docs/testing.md) § Per-program tester protocol). The hello tester's entry
asks `pwrmgr.deny`, which the tester checks pwrmgr refuses
([apps/hello/README.md](../hello/README.md) § Tester). The log tester's entry asks `logd.read`
and `logd.control`, which `/commands/log` launched in its job receives by the same grant
([apps/log/README.md](../log/README.md) § Tester). The entries of the command-line testers ask
none, and those testers fail when they hold `pwrmgr.deny`, `logd.read` or `logd.control`. Every
tester holds the floor's `timed`, which every launch's install carries
([services/viewd/docs/launch.md](../../services/viewd/docs/launch.md) § Named capabilities).

---

## Session view

Before its testers, usertest checks the session view it leads. `/apps` lists exactly the apps the
plan file's key `APPS` names, the apps of the test profile's sets (`/system/config/apps.set` and the
programs layer's test set `/system/tests/apps/programs/usertest.set`), `/settings` lists `common`
and one entry per app, and a file is created, renamed, read and removed in `/files/usertest-view`,
which crosses into the owner's storage. The session's in-memory trees are checked too
([services/viewd/docs/tmpfs.md](../../services/viewd/docs/tmpfs.md)): a file made in `/temp` is
absent from `/scratch` and one made in `/scratch` from `/temp`; `/temp` holds no `runtime`, and a
file made in `/runtime` is absent from `/temp`; a socket bound in `/runtime` takes a connection by
its path, answers a call on the binder's receive cap with the connection's nonzero badge, and once
removed leaves neither cap in its slot, revoked; the calls on a socket whose binder has deleted its
receive cap, one that waits and later ones, return `NoReceiver`; and a FIFO made in `/runtime`
carries bytes and a doorbell from its write end to its read end, and finds a new pipe at the open
after an end closed it. std reads the socket and the FIFO, by path and in `/runtime`'s listing, as
neither a file nor a directory. A bind and a FIFO through a cap on `/runtime` whose rights leave the
new node's cap none are refused `PERMISSION_DENIED` and make nothing; a create that carries a
capability it does not take makes its file and leaves the view service no copy of it; an `FS_READ`
of `/runtime` itself is refused `INVALID_BADGE`; and `NS_LOOKUP` of a directory in `/runtime` that
holds a file gives it the size hint 0. Each file the key `APP_FILES` names is read under `/apps`
([services/viewd/docs/apps.md](../../services/viewd/docs/apps.md)): a file named with its length and
seed is read whole, through page reads (`FS_READ_MEMORY`) and through inline reads, and across each
of its blocks' bounds in one `FS_READ`, and found to hold the pattern the pack writes with that
seed, its directory lists it, and the file and its directory refuse every change; a file marked
`refused`, the one a broken copy of the library app breaks or whose tree file it breaks, is found
refused at its open; a file marked `block-refused:<n>`, the one the changed copy changes a block of,
opens and serves its block 0, and its block n is found refused at its read, since each block is
checked alone when it is read; a file marked `absent`, one in a copy's store directory that its seal
does not name, is not found. The view holds no `/system` and no `/programs`, and `/self/bundle` and
`/apps/test.seraph.usertest` list the same, the plan file reading the same through both. The
command-line testers make their fixture directories in their job's `/scratch`.

---

## Session floor

Beside the session view, usertest checks the memory floor it holds as a session's leader
([abi/process-abi/README.md](../../abi/process-abi/README.md)): memmgr's request gate
refuses it the full pool status, `QUERY_POOL_STATUS`, for the right its badge lacks, and memmgr
answers the coarse one, `QUERY_PRESSURE`, with a level and two flags
([services/memmgr/docs/ipc-interface.md](../../services/memmgr/docs/ipc-interface.md) § Label 40).
The verdict is logged as `floor memmgr: PASS` or `floor memmgr: FAIL, <reason>`. It checks too that
it holds `timed`'s endpoint by name (`process_abi::TIMED_NAME`), as a session's leader does,
and that the wall clock reads past the Unix epoch, logged as `floor clock`, and that it holds no
service registry, `ProcessInfo.service_registry_cap` being 0 and a registry lookup of `timed`
finding nothing, so the clock came by name, logged as `floor registry`.

That its session's lines carry the session's origin is the log tester's check, since the tester
holds `logd.read` and usertest none ([apps/log/README.md](../log/README.md) § Tester).

---

## Launch views

After the session view, usertest launches the programs set's launch apps (`test.seraph.asks.*` and
`test.seraph.declares.*`, `xtask/src/apps/test_sets.rs` `REQUESTERS`) through the view service
([services/viewd/docs/ipc-interface.md](../../services/viewd/docs/ipc-interface.md) §
`LAUNCH_VIEW`), and checks what each child's view holds. usertest holds the session leader's
`viewd.resolver`. Each launch starts a job of its own (`JOB_BADGE`) whose ceiling is the root
entries the launch grants, resolves the app's entry (`RESOLVE_APP`), creates it through procmgr
(`CREATE_FROM_APP`) with the checks of `program-modes view`
([services/fixtures/program-modes/README.md](../../services/fixtures/program-modes/README.md) §
view) as its arguments, has the view service install the child's launch view on the job badge
(`LAUNCH_VIEW`, a copy of the launcher handle with Send moved by the call), starts the child, and
finds it exits 0. Every child's `/` lists `scratch`, its job's own tree, then `self` last; the lists
below name the entries before them. The test profile's image grants
(`rootfs/system/config/sessiond/usertest/usertest.grants`) grant the asks the default rules leave to
consent of `test.seraph.asks.files`, `namespace-read`, `home` and `volume`, and of
`test.seraph.nested` and `test.seraph.nested.files`, so their launches are granted, not referred;
`temp`, `commands` and `runtime` are granted by the defaults, which no grant names
([services/viewd/docs/launch.md](../../services/viewd/docs/launch.md) § The rules). They grant
`test.seraph.asks.capability` the test seeds it asks, `pwrmgr.deny` and `pwrmgr.shutdown`, of which
the test profile's `seeds` hands the session's view `pwrmgr.deny` alone
([services/viewd/docs/launch.md](../../services/viewd/docs/launch.md) § Named capabilities). The
launches, in order:

- `test.seraph.asks.none`, no path: the child's `/` lists `apps` and `self`, `/apps` lists only its
  own app, `/self` lists `bundle`, the same directory as `/apps/test.seraph.asks.none`, and
  `/files`, `/tmp`, `/settings`, `/containers` and `/groups` are absent. A second child of the same
  entry launched on the same job badge after the first launch is refused `JOB_LAUNCHED`: a job badge
  starts one job. The child's identity (`QUERY_IDENTITY` on its launcher handle,
  [services/procmgr/docs/ipc-interface.md](../../services/procmgr/docs/ipc-interface.md) § Label 40:
  `QUERY_IDENTITY`) names its app and the system scope with a nonempty label, since the build root
  seals the programs set. The child holds `timed` by name with the wall clock reading past the Unix
  epoch (`clock:timed`), as does the same-app child it spawns, which holds no service registry
  (`unregistered:timed`).
- `test.seraph.asks.files`, `/files`: `/` lists `apps` and `files`, and `/files` takes a file.
- `test.seraph.asks.namespace-read`, `/files` and `/temp`: `/` lists `apps`, `files` and `temp`, and
  both are read-only.
- `test.seraph.asks.temp`, `/temp`, in the working directory `/temp`: `/` lists `apps` and `temp`,
  `/temp` takes a file, `/tmp` is absent, and a file made in `/temp` reads back at its name alone.
- `test.seraph.asks.temp-tmp`, `/temp`: `/` lists `apps`, `temp` and `tmp`, and `/tmp` and `/temp`
  take a file.
- `test.seraph.asks.tmp-only`, no path: `/` lists `apps` and `/tmp` is absent.
- `test.seraph.asks.home`, `/settings/common`: `/` lists `apps` and `settings`, `/settings` lists
  `common` alone, which takes a file, and `/commands` and `/runtime` are absent.
- `test.seraph.asks.commands`, which asks `commands` and `runtime`, `/commands` and `/runtime`: `/`
  lists `apps`, `commands` and `runtime`, `/commands` takes no file, `/runtime` takes one, and
  `/settings` is absent.
- `test.seraph.asks.none`, `/apps/test.seraph.asks.files`, a tree passed down the job: `/apps` lists
  its own app and the passed one, read-only.
- `test.seraph.asks.none` in the working directory `/apps/test.seraph.asks.none`, a `/self/bundle`
  named by its session path: each name that tree lists is reached from the working directory.
- `test.seraph.asks.capability`, no path: the child holds `pwrmgr.deny` in its granted table and no
  `pwrmgr.shutdown`, which the session's view does not hold.
- `test.seraph.asks.ungranted`, which asks `pwrmgr.deny` and which no grant names, no path: the
  child holds no `pwrmgr.deny`, an ask the default rules leave to consent, which the launch neither
  grants nor refers, and holds `timed` by name with the wall clock reading past the Unix epoch
  (`clock:timed`) and no service registry (`unregistered:timed`).
- `test.seraph.declares.storage`, which declares `storage` and `settings` and whose app names the
  group `test.seraph.declares.shared`, naming its own `/settings/<id>` and `/containers/<id>`:
  `/` lists `apps`, `settings`, `containers`, `groups` and `self`; `/self` lists `bundle`,
  `settings`, `state` and `cache`, each the same directory as its session path; `/settings`,
  `/containers` and `/groups` list only its own; `/self/state` and the group take a file; and
  `/settings/common` and `/files` are absent.
- `test.seraph.declares.settings`, which declares `settings` alone, no path: `/` lists `apps`,
  `settings` and `self`, `/self` lists `bundle` and `settings`, `/self/settings` takes a file, and
  `/containers` and `/groups` are absent.
- `test.seraph.broken`, no path, whose bundle holds `share/block`, a file with a block changed, and
  `share/short`, a file a byte short, and in whose store directory `share/unnamed` lies, which its
  seal does not name: `/self` lists `bundle`, reading `/self/bundle/share/block` and
  `/self/bundle/share/short` fails, the view service answering `IO_ERROR` for the block that does
  not check and for the file that is not as long as its line
  ([services/viewd/docs/apps.md](../../services/viewd/docs/apps.md) § Block checks), and
  `/self/bundle/share/unnamed` is absent.

Then the rules. `test.seraph.asks.beyond` asks `files` and `home`, and the test profile's image
grants grant it `files` alone: launched with its own asks (`LAUNCH_ASKS`), naming no path, in a job
whose ceiling is `/files` and `/settings/common`, it is not referred, its `/` lists `apps` and
`files`, `/files` takes a file and `/settings` is absent, and logd's history, which usertest reads
by running `/commands/log --sender viewd -n 64` on a job of its own and searching its stdout within
`LOG_WAIT` since it holds no `logd.read`, holds the view service's line that its `home` ask is
withheld beyond its image grant, and held none before the launch. The refusals below launch the same
app and log the same line, so the rules come first. `test.seraph.asks.consent` asks `files`, which
no grant names: launched with its own asks in a job whose ceiling is `/files`, the launch answers
`PENDING` with a ticket though the ceiling holds `/files`, `REFERRAL_NEXT` reads it with `/files`
read-write, the app's identifier and its entry, the leader refuses it and `TICKET` answers
`REFERRAL_REFUSED`; launched again naming no path, its `/` lists `apps` alone and `/files` is
absent.

Then the refusals, which share one job whose ceiling is `/temp`, and each created child is destroyed
unstarted. `LAUNCH_VIEW` of `test.seraph.asks.none` with `/files` is refused `NOT_ASKED`, since the
caller's view, then the entry's asks, are checked before the ceiling; of `test.seraph.asks.temp`
with `/nowhere`, `INVALID_ARGUMENT`; of `test.seraph.declares.storage` with
`/settings/test.seraph.declares.settings`, another app's settings, and of
`test.seraph.declares.settings` with its own `/containers/<id>`, which it does not declare,
`NOT_DECLARED`; of `test.seraph.asks.none` with `/apps/test.seraph.absent`, a tree the caller's view
does not hold, `NOT_IN_VIEW`; of `test.seraph.asks.temp` with `/temp` in the working directory
`/files`, which its view does not hold, `CWD_ABSENT`, and in `/temp/../files`, `INVALID_ARGUMENT`;
of `test.seraph.asks.beyond` with `/settings/common`, whose `home` ask its image grant withholds,
`NOT_ASKED`; of `test.seraph.asks.none` in `/self/bundle`, and in `/scratch` and `/scratch/d` on the
leader's badge, whose `/scratch` is not the job's, `CWD_REFUSED`; of `test.seraph.disagrees`, whose
manifest disagrees with the seal's entry table, `MANIFEST_REFUSED`; of an endpoint usertest made and
never answers, in place of a launcher handle, `NOT_ADMITTED` within 5 s, under the 10 s the view
service's call on it would wait; of `test.seraph.asks.none` on a launcher handle narrowed to every
right but `LAUNCHER_RIGHT_NARROW`, `NOT_ADMITTED`. A `JOB_BADGE` of `/nowhere` is refused
`INVALID_ARGUMENT` and mints no badge. A session with no `viewd.resolver` fails the one case
`launch: no viewd.resolver`.

Then a launcher that revokes the handle it sent. 98 launches of `test.seraph.asks.none`, each the
first of a job of its own, go to the view service from a second thread, and all but the first two
have the copy of the launcher handle revoked while they are served: later into the launch when the
revoke before failed its launch, and earlier when it did not, so that the revokes gather about the
install at the launch's end. Each child whose launch failed is launched again on a handle nothing
revokes and answers `SUCCESS`: an install a revoke left open would refuse it `NOT_ADMITTED`, and
count against `INSTALLS_OPEN_MAX` while the child lives.

The referrals share a second job whose ceiling is `/temp`; usertest, the leader, answers them on its
resolver, and each child it creates is destroyed unstarted at the end. It hands over its signal
(`REFERRAL_WATCH`), then launches `test.seraph.asks.files` with `/files`, beyond the ceiling: the
launch answers `PENDING` with a ticket, the leader's signal is sent, `REFERRAL_NEXT` reads the
ticket with `/files` read-write, the app's identifier and its entry, and `TICKET` with the
launcher's signal answers `PENDING`. The leader refuses it: the launcher's signal is sent, `TICKET`
answers `REFERRAL_REFUSED`, then `NOT_FOUND`, and a second refusal `NOT_FOUND`. Then it queues four
such launches, the job's quota, the first read pending with the launcher's signal: a fifth is
refused `REFERRALS_FULL`, and a `TICKET` of the first on another job's badge `NOT_FOUND`. Left
unanswered, the first answers `REFERRAL_TIMED_OUT` once usertest has waited `REFERRAL_TIMEOUT_MS` on
its signal, which that read sends.

Before the referrals, the leader sends on its resolver three requests, each carrying a copy of a new
Notification that the view service does not keep: `REFERRAL_NEXT`, whose verb takes no cap, is
refused `INVALID_ARGUMENT`; `RESOLVE_COMMAND`, whose row takes none, is refused by the gate
(`REQUEST_REFUSED`); and `REFERRAL_WATCH` with a signal that also carries the wait right is refused
`INVALID_ARGUMENT`. After each, the Notification's own cap is its sole reference
(`CAP_INFO_SOLE_REFERENCE`): the view service deleted the copy.

Then the volumes ([services/viewd/docs/view.md](../../services/viewd/docs/view.md) § Volumes).
usertest mints a volume placer on its resolver (`VOLUME_PLACER`) and makes `/temp/usertest-volume`
with the file `placed` in it, whose node cap is the root it places. `ADD_VOLUME` of that root is
refused `INVALID_ARGUMENT` with an empty name, `.`, `..` and `media/card`, and with a
Notification for a root; `VOLUME_PLACER` and `REFERRALS` sent on the placer are refused by the gate
as of the wrong kind. `ADD_VOLUME` of `media` succeeds: the session view's `/volumes` lists
`media`, and `/volumes/media/placed` reads back; a second `ADD_VOLUME` of `media` is refused
`ALREADY_PLACED`. Then the launches:

- `test.seraph.asks.volume`, which asks `volume:media` and `volume:wedged`, `/volumes/media`
  within a ceiling of it: `/` lists `apps`, `volumes`, `scratch` and `self`, `/volumes` lists
  `media` alone, which lists `placed` and takes a file.
- `test.seraph.asks.none`, no path: `/` lists `apps`, `scratch` and `self`, and a lookup of
  `/volumes` and of `/volumes/media` answers not found (`program-modes view`'s `notfound` check).
- `test.seraph.asks.namespace-read`, `/` within a ceiling of `/`: `/volumes` lists `media`,
  read-only.

On a job whose ceiling is `/temp`, `LAUNCH_VIEW` of `test.seraph.asks.volume` with
`/volumes/absent`, a volume the session has not placed, is refused `NOT_IN_VIEW`, and of
`test.seraph.asks.none` with `/volumes/media`, `NOT_ASKED`; of `test.seraph.asks.volume` with
`/volumes/media`, beyond the ceiling, it answers `PENDING`, and `REFERRAL_NEXT` reads the ticket
with the volume's bit read-write, index 0 as the session's first volume, which the leader refuses.

`apps: one client's opens refuse no other's` holds 300 opens of the program of
`test.seraph.asks.none` in its app tree while a child of that app, in a job of its own, reads the
program whole and opens it 200 times (`opens:200`), ending by the exit syscall with them open, as a
killed client does. The first and the last of the 300 then read the whole program.

`volume: a wedged server holds only its job's forwards` places an endpoint of usertest's own as the
volume `wedged`, whose receiver threads each take one forwarded call and hold it unanswered. A job
of ceiling `/volumes/wedged` starts a child of `test.seraph.asks.volume` with that path, running
`program-modes app`'s `wedged`, which has two calls on the volume in flight: a walk of
`/volumes/wedged/a`, and a `LAUNCH_VIEW` of an entry of `test.seraph.nested` (which any caller may
launch, and which asks `volume:wedged`) naming `/volumes/wedged` with the working directory
`/volumes/wedged/b`. usertest answers the child's call once two receivers hold a call (within 3 s).
The child's further walk of the volume, `/volumes/wedged/c` under a call deadline of 1 s, fails
`ResourceBusy`, std having sent it again until then, and its further such `LAUNCH_VIEW` is answered
`CWD_BUSY`, each within 5 s; its walk of `/volumes/wedged/d` with no deadline, sent again until a
receiver answers, is then taken by a fourth receiver and finds nothing; and its
`std::process::Command` spawn of its own program in `/apps/test.seraph.asks.volume`, refused
`CWD_BUSY` while the job's walk is held and sent again by std, starts once the receivers answer and
exits 0. While the forwards are still held, the leader walks `/temp` within 5 s and runs
`launch: a nested launch` below in a job of its own, whose child's `LAUNCH_VIEW` a jobs thread
serves beside the one the wedged walk holds. A child of `test.seraph.asks.volume`, the first process
of a third job granted `/volumes/wedged`, then walks `/volumes/wedged/z`, which the third receiver
holds, so the launch views' three forwards are all held, and the leader's `LAUNCH_VIEW` of a child
of `test.seraph.asks.files` with `/files` its working directory answers `SUCCESS` within 5 s: the
walk to it is the view service's own. Every check ends within the view service's 10 s wait on the
first held forward, or the case fails. Then the receivers answer the held calls `NotFound`, the
child finds its first walk not found and its first launch `CWD_ABSENT`, and it and the third job's
child exit 0. The case reports the leader's three checks as lines of their own. A second first
process, of a job of its own granted the volume and running `wedged-walks`, then holds that job's
two forwards with walks of `/volumes/wedged/a` and `/volumes/wedged/b` on two receivers, no launch's
walk among them: its `LAUNCH_VIEW` with the working directory `/volumes/wedged/c` is answered
`CWD_BUSY` within 5 s, both walks then finding nothing
(`volume wedged: a launch beside two held walks is answered CWD_BUSY`). Last, the same endpoint's
server answers each call 4 s after it received it, with a directory one component further: the
leader's `LAUNCH_VIEW` of a child of `test.seraph.asks.volume` with the working directory
`/volumes/wedged/a/b/c`, three such calls, is refused `IO_ERROR`, the walk having ended at the view
service's 10 s bound, which holds for the walk as a whole
(`volume slow: a launch's walk ends within one bound, whatever its calls`).

`launch: the cost of a LAUNCH_VIEW` times 8 `LAUNCH_VIEW`s of the leader's, each of a child of
`test.seraph.asks.none` created for it as the first process of a job of its own and destroyed
unstarted, and logs their median and their longest, the figure `docs/limits.md` takes for the cost
of a launch.

The nested cases (`src/inherit.rs`) have a launch view's own process create children and ask the
view service for their views, through the job badge in its granted table (`program-modes app`'s
`inherit`, `inherit-refused` and `launch`,
[services/fixtures/program-modes/README.md](../../services/fixtures/program-modes/README.md)
§ app). usertest creates each launcher with a creator endpoint it serves, receives the child's
calls with a bound of 30 s, and answers each call for store directories with the directories of
the apps the case names, each from its own `RESOLVE_APP`. Each case has a job of its own:

- `inherit refused: the leader's badge`: `INHERIT_VIEW` on the leader's badge, with a copy of the
  badge as the launcher, is refused `NOT_INHERITABLE`.
- `inherit: a launch view outlives its launcher`: a child of `test.seraph.asks.files`, launched on
  a job whose ceiling is `/files`, creates its own program `bin/files`, has the view service
  install its own view for it (`INHERIT_VIEW`), and passes its launcher handle up without starting
  it. Once the launcher has exited 0, the grandchild starts through that handle and exits 0, its
  view holding `/files` and the app's bundle; usertest destroys the launcher only then, since the
  launcher is its job's first process, so its handle names the job while the grandchild lives and
  a destroy on it destroys every member. Within 10 s the job has ended: `LAUNCH_VIEW` on the
  leader's badge, answered `JOB_LAUNCHED` while the job lived, fails on the revoked badge (or is
  answered `STALE_JOB`).
- `inherit refused: another app's child`: a child of `test.seraph.asks.none` creates the entry of
  `test.seraph.asks.files`, and `INHERIT_VIEW` of it is refused `NOT_INHERITABLE`.
- `launch refused: a callers = leader entry on a job badge`: the same child launches that entry
  (`LAUNCH_VIEW`) on its job badge, and is refused `LEADER_ONLY`.
- `launch: a nested launch`: a child of `test.seraph.asks.files`, launched with `/files`, creates
  the entry of `test.seraph.nested`, which any caller may launch, launches it on its job badge,
  and the grandchild's `/` lists `apps`, `scratch` and `self`, with `/files` absent.
- `scratch: a job's processes share its /scratch`: a child of `test.seraph.asks.none`, launched with
  no path, runs `program-modes app`'s `scratch`, naming `test.seraph.nested`'s entry. It writes
  `/scratch/shared` and `/scratch/d/keep` in its job's own `/scratch`, binds the socket `sock`
  there, and launches a child of `test.seraph.nested` running `scratch-member` on its job badge with
  the working directory `/scratch/d`, which the view service accepts on a launch view's badge. It
  passes usertest a cap on `/scratch/d` in a call, which usertest holds while that process waits on
  it: a lookup of `keep` in it succeeds, usertest makes three FIFOs there, maps the ring of each and
  removes it, and a child of `test.seraph.asks.none` launched in a job of its own sees `/scratch`
  empty and writable. Then the child starts, reads `/scratch/shared`, writes and removes `here` in
  its working directory, finds `viewd.job` in its granted table, and calls the socket. Once the job
  has ended, within 10 s a lookup of `keep` in the kept cap answers not found: the job's tree ended
  with the job. The three rings still read as they did, and once usertest unmaps them, within 10 s
  the node the jobs are charged to holds three pages fewer.

---

## Spawns

After the launch views, usertest launches test apps as § Launch views does, each on a job of its own
(`src/spawn.rs`), whose child checks its own compatibility variables and spawns through
`std::process::Command` with `program-modes view`'s `env`, `exe`, `reads`, `pwd` and `spawn` checks
([services/fixtures/program-modes/README.md](../../services/fixtures/program-modes/README.md) §
view), each grandchild running checks of its own
([runtime/ruststd/README.md](../../runtime/ruststd/README.md) § Spawning, § Compatibility
variables). `test.seraph.nested.files` is the programs set's app any caller may launch that asks
`files`. Before them usertest copies the runner's tester's executable, `/self/bundle/testers/run`,
to `/temp/usertest-agent`, the file of the agent cases, and it removes the copy after the last. The
cases, in order:

- `test.seraph.asks.none`, no path: a first read of its environment under a call deadline that has
  passed holds no `PATH`, and the next read holds it at `/commands`. It reads its own executable at
  `/apps/test.seraph.asks.none/bin/none` and at `/self/bundle/bin/none`, its `current_exe` is
  `/apps/test.seraph.asks.none/bin/none`, `PATH` is `/commands` and `TMPDIR` `/scratch`, with no
  container `HOME`, `XDG_DATA_HOME` and `XDG_CACHE_HOME` are `/scratch` and `XDG_CONFIG_HOME`
  `/scratch/config`, and `XDG_RUNTIME_DIR` and the four build-path variables are unset. It spawns
  its own program `/self/bundle/bin/none` in the working directory `/self/bundle`, and the
  grandchild, under the same view, starts at `/apps/test.seraph.asks.none`; a spawn of it in
  `/files`, which the view does not hold, fails `NotFound` and starts nothing. A last spawn of it
  runs the `descriptor` check: the grandchild, numbered by its spawner, spawns its own program twice
  with descriptor 3 naming that program's file, and each child reports the number `Child::id` names,
  the grandchild's as its parent's, and the length and hash of the bytes it read at `/dev/fd/3`, on
  `/dev/stdout` ([runtime/ruststd/README.md](../../runtime/ruststd/README.md) § Process numbers, §
  Descriptors).
- `test.seraph.asks.files`, `/files` and `/apps/test.seraph.nested.files`: `HOME` is `/files`, and
  the build-path variables name the passed tree (`/apps/test.seraph.nested.files/lib/pkgconfig`, the
  tree, `/include`, `/lib`). It spawns the entry `/apps/test.seraph.nested.files/bin/nested-files`,
  whose launch view holds `/files`, writable, from what the spawner holds, `/apps` listing only its
  own app, `HOME` `/files`, no build-path variable, and `current_exe` its executable; spawned in the
  working directory `/apps/test.seraph.nested.files`, which its view holds, it starts there. Two
  such spawns started at once from two threads both start there and exit 0: the view service walks
  one job's working directories one at a time, and std sends the one refused `CWD_BUSY` again.
- `test.seraph.asks.files`, `/files` and `/apps/test.seraph.nested`: it spawns
  `/apps/test.seraph.nested/bin/nested`, whose view holds no `/files`, since the entry asks only
  `volume:wedged`, which the spawner does not hold, and whose `HOME` is `/scratch` and `CPATH`
  unset: the spawner's values were dropped at the app boundary and the grandchild computed its own.
  A spawn of it in `/files`, which the spawner holds and the grandchild's view does not, fails
  `NotFound` and starts nothing. Its own program `/self/bundle/bin/files`, which inherits the
  spawner's `HOME` and `CPATH` as they are, spawns the same entry, whose `HOME` is `/scratch` and
  `CPATH` unset: values a same-app parent passed are dropped at the boundary as the runtime's own
  are.
- `test.seraph.asks.none`, `/apps/test.seraph.nested.files`: the spawn of that entry gets no
  `/files`, which the spawner does not hold.
- `test.seraph.asks.commands`, `/commands` and `/runtime`: `XDG_RUNTIME_DIR` is `/runtime`. It
  spawns `/commands/nested`, whose grandchild has no `/runtime` and no `XDG_RUNTIME_DIR`, and the
  bare name `nested` through `PATH`, whose `current_exe` is `/apps/test.seraph.nested/bin/nested`;
  `/commands/files`, a `callers = leader` entry, is refused `PermissionDenied`, and a name no
  directory of `PATH` holds `NotFound`.
- `test.seraph.asks.home`, `/settings/common`: `XDG_CONFIG_HOME` is `/settings/common`, `HOME`
  `/scratch`, and `XDG_RUNTIME_DIR` unset.
- `test.seraph.asks.namespace-read`, `/files`, `/runtime` and `/settings/common`: `HOME` is
  `/files`, `XDG_RUNTIME_DIR` `/runtime` and `XDG_CONFIG_HOME` `/settings/common`.
- `test.seraph.declares.storage`, its settings and container: `HOME` and `XDG_DATA_HOME` are
  `/self/state`, `XDG_CACHE_HOME` `/self/cache`, and `XDG_CONFIG_HOME` `/self/settings`; its own
  program spawned in `/self/state` starts at `/containers/test.seraph.declares.storage/state`.
- `test.seraph.asks.temp`, `/temp`: a spawn of `/temp/usertest-agent`, a file no seal names, is
  refused `PermissionDenied` and starts nothing: the tree is flagged unsealed, and the entry carries
  no `runs-unsealed` ([docs/signing.md](../../docs/signing.md) § Code with no signer).
- `test.seraph.declares.settings`, no path: `XDG_CONFIG_HOME` is `/self/settings`, and with no
  container `HOME`, `XDG_DATA_HOME` and `XDG_CACHE_HOME` are `/scratch`.

usertest, a leader that holds no `viewd.job`, spawns `/apps/test.seraph.nested/bin/nested` and
`/commands/nested` itself, naming no job badge, each refused `Unsupported`. It then starts a job
whose ceiling holds `/files` and `/temp` and spawns `/commands/temp`, the command of
`test.seraph.asks.temp`, naming that job's badge (`CommandExt::job_badge`,
[runtime/ruststd/README.md](../../runtime/ruststd/README.md) § Spawning): the child's view lists
`apps`, `temp`, `scratch` and `self`, `/temp` writable, and holds neither `/files`, which the
ceiling holds and the entry does not ask, nor `/commands`. On a second job, whose ceiling is
`/temp`, a spawn of the command in `/files`, which the child's view does not hold, fails `NotFound`
and starts nothing, the next spawn on the same badge launches the job's first process, and a third
is refused. On a third job, whose ceiling holds `/files`, `/temp`, `/runtime` and `/commands`, it
spawns `/temp/usertest-agent` on the badge: std launches the runner, `seraph.run`'s entry `run`,
which creates the file as its agent ([apps/run/README.md](../run/README.md)). The agent, in the
runner's `agent` mode, finds itself recorded as an agent of `seraph.run run`, its `current_exe`
`/temp/usertest-agent`, `/files` present, which the image grants give the runner, `/settings`
absent, and `/apps` listing `seraph.run` alone, the runner's view and not the leader's; the runner
exits 0 with it.

---

## Runtime

Last, usertest checks what the runtime does only in a session (`src/runtime.rs`):

- On a job whose ceiling holds `/files`, `/temp`, `/runtime` and `/commands`, it spawns
  `/temp/usertest-runtime`, a copy of `test.seraph.nested`'s executable that no seal names, which
  the runner creates as its agent. The agent's variables name what the runner's view holds: `HOME`
  is `/files` and `XDG_RUNTIME_DIR` `/runtime`, with `XDG_CONFIG_HOME` `/scratch/config` and
  `XDG_DATA_HOME` and `XDG_CACHE_HOME` `/scratch`. The agent spawns `/commands/nested`, an app of
  its own whose view holds neither `/files` nor `/runtime`: its `HOME` is `/scratch`, the other
  three are as the agent's, and it has no `XDG_RUNTIME_DIR`
  ([runtime/ruststd/README.md](../../runtime/ruststd/README.md) § Compatibility variables).
- `std::os::seraph::checkpoint::take` on the launcher handle of a `/commands/temp` it started on a
  job badge is refused `PermissionDenied`
  ([runtime/ruststd/README.md](../../runtime/ruststd/README.md) § Checkpoint).

---

## Source Layout

```
apps/usertest/
├── Cargo.toml
├── README.md
└── src/
    ├── lib.rs    # plan file parsers, tester reconciliation, run bound (host-tested)
    ├── inherit.rs # nested launches and INHERIT_VIEW, from a launch view's process
    ├── launch.rs # launch apps started through LAUNCH_VIEW, its refusals, referrals and rules
    ├── main.rs   # discovery + tester launches + summary marker
    ├── runtime.rs # an agent's variables and its command's, a checkpoint on a launcher handle
    ├── spawn.rs  # spawns from a launch view's process and the compatibility variables
    └── tmpfs.rs  # the session's in-memory trees, sockets and FIFOs checked
```

`usertest` ships no per-program testers itself. Each crate under `apps/<name>/` may ship a
tester at `apps/<name>/tester/`; the tester binary lands at `/system/tests/programs/<name>`, is
packed as the hidden entry `<name>` of usertest's app, is named in the plan file's `TESTERS`
(§ Testers), and is discovered at runtime under `/self/bundle/testers`, per [docs/testing.md §
Per-program tester protocol](../../docs/testing.md#per-program-tester-protocol).

---

## Relevant Design Documents

| Document | Why |
|---|---|
| [docs/testing.md](../../docs/testing.md) | System-wide test conventions: marker format, tester protocol, sysroot layout, gating. |

---

## Summarized By

[Testing](../../docs/testing.md)
