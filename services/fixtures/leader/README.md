# leader

Session leader of the services layer's sessions: a line-oriented command loop that stands in for
the shell on a services-layer image.

---

## Role

sessiond starts a session's leader as its profile's `leader` line names it, an app, and passes it no
argument. A services-layer image holds no program, so the profiles of the services layer
(`rootfs/system/config/sessiond/tests/`, which its staging puts over the image's) name a hidden
entry of a test app. All but `job-leader`, `job-leader-sealed` and `other-hidden` name one whose
executable is this fixture's: `leader = app test.seraph.leader leader`, the fixtures set's app
(`xtask/src/apps/test_sets.rs`, whose entry declares `storage` and `settings`, so its session view
holds its `/self`, its container and its group); in `app-server`, the entry `server` of the fixtures
set's app `test.seraph.server`; and in `machine-leader`, `machine-unadmitted` and
`machine-excluded`, the entry `leader` of the test statement's app `test.seraph.machine`.
`job-leader` and `job-leader-sealed` name the hidden entry of the fixtures set's app
`test.seraph.hidden`, a program-modes binary
([services/fixtures/program-modes/README.md](../program-modes/README.md) § job leader), and
`other-hidden` an entry that `test.seraph.server` does not hold, so no leader of it starts. The
leader speaks the protocol svctest's `sessiond_operator` and `oom_policy` phases drive, and finds
every named capability in its granted table. It is its own binary because the services layer has no
shell. Its executable is `/apps/test.seraph.leader/bin/leader` in its view, packed from the program
the build installs at `/system/tests/fixtures/programs/leader`.

A leader given no stdin, that of a session sessiond starts at boot, which no interface hands
streams, parks for good: its session lasts until sessiond or a stop source ends it. A leader whose
granted table holds the receive side of an endpoint named `echo`, as the services layer's
`echo-server` profile declares, serves it on a thread of its own, with stdin or without
(§ Behaviour).

---

## Source Layout

```
leader/
├── Cargo.toml
├── README.md
└── src/
    ├── main.rs            # Reader thread, command loop, job runner, output pumps, `caps`
    ├── job.rs             # The job badges jobs launch on, and the node they are charged to
    ├── bundle.rs          # `bundle`, block reads through an app leader's bundle
    ├── endpoint.rs        # The `echo` endpoint it serves and the endpoint commands
    ├── named.rs           # `peek`, a file's first bytes under a named namespace root
    └── files.rs           # `write`, `read`, `rm` and `ls`, through `std::fs` on its view
```

---

## Behaviour

The leader prints the prompt `$ ` before each command and reads one line from stdin.

| Command | Effect |
|---|---|
| `echo <args>` | Prints the arguments, separated by single spaces, and a newline to stdout |
| `caps <names>` | Prints `<name>=<kind>` for each name, the kind of the capability its granted table holds under it (`notification`, `event-queue`, `endpoint`, `other`, or `missing`), then `creator=held` or `creator=gone`, whether its creator endpoint's slot still names a capability |
| `call <name>` | Calls the endpoint its granted table holds a SEND on under `<name>`, or the SEND its last `resolve <name>` gave, and prints `<name> identity=<hex> rights=<hex> kind=<n>`, the badge the server saw, `<name> malformed reply` for a reply that carries a capability, which it deletes, as every command that calls the endpoint does, or `<name> missing` when no SEND came under the name |
| `give <name>` | Gives the server of that endpoint a copy of its SEND under `<name>`, which the server keeps, and prints `<name> kept=<index>`, its index among those the server kept, or `<name> refused 0x1` once the server keeps 16 |
| `probe <name> <index>` | Asks the server of that endpoint whether the capability it kept at `<index>` still names an object, and prints `<name> kept <index> alive` or `... dead` |
| `resolve <name>` | Asks sessiond, on the resolver its granted table holds under `<name>` for an endpoint whose server renews it at each restart, for a SEND on the endpoint's current original (`RESOLVE_ENDPOINT`, [services/sessiond/docs/ipc-interface.md](../../sessiond/docs/ipc-interface.md)), which the endpoint commands then call under `<name>` in place of the one the last `resolve` gave, deleted; prints `<name> resolved`, `<name> resolve refused, code=<code>`, `<name> resolve malformed reply` or `<name> resolve failed <error>` |
| `view <name>` | Asks the server of that endpoint what its view holds and prints `<name> view listed=<0 or 1> files=<how> temp=<how>`: whether its root lists `files`, and how a lookup of `/files` and of `/temp` answered, each `found`, `not-found` or `other` |
| `job <name>` | Asks the server of that endpoint how its view service resolves the server's own app on a job badge the server mints at the first such request, with the ceiling `/temp`, an entry its view holds, and keeps (`RESOLVE_APP`, [services/viewd/docs/ipc-interface.md](../../viewd/docs/ipc-interface.md)), and prints `<name> job resolve=<hex>`, the view service's code, `0x0` for an app the badge's view lists |
| `refused <name>` | Sends that endpoint a request of each shape its gate refuses on the leader's badge: a label it does not serve, label 3 without its word, label 1 with a word, label 2 without its capability, and label 1 with one; prints `<name> refused unserved=<how> no-word=<how> extra-word=<how> no-cap=<how> extra-cap=<how> deleted=<0 or 1>`, each `<how>` the refusal's name (`UnknownLabel`, `WordCount`, `CapCount`), the reply's label or the call's error, and `deleted` whether the capability the last one carried was deleted, `0` when its call failed |
| `leaks <name>` | Counts the slots of its own `CSpace` left populated by 4 of each call that could leave a capability there: label 6 of that endpoint's server, whose reply carries one, and a `give` and a label 1 that carries a capability to an endpoint no one receives on, whose calls fail; prints `<name> leaks gift=<n> give=<n> extra-cap=<n>`, or the line of a call that answered otherwise |
| `wedge` | Serves, as it serves `echo`, an endpoint it cannot receive on, and prints `wedge still served` when its process has not ended within 15 s |
| `look <path>` | Prints `look <path>: found`, or `look <path>: ` and the kind of the error a lookup of the path answered, such as `NotFound` |
| `identity` | Asks procmgr its own identity (`QUERY_IDENTITY` on its procmgr cap, [services/procmgr/docs/ipc-interface.md](../../procmgr/docs/ipc-interface.md) § Label 40) and prints `identity: <identifier> <entry> <scope> <label>`, the scope `system`, `machine`, `owner` or `none`; or `identity: none` for a leader created from no app, `identity: refused <code>`, or `identity: malformed` |
| `log <args>` | Writes its arguments, separated by single spaces, as one line to its log capability, the session's log endpoint ([services/logd/docs/sinks.md](../../logd/docs/sinks.md) § Session origin), and prints `log: sent` once the write has returned |
| `text` | Prints `text <address>`, the address in hex of a page of the leader's own text that it has run |
| `write <path> <text>` | Writes the rest of the line, its words separated by single spaces, as the whole of the file at `<path>` of its view, made when absent, and prints `wrote <path>` |
| `read <path>` | Prints `read <path> <contents>`, the file's bytes, or `read <path> missing` when the view holds no such file |
| `rm <path>` | Removes the file at `<path>` and prints `removed <path>` |
| `ls <dir>` | Prints `ls <dir>: <names>`, the names the directory lists, in name order, separated by single spaces |
| `bundle <path> <block>` | Asks for an `FS_OPEN` and an `FS_READ` of its bundle's own node, a directory, both of which must be refused `INVALID_BADGE`; then opens the file at `<path>` in its bundle (`ProcessInfo.bundle_cap`, an app leader's app tree) and reads the start of its block 0 and of block `<block>` (`FS_OPEN`, `FS_READ`); prints `bundle <path>: block 0 <outcome>, block <block> <outcome>`, each outcome `read` or `refused <code>`, or `bundle <path>: ` and what failed before the reads |
| `peek <name> <path>` | Opens the file at `<path>` under the namespace root its granted table holds under `<name>` and reads its first 16 bytes (`FS_OPEN`, `FS_READ`); prints `peek <name> <path>: ` and the bytes in lower-case hex, `missing` when the table holds nothing under the name, or what failed |
| `exit` | Ends the leader with status `0` |
| a word containing `/` | Starts the app executable at that path (`/apps/<identifier>/bin/<exec>`, such as `/apps/test.seraph.crashme/bin/crashme`) as a job, with the rest of the line as its arguments, launched as the shell launches a command: the leader mints a job badge on its resolver (`viewd.resolver`) with the ceiling `/`, charged to a sub-node of its own memory node made on first use, for each job, and spawns on it. Its stdout and stderr are copied to the leader's, and each later line is forwarded to its stdin until it ends, after which the leader prompts again. A failed mint or start prints `leader: <path>: <error>` to stderr |
| anything else | Prints `leader: command not found: <cmd>` to stderr |

The endpoint `echo` it serves under `:echo` answers six requests, which only this fixture speaks,
and refuses any other through the request gate ([IPC Design](../../../docs/ipc-design.md) § Request
Contract): label 1 replies the caller's badge, label 2 keeps the one capability the message carries
and replies its index, or refuses and deletes one past the 16 it keeps, label 3 replies whether the
capability kept at the index its word gives still names an object, label 4 replies what the server's
own view holds of `/files` and `/temp`, label 5 replies the code its view service answers a
`RESOLVE_APP` of the server's own app (`test.seraph.server`) with on a job badge, one for every such
request while its job lasts, or is refused when no answer comes within 5 s, and label 6 replies with
a capability the caller did not ask for (`src/endpoint.rs`). A receive on it that keeps failing ends
the leader with `EXIT_RECV_WEDGE` ([IPC Design](../../../docs/ipc-design.md) § Receive-Failure
Policy).

End of input ends the leader; when it comes while a job runs, the job's stdin closes and the leader
ends after the job. A reader thread owns the stdin lock and feeds the main loop over a channel, and
a waiter thread posts a job's end onto the same channel, so a job that never reads its stdin does
not leave the leader blocked in a read when the job ends.

---

## Driven By

The `sessiond_operator` phase of svctest (`services/svctest/src/phases/sessiond.rs`) opens
sessions through sessiond's operator interface and drives their leader. It asserts that:

- the leader echoes `sessiond-echo-ok` for `echo sessiond-echo-ok`;
- a job started by path (`/apps/test.seraph.crashme/bin/crashme oom-hold 16`) prints `holding 16`,
  and the session is listed as a stop candidate, and so is the job, named by that path and with at
  least 16 pages;
- after the job is stopped, the leader prompts `$ `, echoes again, and exits with status `0` on
  `exit`, which ends the session;
- `caps` finds the Notification and the `EventQueue` the services layer's sessiond serves every
  leader by name in its granted table, and reports `creator=gone`: its `CREATE_FROM_APP` carries no
  creator endpoint, since procmgr serves an app's launcher handle no `CONFIGURE_CREATOR`;
- a leader of an `app-leader` session lists neither `system` nor `programs` at `/` (`ls`), finds
  `/programs` absent (`look`), and `caps` finds sessiond's two capabilities and its view service's
  resolver in its granted table and `creator=gone`; and `bundle` reads block 0 of its app's file
  whose block 1 the app's store changes and is refused block 1: its bundle is the app tree the view
  service serves, which checks each block against the seal;
- this fixture run as a job under the reader app's entry
  (`/apps/test.seraph.reader/bin/reader`), which asks `crashd.read` and `logd.read`, `peek`s the
  ELF magic of a core under `crashd.read` in an
  `administrator` session, whose profile sets `administration = machine` and whose grants name it;
  in an `administrator-ungranted` session, whose grants name `logd.read` alone, and in an
  `unadministered` session, whose profile sets no `administration`, it holds `logd.read` and no
  `crashd.read` and finds `/data/machine/crash` absent
  (`services/svctest/src/phases/session_crash.rs`);
- a job of a `no-opt-out` session (`/apps/test.seraph.crashme/bin/crashme declare`) is refused
  both declarations, and one of an operator session is not;
- a write to the page `text` names succeeds for the leader of a `private` session and for this
  fixture started by it as a job, and is refused for an operator session's, which share their text;
- two `echo-client` sessions' `call echo-server:echo` print distinct identities with rights
  `0x1` and kind `0`, which the `echo-server` session's leader replied; an operator session's
  `caps` finds no SEND and no receive side; a copy one client `give`s is `alive` to the other's
  `probe` and `dead` once the giver's session has ended; and once `echo-server` is stopped the
  other client's SEND is gone (`services/svctest/src/phases/session_endpoints.rs`);
- a `keep-client` session's `view app-server:echo` prints that the `app-server` leader's root lists
  no `files`, that `/files` is not found and that `/temp` is, and its `job app-server:echo` that the
  leader's own app resolves on a job badge it mints, 17 times over; its `refused app-server:echo`
  prints that the `app-server` leader's gate refused each request for its reason and deleted the
  extra capability; its `give app-server:echo` is refused past the 16 the server keeps, and its
  `leaks app-server:echo` finds no slot left; an operator session's leader told to `wedge` ends its
  session with `EXIT_RECV_WEDGE`; a `revoke-client` session's `resolve revoke-server:echo` resolves
  a SEND, which a restart of `revoke-server` revokes, and a second `resolve` gives a SEND answered
  under a new identity (`services/svctest/src/phases/session_servers.rs`).

The `session_trust` phase (`session_trust.rs`) opens sessions led by an app and asserts the scope
and label the leader's `identity` prints: the machine scope and the trust file's label for the
machine app, the system scope and the build root's label for the fixtures set's leader app.

The `oom_policy` phase (`oom.rs`) opens a session whose leader runs a job that oomd stops, and
asserts that the leader does not exit cleanly while oomd stops programs. The `namespace` phase
asserts that `NS_READDIR` of `/system/tests/fixtures/programs` surfaces `leader` verbatim.

The `logd_restart` phase (`logd_restart.rs`) opens an operator session before it kills logd and
has the leader `log` a line to each logd instance, then asserts that each line reached that
instance's history under the session's origin, with the leader's app identity.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [services/sessiond/README.md](../../sessiond/README.md) | The session service that starts the leader |
| [services/svctest/README.md](../../svctest/README.md) | The harness that drives the sessions |
| [docs/session-supervision.md](../../../docs/session-supervision.md) | Sessions, jobs, and oomd's stop order |

---

## Summarized By

[services/fixtures/README.md](../README.md)