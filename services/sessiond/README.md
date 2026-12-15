# sessiond

The supervisor of operator sessions: it creates each session's leader for the interface that opens
it, holds the leader's handle, ends the session when the leader or the interface ends, and offers
oomd the stop of a session's programs before any service.

---

## Role

A session is the set of processes started for one use of the system through one interface, its
leader and every process the leader starts
([docs/session-supervision.md](../../docs/session-supervision.md) § Sessions). sessiond holds the
kill authority over them, so no interface holds a process handle: the terminal, the one interface
of the default image, opens its session through sessiond and keeps only the leader's standard
streams and the relay its end is posted to.

svcmgr starts sessiond from `rootfs/system/config/svcmgr/services/sessiond.svc`:

| Key | Value | Why |
|---|---|---|
| `argv` | `sessiond /programs/shell` | `argv[1]` names every leader's binary; no interface chooses it |
| `restart` | `on_failure` | A restart ends every session; each interface opens a new one |
| `critical` | `no` | Without sessiond the system runs with no operator session |
| `namespace` | `universal` | sessiond resolves the leader's binary and hands each leader a copy of its root |
| `seed` | `vfsd.sessions logd.sessions` | The session-minter capabilities of vfsd and logd, seed-only names svcmgr publishes, `vfsd.sessions` with `GRANT` and `logd.sessions` without; vfsd serves its session-minter labels on the first, which sessiond holds unused until #2138, and logd serves no label on the second (design intent; not yet implemented) |
| `provides` | `sessiond.operator:client+operator:grant` | The operator authority, a `SEND\|GRANT` seeded only to the interfaces whose recipes name it |
| | `sessiond.console:client+operator+console:grant` | The operator authority of the local console, the terminal's seed: its opens may take the slots reserved for local-console logins |
| | `sessiond.shutdown:client+shutdown` | The shutdown step, `END_SESSIONS`, and `RESUME_SESSIONS` after an act that did not take effect, seeded only to pwrmgr |
| `stop_source` | `program` | svcmgr lists sessiond to oomd as the source of the program class, and creates it contained |
| `stop_endpoint` | `yes` | svcmgr creates sessiond a stop endpoint apart from its service endpoint, and hands a stop-authority holder its SEND on that one |
| `reserve` | `yes` | sessiond lists and stops while the pool outside the system reserve is spent |
| `session_creator` | `yes` | svcmgr delivers sessiond a session creator, a `SEND\|GRANT` on procmgr of the session-creator kind over sessiond's own process, in the slot after its seeds; sessiond creates every leader on it, and logs `no session creator` and exits without it |

sessiond has no default leader: it logs `no leader in argv` and exits when `argv[1]` is absent. The
test recipe `rootfs/system/config/svcmgr/tests/sessiond.svc`, which `mkdisk --svctest` and `mkdisk
--ubench` stage over this one, names the fixture `/system/tests/fixtures/programs/leader` and gives
`argv[2]` `hold`, the test hooks: sessiond holds a `REGISTER_INTERFACE` under
`sessiond_labels::HOLD_NONCE` until the end queue it carries is posted, so svctest can show the stop
endpoint answering while a request is held; every leader's named rounds carry a Notification and an
`EventQueue` of sessiond's, under `HOLD_NOTIFICATION_NAME` and `HOLD_QUEUE_NAME`; and the leaders
of an interface registered under `SILENT_NONCE` are given their creator endpoint for rounds of their
own, which they never ask for, so svctest can show the deadline ending them. The fixture prints the
prompt `$ `, answers `echo`, `caps` (what it found under each name) and `exit`, starts a command
with a `/` as a job whose stdout and stderr it copies and to which later lines go until it ends,
and prints `leader: command not found: <cmd>` to stderr for any other.

For each session sessiond makes a budget node under its own with memmgr's `CREATE_SUB_NODE`,
outside the system reserve, and creates the leader on its session creator from the file `argv[1]`
names:
suspended, contained, charged to that node, at priority 5 with a band ceiling of 5, with the
interface's queue as its death relay, and marks it a job root with procmgr's `CONFIGURE_TREE` on the
same session creator, keeping the job root the commit returns in the session; a leader the mark
refuses is destroyed and the open refused. The interface then hands over the leader's three pipes,
which sessiond installs with procmgr's `CONFIGURE_PIPE`, and asks sessiond to start the session:
sessiond hands the leader a copy of its own namespace root with no working directory, and starts
it. The wire exchange is [docs/ipc-interface.md](docs/ipc-interface.md)'s.

The leader takes its named capabilities in bootstrap rounds (`ipc::bootstrap`, named rounds) on a
third endpoint, the bootstrap endpoint, which sessiond creates at start. For each session sessiond
derives a SEND on it badged with the session's bootstrap identity
(`sessiond_table::bootstrap_identity`) and keeps it in the session's entry; procmgr installs a copy
as the leader's creator endpoint (`CONFIGURE_CREATOR`, protocol `CREATOR_ROUNDS_NAMED`), since the
leader's create carries four caps already, and std's `_start` drains the rounds before `main`
(runtime/ruststd/README.md § Bootstrap caps). The service threads answer each request at once, with
the next window of up to `MSG_CAP_SLOTS_MAX` entries, each cap a copy derived from sessiond's
original, so no thread waits on a leader. The last round takes the SEND out of the entry, and
sessiond revokes and deletes it, which removes the leader's copy. A started leader whose rounds have
not ended by `LEADER_ROUND_DEADLINE_MS` is ended with its session: each service thread bounds its
wait by the earliest armed deadline and ends the sessions whose deadline passed.

A session ends when its leader ends, when its interface ends, when a stop-authority holder stops it,
or when pwrmgr ends every session before a power-off or reset (`END_SESSIONS`, through its
`sessiond.shutdown` seed, within `SHUTDOWN_GRACE_CEILING_MS`): from then on sessiond opens no
session, until pwrmgr finds the power-off or reset did not take effect (`RESUME_SESSIONS`), and it
destroys every leader at once. sessiond observes the leader's end through one death queue, bound to
the leader's main thread and, through procmgr's `BIND_DEATH_OBSERVER`, to its process, each with the
session's key as the correlator. It observes the interface's end through the end queue the interface
registered on itself with procmgr and handed sessiond the receive right of. At the end it destroys
the leader, which procmgr does with every process below it and then posts the leader's end to the
relay, and releases the session's node. sessiond's own death ends every session, since svcmgr
creates it contained.

sessiond is the stop source of the program class
([docs/session-supervision.md](../../docs/session-supervision.md) § Stop Sources). Through the
stop-kind SEND svcmgr hands a stop-authority holder, on sessiond's stop endpoint, it lists each
started session, ranked `rank_session(0)` (`2^32`), with its node's subtree pages, and each job a
session's leader started, ranked `rank_job(0)` (0), under the key and with the pages procmgr's
`LIST_JOBS` reports on the session's job root. It stops a session by destroying its leader, and a
job with `DESTROY_JOB` on the job root of the session whose listing gave its key. It opens no
session while memmgr's pressure level reads `CRITICAL`: a session opened then would be a fresh
candidate oomd stops before any service, so an interface that reopened its stopped session would
undo the stop.

Three service threads wait on one wait set over the service endpoint, the bootstrap endpoint, the
death queues and each interface's end queue, and each sends its reply before it waits again. The
main thread is the stop thread, the stop endpoint's one receiver. The session table grows on demand,
by storage made outside its lock, with at most `SESSIONS_PER_INTERFACE` sessions an interface and
`CONSOLE_RESERVE` slots kept for the local console; the interface table holds `INTERFACE_MAX`
(docs/limits.md). No thread holds the tables' lock across a call, and the stop thread takes no
other lock and calls only procmgr and memmgr, so a request on the service endpoint, however slow,
delays a stop by at most one section under that lock. The list and stop paths allocate nothing,
and the stack they use is touched at start, so sessiond answers oomd while memory is critical.
`src/main.rs` states these rules in full.

The `owners/` crate holds owners' identifiers and sessiond's owner registry, its file format and the
rules that find, make and refuse an owner ([docs/owner-registry.md](docs/owner-registry.md)).
sessiond does not use it yet (design intent; not yet implemented,
[#2136](https://github.com/kottlerg/seraph/issues/2136)).

---

## Source Layout

```
sessiond/
├── Cargo.toml
├── README.md
├── config/                # The decoders of image profiles, policy and grants (host-tested)
│   ├── Cargo.toml
│   ├── fuzz/sessiond-config/seeds/  # The fuzz target's checked-in inputs
│   └── src/
│       ├── lib.rs         # FILE_MAX, Error, the formats' alphabet
│       ├── value.rs       # The value forms: name, list, decimal, size, time, yes or no
│       ├── profile.rs     # The profile decoder: Profile, its line step and its end check
│       ├── policy.rs      # The image policy decoder, check_profile, the shutdown grace clamp
│       ├── grants.rs      # The image grants decoder: Grants, its line step, an entry's grant
│       └── property.rs    # The decoders' property (test, kani and fuzzing builds only)
├── docs/
│   ├── configuration.md   # The formats of image profiles, image policy and image grants
│   ├── ipc-interface.md   # The service and stop labels, the open sequence, the replies
│   └── owner-registry.md  # Owners' keys, the owner registry's format, its checksum, its rules
├── owners/                # Owner identifiers and the owner registry (host-tested, fuzzed, proved)
│   ├── Cargo.toml
│   ├── fuzz/
│   │   └── sessiond-owners/   # The fuzz target's checked-in inputs
│   └── src/
│       ├── lib.rs         # Owner identifiers, labels, keys, the record's encoder and decoder
│       ├── property.rs    # The property the fuzz target and the replay test drive
│       └── registry.rs    # The registry's walk and its rules
├── src/
│   ├── main.rs            # Startup, the threads and their locks, the dispatch of each endpoint
│   ├── calls.rs           # The calls to procmgr and memmgr, on the calling thread's IPC buffer
│   ├── rounds.rs          # The leaders' named rounds and their deadline
│   ├── service.rs         # The interface and session paths, the shutdown step, the deaths
│   └── stop.rs            # The list and stop paths of the stop thread
└── table/                 # Slot tables, candidate keys, the paging of the list (host-tested)
    ├── Cargo.toml
    └── src/
        ├── lib.rs         # Candidate keys, bootstrap identities, the list's paging, session names
        ├── slots/         # The growing slot table, with pins and retired entries
        └── tables.rs      # The session and interface tables, the quota, the reserve, the rounds
```

---

## Capabilities

| Slot | Cap |
|---|---|
| `caps[0]` | The service endpoint's RECV, which svcmgr delivers to the provider |
| `caps[1]` | `vfsd.sessions`, vfsd's session-minter SEND |
| `caps[2]` | `logd.sessions`, logd's session-minter SEND |
| `caps[3]` | The session creator, a `SEND\|GRANT` on procmgr of the session-creator kind over sessiond's own process, which svcmgr serves after the seeds (`session_creator = yes`); sessiond creates every leader on it |
| `caps[4]` | The stop endpoint's RECV, which svcmgr serves after the session creator (`stop_endpoint = yes`) |

sessiond requests the five at start and holds the two minters in its CSpace unused. It logs an
error and exits when an endpoint, a minter or the session creator is missing.

memmgr's endpoint, procmgr's, the log endpoint and the namespace root come in through
`ProcessInfo`, so they are not part of the bootstrap round.

---

## Testing

`table/`'s host tests cover the slot tables, their generations and growth, the pins that hold a
retired entry until its last user is done (from many threads at once), the quota and the console
reserve, the keys of sessions and jobs, the paging of the candidate list, the session names, and
the leaders' rounds: the windows a session's rounds take, the end that takes its SEND, and the
deadlines armed, found and expired.
`config/`'s host tests cover each key of a profile and of image policy, its default and its
refusals, the rules that span keys, the boot profile an interface lists, the clamp of the shutdown
grace, and each refusal of image grants and the grant of an entry; the crate is `no_std` with no
allocation, its property is fuzzed by the `sessiond-config` target and proved by the Kani
harnesses of each module's `proofs`
([docs/testing.md](../../docs/testing.md#fuzzing) § Fuzzing, § Bounded verification). No image
links it yet: sessiond's reading of the files is design intent (#2135).
svctest's `sessiond_operator` phase drives sessiond as an interface, through its
`sessiond.operator` seed, and as a stop-authority holder: each endpoint's gate refusals, an open
under an unregistered nonce, the stop endpoint answering while a registration is held, 20
sessions at once, a session that runs the
[`leader`](../fixtures/leader/README.md) fixture as its leader, lists its job and has it stopped,
then exits, a session stopped whole, a leader that finds sessiond's two test capabilities by name
and holds no creator endpoint once its rounds end, and a leader that never asks for its rounds,
which another session runs beside and the deadline ends. Its `oom_policy` phase opens a session
whose leader runs a job larger than the `stopsrc` fixture's, and checks that oomd stops that job
first, then `stopsrc`'s, then the session, then `memhog`
([services/svctest/README.md](../svctest/README.md)). `cargo xtask test terminal` drives the
terminal's session end to end, and the `shutdown` case's reboot and power-button boots show the
shutdown step ([xtask/README.md](../../xtask/README.md)).

`owners/`'s host tests, the replay of its checked-in fuzz inputs, the fuzz target `sessiond-owners`
and its Kani proofs cover the owner registry's format and rules
([docs/owner-registry.md](docs/owner-registry.md) § Testing).

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/ipc-interface.md](docs/ipc-interface.md) | The labels, the open sequence, the replies |
| [docs/configuration.md](docs/configuration.md) | The formats of image profiles, image policy and image grants, which `config/` decodes |
| [docs/owner-registry.md](docs/owner-registry.md) | Owners' keys, the owner registry's format and rules |
| [docs/filesystem-layout.md](../../docs/filesystem-layout.md) | § Owners: owners and their identifiers |
| [docs/session-supervision.md](../../docs/session-supervision.md) | Sessions, sessiond, attribution, stop sources |
| [services/procmgr/docs/ipc-interface.md](../procmgr/docs/ipc-interface.md) | `CREATE_PROCESS`, `CONFIGURE_PIPE`, `CONFIGURE_NAMESPACE`, `CONFIGURE_TREE`, `LIST_JOBS`, `DESTROY_JOB`, `REGISTER_END_QUEUE` |
| [services/memmgr/docs/ipc-interface.md](../memmgr/docs/ipc-interface.md) | § Node Handles |
| [services/svcmgr/docs/service-definitions.md](../svcmgr/docs/service-definitions.md) | `provides`, `stop_source`, `stop_endpoint`, `reserve` |
| [services/oomd/docs/operation.md](../oomd/docs/operation.md) | The stop sources and the order oomd stops in |

---

## Summarized By

[Session Supervision](../../docs/session-supervision.md)
