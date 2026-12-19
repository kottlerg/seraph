# sessiond Configuration Formats

The formats of sessiond's image inputs: the image profiles under `/system/config/profiles/`, image
policy, `/system/config/sessiond/policy.conf`
([docs/session-supervision.md](../../../docs/session-supervision.md#profiles) § Profiles), and the
image grants under `/system/config/grants/`
([docs/application-model.md](../../../docs/application-model.md#grants) § Grants). This
document states each format's keys, values, defaults and refusals, and is the authority for them.
The crate `sessiond-config`, under `services/sessiond/config/`, decodes them; what each field
does to a session is sessiond's ([services/sessiond/README.md](../README.md)).

Each file is signed with the image in the configuration role, and sessiond reads each whole
through procmgr's verified read, which hands it the body once the signature and the role check;
the crate decodes the body. Validation at load is the decoders' refusals below,
`policy::check_profile`, the rule that spans a profile and image policy, and the rules that span
the set of profiles (§ The set of profiles), with sessiond's own refusal of a profile whose leader
is an app but that names no set ([services/sessiond/README.md](../README.md) § Profiles).

---

## Format

Every file is text in the `key = value` line grammar of
[`svc-grammar`](../../../shared/svc-grammar/README.md): a blank line, and one whose first
character is `#`, is skipped, and the key and the value are each trimmed. A file is at most
`FILE_MAX` bytes, one verified read (`procmgr_labels::READ_VERIFIED_MAX`), and every byte is a
tab, a line feed, a carriage return or printable ASCII.

The vocabulary is closed. A file is taken whole or not at all: a byte outside the alphabet, a
line with no `=`, a key the format lacks, a key set twice, and a value its key does not take
each refuse it, naming the line at fault (`Error`); a fault of the whole file names line 0. A
refused file is logged and changes nothing.

### Value forms

| Form | Grammar | Example |
|---|---|---|
| name | 1 to 64 bytes of `a` to `z`, `0` to `9`, `.`, `_`, `+` and `-`, the first a letter or a digit: an app's entry name (`objsig::app::ident::is_entry_name`) | `console` |
| names | one or more names separated by spaces or tabs, strictly ascending byte for byte, so none repeats | `base logs` |
| decimal | one or more digits, no leading zero but in `0` itself | `7` |
| size | a decimal of at least 1, then `M` (2^20 bytes) or `G` (2^30 bytes), at most 2^64 - 1 bytes | `512M` |
| time | a decimal then `ms`, or a decimal of seconds then `s`, at most `value::TIME_MAX_MS` (one hour) | `500ms`, `2s` |
| pins | one or more pins separated by spaces or tabs, strictly ascending byte for byte, each a root's 64-byte pin ([docs/signing.md](../../../docs/signing.md#trust-store) § Trust Store) in 128 lowercase hexadecimal digits, the first byte first | a pin of 128 digits |
| rights | one or more decimals, each below `ipc::badge::RIGHTS_BITS` (12) and above the one before, joined by `+`: the bits of a badge's rights field ([docs/capability-model.md](../../../docs/capability-model.md#badges) § Badges) | `0+1` |

A profile's name and an interface's id are names. The name form holds no `:`, so a later form
of a list entry that carries a prefix stays apart from a name, as an entry of `endpoints` and
`uses` does.

### Image profiles

`/system/config/profiles/<name>.profile`, one file per profile, its name the file's stem.

| Key | Value | Default | Meaning |
|---|---|---|---|
| `leader` | `program <path>`, the path an absolute install path of at most `procmgr_labels::CREATE_NAME_MAX` bytes; or `app <identifier> <entry>` | none: required | what the session runs as its leader: a program by path, or an entry of an app of the session's set |
| `preset` | `interactive` or `server` | `interactive` | a session a person meets at an interface, or a server, which no interface opens |
| `start` | `open` or `boot` | `open` | started when an interface opens it, or by sessiond at boot |
| `requires` | names | none | the profiles whose sessions start before this one's |
| `memory_max` | size, or `none` | `none` | the session node's max |
| `services_share` | size, or `none` | `none` | the services node's max, out of `memory_max` |
| `restart_limit` | decimal, 1 to `profile::RESTART_LIMIT_MAX` | none | the restarts the session has in one boot |
| `restart_backoff` | time of at least 1 ms | none | the wait before each restart |
| `hangup_grace` | time | `0ms` | how long a hung-up or terminated session has before it is ended |
| `private_image` | `yes` or `no` | `no` | whether the session's processes run from a private image of their programs |
| `debug_opt_out` | `yes` or `no` | `yes` | whether the session's processes may declare themselves undebuggable or core-less (`DECLARE_NO_DEBUG`, `DECLARE_NO_CORE`) |
| `sets` | 1 to `viewd_labels::SETS_MAX` (4) absolute install paths separated by spaces or tabs, each ending `.set` and at most `viewd_labels::SET_PATH_MAX` (64) bytes, none twice | `/system/config/apps.set` | the app sets the session's view composes, in order ([viewd](../../viewd/README.md)) |
| `view_system` | `yes` or `no` | `no` | whether the session's view holds a read-only `/system`, the operator option ([docs/filesystem-layout.md](../../../docs/filesystem-layout.md) § Session view) |
| `endpoints` | one to `endpoints::ENDPOINTS_MAX` entries `<endpoint>` or `<endpoint>:<rights>`, strictly ascending by `<endpoint>`, a name | none | the endpoints the server's sessions serve, each with the rights a client's badge on it may carry |
| `uses` | one to `endpoints::USES_MAX` entries `<profile>:<endpoint>` or `<profile>:<endpoint>:<rights>`, strictly ascending by `<profile>:<endpoint>`, each part a name | none | the endpoints the session is a client of, each with the rights its badge carries |
| `persist` | `owner` or `none` | `owner` | where the session keeps its owner's storage: in the owner's directory under `/data/owners`, so the session waits for that mount, or in its view's memory (`viewd_labels::VIEW_OWNER_IN_MEMORY` in `INIT`), ending with the session and needing no mount ([docs/session-supervision.md](../../../docs/session-supervision.md) § Profiles) |
| `seeds` | one or more names among `sessiond_labels::TEST_SEEDS` but `pwrmgr.shutdown` (`pwrmgr.deny`, `logd.query`, `logd.control`), separated by spaces or tabs, strictly ascending | none | the test seeds the session's view service receives before `INIT` (`NAMED_CAPS`), which it grants to each launch whose image grant names them ([services/viewd/docs/launch.md](../../viewd/docs/launch.md#named-capabilities) § Named capabilities), and a program leader receives too, each by name in its named rounds, after the session's own entries (vfsd's root, the resolver) and before the server-session endpoints, while an app leader receives none itself; the usertest image's test profile alone sets it ([docs/testing.md](../../../docs/testing.md) § Test-image exception) |
| `on_exit` | `end` or `shutdown` | `end` | what sessiond does when the leader exits: the session ends, or sessiond also calls pwrmgr `SHUTDOWN` with its `pwrmgr.shutdown` seed |
| `trust` | one or more of `system`, `machine` and `owner`, separated by spaces or tabs, in that order, none twice, `system` first and always | `system machine owner` for `interactive`, `system machine` for `server` | the trust scopes the session's launches accept ([docs/signing.md](../../../docs/signing.md) § Showing scope): sessiond gives the session's tree the machine scope only when it is named ([docs/session-supervision.md](../../../docs/session-supervision.md) § The machine scope), and the view composes no app of a root the tree does not hold. The system scope cannot be left out: the boot store verifies every process of every tree, so a rule without it would be enforced by the view service alone. No tree holds an owner's root yet (#2172) |

A profile restarts when it states both `restart_limit` and `restart_backoff`, and not when it
states neither. Beside the refusals of the format, a profile is refused:

- when its name is not a name, at line 0;
- when its `trust` does not name `system`, at that line (`ErrorKind::Value`), and when it names a
  scope out of order or twice, at that line (`ErrorKind::Order`);
- when it sets `owner`, at that line: an image profile's owner is derived from the profile, never
  stated by it;
- when its `requires` is out of order, or names the profile itself, at that line;
- when an entry of its `endpoints` makes `<profile>:<endpoint>` longer than
  `endpoints::ENDPOINT_NAME_MAX` bytes (`ipc::bootstrap::NAME_MAX`), the longest name a leader's
  named rounds carry, or an entry of its `uses` is longer, at that line;
- when its `uses` names the profile itself, at that line: a session is never a client of its own
  profile's endpoints;
- when it sets no `leader`, at line 0;
- for a restart limit without a backoff, or a backoff without a limit, at the line of the one set;
- for a `server` that does not start at boot, at the later of its `preset` and `start` lines,
  since no interface opens a server;
- for a restart on an `interactive` profile, at the earlier restart line: sessiond restarts only a
  server;
- for `endpoints` on an `interactive` profile, at the later of its `preset` and `endpoints`
  lines: only a server serves declared endpoints;
- for `endpoints` or `uses` on a profile whose `leader` is an app, at the latest of its
  `leader`, `endpoints` and `uses` lines: a session's endpoints reach a leader only in its
  named rounds, which an app leader does not serve, and an app takes its capabilities from its
  view;
- for a `services_share` at or above a finite `memory_max`, at the later of the two lines, which
  would leave the session's jobs no memory.

The rules that span keys are judged once every line is read, in the order above.

Every session runs a view service in its services node
([docs/session-supervision.md](../../../docs/session-supervision.md)), so sessiond refuses at
load, and logs, a profile that sets no finite `memory_max` or no `services_share` below it
(`launch::bounds_view`): such a profile would leave the view service bounded by nothing below the
session's own max. The rule is sessiond's, applied once the file has decoded, so
`profile::decode` takes such a file.

sessiond likewise refuses at load, and logs, a profile whose `seeds` names a test seed it does not
hold, or whose `on_exit = shutdown` needs a `pwrmgr.shutdown` it does not hold
(`Profile::lacks_test_seeds`): only sessiond's usertest-image recipe seeds it with the test seeds
(its argument `test-seeds`), so every other image refuses such a profile.

### The set of profiles

The rules that span the profiles sessiond took, `set::check`, judge each profile against the
others once every file is decoded and judged against image policy. A profile is refused:

- when a profile its `requires` names is not one of the set that starts at boot: none of that
  name was taken, it was refused, or it starts on an open, which nothing starts before the
  profile that requires it;
- when an entry of its `uses` is not served to it (`set::serves`): no profile taken of the name
  `<profile>` declares `<endpoint>` with every right the entry asks, or that profile's owner is
  not the client's and no `clients.<profile>` line of image policy lists the client;
- when it starts at boot and its requirements lead back to it, or to a cycle of others, so no
  order starts it after every profile it requires.

A refusal can refuse the profiles that require the refused one, or use its endpoints, in turn, so
the rules are applied until none refuses more. The boot profiles taken start in the order
`set::check` writes: each once every profile it requires has, the first such by file order each
time. A start, at boot or a restart, that finds a profile it requires with no started session, as
that profile's own restart leaves it during its backoff, waits until that profile's session has
started, and spends no restart of its own on the wait.

### Image policy

`/system/config/sessiond/policy.conf`, one file.

| Key | Value | Default | Meaning |
|---|---|---|---|
| `interface.<id>` | names | no line: the interface opens no profile | the profiles the interface `<id>` may open |
| `rank.<profile>` | decimal, at most 2^32 - 1 | `0` | the profile's rank `r` ([docs/session-supervision.md](../../../docs/session-supervision.md#stop-sources) § Stop Sources) |
| `clients.<profile>` | names, not naming `<profile>` | no line: only sessions of `<profile>`'s owner | the profiles of another owner whose sessions may be clients of the endpoints `<profile>` declares |
| `recovery.<id>` | name | no line: the interface has no recovery console | the interface `<id>`'s recovery console: the profile sessiond opens in place of one that uses owner storage while no mount is at `/data/owners` |
| `shutdown_grace_max` | time | `sessiond_labels::SHUTDOWN_GRACE_CEILING_MS` | the clamp on every profile's shutdown grace |
| `machine-config` | `admit`, then pins, 1 to `procmgr_labels::INDEX_ADMIT_MAX` (4) | no line: sessiond opens no provisioning statement | the roots a provisioning statement may be signed under ([Session Supervision](../../../docs/session-supervision.md#the-machine-scope) § The machine scope) |
| `machine-config.trust` | decimal, at most `procmgr_labels::TRUST_COUNT_MAX` (16) | `0` | the most trust files the statement's machine trust directory may hold |
| `owner-trust.trust` | decimal, at most `procmgr_labels::TRUST_COUNT_MAX` (16) | `0` | the most trust files an owner's trust directory may hold, passed to procmgr with the statement ([Signing](../../../docs/signing.md#scopes) § Scopes) |
| `machine-config.sections` | names among `grants`, `profiles` and `spaces` | no line: none | the sections of its own a provisioning statement may set, beside its trust directory and set, which `machine-config` and the counts bound |
| `machine-config.profile-fields` | names among the keys of § Image profiles but `seeds` | no line: none | the keys a machine profile of a provisioning statement may set |

The `<id>` of `interface.<id>` and `recovery.<id>` and the `<profile>` of `rank.<profile>` and
`clients.<profile>` are names, refused at the line when they are not. The lines of each prefix are
strictly ascending by that name, so a policy states each binding, rank and admission once, in one
order: a line of a prefix whose name is not above the one before it of its prefix is refused at
the line, and a second `shutdown_grace_max`, `machine-config`, `machine-config.trust`,
`owner-trust.trust`, `machine-config.sections` or `machine-config.profile-fields` is too.
`machine-config`'s pins, and the names of each `machine-config.` list, are strictly ascending, so
each is named once; one out of that order is refused at the line, and so is a list naming none or
a name it does not admit. `seeds` is a test image's key, never a machine profile's. A
`machine-config.trust`, `owner-trust.trust`, `machine-config.sections` or
`machine-config.profile-fields` line with no `machine-config` line is refused at line 0
(`WithoutAdmit`), since it bounds no statement. A `clients.<profile>` line that lists `<profile>` is
refused at the line.

An image profile's owner is derived from the profile, so two image profiles never share one, and
an image profile's endpoints serve a client of another image profile only when a
`clients.<profile>` line admits it.

The shutdown step waits for a profile's sessions for `policy::shutdown_grace_ms` from its start:
the profile's `hangup_grace`, clamped to `shutdown_grace_max` and to `SHUTDOWN_GRACE_CEILING_MS`,
the wait pwrmgr allows sessiond, less `policy::SHUTDOWN_DESTROY_MARGIN_MS`, which the step keeps
to end the sessions left and to answer
([Session Supervision](../../../docs/session-supervision.md#session-end) § Session end).

`policy::check_profile` refuses a profile that starts at boot and that an `interface.<id>`
line lists or a `recovery.<id>` line names: a boot session has no interface to hand its leader's
streams to, and an interface's open of it would start a second session that no restart limit
counts. It refuses a profile that a `recovery.<id>` line names and that uses owner storage
(`persist = owner`, the default): sessiond opens a recovery console only while no mount is at
`/data/owners`, when such a session cannot start. A recovery console need not be bound by an
`interface.<id>` line: the interface opens it only in another profile's place.

Image policy's grants ceiling is `/system/config/sessiond/machine.grants`
(`sessiond_config::MACHINE_GRANTS_PATH`), one file in the format of § Image grants: the most a
machine grant may give each app and entry. sessiond reads it as it reads image policy, through
procmgr's verified read alone, and refuses, and logs, one that does not decode; an image with no
such file has an empty ceiling, so a machine grant gives no ask. Applying the ceiling, the
sections and the profile fields to a provisioning statement is design intent (#2156).

### Image grants

`/system/config/grants/<profile>.grants`, one file per profile, its name the profile's: the asks the
image grants the apps of the image in that profile's sessions. A profile with no file has no image
grants. The file has one key, `grant`, which appears once per app and entry.

| Key | Value | Meaning |
|---|---|---|
| `grant` | `<identifier> <entry> <ask> ...`: an app's identifier (`objsig::app::ident::is_identifier`), an entry name, then one or more asks, strictly ascending byte for byte | the asks the image grants the entry `<entry>` of the app `<identifier>` |

An ask is one the app manifest takes, read by the manifest's own reader, `app_manifest::ask`
([shared/app-manifest](../../../shared/app-manifest/README.md) § Grammar), so a grant names only
what a manifest can ask. A grant names an app by its identifier alone. The identity it grants is
that identifier under the root pin that verified the grants file: the image's own programs, whose
seals the image's pin verifies. No line states a pin, so image grants cannot grant an app another
signer seals.

The lines are strictly ascending by identifier, then by entry, so each app and entry is granted
once, in one order. Beside the refusals of the format, image grants are refused:

- when the profile's name is not a name, at line 0;
- for a value that is not an identifier, an entry name and at least one ask, or that holds a word
  that is no ask, at that line;
- for asks out of order, or repeated, at that line;
- for a line whose identifier and entry are not above the line's before it, at that line.

The decoder judges the file alone; sessiond refuses, and logs, a grants file whose profile it did
not take. For each profile it took one of, sessiond keeps the SHA-512 of the body it accepted under
the directory's index, and passes the profile's name and that digest to the view service of each of
the profile's sessions (`INIT`'s `VIEW_GRANTS`), which reads the file again and applies it only at
that digest ([viewd Launch](../../viewd/docs/launch.md#the-grant) § The grant).

---

## Relevant Design Documents

| Document | Relevance |
|---|---|
| [docs/session-supervision.md](../../../docs/session-supervision.md) | § Profiles: the files, their roles and validation at load; § Session end: the shutdown grace |
| [docs/application-model.md](../../../docs/application-model.md) | § Grants: the sources of a grant, image grants among them |
| [docs/limits.md](../../../docs/limits.md) | § Other services: `TIME_MAX_MS` and `RESTART_LIMIT_MAX` |
| [docs/testing.md](../../../docs/testing.md) | § Fuzzing and § Bounded verification: the parser rule the decoders meet |

---

## Summarized By

[Session Supervision](../../../docs/session-supervision.md),
[services/sessiond/README.md](../README.md)
