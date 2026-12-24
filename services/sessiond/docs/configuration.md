# sessiond Configuration Formats

The formats of sessiond's image inputs: the image profiles under `/system/config/profiles/`, image
policy, `/system/config/sessiond/policy.conf`
([docs/session-supervision.md](../../../docs/session-supervision.md#profiles) § Profiles), the
image grants under `/system/config/grants/`
([docs/application-model.md](../../../docs/application-model.md#grants) § Grants), and the spaces,
`/system/config/sessiond/spaces.conf`
([docs/filesystem-layout.md](../../../docs/filesystem-layout.md) § Owners). This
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
| `leader` | `app <identifier> <entry>` | none: required | what the session runs as its leader: an entry of an app of the session's sets |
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
| `unsealed` | `yes` or `no` | `no` | whether the session's tree carries procmgr's unsealed mark, under which a process of the session whose app entry's seal carries `runs-unsealed` may create agents from files no signature names (procmgr's `CREATE_UNSEALED`, `services/procmgr/docs/ipc-interface.md` § Label 62); the session's leader never may |
| `log_scope` | `own`, `own+system` or `all`; or `sessions` and 1 to `profile::LOG_SCOPE_PROFILES_MAX` (8) profile names, strictly ascending; a machine profile's value is also held to its record field, `record::LOG_SCOPE_FIELD` (144 bytes), which binds before the 8 names unless they average 16 bytes or less and holds two names of any length, and a value past it is refused whole (§ Machine profiles) | `own` | the log entries a reader of the profile's sessions is shown through its session's read capability `logd.read`: `own` those of the sessions of the session's owner, `own+system` those and the system's, `all` every entry, `sessions <profile>...` those of the sessions of the owners of the profiles named, resolved to their owners when the session's log endpoint is opened ([docs/session-supervision.md](../../../docs/session-supervision.md) § Profiles) |
| `sets` | 1 to `viewd_labels::SETS_MAX` (4) absolute install paths separated by spaces or tabs, each ending `.set` and at most `viewd_labels::SET_PATH_MAX` (64) bytes, none twice | `/system/config/apps.set` | the app sets the session's view composes, in order ([viewd](../../viewd/README.md)) |
| `endpoints` | one to `endpoints::ENDPOINTS_MAX` entries `<endpoint>` or `<endpoint>:<rights>`, strictly ascending by `<endpoint>`, a name | none | the endpoints the server's sessions serve, each with the rights a client's badge on it may carry |
| `uses` | one to `endpoints::USES_MAX` entries `<profile>:<endpoint>` or `<profile>:<endpoint>:<rights>`, strictly ascending by `<profile>:<endpoint>`, each part a name | none | the endpoints the session is a client of, each with the rights its badge carries |
| `endpoint_restart` | `keep` or `revoke` | `keep` | what a restart of the server's session does to the profile's endpoint originals: `keep` keeps them, so a client's SEND reaches the next session; `revoke` has each end of the profile's session revoke them, ending every client's SEND, and the next session serves fresh ones, which a client takes by resolving its endpoint again through sessiond ([docs/supervision.md](../../../docs/supervision.md) § Restart Shapes) |
| `clients` | names | none | the profiles of another owner the server admits to its endpoints, beside those image policy's `clients.<profile>` admits |
| `persist` | `owner` or `none` | `owner` | where the session keeps its owner's storage: in the owner's directory under `/data/owners`, so the session waits for that mount, or in its view's memory (`viewd_labels::VIEW_OWNER_IN_MEMORY` in `INIT`), ending with the session and needing no mount ([docs/session-supervision.md](../../../docs/session-supervision.md) § Profiles) |
| `seeds` | one or more names among `sessiond_labels::TEST_SEEDS` but `pwrmgr.shutdown` (`pwrmgr.deny`, `logd.query`, `logd.control`), separated by spaces or tabs, strictly ascending | none | the test seeds the session's view service receives before `INIT` (`NAMED_CAPS`), which it grants to each launch whose image grant names them ([services/viewd/docs/launch.md](../../viewd/docs/launch.md#named-capabilities) § Named capabilities), and which no leader receives itself; the usertest image's test profile alone sets it ([docs/testing.md](../../../docs/testing.md) § Test-image exception) |
| `on_exit` | `end` or `shutdown` | `end` | what sessiond does when the leader exits: the session ends, or sessiond also calls pwrmgr `SHUTDOWN` with its `pwrmgr.shutdown` seed |
| `trust` | one or more of `system`, `machine` and `owner`, separated by spaces or tabs, in that order, none twice, `system` first and always | `system machine owner` for `interactive`, `system machine` for `server` | the trust scopes the session's launches accept ([docs/signing.md](../../../docs/signing.md) § Showing scope): sessiond gives the session's tree the machine scope only when it is named ([docs/session-supervision.md](../../../docs/session-supervision.md) § The machine scope), and the view composes no app of a root the tree does not hold. The system scope cannot be left out: the boot store verifies every process of every tree, so a rule without it would be enforced by the view service alone. No tree holds an owner's root yet (#2172) |
| `administration` | `none` or `machine` | `none` | what of the machine the profile's sessions administer, an interim gate until administrator accounts are designed: `machine` has sessiond hand the session's view the crash-read capability, a read-only root on the whole of `/data/machine/crash`, every owner's cores, as the named capability `crashd.read`, which a launch grants an entry only under a grant that names it; a root vfsd refuses is logged and the session opens without it ([docs/session-supervision.md](../../../docs/session-supervision.md) § Profiles) |

A profile restarts when it states both `restart_limit` and `restart_backoff`, and not when it
states neither. Beside the refusals of the format, a profile is refused:

- when its name is not a name, at line 0;
- when a value holds a carriage return once trimmed, at that line (`ErrorKind::Value`): a value is
  one line of text, in the file and in a machine profile's record alike;
- when its `trust` does not name `system`, at that line (`ErrorKind::Value`), and when it names a
  scope out of order or twice, at that line (`ErrorKind::Order`);
- when it sets `owner`, at that line: an image profile's owner is derived from the profile, never
  stated by it;
- when its `requires` is out of order, or names the profile itself, at that line;
- when an entry of its `endpoints` makes `<profile>:<endpoint>` longer than
  `endpoints::ENDPOINT_NAME_MAX` bytes (`ipc::bootstrap::NAME_MAX`), the longest name a leader's
  granted table carries, or an entry of its `uses` is longer, at that line;
- when its `uses` names the profile itself, at that line: a session is never a client of its own
  profile's endpoints;
- when its `clients` is out of order, or names the profile itself (`ErrorKind::SelfClients`), at
  that line;
- when it sets no `leader`, at line 0;
- for a restart limit without a backoff, or a backoff without a limit, at the line of the one set;
- for a `server` that does not start at boot, at the later of its `preset` and `start` lines,
  since no interface opens a server;
- for a restart on an `interactive` profile, at the earlier restart line: sessiond restarts only a
  server;
- for `endpoints` on an `interactive` profile, at the later of its `preset` and `endpoints`
  lines: only a server serves declared endpoints;
- for `endpoint_restart` on a profile that sets no `endpoints`, at the later of the two lines
  (`ErrorKind::ShapeWithoutEndpoints`), the `endpoint_restart` line when `endpoints` is absent: a
  restart shape acts on endpoints the profile serves;
- for `clients` on a profile that sets no `endpoints`, at the later of the two lines
  (`ErrorKind::ClientsWithoutEndpoints`): the list admits clients to endpoints the profile serves;
- for `endpoints` and `uses` together stating more than `endpoints::LEADER_GRANTS_MAX` (12) entries,
  at the later of the two lines (`ErrorKind::LeaderGrantsPastMax`): the leader's granted table holds
  at most `process_abi::GRANTED_MAX` (16) entries, of which `endpoints::LEADER_GRANTS_RESERVED` (4)
  are sessiond's own entries and the resolver, and the rest a copy of each endpoint capability;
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
  not the client's, no `clients.<profile>` line of image policy lists the client, and the
  profile's own `clients` does not name it;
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
| `clients.<profile>` | names, not naming `<profile>` | no line: only sessions of `<profile>`'s owner, and those `<profile>`'s own `clients` names | the profiles of another owner whose sessions may be clients of the endpoints `<profile>` declares, beside those its own `clients` names |
| `recovery.<id>` | name | no line: the interface has no recovery console | the interface `<id>`'s recovery console: the profile sessiond opens in place of one that uses owner storage while no mount is at `/data/owners` |
| `shutdown_grace_max` | time | `sessiond_labels::SHUTDOWN_GRACE_CEILING_MS` | the clamp on every profile's shutdown grace |
| `machine-config` | `admit`, then optionally `local`, then pins, ascending, 0 to `procmgr_labels::INDEX_ADMIT_MAX` (4), at least 1 without `local` | no line: sessiond opens no provisioning statement | the roots a provisioning statement may be signed under: the pins, and with `local` the boot store's anchor marked `MACHINE_LOCAL`, which procmgr resolves, admitting nothing when the store holds none ([Session Supervision](../../../docs/session-supervision.md#the-machine-scope) § The machine scope) |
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
`clients.<profile>` line admits it or the server profile's own `clients` names it. A machine
profile sets `clients` only when `machine-config.profile-fields` names the key, so a provisioning
statement admits a client of another owner only within what image policy lets it set.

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
(`sessiond_config::MACHINE_GRANTS_PATH`), one file in the format of § Image grants with a second
key beside `grant`: the most a machine grant may give each app and entry in each trust scope
([docs/signing.md](../../../docs/signing.md#scopes) § Scopes).

| Key | Value | Meaning |
|---|---|---|
| `grant` | as an image grant's | the asks a machine grant may give the entry `<entry>` of the app `<identifier>` of a system root |
| `machine-grant` | as an image grant's | the asks a machine grant may give the entry `<entry>` of the app `<identifier>` of a machine root |

The lines are strictly ascending by identifier, then by entry, then by scope, a `grant` line before
a `machine-grant` line, so each app, entry and scope is bounded once (`grants::decode_ceiling`);
an image grants file or a statement's machine grants that holds a `machine-grant` line is refused at
that line, as for any key it does not take. No line bounds an owner root's apps: no machine grant
reaches them. sessiond reads the ceiling as it reads image policy, through procmgr's verified read
alone, and refuses, and logs, one that does not decode; an image with no such file has an empty
ceiling, so a machine grant gives no ask. The sections and the profile fields bound a provisioning
statement's machine profiles (§ Machine profiles), and the ceiling its machine grants (§ Machine
grants).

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

### Machine grants

A provisioning statement's machine grants are files `grants/<profile>.grants` of the statement
(`sessiond_config::STATEMENT_GRANTS_DIR`), one per profile, its name the profile's, in the format
of § Image grants: the asks the machine grants the apps in that profile's sessions, within the
grants ceiling (§ Image policy). Image policy's `machine-config.sections` must name `grants`, or
no machine grant applies. sessiond decodes no machine grant: when image policy names the section
and its grants ceiling decoded, sessiond passes the SHA-512 of the ceiling's body to the view
service of each session whose `trust` names the machine scope, since only those open the
statement (`INIT`'s `VIEW_MACHINE_GRANTS`, beside the statement's verified-index handle). The view
service reads its profile's file through that handle, decodes it with the image grants decoder,
reads the ceiling and takes it only at that digest. A statement that holds no file for the profile
grants nothing in its sessions; one that does not read or decode, or a ceiling at another digest,
is logged, and the session's launches apply its image grants alone.

A machine line names an app by its identifier and no root. It applies to the app of that identifier
in the session only where the ceiling's line of the scope the session's tree gives the app's root
admits it: a `grant` line for a system root, a `machine-grant` line for a machine root, none for
an owner root. Its grant is the asks it and the ceiling's line both hold, each line read with the
asks its own asks cover (`namespace` covers `files`, for one), joined with the entry's image grant,
if any ([viewd Launch](../../viewd/docs/launch.md#the-rules) § The rules). The
view service logs each machine line the ceiling bounds in neither scope when it takes the grants,
and at a launch each ask of the launched entry's machine line beyond the ceiling's line of its
root's scope ([docs/application-model.md](../../../docs/application-model.md#grants) § Grants).

### Spaces

A space is storage with an owner of its own
([docs/filesystem-layout.md](../../../docs/filesystem-layout.md) § Owners), granted to profiles by
name. Two files define spaces, in one grammar: the image's, `/system/config/sessiond/spaces.conf`
(`sessiond_config::SPACES_PATH`), optional, signed in the configuration role and read alone, as
image policy is, and a provisioning statement's member `spaces.conf`
(`sessiond_config::STATEMENT_SPACES_NAME`). The decoder is `sessiond_config::spaces`, and a file
that holds no line defines no space.

| Key | Value | Meaning |
|---|---|---|
| `space` | `<name> <grant> ...`: a name, an entry name (`objsig::app::ident::is_entry_name`), then 1 to `spaces::GRANTS_MAX` (8) grants, each `<profile>` or `<profile>:read`, a profile's name, strictly ascending by the profile's name | the space `<name>`, granted to the profiles named: `<profile>` for read and write, `<profile>:read` for read alone |

The lines are strictly ascending by space name, so each space is defined once, and a file holds at
most `spaces::SPACES_MAX` (8, `ipc::viewd_labels::SPACES_MAX`) of them. Beside the refusals of the
format, a file is refused:

- for a key other than `space` (`ErrorKind::UnknownKey`);
- for a value that is not a name and one to `GRANTS_MAX` grants of their form, at that line
  (`ErrorKind::Value("space")`);
- for grants whose profiles are not strictly ascending, at that line (`ErrorKind::Order`), and for
  a line whose name is not above the line's before it, at that line;
- for more than `SPACES_MAX` lines (`ErrorKind::TooMany`).

The decoder judges the file alone. sessiond judges the grants against the profiles it took, and
logs each refusal:

- **The image's file.** sessiond reads it at start, through procmgr's verified read alone, and
  refuses, and logs, a file that does not decode. A grant must name an image profile taken: a grant
  that names none is refused.
- **A statement's file.** The configuration reader reads `spaces.conf` only when the statement's
  index names it, decodes it as the image's file is decoded, and writes each space as a record
  (§ Machine profiles). sessiond judges the records only when image policy's
  `machine-config.sections` names `spaces`. A grant must name an image profile or a machine
  profile taken. A statement's space whose name the image's file defines, taken or not, is refused:
  the image keeps the name.
- **Grants.** A grant that names no profile taken is refused, as is a grant to a profile granted
  `SPACES_MAX` spaces already, the image's and the statement's together, the image's judged
  first (`spaces::judge_grant`), so no profile is granted more spaces than its session's
  view holds; a space left with no grant is refused, so it is not taken.

A space taken has the owner the owner registry records for its key: kind space, its name, and the
source, the origin (the image or a statement) and the pin of the root that verified the file; a key
with none is given a new random owner, which sessiond records
([owner-registry.md](owner-registry.md) § Rules).

Spaces are fixed when a session opens, and a space reaches only a session whose profile has owner
storage (`persist` other than `none`; a session of a `persist = none` profile holds none). For
each space granted to the session's profile, sessiond asks vfsd for the space owner's directory
(`OWNER_ROOT`) at the grant's rights: `LOOKUP`, `READDIR`, `STAT` and `READ` for `:read`, every
right otherwise. It hands a copy of each root to the session's view service in `SPACES` requests
before `INIT`, and deletes its own; each root ends with the session's vfsd session. A root vfsd
refuses is logged, and the session opens without that space. A session opened before a statement
applied holds none of the statement's spaces ([viewd](../../viewd/README.md)).

### Machine profiles

A machine profile is a file `profiles/<name>.profile` of the provisioning statement
([docs/session-supervision.md](../../../docs/session-supervision.md#the-configuration-reader) § The
configuration reader), in the grammar of § Image profiles, its name the file's stem. Image policy's
`machine-config.sections` must name `profiles`, or sessiond refuses every machine profile of the
statement; every key a machine profile sets must be one `machine-config.profile-fields` names, or
sessiond refuses the profile, and `seeds` is never one. A machine profile is also refused when its
name is an image profile's, taken or refused (when sessiond could not read the image profiles' index
it takes no machine profile), or another machine profile's of the statement, when image policy's
rules over a profile refuse it, as they do an image profile, and when sessiond's own refusals of an
image profile at load (a view service bounded by nothing, a leader with no set, a test seed sessiond
does not hold) refuse it. The rules that span the set (§ The set of profiles) judge the machine
profiles together with the image profiles taken, so a machine profile may require an image profile
and use its endpoints. A file that does not decode as an image profile's does, or that no record
holds, is logged and skipped by the reader, and a statement holds at most `record::PROFILES_MAX`
(16) machine profiles. The statement's spaces (§ Spaces) are records of the same buffer, after the
profiles'.

sessiond decodes no text of the statement. The configuration reader decodes each profile file and
writes it as a fixed-form record into a buffer; sessiond decodes the records alone, under the
parser rule ([docs/testing.md](../../../docs/testing.md) § Fuzzing), trusting no count, length or
mask the reader wrote. The decoder reads each scalar from its offset, each leader and list as the
words its key takes joined by one space, and judges them by the value readers of `profile`, as it
judges a line of an image profile. The layout below is the authority for the record
(`sessiond_config::record`); integers are little-endian.

The buffer is `record::BUFFER_SIZE` (25 pages, 102400 bytes), `RECORD_SIZE` (4096) bytes times
`1 + PROFILES_MAX + SPACES_MAX`: a header page, then up to `PROFILES_MAX` profile record pages, then
`record::SPACES_MAX` (8) space record pages, from `record::SPACES_AT`, a record each `RECORD_SIZE`
bytes. The reader writes the header last.

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic, the bytes `SRPHSTMT` |
| 8 | 2 | Version, 2 |
| 10 | 2 | The count of profile records, 0 to 16 |
| 12 | 2 | The count of space records, 0 to `record::SPACES_MAX` (8) |
| 14 | 4082 | Zero |

A profile record is one page:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic, the bytes `SRPHMPRF` |
| 8 | 2 | Version, 2 |
| 10 | 1 | The name's length, 1 to 64 |
| 11 | 1 | Zero |
| 12 | 4 | The key mask: bit `i` is set when the profile sets the key `i` of `profile::KEYS`, in the order `leader`, `preset`, `start`, `requires`, `memory_max`, `services_share`, `restart_limit`, `restart_backoff`, `hangup_grace`, `private_image`, `debug_opt_out`, `sets`, `endpoints`, `uses`, `persist`, `seeds`, `on_exit`, `trust`, `unsealed`, `endpoint_restart`, `clients`, `log_scope`, `administration`; a bit past the last key, or the bit of `seeds`, is refused |
| 16 | 64 | The name, zero past its length |
| 80 | 1 | `preset`: 1 `interactive`, 2 `server` |
| 81 | 1 | `start`: 1 `open`, 2 `boot` |
| 82 | 1 | `persist`: 1 `owner`, 2 `none` |
| 83 | 1 | `on_exit`: 1 `end`, 2 `shutdown` |
| 84 | 1 | `private_image`: 0 `no`, 1 `yes` |
| 85 | 1 | `debug_opt_out`: 0 `no`, 1 `yes` |
| 86 | 1 | `trust`: bit 0 `machine`, bit 1 `owner`; `system` is always held and is not stored |
| 87 | 1 | `unsealed`: 0 `no`, 1 `yes` |
| 88 | 4 | `restart_limit`, a `u32`, 1 to `profile::RESTART_LIMIT_MAX` |
| 92 | 1 | `administration`: 1 `none`, 2 `machine` |
| 93 | 3 | Zero |
| 96 | 8 | `memory_max`, a `u64` in bytes, a whole number of MiB, 0 for `none` |
| 104 | 8 | `services_share`, as `memory_max` |
| 112 | 8 | `restart_backoff`, a `u64` in milliseconds, 1 to `value::TIME_MAX_MS` |
| 120 | 8 | `hangup_grace`, a `u64` in milliseconds, 0 to `value::TIME_MAX_MS` |
| 128 | 1 | `endpoint_restart`: 1 `keep`, 2 `revoke` |
| 129 | 1 | The entry's length, 1 to 64 |
| 130 | 2 | The identifier's length, a `u16`, 1 to 256 |
| 132 | 256 | The leader's identifier, zero past its length |
| 388 | 64 | The leader's entry name, zero past its length |
| 452 | 2 | The length of `requires`, a `u16` |
| 454 | 2 | The length of `sets` |
| 456 | 2 | The length of `endpoints` |
| 458 | 2 | The length of `uses` |
| 460 | 576 | `requires`, its names joined by one space |
| 1036 | 288 | `sets`, its paths joined by one space |
| 1324 | 768 | `endpoints`, its entries joined by one space |
| 2092 | 1280 | `uses`, its entries joined by one space |
| 3372 | 2 | The length of `clients` |
| 3374 | 576 | `clients`, its names joined by one space |
| 3950 | 2 | The length of `log_scope`, a `u16` |
| 3952 | 144 | `log_scope`, its words joined by one space |

A scalar's field holds a value only when the key mask sets the key; a scalar whose key is not set is
zero, and so are an unset list's length and field and, for an unset `leader`, its lengths,
identifier and entry. A set enumeration or flag holds one of the values above, a set size or time
one its form takes, and a set list a non-empty text of at most its field, with a single space
between words and none at either end, whose words the list's reader takes in the strict order of its
key.

The form is canonical: every byte the format holds at zero is zero, a key not set has its field
zero, and a list's words are joined by one space, so an accepted record is the one encoding of its
profile, and no two records of the same profile differ. sessiond refuses a record whose magic,
version, key mask, name, bytes held at zero, a field, or a rule that spans keys
(`profile::finish`) is out of its form, logs it by its index, and goes on to the next; a header out
of its form refuses every record.

A space record is one page, in the slot of its index from `SPACES_AT`:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic, the bytes `SRPHSPCE` |
| 8 | 2 | Version, 2 |
| 10 | 2 | The line's length, 1 to `record::SPACE_FIELD` (624) |
| 12 | 4 | Zero |
| 16 | 624 | The line: the space's words, its name then its grants as the file gives them, joined by one space, zero past its length |
| 640 | 3456 | Zero |

`record::decode_space` reads the head, checks the bytes held at zero, takes the line as one joined
line, and judges it by `spaces::line`, as the decoder of a spaces file judges a line. A reader
that cannot decode a spaces file logs it and writes no space record.

---

## Relevant Design Documents

| Document | Relevance |
|---|---|
| [docs/session-supervision.md](../../../docs/session-supervision.md) | § Profiles: the files, their roles and validation at load; § Session end: the shutdown grace |
| [docs/application-model.md](../../../docs/application-model.md) | § Grants: the sources of a grant, image grants among them |
| [docs/filesystem-layout.md](../../../docs/filesystem-layout.md) | § Owners: spaces and their owners |
| [docs/limits.md](../../../docs/limits.md) | § Other services: `TIME_MAX_MS`, `RESTART_LIMIT_MAX`, `SPACES_MAX` and `GRANTS_MAX` |
| [docs/testing.md](../../../docs/testing.md) | § Fuzzing and § Bounded verification: the parser rule the decoders meet |

---

## Summarized By

[Session Supervision](../../../docs/session-supervision.md),
[services/sessiond/README.md](../README.md)
