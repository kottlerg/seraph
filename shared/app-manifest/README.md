# shared/app-manifest

The decoder of an app's manifest ([Application Model](../../docs/application-model.md)
§ The manifest), and the check that a decoded manifest agrees with the app's seal.

---

## Source Layout

```
app-manifest/
├── Cargo.toml
├── README.md
├── fuzz/app-manifest/
│   └── seeds/              # Checked-in fuzz inputs, replayed by `cargo xtask test`
└── src/
    ├── lib.rs              # Manifest, Entry, Declarations, Entries, Error, ErrorKind, the bounds
    ├── field.rs            # Field, Forbidden, FORBIDDEN_KEYS, forbidden_key
    ├── forms.rs            # The values' forms: Ask, Compat, Tokens, check
    ├── decode.rs           # The decoder's step over one line, and its state
    ├── agree.rs            # agree, Disagreement
    └── property.rs         # manifest_holds and the proofs (test, kani and fuzzing builds only)
```

`no_std`, no allocation: a decoded manifest borrows its text, and its accessors read it again.
Depends on [`shared/objsig`](../objsig/README.md), for the seal's name forms, `Presents`,
`Callers` and the parsed seal root, and on [`shared/svc-grammar`](../svc-grammar/README.md),
for the line grammar; objsig never depends on this crate. Host-tested (`cargo xtask test`).

---

## Grammar

A manifest is at most `MANIFEST_MAX` (65,536) bytes, the most one verified read of procmgr returns,
of tab, line feed, carriage return and printable ASCII, read as svc-grammar's `key = value` lines.
The app's fields come first; each `entry = <name>` line opens an entry, and the lines after it, up
to the next, are its fields. Each field is stated at most once for the app and once per entry.

| Field | Of | Value | Default |
|---|---|---|---|
| `groups` | the app | identifiers, at most `GROUPS_MAX` (255) | none |
| `provides-compat` | the app | `share/<c>` or `etc/<c>`, `<c>` one path component | none |
| `entry` | | an entry name; opens an entry | |
| `exec` | an entry | a relative path in the app's tree; required | |
| `presents` | an entry | `terminal`, `display` or `none`; required | |
| `callers` | an entry | `leader` or `any` | `leader` |
| `hidden` | an entry | `yes` or `no` | `no` |
| `interpreter` | an entry | `yes` or `no` | `no` |
| `storage` | an entry | `yes` or `no`: declares the app's container | `no` |
| `settings` | an entry | `yes` or `no`: declares the app's own settings | `no` |
| `asks` | an entry | asks (below) | none |
| `views` | an entry | identifiers of the apps whose trees the entry holds | none |
| `compat` | an entry | `tmp` | none |

The forms are objsig's: an identifier (`objsig::app::ident::is_identifier`), an entry name
(`is_entry_name`) and a relative path (`is_path`). A list is one or more tokens separated by
spaces or tabs, strictly ascending in the seal's key order (`ident::key_cmp`, so no token
repeats); the entries are ascending by name in the same order, at most `ENTRIES_MAX` (255). Both
bounds are the seal's one-byte counts, so every count the decoder takes fits a seal. The seal's
root has a bound of its own, `objsig::app::listing::ROOT_MAX` (32 KiB), which a manifest of long
names, with its file lines, can pass under `MANIFEST_MAX`: the packer refuses a manifest on any
error of `encode_root`, which returns `BufferTooSmall` for such a root in a buffer too short to
hold it, as one of `ROOT_MAX` bytes is, and `App` in one that holds it.

An ask is one of the words `designated`, `files`, `namespace`, `namespace:read`, `home`,
`commands`, `temp`, `runtime` and `pty`; `volume:<name>` or `space:<name>`, `<name>` of the
entry name's form; or a named capability `<service>.<name>`: at most `CAPABILITY_MAX` (64) bytes,
svcmgr's longest registry name, of two or more components separated by `.`, each of `a` to `z`,
`0` to `9`, `_` and `-`. `ask(token)` reads one ask, as the decoder reads each token of `asks`;
a reader of asks outside a manifest (sessiond's image grants) shares it, so the vocabulary has one
reader.

Every other key is refused, `defaults`, `serves`, `requires` and `handles` among them, whose
meaning their consumers define (the document's § The manifest).

---

## Refusals

`Manifest::decode` refuses at the first rule the text breaks, with its 1-based line
(`Error { line, kind }`): `TooLong` (line 0), `NotAscii`, `MissingEquals`, `UnknownKey`,
`Forbidden`, `Placement` (an app's field after the first entry, an entry's before it),
`DuplicateKey`, `Missing` (an entry without `exec` or `presents`, at its `entry` line),
`Value`, `Order` and `TooMany`.

What a manifest never carries is refused by name, as `Forbidden`:

| Forbidden | Refused |
|---|---|
| `StoragePath` | a token that begins with `/`, or holds one in a field other than `exec` and `provides-compat`; the keys `path`, `cwd`, `state`, `cache`, `mount`, `namespace` |
| `DeviceClass` | an ask under `devmgr.`; the keys `class`, `device`, `devices` |
| `OomRank` | the keys `oom-rank`, `oom-stop`, `rank`, `stop-source` |
| `Priority` | the keys `priority`, `sched-max`, `nice` |
| `Account` | the keys `account`, `user`, `owner`, `uid` |
| `Grant` | an ask that ends in `:grant`; the keys `grant`, `grants`, `ceiling`, `seed` |

A key is compared with ASCII letters folded to lower case and `_` read as `-`, so svcmgr's
recipe keys (`sched_max`, `oom_stop`, `stop_source`) are refused too; any other key, one near
a forbidden key among them, is `UnknownKey`.

---

## Agreement with the seal

`agree(&manifest, &seal)` compares a decoded manifest with the app's parsed seal root
(`objsig::app::Seal`) in one walk: the groups, then the entries by name, and for each its `exec`,
`presents`, `hidden`, `callers` and `interpreter`. It returns the first `Disagreement`. The
seal alone states the identifier, the version, `library`, `runs-unsealed` and an interpreted
entry's interpreter.

---

## Consumers

| Consumer | Use |
|---|---|
| The view service | Decodes the manifest procmgr returns under the seal it verified, checks it against that seal, and reads the launched entry's asks, views and compatibility names; it reads the declarations once [#2144](https://github.com/kottlerg/seraph/issues/2144) builds them |
| xtask's packer (#2130) | Decodes an app's manifest and checks that it agrees with the seal the packer encodes, before it signs; the one exception is the programs test set's `DISAGREEING_APP`, whose manifest disagrees with its seal on purpose and which the image builder seals through `pack_unagreed`, a test-set path no shipped app takes |

---

## Fuzzing and proofs

The property `property::manifest_holds` checks the decoder against the property's own reading of
the grammar, the ask reader, the accessors of a taken manifest, and the agreement check against
seals encoded from it, one compared field changed at a time. The fuzz target `app-manifest`
(`xtask/fuzz/targets`) drives it, a unit test replays `fuzz/app-manifest/` on every
`cargo xtask test`, and the `proofs` module proves, on short inputs, the decoder's step from any
state, each token form, the ask reader, and one step of a list's walk
([docs/testing.md](../../docs/testing.md) § Fuzzing, § Bounded verification).

---

## Summarized By

[Application Model](../../docs/application-model.md)
