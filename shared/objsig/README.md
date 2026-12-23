# shared/objsig

Codec and verifier of Seraph's signed objects: the signature trailer, the certificate, the trust
store, the enrolled trust store, the trust request, and an app's seal, set and hash tree, whose
formats [docs/signing.md](../../docs/signing.md) specifies byte by byte, and the verification policy
of its § Verification.

`no_std`, no allocation; its one dependency is [`shared/crypto`](../crypto/README.md) (SHA-512,
`ed25519_verify` and `ml_dsa::verify`, and, behind the `sign` feature, their signers). xtask links
it, to sign and to verify each signed object before writing it, and to build trust requests; the
bootloader links it to verify the kernel and every bundle entry and to keep the enrolled store,
procmgr to parse the trust store it receives and verify against it, and init-log-levels and
devmgr-firmware to take the body of a data module through `split`. No stability obligation; internal
code reuse only.

---

## Interface

| Item | Role |
|---|---|
| `split` | Parses a signed object, `body \|\| records \|\| footer`, with every parse check of the format and no signature check; returns the body and its records. A consumer of a data module the bootloader verified takes the body through it |
| `verify` | Verifies a signed object against a `TrustStore` and the caller's `Expectation` (the roles it accepts, the name, the architecture); returns the body with the attributes and anchor of the record that passed, or one `Refusal` |
| `verify_cached`, `CertificateCache` | `verify` with a cache the caller keeps across objects: a certificate whose signature verified is held as the SHA-512 of its issuer key and its bytes, each certificate of a chain under its own issuer's key (`CERTIFICATE_CACHE_LEN`, 8, the oldest replaced first), and the same pair is not verified again ([docs/signing.md](../../docs/signing.md) § Verification) |
| `TrustStore::parse` | Parses and checks a whole trust store; `anchor` finds an anchor by key id and `is_revoked` a revoked key id, each by binary search |
| `composite::{verify, public_key, sign}` | The composite signature of Ed25519 and ML-DSA-65 ([docs/signing.md](../../docs/signing.md) § Composite Signature): `verify` refuses a signature either half of which fails; `public_key` and `sign`, from the 64-byte secret of both halves' seeds, compile with the `sign` feature alone, which only a host tool enables, as [shared/crypto](../crypto/README.md)'s |
| `Attributes`, `Certificate` | Decode and encode the signed attributes and the certificate, of version 2 or of version 3 with its identifier prefix (`cert::Version`, read from the domain tag); a record's certificates are a `Chain` of 0 to 2 (`trailer::MAX_CERTIFICATES`) in chain order; a parsed certificate, record or anchor borrows its keys and signatures from the bytes it was parsed from, so no 2 to 5 KiB copy lands on a loader's stack |
| `encode_trailer`, `TrustStore::encode` | Write a trailer and a store into a caller's buffer, for the host signer |
| `embed::{MARKER, Embedded, find}` | The layout that embeds a trust store in a bootloader image, `MARKER` (16 bytes) `\|\| len` (`u32` LE) `\|\| store`, and `find`, which locates the one `Embedded` store in an image's bytes |
| `key_id` | The key id of a composite public key: the first 16 bytes of the SHA-512 of all 1,984 bytes |
| `prefix::{is_prefix, is_prefix_field, lies_under}` | The identifier prefix's form (empty, or up to 64 bytes of identifier components joined by single `.`), and a 64-byte prefix field that holds one with NUL bytes after it, which the certificate's parse checks, and the rule by which a name lies under a prefix, at a component boundary alone, which the verifier applies to each link of a chain and to the signed name ([docs/signing.md](../../docs/signing.md) § Certificate Format, Prefix) |
| `enrol::{EnrolledStore, TrustRequest, Lock, merge, apply, authorize, migrate}` | The trust store enrolled in firmware storage and the trust request that changes it ([docs/signing.md](../../docs/signing.md) § Trust Store): each type parses and encodes its format; `merge` writes the store a boot runs on from the built-in and the enrolled store (both stores' anchors, the enrolled pinned roots whose keys are held, both stores' revoked key ids, the built-in floor); `apply` writes the enrolled store a request gives, or reports that it changes nothing or passes the bound (`MAX_ANCHORS`, 16; `MAX_REVOKED`, 396; `MAX_KEYS`, 17; `MAX_STORE_LEN`, 8,105 bytes), and `authorize` names what may authorize it under the lock; an enrolled store and a request of version 2 carry the lock (`Lock`), and the store pins its roots, each key in a key file (`pin`, `key_file_key`) that a request of version 2 carries; `migrate` writes version 2 from version 1 under a `machine_id`. `REQUEST_NAME` is the name a request is signed under in the enrolment role |
| `app::{Seal, Set, Listing, verify_seal}`, `app::tree`, `app::store` | An app's signed formats ([docs/signing.md](../../docs/signing.md) § Seals and Sets): `Seal::parse` and `Set::parse` check a root, `locate` finds a line, an entry's executable or a row in the root or names the sub-listing that holds it, and `Listing::open` takes a sub-listing only under its reference's length and SHA-512; `seal::encode_root`, `encode_listing` and `listing_fit`, and the set's, write them; `ident` judges the name forms; `tree::tree_root` computes a file's hash tree root, which the line of a file over one block (4,096 bytes) carries whatever its role, `tree::Geometry` its shape and `tree::stored` the tree file kept for it; `store` names an app's directory in a store and the files it holds beside the app's own (the seal, its sub-listings, the manifest, the tree files under `seal.tree`), and refuses a line path that would stand in for them ([docs/application-model.md](../../docs/application-model.md) § Stores and sets); `verify_seal` verifies a seal under the root pin and the identifier its caller expects, passing over a record of another root or whose chain's prefixes exclude the identifier or a group, and parses the root only once a record's signature has verified |
| `index::{Index, Names, encode, encode_as}` | The signed index of a configuration or drivers directory ([docs/signing.md](../../docs/signing.md) § Configuration) and of the bootstrap bundle (§ Which Stage Verifies What): `Index::parse_as` checks the format (one line per file, `\n`-terminated: a name, a space and the lowercase hex SHA-512 of the file's body (`body_digest`); names strictly ascending byte for byte) under a names rule, `Names::Directory` (a canonical path component, never `index` itself; `Index::parse`) or `Names::Bundle` (`init` or a canonical install path); `Index::contains` and `names` give the set, `Index::matches_digest` compares a body's digest with its line, and `encode` and `encode_as` write it, refusing what the parser refuses |
| `index::{Statement, encode_statement}` | The index of a machine's provisioning statement ([docs/signing.md](../../docs/signing.md) § Scopes): a first line `sequence <n>`, a `u64` in decimal with no leading zero, then an index under `Names::Statement`, whose names are relative paths, one or more canonical components separated by single `/` (`name_is_relative_path`), never `index` itself, each joined to the statement's directory its member's install path, which a signature names only within `NAME_MAX`; `encode_statement` writes it |
| `trust::{parse_trust_file, encode_trust_file, AnchorSet, Scoped, Anchors, root_usage, root_holder, Holder, SET_MAX}` | A trust file and a process tree's anchor set (docs/signing.md § Scopes): `parse_trust_file` takes one anchor in the trust store's layout whose usage holds the app role and nothing but it and `CERTIFY`, whose flags are zero and whose label is a nonempty UTF-8 name; `AnchorSet::parse` takes at most a count, and at most `SET_MAX` (16), of such roots in strictly ascending key-id order, none sharing a key id with a root of the boot store (any `Anchors`) under another key; `Scoped` is the boot store with a set beside it, its anchors the store's first, a set root's usage held to the app role, the store's revocations and floor for both; `root_usage` is the usage a set of anchors gives a pinned root, which procmgr's seal cache compares; `root_holder` is the anchor that holds a pinned root and which `Holder` keeps it, the store first, then the set, and none for a root the store revokes, which procmgr's identity reply and `QUERY_ROOT` map to a trust scope and label |

A `Refusal` is a parse error, `Untrusted` when no record names an anchor of the store (by
`signer_key_id` without a certificate, by the first certificate's `issuer_key_id` with one), or the
`RecordFailure` of the first record that names one and fails a check.

Every parser is a total function over an arbitrary byte slice: it reads byte-wise and only inside
the slice, never panics, and refuses anything the format does not define. Every encoder refuses
what the parsers refuse, so what it writes parses.

The parsers read bytes before any signature over them is checked, so they carry the parser rule's
property and its three drivers ([docs/testing.md](../../docs/testing.md#fuzzing) § Fuzzing, §
Bounded verification). The property, `property::objsig_holds`, holds `split`, `Attributes::parse`,
`Certificate::parse`, `TrustStore::parse`, `EnrolledStore::parse`, `TrustRequest::parse`, and
`Index::parse_as` under each names rule, `Statement::parse`, `parse_trust_file` and
`AnchorSet::parse` beside a store the input crafts, which may give a key id another key as no
`TrustStore` can, to their documented contracts on any input; a second,
`property::app_holds`, holds the app formats' parsers, the name forms, the hash tree and the prefix
check to theirs. Its drivers are the fuzz target `objsig` (`xtask/fuzz/targets`), which starts from
the seeds under `fuzz/objsig/seeds/`; the replay of those seeds and any `fuzz/objsig/regressions/`
in the crate's tests; the fuzz target `objsig-app` and its seeds under `fuzz/objsig-app/seeds/`,
replayed likewise; and the Kani proofs in `trailer.rs`, `attrs.rs`, `cert.rs`, `prefix.rs`,
`store.rs`, `enrol.rs`, `trust.rs`, `name.rs` and each file of `app/`, whose module comments
state their bounds and how they compose into the property; `trust.rs`'s prove a trust file's usage
rule and a set's count, and `name.rs`'s the relative-path rule of a statement's names up to 4 bytes.
The index's parse has no proof: a consumer parses only a body whose signature has verified, and one
line is at least 131 bytes, so a proof would reach no input of more than a line or two; the fuzz
target covers it.

`MAX_RECORDS` (8), `MAX_CERTIFICATES` (2), `CERTIFICATE_CACHE_LEN` (8) and the enrolled store's
`MAX_ANCHORS` (16), `MAX_REVOKED` (396) and `MAX_KEYS` (17) are the crate's bounds beside the
formats' field widths ([docs/limits.md](../../docs/limits.md)); the codec holds no array sized from
a count.

## Tests

The host tests (`cargo xtask test`) pin each format's layout to the specification, round-trip every
encoder through its parser, refuse each malformed field with its own error, and check every
verification outcome: a record of a root, of a certified key and of a three-key chain passing, the
object passing on any one record, and each `RecordFailure`. A record or a certificate whose
composite signature has either half invalid, the other valid, is refused. A flip of a bit of a
signed object is refused (every bit outside its keys and signatures, a sample of the bits inside
them), and seeded random mutations and noise are refused without a panic. The tests sign with the
composite signer, whose halves `shared/crypto` tests against their reference vectors, and test that
each half is the primitive's signature under the stated context.

---

## Source Layout

```
shared/objsig/
├── Cargo.toml                  # Workspace member; no_std library
├── README.md
├── fuzz/
│   ├── objsig/
│   │   └── seeds/              # Checked-in inputs of the `objsig` fuzz target
│   └── objsig-app/
│       └── seeds/              # Checked-in inputs of the `objsig-app` fuzz target
└── src/
    ├── lib.rs                  # Kinds, architectures, usage masks, key ids, errors
    ├── app/                    # An app's seal, set, sub-listings, name forms, hash
    │                           #   tree and prefix check, a store's names (store.rs);
│                           #   the proofs of each step
    ├── attrs.rs                # Signed attributes; the proofs of their parse
    ├── cert.rs                 # Certificate; the proofs of its parse
    ├── composite.rs            # Composite signature: Ed25519 and ML-DSA-65
    ├── embed.rs                # Trust store embedded in a bootloader image: marker, find
    ├── enrol.rs                # Enrolled trust store, trust request, merge and apply;
    │                           #   the proofs of their parse
    ├── index.rs                # Signed index of a configuration directory, of the
    │                           #   bundle, and of a provisioning statement
    ├── name.rs                 # Name forms: a component, an install path, a relative
    │                           #   path; the proofs of the relative path
    ├── prefix.rs               # Identifier prefix: its form, a name under it; the
    │                           #   proofs of both
    ├── property/               # The parsers' contract as properties, `app.rs` the app
    │                           #   formats' (host tests, proofs and fuzzing only)
    ├── store.rs                # Trust store; the proofs of its parse
    ├── trust.rs                # Trust file, anchor set, scoped anchors; the proofs of
    │                           #   their checks
    ├── trailer.rs              # Signed object: split, records, trailer encoder; the
    │                           #   proofs of its parse
    ├── verify.rs               # Verifier and its policy
    ├── wire.rs                 # Byte-wise little-endian reader and writer
    └── testutil.rs             # Test keys and fixture builders (tests only)
```

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/signing.md](../../docs/signing.md) | Threat model, formats, trust store, verification, verifier discipline |
| [shared/crypto/README.md](../crypto/README.md) | SHA-512, Ed25519 and ML-DSA-65 verification and signing |
| [docs/coding-standards.md](../../docs/coding-standards.md) | Formatting, naming, safety rules |

---

## Summarized By

None
