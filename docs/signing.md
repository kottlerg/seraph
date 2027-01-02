# Signing and Chain of Trust

How Seraph establishes that every object it boots and every image it runs was produced by a key the
system trusts: the threat model, the signed-object and certificate formats, the trust store, the
stage that verifies each object, and the discipline every verifier follows.

---

## Scope

This document is authoritative for:

- The threat model of the chain of trust: what it defends against and what it leaves to other
  mechanisms.
- Which stage verifies which object, and against what.
- The signed-object format (the trailer), the certificate format, the trust-store format, and the
  canonical form of the hashed bytes.
- The verification algorithm and the policy it applies.
- The verifier discipline every verifying stage follows.
- The policy-bearing configuration files, their consumers, and the signed index of a configuration
  directory.
- Where keys live, how objects are signed, and what the trust store holds.
- The boot chain's lock in the enrolled store, and the key files of the store's roots.
- The trust scopes (system, machine and owner), where each scope's roots are held, the anchor set
  of a process tree, and how an identity's scope is shown.
- The seal and the set of an app, the identifier's name form, and the creation of code no key
  signed.

The cryptographic primitives (SHA-512, Ed25519 verification, key generation and signing) are
specified in [shared/crypto/README.md](../shared/crypto/README.md). The bootloader's boot steps are
specified in
[core/boot/docs/boot-flow.md](../core/boot/docs/boot-flow.md), procmgr's creation interface in
[services/procmgr/docs/ipc-interface.md](../services/procmgr/docs/ipc-interface.md), and the
platform's firmware baseline in [platform-requirements.md](platform-requirements.md). What an app,
its identity and an unsealed agent are is specified in [application-model.md](application-model.md).

---

## Implementation Status

The primitives exist: [`shared/crypto`](../shared/crypto/README.md) provides `ed25519_verify`,
`ml_dsa::verify` and `Sha512`, tested against known-answer vectors, Wycheproof, and reference
vectors computed with OpenSSL, and, behind its `sign` feature, the key generation and signing that §
Signing requires of it (`ed25519_public_key`, `ed25519_sign`, `ml_dsa::public_key`, `ml_dsa::sign`),
tested against the same reference vectors and the verifiers. The composite signature of § Composite
Signature, the formats of § Signed Object Format, § Certificate Format and § Trust Store, and the
verification of § Verification, are implemented and host-tested in
[`shared/objsig`](../shared/objsig/README.md), which xtask and the bootloader link; its `sign`
feature, which enables `shared/crypto`'s, composes the signers. xtask, the host signer, enables the
feature, and core/boot enables it as a dev-dependency only, since its host tests sign fixtures.
xtask's keys and signing of § Signing are implemented: every build signs the kernel, every ELF image
of the root filesystem outside an app store, the files of its data trees and the data files the
bundle lists name, each once, in the sysroot, under the role set and the name of § Signed
Attributes, the configuration files of § Configuration with the index of each of their directories,
the index of each drivers directory (§ Configuration, Directory index), the image store and the
image set (§ Seals and Sets), and in a services-layer image or a test image the test sets and their
stores, composes the ESP by copying the installed files, builds the trust store at the path §
Signing names, and embeds it in the bootloader. The bootloader verifies the kernel and every bundle
entry against that store, each entry under `/system/config/` but a platform table in the
configuration role, the boot policy and the bundle's index in boot-configuration too, refuses a
bundle whose entries are not the ones its signed index names with their bodies (§ Which Stage
Verifies What) or that lacks the boot-time policy (§ Configuration), and hands the store to procmgr
(§ Trust Store), which parses it and keeps it. procmgr verifies every image it creates against that
store before it parses it (§ Verifier Discipline), under its creator's signature policy and the name
the creator gives (§ Signature Policy in procmgr), and verifies a data file in the data role, a
configuration file in the configuration role, a file of a machine role in that role, or a driver
image in the driver role for a reader whose policy loads drivers, at its reader's request, and
returns the pin of the root that verified it (`procmgr_labels::READ_VERIFIED`, § Verifier
Discipline), which svctest's `procmgr_read_verified` phase exercises on both architectures, which
devmgr uses for the platform description tables and for the drivers directory's signed index and
each driver image it names, whose declaration devmgr reads from the verified copy before it binds
the driver, and which svcmgr uses for its service recipes and device class files, read through each
directory's signed index (§ Configuration). procmgr also verifies an app's seal in the app role, and
checks a file the seal lists against its line, at the request of a reader whose policy holds the app
role (`procmgr_labels::READ_APP_FILE`, § Seals and Sets), and at a create from an app's entry
(`CREATE_FROM_APP`), which svctest's `procmgr_app_read` and `procmgr_app_create` phases exercise
on both architectures. The right that § Signature Policy in procmgr describes,
to create from an image no record verifies, is `CREATE_UNSEALED` (§ Code with no signer): only a
process of an entry whose seal carries `runs-unsealed`, below the leader of a session whose profile
sets `unsealed = yes`, or an agent of one, holds it, and no profile the default image ships sets it.
svctest's `procmgr_app_create` phase creates an agent, and is refused the create from svctest, from
an entry without the attribute, from the leader and from the entry outside such a tree, on both
architectures.
`cargo xtask test signing` boots each refusal on both
architectures: a tampered kernel, a tampered bundle entry, a validly signed driver added to the
bundle under a name its index does not hold, a bundle entry validly signed over a body other than
its index line's, a revoked intermediate, a bundle without its boot-time policy, a policy signed by
a key not trusted for the configuration role, a policy signed in machine-configuration, and a boot
module signed under a certificate with a prefix and roles other than app in the bootloader; a policy
signed in boot-configuration below the floor, which boots, beside a service signed below it, which
procmgr refuses; a tampered service, one signed without a role its creator's policy admits and one
signed by an untrusted key in procmgr, beside a kernel and a service whose untrusted record both
verifiers skip; a drivers-directory driver whose declaration note is tampered with and one unsigned,
each refused at devmgr's verified read of its declaration, and a drivers index that omits a present
driver and names a missing one beside a driver validly signed over a body other than its index
line's; configuration files tampered with, unsigned, signed by a key not trusted for the
configuration role, or signed in machine-configuration or boot-configuration, a service signed by a
key trusted for configuration alone, a recipe validly signed over a body other than its index
line's, and a directory index that names a missing file and omits a present one; and the indexes of
both configuration directories and of the drivers directory tampered with; and a three-key chain
both verifiers accept, beside chains procmgr refuses: through a revoked intermediate, from a root
that certifies signing with no certificate, from an intermediate signing, under a certificate
another key issued, and under a certificate with a prefix and roles other than app
([testing.md](testing.md) § Gating, Signature refusals). The bootloader keeps the machine's security
floor in a boot-services-only UEFI variable, raises it, and refuses itself below it (§ Rollback
Floor); `cargo xtask test rollback` boots the floor written, raised, and refusing an older
bootloader on both architectures ([testing.md](testing.md) § Gating, Rollback floor). The bootloader
keeps the enrolled trust store in firmware storage and applies trust requests to it (§ Trust Store);
`cargo xtask test enrolment` boots a root enrolled by a signed request and by one confirmed at the
console, a request refused at the timeout and by the commit rule, and the build's roots revoked, on
both architectures ([testing.md](testing.md) § Gating, Root enrolment). The local signer of §
Configuration is design intent, not yet implemented.

The trust design this document states beside the system as built is design intent, not yet
implemented: each statement of it is marked where it is made, and the table names the Issue that
builds each part. The PR that builds a part removes its row and its marks.

| Part | Issue |
|---|---|
| The local signer and its `MACHINE_LOCAL` root (§ Configuration) | #1416 (v0.5.0) |
| Owner scope: owners' trust directories and sets (§ Scopes) | #2172 (v0.5.0) |
| The project root and release signing (§ Roots) | #1073 (v0.9.0) |

[boot-media.md](boot-media.md) states why one object carries one signature, and how the bundle
lists in configuration choose the bundle's entries.

---

## Principles

Implemented, apart from the right in the third principle and the owner scope of the fourth, which
are design intent, not yet implemented (§ Code with no signer, § Scopes).

- **Verify at the loader.** An object is verified by the stage that turns its bytes into running
  code or into input that code trusts: the bootloader for what it loads, procmgr for every image it
  creates. procmgr is the only runtime loader
  ([process-lifecycle.md](process-lifecycle.md) § Steady-State Process Creation) and the only
  holder of the trust store at run time, so it is the only runtime verifier of signatures: a process
  that reads a data file as trusted input, or a driver image's declaration, has procmgr verify it
  and parses only the body procmgr returns. Every other check a consumer makes is a hash check
  against a hash under a signature procmgr verified: svcmgr's and devmgr's of a file against its
  directory index's line (§ Configuration), and the view service's of each block of an app's tree
  under `/apps/<identifier>` against the line of the seal procmgr verified, and of the seal's own
  files whole, the seal object's body against its seal hash and a sub-listing against its root
  reference, the trailer left to procmgr (§ Seals and Sets;
  [services/viewd/docs/apps.md](../services/viewd/docs/apps.md)).
- **The kernel verifies nothing.** The kernel provides mechanism only; it parses no signature and
  holds no key.
- **The right to run an unverified image is a capability**, held on procmgr's record of the
  creator, never a flag a caller asserts ([capability-model.md](capability-model.md)). The right
  is `CREATE_UNSEALED`, and what it creates runs as an agent of its creator, under its creator's
  view (`INHERIT_VIEW`), holding nothing its creator does not (§ Code with no signer).
- **A root counts only in its scope.** A root of the boot store is trusted for the roles its usage
  holds; a machine root counts for the app role alone, and only in the process trees given it, and
  by design intent so does an owner root (#2172) (§ Scopes).
- **The deployer decides which roots a system trusts.** The project's root, when one exists, is one
  root among any number; a deployer may add roots beside it or replace it.
- **No private key enters the work tree.**

---

## Threat Model

The attacker can write the storage the system boots and runs from: the EFI System Partition (ESP),
the bootstrap bundle on it, and the root filesystem. The attacker does not hold a private key the
system trusts. Firmware, the bootloader once it runs, the kernel, init, memmgr and procmgr are
trusted to execute as built. Design intent (§ Scopes): the holder of a machine or an owner root,
whose key the system trusts in that scope alone, is an attacker against every other scope and every
process tree not given the root; and an app whose seal declares `runs-unsealed` hands what it
holds to code it runs (§ Code with no signer).

| Threat | Defence | What remains |
|---|---|---|
| **Tampering.** Change the bytes of a signed object. | The signed attributes carry the SHA-512 of the body and the body's length; the verifier hashes the bytes it will load. | None within the chain. |
| **Signature substitution.** Copy a valid record onto another body. | The record signs the body's hash, so it verifies only over the body it was made for. | None. |
| **Object swap.** Put one legitimately signed object where another is expected (a signed program in place of a service, `fatfs` in place of `procmgr`). | The signed attributes carry the object's roles and name; the verifier requires a role its caller accepts and the name it is loading. | An image packed with a test harness in its `init` slot carries the harness signed `init` (§ Signing); a system whose store trusts the key that signed that image boots the harness if it is copied into its own `init` slot. |
| **Replay.** Replace an object with an older, legitimately signed one that has a known vulnerability. | The signed attributes carry a security version; the trust store sets a floor, a key's certificate bounds the versions it may sign, and a compromised key is revoked. The floor binds the release-line roles alone (§ Rollback Floor). A machine statement's freshness is its index's `sequence`, which sessiond holds against the floor it records in machine state and the highest a session of this boot was started on, and it is that of the machine set the statement holds; an owner's set is held by its own `sequence`, by design intent (#2172) (§ Seals and Sets, § Scopes). | An older signed provisioning statement restored while the system is off, its machine set with it, is accepted: the statement's floor, kept in machine state, is restored with it by the same writer; until the local signer's counter ([#1416](https://github.com/kottlerg/seraph/issues/1416)). Without Secure Boot, a whole older image boots whose bootloader ignores the machine's floor in firmware storage (§ Rollback Floor); with it, every Seraph bootloader the firmware admits refuses itself below that floor. A platform whose firmware refuses the floor's write, or fails its read, never raises the machine's floor, so there even under Secure Boot a whole older image boots, its bootloader carrying its own lower floor. On riscv64 and on x86_64's OVMF built without SMM the running system can lower or delete the machine's floor, with the same result (§ Rollback Floor). |
| **Key compromise.** Steal a signing key. | A key signs only the object roles and security versions every link of its chain allows; the chain is at most three keys deep, a root, at most one intermediate and the signing key; each certificate's identifier prefix lies under its issuer's; a revoked key id at any link refuses the record; a certificate with a prefix holds the app role alone (§ Certificate Format). An app key's prefix keeps it to its party's identifiers in the seals it signs: a record whose chain's prefixes exclude the seal's identifier or a group is passed over (§ Verification); procmgr verifies seals so at a reader's request (`READ_APP_FILE`) and at create (`CREATE_FROM_APP`). | An intermediate's compromise is that of every key it certifies, which revoking its key id retires. Revocation reaches a system whose bootloader carries the updated trust store, or that has applied a trust request revoking the key id (§ Trust Store). A key trusted for the enrolment role enrols roots on every system that trusts it, so its compromise is that of the systems' stores. A locally generated root's compromise is its builder's own risk. |
| **Verifier bypass.** Reach a path that loads without verifying, or that continues after a failed check. | Every check has one exit on failure and no fallback; the verifier returns the body only on success, and loaders read only what it returns. | None. |
| **Carrier confusion.** Duplicate, nested, truncated or malformed trailers, or bytes after the trailer. | The footer and every record parse strictly; any parse error rejects the whole object; a body that itself ends in a trailer is rejected. | None. |
| **TOCTOU.** Change the bytes between verification and use. | The verifier reads the object once into memory no other process can write, verifies that copy, and the loader parses and loads only from it. | None. |
| **Trust-store substitution.** Replace the roots the system trusts. | The built-in trust store is built into the bootloader; replacing it means replacing the bootloader. The enrolled store lies in a variable boot services alone reach, which the running system cannot write where the firmware confines its variable store (§ Trust Store, The effective lock), and changes only by a trust request that a key the store trusts signed in the enrolment role, or that someone at the console confirms after seeing each change (§ Trust Store). The enrolled store holds root pins, and the bootloader uses a root's key file only when its SHA-512 equals the pin, so a changed key file makes no other key trusted. | Without Secure Boot, an attacker who can write the ESP replaces the bootloader and its roots: the chain is as strong as the ESP's integrity (§ Secure Boot). Someone at the console who confirms a request an attacker placed on the ESP enrols its roots. An attacker at the firmware's shell can delete the enrolled store, and its revocations with it; on riscv64 and on x86_64's OVMF built without SMM so can the running system, which can also enrol roots in it for the boots after it (§ Trust Store, The effective lock). An ESP writer who deletes or changes key files makes their roots unusable, a denial, and blocks no signed revocation. |
| **Lock rollback.** Loosen the boot chain's lock (whether Secure Boot is required, who may enrol roots, whether the debug knobs apply) by putting back an older signed object. | The lock is in no signed object a storage writer can put back: it lives in the enrolled store and the built-in store, the boot runs under the stricter of the two, read once the floor check has passed and before any trust request, and the variable's lock loosens only by a request signed under its `lock_root` that names this machine's `machine_id` and `generation`, which the loosening raises, so no request replays (§ Trust Store). | An attacker at the firmware's shell who deletes the variable drops the lock to the built-in one. On riscv64 and on x86_64's OVMF built without SMM the running system can rewrite the variable, so the lock there is no boundary (§ Trust Store, The effective lock). |
| **Scope widening.** A machine or an owner root signs software that runs outside its scope (a service, a driver, an app in another owner's session), or an app takes another party's identifier. | Built for the machine scope, the identity reply's scope and label, and the shell's and the log viewer's listing of them; design intent for the owner scope (#2172) and the attention screen (#2166): a machine or an owner root counts for the app role alone, only in the process trees sessiond gives it, and never under a boot-store root's key id with another pin (§ Scopes); an identifier lies under every prefix of the chain that signed its seal (§ Certificate Format); an identity shown to a person carries its root's scope and label from trust material (§ Showing scope). | Two roots of different scopes may sign one identifier; a session holds one of them, and a person tells them apart by scope and label. A machine grant names an app by identifier, so it would reach a machine root's app of an image app's identifier in a session that lacks the image's app; the view service applies it only where image policy's grants ceiling admits the identifier in the scope of the app's root, and never to an owner root's app ([Application Model](application-model.md) § Grants). |
| **Unverified code.** Run code no trusted key signed. | Only a process of an entry whose seal carries `runs-unsealed`, in a process tree its profile flags and below its leader, creates unsealed code, which runs as an agent of its creator, under its creator's view and with nothing more (§ Code with no signer). | An agent holds everything its creator's view holds: a creator that runs code an attacker supplied hands it that view. |
| **Configuration tampering.** Change a policy-bearing configuration file (`/system/config/svcmgr/services/*.svc`) so a verified binary runs under altered policy. | Each policy-bearing file is signed in the configuration role, which no binary is accepted in, and its consumer has procmgr verify it before it parses it (§ Configuration). | None within the chain. |
| **Bundle entry removal, addition or mixing.** Drop an entry from the unsigned bundle container, add a signed boot module to it (a driver devmgr would run from the bundle), or put back an entry of another signed bundle. | The bundle's signed index names `init` and every other entry with the SHA-512 of its body; the bootloader verifies the index before it parses a byte of it, refuses a bundle whose entries are not exactly the ones the index names before it verifies any other entry, and refuses an entry whose body is not the one its line holds (§ Which Stage Verifies What). | A whole other bundle with its own index, all signed at a security version the machine's floor admits, verifies, as an older configuration directory does (Configuration removal, addition or mixing, below). |
| **Driver removal, addition or mixing.** Delete a driver from `/system/services/drivers/`, add a signed one beside the drivers it holds, or put back an older signed copy of one. | The directory's signed index names each driver it held at signing time with the SHA-512 of its body; devmgr reads only the drivers the index names, takes a driver's declaration only from a copy procmgr verified in the driver role under the entry's install path whose body is the one the index holds, creates the driver from that copy, and reports a named driver that is missing and a driver the index does not name (§ Configuration, Directory index; § Verifier Discipline). | A whole older directory with its older index, all signed at a security version the machine's floor admits, verifies, as an older configuration directory does (Configuration removal, addition or mixing, below). |
| **Configuration removal, addition or mixing.** Delete a recipe from a configuration directory, add one beside the files it holds, or put back an older signed copy of one. | The directory's signed index names each file it held at signing time with the SHA-512 of its body; the consumer reads only the files the index names, refuses a body whose hash is not its line's, and reports a named file that is missing and a file the index does not name (§ Configuration). | A whole older directory with its older index, all signed at a security version the machine's floor admits, verifies: the floor rises only with a revoking release (§ Rollback Floor), so the configuration of any release since the last raise is accepted. An index whose freshness a TPM counter attests is [#1416](https://github.com/kottlerg/seraph/issues/1416). |

---

## Which Stage Verifies What

| Object | Verified by | Against | Expected role and name |
|---|---|---|---|
| Bootloader (PE) | Firmware, when Secure Boot is enabled | The firmware's db (§ Secure Boot) | Not applicable |
| Kernel (`\EFI\seraph\kernel`) | Bootloader | The store the boot runs on: the one built into it merged with the enrolled one (§ Trust Store) | kernel, `kernel` |
| The bundle's index, `/system/config/boot/bundle.index`, before any other entry | Bootloader | The same store | configuration or boot-configuration (`objsig::RoleSet::BOOT_POLICY`), `/system/config/boot/bundle.index` |
| The bundle entry `init` | Bootloader | The same store | init, `init` |
| A bundle entry whose name lies under `/system/config/`, the boot-time configuration, a platform table excepted (§ Configuration) | Bootloader | The same store | configuration, or for the boot policy `/system/config/boot/policy.conf` configuration or boot-configuration; its entry name: the file's install path |
| Every other bundle entry | Bootloader | The same store | boot module, its entry name: the object's install path |
| (nothing) | Kernel | Not applicable | Not applicable |
| memmgr, procmgr | init loads them from boot modules the bootloader verified | Nothing further | Not applicable |
| Every image procmgr creates, from a file or a Memory cap | procmgr | The store the bootloader hands forward | The roles the creator's policy allows; the name the creator gives, an install path |
| A data file a process reads from the root filesystem as trusted input (a platform description table devmgr reads) | procmgr, at the reader's request (`procmgr_labels::READ_VERIFIED`) | The same store | data, its install path |
| A policy-bearing configuration file, and the index of its directory (§ Configuration) | procmgr, at its consumer's request (`procmgr_labels::READ_VERIFIED`) | The same store | configuration, its install path |
| The index of a drivers directory (§ Configuration, Directory index) | procmgr, at devmgr's request (`procmgr_labels::READ_VERIFIED`) | The same store | configuration, `<directory>/index` |
| A driver image the drivers directory's index names, whose declaration devmgr reads before it binds the driver ([driver-binding.md](driver-binding.md) § Driver Declarations) | procmgr, at devmgr's request (`procmgr_labels::READ_VERIFIED`), and again when devmgr creates the driver from that copy; devmgr compares the body's SHA-512, which the reply carries, with the index's | The same store | driver, its install path |
| The bundle's boot policy and its index | Bootloader | The store the boot runs on | configuration or boot-configuration, its entry name |
| An app's seal, at a reader's request (`procmgr_labels::READ_APP_FILE`), at `CREATE_FROM_APP`, and at the view service's, before it serves the app's tree | procmgr | The store the bootloader hands forward, together with the creator's process-tree anchor set (§ Scopes); the chain ends in the root pin the creator or the reader passes | app, the app's identifier |
| A file of an app's tree | No signature: procmgr at a reader's request (`procmgr_labels::READ_APP_FILE`) and at create for an entry's executable (`CREATE_FROM_APP`), and the view service for each block it serves, check it against the seal procmgr verified | Its seal line's length and SHA-512, or the root of its hash tree (§ Seals and Sets) | Not applicable |
| The provisioning statement's index and each file it names, the trust files and the machine set among them | procmgr, through the verified-index handle (§ Scopes) | The store the bootloader hands forward; the root is one of the pins image policy admits | machine-configuration, its install path |
| Code `CREATE_UNSEALED` creates | Nothing: procmgr loads it unverified as an agent of its creator (§ Code with no signer) | Not applicable | Not applicable |

The bundle container itself is not signed; its set of entries is, by the bundle's index. The index
is the entry `/system/config/boot/bundle.index` (`boot_protocol::bundle::INDEX_ENTRY_NAME`), in the
format of a directory index (§ Configuration, Directory index) whose names are `init` and install
paths (`objsig::index::Names::Bundle`): it names every other entry of the bundle with the SHA-512 of
its body, and not itself. The bootloader parses the header with the bounds-checking parser of
[`abi/boot-protocol::bundle`](../abi/boot-protocol/src/bundle.rs) and, before it uses any entry,
checks the bundle in this order, each step only once the one before it has passed:

1. The header alone: every entry name is `init` or an install path, which the entry-name field
   holds whole, up to `objsig::NAME_MAX` (256 bytes) like any signed name
   ([limits.md](limits.md) § Bootloader and boot ABIs); no name is held twice; the entry bodies are
   in ascending offset order, each starting at or past the page boundary after the one before it,
   so no two owners are given the same memory; and one entry is the index.
2. The index, verified as the row above says; no byte of it is parsed before its signature
   verifies.
3. The set, on names alone: every entry but the index is named by the index, and every name of the
   index is an entry's. No other entry is verified before the set matches.
4. Each other entry, verified under its entry name as the rows above say, its body's SHA-512 the one
   its index line holds.

Any refusal fails the boot, naming the entry. An attacker who edits the header or the bodies can
therefore neither add an entry, though it is signed for its name and the boot-module role, nor drop,
rename or duplicate one, nor put an entry of another signed bundle in place of one; a whole other
signed bundle with its own index verifies (§ Threat Model). The index is not handed to the kernel as
a module ([boot-flow.md](../core/boot/docs/boot-flow.md) § Step 4: Parse Bundle). Dropping the
boot-time policy fails every boot: the index names it, and the bootloader refuses a bundle without
it (§ Configuration).

---

## Signed Object Format

Implemented by [`shared/objsig`](../shared/objsig/README.md), which xtask links to sign and the
bootloader to verify.

A signed object is its body followed by a trailer of one or more records and a fixed footer:

```
body || record_1 || ... || record_n || footer
```

The trailer is appended to the object as it is, so any object can be signed: an ELF image, the
riscv64 platform description table, a configuration file. ELF parsers and the bundle ignore the
trailing bytes; the verifier returns the body alone, and a loader never sees the trailer. Adding a
record rewrites the one trailer and leaves the body, and so every other record, valid: a deployer
signs an object the project signed without rebuilding it.

Every integer is little-endian. No field is aligned and no padding exists, so a decoder reads every
field byte-wise from an unaligned slice.

### Footer

The footer is the object's last 16 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | `records_len`: the length in bytes of the record block |
| 4 | 2 | `record_count`: the number of records, 1 to `MAX_RECORDS` (8) |
| 6 | 2 | `version`: 2 |
| 8 | 8 | magic `SERAPHSG` |

`MAX_RECORDS` bounds the work a verifier does for one object, since every record that chains to a
trusted root costs up to three composite signature verifications, its two certificates' and its
own.

### Record

`record_count` records lie back to back in the record block, which ends where the footer begins:

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | `record_len`: the record's length in bytes, this field included |
| 4 | 1 | `algorithm`: 2 = the composite of Ed25519 and ML-DSA-65 (§ Composite Signature) |
| 5 | 1 | `cert_count`: 0 to 2 |
| 6 | 2 | `attrs_len`: the length of the signed attributes |
| 8 | 16 | `signer_key_id`: the key id of the key that made `signature` |
| 24 | `attrs_len` | The signed attributes |
| 24 + `attrs_len` | the certificates' lengths | The certificates of the signing key's chain, when it is not a root, in chain order (below) |
| `record_len` − 3,373 | 3,373 | `signature`: the composite signature over the signed attributes |

A record carries 0 to 2 certificates in chain order: the first issued by the anchor, the second,
when present, by the first's subject, certifying the signing key (§ Certificate Format, Chains).
Each certificate is of version 2 (5,409 bytes) or version 3 (5,474 bytes), its version read from
its domain tag. `record_len` is exactly 3,397 + `attrs_len` + the lengths of its certificates, and
the records' lengths add up exactly to `records_len`. A record with a version-2 certificate and a
name of 20 bytes is 8,925 bytes.

A key id is the first 16 bytes of the SHA-512 of the key's 1,984-byte composite public key, both
halves. It is always
computed from a key and never taken from the wire as the identity of one: a record's
`signer_key_id` selects a key, and the verifier checks that the key it selected has that id.

### Signed Attributes

The signature covers the encoded attributes and nothing else:

| Offset | Size | Field |
|---|---|---|
| 0 | 16 | Domain tag: `seraph/obj/v3` padded with NUL bytes to 16 |
| 16 | 8 | `body_len`: the body's length in bytes |
| 24 | 4 | `security_version` |
| 28 | 4 | `roles`: the set of roles the object may be loaded in (below) |
| 32 | 64 | `body_hash`: the SHA-512 of the body |
| 96 | 2 | `name_len`: 1 to 256 |
| 98 | 1 | `arch`: 1 = x86-64, 2 = riscv64 |
| 99 | `name_len` | `name` |

`attrs_len` is exactly 99 + `name_len`. The fixed fields lie at the offsets their widths would
align them to, the one-byte `arch` last, though no decoder relies on it. The domain tag keeps an
object signature from ever being read as a certificate signature, whose signed bytes begin with
another tag, and names the attributes' version: a record whose attributes carry the tag of another
version does not parse, so a single kind of an older encoding is never read as a set.

An object has one identity: one record per signer states every role it may be loaded in, under
one name.

**Role bits.** Every 32-bit set of roles in the system has one numbering: a record's `roles`, and
the `usage` of a certificate (§ Certificate Format) and of an anchor (§ Trust Store). Bit `n` is
role `n` of the table below, for bits 1 to 13. Bit 31 is `CERTIFY`, the right to issue
certificates, valid in a `usage` alone and refused in a record's `roles`. Bit 0 and bits 14 to 30
are no role: a set with any of them set is refused wherever it appears, until a role is defined for
the bit. A record's `roles` has at least one role, and a set that holds kernel, init or enrolment
holds no other role, nor does a set that holds app, whose name is an identifier.

| Role `n` | Name | Objects |
|---|---|---|
| 1 | kernel | The kernel image |
| 2 | init | The object of the bundle's `init` slot (init, or a harness such as ktest in it) |
| 3 | boot module | An object the bootloader may load as a bundle entry other than `init` and outside `/system/config/`, whatever its content |
| 4 | service | A service image |
| 5 | driver | A driver image |
| 6 | program | A program image |
| 7 | data | A data file procmgr verifies for its reader (§ Verifier Discipline) |
| 8 | configuration | A policy-bearing configuration file, or a configuration directory's index, procmgr verifies for its consumer, or the bootloader as a bundle entry under `/system/config/` but a platform table (§ Configuration) |
| 9 | enrolment | A trust request the bootloader applies to the enrolled trust store with no one present (§ Trust Store) |
| 10 | app | The one role a certificate with a prefix holds (§ Certificate Format), and an app's seal (§ Seals and Sets) |
| 11 | machine-configuration | A file of a machine's provisioning statement, and its index (§ Scopes) |
| 12 | owner-trust | Design intent (#2172): an owner's trust file, the index of its trust directory, and its set (§ Scopes) |
| 13 | boot-configuration | The bundle's boot policy and its index (§ Configuration); design intent (#1416): as the machine's local signer signs them, and the per-machine storage statement |

The roles of the project's release line are kernel, init, boot module, service, driver, program,
data, configuration and enrolment: the roles the security floor binds, and it binds no other role
(§ Rollback Floor).

A role is a permission the signer grants, not a place: an installed service the bootstrap needs
carries service and boot module, and the bundle's copy of it is the same bytes.

The `name` is `kernel` for a set holding kernel, `init` for a set holding init, `trust-request` for
a set holding enrolment, the app's identifier for a set holding app (§ Seals and Sets), and for
every other object its install path from the root of the root filesystem
(`/system/services/svcmgr`), wherever the object lies, a bundle entry's included. Names are compared
byte for byte, so each has one canonical form, in which the signer signs it and procmgr requires a
creator to give it: 1 to 256 bytes of UTF-8, and either one of the three slot names or `/` followed
by components separated by single `/` (an install path), each component nonempty, holding no `/` and
no NUL, and neither `.` nor `..`, or an identifier in the name form of § Seals and Sets.
`objsig::name_is_canonical` is the one check of it, which xtask's signer and procmgr both call;
procmgr accepts an install path alone. The comparison is case-exact: the root filesystem resolves
names without regard to letter case, so a path spelled in another case reaches the same file, but no
signature names that spelling, and procmgr refuses the object under it. A creator names an object by
its install path as xtask installs it.

### Hashed Bytes

The hash covers exactly the body: bytes `[0, len − 16 − records_len)` of the object, where `len`
is the object's length. The signed `body_len` MUST equal that length. Nothing else is hashed and
nothing is skipped, so the canonical form needs no knowledge of the body's format.

### Seals and Sets

Implemented by [`shared/objsig`](../shared/objsig/README.md) (`objsig::app`): the parsers and
encoders of the seal and the set, the hash tree, and the prefix check. What an app, its entries, a
store and a set are is [application-model.md](application-model.md)'s (§ Apps, § Stores and sets);
this section states what their signed formats hold, byte by byte, and the rules a parser applies.
procmgr verifies a seal, and the view service reads the image's and the machine's sets; the reader
of an owner's set is design intent (#2172), marked where it is stated.

**Name forms.** Every name of an app is ASCII, so no name has two spellings in UTF-8.

- **Identifier.** An app's identifier is at most 255 bytes: two or more components separated by
  single `.`, each component one or more of the bytes `a` to `z`, `0` to `9` and `-`, neither
  beginning nor ending with `-`. A parser refuses an identifier of one component wherever it reads
  one (a seal, a group, an interpreter triple, a set row), so no identifier equals a fixed name of
  one component. A group takes the same form.
- **Entry name.** 1 to 64 bytes of `a` to `z`, `0` to `9`, `.`, `_`, `+` and `-`, the first a
  letter or a digit. A command name takes the same form.
- **Path.** A file's path relative to the app's directory: 1 to 255 bytes of components separated
  by single `/`, so no empty component and no leading or trailing `/`, each component one or more of
  `A` to `Z`, `a` to `z`, `0` to `9`, `.`, `_`, `-` and `+`, not ending in `.`, so neither `.` nor
  `..`, nor a name a FAT store strips a trailing dot from.
- **Version.** 1 to 64 bytes of `A` to `Z`, `a` to `z`, `0` to `9`, `.`, `_`, `-` and `+`.

**Key order.** A listing's keys (a line's path, an entry's name, a group, a command name, a row's
identifier) compare byte by byte with ASCII letters folded to lower case, a key that ends first
before the longer one. Every list is strictly ascending in it, so two keys equal under the fold are
refused: no two lines name one file of a store that resolves names without regard to letter case.

**Encoding.** Integers are little-endian. A string is a `u8` length, then its bytes. A tag is 16
bytes, ASCII then NUL bytes. A structure is refused with bytes after its end.

| Structure | Layout |
|---|---|
| Seal root | tag `seraph/seal/v2`; flags `u8` (bit 0 `library`, the others 0); identifier; version; group count `u8`, groups; entry count `u8`, entries ascending by name; contents of lines |
| Entry | name; executable's path; `presents` `u8` (1 `terminal`, 2 `display`, 3 `none`); `callers` `u8` (1 `leader`, 2 `any`); flags `u8` (bit 0 `hidden`, bit 1 `runs-unsealed`, bit 2 `interpreter`, bit 3 interpreted, the others 0); for an interpreted entry its interpreter: root pin (64), identifier, entry name |
| Line | path; role `u8` (6 program, 7 data, the role numbers of § Signed Attributes; any other refused); length `u64`; SHA-512 of the file (64); for a file over 4,096 bytes, of either role, and no other, its tree root (64) |
| Set root | tag `seraph/set/v1`; `sequence` `u64`; contents of rows |
| Row | identifier; root pin (64); seal hash (64); flags `u8` (bit 0 `display`, the others 0); command count `u8`, command names ascending |
| Contents | kind `u8`: 0, the items inline, a count `u16` then the items ascending by key; 1, sub-listings, a count `u8` of 1 to 255 then their references ascending by first key |
| Reference | the first key of its sub-listing; its length `u32`, 1 to 64 KiB; its SHA-512 (64) |
| Sub-listing | tag `seraph/seal/lst` (lines) or `seraph/set/lst` (rows); count `u16`, at least 1; the items ascending by key |

A root is at most 32 KiB and a sub-listing at most 64 KiB, one verified read. A sub-listing is
taken only under its reference: its length and its SHA-512 are the reference's, its first key is
the reference's, and its last key lies before the next reference's first, so the keys ascend across
the whole listing and no key is listed twice. A lookup (a seal's by path or by entry name, a set's
by identifier) walks the root's items, or its references to the one sub-listing whose range holds
the key and then that sub-listing's items, and matches the key byte for byte.

**Hash tree.** A file over one block, 4,096 bytes, carries the root of a hash tree over its blocks,
so a reader checks one block without the rest. The rule follows the length alone, not the role: the
view service serves every file of an app a block at a time, programs among them, and a file it could
check only whole would cost each read the whole file's hashing. procmgr, which reads a program whole
to create from it, checks the program's SHA-512 and length and takes no root. The file is split into
blocks of 4,096 bytes, the last of 1 to 4,096 bytes and not padded. The salt is the file's SHA-512,
the line's own digest, and enters every hash, so a subtree of one file never stands in another's
tree:

- a leaf is SHA-512(`seraph/tree/blk` tag (16) || salt (64) || the block's bytes);
- a node is SHA-512(`seraph/tree/node` tag (16) || salt (64) || the hashes of 1 to 64 children, in
  order), each level taking the one below in runs of 64, the last run shorter, until one hash is
  left, the top (a file of one block has no node, and its top is its leaf);
- the descriptor is `seraph/tree/v1` tag (16) || the block size, 4,096, `u32` || the file's length
  `u64` || salt (64) || top (64), 156 bytes, and the tree root is its SHA-512.

The descriptor holds the length, so a truncated or extended file never verifies against the root.
A file of up to 2^64 − 1 bytes has at most nine levels of nodes.

**Tree file.** A store keeps the nodes below the top of each tree a line carries in a tree file,
named by the tree root in 128 lower-case hex digits in the directory `seal.tree` of the app's
directory ([application-model.md](application-model.md) § Stores and sets;
`objsig::app::tree::stored`). For L levels of nodes, it holds level L − 1's one node, then the
nodes of each level below, down to the nodes over the leaves: a node over the hashes 64j to 64j + 63
of its level, in order, each node filling a 4,096-byte block of the file from its start with zero
bytes after it. A file of one block has no tree file. The seal does not list a tree file, and no
reader trusts one: a reader hashes the first node to the top and checks the root over it, then
checks each node it reads against the hash its parent holds, and each block against its leaf, so a
damaged or missing tree file refuses the blocks whose paths need it and no more.

**The seal** is an app's signed listing: a signed object whose record holds the app role alone,
under the app's identifier as its name. Its body is the seal root. An entry's executable is a
program-role line. A file the seal names is checked against its line by every reader (§
Principles); a file it does not name is not the app's. The seal hash, which a set names, is the
SHA-512 of the seal's body, so another party's record on the same seal leaves it unchanged. A seal
passes on a record whose chain ends in the root the caller expects and whose prefixes, each under
the longest non-empty one (§ Certificate Format, Prefix), hold the identifier and every group; a
record under another root, or whose chain's prefixes exclude either, is passed over as any failing
record is, so another party's record never blocks the seal (§ Verification, step 4).
`objsig::app::verify_seal` verifies a seal so, under the root pin and the identifier the caller
expects. procmgr calls it at a reader's request (`READ_APP_FILE`), under each identifier the seal's
records name in the app role, and at create (`CREATE_FROM_APP`), under the identifier the creator
passes.

**A set** maps each identifier to one (root pin, seal hash) with the app's listing: the command
names of its unhidden `terminal` and `none` entries, and whether it has an unhidden `display` entry.
No identifier holds two rows. The `sequence` orders the releases of one set. What refuses an older
set depends on its scope. A machine set is a file of the provisioning statement, whose index's
`sequence` is the rollback floor of all its files (§ Scopes, The statement's `sequence`): nothing on
the machine compares the machine set's own, which its signer raises with each release and the view
service logs. An owner's set is in no statement, so by design intent its own `sequence` is its
floor: a set below the highest this boot has seen for that owner is refused (application-model.md §
Stores and sets; #2172). The image set and the test sets under `/system/tests/apps/` carry the
`sequence` 1 (`APP_SET_SEQUENCE` in `xtask/src/apps/mod.rs`): they change only with the image, so a
boot holds one of each and their `sequence` orders nothing, their rollback being the image's (§
Rollback Floor). The machine sets the build signs for svctest, which svctest puts in place of one
another in one boot, carry the test statement's `sequence`, 2, and the older statement's, 1
(`SEQUENCE` and `OLDER_SEQUENCE` in `services/svctest/fixtures/src/statements.rs`). A change that
has the build sign another set a boot can accept in place of an earlier one of its scope gives such
a set a `sequence` that each later release of it raises, in place of the constant. A set's role and
name follow its scope: the image set, `/system/config/apps.set`, is signed in the configuration role
under its install path; the machine set is a file of the provisioning statement, in the
machine-configuration role (§ Scopes); an owner's set is in the owner-trust role under its install
path (#2172).

---

## Composite Signature

Implemented by [`shared/objsig`](../shared/objsig/README.md) (`objsig::composite`), on the
primitives of [`shared/crypto`](../shared/crypto/README.md).

Every signature in the system is one composite: an Ed25519 signature and an ML-DSA-65 signature
over the same message, valid only when both verify. It is algorithm 2, the one algorithm a record
names, and it signs every record and every certificate; every key a record, a certificate or an
anchor holds is a composite key. There is no other algorithm, no transition state and no policy
over algorithms: a record naming any algorithm but 2 does not parse, and refuses the object. The
earlier format, Ed25519 alone (algorithm 1, footer version 1, certificate tag `seraph/cert/v1`,
store version 1), is not read.

| Part | Size | Layout |
|---|---|---|
| Public key | 1,984 | The Ed25519 public key (32) then the ML-DSA-65 public key (1,952) |
| Signature | 3,373 | The Ed25519 signature (64) then the ML-DSA-65 signature (3,309) |
| Secret | 64 | The Ed25519 secret seed (32) then the ML-DSA-65 key-generation seed (32) |

- **The Ed25519 half** is RFC 8032 Ed25519, pure, over the message.
- **The ML-DSA-65 half** is FIPS 204 ML-DSA-65, the pure form, over the message with the context
  string `seraph/sig/ed25519+ml-dsa-65` (28 bytes), signed deterministically. The context string
  binds the half to this construction: an ML-DSA-65 signature the same key made in any other use
  does not verify as the half of a composite.
- **Verification** checks the Ed25519 half, then the ML-DSA-65 half, and refuses the signature on
  the first that fails. A forgery needs both schemes broken: Ed25519 falls to a quantum attacker,
  and ML-DSA rests on a lattice assumption younger than Ed25519's and on the project's own code.
  Against a quantum attacker the composite is as strong as ML-DSA-65.
- **The secret** is two seeds, each drawn on its own from the host's random source: neither half's
  key is derived from the other's, nor from a seed they share. Each half derives its key from its
  seed as its standard specifies (RFC 8032 § 5.1.5, FIPS 204 Algorithm 6).

**Cost.** In the bootloader, the Ed25519 half of a verification takes about 0.9 ms and the
ML-DSA-65 half about 0.13 ms on x86_64 under KVM, which runs the code at the speed of the host's
CPU, and about 6.6 to 7.2 ms and 0.7 to 0.8 ms on riscv64 under QEMU's TCG emulation: the
ML-DSA-65 half is the cheaper on both. The SHA-512 of the body, which every verification adds,
runs at about 600 MB/s on x86_64 and 120 to 170 MB/s on riscv64. A boot of the default image
verifies twelve objects (the kernel, and the bundle's index and its ten other entries) and the
signer's certificate once (§ Verification); ten objects took about 16 to 18 ms on x86_64 and 100 to
120 ms on riscv64, the hashes included. A verification with an empty certificate cache, the
deepest, uses under 11 KiB of stack, against the bootloader's own 128 KiB stack
([core/boot/docs/uefi-environment.md](../core/boot/docs/uefi-environment.md) § Stack). The
figures were measured in the debug and the release build, which differ by little here, at
4 vCPUs beside no other QEMU; the riscv64 figures are the emulator's, and no rule bounds the cost.

The messages are short and carry their own domain tags (`seraph/obj/v3` for a record's signed
attributes, `seraph/cert/v2` and `seraph/cert/v3` for a certificate's signed bytes), so neither half
hashes the message
first and the Ed25519 half needs no context of its own. Seraph's encoding of the composite is its
own, like the formats above, and not the X.509 encoding of the IETF composite signature drafts.

---

## Certificate Format

Implemented by [`shared/objsig`](../shared/objsig/README.md), which xtask links to sign and the
bootloader to verify.

Seraph's certificate is a fixed-length record, not X.509: no ASN.1 parser enters the bootloader,
and the composite is the only algorithm (§ Composite Signature). A root (an anchor of the trust
store) issues it to a signing key or an intermediate, and an intermediate to a signing key. A
version-2 certificate is 5,409 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 16 | Domain tag: `seraph/cert/v2` padded with NUL bytes to 16 |
| 16 | 1,984 | `subject_key`: the certified key's composite public key |
| 2,000 | 16 | `issuer_key_id`: the key id of the key that issued it |
| 2,016 | 8 | `serial` |
| 2,024 | 4 | `usage` (below) |
| 2,028 | 4 | `min_security_version` |
| 2,032 | 4 | `max_security_version`, at least `min_security_version` |
| 2,036 | 3,373 | `signature`: the issuer's composite signature over bytes 0 to 2,035 |

The `usage` mask is a set of roles in the numbering of § Signed Attributes (Role bits): the roles
the key may sign, and `CERTIFY` when the key may issue certificates. An intermediate's certificate
has `CERTIFY` set and a signing key's has it clear. A root signs an object directly when its record
carries no certificate, and only a root whose usage lacks `CERTIFY` (§ Certificate Format, Chains).

A certificate has no validity dates: the system has no trusted clock at boot
([platform-requirements.md](platform-requirements.md) lists the RTC as no boot dependency).
Security versions and revocation take the place of expiry: `min_security_version` and
`max_security_version` bound what the key may sign, so a key of one release line cannot sign an
object of a later one.

**Version 3.** The bootloader, procmgr and `shared/objsig` read version 3 beside version 2. A build
writes version 3 (§ Signing), which the floor raise of § Trust Store, Migration, allows: no
bootloader unable to read version 3 boots a machine that has booted the release that raised it. A
version-3 certificate is a fixed 5,474-byte record:

| Offset | Size | Field |
|---|---|---|
| 0 | 16 | Domain tag: `seraph/cert/v3` padded with NUL bytes to 16 |
| 16 | 2,020 | `subject_key`, `issuer_key_id`, `serial`, `usage`, `min_security_version` and `max_security_version`, as in version 2 |
| 2,036 | 1 | `prefix_len`: 0 to 64 |
| 2,037 | 64 | `prefix`: the identifier prefix, `prefix_len` bytes, then NUL bytes to 64 |
| 2,101 | 3,373 | `signature`: the issuer's composite signature over bytes 0 to 2,100 |

A version-2 certificate reads as one with an empty prefix.

**Prefix.** A prefix is empty, or 1 to 64 bytes of one or more components of the identifier's form
(§ Seals and Sets) separated by single `.`. An empty prefix places no constraint. An identifier or a
group lies under a non-empty prefix when it equals the prefix or begins with the prefix followed by
`.`, so a prefix matches only at a component boundary. A certificate's prefix lies under its
issuer's when its issuer is a certified key with a non-empty prefix; an anchor carries no prefix. A
certificate whose usage holds any role but app carries an empty prefix, so a prefix is never read
as a limit on a role it does not constrain: a record whose chain holds a certificate with a
non-empty prefix and a role but app in its usage is refused at verification (`Failed(Prefix)`).

**Chains.** A chain is at most three keys deep: a root, at most one intermediate, and the signing
key. The intermediate's certificate, issued by the root, has `CERTIFY` set; the signing key's,
issued by the root or by the intermediate, has it clear. A certificate's version does not depend on
its place in the chain. A key whose usage holds
`CERTIFY` signs no record, whether the usage is a certificate's or an anchor's: a root that
certifies signs only certificates, so it may be kept offline by the check, and a root that signs
objects directly is enrolled without `CERTIFY`. Each link narrows: a record's roles lie within the
usage of every link, the anchor's included, and its security version within the range of every
certificate, so a link granted more than its issuer gains nothing; and a certificate's prefix lies
under its issuer's. The root may then stay offline while an intermediate
certifies the keys that sign.

---

## Trust Store

Implemented by [`shared/objsig`](../shared/objsig/README.md), which xtask links to sign and the
bootloader to verify.

The trust store is one public blob: the roots a system trusts, the key ids it refuses, and the
lowest security version it runs.

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `SRPHTRST` |
| 8 | 2 | `version`: 3 |
| 10 | 2 | `anchor_count`: 1 or more |
| 12 | 2 | `revoked_count` |
| 14 | 4 | `security_floor` |
| 18 | 3 | The built-in lock (below) |
| 21 | 2,024 × `anchor_count` | The anchors |
| 21 + 2,024 × `anchor_count` | 16 × `revoked_count` | The revoked key ids |

An anchor is 2,024 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 1,984 | `key`: the root's composite public key |
| 1,984 | 4 | `usage`: as a certificate's, `CERTIFY` allowed |
| 1,988 | 4 | `flags`: bit 0, `LOCAL`, marks a root generated on the build machine; bit 1, `MACHINE_LOCAL`, marks the machine's local root (below); every other bit is zero |
| 1,992 | 32 | `label`: a nonempty UTF-8 name, padded with NUL bytes |

The anchors are sorted by key id, strictly ascending, so no two share one and a lookup is a binary
search; the revoked key ids are sorted the same way. The blob's length is exactly the sum of its
parts. A store that breaks any rule of this section is refused whole.

**The built-in lock.** The trust store's version 3 holds the three fields of the lock (below) that
a build sets, one byte each, after `security_floor`: `secure_boot_required` at 18, `enrolment` at
19 and `debug_knobs_refused` at 20, each with the values the variable's lock gives them. A
deployer's built-in store sets the least lock its bootloader boots under; the store the bootloader
hands procmgr carries the effective lock, which procmgr does not read. A trust store file of
version 2, which a build before the lock wrote, xtask reads as version 3 with the least lock
(§ Signing); the bootloader and procmgr read version 3 alone.

**`MACHINE_LOCAL`.** The flag marks the root of the machine's local signer (§ Configuration, Local
signer, design intent). An anchor never carries it with `LOCAL`; at most one anchor across the
built-in and the enrolled store carries it, and a store or a merge holding two is refused; and the
console prompt shows it. Its usage lies within machine-configuration, owner-trust,
boot-configuration and `CERTIFY` (`objsig::RoleSet::MACHINE_LOCAL`), and a store, a merge or a
trust request holding one with another role in its usage is refused.

**Where it lives.** A boot runs on two stores, merged. The built-in store is built into the
bootloader, which firmware Secure Boot covers on a platform that enables it; a deployer replaces or
extends it by building the bootloader with their own (§ Signing). The enrolled store lives in
firmware storage and changes without a rebuild: the bootloader enrols roots into it, and revokes
key ids through it, by applying a trust request (below). The bootloader verifies the boot with, and
hands procmgr, the merge of the two: the anchors of both (the built-in anchor kept where both hold a
key id), the revoked key ids of both, and the built-in store's floor. A revoked key id beats an
anchor from either store, since § Verification refuses a record whose anchor or signing key is
revoked, so an enrolled revocation retires a built-in root. No copy is built into procmgr, which
would drift from the bootloader's.

The enrolled store is the UEFI variable `TrustStore` under the Seraph vendor GUID
`a53c3964-9d31-4f44-843a-526baa1271b8`, non-volatile and reachable by boot services alone, so
nothing running after `ExitBootServices` can write it where the firmware confines its variable
store from the running system: on x86_64's OVMF built with SMM, and not on x86_64's OVMF built
without it or on riscv64 (The effective lock, below):

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `SRPHENRL` |
| 8 | 2 | `version`: 1 |
| 10 | 2 | `anchor_count`: 0 to 3 |
| 12 | 2 | `revoked_count`: 0 to 120 |
| 14 | 2,024 × `anchor_count` | The anchors, in the trust store's layout |
| 14 + 2,024 × `anchor_count` | 16 × `revoked_count` | The revoked key ids |

The lists are sorted as the trust store's are, and no anchor's key id is among the revoked ones. It
carries no floor: the floor is the built-in store's, and the machine's is § Rollback Floor's. A
later layout, the store spread over several variables among them, takes another version. A variable
that does not parse, is longer than the bound, carries other attributes, or does not merge with the
built-in store refuses the boot, since a boot past it would drop the revocations it holds; the fatal
line names the recovery, deleting the variable from the UEFI shell (`dmpstore -d TrustStore -guid
a53c3964-9d31-4f44-843a-526baa1271b8`), which drops every enrolment with it. A read the firmware
fails boots on the built-in store alone and applies no request, with a warning.

**Version 2.** The bootloader writes version 2, and reads version 1 to migrate it (Migration,
below); a boot that draws no entropy writes version 1 (Migration). Version 2 holds the lock and
root pins, not keys; each root's key is a key file on the ESP (below):

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `SRPHENRL` |
| 8 | 2 | `version`: 2 |
| 10 | 2 | `anchor_count`: 0 to 16 |
| 12 | 2 | `revoked_count`: 0 to 396 |
| 14 | 91 | The lock (below) |
| 105 | 104 × `anchor_count` | The pinned anchors |
| 105 + 104 × `anchor_count` | 16 × `revoked_count` | The revoked key ids |

A pinned anchor is 104 bytes: `pin` (64), the SHA-512 of the root's composite public key, whose
first 16 bytes are its key id; then `usage` (4), `flags` (4) and `label` (32), as an anchor's.
The lists are sorted as version 1's are. At its bounds the variable is 8,105 bytes, within the
8,110 data bytes of the smallest limit met (Bound, below); whether a hardware platform's firmware
has a lower limit is unverified, and a store past the bound is refused whole.

The lock is 91 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `secure_boot_required`: 0 or 1; 1 refuses a boot whose Secure Boot state is not `on` (§ Secure Boot) |
| 1 | 1 | `enrolment`: 0 `console`, 1 `signed`, 2 `closed` (Requests under the lock, below) |
| 2 | 1 | `debug_knobs_refused`: 0 or 1; 1 has the bootloader ignore its presence-only knobs ([bootstrap.md](bootstrap.md)) |
| 3 | 64 | `lock_root`: the pin of the root that may loosen the lock, or 64 zero bytes for none |
| 67 | 16 | `machine_id`: drawn from the firmware's entropy when version 2 is first written |
| 83 | 8 | `generation`: a `u64`, raised by each loosening |

**The effective lock** is the stricter of the built-in lock and the
variable's: `secure_boot_required` and `debug_knobs_refused` are set when either sets them, and
`enrolment` is the later in the order `console`, `signed`, `closed`. The bootloader reads it once
the floor check has passed (§ Rollback Floor) and before it reads a trust request, so neither a
request nor an older signed bundle decides the lock a boot runs under: the lock is in no bundle
entry. Under `debug_knobs_refused` the bootloader logs each knob it finds and applies none.

The lock is in force only where the firmware confines its variable store from the running system.
OVMF built with SMM, which the `secureboot` case boots on x86_64, writes its store from SMM: on
QEMU its flash refuses a direct write made outside SMM, and no aperture the bootloader hands on
covers it, so the lock holds there against that write. OVMF built without SMM, which ordinary
x86_64 launches boot, and the riscv64 EDK2 write their stores from the operating system's own
privilege, so the kernel's privilege level reaches the store; the bootloader hands on no aperture
over the flash, so no userspace holder of a device window reaches it
([core/boot/docs/firmware-parsing.md](../core/boot/docs/firmware-parsing.md) § Firmware
exclusion). Boots on QEMU show both
([boot-media.md](boot-media.md) § Firmware Variable Store). Where the store is not confined, the
running system can rewrite the lock, the enrolled store and the floor for the boots after it, so
the lock is not a security boundary there; it still decides the boot that reads it. The bootloader
logs, before it reads the floor or the lock, that the lock is not in force: at every boot on
riscv64, and on x86_64 when the firmware installs no MM communication protocol, which a firmware
that runs its variable services in SMM installs. Hardware firmware and other EDK2 and OVMF builds
are unverified, an x86_64 firmware that installs the protocol included: the bootloader logs nothing
there, which is no claim that the store is confined, and the `varstore` case booted on such a
firmware would show it ([testing.md](testing.md) § Variable-store isolation).

**Key files.** Each pinned root's key, and `lock_root`'s, is the file
`\EFI\seraph\keys\<pin>` on the ESP, `<pin>` being the 128 lowercase hex digits of the pin: the
root's 1,984-byte composite public key, with no trailer ([boot-media.md](boot-media.md) § The ESP).
The bootloader reads each key file once and uses it only when its SHA-512 equals the pin; a root
whose key file is missing or differs is unusable for the boot, with a warning that names its pin and
label, and the store's revocations stay in force. A key file is public: an ESP writer who deletes or
changes one denies its root and makes no other key trusted.

**Requests under the lock.** A trust request of version 2 (below) adds
anchors, revokes key ids, changes the variable's lock, and carries keys. Each change needs its own
authorization:

- **An anchor added**: a signature in the enrolment role (step 4 below), under `enrolment`
  `console` or `signed`, or the console's confirmation under `console`. Under `closed` no
  request adds one.
- **A key id revoked**: a signature in the enrolment role, or the console's confirmation under
  `console`.
- **The lock tightened** (a field of it made stricter): a signature in the enrolment role, or the
  console's confirmation of a request that changes nothing else, under any `enrolment`. A
  `lock_root` is set where none is by a signature alone.
- **The lock loosened** (a field made less strict, or `lock_root` replaced or cleared): a signature
  in the enrolment role whose record chains to `lock_root`, verified against `lock_root` alone,
  trusted for that role and `CERTIFY`, in a request that changes nothing else and whose lock field
  names the variable's `machine_id` and `generation`. Applying it raises `generation`, so the same
  request never loosens the lock again: a later boot skips it while it would change nothing, and
  refuses it as stale once the lock has been tightened. With no `lock_root`, no request loosens the
  variable's lock; the built-in lock loosens with its bootloader alone.
- **A key restored**: a key whose SHA-512 is a pin the store holds needs no authorization, since
  the pin already decides what it trusts. A request that carries only such keys is restore-only.

The bootloader writes each key file a request adds or restores before the variable, and refuses a
request that would pin a root whose key file it cannot write. The commit rule (step 3 below) checks
the kernel and the bundle against the keys this boot resolved and those the request carries, so a
root whose key file is missing does not stop a signed revocation of another.

**Migration.** A bootloader that reads version 2 reads version 1 too. Once
the kernel and every bundle entry have verified, it migrates a version-1 store: it writes each
enrolled anchor's key file, then the raised floor (§ Rollback Floor), then the variable at version
2, its lock all zero but `machine_id`; a failure at any step leaves version 1, which the next boot
migrates again. It writes version 2, and a first variable when none exists, only with an entropy
draw for `machine_id` (`EFI_RNG_PROTOCOL`, or the device tree's `rng-seed`); a boot with neither
stays on version 1. The riscv64 EDK2, which has no RNG of its own and hands the kernel ACPI rather
than a device tree, has neither without a virtio-rng device, which every QEMU launch xtask makes
attaches; whether a hardware platform lacks both is unverified. The release that
brings version 2 raises its store's floor, so no older bootloader, which reads neither version 2 nor
certificate version 3, runs on a migrated machine.

**Bound.** A store of version 1 holds at most 3 anchors and 120 revoked key ids, 8,006 bytes;
version 2's bounds are above. The bound is set so the store fits in one variable on every firmware
met so far: the smallest limit, the riscv64 EDK2's, is 8,132 bytes of name and data, which leaves
8,110 bytes of data beside the 22-byte name. Before it writes, the bootloader asks the firmware's
`QueryVariableInfo` for its largest variable where the firmware provides it, and refuses a store
that would not fit. A request whose result would pass the bound is refused whole, the log naming the
bound; nothing of it is applied.

**Trust requests.** A trust request is the file `\EFI\seraph\trust-request` on the ESP
([boot-media.md](boot-media.md) § The ESP), at most `REQUEST_MAX_LEN`, 190,172 bytes: the largest
well-formed request of version 2 (below), trailer included. Version 1 is laid out so:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `SRPHTREQ` |
| 8 | 2 | `version`: 1 |
| 10 | 2 | `anchor_count`: the roots to enrol |
| 12 | 2 | `revoked_count`: the key ids to revoke |
| 14 | 2,024 × `anchor_count` | The anchors, in the trust store's layout |
| 14 + 2,024 × `anchor_count` | 16 × `revoked_count` | The key ids |

It is sorted as the enrolled store is, and adds an anchor or revokes a key id. A request may end in
a signature trailer (§ Signed Object Format) over the request, in the enrolment role under the name
`trust-request`. Applying it to the enrolled store adds each anchor that neither store holds and
neither has revoked, so a revoked key id is never enrolled again; revokes each key id the enrolled
store has not; and drops an enrolled anchor it revokes, whose key id stays revoked. On every boot
that finds a request, the bootloader, once it has read the kernel and the bundle and before it
verifies either for loading:

1. Skips a request that changes nothing, which every replay of an applied request does, and logs
   that it was skipped. On a machine whose variable store persists, a request is therefore left
   on the ESP without harm. A launch of `cargo xtask run` boots a fresh variable store, so each of
   its boots decides a staged request again
   ([xtask/README.md](../xtask/README.md#cargo-xtask-trust-request)).
2. Refuses a request whose result would pass the bound.
3. Refuses a request under whose resulting store the kernel or a bundle entry would not verify
   (the commit rule), so no request leaves the bootloader unable to load the kernel and the
   bundle. The rule checks only the objects the bootloader loads: an object procmgr verifies later
   (svcmgr, a service, a configuration file) must already verify under the resulting store before
   a request revokes the key that signed it.
4. Applies a request the current store verifies in the enrolment role. Otherwise it shows the
   request at the console, why no signature authorizes it, each root it adds with its label, roles
   and key id and its flags, `MACHINE_LOCAL` among them, each key id it revokes, and the lock it
   sets when it tightens the lock, and applies it only when `yes` and Enter are typed within 60
   seconds; any other answer, no answer, or a console it cannot read refuses it. Under the lock,
   Requests under the lock (above) decides which of a request's changes a signature or the console
   may authorize, and a request holding a change neither may authorize is refused whole.
5. Writes the key files the request adds or restores, then the new enrolled store, and boots on the
   new merged store; the security floor (§ Rollback Floor) is written after it. A store of version 2
   written over one of version 1 is written as Migration (above) writes it: the key files, then the
   raised floor, then the variable. A write the firmware refuses refuses the request, and the log
   reports the firmware's free space and largest variable.

A request's version 2 carries the lock field and the keys:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `SRPHTREQ` |
| 8 | 2 | `version`: 2 |
| 10 | 2 | `anchor_count`: the roots to enrol |
| 12 | 2 | `revoked_count`: the key ids to revoke |
| 14 | 2 | `key_count`: the keys carried for key files |
| 16 | 1 | `lock_present`: 0 or 1 |
| 17 | 91 | The requested lock, in the variable's layout; all zero when `lock_present` is 0 |
| 108 | 2,024 × `anchor_count` | The anchors, in the trust store's layout |
| 108 + 2,024 × `anchor_count` | 16 × `revoked_count` | The key ids |
| after the key ids | 1,984 × `key_count` | The keys, sorted by key id |

The requested lock's `machine_id` and `generation` name the variable a loosening is for, and are
zero in a request that loosens nothing. A version-1 request reads as one with no lock field and no
carried keys; each anchor it adds carries its key. A request of version 2 is well formed only with
`anchor_count` at most 16 and `revoked_count` at most 396, the enrolled store's bounds, and
`key_count` at most 17, a key for each pinned root and one for `lock_root`; its trailer holds at
most `MAX_RECORDS` records, each of at most two version-3 certificates. `REQUEST_MAX_LEN` is the
length of such a request at all these bounds, and a longer file is refused unread.

A refused request changes nothing, and the boot runs on the current store. `cargo xtask
trust-request` writes a request from trust store files and key ids, unsigned or signed by the
build's identity, into the sysroot's ESP for the next pack or to a file
([xtask/README.md](../xtask/README.md#cargo-xtask-trust-request)).

**Hand-off.** The bootloader copies the store into a page allocation of its own and exposes it as
the last boot module of `BootInfo.modules`, named `trust-store`, a name it refuses on a bundle
entry. The kernel mints its Memory cap as for any boot module, and init passes that cap to procmgr
alone, in procmgr's bootstrap. procmgr copies the store into its own memory and parses it once at
startup; a store that is missing, or that procmgr cannot parse, stops procmgr, which then creates
no process.

**On every boot** the bootloader logs what it read of the enrolled store, then each anchor of the
store it runs on with its label, key id and source (built in, or enrolled), marking an anchor with
`LOCAL` as locally generated and one whose key id is revoked as revoked, then the store's counts
and floor, then the effective lock and which store set each field, and each pinned root whose key
file is missing or differs. Here and at the console prompt a label is written
in printable ASCII, with a backslash,
a double quote and every other character escaped as `\u{..}`, since a request's label is
untrusted input that a terminal escape sequence could otherwise turn into hidden lines.

---

## Rollback Floor

Implemented by the bootloader
([core/boot/src/rollback.rs](../core/boot/src/rollback.rs)).

The store's floor travels with the bootloader that carries it, so on its own it refuses an older
object only beside a bootloader as new as the floor: an attacker who writes the ESP installs a whole
older image, its bootloader and its older floor included. The bootloader therefore keeps the
highest floor a machine has booted under in firmware storage, in one UEFI variable:

| Property | Value |
|---|---|
| Name | `SecurityFloor` |
| Vendor GUID | `A53C3964-9D31-4F44-843A-526BAA1271B8`, the Seraph vendor GUID |
| Attributes | `NON_VOLATILE \| BOOTSERVICE_ACCESS` (`0x3`): kept across resets, reachable before `ExitBootServices` alone |
| Data | 4 bytes: the floor, a `u32`, little-endian |

On every boot:

1. Once the trust store parses, before it loads any object, the bootloader reads the variable. An
   absent variable is a floor of 0. A floor above the store's refuses the boot
   (`BootError::FloorAboveStore`): this bootloader is older than one the machine has run. A
   variable of another length or with other attributes, which no bootloader wrote, refuses the boot
   as malformed (`BootError::FloorMalformed`). A read the firmware fails (no variable services, a
   store that fails) is one warning, after which the boot runs on the store's floor and writes
   none. The bootloader then reads the enrolled store's lock, before any trust request (§ Trust
   Store, The effective lock).
2. Once the kernel and every bundle entry have verified, ahead of the memory-map reads of the steps
   that lead to `ExitBootServices`, the bootloader writes the store's floor when it is above the
   variable's, an absent variable included. A write the firmware refuses is one warning: the boot
   continues on the build-time floor, the store's, and the machine keeps the floor it had.

A bootloader that passes step 1 carries a floor at least the machine's, so the store copy procmgr
reads (§ Trust Store) already holds the effective floor: `BootInfo`, `shared/objsig`, procmgr and
the kernel do not read the variable. Both variable calls come before `ExitBootServices` and none
follows it ([core/boot/docs/uefi-environment.md](../core/boot/docs/uefi-environment.md)
§ Variable Services); without runtime access, nothing that runs after the exit, the kernel and a
compromised driver included, can reach the variable, except where the firmware leaves its variable
store to the running system, on riscv64 and on x86_64's OVMF built without SMM, where the running
system writes the store's flash directly and can lower or delete the floor for the boots after it
(§ Trust Store, The effective lock).

**Release-line roles.** The floor binds a record whose `roles` holds a role of the project's release
line (kernel, init, boot module, service, driver, program, data, configuration, enrolment;
`objsig::RoleSet::RELEASE_LINE`), whatever else it holds, and no other record: app,
machine-configuration, owner-trust and boot-configuration are bound by the freshness of their own
kind: a provisioning statement's by its index's `sequence`, against the bounds sessiond keeps (§
Scopes, The statement's `sequence`), an app of the machine set's by the statement that holds the
set, an app of an owner's set by that set's `sequence`, design intent (§ Seals and Sets; #2172), and
a boot configuration the local signer signs by its counter, design intent
([#1416](https://github.com/kottlerg/seraph/issues/1416)). The certificate ranges of a key's chain
still bound every record it signs.

The floor rises only when a release raises its store's floor (§ Signing), a deliberate revocation,
and not on every release; the release that brings the enrolled store's version 2 is one, at
security version 2 (§ Trust Store, Migration). Once a bootloader with the raised floor has booted a
machine, the earlier release no longer boots there: a revoking release cannot be backed out.

**The Secure Boot condition.** Without Secure Boot the floor is no security boundary: an attacker
who writes the ESP installs a bootloader that ignores the variable, and the floor stops only an
accidental rollback, such as the reinstall of an older release. Under Secure Boot (§ Secure Boot)
the firmware admits only a bootloader signed with a key in its db, and every Seraph bootloader so
signed carries step 1, so an older one refuses itself. No storage
stronger than the variable store adds a defence: no storage stops an older bootloader from running,
only firmware does, and Secure Boot's own keys live in the same store. Rollback protection sealed to
the measured boot with a TPM counter is [#1416](https://github.com/kottlerg/seraph/issues/1416).

**Recovery.** A machine refused for a floor above its bootloader's boots again with a bootloader
whose store carries at least that floor. Clearing the firmware's variables, from its setup or by
deleting the variable from the UEFI shell (`dmpstore -d SecurityFloor -guid
A53C3964-9D31-4F44-843A-526BAA1271B8`), resets the floor to the store's floor of the next bootloader
to run, and recovers a machine refused for a malformed variable the same way.

---

## Verification

Implemented by [`shared/objsig`](../shared/objsig/README.md), which xtask links to sign and the
bootloader to verify.

The verifier takes the object's bytes, the trust store, and what the caller expects: the set of
roles it accepts, the name it is loading, and the architecture it runs. For an app's seal, procmgr
passes the boot store together with the creator's process-tree anchor set (§ Scopes). It returns
the body, with the attributes and the anchor of the record that passed, or one refusal.

1. **Footer.** The object is at least 16 bytes long; its footer's magic and version match;
   `record_count` is 1 to `MAX_RECORDS`; `records_len` is at most the object's length less 16.
2. **Records.** Every record parses: its lengths obey § Record and § Signed Attributes, its
   `algorithm` is 2, its attributes carry their domain tag, a `roles` set that obeys § Signed
   Attributes and a defined `arch` value, each certificate carries a domain tag of version 2 or 3,
   no undefined usage bit, a range whose maximum is at least its minimum and, in version 3, a prefix
   that obeys § Certificate Format, Prefix; a lone certificate has `CERTIFY` clear, and of two the
   first has it set and the second clear; and the records fill the record block exactly. A body
   whose last 8 bytes are the footer magic is
   a nested trailer. Any of these errors refuses the object, whatever the other records hold.
3. **Hash.** The verifier computes the SHA-512 of the body once.
4. **Records in order.** The object passes on the first record that passes every check below. A
   record passes when:
   - its signing key chains to an anchor: with no certificate, `signer_key_id` is an anchor's key
     id, the anchor is the signing key, and the anchor's `usage` lacks `CERTIFY`; with
     certificates, the first's `issuer_key_id` is an anchor's key id, that anchor's `usage` has
     `CERTIFY` and the first's signature verifies under the anchor's key; with two, the second's
     `issuer_key_id` is the key id computed from the first's `subject_key` and its signature
     verifies under that key; and `signer_key_id` is the key id of the last certificate's
     `subject_key`;
   - no key id of the chain is revoked: the anchor's, the intermediate's or the signing key's;
   - every role of `roles` is in the usage of the anchor and of every certificate of the chain,
     and `roles` holds a role of the caller's set;
   - each certificate's prefix lies under its issuer's, and a certificate whose usage holds a role
     but app carries none;
   - `name` and `arch` equal the caller's, and `name` lies under the prefix of every certificate
     of the chain (only an app record's chain carries one);
   - `body_len` and `body_hash` equal the body's length and hash;
   - `security_version` is at least the store's floor when `roles` holds a release-line role
     (§ Rollback Floor), and inside the range of every certificate of the chain;
   - `signature` verifies under the signing key as a composite signature, both halves
     (§ Composite Signature);
   - for an app's seal, checked last: the anchor is the root the caller pins, and each group of the
     seal root lies under the prefix of every certificate of the chain. The root is parsed for its
     identifier and groups only once a record has passed every check above, at most once for the
     object, so bytes no anchored key signed never reach the seal's parser; a signed root that does
     not parse, or that names another identifier than the caller's, refuses the object (§ Seals and
     Sets).
5. **Refusal.** When no record passes, the object is refused. The refusal says whether any record
   named an anchor (by `signer_key_id` without a certificate, by the first certificate's
   `issuer_key_id` with one) and, when one did, the check the first such record failed, so a log
   tells an object from an untrusted root from one whose trusted record failed.

A verifier that checks several objects MAY hold, for each certificate whose signature has
verified, the SHA-512 of the anchor key it verified under followed by the certificate, and take
the signature check of a record whose anchor key and certificate give a held digest as passed.
The check is a function of those bytes alone, and a digest stands for them unless SHA-512
collides, on which every signature already rests, so the result is the one a fresh verification
gives; every other check of step 4 is made for every record. A digest is 64 bytes where the key
and the certificate are at most 7,458. Each certificate of a chain is held under its own issuer's
key, an intermediate's certificate under the anchor's and the signing key's under the
intermediate's. The bootloader holds the certificates for the whole boot, so each certificate of the
chain every object of one signing key carries is verified once.

A record that chains to no anchor is how one object carries the signatures of several parties:
each system passes over the records of roots it does not trust and accepts the object on the one
it does.

---

## Verifier Discipline

The bootloader and procmgr follow it. procmgr follows it for a file it verifies at its reader's
request too (`procmgr_labels::READ_VERIFIED`): before it reads any byte, it refuses a file past its
role's bound (`procmgr_labels::READ_VERIFIED_MAX`, 64 KiB, for a file of any role but driver;
`READ_VERIFIED_IMAGE_MAX`, 16 MiB, for a driver image), and a driver image a reader whose signature
policy loads no driver asks for. It copies the file once into one run of frames it requests on the
reader's account and maps in its own address space alone, verifies that copy in the one role the
reader names (data, configuration, driver, machine-configuration, owner-trust or
boot-configuration) and under the name the reader gives, and gives the reader the run through a
capability that maps it read-only, keeping none of its own, with the pin of the root that verified
it, so the reader parses only the verified body, in bytes no process but memmgr can write
([procmgr IPC Interface](../services/procmgr/docs/ipc-interface.md) § Label 31: `READ_VERIFIED`).
No reader names the app role: an app's seal is verified when procmgr creates from the app, against
the boot store, together with the roots its creator's process tree admits
(§ Scopes), which a
reader's request does not carry, so procmgr refuses a request in the app role before it reads the
file. A reader whose policy holds the app role reads a file an app's seal lists through
`READ_APP_FILE` instead, which verifies the seal in the app role under the root pin and seal hash
the reader passes and checks the file against its seal line
([procmgr IPC Interface](../services/procmgr/docs/ipc-interface.md) § Label 38: `READ_APP_FILE`).
A driver image read this way is never code to its reader; only a create runs it, verified again:
devmgr reads the driver's declaration from the verified body and creates the driver from the same
run, which procmgr copies and verifies as it does every image it creates, so the bytes devmgr bound
on are the bytes that run ([driver-binding.md](driver-binding.md) § Driver Declarations).

- **Verify before parse.** No stage parses an object's body (its ELF headers, its table text)
  before the verifier has accepted it.
- **One read, one buffer.** The verifier works on a copy of the object that no other process can
  write, and the loader parses and loads only from that copy, through the body the verifier
  returned. A loader never reads the object from its source a second time.
- **Single exit, no fallback.** Every check fails to one refusal. No path loads an object after a
  refusal, retries it under a weaker policy, or treats a missing or malformed trailer as unsigned.
- **Strict parsing.** A parse error anywhere in the trailer refuses the object; a decoder reads
  only inside the slice it is given and never panics.

The bootloader reads the kernel and the bundle whole into its own allocations before it uses them
([boot-flow.md](../core/boot/docs/boot-flow.md) § Step 2: Load Bootstrap Bundle and § Step 3: Load
Kernel ELF). It verifies the kernel before it validates the kernel's ELF header, and every bundle
entry before it parses `init` or exposes a module; any refusal is one terminal `BootError` naming
the object, which halts the boot.

procmgr copies every image into frames it allocates on the child's account before it verifies it,
from a file and from a Memory cap alike: a boot module's Memory cap carries full rights
([capability-model.md](capability-model.md) § Memory), so its holder can still write the frames,
and a file server can still write a page it lends procmgr. It reads the object once, the
length the creator gives, page by page from the pages the file server lends or whole from the
Memory cap, into frames only procmgr maps; verifies the copy; parses and loads only the body the
verifier returned; and returns the frames to memmgr once the segments are copied into the child, or
into its binary's image object
([procmgr IPC Interface](../services/procmgr/docs/ipc-interface.md) § Image Verification). Any
refusal is one reply, `SIGNATURE_REFUSED`, logged with the name and the verifier's reason, and
creates nothing.

**Retained bodies.** The executable of an app is the one image a create may load without reading it
from its source. After procmgr has read an app's executable into frames only it maps, checked that
copy against its seal line and loaded it, it can keep a copy of those checked bytes, in frames it
alone maps, read-only from the end of the copy on
([procmgr README](../services/procmgr/README.md#image-sharing) § Image Sharing, Retained bodies). A
later create loads the kept body only when the line it found, in a seal verified for that create
under its creator's anchors, names the same SHA-512 and length, so the rules above hold for it: it
runs only bytes procmgr checked in a copy no other process can write, and a refusal never leads to
a kept body. What such a create does not show is that the file still holds those bytes: it finds
the file present and of the line's length, and does not read it. A create that asks for a private
image always reads the file.

A boot module keeps its trailer: `BootModule.size` is the length of the signed object, so procmgr
verifies an image created from a boot module as it does one read from a file. A consumer of a data
module the bootloader verified (the log-level configuration, the boot-time policy, or a platform
description table a bundle list names) takes the body through the codec's parse-only split, which
applies the parse checks of § Verification and no signature check; no loader uses it.

**The unsealed exception.** `CREATE_UNSEALED` (§ Code with no signer) creates a process from an
ELF no record verifies: the one path on which a loader parses an image's bytes without a signature.
procmgr still reads the image once into frames only it maps, and parses and loads only that copy,
through the load plan every create runs (`elf::plan`), which is fuzzed and proven on that path
([shared/elf/README.md](../shared/elf/README.md)); what it loads runs as its creator's agent, never
as system software. No other path and no other loader takes an unverified image, and no refusal
falls back to this one.

---

## Signature Policy in procmgr

procmgr requires a verified signature for every image it creates. procmgr's record of each creator
carries its signature policy, the set of roles its creates may load, and a create's object is
verified with that set as the roles it accepts. The un-badged creator (init, and svcmgr's mint
source) loads services, drivers and programs, and holds the app role, which loads no image: a create
verifies its object in the set's image roles alone (service, driver and program), so no seal is an
image, and the app role admits the reads of an app's files (`READ_APP_FILE`) and the creates from
an app (`CREATE_FROM_APP`), whose child holds the app role alone; the kernel and `init` are loaded
by the bootloader alone, the boot-module role is the bootloader's permission alone, and a data or
configuration object is never code. So every process procmgr creates, from a bundle entry's Memory
cap or from a file, is verified in the role it runs in. A child takes its creator's set, narrowed to
programs when its object's set holds program: a program starts programs and nothing else, and no
child holds more than its creator. A create on a session creator (a tree creator's counts as its
session creator's) loads only an image signed in the service, driver or app role: procmgr
intersects the creator's role set with those three, so a program-role image is refused
`SIGNATURE_REFUSED` for sessiond and for every process of every session. The program role serves
the processes made from a file outside sessions, svctest's program fixtures among them.

Both creation labels carry the name the creator expects, in the canonical form of § Signed
Attributes, which procmgr checks before it reads the object: `CREATE_FROM_FILE` the install path of
the file, `CREATE_PROCESS` the install path the image was signed under (a bundle entry's name is
its install path). The creator chooses the name, so the check binds the object to what the creator
asked for: a creator can load only an object signed under the name it gives, in a role its own
policy admits. It cannot pass one object off as another, or start a role its policy does not hold,
whatever name it gives.

**Apps.** A process of a session is created from an app's entry through `CREATE_FROM_APP`, which
carries the app's directory, the entry, and the root pin, identifier and seal hash the session's set
holds for it ([services/procmgr/docs/ipc-interface.md](../services/procmgr/docs/ipc-interface.md)
§ Label 39: `CREATE_FROM_APP`). procmgr verifies the seal in the app role against the boot store,
together with the creator's process-tree anchor set (§ Scopes), on a
record whose chain ends in that root pin and whose prefixes hold the identifier and groups, passing
over every other record (`objsig::app::verify_seal`; § Seals and Sets), and creates the process
only when the seal's identifier and hash are the ones given; it
checks the entry's executable against its seal line before it parses it. A session's creator holds
the app role in its signature policy, and `CREATE_UNSEALED` where § Code with no signer allows it.
What procmgr records of the process, its identity and entry, is
[application-model.md](application-model.md)'s § Identity.

The override, a mark on a creator's record that lets it create from an image no record verifies, is
`CREATE_UNSEALED` (§ Code with no signer). init,
svcmgr and devmgr never hold it: every service or driver they start is verified. In the default
image no process holds it. The boundary between system software, which is always verified, and
code no key signed is therefore which creators hold the right: a process of an app entry whose seal
declares `runs-unsealed`, in a process tree its profile flags, and what it creates runs as its
agent. It is a capability, not a mode or a mount.

Each create therefore costs one composite verification of its image, with the SHA-512 of the
image, and one more for each certificate of the signer's chain, two at most, that procmgr's
certificate cache (`CERTIFICATE_CACHE_LEN`, 8, the oldest replaced first) does not hold, or that
another create's
write-back of the cache lost it ([`shared/objsig`](../shared/objsig/README.md)). A composite
verification is one Ed25519 verification and one ML-DSA-65 verification (§ Composite Signature
states their cost in the bootloader). On x86_64 under KVM they cost procmgr about what they cost
the bootloader: about 0.9 to 1.4 ms and 0.12 to 0.19 ms. On riscv64 under QEMU's TCG emulation
both are slower in procmgr than in the bootloader, at 4 vCPUs: the Ed25519 half about 50 to 70 ms
per verification in a debug build and 10 ms in a release build, against about 10 ms for the same
debug code built without the vector extension, and the ML-DSA-65 half about 1.4 ms in a debug
build and 3.9 ms in a release build. Userspace is built for
`xtask/targets/riscv64a23-seraph.json`, which enables the vector extension (`+v`), so LLVM
vectorizes the field multiplication, the conditional swap and the point addition of
[`shared/crypto`](../shared/crypto/README.md) with RVV instructions; the bootloader's target has
no vector extension, and its copy is scalar. TCG emulates each vector instruction element by
element through helper calls, so the vector code is the slower one there. The figures are the
emulator's: the code is the one the target's hardware runs, and no rule bounds the cost.

---

## Scopes

The system scope and the machine scope are built: procmgr serves the verified-index handle, the
trust file, the anchor set and `TRUST_EXTEND`
([services/procmgr/docs/ipc-interface.md](../services/procmgr/docs/ipc-interface.md) § Label 54 to §
Label 58), sessiond gives the machine scope to each session's tree whose profile's `trust` rule
names it ([session-supervision.md](session-supervision.md) § The machine scope), and the view
service composes the machine set it reads through the handle `INIT` carries, and `admit local`
admits a statement signed under the boot store's anchor marked `MACHINE_LOCAL`. Design intent, not
yet implemented: the owner scope (#2172, v0.5.0).
[application-model.md](application-model.md) § Stores and sets summarizes this section.

Every root an app's seal chains to belongs to one trust scope, given by where the root is held:

| Scope | Roots held in | Trusted for | Counts in |
|---|---|---|---|
| System | The boot store: the store built into the bootloader, and the enrolled store, whose pins lie in a firmware variable and whose keys are key files on the ESP (§ Trust Store) | The roles each root's usage holds | Every verification of the bootloader and procmgr |
| Machine | The `trust/` directory of the machine's provisioning statement, under `/data/machine/config/` ([filesystem-layout.md](filesystem-layout.md) § The machine's tree) | The app role alone | The process trees sessiond gives the root |
| Owner | An owner's `trust/` directory, under `/data/owners/<owner id>/` | The app role alone | The process trees of that owner's sessions |

A root the boot store holds is a system root wherever else it is listed.

**The provisioning statement** is a machine's signed configuration under `/data/machine/config/`:
its index, its `trust/` directory, its machine profiles and grants, and the machine set, written off
the machine or by the local signer (§ Configuration, Local signer). Every file of it is signed in
the machine-configuration role under its install path. Its index is a directory index (§
Configuration, Directory index) that carries a `sequence` and whose names are relative paths: one
or more components in the canonical form of § Signed Attributes separated by single `/`, strictly
ascending byte for byte, none the index itself; the names rule is `shared/objsig`'s. A name whose
install path, the statement's directory, `/` and the name, is longer than a signed name's 256 bytes
names a file no signature can name, which no read verifies. Image policy
names the roots whose statements a machine accepts (`machine-config = admit [local] <root pin> ...`,
`local` naming the machine's local root, the anchor marked `MACHINE_LOCAL`, whatever its pin), and
two counts: `machine-config.trust`,
the roots a statement's trust directory may give, and `owner-trust.trust`, an owner's.

**The verified-index handle.** sessiond passes procmgr the statement's directory, the pins image
policy admits, whether it admits the local root, and the two counts (`OPEN_INDEX`). procmgr
resolves `local` to the pin of the anchor of its boot store, the merge of the built-in and enrolled
stores, that carries `MACHINE_LOCAL`, and adds it to the admitted pins; with no such anchor `local`
admits nothing. procmgr verifies the index in the machine-configuration role, refuses it unless the
root that verified it is one of the admitted pins (`READ_VERIFIED` itself takes no expected roots),
and returns a handle that carries the admitted pins and the counts, with the index's `sequence` in
the same reply; a process holds at most two handles at once ([limits.md](limits.md)). Every read of
a file of the statement names the handle (`READ_MEMBER`): procmgr verifies the file under its
install path in the same role and under an admitted pin, and checks its body's SHA-512 against its
index line. Every consumer of the statement reads through one verification, and none enforces the
pins or the counts alone. sessiond chooses which directories a tree is given, and parses no trust
material.

**The trust file.** A root of a `trust/` directory is one file: one 2,024-byte anchor record in the
trust store's layout (§ Trust Store), whose `label` is a nonempty UTF-8 name of at most 32 bytes
padded with NUL bytes, followed by its trailer. procmgr refuses a trust file whose usage holds a
role other than app and `CERTIFY`, whose flags are not zero, whose label is empty or not UTF-8,
whose key id is a boot-store root's under another pin, or that lies past its directory's count; a
key id the boot store revokes is revoked in every scope.

**The anchor set of a process tree.** A process tree verifies apps against the boot store together
with one anchor set, of at most 16 roots ([limits.md](limits.md)), fixed when its first process is
created. sessiond asks procmgr for a tree's set with `TRUST_EXTEND`, a right of the session-creator
kind, naming through the verified-index handle the trust directories of the scopes the profile's
`trust` rule admits (§ Showing scope): the machine directory, for a session whose rule names the
machine scope on a machine whose image policy admits a statement procmgr verified. A session whose
rule excludes the machine scope opens no statement and is given no set, and so is one whose
statement procmgr refuses. procmgr builds the set from those trust files and mints a
tree creator, a kind served the session creator's creates and nothing that mints or widens a set;
each process created on it is recorded with the set, and its image's seal verified against the boot
store with it. sessiond creates the session's leader (`CREATE_FROM_APP`) and its view service on the
tree creator. Every child inherits its creator's set and cannot change it; no later request widens
it, and `CONFIGURE_TREE` carries none. The set is charged to the session's node, through the
charge-only handle sessiond passes with `TRUST_EXTEND`, shared by reference, and freed when the tree
creator and the last process of the set have ended. procmgr reuses a cached verification of a seal
only for a reader whose boot store or set gives the seal's root the usage it verified under.

**The machine set**, the statement's `apps.set`, is read by the session's view service through the
same handle (`READ_MEMBER`), which sessiond passes it in `INIT`, and composed with the image's sets.
Its freshness is the statement's.

**The statement's `sequence`.** At every `OPEN_INDEX` sessiond compares the index's `sequence`,
which procmgr verified, with two bounds, and refuses an index below either whole, as no machine
configuration: no trust root, set, profile or grant of it reaches a session. sessiond compares a
number and parses no trust material, and no session's process has a part in it.

- The floor is the highest `sequence` sessiond has applied, which it records in machine state,
  `/data/machine/state/sessiond/statement` ([session-supervision.md](session-supervision.md) § The
  configuration reader).
- The mark is the highest `sequence` a session of this boot was started on, in sessiond's memory
  alone. A session runs on the statement it finds, which sessiond need not have applied: one put in
  place while the system runs is applied at the next boot, and the image's boot profiles start
  before the boot's read. A session's start raises the mark once it has opened the statement,
  whether or not the rest of the start succeeds.

A machine set whose own `sequence` is below an earlier one's is composed when its index is not
older: the signer that raised the index's vouches for every file it names. A newer statement that
proves bad once a session has started on it cannot be backed out to the older one before a reboot,
nor after one that applied it; the way out is a statement signed with a `sequence` above it. A
restore made while the system is off brings an older record back with an older statement, which only
the local signer's counter would catch (design intent,
[#1416](https://github.com/kottlerg/seraph/issues/1416)).

**Recovery of the floor.** sessiond never repairs the record. One that is damaged refuses every
statement, and one above a statement's `sequence` refuses that statement. The statement's writer,
off the machine, rewrites the record or removes it together with the statement, the same writer
that restores both with the machine's state; an absent record is no floor, a machine's first
statement.

**Owner scope.** An owner's trust files, the index of its trust directory and its set are signed in
the owner-trust role under install paths that carry the owner's identifier, so a signature for one
owner never verifies for another, and its roots count only in that owner's sessions (#2172).

---

## Showing scope

An app's identity is (root pin, identifier) ([application-model.md](application-model.md)
§ Identity). Wherever the system shows an identity to a person (a launch listing, the log viewer,
the attention screen, an agent's "agent of"), it shows the identifier with its root's scope and
label, both taken from trust material and never from the app's own text: a system root's label from
the boot store's anchor, a machine root's from its signed trust file (§ Scopes), and an owner root's
from the owner's (#2172). procmgr's identity reply carries the scope and the label beside the root
pin, the identifier and the entry, so every place that shows a process's identity reads one source
([services/procmgr/docs/ipc-interface.md](../services/procmgr/docs/ipc-interface.md) § Label 40:
`QUERY_IDENTITY`). procmgr reads both as it answers, from the boot store first and then from the
anchor set of the process's tree, so a root the boot store holds is shown as a system root wherever
else it is listed. A label is signer-chosen text, shown escaped as the bootloader shows one (§ Trust
Store, On every boot). The shell shows an app before any process of it runs: its `commands` listing
and the line it writes before it launches an app of a root not of the system scope take the scope
and the label from procmgr's `QUERY_ROOT` for the root the view service resolved the command to,
which answers from the same trust material
([apps/shell/README.md](../apps/shell/README.md)). `log senders` lists each sender with the
identity logd learned of procmgr for it, an agent, whose reply carries `IDENTITY_AGENT`, as
`agent of` its creator's ([apps/log/README.md](../apps/log/README.md) § Usage).
Design intent, not yet implemented: the attention screen (#2166, v0.3.0), which shows the reply's
fields and an agent the same way.

A profile's `trust` rule names the scopes its launches accept: `trust = system machine owner`, all
three by default in an interactive profile, system and machine in a server profile. The rule names
the system scope always: the boot store verifies every process of every tree, so no tree can be
built without it, and a rule that left it out would be enforced by the view service alone. It is
enforced twice: sessiond gives `TRUST_EXTEND` only the named scopes' directories, so a tree whose
rule excludes the machine scope holds no machine root and procmgr verifies no app under one in it;
and the view service asks procmgr the scope its own tree gives the root of each row it composes
(`QUERY_ROOT`, [services/procmgr/docs/ipc-interface.md](../services/procmgr/docs/ipc-interface.md)
§ Label 59), and composes no row of a root the tree does not hold, so such apps are left out of
`/apps` and `/commands`, a lookup of one finds nothing, and a launch of one is not resolved
(application-model.md § Discovery). No owner's root is held by any tree yet (#2172), so a rule that
names the owner scope gives nothing beyond the other two.

---

## Code with no signer

Code no key signed (a build script, a program a person just compiled) runs only as an agent of the
app that starts it. [application-model.md](application-model.md) § Unsealed agents states what an
agent holds.

- **The right.** `CREATE_UNSEALED` is a request on the creator's own procmgr capability, never on
  a process handle, so no process creates an agent in another's name. procmgr admits it only from a
  process of an entry whose seal carries `runs-unsealed`, in a process tree sessiond flagged from
  its profile's `unsealed = yes` (`CONFIGURE_TREE`), or from an agent of one. Both are off by
  default. The flag lies on procmgr's record of the tree and the attribute on its record of the
  process, from the seal it verified: neither is a flag a caller asserts.
- **The image.** procmgr creates the agent from an ELF that no record verifies, the one exception
  to § Verifier Discipline (The unsealed exception).
- **The record.** procmgr records the agent as an agent of its creator's identity, with no identity,
  container or grant of its own (`IDENTITY_AGENT`). It runs under its creator's view
  (`INHERIT_VIEW`), which the view service admits for an agent of a process of the view's own app
  and refuses a launch (`LAUNCH_VIEW`) of, so it holds what that view holds and nothing more.
  procmgr's identity reply flags it, so a place that shows its identity shows it as "agent of" its
  creator's (§ Showing scope). Its `ProcessInfo` names the path it was created from, which std
  answers as its own executable (`current_exe`).
- **No leader creates one.** procmgr refuses the create from a job root, a session's leader. A
  leader's spawn of a file on a job badge launches the image's runner, the entry `run` of
  `seraph.run`, as that job, and the runner creates the agent, which holds the runner's grants and
  not the leader's ([apps/run/README.md](../apps/run/README.md)).
- **Who carries the attribute.** In the image set, the shell's entry and the runner's carry
  `runs-unsealed`: each runs a file a person names, as an interpreter runs a script. No profile the
  image ships sets `unsealed = yes`, so in every shipped session procmgr refuses them the create;
  test profiles alone set it: usertest's, for its agent cases, and svctest's `job-leader`, for the
  agent cases of its `procmgr_app_create` phase (`services/svctest/src/phases/app_agents.rs`);
  `job-leader-sealed` mirrors that profile with the flag left off.

An agent therefore holds no more than an interpreter app running a script would: its authority is
its creator's, given to code its creator chose to run.

---

## Configuration

Implemented, apart from the local signer and the roles of the machine (below), which are design
intent, not yet implemented.

**Policy-bearing files.** A file is policy-bearing when a process on the running system reads it
and acts on it with authority. Each is signed, and verified by its consumer before it parses it:

| Files | Consumer | Signed in |
|---|---|---|
| `/system/config/svcmgr/services/*.svc`, the service recipes | svcmgr, at handover | configuration, with the directory's index |
| `/system/config/devmgr/classes/*.class`, the device class files | svcmgr, at handover | configuration, with the directory's index |
| `/system/config/devmgr/platform/*.platform`, the platform description tables | devmgr | data (§ Verifier Discipline) |
| `/system/config/init/log-levels.conf`, the log-level configuration | init, from its boot module | configuration, verified by the bootloader (below) |
| `/system/config/boot/policy.conf`, the boot-time policy | devmgr, from its boot module | configuration or boot-configuration, verified by the bootloader (below) |
| `/system/services/drivers/index` and, in a services-layer image or a test image, `/system/tests/drivers/index`, the drivers directories' indexes | devmgr | configuration, as a directory index (below); each driver image it names is signed in the driver role |
| `/system/config/vfsd/storage.conf`, the storage statement | vfsd, through procmgr's verified read | configuration, under its install path; no index, since its removal withdraws the roles it gives and grants none ([storage.md](storage.md) § GPT Role-GUID Discovery); the restrictions a later form of it adds, which its removal would lift, are design intent ([#1958](https://github.com/kottlerg/seraph/issues/1958); [threat-model.md](threat-model.md) § Disk Images, Gaps) |
| Image profiles, image grants, image policy (`/system/config/sessiond/policy.conf`), its grants ceiling (`/system/config/sessiond/machine.grants`) and the image's spaces (`/system/config/sessiond/spaces.conf`) | sessiond, through procmgr's verified read; each session's view service reads its profile's image grants again, at the digest sessiond accepted, and, beside the statement's machine grants, the grants ceiling, at the digest sessiond accepted | configuration; the profiles and grants with their directories' indexes, image policy, its grants ceiling and the spaces file alone, since their removal binds no profile and lets a machine grant give no ask, and the spaces file's removal takes the image's spaces away and gives no one their storage, a space's owner being keyed by its origin and root |
| The image set, `/system/config/apps.set` | The view service, through procmgr's verified read | configuration, under its install path (§ Seals and Sets) |
| The provisioning statement under `/data/machine/config/` | sessiond's configuration reader, the view service for the machine set, and procmgr for its index and trust files | machine-configuration, through the verified-index handle (§ Scopes); svctest's `procmgr_trust` phase opens the test statement a test image carries, and its `machine_config` phase has sessiond's reader read it |
| The per-machine storage statement, `/data/machine/boot/storage.conf`; design intent (#1416) | vfsd, through procmgr's verified read | boot-configuration, under its install path; vfsd accepts the role for that path alone |
| An owner's trust directory and set; design intent (#2172, v0.5.0) | procmgr, the view service | owner-trust (§ Scopes) |

No guest reads the other files under `system/config/`, so none is signed but the bundle's index,
`/system/config/boot/bundle.index`, which the bootloader reads (§ Which Stage Verifies What): the
bundle lists, which xtask reads when it packs, and the recipe and class sources of
`/system/config/svcmgr/debug/`, `/system/config/svcmgr/tests/` and `/system/config/devmgr/tests/`,
which a pack that stages them copies into the two indexed directories, where it signs them.

**Boot-time configuration.** A policy-bearing file read before the root filesystem is mounted
travels in the bundle: a file on the root filesystem is read through drivers its policy may govern.
The bootloader verifies a bundle entry whose name lies under `/system/config/`
(`boot_protocol::bundle::is_configuration`) in the configuration role, and the boot policy and the
bundle's index in configuration or boot-configuration (`objsig::RoleSet::BOOT_POLICY`), under its
name, before it exposes any module, so a key whose usage lacks the configuration role cannot sign
one, nor the policy or the index a key whose usage holds neither role (`Failed(KeyUsage)`). A
platform description table a bundle carries, named under `/system/config/devmgr/platform/`
(`boot_protocol::bundle::PLATFORM_TABLE_PREFIX`), is the exception: it keeps the boot-module role of
every other entry, since a table shapes what devmgr trusts before the root filesystem exists, and
devmgr takes a boot module as a table only under that name, so a key trusted for configuration alone
supplies none. All boot-time policy is one file, `/system/config/boot/policy.conf`
(`boot_protocol::bundle::POLICY_ENTRY_NAME`), whose format and keys
[`shared/boot-policy`](../shared/boot-policy/README.md) defines; its one key is `dma-confinement`
([device-management.md](device-management.md) § DMA Safety Model). init forwards it to devmgr with
the other boot modules outside its bootstrap set, and devmgr reads it before the first driver
starts. A requirement that held only while its file was present would be turned off by a bundle
without the entry. Every bundle therefore carries the policy, each key at its default written out;
the bootloader refuses a bundle without it (`BootError::InvalidBundle`), so a bundle whose signed
index omits it fails too, and a bundle that lacks an entry its index names (§ Which Stage Verifies
What); xtask refuses to pack a bundle without it, or with a policy `boot-policy` refuses; and a
consumer handed no policy, or one that does not parse, applies every requirement. The bootloader
accepts the bundle's boot policy and its index signed in boot-configuration as well as configuration
(`objsig::RoleSet::BOOT_POLICY`), so a machine's local signer can sign the bundle index of its own
bundle (Local signer, below, design intent); it signs a boot policy only when it equals the image's,
so no key of the machine changes a key of the policy. The lock is no key of the policy (§ Trust
Store, The effective lock). An older validly signed policy still verifies, as an older signed
configuration file does (§ Threat Model, Configuration removal, addition or mixing); a policy whose
freshness a TPM counter attests is [#1416](https://github.com/kottlerg/seraph/issues/1416).

**Directory index.** A per-file signature does not show that a file was removed: a consumer that
lists a directory starts a system without the recipe an attacker deleted, and one that binds the
drivers it finds binds a driver an attacker added. Each directory svcmgr reads, and each drivers
directory devmgr reads (`/system/services/drivers/`, and `/system/tests/drivers/` in a
services-layer image or a test image), therefore holds a file `index` beside the files it names,
signed in the configuration role under
`<directory>/index`: UTF-8 text, one line per file, each ending in `\n`: the file's name, one space,
and the 128 lowercase hex digits of the SHA-512 of its body, the file less its signature trailer, so
signing a file again leaves its line unchanged. The names are strictly ascending byte for byte, each
one path component in the canonical form of § Signed Attributes and none `index` (`objsig::index`).
An index naming no file is empty. The index binds the set of files the directory held when it was
signed and the body of each, so an older signed copy of one file under the current index is refused.
A whole older directory with its older index verifies (§ Threat Model, Configuration removal,
addition or mixing).

svcmgr reads the index through procmgr's verified read, then each file the index names, refuses a
body whose SHA-512 is not the one its line holds, and parses only the bodies it accepts. It
reports, and passes over, a named file that is missing, that procmgr refuses, or whose body does
not match its line, as it does a file that does not parse; it reports the files of the directory the
index does not name, the first of them by name and the others by their count, and does not read
them. When the index is missing or refused, svcmgr reads no file of the directory: for `services/`
it launches no service from a recipe, and reports each service init registered as one without a
definition, which it does not supervise; for `classes/` it configures no device class. procmgr's
refusal and svcmgr's report of each are logged lines on the console ([svcmgr Service
Definitions](../services/svcmgr/docs/service-definitions.md) § Reconciliation).

devmgr reads a drivers directory's index the same way, then each driver image the index names, in
its order, through procmgr's verified read in the driver role under the image's install path, and
takes a declaration only from a body whose SHA-512, which procmgr's reply carries
(`procmgr_labels::READ_VERIFIED`), is the one the index holds for it. It reports, and does not
bind, a named driver that is missing, that procmgr refuses, or whose body does not match its line;
it reports a file of the directory the index does not name, and does not read it. When the index is
missing, refused, or does not parse, devmgr reads no driver of the directory, reports so, and binds
only the drivers it holds as boot modules; a read procmgr refuses with an error a later read can
outlive is retried first, as a refused read of a driver is ([services/devmgr
responsibilities](../services/devmgr/docs/responsibilities.md) § Create retry). A restart of a
driver from the directory reads the index again and creates the driver only from the body it now
holds, so a restart never binds a copy the deployer's index does not name
([driver-binding.md](driver-binding.md) § Principle). The pack writes a drivers directory's index
from the driver images the directory holds that the image it composes holds (§ Signing), so adding a
driver to a system is installing its image and signing the directory's index again.

**Roles and anchors.** A consumer of configuration accepts a chain to any anchor whose usage holds
the configuration role, and no binary is accepted in it. An anchor's usage scopes it by role
(§ Trust Store), so a store can carry, beside the anchors of the system's software, an anchor
trusted for configuration alone, which signs configuration and no image. A record signed by a key
whose usage lacks the configuration role is refused for configuration (`Failed(KeyUsage)`), as a
record of a configuration-only key is for any image.

A reader that requires configuration (the recipes, the class files, and image policy, profiles and
grants) refuses boot-configuration and machine-configuration, and each
reader of a machine role names its role and refuses another, so a machine's configuration key signs
neither image policy nor a recipe: `READ_VERIFIED`'s role word names the one role its reader
requires. Its reply carries the pin of the root that verified the file, which a reader that admits
roots by pin compares with its own; `READ_VERIFIED` takes no expected roots.

**Local signer.** Design intent, not yet implemented
([#1416](https://github.com/kottlerg/seraph/issues/1416)). Some configuration is per system, and
some is later edited on a running system by a user allowed to edit it. A signature defends against
an edit made from outside the running system (a powered-off disk, a side channel to the storage);
an edit from inside is userspace policy. Against a powered-off disk the local signing key MUST NOT
be readable from that disk: it is held outside the machine or sealed to the measured boot, and a
service of the running system signs an edit, and the directory's index, on behalf of a user allowed
to make it. The local root is the anchor marked `MACHINE_LOCAL` (§ Trust Store), enrolled per
machine by a trust request, whose usage lies within machine-configuration, owner-trust,
boot-configuration and `CERTIFY`: never configuration or a role that runs code, so it signs
per-machine configuration without widening what may run. It certifies one key per role: the
machine-configuration key signs provisioning statements and the machine set, the owner-trust key an
owner's trust directory and set under that owner's name alone, and the boot-configuration key the
per-machine storage statement and the bundle index of the machine's own bundle. The index is per
directory, so distributed configuration keeps the distributor's signature in the configuration role,
and a file needs no second signature.

---

## Signing

Implemented in xtask; the options are in
[xtask/README.md](../xtask/README.md#signing) § Signing.

**Keys.** Every builder generates a local root, an intermediate and a signing key on its first
build, in a per-user directory outside the work tree
(`seraph/signing/ed25519-ml-dsa-65-chain-3-roles-1-13-prefix-fixtures-machine-root` in the user's
data directory, or the directory `SERAPH_SIGNING_DIR` names): the root certifies the intermediate,
with `CERTIFY`, and the intermediate the signing key, each certificate of version 3, for every role,
with no prefix, since a certificate whose usage holds a role but app carries none (§ Certificate
Format, Prefix); the store lists the root with `LOCAL`, trusted for every role. Every object a build
signs therefore carries a three-key chain (§ Certificate Format, Chains).

In the same generation the root certifies a second intermediate, the fixture intermediate, with
`CERTIFY` and the app role alone, under the prefix `test.seraph.prefixed`, and that intermediate
certifies two fixture keys, each for the app role alone: one under `test.seraph.prefixed`, and one
under `test.seraph.elsewhere`, a prefix that does not lie under its intermediate's. The pack signs
with them only the prefix refusal fixtures of the test sets and their control, a seal inside the
prefix ([testing.md](testing.md) § Harnesses in sessions). They add nothing to what the identity
can already sign: the signing key is certified for every role, the app role among them, with no
prefix, so it signs any seal a fixture key can, while a fixture key signs a seal alone, which a
verifier refuses whose identifier or group lies outside its chain's prefixes.

The same generation draws a fourth root key, the machine test root, which no certificate names and
the build's trust store does not hold. The pack writes with it the trust file of the test
statement under `/data/machine/config/` and signs the machine test app's seal directly, as a root
in the app role, so the app verifies only in a process tree whose anchor set holds that trust file
(§ Scopes; [testing.md](testing.md) § Harnesses in sessions). The machine local test root is a fifth
root key, which no store built into a bootloader holds and no file of the identity holds: each half
of its seed is the first 32 bytes of the SHA-512 of a domain string and the machine test root's
seed, so it is fixed by that seed. svctest's image enrols it marked `MACHINE_LOCAL` by a trust
request that `cargo xtask mkdisk --svctest` stages and the identity signs in the enrolment role, and
it signs the statement svctest opens under `admit local` ([xtask/README.md](../xtask/README.md) §
Signing).

The secret keys of the root, of the intermediate and of the fixture intermediate each certify during
that one generation and are never written: the directory holds the signing key's secret, its two
seeds (§ Composite Signature), readable by its owner alone, the two certificates of its chain, the
fixture keys' seeds and their chains under `prefix-fixtures/`, the machine test root's seed under
`machine-test-root/`, and the store of the anchors it
contributes. An identity in the directory `SERAPH_SIGNING_DIR` names may hold a chain of one
certificate or two, each of version 2 or 3, and may lack the fixture keys, as one an external signer
holds may; a pack under such an identity says so and writes the test sets without the fixtures they
sign, and the image check requires those fixtures exactly when the identity holds the keys. The
default directory's last component names the signature algorithm, the depth of the key's chain, the
roles, 1 to 13, the key is certified for, and that the identity holds the fixture keys and the
machine test root, so an
identity of the earlier Ed25519 format, one whose key the root certified directly, one certified
before the configuration, the enrolment or the machine roles existed, or one generated before the
fixture keys or the machine test root existed, in the directory it used, is never loaded;
xtask refuses a directory `SERAPH_SIGNING_DIR` names that holds one of another format, saying that
its format is the reason, a signing key the build's trust store does not trust for every role,
naming the roles it lacks, and an identity without a certificate whose key is an anchor of that
store holding `CERTIFY`: a key that is its own root signs only as an anchor without `CERTIFY`, since
a root that certifies signs no record (§ Certificate Format, Chains). xtask refuses a directory or a
key file whose canonical path lies inside the work tree, `target/` included. CI generates its keys
per build job in the runner's temporary directory; `build-test.yml`'s build job ships them to the
cells of its run with the tree they sign, as an artifact kept three days, and the other jobs discard
them with the job. No store but the ones those jobs build trusts them.

**External signer.** In place of a key file, xtask runs a configured signer command
(`SERAPH_SIGNER`): it receives the encoded signed attributes on its standard input and writes the
3,373-byte composite signature to its standard output, which is how a hardware token or a CI secret
signs. The identity directory then holds the signing key's certificate, or its public key when it is
a root, and the store, and no secret. xtask verifies every signed object under the trust store it
builds, with each of its roles, its name and the architecture its loaders expect, before it writes
it, so a faulty signer, or a store that does not trust the key, fails the pack instead of writing an
object its loader would refuse.

**Store and bootloader.** Each command derives the store from the signing identity and the
deployer's store its environment names. The bootloader's build embeds the store in the image's
read-only data, behind a 16-byte marker and the store's length (`objsig::embed`), the same layout on
a PE image and on a flat one. Every pack after that, the build's own included, reads the store out
of the installed bootloader (`/system/kernel/boot.efi`, which the pack copies to
`\EFI\seraph\boot.efi` and to the removable-media fallback) and refuses to sign unless it holds
exactly one marker and a store equal to its own: a pack whose environment changed since the
bootloader was built would otherwise sign under a store that bootloader refuses.

**Implementation.** The host signer is Seraph's own: no crate from a registry is a dependency
([coding-standards.md](coding-standards.md) § Dependencies). Ed25519 key generation and signing
join verification in [`shared/crypto`](../shared/crypto/README.md), and ML-DSA-65's beside
them; `objsig::composite` composes them. xtask, the host caller, draws each half's 32-byte seed
from the host's operating-system random source and passes it in. For ML-DSA-65, `shared/crypto`
guarantees what its README states (the key from FIPS 204 Algorithm 6, the deterministic signature
of Algorithm 2, its timing). For Ed25519, `shared/crypto`, which does no I/O, guarantees:

- a public key is derived from its seed as RFC 8032 § 5.1.5 specifies;
- a signature is deterministic, as RFC 8032 § 5.1.6 specifies: one key and one message give one
  signature, whose S is below the group order L;
- no branch and no memory index depends on a secret value (the seed, the secret scalar, the nonce
  prefix, or the nonce), only on the message length and on public values;
- the primitive holds no key between calls: its caller passes the seed on every call;
- tests show that a key and a signature equal, byte for byte, the ones the testkit's OpenSSL
  reference vectors give for the same seed and message, and that every signature it makes verifies
  under `ed25519_verify`.

A deterministic signature keeps a build reproducible under one key: two builds of the same sources
with the same key produce the same image.

**What is signed.** xtask signs each object once, in the sysroot, under the roles and the name of §
Signed Attributes: the kernel, and every ELF image it installs under `system/services/` and
`system/tests/` outside an app store ([build-system.md](build-system.md) § Build Output: the
Sysroot). The base programs under `sysroot/programs/` are unsigned build output, signed only as the
executables of their apps in the bundles the pack seals. An image under a `drivers/` directory is a
driver, one under a `programs/` directory a program, and every other a service; an image a bundle
list names as an entry carries boot module beside that role. The kernel, installed at
`/system/kernel/kernel`, is signed `kernel`, and `/system/services/init`, the object of the init
harness's `init` slot, `init`, each with its one role. `/system/tests/ktest`, the ktest harness's,
is signed `init` with the init role only in an image packed with the ktest harness's bundle, and in
every other image as the service its location makes it, so an image that does not boot the harness
carries no second object that boots as init. The configuration files a bundle list names (the
log-level configuration, `/system/config/init/log-levels.conf`, and the boot-time policy,
`/system/config/boot/policy.conf`) are installed files, each signed with the configuration role, in
which the bootloader verifies a bundle entry under `/system/config/` but a platform table, the
boot-time policy in boot-configuration too (§ Which Stage Verifies What), and their readers take the
body through the parse-only split (§ Verifier Discipline). A platform table, installed at
`/system/config/devmgr/platform/`, is signed with the data role alone, and procmgr verifies it for
devmgr before devmgr parses it (§ Which Stage Verifies What). Every regular file under a data tree
(`DATA_TREES` in `xtask/src/signing/mod.rs`: `/system/config/devmgr/platform/` and
`/data/owners/svctest/signed/`, svctest's fixture of the verified read) is signed with the data role
under its install path, beside the role the bootloader verifies its bundle entry in when a bundle
list names it (configuration under `/system/config/` but a platform table, boot module elsewhere).
Every regular file of a configuration directory (`CONFIG_TREES` in `xtask/src/signing/mod.rs`:
`/system/config/svcmgr/services/`, whose files are `.svc` recipes, `/system/config/devmgr/classes/`,
whose files are `.class` files, `/system/config/profiles/`, whose files are `.profile` image
profiles, and `/system/config/grants/`, whose files are `.grants` image grants) is signed with the
configuration role under its install path, and the pack writes the directory's index from the files
the directory then holds and their bodies, and signs it the same way (§ Configuration); a
subdirectory, or a file of another suffix, fails the pack. Every single configuration file a guest
reads through the verified read (`CONFIG_FILES` in `xtask/src/signing/mod.rs`:
`/system/config/vfsd/storage.conf`, the storage statement, image policy,
`/system/config/sessiond/policy.conf`, its grants ceiling,
`/system/config/sessiond/machine.grants`, and the image's spaces,
`/system/config/sessiond/spaces.conf`, each when staged) is signed with the configuration role
under its install path, with no index. The pack writes the index of each drivers directory
(`DRIVER_TREES` in `xtask/src/signing/mod.rs`: `/system/services/drivers/` and
`/system/tests/drivers/`) whose index the image it composes holds, naming each driver image of the
directory that image holds (a test driver only in a services-layer image or a test image) with the
SHA-512 of its signed body, and signs it with the configuration role under `<directory>/index`; a
subdirectory, or a file that is not an ELF image, fails the pack. The pack writes the image store,
`/system/apps/`, and the image set, `/system/config/apps.set`, which it signs with the configuration
role under its install path, and in a services-layer image or a test image the test sets and their
stores under `/system/tests/apps/`, each set signed the same way ([testing.md](testing.md) § Sysroot
layout; `xtask/src/apps/`). It signs each app's seal with the app role alone under the app's
identifier, writes the seal and its sub-listings into the app's directory, named by the seal hash,
beside the app's files, and refuses an app its readers would refuse (§ Seals and Sets;
[application-model.md](application-model.md) § Stores and sets). A sub-listing, of a seal or of a
set, is no signed object: its reference in the signed root names its length and SHA-512. An ELF
image inside a store is an app's file, which its seal's line covers, and carries no trailer of its
own. The pack writes, after every other object is signed, the bundle's index,
`/system/config/boot/bundle.index` (§ Which Stage Verifies What), naming `init` and each install
path the bundle list of the harness whose bundle it composes names, each with the SHA-512 of the
signed body of the installed object, and signs it with the configuration role under its install
path; the compose appends it to the bundle as its last entry, and no bundle list may name it. Every
path that stages a file into a configuration directory (`mkdisk --repack-only`, the debug stub, the
harness test cases) stages it before the pack, so the pack signs it and names it in the index. The
ESP is composed by copying installed files and signs nothing, so each object on it, each bundle
entry included, is its installed file byte for byte ([boot-media.md](boot-media.md) § The ESP). The
sysroot's objects are signed in place each time a disk image is packed, before the pack composes the
ESP, for the harness whose bundle it composes. The refusal test's pack alone writes objects as it is
given them, in place of the sysroot's files in the images and never in the sysroot, so no later pack
signs a tampered body. Signing replaces a trailer the object already carries, and is deterministic,
so re-signing an unchanged image writes the same bytes. The other files under `system/config/` and
`data/` carry no trailer, since no process reads them as trusted input (§ Configuration), and
neither does the bootloader, which Secure Boot covers (§ Secure Boot). The security version is one
integer in the tree (`SECURITY_VERSION` in `xtask/src/signing/mod.rs`), raised by a security fix
that MUST make older images unbootable; every record carries it, and the store's floor is at least
it. A machine that boots a bootloader with the raised floor keeps it, and refuses every older
bootloader from then on (§ Rollback Floor).

**The trust store** is built from public key files: by default the builder's local root. A build
option (`SERAPH_TRUST_STORE`) names a deployer's store, which is merged with the default or, as
`SERAPH_TRUST_STORE_MODE` chooses, replaces it; its floor is the higher of the stores' floors and
the tree's security version. xtask writes the store to `target/xtask/signing/trust-store` before
it builds the bootloader, which embeds it.

---

## Secure Boot

Firmware verifies the bootloader only when the platform enables UEFI Secure Boot. Secure Boot is
used when it is enabled and is never a default boot dependency
([platform-requirements.md](platform-requirements.md)): the chain from the bootloader onward does
not depend on it, and without it the chain is as strong as the ESP's integrity. Secure Boot is
also what makes the machine's security floor a boundary (§ Rollback Floor), apart from riscv64 and
firmware that leaves its store to the running system, such as x86_64's OVMF built without SMM,
where the running system can rewrite the variable store that holds both the floor and Secure
Boot's own keys (§ Trust Store, The effective lock). The project ships no
shim and relies on no third-party certificate authority; a deployer remains free to boot through a
shim of their own.

**Signing.** The bootloader is Authenticode-signed with a key the deployer enrols in the firmware's
db. `cargo xtask build` signs the installed bootloader, `/system/kernel/boot.efi`, in place with the
db key that `SERAPH_SECURE_BOOT_KEY` and `SERAPH_SECURE_BOOT_CERT` name, a PEM key and its X.509
certificate set together, and checks the signature against the certificate before the image is
packed; both ESP copies are then the signed file ([xtask/README.md](../xtask/README.md#signing)).
With neither set, the bootloader is not signed. The signature is a PE Authenticode signature
(`sbsign`) on both architectures, the hand-built riscv64 PE included, which carries the
certificate-table slot it needs. Until the project's db certificate exists (§ Roots), every deployer
signs with a key of their own.

**Enrolment.** The firmware verifies the bootloader against its db once its platform key (PK) is
enrolled; with no PK it is in setup mode and verifies nothing. A deployer enrols, through the
firmware's setup menu or an enrolment tool that runs in setup mode, a PK of their own, a key
exchange key (KEK) the PK signs, and the certificate the bootloader is signed with in db. Keys
already in db, a vendor's or the Microsoft UEFI CA, may stay beside it; the project needs none of
them. Each key is RSA-2048 with SHA-256, the form every UEFI implementation takes. Secure Boot is
then turned on in the firmware's setup, which with a PK enrolled refuses every image db does not
admit, a tampered bootloader among them.

**State.** The bootloader reads the firmware's `SecureBoot` and `SetupMode` variables, under the
global GUID, and logs the state on every boot: `on`, `off` with its reason (the firmware does not
implement Secure Boot, setup mode, or keys enrolled with verification off), or `unknown` for a
`SecureBoot` of another shape. A variable that is not exactly one byte of 0 or 1 with the
boot-services and runtime attributes is not the firmware's, and never reads as `on`: with
`SecureBoot` at 0, a `SetupMode` of another shape, or none, reads as `off` with that as its reason.
That Secure Boot is on is reported, and required only by the lock: under an effective lock that sets
`secure_boot_required` (§ Trust Store), every state but `on` refuses the boot
(`BootError::SecureBootRequired`), and under any other lock no state stops it.

**The locked posture.** Guidance, not a default.
A deployer who locks a machine enrols their own db key and turns Secure Boot on; sets, in the
built-in lock of the bootloader they sign or in the variable's by a signed request,
`secure_boot_required`, `enrolment = signed` or `closed`, and `debug_knobs_refused`; and keeps
`lock_root`'s key offline, or sets none. The firmware then admits only their bootloader, which
refuses a floor below the machine's and a lock looser than the variable's, and no request an ESP
writer stages enrols a root, loosens the lock or turns the debug knobs on. A machine whose deployer
sets none of it keeps the unlocked boot this section describes. On riscv64, and on x86_64's OVMF
built without SMM, the posture is no boundary against the running system, which can rewrite the
variable's lock, the enrolled store and the floor (§ Trust Store, The effective lock). Secure Boot's
own keys live in the same store (§ Rollback Floor), and the firmware guards them only in its
variable services, so the raw write that changes the floor reaches them too, which is inferred and
not measured: the running system can put the firmware in setup mode or enrol a db key of its own for
the boots after it. Neither Secure Boot nor the built-in lock of the signed bootloader is then a
boundary against it.

**Testing.** `cargo xtask test secureboot` signs the bootloader with development keys, enrols
them in a variable store, and checks that the firmware boots the signed bootloader and refuses it
tampered or unsigned, and that a bootloader whose built-in lock sets `secure_boot_required`
refuses a boot with Secure Boot off, on both architectures ([testing.md](testing.md) § Gating,
Secure Boot).

---

## Roots

The project holds no trust root until a central repository exists. Every builder, the project's own
release build included, signs with a locally generated root, and an image is verified against the
root of the build that made it; the bootloader labels that root as locally generated on every boot.
A release image therefore carries no provenance a user can check beyond the release's
`SHA256SUMS`.

The project root and release signing are [#1073](https://github.com/kottlerg/seraph/issues/1073).
When the root is created, its key is held offline by the maintainer and certifies one release
signing key per minor-version line, held only as a secret of a protected CI environment whose every
run the maintainer approves. A local root already certifies through an intermediate (§ Signing).
Design intent (#1073): the project root certifies through at most one intermediate (§ Certificate
Format, Chains), so it stays offline behind it, and a third party's app keys are certified through
an intermediate whose prefix keeps them to that party's identifiers. A
system that trusts the project root may trust other roots beside it, or none but its own: an object
signed by both carries both records, and each system accepts the one it trusts. On-box key enrolment
for self-hosted builds is [#1072](https://github.com/kottlerg/seraph/issues/1072).

---

## Summarized By

[core/boot/README.md](../core/boot/README.md), [Application Model](application-model.md),
[Boot Media](boot-media.md), [System Bootstrap](bootstrap.md), [Storage](storage.md),
[Threat Model](threat-model.md),
[shared/boot-policy/README.md](../shared/boot-policy/README.md),
[shared/objsig/README.md](../shared/objsig/README.md)
