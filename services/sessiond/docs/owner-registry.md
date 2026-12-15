# sessiond Owner Registry

The owner registry's file format, what its checksum does and does not defend against, and the rules
by which sessiond finds, makes and refuses the owner of a machine profile or a space, as the
`sessiond-owners` crate (`owners/`) implements them.

---

## Implementation Status

The crate implements every rule below. sessiond derives each image profile's owner at load, and
reads the registry once at start and logs each damaged record. It loads no machine profile and no
space yet, so it reserves no owner, finds and makes none, and writes no record (design intent; not
yet implemented, [#2156](https://github.com/kottlerg/seraph/issues/2156)). No sessiond recipe asks
for its state directory yet, so `/data/machine/state/sessiond` is absent and the read finds no
file, the registry of no owner; the first write makes the directory, through the recipe's
`state = yes` once every image holds `/data/machine/state` (design intent; not yet implemented,
[#2156](https://github.com/kottlerg/seraph/issues/2156)).

---

## Owners and Keys

An owner, and its identifier, are [docs/filesystem-layout.md](../../../docs/filesystem-layout.md)
§ Owners'. An image profile's owner is derived (`OwnerId::of_image_profile`) and is never recorded.
Every other owner is recorded in the registry under its key:

- **Kind**: a machine profile, or a space.
- **Label**: the profile's or the space's name, an entry name
  (`objsig::app::ident::is_entry_name`): 1 to `objsig::app::ident::ENTRY_NAME_MAX` (64) bytes of
  `a` to `z`, `0` to `9`, `.`, `_`, `+` and `-`, the first a letter or a digit, the form of
  [docs/signing.md](../../../docs/signing.md) § Seals and Sets. `LABEL_MAX` is that bound.
- **Source**: the configuration that defined it, the image's (the configuration role) or a
  provisioning statement (the machine-configuration role), and the 64-byte pin of the root that
  signed it.

Two keys are the same key only when all three are equal, so a machine profile and a space of one
name, or one name defined under two roots, are different owners.

---

## File Format

The registry is the file `/data/machine/state/sessiond/owners` (`PATH`), in sessiond's state
directory, which no recipe makes yet (§ Implementation Status). It holds records only, with no
header, so no damaged byte refuses more than the owner of the record it lies in. An empty file, or
no file, is a registry with no owner.

Each record is `RECORD_SIZE` (256) bytes, so every record lies within one 512-byte sector and a
damaged sector damages whole records. The file holds at most `RECORDS_MAX` (1024) records. Integers
are little-endian.

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic, the bytes `SRPHOWNR` |
| 8 | 2 | Version, 1 |
| 10 | 1 | Kind: 1 a machine profile, 2 a space |
| 11 | 1 | Origin: 1 the image's configuration, 2 a provisioning statement |
| 12 | 1 | The label's length, 1 to 64 |
| 13 | 3 | Zero |
| 16 | 16 | The owner's identifier |
| 32 | 64 | The source's root pin |
| 96 | 64 | The label, zero past its length |
| 160 | 92 | Zero |
| 252 | 4 | CRC-32C of bytes 0 to 251 |

The checksum is CRC-32C: the reflected Castagnoli polynomial `0x82F63B78`, a register of all ones
to start, the remainder inverted; the CRC-32C of the ASCII bytes `123456789` is `0xE3069283`.

### Reading

Each record is decoded alone, from its own 256 bytes, so a damaged record never changes the
reading of another. A record is damaged, for the first of these that holds:

1. Its checksum is not the CRC-32C of its first 252 bytes.
2. Its magic is not `SRPHOWNR`.
3. Its version is not 1.
4. Its kind is not 1 or 2.
5. Its origin is not 1 or 2.
6. Its label is not in the label form.
7. A byte the format holds at zero is not zero.

A last record shorter than 256 bytes is damaged, and the bytes past `RECORDS_MAX` records are not
read and stand as one damage. A file sessiond cannot read is damaged as a whole.

A record of a version other than 1, or of a kind other than 1 and 2, is damage of that record
alone, which blocks new owners as any damage does (§ Rules). Accounts are owners from v0.5.0
([#2170](https://github.com/kottlerg/seraph/issues/2170)): a registry that holds them is written
by a sessiond that reads them, and a sessiond of an earlier version makes no owner beside them.

### What the checksum defends against

The checksum detects accidental damage: a torn or lost write, a decayed sector, a block of another
file. CRC-32C detects every burst of at most 32 bits, and lets another error through with a
probability of about 2^-32.

It is no authenticator: sessiond holds no key that a writer of the file outside sessiond, such as an
attacker with the disk while the system is off, could not read, so such a writer can write records
the reader takes. A record so written can give a key only an owner no other key holds: a record that
holds another record's identifier, or an image profile's owner, is refused for its key (§ Rules).

---

## Rules

- **Find** (`Registry::find`). A key's owner is the identifier of the one record that holds the key,
  when no other record holds that identifier and it is no image profile's owner. Two records that
  hold the key, another record that holds its identifier, or an image profile whose owner it is
  (sessiond reserves the image profiles' owners, `Registry::reserve`) refuse the key as a conflict:
  the owner is not known, or two keys would share one owner's storage. When no record holds the key,
  the key has no owner, unless a record is damaged: the damaged record may be the key's own, so the
  key is refused, since a new owner would hide the recorded one's storage.
- **Make** (`Registry::attach`). A key that has no owner is given a new one, its identifier drawn at
  random by sessiond: refused when the registry holds `RECORDS_MAX` records, or when the drawn
  identifier is a record's or an image profile's. sessiond writes the whole new file, every record
  in file order then the new one, and replaces the registry's file with it; the owner is given only
  when the write succeeds, and a failed write leaves the registry as it was. A conflict on one key
  does not refuse a new owner for another; only damage does.
- **Image-profile names** (`admit_machine_profile`). A machine profile never takes the name of an
  image profile, and is refused when it does.

Each refusal is a `Refusal`: sessiond refuses the session start, or the machine profile, and logs
it with the registry's damage (`Registry::damage`), each damaged record by its index.

---

## Testing

The crate's host tests cover the CRC-32C and owner-identifier known answers, the label form, the
round trip of a record and the reading of records the Python encoder that wrote the seeds made,
each field out of its form, the walk and its bound, and each rule: a damaged record that refuses
its own owner and blocks new owners, a conflict on one key that leaves new owners for another, two
keys that share one identifier, a failed write, and a drawn identifier already in use.

The property `owner_registry_holds` (`src/property.rs`) checks every record against a reading of the
format written apart from the decoder, with a CRC-32C computed bit by bit, and the whole input as a
registry file against each record read alone and the rules stated above. The replay test runs it
over the inputs under `owners/fuzz/sessiond-owners/` on every `cargo xtask test`, and the fuzz
target `sessiond-owners` (`xtask/fuzz/targets`) drives it
([docs/testing.md](../../../docs/testing.md) § Fuzzing). The Kani proofs
([docs/testing.md](../../../docs/testing.md) § Bounded verification) prove the field reading over
every record, the CRC-32C step, the walk at a bound of two records, and the rule of `Registry::find`
over every registry of up to three records; the `proofs` modules of `src/lib.rs` and
`src/registry.rs` state how they compose.

---

## Summarized By

[Filesystem Layout](../../../docs/filesystem-layout.md), [Threat
Model](../../../docs/threat-model.md), [services/sessiond/README.md](../README.md)
