// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/owners/src/lib.rs

//! Owners, the holders of persistent storage (docs/filesystem-layout.md
//! § Owners): their identifiers, and sessiond's owner registry, the file that
//! records the owner of each machine profile and each space.
//!
//! An owner is named by an [`OwnerId`], 128 bits written as 32 lower-case
//! hexadecimal digits ([`OwnerId::hex`]). An image profile's owner is derived
//! from the root that verified the profile and the profile's name
//! ([`OwnerId::of_image_profile`]), so it needs no stored state. Every other
//! owner is drawn at random by sessiond and recorded in the registry
//! ([`PATH`]): a file of [`RECORD_SIZE`]-byte records, each with its own
//! CRC-32C, and no header, so a damaged record refuses its own owner and no
//! other ([`Registry`]). The record format, byte by byte, what its
//! checksum does and does not defend against, and the registry's rules are
//! services/sessiond/docs/owner-registry.md's.
//!
//! [`owner_lines`] forms the log lines by which sessiond reports its image
//! profiles' owners, several to a line.
//!
//! The crate performs no I/O: sessiond hands [`Registry::read`] the file's
//! bytes and [`Registry::attach`] a closure that writes the file, so the
//! rules stay host-testable
//! ([coding-standards.md](../../../../docs/coding-standards.md#d-testing-invariants)).

#![cfg_attr(not(test), no_std)]

extern crate alloc;

#[cfg(any(test, kani, fuzzing))]
pub mod property;
mod registry;
mod report;
pub mod sequence;

pub use registry::{Attached, Damaged, Refusal, Registry, admit_machine_profile};
pub use report::{OWNER_LINE_MAX, OWNER_LINE_PREFIX, owner_lines};

/// The registry's path, in sessiond's state directory
/// (services/svcmgr/docs/service-definitions.md § `state`), which sessiond's
/// recipes ask for; the file is absent until sessiond records its first owner,
/// a machine profile's or a space's, the space defined by the image's spaces
/// file or by a provisioning statement.
pub const PATH: &str = "/data/machine/state/sessiond/owners";

/// The size of one record in bytes. Every record lies within one 512-byte
/// sector, so a damaged sector damages whole records, never part of one.
pub const RECORD_SIZE: usize = 256;

/// The most records the registry holds. [`Registry::read`] decodes no more,
/// and [`Registry::attach`] makes no owner past it.
pub const RECORDS_MAX: usize = 1024;

/// The longest [`Label`] in bytes: the entry-name bound,
/// `objsig::app::ident::ENTRY_NAME_MAX` (docs/signing.md § Seals and Sets),
/// since a label is an entry name.
pub const LABEL_MAX: usize = objsig::app::ident::ENTRY_NAME_MAX;

/// The length of a root pin, the SHA-512 of the root's composite public key
/// (docs/signing.md § Trust Store).
pub const PIN_LEN: usize = 64;

/// The length of an [`OwnerId`] in bytes.
pub const OWNER_ID_LEN: usize = 16;

/// The domain tag an image profile's owner is derived under, NUL-padded to
/// 16 bytes as the tags of docs/signing.md are.
const OWNER_TAG: [u8; 16] = *b"seraph/owner/v1\0";

/// A record's first eight bytes.
const MAGIC: [u8; 8] = *b"SRPHOWNR";

/// The record version this crate reads and writes.
const VERSION: u16 = 1;

/// The offset of the version, a `u16`.
const VERSION_AT: usize = 8;
/// The offset of the kind byte.
const KIND_AT: usize = 10;
/// The offset of the origin byte.
const ORIGIN_AT: usize = 11;
/// The offset of the label's length byte.
const LABEL_LEN_AT: usize = 12;
/// The offset of the owner's identifier.
const OWNER_AT: usize = 16;
/// The offset of the source's root pin.
const PIN_AT: usize = 32;
/// The offset of the label's bytes.
const LABEL_AT: usize = 96;
/// The offset of the zero bytes past the label's room.
const RESERVED_AT: usize = LABEL_AT + LABEL_MAX;
/// The offset of the CRC-32C, the record's last four bytes.
const CHECKSUM_AT: usize = RECORD_SIZE - 4;

// The fields lie in order inside the record, and the checksum ends it.
const _: () = assert!(LABEL_LEN_AT < OWNER_AT && OWNER_AT + OWNER_ID_LEN == PIN_AT);
const _: () = assert!(PIN_AT + PIN_LEN == LABEL_AT && RESERVED_AT < CHECKSUM_AT);

/// The reflected Castagnoli polynomial of CRC-32C.
const CRC32C_POLY: u32 = 0x82F6_3B78;

/// CRC-32C's initial register, and its final XOR.
const CRC32C_INIT: u32 = 0xFFFF_FFFF;

/// An owner's identifier: 128 bits, written as 32 lower-case hexadecimal
/// digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerId([u8; OWNER_ID_LEN]);

impl OwnerId
{
    /// The owner whose identifier is `bytes`: one sessiond drew at random
    /// for a new record, or one an IPC request carries.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; OWNER_ID_LEN]) -> Self
    {
        Self(bytes)
    }

    /// The identifier's 16 bytes.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; OWNER_ID_LEN]
    {
        self.0
    }

    /// The owner of the image profile named `name` that the root pinned by
    /// `pin` verified: the first 16 bytes of the SHA-512 of the domain tag
    /// `seraph/owner/v1` NUL-padded to 16 bytes, the pin, the name's length
    /// as one byte, and the name. The tag keeps the digest apart from every
    /// other SHA-512 the system takes, and the length keeps the input
    /// injective.
    #[must_use]
    pub fn of_image_profile(pin: &[u8; PIN_LEN], name: &Label) -> Self
    {
        let mut hash = crypto::Sha512::new();
        hash.update(&OWNER_TAG);
        hash.update(pin);
        hash.update(&[name.len]);
        hash.update(name.as_bytes());
        let digest = hash.finalize();
        let mut id = [0u8; OWNER_ID_LEN];
        for (to, from) in id.iter_mut().zip(digest)
        {
            *to = from;
        }
        Self(id)
    }

    /// The identifier as 32 lower-case hexadecimal digits, its first byte
    /// first and each byte's high digit first: the name of the owner's
    /// directory under `/data/owners`.
    #[must_use]
    pub fn hex(&self) -> [u8; 2 * OWNER_ID_LEN]
    {
        let mut out = [0u8; 2 * OWNER_ID_LEN];
        for ([high, low], byte) in out.as_chunks_mut::<2>().0.iter_mut().zip(self.0)
        {
            *high = hex_digit(byte >> 4);
            *low = hex_digit(byte & 0x0f);
        }
        out
    }
}

/// The lower-case hexadecimal digit of `nibble`, a value below 16.
fn hex_digit(nibble: u8) -> u8
{
    if nibble < 10
    {
        b'0'.wrapping_add(nibble)
    }
    else
    {
        b'a'.wrapping_add(nibble.wrapping_sub(10))
    }
}

/// The name a record keys its owner by, a machine profile's or a space's,
/// and the name an image profile's owner is derived from: 1 to
/// [`LABEL_MAX`] bytes of `a` to `z`, `0` to `9`, `.`, `_`, `+` and `-`, the
/// first a letter or a digit. It is the entry-name form of docs/signing.md
/// § Seals and Sets, judged by `objsig::app::ident::is_entry_name`, so a
/// label has one spelling and is one path component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Label
{
    /// The name's length, 1 to [`LABEL_MAX`].
    len: u8,
    /// The name, zero bytes past `len`, so two labels are equal exactly when
    /// their names are.
    bytes: [u8; LABEL_MAX],
}

impl Label
{
    /// `name` as a label, or `None` when it is not in the label form.
    #[must_use]
    pub fn new(name: &[u8]) -> Option<Self>
    {
        if !label_form(name)
        {
            return None;
        }
        let mut bytes = [0u8; LABEL_MAX];
        for (to, &from) in bytes.iter_mut().zip(name)
        {
            *to = from;
        }
        Some(Self {
            len: u8::try_from(name.len()).ok()?,
            bytes,
        })
    }

    /// The name's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8]
    {
        self.bytes.get(..usize::from(self.len)).unwrap_or_default()
    }
}

/// Whether `byte` may stand in a label: the bytes of the entry-name form,
/// judged one at a time where the record decoder walks a label's whole room.
fn label_byte(byte: u8) -> bool
{
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'+' | b'-')
}

/// Whether `name` is in the label form ([`Label`]): an entry name.
fn label_form(name: &[u8]) -> bool
{
    objsig::app::ident::is_entry_name(name)
}

/// What a recorded owner holds storage for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind
{
    /// A machine profile's sessions, from a provisioning statement.
    MachineProfile,
    /// A space, created by the image's configuration or a provisioning
    /// statement.
    Space,
}

impl Kind
{
    /// The kind's byte in a record.
    const fn to_byte(self) -> u8
    {
        match self
        {
            Self::MachineProfile => 1,
            Self::Space => 2,
        }
    }

    /// The kind whose byte is `byte`.
    const fn from_byte(byte: u8) -> Option<Self>
    {
        match byte
        {
            1 => Some(Self::MachineProfile),
            2 => Some(Self::Space),
            _ => None,
        }
    }
}

/// Which configuration defined a recorded owner's profile or space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin
{
    /// The image's configuration, signed in the configuration role.
    Image,
    /// A provisioning statement, signed in the machine-configuration role.
    Machine,
}

impl Origin
{
    /// The origin's byte in a record.
    const fn to_byte(self) -> u8
    {
        match self
        {
            Self::Image => 1,
            Self::Machine => 2,
        }
    }

    /// The origin whose byte is `byte`.
    const fn from_byte(byte: u8) -> Option<Self>
    {
        match byte
        {
            1 => Some(Self::Image),
            2 => Some(Self::Machine),
            _ => None,
        }
    }
}

/// Where a profile or a space came from: its configuration's origin and the
/// pin of the root that verified it. A machine profile attaches to the owner
/// recorded for the same name from the same source, so a statement under
/// another root names another owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source
{
    /// The configuration that defined it.
    pub origin: Origin,
    /// The pin of the root that verified it.
    pub pin: [u8; PIN_LEN],
}

/// What a record keys its owner by: the kind, the name and the source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key
{
    /// What the owner holds storage for.
    pub kind: Kind,
    /// The machine profile's or the space's name.
    pub label: Label,
    /// Where the profile or the space came from.
    pub source: Source,
}

/// One record of the registry: an owner and its key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record
{
    /// The owner, drawn at random when the record was made.
    pub owner: OwnerId,
    /// What the owner is recorded for.
    pub key: Key,
}

/// Why a record does not decode. Each refuses that record alone, and any of
/// them blocks new owners ([`Registry::find`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Damage
{
    /// The file ends inside the record.
    Short,
    /// The stored CRC-32C is not the CRC-32C of the record's other bytes.
    Checksum,
    /// The record does not begin with the magic `SRPHOWNR`.
    Magic,
    /// The record's version is not one this crate reads, a later version's
    /// record among them.
    Version,
    /// The kind byte names no kind.
    Kind,
    /// The origin byte names no origin.
    Origin,
    /// The label's length is 0 or over [`LABEL_MAX`], or its name is not in
    /// the label form.
    Label,
    /// A byte the format holds at zero is not zero.
    Padding,
    /// The file holds bytes past [`RECORDS_MAX`] records, which are not
    /// read; one entry stands for all of them.
    PastBound,
    /// sessiond could not read the file ([`Registry::unreadable`]).
    Unreadable,
}

/// The CRC-32C register after `byte`, shifted through the polynomial one
/// bit at a time.
fn crc32c_update(crc: u32, byte: u8) -> u32
{
    let mut crc = crc ^ u32::from(byte);
    for _ in 0..8
    {
        crc = (crc >> 1) ^ (CRC32C_POLY & (crc & 1).wrapping_neg());
    }
    crc
}

/// The CRC-32C (Castagnoli: reflected, initial value and final XOR all
/// ones) of `bytes`.
#[must_use]
pub fn crc32c(bytes: &[u8]) -> u32
{
    !bytes
        .iter()
        .fold(CRC32C_INIT, |crc, &byte| crc32c_update(crc, byte))
}

/// Copy `bytes` into `record` at `at`; the offsets are the format's.
fn put(record: &mut [u8; RECORD_SIZE], at: usize, bytes: &[u8])
{
    if let Some(to) = record.get_mut(at..at.saturating_add(bytes.len()))
    {
        to.copy_from_slice(bytes);
    }
}

/// The `N` bytes of `record` at `at`; the offsets are the format's.
fn field<const N: usize>(record: &[u8; RECORD_SIZE], at: usize) -> [u8; N]
{
    let mut out = [0u8; N];
    if let Some(from) = record.get(at..at.saturating_add(N))
    {
        out.copy_from_slice(from);
    }
    out
}

/// The byte of `record` at `at`; the offsets are the format's.
fn byte(record: &[u8; RECORD_SIZE], at: usize) -> u8
{
    record.get(at).copied().unwrap_or(0)
}

/// `record`'s bytes but the checksum's, which stay zero: what the checksum
/// covers.
pub(crate) fn encode_fields(record: &Record) -> [u8; RECORD_SIZE]
{
    let mut out = [0u8; RECORD_SIZE];
    put(&mut out, 0, &MAGIC);
    put(&mut out, VERSION_AT, &VERSION.to_le_bytes());
    put(&mut out, KIND_AT, &[record.key.kind.to_byte()]);
    put(&mut out, ORIGIN_AT, &[record.key.source.origin.to_byte()]);
    put(&mut out, LABEL_LEN_AT, &[record.key.label.len]);
    put(&mut out, OWNER_AT, &record.owner.0);
    put(&mut out, PIN_AT, &record.key.source.pin);
    put(&mut out, LABEL_AT, &record.key.label.bytes);
    out
}

/// `record` as its [`RECORD_SIZE`] bytes in the registry, its CRC-32C last.
#[must_use]
pub fn encode(record: &Record) -> [u8; RECORD_SIZE]
{
    let mut out = encode_fields(record);
    let sum = crc32c(out.get(..CHECKSUM_AT).unwrap_or_default());
    put(&mut out, CHECKSUM_AT, &sum.to_le_bytes());
    out
}

/// The record `bytes` holds, or why it does not decode. The checksum is
/// checked first, then the fields in the order of [`Damage`]. A record
/// decodes exactly when [`encode`] writes its bytes, so each record has one
/// encoding.
///
/// # Errors
///
/// [`Damage::Checksum`] when the stored CRC-32C does not match, else the
/// [`Damage`] of the first field out of its form.
pub fn decode(bytes: &[u8; RECORD_SIZE]) -> Result<Record, Damage>
{
    let stored = u32::from_le_bytes(field(bytes, CHECKSUM_AT));
    if crc32c(bytes.get(..CHECKSUM_AT).unwrap_or_default()) != stored
    {
        return Err(Damage::Checksum);
    }
    decode_fields(bytes)
}

/// The fields of `bytes`, every byte but the checksum's, as a record.
pub(crate) fn decode_fields(bytes: &[u8; RECORD_SIZE]) -> Result<Record, Damage>
{
    if field::<8>(bytes, 0) != MAGIC
    {
        return Err(Damage::Magic);
    }
    if u16::from_le_bytes(field(bytes, VERSION_AT)) != VERSION
    {
        return Err(Damage::Version);
    }
    let kind = Kind::from_byte(byte(bytes, KIND_AT)).ok_or(Damage::Kind)?;
    let origin = Origin::from_byte(byte(bytes, ORIGIN_AT)).ok_or(Damage::Origin)?;
    // The label's room is walked whole, each byte judged by whether it lies
    // within the length, so no walk's count depends on the record.
    let len = byte(bytes, LABEL_LEN_AT);
    let room: [u8; LABEL_MAX] = field(bytes, LABEL_AT);
    let within = |at: usize| at < usize::from(len);
    let first = room
        .first()
        .is_some_and(|&b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if len == 0
        || usize::from(len) > LABEL_MAX
        || !first
        || !room
            .iter()
            .enumerate()
            .all(|(at, &b)| !within(at) || label_byte(b))
    {
        return Err(Damage::Label);
    }
    let zero = |from: usize, to: usize| {
        bytes
            .get(from..to)
            .is_some_and(|run| run.iter().all(|&b| b == 0))
    };
    if !zero(LABEL_LEN_AT + 1, OWNER_AT)
        || !room.iter().enumerate().all(|(at, &b)| within(at) || b == 0)
        || !zero(RESERVED_AT, CHECKSUM_AT)
    {
        return Err(Damage::Padding);
    }
    // In the label form, and zero past its length: the label's invariant.
    let label = Label { len, bytes: room };
    Ok(Record {
        owner: OwnerId(field(bytes, OWNER_AT)),
        key: Key {
            kind,
            label,
            source: Source {
                origin,
                pin: field(bytes, PIN_AT),
            },
        },
    })
}

#[cfg(test)]
mod tests
{
    use alloc::vec::Vec;

    use super::{
        Damage, Key, Kind, Label, Origin, OwnerId, RECORD_SIZE, Record, Source, crc32c, decode,
        encode, property,
    };

    /// The checked-in fuzz input `name` under `seeds`.
    fn seed(name: &str) -> Vec<u8>
    {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fuzz/sessiond-owners/seeds")
            .join(name);
        std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    /// The checked-in fuzz inputs of the kinds given (`seeds`,
    /// `regressions`).
    fn fuzz_inputs(kinds: &[&str]) -> Vec<(String, Vec<u8>)>
    {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/sessiond-owners");
        let mut inputs = Vec::new();
        for kind in kinds
        {
            let Ok(dir) = std::fs::read_dir(root.join(kind))
            else
            {
                continue;
            };
            for entry in dir
            {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                inputs.push((name, std::fs::read(&path).unwrap()));
            }
        }
        inputs
    }

    fn record(bytes: &[u8]) -> [u8; RECORD_SIZE]
    {
        bytes.try_into().unwrap()
    }

    // Defect caught: a CRC other than CRC-32C (another polynomial, register
    // or final XOR), which no record another writer makes would pass.
    #[test]
    fn the_checksum_is_crc32c()
    {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    // Defect caught: the owner id derived from other input than the stated
    // one (no tag, no length byte, another order), or written in another
    // case or digit order; the value is Python's hashlib over the stated
    // input.
    #[test]
    fn an_image_profiles_owner_is_the_tagged_digest_in_lower_case_hex()
    {
        let pin: [u8; 64] = core::array::from_fn(|i| u8::try_from(i).unwrap());
        let owner = OwnerId::of_image_profile(&pin, &Label::new(b"console").unwrap());
        assert_eq!(&owner.hex(), b"235c5ce1f3ac80ca963b8bbba92468aa");
    }

    // Defect caught: a label form wider or narrower than the entry-name form
    // the profile and space names share.
    #[test]
    fn a_label_is_one_to_64_bytes_of_the_entry_name_form()
    {
        let longest = [b'a'; 64];
        for taken in [&b"a"[..], b"0", b"web-2.0+x_y", &longest]
        {
            assert!(Label::new(taken).is_some(), "{taken:?} refused");
        }
        for refused in [
            &b""[..],
            &[b'a'; 65],
            b"Build",
            b"-a",
            b".a",
            b"_a",
            b"a/b",
            b"a b",
        ]
        {
            assert!(Label::new(refused).is_none(), "{refused:?} taken");
        }
    }

    // Defect caught: the record decoder's byte check drifting from the
    // entry-name form `Label::new` judges by, so a decoder takes a stored
    // label no label could be made from, or refuses one it wrote.
    #[test]
    fn a_label_byte_is_a_byte_of_the_entry_name_form()
    {
        for byte in 0..=u8::MAX
        {
            assert_eq!(
                crate::label_byte(byte),
                objsig::app::ident::is_entry_name(&[b'a', byte]),
                "{byte:#04x} judged apart from the entry-name form"
            );
        }
    }

    // Defect caught: a field written at another place than the decoder reads
    // it, so a record does not survive its own round trip.
    #[test]
    fn a_record_decodes_to_what_was_encoded()
    {
        let record = Record {
            owner: OwnerId::from_bytes(*b"0123456789abcdef"),
            key: Key {
                kind: Kind::Space,
                label: Label::new(b"shared.media").unwrap(),
                source: Source {
                    origin: Origin::Image,
                    pin: core::array::from_fn(|i| u8::try_from(i * 3 % 256).unwrap()),
                },
            },
        };
        assert_eq!(decode(&encode(&record)), Ok(record));
    }

    // Defect caught: the format read differently from the one another
    // writer (the Python encoder that wrote the seeds) writes.
    #[test]
    fn records_written_apart_decode_to_their_fields()
    {
        let file = seed("registry-three-records");
        let pin = |b: u8| [b; 64];
        let expected = [
            (
                1u8,
                Kind::MachineProfile,
                Origin::Machine,
                pin(0x11),
                &b"build"[..],
            ),
            (17, Kind::Space, Origin::Image, pin(0x22), b"shared"),
            (
                33,
                Kind::MachineProfile,
                Origin::Machine,
                pin(0x11),
                b"web-2.0+x_y",
            ),
        ];
        for (chunk, (first, kind, origin, pin, label)) in file.chunks(RECORD_SIZE).zip(expected)
        {
            let owner: [u8; 16] = core::array::from_fn(|i| first + u8::try_from(i).unwrap());
            let record = decode(&record(chunk)).unwrap();
            assert_eq!(
                record,
                Record {
                    owner: OwnerId::from_bytes(owner),
                    key: Key {
                        kind,
                        label: Label::new(label).unwrap(),
                        source: Source { origin, pin },
                    },
                }
            );
        }
    }

    // Defect caught: a field out of its form taken, or refused for another
    // field, so a record of a later version or a damaged one is read as a
    // record; each seed was sealed with a sound checksum by the Python
    // encoder, so it reaches the field it damages.
    #[test]
    fn each_field_out_of_form_refuses_its_record()
    {
        let cases = [
            ("record-magic", Damage::Magic),
            ("record-version-2", Damage::Version),
            ("record-kind-3", Damage::Kind),
            ("record-origin-0", Damage::Origin),
            ("record-label-empty", Damage::Label),
            ("record-label-65", Damage::Label),
            ("record-label-upper", Damage::Label),
            ("record-label-dash-first", Damage::Label),
            ("record-padding-header", Damage::Padding),
            ("record-padding-label", Damage::Padding),
            ("record-padding-reserved", Damage::Padding),
        ];
        for (name, damage) in cases
        {
            assert_eq!(decode(&record(&seed(name))), Err(damage), "{name}");
        }
        let mut flipped = record(&seed("record-label-64"));
        decode(&flipped).unwrap();
        flipped[40] ^= 0x80;
        assert_eq!(decode(&flipped), Err(Damage::Checksum));
    }

    // Defect caught: a change to the reader or the rules that breaks their
    // contract on an input the fuzzer or a seed reached.
    #[test]
    fn every_checked_in_fuzz_input_holds_the_registry_contract()
    {
        let inputs = fuzz_inputs(&["seeds", "regressions"]);
        assert!(!inputs.is_empty(), "no checked-in fuzz input found");
        for (name, input) in inputs
        {
            let run = std::panic::catch_unwind(|| property::owner_registry_holds(&input));
            assert!(run.is_ok(), "{name} breaks the contract");
        }
    }

    // Defect caught: no seed that is a sequence record the decoder takes, so
    // the fuzz target starts the sequence record's reading from refusals
    // alone.
    #[test]
    fn a_seed_is_a_taken_sequence_record()
    {
        assert!(
            fuzz_inputs(&["seeds"])
                .iter()
                .any(|(_, input)| crate::sequence::decode(input).is_ok())
        );
    }
}

/// The record decoder, proved over every input. [`decode`] is the CRC-32C of
/// the record's first 252 bytes compared with its last four, then
/// [`decode_fields`]: `every_record_is_judged_by_its_fields` and
/// `every_record_taken_reads_its_fields` prove the field reading over every
/// 256 bytes, and the CRC-32C, a fold of `crc32c_update`
/// over 252 bytes from `CRC32C_INIT`, is proved by its step,
/// `each_crc32c_step_is_the_polynomial_division`; the unit test
/// `the_checksum_is_crc32c` pins that division to CRC-32C's. The fold and
/// the compare are the loop and the read the replay test and the fuzz target
/// check, as the property compares each record's checksum with one computed
/// bit by bit. `registry.rs`'s proofs take each record's outcome into the
/// registry.
#[cfg(kani)]
mod proofs
{
    use super::{CRC32C_POLY, RECORD_SIZE, crc32c_update, property};

    /// One step of the CRC-32C is the GF(2)-linear map of the reflected
    /// polynomial: linear in the register, the byte entering its low bits,
    /// and each one-bit register shifted through the polynomial eight times.
    /// Linearity and the update of each one-bit register fix the update of
    /// every register. Its loop runs 8 times, so an unwind bound of 9 covers
    /// it.
    #[kani::proof]
    #[kani::unwind(9)]
    fn each_crc32c_step_is_the_polynomial_division()
    {
        let a: u32 = kani::any();
        let b: u32 = kani::any();
        let byte: u8 = kani::any();
        assert_eq!(
            crc32c_update(a ^ b, 0),
            crc32c_update(a, 0) ^ crc32c_update(b, 0)
        );
        assert_eq!(
            crc32c_update(a, byte),
            crc32c_update(a ^ u32::from(byte), 0)
        );
        let bit: u32 = kani::any();
        kani::assume(bit < 32);
        let mut expected = 1u32 << bit;
        for _ in 0..8
        {
            expected = if expected & 1 == 1
            {
                (expected >> 1) ^ CRC32C_POLY
            }
            else
            {
                expected >> 1
            };
        }
        assert_eq!(crc32c_update(1 << bit, 0), expected);
    }

    /// Every record's 256 bytes are judged by their fields: taken exactly
    /// when every field is in its form, refused for its first field out of
    /// form otherwise. A record is 256 bytes, so every input of the decoder
    /// is covered; the longest walk is the 92 zero bytes past the label's
    /// room.
    #[kani::proof]
    #[kani::unwind(93)]
    fn every_record_is_judged_by_its_fields()
    {
        let bytes: [u8; RECORD_SIZE] = kani::any();
        property::fields_judged(&bytes);
    }

    /// Every record the decoder takes holds each field from its place and
    /// encodes back to its bytes but the checksum's. The longest walk is the
    /// compare of the 252 bytes the encoding and the record share.
    #[kani::proof]
    #[kani::unwind(253)]
    fn every_record_taken_reads_its_fields()
    {
        let bytes: [u8; RECORD_SIZE] = kani::any();
        property::fields_read(&bytes);
    }
}
