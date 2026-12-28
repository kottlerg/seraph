// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/crashd/core-file/src/store.rs

//! The core directory: the names of its files, the owner each core is filed
//! under, and which older cores leave it so a new one fits its byte budget.
//!
//! A core is `<seq>-<owner>-<label>.core`: `seq`, one more than the highest
//! of the directory, orders the cores oldest first, since the filesystem
//! keeps no times crashd can read; `owner` is the origin the process's crash
//! report's lines are kept under ([`Owner`]), which eviction shares the
//! directory by and which the name carries so a restarted crashd reads it
//! back; `label` is the process's name made safe for a file name. A core is
//! written as `<seq>-<owner>-<label>.core.part` and renamed when complete, so
//! a dump its bound cut short leaves only a `.part` file, which the next dump
//! deletes.
//!
//! A name is read back as hostile input: one that is not `<seq>-<rest>` with
//! one of the two suffixes is no file of crashd's and is never deleted, and
//! one whose owner field is not an owner's, a name of the form before owners
//! among them, is filed under [`Owner::None`]. The owner is used for eviction
//! alone.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use ipc::log_labels::{Class, OwnerId};
use ipc::log_query::CrashOrigin;

/// The suffix of a complete core.
pub const CORE_SUFFIX: &str = ".core";
/// The suffix of a core being written.
pub const PARTIAL_SUFFIX: &str = ".core.part";
/// Most bytes of a name's label.
const LABEL_MAX: usize = 48;
/// The owner field of the system's origin.
const SYSTEM_FIELD: &str = "sys";
/// The owner field of no owner.
const NONE_FIELD: &str = "none";
/// The bytes of an owner field of a session's origin: its class's letter
/// and the owner's id in hexadecimal.
const SESSION_FIELD_LEN: usize = 33;

/// The owner a core is filed under: the origin its process's crash report's
/// lines are kept under, as logd's `CRASH_ORIGIN` answers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner
{
    /// The system's origin: a process of no session.
    System,
    /// A session's origin: its class and its owner.
    Session
    {
        /// The session's origin class.
        class: Class,
        /// The session's owner.
        owner: OwnerId,
    },
    /// No owner is known: logd did not answer, or the name carries none.
    None,
}

impl Owner
{
    /// The owner of a crash report's origin, [`Owner::None`] when logd gave
    /// none.
    #[must_use]
    pub fn of(origin: Option<CrashOrigin>) -> Self
    {
        match origin
        {
            Some(CrashOrigin::System) => Self::System,
            Some(CrashOrigin::Session { class, owner }) => Self::Session { class, owner },
            None => Self::None,
        }
    }

    /// The owner's field in a core's name: `sys`, `none`, or `i` for an
    /// interactive session's and `s` for a server session's, then the
    /// owner's id as 32 lower-case hexadecimal digits (`OwnerId::hex`).
    #[must_use]
    pub fn field(self) -> String
    {
        match self
        {
            Self::System => String::from(SYSTEM_FIELD),
            Self::None => String::from(NONE_FIELD),
            Self::Session { class, owner } =>
            {
                let mut field = String::with_capacity(SESSION_FIELD_LEN);
                field.push(class_letter(class));
                field.extend(owner.hex().iter().copied().map(char::from));
                field
            }
        }
    }

    /// The owner `field` names; `None` for a field that is no owner's.
    #[must_use]
    pub fn parse(field: &str) -> Option<Self>
    {
        match field
        {
            SYSTEM_FIELD => Some(Self::System),
            NONE_FIELD => Some(Self::None),
            _ =>
            {
                let (letter, hex) = field.split_at_checked(1)?;
                let class = match letter
                {
                    "i" => Class::Interactive,
                    "s" => Class::Server,
                    _ => return None,
                };
                Some(Self::Session {
                    class,
                    owner: owner_id(hex)?,
                })
            }
        }
    }
}

/// The letter of a session's class in an owner field.
const fn class_letter(class: Class) -> char
{
    match class
    {
        Class::Interactive => 'i',
        Class::Server => 's',
    }
}

/// The id 32 lower-case hexadecimal digits name, byte 0 first, the high digit
/// of each byte first; `None` for any other text.
fn owner_id(hex: &str) -> Option<OwnerId>
{
    let (pairs, rest) = hex.as_bytes().as_chunks::<2>();
    if pairs.len() != 16 || !rest.is_empty()
    {
        return None;
    }
    let mut id = [0u8; 16];
    for (byte, &[high, low]) in id.iter_mut().zip(pairs)
    {
        *byte = (nibble(high)? << 4) | nibble(low)?;
    }
    Some(OwnerId(id))
}

/// The value of a lower-case hexadecimal digit.
const fn nibble(digit: u8) -> Option<u8>
{
    match digit
    {
        b'0'..=b'9' => digit.checked_sub(b'0'),
        b'a'..=b'f' => match digit.checked_sub(b'a')
        {
            Some(value) => value.checked_add(10),
            None => None,
        },
        _ => None,
    }
}

/// Whether a file of the core directory is a complete core or one being
/// written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind
{
    /// A complete core.
    Core,
    /// A core whose writing did not finish.
    Partial,
}

/// A file of the core directory crashd wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry
{
    /// Complete or being written.
    pub kind: Kind,
    /// The sequence number.
    pub seq: u64,
    /// The owner the name files it under.
    pub owner: Owner,
}

/// What the file named `name` is; `None` for a file crashd did not write.
/// A name whose field after the sequence number is no owner's, as a name of
/// the form before owners, is filed under [`Owner::None`], the whole of
/// what follows the sequence number its label.
#[must_use]
pub fn classify(name: &str) -> Option<Entry>
{
    let (stem, kind) = match name.strip_suffix(PARTIAL_SUFFIX)
    {
        Some(stem) => (stem, Kind::Partial),
        None => (name.strip_suffix(CORE_SUFFIX)?, Kind::Core),
    };
    let (seq, rest) = stem.split_once('-')?;
    if seq.is_empty() || rest.is_empty() || !seq.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let seq = seq.parse().ok()?;
    let owner = rest
        .split_once('-')
        .filter(|(_, label)| !label.is_empty())
        .and_then(|(field, _)| Owner::parse(field))
        .unwrap_or(Owner::None);
    Some(Entry { kind, seq, owner })
}

/// The sequence number of the next core: one more than the highest of
/// `entries`, 1 for an empty directory.
#[must_use]
pub fn next_seq(entries: &[Entry]) -> u64
{
    entries
        .iter()
        .map(|e| e.seq)
        .max()
        .map_or(1, |seq| seq.saturating_add(1))
}

/// The name of core `seq` of the process named `process`, filed under
/// `owner`, and the name it is written under until complete.
#[must_use]
pub fn names(seq: u64, owner: Owner, process: &[u8]) -> (String, String)
{
    let base = process.rsplit(|&b| b == b'/').next().unwrap_or(process);
    let mut label: String = base
        .iter()
        .take(LABEL_MAX)
        .map(|&b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
            {
                char::from(b)
            }
            else
            {
                '_'
            }
        })
        .collect();
    if label.is_empty()
    {
        label.push_str("process");
    }
    let owner = owner.field();
    let core = format!("{seq:010}-{owner}-{label}{CORE_SUFFIX}");
    let partial = format!("{seq:010}-{owner}-{label}{PARTIAL_SUFFIX}");
    (core, partial)
}

/// The core directory's byte budget a `CORE_DIR_BYTES` setting gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget
{
    /// The budget's bytes.
    pub bytes: u64,
    /// Whether the setting asked for more than the most, which it was cut to.
    pub clamped: bool,
}

/// The budget the setting `value`, a decimal count of bytes, gives, at most
/// `max`: `max` when the setting is absent, and when it asks for more, cut
/// to it; `None` when it is not a decimal count.
#[must_use]
pub fn parse_budget(value: Option<&str>, max: u64) -> Option<Budget>
{
    let Some(value) = value
    else
    {
        return Some(Budget {
            bytes: max,
            clamped: false,
        });
    };
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some(match value.parse::<u64>()
    {
        Ok(bytes) if bytes <= max => Budget {
            bytes,
            clamped: false,
        },
        _ => Budget {
            bytes: max,
            clamped: true,
        },
    })
}

/// A complete core the directory holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held
{
    /// Its sequence number.
    pub seq: u64,
    /// The owner it is filed under.
    pub owner: Owner,
    /// Its bytes.
    pub bytes: u64,
}

/// Why no eviction makes room.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError
{
    /// The new core alone exceeds the directory's budget.
    TooLarge,
}

/// The cores to delete, as indices into `cores` in the order chosen, so a
/// new core of `incoming` bytes of `owner` fits `budget` beside the rest of
/// `cores`. While the cores and the new one exceed the budget, the oldest
/// core (the lowest sequence number, the first listed of two alike) of the
/// owner holding the most bytes leaves, among the owners that hold a core,
/// the new core's owner counted with the new core's bytes; of two owners
/// holding as many, the one whose newest core is the newer, the new core the
/// newest of all.
///
/// An owner so loses a core only while it holds more than an equal share,
/// among the owners that hold a core, of what the budget leaves beside the new
/// core: each owner keeps that share to within one core. The new core comes
/// first: one larger than a share can push out the core of an owner that holds
/// less than it.
///
/// # Errors
///
/// [`StoreError::TooLarge`] when `incoming` exceeds `budget` on its own.
pub fn evict(
    cores: &[Held],
    owner: Owner,
    incoming: u64,
    budget: u64,
) -> Result<Vec<usize>, StoreError>
{
    let room = budget.checked_sub(incoming).ok_or(StoreError::TooLarge)?;
    let mut kept: Vec<bool> = cores.iter().map(|_| true).collect();
    let mut held = cores
        .iter()
        .fold(0u64, |sum, core| sum.saturating_add(core.bytes));
    let mut out = Vec::new();
    // Each pass deletes one core, so at most as many passes as cores.
    for _ in 0..cores.len()
    {
        if held <= room
        {
            break;
        }
        let Some(victim) = largest_owner(cores, &kept, owner, incoming)
        else
        {
            break;
        };
        let Some(index) = oldest_of(cores, &kept, victim)
        else
        {
            break;
        };
        if let Some(slot) = kept.get_mut(index)
        {
            *slot = false;
        }
        out.push(index);
        held = held.saturating_sub(cores.get(index).map_or(0, |core| core.bytes));
    }
    Ok(out)
}

/// The cores of `cores` that `kept` marks, with their indices.
fn kept_cores<'a>(cores: &'a [Held], kept: &'a [bool]) -> impl Iterator<Item = (usize, Held)> + 'a
{
    cores
        .iter()
        .zip(kept)
        .enumerate()
        .filter(|(_, (_, kept))| **kept)
        .map(|(index, (core, _))| (index, *core))
}

/// The index of the oldest core of `owner` among the cores `kept` marks:
/// the lowest sequence number, of two alike the first listed; `None` when
/// `owner` holds none of them.
fn oldest_of(cores: &[Held], kept: &[bool], owner: Owner) -> Option<usize>
{
    kept_cores(cores, kept)
        .filter(|(_, core)| core.owner == owner)
        .min_by_key(|&(index, core)| (core.seq, index))
        .map(|(index, _)| index)
}

/// The owner holding the most bytes among the cores `kept` marks, `owner`
/// counted with `incoming` more; of two holding as many, the one whose
/// newest core is the newer, `owner`'s newest the incoming core; of two
/// alike, the first listed. `None` when `kept` marks no core.
fn largest_owner(cores: &[Held], kept: &[bool], owner: Owner, incoming: u64) -> Option<Owner>
{
    let mut best: Option<(Owner, (u64, u64))> = None;
    for (at, core) in kept_cores(cores, kept)
    {
        // An owner stands alike at each of its cores: read at the first.
        if kept_cores(cores, kept)
            .take_while(|&(earlier, _)| earlier < at)
            .any(|(_, earlier)| earlier.owner == core.owner)
        {
            continue;
        }
        let standing = standing(cores, kept, core.owner, owner, incoming);
        if best.is_none_or(|(_, most)| standing > most)
        {
            best = Some((core.owner, standing));
        }
    }
    best.map(|(of, _)| of)
}

/// The bytes `of` holds among the cores `kept` marks and the sequence
/// number of its newest, `owner` counted with the incoming core of
/// `incoming` bytes, which is the newest of all.
fn standing(cores: &[Held], kept: &[bool], of: Owner, owner: Owner, incoming: u64) -> (u64, u64)
{
    let start = if of == owner
    {
        (incoming, u64::MAX)
    }
    else
    {
        (0, 0)
    };
    kept_cores(cores, kept)
        .filter(|(_, core)| core.owner == of)
        .fold(start, |(bytes, newest), (_, core)| {
            (bytes.saturating_add(core.bytes), newest.max(core.seq))
        })
}

/// The owner field's reader and the eviction choice, proved over every
/// input up to small bounds: every owner id's field read back, every 33-byte
/// ASCII field text judged by the field's form, and every directory of up to
/// three cores of four owners evicted from as the rule says. The name
/// reader's split of a name into its sequence number, owner field and label
/// has no harness, since CBMC does not finish the symbolic execution of one
/// symbolic 12-byte name, the shortest with an owner, within the harness
/// time limit; the fuzz target, its replay test and the unit tests check it,
/// and the property's checks (`crate::property`) past these bounds.
#[cfg(kani)]
mod proofs
{
    use ipc::log_labels::{Class, OwnerId};

    use super::{Held, Owner};
    use crate::property;

    /// Every session owner's field, as [`Owner::field`] documents it (the
    /// class's letter, then [`OwnerId::hex`]), is read back as the owner,
    /// for every owner id of either class; the system's and none's fields
    /// are read back and written back. The session field's text is built
    /// here from those parts, since CBMC cannot bound the `String` growth of
    /// [`Owner::field`] over a symbolic id within the harness time limit;
    /// the unit tests and the fuzz target check that `Owner::field` writes
    /// those parts. Its loops run at most 32 times, so a bound of 34 covers
    /// them.
    #[kani::proof]
    #[kani::unwind(34)]
    fn every_owner_field_is_read_back()
    {
        let interactive: bool = kani::any();
        let (class, letter) = if interactive
        {
            (Class::Interactive, b'i')
        }
        else
        {
            (Class::Server, b's')
        };
        let id = OwnerId(kani::any());
        let mut text = [letter; 33];
        for (at, digit) in id.hex().into_iter().enumerate()
        {
            if let Some(slot) = text.get_mut(at.saturating_add(1))
            {
                *slot = digit;
            }
        }
        // SAFETY: the class letter and the hexadecimal digits are ASCII, so
        // the bytes are UTF-8.
        let field = unsafe { core::str::from_utf8_unchecked(&text) };
        assert_eq!(
            Owner::parse(field),
            Some(Owner::Session { class, owner: id })
        );
        property::field_holds(&Owner::System.field());
        property::field_holds(&Owner::None.field());
    }

    /// Every ASCII text of a session owner's field length, 33 bytes, is
    /// judged by the field's form. Its loops run at most 33 times, so a
    /// bound of 34 covers them.
    #[kani::proof]
    #[kani::unwind(34)]
    fn every_owner_field_text_is_judged_by_its_form()
    {
        let bytes: [u8; 33] = kani::any();
        kani::assume(bytes.iter().all(u8::is_ascii));
        // SAFETY: every byte is ASCII by the assumption above, so the bytes
        // are UTF-8.
        let field = unsafe { core::str::from_utf8_unchecked(&bytes) };
        let _ = property::field_read_holds(field);
    }

    /// Every directory of up to three cores, each of any of the four owners
    /// of `property::owner_of` with a sequence number and a size below 256,
    /// and every incoming core and budget below 256, is evicted from as the
    /// rule says: a core past the budget is refused, and otherwise
    /// [`super::evict`] chooses what the rule chooses, computed here on the
    /// cores' indices step by step. While the cores kept and the new one
    /// exceed the budget, the oldest core (the lowest sequence number, the
    /// first listed of two alike) leaves of the owner holding the most bytes,
    /// the new core's owner counted with it; of two holding as many, the one
    /// whose newest core is the newer, the new core the newest of all; of
    /// two alike, the first listed. Each count of cores, from none to three,
    /// is checked on its own. Its loops run at most four times, so a bound of
    /// 5 covers them.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_small_directory_is_evicted_from_by_the_rule()
    {
        let codes: [u8; 3] = core::array::from_fn(|_| kani::any::<u8>() & 3);
        let seqs: [u8; 3] = kani::any();
        let sizes: [u8; 3] = kani::any();
        let owner_code: u8 = kani::any::<u8>() & 3;
        let incoming: u8 = kani::any();
        let budget: u8 = kani::any();
        let cores: [Held; 3] = core::array::from_fn(|i| Held {
            seq: u64::from(seqs[i]),
            owner: property::owner_of(codes[i]),
            bytes: u64::from(sizes[i]),
        });
        for count in 0..=cores.len()
        {
            let chosen = super::evict(
                cores.get(..count).unwrap_or_default(),
                property::owner_of(owner_code),
                u64::from(incoming),
                u64::from(budget),
            );
            let Some(room) = budget.checked_sub(incoming)
            else
            {
                assert!(chosen.is_err(), "a core past the budget made room");
                continue;
            };
            let mut kept = [true; 3];
            let mut held: u16 = 0;
            for i in 0..count
            {
                held += u16::from(sizes[i]);
            }
            let mut want = [0usize; 3];
            let mut n = 0;
            while held > u16::from(room) && n < count
            {
                let mut largest: Option<(u8, (u16, u16))> = None;
                for i in 0..count
                {
                    if !kept[i]
                    {
                        continue;
                    }
                    let of = codes[i];
                    let mut standing: (u16, u16) = if of == owner_code
                    {
                        (u16::from(incoming), u16::MAX)
                    }
                    else
                    {
                        (0, 0)
                    };
                    for j in 0..count
                    {
                        if kept[j] && codes[j] == of
                        {
                            standing.0 += u16::from(sizes[j]);
                            standing.1 = standing.1.max(u16::from(seqs[j]));
                        }
                    }
                    if largest.is_none_or(|(_, most)| standing > most)
                    {
                        largest = Some((of, standing));
                    }
                }
                let Some((victim, _)) = largest
                else
                {
                    break;
                };
                let mut oldest: Option<usize> = None;
                for i in 0..count
                {
                    if kept[i] && codes[i] == victim && oldest.is_none_or(|o| seqs[i] < seqs[o])
                    {
                        oldest = Some(i);
                    }
                }
                let Some(gone) = oldest
                else
                {
                    break;
                };
                kept[gone] = false;
                want[n] = gone;
                n += 1;
                held -= u16::from(sizes[gone]);
            }
            // Compared one index at a time: a slice comparison runs
            // `memcmp`, whose loop the bound does not cover.
            let chosen = chosen.unwrap_or_default();
            assert!(chosen.len() == n, "not the rule's count of cores deleted");
            for i in 0..n
            {
                assert!(chosen.get(i) == want.get(i), "not the rule's core deleted");
            }
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const ALICE: Owner = Owner::Session {
        class: Class::Interactive,
        owner: OwnerId([0xa1; 16]),
    };
    const BOB: Owner = Owner::Session {
        class: Class::Server,
        owner: OwnerId([0x0b; 16]),
    };

    fn held(seq: u64, owner: Owner, bytes: u64) -> Held
    {
        Held { seq, owner, bytes }
    }

    /// The sequence numbers of the cores [`evict`] chose, in its order.
    fn evicted(
        cores: &[Held],
        owner: Owner,
        incoming: u64,
        budget: u64,
    ) -> Result<Vec<u64>, StoreError>
    {
        evict(cores, owner, incoming, budget).map(|out| out.iter().map(|&i| cores[i].seq).collect())
    }

    #[test]
    fn names_round_trip_through_classify()
    {
        let (core, partial) = names(42, Owner::System, b"/system/services/crash me!");
        assert_eq!(core, "0000000042-sys-crash_me_.core");
        let entry = |kind| {
            Some(Entry {
                kind,
                seq: 42,
                owner: Owner::System,
            })
        };
        assert_eq!(classify(&core), entry(Kind::Core));
        assert_eq!(classify(&partial), entry(Kind::Partial));
        assert_eq!(names(1, Owner::None, b"").0, "0000000001-none-process.core");
        assert_eq!(
            names(3, ALICE, b"virtio-blk").0,
            "0000000003-ia1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1-virtio-blk.core"
        );
        for owner in [Owner::System, Owner::None, ALICE, BOB]
        {
            let (core, _) = names(7, owner, b"crashme");
            assert_eq!(classify(&core).map(|e| e.owner), Some(owner), "{core}");
        }
    }

    #[test]
    fn a_name_without_an_owner_is_filed_under_none()
    {
        for (name, seq) in [
            ("0000000042-crash_me_.core", 42),
            ("0000000003-virtio-blk.core", 3),
            ("5-iA1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1-x.core", 5),
            ("6-i0123-x.core", 6),
            ("7-sys-.core", 7),
            ("8-x0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b-x.core", 8),
        ]
        {
            assert_eq!(
                classify(name),
                Some(Entry {
                    kind: Kind::Core,
                    seq,
                    owner: Owner::None,
                }),
                "{name}"
            );
        }
    }

    #[test]
    fn files_crashd_did_not_write_are_not_cores()
    {
        for name in [
            "notes.txt",
            "core",
            "-x.core",
            "12-.core",
            "1a-x.core",
            "12x.core",
            "99999999999999999999-sys-x.core",
        ]
        {
            assert_eq!(classify(name), None, "{name}");
        }
    }

    /// A name at each boundary [`classify`] splits on: the suffix, the
    /// `-` after the sequence number, and the `-` after the owner field,
    /// each with the shortest text on either side of it.
    #[test]
    fn a_name_at_each_field_boundary_is_classified()
    {
        let entry = |kind, seq, owner| Some(Entry { kind, seq, owner });
        for (name, want) in [
            // The suffix: a stem of one field and nothing more.
            (".core", None),
            (".core.part", None),
            ("1.core", None),
            ("1-x.core.part", entry(Kind::Partial, 1, Owner::None)),
            ("1-x.part", None),
            // The sequence number's `-`: one digit and one byte of rest.
            ("1-x.core", entry(Kind::Core, 1, Owner::None)),
            ("0-x.core", entry(Kind::Core, 0, Owner::None)),
            (
                "18446744073709551615-x.core",
                entry(Kind::Core, u64::MAX, Owner::None),
            ),
            ("18446744073709551616-x.core", None),
            ("+1-x.core", None),
            // The owner field's `-`: an empty field, no label, a label of
            // one byte, and a label that holds its own `-`.
            ("1--x.core", entry(Kind::Core, 1, Owner::None)),
            ("1-sys.core", entry(Kind::Core, 1, Owner::None)),
            ("1-sys-x.core", entry(Kind::Core, 1, Owner::System)),
            ("1-none-x.core", entry(Kind::Core, 1, Owner::None)),
            ("1-sys-a-b.core", entry(Kind::Core, 1, Owner::System)),
            ("1-sys--.core", entry(Kind::Core, 1, Owner::System)),
            (
                "1-s0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b-x.core",
                entry(Kind::Core, 1, BOB),
            ),
            (
                "1-s0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0-x.core",
                entry(Kind::Core, 1, Owner::None),
            ),
        ]
        {
            assert_eq!(classify(name), want, "{name}");
        }
    }

    #[test]
    fn the_next_core_follows_the_highest_of_any_kind()
    {
        let entry = |kind, seq| Entry {
            kind,
            seq,
            owner: Owner::None,
        };
        assert_eq!(next_seq(&[]), 1);
        assert_eq!(
            next_seq(&[
                entry(Kind::Core, 3),
                entry(Kind::Partial, 9),
                entry(Kind::Core, 5)
            ]),
            10
        );
    }

    #[test]
    fn one_owner_alone_loses_its_oldest_until_the_new_core_fits()
    {
        let cores = [
            held(7, Owner::System, 30),
            held(2, Owner::System, 50),
            held(5, Owner::System, 40),
        ];
        assert_eq!(evicted(&cores, Owner::System, 10, 200), Ok(vec![]));
        // 120 held and 40 more exceed 150: the oldest, 2 (50), leaves.
        assert_eq!(evicted(&cores, Owner::System, 40, 150), Ok(vec![2]));
        assert_eq!(evicted(&cores, Owner::System, 100, 100), Ok(vec![2, 5, 7]));
        assert_eq!(
            evicted(&cores, Owner::System, 101, 100),
            Err(StoreError::TooLarge)
        );
    }

    #[test]
    fn the_owner_holding_the_most_bytes_gives_up_its_oldest_first()
    {
        // The system holds 60, Alice 30; a core of Alice's of 20 against 100.
        let cores = [
            held(1, Owner::System, 20),
            held(2, ALICE, 10),
            held(3, Owner::System, 20),
            held(4, ALICE, 20),
            held(5, Owner::System, 20),
        ];
        assert_eq!(evicted(&cores, ALICE, 20, 100), Ok(vec![1]));
        // Alice, counted with 40 new bytes, holds 70 against the system's 60:
        // her own oldest goes first; then her 60 ties the system's, hers by the
        // newer core; then she holds no core and the system's oldest goes.
        assert_eq!(evicted(&cores, ALICE, 40, 90), Ok(vec![2, 4, 1]));
    }

    #[test]
    fn a_burst_of_one_owner_leaves_another_its_equal_share()
    {
        let mut cores = vec![held(1, BOB, 10), held(2, BOB, 10)];
        let mut seq = 2;
        for _ in 0..20
        {
            seq += 1;
            let gone = evicted(&cores, ALICE, 10, 60).unwrap();
            cores.retain(|core| !gone.contains(&core.seq));
            cores.push(held(seq, ALICE, 10));
        }
        let bob: u64 = cores
            .iter()
            .filter(|c| c.owner == BOB)
            .map(|c| c.bytes)
            .sum();
        assert_eq!(bob, 20, "{cores:?}");
        assert_eq!(cores.iter().map(|c| c.bytes).sum::<u64>(), 60);
    }

    #[test]
    fn a_new_owner_pushes_the_largest_down_to_its_share()
    {
        // Bob holds everything; Alice's new cores take his oldest until she
        // holds as much, and then her own.
        let mut cores: Vec<Held> = (1..=6).map(|seq| held(seq, BOB, 10)).collect();
        let mut seq = 6;
        for _ in 0..6
        {
            seq += 1;
            let gone = evicted(&cores, ALICE, 10, 60).unwrap();
            cores.retain(|core| !gone.contains(&core.seq));
            cores.push(held(seq, ALICE, 10));
        }
        let bob: Vec<u64> = cores
            .iter()
            .filter(|c| c.owner == BOB)
            .map(|c| c.seq)
            .collect();
        assert_eq!(bob, [4, 5, 6]);
    }
    // Defect caught: a budget setting past the most taken as given, so a
    // recipe could grow the directory past its stated cap; or a setting that
    // is not a count read as one.
    #[test]
    fn a_budget_setting_is_a_count_cut_to_the_most()
    {
        let budget = |bytes, clamped| Some(Budget { bytes, clamped });
        assert_eq!(parse_budget(None, 64), budget(64, false));
        assert_eq!(parse_budget(Some("10"), 64), budget(10, false));
        assert_eq!(parse_budget(Some("64"), 64), budget(64, false));
        assert_eq!(parse_budget(Some("65"), 64), budget(64, true));
        assert_eq!(
            parse_budget(Some("99999999999999999999999"), 64),
            budget(64, true)
        );
        for bad in ["", "-1", "1k", " 1", "0x10"]
        {
            assert_eq!(parse_budget(Some(bad), 64), None, "{bad:?}");
        }
    }

    // Defect caught: eviction reading anything but the names (a count or a
    // cache an instance keeps in memory), so a crashd started over a
    // directory another instance filled chooses other cores than that
    // instance would have.
    #[test]
    fn a_fresh_store_over_a_filled_directory_chooses_as_its_writer_would()
    {
        let budget = 100;
        // The writer: each core it writes, and what it knew of the
        // directory, kept in memory.
        let mut written: Vec<(String, Held)> = Vec::new();
        let crashes = [
            (Owner::System, 30),
            (ALICE, 20),
            (ALICE, 25),
            (BOB, 10),
            (ALICE, 30),
            (Owner::None, 15),
            (ALICE, 20),
        ];
        for (n, &(owner, bytes)) in crashes.iter().enumerate()
        {
            let listed: Vec<Held> = written.iter().map(|(_, core)| *core).collect();
            let gone = evict(&listed, owner, bytes, budget).unwrap();
            let gone: Vec<u64> = gone.iter().map(|&i| listed[i].seq).collect();
            written.retain(|(_, core)| !gone.contains(&core.seq));
            let seq = u64::try_from(n).unwrap() + 1;
            let (name, _) = names(seq, owner, b"crashme");
            written.push((name, held(seq, owner, bytes)));

            // A fresh instance: the directory's names and sizes alone.
            let read: Vec<Held> = written
                .iter()
                .map(|(name, core)| {
                    let entry = classify(name).unwrap();
                    held(entry.seq, entry.owner, core.bytes)
                })
                .collect();
            let kept: Vec<Held> = written.iter().map(|(_, core)| *core).collect();
            assert_eq!(read, kept, "the names lost an owner");
            for &(next, size) in &crashes
            {
                assert_eq!(
                    evict(&read, next, size, budget),
                    evict(&kept, next, size, budget)
                );
            }
        }
    }

    // Defect caught: two cores of one sequence number, which a damaged or
    // hostile directory can hold, both deleted where the rule chose one.
    #[test]
    fn two_cores_of_one_sequence_number_are_told_apart()
    {
        let cores = [held(4, BOB, 10), held(4, BOB, 10), held(5, BOB, 10)];
        assert_eq!(evict(&cores, BOB, 10, 30), Ok(vec![0]));
    }

    /// The checked-in fuzz inputs of the kinds given (`seeds`,
    /// `regressions`).
    fn fuzz_inputs(kinds: &[&str]) -> Vec<(String, Vec<u8>)>
    {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/crashd-store");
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

    // Defect caught: the name reader or the eviction choice breaking its
    // contract on an input the fuzzer or a seed reached.
    #[test]
    fn every_checked_in_fuzz_input_holds_the_store_contract()
    {
        let inputs = fuzz_inputs(&["seeds", "regressions"]);
        assert!(!inputs.is_empty(), "no checked-in fuzz input found");
        for (name, input) in inputs
        {
            let run = std::panic::catch_unwind(|| crate::property::core_store_holds(&input));
            assert!(run.is_ok(), "{name} breaks the contract");
        }
    }

    // Defect caught: a core of an owner that holds none refused, or making
    // room past what it needs, where it is larger than an equal share of the
    // budget: the owners that hold less than it lose to it one core.
    #[test]
    fn a_core_larger_than_a_share_takes_one_core_of_an_owner_holding_less()
    {
        let cores = [held(1, ALICE, 32), held(2, BOB, 32)];
        assert_eq!(evict(&cores, Owner::System, 50, 100), Ok(vec![1]));
    }

    // Defect caught: no seed whose scenario makes the rule delete a core of
    // another owner than the new core's, so the fuzz target starts the
    // choice between owners from inputs that never reach it.
    #[test]
    fn a_seed_evicts_across_owners()
    {
        assert!(fuzz_inputs(&["seeds"]).iter().any(|(_, input)| {
            crate::property::scenario(input).is_some_and(|(cores, owner, incoming, budget)| {
                evict(&cores, owner, incoming, budget)
                    .is_ok_and(|out| out.iter().any(|&i| cores[i].owner != owner))
            })
        }));
    }
}
