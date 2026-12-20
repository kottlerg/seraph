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
/// newest of all. One owner's cores so push another's out only while that
/// other holds more, down to an equal share.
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
    let mut left: Vec<(usize, Held)> = cores.iter().copied().enumerate().collect();
    // A stable sort: of two cores of one sequence number, the first listed
    // stays first.
    left.sort_by_key(|(_, core)| core.seq);
    let mut held = left
        .iter()
        .fold(0u64, |sum, (_, core)| sum.saturating_add(core.bytes));
    let mut out = Vec::new();
    while held > room
    {
        let Some(victim) = largest_owner(&left, owner, incoming)
        else
        {
            break;
        };
        // `left` is in age order, so the owner's first core is its oldest.
        let Some(at) = left.iter().position(|(_, core)| core.owner == victim)
        else
        {
            break;
        };
        let (index, gone) = left.remove(at);
        out.push(index);
        held = held.saturating_sub(gone.bytes);
    }
    Ok(out)
}

/// The owner holding the most bytes among those holding a core of `cores`,
/// `owner` counted with `incoming` more; of two holding as many, the one
/// whose newest core is the newer, `owner`'s newest the incoming core.
/// `None` when `cores` is empty.
fn largest_owner(cores: &[(usize, Held)], owner: Owner, incoming: u64) -> Option<Owner>
{
    // (owner, bytes, newest) per owner, the incoming core the newest of all.
    let mut owners: Vec<(Owner, u64, u64)> = Vec::new();
    for (_, core) in cores
    {
        if let Some((_, bytes, newest)) = owners.iter_mut().find(|(o, _, _)| *o == core.owner)
        {
            *bytes = bytes.saturating_add(core.bytes);
            *newest = (*newest).max(core.seq);
        }
        else
        {
            let (extra, newest) = if core.owner == owner
            {
                (incoming, u64::MAX)
            }
            else
            {
                (0, core.seq)
            };
            owners.push((core.owner, core.bytes.saturating_add(extra), newest));
        }
    }
    owners
        .iter()
        .max_by_key(|&&(_, bytes, newest)| (bytes, newest))
        .map(|&(o, _, _)| o)
}

/// The name reader and the eviction choice, proved over every input up to
/// small bounds: the property's checks (`crate::property`) on every owner
/// field written, every 33-byte field text, every name of up to 12 bytes,
/// and every directory of up to three cores. The fuzz target and the replay
/// test check them past those bounds.
#[cfg(kani)]
mod proofs
{
    use ipc::log_labels::{Class, OwnerId};

    use super::{Held, Owner};
    use crate::property;

    /// Every owner's field is read back as the owner. Writing it pushes 32
    /// digits, so an unwind bound of 34 covers its loops.
    #[kani::proof]
    #[kani::unwind(34)]
    fn every_owner_field_is_read_back()
    {
        let class = if kani::any()
        {
            Class::Interactive
        }
        else
        {
            Class::Server
        };
        let owner = Owner::Session {
            class,
            owner: OwnerId(kani::any()),
        };
        property::field_holds(&owner.field());
        property::field_holds(&Owner::System.field());
        property::field_holds(&Owner::None.field());
    }

    /// Every field text of a session owner's length is judged by the field's
    /// form. Its loops run at most 33 times, so a bound of 34 covers them.
    #[kani::proof]
    #[kani::unwind(34)]
    fn every_owner_field_text_is_judged_by_its_form()
    {
        let bytes: [u8; 33] = kani::any();
        kani::assume(bytes.is_ascii());
        if let Ok(field) = core::str::from_utf8(&bytes)
        {
            property::field_holds(field);
        }
    }

    /// Every name of up to 12 bytes, `1-sys-x.core` the shortest with an
    /// owner, is judged by the name form. Its loops run at most 12 times, so
    /// a bound of 14 covers them.
    #[kani::proof]
    #[kani::unwind(14)]
    fn every_short_name_is_judged_by_its_form()
    {
        let bytes: [u8; 12] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let name = bytes.get(..len).unwrap_or_default();
        if let Ok(name) = core::str::from_utf8(name)
        {
            let _ = property::name_read_holds(name);
        }
    }

    /// Every directory of up to three cores of the four owners
    /// (`property::owner_of`), and every incoming core and budget, is
    /// evicted from as the rule says. Its loops run at most three times a
    /// step, so a bound of 5 covers them.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_small_directory_is_evicted_from_by_the_rule()
    {
        let count: usize = kani::any();
        kani::assume(count <= 3);
        let mut cores = alloc::vec::Vec::new();
        for _ in 0..count
        {
            cores.push(Held {
                seq: u64::from(kani::any::<u8>()),
                owner: property::owner_of(kani::any()),
                bytes: u64::from(kani::any::<u8>()),
            });
        }
        let owner = property::owner_of(kani::any());
        let incoming = u64::from(kani::any::<u8>());
        let budget = u64::from(kani::any::<u8>());
        property::evict_holds(&cores, owner, incoming, budget);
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
