// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/crashd/core-file/src/property.rs

//! The contract of the core directory's name reader and its eviction choice
//! (`crate::store`) as one property over any input, [`core_store_holds`],
//! which the fuzz target `crashd-store` (`xtask/fuzz/targets`) drives and
//! the replay test of the checked-in inputs under `fuzz/crashd-store/` runs
//! on every `cargo xtask test` (docs/testing.md § Fuzzing). A name is judged
//! by a reading of the name form written apart from [`store::classify`], and
//! each core [`store::evict`] chooses by the rule's terms recomputed from the
//! cores still held at its step.

use alloc::vec::Vec;

use ipc::log_labels::{Class, OwnerId};

use crate::store::{self, Entry, Held, Kind, Owner, StoreError};

/// Bytes of an eviction scenario's head: the incoming core's owner, its
/// bytes and the budget.
const SCENARIO_HEAD: usize = 5;
/// Bytes of each core of an eviction scenario: its owner, its sequence
/// number and its bytes.
const SCENARIO_CORE: usize = 4;

/// Check the name reader's and the eviction choice's contract on `input`:
/// each line of it read as a file name, then the whole input read as an
/// eviction scenario ([`scenario`]).
///
/// # Panics
///
/// When the reader or the choice breaks its contract on `input`: a defect
/// of the crate.
pub fn core_store_holds(input: &[u8])
{
    for line in input.split(|&b| b == b'\n')
    {
        if let Ok(name) = core::str::from_utf8(line)
        {
            name_holds(name);
        }
    }
    if let Some((cores, owner, incoming, budget)) = scenario(input)
    {
        evict_holds(&cores, owner, incoming, budget);
    }
}

/// One of four owners by the low bits of `byte`: the system, none, and two
/// sessions' of either class.
#[must_use]
pub fn owner_of(byte: u8) -> Owner
{
    match byte & 3
    {
        0 => Owner::System,
        1 => Owner::None,
        2 => Owner::Session {
            class: Class::Interactive,
            owner: OwnerId([0xa1; 16]),
        },
        _ => Owner::Session {
            class: Class::Server,
            owner: OwnerId([0x0b; 16]),
        },
    }
}

/// `input` read as an eviction scenario: byte 0 the incoming core's owner
/// ([`owner_of`]), bytes 1 and 2 its bytes and 3 and 4 the budget, each
/// little-endian, then each 4 bytes a core: its owner, its sequence number
/// and its bytes, little-endian. `None` for an input shorter than the head.
#[must_use]
pub fn scenario(input: &[u8]) -> Option<(Vec<Held>, Owner, u64, u64)>
{
    let (head, rest) = input.split_at_checked(SCENARIO_HEAD)?;
    let &[owner, i0, i1, b0, b1] = head
    else
    {
        return None;
    };
    let cores = rest
        .as_chunks::<SCENARIO_CORE>()
        .0
        .iter()
        .map(|&[o, seq, n0, n1]| Held {
            seq: u64::from(seq),
            owner: owner_of(o),
            bytes: u64::from(u16::from_le_bytes([n0, n1])),
        })
        .collect();
    Some((
        cores,
        owner_of(owner),
        u64::from(u16::from_le_bytes([i0, i1])),
        u64::from(u16::from_le_bytes([b0, b1])),
    ))
}

/// [`store::classify`] reads `name` as the name form says, a name of
/// crashd's is read back from the name [`store::names`] makes of its parts,
/// and every name [`store::names`] makes of `name` as a process's name is
/// read back as a complete core of its sequence number and owner.
///
/// # Panics
///
/// When [`store::classify`] or [`store::names`] breaks its contract on
/// `name`: a defect of the store.
pub fn name_holds(name: &str)
{
    let entry = name_read_holds(name);
    if let Some(entry) = entry
    {
        let label = label_of(name);
        let (core, partial) = store::names(entry.seq, entry.owner, label.as_bytes());
        for (made, kind) in [(core, Kind::Core), (partial, Kind::Partial)]
        {
            assert_eq!(
                store::classify(&made),
                Some(Entry {
                    kind,
                    seq: entry.seq,
                    owner: entry.owner,
                }),
                "{made:?} made of {name:?}'s parts"
            );
        }
    }
    let seq = u64::try_from(name.len()).unwrap_or(u64::MAX);
    for byte in 0..4
    {
        let owner = owner_of(byte);
        let (core, _) = store::names(seq, owner, name.as_bytes());
        assert_eq!(
            store::classify(&core),
            Some(Entry {
                kind: Kind::Core,
                seq,
                owner,
            }),
            "{core:?}, made of the process name {name:?}"
        );
    }
}

/// [`store::classify`] reads `name` as the name form says; what it read.
///
/// # Panics
///
/// When [`store::classify`] reads `name` otherwise: a defect of the store.
#[must_use]
pub fn name_read_holds(name: &str) -> Option<Entry>
{
    let entry = store::classify(name);
    assert_eq!(entry, read_by_form(name), "{name:?} read against its form");
    entry
}

/// [`Owner::parse`] reads `field` as the owner field's form says, and an
/// owner it reads is written back as `field`.
///
/// # Panics
///
/// When [`Owner::parse`] or [`Owner::field`] breaks its contract on
/// `field`: a defect of the store.
pub fn field_holds(field: &str)
{
    if let Some(owner) = field_read_holds(field)
    {
        assert_eq!(owner.field(), field, "{owner:?} written back");
    }
}

/// [`Owner::parse`] reads `field` as the owner field's form says; what it
/// read.
///
/// # Panics
///
/// When [`Owner::parse`] reads `field` otherwise: a defect of the store.
#[must_use]
pub fn field_read_holds(field: &str) -> Option<Owner>
{
    let owner = Owner::parse(field);
    assert_eq!(
        owner,
        field_by_form(field),
        "{field:?} read against its form"
    );
    owner
}

/// [`store::evict`] refuses a core larger than the budget and otherwise
/// deletes cores of `cores` until the new one fits: each core once, each only
/// while the cores left and the new one exceed the budget, each the oldest
/// left of the owner the rule names at its step, which holds more than an
/// equal share, among the owners that hold a core, of what the budget leaves
/// beside the new core.
///
/// # Panics
///
/// When [`store::evict`] breaks that contract on its input: a defect of the
/// store.
pub fn evict_holds(cores: &[Held], owner: Owner, incoming: u64, budget: u64)
{
    let chosen = store::evict(cores, owner, incoming, budget);
    if incoming > budget
    {
        assert_eq!(
            chosen,
            Err(StoreError::TooLarge),
            "a core past the budget made room"
        );
        return;
    }
    assert!(chosen.is_ok(), "a core within the budget refused");
    let chosen = chosen.unwrap_or_default();
    let mut left: Vec<bool> = cores.iter().map(|_| true).collect();
    for &index in &chosen
    {
        assert!(
            left.get(index).copied() == Some(true),
            "core {index} deleted twice or not held"
        );
        let held = held_bytes(cores, &left);
        assert!(
            held.saturating_add(u128::from(incoming)) > u128::from(budget),
            "a core deleted while the new one fitted"
        );
        let victim = cores.get(index).copied().unwrap_or(Held {
            seq: 0,
            owner: Owner::None,
            bytes: 0,
        });
        assert_eq!(
            Some(victim.owner),
            named_owner(cores, &left, owner, incoming),
            "a core deleted from an owner the rule does not name"
        );
        assert!(
            standing_bytes(cores, &left, victim.owner, owner, incoming)
                .saturating_mul(owners_holding(cores, &left))
                > u128::from(budget.saturating_sub(incoming)),
            "a core deleted from an owner within an equal share"
        );
        let older = cores
            .iter()
            .zip(&left)
            .enumerate()
            .any(|(at, (core, &held))| {
                held && core.owner == victim.owner
                    && (core.seq < victim.seq || (core.seq == victim.seq && at < index))
            });
        assert!(!older, "a core deleted before an older one of its owner");
        if let Some(slot) = left.get_mut(index)
        {
            *slot = false;
        }
    }
    assert!(
        held_bytes(cores, &left).saturating_add(u128::from(incoming)) <= u128::from(budget),
        "the new core does not fit after the deletions"
    );
}

/// The bytes of the cores of `cores` still `left`.
fn held_bytes(cores: &[Held], left: &[bool]) -> u128
{
    cores
        .iter()
        .zip(left)
        .filter(|(_, held)| **held)
        .map(|(core, _)| u128::from(core.bytes))
        .sum()
}

/// The bytes `of` holds among the cores `left`, `owner` counted with
/// `incoming` more.
fn standing_bytes(cores: &[Held], left: &[bool], of: Owner, owner: Owner, incoming: u64) -> u128
{
    let own: u128 = cores
        .iter()
        .zip(left)
        .filter(|(core, held)| **held && core.owner == of)
        .map(|(core, _)| u128::from(core.bytes))
        .sum();
    if of == owner
    {
        own.saturating_add(u128::from(incoming))
    }
    else
    {
        own
    }
}

/// How many owners hold one of the cores `left`.
fn owners_holding(cores: &[Held], left: &[bool]) -> u128
{
    let mut owners: Vec<Owner> = Vec::new();
    for (core, _) in cores.iter().zip(left).filter(|(_, held)| **held)
    {
        if !owners.contains(&core.owner)
        {
            owners.push(core.owner);
        }
    }
    owners.iter().map(|_| 1u128).sum()
}

/// The owner the rule names among the cores `left`: the one holding the
/// most bytes, `owner` counted with `incoming` more, of two holding as many
/// the one with the newer newest core, `owner`'s newest the incoming core.
fn named_owner(cores: &[Held], left: &[bool], owner: Owner, incoming: u64) -> Option<Owner>
{
    let held = || {
        cores
            .iter()
            .zip(left)
            .filter(|(_, l)| **l)
            .map(|(core, _)| core)
    };
    let bytes_of = |o: Owner| standing_bytes(cores, left, o, owner, incoming);
    let newest_of = |o: Owner| -> u64 {
        if o == owner
        {
            u64::MAX
        }
        else
        {
            held()
                .filter(|core| core.owner == o)
                .map(|core| core.seq)
                .max()
                .unwrap_or(0)
        }
    };
    let mut best: Option<Owner> = None;
    for core in held()
    {
        let candidate = core.owner;
        best = match best
        {
            Some(b)
                if (bytes_of(b), newest_of(b)) >= (bytes_of(candidate), newest_of(candidate)) =>
            {
                Some(b)
            }
            _ => Some(candidate),
        };
    }
    best
}

/// What follows `name`'s sequence number, its owner field taken off when it
/// is one: the label of a name of crashd's.
fn label_of(name: &str) -> &str
{
    let stem = name
        .strip_suffix(store::PARTIAL_SUFFIX)
        .or_else(|| name.strip_suffix(store::CORE_SUFFIX))
        .unwrap_or(name);
    let rest = stem.split_once('-').map_or("", |(_, rest)| rest);
    match rest.split_once('-')
    {
        Some((field, label)) if !label.is_empty() && field_by_form(field).is_some() => label,
        _ => rest,
    }
}

/// `name` read by the name form: `<digits>-<rest>` and a suffix, the longer
/// suffix first; the owner the field before the rest's first `-` names when
/// a label follows it, and none otherwise.
fn read_by_form(name: &str) -> Option<Entry>
{
    let bytes = name.as_bytes();
    let (stem, kind) = if let Some(stem) = bytes.strip_suffix(b".core.part")
    {
        (stem, Kind::Partial)
    }
    else
    {
        (bytes.strip_suffix(b".core")?, Kind::Core)
    };
    let dash = stem.iter().position(|&b| b == b'-')?;
    let (digits, rest) = stem.split_at(dash);
    let rest = rest.get(1..)?;
    if digits.is_empty() || rest.is_empty() || !digits.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let mut seq: u64 = 0;
    for &d in digits
    {
        seq = seq
            .checked_mul(10)?
            .checked_add(u64::from(d.checked_sub(b'0')?))?;
    }
    let owner = match rest.iter().position(|&b| b == b'-')
    {
        Some(at) if rest.len() > at.saturating_add(1) => core::str::from_utf8(rest.get(..at)?)
            .ok()
            .and_then(field_by_form)
            .unwrap_or(Owner::None),
        _ => Owner::None,
    };
    Some(Entry { kind, seq, owner })
}

/// `field` read by the owner field's form: `sys`, `none`, or `i` or `s` and
/// 32 lower-case hexadecimal digits, two to a byte, the high digit first.
fn field_by_form(field: &str) -> Option<Owner>
{
    match field.as_bytes()
    {
        b"sys" => Some(Owner::System),
        b"none" => Some(Owner::None),
        [letter, hex @ ..] if hex.len() == 32 =>
        {
            let class = match letter
            {
                b'i' => Class::Interactive,
                b's' => Class::Server,
                _ => return None,
            };
            let mut id = [0u8; 16];
            for (at, &digit) in hex.iter().enumerate()
            {
                let value = match digit
                {
                    b'0'..=b'9' => digit.checked_sub(b'0')?,
                    b'a'..=b'f' => digit.checked_sub(b'a')?.checked_add(10)?,
                    _ => return None,
                };
                let byte = id.get_mut(at / 2)?;
                *byte = if at % 2 == 0
                {
                    value << 4
                }
                else
                {
                    *byte | value
                };
            }
            Some(Owner::Session {
                class,
                owner: OwnerId(id),
            })
        }
        _ => None,
    }
}
