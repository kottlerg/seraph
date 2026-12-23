// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/owners/src/registry.rs

//! The owner registry as sessiond holds it: the records its file decodes to,
//! the damage it holds, and the rules that find a profile's or a space's
//! owner, make a new one, and refuse.

use alloc::collections::TryReserveError;
use alloc::vec::Vec;

use crate::{Damage, Key, Label, OwnerId, RECORD_SIZE, RECORDS_MAX, Record, decode, encode};

/// A record that did not decode: its index in the file, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Damaged
{
    /// The record's place in the file, from 0; [`RECORDS_MAX`] for
    /// [`Damage::PastBound`].
    pub index: usize,
    /// Why it did not decode.
    pub damage: Damage,
}

/// Why the registry gives no owner. sessiond logs it and refuses the session
/// start, or the machine profile at load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal
{
    /// No record holds the key, and a record does not decode: it may be the
    /// key's own, so a new owner would hide the recorded one's storage.
    Damaged,
    /// Two records hold the key, or another record holds the key's owner, so
    /// the owner is not known or two keys would share one owner's storage.
    Conflict,
    /// The registry holds [`RECORDS_MAX`] records.
    Full,
    /// The identifier drawn for a new owner is a recorded owner's.
    IdInUse,
    /// The file holding the new record could not be written.
    Unwritten,
    /// The heap had no room for the new file or its record, so nothing was
    /// written.
    NoMemory,
    /// A machine profile has the name of an image profile.
    NamedAsImageProfile,
}

/// The owner [`Registry::attach`] found or made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attached
{
    /// The owner a record held for the key.
    Recorded(OwnerId),
    /// A new owner, whose record was written.
    Made(OwnerId),
}

/// The registry's records and the damage its file holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Registry
{
    /// The records that decoded, in file order.
    pub(crate) records: Vec<Record>,
    /// The records that did not, in file order.
    pub(crate) damage: Vec<Damaged>,
    /// The image profiles' owners, which no record may hold
    /// ([`Registry::reserve`]).
    pub(crate) reserved: Vec<OwnerId>,
}

impl Registry
{
    /// The registry `file` holds: each [`RECORD_SIZE`] bytes decoded alone,
    /// so one damaged record never changes the reading of another. A last
    /// record cut short is [`Damage::Short`]; bytes past [`RECORDS_MAX`]
    /// records are not read, and one [`Damage::PastBound`] entry stands for
    /// them. An empty file is the registry of no owner. The room the reading
    /// takes ([`room`]) is reserved before the first record is read, so a
    /// file sessiond has read allocates nothing more.
    ///
    /// # Errors
    ///
    /// The reservation's error when that room cannot be had.
    pub fn read(file: &[u8]) -> Result<Self, TryReserveError>
    {
        let entries = room(file.len(), RECORDS_MAX);
        let mut records = Vec::new();
        records.try_reserve_exact(entries)?;
        let mut damage = Vec::new();
        damage.try_reserve_exact(entries)?;
        walk(file, RECORDS_MAX, decode, &mut records, &mut damage);
        Ok(Self {
            records,
            damage,
            reserved: Vec::new(),
        })
    }

    /// Reserve `owners`, the image profiles' owners, which sessiond derives
    /// and never records: a record that holds one is a conflict for its key,
    /// as a record that holds another record's owner is, and no new owner
    /// takes one, so no machine profile or space shares an image profile's
    /// storage.
    ///
    /// # Errors
    ///
    /// The reservation's error when the heap has no room for them: some are
    /// then not reserved, so the registry may give no owner.
    pub fn reserve(
        &mut self,
        owners: impl IntoIterator<Item = OwnerId>,
    ) -> Result<(), TryReserveError>
    {
        for owner in owners
        {
            self.reserved.try_reserve(1)?;
            self.reserved.push(owner);
        }
        Ok(())
    }

    /// The registry of a file sessiond could not read: no record is known,
    /// so every lookup is refused and no owner is made.
    #[must_use]
    pub fn unreadable() -> Self
    {
        Self {
            records: Vec::new(),
            damage: alloc::vec![Damaged {
                index: 0,
                damage: Damage::Unreadable,
            }],
            reserved: Vec::new(),
        }
    }

    /// The records that decoded, in file order.
    #[must_use]
    pub fn records(&self) -> &[Record]
    {
        &self.records
    }

    /// The records that did not decode, in file order, for sessiond to log.
    #[must_use]
    pub fn damage(&self) -> &[Damaged]
    {
        &self.damage
    }

    /// The owner recorded for `key`: the owner of the one record that holds
    /// the key, when no other record holds that owner; `None` when no record
    /// holds the key and every record decoded, so a new owner may be made.
    ///
    /// # Errors
    ///
    /// [`Refusal::Conflict`] when two records hold the key, or another record
    /// or an image profile holds its owner; [`Refusal::Damaged`] when no record holds the key and
    /// a record did not decode.
    pub fn find(&self, key: &Key) -> Result<Option<OwnerId>, Refusal>
    {
        let entries = self
            .records
            .iter()
            .map(|record| (&record.key, &record.owner));
        find_by(entries, &self.reserved, &self.damage, key)
    }

    /// The owner of `key`: the recorded one, or a new owner `fresh`, which
    /// sessiond drew at random. A new owner is made only when [`Registry::find`]
    /// gives none: `write` is handed the whole new file, every record in file
    /// order then the new one, and writes it over the registry's file, and
    /// the record is kept only when it returns `Ok`.
    ///
    /// # Errors
    ///
    /// [`Registry::find`]'s refusals; [`Refusal::Full`] at [`RECORDS_MAX`]
    /// records; [`Refusal::IdInUse`] when `fresh` is a record's owner or
    /// reserved; [`Refusal::NoMemory`] when the heap has no room, asked for
    /// before `write`, so a written record is always kept;
    /// [`Refusal::Unwritten`] when `write` fails. Each leaves the registry as
    /// it was.
    pub fn attach<E>(
        &mut self,
        key: Key,
        fresh: OwnerId,
        write: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<Attached, Refusal>
    {
        if let Some(owner) = self.find(&key)?
        {
            return Ok(Attached::Recorded(owner));
        }
        if self.records.len() >= RECORDS_MAX
        {
            return Err(Refusal::Full);
        }
        if self.reserved.contains(&fresh) || self.records.iter().any(|record| record.owner == fresh)
        {
            return Err(Refusal::IdInUse);
        }
        let record = Record { owner: fresh, key };
        let size = self
            .records
            .len()
            .saturating_add(1)
            .saturating_mul(RECORD_SIZE);
        let mut file = Vec::new();
        file.try_reserve_exact(size)
            .map_err(|_| Refusal::NoMemory)?;
        self.records.try_reserve(1).map_err(|_| Refusal::NoMemory)?;
        for each in self.records.iter().chain(core::iter::once(&record))
        {
            file.extend_from_slice(&encode(each));
        }
        write(&file).map_err(|_| Refusal::Unwritten)?;
        self.records.push(record);
        Ok(Attached::Made(fresh))
    }
}

/// The records of `file` at a bound of `max`, each whole record of
/// [`RECORD_SIZE`] bytes decoded alone by `decode`, in file order, pushed to
/// `taken`, and the damage, pushed to `damage`: each record `decode` refuses
/// at its index, a last record cut short as [`Damage::Short`], and the bytes
/// past `max` records, which are not read, as one [`Damage::PastBound`] at
/// index `max`. Each list takes at most [`room`] entries, so a walk into
/// lists that hold that room allocates nothing. [`Registry::read`] walks
/// with [`decode`]; the proofs shrink the bound and stand a decoder of one
/// byte in.
pub(crate) fn walk<T>(
    file: &[u8],
    max: usize,
    decode: impl Fn(&[u8; RECORD_SIZE]) -> Result<T, Damage>,
    taken: &mut Vec<T>,
    damage: &mut Vec<Damaged>,
)
{
    let mut chunks = file.chunks(RECORD_SIZE);
    for (index, chunk) in chunks.by_ref().take(max).enumerate()
    {
        let outcome = <&[u8; RECORD_SIZE]>::try_from(chunk)
            .map_err(|_| Damage::Short)
            .and_then(&decode);
        match outcome
        {
            Ok(record) => taken.push(record),
            Err(why) => damage.push(Damaged { index, damage: why }),
        }
    }
    if chunks.next().is_some()
    {
        damage.push(Damaged {
            index: max,
            damage: Damage::PastBound,
        });
    }
}

/// The most entries [`walk`] pushes to either list for a file of `len`
/// bytes at a bound of `max`: one per record the bound reaches, whole or
/// cut short, and the one entry that stands for the bytes past it.
pub(crate) fn room(len: usize, max: usize) -> usize
{
    len.div_ceil(RECORD_SIZE).min(max).saturating_add(1)
}

/// [`Registry::find`]'s rule over `entries`, each record's key and owner in
/// file order, the `reserved` owners, and the records that did not decode, `damage`. It
/// reads keys and owners only through their equality, so the proofs stand
/// small values in for them.
pub(crate) fn find_by<'a, K, O>(
    entries: impl Iterator<Item = (&'a K, &'a O)> + Clone,
    reserved: &[O],
    damage: &[Damaged],
    key: &K,
) -> Result<Option<O>, Refusal>
where
    K: PartialEq + 'a,
    O: PartialEq + Copy + 'a,
{
    let mut holders = entries.clone().filter(|(held, _)| *held == key);
    match (holders.next(), holders.next())
    {
        (Some((_, owner)), None) =>
        {
            let shared = entries
                .filter(|(_, other)| *other == owner)
                .nth(1)
                .is_some();
            if shared || reserved.contains(owner)
            {
                Err(Refusal::Conflict)
            }
            else
            {
                Ok(Some(*owner))
            }
        }
        (Some(_), Some(_)) => Err(Refusal::Conflict),
        (None, _) if !damage.is_empty() => Err(Refusal::Damaged),
        (None, _) => Ok(None),
    }
}

/// Whether a machine profile named `name` may load beside the image profiles
/// `image_profiles`: a machine profile never takes an image profile's name.
///
/// # Errors
///
/// [`Refusal::NamedAsImageProfile`] when an image profile has the name.
pub fn admit_machine_profile<'a>(
    name: &Label,
    image_profiles: impl IntoIterator<Item = &'a Label>,
) -> Result<(), Refusal>
{
    if image_profiles.into_iter().any(|image| image == name)
    {
        Err(Refusal::NamedAsImageProfile)
    }
    else
    {
        Ok(())
    }
}

#[cfg(test)]
mod tests
{
    use alloc::vec::Vec;

    use super::{Attached, Damaged, Refusal, Registry, admit_machine_profile, room, walk};
    use crate::{
        Damage, Key, Kind, Label, Origin, OwnerId, RECORD_SIZE, RECORDS_MAX, Record, Source,
        decode, encode,
    };

    fn key(kind: Kind, name: &str, pin: u8) -> Key
    {
        Key {
            kind,
            label: Label::new(name.as_bytes()).unwrap(),
            source: Source {
                origin: Origin::Machine,
                pin: [pin; 64],
            },
        }
    }

    fn record(owner: u8, key: Key) -> Record
    {
        Record {
            owner: OwnerId::from_bytes([owner; 16]),
            key,
        }
    }

    fn file(records: &[Record]) -> Vec<u8>
    {
        records.iter().flat_map(encode).collect()
    }

    fn id(byte: u8) -> OwnerId
    {
        OwnerId::from_bytes([byte; 16])
    }

    /// A writer that keeps what it is handed.
    fn keep(into: &mut Vec<u8>) -> impl FnOnce(&[u8]) -> Result<(), ()> + '_
    {
        |bytes| {
            into.clear();
            into.extend_from_slice(bytes);
            Ok(())
        }
    }

    // Defect caught: a damaged record read as its neighbour's, a short tail
    // dropped unreported, or damage reported at the wrong index.
    #[test]
    fn each_record_is_read_alone_and_each_damaged_one_reported_at_its_index()
    {
        let a = record(1, key(Kind::MachineProfile, "build", 7));
        let b = record(2, key(Kind::Space, "shared", 7));
        let c = record(3, key(Kind::MachineProfile, "web", 7));
        let mut bytes = file(&[a, b, c]);
        bytes[RECORD_SIZE + 100] ^= 1;
        bytes.extend_from_slice(&[0u8; 10]);
        let registry = Registry::read(&bytes).unwrap();
        assert_eq!(registry.records(), [a, c]);
        assert_eq!(
            registry.damage(),
            [
                Damaged {
                    index: 1,
                    damage: Damage::Checksum
                },
                Damaged {
                    index: 3,
                    damage: Damage::Short
                }
            ]
        );
    }

    // Defect caught: the room reserved for a reading short of what the walk
    // pushes, so a push past it allocates and a failure of that allocation
    // aborts sessiond instead of failing the read.
    #[test]
    fn the_walk_pushes_no_entry_past_its_room()
    {
        let good = file(&[
            record(1, key(Kind::MachineProfile, "build", 7)),
            record(2, key(Kind::Space, "shared", 7)),
            record(3, key(Kind::MachineProfile, "web", 7)),
        ]);
        let mut damaged = good.clone();
        for at in (0..damaged.len()).step_by(RECORD_SIZE)
        {
            damaged[at] ^= 1;
        }
        for bytes in [&good, &damaged]
        {
            for len in [
                0,
                1,
                RECORD_SIZE,
                RECORD_SIZE + 1,
                2 * RECORD_SIZE,
                bytes.len(),
            ]
            {
                for max in [1, 2, 3]
                {
                    let entries = room(len, max);
                    let mut taken = Vec::with_capacity(entries);
                    let mut damage = Vec::with_capacity(entries);
                    let room_held = (taken.capacity(), damage.capacity());
                    walk(&bytes[..len], max, decode, &mut taken, &mut damage);
                    assert!(
                        taken.len() <= entries && damage.len() <= entries,
                        "{len} bytes at a bound of {max}: {} taken, {} damaged, room {entries}",
                        taken.len(),
                        damage.len()
                    );
                    assert_eq!((taken.capacity(), damage.capacity()), room_held);
                }
            }
        }
    }

    // Defect caught: a corrupt record that refuses every owner, or a new
    // owner made for the key whose record is the damaged one, which would
    // hide its storage.
    #[test]
    fn a_corrupt_record_refuses_its_own_owner_alone_and_blocks_new_owners()
    {
        let good = key(Kind::MachineProfile, "build", 7);
        let lost = key(Kind::MachineProfile, "web", 7);
        let mut bytes = file(&[record(1, good), record(2, lost)]);
        bytes[RECORD_SIZE + 3] = b'X';
        let mut registry = Registry::read(&bytes).unwrap();
        assert_eq!(registry.find(&good), Ok(Some(id(1))));
        assert_eq!(registry.find(&lost), Err(Refusal::Damaged));
        let mut written = Vec::new();
        assert_eq!(
            registry.attach(lost, id(9), keep(&mut written)),
            Err(Refusal::Damaged)
        );
        let other = key(Kind::Space, "shared", 7);
        assert_eq!(
            registry.attach(other, id(9), keep(&mut written)),
            Err(Refusal::Damaged)
        );
        assert_eq!(written, Vec::<u8>::new(), "a new owner was written");
        assert_eq!(
            registry.attach(good, id(9), keep(&mut written)),
            Ok(Attached::Recorded(id(1)))
        );
    }

    // Defect caught: a key held twice answered with either owner, or the
    // conflict taken as damage, so that no owner can be made for any key.
    #[test]
    fn a_key_held_twice_is_refused_and_leaves_new_owners_for_other_keys()
    {
        let twice = key(Kind::MachineProfile, "build", 7);
        let mut registry = Registry::read(&file(&[record(1, twice), record(2, twice)])).unwrap();
        assert_eq!(registry.find(&twice), Err(Refusal::Conflict));
        let other = key(Kind::MachineProfile, "web", 7);
        let mut written = Vec::new();
        assert_eq!(
            registry.attach(other, id(3), keep(&mut written)),
            Ok(Attached::Made(id(3)))
        );
    }

    // Defect caught: two keys recorded with one owner each given it, so two
    // profiles would share one owner's storage.
    #[test]
    fn two_keys_sharing_one_owner_are_both_refused()
    {
        let a = key(Kind::MachineProfile, "build", 7);
        let b = key(Kind::Space, "shared", 7);
        let mut registry = Registry::read(&file(&[record(1, a), record(1, b)])).unwrap();
        assert_eq!(registry.find(&a), Err(Refusal::Conflict));
        assert_eq!(registry.find(&b), Err(Refusal::Conflict));
        let mut written = Vec::new();
        assert_eq!(
            registry.attach(
                key(Kind::MachineProfile, "web", 7),
                id(2),
                keep(&mut written)
            ),
            Ok(Attached::Made(id(2)))
        );
    }

    // Defect caught: a machine profile matched by name alone, so a statement
    // under another root, or a space of the same name, takes its owner.
    #[test]
    fn a_machine_profile_attaches_to_the_owner_of_its_name_from_its_source()
    {
        let recorded = key(Kind::MachineProfile, "build", 7);
        let registry = Registry::read(&file(&[record(1, recorded)])).unwrap();
        assert_eq!(registry.find(&recorded), Ok(Some(id(1))));
        assert_eq!(
            registry.find(&key(Kind::MachineProfile, "build", 8)),
            Ok(None)
        );
        assert_eq!(registry.find(&key(Kind::Space, "build", 7)), Ok(None));
        let mut image = recorded;
        image.source.origin = Origin::Image;
        assert_eq!(registry.find(&image), Ok(None));
    }

    // Defect caught: a new record written alone over the file, losing every
    // other owner, or written in another order or form than the file held;
    // or a found owner written again.
    #[test]
    fn a_new_owner_is_written_as_the_whole_file_and_found_after()
    {
        let a = key(Kind::MachineProfile, "build", 7);
        let b = key(Kind::Space, "shared", 7);
        let mut registry = Registry::read(&[]).unwrap();
        let mut written = Vec::new();
        assert_eq!(
            registry.attach(a, id(1), keep(&mut written)),
            Ok(Attached::Made(id(1)))
        );
        assert_eq!(written, file(&[record(1, a)]));
        assert_eq!(
            registry.attach(b, id(2), keep(&mut written)),
            Ok(Attached::Made(id(2)))
        );
        assert_eq!(written, file(&[record(1, a), record(2, b)]));
        let mut untouched = Vec::new();
        assert_eq!(
            registry.attach(a, id(3), keep(&mut untouched)),
            Ok(Attached::Recorded(id(1)))
        );
        assert_eq!(untouched, Vec::<u8>::new(), "a found owner was written");
        assert_eq!(
            Registry::read(&written).unwrap().records(),
            registry.records()
        );
    }

    // Defect caught: a start whose record was not written given the new
    // owner anyway, so the next start makes another and orphans its storage.
    #[test]
    fn a_start_whose_record_cannot_be_written_is_refused_and_records_nothing()
    {
        let a = key(Kind::MachineProfile, "build", 7);
        let mut registry = Registry::read(&[]).unwrap();
        assert_eq!(
            registry.attach(a, id(1), |_| Err("disk full")),
            Err(Refusal::Unwritten)
        );
        assert_eq!(registry.find(&a), Ok(None));
        assert_eq!(registry.records(), &[] as &[Record]);
    }

    // Defect caught: a fresh identifier equal to a recorded owner's taken,
    // which would make two keys share one owner's storage.
    #[test]
    fn a_new_owner_never_takes_a_recorded_owners_identifier()
    {
        let mut registry =
            Registry::read(&file(&[record(1, key(Kind::MachineProfile, "build", 7))])).unwrap();
        let mut written = Vec::new();
        assert_eq!(
            registry.attach(key(Kind::Space, "shared", 7), id(1), keep(&mut written)),
            Err(Refusal::IdInUse)
        );
        assert_eq!(written, Vec::<u8>::new());
    }

    // Defect caught: a file past the bound read whole, or its excess dropped
    // silently so that a new owner is made over records never read; or an
    // owner made past the bound.
    #[test]
    fn the_registry_reads_and_holds_at_most_its_bound()
    {
        let records: Vec<Record> = (0..=RECORDS_MAX)
            .map(|n| {
                let name = alloc::format!("p{n}");
                Record {
                    owner: OwnerId::from_bytes(u128::try_from(n).unwrap().to_le_bytes()),
                    key: key(Kind::MachineProfile, &name, 7),
                }
            })
            .collect();
        let past = Registry::read(&file(&records)).unwrap();
        assert_eq!(past.records().len(), RECORDS_MAX);
        assert_eq!(
            past.damage(),
            [Damaged {
                index: RECORDS_MAX,
                damage: Damage::PastBound
            }]
        );
        let mut full = Registry::read(&file(&records[..RECORDS_MAX])).unwrap();
        assert_eq!(full.damage(), &[] as &[Damaged]);
        let mut written = Vec::new();
        assert_eq!(
            full.attach(key(Kind::Space, "shared", 7), id(0xee), keep(&mut written)),
            Err(Refusal::Full)
        );
    }

    // Defect caught: an unreadable file taken as an empty registry, so every
    // machine profile is given a new owner and its recorded one is hidden.
    #[test]
    fn an_unreadable_registry_refuses_every_key_and_makes_no_owner()
    {
        let mut registry = Registry::unreadable();
        let a = key(Kind::MachineProfile, "build", 7);
        assert_eq!(registry.find(&a), Err(Refusal::Damaged));
        let mut written = Vec::new();
        assert_eq!(
            registry.attach(a, id(1), keep(&mut written)),
            Err(Refusal::Damaged)
        );
        assert_eq!(written, Vec::<u8>::new());
    }

    // Defect caught: a record that holds an image profile's owner given it,
    // so a machine profile or a space shares the image profile's storage; or
    // a new owner drawn as one.
    #[test]
    fn an_image_profiles_owner_is_never_a_recorded_one()
    {
        let a = key(Kind::MachineProfile, "build", 7);
        let b = key(Kind::Space, "shared", 7);
        let mut registry = Registry::read(&file(&[record(1, a), record(2, b)])).unwrap();
        registry.reserve([id(1)]).unwrap();
        assert_eq!(registry.find(&a), Err(Refusal::Conflict));
        assert_eq!(registry.find(&b), Ok(Some(id(2))));
        let mut written = Vec::new();
        assert_eq!(
            registry.attach(
                key(Kind::MachineProfile, "web", 7),
                id(1),
                keep(&mut written)
            ),
            Err(Refusal::IdInUse)
        );
        assert_eq!(written, Vec::<u8>::new());
    }

    // Defect caught: a machine profile named as an image profile loaded,
    // or every machine profile refused.
    #[test]
    fn a_machine_profile_named_as_an_image_profile_is_refused()
    {
        let images = [
            Label::new(b"console").unwrap(),
            Label::new(b"recovery").unwrap(),
        ];
        assert_eq!(
            admit_machine_profile(&Label::new(b"recovery").unwrap(), &images),
            Err(Refusal::NamedAsImageProfile)
        );
        assert_eq!(
            admit_machine_profile(&Label::new(b"build").unwrap(), &images),
            Ok(())
        );
    }
}

/// The registry's walk and its lookup, proved over every input of their
/// bounds. The walk hands record `i` the bytes `[256 i, 256 i + 256)` of the
/// file (`slice::chunks`) and keeps what its decoder makes of them; these
/// prove, with a decoder of one byte standing in, that the walk takes each
/// record once, in order, its outcome at its index, a short last record as
/// damage and the bytes past its bound as one entry, and that
/// [`Registry::find`] answers by its rule over any records, damage and
/// reserved owners. [`Registry::read`] is that walk with [`decode`], a
/// function of a record's bytes alone, proved in the crate root's `proofs`.
/// The fuzz target `sessiond-owners` and the replay of the checked-in
/// inputs check the whole reading against each record decoded alone.
#[cfg(kani)]
mod proofs
{
    use super::{Damaged, Refusal, find_by, walk};
    use crate::{Damage, RECORD_SIZE};

    /// Every file of up to three records' bytes, of any length, at a bound
    /// of two records: each whole record within the bound is decoded once,
    /// in order, its outcome kept at its index, a short last record is one
    /// entry at its index, and a file past the bound is one `PastBound`
    /// entry. Three records reach the bound and pass it. The walk hands each
    /// whole record to its decoder, which [`decode`] is for the file sessiond
    /// reads and is proved apart; here a decoder of the record's first byte
    /// stands in, taking it when it is not zero, so each outcome shows where
    /// it was taken from. The walk runs at most four times.
    #[kani::proof]
    #[kani::unwind(5)]
    fn the_walk_takes_each_record_once_in_order_within_its_bound()
    {
        let mut file = [0u8; 3 * RECORD_SIZE];
        let firsts: [u8; 3] = kani::any();
        for (chunk, first) in file.as_chunks_mut::<RECORD_SIZE>().0.iter_mut().zip(firsts)
        {
            chunk[0] = first;
        }
        let len: usize = kani::any_where(|len: &usize| *len <= file.len());
        let by_first = |bytes: &[u8; RECORD_SIZE]| match bytes[0]
        {
            0 => Err(Damage::Magic),
            first => Ok(first),
        };
        let mut taken = Vec::new();
        let mut damage = Vec::new();
        walk(&file[..len], 2, by_first, &mut taken, &mut damage);
        let whole = (len / RECORD_SIZE).min(2);
        let mut taken = taken.iter();
        let mut damage = damage.iter();
        for (index, &first) in firsts.iter().enumerate().take(whole)
        {
            if first == 0
            {
                assert_eq!(
                    damage.next(),
                    Some(&Damaged {
                        index,
                        damage: Damage::Magic,
                    })
                );
            }
            else
            {
                assert_eq!(taken.next(), Some(&first));
            }
        }
        assert!(taken.next().is_none());
        let last = if len > 2 * RECORD_SIZE
        {
            Some(Damaged {
                index: 2,
                damage: Damage::PastBound,
            })
        }
        else if len % RECORD_SIZE != 0
        {
            Some(Damaged {
                index: whole,
                damage: Damage::Short,
            })
        }
        else
        {
            None
        };
        assert_eq!(damage.next().copied(), last);
        assert!(damage.next().is_none());
    }

    /// [`Registry::find`]'s rule over any registry of up to three records,
    /// each holding one of three keys and one of three owners, with or
    /// without damage, with one of the owners or none reserved, asked for any
    /// of the three keys or a fourth no record holds: three records give
    /// every pattern of a key or an owner held once, twice or three times.
    /// The rule reads keys and owners only through their equality, so bytes
    /// stand in for them; a [`Key`]'s and an [`OwnerId`]'s are derived. Each
    /// walk of the records runs at most three times.
    #[kani::proof]
    #[kani::unwind(4)]
    fn find_answers_by_its_rule()
    {
        let count: usize = kani::any_where(|n: &usize| *n <= 3);
        let entries: [(u8, u8); 3] = kani::any();
        kani::assume(entries.iter().all(|&(key, owner)| key < 3 && owner < 3));
        let entries = &entries[..count];
        let damaged: bool = kani::any();
        let one = [Damaged {
            index: 0,
            damage: Damage::Checksum,
        }];
        let damage = if damaged { &one[..] } else { &[][..] };
        let reserved: u8 = kani::any_where(|o: &u8| *o <= 3);
        let reserved = if reserved < 3
        {
            &[reserved][..]
        }
        else
        {
            &[][..]
        };
        let key: u8 = kani::any_where(|k: &u8| *k <= 3);
        let holders = entries.iter().filter(|(k, _)| *k == key).count();
        let expected = match entries.iter().find(|(k, _)| *k == key)
        {
            None if damaged => Err(Refusal::Damaged),
            None => Ok(None),
            Some(&(_, owner)) =>
            {
                let sharing = entries.iter().filter(|(_, o)| *o == owner).count();
                if holders == 1 && sharing == 1 && !reserved.contains(&owner)
                {
                    Ok(Some(owner))
                }
                else
                {
                    Err(Refusal::Conflict)
                }
            }
        };
        let pairs = entries.iter().map(|(k, o)| (k, o));
        assert_eq!(find_by(pairs, reserved, damage, &key), expected);
    }
}
