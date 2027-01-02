// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/disks/src/lib.rs

//! The disks vfsd knows of: the table its role lookups and mount records name a
//! disk in ([`Table`]), and how it is filled from the block layer's records
//! ([`discover`]), apart from the calls that carry the requests.
//!
//! The block layer, blockd, parses partition tables, so vfsd does not trust what
//! it answers (`services/blockd/README.md`). Every reply goes through the reply
//! gate and the record decoders of `ipc::blockd_labels`, one that states what the
//! protocol does not allow fails the whole discovery ([`Fault::Broken`]), and the
//! table takes at most [`MAX_DISKS`] disks, however many blockd names.
//!
//! blockd is restartable and vfsd is not, so the table outlives each blockd: a disk
//! is known by its [`DiskId`], which every instance gives it, and is read once.
//!
//! The crate performs no I/O; vfsd supplies the calls through [`Ask`], so the
//! discovery is host-tested
//! ([coding-standards.md](../../../../docs/coding-standards.md#d-testing-invariants)).

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::vec::Vec;

use ipc::blk_location::SubLocation;
use ipc::blockd_labels::{self, DiskId, DiskRecord, DiskState, PartitionRecord};
use ipc::devmgr_labels::PciLocation;
use ipc::reply::{self, Fault as ReplyFault};
use ipc::{IpcMessage, blockd_errors};

/// The most disks the table holds at once, removed ones apart. A disk past it is
/// left out. It bounds what a blockd that invents disks can make vfsd hold:
/// [`MAX_DISKS`] tables of `blockd_labels::MAX_PARTITIONS` records.
pub const MAX_DISKS: usize = 1024;

/// Where a disk sits: the PCI function its driver is bound to, and its place among
/// the disks that driver serves, when it serves more than one
/// (`shared/storage-statement/README.md` § Format). Two are one place only when they are equal
/// whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place
{
    /// The PCI function.
    pub pci: PciLocation,
    /// The place beneath it; `None` for a disk its driver serves alone.
    pub sub: Option<SubLocation>,
}

impl core::fmt::Display for Place
{
    /// `PCI SSSS:BB:DD.F`, and `/` and the sub-location's text when there is one.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        let PciLocation {
            segment,
            bus,
            device,
            function,
        } = self.pci;
        write!(f, "PCI {segment:04x}:{bus:02x}:{device:02x}.{function}")?;
        match self.sub
        {
            Some(sub) => write!(f, "/{sub}"),
            None => Ok(()),
        }
    }
}

/// One disk the block layer held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disk
{
    /// Which disk it is, to the block layer and, for a driver's, to devmgr.
    pub id: DiskId,
    /// Where it sits; `None` for one at no PCI location.
    pub place: Option<Place>,
    /// Every used partition of its table, as read when the disk was found; none
    /// when the table could not be read, and once the disk is removed, so no role
    /// lookup finds a partition of it.
    pub partitions: Vec<PartitionRecord>,
    /// Whether devmgr withdrew its driver: the disk is gone for the rest of the
    /// boot, and a disk inserted again is another one.
    pub removed: bool,
}

/// Every disk found, in the order found. None is taken out, so the index a mount
/// record or the boot disk names stays one disk for the rest of the boot.
#[derive(Debug, Default)]
pub struct Table
{
    disks: Vec<Disk>,
}

impl Table
{
    /// A table of no disk.
    #[must_use]
    pub const fn new() -> Self
    {
        Self { disks: Vec::new() }
    }

    /// Every disk, a removed one too, in the order of their indices.
    #[must_use]
    pub fn as_slice(&self) -> &[Disk]
    {
        &self.disks
    }

    /// The disk at `index`.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&Disk>
    {
        self.disks.get(index)
    }

    /// The disk at `index`, unless it is removed.
    #[must_use]
    pub fn present(&self, index: usize) -> Option<&Disk>
    {
        self.get(index).filter(|disk| !disk.removed)
    }

    /// Whether a disk `id` was found, removed since or not.
    #[must_use]
    pub fn knows(&self, id: DiskId) -> bool
    {
        self.disks.iter().any(|disk| disk.id == id)
    }

    /// How many more disks the table takes.
    #[must_use]
    pub fn room(&self) -> usize
    {
        let held = self.disks.iter().filter(|disk| !disk.removed).count();
        MAX_DISKS.saturating_sub(held)
    }

    /// Add `found`, which [`discover`] found with this table as it is, and return
    /// the index of the first of them. `None`, with the table unchanged, when it
    /// cannot grow.
    pub fn add(&mut self, mut found: Vec<Disk>) -> Option<usize>
    {
        self.disks.try_reserve(found.len()).ok()?;
        let first = self.disks.len();
        self.disks.append(&mut found);
        Some(first)
    }

    /// Mark the disk at `index` removed, its partitions out of every role lookup.
    /// Returns which disk it is, `None`, changing nothing, when it was removed
    /// already or there is none.
    pub fn remove(&mut self, index: usize) -> Option<DiskId>
    {
        let disk = self.disks.get_mut(index).filter(|disk| !disk.removed)?;
        disk.removed = true;
        disk.partitions = Vec::new();
        Some(disk.id)
    }
}

/// The call that carries a request to the block layer, within the time vfsd gives
/// its answers.
pub trait Ask
{
    /// Send `request` and return the reply, `None` when none came.
    fn ask(&mut self, request: &IpcMessage) -> Option<IpcMessage>;
}

/// Why a discovery failed: the block layer that answered it is of no more use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault
{
    /// A request got no reply.
    Unanswered,
    /// A reply is none the protocol allows, or states what no block layer that
    /// works does.
    Broken,
}

/// What a discovery found.
#[derive(Debug, Default)]
pub struct Found
{
    /// The disks held now that the table does not know.
    pub disks: Vec<Disk>,
    /// Whether a disk that is not read yet may be one the caller waits for.
    pub awaited: bool,
    /// Whether disks were left out, with no room or no memory for them. A later
    /// discovery finds them again.
    pub left_out: bool,
}

/// Have the block layer look for the disks served since it last did, waiting as
/// `which` says (`blockd_labels::SETTLE`), and read the record of each disk it
/// holds that `knows` does not name, at most `room` of them. `awaits` says of the
/// PCI location of a disk not read yet whether the caller waits for it.
///
/// # Errors
/// [`Fault`], with nothing found.
pub fn discover(
    layer: &mut impl Ask,
    which: u64,
    room: usize,
    mut knows: impl FnMut(DiskId) -> bool,
    awaits: impl Fn(Option<&PciLocation>) -> bool,
) -> Result<Found, Fault>
{
    let ([count], []) = take(layer, blockd_labels::SETTLE, &[which])?.map_err(|_| Fault::Broken)?;
    let mut found = Found::default();
    for index in 0..count
    {
        let (words, []) =
            take(layer, blockd_labels::GET_DISK, &[index])?.map_err(|_| Fault::Broken)?;
        let record = DiskRecord::from_words(&words).ok_or(Fault::Broken)?;
        match record.state
        {
            DiskState::Removed =>
            {}
            DiskState::Reading => found.awaited |= awaits(record.location.as_ref()),
            DiskState::Held if knows(record.id) =>
            {}
            DiskState::Held if found.disks.iter().any(|disk| disk.id == record.id) =>
            {
                return Err(Fault::Broken);
            }
            DiskState::Held =>
            {
                if found.disks.len() >= room || found.disks.try_reserve(1).is_err()
                {
                    found.left_out = true;
                    return Ok(found);
                }
                match partitions(layer, index, record.partitions)?
                {
                    Partitions::Read(partitions) => found.disks.push(Disk {
                        id: record.id,
                        place: record.location.map(|pci| Place {
                            pci,
                            sub: record.sub_location,
                        }),
                        partitions,
                        removed: false,
                    }),
                    Partitions::Removed =>
                    {}
                    Partitions::NoMemory => found.left_out = true,
                }
            }
        }
    }
    Ok(found)
}

/// What the read of a disk's partitions came to.
enum Partitions
{
    Read(Vec<PartitionRecord>),
    /// The disk was removed since its record was read.
    Removed,
    NoMemory,
}

/// Read the `count` partitions of the disk at `index`.
fn partitions(layer: &mut impl Ask, index: u64, count: usize) -> Result<Partitions, Fault>
{
    let mut read = Vec::new();
    if read.try_reserve_exact(count).is_err()
    {
        return Ok(Partitions::NoMemory);
    }
    while read.len() < count
    {
        let request = request(blockd_labels::GET_PARTITIONS, &[index, read.len() as u64]);
        let reply = layer.ask(&request).ok_or(Fault::Unanswered)?;
        let page = match reply::take_items(&reply, &blockd_labels::REFUSALS)
        {
            Ok(page) => page,
            Err(ReplyFault::Refused(blockd_errors::NOT_HELD)) => return Ok(Partitions::Removed),
            Err(_) => return Err(Fault::Broken),
        };
        // A page of none would ask for the same one for ever, and one past the
        // count is a table that changed, which no held disk's does.
        if page.is_empty() || page.len() > count.saturating_sub(read.len())
        {
            return Err(Fault::Broken);
        }
        for words in page
        {
            read.push(PartitionRecord::from_words(words).ok_or(Fault::Broken)?);
        }
    }
    Ok(Partitions::Read(read))
}

/// What a reply gave: its data words and capabilities, or what was wrong with it.
type Taken<const WORDS: usize, const CAPS: usize> = Result<([u64; WORDS], [u64; CAPS]), ReplyFault>;

/// Send the request `label` with `words`, and take its reply's `WORDS` data words
/// and `CAPS` capabilities.
fn take<const WORDS: usize, const CAPS: usize>(
    layer: &mut impl Ask,
    label: u64,
    words: &[u64],
) -> Result<Taken<WORDS, CAPS>, Fault>
{
    let reply = layer.ask(&request(label, words)).ok_or(Fault::Unanswered)?;
    Ok(reply::take(&reply, &blockd_labels::REFUSALS))
}

fn request(label: u64, words: &[u64]) -> IpcMessage
{
    IpcMessage::builder(label).words(0, words).build()
}

#[cfg(test)]
mod tests
{
    use super::*;

    const AT: PciLocation = PciLocation {
        segment: 0,
        bus: 0,
        device: 3,
        function: 0,
    };

    /// A block layer of the records it is made with, each with its partitions, that
    /// answers in the protocol's shape.
    struct Layer
    {
        disks: Vec<(DiskRecord, Vec<PartitionRecord>)>,
        /// What it answers in place of the reply to a request of this label.
        lie: Option<(u64, IpcMessage)>,
        /// The requests it was asked.
        asked: Vec<u64>,
        /// The requests it answers before it falls silent.
        answers: usize,
    }

    impl Layer
    {
        fn new(disks: Vec<(DiskRecord, Vec<PartitionRecord>)>) -> Self
        {
            Self {
                disks,
                lie: None,
                asked: Vec::new(),
                answers: usize::MAX,
            }
        }
    }

    impl Ask for Layer
    {
        fn ask(&mut self, request: &IpcMessage) -> Option<IpcMessage>
        {
            self.asked.push(request.label);
            if self.asked.len() > self.answers
            {
                return None;
            }
            if let Some((label, lie)) = &self.lie
                && *label == request.label
            {
                return Some(*lie);
            }
            let at = |word: usize| usize::try_from(request.word(word)).unwrap();
            Some(match request.label
            {
                blockd_labels::SETTLE => super::request(0, &[self.disks.len() as u64]),
                blockd_labels::GET_DISK => super::request(0, &self.disks[at(0)].0.to_words()),
                blockd_labels::GET_PARTITIONS =>
                {
                    let (record, partitions) = &self.disks[at(0)];
                    if record.state != DiskState::Held
                    {
                        return Some(IpcMessage::new(blockd_errors::NOT_HELD));
                    }
                    let page = partitions[at(1)..]
                        .iter()
                        .take(blockd_labels::PARTITIONS_PER_REPLY);
                    let mut words = vec![page.len() as u64];
                    words.extend(page.flat_map(PartitionRecord::to_words));
                    super::request(0, &words)
                }
                other => panic!("label {other}"),
            })
        }
    }

    fn partition(number: u32) -> PartitionRecord
    {
        PartitionRecord {
            type_guid: [1; 16],
            unique_guid: [2; 16],
            first_lba: u64::from(number) * 100,
            length_lba: 100,
            attributes: 0,
            number,
        }
    }

    fn disk(
        source: u64,
        number: u64,
        state: DiskState,
        count: u32,
    ) -> (DiskRecord, Vec<PartitionRecord>)
    {
        let partitions: Vec<_> = (1..=count).map(partition).collect();
        let record = DiskRecord {
            id: DiskId { source, number },
            state,
            location: Some(AT),
            sub_location: (number != 0).then_some(SubLocation::Namespace(7)),
            partitions: partitions.len(),
        };
        (record, partitions)
    }

    fn run(layer: &mut Layer, table: &Table) -> Result<Found, Fault>
    {
        discover(
            layer,
            blockd_labels::SETTLE_NEW,
            table.room(),
            |id| table.knows(id),
            |at| at == Some(&AT),
        )
    }

    // Defect caught: a disk read again by each discovery or each blockd, whose
    // second entry would take the role of the first, or a table of more partitions
    // than one reply carries read short.
    #[test]
    fn a_held_disk_is_read_whole_and_once()
    {
        let mut layer = Layer::new(vec![
            disk(0, 0, DiskState::Held, 20),
            disk(0, 1, DiskState::Held, 0),
        ]);
        let mut table = Table::new();
        let found = run(&mut layer, &table).unwrap();
        assert!(!found.awaited && !found.left_out);
        assert_eq!(found.disks.len(), 2);
        assert_eq!(found.disks[0].partitions, layer.disks[0].1);
        assert_eq!(found.disks[0].place, Some(Place { pci: AT, sub: None }));
        assert_eq!(
            found.disks[1].place,
            Some(Place {
                pci: AT,
                sub: Some(SubLocation::Namespace(7))
            })
        );
        assert_eq!(table.add(found.disks), Some(0));

        layer.disks.push(disk(4, 0, DiskState::Held, 1));
        let found = run(&mut layer, &table).unwrap();
        assert_eq!(found.disks.len(), 1);
        assert_eq!(table.add(found.disks), Some(2));
        assert_eq!(table.get(2).unwrap().id.source, 4);
    }

    // Defect caught: a disk not read yet taken for one with no partition, which the
    // boot disk would then be for the whole boot, or a removed disk found again.
    #[test]
    fn only_held_disks_are_found()
    {
        let mut layer = Layer::new(vec![
            disk(0, 0, DiskState::Reading, 0),
            disk(1, 0, DiskState::Removed, 0),
        ]);
        let found = run(&mut layer, &Table::new()).unwrap();
        assert!(found.awaited);
        assert_eq!(found.disks, []);
        layer.disks[0].0.location = None;
        assert!(!run(&mut layer, &Table::new()).unwrap().awaited);
    }

    // Defect caught: a disk removed between its record and its partitions taken for
    // a block layer that broke its protocol, which would end it.
    #[test]
    fn a_disk_removed_while_it_is_read_is_passed()
    {
        let mut layer = Layer::new(vec![disk(0, 0, DiskState::Held, 3)]);
        layer.lie = Some((
            blockd_labels::GET_PARTITIONS,
            IpcMessage::new(blockd_errors::NOT_HELD),
        ));
        let found = run(&mut layer, &Table::new()).unwrap();
        assert!(found.disks.is_empty() && !found.left_out);
    }

    // Defect caught: an answer that does not hold together used, or a page of no
    // partition asked for without end.
    #[test]
    fn a_broken_block_layer_fails_the_discovery()
    {
        let held = || disk(0, 0, DiskState::Held, 3);
        let mut eight = vec![4u64];
        eight.extend((1..=4).flat_map(|number| partition(number).to_words()));
        let mut unused = partition(1).to_words();
        unused[0] = 0;
        unused[1] = 0;
        let mut entry = vec![1u64];
        entry.extend(unused);
        for (label, lie) in [
            (blockd_labels::SETTLE, request(0, &[])),
            (blockd_labels::SETTLE, IpcMessage::new(blockd_errors::BUSY)),
            (
                blockd_labels::GET_DISK,
                IpcMessage::new(blockd_errors::NO_DISK),
            ),
            (
                blockd_labels::GET_DISK,
                request(0, &[9; blockd_labels::DISK_WORDS]),
            ),
            (blockd_labels::GET_PARTITIONS, request(0, &[0])),
            (blockd_labels::GET_PARTITIONS, request(0, &eight)),
            (blockd_labels::GET_PARTITIONS, request(0, &entry)),
            (
                blockd_labels::GET_PARTITIONS,
                IpcMessage::new(blockd_errors::NO_DISK),
            ),
        ]
        {
            let mut layer = Layer::new(vec![held()]);
            layer.lie = Some((label, lie));
            assert_eq!(
                run(&mut layer, &Table::new()).unwrap_err(),
                Fault::Broken,
                "label {label}"
            );
        }
        // One disk at two records.
        let mut layer = Layer::new(vec![held(), held()]);
        assert_eq!(run(&mut layer, &Table::new()).unwrap_err(), Fault::Broken);
        for answers in 0..3
        {
            let mut layer = Layer::new(vec![held()]);
            layer.answers = answers;
            assert_eq!(
                run(&mut layer, &Table::new()).unwrap_err(),
                Fault::Unanswered
            );
        }
    }

    // Defect caught: a block layer that names disks without end filling vfsd's
    // memory, or a removed disk taking the room of a present one.
    #[test]
    fn the_table_takes_a_bounded_number_of_disks()
    {
        let many = (0..=MAX_DISKS as u64)
            .map(|source| disk(source, 0, DiskState::Held, 0))
            .collect();
        let mut layer = Layer::new(many);
        let mut table = Table::new();
        let found = run(&mut layer, &table).unwrap();
        assert_eq!(found.disks.len(), MAX_DISKS);
        assert!(found.left_out);
        table.add(found.disks);
        assert_eq!(table.room(), 0);

        assert_eq!(
            table.remove(5),
            Some(DiskId {
                source: 5,
                number: 0
            })
        );
        assert_eq!(table.room(), 1);
        let found = run(&mut layer, &table).unwrap();
        assert_eq!(found.disks.len(), 1);
        assert_eq!(found.disks[0].id.source, MAX_DISKS as u64);
    }

    // Defect caught: a removed disk that keeps its partitions, so a role is taken
    // from it, or its index moving another disk's.
    #[test]
    fn a_removed_disk_keeps_its_index_and_no_partition()
    {
        let mut layer = Layer::new(vec![
            disk(0, 0, DiskState::Held, 2),
            disk(1, 0, DiskState::Held, 2),
        ]);
        let mut table = Table::new();
        let found = run(&mut layer, &table).unwrap();
        table.add(found.disks);
        assert!(table.remove(0).is_some());
        assert_eq!(table.remove(0), None);
        assert_eq!(table.remove(2), None);
        assert_eq!(table.get(0).unwrap().partitions, []);
        assert!(table.present(0).is_none());
        assert_eq!(table.present(1).unwrap().id.source, 1);
        assert!(table.knows(DiskId {
            source: 0,
            number: 0
        }));
        // The block layer of a later instance still names it: it stays removed.
        assert_eq!(run(&mut layer, &table).unwrap().disks, []);
    }

    // Defect caught: a log line that names a disk's place short of what tells it
    // from its neighbour.
    #[test]
    fn a_place_is_written_whole()
    {
        let mut place = Place { pci: AT, sub: None };
        assert_eq!(place.to_string(), "PCI 0000:00:03.0");
        place.sub = Some(SubLocation::Scsi { target: 2, lun: 1 });
        assert_eq!(place.to_string(), "PCI 0000:00:03.0/scsi:2:1");
    }
}
