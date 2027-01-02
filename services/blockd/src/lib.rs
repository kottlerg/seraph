// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/blockd/src/lib.rs

//! What blockd knows of the disks: the block servers found, the disks of each,
//! how each disk stands and the partitions of its table ([`Registry`]), and how
//! long a settle waits for the disks not read yet ([`Settle`]). The binary holds
//! the IPC, the threads and the lock around it.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::vec::Vec;
use core::time::Duration;

use ipc::blk_location::SubLocation;
use ipc::blockd_errors;
use ipc::blockd_labels::{
    DiskId, DiskRecord, DiskState, PRESENTER, PartitionRecord, SETTLE_ALL, SETTLE_BOUND_MS,
    SETTLE_NEW,
};
use ipc::devmgr_labels::PciLocation;

/// How long a reader waits for one disk's block server to serve reads before it
/// goes on to its next disk. A tuning value that bounds no capacity: far above
/// what devmgr takes to map a page for the device when its IOMMU driver answers.
pub const READ_WAIT: Duration = Duration::from_secs(5);

/// How long after its server's last step a settle still waits for a disk that
/// server's reader works on: past [`READ_WAIT`], after which the reader has given
/// the disk up, so what is left is a server that does not answer.
const STEP_WAIT: Duration = Duration::from_secs(6);

/// The longest a settle takes (`blockd_labels::SETTLE_BOUND_MS`).
pub const SETTLE_BOUND: Duration = Duration::from_millis(SETTLE_BOUND_MS as u64);

/// Which disks a settle waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settle
{
    /// The disks whose server's reader made a step in the last few seconds
    /// (`blockd_labels::SETTLE_NEW`).
    New,
    /// Every disk not read yet (`blockd_labels::SETTLE_ALL`).
    All,
}

impl Settle
{
    /// The settle `data[0]` of a `SETTLE` names.
    #[must_use]
    pub const fn from_word(word: u64) -> Option<Self>
    {
        match word
        {
            SETTLE_NEW => Some(Self::New),
            SETTLE_ALL => Some(Self::All),
            _ => None,
        }
    }
}

/// Why a server's disks were not recorded. The capabilities handed in are dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddError
{
    /// The server is recorded already.
    Known,
    /// The heap cannot hold the records.
    OutOfMemory,
}

/// How one disk stands.
enum Held
{
    /// Its table is not read. `step` is when its server's reader last made a
    /// step; `None` once the reader gave the disk up for now.
    Reading
    {
        step: Option<Duration>
    },
    /// Its table is read.
    Read(Vec<PartitionRecord>),
    /// Its server is gone.
    Removed,
}

/// One disk of a block server. `C` owns a whole-disk cap on it.
struct Disk<C>
{
    id: DiskId,
    location: Option<PciLocation>,
    sub_location: Option<SubLocation>,
    /// The disk's whole-disk cap, until the disk is removed.
    cap: Option<C>,
    held: Held,
}

/// Every disk found, in the order found. None is ever taken away, so an index
/// names one disk for the life of the registry. Times are durations since one
/// start the caller chose.
pub struct Registry<C>
{
    disks: Vec<Disk<C>>,
}

impl<C> Default for Registry<C>
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl<C> Registry<C>
{
    /// A registry with no disk.
    #[must_use]
    pub const fn new() -> Self
    {
        Self { disks: Vec::new() }
    }

    /// The count of disk records.
    #[must_use]
    pub const fn len(&self) -> usize
    {
        self.disks.len()
    }

    /// Whether no disk was found.
    #[must_use]
    pub const fn is_empty(&self) -> bool
    {
        self.disks.is_empty()
    }

    /// Record the block server `source`, reached by `cap`, the whole-disk cap of
    /// its first disk, whose device sits at `location`. Its other disks are
    /// unknown until [`Self::list`], and the first is not read before it.
    ///
    /// # Errors
    /// [`AddError`], with nothing recorded.
    pub fn add(
        &mut self,
        source: u64,
        location: Option<PciLocation>,
        cap: C,
        now: Duration,
    ) -> Result<(), AddError>
    {
        if self.disks.iter().any(|disk| disk.id.source == source)
        {
            return Err(AddError::Known);
        }
        self.disks
            .try_reserve(1)
            .map_err(|_| AddError::OutOfMemory)?;
        self.disks.push(Disk {
            id: DiskId { source, number: 0 },
            location,
            sub_location: None,
            cap: Some(cap),
            held: Held::Reading { step: Some(now) },
        });
        Ok(())
    }

    /// Take back the record [`Self::add`] made last, of a server whose reader
    /// could not be started. The caller kept the registry locked since, so no one
    /// saw the record.
    pub fn undo_add(&mut self, source: u64)
    {
        if self
            .disks
            .last()
            .is_some_and(|disk| disk.id == DiskId { source, number: 0 })
        {
            self.disks.pop();
        }
    }

    /// Record where `source`'s first disk sits beneath its controller and
    /// `further`, its other disks, numbered from 1, each with its place and its
    /// whole-disk cap. All are seen at once: no settle counts some of a server's
    /// disks as read while others are unknown.
    ///
    /// `false`, changing nothing, when the server is removed meanwhile or was
    /// never added.
    ///
    /// # Errors
    /// [`AddError::OutOfMemory`], changing nothing; `further` keeps its items.
    pub fn list(
        &mut self,
        source: u64,
        sub_location: Option<SubLocation>,
        further: &mut Vec<(Option<SubLocation>, C)>,
        now: Duration,
    ) -> Result<bool, AddError>
    {
        self.disks
            .try_reserve(further.len())
            .map_err(|_| AddError::OutOfMemory)?;
        let first = self
            .disks
            .iter_mut()
            .find(|disk| disk.id == DiskId { source, number: 0 })
            .filter(|disk| !matches!(disk.held, Held::Removed));
        let Some(first) = first
        else
        {
            return Ok(false);
        };
        first.sub_location = sub_location;
        let location = first.location;
        for (number, (sub_location, cap)) in (1..).zip(further.drain(..))
        {
            self.disks.push(Disk {
                id: DiskId { source, number },
                location,
                sub_location,
                cap: Some(cap),
                held: Held::Reading { step: Some(now) },
            });
        }
        self.step(source, now);
        Ok(true)
    }

    /// Hold the disk `id` with `partitions`, its table's, none for a table that
    /// could not be read. A disk removed meanwhile stays removed.
    pub fn hold(&mut self, id: DiskId, partitions: Vec<PartitionRecord>, now: Duration)
    {
        if let Some(disk) = self.reading(id)
        {
            disk.held = Held::Read(partitions);
        }
        self.step(id.source, now);
    }

    /// Give the disk `id` up for now: its server serves no read yet, and its
    /// reader goes on to the server's next disk.
    pub fn give_up(&mut self, id: DiskId, now: Duration)
    {
        if let Some(disk) = self.reading(id)
        {
            disk.held = Held::Reading { step: None };
        }
        self.step(id.source, now);
    }

    /// Mark every disk of `source` removed and drop its capabilities; `false`
    /// when none of them was left.
    pub fn remove(&mut self, source: u64) -> bool
    {
        let mut removed = false;
        for disk in self
            .disks
            .iter_mut()
            .filter(|disk| disk.id.source == source)
        {
            removed |= !matches!(disk.held, Held::Removed);
            disk.held = Held::Removed;
            disk.cap = None;
        }
        removed
    }

    /// The first ordinal from `from` on that a driver of the `block` class with a
    /// disk not removed has, to ask devmgr whether it still serves it.
    #[must_use]
    pub fn driver_from(&self, from: u64) -> Option<u64>
    {
        self.disks
            .iter()
            .filter(|disk| !matches!(disk.held, Held::Removed))
            .map(|disk| disk.id.source)
            .filter(|&source| source & PRESENTER == 0 && source >= from)
            .min()
    }

    /// The record of the disk at `index`; `None` past the last.
    #[must_use]
    pub fn record(&self, index: u64) -> Option<DiskRecord>
    {
        let disk = self.at(index)?;
        let (state, partitions) = match &disk.held
        {
            Held::Reading { .. } => (DiskState::Reading, 0),
            Held::Read(partitions) => (DiskState::Held, partitions.len()),
            Held::Removed => (DiskState::Removed, 0),
        };
        Some(DiskRecord {
            id: disk.id,
            state,
            location: disk.location,
            sub_location: disk.sub_location,
            partitions,
        })
    }

    /// The partitions of the held disk at `index`, from number `first`, counted
    /// from 0 in the table's order; none past the last.
    ///
    /// # Errors
    /// The `blockd_errors` code that says why there are none.
    pub fn partitions(&self, index: u64, first: u64) -> Result<&[PartitionRecord], u64>
    {
        match &self.at(index).ok_or(blockd_errors::NO_DISK)?.held
        {
            Held::Read(partitions) => Ok(usize::try_from(first)
                .ok()
                .and_then(|first| partitions.get(first..))
                .unwrap_or_default()),
            Held::Reading { .. } | Held::Removed => Err(blockd_errors::NOT_HELD),
        }
    }

    /// Until when a settle that began at `start` and waits for `which` goes on, at
    /// `now`: `None` once it is over.
    #[must_use]
    pub fn waits_until(&self, which: Settle, start: Duration, now: Duration) -> Option<Duration>
    {
        let bound = start.saturating_add(SETTLE_BOUND);
        self.disks
            .iter()
            .filter_map(|disk| match (&disk.held, which)
            {
                (Held::Read(_) | Held::Removed, _)
                | (Held::Reading { step: None }, Settle::New) => None,
                (Held::Reading { step: Some(step) }, Settle::New) =>
                {
                    Some(step.saturating_add(STEP_WAIT))
                }
                (Held::Reading { step: Some(_) }, Settle::All) => Some(bound),
                (Held::Reading { step: None }, Settle::All) =>
                {
                    Some(start.saturating_add(READ_WAIT))
                }
            })
            .max()
            .map(|until| until.min(bound))
            .filter(|&until| until > now)
    }

    /// `source`'s reader made a step, so each of its disks it has not given up has
    /// its time again.
    fn step(&mut self, source: u64, now: Duration)
    {
        for disk in self
            .disks
            .iter_mut()
            .filter(|disk| disk.id.source == source)
        {
            if let Held::Reading { step: Some(step) } = &mut disk.held
            {
                *step = now;
            }
        }
    }

    /// The disk `id`, when it is not read yet.
    fn reading(&mut self, id: DiskId) -> Option<&mut Disk<C>>
    {
        self.disks
            .iter_mut()
            .find(|disk| disk.id == id)
            .filter(|disk| matches!(disk.held, Held::Reading { .. }))
    }

    fn at(&self, index: u64) -> Option<&Disk<C>>
    {
        self.disks.get(usize::try_from(index).ok()?)
    }
}

impl<C: Clone> Registry<C>
{
    /// The whole-disk cap to ask for a grant of the `length` blocks from `first` of
    /// the disk `id`, which must be a partition of its table, whole.
    ///
    /// # Errors
    /// The `blockd_errors` code that refuses the grant.
    pub fn grant(&self, id: DiskId, first: u64, length: u64) -> Result<C, u64>
    {
        let disk = self
            .disks
            .iter()
            .find(|disk| disk.id == id)
            .ok_or(blockd_errors::NO_DISK)?;
        match (&disk.held, &disk.cap)
        {
            (Held::Read(partitions), Some(cap)) => partitions
                .iter()
                .any(|entry| entry.first_lba == first && entry.length_lba == length)
                .then(|| cap.clone())
                .ok_or(blockd_errors::NO_PARTITION),
            _ => Err(blockd_errors::NOT_HELD),
        }
    }
}

#[cfg(test)]
mod tests
{
    use std::rc::Rc;

    use super::*;

    const DRIVER: u64 = 4;
    const SERVED_ALONE: u64 = 5;

    fn at(secs: u64) -> Duration
    {
        Duration::from_secs(secs)
    }

    fn id(source: u64, number: u64) -> DiskId
    {
        DiskId { source, number }
    }

    fn partition(first_lba: u64, length_lba: u64) -> PartitionRecord
    {
        PartitionRecord {
            type_guid: [1; 16],
            unique_guid: [2; 16],
            first_lba,
            length_lba,
            attributes: 0,
            number: 1,
        }
    }

    /// [`DRIVER`] with its three disks listed at 1 s, none read.
    fn three_disks(cap: &Rc<()>) -> Registry<Rc<()>>
    {
        let mut disks = Registry::new();
        disks.add(DRIVER, None, cap.clone(), at(0)).unwrap();
        let mut further = vec![
            (Some(SubLocation::Namespace(2)), cap.clone()),
            (Some(SubLocation::Namespace(3)), cap.clone()),
        ];
        let listed = disks.list(DRIVER, Some(SubLocation::Namespace(1)), &mut further, at(1));
        assert_eq!(listed, Ok(true));
        disks
    }

    // Defect caught: a driver's second disk recorded under another identity or
    // place than the driver gave, so vfsd matches the statement with the wrong disk.
    #[test]
    fn a_drivers_disks_each_have_their_number_and_place()
    {
        let location = Some(PciLocation {
            segment: 0,
            bus: 1,
            device: 2,
            function: 3,
        });
        let mut disks = Registry::new();
        disks.add(DRIVER, location, 'a', at(0)).unwrap();
        disks.add(SERVED_ALONE, None, 'z', at(0)).unwrap();
        let mut further = vec![(Some(SubLocation::Namespace(7)), 'b')];
        disks
            .list(DRIVER, Some(SubLocation::Namespace(6)), &mut further, at(0))
            .unwrap();
        let of = |index| {
            let record = disks.record(index).unwrap();
            (record.id, record.location, record.sub_location)
        };
        assert_eq!(disks.len(), 3);
        assert_eq!(
            of(0),
            (id(DRIVER, 0), location, Some(SubLocation::Namespace(6)))
        );
        assert_eq!(of(1), (id(SERVED_ALONE, 0), None, None));
        assert_eq!(
            of(2),
            (id(DRIVER, 1), location, Some(SubLocation::Namespace(7)))
        );
        assert_eq!(disks.record(3), None);
    }

    // Defect caught: a grant over a range the table does not state, or of a disk
    // whose table is unread or gone.
    #[test]
    fn a_grant_is_given_for_a_whole_partition_of_a_held_disk_alone()
    {
        let mut disks = Registry::new();
        disks.add(DRIVER, None, 'a', at(0)).unwrap();
        disks
            .list(DRIVER, None, &mut vec![(None, 'b')], at(0))
            .unwrap();
        let (one, two) = (id(DRIVER, 0), id(DRIVER, 1));
        assert_eq!(disks.grant(one, 8, 16), Err(blockd_errors::NOT_HELD));
        disks.hold(one, vec![partition(8, 16)], at(1));
        disks.hold(two, vec![partition(8, 16), partition(24, 8)], at(1));
        assert_eq!(disks.grant(one, 8, 16), Ok('a'));
        assert_eq!(disks.grant(two, 24, 8), Ok('b'));
        for (disk, first, length) in [(one, 24, 8), (one, 8, 15), (one, 9, 15), (two, 8, 24)]
        {
            assert_eq!(
                disks.grant(disk, first, length),
                Err(blockd_errors::NO_PARTITION)
            );
        }
        assert_eq!(
            disks.grant(id(DRIVER, 2), 8, 16),
            Err(blockd_errors::NO_DISK)
        );
        assert_eq!(
            disks.grant(id(DRIVER | PRESENTER, 0), 8, 16),
            Err(blockd_errors::NO_DISK)
        );
        assert!(disks.remove(DRIVER));
        assert_eq!(disks.grant(one, 8, 16), Err(blockd_errors::NOT_HELD));
    }

    // Defect caught: a removed disk found by a role lookup again because its reader
    // finished late, a cap on it kept, or an index that moved to another disk.
    #[test]
    fn a_removed_servers_disks_stay_removed_and_keep_their_index()
    {
        let cap = Rc::new(());
        let mut disks = three_disks(&cap);
        disks.add(SERVED_ALONE, None, cap.clone(), at(1)).unwrap();
        disks.hold(id(DRIVER, 0), vec![partition(1, 1)], at(2));
        assert_eq!(Rc::strong_count(&cap), 5);
        assert!(disks.remove(DRIVER));
        assert!(!disks.remove(DRIVER));
        assert_eq!(Rc::strong_count(&cap), 2);
        disks.hold(id(DRIVER, 1), vec![partition(1, 1)], at(3));
        disks.give_up(id(DRIVER, 2), at(3));
        for index in 0..3
        {
            let record = disks.record(index).unwrap();
            assert_eq!(
                (record.id, record.state, record.partitions),
                (id(DRIVER, index), DiskState::Removed, 0)
            );
            assert_eq!(disks.partitions(index, 0), Err(blockd_errors::NOT_HELD));
        }
        assert_eq!(disks.record(3).unwrap().id, id(SERVED_ALONE, 0));
        assert_eq!(disks.add(DRIVER, None, cap, at(4)), Err(AddError::Known));
    }

    // Defect caught: a server withdrawn while its disks were listed coming back
    // with disks that no one removes again.
    #[test]
    fn a_removed_server_lists_no_disk()
    {
        let mut disks = Registry::new();
        disks.add(DRIVER, None, 'a', at(0)).unwrap();
        disks.remove(DRIVER);
        assert_eq!(
            disks.list(DRIVER, None, &mut vec![(None, 'b')], at(1)),
            Ok(false)
        );
        assert_eq!(disks.len(), 1);
        assert_eq!(disks.record(0).unwrap().state, DiskState::Removed);
    }

    // Defect caught: a reply that skips or repeats a partition at a page boundary,
    // or a first past the table that ends the thread.
    #[test]
    fn partitions_are_read_from_any_first()
    {
        let mut disks = Registry::new();
        disks.add(DRIVER, None, 'a', at(0)).unwrap();
        assert_eq!(disks.partitions(0, 0), Err(blockd_errors::NOT_HELD));
        assert_eq!(disks.partitions(1, 0), Err(blockd_errors::NO_DISK));
        let table = vec![partition(1, 1), partition(2, 1), partition(3, 1)];
        disks.hold(id(DRIVER, 0), table.clone(), at(1));
        assert_eq!(disks.record(0).unwrap().partitions, 3);
        assert_eq!(disks.partitions(0, 0), Ok(table.as_slice()));
        assert_eq!(disks.partitions(0, 2), Ok(&table[2..]));
        for past in [3, 4, u64::MAX]
        {
            assert_eq!(disks.partitions(0, past), Ok(&[][..]));
        }
    }

    // Defect caught: a lookup that does not wait for a disk inserted just before,
    // or one that waits again and again for a disk whose server hangs.
    #[test]
    fn a_lookup_waits_for_a_disk_while_its_reader_makes_steps()
    {
        let mut disks = three_disks(&Rc::new(()));
        let until =
            |disks: &Registry<_>, start, now| disks.waits_until(Settle::New, at(start), at(now));
        assert_eq!(until(&disks, 1, 1), Some(at(7)));
        disks.hold(id(DRIVER, 0), Vec::new(), at(5));
        assert_eq!(until(&disks, 1, 5), Some(at(11)));
        // The server hangs at its second disk.
        assert_eq!(until(&disks, 1, 11), None);
        assert_eq!(until(&disks, 20, 20), None);
        // It answers again.
        disks.give_up(id(DRIVER, 1), at(21));
        assert_eq!(until(&disks, 20, 21), Some(at(27)));
        disks.hold(id(DRIVER, 2), Vec::new(), at(22));
        assert_eq!(
            until(&disks, 20, 22),
            None,
            "the disk given up is not waited for"
        );
        disks.hold(id(DRIVER, 1), Vec::new(), at(23));
        assert_eq!(disks.record(1).unwrap().state, DiskState::Held);
    }

    // Defect caught: a startup that gives up a slow boot disk early, or a settle
    // that outlasts the bound its caller waits.
    #[test]
    fn a_startup_waits_for_every_disk_within_the_bound()
    {
        let mut disks = three_disks(&Rc::new(()));
        let until =
            |disks: &Registry<_>, start, now| disks.waits_until(Settle::All, at(start), at(now));
        let end = at(1) + SETTLE_BOUND;
        assert_eq!(until(&disks, 1, 20), Some(end));
        assert_eq!(disks.waits_until(Settle::All, at(1), end), None);
        disks.hold(id(DRIVER, 0), Vec::new(), at(2));
        disks.give_up(id(DRIVER, 1), at(3));
        disks.hold(id(DRIVER, 2), Vec::new(), at(4));
        // A disk given up is looked for again.
        assert_eq!(until(&disks, 10, 10), Some(at(10) + READ_WAIT));
        assert_eq!(until(&disks, 10, 15), None);
        // A lookup's wait ends at its own bound though the reader goes on.
        let mut busy = Registry::new();
        busy.add(DRIVER, None, 'a', at(40)).unwrap();
        assert_eq!(
            busy.waits_until(Settle::New, at(12), at(41)),
            Some(at(12) + SETTLE_BOUND)
        );
    }

    // Defect caught: a withdrawn disk that no probe finds, or a presenter's
    // identity sent to devmgr as an ordinal.
    #[test]
    fn each_driver_with_a_disk_is_probed_once()
    {
        let cap = Rc::new(());
        let mut disks = three_disks(&cap);
        disks.add(PRESENTER | 9, None, cap.clone(), at(0)).unwrap();
        disks.add(9, None, cap.clone(), at(0)).unwrap();
        assert_eq!(disks.driver_from(0), Some(DRIVER));
        assert_eq!(disks.driver_from(DRIVER + 1), Some(9));
        assert_eq!(disks.driver_from(10), None);
        disks.remove(DRIVER);
        assert_eq!(disks.driver_from(0), Some(9));
    }

    // Defect caught: a record left behind by a server whose reader never started,
    // which every settle would then wait for.
    #[test]
    fn an_undone_add_leaves_no_record()
    {
        let mut disks = Registry::new();
        disks.add(DRIVER, None, 'a', at(0)).unwrap();
        disks.add(SERVED_ALONE, None, 'b', at(0)).unwrap();
        disks.undo_add(SERVED_ALONE);
        assert_eq!(disks.len(), 1);
        disks.undo_add(SERVED_ALONE);
        assert_eq!(disks.record(0).unwrap().id.source, DRIVER);
        assert_eq!(disks.add(SERVED_ALONE, None, 'b', at(1)), Ok(()));
    }

    // Defect caught: a settle word blockd does not know served as one it does.
    #[test]
    fn a_settle_word_names_one_settle()
    {
        assert_eq!(Settle::from_word(SETTLE_NEW), Some(Settle::New));
        assert_eq!(Settle::from_word(SETTLE_ALL), Some(Settle::All));
        assert_eq!(Settle::from_word(0), None);
        assert_eq!(Settle::from_word(3), None);
    }
}
