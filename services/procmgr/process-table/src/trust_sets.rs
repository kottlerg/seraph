// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/trust_sets.rs

//! The records behind a machine statement's verified-index handles, the
//! anchor sets of process trees and their tree creators
//! (`services/procmgr/docs/ipc-interface.md` § Verified-index handle,
//! § Tree creator; docs/signing.md § Anchor Sets).
//!
//! A verified-index handle (`procmgr_labels::OPEN_INDEX`) names an
//! [`IndexRecord`]: the statement's directory, the verified index's run on
//! its opener's account, the pins and counts the handle applies to every
//! read. A process holds at most `procmgr_labels::INDEX_HANDLES_PER_PROCESS`;
//! its handles close at its end.
//!
//! An anchor set (`procmgr_labels::TRUST_EXTEND`) is a [`SetRecord`]: the run
//! of frames charged to a session's budget node that holds its roots, and the
//! count of its holders, each tree creator and each process recorded with it.
//! A process holds its set from its create's reservation to its end, and its
//! children take the same set, so no process changes its set. The last
//! holder's release frees the set: its run goes on the list procmgr returns
//! to memmgr off the table lock ([`TrustSets::take_freed`]).
//!
//! A tree creator is a [`CreatorRecord`]: the set it binds and the process
//! that holds the session creator it was minted on, under whose identity its
//! creates are made. It ends at [`TrustSets::release_creator`] or at that
//! process's end.
//!
//! An id is a record's slot in its table and the slot's generation, so an id
//! of an ended record names nothing, never a later record in its slot.

use alloc::vec::Vec;

use ipc::badge::Rights;
use ipc::procmgr_labels::{INDEX_ADMIT_MAX, INDEX_HANDLES_PER_PROCESS};

/// Bits of an id holding the slot: the rest of a badge's 48 identity bits
/// hold the slot's generation.
const SLOT_BITS: u32 = 16;

/// The most records one table holds: the slots an id names.
pub const SLOTS_MAX: usize = 1 << SLOT_BITS;

/// The directory a machine's provisioning statement is installed at: a
/// member's install path, under which it is verified, is this and its name
/// (docs/signing.md § Scopes).
pub const STATEMENT_DIR: &[u8] = b"/data/machine/config/";

/// The longest install path of a statement's member: [`STATEMENT_DIR`] and
/// a name of `procmgr_labels::READ_MEMBER_NAME_MAX` bytes.
pub const STATEMENT_PATH_MAX: usize =
    STATEMENT_DIR.len() + ipc::procmgr_labels::READ_MEMBER_NAME_MAX;

/// The prefix of the names of the machine trust directory's files.
pub const MACHINE_TRUST_PREFIX: &[u8] = b"trust/";

/// The install path of the statement's member `name` (or of its index,
/// `objsig::INDEX_NAME`), written into `out`; `None` for a name longer
/// than `procmgr_labels::READ_MEMBER_NAME_MAX`.
#[must_use]
pub fn install_path<'b>(name: &[u8], out: &'b mut [u8; STATEMENT_PATH_MAX]) -> Option<&'b [u8]>
{
    let len = STATEMENT_DIR.len().checked_add(name.len())?;
    let path = out.get_mut(..len)?;
    let (dir, rest) = path.split_at_mut(STATEMENT_DIR.len());
    dir.copy_from_slice(STATEMENT_DIR);
    rest.copy_from_slice(name);
    Some(path)
}

/// Where a statement's member `name` lies against the machine trust
/// directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustPlace
{
    /// Outside `trust/`.
    Outside,
    /// A file of `trust/` itself, `trust/<component>`: a trust file.
    File,
    /// Under a subdirectory of `trust/`, which no trust file is.
    Deeper,
}

/// Where `name` lies against the machine trust directory.
#[must_use]
pub fn trust_place(name: &[u8]) -> TrustPlace
{
    match name.strip_prefix(MACHINE_TRUST_PREFIX)
    {
        None => TrustPlace::Outside,
        Some(rest) if rest.contains(&b'/') => TrustPlace::Deeper,
        Some(_) => TrustPlace::File,
    }
}

/// The mask of an id's generation bits once shifted down.
const GENERATION_MASK: u64 = (1 << (ipc::badge::IDENTITY_BITS - SLOT_BITS)) - 1;

/// A run of frames procmgr keeps mapped in its own address space, at
/// `pages` pages from `va`, whose first `len` bytes hold a record's
/// bytes; `cap` is procmgr's Memory cap on it and `region` its region id on
/// the account it was granted on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeldRun
{
    /// The run's first byte in procmgr's address space.
    pub va: u64,
    /// The run's pages.
    pub pages: u64,
    /// The bytes of the run that hold the record's bytes.
    pub len: usize,
    /// procmgr's Memory cap on the run.
    pub cap: u64,
    /// The run's region id on the account it was granted on.
    pub region: u64,
}

/// A verified-index handle's record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexRecord
{
    /// The process that opened it, on whose account its run lies.
    pub opener: u64,
    /// The verified index object, kept mapped for its reads; its first
    /// `len` bytes are the object.
    pub run: HeldRun,
    /// The statement's directory, procmgr's cap on it, from which every
    /// member is read.
    pub directory: u64,
    /// procmgr's copy of the opener's memmgr SEND, on whose account
    /// [`Self::run`] was granted and to which its close returns it.
    pub account: u64,
    /// The roots the handle admits, by pin; the first `pin_count` are held.
    pub pins: [[u8; 64]; INDEX_ADMIT_MAX],
    /// How many of [`Self::pins`] are held.
    pub pin_count: usize,
    /// The most trust files the machine's `trust/` directory may hold.
    pub machine_count: u64,
    /// The most trust files an owner's trust directory may hold.
    pub owner_count: u64,
    /// The index's `sequence`.
    pub sequence: u64,
}

impl IndexRecord
{
    /// Whether the handle admits the root `pin` pins.
    #[must_use]
    pub fn admits(&self, pin: &[u8; 64]) -> bool
    {
        self.pins
            .get(..self.pin_count)
            .is_some_and(|pins| pins.contains(pin))
    }
}

/// An anchor set's record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetRecord
{
    /// The set's roots, one anchor encoding each in key-id order, in a run
    /// charged to the session's budget node; `None` for a set of no root.
    pub run: Option<HeldRun>,
    /// The roots the set holds.
    pub roots: usize,
    /// Its tree creators and the processes recorded with it.
    holders: u32,
}

impl SetRecord
{
    /// The set's holders: its tree creators and the processes recorded with
    /// it, a create's reservation among them.
    #[must_use]
    pub const fn holders(&self) -> u32
    {
        self.holders
    }
}

/// A tree creator's record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreatorRecord
{
    /// The process that holds the session creator it was minted on: the
    /// identity its creates are made under.
    pub minter: u64,
    /// The session creator's rights less `SESSION_RIGHT_TRUST_EXTEND`.
    pub rights: Rights,
    /// The set each child it creates is recorded with.
    pub set: u64,
}

/// Why a record was not made or found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustRefusal
{
    /// The opener holds `INDEX_HANDLES_PER_PROCESS` handles.
    HandleLimit,
    /// No live record has the id.
    NotFound,
    /// The heap could not hold the record, or its table is full.
    OutOfMemory,
}

/// One table of records, by slot and generation.
struct Slots<T>
{
    slots: Vec<(u64, Option<T>)>,
}

impl<T> Slots<T>
{
    const fn new() -> Self
    {
        Self { slots: Vec::new() }
    }

    /// The id of `slot` at `generation`.
    fn id(slot: usize, generation: u64) -> u64
    {
        ((generation & GENERATION_MASK) << SLOT_BITS) | slot as u64
    }

    /// The slot `id` names, when its generation is the slot's.
    fn slot_of(&self, id: u64) -> Option<usize>
    {
        let slot = usize::try_from(id & ((1 << SLOT_BITS) - 1)).ok()?;
        let (generation, value) = self.slots.get(slot)?;
        (value.is_some() && (id >> SLOT_BITS) == generation & GENERATION_MASK).then_some(slot)
    }

    /// Insert `value` in a free slot, or a new one, and return its id.
    fn insert(&mut self, value: T) -> Result<u64, TrustRefusal>
    {
        if let Some((slot, (generation, held))) = self
            .slots
            .iter_mut()
            .enumerate()
            .find(|(_, (_, held))| held.is_none())
        {
            *held = Some(value);
            return Ok(Self::id(slot, *generation));
        }
        let slot = self.slots.len();
        if slot >= SLOTS_MAX
        {
            return Err(TrustRefusal::OutOfMemory);
        }
        self.slots
            .try_reserve(1)
            .map_err(|_| TrustRefusal::OutOfMemory)?;
        self.slots.push((1, Some(value)));
        Ok(Self::id(slot, 1))
    }

    fn get(&self, id: u64) -> Option<&T>
    {
        let slot = self.slot_of(id)?;
        self.slots.get(slot)?.1.as_ref()
    }

    fn get_mut(&mut self, id: u64) -> Option<&mut T>
    {
        let slot = self.slot_of(id)?;
        self.slots.get_mut(slot)?.1.as_mut()
    }

    /// Take the record `id` names, moving its slot to the next generation.
    fn remove(&mut self, id: u64) -> Option<T>
    {
        let slot = self.slot_of(id)?;
        let (generation, held) = self.slots.get_mut(slot)?;
        *generation = generation.wrapping_add(1);
        held.take()
    }

    /// The ids of the live records `keep` selects.
    fn ids_where(&self, keep: impl Fn(&T) -> bool) -> Vec<u64>
    {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(slot, (generation, held))| {
                held.as_ref()
                    .filter(|value| keep(value))
                    .map(|_| Self::id(slot, *generation))
            })
            .collect()
    }

    fn live(&self) -> impl Iterator<Item = &T>
    {
        self.slots.iter().filter_map(|(_, held)| held.as_ref())
    }
}

/// The verified-index handles, the anchor sets and the tree creators.
pub struct TrustSets
{
    indexes: Slots<IndexRecord>,
    sets: Slots<SetRecord>,
    creators: Slots<CreatorRecord>,
    /// The runs of the sets whose last holder ended, for procmgr to return
    /// to memmgr off the table lock. Its capacity is kept at one per live set
    /// more than its length, so a set's release never allocates.
    freed: Vec<HeldRun>,
}

impl Default for TrustSets
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl TrustSets
{
    /// No handle, set or tree creator.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            indexes: Slots::new(),
            sets: Slots::new(),
            creators: Slots::new(),
            freed: Vec::new(),
        }
    }

    /// Record the handle `record` describes and return its id.
    ///
    /// # Errors
    /// [`TrustRefusal::HandleLimit`] when its opener holds
    /// `INDEX_HANDLES_PER_PROCESS` handles; [`TrustRefusal::OutOfMemory`]
    /// when the table cannot hold it.
    pub fn open_index(&mut self, record: IndexRecord) -> Result<u64, TrustRefusal>
    {
        let held = self
            .indexes
            .live()
            .filter(|held| held.opener == record.opener)
            .count();
        if held >= INDEX_HANDLES_PER_PROCESS
        {
            return Err(TrustRefusal::HandleLimit);
        }
        self.indexes.insert(record)
    }

    /// The handle `id` names.
    #[must_use]
    pub fn index(&self, id: u64) -> Option<&IndexRecord>
    {
        self.indexes.get(id)
    }

    /// Close the handle `id` names and return its record, whose run and
    /// directory the caller releases.
    pub fn close_index(&mut self, id: u64) -> Option<IndexRecord>
    {
        self.indexes.remove(id)
    }

    /// The handles `opener` holds.
    #[must_use]
    pub fn handles_of(&self, opener: u64) -> usize
    {
        self.indexes
            .live()
            .filter(|held| held.opener == opener)
            .count()
    }

    /// Record the set of `roots` roots held in `run`, and the tree creator
    /// that binds it, minted for `minter` with `rights`; return the
    /// creator's id. The creator is the set's first holder.
    ///
    /// # Errors
    /// [`TrustRefusal::OutOfMemory`] when a table cannot hold its record, or
    /// the list of freed runs cannot be kept room for the set; nothing is
    /// recorded.
    pub fn add_set(
        &mut self,
        run: Option<HeldRun>,
        roots: usize,
        minter: u64,
        rights: Rights,
    ) -> Result<u64, TrustRefusal>
    {
        let room = self.sets.live().count().saturating_add(1);
        self.freed
            .try_reserve(room)
            .map_err(|_| TrustRefusal::OutOfMemory)?;
        let set = self.sets.insert(SetRecord {
            run,
            roots,
            holders: 1,
        })?;
        let creator = self.creators.insert(CreatorRecord {
            minter,
            rights,
            set,
        });
        if creator.is_err()
        {
            let _ = self.sets.remove(set);
        }
        creator
    }

    /// The set `id` names.
    #[must_use]
    pub fn set(&self, id: u64) -> Option<&SetRecord>
    {
        self.sets.get(id)
    }

    /// The tree creator `id` names.
    #[must_use]
    pub fn creator(&self, id: u64) -> Option<&CreatorRecord>
    {
        self.creators.get(id)
    }

    /// Take one more hold of the set `id`: a process recorded with it, or
    /// a create's reservation. `false`, with nothing held, when no live set
    /// has the id.
    pub fn hold_set(&mut self, id: u64) -> bool
    {
        match self.sets.get_mut(id)
        {
            Some(set) =>
            {
                set.holders = set.holders.saturating_add(1);
                true
            }
            None => false,
        }
    }

    /// Drop one hold of the set `id`; the last frees it, its run going on the
    /// freed list ([`Self::take_freed`]). A set no longer live changes
    /// nothing.
    pub fn release_set(&mut self, id: u64)
    {
        let last = match self.sets.get_mut(id)
        {
            Some(set) =>
            {
                set.holders = set.holders.saturating_sub(1);
                set.holders == 0
            }
            None => false,
        };
        if last && let Some(Some(run)) = self.sets.remove(id).map(|set| set.run)
        {
            // Room was reserved when the set was added.
            self.freed.push(run);
        }
    }

    /// End the tree creator `id`, dropping its hold of its set.
    ///
    /// # Errors
    /// [`TrustRefusal::NotFound`] when no live tree creator has the id.
    pub fn release_creator(&mut self, id: u64) -> Result<(), TrustRefusal>
    {
        let creator = self.creators.remove(id).ok_or(TrustRefusal::NotFound)?;
        self.release_set(creator.set);
        Ok(())
    }

    /// Settle what the ended process `badge` held: end the tree creators
    /// minted for it and drop the hold of its own set `set`, and close its
    /// handles, whose records are returned for the caller to release their
    /// runs and directories.
    pub fn settle(&mut self, badge: u64, set: Option<u64>) -> Vec<IndexRecord>
    {
        for id in self.creators.ids_where(|c| c.minter == badge)
        {
            let _ = self.release_creator(id);
        }
        if let Some(set) = set
        {
            self.release_set(set);
        }
        self.indexes
            .ids_where(|record| record.opener == badge)
            .into_iter()
            .filter_map(|id| self.indexes.remove(id))
            .collect()
    }

    /// Take the runs of the sets whose last holder ended, to return to
    /// memmgr.
    pub fn take_freed(&mut self) -> Vec<HeldRun>
    {
        let mut taken = Vec::new();
        if taken.try_reserve(self.freed.len()).is_ok()
        {
            taken.append(&mut self.freed);
        }
        taken
    }

    /// The live sets, for the tests of their holds.
    #[must_use]
    pub fn sets(&self) -> usize
    {
        self.sets.live().count()
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn run(cap: u64) -> HeldRun
    {
        HeldRun {
            va: 0x1000,
            pages: 1,
            len: 2024,
            cap,
            region: cap,
        }
    }

    fn index(opener: u64) -> IndexRecord
    {
        IndexRecord {
            opener,
            run: run(1),
            directory: 2,
            account: 4,
            pins: [[7; 64]; INDEX_ADMIT_MAX],
            pin_count: 1,
            machine_count: 1,
            owner_count: 0,
            sequence: 3,
        }
    }

    // Defect caught: a process holding handles past its bound, so its opens
    // keep runs on procmgr's tables without end; a closed handle's id still
    // naming a record, or naming the record later put in its slot; a handle
    // admitting a pin past its count.
    #[test]
    fn a_process_holds_at_most_its_handles_and_a_closed_one_names_nothing()
    {
        let mut sets = TrustSets::default();
        let first = sets.open_index(index(5)).unwrap();
        let second = sets.open_index(index(5)).unwrap();
        assert_eq!(sets.open_index(index(5)), Err(TrustRefusal::HandleLimit));
        sets.open_index(index(6)).unwrap();
        assert_eq!(sets.handles_of(5), INDEX_HANDLES_PER_PROCESS);
        assert!(sets.index(first).unwrap().admits(&[7; 64]));
        assert!(!sets.index(first).unwrap().admits(&[0; 64]));
        assert_eq!(sets.close_index(first).map(|r| r.opener), Some(5));
        assert!(sets.index(first).is_none());
        assert!(sets.close_index(first).is_none());
        let reused = sets.open_index(index(5)).unwrap();
        assert_ne!(reused, first);
        assert!(sets.index(first).is_none());
        assert!(sets.index(second).is_some());
    }

    // Defect caught (the set's charge and its release at its last holder's
    // end): a set freed while a process still verifies against it, freed
    // twice, or never freed, so its frames stay charged to the session's node
    // after its last holder; a tree creator outliving the process it was
    // minted for.
    #[test]
    fn a_set_lives_while_a_holder_does_and_its_run_is_freed_once()
    {
        let mut sets = TrustSets::default();
        let creator = sets.add_set(Some(run(9)), 1, 40, Rights::NONE).unwrap();
        let set = sets.creator(creator).unwrap().set;
        assert_eq!(sets.set(set).unwrap().holders(), 1);
        // Two children recorded with the set.
        assert!(sets.hold_set(set));
        assert!(sets.hold_set(set));
        sets.release_creator(creator).unwrap();
        assert_eq!(sets.release_creator(creator), Err(TrustRefusal::NotFound));
        assert_eq!(sets.take_freed(), []);
        assert_eq!(sets.settle(41, Some(set)), []);
        assert_eq!(sets.take_freed(), []);
        assert_eq!(sets.set(set).unwrap().holders(), 1);
        let _ = sets.settle(42, Some(set));
        assert_eq!(sets.take_freed(), [run(9)]);
        assert!(sets.set(set).is_none());
        assert!(!sets.hold_set(set));
        let _ = sets.settle(43, Some(set));
        assert_eq!(sets.take_freed(), []);
        assert_eq!(sets.sets(), 0);
    }

    // Defect caught: a member read or verified under a path other than its
    // install path, so a file signed for another place passes; a trust
    // file under a subdirectory of `trust/` taken as a root.
    #[test]
    fn a_member_is_verified_at_its_install_path_and_trust_files_are_top_level()
    {
        let mut out = [0u8; STATEMENT_PATH_MAX];
        assert_eq!(
            install_path(b"trust/vendor", &mut out),
            Some(&b"/data/machine/config/trust/vendor"[..])
        );
        let longest = [b'a'; ipc::procmgr_labels::READ_MEMBER_NAME_MAX];
        assert_eq!(
            install_path(&longest, &mut out).map(<[u8]>::len),
            Some(STATEMENT_PATH_MAX)
        );
        let past = [b'a'; ipc::procmgr_labels::READ_MEMBER_NAME_MAX + 1];
        assert_eq!(install_path(&past, &mut out), None);
        assert_eq!(trust_place(b"trust/vendor"), TrustPlace::File);
        assert_eq!(trust_place(b"trust/a/vendor"), TrustPlace::Deeper);
        assert_eq!(trust_place(b"apps.set"), TrustPlace::Outside);
        assert_eq!(trust_place(b"trusted/vendor"), TrustPlace::Outside);
    }

    // Defect caught: the minter's end leaving its tree creators live, its
    // handles open, or another process's records touched.
    #[test]
    fn a_process_end_ends_its_creators_and_closes_its_handles()
    {
        let mut sets = TrustSets::default();
        let mine = sets.add_set(None, 0, 40, Rights::NONE).unwrap();
        let other = sets.add_set(Some(run(3)), 1, 50, Rights::NONE).unwrap();
        let handle = sets.open_index(index(40)).unwrap();
        let kept = sets.open_index(index(50)).unwrap();
        let closed = sets.settle(40, None);
        assert_eq!(closed.len(), 1);
        assert!(sets.index(handle).is_none());
        assert!(sets.creator(mine).is_none());
        assert!(sets.index(kept).is_some());
        assert!(sets.creator(other).is_some());
        // A set of no root frees no run.
        assert_eq!(sets.take_freed(), []);
        assert_eq!(sets.sets(), 1);
    }
}
