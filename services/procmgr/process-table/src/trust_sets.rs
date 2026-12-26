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
//! read. The pins are the request's and, when it admits the machine's local
//! root, that root's ([`admitted_roots`]). A process holds at most `procmgr_labels::INDEX_HANDLES_PER_PROCESS`;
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
//! creates are made. A process holds at most
//! `procmgr_labels::TREE_CREATORS_PER_PROCESS`. One ends at
//! [`TrustSets::release_creator`] or at that process's end.
//!
//! An id is a record's slot in its table and the slot's generation, so an id
//! of an ended record names nothing, never a later record in its slot.

use alloc::vec::Vec;

use ipc::badge::{Badge, Rights};
use ipc::procmgr_errors;
use ipc::procmgr_labels::{
    INDEX_ADMIT_MAX, INDEX_HANDLES_PER_PROCESS, OpenIndexRequest, READ_MEMBER_NAME_MAX,
    TREE_CREATORS_PER_PROCESS, VERIFIED_INDEX,
};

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

/// Whether `TRUST_EXTEND` takes a root from the statement's member `name`,
/// with `picked` trust files taken before it in the index's order, on a
/// handle whose count of machine trust files is `machine_count`
/// (services/procmgr/docs/ipc-interface.md § Label 57): `true` for a trust
/// file, `false` for a member outside `trust/`.
///
/// # Errors
/// In this order: `TRUST_REFUSED` for a member under a subdirectory of
/// `trust/`; `LIMIT` for a trust file past `machine_count` trust files or
/// `objsig::SET_MAX`; `TRUST_REFUSED` for a trust file whose name is
/// longer than `READ_MEMBER_NAME_MAX`, which no member read names.
pub fn takes_trust_file(name: &[u8], picked: usize, machine_count: u64) -> Result<bool, u64>
{
    match trust_place(name)
    {
        TrustPlace::Outside => Ok(false),
        TrustPlace::Deeper => Err(procmgr_errors::TRUST_REFUSED),
        TrustPlace::File =>
        {
            let over = u64::try_from(picked).map_or(true, |held| held >= machine_count);
            if over || picked >= objsig::SET_MAX
            {
                Err(procmgr_errors::LIMIT)
            }
            else if name.len() > READ_MEMBER_NAME_MAX
            {
                Err(procmgr_errors::TRUST_REFUSED)
            }
            else
            {
                Ok(true)
            }
        }
    }
}

/// The code `TRUST_EXTEND` is refused when objsig refuses a trust file's
/// body (`objsig::parse_trust_file`) or the set of their roots
/// (`objsig::AnchorSet::parse`): `LIMIT` for more roots than the handle's
/// count or `objsig::SET_MAX`, `TRUST_REFUSED` for every other refusal.
#[must_use]
pub const fn trust_refusal(refusal: objsig::TrustError) -> u64
{
    match refusal
    {
        objsig::TrustError::Count => procmgr_errors::LIMIT,
        objsig::TrustError::Length
        | objsig::TrustError::Usage
        | objsig::TrustError::Flags
        | objsig::TrustError::Label
        | objsig::TrustError::SystemKeyId
        | objsig::TrustError::Order => procmgr_errors::TRUST_REFUSED,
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
    /// The roots the handle admits, by pin ([`admitted_roots`]); the first
    /// `pin_count` are held.
    pub pins: [[u8; 64]; INDEX_ROOTS_MAX],
    /// How many of [`Self::pins`] are held.
    pub pin_count: usize,
    /// The most trust files the machine's `trust/` directory may hold.
    pub machine_count: u64,
    /// The most trust files an owner's trust directory may hold.
    pub owner_count: u64,
    /// The index's `sequence`.
    pub sequence: u64,
    /// The pin of the root that verified the index.
    pub verifier: [u8; 64],
    /// The SHA-512 of the index's body, as its verified signature states it.
    pub digest: [u8; 64],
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

    /// What the record holds for its close to release.
    #[must_use]
    pub const fn hold(&self) -> IndexHold
    {
        IndexHold {
            run: self.run,
            account: self.account,
            directory: self.directory,
        }
    }
}

/// What a closed verified-index handle leaves for procmgr to release off the
/// table lock ([`IndexRecord::hold`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexHold
{
    /// The verified index's run ([`IndexRecord::run`]).
    pub run: HeldRun,
    /// The account the run goes back to ([`IndexRecord::account`]).
    pub account: u64,
    /// procmgr's cap on the statement's directory
    /// ([`IndexRecord::directory`]).
    pub directory: u64,
}

/// What the handles of one process leave at its end, at most
/// `procmgr_labels::INDEX_HANDLES_PER_PROCESS` ([`TrustSets::settle`]).
pub type IndexHolds = [Option<IndexHold>; INDEX_HANDLES_PER_PROCESS];

/// The most roots a verified-index handle admits: an `OPEN_INDEX` request's
/// [`INDEX_ADMIT_MAX`] pins and the machine's local root.
pub const INDEX_ROOTS_MAX: usize = INDEX_ADMIT_MAX + 1;

/// The roots `request` admits, by pin, in [`IndexRecord::pins`]'s form, and
/// how many: its pins, then, when it admits the machine's local root, the pin
/// of `store`'s anchor marked `MACHINE_LOCAL` unless a pin of the request
/// names it already. The store is the boot trust store, in which the
/// bootloader keeps at most one such anchor; with none, the local root admits
/// nothing.
#[must_use]
pub fn admitted_roots(
    request: &OpenIndexRequest,
    store: &objsig::TrustStore<'_>,
) -> ([[u8; 64]; INDEX_ROOTS_MAX], usize)
{
    let mut pins = [[0u8; 64]; INDEX_ROOTS_MAX];
    let named = request.pins();
    for (slot, pin) in pins.iter_mut().zip(named)
    {
        *slot = *pin;
    }
    let mut count = named.len();
    let local = request
        .local
        .is_admitted()
        .then(|| store.anchors().find(|anchor| anchor.machine_local))
        .flatten()
        .map(|anchor| objsig::enrol::pin(anchor.key));
    if let Some(pin) = local
        && !named.contains(&pin)
        && let Some(slot) = pins.get_mut(count)
    {
        *slot = pin;
        count = count.saturating_add(1);
    }
    (pins, count)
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
    /// The minter holds `TREE_CREATORS_PER_PROCESS` tree creators.
    CreatorLimit,
    /// No live record has the id.
    NotFound,
    /// The heap could not hold the record, or its table is full.
    OutOfMemory,
}

impl TrustRefusal
{
    /// The code a request refused so is answered with.
    #[must_use]
    pub const fn code(self) -> u64
    {
        match self
        {
            Self::HandleLimit | Self::CreatorLimit => procmgr_errors::LIMIT,
            Self::NotFound => procmgr_errors::INVALID_BADGE,
            Self::OutOfMemory => procmgr_errors::OUT_OF_MEMORY,
        }
    }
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
        self.slots.get_mut(slot).and_then(Self::take)
    }

    /// Take the first live record `which` selects, moving its slot to the
    /// next generation; allocates nothing.
    fn remove_first(&mut self, which: impl Fn(&T) -> bool) -> Option<T>
    {
        self.slots
            .iter_mut()
            .find(|(_, held)| held.as_ref().is_some_and(&which))
            .and_then(Self::take)
    }

    /// Take the record `slot` holds, moving the slot to its next generation.
    fn take((generation, held): &mut (u64, Option<T>)) -> Option<T>
    {
        *generation = generation.wrapping_add(1);
        held.take()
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

    /// The id of the open verified-index handle a request carries, of badge
    /// `handle`: checked before the request is admitted, so a request on a
    /// handle of another kind or a closed one gets its own refusal and never
    /// `BUSY` (services/procmgr/docs/ipc-interface.md § Requests that wait
    /// on a sender's server, **Admission**).
    ///
    /// # Errors
    /// `INVALID_BADGE` for a handle of another kind than `VERIFIED_INDEX`,
    /// or one whose record is closed.
    pub fn open_handle(&self, handle: Badge) -> Result<u64, u64>
    {
        if handle.kind() != VERIFIED_INDEX
        {
            return Err(procmgr_errors::INVALID_BADGE);
        }
        let id = handle.identity();
        self.index(id)
            .map(|_| id)
            .ok_or(procmgr_errors::INVALID_BADGE)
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

    /// The tree creators minted for `minter`.
    #[must_use]
    pub fn creators_of(&self, minter: u64) -> usize
    {
        self.creators
            .live()
            .filter(|held| held.minter == minter)
            .count()
    }

    /// Record the set of `roots` roots held in `run`, and the tree creator
    /// that binds it, minted for `minter` with `rights`; return the
    /// creator's id. The creator is the set's first holder.
    ///
    /// # Errors
    /// [`TrustRefusal::CreatorLimit`] when `minter` holds
    /// `TREE_CREATORS_PER_PROCESS` tree creators;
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
        if self.creators_of(minter) >= TREE_CREATORS_PER_PROCESS
        {
            return Err(TrustRefusal::CreatorLimit);
        }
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

    /// The tree creator a request sent on it is served under, `id` the
    /// identity of its badge.
    ///
    /// # Errors
    /// `INVALID_BADGE` for a tree creator that has ended: released, or its
    /// minter ended.
    pub fn tree_creator(&self, id: u64) -> Result<&CreatorRecord, u64>
    {
        self.creator(id).ok_or(procmgr_errors::INVALID_BADGE)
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
        Self::drop_hold(&mut self.sets, &mut self.freed, id);
    }

    /// [`Self::release_set`] on the set table `sets` and the freed list
    /// `freed`, so [`Self::settle`] drops holds while it walks the tree
    /// creators.
    fn drop_hold(sets: &mut Slots<SetRecord>, freed: &mut Vec<HeldRun>, id: u64)
    {
        let last = match sets.get_mut(id)
        {
            Some(set) =>
            {
                set.holders = set.holders.saturating_sub(1);
                set.holders == 0
            }
            None => false,
        };
        if last && let Some(Some(run)) = sets.remove(id).map(|set| set.run)
        {
            // Room was reserved when the set was added.
            freed.push(run);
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

    /// Serve `RELEASE_TREE_CREATOR` on the tree creator `id`
    /// ([`Self::release_creator`]).
    ///
    /// # Errors
    /// `INVALID_BADGE` for a tree creator that has ended.
    pub fn end_tree_creator(&mut self, id: u64) -> Result<(), u64>
    {
        self.release_creator(id)
            .map_err(|_| procmgr_errors::INVALID_BADGE)
    }

    /// Settle what the ended process `badge` held: end the tree creators
    /// minted for it and drop the hold of its own set `set`, and close its
    /// handles, whose runs and directories are returned for the caller to
    /// release. One pass over the tree creators, whatever number of them it
    /// ends, since the caller holds the table lock. Allocates nothing, so a
    /// process's end is served with no memory left.
    pub fn settle(&mut self, badge: u64, set: Option<u64>) -> IndexHolds
    {
        for slot in &mut self.creators.slots
        {
            if slot.1.is_some_and(|creator| creator.minter == badge)
                && let Some(creator) = Slots::take(slot)
            {
                Self::drop_hold(&mut self.sets, &mut self.freed, creator.set);
            }
        }
        if let Some(set) = set
        {
            self.release_set(set);
        }
        // `open_index` gives a process no more handles than the array holds.
        core::array::from_fn(|_| {
            self.indexes
                .remove_first(|record| record.opener == badge)
                .map(|record| record.hold())
        })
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
    use ipc::procmgr_labels::LocalRoot;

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
            pins: [[7; 64]; INDEX_ROOTS_MAX],
            pin_count: 1,
            machine_count: 1,
            owner_count: 0,
            sequence: 3,
            verifier: [7; 64],
            digest: [9; 64],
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

    /// A store of anchors of the keys filled with `fills`, the one of
    /// `machine_local`'s fill marked `MACHINE_LOCAL`, written to `out`.
    fn store<'a>(
        keys: &'a mut Vec<objsig::PublicKey>,
        fills: &[u8],
        machine_local: Option<u8>,
        out: &'a mut [u8],
    ) -> objsig::TrustStore<'a>
    {
        keys.extend(
            fills
                .iter()
                .map(|fill| [*fill; objsig::composite::PUBLIC_KEY_LEN]),
        );
        keys.sort_by_key(objsig::key_id);
        let anchors: Vec<objsig::AnchorSpec<'_>> = keys
            .iter()
            .map(|key| {
                let local = Some(key[0]) == machine_local;
                objsig::AnchorSpec {
                    key,
                    usage: objsig::Usage {
                        roles: if local
                        {
                            objsig::RoleSet::MACHINE_LOCAL
                        }
                        else
                        {
                            objsig::RoleSet::of(&[objsig::Role::MachineConfiguration])
                        },
                        certify: true,
                    },
                    local: false,
                    machine_local: local,
                    label: "root",
                }
            })
            .collect();
        let len =
            objsig::TrustStore::encode(0, objsig::BuiltinLock::NONE, &anchors, &[], out).unwrap();
        drop(anchors);
        objsig::TrustStore::parse(&out[..len]).unwrap()
    }

    // Defect caught: `admit local` resolved to an anchor other than the
    // store's MACHINE_LOCAL one, admitted when the request does not ask for
    // it, admitting something when the store holds no such anchor, or a
    // named pin dropped; a handle admitting a pin past its count.
    #[test]
    fn the_local_root_is_admitted_as_the_store_s_machine_local_anchor_alone()
    {
        let pin = |fill: u8| objsig::enrol::pin(&[fill; objsig::composite::PUBLIC_KEY_LEN]);
        let (mut keys, mut out) = (Vec::new(), vec![0u8; 64 * 1024]);
        let with_local = store(&mut keys, &[1, 2, 3], Some(3), &mut out);
        let (mut bare_keys, mut bare_out) = (Vec::new(), vec![0u8; 64 * 1024]);
        let without = store(&mut bare_keys, &[1, 2, 3], None, &mut bare_out);
        let named: Vec<[u8; 64]> = [1u8, 2, 9, 10].iter().map(|fill| pin(*fill)).collect();
        let admitted = |local: bool, pins: &[[u8; 64]], store: &objsig::TrustStore<'_>| {
            let local = if local
            {
                LocalRoot::Admitted
            }
            else
            {
                LocalRoot::Excluded
            };
            let request = OpenIndexRequest::new(0, 0, local, pins).unwrap();
            let (pins, count) = admitted_roots(&request, store);
            pins[..count].to_vec()
        };
        // The request's pins, in order, then the local root's.
        assert_eq!(admitted(false, &named[..2], &with_local), named[..2]);
        assert_eq!(
            admitted(true, &named[..2], &with_local),
            [named[0], named[1], pin(3)]
        );
        assert_eq!(admitted(true, &[], &with_local), [pin(3)]);
        // Every named pin and the local root fit.
        assert_eq!(admitted(true, &named, &with_local).len(), INDEX_ROOTS_MAX);
        // A local root the request names already is held once.
        assert_eq!(admitted(true, &[pin(3)], &with_local), [pin(3)]);
        // A store with no MACHINE_LOCAL anchor admits no local root.
        assert_eq!(admitted(true, &[], &without), Vec::<[u8; 64]>::new());
        assert_eq!(admitted(true, &named[..1], &without), named[..1]);
        // The record admits what it holds and nothing past its count.
        let (pins, count) = admitted_roots(
            &OpenIndexRequest::new(0, 0, LocalRoot::Admitted, &named[..1]).unwrap(),
            &with_local,
        );
        let record = IndexRecord {
            pins,
            pin_count: count,
            ..index(5)
        };
        assert!(record.admits(&pin(3)) && record.admits(&named[0]));
        assert!(!record.admits(&[0; 64]) && !record.admits(&named[1]));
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
        assert_eq!(
            sets.settle(41, Some(set)),
            [None; INDEX_HANDLES_PER_PROCESS]
        );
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

    // Defect caught: a member under a subdirectory of `trust/` taken as a
    // root, or one outside it refused; a trust file past the handle's machine
    // count or the set's bound taken, so a statement widens a tree's set past
    // what its opener allowed; the count checked after the name, so a refusal
    // names another cause.
    #[test]
    fn a_trust_extend_takes_the_top_level_trust_files_up_to_its_count()
    {
        use ipc::procmgr_errors::{LIMIT, TRUST_REFUSED};
        assert_eq!(takes_trust_file(b"apps.set", 0, 0), Ok(false));
        assert_eq!(takes_trust_file(b"trusted/vendor", 5, 1), Ok(false));
        assert_eq!(takes_trust_file(b"trust/vendor", 0, 1), Ok(true));
        assert_eq!(
            takes_trust_file(b"trust/a/vendor", 0, 1),
            Err(TRUST_REFUSED)
        );
        // A count of zero takes no trust file.
        assert_eq!(takes_trust_file(b"trust/vendor", 0, 0), Err(LIMIT));
        assert_eq!(takes_trust_file(b"trust/vendor", 1, 1), Err(LIMIT));
        assert_eq!(
            takes_trust_file(b"trust/vendor", objsig::SET_MAX - 1, u64::MAX),
            Ok(true)
        );
        assert_eq!(
            takes_trust_file(b"trust/vendor", objsig::SET_MAX, u64::MAX),
            Err(LIMIT)
        );
        let mut long = alloc::vec::Vec::from(MACHINE_TRUST_PREFIX);
        long.resize(READ_MEMBER_NAME_MAX, b'a');
        assert_eq!(takes_trust_file(&long, 0, 1), Ok(true));
        long.push(b'a');
        assert_eq!(takes_trust_file(&long, 0, 1), Err(TRUST_REFUSED));
        // Past the count before the name's length.
        assert_eq!(takes_trust_file(&long, 1, 1), Err(LIMIT));
    }

    // Defect caught: a trust file of a role but app, or a set past its
    // count, answered a code that does not say why, or admitted.
    #[test]
    fn objsig_refusals_are_answered_limit_for_the_count_and_trust_refused_otherwise()
    {
        use ipc::procmgr_errors::{LIMIT, TRUST_REFUSED};
        use objsig::TrustError;
        assert_eq!(trust_refusal(TrustError::Count), LIMIT);
        for refusal in [
            TrustError::Length,
            TrustError::Usage,
            TrustError::Flags,
            TrustError::Label,
            TrustError::SystemKeyId,
            TrustError::Order,
        ]
        {
            assert_eq!(trust_refusal(refusal), TRUST_REFUSED);
        }
    }

    // Defect caught: a request on a handle of another kind (a process
    // handle, a tree creator) or a closed handle read as a verified index,
    // or admitted, where it would wait behind the bound and be refused BUSY.
    #[test]
    fn only_an_open_verified_index_handle_names_a_handle()
    {
        use ipc::badge::Kind;
        use ipc::procmgr_errors::INVALID_BADGE;
        use ipc::procmgr_labels::{PROCESS_HANDLE, TREE_CREATOR};
        let mut sets = TrustSets::default();
        let id = sets.open_index(index(5)).unwrap();
        let handle = |kind: Kind, of: u64| Badge::new(kind, Rights::NONE, of).unwrap();
        assert_eq!(sets.open_handle(handle(VERIFIED_INDEX, id)), Ok(id));
        assert_eq!(
            sets.open_handle(handle(PROCESS_HANDLE, id)),
            Err(INVALID_BADGE)
        );
        assert_eq!(
            sets.open_handle(handle(TREE_CREATOR, id)),
            Err(INVALID_BADGE)
        );
        assert!(sets.close_index(id).is_some());
        assert_eq!(
            sets.open_handle(handle(VERIFIED_INDEX, id)),
            Err(INVALID_BADGE)
        );
    }

    // Defect caught: a released tree creator, or one whose minter ended,
    // still serving creates under its set or released again.
    #[test]
    fn an_ended_tree_creator_is_refused_invalid_badge()
    {
        use ipc::procmgr_errors::INVALID_BADGE;
        let mut sets = TrustSets::default();
        let released = sets.add_set(Some(run(9)), 1, 40, Rights::NONE).unwrap();
        let minted = sets.add_set(None, 0, 50, Rights::NONE).unwrap();
        assert_eq!(sets.tree_creator(released).map(|c| c.minter), Ok(40));
        assert_eq!(sets.end_tree_creator(released), Ok(()));
        assert_eq!(sets.tree_creator(released).err(), Some(INVALID_BADGE));
        assert_eq!(sets.end_tree_creator(released), Err(INVALID_BADGE));
        let _ = sets.settle(50, None);
        assert_eq!(sets.tree_creator(minted).err(), Some(INVALID_BADGE));
        assert_eq!(sets.end_tree_creator(minted), Err(INVALID_BADGE));
    }

    // Defect caught: one holder of a session creator filling the tables every
    // other shares with anchor sets and tree creators, records on procmgr's
    // own heap that no account pays for; a released or ended creator still
    // counted, so a minter at its bound never mints again.
    #[test]
    fn a_minter_holds_at_most_its_tree_creators()
    {
        let mut sets = TrustSets::default();
        let mint = |sets: &mut TrustSets, minter| sets.add_set(None, 0, minter, Rights::NONE);
        let first = mint(&mut sets, 40).unwrap();
        for _ in 1..TREE_CREATORS_PER_PROCESS
        {
            mint(&mut sets, 40).unwrap();
        }
        assert_eq!(sets.creators_of(40), TREE_CREATORS_PER_PROCESS);
        assert_eq!(mint(&mut sets, 40), Err(TrustRefusal::CreatorLimit));
        // A refused mint records no set either.
        assert_eq!(sets.sets(), TREE_CREATORS_PER_PROCESS);
        mint(&mut sets, 50).unwrap();
        sets.release_creator(first).unwrap();
        mint(&mut sets, 40).unwrap();
        assert_eq!(mint(&mut sets, 40), Err(TrustRefusal::CreatorLimit));
        let _ = sets.settle(40, None);
        assert_eq!((sets.creators_of(40), sets.creators_of(50)), (0, 1));
        assert_eq!(sets.sets(), 1);
        mint(&mut sets, 40).unwrap();
    }

    // Defect caught: a refusal at a process's own bound answered as a want of
    // memory, which its sender would wait out.
    #[test]
    fn a_bound_is_answered_limit()
    {
        assert_eq!(TrustRefusal::HandleLimit.code(), procmgr_errors::LIMIT);
        assert_eq!(TrustRefusal::CreatorLimit.code(), procmgr_errors::LIMIT);
        assert_eq!(
            TrustRefusal::OutOfMemory.code(),
            procmgr_errors::OUT_OF_MEMORY
        );
        assert_eq!(TrustRefusal::NotFound.code(), procmgr_errors::INVALID_BADGE);
    }

    // Defect caught: the minter's end leaving its tree creators live, its
    // handles open, or another process's records touched.
    #[test]
    fn a_process_end_ends_its_creators_and_closes_its_handles()
    {
        let mut sets = TrustSets::default();
        let mine = [(); 3].map(|()| sets.add_set(None, 0, 40, Rights::NONE).unwrap());
        let other = sets.add_set(Some(run(3)), 1, 50, Rights::NONE).unwrap();
        let kept = sets.open_index(index(50)).unwrap();
        let handles = [(); INDEX_HANDLES_PER_PROCESS].map(|()| sets.open_index(index(40)).unwrap());
        // Every handle a process may hold is closed, and what each held is
        // the caller's to release.
        let held = IndexHold {
            run: run(1),
            account: 4,
            directory: 2,
        };
        assert_eq!(
            sets.settle(40, None),
            [Some(held); INDEX_HANDLES_PER_PROCESS]
        );
        assert!(handles.iter().all(|&handle| sets.index(handle).is_none()));
        assert!(mine.iter().all(|&creator| sets.creator(creator).is_none()));
        assert!(sets.index(kept).is_some());
        assert!(sets.creator(other).is_some());
        // A set of no root frees no run.
        assert_eq!(sets.take_freed(), []);
        assert_eq!(sets.sets(), 1);
    }
}
