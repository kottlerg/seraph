// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/mmio_mappings.rs

//! The mappings made through one `Mmio` object: at most
//! [`MMIO_MAPPINGS`], each recorded before its first page is mapped and
//! withdrawn when the object is freed.
//!
//! No unmap knows which object a device page was mapped through, so a record
//! outlives its mapping and is checked when its place is wanted: a map that
//! finds every record taken looks for one whose mapping has no page left, and
//! takes its place. A map therefore fails only while [`MMIO_MAPPINGS`] other
//! mappings of the object have a page mapped, or another map is making or
//! checking them. See core/kernel/docs/capability-internals.md § `Mmio`
//! Mappings.

use core::cell::UnsafeCell;
use core::ptr::NonNull;

use super::object::AddressSpaceObject;
use crate::sync::Spinlock;
use syscall::SyscallError;

/// Most mappings of one `Mmio` object that are live at a time. A map past them
/// returns `QuotaExceeded`. The free of the object withdraws every one, in the
/// thread that deletes or revokes the capability, so this bounds what one such
/// capability costs that thread.
pub const MMIO_MAPPINGS: usize = 4;

/// Where a mapping of the object's whole region lies.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Place
{
    /// The address space mapped into, holding one reference on it while the
    /// record does.
    pub aso: NonNull<AddressSpaceObject>,
    /// User virtual address of the region's first page.
    pub va: u64,
}

/// `Records::use_of`: a map looks for the mapping's pages, so no other map
/// checks or replaces the record.
const CHECKED: u16 = 1 << 15;
/// `Records::use_of`: a map used the record since its check began, which so says
/// nothing about it any more.
const USED: u16 = 1 << 14;
/// `Records::use_of`: the maps that are mapping through the record now. Each
/// runs on a CPU it keeps until it has ended.
const IN_FLIGHT: u16 = USED - 1;
const _: () = assert!(crate::sched::MAX_CPUS <= IN_FLIGHT as usize);

struct Records
{
    places: [Option<Place>; MMIO_MAPPINGS],
    /// For each record, its maps in flight and the marks of a check.
    use_of: [u16; MMIO_MAPPINGS],
}

/// What a map does next ([`Records::claim`]).
#[derive(PartialEq, Eq, Debug)]
enum Claim
{
    /// Map: the record at this index names its place and counts it.
    Held(usize),
    /// Look whether the mapping at this place has a page left, and say so
    /// ([`Records::checked`]).
    Check(usize, Place),
}

/// What a check found.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mapping
{
    /// The mapping has a page left.
    Live,
    /// It has none.
    Gone,
}

impl Records
{
    /// The record of a map at `place`: the one that names it already, or a
    /// vacant one, which `reference` gives its reference on the address space.
    /// With neither, the first record from `from` on that no map uses or
    /// checks, for the caller to check.
    ///
    /// # Errors
    /// `QuotaExceeded` when no record is left to check, and the error of
    /// `reference`; nothing has changed then.
    fn claim(
        &mut self,
        place: Place,
        from: usize,
        reference: impl FnOnce() -> Result<(), SyscallError>,
    ) -> Result<Claim, SyscallError>
    {
        for (i, (at, used)) in self.places.iter().zip(&mut self.use_of).enumerate()
        {
            if *at == Some(place)
            {
                // At most one map a CPU (`IN_FLIGHT`), so the count stays below
                // the marks.
                *used = used.saturating_add(1);
                if *used & CHECKED != 0
                {
                    *used |= USED;
                }
                return Ok(Claim::Held(i));
            }
        }
        for (i, (at, used)) in self.places.iter_mut().zip(&mut self.use_of).enumerate()
        {
            if at.is_none()
            {
                reference()?;
                *at = Some(place);
                *used = 1;
                return Ok(Claim::Held(i));
            }
        }
        for (i, (at, used)) in self
            .places
            .iter()
            .zip(&mut self.use_of)
            .enumerate()
            .skip(from)
        {
            if let Some(at) = *at
                && *used == 0
            {
                *used = CHECKED;
                return Ok(Claim::Check(i, at));
            }
        }
        Err(SyscallError::QuotaExceeded)
    }

    /// End the check of record `i`. Returns the address space whose reference
    /// the record gives up with its place, when its mapping is gone and no map
    /// has used the record meanwhile.
    fn checked(&mut self, i: usize, mapping: Mapping) -> Option<NonNull<AddressSpaceObject>>
    {
        let used = self.use_of.get_mut(i)?;
        let untouched = *used == CHECKED;
        *used &= IN_FLIGHT;
        if mapping == Mapping::Live || !untouched
        {
            return None;
        }
        Some(self.places.get_mut(i)?.take()?.aso)
    }

    /// End one map through record `i`.
    fn end(&mut self, i: usize)
    {
        if let Some(used) = self.use_of.get_mut(i)
        {
            debug_assert!(*used & IN_FLIGHT != 0, "a map ended that was not in flight");
            *used = used.saturating_sub(1);
        }
    }
}

/// The records of one `Mmio` object's mappings.
pub struct MmioMappings
{
    /// Owns `records`. A leaf lock: nothing is taken or waited for under it.
    lock: Spinlock,
    records: UnsafeCell<Records>,
}

// SAFETY: `records` is reached only under `lock` (`MmioMappings::with`); the
// address spaces it names are kernel objects, shared by every CPU.
unsafe impl Sync for MmioMappings {}

/// A map in progress: while it lives, its record keeps its place.
#[must_use = "the record may be given to another mapping once this is dropped"]
pub struct InFlight<'a>
{
    mappings: &'a MmioMappings,
    record: usize,
}

impl Drop for InFlight<'_>
{
    fn drop(&mut self)
    {
        self.mappings.with(|records| records.end(self.record));
    }
}

impl MmioMappings
{
    /// No mapping.
    pub const fn new() -> Self
    {
        Self {
            lock: Spinlock::new(),
            records: UnsafeCell::new(Records {
                places: [None; MMIO_MAPPINGS],
                use_of: [0; MMIO_MAPPINGS],
            }),
        }
    }

    /// Run `f` on the records under their lock.
    fn with<R>(&self, f: impl FnOnce(&mut Records) -> R) -> R
    {
        // SAFETY: `saved` is passed to the `unlock_raw` below.
        let saved = unsafe { self.lock.lock_raw() };
        // SAFETY: the held lock excludes every other access to the records, and
        // `f` cannot reach them but through its argument.
        let r = f(unsafe { &mut *self.records.get() });
        // SAFETY: the flags the `lock_raw` above returned.
        unsafe { self.lock.unlock_raw(saved) };
        r
    }

    /// Record a mapping at `place`, before its first page is mapped, and keep
    /// the record for as long as the result lives. A mapping recorded at the
    /// same place already uses its record. The record takes a reference on the
    /// address space through the [`REF_COUNT_LIMIT`] check.
    ///
    /// When every record is taken, `maps_page` says of the mappings no map is
    /// using, one after another, whether they have a page left; the first with
    /// none gives up its record, and `release` gets the reference it held.
    /// Neither runs under the lock.
    ///
    /// # Errors
    /// `QuotaExceeded` when no record is free and none could be freed, and when
    /// the address space's count is at [`REF_COUNT_LIMIT`], each with nothing
    /// recorded.
    ///
    /// # Safety
    /// `place.aso` is a live `AddressSpaceObject` the caller holds a reference on,
    /// and the caller pins the `Mmio` object. The caller keeps its CPU until it
    /// drops the result.
    ///
    /// [`REF_COUNT_LIMIT`]: super::object::REF_COUNT_LIMIT
    pub unsafe fn begin(
        &self,
        place: Place,
        mut maps_page: impl FnMut(Place) -> bool,
        mut release: impl FnMut(NonNull<AddressSpaceObject>),
    ) -> Result<InFlight<'_>, SyscallError>
    {
        let reference = || {
            // SAFETY: a live object the caller references (contract).
            let header = unsafe { &(*place.aso.as_ptr()).header };
            header.try_inc_ref()
        };
        let mut from = 0usize;
        loop
        {
            match self.with(|records| records.claim(place, from, reference))?
            {
                Claim::Held(record) =>
                {
                    return Ok(InFlight {
                        mappings: self,
                        record,
                    });
                }
                Claim::Check(i, old) =>
                {
                    // The mark keeps the record, and with it the reference on
                    // the address space, until the check ends.
                    let mapping = if maps_page(old)
                    {
                        Mapping::Live
                    }
                    else
                    {
                        Mapping::Gone
                    };
                    if let Some(aso) = self.with(|records| records.checked(i, mapping))
                    {
                        release(aso);
                    }
                    // Below the number of records.
                    from = i.wrapping_add(1);
                }
            }
        }
    }

    /// Take one mapping out of the records, with the record's reference on its
    /// address space; `None` once none is left. For the free of the object,
    /// through which no map runs any more.
    pub fn take(&self) -> Option<Place>
    {
        self.with(|records| {
            debug_assert!(
                records.use_of.iter().all(|&used| used == 0),
                "a map runs through an Mmio object that is being freed"
            );
            records.places.iter_mut().find_map(Option::take)
        })
    }
}

#[cfg(test)]
mod tests
{
    use super::super::object::{KernelObjectHeader, ObjectType};
    use super::*;
    use core::cell::{Cell, RefCell};
    use core::mem::MaybeUninit;
    use core::sync::atomic::Ordering;

    const VA: u64 = 0x4000_0000;

    /// An address-space object of which only the header is ever touched.
    struct Space(Box<MaybeUninit<AddressSpaceObject>>);

    impl Space
    {
        fn new() -> Self
        {
            let mut object = Box::new(MaybeUninit::<AddressSpaceObject>::uninit());
            // SAFETY: the storage is live; the field's address is taken without
            // a reference.
            let header = unsafe { core::ptr::addr_of_mut!((*object.as_mut_ptr()).header) };
            // SAFETY: valid and aligned for a header, and nothing else reaches
            // it.
            unsafe { header.write(KernelObjectHeader::new(ObjectType::AddressSpace)) };
            Self(object)
        }

        fn at(&self, va: u64) -> Place
        {
            Place {
                aso: NonNull::new(self.0.as_ptr().cast_mut()).unwrap(),
                va,
            }
        }

        fn refs(&self) -> u32
        {
            // SAFETY: the header was written by `new`.
            unsafe { &(*self.0.as_ptr()).header }
                .ref_count
                .load(Ordering::Relaxed)
        }
    }

    fn drop_reference(aso: NonNull<AddressSpaceObject>)
    {
        // SAFETY: a `Space` of the test, whose header is live.
        let header = unsafe { &(*aso.as_ptr()).header };
        assert_ne!(header.dec_ref(), 0, "the test's own reference is left");
    }

    /// `begin` on a mapping list where only `live` places have a page.
    fn map<'a>(
        mappings: &'a MmioMappings,
        place: Place,
        live: &[Place],
    ) -> Result<InFlight<'a>, SyscallError>
    {
        // SAFETY: the test holds every space and the mappings, and runs on one
        // thread.
        unsafe { mappings.begin(place, |old| live.contains(&old), drop_reference) }
    }

    // The defects caught: a fifth live mapping that is accepted unrecorded (the
    // free of the object misses its pages), a repeat that takes a second record
    // or reference, or a refusal that keeps its reference.
    #[test]
    fn four_live_mappings_are_recorded_and_a_fifth_is_refused()
    {
        let mappings = MmioMappings::new();
        let space = Space::new();
        let live: Vec<Place> = (0..5).map(|i| space.at(VA + i * 0x1000)).collect();
        for &place in &live[..MMIO_MAPPINGS]
        {
            drop(map(&mappings, place, &live).unwrap());
            drop(map(&mappings, place, &live).unwrap());
        }
        assert_eq!(space.refs(), 5, "one reference a mapping, repeat or not");
        assert_eq!(
            map(&mappings, live[4], &live).err(),
            Some(SyscallError::QuotaExceeded)
        );
        assert_eq!(space.refs(), 5, "a refusal keeps no reference");
        let mut taken: Vec<Place> = core::iter::from_fn(|| mappings.take()).collect();
        taken.sort_by_key(|p| p.va);
        assert_eq!(taken, live[..MMIO_MAPPINGS]);
    }

    // The defects caught: a record kept for a mapping that is gone, so that an
    // object can be mapped four times in all; one given up while its mapping
    // has a page; or a reference on its address space that is leaked.
    #[test]
    fn a_mapping_that_is_gone_gives_up_its_record()
    {
        let mappings = MmioMappings::new();
        let (old, new) = (Space::new(), Space::new());
        let first: Vec<Place> = (0..4).map(|i| old.at(VA + i * 0x1000)).collect();
        for &place in &first
        {
            drop(map(&mappings, place, &first).unwrap());
        }
        for gone in 0..4
        {
            let live: Vec<Place> = first[gone + 1..]
                .iter()
                .copied()
                .chain((0..gone as u64).map(|i| new.at(VA + i * 0x1000)))
                .collect();
            drop(map(&mappings, new.at(VA + gone as u64 * 0x1000), &live).unwrap());
            assert_eq!(old.refs(), 4 - gone as u32);
            assert_eq!(new.refs(), 2 + gone as u32);
        }
    }

    // The defect caught: a record taken from a map that has mapped no page yet,
    // whose pages the free of the object would then miss.
    #[test]
    fn a_map_in_progress_keeps_its_record()
    {
        let mappings = MmioMappings::new();
        let space = Space::new();
        let held: Vec<_> = (0..4)
            .map(|i| map(&mappings, space.at(VA + i * 0x1000), &[]).unwrap())
            .collect();
        assert_eq!(
            map(&mappings, space.at(0x1000), &[]).err(),
            Some(SyscallError::QuotaExceeded),
            "no mapping has a page, but each is being made"
        );
        drop(held);
        drop(map(&mappings, space.at(0x1000), &[]).unwrap());
    }

    // The defect caught: a map that uses a record while another map checks it,
    // and has ended by the time the check says that no page was left.
    #[test]
    fn a_map_during_a_check_keeps_its_record()
    {
        let mappings = MmioMappings::new();
        let space = Space::new();
        let first = space.at(VA);
        for i in 0..4
        {
            drop(map(&mappings, space.at(VA + i * 0x1000), &[]).unwrap());
        }
        for in_flight in [false, true]
        {
            let kept = RefCell::new(None);
            // SAFETY: as in `map`.
            let r = unsafe {
                mappings.begin(
                    space.at(0x1000),
                    |old| {
                        if old != first
                        {
                            return true;
                        }
                        let guard = map(&mappings, first, &[]).unwrap();
                        if in_flight
                        {
                            *kept.borrow_mut() = Some(guard);
                        }
                        // No page was there when this check looked.
                        false
                    },
                    drop_reference,
                )
            };
            assert_eq!(r.err(), Some(SyscallError::QuotaExceeded));
            assert_eq!(space.refs(), 5);
        }
        // The next check finds the record unused.
        drop(map(&mappings, space.at(0x1000), &[]).unwrap());
    }

    // The defects caught: two maps that check, and both give up, one record; or
    // a check that never ends, because each record it frees is taken by
    // another map.
    #[test]
    fn two_maps_check_different_records()
    {
        let mappings = MmioMappings::new();
        let space = Space::new();
        for i in 0..4
        {
            drop(map(&mappings, space.at(VA + i * 0x1000), &[]).unwrap());
        }
        let checks = Cell::new(0u64);
        let others = RefCell::new(Vec::new());
        let check = |old: Place| {
            let n = checks.get() + 1;
            checks.set(n);
            // Another map comes at each check, takes a record of its own, and
            // is still at work.
            let theirs = |also: Place| {
                assert_ne!(also, old, "one record checked twice");
                false
            };
            // SAFETY: as in `map`.
            let other = unsafe { mappings.begin(space.at(0x10_0000 * n), theirs, drop_reference) };
            others.borrow_mut().push(other.unwrap());
            false
        };
        // SAFETY: as in `map`.
        let r = unsafe { mappings.begin(space.at(0x1000), check, drop_reference) };
        let _held = r.unwrap();
        assert!(checks.get() <= MMIO_MAPPINGS as u64);
        assert_eq!(space.refs(), 5, "one reference a record");
    }

    // The defect caught: a full address-space count that leaves a record behind.
    #[test]
    fn an_address_space_at_its_limit_is_not_recorded()
    {
        let mappings = MmioMappings::new();
        let space = Space::new();
        // SAFETY: the header was written by `new`.
        let count = unsafe { &(*space.0.as_ptr()).header.ref_count };
        count.store(super::super::object::REF_COUNT_LIMIT, Ordering::Relaxed);
        assert_eq!(
            map(&mappings, space.at(VA), &[]).err(),
            Some(SyscallError::QuotaExceeded)
        );
        assert_eq!(mappings.take(), None);
    }
}
