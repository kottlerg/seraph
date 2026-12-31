// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/iommu_restart.rs

//! devmgr's restart of the IOMMU driver: whether it starts the driver again
//! after a death, and the records it keeps to rebuild, under the new
//! instance, the translation the dead one served
//! (`docs/device-management.md` § IOMMU Driver Restart).
//!
//! devmgr records each domain the driver attached ([`Domains`]: its handle,
//! unit, requester ID and domain ID) and, on VT-d, the interrupt remapping
//! table it set up and each entry it wrote ([`Remaps`]). The new instance is
//! given the same handles and domain IDs, so the records devmgr keeps by
//! handle (`dma::DmaTable`) stand unchanged, and the units' caches, tagged
//! by domain ID, hold no translation of another domain in the interval
//! between the first entry the commit swaps and the invalidation that ends
//! it. A dead instance's DMA hold is released only once a new instance has
//! committed its tables ([`Holds`]): until then the units may walk the dead
//! instance's pages. How one device's replay ends ([`replay_device`]): its
//! domain rebuilt, absent from the new tables, or neither (attached and not
//! blocked again, or answered under another name), which ends the attempt, is
//! decided here over the calls devmgr's control thread makes on the new
//! instance ([`ReplayCalls`]), and an absent domain is forgotten only once the
//! attempt commits ([`Outcome`]). After a sleep the driver is brought back by
//! attempts of another kind, and what each comes to for the drivers above it is
//! decided by [`after_sleep`].

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

use driver_binding::resources::MAX_IOMMU_UNITS;
use ipc::reply::Fault;
use syscall_abi::EXIT_FAULT_BASE;

use crate::phase::Iommu;
use crate::restart::Death;

/// Why the IOMMU driver is not restarted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal
{
    /// It exited with a code of its own: it decided to stop serving.
    Exited,
    /// devmgr does not hold what a restart needs: the driver's image, its
    /// units' register caps and anchors.
    NotKept,
    /// Its restart budget for the window is spent.
    BudgetSpent,
}

impl fmt::Display for Refusal
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        f.write_str(match self
        {
            Self::Exited => "it exited",
            Self::NotKept => "devmgr does not hold what its restart needs",
            Self::BudgetSpent => "its restart budget for this window is spent",
        })
    }
}

/// Whether the death of the IOMMU driver, `death`, may be followed by a
/// restart: a fault or a kill (`EXIT_FAULT_BASE` and above, read from
/// [`Death::reason`], the reason procmgr gives the process) may, an exit of
/// its own may not.
///
/// # Errors
/// [`Refusal::Exited`].
pub fn after_death(death: Death) -> Result<(), Refusal>
{
    if death.reason() < EXIT_FAULT_BASE
    {
        return Err(Refusal::Exited);
    }
    Ok(())
}

/// Whether a restart attempt starts: devmgr holds what it needs (`kept`),
/// and `charge`, which charges one restart to the driver's budget and
/// returns whether the budget had room, succeeds. `charge` is called only
/// when devmgr holds what the restart needs.
///
/// # Errors
/// [`Refusal::NotKept`] or [`Refusal::BudgetSpent`].
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`kept` is data: whether devmgr's restart records are present"
)]
pub fn attempt(kept: bool, charge: impl FnOnce() -> bool) -> Result<(), Refusal>
{
    if !kept
    {
        return Err(Refusal::NotKept);
    }
    if !charge()
    {
        return Err(Refusal::BudgetSpent);
    }
    Ok(())
}

/// What devmgr's control thread does for one attempt to bring the IOMMU driver
/// back after a sleep ([`after_sleep`]).
pub trait Rebuild
{
    /// The driver has failed closed, before the sleep or in it.
    fn failed(&self) -> bool;
    /// Every interrupt names an entry of a table the driver serves.
    fn remaps(&self) -> bool;
    /// No attempt was made since the sleep.
    fn first(&self) -> bool;
    /// End the instance that served before the sleep, whatever its state, and
    /// take a restart posted for it.
    fn end_serving(&mut self);
    /// devmgr holds what an instance is started from.
    fn kept(&self) -> bool;
    /// Charge a restart to the driver's budget; whether it had room.
    fn charge(&mut self) -> bool;
    /// Start an instance to rebuild the units, replay devmgr's records into it
    /// and have it commit: the badge and domain handle of each device
    /// whose domain it did not rebuild, or `None` when it did not commit.
    fn start(&mut self) -> Option<Vec<(u64, u64)>>;
    /// Withdraw, without a restart, the driver of the device `badge`.
    fn withdraw(&mut self, badge: u64);
    /// Refuse every later call of the driver, for `why`, and withdraw every
    /// confined device's driver.
    fn fail_closed(&mut self, why: Refusal);
    /// Refuse every later call of the driver, for `why`, and withdraw nothing.
    fn fail(&mut self, why: Refusal);
}

/// One attempt to bring the IOMMU driver back after a sleep
/// (`docs/power-management.md` § After the wake), and what follows from it.
/// The first is charged to no budget, each later one to the driver's. The
/// driver of each device whose domain is not rebuilt is withdrawn before the
/// answer. When no attempt may follow a failed one, every confined device's
/// is; and where interrupts are remapped none is, since no interrupt has a
/// route any more.
pub fn after_sleep(devmgr: &mut impl Rebuild) -> Iommu
{
    let lost = if devmgr.remaps()
    {
        Iommu::NoInterruptRoute
    }
    else
    {
        Iommu::Settled
    };
    if devmgr.failed()
    {
        return lost;
    }
    let first = devmgr.first();
    if first
    {
        devmgr.end_serving();
    }
    let kept = devmgr.kept();
    if let Err(why) = attempt(kept, || first || devmgr.charge())
    {
        if lost == Iommu::NoInterruptRoute
        {
            devmgr.fail(why);
        }
        else
        {
            devmgr.fail_closed(why);
        }
        return lost;
    }
    let Some(not_rebuilt) = devmgr.start()
    else
    {
        return Iommu::Again;
    };
    for (badge, _) in not_rebuilt
    {
        devmgr.withdraw(badge);
    }
    Iommu::Settled
}

/// Each unit's IOVA width, by the unit's index in the driver, as an instance
/// of the driver reported it (`QUERY_UNIT`); a unit no instance has reported
/// has none, and no device behind it is given a mapping.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Widths([Option<u8>; MAX_IOMMU_UNITS]);

impl Widths
{
    /// The width of the unit `unit`; `None` when none was reported.
    #[must_use]
    pub fn get(&self, unit: usize) -> Option<u8>
    {
        self.0.get(unit).copied().flatten()
    }

    /// Record the width `bits` a driver replied for the unit `unit`, one of
    /// the at most [`MAX_IOMMU_UNITS`] it was handed.
    ///
    /// # Errors
    /// [`Fault::Malformed`] for a width no unit translates: 0, or more than
    /// the 64 bits of an address.
    pub fn report(&mut self, unit: usize, bits: u64) -> Result<(), Fault>
    {
        let width = u8::try_from(bits)
            .ok()
            .filter(|w| (1..=64).contains(w))
            .ok_or(Fault::Malformed)?;
        if let Some(slot) = self.0.get_mut(unit)
        {
            *slot = Some(width);
        }
        Ok(())
    }

    /// Whether a restarted instance that reported `now` drives the same
    /// units: it reports every width known, the same. A unit with no width
    /// known holds no mapping the instance could fail to reach.
    #[must_use]
    pub fn agrees_with(&self, now: &Self) -> bool
    {
        self.0
            .iter()
            .zip(&now.0)
            .all(|(known, now)| known.is_none() || known == now)
    }

    /// Take from `now`, which the instance that serves from now on reported,
    /// the width of each unit none is known for.
    pub fn learn(&mut self, now: &Self)
    {
        for (known, now) in self.0.iter_mut().zip(now.0)
        {
            *known = known.or(now);
        }
    }
}

/// One domain the IOMMU driver attached: a function of one unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Domain
{
    /// The handle `ATTACH` returned, which every later request names.
    pub handle: u64,
    /// The unit's index in the driver.
    pub unit: usize,
    /// The function's requester ID (`ipc::iommu_labels::requester_id`).
    pub rid: u64,
    /// The domain ID its translations are tagged with on the unit.
    pub did: u64,
}

/// The domains the IOMMU driver holds, by handle.
#[derive(Debug, Default)]
pub struct Domains
{
    domains: Vec<Domain>,
}

impl Domains
{
    /// No domain.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            domains: Vec::new(),
        }
    }

    /// Record `domain`, replacing a domain recorded under its handle.
    ///
    /// # Errors
    /// The record cannot grow; nothing changes.
    pub fn record(&mut self, domain: Domain) -> Result<(), alloc::collections::TryReserveError>
    {
        if let Some(d) = self.domains.iter_mut().find(|d| d.handle == domain.handle)
        {
            *d = domain;
            return Ok(());
        }
        self.domains.try_reserve(1)?;
        self.domains.push(domain);
        Ok(())
    }

    /// The domain an `ATTACH` of the function `rid` of unit `unit`, naming the
    /// handle `named` and leaving the domain ID to the driver, gave it, from
    /// the `reply`'s handle and domain ID. Not recorded yet ([`Self::record`]).
    ///
    /// # Errors
    /// [`Fault::Malformed`] for a reply the protocol does not allow: another
    /// handle than `named`, domain ID 0, which a unit in caching mode
    /// reserves, or a domain ID another recorded domain of the unit holds.
    /// Recorded, the first would replace another function's domain, and the
    /// others would have a restart replay two functions under one tag of the
    /// unit's caches.
    pub fn attached(
        &self,
        unit: usize,
        rid: u64,
        named: u64,
        reply: [u64; 2],
    ) -> Result<Domain, Fault>
    {
        let [handle, did] = reply;
        let held = self.domains.iter().any(|d| d.unit == unit && d.did == did);
        if handle != named || did == 0 || held
        {
            return Err(Fault::Malformed);
        }
        Ok(Domain {
            handle,
            unit,
            rid,
            did,
        })
    }

    /// Forget the domain `handle`, blocked or never attached.
    pub fn forget(&mut self, handle: u64)
    {
        self.domains.retain(|d| d.handle != handle);
    }

    /// The domain recorded under `handle`.
    #[must_use]
    pub fn get(&self, handle: u64) -> Option<Domain>
    {
        self.domains.iter().find(|d| d.handle == handle).copied()
    }
}

/// The calls a device's replay makes on a restarted instance of the IOMMU
/// driver; devmgr's control thread implements them over the instance's
/// endpoint.
pub trait ReplayCalls
{
    /// `ATTACH` the function of `domain` on its unit, naming its handle and
    /// domain ID; the handle and domain ID the instance replied.
    ///
    /// # Errors
    /// The instance's error label.
    fn attach(&mut self, domain: &Domain) -> Result<(u64, u64), u64>;

    /// Install the device's reserved ranges, interrupt files and mappings in
    /// the attached domain `domain` (`MAP_RESERVED`, `MAP_MSI`, `MAP_HELD`); the
    /// mappings installed.
    ///
    /// # Errors
    /// The first refusal's error label.
    fn fill(&mut self, domain: &Domain) -> Result<usize, u64>;

    /// `BLOCK` the domain `handle`; whether the instance accepted it.
    fn block(&mut self, handle: u64) -> bool;
}

/// What the replay of one confined device into a restarted instance left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replay
{
    /// Its domain is rebuilt, with this many mappings.
    Rebuilt(usize),
    /// It was refused, with this error label, and its domain is absent from
    /// the instance's staged tables: either the `ATTACH` was refused or the
    /// domain was blocked again, so the units block the device from the
    /// commit on. Once the attempt commits, devmgr forgets the domain
    /// ([`Outcome::committed`]) and withdraws the device's driver.
    Absent(u64),
    /// A step after the `ATTACH` was refused and so was the `BLOCK` that
    /// would undo it: the staged tables hold the domain with part of its
    /// mappings, so the attempt must not commit.
    Unblocked,
    /// The instance answered the `ATTACH` with another handle or domain ID
    /// than it named, which the protocol does not allow: what its staged
    /// tables hold is unknown, so the attempt must not commit. Nothing is
    /// blocked, since the handle replied can be another device's domain.
    Misnamed,
}

/// Replay one confined device, whose recorded domain is `domain` (`None`
/// when devmgr holds no record of it), through `calls`: `ATTACH` it under
/// its recorded handle and domain ID, then install what it may reach. A
/// refusal after the `ATTACH` blocks the domain again, so the device is absent
/// from the staged tables whichever step was refused; a reply naming another
/// handle or domain ID ends the attempt ([`Replay::Misnamed`]).
pub fn replay_device(domain: Option<Domain>, calls: &mut impl ReplayCalls) -> Replay
{
    use ipc::iommu_errors::INVALID_REQUEST;
    let Some(domain) = domain
    else
    {
        return Replay::Absent(INVALID_REQUEST);
    };
    let (handle, did) = match calls.attach(&domain)
    {
        Ok(reply) => reply,
        Err(code) => return Replay::Absent(code),
    };
    if (handle, did) != (domain.handle, domain.did)
    {
        return Replay::Misnamed;
    }
    let refused = match calls.fill(&domain)
    {
        Ok(mappings) => return Replay::Rebuilt(mappings),
        Err(code) => code,
    };
    if calls.block(domain.handle)
    {
        Replay::Absent(refused)
    }
    else
    {
        Replay::Unblocked
    }
}

/// A device's replay that ends its restart attempt ([`Outcome::add`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndsAttempt;

/// What the replay of every confined device into one restart attempt left,
/// kept until the attempt commits.
#[derive(Debug, Default)]
pub struct Outcome
{
    /// The domains rebuilt.
    pub domains: usize,
    /// The mappings installed again.
    pub mappings: usize,
    /// The device badge and domain handle of each device whose domain is
    /// absent from the instance's tables.
    absent: Vec<(u64, u64)>,
}

impl Outcome
{
    /// Count the replay of the device `badge`, whose domain is `handle`,
    /// which ended in `replay`.
    ///
    /// # Errors
    /// [`EndsAttempt`]: the domain is attached and not blocked again
    /// ([`Replay::Unblocked`]), the instance named another
    /// ([`Replay::Misnamed`]), or the record cannot grow.
    pub fn add(&mut self, badge: u64, handle: u64, replay: Replay) -> Result<(), EndsAttempt>
    {
        match replay
        {
            Replay::Rebuilt(mappings) =>
            {
                self.domains = self.domains.saturating_add(1);
                self.mappings = self.mappings.saturating_add(mappings);
                Ok(())
            }
            Replay::Absent(_) =>
            {
                self.absent.try_reserve(1).map_err(|_| EndsAttempt)?;
                self.absent.push((badge, handle));
                Ok(())
            }
            Replay::Unblocked | Replay::Misnamed => Err(EndsAttempt),
        }
    }

    /// The attempt committed, so its tables are the ones the units walk:
    /// forget from `domains` each domain absent from them, whose function the
    /// units now block, so a withdrawal finds it blocked and a later restart
    /// does not replay it. The badge and domain handle of each of those
    /// devices, whose drivers devmgr withdraws. An attempt that does not
    /// commit leaves the units on the tables before it, where those domains
    /// stand, and leaves the ledger as it was.
    pub fn committed(self, domains: &mut Domains) -> Vec<(u64, u64)>
    {
        for &(_, handle) in &self.absent
        {
            domains.forget(handle);
        }
        self.absent
    }
}

/// One interrupt remapping entry devmgr had the driver write
/// (`iommu_labels::REMAP_SET`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemapEntry
{
    /// The entry's handle in the table.
    pub handle: u16,
    /// The interrupt controller ID of the CPU it delivers to.
    pub apic_id: u32,
    /// The vector it delivers.
    pub vector: u8,
    /// Whether it is level-triggered.
    pub level: bool,
    /// The source ID of the one requester it admits.
    pub source: u16,
}

/// The interrupt remapping table every VT-d unit shares: devmgr's Memory cap
/// on it, which devmgr keeps for the boot, its entries, and whether its
/// destinations are 32-bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemapTable
{
    /// devmgr's cap on the table's pages.
    pub cap: u64,
    /// The table's entries (`iommu_labels::REMAP_SETUP`).
    pub entries: u64,
    /// Whether the driver was asked for 32-bit destinations.
    pub extended: bool,
}

/// The interrupt remapping devmgr set up through the driver: the table and
/// each entry written and not cleared since.
#[derive(Debug, Default)]
pub struct Remaps
{
    table: Option<RemapTable>,
    entries: Vec<RemapEntry>,
}

impl Remaps
{
    /// No table and no entry.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            table: None,
            entries: Vec::new(),
        }
    }

    /// Record the table remapping was turned on with.
    pub fn set_table(&mut self, table: RemapTable)
    {
        self.table = Some(table);
    }

    /// Forget the table and every entry, remapping having been turned off;
    /// the table's cap, for the caller to delete.
    pub fn take_table(&mut self) -> Option<u64>
    {
        self.entries.clear();
        self.table.take().map(|t| t.cap)
    }

    /// The table remapping is on with.
    #[must_use]
    pub fn table(&self) -> Option<RemapTable>
    {
        self.table
    }

    /// Record `entry`, replacing what its handle held.
    ///
    /// # Errors
    /// The record cannot grow; nothing changes.
    pub fn set(&mut self, entry: RemapEntry) -> Result<(), alloc::collections::TryReserveError>
    {
        if let Some(e) = self.entries.iter_mut().find(|e| e.handle == entry.handle)
        {
            *e = entry;
            return Ok(());
        }
        self.entries.try_reserve(1)?;
        self.entries.push(entry);
        Ok(())
    }

    /// Forget the entry `handle`, cleared.
    pub fn clear(&mut self, handle: u16)
    {
        self.entries.retain(|e| e.handle != handle);
    }

    /// The entry at `index` among those written and not cleared; `None` past
    /// the last. A restart writes them one at a time from here, so it copies
    /// none.
    #[must_use]
    pub fn entry(&self, index: usize) -> Option<RemapEntry>
    {
        self.entries.get(index).copied()
    }
}

/// The DMA holds of the IOMMU driver's dead instances: each instance's pages
/// may be walked by a unit until a later instance has committed its own
/// tables, so every dead instance's hold is released at the first commit
/// after its death, and none before.
#[derive(Debug)]
pub struct Holds<T>
{
    dead: Vec<T>,
}

impl<T> Default for Holds<T>
{
    fn default() -> Self
    {
        Self { dead: Vec::new() }
    }
}

impl<T> Holds<T>
{
    /// Keep the hold of an instance that died, or one devmgr destroyed after
    /// it may have touched a unit.
    ///
    /// # Errors
    /// The record cannot grow: `hold` is handed back, for the caller to keep
    /// for the boot.
    pub fn keep(&mut self, hold: T) -> Result<(), T>
    {
        if self.dead.try_reserve(1).is_err()
        {
            return Err(hold);
        }
        self.dead.push(hold);
        Ok(())
    }

    /// A new instance has committed its tables: every hold kept so far, for
    /// the caller to release.
    pub fn committed(&mut self) -> Vec<T>
    {
        core::mem::take(&mut self.dead)
    }

    /// How many holds are kept.
    #[must_use]
    pub fn len(&self) -> usize
    {
        self.dead.len()
    }

    /// Whether no hold is kept.
    #[must_use]
    pub fn is_empty(&self) -> bool
    {
        self.dead.is_empty()
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::phase::{self, Answer, Kept, Machine, NotQuiet, Phase, Suspended};
    use crate::withdrawal::Clear;

    /// A fake restarted instance: the replies it gives and the calls it saw.
    struct Fake
    {
        attach: Result<(u64, u64), u64>,
        fill: Result<usize, u64>,
        block: bool,
        filled: bool,
        blocked: Vec<u64>,
    }

    impl Fake
    {
        fn serving(domain: Domain) -> Self
        {
            Self {
                attach: Ok((domain.handle, domain.did)),
                fill: Ok(3),
                block: true,
                filled: false,
                blocked: Vec::new(),
            }
        }
    }

    impl ReplayCalls for Fake
    {
        fn attach(&mut self, _domain: &Domain) -> Result<(u64, u64), u64>
        {
            self.attach
        }

        fn fill(&mut self, _domain: &Domain) -> Result<usize, u64>
        {
            self.filled = true;
            self.fill
        }

        fn block(&mut self, handle: u64) -> bool
        {
            self.blocked.push(handle);
            self.block
        }
    }

    const REPLAYED: Domain = Domain {
        handle: 7,
        unit: 0,
        rid: 0x18,
        did: 3,
    };
    const OUT_OF_RESOURCES: u64 = ipc::iommu_errors::OUT_OF_RESOURCES;

    fn ledger() -> Domains
    {
        let mut domains = Domains::new();
        domains.record(REPLAYED).unwrap();
        domains
    }

    #[test]
    fn a_replayed_device_is_rebuilt_and_kept_in_the_ledger()
    {
        let mut fake = Fake::serving(REPLAYED);
        let replay = replay_device(Some(REPLAYED), &mut fake);
        assert_eq!(replay, Replay::Rebuilt(3));
        assert_eq!(fake.blocked, []);
        let mut domains = ledger();
        let mut outcome = Outcome::default();
        outcome.add(1, REPLAYED.handle, replay).unwrap();
        assert_eq!((outcome.domains, outcome.mappings), (1, 3));
        assert_eq!(outcome.committed(&mut domains), Vec::new());
        assert_eq!(domains.get(REPLAYED.handle), Some(REPLAYED));
    }

    /// Commit an attempt whose one replay ended in `replay`: the devices
    /// withdrawn, and whether the ledger still holds the domain.
    fn commit_one(replay: Replay) -> (Vec<(u64, u64)>, bool)
    {
        let mut domains = ledger();
        let mut outcome = Outcome::default();
        outcome.add(9, REPLAYED.handle, replay).unwrap();
        let withdrawn = outcome.committed(&mut domains);
        (withdrawn, domains.get(REPLAYED.handle).is_some())
    }

    #[test]
    fn a_refused_attach_leaves_the_device_absent_and_forgotten()
    {
        let mut fake = Fake::serving(REPLAYED);
        fake.attach = Err(OUT_OF_RESOURCES);
        let replay = replay_device(Some(REPLAYED), &mut fake);
        assert_eq!(replay, Replay::Absent(OUT_OF_RESOURCES));
        assert!(
            !fake.filled,
            "nothing is installed in a domain not attached"
        );
        assert_eq!(fake.blocked, [], "a domain not attached needs no block");
        assert_eq!(commit_one(replay), (vec![(9, REPLAYED.handle)], false));
    }

    #[test]
    fn a_refusal_after_the_attach_blocks_the_domain_before_the_commit()
    {
        let mut fake = Fake::serving(REPLAYED);
        fake.fill = Err(OUT_OF_RESOURCES);
        let replay = replay_device(Some(REPLAYED), &mut fake);
        assert_eq!(replay, Replay::Absent(OUT_OF_RESOURCES));
        assert_eq!(fake.blocked, [REPLAYED.handle]);
        assert_eq!(commit_one(replay), (vec![(9, REPLAYED.handle)], false));
    }

    #[test]
    fn an_attach_naming_another_domain_ends_the_attempt_and_blocks_no_domain()
    {
        for reply in [
            (REPLAYED.handle + 1, REPLAYED.did),
            (REPLAYED.handle, REPLAYED.did + 1),
        ]
        {
            let mut fake = Fake::serving(REPLAYED);
            fake.attach = Ok(reply);
            let replay = replay_device(Some(REPLAYED), &mut fake);
            assert_eq!(replay, Replay::Misnamed);
            assert!(
                !fake.filled,
                "nothing is installed in a domain the replay did not ask for"
            );
            assert_eq!(
                fake.blocked,
                [],
                "the handle replied can be another device's, already rebuilt"
            );
            let mut outcome = Outcome::default();
            assert_eq!(outcome.add(9, REPLAYED.handle, replay), Err(EndsAttempt));
        }
    }

    /// Widths of which unit 0 reported `first` and unit 1 `second`.
    fn widths(first: Option<u64>, second: Option<u64>) -> Widths
    {
        let mut widths = Widths::default();
        for (unit, bits) in [first, second].into_iter().enumerate()
        {
            if let Some(bits) = bits
            {
                assert_eq!(widths.report(unit, bits), Ok(()));
            }
        }
        widths
    }

    // Defect caught: a unit the boot instance died before reporting is kept
    // as one of width 0, so every restarted instance reports another width and
    // no restart succeeds.
    #[test]
    fn a_unit_no_instance_reported_is_learned_from_the_one_that_serves()
    {
        let mut known = widths(Some(39), None);
        let now = widths(Some(39), Some(48));
        assert_eq!(known.get(1), None);
        assert!(known.agrees_with(&now));
        known.learn(&now);
        assert_eq!((known.get(0), known.get(1)), (Some(39), Some(48)));
    }

    #[test]
    fn a_restarted_instance_must_report_every_known_width_again()
    {
        let known = widths(Some(39), Some(48));
        assert!(known.agrees_with(&known));
        assert!(!known.agrees_with(&widths(Some(39), Some(39))));
        assert!(!known.agrees_with(&widths(Some(39), None)));
    }

    #[test]
    fn a_width_no_unit_translates_is_malformed()
    {
        let mut widths = Widths::default();
        for bits in [0, 65, 256 + 39, u64::MAX]
        {
            assert_eq!(widths.report(0, bits), Err(Fault::Malformed), "{bits}");
        }
        assert_eq!(widths, Widths::default());
        assert_eq!(widths.report(0, 64), Ok(()));
        assert_eq!(widths.get(0), Some(64));
    }

    // Defect caught: a reply that names another function's handle or domain ID
    // is recorded, so the ledger loses that function's domain, or a restart
    // replays two functions under one domain ID.
    #[test]
    fn an_attach_reply_is_taken_only_for_the_handle_named_and_a_free_domain_id()
    {
        let domains = ledger();
        let (named, unit) = (REPLAYED.handle + 1, REPLAYED.unit);
        let attached = |unit, reply| domains.attached(unit, 0x20, named, reply);
        let given = |unit, did| {
            Ok(Domain {
                handle: named,
                unit,
                rid: 0x20,
                did,
            })
        };
        assert_eq!(attached(unit, [named, 4]), given(unit, 4));
        assert_eq!(
            attached(unit + 1, [named, REPLAYED.did]),
            given(unit + 1, REPLAYED.did),
            "domain IDs are each unit's own"
        );
        for reply in [
            [REPLAYED.handle, 4],
            [named + 1, 4],
            [0, 4],
            [named, 0],
            [named, REPLAYED.did],
        ]
        {
            assert_eq!(attached(unit, reply), Err(Fault::Malformed), "{reply:?}");
        }
    }

    #[test]
    fn a_refused_block_after_a_refusal_ends_the_attempt_and_keeps_the_ledger()
    {
        let mut fake = Fake::serving(REPLAYED);
        fake.fill = Err(OUT_OF_RESOURCES);
        fake.block = false;
        let replay = replay_device(Some(REPLAYED), &mut fake);
        assert_eq!(replay, Replay::Unblocked);
        let mut outcome = Outcome::default();
        assert_eq!(outcome.add(9, REPLAYED.handle, replay), Err(EndsAttempt));
    }

    #[test]
    fn an_attempt_that_does_not_commit_leaves_the_ledger_as_it_was()
    {
        let domains = ledger();
        let mut outcome = Outcome::default();
        outcome
            .add(9, REPLAYED.handle, Replay::Absent(OUT_OF_RESOURCES))
            .unwrap();
        drop(outcome);
        assert_eq!(domains.get(REPLAYED.handle), Some(REPLAYED));
    }

    #[test]
    fn a_device_with_no_recorded_domain_makes_no_call()
    {
        let mut fake = Fake::serving(REPLAYED);
        fake.attach = Err(OUT_OF_RESOURCES);
        assert_eq!(
            replay_device(None, &mut fake),
            Replay::Absent(ipc::iommu_errors::INVALID_REQUEST)
        );
        assert!(!fake.filled);
        assert_eq!(fake.blocked, []);
    }

    #[test]
    fn only_a_fault_or_a_kill_is_followed_by_a_restart()
    {
        let posted = |reason| Death {
            posted: reason,
            answer: None,
        };
        assert_eq!(after_death(posted(0)), Err(Refusal::Exited));
        assert_eq!(
            after_death(posted(EXIT_FAULT_BASE - 1)),
            Err(Refusal::Exited)
        );
        assert_eq!(after_death(posted(EXIT_FAULT_BASE)), Ok(()));
        assert_eq!(after_death(posted(u64::MAX)), Ok(()));
    }

    #[test]
    fn the_restart_follows_the_reason_procmgr_gives_the_process()
    {
        use ipc::procmgr_process_state::EXITED;

        // The main thread's sys_thread_exit posted 0; another thread's fault
        // ended the process.
        let fault = Death {
            posted: 0,
            answer: Some((EXITED, EXIT_FAULT_BASE + 14)),
        };
        assert_eq!(after_death(fault), Ok(()));
        let exited = Death {
            posted: EXIT_FAULT_BASE + 14,
            answer: Some((EXITED, 0)),
        };
        assert_eq!(after_death(exited), Err(Refusal::Exited));
    }

    #[test]
    fn an_attempt_needs_the_records_and_is_charged_only_then()
    {
        let mut charged = false;
        assert_eq!(
            attempt(false, || {
                charged = true;
                true
            }),
            Err(Refusal::NotKept)
        );
        assert!(!charged, "a refused attempt charges nothing");
        assert_eq!(attempt(true, || false), Err(Refusal::BudgetSpent));
        assert_eq!(attempt(true, || true), Ok(()));
    }

    #[test]
    fn a_domain_is_recorded_once_per_handle_and_forgotten_by_handle()
    {
        let mut domains = Domains::new();
        let first = Domain {
            handle: 1,
            unit: 0,
            rid: 0x20,
            did: 1,
        };
        domains.record(first).unwrap();
        domains
            .record(Domain {
                handle: 2,
                unit: 1,
                rid: 0x28,
                did: 1,
            })
            .unwrap();
        let replaced = Domain { did: 7, ..first };
        domains.record(replaced).unwrap();
        assert_eq!(domains.get(1), Some(replaced));
        domains.forget(1);
        assert_eq!(domains.get(1), None);
        assert_eq!(domains.get(2).map(|d| d.unit), Some(1));
    }

    #[test]
    fn a_remapping_entry_is_replaced_by_handle_and_turning_remapping_off_forgets_every_one()
    {
        let mut remaps = Remaps::new();
        let entry = RemapEntry {
            handle: 3,
            apic_id: 0,
            vector: 0x40,
            level: false,
            source: 0x20,
        };
        remaps.set_table(RemapTable {
            cap: 9,
            entries: 256,
            extended: true,
        });
        remaps.set(entry).unwrap();
        remaps
            .set(RemapEntry {
                vector: 0x41,
                ..entry
            })
            .unwrap();
        remaps.set(RemapEntry { handle: 4, ..entry }).unwrap();
        assert_eq!(remaps.entry(2), None);
        assert_eq!(remaps.entry(0).map(|e| e.vector), Some(0x41));
        remaps.clear(4);
        assert!(remaps.entry(0).is_some());
        assert_eq!(remaps.entry(1), None);
        assert_eq!(remaps.take_table(), Some(9));
        assert_eq!(remaps.entry(0), None);
        assert_eq!(remaps.table(), None);
    }

    // Defect caught: a hold released before a later instance commits frees
    // pages a unit still walks.
    #[test]
    fn every_dead_hold_is_released_at_the_first_commit_after_it_and_none_before()
    {
        let mut holds = Holds::default();
        holds.keep(1).unwrap();
        // A restart attempt that fails after it started keeps its own.
        holds.keep(2).unwrap();
        assert_eq!(holds.len(), 2);
        assert_eq!(holds.committed(), [1, 2]);
        assert!(holds.is_empty());
        holds.keep(3).unwrap();
        assert_eq!(holds.committed(), [3]);
    }

    /// A machine that has slept, its IOMMU's attempts scripted. Device 3 is the
    /// root disk, 5 another confined device that is kept, 9 an unconfined one.
    struct Woken
    {
        did: Vec<Did>,
        remaps: bool,
        failed: bool,
        kept: bool,
        /// Attempts the budget has room for, the first not counted.
        budget: usize,
        attempts: usize,
        /// Attempts that fail before one commits.
        fails: usize,
        /// Devices the instance that commits does not rebuild.
        not_rebuilt: Vec<u64>,
        served: Vec<u64>,
    }

    const CONFINED: [u64; 2] = [3, 5];

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Did
    {
        EndServing,
        Charge,
        Start,
        Commit,
        Withdraw(u64),
        FailClosed(Refusal),
        Fail(Refusal),
        Resume(u64),
    }

    impl Woken
    {
        fn new(fails: usize) -> Self
        {
            Self {
                did: Vec::new(),
                remaps: false,
                failed: false,
                kept: true,
                budget: 2,
                attempts: 0,
                fails,
                not_rebuilt: Vec::new(),
                served: vec![3, 5, 9],
            }
        }
    }

    impl Rebuild for Woken
    {
        fn failed(&self) -> bool
        {
            self.failed
        }

        fn remaps(&self) -> bool
        {
            self.remaps
        }

        fn first(&self) -> bool
        {
            self.attempts == 0
        }

        fn end_serving(&mut self)
        {
            self.did.push(Did::EndServing);
        }

        fn kept(&self) -> bool
        {
            self.kept
        }

        fn charge(&mut self) -> bool
        {
            self.did.push(Did::Charge);
            let room = self.budget > 0;
            self.budget = self.budget.saturating_sub(1);
            room
        }

        fn start(&mut self) -> Option<Vec<(u64, u64)>>
        {
            self.did.push(Did::Start);
            self.attempts += 1;
            if self.attempts <= self.fails
            {
                return None;
            }
            self.did.push(Did::Commit);
            Some(self.not_rebuilt.iter().map(|&badge| (badge, 1)).collect())
        }

        fn withdraw(&mut self, badge: u64)
        {
            self.did.push(Did::Withdraw(badge));
            self.served.retain(|&served| served != badge);
        }

        fn fail_closed(&mut self, why: Refusal)
        {
            self.did.push(Did::FailClosed(why));
            self.failed = true;
            self.served.retain(|served| !CONFINED.contains(served));
        }

        fn fail(&mut self, why: Refusal)
        {
            self.did.push(Did::Fail(why));
            self.failed = true;
        }
    }

    impl Machine for Woken
    {
        type Id = u64;

        fn withdraw(&mut self, _id: u64) {}

        fn clear(&self) -> Option<Clear>
        {
            Some(crate::withdrawal::clear())
        }

        fn suspend(&mut self, _id: u64, _clear: &Clear) -> Suspended
        {
            Suspended::Quiet { alarm: false }
        }

        fn quiet(&mut self, _clear: &Clear) -> Result<(), NotQuiet>
        {
            Ok(())
        }

        fn undo(&mut self) {}

        fn restore(&mut self) {}

        fn iommu(&mut self) -> Iommu
        {
            after_sleep(self)
        }

        fn resume(&mut self, id: u64) -> bool
        {
            let serves = self.served.contains(&id);
            if serves
            {
                self.did.push(Did::Resume(id));
            }
            serves
        }

        fn died(&mut self, id: u64) -> bool
        {
            id == 3
        }
    }

    /// Take the phase over `woken` through its steps to the wake's last answer.
    fn wake(woken: &mut Woken) -> Result<Answer, phase::Refusal>
    {
        const OWNER: u64 = 1;
        let drivers = [
            (3, Some(Kept::Block)),
            (5, Some(Kept::Tpm)),
            (9, Some(Kept::Rtc)),
        ];
        let mut phase = Phase::new(OWNER, drivers.into_iter()).unwrap();
        while phase.sleep_step(OWNER, woken).unwrap() == Answer::More
        {}
        loop
        {
            match phase.wake_step(OWNER, woken)
            {
                Ok(Answer::More) =>
                {}
                end => return end,
            }
        }
    }

    const AWAKE: Result<Answer, phase::Refusal> = Ok(Answer::Done { alarm: false });

    // Defect caught: a driver resumed on a unit whose tables are not committed,
    // or a wake that gives up, or charges the budget, where an attempt is free.
    #[test]
    fn no_driver_is_resumed_before_an_attempt_after_the_sleep_commits()
    {
        for remaps in [false, true]
        {
            let mut woken = Woken::new(2);
            woken.remaps = remaps;
            assert_eq!(wake(&mut woken), AWAKE);
            assert_eq!(
                woken.did,
                [
                    Did::EndServing,
                    Did::Start,
                    Did::Charge,
                    Did::Start,
                    Did::Charge,
                    Did::Start,
                    Did::Commit,
                    Did::Resume(3),
                    Did::Resume(5),
                    Did::Resume(9),
                ]
            );
        }
    }

    // Defect caught: a device the new tables block resumed.
    #[test]
    fn a_device_not_rebuilt_after_the_sleep_is_withdrawn_before_any_resume()
    {
        let mut woken = Woken::new(0);
        woken.remaps = true;
        woken.not_rebuilt = vec![5];
        assert_eq!(wake(&mut woken), AWAKE);
        assert_eq!(
            woken.did,
            [
                Did::EndServing,
                Did::Start,
                Did::Commit,
                Did::Withdraw(5),
                Did::Resume(3),
                Did::Resume(9),
            ]
        );
    }

    // Defect caught: a confined device given its bus back with no unit behind
    // it, or a machine that goes on without the disk it lost.
    #[test]
    fn a_driver_that_cannot_be_started_after_the_sleep_fails_closed()
    {
        let mut woken = Woken::new(usize::MAX);
        assert_eq!(wake(&mut woken), Ok(Answer::RootLost));
        assert_eq!(woken.attempts, 3, "the free attempt and the budget's two");
        assert_eq!(
            woken.did.last(),
            Some(&Did::FailClosed(Refusal::BudgetSpent))
        );

        let mut woken = Woken::new(0);
        woken.kept = false;
        assert_eq!(wake(&mut woken), Ok(Answer::RootLost));
        assert_eq!(
            woken.did,
            [Did::EndServing, Did::FailClosed(Refusal::NotKept)]
        );
    }

    // Defect caught: a machine whose interrupts have no route taken for a woken
    // one, whose drivers then wait on interrupts that do not come.
    #[test]
    fn a_driver_that_cannot_be_started_where_interrupts_are_remapped_ends_the_wake()
    {
        let mut woken = Woken::new(usize::MAX);
        woken.remaps = true;
        assert_eq!(wake(&mut woken), Err(phase::Refusal::NoInterruptRoute));
        assert_eq!(woken.did.last(), Some(&Did::Fail(Refusal::BudgetSpent)));
        assert_eq!(woken.served, [3, 5, 9], "nothing is withdrawn");
    }

    // Defect caught: a driver that decided to stop serving started again.
    #[test]
    fn a_driver_failed_before_the_sleep_is_not_started_after_it()
    {
        for (remaps, end) in [
            (false, AWAKE),
            (true, Err(phase::Refusal::NoInterruptRoute)),
        ]
        {
            let mut woken = Woken::new(0);
            woken.remaps = remaps;
            woken.failed = true;
            assert_eq!(wake(&mut woken), end);
            assert_eq!(woken.attempts, 0);
            assert!(!woken.did.contains(&Did::EndServing));
        }
    }
}
