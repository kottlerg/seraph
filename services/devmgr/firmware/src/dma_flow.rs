// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/dma_flow.rs

//! The order in which devmgr's DMA thread holds, installs, withdraws and lets
//! go of a mapping's frames, written over the calls it makes ([`Calls`]), so
//! host tests run it against a model of the IOMMU driver's deaths and
//! restarts, a device's withdrawal and a lender's revoke at each step.
//!
//! The invariant the order keeps: while the tables a unit walks, a dead
//! instance's included, map a mapping's frames, the frames' hold stands, so no
//! one else is given them. In each state of a mapping:
//!
//! - *Standing*: the hold is let go of only after an unmap finished or the
//!   device's withdrawal was settled ([`crate::dma::settle_withdrawal`]).
//! - *Its `UNMAP` in flight*: the row stays in the table, and a restart gives
//!   it to the next instance, until an instance that still serves has answered
//!   the `UNMAP`; the hold goes after that. An answer the instance's death
//!   overtook is not recorded, and the call is made again.
//! - *Either in flight as a system sleep takes the units*: the instance's
//!   answer is recorded as any other, so an abort, which gives the instance
//!   back with its tables, has no call to make again on it. A wake replaces the
//!   instance, as a death does.
//! - *Its `MAP` in flight*: a restart leaves the row out. The hold is let go
//!   of only when an instance that still serves refused the `MAP` with nothing
//!   installed, or never had it because the lender revoked the cap on its way,
//!   or none was called; an answer lost with its instance, and never had again
//!   from another, keeps it for the boot.
//! - *Its device withdrawn during either*: the hold is kept unless the
//!   `UNMAP` was answered, since the `BLOCK` lands at a point this thread does
//!   not see.
//!
//! So a restart may give the next instance each row it replays by the physical
//! base recorded with it, whether or not the lender has revoked the cap
//! (`docs/device-management.md` § IOMMU Driver Restart).

use ipc::{devmgr_dma_errors, iommu_errors};

use crate::dma::{Confinement, DmaTable, MapError, Mapping, PhysBase, UnmapError};
use crate::iommu_call::CallError;

/// What the DMA thread's work on a mapping calls: the table it shares with
/// the control thread, the hold space, the kernel's cap operations, and the
/// IOMMU driver.
pub trait Calls
{
    /// An instance of the IOMMU driver.
    type Instance: Copy;

    /// The IOMMU calls one request makes at most: each repeat follows the
    /// death of the instance the one before it reached.
    const ATTEMPTS: u32;

    /// Run `f` on the table with its lock held.
    fn table<R>(&self, f: impl FnOnce(&mut DmaTable) -> R) -> R;

    /// The physical base of the memory `cap` covers; `None` when the cap no
    /// longer answers, its lender having revoked it.
    fn base(&self, cap: u64) -> Option<PhysBase>;

    /// Delete devmgr's cap `cap`.
    fn delete(&self, cap: u64);

    /// Map the frames of `mapping`'s cap at its hold address.
    ///
    /// # Errors
    /// The `devmgr_dma_errors` code for the request. A refused hold can
    /// leave pages mapped; the caller unmaps the span ([`Self::unhold`]).
    fn hold(&self, mapping: &Mapping) -> Result<(), u64>;

    /// Unmap `mapping`'s frames from its hold address; whether they are
    /// unmapped.
    fn unhold(&self, mapping: &Mapping) -> bool;

    /// `mapping`, of the device `badge`, keeps its hold for the rest of the
    /// boot.
    fn kept(&self, badge: u64, mapping: &Mapping);

    /// The instance that serves, waited for while a restart runs or a sleep
    /// holds the units; `None` when none does.
    fn await_serving(&self) -> Option<Self::Instance>;

    /// Whether `to` still serves: devmgr knows of no death of it, and no wake
    /// has replaced it. One that rests for a sleep does. Called
    /// with the table's lock held, so that a restart reads the table only
    /// after what the caller records in it.
    fn serves(&self, to: Self::Instance) -> bool;

    /// Give the death watch of `to` the time to report its death, once a sleep
    /// that holds the units is over.
    fn await_death_report(&self, to: Self::Instance);

    /// Have `to` install a derivation of `mapping`'s cap in the domain
    /// `handle` (`iommu_labels::MAP`).
    ///
    /// # Errors
    /// [`CallError`]; nothing is installed, but for the code
    /// `HARDWARE_TIMEOUT`, after which the range may be.
    fn install(&self, to: Self::Instance, handle: u64, mapping: &Mapping) -> Result<(), CallError>;

    /// Have `to` remove the range at `device_addr` of the domain `handle`
    /// (`iommu_labels::UNMAP`).
    ///
    /// # Errors
    /// The `iommu_errors` code; the range may still be installed.
    fn remove(&self, to: Self::Instance, handle: u64, device_addr: u64) -> Result<(), u64>;
}

/// Map the `len` bytes of `cap` for the device `badge` with `access`: reserve
/// its device address, hold its frames, read their physical base, have the
/// IOMMU driver install it for a confined device, and commit it. The device
/// address of its first byte. On an error `cap` is the caller's to delete.
///
/// The base is read once the hold stands and before the driver is asked, so a
/// cap revoked by then refuses the mapping, and every mapping that stands has
/// its base recorded, by which a restart gives it again.
///
/// # Errors
/// The `devmgr_dma_errors` code to reply.
pub fn map<C: Calls>(calls: &C, badge: u64, cap: u64, len: u64, access: u64) -> Result<u64, u64>
{
    let invalid = devmgr_dma_errors::INVALID_REQUEST;
    let confinement = calls
        .table(|t| t.confinement(badge))
        .ok_or(devmgr_dma_errors::UNAUTHORIZED)?;
    // With no IOMMU between the device and memory, the device reaches the
    // frames only at their physical address, which the table needs to reserve
    // it.
    let direct = match confinement
    {
        Confinement::Unconfined => Some(calls.base(cap).ok_or(invalid)?),
        Confinement::Domain { .. } => None,
    };
    let mapping = calls
        .table(|t| t.reserve(badge, cap, len, access, direct.map(PhysBase::get)))
        .map_err(map_error_code)?;
    // Hold the frames before the device can be given them: from here a revoke
    // of the cap leaves them mapped in the hold space, and a revoke that came
    // first refuses the hold.
    let held = calls
        .hold(&mapping)
        .and_then(|()| direct.or_else(|| calls.base(cap)).ok_or(invalid));
    let base = match held
    {
        Ok(base) => base,
        Err(code) =>
        {
            let_go(calls, &mapping);
            calls.table(|t| t.abort(badge, mapping.device_addr));
            return Err(code);
        }
    };
    let Confinement::Domain { handle, .. } = confinement
    else
    {
        if calls.table(|t| t.commit(badge, mapping.device_addr, base))
        {
            return Ok(mapping.device_addr);
        }
        // Withdrawn meanwhile: the device was given no address.
        let_go(calls, &mapping);
        return Err(devmgr_dma_errors::UNAUTHORIZED);
    };
    match install(calls, badge, handle, &mapping, base)
    {
        Installed::Committed => Ok(mapping.device_addr),
        Installed::Withdrawn =>
        {
            calls.kept(badge, &mapping);
            Err(devmgr_dma_errors::UNAUTHORIZED)
        }
        Installed::Refused(code) =>
        {
            let_go(calls, &mapping);
            Err(code)
        }
        Installed::Unknown =>
        {
            calls.kept(badge, &mapping);
            Err(devmgr_dma_errors::IOMMU_FAILED)
        }
    }
}

/// How [`install`] ended.
enum Installed
{
    /// The range is installed and the mapping committed.
    Committed,
    /// The device was withdrawn while the call was in flight; the
    /// withdrawal's `BLOCK` removes whatever the call installed.
    Withdrawn,
    /// Nothing is installed: an instance that still served refused the
    /// range with an error other than `HARDWARE_TIMEOUT`, or never had the
    /// cap, which the lender revoked on its way, with the
    /// `devmgr_dma_errors` code to reply, or no instance served to take the
    /// call. The mapping is aborted.
    Refused(u64),
    /// The device may reach the range at a point this thread does not see.
    /// Either an instance that still served refused it with
    /// `HARDWARE_TIMEOUT`: the unit did not complete a flush or an
    /// invalidation, so the entries the map wrote may stand, or the ones it
    /// undid stay cached. Or no serving instance recorded the outcome of a
    /// call that was made and none served again to take it once more, so the
    /// dead instance may have installed the range, and the units translate
    /// through its tables until a restart commits. The mapping is aborted,
    /// and after a timeout the device's later mappings are refused until a
    /// restart replays the table ([`DmaTable::abort_failed`]), so a device
    /// keeps at most one such hold per instance.
    Unknown,
}

/// Have the IOMMU driver install `mapping`, pending in the table for the
/// device `badge`, in the domain `handle`, and commit it with its physical
/// base ([`Installed`]). The outcome is recorded under the table's lock only
/// while the instance called still serves ([`Calls::serves`]), a
/// `HARDWARE_TIMEOUT` only once the instance's death watch has had the time to
/// report it dead ([`Calls::await_death_report`]): once a death has moved the
/// client on, the restart's replay leaves this pending mapping out, so the
/// call is made again on the instance that serves next, at most
/// [`Calls::ATTEMPTS`] times.
fn install<C: Calls>(
    calls: &C,
    badge: u64,
    handle: u64,
    mapping: &Mapping,
    base: PhysBase,
) -> Installed
{
    let addr = mapping.device_addr;
    let mut called = false;
    for _ in 0..C::ATTEMPTS
    {
        let Some(to) = calls.await_serving()
        else
        {
            break;
        };
        called = true;
        let result = calls.install(to, handle, mapping);
        if result == Err(CallError::Code(iommu_errors::HARDWARE_TIMEOUT))
        {
            calls.await_death_report(to);
        }
        let recorded = calls.table(|table| {
            calls.serves(to).then(|| match result
            {
                Ok(()) =>
                {
                    if table.commit(badge, addr, base)
                    {
                        Installed::Committed
                    }
                    else
                    {
                        Installed::Withdrawn
                    }
                }
                Err(CallError::Code(iommu_errors::HARDWARE_TIMEOUT)) =>
                {
                    table.abort_failed(badge, addr);
                    Installed::Unknown
                }
                Err(refused) =>
                {
                    table.abort(badge, addr);
                    Installed::Refused(match refused
                    {
                        CallError::CapLost => devmgr_dma_errors::INVALID_REQUEST,
                        CallError::Code(iommu_errors::OUT_OF_RESOURCES) =>
                        {
                            devmgr_dma_errors::OUT_OF_RESOURCES
                        }
                        CallError::Code(_) => devmgr_dma_errors::IOMMU_FAILED,
                    })
                }
            })
        });
        if let Some(recorded) = recorded
        {
            return recorded;
        }
    }
    calls.table(|t| t.abort(badge, addr));
    if called
    {
        Installed::Unknown
    }
    else
    {
        Installed::Refused(devmgr_dma_errors::IOMMU_FAILED)
    }
}

/// Withdraw the device `badge`'s standing mapping at `device_addr`: have the
/// IOMMU driver remove it for a confined device, then let go of its hold and
/// delete devmgr's cap; the `devmgr_dma_errors` code to reply. A failed IOMMU
/// `UNMAP` leaves the mapping standing.
pub fn unmap<C: Calls>(calls: &C, badge: u64, device_addr: u64) -> u64
{
    let (mapping, confinement) = match calls.table(|t| t.begin_unmap(badge, device_addr))
    {
        Ok(found) => found,
        Err(UnmapError::UnknownDevice) => return devmgr_dma_errors::UNAUTHORIZED,
        Err(UnmapError::NoMapping) => return devmgr_dma_errors::NO_MAPPING,
    };
    let removal = match confinement
    {
        Confinement::Domain { handle, .. } => remove(calls, badge, handle, device_addr),
        Confinement::Unconfined =>
        {
            calls.table(|t| t.finish_unmap(badge, device_addr));
            Removal::Removed
        }
    };
    match removal
    {
        Removal::Removed =>
        {
            let_go(calls, &mapping);
            calls.delete(mapping.cap);
            devmgr_dma_errors::SUCCESS
        }
        Removal::Standing => devmgr_dma_errors::IOMMU_FAILED,
        Removal::Withdrawn =>
        {
            // Its BLOCK withdraws every range, at a point this thread does
            // not see, so the frames stay held; the cap the table no longer
            // holds is this thread's.
            calls.kept(badge, &mapping);
            calls.delete(mapping.cap);
            devmgr_dma_errors::IOMMU_FAILED
        }
    }
}

/// How an unmap the table began ended.
enum Removal
{
    /// The range is removed and the table's unmap finished.
    Removed,
    /// The driver did not remove it: the mapping stands again.
    Standing,
    /// The driver did not remove it, and the device was withdrawn meanwhile.
    Withdrawn,
}

/// Have the IOMMU driver remove the range at `device_addr` of the domain
/// `handle`, whose unmap the table began for the device `badge`, and finish
/// or restore the unmap in the table. As [`install`] does, the outcome is
/// recorded only while the instance called still serves: the restart's
/// replay gives the next instance a mapping whose unmap is in flight, so the
/// call is made again on it.
fn remove<C: Calls>(calls: &C, badge: u64, handle: u64, device_addr: u64) -> Removal
{
    for _ in 0..C::ATTEMPTS
    {
        let Some(to) = calls.await_serving()
        else
        {
            break;
        };
        let result = calls.remove(to, handle, device_addr);
        if result == Err(iommu_errors::HARDWARE_TIMEOUT)
        {
            calls.await_death_report(to);
        }
        let recorded = calls.table(|table| {
            calls.serves(to).then(|| {
                if result.is_ok()
                {
                    table.finish_unmap(badge, device_addr);
                    Removal::Removed
                }
                else
                {
                    restore(table, badge, device_addr)
                }
            })
        });
        if let Some(removal) = recorded
        {
            return removal;
        }
    }
    calls.table(|t| restore(t, badge, device_addr))
}

/// Restore the mapping at `device_addr` of the device `badge`, whose unmap
/// failed.
fn restore(table: &mut DmaTable, badge: u64, device_addr: u64) -> Removal
{
    if table.restore(badge, device_addr)
    {
        Removal::Standing
    }
    else
    {
        Removal::Withdrawn
    }
}

/// Let go of `mapping`'s hold once the device can no longer reach its
/// frames: unmap them from the hold space and free the range for a later
/// mapping. A range whose unmap fails stays taken, its frames held, for the
/// rest of the boot. Called with the table unlocked.
pub fn let_go<C: Calls>(calls: &C, mapping: &Mapping)
{
    if calls.unhold(mapping)
    {
        calls.table(|t| t.release_hold(mapping.hold_va));
    }
}

/// The `devmgr_dma_errors` code a refused mapping replies.
#[must_use]
pub fn map_error_code(e: MapError) -> u64
{
    match e
    {
        MapError::UnknownDevice => devmgr_dma_errors::UNAUTHORIZED,
        MapError::InvalidRequest | MapError::InsufficientRights =>
        {
            devmgr_dma_errors::INVALID_REQUEST
        }
        MapError::TooMany => devmgr_dma_errors::TOO_MANY_MAPPINGS,
        MapError::AddressInUse => devmgr_dma_errors::ADDRESS_IN_USE,
        MapError::IommuFailed => devmgr_dma_errors::IOMMU_FAILED,
        MapError::TooLarge | MapError::NoAddressSpace | MapError::OutOfMemory =>
        {
            devmgr_dma_errors::OUT_OF_RESOURCES
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use core::cell::{Cell, RefCell};
    use std::vec::Vec;

    use ipc::devmgr_dma_labels::{ACCESS_DEVICE_READ, ACCESS_DEVICE_WRITE};
    use ipc::gate::gate;
    use ipc::{IpcMessage, iommu_labels};
    use syscall_abi::{PAGE_SIZE, SyscallError};

    use crate::dma::HeldRange;
    use crate::iommu_call::{derive_failure, transfer_failure};

    const RW: u64 = ACCESS_DEVICE_READ | ACCESS_DEVICE_WRITE;
    const BADGE: u64 = 7;
    /// The cap of the mapping each run makes, whose lender may revoke it.
    const LENT: u64 = 1;
    /// The cap of a mapping of another lender's that stands from the start.
    const OTHER: u64 = 2;
    /// The cap of a mapping made after the run's.
    const LATER: u64 = 3;
    const DOMAIN: Confinement = Confinement::Domain {
        handle: 3,
        limit: 1 << 39,
        interrupt_range: true,
    };

    /// What another thread, another process or the unit does between two
    /// steps of the DMA thread.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Event
    {
        /// The serving instance dies; devmgr does not know yet.
        Die,
        /// The death watch reports the death.
        Report,
        /// The restart reads the table.
        Read,
        /// The restarted instance, given what the restart read, commits.
        Commit,
        /// The control thread withdraws the device.
        Withdraw,
        /// The lender revokes [`LENT`].
        Revoke,
        /// A sleep takes the units: devmgr calls the instance no more.
        Rest,
        /// The sleep is aborted: devmgr calls the same instance again.
        Resume,
        /// The machine wakes: the units lost their tables, and another
        /// instance is due.
        Wake,
    }

    /// The one sleep a run takes at most.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Sleep
    {
        ToCome,
        /// It holds the units.
        Holds,
        Over,
    }

    /// The choices of one run, taken in order; a run past the end takes the
    /// first alternative of each, so counting the tape up visits every run.
    #[derive(Default)]
    struct Tape
    {
        taken: Vec<(usize, usize)>,
        at: usize,
    }

    impl Tape
    {
        fn choose(&mut self, of: usize) -> usize
        {
            if self.at == self.taken.len()
            {
                self.taken.push((0, of));
            }
            let (choice, among) = self.taken[self.at];
            assert_eq!(among, of, "a run repeated is the same run");
            self.at += 1;
            choice
        }

        /// The tape of the next run; `false` when every run was made.
        fn advance(&mut self) -> bool
        {
            self.at = 0;
            while let Some((choice, of)) = self.taken.pop()
            {
                if choice + 1 < of
                {
                    self.taken.push((choice + 1, of));
                    return true;
                }
            }
            false
        }
    }

    /// What the living instance answers for the device's domain.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Domain
    {
        /// It takes requests.
        Attached,
        /// None is attached: the device was blocked, or left out of a replay.
        Absent,
        /// The unit timed out, so every request times out.
        Failed,
    }

    /// The world outside the DMA thread and the table.
    struct World
    {
        tape: Tape,
        /// The events and faults still to come in this run.
        budget: usize,
        /// The instance devmgr knows to serve, or to have served when a sleep
        /// took the units.
        link: Option<u32>,
        sleep: Sleep,
        /// The instance that lives.
        alive: Option<u32>,
        next: u32,
        /// What the restart under way read from the table.
        read: Option<Vec<HeldRange>>,
        /// The ranges of the device's domain in the tables the unit walks:
        /// those of the last instance that committed, dead or not.
        units: Vec<HeldRange>,
        domain: Domain,
        revoked: bool,
        withdrawn: bool,
        /// The hold address and frames of each hold that stands.
        holds: Vec<(u64, PhysBase)>,
        deleted: Vec<u64>,
        /// The mappings whose holds are kept for the boot.
        kept: Vec<u64>,
        /// The events of this run, for a failure's message.
        events: Vec<Event>,
        /// The `MAP`s whose cap the lender revoked before its derivation, before
        /// the kernel took the request, and in transit.
        lost: [usize; 3],
    }

    struct Model
    {
        table: RefCell<DmaTable>,
        world: RefCell<World>,
    }

    fn frames(cap: u64) -> PhysBase
    {
        PhysBase::new(cap << 20)
    }

    impl World
    {
        /// Every range the unit walks has its frames held.
        fn check(&self)
        {
            for range in &self.units
            {
                assert!(
                    self.holds.iter().any(|h| h.1 == range.base),
                    "the device reaches frames no longer held at {:#x}, after {:?}",
                    range.device_addr,
                    self.events
                );
            }
        }

        /// Whether an alternative that costs an event is taken, of `of` with
        /// the first free.
        fn fault(&mut self, of: usize) -> usize
        {
            if self.budget == 0
            {
                return 0;
            }
            let choice = self.tape.choose(of);
            self.budget -= usize::from(choice != 0);
            choice
        }
    }

    impl Model
    {
        /// A confined device with one standing mapping of [`OTHER`], on an
        /// instance that serves.
        fn new(tape: Tape) -> Self
        {
            let mut table = DmaTable::new(1 << 40);
            table.register(BADGE, DOMAIN, &[]).unwrap();
            let model = Self {
                table: RefCell::new(table),
                world: RefCell::new(World {
                    tape,
                    budget: 0,
                    link: Some(0),
                    sleep: Sleep::ToCome,
                    alive: Some(0),
                    next: 1,
                    read: None,
                    units: Vec::new(),
                    domain: Domain::Attached,
                    revoked: false,
                    withdrawn: false,
                    holds: Vec::new(),
                    deleted: Vec::new(),
                    kept: Vec::new(),
                    events: Vec::new(),
                    lost: [0; 3],
                }),
            };
            map(&model, BADGE, OTHER, PAGE_SIZE, RW).unwrap();
            model
        }

        fn possible(&self, event: Event) -> bool
        {
            let w = self.world.borrow();
            let restarting = w.read.is_some();
            match event
            {
                Event::Die => w.alive.is_some(),
                Event::Report => w.alive.is_none() && w.link.is_some(),
                Event::Read => w.link.is_none() && !restarting,
                Event::Commit => restarting,
                // The control thread runs the restart too, so a withdrawal
                // never comes between its read and its commit.
                Event::Withdraw => !w.withdrawn && !restarting,
                Event::Revoke => !w.revoked,
                Event::Rest => w.link.is_some() && w.sleep == Sleep::ToCome,
                Event::Resume | Event::Wake => w.sleep == Sleep::Holds,
            }
        }

        fn apply(&self, event: Event)
        {
            self.world.borrow_mut().events.push(event);
            match event
            {
                Event::Die => self.world.borrow_mut().alive = None,
                Event::Report =>
                {
                    let mut w = self.world.borrow_mut();
                    w.link = None;
                    if w.sleep == Sleep::Holds
                    {
                        w.sleep = Sleep::Over;
                    }
                }
                Event::Read =>
                {
                    let plan = self.table.borrow_mut().replay().unwrap();
                    let ranges = plan.into_iter().flat_map(|d| d.mappings).collect();
                    self.world.borrow_mut().read = Some(ranges);
                }
                Event::Commit =>
                {
                    let mut w = self.world.borrow_mut();
                    w.units = w.read.take().unwrap();
                    w.domain = if w.withdrawn
                    {
                        Domain::Absent
                    }
                    else
                    {
                        Domain::Attached
                    };
                    let instance = w.next;
                    w.next += 1;
                    w.alive = Some(instance);
                    w.link = Some(instance);
                }
                Event::Withdraw =>
                {
                    let taken = self.table.borrow_mut().withdraw(BADGE).unwrap();
                    let mut w = self.world.borrow_mut();
                    w.withdrawn = true;
                    let blocked = w.link.is_some()
                        && w.sleep != Sleep::Holds
                        && w.alive == w.link
                        && w.domain != Domain::Failed;
                    if blocked
                    {
                        w.units.clear();
                        w.domain = Domain::Absent;
                        for m in taken.mappings()
                        {
                            w.holds.retain(|h| h.0 != m.hold_va);
                        }
                    }
                }
                Event::Revoke => self.world.borrow_mut().revoked = true,
                Event::Rest => self.world.borrow_mut().sleep = Sleep::Holds,
                Event::Resume => self.world.borrow_mut().sleep = Sleep::Over,
                Event::Wake =>
                {
                    let mut w = self.world.borrow_mut();
                    w.sleep = Sleep::Over;
                    w.link = None;
                    w.alive = None;
                    w.units.clear();
                }
            }
            self.world.borrow().check();
        }

        /// Whatever happens between two steps, among `events`.
        fn step(&self, events: &[Event])
        {
            self.world.borrow().check();
            loop
            {
                let possible: Vec<Event> = events
                    .iter()
                    .copied()
                    .filter(|&e| self.possible(e))
                    .collect();
                let choice = {
                    let mut w = self.world.borrow_mut();
                    w.fault(possible.len() + 1)
                };
                match choice.checked_sub(1)
                {
                    Some(i) => self.apply(possible[i]),
                    None => return,
                }
            }
        }

        fn any(&self)
        {
            self.step(&[
                Event::Die,
                Event::Report,
                Event::Read,
                Event::Commit,
                Event::Withdraw,
                Event::Revoke,
                Event::Rest,
                Event::Resume,
                Event::Wake,
            ]);
        }

        /// End a sleep that holds the units, in an abort or in a wake.
        fn sleep_over(&self)
        {
            if self.possible(Event::Resume)
            {
                let wakes = self.world.borrow_mut().fault(2) == 1;
                self.apply(if wakes { Event::Wake } else { Event::Resume });
            }
        }

        /// Abort a sleep that holds the units, and run a restart under way, or
        /// owed to a death, to its commit.
        fn restarted(&self)
        {
            for event in [Event::Resume, Event::Report, Event::Read, Event::Commit]
            {
                if self.possible(event)
                {
                    self.apply(event);
                }
            }
        }

        /// The answer of `to` to a request with the effect `f` on its
        /// tables: the request can be refused, or time out before or after
        /// its effect, and the instance can die at any point.
        fn answer(&self, to: u32, f: impl FnOnce(&mut World) -> Result<(), u64>)
        -> Result<(), u64>
        {
            self.any();
            let result = {
                let mut w = self.world.borrow_mut();
                if w.alive != Some(to) || w.domain == Domain::Failed
                {
                    Err(iommu_errors::HARDWARE_TIMEOUT)
                }
                else if w.domain == Domain::Absent
                {
                    Err(iommu_errors::INVALID_REQUEST)
                }
                else
                {
                    match w.fault(4)
                    {
                        0 => f(&mut w),
                        1 => Err(iommu_errors::OUT_OF_RESOURCES),
                        timeout =>
                        {
                            if timeout == 2
                            {
                                let _ = f(&mut w);
                            }
                            w.domain = Domain::Failed;
                            Err(iommu_errors::HARDWARE_TIMEOUT)
                        }
                    }
                }
            };
            self.any();
            if self.world.borrow().alive == Some(to)
            {
                return result;
            }
            // The reply is lost with the instance.
            Err(iommu_errors::HARDWARE_TIMEOUT)
        }

        fn answers_for(&self, cap: u64) -> bool
        {
            cap != LENT || !self.world.borrow().revoked
        }

        /// Once a restart owed is made: the unit walks each mapping that
        /// stands, at its frames and with its access, and no other range
        /// but one whose hold is kept.
        fn check_settled(&self)
        {
            self.restarted();
            let w = self.world.borrow();
            w.check();
            if w.withdrawn
            {
                return;
            }
            let plan = self.table.borrow_mut().replay().unwrap();
            let rows = &plan.first().unwrap().mappings;
            for row in rows
            {
                // A unit that failed keeps the outcome of its last request
                // open until a restart installs the row again.
                assert!(
                    w.domain == Domain::Failed || w.units.contains(row),
                    "the mapping at {:#x} stands and the device does not reach it, after {:?}",
                    row.device_addr,
                    w.events
                );
            }
            for range in &w.units
            {
                assert!(
                    rows.contains(range) || w.kept.contains(&range.device_addr),
                    "the device reaches {:#x}, which does not stand, after {:?}",
                    range.device_addr,
                    w.events
                );
            }
            assert!(
                rows.iter().any(|r| r.base == frames(OTHER)),
                "another lender's mapping was lost, after {:?}",
                w.events
            );
        }
    }

    impl Calls for Model
    {
        type Instance = u32;
        const ATTEMPTS: u32 = 3;

        fn table<R>(&self, f: impl FnOnce(&mut DmaTable) -> R) -> R
        {
            self.any();
            let result = f(&mut self.table.borrow_mut());
            self.any();
            result
        }

        fn base(&self, cap: u64) -> Option<PhysBase>
        {
            self.any();
            self.answers_for(cap).then(|| frames(cap))
        }

        fn delete(&self, cap: u64)
        {
            self.world.borrow_mut().deleted.push(cap);
        }

        fn hold(&self, mapping: &Mapping) -> Result<(), u64>
        {
            self.any();
            if !self.answers_for(mapping.cap)
            {
                return Err(devmgr_dma_errors::INVALID_REQUEST);
            }
            self.world
                .borrow_mut()
                .holds
                .push((mapping.hold_va, frames(mapping.cap)));
            Ok(())
        }

        fn unhold(&self, mapping: &Mapping) -> bool
        {
            self.any();
            self.world
                .borrow_mut()
                .holds
                .retain(|h| h.0 != mapping.hold_va);
            self.any();
            true
        }

        fn kept(&self, _badge: u64, mapping: &Mapping)
        {
            self.world.borrow_mut().kept.push(mapping.device_addr);
        }

        fn await_serving(&self) -> Option<u32>
        {
            self.any();
            self.sleep_over();
            if self.world.borrow().link.is_none()
            {
                // The wait ends with the restart's commit, or with none.
                if self.world.borrow_mut().fault(2) == 1
                {
                    return None;
                }
                self.restarted();
            }
            self.world.borrow().link
        }

        fn serves(&self, to: u32) -> bool
        {
            // The table is locked, so neither the restart nor a withdrawal
            // comes between this and what is recorded.
            self.step(&[
                Event::Die,
                Event::Report,
                Event::Revoke,
                Event::Rest,
                Event::Resume,
                Event::Wake,
            ]);
            self.world.borrow().link == Some(to)
        }

        fn await_death_report(&self, to: u32)
        {
            self.any();
            self.sleep_over();
            let mut w = self.world.borrow_mut();
            if w.alive != Some(to) && w.link == Some(to)
            {
                w.events.push(Event::Report);
                w.link = None;
            }
        }

        fn install(&self, to: u32, _handle: u64, mapping: &Mapping) -> Result<(), CallError>
        {
            // Before the derivation: the kernel refuses it.
            if !self.answers_for(mapping.cap)
            {
                self.world.borrow_mut().lost[0] += 1;
                return Err(derive_failure(SyscallError::InvalidCapability as i64));
            }
            let request = IpcMessage::builder(iommu_labels::MAP).words(0, &[0; 3]);
            let request = request.cap(mapping.cap).build();
            // Between the derivation and the call: the kernel refuses a stale
            // cap, whether or not the instance lives.
            self.any();
            if !self.answers_for(mapping.cap)
            {
                self.world.borrow_mut().lost[1] += 1;
                let refused = Err(SyscallError::InvalidCapability as i64);
                return Err(transfer_failure(&request, &refused).unwrap());
            }
            // Between the send and the delivery: the instance, when it lives,
            // is given the request with no cap.
            self.any();
            if !self.answers_for(mapping.cap)
            {
                let delivered = IpcMessage::builder(iommu_labels::MAP).words(0, &[0; 3]);
                let reply = gate(&iommu_labels::TABLE, &delivered.build())
                    .unwrap_err()
                    .reply();
                let answered = self.world.borrow().alive == Some(to);
                self.any();
                if answered && self.world.borrow().alive == Some(to)
                {
                    self.world.borrow_mut().lost[2] += 1;
                    return Err(transfer_failure(&request, &Ok(reply)).unwrap());
                }
                return Err(CallError::Code(iommu_errors::HARDWARE_TIMEOUT));
            }
            let range = HeldRange {
                device_addr: mapping.device_addr,
                base: frames(mapping.cap),
                len: mapping.len,
                access: mapping.access,
            };
            self.answer(to, |w| {
                if w.units.iter().any(|r| r.device_addr == range.device_addr)
                {
                    return Err(iommu_errors::ADDRESS_IN_USE);
                }
                w.units.push(range);
                Ok(())
            })
            .map_err(CallError::Code)
        }

        fn remove(&self, to: u32, _handle: u64, device_addr: u64) -> Result<(), u64>
        {
            self.answer(to, |w| {
                if !w.units.iter().any(|r| r.device_addr == device_addr)
                {
                    return Err(iommu_errors::NO_MAPPING);
                }
                w.units.retain(|r| r.device_addr != device_addr);
                Ok(())
            })
        }
    }

    /// Make every run of `work` with at most `budget` events and faults, and
    /// return how many there are.
    fn every_run(budget: usize, work: impl Fn(&Model)) -> u64
    {
        let mut tape = Tape::default();
        let mut runs = 0u64;
        loop
        {
            let model = Model::new(tape);
            model.world.borrow_mut().budget = budget;
            work(&model);
            model.world.borrow_mut().budget = 0;
            model.check_settled();
            runs += 1;
            tape = model.world.into_inner().tape;
            if !tape.advance()
            {
                break;
            }
        }
        runs
    }

    // Defect caught: a hold let go of while the unit still walks the range,
    // or a restart that loses a mapping, at any interleaving of a map with
    // the driver's death and restart, a sleep's abort and its wake, the unit's
    // timeouts, the device's withdrawal and the lender's revoke.
    #[test]
    fn frames_the_device_reaches_stay_held_however_a_map_is_overtaken()
    {
        let runs = every_run(4, |model| {
            let mapped = map(model, BADGE, LENT, PAGE_SIZE, RW);
            let w = model.world.borrow();
            if let Ok(addr) = mapped
                && !w.withdrawn
            {
                let mut table = model.table.borrow_mut();
                table.begin_unmap(BADGE, addr).unwrap();
                assert!(table.restore(BADGE, addr));
            }
        });
        assert!(runs > 1000, "the model made {runs} runs alone");
    }

    // Defect caught: a lender's revoke that reaches a `MAP` before its
    // derivation reported as a want of room, or one before its delivery taken for a unit's timeout, which keeps the
    // hold for the boot and refuses the device every later mapping, or for a
    // failure of the driver's, which costs its restart.
    #[test]
    fn a_revoke_refuses_the_one_map_it_reaches_and_nothing_else()
    {
        let lost = Cell::new([0; 3]);
        every_run(1, |model| {
            let mapped = map(model, BADGE, LENT, PAGE_SIZE, RW);
            if model.world.borrow().events != [Event::Revoke]
            {
                return;
            }
            model.world.borrow_mut().budget = 0;
            {
                let w = model.world.borrow();
                if w.lost != [0; 3]
                {
                    assert_eq!(mapped, Err(devmgr_dma_errors::INVALID_REQUEST));
                }
                let [derived, sent, transit] = lost.get();
                lost.set([derived + w.lost[0], sent + w.lost[1], transit + w.lost[2]]);
                assert_eq!(w.kept, []);
                assert_eq!(w.link, Some(0), "the instance serves on");
                assert_eq!(w.holds.len(), 1 + usize::from(mapped.is_ok()));
            }
            map(model, BADGE, LATER, PAGE_SIZE, RW).unwrap();
        });
        assert!(
            lost.get().iter().all(|&runs| runs > 0),
            "the revoke reached each point: {:?}",
            lost.get()
        );
    }

    // Defect caught: as above, for an unmap; and a mapping whose lender has
    // revoked it that a restart leaves out, or that its unmap cannot remove.
    #[test]
    fn frames_the_device_reaches_stay_held_however_an_unmap_is_overtaken()
    {
        let runs = every_run(4, |model| {
            let budget = core::mem::take(&mut model.world.borrow_mut().budget);
            let addr = map(model, BADGE, LENT, PAGE_SIZE, RW).unwrap();
            model.world.borrow_mut().budget = budget;
            let code = unmap(model, BADGE, addr);
            let w = model.world.borrow();
            if code == devmgr_dma_errors::SUCCESS
            {
                assert!(!w.units.iter().any(|r| r.device_addr == addr));
                assert_eq!(w.deleted, [LENT]);
                assert!(!w.holds.iter().any(|h| h.1 == frames(LENT)));
            }
        });
        assert!(runs > 1000, "the model made {runs} runs alone");
    }

    // Defect caught: a call under way as a sleep that is then aborted takes the
    // units made a second time on the instance that carried it out: the map
    // refused and its hold let go of under the device, or the unmap failed.
    #[test]
    fn a_sleep_aborted_during_a_call_changes_nothing_of_it()
    {
        let aborted = Cell::new(0);
        every_run(1, |model| {
            let mapped = map(model, BADGE, LENT, PAGE_SIZE, RW);
            let unmapped = mapped.map(|addr| unmap(model, BADGE, addr));
            let w = model.world.borrow();
            // The sleep takes the run's one event, so nothing else fails.
            if w.events.first() == Some(&Event::Rest)
            {
                aborted.set(aborted.get() + 1);
                assert_eq!(unmapped, Ok(devmgr_dma_errors::SUCCESS));
                assert_eq!(w.kept, []);
                assert_eq!((w.units.len(), w.holds.len()), (1, 1));
            }
        });
        assert!(aborted.get() > 0);
    }

    #[test]
    fn a_revoked_mapping_is_replayed_and_unmapped_as_any_other()
    {
        let model = Model::new(Tape::default());
        let addr = map(&model, BADGE, LENT, PAGE_SIZE, ACCESS_DEVICE_READ).unwrap();
        for event in [Event::Revoke, Event::Die]
        {
            model.apply(event);
        }
        model.check_settled();
        assert!(model.world.borrow().units.contains(&HeldRange {
            device_addr: addr,
            base: frames(LENT),
            len: PAGE_SIZE,
            access: ACCESS_DEVICE_READ,
        }));
        assert_eq!(unmap(&model, BADGE, addr), devmgr_dma_errors::SUCCESS);
        let w = model.world.borrow();
        assert_eq!(w.units.len(), 1);
        assert_eq!(w.holds.len(), 1);
    }

    #[test]
    fn a_cap_revoked_before_its_base_is_read_refuses_the_map_and_holds_nothing()
    {
        /// A model whose lender revokes once the hold stands.
        struct RevokedAfterHold(Model);

        impl Calls for RevokedAfterHold
        {
            type Instance = u32;
            const ATTEMPTS: u32 = 1;

            fn table<R>(&self, f: impl FnOnce(&mut DmaTable) -> R) -> R
            {
                self.0.table(f)
            }

            fn base(&self, cap: u64) -> Option<PhysBase>
            {
                self.0.base(cap)
            }

            fn delete(&self, cap: u64)
            {
                self.0.delete(cap);
            }

            fn hold(&self, mapping: &Mapping) -> Result<(), u64>
            {
                self.0.hold(mapping)?;
                self.0.apply(Event::Revoke);
                Ok(())
            }

            fn unhold(&self, mapping: &Mapping) -> bool
            {
                self.0.unhold(mapping)
            }

            fn kept(&self, badge: u64, mapping: &Mapping)
            {
                self.0.kept(badge, mapping);
            }

            fn await_serving(&self) -> Option<u32>
            {
                panic!("the IOMMU driver is not asked for a mapping with no base");
            }

            fn serves(&self, to: u32) -> bool
            {
                self.0.serves(to)
            }

            fn await_death_report(&self, to: u32)
            {
                self.0.await_death_report(to);
            }

            fn install(&self, to: u32, handle: u64, mapping: &Mapping) -> Result<(), CallError>
            {
                Calls::install(&self.0, to, handle, mapping)
            }

            fn remove(&self, to: u32, handle: u64, device_addr: u64) -> Result<(), u64>
            {
                Calls::remove(&self.0, to, handle, device_addr)
            }
        }

        let model = RevokedAfterHold(Model::new(Tape::default()));
        assert_eq!(
            map(&model, BADGE, LENT, PAGE_SIZE, RW),
            Err(devmgr_dma_errors::INVALID_REQUEST)
        );
        model.0.check_settled();
        let w = model.0.world.borrow();
        assert_eq!(w.holds.len(), 1, "the other lender's hold alone stands");
        assert_eq!(w.kept, []);
    }

    #[test]
    fn an_unconfined_mapping_sits_at_its_base_and_calls_no_iommu()
    {
        let model = Model::new(Tape::default());
        model
            .table
            .borrow_mut()
            .register(8, Confinement::Unconfined, &[])
            .unwrap();
        model.apply(Event::Die);
        let addr = map(&model, 8, 5, PAGE_SIZE, RW).unwrap();
        assert_eq!(addr, frames(5).get());
        assert_eq!(unmap(&model, 8, addr), devmgr_dma_errors::SUCCESS);
        assert_eq!(unmap(&model, 8, addr), devmgr_dma_errors::NO_MAPPING);
        assert_eq!(unmap(&model, 9, addr), devmgr_dma_errors::UNAUTHORIZED);
        assert_eq!(model.world.borrow().deleted, [5]);
    }
}
