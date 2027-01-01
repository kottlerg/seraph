// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/phase.rs

//! The device phase of a system sleep: the order in which devmgr takes its
//! drivers into a sleep and back, one step at a time
//! (docs/power-management.md § Devices).
//!
//! [`Phase`] holds the order and what became of each driver; what a step does
//! to a driver, the configuration or the IOMMU is the caller's
//! [`Machine`]. The caller that took the first step owns the phase. When it
//! goes away, [`Phase::finish_alone`] takes the steps it left. [`Record`] is
//! what devmgr answers of its phases while one runs.

extern crate alloc;

use alloc::collections::TryReserveError;
use alloc::vec::Vec;

use ipc::devmgr_labels::DevicePhase;

use crate::withdrawal::Clear;

/// The class of a kept driver, in the order the drivers are suspended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kept
{
    Tpm,
    Rtc,
    /// Last, since the other two can hold pages that are swapped out.
    Block,
}

impl Kept
{
    /// The kept driver that serves the class `name`
    /// (`driver_binding::decl::KEPT_CLASSES`); a TPM serves its random numbers.
    #[must_use]
    pub fn of_class(name: &str) -> Option<Self>
    {
        match name
        {
            "hwrng" => Some(Self::Tpm),
            "rtc" => Some(Self::Rtc),
            "block" => Some(Self::Block),
            _ => None,
        }
    }

    /// The place among the drivers resumed: the disks first.
    const fn resumed(self) -> u8
    {
        match self
        {
            Self::Block => 0,
            Self::Tpm => 1,
            Self::Rtc => 2,
        }
    }
}

/// What a kept driver answered `SUSPEND`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suspended
{
    /// Its device is quiet; `alarm` when it set one that can wake the machine.
    Quiet
    {
        alarm: bool,
    },
    Refused,
    /// No answer within the bound.
    Missed,
}

/// Why the functions are not quiet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotQuiet
{
    /// One's bus mastering stays on.
    StillMaster,
    /// Their configuration could not be saved, so none was touched.
    NotSaved,
}

/// What one attempt to bring the IOMMU back came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Iommu
{
    /// It has committed, there is none, or devmgr has failed closed.
    Settled,
    /// The attempt failed, and another may be made.
    Again,
    /// It is lost on a machine whose interrupts depend on it.
    NoInterruptRoute,
}

/// What the phase does to the machine.
pub trait Machine
{
    /// A driver's record.
    type Id: Copy;

    fn withdraw(&mut self, id: Self::Id);
    /// That no driver's withdrawal is under way, which what follows the
    /// withdrawals before the sleep needs: a device not reset yet can still
    /// be set going.
    fn clear(&self) -> Option<Clear>;
    fn suspend(&mut self, id: Self::Id, clear: &Clear) -> Suspended;
    /// Save the configuration and turn bus mastering off.
    ///
    /// # Errors
    /// Why it is not off everywhere.
    fn quiet(&mut self, clear: &Clear) -> Result<(), NotQuiet>;
    /// Give back the bus mastering `quiet` turned off.
    fn undo(&mut self);
    /// Restore the configuration without bus mastering.
    fn restore(&mut self);
    /// One attempt at the IOMMU; once it is settled, the drivers of the devices
    /// that are gone are withdrawn too.
    fn iommu(&mut self) -> Iommu;
    /// Turn the device's bus mastering on and send `RESUME`; whether the
    /// driver serves. One withdrawn meanwhile does not.
    fn resume(&mut self, id: Self::Id) -> bool;
    /// Handle a driver that does not serve as one that died, unless it is
    /// withdrawn already; whether its loss ends the system.
    fn died(&mut self, id: Self::Id) -> bool;
}

/// What a step came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer
{
    /// Another step follows.
    More,
    /// Nothing was done: a withdrawal is under way. The caller takes the step
    /// again once it has ended, or gives it up ([`Phase::give_up`]).
    Waits,
    /// The last step; `alarm` when a driver set an alarm that can wake the
    /// machine.
    Done
    {
        alarm: bool
    },
    /// The root disk's driver is lost, which ends the system. No step
    /// follows: devmgr resumes the other drivers itself.
    RootLost,
}

/// Why a step was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal
{
    /// Another caller owns the phase.
    NotOwner,
    OutOfOrder,
    DriverRefused,
    DriverMissed,
    /// A function's bus mastering stays on.
    StillMaster,
    /// A withdrawn driver's device was not reset within the bound.
    NotWithdrawn,
    /// The configuration could not be saved.
    NotSaved,
    /// The IOMMU is lost, and no interrupt has a route.
    NoInterruptRoute,
}

/// What `QUERY_DEVICE_PHASE` is answered from: whether a phase is open, and
/// when the last one ended. The control thread, which runs the phase, writes
/// it; a registry worker reads it, so the answer waits for no step.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Record
{
    #[default]
    Never,
    Open,
    /// On the clock the caller gives, in milliseconds.
    Ended
    {
        at_ms: u64,
    },
}

impl Record
{
    /// A phase opens; its drivers are untouched yet.
    pub fn opened(&mut self)
    {
        *self = Self::Open;
    }

    /// The open phase ended at `now_ms`: no step of it follows. Without one
    /// open nothing changes, so an end noted twice keeps its first time.
    pub fn ended(&mut self, now_ms: u64)
    {
        if *self == Self::Open
        {
            *self = Self::Ended { at_ms: now_ms };
        }
    }

    /// The answer at `now_ms`.
    #[must_use]
    pub fn answer(self, now_ms: u64) -> DevicePhase
    {
        match self
        {
            Self::Never => DevicePhase::Never,
            Self::Open => DevicePhase::Open,
            Self::Ended { at_ms } => DevicePhase::Ended {
                ago_ms: now_ms.saturating_sub(at_ms),
            },
        }
    }
}

struct KeptDriver<Id>
{
    id: Id,
    class: Kept,
    /// `SUSPEND` was sent and no `RESUME` yet.
    told: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage
{
    /// Before the sleep: the next step withdraws, suspends, or turns the
    /// functions quiet.
    Before,
    /// A step before the sleep failed: only an abort follows.
    Refused,
    /// Every function is quiet: the machine sleeps, or an abort follows.
    Ready,
    Aborting,
    /// The configuration is back, the IOMMU is not.
    Restored,
    /// The IOMMU is settled: the kept drivers are resumed.
    Resuming,
    Over,
    /// No interrupt has a route: nothing can follow.
    Failed,
}

/// One device phase, from its first step to its end.
pub struct Phase<Id>
{
    /// The badge the first step came with.
    owner: u64,
    withdraw: Vec<Id>,
    /// How many of `withdraw` are withdrawn.
    withdrawn: usize,
    /// In the order they are suspended.
    kept: Vec<KeptDriver<Id>>,
    stage: Stage,
    /// Bus mastering was turned off, or some of it before the step failed.
    quieted: bool,
    alarm: bool,
    root_lost: bool,
}

impl<Id: Copy> Phase<Id>
{
    /// The phase over `drivers`, each with its class when it is kept, owned
    /// by the badge `owner`. Nothing is done to a driver yet.
    ///
    /// # Errors
    /// No memory for the lists.
    pub fn new(
        owner: u64,
        drivers: impl Iterator<Item = (Id, Option<Kept>)>,
    ) -> Result<Self, TryReserveError>
    {
        let mut withdraw = Vec::new();
        let mut kept = Vec::new();
        for (id, class) in drivers
        {
            if let Some(class) = class
            {
                kept.try_reserve(1)?;
                kept.push(KeptDriver {
                    id,
                    class,
                    told: false,
                });
            }
            else
            {
                withdraw.try_reserve(1)?;
                withdraw.push(id);
            }
        }
        kept.sort_by_key(|driver| driver.class);
        Ok(Self {
            owner,
            withdraw,
            withdrawn: 0,
            kept,
            stage: Stage::Before,
            quieted: false,
            alarm: false,
            root_lost: false,
        })
    }

    /// How many drivers are not kept.
    #[must_use]
    pub fn to_withdraw(&self) -> usize
    {
        self.withdraw.len()
    }

    /// The phase is over: the withdrawn drivers are started again, and the
    /// added devices bound, unless the root disk is lost.
    #[must_use]
    pub fn over(&self) -> bool
    {
        self.stage == Stage::Over
    }

    /// Every driver the phase suspended is resumed or lost, and none can follow:
    /// the phase is over with no driver left to resume, as the root disk's loss
    /// can leave some, or it failed.
    #[must_use]
    pub fn ended(&self) -> bool
    {
        self.failed() || (self.over() && self.to_resume().is_none())
    }

    /// The machine may sleep, or have slept without its IOMMU settled yet: no
    /// unit translates, so nothing but the phase's own steps may call the
    /// IOMMU driver.
    #[must_use]
    pub fn asleep(&self) -> bool
    {
        matches!(self.stage, Stage::Ready | Stage::Restored)
    }

    /// Nothing can follow: no interrupt has a route.
    #[must_use]
    pub fn failed(&self) -> bool
    {
        self.stage == Stage::Failed
    }

    /// The root disk's driver is lost, so no driver is started.
    #[must_use]
    pub fn root_lost(&self) -> bool
    {
        self.root_lost
    }

    fn owned(&self, badge: u64) -> Result<(), Refusal>
    {
        if self.owner == badge
        {
            Ok(())
        }
        else
        {
            Err(Refusal::NotOwner)
        }
    }

    /// One step before the sleep: a driver withdrawn, one suspended, or every
    /// function quiet; [`Answer::Waits`] in place of the last two while a
    /// withdrawal is under way. After a refused one only an abort follows.
    ///
    /// # Errors
    /// Any [`Refusal`] but [`Refusal::NoInterruptRoute`] and
    /// [`Refusal::NotWithdrawn`].
    pub fn sleep_step(
        &mut self,
        badge: u64,
        machine: &mut impl Machine<Id = Id>,
    ) -> Result<Answer, Refusal>
    {
        self.owned(badge)?;
        if self.stage != Stage::Before
        {
            return Err(Refusal::OutOfOrder);
        }
        if let Some(&id) = self.withdraw.get(self.withdrawn)
        {
            machine.withdraw(id);
            self.withdrawn = self.withdrawn.saturating_add(1);
            return Ok(Answer::More);
        }
        let Some(clear) = machine.clear()
        else
        {
            return Ok(Answer::Waits);
        };
        if let Some(driver) = self.kept.iter_mut().find(|driver| !driver.told)
        {
            // Told whatever it answers, so an abort resumes it too.
            driver.told = true;
            let refusal = match machine.suspend(driver.id, &clear)
            {
                Suspended::Quiet { alarm } =>
                {
                    self.alarm |= alarm;
                    return Ok(Answer::More);
                }
                Suspended::Refused => Refusal::DriverRefused,
                Suspended::Missed => Refusal::DriverMissed,
            };
            self.stage = Stage::Refused;
            return Err(refusal);
        }
        self.quieted = true;
        if let Err(why) = machine.quiet(&clear)
        {
            self.stage = Stage::Refused;
            return Err(match why
            {
                NotQuiet::StillMaster => Refusal::StillMaster,
                NotQuiet::NotSaved => Refusal::NotSaved,
            });
        }
        self.stage = Stage::Ready;
        Ok(Answer::Done { alarm: self.alarm })
    }

    /// Give up a step that waited too long ([`Answer::Waits`]): only an abort
    /// follows, while the withdrawal goes on.
    pub fn give_up(&mut self) -> Refusal
    {
        self.stage = Stage::Refused;
        Refusal::NotWithdrawn
    }

    /// One step of the abort: the bus mastering back, or one driver resumed.
    ///
    /// # Errors
    /// [`Refusal::NotOwner`], [`Refusal::OutOfOrder`] once the first step
    /// after the wake was taken, or [`Refusal::NoInterruptRoute`] once that
    /// path lost the interrupts.
    pub fn abort_step(
        &mut self,
        badge: u64,
        machine: &mut impl Machine<Id = Id>,
    ) -> Result<Answer, Refusal>
    {
        self.owned(badge)?;
        match self.stage
        {
            Stage::Before | Stage::Refused | Stage::Ready =>
            {
                self.stage = Stage::Aborting;
                if self.quieted
                {
                    machine.undo();
                    return Ok(self.after_resume());
                }
                Ok(self.resume_next(machine))
            }
            Stage::Aborting => Ok(self.resume_next(machine)),
            Stage::Failed => Err(Refusal::NoInterruptRoute),
            Stage::Restored | Stage::Resuming | Stage::Over => Err(Refusal::OutOfOrder),
        }
    }

    /// One step after the wake: the configuration, one attempt at the IOMMU,
    /// or one driver resumed.
    ///
    /// # Errors
    /// [`Refusal::NotOwner`], [`Refusal::OutOfOrder`] unless every function
    /// was quiet, or [`Refusal::NoInterruptRoute`], which every later step
    /// answers too.
    pub fn wake_step(
        &mut self,
        badge: u64,
        machine: &mut impl Machine<Id = Id>,
    ) -> Result<Answer, Refusal>
    {
        self.owned(badge)?;
        match self.stage
        {
            Stage::Ready =>
            {
                machine.restore();
                self.stage = Stage::Restored;
                Ok(Answer::More)
            }
            Stage::Restored => match machine.iommu()
            {
                Iommu::Again => Ok(Answer::More),
                Iommu::Settled =>
                {
                    self.stage = Stage::Resuming;
                    Ok(self.after_resume())
                }
                Iommu::NoInterruptRoute =>
                {
                    self.stage = Stage::Failed;
                    Err(Refusal::NoInterruptRoute)
                }
            },
            Stage::Resuming => Ok(self.resume_next(machine)),
            Stage::Failed => Err(Refusal::NoInterruptRoute),
            Stage::Before | Stage::Refused | Stage::Aborting | Stage::Over =>
            {
                Err(Refusal::OutOfOrder)
            }
        }
    }

    /// The next driver to resume, its place in `kept`.
    fn to_resume(&self) -> Option<usize>
    {
        self.kept
            .iter()
            .enumerate()
            .filter(|(_, driver)| driver.told)
            .min_by_key(|(_, driver)| driver.class.resumed())
            .map(|(index, _)| index)
    }

    fn resume_next(&mut self, machine: &mut impl Machine<Id = Id>) -> Answer
    {
        if let Some(driver) = self.to_resume().and_then(|index| self.kept.get_mut(index))
        {
            driver.told = false;
            if !machine.resume(driver.id) && machine.died(driver.id)
            {
                self.root_lost = true;
                self.stage = Stage::Over;
                return Answer::RootLost;
            }
        }
        self.after_resume()
    }

    /// Whether another driver is left to resume; the phase is over when none
    /// is.
    fn after_resume(&mut self) -> Answer
    {
        if self.to_resume().is_some()
        {
            return Answer::More;
        }
        self.stage = Stage::Over;
        Answer::Done { alarm: false }
    }

    /// Take the steps the caller left, when it is gone or was told that no
    /// step follows: the abort while a function may still be a bus master,
    /// the steps after the wake once every one is quiet, since the machine may
    /// have slept, and the resumes left after the root disk was lost.
    pub fn finish_alone(&mut self, machine: &mut impl Machine<Id = Id>)
    {
        loop
        {
            let owner = self.owner;
            let step = match self.stage
            {
                Stage::Before | Stage::Refused | Stage::Aborting => self.abort_step(owner, machine),
                Stage::Ready | Stage::Restored | Stage::Resuming => self.wake_step(owner, machine),
                Stage::Over if self.to_resume().is_some() => Ok(self.resume_next(machine)),
                Stage::Over | Stage::Failed => return,
            };
            // The stage says what follows.
            let _ = step;
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const OWNER: u64 = 7;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Did
    {
        Withdraw(u8),
        Suspend(u8),
        Quiet,
        Undo,
        Restore,
        Iommu,
        Resume(u8),
        Died(u8),
    }

    /// Drivers: 1 and 2 are withdrawn, 3 is the root disk, 4 another disk, 5
    /// the RTC, 6 the TPM.
    #[derive(Default)]
    struct Fake
    {
        did: Vec<Did>,
        /// What a driver other than a quiet one answers `SUSPEND`.
        suspended: Option<(u8, Suspended)>,
        not_quiet: Option<NotQuiet>,
        iommu: Vec<Iommu>,
        lost: Vec<u8>,
        /// A withdrawal is under way.
        withdrawing: bool,
    }

    impl Machine for Fake
    {
        type Id = u8;

        fn withdraw(&mut self, id: u8)
        {
            self.did.push(Did::Withdraw(id));
        }

        fn clear(&self) -> Option<Clear>
        {
            (!self.withdrawing).then(crate::withdrawal::clear)
        }

        fn suspend(&mut self, id: u8, _clear: &Clear) -> Suspended
        {
            self.did.push(Did::Suspend(id));
            self.suspended
                .filter(|&(who, _)| who == id)
                .map_or(Suspended::Quiet { alarm: id == 5 }, |(_, answer)| answer)
        }

        fn quiet(&mut self, _clear: &Clear) -> Result<(), NotQuiet>
        {
            self.did.push(Did::Quiet);
            self.not_quiet.map_or(Ok(()), Err)
        }

        fn undo(&mut self)
        {
            self.did.push(Did::Undo);
        }

        fn restore(&mut self)
        {
            self.did.push(Did::Restore);
        }

        fn iommu(&mut self) -> Iommu
        {
            self.did.push(Did::Iommu);
            self.iommu.pop().unwrap_or(Iommu::Settled)
        }

        fn resume(&mut self, id: u8) -> bool
        {
            self.did.push(Did::Resume(id));
            !self.lost.contains(&id)
        }

        fn died(&mut self, id: u8) -> bool
        {
            self.did.push(Did::Died(id));
            id == 3
        }
    }

    fn phase() -> Phase<u8>
    {
        let drivers = [
            (3, Some(Kept::Block)),
            (1, None),
            (5, Some(Kept::Rtc)),
            (4, Some(Kept::Block)),
            (2, None),
            (6, Some(Kept::Tpm)),
        ];
        Phase::new(OWNER, drivers.into_iter()).unwrap()
    }

    /// Every step before the sleep, to its last answer or refusal.
    fn to_sleep(phase: &mut Phase<u8>, fake: &mut Fake) -> Result<Answer, Refusal>
    {
        loop
        {
            match phase.sleep_step(OWNER, fake)
            {
                Ok(Answer::More) =>
                {}
                end => return end,
            }
        }
    }

    // Defect caught: a client of a held disk told that no phase is open, or
    // that the last one ended later than it did, so that it gives a healthy
    // driver up or waits for one that nothing holds.
    #[test]
    fn a_record_answers_open_until_the_end_and_then_the_time_since()
    {
        let mut record = Record::default();
        assert_eq!(record.answer(50), DevicePhase::Never);
        record.ended(60);
        assert_eq!(record.answer(70), DevicePhase::Never);
        record.opened();
        assert_eq!(record.answer(1_000_000), DevicePhase::Open);
        record.ended(100);
        record.ended(400);
        assert_eq!(record.answer(500), DevicePhase::Ended { ago_ms: 400 });
        assert_eq!(record.answer(90), DevicePhase::Ended { ago_ms: 0 });
        record.opened();
        assert_eq!(record.answer(501), DevicePhase::Open);
    }

    const ASLEEP: [Did; 7] = [
        Did::Withdraw(1),
        Did::Withdraw(2),
        Did::Suspend(6),
        Did::Suspend(5),
        Did::Suspend(3),
        Did::Suspend(4),
        Did::Quiet,
    ];

    // Defect caught: a kept driver no phase suspends, which then blocks every
    // sleep or is taken for a driver to withdraw.
    #[test]
    fn every_class_a_declaration_may_keep_has_its_place()
    {
        for class in driver_binding::decl::KEPT_CLASSES
        {
            assert!(Kept::of_class(class).is_some(), "{class}");
        }
        assert_eq!(Kept::of_class("input"), None);
    }

    // Defect caught: a disk quiet before a driver whose pages can be on it, or
    // bus mastering off under a driver at work.
    #[test]
    fn the_drivers_go_to_sleep_in_order_one_a_step()
    {
        let (mut phase, mut fake) = (phase(), Fake::default());
        for (step, did) in ASLEEP.iter().enumerate()
        {
            let answer = phase.sleep_step(OWNER, &mut fake).unwrap();
            assert_eq!(fake.did.last(), Some(did));
            assert_eq!(fake.did.len(), step + 1, "one thing a step");
            // The alarm is named with the last answer alone.
            let last = step + 1 == ASLEEP.len();
            assert_eq!(
                answer,
                if last
                {
                    Answer::Done { alarm: true }
                }
                else
                {
                    Answer::More
                }
            );
        }
        assert_eq!(phase.sleep_step(OWNER, &mut fake), Err(Refusal::OutOfOrder));
        assert_eq!(phase.to_withdraw(), 2);
    }

    // Defect caught: a driver resumed before its unit translates, or a driver
    // started before the disks serve.
    #[test]
    fn the_machine_comes_back_in_order_one_a_step()
    {
        let (mut phase, mut fake) = (phase(), Fake::default());
        to_sleep(&mut phase, &mut fake).unwrap();
        fake.did.clear();
        fake.iommu = vec![Iommu::Settled, Iommu::Again];
        let order = [
            Did::Restore,
            Did::Iommu,
            Did::Iommu,
            Did::Resume(3),
            Did::Resume(4),
            Did::Resume(6),
            Did::Resume(5),
        ];
        for (step, did) in order.iter().enumerate()
        {
            assert!(!phase.over());
            // Until the IOMMU is settled no unit translates.
            assert_eq!(phase.asleep(), step < 3);
            let answer = phase.wake_step(OWNER, &mut fake).unwrap();
            assert_eq!(fake.did.last(), Some(did));
            assert_eq!(fake.did.len(), step + 1, "one thing a step");
            assert_eq!(answer == Answer::More, step + 1 < order.len());
        }
        assert!(phase.over() && !phase.root_lost());
    }

    // Defect caught: a kept driver that missed its bound withdrawn, or left
    // out of the abort.
    #[test]
    fn a_driver_that_does_not_suspend_is_resumed_by_the_abort()
    {
        for (answer, refusal) in [
            (Suspended::Refused, Refusal::DriverRefused),
            (Suspended::Missed, Refusal::DriverMissed),
        ]
        {
            let (mut phase, mut fake) = (phase(), Fake::default());
            fake.suspended = Some((3, answer));
            assert_eq!(to_sleep(&mut phase, &mut fake), Err(refusal));
            assert_eq!(phase.sleep_step(OWNER, &mut fake), Err(Refusal::OutOfOrder));
            assert_eq!(phase.wake_step(OWNER, &mut fake), Err(Refusal::OutOfOrder));
            fake.did.clear();
            assert_eq!(phase.abort_step(OWNER, &mut fake), Ok(Answer::More));
            assert_eq!(phase.abort_step(OWNER, &mut fake), Ok(Answer::More));
            assert_eq!(
                phase.abort_step(OWNER, &mut fake),
                Ok(Answer::Done { alarm: false })
            );
            // Driver 4 was sent nothing, and nothing was turned quiet.
            assert_eq!(fake.did, [Did::Resume(3), Did::Resume(6), Did::Resume(5)]);
            assert!(phase.over());
        }
    }

    // Defect caught: a driver suspended or the functions saved over a device a
    // withdrawn driver's copies can still set going, a step lost while it
    // waits, or a machine put to sleep after the wait was given up.
    #[test]
    fn what_follows_the_withdrawals_waits_for_their_end()
    {
        for steps in 0..ASLEEP.len()
        {
            let (mut phase, mut fake) = (phase(), Fake::default());
            for _ in 0..steps
            {
                assert_eq!(phase.sleep_step(OWNER, &mut fake), Ok(Answer::More));
            }
            fake.withdrawing = true;
            fake.did.clear();
            if steps < phase.to_withdraw()
            {
                assert_eq!(phase.sleep_step(OWNER, &mut fake), Ok(Answer::More));
                continue;
            }
            assert_eq!(phase.sleep_step(OWNER, &mut fake), Ok(Answer::Waits));
            assert_eq!(phase.sleep_step(OWNER, &mut fake), Ok(Answer::Waits));
            assert_eq!(fake.did, []);
            fake.withdrawing = false;
            phase.sleep_step(OWNER, &mut fake).unwrap();
            assert_eq!(fake.did, ASLEEP[steps..=steps]);
            if phase.asleep()
            {
                continue;
            }
            assert_eq!(phase.give_up(), Refusal::NotWithdrawn);
            assert_eq!(phase.sleep_step(OWNER, &mut fake), Err(Refusal::OutOfOrder));
            assert_eq!(phase.wake_step(OWNER, &mut fake), Err(Refusal::OutOfOrder));
            // An abort waits for no withdrawal.
            fake.withdrawing = true;
            phase.finish_alone(&mut fake);
            assert!(phase.over());
        }
    }

    // Defect caught: a driver whose refusal the caller did not live to follow
    // with an abort left down: one that missed its bound may have suspended.
    #[test]
    fn a_refusal_its_caller_left_is_resumed_by_the_phase_itself()
    {
        for answer in [Suspended::Refused, Suspended::Missed]
        {
            let (mut phase, mut fake) = (phase(), Fake::default());
            fake.suspended = Some((3, answer));
            to_sleep(&mut phase, &mut fake).unwrap_err();
            fake.did.clear();
            phase.finish_alone(&mut fake);
            assert_eq!(fake.did, [Did::Resume(3), Did::Resume(6), Did::Resume(5)]);
            assert!(phase.over());
        }
    }

    // Defect caught: bus mastering left off by an abort.
    #[test]
    fn an_abort_gives_bus_mastering_back_before_it_resumes()
    {
        for (not_quiet, answer) in [
            (None, Ok(Answer::Done { alarm: true })),
            (Some(NotQuiet::StillMaster), Err(Refusal::StillMaster)),
            (Some(NotQuiet::NotSaved), Err(Refusal::NotSaved)),
        ]
        {
            let (mut phase, mut fake) = (phase(), Fake::default());
            fake.not_quiet = not_quiet;
            assert_eq!(to_sleep(&mut phase, &mut fake), answer);
            fake.did.clear();
            while phase.abort_step(OWNER, &mut fake) == Ok(Answer::More)
            {}
            assert!(phase.over());
            assert_eq!(
                fake.did,
                [
                    Did::Undo,
                    Did::Resume(3),
                    Did::Resume(4),
                    Did::Resume(6),
                    Did::Resume(5)
                ]
            );
        }
    }

    // Defect caught: a driver that missed its RESUME taken for a serving one,
    // or drivers started on a system that is ending.
    #[test]
    fn a_driver_that_does_not_resume_is_handled_as_dead()
    {
        let (mut phase, mut fake) = (phase(), Fake::default());
        to_sleep(&mut phase, &mut fake).unwrap();
        fake.lost = vec![4];
        while phase.wake_step(OWNER, &mut fake) == Ok(Answer::More)
        {}
        assert!(phase.over() && !phase.root_lost() && phase.ended());
        assert!(fake.did.contains(&Did::Died(4)));
        assert_eq!(fake.did.last(), Some(&Did::Resume(5)));
    }

    // Defect caught: the shutdown after the root disk's loss kept waiting on
    // the phase, or on a disk still suspended.
    #[test]
    fn the_root_disks_loss_ends_the_steps_and_resumes_the_rest()
    {
        let (mut phase, mut fake) = (phase(), Fake::default());
        to_sleep(&mut phase, &mut fake).unwrap();
        fake.lost = vec![3];
        let end = loop
        {
            match phase.wake_step(OWNER, &mut fake)
            {
                Ok(Answer::More) =>
                {}
                end => break end,
            }
        };
        assert_eq!(end, Ok(Answer::RootLost));
        // Defect caught: a client of another disk told that the phase has ended
        // while that disk is suspended, which gives its healthy driver up.
        assert!(phase.over() && !phase.ended());
        assert_eq!(phase.wake_step(OWNER, &mut fake), Err(Refusal::OutOfOrder));
        fake.did.clear();
        phase.finish_alone(&mut fake);
        assert_eq!(fake.did, [Did::Resume(4), Did::Resume(6), Did::Resume(5)]);
        assert!(phase.over() && phase.root_lost() && phase.ended());
    }

    // Defect caught: a machine without interrupts taken for a woken one.
    #[test]
    fn nothing_follows_the_loss_of_every_interrupt_route()
    {
        let (mut phase, mut fake) = (phase(), Fake::default());
        to_sleep(&mut phase, &mut fake).unwrap();
        fake.iommu = vec![Iommu::NoInterruptRoute];
        assert_eq!(phase.wake_step(OWNER, &mut fake), Ok(Answer::More));
        assert_eq!(
            phase.wake_step(OWNER, &mut fake),
            Err(Refusal::NoInterruptRoute)
        );
        assert!(phase.failed() && phase.ended() && !phase.asleep());
        fake.did.clear();
        phase.finish_alone(&mut fake);
        assert_eq!(fake.did, []);
        assert!(!phase.over());
        // An owner that asks later, after the phase took these steps itself,
        // is told the devices are lost, not that no phase is open.
        for _ in 0..2
        {
            assert_eq!(
                phase.wake_step(OWNER, &mut fake),
                Err(Refusal::NoInterruptRoute)
            );
            assert_eq!(
                phase.abort_step(OWNER, &mut fake),
                Err(Refusal::NoInterruptRoute)
            );
        }
        assert_eq!(fake.did, []);
    }

    // Defect caught: a second caller steering a phase, or a step taken out of
    // its place.
    #[test]
    fn a_step_of_another_caller_or_out_of_order_does_nothing()
    {
        let (mut phase, mut fake) = (phase(), Fake::default());
        assert_eq!(phase.wake_step(OWNER, &mut fake), Err(Refusal::OutOfOrder));
        assert_eq!(phase.sleep_step(8, &mut fake), Err(Refusal::NotOwner));
        assert_eq!(phase.abort_step(8, &mut fake), Err(Refusal::NotOwner));
        assert_eq!(phase.wake_step(8, &mut fake), Err(Refusal::NotOwner));
        assert_eq!(fake.did, []);
        to_sleep(&mut phase, &mut fake).unwrap();
        phase.wake_step(OWNER, &mut fake).unwrap();
        fake.did.clear();
        assert_eq!(phase.abort_step(OWNER, &mut fake), Err(Refusal::OutOfOrder));
        assert_eq!(fake.did, []);
    }

    // Defect caught: a caller that went away leaving the drivers down, or an
    // abort run on a machine that has slept.
    #[test]
    fn a_phase_its_caller_left_ends_by_itself()
    {
        for steps in 0..=ASLEEP.len()
        {
            let (mut phase, mut fake) = (phase(), Fake::default());
            for _ in 0..steps
            {
                phase.sleep_step(OWNER, &mut fake).unwrap();
            }
            let suspended = fake
                .did
                .iter()
                .filter(|did| matches!(did, Did::Suspend(_)))
                .count();
            fake.did.clear();
            phase.finish_alone(&mut fake);
            assert!(phase.over());
            let slept = steps == ASLEEP.len();
            assert_eq!(fake.did.contains(&Did::Restore), slept, "after {steps}");
            assert!(!fake.did.contains(&Did::Undo));
            let resumed = fake
                .did
                .iter()
                .filter(|did| matches!(did, Did::Resume(_)))
                .count();
            assert_eq!(resumed, suspended);
        }
    }

    // Defect caught: a machine with no driver refused a phase.
    #[test]
    fn a_phase_with_no_driver_has_its_configuration_alone()
    {
        let mut fake = Fake::default();
        let mut phase = Phase::new(OWNER, core::iter::empty()).unwrap();
        assert_eq!(
            phase.sleep_step(OWNER, &mut fake),
            Ok(Answer::Done { alarm: false })
        );
        assert_eq!(phase.wake_step(OWNER, &mut fake), Ok(Answer::More));
        assert_eq!(
            phase.wake_step(OWNER, &mut fake),
            Ok(Answer::Done { alarm: false })
        );
        assert_eq!(fake.did, [Did::Quiet, Did::Restore, Did::Iommu]);
    }
}
