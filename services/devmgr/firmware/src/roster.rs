// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/roster.rs

//! Settle bookkeeping for one batch of spawned drivers.
//!
//! devmgr serves a driver's service endpoint through the registry only once
//! the driver has reported its device ready. It spawns a batch of drivers,
//! then settles the batch: each driver either reports ready (`DRIVER_READY`)
//! or dies, and devmgr observes the death through the death observers bound
//! on the driver's main thread and on its address space, either of which
//! may post it first. [`Roster`] records each driver of the batch under its
//! device badge, takes those two events, says when the batch is settled, and
//! yields each driver's outcome in spawn order, so the served drivers keep
//! that order for the registry's instance ordinals. [`settle`] is devmgr's
//! settle loop over those events, bounded in time; the kernel objects behind
//! them (the wait set, the death event queue, the private driver endpoint) and
//! the clock reach it through [`SettleEvents`], which keeps this module free of
//! syscalls and host-testable.

extern crate alloc;

use alloc::collections::TryReserveError;
use alloc::vec::Vec;
use core::time::Duration;

use ipc::devmgr_labels::DriverOp;
use syscall_abi::SyscallError;

/// Where one driver of the batch stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverState
{
    /// Spawned; neither a ready report nor a death observed yet.
    Pending,
    /// Reported its device ready, and no death observed since.
    Ready,
    /// Died. A later ready report does not revive it.
    Dead,
}

/// What [`Roster::mark_ready`] made of a ready report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadyReport
{
    /// The driver was pending and is now ready.
    Accepted,
    /// The driver had already reported ready; nothing changed.
    Repeated,
    /// The driver's death was already observed; it stays dead.
    AfterDeath,
    /// No driver of the batch carries that badge.
    Unknown,
}

impl ReadyReport
{
    /// Whether the report is answered as accepted: the driver is ready
    /// after it. A report after the driver's death, or from a badge the batch
    /// does not hold, is refused, and the driver exits on the refusal.
    #[must_use]
    pub fn is_accepted(self) -> bool
    {
        matches!(self, Self::Accepted | Self::Repeated)
    }
}

/// How a settle batch answers one call on its private endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverReply
{
    /// A `QUERY_DEVICE_INFO` call, answered from the device catalog.
    DeviceInfo,
    /// A `DRIVER_READY` call the roster took as accepted.
    ReadyAccepted,
    /// A `DRIVER_READY` call the roster refused; the driver exits.
    ReadyRefused,
}

/// Decide the reply to an admitted call for `op` on a settle batch's private
/// endpoint, sent on `badge`, taking a `DRIVER_READY` report into `roster`.
#[must_use]
pub fn answer_driver_call<T>(roster: &mut Roster<T>, op: DriverOp, badge: u64) -> DriverReply
{
    match op
    {
        DriverOp::DeviceInfo => DriverReply::DeviceInfo,
        DriverOp::Ready if roster.mark_ready(badge).is_accepted() => DriverReply::ReadyAccepted,
        DriverOp::Ready => DriverReply::ReadyRefused,
    }
}

/// What woke a settle loop's wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettleWake
{
    /// The death event queue holds at least one post.
    Death,
    /// A driver call is queued on the batch's private endpoint.
    Driver,
    /// No source was ready by the settle's bound: the drivers still pending
    /// are not served.
    Timeout,
    /// Any other wake; the loop waits again.
    Other,
}

/// Wait-set badge of the control thread's job notification.
pub const WS_BADGE_JOB: u64 = 1;
/// Wait-set badge of a settling batch's private driver endpoint.
pub const WS_BADGE_DRIVER: u64 = 2;
/// Wait-set badge of the driver death queues.
pub const WS_BADGE_DEATH: u64 = 3;

/// What a bounded wait on a settling batch's wait set reports: the badge of
/// the ready member, or the wait's syscall error. An interrupted wait names no
/// source and leaves the set as it was, so the loop waits again, for what is
/// left of its bound.
///
/// # Errors
/// Returns the error of a wait that cannot be made again.
pub fn settle_wake(waited: Result<u64, i64>) -> Result<SettleWake, i64>
{
    match waited
    {
        Ok(WS_BADGE_DEATH) => Ok(SettleWake::Death),
        Ok(WS_BADGE_DRIVER) => Ok(SettleWake::Driver),
        Ok(_) => Ok(SettleWake::Other),
        Err(e) if e == SyscallError::WouldBlock as i64 => Ok(SettleWake::Timeout),
        Err(e) if e == SyscallError::Interrupted as i64 => Ok(SettleWake::Other),
        Err(e) => Err(e),
    }
}

/// What woke the control thread's wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlWake
{
    /// The job notification was signalled.
    Job,
    /// A death queue holds at least one post.
    Death,
    /// The wait's timeout passed with nothing ready.
    Timeout,
    /// Any other wake, an interrupted wait among them; the caller waits again.
    Other,
}

/// What a wait of the control thread on the death watch's wait set reports:
/// the badge of the ready member, or the wait's syscall error. An interrupted
/// wait names no source and leaves the set as it was, so it is no failure and
/// ends no caller's loop.
///
/// # Errors
/// Returns the error of a wait that cannot be made again.
pub fn control_wake(waited: Result<u64, i64>) -> Result<ControlWake, i64>
{
    match waited
    {
        Ok(WS_BADGE_JOB) => Ok(ControlWake::Job),
        Ok(WS_BADGE_DEATH) => Ok(ControlWake::Death),
        Ok(_) => Ok(ControlWake::Other),
        Err(e) if e == SyscallError::WouldBlock as i64 => Ok(ControlWake::Timeout),
        Err(e) if e == SyscallError::Interrupted as i64 => Ok(ControlWake::Other),
        Err(e) => Err(e),
    }
}

/// How [`settle`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettleEnd
{
    /// Every driver of the batch reported ready or died.
    Settled,
    /// The bound elapsed first; the drivers still pending stay pending.
    TimedOut,
}

/// The kernel objects one batch settles over, as [`settle`] drives them.
pub trait SettleEvents<T>
{
    /// Why a wait failed.
    type Error;

    /// Block until the batch's wait set reports a source, for `left` at
    /// most: [`SettleWake::Timeout`] when none is ready by then. With `left`
    /// zero, report a source that is ready now, without blocking.
    ///
    /// # Errors
    /// Returns the wait's failure; [`settle`] then ends early.
    fn wait(&mut self, left: Duration) -> Result<SettleWake, Self::Error>;

    /// The time now, from a fixed point of the settle's own.
    fn now(&self) -> Duration;

    /// Take the next death post the event queue holds, if any, without
    /// blocking.
    fn try_death(&mut self) -> Option<DeathPost>;

    /// Receive one driver call on the private endpoint and answer it,
    /// taking a ready report into `roster`.
    fn serve_driver(&mut self, roster: &mut Roster<T>);

    /// A death post named the driver under `badge` (`reason` is the post's
    /// exit reason), and `roster` now holds it dead.
    fn on_death(&mut self, badge: u64, reason: u64);

    /// A death post named no driver of the batch: the death of a driver an
    /// earlier batch settled, which the caller withdraws, or of one it no
    /// longer tracks.
    fn on_other_death(&mut self, post: DeathPost);
}

/// One death post of the batch's event queue, decoded from its two words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeathPost
{
    /// The driver's device badge: the full `u64` correlator its death
    /// observer was bound with.
    pub badge: u64,
    /// The driver thread's exit reason.
    pub reason: u64,
}

/// Settle `roster`: serve the drivers' calls and take their deaths until
/// every driver has reported ready or died, or `bound` has elapsed, then take
/// every death still queued, so a driver that died
/// after reporting ready, with its death queued when the last report settled
/// the batch, is not served, unless the caller takes that death itself
/// ([`Roster::take_early_death`]). A death post for a badge the batch does not
/// hold goes to [`SettleEvents::on_other_death`], so no post is lost.
///
/// The bound is the drivers' time to set up, during which this loop answers
/// their calls. The time [`SettleEvents::on_other_death`] takes, in which it
/// answers none, is added to it, so a withdrawal of another batch's driver
/// takes none of theirs. Once it has elapsed, what is ready already is still
/// taken: a report made in time is served however late the loop comes to it.
/// That is at most one wake for each driver, beside the deaths, so a driver
/// that keeps its endpoint ready does not extend the settle.
///
/// # Errors
/// Returns the wait's failure, after taking the queued deaths; the drivers
/// still pending are then not served.
pub fn settle<T, E: SettleEvents<T>>(
    events: &mut E,
    roster: &mut Roster<T>,
    bound: Duration,
) -> Result<SettleEnd, E::Error>
{
    // A sum past the clock's range is a bound no settle reaches.
    let mut deadline = events.now().saturating_add(bound);
    let mut late_wakes = roster.len();
    let mut result = Ok(SettleEnd::Settled);
    while !roster.is_settled()
    {
        let left = deadline.saturating_sub(events.now());
        let wake = match events.wait(left)
        {
            Ok(wake) => wake,
            Err(e) =>
            {
                result = Err(e);
                break;
            }
        };
        if wake == SettleWake::Death
        {
            let withdrawing = drain_deaths(events, roster);
            deadline = deadline.saturating_add(withdrawing);
            continue;
        }
        if wake == SettleWake::Timeout || (left.is_zero() && late_wakes == 0)
        {
            result = Ok(SettleEnd::TimedOut);
            break;
        }
        if left.is_zero()
        {
            // Above 0, by the check before.
            late_wakes = late_wakes.saturating_sub(1);
        }
        if wake == SettleWake::Driver
        {
            events.serve_driver(roster);
        }
    }
    drain_deaths(events, roster);
    result
}

/// Mark dead every driver whose death the event queue holds, handing each
/// post for a badge the batch does not hold to the caller. A post for a
/// driver the batch already holds dead is dropped: a fault or exit of a
/// driver's main thread that is its first terminal end posts to both its
/// observers, the main thread's and its address space's, with the same
/// badge. Returns the time the caller took with its posts.
fn drain_deaths<T, E: SettleEvents<T>>(events: &mut E, roster: &mut Roster<T>) -> Duration
{
    let mut others = Duration::ZERO;
    while let Some(post) = events.try_death()
    {
        if roster.state(post.badge) == Some(DriverState::Dead)
        {
            continue;
        }
        if roster.mark_dead(post.badge, post.reason)
        {
            events.on_death(post.badge, post.reason);
        }
        else
        {
            let begun = events.now();
            events.on_other_death(post);
            others = others.saturating_add(events.now().saturating_sub(begun));
        }
    }
    others
}

/// One driver of the batch: its device badge, the caller's record of it,
/// and its state.
struct Entry<T>
{
    badge: u64,
    driver: T,
    state: DriverState,
    /// The exit reason of a death that came after the ready report.
    early_death: Option<u64>,
}

/// The drivers of one spawn batch, in spawn order.
pub struct Roster<T>
{
    entries: Vec<Entry<T>>,
}

impl<T> Default for Roster<T>
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl<T> Roster<T>
{
    /// An empty roster.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            entries: Vec::new(),
        }
    }

    /// Reserve room for one more driver, so a spawn is attempted only when
    /// its driver can be recorded.
    ///
    /// # Errors
    /// Returns the allocation error when the roster cannot grow.
    pub fn try_reserve_one(&mut self) -> Result<(), TryReserveError>
    {
        self.entries.try_reserve(1)
    }

    /// Record a spawned driver as pending under its device `badge`. Returns
    /// the driver back when the roster has no reserved room for it (call
    /// [`try_reserve_one`](Self::try_reserve_one) first) or already holds
    /// that badge, which device badges never repeat.
    ///
    /// # Errors
    /// Returns `driver` unrecorded in either case.
    pub fn add(&mut self, badge: u64, driver: T) -> Result<(), T>
    {
        if self.entries.len() == self.entries.capacity()
            || self.entries.iter().any(|e| e.badge == badge)
        {
            return Err(driver);
        }
        self.entries.push(Entry {
            badge,
            driver,
            state: DriverState::Pending,
            early_death: None,
        });
        Ok(())
    }

    /// The number of drivers recorded.
    #[must_use]
    pub fn len(&self) -> usize
    {
        self.entries.len()
    }

    /// Whether no driver is recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool
    {
        self.entries.is_empty()
    }

    /// The state of the driver under `badge`, if the batch holds one.
    #[must_use]
    pub fn state(&self, badge: u64) -> Option<DriverState>
    {
        self.entries
            .iter()
            .find(|e| e.badge == badge)
            .map(|e| e.state)
    }

    /// Take a ready report from the driver under `badge`.
    pub fn mark_ready(&mut self, badge: u64) -> ReadyReport
    {
        let Some(entry) = self.entries.iter_mut().find(|e| e.badge == badge)
        else
        {
            return ReadyReport::Unknown;
        };
        match entry.state
        {
            DriverState::Pending =>
            {
                entry.state = DriverState::Ready;
                ReadyReport::Accepted
            }
            DriverState::Ready => ReadyReport::Repeated,
            DriverState::Dead => ReadyReport::AfterDeath,
        }
    }

    /// Take the death of the driver under `badge`, whatever it reported
    /// before, `reason` being its post's exit reason. Returns `false` when no
    /// driver of the batch carries that badge.
    pub fn mark_dead(&mut self, badge: u64, reason: u64) -> bool
    {
        let Some(entry) = self.entries.iter_mut().find(|e| e.badge == badge)
        else
        {
            return false;
        };
        if entry.state == DriverState::Ready
        {
            entry.early_death = Some(reason);
        }
        entry.state = DriverState::Dead;
        true
    }

    /// Serve the driver under `badge` although it died, when it had reported
    /// ready first: it is [`DriverState::Ready`] again and its death post is
    /// returned, for a caller that handles the death as a served driver's.
    /// That is the IOMMU driver's: from its ready report its units translate,
    /// so its death is a restart's, never a driver that did not start.
    /// `None`, nothing changed, for a driver that lives or died before it
    /// reported ready.
    #[must_use]
    pub fn take_early_death(&mut self, badge: u64) -> Option<DeathPost>
    {
        let entry = self.entries.iter_mut().find(|e| e.badge == badge)?;
        let reason = entry.early_death.take()?;
        entry.state = DriverState::Ready;
        Some(DeathPost { badge, reason })
    }

    /// Whether every driver has reported ready or died. An empty roster is
    /// settled.
    #[must_use]
    pub fn is_settled(&self) -> bool
    {
        self.entries.iter().all(|e| e.state != DriverState::Pending)
    }

    /// Consume the roster, yielding each driver with its final state, in
    /// spawn order. The registry serves a driver whose state is
    /// [`DriverState::Ready`]: it reported ready and was not seen to die. One
    /// still [`DriverState::Pending`] is alive but not set up (the settle's
    /// bound elapsed, or its wait failed), so a caller that stops settling
    /// early serves only the drivers known ready and destroys the rest.
    pub fn into_outcomes(self) -> impl Iterator<Item = (DriverState, T)>
    {
        self.entries.into_iter().map(|e| (e.state, e.driver))
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A roster of `badges.len()` pending drivers, each recorded as its own
    /// badge.
    fn roster_of(badges: &[u64]) -> Roster<u64>
    {
        let mut r = Roster::new();
        for &b in badges
        {
            r.try_reserve_one().unwrap();
            r.add(b, b).unwrap();
        }
        r
    }

    fn served(r: Roster<u64>) -> Vec<u64>
    {
        r.into_outcomes()
            .filter_map(|(state, d)| (state == DriverState::Ready).then_some(d))
            .collect()
    }

    #[test]
    fn empty_roster_is_settled_and_serves_nothing()
    {
        let r: Roster<u64> = Roster::new();
        assert!(r.is_settled());
        assert!(r.is_empty());
        assert_eq!(served(r), [] as [u64; 0]);
    }

    #[test]
    fn batch_settles_only_once_every_driver_is_resolved()
    {
        let mut r = roster_of(&[1, 2, 3]);
        assert!(!r.is_settled());
        assert_eq!(r.mark_ready(1), ReadyReport::Accepted);
        assert!(!r.is_settled());
        assert!(r.mark_dead(2, 7));
        assert!(!r.is_settled());
        assert_eq!(r.mark_ready(3), ReadyReport::Accepted);
        assert!(r.is_settled());
    }

    #[test]
    fn driver_dying_in_setup_is_not_served_and_later_ordinals_close_up()
    {
        // The first of three disks' drivers exits in its device setup: the
        // other two are served at ordinals 0 and 1, in spawn order.
        let mut r = roster_of(&[1, 2, 3]);
        assert!(r.mark_dead(1, 7));
        assert_eq!(r.mark_ready(3), ReadyReport::Accepted);
        assert_eq!(r.mark_ready(2), ReadyReport::Accepted);
        assert!(r.is_settled());
        assert_eq!(served(r), [2, 3]);
    }

    #[test]
    fn death_after_ready_withdraws_the_driver()
    {
        let mut r = roster_of(&[1, 2]);
        assert_eq!(r.mark_ready(1), ReadyReport::Accepted);
        assert_eq!(r.mark_ready(2), ReadyReport::Accepted);
        assert!(r.mark_dead(1, 7));
        assert_eq!(r.state(1), Some(DriverState::Dead));
        assert_eq!(served(r), [2]);
    }

    // Defect caught: an IOMMU driver that died between its ready report and
    // the settle's last drain read as one that never started, its units left
    // translating with no restart.
    #[test]
    fn a_death_after_the_ready_report_can_be_taken_by_the_caller()
    {
        let mut r = roster_of(&[1, 2, 3]);
        let mut s = Script {
            wakes: vec![
                (Ok(SettleWake::Driver), vec![post(2, 5)]),
                (Ok(SettleWake::Death), vec![]),
                (Ok(SettleWake::Driver), vec![post(1, 7), post(1, 0)]),
            ],
            calls: vec![1, 3],
            ..Script::default()
        };
        assert_eq!(settle(&mut s, &mut r, BOUND), Ok(SettleEnd::Settled));
        assert_eq!(s.other_deaths, [] as [DeathPost; 0]);
        // Driver 2 died before a report, driver 3 lives, and no driver 9 is
        // in the batch.
        for badge in [2, 3, 9]
        {
            assert_eq!(r.take_early_death(badge), None);
        }
        assert_eq!(r.state(2), Some(DriverState::Dead));
        // The first post's reason is the death's.
        assert_eq!(r.take_early_death(1), Some(post(1, 7)));
        assert_eq!(r.take_early_death(1), None);
        assert_eq!(served(r), [1, 3]);
    }

    #[test]
    fn ready_report_after_death_does_not_revive()
    {
        let mut r = roster_of(&[1]);
        assert!(r.mark_dead(1, 7));
        assert_eq!(r.mark_ready(1), ReadyReport::AfterDeath);
        assert_eq!(r.state(1), Some(DriverState::Dead));
        assert_eq!(served(r), [] as [u64; 0]);
    }

    #[test]
    fn repeated_and_unknown_reports_change_nothing()
    {
        let mut r = roster_of(&[1, 2]);
        assert_eq!(r.mark_ready(1), ReadyReport::Accepted);
        assert_eq!(r.mark_ready(1), ReadyReport::Repeated);
        assert_eq!(r.mark_ready(9), ReadyReport::Unknown);
        assert!(!r.mark_dead(9, 7));
        assert_eq!(r.state(2), Some(DriverState::Pending));
        assert_eq!(r.state(9), None);
        assert!(!r.is_settled());
    }

    #[test]
    fn pending_driver_is_not_served()
    {
        let mut r = roster_of(&[1, 2]);
        assert_eq!(r.mark_ready(2), ReadyReport::Accepted);
        assert_eq!(served(r), [2]);
    }

    /// A scripted settle source: `wakes` in order, a death queue the
    /// script fills as it goes, and the badge each driver call reports ready.
    #[derive(Default)]
    struct Script
    {
        /// Each wake, with the death posts queued just before it reports.
        wakes: Vec<(Result<SettleWake, ()>, Vec<DeathPost>)>,
        /// The ready-report badge of each driver call, in order.
        calls: Vec<u64>,
        queue: Vec<DeathPost>,
        replies: Vec<bool>,
        deaths: Vec<(u64, u64)>,
        other_deaths: Vec<DeathPost>,
        /// The time now, which a wait that times out and a death handed to
        /// the caller, `withdrawal` long, move on.
        now: Duration,
        withdrawal: Duration,
        /// How long each wait may block.
        waits: Vec<Duration>,
    }

    /// The bound of the scripted settles.
    const BOUND: Duration = Duration::from_secs(10);

    impl SettleEvents<u64> for Script
    {
        type Error = ();

        fn wait(&mut self, left: Duration) -> Result<SettleWake, ()>
        {
            self.waits.push(left);
            let (wake, posts) = self.wakes.remove(0);
            self.queue.extend(posts);
            if wake == Ok(SettleWake::Timeout)
            {
                self.now += left;
            }
            wake
        }

        fn now(&self) -> Duration
        {
            self.now
        }

        fn try_death(&mut self) -> Option<DeathPost>
        {
            (!self.queue.is_empty()).then(|| self.queue.remove(0))
        }

        fn serve_driver(&mut self, roster: &mut Roster<u64>)
        {
            let badge = self.calls.remove(0);
            self.replies.push(roster.mark_ready(badge).is_accepted());
        }

        fn on_death(&mut self, badge: u64, reason: u64)
        {
            self.deaths.push((badge, reason));
        }

        fn on_other_death(&mut self, post: DeathPost)
        {
            self.other_deaths.push(post);
            self.now += self.withdrawal;
        }
    }

    fn post(badge: u64, reason: u64) -> DeathPost
    {
        DeathPost { badge, reason }
    }

    // Defect caught: an interrupted wait ending the settle, its drivers still
    // pending withdrawn with it.
    #[test]
    fn a_wait_ends_the_settle_only_on_an_error_of_the_set()
    {
        assert_eq!(settle_wake(Ok(WS_BADGE_DEATH)), Ok(SettleWake::Death));
        assert_eq!(settle_wake(Ok(WS_BADGE_DRIVER)), Ok(SettleWake::Driver));
        assert_eq!(settle_wake(Ok(1)), Ok(SettleWake::Other));
        let failed = |e: SyscallError| settle_wake(Err(e as i64));
        assert_eq!(failed(SyscallError::WouldBlock), Ok(SettleWake::Timeout));
        assert_eq!(failed(SyscallError::Interrupted), Ok(SettleWake::Other));
        let gone = SyscallError::InvalidCapability;
        assert_eq!(failed(gone), Err(gone as i64));
    }

    // Defect caught: an interrupted wait ending the wait for the boot IOMMU
    // driver's death post, the boot devices then bound with no driver serving.
    #[test]
    fn a_control_wait_fails_only_on_an_error_of_the_set()
    {
        assert_eq!(control_wake(Ok(WS_BADGE_JOB)), Ok(ControlWake::Job));
        assert_eq!(control_wake(Ok(WS_BADGE_DEATH)), Ok(ControlWake::Death));
        assert_eq!(control_wake(Ok(WS_BADGE_DRIVER)), Ok(ControlWake::Other));
        let failed = |e: SyscallError| control_wake(Err(e as i64));
        assert_eq!(failed(SyscallError::WouldBlock), Ok(ControlWake::Timeout));
        assert_eq!(failed(SyscallError::Interrupted), Ok(ControlWake::Other));
        let gone = SyscallError::InvalidCapability;
        assert_eq!(failed(gone), Err(gone as i64));
    }

    #[test]
    fn death_queued_when_the_last_report_settles_is_taken()
    {
        // Driver 1 reports ready, then dies; its death is queued when the
        // wait reports driver 2's ready call first, which settles the batch.
        let mut r = roster_of(&[1, 2]);
        let mut s = Script {
            wakes: vec![
                (Ok(SettleWake::Driver), vec![]),
                (Ok(SettleWake::Driver), vec![post(1, 7)]),
            ],
            calls: vec![1, 2],
            ..Script::default()
        };
        assert_eq!(settle(&mut s, &mut r, BOUND), Ok(SettleEnd::Settled));
        assert_eq!(s.deaths, [(1, 7)]);
        assert_eq!(served(r), [2]);
    }

    #[test]
    fn settle_serves_reports_and_takes_deaths_until_settled()
    {
        let mut r = roster_of(&[1, 2, 3]);
        let mut s = Script {
            wakes: vec![
                (Ok(SettleWake::Other), vec![]),
                (Ok(SettleWake::Death), vec![post(2, 1), post(9, 1)]),
                (Ok(SettleWake::Driver), vec![]),
                (Ok(SettleWake::Driver), vec![]),
                (Ok(SettleWake::Driver), vec![]),
            ],
            calls: vec![3, 2, 1],
            ..Script::default()
        };
        assert_eq!(settle(&mut s, &mut r, BOUND), Ok(SettleEnd::Settled));
        // Driver 2's report after its death is refused; the post for a badge
        // the batch does not hold goes to the caller; the loop stops once
        // settled.
        assert_eq!(s.replies, [true, false, true]);
        assert_eq!(s.deaths, [(2, 1)]);
        assert_eq!(s.other_deaths, [post(9, 1)]);
        assert_eq!(s.wakes, [] as [(Result<SettleWake, ()>, Vec<DeathPost>); 0]);
        assert_eq!(served(r), [1, 3]);
    }

    #[test]
    fn wait_failure_ends_the_settle_with_pending_not_served()
    {
        let mut r = roster_of(&[1, 2, 3]);
        let mut s = Script {
            wakes: vec![
                (Ok(SettleWake::Driver), vec![]),
                (Err(()), vec![post(2, 3)]),
            ],
            calls: vec![1],
            ..Script::default()
        };
        assert_eq!(settle(&mut s, &mut r, BOUND), Err(()));
        assert_eq!(s.deaths, [(2, 3)]);
        assert_eq!(served(r), [1]);
    }

    #[test]
    fn a_second_death_post_of_a_dead_driver_is_dropped()
    {
        // Driver 1's main thread takes its first terminal fault: its thread
        // observer and its address-space observer both post its badge. The death is taken
        // once, and the repeat reaches neither `on_death` nor the caller.
        let mut r = roster_of(&[1, 2]);
        let mut s = Script {
            wakes: vec![
                (
                    Ok(SettleWake::Death),
                    vec![post(1, 0x100e), post(1, 0x100e)],
                ),
                (Ok(SettleWake::Driver), vec![post(1, 0x100e)]),
            ],
            calls: vec![2],
            ..Script::default()
        };
        assert_eq!(settle(&mut s, &mut r, BOUND), Ok(SettleEnd::Settled));
        assert_eq!(s.deaths, [(1, 0x100e)]);
        assert_eq!(s.other_deaths, [] as [DeathPost; 0]);
        assert_eq!(served(r), [2]);
    }

    #[test]
    fn death_names_its_driver_by_the_full_badge()
    {
        // Two badges that share their low 32 bits: the death of the wide one
        // marks only it, and its full exit reason reaches `on_death`.
        let wide = (1 << 40) | 5;
        let mut r = roster_of(&[5, wide]);
        let mut s = Script {
            wakes: vec![
                (Ok(SettleWake::Death), vec![post(wide, 0x1_8000_0001)]),
                (Ok(SettleWake::Driver), vec![]),
            ],
            calls: vec![5],
            ..Script::default()
        };
        assert_eq!(settle(&mut s, &mut r, BOUND), Ok(SettleEnd::Settled));
        assert_eq!(s.deaths, [(wide, 0x1_8000_0001)]);
        assert_eq!(served(r), [5]);
    }

    #[test]
    fn timeout_ends_the_settle_with_pending_drivers_left_pending()
    {
        // Driver 1 reports ready; driver 2 hangs in its setup; the bound
        // elapses. Driver 3's death, queued at the timeout, is still taken.
        let mut r = roster_of(&[1, 2, 3]);
        let mut s = Script {
            wakes: vec![
                (Ok(SettleWake::Driver), vec![]),
                (Ok(SettleWake::Timeout), vec![post(3, 4)]),
                (Ok(SettleWake::Driver), vec![]),
            ],
            calls: vec![1],
            ..Script::default()
        };
        assert_eq!(settle(&mut s, &mut r, BOUND), Ok(SettleEnd::TimedOut));
        assert_eq!(s.deaths, [(3, 4)]);
        // The wake after the timeout is never taken.
        assert_eq!(s.wakes.len(), 1);
        let outcomes: Vec<_> = r.into_outcomes().collect();
        assert_eq!(
            outcomes,
            [
                (DriverState::Ready, 1),
                (DriverState::Pending, 2),
                (DriverState::Dead, 3)
            ]
        );
    }

    // Defect caught: a driver whose report was queued in time destroyed as not
    // ready, since the withdrawal of another batch's driver outlasted the
    // bound.
    #[test]
    fn a_long_withdrawal_takes_no_time_from_the_batch()
    {
        let mut r = roster_of(&[1, 2]);
        let mut s = Script {
            wakes: vec![
                (Ok(SettleWake::Death), vec![post(40, 2)]),
                (Ok(SettleWake::Driver), vec![]),
                (Ok(SettleWake::Driver), vec![]),
            ],
            calls: vec![1, 2],
            withdrawal: 3 * BOUND,
            ..Script::default()
        };
        assert_eq!(settle(&mut s, &mut r, BOUND), Ok(SettleEnd::Settled));
        assert_eq!(s.other_deaths, [post(40, 2)]);
        assert_eq!(s.waits, [BOUND; 3]);
        assert_eq!(served(r), [1, 2]);
    }

    // Defect caught: a report queued when the loop finds the bound elapsed
    // left unread, and a driver that never stops calling holding the settle
    // past its bound.
    #[test]
    fn what_is_ready_at_the_bound_is_taken_once_for_each_driver()
    {
        let mut r = roster_of(&[1, 2]);
        let ready = || (Ok(SettleWake::Driver), vec![]);
        let mut s = Script {
            wakes: vec![ready(), ready(), ready(), ready()],
            // Badge 9 is in no batch, so its reports settle nothing.
            calls: vec![9, 1, 9, 9],
            ..Script::default()
        };
        assert_eq!(
            settle(&mut s, &mut r, Duration::ZERO),
            Ok(SettleEnd::TimedOut)
        );
        assert_eq!(s.waits, [Duration::ZERO; 3]);
        assert_eq!(s.calls, [9, 9]);
        assert_eq!(served(r), [1]);
    }

    #[test]
    fn death_outside_the_batch_reaches_the_caller_in_the_final_drain()
    {
        // The last ready report settles the batch while the death of a
        // driver an earlier batch settled is still queued.
        let mut r = roster_of(&[1]);
        let mut s = Script {
            wakes: vec![(Ok(SettleWake::Driver), vec![post(40, 2)])],
            calls: vec![1],
            ..Script::default()
        };
        assert_eq!(settle(&mut s, &mut r, BOUND), Ok(SettleEnd::Settled));
        assert_eq!(s.deaths, [] as [(u64, u64); 0]);
        assert_eq!(s.other_deaths, [post(40, 2)]);
        assert_eq!(served(r), [1]);
    }

    #[test]
    fn a_driver_call_is_answered_by_its_operation()
    {
        let mut r = roster_of(&[1, 2]);
        assert_eq!(
            answer_driver_call(&mut r, DriverOp::DeviceInfo, 1),
            DriverReply::DeviceInfo
        );
        // The device query did not mark driver 1.
        assert_eq!(r.state(1), Some(DriverState::Pending));
        assert_eq!(
            answer_driver_call(&mut r, DriverOp::Ready, 1),
            DriverReply::ReadyAccepted
        );
        assert_eq!(r.state(1), Some(DriverState::Ready));
        assert!(r.mark_dead(2, 7));
        // Neither a dead driver nor a badge outside the batch reports ready.
        for badge in [2, 9]
        {
            assert_eq!(
                answer_driver_call(&mut r, DriverOp::Ready, badge),
                DriverReply::ReadyRefused
            );
        }
    }

    #[test]
    fn only_accepted_and_repeated_reports_are_answered_as_accepted()
    {
        assert!(ReadyReport::Accepted.is_accepted());
        assert!(ReadyReport::Repeated.is_accepted());
        assert!(!ReadyReport::AfterDeath.is_accepted());
        assert!(!ReadyReport::Unknown.is_accepted());
    }

    #[test]
    fn add_refuses_without_reserved_room_or_for_a_repeated_badge()
    {
        let mut r = Roster::new();
        assert_eq!(r.add(1, 10), Err(10));
        r.try_reserve_one().unwrap();
        assert_eq!(r.add(1, 10), Ok(()));
        r.try_reserve_one().unwrap();
        assert_eq!(r.add(1, 11), Err(11));
        assert_eq!(r.len(), 1);
    }
}
