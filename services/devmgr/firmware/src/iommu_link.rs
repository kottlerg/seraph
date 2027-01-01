// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/iommu_link.rs

//! Which instance of the IOMMU driver devmgr calls, and whether it serves
//! ([`Link`]), across the instances' deaths and restarts
//! (`docs/device-management.md` § IOMMU Driver Restart).
//!
//! devmgr's threads share one [`Link`] under a lock: the control thread, which
//! spawns and restarts the driver, the DMA thread, whose calls wait for a
//! restart, and the death watch thread of each instance. Every transition
//! returns a [`Step`], which says whether another instance is called or the
//! phase is another one, so the holder of the lock wakes the threads waiting
//! for a change of either after each one that made it.

/// An instance of the driver as devmgr calls it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Called
{
    /// The instance's service endpoint, which devmgr created; the driver
    /// receives on a copy. devmgr deletes a dead instance's once a later one
    /// has committed.
    pub ep: u64,
    /// Its process handle, on which an instance that does not answer is
    /// destroyed.
    pub process: u64,
    /// The event queue of its death watch.
    pub watch: u64,
}

/// Whether devmgr calls the driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase
{
    /// The boot instance has not reported ready.
    Starting,
    /// Serving: devmgr calls it.
    Ready,
    /// The machine is about to sleep, sleeps, or woke from it: the units lose
    /// what the instance set up, so no call is made until an abort says that
    /// they did not, or another instance has set them up again.
    Resting,
    /// The serving instance died and devmgr is restarting the driver: the
    /// units go on translating through the dead instance's tables.
    Restarting,
    /// Not served: every call is refused from now on.
    Failed,
}

/// What a transition of the [`Link`] gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "the threads waiting for a change are woken when it moved the link"]
pub struct Step<T>
{
    /// The transition's own answer.
    pub outcome: T,
    /// Whether another instance is called or the phase is another one, so the
    /// waiting threads are to be woken.
    pub moved: bool,
}

/// What destroying an instance means for the driver ([`Link::stop`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stopped
{
    /// It served, under this device badge: a restart is due.
    Serving(u64),
    /// It did not serve, so its starter replaces it, or the driver has
    /// failed.
    Candidate,
    /// Its end is already handled, or another instance serves in its place:
    /// it is left alone.
    Gone,
}

/// The instance devmgr calls and whether it serves.
#[derive(Debug)]
pub struct Link
{
    /// The instance serving or last serving, and its device badge, which its
    /// death posts carry; `None` until the boot instance reports ready.
    instance: Option<(Called, u64)>,
    phase: Phase,
    /// The device badge of an instance devmgr destroyed itself, whose end no
    /// observer posts, until the control thread takes it.
    stopped: Option<u64>,
}

impl Default for Link
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl Link
{
    /// The link while the boot instance starts.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            instance: None,
            phase: Phase::Starting,
            stopped: None,
        }
    }

    /// The instance serving now; `None` while none is.
    #[must_use]
    pub fn serving(&self) -> Option<Called>
    {
        self.instance
            .filter(|_| self.phase == Phase::Ready)
            .map(|(to, _)| to)
    }

    /// Whether what `to` answers holds: it is the instance serving, or the one
    /// that served when a sleep took the units. An aborted sleep gives its
    /// tables back as they are, and a wake replaces it with one that is given
    /// what its answers left recorded, so an answer that comes while it rests
    /// is as good as any, and its call is not made again on it.
    #[must_use]
    pub fn serves(&self, to: Called) -> bool
    {
        matches!(self.phase, Phase::Ready | Phase::Resting)
            && self.instance.is_some_and(|(at, _)| at == to)
    }

    /// Whether `to` is the instance that served when a sleep took the units,
    /// whose calls a wake makes again on another one.
    #[must_use]
    pub fn rests(&self, to: Called) -> bool
    {
        self.phase == Phase::Resting && self.serves(to)
    }

    /// Whether a restart is due or runs.
    #[must_use]
    pub fn restarting(&self) -> bool
    {
        self.phase == Phase::Restarting
    }

    /// Whether a call is to wait: an instance serves again, or the driver
    /// fails, once the restart or the sleep that is under way ends.
    #[must_use]
    pub fn waits(&self) -> bool
    {
        matches!(self.phase, Phase::Restarting | Phase::Resting)
    }

    /// Whether the driver has failed: every call is refused from then on.
    #[must_use]
    pub fn failed(&self) -> bool
    {
        self.phase == Phase::Failed
    }

    /// Whether `badge` is the device badge of the instance serving or last
    /// serving.
    #[must_use]
    pub fn is_instance(&self, badge: u64) -> bool
    {
        self.instance.is_some_and(|(_, b)| b == badge)
    }

    /// Run the transition `act`, comparing what it left with what it found.
    fn step<T>(&mut self, act: impl FnOnce(&mut Self) -> T) -> Step<T>
    {
        let before = (self.instance, self.phase);
        let outcome = act(self);
        Step {
            outcome,
            moved: (self.instance, self.phase) != before,
        }
    }

    /// The instance `to`, of device badge `badge`, serves from now on: the
    /// boot instance once it reported ready, a restarted one once it
    /// committed. When its death watch has seen it die (`dead`, read with the
    /// link locked), after that and before this, a restart is due instead:
    /// [`Self::died`] found it not yet called and did nothing, and the death
    /// post of `badge` runs the restart. A failed driver stays failed.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "`dead` is data: what the instance's death watch has recorded"
    )]
    pub fn serve(&mut self, to: Called, badge: u64, dead: bool) -> Step<()>
    {
        self.step(|link| {
            if link.failed()
            {
                return;
            }
            link.instance = Some((to, badge));
            link.phase = if dead
            {
                Phase::Restarting
            }
            else
            {
                Phase::Ready
            };
        })
    }

    /// The instance whose endpoint is `ep` has died, as its death watch saw:
    /// a restart is due when it served. The death of one not yet serving
    /// changes nothing here: its starter reads it at [`Self::serve`], or sees
    /// its calls fail.
    pub fn died(&mut self, ep: u64) -> Step<()>
    {
        self.step(|link| {
            let served = matches!(link.phase, Phase::Ready | Phase::Resting);
            if served && link.instance.is_some_and(|(to, _)| to.ep == ep)
            {
                link.phase = Phase::Restarting;
            }
        })
    }

    /// A sleep takes the units: the serving instance is called no more until
    /// [`Self::resume`] or another one serves. A call under way is waited for by
    /// its caller alone ([`Self::serves`]).
    pub fn rest(&mut self) -> Step<()>
    {
        self.step(|link| {
            if link.phase == Phase::Ready
            {
                link.phase = Phase::Resting;
            }
        })
    }

    /// The sleep was aborted before the units lost anything: the instance
    /// serves on, unless it died meanwhile.
    pub fn resume(&mut self) -> Step<()>
    {
        self.step(|link| {
            if link.phase == Phase::Resting
            {
                link.phase = Phase::Ready;
            }
        })
    }

    /// The machine woke, so the units lost what the instance set up: another
    /// is due in its place, whether it lives or not. Its device badge, whose
    /// end the caller handles from here; `None` when there is none to
    /// replace, or the driver has failed.
    pub fn begin_rebuild(&mut self) -> Step<Option<u64>>
    {
        self.step(|link| {
            if !matches!(
                link.phase,
                Phase::Ready | Phase::Resting | Phase::Restarting
            )
            {
                return None;
            }
            link.phase = Phase::Restarting;
            link.stopped = None;
            link.instance.map(|(_, badge)| badge)
        })
    }

    /// The instance of device badge `badge` has died, as devmgr's death queue
    /// says: whether it is the one serving or last serving, a restart then
    /// being due. The outcome is `false` for the death of a restart's
    /// candidate, which that restart handles, and once the driver has failed.
    pub fn begin_restart(&mut self, badge: u64) -> Step<bool>
    {
        self.step(|link| {
            let due = link.is_instance(badge)
                && matches!(
                    link.phase,
                    Phase::Ready | Phase::Resting | Phase::Restarting
                );
            if due
            {
                link.phase = Phase::Restarting;
            }
            due
        })
    }

    /// The instance `to` is destroyed, what it did with its last request
    /// being unknown: a restart is due when it served.
    pub fn stop(&mut self, to: Called) -> Step<Stopped>
    {
        self.step(|link| {
            let current = link.instance.filter(|(at, _)| *at == to);
            match (link.phase, current)
            {
                (Phase::Ready | Phase::Resting, Some((_, badge))) =>
                {
                    link.phase = Phase::Restarting;
                    Stopped::Serving(badge)
                }
                (Phase::Ready | Phase::Resting, None) | (Phase::Restarting, Some(_)) =>
                {
                    Stopped::Gone
                }
                (Phase::Starting | Phase::Failed, _) | (Phase::Restarting, None) =>
                {
                    Stopped::Candidate
                }
            }
        })
    }

    /// Record that the stopped instance of device badge `badge` is destroyed,
    /// for the control thread to take its end.
    pub fn record_stopped(&mut self, badge: u64)
    {
        self.stopped = Some(badge);
    }

    /// Take the device badge of the instance devmgr destroyed itself since the
    /// last take, if any.
    #[must_use]
    pub fn take_stopped(&mut self) -> Option<u64>
    {
        self.stopped.take()
    }

    /// The driver is not served any more; whether this is the first time.
    pub fn fail(&mut self) -> Step<bool>
    {
        self.step(|link| {
            let first = !link.failed();
            link.phase = Phase::Failed;
            first
        })
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const BOOT: Called = Called {
        ep: 10,
        process: 11,
        watch: 12,
    };
    const NEXT: Called = Called {
        ep: 20,
        process: 21,
        watch: 22,
    };
    const BOOT_BADGE: u64 = 7;
    const NEXT_BADGE: u64 = 8;

    /// A step that moved the link, with `outcome`.
    fn moved<T>(outcome: T) -> Step<T>
    {
        Step {
            outcome,
            moved: true,
        }
    }

    /// A step that left the link as it was, with `outcome`.
    fn still<T>(outcome: T) -> Step<T>
    {
        Step {
            outcome,
            moved: false,
        }
    }

    /// The boot instance serving.
    fn serving() -> Link
    {
        let mut link = Link::new();
        assert_eq!(link.serve(BOOT, BOOT_BADGE, false), moved(()));
        assert_eq!(link.serving(), Some(BOOT));
        link
    }

    // Defect caught: one of the three ways a serving instance's end reaches
    // the client leaves the phase without reporting the move, so a DMA call
    // waiting for it sleeps out its bound.
    #[test]
    fn each_report_of_the_serving_instances_end_moves_the_link_once()
    {
        type End = fn(&mut Link) -> bool;
        let watch: End = |l| l.died(BOOT.ep).moved;
        let queue: End = |l| l.begin_restart(BOOT_BADGE).moved;
        let stop: End = |l| l.stop(BOOT).moved;
        for first in [watch, queue, stop]
        {
            let mut link = serving();
            assert!(first(&mut link));
            assert!(link.restarting());
            assert!(!link.serves(BOOT));
            for later in [watch, queue, stop]
            {
                assert!(!later(&mut link), "the restart is already due");
            }
        }
    }

    // Defect caught: the boot instance's death between its ready report and
    // its being served fails the driver for the boot, or is lost.
    #[test]
    fn a_boot_instance_dead_before_it_is_served_is_restarted()
    {
        let mut link = Link::new();
        assert_eq!(link.died(BOOT.ep), still(()));
        assert!(!link.failed());
        assert_eq!(link.serve(BOOT, BOOT_BADGE, true), moved(()));
        assert_eq!(link.serving(), None);
        assert!(link.restarting());
        assert_eq!(link.begin_restart(BOOT_BADGE), still(true));
        assert_eq!(link.serve(NEXT, NEXT_BADGE, false), moved(()));
        assert!(link.serves(NEXT));
    }

    #[test]
    fn a_restart_candidates_end_leaves_the_restart_to_its_starter()
    {
        let mut link = serving();
        assert_eq!(link.died(BOOT.ep), moved(()));
        assert_eq!(link.died(NEXT.ep), still(()));
        assert_eq!(link.begin_restart(NEXT_BADGE), still(false));
        assert_eq!(link.stop(NEXT), still(Stopped::Candidate));
        assert!(link.is_instance(BOOT_BADGE) && !link.is_instance(NEXT_BADGE));
    }

    // Defect caught: a late report about a replaced instance restarts, or
    // destroys, the one serving in its place.
    #[test]
    fn a_replaced_instances_end_leaves_the_serving_one_alone()
    {
        let mut link = serving();
        assert_eq!(link.died(BOOT.ep), moved(()));
        assert_eq!(link.serve(NEXT, NEXT_BADGE, false), moved(()));
        assert_eq!(link.died(BOOT.ep), still(()));
        assert_eq!(link.begin_restart(BOOT_BADGE), still(false));
        assert_eq!(link.stop(BOOT), still(Stopped::Gone));
        assert!(link.serves(NEXT));
    }

    #[test]
    fn a_stop_says_whose_the_instances_replacement_is()
    {
        let mut link = Link::new();
        assert_eq!(link.stop(BOOT), still(Stopped::Candidate));
        assert_eq!(link.serve(BOOT, BOOT_BADGE, false), moved(()));
        assert_eq!(link.stop(BOOT), moved(Stopped::Serving(BOOT_BADGE)));
        assert_eq!(link.stop(BOOT), still(Stopped::Gone));
        link.record_stopped(BOOT_BADGE);
        assert_eq!(link.take_stopped(), Some(BOOT_BADGE));
        assert_eq!(link.take_stopped(), None);
    }

    // Defect caught: a DMA call made while the machine is going to sleep
    // reaches units the sleep takes, or is refused for good, or an aborted
    // sleep leaves every call waiting.
    #[test]
    fn a_resting_link_makes_calls_wait_until_the_sleep_is_aborted()
    {
        let mut link = serving();
        assert_eq!(link.rest(), moved(()));
        assert_eq!(link.rest(), still(()));
        assert_eq!(link.serving(), None);
        assert!(link.waits() && !link.restarting() && !link.failed());
        assert_eq!(link.resume(), moved(()));
        assert_eq!(link.resume(), still(()));
        assert!(link.serves(BOOT) && !link.waits());
    }

    // Defect caught: a call under way as the sleep begins made a second time on
    // the instance that carried it out, or one a wake's instance was not given
    // taken for done.
    #[test]
    fn an_answer_holds_while_its_instance_rests_and_not_after_a_wake()
    {
        let mut link = serving();
        assert!(link.serves(BOOT) && !link.rests(BOOT));
        assert_eq!(link.rest(), moved(()));
        assert!(link.serves(BOOT) && link.rests(BOOT));
        assert!(!link.serves(NEXT) && !link.rests(NEXT));
        assert_eq!(link.resume(), moved(()));
        assert!(link.serves(BOOT) && !link.rests(BOOT));
        assert_eq!(link.rest(), moved(()));
        assert_eq!(link.begin_rebuild(), moved(Some(BOOT_BADGE)));
        assert!(!link.serves(BOOT) && !link.rests(BOOT));
    }

    // Defect caught: an instance that died while the machine was going to
    // sleep serves again after an abort.
    #[test]
    fn an_instance_that_ends_while_it_rests_is_restarted()
    {
        type End = fn(&mut Link) -> bool;
        let ends: [End; 3] = [
            |l| l.died(BOOT.ep).moved,
            |l| l.begin_restart(BOOT_BADGE).moved,
            |l| l.stop(BOOT).moved,
        ];
        for end in ends
        {
            let mut link = serving();
            assert_eq!(link.rest(), moved(()));
            assert!(end(&mut link));
            assert_eq!(link.resume(), still(()));
            assert!(link.restarting());
            assert_eq!(link.begin_rebuild(), still(Some(BOOT_BADGE)));
        }
    }

    // Defect caught: after a wake devmgr calls the instance whose units lost
    // their tables, or restarts the driver a second time on the end of the
    // instance it replaced.
    #[test]
    fn a_wake_replaces_the_instance_that_served()
    {
        let mut link = serving();
        link.record_stopped(BOOT_BADGE);
        assert_eq!(link.rest(), moved(()));
        assert_eq!(link.begin_rebuild(), moved(Some(BOOT_BADGE)));
        assert_eq!(link.take_stopped(), None);
        assert_eq!(link.resume(), still(()));
        assert_eq!(link.serving(), None);
        assert_eq!(link.serve(NEXT, NEXT_BADGE, false), moved(()));
        assert!(link.serves(NEXT));
        assert_eq!(link.fail(), moved(true));
        assert_eq!(link.begin_rebuild(), still(None));
    }

    #[test]
    fn a_failed_driver_is_never_served_again()
    {
        let mut link = serving();
        assert_eq!(link.fail(), moved(true));
        assert_eq!(link.fail(), still(false));
        assert_eq!(link.begin_restart(BOOT_BADGE), still(false));
        assert_eq!(link.serve(NEXT, NEXT_BADGE, false), still(()));
        assert!(link.failed());
        assert_eq!(link.serving(), None);
    }
}
