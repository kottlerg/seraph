// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/session/src/hold.rs

//! How vfsd tells a filesystem driver whose disk a system sleep holds from one
//! that does not answer (`services/vfsd/docs/namespace-composition.md` § A Held
//! Disk), apart from the calls that carry it out.
//!
//! A filesystem driver's transfer has no bound: while the device phase of a
//! sleep holds its disk the driver answers nothing, and nothing the driver could
//! say would be believed. devmgr runs the phase, so vfsd asks devmgr
//! (`ipc::devmgr_labels::QUERY_DEVICE_PHASE`), and only once a bound on the
//! driver has passed. The rule is [`judge`]: the driver has the whole bound from
//! the later of the request and the end of the last phase. [`expired`] carries it
//! out, waiting while a phase is open.
//!
//! What waits is a thread that serves clients, so an endpoint's threads are
//! counted ([`Places`]) and its last free one never waits a phase out; and
//! however many threads wait, one asks devmgr for all of them ([`Asking`]).
//!
//! A request whose call the bound ended is sent again, and the first one may have
//! been carried out with its answer lost. [`send`] tells an attempt whether it is
//! such a second one, and [`added`], [`ended`] and [`unmounted`] read what the
//! driver answers it.

use core::time::Duration;

use ipc::fs_errors;
use ipc::fs_labels::{EndpointReply, UnmountReply};

/// The pause between two questions while a phase is open, and the age of an
/// answer another thread may still use then.
pub const POLL: Duration = Duration::from_millis(100);

/// What vfsd knows of the device phases, on its own clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase
{
    /// None was open since devmgr started, or devmgr did not say.
    Unknown,
    /// One is open: the disks are held, or are about to be.
    Open,
    /// None is open, and the last one ended at `at`.
    Ended
    {
        at: Duration
    },
}

/// What becomes of a wait on a driver whose bound has passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict
{
    /// The driver had its whole bound with its disk served.
    GiveUp,
    /// A phase is open.
    Wait,
    /// A phase ended during the wait: the wait counts from `began`, its end.
    Again
    {
        began: Duration
    },
}

/// The rule, for a wait that began at `began`, may last `bound`, and is judged
/// at `now` on devmgr's answer `phase`. A phase's end is counted back from each
/// answer anew and can come out a little later each time, so only one more than
/// [`POLL`] after `began` is a later phase's, and no phase is counted twice.
#[must_use]
pub fn judge(began: Duration, bound: Duration, now: Duration, phase: Phase) -> Verdict
{
    match phase
    {
        Phase::Open => Verdict::Wait,
        Phase::Ended { at }
            if at > began.saturating_add(POLL) && now.saturating_sub(at) < bound =>
        {
            Verdict::Again { began: at }
        }
        Phase::Ended { .. } | Phase::Unknown => Verdict::GiveUp,
    }
}

/// What [`expired`] needs of the thread that waits.
pub trait Waiter
{
    /// The time now.
    fn now(&self) -> Duration;
    /// What devmgr answered to a question asked at `since` or later.
    fn phase(&self, since: Duration) -> Phase;
    /// Whether the thread may wait a phase out: another one of its endpoint is
    /// free. After `false` it holds no place.
    fn may_stay(&self) -> bool;
    /// Wait [`POLL`].
    fn pause(&self);
}

/// How [`expired`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next
{
    /// The driver is given up.
    GiveUp,
    /// Every other thread of the endpoint is taken, so the request is given up
    /// and the driver is not.
    NoPlace,
    /// The request is made again, its bound counted from `began`.
    Again
    {
        began: Duration
    },
}

/// Decide a wait of `bound` from `began` that has passed, waiting out an open
/// phase. The first question is asked after the call, since an older answer can
/// predate the phase that held the driver.
///
/// It returns `GiveUp` within one question of the bound's end when no phase
/// overlapped the wait. Each `Again` moves `began` to the end of a later phase,
/// so a driver that never answers holds its caller past the last phase for the
/// bound alone.
pub fn expired(waiter: &impl Waiter, began: Duration, bound: Duration) -> Next
{
    let mut since = waiter.now();
    loop
    {
        let phase = waiter.phase(since);
        match judge(began, bound, waiter.now(), phase)
        {
            Verdict::GiveUp => return Next::GiveUp,
            Verdict::Again { began } => return Next::Again { began },
            Verdict::Wait if !waiter.may_stay() => return Next::NoPlace,
            Verdict::Wait =>
            {
                waiter.pause();
                since = waiter.now().saturating_sub(POLL);
            }
        }
    }
}

/// The question to devmgr that every waiting thread shares.
#[derive(Debug)]
pub struct Asking
{
    under_way: bool,
    /// The last answer, and when its question was asked.
    last: Option<(Duration, Phase)>,
}

/// What a thread that needs an answer does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turn
{
    /// It uses this one.
    Known(Phase),
    /// It waits for the question under way, then takes its turn again.
    Wait,
    /// It asks, and gives the answer to [`Asking::answered`].
    Ask,
}

impl Asking
{
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            under_way: false,
            last: None,
        }
    }

    /// The turn of a thread that needs an answer to a question asked at `since`
    /// or later. At most one thread is told to ask until it has answered.
    pub fn turn(&mut self, since: Duration) -> Turn
    {
        match self.last
        {
            Some((asked, phase)) if asked >= since => Turn::Known(phase),
            _ if self.under_way => Turn::Wait,
            _ =>
            {
                self.under_way = true;
                Turn::Ask
            }
        }
    }

    /// Take the answer to the question asked at `asked`.
    pub fn answered(&mut self, asked: Duration, phase: Phase)
    {
        self.under_way = false;
        self.last = Some((asked, phase));
    }
}

impl Default for Asking
{
    fn default() -> Self
    {
        Self::new()
    }
}

/// The threads of one endpoint, and how many of them are in a request that
/// waits for filesystem drivers.
#[derive(Debug)]
pub struct Places
{
    threads: usize,
    taken: usize,
    /// Of those taken, the ones whose request cannot be given up. Always fewer
    /// than `threads`, so with every thread taken there is one to give up.
    kept: usize,
}

impl Places
{
    /// An endpoint of `threads` threads.
    #[must_use]
    pub const fn new(threads: usize) -> Self
    {
        Self {
            threads,
            taken: 0,
            kept: 0,
        }
    }

    /// Take a place for the calling thread's request, which waits for a driver
    /// from here on, when that leaves a thread for the others. `false`, nothing
    /// taken, for one that would be the last: it is refused in an open phase, and
    /// otherwise takes its place all the same ([`Places::take`]). It counts for
    /// nobody until then, so it makes no request that waits give up.
    pub fn enter(&mut self) -> bool
    {
        let spare = self.taken.saturating_add(1) < self.threads;
        if spare
        {
            self.take();
        }
        spare
    }

    /// Take a place, the last one or not, with no phase open.
    pub fn take(&mut self)
    {
        self.taken = self.taken.saturating_add(1);
    }

    /// Keep the place of a request that entered, which cannot be given up from
    /// here on and waits a phase out whatever the others do. `false`, nothing
    /// kept, for one that would leave no request to give up.
    pub fn keep(&mut self) -> bool
    {
        let kept = self.kept.saturating_add(1);
        let spare = kept < self.threads;
        if spare
        {
            self.kept = kept;
        }
        spare
    }

    /// Whether a request that entered, and keeps no place, may wait an open phase
    /// out. One that would leave the endpoint no free thread leaves its place in
    /// the same step, so of several that ask at once only as many are given up as
    /// it takes.
    pub fn stay(&mut self) -> bool
    {
        let free = self.free();
        if !free
        {
            self.leave();
        }
        free
    }

    /// A request that entered, and kept no place, is over.
    pub fn leave(&mut self)
    {
        self.taken = self.taken.saturating_sub(1);
    }

    /// A request that kept its place is over.
    pub fn leave_kept(&mut self)
    {
        self.kept = self.kept.saturating_sub(1);
        self.leave();
    }

    /// Whether a thread of the endpoint is in no such request.
    #[must_use]
    pub const fn free(&self) -> bool
    {
        self.taken < self.threads
    }
}

/// Which sending of a request an attempt is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sending
{
    First,
    /// The bound ended the one before, which may have been carried out.
    Again,
}

/// Make a request that a bound may end by `attempt` until it is answered or
/// `goes_on` says that it is given up. An attempt gives `None` when the bound ended
/// it.
pub fn send<T>(
    mut attempt: impl FnMut(Sending) -> Option<T>,
    mut goes_on: impl FnMut() -> bool,
) -> Option<T>
{
    let mut sending = Sending::First;
    loop
    {
        if let Some(answer) = attempt(sending)
        {
            return Some(answer);
        }
        if !goes_on()
        {
            return None;
        }
        sending = Sending::Again;
    }
}

/// Whether the driver holds the endpoint an `FS_ADD_SESSION_ENDPOINT` offered,
/// by its answer. A key is offered once, so `EXISTS` to one sent again says
/// that the first was carried out.
#[must_use]
pub fn added(answer: Option<EndpointReply>, sending: Sending) -> bool
{
    answer == Some(EndpointReply::Done)
        || (sending == Sending::Again && answer == Some(EndpointReply::Refused(fs_errors::EXISTS)))
}

/// Whether the driver has ended the endpoint an `FS_END_SESSION_ENDPOINT`
/// named, by its answer. `NOT_FOUND` to one sent again says that the first was
/// carried out.
#[must_use]
pub fn ended(answer: Option<EndpointReply>, sending: Sending) -> bool
{
    answer == Some(EndpointReply::Done)
        || (sending == Sending::Again
            && answer == Some(EndpointReply::Refused(fs_errors::NOT_FOUND)))
}

/// What is known of an `FS_UNMOUNT` before it is sent as `sending`:
/// a driver that has exited carried the first one out, since that is how it
/// ends one. `None` when it has to be asked.
pub fn unmounted(sending: Sending, exited: impl FnOnce() -> bool) -> Option<UnmountReply>
{
    (sending == Sending::Again && exited()).then_some(UnmountReply::Done)
}

#[cfg(test)]
mod tests
{
    use std::cell::{Cell, RefCell};
    use std::vec::Vec;

    use super::*;

    const fn secs(s: u64) -> Duration
    {
        Duration::from_secs(s)
    }

    const BOUND: Duration = secs(10);

    // Defect caught: a driver given up while a sleep holds its disk or right
    // after, one with no sleep in its wait not given up at its bound, and one
    // waited for on a phase that was over before the request came.
    #[test]
    fn a_driver_is_given_up_after_its_bound_with_the_disks_served()
    {
        let judged = |now, phase| judge(secs(100), BOUND, now, phase);
        let ended = |at| Phase::Ended { at: secs(at) };
        assert_eq!(judged(secs(110), Phase::Unknown), Verdict::GiveUp);
        assert_eq!(judged(secs(110), Phase::Open), Verdict::Wait);
        assert_eq!(judged(secs(110), ended(99)), Verdict::GiveUp);
        assert_eq!(judged(secs(110), ended(100)), Verdict::GiveUp);
        assert_eq!(
            judged(secs(110), ended(101)),
            Verdict::Again { began: secs(101) }
        );
        assert_eq!(judged(secs(112), ended(101)), Verdict::GiveUp);
    }

    // Defect caught: a request that fails at once after a phase, made again
    // without end for the whole bound, since each answer puts the end of the same
    // phase a little later.
    #[test]
    fn one_phase_is_counted_once()
    {
        let judged = |at| judge(secs(100), BOUND, secs(101), Phase::Ended { at });
        let ms = Duration::from_millis;
        assert_eq!(judged(secs(100) + ms(3)), Verdict::GiveUp);
        assert_eq!(judged(secs(100) + POLL), Verdict::GiveUp);
        let later = secs(100) + POLL + ms(1);
        assert_eq!(judged(later), Verdict::Again { began: later });
    }

    /// Phases as spans of a clock that a pause and a question move.
    struct World
    {
        now: Cell<Duration>,
        phases: Vec<(Duration, Duration)>,
        /// How long devmgr takes to answer.
        answer: Duration,
        asked: Cell<u32>,
        stay: bool,
    }

    impl World
    {
        fn new(phases: &[(u64, u64)]) -> Self
        {
            Self {
                now: Cell::new(Duration::ZERO),
                phases: phases.iter().map(|&(a, b)| (secs(a), secs(b))).collect(),
                answer: Duration::from_millis(1),
                asked: Cell::new(0),
                stay: true,
            }
        }

        /// How long a request that nothing answers is waited for.
        fn stuck(&self) -> Duration
        {
            let start = self.now.get();
            let mut began = start;
            loop
            {
                self.now
                    .set(self.now.get().max(began.saturating_add(BOUND)));
                match expired(self, began, BOUND)
                {
                    Next::Again { began: later } => began = later,
                    Next::GiveUp | Next::NoPlace => return self.now.get().saturating_sub(start),
                }
            }
        }
    }

    impl Waiter for World
    {
        fn now(&self) -> Duration
        {
            self.now.get()
        }

        fn phase(&self, _since: Duration) -> Phase
        {
            self.asked.set(self.asked.get() + 1);
            let at = self.now.get();
            self.now.set(at + self.answer);
            if self.phases.iter().any(|&(from, to)| from <= at && at < to)
            {
                return Phase::Open;
            }
            self.phases
                .iter()
                .filter(|&&(_, to)| to <= at)
                .map(|&(_, to)| to)
                .max()
                .map_or(Phase::Unknown, |at| Phase::Ended { at })
        }

        fn may_stay(&self) -> bool
        {
            self.stay
        }

        fn pause(&self)
        {
            self.now.set(self.now.get() + POLL);
        }
    }

    // Defect caught: a wait on a stuck driver that is longer than its stated
    // bound: the bound alone with no phase, and the bound past the end of the
    // last phase that overlapped it, whatever came before.
    #[test]
    fn a_stuck_driver_is_given_up_a_bound_after_the_last_phase()
    {
        let slack = POLL + Duration::from_millis(10);
        for (phases, last) in [
            (&[][..], 0),
            (&[(3, 8)][..], 8),
            (&[(3, 78)][..], 78),
            // One after another, each within the bound of the one before.
            (&[(5, 20), (25, 40), (49, 60)][..], 60),
            // The bound passed between the two: the second is not waited for.
            (&[(5, 20), (31, 90)][..], 20),
        ]
        {
            let world = World::new(phases);
            let waited = world.stuck();
            assert!(waited >= secs(last) + BOUND, "{phases:?}: {waited:?}");
            assert!(
                waited <= secs(last) + BOUND + slack,
                "{phases:?}: {waited:?}"
            );
        }
    }

    // Defect caught: a thread that waits a phase out though it is the last its
    // endpoint has, and a question for each moment of a phase.
    #[test]
    fn a_phase_is_waited_out_only_with_a_thread_to_spare()
    {
        let mut world = World::new(&[(5, 80)]);
        world.stay = false;
        assert!(world.stuck() < BOUND + POLL);
        world.stay = true;
        world.now.set(secs(4));
        world.asked.set(0);
        let _ = world.stuck();
        assert!(world.asked.get() < 800, "{} questions", world.asked.get());
    }

    // Defect caught: two questions at once, an answer older than the wait it is
    // to judge, and threads that each ask while a phase is open.
    #[test]
    fn one_question_serves_every_thread_that_waits()
    {
        let mut asking = Asking::new();
        assert_eq!(asking.turn(secs(5)), Turn::Ask);
        assert_eq!(asking.turn(secs(5)), Turn::Wait);
        asking.answered(secs(5), Phase::Open);
        assert_eq!(asking.turn(secs(5)), Turn::Known(Phase::Open));
        assert_eq!(asking.turn(secs(4)), Turn::Known(Phase::Open));
        assert_eq!(asking.turn(secs(6)), Turn::Ask);
        // One that came after the question under way needs the next one.
        asking.answered(secs(6), Phase::Unknown);
        assert_eq!(asking.turn(secs(7)), Turn::Ask);
    }

    // Defect caught: the last thread of an endpoint counted as free, or a place
    // kept by a request that is over.
    #[test]
    fn the_last_free_thread_of_an_endpoint_keeps_no_place()
    {
        let mut places = Places::new(3);
        assert!(places.enter());
        assert!(places.enter());
        assert!(!places.enter());
        // No phase is open, so it takes the last one.
        places.take();
        assert!(!places.free());
        // Of the three, one is given up and two wait.
        assert!(!places.stay());
        assert!(places.stay());
        assert!(places.stay());
        places.leave();
        places.leave();
        assert!(places.enter());
    }

    // Defect caught: a request that is refused itself, and makes one that waits
    // give up beside it while it asks whether a phase is open.
    #[test]
    fn a_request_that_is_refused_a_place_displaces_no_other()
    {
        let mut places = Places::new(3);
        assert!(places.enter() && places.enter());
        assert!(!places.enter());
        assert!(places.stay() && places.stay());
        assert!(!places.enter());
        assert!(places.free());
    }

    // Defect caught: a request that cannot be given up holding the last thread of
    // its endpoint through a phase, with nobody to give up in its place, or its
    // hold outliving it.
    #[test]
    fn one_request_can_always_be_given_up()
    {
        let mut places = Places::new(3);
        assert!(places.enter() && places.keep());
        assert!(places.enter() && places.keep());
        places.take();
        assert!(!places.keep());
        assert!(!places.stay());
        assert!(places.free());
        places.leave_kept();
        assert!(places.enter() && places.keep());
        places.take();
        assert!(!places.keep());
    }

    /// A filesystem driver that carries a verb out and may not get its answer
    /// back in time.
    #[derive(Default)]
    struct Driver
    {
        keys: Vec<u64>,
        carried_out: u32,
        exited: bool,
        directories: Vec<&'static str>,
    }

    impl Driver
    {
        fn add(&mut self, key: u64) -> EndpointReply
        {
            if self.keys.contains(&key)
            {
                return EndpointReply::Refused(fs_errors::EXISTS);
            }
            self.keys.push(key);
            self.carried_out += 1;
            EndpointReply::Done
        }

        fn end(&mut self, key: u64) -> EndpointReply
        {
            let Some(at) = self.keys.iter().position(|&k| k == key)
            else
            {
                return EndpointReply::Refused(fs_errors::NOT_FOUND);
            };
            self.keys.remove(at);
            self.carried_out += 1;
            EndpointReply::Done
        }

        fn unmount(&mut self) -> UnmountReply
        {
            assert!(!self.exited, "a call to a driver that has exited");
            self.exited = true;
            self.carried_out += 1;
            UnmountReply::Done
        }

        fn mkdir(&mut self, name: &'static str) -> Result<(), u64>
        {
            if self.directories.contains(&name)
            {
                return Err(fs_errors::EXISTS);
            }
            self.directories.push(name);
            self.carried_out += 1;
            Ok(())
        }
    }

    /// Send a verb twice, the first carried out and its answer lost: what the
    /// second came to.
    fn twice<T>(mut verb: impl FnMut(Sending) -> T) -> Option<T>
    {
        let sent = Cell::new(0);
        send(
            |sending| {
                let answer = verb(sending);
                sent.set(sent.get() + 1);
                (sent.get() == 2).then_some(answer)
            },
            || sent.get() < 2,
        )
    }

    // Defect caught: a verb the driver carried out, sent again after a sleep,
    // read as one it refused: a session without its endpoint, an endpoint
    // reported as not ended, an unmount that waits for a driver that is gone, or
    // an owner's directory that is not found.
    #[test]
    fn a_verb_carried_out_with_its_answer_lost_is_done_when_sent_again()
    {
        let driver = RefCell::new(Driver::default());
        assert_eq!(
            twice(|sending| added(Some(driver.borrow_mut().add(7)), sending)),
            Some(true)
        );
        assert_eq!(
            twice(|sending| ended(Some(driver.borrow_mut().end(7)), sending)),
            Some(true)
        );
        // The mount probe reads the volume's header and changes nothing.
        assert_eq!(twice(|_| driver.borrow().exited), Some(false));
        // A directory that is there already is walked to.
        let made = twice(|_| match driver.borrow_mut().mkdir("files")
        {
            Ok(()) => true,
            Err(code) => code == fs_errors::EXISTS,
        });
        assert_eq!(made, Some(true));
        assert_eq!(
            twice(|sending| {
                let exited = driver.borrow().exited;
                unmounted(sending, || exited).unwrap_or_else(|| driver.borrow_mut().unmount())
            }),
            Some(UnmountReply::Done)
        );
        assert_eq!(
            driver.borrow().carried_out,
            4,
            "a verb was carried out twice"
        );
    }

    // Defect caught: a refusal of a first request taken for its success.
    #[test]
    fn a_first_refusal_stands()
    {
        assert!(!added(
            Some(EndpointReply::Refused(fs_errors::EXISTS)),
            Sending::First
        ));
        assert!(!ended(
            Some(EndpointReply::Refused(fs_errors::NOT_FOUND)),
            Sending::First
        ));
        assert!(!added(
            Some(EndpointReply::Refused(fs_errors::NOT_FOUND)),
            Sending::Again
        ));
        assert!(!ended(
            Some(EndpointReply::Refused(fs_errors::EXISTS)),
            Sending::Again
        ));
        assert!(!added(None, Sending::Again) && !ended(None, Sending::Again));
        assert_eq!(unmounted(Sending::First, || true), None);
        assert_eq!(unmounted(Sending::Again, || false), None);
        assert_eq!(send(|_| None::<()>, || false), None);
    }
}
