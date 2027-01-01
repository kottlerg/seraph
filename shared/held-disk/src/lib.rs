// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/held-disk/src/lib.rs

//! How a client that bounds its wait on a server of files tells a disk that a
//! system sleep holds from a server that does not answer
//! (`shared/held-disk/README.md`), apart from the calls that carry it out.
//!
//! A filesystem driver's transfer has no bound: while the device phase of a
//! sleep holds its disk the driver answers nothing, and nothing the driver could
//! say would be believed. devmgr runs the phase, so the client asks devmgr
//! (`ipc::devmgr_labels::QUERY_DEVICE_PHASE`), and only once a bound on the
//! server has passed. The rule is [`judge`]: the server has the whole bound from
//! the later of the request and the end of the last phase. [`expired`] carries it
//! out, waiting while a phase is open. However many threads of a client wait, one
//! asks devmgr for all of them ([`Asking`]).
//!
//! A request whose call the bound ended is sent again, and the first one may have
//! been carried out with its answer lost. [`send`] tells an attempt whether it is
//! such a second one.
//!
//! [`Sleeps`] is a client's question, shared by its threads, and [`Wait`] the wait
//! of a request that no other waits behind. The rule itself allocates nothing and
//! makes no call.

mod sleeps;

use core::time::Duration;

use ipc::devmgr_labels::DevicePhase;

pub use sleeps::{Ask, Sleeps, Wait, pause};

/// The pause between two questions while a phase is open, and the age of an
/// answer another thread may still use then.
pub const POLL: Duration = Duration::from_millis(100);

/// The age of an answer that still tells a thread which does not ask that a phase
/// is open ([`Asking::is_open`]): a few questions of one that waits.
pub const FRESH: Duration = Duration::from_millis(500);

/// Bound on devmgr's answer to one question. A registry worker answers from a
/// record, whatever the phase is at, so only a devmgr that serves nothing passes
/// it.
pub const ANSWER_TIMEOUT_MS: u32 = 5_000;

/// What a client knows of the device phases, on its own clock.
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

impl Phase
{
    /// The phase devmgr's `answer`, which arrived at `now`, states; `None` for a
    /// question it did not answer. The end of a phase is counted back from the
    /// answer's arrival, so a slow answer gives the server more time, not less.
    #[must_use]
    pub fn stated(answer: Option<DevicePhase>, now: Duration) -> Self
    {
        match answer
        {
            Some(DevicePhase::Open) => Self::Open,
            Some(DevicePhase::Ended { ago_ms }) => Self::Ended {
                at: now.saturating_sub(Duration::from_millis(ago_ms)),
            },
            Some(DevicePhase::Never) | None => Self::Unknown,
        }
    }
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
/// bound alone. A phase seen open here is a later one however soon after `began`
/// it ends, which [`judge`] could not tell from the end alone.
pub fn expired(waiter: &impl Waiter, began: Duration, bound: Duration) -> Next
{
    let mut since = waiter.now();
    let mut seen_open = false;
    loop
    {
        let phase = waiter.phase(since);
        if seen_open && let Phase::Ended { at } = phase
        {
            return Next::Again { began: at };
        }
        seen_open = phase == Phase::Open;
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

/// Decide whether a request is sent again that its server answered `Held`: nothing
/// of it was done, since a phase was open and the server kept its last free thread.
/// An open phase is waited out, as by [`expired`]. When none is, the phase ended
/// before the question or the server's word is stale, and the request is sent
/// again after a pause, for as long as the wait of `bound` from `began` lasts. A
/// server that answers so without end is thus given up at the bound, as one that
/// does not answer is.
pub fn held_off(waiter: &impl Waiter, began: Duration, bound: Duration) -> Next
{
    match expired(waiter, began, bound)
    {
        Next::GiveUp if waiter.now().saturating_sub(began) < bound =>
        {
            waiter.pause();
            Next::Again { began }
        }
        next @ (Next::GiveUp | Next::Again { .. } | Next::NoPlace) => next,
    }
}

/// The question to devmgr that every waiting thread shares.
#[derive(Debug)]
pub struct Asking
{
    under_way: bool,
    /// The last answer, and when its question was asked.
    last: Option<(Duration, Phase)>,
    /// The latest end of a phase an answer stated.
    ended: Option<Duration>,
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
            ended: None,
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
        if let Phase::Ended { at } = phase
        {
            self.ended = self.ended.max(Some(at));
        }
    }

    /// The latest end of a phase an answer stated.
    #[must_use]
    pub const fn ended(&self) -> Option<Duration>
    {
        self.ended
    }

    /// Whether a phase is open by an answer to a question asked no longer than
    /// [`FRESH`] before `now`, as threads that wait one out ask.
    #[must_use]
    pub fn is_open(&self, now: Duration) -> bool
    {
        matches!(self.last, Some((asked, Phase::Open)) if now.saturating_sub(asked) <= FRESH)
    }
}

impl Default for Asking
{
    fn default() -> Self
    {
        Self::new()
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

#[cfg(test)]
mod tests
{
    use std::cell::Cell;
    use std::vec::Vec;

    use super::*;

    const fn secs(s: u64) -> Duration
    {
        Duration::from_secs(s)
    }

    const BOUND: Duration = secs(10);

    // Defect caught: a devmgr that does not answer taken for an open phase, so
    // that a stuck server is waited for without end, or a phase's end counted from
    // another moment than the answer's arrival.
    #[test]
    fn an_answer_is_read_on_the_clients_clock()
    {
        let ended = |ago_ms| Phase::stated(Some(DevicePhase::Ended { ago_ms }), secs(50));
        assert_eq!(Phase::stated(None, secs(50)), Phase::Unknown);
        assert_eq!(
            Phase::stated(Some(DevicePhase::Never), secs(50)),
            Phase::Unknown
        );
        assert_eq!(
            Phase::stated(Some(DevicePhase::Open), secs(50)),
            Phase::Open
        );
        assert_eq!(ended(2_000), Phase::Ended { at: secs(48) });
        assert_eq!(ended(u64::MAX), Phase::Ended { at: Duration::ZERO });
    }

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

    // Defect caught: a request given up although the phase that refused it ended
    // while its thread waited, because it was sent less than a poll before the
    // end; or one phase that was seen open counted without end.
    #[test]
    fn a_phase_seen_open_counts_however_late_the_request_came()
    {
        let end = secs(8);
        let world = World::new(&[(3, 8)]);
        for before in [1, 40, 99]
        {
            let began = end.saturating_sub(Duration::from_millis(before));
            world.now.set(began);
            assert_eq!(
                expired(&world, began, BOUND),
                Next::Again { began: end },
                "{before} ms before the end"
            );
            assert_eq!(expired(&world, end, BOUND), Next::GiveUp);
        }
    }

    /// How long a request that its server answers `Held` at once is sent again,
    /// and how often it is sent; until `admits`, when it has one.
    fn held_off_until(world: &World, admits: Option<Duration>) -> (Duration, u32)
    {
        let start = world.now.get();
        let (mut began, mut sent) = (start, 0);
        loop
        {
            sent += 1;
            world.now.set(world.now.get() + Duration::from_millis(1));
            if admits.is_some_and(|admits| world.now.get() >= admits)
            {
                return (world.now.get(), sent);
            }
            match held_off(world, began, BOUND)
            {
                Next::Again { began: later } => began = later,
                Next::GiveUp | Next::NoPlace => return (world.now.get(), sent),
            }
        }
    }

    // Defect caught: a request refused `Held` given up although its server asked
    // for it again, the phase over by the first question; or one repeated past
    // its bound, or with no pause, for a server that always answers so.
    #[test]
    fn a_request_answered_held_is_sent_again_within_its_bound()
    {
        let ms = Duration::from_millis;
        for before in [0, 1, 40, 99, 2_000]
        {
            let world = World::new(&[(3, 8)]);
            world.now.set(secs(8).saturating_sub(ms(before)));
            let (at, sent) = held_off_until(&world, Some(secs(8)));
            assert!(at < secs(8) + POLL + ms(10), "{before}: {at:?}");
            assert!(sent <= 2, "{before}: {sent}");
        }
        // The server's word is up to `FRESH` old.
        let world = World::new(&[(3, 8)]);
        world.now.set(secs(8) + ms(1));
        let (at, _) = held_off_until(&world, Some(secs(8) + FRESH));
        assert!(at < secs(9), "{at:?}");
        for phases in [&[][..], &[(3, 8)][..]]
        {
            let world = World::new(phases);
            world.now.set(secs(20));
            let (at, sent) = held_off_until(&world, None);
            assert!(at >= secs(30) && at < secs(30) + POLL + ms(10), "{at:?}");
            assert!(sent <= 101, "{sent}");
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

    // Defect caught: a client told that a sleep holds the disks from an answer
    // that no thread waits on any more, or after the phase's end.
    #[test]
    fn a_phase_is_open_while_a_thread_that_waits_has_heard_so()
    {
        let mut asking = Asking::new();
        assert!(!asking.is_open(secs(5)));
        asking.answered(secs(5), Phase::Open);
        assert!(asking.is_open(secs(5)));
        assert!(asking.is_open(secs(5) + FRESH));
        assert!(!asking.is_open(secs(5) + FRESH + POLL));
        asking.answered(secs(6), Phase::Open);
        asking.answered(secs(7), Phase::Ended { at: secs(7) });
        assert!(!asking.is_open(secs(7)));
    }

    // Defect caught: a request sent once more after it was given up, or a second
    // sending the attempt takes for a first one.
    #[test]
    fn a_request_is_sent_until_it_is_answered_or_given_up()
    {
        let mut sendings = Vec::new();
        let answer = send(
            |sending| {
                sendings.push(sending);
                (sendings.len() == 3).then_some(())
            },
            || true,
        );
        assert_eq!(answer, Some(()));
        assert_eq!(sendings, [Sending::First, Sending::Again, Sending::Again]);
        let sent = Cell::new(0);
        let given_up = send(
            |_| {
                sent.set(sent.get() + 1);
                None::<()>
            },
            || false,
        );
        assert_eq!((given_up, sent.get()), (None, 1));
    }
}
