// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/table/src/waits.rs

//! Two of sessiond's waits over the device phase of a system sleep
//! (services/sessiond/README.md § A held disk), apart from the calls they are
//! made of: one for an end, which goes on being watched for while a phase is
//! open ([`until_ended`]), and one for a request that its server puts off
//! ([`until_admitted`]).
//!
//! Both are bounded by the rule of `shared/held-disk`: a phase extends a wait
//! on devmgr's word alone, never on that of the server waited for.

use core::cell::RefCell;
use core::time::Duration;

use held_disk::{Next, POLL, Phase, Waiter, expired, held_off};

/// A wait for an end, as the rule sees it: its pause is a turn of the wait, so
/// an end that comes during a phase is seen in it.
struct Watch<'a, W, E, F>
{
    clock: &'a W,
    /// The wait's turn, and the end it saw.
    turn: RefCell<(F, Option<E>)>,
}

impl<W: Waiter, E, F: FnMut(Duration) -> Option<E>> Watch<'_, W, E, F>
{
    /// Take a turn of at most `left`: the end it saw.
    fn turn(&self, left: Duration) -> Option<E>
    {
        (self.turn.borrow_mut().0)(left)
    }
}

impl<W: Waiter, E, F: FnMut(Duration) -> Option<E>> Waiter for Watch<'_, W, E, F>
{
    fn now(&self) -> Duration
    {
        self.clock.now()
    }

    /// Once the end was seen no question is asked, and the rule returns.
    fn phase(&self, since: Duration) -> Phase
    {
        if self.turn.borrow().1.is_some()
        {
            return Phase::Unknown;
        }
        self.clock.phase(since)
    }

    fn may_stay(&self) -> bool
    {
        self.clock.may_stay()
    }

    fn pause(&self)
    {
        let ended = self.turn(POLL);
        self.turn.borrow_mut().1 = ended;
    }
}

/// Wait for an end by turns of `turn`, which waits at most the time it is given
/// and returns the end once it saw it: the end, or `None` once `bound` has
/// passed, a phase not counted. While a phase is open the turns go on, each of at
/// most [`POLL`], with a question to devmgr between them, so an end is seen as it
/// comes and not only once the phase is over.
pub fn until_ended<E>(
    clock: &impl Waiter,
    bound: Duration,
    turn: impl FnMut(Duration) -> Option<E>,
) -> Option<E>
{
    let watch = Watch {
        clock,
        turn: RefCell::new((turn, None)),
    };
    let mut began = clock.now();
    loop
    {
        let left = bound.saturating_sub(clock.now().saturating_sub(began));
        if !left.is_zero()
        {
            if let Some(end) = watch.turn(left)
            {
                return Some(end);
            }
            continue;
        }
        let next = expired(&watch, began, bound);
        let seen = watch.turn.borrow_mut().1.take();
        match next
        {
            Next::Again { began: later } if seen.is_none() => began = later,
            Next::Again { .. } | Next::GiveUp | Next::NoPlace => return seen,
        }
    }
}

/// The answer to a request made by `ask`, made again while `held` says that its
/// server put it off for a sleep that holds the disks: after a pause, and once an
/// open phase is over. A server that goes on so with no phase open is given up
/// once `bound` has passed, and its last answer stands.
pub fn until_admitted<R>(
    clock: &impl Waiter,
    bound: Duration,
    mut ask: impl FnMut() -> R,
    held: impl Fn(&R) -> bool,
) -> R
{
    let mut began = clock.now();
    loop
    {
        let answer = ask();
        if !held(&answer)
        {
            return answer;
        }
        match held_off(clock, began, bound)
        {
            Next::Again { began: later } => began = later,
            Next::GiveUp | Next::NoPlace => return answer,
        }
    }
}

#[cfg(test)]
mod tests
{
    use core::cell::Cell;

    use super::*;

    const fn ms(ms: u64) -> Duration
    {
        Duration::from_millis(ms)
    }

    const BOUND: Duration = ms(10_000);

    /// A clock that a turn, a pause and a question move, and one device phase,
    /// from the first time to the second.
    struct World
    {
        now: Cell<Duration>,
        phase: Option<(Duration, Duration)>,
    }

    impl World
    {
        fn new(phase: Option<(u64, u64)>) -> Self
        {
            Self {
                now: Cell::new(Duration::ZERO),
                phase: phase.map(|(from, to)| (ms(from), ms(to))),
            }
        }

        fn pass(&self, time: Duration)
        {
            self.now.set(self.now.get() + time);
        }

        /// When a wait for an end that comes at `end` returned, and whether it
        /// saw the end.
        fn wait_for(&self, end: Option<Duration>) -> (Duration, bool)
        {
            let seen = until_ended(self, BOUND, |left| match end
            {
                Some(end) if end <= self.now.get() + left =>
                {
                    self.now.set(self.now.get().max(end));
                    Some(())
                }
                _ =>
                {
                    self.pass(left);
                    None
                }
            });
            (self.now.get(), seen.is_some())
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
            let at = self.now.get();
            self.pass(ms(1));
            match self.phase
            {
                Some((from, to)) if from <= at && at < to => Phase::Open,
                Some((_, to)) if to <= at => Phase::Ended { at: to },
                Some(_) | None => Phase::Unknown,
            }
        }

        fn may_stay(&self) -> bool
        {
            true
        }

        fn pause(&self)
        {
            self.pass(POLL);
        }
    }

    // Defect caught: a reader that ends once its bound has passed in an open
    // phase seen only when the phase is over, so it stays a stop candidate and
    // its memory stays held meanwhile.
    #[test]
    fn an_end_during_a_phase_is_seen_as_it_comes()
    {
        for end in [1_000, 9_999, 10_050, 15_000, 240_000]
        {
            let world = World::new(Some((3_000, 300_000)));
            assert_eq!(world.wait_for(Some(ms(end))), (ms(end), true), "{end}");
        }
    }

    // Defect caught: a wait given up in a phase, or one that no end comes to held
    // past its bound from the phase's end, or past the bound with no phase.
    #[test]
    fn a_wait_with_no_end_lasts_its_bound_past_the_phase()
    {
        for (phase, last) in [(None, 0), (Some((3_000, 60_000)), 60_000)]
        {
            let (at, seen) = World::new(phase).wait_for(None);
            assert!(!seen);
            assert!(at >= ms(last) + BOUND, "{phase:?}: {at:?}");
            assert!(at <= ms(last) + BOUND + POLL + ms(10), "{phase:?}: {at:?}");
        }
        let world = World::new(Some((3_000, 60_000)));
        assert_eq!(world.wait_for(Some(ms(65_000))), (ms(65_000), true));
    }

    // Defect caught: a request sent again without end to a server that puts it off
    // with no sleep under way.
    #[test]
    fn a_server_that_puts_a_request_off_without_a_sleep_is_given_up()
    {
        let world = World::new(None);
        let asked = Cell::new(0u32);
        let answer = until_admitted(
            &world,
            BOUND,
            || {
                asked.set(asked.get() + 1);
                world.pass(ms(1));
                Err::<(), _>("busy")
            },
            |answer| *answer == Err("busy"),
        );
        assert_eq!(answer, Err("busy"));
        assert!(world.now.get() >= BOUND, "{:?}", world.now.get());
        assert!(world.now.get() <= BOUND + POLL + ms(10));
        assert!(asked.get() > 1 && asked.get() <= 101, "{}", asked.get());
    }

    // Defect caught: a request put off for a sleep given up during it, or an
    // answer other than the putting off asked for again.
    #[test]
    fn a_request_put_off_for_a_sleep_is_made_again_after_it()
    {
        let world = World::new(Some((0, 60_000)));
        let admitted = until_admitted(
            &world,
            BOUND,
            || world.now.get() >= ms(60_000),
            |admitted| !admitted,
        );
        assert!(admitted);
        assert!(world.now.get() < ms(60_000) + POLL + ms(10));
        let asked = Cell::new(0u32);
        let answer = until_admitted(
            &world,
            BOUND,
            || {
                asked.set(asked.get() + 1);
                Err::<(), _>("no mount")
            },
            |answer| *answer == Err("busy"),
        );
        assert_eq!((answer, asked.get()), (Err("no mount"), 1));
    }
}
