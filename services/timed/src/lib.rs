// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/timed/src/lib.rs

//! Host-testable part of timed (services/timed/README.md): how a read of the
//! RTC becomes the wall-clock offset, how long the offset holds, and when the
//! RTC is read again.

use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::Duration;

/// How many times one order reads the clock at most.
const READS: u32 = 3;

/// The longest round trip (us) of a read taken without another: half of it is
/// how far the offset can be off, and half a second is below the resolution of
/// a clock of whole seconds.
const PROMPT_US: u64 = 1_000_000;

/// How long (us) after an order that gave no clock a request makes another.
const RETRY_US: u64 = 10_000_000;

/// The kernel's monotonic clock, which stands while the machine sleeps
/// (docs/power-management.md § The Monotonic Clock).
pub trait Uptime
{
    /// Microseconds since boot.
    fn now(&self) -> u64;
    /// The uptime at which the clock went on after the last sleep, 0 for none.
    fn woke_at(&self) -> u64;
}

/// The wall-clock offset as one read of the RTC gave it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reading
{
    /// The wall time less the uptime of the same instant, in microseconds,
    /// wrapping.
    offset: u64,
    /// The uptime just before the read.
    since: u64,
}

impl Reading
{
    /// Whether the machine has slept since the read, so that the offset lacks
    /// the time asleep.
    fn is_void(self, uptime: &impl Uptime) -> bool
    {
        slept_since(self.since, uptime)
    }
}

/// Whether the machine has slept since the uptime `since`.
fn slept_since(since: u64, uptime: &impl Uptime) -> bool
{
    let woke = uptime.woke_at();
    woke != 0 && woke >= since
}

/// Read the clock with `read`, which gives its time in microseconds since the
/// Unix epoch, and take the offset at the midpoint of the round trip.
///
/// A driver kept through a system sleep holds a request from its `SUSPEND` to
/// its `RESUME`, and the midpoint of a held read says nothing of when the clock
/// was read. So a read longer than [`PROMPT_US`] is made again, [`READS`] times
/// at most, and the shortest counts; one the machine slept in never does.
/// `None` when a sleep fell into each.
///
/// # Errors
/// That of a read that failed, when none before it counts.
pub fn read_offset<E>(
    uptime: &impl Uptime,
    mut read: impl FnMut() -> Result<u64, E>,
) -> Result<Option<Reading>, E>
{
    let mut best: Option<(u64, Reading)> = None;
    for _ in 0..READS
    {
        let since = uptime.now();
        let wall = match read()
        {
            Ok(wall) => wall,
            Err(e) if best.is_none() => return Err(e),
            Err(_) => break,
        };
        let trip = uptime.now().saturating_sub(since);
        let reading = Reading {
            offset: wall.wrapping_sub(since.wrapping_add(trip / 2)),
            since,
        };
        best = best
            .filter(|(shortest, earlier)| *shortest <= trip && !earlier.is_void(uptime))
            .or((!reading.is_void(uptime)).then_some((trip, reading)));
        if best.is_some_and(|(shortest, _)| shortest <= PROMPT_US)
        {
            break;
        }
    }
    Ok(best.map(|(_, reading)| reading))
}

/// What the resolving thread answers an order with: a reading, or the uptime at
/// which it gave up.
pub type Outcome = Result<Reading, u64>;

/// What timed knows of the wall clock. The thread that reads the RTC takes an
/// order for each read, so that however long devmgr or the RTC's driver keeps
/// it, timed waits no longer than it chose to.
pub struct Clock
{
    orders: Sender<()>,
    outcomes: Receiver<Outcome>,
    state: State,
}

/// What came of the last order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State
{
    /// Nothing yet.
    Ordered,
    /// This reading, which holds until the machine sleeps.
    Known(Reading),
    /// No clock, by this uptime.
    Failed(u64),
    /// There is no thread to take one.
    Gone,
}

impl Clock
{
    /// The clock of the thread that takes `orders` and gives `outcomes`, with the
    /// first read ordered.
    #[must_use]
    pub fn new(orders: Sender<()>, outcomes: Receiver<Outcome>) -> Self
    {
        let mut clock = Self {
            orders,
            outcomes,
            state: State::Ordered,
        };
        clock.order();
        clock
    }

    /// What came of the last order, as far as it has been waited for.
    #[must_use]
    pub fn state(&self) -> State
    {
        self.state
    }

    /// Order a read.
    fn order(&mut self)
    {
        self.state = match self.orders.send(())
        {
            Ok(()) => State::Ordered,
            Err(_) => State::Gone,
        };
    }

    /// Wait at most `bound` for what comes of the order under way, if one is.
    /// With the bound passed it stays [`State::Ordered`].
    pub fn wait(&mut self, bound: Duration)
    {
        if self.state != State::Ordered
        {
            return;
        }
        match self.outcomes.recv_timeout(bound)
        {
            Ok(Ok(reading)) => self.state = State::Known(reading),
            Ok(Err(at)) => self.state = State::Failed(at),
            Err(RecvTimeoutError::Disconnected) => self.state = State::Gone,
            Err(RecvTimeoutError::Timeout) =>
            {}
        }
    }

    /// The wall time now, in microseconds since the Unix epoch, or `None` while
    /// timed has none: never one worked out before the last sleep.
    ///
    /// The first call after a sleep orders a read and waits at most `bound` for
    /// it, whether the last order gave a reading or failed. The call after that
    /// does not wait, and neither does one that finds the last order failed since
    /// the sleep: it orders another once [`RETRY_US`] have passed.
    pub fn wall_time(&mut self, uptime: &impl Uptime, bound: Duration) -> Option<u64>
    {
        self.wait(Duration::ZERO);
        let void = match self.state
        {
            State::Known(reading) => reading.is_void(uptime),
            State::Failed(at) => slept_since(at, uptime),
            State::Ordered | State::Gone => false,
        };
        if void
        {
            self.order();
            self.wait(bound);
        }
        let now = uptime.now();
        match self.state
        {
            // Asked after the uptime is read: a sleep between the two would leave
            // the sum short of it.
            State::Known(reading) if !reading.is_void(uptime) =>
            {
                Some(reading.offset.wrapping_add(now))
            }
            State::Failed(at) =>
            {
                if now.saturating_sub(at) >= RETRY_US
                {
                    self.order();
                }
                None
            }
            State::Known(_) | State::Ordered | State::Gone => None,
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use std::cell::Cell;
    use std::sync::mpsc::channel;

    /// A wall time far past every uptime here.
    const WALL: u64 = 1_700_000_000_000_000;

    /// A machine whose clock moves as the test says.
    #[derive(Default)]
    struct Machine
    {
        now: Cell<u64>,
        woke: Cell<u64>,
        /// The time asleep so far, which the wall clock counts and `now` does not.
        asleep: Cell<u64>,
    }

    impl Machine
    {
        fn at(now: u64) -> Self
        {
            let machine = Self::default();
            machine.now.set(now);
            machine
        }

        fn run(&self, us: u64)
        {
            self.now.set(self.now.get() + us);
        }

        fn sleep(&self, us: u64)
        {
            self.woke.set(self.now.get());
            self.asleep.set(self.asleep.get() + us);
            self.run(1);
        }

        /// The time the RTC shows.
        fn wall(&self) -> u64
        {
            WALL + self.now.get() + self.asleep.get()
        }
    }

    impl Uptime for Machine
    {
        fn now(&self) -> u64
        {
            self.now.get()
        }

        fn woke_at(&self) -> u64
        {
            self.woke.get()
        }
    }

    /// A prompt read on `machine`.
    fn read(machine: &Machine) -> Reading
    {
        read_offset(machine, || Ok::<_, ()>(machine.wall()))
            .unwrap()
            .unwrap()
    }

    /// The clock and the resolving thread's ends of its channels, the first order
    /// taken.
    fn clock() -> (Clock, Receiver<()>, Sender<Outcome>)
    {
        let (orders, taken) = channel();
        let (give, outcomes) = channel();
        let clock = Clock::new(orders, outcomes);
        taken.try_recv().expect("the first read is ordered");
        (clock, taken, give)
    }

    // Defect caught: an offset from the midpoint of a read its driver held through
    // a device phase, which is off by half the time held.
    #[test]
    fn a_held_read_is_made_again_and_the_prompt_one_counts()
    {
        let machine = Machine::at(5_000_000);
        let mut reads = 0;
        let reading = read_offset(&machine, || {
            reads += 1;
            if reads == 1
            {
                machine.run(40_000_000);
            }
            Ok::<_, ()>(machine.wall())
        });
        assert_eq!(reads, 2);
        assert_eq!(reading.unwrap().unwrap().offset, WALL);
    }

    // Defect caught: a driver that is always slow read for ever, or the last of its
    // reads taken and not the one least off.
    #[test]
    fn of_slow_reads_alone_the_shortest_counts()
    {
        let machine = Machine::at(1);
        let mut trips = [9_000_000, 2_000_000, 6_000_000].into_iter();
        let reading = read_offset(&machine, || {
            let trip = trips.next().expect("no more reads than READS");
            machine.run(trip);
            Ok::<_, ()>(machine.wall())
        });
        // The clock was read at the end of the trip, so the midpoint is half off.
        assert_eq!(reading.unwrap().unwrap().offset, WALL + 1_000_000);
    }

    // Defect caught: an offset taken over a sleep, whose two sides the clock counts
    // differently.
    #[test]
    fn a_read_the_machine_slept_in_never_counts()
    {
        let machine = Machine::at(1);
        let mut reads = 0;
        let reading = read_offset(&machine, || {
            reads += 1;
            if reads == 1
            {
                machine.sleep(70_000_000);
            }
            Ok::<_, ()>(machine.wall())
        });
        assert_eq!(reads, 2);
        assert_eq!(reading.unwrap().unwrap().offset, WALL + 70_000_000);

        let reading = read_offset(&machine, || {
            machine.run(1);
            machine.sleep(1);
            Ok::<_, ()>(machine.wall())
        });
        assert_eq!(reading, Ok(None), "a sleep in every read");
    }

    // Defect caught: a slow read thrown away for the failure of the one after it, or
    // a failure taken for a time.
    #[test]
    fn a_failed_read_leaves_what_was_read_before_it()
    {
        let machine = Machine::at(1);
        assert_eq!(read_offset(&machine, || Err(7)), Err(7));
        let mut reads = 0;
        let reading = read_offset(&machine, || {
            reads += 1;
            machine.run(2_000_000);
            if reads == 1
            {
                Ok(machine.wall())
            }
            else
            {
                Err(7)
            }
        });
        assert_eq!(reading.unwrap().unwrap().offset, WALL + 1_000_000);
    }

    // Defect caught: a timed that gives the RTC's driver up when its wait ends, and
    // so has no wall clock for the boot when the driver answers later.
    #[test]
    fn a_reading_given_after_the_wait_ended_is_served()
    {
        let machine = Machine::at(100);
        let (mut clock, taken, give) = clock();
        clock.wait(Duration::from_millis(1));
        assert_eq!(clock.state(), State::Ordered);
        assert_eq!(clock.wall_time(&machine, Duration::MAX), None);
        assert!(taken.try_recv().is_err(), "the read under way is enough");
        give.send(Ok(read(&machine))).unwrap();
        machine.run(50);
        assert_eq!(
            clock.wall_time(&machine, Duration::ZERO),
            Some(WALL + machine.now())
        );
    }

    // Defect caught: a wall time served after a sleep from the offset before it, or a
    // request that does not wait for the new one.
    #[test]
    fn a_sleep_has_the_clock_read_again_before_a_time_is_served()
    {
        let machine = Machine::at(100);
        let (mut clock, taken, give) = clock();
        give.send(Ok(read(&machine))).unwrap();
        assert!(clock.wall_time(&machine, Duration::ZERO).is_some());

        machine.run(10);
        machine.sleep(30_000_000);
        assert_eq!(clock.wall_time(&machine, Duration::ZERO), None);
        taken.try_recv().expect("a read is ordered");
        assert_eq!(clock.wall_time(&machine, Duration::ZERO), None);
        assert!(taken.try_recv().is_err(), "one order for one sleep");

        give.send(Ok(read(&machine))).unwrap();
        assert_eq!(
            clock.wall_time(&machine, Duration::ZERO),
            Some(machine.wall())
        );

        // The next sleep's reading is there within the wait.
        machine.run(10);
        machine.sleep(5_000_000);
        give.send(Ok(read(&machine))).unwrap();
        assert_eq!(
            clock.wall_time(&machine, Duration::MAX),
            Some(machine.wall())
        );
    }

    // Defect caught: a reading from before a sleep, given after it, served.
    #[test]
    fn a_reading_void_when_it_comes_is_not_served()
    {
        let machine = Machine::at(100);
        let (mut clock, taken, give) = clock();
        give.send(Ok(read(&machine))).unwrap();
        machine.run(10);
        machine.sleep(30_000_000);
        assert_eq!(clock.wall_time(&machine, Duration::ZERO), None);
        taken.try_recv().expect("a read is ordered");
    }

    // Defect caught: a failed read that leaves timed without a clock until its next
    // start, or one that every request repeats.
    #[test]
    fn a_failed_read_is_ordered_again_after_a_pause()
    {
        let machine = Machine::at(100);
        let (mut clock, taken, give) = clock();
        give.send(Err(machine.now())).unwrap();
        assert_eq!(clock.wall_time(&machine, Duration::MAX), None);
        machine.run(RETRY_US - 1);
        assert_eq!(clock.wall_time(&machine, Duration::MAX), None);
        assert!(taken.try_recv().is_err(), "before the pause has passed");
        machine.run(1);
        assert_eq!(clock.wall_time(&machine, Duration::MAX), None);
        taken.try_recv().expect("a read is ordered");
        give.send(Ok(read(&machine))).unwrap();
        assert_eq!(
            clock.wall_time(&machine, Duration::ZERO),
            Some(machine.wall())
        );
    }

    // Defect caught: a failure from before a sleep held against the clock after it,
    // whose first request is then refused without a read.
    #[test]
    fn a_sleep_has_a_failed_clock_read_again_at_once()
    {
        let machine = Machine::at(100);
        let (mut clock, taken, give) = clock();
        give.send(Err(machine.now())).unwrap();
        assert_eq!(clock.wall_time(&machine, Duration::ZERO), None);
        assert!(taken.try_recv().is_err(), "before the pause has passed");
        machine.run(10);
        machine.sleep(30_000_000);
        give.send(Ok(read(&machine))).unwrap();
        assert_eq!(
            clock.wall_time(&machine, Duration::MAX),
            Some(machine.wall())
        );
        taken.try_recv().expect("a read is ordered");
    }

    // Defect caught: a wait for a thread that could not be had.
    #[test]
    fn a_wait_ends_when_no_thread_is_there()
    {
        let machine = Machine::at(100);
        let (mut clock, taken, give) = clock();
        drop((taken, give));
        clock.wait(Duration::MAX);
        assert_eq!(clock.state(), State::Gone);
        assert_eq!(clock.wall_time(&machine, Duration::MAX), None);
    }
}
