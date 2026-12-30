// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/crash-report/src/deliver.rs

//! The delivery of a block's lines after the decline
//! (services/crashd/docs/block-format.md § Delivery): the lines the log did
//! not take, and the whole block again when the log instance that took its
//! lines may have ended with some of them unwritten.

use crate::BlockLines;

/// The log as [`deliver`] uses it. Every call returns by `until_ms`, a time on
/// the clock of [`Log::elapsed_ms`].
pub trait Log
{
    /// Milliseconds since the delivery began.
    fn elapsed_ms(&mut self) -> u64;
    /// Send `line`: whether the log took it.
    fn take(&mut self, line: &str, until_ms: u64) -> bool;
    /// A mark of the instance that serves, or `None`.
    fn mark(&mut self, until_ms: u64) -> Option<u64>;
    /// Whether the instance that gave `mark` serves; `None` when no answer
    /// tells.
    fn serves(&mut self, mark: u64, until_ms: u64) -> Option<bool>;
    /// Wait for the log to write the lines it has taken: whether it did.
    fn written(&mut self, until_ms: u64) -> bool;
    /// Pause before the next try.
    fn pause(&mut self);
}

/// How long [`deliver`] goes on, in milliseconds.
#[derive(Clone, Copy, Debug)]
pub struct Bounds
{
    /// While the instance that took the block's first lines serves: from the
    /// answer that says so.
    pub owed_ms: u64,
    /// While no answer says so, and once the whole block is sent again.
    pub again_ms: u64,
}

/// What [`deliver`] left at its bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "a line not delivered is said, never dropped in silence"]
pub struct Undelivered
{
    /// The lines the log did not take.
    pub refused: usize,
    /// The lines it took and is not known to have written.
    pub unsure: usize,
}

impl Undelivered
{
    /// Whether every line was taken and written.
    #[must_use]
    pub const fn is_none(self) -> bool
    {
        self.refused == 0 && self.unsure == 0
    }
}

/// Wait until the log instance that gave `mark` has ended, or `until_ms`: for a
/// report that cannot tell whose fault it declined, before it sends anything
/// more. When the fault ended the log itself, its instance goes on answering
/// for a while, and what it takes then dies with it. Without a mark the
/// instance that serves gives one first.
pub fn await_end(mark: Option<u64>, until_ms: u64, log: &mut impl Log)
{
    let Some(mark) = mark.or_else(|| log.mark(until_ms))
    else
    {
        return;
    };
    while log.elapsed_ms() < until_ms && log.serves(mark, until_ms) != Some(false)
    {
        log.pause();
    }
}

/// Send the lines `lines` still owes and wait until the log has written the
/// block. `mark` is a mark of the log instance taken before the block's first
/// line, `None` when none was got.
///
/// The lines a log instance took and had not written die with it, so what the
/// log took counts only while the instance that gave the mark serves. Once
/// that instance has ended, or without a mark, every line is owed again, and a
/// new mark is taken first. The block is delivered when the log took its last
/// line and wrote what it had taken, and the mark's instance serves after that:
/// one instance then took every line.
pub fn deliver(
    lines: &mut BlockLines,
    mut mark: Option<u64>,
    bounds: Bounds,
    log: &mut impl Log,
) -> Undelivered
{
    let mut again = false;
    while log.elapsed_ms() < bounds.again_ms
    {
        let Some(of) = mark
        else
        {
            again = true;
            mark = log.mark(bounds.again_ms);
            if mark.is_some()
            {
                lines.restart();
            }
            else
            {
                log.pause();
            }
            continue;
        };
        // Asked again each turn, and to the longer bound: an instance that
        // served a turn ago may have ended since, and the next one may answer
        // only after the shorter bound.
        let until = match log.serves(of, bounds.again_ms)
        {
            Some(true) if again => bounds.again_ms,
            Some(true) if log.elapsed_ms() >= bounds.owed_ms => break,
            Some(true) => bounds.owed_ms,
            Some(false) =>
            {
                mark = None;
                continue;
            }
            None =>
            {
                log.pause();
                continue;
            }
        };
        if lines.send_until_refused(|line| log.take(line, until))
            && log.written(until)
            && log.serves(of, until) == Some(true)
        {
            return Undelivered {
                refused: 0,
                unsure: 0,
            };
        }
        log.pause();
    }
    Undelivered {
        refused: lines.owed().len(),
        unsure: lines.taken(),
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use alloc::string::String;
    use alloc::vec::Vec;

    use super::*;
    use crate::{Arch, Fault, Report, Status, Thread, parse};

    /// A log of instances that each hold the lines they take until written.
    /// Every call takes 1 ms.
    struct Instances
    {
        now_ms: u64,
        /// The mark of the instance that serves.
        serving: u64,
        /// When the instance ends, its lines unwritten lost, and how long
        /// until the next one serves.
        deaths: Vec<(u64, u64)>,
        /// No instance serves until then.
        away_until: u64,
        held: Vec<String>,
        /// The time one line takes to be written.
        write_ms: u64,
        /// The first instance's sink is stalled: it writes nothing, and
        /// answers a flush as if it had.
        stalled: bool,
        console: String,
    }

    impl Instances
    {
        fn new(write_ms: u64, deaths: &[(u64, u64)]) -> Self
        {
            Self {
                now_ms: 0,
                serving: 1,
                deaths: deaths.to_vec(),
                away_until: 0,
                held: Vec::new(),
                write_ms,
                stalled: false,
                console: String::new(),
            }
        }

        /// Spend `ms`, writing nothing, with the deaths due in it.
        fn pass(&mut self, ms: u64)
        {
            self.now_ms += ms;
            while let Some(&(at, away)) = self.deaths.first()
                && at <= self.now_ms
            {
                self.deaths.remove(0);
                self.held.clear();
                self.serving += 1;
                self.away_until = at + away;
            }
        }

        /// Wait for an instance: whether one serves by `until_ms`.
        fn reach(&mut self, until_ms: u64) -> bool
        {
            self.pass(1);
            while self.now_ms < self.away_until
            {
                if self.now_ms >= until_ms
                {
                    return false;
                }
                self.pass(1);
            }
            true
        }
    }

    impl Log for Instances
    {
        fn elapsed_ms(&mut self) -> u64
        {
            self.now_ms
        }

        fn take(&mut self, line: &str, until_ms: u64) -> bool
        {
            let taken = self.reach(until_ms);
            if taken
            {
                self.held.push(line.into());
            }
            taken
        }

        fn mark(&mut self, until_ms: u64) -> Option<u64>
        {
            self.reach(until_ms).then_some(self.serving)
        }

        fn serves(&mut self, mark: u64, until_ms: u64) -> Option<bool>
        {
            self.reach(until_ms).then_some(mark == self.serving)
        }

        fn written(&mut self, until_ms: u64) -> bool
        {
            if !self.reach(until_ms)
            {
                return false;
            }
            if self.stalled && self.serving == 1
            {
                return true;
            }
            while !self.held.is_empty()
            {
                self.pass(self.write_ms);
                if self.now_ms >= until_ms
                {
                    return false;
                }
                if !self.held.is_empty()
                {
                    self.console.push_str(&self.held.remove(0));
                    self.console.push('\n');
                }
            }
            true
        }

        fn pause(&mut self)
        {
            self.pass(20);
        }
    }

    /// A log whose instance serves and refuses each line.
    struct Refuses(u64);
    impl Log for Refuses
    {
        fn elapsed_ms(&mut self) -> u64
        {
            self.0
        }
        fn take(&mut self, _: &str, _: u64) -> bool
        {
            false
        }
        fn mark(&mut self, _: u64) -> Option<u64>
        {
            Some(1)
        }
        fn serves(&mut self, _: u64, _: u64) -> Option<bool>
        {
            Some(true)
        }
        fn written(&mut self, _: u64) -> bool
        {
            true
        }
        fn pause(&mut self)
        {
            self.0 += 20;
        }
    }

    const BOUNDS: Bounds = Bounds {
        owed_ms: 5000,
        again_ms: 10_000,
    };

    fn block() -> BlockLines
    {
        BlockLines::of(&Report {
            id: 7,
            badge: 1,
            arch: Arch::Riscv64,
            thread: Thread::Unidentified,
            status: Status::Unattached,
            fault: Fault::Exception { code: 1, aux: 0 },
            ip: 0x1000,
            image: None,
            regs: &[],
            code: &[],
            frames: &[],
        })
    }

    /// Whether `console` holds the block, read as one and complete.
    fn reads_whole(console: &str) -> bool
    {
        let blocks = parse(console);
        blocks.len() == 1 && blocks[0].check() == Ok(())
    }

    // Defect caught: the lines an instance took and had not written, taken
    // for delivered once the next instance, which holds none of them, says its
    // log is written.
    #[test]
    fn a_block_whose_log_instance_died_with_its_lines_is_sent_again_whole()
    {
        let mut lines = block();
        let mut log = Instances::new(10, &[(4, 3000)]);
        // The instance takes the head of the block and dies with it.
        let mut sent = 0;
        let _ = lines.send_until_refused(|line| {
            sent += 1;
            sent < 4 && log.take(line, 2000)
        });
        assert!(deliver(&mut lines, Some(1), BOUNDS, &mut log).is_none());
        assert_eq!(log.serving, 2);
        assert!(reads_whole(&log.console), "{}", log.console);
    }

    // Defect caught: an instance that dies while the block is sent again, or
    // while its writing is waited for, taken for one that wrote it.
    #[test]
    fn an_instance_that_dies_at_any_time_of_the_delivery_costs_no_line()
    {
        for at in 0..400
        {
            let mut lines = block();
            let mut log = Instances::new(10, &[(at, 100), (at + 250, 100)]);
            assert!(deliver(&mut lines, Some(1), BOUNDS, &mut log).is_none());
            assert!(reads_whole(&log.console), "death at {at}: {}", log.console);
        }
    }

    // Defect caught: a block given to a log whose own fault was declined, which
    // takes it, answers a flush past its stalled sink and dies with it, counted
    // as delivered.
    #[test]
    fn a_block_waits_for_the_end_of_the_log_its_fault_may_have_ended()
    {
        for (mark, at) in [(Some(1), 300), (Some(1), 2), (None, 300)]
        {
            let mut lines = block();
            let mut log = Instances::new(10, &[(at, 100)]);
            log.stalled = true;
            await_end(mark, 1000, &mut log);
            assert!((at..at + 150).contains(&log.now_ms), "{}", log.now_ms);
            assert!(deliver(&mut lines, mark, BOUNDS, &mut log).is_none());
            assert!(reads_whole(&log.console), "death at {at}: {}", log.console);
        }
    }

    // Defect caught: a wait for the end of a log no fault ended that outlasts
    // its bound, or for one that never answers.
    #[test]
    fn the_wait_for_the_end_of_a_log_is_bounded()
    {
        for deaths in [&[][..], &[(0, 1_000_000)]]
        {
            for mark in [Some(1), None]
            {
                let mut log = Instances::new(10, deaths);
                await_end(mark, 1000, &mut log);
                assert!((1000..1100).contains(&log.now_ms), "{}", log.now_ms);
            }
        }
    }

    // Defect caught: the shorter bound kept once the instance answered, so a
    // block whose instance ended after that is given up before the next one,
    // which serves past that bound, has it.
    #[test]
    fn an_instance_that_ends_after_it_answered_leaves_the_longer_bound()
    {
        // At 100 ms the instance is known to serve, and writes.
        for at in [10, 100]
        {
            let mut lines = block();
            let mut log = Instances::new(10, &[(at, 6000)]);
            assert!(lines.send_until_refused(|line| {
                log.held.push(line.into());
                true
            }));
            assert!(deliver(&mut lines, Some(1), BOUNDS, &mut log).is_none());
            assert!(reads_whole(&log.console), "death at {at}: {}", log.console);
        }
    }

    // Defect caught: a block sent again although its instance serves, or
    // without a mark not sent again.
    #[test]
    fn the_lines_of_an_instance_that_serves_are_not_sent_again()
    {
        let mut lines = block();
        let count = lines.owed().len();
        let mut log = Instances::new(10, &[]);
        assert!(lines.send_until_refused(|line| log.take(line, 2000)));
        assert!(deliver(&mut lines, Some(1), BOUNDS, &mut log).is_none());
        assert_eq!(log.console.lines().count(), count);

        let mut lines = block();
        let mut log = Instances::new(10, &[]);
        assert!(lines.send_until_refused(|line| log.take(line, 2000)));
        assert!(deliver(&mut lines, None, BOUNDS, &mut log).is_none());
        assert_eq!(log.console.lines().count(), 2 * count);
        assert!(reads_whole(&log.console));
    }

    // Defect caught: a delivery that holds crashd past its bound, the longer
    // one with the block's instance serving, or one whose end does not say what
    // is not known to be written.
    #[test]
    fn each_bound_holds_and_what_is_left_is_told()
    {
        let count = block().owed().len();
        // The instance serves, and its sink writes nothing.
        let mut lines = block();
        let mut log = Instances::new(60_000, &[]);
        let left = deliver(&mut lines, Some(1), BOUNDS, &mut log);
        assert_eq!(
            left,
            Undelivered {
                refused: 0,
                unsure: count
            }
        );

        // No instance follows.
        let mut lines = block();
        let mut log = Instances::new(10, &[(0, 1_000_000)]);
        let left = deliver(&mut lines, Some(1), BOUNDS, &mut log);
        assert_eq!(left.refused + left.unsure, count);
        assert!((10_000..10_100).contains(&log.now_ms), "{}", log.now_ms);

        // The instance serves and refuses each line.
        let mut lines = block();
        let mut log = Refuses(0);
        let left = deliver(&mut lines, Some(1), BOUNDS, &mut log);
        assert_eq!(
            left,
            Undelivered {
                refused: count,
                unsure: 0
            }
        );
        assert_eq!(log.0, 5000);
    }
}
