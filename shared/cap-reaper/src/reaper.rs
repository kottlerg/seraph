// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/cap-reaper/src/reaper.rs

//! The thread that gives the ends handed over their turns ([`Reaper`]).

use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;

use crate::Reap;
use crate::queue::{ReapQueue, Room};

/// A server's reaper: the ends its threads hand over, and the thread that
/// carries them out.
///
/// `D` is what an end was of, and `R` what the server is told of it once it is
/// finished; `N` is the most capabilities one end has.
#[derive(Debug)]
pub struct Reaper<D, R, const N: usize>
{
    /// Held across no capability syscall, no heap allocation and no code of
    /// the server's, so a thread that must not wait for memory may take it.
    queue: Mutex<ReapQueue<D, R, N>>,
    /// Signalled when an end is handed over.
    handed: Condvar,
}

impl<D, R, const N: usize> Reaper<D, R, N>
where
    D: Send + 'static,
    R: Send + 'static,
{
    /// Start the reaper's thread, named `name`, for the process's life.
    ///
    /// `finish` runs on that thread each time the last capability of an end has
    /// ended, with what the end was of. What it returns is kept for
    /// [`Reaper::take_done`]; `None` reports nothing. Every other end waits for
    /// it, so it must not wait for a client.
    ///
    /// # Errors
    /// The thread cannot be started; nothing of the reaper is left.
    pub fn start(
        name: &str,
        finish: impl FnMut(D) -> Option<R> + Send + 'static,
    ) -> io::Result<Arc<Self>>
    {
        Self::start_with(name, finish, syscall::cap_revoke, syscall::cap_delete)
    }

    /// [`Reaper::start`] with the capability syscalls to make.
    fn start_with(
        name: &str,
        mut finish: impl FnMut(D) -> Option<R> + Send + 'static,
        mut revoke: impl FnMut(u64) -> Result<(), i64> + Send + 'static,
        mut delete: impl FnMut(u64) -> Result<(), i64> + Send + 'static,
    ) -> io::Result<Arc<Self>>
    {
        let reaper = Arc::new(Self {
            queue: Mutex::new(ReapQueue::new()),
            handed: Condvar::new(),
        });
        let shared = Arc::clone(&reaper);
        thread::Builder::new()
            .name(name.into())
            .spawn(move || shared.run(&mut finish, &mut revoke, &mut delete))?;
        Ok(reaper)
    }

    /// The reaper's thread: give each end handed over its turn.
    fn run(
        &self,
        finish: &mut impl FnMut(D) -> Option<R>,
        revoke: &mut impl FnMut(u64) -> Result<(), i64>,
        delete: &mut impl FnMut(u64) -> Result<(), i64>,
    ) -> !
    {
        loop
        {
            match self.next().turn(revoke, delete)
            {
                Ok(what) =>
                {
                    let report = finish(what);
                    self.lock().finished(report);
                }
                Err(rest) =>
                {
                    self.lock().again(rest);
                    thread::yield_now();
                }
            }
        }
    }

    /// The end whose turn it is, waited for.
    fn next(&self) -> Reap<D, N>
    {
        let mut queue = self.lock();
        loop
        {
            if let Some(end) = queue.take_next()
            {
                return end;
            }
            queue = self
                .handed
                .wait(queue)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn lock(&self) -> MutexGuard<'_, ReapQueue<D, R, N>>
    {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Promise room for one more end, before what it will end is made;
    /// `false`, promising nothing, when the heap cannot grow. A promise is used
    /// by one [`Reaper::hand`] or taken back by [`Reaper::withdraw`].
    #[must_use]
    pub fn promise(&self) -> bool
    {
        loop
        {
            let promised = self.lock().promise();
            let Err(ends) = promised
            else
            {
                return true;
            };
            let Some(room) = Room::new(ends)
            else
            {
                return false;
            };
            let unused = self.lock().adopt(room);
            drop(unused);
        }
    }

    /// Take back a promise no end will use.
    pub fn withdraw(&self)
    {
        self.lock().withdraw();
    }

    /// Hand over `end`, room for which was promised.
    pub fn hand(&self, end: Reap<D, N>)
    {
        self.lock().hand(end);
        self.handed.notify_one();
    }

    /// Give `end`, room for which was promised, its first turn on the calling
    /// thread: what it was of when that finished it, `finish` not run and the
    /// promise taken back, or `None` when a call was cut short, the rest handed
    /// over. For an end whose capabilities a client rarely derived much from,
    /// it ends them before the caller goes on, for one bounded call.
    pub fn begin(&self, end: Reap<D, N>) -> Option<D>
    {
        self.begin_with(end, &mut syscall::cap_revoke, &mut syscall::cap_delete)
    }

    /// [`Reaper::begin`] with the capability syscalls to make.
    fn begin_with(
        &self,
        end: Reap<D, N>,
        revoke: &mut impl FnMut(u64) -> Result<(), i64>,
        delete: &mut impl FnMut(u64) -> Result<(), i64>,
    ) -> Option<D>
    {
        match end.turn(revoke, delete)
        {
            Ok(what) =>
            {
                self.withdraw();
                Some(what)
            }
            Err(rest) =>
            {
                self.hand(rest);
                None
            }
        }
    }

    /// Take the report of one finished end, in no order; `None` when none is
    /// left. An end counts against the promised room until its report is
    /// taken.
    pub fn take_done(&self) -> Option<R>
    {
        self.lock().take_done()
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::End;
    use crate::reap::tests::Trees;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    // Defect caught: a hand-over that wakes nobody, an unfinished end left
    // behind when the queue is otherwise empty, a `finish` run before the last
    // capability is gone, or a report given for an end that has none.
    #[test]
    fn the_thread_carries_every_end_on_until_it_is_finished()
    {
        let trees = Arc::new(Mutex::new(Trees::new(3, &[(1, 100), (2, 10), (3, 0)])));
        let (told, finished) = mpsc::channel();
        let (at_finish, at_revoke, at_delete) =
            (Arc::clone(&trees), Arc::clone(&trees), Arc::clone(&trees));
        let reaper = Reaper::start_with(
            "reap-test",
            move |slot: u64| {
                let gone = at_finish
                    .lock()
                    .unwrap()
                    .slots
                    .iter()
                    .all(|(s, _)| *s != slot);
                told.send((slot, gone)).unwrap();
                (slot != 2).then_some(slot)
            },
            move |slot| at_revoke.lock().unwrap().revoke(slot),
            move |slot| {
                at_delete.lock().unwrap().delete(slot);
                Ok(())
            },
        )
        .unwrap();
        for slot in [1, 2, 3]
        {
            assert!(reaper.promise());
            reaper.hand(Reap::new(slot, [(slot, End::Revoke)]));
        }
        let mut ended: Vec<_> = (0..3)
            .map(|_| finished.recv_timeout(Duration::from_mins(1)).unwrap())
            .collect();
        ended.sort_unstable();
        assert_eq!(ended, [(1, true), (2, true), (3, true)]);
        let mut reports = Vec::new();
        let deadline = Instant::now() + Duration::from_mins(1);
        while reports.len() < 2
        {
            assert!(Instant::now() < deadline, "reported only {reports:?}");
            match reaper.take_done()
            {
                Some(slot) => reports.push(slot),
                None => thread::yield_now(),
            }
        }
        reports.sort_unstable();
        assert_eq!(reports, [1, 3]);
        assert_eq!(reaper.take_done(), None);
    }

    // Defect caught: a first turn that leaves the rest with nobody, one that
    // finished and is handed over too or keeps its promise, so the room a server
    // promised is never given back.
    #[test]
    fn a_first_turn_finishes_the_end_or_hands_over_the_rest()
    {
        let trees = Mutex::new(Trees::new(3, &[(1, 3), (2, 4)]));
        let reaper = Reaper {
            queue: Mutex::new(ReapQueue::<u64, (), 1>::new()),
            handed: Condvar::new(),
        };
        let begin = |slot| {
            assert!(reaper.promise());
            reaper.begin_with(
                Reap::new(slot, [(slot, End::Revoke)]),
                &mut |slot| trees.lock().unwrap().revoke(slot),
                &mut |slot| {
                    trees.lock().unwrap().delete(slot);
                    Ok(())
                },
            )
        };
        assert_eq!(begin(1), Some(1));
        assert_eq!(reaper.lock().promised(), 0);
        assert_eq!(begin(2), None);
        assert_eq!(reaper.lock().promised(), 1);
        assert_eq!(trees.lock().unwrap().slots, [(2, 1)]);
        let rest = reaper.lock().take_next().unwrap();
        assert_eq!(trees.lock().unwrap().turn(rest), Ok(2));
        assert_eq!(reaper.lock().take_next(), None);
    }
}
