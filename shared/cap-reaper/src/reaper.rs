// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/cap-reaper/src/reaper.rs

//! The thread that gives the ends handed over their turns ([`Reaper`]).

use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;

use crate::queue::{ReapQueue, Room};
use crate::release::{Level, Release, place};
use crate::{Incomplete, Reap};

/// Start the thread that runs `run`, and return once it holds the stack it runs
/// on: the most a spawn touches, half the demand chunk its first instruction
/// takes. A reaper gives memory back, so it takes none when it first runs,
/// which can be when memory is short, and its server's charge does not grow by
/// a stack after its start.
#[cfg(target_os = "seraph")]
fn spawn(name: &str, run: impl FnOnce() + Send + 'static) -> io::Result<()>
{
    use std::os::seraph::thread::{BuilderExt, MAX_STACK_TOUCH_BYTES};

    thread::Builder::new()
        .name(name.into())
        .spawn_backed::<MAX_STACK_TOUCH_BYTES, _, _>(run)
        .map(drop)
}

/// Start the thread that runs `run`, on a host, whose stacks are the test's own.
#[cfg(not(target_os = "seraph"))]
fn spawn(name: &str, run: impl FnOnce() + Send + 'static) -> io::Result<()>
{
    thread::Builder::new()
        .name(name.into())
        .spawn(run)
        .map(drop)
}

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
    /// Start the reaper's thread, named `name`, for the process's life, and
    /// return once it holds the stack pages it runs on.
    ///
    /// `finish` runs on that thread each time the last capability of an end has
    /// ended, with what the end was of and whether every call succeeded: when one
    /// failed, what was derived from its capability may be left.
    /// What `finish` returns is kept for [`Reaper::take_done`]; `None` reports
    /// nothing. Every other end waits for it, so it must not wait for a client.
    ///
    /// # Errors
    /// The thread cannot be started; nothing of the reaper is left.
    pub fn start(
        name: &str,
        finish: impl FnMut(D, Result<(), Incomplete>) -> Option<R> + Send + 'static,
    ) -> io::Result<Arc<Self>>
    {
        Self::start_signalled(name, finish, || ())
    }

    /// [`Reaper::start`], `reported` run on the reaper's thread after each
    /// report is there for [`Reaper::take_done`]: for a server whose thread
    /// sleeps until there is one, which a signal sent by `finish` could wake too
    /// early. It must not wait for a client either.
    ///
    /// # Errors
    /// As [`Reaper::start`].
    pub fn start_signalled(
        name: &str,
        finish: impl FnMut(D, Result<(), Incomplete>) -> Option<R> + Send + 'static,
        reported: impl FnMut() + Send + 'static,
    ) -> io::Result<Arc<Self>>
    {
        Self::start_with(
            name,
            (finish, reported),
            syscall::cap_revoke,
            syscall::cap_delete,
            place,
        )
    }

    /// [`Reaper::start`] with the capability syscalls to make, and what places
    /// the thread at a level.
    fn start_with(
        name: &str,
        (mut finish, mut reported): (
            impl FnMut(D, Result<(), Incomplete>) -> Option<R> + Send + 'static,
            impl FnMut() + Send + 'static,
        ),
        revoke: impl FnMut(u64) -> Result<(), i64> + Send + 'static,
        delete: impl FnMut(u64) -> Result<(), i64> + Send + 'static,
        place: impl FnMut(Level) -> bool + Send + 'static,
    ) -> io::Result<Arc<Self>>
    {
        let reaper = Arc::new(Self {
            queue: Mutex::new(ReapQueue::new()),
            handed: Condvar::new(),
        });
        let shared = Arc::clone(&reaper);
        spawn(name, move || {
            shared.run(
                (&mut finish, &mut reported),
                &mut Release::new(revoke, delete, place),
            )
        })?;
        Ok(reaper)
    }

    /// The reaper's thread: give each end handed over its turn, whose capability
    /// syscalls `release` makes in the fair class. The queue's lock, `finish` and
    /// `reported` are taken and run here, at the server's own level.
    fn run(
        &self,
        (finish, reported): (
            &mut impl FnMut(D, Result<(), Incomplete>) -> Option<R>,
            &mut impl FnMut(),
        ),
        release: &mut Release<
            impl FnMut(u64) -> Result<(), i64>,
            impl FnMut(u64) -> Result<(), i64>,
            impl FnMut(Level) -> bool,
        >,
    ) -> !
    {
        loop
        {
            let end = self.next();
            match release.turn(end)
            {
                Ok((what, result)) =>
                {
                    let report = finish(what, result);
                    let told = report.is_some();
                    self.lock().finished(report);
                    if told
                    {
                        reported();
                    }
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
    /// thread: what `finish` would be given when that finished it, `finish` not
    /// run and the promise taken back, or `None` when a call was cut short, the
    /// rest handed over. For an end whose capabilities a client rarely derived much from,
    /// it ends them before the caller goes on, for one bounded call.
    pub fn begin(&self, end: Reap<D, N>) -> Option<(D, Result<(), Incomplete>)>
    {
        self.begin_with(end, &mut syscall::cap_revoke, &mut syscall::cap_delete)
    }

    /// [`Reaper::begin`] with the capability syscalls to make.
    fn begin_with(
        &self,
        end: Reap<D, N>,
        revoke: &mut impl FnMut(u64) -> Result<(), i64>,
        delete: &mut impl FnMut(u64) -> Result<(), i64>,
    ) -> Option<(D, Result<(), Incomplete>)>
    {
        match end.turn(revoke, delete)
        {
            Ok(done) =>
            {
                self.withdraw();
                Some(done)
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
    use std::time::Duration;

    // Defect caught: a hand-over that wakes nobody, an unfinished end left
    // behind when the queue is otherwise empty, a `finish` run before the last
    // capability is gone, a report given for an end that has none, or a signal
    // sent before its report can be taken, which leaves its server asleep.
    #[test]
    fn the_thread_carries_every_end_on_until_it_is_finished()
    {
        let trees = Arc::new(Mutex::new(Trees::new(3, &[(1, 100), (2, 10), (3, 0)])));
        let (told, finished) = mpsc::channel();
        let (signal, signalled) = mpsc::channel();
        let (at_finish, at_revoke, at_delete) =
            (Arc::clone(&trees), Arc::clone(&trees), Arc::clone(&trees));
        let reaper = Reaper::start_with(
            "reap-test",
            (
                move |slot: u64, _| {
                    let gone = at_finish
                        .lock()
                        .unwrap()
                        .slots
                        .iter()
                        .all(|(s, _)| *s != slot);
                    told.send((slot, gone)).unwrap();
                    (slot != 2).then_some(slot)
                },
                move || signal.send(()).unwrap(),
            ),
            move |slot| at_revoke.lock().unwrap().revoke(slot),
            move |slot| {
                at_delete.lock().unwrap().delete(slot);
                Ok(())
            },
            |_| false,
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
        // Each signal finds its report.
        let mut reports: Vec<_> = (0..2)
            .map(|_| {
                signalled.recv_timeout(Duration::from_mins(1)).unwrap();
                reaper.take_done().unwrap()
            })
            .collect();
        reports.sort_unstable();
        assert_eq!(reports, [1, 3]);
        assert_eq!(reaper.take_done(), None);
    }

    // Defect caught: the server's code run at the release's level, where others
    // keep the thread from the CPU while the server's own wait for it.
    #[test]
    fn the_servers_functions_run_at_its_own_level()
    {
        let (event, events) = mpsc::channel();
        let of = |what: &'static str| {
            let event = event.clone();
            move || event.send(what).unwrap()
        };
        let trees = Arc::new(Mutex::new(Trees::new(3, &[(1, 5)])));
        let (finished, reported, revoked) = (of("finish"), of("report"), of("revoke"));
        let reaper = Reaper::start_with(
            "reap-test",
            (
                move |slot: u64, _| {
                    finished();
                    Some(slot)
                },
                reported,
            ),
            move |slot| {
                revoked();
                trees.lock().unwrap().revoke(slot)
            },
            |_| Ok(()),
            move |level| {
                let level = match level
                {
                    Level::Release => "down",
                    Level::Server => "up",
                };
                event.send(level).unwrap();
                true
            },
        )
        .unwrap();
        assert!(reaper.promise());
        reaper.hand(Reap::new(1, [(1, End::Revoke)]));
        let seen: Vec<_> = (0..9)
            .map(|_| events.recv_timeout(Duration::from_mins(1)).unwrap())
            .collect();
        assert_eq!(
            seen,
            [
                "up", "down", "revoke", "up", "down", "revoke", "up", "finish", "report",
            ]
        );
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
        assert_eq!(begin(1), Some((1, Ok(()))));
        assert_eq!(reaper.lock().promised(), 0);
        assert_eq!(begin(2), None);
        assert_eq!(reaper.lock().promised(), 1);
        assert_eq!(trees.lock().unwrap().slots, [(2, 1)]);
        let rest = reaper.lock().take_next().unwrap();
        assert_eq!(trees.lock().unwrap().turn(rest), Ok(2));
        assert_eq!(reaper.lock().take_next(), None);
    }
}
