// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/cap-reaper/src/release.rs

//! The part of the reaper's thread that runs in the fair class ([`Release`]).
//!
//! How many capability syscalls an end takes is a client's choice, so at a
//! strict-priority level they would keep every thread below it from the CPU for
//! as long as a client chose. A thread that held a lock of the server's in the
//! fair class would in turn keep the server's own threads waiting for whatever
//! keeps it from the CPU. So a turn's syscalls are all this module does there: it
//! is given one end and the two syscalls, and names neither the reaper, whose
//! queue is private to its module, nor the server's functions.

use crate::reap::{Incomplete, Reap};

/// A level the reaper's thread runs at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Level
{
    /// [`ipc::sched_policy::RELEASE_PRIORITY`], for a turn's capability syscalls.
    Release,
    /// The server's own, for everything else.
    Server,
}

/// Place the calling thread at `level`, and return whether it was placed. In a
/// server whose own level is no higher than the release's it never is: such a
/// thread shares the CPU as it stands. A refusal is logged.
#[cfg(target_os = "seraph")]
pub(crate) fn place(level: Level) -> bool
{
    use ipc::sched_policy::RELEASE_PRIORITY;

    let info = std::os::seraph::startup_info();
    if info.initial_priority <= RELEASE_PRIORITY
    {
        return false;
    }
    let to = match level
    {
        Level::Release => RELEASE_PRIORITY,
        Level::Server => info.initial_priority,
    };
    let thread = std::os::seraph::thread::current_thread_cap();
    let placed = syscall::thread_set_priority(thread, to, info.sched_control_cap);
    if let Err(e) = placed
    {
        std::os::seraph::log!(error: "reaper thread not placed at level {to}, err={e}");
    }
    placed.is_ok()
}

/// A host has no levels.
#[cfg(not(target_os = "seraph"))]
pub(crate) fn place(_: Level) -> bool
{
    false
}

/// The capability syscalls of the reaper's thread, made at the release's level.
pub(crate) struct Release<V, X, P>
{
    revoke: V,
    delete: X,
    place: P,
    /// Whether the thread changes its level for a turn.
    lowers: bool,
}

impl<V, X, P> Release<V, X, P>
where
    V: FnMut(u64) -> Result<(), i64>,
    X: FnMut(u64) -> Result<(), i64>,
    P: FnMut(Level) -> bool,
{
    /// The release of the calling thread, the reaper's, which `place` places at a
    /// level.
    ///
    /// The thread is first placed at the server's level, where it is already. The
    /// kernel refuses a level for the thread's cap, the `SchedControl` cap or
    /// its band alone (core/kernel/docs/syscalls.md § `SYS_THREAD_SET_PRIORITY`),
    /// so a thread that is never lowered unless this succeeded can always come
    /// back up. Where it is refused, every turn runs at the thread's own level.
    pub(crate) fn new(revoke: V, delete: X, mut place: P) -> Self
    {
        let lowers = place(Level::Server);
        Self {
            revoke,
            delete,
            place,
            lowers,
        }
    }

    /// Give `end` one turn ([`Reap::turn`]) at the release's level, and return at
    /// the server's.
    ///
    /// A refusal in either direction is final, since what the kernel refuses a
    /// level for does not change by itself: the thread then stays where it is and
    /// changes its level no more. Refused the way down, it makes the turns at the
    /// server's level. Refused the way up, which takes a server that gave up its
    /// `SchedControl` cap in between, it goes on in the fair class altogether,
    /// late under load, rather than leave the ends undone.
    pub(crate) fn turn<D, const N: usize>(
        &mut self,
        end: Reap<D, N>,
    ) -> Result<(D, Result<(), Incomplete>), Reap<D, N>>
    {
        self.lowers = self.lowers && (self.place)(Level::Release);
        let turn = end.turn(&mut self.revoke, &mut self.delete);
        self.lowers = self.lowers && (self.place)(Level::Server);
        turn
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::reap::End;
    use std::cell::RefCell;
    use syscall_abi::SyscallError;

    /// What a thread does over the two turns of one end whose revoke is cut short
    /// once, `refused` being the calls that place it, counted from 0, which the
    /// kernel refuses.
    fn two_turns(refused: &[usize]) -> Vec<&'static str>
    {
        let seen = RefCell::new(Vec::new());
        let note = |what| seen.borrow_mut().push(what);
        let mut left = 2u32;
        let mut placed = 0usize;
        let mut release = Release::new(
            |_| {
                note("revoke");
                left = left.saturating_sub(1);
                if left == 0
                {
                    Ok(())
                }
                else
                {
                    Err(SyscallError::Interrupted as i64)
                }
            },
            |_| {
                note("delete");
                Ok(())
            },
            |level| {
                note(match level
                {
                    Level::Release => "down",
                    Level::Server => "up",
                });
                let refused = refused.contains(&placed);
                placed = placed.saturating_add(1);
                !refused
            },
        );
        let rest = release.turn(Reap::new(7, [(1, End::Revoke)])).unwrap_err();
        note("between");
        assert_eq!(release.turn(rest), Ok((7, Ok(()))));
        seen.into_inner()
    }

    // Defect caught: a capability syscall made at the server's own level, where
    // it keeps the threads below from the CPU, or a turn that ends at the
    // release's, where others keep the thread from the CPU while the server's own
    // wait for what it does next.
    #[test]
    fn a_turn_is_made_at_the_release_level_and_ends_at_the_servers()
    {
        assert_eq!(
            two_turns(&[]),
            [
                "up", "down", "revoke", "up", "between", "down", "revoke", "delete", "up",
            ]
        );
    }

    // Defect caught: a thread lowered that cannot come back up.
    #[test]
    fn a_thread_that_cannot_be_placed_at_the_servers_level_is_never_lowered()
    {
        assert_eq!(
            two_turns(&[0]),
            ["up", "revoke", "between", "revoke", "delete"]
        );
    }

    // Defect caught: an end not carried on because its thread was not lowered, or
    // a refusal asked for, and logged, again at each turn a client makes.
    #[test]
    fn a_thread_refused_the_release_level_makes_its_turns_all_the_same()
    {
        assert_eq!(
            two_turns(&[1]),
            ["up", "down", "revoke", "between", "revoke", "delete"]
        );
    }

    // Defect caught: an end left undone because its thread was not raised again.
    #[test]
    fn a_thread_refused_the_way_back_up_carries_its_ends_on()
    {
        assert_eq!(
            two_turns(&[2]),
            ["up", "down", "revoke", "up", "between", "revoke", "delete",]
        );
    }
}
