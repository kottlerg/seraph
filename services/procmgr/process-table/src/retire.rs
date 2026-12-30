// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/retire.rs

//! The end of the copies a debugger made of registered threads' caps.
//!
//! An attach hands out copies of the caps procmgr holds, and marks each thread
//! it does so for lent (`threads::ThreadRegistry::lend`). How many capabilities
//! lie below a lent thread's cap is then the debugger's choice, and one
//! `SYS_CAP_REVOKE` ends a bounded number of them, so procmgr makes those
//! revokes one call at a time, with the table lock not held:
//!
//! * A thread that has exited is retired by the next sweep, and procmgr's
//!   retire thread gives the processes with retired threads one call each in
//!   turn ([`ProcessTable::next_retired`]).
//! * A declaration (`DECLARE_NO_DEBUG`) makes a bounded number of calls for
//!   each request ([`declare`]) and is asked again until no lent thread is left.
//!
//! The thread stays in its registry meanwhile, so its process is counted for it,
//! and a teardown that takes the registry ends it with the rest. Whoever's call
//! returns therefore looks the thread up again, by its process's badge and its
//! cap's handle. A handle names a slot's generation, so no thread registered
//! since, of that process or of a later one under its badge, has the same one.

use ipc::{procmgr_errors, procmgr_labels};

use crate::{ProcessEntry, ProcessTable, RegisteredThread};

/// The revokes one `DECLARE_NO_DEBUG` request makes at most: with at most 256
/// capabilities a call, what one request can hold its worker for.
pub const DECLARE_REVOKES: u32 = 16;

/// What a declaration does next ([`ProcessTable::declare_step`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeclareStep
{
    /// Revoke below this cap, a lent thread's, with the table lock not held.
    Revoke(u64),
    /// No thread is held any more, and the main thread is unbound.
    Done,
    /// No live process holds the badge.
    Gone,
}

impl ProcessTable
{
    /// The next retired thread to make one revoke for: its process's badge and
    /// its cap. The processes take turns in the order of their badges, so a
    /// process puts one call ahead of another's thread however much lies below
    /// its own. A look reads one thread of each entry.
    pub fn next_retired(&mut self) -> Option<(u64, u64)>
    {
        let from = self
            .entries
            .partition_point(|e| e.badge <= self.retired_last);
        let (served, next) = self.entries.split_at(from);
        let found = next
            .iter()
            .chain(served)
            .find_map(|e| Some((e.badge, e.threads.next_retired()?)))?;
        self.retired_last = found.0;
        Some(found)
    }

    /// Take the registered thread of the cap `cap`, below which nothing is left,
    /// out of the registry of the process `badge`, live or waiting for its
    /// teardown, for the caller to delete the cap; `None` when that registry
    /// does not hold it any more.
    pub fn take_registered(&mut self, badge: u64, cap: u64) -> Option<RegisteredThread>
    {
        self.entry_mut(badge)?.threads.take(cap)
    }

    /// One hold of the declaration of the process `badge`, which
    /// [`Self::declare_no_debug`] marked: release its threads that were never
    /// lent, and the one of the cap `revoked`, below which the caller's revoke
    /// left nothing, then name the next lent one. Nothing can be derived for a
    /// debugger meanwhile, since the mark refuses an attach.
    ///
    /// A thread is released by `unbind`, given the entry, and then `delete`, so a
    /// debugger holds no cap it could bind the thread again with. The main
    /// thread is unbound last, once no other is held.
    pub fn declare_step(
        &mut self,
        badge: u64,
        revoked: Option<u64>,
        mut unbind: impl FnMut(&ProcessEntry, u64),
        mut delete: impl FnMut(u64),
    ) -> DeclareStep
    {
        let Some(entry) = self.find_mut_by_badge(badge)
        else
        {
            return DeclareStep::Gone;
        };
        // Out of the entry while it is walked: `unbind` reads the entry.
        let mut threads = core::mem::take(&mut entry.threads);
        let mut release = |thread: RegisteredThread| {
            unbind(entry, thread.cap);
            delete(thread.cap);
        };
        threads.take_unlent(&mut release);
        if let Some(thread) = revoked.and_then(|cap| threads.take(cap))
        {
            release(thread);
        }
        let next = threads.next_lent();
        entry.threads = threads;
        if let Some(cap) = next
        {
            return DeclareStep::Revoke(cap);
        }
        unbind(entry, entry.thread_cap);
        DeclareStep::Done
    }
}

/// Serve one request of a declaration, its process marked: `step` is one hold of
/// the table lock ([`ProcessTable::declare_step`]), given the cap whose copies
/// have ended, and `revoke` one `SYS_CAP_REVOKE` with the lock not held, which
/// returns whether nothing is left below the cap. Returns the reply:
/// `SUCCESS` once no thread is held, `DECLARE_MORE` after
/// [`DECLARE_REVOKES`] calls with one left, `INVALID_BADGE` when the process
/// ended.
pub fn declare(
    mut step: impl FnMut(Option<u64>) -> DeclareStep,
    mut revoke: impl FnMut(u64) -> bool,
) -> u64
{
    let mut revoked = None;
    for _ in 0..DECLARE_REVOKES
    {
        match step(revoked)
        {
            DeclareStep::Revoke(cap) => revoked = revoke(cap).then_some(cap),
            DeclareStep::Done => return procmgr_errors::SUCCESS,
            DeclareStep::Gone => return procmgr_errors::INVALID_BADGE,
        }
    }
    match step(revoked)
    {
        DeclareStep::Revoke(_) => procmgr_labels::DECLARE_MORE,
        DeclareStep::Done => procmgr_errors::SUCCESS,
        DeclareStep::Gone => procmgr_errors::INVALID_BADGE,
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::cell::RefCell;
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::Origin;
    use crate::tests::entry_with_badge;

    /// A table of live processes, each `(badge, caps of its threads)`.
    fn table(processes: &[(u64, &[u64])]) -> ProcessTable
    {
        let mut table = ProcessTable::new();
        for &(badge, caps) in processes
        {
            let mut entry = entry_with_badge(badge);
            entry.thread_cap = badge + 1;
            for &cap in caps
            {
                entry.threads.reserve().unwrap();
                entry
                    .threads
                    .push(RegisteredThread::new(cap, 0, Origin::Own));
            }
            table.insert(entry).unwrap();
        }
        table
    }

    /// Lend the first `n` threads of `badge`.
    fn lend(table: &mut ProcessTable, badge: u64, n: usize)
    {
        let threads = &mut table.entry_mut(badge).unwrap().threads;
        for index in 0..n
        {
            threads.lend(index).unwrap();
        }
    }

    /// Sweep `badge` with every thread gone, and return what was dropped.
    fn all_exit(table: &mut ProcessTable, badge: u64) -> Vec<u64>
    {
        let mut dropped = Vec::new();
        table
            .entry_mut(badge)
            .unwrap()
            .threads
            .sweep(|_| false, |t| dropped.push(t.cap));
        dropped
    }

    // Defect caught: a process whose tree takes many calls keeps the retire
    // thread from another's thread for more than one of them.
    #[test]
    fn a_large_tree_delays_another_process_s_thread_by_one_turn()
    {
        let mut table = table(&[(0x20, &[1, 2]), (0x30, &[3]), (0x40, &[4])]);
        for (badge, n) in [(0x20, 2), (0x40, 1)]
        {
            lend(&mut table, badge, n);
            assert_eq!(all_exit(&mut table, badge), []);
        }
        assert_eq!(all_exit(&mut table, 0x30), [3]);
        // The first process's revokes never end; the other's ends at once.
        assert_eq!(table.next_retired(), Some((0x20, 2)));
        assert_eq!(table.next_retired(), Some((0x40, 4)));
        assert!(table.take_registered(0x40, 4).is_some());
        assert_eq!(table.next_retired(), Some((0x20, 2)));
        assert_eq!(table.next_retired(), Some((0x20, 2)));
        // One retired behind it gets its call next.
        table.insert(entry_with_badge(0x50)).unwrap();
        let threads = &mut table.entry_mut(0x50).unwrap().threads;
        threads.reserve().unwrap();
        threads.push(RegisteredThread::new(5, 0, Origin::Own));
        lend(&mut table, 0x50, 1);
        all_exit(&mut table, 0x50);
        assert_eq!(table.next_retired(), Some((0x50, 5)));
        assert_eq!(table.next_retired(), Some((0x20, 2)));
    }

    // Defect caught: after a revoke made with no lock held, a thread taken by
    // its place, or from a process that is gone or another under its badge.
    #[test]
    fn a_thread_is_found_again_by_its_process_and_its_handle()
    {
        let mut table = table(&[(0x20, &[1, 2, 3])]);
        lend(&mut table, 0x20, 2);
        table
            .entry_mut(0x20)
            .unwrap()
            .threads
            .sweep(|t| t.cap == 3, |_| {});
        let (badge, cap) = table.next_retired().unwrap();
        // The process registers another thread meanwhile, which moves its
        // retired ones.
        let threads = &mut table.entry_mut(0x20).unwrap().threads;
        threads.reserve().unwrap();
        threads.push(RegisteredThread::new(4, 0, Origin::Own));
        assert_eq!(table.take_registered(badge, cap).map(|t| t.cap), Some(cap));
        // Another took it first: a teardown, or a declaration.
        assert_eq!(table.take_registered(badge, cap), None);
        let (_, cap) = table.next_retired().unwrap();
        // The process ended, and its teardown took the registry; then another
        // process is made under its badge.
        let mut registry = core::mem::take(&mut table.entry_mut(0x20).unwrap().threads);
        assert_eq!(table.take_registered(0x20, cap), None);
        assert_eq!(table.take_registered(0x21, cap), None);
        assert_eq!(table.next_retired(), None);
        assert!(registry.take(cap).is_some());
        assert_eq!(registry.iter().map(|t| t.cap).collect::<Vec<_>>(), [3, 4]);
    }

    /// The declaration of `badge`, one request, with `trees` the calls each
    /// cap's revoke takes; `between` runs in each revoke. Returns the reply, and
    /// what was unbound and deleted in its order.
    fn request(
        table: &mut ProcessTable,
        badge: u64,
        trees: &mut [(u64, u32)],
        mut between: impl FnMut(&mut ProcessTable),
    ) -> (u64, Vec<(&'static str, u64)>)
    {
        let _ = table.declare_no_debug(badge);
        let log = RefCell::new(Vec::new());
        let table = RefCell::new(table);
        let reply = declare(
            |revoked| {
                table.borrow_mut().declare_step(
                    badge,
                    revoked,
                    |_, cap| log.borrow_mut().push(("unbind", cap)),
                    |cap| log.borrow_mut().push(("delete", cap)),
                )
            },
            |cap| {
                log.borrow_mut().push(("revoke", cap));
                between(&mut table.borrow_mut());
                let (_, left) = trees.iter_mut().find(|(c, _)| *c == cap).unwrap();
                *left = left.saturating_sub(1);
                *left == 0
            },
        );
        (reply, log.into_inner())
    }

    // Defect caught: a thread unbound while a debugger still holds a copy it
    // can bind it again with, one deleted above a copy, one never lent
    // revoked, or the main thread unbound before the last.
    #[test]
    fn a_declaration_revokes_then_unbinds_then_deletes()
    {
        let mut table = table(&[(0x20, &[1, 2, 3])]);
        lend(&mut table, 0x20, 1);
        let (reply, log) = request(&mut table, 0x20, &mut [(1, 2)], |_| {});
        assert_eq!(reply, procmgr_errors::SUCCESS);
        assert_eq!(
            log,
            [
                ("unbind", 2),
                ("delete", 2),
                ("unbind", 3),
                ("delete", 3),
                ("revoke", 1),
                ("revoke", 1),
                ("unbind", 1),
                ("delete", 1),
                ("unbind", 0x21),
            ]
        );
        assert!(table.find_by_badge(0x20).unwrap().threads.is_empty());
    }

    // Defect caught: a request that makes as many calls as the debugger chose,
    // one that answers success with copies left, or one that begins again.
    #[test]
    fn a_declaration_is_asked_again_until_no_copy_is_left()
    {
        let mut table = table(&[(0x20, &[1, 2])]);
        lend(&mut table, 0x20, 2);
        // The second is retired: the declaration ends it too.
        table
            .entry_mut(0x20)
            .unwrap()
            .threads
            .sweep(|t| t.cap == 1, |_| {});
        let mut trees = vec![(1, DECLARE_REVOKES), (2, DECLARE_REVOKES)];
        let mut calls = 0;
        let mut replies = Vec::new();
        loop
        {
            let (reply, log) = request(&mut table, 0x20, &mut trees, |_| calls += 1);
            assert!(log.iter().filter(|(what, _)| *what == "revoke").count() <= 16);
            replies.push(reply);
            if reply != procmgr_labels::DECLARE_MORE
            {
                break;
            }
            assert!(trees.iter().any(|(_, left)| *left != 0));
        }
        assert_eq!(
            replies,
            [procmgr_labels::DECLARE_MORE, procmgr_errors::SUCCESS]
        );
        assert_eq!((calls, trees), (2 * DECLARE_REVOKES, vec![(1, 0), (2, 0)]));
    }

    // Defect caught: a declaration that goes on, or answers success, when its
    // process ended between two of its holds, or when another took the thread.
    #[test]
    fn a_declaration_bears_what_happens_between_its_holds()
    {
        let mut ended = table(&[(0x20, &[1, 2])]);
        lend(&mut ended, 0x20, 2);
        let (reply, log) = request(&mut ended, 0x20, &mut [(2, 1)], |table| {
            table.entry_mut(0x20).unwrap().end = Some(crate::ends::End::destroyed());
        });
        assert_eq!(reply, procmgr_errors::INVALID_BADGE);
        assert_eq!(log, [("revoke", 2)]);
        // Its teardown finds both threads.
        assert_eq!(ended.entry(0x20).unwrap().threads.iter().count(), 2);

        // A second request of the process ends the same thread meanwhile.
        let mut shared = table(&[(0x20, &[1])]);
        lend(&mut shared, 0x20, 1);
        let (reply, log) = request(&mut shared, 0x20, &mut [(1, 1)], |table| {
            assert!(table.take_registered(0x20, 1).is_some());
        });
        assert_eq!(reply, procmgr_errors::SUCCESS);
        assert_eq!(log, [("revoke", 1), ("unbind", 0x21)]);
    }
}
