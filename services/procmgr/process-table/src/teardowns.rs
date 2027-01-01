// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/teardowns.rs

//! The way of a process from its end to the last step of its teardown, and
//! whose turn each step is (services/procmgr/README.md § Process Ends).
//!
//! A process ends in two marks, each made in one hold of procmgr's table lock:
//! a destroy marks its subtree doomed ([`ProcessTable::doom_subtree`]), and an
//! exit, a fault or an `EXIT_AS` gives the process its end
//! ([`ProcessTable::end_process`]). A marked process is then stopped for good
//! (`crate::holds::HoldEvent::Ends`), and torn down after that, in the turns
//! this module picks:
//!
//! * [`ProcessTable::next_stop`] is the next process to stop. A stop takes as
//!   long as one kernel hold, and is queued behind no teardown.
//! * [`ProcessTable::next_teardown`] takes the next stopped process out of the
//!   table, for a teardown whose length its process chose. A process waits for
//!   the teardowns of all below it, so its end is posted once its whole
//!   subtree is reclaimed.
//!
//! Both serve the process trees (`crate::jobs::TreePlace::id`) in turn, and one
//! tree's processes in the order of their marks. The tree served next is the
//! one that has waited longest, since it began to wait or since it was last
//! served, whichever is later ([`ProcessEntry::queued`]). A served tree so goes
//! behind every tree that waits then, and no tree waits for more than one turn
//! of each other tree. A client makes any number of processes and no tree, so
//! what it ends delays another tree by one step for each of that tree's. At
//! most one teardown of a tree runs at a time, and at most [`SESSION_PLACES`]
//! of the [`TEARDOWN_THREADS`] that may run are of session trees, so the
//! teardown of a process outside every session waits for no session's.
//!
//! The entries of the table are the queue, so marking allocates nothing.
//!
//! memmgr gives a process's memory back over as many calls as its client made
//! that take. [`Turn`] is how long a teardown thread makes them before it
//! yields to the fair class.

use alloc::vec::Vec;

use ipc::sched_policy::RELEASE_PRIORITY;

use crate::client_waits::WAITS_MAX;
use crate::dma_holds::HeldReclaim;
use crate::ends::End;
use crate::jobs::TreeAttrs;
use crate::observers::Observer;
use crate::{ProcessEntry, ProcessTable};

/// The teardowns that may run at once, one per thread procmgr runs them on.
pub const TEARDOWN_THREADS: usize = 3;

/// The teardowns of session trees that may run at once: one place of
/// [`TEARDOWN_THREADS`] is kept for the processes outside every session.
pub const SESSION_PLACES: usize = TEARDOWN_THREADS - 1;

/// How long a teardown thread goes on with its calls to memmgr before it yields
/// in the fair class: the slice the scheduler gives a thread of
/// [`RELEASE_PRIORITY`], the level it yields at, which is that level in timer
/// ticks (`quantum_ticks`, core/kernel/src/sched/mod.rs) of 1 ms. Beside a
/// fair thread the teardown so has the share of one of that level. The kernel
/// exports neither number: were one changed there, only that share would change.
pub const TEARDOWN_TURN_NS: u64 = RELEASE_PRIORITY as u64 * 1_000_000;

/// A teardown thread's turn: when it last yielded in the fair class, or started.
/// Only a yield puts it behind every fair thread that is ready, so nothing else
/// begins a turn: after a wait for a teardown the thread may run again before any
/// of them, and a client that ends one process after another would else keep
/// them waiting. A thread that waited for longer than a turn yields before the
/// second call it makes.
#[derive(Clone, Copy, Debug)]
pub struct Turn
{
    begun_ns: u64,
}

impl Turn
{
    /// A turn that begins at `now_ns`.
    #[must_use]
    pub const fn begun(now_ns: u64) -> Self
    {
        Self { begun_ns: now_ns }
    }

    /// Whether the turn has lasted [`TEARDOWN_TURN_NS`] at `now_ns`. All the
    /// time since it began counts: the thread's own, memmgr's for its calls, and
    /// that of any thread that ran while it waited.
    #[must_use]
    pub const fn is_over(self, now_ns: u64) -> bool
    {
        now_ns.saturating_sub(self.begun_ns) >= TEARDOWN_TURN_NS
    }
}

/// The creates that may be refused at once after their child's insert, one per
/// request worker (`WAITS_MAX` + 1, which procmgr's worker count is checked
/// against).
const REFUSALS_MAX: usize = WAITS_MAX + 1;

/// Whose teardown one is: of a session's process, or of one outside every
/// session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Class
{
    #[default]
    Outside,
    Session,
}

impl Class
{
    const fn of(attrs: TreeAttrs) -> Self
    {
        if attrs.session
        {
            Self::Session
        }
        else
        {
            Self::Outside
        }
    }

    const fn other(self) -> Self
    {
        match self
        {
            Self::Outside => Self::Session,
            Self::Session => Self::Outside,
        }
    }
}

/// A running teardown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Place
{
    badge: u64,
    tree: u64,
    /// The process whose teardown waits for this one; `0` for none.
    parent: u64,
    /// The job the process leaves at the teardown's end; `0` for none, and for
    /// a reclaim, whose process left it before.
    job: u64,
    class: Class,
}

/// The teardown of a refused create's child, on the create's worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Refused
{
    badge: u64,
    /// The job the child leaves at the teardown's end; `0` for none.
    job: u64,
}

/// The teardowns that run and whose turn the next ones are
/// ([`ProcessTable::next_stop`], [`ProcessTable::next_teardown`]).
#[derive(Debug, Default)]
pub struct Endings
{
    /// The number of the last event that orders what waits: a hold that marked
    /// processes, a stop, a released reclaim, or a tree's turn.
    turn: u64,
    /// The class of the last teardown taken, so the two alternate while both
    /// wait.
    last: Class,
    running: [Option<Place>; TEARDOWN_THREADS],
    refused: [Option<Refused>; REFUSALS_MAX],
}

impl Endings
{
    /// No teardown running.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            turn: 0,
            last: Class::Outside,
            running: [None; TEARDOWN_THREADS],
            refused: [None; REFUSALS_MAX],
        }
    }

    /// Count one more event that orders what waits; returns its number.
    fn next_turn(&mut self) -> u64
    {
        self.turn = self.turn.saturating_add(1);
        self.turn
    }

    /// Whether the teardown of a process of badge `badge` runs.
    fn holds(&self, badge: u64) -> bool
    {
        self.running.iter().flatten().any(|p| p.badge == badge)
            || self.refused.iter().flatten().any(|r| r.badge == badge)
    }
}

/// What a teardown thread has to do next ([`ProcessTable::next_teardown`]).
#[expect(
    clippy::large_enum_variant,
    reason = "one value lives on a teardown thread's stack; a boxed entry would allocate on the \
              teardown path, which must free memory when none is left"
)]
pub enum Teardown
{
    /// Tear the process of the entry down.
    Process(ProcessEntry),
    /// Send the `PROCESS_DIED` of a released hold (`RELEASE_HOLD`).
    Reclaim(HeldReclaim),
}

/// A teardown that may begin.
struct Ready
{
    /// Since when it waits ([`ProcessEntry::queued`]).
    queued: u64,
    tree: u64,
    class: Class,
    /// Its order in its tree: a reclaim first, then by mark, then by badge.
    order: (bool, u64, u64),
}

/// The tree whose turn it is of those that wait, `trees`, each with since when
/// it waits (in any order, a tree any number of times): the one that has waited
/// longest, the lowest id of several that began at once; `None` when none
/// waits.
fn longest_waiting(trees: impl IntoIterator<Item = (u64, u64)>) -> Option<u64>
{
    trees.into_iter().min().map(|(_, tree)| tree)
}

impl ProcessTable
{
    /// The turn of the processes one hold of the table lock marks.
    pub(crate) fn begin_marks(&mut self) -> u64
    {
        self.endings.next_turn()
    }

    /// Whether a teardown of a process of badge `badge` runs, or its reclaim
    /// is held.
    pub(crate) fn torn_down(&self, badge: u64) -> bool
    {
        self.endings.holds(badge) || self.holds.holds(badge)
    }

    /// The running teardowns whose process has the parent `parent` get the
    /// parent `heir` ([`Self::end_process`]).
    pub(crate) fn re_parent_running(&mut self, parent: u64, heir: u64)
    {
        for place in self.endings.running.iter_mut().flatten()
        {
            if place.parent == parent
            {
                place.parent = heir;
            }
        }
    }

    /// The badge of the next process to stop for good: of the marked ones not
    /// stopped yet, the first marked of the tree whose turn it is, which is
    /// counted as served; `None` when none waits. An entry whose create is
    /// unanswered is left to that create ([`Self::answer_create`]): it never
    /// ran.
    pub fn next_stop(&mut self) -> Option<u64>
    {
        let waiting = |e: &&ProcessEntry| e.is_marked() && !e.holds.over() && !e.unanswered;
        let tree = longest_waiting(
            self.entries
                .iter()
                .filter(waiting)
                .map(|e| (e.queued, e.tree.id)),
        )?;
        let badge = self
            .entries
            .iter()
            .filter(waiting)
            .filter(|e| e.tree.id == tree)
            .min_by_key(|e| (e.turn, e.badge))
            .map(|e| e.badge);
        self.serve(tree, |e| e.is_marked() && !e.holds.over());
        badge
    }

    /// Count the tree `tree` as served now: what `waits` picks of it waits
    /// from here on.
    fn serve(&mut self, tree: u64, waits: impl Fn(&ProcessEntry) -> bool)
    {
        let turn = self.endings.next_turn();
        for entry in self
            .entries
            .iter_mut()
            .filter(|e| e.tree.id == tree && waits(e))
        {
            entry.queued = turn;
        }
    }

    /// Settle the stop of the process `badge`, which was just stopped for
    /// good: a process that had no end yet gets one, `ended`, the reason it
    /// ended with before the stop, or the end the request that marked it noted,
    /// or a destroy's ([`End::of`]). It waits for its teardown from here on.
    /// Returns the entry; `None` when the table holds none, or one no stop is
    /// due for.
    pub fn settle_stop(&mut self, badge: u64, ended: Option<u64>) -> Option<&mut ProcessEntry>
    {
        let turn = self.endings.next_turn();
        let entry = self
            .entry_mut(badge)
            .filter(|e| e.is_marked() && e.holds.over())?;
        entry.queued = turn;
        if entry.end.is_none()
        {
            entry.end = Some(End::of(ended, entry.end_note));
        }
        Some(entry)
    }

    /// Take the next teardown, counted as running until [`Self::end_teardown`];
    /// `None` when none may begin. Of the processes stopped for good, and the
    /// reclaims their creators released, it is the first marked of the tree
    /// whose turn it is, with these left out until they may: a process below
    /// which another is not torn down yet, one of a tree one of whose
    /// teardowns runs, and one of a session while [`SESSION_PLACES`] of
    /// sessions run.
    ///
    /// A taken process leaves nothing below it but the children whose create
    /// is unanswered and the creates in progress, all doomed, whose parent is
    /// then its own.
    pub fn next_teardown(&mut self) -> Option<Teardown>
    {
        let free = self.endings.running.iter().position(Option::is_none)?;
        let next = self.pick_teardown()?;
        let (process, _, badge) = next.order;
        let mut place = Place {
            badge,
            tree: next.tree,
            parent: 0,
            job: 0,
            class: next.class,
        };
        let taken = if process
        {
            let entry = self.take_stopped(badge)?;
            place.parent = entry.parent;
            place.job = entry.tree.job;
            Teardown::Process(entry)
        }
        else
        {
            Teardown::Reclaim(self.holds.take(badge)?)
        };
        self.endings.last = next.class;
        self.serve(next.tree, |e| e.holds.over());
        self.holds.serve(next.tree, self.endings.turn);
        if let Some(slot) = self.endings.running.get_mut(free)
        {
            *slot = Some(place);
        }
        Some(taken)
    }

    /// Whose turn the next teardown is, of those that may begin. The two
    /// classes are picked from apart, so a session tree kept off for want of a
    /// place keeps its turn.
    fn pick_teardown(&mut self) -> Option<Ready>
    {
        self.mark_parents();
        let first = self.endings.last.other();
        [first, first.other()].into_iter().find_map(|class| {
            let running = self.endings.running.iter().flatten();
            if class == Class::Session
                && running.filter(|p| p.class == class).count() >= SESSION_PLACES
            {
                return None;
            }
            let tree = longest_waiting(self.ready(class).map(|r| (r.queued, r.tree)))?;
            self.ready(class)
                .filter(|r| r.tree == tree)
                .min_by_key(|r| r.order)
        })
    }

    /// The teardowns of the class `class` that may begin, those of trees none
    /// of whose teardowns runs, after [`Self::mark_parents`].
    fn ready(&self, class: Class) -> impl Iterator<Item = Ready>
    {
        let processes = self
            .entries
            .iter()
            .zip(&self.walked)
            .filter(|(e, has_below)| {
                e.end.is_some() && e.holds.over() && !e.unanswered && !**has_below
            })
            .map(|(e, _)| Ready {
                queued: e.queued,
                tree: e.tree.id,
                class: Class::of(e.tree.attrs),
                order: (true, e.turn, e.badge),
            });
        let reclaims = self.holds.ready().map(|r| Ready {
            queued: r.queued,
            tree: r.tree,
            class: Class::of(r.attrs),
            order: (false, 0, r.badge),
        });
        processes.chain(reclaims).filter(move |r| {
            let mut running = self.endings.running.iter().flatten();
            r.class == class && !running.any(|p| p.tree == r.tree)
        })
    }

    /// Mark in `walked` each entry another process waits below: one marked,
    /// whose create was answered, or one whose teardown runs. Only a marked
    /// entry has a marked parent that is to be torn down, since an end that
    /// does not doom its children re-parents them.
    fn mark_parents(&mut self)
    {
        self.walked.clear();
        // Within the room each insert reserved.
        self.walked.resize(self.entries.len(), false);
        let below = self
            .entries
            .iter()
            .filter(|e| e.is_marked() && !e.unanswered)
            .map(|e| e.parent)
            .chain(self.endings.running.iter().flatten().map(|p| p.parent));
        for parent in below
        {
            if let Ok(idx) = self.entries.binary_search_by_key(&parent, |e| e.badge)
                && let Some(has_below) = self.walked.get_mut(idx)
            {
                *has_below = true;
            }
        }
    }

    /// Take the entry `badge` out of the table; what still names it as its
    /// parent takes its parent, and a job root's jobs lose their root.
    fn take_stopped(&mut self, badge: u64) -> Option<ProcessEntry>
    {
        let idx = self.search(badge).ok()?;
        let entry = self.entries.remove(idx);
        for child in self.entries.iter_mut().filter(|e| e.parent == badge)
        {
            child.parent = entry.parent;
        }
        for pending in self.pending.iter_mut().filter(|p| p.creator == badge)
        {
            pending.creator = entry.parent;
        }
        if entry.tree.job_root
        {
            self.unroot_jobs(badge);
        }
        Some(entry)
    }

    /// End the running teardown of the process `badge`: its parent's may
    /// begin, and its held reclaim, if one is held, once it is released. The
    /// process leaves its job only here, its own end posted: the observers of
    /// a job it was the last member of are returned, for the post of the
    /// job's end (`crate::jobs`).
    pub fn end_teardown(&mut self, badge: u64) -> Vec<Observer>
    {
        let mut job = 0;
        for place in &mut self.endings.running
        {
            if let Some(ended) = place.take_if(|p| p.badge == badge)
            {
                job = ended.job;
            }
        }
        self.holds.settle(badge);
        self.leave_job(job)
    }

    /// Take the entry `badge` of a child whose create procmgr refuses after it
    /// was inserted (a reply it cannot deliver, a hold it cannot arm). The
    /// create's worker tears it down, and ends that with
    /// [`Self::end_refused`]. `delete_relay` is called with the entry's
    /// death relay, which is then zero: the creator was told the create failed,
    /// so no end of the child is posted to it. The child never ran, so it
    /// has no child of its own. Returns `None` when no entry holds `badge`;
    /// the caller waits first for an event of its holds in flight.
    pub fn take_refused(
        &mut self,
        badge: u64,
        delete_relay: impl FnOnce(u64),
    ) -> Option<ProcessEntry>
    {
        let mut entry = self.take_stopped(badge)?;
        if entry.relay != 0
        {
            delete_relay(core::mem::take(&mut entry.relay));
        }
        if let Some(slot) = self.endings.refused.iter_mut().find(|slot| slot.is_none())
        {
            *slot = Some(Refused {
                badge,
                job: entry.tree.job,
            });
        }
        Some(entry)
    }

    /// End the teardown of the refused child `badge`
    /// ([`Self::take_refused`]), which leaves its job as
    /// [`Self::end_teardown`] says.
    pub fn end_refused(&mut self, badge: u64) -> Vec<Observer>
    {
        let mut job = 0;
        for slot in &mut self.endings.refused
        {
            if let Some(ended) = slot.take_if(|r| r.badge == badge)
            {
                job = ended.job;
            }
        }
        self.leave_job(job)
    }

    /// Release the memory held back for the ended child `badge`
    /// (`RELEASE_HOLD`): mark its held reclaim, or, before a teardown thread
    /// took the child, disarm it, so its teardown reclaims its memory as any
    /// other's. Returns `false` for a child no hold was armed for, one not
    /// stopped for good, which may still start its device again, one that
    /// never ran, whose teardown holds nothing back, and one released before.
    pub fn release_hold(&mut self, badge: u64) -> bool
    {
        let turn = self.endings.next_turn();
        if self.holds.release(badge, turn)
        {
            return true;
        }
        let Some(entry) = self
            .entry_mut(badge)
            .filter(|e| e.end.is_some() && e.holds.over() && e.started && e.dma_hold)
        else
        {
            return false;
        };
        entry.dma_hold = false;
        self.holds.disarm();
        true
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::jobs::TreePlace;
    use crate::tests::{entry_with_badge, exited, stop};
    use crate::{CreateAnswer, CreateOn};

    /// Insert `badge`, a child of `parent`, in the session tree `tree`, or
    /// for `0` outside every session.
    fn add(table: &mut ProcessTable, badge: u64, parent: u64, tree: u64)
    {
        assert_eq!(table.insert(entry_with_badge(badge)), Ok(()));
        let entry = table.entry_mut(badge).expect("inserted");
        entry.parent = parent;
        entry.tree = TreePlace::default();
        entry.tree.id = tree;
        entry.tree.attrs.session = tree != 0;
    }

    /// Take the next teardown, a process's; returns its badge.
    fn take(table: &mut ProcessTable) -> Option<u64>
    {
        table.next_teardown().map(|next| match next
        {
            Teardown::Process(entry) => entry.badge,
            Teardown::Reclaim(_) => panic!("no reclaim is held"),
        })
    }

    #[test]
    fn a_turn_ends_after_the_slice_of_the_release_level()
    {
        assert_eq!(TEARDOWN_TURN_NS, 20_000_000);
        let turn = Turn::begun(5);
        assert!(!turn.is_over(5));
        assert!(!turn.is_over(4 + TEARDOWN_TURN_NS));
        assert!(turn.is_over(5 + TEARDOWN_TURN_NS));
        assert!(turn.is_over(u64::MAX));
        assert!(!turn.is_over(0), "a clock read out of order ends no turn");
    }

    fn stop_all(table: &mut ProcessTable) -> Vec<u64>
    {
        let mut stopped = Vec::new();
        while let Some(badge) = table.next_stop()
        {
            stop(table, badge);
            stopped.push(badge);
        }
        stopped
    }

    /// The tree the next stop and the next teardown serve, made and, for a
    /// teardown, ended.
    fn serve_stop(table: &mut ProcessTable) -> u64
    {
        let badge = table.next_stop().expect("one waits");
        let tree = table.entry(badge).expect("an entry").tree.id;
        stop(table, badge);
        tree
    }

    fn serve_teardown(table: &mut ProcessTable) -> u64
    {
        let Some(Teardown::Process(entry)) = table.next_teardown()
        else
        {
            panic!("one waits");
        };
        let _ = table.end_teardown(entry.badge);
        entry.tree.id
    }

    // Defect caught: a tree served twice while another waits, which began to
    // wait at any step of the others' turns and has an id below, between or
    // above theirs; or trees made after it, or processes marked after it,
    // served before it for as long as they come.
    #[test]
    fn a_waiting_tree_waits_for_one_turn_of_each_other_tree()
    {
        const TREES: [u64; 4] = [2, 4, 5, 8];
        for teardowns in [false, true]
        {
            let serve = if teardowns
            {
                serve_teardown
            }
            else
            {
                serve_stop
            };
            for (arrival, tree) in (0..12).flat_map(|step| [(step, 1), (step, 6), (step, 9)])
            {
                let mut table = ProcessTable::new();
                let mark = |table: &mut ProcessTable, badge: u64, tree: u64| {
                    add(table, badge, 0, tree);
                    assert!(table.doom_subtree(badge));
                    if teardowns
                    {
                        stop(table, badge);
                    }
                };
                for (n, other) in (0..8).flat_map(|n| TREES.map(|other| (n, other)))
                {
                    mark(&mut table, other * 0x100 + n, other);
                }
                for _ in 0..arrival
                {
                    let _ = serve(&mut table);
                }
                mark(&mut table, tree * 0x100, tree);
                let mut served = Vec::new();
                loop
                {
                    let step = served.len() as u64;
                    mark(&mut table, (20 + step) * 0x100, 20 + step);
                    mark(&mut table, 0x280 + step, 2);
                    let next = serve(&mut table);
                    if next == tree
                    {
                        break;
                    }
                    assert!(
                        TREES.contains(&next) && !served.contains(&next),
                        "{tree} at {arrival}: {next} after {served:?}"
                    );
                    served.push(next);
                }
            }
        }
        assert_eq!(ProcessTable::new().next_stop(), None);
    }

    // Defect caught: a tree whose processes stop, or whose reclaim is
    // released, after its last turn keeping the place an earlier wait gave
    // it, so it is served again before a tree that waited meanwhile.
    #[test]
    fn a_tree_that_waits_again_goes_behind_the_trees_that_wait()
    {
        let mut table = ProcessTable::new();
        for (badge, tree) in [(0x100, 1), (0x101, 1), (0x102, 1), (0x200, 2)]
        {
            add(&mut table, badge, 0, tree);
        }
        table.entry_mut(0x100).unwrap().started = true;
        assert_eq!(table.arm_dma_hold(0x100), Ok(()));
        for badge in [0x100, 0x101, 0x102, 0x200]
        {
            assert!(table.doom_subtree(badge));
        }
        stop(&mut table, 0x100);
        let Some(Teardown::Process(held)) = table.next_teardown()
        else
        {
            panic!("0x100's teardown may begin");
        };
        assert!(table.holds_mut().park(&held));
        // Tree 2 begins to wait, then a process of tree 1, marked before it.
        stop(&mut table, 0x200);
        stop(&mut table, 0x101);
        let _ = table.end_teardown(0x100);
        assert!(table.release_hold(0x100));
        assert_eq!(serve_teardown(&mut table), 2);
        assert!(matches!(
            table.next_teardown(),
            Some(Teardown::Reclaim(r)) if r.badge == 0x100
        ));
    }

    // Defect caught: the stop of a process that waits for a teardown, its
    // own tree's or another's, so a destroy of a job of many members beside
    // long teardowns leaves members running for as long as those take; or a
    // tree's stops made before another tree's one.
    #[test]
    fn no_stop_waits_for_a_teardown_and_trees_are_stopped_in_turn()
    {
        const MEMBERS: u64 = 40;
        let mut table = ProcessTable::new();
        // Two hostile trees fill every place a session tree may take.
        for tree in [1, 2]
        {
            for n in 0..4
            {
                add(&mut table, tree * 0x100 + n, 0, tree);
                assert!(table.doom_subtree(tree * 0x100 + n));
            }
        }
        assert_eq!(stop_all(&mut table).len(), 8);
        assert_eq!(
            [take(&mut table), take(&mut table)],
            [Some(0x100), Some(0x200)]
        );
        assert_eq!(take(&mut table), None);
        // A third tree's job is destroyed, then the first two mark more.
        for n in 0..MEMBERS
        {
            add(&mut table, 0x300 + n, 0, 3);
            table.entry_mut(0x300 + n).unwrap().tree.job = 9;
        }
        assert!(table.doom_job(9, |_| false).found);
        for (badge, tree) in [(0x110, 1), (0x111, 1), (0x210, 2)]
        {
            add(&mut table, badge, 0, tree);
            assert!(table.doom_subtree(badge));
        }
        // With both teardowns still running, every member stops, and each
        // other tree has one stop between two of the job's.
        let stopped = stop_all(&mut table);
        assert_eq!(stopped.len(), 43);
        assert_eq!(stopped[..6], [0x300, 0x110, 0x210, 0x301, 0x111, 0x302]);
        assert!(stopped[6..].iter().all(|badge| badge >> 8 == 3));
        assert_eq!(take(&mut table), None);
    }

    // Defect caught: a process's end posted, with its relay, before its
    // subtree is reclaimed, a child's teardown still running among it; or a
    // process kept waiting for a child whose create is unanswered, which only
    // that create refuses.
    #[test]
    fn a_process_is_torn_down_after_all_below_it()
    {
        let mut table = ProcessTable::new();
        add(&mut table, 0x10, 0, 1);
        add(&mut table, 0x20, 0x10, 1);
        // 0x30, a tree of its own below 0x20.
        add(&mut table, 0x30, 0x20, 2);
        add(&mut table, 0x40, 0x10, 1);
        table.entry_mut(0x40).unwrap().unanswered = true;
        assert_eq!(table.reserve_badge(0x50, 0x10, CreateOn::Other), Ok(()));
        assert!(table.doom_subtree(0x10));
        assert_eq!(stop_all(&mut table), [0x10, 0x30, 0x20]);
        assert_eq!(take(&mut table), Some(0x30));
        assert_eq!(take(&mut table), None, "0x30's teardown runs");
        table.end_teardown(0x30);
        assert_eq!(take(&mut table), Some(0x20));
        assert_eq!(take(&mut table), None);
        table.end_teardown(0x20);
        assert_eq!(take(&mut table), Some(0x10));
        assert_eq!(
            table.entry(0x40).map(|e| (e.parent, e.doomed)),
            Some((0, true))
        );
        assert_eq!(table.answer_create(0x40, || true), CreateAnswer::Refused);
        assert!(table.take_refused(0x40, |_| ()).is_some());
        assert!(table.insert(entry_with_badge(0x50)).is_err());
    }

    // Defect caught: an ancestor whose end is posted while the teardown of a
    // process its ended child left it runs.
    #[test]
    fn a_running_teardown_passes_to_its_parents_heir()
    {
        let mut table = ProcessTable::new();
        add(&mut table, 0x10, 0, 1);
        add(&mut table, 0x20, 0x10, 2);
        add(&mut table, 0x30, 0x20, 3);
        assert!(table.end_process(0x30, exited(0), |_| {}));
        assert_eq!(stop_all(&mut table), [0x30]);
        assert_eq!(take(&mut table), Some(0x30));
        assert!(table.end_process(0x20, exited(0), |_| {}));
        assert!(table.doom_subtree(0x10));
        stop_all(&mut table);
        // 0x20 has left what was below it to 0x10.
        assert_eq!(take(&mut table), Some(0x20));
        table.end_teardown(0x20);
        assert_eq!(take(&mut table), None);
        table.end_teardown(0x30);
        assert_eq!(take(&mut table), Some(0x10));
    }

    // Defect caught: one tree, or two sessions' trees, in every place, so a
    // service's teardown, which its restart waits for, waits for a client's;
    // a tree of either kind kept off by the other's; or the processes of one
    // tree taken out of the order of their marks.
    #[test]
    fn a_tree_has_one_place_and_one_place_is_no_sessions()
    {
        let mut table = ProcessTable::new();
        for tree in 1..=3
        {
            for n in 0..3
            {
                add(&mut table, tree * 0x100 + n, 0, tree);
            }
        }
        // The highest badge of tree 1 is marked first.
        assert!(table.doom_subtree(0x102));
        for badge in [0x100, 0x101, 0x200, 0x201, 0x202, 0x300]
        {
            assert!(table.doom_subtree(badge));
        }
        stop_all(&mut table);
        assert_eq!(take(&mut table), Some(0x102));
        assert_eq!(take(&mut table), Some(0x200));
        assert_eq!(take(&mut table), None, "the last place is no session's");
        for badge in [0x10, 0x11]
        {
            add(&mut table, badge, 0, 0);
            assert!(table.end_process(badge, exited(0), |_| {}));
        }
        stop_all(&mut table);
        assert_eq!(take(&mut table), Some(0x10));
        assert_eq!(take(&mut table), None, "no place is left");
        // The third session tree has the next place a session leaves, and a
        // service the one a service leaves.
        table.end_teardown(0x102);
        assert_eq!(take(&mut table), Some(0x300));
        table.end_teardown(0x10);
        assert_eq!(take(&mut table), Some(0x11));
        table.end_teardown(0x300);
        assert_eq!(take(&mut table), Some(0x100));
        // Services in every place leave a session the one that comes free.
        table.end_teardown(0x100);
        table.end_teardown(0x200);
        for (badge, tree) in [(0x12, 7), (0x13, 8), (0x14, 9)]
        {
            add(&mut table, badge, 0, tree);
            table.entry_mut(badge).unwrap().tree.attrs.session = false;
            assert!(table.end_process(badge, exited(0), |_| {}));
        }
        stop_all(&mut table);
        assert_eq!(take(&mut table), Some(0x12));
        assert_eq!(take(&mut table), Some(0x201), "tree 1 was served since");
        table.end_teardown(0x11);
        assert_eq!(take(&mut table), Some(0x13));
        table.end_teardown(0x12);
        assert_eq!(take(&mut table), Some(0x101));
    }

    // Defect caught: a destroy's end posted over the one the process reached
    // before its stop, or over the one its request noted; a process torn down
    // before it is stopped, or a live one stopped.
    #[test]
    fn a_stop_settles_the_end_the_process_reached_first()
    {
        let mut table = ProcessTable::new();
        for badge in [0x10, 0x11, 0x12, 0x13]
        {
            add(&mut table, badge, 0, 1);
        }
        assert!(table.settle_stop(0x10, None).is_none());
        for badge in [0x10, 0x11, 0x12]
        {
            assert!(table.doom_subtree(badge));
        }
        assert!(table.settle_stop(0x10, None).is_none());
        assert_eq!(take(&mut table), None);
        table.entry_mut(0x11).unwrap().end_note = Some(End::interrupted(7));
        table.entry_mut(0x12).unwrap().end_note = Some(End::interrupted(7));
        stop_all(&mut table);
        // An exit it reached is read after the stop.
        table.entry_mut(0x12).unwrap().end = None;
        assert!(table.settle_stop(0x12, Some(3)).is_some());
        // An end reaped after the mark changes nothing.
        assert!(!table.end_process(0x10, exited(5), |_| {}));
        let end = |badge| table.entry(badge).and_then(|e| e.end);
        assert_eq!(end(0x10), Some(End::destroyed()));
        assert_eq!(end(0x11), Some(End::interrupted(7)));
        assert_eq!(end(0x12), Some(End::exited(3)));
        assert!(table.find_by_badge(0x10).is_none());
        assert!(table.find_by_badge(0x13).is_some());
    }

    // Defect caught: a `RELEASE_HOLD` of a child whose device may still be
    // driven, or of one that is not a held child, accepted; one accepted
    // before the teardown whose memory then stays held; or a reclaim that
    // waits behind its tree's teardowns.
    #[test]
    fn a_hold_is_released_once_its_child_is_stopped()
    {
        let mut table = ProcessTable::new();
        for badge in [0x10, 0x11, 0x12, 0x13]
        {
            add(&mut table, badge, 0, 1);
            table.entry_mut(badge).unwrap().started = badge != 0x12;
            if badge != 0x13
            {
                assert_eq!(table.arm_dma_hold(badge), Ok(()));
            }
        }
        assert!(!table.release_hold(0x10), "it runs");
        for badge in [0x10, 0x11, 0x12, 0x13]
        {
            assert!(table.doom_subtree(badge));
            assert!(!table.release_hold(badge), "it may still run");
        }
        stop_all(&mut table);
        assert!(!table.release_hold(0x12), "it never ran");
        assert!(!table.release_hold(0x13), "it was not armed");
        // Released before its teardown, a child's reclaim is an ordinary one.
        assert!(table.release_hold(0x10));
        assert!(!table.release_hold(0x10));
        let Some(Teardown::Process(first)) = table.next_teardown()
        else
        {
            panic!("0x10's teardown may begin");
        };
        assert_eq!(first.badge, 0x10);
        assert!(!table.holds_mut().park(&first));
        table.end_teardown(0x10);
        // Released during its teardown, once that has ended.
        let Some(Teardown::Process(second)) = table.next_teardown()
        else
        {
            panic!("0x11's teardown may begin");
        };
        assert!(table.holds_mut().park(&second));
        assert!(table.release_hold(0x11));
        assert!(!table.release_hold(0x11));
        table.end_teardown(0x11);
        assert!(matches!(
            table.next_teardown(),
            Some(Teardown::Reclaim(r)) if r.badge == 0x11
        ));
        assert_eq!(take(&mut table), None, "the tree has its place");
        table.end_teardown(0x11);
        assert_eq!(take(&mut table), Some(0x12));
    }
}
