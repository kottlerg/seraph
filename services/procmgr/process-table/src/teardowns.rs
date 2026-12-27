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
//!   long as one kernel hold, and no teardown is in its way.
//! * [`ProcessTable::next_teardown`] takes the next stopped process out of the
//!   table, for a teardown whose length its process chose. A process waits for
//!   the teardowns of all below it, so its end is posted once its whole
//!   subtree is reclaimed.
//!
//! Both serve the process trees (`crate::jobs::TreePlace::id`) in turn
//! ([`Turns`]), and one tree's processes in the order of their marks. A client
//! makes any number of processes and no tree, so what it ends delays another
//! tree by one step for each of that tree's. At most one teardown of a tree
//! runs at a time, and at most [`SESSION_PLACES`] of the [`TEARDOWN_THREADS`]
//! that may run are of session trees, so the teardown of a process outside
//! every session waits for no session's.
//!
//! The entries of the table are the queue, so marking allocates nothing.

use crate::client_waits::WAITS_MAX;
use crate::dma_holds::HeldReclaim;
use crate::ends::End;
use crate::jobs::TreeAttrs;
use crate::{ProcessEntry, ProcessTable};

/// The teardowns that may run at once, one per thread procmgr runs them on.
pub const TEARDOWN_THREADS: usize = 3;

/// The teardowns of session trees that may run at once: one place of
/// [`TEARDOWN_THREADS`] is kept for the processes outside every session.
pub const SESSION_PLACES: usize = TEARDOWN_THREADS - 1;

/// The creates that may be refused at once after their child's insert, one per
/// request worker (`WAITS_MAX` + 1, which procmgr's worker count is checked
/// against).
const REFUSALS_MAX: usize = WAITS_MAX + 1;

/// Turns among process trees, served in passes: each pass serves the trees
/// that wait, in the order of their ids, up to the highest id that waited when
/// it began. Tree ids only grow, so a tree made since comes in the next pass,
/// and no tree waits for more than one turn of each other tree.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Turns
{
    /// The id of the last tree served.
    last: u64,
    /// The highest id this pass serves.
    pass_end: u64,
}

impl Turns
{
    /// No tree served yet.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            last: 0,
            pass_end: 0,
        }
    }

    /// The tree whose turn it is of those that wait, `trees` (in any order, a
    /// tree any number of times), counted as served; `None` when none waits.
    pub fn next(&mut self, trees: impl IntoIterator<Item = u64>) -> Option<u64>
    {
        let mut in_pass: Option<u64> = None;
        let mut bounds: Option<(u64, u64)> = None;
        for tree in trees
        {
            if tree > self.last && tree <= self.pass_end
            {
                in_pass = Some(in_pass.map_or(tree, |least| least.min(tree)));
            }
            bounds =
                Some(bounds.map_or((tree, tree), |(low, high)| (low.min(tree), high.max(tree))));
        }
        let (low, high) = bounds?;
        let tree = in_pass.unwrap_or_else(|| {
            self.pass_end = high;
            low
        });
        self.last = tree;
        Some(tree)
    }
}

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
    class: Class,
}

/// The teardowns that run and whose turn the next ones are
/// ([`ProcessTable::next_stop`], [`ProcessTable::next_teardown`]).
#[derive(Debug, Default)]
pub struct Endings
{
    /// The mark order: the number of the last hold that marked a process.
    turn: u64,
    stops: Turns,
    /// The turns of the teardowns outside every session, and in one: apart,
    /// so a session tree kept off for want of a place keeps its turn.
    outside: Turns,
    sessions: Turns,
    /// The class of the last teardown taken, so the two alternate while both
    /// wait.
    last: Class,
    running: [Option<Place>; TEARDOWN_THREADS],
    /// The badges of the children of refused creates whose teardown runs on
    /// the create's worker; `0` for a free slot.
    refused: [u64; REFUSALS_MAX],
}

impl Endings
{
    /// No teardown running.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            turn: 0,
            stops: Turns::new(),
            outside: Turns::new(),
            sessions: Turns::new(),
            last: Class::Outside,
            running: [None; TEARDOWN_THREADS],
            refused: [0; REFUSALS_MAX],
        }
    }

    fn turns(&mut self, class: Class) -> &mut Turns
    {
        match class
        {
            Class::Outside => &mut self.outside,
            Class::Session => &mut self.sessions,
        }
    }

    /// Whether the teardown of a process of badge `badge` runs.
    fn holds(&self, badge: u64) -> bool
    {
        self.running.iter().flatten().any(|p| p.badge == badge)
            || (badge != 0 && self.refused.contains(&badge))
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
    tree: u64,
    class: Class,
    /// Its order in its tree: a reclaim first, then by mark, then by badge.
    order: (bool, u64, u64),
}

impl ProcessTable
{
    /// The turn of the processes one hold of the table lock marks.
    pub(crate) fn begin_marks(&mut self) -> u64
    {
        self.endings.turn = self.endings.turn.saturating_add(1);
        self.endings.turn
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
    /// stopped yet, the first marked of the tree whose turn it is; `None` when
    /// none waits. An entry whose create is unanswered is left to that create
    /// ([`Self::answer_create`]): it never ran.
    pub fn next_stop(&mut self) -> Option<u64>
    {
        let waiting = |e: &&ProcessEntry| e.is_marked() && !e.holds.over() && !e.unanswered;
        let tree = self
            .endings
            .stops
            .next(self.entries.iter().filter(waiting).map(|e| e.tree.id))?;
        self.entries
            .iter()
            .filter(waiting)
            .filter(|e| e.tree.id == tree)
            .min_by_key(|e| (e.turn, e.badge))
            .map(|e| e.badge)
    }

    /// Settle the stop of the process `badge`, which was just stopped for
    /// good: a process that had no end yet gets one, `ended`, the reason it
    /// ended with before the stop, or the end the request that marked it noted,
    /// or a destroy's ([`End::of`]). Returns the entry; `None` when the
    /// table holds none, or one no stop is due for.
    pub fn settle_stop(&mut self, badge: u64, ended: Option<u64>) -> Option<&mut ProcessEntry>
    {
        let entry = self
            .entry_mut(badge)
            .filter(|e| e.is_marked() && e.holds.over())?;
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
            class: next.class,
        };
        let taken = if process
        {
            let entry = self.take_stopped(badge)?;
            place.parent = entry.parent;
            Teardown::Process(entry)
        }
        else
        {
            Teardown::Reclaim(self.holds.take(badge)?)
        };
        self.endings.last = next.class;
        if let Some(slot) = self.endings.running.get_mut(free)
        {
            *slot = Some(place);
        }
        Some(taken)
    }

    /// Whose turn the next teardown is, of those that may begin.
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
            let mut turns = *self.endings.turns(class);
            let tree = turns.next(self.ready(class).map(|r| r.tree))?;
            *self.endings.turns(class) = turns;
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
                tree: e.tree.id,
                class: Class::of(e.tree.attrs),
                order: (true, e.turn, e.badge),
            });
        let reclaims = self.holds.ready().map(|r| Ready {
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
    /// parent takes its parent.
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
        Some(entry)
    }

    /// End the running teardown of the process `badge`: its parent's may
    /// begin, and its held reclaim, if one is held, once it is released.
    pub fn end_teardown(&mut self, badge: u64)
    {
        for place in &mut self.endings.running
        {
            if place.is_some_and(|p| p.badge == badge)
            {
                *place = None;
            }
        }
        self.holds.settle(badge);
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
        if let Some(slot) = self.endings.refused.iter_mut().find(|slot| **slot == 0)
        {
            *slot = badge;
        }
        Some(entry)
    }

    /// End the teardown of the refused child `badge`
    /// ([`Self::take_refused`]).
    pub fn end_refused(&mut self, badge: u64)
    {
        for slot in &mut self.endings.refused
        {
            if *slot == badge
            {
                *slot = 0;
            }
        }
    }

    /// Release the memory held back for the ended child `badge`
    /// (`RELEASE_HOLD`): mark its held reclaim, or, before a teardown thread
    /// took the child, disarm it, so its teardown reclaims its memory as any
    /// other's. Returns `false` for a child no hold was armed for, one not
    /// stopped for good, which may still start its device again, one that
    /// never ran, whose teardown holds nothing back, and one released before.
    pub fn release_hold(&mut self, badge: u64) -> bool
    {
        if self.holds.release(badge)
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

    // Defect caught: a tree served twice while another waits, or a tree that
    // trees made after it, or ones that never stop asking, keep waiting.
    #[test]
    fn a_waiting_tree_waits_for_one_turn_of_each_other_tree()
    {
        // Every set of trees over four ids that wait at each step, with new
        // ids beside them: no tree is served twice between two turns of a
        // tree that waits throughout.
        for tree in 1..=4u64
        {
            for mask in 0..(1u32 << 12)
            {
                let mut turns = Turns::new();
                let mut since = Vec::new();
                for step in 0..12u64
                {
                    let others = (1..=4u64)
                        .filter(|id| *id != tree && (mask >> ((step + id) % 12)) & 1 == 1)
                        .chain([5 + step]);
                    let served = turns.next(others.chain([tree])).expect("one waits");
                    if served == tree
                    {
                        since.clear();
                        continue;
                    }
                    assert!(!since.contains(&served), "{tree} {mask:#x} {step}");
                    since.push(served);
                }
                // The trees that waited when its pass began, at most: the
                // three others and the new ones made up to that pass.
                assert!(since.len() < 12, "{tree} {mask:#x}: never served");
            }
        }
        assert_eq!(Turns::new().next([]), None);
    }

    // Defect caught: trees of the highest ids, made while a pass runs, put
    // before the trees of the next pass, so a tree waits for as long as new
    // ones come.
    #[test]
    fn a_tree_made_during_a_pass_waits_for_the_next()
    {
        let mut turns = Turns::new();
        assert_eq!(turns.next([1, 2, 3]), Some(1));
        assert_eq!(turns.next([1, 2, 3, 4]), Some(2));
        assert_eq!(turns.next([1, 3, 4, 5]), Some(3));
        assert_eq!(turns.next([1, 4, 5, 6]), Some(1));
        assert_eq!(turns.next([4, 5, 6, 7]), Some(4));
        // A tree outside every one, id `0`, has its turn as any other.
        assert_eq!(turns.next([0, 9]), Some(0));
        assert_eq!(turns.next([0, 9]), Some(9));
        assert_eq!(turns.next([0]), Some(0));
        assert_eq!(turns.next([0]), Some(0));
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
        // other tree has one stop in between.
        let stopped = stop_all(&mut table);
        assert_eq!(stopped.len(), 43);
        assert_eq!(stopped[..6], [0x110, 0x210, 0x300, 0x111, 0x301, 0x302]);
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
        assert_eq!(take(&mut table), Some(0x101));
        table.end_teardown(0x11);
        assert_eq!(take(&mut table), Some(0x13));
        table.end_teardown(0x12);
        assert_eq!(take(&mut table), Some(0x201));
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
