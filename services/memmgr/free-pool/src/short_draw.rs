// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/free-pool/src/short_draw.rs

//! The state of a committed draw that found too few free pages
//! (`services/memmgr/docs/memory-pool.md` § Eviction, Selection): the latch
//! that keeps memmgr evicting for frames until the draw room opens, the
//! chunks background eviction must not take while it is set, and the clock
//! pass from which it may take a chunk accessed since the last sweep.

use crate::arena::{NODE_NULL, NodeIdx};
use crate::chunk::{COLD_SWEEPS, RECLAIM_IDLE_SWEEPS};

/// The chunks a short draw protects from background eviction: the chunk a
/// held committed fault backs, and each committed or lent chunk restored
/// while the draw is short, the oldest overwritten past this many. A tuning value
/// (docs/limits.md § memmgr): an overwritten entry lets background eviction
/// take that chunk again within the same short draw, one more eviction and
/// restore of it, and no more, since a chunk taken that way is protected again
/// when it is restored.
pub const SHORT_DRAW_PROTECTED: usize = 8;

/// A chunk, by its region and the address of its first page.
type ChunkAt = (NodeIdx, u64);

/// The latch of a short committed draw and what background eviction may take
/// while it is set ([`ShortDraw::takes_hot`], [`ShortDraw::protects`]).
#[derive(Clone, Copy, Debug)]
pub struct ShortDraw
{
    /// Whether a committed draw found too few free pages since the draw room
    /// last opened.
    latched: bool,
    /// The clock pass in progress when the latch was set, or when background
    /// eviction last found a victim that holds off a hot one
    /// ([`Weighed::holds_off_hot`], [`ShortDraw::note_aged_victim`]).
    since_pass: u32,
    /// The protected chunks, `(NODE_NULL, 0)` for an empty entry.
    protected: [ChunkAt; SHORT_DRAW_PROTECTED],
    /// The entry the next protected chunk takes.
    next: usize,
}

impl Default for ShortDraw
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl ShortDraw
{
    /// A clear latch, protecting nothing.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            latched: false,
            since_pass: 0,
            protected: [(NODE_NULL, 0); SHORT_DRAW_PROTECTED],
            next: 0,
        }
    }

    /// Whether a committed draw found too few free pages since the draw room
    /// last opened.
    #[must_use]
    pub const fn latched(&self) -> bool
    {
        self.latched
    }

    /// Record that a committed draw found too few free pages during clock pass
    /// `pass`, `spare` naming the chunk its fault backs, which background
    /// eviction then does not take. Setting the latch starts a new short draw:
    /// its protected chunks are `spare` alone, and its wait for a chunk
    /// accessed since the last sweep starts at `pass`.
    pub fn note(&mut self, pass: u32, spare: Option<ChunkAt>)
    {
        if !self.latched
        {
            *self = Self::new();
            self.latched = true;
            self.since_pass = pass;
        }
        if let Some((reg, base)) = spare
        {
            self.protect(reg, base);
        }
    }

    /// Record that the draw room opened: the short draw ends, and with it its
    /// protected chunks.
    pub fn clear(&mut self)
    {
        *self = Self::new();
    }

    /// Protect the chunk of region `reg` at `base` for the rest of the short
    /// draw; nothing while the latch is clear.
    pub fn protect(&mut self, reg: NodeIdx, base: u64)
    {
        if !self.latched || self.protects(reg, base)
        {
            return;
        }
        if let Some(e) = self.protected.get_mut(self.next)
        {
            *e = (reg, base);
        }
        self.next = self.next.saturating_add(1) % SHORT_DRAW_PROTECTED;
    }

    /// Whether the short draw protects the chunk of region `reg` at `base`.
    #[must_use]
    pub fn protects(&self, reg: NodeIdx, base: u64) -> bool
    {
        reg != NODE_NULL && self.protected.contains(&(reg, base))
    }

    /// Record that background eviction found, during clock pass `pass`, a
    /// victim that holds off a hot one ([`Weighed::holds_off_hot`]): a chunk
    /// accessed since the last sweep waits for a whole pass after it.
    pub fn note_aged_victim(&mut self, pass: u32)
    {
        if self.latched
        {
            self.since_pass = pass;
        }
    }

    /// Whether background eviction may take, during clock pass `pass`, a chunk
    /// accessed since the last sweep: the latch is set, and a whole pass has
    /// ended since it was set and since the last victim that holds off a hot one
    /// was found ([`Weighed::holds_off_hot`]), so none is left that the clock
    /// can find.
    #[must_use]
    pub const fn takes_hot(&self, pass: u32) -> bool
    {
        self.latched && pass.wrapping_sub(self.since_pass) >= 2
    }
}

/// The background evictions a short draw may have in flight beyond the cold
/// chunks', with the draw room at `room` pages, a demand chunk of
/// `chunk_pages`, and `in_flight` such evictions already posted: the room's
/// deficit below a chunk, in chunks, less those in flight. A held draw needs
/// at most one chunk's pages, so this is one while the room is short and none
/// is in flight.
#[must_use]
pub const fn warm_budget(room: u64, chunk_pages: u64, in_flight: u64) -> u64
{
    let deficit = chunk_pages.saturating_sub(room);
    let chunks = if chunk_pages == 0
    {
        0
    }
    else
    {
        deficit.div_ceil(chunk_pages)
    };
    chunks.saturating_sub(in_flight)
}

/// How background eviction takes a victim the clock found ([`take`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Take
{
    /// A job, as a cold chunk.
    Cold,
    /// A job, as a younger chunk whose eviction a short draw needs.
    Warm,
    /// No job.
    No,
}

/// A victim the clock found, as background eviction weighs it.
#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "four independent facts about one victim that take reads, each its own question; no two form states an enum would name"
)]
pub struct Weighed
{
    /// The sweeps it has stayed idle ([`crate::ChunkEntry::age`]).
    pub age: u8,
    /// Whether background eviction takes its region's chunks at the pressure
    /// level ([`crate::Ledger::evicts_in_background`]).
    pub background: bool,
    /// Whether memmgr evicts for frames, its eviction opens the draw room
    /// ([`crate::Ledger::evicting_opens`]), and its node's chain stays at its
    /// floor or above after it ([`crate::Ledger::above_floor`]), so the
    /// eviction would take it.
    pub opens: bool,
    /// Whether the short draw protects it ([`ShortDraw::protects`]).
    pub protected: bool,
    /// Whether its node's chain stays at its floor or above after its
    /// eviction ([`crate::Ledger::above_floor`]), which every eviction needs
    /// ([`crate::Ledger::begin_evict`]).
    pub above_floor: bool,
}

/// How background eviction takes the victim `v`, with `warm_left` more
/// younger evictions a short committed draw allows in flight ([`warm_budget`],
/// none while no draw is short): a cold chunk background eviction takes is a
/// job, and a younger one whose eviction opens the draw room is one too, within
/// that budget; a protected chunk is neither, nor a cold one whose eviction
/// would take its node's chain below a floor.
#[must_use]
pub const fn take(v: Weighed, warm_left: u64) -> Take
{
    if v.protected
    {
        Take::No
    }
    else if v.age >= COLD_SWEEPS && v.background && v.above_floor
    {
        Take::Cold
    }
    else if v.opens && warm_left > 0
    {
        Take::Warm
    }
    else
    {
        Take::No
    }
}

impl Weighed
{
    /// Whether finding the victim holds off a short draw's taking a chunk
    /// accessed since the last sweep ([`ShortDraw::note_aged_victim`]): its
    /// eviction would open the draw room, nothing protects it, and it has
    /// stayed idle for [`RECLAIM_IDLE_SWEEPS`] or more.
    #[must_use]
    pub const fn holds_off_hot(&self) -> bool
    {
        self.opens && !self.protected && self.age >= RECLAIM_IDLE_SWEEPS
    }

    /// The rank by which a slice of a short draw ([`Selection::ShortDraw`])
    /// keeps the victim once its victim array is full
    /// ([`crate::Ledger::sweep_ranked`]) and orders it for the job slots
    /// ([`Selection::order`]): one whose eviction opens the
    /// draw room above one whose does not, and of those alike the older above
    /// the younger, up to cold.
    #[must_use]
    pub const fn rank(&self) -> u8
    {
        let opening: u8 = if self.opens { 1 } else { 0 };
        let age = if self.age < COLD_SWEEPS
        {
            self.age
        }
        else
        {
            COLD_SWEEPS
        };
        opening
            .saturating_mul(COLD_SWEEPS.saturating_add(1))
            .saturating_add(age)
    }
}

/// How a slice of the clock ranks the victims it finds and orders them for
/// the job slots (services/memmgr/docs/memory-pool.md § Eviction, Selection).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Selection
{
    /// No committed draw is short: a victim ranks by whether its eviction
    /// opens the draw room while memmgr evicts for frames alone, and the
    /// victims take the job slots in the order the sweep found them.
    Sweep,
    /// A committed draw is short: a victim ranks by [`Weighed::rank`], and the
    /// victims take the job slots highest rank first ([`Selection::order`]).
    ShortDraw,
}

impl Selection
{
    /// Order `found`, the victims a slice found in the order the sweep found
    /// them, for the job slots: unchanged for [`Selection::Sweep`]; for
    /// [`Selection::ShortDraw`] highest `rank` first, those of equal rank
    /// keeping the sweep's order. A stable insertion sort, for a list of a
    /// handful of victims.
    pub fn order<T>(self, found: &mut [T], rank: impl Fn(&T) -> u8)
    {
        if self == Self::Sweep
        {
            return;
        }
        let mut i: usize = 1;
        while i < found.len()
        {
            let mut j = i;
            while j > 0
            {
                let before = j.saturating_sub(1);
                let higher = match (found.get(before), found.get(j))
                {
                    (Some(a), Some(b)) => rank(b) > rank(a),
                    _ => false,
                };
                if !higher
                {
                    break;
                }
                found.swap(before, j);
                j = before;
            }
            i = i.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn a_new_short_draw_protects_its_spare_alone_and_waits_from_its_pass()
    {
        let mut s = ShortDraw::new();
        s.protect(3, 0x1000);
        assert!(!s.protects(3, 0x1000), "a clear latch protects nothing");
        s.note(7, Some((3, 0x1000)));
        assert!(s.latched());
        assert!(s.protects(3, 0x1000));
        assert!(!s.protects(3, 0x2000));
        assert!(!s.takes_hot(7));
        assert!(
            !s.takes_hot(8),
            "the pass in progress at the latch is not whole"
        );
        assert!(s.takes_hot(9));
        // A second short draw noted while the latch is set adds its spare and
        // keeps the wait.
        s.note(9, Some((4, 0)));
        assert!(s.protects(3, 0x1000) && s.protects(4, 0));
        assert!(s.takes_hot(9));
        s.clear();
        assert!(!s.latched() && !s.protects(3, 0x1000) && !s.takes_hot(100));
        s.note(100, None);
        assert!(!s.protects(3, 0x1000), "a new short draw starts empty");
        assert!(!s.takes_hot(101) && s.takes_hot(102));
    }

    #[test]
    fn an_aged_victim_restarts_the_wait_for_a_hot_one()
    {
        let mut s = ShortDraw::new();
        s.note_aged_victim(5);
        s.note(5, None);
        s.note_aged_victim(6);
        assert!(!s.takes_hot(7));
        assert!(s.takes_hot(8));
        let mut w = ShortDraw::new();
        w.note(u32::MAX, None);
        assert!(!w.takes_hot(0) && w.takes_hot(1), "the pass count wraps");
    }

    #[test]
    fn the_protected_set_overwrites_its_oldest_entry()
    {
        let mut s = ShortDraw::new();
        s.note(0, None);
        for c in 0..SHORT_DRAW_PROTECTED as u64
        {
            s.protect(1, c * 0x1_0000);
        }
        s.protect(1, 0);
        assert!(s.protects(1, 0), "a protected chunk is not added twice");
        assert!((0..SHORT_DRAW_PROTECTED as u64).all(|c| s.protects(1, c * 0x1_0000)));
        s.protect(2, 0);
        assert!(s.protects(2, 0));
        assert!(!s.protects(1, 0), "the oldest entry gives way");
        assert!(!s.protects(NODE_NULL, 0));
    }

    /// A victim idle for no sweep that no rule takes.
    const NONE: Weighed = Weighed {
        age: 0,
        background: false,
        opens: false,
        protected: false,
        above_floor: false,
    };

    #[test]
    fn a_short_draw_takes_a_younger_victim_that_opens_the_room()
    {
        let cold = Weighed {
            age: COLD_SWEEPS,
            ..NONE
        };
        let young = Weighed {
            background: true,
            opens: true,
            ..NONE
        };
        // A cold chunk background eviction takes is taken as before, unless
        // its eviction would take its chain below a floor.
        assert_eq!(
            take(
                Weighed {
                    background: true,
                    above_floor: true,
                    ..cold
                },
                0
            ),
            Take::Cold
        );
        assert_eq!(
            take(
                Weighed {
                    background: true,
                    ..cold
                },
                0
            ),
            Take::No
        );
        assert_eq!(take(cold, 1), Take::No);
        // A younger one only when it opens the room, within a short draw's
        // budget.
        assert_eq!(take(young, 0), Take::No);
        assert_eq!(take(young, 1), Take::Warm);
        assert_eq!(
            take(
                Weighed {
                    age: 1,
                    background: false,
                    ..young
                },
                1
            ),
            Take::Warm
        );
        assert_eq!(
            take(
                Weighed {
                    opens: false,
                    ..young
                },
                1
            ),
            Take::No
        );
        // A protected chunk is never taken.
        assert_eq!(
            take(
                Weighed {
                    protected: true,
                    ..young
                },
                1
            ),
            Take::No
        );
        let held = Weighed {
            protected: true,
            ..young
        };
        assert_eq!(
            take(
                Weighed {
                    age: COLD_SWEEPS,
                    ..held
                },
                1
            ),
            Take::No
        );
    }

    #[test]
    fn only_an_evictable_opening_victim_idle_a_sweep_holds_off_a_hot_one()
    {
        let aged = Weighed {
            age: RECLAIM_IDLE_SWEEPS,
            opens: true,
            ..NONE
        };
        assert!(aged.holds_off_hot());
        assert!(!Weighed { age: 0, ..aged }.holds_off_hot());
        assert!(
            !Weighed {
                opens: false,
                ..aged
            }
            .holds_off_hot()
        );
        assert!(
            !Weighed {
                protected: true,
                ..aged
            }
            .holds_off_hot()
        );
    }

    #[test]
    fn outside_a_short_draw_the_slots_take_the_victims_in_the_order_found()
    {
        let mut found = [(0u8, 'a'), (1, 'b'), (0, 'c'), (1, 'd')];
        Selection::Sweep.order(&mut found, |v| v.0);
        assert_eq!(found.map(|v| v.1), ['a', 'b', 'c', 'd']);
    }

    #[test]
    fn a_short_draw_orders_by_rank_keeping_equal_ranks_in_sweep_order()
    {
        let mut found = [(0u8, 'a'), (2, 'b'), (1, 'c'), (2, 'd'), (0, 'e'), (1, 'f')];
        Selection::ShortDraw.order(&mut found, |v| v.0);
        assert_eq!(found.map(|v| v.1), ['b', 'd', 'c', 'f', 'a', 'e']);
        let mut none: [(u8, char); 0] = [];
        Selection::ShortDraw.order(&mut none, |v| v.0);
    }

    #[test]
    fn the_older_opening_victim_ranks_highest()
    {
        let rank = |age, opens| Weighed { age, opens, ..NONE }.rank();
        assert!(rank(0, true) > rank(COLD_SWEEPS, false));
        assert!(rank(1, true) > rank(0, true));
        assert!(rank(COLD_SWEEPS, false) > rank(1, false));
        assert_eq!(rank(COLD_SWEEPS, true), rank(9, true));
    }

    #[test]
    fn the_warm_budget_is_one_chunk_while_the_room_is_short()
    {
        assert_eq!(warm_budget(0, 16, 0), 1);
        assert_eq!(warm_budget(15, 16, 0), 1);
        assert_eq!(warm_budget(15, 16, 1), 0);
        assert_eq!(warm_budget(16, 16, 0), 0);
        assert_eq!(warm_budget(40, 16, 0), 0);
        assert_eq!(warm_budget(0, 0, 0), 0);
    }
}
