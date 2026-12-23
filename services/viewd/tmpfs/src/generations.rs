// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/tmpfs/src/generations.rs

//! What the ended trees of one id leave the next tree of it
//! ([`Generations`]): the generation each slot's next node takes.

use alloc::vec::Vec;

use crate::NODES_MAX;

/// The generation kept for a spent slot. A slot whose next node would take it
/// is spent too.
const SPENT: u16 = u16::MAX;

/// The generation each slot of the next tree of one id takes first, two bytes
/// a slot any tree of the id has taken, on the heap.
#[derive(Debug)]
pub struct Generations
{
    /// By slot, [`SPENT`] for one no tree takes again; a slot past the end
    /// takes generation 0.
    firsts: Vec<u16>,
    /// The spent slots.
    spent: u32,
}

impl Generations
{
    /// Those of an id no tree has had: each slot starts at 0.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            firsts: Vec::new(),
            spent: 0,
        }
    }

    /// The generation `slot` takes first, `None` for a spent slot
    /// ([`crate::Source::first_generation`]).
    #[must_use]
    pub fn first(&self, slot: u16) -> Option<u16>
    {
        let first = self.firsts.get(usize::from(slot)).copied().unwrap_or(0);
        (first != SPENT).then_some(first)
    }

    /// Keep `next`, the generation `slot`'s next node would take, or `None`
    /// for a spent slot, as [`crate::Tree::end`] tells it; `false` when the
    /// heap cannot hold it, the id then no longer safe to reuse.
    #[must_use]
    pub fn keep(&mut self, slot: u16, next: Option<u16>) -> bool
    {
        let at = usize::from(slot);
        if at >= self.firsts.len()
        {
            let len = at.saturating_add(1);
            if self
                .firsts
                .try_reserve(len.saturating_sub(self.firsts.len()))
                .is_err()
            {
                return false;
            }
            self.firsts.resize(len, 0);
        }
        let Some(first) = self.firsts.get_mut(at)
        else
        {
            return false;
        };
        let was_spent = *first == SPENT;
        *first = next.unwrap_or(SPENT);
        if *first == SPENT && !was_spent
        {
            self.spent = self.spent.saturating_add(1);
        }
        true
    }

    /// The slots a tree of the id can still take.
    #[must_use]
    pub const fn unspent(&self) -> u32
    {
        NODES_MAX.saturating_sub(self.spent)
    }
}

impl Default for Generations
{
    fn default() -> Self
    {
        Self::new()
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn a_slot_starts_where_it_was_left_and_a_spent_one_never()
    {
        let mut left = Generations::new();
        assert_eq!((left.first(9), left.unspent()), (Some(0), NODES_MAX));
        assert!(left.keep(9, Some(4)));
        assert_eq!((left.first(9), left.first(8)), (Some(4), Some(0)));
        assert!(left.keep(3, None));
        assert!(left.keep(5, Some(u16::MAX)));
        assert_eq!((left.first(3), left.first(5)), (None, None));
        assert_eq!(left.unspent(), NODES_MAX - 2);
        // A spent slot told of again is counted once.
        assert!(left.keep(3, None));
        assert_eq!(left.unspent(), NODES_MAX - 2);
    }
}
