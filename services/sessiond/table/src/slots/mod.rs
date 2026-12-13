// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/table/src/slots/mod.rs

//! [`Slots`]: a table that grows on demand, whose entries are named by a key
//! of their slot and the slot's generation, and whose slots are pinned while a
//! thread uses what an entry holds.
//!
//! A key goes stale once its entry is retired and never names the entry that
//! next takes the slot. Each instance of sessiond seeds the generations from a
//! random draw ([`Slots::seeded`]), so a key an earlier instance handed out
//! names an entry of a later one only with a probability of about 2^-31.
//!
//! Every operation but [`Storage::with_capacity`] runs under the lock of the
//! table it is called on and allocates nothing: [`Slots::insert`] refuses
//! when every slot is taken, and the table grows by a [`Storage`] made
//! outside the lock and installed with [`Slots::adopt`], which moves the
//! slots across.
//!
//! An entry holds capabilities, so a slot is not freed while a thread may
//! still call on one of them: a capability's slot, deleted, can be reused by
//! the kernel for another object. [`Slots::pin`] pins a live entry for a
//! reader, [`Slots::retire`] makes its key stale and pins the slot for the
//! retirer, and [`Slots::unpin`] returns the entry, for its capabilities'
//! deletion, exactly when it is retired and its last pin goes. A pinned slot
//! is not reused.

use alloc::vec::Vec;

use crate::SESSION_KEY_BIT;

/// The bits of a key's generation, above its slot: the 31 bits below
/// [`SESSION_KEY_BIT`].
pub(crate) const GENERATION_MASK: u32 = 0x7FFF_FFFF;

/// The shift of a key's generation.
pub(crate) const GENERATION_SHIFT: u32 = 32;

/// The capacity a table first grows to.
const FIRST_CAPACITY: usize = 4;

/// What a slot holds.
enum State<T>
{
    /// Nothing: an insert may take it.
    Free,
    /// An entry its key names.
    Live(T),
    /// An entry whose key is stale, kept until its last pin goes.
    Retired(T),
}

/// One slot: its generation, its pins, and its entry.
struct Slot<T>
{
    generation: u32,
    pins: u32,
    state: State<T>,
}

/// Room for a table's slots, made outside the table's lock and installed with
/// [`Slots::adopt`].
pub struct Storage<T>(Vec<Slot<T>>);

impl<T> Storage<T>
{
    /// Room for `capacity` slots; `None` when the heap does not give it.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Option<Self>
    {
        let mut slots = Vec::new();
        slots.try_reserve_exact(capacity).ok()?;
        Some(Self(slots))
    }

    /// The slots it has room for.
    #[must_use]
    pub fn capacity(&self) -> usize
    {
        self.0.capacity()
    }
}

/// A table that grows, its entries named by a key of their slot and the
/// slot's generation with [`SESSION_KEY_BIT`] set.
pub struct Slots<T>
{
    entries: Vec<Slot<T>>,
    /// The state of the draws each new slot's first generation comes from.
    draws: u64,
    /// The slots that hold an entry, live or retired.
    occupied: usize,
}

impl<T> Slots<T>
{
    /// An empty table, with room for no slot, whose slots' generations start
    /// at values drawn from `seed`, each slot's its own: sessiond passes a
    /// random draw, so the keys of two instances, and so a stop source's keys
    /// across its restarts, agree only by chance, about 2^-31 for a key
    /// (`ipc::stop_labels`).
    #[must_use]
    pub const fn seeded(seed: u64) -> Self
    {
        Self {
            entries: Vec::new(),
            draws: seed,
            occupied: 0,
        }
    }

    /// The slots the table has room for.
    #[must_use]
    pub fn capacity(&self) -> usize
    {
        self.entries.capacity()
    }

    /// The slots that hold no entry, of the table's room.
    #[must_use]
    pub fn free(&self) -> usize
    {
        self.capacity().saturating_sub(self.occupied)
    }

    /// The capacity to grow to so that `room` slots are free: `None` when
    /// they are, or else twice the room, and at least enough for them.
    #[must_use]
    pub fn wants(&self, room: usize) -> Option<usize>
    {
        if self.free() >= room
        {
            return None;
        }
        Some(
            self.capacity()
                .saturating_mul(2)
                .max(self.occupied.saturating_add(room))
                .max(FIRST_CAPACITY),
        )
    }

    /// Move every slot into `fresh` when it has more room than the table,
    /// and return the storage left over, empty, for the caller to drop
    /// outside the lock; `fresh` itself, untouched, when it has no more room.
    /// Keys and pins are kept. Allocates nothing.
    pub fn adopt(&mut self, mut fresh: Storage<T>) -> Storage<T>
    {
        if fresh.capacity() <= self.capacity()
        {
            return fresh;
        }
        // The room is there, so the append moves without allocating.
        fresh.0.append(&mut self.entries);
        core::mem::swap(&mut self.entries, &mut fresh.0);
        fresh
    }

    /// Put `value` in the first free slot, under a generation that slot has
    /// not had since it was last freed, and return its key; `Err(value)` when
    /// every slot of the table's room holds an entry. Allocates nothing.
    ///
    /// # Errors
    /// `value`, given back, when no slot is free.
    pub fn insert(&mut self, value: T) -> Result<u64, T>
    {
        let index = match self
            .entries
            .iter()
            .position(|s| matches!(s.state, State::Free))
        {
            Some(index) => index,
            None if self.entries.len() < self.entries.capacity() =>
            {
                // The draw's high half, which fits a u32 whole.
                let drawn = (splitmix64(&mut self.draws) >> 32) as u32;
                // Within the capacity, so the push does not allocate.
                self.entries.push(Slot {
                    generation: drawn & GENERATION_MASK,
                    pins: 0,
                    state: State::Free,
                });
                self.entries.len().saturating_sub(1)
            }
            None => return Err(value),
        };
        let Some(slot) = self.entries.get_mut(index)
        else
        {
            return Err(value);
        };
        let generation = slot.generation.wrapping_add(1) & GENERATION_MASK;
        let Some(key) = compose(index, generation)
        else
        {
            return Err(value);
        };
        slot.generation = generation;
        slot.state = State::Live(value);
        self.occupied = self.occupied.saturating_add(1);
        Ok(key)
    }

    /// The live entry `key` names; `None` for a stale key, a key of
    /// another kind, or one of no slot.
    #[must_use]
    pub fn get(&self, key: u64) -> Option<&T>
    {
        match &self.entries.get(self.slot_of(key)?)?.state
        {
            State::Live(value) => Some(value),
            State::Free | State::Retired(_) => None,
        }
    }

    /// The live entry `key` names, mutably; `None` as for [`Self::get`].
    pub fn get_mut(&mut self, key: u64) -> Option<&mut T>
    {
        let index = self.slot_of(key)?;
        match &mut self.entries.get_mut(index)?.state
        {
            State::Live(value) => Some(value),
            State::Free | State::Retired(_) => None,
        }
    }

    /// The entry, live or retired, in `slot`: what the holder of a pin on
    /// it reads.
    #[must_use]
    pub fn at(&self, slot: usize) -> Option<&T>
    {
        match &self.entries.get(slot)?.state
        {
            State::Live(value) | State::Retired(value) => Some(value),
            State::Free => None,
        }
    }

    /// Pin the live entry `key` names and return its slot; `None` as for
    /// [`Self::get`]. The slot is not freed until [`Self::unpin`].
    pub fn pin(&mut self, key: u64) -> Option<usize>
    {
        let index = self.slot_of(key)?;
        let slot = self.entries.get_mut(index)?;
        if !matches!(slot.state, State::Live(_))
        {
            return None;
        }
        slot.pins = slot.pins.checked_add(1)?;
        Some(index)
    }

    /// Pin the first live entry at or after slot `from` for which `keep`
    /// holds, and return its slot and key.
    pub fn pin_next(&mut self, from: usize, keep: impl Fn(&T) -> bool) -> Option<(usize, u64)>
    {
        let (index, slot) = self
            .entries
            .iter_mut()
            .enumerate()
            .skip(from)
            .find(|(_, s)| matches!(&s.state, State::Live(v) if keep(v)))?;
        slot.pins = slot.pins.checked_add(1)?;
        Some((index, compose(index, slot.generation)?))
    }

    /// Make `key` stale and pin its slot for the caller, who reads the entry
    /// with [`Self::at`] and gives the pin up with [`Self::unpin`]; the
    /// slot, or `None` as for [`Self::get`]. Of two threads that retire one
    /// key, one gets the slot.
    pub fn retire(&mut self, key: u64) -> Option<usize>
    {
        let index = self.slot_of(key)?;
        let slot = self.entries.get_mut(index)?;
        let pins = slot.pins.checked_add(1)?;
        let state = core::mem::replace(&mut slot.state, State::Free);
        match state
        {
            State::Live(value) =>
            {
                slot.state = State::Retired(value);
                slot.pins = pins;
                Some(index)
            }
            other @ (State::Free | State::Retired(_)) =>
            {
                slot.state = other;
                None
            }
        }
    }

    /// Give up one pin on `slot`; the entry, taken out and the slot freed,
    /// when it is retired and that was its last pin, so exactly one caller
    /// receives it. `None` for a slot with no pin.
    pub fn unpin(&mut self, slot: usize) -> Option<T>
    {
        let slot = self.entries.get_mut(slot)?;
        slot.pins = slot.pins.checked_sub(1)?;
        if slot.pins > 0 || !matches!(slot.state, State::Retired(_))
        {
            return None;
        }
        self.occupied = self.occupied.saturating_sub(1);
        match core::mem::replace(&mut slot.state, State::Free)
        {
            State::Retired(value) => Some(value),
            State::Free | State::Live(_) => None,
        }
    }

    /// The key of the live entry in `slot`; `None` for a slot that holds
    /// none or lies past the table.
    #[must_use]
    pub fn key_at(&self, slot: usize) -> Option<u64>
    {
        let entry = self.entries.get(slot)?;
        if !matches!(entry.state, State::Live(_))
        {
            return None;
        }
        compose(slot, entry.generation)
    }

    /// Every live entry with its key, in slot order.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &T)>
    {
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| match &slot.state
            {
                State::Live(value) => Some((compose(index, slot.generation)?, value)),
                State::Free | State::Retired(_) => None,
            })
    }

    /// The key of the first live entry, in slot order, for which `found`
    /// holds.
    #[must_use]
    pub fn find(&self, mut found: impl FnMut(&T) -> bool) -> Option<u64>
    {
        self.iter()
            .find_map(|(key, entry)| found(entry).then_some(key))
    }

    /// The slot `key` names, when it carries [`SESSION_KEY_BIT`], its slot
    /// lies in the table, and its generation is the slot's.
    fn slot_of(&self, key: u64) -> Option<usize>
    {
        if key & SESSION_KEY_BIT == 0
        {
            return None;
        }
        let index = usize::try_from(key & u64::from(u32::MAX)).ok()?;
        let generation = u32::try_from(key >> GENERATION_SHIFT).ok()? & GENERATION_MASK;
        (self.entries.get(index)?.generation == generation).then_some(index)
    }
}

/// The next value of the `SplitMix64` sequence `state` steps: a bijective mix
/// of a counter, so every slot of a seeded table draws its own value.
const fn splitmix64(state: &mut u64) -> u64
{
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// The key of `slot` at `generation`; `None` for a slot past 32 bits.
fn compose(slot: usize, generation: u32) -> Option<u64>
{
    let slot = u32::try_from(slot).ok()?;
    Some(
        SESSION_KEY_BIT
            | (u64::from(generation & GENERATION_MASK) << GENERATION_SHIFT)
            | u64::from(slot),
    )
}

#[cfg(test)]
mod tests;
