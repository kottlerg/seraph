// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/table/src/slots/tests.rs

//! Host tests of [`Slots`]: keys and generations, the growth that never
//! allocates under the lock, and the pins that free a slot once.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use super::{GENERATION_MASK, GENERATION_SHIFT, Slot, Slots, State, Storage};
use crate::{Key, SESSION_KEY_BIT, slot_of_key};

/// A table with room for `n` slots, grown as sessiond grows one.
fn with_room(seed: u64, n: usize) -> Slots<u32>
{
    let mut slots = Slots::seeded(seed);
    let left = slots.adopt(Storage::with_capacity(n).unwrap());
    assert_eq!(left.capacity(), 0);
    slots
}

/// Insert, retire and unpin `key` with no other pin: its entry back.
fn remove(slots: &mut Slots<u32>, key: u64) -> Option<u32>
{
    let slot = slots.retire(key)?;
    slots.unpin(slot)
}

#[test]
fn a_removed_entrys_key_is_stale_and_its_slot_takes_a_new_key()
{
    let mut slots = with_room(0, 2);
    let first = slots.insert(7).unwrap();
    assert_eq!(slots.get(first), Some(&7));
    assert_eq!(remove(&mut slots, first), Some(7));
    assert_eq!(slots.get(first), None);
    assert_eq!(slots.retire(first), None);
    let second = slots.insert(8).unwrap();
    assert_eq!(slot_of_key(first), slot_of_key(second));
    assert_ne!(first, second);
    assert_eq!(slots.get(first), None);
    assert_eq!(slots.get(second), Some(&8));
}

// Defect caught: an insert that grows the table itself, allocating under
// the lock every other thread, the stop thread among them, waits on.
#[test]
fn a_full_table_refuses_an_insert_without_growing()
{
    let mut slots = with_room(0, 2);
    let a = slots.insert(1).unwrap();
    let b = slots.insert(2).unwrap();
    assert_eq!(slots.free(), 0);
    assert_eq!(slots.insert(3), Err(3));
    assert_eq!(slots.capacity(), 2);
    assert_eq!(remove(&mut slots, a), Some(1));
    assert_eq!(slots.free(), 1);
    let c = slots.insert(3).unwrap();
    assert_eq!(slot_of_key(c), slot_of_key(a));
    let listed: Vec<(u64, u32)> = slots.iter().map(|(k, &v)| (k, v)).collect();
    assert_eq!(listed, [(c, 3), (b, 2)]);
    assert_eq!(slots.key_at(0), Some(c));
    assert_eq!(slots.find(|&v| v == 2), Some(b));
}

// Defect caught: a growth that loses an entry, changes a key, or drops a pin
// while it moves the slots into the larger storage.
#[test]
fn growth_moves_every_entry_with_its_key_and_pins()
{
    let mut slots = with_room(9, 2);
    let a = slots.insert(1).unwrap();
    let b = slots.insert(2).unwrap();
    let pinned = slots.pin(a).unwrap();
    assert_eq!(slots.wants(1), Some(4));
    // Storage no larger than the table's is handed back untouched.
    let same = slots.adopt(Storage::with_capacity(2).unwrap());
    assert_eq!(same.capacity(), 2);
    let left = slots.adopt(Storage::with_capacity(4).unwrap());
    assert_eq!(left.capacity(), 2);
    assert_eq!(slots.capacity(), 4);
    assert_eq!(slots.wants(1), None);
    assert_eq!((slots.get(a), slots.get(b)), (Some(&1), Some(&2)));
    let c = slots.insert(3).unwrap();
    assert_eq!(slot_of_key(c), 2);
    // The pin taken before the growth still holds the slot.
    let slot = slots.retire(a).unwrap();
    assert_eq!(slots.unpin(pinned), None);
    assert_eq!(slots.unpin(slot), Some(1));
    // An empty table wants its first room.
    let empty: Slots<u8> = Slots::seeded(0);
    assert_eq!(empty.wants(1), Some(4));
    assert_eq!(empty.wants(0), None);
}

// Defect caught: a slot freed while a reader still holds the capabilities
// its entry names, so the reader calls on a capability slot the kernel has
// given to another object.
#[test]
fn a_retired_slot_is_freed_by_its_last_pin_alone_and_not_reused_before()
{
    let mut slots = with_room(0, 1);
    let key = slots.insert(5).unwrap();
    let reader = slots.pin(key).unwrap();
    let retirer = slots.retire(key).unwrap();
    assert_eq!(reader, retirer);
    // Stale for every new reader at once, readable by the pins' holders.
    assert_eq!(slots.get(key), None);
    assert_eq!(slots.pin(key), None);
    assert_eq!(slots.retire(key), None);
    assert_eq!(slots.at(reader), Some(&5));
    // The slot is held: no insert takes it.
    assert_eq!(slots.free(), 0);
    assert_eq!(slots.insert(6), Err(6));
    assert_eq!(slots.unpin(retirer), None);
    assert_eq!(slots.insert(6), Err(6));
    assert_eq!(slots.unpin(reader), Some(5));
    assert_eq!(slots.unpin(reader), None);
    assert_eq!(slots.at(reader), None);
    let next = slots.insert(6).unwrap();
    assert_ne!(next, key);
    // A pin on a live entry returns nothing when it goes.
    let pin = slots.pin(next).unwrap();
    assert_eq!(slots.unpin(pin), None);
    assert_eq!(slots.get(next), Some(&6));
}

#[test]
fn pin_next_walks_the_live_entries_it_keeps_in_slot_order()
{
    let mut slots = with_room(0, 4);
    let keys: Vec<u64> = (0..4).map(|v| slots.insert(v).unwrap()).collect();
    let retired = slots.retire(keys[1]).unwrap();
    let mut walked = Vec::new();
    let mut from = 0;
    while let Some((slot, key)) = slots.pin_next(from, |&v| v != 2)
    {
        walked.push(key);
        assert_eq!(slots.unpin(slot), None);
        from = slot + 1;
    }
    assert_eq!(walked, [keys[0], keys[3]]);
    assert_eq!(slots.unpin(retired), Some(1));
}

#[test]
fn keys_outside_the_table_name_no_entry()
{
    let mut slots = with_room(0, 2);
    let key = slots.insert(1).unwrap();
    // A job key, a slot past the table, and every bit set.
    assert_eq!(slots.get(key & !SESSION_KEY_BIT), None);
    assert_eq!(slots.get(key | 5), None);
    assert_eq!(slots.get(u64::MAX), None);
    assert_eq!(slots.key_at(1), None);
    assert_eq!(slots.key_at(9), None);
    assert_eq!(slots.unpin(9), None);
}

#[test]
fn generations_wrap_inside_their_bits_and_keep_the_session_bit()
{
    let mut slots: Slots<u32> = with_room(0, 1);
    let key = slots.insert(1).unwrap();
    let slot = slots.retire(key).unwrap();
    assert_eq!(slots.unpin(slot), Some(1));
    slots.entries[0] = Slot {
        generation: GENERATION_MASK,
        pins: 0,
        state: State::Free,
    };
    let key = slots.insert(1).unwrap();
    assert_eq!(key, SESSION_KEY_BIT);
    assert_eq!(Key::of(key), Key::Session(key));
    assert_eq!(slots.get(key), Some(&1));
}

// The defect caught: every sessiond instance starting each slot at the same
// generation, so a stop source's key a stopper read from one instance names
// the session a restarted instance opened in that slot, and the stop ends a
// session the stopper never listed.
#[test]
fn two_instances_seeded_differently_give_different_first_keys()
{
    let mut first = with_room(0x1234_5678_9ABC_DEF0, 4);
    let mut second = with_room(0x0FED_CBA9_8765_4321, 4);
    let mut again = with_room(0x1234_5678_9ABC_DEF0, 4);
    for _ in 0..4
    {
        let key = first.insert(1).expect("a slot is free");
        let other = second.insert(1).expect("a slot is free");
        assert_ne!(key, other);
        assert_eq!(second.get(key), None);
        assert_eq!(first.get(other), None);
        assert_eq!(again.insert(1), Ok(key));
        assert_ne!(key & SESSION_KEY_BIT, 0);
    }
    // The slots of one table draw their own generations.
    let keys: Vec<u64> = first
        .iter()
        .map(|(key, _)| key >> GENERATION_SHIFT)
        .collect();
    let mut distinct = keys.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), keys.len());
    let key = first.key_at(0).expect("slot 0 is taken");
    assert_eq!(remove(&mut first, key), Some(1));
    assert_ne!(first.insert(2), Ok(key));
}

// Defect caught: a race between threads that pin, retire and unpin one
// table under its lock that frees an entry twice (its capabilities deleted
// twice, the second time someone else's) or never.
#[test]
fn threads_that_pin_retire_and_unpin_free_each_entry_exactly_once()
{
    const THREADS: u64 = 8;
    const ROUNDS: u64 = 2_000;
    let table = Arc::new(Mutex::new(with_room(42, 16)));
    let freed = Arc::new(Mutex::new(HashMap::<u32, u32>::new()));
    let made = Arc::new(Mutex::new(Vec::<u32>::new()));
    let workers: Vec<_> = (0..THREADS)
        .map(|t| {
            let (table, freed, made) = (table.clone(), freed.clone(), made.clone());
            std::thread::spawn(move || {
                let mut state = t.wrapping_mul(0x9E37_79B9) | 1;
                for round in 0..ROUNDS
                {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    let value = u32::try_from(t * ROUNDS + round).unwrap();
                    let mut slots = table.lock().unwrap();
                    let gone = match state % 4
                    {
                        // Insert a new entry.
                        0 => slots.insert(value).map_or(None, |_| {
                            made.lock().unwrap().push(value);
                            None
                        }),
                        // Pin an entry, then give the pin up with the lock
                        // dropped between, as a reader's call does.
                        1 | 2 =>
                        {
                            let key = slots
                                .iter()
                                .nth(usize::try_from(state % 16).unwrap())
                                .map(|(k, _)| k);
                            let pinned = key.and_then(|k| {
                                if state % 4 == 1
                                {
                                    slots.pin(k)
                                }
                                else
                                {
                                    slots.retire(k)
                                }
                            });
                            drop(slots);
                            std::thread::yield_now();
                            let mut slots = table.lock().unwrap();
                            pinned.and_then(|slot| slots.unpin(slot))
                        }
                        _ => None,
                    };
                    if let Some(gone) = gone
                    {
                        *freed.lock().unwrap().entry(gone).or_default() += 1;
                    }
                }
            })
        })
        .collect();
    for worker in workers
    {
        worker.join().unwrap();
    }
    // Retire what is left, with no other pin.
    let mut slots = table.lock().unwrap();
    let left: Vec<u64> = slots.iter().map(|(k, _)| k).collect();
    for key in left
    {
        let gone = remove(&mut slots, key).expect("an unpinned entry comes back");
        *freed.lock().unwrap().entry(gone).or_default() += 1;
    }
    assert_eq!(slots.free(), slots.capacity());
    drop(slots);
    let freed = std::mem::take(&mut *freed.lock().unwrap());
    let made = std::mem::take(&mut *made.lock().unwrap());
    assert_eq!(freed.len(), made.len());
    assert!(made.iter().all(|v| freed.get(v) == Some(&1)));
}
