// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/lookup_model.rs

//! Every interleaving of capability lookups with a free of the slot they
//! resolve and a fill that reuses it, enumerated over the real header-word
//! operations ([`SlotHeader`]) and the real reference-count operations
//! ([`KernelObjectHeader::inc_ref`] and [`KernelObjectHeader::dec_ref`]).
//!
//! The model checks the pin invariant of
//! core/kernel/docs/capability-internals.md § Kernel Object Reference
//! Counting under the protocol of § Lockless Lookup there. A lookup enters the
//! slot's read section with a compare-and-swap on an occupied, unclosed header
//! word of the handle's generation, reads the slot and takes its pin inside
//! the section, and leaves. A lookup that cannot enter takes the `CSpace`
//! lock, sets the word's held bit, enters with a compare-and-swap that clears
//! the bit, and releases the lock. A free takes no `CSpace` lock: it closes the
//! slot, waits for the readers inside to leave and clears it, before it
//! releases the slot's reference; a fill, which may run before that release,
//! writes the object and then publishes the word. No pin lands on an object
//! whose last reference is gone. Each known wrong order breaks that, and the
//! model finds the schedule that does.
//!
//! One slot is resolved by two lookups while one writer frees and refills it.
//! The in-flight pin changes one bit of the word in place, at any time: the
//! model runs it beside every other actor, which holds more schedules than
//! `DERIVATION_LOCK` allows. The search is a depth-first walk over the states
//! the actors reach, each step one atomic operation or one lock acquisition or
//! release, as the protocol makes them.
//!
//! The slot starts holding object A at generation 0; the free and the fill
//! leave object B at generation 1. Each lookup holds a handle of one
//! generation, whose object is A at 0 and B at 1.

use core::sync::atomic::Ordering;
use std::collections::HashSet;

use crate::cap::object::{KernelObjectHeader, ObjectType, references_in};
use crate::cap::slot::{CapTag, Rights};
use crate::cap::slot_header::{ENTER_TRIES, HeaderWord, READERS_MAX, SlotHeader};

/// The lookups in every schedule.
const READERS: usize = 2;

/// The changes of the word that can make a held entry lose its compare: the
/// other lookup leaving, the pin set and cleared, the close, and the three
/// steps in which the further lookups of a full count leave.
const HELD_LOSSES_MAX: u8 = 7;

/// What a schedule did, for the searches' checks that they are not vacuous.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Marks(u8);

impl Marks
{
    /// A lookup took a pin having entered without the lock.
    const PINNED: u8 = 1;
    /// A lookup took a pin having entered by the fallback.
    const LOCKED_PIN: u8 = 1 << 1;
    /// Two lookups were inside one read section at once.
    const SHARED: u8 = 1 << 2;
    /// A lookup answered that its handle names no capability.
    const INVALID: u8 = 1 << 3;
    /// A lookup of the fallback, its bit set, answered so.
    const HELD_INVALID: u8 = 1 << 4;
    /// A lookup of the fallback found the reader count full.
    const FULL: u8 = 1 << 5;
    /// The slot was filled again before the free released its reference.
    const FILLED_BEFORE_RELEASE: u8 = 1 << 6;

    fn set(&mut self, mark: u8)
    {
        self.0 |= mark;
    }

    fn has(self, mark: u8) -> bool
    {
        self.0 & mark != 0
    }
}

/// What a schedule broke.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Violation
{
    /// A pin was taken on an object whose count had reached zero.
    PinOnDead,
    /// A lookup read an object other than the one the slot held at the
    /// generation it resolved: its snapshot mixed two fills.
    TornSnapshot,
    /// A free cleared the slot while a lookup was inside its read section.
    ClearedUnderReader,
    /// A lookup entered a slot whose word changed after it decided on it:
    /// closed, emptied or filled again.
    EnteredStale,
}

/// Run `f` on an object whose count word is `count`, and keep the word it
/// leaves.
fn on_object(count: &mut u32, f: impl FnOnce(&KernelObjectHeader))
{
    let header = KernelObjectHeader::new(ObjectType::Notification);
    header.ref_count.store(*count, Ordering::Relaxed);
    f(&header);
    *count = header.ref_count.load(Ordering::Relaxed);
}

/// Take a pin on an object whose count word is `count`:
/// [`Violation::PinOnDead`] when the count read zero.
fn pin(count: &mut u32) -> Result<(), Violation>
{
    if references_in(*count) == 0
    {
        return Err(Violation::PinOnDead);
    }
    on_object(count, KernelObjectHeader::inc_ref);
    Ok(())
}

/// Release one reference on an object whose count word is `count`.
fn release(count: &mut u32)
{
    on_object(count, |h| {
        h.dec_ref();
    });
}

/// The objects: none, A and B.
const NONE: u8 = 0;
const A: u8 = 1;
const B: u8 = 2;

/// The word of a slot holding the object of `generation`.
const fn occupied_word(generation: u32) -> HeaderWord
{
    HeaderWord::occupied(CapTag::Notification, Rights(0xFFFF), generation)
}

/// The object a slot of `generation` holds.
const fn object_of(generation: u32) -> u8
{
    if generation == 0 { A } else { B }
}

/// How the actors run. [`Protocol::Kernel`] is the protocol of
/// core/kernel/docs/capability-internals.md; every other value drops one of
/// its steps.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Protocol
{
    Kernel,
    /// An entry adds a reader without comparing the word with the one the
    /// lookup decided on.
    EntryWithoutCompare,
    /// A free drains without closing the slot first.
    FreeWithoutClose,
    /// A free closes and clears without waiting for the readers inside.
    FreeWithoutDrain,
    /// A fill publishes the word before it writes the object.
    FillPublishesFirst,
    /// A free releases the slot's reference before it closes the slot.
    ReleaseFirst,
    /// The fallback reads the slot and pins under the `CSpace` lock without
    /// entering the read section, though no free takes that lock.
    FallbackOutsideSection,
    /// The fallback's entry adds a reader without comparing the word.
    HeldEntryWithoutCompare,
}

/// Where one lookup is.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Lookup
{
    /// Load the word and decide on it.
    Load,
    /// Enter on `seen`, after `tries` failed entries.
    Enter
    {
        seen: HeaderWord,
        tries: u8,
    },
    /// Read the slot's object.
    ReadObject
    {
        locked: bool,
    },
    /// Pin `obj`.
    Pin
    {
        obj: u8,
        locked: bool,
    },
    /// Leave the section, holding the pin on `obj`.
    Exit
    {
        obj: u8,
    },
    /// The fallback: take the `CSpace` lock.
    Lock,
    /// The fallback: set the held bit and decide on the word it leaves.
    Hold,
    /// The fallback, the count full: load the word and decide again.
    HeldLoad
    {
        lost: u8,
    },
    /// The fallback: enter on `seen` and clear the held bit, after `lost`
    /// failed entries.
    HeldEnter
    {
        seen: HeaderWord,
        lost: u8,
    },
    /// The fallback, the handle stale: clear the held bit.
    Unhold,
    /// The fallback: release the lock, inside the section or not.
    Unlock
    {
        inside: bool,
    },
    /// Drop the pin on `obj`.
    Drop
    {
        obj: u8,
    },
    Done,
}

impl Lookup
{
    /// Inside the read section, counted in the word.
    fn inside(self, p: Protocol) -> bool
    {
        match self
        {
            Self::ReadObject { locked } | Self::Pin { locked, .. } =>
            {
                !(locked && p == Protocol::FallbackOutsideSection)
            }
            Self::Unlock { inside } => inside && p != Protocol::FallbackOutsideSection,
            Self::Exit { .. } => true,
            Self::Load
            | Self::Enter { .. }
            | Self::Lock
            | Self::Hold
            | Self::HeldLoad { .. }
            | Self::HeldEnter { .. }
            | Self::Unhold
            | Self::Drop { .. }
            | Self::Done => false,
        }
    }
}

/// Where the writer is: a free, then a fill of the slot it freed.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Writer
{
    Close,
    Drain,
    Clear,
    FillObject,
    FillPublish,
    Done,
}

/// Where the in-flight pin's writer is.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Pinner
{
    Set,
    Clear,
    Done,
}

/// The release of the freed slot's reference.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Reference
{
    Held,
    /// The free cleared the slot and has yet to release its reference.
    Owed,
    Released,
}

/// One state of the actors and the memory they share.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct State
{
    word: HeaderWord,
    /// The slot's object field.
    object: u8,
    /// The count words of A and B.
    counts: [u32; 2],
    /// The lookup that holds the `CSpace` lock.
    lock: Option<usize>,
    /// Further lookups inside, which only leave.
    others: u32,
    /// The generation of each lookup's handle.
    handles: [u32; READERS],
    lookups: [Lookup; READERS],
    writer: Writer,
    reference: Reference,
    pinner: Pinner,
    marks: Marks,
}

impl State
{
    /// The slot holding A at generation 0, lookups of `handles` starting at
    /// `at`, and the in-flight pin's writer at `pinner` (`Pinner::Done`
    /// leaves it out).
    fn start(handles: [u32; READERS], at: [Lookup; READERS], pinner: Pinner) -> Self
    {
        Self {
            word: occupied_word(0),
            object: A,
            counts: [1, 0],
            lock: None,
            others: 0,
            handles,
            lookups: at,
            writer: Writer::Close,
            reference: Reference::Held,
            pinner,
            marks: Marks(0),
        }
    }

    /// The same with every place of the reader count taken by a lookup that
    /// only leaves.
    fn full(mut self) -> Self
    {
        self.others = READERS_MAX;
        for _ in 0..READERS_MAX
        {
            let seen = self.word;
            self.header(|h| h.try_enter(seen)).unwrap();
        }
        self
    }

    /// Run `f` on the slot's header, as the live word, and keep the word it
    /// leaves.
    fn header<T>(&mut self, f: impl FnOnce(&SlotHeader) -> T) -> T
    {
        let header = SlotHeader::new(self.word);
        let out = f(&header);
        self.word = header.load();
        out
    }

    /// The count word of `obj` (A or B).
    fn count(&mut self, obj: u8) -> &mut u32
    {
        &mut self.counts[usize::from(obj - 1)]
    }

    /// What a lookup of a `generation` handle does on `word` after `tries`
    /// failed entries (`SlotHeader::enter`).
    fn decide(&mut self, word: HeaderWord, generation: u32, tries: u8) -> Lookup
    {
        if tries == ENTER_TRIES
        {
            return Lookup::Lock;
        }
        if !word.resolves(generation)
        {
            self.marks.set(Marks::INVALID);
            return Lookup::Done;
        }
        if word.enterable()
        {
            Lookup::Enter { seen: word, tries }
        }
        else
        {
            Lookup::Lock
        }
    }

    /// What a lookup of the fallback does on `word` after `lost` failed
    /// entries (`SlotHeader::enter_held`).
    fn decide_held(&mut self, word: HeaderWord, generation: u32, lost: u8) -> Lookup
    {
        if !word.resolves(generation)
        {
            self.marks.set(Marks::HELD_INVALID);
            return Lookup::Unhold;
        }
        if word.readers() == READERS_MAX
        {
            self.marks.set(Marks::FULL);
            return Lookup::HeldLoad { lost };
        }
        Lookup::HeldEnter { seen: word, lost }
    }
}

/// One step of an actor: `None` when it cannot move.
type Step = Option<Result<State, Violation>>;

/// Run one step of lookup `i`.
fn lookup_step(p: Protocol, mut s: State, i: usize) -> Step
{
    let generation = *s.handles.get(i)?;
    let at = *s.lookups.get(i)?;
    let next = match at
    {
        Lookup::Load => s.decide(s.word, generation, 0),
        Lookup::Enter { seen, .. } if p == Protocol::EntryWithoutCompare =>
        {
            if !s.word.enterable() || s.word.identity() != seen.identity()
            {
                return Some(Err(Violation::EnteredStale));
            }
            s.header(SlotHeader::enter_unchecked);
            Lookup::ReadObject { locked: false }
        }
        Lookup::Enter { seen, tries } => match s.header(|h| h.try_enter(seen))
        {
            Ok(_) => Lookup::ReadObject { locked: false },
            Err(found) => s.decide(found, generation, tries + 1),
        },
        Lookup::ReadObject { locked } =>
        {
            if s.object != object_of(generation)
            {
                return Some(Err(Violation::TornSnapshot));
            }
            Lookup::Pin {
                obj: s.object,
                locked,
            }
        }
        Lookup::Pin { obj, locked } =>
        {
            if let Err(v) = pin(s.count(obj))
            {
                return Some(Err(v));
            }
            s.marks.set(
                if locked
                {
                    Marks::LOCKED_PIN
                }
                else
                {
                    Marks::PINNED
                },
            );
            if locked && p == Protocol::FallbackOutsideSection
            {
                s.lock = None;
                Lookup::Drop { obj }
            }
            else
            {
                Lookup::Exit { obj }
            }
        }
        Lookup::Exit { obj } =>
        {
            s.header(SlotHeader::exit);
            Lookup::Drop { obj }
        }
        Lookup::Drop { obj } =>
        {
            release(s.count(obj));
            Lookup::Done
        }
        Lookup::Done => return None,
        Lookup::Lock
        | Lookup::Hold
        | Lookup::HeldLoad { .. }
        | Lookup::HeldEnter { .. }
        | Lookup::Unhold
        | Lookup::Unlock { .. } => match fallback_step(p, &mut s, i, generation, at)?
        {
            Ok(next) => next,
            Err(v) => return Some(Err(v)),
        },
    };
    *s.lookups.get_mut(i)? = next;
    if s.lookups.iter().filter(|l| l.inside(p)).count() > 1
    {
        s.marks.set(Marks::SHARED);
    }
    Some(Ok(s))
}

/// Run one step of lookup `i` of the fallback, at `at`: `None` when it cannot
/// move, else where it goes.
fn fallback_step(
    p: Protocol,
    s: &mut State,
    i: usize,
    generation: u32,
    at: Lookup,
) -> Option<Result<Lookup, Violation>>
{
    let next = match at
    {
        Lookup::Lock =>
        {
            if s.lock.is_some()
            {
                return None;
            }
            s.lock = Some(i);
            if p != Protocol::FallbackOutsideSection
            {
                Lookup::Hold
            }
            else if s.word.resolves(generation)
            {
                Lookup::ReadObject { locked: true }
            }
            else
            {
                Lookup::Unlock { inside: false }
            }
        }
        Lookup::Hold =>
        {
            let word = s.header(SlotHeader::hold);
            s.decide_held(word, generation, 0)
        }
        // A turn of the loop that finds the count still full changes nothing:
        // the lookup cannot move until another leaves.
        Lookup::HeldLoad { .. }
            if s.word.resolves(generation) && s.word.readers() == READERS_MAX =>
        {
            return None;
        }
        Lookup::HeldLoad { lost } => s.decide_held(s.word, generation, lost),
        Lookup::HeldEnter { seen, .. } if p == Protocol::HeldEntryWithoutCompare =>
        {
            if s.word.closing() || s.word.identity() != seen.identity()
            {
                return Some(Err(Violation::EnteredStale));
            }
            s.header(SlotHeader::enter_unchecked);
            s.header(SlotHeader::unhold);
            Lookup::Unlock { inside: true }
        }
        Lookup::HeldEnter { seen, lost } => match s.header(|h| h.try_enter_held(seen))
        {
            Ok(_) => Lookup::Unlock { inside: true },
            Err(found) =>
            {
                assert!(
                    lost < HELD_LOSSES_MAX,
                    "a held entry lost to an entry: {s:?}"
                );
                s.decide_held(found, generation, lost + 1)
            }
        },
        Lookup::Unhold =>
        {
            s.header(SlotHeader::unhold);
            Lookup::Unlock { inside: false }
        }
        Lookup::Unlock { inside } =>
        {
            s.lock = None;
            if inside
            {
                Lookup::ReadObject { locked: true }
            }
            else
            {
                Lookup::Done
            }
        }
        Lookup::Load
        | Lookup::Enter { .. }
        | Lookup::ReadObject { .. }
        | Lookup::Pin { .. }
        | Lookup::Exit { .. }
        | Lookup::Drop { .. }
        | Lookup::Done => return None,
    };
    Some(Ok(next))
}

/// Run one step of the writer.
fn writer_step(p: Protocol, mut s: State) -> Step
{
    let object_first = p != Protocol::FillPublishesFirst;
    s.writer = match s.writer
    {
        Writer::Close =>
        {
            if p == Protocol::ReleaseFirst && s.reference == Reference::Held
            {
                release(s.count(A));
                s.reference = Reference::Released;
                return Some(Ok(s));
            }
            if p != Protocol::FreeWithoutClose
            {
                s.header(SlotHeader::close);
            }
            if p == Protocol::FreeWithoutDrain
            {
                Writer::Clear
            }
            else
            {
                Writer::Drain
            }
        }
        // One read of the word, as `SlotHeader::wait_drained` makes on each
        // turn of its loop: the writer cannot move while a reader is inside.
        Writer::Drain if s.word.readers() != 0 => return None,
        Writer::Drain => Writer::Clear,
        Writer::Clear =>
        {
            if s.word.readers() != 0
            {
                return Some(Err(Violation::ClearedUnderReader));
            }
            s.object = NONE;
            s.header(|h| h.publish(HeaderWord::null(1)));
            if s.reference == Reference::Held
            {
                s.reference = Reference::Owed;
            }
            if object_first
            {
                Writer::FillObject
            }
            else
            {
                Writer::FillPublish
            }
        }
        Writer::FillObject =>
        {
            s.object = B;
            *s.count(B) = 1;
            if object_first
            {
                Writer::FillPublish
            }
            else
            {
                Writer::Done
            }
        }
        Writer::FillPublish =>
        {
            s.header(|h| h.publish(occupied_word(1)));
            if s.reference == Reference::Owed
            {
                s.marks.set(Marks::FILLED_BEFORE_RELEASE);
            }
            if object_first
            {
                Writer::Done
            }
            else
            {
                Writer::FillObject
            }
        }
        Writer::Done => return None,
    };
    Some(Ok(s))
}

/// Release the freed slot's reference, once the slot is clear.
fn release_step(mut s: State) -> Step
{
    if s.reference != Reference::Owed
    {
        return None;
    }
    release(s.count(A));
    s.reference = Reference::Released;
    Some(Ok(s))
}

/// Run one step of the in-flight pin's writer.
fn pinner_step(mut s: State) -> Step
{
    s.pinner = match s.pinner
    {
        Pinner::Set =>
        {
            s.header(SlotHeader::pin);
            Pinner::Clear
        }
        Pinner::Clear =>
        {
            s.header(SlotHeader::unpin);
            Pinner::Done
        }
        Pinner::Done => return None,
    };
    Some(Ok(s))
}

/// Further lookups inside leave: two of a full count one at a time, then the
/// rest in one step, which keeps the states few.
fn others_step(mut s: State) -> Step
{
    if s.others == 0
    {
        return None;
    }
    let leaving = if s.others > READERS_MAX - 2
    {
        1
    }
    else
    {
        s.others
    };
    for _ in 0..leaving
    {
        s.header(SlotHeader::exit);
    }
    s.others -= leaving;
    Some(Ok(s))
}

/// The invariants every reachable state keeps: the word counts exactly the
/// lookups inside; no lookup inside is ever unable to move, so a drain waits
/// at most the rest of each read section that began before the close; and the
/// held bit is set only while a lookup of the fallback holds the lock.
fn assert_state(p: Protocol, s: &State)
{
    let inside = s.lookups.iter().filter(|l| l.inside(p)).count();
    assert_eq!(
        s.word.readers() as usize,
        inside + s.others as usize,
        "the word miscounts its readers: {s:?}"
    );
    for (i, l) in s.lookups.iter().enumerate()
    {
        assert!(
            !l.inside(p) || lookup_step(p, *s, i).is_some(),
            "a lookup inside its read section cannot move: {s:?}"
        );
    }
    assert!(
        !s.word.held() || s.lock.is_some(),
        "the held bit outlived its lookup: {s:?}"
    );
}

/// Walk every schedule from `start`: the first violation found, and the final
/// states.
fn search(p: Protocol, start: State) -> (Option<Violation>, Vec<State>)
{
    let mut seen = HashSet::new();
    let mut finals = Vec::new();
    let mut stack = vec![start];
    while let Some(s) = stack.pop()
    {
        if !seen.insert(s)
        {
            continue;
        }
        assert_state(p, &s);
        let steps = (0..READERS).map(|i| lookup_step(p, s, i)).chain([
            writer_step(p, s),
            release_step(s),
            pinner_step(s),
            others_step(s),
        ]);
        let mut moved = false;
        for step in steps.flatten()
        {
            moved = true;
            match step
            {
                Ok(next) => stack.push(next),
                Err(v) => return (Some(v), finals),
            }
        }
        if !moved
        {
            finals.push(s);
        }
    }
    (None, finals)
}

/// Search every schedule of the kernel's protocol from `start`: none breaks
/// it, and each ends with every actor done, the lock free, the word open and
/// unread, and every reference accounted for. Returns the final states.
fn clean_finals(start: State) -> Vec<State>
{
    let (violation, finals) = search(Protocol::Kernel, start);
    assert_eq!(violation, None);
    assert_ne!(finals.len(), 0, "no schedule ended");
    for s in &finals
    {
        assert!(
            s.lookups.iter().all(|l| *l == Lookup::Done)
                && s.writer == Writer::Done
                && s.reference == Reference::Released
                && s.pinner == Pinner::Done,
            "a schedule stopped with an actor stuck: {s:?}"
        );
        assert_eq!(s.lock, None);
        assert_eq!(
            (s.word, s.object, s.counts),
            (occupied_word(1), B, [0, 1]),
            "{s:?}"
        );
    }
    finals
}

/// Whether some final state did what `mark` names.
fn some(finals: &[State], mark: u8) -> bool
{
    finals.iter().any(|s| s.marks.has(mark))
}

/// The violation `p` reaches with lookups of `handles` starting at `at`.
fn violation(p: Protocol, handles: [u32; READERS], at: [Lookup; READERS]) -> Option<Violation>
{
    search(p, State::start(handles, at, Pinner::Done)).0
}

/// Every lookup starting without the lock.
const FAST: [Lookup; READERS] = [Lookup::Load; READERS];

// Defect guarded: a lookup that pins a freed object, or reads a snapshot that
// mixes the slot's contents before a free and after the fill that reuses it,
// beside a free, a fill and the in-flight pin.
#[test]
fn lookups_pin_live_objects_through_a_free_and_a_refill()
{
    let finals = clean_finals(State::start([0, 1], FAST, Pinner::Set));
    // Not vacuous: lookups pin, find their handle stale, and the fill comes
    // before the release in some schedule.
    assert!(some(&finals, Marks::PINNED));
    assert!(some(&finals, Marks::INVALID));
    assert!(some(&finals, Marks::FILLED_BEFORE_RELEASE));
}

// Defect guarded: a drain that returns while a second reader is still inside.
#[test]
fn a_free_drains_every_reader_inside()
{
    let finals = clean_finals(State::start([0, 0], FAST, Pinner::Done));
    assert!(
        some(&finals, Marks::SHARED),
        "two lookups share the read section"
    );
}

// Defect guarded: a lookup of the fallback that relies on the CSpace lock to
// keep frees out, which take no such lock: it must enter on the word it
// decided on, and leave no held bit in a slot freed or refilled under it.
#[test]
fn a_fallback_beside_a_free_pins_live_objects_and_leaves_no_held_bit()
{
    for handles in [[0, 0], [0, 1], [1, 0], [1, 1]]
    {
        for at in [[Lookup::Lock; READERS], [Lookup::Lock, Lookup::Load]]
        {
            let finals = clean_finals(State::start(handles, at, Pinner::Set));
            assert!(some(&finals, Marks::LOCKED_PIN));
            assert!(some(&finals, Marks::HELD_INVALID));
        }
    }
}

// Defect guarded: a fallback that never enters a slot whose reader count is
// full, or that a free cannot get past.
#[test]
fn a_fallback_enters_once_a_place_is_free_of_a_full_count()
{
    let finals = clean_finals(State::start([0, 0], FAST, Pinner::Done).full());
    assert!(
        finals
            .iter()
            .any(|s| { s.marks.has(Marks::FULL) && s.marks.has(Marks::LOCKED_PIN) })
    );
    assert!(some(&finals, Marks::HELD_INVALID));
}

// Defect guarded: an entry that adds a reader without comparing the word, so
// a lookup enters a slot closed, emptied or refilled after it read the word.
#[test]
fn an_entry_without_the_compare_enters_a_stale_slot()
{
    let v = violation(Protocol::EntryWithoutCompare, [0, 1], FAST);
    assert_eq!(v, Some(Violation::EnteredStale));
}

// Defect guarded: the same entry made by the fallback under the CSpace lock.
#[test]
fn a_held_entry_without_the_compare_enters_a_stale_slot()
{
    let at = [Lookup::Lock; READERS];
    let v = violation(Protocol::HeldEntryWithoutCompare, [0, 1], at);
    assert_eq!(v, Some(Violation::EnteredStale));
}

// Defect guarded: a fallback that reads the slot under the CSpace lock alone.
#[test]
fn a_fallback_outside_the_section_reads_a_freed_slot()
{
    let at = [Lookup::Lock; READERS];
    let v = violation(Protocol::FallbackOutsideSection, [0, 0], at);
    assert!(
        matches!(v, Some(Violation::TornSnapshot | Violation::PinOnDead)),
        "{v:?}"
    );
}

// Defect guarded: a free that releases the slot's reference before it closes
// the slot, so a lookup pins an object whose count has reached zero.
#[test]
fn a_release_before_the_close_lets_a_lookup_pin_a_dead_object()
{
    let v = violation(Protocol::ReleaseFirst, [0, 0], FAST);
    assert_eq!(v, Some(Violation::PinOnDead));
}

// Defect guarded: a free that drains without closing, so a lookup enters
// after the drain and is inside at the clear.
#[test]
fn a_free_without_the_close_clears_under_a_reader()
{
    let v = violation(Protocol::FreeWithoutClose, [0, 1], FAST);
    assert_eq!(v, Some(Violation::ClearedUnderReader));
}

// Defect guarded: a free that closes and clears without waiting for the
// lookups inside.
#[test]
fn a_free_without_the_drain_clears_under_a_reader()
{
    let v = violation(Protocol::FreeWithoutDrain, [0, 1], FAST);
    assert_eq!(v, Some(Violation::ClearedUnderReader));
}

// Defect guarded: a fill that publishes the word before it writes the object,
// so a lookup of the new handle reads the old object field.
#[test]
fn a_fill_that_publishes_first_tears_the_snapshot()
{
    let v = violation(Protocol::FillPublishesFirst, [0, 1], FAST);
    assert_eq!(v, Some(Violation::TornSnapshot));
}
