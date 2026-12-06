// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/lookup_model.rs

//! Every interleaving of capability lookups with the writers of the slot they
//! resolve, enumerated over the real reference-count operations
//! ([`KernelObjectHeader::inc_ref`] and [`KernelObjectHeader::dec_ref`]).
//!
//! The model checks the pin invariant of
//! core/kernel/docs/capability-internals.md § Kernel Object Reference
//! Counting under two protocols. The kernel's is the header protocol
//! ([`HeaderProtocol::Pick`], § Lockless Lookup): a lookup enters the slot's
//! read section with a compare-and-swap on an occupied, unclosed header word of
//! the handle's generation, reads the slot and takes its pin inside the
//! section, and every free closes the slot, waits for the readers inside to
//! leave and clears it before it releases the slot's reference. The locked
//! protocol ([`Protocol::Present`]) is the lookup's fallback when it cannot
//! enter: it resolves the slot and takes its pin under the `CSpace` lock, and
//! every free clears the slot under that lock before it releases the slot's
//! reference. Under either, no pin lands on an object whose last reference is
//! gone, and a writer that checks the object's count and frees in the same
//! hold frees only while no pin it did not count is held. Each known wrong
//! order breaks one of the two, and the model finds the schedule that does.
//!
//! One slot, holding one reference on its object, is resolved by two lookups
//! while one writer frees it, or checks the count and frees it only when the
//! slot's reference is the only one. The search is a depth-first walk over the
//! states the actors reach, each step one atomic operation or one lock
//! acquisition or release, as the protocol makes them.

use core::sync::atomic::Ordering;
use std::collections::HashSet;

use crate::cap::object::{KernelObjectHeader, ObjectType, references_in};

/// The lookups in every schedule.
const READERS: usize = 2;

/// How the lookups and the writer run under the locked protocol.
/// [`Protocol::Present`] is the kernel's lock fallback; every other value
/// moves one step to a known wrong place.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Protocol
{
    Present,
    /// A free releases the slot's reference before it clears the slot.
    ReleaseBeforeClear,
    /// A lookup reads the slot and takes its pin without the `CSpace` lock,
    /// while the free neither closes the slot nor waits for its readers:
    /// what the header protocol's close and drain exist to prevent.
    UnlockedLookup,
    /// A check-then-free writer frees in another hold than its check's.
    CheckInAnotherHold,
}

impl Protocol
{
    /// The lookup reads the slot and takes its pin under the `CSpace` lock.
    fn lookup_locks(self) -> bool
    {
        self != Self::UnlockedLookup
    }

    /// The free clears the slot before it releases the slot's reference.
    fn clear_before_release(self) -> bool
    {
        self != Self::ReleaseBeforeClear
    }

    /// A check-then-free writer frees in the hold that made the check.
    fn check_in_free_hold(self) -> bool
    {
        self != Self::CheckInAnotherHold
    }
}

/// What a schedule did, for the searches' checks that they are not vacuous.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Marks(u8);

impl Marks
{
    /// A lookup took a pin (on the fast path, under the header protocol).
    const PINNED: u8 = 1;
    /// A lookup took a pin on the lock path of the header protocol.
    const LOCKED_PIN: u8 = 1 << 1;
    /// Two lookups were inside one read section at once.
    const SHARED: u8 = 1 << 2;
    /// A lookup answered that its handle names no capability.
    const INVALID: u8 = 1 << 3;

    fn set(&mut self, mark: u8)
    {
        self.0 |= mark;
    }

    fn has(self, mark: u8) -> bool
    {
        self.0 & mark != 0
    }
}

/// Where one lookup is.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Reader
{
    /// About to take the `CSpace` lock.
    Lock,
    /// Read the slot.
    Read,
    /// The slot read occupied: take the pin.
    Pin,
    /// Release the lock, holding a pin or not.
    Unlock
    {
        pinned: bool,
    },
    /// Holding a pin: drop it.
    Drop,
    Done,
}

/// Which writer runs.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Kind
{
    /// Frees the slot (`SYS_CAP_DELETE` and every other free).
    Free,
    /// Reads the object's count, and frees the slot only when the slot's
    /// reference is the only one.
    CheckThenFree,
}

/// Where the writer is.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Writer
{
    Lock,
    /// Read the count (`Kind::CheckThenFree` only).
    Check,
    /// Release the lock between the check and the free (the wrong order).
    SplitUnlock,
    /// Make the slot empty.
    Clear,
    /// Release the slot's reference before the free takes the lock (the
    /// wrong order).
    ReleaseFirst,
    /// Take the lock for the clear after [`Writer::ReleaseFirst`] or
    /// [`Writer::SplitUnlock`].
    LockForClear,
    /// Release the lock; the reference is released after it when `release`.
    Unlock
    {
        release: bool,
    },
    /// Release the slot's reference.
    Release,
    Done,
}

/// Who holds the `CSpace` lock.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Holder
{
    Nobody,
    Reader(usize),
    Writer,
}

/// What a schedule broke.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Violation
{
    /// A pin was taken on an object whose count had reached zero.
    PinOnDead,
    /// A check-then-free writer freed the slot while a pin its check did not
    /// see was held.
    FreedUnderPin,
    /// A lookup read an object other than the one the slot held at the
    /// generation it resolved: its snapshot mixed two fills.
    TornSnapshot,
    /// A free cleared the slot while a lookup was inside its read section.
    ClearedUnderReader,
    /// A lookup entered a slot whose word changed after it decided on it:
    /// closed, emptied or filled again.
    EnteredStale,
}

/// One state of the actors and the memory they share.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct State
{
    lock: Holder,
    /// The slot holds its capability.
    occupied: bool,
    /// The object's count word.
    count: u32,
    readers: [Reader; READERS],
    kind: Kind,
    writer: Writer,
    /// The writer's check found the slot's reference the only one.
    sole: bool,
    /// What the schedule did.
    marks: Marks,
}

impl State
{
    fn start(p: Protocol, kind: Kind) -> Self
    {
        let writer = if kind == Kind::Free && !p.clear_before_release()
        {
            Writer::ReleaseFirst
        }
        else
        {
            Writer::Lock
        };
        Self {
            lock: Holder::Nobody,
            occupied: true,
            count: 1,
            readers: [Reader::Lock; READERS],
            kind,
            writer,
            sole: false,
            marks: Marks(0),
        }
    }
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

/// Take the lock `held` for `who`, or `None` when another holds it.
fn lock(held: &mut Holder, who: Holder) -> Option<()>
{
    (*held == Holder::Nobody).then(|| *held = who)
}

/// Run one step of lookup `i`: `None` when it cannot move.
fn reader_step(p: Protocol, mut s: State, i: usize) -> Option<Result<State, Violation>>
{
    let at = *s.readers.get(i)?;
    let next = match at
    {
        Reader::Lock if p.lookup_locks() =>
        {
            lock(&mut s.lock, Holder::Reader(i))?;
            Reader::Read
        }
        Reader::Lock => Reader::Read,
        Reader::Read if s.occupied => Reader::Pin,
        Reader::Read =>
        {
            s.marks.set(Marks::INVALID);
            Reader::Unlock { pinned: false }
        }
        Reader::Pin =>
        {
            if let Err(v) = pin(&mut s.count)
            {
                return Some(Err(v));
            }
            s.marks.set(Marks::PINNED);
            Reader::Unlock { pinned: true }
        }
        Reader::Unlock { pinned } =>
        {
            if p.lookup_locks()
            {
                s.lock = Holder::Nobody;
            }
            if pinned { Reader::Drop } else { Reader::Done }
        }
        Reader::Drop =>
        {
            release(&mut s.count);
            Reader::Done
        }
        Reader::Done => return None,
    };
    *s.readers.get_mut(i)? = next;
    Some(Ok(s))
}

/// Run one step of the writer: `None` when it cannot move.
fn writer_step(p: Protocol, mut s: State) -> Option<Result<State, Violation>>
{
    s.writer = match s.writer
    {
        Writer::Lock =>
        {
            lock(&mut s.lock, Holder::Writer)?;
            match s.kind
            {
                Kind::Free => Writer::Clear,
                Kind::CheckThenFree => Writer::Check,
            }
        }
        Writer::Check =>
        {
            s.sole = references_in(s.count) == 1;
            if !s.sole
            {
                Writer::Unlock { release: false }
            }
            else if p.check_in_free_hold()
            {
                Writer::Clear
            }
            else
            {
                Writer::SplitUnlock
            }
        }
        Writer::SplitUnlock =>
        {
            s.lock = Holder::Nobody;
            Writer::LockForClear
        }
        Writer::Clear =>
        {
            if s.sole && references_in(s.count) != 1
            {
                return Some(Err(Violation::FreedUnderPin));
            }
            s.occupied = false;
            Writer::Unlock {
                release: p.clear_before_release(),
            }
        }
        Writer::ReleaseFirst =>
        {
            release(&mut s.count);
            Writer::LockForClear
        }
        Writer::LockForClear =>
        {
            lock(&mut s.lock, Holder::Writer)?;
            Writer::Clear
        }
        Writer::Unlock { release } =>
        {
            s.lock = Holder::Nobody;
            if release
            {
                Writer::Release
            }
            else
            {
                Writer::Done
            }
        }
        Writer::Release =>
        {
            release(&mut s.count);
            Writer::Done
        }
        Writer::Done => return None,
    };
    Some(Ok(s))
}

/// What a search over every schedule from one start found.
struct Search
{
    /// The first schedule that broke the protocol, as its trace of states,
    /// and what it broke.
    violation: Option<(Vec<State>, Violation)>,
    /// The final states reached, every actor done.
    finals: Vec<State>,
}

/// Walk every schedule from `start`.
fn search(p: Protocol, start: State) -> Search
{
    let mut seen = HashSet::new();
    let mut finals = Vec::new();
    let mut stack = vec![vec![start]];
    while let Some(trace) = stack.pop()
    {
        let Some(&s) = trace.last()
        else
        {
            continue;
        };
        if !seen.insert(s)
        {
            continue;
        }
        let steps = (0..READERS)
            .map(|i| reader_step(p, s, i))
            .chain(core::iter::once(writer_step(p, s)));
        let mut moved = false;
        for step in steps.flatten()
        {
            moved = true;
            match step
            {
                Ok(next) =>
                {
                    let mut longer = trace.clone();
                    longer.push(next);
                    stack.push(longer);
                }
                Err(v) =>
                {
                    return Search {
                        violation: Some((trace, v)),
                        finals,
                    };
                }
            }
        }
        if !moved
        {
            finals.push(s);
        }
    }
    Search {
        violation: None,
        finals,
    }
}

/// Every final state of a search that broke nothing: every actor done, the
/// lock free, the slot empty and the object's last reference released.
fn assert_clean_finals(found: &Search)
{
    for s in &found.finals
    {
        assert!(
            s.readers.iter().all(|r| *r == Reader::Done) && s.writer == Writer::Done,
            "a schedule stopped with an actor stuck: {s:?}"
        );
        assert_eq!(s.lock, Holder::Nobody, "a schedule ended holding the lock");
        if s.occupied
        {
            assert_eq!(s.count, 1, "a kept slot's reference was lost: {s:?}");
        }
        else
        {
            assert_eq!(s.count, 0, "an emptied slot's object leaked: {s:?}");
        }
    }
}

// Defect guarded: a lookup that pins an object whose last reference a
// concurrent free already released (a use after free through the pin).
#[test]
fn the_present_protocol_pins_no_dead_object()
{
    let p = Protocol::Present;
    let found = search(p, State::start(p, Kind::Free));
    assert_eq!(found.violation.as_ref().map(|(_, v)| *v), None);
    assert_clean_finals(&found);
    assert!(found.finals.iter().all(|s| !s.occupied));
    // Not vacuous: some schedule pins before the free, and some lookup finds
    // the slot already empty.
    assert!(found.finals.iter().any(|s| s.marks.has(Marks::PINNED)));
    assert!(found.finals.iter().any(|s| s.marks.has(Marks::INVALID)));
}

// Defect guarded: a free that releases the slot's reference before it
// clears the slot, which lets a lookup under the lock read the slot occupied
// after its object's count reached zero.
#[test]
fn a_release_before_the_clear_lets_a_lookup_pin_a_dead_object()
{
    let p = Protocol::ReleaseBeforeClear;
    let found = search(p, State::start(p, Kind::Free));
    assert_eq!(
        found.violation.as_ref().map(|(_, v)| *v),
        Some(Violation::PinOnDead)
    );
}

// Defect guarded: a lookup that reads the slot and pins its object without
// the CSpace lock, which a free can clear and release between.
#[test]
fn an_unlocked_lookup_pins_a_dead_object()
{
    let p = Protocol::UnlockedLookup;
    let found = search(p, State::start(p, Kind::Free));
    assert_eq!(
        found.violation.as_ref().map(|(_, v)| *v),
        Some(Violation::PinOnDead)
    );
}

// Defect guarded: a writer that decides on the object's count under the lock
// and frees while a pin taken after its check is held.
#[test]
fn the_present_protocol_keeps_a_check_then_free_exact()
{
    let p = Protocol::Present;
    let found = search(p, State::start(p, Kind::CheckThenFree));
    assert_eq!(found.violation.as_ref().map(|(_, v)| *v), None);
    assert_clean_finals(&found);
    // Not vacuous: some schedule frees, and some refuses because a pin was
    // held at the check.
    assert!(found.finals.iter().any(|s| !s.occupied));
    assert!(found.finals.iter().any(|s| s.occupied));
}

// Defect guarded: a check-then-free writer that releases the lock between
// its check and its free, so a lookup pins in between.
#[test]
fn a_check_in_another_hold_frees_under_a_pin()
{
    let p = Protocol::CheckInAnotherHold;
    let found = search(p, State::start(p, Kind::CheckThenFree));
    assert_eq!(
        found.violation.as_ref().map(|(_, v)| *v),
        Some(Violation::FreedUnderPin)
    );
}

// The header protocol: a lookup enters the slot's read section with one
// compare-exchange on the slot's header word (`SlotHeader::try_enter`), reads
// the slot and pins its object inside it, and leaves; after `ENTER_TRIES`
// failed entries, or on a slot that is closing or full, it takes the `CSpace`
// lock path above. A free takes the lock, closes the slot (`close`), waits
// until the readers inside have left, clears it, and releases the slot's
// reference after the lock. A fill writes the object under the lock and
// then publishes the word. The in-flight pin changes one bit of the word in
// place, at any time: the model runs it beside every other actor, which
// holds more schedules than `DERIVATION_LOCK` allows.
//
// The slot starts holding object A at generation 0; a free followed by a
// fill leaves object B at generation 1. Each lookup holds a handle of one
// generation, whose object is A at 0 and B at 1.

use crate::cap::slot::{CapTag, Rights};
use crate::cap::slot_header::{HeaderWord, SlotHeader};

/// Failed entries a lookup makes before it takes the lock path.
const ENTER_TRIES: u8 = 4;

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

/// How the header protocol's actors run. [`HeaderProtocol::Pick`] is the
/// protocol of core/kernel/docs/capability-internals.md; every other value
/// drops one of its steps.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum HeaderProtocol
{
    Pick,
    /// An entry adds a reader without comparing the word with the one the
    /// lookup decided on.
    EntryWithoutCompare,
    /// A free drains without closing the slot first.
    FreeWithoutClose,
    /// A free closes and clears without waiting for the readers inside.
    FreeWithoutDrain,
    /// A fill publishes the word before it writes the object.
    FillPublishesFirst,
    /// A check-then-free writer checks under the `CSpace` lock alone.
    CheckWithoutClose,
}

impl HeaderProtocol
{
    /// Whether writer `kind` closes the slot before its check or clear.
    fn closes(self, kind: Kind) -> bool
    {
        match kind
        {
            Kind::Free => self != Self::FreeWithoutClose,
            Kind::CheckThenFree => self != Self::CheckWithoutClose,
        }
    }

    /// Whether writer `kind` waits for the readers inside before its check or
    /// clear.
    fn drains(self, kind: Kind) -> bool
    {
        match kind
        {
            Kind::Free => self != Self::FreeWithoutDrain,
            Kind::CheckThenFree => self != Self::CheckWithoutClose,
        }
    }
}

/// Where one lookup of the header protocol is.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Lookup
{
    /// Load the word and decide on it, after `tries` failed entries.
    Load
    {
        tries: u8,
    },
    /// Enter on `seen`.
    Enter
    {
        seen: HeaderWord,
        tries: u8,
    },
    /// Inside the read section: read the slot's object.
    ReadObject,
    /// Inside: pin `obj`.
    Pin
    {
        obj: u8,
    },
    /// Inside: leave the section, holding the pin on `obj`.
    Exit
    {
        obj: u8,
    },
    /// The lock path: take the lock.
    LockPath,
    /// The lock path: read the word and the object.
    LockedRead,
    /// The lock path: pin `obj`.
    LockedPin
    {
        obj: u8,
    },
    /// The lock path: release the lock, holding a pin on `obj` unless it is
    /// [`NONE`].
    LockedUnlock
    {
        obj: u8,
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
    const fn inside(self) -> bool
    {
        matches!(
            self,
            Self::ReadObject | Self::Pin { .. } | Self::Exit { .. }
        )
    }
}

/// Where the header protocol's writer is.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Hw
{
    Lock,
    Close,
    Drain,
    /// Read the count (`Kind::CheckThenFree` only).
    Check,
    Clear,
    /// Open the slot again after a check that refused the free.
    Reopen,
    Unlock
    {
        release: bool,
    },
    Release,
    FillLock,
    FillObject,
    FillPublish,
    FillUnlock,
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

/// One state of the header protocol's actors and memory.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct HState
{
    word: HeaderWord,
    /// The slot's object field.
    object: u8,
    /// The count words of A and B.
    counts: [u32; 2],
    lock: Holder,
    /// The generation of each lookup's handle.
    handles: [u32; READERS],
    lookups: [Lookup; READERS],
    kind: Kind,
    writer: Hw,
    pinner: Pinner,
    /// The writer's check found the slot's reference the only one.
    sole: bool,
    marks: Marks,
}

impl HState
{
    /// The slot holding A at generation 0, lookups of `handles`, a writer of
    /// `kind`, and the in-flight pin's writer at `pinner` (`Pinner::Done`
    /// leaves it out).
    fn start(kind: Kind, handles: [u32; READERS], pinner: Pinner) -> Self
    {
        Self {
            word: occupied_word(0),
            object: A,
            counts: [1, 0],
            lock: Holder::Nobody,
            handles,
            lookups: [Lookup::Load { tries: 0 }; READERS],
            kind,
            writer: Hw::Lock,
            pinner,
            sole: false,
            marks: Marks(0),
        }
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
    /// failed entries.
    fn decide(&mut self, word: HeaderWord, generation: u32, tries: u8) -> Lookup
    {
        if word.tag() == CapTag::Null || word.generation() != generation
        {
            self.marks.set(Marks::INVALID);
            Lookup::Done
        }
        else if word.enterable() && tries < ENTER_TRIES
        {
            Lookup::Enter { seen: word, tries }
        }
        else
        {
            Lookup::LockPath
        }
    }
}

/// Run one step of lookup `i`: `None` when it cannot move.
fn lookup_step(p: HeaderProtocol, mut s: HState, i: usize) -> Option<Result<HState, Violation>>
{
    let generation = *s.handles.get(i)?;
    let at = *s.lookups.get(i)?;
    let next = match at
    {
        Lookup::Load { tries } => s.decide(s.word, generation, tries),
        Lookup::Enter { seen, tries } if p != HeaderProtocol::EntryWithoutCompare =>
        {
            match s.header(|h| h.try_enter(seen))
            {
                Ok(_) => Lookup::ReadObject,
                Err(found) => s.decide(found, generation, tries + 1),
            }
        }
        Lookup::Enter { seen, .. } =>
        {
            if !s.word.enterable() || s.word.identity() != seen.identity()
            {
                return Some(Err(Violation::EnteredStale));
            }
            s.header(SlotHeader::enter_unchecked);
            Lookup::ReadObject
        }
        Lookup::ReadObject =>
        {
            if s.object != object_of(generation)
            {
                return Some(Err(Violation::TornSnapshot));
            }
            Lookup::Pin { obj: s.object }
        }
        Lookup::Pin { obj } =>
        {
            if let Err(v) = pin(s.count(obj))
            {
                return Some(Err(v));
            }
            s.marks.set(Marks::PINNED);
            Lookup::Exit { obj }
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
        locked @ (Lookup::LockPath
        | Lookup::LockedRead
        | Lookup::LockedPin { .. }
        | Lookup::LockedUnlock { .. }) => match locked_step(&mut s, i, generation, locked)?
        {
            Ok(next) => next,
            Err(v) => return Some(Err(v)),
        },
    };
    *s.lookups.get_mut(i)? = next;
    if s.lookups.iter().filter(|l| l.inside()).count() > 1
    {
        s.marks.set(Marks::SHARED);
    }
    Some(Ok(s))
}

/// Run one step of lookup `i` on the lock path, at `at`: `None` when it
/// cannot move, else where it goes.
fn locked_step(
    s: &mut HState,
    i: usize,
    generation: u32,
    at: Lookup,
) -> Option<Result<Lookup, Violation>>
{
    let next = match at
    {
        Lookup::LockPath =>
        {
            lock(&mut s.lock, Holder::Reader(i))?;
            Lookup::LockedRead
        }
        Lookup::LockedRead =>
        {
            if s.word.tag() == CapTag::Null || s.word.generation() != generation
            {
                s.marks.set(Marks::INVALID);
                Lookup::LockedUnlock { obj: NONE }
            }
            else if s.object != object_of(generation)
            {
                return Some(Err(Violation::TornSnapshot));
            }
            else
            {
                Lookup::LockedPin { obj: s.object }
            }
        }
        Lookup::LockedPin { obj } =>
        {
            if let Err(v) = pin(s.count(obj))
            {
                return Some(Err(v));
            }
            s.marks.set(Marks::LOCKED_PIN);
            Lookup::LockedUnlock { obj }
        }
        Lookup::LockedUnlock { obj } =>
        {
            s.lock = Holder::Nobody;
            if obj == NONE
            {
                Lookup::Done
            }
            else
            {
                Lookup::Drop { obj }
            }
        }
        Lookup::Load { .. }
        | Lookup::Enter { .. }
        | Lookup::ReadObject
        | Lookup::Pin { .. }
        | Lookup::Exit { .. }
        | Lookup::Drop { .. }
        | Lookup::Done => return None,
    };
    Some(Ok(next))
}

/// Run one step of the header protocol's writer: `None` when it cannot move.
fn hwriter_step(p: HeaderProtocol, mut s: HState) -> Option<Result<HState, Violation>>
{
    let (closes, drains) = (p.closes(s.kind), p.drains(s.kind));
    let after_drain = match s.kind
    {
        Kind::Free => Hw::Clear,
        Kind::CheckThenFree => Hw::Check,
    };
    s.writer = match s.writer
    {
        Hw::Lock =>
        {
            lock(&mut s.lock, Holder::Writer)?;
            match (closes, drains)
            {
                (true, _) => Hw::Close,
                (false, true) => Hw::Drain,
                (false, false) => after_drain,
            }
        }
        Hw::Close =>
        {
            s.header(SlotHeader::close);
            if drains { Hw::Drain } else { after_drain }
        }
        Hw::Drain =>
        {
            // One read of the word, as `SlotHeader::wait_drained` makes on
            // each turn of its loop: the writer cannot move while a reader is
            // inside.
            if s.word.readers() != 0
            {
                return None;
            }
            after_drain
        }
        Hw::Check =>
        {
            s.sole = references_in(s.counts[0]) == 1;
            match (s.sole, closes)
            {
                (true, _) => Hw::Clear,
                (false, true) => Hw::Reopen,
                (false, false) => Hw::Unlock { release: false },
            }
        }
        Hw::Clear =>
        {
            if s.word.readers() != 0
            {
                return Some(Err(Violation::ClearedUnderReader));
            }
            if s.sole && references_in(s.counts[0]) != 1
            {
                return Some(Err(Violation::FreedUnderPin));
            }
            s.object = NONE;
            s.header(|h| h.publish(HeaderWord::null(1)));
            Hw::Unlock { release: true }
        }
        Hw::Reopen =>
        {
            s.header(SlotHeader::reopen);
            Hw::Unlock { release: false }
        }
        Hw::Unlock { release } =>
        {
            s.lock = Holder::Nobody;
            if release { Hw::Release } else { Hw::Done }
        }
        Hw::Release =>
        {
            release(s.count(A));
            if s.kind == Kind::Free
            {
                Hw::FillLock
            }
            else
            {
                Hw::Done
            }
        }
        Hw::Done => return None,
        fill @ (Hw::FillLock | Hw::FillObject | Hw::FillPublish | Hw::FillUnlock) =>
        {
            fill_step(p, &mut s, fill)?
        }
    };
    Some(Ok(s))
}

/// Run one step of the fill that follows a free, at `at`: `None` when it
/// cannot move, else where it goes.
fn fill_step(p: HeaderProtocol, s: &mut HState, at: Hw) -> Option<Hw>
{
    let object_first = p != HeaderProtocol::FillPublishesFirst;
    Some(match at
    {
        Hw::FillLock =>
        {
            lock(&mut s.lock, Holder::Writer)?;
            if object_first
            {
                Hw::FillObject
            }
            else
            {
                Hw::FillPublish
            }
        }
        Hw::FillObject =>
        {
            s.object = B;
            *s.count(B) = 1;
            if object_first
            {
                Hw::FillPublish
            }
            else
            {
                Hw::FillUnlock
            }
        }
        Hw::FillPublish =>
        {
            s.header(|h| h.publish(occupied_word(1)));
            if object_first
            {
                Hw::FillUnlock
            }
            else
            {
                Hw::FillObject
            }
        }
        Hw::FillUnlock =>
        {
            s.lock = Holder::Nobody;
            Hw::Done
        }
        Hw::Lock
        | Hw::Close
        | Hw::Drain
        | Hw::Check
        | Hw::Clear
        | Hw::Reopen
        | Hw::Unlock { .. }
        | Hw::Release
        | Hw::Done => return None,
    })
}

/// Run one step of the in-flight pin's writer: `None` when it is done.
fn pinner_step(mut s: HState) -> Option<Result<HState, Violation>>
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

/// The invariants every reachable state keeps: the word counts exactly the
/// lookups inside, and no lookup inside is ever unable to move, so a drain
/// waits at most the rest of each read section that began before the close.
fn assert_state(p: HeaderProtocol, s: &HState)
{
    let inside = s.lookups.iter().filter(|l| l.inside()).count();
    assert_eq!(
        s.word.readers() as usize,
        inside,
        "the word miscounts its readers: {s:?}"
    );
    for (i, l) in s.lookups.iter().enumerate()
    {
        assert!(
            !l.inside() || lookup_step(p, *s, i).is_some(),
            "a lookup inside its read section cannot move: {s:?}"
        );
    }
}

/// Walk every schedule of the header protocol from `start`: the first
/// violation found, and the final states.
fn search_header(p: HeaderProtocol, start: HState) -> (Option<Violation>, Vec<HState>)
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
        let steps = (0..READERS)
            .map(|i| lookup_step(p, s, i))
            .chain([hwriter_step(p, s), pinner_step(s)]);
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

/// Every final state of a clean header-protocol search: every actor done, the
/// lock free, the word open and unread, and every reference accounted for.
fn assert_clean_header_finals(finals: &[HState])
{
    assert_ne!(finals.len(), 0, "no schedule ended");
    for s in finals
    {
        assert!(
            s.lookups.iter().all(|l| *l == Lookup::Done)
                && s.writer == Hw::Done
                && s.pinner == Pinner::Done,
            "a schedule stopped with an actor stuck: {s:?}"
        );
        assert_eq!(s.lock, Holder::Nobody);
        assert!(
            !s.word.closing() && !s.word.pinned() && s.word.readers() == 0,
            "{s:?}"
        );
        let expect = match (s.kind, s.word.tag())
        {
            (Kind::Free, _) => (occupied_word(1), B, [0, 1]),
            (Kind::CheckThenFree, CapTag::Null) => (HeaderWord::null(1), NONE, [0, 0]),
            (Kind::CheckThenFree, _) => (occupied_word(0), A, [1, 0]),
        };
        assert_eq!((s.word, s.object, s.counts), expect, "{s:?}");
    }
}

/// The violation the header protocol `p` reaches from `start`.
fn header_violation(p: HeaderProtocol, start: HState) -> Option<Violation>
{
    search_header(p, start).0
}

// Defect guarded: a lookup that pins a freed object, or reads a snapshot that
// mixes the slot's contents before a free and after the fill that reuses it,
// beside a free, a fill and the in-flight pin.
#[test]
fn the_header_protocol_pins_live_objects_through_a_free_and_a_refill()
{
    let start = HState::start(Kind::Free, [0, 1], Pinner::Set);
    let (violation, finals) = search_header(HeaderProtocol::Pick, start);
    assert_eq!(violation, None);
    assert_clean_header_finals(&finals);
    // Not vacuous: lookups pin on the fast path and find their handle stale.
    assert!(finals.iter().any(|s| s.marks.has(Marks::PINNED)));
    assert!(finals.iter().any(|s| s.marks.has(Marks::INVALID)));
}

// Defect guarded: a drain that returns while a second reader is still inside.
#[test]
fn the_header_protocol_drains_every_reader_inside()
{
    let start = HState::start(Kind::Free, [0, 0], Pinner::Done);
    let (violation, finals) = search_header(HeaderProtocol::Pick, start);
    assert_eq!(violation, None);
    assert_clean_header_finals(&finals);
    assert!(
        finals.iter().any(|s| s.marks.has(Marks::SHARED)),
        "two lookups share the read section"
    );
}

// Defect guarded: a writer that decides on the count and frees while a pin
// taken on the fast path after its check is held.
#[test]
fn the_header_protocol_keeps_a_check_then_free_exact()
{
    let start = HState::start(Kind::CheckThenFree, [0, 0], Pinner::Set);
    let (violation, finals) = search_header(HeaderProtocol::Pick, start);
    assert_eq!(violation, None);
    assert_clean_header_finals(&finals);
    // Not vacuous: some schedule frees, some refuses, and a lookup that met
    // the closed slot pins on the lock path after the refusal reopens it.
    assert!(finals.iter().any(|s| s.word.tag() == CapTag::Null));
    assert!(finals.iter().any(|s| s.word.tag() != CapTag::Null));
    assert!(finals.iter().any(|s| s.marks.has(Marks::LOCKED_PIN)));
}

// Defect guarded: an entry that adds a reader without comparing the word, so
// a lookup enters a slot closed, emptied or refilled after it read the word.
#[test]
fn an_entry_without_the_compare_enters_a_stale_slot()
{
    let start = HState::start(Kind::Free, [0, 1], Pinner::Done);
    let v = header_violation(HeaderProtocol::EntryWithoutCompare, start);
    assert_eq!(v, Some(Violation::EnteredStale));
}

// Defect guarded: a free that drains without closing, so a lookup enters
// after the drain and is inside at the clear.
#[test]
fn a_free_without_the_close_clears_under_a_reader()
{
    let start = HState::start(Kind::Free, [0, 1], Pinner::Done);
    let v = header_violation(HeaderProtocol::FreeWithoutClose, start);
    assert_eq!(v, Some(Violation::ClearedUnderReader));
}

// Defect guarded: a free that closes and clears without waiting for the
// lookups inside.
#[test]
fn a_free_without_the_drain_clears_under_a_reader()
{
    let start = HState::start(Kind::Free, [0, 1], Pinner::Done);
    let v = header_violation(HeaderProtocol::FreeWithoutDrain, start);
    assert_eq!(v, Some(Violation::ClearedUnderReader));
}

// Defect guarded: a fill that publishes the word before it writes the object,
// so a lookup of the new handle reads the old object field.
#[test]
fn a_fill_that_publishes_first_tears_the_snapshot()
{
    let start = HState::start(Kind::Free, [0, 1], Pinner::Done);
    let v = header_violation(HeaderProtocol::FillPublishesFirst, start);
    assert_eq!(v, Some(Violation::TornSnapshot));
}

// Defect guarded: a check-then-free hold that checks under the CSpace lock
// alone, which the fast path does not take, so a lookup pins after the check.
#[test]
fn a_check_without_the_close_frees_under_a_pin()
{
    let start = HState::start(Kind::CheckThenFree, [0, 0], Pinner::Done);
    let v = header_violation(HeaderProtocol::CheckWithoutClose, start);
    assert!(
        matches!(
            v,
            Some(Violation::FreedUnderPin | Violation::ClearedUnderReader)
        ),
        "{v:?}"
    );
}
