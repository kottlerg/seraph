// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/owed/model.rs

//! Every interleaving of the paths that take a capability off the derivation tree,
//! enumerated over the real count ([`Releases`]), the real rule for what a batch
//! owes ([`Batch::put`]) and the real order in which it is settled
//! ([`Owed::settle`](super::Owed::settle)): a revoke with its batches and its
//! waits, a derive with its burials, the reaper, a delete, a move, a call's
//! message, and the teardown of a `CSpace` (core/kernel/docs/capability-internals.md
//! § What a Leaving Capability Owes).
//!
//! A hold of `DERIVATION_LOCK` is one step, since the paths meet nowhere else but
//! in the count; so is each act after it, and each poll of a wait. The capabilities
//! are all below the revoke's own, and those are of two kinds: a device capability
//! with a mapping made through it, which goes with its object's last reference, and
//! a Receive capability with a receive waiting that came through it, which a cut
//! ends. How a cut ends every receive a call could find is `ipc::recv_park`'s
//! model.
//!
//! The checked properties: when a revoke answers 0, no mapping and no receive made
//! through a capability below its own is left, and when a delete does, none made
//! through its capability, but for the mapping of one that a move took on to
//! another slot, which lives on there; what is done while the count is raised is never a wake
//! or the release of what its freer made itself; no cut and no release of a device
//! capability is left to do with the count not raised; an endpoint counts the
//! slots that are open to a receive; and no state but a final one has no step.

use core::cell::RefCell;
use core::mem::ManuallyDrop;
use core::ptr::NonNull;
use core::sync::atomic::Ordering::Relaxed;
use std::collections::{BTreeSet, HashSet};

use super::{Act, Batch, By, Others, Releases, UnderWay};
use crate::cap::drain::names_device;
use crate::cap::freed_ref::{FreedRef, Receives};
use crate::cap::object::KernelObjectHeader;
use crate::cap::slot::CapTag::{self, Endpoint, Mmio};
use crate::cap::slot_header::Origin;

const MAPPING_LEFT: &str = "a revoke or a delete answered 0 with a mapping left";
const RECEIVE_LEFT: &str = "a revoke or a delete answered 0 with a receive left";
const UNBOUNDED: &str = "counted work that a client sizes";
const UNCOUNTED: &str = "work that an answer waits for is not counted";
const MISCOUNTED: &str = "an endpoint counts a closed slot, or misses an open one";
const STUCK: &str = "no agent has a step left and one has not ended";

/// The kernel's protocol, or a known wrong form of it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Protocol
{
    Kernel,
    /// A delete of a buried slot leaves it for the reaper.
    BuriedDeleteLeaves,
    /// A burial leaves its slot counted at its object.
    BurialCounted,
    /// A delete tears a device capability's object down within the count as an own
    /// one's, with whatever that leaves unreferenced.
    OwnDeviceInCount,
    /// The receivers are woken within the count.
    WakesInCount,
    /// A delete or a move of a Receive capability is not counted.
    EndsUncounted,
    /// A move of a device capability is not counted.
    MovedDeviceUncounted,
    /// A revoke does not wait for the slots that derives buried.
    BurialsNotAwaited,
    /// A delete that finds its slot empty answers at once.
    EmptyDeleteAnswers,
}

/// Where a slot stands.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum At
{
    Linked,
    /// Its burial's number.
    Buried(u64),
    /// Out of the tree with its dying `CSpace`, which has yet to release it, and
    /// whether it was buried.
    Drained(bool),
    Free,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Slot
{
    at: At,
    object: u8,
    /// A receive that came through it waits.
    receive: bool,
    /// A move took the capability on to another slot.
    moved: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Object
{
    tag: CapTag,
    references: u8,
    /// The slots it counts.
    counts: u8,
    /// A device's: a mapping made through its capability is in place.
    mapped: bool,
}

/// One act that an agent has left to do.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Do
{
    Cut(u8),
    /// Lower the count of the phase, even or odd.
    Uncount(u8),
    Wake,
    Release
    {
        object: u8,
        own: bool,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Role
{
    Revoke,
    /// Derive from this slot.
    Derive(usize),
    Reaper,
    Delete(usize),
    Move(usize),
    /// Send this slot's capability with a call.
    Call(usize),
    /// The teardown of the `CSpace` of the first two slots.
    Teardown,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Pc
{
    /// The hold numbered this, of those of the role.
    Hold(u8),
    /// Wait for the others, then answer.
    Wait(Others),
    Answer,
    Done,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct Agent
{
    role: Role,
    /// The acts of its last hold still to do, before what `pc` says.
    todo: Vec<Do>,
    pc: Pc,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct State
{
    slots: Vec<Slot>,
    objects: Vec<Object>,
    agents: Vec<Agent>,
    /// The words of [`Releases`].
    phase: u64,
    under_way: [u32; 2],
    burials: u64,
    /// The revoke is one that derives pay towards.
    listed: bool,
    /// The last burial the revoke waits for, once its tree was empty.
    until: Option<u64>,
}

/// The fake address of object `n`: compared, never dereferenced.
fn fake(n: u8) -> NonNull<KernelObjectHeader>
{
    NonNull::new(core::ptr::without_provenance_mut((usize::from(n) + 1) * 64)).unwrap()
}

impl State
{
    /// Slots of capabilities of the types `slots`, those of `Endpoint` on one
    /// endpoint, and an agent for each of `roles`.
    fn new(slots: &[CapTag], roles: &[Role]) -> Self
    {
        let mut this = Self {
            slots: Vec::new(),
            objects: Vec::new(),
            agents: roles
                .iter()
                .map(|&role| Agent {
                    role,
                    todo: Vec::new(),
                    pc: Pc::Hold(0),
                })
                .collect(),
            phase: 0,
            under_way: [0; 2],
            burials: 0,
            listed: false,
            until: None,
        };
        let endpoint = this.object(Endpoint);
        for &tag in slots
        {
            let device = names_device(tag);
            let object = if device { this.object(tag) } else { endpoint };
            let at = this.link(object);
            this.slots[at].receive = !device;
        }
        this
    }

    /// A new object no slot names, of a capability of type `tag`: a device's is
    /// mapped.
    fn object(&mut self, tag: CapTag) -> u8
    {
        self.objects.push(Object {
            tag,
            references: 0,
            counts: 0,
            mapped: names_device(tag),
        });
        u8::try_from(self.objects.len() - 1).unwrap()
    }

    /// Link a new slot that names `object`.
    fn link(&mut self, object: u8) -> usize
    {
        let named = &mut self.objects[usize::from(object)];
        named.references += 1;
        named.counts += 1;
        self.slots.push(Slot {
            at: At::Linked,
            object,
            receive: false,
            moved: false,
        });
        self.slots.len() - 1
    }

    /// Run `f` on a real count that stands where this one does, and keep what it
    /// leaves.
    fn real<R>(&mut self, f: impl FnOnce(&Releases) -> R) -> R
    {
        let releases = Releases::new();
        releases.phase.store(self.phase, Relaxed);
        for (count, &n) in releases.under_way.iter().zip(&self.under_way)
        {
            count.store(n, Relaxed);
        }
        let out = f(&releases);
        self.phase = releases.phase.load(Relaxed);
        self.under_way = [0, 1].map(|i: usize| releases.under_way[i].load(Relaxed));
        out
    }

    /// Take slot `s` off its object's count, unless its burial did, and return
    /// whether it was the last.
    fn uncount(&mut self, s: usize) -> bool
    {
        let slot = self.slots[s];
        let object = &mut self.objects[usize::from(slot.object)];
        if matches!(slot.at, At::Linked | At::Drained(false))
        {
            object.counts -= 1;
        }
        object.counts == 0
    }

    /// Free slot `s` into `batch`, as `CSpace::free_slot` does.
    fn free(&mut self, s: usize, batch: &mut Batch<'_>)
    {
        let last = self.uncount(s);
        let slot = &mut self.slots[s];
        slot.at = At::Free;
        let tag = self.objects[usize::from(slot.object)].tag;
        let receives = Receives {
            used: slot.receive,
            last: last && tag == Endpoint,
        };
        batch.put(FreedRef::new(fake(slot.object), receives, Origin::Own), tag);
    }

    /// What the hold that filled `batch` leaves to do.
    fn end_hold(&mut self, p: Protocol, by: By, batch: Batch<'_>) -> Vec<Do>
    {
        let object = |at: NonNull<KernelObjectHeader>| u8::try_from(at.addr().get() / 64 - 1);
        let todo = RefCell::new(Vec::new());
        let release = |freed: FreedRef| {
            let mut todo = todo.borrow_mut();
            if freed.receives().used
            {
                todo.push(Do::Wake);
            }
            todo.push(Do::Release {
                object: object(freed.object()).unwrap(),
                own: freed.origin() == Origin::Own,
            });
        };
        self.real(|releases| {
            let act = |act: Act<'_>| {
                let next = match act
                {
                    Act::Cut(freed) => Do::Cut(object(freed.object()).unwrap()),
                    Act::Release(freed) => return release(freed),
                    Act::Settled(count) =>
                    {
                        let count = ManuallyDrop::new(count);
                        let odd = core::ptr::eq(count.0, &raw const releases.under_way[1]);
                        Do::Uncount(u8::from(odd))
                    }
                };
                todo.borrow_mut().push(next);
            };
            batch.close(releases).settle(act, release);
        });
        let mut todo = todo.into_inner();
        self.weaken(p, by, &mut todo);
        todo
    }

    /// Change `todo`, what a hold of `by` left to do, into the wrong form `p`.
    fn weaken(&mut self, p: Protocol, by: By, todo: &mut Vec<Do>)
    {
        let Some(at) = todo.iter().position(|act| matches!(act, Do::Uncount(_)))
        else
        {
            return;
        };
        let cuts = todo.iter().any(|act| matches!(act, Do::Cut(_)));
        match p
        {
            Protocol::WakesInCount =>
            {
                let count = todo.remove(at);
                todo.push(count);
            }
            Protocol::OwnDeviceInCount if by == By::Delete =>
            {
                for act in &mut todo[..at]
                {
                    if let Do::Release { own, .. } = act
                    {
                        *own = true;
                    }
                }
            }
            Protocol::EndsUncounted if by != By::Revoke && cuts =>
            {
                self.uncounted(todo, at);
            }
            Protocol::MovedDeviceUncounted if matches!(by, By::Move | By::Call) && !cuts =>
            {
                self.uncounted(todo, at);
            }
            Protocol::Kernel
            | Protocol::BuriedDeleteLeaves
            | Protocol::BurialCounted
            | Protocol::OwnDeviceInCount
            | Protocol::EndsUncounted
            | Protocol::MovedDeviceUncounted
            | Protocol::BurialsNotAwaited
            | Protocol::EmptyDeleteAnswers =>
            {}
        }
    }

    /// Take the count that `todo[at]` lowers back.
    fn uncounted(&mut self, todo: &mut Vec<Do>, at: usize)
    {
        if let Do::Uncount(odd) = todo.remove(at)
        {
            self.real(|releases| drop(UnderWay(&releases.under_way[usize::from(odd)])));
        }
    }

    fn first_linked(&self) -> Option<usize>
    {
        self.slots.iter().position(|slot| slot.at == At::Linked)
    }

    /// The slot buried first, of those buried up to `until`.
    fn first_buried(&self, until: u64) -> Option<usize>
    {
        let number = |slot: &Slot| match slot.at
        {
            At::Buried(number) if number <= until => Some(number),
            At::Buried(_) | At::Linked | At::Drained(_) | At::Free => None,
        };
        let buried = self.slots.iter().enumerate();
        buried
            .filter_map(|(s, slot)| Some((number(slot)?, s)))
            .min()
            .map(|(_, s)| s)
    }

    /// Pay for a derive: bury two slots, if a revoke is listed.
    fn pay(&mut self, p: Protocol)
    {
        for _ in 0..crate::cap::unfinished::PAID_BURIALS
        {
            let Some(s) = self.first_linked().filter(|_| self.listed)
            else
            {
                return;
            };
            if p != Protocol::BurialCounted
            {
                self.uncount(s);
            }
            self.burials += 1;
            self.slots[s].at = At::Buried(self.burials);
        }
    }

    /// Exhume the slots buried up to `until` into `batch` while it has room.
    /// Returns whether none is left.
    fn exhume(&mut self, until: u64, batch: &mut Batch<'_>) -> bool
    {
        while let Some(s) = self.first_buried(until)
        {
            if !batch.has_room()
            {
                return false;
            }
            self.free(s, batch);
        }
        true
    }

    /// One call of the revoke up to the end of its hold.
    fn revoke(&mut self, p: Protocol) -> (Vec<Do>, Pc)
    {
        let mut freed = [None];
        let mut batch = Batch::new(By::Revoke, &mut freed);
        let mut last = false;
        loop
        {
            let Some(s) = self.first_linked()
            else
            {
                self.listed = false;
                let until = *self.until.get_or_insert(self.burials);
                last = p == Protocol::BurialsNotAwaited || self.exhume(until, &mut batch);
                break;
            };
            if !batch.has_room()
            {
                self.listed = true;
                break;
            }
            self.free(s, &mut batch);
        }
        let others = self.real(Releases::others);
        let todo = self.end_hold(p, By::Revoke, batch);
        (todo, if last { Pc::Wait(others) } else { Pc::Hold(0) })
    }

    /// The hold of a delete of slot `s`.
    fn delete(&mut self, p: Protocol, s: usize) -> (Vec<Do>, Pc)
    {
        let buried = matches!(self.slots[s].at, At::Buried(_));
        if self.slots[s].at == At::Free || (buried && p == Protocol::BuriedDeleteLeaves)
        {
            let others = self.real(Releases::others);
            let at_once = buried || p == Protocol::EmptyDeleteAnswers;
            return (
                Vec::new(),
                if at_once
                {
                    Pc::Answer
                }
                else
                {
                    Pc::Wait(others)
                },
            );
        }
        let mut freed = [None];
        let mut batch = Batch::new(By::Delete, &mut freed);
        self.free(s, &mut batch);
        (self.end_hold(p, By::Delete, batch), Pc::Answer)
    }

    /// The hold of a move of slot `s`, `by` a move or a call's message.
    fn relocate(&mut self, p: Protocol, s: usize, by: By) -> (Vec<Do>, Pc)
    {
        if self.slots[s].at != At::Linked
        {
            return (Vec::new(), Pc::Done);
        }
        self.link(self.slots[s].object);
        self.slots[s].moved = true;
        let mut freed = [None];
        let mut batch = Batch::new(by, &mut freed);
        self.free(s, &mut batch);
        (self.end_hold(p, by, batch), Pc::Done)
    }

    /// The step `n` of the teardown of the `CSpace` of slots 0 and 1: the end of
    /// its threads, one for each device slot, the drain, and the release of the
    /// other slots.
    fn tear_down(&mut self, p: Protocol, n: u8) -> (Vec<Do>, Pc)
    {
        let next = Pc::Hold(n + 1);
        match n
        {
            0 =>
            {
                for slot in &mut self.slots[..2]
                {
                    slot.receive = false;
                }
            }
            1 | 2 =>
            {
                let s = usize::from(n - 1);
                let slot = self.slots[s];
                if slot.at != At::Free && names_device(self.objects[usize::from(slot.object)].tag)
                {
                    let mut freed = [None];
                    let mut batch = Batch::new(By::Delete, &mut freed);
                    self.free(s, &mut batch);
                    return (self.end_hold(p, By::Delete, batch), next);
                }
            }
            3 =>
            {
                for slot in &mut self.slots[..2]
                {
                    if slot.at != At::Free
                    {
                        slot.at = At::Drained(matches!(slot.at, At::Buried(_)));
                    }
                }
            }
            _ =>
            {
                for s in 0..2
                {
                    if matches!(self.slots[s].at, At::Drained(_))
                    {
                        self.uncount(s);
                        self.slots[s].at = At::Free;
                        self.release(self.slots[s].object);
                    }
                }
                return (Vec::new(), Pc::Done);
            }
        }
        (Vec::new(), next)
    }

    /// The hold `n` of `role`: what it leaves to do, and what comes after.
    fn hold(&mut self, p: Protocol, role: Role, n: u8) -> (Vec<Do>, Pc)
    {
        match role
        {
            Role::Revoke => self.revoke(p),
            Role::Derive(from) =>
            {
                self.pay(p);
                if self.slots[from].at == At::Linked
                {
                    let object = self.slots[from].object;
                    let device = names_device(self.objects[usize::from(object)].tag);
                    // A device capability derived names an object of its own.
                    let object = if device { self.object(Mmio) } else { object };
                    self.link(object);
                }
                (Vec::new(), Pc::Done)
            }
            Role::Reaper =>
            {
                let mut freed = [None];
                let mut batch = Batch::new(By::Revoke, &mut freed);
                self.exhume(self.burials, &mut batch);
                let next = if n == 2 { Pc::Done } else { Pc::Hold(n + 1) };
                (self.end_hold(p, By::Revoke, batch), next)
            }
            Role::Delete(s) => self.delete(p, s),
            Role::Move(s) => self.relocate(p, s, By::Move),
            Role::Call(s) if n == 0 =>
            {
                // It ends the receives made through its capability before it
                // sends.
                self.slots[s].receive &= self.slots[s].at != At::Linked;
                (Vec::new(), Pc::Hold(1))
            }
            Role::Call(s) => self.relocate(p, s, By::Call),
            Role::Teardown => self.tear_down(p, n),
        }
    }

    /// Release a reference on `object`, whose last one's release withdraws the
    /// mapping.
    fn release(&mut self, object: u8)
    {
        let object = &mut self.objects[usize::from(object)];
        object.references -= 1;
        object.mapped &= object.references != 0;
    }

    /// Do `act`.
    fn act(&mut self, act: Do)
    {
        match act
        {
            Do::Cut(object) =>
            {
                for slot in &mut self.slots
                {
                    // A receive through a slot still open begins again.
                    slot.receive &= slot.object != object || slot.at == At::Linked;
                }
            }
            Do::Uncount(odd) =>
            {
                self.real(|releases| drop(UnderWay(&releases.under_way[usize::from(odd)])));
            }
            Do::Wake =>
            {}
            Do::Release { object, .. } => self.release(object),
        }
    }

    /// What an answer of 0 by `role` breaks.
    fn answer(&self, role: Role) -> Vec<&'static str>
    {
        let answered_for: Vec<Slot> = match role
        {
            Role::Delete(s) => vec![self.slots[s]],
            Role::Revoke
            | Role::Derive(_)
            | Role::Reaper
            | Role::Move(_)
            | Role::Call(_)
            | Role::Teardown => self.slots.clone(),
        };
        // A capability that a move took on from a deleted slot lives on; the
        // revoke answers for the slot it went to as well.
        let mapped = |slot: &Slot| {
            let went_on = slot.moved && role != Role::Revoke;
            self.objects[usize::from(slot.object)].mapped && !went_on
        };
        let mut broken = Vec::new();
        if answered_for.iter().any(mapped)
        {
            broken.push(MAPPING_LEFT);
        }
        if answered_for.iter().any(|slot| slot.receive)
        {
            broken.push(RECEIVE_LEFT);
        }
        broken
    }

    /// What this state breaks, between any two steps.
    fn broken(&self) -> Vec<&'static str>
    {
        let mut broken = Vec::new();
        for (o, object) in (0u8..).zip(&self.objects)
        {
            let open = |slot: &&Slot| {
                slot.object == o && matches!(slot.at, At::Linked | At::Drained(false))
            };
            if self.slots.iter().filter(open).count() != usize::from(object.counts)
            {
                broken.push(MISCOUNTED);
            }
        }
        let uncounted = |agent: &Agent| {
            let owes = agent.todo.iter().any(|act| match *act
            {
                Do::Cut(_) => true,
                Do::Release { object, .. } => names_device(self.objects[usize::from(object)].tag),
                Do::Uncount(_) | Do::Wake => false,
            });
            owes && !agent.todo.iter().any(|act| matches!(act, Do::Uncount(_)))
        };
        if self.agents.iter().any(uncounted)
        {
            broken.push(UNCOUNTED);
        }
        broken
    }

    /// The state after agent `a`'s next step, with what the step breaks, or
    /// `None` when it has none.
    fn step(&self, p: Protocol, a: usize) -> Option<(Self, Vec<&'static str>)>
    {
        let mut next = self.clone();
        let Agent { role, pc, .. } = self.agents[a];
        let mut broken = Vec::new();
        if let Some(&act) = self.agents[a].todo.first()
        {
            next.agents[a].todo.remove(0);
            let counted = next.agents[a]
                .todo
                .iter()
                .any(|act| matches!(act, Do::Uncount(_)));
            next.act(act);
            if counted && matches!(act, Do::Wake | Do::Release { own: true, .. })
            {
                broken.push(UNBOUNDED);
            }
        }
        else
        {
            let (todo, after) = match pc
            {
                Pc::Done => return None,
                Pc::Hold(n) => next.hold(p, role, n),
                Pc::Wait(others) =>
                {
                    let over = next.real(|releases| releases.over(others));
                    (Vec::new(), if over { Pc::Answer } else { pc })
                }
                Pc::Answer =>
                {
                    broken.extend(self.answer(role));
                    (Vec::new(), Pc::Done)
                }
            };
            next.agents[a].todo = todo;
            next.agents[a].pc = after;
        }
        broken.extend(next.broken());
        // A poll that changed nothing is no step.
        (next != *self).then_some((next, broken))
    }
}

/// Every property that some interleaving of `roles` over `slots` breaks, and the
/// number of states it has.
fn explore(p: Protocol, slots: &[CapTag], roles: &[Role]) -> (BTreeSet<&'static str>, usize)
{
    let mut broken = BTreeSet::new();
    let first = State::new(slots, roles);
    let mut seen = HashSet::from([first.clone()]);
    let mut left = vec![first];
    while let Some(state) = left.pop()
    {
        let mut steps = 0;
        for (next, breaks) in (0..roles.len()).filter_map(|a| state.step(p, a))
        {
            steps += 1;
            broken.extend(breaks);
            if seen.insert(next.clone())
            {
                left.push(next);
            }
        }
        if steps == 0 && state.agents.iter().any(|agent| agent.pc != Pc::Done)
        {
            broken.insert(STUCK);
        }
    }
    (broken, seen.len())
}

/// The capabilities below the revoke's: a device's and two Receive ones on
/// one endpoint, in the orders in which a revoke or a derive meets them.
const FORESTS: [[CapTag; 3]; 3] = [
    [Mmio, Endpoint, Endpoint],
    [Endpoint, Mmio, Endpoint],
    [Endpoint, Endpoint, Mmio],
];

/// Every path but the revoke, on each slot of a forest.
fn others() -> Vec<Role>
{
    let on = |s| {
        [
            Role::Derive(s),
            Role::Delete(s),
            Role::Move(s),
            Role::Call(s),
        ]
    };
    let mut roles = vec![Role::Teardown, Role::Reaper];
    roles.extend((0..3).flat_map(on));
    roles
}

/// A revoke beside every two of the other paths, and beside every two and a
/// derive from the last slot, which buries what they go for, on each forest.
fn runs() -> impl Iterator<Item = ([CapTag; 3], Vec<Role>)>
{
    // The threads of a dying `CSpace` are stopped, so none uses its slots.
    let in_dying = |role: &Role| {
        matches!(
            role,
            Role::Derive(0 | 1) | Role::Delete(0 | 1) | Role::Move(0 | 1) | Role::Call(0 | 1)
        )
    };
    let roles = others();
    let mut runs = Vec::new();
    for (i, &one) in roles.iter().enumerate()
    {
        for &two in &roles[i + 1..]
        {
            if one != Role::Teardown || !in_dying(&two)
            {
                runs.push(vec![Role::Revoke, one, two]);
                runs.push(vec![Role::Revoke, one, two, Role::Derive(2)]);
            }
        }
    }
    FORESTS
        .into_iter()
        .flat_map(move |forest| runs.clone().into_iter().map(move |run| (forest, run)))
}

// Defect guarded: any path that takes a capability off the tree and lets a revoke
// or a delete answer 0 for what it still owes, or makes one wait for work that a
// client sizes.
#[test]
fn no_interleaving_of_the_paths_breaks_an_answer()
{
    let mut states = 0;
    for (forest, agents) in runs()
    {
        let (broken, n) = explore(Protocol::Kernel, &forest, &agents);
        assert!(broken.is_empty(), "{forest:?} {agents:?}: {broken:?}");
        states += n;
    }
    assert!(states > 1_000_000, "the paths interleave: {states}");
}

// Guards the model: each known wrong form of the protocol breaks what it broke when
// a review found it, or what the rule it leaves out is for.
#[test]
fn each_wrong_form_breaks_what_its_rule_is_for()
{
    for (p, breaks) in [
        (Protocol::BuriedDeleteLeaves, MAPPING_LEFT),
        (Protocol::BurialCounted, MISCOUNTED),
        (Protocol::OwnDeviceInCount, UNBOUNDED),
        (Protocol::WakesInCount, UNBOUNDED),
        (Protocol::EndsUncounted, RECEIVE_LEFT),
        (Protocol::MovedDeviceUncounted, MAPPING_LEFT),
        (Protocol::BurialsNotAwaited, MAPPING_LEFT),
        (Protocol::EmptyDeleteAnswers, MAPPING_LEFT),
    ]
    {
        let breaks_it = |(forest, agents): ([CapTag; 3], Vec<Role>)| {
            explore(p, &forest, &agents).0.contains(breaks)
        };
        assert!(runs().any(breaks_it), "{p:?} breaks no answer: {breaks}");
    }
}
