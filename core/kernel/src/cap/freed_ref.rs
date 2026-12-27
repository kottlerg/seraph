// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/freed_ref.rs

//! The object reference a freed capability slot held, as the paths that free
//! slots under `DERIVATION_LOCK` carry it to its release after the lock.

use core::num::NonZeroUsize;
use core::ptr::NonNull;

use super::object::KernelObjectHeader;
use super::slot_header::Origin;

/// The pointer bit that marks a reference whose slot owes its endpoint an end
/// of the receives.
const ENDS_RECEIVES: usize = 1;

/// The pointer bit that marks a reference whose slot's capability was sent
/// ([`Origin::Sent`]).
const SENT: usize = 2;

const _: () = assert!(
    core::mem::align_of::<KernelObjectHeader>() > ENDS_RECEIVES | SENT,
    "an object pointer's two low bits are free"
);

/// What the free of a slot leaves its endpoint's receives owed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Receives
{
    /// Nothing: the slot held no Receive capability, or one that no receive may
    /// wait through, and another is left.
    Stay,
    /// Their end: a receive may wait that came through the slot's capability,
    /// or that capability was the endpoint's last with the Receive right.
    End,
}

/// The reference a freed slot held on its object, with the two facts of the
/// slot that its release needs and that the free erased: whether the receives
/// on the endpoint it names end before the reference goes
/// ([`end_receives`](crate::ipc::endpoint::end_receives)), and where the
/// capability came from, which decides who tears down an object whose last
/// reference this is.
///
/// [`CSpace::free_slot`](super::cspace::CSpace::free_slot) returns it, and
/// whoever freed the slot owns the reference and releases it with
/// [`release_freed`](super::object::release_freed) once it holds no lock. A
/// value dropped instead leaks the reference. One word, so a revoke's batch of
/// them stays an array of words.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(transparent)]
pub struct FreedRef(NonNull<KernelObjectHeader>);

impl FreedRef
{
    /// The reference on `object` of a slot whose capability came from
    /// `origin`, whose free leaves `receives`.
    pub fn new(object: NonNull<KernelObjectHeader>, receives: Receives, origin: Origin) -> Self
    {
        let ends = match receives
        {
            Receives::Stay => 0,
            Receives::End => ENDS_RECEIVES,
        };
        let sent = match origin
        {
            Origin::Own => 0,
            Origin::Sent => SENT,
        };
        Self(object.map_addr(|addr| addr | ends | sent))
    }

    /// The object referenced.
    pub fn object(self) -> NonNull<KernelObjectHeader>
    {
        // A header's address less its low bits is never zero; the fallback
        // keeps the value.
        self.0.map_addr(|addr| {
            NonZeroUsize::new(addr.get() & !(ENDS_RECEIVES | SENT)).unwrap_or(addr)
        })
    }

    /// Whether the receives on the endpoint [`Self::object`] end before the
    /// reference goes ([`Receives::End`]).
    pub fn ends_receives(self) -> bool
    {
        self.0.addr().get() & ENDS_RECEIVES != 0
    }

    /// Where the slot's capability came from.
    pub fn origin(self) -> Origin
    {
        if self.0.addr().get() & SENT == 0
        {
            Origin::Own
        }
        else
        {
            Origin::Sent
        }
    }
}

/// Which references of one batch, all still held, owe their endpoint a drain
/// ([`end_receives`](crate::ipc::endpoint::end_receives)) before their release:
/// each that ends receives ([`FreedRef::ends_receives`]), but one that names
/// the endpoint of the last such reference before it, whose drain came after
/// the batch had freed every slot and so ended the receives for both.
/// References that end none change nothing, those on the same endpoint
/// included.
///
/// Two references of one batch with one address name one object: the later is
/// held until its release, so the object is not freed between them.
#[derive(Default)]
pub struct DrainRun(Option<NonNull<KernelObjectHeader>>);

impl DrainRun
{
    /// Whether `freed`, the batch's next reference, owes a drain.
    pub fn owes(&mut self, freed: FreedRef) -> bool
    {
        let object = Some(freed.object());
        let owes = freed.ends_receives() && self.0 != object;
        if owes
        {
            self.0 = object;
        }
        owes
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Guards: a reference that loses or changes its object's address, and a
    // mark that is lost or made up. Which slots owe an end:
    // `cspace::tests::a_free_ends_the_receives_it_owes_and_no_others`.
    #[test]
    fn a_freed_ref_keeps_its_object_and_its_marks()
    {
        let object = NonNull::<KernelObjectHeader>::dangling();
        for receives in [Receives::Stay, Receives::End]
        {
            for origin in [Origin::Own, Origin::Sent]
            {
                let freed = FreedRef::new(object, receives, origin);
                assert_eq!(freed.object(), object);
                assert_eq!(freed.ends_receives(), receives == Receives::End);
                assert_eq!(freed.origin(), origin);
            }
        }
    }

    // Guards: a revoke that drains an endpoint once for each Receive capability
    // of a batch, sent or not, when it frees another capability on it between
    // them, so one batch masks interrupts for as many drains as its caller
    // chose; and an endpoint drained for the first of two endpoints only.
    #[test]
    fn a_batch_drains_an_endpoint_once_for_a_run_of_receive_capabilities()
    {
        let headers = [const { core::mem::MaybeUninit::<KernelObjectHeader>::uninit() }; 2];
        let object = |i: usize| NonNull::from(&headers[i]).cast();
        let receive = |i| FreedRef::new(object(i), Receives::End, Origin::Own);
        let delivered = |i| FreedRef::new(object(i), Receives::End, Origin::Sent);
        let send = |i| FreedRef::new(object(i), Receives::Stay, Origin::Own);
        let mut drains = DrainRun::default();
        let owed = [
            send(0),
            receive(0),
            send(0),
            delivered(0),
            receive(1),
            send(0),
            receive(1),
            receive(0),
        ]
        .map(|freed| drains.owes(freed));
        assert_eq!(owed, [false, true, false, false, true, false, false, true]);
    }

    // Guards: the revoke buffers' size, one word an entry, None included.
    #[test]
    fn a_freed_ref_is_one_word()
    {
        assert_eq!(
            core::mem::size_of::<Option<FreedRef>>(),
            core::mem::size_of::<usize>()
        );
    }
}
