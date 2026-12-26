// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/freed_ref.rs

//! The object reference a freed capability slot held, as the paths that free
//! slots under `DERIVATION_LOCK` carry it to its release after the lock.

use core::num::NonZeroUsize;
use core::ptr::NonNull;

use super::object::{KernelObjectHeader, carries_receive};
use super::slot::{CapTag, Rights};

/// The pointer bit that marks a reference whose slot carried the Receive right
/// on an endpoint: an object's header is aligned beyond it.
const CARRIED_RECEIVE: usize = 1;

const _: () = assert!(
    core::mem::align_of::<KernelObjectHeader>() > CARRIED_RECEIVE,
    "an object pointer's low bit is free"
);

/// The reference a freed slot held on its object, with one fact of the slot
/// that its release needs and that the free erased: whether it carried the
/// Receive right on an endpoint, in which case the receives on that endpoint
/// end before the reference goes
/// ([`end_receives`](crate::ipc::endpoint::end_receives)).
///
/// [`CSpace::free_slot`](super::cspace::CSpace::free_slot) returns it, and
/// whoever freed the slot owns the reference: it calls `end_receives`, then
/// releases [`Self::object`], once it holds no lock. A value dropped instead
/// leaks the reference. One word, so a revoke's batch of them stays an array of
/// words.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(transparent)]
pub struct FreedRef(NonNull<KernelObjectHeader>);

impl FreedRef
{
    /// The reference on `object` of a slot that held a `tag` capability with
    /// `rights`.
    pub fn new(tag: CapTag, rights: Rights, object: NonNull<KernelObjectHeader>) -> Self
    {
        if carries_receive(tag, rights)
        {
            Self(object.map_addr(|addr| addr | CARRIED_RECEIVE))
        }
        else
        {
            Self(object)
        }
    }

    /// The object referenced.
    pub fn object(self) -> NonNull<KernelObjectHeader>
    {
        // A header's address less its low bit is never zero; the fallback
        // keeps the value.
        self.0
            .map_addr(|addr| NonZeroUsize::new(addr.get() & !CARRIED_RECEIVE).unwrap_or(addr))
    }

    /// Whether the slot carried the Receive right on the endpoint
    /// [`Self::object`] is.
    pub fn carried_receive(self) -> bool
    {
        self.0.addr().get() & CARRIED_RECEIVE != 0
    }
}

/// Which references of one batch, all still held, owe their endpoint a drain
/// ([`end_receives`](crate::ipc::endpoint::end_receives)) before their release:
/// each that carried the Receive right, but one that names the endpoint of the
/// last such reference before it, whose drain came after the batch had freed
/// every slot and so ended the receives for both. References that did not
/// carry the right change nothing, those on the same endpoint included.
///
/// Two references of one batch with one address name one object: the later is
/// held until its release, so the object is not freed between them.
#[derive(Default)]
pub struct DrainRun(Option<FreedRef>);

impl DrainRun
{
    /// Whether `freed`, the batch's next reference, owes a drain.
    pub fn owes(&mut self, freed: FreedRef) -> bool
    {
        let owes = freed.carried_receive() && self.0 != Some(freed);
        if owes
        {
            self.0 = Some(freed);
        }
        owes
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::cap::slot::{EpRights, MemRights};

    // Guards: a reference that loses or changes its object's address, and a
    // slot of another type or without the right taken for a receiver's.
    #[test]
    fn a_freed_ref_keeps_its_object_and_marks_only_a_receive_capability()
    {
        let object = NonNull::<KernelObjectHeader>::dangling();
        let receive = EpRights::RECEIVE.erase();
        let send = EpRights::SEND.erase();
        for (tag, rights, carried) in [
            (CapTag::Endpoint, receive, true),
            (CapTag::Endpoint, receive | send, true),
            (CapTag::Endpoint, send, false),
            (CapTag::Endpoint, Rights::NONE, false),
            // The Receive bit's value is another right on another type.
            (CapTag::Notification, receive, false),
            (CapTag::Memory, MemRights::NONE.erase(), false),
        ]
        {
            let freed = FreedRef::new(tag, rights, object);
            assert_eq!(freed.object(), object, "{tag:?} {rights:?}");
            assert_eq!(freed.carried_receive(), carried, "{tag:?} {rights:?}");
        }
    }

    // Guards: a revoke that drains an endpoint once for each Receive capability
    // of a batch, when it frees another capability on it between them, so one
    // batch masks interrupts for as many drains as its caller chose; and an
    // endpoint drained for the first of two endpoints only.
    #[test]
    fn a_batch_drains_an_endpoint_once_for_a_run_of_receive_capabilities()
    {
        let headers = [const { core::mem::MaybeUninit::<KernelObjectHeader>::uninit() }; 2];
        let object = |i: usize| NonNull::from(&headers[i]).cast();
        let receive = |i| FreedRef::new(CapTag::Endpoint, EpRights::RECEIVE.erase(), object(i));
        let send = |i| FreedRef::new(CapTag::Endpoint, EpRights::SEND.erase(), object(i));
        let mut drains = DrainRun::default();
        let owed = [
            send(0),
            receive(0),
            send(0),
            receive(0),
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
