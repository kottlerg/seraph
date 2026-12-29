// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/freed_ref.rs

//! The object reference a freed capability slot held, as the paths that free
//! slots under `DERIVATION_LOCK` carry it to its release after the lock.

use core::num::NonZeroUsize;
use core::ptr::NonNull;

use super::object::KernelObjectHeader;
use super::slot_header::Origin;

/// The pointer bit of [`Receives::used`].
const USED: usize = 1;

/// The pointer bit that marks a reference whose slot's capability was sent
/// ([`Origin::Sent`]).
const SENT: usize = 2;

/// The pointer bit of [`Receives::last`].
const LAST: usize = 4;

/// Every mark a reference's pointer carries.
const MARKS: usize = USED | SENT | LAST;

const _: () = assert!(
    core::mem::align_of::<KernelObjectHeader>() > MARKS,
    "an object pointer's three low bits are free"
);

/// What the free of a slot leaves the endpoint it named owed. The default owes
/// nothing: the slot held no Receive capability, or one that no receive may
/// wait through while another is left.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Receives
{
    /// A receive may wait that came through the slot's capability: the receives
    /// on the endpoint end.
    pub used: bool,
    /// The slot was the endpoint's last with the Receive right, so nobody can
    /// receive on it again: its waiters fail. One free of an endpoint's slots
    /// has this, since a count of zero receivers is final.
    pub last: bool,
}

/// The reference a freed slot held on its object, with the facts of the slot
/// that its release needs and that the free erased: what the endpoint it names
/// is owed before the reference goes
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
    /// `origin`, whose free leaves `receives` owed.
    pub fn new(object: NonNull<KernelObjectHeader>, receives: Receives, origin: Origin) -> Self
    {
        let mark = |set, bit| if set { bit } else { 0 };
        let marks = mark(receives.used, USED)
            | mark(receives.last, LAST)
            | mark(origin == Origin::Sent, SENT);
        Self(object.map_addr(|addr| addr | marks))
    }

    /// The object referenced.
    pub fn object(self) -> NonNull<KernelObjectHeader>
    {
        self.without(MARKS).0
    }

    /// What the endpoint [`Self::object`] is owed before the reference goes.
    pub fn receives(self) -> Receives
    {
        Receives {
            used: self.marked(USED),
            last: self.marked(LAST),
        }
    }

    /// Whether the endpoint is owed anything ([`Self::receives`]).
    pub fn ends_receives(self) -> bool
    {
        self.marked(USED | LAST)
    }

    /// Where the slot's capability came from.
    pub fn origin(self) -> Origin
    {
        if self.marked(SENT)
        {
            Origin::Sent
        }
        else
        {
            Origin::Own
        }
    }

    /// The same reference as one of a sent capability. A move's freed source
    /// slot is released as one, whatever its origin: the capability lives on in
    /// the destination, so the reference is an object's last only when another
    /// thread deleted it there meanwhile, and the mover is not to pay for that.
    pub fn as_sent(self) -> Self
    {
        Self(self.0.map_addr(|addr| addr | SENT))
    }

    /// The same reference once the receives its free ended are woken: what the
    /// endpoint is still owed is the release of every waiter, if any.
    pub fn woken(self) -> Self
    {
        self.without(USED)
    }

    /// Whether the reference carries one of `marks`.
    fn marked(self, marks: usize) -> bool
    {
        self.0.addr().get() & marks != 0
    }

    /// The reference less `marks`.
    fn without(self, marks: usize) -> Self
    {
        // A header's address less its low bits is never zero; the fallback
        // keeps the value.
        Self(
            self.0
                .map_addr(|addr| NonZeroUsize::new(addr.get() & !marks).unwrap_or(addr)),
        )
    }
}

/// The references of one batch, all still held, less the ends of receives that
/// another of them covers ([`Receives::used`]): one that names the endpoint of
/// the last such reference before it, whose end came after the batch had freed
/// every slot and so covers both. References that end none change nothing, those
/// on the same endpoint included.
///
/// Two references of one batch with one address name one object: the later is
/// held until its release, so the object is not freed between them.
#[derive(Default)]
pub struct DrainRun(Option<NonNull<KernelObjectHeader>>);

impl DrainRun
{
    /// `freed`, the batch's next reference, with what its release still owes.
    pub fn owed(&mut self, freed: FreedRef) -> FreedRef
    {
        if !freed.receives().used
        {
            return freed;
        }
        let object = Some(freed.object());
        if self.0 == object
        {
            return freed.without(USED);
        }
        self.0 = object;
        freed
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const NONE: Receives = Receives {
        used: false,
        last: false,
    };
    const USED_ONE: Receives = Receives {
        used: true,
        last: false,
    };
    const LAST_ONE: Receives = Receives {
        used: false,
        last: true,
    };

    // Guards: a reference that loses or changes its object's address, and a
    // mark that is lost or made up. Which slots owe an end:
    // `cspace::tests::a_free_ends_the_receives_it_owes_and_no_others`.
    #[test]
    fn a_freed_ref_keeps_its_object_and_its_marks()
    {
        let object = NonNull::<KernelObjectHeader>::dangling();
        for bits in 0..8
        {
            let receives = Receives {
                used: bits & 1 != 0,
                last: bits & 2 != 0,
            };
            let origin = if bits & 4 == 0
            {
                Origin::Own
            }
            else
            {
                Origin::Sent
            };
            let freed = FreedRef::new(object, receives, origin);
            assert_eq!(freed.object(), object);
            assert_eq!(freed.receives(), receives);
            assert_eq!(freed.ends_receives(), receives != NONE);
            assert_eq!(freed.origin(), origin);
            let sent = freed.as_sent();
            assert_eq!(sent, FreedRef::new(object, receives, Origin::Sent));
        }
    }

    // Guards: a revoke that drains an endpoint once for each Receive capability
    // of a batch, sent or not, when it frees another capability on it between
    // them, so one batch masks interrupts for as many drains as its caller
    // chose; an endpoint drained for the first of two endpoints only; and the
    // release of the last Receive capability dropped with a covered drain,
    // which leaves the callers of a sent endpoint waiting for ever.
    #[test]
    fn a_batch_drains_an_endpoint_once_for_a_run_of_receive_capabilities()
    {
        let headers = [const { core::mem::MaybeUninit::<KernelObjectHeader>::uninit() }; 2];
        let object = |i: usize| NonNull::from(&headers[i]).cast();
        let own = |i, receives| FreedRef::new(object(i), receives, Origin::Own);
        let sent = |i, receives| FreedRef::new(object(i), receives, Origin::Sent);
        let used_and_last = Receives {
            used: true,
            last: true,
        };
        let mut drains = DrainRun::default();
        let batch = [
            (own(0, NONE), own(0, NONE)),
            (own(0, USED_ONE), own(0, USED_ONE)),
            (own(0, NONE), own(0, NONE)),
            (sent(0, USED_ONE), sent(0, NONE)),
            (own(1, USED_ONE), own(1, USED_ONE)),
            (own(0, NONE), own(0, NONE)),
            (own(1, LAST_ONE), own(1, LAST_ONE)),
            (sent(1, used_and_last), sent(1, LAST_ONE)),
            (own(0, USED_ONE), own(0, USED_ONE)),
        ];
        for (freed, owed) in batch
        {
            assert_eq!(drains.owed(freed), owed);
        }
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
