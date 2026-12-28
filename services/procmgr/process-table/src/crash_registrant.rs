// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/crash_registrant.rs

//! The registered crash service as procmgr records it: the service's thread
//! cap, the source of its `RECV` cap, and the generation of its
//! registration.
//!
//! procmgr serves `REGISTER_CRASH_SERVICE` on its request workers, and waits
//! for its crash decliner to park while it holds no lock. A registration
//! therefore claims the record first ([`Registrant::claim`]): until it
//! records its caps or gives the claim up, a second registration is refused,
//! and a check for a service that is gone finds none to take back. A
//! registration whose reply fails is undone after the lock that guards this
//! record was released, and in between another worker may have taken the
//! registration back and accepted a new one. The generation names one
//! registration however the thread cap's slot is reused, so an undo leaves a
//! later registration alone (`services/procmgr/src/crash.rs`).
//!
//! A take-back releases nothing: the revoke of the service's `RECV` cap takes
//! as long as the copies the service made of it, and every request waits for
//! the lock that guards this record. The caps stay in the record for the
//! decliner, which releases them with no lock held and then frees the record
//! ([`Registrant::released`]); no registration claims it before.

/// The caps procmgr holds for one registration, in its own `CSpace`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration
{
    /// The registered service's thread cap, nonzero.
    pub thread: u64,
    /// The `RECV` cap the service's own was derived from, which procmgr
    /// revokes when it takes the endpoint back.
    pub source: u64,
}

/// Whether a crash service is registered, or being registered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State
{
    /// None is: procmgr's decliner receives on the crash endpoint.
    #[default]
    Free,
    /// A request worker is making a registration.
    Claimed,
    /// A service is registered, with these caps.
    Registered(Registration),
    /// The registration was taken back, and the decliner releases these caps.
    Releasing(Registration),
}

/// The current registration, if any. Kept behind procmgr's registration lock.
#[derive(Debug, Default)]
pub struct Registrant
{
    state: State,
    /// The last registration's generation, counting from 1.
    generation: u64,
}

impl Registrant
{
    /// No service registered.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            state: State::Free,
            generation: 0,
        }
    }

    /// The registered service's thread cap, 0 while none is registered.
    #[must_use]
    pub const fn thread(&self) -> u64
    {
        match self.state
        {
            State::Registered(registration) => registration.thread,
            State::Free | State::Claimed | State::Releasing(_) => 0,
        }
    }

    /// Claim the record for a registration the caller is about to make.
    /// Returns `false`, and changes nothing, while a service is registered,
    /// the caps of one taken back are being released, or another registration
    /// holds the claim. The caller ends its claim with
    /// [`Self::register`] or [`Self::unclaim`].
    #[must_use]
    pub fn claim(&mut self) -> bool
    {
        let free = self.state == State::Free;
        if free
        {
            self.state = State::Claimed;
        }
        free
    }

    /// Give up the caller's claim, with nothing registered.
    pub fn unclaim(&mut self)
    {
        if self.state == State::Claimed
        {
            self.state = State::Free;
        }
    }

    /// Record `registration`, which ends the caller's claim, and return its
    /// generation.
    pub fn register(&mut self, registration: Registration) -> u64
    {
        self.generation = self.generation.wrapping_add(1);
        self.state = State::Registered(registration);
        self.generation
    }

    /// End the registration and leave its caps to the decliner
    /// ([`Self::releasing`]), which the caller wakes. `false`, with nothing
    /// changed, when none is registered.
    #[must_use]
    pub fn take_back(&mut self) -> bool
    {
        let State::Registered(registration) = self.state
        else
        {
            return false;
        };
        self.state = State::Releasing(registration);
        true
    }

    /// [`Self::take_back`], only when the registration is the one
    /// `generation` names: `false`, with nothing changed, when no service is
    /// registered or a later registration is.
    #[must_use]
    pub fn take_back_generation(&mut self, generation: u64) -> bool
    {
        self.generation == generation && self.take_back()
    }

    /// The caps of a registration taken back, which the decliner releases;
    /// `None` when it has none to release.
    #[must_use]
    pub const fn releasing(&self) -> Option<Registration>
    {
        match self.state
        {
            State::Releasing(registration) => Some(registration),
            State::Free | State::Claimed | State::Registered(_) => None,
        }
    }

    /// Free the record, once the decliner released the caps
    /// [`Self::releasing`] gave it.
    pub fn released(&mut self)
    {
        if self.releasing().is_some()
        {
            self.state = State::Free;
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A registration whose thread cap is `thread`.
    fn caps(thread: u64) -> Registration
    {
        Registration { thread, source: 90 }
    }

    // Defect caught: an undo that leaves its own registration standing, or a
    // take-back that loses the caps the decliner releases.
    #[test]
    fn an_undo_takes_back_its_own_registration()
    {
        let mut r = Registrant::new();
        let g = r.register(caps(7));
        assert_eq!(r.thread(), 7);
        assert_eq!(r.releasing(), None);
        assert!(r.take_back_generation(g));
        assert_eq!(r.thread(), 0);
        assert_eq!(r.releasing(), Some(caps(7)));
    }

    #[test]
    fn an_undo_leaves_a_later_registration_in_the_same_slot()
    {
        // A registers in slot 7; a check takes A back, and B registers with
        // a cap that reuses slot 7. A's undo must leave B registered.
        let mut r = Registrant::new();
        let a = r.register(caps(7));
        assert!(r.take_back());
        r.released();
        let b = r.register(caps(7));
        assert_ne!(a, b);
        assert!(!r.take_back_generation(a));
        assert_eq!(r.thread(), 7);
        assert!(r.take_back_generation(b));
    }

    // Defect caught: an undo beside the decliner's release of the same
    // registration hands its caps to be released a second time.
    #[test]
    fn an_undo_after_a_check_took_it_back_changes_nothing()
    {
        let mut r = Registrant::new();
        let g = r.register(caps(7));
        assert!(r.take_back());
        assert!(!r.take_back());
        assert!(!r.take_back_generation(g));
        assert_eq!(r.releasing(), Some(caps(7)));
        r.released();
        assert!(!r.take_back_generation(g));
        assert_eq!(r.releasing(), None);
        assert_eq!(r.thread(), 0);
    }

    // Defect caught: a registration made while the decliner still releases
    // the last service's caps, whose copies would then take its faults.
    #[test]
    fn no_registration_claims_the_record_before_the_release_ends()
    {
        let mut r = Registrant::new();
        let _ = r.register(caps(7));
        assert!(r.take_back());
        assert!(!r.claim());
        // A claim that was never made is not given up either.
        r.unclaim();
        assert!(!r.claim());
        assert_eq!(r.releasing(), Some(caps(7)));
        r.released();
        assert!(r.claim());
        // A release that has ended frees no later claim.
        r.released();
        assert!(!r.claim());
    }

    // Defect caught: two registrations both wait for the decliner to park, or
    // a check or an undo made during one frees the record under it.
    #[test]
    fn a_claim_refuses_a_second_and_outlives_every_take_back()
    {
        let mut r = Registrant::new();
        let old = r.register(caps(7));
        assert!(!r.claim());
        assert!(r.take_back());
        r.released();
        assert!(r.claim());
        assert!(!r.claim());
        assert_eq!(r.thread(), 0);
        assert!(!r.take_back());
        assert!(!r.take_back_generation(old));
        assert!(!r.claim());
        let g = r.register(caps(8));
        assert_eq!(r.thread(), 8);
        assert!(!r.claim());
        // Only a claim is given up, not a registration.
        r.unclaim();
        assert!(r.take_back_generation(g));
        r.released();
        assert!(r.claim());
        r.unclaim();
        assert!(r.claim());
    }

    #[test]
    fn a_take_back_with_none_registered_changes_nothing()
    {
        let mut r = Registrant::new();
        assert!(!r.take_back());
        assert!(!r.take_back_generation(0));
        assert_eq!(r.releasing(), None);
        assert!(r.claim());
    }
}
