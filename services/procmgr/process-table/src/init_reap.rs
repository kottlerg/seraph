// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/init_reap.rs

//! State machine of procmgr's init-reap handoff (`REGISTER_INIT_TEARDOWN`,
//! `INIT_TEARDOWN_DONE`, and the two init-thread deaths).
//!
//! procmgr's `init_reap` module drives it and does the syscalls and IPC; this
//! machine decides which sender and which request is accepted and when the
//! reap runs, so the gate, the one-shot handoff, and the death countdown are
//! host-tested. The protocol is in `services/procmgr/docs/ipc-interface.md`
//! § `REGISTER_INIT_TEARDOWN` and § `INIT_TEARDOWN_DONE`.
//!
//! ```text
//! Empty ──first round (badge 0, 4 caps)──▶ Collecting{pending_deaths: 2}
//! Collecting ──donation round (badge 0)──▶ Collecting
//! Collecting ──INIT_TEARDOWN_DONE (badge 0, once)──▶ Collecting{armed}
//! Collecting ──death──▶ Collecting{pending_deaths - 1}
//! Collecting ──last death──▶ Reaped   (the caller runs the teardown)
//! ```
//!
//! `Reaped` is terminal: the handoff happens once per boot.

/// Init threads whose deaths the reap waits for: main and init-logd.
pub const INIT_THREADS: u8 = 2;

/// Kernel-object caps the first round carries: `AddressSpace`, `CSpace`,
/// main `Thread`, init-logd `Thread`.
pub const FIRST_ROUND_CAPS: usize = 4;

/// Why a handoff request is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal
{
    /// The sender's badge is not 0, so it is not init. Its caps are not
    /// init's, and procmgr deletes them; reply `UNAUTHORIZED`.
    Unauthorized,
    /// An un-badged request that does not fit the handoff's state or shape.
    /// Reply `INVALID_ARGUMENT`.
    Invalid(CapDisposition),
}

/// What procmgr does with the caps a refused un-badged request moved into
/// its `CSpace`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapDisposition
{
    /// Leave them. While the handoff is open, init still runs on the
    /// `AddressSpace` a first round carries and still maps the Memory caps a
    /// donation round carries, so deleting them could tear down a live
    /// address space or free mapped pages.
    Keep,
    /// Delete them. After the reap, init is gone and no live mapping of its
    /// depends on them.
    Release,
}

/// What a death event does to the handoff.
#[derive(Debug, PartialEq, Eq)]
pub enum DeathOutcome<T>
{
    /// No handoff is open; the event is stale.
    Ignored,
    /// The death is counted; this many init threads still run.
    Pending(u8),
    /// The last init thread exited: the caller tears init down with the
    /// collected state.
    Reap(T),
}

/// The handoff state, holding the caller's collected caps `T`.
pub enum InitReap<T>
{
    /// No first round accepted yet.
    Empty,
    /// The first round was accepted; donation rounds append to `held`.
    Collecting
    {
        /// The caller's collected caps: the first round's kernel-object
        /// caps and every donation round's Memory caps.
        held: T,
        /// `INIT_TEARDOWN_DONE` was received.
        armed: bool,
        /// Init threads that have not exited yet.
        pending_deaths: u8,
    },
    /// The reap ran. Every further request is refused.
    Reaped,
}

impl<T> InitReap<T>
{
    /// An empty handoff: no first round accepted yet.
    #[must_use]
    pub const fn new() -> Self
    {
        Self::Empty
    }

    /// Whether a first round from `badge` carrying `cap_count` caps may open
    /// the handoff. On `Ok` the caller binds its death observers on both init
    /// threads and then calls [`Self::open`].
    ///
    /// # Errors
    /// [`Refusal::Unauthorized`] for a badged sender; [`Refusal::Invalid`]
    /// when a handoff is already open (keep the caps), after the reap
    /// (release them), or when the round does not carry
    /// [`FIRST_ROUND_CAPS`] caps (keep them).
    pub fn check_first_round(&self, badge: u64, cap_count: usize) -> Result<(), Refusal>
    {
        if badge != 0
        {
            return Err(Refusal::Unauthorized);
        }
        match self
        {
            Self::Collecting { .. } => Err(Refusal::Invalid(CapDisposition::Keep)),
            Self::Reaped => Err(Refusal::Invalid(CapDisposition::Release)),
            Self::Empty if cap_count != FIRST_ROUND_CAPS =>
            {
                Err(Refusal::Invalid(CapDisposition::Keep))
            }
            Self::Empty => Ok(()),
        }
    }

    /// Open the handoff with the first round's caps, expecting
    /// [`INIT_THREADS`] deaths. Call only after [`Self::check_first_round`]
    /// accepted the round and both death observers are bound.
    pub fn open(&mut self, held: T)
    {
        *self = Self::Collecting {
            held,
            armed: false,
            pending_deaths: INIT_THREADS,
        };
    }

    /// Accept a donation round from `badge`, returning the collected state
    /// to append its caps to.
    ///
    /// # Errors
    /// [`Refusal::Unauthorized`] for a badged sender; [`Refusal::Invalid`]
    /// before the first round (keep the caps) or after the reap (release
    /// them).
    pub fn donation(&mut self, badge: u64) -> Result<&mut T, Refusal>
    {
        if badge != 0
        {
            return Err(Refusal::Unauthorized);
        }
        match self
        {
            Self::Collecting { held, .. } => Ok(held),
            Self::Empty => Err(Refusal::Invalid(CapDisposition::Keep)),
            Self::Reaped => Err(Refusal::Invalid(CapDisposition::Release)),
        }
    }

    /// Accept `INIT_TEARDOWN_DONE` from `badge`.
    ///
    /// # Errors
    /// [`Refusal::Unauthorized`] for a badged sender; [`Refusal::Invalid`]
    /// with no open handoff, after the reap, or when already armed. The
    /// message carries no caps the protocol names, so any it moved are
    /// released.
    pub fn done(&mut self, badge: u64) -> Result<(), Refusal>
    {
        if badge != 0
        {
            return Err(Refusal::Unauthorized);
        }
        match self
        {
            Self::Collecting { armed, .. } if !*armed =>
            {
                *armed = true;
                Ok(())
            }
            Self::Empty | Self::Collecting { .. } | Self::Reaped =>
            {
                Err(Refusal::Invalid(CapDisposition::Release))
            }
        }
    }

    /// Count one init-thread death. The last one moves the handoff to
    /// [`InitReap::Reaped`] and hands the collected state back for the
    /// teardown, armed or not: a threadless init can send no further round,
    /// so waiting for `INIT_TEARDOWN_DONE` would strand the reap.
    pub fn death(&mut self) -> DeathOutcome<T>
    {
        let Self::Collecting { pending_deaths, .. } = self
        else
        {
            return DeathOutcome::Ignored;
        };
        *pending_deaths = pending_deaths.saturating_sub(1);
        if *pending_deaths > 0
        {
            return DeathOutcome::Pending(*pending_deaths);
        }
        match core::mem::replace(self, Self::Reaped)
        {
            Self::Collecting { held, .. } => DeathOutcome::Reap(held),
            // Matched as `Collecting` above; the other arms cannot occur.
            Self::Empty | Self::Reaped => DeathOutcome::Ignored,
        }
    }
}

impl<T> Default for InitReap<T>
{
    fn default() -> Self
    {
        Self::new()
    }
}

/// What procmgr knows of the release of init's `CSpace` (`QUERY_INIT_REAP`).
///
/// The kernel frees the `CSpace` some time after procmgr deleted its last
/// capability, so the reap leaves its probe `P` here, and each later
/// [`Release::settle`] reads it until it is released.
#[derive(Debug, PartialEq, Eq)]
pub enum Release<P>
{
    /// The reap has not run.
    Unreaped,
    /// The reap ran without a probe.
    Unchecked,
    /// The probe is not released yet.
    Held(P),
    /// The probe was released, and with it the `CSpace`.
    Released,
}

impl<P> Release<P>
{
    /// Record that the reap ran, with the probe it placed, if any.
    pub fn reaped(&mut self, probe: Option<P>)
    {
        *self = probe.map_or(Self::Unchecked, Self::Held);
    }

    /// Read a probe still held with `freed`. Returns the probe once, when it
    /// reads released, for the caller to give its page back. Any other state
    /// asks `freed` nothing.
    pub fn settle(&mut self, freed: impl FnOnce(&P) -> bool) -> Option<P>
    {
        if !matches!(self, Self::Held(probe) if freed(probe))
        {
            return None;
        }
        match core::mem::replace(self, Self::Released)
        {
            Self::Held(probe) => Some(probe),
            // Matched as `Held` above; the other arms cannot occur.
            Self::Unreaped | Self::Unchecked | Self::Released => None,
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn opened() -> InitReap<u32>
    {
        let mut m = InitReap::new();
        assert_eq!(m.check_first_round(0, FIRST_ROUND_CAPS), Ok(()));
        m.open(7);
        m
    }

    #[test]
    fn badged_sender_is_refused_on_every_handoff_label()
    {
        let mut m = opened();
        assert_eq!(
            InitReap::<u32>::new().check_first_round(16, FIRST_ROUND_CAPS),
            Err(Refusal::Unauthorized)
        );
        assert_eq!(m.donation(16).err(), Some(Refusal::Unauthorized));
        assert_eq!(m.done(16), Err(Refusal::Unauthorized));
        // A refused DONE does not arm the handoff: init's own DONE still
        // succeeds.
        assert_eq!(m.done(0), Ok(()));
    }

    #[test]
    fn first_round_is_refused_with_the_wrong_cap_count_or_while_open()
    {
        let empty = InitReap::<u32>::new();
        assert_eq!(
            empty.check_first_round(0, 3),
            Err(Refusal::Invalid(CapDisposition::Keep))
        );
        assert_eq!(
            opened().check_first_round(0, FIRST_ROUND_CAPS),
            Err(Refusal::Invalid(CapDisposition::Keep))
        );
    }

    #[test]
    fn donation_before_the_first_round_is_refused()
    {
        let mut empty = InitReap::<u32>::new();
        assert_eq!(
            empty.donation(0).err(),
            Some(Refusal::Invalid(CapDisposition::Keep))
        );
    }

    #[test]
    fn donation_into_an_open_handoff_reaches_the_reap()
    {
        let mut m = opened();
        *m.donation(0).expect("open handoff accepts donations") += 1;
        assert_eq!(m.death(), DeathOutcome::Pending(1));
        assert_eq!(m.death(), DeathOutcome::Reap(8));
    }

    #[test]
    fn done_twice_is_refused()
    {
        let mut m = opened();
        assert_eq!(m.done(0), Ok(()));
        assert_eq!(m.done(0), Err(Refusal::Invalid(CapDisposition::Release)));
    }

    #[test]
    fn reap_runs_on_the_second_death_when_armed()
    {
        let mut m = opened();
        assert_eq!(m.death(), DeathOutcome::Pending(1));
        assert_eq!(m.done(0), Ok(()));
        assert_eq!(m.death(), DeathOutcome::Reap(7));
    }

    #[test]
    fn double_death_before_arming_still_reaps()
    {
        let mut m = opened();
        assert_eq!(m.death(), DeathOutcome::Pending(1));
        assert_eq!(m.death(), DeathOutcome::Reap(7));
    }

    #[test]
    fn handoff_is_one_shot_after_the_reap()
    {
        let mut m = opened();
        let _ = m.death();
        let _ = m.death();
        assert_eq!(m.death(), DeathOutcome::Ignored);
        assert_eq!(
            m.check_first_round(0, FIRST_ROUND_CAPS),
            Err(Refusal::Invalid(CapDisposition::Release))
        );
        assert_eq!(
            m.donation(0).err(),
            Some(Refusal::Invalid(CapDisposition::Release))
        );
        assert_eq!(m.done(0), Err(Refusal::Invalid(CapDisposition::Release)));
    }

    #[test]
    fn death_with_no_open_handoff_is_ignored()
    {
        assert_eq!(InitReap::<u32>::new().death(), DeathOutcome::Ignored);
    }

    // Defect caught: an outcome fixed at the first read, which reports init's
    // `CSpace` held for the rest of the boot when the kernel frees it late.
    #[test]
    fn a_probe_released_late_reads_released_and_is_returned_once()
    {
        let mut r = Release::Unreaped;
        r.reaped(Some(7u32));
        for _ in 0..1000
        {
            assert_eq!(r.settle(|_| false), None);
            assert_eq!(r, Release::Held(7));
        }
        assert_eq!(r.settle(|&p| p == 7), Some(7));
        assert_eq!(r, Release::Released);
        assert_eq!(r.settle(|_| panic!("a released probe is not read")), None);
    }

    #[test]
    fn a_release_with_no_probe_reads_nothing()
    {
        let mut r = Release::<u32>::Unreaped;
        assert_eq!(r.settle(|_| panic!("no probe before the reap")), None);
        assert_eq!(r, Release::Unreaped);
        r.reaped(None);
        assert_eq!(r.settle(|_| panic!("no probe was placed")), None);
        assert_eq!(r, Release::Unchecked);
    }
}
