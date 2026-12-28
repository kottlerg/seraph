// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/dma_holds.rs

//! The memory reclaims procmgr holds back for the children created with
//! `procmgr_labels::CREATE_DMA_HOLD`.
//!
//! A started child whose creator set the flag is torn down as every child is,
//! but its `memmgr_labels::PROCESS_DIED` waits until the creator sends
//! `procmgr_labels::RELEASE_HOLD` on the child's release token: a device the
//! child drove may still be writing the child's frames until the creator has
//! confirmed its DMA stopped (`docs/process-lifecycle.md` § Process Death).
//! A `RELEASE_HOLD` only marks: before the teardown has taken the child it
//! disarms the child, whose teardown then reclaims it as any other
//! ([`crate::ProcessTable::release_hold`]), and after it, it marks the record,
//! which a teardown thread takes once the child's kernel objects are released
//! (`crate::teardowns`).
//! [`DmaHolds`] keeps the held records and reserves the room for each when
//! its child is armed, so the teardown that parks a record never allocates.
//! The request gate serves `RELEASE_HOLD` on a release token alone
//! (`procmgr_labels::TABLE`), under the child's badge
//! (`crate::request_badge`).

extern crate alloc;

use alloc::collections::TryReserveError;
use alloc::vec::Vec;

use ipc::badge::{Badge, Rights};
use ipc::procmgr_labels::RELEASE_TOKEN;

use crate::ProcessEntry;
use crate::jobs::TreeAttrs;

/// The badge of the release token procmgr derives for the held child
/// `badge`: kind `procmgr_labels::RELEASE_TOKEN` with no rights over the
/// child's process badge. A process badge is of kind 0
/// (`crate::badge_is_acceptable`), so the token's badge names no live
/// process, and procmgr's request gate serves it `RELEASE_HOLD` alone
/// (`procmgr_labels::TABLE`). `None` for a `badge` past the identity field,
/// which no process badge is.
#[must_use]
pub const fn release_token_badge(badge: u64) -> Option<u64>
{
    match Badge::new(RELEASE_TOKEN, Rights::NONE, badge)
    {
        Some(token) => Some(token.raw()),
        None => None,
    }
}

/// The memmgr record of a torn-down child whose reclaim is held back: what
/// procmgr needs to send its `PROCESS_DIED` once the creator releases it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldReclaim
{
    /// The child's process badge, which its process handle carries.
    pub badge: u64,
    /// The memmgr-side badge `PROCESS_DIED` names.
    pub memmgr_badge: u64,
    /// procmgr's slot of the child's badged memmgr SEND, deleted after the
    /// `PROCESS_DIED` round trip; zero when there is none.
    pub memmgr_send_cap: u64,
    /// The child's tree, whose turn the reclaim takes (`crate::teardowns`).
    pub tree: u64,
    /// The attributes of the child's tree.
    pub attrs: TreeAttrs,
    /// Since when the released reclaim waits, as [`ProcessEntry::queued`].
    pub queued: u64,
    /// The creator's `RELEASE_HOLD` came.
    released: bool,
    /// The child's teardown has ended, so its page tables no longer map the
    /// frames the reclaim returns.
    settled: bool,
}

impl HeldReclaim
{
    /// Whether a teardown thread may take the record: it was released, and
    /// the child's teardown has ended.
    #[must_use]
    pub const fn ready(&self) -> bool
    {
        self.released && self.settled
    }
}

/// The held reclaims, with room reserved for every armed child's.
///
/// Invariant: the vector's capacity is at least its length plus `armed`, so
/// [`Self::park`] pushes without growing it.
#[derive(Default)]
pub struct DmaHolds
{
    held: Vec<HeldReclaim>,
    /// Live entries whose `dma_hold` is set: each may park one record.
    armed: usize,
}

impl DmaHolds
{
    /// No held record and no armed child.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            held: Vec::new(),
            armed: 0,
        }
    }

    /// Reserve the room one more armed child's record takes when it parks.
    ///
    /// # Errors
    /// The allocation error when the heap cannot grow the records; nothing
    /// is armed then.
    pub fn arm(&mut self) -> Result<(), TryReserveError>
    {
        // A count of `usize::MAX` armed children cannot be reserved for, so
        // the saturated count fails the reservation below.
        let armed = self.armed.saturating_add(1);
        self.held.try_reserve(armed)?;
        self.armed = armed;
        Ok(())
    }

    /// Give back the room [`Self::arm`] reserved for one child, which is no
    /// longer armed.
    pub(crate) fn disarm(&mut self)
    {
        self.armed = self.armed.saturating_sub(1);
    }

    /// Settle the reclaim of `entry`, a child just taken out of the table
    /// for its teardown. Returns `true` when the reclaim is held: the entry
    /// was armed and its child started, so a device it drove may still reach
    /// its frames, and its record is parked until [`Self::release`]. Returns
    /// `false` when procmgr sends `PROCESS_DIED` now: the entry was not
    /// armed, or its child never ran and so never touched a device.
    pub fn park(&mut self, entry: &ProcessEntry) -> bool
    {
        if !entry.dma_hold
        {
            return false;
        }
        self.disarm();
        if !entry.started
        {
            return false;
        }
        // Room for this push was reserved when the entry was armed.
        self.held.push(HeldReclaim {
            badge: entry.badge,
            memmgr_badge: entry.memmgr_badge,
            memmgr_send_cap: entry.memmgr_send_cap,
            tree: entry.tree.id,
            attrs: entry.tree.attrs,
            queued: 0,
            released: false,
            settled: false,
        });
        true
    }

    /// Mark the held record of the child `badge`, which a `RELEASE_HOLD`
    /// names, released, to wait from the turn `turn` on. Returns `false` when
    /// no record is held for it, since it is live, was never armed or never
    /// existed, or when it was released already.
    pub fn release(&mut self, badge: u64, turn: u64) -> bool
    {
        self.held
            .iter_mut()
            .find(|r| r.badge == badge && !r.released)
            .map(|r| {
                r.released = true;
                r.queued = turn;
            })
            .is_some()
    }

    /// Count the tree `tree` as served in the turn `turn`: its records wait
    /// from there on.
    pub(crate) fn serve(&mut self, tree: u64, turn: u64)
    {
        for r in self.held.iter_mut().filter(|r| r.tree == tree)
        {
            r.queued = turn;
        }
    }

    /// Mark the held record of the child `badge`, if one is held, settled:
    /// its teardown has ended.
    pub(crate) fn settle(&mut self, badge: u64)
    {
        if let Some(r) = self.held.iter_mut().find(|r| r.badge == badge)
        {
            r.settled = true;
        }
    }

    /// The records a teardown thread may take ([`HeldReclaim::ready`]).
    pub(crate) fn ready(&self) -> impl Iterator<Item = &HeldReclaim>
    {
        self.held.iter().filter(|r| r.ready())
    }

    /// Take the held record of the child `badge` for its `PROCESS_DIED`.
    pub(crate) fn take(&mut self, badge: u64) -> Option<HeldReclaim>
    {
        let at = self.held.iter().position(|r| r.badge == badge)?;
        Some(self.held.swap_remove(at))
    }

    /// Whether a record is held for `badge`.
    #[must_use]
    pub fn holds(&self, badge: u64) -> bool
    {
        self.held.iter().any(|r| r.badge == badge)
    }

    /// Number of held records.
    #[must_use]
    pub fn len(&self) -> usize
    {
        self.held.len()
    }

    /// Whether no record is held.
    #[must_use]
    pub fn is_empty(&self) -> bool
    {
        self.held.is_empty()
    }

    /// Number of armed children, for the table's tests.
    #[cfg(test)]
    pub(crate) fn armed(&self) -> usize
    {
        self.armed
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "`dma_hold` and `started` are fields of the entry it builds"
    )]
    fn entry(badge: u64, dma_hold: bool, started: bool) -> ProcessEntry
    {
        ProcessEntry {
            badge,
            aspace_cap: 0,
            cspace_cap: 0,
            thread_cap: 0,
            pi_memory_cap: 0,
            tls_memory_cap: 0,
            argv_env_memory_cap: 0,
            memmgr_send_cap: 41,
            memmgr_badge: badge ^ 0xFF,
            namespace_override: 0,
            log_source: 0,
            cwd_override: 0,
            band_max: 0,
            reserve: false,
            fatal: false,
            entry_point: 0,
            tls_base_va: 0,
            stack_top_vaddr: 0,
            start_sp: 0,
            process_info_va: 0,
            started,
            dma_hold,
            no_debug: false,
            no_core: false,
            image: crate::ImageSpan::default(),
            threads: crate::ThreadRegistry::new(),
            name: crate::ProcessName::EMPTY,
            sign_roles: objsig::RoleSet::EMPTY,
            debugger: 0,
            parent: 0,
            contained: false,
            doomed: false,
            turn: 0,
            queued: 0,
            end: None,
            relay: 0,
            unanswered: false,
            end_queue: 0,
            end_correlator: 0,
            image_ref: 0,
            ended_with: None,
            image_key: crate::image_share::ImageKey {
                hash: [0; 64],
                len: 0,
            },
            quiesce: crate::quiesce::Quiesce::Idle,
            app: None,
            created_us: 0,
            holds: crate::holds::SpaceHolds::default(),
            observers: crate::observers::Observers::default(),
            events: crate::events::Events::default(),
            end_note: None,
            tree: crate::jobs::TreePlace::default(),
        }
    }

    #[test]
    fn an_unarmed_child_is_reclaimed_at_its_teardown()
    {
        let mut holds = DmaHolds::new();
        assert!(!holds.park(&entry(7, false, true)));
        assert!(holds.is_empty());
        assert!(!holds.release(7, 1));
    }

    // Defect caught: a record a teardown thread takes before its creator's
    // release, so a device still writes frames memmgr gave to another; or
    // before the child's teardown ended, so its page tables still map them; or
    // a second release accepted.
    #[test]
    fn an_armed_started_child_is_held_until_released_once_and_torn_down()
    {
        let ready = |holds: &DmaHolds| holds.ready().map(|r| r.badge).collect::<Vec<_>>();
        for release_first in [true, false]
        {
            let mut holds = DmaHolds::new();
            holds.arm().unwrap();
            assert!(holds.park(&entry(7, true, true)));
            assert!(holds.holds(7));
            if release_first
            {
                assert!(holds.release(7, 1));
            }
            else
            {
                holds.settle(7);
            }
            assert_eq!(ready(&holds), []);
            if release_first
            {
                holds.settle(7);
            }
            else
            {
                assert!(holds.release(7, 1));
            }
            assert!(!holds.release(7, 1));
            assert_eq!(ready(&holds), [7]);
            let taken = holds.take(7).unwrap();
            assert_eq!((taken.memmgr_badge, taken.memmgr_send_cap), (7 ^ 0xFF, 41));
            assert!(!holds.holds(7));
            assert!(!holds.release(7, 1));
        }
    }

    #[test]
    fn a_token_names_exactly_the_child_it_was_derived_for()
    {
        // Every bit a process badge may carry survives the split, and none
        // of the token's kind leaks into the child the token is served under.
        let top = ipc::badge::IDENTITY_MASK;
        for badge in [16, 0x0000_0001_0000_0010, top, top & !0xF]
        {
            let token = release_token_badge(badge).unwrap();
            assert_ne!(token, badge);
            assert_eq!(crate::request_badge(token), badge);
        }
        // No token over a value past the identity field.
        assert_eq!(release_token_badge(top + 1), None);
    }

    #[test]
    fn an_armed_child_that_never_started_is_reclaimed_at_once()
    {
        let mut holds = DmaHolds::new();
        holds.arm().unwrap();
        assert!(!holds.park(&entry(7, true, false)));
        assert!(holds.is_empty());
    }

    #[test]
    fn a_release_before_the_teardown_finds_nothing_and_the_teardown_still_holds()
    {
        // The creator's release that overtakes procmgr's reap of the child
        // must not let the reap free the frames.
        let mut holds = DmaHolds::new();
        holds.arm().unwrap();
        assert!(!holds.release(7, 1));
        assert!(holds.park(&entry(7, true, true)));
        holds.settle(7);
        assert_eq!(holds.ready().count(), 0);
        assert!(holds.release(7, 1));
    }

    #[test]
    fn every_armed_child_parks_without_growing_the_records()
    {
        let mut holds = DmaHolds::new();
        for _ in 0..5
        {
            holds.arm().unwrap();
        }
        let capacity = holds.held.capacity();
        assert!(capacity >= 5);
        for badge in 1..=5
        {
            assert!(holds.park(&entry(badge, true, true)));
        }
        assert_eq!(holds.held.capacity(), capacity);
        assert_eq!(holds.len(), 5);
    }

    #[test]
    fn a_release_takes_only_its_own_record()
    {
        let mut holds = DmaHolds::new();
        for badge in 1..=5
        {
            holds.arm().unwrap();
            assert!(holds.park(&entry(badge, true, true)));
        }
        assert!(holds.release(2, 1));
        for badge in 1..=5
        {
            holds.settle(badge);
        }
        assert_eq!(holds.ready().map(|r| r.badge).collect::<Vec<_>>(), [2]);
        assert_eq!(holds.take(2).map(|r| r.badge), Some(2));
        for badge in [1, 3, 4, 5]
        {
            assert!(holds.holds(badge));
        }
        assert_eq!(holds.len(), 4);
    }
}
