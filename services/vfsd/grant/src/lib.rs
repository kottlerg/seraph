// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/grant/src/lib.rs

//! vfsd's grants of a block partition: the sequence that cuts a holder off a partition, apart
//! from the syscalls and IPC that carry it out
//! (`services/vfsd/docs/namespace-composition.md` § Revocation).
//!
//! vfsd registers a partition with its disk's block driver (`blk_labels::REGISTER_PARTITION`),
//! keeps the partition cap the driver mints, and hands one holder a derivation of it. The
//! driver's badge on that cap is one grant (`services/drivers/virtio/blk/README.md` § Grants
//! and regions). [`cut_off`] ends it in the order the driver's model needs: revoke the
//! derivations, retire the badge (`blk_labels::BLK_RETIRE_PARTITION`), which ends every block
//! region registered through it and refuses every later request carrying it, then delete the
//! kept cap. A partition granted again is registered again, under a new badge. The block
//! driver's death at any step ends the grant with it: devmgr revokes a dead driver's service
//! endpoint, from which the kept cap and every region cap derive.
//!
//! [`Grants`] is the ledger of the partitions mounts are given: it allows one grant of a
//! partition at a time, and keeps the cap of a grant whose cut-off failed, so the partition
//! goes to no new holder until that grant is cut off.
//!
//! The crate performs no I/O; vfsd supplies the operations through [`GrantOps`], so the
//! sequence is host-tested (see
//! [coding-standards.md](../../../../docs/coding-standards.md#d-testing-invariants)).

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::vec::Vec;

use ipc::reply;

/// How one step on a partition cap ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step
{
    /// The step was carried out.
    Done,
    /// The block driver is gone: devmgr's withdrawal revoked its service endpoint, the kept cap
    /// and every cap the grant reached with it, its regions ended.
    DriverGone,
    /// Any other outcome: the grant may still reach the partition.
    Failed,
}

impl Step
{
    /// Classify a call on the kept cap: `Ok(true)` for its success, `Ok(false)` for any other
    /// reply, `Err` the syscall's or the IPC call's error code. `NoReceiver` (the driver's
    /// receive right died with it) and `InvalidCapability` (devmgr's withdrawal revoked the cap
    /// the call was made on) are the driver's death.
    #[must_use]
    pub fn of(outcome: Result<bool, i64>) -> Self
    {
        use syscall_abi::SyscallError;
        match outcome
        {
            Ok(true) => Self::Done,
            Err(code)
                if code == SyscallError::NoReceiver as i64
                    || code == SyscallError::InvalidCapability as i64 =>
            {
                Self::DriverGone
            }
            Ok(false) | Err(_) => Self::Failed,
        }
    }

    /// Classify the reply to `BLK_RETIRE_PARTITION` on a partition cap vfsd kept: `Ok` what the
    /// reply gate made of it, `Err` the IPC call's error code, as [`Step::of`] reads it. A call
    /// that timed out is [`Step::Failed`]: the driver may still hold the grant.
    ///
    /// `OUT_OF_BOUNDS` is [`Step::Done`]: the kept cap carries a partition badge the driver
    /// minted, so the driver refuses it only once the badge is retired, by its holder or by an
    /// earlier retire whose reply was lost (`services/drivers/virtio/blk/README.md` § Label 10).
    #[must_use]
    pub fn of_retire(reply: Result<Result<(), reply::Fault>, i64>) -> Self
    {
        match reply
        {
            Ok(Ok(()) | Err(reply::Fault::Refused(ipc::blk_errors::OUT_OF_BOUNDS))) => Self::Done,
            Ok(Err(_)) => Self::Failed,
            Err(code) => Self::of(Err(code)),
        }
    }
}

/// The operations a cut-off runs on a kept partition cap, which vfsd carries out with
/// capability syscalls and IPC to the block driver.
pub trait GrantOps
{
    /// Revoke every cap derived from `cap`, keeping `cap` (`cap_revoke_all`).
    fn revoke_descendants(&mut self, cap: u64) -> Step;

    /// Retire the grant `cap` carries (`BLK_RETIRE_PARTITION` on `cap`), its reply classified
    /// by [`Step::of_retire`].
    fn retire(&mut self, cap: u64) -> Step;

    /// Delete `cap` from vfsd's `CSpace`.
    fn delete(&mut self, cap: u64);
}

/// A cut-off whose retire failed for a reason other than the block driver's death: the grant
/// may still reach the partition, through a derivation the revoke missed or a block region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CutOffFailed;

/// End the grant `cap` carries: revoke its derivations, retire its badge, delete `cap`.
///
/// The retire is what ends the grant: once the driver has retired the badge it serves no
/// request carrying it, so a derivation a failed revoke left reaches nothing, and the retire
/// runs whatever the revoke's outcome. The block driver's death at either step ends the grant
/// too, and the retire is not sent to a driver the revoke found gone.
///
/// # Errors
/// [`CutOffFailed`] when the retire failed for another reason; `cap` is kept, so the cut-off
/// can be tried again. A retry finds the badge retired when the failed call was served
/// ([`Step::of_retire`]).
pub fn cut_off(ops: &mut impl GrantOps, cap: u64) -> Result<(), CutOffFailed>
{
    if ops.revoke_descendants(cap) != Step::DriverGone && ops.retire(cap) == Step::Failed
    {
        return Err(CutOffFailed);
    }
    ops.delete(cap);
    Ok(())
}

/// The partition a grant is of: its disk's index in vfsd's disk table, which names the same
/// disk for the rest of the boot, and the first block of the partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place
{
    pub disk: usize,
    pub first_lba: u64,
}

/// What stands on a [`Place`] of the ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Standing
{
    /// A holder has the partition, or a grant of it is being made or cut off.
    Granted,
    /// The grant of this kept cap ended for vfsd and its cut-off failed.
    Uncut(u64),
}

/// Why [`Grants::take`] gave no place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TakeError
{
    /// The partition is granted already.
    Granted,
    /// The ledger could not grow.
    OutOfMemory,
}

/// The grants vfsd made of partitions to mounts, one entry a partition. A partition with no
/// entry is granted to no one.
///
/// Whoever grants a partition takes its place first ([`Grants::take`]) and settles it when the
/// grant ended ([`Grants::settle`]) or was not made ([`Grants::give_back`]). The IPC between
/// runs outside the ledger's lock, the taken place keeping others from the partition.
#[derive(Debug, Default)]
pub struct Grants
{
    entries: Vec<(Place, Standing)>,
}

impl Grants
{
    /// No partition granted.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            entries: Vec::new(),
        }
    }

    /// Take `place` for a new grant. `Some` is the kept cap of an earlier grant of it that the
    /// caller must cut off, settling the place with the outcome, before it registers the
    /// partition again.
    ///
    /// # Errors
    /// [`TakeError`], with the ledger unchanged.
    pub fn take(&mut self, place: Place) -> Result<Option<u64>, TakeError>
    {
        let Some((_, standing)) = self.entries.iter_mut().find(|(at, _)| *at == place)
        else
        {
            self.entries
                .try_reserve(1)
                .map_err(|_| TakeError::OutOfMemory)?;
            self.entries.push((place, Standing::Granted));
            return Ok(None);
        };
        match core::mem::replace(standing, Standing::Granted)
        {
            Standing::Granted => Err(TakeError::Granted),
            Standing::Uncut(cap) => Ok(Some(cap)),
        }
    }

    /// Give back `place`, taken for a grant that was not made.
    pub fn give_back(&mut self, place: Place)
    {
        self.entries.retain(|(at, _)| *at != place);
    }

    /// Settle `place` with how the cut-off of the grant on it, whose kept cap is `cap`, ended:
    /// the place is free again, or, the cut-off having failed, the ledger keeps `cap` for the
    /// next [`Grants::take`].
    pub fn settle(&mut self, place: Place, cap: u64, cut: Result<(), CutOffFailed>)
    {
        match cut
        {
            Ok(()) => self.give_back(place),
            Err(CutOffFailed) =>
            {
                if let Some((_, standing)) = self.entries.iter_mut().find(|(at, _)| *at == place)
                {
                    *standing = Standing::Uncut(cap);
                }
            }
        }
    }

    /// Take out the kept cap of one grant on the disk at `disk` whose cut-off failed, for the
    /// caller to delete: the disk is gone, and every grant on it with its driver. `None` when
    /// none is left. The place of a grant still held is settled by whoever ends it.
    pub fn take_uncut(&mut self, disk: usize) -> Option<u64>
    {
        let (index, cap) =
            self.entries
                .iter()
                .enumerate()
                .find_map(|(index, (at, standing))| match standing
                {
                    Standing::Uncut(cap) if at.disk == disk => Some((index, *cap)),
                    Standing::Uncut(_) | Standing::Granted => None,
                })?;
        self.entries.swap_remove(index);
        Some(cap)
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A failure the model injects.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Fault
    {
        /// Every revoke fails.
        Revoke,
        /// Every retire is refused.
        Retire,
        /// The next retire is served and its reply lost: the call fails as interrupted.
        LoseRetireReply,
    }

    /// A model of one block driver and vfsd's caps on it: the grants the driver holds, the
    /// derivations of each kept cap, and the regions each grant's holder registered.
    #[derive(Default)]
    struct Driver
    {
        /// The driver is dead: devmgr revoked its endpoint and everything derived from it.
        dead: bool,
        /// Live grants, by kept cap.
        grants: Vec<u64>,
        /// `(kept, child)` of each live derivation.
        derived: Vec<(u64, u64)>,
        /// `(kept, region)` of each live region.
        regions: Vec<(u64, u64)>,
        /// Kept caps vfsd still holds.
        held: Vec<u64>,
        /// The step that fails, if any.
        fault: Option<Fault>,
        /// Die right before the step this many steps on (`Some(0)`: the next one).
        die_before: Option<usize>,
        calls: Vec<&'static str>,
        next: u64,
    }

    impl Driver
    {
        fn register(&mut self) -> Option<u64>
        {
            self.step("register");
            if self.dead
            {
                return None;
            }
            self.next += 1;
            let cap = self.next;
            self.grants.push(cap);
            self.held.push(cap);
            Some(cap)
        }

        /// Hand a holder a derivation of `kept`, which registers a region through it.
        fn derive(&mut self, kept: u64) -> Option<u64>
        {
            self.step("derive");
            if self.dead || !self.grants.contains(&kept)
            {
                return None;
            }
            self.next += 1;
            let child = self.next;
            self.derived.push((kept, child));
            self.regions.push((kept, child));
            Some(child)
        }

        /// Whether any holder still reaches the partition through `kept`'s grant.
        fn reached(&self, kept: u64) -> bool
        {
            !self.dead
                && ((self.grants.contains(&kept) && self.derived.iter().any(|&(k, _)| k == kept))
                    || self.regions.iter().any(|&(k, _)| k == kept))
        }

        fn step(&mut self, name: &'static str)
        {
            self.calls.push(name);
            match self.die_before
            {
                Some(0) =>
                {
                    self.die_before = None;
                    self.die();
                }
                Some(n) => self.die_before = Some(n - 1),
                None =>
                {}
            }
        }

        /// The driver's side of `BLK_RETIRE_PARTITION` on `cap`, sent by vfsd or by the holder
        /// of a derivation, which carries the same badge.
        fn serve_retire(&mut self, cap: u64) -> Result<Result<(), reply::Fault>, i64>
        {
            if !self.grants.contains(&cap)
            {
                return Ok(Err(reply::Fault::Refused(ipc::blk_errors::OUT_OF_BOUNDS)));
            }
            self.grants.retain(|&g| g != cap);
            self.regions.retain(|&(k, _)| k != cap);
            if self.fault == Some(Fault::LoseRetireReply)
            {
                self.fault = None;
                return Err(syscall_abi::SyscallError::Interrupted as i64);
            }
            Ok(Ok(()))
        }

        fn die(&mut self)
        {
            self.dead = true;
            self.grants.clear();
            self.derived.clear();
            self.regions.clear();
        }
    }

    impl GrantOps for Driver
    {
        fn revoke_descendants(&mut self, cap: u64) -> Step
        {
            self.step("revoke");
            if self.dead
            {
                return Step::DriverGone;
            }
            if self.fault == Some(Fault::Revoke)
            {
                return Step::Failed;
            }
            // The revoke reaches the derivations, not the regions minted from the driver's
            // endpoint.
            self.derived.retain(|&(k, _)| k != cap);
            Step::Done
        }

        fn retire(&mut self, cap: u64) -> Step
        {
            self.step("retire");
            if self.dead
            {
                return Step::DriverGone;
            }
            if self.fault == Some(Fault::Retire)
            {
                return Step::of_retire(Ok(Err(reply::Fault::Malformed)));
            }
            Step::of_retire(self.serve_retire(cap))
        }

        fn delete(&mut self, cap: u64)
        {
            self.calls.push("delete");
            self.held.retain(|&h| h != cap);
        }
    }

    // Defect caught: a cut-off holder keeping a region, or a derivation, of the grant vfsd ended.
    #[test]
    fn a_cut_off_revokes_retires_and_deletes_in_that_order()
    {
        let mut d = Driver::default();
        let kept = d.register().unwrap();
        d.derive(kept).unwrap();
        assert!(d.reached(kept));
        assert_eq!(cut_off(&mut d, kept), Ok(()));
        assert!(!d.reached(kept));
        assert_eq!(d.grants, Vec::<u64>::new());
        assert_eq!(d.held, Vec::<u64>::new());
        assert_eq!(
            d.calls,
            ["register", "derive", "revoke", "retire", "delete"]
        );
    }

    // Defect caught: a driver death mid-sequence reported as a failure (a restart or a swap
    // hand-out refused for good), or a step after it treated as live.
    #[test]
    fn a_driver_death_before_any_step_ends_the_grant()
    {
        for die_at in 0..3
        {
            let mut d = Driver::default();
            let kept = d.register().unwrap();
            d.derive(kept).unwrap();
            d.die_before = Some(die_at);
            assert_eq!(cut_off(&mut d, kept), Ok(()), "death before step {die_at}");
            assert!(!d.reached(kept));
            assert_eq!(d.held, Vec::<u64>::new());
        }
    }

    // Defect caught: a holder a failed revoke missed still reaching the partition, the retire
    // having been skipped.
    #[test]
    fn a_failed_revoke_still_retires_and_the_missed_derivation_reaches_nothing()
    {
        let mut d = Driver::default();
        let kept = d.register().unwrap();
        d.derive(kept).unwrap();
        d.fault = Some(Fault::Revoke);
        assert_eq!(cut_off(&mut d, kept), Ok(()));
        assert_eq!(d.derived.len(), 1, "the revoke missed the derivation");
        assert!(!d.reached(kept));
        assert_eq!(d.held, Vec::<u64>::new());
    }

    // Defect caught: the kept cap deleted after a failed retire, leaving nothing to retry the
    // cut-off with while the holder still reaches the partition.
    #[test]
    fn a_failed_retire_keeps_the_cap_and_a_retry_completes()
    {
        let mut d = Driver::default();
        let kept = d.register().unwrap();
        d.derive(kept).unwrap();
        d.fault = Some(Fault::Retire);
        assert_eq!(cut_off(&mut d, kept), Err(CutOffFailed));
        assert!(d.reached(kept), "the region is live until the retire");
        assert_eq!(d.held, [kept]);
        d.fault = None;
        assert_eq!(cut_off(&mut d, kept), Ok(()));
        assert!(!d.reached(kept));
        assert_eq!(d.held, Vec::<u64>::new());
    }

    // Defect caught: a grant its holder retired treated as a failed cut-off, so the granter
    // never grants the partition again.
    #[test]
    fn a_grant_its_holder_retired_cuts_off()
    {
        let mut d = Driver::default();
        let kept = d.register().unwrap();
        d.derive(kept).unwrap();
        assert_eq!(d.serve_retire(kept), Ok(Ok(())));
        assert_eq!(cut_off(&mut d, kept), Ok(()));
        assert!(!d.reached(kept));
        assert_eq!(d.held, Vec::<u64>::new());
    }

    // Defect caught: a retire served but its reply lost failing every retry, the badge being
    // retired already.
    #[test]
    fn a_retry_after_a_served_retire_whose_reply_was_lost_completes()
    {
        let mut d = Driver::default();
        let kept = d.register().unwrap();
        d.derive(kept).unwrap();
        d.fault = Some(Fault::LoseRetireReply);
        assert_eq!(cut_off(&mut d, kept), Err(CutOffFailed));
        assert!(!d.reached(kept));
        assert_eq!(d.held, [kept]);
        assert_eq!(cut_off(&mut d, kept), Ok(()));
        assert_eq!(d.held, Vec::<u64>::new());
    }

    const PLACE: Place = Place {
        disk: 1,
        first_lba: 2048,
    };

    /// Grant `place` on `driver` as vfsd does: take the place, cut off what an earlier grant
    /// left, register. `None` when a step refuses it, the place settled.
    fn grant_place(grants: &mut Grants, driver: &mut Driver, place: Place) -> Option<u64>
    {
        if let Some(earlier) = grants.take(place).ok()?
        {
            let cut = cut_off(driver, earlier);
            if cut.is_err()
            {
                grants.settle(place, earlier, cut);
                return None;
            }
        }
        let kept = driver.register();
        if kept.is_none()
        {
            grants.give_back(place);
        }
        kept
    }

    // Defect caught: a partition whose grant was not retired registered again, a second driver
    // writing it while the first one's regions still reach it.
    #[test]
    fn a_partition_whose_cut_off_failed_goes_to_no_new_holder_until_it_is_cut_off()
    {
        let (mut grants, mut d) = (Grants::new(), Driver::default());
        let first = grant_place(&mut grants, &mut d, PLACE).unwrap();
        d.derive(first).unwrap();
        d.fault = Some(Fault::Retire);
        let cut = cut_off(&mut d, first);
        grants.settle(PLACE, first, cut);
        assert!(d.reached(first));

        assert_eq!(grant_place(&mut grants, &mut d, PLACE), None);
        assert_eq!(d.held, [first], "the cap that cuts the grant off is kept");
        assert_eq!(d.grants, [first], "nothing registered over it");

        d.fault = None;
        let second = grant_place(&mut grants, &mut d, PLACE).unwrap();
        assert!(!d.reached(first));
        assert_eq!(d.held, [second]);
        assert_eq!(d.grants, [second]);
    }

    #[test]
    fn a_partition_has_one_grant_at_a_time_and_another_is_apart_from_it()
    {
        let (mut grants, mut d) = (Grants::new(), Driver::default());
        let first = grant_place(&mut grants, &mut d, PLACE).unwrap();
        assert_eq!(grants.take(PLACE), Err(TakeError::Granted));
        let elsewhere = Place { disk: 2, ..PLACE };
        let further = Place {
            first_lba: 4096,
            ..PLACE
        };
        assert_eq!(grants.take(elsewhere), Ok(None));
        assert_eq!(grants.take(further), Ok(None));
        let cut = cut_off(&mut d, first);
        grants.settle(PLACE, first, cut);
        assert_eq!(grants.take(PLACE), Ok(None));
        assert_eq!(grants.take(elsewhere), Err(TakeError::Granted));
    }

    // Defect caught: a refused registration leaving the partition taken for good.
    #[test]
    fn a_place_whose_grant_was_not_made_is_free()
    {
        let (mut grants, mut d) = (Grants::new(), Driver::default());
        d.die();
        assert_eq!(grant_place(&mut grants, &mut d, PLACE), None);
        assert_eq!(grants.take(PLACE), Ok(None));
    }

    #[test]
    fn a_removed_disk_gives_up_the_uncut_caps_of_its_grants_alone()
    {
        let mut grants = Grants::new();
        let further = Place {
            first_lba: 4096,
            ..PLACE
        };
        let elsewhere = Place { disk: 2, ..PLACE };
        for (place, cap) in [(PLACE, 7), (further, 8), (elsewhere, 9)]
        {
            assert_eq!(grants.take(place), Ok(None));
            grants.settle(place, cap, Err(CutOffFailed));
        }
        let held = Place {
            first_lba: 8192,
            ..PLACE
        };
        assert_eq!(grants.take(held), Ok(None));
        let mut taken: Vec<u64> = core::iter::from_fn(|| grants.take_uncut(1)).collect();
        taken.sort_unstable();
        assert_eq!(taken, [7, 8]);
        assert_eq!(grants.take(held), Err(TakeError::Granted));
        assert_eq!(grants.take(elsewhere), Ok(Some(9)));
    }

    // Defect caught: a second grant of the range sharing the first's badge, so the first
    // holder's late requests reach the second grant.
    #[test]
    fn a_grant_again_is_a_new_registration_the_old_holder_does_not_reach()
    {
        let mut d = Driver::default();
        let first = d.register().unwrap();
        d.derive(first).unwrap();
        cut_off(&mut d, first).unwrap();
        let second = d.register().unwrap();
        assert_ne!(first, second);
        d.derive(second).unwrap();
        assert!(!d.reached(first));
        assert!(d.reached(second));
    }

    #[test]
    fn a_step_reply_classifies_the_drivers_death_apart_from_other_failures()
    {
        use syscall_abi::SyscallError;
        assert_eq!(Step::of(Ok(true)), Step::Done);
        assert_eq!(Step::of(Ok(false)), Step::Failed);
        assert_eq!(
            Step::of(Err(SyscallError::NoReceiver as i64)),
            Step::DriverGone
        );
        assert_eq!(
            Step::of(Err(SyscallError::InvalidCapability as i64)),
            Step::DriverGone
        );
        assert_eq!(
            Step::of(Err(SyscallError::Interrupted as i64)),
            Step::Failed
        );
    }

    #[test]
    fn a_retire_reply_counts_an_already_retired_badge_as_done()
    {
        use ipc::blk_errors::{DEVICE_FAULT, OUT_OF_BOUNDS};
        use syscall_abi::SyscallError;
        let refused = |code| Step::of_retire(Ok(Err(reply::Fault::Refused(code))));
        assert_eq!(Step::of_retire(Ok(Ok(()))), Step::Done);
        assert_eq!(refused(OUT_OF_BOUNDS), Step::Done);
        assert_eq!(refused(DEVICE_FAULT), Step::Failed);
        assert_eq!(
            Step::of_retire(Ok(Err(reply::Fault::Malformed))),
            Step::Failed
        );
        assert_eq!(
            Step::of_retire(Err(SyscallError::WouldBlock as i64)),
            Step::Failed
        );
        assert_eq!(
            Step::of_retire(Err(SyscallError::NoReceiver as i64)),
            Step::DriverGone
        );
        assert_eq!(
            Step::of_retire(Err(SyscallError::Interrupted as i64)),
            Step::Failed
        );
    }
}
