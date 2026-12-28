// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/grant/src/lib.rs

//! vfsd's grants of a block partition: the sequence that cuts a holder off a partition, apart
//! from the syscalls and IPC that carry it out
//! (`services/vfsd/docs/namespace-composition.md` § Revocation).
//!
//! vfsd registers a partition with its disk's block driver (`blk_labels::REGISTER_PARTITION`).
//! The driver answers with two caps of one grant (`services/drivers/virtio/blk/README.md`
//! § Grants and regions): the partition cap, which vfsd hands one holder, and the grant cap,
//! which vfsd keeps and alone can end the grant with. [`cut_off`] ends it: retire the grant
//! (`blk_labels::BLK_RETIRE_PARTITION`), which ends the holder's cap, every cap derived from it
//! and every block region registered through it, then delete the kept cap. A partition granted
//! again is registered again, as a new grant. The block driver's death at either step ends the
//! grant with it: devmgr revokes a dead driver's service endpoint, from which every cap of the
//! grant derives.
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

/// How the retire of a kept grant cap ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step
{
    /// The grant is retired.
    Done,
    /// The block driver is gone: devmgr's withdrawal revoked its service endpoint, the kept cap
    /// and every cap the grant reached with it, its regions ended.
    DriverGone,
    /// Any other outcome: the grant may still reach the partition.
    Failed,
}

impl Step
{
    /// Classify the reply to `BLK_RETIRE_PARTITION` on a grant cap vfsd kept: `Ok` what the
    /// reply gate made of it, `Err` the IPC call's error code. `NoReceiver` (the driver's
    /// receive right died with it) and `InvalidCapability` (devmgr's withdrawal revoked the cap
    /// the call was made on) are the driver's death. A call that timed out is
    /// [`Step::Failed`]: the driver may still hold the grant.
    ///
    /// `OUT_OF_BOUNDS` is [`Step::Done`]: the kept cap names a grant the driver made, so the
    /// driver refuses it only once that grant is retired, by an earlier retire whose reply was
    /// lost (`services/drivers/virtio/blk/README.md` § Label 10).
    #[must_use]
    pub fn of_retire(reply: Result<Result<(), reply::Fault>, i64>) -> Self
    {
        use syscall_abi::SyscallError;
        match reply
        {
            Ok(Ok(()) | Err(reply::Fault::Refused(ipc::blk_errors::OUT_OF_BOUNDS))) => Self::Done,
            Err(code)
                if code == SyscallError::NoReceiver as i64
                    || code == SyscallError::InvalidCapability as i64 =>
            {
                Self::DriverGone
            }
            Ok(Err(_)) | Err(_) => Self::Failed,
        }
    }
}

/// The two caps of one grant, as the block driver's `REGISTER_PARTITION` reply carries them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration
{
    /// The partition cap, for the holder.
    pub partition: u64,
    /// The grant cap, which vfsd keeps and ends the grant with ([`cut_off`]).
    pub grant: u64,
}

/// The operations a cut-off runs on a kept grant cap, which vfsd carries out with capability
/// syscalls and IPC to the block driver.
pub trait GrantOps
{
    /// Retire the grant `cap` names (`BLK_RETIRE_PARTITION` on `cap`), its reply classified
    /// by [`Step::of_retire`].
    fn retire(&mut self, cap: u64) -> Step;

    /// Delete `cap` from vfsd's `CSpace`.
    fn delete(&mut self, cap: u64);
}

/// A cut-off whose retire failed for a reason other than the block driver's death: the holder
/// may still reach the partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CutOffFailed;

/// End the grant `cap` names: retire it, then delete `cap`. The block driver's death ends the
/// grant too.
///
/// # Errors
/// [`CutOffFailed`] when the retire failed for another reason; `cap` is kept, so the cut-off
/// can be tried again. A retry finds the grant retired when the failed call was served
/// ([`Step::of_retire`]).
pub fn cut_off(ops: &mut impl GrantOps, cap: u64) -> Result<(), CutOffFailed>
{
    if ops.retire(cap) == Step::Failed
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
    /// caller must cut off before it registers the partition again. When that cut-off fails, the
    /// caller settles the place with the failure, which keeps the cap for the next take, and
    /// registers nothing. When it succeeds, the place stays taken for the new grant: the caller
    /// settles it only when that grant ends, or gives it back when it does not register one.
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
        /// Every retire is refused.
        Retire,
        /// The next retire is served and its reply lost: the call fails as interrupted.
        LoseRetireReply,
    }

    /// A model of one block driver and vfsd's caps on it: the grants the driver holds, and the
    /// regions each grant's holder registered. A grant's holder has a cap on the partition for
    /// as long as the grant lives.
    #[derive(Default)]
    struct Driver
    {
        /// The driver is dead: devmgr revoked its endpoint and everything derived from it.
        dead: bool,
        /// Live grants, by kept cap.
        grants: Vec<u64>,
        /// The kept cap of the grant of each live region.
        regions: Vec<u64>,
        /// Kept caps vfsd still holds.
        held: Vec<u64>,
        /// The step that fails, if any.
        fault: Option<Fault>,
        /// Die right before the next step.
        dying: bool,
        calls: Vec<&'static str>,
        next: u64,
    }

    impl Driver
    {
        /// Register the partition for a holder, which registers a region through its cap.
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
            self.regions.push(cap);
            self.held.push(cap);
            Some(cap)
        }

        /// Whether any holder still reaches the partition through `kept`'s grant.
        fn reached(&self, kept: u64) -> bool
        {
            !self.dead && (self.grants.contains(&kept) || self.regions.contains(&kept))
        }

        fn step(&mut self, name: &'static str)
        {
            self.calls.push(name);
            if core::mem::take(&mut self.dying)
            {
                self.die();
            }
        }

        /// The driver's side of `BLK_RETIRE_PARTITION` on `cap`.
        fn serve_retire(&mut self, cap: u64) -> Result<Result<(), reply::Fault>, i64>
        {
            if !self.grants.contains(&cap)
            {
                return Ok(Err(reply::Fault::Refused(ipc::blk_errors::OUT_OF_BOUNDS)));
            }
            self.grants.retain(|&g| g != cap);
            self.regions.retain(|&g| g != cap);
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
            self.regions.clear();
        }
    }

    impl GrantOps for Driver
    {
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

    // Defect caught: a cut-off holder keeping a region, or its cap, of the grant vfsd ended, or
    // the cap that ends the grant deleted before it is used.
    #[test]
    fn a_cut_off_retires_and_deletes_in_that_order()
    {
        let mut d = Driver::default();
        let kept = d.register().unwrap();
        assert!(d.reached(kept));
        assert_eq!(cut_off(&mut d, kept), Ok(()));
        assert!(!d.reached(kept));
        assert_eq!(d.grants, Vec::<u64>::new());
        assert_eq!(d.held, Vec::<u64>::new());
        assert_eq!(d.calls, ["register", "retire", "delete"]);
    }

    // Defect caught: a driver's death reported as a failure (a restart or a swap hand-out
    // refused for good).
    #[test]
    fn a_driver_death_before_the_retire_ends_the_grant()
    {
        let mut d = Driver::default();
        let kept = d.register().unwrap();
        d.dying = true;
        assert_eq!(cut_off(&mut d, kept), Ok(()));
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
        d.fault = Some(Fault::Retire);
        assert_eq!(cut_off(&mut d, kept), Err(CutOffFailed));
        assert!(d.reached(kept), "the grant is live until the retire");
        assert_eq!(d.held, [kept]);
        d.fault = None;
        assert_eq!(cut_off(&mut d, kept), Ok(()));
        assert!(!d.reached(kept));
        assert_eq!(d.held, Vec::<u64>::new());
    }

    // Defect caught: a retire served but its reply lost failing every retry, the grant being
    // retired already.
    #[test]
    fn a_retry_after_a_served_retire_whose_reply_was_lost_completes()
    {
        let mut d = Driver::default();
        let kept = d.register().unwrap();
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

    // Defect caught: a second grant of the range sharing the first's identity, so the first
    // holder's late requests reach the second grant.
    #[test]
    fn a_grant_again_is_a_new_registration_the_old_holder_does_not_reach()
    {
        let mut d = Driver::default();
        let first = d.register().unwrap();
        cut_off(&mut d, first).unwrap();
        let second = d.register().unwrap();
        assert_ne!(first, second);
        assert!(!d.reached(first));
        assert!(d.reached(second));
    }

    #[test]
    fn a_retire_reply_tells_a_retired_grant_and_a_dead_driver_from_a_failure()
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
            Step::of_retire(Err(SyscallError::InvalidCapability as i64)),
            Step::DriverGone
        );
        assert_eq!(
            Step::of_retire(Err(SyscallError::Interrupted as i64)),
            Step::Failed
        );
    }
}
