// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/swap/src/lib.rs

//! vfsd's hand-out of the swap partition: the decisions of
//! `vfsd_labels::GET_SWAP_PARTITION` (`services/vfsd/docs/vfs-ipc-interface.md`), apart from the
//! syscalls and IPC that carry them out.
//!
//! [`SwapPartition`] keeps the grant cap of the current grant of the swap partition, and each
//! hand-out is a grant of its own, whose partition cap goes to the caller. One holder at a time
//! reaches the partition: a hand-out cuts the previous grant off (`grant::cut_off`), refusing
//! when that fails, then looks the partition up and registers it as a new grant. vfsd calls
//! [`SwapPartition::hand_out`] under one lock, so two hand-outs never interleave.
//!
//! The crate performs no I/O; vfsd supplies the operations through [`SwapOps`], so the hand-out
//! is host-tested (see
//! [coding-standards.md](../../../../docs/coding-standards.md#d-testing-invariants)).

#![cfg_attr(not(test), no_std)]

use grant::{GrantOps, Registration};
use roles::{LookupError, PartitionLocation};

/// The operations a hand-out runs, which vfsd carries out with IPC and capability syscalls:
/// those of a cut-off ([`GrantOps`]), and these.
pub trait SwapOps: GrantOps
{
    /// Look up the swap partition: the one the storage statement names, else the boot disk's
    /// by type and priority (`docs/storage.md` § GPT Role-GUID Discovery).
    ///
    /// # Errors
    /// What a hand-out fails with: a [`LookupError`] as its [`HandOutError`], and
    /// [`HandOutError::NoBlockLayer`] when no block layer serves.
    fn lookup(&mut self) -> Result<PartitionLocation, HandOutError>;

    /// Have `location` granted by its disk's block driver and return the two caps of the
    /// grant.
    ///
    /// # Errors
    /// [`HandOutError::Register`] or [`HandOutError::NoBlockLayer`].
    fn register(&mut self, location: &PartitionLocation) -> Result<Registration, HandOutError>;
}

/// Why a hand-out returned no cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandOutError
{
    /// There is no swap partition: none on the boot disk and none named, the named one not
    /// found, or the named one of another type.
    NoPartition,
    /// Two or more swap partitions answer equally: a tie at the highest priority on the boot
    /// disk, or the named one found twice.
    Ambiguous,
    /// The cut-off of the previous grant failed (`grant::CutOffFailed`): no new grant is
    /// made, so the previous holder stays the only one, and a later hand-out tries the cut-off
    /// again.
    CutOff,
    /// The grant was refused, or the call failed. No holder reaches the partition until a
    /// later hand-out succeeds.
    Register,
    /// No block layer serves, to look a disk up or to ask for the grant. No holder reaches
    /// the partition until a later hand-out succeeds.
    NoBlockLayer,
}

impl From<LookupError> for HandOutError
{
    fn from(why: LookupError) -> Self
    {
        match why
        {
            LookupError::NotFound | LookupError::WrongType | LookupError::Elsewhere { .. } =>
            {
                Self::NoPartition
            }
            LookupError::DuplicateTie => Self::Ambiguous,
        }
    }
}

/// The grant cap of the swap partition's current grant.
#[derive(Debug, Default)]
pub struct SwapPartition
{
    /// The grant cap of the current grant, or `0` when none is registered.
    kept: u64,
}

impl SwapPartition
{
    /// No grant made yet.
    #[must_use]
    pub const fn new() -> Self
    {
        Self { kept: 0 }
    }

    /// The grant cap of the current grant, or `0` when none is registered.
    #[must_use]
    pub fn kept(&self) -> u64
    {
        self.kept
    }

    /// Hand out a cap on the swap partition and return it.
    ///
    /// A hand-out with a grant registered first cuts it off (`grant::cut_off`), ending the
    /// previous holder's reach, its block regions included; a block driver that is gone took
    /// them with it. Then it looks the partition up, so a disk served since the last hand-out
    /// is seen, and registers it as a new grant, whose grant cap the hand-out keeps and whose
    /// partition cap it returns. A step that fails keeps nothing but the grant that stays to be
    /// cut off.
    ///
    /// # Errors
    /// The [`HandOutError`] of the step that failed.
    pub fn hand_out(&mut self, ops: &mut impl SwapOps) -> Result<u64, HandOutError>
    {
        if self.kept != 0
        {
            grant::cut_off(ops, self.kept).map_err(|grant::CutOffFailed| HandOutError::CutOff)?;
            self.kept = 0;
        }
        let location = ops.lookup()?;
        let made = ops.register(&location)?;
        self.kept = made.grant;
        Ok(made.partition)
    }
}

#[cfg(test)]
mod tests
{
    use grant::Step;
    use ipc::reply::Fault;

    use super::*;

    const LOCATION: PartitionLocation = PartitionLocation {
        disk: 1,
        first_lba: 0x80_0000,
        length_lba: 0x2_0000,
    };

    /// A model of vfsd's operations on one block driver: the grants it holds, and the region
    /// each holder registered through its grant.
    struct Model
    {
        lookup: Result<PartitionLocation, LookupError>,
        /// The steps that fail: `"register"`, `"retire"`, and `"serve"`, a lookup with no
        /// block layer to answer it.
        fails: Vec<&'static str>,
        /// The driver is dead: devmgr revoked its endpoint and everything derived from it.
        dead: bool,
        /// Die right before the step this many steps on.
        die_before: Option<usize>,
        /// The location and the two caps of each live grant.
        grants: Vec<(PartitionLocation, Registration)>,
        /// The two caps of the grant of each live region.
        regions: Vec<Registration>,
        /// Kept caps vfsd holds.
        held: Vec<u64>,
        next_cap: u64,
        calls: Vec<&'static str>,
    }

    impl Model
    {
        fn with_partition() -> Self
        {
            Self::with_lookup(Ok(LOCATION))
        }

        fn with_lookup(lookup: Result<PartitionLocation, LookupError>) -> Self
        {
            Model {
                lookup,
                fails: Vec::new(),
                dead: false,
                die_before: None,
                grants: Vec::new(),
                regions: Vec::new(),
                held: Vec::new(),
                next_cap: 100,
                calls: Vec::new(),
            }
        }

        fn mint(&mut self) -> u64
        {
            self.next_cap += 1;
            self.next_cap
        }

        fn step(&mut self, name: &'static str)
        {
            self.calls.push(name);
            match self.die_before
            {
                Some(0) =>
                {
                    self.die_before = None;
                    self.dead = true;
                    self.grants.clear();
                    self.regions.clear();
                }
                Some(n) => self.die_before = Some(n - 1),
                None =>
                {}
            }
        }

        /// The driver's side of `BLK_RETIRE_PARTITION` on `cap`.
        fn serve_retire(&mut self, cap: u64) -> Result<(), Fault>
        {
            if !self.grants.iter().any(|(_, made)| made.grant == cap)
            {
                return Err(Fault::Refused(ipc::blk_errors::OUT_OF_BOUNDS));
            }
            self.grants.retain(|(_, made)| made.grant != cap);
            self.regions.retain(|made| made.grant != cap);
            Ok(())
        }

        /// The holders that reach the partition: through the partition cap of a live grant, or
        /// through a region.
        fn reaching(&self) -> Vec<u64>
        {
            let granted = self.grants.iter().map(|(_, made)| made);
            let mut out: Vec<u64> = granted
                .chain(self.regions.iter())
                .map(|made| made.partition)
                .collect();
            out.sort_unstable();
            out.dedup();
            out
        }

        /// The kept cap of each live grant, with its location.
        fn kept(&self) -> Vec<(PartitionLocation, u64)>
        {
            self.grants
                .iter()
                .map(|&(location, made)| (location, made.grant))
                .collect()
        }
    }

    impl GrantOps for Model
    {
        fn retire(&mut self, cap: u64) -> Step
        {
            self.step("retire");
            if self.dead
            {
                return Step::DriverGone;
            }
            if self.fails.contains(&"retire")
            {
                return Step::of_retire(Ok(Err(Fault::Malformed)));
            }
            Step::of_retire(Ok(self.serve_retire(cap)))
        }

        fn delete(&mut self, cap: u64)
        {
            self.step("delete");
            self.held.retain(|&h| h != cap);
        }
    }

    impl SwapOps for Model
    {
        fn lookup(&mut self) -> Result<PartitionLocation, HandOutError>
        {
            self.step("lookup");
            if self.fails.contains(&"serve")
            {
                return Err(HandOutError::NoBlockLayer);
            }
            Ok(self.lookup?)
        }

        fn register(&mut self, location: &PartitionLocation) -> Result<Registration, HandOutError>
        {
            self.step("register");
            if self.fails.contains(&"register") || self.dead
            {
                return Err(HandOutError::Register);
            }
            let made = Registration {
                partition: self.mint(),
                grant: self.mint(),
            };
            self.grants.push((*location, made));
            self.held.push(made.grant);
            // Each holder registers a region.
            self.regions.push(made);
            Ok(made)
        }
    }

    #[test]
    fn no_swap_partition_answers_no_partition_and_registers_nothing()
    {
        let mut swap = SwapPartition::new();
        let mut ops = Model::with_lookup(Err(LookupError::NotFound));
        for _ in 0..2
        {
            assert_eq!(swap.hand_out(&mut ops), Err(HandOutError::NoPartition));
        }
        assert_eq!(swap.kept(), 0);
        assert_eq!(ops.grants, Vec::new());
        assert_eq!(ops.calls, ["lookup", "lookup"]);
    }

    // Defect caught: a statement naming a partition of another type as swap, and vfsd handing
    // it to swapd.
    #[test]
    fn a_named_partition_of_another_type_answers_no_partition()
    {
        let mut swap = SwapPartition::new();
        let mut ops = Model::with_lookup(Err(LookupError::WrongType));
        assert_eq!(swap.hand_out(&mut ops), Err(HandOutError::NoPartition));
        // Defect caught: a named partition seen off the disk its statement
        // binds it to handed to swapd from there.
        let mut moved = Model::with_lookup(Err(LookupError::Elsewhere { disk: 1 }));
        assert_eq!(swap.hand_out(&mut moved), Err(HandOutError::NoPartition));
        assert_eq!(swap.kept(), 0);
        assert_eq!(ops.grants, Vec::new());
    }

    #[test]
    fn a_tie_answers_ambiguous_and_registers_nothing()
    {
        let mut swap = SwapPartition::new();
        let mut ops = Model::with_lookup(Err(LookupError::DuplicateTie));
        assert_eq!(swap.hand_out(&mut ops), Err(HandOutError::Ambiguous));
        assert_eq!(swap.kept(), 0);
        assert_eq!(ops.grants, Vec::new());
    }

    #[test]
    fn the_first_hand_out_registers_the_partition_and_returns_its_cap()
    {
        let mut swap = SwapPartition::new();
        let mut ops = Model::with_partition();
        let cap = swap.hand_out(&mut ops).unwrap();
        assert_eq!(ops.kept(), [(LOCATION, swap.kept())]);
        assert_eq!(ops.reaching(), [cap]);
        assert_eq!(ops.calls, ["lookup", "register"]);
    }

    // Defect caught: a cut-off holder keeping the block regions it registered, or the next
    // holder's grant sharing the previous one's identity.
    #[test]
    fn a_second_hand_out_cuts_the_first_grant_off_and_grants_anew()
    {
        let mut swap = SwapPartition::new();
        let mut ops = Model::with_partition();
        let first = swap.hand_out(&mut ops).unwrap();
        let first_kept = swap.kept();
        let second = swap.hand_out(&mut ops).unwrap();
        assert_ne!(first, second);
        assert_ne!(swap.kept(), first_kept);
        assert_eq!(ops.kept(), [(LOCATION, swap.kept())]);
        assert_eq!(ops.held, [swap.kept()]);
        assert_eq!(ops.reaching(), [second]);
        assert_eq!(
            ops.calls,
            [
                "lookup", "register", "retire", "delete", "lookup", "register"
            ]
        );
    }

    // Defect caught: vfsd handing the swap partition to a new holder while the previous one
    // still reaches it through its regions.
    #[test]
    fn a_failed_retire_grants_nothing_and_a_later_hand_out_completes_it()
    {
        let mut swap = SwapPartition::new();
        let mut ops = Model::with_partition();
        let first = swap.hand_out(&mut ops).unwrap();
        let kept = swap.kept();
        ops.fails.push("retire");
        assert_eq!(swap.hand_out(&mut ops), Err(HandOutError::CutOff));
        assert_eq!(swap.kept(), kept);
        assert_eq!(ops.reaching(), [first]);
        assert_eq!(ops.calls.last(), Some(&"retire"));
        ops.fails.clear();
        let cap = swap.hand_out(&mut ops).unwrap();
        assert_eq!(ops.reaching(), [cap]);
        assert_eq!(ops.held, [swap.kept()]);
    }

    // Defect caught: the block driver's death during a hand-out refusing every later one, or
    // leaving a holder reaching the partition.
    #[test]
    fn a_driver_death_at_each_step_of_a_hand_out_leaves_no_holder_but_the_new_one()
    {
        // The steps of a second hand-out: retire, delete, lookup, register.
        for die_at in 0..4
        {
            let mut swap = SwapPartition::new();
            let mut ops = Model::with_partition();
            swap.hand_out(&mut ops).unwrap();
            ops.die_before = Some(die_at);
            let got = swap.hand_out(&mut ops);
            assert_eq!(
                got,
                Err(HandOutError::Register),
                "death before step {die_at}"
            );
            assert_eq!(
                ops.reaching(),
                Vec::<u64>::new(),
                "death before step {die_at}"
            );
            // A dead driver's grant cuts off as gone, so the next hand-out is refused only
            // at its registration, never at the cut-off.
            assert_eq!(swap.hand_out(&mut ops), Err(HandOutError::Register));
            assert_eq!(swap.kept(), 0);
        }
    }

    #[test]
    fn a_failed_registration_keeps_nothing_and_a_later_hand_out_registers_again()
    {
        let mut swap = SwapPartition::new();
        let mut ops = Model::with_partition();
        ops.fails.push("register");
        assert_eq!(swap.hand_out(&mut ops), Err(HandOutError::Register));
        assert_eq!(swap.kept(), 0);
        ops.fails.clear();
        let cap = swap.hand_out(&mut ops).unwrap();
        assert_eq!(ops.kept(), [(LOCATION, swap.kept())]);
        assert_eq!(ops.reaching(), [cap]);
        assert_eq!(ops.calls, ["lookup", "register", "lookup", "register"]);
    }

    // Defect caught: a hand-out with no block layer answered as a system with no swap
    // partition, which ends swapd for good, or the last holder keeping the partition.
    #[test]
    fn a_hand_out_without_a_block_layer_says_so_and_leaves_no_holder()
    {
        let mut swap = SwapPartition::new();
        let mut ops = Model::with_partition();
        swap.hand_out(&mut ops).unwrap();
        ops.fails.push("serve");
        assert_eq!(swap.hand_out(&mut ops), Err(HandOutError::NoBlockLayer));
        assert_eq!(ops.reaching(), Vec::<u64>::new());
        ops.fails.clear();
        let cap = swap.hand_out(&mut ops).unwrap();
        assert_eq!(ops.reaching(), [cap]);
    }

    // Defect caught: a partition found once granted from there for good, so a swap partition
    // whose disk came back under another index is never handed out again.
    #[test]
    fn each_hand_out_looks_the_partition_up_again()
    {
        let mut swap = SwapPartition::new();
        let mut ops = Model::with_partition();
        swap.hand_out(&mut ops).unwrap();
        let moved = PartitionLocation {
            disk: 2,
            ..LOCATION
        };
        ops.lookup = Ok(moved);
        swap.hand_out(&mut ops).unwrap();
        assert_eq!(ops.kept(), [(moved, swap.kept())]);
    }
}
