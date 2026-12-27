// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/iommu_call.rs

//! What the failure of a call of devmgr's to the IOMMU driver says of a
//! request that moved a capability.
//!
//! The capability a `MAP` moves is derived from a client's, so the client can
//! revoke it at any moment. Revoked before the derivation, it has the kernel
//! refuse that; revoked before the kernel takes the request, it has the kernel
//! refuse the call. Nothing is sent. Revoked once the request is
//! queued, it leaves the driver a request with no capability
//! (docs/ipc-design.md § Message Format), which the driver's gate refuses.
//! In each case the driver has installed nothing and is not at fault, so the
//! failure is of that request alone.

use ipc::gate::{Refusal, refusal_of};
use ipc::{IpcMessage, call_may_have_reached, iommu_errors};
use syscall_abi::SyscallError;

/// Why the IOMMU driver did not carry out a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallError
{
    /// The capability the request moved was lost before the driver had it: it
    /// did nothing.
    CapLost,
    /// The `iommu_errors` code: the driver's own, or `HARDWARE_TIMEOUT` when
    /// what the driver did is not known.
    Code(u64),
}

impl CallError
{
    /// The `iommu_errors` code that stands for the failure where the lost
    /// capability is not told apart.
    #[must_use]
    pub const fn code(self) -> u64
    {
        match self
        {
            Self::CapLost => iommu_errors::INVALID_REQUEST,
            Self::Code(code) => code,
        }
    }
}

/// Why the driver did not act on `msg`, whose call gave `answer`, when the
/// kernel did not move the request's capability to it. `None` when `msg`
/// carries no capability or `answer` says nothing of one: an answer the driver
/// gave the request it was sent, a call it may have received, or `NoReceiver`,
/// the end of the instance called.
#[must_use]
pub fn transfer_failure(msg: &IpcMessage, answer: &Result<IpcMessage, i64>) -> Option<CallError>
{
    if msg.caps().is_empty()
    {
        return None;
    }
    match answer
    {
        Ok(reply) => (refusal_of(reply) == Some(Refusal::CapCount)).then_some(CallError::CapLost),
        Err(err) if *err == SyscallError::NoReceiver as i64 || call_may_have_reached(*err) => None,
        // The capability's object is at its reference ceiling.
        Err(err) if *err == SyscallError::QuotaExceeded as i64 =>
        {
            Some(CallError::Code(iommu_errors::OUT_OF_RESOURCES))
        }
        Err(_) => Some(CallError::CapLost),
    }
}

/// Why a request was not made, when the kernel refused with `err` to derive
/// the capability it was to move from the one devmgr holds: the client revoked
/// it, or something ran out.
#[must_use]
pub fn derive_failure(err: i64) -> CallError
{
    if err == SyscallError::InvalidCapability as i64 || err == SyscallError::InvalidState as i64
    {
        CallError::CapLost
    }
    else
    {
        CallError::Code(iommu_errors::OUT_OF_RESOURCES)
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    use ipc::gate::gate;
    use ipc::iommu_labels;

    /// A `MAP` with `caps` capabilities.
    fn map(caps: usize) -> IpcMessage
    {
        let msg = IpcMessage::builder(iommu_labels::MAP).words(0, &[3, 0x1000, 1]);
        if caps == 0
        {
            msg.build()
        }
        else
        {
            msg.cap(9).build()
        }
    }

    // Defect caught: a healthy driver destroyed for the refusal its gate gives
    // a `MAP` whose capability the lender revoked in transit.
    #[test]
    fn a_capability_lost_in_transit_is_told_from_a_malformed_reply()
    {
        let refused = gate(&iommu_labels::TABLE, &map(0)).unwrap_err().reply();
        assert_eq!(
            transfer_failure(&map(1), &Ok(refused)),
            Some(CallError::CapLost)
        );
        let refused = gate(&iommu_labels::TABLE, &map(0)).unwrap_err().reply();
        assert_eq!(transfer_failure(&map(0), &Ok(refused)), None);
        let other = gate(&iommu_labels::TABLE, &IpcMessage::new(u64::MAX))
            .unwrap_err()
            .reply();
        assert_eq!(transfer_failure(&map(1), &Ok(other)), None);
        let own = IpcMessage::new(iommu_errors::INVALID_REQUEST);
        assert_eq!(transfer_failure(&map(1), &Ok(own)), None);
    }

    // Defect caught: a capability revoked before its derivation reported to its
    // client as a want of room.
    #[test]
    fn a_derivation_refused_for_a_revoke_is_told_from_one_that_lacked_room()
    {
        for lost in [SyscallError::InvalidCapability, SyscallError::InvalidState]
        {
            assert_eq!(derive_failure(lost as i64), CallError::CapLost);
        }
        for short in [SyscallError::OutOfMemory, SyscallError::QuotaExceeded]
        {
            assert_eq!(
                derive_failure(short as i64),
                CallError::Code(iommu_errors::OUT_OF_RESOURCES)
            );
        }
    }

    // Defect caught: a call the kernel refused with nothing sent taken for a
    // unit's timeout, after which the device is given no further mapping.
    #[test]
    fn a_call_refused_before_it_is_sent_is_told_from_one_that_may_have_acted()
    {
        for lost in [SyscallError::InvalidCapability, SyscallError::InvalidState]
        {
            let answer = Err(lost as i64);
            assert_eq!(transfer_failure(&map(1), &answer), Some(CallError::CapLost));
            assert_eq!(transfer_failure(&map(0), &answer), None);
        }
        assert_eq!(
            transfer_failure(&map(1), &Err(SyscallError::QuotaExceeded as i64)),
            Some(CallError::Code(iommu_errors::OUT_OF_RESOURCES))
        );
        for unknown in [
            SyscallError::NoReceiver,
            SyscallError::WouldBlock,
            SyscallError::Interrupted,
        ]
        {
            assert_eq!(transfer_failure(&map(1), &Err(unknown as i64)), None);
        }
    }
}
