// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/grants.rs

//! The partition grants vfsd makes to mounts' drivers, through the ledger
//! ([`grant::Grants`], `VfsdRuntime::grants`): one at a time for a partition,
//! and none while the driver of an earlier one may still reach it
//! (`services/vfsd/docs/namespace-composition.md` § Revocation).
//!
//! The ledger's lock is held for a read or an update of it alone. The calls to
//! the block driver run between them, the place taken in the ledger keeping
//! another `MOUNT` from the partition.

use grant::{Place, Registration, TakeError};

use crate::{PartitionIo, VfsdRuntime, held_disk_cap, register_partition};

/// Why a partition was not granted; logged.
#[derive(Clone, Copy, Debug)]
pub enum NotGranted
{
    /// It is granted already.
    Granted,
    /// An earlier grant of it could not be cut off, so its driver may still
    /// reach the partition; the next grant tries again.
    Uncut,
    /// Its disk is removed, the block driver refused the registration or did
    /// not answer, or there was no memory for the ledger's entry.
    Unregistered,
}

/// Grant the partition of `length_lba` blocks at `place`: register it with its
/// disk's block driver, once an earlier grant of it whose cut-off failed is
/// cut off, and return the grant's two caps: the partition cap, for the
/// driver, and the grant cap, which the caller keeps and ends with [`end`].
///
/// # Errors
///
/// [`NotGranted`], the place left as it was found.
pub fn make(
    rt: &VfsdRuntime,
    place: Place,
    length_lba: u64,
    ipc_buf: *mut u64,
) -> Result<Registration, NotGranted>
{
    let taken = rt.grants.lock().take(place);
    let earlier = taken.map_err(|why| {
        std::os::seraph::log!(
            warn: "partition not granted, first_block={}: {why:?}",
            place.first_lba
        );
        match why
        {
            TakeError::Granted => NotGranted::Granted,
            TakeError::OutOfMemory => NotGranted::Unregistered,
        }
    })?;
    if let Some(cap) = earlier
    {
        let cut = grant::cut_off(&mut PartitionIo(ipc_buf), cap);
        if cut.is_err()
        {
            rt.grants.lock().settle(place, cap, cut);
            std::os::seraph::log!(
                warn: "partition not granted, first_block={}: an earlier grant is not retired",
                place.first_lba
            );
            return Err(NotGranted::Uncut);
        }
    }
    let registered = held_disk_cap(rt, place.disk)
        .and_then(|blk_ep| register_partition(blk_ep, place.first_lba, length_lba, ipc_buf));
    registered.ok_or_else(|| {
        rt.grants.lock().give_back(place);
        std::os::seraph::log!(
            warn: "partition not granted, first_block={}: not registered",
            place.first_lba
        );
        NotGranted::Unregistered
    })
}

/// End the grant of the partition at `place` whose grant cap is `kept`
/// ([`grant::cut_off`]): retire it with the block driver, which ends the
/// partition cap of the driver it was granted to and that driver's block
/// regions, and delete `kept`. When the retire fails for a reason other than
/// the block driver's death, logged, that driver may still reach the
/// partition: the ledger then keeps the cap, and the partition goes to no one
/// before a later [`make`] cuts the grant off.
pub fn end(rt: &VfsdRuntime, place: Place, kept: u64, ipc_buf: *mut u64)
{
    let cut = grant::cut_off(&mut PartitionIo(ipc_buf), kept);
    if cut.is_err()
    {
        std::os::seraph::log!(
            warn: "partition grant not retired, first_block={}",
            place.first_lba
        );
    }
    rt.grants.lock().settle(place, kept, cut);
}

/// Delete the kept caps of the grants on the removed disk at `disk` whose
/// cut-off failed: the disk's driver is gone, and the grants with it.
pub fn forget_disk(rt: &VfsdRuntime, disk: usize)
{
    loop
    {
        let uncut = rt.grants.lock().take_uncut(disk);
        let Some(cap) = uncut
        else
        {
            return;
        };
        crate::log_cap_delete("grant cap of a removed disk", cap);
    }
}
