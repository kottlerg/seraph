// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/grants.rs

//! The partition grants vfsd makes to mounts' drivers, through the ledger
//! ([`grant::Grants`], `VfsdRuntime::grants`): one at a time for a partition,
//! and none while the driver of an earlier one may still reach it
//! (`services/vfsd/docs/namespace-composition.md` § Revocation).
//!
//! The ledger's lock is held for a read or an update of it alone. The calls to
//! the block driver and the block layer run between them, the place taken in the
//! ledger keeping another `MOUNT` from the partition.

use grant::{Place, Registration, TakeError};
use ipc::blockd_errors;

use crate::VfsdRuntime;
use crate::blockd::{Refused, Wait};
use crate::partition::PartitionIo;

/// Why a partition was not granted; logged.
#[derive(Clone, Copy, Debug)]
pub enum NotGranted
{
    /// It is granted already.
    Granted,
    /// An earlier grant of it could not be cut off, so its driver may still
    /// reach the partition; the next grant tries again.
    Uncut,
    /// No block layer serves.
    NotServing,
    /// The block layer asks for as many grants as it can at once.
    Busy,
    /// Its disk is removed, the block layer or the block driver refused the
    /// registration, the driver did not answer, or there was no memory for the
    /// ledger's entry.
    Unregistered,
}

/// Have the block layer get the partition of `length_lba` blocks at `place`
/// granted by its disk's block driver ([`crate::blockd::BlockLayer::grant`]), and
/// return the grant's two caps. A failure is logged.
///
/// # Errors
///
/// [`NotGranted::NotServing`], [`NotGranted::Busy`] or
/// [`NotGranted::Unregistered`].
pub fn register(
    rt: &VfsdRuntime,
    place: Place,
    length_lba: u64,
    wait: Wait,
    ipc_buf: *mut u64,
) -> Result<Registration, NotGranted>
{
    let Some(id) = rt.disks.lock().present(place.disk).map(|disk| disk.id)
    else
    {
        std::os::seraph::log!(
            warn: "partition not registered, first_block={}: its disk is removed",
            place.first_lba
        );
        return Err(NotGranted::Unregistered);
    };
    rt.blockd
        .grant(id, place.first_lba, length_lba, wait, ipc_buf)
        .map_err(|why| {
            std::os::seraph::log!(
                warn: "partition not registered, disk={id} first_block={}: {why:?}",
                place.first_lba
            );
            match why
            {
                Refused::NotServing => NotGranted::NotServing,
                Refused::By(blockd_errors::BUSY) => NotGranted::Busy,
                Refused::By(_) => NotGranted::Unregistered,
            }
        })
}

/// Grant the partition of `length_lba` blocks at `place`: [`register`] it, once an
/// earlier grant of it whose cut-off failed is cut off, and return the grant's two
/// caps: the partition cap, for the driver, and the grant cap, which the caller
/// keeps and ends with [`end`]. `wait` says whether it waits for a block layer that
/// does not serve.
///
/// # Errors
///
/// [`NotGranted`], the place left as it was found.
pub fn make(
    rt: &VfsdRuntime,
    place: Place,
    length_lba: u64,
    wait: Wait,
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
    let registered = register(rt, place, length_lba, wait, ipc_buf);
    if registered.is_err()
    {
        rt.grants.lock().give_back(place);
    }
    registered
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
