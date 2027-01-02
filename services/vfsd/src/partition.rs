// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/partition.rs

//! What vfsd asks about a held disk past the block layer: devmgr, whether its
//! driver is still served ([`probe`]), and its block driver, to end a grant of one
//! of its partitions ([`PartitionIo`]). Both answer whether or not a block layer
//! serves, so a disk's loss and the cut-off of a driver wait for none.
//!
//! A block driver is less trusted than vfsd, so its answer is waited for within a
//! bound and its reply is taken whole ([`ipc::reply::take`]).

use std::time::Duration;

use ipc::blockd_labels::{DiskId, PRESENTER};
use ipc::reply::{self, Fault};
use ipc::{ClassCallError, IpcMessage, blk_labels, devmgr_errors};

use crate::VfsdRuntime;

/// What devmgr says of a held disk's driver ([`probe`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Served
{
    /// devmgr serves it, or the disk is none of devmgr's.
    Yes,
    /// devmgr withdrew it: the disk is gone for good.
    Withdrawn,
    /// The query failed or was refused otherwise; the state is unknown.
    Unknown,
}

/// The ordinal in devmgr's `block` class of the driver that serves the disk `id`;
/// `None` for a presenter's disk.
fn ordinal(id: DiskId) -> Option<u64>
{
    (id.source & PRESENTER == 0).then_some(id.source)
}

/// The ordinal of the driver that serves the held disk at `disk`; `None` when there
/// is no such disk or devmgr does not serve it.
pub fn driver_of(rt: &VfsdRuntime, disk: usize) -> Option<u64>
{
    let id = rt.disks.lock().get(disk).map(|disk| disk.id)?;
    ordinal(id)
}

/// Ask devmgr whether it serves the driver of the disk `id`
/// (`QUERY_DEVICE_LOCATION` on `block_class`). devmgr answers `WITHDRAWN` from the
/// moment it takes a removed or dead driver out of its class, before it revokes the
/// driver's endpoint and with it every partition cap of its disks, so a disk a
/// partition cap still reaches can already read as withdrawn, and one whose caps are
/// gone always does. Logs a query that fails.
pub fn probe(block_class: u64, id: DiskId, ipc_buf: *mut u64) -> Served
{
    let Some(ordinal) = ordinal(id)
    else
    {
        return Served::Yes;
    };
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
    match unsafe { ipc::query_device_location(block_class, ordinal, ipc_buf) }
    {
        Ok(_) | Err(ClassCallError::Refused(devmgr_errors::NO_LOCATION)) => Served::Yes,
        Err(ClassCallError::Refused(devmgr_errors::WITHDRAWN)) => Served::Withdrawn,
        Err(e) =>
        {
            std::os::seraph::log!(warn: "disk {id}: QUERY_DEVICE_LOCATION failed, {e}");
            Served::Unknown
        }
    }
}

/// The operations of a partition cut-off ([`grant::GrantOps`]) on this
/// thread's IPC buffer, the registered IPC buffer page.
pub struct PartitionIo(pub *mut u64);

impl grant::GrantOps for PartitionIo
{
    /// `BLK_RETIRE_PARTITION` on `cap`
    /// (`shared/blk-server/README.md` § Label 10:
    /// `BLK_RETIRE_PARTITION`), classified by [`grant::Step::of_retire`].
    /// Anything but its success is logged. A driver that does not answer within
    /// `blk_labels::BLK_ANSWER_TIMEOUT_MS` leaves the grant as a refused retire does.
    fn retire(&mut self, cap: u64) -> grant::Step
    {
        let request = IpcMessage::new(blk_labels::BLK_RETIRE_PARTITION);
        let bound = Duration::from_millis(u64::from(blk_labels::BLK_ANSWER_TIMEOUT_MS));
        // SAFETY: self.0 is the calling thread's registered IPC buffer page.
        let answer = unsafe { ipc::ipc_call_within(cap, &request, self.0, Some(bound)) };
        let answer =
            answer.map(|answer| reply::take(&answer, &blk_labels::REFUSALS).map(|([], [])| ()));
        match &answer
        {
            Ok(Ok(())) =>
            {}
            Ok(Err(Fault::Refused(ipc::blk_errors::OUT_OF_BOUNDS))) =>
            {
                std::os::seraph::log!(debug: "partition grant already retired");
            }
            Ok(Err(fault)) => std::os::seraph::log!(warn: "BLK_RETIRE_PARTITION failed, {fault}"),
            Err(code) => std::os::seraph::log!(warn: "BLK_RETIRE_PARTITION failed, err={code}"),
        }
        grant::Step::of_retire(answer)
    }

    fn delete(&mut self, cap: u64)
    {
        crate::log_cap_delete("grant cap", cap);
    }
}
