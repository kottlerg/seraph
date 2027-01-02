// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/virtio/blk/src/dma.rs

//! The thread that calls devmgr for the registered regions ([`Dma`]).
//!
//! devmgr answers a `DMA_MAP` or a `DMA_UNMAP` once its IOMMU driver has, which
//! takes as long as that driver hangs or restarts. The service loop therefore
//! makes neither call: it hands each to this thread and serves its clients on. It
//! never waits for the thread, which reports each registration's result as a
//! request of its own to the service endpoint ([`virtio_blk::MAPPED`]), so the
//! region table is the service loop's alone (README § DMA Discipline).

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use blk_server::{JobQueue, MapRefusal, Mapping, Region, RegionAccess, RegionId, Withdrawal, Work};
use cap_reaper::{End, Reap};
use ipc::{IpcMessage, blk_errors, devmgr_dma_errors};
use syscall_abi::SyscallError;

use crate::{Ending, Reaper, RegionCaps};

/// The end of a retired grant's endpoint, for the reaper.
type GrantEnd = Reap<Ending, 2>;

/// The devmgr thread's jobs, and the reaper it hands what it has unmapped.
pub struct Dma
{
    /// Held across no syscall.
    jobs: Mutex<JobQueue<RegionCaps, GrantEnd>>,
    /// Signalled when a job is handed over.
    handed: Condvar,
    reaper: Arc<Reaper>,
}

impl Dma
{
    /// Start the thread, which calls devmgr on `dma_ep`, the device's DMA
    /// capability, and the service loop on `report_ep`, a SEND badged
    /// [`virtio_blk::DMA_BADGE`]. `None` when it cannot be started.
    pub fn start(dma_ep: u64, report_ep: u64, reaper: Arc<Reaper>) -> Option<Arc<Self>>
    {
        let dma = Arc::new(Self {
            jobs: Mutex::new(JobQueue::new()),
            handed: Condvar::new(),
            reaper,
        });
        let own = Arc::clone(&dma);
        std::thread::Builder::new()
            .name("blk-dma".into())
            .spawn(move || own.run(dma_ep, report_ep))
            .ok()?;
        Some(dma)
    }

    fn lock(&self) -> MutexGuard<'_, JobQueue<RegionCaps, GrantEnd>>
    {
        self.jobs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Make room for `jobs` waiting at once, so handing one over never fails;
    /// `false` when the heap cannot grow.
    #[must_use]
    pub fn room_for(&self, jobs: usize) -> bool
    {
        self.lock().room_for(jobs)
    }

    fn hand(&self, badge: u64, work: Work<RegionCaps, GrantEnd>)
    {
        self.lock().hand(badge, work);
        self.handed.notify_one();
    }

    /// Have the region `id`, just registered through `badge`, mapped for the
    /// device with `access`.
    pub fn map_region(&self, badge: u64, id: RegionId, kept: RegionCaps, access: RegionAccess)
    {
        self.hand(badge, Work::Map { id, kept, access });
    }

    /// End the region `id` named, which has left the table: have a mapped one
    /// unmapped, and end one that was never mapped at once. One devmgr is being
    /// asked to map now is ended when the thread reports it
    /// ([`blk_server::Report::Ended`]).
    pub fn end_region(&self, id: RegionId, region: &Region, kept: RegionCaps)
    {
        match region.mapping
        {
            Mapping::At(device_addr) => self.hand(
                region.partition,
                Work::Unmap {
                    id,
                    kept,
                    device_addr,
                },
            ),
            Mapping::Pending =>
            {
                if self.lock().cancel(id)
                {
                    finish_region(&self.reaper, id, &kept, Withdrawal::Done);
                }
            }
            Mapping::Refused(_) => finish_region(&self.reaper, id, &kept, Withdrawal::Done),
        }
    }

    /// Hand `end`, the end of the retired grant `badge`'s endpoint, to the
    /// reaper: now, or after the thread's jobs for the grant's regions, whose
    /// outcomes are signalled before the endpoint takes their region caps with it.
    pub fn end_grant(&self, badge: u64, end: GrantEnd)
    {
        // Only the service loop's thread hands jobs over, so none for the grant
        // comes between the look and the hand-over.
        if self.lock().owes(badge)
        {
            self.hand(badge, Work::End(end));
        }
        else
        {
            self.reaper.hand(end);
        }
    }

    /// The thread: do each job in turn.
    fn run(&self, dma_ep: u64, report_ep: u64) -> !
    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        loop
        {
            match self.next()
            {
                Work::Map { id, kept, access } =>
                {
                    let mapping = map(dma_ep, kept.memory, access, ipc_buf);
                    if report(report_ep, id, mapping, ipc_buf) == Reported::Ended
                    {
                        let withdrawn = match mapping
                        {
                            Mapping::At(device_addr) => unmap(dma_ep, device_addr, ipc_buf),
                            Mapping::Pending | Mapping::Refused(_) => Withdrawal::Done,
                        };
                        finish_region(&self.reaper, id, &kept, withdrawn);
                    }
                }
                Work::Unmap {
                    id,
                    kept,
                    device_addr,
                } =>
                {
                    let withdrawn = unmap(dma_ep, device_addr, ipc_buf);
                    finish_region(&self.reaper, id, &kept, withdrawn);
                }
                Work::End(end) => self.reaper.hand(end),
            }
        }
    }

    /// The next job, waited for.
    fn next(&self) -> Work<RegionCaps, GrantEnd>
    {
        let mut jobs = self.lock();
        loop
        {
            if let Some(work) = jobs.take()
            {
                return work;
            }
            jobs = self
                .handed
                .wait(jobs)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// Tell the client of the ended region `id` how the device's access ended,
/// `withdrawn`, then hand the region's Memory cap and region root to the reaper.
/// The client's liveness cap is left to it, so the outcome is there to be read
/// whenever it looks.
fn finish_region(reaper: &Reaper, id: RegionId, kept: &RegionCaps, withdrawn: Withdrawal)
{
    // The parent carries every right, and a client that is gone reads nothing.
    let _ = syscall::notification_send(kept.liveness, withdrawn.signal());
    // The Memory cap goes first, so the region's frames are held no longer than
    // need be, and by its deletion alone, since what the client derived from it
    // is the client's.
    reaper.hand(Reap::new(
        Ending::Region(id),
        [(kept.memory, End::Delete), (kept.root, End::Revoke)],
    ));
}

/// Map `memory`'s frames for the device with `access` (`DMA_MAP`). A refusal
/// other than one at devmgr's bounds is logged.
fn map(dma_ep: u64, memory: u64, access: RegionAccess, ipc_buf: *mut u64) -> Mapping
{
    let access = if access.device_writes()
    {
        virtio_core::dma::DEVICE_READS_WRITES
    }
    else
    {
        virtio_core::dma::DEVICE_READS
    };
    // SAFETY: ipc_buf is this thread's IPC buffer page, which the runtime's
    // thread start registered.
    match unsafe { virtio_core::dma::map(dma_ep, memory, access, ipc_buf) }
    {
        Ok(device_addr) => Mapping::At(device_addr),
        Err(ipc::DmaError::Refused(
            devmgr_dma_errors::TOO_MANY_MAPPINGS | devmgr_dma_errors::OUT_OF_RESOURCES,
        )) => Mapping::Refused(MapRefusal::Limit),
        Err(e) =>
        {
            std::os::seraph::log!(warn: "region not mapped for the device, {e}");
            Mapping::Refused(MapRefusal::Fault)
        }
    }
}

/// Withdraw the device's mapping at `device_addr` (`DMA_UNMAP`), which replies
/// once the device reaches none of its frames.
/// A failure is logged: the device may still reach the frames, and devmgr then
/// still holds its copy of the region's Memory cap, so they stay out of
/// memmgr's pool.
fn unmap(dma_ep: u64, device_addr: u64, ipc_buf: *mut u64) -> Withdrawal
{
    // SAFETY: ipc_buf is this thread's IPC buffer page, which the runtime's
    // thread start registered.
    match unsafe { virtio_core::dma::unmap(dma_ep, device_addr, ipc_buf) }
    {
        Ok(()) => Withdrawal::Done,
        Err(e) =>
        {
            std::os::seraph::log!(warn: "region not unmapped for the device, {e}");
            Withdrawal::Failed
        }
    }
}

/// What the service loop answered a report.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reported
{
    /// The region stands, or its end is another job.
    Kept,
    /// The region ended meanwhile, and its end is this thread's.
    Ended,
}

/// Report `mapping`, devmgr's answer for the region `id`, to the service loop
/// ([`virtio_blk::MAPPED`]). An interrupted call is made again, which the
/// service loop answers as it did the first. Any other failure would leave the
/// region's client waiting and its mapping unowned, and no call of a thread to
/// its own process's endpoint fails so, so it ends the driver, which devmgr
/// withdraws.
fn report(report_ep: u64, id: RegionId, mapping: Mapping, ipc_buf: *mut u64) -> Reported
{
    let [state, device_addr] = mapping.to_wire();
    let request = IpcMessage::builder(virtio_blk::MAPPED)
        .word(0, id.correlator())
        .word(1, state)
        .word(2, device_addr)
        .build();
    loop
    {
        // SAFETY: ipc_buf is this thread's IPC buffer page, which the runtime's
        // thread start registered.
        match unsafe { ipc::ipc_call(report_ep, &request, ipc_buf) }.map(|reply| reply.label)
        {
            Ok(blk_errors::SUCCESS) => return Reported::Kept,
            Ok(blk_errors::OUT_OF_BOUNDS) => return Reported::Ended,
            Err(e) if e == SyscallError::Interrupted as i64 =>
            {}
            other =>
            {
                std::os::seraph::log!(error: "region mapping not reported, answer={other:?}");
                std::process::exit(1);
            }
        }
    }
}
