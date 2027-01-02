// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/blockd/src/serve.rs

//! The service threads: each request of vfsd checked by blockd's gate table and
//! answered (`ipc::blockd_labels`).

use std::sync::atomic::{AtomicUsize, Ordering};

use blockd::{AddError, Settle};
use ipc::blockd_labels::{
    DiskId, Op, PARTITION_WORDS, PARTITIONS_PER_REPLY, PRESENTER, PartitionRecord, TABLE,
};
use ipc::gate::{Admitted, gate};
use ipc::serve::{Reply, next_request};
use ipc::{IpcMessage, blk_labels, blockd_errors};

use crate::read::BlockCalls;
use crate::{Blockd, OwnedCap};

/// The grants that wait for a block server at once; another is refused `BUSY`, so a
/// server that does not answer leaves threads for every other request.
pub const GRANTS_AT_ONCE: usize = 2;

/// Answer vfsd's requests, on a thread of the service pool.
pub fn service_loop(rt: &'static Blockd) -> !
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    // The other service threads receive on the endpoint too.
    let mut reply = Reply::pooled();
    loop
    {
        // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
        let msg = match unsafe { next_request(rt.service_ep, &mut reply, ipc_buf) }
        {
            Ok(msg) => msg,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        let request = match gate(&TABLE, &msg)
        {
            Ok(request) => request,
            Err(refused) =>
            {
                std::os::seraph::log!(
                    warn: "request refused: label={:#x} {:?}",
                    msg.label, refused.refusal()
                );
                reply.set(refused.reply());
                continue;
            }
        };
        serve(rt, &request, &mut reply, ipc_buf);
    }
}

/// Serve one admitted request and set its reply.
fn serve(rt: &'static Blockd, request: &Admitted<'_, Op>, reply: &mut Reply, ipc_buf: *mut u64)
{
    match request.op()
    {
        Op::Settle => match Settle::from_word(request.word(0))
        {
            Some(which) =>
            {
                let count = rt.settle(which) as u64;
                reply.set(
                    IpcMessage::builder(blockd_errors::SUCCESS)
                        .word(0, count)
                        .build(),
                );
            }
            None => reply.set_status(blockd_errors::INVALID_REQUEST),
        },
        Op::GetDisk =>
        {
            let record = rt.lock().disks.record(request.word(0));
            match record
            {
                Some(record) => reply.set(
                    IpcMessage::builder(blockd_errors::SUCCESS)
                        .words(0, &record.to_words())
                        .build(),
                ),
                None => reply.set_status(blockd_errors::NO_DISK),
            }
        }
        Op::GetPartitions => get_partitions(rt, request.word(0), request.word(1), reply),
        Op::GrantPartition => grant_partition(rt, request, reply, ipc_buf),
        Op::PresentDisks =>
        {
            for &cap in request.caps()
            {
                reply.set_status(present(rt, request.word(0), OwnedCap(cap)));
            }
        }
    }
}

/// Reply the partitions of the disk at `index` from number `first`, as many as fit.
fn get_partitions(rt: &Blockd, index: u64, first: u64, reply: &mut Reply)
{
    let state = rt.lock();
    let page = match state.disks.partitions(index, first)
    {
        Ok(partitions) => partitions.iter().take(PARTITIONS_PER_REPLY),
        Err(refusal) =>
        {
            reply.set_status(refusal);
            return;
        }
    };
    let mut answer = IpcMessage::builder(blockd_errors::SUCCESS).word(0, page.len() as u64);
    for (words, at) in page
        .map(PartitionRecord::to_words)
        .zip((1..).step_by(PARTITION_WORDS))
    {
        answer = answer.words(at, &words);
    }
    drop(state);
    reply.set(answer.build());
}

/// One grant waiting for a block server, counted until it is dropped.
struct Waiting<'a>(&'a AtomicUsize);

impl<'a> Waiting<'a>
{
    /// Count another, unless [`GRANTS_AT_ONCE`] wait.
    fn take(count: &'a AtomicUsize) -> Option<Self>
    {
        // Relaxed: the count guards no data.
        count
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |waiting| {
                (waiting < GRANTS_AT_ONCE).then_some(waiting.saturating_add(1))
            })
            .ok()
            .map(|_| Self(count))
    }
}

impl Drop for Waiting<'_>
{
    fn drop(&mut self)
    {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Have the disk's block server grant the partition the request names
/// (`REGISTER_PARTITION`) and reply its two capabilities. blockd keeps neither; when
/// vfsd does not receive them, the grant is retired, since no one else could.
fn grant_partition(rt: &Blockd, request: &Admitted<'_, Op>, reply: &mut Reply, ipc_buf: *mut u64)
{
    let id = DiskId {
        source: request.word(0),
        number: request.word(1),
    };
    let (first, length, access) = (request.word(2), request.word(3), request.word(4));
    if access != blk_labels::PARTITION_READ_ONLY && access != blk_labels::PARTITION_READ_WRITE
    {
        reply.set_status(blockd_errors::INVALID_REQUEST);
        return;
    }
    let granted = rt.lock().disks.grant(id, first, length);
    let disk = match granted
    {
        Ok(disk) => disk,
        Err(refusal) =>
        {
            reply.set_status(refusal);
            return;
        }
    };
    let Some(waiting) = Waiting::take(&rt.granting)
    else
    {
        reply.set_status(blockd_errors::BUSY);
        return;
    };
    let msg = IpcMessage::builder(blk_labels::REGISTER_PARTITION)
        .word(0, first)
        .word(1, length)
        .word(2, access)
        .build();
    let answer = BlockCalls::new(ipc_buf).call::<0, 2>(disk.0, &msg);
    drop((waiting, disk));
    let ([], [partition, grant]) = match answer
    {
        Ok(caps) => caps,
        Err(e) =>
        {
            std::os::seraph::log!(
                warn: "disk {id}: REGISTER_PARTITION failed, first_block={first}: {e}"
            );
            reply.set_status(blockd_errors::BLOCK_FAULT);
            return;
        }
    };
    reply.set(
        IpcMessage::builder(blockd_errors::SUCCESS)
            .cap(partition)
            .cap(grant)
            .build(),
    );
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
    unsafe { reply.flush(rt.service_ep, ipc_buf) };
    if reply.undelivered()
    {
        let (partition, grant) = (OwnedCap(partition), OwnedCap(grant));
        drop(partition);
        let msg = IpcMessage::new(blk_labels::BLK_RETIRE_PARTITION);
        if let Err(e) = BlockCalls::new(ipc_buf).call::<0, 0>(grant.0, &msg)
        {
            std::os::seraph::log!(warn: "disk {id}: BLK_RETIRE_PARTITION failed, {e}");
        }
    }
}

/// Register the block server whose first disk `cap` reaches as the presenter
/// `identity`; the reply's label.
fn present(rt: &'static Blockd, identity: u64, cap: OwnedCap) -> u64
{
    if identity & PRESENTER != 0
    {
        return blockd_errors::INVALID_REQUEST;
    }
    match rt.add_server(PRESENTER | identity, None, cap)
    {
        Ok(()) => blockd_errors::SUCCESS,
        Err(AddError::Known) => blockd_errors::INVALID_REQUEST,
        Err(AddError::OutOfMemory) => blockd_errors::OUT_OF_MEMORY,
    }
}
