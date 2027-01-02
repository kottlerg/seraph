// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/swapd/src/main.rs

//! The swap service: it holds the swap partition and moves memmgr's sealed
//! chunks between it and memmgr (services/swapd/docs/operation.md).
//!
//! swapd takes the partition from vfsd (`GET_SWAP_PARTITION`) and registers
//! its slots with memmgr (`SWAP_REGISTER`), with a SEND on the endpoint
//! svcmgr provides it, which outlives any one instance, and a Notification
//! memmgr sends on when a debugger's read wants a chunk on disk. Three threads
//! each own a buffer, a contiguous grant swapd never maps, registered at start
//! with the block driver as a region the device reads and writes: memmgr
//! writes a slot's bytes into one and reads them out of another, and the
//! block driver moves them to and from the partition through the region, so
//! swapd sees no byte of them.
//!
//! * The main thread restores: it receives each fault memmgr redirects to the
//!   endpoint, reads the fault's slot, hands memmgr the bytes
//!   (`SWAP_RESTORE`), and resumes the fault or forwards it.
//! * The write-out thread, while memmgr's level reads `CRITICAL`, takes
//!   chunks (`SWAP_TAKE`), writes them to their slots, and ends each write
//!   (`SWAP_DONE`), so their store pages return to the free pool.
//! * The want thread restores the chunks a debugger's `MAKE_RESIDENT` or
//!   procmgr's `CAPTURE_CHUNKS` asked for (`SWAP_WANTED`), ahead of any fault.
//!
//! The decisions are [`layout`]'s, host-tested. The recipe sets
//! `reserve = yes`: swapd acts to end a pressure episode.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ipc::gate::gate;
use ipc::serve::{Reply, next_request};
use ipc::swapd_labels::{self, REDIRECT_BADGE, SwapdOp};
use ipc::{IpcMessage, blk_labels, memmgr_errors, memmgr_labels, vfsd_errors, vfsd_labels};
use layout::{AfterTake, Extent, FaultReply, Geometry, RestoreFor, Transfer};
use std::os::seraph::thread::BuilderExt;
use syscall_abi::{FAULT_REDIRECT_WORD, FAULT_REPLY_FORWARD, FAULT_REPLY_RESUME, SyscallError};

/// Pages of a buffer: a slot, the most bytes a chunk on disk takes.
const BUF_PAGES: u64 = memmgr_labels::DEMAND_CHUNK_BYTES / syscall_abi::PAGE_SIZE;

/// The bits memmgr sends on the want Notification.
const WANT_BITS: u64 = 1;

/// The level the write-out thread runs at: below the restore and want
/// threads (the recipe's `priority`), so a restore is not delayed behind a
/// write-out on swapd's side.
const WRITE_OUT_PRIORITY: u8 = 12;

/// Bytes of stack each of swapd's threads touches before it acts: the main
/// thread at start, the write-out and want threads at their spawn
/// (`BuilderExt::spawn_backed`). More than a request's frames take.
const STACK_TOUCH_BYTES: usize = 32 * 1024;

/// Bytes of heap swapd touches at start: what the runtime's first uses of
/// the heap after start can ask for. swapd allocates nothing after.
const HEAP_TOUCH_BYTES: usize = 16 * 1024;

/// What every thread shares: the swap authority on memmgr, the partition cap
/// on the block driver and its geometry, and whether the partition is lost.
struct Swap
{
    memmgr: u64,
    partition: u64,
    geometry: Geometry,
    lost: AtomicBool,
}

impl Swap
{
    /// Whether the partition is lost: the block driver fails every request
    /// (`DEVICE_FAULT`) or is gone, nothing receiving on its endpoint any
    /// more, or the partition cap or a region cap is revoked, so no slot is
    /// read or written again.
    fn lost(&self) -> bool
    {
        self.lost.load(Ordering::Acquire)
    }

    /// Mark the partition lost, once: log it, and tell memmgr (`SWAP_LOST`),
    /// which counts none of its slots free any more, so promises no page
    /// against them.
    fn lose(&self)
    {
        if self.lost.swap(true, Ordering::AcqRel)
        {
            return;
        }
        std::os::seraph::log!(critical: "swap partition lost");
        let msg = IpcMessage::new(memmgr_labels::SWAP_LOST);
        let reply = call(self.memmgr, &msg, "SWAP_LOST");
        if reply.label != memmgr_errors::SUCCESS
        {
            std::os::seraph::log!(warn: "SWAP_LOST refused, label={:#x}", reply.label);
        }
    }
}

fn main()
{
    std::os::seraph::log::register_name(b"swapd");
    let info = std::os::seraph::startup_info();
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the IPC buffer page is 4 KiB-aligned"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();

    // The recipe's `provides` serves the endpoint's RECV in slot 0, then its
    // seeds: `vfsd.swap`, `memmgr.swap`.
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let (recv, vfsd, memmgr) =
        match unsafe { ipc::bootstrap::request_slots::<3>(info.creator_endpoint, ipc_buf) }
        {
            Ok([recv, vfsd, memmgr]) if recv != 0 && vfsd != 0 && memmgr != 0 =>
            {
                (recv, vfsd, memmgr)
            }
            _ =>
            {
                std::os::seraph::log!(error: "bootstrap caps missing");
                std::process::exit(1);
            }
        };
    let partition = partition(vfsd, ipc_buf);
    let _ = syscall::cap_delete(vfsd);
    let geometry = geometry(partition, ipc_buf);
    let slots = geometry.slots();
    if slots == 0
    {
        std::os::seraph::log!(warn: "swap partition holds no slot");
        std::process::exit(0);
    }
    let mut lost = false;
    let restore_buf = buffer(partition, ipc_buf, &mut lost);
    let write_buf = buffer(partition, ipc_buf, &mut lost);
    let want_buf = buffer(partition, ipc_buf, &mut lost);
    let want = want_notification();
    std::os::seraph::thread::touch_stack::<STACK_TOUCH_BYTES>();
    touch_heap();
    let used = register(memmgr, recv, want, slots, ipc_buf);
    std::os::seraph::log!("swap partition: {slots} slots of 64 KiB, memmgr uses {used}");

    let swap = Arc::new(Swap {
        memmgr,
        partition,
        geometry,
        lost: AtomicBool::new(false),
    });
    if lost
    {
        swap.lose();
    }
    let Some(pressure) = std::os::seraph::memory_pressure_notification()
    else
    {
        fail(format_args!("no memory-pressure registration"));
    };
    let writer = Arc::clone(&swap);
    std::thread::Builder::new()
        .name("swapd-write".into())
        .spawn_backed_at_priority::<STACK_TOUCH_BYTES, _, _>(WRITE_OUT_PRIORITY, move || {
            write_out(&writer, pressure, write_buf)
        })
        .unwrap_or_else(|e| fail(format_args!("write-out thread not started: {e}")));
    let wanter = Arc::clone(&swap);
    std::thread::Builder::new()
        .name("swapd-want".into())
        .spawn_backed::<STACK_TOUCH_BYTES, _, _>(move || serve_wants(&wanter, want, want_buf))
        .unwrap_or_else(|e| fail(format_args!("want thread not started: {e}")));
    serve_faults(&swap, recv, restore_buf, ipc_buf);
}

/// The swap partition's cap from vfsd. With no swap partition on any disk,
/// swapd exits cleanly, and svcmgr does not restart it: swap stays in RAM.
/// Any other failure ends swapd with a fault, so svcmgr restarts it within
/// its budget.
fn partition(vfsd: u64, ipc_buf: *mut u64) -> u64
{
    let msg = IpcMessage::new(vfsd_labels::GET_SWAP_PARTITION);
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(vfsd, &msg, ipc_buf) }
        .unwrap_or_else(|e| fail(format_args!("GET_SWAP_PARTITION failed, err={e}")));
    match (reply.label, reply.caps().first())
    {
        (vfsd_errors::SUCCESS, Some(&cap)) => cap,
        (vfsd_errors::NO_MOUNT, _) =>
        {
            std::os::seraph::log!("no swap partition");
            std::process::exit(0);
        }
        (label, _) => fail(format_args!("GET_SWAP_PARTITION refused, label={label:#x}")),
    }
}

/// The partition's geometry from the block driver.
fn geometry(partition: u64, ipc_buf: *mut u64) -> Geometry
{
    let msg = IpcMessage::new(blk_labels::BLK_GET_GEOMETRY);
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(partition, &msg, ipc_buf) }
        .unwrap_or_else(|e| fail(format_args!("BLK_GET_GEOMETRY failed, err={e}")));
    if reply.label != ipc::blk_errors::SUCCESS
    {
        fail(format_args!(
            "BLK_GET_GEOMETRY refused, label={:#x}",
            reply.label
        ));
    }
    Geometry::new(reply.word(0), reply.word(1)).unwrap_or_else(|| {
        fail(format_args!(
            "swap partition block size {} divides no slot",
            reply.word(0)
        ))
    })
}

/// A buffer a thread owns: its grant's Memory cap, which each memmgr request
/// moves to memmgr and back, and the region cap its block requests are sent
/// on.
struct Buffer
{
    cap: u64,
    region: u64,
}

/// A buffer: a contiguous grant of [`BUF_PAGES`] pages, which swapd never
/// maps, registered as a region on `partition` (`BLK_REGISTER_REGION`, the
/// device reading and writing it) with a derivation of its cap lent to the
/// driver, and waited for until devmgr has mapped it for the device
/// ([`mapped`]). The region's liveness cap is kept and never deleted, so the
/// region lasts until swapd ends or vfsd retires the partition at its next
/// hand-out. A region refused `DEVICE_FAULT` sets `lost` and gives a
/// buffer with no region: a new instance
/// would meet the same driver, so swapd serves on with the partition lost.
/// Any other refusal, and a driver that died, ends swapd with a fault.
fn buffer(partition: u64, ipc_buf: *mut u64, lost: &mut bool) -> Buffer
{
    let cap = grant();
    let lent = syscall::cap_derive(cap, syscall::RIGHTS_MEM_MAP_RW)
        .unwrap_or_else(|e| fail(format_args!("buffer lent cap derive failed, err={e}")));
    let msg = IpcMessage::builder(blk_labels::BLK_REGISTER_REGION)
        .word(0, blk_labels::REGION_DEVICE_READS_WRITES)
        .cap(lent)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(partition, &msg, ipc_buf) };
    // The derivation is gone whatever the outcome: one the call moved has a
    // stale handle, whose delete fails, and one a refused transfer left here
    // is freed (docs/ipc-design.md § Message Format).
    let _ = syscall::cap_delete(lent);
    let reply = reply.unwrap_or_else(|e| fail(format_args!("BLK_REGISTER_REGION failed, err={e}")));
    match (reply.label, reply.caps())
    {
        (ipc::blk_errors::SUCCESS, &[region, liveness]) =>
        {
            if mapped(region, liveness, ipc_buf)
            {
                return Buffer { cap, region };
            }
            // Giving up both caps ends the region at the driver.
            let _ = syscall::cap_delete(region);
            let _ = syscall::cap_delete(liveness);
            *lost = true;
            Buffer { cap, region: 0 }
        }
        (ipc::blk_errors::DEVICE_FAULT, _) =>
        {
            *lost = true;
            Buffer { cap, region: 0 }
        }
        (label, _) => fail(format_args!(
            "BLK_REGISTER_REGION refused, label={label:#x}"
        )),
    }
}

/// Wait until the region just registered, whose region cap is `region` and
/// liveness cap `liveness`, is mapped for the device
/// ([`ipc::blk_region::mapped`]): `false` when it was refused `DEVICE_FAULT`. The
/// wait lasts while the block driver answers that it waits for devmgr; every other
/// end of it ends swapd with a fault.
fn mapped(region: u64, liveness: u64, ipc_buf: *mut u64) -> bool
{
    use ipc::blk_region::{self, Mapped};
    let ask = || {
        let msg = IpcMessage::new(blk_labels::BLK_REGION_STATE);
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call(region, &msg, ipc_buf) }.ok()?;
        blk_region::state(&reply)
    };
    match blk_region::mapped(|ms| blk_region::look(liveness, ms), ask)
    {
        Mapped::Ready => true,
        Mapped::Refused(ipc::blk_errors::DEVICE_FAULT) => false,
        state @ (Mapped::Refused(_) | Mapped::Ended | Mapped::Gone | Mapped::Waiting) =>
        {
            fail(format_args!("buffer region not mapped, {state:?}"))
        }
    }
}

/// A contiguous grant of [`BUF_PAGES`] pages from memmgr.
fn grant() -> u64
{
    let pages = BUF_PAGES | (u64::from(memmgr_labels::REQUIRE_CONTIGUOUS) << 32);
    let msg = IpcMessage::builder(memmgr_labels::REQUEST_MEMORY_CAPS)
        .word(0, pages)
        .build();
    let reply = call(
        std::os::seraph::startup_info().memmgr_endpoint,
        &msg,
        "a buffer's grant",
    );
    match (reply.label, reply.caps().first())
    {
        (memmgr_errors::SUCCESS, Some(&cap)) => cap,
        (label, _) => fail(format_args!("buffer grant refused, label={label:#x}")),
    }
}

/// The want Notification memmgr sends [`WANT_BITS`] on.
fn want_notification() -> u64
{
    std::os::seraph::object_slab_retype(std::os::seraph::NOTIFICATION_RETYPE_BYTES, |slab| {
        syscall::cap_create_notification(slab).ok()
    })
    .unwrap_or_else(|| fail(format_args!("no want Notification")))
}

/// Register with memmgr: `slots` slots, a SEND on the endpoint whose RECV is
/// `recv`, badged [`REDIRECT_BADGE`], and a Notify derivation of `want`.
/// A registration ends the writes of an earlier instance and keeps its
/// chunks on disk, which this instance restores. The slots memmgr uses.
fn register(memmgr: u64, recv: u64, want: u64, slots: u64, ipc_buf: *mut u64) -> u64
{
    let send = syscall::cap_derive_badge(recv, syscall::RIGHTS_EP_SEND, REDIRECT_BADGE)
        .unwrap_or_else(|e| fail(format_args!("redirect SEND derive failed, err={e}")));
    let notify = syscall::cap_derive(want, syscall::RIGHTS_NTF_NOTIFY)
        .unwrap_or_else(|e| fail(format_args!("want Notify derive failed, err={e}")));
    let msg = IpcMessage::builder(memmgr_labels::SWAP_REGISTER)
        .word(0, slots)
        .word(1, WANT_BITS)
        .cap(send)
        .cap(notify)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(memmgr, &msg, ipc_buf) }
        .unwrap_or_else(|e| fail(format_args!("SWAP_REGISTER failed, err={e}")));
    if reply.label != memmgr_errors::SUCCESS
    {
        fail(format_args!(
            "SWAP_REGISTER refused, label={:#x}",
            reply.label
        ));
    }
    reply.word(0)
}

/// `msg` called on `ep` from the calling thread; a call that fails ends
/// swapd with a fault, `what` naming it.
fn call(ep: u64, msg: &IpcMessage, what: &str) -> IpcMessage
{
    // SAFETY: `current_ipc_buf` is the calling thread's registered IPC buffer.
    unsafe { ipc::ipc_call(ep, msg, std::os::seraph::current_ipc_buf()) }
        .unwrap_or_else(|e| fail(format_args!("{what} failed, err={e}")))
}

/// Move `extent` between the partition and the buffer `buf` with the block
/// label `label` (`BLK_READ_REGION` or `BLK_WRITE_REGION`), sent on the
/// buffer's region cap from its offset 0. Its outcome; `DEVICE_FAULT` loses
/// the partition.
///
/// No cap moves, so a call that fails leaves swapd its buffer. It is told
/// apart by its error and the caps (services/swapd/docs/operation.md § Disk
/// Failure). The driver alone receives on its endpoint, so its end ends each
/// call with `NoReceiver`, before devmgr revokes the caps; a region cap or
/// partition cap that names nothing any more was revoked, by devmgr after the
/// driver died or by vfsd's retire of the partition. Either loses the
/// partition. An interrupted call with both live is made again, and ends as
/// above when the driver is gone; any other failure fails the transfer.
fn transfer(swap: &Swap, label: u64, extent: Extent, buf: &Buffer) -> Transfer
{
    let msg = IpcMessage::builder(label)
        .word(0, extent.lba)
        .word(1, extent.count)
        .word(2, 0);
    // A write's flags: none, since a slot's bytes outlive no boot and need not be
    // durable.
    let msg = if label == blk_labels::BLK_WRITE_REGION
    {
        msg.word(3, 0)
    }
    else
    {
        msg
    };
    let msg = msg.build();
    let live = |cap: u64| syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS).is_ok();
    loop
    {
        // SAFETY: `current_ipc_buf` is the calling thread's registered IPC buffer.
        match unsafe { ipc::ipc_call(buf.region, &msg, std::os::seraph::current_ipc_buf()) }
        {
            Ok(reply) =>
            {
                let outcome = layout::transfer(reply.label);
                if outcome == Transfer::Lost
                {
                    swap.lose();
                }
                return outcome;
            }
            Err(e) =>
            {
                let caps = if live(buf.region) && live(swap.partition)
                {
                    layout::Caps::Live
                }
                else
                {
                    layout::Caps::Revoked
                };
                let error = if e == SyscallError::Interrupted as i64
                {
                    layout::CallError::Interrupted
                }
                else if e == SyscallError::NoReceiver as i64
                {
                    layout::CallError::NoReceiver
                }
                else
                {
                    layout::CallError::Other
                };
                match layout::after_failed_call(caps, error)
                {
                    None =>
                    {}
                    Some(Transfer::Lost) =>
                    {
                        swap.lose();
                        return Transfer::Lost;
                    }
                    Some(outcome) =>
                    {
                        std::os::seraph::log!(warn: "block request failed, err={e}");
                        return outcome;
                    }
                }
            }
        }
    }
}

/// Read the bytes `word` names into `buf`, at most [`layout::READ_TRIES`]
/// times; whether they were read.
fn read_slot(swap: &Swap, word: u64, buf: &Buffer) -> bool
{
    let Some(extent) = swap.geometry.word_extent(word)
    else
    {
        return false;
    };
    for _ in 0..layout::READ_TRIES
    {
        if swap.lost()
        {
            return false;
        }
        match transfer(swap, blk_labels::BLK_READ_REGION, extent, buf)
        {
            Transfer::Done => return true,
            Transfer::Failed =>
            {}
            Transfer::Lost => return false,
        }
    }
    false
}

/// `SWAP_RESTORE` of `word` with the bytes `buf` holds, made for `asked`:
/// memmgr's reply label and word 0, the reply moving the buffer's cap back.
fn swap_restore(swap: &Swap, word: u64, asked: RestoreFor, buf: &mut Buffer) -> (u64, u64)
{
    let msg = IpcMessage::builder(memmgr_labels::SWAP_RESTORE)
        .word(0, word)
        .word(1, asked.word())
        .cap(buf.cap)
        .build();
    let reply = call(swap.memmgr, &msg, "SWAP_RESTORE");
    buf.cap = *reply
        .caps()
        .first()
        .unwrap_or_else(|| fail(format_args!("SWAP_RESTORE moved no buffer back")));
    (reply.label, reply.word(0))
}

/// Restore the chunk `word` names, for `asked`: read its slot and hand memmgr
/// the bytes. The reply its held fault takes.
fn restore(swap: &Swap, word: u64, asked: RestoreFor, buf: &mut Buffer) -> FaultReply
{
    if !read_slot(swap, word, buf)
    {
        return FaultReply::Forward(layout::UNREADABLE_WORD);
    }
    let (label, decline) = swap_restore(swap, word, asked, buf);
    layout::fault_reply(label, decline)
}

/// The main thread's loop: receive each message on the endpoint `recv`, gate
/// it on `swapd_labels::TABLE`, which admits only a fault memmgr redirected
/// (on [`REDIRECT_BADGE`]), and restore that fault, resuming or forwarding
/// it.
fn serve_faults(swap: &Swap, recv: u64, mut buf: Buffer, ipc_buf: *mut u64) -> !
{
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_diag);
    let mut slot = Reply::new();
    loop
    {
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let msg = match unsafe { next_request(recv, &mut slot, ipc_buf) }
        {
            Ok(msg) =>
            {
                guard.on_success();
                msg
            }
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        slot.set(match gate(&swapd_labels::TABLE, &msg)
        {
            Ok(admitted) => match admitted.op()
            {
                SwapdOp::Restore =>
                {
                    let word = admitted.word(FAULT_REDIRECT_WORD);
                    fault_answer(restore(swap, word, RestoreFor::HeldFault, &mut buf))
                }
            },
            Err(refused) => refused.reply(),
        });
    }
}

/// The message that answers a redirected fault with `reply`.
fn fault_answer(reply: FaultReply) -> IpcMessage
{
    match reply
    {
        FaultReply::Resume => IpcMessage::new(FAULT_REPLY_RESUME),
        FaultReply::Forward(word) => IpcMessage::builder(FAULT_REPLY_FORWARD)
            .word(0, word)
            .build(),
    }
}

/// [`ipc::recv_guard::RecvGuard`] hook of swapd's receive and want loops:
/// log the first failure of a streak, and end swapd with a fault at the fatal
/// one ([`fail`]), before the guard's voluntary `EXIT_RECV_WEDGE`, which
/// svcmgr does not restart under `restart = on_failure`
/// (services/swapd/docs/operation.md § Supervision).
fn recv_diag(stage: ipc::recv_guard::RecvFailureStage, err: i64)
{
    match stage
    {
        ipc::recv_guard::RecvFailureStage::First =>
        {
            recv_pool::log_recv_failure(stage, err);
        }
        ipc::recv_guard::RecvFailureStage::Fatal =>
        {
            fail(format_args!("receive wedged, err={err}"));
        }
    }
}

/// The want thread's loop: on each send on `want`, take the slot words
/// memmgr posted (`SWAP_WANTED`) and restore each chunk, ahead of any fault.
/// A word whose chunk a fault restored meanwhile is `RESTORE_STALE` there and
/// changes nothing. The wait goes through a receive guard
/// (docs/ipc-design.md § Receive-Failure Policy), so a wait that keeps
/// failing ends swapd ([`recv_diag`]) instead of spinning.
fn serve_wants(swap: &Swap, want: u64, mut buf: Buffer) -> !
{
    let take = IpcMessage::new(memmgr_labels::SWAP_WANTED);
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_diag);
    loop
    {
        if let Err(e) = syscall::notification_wait(want)
        {
            guard.on_failure(e);
            continue;
        }
        guard.on_success();
        let reply = call(swap.memmgr, &take, "SWAP_WANTED");
        if reply.label != memmgr_errors::SUCCESS
        {
            continue;
        }
        let count = usize::try_from(reply.word(0)).unwrap_or(0);
        for i in (1..=count).take(usize::try_from(memmgr_labels::SWAP_WANTED_WORDS).unwrap_or(0))
        {
            let _ = restore(swap, reply.word(i), RestoreFor::Ahead, &mut buf);
        }
    }
}

/// The write-out thread's loop: while memmgr's level reads `CRITICAL`, take
/// a chunk into `buf`, write it to its slot, and end the write; else wait on
/// the pressure Notification `pressure` for a change of the level.
fn write_out(swap: &Swap, pressure: u64, mut buf: Buffer) -> !
{
    let mut empty: u32 = 0;
    let mut unwritten_logged = false;
    loop
    {
        if swap.lost()
        {
            // Nothing is written again; the thread waits for good.
            let _ = syscall::notification_wait_timeout(pressure, 0);
            continue;
        }
        if std::os::seraph::memory_pressure() != Some(std::os::seraph::MemoryPressure::Critical)
        {
            empty = 0;
            let _ = syscall::notification_wait_timeout(pressure, 0);
            continue;
        }
        let msg = IpcMessage::builder(memmgr_labels::SWAP_TAKE)
            .cap(buf.cap)
            .build();
        let reply = call(swap.memmgr, &msg, "SWAP_TAKE");
        buf.cap = *reply
            .caps()
            .first()
            .unwrap_or_else(|| fail(format_args!("SWAP_TAKE moved no buffer back")));
        match layout::after_take(reply.label, empty)
        {
            AfterTake::Write =>
            {
                empty = 0;
                let outcome = write_slot(swap, reply.word(0), reply.word(1), &buf);
                if let Some(wait) = layout::after_write(outcome)
                {
                    if !unwritten_logged
                    {
                        unwritten_logged = true;
                        std::os::seraph::log!(warn: "slot not written");
                    }
                    let _ = syscall::notification_wait_timeout(pressure, wait);
                }
            }
            AfterTake::Again => empty = empty.saturating_add(1),
            AfterTake::Backoff =>
            {
                empty = 0;
                let _ = syscall::notification_wait_timeout(pressure, layout::TAKE_BACKOFF_MS);
            }
            AfterTake::Full =>
            {
                empty = 0;
                let _ = syscall::notification_wait_timeout(pressure, layout::FULL_BACKOFF_MS);
            }
            AfterTake::Refused =>
            {
                std::os::seraph::log!(warn: "SWAP_TAKE refused, label={:#x}", reply.label);
                empty = 0;
                let _ = syscall::notification_wait_timeout(pressure, layout::FULL_BACKOFF_MS);
            }
        }
    }
}

/// Write the `len` bytes `SWAP_TAKE` put in `buf` to slot `slot`, and end the
/// write: written, or not, which compresses the chunk again on its store runs
/// or holds a raw chunk raw again on its runs.
/// The write's outcome, `Failed` for a slot word that names no slot of the
/// partition.
fn write_slot(swap: &Swap, slot: u64, len: u64, buf: &Buffer) -> Transfer
{
    let outcome = u32::try_from(slot)
        .ok()
        .and_then(|slot| swap.geometry.extent(slot, len))
        .map_or(Transfer::Failed, |extent| {
            transfer(swap, blk_labels::BLK_WRITE_REGION, extent, buf)
        });
    let written = outcome == Transfer::Done;
    let msg = IpcMessage::builder(memmgr_labels::SWAP_DONE)
        .word(0, slot)
        .word(1, u64::from(!written))
        .build();
    let reply = call(swap.memmgr, &msg, "SWAP_DONE");
    if reply.label != memmgr_errors::SUCCESS
    {
        std::os::seraph::log!(warn: "slot {slot}: SWAP_DONE refused, label={:#x}", reply.label);
    }
    outcome
}

/// End swapd with a fault, `why` logged as its panic message: a panic traps,
/// a fault exit, which svcmgr restarts within its budget (`restart =
/// on_failure`), where a clean exit is not restarted.
#[expect(
    clippy::panic,
    reason = "the deliberate fault exit of an instance that cannot serve, so svcmgr restarts it"
)]
fn fail(why: std::fmt::Arguments<'_>) -> !
{
    panic!("{why}")
}

/// Touch [`HEAP_TOUCH_BYTES`] of heap and free them: the allocator keeps
/// the pages.
fn touch_heap()
{
    drop(std::hint::black_box(vec![1u8; HEAP_TOUCH_BYTES]));
}
